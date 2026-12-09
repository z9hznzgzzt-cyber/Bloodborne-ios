#include "../hle/orbis_hle_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__APPLE__)
#include <errno.h>
#include <pthread.h>
#include <sys/event.h>
#include <sys/time.h>
#include <unistd.h>
#ifndef EINTR
#define EINTR 4
#endif
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
#else
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#endif
#if !defined(_WIN32) && defined(__has_include)
#if __has_include(<sched.h>)
#include <sched.h>
#define BBIOS_HAS_SCHED_YIELD 1
#endif
#endif

/*
 * Darwin/iOS Synchronization & Event Queue Layer (Replaces Win32 primitives from windows-v1.9.8.6)
 *
 * 1. SceKernelEqueue -> Native Darwin `kqueue()` + `kevent()` (`EVFILT_USER` + `NOTE_TRIGGER`).
 * 2. ScePthreadMutex / Cond / Rwlock -> Native Darwin `pthread_*` with Orbis lazy-init support.
 * 3. scePthreadCreate -> Spawns native thread with a dedicated 16 KiB-backed, 0x750-byte
 *    PS4 System V TLS block (`*(uint64_t *)fs_base == fs_base` at `fs:0x0`) and W^X-safe stack.
 */

#define BBIOS_ORBIS_EVFILT_USER          (-11)
#define BBIOS_MAX_EQUEUES                128
#define BBIOS_MAX_USER_EVENTS_PER_EQ     64
#define BBIOS_MAX_SYNC_OBJECTS           32768
#define BBIOS_MAX_GUEST_THREADS          128
#define BBIOS_GUEST_THREAD_STACK_BYTES   (512ULL * 1024ULL) /* 512 KiB 16K-aligned guest stack */

#define BBIOS_EQUEUE_HANDLE_BASE         0x51000000ULL
#define BBIOS_MUTEX_HANDLE_BASE          0x52000000ULL
#define BBIOS_COND_HANDLE_BASE           0x53000000ULL
#define BBIOS_RWLOCK_HANDLE_BASE         0x54000000ULL
#define BBIOS_THREAD_HANDLE_BASE         0x55000000ULL

/* Binary layout of Orbis SceKernelEvent (32 bytes on PS4 FreeBSD-9 LP64) */
#pragma pack(push, 1)
typedef struct bbios_orbis_kevent {
    uint64_t ident;
    int16_t  filter;
    uint16_t flags;
    uint32_t fflags;
    int64_t  data;
    uint64_t udata;
} bbios_orbis_kevent_t;
#pragma pack(pop)

typedef struct bbios_user_ev_slot {
    bool      registered;
    bool      triggered;
    int16_t   filter;
    uintptr_t ident;
    int64_t   data;
    uint64_t  udata;
} bbios_user_ev_slot_t;

typedef struct bbios_equeue_entry {
    bool                 in_use;
    char                 name[32];
#if defined(__APPLE__)
    int                  kq_fd;
    pthread_mutex_t      lock;
#elif defined(_WIN32)
    CRITICAL_SECTION     lock;
    CONDITION_VARIABLE   cv;
#else
    pthread_mutex_t      lock;
    pthread_cond_t       cv;
#endif
    bbios_user_ev_slot_t user_events[BBIOS_MAX_USER_EVENTS_PER_EQ];
} bbios_equeue_entry_t;

typedef struct bbios_mutex_entry {
    bool            in_use;
    bool            recursive;
#if defined(_WIN32)
    CRITICAL_SECTION cs;
#else
    pthread_mutex_t mtx;
#endif
} bbios_mutex_entry_t;

typedef struct bbios_cond_entry {
    bool               in_use;
#if defined(_WIN32)
    CONDITION_VARIABLE cv;
#else
    pthread_cond_t     cv;
#endif
} bbios_cond_entry_t;

typedef struct bbios_rwlock_entry {
    bool             in_use;
    int              state; /* 0 = unlocked, >0 = reader count, -1 = writer */
#if defined(_WIN32)
    SRWLOCK          srw;
    CRITICAL_SECTION state_lock;
#else
    pthread_rwlock_t rw;
#endif
} bbios_rwlock_entry_t;

typedef struct bbios_guest_thread {
    bool                in_use;
    bool                detached;
    bool                finished;
    char                name[32];
    uint64_t            handle;
    uint64_t            tls_fs_base;
    void               *guest_stack_base;
    size_t              guest_stack_size;
    uint64_t            exit_value;
    bbios_x64_context_t ctx;
#if defined(_WIN32)
    HANDLE              os_thread;
#else
    pthread_t           os_thread;
#endif
} bbios_guest_thread_t;

#if defined(_WIN32)
static INIT_ONCE            g_table_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION     g_table_lock;
static CONDITION_VARIABLE   g_once_cv;
#else
static pthread_mutex_t      g_table_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t       g_once_cv;
static bool                 g_once_cv_ready = false;
#endif

static bbios_equeue_entry_t g_equeues[BBIOS_MAX_EQUEUES];
static bbios_mutex_entry_t  g_mutexes[BBIOS_MAX_SYNC_OBJECTS];
static bbios_cond_entry_t   g_conds[BBIOS_MAX_SYNC_OBJECTS];
static bbios_rwlock_entry_t g_rwlocks[BBIOS_MAX_SYNC_OBJECTS];
static bbios_guest_thread_t g_threads[BBIOS_MAX_GUEST_THREADS];
static _Thread_local uint64_t t_current_guest_thread_handle = BBIOS_THREAD_HANDLE_BASE;
#define BBIOS_MAX_PTHREAD_KEYS 128
static bool g_pthread_keys_used[BBIOS_MAX_PTHREAD_KEYS];
static _Thread_local uint64_t t_pthread_key_values[BBIOS_MAX_PTHREAD_KEYS];

#if defined(_WIN32)
static BOOL CALLBACK init_table_lock_win32(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    InitializeCriticalSection(&g_table_lock);
    InitializeConditionVariable(&g_once_cv);
    return TRUE;
}
static void table_lock(void) {
    InitOnceExecuteOnce(&g_table_once, init_table_lock_win32, NULL, NULL);
    EnterCriticalSection(&g_table_lock);
}
static void table_unlock(void) {
    LeaveCriticalSection(&g_table_lock);
}
#else
static void table_lock(void) {
    pthread_mutex_lock(&g_table_lock);
}
static void table_unlock(void) {
    pthread_mutex_unlock(&g_table_lock);
}
#endif

void bbios_darwin_sync_reset(void) {
    table_lock();
    for (size_t i = 0; i < BBIOS_MAX_EQUEUES; ++i) {
        if (g_equeues[i].in_use) {
#if defined(__APPLE__)
            if (g_equeues[i].kq_fd >= 0) close(g_equeues[i].kq_fd);
            pthread_mutex_destroy(&g_equeues[i].lock);
#elif defined(_WIN32)
            DeleteCriticalSection(&g_equeues[i].lock);
#else
            pthread_mutex_destroy(&g_equeues[i].lock);
            pthread_cond_destroy(&g_equeues[i].cv);
#endif
            g_equeues[i].in_use = false;
        }
    }
    for (size_t i = 0; i < BBIOS_MAX_SYNC_OBJECTS; ++i) {
        if (g_mutexes[i].in_use) {
#if defined(_WIN32)
            DeleteCriticalSection(&g_mutexes[i].cs);
#else
            pthread_mutex_destroy(&g_mutexes[i].mtx);
#endif
            g_mutexes[i].in_use = false;
        }
        if (g_conds[i].in_use) {
#if !defined(_WIN32)
            pthread_cond_destroy(&g_conds[i].cv);
#endif
            g_conds[i].in_use = false;
        }
        if (g_rwlocks[i].in_use) {
#if defined(_WIN32)
            DeleteCriticalSection(&g_rwlocks[i].state_lock);
#else
            pthread_rwlock_destroy(&g_rwlocks[i].rw);
#endif
            g_rwlocks[i].in_use = false;
        }
    }
    memset(g_pthread_keys_used, 0, sizeof(g_pthread_keys_used));
    table_unlock();
}

/* =========================================================================
 * 1. Orbis SceKernelEqueue -> Darwin kqueue / kevent (EVFILT_USER)
 * ========================================================================= */

static bbios_equeue_entry_t *resolve_equeue(uint64_t handle) {
    if (handle < BBIOS_EQUEUE_HANDLE_BASE) return NULL;
    uint64_t idx = handle - BBIOS_EQUEUE_HANDLE_BASE;
    if (idx >= BBIOS_MAX_EQUEUES || !g_equeues[idx].in_use) return NULL;
    return &g_equeues[idx];
}

uint64_t bbios_thunk_sceKernelCreateEqueue(
    uint64_t out_eq_ptr, uint64_t name_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_eq_ptr == 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    table_lock();
    int slot = -1;
    for (int i = 0; i < BBIOS_MAX_EQUEUES; ++i) {
        if (!g_equeues[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        table_unlock();
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    bbios_equeue_entry_t *eq = &g_equeues[slot];
    memset(eq, 0, sizeof(*eq));

#if defined(__APPLE__)
    int kq = kqueue();
    if (kq < 0) {
        table_unlock();
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }
    eq->kq_fd = kq;
    pthread_mutex_init(&eq->lock, NULL);
#elif defined(_WIN32)
    InitializeCriticalSection(&eq->lock);
    InitializeConditionVariable(&eq->cv);
#else
    pthread_mutex_init(&eq->lock, NULL);
    pthread_cond_init(&eq->cv, NULL);
#endif

    if (name_ptr != 0) {
        const char *gname = (const char *)(uintptr_t)name_ptr;
        snprintf(eq->name, sizeof(eq->name), "%s", gname);
    } else {
        snprintf(eq->name, sizeof(eq->name), "orbis_eq_%d", slot);
    }
    eq->in_use = true;
    table_unlock();

    uint64_t handle = BBIOS_EQUEUE_HANDLE_BASE + (uint64_t)slot;
    *(uint64_t *)(uintptr_t)out_eq_ptr = handle;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelDeleteEqueue(
    uint64_t eq_handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    table_lock();
    bbios_equeue_entry_t *eq = resolve_equeue(eq_handle);
    if (!eq) {
        table_unlock();
        return BBIOS_ORBIS_ERROR_EBADF;
    }
#if defined(__APPLE__)
    if (eq->kq_fd >= 0) close(eq->kq_fd);
    pthread_mutex_destroy(&eq->lock);
#elif defined(_WIN32)
    DeleteCriticalSection(&eq->lock);
#else
    pthread_mutex_destroy(&eq->lock);
    pthread_cond_destroy(&eq->cv);
#endif
    eq->in_use = false;
    table_unlock();
    return BBIOS_ORBIS_OK;
}

static uintptr_t encode_kqueue_ident(int16_t filter, uint64_t ident) {
    if (filter == BBIOS_ORBIS_EVFILT_VIDEO_OUT) {
        return (uintptr_t)(0x564F00000000ULL | (ident & 0xFFFFFFFFULL));
    }
    if (filter == BBIOS_ORBIS_EVFILT_GRAPHICS_CORE) {
        return (uintptr_t)(0x474300000000ULL | (ident & 0xFFFFFFFFULL));
    }
    return (uintptr_t)ident;
}

uint64_t bbios_equeue_add_kernel_event(
    uint64_t eq_handle, uint64_t ident, int16_t filter, uint64_t udata
) {
    bbios_equeue_entry_t *eq = resolve_equeue(eq_handle);
    if (!eq) return BBIOS_ORBIS_ERROR_EBADF;

#if defined(__APPLE__)
    struct kevent kev;
    EV_SET(&kev, encode_kqueue_ident(filter, ident), EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)udata);
    if (kevent(eq->kq_fd, &kev, 1, NULL, 0, NULL) < 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    pthread_mutex_lock(&eq->lock);
#elif defined(_WIN32)
    EnterCriticalSection(&eq->lock);
#else
    pthread_mutex_lock(&eq->lock);
#endif

    int free_idx = -1;
    for (int i = 0; i < BBIOS_MAX_USER_EVENTS_PER_EQ; ++i) {
        if (eq->user_events[i].registered &&
            eq->user_events[i].filter == filter &&
            eq->user_events[i].ident == (uintptr_t)ident) {
            free_idx = i;
            break;
        }
        if (!eq->user_events[i].registered && free_idx < 0) {
            free_idx = i;
        }
    }
    if (free_idx >= 0) {
        eq->user_events[free_idx].registered = true;
        eq->user_events[free_idx].triggered  = false;
        eq->user_events[free_idx].filter     = filter;
        eq->user_events[free_idx].ident      = (uintptr_t)ident;
        eq->user_events[free_idx].data       = 0;
        eq->user_events[free_idx].udata      = udata;
    }

#if defined(_WIN32)
    LeaveCriticalSection(&eq->lock);
#else
    pthread_mutex_unlock(&eq->lock);
#endif
    return (free_idx >= 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ENOMEM;
}

uint64_t bbios_equeue_delete_kernel_event(
    uint64_t eq_handle, uint64_t ident, int16_t filter
) {
    bbios_equeue_entry_t *eq = resolve_equeue(eq_handle);
    if (!eq) return BBIOS_ORBIS_ERROR_EBADF;

#if defined(__APPLE__)
    struct kevent kev;
    EV_SET(&kev, encode_kqueue_ident(filter, ident), EVFILT_USER, EV_DELETE, 0, 0, NULL);
    (void)kevent(eq->kq_fd, &kev, 1, NULL, 0, NULL);
    pthread_mutex_lock(&eq->lock);
#elif defined(_WIN32)
    EnterCriticalSection(&eq->lock);
#else
    pthread_mutex_lock(&eq->lock);
#endif

    for (int i = 0; i < BBIOS_MAX_USER_EVENTS_PER_EQ; ++i) {
        if (eq->user_events[i].registered &&
            eq->user_events[i].filter == filter &&
            eq->user_events[i].ident == (uintptr_t)ident) {
            eq->user_events[i].registered = false;
            eq->user_events[i].triggered  = false;
            break;
        }
    }

#if defined(_WIN32)
    LeaveCriticalSection(&eq->lock);
#else
    pthread_mutex_unlock(&eq->lock);
#endif
    return BBIOS_ORBIS_OK;
}

void bbios_equeue_trigger_kernel_event(int16_t filter, uint64_t ident, int64_t data) {
    table_lock();
    for (int q = 0; q < BBIOS_MAX_EQUEUES; ++q) {
        bbios_equeue_entry_t *eq = &g_equeues[q];
        if (!eq->in_use) continue;

        bool found = false;
        uint64_t slot_udata = 0;
#if defined(_WIN32)
        EnterCriticalSection(&eq->lock);
#else
        pthread_mutex_lock(&eq->lock);
#endif
        for (int i = 0; i < BBIOS_MAX_USER_EVENTS_PER_EQ; ++i) {
            if (eq->user_events[i].registered &&
                eq->user_events[i].filter == filter &&
                eq->user_events[i].ident == (uintptr_t)ident) {
                eq->user_events[i].triggered = true;
                eq->user_events[i].data      = data;
                slot_udata                   = eq->user_events[i].udata;
                found = true;
                break;
            }
        }
#if defined(__APPLE__)
        pthread_mutex_unlock(&eq->lock);
        if (found) {
            struct kevent kev;
            EV_SET(&kev, encode_kqueue_ident(filter, ident), EVFILT_USER, 0,
                   NOTE_TRIGGER, (intptr_t)data, (void *)(uintptr_t)slot_udata);
            (void)kevent(eq->kq_fd, &kev, 1, NULL, 0, NULL);
        }
#elif defined(_WIN32)
        (void)slot_udata;
        if (found) {
            WakeAllConditionVariable(&eq->cv);
        }
        LeaveCriticalSection(&eq->lock);
#else
        (void)slot_udata;
        if (found) {
            pthread_cond_broadcast(&eq->cv);
        }
        pthread_mutex_unlock(&eq->lock);
#endif
    }
    table_unlock();
}

uint64_t bbios_thunk_sceKernelAddUserEvent(
    uint64_t eq_handle, uint64_t event_id, uint64_t udata,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_equeue_add_kernel_event(
        eq_handle, (uint64_t)(uintptr_t)(int32_t)event_id, BBIOS_ORBIS_EVFILT_USER, udata
    );
}

uint64_t bbios_thunk_sceKernelDeleteUserEvent(
    uint64_t eq_handle, uint64_t event_id, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_equeue_delete_kernel_event(
        eq_handle, (uint64_t)(uintptr_t)(int32_t)event_id, BBIOS_ORBIS_EVFILT_USER
    );
}

uint64_t bbios_thunk_sceKernelTriggerUserEvent(
    uint64_t eq_handle, uint64_t event_id, uint64_t udata,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_equeue_entry_t *eq = resolve_equeue(eq_handle);
    if (!eq) return BBIOS_ORBIS_ERROR_EBADF;

    uintptr_t ident = (uintptr_t)(int32_t)event_id;
    bool found = false;
    uint64_t slot_udata = udata;

#if defined(_WIN32)
    EnterCriticalSection(&eq->lock);
#else
    pthread_mutex_lock(&eq->lock);
#endif

    for (int i = 0; i < BBIOS_MAX_USER_EVENTS_PER_EQ; ++i) {
        if (eq->user_events[i].registered &&
            eq->user_events[i].filter == BBIOS_ORBIS_EVFILT_USER &&
            eq->user_events[i].ident == ident) {
            eq->user_events[i].triggered = true;
            eq->user_events[i].data      = 0;
            if (udata != 0ULL) {
                eq->user_events[i].udata = udata;
            }
            slot_udata = eq->user_events[i].udata;
            found = true;
            break;
        }
    }

#if defined(__APPLE__)
    pthread_mutex_unlock(&eq->lock);
    if (!found) return BBIOS_ORBIS_ERROR_ENOENT;
    struct kevent kev;
    EV_SET(&kev, ident, EVFILT_USER, 0, NOTE_TRIGGER, 0, (void *)(uintptr_t)slot_udata);
    if (kevent(eq->kq_fd, &kev, 1, NULL, 0, NULL) < 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    return BBIOS_ORBIS_OK;
#elif defined(_WIN32)
    (void)slot_udata;
    if (found) {
        WakeAllConditionVariable(&eq->cv);
    }
    LeaveCriticalSection(&eq->lock);
    return found ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ENOENT;
#else
    (void)slot_udata;
    if (found) {
        pthread_cond_broadcast(&eq->cv);
    }
    pthread_mutex_unlock(&eq->lock);
    return found ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ENOENT;
#endif
}

uint64_t bbios_thunk_sceKernelWaitEqueue(
    uint64_t eq_handle,
    uint64_t ev_array_ptr,
    uint64_t max_events,
    uint64_t out_num_ptr,
    uint64_t timo_usec_ptr,
    uint64_t r9,
    bbios_x64_context_t *ctx
) {
    (void)r9; (void)ctx;
    bbios_equeue_entry_t *eq = resolve_equeue(eq_handle);
    if (!eq || ev_array_ptr == 0 || (int32_t)max_events <= 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    int32_t cap = (int32_t)max_events;
    if (cap > 32) cap = 32;

    bbios_orbis_kevent_t *guest_evs = (bbios_orbis_kevent_t *)(uintptr_t)ev_array_ptr;
    int32_t *guest_out_num = (out_num_ptr != 0) ? (int32_t *)(uintptr_t)out_num_ptr : NULL;

#if defined(__APPLE__)
    struct kevent host_evs[32];
    struct timespec ts;
    struct timespec *ts_ptr = NULL;
    if (timo_usec_ptr != 0) {
        uint32_t usec = *(const uint32_t *)(uintptr_t)timo_usec_ptr;
        ts.tv_sec  = (time_t)(usec / 1000000U);
        ts.tv_nsec = (long)(usec % 1000000U) * 1000L;
        ts_ptr = &ts;
    }

    int n;
    do {
        n = kevent(eq->kq_fd, NULL, 0, host_evs, cap, ts_ptr);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (guest_out_num) *guest_out_num = 0;
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    if (n == 0) {
        if (guest_out_num) *guest_out_num = 0;
        return BBIOS_ORBIS_ERROR_ETIMEDOUT;
    }

    pthread_mutex_lock(&eq->lock);
    for (int i = 0; i < n; ++i) {
        uint64_t raw_ident = (uint64_t)host_evs[i].ident;
        int16_t  out_filt  = (host_evs[i].filter == EVFILT_USER)
                             ? BBIOS_ORBIS_EVFILT_USER
                             : (int16_t)host_evs[i].filter;
        int64_t  out_data  = (int64_t)host_evs[i].data;
        uint64_t out_udata = (uint64_t)(uintptr_t)host_evs[i].udata;

        uint64_t tag = raw_ident >> 32;
        if (tag == 0x564FULL || tag == 0x4743ULL) {
            out_filt  = (tag == 0x564FULL) ? BBIOS_ORBIS_EVFILT_VIDEO_OUT : BBIOS_ORBIS_EVFILT_GRAPHICS_CORE;
            raw_ident = raw_ident & 0xFFFFFFFFULL;
            for (int s = 0; s < BBIOS_MAX_USER_EVENTS_PER_EQ; ++s) {
                if (eq->user_events[s].registered &&
                    eq->user_events[s].filter == out_filt &&
                    eq->user_events[s].ident == (uintptr_t)raw_ident) {
                    eq->user_events[s].triggered = false;
                    out_data  = eq->user_events[s].data;
                    out_udata = eq->user_events[s].udata;
                    break;
                }
            }
        } else if (out_filt == BBIOS_ORBIS_EVFILT_USER) {
            for (int s = 0; s < BBIOS_MAX_USER_EVENTS_PER_EQ; ++s) {
                if (eq->user_events[s].registered &&
                    eq->user_events[s].filter == BBIOS_ORBIS_EVFILT_USER &&
                    eq->user_events[s].ident == (uintptr_t)raw_ident) {
                    eq->user_events[s].triggered = false;
                    if (out_udata == 0ULL) {
                        out_udata = eq->user_events[s].udata;
                    }
                    break;
                }
            }
        }

        guest_evs[i].ident  = raw_ident;
        guest_evs[i].filter = out_filt;
        guest_evs[i].flags  = host_evs[i].flags;
        guest_evs[i].fflags = host_evs[i].fflags;
        guest_evs[i].data   = out_data;
        guest_evs[i].udata  = out_udata;
    }
    pthread_mutex_unlock(&eq->lock);
    if (guest_out_num) *guest_out_num = n;
    return BBIOS_ORBIS_OK;

#elif defined(_WIN32)
    DWORD wait_ms = INFINITE;
    if (timo_usec_ptr != 0) {
        uint32_t usec = *(const uint32_t *)(uintptr_t)timo_usec_ptr;
        wait_ms = (usec == 0) ? 0 : (DWORD)((usec + 999U) / 1000U);
    }

    EnterCriticalSection(&eq->lock);
    int collected = 0;
    for (;;) {
        for (int i = 0; i < BBIOS_MAX_USER_EVENTS_PER_EQ && collected < cap; ++i) {
            if (eq->user_events[i].registered && eq->user_events[i].triggered) {
                eq->user_events[i].triggered   = false; /* EV_CLEAR semantics */
                guest_evs[collected].ident     = (uint64_t)eq->user_events[i].ident;
                guest_evs[collected].filter    = eq->user_events[i].filter;
                guest_evs[collected].flags     = 0x0020; /* EV_CLEAR */
                guest_evs[collected].fflags    = 0;
                guest_evs[collected].data      = eq->user_events[i].data;
                guest_evs[collected].udata     = eq->user_events[i].udata;
                collected++;
            }
        }
        if (collected > 0 || wait_ms == 0) {
            break;
        }
        if (!SleepConditionVariableCS(&eq->cv, &eq->lock, wait_ms)) {
            break;
        }
        if (wait_ms != INFINITE) {
            wait_ms = 0;
        }
    }
    LeaveCriticalSection(&eq->lock);

    if (guest_out_num) *guest_out_num = collected;
    return (collected > 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ETIMEDOUT;

#else
    pthread_mutex_lock(&eq->lock);
    int collected = 0;
    struct timespec abstime;
    bool has_timeout = (timo_usec_ptr != 0);
    uint32_t usec = has_timeout ? *(const uint32_t *)(uintptr_t)timo_usec_ptr : 0;
    if (has_timeout && usec > 0) {
        clock_gettime(CLOCK_REALTIME, &abstime);
        abstime.tv_sec  += (time_t)(usec / 1000000U);
        abstime.tv_nsec += (long)(usec % 1000000U) * 1000L;
        if (abstime.tv_nsec >= 1000000000L) {
            abstime.tv_sec  += 1;
            abstime.tv_nsec -= 1000000000L;
        }
    }

    for (;;) {
        for (int i = 0; i < BBIOS_MAX_USER_EVENTS_PER_EQ && collected < cap; ++i) {
            if (eq->user_events[i].registered && eq->user_events[i].triggered) {
                eq->user_events[i].triggered   = false;
                guest_evs[collected].ident     = (uint64_t)eq->user_events[i].ident;
                guest_evs[collected].filter    = eq->user_events[i].filter;
                guest_evs[collected].flags     = 0x0020;
                guest_evs[collected].fflags    = 0;
                guest_evs[collected].data      = eq->user_events[i].data;
                guest_evs[collected].udata     = eq->user_events[i].udata;
                collected++;
            }
        }
        if (collected > 0 || (has_timeout && usec == 0)) {
            break;
        }
        int rc = has_timeout
            ? pthread_cond_timedwait(&eq->cv, &eq->lock, &abstime)
            : pthread_cond_wait(&eq->cv, &eq->lock);
        if (rc != 0) break;
    }
    pthread_mutex_unlock(&eq->lock);

    if (guest_out_num) *guest_out_num = collected;
    return (collected > 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ETIMEDOUT;
#endif
}

/* =========================================================================
 * 2. Orbis scePthreadMutex / Cond / Rwlock & Sleep Primitives
 * ========================================================================= */

static bbios_mutex_entry_t *get_or_lazy_init_mutex(uint64_t guest_mutex_ptr) {
    if (guest_mutex_ptr == 0) return NULL;
    uint64_t *slot_val = (uint64_t *)(uintptr_t)guest_mutex_ptr;
    uint64_t h = *slot_val;
    if (h >= BBIOS_MUTEX_HANDLE_BASE && (h - BBIOS_MUTEX_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS) {
        bbios_mutex_entry_t *m = &g_mutexes[h - BBIOS_MUTEX_HANDLE_BASE];
        if (m->in_use) return m;
    }

    /* Orbis static SCE_PTHREAD_MUTEX_INITIALIZER lazy initialization */
    table_lock();
    h = *slot_val;
    if (h >= BBIOS_MUTEX_HANDLE_BASE && (h - BBIOS_MUTEX_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS &&
        g_mutexes[h - BBIOS_MUTEX_HANDLE_BASE].in_use) {
        table_unlock();
        return &g_mutexes[h - BBIOS_MUTEX_HANDLE_BASE];
    }
    for (int i = 0; i < BBIOS_MAX_SYNC_OBJECTS; ++i) {
        if (!g_mutexes[i].in_use) {
#if defined(_WIN32)
            InitializeCriticalSection(&g_mutexes[i].cs);
#else
            pthread_mutexattr_t attr;
            pthread_mutexattr_init(&attr);
            pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
            pthread_mutex_init(&g_mutexes[i].mtx, &attr);
            pthread_mutexattr_destroy(&attr);
#endif
            g_mutexes[i].recursive = true;
            g_mutexes[i].in_use    = true;
            *slot_val = BBIOS_MUTEX_HANDLE_BASE + (uint64_t)i;
            table_unlock();
            return &g_mutexes[i];
        }
    }
    table_unlock();
    return NULL;
}

uint64_t bbios_thunk_scePthreadMutexattrInit(
    uint64_t attr_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (attr_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(uint64_t *)(uintptr_t)attr_ptr = 1ULL; /* Default normal/adaptive attr marker */
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadMutexattrDestroy(
    uint64_t attr_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (attr_ptr != 0) *(uint64_t *)(uintptr_t)attr_ptr = 0ULL;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadMutexattrSettype(
    uint64_t attr_ptr, uint64_t mtype, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (attr_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(uint64_t *)(uintptr_t)attr_ptr = (mtype & 0xFFULL) | 0x100ULL;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadMutexInit(
    uint64_t mutex_ptr, uint64_t attr_ptr, uint64_t name_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)name_ptr; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (mutex_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;

    bool want_recursive = true;
    if (attr_ptr != 0) {
        uint64_t attr_val = *(const uint64_t *)(uintptr_t)attr_ptr;
        if ((attr_val & 0x100ULL) != 0) {
            /* Orbis SCE_PTHREAD_MUTEX_RECURSIVE == 2 */
            want_recursive = ((attr_val & 0xFFULL) == 2ULL);
        }
    }

    table_lock();
    for (int i = 0; i < BBIOS_MAX_SYNC_OBJECTS; ++i) {
        if (!g_mutexes[i].in_use) {
#if defined(_WIN32)
            InitializeCriticalSection(&g_mutexes[i].cs);
#else
            pthread_mutexattr_t mattr;
            pthread_mutexattr_init(&mattr);
            if (want_recursive) {
                pthread_mutexattr_settype(&mattr, PTHREAD_MUTEX_RECURSIVE);
            }
            pthread_mutex_init(&g_mutexes[i].mtx, &mattr);
            pthread_mutexattr_destroy(&mattr);
#endif
            g_mutexes[i].recursive = want_recursive;
            g_mutexes[i].in_use    = true;
            *(uint64_t *)(uintptr_t)mutex_ptr = BBIOS_MUTEX_HANDLE_BASE + (uint64_t)i;
            table_unlock();
            return BBIOS_ORBIS_OK;
        }
    }
    table_unlock();
    return BBIOS_ORBIS_ERROR_ENOMEM;
}

uint64_t bbios_thunk_scePthreadMutexDestroy(
    uint64_t mutex_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (mutex_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    table_lock();
    uint64_t h = *(uint64_t *)(uintptr_t)mutex_ptr;
    if (h >= BBIOS_MUTEX_HANDLE_BASE && (h - BBIOS_MUTEX_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS) {
        bbios_mutex_entry_t *m = &g_mutexes[h - BBIOS_MUTEX_HANDLE_BASE];
        if (m->in_use) {
#if defined(_WIN32)
            DeleteCriticalSection(&m->cs);
#else
            pthread_mutex_destroy(&m->mtx);
#endif
            m->in_use = false;
        }
    }
    *(uint64_t *)(uintptr_t)mutex_ptr = 0;
    table_unlock();
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadMutexLock(
    uint64_t mutex_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_mutex_entry_t *m = get_or_lazy_init_mutex(mutex_ptr);
    if (!m) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    EnterCriticalSection(&m->cs);
#else
    pthread_mutex_lock(&m->mtx);
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadMutexTrylock(
    uint64_t mutex_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_mutex_entry_t *m = get_or_lazy_init_mutex(mutex_ptr);
    if (!m) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    return TryEnterCriticalSection(&m->cs) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_EBUSY;
#else
    return (pthread_mutex_trylock(&m->mtx) == 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_EBUSY;
#endif
}

uint64_t bbios_thunk_scePthreadMutexUnlock(
    uint64_t mutex_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_mutex_entry_t *m = get_or_lazy_init_mutex(mutex_ptr);
    if (!m) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    LeaveCriticalSection(&m->cs);
#else
    pthread_mutex_unlock(&m->mtx);
#endif
    return BBIOS_ORBIS_OK;
}

static bbios_cond_entry_t *get_or_lazy_init_cond(uint64_t cond_ptr) {
    if (cond_ptr == 0) return NULL;
    uint64_t *slot_val = (uint64_t *)(uintptr_t)cond_ptr;
    uint64_t h = *slot_val;
    if (h >= BBIOS_COND_HANDLE_BASE && (h - BBIOS_COND_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS) {
        bbios_cond_entry_t *c = &g_conds[h - BBIOS_COND_HANDLE_BASE];
        if (c->in_use) return c;
    }

    table_lock();
    h = *slot_val;
    if (h >= BBIOS_COND_HANDLE_BASE && (h - BBIOS_COND_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS &&
        g_conds[h - BBIOS_COND_HANDLE_BASE].in_use) {
        table_unlock();
        return &g_conds[h - BBIOS_COND_HANDLE_BASE];
    }
    for (int i = 0; i < BBIOS_MAX_SYNC_OBJECTS; ++i) {
        if (!g_conds[i].in_use) {
#if defined(_WIN32)
            InitializeConditionVariable(&g_conds[i].cv);
#else
            pthread_cond_init(&g_conds[i].cv, NULL);
#endif
            g_conds[i].in_use = true;
            *slot_val = BBIOS_COND_HANDLE_BASE + (uint64_t)i;
            table_unlock();
            return &g_conds[i];
        }
    }
    table_unlock();
    return NULL;
}

uint64_t bbios_thunk_scePthreadCondInit(
    uint64_t cond_ptr, uint64_t attr_ptr, uint64_t name_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)name_ptr; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (cond_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(uint64_t *)(uintptr_t)cond_ptr = 0;
    return get_or_lazy_init_cond(cond_ptr) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ENOMEM;
}

uint64_t bbios_thunk_scePthreadCondDestroy(
    uint64_t cond_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (cond_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    table_lock();
    uint64_t h = *(uint64_t *)(uintptr_t)cond_ptr;
    if (h >= BBIOS_COND_HANDLE_BASE && (h - BBIOS_COND_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS) {
        bbios_cond_entry_t *c = &g_conds[h - BBIOS_COND_HANDLE_BASE];
        if (c->in_use) {
#if !defined(_WIN32)
            pthread_cond_destroy(&c->cv);
#endif
            c->in_use = false;
        }
    }
    *(uint64_t *)(uintptr_t)cond_ptr = 0;
    table_unlock();
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadCondWait(
    uint64_t cond_ptr, uint64_t mutex_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_cond_entry_t  *c = get_or_lazy_init_cond(cond_ptr);
    bbios_mutex_entry_t *m = get_or_lazy_init_mutex(mutex_ptr);
    if (!c || !m) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    return SleepConditionVariableCS(&c->cv, &m->cs, INFINITE) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_EINVAL;
#else
    return (pthread_cond_wait(&c->cv, &m->mtx) == 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_EINVAL;
#endif
}

uint64_t bbios_thunk_scePthreadCondTimedwait(
    uint64_t cond_ptr, uint64_t mutex_ptr, uint64_t usec,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_cond_entry_t  *c = get_or_lazy_init_cond(cond_ptr);
    bbios_mutex_entry_t *m = get_or_lazy_init_mutex(mutex_ptr);
    if (!c || !m) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    DWORD ms = (DWORD)((usec + 999ULL) / 1000ULL);
    if (SleepConditionVariableCS(&c->cv, &m->cs, ms)) {
        return BBIOS_ORBIS_OK;
    }
    return (GetLastError() == ERROR_TIMEOUT) ? BBIOS_ORBIS_ERROR_ETIMEDOUT : BBIOS_ORBIS_ERROR_EINVAL;
#elif defined(__APPLE__)
    struct timespec rel;
    rel.tv_sec  = (time_t)(usec / 1000000ULL);
    rel.tv_nsec = (long)(usec % 1000000ULL) * 1000L;
    int rc = pthread_cond_timedwait_relative_np(&c->cv, &m->mtx, &rel);
    return (rc == 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ETIMEDOUT;
#else
    struct timespec abs_ts;
    clock_gettime(CLOCK_REALTIME, &abs_ts);
    abs_ts.tv_sec  += (time_t)(usec / 1000000ULL);
    abs_ts.tv_nsec += (long)(usec % 1000000ULL) * 1000L;
    if (abs_ts.tv_nsec >= 1000000000L) {
        abs_ts.tv_sec  += 1;
        abs_ts.tv_nsec -= 1000000000L;
    }
    int rc = pthread_cond_timedwait(&c->cv, &m->mtx, &abs_ts);
    return (rc == 0) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ETIMEDOUT;
#endif
}

uint64_t bbios_thunk_posix_pthread_cond_timedwait(
    uint64_t cond_ptr, uint64_t mutex_ptr, uint64_t abstime_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (abstime_ptr == 0) {
        return (BBIOS_ORBIS_ERROR_EINVAL & 0xFFFFULL);
    }

    const int64_t *ts_raw = (const int64_t *)(uintptr_t)abstime_ptr;
    int64_t abs_sec  = ts_raw[0];
    int64_t abs_nsec = ts_raw[1];
    if (abs_sec < 0 || abs_nsec < 0 || abs_nsec >= 1000000000LL) {
        return (BBIOS_ORBIS_ERROR_EINVAL & 0xFFFFULL);
    }

    bbios_cond_entry_t  *c = get_or_lazy_init_cond(cond_ptr);
    bbios_mutex_entry_t *m = get_or_lazy_init_mutex(mutex_ptr);
    if (!c || !m) {
        return (BBIOS_ORBIS_ERROR_EINVAL & 0xFFFFULL);
    }

#if defined(_WIN32)
    struct timespec now = {0};
    timespec_get(&now, TIME_UTC);
    int64_t delta_sec  = abs_sec - (int64_t)now.tv_sec;
    int64_t delta_nsec = abs_nsec - (int64_t)now.tv_nsec;
    if (delta_nsec < 0) {
        delta_sec  -= 1;
        delta_nsec += 1000000000LL;
    }
    if (delta_sec < 0 || (delta_sec == 0 && delta_nsec <= 0)) {
        return (BBIOS_ORBIS_ERROR_ETIMEDOUT & 0xFFFFULL);
    }
    DWORD wait_ms;
    if (delta_sec > 4000000LL) {
        wait_ms = INFINITE;
    } else {
        uint64_t total_ms = (uint64_t)delta_sec * 1000ULL +
                            ((uint64_t)delta_nsec + 999999ULL) / 1000000ULL;
        wait_ms = (total_ms >= (uint64_t)INFINITE) ? (INFINITE - 1U) : (DWORD)total_ms;
    }
    if (SleepConditionVariableCS(&c->cv, &m->cs, wait_ms)) {
        return BBIOS_ORBIS_OK;
    }
    return (GetLastError() == ERROR_TIMEOUT)
        ? (BBIOS_ORBIS_ERROR_ETIMEDOUT & 0xFFFFULL)
        : (BBIOS_ORBIS_ERROR_EINVAL & 0xFFFFULL);
#else
    struct timespec now = {0};
    clock_gettime(CLOCK_REALTIME, &now);
    if (abs_sec < (int64_t)now.tv_sec ||
        (abs_sec == (int64_t)now.tv_sec && abs_nsec <= (int64_t)now.tv_nsec)) {
        return (BBIOS_ORBIS_ERROR_ETIMEDOUT & 0xFFFFULL);
    }
    struct timespec abs_ts;
    abs_ts.tv_sec  = (time_t)abs_sec;
    abs_ts.tv_nsec = (long)abs_nsec;
    int rc = pthread_cond_timedwait(&c->cv, &m->mtx, &abs_ts);
    if (rc == 0) {
        return BBIOS_ORBIS_OK;
    }
    return (rc == EINVAL)
        ? (BBIOS_ORBIS_ERROR_EINVAL & 0xFFFFULL)
        : (BBIOS_ORBIS_ERROR_ETIMEDOUT & 0xFFFFULL);
#endif
}

uint64_t bbios_thunk_scePthreadCondSignal(
    uint64_t cond_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_cond_entry_t *c = get_or_lazy_init_cond(cond_ptr);
    if (!c) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    WakeConditionVariable(&c->cv);
#else
    pthread_cond_signal(&c->cv);
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadCondBroadcast(
    uint64_t cond_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_cond_entry_t *c = get_or_lazy_init_cond(cond_ptr);
    if (!c) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    WakeAllConditionVariable(&c->cv);
#else
    pthread_cond_broadcast(&c->cv);
#endif
    return BBIOS_ORBIS_OK;
}

static bbios_rwlock_entry_t *get_or_lazy_init_rwlock(uint64_t rw_ptr) {
    if (rw_ptr == 0) return NULL;
    uint64_t *slot_val = (uint64_t *)(uintptr_t)rw_ptr;
    uint64_t h = *slot_val;
    if (h >= BBIOS_RWLOCK_HANDLE_BASE && (h - BBIOS_RWLOCK_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS) {
        bbios_rwlock_entry_t *rw = &g_rwlocks[h - BBIOS_RWLOCK_HANDLE_BASE];
        if (rw->in_use) return rw;
    }

    table_lock();
    h = *slot_val;
    if (h >= BBIOS_RWLOCK_HANDLE_BASE && (h - BBIOS_RWLOCK_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS &&
        g_rwlocks[h - BBIOS_RWLOCK_HANDLE_BASE].in_use) {
        table_unlock();
        return &g_rwlocks[h - BBIOS_RWLOCK_HANDLE_BASE];
    }
    for (int i = 0; i < BBIOS_MAX_SYNC_OBJECTS; ++i) {
        if (!g_rwlocks[i].in_use) {
#if defined(_WIN32)
            InitializeSRWLock(&g_rwlocks[i].srw);
            InitializeCriticalSection(&g_rwlocks[i].state_lock);
#else
            pthread_rwlock_init(&g_rwlocks[i].rw, NULL);
#endif
            g_rwlocks[i].state  = 0;
            g_rwlocks[i].in_use = true;
            *slot_val = BBIOS_RWLOCK_HANDLE_BASE + (uint64_t)i;
            table_unlock();
            return &g_rwlocks[i];
        }
    }
    table_unlock();
    return NULL;
}

uint64_t bbios_thunk_scePthreadRwlockInit(
    uint64_t rw_ptr, uint64_t attr_ptr, uint64_t name_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)name_ptr; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (rw_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(uint64_t *)(uintptr_t)rw_ptr = 0;
    return get_or_lazy_init_rwlock(rw_ptr) ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_ENOMEM;
}

uint64_t bbios_thunk_scePthreadRwlockDestroy(
    uint64_t rw_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (rw_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    table_lock();
    uint64_t h = *(uint64_t *)(uintptr_t)rw_ptr;
    if (h >= BBIOS_RWLOCK_HANDLE_BASE && (h - BBIOS_RWLOCK_HANDLE_BASE) < BBIOS_MAX_SYNC_OBJECTS) {
        bbios_rwlock_entry_t *rw = &g_rwlocks[h - BBIOS_RWLOCK_HANDLE_BASE];
        if (rw->in_use) {
#if defined(_WIN32)
            DeleteCriticalSection(&rw->state_lock);
#else
            pthread_rwlock_destroy(&rw->rw);
#endif
            rw->in_use = false;
        }
    }
    *(uint64_t *)(uintptr_t)rw_ptr = 0;
    table_unlock();
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadRwlockRdlock(
    uint64_t rw_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_rwlock_entry_t *rw = get_or_lazy_init_rwlock(rw_ptr);
    if (!rw) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    AcquireSRWLockShared(&rw->srw);
    EnterCriticalSection(&rw->state_lock);
    rw->state++;
    LeaveCriticalSection(&rw->state_lock);
#else
    pthread_rwlock_rdlock(&rw->rw);
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadRwlockWrlock(
    uint64_t rw_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_rwlock_entry_t *rw = get_or_lazy_init_rwlock(rw_ptr);
    if (!rw) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    AcquireSRWLockExclusive(&rw->srw);
    EnterCriticalSection(&rw->state_lock);
    rw->state = -1;
    LeaveCriticalSection(&rw->state_lock);
#else
    pthread_rwlock_wrlock(&rw->rw);
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadRwlockUnlock(
    uint64_t rw_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_rwlock_entry_t *rw = get_or_lazy_init_rwlock(rw_ptr);
    if (!rw) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    EnterCriticalSection(&rw->state_lock);
    bool was_writer = (rw->state < 0);
    if (was_writer) rw->state = 0;
    else if (rw->state > 0) rw->state--;
    LeaveCriticalSection(&rw->state_lock);
    if (was_writer) ReleaseSRWLockExclusive(&rw->srw);
    else ReleaseSRWLockShared(&rw->srw);
#else
    pthread_rwlock_unlock(&rw->rw);
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelUsleep(
    uint64_t microseconds, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
#if defined(_WIN32)
    DWORD ms = (DWORD)((microseconds + 999ULL) / 1000ULL);
    Sleep(ms);
#else
    struct timespec req;
    req.tv_sec  = (time_t)(microseconds / 1000000ULL);
    req.tv_nsec = (long)(microseconds % 1000000ULL) * 1000L;
    nanosleep(&req, NULL);
#endif
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelNanosleep(
    uint64_t rqtp_ptr, uint64_t rmtp_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (rqtp_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    const int64_t *rq = (const int64_t *)(uintptr_t)rqtp_ptr;
    int64_t sec  = rq[0];
    int64_t nsec = rq[1];
    if (sec < 0 || nsec < 0) return BBIOS_ORBIS_ERROR_EINVAL;

#if defined(_WIN32)
    uint64_t total_ns = (uint64_t)sec * 1000000000ULL + (uint64_t)nsec;
    Sleep((DWORD)((total_ns + 999999ULL) / 1000000ULL));
    if (rmtp_ptr != 0) {
        int64_t *rm = (int64_t *)(uintptr_t)rmtp_ptr;
        rm[0] = 0;
        rm[1] = 0;
    }
#else
    struct timespec req = { (time_t)sec, (long)nsec };
    struct timespec rem = { 0, 0 };
    nanosleep(&req, &rem);
    if (rmtp_ptr != 0) {
        int64_t *rm = (int64_t *)(uintptr_t)rmtp_ptr;
        rm[0] = (int64_t)rem.tv_sec;
        rm[1] = (int64_t)rem.tv_nsec;
    }
#endif
    return BBIOS_ORBIS_OK;
}

/* =========================================================================
 * 3. Orbis scePthreadCreate (Per-Thread 0x750-Byte TLS + W^X Guest Stack)
 * ========================================================================= */

#if defined(_WIN32)
static unsigned __stdcall guest_thread_bootstrap_win32(void *arg) {
    bbios_guest_thread_t *gt = (bbios_guest_thread_t *)arg;
    t_current_guest_thread_handle = gt->handle;
    bbios_guest_thread_runner_fn_t runner = bbios_hle_get_guest_thread_runner();
    if (runner) {
        runner(&gt->ctx);
    }
    gt->exit_value = gt->ctx.rax;
    table_lock();
    gt->finished = true;
    if (gt->detached) {
        void    *stack_base = gt->guest_stack_base;
        size_t   stack_size = gt->guest_stack_size;
        uint64_t tls_base   = gt->tls_fs_base;
        HANDLE   os_h       = gt->os_thread;
        gt->guest_stack_base = NULL;
        gt->guest_stack_size = 0;
        gt->tls_fs_base      = 0;
        gt->os_thread        = NULL;
        gt->in_use           = false;
        table_unlock();
        if (stack_base) bbios_unmap_memory(stack_base, stack_size);
        if (tls_base) bbios_free_guest_tls_block(tls_base);
        if (os_h) CloseHandle(os_h);
        return 0;
    }
    table_unlock();
    return 0;
}
#else
static void *guest_thread_bootstrap_posix(void *arg) {
    bbios_guest_thread_t *gt = (bbios_guest_thread_t *)arg;
    t_current_guest_thread_handle = gt->handle;
#if defined(__APPLE__)
    if (gt->name[0] != '\0') {
        pthread_setname_np(gt->name);
    }
#endif
    bbios_guest_thread_runner_fn_t runner = bbios_hle_get_guest_thread_runner();
    if (runner) {
        runner(&gt->ctx);
    }
    gt->exit_value = gt->ctx.rax;
    table_lock();
    gt->finished = true;
    if (gt->detached) {
        void    *stack_base = gt->guest_stack_base;
        size_t   stack_size = gt->guest_stack_size;
        uint64_t tls_base   = gt->tls_fs_base;
        gt->guest_stack_base = NULL;
        gt->guest_stack_size = 0;
        gt->tls_fs_base      = 0;
        gt->in_use           = false;
        table_unlock();
        if (stack_base) bbios_unmap_memory(stack_base, stack_size);
        if (tls_base) bbios_free_guest_tls_block(tls_base);
        return NULL;
    }
    table_unlock();
    return NULL;
}
#endif

uint64_t bbios_thunk_scePthreadCreate(
    uint64_t out_thread_ptr,
    uint64_t attr_ptr,
    uint64_t start_routine_rip,
    uint64_t arg_rdi,
    uint64_t name_ptr,
    uint64_t r9,
    bbios_x64_context_t *parent_ctx
) {
    (void)attr_ptr; (void)r9;
    if (out_thread_ptr == 0 || start_routine_rip == 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    /* Allocate dedicated 0x750-byte PS4 System V TLS block with fs:0 self-pointer */
    uint64_t tls_base = bbios_allocate_guest_tls_block();
    if (tls_base == 0) {
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    /* Allocate dedicated 16 KiB-aligned W^X-safe guest stack (READ | WRITE, zero EXEC) */
    void *stack_mem = bbios_map_flexible_memory(
        NULL,
        (size_t)BBIOS_GUEST_THREAD_STACK_BYTES,
        BBIOS_PROT_READ | BBIOS_PROT_WRITE
    );
    if (!stack_mem) {
        bbios_free_guest_tls_block(tls_base);
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    table_lock();
    int slot = -1;
    /* Slot zero is reserved for the main guest thread's handle. */
    for (int i = 1; i < BBIOS_MAX_GUEST_THREADS; ++i) {
        if (!g_threads[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        table_unlock();
        bbios_unmap_memory(stack_mem, (size_t)BBIOS_GUEST_THREAD_STACK_BYTES);
        bbios_free_guest_tls_block(tls_base);
        return BBIOS_ORBIS_ERROR_EAGAIN;
    }

    bbios_guest_thread_t *gt = &g_threads[slot];
    memset(gt, 0, sizeof(*gt));
    gt->in_use           = true;
    gt->handle           = BBIOS_THREAD_HANDLE_BASE + (uint64_t)slot;
    gt->tls_fs_base      = tls_base;
    gt->guest_stack_base = stack_mem;
    gt->guest_stack_size = (size_t)BBIOS_GUEST_THREAD_STACK_BYTES;

    if (name_ptr != 0) {
        snprintf(gt->name, sizeof(gt->name), "%s", (const char *)(uintptr_t)name_ptr);
    } else {
        snprintf(gt->name, sizeof(gt->name), "bb_guest_%d", slot);
    }

    /* System V AMD64 ABI stack alignment: RSP = 16n - 8 on entry (8-byte return RIP pushed) */
    uint64_t stack_top = (uint64_t)(uintptr_t)stack_mem + BBIOS_GUEST_THREAD_STACK_BYTES - 16ULL;
    uint64_t *ret_slot = (uint64_t *)(uintptr_t)(stack_top - 8ULL);
    *ret_slot = 0ULL; /* Returning from thread entry cleanly terminates guest loop (RIP == 0) */

    gt->ctx.rdi              = arg_rdi;
    gt->ctx.rsp              = stack_top - 8ULL;
    gt->ctx.rbp              = stack_top;
    gt->ctx.rip              = start_routine_rip;
    gt->ctx.fs_base          = tls_base;
    gt->ctx.mxcsr            = 0x9FC0U; /* DAZ + FTZ matching windows-v1.9.8.6 GCN FP semantics */
    gt->ctx.guest_image_base = parent_ctx ? parent_ctx->guest_image_base : NULL;

    *(uint64_t *)(uintptr_t)out_thread_ptr = gt->handle;

#if defined(_WIN32)
    uintptr_t th = _beginthreadex(NULL, 0, guest_thread_bootstrap_win32, gt, 0, NULL);
    if (th == 0) {
        gt->in_use = false;
        table_unlock();
        bbios_unmap_memory(stack_mem, (size_t)BBIOS_GUEST_THREAD_STACK_BYTES);
        bbios_free_guest_tls_block(tls_base);
        return BBIOS_ORBIS_ERROR_EAGAIN;
    }
    gt->os_thread = (HANDLE)th;
#else
    pthread_attr_t pattr;
    pthread_attr_init(&pattr);
    pthread_attr_setstacksize(&pattr, 4U * 1024U * 1024U);
    int pc_rc = pthread_create(&gt->os_thread, &pattr, guest_thread_bootstrap_posix, gt);
    pthread_attr_destroy(&pattr);
    if (pc_rc != 0) {
        gt->in_use = false;
        table_unlock();
        bbios_unmap_memory(stack_mem, (size_t)BBIOS_GUEST_THREAD_STACK_BYTES);
        bbios_free_guest_tls_block(tls_base);
        return BBIOS_ORBIS_ERROR_EAGAIN;
    }
#endif

    table_unlock();
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadJoin(
    uint64_t thread_handle, uint64_t out_val_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (thread_handle < BBIOS_THREAD_HANDLE_BASE) return BBIOS_ORBIS_ERROR_ESRCH;
    uint64_t idx = thread_handle - BBIOS_THREAD_HANDLE_BASE;
    if (idx >= BBIOS_MAX_GUEST_THREADS) {
        return BBIOS_ORBIS_ERROR_ESRCH;
    }

    table_lock();
    bbios_guest_thread_t *gt = &g_threads[idx];
    if (!gt->in_use || gt->detached) {
        table_unlock();
        return BBIOS_ORBIS_ERROR_ESRCH;
    }
#if defined(_WIN32)
    HANDLE os_th = gt->os_thread;
#else
    pthread_t os_th = gt->os_thread;
#endif
    table_unlock();

#if defined(_WIN32)
    WaitForSingleObject(os_th, INFINITE);
    CloseHandle(os_th);
#else
    pthread_join(os_th, NULL);
#endif

    table_lock();
    uint64_t exit_val   = gt->exit_value;
    void    *stack_base = gt->guest_stack_base;
    size_t   stack_size = gt->guest_stack_size;
    uint64_t tls_base   = gt->tls_fs_base;
    gt->guest_stack_base = NULL;
    gt->guest_stack_size = 0;
    gt->tls_fs_base      = 0;
#if defined(_WIN32)
    gt->os_thread        = NULL;
#endif
    gt->in_use           = false;
    table_unlock();

    if (out_val_ptr != 0) {
        *(uint64_t *)(uintptr_t)out_val_ptr = exit_val;
    }
    if (stack_base) {
        bbios_unmap_memory(stack_base, stack_size);
    }
    if (tls_base) {
        bbios_free_guest_tls_block(tls_base);
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadDetach(
    uint64_t thread_handle, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (thread_handle < BBIOS_THREAD_HANDLE_BASE) return BBIOS_ORBIS_ERROR_ESRCH;
    uint64_t idx = thread_handle - BBIOS_THREAD_HANDLE_BASE;
    if (idx >= BBIOS_MAX_GUEST_THREADS) {
        return BBIOS_ORBIS_ERROR_ESRCH;
    }

    table_lock();
    bbios_guest_thread_t *gt = &g_threads[idx];
    if (!gt->in_use) {
        table_unlock();
        return BBIOS_ORBIS_ERROR_ESRCH;
    }
    if (gt->detached) {
        table_unlock();
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    gt->detached = true;
#if !defined(_WIN32)
    pthread_detach(gt->os_thread);
#endif
    if (gt->finished) {
        void    *stack_base = gt->guest_stack_base;
        size_t   stack_size = gt->guest_stack_size;
        uint64_t tls_base   = gt->tls_fs_base;
#if defined(_WIN32)
        HANDLE   os_h       = gt->os_thread;
        gt->os_thread       = NULL;
#endif
        gt->guest_stack_base = NULL;
        gt->guest_stack_size = 0;
        gt->tls_fs_base      = 0;
        gt->in_use           = false;
        table_unlock();
        if (stack_base) bbios_unmap_memory(stack_base, stack_size);
        if (tls_base) bbios_free_guest_tls_block(tls_base);
#if defined(_WIN32)
        if (os_h) CloseHandle(os_h);
#endif
        return BBIOS_ORBIS_OK;
    }
    table_unlock();
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_scePthreadSelf(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return t_current_guest_thread_handle;
}

uint64_t bbios_thunk_scePthreadExit(
    uint64_t exit_val, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) {
        ctx->rax = exit_val;
        ctx->rip = 0ULL;
    }
    return exit_val;
}

static uint64_t hle_posix_pthread_create(
    uint64_t out_thread_ptr, uint64_t attr_ptr, uint64_t start_routine_rip,
    uint64_t arg_rdi, uint64_t r8, uint64_t r9, bbios_x64_context_t *parent_ctx
) {
    (void)r8;
    uint64_t rc = bbios_thunk_scePthreadCreate(out_thread_ptr, attr_ptr, start_routine_rip, arg_rdi, 0ULL, r9, parent_ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : (rc & 0xFFFFULL);
}

static uint64_t hle_posix_pthread_create_name_np(
    uint64_t out_thread_ptr, uint64_t attr_ptr, uint64_t start_routine_rip,
    uint64_t arg_rdi, uint64_t name_ptr, uint64_t r9, bbios_x64_context_t *parent_ctx
) {
    uint64_t rc = bbios_thunk_scePthreadCreate(out_thread_ptr, attr_ptr, start_routine_rip, arg_rdi, name_ptr, r9, parent_ctx);
    return (rc == BBIOS_ORBIS_OK) ? 0ULL : (rc & 0xFFFFULL);
}

static uint64_t hle_posix_sleep(
    uint64_t seconds, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)bbios_thunk_sceKernelUsleep((uint32_t)seconds * 1000000ULL, rsi, rdx, rcx, r8, r9, ctx);
    return 0ULL;
}

static uint64_t hle_scePthreadEqual(
    uint64_t a, uint64_t b, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (a == b) ? 1ULL : 0ULL;
}

static uint64_t hle_scePthreadKeyCreate(
    uint64_t out_key_ptr, uint64_t dtor_rip, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)dtor_rip; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_key_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    table_lock();
    for (uint32_t i = 0; i < BBIOS_MAX_PTHREAD_KEYS; ++i) {
        if (!g_pthread_keys_used[i]) {
            g_pthread_keys_used[i] = true;
            *(uint32_t *)(uintptr_t)out_key_ptr = i + 1U;
            table_unlock();
            return BBIOS_ORBIS_OK;
        }
    }
    table_unlock();
    return BBIOS_ORBIS_ERROR_ENOMEM;
}

static uint64_t hle_scePthreadKeyDelete(
    uint64_t key, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    uint32_t k = (uint32_t)key;
    if (k == 0 || k > BBIOS_MAX_PTHREAD_KEYS) return BBIOS_ORBIS_ERROR_EINVAL;
    table_lock();
    g_pthread_keys_used[k - 1U] = false;
    table_unlock();
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_scePthreadSetspecific(
    uint64_t key, uint64_t val, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    uint32_t k = (uint32_t)key;
    if (k == 0 || k > BBIOS_MAX_PTHREAD_KEYS || !g_pthread_keys_used[k - 1U]) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    t_pthread_key_values[k - 1U] = val;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_scePthreadGetspecific(
    uint64_t key, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    uint32_t k = (uint32_t)key;
    if (k == 0 || k > BBIOS_MAX_PTHREAD_KEYS || !g_pthread_keys_used[k - 1U]) {
        return 0ULL;
    }
    return t_pthread_key_values[k - 1U];
}

static uint64_t hle_scePthreadOnce(
    uint64_t once_ptr, uint64_t init_rip, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (once_ptr == 0 || init_rip == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    int32_t *state = (int32_t *)(uintptr_t)once_ptr;

    table_lock();
#if !defined(_WIN32)
    if (!g_once_cv_ready) {
        pthread_cond_init(&g_once_cv, NULL);
        g_once_cv_ready = true;
    }
#endif
    while (*state == 1) {
#if defined(_WIN32)
        SleepConditionVariableCS(&g_once_cv, &g_table_lock, INFINITE);
#else
        pthread_cond_wait(&g_once_cv, &g_table_lock);
#endif
    }
    if (*state == 2) {
        table_unlock();
        return BBIOS_ORBIS_OK;
    }
    *state = 1;
    table_unlock();

    bbios_guest_thread_runner_fn_t runner = bbios_hle_get_guest_thread_runner();
    if (ctx && runner && ctx->rsp >= 512ULL) {
        bbios_x64_context_t sub = *ctx;
        uint64_t ret_slot = ((ctx->rsp - 256ULL) & ~15ULL) - 8ULL;
        *(uint64_t *)(uintptr_t)ret_slot = 0ULL;
        sub.rsp = ret_slot;
        sub.rip = init_rip;
        sub.trap_reason = 0U;
        runner(&sub);
    }

    table_lock();
    *state = 2;
#if defined(_WIN32)
    WakeAllConditionVariable(&g_once_cv);
#else
    pthread_cond_broadcast(&g_once_cv);
#endif
    table_unlock();
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_scePthreadYield(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
#if defined(_WIN32)
#if defined(WINBASEAPI)
    SwitchToThread();
#else
    Sleep(0);
#endif
#elif defined(BBIOS_HAS_SCHED_YIELD)
    sched_yield();
#else
    struct timespec ts = { 0, 0 };
    nanosleep(&ts, NULL);
#endif
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_pthread_attr_noop(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_pthread_getprio_stub(
    uint64_t thread_h, uint64_t out_prio_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)thread_h; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_prio_ptr != 0) *(int32_t *)(uintptr_t)out_prio_ptr = 700;
    return BBIOS_ORBIS_OK;
}

void bbios_register_darwin_sync_nids(void) {
    /* Orbis SceKernelEqueue -> Darwin kqueue / EVFILT_USER */
    bbios_hle_register_nid("libkernel", "D0OdFMjp46I", "sceKernelCreateEqueue", bbios_thunk_sceKernelCreateEqueue);
    bbios_hle_register_nid("libkernel", "jpFjmgAC5AE", "sceKernelDeleteEqueue", bbios_thunk_sceKernelDeleteEqueue);
    bbios_hle_register_nid("libkernel", "fzyMKs9kim0", "sceKernelWaitEqueue", bbios_thunk_sceKernelWaitEqueue);
    bbios_hle_register_nid("libkernel", "4R6-OvI2cEA", "sceKernelAddUserEvent", bbios_thunk_sceKernelAddUserEvent);
    bbios_hle_register_nid("libkernel", "F6e0kwo4cnk", "sceKernelTriggerUserEvent", bbios_thunk_sceKernelTriggerUserEvent);
    bbios_hle_register_nid("libkernel", "LJDwdSNTnDg", "sceKernelDeleteUserEvent", bbios_thunk_sceKernelDeleteUserEvent);

    /* Orbis scePthread* & Sleep */
    bbios_hle_register_nid("libkernel", "6UgtwV+0zb4", "scePthreadCreate", bbios_thunk_scePthreadCreate);
    bbios_hle_register_nid("libkernel", "onNY9Byn-W8", "scePthreadJoin", bbios_thunk_scePthreadJoin);
    bbios_hle_register_nid("libkernel", "4qGrR6eoP9Y", "scePthreadDetach", bbios_thunk_scePthreadDetach);
    bbios_hle_register_nid("libkernel", "aI+OeCz8xrQ", "scePthreadSelf", bbios_thunk_scePthreadSelf);
    bbios_hle_register_nid("libkernel", "3kg7rT0NQIs", "scePthreadExit", bbios_thunk_scePthreadExit);

    bbios_hle_register_nid("libkernel", "nsYoNRywwNg", "scePthreadAttrInit", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "62KCwEMmzcM", "scePthreadAttrDestroy", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "UTXzJbWhhTE", "scePthreadAttrSetstacksize", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "-Wreprtu0Qs", "scePthreadAttrSetdetachstate", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "4+h9EzwKF4I", "scePthreadAttrSetschedpolicy", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "DzES9hQF4f4", "scePthreadAttrSetschedparam", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "3qxgM4ezETA", "scePthreadAttrSetaffinity", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "bt3CTBKmGyI", "scePthreadSetaffinity", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "1tKyG7RlMJo", "scePthreadGetprio", hle_pthread_getprio_stub);
    bbios_hle_register_nid("libkernel", "W0Hpm2X0uPE", "scePthreadSetprio", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "T72hz6ffq08", "scePthreadYield", hle_scePthreadYield);
    bbios_hle_register_nid("libkernel", "GBUY7ywdULE", "scePthreadRename", hle_pthread_attr_noop);

    bbios_hle_register_nid("libkernel", "F8bUHwAG284", "scePthreadMutexattrInit", bbios_thunk_scePthreadMutexattrInit);
    bbios_hle_register_nid("libkernel", "smWEktiyyG0", "scePthreadMutexattrDestroy", bbios_thunk_scePthreadMutexattrDestroy);
    bbios_hle_register_nid("libkernel", "iMp8QpE+XO4", "scePthreadMutexattrSettype", bbios_thunk_scePthreadMutexattrSettype);
    bbios_hle_register_nid("libkernel", "cmo1RIYva9o", "scePthreadMutexInit", bbios_thunk_scePthreadMutexInit);
    bbios_hle_register_nid("libkernel", "2Of0f+3mhhE", "scePthreadMutexDestroy", bbios_thunk_scePthreadMutexDestroy);
    bbios_hle_register_nid("libkernel", "9UK1vLZQft4", "scePthreadMutexLock", bbios_thunk_scePthreadMutexLock);
    bbios_hle_register_nid("libkernel", "upoVrzMHFeE", "scePthreadMutexTrylock", bbios_thunk_scePthreadMutexTrylock);
    bbios_hle_register_nid("libkernel", "tn3VlD0hG60", "scePthreadMutexUnlock", bbios_thunk_scePthreadMutexUnlock);

    bbios_hle_register_nid("libkernel", "2Tb92quprl0", "scePthreadCondInit", bbios_thunk_scePthreadCondInit);
    bbios_hle_register_nid("libkernel", "g+PZd2hiacg", "scePthreadCondDestroy", bbios_thunk_scePthreadCondDestroy);
    bbios_hle_register_nid("libkernel", "WKAXJ4XBPQ4", "scePthreadCondWait", bbios_thunk_scePthreadCondWait);
    bbios_hle_register_nid("libkernel", "BmMjYxmew1w", "scePthreadCondTimedwait", bbios_thunk_scePthreadCondTimedwait);
    bbios_hle_register_nid("libkernel", "kDh-NfxgMtE", "scePthreadCondSignal", bbios_thunk_scePthreadCondSignal);
    bbios_hle_register_nid("libkernel", "JGgj7Uvrl+A", "scePthreadCondBroadcast", bbios_thunk_scePthreadCondBroadcast);

    bbios_hle_register_nid("libkernel", "6ULAa0fq4jA", "scePthreadRwlockInit", bbios_thunk_scePthreadRwlockInit);
    bbios_hle_register_nid("libkernel", "BB+kb08Tl9A", "scePthreadRwlockDestroy", bbios_thunk_scePthreadRwlockDestroy);
    bbios_hle_register_nid("libkernel", "Ox9i0c7L5w0", "scePthreadRwlockRdlock", bbios_thunk_scePthreadRwlockRdlock);
    bbios_hle_register_nid("libkernel", "mqdNorrB+gI", "scePthreadRwlockWrlock", bbios_thunk_scePthreadRwlockWrlock);
    bbios_hle_register_nid("libkernel", "+L98PIbGttk", "scePthreadRwlockUnlock", bbios_thunk_scePthreadRwlockUnlock);

    bbios_hle_register_nid("libkernel", "1jfXLRVzisc", "sceKernelUsleep", bbios_thunk_sceKernelUsleep);
    bbios_hle_register_nid("libkernel", "QvsZxomvUHs", "sceKernelNanosleep", bbios_thunk_sceKernelNanosleep);

    /* POSIX libkernel aliases invoked directly by Bloodborne's C++ .ctors & runtime */
    bbios_hle_register_nid("libkernel", "dQHWEsJtoE4", "pthread_mutexattr_init", bbios_thunk_scePthreadMutexattrInit);
    bbios_hle_register_nid("libkernel", "mDmgMOGVUqg", "pthread_mutexattr_settype", bbios_thunk_scePthreadMutexattrSettype);
    bbios_hle_register_nid("libkernel", "HF7lK46xzjY", "pthread_mutexattr_destroy", bbios_thunk_scePthreadMutexattrDestroy);
    bbios_hle_register_nid("libkernel", "ttHNfU+qDBU", "pthread_mutex_init", bbios_thunk_scePthreadMutexInit);
    bbios_hle_register_nid("libkernel", "ltCfaGr2JGE", "pthread_mutex_destroy", bbios_thunk_scePthreadMutexDestroy);
    bbios_hle_register_nid("libkernel", "7H0iTOciTLo", "pthread_mutex_lock", bbios_thunk_scePthreadMutexLock);
    bbios_hle_register_nid("libkernel", "K-jXhbt2gn4", "pthread_mutex_trylock", bbios_thunk_scePthreadMutexTrylock);
    bbios_hle_register_nid("libkernel", "2Z+PpY6CaJg", "pthread_mutex_unlock", bbios_thunk_scePthreadMutexUnlock);

    bbios_hle_register_nid("libkernel", "0TyVk4MSLt0", "pthread_cond_init", bbios_thunk_scePthreadCondInit);
    bbios_hle_register_nid("libkernel", "RXXqi4CtF8w", "pthread_cond_destroy", bbios_thunk_scePthreadCondDestroy);
    bbios_hle_register_nid("libkernel", "Op8TBGY5KHg", "pthread_cond_wait", bbios_thunk_scePthreadCondWait);
    bbios_hle_register_nid("libkernel", "27bAgiJmOh0", "pthread_cond_timedwait", bbios_thunk_posix_pthread_cond_timedwait);
    bbios_hle_register_nid("libkernel", "2MOy+rUfuhQ", "pthread_cond_signal", bbios_thunk_scePthreadCondSignal);
    bbios_hle_register_nid("libkernel", "mkx2fVhNMsg", "pthread_cond_broadcast", bbios_thunk_scePthreadCondBroadcast);

    bbios_hle_register_nid("libkernel", "OxhIB8LB-PQ", "pthread_create", hle_posix_pthread_create);
    bbios_hle_register_nid("libkernel", "Jmi+9w9u0E4", "pthread_create_name_np", hle_posix_pthread_create_name_np);
    bbios_hle_register_nid("libkernel", "wtkt-teR1so", "pthread_attr_init", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "zHchY8ft5pk", "pthread_attr_destroy", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "E+tyo3lp5Lw", "pthread_attr_setdetachstate", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "2Q0z6rnBrTE", "pthread_attr_setstacksize", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "euKRgm0Vn2M", "pthread_attr_setschedparam", hle_pthread_attr_noop);
    bbios_hle_register_nid("libkernel", "h9CcP3J0oVM", "pthread_join", bbios_thunk_scePthreadJoin);
    bbios_hle_register_nid("libkernel", "EotR8a3ASf4", "pthread_self", bbios_thunk_scePthreadSelf);
    bbios_hle_register_nid("libkernel", "FJrT5LuUBAU", "pthread_exit", bbios_thunk_scePthreadExit);
    bbios_hle_register_nid("libkernel", "QcteRwbsnV0", "usleep", bbios_thunk_sceKernelUsleep);
    bbios_hle_register_nid("libkernel", "0wu33hunNdE", "sleep", hle_posix_sleep);
    bbios_hle_register_nid("libkernel", "yS8U2TGCe1A", "nanosleep", bbios_thunk_sceKernelNanosleep);
    bbios_hle_register_nid("libkernel", "6XG4B33N09g", "sched_yield", hle_scePthreadYield);
    bbios_hle_register_nid("libkernel", "3PtV6p3QNX4", "scePthreadEqual", hle_scePthreadEqual);
    bbios_hle_register_nid("libkernel", "14bOACANTBo", "scePthreadOnce", hle_scePthreadOnce);
    bbios_hle_register_nid("libkernel", "geDaqgH9lTg", "scePthreadKeyCreate", hle_scePthreadKeyCreate);
    bbios_hle_register_nid("libkernel", "PrdHuuDekhY", "scePthreadKeyDelete", hle_scePthreadKeyDelete);
    bbios_hle_register_nid("libkernel", "+BzXYkqYeLE", "scePthreadSetspecific", hle_scePthreadSetspecific);
    bbios_hle_register_nid("libkernel", "eoht7mQOCmo", "scePthreadGetspecific", hle_scePthreadGetspecific);
}
