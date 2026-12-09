#include "orbis_hle_internal.h"

#include <fcntl.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#else
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#endif

/*
 * Orbis libkernel HLE Implementation (iOS / Darwin APFS & Mach VM)
 *
 * - Direct & Flexible Memory allocators (5.0 GiB Direct + 1.0 GiB Flex on 12 GB iPhone Air)
 *   enforcing 16 KiB page alignment and strict Zero-JIT W^X (never PROT_EXEC).
 * - Monotonic / UTC process clocks & 1 GHz synthetic TSC.
 * - Virtual POSIX FD table routing `/app0/...` -> `<Documents>/dvdroot_ps4/...`
 *   and `/savedata0/...` -> `<Documents>/saves/CUSA03173/...`.
 */

#define BBIOS_MAX_DMEM_RANGES    512
#define BBIOS_MAX_ORBIS_FDS      512
#define BBIOS_ORBIS_FD_BASE      3

/* Orbis open() flags (FreeBSD-9 ABI) */
#define BBIOS_ORBIS_O_RDONLY     0x0000
#define BBIOS_ORBIS_O_WRONLY     0x0001
#define BBIOS_ORBIS_O_RDWR       0x0002
#define BBIOS_ORBIS_O_ACCMODE    0x0003
#define BBIOS_ORBIS_O_APPEND     0x0008
#define BBIOS_ORBIS_O_CREAT      0x0200
#define BBIOS_ORBIS_O_TRUNC      0x0400
#define BBIOS_ORBIS_O_DIRECTORY  0x00020000

/* Orbis memory protection flags */
#define BBIOS_ORBIS_PROT_CPU_READ  0x01
#define BBIOS_ORBIS_PROT_CPU_WRITE 0x02
#define BBIOS_ORBIS_PROT_GPU_READ  0x10
#define BBIOS_ORBIS_PROT_GPU_WRITE 0x20

/* Authentic 120-byte PS4 FreeBSD-9 struct stat */
#pragma pack(push, 1)
typedef struct bbios_orbis_stat {
    uint32_t st_dev;
    uint32_t st_ino;
    uint16_t st_mode;
    uint16_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t st_rdev;
    int64_t  st_atim_sec;
    int64_t  st_atim_nsec;
    int64_t  st_mtim_sec;
    int64_t  st_mtim_nsec;
    int64_t  st_ctim_sec;
    int64_t  st_ctim_nsec;
    int64_t  st_size;
    int64_t  st_blocks;
    uint32_t st_blksize;
    uint32_t st_flags;
    uint32_t st_gen;
    int32_t  st_lspare;
    int64_t  st_birthtim_sec;
    int64_t  st_birthtim_nsec;
} bbios_orbis_stat_t;
#pragma pack(pop)

_Static_assert(sizeof(bbios_orbis_stat_t) == 120, "Orbis SceKernelStat must be 120 bytes");

typedef struct bbios_dmem_range {
    bool     used;
    uint64_t start;
    uint64_t length;
    int      memory_type;
} bbios_dmem_range_t;

typedef struct bbios_fd_entry {
    bool     in_use;
    bool     is_directory;
    int      host_fd;
    char     host_path[1024];
} bbios_fd_entry_t;

static bbios_dmem_range_t g_dmem_ranges[BBIOS_MAX_DMEM_RANGES];
static bbios_fd_entry_t   g_fds[BBIOS_MAX_ORBIS_FDS];

typedef struct bbios_sema_entry {
    bool    in_use;
    int32_t count;
    int32_t max_count;
    unsigned waiters;
} bbios_sema_entry_t;

#define BBIOS_MAX_SEMAS        128
#define BBIOS_SEMA_HANDLE_BASE 0x56000000ULL
static bbios_sema_entry_t g_semas[BBIOS_MAX_SEMAS];

typedef struct bbios_guest_mapping {
    uint64_t begin;
    uint64_t end;
    uint32_t protection;
    struct bbios_guest_mapping *next;
} bbios_guest_mapping_t;

static bbios_guest_mapping_t *g_guest_mappings;

#if defined(_WIN32)
static INIT_ONCE        g_kern_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_kern_lock;
static CONDITION_VARIABLE g_sema_changed;
static LARGE_INTEGER    g_qpc_freq;
static LARGE_INTEGER    g_qpc_start;

static BOOL CALLBACK init_kern_win32(PINIT_ONCE once, PVOID p, PVOID *c) {
    (void)once; (void)p; (void)c;
    InitializeCriticalSection(&g_kern_lock);
    InitializeConditionVariable(&g_sema_changed);
    QueryPerformanceFrequency(&g_qpc_freq);
    QueryPerformanceCounter(&g_qpc_start);
    return TRUE;
}
static void kern_lock(void) {
    InitOnceExecuteOnce(&g_kern_once, init_kern_win32, NULL, NULL);
    EnterCriticalSection(&g_kern_lock);
}
static void kern_unlock(void) {
    LeaveCriticalSection(&g_kern_lock);
}
#else
static pthread_once_t   g_kern_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t  g_kern_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t   g_sema_changed;
static struct timespec  g_boot_ts;

static void init_kern_posix(void) {
    clock_gettime(CLOCK_MONOTONIC, &g_boot_ts);
    pthread_cond_init(&g_sema_changed, NULL);
}
static void kern_lock(void) {
    pthread_once(&g_kern_once, init_kern_posix);
    pthread_mutex_lock(&g_kern_lock);
}
static void kern_unlock(void) {
    pthread_mutex_unlock(&g_kern_lock);
}
#endif

static uint64_t align_up_u64(uint64_t val, uint64_t align) {
    if (align < BBIOS_ORBIS_PAGE_SIZE) {
        align = BBIOS_ORBIS_PAGE_SIZE;
    }
    return (val + (align - 1ULL)) & ~(align - 1ULL);
}

void bbios_libkernel_reset(void) {
    kern_lock();
    memset(g_dmem_ranges, 0, sizeof(g_dmem_ranges));
    memset(g_semas, 0, sizeof(g_semas));
    while (g_guest_mappings) {
        bbios_guest_mapping_t *mapping = g_guest_mappings;
        g_guest_mappings = mapping->next;
        free(mapping);
    }
    for (int i = 0; i < BBIOS_MAX_ORBIS_FDS; ++i) {
        if (g_fds[i].in_use) {
            if (g_fds[i].host_fd >= 0) {
#if defined(_WIN32)
                _close(g_fds[i].host_fd);
#else
                close(g_fds[i].host_fd);
#endif
            }
            g_fds[i].in_use = false;
        }
    }
    kern_unlock();
}

/* =========================================================================
 * 1. Direct & Flexible Memory Management (12 GB iPhone Air Unthrottled Pool)
 * ========================================================================= */

uint64_t bbios_thunk_sceKernelGetDirectMemorySize(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_memory_stats_t st;
    memset(&st, 0, sizeof(st));
    bbios_memory_get_stats(&st);
    if (st.direct_reserved_bytes == 0) {
        /* Lazy default initialization (5.0 GiB Direct + 1.0 GiB Flex on 12 GB iPhone Air) */
        bbios_memory_init(0, 0);
        bbios_memory_get_stats(&st);
    }
    return st.direct_reserved_bytes;
}

static bool dmem_overlaps(uint64_t start, uint64_t len) {
    uint64_t end = start + len;
    for (int i = 0; i < BBIOS_MAX_DMEM_RANGES; ++i) {
        if (!g_dmem_ranges[i].used) continue;
        uint64_t r_start = g_dmem_ranges[i].start;
        uint64_t r_end   = r_start + g_dmem_ranges[i].length;
        if (start < r_end && r_start < end) {
            return true;
        }
    }
    return false;
}

uint64_t bbios_thunk_sceKernelAllocateDirectMemory(
    uint64_t search_start,
    uint64_t search_end,
    uint64_t len,
    uint64_t alignment,
    uint64_t memory_type,
    uint64_t out_phys_addr_ptr,
    bbios_x64_context_t *ctx
) {
    (void)ctx;
    if (len == 0 || out_phys_addr_ptr == 0) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    uint64_t pool_size = bbios_thunk_sceKernelGetDirectMemorySize(0, 0, 0, 0, 0, 0, NULL);
    if (pool_size == 0) {
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    uint64_t eff_align = (alignment == 0) ? BBIOS_ORBIS_PAGE_SIZE : align_up_u64(alignment, BBIOS_ORBIS_PAGE_SIZE);
    /* Ensure eff_align is a power of two */
    if ((eff_align & (eff_align - 1ULL)) != 0) {
        uint64_t p2 = BBIOS_ORBIS_PAGE_SIZE;
        while (p2 < eff_align) p2 <<= 1;
        eff_align = p2;
    }

    uint64_t aligned_len = align_up_u64(len, BBIOS_ORBIS_PAGE_SIZE);
    uint64_t limit_end   = (search_end == 0 || search_end > pool_size) ? pool_size : search_end;

    kern_lock();
    int free_slot = -1;
    for (int i = 0; i < BBIOS_MAX_DMEM_RANGES; ++i) {
        if (!g_dmem_ranges[i].used) {
            free_slot = i;
            break;
        }
    }
    if (free_slot < 0) {
        kern_unlock();
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    uint64_t candidate = align_up_u64(search_start, eff_align);
    bool found = false;
    while (candidate + aligned_len <= limit_end) {
        if (!dmem_overlaps(candidate, aligned_len)) {
            found = true;
            break;
        }
        /* Advance past conflicting allocation */
        uint64_t next_pos = candidate + eff_align;
        for (int i = 0; i < BBIOS_MAX_DMEM_RANGES; ++i) {
            if (!g_dmem_ranges[i].used) continue;
            uint64_t r_start = g_dmem_ranges[i].start;
            uint64_t r_end   = r_start + g_dmem_ranges[i].length;
            if (candidate < r_end && r_start < (candidate + aligned_len)) {
                uint64_t bumped = align_up_u64(r_end, eff_align);
                if (bumped > next_pos) next_pos = bumped;
            }
        }
        candidate = next_pos;
    }

    if (!found) {
        kern_unlock();
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    g_dmem_ranges[free_slot].used        = true;
    g_dmem_ranges[free_slot].start       = candidate;
    g_dmem_ranges[free_slot].length      = aligned_len;
    g_dmem_ranges[free_slot].memory_type = (int)memory_type;
    kern_unlock();

    *(uint64_t *)(uintptr_t)out_phys_addr_ptr = candidate;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelReleaseDirectMemory(
    uint64_t start, uint64_t len, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (len == 0) return BBIOS_ORBIS_OK;
    uint64_t end = start + len;

    kern_lock();
    for (int i = 0; i < BBIOS_MAX_DMEM_RANGES; ++i) {
        if (!g_dmem_ranges[i].used) continue;
        uint64_t r_start = g_dmem_ranges[i].start;
        uint64_t r_end   = r_start + g_dmem_ranges[i].length;
        if (start <= r_start && r_end <= end) {
            g_dmem_ranges[i].used = false;
        }
    }
    kern_unlock();
    return BBIOS_ORBIS_OK;
}

static int orbis_to_bbios_prot_wx_safe(uint64_t orbis_prot) {
    int prot = BBIOS_PROT_READ;
    if ((orbis_prot & (BBIOS_ORBIS_PROT_CPU_WRITE | BBIOS_ORBIS_PROT_GPU_WRITE)) != 0 || orbis_prot == 0) {
        prot |= BBIOS_PROT_WRITE;
    }
    /* Strictly omit BBIOS_PROT_EXEC for 100% Zero-JIT W^X compliance on iOS */
    return prot;
}

static bool gpu_writable_range(uint64_t address, size_t bytes) {
    if (!address || !bytes || address > UINT64_MAX - bytes) return false;
    for (const bbios_guest_mapping_t *mapping = g_guest_mappings; mapping; mapping = mapping->next) {
        if (address < mapping->begin || address >= mapping->end) continue;
        return address + bytes <= mapping->end &&
            (!mapping->protection ||
             (mapping->protection & (BBIOS_ORBIS_PROT_CPU_WRITE | BBIOS_ORBIS_PROT_GPU_WRITE)));
    }
    return false;
}

bool bbios_hle_gpu_write(uint64_t address, const void *data, size_t bytes) {
    if (!data) return false;
    kern_lock();
    const bool valid = gpu_writable_range(address, bytes);
    if (valid) memcpy((void *)(uintptr_t)address, data, bytes);
    kern_unlock();
    return valid;
}

bool bbios_hle_gpu_signal(uint64_t address, uint64_t value, size_t bytes) {
    if ((bytes != 4 && bytes != 8) || (address & (bytes - 1))) return false;
    kern_lock();
    const bool valid = gpu_writable_range(address, bytes);
    if (valid && bytes == 4) {
        atomic_store_explicit((_Atomic uint32_t *)(uintptr_t)address, (uint32_t)value, memory_order_release);
    } else if (valid) {
        atomic_store_explicit((_Atomic uint64_t *)(uintptr_t)address, value, memory_order_release);
    }
    kern_unlock();
    return valid;
}

/* Keep the guest flags, including the GPU bits stripped from host permissions. */
static void register_guest_mapping(bbios_guest_mapping_t *mapping, void *address,
                                   uint64_t length, uint32_t protection) {
    mapping->begin = (uintptr_t)address;
    mapping->end = mapping->begin + length;
    mapping->protection = protection;
    mapping->next = g_guest_mappings;
    g_guest_mappings = mapping;
}

uint64_t bbios_thunk_sceKernelMapDirectMemory(
    uint64_t inout_addr_ptr,
    uint64_t len,
    uint64_t prot,
    uint64_t flags,
    uint64_t direct_mem_start,
    uint64_t alignment,
    bbios_x64_context_t *ctx
) {
    (void)flags; (void)alignment; (void)ctx;
    if (inout_addr_ptr == 0 || len == 0 || len > UINT64_MAX - (BBIOS_ORBIS_PAGE_SIZE - 1) ||
        direct_mem_start > UINT64_MAX - (BBIOS_ORBIS_PAGE_SIZE - 1) - len) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    /* Ensure memory pool is initialized */
    (void)bbios_thunk_sceKernelGetDirectMemorySize(0, 0, 0, 0, 0, 0, NULL);

    bbios_guest_mapping_t *mapping = malloc(sizeof(*mapping));
    if (!mapping) return BBIOS_ORBIS_ERROR_ENOMEM;
    int host_prot = orbis_to_bbios_prot_wx_safe(prot);
    kern_lock();
    void *mapped = bbios_map_direct_memory(direct_mem_start, (size_t)len, host_prot);
    if (!mapped) {
        kern_unlock();
        free(mapping);
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    register_guest_mapping(mapping, mapped, len, (uint32_t)prot);
    kern_unlock();
    *(uint64_t *)(uintptr_t)inout_addr_ptr = (uint64_t)(uintptr_t)mapped;
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelMapFlexibleMemory(
    uint64_t inout_addr_ptr,
    uint64_t len,
    uint64_t prot,
    uint64_t flags,
    uint64_t r8,
    uint64_t r9,
    bbios_x64_context_t *ctx
) {
    (void)flags; (void)r8; (void)r9; (void)ctx;
    if (inout_addr_ptr == 0 || len == 0 || len > UINT64_MAX - (BBIOS_ORBIS_PAGE_SIZE - 1)) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }

    void *hint = (void *)(uintptr_t)(*(uint64_t *)(uintptr_t)inout_addr_ptr);
    bbios_guest_mapping_t *mapping = malloc(sizeof(*mapping));
    if (!mapping) return BBIOS_ORBIS_ERROR_ENOMEM;
    int host_prot = orbis_to_bbios_prot_wx_safe(prot);
    kern_lock();
    void *mapped = bbios_map_flexible_memory(hint, (size_t)len, host_prot);
    if (!mapped && hint != NULL) {
        mapped = bbios_map_flexible_memory(NULL, (size_t)len, host_prot);
    }
    if (!mapped) {
        kern_unlock();
        free(mapping);
        return BBIOS_ORBIS_ERROR_ENOMEM;
    }

    register_guest_mapping(mapping, mapped, len, (uint32_t)prot);
    kern_unlock();
    *(uint64_t *)(uintptr_t)inout_addr_ptr = (uint64_t)(uintptr_t)mapped;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceKernelQueryMemoryProtection(
    uint64_t address, uint64_t start_out, uint64_t end_out,
    uint64_t protection_out, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    kern_lock();
    for (const bbios_guest_mapping_t *mapping = g_guest_mappings; mapping; mapping = mapping->next) {
        if (address < mapping->begin || address >= mapping->end) continue;
        if (start_out) *(uint64_t *)(uintptr_t)start_out = mapping->begin;
        if (end_out) *(uint64_t *)(uintptr_t)end_out = mapping->end;
        if (protection_out) *(uint32_t *)(uintptr_t)protection_out = mapping->protection;
        kern_unlock();
        return BBIOS_ORBIS_OK;
    }
    kern_unlock();
    return BBIOS_ORBIS_ERROR_EINVAL;
}

uint64_t bbios_thunk_sceKernelMunmap(
    uint64_t addr, uint64_t len, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (addr == 0 || len == 0 || len > UINT64_MAX - (BBIOS_ORBIS_PAGE_SIZE - 1) ||
        addr > UINT64_MAX - align_up_u64(len, BBIOS_ORBIS_PAGE_SIZE)) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    kern_lock();
    /* Direct memory sub-ranges stay reserved inside g_mem.direct_base; only unmap flexible regions */
    uint64_t dbase = (uintptr_t)bbios_memory_get_direct_base();
    bbios_memory_stats_t st;
    bbios_memory_get_stats(&st);
    const bool direct = dbase != 0 && addr >= dbase && addr - dbase < st.direct_reserved_bytes;
    uint64_t end = addr + align_up_u64(len, BBIOS_ORBIS_PAGE_SIZE);
#if defined(_WIN32)
    if (!direct) {
        /* MEM_RELEASE frees the entire allocation at its base. */
        for (const bbios_guest_mapping_t *mapping = g_guest_mappings; mapping; mapping = mapping->next) {
            if (mapping->begin != addr) continue;
            end = mapping->end;
            break;
        }
    }
#endif

    /* Allocate any split records before changing the host mapping. */
    bbios_guest_mapping_t *splits = NULL;
    uint64_t result = BBIOS_ORBIS_OK;
    for (const bbios_guest_mapping_t *mapping = g_guest_mappings; mapping; mapping = mapping->next) {
        if (mapping->begin >= addr || mapping->end <= end) continue;
        bbios_guest_mapping_t *split = malloc(sizeof(*split));
        if (!split) {
            result = BBIOS_ORBIS_ERROR_ENOMEM;
            break;
        }
        split->next = splits;
        splits = split;
    }
    if (result == BBIOS_ORBIS_OK && !direct && bbios_unmap_memory((void *)(uintptr_t)addr, (size_t)len) != 0) {
        result = BBIOS_ORBIS_ERROR_EINVAL;
    }
    if (result == BBIOS_ORBIS_OK) {
        bbios_guest_mapping_t **link = &g_guest_mappings;
        while (*link) {
            bbios_guest_mapping_t *mapping = *link;
            if (mapping->end <= addr || mapping->begin >= end) {
                link = &mapping->next;
            } else if (mapping->begin < addr && mapping->end > end) {
                bbios_guest_mapping_t *right = splits;
                splits = right->next;
                *right = *mapping;
                right->begin = end;
                mapping->end = addr;
                mapping->next = right;
                link = &right->next;
            } else if (mapping->begin < addr) {
                mapping->end = addr;
                link = &mapping->next;
            } else if (mapping->end > end) {
                mapping->begin = end;
                link = &mapping->next;
            } else {
                *link = mapping->next;
                free(mapping);
            }
        }
    }
    while (splits) {
        bbios_guest_mapping_t *split = splits;
        splits = split->next;
        free(split);
    }
    kern_unlock();
    return result;
}

/* =========================================================================
 * 2. Process Time, Clocks & Invariant TSC
 * ========================================================================= */

uint64_t bbios_orbis_monotonic_usec(void) {
#if defined(_WIN32)
    InitOnceExecuteOnce(&g_kern_once, init_kern_win32, NULL, NULL);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t ticks = (uint64_t)(now.QuadPart - g_qpc_start.QuadPart);
    return (ticks * 1000000ULL) / (uint64_t)g_qpc_freq.QuadPart;
#else
    pthread_once(&g_kern_once, init_kern_posix);
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t dsec  = (int64_t)now.tv_sec - (int64_t)g_boot_ts.tv_sec;
    int64_t dnsec = (int64_t)now.tv_nsec - (int64_t)g_boot_ts.tv_nsec;
    if (dnsec < 0) {
        dsec  -= 1;
        dnsec += 1000000000L;
    }
    return (uint64_t)dsec * 1000000ULL + (uint64_t)(dnsec / 1000L);
#endif
}

uint64_t bbios_thunk_sceKernelGetProcessTime(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_orbis_monotonic_usec();
}

uint64_t bbios_thunk_sceKernelClockGettime(
    uint64_t clock_id, uint64_t tp_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (tp_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    int64_t *tp = (int64_t *)(uintptr_t)tp_ptr;

    if (clock_id == 0) { /* ORBIS_CLOCK_REALTIME */
        struct timespec ts;
        timespec_get(&ts, TIME_UTC);
        tp[0] = (int64_t)ts.tv_sec;
        tp[1] = (int64_t)ts.tv_nsec;
    } else { /* ORBIS_CLOCK_MONOTONIC / PROCTIME */
        uint64_t usec = bbios_orbis_monotonic_usec();
        tp[0] = (int64_t)(usec / 1000000ULL);
        tp[1] = (int64_t)((usec % 1000000ULL) * 1000ULL);
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelGetTscFrequency(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 1000000000ULL; /* 1.0 GHz synthetic invariant TSC */
}

uint64_t bbios_thunk_sceKernelReadTsc(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return bbios_orbis_monotonic_usec() * 1000ULL;
}

/* =========================================================================
 * 3. POSIX File Descriptors (/app0 -> Documents/dvdroot_ps4)
 * ========================================================================= */

static void fill_orbis_stat_from_host(
    bbios_orbis_stat_t *out_sb,
    uint64_t size_bytes,
    bool is_dir,
    int64_t mtime_sec
) {
    memset(out_sb, 0, sizeof(*out_sb));
    out_sb->st_dev       = 1;
    out_sb->st_ino       = 1;
    out_sb->st_mode      = is_dir ? 0040755U : 0100644U;
    out_sb->st_nlink     = 1;
    out_sb->st_size      = is_dir ? 0 : (int64_t)size_bytes;
    out_sb->st_blksize   = (uint32_t)BBIOS_ORBIS_PAGE_SIZE;
    out_sb->st_blocks    = (int64_t)((size_bytes + 511ULL) / 512ULL);
    out_sb->st_atim_sec  = mtime_sec;
    out_sb->st_mtim_sec  = mtime_sec;
    out_sb->st_ctim_sec  = mtime_sec;
    out_sb->st_birthtim_sec = mtime_sec;
}

static int stat_host_path(const char *host_path, bbios_orbis_stat_t *out_sb) {
#if defined(_WIN32)
    struct __stat64 st;
    if (_stat64(host_path, &st) != 0) return -1;
    bool is_dir = ((st.st_mode & _S_IFDIR) != 0);
    fill_orbis_stat_from_host(out_sb, (uint64_t)st.st_size, is_dir, (int64_t)st.st_mtime);
    return 0;
#else
    struct stat st;
    if (stat(host_path, &st) != 0) return -1;
    bool is_dir = S_ISDIR(st.st_mode);
    fill_orbis_stat_from_host(out_sb, (uint64_t)st.st_size, is_dir, (int64_t)st.st_mtime);
    return 0;
#endif
}

static bool path_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    const size_t nlen = strlen(needle);
    for (const char *p = hay; *p; ++p) {
        if (strncmp(p, needle, nlen) == 0) return true;
    }
    return false;
}

uint64_t bbios_thunk_sceKernelOpen(
    uint64_t path_ptr, uint64_t orbis_flags, uint64_t mode,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)mode; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (path_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;

    char host_path[1024];
    const char *guest_path = (const char *)(uintptr_t)path_ptr;
    if (bbios_hle_translate_orbis_path(guest_path, host_path, sizeof(host_path)) != 0) {
        static unsigned logged_bad_open = 0U;
        if (logged_bad_open < 16U) {
            ++logged_bad_open;
            char msg[260];
            snprintf(msg, sizeof(msg), "HLE | sceKernelOpen | path invalido | %s", guest_path);
            bbios_hle_boot_log(msg);
        }
        return BBIOS_ORBIS_ERROR_ENOENT;
    }

    bbios_orbis_stat_t sb;
    bool exists = (stat_host_path(host_path, &sb) == 0);
    bool is_dir = exists && ((sb.st_mode & 0170000U) == 0040000U);

    if ((orbis_flags & BBIOS_ORBIS_O_DIRECTORY) != 0 || is_dir) {
        if (!exists || !is_dir) return BBIOS_ORBIS_ERROR_ENOENT;
        kern_lock();
        for (int i = 0; i < BBIOS_MAX_ORBIS_FDS; ++i) {
            if (!g_fds[i].in_use) {
                g_fds[i].in_use       = true;
                g_fds[i].is_directory = true;
                g_fds[i].host_fd      = -1;
                snprintf(g_fds[i].host_path, sizeof(g_fds[i].host_path), "%s", host_path);
                kern_unlock();
                return (uint64_t)(BBIOS_ORBIS_FD_BASE + i);
            }
        }
        kern_unlock();
        return BBIOS_ORBIS_ERROR_EMFILE;
    }

    int host_flags = 0;
    uint64_t acc = orbis_flags & BBIOS_ORBIS_O_ACCMODE;
    if (acc == BBIOS_ORBIS_O_WRONLY) host_flags = O_WRONLY;
    else if (acc == BBIOS_ORBIS_O_RDWR) host_flags = O_RDWR;
    else host_flags = O_RDONLY;

    if (orbis_flags & BBIOS_ORBIS_O_APPEND) host_flags |= O_APPEND;
    if (orbis_flags & BBIOS_ORBIS_O_CREAT)  host_flags |= O_CREAT;
    if (orbis_flags & BBIOS_ORBIS_O_TRUNC)  host_flags |= O_TRUNC;
#if defined(_WIN32)
    host_flags |= _O_BINARY;
    int hfd = _open(host_path, host_flags, _S_IREAD | _S_IWRITE);
#else
    int hfd = open(host_path, host_flags, 0644);
#endif
    if (hfd < 0) {
        static unsigned logged_enoent = 0U;
        if (logged_enoent < 32U) {
            ++logged_enoent;
            char msg[280];
            snprintf(msg, sizeof(msg), "HLE | sceKernelOpen | ENOENT | guest=%s", guest_path);
            bbios_hle_boot_log(msg);
        }
        return BBIOS_ORBIS_ERROR_ENOENT;
    }
    {
        static unsigned logged_ok_open = 0U;
        const bool is_interesting = path_contains(guest_path, ".gfx") ||
                                    path_contains(guest_path, "menu") ||
                                    path_contains(guest_path, "param") ||
                                    path_contains(guest_path, "movie") ||
                                    path_contains(guest_path, "font");
        if (logged_ok_open < 64U || (is_interesting && logged_ok_open < 160U)) {
            ++logged_ok_open;
            char msg[280];
            snprintf(msg, sizeof(msg), "HLE | sceKernelOpen | OK | guest=%s", guest_path);
            bbios_hle_boot_log(msg);
        }
    }

    kern_lock();
    for (int i = 0; i < BBIOS_MAX_ORBIS_FDS; ++i) {
        if (!g_fds[i].in_use) {
            g_fds[i].in_use       = true;
            g_fds[i].is_directory = false;
            g_fds[i].host_fd      = hfd;
            snprintf(g_fds[i].host_path, sizeof(g_fds[i].host_path), "%s", host_path);
            kern_unlock();
            return (uint64_t)(BBIOS_ORBIS_FD_BASE + i);
        }
    }
    kern_unlock();
#if defined(_WIN32)
    _close(hfd);
#else
    close(hfd);
#endif
    return BBIOS_ORBIS_ERROR_EMFILE;
}

static bbios_fd_entry_t *lookup_orbis_fd(int32_t fd) {
    int idx = fd - BBIOS_ORBIS_FD_BASE;
    if (idx < 0 || idx >= BBIOS_MAX_ORBIS_FDS || !g_fds[idx].in_use) {
        return NULL;
    }
    return &g_fds[idx];
}

uint64_t bbios_thunk_sceKernelRead(
    uint64_t fd, uint64_t buf_ptr, uint64_t nbytes,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (buf_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    int hfd = (ent && !ent->is_directory) ? ent->host_fd : -1;
    kern_unlock();
    if (hfd < 0) return BBIOS_ORBIS_ERROR_EBADF;

#if defined(_WIN32)
    unsigned int chunk = (nbytes > 0x7FFFFFFFULL) ? 0x7FFFFFFFU : (unsigned int)nbytes;
    int got = _read(hfd, (void *)(uintptr_t)buf_ptr, chunk);
    return (got >= 0) ? (uint64_t)got : BBIOS_ORBIS_ERROR_EBADF;
#else
    ssize_t got = read(hfd, (void *)(uintptr_t)buf_ptr, (size_t)nbytes);
    return (got >= 0) ? (uint64_t)got : BBIOS_ORBIS_ERROR_EBADF;
#endif
}

uint64_t bbios_thunk_sceKernelPread(
    uint64_t fd, uint64_t buf_ptr, uint64_t nbytes,
    uint64_t offset, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    if (buf_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
#if defined(_WIN32)
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    if (!ent || ent->is_directory || ent->host_fd < 0) {
        kern_unlock();
        return BBIOS_ORBIS_ERROR_EBADF;
    }
    __int64 saved = _lseeki64(ent->host_fd, 0, SEEK_CUR);
    int got = -1;
    if (_lseeki64(ent->host_fd, (__int64)offset, SEEK_SET) >= 0) {
        unsigned int chunk = (nbytes > 0x7FFFFFFFULL) ? 0x7FFFFFFFU : (unsigned int)nbytes;
        got = _read(ent->host_fd, (void *)(uintptr_t)buf_ptr, chunk);
    }
    if (saved >= 0) _lseeki64(ent->host_fd, saved, SEEK_SET);
    kern_unlock();
    return (got >= 0) ? (uint64_t)got : BBIOS_ORBIS_ERROR_EBADF;
#else
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    int hfd = (ent && !ent->is_directory) ? ent->host_fd : -1;
    kern_unlock();
    if (hfd < 0) return BBIOS_ORBIS_ERROR_EBADF;
    ssize_t got = pread(hfd, (void *)(uintptr_t)buf_ptr, (size_t)nbytes, (off_t)offset);
    return (got >= 0) ? (uint64_t)got : BBIOS_ORBIS_ERROR_EBADF;
#endif
}

uint64_t bbios_thunk_sceKernelWrite(
    uint64_t fd, uint64_t buf_ptr, uint64_t nbytes,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (buf_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    if (fd == 1 || fd == 2) {
        size_t written = fwrite((const void *)(uintptr_t)buf_ptr, 1, (size_t)nbytes, (fd == 2) ? stderr : stdout);
        return (uint64_t)written;
    }
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    int hfd = (ent && !ent->is_directory) ? ent->host_fd : -1;
    kern_unlock();
    if (hfd < 0) return BBIOS_ORBIS_ERROR_EBADF;

#if defined(_WIN32)
    unsigned int chunk = (nbytes > 0x7FFFFFFFULL) ? 0x7FFFFFFFU : (unsigned int)nbytes;
    int put = _write(hfd, (const void *)(uintptr_t)buf_ptr, chunk);
    return (put >= 0) ? (uint64_t)put : BBIOS_ORBIS_ERROR_EBADF;
#else
    ssize_t put = write(hfd, (const void *)(uintptr_t)buf_ptr, (size_t)nbytes);
    return (put >= 0) ? (uint64_t)put : BBIOS_ORBIS_ERROR_EBADF;
#endif
}

uint64_t bbios_thunk_sceKernelLseek(
    uint64_t fd, uint64_t offset, uint64_t whence,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    int hfd = (ent && !ent->is_directory) ? ent->host_fd : -1;
    kern_unlock();
    if (hfd < 0) return BBIOS_ORBIS_ERROR_EBADF;

    int host_whence = SEEK_SET;
    if (whence == 1) host_whence = SEEK_CUR;
    else if (whence == 2) host_whence = SEEK_END;
    else if (whence != 0) return BBIOS_ORBIS_ERROR_EINVAL;

#if defined(_WIN32)
    __int64 pos = _lseeki64(hfd, (__int64)(int64_t)offset, host_whence);
    return (pos >= 0) ? (uint64_t)pos : BBIOS_ORBIS_ERROR_EINVAL;
#else
    off_t pos = lseek(hfd, (off_t)(int64_t)offset, host_whence);
    return (pos >= 0) ? (uint64_t)pos : BBIOS_ORBIS_ERROR_EINVAL;
#endif
}

uint64_t bbios_thunk_sceKernelClose(
    uint64_t fd, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    if (!ent) {
        kern_unlock();
        return BBIOS_ORBIS_ERROR_EBADF;
    }
    if (ent->host_fd >= 0) {
#if defined(_WIN32)
        _close(ent->host_fd);
#else
        close(ent->host_fd);
#endif
    }
    ent->host_fd = -1;
    ent->in_use  = false;
    kern_unlock();
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelStat(
    uint64_t path_ptr, uint64_t sb_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (path_ptr == 0 || sb_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;

    char host_path[1024];
    if (bbios_hle_translate_orbis_path((const char *)(uintptr_t)path_ptr, host_path, sizeof(host_path)) != 0) {
#if defined(BBIOS_TRACE_BOOT)
        char trace[170];
        snprintf(trace, sizeof(trace), "Stat | untranslated | %.140s", (const char *)(uintptr_t)path_ptr);
        puts(trace);
        fflush(stdout);
#endif
        return BBIOS_ORBIS_ERROR_ENOENT;
    }

    bbios_orbis_stat_t *guest_sb = (bbios_orbis_stat_t *)(uintptr_t)sb_ptr;
    if (stat_host_path(host_path, guest_sb) != 0) {
#if defined(BBIOS_TRACE_BOOT)
        char trace[170];
        snprintf(trace, sizeof(trace), "Stat | missing | %.140s", (const char *)(uintptr_t)path_ptr);
        puts(trace);
        fflush(stdout);
#endif
        return BBIOS_ORBIS_ERROR_ENOENT;
    }
    return BBIOS_ORBIS_OK;
}

uint64_t bbios_thunk_sceKernelFstat(
    uint64_t fd, uint64_t sb_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (sb_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    char host_path[1024];
    kern_lock();
    bbios_fd_entry_t *ent = lookup_orbis_fd((int32_t)fd);
    if (!ent) {
        kern_unlock();
        return BBIOS_ORBIS_ERROR_EBADF;
    }
    snprintf(host_path, sizeof(host_path), "%s", ent->host_path);
    kern_unlock();

    bbios_orbis_stat_t *guest_sb = (bbios_orbis_stat_t *)(uintptr_t)sb_ptr;
    if (stat_host_path(host_path, guest_sb) != 0) {
        return BBIOS_ORBIS_ERROR_EBADF;
    }
    return BBIOS_ORBIS_OK;
}

static _Thread_local int32_t g_orbis_errno_slot = 0;

static void wake_sema_waiters(void) {
#if defined(_WIN32)
    WakeAllConditionVariable(&g_sema_changed);
#else
    pthread_cond_broadcast(&g_sema_changed);
#endif
}

static uint64_t hle_sceKernelGetCompiledSdkVersion(
    uint64_t out_ver_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_ver_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    *(uint32_t *)(uintptr_t)out_ver_ptr = 0x02508001U; /* Orbis SDK 2.50 (Bloodborne v1.09) */
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceKernelIsNeoMode(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return 0ULL; /* Base PS4 mode */
}

static uint64_t hle_sceKernelGetAppInfo(
    uint64_t pid, uint64_t out_info_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)pid; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (out_info_ptr == 0) return BBIOS_ORBIS_ERROR_EINVAL;
    memset((void *)(uintptr_t)out_info_ptr, 0, 72U);
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceKernelVirtualQuery(
    uint64_t addr, uint64_t flags, uint64_t info_ptr,
    uint64_t info_sz, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)flags; (void)r8; (void)r9; (void)ctx;
    if (info_ptr == 0 || info_sz < 32ULL) return BBIOS_ORBIS_ERROR_EINVAL;
    memset((void *)(uintptr_t)info_ptr, 0, (size_t)info_sz);
    uint64_t *q = (uint64_t *)(uintptr_t)info_ptr;
    q[0] = addr & ~(BBIOS_ORBIS_PAGE_SIZE - 1ULL);
    q[1] = q[0] + BBIOS_ORBIS_PAGE_SIZE;
    *(int32_t *)(void *)(q + 3) = 3; /* PROT_CPU_READ | PROT_CPU_WRITE */
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_orbis_errno_addr(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return (uint64_t)(uintptr_t)&g_orbis_errno_slot;
}

static uint64_t hle_orbis_tls_get_addr(
    uint64_t tls_index_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    uint64_t fs = (ctx && ctx->fs_base != 0) ? ctx->fs_base : bbios_get_initial_tls_base();
    if (tls_index_ptr == 0 || fs == 0) return fs;
    const uint64_t *ti = (const uint64_t *)(uintptr_t)tls_index_ptr;
    uint64_t tls_off = ti[1];
    return (fs - BBIOS_DEFAULT_TLS_MEMSZ) + tls_off;
}

static uint64_t hle_orbis_gettimeofday(
    uint64_t tv_ptr, uint64_t tz_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)tz_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (tv_ptr != 0) {
        struct timespec ts = {0, 0};
        timespec_get(&ts, TIME_UTC);
        int64_t *tv = (int64_t *)(uintptr_t)tv_ptr;
        tv[0] = (int64_t)ts.tv_sec;
        tv[1] = (int64_t)(ts.tv_nsec / 1000L);
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_orbis_rename_noop(
    uint64_t from_ptr, uint64_t to_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)from_ptr; (void)to_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_orbis_stack_chk_fail(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9;
    if (ctx) ctx->rip = 0ULL;
    return 0ULL;
}

static uint64_t hle_sceKernelCreateSema(
    uint64_t out_sema_ptr, uint64_t name_ptr, uint64_t attr,
    uint64_t init_val, uint64_t max_val, uint64_t opt_ptr, bbios_x64_context_t *ctx
) {
    (void)name_ptr; (void)attr; (void)opt_ptr; (void)ctx;
    int32_t initial = (int32_t)init_val;
    int32_t maximum = (int32_t)max_val;
    if (!out_sema_ptr || initial < 0 || maximum <= 0 || initial > maximum) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    kern_lock();
    for (int i = 0; i < BBIOS_MAX_SEMAS; ++i) {
        if (!g_semas[i].in_use && g_semas[i].waiters == 0) {
            g_semas[i].in_use    = true;
            g_semas[i].count     = initial;
            g_semas[i].max_count = maximum;
            *(uint32_t *)(uintptr_t)out_sema_ptr = (uint32_t)(BBIOS_SEMA_HANDLE_BASE + (uint64_t)i);
            kern_unlock();
            return BBIOS_ORBIS_OK;
        }
    }
    kern_unlock();
    return BBIOS_ORBIS_ERROR_ENOMEM;
}

static uint64_t hle_sceKernelDeleteSema(
    uint64_t sema_h, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    sema_h = (uint32_t)sema_h;
    if (sema_h >= BBIOS_SEMA_HANDLE_BASE && (sema_h - BBIOS_SEMA_HANDLE_BASE) < BBIOS_MAX_SEMAS) {
        kern_lock();
        g_semas[sema_h - BBIOS_SEMA_HANDLE_BASE].in_use = false;
        wake_sema_waiters();
        kern_unlock();
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceKernelSignalSema(
    uint64_t sema_h, uint64_t signal_cnt, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    sema_h = (uint32_t)sema_h;
    signal_cnt = (uint32_t)signal_cnt;
    if (sema_h >= BBIOS_SEMA_HANDLE_BASE && (sema_h - BBIOS_SEMA_HANDLE_BASE) < BBIOS_MAX_SEMAS) {
        kern_lock();
        bbios_sema_entry_t *s = &g_semas[sema_h - BBIOS_SEMA_HANDLE_BASE];
        if (!s->in_use || signal_cnt == 0 || signal_cnt > (uint64_t)(s->max_count - s->count)) {
            kern_unlock();
            return BBIOS_ORBIS_ERROR_EINVAL;
        }
        s->count += (int32_t)signal_cnt;
        wake_sema_waiters();
        kern_unlock();
    }
    return BBIOS_ORBIS_OK;
}

static uint64_t hle_sceKernelWaitSema(
    uint64_t sema_h, uint64_t need_cnt, uint64_t timo_ptr,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    sema_h = (uint32_t)sema_h;
    need_cnt = (uint32_t)need_cnt;
    if (sema_h < BBIOS_SEMA_HANDLE_BASE || sema_h - BBIOS_SEMA_HANDLE_BASE >= BBIOS_MAX_SEMAS) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    uint32_t *timeout = (uint32_t *)(uintptr_t)timo_ptr;
    struct timespec deadline = {0};
    if (timeout) {
        timespec_get(&deadline, TIME_UTC);
        deadline.tv_sec += *timeout / 1000000U;
        deadline.tv_nsec += (long)(*timeout % 1000000U) * 1000L;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec++;
            deadline.tv_nsec -= 1000000000L;
        }
    }
    kern_lock();
    bbios_sema_entry_t *s = &g_semas[sema_h - BBIOS_SEMA_HANDLE_BASE];
    if (!s->in_use || need_cnt == 0 || need_cnt > (uint64_t)s->max_count) {
        kern_unlock();
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    s->waiters++;
    uint64_t status = BBIOS_ORBIS_OK;
    while (s->in_use && s->count < (int32_t)need_cnt) {
#if defined(_WIN32)
        DWORD wait_ms = INFINITE;
        if (timeout) {
            struct timespec now = {0};
            timespec_get(&now, TIME_UTC);
            int64_t remain_ns = ((int64_t)deadline.tv_sec - (int64_t)now.tv_sec) * 1000000000LL +
                                deadline.tv_nsec - now.tv_nsec;
            wait_ms = remain_ns > 0 ? (DWORD)((remain_ns + 999999LL) / 1000000LL) : 0;
        }
        if (SleepConditionVariableCS(&g_sema_changed, &g_kern_lock, wait_ms)) continue;
        status = GetLastError() == ERROR_TIMEOUT ? BBIOS_ORBIS_ERROR_ETIMEDOUT : BBIOS_ORBIS_ERROR_EINVAL;
#else
        int err = timeout ? pthread_cond_timedwait(&g_sema_changed, &g_kern_lock, &deadline)
                          : pthread_cond_wait(&g_sema_changed, &g_kern_lock);
        if (!err) continue;
        status = err == ETIMEDOUT ? BBIOS_ORBIS_ERROR_ETIMEDOUT : BBIOS_ORBIS_ERROR_EINVAL;
#endif
        break;
    }
    if (!s->in_use) status = BBIOS_ORBIS_ERROR_EINVAL;
    if (status == BBIOS_ORBIS_OK) s->count -= (int32_t)need_cnt;
    if (timeout && status == BBIOS_ORBIS_ERROR_ETIMEDOUT) *timeout = 0;
    s->waiters--;
    kern_unlock();
    return status;
}

static uint64_t hle_sceKernelPollSema(
    uint64_t sema_h, uint64_t need_cnt, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    sema_h = (uint32_t)sema_h;
    if ((int32_t)need_cnt <= 0) return BBIOS_ORBIS_ERROR_EINVAL;
    if (sema_h < BBIOS_SEMA_HANDLE_BASE || (sema_h - BBIOS_SEMA_HANDLE_BASE) >= BBIOS_MAX_SEMAS) {
        return BBIOS_ORBIS_ERROR_EINVAL;
    }
    kern_lock();
    bbios_sema_entry_t *s = &g_semas[sema_h - BBIOS_SEMA_HANDLE_BASE];
    bool ok = (s->in_use && s->count >= (int32_t)need_cnt);
    if (ok) s->count -= (int32_t)need_cnt;
    kern_unlock();
    return ok ? BBIOS_ORBIS_OK : BBIOS_ORBIS_ERROR_EBUSY;
}

void bbios_register_libkernel_nids(void) {
    /* Direct & Flexible Memory */
    bbios_hle_register_nid("libkernel", "pO96TwzOm5E", "sceKernelGetDirectMemorySize", bbios_thunk_sceKernelGetDirectMemorySize);
    bbios_hle_register_nid("libkernel", "rTXw65xmLIA", "sceKernelAllocateDirectMemory", bbios_thunk_sceKernelAllocateDirectMemory);
    bbios_hle_register_nid("libkernel", "MBuItvba6z8", "sceKernelReleaseDirectMemory", bbios_thunk_sceKernelReleaseDirectMemory);
    bbios_hle_register_nid("libkernel", "L-Q3LEjIbgA", "sceKernelMapDirectMemory", bbios_thunk_sceKernelMapDirectMemory);
    bbios_hle_register_nid("libkernel", "IWIBBdTHit4", "sceKernelMapFlexibleMemory", bbios_thunk_sceKernelMapFlexibleMemory);
    bbios_hle_register_nid("libkernel", "cQke9UuBQOk", "sceKernelMunmap", bbios_thunk_sceKernelMunmap);
    bbios_hle_register_nid("libkernel", "rVjRvHJ0X6c", "sceKernelVirtualQuery", hle_sceKernelVirtualQuery);
    bbios_hle_register_nid("libkernel", "WFcfL2lzido", "sceKernelQueryMemoryProtection", hle_sceKernelQueryMemoryProtection);

    /* SDK / App / Neo Mode Queries & TLS / Errno */
    bbios_hle_register_nid("libkernel", "WB66evu8bsU", "sceKernelGetCompiledSdkVersion", hle_sceKernelGetCompiledSdkVersion);
    bbios_hle_register_nid("libkernel", "WslcK1FQcGI", "sceKernelIsNeoMode", hle_sceKernelIsNeoMode);
    bbios_hle_register_nid("libkernel", "G-MYv5erXaU", "sceKernelGetAppInfo", hle_sceKernelGetAppInfo);
    bbios_hle_register_nid("libkernel", "9BcDykPmo1I", "__error", hle_orbis_errno_addr);
    bbios_hle_register_nid("libkernel", "vNe1w4diLCs", "__tls_get_addr", hle_orbis_tls_get_addr);
    bbios_hle_register_nid("libkernel", "Ou3iL1abvng", "__stack_chk_fail", hle_orbis_stack_chk_fail);

    /* Semaphores */
    bbios_hle_register_nid("libkernel", "188x57JYp0g", "sceKernelCreateSema", hle_sceKernelCreateSema);
    bbios_hle_register_nid("libkernel", "R1Jvn8bSCW8", "sceKernelDeleteSema", hle_sceKernelDeleteSema);
    bbios_hle_register_nid("libkernel", "Zxa0VhQVTsk", "sceKernelWaitSema", hle_sceKernelWaitSema);
    bbios_hle_register_nid("libkernel", "4czppHBiriw", "sceKernelSignalSema", hle_sceKernelSignalSema);
    bbios_hle_register_nid("libkernel", "12wOHk8ywb0", "sceKernelPollSema", hle_sceKernelPollSema);

    /* Clocks & Timers */
    bbios_hle_register_nid("libkernel", "4J2sUJmuHZQ", "sceKernelGetProcessTime", bbios_thunk_sceKernelGetProcessTime);
    bbios_hle_register_nid("libkernel", "QBi7HCK03hw", "sceKernelClockGettime", bbios_thunk_sceKernelClockGettime);
    bbios_hle_register_nid("libkernel", "n88vx3C5nW8", "gettimeofday", hle_orbis_gettimeofday);
    bbios_hle_register_nid("libkernel", "1j3S3n-tTW4", "sceKernelGetTscFrequency", bbios_thunk_sceKernelGetTscFrequency);
    bbios_hle_register_nid("libkernel", "-2IRUCO--PM", "sceKernelReadTsc", bbios_thunk_sceKernelReadTsc);

    /* Virtualized POSIX File Descriptors */
    bbios_hle_register_nid("libkernel", "1G3lF1Gg1k8", "sceKernelOpen", bbios_thunk_sceKernelOpen);
    bbios_hle_register_nid("libkernel", "Cg4srZ6TKbU", "sceKernelRead", bbios_thunk_sceKernelRead);
    bbios_hle_register_nid("libkernel", "+r3rMFwItV4", "sceKernelPread", bbios_thunk_sceKernelPread);
    bbios_hle_register_nid("libkernel", "4wSze92BhLI", "sceKernelWrite", bbios_thunk_sceKernelWrite);
    bbios_hle_register_nid("libkernel", "oib76F-12fk", "sceKernelLseek", bbios_thunk_sceKernelLseek);
    bbios_hle_register_nid("libkernel", "UK2Tl2DWUns", "sceKernelClose", bbios_thunk_sceKernelClose);
    bbios_hle_register_nid("libkernel", "eV9wAD2riIA", "sceKernelStat", bbios_thunk_sceKernelStat);
    bbios_hle_register_nid("libkernel", "E6ao34wPw+U", "stat", bbios_thunk_sceKernelStat);
    bbios_hle_register_nid("libkernel", "kBwCPsYX-m4", "sceKernelFstat", bbios_thunk_sceKernelFstat);
    bbios_hle_register_nid("libkernel", "NN01qLRhiqU", "rename", hle_orbis_rename_noop);
}
