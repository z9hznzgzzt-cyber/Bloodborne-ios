#include "orbis_hle_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#endif

/*
 * Orbis libSceFios2 Synchronous & Async Handle Layer for iOS APFS
 *
 * Routes Bloodborne v1.09 `.dcx`, `.bhd`, `.bdt`, `param`, and `chr` asset archives
 * from `/app0/...` and `dvdroot_ps4/...` directly onto APFS (`Documents/dvdroot_ps4`).
 */

#define BBIOS_FIOS_OK                  0ULL
#define BBIOS_FIOS_ERROR_BAD_PATH      0x809F000CULL
#define BBIOS_FIOS_ERROR_BAD_FH        0x809F000DULL
#define BBIOS_FIOS_ERROR_BAD_OP        0x809F000EULL
#define BBIOS_FIOS_ERROR_OUT_OF_MEM    0x809F0002ULL

#define BBIOS_MAX_FIOS_HANDLES         512
#define BBIOS_MAX_FIOS_OPS             256
#define BBIOS_FIOS_FH_BASE             100
#define BBIOS_FIOS_OP_BASE             1000
#define BBIOS_FIOS_MAX_PATH_LOGS       32U

typedef struct bbios_fios_path_log_entry {
    bool ok;
    char guest_path[256];
} bbios_fios_path_log_entry_t;

typedef struct bbios_fios_fh_entry {
    bool     in_use;
    FILE    *fp;
    int64_t  file_size;
    char     host_path[1024];
} bbios_fios_fh_entry_t;

typedef struct bbios_fios_op_entry {
    bool     in_use;
    int32_t  error_code;
    int64_t  actual_count;
} bbios_fios_op_entry_t;

static bool                        g_fios_initialized = false;
static bbios_fios_fh_entry_t       g_fios_fhs[BBIOS_MAX_FIOS_HANDLES];
static bbios_fios_op_entry_t       g_fios_ops[BBIOS_MAX_FIOS_OPS];
static bbios_fios_path_log_entry_t g_fios_path_logs[BBIOS_FIOS_MAX_PATH_LOGS];
static size_t                      g_fios_path_log_count = 0U;

#if defined(_WIN32)
static INIT_ONCE        g_fios_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_fios_lock;
static BOOL CALLBACK init_fios_win32(PINIT_ONCE once, PVOID p, PVOID *c) {
    (void)once; (void)p; (void)c;
    InitializeCriticalSection(&g_fios_lock);
    return TRUE;
}
static void fios_lock(void) {
    InitOnceExecuteOnce(&g_fios_once, init_fios_win32, NULL, NULL);
    EnterCriticalSection(&g_fios_lock);
}
static void fios_unlock(void) {
    LeaveCriticalSection(&g_fios_lock);
}
#else
static pthread_mutex_t g_fios_lock = PTHREAD_MUTEX_INITIALIZER;
static void fios_lock(void) {
    pthread_mutex_lock(&g_fios_lock);
}
static void fios_unlock(void) {
    pthread_mutex_unlock(&g_fios_lock);
}
#endif

static int fios_seek64(FILE *fp, int64_t offset, int whence) {
#if defined(_WIN32)
    return _fseeki64(fp, (__int64)offset, whence);
#else
    return fseeko(fp, (off_t)offset, whence);
#endif
}

static int64_t fios_tell64(FILE *fp) {
#if defined(_WIN32)
    return (int64_t)_ftelli64(fp);
#else
    return (int64_t)ftello(fp);
#endif
}

static int query_host_file_size(const char *host_path, int64_t *out_size, bool *out_exists) {
#if defined(_WIN32)
    struct __stat64 st;
    if (_stat64(host_path, &st) != 0) {
        if (out_exists) *out_exists = false;
        return -1;
    }
    if (out_exists) *out_exists = true;
    if (out_size)   *out_size   = ((st.st_mode & _S_IFDIR) != 0) ? 0 : (int64_t)st.st_size;
    return 0;
#else
    struct stat st;
    if (stat(host_path, &st) != 0) {
        if (out_exists) *out_exists = false;
        return -1;
    }
    if (out_exists) *out_exists = true;
    if (out_size)   *out_size   = S_ISDIR(st.st_mode) ? 0 : (int64_t)st.st_size;
    return 0;
#endif
}

void bbios_fios2_reset(void) {
    fios_lock();
    for (int i = 0; i < BBIOS_MAX_FIOS_HANDLES; ++i) {
        if (g_fios_fhs[i].in_use) {
            if (g_fios_fhs[i].fp) fclose(g_fios_fhs[i].fp);
            g_fios_fhs[i].fp     = NULL;
            g_fios_fhs[i].in_use = false;
        }
    }
    memset(g_fios_ops, 0, sizeof(g_fios_ops));
    memset(g_fios_path_logs, 0, sizeof(g_fios_path_logs));
    g_fios_path_log_count = 0U;
    g_fios_initialized = false;
    fios_unlock();
}

static void fios_log_path_once(
    const char *fn_name,
    bool        ok,
    const char *guest_path,
    const char *host_path
) {
    const char *safe_guest = (guest_path && guest_path[0] != '\0') ? guest_path : "(null)";
    char key[256];
    snprintf(key, sizeof(key), "%s", safe_guest);

    bool emit = false;
    fios_lock();
    bool seen = false;
    for (size_t i = 0U; i < g_fios_path_log_count; ++i) {
        if (g_fios_path_logs[i].ok == ok && strcmp(g_fios_path_logs[i].guest_path, key) == 0) {
            seen = true;
            break;
        }
    }
    if (!seen && g_fios_path_log_count < BBIOS_FIOS_MAX_PATH_LOGS) {
        g_fios_path_logs[g_fios_path_log_count].ok = ok;
        snprintf(g_fios_path_logs[g_fios_path_log_count].guest_path,
                 sizeof(g_fios_path_logs[g_fios_path_log_count].guest_path), "%s", key);
        g_fios_path_log_count++;
        emit = true;
    }
    fios_unlock();

    if (emit) {
        char line[512];
        snprintf(
            line, sizeof(line),
            "HLE | %s | %s | guest=%.180s | host=%.220s",
            fn_name ? fn_name : "sceFios",
            ok ? "OK" : "ERR",
            safe_guest,
            (host_path && host_path[0] != '\0') ? host_path : "(invalid)"
        );
        bbios_hle_boot_log(line);
    }
}

static bbios_fios_fh_entry_t *lookup_fh(int32_t fh) {
    int idx = fh - BBIOS_FIOS_FH_BASE;
    if (idx < 0 || idx >= BBIOS_MAX_FIOS_HANDLES || !g_fios_fhs[idx].in_use) {
        return NULL;
    }
    return &g_fios_fhs[idx];
}

static int32_t alloc_completed_op(int32_t err, int64_t actual_count) {
    for (int i = 0; i < BBIOS_MAX_FIOS_OPS; ++i) {
        if (!g_fios_ops[i].in_use) {
            g_fios_ops[i].in_use       = true;
            g_fios_ops[i].error_code   = err;
            g_fios_ops[i].actual_count = actual_count;
            return BBIOS_FIOS_OP_BASE + i;
        }
    }
    /* Recycle slot 0 if saturated */
    g_fios_ops[0].in_use       = true;
    g_fios_ops[0].error_code   = err;
    g_fios_ops[0].actual_count = actual_count;
    return BBIOS_FIOS_OP_BASE;
}

uint64_t bbios_thunk_sceFiosInitialize(
    uint64_t params_ptr, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)params_ptr; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    if (!g_fios_initialized) {
        memset(g_fios_fhs, 0, sizeof(g_fios_fhs));
        memset(g_fios_ops, 0, sizeof(g_fios_ops));
        g_fios_initialized = true;
    }
    fios_unlock();
    return BBIOS_FIOS_OK;
}

uint64_t bbios_thunk_sceFiosTerminate(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    bbios_fios2_reset();
    return BBIOS_FIOS_OK;
}

uint64_t bbios_thunk_sceFiosFileExistsSync(
    uint64_t attr_ptr, uint64_t path_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (path_ptr == 0) {
        fios_log_path_once("sceFiosFileExistsSync", false, NULL, NULL);
        return 0ULL;
    }

    const char *guest_path = (const char *)(uintptr_t)path_ptr;
    char host_path[1024];
    if (bbios_hle_translate_orbis_path(guest_path, host_path, sizeof(host_path)) != 0) {
        fios_log_path_once("sceFiosFileExistsSync", false, guest_path, NULL);
        return 0ULL;
    }
    bool exists = false;
    (void)query_host_file_size(host_path, NULL, &exists);
    fios_log_path_once("sceFiosFileExistsSync", exists, guest_path, host_path);
    return exists ? 1ULL : 0ULL;
}

uint64_t bbios_thunk_sceFiosFileGetSizeSync(
    uint64_t attr_ptr, uint64_t path_ptr, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    if (path_ptr == 0) {
        fios_log_path_once("sceFiosFileGetSizeSync", false, NULL, NULL);
        return (uint64_t)(int64_t)(-2136997876LL); /* SCE_FIOS_ERROR_BAD_PATH */
    }

    const char *guest_path = (const char *)(uintptr_t)path_ptr;
    char host_path[1024];
    if (bbios_hle_translate_orbis_path(guest_path, host_path, sizeof(host_path)) != 0) {
        fios_log_path_once("sceFiosFileGetSizeSync", false, guest_path, NULL);
        return (uint64_t)(int64_t)(-2136997876LL);
    }
    int64_t fsize = 0;
    if (query_host_file_size(host_path, &fsize, NULL) != 0) {
        fios_log_path_once("sceFiosFileGetSizeSync", false, guest_path, host_path);
        return (uint64_t)(int64_t)(-2136997876LL);
    }
    fios_log_path_once("sceFiosFileGetSizeSync", true, guest_path, host_path);
    return (uint64_t)fsize;
}

static uint64_t fios_fh_open_common(
    uint64_t attr_ptr, uint64_t out_fh_ptr, uint64_t path_ptr,
    uint64_t open_params_ptr, const char *fn_name
) {
    (void)attr_ptr;
    if (out_fh_ptr == 0 || path_ptr == 0) {
        fios_log_path_once(fn_name, false, (path_ptr != 0) ? (const char *)(uintptr_t)path_ptr : NULL, NULL);
        return BBIOS_FIOS_ERROR_BAD_PATH;
    }

    const char *guest_path = (const char *)(uintptr_t)path_ptr;
    char host_path[1024];
    if (bbios_hle_translate_orbis_path(guest_path, host_path, sizeof(host_path)) != 0) {
        fios_log_path_once(fn_name, false, guest_path, NULL);
        return BBIOS_FIOS_ERROR_BAD_PATH;
    }

    /* Check if openFlags in SceFiosOpenParams requests write/create (bit 1 = WRITE, bit 2 = CREATE) */
    const char *mode = "rb";
    if (open_params_ptr != 0) {
        uint32_t open_flags = *(const uint32_t *)(uintptr_t)open_params_ptr;
        if ((open_flags & 0x06U) == 0x06U) {
            mode = "w+b";
        } else if ((open_flags & 0x02U) != 0) {
            mode = "r+b";
        }
    }

    FILE *fp = fopen(host_path, mode);
    if (!fp && strcmp(mode, "r+b") == 0) {
        fp = fopen(host_path, "w+b");
    }
    if (!fp) {
        *(int32_t *)(uintptr_t)out_fh_ptr = -1;
        fios_log_path_once(fn_name, false, guest_path, host_path);
        return BBIOS_FIOS_ERROR_BAD_PATH;
    }

    int64_t fsize = 0;
    if (fios_seek64(fp, 0, SEEK_END) == 0) {
        fsize = fios_tell64(fp);
        (void)fios_seek64(fp, 0, SEEK_SET);
    }

    fios_lock();
    g_fios_initialized = true;
    for (int i = 0; i < BBIOS_MAX_FIOS_HANDLES; ++i) {
        if (!g_fios_fhs[i].in_use) {
            g_fios_fhs[i].in_use    = true;
            g_fios_fhs[i].fp        = fp;
            g_fios_fhs[i].file_size = fsize;
            snprintf(g_fios_fhs[i].host_path, sizeof(g_fios_fhs[i].host_path), "%s", host_path);
            int32_t fh = BBIOS_FIOS_FH_BASE + i;
            fios_unlock();
            *(int32_t *)(uintptr_t)out_fh_ptr = fh;
            fios_log_path_once(fn_name, true, guest_path, host_path);
            return BBIOS_FIOS_OK;
        }
    }
    fios_unlock();
    fclose(fp);
    fios_log_path_once(fn_name, false, guest_path, host_path);
    return BBIOS_FIOS_ERROR_OUT_OF_MEM;
}

uint64_t bbios_thunk_sceFiosFHOpenSync(
    uint64_t attr_ptr, uint64_t out_fh_ptr, uint64_t path_ptr,
    uint64_t open_params_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    return fios_fh_open_common(attr_ptr, out_fh_ptr, path_ptr, open_params_ptr, "sceFiosFHOpenSync");
}

uint64_t bbios_thunk_sceFiosFHReadSync(
    uint64_t attr_ptr, uint64_t fh, uint64_t buf_ptr,
    uint64_t length, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)r8; (void)r9; (void)ctx;
    if (buf_ptr == 0 || (int64_t)length < 0) {
        return (uint64_t)(int64_t)(-2136997875LL);
    }
    if (length == 0) return 0ULL;

    fios_lock();
    bbios_fios_fh_entry_t *ent = lookup_fh((int32_t)fh);
    if (!ent || !ent->fp) {
        fios_unlock();
        return (uint64_t)(int64_t)(-2136997875LL);
    }
    size_t got = fread((void *)(uintptr_t)buf_ptr, 1, (size_t)length, ent->fp);
    fios_unlock();
    return (uint64_t)got;
}

uint64_t bbios_thunk_sceFiosFHWriteSync(
    uint64_t attr_ptr, uint64_t fh, uint64_t buf_ptr,
    uint64_t length, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)r8; (void)r9; (void)ctx;
    if (buf_ptr == 0 || (int64_t)length < 0) {
        return (uint64_t)(int64_t)(-2136997875LL);
    }
    if (length == 0) return 0ULL;

    fios_lock();
    bbios_fios_fh_entry_t *ent = lookup_fh((int32_t)fh);
    if (!ent || !ent->fp) {
        fios_unlock();
        return (uint64_t)(int64_t)(-2136997875LL);
    }
    size_t put = fwrite((const void *)(uintptr_t)buf_ptr, 1, (size_t)length, ent->fp);
    fflush(ent->fp);
    int64_t pos = fios_tell64(ent->fp);
    if (pos > ent->file_size) ent->file_size = pos;
    fios_unlock();
    return (uint64_t)put;
}

uint64_t bbios_thunk_sceFiosFHSeek(
    uint64_t fh, uint64_t offset, uint64_t whence,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rcx; (void)r8; (void)r9; (void)ctx;
    int host_whence = SEEK_SET;
    if (whence == 1) host_whence = SEEK_CUR;
    else if (whence == 2) host_whence = SEEK_END;
    else if (whence != 0) return (uint64_t)(int64_t)(-1LL);

    fios_lock();
    bbios_fios_fh_entry_t *ent = lookup_fh((int32_t)fh);
    if (!ent || !ent->fp) {
        fios_unlock();
        return (uint64_t)(int64_t)(-1LL);
    }
    int64_t new_pos = -1;
    if (fios_seek64(ent->fp, (int64_t)offset, host_whence) == 0) {
        new_pos = fios_tell64(ent->fp);
    }
    fios_unlock();
    return (uint64_t)new_pos;
}

uint64_t bbios_thunk_sceFiosFHGetSizeSync(
    uint64_t attr_or_fh, uint64_t fh_arg, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bbios_fios_fh_entry_t *ent = lookup_fh((int32_t)fh_arg);
    if (!ent) {
        /* Fallback in case caller invoked 1-argument sceFiosFHGetSize(fh) form */
        ent = lookup_fh((int32_t)attr_or_fh);
    }
    int64_t sz = ent ? ent->file_size : -1LL;
    fios_unlock();
    return (uint64_t)sz;
}

uint64_t bbios_thunk_sceFiosFHGetSize(
    uint64_t fh, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bbios_fios_fh_entry_t *ent = lookup_fh((int32_t)fh);
    int64_t sz = ent ? ent->file_size : -1LL;
    fios_unlock();
    return (uint64_t)sz;
}

uint64_t bbios_thunk_sceFiosFHCloseSync(
    uint64_t attr_ptr, uint64_t fh, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)attr_ptr; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bbios_fios_fh_entry_t *ent = lookup_fh((int32_t)fh);
    if (!ent) {
        fios_unlock();
        return BBIOS_FIOS_ERROR_BAD_FH;
    }
    if (ent->fp) fclose(ent->fp);
    ent->fp     = NULL;
    ent->in_use = false;
    fios_unlock();
    return BBIOS_FIOS_OK;
}

/* --- Asynchronous SceFiosOp Handle Wrappers (Immediate NVMe/APFS Completion) --- */

uint64_t bbios_thunk_sceFiosFHOpen(
    uint64_t attr_ptr, uint64_t out_fh_ptr, uint64_t path_ptr,
    uint64_t open_params_ptr, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)r8; (void)r9; (void)ctx;
    uint64_t rc = fios_fh_open_common(attr_ptr, out_fh_ptr, path_ptr, open_params_ptr, "sceFiosFHOpen");
    fios_lock();
    int32_t op = alloc_completed_op((int32_t)rc, 0);
    fios_unlock();
    return (uint64_t)(uint32_t)op;
}

uint64_t bbios_thunk_sceFiosFHRead(
    uint64_t attr_ptr, uint64_t fh, uint64_t buf_ptr,
    uint64_t length, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    int64_t got = (int64_t)bbios_thunk_sceFiosFHReadSync(attr_ptr, fh, buf_ptr, length, r8, r9, ctx);
    fios_lock();
    int32_t err = (got >= 0) ? 0 : (int32_t)BBIOS_FIOS_ERROR_BAD_FH;
    int32_t op  = alloc_completed_op(err, (got >= 0) ? got : 0);
    fios_unlock();
    return (uint64_t)(uint32_t)op;
}

uint64_t bbios_thunk_sceFiosFHClose(
    uint64_t attr_ptr, uint64_t fh, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    uint64_t rc = bbios_thunk_sceFiosFHCloseSync(attr_ptr, fh, rdx, rcx, r8, r9, ctx);
    fios_lock();
    int32_t op = alloc_completed_op((int32_t)rc, 0);
    fios_unlock();
    return (uint64_t)(uint32_t)op;
}

static bbios_fios_op_entry_t *lookup_op(int32_t op) {
    int idx = op - BBIOS_FIOS_OP_BASE;
    if (idx < 0 || idx >= BBIOS_MAX_FIOS_OPS || !g_fios_ops[idx].in_use) {
        return NULL;
    }
    return &g_fios_ops[idx];
}

uint64_t bbios_thunk_sceFiosOpWait(
    uint64_t op, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bbios_fios_op_entry_t *ent = lookup_op((int32_t)op);
    uint64_t rc = ent ? (uint64_t)(uint32_t)ent->error_code : BBIOS_FIOS_ERROR_BAD_OP;
    fios_unlock();
    return rc;
}

uint64_t bbios_thunk_sceFiosOpIsDone(
    uint64_t op, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bool ok = (lookup_op((int32_t)op) != NULL);
    fios_unlock();
    return ok ? 1ULL : 0ULL;
}

uint64_t bbios_thunk_sceFiosOpGetError(
    uint64_t op, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    return bbios_thunk_sceFiosOpWait(op, rsi, rdx, rcx, r8, r9, ctx);
}

uint64_t bbios_thunk_sceFiosOpGetActualCount(
    uint64_t op, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bbios_fios_op_entry_t *ent = lookup_op((int32_t)op);
    int64_t cnt = ent ? ent->actual_count : 0;
    fios_unlock();
    return (uint64_t)cnt;
}

uint64_t bbios_thunk_sceFiosOpDelete(
    uint64_t op, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8, uint64_t r9, bbios_x64_context_t *ctx
) {
    (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    fios_lock();
    bbios_fios_op_entry_t *ent = lookup_op((int32_t)op);
    if (ent) ent->in_use = false;
    fios_unlock();
    return BBIOS_FIOS_OK;
}

void bbios_register_fios2_nids(void) {
    /* Synchronous FIOS2 API */
    bbios_hle_register_nid("libSceFios2", "wAKZ-det+yo", "sceFiosInitialize", bbios_thunk_sceFiosInitialize);
    bbios_hle_register_nid("libSceFios2", "3HAgZPl1v+4", "sceFiosTerminate", bbios_thunk_sceFiosTerminate);
    bbios_hle_register_nid("libSceFios2", "NwOHMRM2Ppw", "sceFiosFileExistsSync", bbios_thunk_sceFiosFileExistsSync);
    bbios_hle_register_nid("libSceFios2", "zF8-CRvRXnM", "sceFiosFileGetSizeSync", bbios_thunk_sceFiosFileGetSizeSync);
    bbios_hle_register_nid("libSceFios2", "b44anV2D7K0", "sceFiosFHOpenSync", bbios_thunk_sceFiosFHOpenSync);
    bbios_hle_register_nid("libSceFios2", "Bn2ZF4ZjeuQ", "sceFiosFHReadSync", bbios_thunk_sceFiosFHReadSync);
    bbios_hle_register_nid("libSceFios2", "Kl-TbrDU9YM", "sceFiosFHWriteSync", bbios_thunk_sceFiosFHWriteSync);
    bbios_hle_register_nid("libSceFios2", "xReSebwKApA", "sceFiosFHSeek", bbios_thunk_sceFiosFHSeek);
    bbios_hle_register_nid("libSceFios2", "0gNvCK4MvIE", "sceFiosFHGetSizeSync", bbios_thunk_sceFiosFHGetSizeSync);
    bbios_hle_register_nid("libSceFios2", "FdjoqFQOlt0", "sceFiosFHGetSize", bbios_thunk_sceFiosFHGetSize);
    bbios_hle_register_nid("libSceFios2", "AOujSGqU+ms", "sceFiosFHCloseSync", bbios_thunk_sceFiosFHCloseSync);

    /* Asynchronous SceFiosOp Handle API */
    bbios_hle_register_nid("libSceFios2", "er6TkQFUvp0", "sceFiosFHOpen", bbios_thunk_sceFiosFHOpen);
    bbios_hle_register_nid("libSceFios2", "cg-VoPqZYss", "sceFiosFHRead", bbios_thunk_sceFiosFHRead);
    bbios_hle_register_nid("libSceFios2", "5sYNBNK+W3g", "sceFiosFHClose", bbios_thunk_sceFiosFHClose);
    bbios_hle_register_nid("libSceFios2", "SnoQQWnGK9I", "sceFiosOpWait", bbios_thunk_sceFiosOpWait);
    bbios_hle_register_nid("libSceFios2", "bfgo2Otmqz0", "sceFiosOpIsDone", bbios_thunk_sceFiosOpIsDone);
    bbios_hle_register_nid("libSceFios2", "X+7rIfY97Ps", "sceFiosOpGetError", bbios_thunk_sceFiosOpGetError);
    bbios_hle_register_nid("libSceFios2", "+FRvKknUj1I", "sceFiosOpGetActualCount", bbios_thunk_sceFiosOpGetActualCount);
    bbios_hle_register_nid("libSceFios2", "5cyEcilO-J0", "sceFiosOpDelete", bbios_thunk_sceFiosOpDelete);
}
