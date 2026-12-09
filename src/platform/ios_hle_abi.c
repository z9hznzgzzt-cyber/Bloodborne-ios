#include "../hle/orbis_hle_internal.h"

#include <stdio.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32) && defined(__has_include)
#if __has_include(<dirent.h>) && __has_include(<strings.h>)
#include <dirent.h>
#include <strings.h>
#define BBIOS_HAS_POSIX_DIRENT 1
#endif
#endif

/*
 * Orbis Universal 701-NID Trampoline Dispatcher & Call Trace Telemetry
 *
 * Maps both natively implemented HLE symbols (libc, libkernel, libSceFios2, libScePad, etc.)
 * and dynamically auto-stubbed NIDs into [BBIOS_HLE_TRAMPOLINE_BASE, ...) with zero JIT.
 */
#define BBIOS_MAX_HLE_SYMBOLS    4096
#define BBIOS_NID_ARENA_CAPACITY 131072U

static bbios_hle_symbol_t             g_symbols[BBIOS_MAX_HLE_SYMBOLS];
static size_t                         g_symbol_count         = 0;

static int32_t                        g_sym_to_trace_idx[BBIOS_MAX_HLE_SYMBOLS];
static bbios_hle_trace_entry_t        g_trace_entries[BBIOS_MAX_HLE_SYMBOLS];
static size_t                         g_trace_count          = 0;
static atomic_bool                    g_reached_video_or_gnm = false;
static atomic_flag                    g_entry_trace_lock = ATOMIC_FLAG_INIT;
static atomic_uint                    g_auto_stub_boot_logs = 0U;

#define BBIOS_MAX_AUTO_STUB_BOOT_LOGS 32U

static char                           g_nid_str_arena[BBIOS_NID_ARENA_CAPACITY];
static size_t                         g_nid_str_used         = 0;

static char                           g_documents_path[1024] = {0};
static char                           g_dvdroot_path[1024]   = {0};
static char                           g_asset_root[1024]     = {0};
static char                           g_savedata_path[1024]  = {0};
static bbios_guest_thread_runner_fn_t g_thread_runner        = NULL;
static bbios_guest_compar_runner_fn_t g_compar_runner        = NULL;
static void (*g_boot_log)(const char *);

void bbios_hle_set_boot_logger(void (*logger)(const char *)) {
    g_boot_log = logger;
}

void bbios_hle_boot_log(const char *message) {
    if (g_boot_log && message) {
        g_boot_log(message);
    }
}

void bbios_hle_set_guest_thread_runner(bbios_guest_thread_runner_fn_t runner) {
    g_thread_runner = runner;
}

bbios_guest_thread_runner_fn_t bbios_hle_get_guest_thread_runner(void) {
    return g_thread_runner;
}

void bbios_hle_set_guest_compar_runner(bbios_guest_compar_runner_fn_t runner) {
    g_compar_runner = runner;
}

bbios_guest_compar_runner_fn_t bbios_hle_get_guest_compar_runner(void) {
    return g_compar_runner;
}

static const char *intern_arena_string(const char *str) {
    if (!str) str = "";
    size_t len = strlen(str) + 1U;
    if (g_nid_str_used + len > BBIOS_NID_ARENA_CAPACITY) {
        return "auto_stub:overflow";
    }
    char *dst = &g_nid_str_arena[g_nid_str_used];
    memcpy(dst, str, len);
    g_nid_str_used += len;
    return dst;
}

static uint64_t hle_universal_auto_stub(
    uint64_t rdi, uint64_t rsi, uint64_t rdx,
    uint64_t rcx, uint64_t r8,  uint64_t r9,
    bbios_x64_context_t *ctx
) {
    (void)rdi; (void)rsi; (void)rdx; (void)rcx; (void)r8; (void)r9; (void)ctx;
    return BBIOS_ORBIS_OK;
}

static bool has_parent_traversal(const char *rel) {
    const char *p = rel;
    while (*p != '\0') {
        while (*p == '/' || *p == '\\') p++;
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\\' || p[2] == '\0')) {
            return true;
        }
        while (*p != '\0' && *p != '/' && *p != '\\') p++;
    }
    return false;
}

static int join_normalized_path(const char *root, const char *suffix, char *out_buf, size_t out_size) {
    if (!root || !out_buf || out_size == 0) return -1;
    while (suffix && (*suffix == '/' || *suffix == '\\')) {
        suffix++;
    }
    if (suffix && has_parent_traversal(suffix)) {
        return -1;
    }

    int written = 0;
    if (!suffix || *suffix == '\0') {
        written = snprintf(out_buf, out_size, "%s", root);
    } else {
        written = snprintf(out_buf, out_size, "%s/%s", root, suffix);
    }
    if (written < 0 || (size_t)written >= out_size) {
        return -1;
    }

    for (size_t i = 0; out_buf[i] != '\0'; ++i) {
        if (out_buf[i] == '\\') {
            out_buf[i] = '/';
        }
    }
    return 0;
}

static unsigned host_path_type(const char *path) {
#if defined(_WIN32)
    struct __stat64 info;
    if (_stat64(path, &info) != 0) return 0;
#else
    struct stat info;
    if (stat(path, &info) != 0) return 0;
#endif
    return (unsigned)info.st_mode & 0170000U;
}

int bbios_hle_find_game_root(const char *documents, char *out_path, size_t out_size) {
    const char *const candidates[] = {"games", "dvdroot_ps4"};
    char executable[1200];
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (join_normalized_path(documents, candidates[i], out_path, out_size) == 0 &&
            join_normalized_path(out_path, "eboot.bin", executable, sizeof(executable)) == 0 &&
            host_path_type(executable) == 0100000U) return 0;
    }
    if (out_path && out_size) out_path[0] = '\0';
    return -1;
}

static void resolve_case_insensitive_posix(const char *root, char *full_path, size_t full_size) {
#if defined(BBIOS_HAS_POSIX_DIRENT)
    if (!root || !full_path || !root[0] || host_path_type(full_path) != 0) return;
    const size_t root_len = strlen(root);
    if (strncmp(full_path, root, root_len) != 0 || full_path[root_len] != '/') return;
    char current[1024];
    if (root_len >= sizeof(current)) return;
    memcpy(current, root, root_len + 1U);
    char rel[1024];
    snprintf(rel, sizeof(rel), "%s", full_path + root_len + 1U);
    char *cursor = rel;
    while (*cursor) {
        while (*cursor == '/') cursor++;
        if (!*cursor) break;
        char *slash = strchr(cursor, '/');
        if (slash) *slash = '\0';
        char candidate[1024];
        snprintf(candidate, sizeof(candidate), "%s/%s", current, cursor);
        if (host_path_type(candidate) != 0) {
            snprintf(current, sizeof(current), "%s", candidate);
        } else {
            DIR *dir = opendir(current);
            bool matched = false;
            if (dir) {
                struct dirent *ent;
                while ((ent = readdir(dir)) != NULL) {
                    if (strcasecmp(ent->d_name, cursor) == 0) {
                        snprintf(candidate, sizeof(candidate), "%s/%s", current, ent->d_name);
                        snprintf(current, sizeof(current), "%s", candidate);
                        matched = true;
                        break;
                    }
                }
                closedir(dir);
            }
            if (!matched) {
                snprintf(current, sizeof(current), "%s", candidate);
            }
        }
        if (!slash) break;
        cursor = slash + 1;
    }
    if (strlen(current) < full_size) {
        memcpy(full_path, current, strlen(current) + 1U);
    }
#else
    (void)root; (void)full_path; (void)full_size;
#endif
}

static int join_app_path(const char *relative, char *out_path, size_t out_size) {
    const int result = join_normalized_path(g_dvdroot_path, relative, out_path, out_size);
    if (result != 0) return result;
    if (host_path_type(out_path)) return 0;
    resolve_case_insensitive_posix(g_dvdroot_path, out_path, out_size);
    if (host_path_type(out_path) || strcmp(g_dvdroot_path, g_asset_root) == 0) return 0;
    char nested[2048];
    if (join_normalized_path(g_asset_root, relative, nested, sizeof(nested)) == 0) {
        if (!host_path_type(nested)) {
            resolve_case_insensitive_posix(g_asset_root, nested, sizeof(nested));
        }
        if (host_path_type(nested) && strlen(nested) < out_size) {
            memcpy(out_path, nested, strlen(nested) + 1);
        }
    }
    return 0;
}

int bbios_hle_translate_orbis_path(const char *orbis_path, char *out_host_path, size_t out_size) {
    if (!orbis_path || !out_host_path || out_size == 0 || orbis_path[0] == '\0') {
        return -1;
    }

    const char *p = orbis_path;
    while (p[0] == '/' && p[1] == '/') {
        p++;
    }

    if (strncmp(p, "/app0", 5) == 0 && (p[5] == '/' || p[5] == '\\' || p[5] == '\0')) {
        const char *relative = p + 5;
        /* A game may include the asset-root name explicitly under /app0. */
        const char *component = relative;
        while (*component == '/' || *component == '\\') component++;
        if (strncmp(component, "dvdroot_ps4", 11) == 0 &&
            (component[11] == '/' || component[11] == '\\' || component[11] == '\0')) {
            int r = join_normalized_path(g_asset_root, component + 11, out_host_path, out_size);
            if (r == 0 && !host_path_type(out_host_path)) {
                resolve_case_insensitive_posix(g_asset_root, out_host_path, out_size);
            }
            return r;
        }
        return join_app_path(relative, out_host_path, out_size);
    }
    if (strncmp(p, "/dvdroot_ps4", 12) == 0 && (p[12] == '/' || p[12] == '\\' || p[12] == '\0')) {
        return join_normalized_path(g_asset_root, p + 12, out_host_path, out_size);
    }
    if (strncmp(p, "dvdroot_ps4", 11) == 0 && (p[11] == '/' || p[11] == '\\' || p[11] == '\0')) {
        return join_normalized_path(g_asset_root, p + 11, out_host_path, out_size);
    }
    if (strncmp(p, "/savedata0", 10) == 0 && (p[10] == '/' || p[10] == '\\' || p[10] == '\0')) {
        return join_normalized_path(g_savedata_path, p + 10, out_host_path, out_size);
    }
    if (strncmp(p, "/temp0", 6) == 0 && (p[6] == '/' || p[6] == '\\' || p[6] == '\0')) {
        char temp_root[1024];
        snprintf(temp_root, sizeof(temp_root), "%s/temp0", g_documents_path);
        return join_normalized_path(temp_root, p + 6, out_host_path, out_size);
    }
    if (strncmp(p, "/download0", 10) == 0 && (p[10] == '/' || p[10] == '\\' || p[10] == '\0')) {
        char dl_root[1024];
        snprintf(dl_root, sizeof(dl_root), "%s/download0", g_documents_path);
        return join_normalized_path(dl_root, p + 10, out_host_path, out_size);
    }

    if (p[0] != '/' && !(p[0] != '\0' && p[1] == ':')) {
        return join_app_path(p, out_host_path, out_size);
    }

    return -1;
}

void bbios_hle_init(const char *ios_documents_dir) {
    g_symbol_count         = 0;
    g_trace_count          = 0;
    g_nid_str_used         = 0;
    g_reached_video_or_gnm = false;
    atomic_store_explicit(&g_auto_stub_boot_logs, 0U, memory_order_relaxed);

    memset(g_symbols, 0, sizeof(g_symbols));
    memset(g_trace_entries, 0, sizeof(g_trace_entries));
    for (size_t i = 0; i < BBIOS_MAX_HLE_SYMBOLS; ++i) {
        g_sym_to_trace_idx[i] = -1;
    }

    if (ios_documents_dir && ios_documents_dir[0] != '\0') {
        snprintf(g_documents_path, sizeof(g_documents_path), "%s", ios_documents_dir);
        snprintf(g_dvdroot_path, sizeof(g_dvdroot_path), "%s/dvdroot_ps4", ios_documents_dir);
        snprintf(g_savedata_path, sizeof(g_savedata_path), "%s/saves/CUSA03173", ios_documents_dir);
    } else {
        snprintf(g_documents_path, sizeof(g_documents_path), ".");
        snprintf(g_dvdroot_path, sizeof(g_dvdroot_path), "./dvdroot_ps4");
        snprintf(g_savedata_path, sizeof(g_savedata_path), "./saves/CUSA03173");
    }
    if (bbios_hle_find_game_root(g_documents_path, g_dvdroot_path, sizeof(g_dvdroot_path)) != 0) {
        join_normalized_path(g_documents_path, "dvdroot_ps4", g_dvdroot_path, sizeof(g_dvdroot_path));
    }
    if (join_normalized_path(g_dvdroot_path, "dvdroot_ps4", g_asset_root, sizeof(g_asset_root)) != 0 ||
        host_path_type(g_asset_root) != 0040000U) {
        snprintf(g_asset_root, sizeof(g_asset_root), "%s", g_dvdroot_path);
    }

    /* Reset subsystem tables cleanly before registering NIDs */
    bbios_libkernel_reset();
    bbios_darwin_sync_reset();
    bbios_fios2_reset();
    bbios_subsystems_reset();
    bbios_libc_reset();
    bbios_relocator_reset();

    /* Register all authentic PlayStation 4 Orbis NIDs across HLE modules */
    bbios_register_libc_nids();
    bbios_register_libkernel_nids();
    bbios_register_darwin_sync_nids();
    bbios_register_fios2_nids();
    bbios_register_subsystem_nids();
}

uint64_t bbios_hle_register_nid(
    const char *module_name,
    const char *nid,
    const char *debug_name,
    bbios_hle_thunk_fn_t fn
) {
    if (!nid || !fn) {
        return 0;
    }

    for (size_t i = 0; i < g_symbol_count; ++i) {
        bool same_nid = (g_symbols[i].nid && strcmp(g_symbols[i].nid, nid) == 0);
        bool same_mod = (!module_name || !g_symbols[i].module_name ||
                         strcmp(g_symbols[i].module_name, module_name) == 0);
        if (same_nid && same_mod) {
            g_symbols[i].debug_name = debug_name;
            g_symbols[i].handler    = fn;
            return g_symbols[i].trampoline_rip;
        }
    }

    if (g_symbol_count >= BBIOS_MAX_HLE_SYMBOLS) {
        return 0;
    }

    uint64_t tramp = BBIOS_HLE_TRAMPOLINE_BASE + (g_symbol_count * BBIOS_HLE_TRAMPOLINE_STEP);
    g_symbols[g_symbol_count].module_name    = module_name;
    g_symbols[g_symbol_count].nid            = nid;
    g_symbols[g_symbol_count].debug_name     = debug_name;
    g_symbols[g_symbol_count].trampoline_rip = tramp;
    g_symbols[g_symbol_count].handler        = fn;
    g_sym_to_trace_idx[g_symbol_count]       = -1;
    g_symbol_count++;
    return tramp;
}

uint64_t bbios_hle_lookup_nid(const char *module_name, const char *nid) {
    if (!nid) return 0;
    for (size_t i = 0; i < g_symbol_count; ++i) {
        if (g_symbols[i].nid && strcmp(g_symbols[i].nid, nid) == 0) {
            if (!module_name || !g_symbols[i].module_name ||
                strcmp(g_symbols[i].module_name, module_name) == 0) {
                return g_symbols[i].trampoline_rip;
            }
        }
    }
    return 0;
}

uint64_t bbios_hle_resolve_or_stub_nid_ex(
    const char *module_name,
    const char *nid,
    bool       *out_was_auto_stubbed
) {
    if (out_was_auto_stubbed) *out_was_auto_stubbed = false;
    if (!nid || nid[0] == '\0') return 0;

    /* 1. Exact (module_name, nid) match */
    uint64_t existing = bbios_hle_lookup_nid(module_name, nid);
    if (existing != 0) {
        return existing;
    }

    /* 2. Module-agnostic NID fallback (e.g. libSceGnmDriver_padebug vs libSceGnmDriver) */
    existing = bbios_hle_lookup_nid(NULL, nid);
    if (existing != 0) {
        return existing;
    }

    /* 3. Synthesize persistent logged auto-stub */
    const char *safe_mod  = intern_arena_string((module_name && module_name[0] != '\0') ? module_name : "unknown");
    const char *safe_nid  = intern_arena_string(nid);
    char        dbg_tmp[128];
    snprintf(dbg_tmp, sizeof(dbg_tmp), "auto_stub:%s:%s", safe_mod, safe_nid);
    const char *safe_dbg  = intern_arena_string(dbg_tmp);

    uint64_t tramp = bbios_hle_register_nid(safe_mod, safe_nid, safe_dbg, hle_universal_auto_stub);
    if (tramp != 0 && out_was_auto_stubbed) {
        *out_was_auto_stubbed = true;
    }
    return tramp;
}

uint64_t bbios_hle_resolve_or_stub_nid(const char *module_name, const char *nid) {
    return bbios_hle_resolve_or_stub_nid_ex(module_name, nid, NULL);
}

size_t bbios_hle_get_symbol_count(void) {
    return g_symbol_count;
}

const bbios_hle_symbol_t *bbios_hle_get_symbol_at(size_t index) {
    if (index >= g_symbol_count) {
        return NULL;
    }
    return &g_symbols[index];
}

size_t bbios_hle_get_unique_called_count(void) {
    return g_trace_count;
}

const bbios_hle_trace_entry_t *bbios_hle_get_unique_called_at(size_t idx) {
    if (idx >= g_trace_count) {
        return NULL;
    }
    return &g_trace_entries[idx];
}

bool bbios_hle_reached_video_or_gnm(void) {
    return g_reached_video_or_gnm;
}

bool bbios_hle_try_dispatch(bbios_x64_context_t *ctx) {
    if (!ctx || ctx->rip < BBIOS_HLE_TRAMPOLINE_BASE) {
        return false;
    }

    uint64_t offset = ctx->rip - BBIOS_HLE_TRAMPOLINE_BASE;
    if ((offset % BBIOS_HLE_TRAMPOLINE_STEP) != 0) {
        return false;
    }

    size_t idx = (size_t)(offset / BBIOS_HLE_TRAMPOLINE_STEP);
    if (idx >= g_symbol_count || !g_symbols[idx].handler) {
        return false;
    }

    /* Record chronological call trace & VideoOut / GnmDriver milestone */
    while (atomic_flag_test_and_set_explicit(&g_entry_trace_lock, memory_order_acquire)) {}
    int32_t t_idx = g_sym_to_trace_idx[idx];
    const bool first_call = t_idx < 0 && g_trace_count < BBIOS_MAX_HLE_SYMBOLS;
    if (first_call) {
        t_idx = (int32_t)g_trace_count++;
        g_sym_to_trace_idx[idx]             = t_idx;
        g_trace_entries[t_idx].module_name  = g_symbols[idx].module_name;
        g_trace_entries[t_idx].nid          = g_symbols[idx].nid;
        g_trace_entries[t_idx].debug_name   = g_symbols[idx].debug_name;
        g_trace_entries[t_idx].call_count   = 1ULL;
        g_trace_entries[t_idx].first_arg0   = ctx->rdi;

        const char *mod = g_symbols[idx].module_name;
        if (mod && (strncmp(mod, "libSceVideoOut", 14) == 0 ||
                    strncmp(mod, "libSceGnmDriver", 15) == 0)) {
            g_reached_video_or_gnm = true;
        }
    } else if (t_idx >= 0) {
        g_trace_entries[t_idx].call_count++;
    }
    atomic_flag_clear_explicit(&g_entry_trace_lock, memory_order_release);
    if (first_call && g_boot_log && g_symbols[idx].handler == hle_universal_auto_stub) {
        unsigned prev = atomic_load_explicit(&g_auto_stub_boot_logs, memory_order_relaxed);
        while (prev < BBIOS_MAX_AUTO_STUB_BOOT_LOGS &&
               !atomic_compare_exchange_weak_explicit(
                   &g_auto_stub_boot_logs, &prev, prev + 1U,
                   memory_order_relaxed, memory_order_relaxed)) {
        }
        if (prev < BBIOS_MAX_AUTO_STUB_BOOT_LOGS) {
            const char *mod = (g_symbols[idx].module_name && g_symbols[idx].module_name[0] != '\0')
                ? g_symbols[idx].module_name : "unknown";
            const char *nid = (g_symbols[idx].nid && g_symbols[idx].nid[0] != '\0')
                ? g_symbols[idx].nid : "?";
            char line[192];
            snprintf(line, sizeof(line), "HLE | auto-stub | %s!%s", mod, nid);
            bbios_hle_boot_log(line);
        }
    }
    if (first_call && g_boot_log && g_symbols[idx].debug_name &&
        strcmp(g_symbols[idx].debug_name, "sceGnmDingDong") == 0) {
        g_boot_log("GNM | notificacao de fila de computacao");
    }

    uint64_t entry_rip = ctx->rip;
#if defined(BBIOS_TRACE_BOOT)
    extern void bbios_test_boot_hle(uint64_t, const char *, bool, uint64_t);
    bbios_test_boot_hle(idx, g_symbols[idx].debug_name, false, 0);
#endif

    /* Bridge PS4 System V AMD64 registers -> Host ARM64 HLE C17 function */
    ctx->rax = g_symbols[idx].handler(
        ctx->rdi,
        ctx->rsi,
        ctx->rdx,
        ctx->rcx,
        ctx->r8,
        ctx->r9,
        ctx
    );
    if (first_call && g_boot_log && g_symbols[idx].debug_name &&
        strcmp(g_symbols[idx].debug_name, "sceKernelQueryMemoryProtection") == 0) {
        char line[128];
        snprintf(line, sizeof(line), "HLE | sceKernelQueryMemoryProtection | status=0x%08x",
                 (uint32_t)ctx->rax);
        g_boot_log(line);
    }
#if defined(BBIOS_TRACE_BOOT)
    bbios_test_boot_hle(idx, g_symbols[idx].debug_name, true, ctx->rax);
#endif

    /*
     * Simulate x86-64 RET unless the handler explicitly redirected control flow
     * (e.g. exit/_Exit/abort setting ctx->rip = 0, or longjmp restoring saved RIP/RSP).
     */
    if (ctx->rip == entry_rip) {
        if (ctx->rsp == 0ULL) {
            ctx->rip = 0ULL;
        } else {
            memcpy(&ctx->rip, (const void *)(uintptr_t)ctx->rsp, sizeof(uint64_t));
            ctx->rsp += 8ULL;
        }
    }
    return true;
}

const char *bbios_hle_get_dvdroot_path(void) {
    return g_dvdroot_path;
}

const char *bbios_hle_get_savedata_path(void) {
    return g_savedata_path;
}

const char *bbios_hle_get_documents_path(void) {
    return g_documents_path;
}
