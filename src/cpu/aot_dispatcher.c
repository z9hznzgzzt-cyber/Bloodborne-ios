#include "bbios/bbios_cpu.h"
#include "bbios/bbios_hle.h"
#include "bbios/bbios_memory.h"

#include <stdatomic.h>
#include <string.h>

#if defined(__APPLE__)
extern bool bbios_mem_is_mapped(uint64_t address, size_t size) __attribute__((weak_import));
#elif defined(_MSC_VER)
bool bbios_mem_is_mapped_default(uint64_t address, size_t size);
bool bbios_mem_is_mapped_default(uint64_t address, size_t size) {
    return address >= 0x1000ULL && size > 0U && address <= UINT64_MAX - (uint64_t)size;
}
#pragma comment(linker, "/alternatename:bbios_mem_is_mapped=bbios_mem_is_mapped_default")
#endif

/*
 * ARM64 Static AOT Function Dispatcher & Trap Diagnostics for Bloodborne-iOS (100% Zero-JIT).
 *
 * Hot path:
 *   1. Lock-free per-thread 65536-slot direct-mapped cache indexed by `(rva >> 2) & 0xFFFF`.
 *   2. Cold-miss fallback: O(log N) binary search across sorted `bbios_aot_func_entry_t`
 *      tables emitted from `eboot.bin`'s PT_GNU_EH_FRAME FDE catalog, plus dynamic entries.
 *   3. Nested sub-frame execution loop inside `bbios_aot_indirect_call` so any mix of
 *      AOT functions, mid-function fallbacks, HLE trampolines, and Zero-JIT interpreted
 *      C++ `.init_array` constructors / virtual methods returns cleanly to `return_rip`.
 */

#define BBIOS_MAX_STATIC_AOT_TABLES 64U
#define BBIOS_MAX_DYNAMIC_AOT_FUNCS 8192U
#define BBIOS_DEFAULT_IMAGE_WINDOW  0x100000000ULL /* 4 GiB canonical eboot RVA window */
#define BBIOS_RIP_RING_SIZE         16U
#define BBIOS_RIP_RING_MASK         (BBIOS_RIP_RING_SIZE - 1U)

typedef struct bbios_aot_cache_slot {
    uint64_t       tag_rva;
    uint64_t       generation;
    bbios_aot_fn_t fn;
} bbios_aot_cache_slot_t;

typedef struct bbios_aot_table_shard {
    const bbios_aot_func_entry_t *entries;
    size_t                        count;
    bool                          is_sorted;
} bbios_aot_table_shard_t;

typedef struct bbios_dyn_aot_entry {
    uint64_t       key_addr;
    bbios_aot_fn_t fn;
    const char    *name;
} bbios_dyn_aot_entry_t;

static atomic_flag             g_aot_reg_lock  = ATOMIC_FLAG_INIT;
static atomic_flag             g_trap_lock     = ATOMIC_FLAG_INIT;
static _Atomic uint64_t        g_aot_generation = 1ULL;
static _Atomic size_t          g_indirect_step_budget = BBIOS_DEFAULT_INDIRECT_STEP_BUDGET;

static bbios_aot_table_shard_t g_static_shards[BBIOS_MAX_STATIC_AOT_TABLES];
static size_t                  g_static_shard_count = 0;

static bbios_dyn_aot_entry_t   g_dyn_entries[BBIOS_MAX_DYNAMIC_AOT_FUNCS];
static size_t                  g_dyn_count = 0;

static _Atomic uint64_t        g_tel_registered_funcs    = 0ULL;
static _Atomic uint64_t        g_tel_direct_dispatches   = 0ULL;
static _Atomic uint64_t        g_tel_indirect_cache_hits = 0ULL;
static _Atomic uint64_t        g_tel_interp_insts        = 0ULL;
static _Atomic uint64_t        g_tel_hle_calls           = 0ULL;

static bbios_trap_info_t       g_last_trap_info;

static _Thread_local bbios_aot_cache_slot_t tls_aot_cache[BBIOS_AOT_CACHE_SIZE];
static _Thread_local uint32_t               tls_indirect_depth = 0U;
static _Thread_local uint64_t               tls_rip_ring[BBIOS_RIP_RING_SIZE];
static _Thread_local uint32_t               tls_rip_ring_head = 0U;
static _Thread_local uint32_t               tls_rip_ring_count = 0U;
static _Thread_local uint64_t               tls_tel_direct_dispatches = 0ULL;
static _Thread_local uint64_t               tls_tel_indirect_cache_hits = 0ULL;
static _Thread_local uint64_t               tls_tel_interp_insts = 0ULL;
static _Thread_local uint64_t               tls_tel_hle_calls = 0ULL;

#define BBIOS_TLS_TEL_FLUSH_MASK 0xFFFULL

static inline void tel_bump(_Atomic uint64_t *global_cnt, uint64_t *tls_cnt) {
    uint64_t v = ++(*tls_cnt);
    if ((v & BBIOS_TLS_TEL_FLUSH_MASK) == 0ULL) {
        atomic_fetch_add_explicit(global_cnt, BBIOS_TLS_TEL_FLUSH_MASK + 1ULL, memory_order_relaxed);
        *tls_cnt = 0ULL;
    }
}

static inline void tel_flush_tls_to_global(void) {
    if (tls_tel_direct_dispatches) {
        atomic_fetch_add_explicit(&g_tel_direct_dispatches, tls_tel_direct_dispatches, memory_order_relaxed);
        tls_tel_direct_dispatches = 0ULL;
    }
    if (tls_tel_indirect_cache_hits) {
        atomic_fetch_add_explicit(&g_tel_indirect_cache_hits, tls_tel_indirect_cache_hits, memory_order_relaxed);
        tls_tel_indirect_cache_hits = 0ULL;
    }
    if (tls_tel_interp_insts) {
        atomic_fetch_add_explicit(&g_tel_interp_insts, tls_tel_interp_insts, memory_order_relaxed);
        tls_tel_interp_insts = 0ULL;
    }
    if (tls_tel_hle_calls) {
        atomic_fetch_add_explicit(&g_tel_hle_calls, tls_tel_hle_calls, memory_order_relaxed);
        tls_tel_hle_calls = 0ULL;
    }
}

static inline void aot_lock_acquire(void) {
    while (atomic_flag_test_and_set_explicit(&g_aot_reg_lock, memory_order_acquire)) {
        /* Short registration-only spin; hot dispatch path is 100% lock-free. */
    }
}

static inline void aot_lock_release(void) {
    atomic_flag_clear_explicit(&g_aot_reg_lock, memory_order_release);
}

static inline void trap_lock_acquire(void) {
    while (atomic_flag_test_and_set_explicit(&g_trap_lock, memory_order_acquire)) {
    }
}

static inline void trap_lock_release(void) {
    atomic_flag_clear_explicit(&g_trap_lock, memory_order_release);
}

static inline uint64_t compute_guest_rva(const bbios_x64_context_t *ctx, uint64_t target_rip) {
    if (ctx != NULL && ctx->guest_image_base != NULL) {
        uint64_t base = (uint64_t)(uintptr_t)ctx->guest_image_base;
        if (target_rip >= base) {
            return target_rip - base;
        }
        return target_rip;
    }
    if (target_rip >= BBIOS_EBOOT_DEFAULT_BASE &&
        target_rip < (BBIOS_EBOOT_DEFAULT_BASE + BBIOS_DEFAULT_IMAGE_WINDOW)) {
        return target_rip - BBIOS_EBOOT_DEFAULT_BASE;
    }
    return target_rip;
}

static inline void safe_push_u64(uint64_t rsp_addr, uint64_t val) {
    if ((rsp_addr & 7ULL) == 0ULL) {
        atomic_store_explicit((_Atomic uint64_t *)(uintptr_t)rsp_addr, val, memory_order_release);
    } else {
        atomic_thread_fence(memory_order_release);
        memcpy((void *)(uintptr_t)rsp_addr, &val, sizeof(val));
    }
}

static inline uint64_t safe_pop_u64(uint64_t rsp_addr) {
    if ((rsp_addr & 7ULL) == 0ULL) {
        return atomic_load_explicit((const _Atomic uint64_t *)(uintptr_t)rsp_addr, memory_order_acquire);
    }
    uint64_t v = 0ULL;
    memcpy(&v, (const void *)(uintptr_t)rsp_addr, sizeof(v));
    atomic_thread_fence(memory_order_acquire);
    return v;
}

static bbios_aot_fn_t bsearch_static_shard(
    const bbios_aot_table_shard_t *shard,
    uint64_t                       rva
) {
    if (shard->entries == NULL || shard->count == 0U) {
        return NULL;
    }

    if (shard->is_sorted) {
        size_t lo = 0U;
        size_t hi = shard->count;
        while (lo < hi) {
            size_t mid = lo + ((hi - lo) >> 1U);
            uint64_t mid_rva = shard->entries[mid].guest_rva;
            if (mid_rva == rva) {
                return shard->entries[mid].fn;
            }
            if (mid_rva < rva) {
                lo = mid + 1U;
            } else {
                hi = mid;
            }
        }
        return NULL;
    }

    for (size_t i = 0U; i < shard->count; ++i) {
        if (shard->entries[i].guest_rva == rva) {
            return shard->entries[i].fn;
        }
    }
    return NULL;
}

static bbios_aot_fn_t bsearch_dynamic_entries(uint64_t key_addr) {
    size_t lo = 0U;
    size_t hi = g_dyn_count;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1U);
        uint64_t mid_key = g_dyn_entries[mid].key_addr;
        if (mid_key == key_addr) {
            return g_dyn_entries[mid].fn;
        }
        if (mid_key < key_addr) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

static bbios_aot_fn_t lookup_aot_internal(
    const bbios_x64_context_t *ctx,
    uint64_t                   target_rip,
    bool                      *out_cache_hit
) {
    if (g_static_shard_count == 0U && g_dyn_count == 0U) {
        if (out_cache_hit != NULL) {
            *out_cache_hit = false;
        }
        return NULL;
    }

    uint64_t rva = compute_guest_rva(ctx, target_rip);
    size_t cache_idx = (size_t)((rva >> 2U) & BBIOS_AOT_CACHE_MASK);
    uint64_t cur_gen = atomic_load_explicit(&g_aot_generation, memory_order_acquire);

    bbios_aot_cache_slot_t *slot = &tls_aot_cache[cache_idx];
    if (slot->generation == cur_gen && slot->tag_rva == rva) {
        if (slot->fn != NULL) {
            if (out_cache_hit != NULL) {
                *out_cache_hit = true;
            }
            tel_bump(&g_tel_indirect_cache_hits, &tls_tel_indirect_cache_hits);
        } else if (out_cache_hit != NULL) {
            *out_cache_hit = false;
        }
        return slot->fn;
    }

    if (out_cache_hit != NULL) {
        *out_cache_hit = false;
    }

    aot_lock_acquire();
    cur_gen = atomic_load_explicit(&g_aot_generation, memory_order_acquire);
    bbios_aot_fn_t found = NULL;

    /* 1. Search static AOT shards in reverse registration order (latest override wins) */
    for (size_t s = g_static_shard_count; s > 0U; --s) {
        found = bsearch_static_shard(&g_static_shards[s - 1U], rva);
        if (found != NULL) {
            break;
        }
    }

    /* 2. Search sorted dynamic AOT registrations via O(log N) binary search */
    if (found == NULL && g_dyn_count > 0U) {
        found = bsearch_dynamic_entries(target_rip);
        if (found == NULL && rva != target_rip) {
            found = bsearch_dynamic_entries(rva);
        }
        if (found == NULL && rva < BBIOS_DEFAULT_IMAGE_WINDOW) {
            found = bsearch_dynamic_entries(BBIOS_EBOOT_DEFAULT_BASE + rva);
        }
    }
    aot_lock_release();

    /* Cache both positive hits and negative misses to avoid O(log N) bsearch per interp inst */
    slot->tag_rva    = rva;
    slot->fn         = found;
    slot->generation = cur_gen;

    return found;
}

void bbios_aot_dispatcher_reset(void) {
    aot_lock_acquire();
    memset(g_static_shards, 0, sizeof(g_static_shards));
    g_static_shard_count = 0U;

    memset(g_dyn_entries, 0, sizeof(g_dyn_entries));
    g_dyn_count = 0U;

    atomic_store_explicit(&g_indirect_step_budget, BBIOS_DEFAULT_INDIRECT_STEP_BUDGET, memory_order_relaxed);
    atomic_store_explicit(&g_tel_registered_funcs, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_tel_direct_dispatches, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_tel_indirect_cache_hits, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_tel_interp_insts, 0ULL, memory_order_relaxed);
    atomic_store_explicit(&g_tel_hle_calls, 0ULL, memory_order_relaxed);
    tls_tel_direct_dispatches = 0ULL;
    tls_tel_indirect_cache_hits = 0ULL;
    tls_tel_interp_insts = 0ULL;
    tls_tel_hle_calls = 0ULL;

    atomic_fetch_add_explicit(&g_aot_generation, 1ULL, memory_order_release);
    aot_lock_release();

    bbios_cpu_clear_trap_info();
}

void bbios_cpu_set_indirect_step_budget(size_t max_steps) {
    size_t budget = (max_steps == 0U) ? BBIOS_DEFAULT_INDIRECT_STEP_BUDGET : max_steps;
    atomic_store_explicit(&g_indirect_step_budget, budget, memory_order_relaxed);
}

size_t bbios_cpu_get_indirect_step_budget(void) {
    return atomic_load_explicit(&g_indirect_step_budget, memory_order_relaxed);
}

void bbios_cpu_register_aot_table(const bbios_aot_func_entry_t *entries, size_t count) {
    if (entries == NULL || count == 0U) {
        return;
    }

    bool sorted = true;
    uint64_t valid_fns = 0ULL;
    for (size_t i = 0U; i < count; ++i) {
        if (entries[i].fn != NULL) {
            valid_fns++;
        }
        if (i > 0U && entries[i].guest_rva < entries[i - 1U].guest_rva) {
            sorted = false;
        }
    }

    aot_lock_acquire();
    if (g_static_shard_count < BBIOS_MAX_STATIC_AOT_TABLES) {
        g_static_shards[g_static_shard_count].entries   = entries;
        g_static_shards[g_static_shard_count].count     = count;
        g_static_shards[g_static_shard_count].is_sorted = sorted;
        g_static_shard_count++;
        atomic_fetch_add_explicit(&g_tel_registered_funcs, valid_fns, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_aot_generation, 1ULL, memory_order_release);
    }
    aot_lock_release();
}

void bbios_cpu_register_aot_function(
    uint64_t       guest_rip,
    bbios_aot_fn_t fn,
    const char    *symbol_name
) {
    if (fn == NULL) {
        return;
    }

    aot_lock_acquire();

    size_t lo = 0U;
    size_t hi = g_dyn_count;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1U);
        if (g_dyn_entries[mid].key_addr < guest_rip) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }

    if (lo < g_dyn_count && g_dyn_entries[lo].key_addr == guest_rip) {
        g_dyn_entries[lo].fn   = fn;
        g_dyn_entries[lo].name = symbol_name;
        atomic_fetch_add_explicit(&g_aot_generation, 1ULL, memory_order_release);
        aot_lock_release();
        return;
    }

    if (g_dyn_count < BBIOS_MAX_DYNAMIC_AOT_FUNCS) {
        if (lo < g_dyn_count) {
            memmove(
                &g_dyn_entries[lo + 1U],
                &g_dyn_entries[lo],
                (g_dyn_count - lo) * sizeof(bbios_dyn_aot_entry_t)
            );
        }
        g_dyn_entries[lo].key_addr = guest_rip;
        g_dyn_entries[lo].fn       = fn;
        g_dyn_entries[lo].name     = symbol_name;
        g_dyn_count++;

        atomic_fetch_add_explicit(&g_tel_registered_funcs, 1ULL, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_aot_generation, 1ULL, memory_order_release);
    }

    aot_lock_release();
}

bbios_aot_fn_t bbios_cpu_lookup_aot(const bbios_x64_context_t *ctx, uint64_t target_rip) {
    return lookup_aot_internal(ctx, target_rip, NULL);
}

bool bbios_aot_try_dispatch(bbios_x64_context_t *ctx) {
    if (ctx == NULL || ctx->rip == 0ULL) {
        return false;
    }
    bbios_aot_fn_t fn = lookup_aot_internal(ctx, ctx->rip, NULL);
    if (fn == NULL) {
        return false;
    }
    bbios_cpu_record_rip_trace(ctx->rip);
    tel_bump(&g_tel_direct_dispatches, &tls_tel_direct_dispatches);
    fn(ctx);
    return true;
}

void bbios_aot_indirect_call(
    bbios_x64_context_t *ctx,
    uint64_t             target_rip,
    uint64_t             return_rip
) {
    if (ctx == NULL || target_rip == 0ULL) {
        if (ctx != NULL && return_rip != 0ULL) {
            ctx->rip = return_rip;
        }
        return;
    }

    const uint64_t caller_entry_rsp = ctx->rsp;
    uint64_t pushed_rsp = caller_entry_rsp;

    /*
     * Non-zero `return_rip` denotes an indirect `CALL reg/mem`: push `return_rip`
     * onto `[ctx->rsp - 8]`. Zero `return_rip` denotes an indirect tail-jump
     * (`JMP reg/mem`) where the caller's return address already sits at `[ctx->rsp]`.
     */
    if (return_rip != 0ULL && ctx->rsp >= 8ULL) {
        pushed_rsp = ctx->rsp - 8ULL;
        ctx->rsp = pushed_rsp;
        safe_push_u64(pushed_rsp, return_rip);
    }

    ctx->rip = target_rip;

    /*
     * Host C stack recursion guard: if guest indirect call nesting reaches
     * BBIOS_MAX_INDIRECT_DEPTH (32), unwind to the enclosing sub-frame loop at depth 31
     * which continues driving HLE / AOT / Interp flatly without overflowing pthread stacks.
     */
    if (tls_indirect_depth >= BBIOS_MAX_INDIRECT_DEPTH) {
        return;
    }

    tls_indirect_depth++;
    const size_t step_budget = atomic_load_explicit(&g_indirect_step_budget, memory_order_relaxed);

    for (size_t step = 0U; step < step_budget; ++step) {
        if (ctx->rip == 0ULL || ctx->trap_reason != BBIOS_TRAP_NONE) {
            break;
        }
        if (return_rip != 0ULL && ctx->rip == return_rip && ctx->rsp == caller_entry_rsp) {
            break;
        }
        if (return_rip != 0ULL && ctx->rip == return_rip && ctx->rsp > caller_entry_rsp) {
            /* Callee returned via `RET imm16` */
            break;
        }
        if (return_rip == 0ULL && step > 0U && caller_entry_rsp != 0ULL && ctx->rsp > caller_entry_rsp) {
            break;
        }

        /* 1. Orbis HLE NID trampoline intercept */
        if (bbios_hle_try_dispatch(ctx)) {
            tel_bump(&g_tel_hle_calls, &tls_tel_hle_calls);
            if (return_rip == 0ULL && (caller_entry_rsp == 0ULL || ctx->rsp > caller_entry_rsp)) {
                break;
            }
            continue;
        }

        /* 2. Static/Dynamic AOT lookup via O(1) TLS direct-mapped cache + O(log N) bsearch */
        bool cache_hit = false;
        const uint64_t dispatch_rip = ctx->rip;
        const uint64_t pre_fn_rsp   = ctx->rsp;
        bbios_aot_fn_t fn = lookup_aot_internal(ctx, dispatch_rip, &cache_hit);
        if (fn != NULL) {
            bbios_cpu_record_rip_trace(dispatch_rip);
            if (!cache_hit) {
                tel_bump(&g_tel_direct_dispatches, &tls_tel_direct_dispatches);
            }
            fn(ctx);

            if (ctx->trap_reason != BBIOS_TRAP_NONE || ctx->rip == 0ULL) {
                break;
            }

            if (ctx->rip == dispatch_rip && ctx->rsp == pre_fn_rsp) {
                /*
                 * Either:
                 *  (a) Synthetic C test stub that left RIP untouched without mapped image bytes; or
                 *  (b) Real AOT function whose very first instruction at `dispatch_rip` bailed out
                 *      to the Zero-JIT fallback interpreter (`ctx->rip = entry_rip; return;`).
                 */
                bool has_mapped_code = (ctx->guest_image_base != NULL &&
                                        dispatch_rip >= (uint64_t)(uintptr_t)ctx->guest_image_base) ||
                                       (ctx->guest_image_base == NULL && dispatch_rip >= 0x100000ULL);
                if (!has_mapped_code) {
                    if (return_rip != 0ULL && ctx->rsp == pushed_rsp && pushed_rsp != caller_entry_rsp) {
                        ctx->rip = safe_pop_u64(ctx->rsp);
                        ctx->rsp += 8ULL;
                    }
                    break;
                }
                int fb_status = bbios_interp_step(ctx);
                if (fb_status != BBIOS_STEP_OK) {
                    break;
                }
                continue;
            }

            if (return_rip == 0ULL && caller_entry_rsp != 0ULL && ctx->rsp > caller_entry_rsp) {
                break;
            }
            continue;
        }

        /* 3. Unlifted guest thunk / mid-function fallback / C++ `.init_array` ctor -> Zero-JIT interp */
        int status = bbios_interp_step(ctx);
        if (status != BBIOS_STEP_OK) {
            break;
        }
    }

    tls_indirect_depth--;
    if (tls_indirect_depth == 0U) {
        tel_flush_tls_to_global();
    }
}

void bbios_aot_syscall_or_hle(bbios_x64_context_t *ctx) {
    if (ctx == NULL) {
        return;
    }

    if (bbios_hle_try_dispatch(ctx)) {
        atomic_fetch_add_explicit(&g_tel_hle_calls, 1ULL, memory_order_relaxed);
        ctx->trap_reason = BBIOS_TRAP_NONE;
        return;
    }

    /*
     * Orbis / FreeBSD 9 AMD64 `SYSCALL` fallback (syscall ID in RAX, args in RDI, RSI,
     * RDX, R10, R8, R9; FreeBSD clears CF on success and sets CF on error).
     */
    atomic_fetch_add_explicit(&g_tel_hle_calls, 1ULL, memory_order_relaxed);
    ctx->trap_reason = BBIOS_TRAP_NONE;

    switch (ctx->rax) {
        case 1ULL: /* SYS_exit */
            ctx->rax = 0ULL;
            ctx->rip = 0ULL;
            ctx->rflags &= ~BBIOS_RFLAG_CF;
            break;
        case 4ULL: /* SYS_write */
            ctx->rax = ctx->rdx;
            ctx->rflags &= ~BBIOS_RFLAG_CF;
            break;
        case 20ULL: /* SYS_getpid */
            ctx->rax = 1000ULL;
            ctx->rflags &= ~BBIOS_RFLAG_CF;
            break;
        case 165ULL: /* SYS_sysarch (AMD64_SET_FSBASE = 129) */
            if (ctx->rdi == 129ULL && ctx->rsi != 0ULL) {
                uint64_t new_fs = 0ULL;
                memcpy(&new_fs, (const void *)(uintptr_t)ctx->rsi, sizeof(new_fs));
                ctx->fs_base = new_fs;
            }
            ctx->rax = 0ULL;
            ctx->rflags &= ~BBIOS_RFLAG_CF;
            break;
        default:
            ctx->rax = 0ULL;
            ctx->rflags &= ~BBIOS_RFLAG_CF;
            break;
    }
}

void bbios_cpu_get_telemetry(bbios_aot_telemetry_t *out) {
    if (out == NULL) {
        return;
    }
    tel_flush_tls_to_global();
    out->aot_registered_funcs    = atomic_load_explicit(&g_tel_registered_funcs, memory_order_relaxed);
    out->aot_direct_dispatches   = atomic_load_explicit(&g_tel_direct_dispatches, memory_order_relaxed);
    out->aot_indirect_cache_hits = atomic_load_explicit(&g_tel_indirect_cache_hits, memory_order_relaxed);
    out->interp_fallback_insts   = atomic_load_explicit(&g_tel_interp_insts, memory_order_relaxed);
    out->hle_trampoline_calls    = atomic_load_explicit(&g_tel_hle_calls, memory_order_relaxed);
}

void bbios_cpu_record_interp_inst(void) {
    tel_bump(&g_tel_interp_insts, &tls_tel_interp_insts);
}

void bbios_cpu_record_hle_call(void) {
    tel_bump(&g_tel_hle_calls, &tls_tel_hle_calls);
}

void bbios_cpu_record_rip_trace(uint64_t rip) {
#if defined(BBIOS_TRACE_BOOT)
    extern void bbios_test_boot_rip(uint64_t rip);
    bbios_test_boot_rip(rip);
#endif
    tls_rip_ring[tls_rip_ring_head & BBIOS_RIP_RING_MASK] = rip;
    tls_rip_ring_head++;
    if (tls_rip_ring_count < BBIOS_RIP_RING_SIZE) {
        tls_rip_ring_count++;
    }
}

void bbios_cpu_record_trap(const bbios_x64_context_t *ctx, uint32_t trap_reason) {
    bbios_trap_info_t snap;
    memset(&snap, 0, sizeof(snap));
    snap.trap_reason = trap_reason;

    if (ctx != NULL) {
        snap.trap_rip = ctx->rip;
        snap.trap_rva = compute_guest_rva(ctx, ctx->rip);
        bool mapped = false;
#if defined(__APPLE__)
        if (bbios_mem_is_mapped != NULL) {
            mapped = bbios_mem_is_mapped(ctx->rip, sizeof(snap.insn_bytes));
        } else {
            mapped = (ctx->rip >= 0x1000ULL && ctx->rip <= UINT64_MAX - sizeof(snap.insn_bytes));
        }
#else
        mapped = bbios_mem_is_mapped(ctx->rip, sizeof(snap.insn_bytes));
#endif
        if (mapped) {
            memcpy(snap.insn_bytes, (const void *)(uintptr_t)ctx->rip, sizeof(snap.insn_bytes));
        }
    }
    tel_flush_tls_to_global();

    uint32_t n = (tls_rip_ring_count > BBIOS_RIP_RING_SIZE)
        ? BBIOS_RIP_RING_SIZE
        : tls_rip_ring_count;
    uint32_t start = tls_rip_ring_head - n;
    for (uint32_t i = 0U; i < n; ++i) {
        snap.recent_rips[i] = tls_rip_ring[(start + i) & BBIOS_RIP_RING_MASK];
    }

    trap_lock_acquire();
    g_last_trap_info = snap;
    trap_lock_release();
}

void bbios_cpu_get_last_trap_info(bbios_trap_info_t *out_info) {
    if (out_info == NULL) {
        return;
    }
    trap_lock_acquire();
    *out_info = g_last_trap_info;
    trap_lock_release();
}

void bbios_cpu_clear_trap_info(void) {
    tls_rip_ring_head  = 0U;
    tls_rip_ring_count = 0U;
    memset(tls_rip_ring, 0, sizeof(tls_rip_ring));

    trap_lock_acquire();
    memset(&g_last_trap_info, 0, sizeof(g_last_trap_info));
    trap_lock_release();
}
