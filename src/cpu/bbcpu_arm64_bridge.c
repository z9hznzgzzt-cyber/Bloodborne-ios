#include "bbios/bbios_cpu.h"
#include "bbios/bbios_hle.h"

#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <unistd.h>

/* Darwin Kernel CS_DEBUGGED status check (diagnostic only; runtime is 100% Zero-JIT) */
#ifndef CS_OPS_STATUS
#define CS_OPS_STATUS 0
#endif
#ifndef CS_DEBUGGED
#define CS_DEBUGGED 0x10000000U
#endif
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#endif

#define BBIOS_DEFAULT_INITIAL_RFLAGS 0x00000202ULL
#define BBIOS_DEFAULT_IEEE_MXCSR     0x00001F80U

#if defined(BBIOS_HAS_AOT_SHARDS)
extern const bbios_aot_func_entry_t *bbios_aot_get_registry(size_t *out_count);
#elif defined(__APPLE__) && !defined(BBIOS_NO_AOT_SHARDS)
extern const bbios_aot_func_entry_t *bbios_aot_get_registry(size_t *out_count) __attribute__((weak_import));
#endif

static bbios_exec_mode_t g_exec_mode = BBIOS_EXEC_AOT_OR_INTERP;

bool bbios_ios_is_jit_available(void) {
#if defined(BBIOS_FORCE_AOT_ONLY)
    return false;
#else
    const char *force_aot = getenv("BBIOS_FORCE_AOT_ONLY");
    if (force_aot != NULL && force_aot[0] != '\0' && strcmp(force_aot, "0") != 0) {
        return false;
    }
#if defined(__APPLE__) && defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
    uint32_t flags = 0U;
    if (csops(getpid(), CS_OPS_STATUS, &flags, sizeof(flags)) == 0) {
        return (flags & CS_DEBUGGED) != 0U;
    }
    return false;
#else
    return false;
#endif
#endif
}

bbios_exec_mode_t bbios_cpu_init(bool prefer_jit) {
    /*
     * 100% Zero-JIT Architecture Policy (iPhone Air A19 Pro & all non-jailbroken iPhones):
     * Never allocate MAP_JIT or PROT_EXEC pages. All execution flows strictly through
     * Orbis HLE trampolines, static C17 AOT functions, and the W^X fallback interpreter.
     */
    (void)prefer_jit;
    bbios_aot_dispatcher_reset();
#if defined(BBIOS_HAS_AOT_SHARDS)
    {
        size_t shard_count = 0U;
        const bbios_aot_func_entry_t *shard_table = bbios_aot_get_registry(&shard_count);
        if (shard_table != NULL && shard_count > 0U) {
            bbios_cpu_register_aot_table(shard_table, shard_count);
        }
    }
#elif defined(__APPLE__) && !defined(BBIOS_NO_AOT_SHARDS)
    if (bbios_aot_get_registry != NULL) {
        size_t shard_count = 0U;
        const bbios_aot_func_entry_t *shard_table = bbios_aot_get_registry(&shard_count);
        if (shard_table != NULL && shard_count > 0U) {
            bbios_cpu_register_aot_table(shard_table, shard_count);
        }
    }
#endif
    g_exec_mode = BBIOS_EXEC_AOT_OR_INTERP;
    return g_exec_mode;
}

bbios_exec_mode_t bbios_cpu_get_exec_mode(void) {
    return g_exec_mode;
}

void bbios_cpu_reset_context(
    bbios_x64_context_t *ctx,
    uint8_t             *guest_image_base,
    uint64_t             stack_top,
    uint64_t             tls_base
) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->guest_image_base = guest_image_base;
    ctx->rsp              = stack_top;
    ctx->fs_base          = tls_base;
    ctx->rflags           = BBIOS_DEFAULT_INITIAL_RFLAGS;
    ctx->mxcsr            = BBIOS_DEFAULT_IEEE_MXCSR;
    ctx->trap_reason      = BBIOS_TRAP_NONE;
    ctx->rip              = (guest_image_base != NULL)
        ? ((uint64_t)(uintptr_t)guest_image_base + BBIOS_EBOOT_ENTRY_OFFSET)
        : (BBIOS_EBOOT_DEFAULT_BASE + BBIOS_EBOOT_ENTRY_OFFSET);
}

int bbios_cpu_step_or_run(bbios_x64_context_t *ctx, size_t max_blocks) {
    if (ctx == NULL) {
        return BBIOS_STEP_INVALID_ARG;
    }

    for (size_t step = 0U; step < max_blocks; ++step) {
        if (ctx->rip == 0ULL) {
            ctx->trap_reason = BBIOS_TRAP_NONE;
            return BBIOS_STEP_OK; /* Clean guest exit / return to host frame */
        }
        if (ctx->trap_reason != BBIOS_TRAP_NONE) {
            return BBIOS_STEP_TRAP;
        }

        /* 1. Intercept Orbis HLE NID Trampolines (libkernel, libSceVideoOut, libSceGnmDriver, etc.) */
        if (bbios_hle_try_dispatch(ctx)) {
            bbios_cpu_record_hle_call();
            continue;
        }

        /* 2. Dispatch Ahead-of-Time Recompiled C17 Function via O(1) TLS cache + O(log N) bsearch */
        const uint64_t pre_rip = ctx->rip;
        const uint64_t pre_rsp = ctx->rsp;
        if (bbios_aot_try_dispatch(ctx)) {
            if (ctx->trap_reason != BBIOS_TRAP_NONE) {
                return BBIOS_STEP_TRAP;
            }
            if (ctx->rip == pre_rip && ctx->rsp == pre_rsp) {
                /*
                 * If an AOT function bailed out on its very first entry instruction,
                 * step the Zero-JIT interpreter once so RIP advances past the entry point.
                 */
                int fb_status = bbios_interp_step(ctx);
                if (fb_status != BBIOS_STEP_OK) {
                    return fb_status;
                }
            }
            continue;
        }

        /* 3. Execute single guest x86-64 instruction in W^X Zero-JIT Fallback Interpreter */
        int status = bbios_interp_step(ctx);
        if (status != BBIOS_STEP_OK) {
            return status;
        }
    }

    return BBIOS_STEP_OK;
}

