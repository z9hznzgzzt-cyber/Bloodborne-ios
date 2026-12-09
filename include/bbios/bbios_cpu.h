#ifndef BBIOS_CPU_H
#define BBIOS_CPU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bbios/aot_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * x86-64 (PS4 AMD Jaguar / System V AMD64 ABI) -> ARM64 Zero-JIT Execution Runtime.
 *
 * Designed for 100% W^X compliance on any iPhone (App Store / sideload / no entitlements),
 * tuned for Apple A19 Pro (iPhone Air) wide out-of-order cores & LSE atomics:
 *   1. Orbis HLE NID Trampolines (`bbios_hle_try_dispatch`)
 *   2. Ahead-of-Time Recompiled C17 Functions (`aot_dispatcher` O(1) TLS cache + O(log N) bsearch)
 *   3. Pure-C17 Zero-JIT Fallback x86-64 Interpreter (`x64_zerojit_interp`, zero PROT_EXEC/MAP_JIT)
 */

#define BBIOS_AOT_CACHE_BITS               16U
#define BBIOS_AOT_CACHE_SIZE               (1U << BBIOS_AOT_CACHE_BITS) /* 65536-slot direct-mapped cache */
#define BBIOS_AOT_CACHE_MASK               (BBIOS_AOT_CACHE_SIZE - 1U)  /* 0xFFFF */
#define BBIOS_DEFAULT_INDIRECT_STEP_BUDGET 250000U
#define BBIOS_MAX_INDIRECT_DEPTH           32U

typedef enum bbios_exec_mode {
    BBIOS_EXEC_AOT_OR_INTERP = 0,
    BBIOS_EXEC_ARM64_JIT     = 1,
} bbios_exec_mode_t;

typedef enum bbios_trap_reason {
    BBIOS_TRAP_NONE              = 0,
    BBIOS_TRAP_UNDECODED_INST    = 1,
    BBIOS_TRAP_INT3_BREAKPOINT   = 2,
    BBIOS_TRAP_UD2_FAULT         = 3,
    BBIOS_TRAP_SYSCALL_UNHANDLED = 4,
    BBIOS_TRAP_NULL_MEMORY       = 5,
} bbios_trap_reason_t;

typedef enum bbios_step_status {
    BBIOS_STEP_INVALID_ARG = -1,
    BBIOS_STEP_OK          = 0,
    BBIOS_STEP_TRAP        = 1,
} bbios_step_status_t;

/* Diagnostic snapshot captured on CPU trap (with 16-byte opcode window & 16-entry RIP history) */
typedef struct bbios_trap_info {
    uint32_t trap_reason;
    uint64_t trap_rip;
    uint64_t trap_rva;
    uint8_t  insn_bytes[16];
    uint64_t recent_rips[16];
} bbios_trap_info_t;

/* Platform JIT diagnostic check & Zero-JIT CPU initialization */
bool              bbios_ios_is_jit_available(void);
bbios_exec_mode_t bbios_cpu_init(bool prefer_jit);
bbios_exec_mode_t bbios_cpu_get_exec_mode(void);
void              bbios_cpu_reset_context(
    bbios_x64_context_t *ctx,
    uint8_t             *guest_image_base,
    uint64_t             stack_top,
    uint64_t             tls_base
);

/* Static & dynamic AOT function registration and O(1)/O(log N) dispatch */
void           bbios_aot_dispatcher_reset(void);
void           bbios_cpu_register_aot_table(const bbios_aot_func_entry_t *entries, size_t count);
void           bbios_cpu_register_aot_function(uint64_t guest_rip, bbios_aot_fn_t fn, const char *symbol_name);
bbios_aot_fn_t bbios_cpu_lookup_aot(const bbios_x64_context_t *ctx, uint64_t target_rip);
bool           bbios_aot_try_dispatch(bbios_x64_context_t *ctx);
void           bbios_cpu_set_indirect_step_budget(size_t max_steps);
size_t         bbios_cpu_get_indirect_step_budget(void);

/* Thread-safe AOT & interpreter runtime telemetry and trap diagnostics */
void bbios_cpu_get_telemetry(bbios_aot_telemetry_t *out);
void bbios_cpu_record_interp_inst(void);
void bbios_cpu_record_hle_call(void);
void bbios_cpu_record_rip_trace(uint64_t rip);
void bbios_cpu_record_trap(const bbios_x64_context_t *ctx, uint32_t trap_reason);
void bbios_cpu_get_last_trap_info(bbios_trap_info_t *out_info);
void bbios_cpu_clear_trap_info(void);

/* 100% W^X Pure-C17 Zero-JIT Fallback x86-64 Interpreter */
int bbios_interp_step(bbios_x64_context_t *ctx);

/* Unified HLE -> AOT -> Zero-JIT Interpreter execution loop */
int bbios_cpu_step_or_run(bbios_x64_context_t *ctx, size_t max_blocks);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_CPU_H */
