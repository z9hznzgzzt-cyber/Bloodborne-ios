#ifndef BBIOS_AOT_ABI_H
#define BBIOS_AOT_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Frozen Binary Contract (ABI v1) for Bloodborne-iOS Static AOT Recompilation (100% Zero-JIT).
 *
 * Shared across:
 *   - Track 1: Offline Static Lifter (`tools/bbrecomp` -> generated C17 shards)
 *   - Track 2: ARM64 AOT Dispatcher & Zero-JIT Fallback Interpreter (`src/cpu/*`)
 *   - Track 3: Orbis HLE & FSELF Loader (`src/platform/*`, `src/hle/*`)
 *
 * Real Bloodborne v1.09 (`eboot.bin` FSELF) Layout Reference:
 *   - Container: PS4 FSELF (magic 0x4F 0x15 0x3D 0x1D, 8 unencrypted segments, ELF64 at +0x120)
 *   - PT_LOAD[0] (RX):  guest vaddr 0x00000000 .. 0x050D96DC (~84.77 MiB code + rodata)
 *   - PT_LOAD[1] (RW):  guest vaddr 0x050DC000 .. 0x056D30F4 (~5.96 MiB data + BSS)
 *   - PT_TLS:           guest vaddr 0x050DC040, memsz 0x750 (1,872 bytes per thread)
 *   - PT_GNU_EH_FRAME:  guest vaddr 0x04F41510, filesz 0x1981CC (~1.59 MiB FDE function catalog)
 *   - Entry Point:      guest vaddr + 0xA0 (`push rbp; mov rbp, rsp; ...`)
 */

#define BBIOS_EBOOT_DEFAULT_BASE 0x0000000800000000ULL
#define BBIOS_EBOOT_ENTRY_OFFSET 0xA0ULL
#define BBIOS_EBOOT_TLS_SIZE     0x750ULL

/* Architectural x86-64 RFLAGS bit positions */
#define BBIOS_RFLAG_CF (1ULL << 0)
#define BBIOS_RFLAG_PF (1ULL << 2)
#define BBIOS_RFLAG_AF (1ULL << 4)
#define BBIOS_RFLAG_ZF (1ULL << 6)
#define BBIOS_RFLAG_SF (1ULL << 7)
#define BBIOS_RFLAG_OF (1ULL << 11)
#define BBIOS_RFLAG_DF (1ULL << 10)

typedef union bbios_vec256 {
    uint8_t  u8[32];
    uint16_t u16[16];
    uint32_t u32[8];
    uint64_t u64[4];
    float    f32[8];
    double   f64[4];
} bbios_vec256_t;

typedef struct bbios_x64_context {
    /* General Purpose Registers (System V AMD64 ABI order / encoding) */
    uint64_t rax, rcx, rdx, rbx;
    uint64_t rsp, rbp, rsi, rdi;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;

    uint64_t rip;
    uint64_t rflags;

    /* PS4 Orbis Thread-Local Storage base (`fs:` prefix 0x64) */
    uint64_t fs_base;

    /* Guest image base where PT_LOAD[0] vaddr 0x0 is mapped in host 64-bit space */
    uint8_t *guest_image_base;

    /* IEEE-754 / PS4 GCN floating-point control (windows-v1.9.8.6 NaN/Inf safe) */
    uint32_t mxcsr;
    uint32_t trap_reason;

    /* AVX / SSE 16 architectural vector registers (YMM0..YMM15; low 128-bit = XMM0..XMM15) */
    bbios_vec256_t ymm[16];
} bbios_x64_context_t;

/* Signature of every statically recompiled C17 function emitted by `bbrecomp` */
typedef void (*bbios_aot_fn_t)(bbios_x64_context_t *ctx);

/* Static AOT function table entry (sorted ascending by `guest_rva` for O(log N) bsearch) */
typedef struct bbios_aot_func_entry {
    uint64_t       guest_rva;   /* Offset relative to guest_image_base (e.g. 0xA0 for _start) */
    uint32_t       func_size;   /* Byte length from PT_GNU_EH_FRAME FDE */
    uint32_t       flags;       /* Reserved (0 = standard AOT function) */
    bbios_aot_fn_t fn;          /* Native ARM64 compiled C17 function pointer */
    const char    *name;        /* Debug/symbol identifier (e.g. "sub_000000a0") */
} bbios_aot_func_entry_t;

/* Runtime telemetry exposed to the SwiftUI HUD on iPhone Air (A19 Pro) */
typedef struct bbios_aot_telemetry {
    uint64_t aot_registered_funcs;
    uint64_t aot_direct_dispatches;
    uint64_t aot_indirect_cache_hits;
    uint64_t interp_fallback_insts;
    uint64_t hle_trampoline_calls;
} bbios_aot_telemetry_t;

/* Helper hook called inside generated C17 AOT functions for indirect `CALL reg/mem` or tail-jumps */
void bbios_aot_indirect_call(bbios_x64_context_t *ctx, uint64_t target_rip, uint64_t return_rip);
void bbios_aot_syscall_or_hle(bbios_x64_context_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_AOT_ABI_H */
