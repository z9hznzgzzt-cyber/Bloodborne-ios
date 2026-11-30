#include "bbios/bbios_cpu.h"

#include <stdatomic.h>
#include <string.h>

#if defined(__STDC_IEC_559__) || defined(__clang__) || defined(__GNUC__)
#pragma STDC FP_CONTRACT OFF
#endif

/*
 * 100% W^X-Compliant Pure-C17 Zero-JIT x86-64 / AMD Jaguar (AVX1 + BMI1 + SSE4.2) Interpreter.
 *
 * Reads guest AMD64 instruction bytes directly as data via `(const uint8_t *)(uintptr_t)ctx->rip`
 * (requires only PROT_READ, never PROT_EXEC or MAP_JIT).
 *
 * Supports:
 *   - Legacy prefixes (`66`, `67`, `FS: 64`, `LOCK F0`, `REPNE F2`, `REP F3`) + REX (`40..4F`)
 *   - 2-byte VEX (`C5`) and 3-byte VEX (`C4`) 128-bit & 256-bit AVX1 + BMI1 (`0F`, `0F38`, `0F3A`)
 *   - True ARM64 LSE-backed multi-core atomics (`CMPXCHG`, `XADD`, `CMPXCHG8B/16B`, `LOCK` ALU)
 *   - IEEE-754 NaN/Inf-exact scalar & packed SIMD (zero `libm` external dependency)
 */

#define BBIOS_ARITH_FLAGS_MASK ( \
    BBIOS_RFLAG_CF | BBIOS_RFLAG_PF | BBIOS_RFLAG_AF | \
    BBIOS_RFLAG_ZF | BBIOS_RFLAG_SF | BBIOS_RFLAG_OF   \
)

typedef struct bbios_modrm {
    uint8_t  mod;
    uint8_t  reg;
    uint8_t  rm;
    uint8_t  subop;
    bool     is_mem;
    bool     is_rip_rel;
    int32_t  rip_disp;
    uint64_t eff_addr;
} bbios_modrm_t;

typedef struct bbios_vex_info {
    bool    is_vex;
    uint8_t vex_l;    /* 0 = 128-bit (clears YMM[255:128]), 1 = 256-bit */
    uint8_t vex_vvvv; /* 0..15 non-destructive 2nd source register */
    uint8_t vex_map;  /* 1 = 0F, 2 = 0F38, 3 = 0F3A */
} bbios_vex_info_t;

static atomic_flag      g_cmpxchg16b_lock = ATOMIC_FLAG_INIT;
static atomic_flag      g_unaligned_add_lock = ATOMIC_FLAG_INIT;
static _Atomic uint64_t g_virtual_tsc     = 0x0000000100000000ULL;

static inline int interp_trap(bbios_x64_context_t *ctx, uint32_t reason) {
    ctx->trap_reason = reason;
    bbios_cpu_record_trap(ctx, reason);
    return BBIOS_STEP_TRAP;
}

static inline int interp_ok(bbios_x64_context_t *ctx, uint64_t next_rip) {
    ctx->rip = next_rip;
    ctx->trap_reason = BBIOS_TRAP_NONE;
    bbios_cpu_record_interp_inst();
    return BBIOS_STEP_OK;
}

static inline uint16_t read_le_u16(const uint8_t *p) {
    return (uint16_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8U));
}

static inline uint32_t read_le_u32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
}

static inline int32_t read_le_i32(const uint8_t *p) {
    return (int32_t)read_le_u32(p);
}

static inline uint64_t read_le_u64(const uint8_t *p) {
    return (uint64_t)read_le_u32(p) | ((uint64_t)read_le_u32(p + 4) << 32U);
}

static inline uint16_t bswap_u16(uint16_t v) {
    return (uint16_t)((v >> 8U) | (v << 8U));
}

static inline uint32_t bswap_u32(uint32_t v) {
    return ((v & 0x000000FFU) << 24U) |
           ((v & 0x0000FF00U) << 8U)  |
           ((v & 0x00FF0000U) >> 8U)  |
           ((v & 0xFF000000U) >> 24U);
}

static inline uint64_t bswap_u64(uint64_t v) {
    return ((uint64_t)bswap_u32((uint32_t)(v & 0xFFFFFFFFULL)) << 32U) |
           (uint64_t)bswap_u32((uint32_t)(v >> 32U));
}

/* --- Architectural GPR File Accessors (AMD64 Hardware Index 0..15) --- */

static inline uint64_t *gpr64_ptr(bbios_x64_context_t *ctx, uint8_t idx) {
    switch (idx & 0x0FU) {
        case 0:  return &ctx->rax;
        case 1:  return &ctx->rcx;
        case 2:  return &ctx->rdx;
        case 3:  return &ctx->rbx;
        case 4:  return &ctx->rsp;
        case 5:  return &ctx->rbp;
        case 6:  return &ctx->rsi;
        case 7:  return &ctx->rdi;
        case 8:  return &ctx->r8;
        case 9:  return &ctx->r9;
        case 10: return &ctx->r10;
        case 11: return &ctx->r11;
        case 12: return &ctx->r12;
        case 13: return &ctx->r13;
        case 14: return &ctx->r14;
        default: return &ctx->r15;
    }
}

static inline uint64_t read_gpr(
    const bbios_x64_context_t *ctx,
    uint8_t                    reg,
    uint8_t                    width_bits,
    bool                       has_rex
) {
    const uint64_t *p = gpr64_ptr((bbios_x64_context_t *)ctx, reg);
    if (width_bits == 64U) {
        return *p;
    }
    if (width_bits == 32U) {
        return (uint64_t)(uint32_t)(*p);
    }
    if (width_bits == 16U) {
        return (*p) & 0xFFFFULL;
    }
    if (!has_rex && reg >= 4U && reg <= 7U) {
        const uint64_t *hi_p = gpr64_ptr((bbios_x64_context_t *)ctx, (uint8_t)(reg - 4U));
        return ((*hi_p) >> 8U) & 0xFFULL;
    }
    return (*p) & 0xFFULL;
}

static inline void write_gpr(
    bbios_x64_context_t *ctx,
    uint8_t              reg,
    uint8_t              width_bits,
    bool                 has_rex,
    uint64_t             val
) {
    if (width_bits == 64U) {
        *gpr64_ptr(ctx, reg) = val;
        return;
    }
    if (width_bits == 32U) {
        *gpr64_ptr(ctx, reg) = (uint64_t)(uint32_t)val;
        return;
    }
    if (width_bits == 16U) {
        uint64_t *p = gpr64_ptr(ctx, reg);
        *p = (*p & ~0xFFFFULL) | (val & 0xFFFFULL);
        return;
    }
    if (!has_rex && reg >= 4U && reg <= 7U) {
        uint64_t *hi_p = gpr64_ptr(ctx, (uint8_t)(reg - 4U));
        *hi_p = (*hi_p & ~0xFF00ULL) | ((val & 0xFFULL) << 8U);
        return;
    }
    uint64_t *p = gpr64_ptr(ctx, reg);
    *p = (*p & ~0xFFULL) | (val & 0xFFULL);
}

static inline void vec_clear_upper_if_vex128(bbios_vec256_t *dst, const bbios_vex_info_t *vex) {
    if (vex->is_vex && vex->vex_l == 0U) {
        dst->u64[2] = 0ULL;
        dst->u64[3] = 0ULL;
    }
}

/* --- ARM64 TSO-Ordered Memory Load/Store Helpers --- */

/* Guest mappings are above 64 KiB. Catch NULL plus a field offset
 * before attempting a host memory access. */
#define BBIOS_GUEST_NULL_GUARD 0x10000ULL

static bool tso_load_int(uint64_t addr, uint8_t width_bits, bool seq_cst, uint64_t *out_val) {
    if (addr < BBIOS_GUEST_NULL_GUARD) {
        return false;
    }
    const memory_order ord = seq_cst ? memory_order_seq_cst : memory_order_acquire;

    switch (width_bits) {
        case 8U: {
            uint8_t v = atomic_load_explicit((const _Atomic uint8_t *)(uintptr_t)addr, ord);
            *out_val = (uint64_t)v;
            return true;
        }
        case 16U: {
            if ((addr & 1ULL) == 0ULL) {
                uint16_t v = atomic_load_explicit((const _Atomic uint16_t *)(uintptr_t)addr, ord);
                *out_val = (uint64_t)v;
            } else {
                uint16_t v = 0U;
                memcpy(&v, (const void *)(uintptr_t)addr, sizeof(v));
                atomic_thread_fence(ord);
                *out_val = (uint64_t)v;
            }
            return true;
        }
        case 32U: {
            if ((addr & 3ULL) == 0ULL) {
                uint32_t v = atomic_load_explicit((const _Atomic uint32_t *)(uintptr_t)addr, ord);
                *out_val = (uint64_t)v;
            } else {
                uint32_t v = 0U;
                memcpy(&v, (const void *)(uintptr_t)addr, sizeof(v));
                atomic_thread_fence(ord);
                *out_val = (uint64_t)v;
            }
            return true;
        }
        default: {
            if ((addr & 7ULL) == 0ULL) {
                *out_val = atomic_load_explicit((const _Atomic uint64_t *)(uintptr_t)addr, ord);
            } else {
                uint64_t v = 0ULL;
                memcpy(&v, (const void *)(uintptr_t)addr, sizeof(v));
                atomic_thread_fence(ord);
                *out_val = v;
            }
            return true;
        }
    }
}

static bool tso_store_int(uint64_t addr, uint8_t width_bits, bool seq_cst, uint64_t val) {
    if (addr < BBIOS_GUEST_NULL_GUARD) {
        return false;
    }
    const memory_order ord = seq_cst ? memory_order_seq_cst : memory_order_release;

    switch (width_bits) {
        case 8U:
            atomic_store_explicit((_Atomic uint8_t *)(uintptr_t)addr, (uint8_t)val, ord);
            return true;
        case 16U:
            if ((addr & 1ULL) == 0ULL) {
                atomic_store_explicit((_Atomic uint16_t *)(uintptr_t)addr, (uint16_t)val, ord);
            } else {
                uint16_t v = (uint16_t)val;
                atomic_thread_fence(memory_order_release);
                memcpy((void *)(uintptr_t)addr, &v, sizeof(v));
                if (seq_cst) {
                    atomic_thread_fence(memory_order_seq_cst);
                }
            }
            return true;
        case 32U:
            if ((addr & 3ULL) == 0ULL) {
                atomic_store_explicit((_Atomic uint32_t *)(uintptr_t)addr, (uint32_t)val, ord);
            } else {
                uint32_t v = (uint32_t)val;
                atomic_thread_fence(memory_order_release);
                memcpy((void *)(uintptr_t)addr, &v, sizeof(v));
                if (seq_cst) {
                    atomic_thread_fence(memory_order_seq_cst);
                }
            }
            return true;
        default:
            if ((addr & 7ULL) == 0ULL) {
                atomic_store_explicit((_Atomic uint64_t *)(uintptr_t)addr, val, ord);
            } else {
                atomic_thread_fence(memory_order_release);
                memcpy((void *)(uintptr_t)addr, &val, sizeof(val));
                if (seq_cst) {
                    atomic_thread_fence(memory_order_seq_cst);
                }
            }
            return true;
    }
}

static bool tso_fetch_add(uint64_t addr, uint8_t width, uint64_t delta, uint64_t *old) {
    if (addr < BBIOS_GUEST_NULL_GUARD) return false;
    if (width == 8U) {
        *old = atomic_fetch_add_explicit((_Atomic uint8_t *)(uintptr_t)addr, (uint8_t)delta, memory_order_seq_cst);
    } else if (width == 16U && !(addr & 1U)) {
        *old = atomic_fetch_add_explicit((_Atomic uint16_t *)(uintptr_t)addr, (uint16_t)delta, memory_order_seq_cst);
    } else if (width == 32U && !(addr & 3U)) {
        *old = atomic_fetch_add_explicit((_Atomic uint32_t *)(uintptr_t)addr, (uint32_t)delta, memory_order_seq_cst);
    } else if (width == 64U && !(addr & 7U)) {
        *old = atomic_fetch_add_explicit((_Atomic uint64_t *)(uintptr_t)addr, delta, memory_order_seq_cst);
    } else {
        while (atomic_flag_test_and_set_explicit(&g_unaligned_add_lock, memory_order_acquire)) {}
        (void)tso_load_int(addr, width, true, old);
        (void)tso_store_int(addr, width, true, *old + delta);
        atomic_flag_clear_explicit(&g_unaligned_add_lock, memory_order_release);
    }
    return true;
}

static bool tso_load_vec(uint64_t addr, size_t byte_len, bbios_vec256_t *out_vec) {
    if (addr < BBIOS_GUEST_NULL_GUARD) {
        return false;
    }
    memset(out_vec, 0, sizeof(*out_vec));
    memcpy(out_vec->u8, (const void *)(uintptr_t)addr, byte_len);
    atomic_thread_fence(memory_order_acquire);
    return true;
}

static bool tso_store_vec(uint64_t addr, size_t byte_len, const bbios_vec256_t *in_vec) {
    if (addr < BBIOS_GUEST_NULL_GUARD) {
        return false;
    }
    atomic_thread_fence(memory_order_release);
    memcpy((void *)(uintptr_t)addr, in_vec->u8, byte_len);
    return true;
}

/* --- ModR/M + SIB + Displacement Decoder --- */

static void decode_modrm(
    const bbios_x64_context_t *ctx,
    const uint8_t             *code,
    size_t                    *pos,
    uint8_t                    rex_r,
    uint8_t                    rex_x,
    uint8_t                    rex_b,
    bbios_modrm_t             *out
) {
    uint8_t modrm  = code[(*pos)++];
    uint8_t mod    = (uint8_t)((modrm >> 6U) & 0x03U);
    uint8_t subop  = (uint8_t)((modrm >> 3U) & 0x07U);
    uint8_t rm_low = (uint8_t)(modrm & 0x07U);

    out->mod        = mod;
    out->subop      = subop;
    out->reg        = (uint8_t)(subop | (rex_r << 3U));
    out->rm         = (uint8_t)(rm_low | (rex_b << 3U));
    out->is_mem     = (mod != 3U);
    out->is_rip_rel = false;
    out->rip_disp   = 0;
    out->eff_addr   = 0ULL;

    if (mod == 3U) {
        return;
    }

    if (rm_low == 4U) {
        uint8_t sib       = code[(*pos)++];
        uint8_t scale     = (uint8_t)((sib >> 6U) & 0x03U);
        uint8_t idx_low   = (uint8_t)((sib >> 3U) & 0x07U);
        uint8_t base_low  = (uint8_t)(sib & 0x07U);
        uint8_t sib_index = (uint8_t)(idx_low | (rex_x << 3U));
        uint8_t sib_base  = (uint8_t)(base_low | (rex_b << 3U));

        uint64_t index_val = 0ULL;
        if (sib_index != 4U) {
            index_val = read_gpr(ctx, sib_index, 64U, true) << scale;
        }

        uint64_t base_val = 0ULL;
        int64_t disp = 0;
        if (mod == 0U && base_low == 5U) {
            disp = (int64_t)read_le_i32(&code[*pos]);
            *pos += 4U;
        } else {
            base_val = read_gpr(ctx, sib_base, 64U, true);
            if (mod == 1U) {
                disp = (int64_t)(int8_t)code[(*pos)++];
            } else if (mod == 2U) {
                disp = (int64_t)read_le_i32(&code[*pos]);
                *pos += 4U;
            }
        }
        out->eff_addr = base_val + index_val + (uint64_t)disp;
        return;
    }

    if (mod == 0U && rm_low == 5U) {
        out->is_rip_rel = true;
        out->rip_disp   = read_le_i32(&code[*pos]);
        *pos += 4U;
        return;
    }

    uint64_t base_val = read_gpr(ctx, out->rm, 64U, true);
    int64_t disp = 0;
    if (mod == 1U) {
        disp = (int64_t)(int8_t)code[(*pos)++];
    } else if (mod == 2U) {
        disp = (int64_t)read_le_i32(&code[*pos]);
        *pos += 4U;
    }
    out->eff_addr = base_val + (uint64_t)disp;
}

static inline uint64_t resolve_mem_addr(
    const bbios_x64_context_t *ctx,
    const bbios_modrm_t       *m,
    uint64_t                   next_rip,
    bool                       seg_fs,
    bool                       addr_size_32
) {
    uint64_t addr = m->is_rip_rel
        ? (next_rip + (uint64_t)(int64_t)m->rip_disp)
        : m->eff_addr;
    if (addr_size_32) {
        addr = (uint64_t)(uint32_t)addr;
    }
    if (seg_fs) {
        addr += ctx->fs_base;
    }
    return addr;
}

static bool read_rm_int(
    const bbios_x64_context_t *ctx,
    const bbios_modrm_t       *m,
    uint8_t                    width_bits,
    bool                       has_rex,
    uint64_t                   next_rip,
    bool                       seg_fs,
    bool                       addr_size_32,
    bool                       seq_cst,
    uint64_t                  *out_val
) {
    if (!m->is_mem) {
        *out_val = read_gpr(ctx, m->rm, width_bits, has_rex);
        return true;
    }
    uint64_t addr = resolve_mem_addr(ctx, m, next_rip, seg_fs, addr_size_32);
    return tso_load_int(addr, width_bits, seq_cst, out_val);
}

static bool write_rm_int(
    bbios_x64_context_t *ctx,
    const bbios_modrm_t *m,
    uint8_t              width_bits,
    bool                 has_rex,
    uint64_t             next_rip,
    bool                 seg_fs,
    bool                 addr_size_32,
    bool                 seq_cst,
    uint64_t             val
) {
    if (!m->is_mem) {
        write_gpr(ctx, m->rm, width_bits, has_rex, val);
        return true;
    }
    uint64_t addr = resolve_mem_addr(ctx, m, next_rip, seg_fs, addr_size_32);
    return tso_store_int(addr, width_bits, seq_cst, val);
}

static bool read_rm_vec(
    const bbios_x64_context_t *ctx,
    const bbios_modrm_t       *m,
    size_t                     byte_len,
    uint64_t                   next_rip,
    bool                       seg_fs,
    bool                       addr_size_32,
    bbios_vec256_t            *out_vec
) {
    if (!m->is_mem) {
        *out_vec = ctx->ymm[m->rm & 15U];
        return true;
    }
    uint64_t addr = resolve_mem_addr(ctx, m, next_rip, seg_fs, addr_size_32);
    return tso_load_vec(addr, byte_len, out_vec);
}

/* --- RFLAGS, Bit-Scan, & Condition Code Helpers --- */

static inline uint64_t width_mask(uint8_t width_bits) {
    return (width_bits >= 64U) ? ~0ULL : ((1ULL << width_bits) - 1ULL);
}

static inline int64_t sign_extend_width(uint64_t v, uint8_t width_bits) {
    if (width_bits == 8U)  return (int64_t)(int8_t)v;
    if (width_bits == 16U) return (int64_t)(int16_t)v;
    if (width_bits == 32U) return (int64_t)(int32_t)v;
    return (int64_t)v;
}

static inline bool calc_parity8(uint64_t v) {
    uint32_t b = (uint32_t)(v & 0xFFULL);
    b ^= b >> 4U;
    b ^= b >> 2U;
    b ^= b >> 1U;
    return ((~b) & 1U) != 0U;
}

static inline uint8_t ctz_u64(uint64_t v) {
    uint8_t n = 0U;
    while (n < 64U && ((v >> n) & 1ULL) == 0ULL) {
        n++;
    }
    return n;
}

static inline uint8_t clz_width(uint64_t v, uint8_t width_bits) {
    uint8_t n = 0U;
    for (uint8_t i = 0U; i < width_bits; ++i) {
        uint8_t bit_pos = (uint8_t)((width_bits - 1U) - i);
        if (((v >> bit_pos) & 1ULL) != 0ULL) {
            break;
        }
        n++;
    }
    return n;
}

static inline uint8_t popcnt_u64(uint64_t v) {
    uint8_t c = 0U;
    while (v != 0ULL) {
        v &= (v - 1ULL);
        c++;
    }
    return c;
}

static inline void set_szp_flags(uint64_t *rflags, uint64_t res, uint8_t width_bits) {
    uint64_t mask     = width_mask(width_bits);
    uint64_t sign_bit = 1ULL << (width_bits - 1U);
    uint64_t r        = res & mask;

    *rflags &= ~(BBIOS_RFLAG_ZF | BBIOS_RFLAG_SF | BBIOS_RFLAG_PF);
    if (r == 0ULL) {
        *rflags |= BBIOS_RFLAG_ZF;
    }
    if ((r & sign_bit) != 0ULL) {
        *rflags |= BBIOS_RFLAG_SF;
    }
    if (calc_parity8(r)) {
        *rflags |= BBIOS_RFLAG_PF;
    }
}

static uint64_t eval_alu_op(
    uint8_t   alu_op,
    uint64_t  a,
    uint64_t  b,
    uint8_t   width_bits,
    uint64_t *rflags
) {
    const uint64_t mask     = width_mask(width_bits);
    const uint64_t sign_bit = 1ULL << (width_bits - 1U);
    const uint64_t ua       = a & mask;
    const uint64_t ub       = b & mask;
    const uint64_t cf_in    = ((*rflags & BBIOS_RFLAG_CF) != 0ULL) ? 1ULL : 0ULL;

    uint64_t res = 0ULL;
    bool cf = false;
    bool of = false;
    bool af = false;

    switch (alu_op & 7U) {
        case 0U: { /* ADD */
            res = (ua + ub) & mask;
            cf  = res < ua;
            of  = ((~(ua ^ ub) & (ua ^ res)) & sign_bit) != 0ULL;
            af  = (((ua ^ ub ^ res) >> 4U) & 1ULL) != 0ULL;
            break;
        }
        case 1U: { /* OR */
            res = ua | ub;
            break;
        }
        case 2U: { /* ADC */
            uint64_t s1  = (ua + ub) & mask;
            bool     cf1 = s1 < ua;
            res          = (s1 + cf_in) & mask;
            bool     cf2 = res < s1;
            cf           = cf1 || cf2;
            of           = ((~(ua ^ ub) & (ua ^ res)) & sign_bit) != 0ULL;
            af           = (((ua ^ ub ^ res) >> 4U) & 1ULL) != 0ULL;
            break;
        }
        case 3U: { /* SBB */
            uint64_t d1  = (ua - ub) & mask;
            bool     cf1 = ua < ub;
            res          = (d1 - cf_in) & mask;
            bool     cf2 = d1 < cf_in;
            cf           = cf1 || cf2;
            of           = (((ua ^ ub) & (ua ^ res)) & sign_bit) != 0ULL;
            af           = (((ua ^ ub ^ res) >> 4U) & 1ULL) != 0ULL;
            break;
        }
        case 4U: { /* AND */
            res = ua & ub;
            break;
        }
        case 5U:   /* SUB */
        case 7U: { /* CMP */
            res = (ua - ub) & mask;
            cf  = ua < ub;
            of  = (((ua ^ ub) & (ua ^ res)) & sign_bit) != 0ULL;
            af  = (((ua ^ ub ^ res) >> 4U) & 1ULL) != 0ULL;
            break;
        }
        case 6U: { /* XOR */
            res = ua ^ ub;
            break;
        }
        default:
            break;
    }

    *rflags &= ~BBIOS_ARITH_FLAGS_MASK;
    if (cf) *rflags |= BBIOS_RFLAG_CF;
    if (of) *rflags |= BBIOS_RFLAG_OF;
    if (af) *rflags |= BBIOS_RFLAG_AF;
    set_szp_flags(rflags, res, width_bits);
    return res;
}

static uint64_t eval_shift_op(
    uint8_t   subop,
    uint64_t  val,
    uint8_t   raw_count,
    uint8_t   width_bits,
    uint64_t *rflags
) {
    const uint64_t mask       = width_mask(width_bits);
    const uint64_t sign_bit   = 1ULL << (width_bits - 1U);
    const uint8_t  count_mask = (width_bits == 64U) ? 0x3FU : 0x1FU;
    const uint8_t  count      = (uint8_t)(raw_count & count_mask);
    uint64_t uval = val & mask;

    if (count == 0U) {
        return uval;
    }

    uint64_t res = uval;
    bool cf = ((*rflags & BBIOS_RFLAG_CF) != 0ULL);
    bool of = ((*rflags & BBIOS_RFLAG_OF) != 0ULL);

    switch (subop & 7U) {
        case 0U: { /* ROL */
            uint8_t c = (uint8_t)(count % width_bits);
            if (c != 0U) {
                res = ((uval << c) | (uval >> (width_bits - c))) & mask;
            }
            cf = (res & 1ULL) != 0ULL;
            if (count == 1U) {
                of = (((res & sign_bit) != 0ULL) != cf);
            }
            *rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
            if (cf) *rflags |= BBIOS_RFLAG_CF;
            if (of) *rflags |= BBIOS_RFLAG_OF;
            return res;
        }
        case 1U: { /* ROR */
            uint8_t c = (uint8_t)(count % width_bits);
            if (c != 0U) {
                res = ((uval >> c) | (uval << (width_bits - c))) & mask;
            }
            cf = (res & sign_bit) != 0ULL;
            if (count == 1U) {
                bool next_msb = (res & (sign_bit >> 1U)) != 0ULL;
                of = (cf != next_msb);
            }
            *rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
            if (cf) *rflags |= BBIOS_RFLAG_CF;
            if (of) *rflags |= BBIOS_RFLAG_OF;
            return res;
        }
        case 4U:
        case 6U: { /* SHL / SAL */
            cf  = ((uval >> (width_bits - count)) & 1ULL) != 0ULL;
            res = (uval << count) & mask;
            if (count == 1U) {
                of = (((res & sign_bit) != 0ULL) != cf);
            }
            break;
        }
        case 5U: { /* SHR */
            cf  = ((uval >> (count - 1U)) & 1ULL) != 0ULL;
            res = (uval >> count) & mask;
            if (count == 1U) {
                of = (uval & sign_bit) != 0ULL;
            }
            break;
        }
        case 7U: { /* SAR */
            int64_t sval = sign_extend_width(uval, width_bits);
            cf  = ((((uint64_t)sval) >> (count - 1U)) & 1ULL) != 0ULL;
            if (sval < 0) {
                uint64_t inv = (uint64_t)(~sval) >> count;
                res = (~inv) & mask;
            } else {
                res = ((uint64_t)sval >> count) & mask;
            }
            if (count == 1U) {
                of = false;
            }
            break;
        }
        default:
            return uval;
    }

    *rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_OF | BBIOS_RFLAG_AF);
    if (cf) *rflags |= BBIOS_RFLAG_CF;
    if (of) *rflags |= BBIOS_RFLAG_OF;
    set_szp_flags(rflags, res, width_bits);
    return res;
}

static inline bool eval_cc(uint64_t rflags, uint8_t cc) {
    const bool cf = (rflags & BBIOS_RFLAG_CF) != 0ULL;
    const bool pf = (rflags & BBIOS_RFLAG_PF) != 0ULL;
    const bool zf = (rflags & BBIOS_RFLAG_ZF) != 0ULL;
    const bool sf = (rflags & BBIOS_RFLAG_SF) != 0ULL;
    const bool of = (rflags & BBIOS_RFLAG_OF) != 0ULL;

    switch (cc & 0x0FU) {
        case 0x0U: return of;
        case 0x1U: return !of;
        case 0x2U: return cf;
        case 0x3U: return !cf;
        case 0x4U: return zf;
        case 0x5U: return !zf;
        case 0x6U: return cf || zf;
        case 0x7U: return !cf && !zf;
        case 0x8U: return sf;
        case 0x9U: return !sf;
        case 0xAU: return pf;
        case 0xBU: return !pf;
        case 0xCU: return sf != of;
        case 0xDU: return sf == of;
        case 0xEU: return zf || (sf != of);
        default:   return !zf && (sf == of);
    }
}

/* --- Pure-C17 64x64 -> 128 Multiplication Helpers --- */

static void mul_u64_full(uint64_t a, uint64_t b, uint64_t *out_lo, uint64_t *out_hi) {
    const uint64_t a_lo = a & 0xFFFFFFFFULL;
    const uint64_t a_hi = a >> 32U;
    const uint64_t b_lo = b & 0xFFFFFFFFULL;
    const uint64_t b_hi = b >> 32U;

    const uint64_t p0  = a_lo * b_lo;
    const uint64_t p1  = a_lo * b_hi;
    const uint64_t p2  = a_hi * b_lo;
    const uint64_t p3  = a_hi * b_hi;
    const uint64_t mid = (p0 >> 32U) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);

    *out_lo = (p0 & 0xFFFFFFFFULL) | (mid << 32U);
    *out_hi = p3 + (p1 >> 32U) + (p2 >> 32U) + (mid >> 32U);
}

static void mul_i64_full(int64_t a, int64_t b, uint64_t *out_lo, int64_t *out_hi) {
    uint64_t uhi = 0ULL;
    mul_u64_full((uint64_t)a, (uint64_t)b, out_lo, &uhi);
    if (a < 0) {
        uhi -= (uint64_t)b;
    }
    if (b < 0) {
        uhi -= (uint64_t)a;
    }
    *out_hi = (int64_t)uhi;
}

static uint64_t eval_imul_trunc(
    uint64_t  a,
    uint64_t  b,
    uint8_t   width_bits,
    uint64_t *rflags
) {
    int64_t sa = sign_extend_width(a, width_bits);
    int64_t sb = sign_extend_width(b, width_bits);
    uint64_t lo = 0ULL;
    int64_t  hi = 0;
    mul_i64_full(sa, sb, &lo, &hi);

    bool overflow = false;
    if (width_bits == 64U) {
        uint64_t sign_fill = ((lo & (1ULL << 63U)) != 0ULL) ? ~0ULL : 0ULL;
        overflow = ((uint64_t)hi != sign_fill);
    } else if (width_bits == 32U) {
        int64_t s64 = (int64_t)lo;
        overflow = (s64 != (int64_t)(int32_t)lo);
    } else {
        int64_t s64 = (int64_t)lo;
        overflow = (s64 != (int64_t)(int16_t)lo);
    }

    *rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
    if (overflow) {
        *rflags |= (BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
    }
    return lo & width_mask(width_bits);
}

/* --- IEEE-754 Bit-Exact FP, Sqrt, Rounding, & Conversion Helpers (Zero libm Dependency) --- */

static inline bool f32_bits_is_nan(uint32_t bits) {
    return ((bits & 0x7F800000U) == 0x7F800000U) && ((bits & 0x007FFFFFU) != 0U);
}

static inline bool f64_bits_is_nan(uint64_t bits) {
    return ((bits & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) &&
           ((bits & 0x000FFFFFFFFFFFFFULL) != 0ULL);
}

static inline float u32_to_f32(uint32_t u) {
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static inline uint32_t f32_to_u32(float f) {
    uint32_t u = 0U;
    memcpy(&u, &f, sizeof(u));
    return u;
}

static inline double u64_to_f64(uint64_t u) {
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static inline uint64_t f64_to_u64(double d) {
    uint64_t u = 0ULL;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static uint64_t ieee_sqrt_f64_bits(uint64_t bits) {
    if (f64_bits_is_nan(bits)) {
        return bits | 0x0008000000000000ULL;
    }
    if ((bits & 0x7FFFFFFFFFFFFFFFULL) == 0ULL) {
        return bits; /* Preserves +0.0 and -0.0 */
    }
    if ((bits & 0x8000000000000000ULL) != 0ULL) {
        return 0xFFF8000000000000ULL; /* Negative -> canonical x86 indefinite -qNaN */
    }
    if (bits == 0x7FF0000000000000ULL) {
        return bits; /* +Inf */
    }

    double x = u64_to_f64(bits);
    uint64_t norm_bits = bits;
    int32_t exp_adj = 0;
    if ((norm_bits >> 52U) == 0ULL) {
        double scaled = x * 18014398509481984.0; /* 2^54 */
        norm_bits = f64_to_u64(scaled);
        exp_adj = -54;
    }

    int32_t e = (int32_t)((norm_bits >> 52U) & 0x7FFULL) - 1023 + exp_adj;
    int32_t half_e = (e >= 0) ? (e / 2) : ((e - 1) / 2);
    uint64_t seed_bits = ((uint64_t)(int64_t)(half_e + 1023) << 52U) |
                         ((norm_bits & 0x000FFFFFFFFFFFFFULL) >> 1U);
    double y = u64_to_f64(seed_bits);
    for (int iter = 0; iter < 6; ++iter) {
        y = 0.5 * (y + (x / y));
    }
    return f64_to_u64(y);
}

static uint32_t ieee_sqrt_f32_bits(uint32_t bits) {
    if (f32_bits_is_nan(bits)) {
        return bits | 0x00400000U;
    }
    if ((bits & 0x7FFFFFFFU) == 0U) {
        return bits;
    }
    if ((bits & 0x80000000U) != 0U) {
        return 0xFFC00000U;
    }
    if (bits == 0x7F800000U) {
        return bits;
    }
    double dx = (double)u32_to_f32(bits);
    double dy = u64_to_f64(ieee_sqrt_f64_bits(f64_to_u64(dx)));
    return f32_to_u32((float)dy);
}

static double ieee_round_f64(double x, uint8_t mode) {
    uint64_t bits = f64_to_u64(x);
    if ((bits & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) {
        return x; /* NaN / Inf */
    }
    const double two52 = 4503599627370496.0;
    double ax = (x < 0.0) ? -x : x;
    if (ax >= two52) {
        return x;
    }

    double nearest = (x < 0.0)
        ? -(((-x) + two52) - two52)
        : ((x + two52) - two52);
    if (nearest == 0.0 && (bits & 0x8000000000000000ULL) != 0ULL) {
        nearest = -0.0;
    }

    switch (mode & 3U) {
        case 0U: /* Nearest-even */
            return nearest;
        case 1U: /* Floor (-Inf) */
            if (nearest > x) {
                nearest -= 1.0;
            }
            return nearest;
        case 2U: /* Ceil (+Inf) */
            if (nearest < x) {
                nearest += 1.0;
            }
            return (nearest == 0.0 && x < 0.0) ? -0.0 : nearest;
        default: { /* Truncate toward 0 */
            if (x > 0.0 && nearest > x) {
                nearest -= 1.0;
            } else if (x < 0.0 && nearest < x) {
                nearest += 1.0;
            }
            return (nearest == 0.0 && x < 0.0) ? -0.0 : nearest;
        }
    }
}

static int32_t cvt_f64_to_i32_x86(double v, bool trunc_mode) {
    uint64_t bits = f64_to_u64(v);
    if ((bits & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) {
        return (int32_t)0x80000000U;
    }
    double r = trunc_mode ? ieee_round_f64(v, 3U) : ieee_round_f64(v, 0U);
    if (r < -2147483648.0 || r > 2147483647.0) {
        return (int32_t)0x80000000U;
    }
    return (int32_t)r;
}

static int64_t cvt_f64_to_i64_x86(double v, bool trunc_mode) {
    uint64_t bits = f64_to_u64(v);
    if ((bits & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) {
        return (int64_t)0x8000000000000000ULL;
    }
    double r = trunc_mode ? ieee_round_f64(v, 3U) : ieee_round_f64(v, 0U);
    /* 9223372036854775808.0 is exact 2^63; values >= 2^63 or < -2^63 overflow int64_t */
    if (r < -9223372036854775808.0 || r >= 9223372036854775808.0) {
        return (int64_t)0x8000000000000000ULL;
    }
    return (int64_t)r;
}

static bool eval_avx_cmp_pred(bool unord, bool lt, bool eq, uint8_t imm8) {
    const bool gt = (!unord && !lt && !eq);
    switch (imm8 & 0x1FU) {
        case 0x00U: case 0x10U: return !unord && eq;          /* EQ_OQ / EQ_OS */
        case 0x01U: case 0x11U: return !unord && lt;          /* LT_OS / LT_OQ */
        case 0x02U: case 0x12U: return !unord && (lt || eq);  /* LE_OS / LE_OQ */
        case 0x03U: case 0x13U: return unord;                 /* UNORD_Q / S   */
        case 0x04U: case 0x14U: return unord || !eq;          /* NEQ_UQ / US   */
        case 0x05U: case 0x15U: return unord || !lt;          /* NLT_US / UQ   */
        case 0x06U: case 0x16U: return unord || !(lt || eq);  /* NLE_US / UQ   */
        case 0x07U: case 0x17U: return !unord;                /* ORD_Q / S     */
        case 0x08U: case 0x18U: return unord || eq;           /* EQ_UQ / US    */
        case 0x09U: case 0x19U: return unord || lt;           /* NGE_US / UQ   */
        case 0x0AU: case 0x1AU: return unord || (lt || eq);   /* NGT_US / UQ   */
        case 0x0BU: case 0x1BU: return false;                 /* FALSE_OQ / OS */
        case 0x0CU: case 0x1CU: return !unord && !eq;         /* NEQ_OQ / OS   */
        case 0x0DU: case 0x1DU: return !unord && (gt || eq);  /* GE_OS / OQ    */
        case 0x0EU: case 0x1EU: return !unord && gt;          /* GT_OS / OQ    */
        default:                return true;                  /* TRUE_UQ / US  */
    }
}

/* --- Guest Stack Helpers --- */

static bool stack_push64(bbios_x64_context_t *ctx, uint64_t val) {
    if (ctx->rsp < 8ULL) {
        return false;
    }
    uint64_t new_rsp = ctx->rsp - 8ULL;
    if (!tso_store_int(new_rsp, 64U, false, val)) {
        return false;
    }
    ctx->rsp = new_rsp;
    return true;
}

static bool stack_pop64(bbios_x64_context_t *ctx, uint64_t *out_val) {
    if (!tso_load_int(ctx->rsp, 64U, false, out_val)) {
        return false;
    }
    ctx->rsp += 8ULL;
    return true;
}

/* --- Three-Byte `0F 38 xx` & `VEX.0F38` Escape Handler (BMI1, MOVBE, SSSE3/SSE4.1) --- */

static int interp_step_0f38(
    bbios_x64_context_t    *ctx,
    const uint8_t          *code,
    size_t                 *pos,
    uint8_t                 op3,
    bool                    op_size_16,
    bool                    addr_size_32,
    bool                    seg_fs,
    bool                    has_lock,
    uint8_t                 sse_rep,
    bool                    has_rex,
    uint8_t                 rex_w,
    uint8_t                 rex_r,
    uint8_t                 rex_x,
    uint8_t                 rex_b,
    const bbios_vex_info_t *vex
) {
    const uint8_t width = rex_w ? 64U : (op_size_16 ? 16U : 32U);
    const size_t  vbytes = (vex->is_vex && vex->vex_l != 0U) ? 32U : 16U;

    /* VEX BMI1 integer instructions (`ANDN` F2, `BLSR/BLSMSK/BLSI` F3, `BEXTR` F7) */
    if (vex->is_vex && !op_size_16 && sse_rep == 0U &&
        (op3 == 0xF2U || op3 == 0xF3U || op3 == 0xF7U)) {
        const uint8_t bw = rex_w ? 64U : 32U;
        const uint64_t mask = width_mask(bw);
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        uint64_t next_rip = ctx->rip + (*pos);

        uint64_t rm_val = 0ULL;
        if (!read_rm_int(ctx, &m, bw, true, next_rip, seg_fs, addr_size_32, has_lock, &rm_val)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }

        if (op3 == 0xF2U) { /* ANDN reg, vvvv, r/m */
            uint64_t v1  = read_gpr(ctx, vex->vex_vvvv, bw, true);
            uint64_t res = ((~v1) & rm_val) & mask;
            write_gpr(ctx, m.reg, bw, true, res);
            ctx->rflags &= ~BBIOS_ARITH_FLAGS_MASK;
            set_szp_flags(&ctx->rflags, res, bw);
            ctx->rflags &= ~BBIOS_RFLAG_PF;
            return interp_ok(ctx, next_rip);
        }

        if (op3 == 0xF7U) { /* BEXTR reg, r/m, vvvv */
            uint64_t ctrl  = read_gpr(ctx, vex->vex_vvvv, bw, true);
            uint8_t  start = (uint8_t)(ctrl & 0xFFULL);
            uint8_t  len   = (uint8_t)((ctrl >> 8U) & 0xFFULL);
            uint64_t res   = 0ULL;
            if (start < bw && len > 0U) {
                uint64_t shifted = (rm_val & mask) >> start;
                uint64_t lmask   = (len >= bw) ? mask : ((1ULL << len) - 1ULL);
                res = shifted & lmask;
            }
            write_gpr(ctx, m.reg, bw, true, res);
            ctx->rflags &= ~BBIOS_ARITH_FLAGS_MASK;
            if (res == 0ULL) {
                ctx->rflags |= BBIOS_RFLAG_ZF;
            }
            return interp_ok(ctx, next_rip);
        }

        /* 0xF3: BLSR (/1), BLSMSK (/2), BLSI (/3) -> dest is vex_vvvv! */
        uint64_t src = rm_val & mask;
        uint64_t res = 0ULL;
        bool cf = false;
        if (m.subop == 1U) {        /* BLSR */
            res = ((src - 1ULL) & src) & mask;
            cf  = (src == 0ULL);
        } else if (m.subop == 2U) { /* BLSMSK */
            res = ((src - 1ULL) ^ src) & mask;
            cf  = (src == 0ULL);
        } else if (m.subop == 3U) { /* BLSI */
            res = ((0ULL - src) & src) & mask;
            cf  = (src != 0ULL);
        } else {
            return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
        }

        write_gpr(ctx, vex->vex_vvvv, bw, true, res);
        ctx->rflags &= ~BBIOS_ARITH_FLAGS_MASK;
        if (cf) {
            ctx->rflags |= BBIOS_RFLAG_CF;
        }
        set_szp_flags(&ctx->rflags, res, bw);
        return interp_ok(ctx, next_rip);
    }

    /* MOVBE load (`0F 38 F0`) & MOVBE store (`0F 38 F1`) */
    if (!vex->is_vex && sse_rep == 0U && (op3 == 0xF0U || op3 == 0xF1U)) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        if (!m.is_mem) {
            return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
        }
        uint64_t next_rip = ctx->rip + (*pos);
        uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);

        if (op3 == 0xF0U) {
            uint64_t raw = 0ULL;
            if (!tso_load_int(addr, width, false, &raw)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t swapped = (width == 64U) ? bswap_u64(raw)
                             : (width == 32U) ? (uint64_t)bswap_u32((uint32_t)raw)
                                              : (uint64_t)bswap_u16((uint16_t)raw);
            write_gpr(ctx, m.reg, width, has_rex, swapped);
        } else {
            uint64_t val = read_gpr(ctx, m.reg, width, has_rex);
            uint64_t swapped = (width == 64U) ? bswap_u64(val)
                             : (width == 32U) ? (uint64_t)bswap_u32((uint32_t)val)
                                              : (uint64_t)bswap_u16((uint16_t)val);
            if (!tso_store_int(addr, width, false, swapped)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
        }
        return interp_ok(ctx, next_rip);
    }

    /* (V)PSHUFB, (V)PHADDD, (V)PTEST, (V)PMULLD */
    if (op_size_16 && (op3 == 0x00U || op3 == 0x02U || op3 == 0x17U || op3 == 0x40U)) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        uint64_t next_rip = ctx->rip + (*pos);
        bbios_vec256_t rhs;
        if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }

        if (op3 == 0x17U) { /* (V)PTEST xmm1/ymm1, xmm2/m */
            const bbios_vec256_t *lhs = &ctx->ymm[m.reg & 15U];
            size_t qwords = vbytes / 8U;
            uint64_t and_acc  = 0ULL;
            uint64_t andn_acc = 0ULL;
            for (size_t q = 0U; q < qwords; ++q) {
                and_acc  |= (lhs->u64[q] & rhs.u64[q]);
                andn_acc |= ((~lhs->u64[q]) & rhs.u64[q]);
            }
            ctx->rflags &= ~BBIOS_ARITH_FLAGS_MASK;
            if (and_acc == 0ULL)  ctx->rflags |= BBIOS_RFLAG_ZF;
            if (andn_acc == 0ULL) ctx->rflags |= BBIOS_RFLAG_CF;
            return interp_ok(ctx, next_rip);
        }

        const bbios_vec256_t src1 = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
        bbios_vec256_t res;
        memset(&res, 0, sizeof(res));

        if (op3 == 0x00U) { /* (V)PSHUFB */
            size_t lanes128 = vbytes / 16U;
            for (size_t blk = 0U; blk < lanes128; ++blk) {
                size_t base = blk * 16U;
                for (size_t i = 0U; i < 16U; ++i) {
                    uint8_t ctl = rhs.u8[base + i];
                    res.u8[base + i] = ((ctl & 0x80U) != 0U) ? 0U : src1.u8[base + (ctl & 0x0FU)];
                }
            }
        } else if (op3 == 0x02U) { /* (V)PHADDD */
            for (size_t base = 0U; base < vbytes / 4U; base += 4U) {
                res.u32[base] = src1.u32[base] + src1.u32[base + 1U];
                res.u32[base + 1U] = src1.u32[base + 2U] + src1.u32[base + 3U];
                res.u32[base + 2U] = rhs.u32[base] + rhs.u32[base + 1U];
                res.u32[base + 3U] = rhs.u32[base + 2U] + rhs.u32[base + 3U];
            }
        } else { /* (V)PMULLD */
            size_t dwords = vbytes / 4U;
            for (size_t i = 0U; i < dwords; ++i) {
                res.u32[i] = src1.u32[i] * rhs.u32[i];
            }
        }

        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
        memcpy(dst->u8, res.u8, vbytes);
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    /* VBROADCASTSS (18), VBROADCASTSD (19), VBROADCASTF128 (1A), SSE4.1 BLENDV* (10/14/15), VPERMILP* (0C/0D) */
    if (op_size_16 && (op3 == 0x18U || op3 == 0x19U || op3 == 0x1AU ||
                       op3 == 0x10U || op3 == 0x14U || op3 == 0x15U ||
                       op3 == 0x0CU || op3 == 0x0DU || op3 == 0x29U)) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        uint64_t next_rip = ctx->rip + (*pos);
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

        if (op3 == 0x18U) { /* VBROADCASTSS */
            uint32_t elem = 0U;
            if (m.is_mem) {
                uint64_t v = 0ULL;
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                elem = (uint32_t)v;
            } else {
                elem = ctx->ymm[m.rm & 15U].u32[0];
            }
            for (size_t i = 0U; i < vbytes / 4U; ++i) dst->u32[i] = elem;
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }
        if (op3 == 0x19U) { /* VBROADCASTSD */
            uint64_t elem = 0ULL;
            if (m.is_mem) {
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &elem)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                elem = ctx->ymm[m.rm & 15U].u64[0];
            }
            for (size_t i = 0U; i < vbytes / 8U; ++i) dst->u64[i] = elem;
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }
        if (op3 == 0x1AU) { /* VBROADCASTF128 */
            bbios_vec256_t lo128;
            if (!read_rm_vec(ctx, &m, 16U, next_rip, seg_fs, addr_size_32, &lo128)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            memcpy(&dst->u8[0], lo128.u8, 16U);
            memcpy(&dst->u8[16], lo128.u8, 16U);
            return interp_ok(ctx, next_rip);
        }

        bbios_vec256_t rhs;
        if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
        const bbios_vec256_t mask0 = ctx->ymm[0];
        bbios_vec256_t out;
        memset(&out, 0, sizeof(out));

        if (op3 == 0x10U) { /* PBLENDVB xmm0 */
            for (size_t i = 0U; i < 16U; ++i) out.u8[i] = (mask0.u8[i] & 0x80U) ? rhs.u8[i] : lhs.u8[i];
        } else if (op3 == 0x14U) { /* BLENDVPS xmm0 */
            for (size_t i = 0U; i < 4U; ++i) out.u32[i] = (mask0.u32[i] & 0x80000000U) ? rhs.u32[i] : lhs.u32[i];
        } else if (op3 == 0x15U) { /* BLENDVPD xmm0 */
            for (size_t i = 0U; i < 2U; ++i) out.u64[i] = (mask0.u64[i] & 0x8000000000000000ULL) ? rhs.u64[i] : lhs.u64[i];
        } else if (op3 == 0x0CU) { /* VPERMILPS reg/mem */
            for (size_t b = 0U; b < vbytes / 16U; ++b) {
                for (size_t i = 0U; i < 4U; ++i) {
                    out.u32[b * 4U + i] = lhs.u32[b * 4U + (rhs.u32[b * 4U + i] & 3U)];
                }
            }
        } else if (op3 == 0x0DU) { /* VPERMILPD reg/mem */
            for (size_t b = 0U; b < vbytes / 16U; ++b) {
                for (size_t i = 0U; i < 2U; ++i) {
                    out.u64[b * 2U + i] = lhs.u64[b * 2U + ((rhs.u64[b * 2U + i] >> 1U) & 1U)];
                }
            }
        } else { /* PCMPEQQ (29) */
            for (size_t i = 0U; i < vbytes / 8U; ++i) out.u64[i] = (lhs.u64[i] == rhs.u64[i]) ? ~0ULL : 0ULL;
        }
        memcpy(dst->u8, out.u8, vbytes);
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    /* SSE4.1 / AVX Integer Min/Max (38..3F), PCMPGTQ (37), PMOVSX* (20..25), PMOVZX* (30..35) */
    if (op_size_16 && ((op3 >= 0x37U && op3 <= 0x3FU) ||
                       (op3 >= 0x20U && op3 <= 0x25U) ||
                       (op3 >= 0x30U && op3 <= 0x35U))) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        uint64_t next_rip = ctx->rip + (*pos);
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

        if ((op3 >= 0x20U && op3 <= 0x25U) || (op3 >= 0x30U && op3 <= 0x35U)) {
            bbios_vec256_t src;
            memset(&src, 0, sizeof(src));
            if (m.is_mem) {
                uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
                uint64_t lo = 0ULL;
                if (!tso_load_int(addr, 64U, false, &lo)) return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                src.u64[0] = lo;
                if (op3 == 0x20U || op3 == 0x23U || op3 == 0x25U || op3 == 0x30U || op3 == 0x33U || op3 == 0x35U) {
                    uint64_t hi = 0ULL;
                    (void)tso_load_int(addr + 8ULL, 64U, false, &hi);
                    src.u64[1] = hi;
                }
            } else {
                src = ctx->ymm[m.rm & 15U];
            }
            bool is_signed = (op3 < 0x30U);
            uint8_t sub = is_signed ? (uint8_t)(op3 - 0x20U) : (uint8_t)(op3 - 0x30U);
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));
            if (sub == 0U) { /* BW */
                for (size_t i = 0U; i < vbytes / 2U; ++i)
                    out.u16[i] = is_signed ? (uint16_t)(int16_t)(int8_t)src.u8[i] : (uint16_t)src.u8[i];
            } else if (sub == 1U) { /* BD */
                for (size_t i = 0U; i < vbytes / 4U; ++i)
                    out.u32[i] = is_signed ? (uint32_t)(int32_t)(int8_t)src.u8[i] : (uint32_t)src.u8[i];
            } else if (sub == 2U) { /* BQ */
                for (size_t i = 0U; i < vbytes / 8U; ++i)
                    out.u64[i] = is_signed ? (uint64_t)(int64_t)(int8_t)src.u8[i] : (uint64_t)src.u8[i];
            } else if (sub == 3U) { /* WD */
                for (size_t i = 0U; i < vbytes / 4U; ++i)
                    out.u32[i] = is_signed ? (uint32_t)(int32_t)(int16_t)src.u16[i] : (uint32_t)src.u16[i];
            } else if (sub == 4U) { /* WQ */
                for (size_t i = 0U; i < vbytes / 8U; ++i)
                    out.u64[i] = is_signed ? (uint64_t)(int64_t)(int16_t)src.u16[i] : (uint64_t)src.u16[i];
            } else { /* DQ */
                for (size_t i = 0U; i < vbytes / 8U; ++i)
                    out.u64[i] = is_signed ? (uint64_t)(int64_t)(int32_t)src.u32[i] : (uint64_t)src.u32[i];
            }
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        bbios_vec256_t rhs;
        if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
        bbios_vec256_t out;
        memset(&out, 0, sizeof(out));

        if (op3 == 0x37U) { /* PCMPGTQ */
            for (size_t i = 0U; i < vbytes / 8U; ++i)
                out.u64[i] = ((int64_t)lhs.u64[i] > (int64_t)rhs.u64[i]) ? ~0ULL : 0ULL;
        } else if (op3 == 0x38U || op3 == 0x3CU) { /* PMINSB / PMAXSB */
            bool mx = (op3 == 0x3CU);
            for (size_t i = 0U; i < vbytes; ++i) {
                int8_t a = (int8_t)lhs.u8[i], b = (int8_t)rhs.u8[i];
                out.u8[i] = (uint8_t)(mx ? (a > b ? a : b) : (a < b ? a : b));
            }
        } else if (op3 == 0x39U || op3 == 0x3DU) { /* PMINSD / PMAXSD */
            bool mx = (op3 == 0x3DU);
            for (size_t i = 0U; i < vbytes / 4U; ++i) {
                int32_t a = (int32_t)lhs.u32[i], b = (int32_t)rhs.u32[i];
                out.u32[i] = (uint32_t)(mx ? (a > b ? a : b) : (a < b ? a : b));
            }
        } else if (op3 == 0x3AU || op3 == 0x3EU) { /* PMINUW / PMAXUW */
            bool mx = (op3 == 0x3EU);
            for (size_t i = 0U; i < vbytes / 2U; ++i) {
                uint16_t a = lhs.u16[i], b = rhs.u16[i];
                out.u16[i] = mx ? (a > b ? a : b) : (a < b ? a : b);
            }
        } else { /* PMINUD (3B) / PMAXUD (3F) */
            bool mx = (op3 == 0x3FU);
            for (size_t i = 0U; i < vbytes / 4U; ++i) {
                uint32_t a = lhs.u32[i], b = rhs.u32[i];
                out.u32[i] = mx ? (a > b ? a : b) : (a < b ? a : b);
            }
        }
        memcpy(dst->u8, out.u8, vbytes);
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
}

/* --- Three-Byte `0F 3A xx` & `VEX.0F3A` Escape Handler (ROUND*, INSERT/EXTRACT, PALIGNR) --- */

static int interp_step_0f3a(
    bbios_x64_context_t    *ctx,
    const uint8_t          *code,
    size_t                 *pos,
    uint8_t                 op3,
    bool                    op_size_16,
    bool                    addr_size_32,
    bool                    seg_fs,
    uint8_t                 rex_w,
    uint8_t                 rex_r,
    uint8_t                 rex_x,
    uint8_t                 rex_b,
    const bbios_vex_info_t *vex
) {
    if (!op_size_16) {
        return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
    }
    const size_t vbytes = (vex->is_vex && vex->vex_l != 0U) ? 32U : 16U;

    bbios_modrm_t m;
    decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
    uint8_t imm8 = code[(*pos)++];
    uint64_t next_rip = ctx->rip + (*pos);

    /* (V)ROUNDPS (08), (V)ROUNDPD (09), (V)ROUNDSS (0A), (V)ROUNDSD (0B) */
    if (op3 >= 0x08U && op3 <= 0x0BU) {
        uint8_t rmode = ((imm8 & 0x04U) != 0U) ? (uint8_t)((ctx->mxcsr >> 13U) & 3U) : (uint8_t)(imm8 & 3U);
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

        if (op3 == 0x0AU) { /* (V)ROUNDSS */
            uint32_t sbits = 0U;
            if (m.is_mem) {
                uint64_t v = 0ULL;
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                sbits = (uint32_t)v;
            } else {
                sbits = ctx->ymm[m.rm & 15U].u32[0];
            }
            if (vex->is_vex) {
                const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
                dst->u32[1] = s1->u32[1];
                dst->u32[2] = s1->u32[2];
                dst->u32[3] = s1->u32[3];
            }
            dst->u32[0] = f32_to_u32((float)ieee_round_f64((double)u32_to_f32(sbits), rmode));
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        if (op3 == 0x0BU) { /* (V)ROUNDSD */
            uint64_t sbits = 0ULL;
            if (m.is_mem) {
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &sbits)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                sbits = ctx->ymm[m.rm & 15U].u64[0];
            }
            if (vex->is_vex) {
                dst->u64[1] = ctx->ymm[vex->vex_vvvv].u64[1];
            }
            dst->u64[0] = f64_to_u64(ieee_round_f64(u64_to_f64(sbits), rmode));
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        bbios_vec256_t src;
        if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &src)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        if (op3 == 0x08U) { /* ROUNDPS */
            size_t lanes = vbytes / 4U;
            for (size_t i = 0U; i < lanes; ++i) {
                dst->u32[i] = f32_to_u32((float)ieee_round_f64((double)u32_to_f32(src.u32[i]), rmode));
            }
        } else { /* ROUNDPD */
            size_t lanes = vbytes / 8U;
            for (size_t i = 0U; i < lanes; ++i) {
                dst->u64[i] = f64_to_u64(ieee_round_f64(u64_to_f64(src.u64[i]), rmode));
            }
        }
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    /* (V)PALIGNR (`0F 3A 0F`) */
    if (op3 == 0x0FU) {
        bbios_vec256_t rhs;
        if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
        bbios_vec256_t out;
        memset(&out, 0, sizeof(out));
        size_t blocks = vbytes / 16U;
        for (size_t b = 0U; b < blocks; ++b) {
            uint8_t concat[32];
            memcpy(concat, &rhs.u8[b * 16U], 16U);
            memcpy(concat + 16U, &lhs.u8[b * 16U], 16U);
            for (size_t i = 0U; i < 16U; ++i) {
                size_t idx = (size_t)imm8 + i;
                out.u8[b * 16U + i] = (idx < 32U) ? concat[idx] : 0U;
            }
        }
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
        memcpy(dst->u8, out.u8, vbytes);
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    /* (V)PEXTRB (14), (V)PEXTRW (15), (V)PEXTRD/Q (16), (V)EXTRACTPS (17) */
    if (op3 >= 0x14U && op3 <= 0x17U) {
        const bbios_vec256_t *src = &ctx->ymm[m.reg & 15U];
        if (op3 == 0x14U) {
            uint64_t val = (uint64_t)src->u8[imm8 & 15U];
            if (m.is_mem) {
                if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 8U, false, val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                *gpr64_ptr(ctx, m.rm) = val;
            }
        } else if (op3 == 0x15U) {
            uint64_t val = (uint64_t)src->u16[imm8 & 7U];
            if (m.is_mem) {
                if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 16U, false, val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                *gpr64_ptr(ctx, m.rm) = val;
            }
        } else if (op3 == 0x16U && rex_w) {
            uint64_t val = src->u64[imm8 & 1U];
            if (!write_rm_int(ctx, &m, 64U, true, next_rip, seg_fs, addr_size_32, false, val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
        } else {
            uint64_t val = (uint64_t)src->u32[imm8 & 3U];
            if (!write_rm_int(ctx, &m, 32U, true, next_rip, seg_fs, addr_size_32, false, val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
        }
        return interp_ok(ctx, next_rip);
    }

    /* (V)BLENDPS (0C), (V)BLENDPD (0D), (V)PBLENDW (0E), (V)INSERTPS (21), (V)DPPS (40) */
    if (op3 == 0x0CU || op3 == 0x0DU || op3 == 0x0EU || op3 == 0x21U || op3 == 0x40U) {
        const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

        if (op3 == 0x21U) { /* (V)INSERTPS */
            uint32_t tmp_src = 0U;
            if (m.is_mem) {
                uint64_t v = 0ULL;
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                tmp_src = (uint32_t)v;
            } else {
                tmp_src = ctx->ymm[m.rm & 15U].u32[(imm8 >> 6U) & 3U];
            }
            bbios_vec256_t out = lhs;
            out.u32[(imm8 >> 4U) & 3U] = tmp_src;
            for (size_t i = 0U; i < 4U; ++i) {
                if ((imm8 & (1U << i)) != 0U) {
                    out.u32[i] = 0U;
                }
            }
            memcpy(dst->u8, out.u8, 16U);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        bbios_vec256_t rhs;
        if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        bbios_vec256_t out;
        memset(&out, 0, sizeof(out));

        if (op3 == 0x0CU) { /* BLENDPS */
            for (size_t i = 0U; i < vbytes / 4U; ++i) {
                out.u32[i] = ((imm8 & (1U << i)) != 0U) ? rhs.u32[i] : lhs.u32[i];
            }
        } else if (op3 == 0x0DU) { /* BLENDPD */
            for (size_t i = 0U; i < vbytes / 8U; ++i) {
                out.u64[i] = ((imm8 & (1U << i)) != 0U) ? rhs.u64[i] : lhs.u64[i];
            }
        } else if (op3 == 0x0EU) { /* PBLENDW */
            for (size_t b = 0U; b < vbytes / 16U; ++b) {
                for (size_t i = 0U; i < 8U; ++i) {
                    out.u16[b * 8U + i] = ((imm8 & (1U << i)) != 0U) ? rhs.u16[b * 8U + i] : lhs.u16[b * 8U + i];
                }
            }
        } else { /* DPPS (0x40) */
            size_t blocks = vbytes / 16U;
            for (size_t b = 0U; b < blocks; ++b) {
                size_t base = b * 4U;
                float sum = 0.0f;
                for (size_t i = 0U; i < 4U; ++i) {
                    if (((imm8 >> (4U + i)) & 1U) != 0U) {
                        sum += u32_to_f32(lhs.u32[base + i]) * u32_to_f32(rhs.u32[base + i]);
                    }
                }
                uint32_t sbits = f32_to_u32(sum);
                for (size_t i = 0U; i < 4U; ++i) {
                    out.u32[base + i] = ((imm8 & (1U << i)) != 0U) ? sbits : 0U;
                }
            }
        }
        memcpy(dst->u8, out.u8, vbytes);
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    if (op3 == 0x20U || op3 == 0x22U) { /* (V)PINSRB (20) / (V)PINSRD / PINSRQ (22) */
        uint8_t w = (op3 == 0x20U) ? (m.is_mem ? 8U : 32U) : (rex_w ? 64U : 32U);
        uint64_t v = 0ULL;
        if (!read_rm_int(ctx, &m, w, true, next_rip, seg_fs, addr_size_32, false, &v)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
        if (vex->is_vex) {
            const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
            dst->u64[0] = s1->u64[0];
            dst->u64[1] = s1->u64[1];
        }
        if (op3 == 0x20U) {
            dst->u8[imm8 & 15U] = (uint8_t)v;
        } else if (rex_w) {
            dst->u64[imm8 & 1U] = v;
        } else {
            dst->u32[imm8 & 3U] = (uint32_t)v;
        }
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    /* VPERMILPS/PD imm (04/05), VPERM2F128 (06), VINSERTF128 (18), VEXTRACTF128 (19), VBLENDVPS/PD/VB (4A/4B/4C) */
    if (op3 == 0x04U || op3 == 0x05U || op3 == 0x06U || op3 == 0x18U || op3 == 0x19U ||
        op3 == 0x4AU || op3 == 0x4BU || op3 == 0x4CU) {
        if (op3 == 0x19U) { /* VEXTRACTF128 xmm/m128, ymm2, imm8 */
            const bbios_vec256_t *src = &ctx->ymm[m.reg & 15U];
            const uint8_t *half = &src->u8[(imm8 & 1U) * 16U];
            if (m.is_mem) {
                uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
                uint64_t lo = 0ULL, hi = 0ULL;
                memcpy(&lo, half, 8U);
                memcpy(&hi, half + 8U, 8U);
                if (!tso_store_int(addr, 64U, false, lo) || !tso_store_int(addr + 8ULL, 64U, false, hi)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                bbios_vec256_t *dst_rm = &ctx->ymm[m.rm & 15U];
                memcpy(dst_rm->u8, half, 16U);
                memset(&dst_rm->u8[16], 0, 16U);
            }
            return interp_ok(ctx, next_rip);
        }

        size_t mem_len = (op3 == 0x18U) ? 16U : vbytes;
        bbios_vec256_t rhs;
        if (!read_rm_vec(ctx, &m, mem_len, next_rip, seg_fs, addr_size_32, &rhs)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
        const bbios_vec256_t mask_v = ctx->ymm[(imm8 >> 4U) & 15U];
        bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
        bbios_vec256_t out;
        memset(&out, 0, sizeof(out));

        if (op3 == 0x04U) { /* VPERMILPS imm8 */
            for (size_t b = 0U; b < vbytes / 16U; ++b) {
                for (size_t i = 0U; i < 4U; ++i) {
                    out.u32[b * 4U + i] = rhs.u32[b * 4U + ((imm8 >> (i * 2U)) & 3U)];
                }
            }
        } else if (op3 == 0x05U) { /* VPERMILPD imm8 */
            for (size_t b = 0U; b < vbytes / 16U; ++b) {
                for (size_t i = 0U; i < 2U; ++i) {
                    out.u64[b * 2U + i] = rhs.u64[b * 2U + ((imm8 >> (b * 2U + i)) & 1U)];
                }
            }
        } else if (op3 == 0x06U) { /* VPERM2F128 */
            const uint8_t *s[4] = { &lhs.u8[0], &lhs.u8[16], &rhs.u8[0], &rhs.u8[16] };
            if ((imm8 & 0x08U) == 0U) memcpy(&out.u8[0], s[imm8 & 3U], 16U);
            if ((imm8 & 0x80U) == 0U) memcpy(&out.u8[16], s[(imm8 >> 4U) & 3U], 16U);
        } else if (op3 == 0x18U) { /* VINSERTF128 */
            out = lhs;
            memcpy(&out.u8[(imm8 & 1U) * 16U], rhs.u8, 16U);
        } else if (op3 == 0x4AU) { /* VBLENDVPS */
            for (size_t i = 0U; i < vbytes / 4U; ++i) {
                out.u32[i] = (mask_v.u32[i] & 0x80000000U) ? rhs.u32[i] : lhs.u32[i];
            }
        } else if (op3 == 0x4BU) { /* VBLENDVPD */
            for (size_t i = 0U; i < vbytes / 8U; ++i) {
                out.u64[i] = (mask_v.u64[i] & 0x8000000000000000ULL) ? rhs.u64[i] : lhs.u64[i];
            }
        } else { /* VPBLENDVB (4C) */
            for (size_t i = 0U; i < vbytes; ++i) {
                out.u8[i] = (mask_v.u8[i] & 0x80U) ? rhs.u8[i] : lhs.u8[i];
            }
        }
        memcpy(dst->u8, out.u8, vbytes);
        vec_clear_upper_if_vex128(dst, vex);
        return interp_ok(ctx, next_rip);
    }

    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
}

/* --- Two-Byte `0F xx` & `VEX.0F` Opcode Escape Handler --- */

static int interp_step_0f(
    bbios_x64_context_t    *ctx,
    const uint8_t          *code,
    size_t                 *pos,
    uint8_t                 op2,
    bool                    op_size_16,
    bool                    addr_size_32,
    bool                    seg_fs,
    bool                    has_lock,
    uint8_t                 sse_rep,
    bool                    has_rex,
    uint8_t                 rex_w,
    uint8_t                 rex_r,
    uint8_t                 rex_x,
    uint8_t                 rex_b,
    const bbios_vex_info_t *vex
) {
    const uint8_t width  = rex_w ? 64U : (op_size_16 ? 16U : 32U);
    const size_t  vbytes = (vex->is_vex && vex->vex_l != 0U) ? 32U : 16U;

    if (!vex->is_vex) {
        if (op2 == 0x38U) {
            uint8_t op3 = code[(*pos)++];
            return interp_step_0f38(
                ctx, code, pos, op3, op_size_16, addr_size_32, seg_fs,
                has_lock, sse_rep, has_rex, rex_w, rex_r, rex_x, rex_b, vex
            );
        }
        if (op2 == 0x3AU) {
            uint8_t op3 = code[(*pos)++];
            return interp_step_0f3a(
                ctx, code, pos, op3, op_size_16, addr_size_32, seg_fs,
                rex_w, rex_r, rex_x, rex_b, vex
            );
        }
    }

    /* SYSCALL (0F 05) */
    if (!vex->is_vex && op2 == 0x05U) {
        uint64_t next_rip = ctx->rip + (*pos);
        ctx->rcx = next_rip;
        ctx->r11 = ctx->rflags;
        ctx->rip = next_rip;
        bbios_aot_syscall_or_hle(ctx);
        bbios_cpu_record_interp_inst();
        return BBIOS_STEP_OK;
    }

    /* UD2 (0F 0B) */
    if (!vex->is_vex && op2 == 0x0BU) {
        return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
    }

    /* RDTSC (0F 31) */
    if (!vex->is_vex && op2 == 0x31U) {
        uint64_t tsc = atomic_fetch_add_explicit(&g_virtual_tsc, 64ULL, memory_order_relaxed);
        ctx->rax = (uint64_t)(uint32_t)(tsc & 0xFFFFFFFFULL);
        ctx->rdx = (uint64_t)(uint32_t)(tsc >> 32U);
        return interp_ok(ctx, ctx->rip + (*pos));
    }

    /* CPUID (0F A2) -> AuthenticAMD Family 16h (PS4 AMD Jaguar btver2) */
    if (!vex->is_vex && op2 == 0xA2U) {
        uint32_t leaf    = (uint32_t)ctx->rax;
        uint32_t subleaf = (uint32_t)ctx->rcx;
        uint32_t eax = 0U, ebx = 0U, ecx = 0U, edx = 0U;

        if (leaf == 0U) {
            eax = 0x0000000DU;
            ebx = 0x68747541U; /* "Auth" */
            edx = 0x69746E65U; /* "enti" */
            ecx = 0x444D4163U; /* "cAMD" */
        } else if (leaf == 1U) {
            eax = 0x00600F01U; /* AMD Family 16h Jaguar */
            ebx = 0x00080800U; /* 8 cores, 64B cache line */
            ecx = (1U << 0U)  | (1U << 1U)  | (1U << 9U)  | (1U << 13U) |
                  (1U << 19U) | (1U << 20U) | (1U << 22U) | (1U << 23U) |
                  (1U << 25U) | (1U << 26U) | (1U << 27U) | (1U << 28U) |
                  (1U << 29U); /* SSE3..SSE4.2, CMPXCHG16B, MOVBE, POPCNT, AES, XSAVE, AVX, F16C */
            edx = (1U << 0U)  | (1U << 4U)  | (1U << 8U)  | (1U << 15U) |
                  (1U << 19U) | (1U << 23U) | (1U << 24U) | (1U << 25U) |
                  (1U << 26U) | (1U << 28U); /* FPU, TSC, CX8, CMOV, CLFSH, MMX, FXSR, SSE, SSE2, HTT */
        } else if (leaf == 7U && subleaf == 0U) {
            ebx = (1U << 3U); /* BMI1 */
        } else if (leaf == 0x80000000U) {
            eax = 0x8000001CU;
            ebx = 0x68747541U;
            edx = 0x69746E65U;
            ecx = 0x444D4163U;
        } else if (leaf == 0x80000001U) {
            ecx = (1U << 5U) | (1U << 6U);   /* ABM/LZCNT, SSE4A */
            edx = (1U << 27U) | (1U << 29U); /* RDTSCP, Long Mode */
        }

        ctx->rax = (uint64_t)eax;
        ctx->rbx = (uint64_t)ebx;
        ctx->rcx = (uint64_t)ecx;
        ctx->rdx = (uint64_t)edx;
        return interp_ok(ctx, ctx->rip + (*pos));
    }

    /* VZEROUPPER / VZEROALL / EMMS (0F 77) */
    if (op2 == 0x77U) {
        if (vex->is_vex) {
            for (size_t i = 0U; i < 16U; ++i) {
                if (vex->vex_l != 0U) {
                    ctx->ymm[i].u64[0] = 0ULL;
                    ctx->ymm[i].u64[1] = 0ULL;
                }
                ctx->ymm[i].u64[2] = 0ULL;
                ctx->ymm[i].u64[3] = 0ULL;
            }
        }
        return interp_ok(ctx, ctx->rip + (*pos));
    }

    /* Multi-byte NOPs / Prefetch / ENDBR64 (0F 18 .. 0F 1F) */
    if (!vex->is_vex && op2 >= 0x18U && op2 <= 0x1FU) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        return interp_ok(ctx, ctx->rip + (*pos));
    }

    /* CMOVcc r16/32/64, r/m16/32/64 (0F 40 .. 0F 4F) */
    if (!vex->is_vex && op2 >= 0x40U && op2 <= 0x4FU) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        uint64_t next_rip = ctx->rip + (*pos);
        uint64_t src = 0ULL;
        if (!read_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &src)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        if (eval_cc(ctx->rflags, (uint8_t)(op2 & 0x0FU))) {
            write_gpr(ctx, m.reg, width, has_rex, src);
        } else if (width == 32U) {
            uint64_t cur = read_gpr(ctx, m.reg, 32U, has_rex);
            write_gpr(ctx, m.reg, 32U, has_rex, cur);
        }
        return interp_ok(ctx, next_rip);
    }

    /* Jcc rel32 (0F 80 .. 0F 8F) */
    if (!vex->is_vex && op2 >= 0x80U && op2 <= 0x8FU) {
        int32_t rel32 = read_le_i32(&code[*pos]);
        *pos += 4U;
        uint64_t next_rip = ctx->rip + (*pos);
        uint64_t target = eval_cc(ctx->rflags, (uint8_t)(op2 & 0x0FU))
            ? (next_rip + (uint64_t)(int64_t)rel32)
            : next_rip;
        return interp_ok(ctx, target);
    }

    /* SETcc r/m8 (0F 90 .. 0F 9F) */
    if (!vex->is_vex && op2 >= 0x90U && op2 <= 0x9FU) {
        bbios_modrm_t m;
        decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
        uint64_t next_rip = ctx->rip + (*pos);
        uint64_t bit = eval_cc(ctx->rflags, (uint8_t)(op2 & 0x0FU)) ? 1ULL : 0ULL;
        if (!write_rm_int(ctx, &m, 8U, has_rex, next_rip, seg_fs, addr_size_32, has_lock, bit)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        return interp_ok(ctx, next_rip);
    }

    /* BSWAP r32/r64 (0F C8 .. 0F CF) */
    if (!vex->is_vex && op2 >= 0xC8U && op2 <= 0xCFU) {
        uint8_t reg = (uint8_t)(((uint32_t)op2 - 0xC8U) | ((uint32_t)rex_b << 3U));
        if (rex_w) {
            write_gpr(ctx, reg, 64U, true, bswap_u64(read_gpr(ctx, reg, 64U, true)));
        } else {
            write_gpr(ctx, reg, 32U, true, (uint64_t)bswap_u32((uint32_t)read_gpr(ctx, reg, 32U, true)));
        }
        return interp_ok(ctx, ctx->rip + (*pos));
    }

    switch (op2) {
        /* --- Fence / MXCSR (`0F AE`) --- */
        case 0xAEU: {
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            if (!m.is_mem) {
                if (m.subop == 5U)      atomic_thread_fence(memory_order_acquire);
                else if (m.subop == 6U) atomic_thread_fence(memory_order_seq_cst);
                else if (m.subop == 7U) atomic_thread_fence(memory_order_release);
                else return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            } else if (m.subop == 2U) {
                uint64_t v = 0ULL;
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                ctx->mxcsr = (uint32_t)v;
            } else if (m.subop == 3U) {
                if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, (uint64_t)ctx->mxcsr)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            return interp_ok(ctx, next_rip);
        }

        /* --- Integer Multiply, Extends, Bit-Test, Bit-Scan, POPCNT, Atomics --- */

        case 0xAFU: { /* IMUL r16/32/64, r/m16/32/64 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint64_t rhs = 0ULL;
            if (!read_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t lhs  = read_gpr(ctx, m.reg, width, has_rex);
            uint64_t prod = eval_imul_trunc(lhs, rhs, width, &ctx->rflags);
            write_gpr(ctx, m.reg, width, has_rex, prod);
            return interp_ok(ctx, next_rip);
        }

        case 0xB6U:
        case 0xB7U:
        case 0xBEU:
        case 0xBFU: { /* MOVZX / MOVSX */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint8_t src_w = (op2 == 0xB6U || op2 == 0xBEU) ? 8U : 16U;
            uint64_t src = 0ULL;
            if (!read_rm_int(ctx, &m, src_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t val = (op2 == 0xBEU || op2 == 0xBFU)
                ? (uint64_t)sign_extend_width(src, src_w)
                : src;
            write_gpr(ctx, m.reg, width, has_rex, val);
            return interp_ok(ctx, next_rip);
        }

        case 0xA3U:   /* BT  r/m, reg */
        case 0xABU:   /* BTS r/m, reg */
        case 0xB3U:   /* BTR r/m, reg */
        case 0xBBU:   /* BTC r/m, reg */
        case 0xBAU: { /* BT/BTS/BTR/BTC r/m, imm8 (/4..7) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint8_t bt_kind = 0U; /* 0=BT, 1=BTS, 2=BTR, 3=BTC */
            int64_t bit_ofs = 0;

            if (op2 == 0xBAU) {
                if (m.subop < 4U) {
                    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                }
                bt_kind = (uint8_t)(m.subop - 4U);
                bit_ofs = (int64_t)code[(*pos)++];
            } else {
                bt_kind = (op2 == 0xA3U) ? 0U : (op2 == 0xABU) ? 1U : (op2 == 0xB3U) ? 2U : 3U;
                bit_ofs = sign_extend_width(read_gpr(ctx, m.reg, width, has_rex), width);
            }

            uint64_t next_rip = ctx->rip + (*pos);
            uint8_t bit_in_word = (uint8_t)((uint64_t)bit_ofs & (uint64_t)(width - 1U));

            if (!m.is_mem) {
                uint64_t v = read_gpr(ctx, m.rm, width, has_rex);
                bool cf = ((v >> bit_in_word) & 1ULL) != 0ULL;
                ctx->rflags = (ctx->rflags & ~BBIOS_RFLAG_CF) | (cf ? BBIOS_RFLAG_CF : 0ULL);
                if (bt_kind == 1U)      v |= (1ULL << bit_in_word);
                else if (bt_kind == 2U) v &= ~(1ULL << bit_in_word);
                else if (bt_kind == 3U) v ^= (1ULL << bit_in_word);
                if (bt_kind != 0U) {
                    write_gpr(ctx, m.rm, width, has_rex, v);
                }
                return interp_ok(ctx, next_rip);
            }

            uint64_t base_addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
            if (op2 != 0xBAU) {
                /* Signed bit index across memory elements of `width` bits */
                int64_t elem_bytes = (int64_t)(width / 8U);
                int64_t word_idx   = (bit_ofs >= 0)
                    ? (bit_ofs / (int64_t)width)
                    : -(((-bit_ofs - 1) / (int64_t)width) + 1);
                base_addr += (uint64_t)(word_idx * elem_bytes);
            }

            uint64_t v = 0ULL;
            if (!tso_load_int(base_addr, width, has_lock, &v)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            bool cf = ((v >> bit_in_word) & 1ULL) != 0ULL;
            ctx->rflags = (ctx->rflags & ~BBIOS_RFLAG_CF) | (cf ? BBIOS_RFLAG_CF : 0ULL);
            if (bt_kind != 0U) {
                if (bt_kind == 1U)      v |= (1ULL << bit_in_word);
                else if (bt_kind == 2U) v &= ~(1ULL << bit_in_word);
                else                    v ^= (1ULL << bit_in_word);
                if (!tso_store_int(base_addr, width, has_lock, v)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xB8U: { /* POPCNT r16/32/64, r/m16/32/64 (F3 0F B8) */
            if (sse_rep != 0xF3U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint64_t src = 0ULL;
            if (!read_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, false, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t masked = src & width_mask(width);
            uint64_t cnt = (uint64_t)popcnt_u64(masked);
            write_gpr(ctx, m.reg, width, has_rex, cnt);
            ctx->rflags &= ~BBIOS_ARITH_FLAGS_MASK;
            if (masked == 0ULL) {
                ctx->rflags |= BBIOS_RFLAG_ZF;
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xBCU:   /* BSF / TZCNT (F3 0F BC) */
        case 0xBDU: { /* BSR / LZCNT (F3 0F BD) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint64_t src = 0ULL;
            if (!read_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, false, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t masked = src & width_mask(width);

            if (sse_rep == 0xF3U) { /* TZCNT / LZCNT */
                uint64_t res = (masked == 0ULL)
                    ? (uint64_t)width
                    : (uint64_t)((op2 == 0xBCU) ? ctz_u64(masked) : clz_width(masked, width));
                write_gpr(ctx, m.reg, width, has_rex, res);
                ctx->rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_ZF);
                if (masked == 0ULL) ctx->rflags |= BBIOS_RFLAG_CF;
                if (res == 0ULL)    ctx->rflags |= BBIOS_RFLAG_ZF;
            } else { /* BSF / BSR */
                if (masked == 0ULL) {
                    ctx->rflags |= BBIOS_RFLAG_ZF;
                } else {
                    ctx->rflags &= ~BBIOS_RFLAG_ZF;
                    uint8_t idx = (op2 == 0xBCU)
                        ? ctz_u64(masked)
                        : (uint8_t)((width - 1U) - clz_width(masked, width));
                    write_gpr(ctx, m.reg, width, has_rex, (uint64_t)idx);
                }
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xB0U:   /* CMPXCHG r/m8, r8 */
        case 0xB1U: { /* CMPXCHG r/m16/32/64, r16/32/64 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint8_t cw = (op2 == 0xB0U) ? 8U : width;
            uint64_t acc = read_gpr(ctx, 0U, cw, has_rex);
            uint64_t desired = read_gpr(ctx, m.reg, cw, has_rex);

            if (!m.is_mem) {
                uint64_t cur = read_gpr(ctx, m.rm, cw, has_rex);
                (void)eval_alu_op(7U /* CMP */, acc, cur, cw, &ctx->rflags);
                if ((acc & width_mask(cw)) == (cur & width_mask(cw))) {
                    write_gpr(ctx, m.rm, cw, has_rex, desired);
                } else {
                    write_gpr(ctx, 0U, cw, has_rex, cur);
                }
                return interp_ok(ctx, next_rip);
            }

            uint64_t addr = resolve_mem_addr(ctx, m.is_mem ? &m : &m, next_rip, seg_fs, addr_size_32);
            if (addr == 0ULL) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }

            /* True hardware atomic CAS on naturally aligned memory (ARM64 LSE CASAL) */
            bool exchanged = false;
            uint64_t loaded_old = 0ULL;
            if (cw == 8U) {
                uint8_t exp8 = (uint8_t)acc;
                exchanged = atomic_compare_exchange_strong_explicit(
                    (_Atomic uint8_t *)(uintptr_t)addr, &exp8, (uint8_t)desired,
                    memory_order_seq_cst, memory_order_seq_cst
                );
                loaded_old = (uint64_t)exp8;
            } else if (cw == 16U && (addr & 1ULL) == 0ULL) {
                uint16_t exp16 = (uint16_t)acc;
                exchanged = atomic_compare_exchange_strong_explicit(
                    (_Atomic uint16_t *)(uintptr_t)addr, &exp16, (uint16_t)desired,
                    memory_order_seq_cst, memory_order_seq_cst
                );
                loaded_old = (uint64_t)exp16;
            } else if (cw == 32U && (addr & 3ULL) == 0ULL) {
                uint32_t exp32 = (uint32_t)acc;
                exchanged = atomic_compare_exchange_strong_explicit(
                    (_Atomic uint32_t *)(uintptr_t)addr, &exp32, (uint32_t)desired,
                    memory_order_seq_cst, memory_order_seq_cst
                );
                loaded_old = (uint64_t)exp32;
            } else if (cw == 64U && (addr & 7ULL) == 0ULL) {
                uint64_t exp64 = acc;
                exchanged = atomic_compare_exchange_strong_explicit(
                    (_Atomic uint64_t *)(uintptr_t)addr, &exp64, desired,
                    memory_order_seq_cst, memory_order_seq_cst
                );
                loaded_old = exp64;
            } else {
                (void)tso_load_int(addr, cw, true, &loaded_old);
                if ((loaded_old & width_mask(cw)) == (acc & width_mask(cw))) {
                    (void)tso_store_int(addr, cw, true, desired);
                    exchanged = true;
                }
            }

            (void)eval_alu_op(7U /* CMP */, acc, exchanged ? acc : loaded_old, cw, &ctx->rflags);
            if (!exchanged) {
                write_gpr(ctx, 0U, cw, has_rex, loaded_old);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xC0U:   /* XADD r/m8, r8 */
        case 0xC1U: { /* XADD r/m16/32/64, r16/32/64 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint8_t xw = (op2 == 0xC0U) ? 8U : width;
            uint64_t addend = read_gpr(ctx, m.reg, xw, has_rex);
            uint64_t old_rm = 0ULL;

            if (!m.is_mem) {
                old_rm = read_gpr(ctx, m.rm, xw, has_rex);
                uint64_t sum = eval_alu_op(0U /* ADD */, old_rm, addend, xw, &ctx->rflags);
                write_gpr(ctx, m.reg, xw, has_rex, old_rm);
                write_gpr(ctx, m.rm, xw, has_rex, sum);
                return interp_ok(ctx, next_rip);
            }

            uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
            if (!tso_fetch_add(addr, xw, addend, &old_rm)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }

            (void)eval_alu_op(0U /* ADD */, old_rm, addend, xw, &ctx->rflags);
            write_gpr(ctx, m.reg, xw, has_rex, old_rm);
            return interp_ok(ctx, next_rip);
        }

        case 0xC7U: { /* Group 9: CMPXCHG8B / CMPXCHG16B (/1), RDRAND (/6) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);

            if (!m.is_mem && m.subop == 6U) { /* RDRAND r16/32/64 */
                uint64_t rnd = atomic_fetch_add_explicit(&g_virtual_tsc, 0x9E3779B97F4A7C15ULL, memory_order_relaxed);
                write_gpr(ctx, m.rm, width, has_rex, rnd);
                ctx->rflags = (ctx->rflags & ~BBIOS_ARITH_FLAGS_MASK) | BBIOS_RFLAG_CF;
                return interp_ok(ctx, next_rip);
            }

            if (!m.is_mem || m.subop != 1U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }

            uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
            if (addr == 0ULL) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }

            while (atomic_flag_test_and_set_explicit(&g_cmpxchg16b_lock, memory_order_acquire)) {
            }
            if (rex_w) { /* CMPXCHG16B m128 */
                uint64_t m_lo = 0ULL, m_hi = 0ULL;
                memcpy(&m_lo, (const void *)(uintptr_t)addr, 8U);
                memcpy(&m_hi, (const void *)(uintptr_t)(addr + 8ULL), 8U);
                if (m_lo == ctx->rax && m_hi == ctx->rdx) {
                    memcpy((void *)(uintptr_t)addr, &ctx->rbx, 8U);
                    memcpy((void *)(uintptr_t)(addr + 8ULL), &ctx->rcx, 8U);
                    ctx->rflags |= BBIOS_RFLAG_ZF;
                } else {
                    ctx->rax = m_lo;
                    ctx->rdx = m_hi;
                    ctx->rflags &= ~BBIOS_RFLAG_ZF;
                }
            } else { /* CMPXCHG8B m64 */
                uint64_t m64 = 0ULL;
                memcpy(&m64, (const void *)(uintptr_t)addr, 8U);
                uint64_t expected = ((ctx->rdx & 0xFFFFFFFFULL) << 32U) | (ctx->rax & 0xFFFFFFFFULL);
                if (m64 == expected) {
                    uint64_t desired = ((ctx->rcx & 0xFFFFFFFFULL) << 32U) | (ctx->rbx & 0xFFFFFFFFULL);
                    memcpy((void *)(uintptr_t)addr, &desired, 8U);
                    ctx->rflags |= BBIOS_RFLAG_ZF;
                } else {
                    ctx->rax = (uint64_t)(uint32_t)(m64 & 0xFFFFFFFFULL);
                    ctx->rdx = (uint64_t)(uint32_t)(m64 >> 32U);
                    ctx->rflags &= ~BBIOS_RFLAG_ZF;
                }
            }
            atomic_thread_fence(memory_order_seq_cst);
            atomic_flag_clear_explicit(&g_cmpxchg16b_lock, memory_order_release);
            return interp_ok(ctx, next_rip);
        }

        /* --- SSE & VEX Vector / Scalar Moves --- */

        case 0x10U:   /* (V)MOVUPS / MOVUPD / MOVSS / MOVSD load */
        case 0x28U:   /* (V)MOVAPS / MOVAPD load */
        case 0x6FU: { /* (V)MOVDQA (66) / MOVDQU (F3) load */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (op2 == 0x10U && sse_rep == 0xF3U) { /* (V)MOVSS load */
                if (m.is_mem) {
                    uint64_t v32 = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v32)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    dst->u32[0] = (uint32_t)v32;
                    dst->u32[1] = 0U;
                    dst->u32[2] = 0U;
                    dst->u32[3] = 0U;
                } else {
                    uint32_t low = ctx->ymm[m.rm & 15U].u32[0];
                    if (vex->is_vex) {
                        const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
                        dst->u32[1] = s1->u32[1];
                        dst->u32[2] = s1->u32[2];
                        dst->u32[3] = s1->u32[3];
                    }
                    dst->u32[0] = low;
                }
                vec_clear_upper_if_vex128(dst, vex);
            } else if (op2 == 0x10U && sse_rep == 0xF2U) { /* (V)MOVSD load */
                if (m.is_mem) {
                    uint64_t v64 = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &v64)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    dst->u64[0] = v64;
                    dst->u64[1] = 0ULL;
                } else {
                    uint64_t low = ctx->ymm[m.rm & 15U].u64[0];
                    if (vex->is_vex) {
                        dst->u64[1] = ctx->ymm[vex->vex_vvvv].u64[1];
                    }
                    dst->u64[0] = low;
                }
                vec_clear_upper_if_vex128(dst, vex);
            } else { /* 128-bit / 256-bit packed load */
                bbios_vec256_t tmp;
                if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &tmp)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                memcpy(dst->u8, tmp.u8, vbytes);
                vec_clear_upper_if_vex128(dst, vex);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x11U:   /* (V)MOVUPS / MOVUPD / MOVSS / MOVSD store */
        case 0x29U:   /* (V)MOVAPS / MOVAPD store */
        case 0x2BU:   /* (V)MOVNTPS / MOVNTPD store */
        case 0x7FU:   /* (V)MOVDQA (66) / MOVDQU (F3) store */
        case 0xE7U: { /* (V)MOVNTDQ store */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            const bbios_vec256_t src = ctx->ymm[m.reg & 15U];

            if (op2 == 0x11U && sse_rep == 0xF3U) { /* (V)MOVSS store */
                if (m.is_mem) {
                    if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, (uint64_t)src.u32[0])) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    bbios_vec256_t *dst = &ctx->ymm[m.rm & 15U];
                    if (vex->is_vex) {
                        const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
                        dst->u32[1] = s1->u32[1];
                        dst->u32[2] = s1->u32[2];
                        dst->u32[3] = s1->u32[3];
                    }
                    dst->u32[0] = src.u32[0];
                    vec_clear_upper_if_vex128(dst, vex);
                }
            } else if (op2 == 0x11U && sse_rep == 0xF2U) { /* (V)MOVSD store */
                if (m.is_mem) {
                    if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, src.u64[0])) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    bbios_vec256_t *dst = &ctx->ymm[m.rm & 15U];
                    if (vex->is_vex) {
                        dst->u64[1] = ctx->ymm[vex->vex_vvvv].u64[1];
                    }
                    dst->u64[0] = src.u64[0];
                    vec_clear_upper_if_vex128(dst, vex);
                }
            } else { /* 128-bit / 256-bit packed store */
                if (m.is_mem) {
                    if (!tso_store_vec(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), vbytes, &src)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    bbios_vec256_t *dst = &ctx->ymm[m.rm & 15U];
                    memcpy(dst->u8, src.u8, vbytes);
                    vec_clear_upper_if_vex128(dst, vex);
                }
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x12U:   /* MOVLPS / MOVHLPS / MOVDDUP (F2) / MOVSLDUP (F3) */
        case 0x16U: { /* MOVHPS / MOVLHPS / MOVSHDUP (F3) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            const bbios_vec256_t s1 = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];

            if (sse_rep == 0xF3U) { /* MOVSLDUP (12) / MOVSHDUP (16) */
                bbios_vec256_t rhs;
                if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                size_t pairs = vbytes / 8U;
                size_t odd   = (op2 == 0x16U) ? 1U : 0U;
                for (size_t p = 0U; p < pairs; ++p) {
                    uint32_t v = rhs.u32[p * 2U + odd];
                    dst->u32[p * 2U]      = v;
                    dst->u32[p * 2U + 1U] = v;
                }
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            if (op2 == 0x12U && sse_rep == 0xF2U) { /* MOVDDUP */
                if (vex->is_vex && vex->vex_l != 0U) {
                    bbios_vec256_t rhs;
                    if (!read_rm_vec(ctx, &m, 32U, next_rip, seg_fs, addr_size_32, &rhs)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    dst->u64[0] = rhs.u64[0];
                    dst->u64[1] = rhs.u64[0];
                    dst->u64[2] = rhs.u64[2];
                    dst->u64[3] = rhs.u64[2];
                } else {
                    uint64_t v = 0ULL;
                    if (m.is_mem) {
                        if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &v)) {
                            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                        }
                    } else {
                        v = ctx->ymm[m.rm & 15U].u64[0];
                    }
                    dst->u64[0] = v;
                    dst->u64[1] = v;
                    vec_clear_upper_if_vex128(dst, vex);
                }
                return interp_ok(ctx, next_rip);
            }

            if (m.is_mem) {
                uint64_t v64 = 0ULL;
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &v64)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                if (op2 == 0x12U) {
                    dst->u64[0] = v64;
                    dst->u64[1] = s1.u64[1];
                } else {
                    dst->u64[0] = s1.u64[0];
                    dst->u64[1] = v64;
                }
            } else {
                const bbios_vec256_t rhs = ctx->ymm[m.rm & 15U];
                if (op2 == 0x12U) { /* MOVHLPS */
                    dst->u64[0] = rhs.u64[1];
                    dst->u64[1] = s1.u64[1];
                } else { /* MOVLHPS */
                    dst->u64[0] = s1.u64[0];
                    dst->u64[1] = rhs.u64[0];
                }
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x13U:   /* MOVLPS / MOVLPD m64, xmm1 */
        case 0x17U: { /* MOVHPS / MOVHPD m64, xmm1 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            if (!m.is_mem) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint64_t next_rip = ctx->rip + (*pos);
            uint64_t val = (op2 == 0x13U) ? ctx->ymm[m.reg & 15U].u64[0] : ctx->ymm[m.reg & 15U].u64[1];
            if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        /* --- Unpacks & Shuffles --- */

        case 0x14U:   /* (V)UNPCKLPS / UNPCKLPD */
        case 0x15U: { /* (V)UNPCKHPS / UNPCKHPD */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));
            size_t blocks = vbytes / 16U;

            for (size_t b = 0U; b < blocks; ++b) {
                if (op_size_16) { /* UNPCKLPD / UNPCKHPD */
                    size_t idx = (op2 == 0x14U) ? 0U : 1U;
                    out.u64[b * 2U + 0U] = lhs.u64[b * 2U + idx];
                    out.u64[b * 2U + 1U] = rhs.u64[b * 2U + idx];
                } else { /* UNPCKLPS / UNPCKHPS */
                    size_t idx = (op2 == 0x14U) ? 0U : 2U;
                    out.u32[b * 4U + 0U] = lhs.u32[b * 4U + idx + 0U];
                    out.u32[b * 4U + 1U] = rhs.u32[b * 4U + idx + 0U];
                    out.u32[b * 4U + 2U] = lhs.u32[b * 4U + idx + 1U];
                    out.u32[b * 4U + 3U] = rhs.u32[b * 4U + idx + 1U];
                }
            }

            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x60U: case 0x61U: case 0x62U: case 0x6CU:   /* PUNPCKLBW/WD/DQ/QDQ */
        case 0x68U: case 0x69U: case 0x6AU: case 0x6DU: { /* PUNPCKHBW/WD/DQ/QDQ */
            if (!op_size_16) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));

            size_t esz = (op2 == 0x60U || op2 == 0x68U) ? 1U
                       : (op2 == 0x61U || op2 == 0x69U) ? 2U
                       : (op2 == 0x62U || op2 == 0x6AU) ? 4U : 8U;
            bool high = (op2 == 0x68U || op2 == 0x69U || op2 == 0x6AU || op2 == 0x6DU);
            size_t blocks = vbytes / 16U;
            size_t half_elems = 8U / esz;

            for (size_t b = 0U; b < blocks; ++b) {
                size_t src_base = b * 16U + (high ? 8U : 0U);
                size_t dst_base = b * 16U;
                for (size_t e = 0U; e < half_elems; ++e) {
                    memcpy(&out.u8[dst_base + (2U * e) * esz],       &lhs.u8[src_base + e * esz], esz);
                    memcpy(&out.u8[dst_base + (2U * e + 1U) * esz],  &rhs.u8[src_base + e * esz], esz);
                }
            }

            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x70U: { /* (V)PSHUFD (66) / PSHUFHW (F3) / PSHUFLW (F2) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint8_t imm8 = code[(*pos)++];
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t src;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            bbios_vec256_t out = src;
            size_t blocks = vbytes / 16U;

            for (size_t b = 0U; b < blocks; ++b) {
                if (op_size_16) { /* PSHUFD */
                    for (size_t i = 0U; i < 4U; ++i) {
                        uint8_t sel = (uint8_t)((imm8 >> (2U * i)) & 3U);
                        out.u32[b * 4U + i] = src.u32[b * 4U + sel];
                    }
                } else if (sse_rep == 0xF3U) { /* PSHUFHW */
                    for (size_t i = 0U; i < 4U; ++i) {
                        uint8_t sel = (uint8_t)((imm8 >> (2U * i)) & 3U);
                        out.u16[b * 8U + 4U + i] = src.u16[b * 8U + 4U + sel];
                    }
                } else if (sse_rep == 0xF2U) { /* PSHUFLW */
                    for (size_t i = 0U; i < 4U; ++i) {
                        uint8_t sel = (uint8_t)((imm8 >> (2U * i)) & 3U);
                        out.u16[b * 8U + i] = src.u16[b * 8U + sel];
                    }
                } else {
                    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                }
            }

            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0xC6U: { /* (V)SHUFPS / SHUFPD */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint8_t imm8 = code[(*pos)++];
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));
            size_t blocks = vbytes / 16U;

            for (size_t b = 0U; b < blocks; ++b) {
                if (op_size_16) { /* SHUFPD */
                    uint8_t s0 = (uint8_t)((imm8 >> (2U * b)) & 1U);
                    uint8_t s1 = (uint8_t)((imm8 >> (2U * b + 1U)) & 1U);
                    out.u64[b * 2U + 0U] = lhs.u64[b * 2U + s0];
                    out.u64[b * 2U + 1U] = rhs.u64[b * 2U + s1];
                } else { /* SHUFPS */
                    out.u32[b * 4U + 0U] = lhs.u32[b * 4U + ((imm8 >> 0U) & 3U)];
                    out.u32[b * 4U + 1U] = lhs.u32[b * 4U + ((imm8 >> 2U) & 3U)];
                    out.u32[b * 4U + 2U] = rhs.u32[b * 4U + ((imm8 >> 4U) & 3U)];
                    out.u32[b * 4U + 3U] = rhs.u32[b * 4U + ((imm8 >> 6U) & 3U)];
                }
            }

            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        /* --- Bitwise Vector Logic (`AND*`, `ANDN*`, `OR*`, `XOR*`, `PCMPEQ*`, Shifts) --- */

        case 0x54U:   /* (V)ANDPS / ANDPD */
        case 0x55U:   /* (V)ANDNPS / ANDNPD */
        case 0x56U:   /* (V)ORPS  / ORPD  */
        case 0x57U:   /* (V)XORPS / XORPD */
        case 0xDBU:   /* (V)PAND  */
        case 0xDFU:   /* (V)PANDN */
        case 0xEBU:   /* (V)POR   */
        case 0xEFU: { /* (V)PXOR  */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            size_t qwords = vbytes / 8U;

            for (size_t q = 0U; q < qwords; ++q) {
                if (op2 == 0x54U || op2 == 0xDBU) {
                    dst->u64[q] = lhs.u64[q] & rhs.u64[q];
                } else if (op2 == 0x55U || op2 == 0xDFU) {
                    dst->u64[q] = (~lhs.u64[q]) & rhs.u64[q];
                } else if (op2 == 0x56U || op2 == 0xEBU) {
                    dst->u64[q] = lhs.u64[q] | rhs.u64[q];
                } else {
                    dst->u64[q] = lhs.u64[q] ^ rhs.u64[q];
                }
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x74U:   /* (V)PCMPEQB */
        case 0x75U:   /* (V)PCMPEQW */
        case 0x76U:   /* (V)PCMPEQD */
        case 0xD4U:   /* (V)PADDQ   */
        case 0xFAU:   /* (V)PSUBD   */
        case 0xFBU:   /* (V)PSUBQ   */
        case 0xFEU: { /* (V)PADDD   */
            if (!op_size_16) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (op2 == 0x74U) {
                for (size_t i = 0U; i < vbytes; ++i) {
                    dst->u8[i] = (lhs.u8[i] == rhs.u8[i]) ? 0xFFU : 0x00U;
                }
            } else if (op2 == 0x75U) {
                for (size_t i = 0U; i < vbytes / 2U; ++i) {
                    dst->u16[i] = (lhs.u16[i] == rhs.u16[i]) ? 0xFFFFU : 0x0000U;
                }
            } else if (op2 == 0x76U) {
                for (size_t i = 0U; i < vbytes / 4U; ++i) {
                    dst->u32[i] = (lhs.u32[i] == rhs.u32[i]) ? 0xFFFFFFFFU : 0U;
                }
            } else if (op2 == 0xFEU) {
                for (size_t i = 0U; i < vbytes / 4U; ++i) dst->u32[i] = lhs.u32[i] + rhs.u32[i];
            } else if (op2 == 0xFAU) {
                for (size_t i = 0U; i < vbytes / 4U; ++i) dst->u32[i] = lhs.u32[i] - rhs.u32[i];
            } else if (op2 == 0xD4U) {
                for (size_t i = 0U; i < vbytes / 8U; ++i) dst->u64[i] = lhs.u64[i] + rhs.u64[i];
            } else {
                for (size_t i = 0U; i < vbytes / 8U; ++i) dst->u64[i] = lhs.u64[i] - rhs.u64[i];
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x71U:   /* Immediate packed word shifts (PSRLW /2, PSRAW /4, PSLLW /6) */
        case 0x72U:   /* Immediate packed dword shifts (PSRLD /2, PSRAD /4, PSLLD /6) */
        case 0x73U: { /* Immediate packed qword / byte shifts (PSRLQ /2, PSRLDQ /3, PSLLQ /6, PSLLDQ /7) */
            if (!op_size_16) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            if (m.is_mem) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint8_t imm8 = code[(*pos)++];
            uint64_t next_rip = ctx->rip + (*pos);

            const bbios_vec256_t src = ctx->ymm[m.rm & 15U];
            bbios_vec256_t *dst = &ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.rm & 15U)];
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));

            if (op2 == 0x71U) {
                for (size_t i = 0U; i < vbytes / 2U; ++i) {
                    if (m.subop == 2U)      out.u16[i] = (imm8 >= 16U) ? 0U : (uint16_t)(src.u16[i] >> imm8);
                    else if (m.subop == 6U) out.u16[i] = (imm8 >= 16U) ? 0U : (uint16_t)(src.u16[i] << imm8);
                    else if (m.subop == 4U) {
                        int16_t sv = (int16_t)src.u16[i];
                        uint8_t c  = (imm8 >= 15U) ? 15U : imm8;
                        out.u16[i] = (sv < 0) ? (uint16_t)(~((uint16_t)(~sv) >> c)) : (uint16_t)((uint16_t)sv >> c);
                    } else return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                }
            } else if (op2 == 0x72U) {
                for (size_t i = 0U; i < vbytes / 4U; ++i) {
                    if (m.subop == 2U)      out.u32[i] = (imm8 >= 32U) ? 0U : (src.u32[i] >> imm8);
                    else if (m.subop == 6U) out.u32[i] = (imm8 >= 32U) ? 0U : (src.u32[i] << imm8);
                    else if (m.subop == 4U) {
                        int32_t sv = (int32_t)src.u32[i];
                        uint8_t c  = (imm8 >= 31U) ? 31U : imm8;
                        out.u32[i] = (sv < 0) ? (~((uint32_t)(~sv) >> c)) : ((uint32_t)sv >> c);
                    } else return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                }
            } else {
                if (m.subop == 2U || m.subop == 6U) {
                    for (size_t i = 0U; i < vbytes / 8U; ++i) {
                        if (imm8 >= 64U) out.u64[i] = 0ULL;
                        else out.u64[i] = (m.subop == 2U) ? (src.u64[i] >> imm8) : (src.u64[i] << imm8);
                    }
                } else if (m.subop == 3U || m.subop == 7U) { /* PSRLDQ / PSLLDQ (byte shifts) */
                    size_t blocks = vbytes / 16U;
                    for (size_t b = 0U; b < blocks; ++b) {
                        for (size_t i = 0U; i < 16U; ++i) {
                            if (m.subop == 3U) {
                                size_t s = i + (size_t)imm8;
                                out.u8[b * 16U + i] = (s < 16U) ? src.u8[b * 16U + s] : 0U;
                            } else {
                                out.u8[b * 16U + i] = (i >= (size_t)imm8) ? src.u8[b * 16U + (i - (size_t)imm8)] : 0U;
                            }
                        }
                    }
                } else {
                    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                }
            }

            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        /* --- Movemask (`MOVMSKPS`, `MOVMSKPD`, `PMOVMSKB`) --- */

        case 0x50U:   /* (V)MOVMSKPS / MOVMSKPD */
        case 0xD7U: { /* (V)PMOVMSKB (66 0F D7) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            if (m.is_mem || (op2 == 0xD7U && !op_size_16)) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint64_t next_rip = ctx->rip + (*pos);
            const bbios_vec256_t *src = &ctx->ymm[m.rm & 15U];
            uint32_t mask = 0U;

            if (op2 == 0xD7U) {
                for (size_t i = 0U; i < vbytes; ++i) {
                    mask |= ((uint32_t)(src->u8[i] >> 7U) << i);
                }
            } else if (op_size_16) {
                for (size_t i = 0U; i < vbytes / 8U; ++i) {
                    mask |= ((uint32_t)(src->u64[i] >> 63U) << i);
                }
            } else {
                for (size_t i = 0U; i < vbytes / 4U; ++i) {
                    mask |= ((uint32_t)(src->u32[i] >> 31U) << i);
                }
            }
            write_gpr(ctx, m.reg, 32U, true, (uint64_t)mask);
            return interp_ok(ctx, next_rip);
        }

        /* --- Floating-Point Arithmetic, Min/Max, Sqrt, Rsqrt, Rcp --- */

        case 0x51U:   /* (V)SQRTPS / SQRTPD / SQRTSS / SQRTSD */
        case 0x52U:   /* (V)RSQRTPS / RSQRTSS */
        case 0x53U: { /* (V)RCPPS   / RCPSS   */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (sse_rep == 0xF3U) { /* Scalar f32 */
                uint32_t rhs = 0U;
                if (m.is_mem) {
                    uint64_t v = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    rhs = (uint32_t)v;
                } else {
                    rhs = ctx->ymm[m.rm & 15U].u32[0];
                }
                if (vex->is_vex) {
                    const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
                    dst->u32[1] = s1->u32[1];
                    dst->u32[2] = s1->u32[2];
                    dst->u32[3] = s1->u32[3];
                }
                if (op2 == 0x51U) {
                    dst->u32[0] = ieee_sqrt_f32_bits(rhs);
                } else if (op2 == 0x52U) {
                    float s = u32_to_f32(ieee_sqrt_f32_bits(rhs));
                    dst->u32[0] = f32_to_u32(1.0f / s);
                } else {
                    dst->u32[0] = f32_to_u32(1.0f / u32_to_f32(rhs));
                }
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            if (sse_rep == 0xF2U && op2 == 0x51U) { /* SQRTSD */
                uint64_t rhs = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &rhs)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    rhs = ctx->ymm[m.rm & 15U].u64[0];
                }
                if (vex->is_vex) {
                    dst->u64[1] = ctx->ymm[vex->vex_vvvv].u64[1];
                }
                dst->u64[0] = ieee_sqrt_f64_bits(rhs);
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            bbios_vec256_t src;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            if (op_size_16 && op2 == 0x51U) { /* SQRTPD */
                for (size_t i = 0U; i < vbytes / 8U; ++i) {
                    dst->u64[i] = ieee_sqrt_f64_bits(src.u64[i]);
                }
            } else if (!op_size_16) { /* SQRTPS / RSQRTPS / RCPPS */
                for (size_t i = 0U; i < vbytes / 4U; ++i) {
                    if (op2 == 0x51U) {
                        dst->u32[i] = ieee_sqrt_f32_bits(src.u32[i]);
                    } else if (op2 == 0x52U) {
                        dst->u32[i] = f32_to_u32(1.0f / u32_to_f32(ieee_sqrt_f32_bits(src.u32[i])));
                    } else {
                        dst->u32[i] = f32_to_u32(1.0f / u32_to_f32(src.u32[i]));
                    }
                }
            } else {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x58U:   /* (V)ADD* */
        case 0x59U:   /* (V)MUL* */
        case 0x5CU:   /* (V)SUB* */
        case 0x5DU:   /* (V)MIN* */
        case 0x5EU:   /* (V)DIV* */
        case 0x5FU: { /* (V)MAX* */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (sse_rep == 0xF3U) { /* Scalar single */
                uint32_t b_bits = 0U;
                if (m.is_mem) {
                    uint64_t v = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    b_bits = (uint32_t)v;
                } else {
                    b_bits = ctx->ymm[m.rm & 15U].u32[0];
                }
                uint32_t a_bits = lhs.u32[0];
                float a = u32_to_f32(a_bits);
                float b = u32_to_f32(b_bits);
                uint32_t r_bits = 0U;

                if (op2 == 0x5DU || op2 == 0x5FU) {
                    /* Architectural x86 MINSS/MAXSS: NaN or equal +-0 returns second operand `b` */
                    if (f32_bits_is_nan(a_bits) || f32_bits_is_nan(b_bits)) {
                        r_bits = b_bits;
                    } else if (op2 == 0x5DU) {
                        r_bits = (a < b) ? a_bits : b_bits;
                    } else {
                        r_bits = (a > b) ? a_bits : b_bits;
                    }
                } else {
                    float r = (op2 == 0x58U) ? (a + b)
                            : (op2 == 0x59U) ? (a * b)
                            : (op2 == 0x5CU) ? (a - b)
                                             : (a / b);
                    r_bits = f32_to_u32(r);
                }

                if (vex->is_vex) {
                    dst->u32[1] = lhs.u32[1];
                    dst->u32[2] = lhs.u32[2];
                    dst->u32[3] = lhs.u32[3];
                }
                dst->u32[0] = r_bits;
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            if (sse_rep == 0xF2U) { /* Scalar double */
                uint64_t b_bits = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &b_bits)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    b_bits = ctx->ymm[m.rm & 15U].u64[0];
                }
                uint64_t a_bits = lhs.u64[0];
                double a = u64_to_f64(a_bits);
                double b = u64_to_f64(b_bits);
                uint64_t r_bits = 0ULL;

                if (op2 == 0x5DU || op2 == 0x5FU) {
                    if (f64_bits_is_nan(a_bits) || f64_bits_is_nan(b_bits)) {
                        r_bits = b_bits;
                    } else if (op2 == 0x5DU) {
                        r_bits = (a < b) ? a_bits : b_bits;
                    } else {
                        r_bits = (a > b) ? a_bits : b_bits;
                    }
                } else {
                    double r = (op2 == 0x58U) ? (a + b)
                             : (op2 == 0x59U) ? (a * b)
                             : (op2 == 0x5CU) ? (a - b)
                                              : (a / b);
                    r_bits = f64_to_u64(r);
                }

                if (vex->is_vex) {
                    dst->u64[1] = lhs.u64[1];
                }
                dst->u64[0] = r_bits;
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }

            if (op_size_16) { /* Packed double (128 or 256) */
                for (size_t i = 0U; i < vbytes / 8U; ++i) {
                    uint64_t ab = lhs.u64[i], bb = rhs.u64[i];
                    double a = u64_to_f64(ab), b = u64_to_f64(bb);
                    if (op2 == 0x5DU || op2 == 0x5FU) {
                        if (f64_bits_is_nan(ab) || f64_bits_is_nan(bb)) dst->u64[i] = bb;
                        else dst->u64[i] = ((op2 == 0x5DU) ? (a < b) : (a > b)) ? ab : bb;
                    } else {
                        double r = (op2 == 0x58U) ? (a + b) : (op2 == 0x59U) ? (a * b) : (op2 == 0x5CU) ? (a - b) : (a / b);
                        dst->u64[i] = f64_to_u64(r);
                    }
                }
            } else { /* Packed single (128 or 256) */
                for (size_t i = 0U; i < vbytes / 4U; ++i) {
                    uint32_t ab = lhs.u32[i], bb = rhs.u32[i];
                    float a = u32_to_f32(ab), b = u32_to_f32(bb);
                    if (op2 == 0x5DU || op2 == 0x5FU) {
                        if (f32_bits_is_nan(ab) || f32_bits_is_nan(bb)) dst->u32[i] = bb;
                        else dst->u32[i] = ((op2 == 0x5DU) ? (a < b) : (a > b)) ? ab : bb;
                    } else {
                        float r = (op2 == 0x58U) ? (a + b) : (op2 == 0x59U) ? (a * b) : (op2 == 0x5CU) ? (a - b) : (a / b);
                        dst->u32[i] = f32_to_u32(r);
                    }
                }
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x7CU:   /* (V)HADDPS (F2) / (V)HADDPD (66) */
        case 0x7DU: { /* (V)HSUBPS (F2) / (V)HSUBPD (66) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));
            bool is_sub = (op2 == 0x7DU);

            if (sse_rep == 0xF2U) { /* HADDPS / HSUBPS */
                size_t lanes128 = vbytes / 16U;
                for (size_t blk = 0U; blk < lanes128; ++blk) {
                    size_t b4 = blk * 4U;
                    float a0 = u32_to_f32(lhs.u32[b4 + 0U]), a1 = u32_to_f32(lhs.u32[b4 + 1U]);
                    float a2 = u32_to_f32(lhs.u32[b4 + 2U]), a3 = u32_to_f32(lhs.u32[b4 + 3U]);
                    float c0 = u32_to_f32(rhs.u32[b4 + 0U]), c1 = u32_to_f32(rhs.u32[b4 + 1U]);
                    float c2 = u32_to_f32(rhs.u32[b4 + 2U]), c3 = u32_to_f32(rhs.u32[b4 + 3U]);
                    out.u32[b4 + 0U] = f32_to_u32(is_sub ? (a0 - a1) : (a0 + a1));
                    out.u32[b4 + 1U] = f32_to_u32(is_sub ? (a2 - a3) : (a2 + a3));
                    out.u32[b4 + 2U] = f32_to_u32(is_sub ? (c0 - c1) : (c0 + c1));
                    out.u32[b4 + 3U] = f32_to_u32(is_sub ? (c2 - c3) : (c2 + c3));
                }
            } else if (op_size_16) { /* HADDPD / HSUBPD */
                size_t lanes128 = vbytes / 16U;
                for (size_t blk = 0U; blk < lanes128; ++blk) {
                    size_t b2 = blk * 2U;
                    double a0 = u64_to_f64(lhs.u64[b2 + 0U]), a1 = u64_to_f64(lhs.u64[b2 + 1U]);
                    double c0 = u64_to_f64(rhs.u64[b2 + 0U]), c1 = u64_to_f64(rhs.u64[b2 + 1U]);
                    out.u64[b2 + 0U] = f64_to_u64(is_sub ? (a0 - a1) : (a0 + a1));
                    out.u64[b2 + 1U] = f64_to_u64(is_sub ? (c0 - c1) : (c0 + c1));
                }
            } else {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }

            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        /* --- Comparisons (`CMPPS/PD/SS/SD`, `UCOMISS/SD`, `COMISS/SD`) --- */

        case 0xC2U: { /* (V)CMPPS / CMPPD / CMPSS / CMPSD imm8 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint8_t imm8 = code[(*pos)++];
            uint64_t next_rip = ctx->rip + (*pos);
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (sse_rep == 0xF3U) { /* CMPSS */
                uint32_t bb = 0U;
                if (m.is_mem) {
                    uint64_t v = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    bb = (uint32_t)v;
                } else {
                    bb = ctx->ymm[m.rm & 15U].u32[0];
                }
                uint32_t ab = lhs.u32[0];
                bool unord = f32_bits_is_nan(ab) || f32_bits_is_nan(bb);
                float a = u32_to_f32(ab), b = u32_to_f32(bb);
                bool ok = eval_avx_cmp_pred(unord, !unord && (a < b), !unord && (a == b), imm8);
                if (vex->is_vex) {
                    dst->u32[1] = lhs.u32[1];
                    dst->u32[2] = lhs.u32[2];
                    dst->u32[3] = lhs.u32[3];
                }
                dst->u32[0] = ok ? 0xFFFFFFFFU : 0U;
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            if (sse_rep == 0xF2U) { /* CMPSD */
                uint64_t bb = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &bb)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    bb = ctx->ymm[m.rm & 15U].u64[0];
                }
                uint64_t ab = lhs.u64[0];
                bool unord = f64_bits_is_nan(ab) || f64_bits_is_nan(bb);
                double a = u64_to_f64(ab), b = u64_to_f64(bb);
                bool ok = eval_avx_cmp_pred(unord, !unord && (a < b), !unord && (a == b), imm8);
                if (vex->is_vex) {
                    dst->u64[1] = lhs.u64[1];
                }
                dst->u64[0] = ok ? ~0ULL : 0ULL;
                vec_clear_upper_if_vex128(dst, vex);
                return interp_ok(ctx, next_rip);
            }

            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            if (op_size_16) {
                for (size_t i = 0U; i < vbytes / 8U; ++i) {
                    uint64_t ab = lhs.u64[i], bb = rhs.u64[i];
                    bool unord = f64_bits_is_nan(ab) || f64_bits_is_nan(bb);
                    double a = u64_to_f64(ab), b = u64_to_f64(bb);
                    dst->u64[i] = eval_avx_cmp_pred(unord, !unord && (a < b), !unord && (a == b), imm8) ? ~0ULL : 0ULL;
                }
            } else {
                for (size_t i = 0U; i < vbytes / 4U; ++i) {
                    uint32_t ab = lhs.u32[i], bb = rhs.u32[i];
                    bool unord = f32_bits_is_nan(ab) || f32_bits_is_nan(bb);
                    float a = u32_to_f32(ab), b = u32_to_f32(bb);
                    dst->u32[i] = eval_avx_cmp_pred(unord, !unord && (a < b), !unord && (a == b), imm8) ? 0xFFFFFFFFU : 0U;
                }
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x2EU:   /* (V)UCOMISS / UCOMISD */
        case 0x2FU: { /* (V)COMISS  / COMISD  */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            ctx->rflags &= ~BBIOS_ARITH_FLAGS_MASK;

            if (op_size_16) {
                uint64_t lhs_bits = ctx->ymm[m.reg & 15U].u64[0];
                uint64_t rhs_bits = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &rhs_bits)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    rhs_bits = ctx->ymm[m.rm & 15U].u64[0];
                }
                if (f64_bits_is_nan(lhs_bits) || f64_bits_is_nan(rhs_bits)) {
                    ctx->rflags |= (BBIOS_RFLAG_ZF | BBIOS_RFLAG_PF | BBIOS_RFLAG_CF);
                } else {
                    double a = u64_to_f64(lhs_bits), b = u64_to_f64(rhs_bits);
                    if (a < b)      ctx->rflags |= BBIOS_RFLAG_CF;
                    else if (a == b) ctx->rflags |= BBIOS_RFLAG_ZF;
                }
            } else {
                uint32_t lhs_bits = ctx->ymm[m.reg & 15U].u32[0];
                uint32_t rhs_bits = 0U;
                if (m.is_mem) {
                    uint64_t v = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    rhs_bits = (uint32_t)v;
                } else {
                    rhs_bits = ctx->ymm[m.rm & 15U].u32[0];
                }
                if (f32_bits_is_nan(lhs_bits) || f32_bits_is_nan(rhs_bits)) {
                    ctx->rflags |= (BBIOS_RFLAG_ZF | BBIOS_RFLAG_PF | BBIOS_RFLAG_CF);
                } else {
                    float a = u32_to_f32(lhs_bits), b = u32_to_f32(rhs_bits);
                    if (a < b)      ctx->rflags |= BBIOS_RFLAG_CF;
                    else if (a == b) ctx->rflags |= BBIOS_RFLAG_ZF;
                }
            }
            return interp_ok(ctx, next_rip);
        }

        /* --- Scalar & Packed Conversions & GPR<->XMM Moves --- */

        case 0x2AU: { /* (V)CVTSI2SS (F3) / CVTSI2SD (F2) */
            if (sse_rep != 0xF3U && sse_rep != 0xF2U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint8_t sw = rex_w ? 64U : 32U;
            uint64_t raw = 0ULL;
            if (!read_rm_int(ctx, &m, sw, true, next_rip, seg_fs, addr_size_32, false, &raw)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            int64_t sval = rex_w ? (int64_t)raw : (int64_t)(int32_t)raw;
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (sse_rep == 0xF3U) {
                if (vex->is_vex) {
                    const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
                    dst->u32[1] = s1->u32[1];
                    dst->u32[2] = s1->u32[2];
                    dst->u32[3] = s1->u32[3];
                }
                dst->u32[0] = f32_to_u32((float)sval);
            } else {
                if (vex->is_vex) {
                    dst->u64[1] = ctx->ymm[vex->vex_vvvv].u64[1];
                }
                dst->u64[0] = f64_to_u64((double)sval);
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x2CU:   /* (V)CVTTSS2SI (F3) / CVTTSD2SI (F2) */
        case 0x2DU: { /* (V)CVTSS2SI  (F3) / CVTSD2SI  (F2) */
            if (sse_rep != 0xF3U && sse_rep != 0xF2U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            const bool trunc_mode = (op2 == 0x2CU);
            double dval = 0.0;

            if (sse_rep == 0xF3U) {
                uint32_t bits = 0U;
                if (m.is_mem) {
                    uint64_t v = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    bits = (uint32_t)v;
                } else {
                    bits = ctx->ymm[m.rm & 15U].u32[0];
                }
                dval = (double)u32_to_f32(bits);
            } else {
                uint64_t bits = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &bits)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    bits = ctx->ymm[m.rm & 15U].u64[0];
                }
                dval = u64_to_f64(bits);
            }

            if (rex_w) {
                write_gpr(ctx, m.reg, 64U, true, (uint64_t)cvt_f64_to_i64_x86(dval, trunc_mode));
            } else {
                write_gpr(ctx, m.reg, 32U, true, (uint64_t)(uint32_t)cvt_f64_to_i32_x86(dval, trunc_mode));
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x5AU: { /* (V)CVTPS2PD / CVTPD2PS (66) / CVTSS2SD (F3) / CVTSD2SS (F2) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];

            if (sse_rep == 0xF3U) { /* CVTSS2SD */
                uint32_t sb = 0U;
                if (m.is_mem) {
                    uint64_t v = 0ULL;
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 32U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    sb = (uint32_t)v;
                } else {
                    sb = ctx->ymm[m.rm & 15U].u32[0];
                }
                if (vex->is_vex) {
                    dst->u64[1] = ctx->ymm[vex->vex_vvvv].u64[1];
                }
                dst->u64[0] = f64_to_u64((double)u32_to_f32(sb));
                vec_clear_upper_if_vex128(dst, vex);
            } else if (sse_rep == 0xF2U) { /* CVTSD2SS */
                uint64_t sb = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &sb)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    sb = ctx->ymm[m.rm & 15U].u64[0];
                }
                if (vex->is_vex) {
                    const bbios_vec256_t *s1 = &ctx->ymm[vex->vex_vvvv];
                    dst->u32[1] = s1->u32[1];
                    dst->u32[2] = s1->u32[2];
                    dst->u32[3] = s1->u32[3];
                }
                dst->u32[0] = f32_to_u32((float)u64_to_f64(sb));
                vec_clear_upper_if_vex128(dst, vex);
            } else if (op_size_16) { /* CVTPD2PS */
                bbios_vec256_t src;
                if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &src)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                size_t lanes = vbytes / 8U; /* 2 or 4 */
                for (size_t i = 0U; i < lanes; ++i) {
                    dst->u32[i] = f32_to_u32((float)u64_to_f64(src.u64[i]));
                }
                for (size_t i = lanes; i < 4U; ++i) {
                    dst->u32[i] = 0U;
                }
                dst->u64[2] = 0ULL;
                dst->u64[3] = 0ULL;
            } else { /* CVTPS2PD */
                size_t src_bytes = vbytes / 2U; /* 8 or 16 */
                bbios_vec256_t src;
                if (!read_rm_vec(ctx, &m, src_bytes, next_rip, seg_fs, addr_size_32, &src)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                size_t lanes = vbytes / 8U; /* 2 or 4 */
                for (size_t i = 0U; i < lanes; ++i) {
                    dst->u64[i] = f64_to_u64((double)u32_to_f32(src.u32[i]));
                }
                vec_clear_upper_if_vex128(dst, vex);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x5BU: { /* (V)CVTDQ2PS / CVTPS2DQ (66) / CVTTPS2DQ (F3) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bbios_vec256_t src;
            if (!read_rm_vec(ctx, &m, vbytes, next_rip, seg_fs, addr_size_32, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            size_t lanes = vbytes / 4U;

            if (sse_rep == 0xF3U || op_size_16) { /* CVTTPS2DQ / CVTPS2DQ */
                bool trunc_mode = (sse_rep == 0xF3U);
                for (size_t i = 0U; i < lanes; ++i) {
                    dst->u32[i] = (uint32_t)cvt_f64_to_i32_x86((double)u32_to_f32(src.u32[i]), trunc_mode);
                }
            } else { /* CVTDQ2PS */
                for (size_t i = 0U; i < lanes; ++i) {
                    dst->u32[i] = f32_to_u32((float)(int32_t)src.u32[i]);
                }
            }
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x6EU: { /* (V)MOVD / MOVQ xmm, r/m32/64 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            uint8_t w = rex_w ? 64U : 32U;
            uint64_t v = 0ULL;
            if (!read_rm_int(ctx, &m, w, has_rex, next_rip, seg_fs, addr_size_32, false, &v)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            dst->u64[0] = (w == 64U) ? v : (uint64_t)(uint32_t)v;
            dst->u64[1] = 0ULL;
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0x7EU:   /* (V)MOVD/MOVQ r/m32/64, xmm (66) or (V)MOVQ xmm1, xmm2/m64 (F3) */
        case 0xD6U: { /* (V)MOVQ xmm2/m64, xmm1 (66 0F D6) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);

            if (op2 == 0xD6U) {
                if (!op_size_16) {
                    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                }
                uint64_t v = ctx->ymm[m.reg & 15U].u64[0];
                if (m.is_mem) {
                    if (!tso_store_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    bbios_vec256_t *dst = &ctx->ymm[m.rm & 15U];
                    dst->u64[0] = v;
                    dst->u64[1] = 0ULL;
                    vec_clear_upper_if_vex128(dst, vex);
                }
                return interp_ok(ctx, next_rip);
            }

            if (sse_rep == 0xF3U) {
                uint64_t v = 0ULL;
                if (m.is_mem) {
                    if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 64U, false, &v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else {
                    v = ctx->ymm[m.rm & 15U].u64[0];
                }
                bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
                dst->u64[0] = v;
                dst->u64[1] = 0ULL;
                vec_clear_upper_if_vex128(dst, vex);
            } else {
                uint8_t w = rex_w ? 64U : 32U;
                uint64_t v = (w == 64U) ? ctx->ymm[m.reg & 15U].u64[0] : (uint64_t)ctx->ymm[m.reg & 15U].u32[0];
                if (!write_rm_int(ctx, &m, w, has_rex, next_rip, seg_fs, addr_size_32, false, v)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xC4U: { /* (V)PINSRW xmm1, r32/m16, imm8 (66 0F C4) */
            if (!op_size_16) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint8_t imm8 = code[(*pos)++];
            uint64_t next_rip = ctx->rip + (*pos);
            uint64_t src_val = 0ULL;
            if (m.is_mem) {
                if (!tso_load_int(resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32), 16U, false, &src_val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                src_val = read_gpr(ctx, m.rm, 32U, true);
            }
            bbios_vec256_t out = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            out.u16[imm8 & 7U] = (uint16_t)src_val;
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, 16U);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        case 0xC5U: { /* (V)PEXTRW r32/r64, xmm2, imm8 (66 0F C5) */
            if (!op_size_16) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            if (m.is_mem) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint8_t imm8 = code[(*pos)++];
            uint64_t next_rip = ctx->rip + (*pos);
            uint16_t wval = ctx->ymm[m.rm & 15U].u16[imm8 & 7U];
            write_gpr(ctx, m.reg, 32U, true, (uint64_t)wval);
            return interp_ok(ctx, next_rip);
        }

        case 0x64U: case 0x65U: case 0x66U: /* PCMPGTB / PCMPGTW / PCMPGTD */
        case 0x63U: case 0x67U: case 0x6BU: /* PACKSSWB / PACKUSWB / PACKSSDW */
        case 0xD5U: case 0xE4U: case 0xE5U: case 0xF4U: case 0xF5U: /* PMULLW / PMULHUW / PMULHW / PMULUDQ / PMADDWD */
        case 0xDAU: case 0xDEU: case 0xEAU: case 0xEEU: /* PMINUB / PMAXUB / PMINSW / PMAXSW */
        case 0xD8U: case 0xD9U: case 0xDCU: case 0xDDU: /* PSUBUSB / PSUBUSW / PADDUSB / PADDUSW */
        case 0xE8U: case 0xE9U: case 0xECU: case 0xEDU: /* PSUBSB / PSUBSW / PADDSB / PADDSW */
        case 0xF8U: case 0xF9U: case 0xFCU: case 0xFDU: /* PSUBB / PSUBW / PADDB / PADDW */
        case 0xD1U: case 0xD2U: case 0xD3U:             /* PSRLW / PSRLD / PSRLQ xmm, xmm/m128 */
        case 0xE1U: case 0xE2U:                         /* PSRAW / PSRAD xmm, xmm/m128 */
        case 0xF1U: case 0xF2U: case 0xF3U: {           /* PSLLW / PSLLD / PSLLQ xmm, xmm/m128 */
            if (!op_size_16) return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            bbios_modrm_t m;
            decode_modrm(ctx, code, pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + (*pos);
            bool is_shift_reg = (op2 >= 0xD1U && op2 <= 0xD3U) || (op2 == 0xE1U || op2 == 0xE2U) || (op2 >= 0xF1U && op2 <= 0xF3U);
            bbios_vec256_t rhs;
            if (!read_rm_vec(ctx, &m, is_shift_reg ? 16U : vbytes, next_rip, seg_fs, addr_size_32, &rhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const bbios_vec256_t lhs = ctx->ymm[vex->is_vex ? vex->vex_vvvv : (m.reg & 15U)];
            bbios_vec256_t out;
            memset(&out, 0, sizeof(out));

            if (is_shift_reg) {
                uint64_t cnt = rhs.u64[0];
                if (op2 == 0xD1U)      { if (cnt < 16ULL) for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)(lhs.u16[i] >> cnt); }
                else if (op2 == 0xD2U) { if (cnt < 32ULL) for (size_t i = 0; i < vbytes / 4U; ++i) out.u32[i] = lhs.u32[i] >> cnt; }
                else if (op2 == 0xD3U) { if (cnt < 64ULL) for (size_t i = 0; i < vbytes / 8U; ++i) out.u64[i] = lhs.u64[i] >> cnt; }
                else if (op2 == 0xE1U) { uint64_t s = cnt > 15ULL ? 15ULL : cnt; for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)((int16_t)lhs.u16[i] >> s); }
                else if (op2 == 0xE2U) { uint64_t s = cnt > 31ULL ? 31ULL : cnt; for (size_t i = 0; i < vbytes / 4U; ++i) out.u32[i] = (uint32_t)((int32_t)lhs.u32[i] >> s); }
                else if (op2 == 0xF1U) { if (cnt < 16ULL) for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)(lhs.u16[i] << cnt); }
                else if (op2 == 0xF2U) { if (cnt < 32ULL) for (size_t i = 0; i < vbytes / 4U; ++i) out.u32[i] = lhs.u32[i] << cnt; }
                else                   { if (cnt < 64ULL) for (size_t i = 0; i < vbytes / 8U; ++i) out.u64[i] = lhs.u64[i] << cnt; }
            } else if (op2 == 0xFCU) {
                for (size_t i = 0; i < vbytes; ++i) out.u8[i] = (uint8_t)(lhs.u8[i] + rhs.u8[i]);
            } else if (op2 == 0xFDU) {
                for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)(lhs.u16[i] + rhs.u16[i]);
            } else if (op2 == 0xF8U) {
                for (size_t i = 0; i < vbytes; ++i) out.u8[i] = (uint8_t)(lhs.u8[i] - rhs.u8[i]);
            } else if (op2 == 0xF9U) {
                for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)(lhs.u16[i] - rhs.u16[i]);
            } else if (op2 == 0x64U) {
                for (size_t i = 0; i < vbytes; ++i) out.u8[i] = ((int8_t)lhs.u8[i] > (int8_t)rhs.u8[i]) ? 0xFFU : 0U;
            } else if (op2 == 0x65U) {
                for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = ((int16_t)lhs.u16[i] > (int16_t)rhs.u16[i]) ? 0xFFFFU : 0U;
            } else if (op2 == 0x66U) {
                for (size_t i = 0; i < vbytes / 4U; ++i) out.u32[i] = ((int32_t)lhs.u32[i] > (int32_t)rhs.u32[i]) ? 0xFFFFFFFFU : 0U;
            } else if (op2 == 0xD5U) {
                for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)((int32_t)(int16_t)lhs.u16[i] * (int32_t)(int16_t)rhs.u16[i]);
            } else if (op2 == 0xE4U) {
                for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)(((uint32_t)lhs.u16[i] * (uint32_t)rhs.u16[i]) >> 16U);
            } else if (op2 == 0xE5U) {
                for (size_t i = 0; i < vbytes / 2U; ++i) out.u16[i] = (uint16_t)(((int32_t)(int16_t)lhs.u16[i] * (int32_t)(int16_t)rhs.u16[i]) >> 16);
            } else if (op2 == 0xF4U) {
                for (size_t i = 0; i < vbytes / 8U; ++i) out.u64[i] = (uint64_t)lhs.u32[i * 2U] * (uint64_t)rhs.u32[i * 2U];
            } else if (op2 == 0xF5U) {
                for (size_t i = 0; i < vbytes / 4U; ++i) {
                    int32_t p0 = (int32_t)(int16_t)lhs.u16[i * 2U] * (int32_t)(int16_t)rhs.u16[i * 2U];
                    int32_t p1 = (int32_t)(int16_t)lhs.u16[i * 2U + 1U] * (int32_t)(int16_t)rhs.u16[i * 2U + 1U];
                    out.u32[i] = (uint32_t)(p0 + p1);
                }
            } else if (op2 == 0xDAU || op2 == 0xDEU) {
                bool mx = (op2 == 0xDEU);
                for (size_t i = 0; i < vbytes; ++i) out.u8[i] = mx ? (lhs.u8[i] > rhs.u8[i] ? lhs.u8[i] : rhs.u8[i]) : (lhs.u8[i] < rhs.u8[i] ? lhs.u8[i] : rhs.u8[i]);
            } else if (op2 == 0xEAU || op2 == 0xEEU) {
                bool mx = (op2 == 0xEEU);
                for (size_t i = 0; i < vbytes / 2U; ++i) {
                    int16_t a = (int16_t)lhs.u16[i], b = (int16_t)rhs.u16[i];
                    out.u16[i] = (uint16_t)(mx ? (a > b ? a : b) : (a < b ? a : b));
                }
            } else if (op2 == 0x63U || op2 == 0x67U) { /* PACKSSWB / PACKUSWB */
                bool uns = (op2 == 0x67U);
                for (size_t b = 0; b < vbytes / 16U; ++b) {
                    for (size_t i = 0; i < 8U; ++i) {
                        int16_t v0 = (int16_t)lhs.u16[b * 8U + i];
                        int16_t v1 = (int16_t)rhs.u16[b * 8U + i];
                        out.u8[b * 16U + i]      = uns ? (uint8_t)(v0 < 0 ? 0 : (v0 > 255 ? 255 : v0)) : (uint8_t)(int8_t)(v0 < -128 ? -128 : (v0 > 127 ? 127 : v0));
                        out.u8[b * 16U + 8U + i] = uns ? (uint8_t)(v1 < 0 ? 0 : (v1 > 255 ? 255 : v1)) : (uint8_t)(int8_t)(v1 < -128 ? -128 : (v1 > 127 ? 127 : v1));
                    }
                }
            } else if (op2 == 0x6BU) { /* PACKSSDW */
                for (size_t b = 0; b < vbytes / 16U; ++b) {
                    for (size_t i = 0; i < 4U; ++i) {
                        int32_t v0 = (int32_t)lhs.u32[b * 4U + i];
                        int32_t v1 = (int32_t)rhs.u32[b * 4U + i];
                        out.u16[b * 8U + i]      = (uint16_t)(int16_t)(v0 < -32768 ? -32768 : (v0 > 32767 ? 32767 : v0));
                        out.u16[b * 8U + 4U + i] = (uint16_t)(int16_t)(v1 < -32768 ? -32768 : (v1 > 32767 ? 32767 : v1));
                    }
                }
            } else { /* Saturating byte/word add/sub (D8/D9/DC/DD/E8/E9/EC/ED) */
                for (size_t i = 0; i < vbytes; ++i) {
                    if (op2 == 0xDCU) { uint32_t s = (uint32_t)lhs.u8[i] + rhs.u8[i]; out.u8[i] = (uint8_t)(s > 255U ? 255U : s); }
                    else if (op2 == 0xD8U) { int32_t d = (int32_t)lhs.u8[i] - rhs.u8[i]; out.u8[i] = (uint8_t)(d < 0 ? 0 : d); }
                    else if (op2 == 0xECU) { int32_t s = (int32_t)(int8_t)lhs.u8[i] + (int8_t)rhs.u8[i]; out.u8[i] = (uint8_t)(int8_t)(s < -128 ? -128 : (s > 127 ? 127 : s)); }
                    else if (op2 == 0xE8U) { int32_t d = (int32_t)(int8_t)lhs.u8[i] - (int8_t)rhs.u8[i]; out.u8[i] = (uint8_t)(int8_t)(d < -128 ? -128 : (d > 127 ? 127 : d)); }
                }
                if (op2 == 0xDDU || op2 == 0xD9U || op2 == 0xEDU || op2 == 0xE9U) {
                    for (size_t i = 0; i < vbytes / 2U; ++i) {
                        if (op2 == 0xDDU) { uint32_t s = (uint32_t)lhs.u16[i] + rhs.u16[i]; out.u16[i] = (uint16_t)(s > 65535U ? 65535U : s); }
                        else if (op2 == 0xD9U) { int32_t d = (int32_t)lhs.u16[i] - rhs.u16[i]; out.u16[i] = (uint16_t)(d < 0 ? 0 : d); }
                        else if (op2 == 0xEDU) { int32_t s = (int32_t)(int16_t)lhs.u16[i] + (int16_t)rhs.u16[i]; out.u16[i] = (uint16_t)(int16_t)(s < -32768 ? -32768 : (s > 32767 ? 32767 : s)); }
                        else { int32_t d = (int32_t)(int16_t)lhs.u16[i] - (int16_t)rhs.u16[i]; out.u16[i] = (uint16_t)(int16_t)(d < -32768 ? -32768 : (d > 32767 ? 32767 : d)); }
                    }
                }
            }
            bbios_vec256_t *dst = &ctx->ymm[m.reg & 15U];
            memcpy(dst->u8, out.u8, vbytes);
            vec_clear_upper_if_vex128(dst, vex);
            return interp_ok(ctx, next_rip);
        }

        default:
            return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
    }
}

/* --- Primary Single-Instruction Zero-JIT Step Entry Point --- */

int bbios_interp_step(bbios_x64_context_t *ctx) {
    if (ctx == NULL) {
        return BBIOS_STEP_INVALID_ARG;
    }
    bbios_cpu_record_rip_trace(ctx->rip);
    if (ctx->rip == 0ULL) {
        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
    }

    const uint8_t *code = (const uint8_t *)(uintptr_t)ctx->rip;
    size_t pos = 0U;

    bool    op_size_16   = false;
    bool    addr_size_32 = false;
    bool    seg_fs       = false;
    bool    has_lock     = false;
    uint8_t sse_rep      = 0U;
    bool    has_rex      = false;
    uint8_t rex          = 0U;

    /* 1. Decode legacy & REX prefixes via O(1) lookup table */
    static const uint8_t k_prefix_kind[256] = {
        [0x26] = 1, [0x2E] = 1, [0x36] = 1, [0x3E] = 1, [0x65] = 1,
        [0x64] = 2, [0x66] = 3, [0x67] = 4, [0xF0] = 5, [0xF2] = 6, [0xF3] = 6,
        [0x40] = 7, [0x41] = 7, [0x42] = 7, [0x43] = 7,
        [0x44] = 7, [0x45] = 7, [0x46] = 7, [0x47] = 7,
        [0x48] = 7, [0x49] = 7, [0x4A] = 7, [0x4B] = 7,
        [0x4C] = 7, [0x4D] = 7, [0x4E] = 7, [0x4F] = 7,
    };
    while (pos < 14U) {
        const uint8_t b = code[pos];
        const uint8_t kind = k_prefix_kind[b];
        if (!kind) break;
        pos++;
        if (kind == 7U) {
            has_rex = true;
            rex = b;
            continue;
        }
        has_rex = false;
        switch (kind) {
            case 2U: seg_fs = true; break;
            case 3U: op_size_16 = true; break;
            case 4U: addr_size_32 = true; break;
            case 5U: has_lock = true; break;
            case 6U: sse_rep = b; break;
            default: break;
        }
    }

    const uint8_t op = code[pos++];

    /* 2. Decode 2-byte VEX (`0xC5`) and 3-byte VEX (`0xC4`) prefixes (always VEX in 64-bit mode) */
    if (op == 0xC5U || op == 0xC4U) {
        if (has_rex || op_size_16 || has_lock || sse_rep != 0U) {
            return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
        }

        bbios_vex_info_t vex;
        vex.is_vex = true;
        uint8_t v_rex_w = 0U, v_rex_r = 0U, v_rex_x = 0U, v_rex_b = 0U;
        uint8_t v_pp = 0U;

        if (op == 0xC5U) {
            uint32_t b1  = (uint32_t)code[pos++];
            v_rex_r      = (uint8_t)(((~b1) >> 7U) & 1U);
            vex.vex_vvvv = (uint8_t)(((~b1) >> 3U) & 0x0FU);
            vex.vex_l    = (uint8_t)((b1 >> 2U) & 1U);
            v_pp         = (uint8_t)(b1 & 3U);
            vex.vex_map  = 1U; /* Implies 0F */
        } else {
            uint32_t b1  = (uint32_t)code[pos++];
            uint32_t b2  = (uint32_t)code[pos++];
            v_rex_r      = (uint8_t)(((~b1) >> 7U) & 1U);
            v_rex_x      = (uint8_t)(((~b1) >> 6U) & 1U);
            v_rex_b      = (uint8_t)(((~b1) >> 5U) & 1U);
            vex.vex_map  = (uint8_t)(b1 & 0x1FU);
            v_rex_w      = (uint8_t)((b2 >> 7U) & 1U);
            vex.vex_vvvv = (uint8_t)(((~b2) >> 3U) & 0x0FU);
            vex.vex_l    = (uint8_t)((b2 >> 2U) & 1U);
            v_pp         = (uint8_t)(b2 & 3U);
        }

        bool    v_op16 = (v_pp == 1U);
        uint8_t v_rep  = (v_pp == 2U) ? 0xF3U : (v_pp == 3U) ? 0xF2U : 0U;
        uint8_t v_op   = code[pos++];

        if (vex.vex_map == 1U) {
            return interp_step_0f(
                ctx, code, &pos, v_op, v_op16, addr_size_32, seg_fs,
                false, v_rep, true, v_rex_w, v_rex_r, v_rex_x, v_rex_b, &vex
            );
        }
        if (vex.vex_map == 2U) {
            return interp_step_0f38(
                ctx, code, &pos, v_op, v_op16, addr_size_32, seg_fs,
                false, v_rep, true, v_rex_w, v_rex_r, v_rex_x, v_rex_b, &vex
            );
        }
        if (vex.vex_map == 3U) {
            return interp_step_0f3a(
                ctx, code, &pos, v_op, v_op16, addr_size_32, seg_fs,
                v_rex_w, v_rex_r, v_rex_x, v_rex_b, &vex
            );
        }
        return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
    }

    const uint8_t rex_w = has_rex ? (uint8_t)((rex >> 3U) & 1U) : 0U;
    const uint8_t rex_r = has_rex ? (uint8_t)((rex >> 2U) & 1U) : 0U;
    const uint8_t rex_x = has_rex ? (uint8_t)((rex >> 1U) & 1U) : 0U;
    const uint8_t rex_b = has_rex ? (uint8_t)(rex & 1U)         : 0U;
    const uint8_t width = rex_w ? 64U : (op_size_16 ? 16U : 32U);

    /* 3. Two-byte escape `0F xx` (legacy SSE / integer) */
    if (op == 0x0FU) {
        bbios_vex_info_t no_vex = { false, 0U, 0U, 1U };
        uint8_t op2 = code[pos++];
        return interp_step_0f(
            ctx, code, &pos, op2, op_size_16, addr_size_32, seg_fs,
            has_lock, sse_rep, has_rex, rex_w, rex_r, rex_x, rex_b, &no_vex
        );
    }

    /* 4. Primary ALU group `00..3D` (`ADD, OR, ADC, SBB, AND, SUB, XOR, CMP`) */
    if ((op & 0xC0U) == 0U && (op & 0x07U) <= 5U) {
        const uint8_t alu_op = (uint8_t)((op >> 3U) & 7U);
        const uint8_t form   = (uint8_t)(op & 7U);
        const uint8_t alu_w  = ((form & 1U) == 0U) ? 8U : width;

        if (form <= 3U) {
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;

            if (form <= 1U) {
                uint64_t lhs = 0ULL;
                if (!read_rm_int(ctx, &m, alu_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &lhs)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                uint64_t rhs = read_gpr(ctx, m.reg, alu_w, has_rex);
                uint64_t res = eval_alu_op(alu_op, lhs, rhs, alu_w, &ctx->rflags);
                if (alu_op != 7U && !write_rm_int(ctx, &m, alu_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, res)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else {
                uint64_t rhs = 0ULL;
                if (!read_rm_int(ctx, &m, alu_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &rhs)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                uint64_t lhs = read_gpr(ctx, m.reg, alu_w, has_rex);
                uint64_t res = eval_alu_op(alu_op, lhs, rhs, alu_w, &ctx->rflags);
                if (alu_op != 7U) {
                    write_gpr(ctx, m.reg, alu_w, has_rex, res);
                }
            }
            return interp_ok(ctx, next_rip);
        }

        uint64_t imm = 0ULL;
        if (form == 4U) {
            imm = (uint64_t)code[pos++];
        } else if (alu_w == 16U) {
            imm = (uint64_t)read_le_u16(&code[pos]);
            pos += 2U;
        } else {
            int32_t imm32 = read_le_i32(&code[pos]);
            pos += 4U;
            imm = (alu_w == 64U) ? (uint64_t)(int64_t)imm32 : (uint64_t)(uint32_t)imm32;
        }
        uint64_t lhs = read_gpr(ctx, 0U, alu_w, has_rex);
        uint64_t res = eval_alu_op(alu_op, lhs, imm, alu_w, &ctx->rflags);
        if (alu_op != 7U) {
            write_gpr(ctx, 0U, alu_w, has_rex, res);
        }
        return interp_ok(ctx, ctx->rip + pos);
    }

    /* 5. PUSH r64 (50..57) and POP r64 (58..5F) */
    if (op >= 0x50U && op <= 0x57U) {
        uint8_t reg = (uint8_t)(((uint32_t)op - 0x50U) | ((uint32_t)rex_b << 3U));
        uint64_t val = read_gpr(ctx, reg, 64U, true);
        if (op_size_16 && !rex_w) {
            if (ctx->rsp < 2ULL || !tso_store_int(ctx->rsp - 2ULL, 16U, false, val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            ctx->rsp -= 2ULL;
        } else if (!stack_push64(ctx, val)) {
            return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
        }
        return interp_ok(ctx, ctx->rip + pos);
    }

    if (op >= 0x58U && op <= 0x5FU) {
        uint8_t reg = (uint8_t)(((uint32_t)op - 0x58U) | ((uint32_t)rex_b << 3U));
        if (op_size_16 && !rex_w) {
            uint64_t val = 0ULL;
            if (!tso_load_int(ctx->rsp, 16U, false, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            ctx->rsp += 2ULL;
            write_gpr(ctx, reg, 16U, true, val);
        } else {
            uint64_t val = 0ULL;
            if (!stack_pop64(ctx, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            write_gpr(ctx, reg, 64U, true, val);
        }
        return interp_ok(ctx, ctx->rip + pos);
    }

    /* 6. Jcc rel8 (70..7F) */
    if (op >= 0x70U && op <= 0x7FU) {
        int8_t rel8 = (int8_t)code[pos++];
        uint64_t next_rip = ctx->rip + pos;
        uint64_t target = eval_cc(ctx->rflags, (uint8_t)(op & 0x0FU))
            ? (next_rip + (uint64_t)(int64_t)rel8)
            : next_rip;
        return interp_ok(ctx, target);
    }

    /* 7. NOP / PAUSE (`F3 90`) and XCHG RAX/EAX/AX, r (90..97) */
    if (op >= 0x90U && op <= 0x97U) {
        uint8_t reg = (uint8_t)(((uint32_t)op - 0x90U) | ((uint32_t)rex_b << 3U));
        if (reg != 0U) {
            uint64_t a = read_gpr(ctx, 0U, width, has_rex);
            uint64_t b = read_gpr(ctx, reg, width, has_rex);
            write_gpr(ctx, 0U, width, has_rex, b);
            write_gpr(ctx, reg, width, has_rex, a);
        }
        return interp_ok(ctx, ctx->rip + pos);
    }

    /* 8. MOV r8, imm8 (B0..B7) and MOV r16/32/64, imm16/32/64 (B8..BF) */
    if (op >= 0xB0U && op <= 0xB7U) {
        uint8_t reg = (uint8_t)(((uint32_t)op - 0xB0U) | ((uint32_t)rex_b << 3U));
        uint64_t imm8 = (uint64_t)code[pos++];
        write_gpr(ctx, reg, 8U, has_rex, imm8);
        return interp_ok(ctx, ctx->rip + pos);
    }

    if (op >= 0xB8U && op <= 0xBFU) {
        uint8_t reg = (uint8_t)(((uint32_t)op - 0xB8U) | ((uint32_t)rex_b << 3U));
        uint64_t imm = 0ULL;
        if (rex_w) {
            imm = read_le_u64(&code[pos]);
            pos += 8U;
        } else if (op_size_16) {
            imm = (uint64_t)read_le_u16(&code[pos]);
            pos += 2U;
        } else {
            imm = (uint64_t)read_le_u32(&code[pos]);
            pos += 4U;
        }
        write_gpr(ctx, reg, width, has_rex, imm);
        return interp_ok(ctx, ctx->rip + pos);
    }

    /* 9. Remaining primary opcodes */
    switch (op) {
        case 0x63U: { /* MOVSXD r64, r/m32 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;
            uint8_t src_w = rex_w ? 32U : width;
            uint64_t src = 0ULL;
            if (!read_rm_int(ctx, &m, src_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &src)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            if (rex_w) {
                write_gpr(ctx, m.reg, 64U, true, (uint64_t)(int64_t)(int32_t)src);
            } else {
                write_gpr(ctx, m.reg, width, has_rex, src);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x68U:
        case 0x6AU: { /* PUSH imm16/32 / imm8 */
            uint64_t val = 0ULL;
            if (op == 0x6AU) {
                val = (uint64_t)(int64_t)(int8_t)code[pos++];
            } else if (op_size_16 && !rex_w) {
                val = (uint64_t)read_le_u16(&code[pos]);
                pos += 2U;
                if (ctx->rsp < 2ULL || !tso_store_int(ctx->rsp - 2ULL, 16U, false, val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                ctx->rsp -= 2ULL;
                return interp_ok(ctx, ctx->rip + pos);
            } else {
                val = (uint64_t)(int64_t)read_le_i32(&code[pos]);
                pos += 4U;
            }
            if (!stack_push64(ctx, val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, ctx->rip + pos);
        }

        case 0x69U:
        case 0x6BU: { /* IMUL r, r/m, imm */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t imm = 0ULL;
            if (op == 0x6BU) {
                imm = (uint64_t)(int64_t)(int8_t)code[pos++];
            } else if (width == 16U) {
                imm = (uint64_t)(int64_t)(int16_t)read_le_u16(&code[pos]);
                pos += 2U;
            } else {
                imm = (uint64_t)(int64_t)read_le_i32(&code[pos]);
                pos += 4U;
            }
            uint64_t next_rip = ctx->rip + pos;
            uint64_t lhs = 0ULL;
            if (!read_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &lhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t prod = eval_imul_trunc(lhs, imm, width, &ctx->rflags);
            write_gpr(ctx, m.reg, width, has_rex, prod);
            return interp_ok(ctx, next_rip);
        }

        case 0x80U:
        case 0x81U:
        case 0x83U: { /* Group 1 ALU r/m, imm */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            const uint8_t alu_w = (op == 0x80U) ? 8U : width;
            uint64_t imm = 0ULL;
            if (op == 0x80U) {
                imm = (uint64_t)code[pos++];
            } else if (op == 0x83U) {
                imm = (uint64_t)(int64_t)(int8_t)code[pos++];
            } else if (alu_w == 16U) {
                imm = (uint64_t)read_le_u16(&code[pos]);
                pos += 2U;
            } else {
                int32_t imm32 = read_le_i32(&code[pos]);
                pos += 4U;
                imm = (alu_w == 64U) ? (uint64_t)(int64_t)imm32 : (uint64_t)(uint32_t)imm32;
            }
            uint64_t next_rip = ctx->rip + pos;

            /* LOCK-prefixed memory RMW awareness */
            uint64_t lhs = 0ULL;
            if (!read_rm_int(ctx, &m, alu_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &lhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t res = eval_alu_op(m.subop, lhs, imm, alu_w, &ctx->rflags);
            if (m.subop != 7U && !write_rm_int(ctx, &m, alu_w, has_rex, next_rip, seg_fs, addr_size_32, has_lock, res)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x84U:
        case 0x85U: { /* TEST r/m, r */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;
            uint8_t tw = (op == 0x84U) ? 8U : width;
            uint64_t lhs = 0ULL;
            if (!read_rm_int(ctx, &m, tw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &lhs)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t rhs = read_gpr(ctx, m.reg, tw, has_rex);
            (void)eval_alu_op(4U, lhs, rhs, tw, &ctx->rflags);
            return interp_ok(ctx, next_rip);
        }

        case 0x86U:
        case 0x87U: { /* XCHG r/m, r */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;
            uint8_t xw = (op == 0x86U) ? 8U : width;
            uint64_t rm_val = 0ULL;
            uint64_t reg_val = read_gpr(ctx, m.reg, xw, has_rex);
            if (m.is_mem) {
                uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
                if (addr < BBIOS_GUEST_NULL_GUARD) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                /* Memory XCHG is atomic even without an explicit LOCK prefix. */
                unsigned bytes = xw / 8U;
                if ((addr & (bytes - 1U)) == 0) {
                    switch (xw) {
                        case 8U:
                            rm_val = atomic_exchange_explicit((_Atomic uint8_t *)(uintptr_t)addr, (uint8_t)reg_val, memory_order_seq_cst);
                            break;
                        case 16U:
                            rm_val = atomic_exchange_explicit((_Atomic uint16_t *)(uintptr_t)addr, (uint16_t)reg_val, memory_order_seq_cst);
                            break;
                        case 32U:
                            rm_val = atomic_exchange_explicit((_Atomic uint32_t *)(uintptr_t)addr, (uint32_t)reg_val, memory_order_seq_cst);
                            break;
                        default:
                            rm_val = atomic_exchange_explicit((_Atomic uint64_t *)(uintptr_t)addr, reg_val, memory_order_seq_cst);
                            break;
                    }
                    write_gpr(ctx, m.reg, xw, has_rex, rm_val);
                    return interp_ok(ctx, next_rip);
                }
            }
            if (!read_rm_int(ctx, &m, xw, has_rex, next_rip, seg_fs, addr_size_32, true, &rm_val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            if (!write_rm_int(ctx, &m, xw, has_rex, next_rip, seg_fs, addr_size_32, true, reg_val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            write_gpr(ctx, m.reg, xw, has_rex, rm_val);
            return interp_ok(ctx, next_rip);
        }

        case 0x88U:
        case 0x89U: { /* MOV r/m, r */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;
            uint8_t mw = (op == 0x88U) ? 8U : width;
            uint64_t val = read_gpr(ctx, m.reg, mw, has_rex);
            if (!write_rm_int(ctx, &m, mw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x8AU:
        case 0x8BU: { /* MOV r, r/m */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;
            uint8_t mw = (op == 0x8AU) ? 8U : width;
            uint64_t val = 0ULL;
            if (!read_rm_int(ctx, &m, mw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            write_gpr(ctx, m.reg, mw, has_rex, val);
            return interp_ok(ctx, next_rip);
        }

        case 0x8DU: { /* LEA r, m */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            if (!m.is_mem) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint64_t next_rip = ctx->rip + pos;
            uint64_t ea = resolve_mem_addr(ctx, &m, next_rip, false, addr_size_32);
            write_gpr(ctx, m.reg, width, has_rex, ea);
            return interp_ok(ctx, next_rip);
        }

        case 0x8FU: { /* POP r/m64 (/0) */
            if (((code[pos] >> 3U) & 0x07U) != 0U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint64_t old_rsp = ctx->rsp;
            uint64_t val = 0ULL;
            if (!stack_pop64(ctx, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;
            if (!write_rm_int(ctx, &m, 64U, true, next_rip, seg_fs, addr_size_32, false, val)) {
                ctx->rsp = old_rsp;
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0x98U: { /* CBW / CWDE / CDQE */
            if (rex_w) {
                ctx->rax = (uint64_t)(int64_t)(int32_t)ctx->rax;
            } else if (op_size_16) {
                write_gpr(ctx, 0U, 16U, true, (uint64_t)(uint16_t)(int16_t)(int8_t)(ctx->rax & 0xFFULL));
            } else {
                ctx->rax = (uint64_t)(uint32_t)(int32_t)(int16_t)(ctx->rax & 0xFFFFULL);
            }
            return interp_ok(ctx, ctx->rip + pos);
        }

        case 0x99U: { /* CWD / CDQ / CQO */
            if (rex_w) {
                ctx->rdx = (((int64_t)ctx->rax) < 0) ? ~0ULL : 0ULL;
            } else if (op_size_16) {
                write_gpr(ctx, 2U, 16U, true, (((int16_t)(ctx->rax & 0xFFFFULL)) < 0) ? 0xFFFFULL : 0ULL);
            } else {
                write_gpr(ctx, 2U, 32U, true, (((int32_t)ctx->rax) < 0) ? 0xFFFFFFFFULL : 0ULL);
            }
            return interp_ok(ctx, ctx->rip + pos);
        }

        case 0x9EU: { /* SAHF */
            uint64_t ah = (ctx->rax >> 8U) & 0xD5ULL;
            ctx->rflags = (ctx->rflags & ~0xD5ULL) | ah | 0x02ULL;
            return interp_ok(ctx, ctx->rip + pos);
        }

        case 0x9FU: { /* LAHF */
            uint64_t low = (ctx->rflags & 0xD5ULL) | 0x02ULL;
            ctx->rax = (ctx->rax & ~0xFF00ULL) | (low << 8U);
            return interp_ok(ctx, ctx->rip + pos);
        }

        /* --- String Operations (`MOVS*`, `STOS*`, `CMPS*`, `SCAS*` + `REP`/`REPE`/`REPNE`) --- */

        case 0xA4U:   /* MOVSB */
        case 0xA5U:   /* MOVSW/D/Q */
        case 0xAAU:   /* STOSB */
        case 0xABU: { /* STOSW/D/Q */
            const uint8_t  ew     = (op == 0xA4U || op == 0xAAU) ? 8U : width;
            const uint64_t ebytes = (uint64_t)(ew / 8U);
            const bool     df     = (ctx->rflags & BBIOS_RFLAG_DF) != 0ULL;
            const int64_t  step   = df ? -(int64_t)ebytes : (int64_t)ebytes;
            const bool     is_rep = (sse_rep == 0xF3U || sse_rep == 0xF2U);
            const uint64_t next_rip = ctx->rip + pos;

            uint64_t count = is_rep
                ? (addr_size_32 ? (uint64_t)(uint32_t)ctx->rcx : ctx->rcx)
                : 1ULL;
            if (is_rep && count == 0ULL) {
                return interp_ok(ctx, next_rip);
            }

            /* Fast-path forward `REP STOSB` -> `memset` */
            if (is_rep && !df && op == 0xAAU && !addr_size_32) {
                if (ctx->rdi == 0ULL) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                atomic_thread_fence(memory_order_release);
                memset((void *)(uintptr_t)ctx->rdi, (int)(uint8_t)ctx->rax, (size_t)count);
                ctx->rdi += count;
                ctx->rcx = 0ULL;
                return interp_ok(ctx, next_rip);
            }

            /* Fast-path non-overlapping forward `REP MOVSB` -> `memcpy` */
            if (is_rep && !df && op == 0xA4U && !addr_size_32) {
                if (ctx->rdi == 0ULL || ctx->rsi == 0ULL) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                bool forward_overlap = (ctx->rdi > ctx->rsi) && (ctx->rdi < (ctx->rsi + count));
                if (!forward_overlap) {
                    memcpy((void *)(uintptr_t)ctx->rdi, (const void *)(uintptr_t)ctx->rsi, (size_t)count);
                    atomic_thread_fence(memory_order_acq_rel);
                    ctx->rsi += count;
                    ctx->rdi += count;
                    ctx->rcx = 0ULL;
                    return interp_ok(ctx, next_rip);
                }
            }

            uint64_t fill_val = read_gpr(ctx, 0U, ew, true);
            for (uint64_t i = 0ULL; i < count; ++i) {
                uint64_t dst_addr = addr_size_32 ? (uint64_t)(uint32_t)ctx->rdi : ctx->rdi;
                if (op == 0xA4U || op == 0xA5U) {
                    uint64_t src_addr = addr_size_32 ? (uint64_t)(uint32_t)ctx->rsi : ctx->rsi;
                    if (seg_fs) {
                        src_addr += ctx->fs_base;
                    }
                    uint64_t v = 0ULL;
                    if (!tso_load_int(src_addr, ew, false, &v) ||
                        !tso_store_int(dst_addr, ew, false, v)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    ctx->rsi += (uint64_t)step;
                    ctx->rdi += (uint64_t)step;
                } else {
                    if (!tso_store_int(dst_addr, ew, false, fill_val)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    ctx->rdi += (uint64_t)step;
                }
                if (is_rep) {
                    if (addr_size_32) write_gpr(ctx, 1U, 32U, true, ctx->rcx - 1ULL);
                    else              ctx->rcx -= 1ULL;
                }
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xA6U:   /* CMPSB */
        case 0xA7U:   /* CMPSW/D/Q */
        case 0xAEU:   /* SCASB */
        case 0xAFU: { /* SCASW/D/Q */
            const uint8_t  ew     = (op == 0xA6U || op == 0xAEU) ? 8U : width;
            const uint64_t ebytes = (uint64_t)(ew / 8U);
            const int64_t  step   = ((ctx->rflags & BBIOS_RFLAG_DF) != 0ULL) ? -(int64_t)ebytes : (int64_t)ebytes;
            const bool     is_rep = (sse_rep == 0xF3U || sse_rep == 0xF2U);
            const uint64_t next_rip = ctx->rip + pos;

            uint64_t count = is_rep ? (addr_size_32 ? (uint64_t)(uint32_t)ctx->rcx : ctx->rcx) : 1ULL;
            if (is_rep && count == 0ULL) {
                return interp_ok(ctx, next_rip);
            }

            for (uint64_t i = 0ULL; i < count; ++i) {
                uint64_t lhs = 0ULL, rhs = 0ULL;
                uint64_t rdi_addr = addr_size_32 ? (uint64_t)(uint32_t)ctx->rdi : ctx->rdi;
                if (!tso_load_int(rdi_addr, ew, false, &rhs)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                if (op == 0xA6U || op == 0xA7U) {
                    uint64_t rsi_addr = addr_size_32 ? (uint64_t)(uint32_t)ctx->rsi : ctx->rsi;
                    if (seg_fs) rsi_addr += ctx->fs_base;
                    if (!tso_load_int(rsi_addr, ew, false, &lhs)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    ctx->rsi += (uint64_t)step;
                } else {
                    lhs = read_gpr(ctx, 0U, ew, true);
                }
                ctx->rdi += (uint64_t)step;
                (void)eval_alu_op(7U, lhs, rhs, ew, &ctx->rflags);

                if (is_rep) {
                    if (addr_size_32) write_gpr(ctx, 1U, 32U, true, ctx->rcx - 1ULL);
                    else              ctx->rcx -= 1ULL;
                    bool zf = (ctx->rflags & BBIOS_RFLAG_ZF) != 0ULL;
                    if ((sse_rep == 0xF3U && !zf) || (sse_rep == 0xF2U && zf)) {
                        break;
                    }
                }
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xA8U:
        case 0xA9U: { /* TEST AL/AX/EAX/RAX, imm */
            uint8_t tw = (op == 0xA8U) ? 8U : width;
            uint64_t imm = 0ULL;
            if (op == 0xA8U) {
                imm = (uint64_t)code[pos++];
            } else if (tw == 16U) {
                imm = (uint64_t)read_le_u16(&code[pos]);
                pos += 2U;
            } else {
                int32_t imm32 = read_le_i32(&code[pos]);
                pos += 4U;
                imm = (tw == 64U) ? (uint64_t)(int64_t)imm32 : (uint64_t)(uint32_t)imm32;
            }
            (void)eval_alu_op(4U, read_gpr(ctx, 0U, tw, has_rex), imm, tw, &ctx->rflags);
            return interp_ok(ctx, ctx->rip + pos);
        }

        case 0xC0U:
        case 0xC1U:
        case 0xD0U:
        case 0xD1U:
        case 0xD2U:
        case 0xD3U: { /* Shifts & Rotates */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint8_t sw = (op == 0xC0U || op == 0xD0U || op == 0xD2U) ? 8U : width;
            uint8_t count = 1U;
            if (op == 0xC0U || op == 0xC1U) {
                count = code[pos++];
            } else if (op == 0xD2U || op == 0xD3U) {
                count = (uint8_t)(ctx->rcx & 0xFFULL);
            }
            uint64_t next_rip = ctx->rip + pos;
            uint64_t val = 0ULL;
            if (!read_rm_int(ctx, &m, sw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            uint64_t res = eval_shift_op(m.subop, val, count, sw, &ctx->rflags);
            if (!write_rm_int(ctx, &m, sw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, res)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xC2U: { /* RET imm16 */
            uint16_t imm16 = read_le_u16(&code[pos]);
            pos += 2U;
            uint64_t ret_rip = 0ULL;
            if (!stack_pop64(ctx, &ret_rip)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            ctx->rsp += (uint64_t)imm16;
            return interp_ok(ctx, ret_rip);
        }

        case 0xC3U: { /* RET */
            uint64_t ret_rip = 0ULL;
            if (!stack_pop64(ctx, &ret_rip)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, ret_rip);
        }

        case 0xC6U:
        case 0xC7U: { /* MOV r/m, imm (/0) */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            if (m.subop != 0U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint8_t mw = (op == 0xC6U) ? 8U : width;
            uint64_t imm = 0ULL;
            if (op == 0xC6U) {
                imm = (uint64_t)code[pos++];
            } else if (mw == 16U) {
                imm = (uint64_t)read_le_u16(&code[pos]);
                pos += 2U;
            } else {
                int32_t imm32 = read_le_i32(&code[pos]);
                pos += 4U;
                imm = (mw == 64U) ? (uint64_t)(int64_t)imm32 : (uint64_t)(uint32_t)imm32;
            }
            uint64_t next_rip = ctx->rip + pos;
            if (!write_rm_int(ctx, &m, mw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, imm)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xC9U: { /* LEAVE */
            uint64_t old_rbp = 0ULL;
            if (!tso_load_int(ctx->rbp, 64U, false, &old_rbp)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            ctx->rsp = ctx->rbp + 8ULL;
            ctx->rbp = old_rbp;
            return interp_ok(ctx, ctx->rip + pos);
        }

        case 0xCCU: { /* INT3 */
            return interp_trap(ctx, BBIOS_TRAP_INT3_BREAKPOINT);
        }

        case 0xE8U: { /* CALL rel32 */
            int32_t rel32 = read_le_i32(&code[pos]);
            pos += 4U;
            uint64_t next_rip = ctx->rip + pos;
            if (!stack_push64(ctx, next_rip)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip + (uint64_t)(int64_t)rel32);
        }

        case 0xE9U: { /* JMP rel32 */
            int32_t rel32 = read_le_i32(&code[pos]);
            pos += 4U;
            uint64_t next_rip = ctx->rip + pos;
            return interp_ok(ctx, next_rip + (uint64_t)(int64_t)rel32);
        }

        case 0xEBU: { /* JMP rel8 */
            int8_t rel8 = (int8_t)code[pos++];
            uint64_t next_rip = ctx->rip + pos;
            return interp_ok(ctx, next_rip + (uint64_t)(int64_t)rel8);
        }

        case 0xF5U: /* CMC */
            ctx->rflags ^= BBIOS_RFLAG_CF;
            return interp_ok(ctx, ctx->rip + pos);
        case 0xF8U: /* CLC */
            ctx->rflags &= ~BBIOS_RFLAG_CF;
            return interp_ok(ctx, ctx->rip + pos);
        case 0xF9U: /* STC */
            ctx->rflags |= BBIOS_RFLAG_CF;
            return interp_ok(ctx, ctx->rip + pos);
        case 0xFCU: /* CLD */
            ctx->rflags &= ~BBIOS_RFLAG_DF;
            return interp_ok(ctx, ctx->rip + pos);
        case 0xFDU: /* STD */
            ctx->rflags |= BBIOS_RFLAG_DF;
            return interp_ok(ctx, ctx->rip + pos);

        case 0xF6U:
        case 0xF7U: { /* Group 3: TEST / NOT / NEG / MUL / IMUL */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            const uint8_t gw = (op == 0xF6U) ? 8U : width;

            uint64_t imm = 0ULL;
            if (m.subop == 0U || m.subop == 1U) {
                if (gw == 8U) {
                    imm = (uint64_t)code[pos++];
                } else if (gw == 16U) {
                    imm = (uint64_t)read_le_u16(&code[pos]);
                    pos += 2U;
                } else {
                    int32_t imm32 = read_le_i32(&code[pos]);
                    pos += 4U;
                    imm = (gw == 64U) ? (uint64_t)(int64_t)imm32 : (uint64_t)(uint32_t)imm32;
                }
            }

            uint64_t next_rip = ctx->rip + pos;
            uint64_t val = 0ULL;
            if (!read_rm_int(ctx, &m, gw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }

            switch (m.subop) {
                case 0U:
                case 1U:
                    (void)eval_alu_op(4U, val, imm, gw, &ctx->rflags);
                    break;
                case 2U: {
                    uint64_t res = (~val) & width_mask(gw);
                    if (!write_rm_int(ctx, &m, gw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, res)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    break;
                }
                case 3U: {
                    uint64_t res = eval_alu_op(5U, 0ULL, val, gw, &ctx->rflags);
                    if (!write_rm_int(ctx, &m, gw, has_rex, next_rip, seg_fs, addr_size_32, has_lock, res)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                    break;
                }
                case 4U: { /* MUL */
                    uint64_t a = read_gpr(ctx, 0U, gw, true);
                    bool of_cf = false;
                    if (gw == 8U) {
                        uint16_t p = (uint16_t)((a & 0xFFULL) * (val & 0xFFULL));
                        write_gpr(ctx, 0U, 16U, true, (uint64_t)p);
                        of_cf = ((p >> 8U) != 0U);
                    } else if (gw == 16U) {
                        uint32_t p = (uint32_t)((a & 0xFFFFULL) * (val & 0xFFFFULL));
                        write_gpr(ctx, 0U, 16U, true, (uint64_t)(p & 0xFFFFU));
                        write_gpr(ctx, 2U, 16U, true, (uint64_t)(p >> 16U));
                        of_cf = ((p >> 16U) != 0U);
                    } else if (gw == 32U) {
                        uint64_t p = (uint64_t)(uint32_t)a * (uint64_t)(uint32_t)val;
                        write_gpr(ctx, 0U, 32U, true, (uint64_t)(uint32_t)p);
                        write_gpr(ctx, 2U, 32U, true, p >> 32U);
                        of_cf = ((p >> 32U) != 0ULL);
                    } else {
                        uint64_t lo = 0ULL, hi = 0ULL;
                        mul_u64_full(a, val, &lo, &hi);
                        ctx->rax = lo;
                        ctx->rdx = hi;
                        of_cf = (hi != 0ULL);
                    }
                    ctx->rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
                    if (of_cf) ctx->rflags |= (BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
                    break;
                }
                case 5U: { /* IMUL */
                    int64_t sa = sign_extend_width(read_gpr(ctx, 0U, gw, true), gw);
                    int64_t sb = sign_extend_width(val, gw);
                    bool of_cf = false;
                    if (gw == 8U) {
                        int16_t p = (int16_t)(sa * sb);
                        write_gpr(ctx, 0U, 16U, true, (uint64_t)(uint16_t)p);
                        of_cf = (p != (int16_t)(int8_t)p);
                    } else if (gw == 16U) {
                        int32_t p = (int32_t)(sa * sb);
                        uint32_t up = (uint32_t)p;
                        write_gpr(ctx, 0U, 16U, true, (uint64_t)(up & 0xFFFFU));
                        write_gpr(ctx, 2U, 16U, true, (uint64_t)(up >> 16U));
                        of_cf = (p != (int32_t)(int16_t)p);
                    } else if (gw == 32U) {
                        int64_t p = sa * sb;
                        uint64_t up = (uint64_t)p;
                        write_gpr(ctx, 0U, 32U, true, (uint64_t)(uint32_t)up);
                        write_gpr(ctx, 2U, 32U, true, up >> 32U);
                        of_cf = (p != (int64_t)(int32_t)p);
                    } else {
                        uint64_t lo = 0ULL;
                        int64_t hi = 0;
                        mul_i64_full(sa, sb, &lo, &hi);
                        ctx->rax = lo;
                        ctx->rdx = (uint64_t)hi;
                        uint64_t sign_fill = ((lo & (1ULL << 63U)) != 0ULL) ? ~0ULL : 0ULL;
                        of_cf = ((uint64_t)hi != sign_fill);
                    }
                    ctx->rflags &= ~(BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
                    if (of_cf) ctx->rflags |= (BBIOS_RFLAG_CF | BBIOS_RFLAG_OF);
                    break;
                }
                case 6U: { /* DIV r/m (unsigned, 8/16/32-bit + 64-bit when high == 0) */
                    if (val == 0ULL) return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
                    if (gw == 8U) {
                        uint16_t num = (uint16_t)(ctx->rax & 0xFFFFULL);
                        uint16_t q   = (uint16_t)(num / (uint16_t)val);
                        uint16_t rem = (uint16_t)(num % (uint16_t)val);
                        if (q > 0xFFU) return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
                        write_gpr(ctx, 0U, 16U, true, (uint64_t)((rem << 8U) | q));
                    } else if (gw == 16U) {
                        uint32_t num = ((uint32_t)(ctx->rdx & 0xFFFFULL) << 16U) | (uint32_t)(ctx->rax & 0xFFFFULL);
                        uint32_t q   = num / (uint32_t)val;
                        uint32_t rem = num % (uint32_t)val;
                        if (q > 0xFFFFU) return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
                        write_gpr(ctx, 0U, 16U, true, (uint64_t)q);
                        write_gpr(ctx, 2U, 16U, true, (uint64_t)rem);
                    } else if (gw == 32U) {
                        uint64_t num = ((ctx->rdx & 0xFFFFFFFFULL) << 32U) | (ctx->rax & 0xFFFFFFFFULL);
                        uint64_t q   = num / (uint64_t)(uint32_t)val;
                        uint64_t rem = num % (uint64_t)(uint32_t)val;
                        if (q > 0xFFFFFFFFULL) return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
                        write_gpr(ctx, 0U, 32U, true, q);
                        write_gpr(ctx, 2U, 32U, true, rem);
                    } else {
                        if (ctx->rdx >= val) return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
                        uint64_t rem = ctx->rdx, q = 0ULL;
                        for (int bit = 63; bit >= 0; --bit) {
                            uint64_t msb = rem >> 63U;
                            rem = (rem << 1U) | ((ctx->rax >> (uint32_t)bit) & 1ULL);
                            if (msb != 0ULL || rem >= val) {
                                rem -= val;
                                q |= (1ULL << (uint32_t)bit);
                            }
                        }
                        ctx->rax = q;
                        ctx->rdx = rem;
                    }
                    break;
                }
                case 7U: { /* IDIV r/m (signed) */
                    int64_t d = sign_extend_width(val, gw);
                    if (d == 0) return interp_trap(ctx, BBIOS_TRAP_UD2_FAULT);
                    if (gw == 32U) {
                        int64_t num = (int64_t)(((ctx->rdx & 0xFFFFFFFFULL) << 32U) | (ctx->rax & 0xFFFFFFFFULL));
                        int64_t q   = num / d;
                        int64_t rem = num % d;
                        write_gpr(ctx, 0U, 32U, true, (uint64_t)(uint32_t)(int32_t)q);
                        write_gpr(ctx, 2U, 32U, true, (uint64_t)(uint32_t)(int32_t)rem);
                    } else if (gw == 64U && (ctx->rdx == 0ULL || ctx->rdx == ~0ULL)) {
                        int64_t num = (int64_t)ctx->rax;
                        ctx->rax = (uint64_t)(num / d);
                        ctx->rdx = (uint64_t)(num % d);
                    } else {
                        return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
                    }
                    break;
                }
                default:
                    return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xFEU: { /* Group 4 8-bit: INC / DEC r/m8 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            if (m.subop > 1U) {
                return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
            }
            uint64_t next_rip = ctx->rip + pos;
            uint64_t val = 0ULL;
            const bool locked = has_lock && m.is_mem;
            const uint64_t saved_cf = ctx->rflags & BBIOS_RFLAG_CF;
            const uint8_t operation = m.subop == 0U ? 0U : 5U;
            if (locked) {
                const uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
                if (!tso_fetch_add(addr, 8U, m.subop == 0U ? 1ULL : UINT64_MAX, &val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
            } else if (!read_rm_int(ctx, &m, 8U, has_rex, next_rip, seg_fs, addr_size_32, false, &val)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            const uint64_t result = eval_alu_op(operation, val, 1ULL, 8U, &ctx->rflags);
            ctx->rflags = (ctx->rflags & ~BBIOS_RFLAG_CF) | saved_cf;
            if (!locked && !write_rm_int(ctx, &m, 8U, has_rex, next_rip, seg_fs, addr_size_32, false, result)) {
                return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
            }
            return interp_ok(ctx, next_rip);
        }

        case 0xFFU: { /* Group 5: INC / DEC / CALL r/m64 / JMP r/m64 / PUSH r/m64 */
            bbios_modrm_t m;
            decode_modrm(ctx, code, &pos, rex_r, rex_x, rex_b, &m);
            uint64_t next_rip = ctx->rip + pos;

            if (m.subop == 0U || m.subop == 1U) {
                uint64_t val = 0ULL;
                const bool locked = has_lock && m.is_mem;
                const uint64_t saved_cf = ctx->rflags & BBIOS_RFLAG_CF;
                const uint8_t operation = m.subop == 0U ? 0U : 5U;
                if (locked) {
                    const uint64_t addr = resolve_mem_addr(ctx, &m, next_rip, seg_fs, addr_size_32);
                    if (!tso_fetch_add(addr, width, m.subop == 0U ? 1ULL : UINT64_MAX, &val)) {
                        return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                    }
                } else if (!read_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, false, &val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                const uint64_t result = eval_alu_op(operation, val, 1ULL, width, &ctx->rflags);
                ctx->rflags = (ctx->rflags & ~BBIOS_RFLAG_CF) | saved_cf;
                if (!locked && !write_rm_int(ctx, &m, width, has_rex, next_rip, seg_fs, addr_size_32, false, result)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                return interp_ok(ctx, next_rip);
            }
            if (m.subop == 2U) { /* CALL r/m64 */
                uint64_t target = 0ULL;
                if (!read_rm_int(ctx, &m, 64U, true, next_rip, seg_fs, addr_size_32, false, &target)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                if (!stack_push64(ctx, next_rip)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                return interp_ok(ctx, target);
            }
            if (m.subop == 4U) { /* JMP r/m64 */
                uint64_t target = 0ULL;
                if (!read_rm_int(ctx, &m, 64U, true, next_rip, seg_fs, addr_size_32, false, &target)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                return interp_ok(ctx, target);
            }
            if (m.subop == 6U) { /* PUSH r/m64 */
                uint64_t val = 0ULL;
                if (!read_rm_int(ctx, &m, 64U, true, next_rip, seg_fs, addr_size_32, false, &val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                if (!stack_push64(ctx, val)) {
                    return interp_trap(ctx, BBIOS_TRAP_NULL_MEMORY);
                }
                return interp_ok(ctx, next_rip);
            }
            return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
        }

        default:
            return interp_trap(ctx, BBIOS_TRAP_UNDECODED_INST);
    }
}
