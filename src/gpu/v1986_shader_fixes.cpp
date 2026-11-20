#include "v1986_shader_fixes.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstring>
#include <string_view>

#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>
#define BBIOS_HAS_ARM64_NEON 1
#else
#define BBIOS_HAS_ARM64_NEON 0
#endif

namespace bbios::gpu {

namespace {

constexpr uint32_t kF32ExpMask        = 0x7F800000u;
constexpr uint32_t kF32MantissaMask   = 0x007FFFFFu;
constexpr uint32_t kF32SignMask       = 0x80000000u;
constexpr uint32_t kF32MaxFinitePos   = 0x7F7FFFFFu; /* +3.402823466e+38f */
constexpr uint32_t kF32MaxFiniteNeg   = 0xFF7FFFFFu; /* -3.402823466e+38f */
constexpr uint32_t kF32MinNormalBits  = 0x00800000u; /* +1.175494351e-38f */

/* SPIR-V Core Opcodes (SPIR-V 1.0 - 1.6 Specification) */
constexpr uint16_t kSpvOpExtInstImport     = 11;
constexpr uint16_t kSpvOpExtInst           = 12;
constexpr uint16_t kSpvOpTypeBool          = 20;
constexpr uint16_t kSpvOpTypeFloat         = 22;
constexpr uint16_t kSpvOpTypeVector        = 23;
constexpr uint16_t kSpvOpConstant          = 43;
constexpr uint16_t kSpvOpConstantComposite = 44;
constexpr uint16_t kSpvOpConstantNull      = 46;
constexpr uint16_t kSpvOpFunction          = 54;
constexpr uint16_t kSpvOpDecorate          = 71;
constexpr uint16_t kSpvOpMemberDecorate    = 72;
constexpr uint16_t kSpvOpFDiv              = 136;
constexpr uint16_t kSpvOpIsNan             = 156;
constexpr uint16_t kSpvOpIsInf             = 157;
constexpr uint16_t kSpvOpLogicalOr         = 166;
constexpr uint16_t kSpvOpSelect            = 169;

/* SPIR-V Decorations */
constexpr uint32_t kSpvDecorationFPFastMathMode = 40u;
constexpr uint32_t kSpvDecorationNoContraction  = 42u;

/* SPIR-V FPFastMathMode hazardous bits (NotNaN | NotInf | Fast) */
constexpr uint32_t kSpvFastMathUnsafeMask = (0x1u | 0x2u | 0x10u);

/* GLSL.std.450 Extended Instructions */
constexpr uint32_t kGlslStd450InverseSqrt = 32u;
constexpr uint32_t kGlslStd450FMin        = 37u;
constexpr uint32_t kGlslStd450FMax        = 40u;
constexpr uint32_t kGlslStd450FClamp      = 43u;
constexpr uint32_t kGlslStd450NMin        = 79u;
constexpr uint32_t kGlslStd450NMax        = 80u;
constexpr uint32_t kGlslStd450NClamp      = 81u;

constexpr uint32_t make_spv_op(uint16_t word_count, uint16_t opcode) noexcept {
    return (static_cast<uint32_t>(word_count) << 16u) | static_cast<uint32_t>(opcode);
}

bool decode_spv_literal_equals(std::span<const uint32_t> words, std::string_view target) noexcept {
    size_t pos = 0;
    for (uint32_t w : words) {
        for (unsigned byte_idx = 0; byte_idx < 4u; ++byte_idx) {
            const char c = static_cast<char>((w >> (byte_idx * 8u)) & 0xFFu);
            if (c == '\0') {
                return pos == target.size();
            }
            if (pos >= target.size() || target[pos] != c) {
                return false;
            }
            ++pos;
        }
    }
    return false;
}

} // namespace

float clamp_nan_zero_f32(float v) noexcept {
    const uint32_t bits = std::bit_cast<uint32_t>(v);
    const uint32_t exp  = bits & kF32ExpMask;
    const uint32_t mant = bits & kF32MantissaMask;

    if (exp == kF32ExpMask) {
        if (mant != 0u) {
            /* IEEE NaN -> +0.0f (prevents Kawase bloom black blotches & hit-tile corruption) */
            return 0.0f;
        }
        /* +/- Infinity -> clamp to max finite float preserving sign */
        return std::bit_cast<float>((bits & kF32SignMask) ? kF32MaxFiniteNeg : kF32MaxFinitePos);
    }

    /* Flush -0.0f and subnormals to +0.0f matching PS4 GCN default FP32 denorm flush */
    if (exp == 0u) {
        return 0.0f;
    }

    return v;
}

float clamp_hdr_fp16_safe_f32(float v) noexcept {
    const float clean = clamp_nan_zero_f32(v);
    if (clean < -kGcnMaxHalfFloat) {
        return -kGcnMaxHalfFloat;
    }
    if (clean > kGcnMaxHalfFloat) {
        return kGcnMaxHalfFloat;
    }
    return clean;
}

float sanitize_gcn_rcp(float x) noexcept {
    const uint32_t bits = std::bit_cast<uint32_t>(x);
    const uint32_t exp  = bits & kF32ExpMask;
    const uint32_t mant = bits & kF32MantissaMask;

    /* NaN or +/-Inf -> 0.0f */
    if (exp == kF32ExpMask) {
        return 0.0f;
    }

    /* Zero or subnormal -> clamp to signed FP16-safe ceiling to avoid INF * 0 = NaN downstream */
    if (exp == 0u) {
        return (bits & kF32SignMask) ? -kGcnMaxHalfFloat : kGcnMaxHalfFloat;
    }

    return clamp_hdr_fp16_safe_f32(1.0f / x);
}

float sanitize_gcn_rsq(float x) noexcept {
    const uint32_t bits = std::bit_cast<uint32_t>(x);
    const uint32_t exp  = bits & kF32ExpMask;
    const uint32_t mant = bits & kF32MantissaMask;

    /*
     * windows-v1.9.8.6 Vicar Amelia cutscene & specular NDF fix:
     * Negative, zero, subnormal, NaN, or +Inf inputs into v_rsq_f32 must never propagate NaN/Inf.
     */
    if ((bits & kF32SignMask) != 0u) {
        return 0.0f;
    }
    if (exp == kF32ExpMask) {
        return (mant != 0u) ? 0.0f : 0.0f;
    }
    if (exp == 0u) {
        return kGcnMaxHalfFloat;
    }

    const float safe_x = (x < kGcnMinNormalF32) ? kGcnMinNormalF32 : x;
    return clamp_hdr_fp16_safe_f32(1.0f / std::sqrt(safe_x));
}

void sanitize_gcn_rcp_rsq(float x, float *out_rcp, float *out_rsq) noexcept {
    if (out_rcp) {
        *out_rcp = sanitize_gcn_rcp(x);
    }
    if (out_rsq) {
        *out_rsq = sanitize_gcn_rsq(x);
    }
}

void sanitize_float_buffer_v1986(float *data, size_t count) noexcept {
    if (!data || count == 0) {
        return;
    }

    size_t i = 0;
#if BBIOS_HAS_ARM64_NEON
    const uint32x4_t exp_mask     = vdupq_n_u32(kF32ExpMask);
    const uint32x4_t mant_mask    = vdupq_n_u32(kF32MantissaMask);
    const uint32x4_t sign_mask    = vdupq_n_u32(kF32SignMask);
    const uint32x4_t zero_u32     = vdupq_n_u32(0u);
    const uint32x4_t max_pos_u32  = vdupq_n_u32(kF32MaxFinitePos);
    const uint32x4_t max_neg_u32  = vdupq_n_u32(kF32MaxFiniteNeg);

    for (; i + 4 <= count; i += 4) {
        const float32x4_t v    = vld1q_f32(data + i);
        const uint32x4_t  bits = vreinterpretq_u32_f32(v);
        const uint32x4_t  exp  = vandq_u32(bits, exp_mask);
        const uint32x4_t  mant = vandq_u32(bits, mant_mask);

        const uint32x4_t is_exp_all_ones = vceqq_u32(exp, exp_mask);
        const uint32x4_t is_mant_zero    = vceqq_u32(mant, zero_u32);
        const uint32x4_t is_nan          = vbicq_u32(is_exp_all_ones, is_mant_zero);
        const uint32x4_t is_inf          = vandq_u32(is_exp_all_ones, is_mant_zero);
        const uint32x4_t is_subnorm_zero = vceqq_u32(exp, zero_u32);

        const uint32x4_t is_neg          = vcgtq_u32(vandq_u32(bits, sign_mask), zero_u32);
        const uint32x4_t clamped_inf     = vbslq_u32(is_neg, max_neg_u32, max_pos_u32);

        uint32x4_t out_bits = vbslq_u32(is_inf, clamped_inf, bits);
        out_bits            = vbslq_u32(vorrq_u32(is_nan, is_subnorm_zero), zero_u32, out_bits);
        vst1q_f32(data + i, vreinterpretq_f32_u32(out_bits));
    }
#endif

    for (; i < count; ++i) {
        data[i] = clamp_nan_zero_f32(data[i]);
    }
}

SpirvPatchStats scan_spirv_v1986(std::span<const uint32_t> spirv_words) noexcept {
    SpirvPatchStats stats{};
    stats.original_word_count = static_cast<uint32_t>(spirv_words.size());
    if (spirv_words.size() < 5u || spirv_words[0] != kSpirvMagicNumber) {
        return stats;
    }

    stats.valid_spirv       = true;
    stats.original_id_bound = spirv_words[3];
    stats.patched_id_bound  = spirv_words[3];
    stats.patched_word_count = stats.original_word_count;

    uint32_t glsl_ext_id = 0u;
    size_t   offset      = 5u;
    while (offset < spirv_words.size()) {
        const uint32_t header = spirv_words[offset];
        const uint16_t wc     = static_cast<uint16_t>(header >> 16u);
        const uint16_t op     = static_cast<uint16_t>(header & 0xFFFFu);
        if (wc == 0u || offset + wc > spirv_words.size()) {
            stats.valid_spirv = false;
            return stats;
        }

        if (op == kSpvOpExtInstImport && wc >= 3u) {
            if (decode_spv_literal_equals(spirv_words.subspan(offset + 2u, wc - 2u), "GLSL.std.450")) {
                glsl_ext_id = spirv_words[offset + 1u];
            }
        } else if (op == kSpvOpDecorate && wc >= 3u) {
            const uint32_t dec = spirv_words[offset + 2u];
            if (dec == kSpvDecorationNoContraction) {
                ++stats.stripped_no_contraction;
            } else if (dec == kSpvDecorationFPFastMathMode && wc >= 4u &&
                       (spirv_words[offset + 3u] & kSpvFastMathUnsafeMask) != 0u) {
                ++stats.stripped_fast_math_flags;
            }
        } else if (op == kSpvOpMemberDecorate && wc >= 4u) {
            const uint32_t dec = spirv_words[offset + 3u];
            if (dec == kSpvDecorationNoContraction) {
                ++stats.stripped_no_contraction;
            }
        } else if (op == kSpvOpFDiv && wc == 5u) {
            ++stats.sanitized_rcp_fdiv_ops;
        } else if (op == kSpvOpExtInst && wc >= 5u && glsl_ext_id != 0u &&
                   spirv_words[offset + 3u] == glsl_ext_id) {
            const uint32_t inst = spirv_words[offset + 4u];
            if (inst == kGlslStd450InverseSqrt && wc == 6u) {
                ++stats.sanitized_rsq_ops;
            } else if (inst == kGlslStd450FMin || inst == kGlslStd450FMax || inst == kGlslStd450FClamp) {
                ++stats.upgraded_nan_safe_extinsts;
            }
        }

        offset += wc;
    }

    return stats;
}

std::vector<uint32_t> patch_spirv_v1986_apple_silicon(
    std::span<const uint32_t> spirv_words,
    const SpirvPatchOptions  &options,
    SpirvPatchStats          *out_stats) {
    SpirvPatchStats stats{};
    stats.original_word_count = static_cast<uint32_t>(spirv_words.size());

    if (spirv_words.size() < 5u || spirv_words[0] != kSpirvMagicNumber) {
        if (out_stats) {
            *out_stats = stats;
        }
        return std::vector<uint32_t>(spirv_words.begin(), spirv_words.end());
    }

    /* Validate instruction stream integrity first */
    uint32_t glsl_ext_id = 0u;
    uint32_t f32_type_id = 0u;
    uint32_t bool_type_id = 0u;
    std::array<uint32_t, 5> vec_f32_type_id  = {0u, 0u, 0u, 0u, 0u}; /* index = component count (2..4) */
    std::array<uint32_t, 5> vec_bool_type_id = {0u, 0u, 0u, 0u, 0u};
    uint32_t f32_zero_const_id     = 0u;
    uint32_t f32_min_norm_const_id = 0u;

    bool needs_f32_sanitize = false;
    std::array<bool, 5> needs_vec_sanitize = {false, false, false, false, false};

    for (size_t offset = 5u; offset < spirv_words.size();) {
        const uint32_t header = spirv_words[offset];
        const uint16_t wc     = static_cast<uint16_t>(header >> 16u);
        const uint16_t op     = static_cast<uint16_t>(header & 0xFFFFu);
        if (wc == 0u || offset + wc > spirv_words.size()) {
            if (out_stats) {
                *out_stats = stats;
            }
            return std::vector<uint32_t>(spirv_words.begin(), spirv_words.end());
        }

        if (op == kSpvOpExtInstImport && wc >= 3u) {
            if (decode_spv_literal_equals(spirv_words.subspan(offset + 2u, wc - 2u), "GLSL.std.450")) {
                glsl_ext_id = spirv_words[offset + 1u];
            }
        } else if (op == kSpvOpTypeBool && wc == 2u) {
            bool_type_id = spirv_words[offset + 1u];
        } else if (op == kSpvOpTypeFloat && wc == 3u && spirv_words[offset + 2u] == 32u) {
            f32_type_id = spirv_words[offset + 1u];
        } else if (op == kSpvOpTypeVector && wc == 4u) {
            const uint32_t res_id    = spirv_words[offset + 1u];
            const uint32_t comp_type = spirv_words[offset + 2u];
            const uint32_t count     = spirv_words[offset + 3u];
            if (count >= 2u && count <= 4u) {
                if (f32_type_id != 0u && comp_type == f32_type_id) {
                    vec_f32_type_id[count] = res_id;
                } else if (bool_type_id != 0u && comp_type == bool_type_id) {
                    vec_bool_type_id[count] = res_id;
                }
            }
        } else if (op == kSpvOpConstant && wc == 4u && f32_type_id != 0u &&
                   spirv_words[offset + 1u] == f32_type_id) {
            if (spirv_words[offset + 3u] == 0u) {
                f32_zero_const_id = spirv_words[offset + 2u];
            } else if (spirv_words[offset + 3u] == kF32MinNormalBits) {
                f32_min_norm_const_id = spirv_words[offset + 2u];
            }
        } else if (op == kSpvOpConstantNull && wc == 3u && f32_type_id != 0u &&
                   spirv_words[offset + 1u] == f32_type_id && f32_zero_const_id == 0u) {
            f32_zero_const_id = spirv_words[offset + 2u];
        }

        offset += wc;
    }

    auto classify_f32_width = [&](uint32_t type_id) noexcept -> uint32_t {
        if (f32_type_id != 0u && type_id == f32_type_id) {
            return 1u;
        }
        for (uint32_t n = 2u; n <= 4u; ++n) {
            if (vec_f32_type_id[n] != 0u && type_id == vec_f32_type_id[n]) {
                return n;
            }
        }
        return 0u;
    };

    /* Check which scalar/vector helper types & constants are required */
    if (options.inject_nan_zero_clamp || options.sanitize_rcp_rsq) {
        for (size_t offset = 5u; offset < spirv_words.size();) {
            const uint32_t header = spirv_words[offset];
            const uint16_t wc     = static_cast<uint16_t>(header >> 16u);
            const uint16_t op     = static_cast<uint16_t>(header & 0xFFFFu);

            if ((op == kSpvOpFDiv && wc == 5u) ||
                (op == kSpvOpExtInst && wc == 6u && glsl_ext_id != 0u &&
                 spirv_words[offset + 3u] == glsl_ext_id &&
                 spirv_words[offset + 4u] == kGlslStd450InverseSqrt)) {
                const uint32_t width = classify_f32_width(spirv_words[offset + 1u]);
                if (width == 1u) {
                    needs_f32_sanitize = true;
                } else if (width >= 2u && width <= 4u) {
                    needs_f32_sanitize        = true;
                    needs_vec_sanitize[width] = true;
                }
            }
            offset += wc;
        }
    }

    stats.valid_spirv       = true;
    stats.original_id_bound = spirv_words[3];
    uint32_t next_id        = std::max<uint32_t>(spirv_words[3], 1u);

    std::vector<uint32_t> injected_types_consts;
    std::array<uint32_t, 5> vec_zero_const_id     = {0u, 0u, 0u, 0u, 0u};
    std::array<uint32_t, 5> vec_min_norm_const_id = {0u, 0u, 0u, 0u, 0u};

    if (f32_type_id != 0u && needs_f32_sanitize) {
        if (bool_type_id == 0u) {
            bool_type_id = next_id++;
            injected_types_consts.push_back(make_spv_op(2u, kSpvOpTypeBool));
            injected_types_consts.push_back(bool_type_id);
        }
        if (f32_zero_const_id == 0u) {
            f32_zero_const_id = next_id++;
            injected_types_consts.push_back(make_spv_op(4u, kSpvOpConstant));
            injected_types_consts.push_back(f32_type_id);
            injected_types_consts.push_back(f32_zero_const_id);
            injected_types_consts.push_back(0x00000000u);
        }
        if (f32_min_norm_const_id == 0u) {
            f32_min_norm_const_id = next_id++;
            injected_types_consts.push_back(make_spv_op(4u, kSpvOpConstant));
            injected_types_consts.push_back(f32_type_id);
            injected_types_consts.push_back(f32_min_norm_const_id);
            injected_types_consts.push_back(kF32MinNormalBits);
        }

        for (uint32_t n = 2u; n <= 4u; ++n) {
            if (!needs_vec_sanitize[n]) {
                continue;
            }
            if (vec_bool_type_id[n] == 0u) {
                vec_bool_type_id[n] = next_id++;
                injected_types_consts.push_back(make_spv_op(4u, kSpvOpTypeVector));
                injected_types_consts.push_back(vec_bool_type_id[n]);
                injected_types_consts.push_back(bool_type_id);
                injected_types_consts.push_back(n);
            }

            vec_zero_const_id[n] = next_id++;
            injected_types_consts.push_back(make_spv_op(static_cast<uint16_t>(3u + n), kSpvOpConstantComposite));
            injected_types_consts.push_back(vec_f32_type_id[n]);
            injected_types_consts.push_back(vec_zero_const_id[n]);
            for (uint32_t k = 0u; k < n; ++k) {
                injected_types_consts.push_back(f32_zero_const_id);
            }

            vec_min_norm_const_id[n] = next_id++;
            injected_types_consts.push_back(make_spv_op(static_cast<uint16_t>(3u + n), kSpvOpConstantComposite));
            injected_types_consts.push_back(vec_f32_type_id[n]);
            injected_types_consts.push_back(vec_min_norm_const_id[n]);
            for (uint32_t k = 0u; k < n; ++k) {
                injected_types_consts.push_back(f32_min_norm_const_id);
            }
        }
    }

    std::vector<uint32_t> out;
    out.reserve(spirv_words.size() + injected_types_consts.size() + 64u);
    out.insert(out.end(), spirv_words.begin(), spirv_words.begin() + 5);

    bool emitted_injected_globals = false;
    bool inside_function          = false;

    auto emit_nan_inf_clamp_tail = [&](uint32_t val_type_id, uint32_t width, uint32_t raw_id, uint32_t orig_res_id) {
        const uint32_t cond_type_id = (width == 1u) ? bool_type_id : vec_bool_type_id[width];
        const uint32_t zero_id      = (width == 1u) ? f32_zero_const_id : vec_zero_const_id[width];

        const uint32_t nan_id = next_id++;
        out.push_back(make_spv_op(4u, kSpvOpIsNan));
        out.push_back(cond_type_id);
        out.push_back(nan_id);
        out.push_back(raw_id);

        const uint32_t inf_id = next_id++;
        out.push_back(make_spv_op(4u, kSpvOpIsInf));
        out.push_back(cond_type_id);
        out.push_back(inf_id);
        out.push_back(raw_id);

        const uint32_t bad_id = next_id++;
        out.push_back(make_spv_op(5u, kSpvOpLogicalOr));
        out.push_back(cond_type_id);
        out.push_back(bad_id);
        out.push_back(nan_id);
        out.push_back(inf_id);

        /* Write sanitized result into orig_res_id so all downstream SSA users stay intact */
        out.push_back(make_spv_op(6u, kSpvOpSelect));
        out.push_back(val_type_id);
        out.push_back(orig_res_id);
        out.push_back(bad_id);
        out.push_back(zero_id);
        out.push_back(raw_id);
    };

    for (size_t offset = 5u; offset < spirv_words.size();) {
        const uint32_t header = spirv_words[offset];
        const uint16_t wc     = static_cast<uint16_t>(header >> 16u);
        const uint16_t op     = static_cast<uint16_t>(header & 0xFFFFu);

        if (op == kSpvOpFunction && !emitted_injected_globals) {
            out.insert(out.end(), injected_types_consts.begin(), injected_types_consts.end());
            emitted_injected_globals = true;
            inside_function          = true;
        }

        /* 1. Strip NoContraction / unsafe FPFastMathMode decorations in the annotation preamble */
        if (op == kSpvOpDecorate && wc >= 3u) {
            const uint32_t dec = spirv_words[offset + 2u];
            if (options.strip_no_contraction_hazards && dec == kSpvDecorationNoContraction) {
                ++stats.stripped_no_contraction;
                offset += wc;
                continue;
            }
            if (options.strip_fast_math_decorations && dec == kSpvDecorationFPFastMathMode && wc >= 4u) {
                if ((spirv_words[offset + 3u] & kSpvFastMathUnsafeMask) != 0u) {
                    ++stats.stripped_fast_math_flags;
                    const uint32_t remaining = spirv_words[offset + 3u] & ~kSpvFastMathUnsafeMask;
                    if (remaining != 0u) {
                        out.push_back(header);
                        out.push_back(spirv_words[offset + 1u]);
                        out.push_back(dec);
                        out.push_back(remaining);
                    }
                    offset += wc;
                    continue;
                }
            }
        } else if (op == kSpvOpMemberDecorate && wc >= 4u) {
            const uint32_t dec = spirv_words[offset + 3u];
            if (options.strip_no_contraction_hazards && dec == kSpvDecorationNoContraction) {
                ++stats.stripped_no_contraction;
                offset += wc;
                continue;
            }
        }

        /* 2. Sanitize OpFDiv (GCN RCP / division NaN-to-zero clamp) */
        if (inside_function && (options.inject_nan_zero_clamp || options.sanitize_rcp_rsq) &&
            op == kSpvOpFDiv && wc == 5u) {
            const uint32_t res_type_id = spirv_words[offset + 1u];
            const uint32_t width       = classify_f32_width(res_type_id);
            if (width >= 1u) {
                const uint32_t orig_res_id = spirv_words[offset + 2u];
                const uint32_t raw_id      = next_id++;
                out.push_back(header);
                out.push_back(res_type_id);
                out.push_back(raw_id);
                out.push_back(spirv_words[offset + 3u]);
                out.push_back(spirv_words[offset + 4u]);
                emit_nan_inf_clamp_tail(res_type_id, width, raw_id, orig_res_id);
                ++stats.sanitized_rcp_fdiv_ops;
                offset += wc;
                continue;
            }
        }

        /* 3. Sanitize GLSL.std.450 InverseSqrt & upgrade FMin/FMax/FClamp -> NMin/NMax/NClamp */
        if (inside_function && op == kSpvOpExtInst && wc >= 5u && glsl_ext_id != 0u &&
            spirv_words[offset + 3u] == glsl_ext_id) {
            const uint32_t res_type_id = spirv_words[offset + 1u];
            const uint32_t orig_res_id = spirv_words[offset + 2u];
            const uint32_t inst        = spirv_words[offset + 4u];
            const uint32_t width       = classify_f32_width(res_type_id);

            if (options.sanitize_rcp_rsq && inst == kGlslStd450InverseSqrt && wc == 6u && width >= 1u) {
                const uint32_t arg_id      = spirv_words[offset + 5u];
                const uint32_t min_norm_id = (width == 1u) ? f32_min_norm_const_id : vec_min_norm_const_id[width];

                /* Clamp RSQ input >= FLT_MIN via IEEE NMax so x <= 0 never generates NaN/Inf */
                const uint32_t safe_arg_id = next_id++;
                out.push_back(make_spv_op(7u, kSpvOpExtInst));
                out.push_back(res_type_id);
                out.push_back(safe_arg_id);
                out.push_back(glsl_ext_id);
                out.push_back(kGlslStd450NMax);
                out.push_back(arg_id);
                out.push_back(min_norm_id);

                const uint32_t raw_rsq_id = next_id++;
                out.push_back(make_spv_op(6u, kSpvOpExtInst));
                out.push_back(res_type_id);
                out.push_back(raw_rsq_id);
                out.push_back(glsl_ext_id);
                out.push_back(kGlslStd450InverseSqrt);
                out.push_back(safe_arg_id);

                if (options.inject_nan_zero_clamp) {
                    emit_nan_inf_clamp_tail(res_type_id, width, raw_rsq_id, orig_res_id);
                } else {
                    /* Write directly to orig_res_id when NaN tail is disabled */
                    out[out.size() - 4u] = orig_res_id;
                }

                ++stats.sanitized_rsq_ops;
                offset += wc;
                continue;
            }

            if (options.upgrade_nan_safe_minmax &&
                (inst == kGlslStd450FMin || inst == kGlslStd450FMax || inst == kGlslStd450FClamp)) {
                uint32_t upgraded = inst;
                if (inst == kGlslStd450FMin) {
                    upgraded = kGlslStd450NMin;
                } else if (inst == kGlslStd450FMax) {
                    upgraded = kGlslStd450NMax;
                } else if (inst == kGlslStd450FClamp) {
                    upgraded = kGlslStd450NClamp;
                }
                out.push_back(header);
                out.push_back(res_type_id);
                out.push_back(orig_res_id);
                out.push_back(glsl_ext_id);
                out.push_back(upgraded);
                for (uint16_t k = 5u; k < wc; ++k) {
                    out.push_back(spirv_words[offset + k]);
                }
                ++stats.upgraded_nan_safe_extinsts;
                offset += wc;
                continue;
            }
        }

        out.insert(out.end(), spirv_words.begin() + offset, spirv_words.begin() + offset + wc);
        offset += wc;
    }

    if (!emitted_injected_globals && !injected_types_consts.empty()) {
        out.insert(out.end(), injected_types_consts.begin(), injected_types_consts.end());
    }

    out[3]                   = next_id;
    stats.patched_id_bound   = next_id;
    stats.patched_word_count = static_cast<uint32_t>(out.size());

    if (out_stats) {
        *out_stats = stats;
    }
    return out;
}

/*
 * PS4 Orbis GNM Morton (Z-order) 2D swizzling helpers & ARM64 NEON detiler.
 * Replaces x86-64 <immintrin.h> (_pdep_u32 / AVX2) routines in shadPS4/bloodborne_pc.
 */
uint32_t morton_encode_2d(uint32_t x, uint32_t y) noexcept {
    auto part1by1 = [](uint32_t n) noexcept -> uint32_t {
        n &= 0x0000FFFFu;
        n = (n | (n << 8u)) & 0x00FF00FFu;
        n = (n | (n << 4u)) & 0x0F0F0F0Fu;
        n = (n | (n << 2u)) & 0x33333333u;
        n = (n | (n << 1u)) & 0x55555555u;
        return n;
    };
    return part1by1(x) | (part1by1(y) << 1u);
}

uint32_t gnm_microtile_morton_index(uint32_t tile_x, uint32_t tile_y) noexcept {
    const uint32_t x = tile_x & 7u;
    const uint32_t y = tile_y & 7u;
    return ((x & 1u) << 0u) |
           ((y & 1u) << 1u) |
           ((x & 2u) << 1u) |
           ((y & 2u) << 2u) |
           ((x & 4u) << 2u) |
           ((y & 4u) << 3u);
}

namespace {

bool is_valid_bpp_element_size(uint32_t bpe) noexcept {
    return bpe == 1u || bpe == 2u || bpe == 4u || bpe == 8u || bpe == 16u;
}

#if BBIOS_HAS_ARM64_NEON
/*
 * Fast-path ARM64 NEON 8x8 Morton micro-tile detiler for 32-bit texels (RGBA8 / R32F).
 * Unswizzles 64 Morton-ordered uint32_t elements into 8 linear scanlines using 128-bit
 * vector loads and 64-bit lane transposes (compiles to single-cycle TRN1/TRN2 on A19 Pro).
 */
inline void detile_8x8_block_bpe4_neon(const uint32_t *src_tile,
                                       uint32_t       *dst_base,
                                       size_t          dst_stride_elems) noexcept {
    auto unswizzle_row_pair = [&](size_t morton_base, uint32_t *row_even, uint32_t *row_odd) noexcept {
        const uint64x2_t q_lo0 = vreinterpretq_u64_u32(vld1q_u32(src_tile + morton_base + 0u));
        const uint64x2_t q_lo1 = vreinterpretq_u64_u32(vld1q_u32(src_tile + morton_base + 4u));
        const uint64x2_t q_hi0 = vreinterpretq_u64_u32(vld1q_u32(src_tile + morton_base + 16u));
        const uint64x2_t q_hi1 = vreinterpretq_u64_u32(vld1q_u32(src_tile + morton_base + 20u));

        const uint32x4_t even_0_3 = vreinterpretq_u32_u64(vcombine_u64(vget_low_u64(q_lo0), vget_low_u64(q_lo1)));
        const uint32x4_t even_4_7 = vreinterpretq_u32_u64(vcombine_u64(vget_low_u64(q_hi0), vget_low_u64(q_hi1)));
        const uint32x4_t odd_0_3  = vreinterpretq_u32_u64(vcombine_u64(vget_high_u64(q_lo0), vget_high_u64(q_lo1)));
        const uint32x4_t odd_4_7  = vreinterpretq_u32_u64(vcombine_u64(vget_high_u64(q_hi0), vget_high_u64(q_hi1)));

        vst1q_u32(row_even + 0u, even_0_3);
        vst1q_u32(row_even + 4u, even_4_7);
        vst1q_u32(row_odd + 0u, odd_0_3);
        vst1q_u32(row_odd + 4u, odd_4_7);
    };

    unswizzle_row_pair(0u, dst_base + 0u * dst_stride_elems, dst_base + 1u * dst_stride_elems);
    unswizzle_row_pair(8u, dst_base + 2u * dst_stride_elems, dst_base + 3u * dst_stride_elems);
    unswizzle_row_pair(32u, dst_base + 4u * dst_stride_elems, dst_base + 5u * dst_stride_elems);
    unswizzle_row_pair(40u, dst_base + 6u * dst_stride_elems, dst_base + 7u * dst_stride_elems);
}

inline void detile_8x8_block_bpe16_neon(const uint8_t *src_tile,
                                        uint8_t       *dst_base,
                                        size_t         dst_row_bytes) noexcept {
    for (uint32_t ty = 0u; ty < 8u; ++ty) {
        uint8_t *dst_row = dst_base + static_cast<size_t>(ty) * dst_row_bytes;
        for (uint32_t tx = 0u; tx < 8u; ++tx) {
            const uint32_t m = gnm_microtile_morton_index(tx, ty);
            vst1q_u8(dst_row + static_cast<size_t>(tx) * 16u,
                     vld1q_u8(src_tile + static_cast<size_t>(m) * 16u));
        }
    }
}
#endif

} // namespace

bool detile_gnm_morton_to_linear(const void *tiled_src,
                                 size_t      src_size_bytes,
                                 void       *linear_dst,
                                 size_t      dst_size_bytes,
                                 uint32_t    width_elements,
                                 uint32_t    height_elements,
                                 uint32_t    bytes_per_element) noexcept {
    if (!tiled_src || !linear_dst || width_elements == 0u || height_elements == 0u ||
        !is_valid_bpp_element_size(bytes_per_element)) {
        return false;
    }

    const uint32_t tiles_x        = (width_elements + 7u) / 8u;
    const uint32_t tiles_y        = (height_elements + 7u) / 8u;
    const size_t   tile_bytes     = 64u * static_cast<size_t>(bytes_per_element);
    const size_t   req_src_bytes  = static_cast<size_t>(tiles_x) * static_cast<size_t>(tiles_y) * tile_bytes;
    const size_t   dst_row_bytes  = static_cast<size_t>(width_elements) * static_cast<size_t>(bytes_per_element);
    const size_t   req_dst_bytes  = dst_row_bytes * static_cast<size_t>(height_elements);

    if (src_size_bytes < req_src_bytes || dst_size_bytes < req_dst_bytes) {
        return false;
    }

    const auto *src_bytes = static_cast<const uint8_t *>(tiled_src);
    auto       *dst_bytes = static_cast<uint8_t *>(linear_dst);

    for (uint32_t tile_y = 0u; tile_y < tiles_y; ++tile_y) {
        const uint32_t base_y = tile_y * 8u;
        for (uint32_t tile_x = 0u; tile_x < tiles_x; ++tile_x) {
            const uint32_t base_x   = tile_x * 8u;
            const size_t   tile_idx = static_cast<size_t>(tile_y) * tiles_x + tile_x;
            const uint8_t *tile_ptr = src_bytes + tile_idx * tile_bytes;

            const bool full_8x8 = (base_x + 8u <= width_elements) && (base_y + 8u <= height_elements);

#if BBIOS_HAS_ARM64_NEON
            if (full_8x8 && bytes_per_element == 4u) {
                auto *dst_u32 = reinterpret_cast<uint32_t *>(
                    dst_bytes + static_cast<size_t>(base_y) * dst_row_bytes + static_cast<size_t>(base_x) * 4u);
                detile_8x8_block_bpe4_neon(reinterpret_cast<const uint32_t *>(tile_ptr), dst_u32, width_elements);
                continue;
            }
            if (full_8x8 && bytes_per_element == 16u) {
                uint8_t *dst_blk = dst_bytes + static_cast<size_t>(base_y) * dst_row_bytes +
                                   static_cast<size_t>(base_x) * 16u;
                detile_8x8_block_bpe16_neon(tile_ptr, dst_blk, dst_row_bytes);
                continue;
            }
#endif

            const uint32_t max_ty = std::min<uint32_t>(8u, height_elements - base_y);
            const uint32_t max_tx = std::min<uint32_t>(8u, width_elements - base_x);

            for (uint32_t ty = 0u; ty < max_ty; ++ty) {
                uint8_t *dst_row = dst_bytes + static_cast<size_t>(base_y + ty) * dst_row_bytes +
                                   static_cast<size_t>(base_x) * bytes_per_element;
                for (uint32_t tx = 0u; tx < max_tx; ++tx) {
                    const uint32_t m = gnm_microtile_morton_index(tx, ty);
                    std::memcpy(dst_row + static_cast<size_t>(tx) * bytes_per_element,
                                tile_ptr + static_cast<size_t>(m) * bytes_per_element,
                                bytes_per_element);
                }
            }
        }
    }

    return true;
}

bool tile_linear_to_gnm_morton(const void *linear_src,
                               size_t      src_size_bytes,
                               void       *tiled_dst,
                               size_t      dst_size_bytes,
                               uint32_t    width_elements,
                               uint32_t    height_elements,
                               uint32_t    bytes_per_element) noexcept {
    if (!linear_src || !tiled_dst || width_elements == 0u || height_elements == 0u ||
        !is_valid_bpp_element_size(bytes_per_element)) {
        return false;
    }

    const uint32_t tiles_x        = (width_elements + 7u) / 8u;
    const uint32_t tiles_y        = (height_elements + 7u) / 8u;
    const size_t   tile_bytes     = 64u * static_cast<size_t>(bytes_per_element);
    const size_t   src_row_bytes  = static_cast<size_t>(width_elements) * static_cast<size_t>(bytes_per_element);
    const size_t   req_src_bytes  = src_row_bytes * static_cast<size_t>(height_elements);
    const size_t   req_dst_bytes  = static_cast<size_t>(tiles_x) * static_cast<size_t>(tiles_y) * tile_bytes;

    if (src_size_bytes < req_src_bytes || dst_size_bytes < req_dst_bytes) {
        return false;
    }

    const auto *src_bytes = static_cast<const uint8_t *>(linear_src);
    auto       *dst_bytes = static_cast<uint8_t *>(tiled_dst);
    std::memset(dst_bytes, 0, req_dst_bytes);

    for (uint32_t tile_y = 0u; tile_y < tiles_y; ++tile_y) {
        const uint32_t base_y = tile_y * 8u;
        const uint32_t max_ty = std::min<uint32_t>(8u, height_elements - base_y);
        for (uint32_t tile_x = 0u; tile_x < tiles_x; ++tile_x) {
            const uint32_t base_x   = tile_x * 8u;
            const uint32_t max_tx   = std::min<uint32_t>(8u, width_elements - base_x);
            const size_t   tile_idx = static_cast<size_t>(tile_y) * tiles_x + tile_x;
            uint8_t       *tile_ptr = dst_bytes + tile_idx * tile_bytes;

            for (uint32_t ty = 0u; ty < max_ty; ++ty) {
                const uint8_t *src_row = src_bytes + static_cast<size_t>(base_y + ty) * src_row_bytes +
                                         static_cast<size_t>(base_x) * bytes_per_element;
                for (uint32_t tx = 0u; tx < max_tx; ++tx) {
                    const uint32_t m = gnm_microtile_morton_index(tx, ty);
                    std::memcpy(tile_ptr + static_cast<size_t>(m) * bytes_per_element,
                                src_row + static_cast<size_t>(tx) * bytes_per_element,
                                bytes_per_element);
                }
            }
        }
    }

    return true;
}

uint32_t scan_gnm_pm4_packets(const uint32_t *dcb_words,
                              size_t          word_count,
                              uint32_t       *out_hazard_barriers) noexcept {
    uint32_t packets  = 0u;
    uint32_t barriers = 0u;
    if (!dcb_words || word_count == 0u) {
        if (out_hazard_barriers) {
            *out_hazard_barriers = 0u;
        }
        return 0u;
    }

    size_t idx = 0u;
    while (idx < word_count) {
        const uint32_t hdr  = dcb_words[idx];
        const uint32_t type = (hdr >> 30u) & 0x3u;
        if (type == 3u) {
            /* PM4 Type-3 packet: [31:30]=3, [29:16]=count-1, [15:8]=IT_OPCODE */
            const uint32_t body_minus_one = (hdr >> 16u) & 0x3FFFu;
            const uint32_t it_opcode      = (hdr >> 8u) & 0xFFu;
            const size_t   advance        = static_cast<size_t>(body_minus_one) + 2u;

            /* IT_SURFACE_SYNC (0x43), IT_EVENT_WRITE (0x46), IT_EVENT_WRITE_EOP (0x47), IT_ACQUIRE_MEM (0x58) */
            if (it_opcode == 0x43u || it_opcode == 0x46u || it_opcode == 0x47u || it_opcode == 0x58u) {
                ++barriers;
            }
            ++packets;
            if (idx + advance > word_count) {
                break;
            }
            idx += advance;
        } else if (type == 2u) {
            /* PM4 Type-2 filler NOP */
            ++packets;
            ++idx;
        } else {
            break;
        }
    }

    if (out_hazard_barriers) {
        *out_hazard_barriers = barriers;
    }
    return packets;
}

} // namespace bbios::gpu

extern "C" float bbios_gpu_clamp_nan_zero_f32(float value) {
    return bbios::gpu::clamp_nan_zero_f32(value);
}

extern "C" void bbios_gpu_sanitize_gcn_rcp_rsq(float value, float *out_rcp, float *out_rsq) {
    bbios::gpu::sanitize_gcn_rcp_rsq(value, out_rcp, out_rsq);
}

#if !defined(__APPLE__)
/*
 * On Apple platforms, `bbios_gpu_make_preset_config` is exported by `ios_vulkan_metal_surface.mm`
 * so both CMake (`bbios_core`) and XcodeGen targets have a single symbol definition.
 * On non-Apple hosts (Windows/Linux CI & unit tests), provide it here directly.
 */
extern "C" void bbios_gpu_make_preset_config(bbios_gpu_preset_t preset, bbios_gpu_config_t *out_cfg) {
    bbios::gpu::populate_preset_config(preset, out_cfg);
}
#endif
