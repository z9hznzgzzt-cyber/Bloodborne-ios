#ifndef BBIOS_V1986_SHADER_FIXES_H
#define BBIOS_V1986_SHADER_FIXES_H

#include "bbios/bbios_gpu_metal.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace bbios::gpu {

inline constexpr uint32_t kSpirvMagicNumber = 0x07230203u;
inline constexpr float    kGcnMaxHalfFloat  = 65504.0f;
inline constexpr float    kGcnMinNormalF32  = 1.17549435e-38f;

/*
 * Single source of truth for iPhone Air (A19 Pro, 5-core GPU, 2736x1260 120Hz ProMotion)
 * resolution, MetalFX Temporal Scaler, and frame-pacing presets.
 */
inline void populate_preset_config(bbios_gpu_preset_t preset, bbios_gpu_config_t *out_cfg) noexcept {
    if (!out_cfg) {
        return;
    }
    switch (preset) {
        case BBIOS_PRESET_AIR_BALANCED_40FPS:
            out_cfg->internal_width     = 1482u;
            out_cfg->internal_height    = 684u;
            out_cfg->output_width       = BBIOS_IPHONE_AIR_NATIVE_WIDTH;
            out_cfg->output_height      = BBIOS_IPHONE_AIR_NATIVE_HEIGHT;
            out_cfg->target_fps         = 40u; /* Exact 120Hz / 3 ProMotion refresh divisor */
            out_cfg->enable_metalfx     = true;
            out_cfg->strict_nan_cleanup = true;
            break;

        case BBIOS_PRESET_AIR_PERFORMANCE_60FPS:
            out_cfg->internal_width     = 1280u;
            out_cfg->internal_height    = 590u;
            out_cfg->output_width       = BBIOS_IPHONE_AIR_NATIVE_WIDTH;
            out_cfg->output_height      = BBIOS_IPHONE_AIR_NATIVE_HEIGHT;
            out_cfg->target_fps         = 60u;
            out_cfg->enable_metalfx     = true;
            out_cfg->strict_nan_cleanup = true;
            break;

        case BBIOS_PRESET_AIR_QUALITY_30FPS:
            out_cfg->internal_width     = 1920u;
            out_cfg->internal_height    = 884u;
            out_cfg->output_width       = BBIOS_IPHONE_AIR_NATIVE_WIDTH;
            out_cfg->output_height      = BBIOS_IPHONE_AIR_NATIVE_HEIGHT;
            out_cfg->target_fps         = 30u;
            out_cfg->enable_metalfx     = true;
            out_cfg->strict_nan_cleanup = true;
            break;

        case BBIOS_PRESET_CLASSIC_16_9_1080P:
        default:
            out_cfg->internal_width     = 1280u;
            out_cfg->internal_height    = 720u;
            out_cfg->output_width       = 1920u;
            out_cfg->output_height      = 1080u;
            out_cfg->target_fps         = 30u;
            out_cfg->enable_metalfx     = true;
            out_cfg->strict_nan_cleanup = true;
            break;
    }
}

struct SpirvPatchOptions {
    bool strip_no_contraction_hazards = true;
    bool strip_fast_math_decorations  = true;
    bool upgrade_nan_safe_minmax      = true;
    bool inject_nan_zero_clamp        = true;
    bool sanitize_rcp_rsq             = true;
};

struct SpirvPatchStats {
    bool     valid_spirv                  = false;
    uint32_t original_word_count          = 0;
    uint32_t patched_word_count           = 0;
    uint32_t original_id_bound            = 0;
    uint32_t patched_id_bound             = 0;
    uint32_t stripped_no_contraction      = 0;
    uint32_t stripped_fast_math_flags     = 0;
    uint32_t upgraded_nan_safe_extinsts   = 0;
    uint32_t sanitized_rcp_fdiv_ops       = 0;
    uint32_t sanitized_rsq_ops            = 0;
};

/* IEEE / PS4 Liverpool GCN float sanitization primitives (immune to -ffast-math via bit_cast) */
float clamp_nan_zero_f32(float v) noexcept;
float clamp_hdr_fp16_safe_f32(float v) noexcept;
float sanitize_gcn_rcp(float x) noexcept;
float sanitize_gcn_rsq(float x) noexcept;
void  sanitize_gcn_rcp_rsq(float x, float *out_rcp, float *out_rsq) noexcept;
void  sanitize_float_buffer_v1986(float *data, size_t count) noexcept;

/* SPIR-V binary instruction scanner & patcher for MoltenVK / Apple A19 Pro GPU */
SpirvPatchStats scan_spirv_v1986(std::span<const uint32_t> spirv_words) noexcept;
std::vector<uint32_t> patch_spirv_v1986_apple_silicon(
    std::span<const uint32_t> spirv_words,
    const SpirvPatchOptions  &options = {},
    SpirvPatchStats          *out_stats = nullptr);

/* PS4 Orbis GNM 8x8 Morton micro-tile <-> Linear texture shim (ARM64 NEON + scalar fallback) */
uint32_t morton_encode_2d(uint32_t x, uint32_t y) noexcept;
uint32_t gnm_microtile_morton_index(uint32_t tile_x, uint32_t tile_y) noexcept;

bool detile_gnm_morton_to_linear(const void *tiled_src,
                                 size_t      src_size_bytes,
                                 void       *linear_dst,
                                 size_t      dst_size_bytes,
                                 uint32_t    width_elements,
                                 uint32_t    height_elements,
                                 uint32_t    bytes_per_element) noexcept;

bool tile_linear_to_gnm_morton(const void *linear_src,
                               size_t      src_size_bytes,
                               void       *tiled_dst,
                               size_t      dst_size_bytes,
                               uint32_t    width_elements,
                               uint32_t    height_elements,
                               uint32_t    bytes_per_element) noexcept;

/* PS4 PM4 Type-3 command buffer scan for windows-v1.9.8.6 rewrite hazard barriers */
uint32_t scan_gnm_pm4_packets(const uint32_t *dcb_words,
                              size_t          word_count,
                              uint32_t       *out_hazard_barriers) noexcept;

} // namespace bbios::gpu

#endif /* BBIOS_V1986_SHADER_FIXES_H */
