#import "metalfx_upscaler.h"
#include "v1986_shader_fixes.h"

#include <algorithm>
#include <cmath>

#if __has_feature(objc_arc)
#define BBIOS_OBJC_RELEASE(obj) do { (obj) = nil; } while (0)
#define BBIOS_OBJC_RETAIN(obj)  (obj)
#else
#define BBIOS_OBJC_RELEASE(obj) do { if (obj) { [(obj) release]; (obj) = nil; } } while (0)
#define BBIOS_OBJC_RETAIN(obj)  ([(obj) retain])
#endif

namespace bbios::gpu {

namespace {

constexpr float halton_radical_inverse(uint32_t index, uint32_t base) noexcept {
    float    result = 0.0f;
    float    inv_b  = 1.0f / static_cast<float>(base);
    float    f      = inv_b;
    uint32_t i      = index;
    while (i > 0u) {
        result += f * static_cast<float>(i % base);
        i /= base;
        f *= inv_b;
    }
    return result;
}

constexpr std::array<HaltonJitterSample, kMaxHaltonPhases> build_halton_2_3_jitter_table() noexcept {
    std::array<HaltonJitterSample, kMaxHaltonPhases> table{};
    for (uint32_t i = 0u; i < kMaxHaltonPhases; ++i) {
        /* 1-based Halton sequence centered into [-0.5, +0.5] pixel coordinates */
        table[i].x = halton_radical_inverse(i + 1u, 2u) - 0.5f;
        table[i].y = halton_radical_inverse(i + 1u, 3u) - 0.5f;
    }
    return table;
}

constexpr auto kHalton23JitterTable = build_halton_2_3_jitter_table();

} // namespace

HaltonJitterSample sample_halton_2_3_table(uint32_t frame_index, uint32_t phase_count) noexcept {
    const uint32_t clamped_phases = std::clamp<uint32_t>(phase_count, 1u, kMaxHaltonPhases);
    return kHalton23JitterTable[frame_index % clamped_phases];
}

uint32_t recommended_halton_phase_count(uint32_t internal_width, uint32_t output_width) noexcept {
    if (internal_width == 0u || output_width <= internal_width) {
        return 16u;
    }
    const double scale  = static_cast<double>(output_width) / static_cast<double>(internal_width);
    const auto   phases = static_cast<uint32_t>(std::ceil(8.0 * scale * scale));
    return std::clamp<uint32_t>(phases, 16u, kMaxHaltonPhases);
}

void compute_projection_jitter_ndc(float    jitter_pixel_x,
                                   float    jitter_pixel_y,
                                   uint32_t internal_width,
                                   uint32_t internal_height,
                                   float   *out_ndc_x,
                                   float   *out_ndc_y) noexcept {
    const float w = (internal_width > 0u) ? static_cast<float>(internal_width) : 1.0f;
    const float h = (internal_height > 0u) ? static_cast<float>(internal_height) : 1.0f;
    if (out_ndc_x) {
        *out_ndc_x = (2.0f * jitter_pixel_x) / w;
    }
    if (out_ndc_y) {
        *out_ndc_y = (-2.0f * jitter_pixel_y) / h;
    }
}

MetalFXTemporalUpscaler::MetalFXTemporalUpscaler() noexcept = default;

MetalFXTemporalUpscaler::~MetalFXTemporalUpscaler() {
    shutdown();
}

bool MetalFXTemporalUpscaler::configure(id<MTLDevice> device, const bbios_gpu_config_t &cfg) {
    shutdown();
    if (!device) {
        return false;
    }

    device_                = BBIOS_OBJC_RETAIN(device);
    input_width_           = cfg.internal_width;
    input_height_          = cfg.internal_height;
    output_width_          = cfg.output_width;
    output_height_         = cfg.output_height;
    enabled_               = cfg.enable_metalfx;
    jitter_phase_count_    = recommended_halton_phase_count(input_width_, output_width_);
    frame_cursor_          = 0u;
    pending_history_reset_ = true;

    if (!enabled_) {
        return true;
    }

    return rebuildScalerLocked();
}

bool MetalFXTemporalUpscaler::resizeOutput(uint32_t output_width, uint32_t output_height) {
    if (output_width == 0u || output_height == 0u) {
        return false;
    }
    if (output_width == output_width_ && output_height == output_height_) {
        return true;
    }

    output_width_          = output_width;
    output_height_         = output_height;
    jitter_phase_count_    = recommended_halton_phase_count(input_width_, output_width_);
    pending_history_reset_ = true;

    if (!enabled_ || !device_) {
        return true;
    }
    return rebuildScalerLocked();
}

void MetalFXTemporalUpscaler::notifyCameraCut() noexcept {
    pending_history_reset_ = true;
    frame_cursor_          = 0u;
}

void MetalFXTemporalUpscaler::getJitterForFrame(uint32_t frame_index, float *out_x, float *out_y) const noexcept {
    const HaltonJitterSample s = sample_halton_2_3_table(frame_index, jitter_phase_count_);
    if (out_x) {
        *out_x = enabled_ ? s.x : 0.0f;
    }
    if (out_y) {
        *out_y = enabled_ ? s.y : 0.0f;
    }
}

bool MetalFXTemporalUpscaler::rebuildScalerLocked() {
#if BBIOS_METALFX_AVAILABLE
    BBIOS_OBJC_RELEASE(scaler_);
    if (!device_ || input_width_ == 0u || input_height_ == 0u ||
        output_width_ == 0u || output_height_ == 0u) {
        return false;
    }

    if (@available(iOS 17.0, macOS 13.0, *)) {
        if (![MTLFXTemporalScalerDescriptor supportsDevice:device_]) {
            return false;
        }

        MTLFXTemporalScalerDescriptor *desc = [[MTLFXTemporalScalerDescriptor alloc] init];
        desc.colorTextureFormat             = MTLPixelFormatBGRA8Unorm;
        desc.depthTextureFormat             = MTLPixelFormatDepth32Float;
        desc.motionTextureFormat            = MTLPixelFormatRG16Float;
        desc.outputTextureFormat            = MTLPixelFormatBGRA8Unorm;
        desc.inputWidth                     = input_width_;
        desc.inputHeight                    = input_height_;
        desc.outputWidth                    = output_width_;
        desc.outputHeight                   = output_height_;
        desc.autoExposureEnabled            = YES;
        desc.inputContentPropertiesEnabled  = YES;
        desc.inputContentMinScale           = 1.0f;
        desc.inputContentMaxScale           = 3.0f;

        scaler_ = [desc newTemporalScalerWithDevice:device_];
        BBIOS_OBJC_RELEASE(desc);
        pending_history_reset_ = true;
        return scaler_ != nil;
    }
#endif
    return false;
}

int MetalFXTemporalUpscaler::encodeToCommandBuffer(const bbios_metalfx_frame_desc_t &frame_desc) {
    if (!frame_desc.mtl_command_buffer || !frame_desc.color_texture ||
        !frame_desc.depth_texture || !frame_desc.motion_texture || !frame_desc.output_texture) {
        return -1;
    }

#if BBIOS_METALFX_AVAILABLE
    if (@available(iOS 17.0, macOS 13.0, *)) {
        if (!enabled_ || !scaler_) {
            return -2;
        }

        id<MTLCommandBuffer> cmd    = (__bridge id<MTLCommandBuffer>)frame_desc.mtl_command_buffer;
        id<MTLTexture>       color  = (__bridge id<MTLTexture>)frame_desc.color_texture;
        id<MTLTexture>       depth  = (__bridge id<MTLTexture>)frame_desc.depth_texture;
        id<MTLTexture>       motion = (__bridge id<MTLTexture>)frame_desc.motion_texture;
        id<MTLTexture>       output = (__bridge id<MTLTexture>)frame_desc.output_texture;

        const float mv_scale_x = (frame_desc.motion_vector_scale_x != 0.0f)
                                     ? clamp_nan_zero_f32(frame_desc.motion_vector_scale_x)
                                     : static_cast<float>(input_width_);
        const float mv_scale_y = (frame_desc.motion_vector_scale_y != 0.0f)
                                     ? clamp_nan_zero_f32(frame_desc.motion_vector_scale_y)
                                     : static_cast<float>(input_height_);

        float jx = clamp_nan_zero_f32(frame_desc.jitter_offset_x);
        float jy = clamp_nan_zero_f32(frame_desc.jitter_offset_y);
        if (jx == 0.0f && jy == 0.0f) {
            const HaltonJitterSample s = sample_halton_2_3_table(frame_cursor_, jitter_phase_count_);
            jx = s.x;
            jy = s.y;
        }

        scaler_.colorTexture        = color;
        scaler_.depthTexture        = depth;
        scaler_.motionTexture       = motion;
        scaler_.outputTexture       = output;
        scaler_.inputContentWidth   = input_width_;
        scaler_.inputContentHeight  = input_height_;
        scaler_.jitterOffsetX       = jx;
        scaler_.jitterOffsetY       = jy;
        scaler_.motionVectorScaleX  = mv_scale_x;
        scaler_.motionVectorScaleY  = mv_scale_y;
        scaler_.depthReversed       = frame_desc.depth_reversed ? YES : NO;
        scaler_.reset               = (frame_desc.reset_history || pending_history_reset_) ? YES : NO;

        [scaler_ encodeToCommandBuffer:cmd];

        pending_history_reset_ = false;
        ++frame_cursor_;
        return 0;
    }
#endif
    return -2;
}

bool MetalFXTemporalUpscaler::isHardwareUpscalerActive() const noexcept {
#if BBIOS_METALFX_AVAILABLE
    return enabled_ && (scaler_ != nil);
#else
    return false;
#endif
}

void MetalFXTemporalUpscaler::shutdown() noexcept {
#if BBIOS_METALFX_AVAILABLE
    BBIOS_OBJC_RELEASE(scaler_);
#endif
    BBIOS_OBJC_RELEASE(device_);
    enabled_               = false;
    pending_history_reset_ = true;
    frame_cursor_          = 0u;
}

} // namespace bbios::gpu
