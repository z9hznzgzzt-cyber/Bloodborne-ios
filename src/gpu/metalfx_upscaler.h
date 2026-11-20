#ifndef BBIOS_METALFX_UPSCALER_H
#define BBIOS_METALFX_UPSCALER_H

#import "bbios/bbios_gpu_metal.h"

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

#if defined(BBIOS_ENABLE_METALFX) && __has_include(<MetalFX/MetalFX.h>) && \
    (!defined(BBIOS_HAS_METALFX_SDK) || BBIOS_HAS_METALFX_SDK != 0)
#import <MetalFX/MetalFX.h>
#define BBIOS_METALFX_AVAILABLE 1
#else
#define BBIOS_METALFX_AVAILABLE 0
#endif

#include <array>
#include <cstdint>

namespace bbios::gpu {

inline constexpr uint32_t kMaxHaltonPhases = 64u;

struct HaltonJitterSample {
    float x; /* Sub-pixel X offset in [-0.5, +0.5] */
    float y; /* Sub-pixel Y offset in [-0.5, +0.5] */
};

/* Computes radial-inverse Halton(2, 3) sub-pixel jitter sample in [-0.5, +0.5] */
HaltonJitterSample sample_halton_2_3_table(uint32_t frame_index,
                                           uint32_t phase_count = 32u) noexcept;

/* Computes recommended temporal jitter phase count for an upscale factor: ceil(8 * scale^2) */
uint32_t recommended_halton_phase_count(uint32_t internal_width,
                                        uint32_t output_width) noexcept;

/* Converts MetalFX pixel-space jitter into PS4/Vulkan NDC projection matrix shear offsets */
void compute_projection_jitter_ndc(float    jitter_pixel_x,
                                   float    jitter_pixel_y,
                                   uint32_t internal_width,
                                   uint32_t internal_height,
                                   float   *out_ndc_x,
                                   float   *out_ndc_y) noexcept;

class MetalFXTemporalUpscaler {
public:
    MetalFXTemporalUpscaler() noexcept;
    ~MetalFXTemporalUpscaler();

    MetalFXTemporalUpscaler(const MetalFXTemporalUpscaler &)            = delete;
    MetalFXTemporalUpscaler &operator=(const MetalFXTemporalUpscaler &) = delete;

    bool configure(id<MTLDevice> device, const bbios_gpu_config_t &cfg);
    bool resizeOutput(uint32_t output_width, uint32_t output_height);
    void notifyCameraCut() noexcept;
    void getJitterForFrame(uint32_t frame_index, float *out_x, float *out_y) const noexcept;
    int  encodeToCommandBuffer(const bbios_metalfx_frame_desc_t &frame_desc);
    bool isHardwareUpscalerActive() const noexcept;
    void shutdown() noexcept;

private:
    bool rebuildScalerLocked();

    id<MTLDevice> device_             = nil;
#if BBIOS_METALFX_AVAILABLE
    id<MTLFXTemporalScaler> scaler_   = nil;
#endif
    uint32_t input_width_             = 0u;
    uint32_t input_height_            = 0u;
    uint32_t output_width_            = 0u;
    uint32_t output_height_           = 0u;
    uint32_t jitter_phase_count_      = 32u;
    uint32_t frame_cursor_            = 0u;
    bool     enabled_                 = false;
    bool     pending_history_reset_   = true;
};

} // namespace bbios::gpu

#endif /* BBIOS_METALFX_UPSCALER_H */
