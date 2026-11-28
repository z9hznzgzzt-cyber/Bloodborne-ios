#ifndef BBIOS_GPU_METAL_H
#define BBIOS_GPU_METAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Graphics Backend Bridge for iOS (CAMetalLayer + MoltenVK + MetalFX).
 *
 * Supermedo/bloodborne_pc (windows-v1.9.8.6) uses a Vulkan 1.3 renderer derived from
 * shadPS4 with critical Bloodborne fixes (NaN/Inf sanitization for Vicar Amelia cutscene,
 * command buffer rewrite hazard barriers, rainbow tile fixes) plus Windows DLSS/DXGI hooks.
 *
 * Target Hardware Profile: iPhone Air (Apple A19 Pro, 5-core GPU, 2736x1260 120Hz ProMotion OLED)
 *  - Windowing/DXGI is replaced by CAMetalLayer + VK_EXT_metal_surface (via MoltenVK).
 *  - NVIDIA DLSS / Streamline DLLs are replaced by Apple MetalFX Temporal Scaler
 *    (MTLFXTemporalScaler on iOS 17+ with Halton(2,3) jitter & camera-cut reset).
 *  - 40 FPS Balanced mode locks to an exact 3-refresh divisor on the 120Hz ProMotion display
 *    (25.0 ms frame budget) with triple buffering (maximumDrawableCount = 3) for sustained
 *    thermals inside the ultra-thin iPhone Air chassis.
 */

#define BBIOS_IPHONE_AIR_NATIVE_WIDTH   2736u
#define BBIOS_IPHONE_AIR_NATIVE_HEIGHT  1260u
#define BBIOS_IPHONE_AIR_PROMOTION_HZ   120u

typedef enum bbios_gpu_preset {
    /* 1482x684 -> 2736x1260 MetalFX (~1.85x), 40 FPS ProMotion (exact 120Hz / 3 divisor) */
    BBIOS_PRESET_AIR_BALANCED_40FPS    = 0,
    /* 1280x590 -> 2736x1260 MetalFX (~2.14x), 60 FPS ProMotion (120Hz / 2 divisor) */
    BBIOS_PRESET_AIR_PERFORMANCE_60FPS = 1,
    /* 1920x884 -> 2736x1260 MetalFX (~1.43x), 30 FPS ProMotion (120Hz / 4 divisor) */
    BBIOS_PRESET_AIR_QUALITY_30FPS     = 2,
    /* 1280x720 -> 1920x1080 pillarboxed 16:9 MetalFX, 30 FPS default (supports 30/60 FPS) */
    BBIOS_PRESET_CLASSIC_16_9_1080P    = 3
} bbios_gpu_preset_t;

/*
 * Core GPU configuration structure.
 * Field order is ABI-stable and directly bridged to Swift (`BloodborneApp.swift`).
 */
typedef struct bbios_gpu_config {
    uint32_t internal_width;      /* e.g. 1482 (Air 40FPS) or 1280 (720p classic) */
    uint32_t internal_height;     /* e.g. 684  (Air 40FPS) or 720  */
    uint32_t output_width;        /* e.g. 2736 (iPhone Air native) or 1920 */
    uint32_t output_height;       /* e.g. 1260 (iPhone Air native) or 1080 */
    uint32_t target_fps;          /* 30, 40 (120Hz ProMotion / 3), or 60 */
    bool     enable_metalfx;      /* Replaces Windows DLSS/Streamline upscaler */
    bool     strict_nan_cleanup;  /* Preserves windows-v1.9.8.6 GCN NaN/Inf shader fix */
} bbios_gpu_config_t;

/*
 * Per-frame descriptor for encoding an MTLFXTemporalScaler pass from MoltenVK / Metal.
 */
typedef struct bbios_metalfx_frame_desc {
    void *mtl_command_buffer;     /* Bridged id<MTLCommandBuffer> */
    void *color_texture;          /* Bridged id<MTLTexture> (internal resolution) */
    void *depth_texture;          /* Bridged id<MTLTexture> (Depth32Float, reversed-Z) */
    void *motion_texture;         /* Bridged id<MTLTexture> (RG16Float velocity) */
    void *output_texture;         /* Bridged id<MTLTexture> (output resolution) */
    float jitter_offset_x;        /* Sub-pixel Halton(2) jitter in [-0.5, +0.5] */
    float jitter_offset_y;        /* Sub-pixel Halton(3) jitter in [-0.5, +0.5] */
    float motion_vector_scale_x;  /* Velocity X scale (0.0f = auto internal_width) */
    float motion_vector_scale_y;  /* Velocity Y scale (0.0f = auto internal_height) */
    bool  reset_history;          /* True on camera cuts / Hunter's Dream warp */
    bool  depth_reversed;         /* True for PS4 Orbis GNM reversed-Z [1.0 .. 0.0] */
} bbios_metalfx_frame_desc_t;

/* Backward-compatible lifecycle & presentation entry points */
int  bbios_gpu_init_with_metal_layer(void *ca_metal_layer_bridged, const bbios_gpu_config_t *cfg);
void bbios_gpu_resize(uint32_t output_width, uint32_t output_height);
void bbios_gpu_present_frame(void);
void bbios_gpu_shutdown(void);

/* iPhone Air A19 Pro preset builder & Vulkan VK_EXT_metal_surface bridge */
void bbios_gpu_make_preset_config(bbios_gpu_preset_t preset, bbios_gpu_config_t *out_cfg);
int  bbios_gpu_create_vulkan_surface(void *vk_instance_handle, void *out_vk_surface_khr);

/* ProMotion frame pacing, MetalFX temporal upscaling & GNM command submission hooks */
int      bbios_gpu_set_target_fps(uint32_t target_fps);
void     bbios_gpu_get_halton_jitter(uint32_t frame_index, float *out_jitter_x, float *out_jitter_y);
void     bbios_gpu_notify_camera_cut(void);
int      bbios_gpu_encode_metalfx_upscale(const bbios_metalfx_frame_desc_t *frame_desc);
int      bbios_gpu_submit_gnm_command_buffers(uint32_t count,
                                              const void *const *dcb_ptrs,
                                              const uint32_t *dcb_sizes_bytes,
                                              const void *const *ccb_ptrs,
                                              const uint32_t *ccb_sizes_bytes);
uint64_t bbios_gpu_get_submitted_gnm_packets(void);
void     bbios_gpu_start_live_graphics(const char *documents);

/* Cross-platform windows-v1.9.8.6 GCN IEEE NaN/Inf sanitization hooks */
float bbios_gpu_clamp_nan_zero_f32(float value);
void  bbios_gpu_sanitize_gcn_rcp_rsq(float value, float *out_rcp, float *out_rsq);

#ifdef __cplusplus
}
#endif

#endif /* BBIOS_GPU_METAL_H */
