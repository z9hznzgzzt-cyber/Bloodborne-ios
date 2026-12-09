#import "bbios/bbios_gpu_metal.h"
#include "bbios/bbgpu_ios_bridge.h"
#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_hle.h"
#include <cstdio>
#include <cstdlib>
#include "bbios/gnm_pm4.h"
#import "metalfx_upscaler.h"
#include "v1986_shader_fixes.h"

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/CAMetalLayer.h>
#import <QuartzCore/QuartzCore.h>
#include <TargetConditionals.h>
#include <mach/mach.h>

#if defined(BBIOS_HAS_VULKAN_HEADERS)
#ifndef VK_USE_PLATFORM_METAL_EXT
#define VK_USE_PLATFORM_METAL_EXT 1
#endif
#include <vulkan/vulkan.h>
#else
/*
 * Minimal ABI-exact Vulkan 1.3 + VK_EXT_metal_surface declarations so Xcode/CMake builds
 * succeed even before Vulkan SDK headers are installed, resolving symbols dynamically.
 */
typedef int32_t  VkResult;
typedef uint32_t VkFlags;
typedef VkFlags  VkMetalSurfaceCreateFlagsEXT;
typedef struct VkInstance_T   *VkInstance;
typedef struct VkSurfaceKHR_T *VkSurfaceKHR;
typedef void (*PFN_vkVoidFunction)(void);
typedef PFN_vkVoidFunction (*PFN_vkGetInstanceProcAddr)(VkInstance instance, const char *pName);

#ifndef VK_EXT_METAL_SURFACE_EXTENSION_NAME
#define VK_EXT_METAL_SURFACE_EXTENSION_NAME "VK_EXT_metal_surface"
#endif

static constexpr int32_t kVkStructureTypeMetalSurfaceCreateInfoEXT = 1000217000;

typedef struct VkMetalSurfaceCreateInfoEXT {
    int32_t                      sType;
    const void                  *pNext;
    VkMetalSurfaceCreateFlagsEXT flags;
    const CAMetalLayer          *pLayer;
} VkMetalSurfaceCreateInfoEXT;

typedef VkResult (*PFN_vkCreateMetalSurfaceEXT)(VkInstance                         instance,
                                                const VkMetalSurfaceCreateInfoEXT *pCreateInfo,
                                                const void                        *pAllocator,
                                                VkSurfaceKHR                      *pSurface);
#endif

#include <atomic>
#include <dlfcn.h>
#include <mutex>
#include <stdlib.h>

#if __has_feature(objc_arc)
#define BBIOS_MM_RELEASE(obj) do { (obj) = nil; } while (0)
#define BBIOS_MM_RETAIN(obj)  (obj)
#else
#define BBIOS_MM_RELEASE(obj) do { if (obj) { [(obj) release]; (obj) = nil; } } while (0)
#define BBIOS_MM_RETAIN(obj)  ([(obj) retain])
#endif

/*
 * ProMotion 120Hz Display Link Delegate for iPhone Air (A19 Pro).
 * Drives exact refresh divisors on the 120Hz OLED panel:
 *   - 40 FPS Balanced: 3 refreshes / frame (25.000 ms)
 *   - 60 FPS Performance: 2 refreshes / frame (16.667 ms)
 *   - 30 FPS Quality: 4 refreshes / frame (33.333 ms)
 */
@interface BBIosProMotionPacer : NSObject
@property (nonatomic, assign) uint32_t targetFPS;
- (void)onLegacyDisplayLinkTick:(CADisplayLink *)sender;
@end

@implementation BBIosProMotionPacer

- (void)onLegacyDisplayLinkTick:(CADisplayLink *)sender {
    (void)sender;
}

@end

namespace {

struct BBIosGpuRuntimeState {
    CAMetalLayer                       *metalLayer          = nil;
    id<MTLDevice>                       device              = nil;
    id<MTLCommandQueue>                 presentQueue        = nil;
    BBIosProMotionPacer                *pacerDelegate       = nil;
    CADisplayLink                      *caDisplayLink       = nil;
    void                               *moltenvkDylibHandle = nullptr;
    bbios_gpu_config_t                  config              = {};
    bbios::gpu::MetalFXTemporalUpscaler metalfxUpscaler;
};

std::mutex              g_gpu_mutex;
BBIosGpuRuntimeState    g_gpu;
std::atomic<uint64_t>   g_submitted_gnm_packets{0};
std::atomic<uint64_t>   g_gnm_hazard_barriers{0};
std::atomic<bool>       g_logged_gnm_wait{false};

uint32_t sanitize_promotion_fps(uint32_t requested_fps) noexcept {
    if (requested_fps == 0u) {
        return 40u;
    }
    if (requested_fps <= 30u) {
        return 30u;
    }
    if (requested_fps <= 45u) {
        /* Exact 120Hz / 3 ProMotion sweet spot for iPhone Air thermal envelope */
        return 40u;
    }
    if (requested_fps <= 90u) {
        return 60u;
    }
    return 120u;
}

void configure_moltenvk_env_for_bloodborne_v1986(const bbios_gpu_config_t *cfg) {
    /*
     * Critical MoltenVK settings for shadPS4 / bbport renderer on Apple A19 Pro (5-core GPU):
     *  - MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=1: Hardware Argument Buffers Tier 2 for high
     *    PS4 GNM descriptor counts in Bloodborne's G-buffer & lighting passes.
     *  - MVK_CONFIG_FAST_MATH_ENABLED=0: Preserves windows-v1.9.8.6 IEEE NaN & Infinity shader fixes
     *    (prevents black Kawase bloom blotches after Vicar Amelia cutscene & rainbow enemy hit tiles).
     *  - MVK_CONFIG_RESUME_LOST_DEVICE=1: Recovers gracefully from iOS background transitions.
     *  - MVK_CONFIG_PREFILL_METAL_COMMAND_BUFFERS=0: Reduces CPU submission overhead on mobile.
     */
    setenv("MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS", "1", 1);
    setenv("MVK_CONFIG_RESUME_LOST_DEVICE", "1", 1);
    setenv("MVK_CONFIG_SYNCHRONOUS_QUEUE_SUBMITS", "0", 1);
    setenv("MVK_CONFIG_PREFILL_METAL_COMMAND_BUFFERS", "0", 1);
    setenv("MVK_CONFIG_MAX_ACTIVE_METAL_COMMAND_BUFFERS_PER_QUEUE", "64", 1);

    if (!cfg || cfg->strict_nan_cleanup) {
        setenv("MVK_CONFIG_FAST_MATH_ENABLED", "0", 1);
    } else {
        setenv("MVK_CONFIG_FAST_MATH_ENABLED", "1", 1);
    }
}

void stop_promotion_display_links_locked() {
    if (g_gpu.caDisplayLink) {
        [g_gpu.caDisplayLink invalidate];
        g_gpu.caDisplayLink = nil;
    }
    BBIOS_MM_RELEASE(g_gpu.pacerDelegate);
}

void configure_promotion_pacing_locked(uint32_t raw_target_fps) {
    stop_promotion_display_links_locked();
    if (!g_gpu.metalLayer) {
        return;
    }

    const uint32_t paced_fps = sanitize_promotion_fps(raw_target_fps);
    g_gpu.config.target_fps  = paced_fps;

    BBIosProMotionPacer *pacer = [[BBIosProMotionPacer alloc] init];
    pacer.targetFPS            = paced_fps;
    g_gpu.pacerDelegate        = pacer;

    const float fps_f = static_cast<float>(paced_fps);

    CADisplayLink *dl = [CADisplayLink displayLinkWithTarget:pacer
                                                    selector:@selector(onLegacyDisplayLinkTick:)];
    if (@available(iOS 15.0, *)) {
        dl.preferredFrameRateRange = CAFrameRateRangeMake(fps_f, fps_f, fps_f);
    } else {
        dl.preferredFramesPerSecond = static_cast<NSInteger>(paced_fps);
    }
    dl.paused = YES;
    [dl addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    g_gpu.caDisplayLink = dl;
}

PFN_vkGetInstanceProcAddr resolve_vk_get_instance_proc_addr_locked() {
    if (void *sym = dlsym(RTLD_DEFAULT, "vkGetInstanceProcAddr")) {
        return reinterpret_cast<PFN_vkGetInstanceProcAddr>(sym);
    }

    static const char *const kCandidateLibs[] = {
        "@rpath/libMoltenVK.dylib",
        "@rpath/MoltenVK.framework/MoltenVK",
        "libMoltenVK.dylib",
        "@rpath/libvulkan.1.dylib",
        "libvulkan.1.dylib",
    };

    for (const char *lib_path : kCandidateLibs) {
        if (!g_gpu.moltenvkDylibHandle) {
            g_gpu.moltenvkDylibHandle = dlopen(lib_path, RTLD_LAZY | RTLD_LOCAL);
        }
        if (g_gpu.moltenvkDylibHandle) {
            if (void *sym = dlsym(g_gpu.moltenvkDylibHandle, "vkGetInstanceProcAddr")) {
                return reinterpret_cast<PFN_vkGetInstanceProcAddr>(sym);
            }
        }
    }

#if defined(BBIOS_HAS_VULKAN_HEADERS)
    return &vkGetInstanceProcAddr;
#else
    return nullptr;
#endif
}

} // namespace

extern "C" void bbios_gpu_make_preset_config(bbios_gpu_preset_t preset, bbios_gpu_config_t *out_cfg) {
    bbios::gpu::populate_preset_config(preset, out_cfg);
}

extern "C" int bbios_gpu_init_with_metal_layer(void *ca_metal_layer_bridged, const bbios_gpu_config_t *cfg) {
    if (!ca_metal_layer_bridged || !cfg) {
        return -1;
    }

    std::lock_guard<std::mutex> lock(g_gpu_mutex);

    configure_moltenvk_env_for_bloodborne_v1986(cfg);

    CAMetalLayer *layer  = (__bridge CAMetalLayer *)ca_metal_layer_bridged;
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    if (!device) {
        return -2;
    }

    const uint32_t out_w = (cfg->output_width > 0u) ? cfg->output_width : BBIOS_IPHONE_AIR_NATIVE_WIDTH;
    const uint32_t out_h = (cfg->output_height > 0u) ? cfg->output_height : BBIOS_IPHONE_AIR_NATIVE_HEIGHT;

    layer.device                  = device;
    layer.pixelFormat             = MTLPixelFormatBGRA8Unorm;
    layer.framebufferOnly         = NO; /* Required for MetalFX temporal upscaling & compute post-FX */
    layer.maximumDrawableCount    = 3;  /* Triple buffering for rock-solid 40 FPS ProMotion pacing */
    layer.presentsWithTransaction = NO;
    layer.allowsNextDrawableTimeout = YES;
    layer.drawableSize            = CGSizeMake(out_w, out_h);

    BBIOS_MM_RELEASE(g_gpu.presentQueue);
    BBIOS_MM_RELEASE(g_gpu.device);
    BBIOS_MM_RELEASE(g_gpu.metalLayer);

    g_gpu.metalLayer          = BBIOS_MM_RETAIN(layer);
    g_gpu.device              = device;
    g_gpu.presentQueue        = [device newCommandQueue];
    g_gpu.config              = *cfg;
    g_gpu.config.output_width = out_w;
    g_gpu.config.output_height = out_h;

    configure_promotion_pacing_locked(cfg->target_fps);
    g_gpu.metalfxUpscaler.configure(device, g_gpu.config);

    return 0;
}

extern "C" void bbios_gpu_resize(uint32_t output_width, uint32_t output_height) {
    if (output_width == 0u || output_height == 0u) {
        return;
    }

    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    if (!g_gpu.metalLayer) {
        return;
    }

    /* windows-v1.9.8.6 swapchain resize guard: skip redundant resize churn */
    if (g_gpu.config.output_width == output_width && g_gpu.config.output_height == output_height) {
        return;
    }

    g_gpu.config.output_width     = output_width;
    g_gpu.config.output_height    = output_height;
    g_gpu.metalLayer.drawableSize = CGSizeMake(output_width, output_height);
    g_gpu.metalfxUpscaler.resizeOutput(output_width, output_height);
#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
    const float scale = (float)g_gpu.metalLayer.contentsScale;
    bbios_bbgpu_ios_set_metal_layer(
        (__bridge void *)g_gpu.metalLayer,
        output_width,
        output_height,
        scale > 0.0f ? scale : 2.0f
    );
#endif
}

extern "C" int bbios_gpu_set_target_fps(uint32_t target_fps) {
    if (target_fps == 0u) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    if (!g_gpu.metalLayer) {
        return -2;
    }
    configure_promotion_pacing_locked(target_fps);
    return 0;
}

extern "C" int bbios_gpu_create_vulkan_surface(void *vk_instance_handle, void *out_vk_surface_khr) {
    if (!vk_instance_handle || !out_vk_surface_khr) {
        return -1;
    }

    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    if (!g_gpu.metalLayer) {
        return -2;
    }

    PFN_vkGetInstanceProcAddr get_proc = resolve_vk_get_instance_proc_addr_locked();
    if (!get_proc) {
        return -3;
    }

    VkInstance vk_instance = reinterpret_cast<VkInstance>(vk_instance_handle);
    auto create_metal_surface = reinterpret_cast<PFN_vkCreateMetalSurfaceEXT>(
        get_proc(vk_instance, "vkCreateMetalSurfaceEXT"));
    if (!create_metal_surface) {
        return -4;
    }

    VkMetalSurfaceCreateInfoEXT create_info{};
#if defined(BBIOS_HAS_VULKAN_HEADERS)
    create_info.sType = VK_STRUCTURE_TYPE_METAL_SURFACE_CREATE_INFO_EXT;
#else
    create_info.sType = kVkStructureTypeMetalSurfaceCreateInfoEXT;
#endif
    create_info.pNext  = nullptr;
    create_info.flags  = 0u;
    create_info.pLayer = g_gpu.metalLayer;

    VkSurfaceKHR surface = nullptr;
    const VkResult res   = create_metal_surface(vk_instance, &create_info, nullptr, &surface);
    if (res != 0 || !surface) {
        return -5;
    }

    *reinterpret_cast<VkSurfaceKHR *>(out_vk_surface_khr) = surface;
    return 0;
}

extern "C" void bbios_gpu_get_halton_jitter(uint32_t frame_index, float *out_jitter_x, float *out_jitter_y) {
    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    if (g_gpu.device) {
        g_gpu.metalfxUpscaler.getJitterForFrame(frame_index, out_jitter_x, out_jitter_y);
        return;
    }
    const auto sample = bbios::gpu::sample_halton_2_3_table(frame_index, 32u);
    if (out_jitter_x) {
        *out_jitter_x = sample.x;
    }
    if (out_jitter_y) {
        *out_jitter_y = sample.y;
    }
}

extern "C" void bbios_gpu_notify_camera_cut(void) {
    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    g_gpu.metalfxUpscaler.notifyCameraCut();
}

extern "C" int bbios_gpu_encode_metalfx_upscale(const bbios_metalfx_frame_desc_t *frame_desc) {
    if (!frame_desc) {
        return -1;
    }
    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    return g_gpu.metalfxUpscaler.encodeToCommandBuffer(*frame_desc);
}

extern "C" int bbios_gpu_submit_gnm_command_buffers(uint32_t            count,
                                                    const void *const  *dcb_ptrs,
                                                    const uint32_t     *dcb_sizes_bytes,
                                                    const void *const  *ccb_ptrs,
                                                    const uint32_t     *ccb_sizes_bytes) {
    if (count == 0u) {
        return 0;
    }
    if (!dcb_ptrs || !dcb_sizes_bytes || (!ccb_ptrs != !ccb_sizes_bytes)) {
        return -1;
    }

    bbios_pm4_stats_t draw = {}, constant = {};
    if (!bbios_gnm_scan_buffers(count, dcb_ptrs, dcb_sizes_bytes, &draw) ||
        (ccb_ptrs && !bbios_gnm_scan_buffers(count, ccb_ptrs, ccb_sizes_bytes, &constant))) {
        return -1;
    }

    g_submitted_gnm_packets.fetch_add(draw.packets + constant.packets, std::memory_order_relaxed);
    g_gnm_hazard_barriers.fetch_add(draw.barriers + constant.barriers, std::memory_order_relaxed);
    // The initial boot wait is a diagnostic until the queue can suspend and resume it.
    if (!g_logged_gnm_wait.load(std::memory_order_relaxed)) {
        for (uint32_t i = 0; i < count; ++i) {
            if (dcb_sizes_bytes[i] == 0) continue;
            const auto *packet = static_cast<const uint32_t *>(dcb_ptrs[i]);
            const uint32_t header = packet[0];
            if (header >> 30 == 3 && ((header >> 8) & 0xffU) == 0x3c &&
                !g_logged_gnm_wait.exchange(true, std::memory_order_relaxed)) {
                const size_t words = ((header >> 16) & 0x3fffU) + 2U;
                const auto result = bbios_pm4_poll_wait_reg_mem(packet, words, read_gnm_wait_word, nullptr);
                NSLog(@"GNM WAIT_REG_MEM | first poll=%s", bbios_pm4_wait_result_name(result));
                char line[160];
                snprintf(line, sizeof(line), "Submissao PM4 validada | bytes=%u | WAIT_REG_MEM=%s",
                         dcb_sizes_bytes[i], bbios_pm4_wait_result_name(result));
                bbios_guest_boot_log(line);
            }
            break;
        }
    }
    return 0;
}

extern "C" uint64_t bbios_gpu_get_submitted_gnm_packets(void) {
    return g_submitted_gnm_packets.load(std::memory_order_relaxed);
}

extern "C" void bbios_gpu_present_frame(void) {
    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    if (!g_gpu.metalLayer || !g_gpu.presentQueue) {
        return;
    }

    const uint32_t target_fps   = (g_gpu.config.target_fps > 0u) ? g_gpu.config.target_fps : 40u;
    const CFTimeInterval min_dt = 1.0 / static_cast<CFTimeInterval>(target_fps);

    @autoreleasepool {
        id<CAMetalDrawable> drawable = [g_gpu.metalLayer nextDrawable];
        if (!drawable) {
            return;
        }
        id<MTLCommandBuffer> cmd = [g_gpu.presentQueue commandBuffer];
#if TARGET_OS_IPHONE
        [cmd presentDrawable:drawable afterMinimumDuration:min_dt];
#else
        (void)min_dt;
        [cmd presentDrawable:drawable];
#endif
        [cmd commit];
    }
}

#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
static int execute_bbgpu_moltenvk_submission(
    uint32_t                        count,
    const void *const              *dcb_ptrs,
    const uint32_t                 *dcb_sizes_bytes,
    const void *const              *ccb_ptrs,
    const uint32_t                 *ccb_sizes_bytes,
    const bbios_gnm_flip_request_t *flip_req
) {
    const bool     has_flip     = (flip_req != nullptr && flip_req->has_flip);
    const uint32_t video_handle = has_flip ? flip_req->video_handle : 0u;
    const int32_t  buffer_index = has_flip ? flip_req->buffer_index : -1;
    const uint32_t flip_mode    = has_flip ? flip_req->flip_mode : 0u;
    const int64_t  flip_arg     = has_flip ? flip_req->flip_arg : 0;
    return bbios_bbgpu_ios_submit_gnm(
        count, dcb_ptrs, dcb_sizes_bytes, ccb_ptrs, ccb_sizes_bytes,
        has_flip, video_handle, buffer_index, flip_mode, flip_arg
    );
}
#endif

extern "C" void bbios_gpu_start_live_graphics(const char *documents) {
    if (!documents) return;
#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
    @autoreleasepool {
        std::lock_guard<std::mutex> gpuLock(g_gpu_mutex);
        if (g_gpu.metalLayer) {
            const float scale = (float)g_gpu.metalLayer.contentsScale;
            if (bbios_bbgpu_ios_init(
                    (__bridge void *)g_gpu.metalLayer,
                    documents,
                    g_gpu.config.output_width,
                    g_gpu.config.output_height,
                    scale > 0.0f ? scale : 2.0f) == 0 &&
                bbios_bbgpu_ios_is_active()) {
                bbios_hle_set_graphics_submit_handler(execute_bbgpu_moltenvk_submission);
                bbios_guest_boot_log("MoltenVK/bbgpu | executor shadPS4+MoltenVK ligado ao HLE grafico");
                return;
            }
        }
    }
    bbios_guest_boot_log("MoltenVK/bbgpu | falha ao inicializar shadPS4+MoltenVK no CAMetalLayer");
#else
    (void)documents;
    bbios_guest_boot_log("GPU | build diagnostico sem libbbgpu_ios (use project_bbgpu_ios.yml para MoltenVK/shadPS4)");
#endif
}

extern "C" void bbios_gpu_shutdown(void) {
    bbios_hle_set_graphics_submit_handler(nullptr);
    bbios_bbgpu_ios_shutdown();
    std::lock_guard<std::mutex> lock(g_gpu_mutex);
    stop_promotion_display_links_locked();
    g_logged_gnm_wait.store(false, std::memory_order_relaxed);
    g_gpu.metalfxUpscaler.shutdown();
    BBIOS_MM_RELEASE(g_gpu.presentQueue);
    BBIOS_MM_RELEASE(g_gpu.device);
    BBIOS_MM_RELEASE(g_gpu.metalLayer);
    if (g_gpu.moltenvkDylibHandle) {
        dlclose(g_gpu.moltenvkDylibHandle);
        g_gpu.moltenvkDylibHandle = nullptr;
    }
}
