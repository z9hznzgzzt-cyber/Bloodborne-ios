#import "bbios/bbios_gpu_metal.h"
#include "bbios/bbgpu_ios_bridge.h"
#include "bbios/bbios_guest_boot.h"
#include "bbios/bbios_hle.h"
#include "bbios/bbios_live_compute_metal.h"
#include <cstdio>
#include <cstdlib>
#include "bbios/gnm_pm4.h"
#include "bbios/gnm_compute_queue.h"
#include "bbios/gnm_gfx_draw.h"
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

std::mutex                 g_gfx_mutex;
NSString                  *g_gfx_documents_dir = nil;
id<MTLDevice>              g_gfx_device = nil;
id<MTLCommandQueue>        g_gfx_queue = nil;
id<MTLRenderPipelineState> g_gfx_fs_pipeline = nil;
id<MTLRenderPipelineState> g_gfx_present_pipeline = nil;
id<MTLSamplerState>        g_gfx_sampler = nil;
id<MTLBuffer>              g_gfx_index_buf = nil;
id<MTLTexture>             g_gfx_scene_tex = nil;
id<MTLTexture>             g_gfx_lut_tex = nil;
id<MTLTexture>             g_gfx_target_tex = nil;
id<MTLBuffer>              g_gfx_readback_buf = nil;
uint32_t                   g_gfx_tex_w = 0U;
uint32_t                   g_gfx_tex_h = 0U;
uint32_t                   g_gfx_lut_w = 0U;
bbios_pm4_gfx_state_t      g_gfx_state = {};
bbios_pm4_compute_state_t  g_gfx_cs_state = {};
bool                       g_gfx_state_init = false;
bool                       g_gfx_wait_ready_logged = false;
bool                       g_gfx_presented_logged = false;
uint32_t                   g_gfx_completed_draws = 0U;
struct NonFsDrawSig { uint32_t vs, ps; uint64_t cb; uint32_t info; };
NonFsDrawSig               g_gfx_logged_non_fs[32] = {};
unsigned                   g_gfx_logged_non_fs_count = 0U;
bool                       g_gfx_logged_unhandled_op[256] = {};
uint64_t                   g_gfx_last_frame_hash = 0ULL;
bool                       g_gfx_last_frame_valid = false;
uint32_t                   g_gfx_last_out_nonzero = 0U;
uint32_t                   g_gfx_last_varied_px = 0U;
uint8_t                    g_gfx_last_bgra0[4] = {};

static uint64_t fnv1a_hash_u64(const void *data, size_t bytes, uint64_t seed) {
    const uint64_t *w = static_cast<const uint64_t *>(data);
    size_t nwords = bytes / 8U;
    uint64_t h = seed;
    for (size_t i = 0U; i < nwords; ++i) {
        h ^= w[i];
        h *= 1099511628211ULL;
    }
    const uint8_t *tail = static_cast<const uint8_t *>(data) + nwords * 8U;
    for (size_t i = nwords * 8U; i < bytes; ++i) {
        h ^= tail[i - nwords * 8U];
        h *= 1099511628211ULL;
    }
    return h;
}

bool read_gnm_wait_word(void *, bool memory, uint64_t address, uint32_t *value) {
    if (!memory || !address) return false;
    vm_size_t bytes_read = 0;
    return vm_read_overwrite(mach_task_self(), static_cast<vm_address_t>(address),
                             sizeof(*value), reinterpret_cast<vm_address_t>(value),
                             &bytes_read) == KERN_SUCCESS && bytes_read == sizeof(*value);
}

bool read_gfx_guest_mem(void *, uint64_t address, void *dst, size_t bytes) {
    if (!address || !dst || bytes == 0U || address > UINT64_MAX - bytes) return false;
    vm_size_t copied = 0;
    return vm_read_overwrite(mach_task_self(), static_cast<vm_address_t>(address),
                             bytes, reinterpret_cast<vm_address_t>(dst), &copied) == KERN_SUCCESS &&
           copied == bytes;
}

bool ensure_gfx_metal_locked() {
    if (!g_gfx_device) {
        g_gfx_device = MTLCreateSystemDefaultDevice();
        if (g_gfx_device) g_gfx_queue = [g_gfx_device newCommandQueue];
    }
    if (!g_gfx_device || !g_gfx_queue) return false;

    if (!g_gfx_sampler) {
        MTLSamplerDescriptor *sd = [[MTLSamplerDescriptor alloc] init];
        sd.sAddressMode = MTLSamplerAddressModeClampToEdge;
        sd.tAddressMode = MTLSamplerAddressModeRepeat;
        sd.minFilter = MTLSamplerMinMagFilterLinear;
        sd.magFilter = MTLSamplerMinMagFilterLinear;
        g_gfx_sampler = [g_gfx_device newSamplerStateWithDescriptor:sd];
        BBIOS_MM_RELEASE(sd);
    }
    if (!g_gfx_index_buf) {
        const uint16_t indices[6] = {0U, 1U, 2U, 2U, 1U, 3U};
        g_gfx_index_buf = [g_gfx_device newBufferWithBytes:indices length:sizeof(indices)
                                                   options:MTLResourceStorageModeShared];
    }
    if (!g_gfx_present_pipeline) {
        NSString *presentSrc =
            @"#include <metal_stdlib>\n"
             "using namespace metal;\n"
             "struct VOut { float4 pos [[position]]; float2 uv; };\n"
             "vertex VOut bbios_present_vs(uint vid [[vertex_id]]) {\n"
             "  const float2 p[4] = { float2(-1,-1), float2(1,-1), float2(-1,1), float2(1,1) };\n"
             "  const float2 u[4] = { float2(0,1), float2(1,1), float2(0,0), float2(1,0) };\n"
             "  VOut o; o.pos = float4(p[vid], 0.0, 1.0); o.uv = u[vid]; return o;\n"
             "}\n"
             "fragment float4 bbios_present_fs(VOut in [[stage_in]], texture2d<float> tex [[texture(0)]], sampler smp [[sampler(0)]]) {\n"
             "  return tex.sample(smp, in.uv);\n"
             "}\n";
        NSError *err = nil;
        id<MTLLibrary> lib = [g_gfx_device newLibraryWithSource:presentSrc options:nil error:&err];
        id<MTLFunction> vs = [lib newFunctionWithName:@"bbios_present_vs"];
        id<MTLFunction> fs = [lib newFunctionWithName:@"bbios_present_fs"];
        MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
        pd.vertexFunction = vs;
        pd.fragmentFunction = fs;
        pd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
        if (vs && fs) {
            g_gfx_present_pipeline = [g_gfx_device newRenderPipelineStateWithDescriptor:pd error:&err];
        }
        BBIOS_MM_RELEASE(pd);
        BBIOS_MM_RELEASE(fs);
        BBIOS_MM_RELEASE(vs);
        BBIOS_MM_RELEASE(lib);
    }
    return g_gfx_sampler && g_gfx_index_buf;
}

id<MTLRenderPipelineState> ensure_fullscreen_pipeline_locked(uint32_t vs_hash, uint32_t ps_hash) {
    if (g_gfx_fs_pipeline) return g_gfx_fs_pipeline;
    if (!g_gfx_documents_dir) return nil;

    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *gfxDir = [g_gfx_documents_dir stringByAppendingPathComponent:@"DiagnosticoMetal/Graphics"];
    NSString *vsPath = [gfxDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%08x_0.metal", vs_hash]];
    NSString *psPath = [gfxDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%08x_0.metal", ps_hash]];
    if (![fm fileExistsAtPath:vsPath]) {
        vsPath = [g_gfx_documents_dir stringByAppendingPathComponent:@"DiagnosticoMetal/vertex.metal"];
    }
    if (![fm fileExistsAtPath:psPath]) {
        psPath = [g_gfx_documents_dir stringByAppendingPathComponent:@"DiagnosticoMetal/pixel.metal"];
    }
    NSError *err = nil;
    NSString *vsSrc = [NSString stringWithContentsOfFile:vsPath encoding:NSUTF8StringEncoding error:&err];
    NSString *psSrc = [NSString stringWithContentsOfFile:psPath encoding:NSUTF8StringEncoding error:&err];
    if (!vsSrc || !psSrc) {
        char msg[180];
        snprintf(msg, sizeof(msg), "Metal GFX | shader ausente em DiagnosticoMetal | VS=%08x PS=%08x", vs_hash, ps_hash);
        bbios_guest_boot_log(msg);
        return nil;
    }
    id<MTLLibrary> vsLib = [g_gfx_device newLibraryWithSource:vsSrc options:nil error:&err];
    id<MTLLibrary> psLib = [g_gfx_device newLibraryWithSource:psSrc options:nil error:&err];
    id<MTLFunction> vsFn = [vsLib newFunctionWithName:@"main0"];
    id<MTLFunction> psFn = [psLib newFunctionWithName:@"main0"];
    MTLRenderPipelineDescriptor *pd = [[MTLRenderPipelineDescriptor alloc] init];
    pd.vertexFunction = vsFn;
    pd.fragmentFunction = psFn;
    pd.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    if (vsFn && psFn) {
        g_gfx_fs_pipeline = [g_gfx_device newRenderPipelineStateWithDescriptor:pd error:&err];
    }
    if (!g_gfx_fs_pipeline) {
        bbios_guest_boot_log(err ? err.localizedDescription.UTF8String : "Metal GFX | falha ao compilar pipeline");
    }
    BBIOS_MM_RELEASE(pd);
    BBIOS_MM_RELEASE(psFn);
    BBIOS_MM_RELEASE(vsFn);
    BBIOS_MM_RELEASE(psLib);
    BBIOS_MM_RELEASE(vsLib);
    return g_gfx_fs_pipeline;
}

bool ensure_gfx_textures_locked(uint32_t width, uint32_t height, uint32_t lut_width) {
    if (g_gfx_scene_tex && g_gfx_lut_tex && g_gfx_target_tex && g_gfx_readback_buf &&
        g_gfx_tex_w == width && g_gfx_tex_h == height && g_gfx_lut_w == lut_width) {
        return true;
    }
    BBIOS_MM_RELEASE(g_gfx_scene_tex);
    BBIOS_MM_RELEASE(g_gfx_lut_tex);
    BBIOS_MM_RELEASE(g_gfx_target_tex);
    BBIOS_MM_RELEASE(g_gfx_readback_buf);

    MTLTextureDescriptor *sd = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                  width:width height:height mipmapped:NO];
    sd.storageMode = MTLStorageModeShared;
    sd.usage = MTLTextureUsageShaderRead;
    g_gfx_scene_tex = [g_gfx_device newTextureWithDescriptor:sd];

    MTLTextureDescriptor *ld = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatR32Float
                                                                                  width:lut_width height:1 mipmapped:NO];
    ld.textureType = MTLTextureType2DArray;
    ld.arrayLength = 3;
    ld.storageMode = MTLStorageModeShared;
    ld.usage = MTLTextureUsageShaderRead;
    g_gfx_lut_tex = [g_gfx_device newTextureWithDescriptor:ld];

    MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGRA8Unorm
                                                                                  width:width height:height mipmapped:NO];
    td.storageMode = MTLStorageModePrivate;
    td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
    g_gfx_target_tex = [g_gfx_device newTextureWithDescriptor:td];

    g_gfx_readback_buf = [g_gfx_device newBufferWithLength:static_cast<NSUInteger>(width) * height * 4U
                                                   options:MTLResourceStorageModeShared];
    if (g_gfx_scene_tex && g_gfx_lut_tex && g_gfx_target_tex && g_gfx_readback_buf) {
        g_gfx_tex_w = width;
        g_gfx_tex_h = height;
        g_gfx_lut_w = lut_width;
        return true;
    }
    return false;
}

void present_target_on_metal_layer(id<MTLTexture> targetTex, uint32_t width, uint32_t height) {
    CAMetalLayer *layer = nil;
    id<MTLCommandQueue> presentQ = nil;
    {
        std::lock_guard<std::mutex> lock(g_gpu_mutex);
        layer = g_gpu.metalLayer;
        presentQ = g_gpu.presentQueue;
    }
    if (!layer || !g_gfx_present_pipeline || !targetTex) {
        if (g_gfx_completed_draws == 1U) {
            char msg[140];
            snprintf(msg, sizeof(msg), "Metal GFX | layer=%d pipe=%d tex=%d",
                     layer ? 1 : 0, g_gfx_present_pipeline ? 1 : 0, targetTex ? 1 : 0);
            bbios_guest_boot_log(msg);
        }
        return;
    }

    @autoreleasepool {
        @try {
            id<CAMetalDrawable> drawable = [layer nextDrawable];
            if (!drawable) {
                if (g_gfx_completed_draws == 1U) bbios_guest_boot_log("Metal GFX | nextDrawable retornou nil");
                return;
            }
            id<MTLCommandQueue> q = presentQ ? presentQ : g_gfx_queue;
            id<MTLCommandBuffer> cmd = [q commandBuffer];
            if (!cmd) return;

            if (drawable.texture.width == width && drawable.texture.height == height) {
                id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
                if (blit) {
                    [blit copyFromTexture:targetTex sourceSlice:0 sourceLevel:0
                             sourceOrigin:MTLOriginMake(0, 0, 0)
                               sourceSize:MTLSizeMake(width, height, 1)
                                toTexture:drawable.texture destinationSlice:0 destinationLevel:0
                        destinationOrigin:MTLOriginMake(0, 0, 0)];
                    [blit endEncoding];
                }
            } else {
                MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
                rp.colorAttachments[0].texture = drawable.texture;
                rp.colorAttachments[0].loadAction = MTLLoadActionClear;
                rp.colorAttachments[0].storeAction = MTLStoreActionStore;
                rp.colorAttachments[0].clearColor = MTLClearColorMake(0.0, 0.0, 0.0, 1.0);
                id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rp];
                if (enc) {
                    [enc setRenderPipelineState:g_gfx_present_pipeline];
                    [enc setFragmentTexture:targetTex atIndex:0];
                    [enc setFragmentSamplerState:g_gfx_sampler atIndex:0];
                    [enc drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];
                    [enc endEncoding];
                }
            }

            if (!g_gfx_presented_logged) {
                [drawable addPresentedHandler:^(id<MTLDrawable> presented) {
                    if (!g_gfx_presented_logged) {
                        g_gfx_presented_logged = true;
                        char line[160];
                        snprintf(line, sizeof(line), "Metal GFX | quadro apresentado | presentedTime=%.3f",
                                 presented.presentedTime);
                        bbios_guest_boot_log(line);
                    }
                }];
            }
            [cmd presentDrawable:drawable];
            [cmd commit];
            [cmd waitUntilScheduled];
        } @catch (NSException *ex) {
            static bool logged_ex = false;
            if (!logged_ex) {
                logged_ex = true;
                char err_msg[240];
                snprintf(err_msg, sizeof(err_msg), "Metal GFX | excecao na apresentacao: %s | %s",
                         ex.name ? ex.name.UTF8String : "?",
                         ex.reason ? ex.reason.UTF8String : "?");
                bbios_guest_boot_log(err_msg);
            }
        }
    }
}

bool execute_live_fullscreen_draw_metal(
    const bbios_gfx_fullscreen_draw_t *draw,
    const bbios_gnm_flip_request_t    *flip_req
) {
    @autoreleasepool {
        if (!ensure_gfx_metal_locked()) return false;
        id<MTLRenderPipelineState> pipe = ensure_fullscreen_pipeline_locked(draw->vs_hash, draw->ps_hash);
        if (!pipe) return false;
        if (!ensure_gfx_textures_locked(draw->width, draw->height, draw->lut_width)) return false;

        size_t scene_tiled_bytes = bbios_rgba8_2d_tiled_byte_size(
            draw->scene_pitch, draw->scene_padded_height, draw->scene_tile_mode
        );
        size_t lut_tiled_bytes = static_cast<size_t>(draw->lut_pitch) * 8U * 3U * 4U;
        size_t linear_img_bytes = static_cast<size_t>(draw->width) * draw->height * 4U;
        size_t linear_lut_bytes = static_cast<size_t>(draw->lut_width) * 3U * 4U;
        size_t target_tiled_bytes = bbios_rgba8_2d_tiled_byte_size(
            draw->target_pitch, draw->target_padded_height, draw->target_tile_mode
        );
        if (!scene_tiled_bytes || !target_tiled_bytes) return false;

        uint8_t *scene_tiled  = static_cast<uint8_t *>(malloc(scene_tiled_bytes));
        uint8_t *lut_tiled    = static_cast<uint8_t *>(malloc(lut_tiled_bytes));
        uint8_t *scene_linear = static_cast<uint8_t *>(malloc(linear_img_bytes));
        uint8_t *lut_linear   = static_cast<uint8_t *>(malloc(linear_lut_bytes));
        uint8_t *target_tiled = static_cast<uint8_t *>(malloc(target_tiled_bytes));
        bool ok = false;

        if (scene_tiled && lut_tiled && scene_linear && lut_linear && target_tiled &&
            read_gfx_guest_mem(nullptr, draw->scene_address, scene_tiled, scene_tiled_bytes) &&
            read_gfx_guest_mem(nullptr, draw->lut_address, lut_tiled, lut_tiled_bytes)) {
            uint64_t frame_hash = 14695981039346656037ULL;
            frame_hash = fnv1a_hash_u64(scene_tiled, scene_tiled_bytes, frame_hash);
            frame_hash = fnv1a_hash_u64(lut_tiled, lut_tiled_bytes, frame_hash);
            frame_hash = fnv1a_hash_u64(draw->push_constants, sizeof(draw->push_constants), frame_hash);
            frame_hash ^= (static_cast<uint64_t>(draw->width) << 32) | draw->height;
            frame_hash *= 1099511628211ULL;

            if (g_gfx_last_frame_valid && g_gfx_completed_draws >= 3U && frame_hash == g_gfx_last_frame_hash) {
                ++g_gfx_completed_draws;
                if ((g_gfx_completed_draws % 60U) == 0U) {
                    char line[260];
                    int32_t vo_idx = (flip_req && flip_req->has_flip) ? flip_req->buffer_index : -1;
                    int64_t vo_arg = (flip_req && flip_req->has_flip) ? flip_req->flip_arg : -1;
                    snprintf(line, sizeof(line),
                             "Metal GFX | draw #%u | flip_buf=%d | flip_arg=0x%llx | out_nonzero=%u | varied_px=%u | bgra0=%u,%u,%u,%u (cached)",
                             g_gfx_completed_draws, vo_idx, static_cast<unsigned long long>(vo_arg),
                             g_gfx_last_out_nonzero, g_gfx_last_varied_px,
                             g_gfx_last_bgra0[0], g_gfx_last_bgra0[1], g_gfx_last_bgra0[2], g_gfx_last_bgra0[3]);
                    bbios_guest_boot_log(line);
                }
                if ((g_gfx_completed_draws % 15U) == 0U) {
                    present_target_on_metal_layer(g_gfx_target_tex, draw->width, draw->height);
                }
                ok = true;
            } else if (bbios_detile_rgba8_2d(scene_tiled, scene_tiled_bytes, draw->width, draw->height,
                                             draw->scene_pitch, draw->scene_padded_height, draw->scene_tile_mode,
                                             !draw->scene_is_bgra, scene_linear) &&
                       bbios_detile_lut_r32_1d_array(lut_tiled, lut_tiled_bytes, draw->lut_width, draw->lut_pitch, lut_linear)) {

            const NSUInteger rowBytes = static_cast<NSUInteger>(draw->width) * 4U;
            [g_gfx_scene_tex replaceRegion:MTLRegionMake2D(0, 0, draw->width, draw->height)
                               mipmapLevel:0 withBytes:scene_linear bytesPerRow:rowBytes];
            const NSUInteger lutSliceBytes = static_cast<NSUInteger>(draw->lut_width) * 4U;
            for (NSUInteger slice = 0U; slice < 3U; ++slice) {
                [g_gfx_lut_tex replaceRegion:MTLRegionMake2D(0, 0, draw->lut_width, 1)
                                 mipmapLevel:0 slice:slice
                                   withBytes:lut_linear + slice * lutSliceBytes
                                 bytesPerRow:lutSliceBytes bytesPerImage:lutSliceBytes];
            }

            id<MTLCommandBuffer> cmd = [g_gfx_queue commandBuffer];
            MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
            rp.colorAttachments[0].texture = g_gfx_target_tex;
            rp.colorAttachments[0].loadAction = MTLLoadActionClear;
            rp.colorAttachments[0].storeAction = MTLStoreActionStore;
            rp.colorAttachments[0].clearColor = MTLClearColorMake(1.0, 0.0, 1.0, 1.0);
            id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:rp];
            if (enc) {
                uint32_t push[32];
                memcpy(push, draw->push_constants, sizeof(push));
                if (draw->vs_hash == 0x89CDA9E4U) {
                    float yoffset = 0.0f, yscale = 0.0f;
                    memcpy(&yoffset, &push[1], sizeof(float));
                    memcpy(&yscale, &push[3], sizeof(float));
                    float mtl_yoffset = 16384.0f - yoffset;
                    float mtl_yscale = -yscale;
                    memcpy(&push[1], &mtl_yoffset, sizeof(float));
                    memcpy(&push[3], &mtl_yscale, sizeof(float));
                }
                [enc setRenderPipelineState:pipe];
                [enc setViewport:MTLViewport{0.0, 0.0, 16384.0, 16384.0, 0.0, 1.0}];
                [enc setScissorRect:MTLScissorRect{0U, 0U, draw->width, draw->height}];
                [enc setVertexBytes:push length:sizeof(push) atIndex:0];
                [enc setFragmentBytes:push length:sizeof(push) atIndex:0];
                [enc setFragmentTexture:g_gfx_scene_tex atIndex:0];
                [enc setFragmentTexture:g_gfx_lut_tex atIndex:1];
                [enc setFragmentSamplerState:g_gfx_sampler atIndex:0];
                [enc drawIndexedPrimitives:MTLPrimitiveTypeTriangle indexCount:6U
                                 indexType:MTLIndexTypeUInt16 indexBuffer:g_gfx_index_buf indexBufferOffset:0U];
                [enc endEncoding];
            }
            id<MTLBlitCommandEncoder> blit = [cmd blitCommandEncoder];
            if (blit) {
                [blit copyFromTexture:g_gfx_target_tex sourceSlice:0 sourceLevel:0
                         sourceOrigin:MTLOriginMake(0, 0, 0)
                           sourceSize:MTLSizeMake(draw->width, draw->height, 1)
                             toBuffer:g_gfx_readback_buf destinationOffset:0
                   destinationBytesPerRow:rowBytes destinationBytesPerImage:linear_img_bytes];
                [blit endEncoding];
            }
            [cmd commit];
            [cmd waitUntilCompleted];

            if (cmd.status == MTLCommandBufferStatusCompleted) {
                const uint8_t *out_bgra = static_cast<const uint8_t *>(g_gfx_readback_buf.contents);
                /* out_bgra is already BGRA8; if target_is_bgra is true, swap_rb=false preserves BGRA8 */
                if (bbios_tile_rgba8_2d(out_bgra, draw->width, draw->height,
                                        draw->target_pitch, draw->target_padded_height,
                                        draw->target_tile_mode, !draw->target_is_bgra,
                                        target_tiled, target_tiled_bytes) &&
                    bbios_hle_gpu_write(draw->target_address, target_tiled, target_tiled_bytes)) {
                    uint32_t out_nonzero = 0U;
                    uint32_t varied_px = 0U;
                    for (size_t px = 0U; px < linear_img_bytes; px += 4U) {
                        if ((out_bgra[px] | out_bgra[px + 1U] | out_bgra[px + 2U]) != 0U) ++out_nonzero;
                        if (px > 0U && memcmp(out_bgra + px, out_bgra, 4U) != 0) ++varied_px;
                    }
                    ++g_gfx_completed_draws;
                    g_gfx_last_frame_hash = frame_hash;
                    g_gfx_last_frame_valid = true;
                    g_gfx_last_out_nonzero = out_nonzero;
                    g_gfx_last_varied_px = varied_px;
                    memcpy(g_gfx_last_bgra0, out_bgra, 4U);
                    if (g_gfx_completed_draws <= 3U || (g_gfx_completed_draws % 60U) == 0U || varied_px > 0U) {
                        char line[260];
                        int32_t vo_idx = (flip_req && flip_req->has_flip) ? flip_req->buffer_index : -1;
                        int64_t vo_arg = (flip_req && flip_req->has_flip) ? flip_req->flip_arg : -1;
                        snprintf(line, sizeof(line),
                                 "Metal GFX | draw #%u | flip_buf=%d | flip_arg=0x%llx | out_nonzero=%u | varied_px=%u | bgra0=%u,%u,%u,%u",
                                 g_gfx_completed_draws, vo_idx, static_cast<unsigned long long>(vo_arg),
                                 out_nonzero, varied_px, out_bgra[0], out_bgra[1], out_bgra[2], out_bgra[3]);
                        bbios_guest_boot_log(line);
                    }
                    present_target_on_metal_layer(g_gfx_target_tex, draw->width, draw->height);
                    if (g_gfx_completed_draws == 1U) {
                        bbios_guest_boot_log("Metal GFX | apresentacao enviada ao CAMetalLayer");
                    }
                    ok = true;
                }
            }
            }
        }

        free(target_tiled);
        free(lut_linear);
        free(scene_linear);
        free(lut_tiled);
        free(scene_tiled);
        return ok;
    }
}

int execute_gfx_pm4_words(
    const uint32_t                 *words,
    size_t                          count,
    unsigned                        depth,
    const bbios_gnm_flip_request_t *flip_req
) {
    for (size_t offset = 0U; offset < count;) {
        uint32_t header = words[offset];
        uint32_t type   = header >> 30;
        if (type == 2U) {
            ++offset;
            continue;
        }
        if (type != 3U) return -1;
        size_t length = ((header >> 16) & 0x3FFFU) + 2U;
        if (length > count - offset) return -1;
        uint32_t opcode = (header >> 8) & 0xFFU;

        switch (opcode) {
            case 0x10U: case 0x28U: case 0x31U: case 0x58U:
            case 0x68U: case 0x84U: case 0x86U:
                break;

            case 0x12U: case 0x26U: case 0x2AU: case 0x2FU:
            case 0x32U: case 0x69U: case 0x76U: case 0x79U:
                bbios_pm4_gfx_apply_register_packet(&g_gfx_state, opcode, words + offset, length);
                if (opcode == 0x76U) {
                    bbios_pm4_compute_set_registers(&g_gfx_cs_state, words + offset, length);
                }
                break;

            case 0x3CU: { /* WAIT_REG_MEM */
                bbios_pm4_wait_result_t wait = bbios_pm4_poll_wait_reg_mem(
                    words + offset, length, read_gnm_wait_word, nullptr
                );
                if (wait == BBIOS_PM4_WAIT_PENDING) return 0;
                if (wait != BBIOS_PM4_WAIT_READY) return -1;
                if (!g_gfx_wait_ready_logged) {
                    g_gfx_wait_ready_logged = true;
                    bbios_guest_boot_log("Metal GFX | WAIT_REG_MEM liberado");
                }
                break;
            }

            case 0x3FU: { /* INDIRECT_BUFFER */
                if (length == 4U && depth < 4U) {
                    uint64_t ib_addr  = ((static_cast<uint64_t>(words[offset + 2U] & 0xFFFFU)) << 32) |
                                        (words[offset + 1U] & ~3U);
                    uint32_t ib_words = words[offset + 3U] & 0xFFFFFU;
                    if (ib_addr && ib_words && ib_words <= 262144U) {
                        uint32_t *nested = static_cast<uint32_t *>(malloc(static_cast<size_t>(ib_words) * 4U));
                        if (!nested) return -1;
                        int rc = -1;
                        if (read_gfx_guest_mem(nullptr, ib_addr, nested, static_cast<size_t>(ib_words) * 4U)) {
                            rc = execute_gfx_pm4_words(nested, ib_words, depth + 1U, flip_req);
                        }
                        free(nested);
                        if (rc <= 0) return rc;
                    }
                }
                break;
            }

            case 0x15U: { /* DISPATCH_DIRECT on graphics ring */
                bbios_pm4_dispatch_t disp;
                if (bbios_pm4_compute_decode_dispatch(&g_gfx_cs_state, words + offset, length, &disp)) {
                    (void)bbios_gpu_metal_run_compute_dispatch(nullptr, &disp, &g_gfx_cs_state);
                }
                break;
            }

            case 0x50U: { /* DMA_DATA */
                if (length == 7U) {
                    uint32_t cmd_w   = words[offset + 1U];
                    uint32_t dst_sel = (cmd_w >> 20) & 0x3U;
                    uint32_t sas     = (cmd_w >> 26) & 0x1U;
                    uint32_t das     = (cmd_w >> 27) & 0x1U;
                    uint32_t src_sel = (cmd_w >> 29) & 0x3U;
                    uint64_t src_a   = (static_cast<uint64_t>(words[offset + 3U] & 0xFFFFU) << 32) | words[offset + 2U];
                    uint64_t dst_a   = (static_cast<uint64_t>(words[offset + 5U] & 0xFFFFU) << 32) | words[offset + 4U];
                    uint32_t nbytes  = words[offset + 6U] & 0x1FFFFFU;
                    if (dst_a != 0x3022CULL && das == 0U && (dst_sel == 0U || dst_sel == 3U) &&
                        nbytes > 0U && nbytes <= 32U * 1024U * 1024U) {
                        if (src_sel == 2U && (nbytes % 4U) == 0U) {
                            uint32_t *fill = static_cast<uint32_t *>(malloc(nbytes));
                            if (fill) {
                                uint32_t pat = words[offset + 2U];
                                for (uint32_t i = 0U; i < nbytes / 4U; ++i) fill[i] = pat;
                                (void)bbios_hle_gpu_write(dst_a, fill, nbytes);
                                free(fill);
                            }
                        } else if (sas == 0U && (src_sel == 0U || src_sel == 3U)) {
                            uint8_t *tmp = static_cast<uint8_t *>(malloc(nbytes));
                            if (tmp) {
                                if (read_gfx_guest_mem(nullptr, src_a, tmp, nbytes)) {
                                    (void)bbios_hle_gpu_write(dst_a, tmp, nbytes);
                                }
                                free(tmp);
                            }
                        }
                    }
                }
                break;
            }

            case 0x37U: { /* WRITE_DATA */
                if (length >= 5U) {
                    uint32_t dst_sel = (words[offset + 1U] >> 8) & 0xFU;
                    if (dst_sel == 2U || dst_sel == 5U) {
                        uint64_t dst = (static_cast<uint64_t>(words[offset + 3U] & 0xFFFFU) << 32) |
                                       (words[offset + 2U] & ~3U);
                        size_t dwords = length - 4U;
                        if (dst && dwords == 1U) (void)bbios_hle_gpu_signal(dst, words[offset + 4U], 4U);
                        else if (dst && dwords == 2U) {
                            uint64_t v64 = (static_cast<uint64_t>(words[offset + 5U]) << 32) | words[offset + 4U];
                            (void)bbios_hle_gpu_signal(dst, v64, 8U);
                        } else if (dst && dwords > 0U) {
                            (void)bbios_hle_gpu_write(dst, &words[offset + 4U], dwords * 4U);
                        }
                    }
                }
                break;
            }

            case 0x46U: { /* EVENT_WRITE */
                if (length >= 4U) {
                    uint32_t ev_type = words[offset + 1U] & 0x3FU;
                    if (ev_type == 21U || ev_type == 57U) {
                        uint64_t q_addr = (static_cast<uint64_t>(words[offset + 3U]) << 32) | words[offset + 2U];
                        uint64_t ready_pair[16];
                        for (unsigned p = 0U; p < 8U; ++p) {
                            ready_pair[p * 2U]      = 0x8000000000000001ULL;
                            ready_pair[p * 2U + 1U] = 0ULL;
                        }
                        if (q_addr) (void)bbios_hle_gpu_write(q_addr, ready_pair, sizeof(ready_pair));
                    }
                }
                break;
            }

            case 0x47U: { /* EVENT_WRITE_EOP */
                if (length == 6U) {
                    uint32_t data_cntl = words[offset + 3U];
                    uint32_t data_sel  = (data_cntl >> 29) & 0x7U;
                    uint64_t dst       = (static_cast<uint64_t>(data_cntl & 0xFFFFU) << 32) | (words[offset + 2U] & ~3U);
                    if (dst && data_sel == 1U) (void)bbios_hle_gpu_signal(dst, words[offset + 4U], 4U);
                    else if (dst && data_sel == 2U) {
                        uint64_t v64 = (static_cast<uint64_t>(words[offset + 5U]) << 32) | words[offset + 4U];
                        (void)bbios_hle_gpu_signal(dst, v64, 8U);
                    }
                }
                break;
            }

            case 0x49U: { /* RELEASE_MEM */
                if (length == 7U) {
                    uint32_t data_sel = words[offset + 2U] >> 29;
                    uint64_t dst      = (static_cast<uint64_t>(words[offset + 4U] & 0xFFFFU) << 32) |
                                        (words[offset + 3U] & ~3U);
                    if (dst && data_sel == 1U) (void)bbios_hle_gpu_signal(dst, words[offset + 5U], 4U);
                    else if (dst && data_sel == 2U) {
                        uint64_t v64 = (static_cast<uint64_t>(words[offset + 6U]) << 32) | words[offset + 5U];
                        (void)bbios_hle_gpu_signal(dst, v64, 8U);
                    }
                }
                break;
            }

            case 0x24U: case 0x25U: case 0x27U: case 0x2CU: case 0x2DU:
            case 0x30U: case 0x35U: case 0x38U: case 0x9DU: {
                bbios_gfx_fullscreen_draw_t fs_draw;
                uint32_t arg1 = length > 1U ? words[offset + 1U] : 0U;
                uint32_t arg2 = length > 2U ? words[offset + 2U] : 0U;
                if (bbios_decode_fullscreen_draw(&g_gfx_state, opcode, arg1, arg2,
                                                 read_gfx_guest_mem, nullptr, &fs_draw)) {
                    (void)execute_live_fullscreen_draw_metal(&fs_draw, flip_req);
                } else {
                    const uint32_t *sh  = g_gfx_state.shader_registers;
                    const uint32_t *ctx = g_gfx_state.context_registers;
                    uint64_t vs_a = (static_cast<uint64_t>(sh[0x49] & 0xFFU) << 32 | sh[0x48]) << 8;
                    uint64_t ps_a = (static_cast<uint64_t>(sh[0x09] & 0xFFU) << 32 | sh[0x08]) << 8;
                    uint32_t vs_h = 0U, ps_h = 0U;
                    (void)bbios_read_orbshdr_hash(read_gfx_guest_mem, nullptr, vs_a, &vs_h, nullptr);
                    (void)bbios_read_orbshdr_hash(read_gfx_guest_mem, nullptr, ps_a, &ps_h, nullptr);
                    const uint32_t *cb = ctx + 0x318U;
                    uint64_t cb_addr = static_cast<uint64_t>(cb[0]) << 8;
                    bool seen = false;
                    for (unsigned s = 0U; s < g_gfx_logged_non_fs_count; ++s) {
                        if (g_gfx_logged_non_fs[s].vs == vs_h && g_gfx_logged_non_fs[s].ps == ps_h &&
                            g_gfx_logged_non_fs[s].cb == cb_addr && g_gfx_logged_non_fs[s].info == cb[4]) {
                            seen = true;
                            break;
                        }
                    }
                    if (!seen && g_gfx_logged_non_fs_count < 32U) {
                        g_gfx_logged_non_fs[g_gfx_logged_non_fs_count++] = {vs_h, ps_h, cb_addr, cb[4]};
                        char line[240];
                        snprintf(line, sizeof(line),
                                 "Metal GFX | draw nao-fullscreen | op=0x%02x VS=%08x PS=%08x CB0=0x%llx pitch=0x%x db=0x%x",
                                 opcode, vs_h, ps_h, static_cast<unsigned long long>(cb_addr), cb[1], ctx[0x010U]);
                        bbios_guest_boot_log(line);
                    }
                }
                break;
            }

            default:
                if (opcode < 256U && !g_gfx_logged_unhandled_op[opcode]) {
                    g_gfx_logged_unhandled_op[opcode] = true;
                    char line[120];
                    snprintf(line, sizeof(line), "Metal GFX | opcode PM4 sem suporte | op=0x%02x len=%zu",
                             opcode, length);
                    bbios_guest_boot_log(line);
                }
                break;
        }
        offset += length;
    }
    return 1;
}

int execute_graphics_submission(
    uint32_t                        count,
    const void *const              *dcb_ptrs,
    const uint32_t                 *dcb_sizes_bytes,
    const void *const              *ccb_ptrs,
    const uint32_t                 *ccb_sizes_bytes,
    const bbios_gnm_flip_request_t *flip_req
) {
    (void)ccb_ptrs;
    (void)ccb_sizes_bytes;
    bbios_pm4_stats_t stats = {0, 0};
    if (!bbios_gnm_scan_buffers(count, dcb_ptrs, dcb_sizes_bytes, &stats)) return -1;

    g_submitted_gnm_packets.fetch_add(stats.packets, std::memory_order_relaxed);
    g_gnm_hazard_barriers.fetch_add(stats.barriers, std::memory_order_relaxed);

    if (!g_logged_gnm_wait.load(std::memory_order_relaxed)) {
        for (uint32_t i = 0U; i < count; ++i) {
            if (!dcb_sizes_bytes[i]) continue;
            const auto *packet = static_cast<const uint32_t *>(dcb_ptrs[i]);
            const uint32_t header = packet[0];
            if (header >> 30 == 3U && ((header >> 8) & 0xFFU) == 0x3CU &&
                !g_logged_gnm_wait.exchange(true, std::memory_order_relaxed)) {
                const size_t words = ((header >> 16) & 0x3FFFU) + 2U;
                const auto result = bbios_pm4_poll_wait_reg_mem(packet, words, read_gnm_wait_word, nullptr);
                char line[160];
                snprintf(line, sizeof(line), "Submissao PM4 validada | bytes=%u | WAIT_REG_MEM=%s",
                         dcb_sizes_bytes[i], bbios_pm4_wait_result_name(result));
                bbios_guest_boot_log(line);
            }
            break;
        }
    }

    std::lock_guard<std::mutex> lock(g_gfx_mutex);
    if (!g_gfx_state_init) {
        bbios_pm4_gfx_reset_state(&g_gfx_state);
        memset(&g_gfx_cs_state, 0, sizeof(g_gfx_cs_state));
        g_gfx_state_init = true;
    }
    int rc = 1;
    for (uint32_t i = 0U; i < count; ++i) {
        if (!dcb_ptrs[i] || dcb_sizes_bytes[i] == 0U) continue;
        rc = execute_gfx_pm4_words(
            static_cast<const uint32_t *>(dcb_ptrs[i]),
            dcb_sizes_bytes[i] / sizeof(uint32_t), 0U, flip_req
        );
        if (rc <= 0) break;
    }
    return rc;
}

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
    @autoreleasepool {
        std::lock_guard<std::mutex> lock(g_gfx_mutex);
        BBIOS_MM_RELEASE(g_gfx_documents_dir);
        g_gfx_documents_dir = [[NSString stringWithUTF8String:documents] copy];
        BBIOS_MM_RELEASE(g_gfx_fs_pipeline);
        g_gfx_state_init = false;
        g_gfx_wait_ready_logged = false;
        g_gfx_presented_logged = false;
        g_gfx_completed_draws = 0U;
        g_gfx_logged_non_fs_count = 0U;
        memset(g_gfx_logged_unhandled_op, 0, sizeof(g_gfx_logged_unhandled_op));
        g_gfx_last_frame_hash = 0ULL;
        g_gfx_last_frame_valid = false;
#if defined(BBIOS_HAS_BBGPU_MOLTENVK)
        {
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
#endif
        bbios_hle_set_graphics_submit_handler(execute_graphics_submission);
        bbios_guest_boot_log("Metal GFX | executor ligado ao HLE grafico");
    }
}

extern "C" void bbios_gpu_shutdown(void) {
    {
        std::lock_guard<std::mutex> gfxLock(g_gfx_mutex);
        bbios_hle_set_graphics_submit_handler(nullptr);
        bbios_bbgpu_ios_shutdown();
        BBIOS_MM_RELEASE(g_gfx_fs_pipeline);
        BBIOS_MM_RELEASE(g_gfx_present_pipeline);
        BBIOS_MM_RELEASE(g_gfx_sampler);
        BBIOS_MM_RELEASE(g_gfx_index_buf);
        BBIOS_MM_RELEASE(g_gfx_scene_tex);
        BBIOS_MM_RELEASE(g_gfx_lut_tex);
        BBIOS_MM_RELEASE(g_gfx_target_tex);
        BBIOS_MM_RELEASE(g_gfx_readback_buf);
        BBIOS_MM_RELEASE(g_gfx_queue);
        BBIOS_MM_RELEASE(g_gfx_device);
        BBIOS_MM_RELEASE(g_gfx_documents_dir);
        g_gfx_state_init = false;
    }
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
