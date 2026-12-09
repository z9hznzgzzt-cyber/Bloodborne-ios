/*
 * Bloodborne-iOS — Native iOS CAMetalLayer Window Shim for shadPS4 video_core.
 *
 * Replaces external/bloodborne_pc/gpu/shim/window.cpp (SDL3/X11/Win32) on iOS ARM64.
 * Implements Frontend::WindowSDL backed directly by the UIView's CAMetalLayer
 * provided by BloodborneApp.swift (MetalHostUIView), so Vulkan::CreateSurface
 * creates a native VK_EXT_metal_surface via MoltenVK.xcframework.
 */

#if defined(__APPLE__) && defined(BBIOS_HAS_BBGPU_MOLTENVK)

#import <Foundation/Foundation.h>
#import <QuartzCore/CAMetalLayer.h>
#import <UIKit/UIKit.h>

#include "bbios/bbgpu_ios_bridge.h"
#include "sdl_window.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <mutex>

namespace {

std::mutex g_ios_layer_mutex;
void *g_ios_metal_layer = nullptr;
uint32_t g_ios_layer_width = 1920;
uint32_t g_ios_layer_height = 1080;
float g_ios_layer_scale = 2.0f;
std::atomic<u32> g_ios_refresh_hz{60u};

u32 query_ios_display_refresh_hz_main_thread(CAMetalLayer *layer) {
    NSInteger max_fps = 60;
    if (layer && [layer.delegate isKindOfClass:[UIView class]]) {
        UIView *view = static_cast<UIView *>(layer.delegate);
        UIScreen *screen = view.window.windowScene.screen;
        if (screen) {
            max_fps = screen.maximumFramesPerSecond;
        }
    }
    if (max_fps <= 60) {
        NSSet<UIScene *> *scenes = UIApplication.sharedApplication.connectedScenes;
        for (UIScene *scene in scenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) {
                continue;
            }
            UIWindowScene *windowScene = static_cast<UIWindowScene *>(scene);
            if (windowScene.activationState == UISceneActivationStateForegroundActive &&
                windowScene.screen) {
                max_fps = windowScene.screen.maximumFramesPerSecond;
                break;
            }
            if (windowScene.screen && windowScene.screen.maximumFramesPerSecond > max_fps) {
                max_fps = windowScene.screen.maximumFramesPerSecond;
            }
        }
    }
    return std::max<u32>(static_cast<u32>(max_fps), 60u);
}

} // namespace

extern "C" void bbios_bbgpu_ios_set_metal_layer(void *ca_metal_layer_bridged,
                                                uint32_t width,
                                                uint32_t height,
                                                float contents_scale) {
    if ([NSThread isMainThread]) {
        CAMetalLayer *layer = (__bridge CAMetalLayer *)ca_metal_layer_bridged;
        g_ios_refresh_hz.store(query_ios_display_refresh_hz_main_thread(layer),
                               std::memory_order_relaxed);
    }
    std::scoped_lock lock{g_ios_layer_mutex};
    g_ios_metal_layer = ca_metal_layer_bridged;
    if (width > 0) {
        g_ios_layer_width = width;
    }
    if (height > 0) {
        g_ios_layer_height = height;
    }
    if (contents_scale > 0.0f) {
        g_ios_layer_scale = contents_scale;
    }
}

u32 BbDisplayRefreshHz() {
    return g_ios_refresh_hz.load(std::memory_order_relaxed);
}

namespace Frontend {

WindowSDL::WindowSDL(s32 init_width, s32 init_height, const char *title)
    : width(init_width), height(init_height), base_title(title ? title : "Bloodborne") {
    std::scoped_lock lock{g_ios_layer_mutex};
    if (g_ios_layer_width > 0 && g_ios_layer_height > 0) {
        width.store(static_cast<s32>(g_ios_layer_width), std::memory_order_relaxed);
        height.store(static_cast<s32>(g_ios_layer_height), std::memory_order_relaxed);
    }
    window_info.type = WindowSystemType::Metal;
    window_info.display_connection = nullptr;
    window_info.render_surface = g_ios_metal_layer;
    window_info.render_surface_scale = g_ios_layer_scale;
    is_open.store(true, std::memory_order_relaxed);
    window_focused.store(true, std::memory_order_relaxed);
    on_hdr_display.store(false, std::memory_order_relaxed);
}

WindowSDL::~WindowSDL() {
    is_open.store(false, std::memory_order_relaxed);
}

bool WindowSDL::PollEvents() {
    return is_open.load(std::memory_order_relaxed);
}

void WindowSDL::BeginTextInput(const std::string &initial, const std::string &prompt) {
    std::scoped_lock lock{text_mutex};
    text = initial;
    text_prompt = prompt;
    text_state = 1; // Auto-confirm on iOS until UIAlertController IME is wired
}

int WindowSDL::PollTextInput(std::string &out_text) {
    std::scoped_lock lock{text_mutex};
    out_text = text;
    return text_state;
}

void WindowSDL::CancelTextInput() {
    std::scoped_lock lock{text_mutex};
    text_state = 2;
}

void WindowSDL::TakeMouseInput(MouseInput &out) {
    out = MouseInput{};
}

void WindowSDL::ConfigureInput(bool, int32_t, int32_t) {}

int WindowSDL::TakeInputReloadRequested() {
    return 0;
}

void WindowSDL::UpdateTextTitle() {}
void WindowSDL::UpdateTextInputArea() {}
bool WindowSDL::WantsMouseCapture() const { return false; }
void WindowSDL::UpdateMouseCapture() {}
void WindowSDL::UpdateCursor(bool, bool) {}
void WindowSDL::UpdateMouseCamera() {}

} // namespace Frontend

#endif /* defined(__APPLE__) && defined(BBIOS_HAS_BBGPU_MOLTENVK) */
