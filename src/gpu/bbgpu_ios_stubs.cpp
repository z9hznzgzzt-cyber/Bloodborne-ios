/*
 * Bloodborne-iOS — Desktop-Only Feature Stubs for libbbgpu_ios.a (Path B / MoltenVK).
 *
 * Provides exact-signature no-op implementations for desktop-only subsystems excluded from
 * the iOS ARM64 static library:
 *  - BbOverlay (Dear ImGui desktop overlay)
 *  - BbPrompts (PC keyboard/mouse prompt swapper)
 *  - Vulkan::TemporalUpscaler (FSR3/FSR4/DLSS desktop temporal upscalers; iOS uses MetalFX)
 *  - Vulkan::FrameGenerator (FSR3/DLSS desktop frame generation)
 *  - C runtime fault-recovery / optimization-toggle globals expected by bbport_toggles.h
 */

#if defined(BBIOS_HAS_BBGPU_MOLTENVK)

#include "bbport_overlay.h"
#include "bbport_prompts.h"
#include "bbport_toggles.h"
#include "video_core/renderer_vulkan/vk_frame_generation.h"
#include "video_core/renderer_vulkan/vk_temporal_upscaler.h"

extern "C" std::uint64_t runtime_disabled_optimizations = 0;
extern "C" __thread sigjmp_buf *runtime_fault_recover = nullptr;

namespace BbOverlay {

void Init(const Vulkan::Instance &, vk::Format, u32) {}
bool HandleEvent(const SDL_Event &) { return false; }
void UpdateTextInput(SDL_Window *) {}
bool Visible() { return false; }
void Render(vk::CommandBuffer, vk::ImageView, vk::Extent2D) {}
void NotePresent() {}
bool CapturesInput() { return false; }
void SetTextEntry(bool, const std::string &, const std::string &) {}
bool TextEntryArea(TextArea &) { return false; }
void Warn(const std::string &, const std::string &, float) {}
void TrophyUnlocked(int) {}
void SetVramUsage(u64, u64, u64, u64, u64) {}

} // namespace BbOverlay

namespace BbPrompts {

void Configure(const char *const *, int) {}
void ConfigurePad(const char *const *, int) {}
void OnInput(Device) {}
void OnControllerConnected(Device) {}
void Apply() {}
void OnUpload(uintptr_t, size_t, uint32_t, uint32_t, uint32_t, uint32_t) {}

} // namespace BbPrompts

namespace Vulkan {

TemporalUpscaler::TemporalUpscaler(const Instance &instance_, Scheduler &scheduler_,
                                   VideoCore::TextureCache &texture_cache_, Runtime &runtime_,
                                   CameraMotion &camera_motion_, SceneTargets &scene_targets_)
    : instance{instance_}, scheduler{scheduler_}, texture_cache{texture_cache_},
      runtime{runtime_}, camera_motion{camera_motion_}, scene_targets{scene_targets_} {}

struct Fsr4Upscaler::Impl {};
Fsr4Upscaler::~Fsr4Upscaler() = default;
TemporalUpscaler::~TemporalUpscaler() = default;

void TemporalUpscaler::OnSceneColor(VideoCore::ImageId) {}
void TemporalUpscaler::OnBlendedSceneDraw() {}
void TemporalUpscaler::OnSceneComposite() {}
void TemporalUpscaler::OnDispatch(u64) {}
bool TemporalUpscaler::OnFrameStart() { return false; }
bool TemporalUpscaler::RasterScaling() const { return false; }
float TemporalUpscaler::SceneMipBias() const { return 0.0f; }
void TemporalUpscaler::OnDraw(u64, VideoCore::ImageId, VideoCore::ImageId, bool) {}
void TemporalUpscaler::OnColorTarget(VideoCore::ImageId) {}
bool TemporalUpscaler::RedirectColor(VideoCore::ImageId, const VideoCore::ImageViewInfo &,
                                     Target &) {
    return false;
}
bool TemporalUpscaler::RedirectDepth(VideoCore::ImageId, Target &) { return false; }
bool TemporalUpscaler::RedirectSampled(VideoCore::ImageId, const VideoCore::ImageViewInfo &,
                                       vk::ImageView &, vk::ImageLayout &) {
    return false;
}
bool TemporalUpscaler::DisplayOverride(VAddr, Display &) { return false; }

FrameGenerator::FrameGenerator(const Instance &instance_, Scheduler &scheduler_)
    : instance{instance_}, scheduler{scheduler_} {}

FrameGenerator::~FrameGenerator() = default;

bool FrameGenerator::Wanted() const { return false; }
u32 FrameGenerator::WantedCount() const { return 0; }
void FrameGenerator::Skip() {}
void FrameGenerator::Release() {}
vk::ImageView FrameGenerator::BeginCapture(vk::CommandBuffer, vk::ImageView, u32, u32) {
    return {};
}
void FrameGenerator::EndCapture(vk::CommandBuffer, std::array<float, 2>, bool, Camera) {}
void FrameGenerator::CaptureHudless(vk::CommandBuffer, vk::Image, vk::Format, u32, u32) {}
vk::ImageView FrameGenerator::Hudless(vk::Format, vk::Extent2D &) { return {}; }
u32 FrameGenerator::Generate(vk::CommandBuffer &, vk::Image, vk::ImageView, vk::ImageUsageFlags,
                             vk::Image, vk::ImageView, u32, u32, std::span<const Output>) {
    return 0;
}
bool FrameGenerator::OverlapWanted() { return false; }
void FrameGenerator::DrainOverlap() {}
void FrameGenerator::DumpIfRequested(vk::CommandBuffer, vk::Image, u32, u32, const char *) {}

} // namespace Vulkan

#endif /* defined(BBIOS_HAS_BBGPU_MOLTENVK) */
