import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


class TestBbGpuIosPipeline(unittest.TestCase):
    def test_required_path_b_files_and_flags(self):
        cmake_txt = (REPO_ROOT / "cmake" / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn("-fno-fast-math", cmake_txt)
        self.assertIn("VK_USE_PLATFORM_METAL_EXT=1", cmake_txt)
        self.assertIn("add_library(bbgpu_ios STATIC", cmake_txt)
        self.assertIn("bbgpu_ios_window_shim.mm", cmake_txt)
        self.assertIn("bbgpu_ios_runtime_bridge.cpp", cmake_txt)
        self.assertIn("bbgpu_ios_stubs.cpp", cmake_txt)
        self.assertIn(r"vk_temporal_upscaler\\.cpp$", cmake_txt)
        self.assertIn(r"vk_frame_generation\\.cpp$", cmake_txt)

        stubs_cpp = (REPO_ROOT / "src" / "gpu" / "bbgpu_ios_stubs.cpp").read_text(encoding="utf-8")
        self.assertIn("BBIOS_HAS_BBGPU_MOLTENVK", stubs_cpp)
        self.assertIn("namespace BbOverlay", stubs_cpp)
        self.assertIn("namespace BbPrompts", stubs_cpp)
        self.assertIn("OnUpload(", stubs_cpp)
        self.assertIn("TemporalUpscaler::TemporalUpscaler", stubs_cpp)
        self.assertIn("FrameGenerator::FrameGenerator", stubs_cpp)
        self.assertIn("runtime_fault_recover = nullptr", stubs_cpp)

        setup_sh = (REPO_ROOT / "scripts" / "setup_ios_moltenvk.sh").read_text(encoding="utf-8")
        self.assertIn("MoltenVK.xcframework", setup_sh)
        self.assertIn("MoltenVK-all.tar", setup_sh)
        self.assertIn("MoltenVK-macos.tar", setup_sh)
        self.assertNotIn("BOOST_VERSION", setup_sh)
        self.assertIn("patch_bbgpu_ios_arm64.py", setup_sh)
        self.assertIn("bbgpu_ios", setup_sh)
        self.assertIn('-arch arm64 CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO', setup_sh)

        spec_yml = (REPO_ROOT / "project_bbgpu_ios.yml").read_text(encoding="utf-8")
        self.assertIn("BBIOS_HAS_BBGPU_MOLTENVK=1", spec_yml)
        self.assertIn("MoltenVK.xcframework", spec_yml)
        self.assertIn("-lbbgpu_ios", spec_yml)
        self.assertIn("-fno-fast-math", spec_yml)

        bridge_cpp = (REPO_ROOT / "src" / "gpu" / "bbgpu_ios_runtime_bridge.cpp").read_text(encoding="utf-8")
        self.assertIn('#include "core/libraries/gnmdriver/gnmdriver.h"', bridge_cpp)
        self.assertIn('#include "bbport_settings.h"', bridge_cpp)
        self.assertIn("BbSettings::Load()", bridge_cpp)
        self.assertIn("KernelServiceThread", bridge_cpp)
        self.assertIn("io_context.run()", bridge_cpp)
        self.assertIn("MVK_CONFIG_FAST_MATH_ENABLED", bridge_cpp)
        self.assertIn("bbios_bbgpu_ios_init", bridge_cpp)
        self.assertIn("bbios_bbgpu_ios_submit_gnm", bridge_cpp)

        shim_mm = (REPO_ROOT / "src" / "gpu" / "bbgpu_ios_window_shim.mm").read_text(encoding="utf-8")
        self.assertIn("WindowSystemType::Metal", shim_mm)
        self.assertIn("g_ios_refresh_hz", shim_mm)
        self.assertIn("maximumFramesPerSecond", shim_mm)
        self.assertNotIn("dispatch_sync", shim_mm)
        self.assertNotIn("[UIScreen mainScreen]", shim_mm)

        surface_mm = (REPO_ROOT / "src" / "gpu" / "ios_vulkan_metal_surface.mm").read_text(encoding="utf-8")
        self.assertIn("bbios_bbgpu_ios_set_metal_layer(", surface_mm)

    def test_patch_bbgpu_ios_arm64_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            gpu = pathlib.Path(tmp) / "gpu"
            (gpu / "shadps4" / "common").mkdir(parents=True)
            (gpu / "shadps4" / "shader_recompiler" / "ir" / "passes").mkdir(parents=True)
            (gpu / "shadps4" / "video_core" / "renderer_vulkan").mkdir(parents=True)
            (gpu / "shim").mkdir(parents=True)

            (gpu / "bbgpu.h").write_text("/* stub */\n", encoding="utf-8")
            (gpu / "shadps4" / "shader_recompiler" / "ir" / "passes" / "flatten_extended_userdata_pass.cpp").write_text(
                '#include <xbyak/xbyak.h>\n'
                '#include <xbyak/xbyak_util.h>\n'
                '#include "common/arch.h"\n'
                'void FlattenExtendedUserdataPass() {\n'
                '    UNREACHABLE_MSG("FlattenExtendedUserdataPass unimplemented for target architecture.");\n'
                '}\n',
                encoding="utf-8",
            )
            (gpu / "shadps4" / "common" / "signal_context.cpp").write_text(
                '#include "common/signal_context.h"\nvoid dummy() {}\n', encoding="utf-8"
            )
            (gpu / "shadps4" / "common" / "thread.cpp").write_text(
                '#include "common/thread.h"\n#include <pthread.h>\nvoid spin() { __builtin_ia32_pause(); }\n',
                encoding="utf-8",
            )
            (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_platform.cpp").write_text(
                "#include <mach-o/dyld.h>\n"
                "    case Frontend::WindowSystemType::Metal:\n"
                "        extensions.push_back(VK_EXT_METAL_SURFACE_EXTENSION_NAME);\n"
                "        break;\n"
                "    static vk::detail::DynamicLoader dl;\n"
                "    VULKAN_HPP_DEFAULT_DISPATCHER.init(\n"
                '        dl.getProcAddress<PFN_vkGetInstanceProcAddr>("vkGetInstanceProcAddr"));\n'
                "        vk::InstanceCreateInfo{\n"
                "            .pApplicationInfo = &application_info,\n",
                encoding="utf-8",
            )
            (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_scheduler.cpp").write_text(
                '#include "common/thread.h"\n'
                "void w() { __builtin_ia32_pause(); Note(static_cast<u32>(gettid()), ns); }\n",
                encoding="utf-8",
            )
            (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_bind_helper.h").write_text(
                "#include <x86intrin.h>\n"
                '#include "common/types.h"\n'
                "u64 f() { __builtin_ia32_pause(); return __rdtsc(); }\n",
                encoding="utf-8",
            )
            (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_draw_pipe.h").write_text(
                "#include <x86intrin.h>\n"
                '#include "common/types.h"\n'
                "void g() {\n"
                "    __builtin_ia32_pause();\n"
                "    stage_b_tid.store(static_cast<u32>(gettid()), std::memory_order_release);\n"
                "    u64 t = __rdtsc();\n"
                "}\n",
                encoding="utf-8",
            )
            (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_rasterizer.cpp").write_text(
                '#include "common/debug.h"\nu64 r() { return __rdtsc(); }\n', encoding="utf-8"
            )
            (gpu / "shim" / "bbport_threads.h").write_text(
                "#ifdef _WIN32\n#include <bit>\n#include <windows.h>\n#else\n#include <sched.h>\n#endif\n"
                "inline void MakeBackground() {\n"
                "    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);\n"
                "}\n"
                "#else\n"
                "inline void MakeBackground() {}\n"
                "#endif\n",
                encoding="utf-8",
            )
            (gpu / "shim" / "bbport_write_log.cpp").write_text('#include <x86intrin.h>\n', encoding="utf-8")
            (gpu / "shim" / "bloodborne_cam.cpp").write_text("int cam = 0;\n", encoding="utf-8")
            (gpu / "shim" / "bbport_hang.cpp").write_text("int hang = 0;\n", encoding="utf-8")
            (gpu / "shim" / "bbport_frame_rate.cpp").write_text("int fr = 0;\n", encoding="utf-8")

            script = REPO_ROOT / "scripts" / "patch_bbgpu_ios_arm64.py"
            r1 = subprocess.run([sys.executable, str(script), str(gpu)], capture_output=True, text=True, check=True)
            self.assertIn("[patch_bbgpu_ios_arm64] Applied", r1.stdout)
            self.assertNotIn("[patch_upstream_gpu]", r1.stdout)

            # Verify key transformations landed
            flatten_txt = (
                gpu / "shadps4" / "shader_recompiler" / "ir" / "passes" / "flatten_extended_userdata_pass.cpp"
            ).read_text(encoding="utf-8")
            self.assertIn("#ifdef ARCH_X86_64\n#include <xbyak/xbyak.h>", flatten_txt)
            self.assertIn("FlattenExtendedUserdataPass skipped on ARM64 Zero-JIT", flatten_txt)

            sig_txt = (gpu / "shadps4" / "common" / "signal_context.cpp").read_text(encoding="utf-8")
            self.assertIn("void SetGpr(void*, Gpr, u64) {}", sig_txt)

            plat_txt = (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_platform.cpp").read_text(
                encoding="utf-8"
            )
            self.assertIn("VULKAN_HPP_DEFAULT_DISPATCHER.init(&vkGetInstanceProcAddr);", plat_txt)
            self.assertIn("VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME", plat_txt)
            self.assertIn("vk::InstanceCreateFlagBits::eEnumeratePortabilityKHR", plat_txt)

            cam_txt = (gpu / "shim" / "bloodborne_cam.cpp").read_text(encoding="utf-8")
            self.assertNotIn("BloodborneCam::IsEnabled()", cam_txt)
            self.assertIn("BloodborneCam::IsLockedOn() const noexcept", cam_txt)
            self.assertIn("BloodborneCam::~BloodborneCam() = default;", cam_txt)

            hang_txt = (gpu / "shim" / "bbport_hang.cpp").read_text(encoding="utf-8")
            self.assertIn("void OnFlip() {}", hang_txt)

            fr_txt = (gpu / "shim" / "bbport_frame_rate.cpp").read_text(encoding="utf-8")
            self.assertIn("void PatchImage(unsigned char*, std::uint64_t) {}", fr_txt)
            self.assertIn("void OnFlip() {}", fr_txt)

            threads_txt = (gpu / "shim" / "bbport_threads.h").read_text(encoding="utf-8")
            self.assertIn("pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);", threads_txt)

            wl_txt = (gpu / "shim" / "bbport_write_log.cpp").read_text(encoding="utf-8")
            self.assertIn("bbgpu_dump_guest_writes(void*) {}", wl_txt)

            for rel in [
                "shadps4/common/thread.cpp",
                "shadps4/video_core/renderer_vulkan/vk_scheduler.cpp",
                "shadps4/video_core/renderer_vulkan/vk_bind_helper.h",
                "shadps4/video_core/renderer_vulkan/vk_draw_pipe.h",
            ]:
                txt = (gpu / rel).read_text(encoding="utf-8")
                self.assertIn('asm volatile("yield")', txt)
                self.assertIn("BBIOS_CPU_PAUSE()", txt)

            for rel in [
                "shadps4/video_core/renderer_vulkan/vk_bind_helper.h",
                "shadps4/video_core/renderer_vulkan/vk_draw_pipe.h",
                "shadps4/video_core/renderer_vulkan/vk_rasterizer.cpp",
            ]:
                txt = (gpu / rel).read_text(encoding="utf-8")
                self.assertIn("Common::FencedRDTSC()", txt)
                self.assertNotIn("__rdtsc()", txt)

            # Second run must be a complete no-op
            r2 = subprocess.run([sys.executable, str(script), str(gpu)], capture_output=True, text=True, check=True)
            self.assertIn("[patch_bbgpu_ios_arm64] Tree already patched", r2.stdout)


if __name__ == "__main__":
    unittest.main()
