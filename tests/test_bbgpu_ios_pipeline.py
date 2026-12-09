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

        setup_sh = (REPO_ROOT / "scripts" / "setup_ios_moltenvk.sh").read_text(encoding="utf-8")
        self.assertIn("MoltenVK.xcframework", setup_sh)
        self.assertIn("patch_bbgpu_ios_arm64.py", setup_sh)
        self.assertIn("bbgpu_ios", setup_sh)

        spec_yml = (REPO_ROOT / "project_bbgpu_ios.yml").read_text(encoding="utf-8")
        self.assertIn("BBIOS_HAS_BBGPU_MOLTENVK=1", spec_yml)
        self.assertIn("MoltenVK.xcframework", spec_yml)
        self.assertIn("-lbbgpu_ios", spec_yml)
        self.assertIn("-fno-fast-math", spec_yml)

        bridge_cpp = (REPO_ROOT / "src" / "gpu" / "bbgpu_ios_runtime_bridge.cpp").read_text(encoding="utf-8")
        self.assertIn("MVK_CONFIG_FAST_MATH_ENABLED", bridge_cpp)
        self.assertIn("bbios_bbgpu_ios_init", bridge_cpp)
        self.assertIn("bbios_bbgpu_ios_submit_gnm", bridge_cpp)

        shim_mm = (REPO_ROOT / "src" / "gpu" / "bbgpu_ios_window_shim.mm").read_text(encoding="utf-8")
        self.assertIn("WindowSystemType::Metal", shim_mm)
        self.assertIn("maximumFramesPerSecond", shim_mm)

    def test_patch_upstream_gpu_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            gpu = pathlib.Path(tmp) / "gpu"
            (gpu / "shadps4" / "common").mkdir(parents=True)
            (gpu / "shadps4" / "video_core" / "renderer_vulkan").mkdir(parents=True)
            (gpu / "shim").mkdir(parents=True)
            (gpu / "bbgpu.h").write_text("/* stub */\n", encoding="utf-8")
            (gpu / "shadps4" / "common" / "signal_context.cpp").write_text(
                '#include "common/signal_context.h"\nvoid dummy() {}\n', encoding="utf-8"
            )
            (gpu / "shadps4" / "video_core" / "renderer_vulkan" / "vk_platform.cpp").write_text(
                "#include <mach-o/dyld.h>\n", encoding="utf-8"
            )
            (gpu / "shim" / "bloodborne_cam.cpp").write_text("int cam = 0;\n", encoding="utf-8")
            (gpu / "shim" / "bbport_hang.cpp").write_text("int hang = 0;\n", encoding="utf-8")
            (gpu / "shim" / "bbport_frame_rate.cpp").write_text("int fr = 0;\n", encoding="utf-8")

            script = REPO_ROOT / "scripts" / "patch_bbgpu_ios_arm64.py"
            r1 = subprocess.run([sys.executable, str(script), str(gpu)], capture_output=True, text=True, check=True)
            self.assertIn("Applied", r1.stdout)
            r2 = subprocess.run([sys.executable, str(script), str(gpu)], capture_output=True, text=True, check=True)
            self.assertIn("already patched", r2.stdout)


if __name__ == "__main__":
    unittest.main()
