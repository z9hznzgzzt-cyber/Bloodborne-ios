import json
import re
import tempfile
import unittest
from pathlib import Path

from scripts.patch_upstream_gpu import (
    PATCH_BANNER,
    audit_nan_inf_preservation,
    main as patch_cli_main,
    patch_gpu_tree,
    patch_source_text,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


MOCK_VULKAN_SURFACE_CPP = """\
#define VK_USE_PLATFORM_WIN32_KHR 1
#include <windows.h>
#include <dxgi1_6.h>
#include <vulkan/vulkan.h>
#include <vulkan/vulkan_win32.h>

static const char* kRequiredInstanceExtensions[] = {
    VK_KHR_SURFACE_EXTENSION_NAME,
    VK_KHR_WIN32_SURFACE_EXTENSION_NAME,
    "VK_KHR_win32_surface",
};

bool CreatePlatformVulkanSurface(VkInstance instance, void* native_handle, VkSurfaceKHR* out_surface) {
    VkWin32SurfaceCreateInfoKHR create_info{};
    create_info.sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR;
    create_info.hwnd = static_cast<HWND>(native_handle);
    create_info.hinstance = GetModuleHandle(nullptr);
    vkCreateWin32SurfaceKHR(instance, &create_info, nullptr, out_surface);
    return *out_surface != VK_NULL_HANDLE;
}

bool HandleSwapchainResizeGuard(VkResult res, uint32_t width, uint32_t height) {
    if (width == 0 || height == 0 || res == VK_ERROR_OUT_OF_DATE_KHR) {
        return false; // windows-v1.9.8.6 swapchain_resize crash guard
    }
    return true;
}
"""

MOCK_DLSS_UPSCALER_CPP = """\
#include <windows.h>
#include <sl.h>
#include <sl_dlss.h>
#include "nvsdk_ngx_vk.h"

bool InitializeStreamlineDLSS(HWND hwnd) {
    HMODULE interposer = LoadLibraryA("sl.interposer.dll");
    if (!interposer) {
        return false;
    }
    HMODULE ngx = LoadLibraryA("nvngx_dlss.dll");
    sl::Preferences pref{};
    return slInit(pref) == 0 && ngx != nullptr;
}

void ShutdownStreamlineDLSS() {
    slShutdown();
}
"""

MOCK_V1986_SHADER_RECOMPILER_CPP = """\
#include <cmath>
#include <cstdint>

// Supermedo/bloodborne_pc windows-v1.9.8.6: Vicar Amelia cutscene NaN/Inf clamp & hit_tile fix
float EmitGcnSafeRsqAndBloomClamp(float x) {
    if (std::isnan(x) || std::isinf(x) || x <= 0.0f) {
        return 0.0f; // clamp_nan to zero matching PS4 Liverpool v_rsq_f32
    }
    // Emit SPIR-V SignedZeroInfNanPreserve + NMax / NClamp for Kawase bloom & hit_tile
    return 1.0f / std::sqrt(x);
}

void InsertCommandBufferRewriteHazardBarrier(void* cmd) {
    // VK_ACCESS_2_SHADER_WRITE_BIT -> vkCmdPipelineBarrier2 rewrite_hazard fix
    (void)cmd;
}
"""

MOCK_AVX2_DETILER_CPP = """\
#pragma once
#include <cstdint>
#include <immintrin.h>
#include <intrin.h>

inline uint32_t DetileProbe(uint32_t v) {
    return v;
}
"""


class TestUpstreamGpuPatcher(unittest.TestCase):
    def test_guards_win32_dxgi_and_dlss_streamline(self) -> None:
        patched_dlss, res_dlss = patch_source_text(MOCK_DLSS_UPSCALER_CPP, "gpu/dlss_upscaler.cpp")
        self.assertTrue(res_dlss.modified)
        self.assertGreaterEqual(res_dlss.win32_guards_added, 2)
        self.assertIn(PATCH_BANNER, patched_dlss)

        # Verify every Win32/DLSS include and DLL reference sits inside a `#if defined(_WIN32)` block
        _, _, violations = audit_nan_inf_preservation(patched_dlss)
        self.assertEqual(violations, [])
        self.assertIn("#if defined(_WIN32)\n#include <windows.h>", patched_dlss)
        self.assertIn('LoadLibraryA("sl.interposer.dll")', patched_dlss)
        self.assertIn('LoadLibraryA("nvngx_dlss.dll")', patched_dlss)
        # Non-void function body guarded with `_WIN32` gets a safe fallback `return {};`
        self.assertIn("#else\n    return {};\n#endif", patched_dlss)

    def test_swaps_win32_vulkan_surface_to_metal_surface_on_apple(self) -> None:
        patched_vk, res_vk = patch_source_text(MOCK_VULKAN_SURFACE_CPP, "gpu/vk_surface.cpp")
        self.assertTrue(res_vk.modified)
        self.assertGreaterEqual(res_vk.metal_surface_swaps, 3)

        self.assertIn("#elif defined(__APPLE__)\n#define VK_USE_PLATFORM_METAL_EXT 1", patched_vk)
        self.assertIn("VK_EXT_METAL_SURFACE_EXTENSION_NAME", patched_vk)
        self.assertIn('"VK_EXT_metal_surface"', patched_vk)
        self.assertIn("bbios_gpu_create_vulkan_surface", patched_vk)
        self.assertIn('#include "bbios/bbios_gpu_metal.h"', patched_vk)
        # Swapchain resize guard from windows-v1.9.8.6 remains intact outside _WIN32
        self.assertGreaterEqual(res_vk.hazard_barrier_markers_found, 1)

    def test_replaces_immintrin_with_aarch64_simde_and_neon_shims(self) -> None:
        patched_simd, res_simd = patch_source_text(MOCK_AVX2_DETILER_CPP, "gpu/detiler.hpp")
        self.assertTrue(res_simd.modified)
        self.assertEqual(res_simd.neon_simde_shims_added, 1)
        # `#pragma once` must stay on line 1
        self.assertTrue(patched_simd.startswith("#pragma once\n"))
        self.assertIn("#if defined(__aarch64__) || defined(_M_ARM64)", patched_simd)
        self.assertIn("<simde/x86/avx2.h>", patched_simd)
        self.assertIn("<arm_neon.h>", patched_simd)
        self.assertIn("#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))", patched_simd)

    def test_full_gpu_tree_patch_idempotency_and_v1986_nan_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gpu_dir = Path(tmp) / "external" / "bloodborne_pc" / "gpu"
            gpu_dir.mkdir(parents=True)
            (gpu_dir / "vk_surface.cpp").write_text(MOCK_VULKAN_SURFACE_CPP, encoding="utf-8")
            (gpu_dir / "dlss_upscaler.cpp").write_text(MOCK_DLSS_UPSCALER_CPP, encoding="utf-8")
            (gpu_dir / "shader_recompiler.cpp").write_text(MOCK_V1986_SHADER_RECOMPILER_CPP, encoding="utf-8")
            (gpu_dir / "detiler.hpp").write_text(MOCK_AVX2_DETILER_CPP, encoding="utf-8")

            report_json = Path(tmp) / "build" / "gpu_patch_report.json"
            rc = patch_cli_main(
                [
                    "--gpu-dir",
                    str(gpu_dir),
                    "--report",
                    str(report_json),
                    "--strict-verify-v1986",
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue(report_json.exists())

            payload = json.loads(report_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["files_scanned"], 4)
            self.assertEqual(payload["files_patched"], 3)  # shader_recompiler.cpp stays untouched!
            self.assertTrue(payload["nan_inf_fixes_verified"])
            self.assertIn("shader_recompiler.cpp", payload["nan_inf_fix_locations"])
            self.assertEqual(payload["win32_gated_nan_violations"], [])

            # Pure cross-platform v1.9.8.6 shader file must remain byte-for-byte untouched
            self.assertEqual(
                (gpu_dir / "shader_recompiler.cpp").read_text(encoding="utf-8"),
                MOCK_V1986_SHADER_RECOMPILER_CPP,
            )

            # Second pass via `--upstream` root flag must be 100% idempotent (0 files re-modified)
            snapshot = {p.name: p.read_text(encoding="utf-8") for p in gpu_dir.iterdir()}
            second_report = patch_gpu_tree(gpu_dir, strict_verify_v1986=True)
            self.assertEqual(second_report.files_patched, 0)
            self.assertTrue(second_report.nan_inf_fixes_verified)
            rc_upstream = patch_cli_main(["--upstream", str(Path(tmp) / "external" / "bloodborne_pc")])
            self.assertEqual(rc_upstream, 0)
            for name, content in snapshot.items():
                self.assertEqual((gpu_dir / name).read_text(encoding="utf-8"), content)

    def test_strict_verification_rejects_win32_gated_nan_fix(self) -> None:
        broken_shader = """\
#ifdef _WIN32
float broken_vicar_amelia_fix(float v) {
    return clamp_nan_zero(v);
}
#endif
"""
        with tempfile.TemporaryDirectory() as tmp:
            gpu_dir = Path(tmp) / "gpu"
            gpu_dir.mkdir()
            (gpu_dir / "broken.cpp").write_text(broken_shader, encoding="utf-8")

            non_strict_report = patch_gpu_tree(gpu_dir, dry_run=True, strict_verify_v1986=False)
            self.assertFalse(non_strict_report.nan_inf_fixes_verified)
            self.assertEqual(non_strict_report.win32_gated_nan_violations, ["broken.cpp:3"])

            rc = patch_cli_main(["--gpu-dir", str(gpu_dir), "--strict-verify-v1986"])
            self.assertEqual(rc, 1)


class TestIosGpuBackendConsistency(unittest.TestCase):
    def setUp(self) -> None:
        self.header_path = REPO_ROOT / "include" / "bbios" / "bbios_gpu_metal.h"
        self.surface_mm_path = REPO_ROOT / "src" / "gpu" / "ios_vulkan_metal_surface.mm"
        self.metalfx_mm_path = REPO_ROOT / "src" / "gpu" / "metalfx_upscaler.mm"
        self.metalfx_h_path = REPO_ROOT / "src" / "gpu" / "metalfx_upscaler.h"
        self.shader_cpp_path = REPO_ROOT / "src" / "gpu" / "v1986_shader_fixes.cpp"
        self.shader_h_path = REPO_ROOT / "src" / "gpu" / "v1986_shader_fixes.h"

        for p in (
            self.header_path,
            self.surface_mm_path,
            self.metalfx_mm_path,
            self.metalfx_h_path,
            self.shader_cpp_path,
            self.shader_h_path,
        ):
            self.assertTrue(p.exists(), f"Missing required GPU file: {p}")

        self.header_text = self.header_path.read_text(encoding="utf-8")
        self.surface_mm_text = self.surface_mm_path.read_text(encoding="utf-8")
        self.metalfx_mm_text = self.metalfx_mm_path.read_text(encoding="utf-8")
        self.shader_cpp_text = self.shader_cpp_path.read_text(encoding="utf-8")
        self.shader_h_text = self.shader_h_path.read_text(encoding="utf-8")

    def test_iphone_air_a19_pro_presets_and_resolutions(self) -> None:
        for preset_name in (
            "BBIOS_PRESET_AIR_BALANCED_40FPS",
            "BBIOS_PRESET_AIR_PERFORMANCE_60FPS",
            "BBIOS_PRESET_AIR_QUALITY_30FPS",
            "BBIOS_PRESET_CLASSIC_16_9_1080P",
        ):
            self.assertIn(preset_name, self.header_text)
            self.assertIn(preset_name, self.shader_h_text)

        # Verify iPhone Air native Super Retina XDR 2736x1260 120Hz constants & internal render targets
        self.assertIn("2736u", self.header_text)
        self.assertIn("1260u", self.header_text)
        self.assertIn("120u", self.header_text)
        for dim in ("1482u", "684u", "40u", "1280u", "590u", "60u", "1920u", "884u", "30u", "720u", "1080u"):
            self.assertIn(dim, self.shader_h_text)

    def test_header_c_abi_symbols_match_implementations_and_swift_bridge(self) -> None:
        # Ensure `bbios_gpu_config` keeps the exact 7 fields expected by `BloodborneApp.swift`
        cfg_match = re.search(
            r"typedef\s+struct\s+bbios_gpu_config\s*\{([^}]+)\}\s*bbios_gpu_config_t\s*;",
            self.header_text,
            re.DOTALL,
        )
        self.assertIsNotNone(cfg_match)
        cfg_fields = re.findall(r"\b(uint32_t|bool)\s+([A-Za-z0-9_]+)\s*;", cfg_match.group(1))
        expected_fields = [
            ("uint32_t", "internal_width"),
            ("uint32_t", "internal_height"),
            ("uint32_t", "output_width"),
            ("uint32_t", "output_height"),
            ("uint32_t", "target_fps"),
            ("bool", "enable_metalfx"),
            ("bool", "strict_nan_cleanup"),
        ]
        self.assertEqual(cfg_fields, expected_fields)

        # Extract all C API function declarations from `bbios_gpu_metal.h`
        declared_funcs = set(
            re.findall(r"\b(bbios_gpu_[a-z0-9_]+)\s*\(", self.header_text)
        )
        required_funcs = {
            "bbios_gpu_init_with_metal_layer",
            "bbios_gpu_resize",
            "bbios_gpu_present_frame",
            "bbios_gpu_shutdown",
            "bbios_gpu_make_preset_config",
            "bbios_gpu_create_vulkan_surface",
            "bbios_gpu_set_target_fps",
            "bbios_gpu_get_halton_jitter",
            "bbios_gpu_notify_camera_cut",
            "bbios_gpu_encode_metalfx_upscale",
            "bbios_gpu_submit_gnm_command_buffers",
            "bbios_gpu_get_submitted_gnm_packets",
            "bbios_gpu_clamp_nan_zero_f32",
            "bbios_gpu_sanitize_gcn_rcp_rsq",
        }
        self.assertTrue(required_funcs.issubset(declared_funcs))

        combined_impl = self.surface_mm_text + "\n" + self.shader_cpp_text
        defined_extern_c = set(
            re.findall(r'extern\s+"C"\s+[A-Za-z0-9_\s\*]+?\b(bbios_gpu_[a-z0-9_]+)\s*\(', combined_impl)
        )
        self.assertEqual(declared_funcs, defined_extern_c)

    def test_metalfx_promotion_moltenvk_and_v1986_shader_features_present(self) -> None:
        # MetalFX Temporal Upscaler + Halton(2,3) + camera-cut reset
        self.assertIn("MTLFXTemporalScalerDescriptor", self.metalfx_mm_text)
        self.assertIn("halton_radical_inverse", self.metalfx_mm_text)
        self.assertIn("scaler_.reset", self.metalfx_mm_text)
        self.assertIn("scaler_.depthReversed", self.metalfx_mm_text)

        # ProMotion 120Hz triple buffering + CAMetalDisplayLink + dynamic VK_EXT_metal_surface
        self.assertIn("maximumDrawableCount    = 3", self.surface_mm_text)
        self.assertIn("CAMetalDisplayLink", self.surface_mm_text)
        self.assertIn("CAFrameRateRangeMake", self.surface_mm_text)
        self.assertIn("preferredFramesPerSecond", self.surface_mm_text)
        self.assertIn("vkGetInstanceProcAddr", self.surface_mm_text)
        self.assertIn("vkCreateMetalSurfaceEXT", self.surface_mm_text)
        self.assertIn("MVK_CONFIG_FAST_MATH_ENABLED", self.surface_mm_text)

        # v1.9.8.6 SPIR-V & GCN float sanitizer + ARM64 NEON Morton detiler
        self.assertIn("kSpvDecorationNoContraction", self.shader_cpp_text)
        self.assertIn("clamp_nan_zero_f32", self.shader_cpp_text)
        self.assertIn("sanitize_gcn_rcp_rsq", self.shader_cpp_text)
        self.assertIn("<arm_neon.h>", self.shader_cpp_text)
        self.assertIn("detile_gnm_morton_to_linear", self.shader_cpp_text)

        # Check `#if` / `#endif` balance across all new/modified GPU headers & sources
        for p in (
            self.header_path,
            self.surface_mm_path,
            self.metalfx_h_path,
            self.metalfx_mm_path,
            self.shader_h_path,
            self.shader_cpp_path,
        ):
            txt = p.read_text(encoding="utf-8")
            opens = len(re.findall(r"^\s*#\s*(?:if|ifdef|ifndef)\b", txt, re.MULTILINE))
            closes = len(re.findall(r"^\s*#\s*endif\b", txt, re.MULTILINE))
            self.assertEqual(opens, closes, f"Unbalanced #if/#endif in {p.name}: {opens} vs {closes}")


if __name__ == "__main__":
    unittest.main()
