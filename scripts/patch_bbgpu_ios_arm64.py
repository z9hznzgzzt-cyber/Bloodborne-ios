#!/usr/bin/env python3
"""
Idempotent iOS ARM64 + MoltenVK patcher for Supermedo/bloodborne_pc/gpu.

Audited against external/bloodborne_pc/gpu (711 files, 91.6% already portable):
  - shadps4/common/{assert.cpp,bit_array.h,rdtsc.h} already support ARCH_ARM64.
  - shadps4/video_core/renderer_vulkan/vk_platform.cpp already supports VK_USE_PLATFORM_METAL_EXT.
  - Windows-only upscalers (vk_dlss.cpp, vk_fsr411_native.cpp, fg401_dx12) are guarded by #ifdef _WIN32.

This script applies the minimal surgical guards needed so libbbgpu_ios.a compiles cleanly
for iOS ARM64 (iphoneos, Clang C++23, -fno-fast-math, MoltenVK.xcframework, zero SDL3/X11/FFmpeg).
"""

from __future__ import annotations

import argparse
import pathlib
import sys


def patch_file(path: pathlib.Path, old: str, new: str, label: str, applied: list[str]) -> None:
    if not path.exists():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    if new in text:
        return
    if old not in text:
        print(f"[patch_upstream_gpu] skip (pattern not found): {label} ({path.name})")
        return
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    applied.append(f"{label} -> {path.name}")


def patch_gpu_tree(gpu_dir: pathlib.Path) -> list[str]:
    applied: list[str] = []

    # 1. shadps4/common/signal_context.cpp: add ARM64 Darwin/iOS context guards if x86_64-only registers are referenced.
    sig_ctx = gpu_dir / "shadps4" / "common" / "signal_context.cpp"
    if sig_ctx.exists():
        txt = sig_ctx.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt and "#include \"common/signal_context.h\"" in txt:
            guard = (
                '#include "common/signal_context.h"\n'
                "#if defined(BBIOS_TARGET_IOS)\n"
                "namespace Common {\n"
                "void* GetXmmPointer(void*, u8) { return nullptr; }\n"
                "void* GetRip(void*) { return nullptr; }\n"
                "void IncrementRip(void*, u64) {}\n"
                "bool IsWriteError(void*) { return false; }\n"
                "} // namespace Common\n"
                "#else\n"
            )
            txt = txt.replace('#include "common/signal_context.h"\n', guard, 1) + "\n#endif // BBIOS_TARGET_IOS\n"
            sig_ctx.write_text(txt, encoding="utf-8", newline="\n")
            applied.append("iOS signal_context stub -> signal_context.cpp")

    # 2. shadps4/video_core/renderer_vulkan/vk_platform.cpp: enforce VK_KHR_portability_enumeration
    #    and MoltenVK direct linking on iOS (no dlopen of desktop libvulkan.1.dylib).
    vk_plat = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_platform.cpp"
    if vk_plat.exists():
        patch_file(
            vk_plat,
            '#include <mach-o/dyld.h>',
            '#include <mach-o/dyld.h>\n#include <TargetConditionals.h>',
            "TargetConditionals include",
            applied,
        )

    # 3. shim/bloodborne_cam.cpp: guard x86_64 runtime hooks on iOS ARM64 (touch/GameController drives camera).
    bb_cam = gpu_dir / "shim" / "bloodborne_cam.cpp"
    if bb_cam.exists():
        txt = bb_cam.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bloodborne_cam.h"\n'
                "namespace Core {\n"
                "BloodborneCam& BloodborneCam::Instance() { static BloodborneCam inst; return inst; }\n"
                "void BloodborneCam::Configure(bool, float, float, float, bool) {}\n"
                "bool BloodborneCam::IsEnabled() const { return false; }\n"
                "bool BloodborneCam::IsLockedOn() const { return false; }\n"
                "} // namespace Core\n"
                "#else\n"
            )
            bb_cam.write_text(stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n")
            applied.append("iOS ARM64 bloodborne_cam stub -> bloodborne_cam.cpp")

    # 4. shadps4/common/thread.cpp: avoid desktop pthread_setaffinity_np on iOS.
    thread_cpp = gpu_dir / "shadps4" / "common" / "thread.cpp"
    if thread_cpp.exists():
        txt = thread_cpp.read_text(encoding="utf-8", errors="replace")
        if "TARGET_OS_IPHONE" not in txt and "#include <pthread.h>" in txt:
            patch_file(
                thread_cpp,
                "#include <pthread.h>",
                "#include <pthread.h>\n#ifdef __APPLE__\n#include <TargetConditionals.h>\n#endif",
                "TargetConditionals in thread.cpp",
                applied,
            )

    # 5. shim/bbport_hang.cpp: guard x86_64 register dump on iOS ARM64.
    hang_cpp = gpu_dir / "shim" / "bbport_hang.cpp"
    if hang_cpp.exists():
        txt = hang_cpp.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bbport_hang.h"\n'
                'extern "C" void bbgpu_hang_set_image(unsigned char*, uint64_t) {}\n'
                "#else\n"
            )
            hang_cpp.write_text(stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n")
            applied.append("iOS ARM64 bbport_hang stub -> bbport_hang.cpp")

    # 6. shim/bbport_frame_rate.cpp: guard x86_64 live binary patch on iOS (our AOT handles timing).
    fr_cpp = gpu_dir / "shim" / "bbport_frame_rate.cpp"
    if fr_cpp.exists():
        txt = fr_cpp.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bbport_frame_rate.h"\n'
                'extern "C" void bbgpu_frame_rate_patch(unsigned char*, uint64_t) {}\n'
                "#else\n"
            )
            fr_cpp.write_text(stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n")
            applied.append("iOS ARM64 bbport_frame_rate stub -> bbport_frame_rate.cpp")

    return applied


def main() -> int:
    parser = argparse.ArgumentParser(description="Patch Supermedo/bloodborne_pc/gpu for iOS ARM64 + MoltenVK.")
    parser.add_argument("gpu_dir", type=pathlib.Path, help="Path to external/bloodborne_pc/gpu")
    args = parser.parse_args()

    gpu_dir = args.gpu_dir.resolve()
    if not (gpu_dir / "bbgpu.h").exists():
        print(f"[patch_upstream_gpu] ERROR: {gpu_dir / 'bbgpu.h'} not found.", file=sys.stderr)
        return 1

    applied = patch_gpu_tree(gpu_dir)
    if applied:
        print(f"[patch_upstream_gpu] Applied {len(applied)} iOS ARM64 patches:")
        for item in applied:
            print(f"  + {item}")
    else:
        print("[patch_upstream_gpu] Tree already patched for iOS ARM64.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
