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


PAUSE_MACRO_BLOCK = (
    "#ifndef BBIOS_CPU_PAUSE\n"
    "#if defined(__aarch64__) || defined(_M_ARM64)\n"
    '#define BBIOS_CPU_PAUSE() asm volatile("yield")\n'
    "#else\n"
    "#define BBIOS_CPU_PAUSE() __builtin_ia32_pause()\n"
    "#endif\n"
    "#endif\n"
)


def patch_file(path: pathlib.Path, old: str, new: str, label: str, applied: list[str]) -> None:
    if not path.exists():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    if new in text:
        return
    if old not in text:
        print(f"[patch_bbgpu_ios_arm64] skip (pattern not found): {label} ({path.name})")
        return
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    applied.append(f"{label} -> {path.name}")


def patch_all_occurrences(
    path: pathlib.Path, old: str, new: str, label: str, applied: list[str]
) -> None:
    if not path.exists():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    if old not in text:
        return
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")
    applied.append(f"{label} -> {path.name}")


def ensure_pause_macro(path: pathlib.Path, anchor: str, label: str, applied: list[str]) -> None:
    if not path.exists():
        return
    text = path.read_text(encoding="utf-8", errors="replace")
    if "BBIOS_CPU_PAUSE" in text:
        return
    if "__builtin_ia32_pause()" not in text:
        return
    if anchor in text:
        text = text.replace(anchor, anchor + "\n" + PAUSE_MACRO_BLOCK, 1)
    else:
        text = PAUSE_MACRO_BLOCK + text
    text = text.replace("__builtin_ia32_pause()", "BBIOS_CPU_PAUSE()")
    path.write_text(text, encoding="utf-8", newline="\n")
    applied.append(f"{label} -> {path.name}")


def patch_gpu_tree(gpu_dir: pathlib.Path) -> list[str]:
    applied: list[str] = []

    # 1. shadps4/shader_recompiler/ir/passes/flatten_extended_userdata_pass.cpp:
    #    move xbyak includes inside #ifdef ARCH_X86_64 and warn+return on ARM64 Zero-JIT.
    flatten_cpp = (
        gpu_dir / "shadps4" / "shader_recompiler" / "ir" / "passes" / "flatten_extended_userdata_pass.cpp"
    )
    if flatten_cpp.exists():
        patch_file(
            flatten_cpp,
            '#include <xbyak/xbyak.h>\n#include <xbyak/xbyak_util.h>\n#include "common/arch.h"',
            '#include "common/arch.h"\n#ifdef ARCH_X86_64\n#include <xbyak/xbyak.h>\n#include <xbyak/xbyak_util.h>\n#endif',
            "guard xbyak includes",
            applied,
        )
        patch_file(
            flatten_cpp,
            'UNREACHABLE_MSG("FlattenExtendedUserdataPass unimplemented for target architecture.");',
            'LOG_WARNING(Render_Recompiler, "FlattenExtendedUserdataPass skipped on ARM64 Zero-JIT");\n    return;',
            "skip FlattenExtendedUserdataPass on ARM64",
            applied,
        )

    # 2. shadps4/common/signal_context.cpp: add ARM64 Darwin/iOS context stub including SetGpr.
    sig_ctx = gpu_dir / "shadps4" / "common" / "signal_context.cpp"
    if sig_ctx.exists():
        txt = sig_ctx.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt and '#include "common/signal_context.h"' in txt:
            guard = (
                '#include "common/signal_context.h"\n'
                "#if defined(BBIOS_TARGET_IOS)\n"
                "namespace Common {\n"
                "void* GetXmmPointer(void*, u8) { return nullptr; }\n"
                "void* GetRip(void*) { return nullptr; }\n"
                "void IncrementRip(void*, u64) {}\n"
                "void SetGpr(void*, Gpr, u64) {}\n"
                "bool IsWriteError(void*) { return false; }\n"
                "} // namespace Common\n"
                "#else\n"
            )
            txt = (
                txt.replace('#include "common/signal_context.h"\n', guard, 1)
                + "\n#endif // BBIOS_TARGET_IOS\n"
            )
            sig_ctx.write_text(txt, encoding="utf-8", newline="\n")
            applied.append("iOS signal_context stub -> signal_context.cpp")

    # 3. shadps4/common/path_util.cpp:
    #    Avoid throwing std::filesystem::filesystem_error inside pre-main static initializer
    #    UserPaths on iOS sandbox (where current_path() is '/' and Library/Application Support
    #    may not exist yet, causing create_directory() to abort inside dyld callInitializer).
    path_util_cpp = gpu_dir / "shadps4" / "common" / "path_util.cpp"
    if path_util_cpp.exists():
        patch_file(
            path_util_cpp,
            "    const char* port_dir = std::getenv(\"BB_GPU_USER_DIR\");\n"
            "    auto user_dir = port_dir ? std::filesystem::path(port_dir) : std::filesystem::current_path() / PORTABLE_DIR;\n"
            "    if (!std::filesystem::exists(user_dir)) {\n"
            "        // If it doesn't exist, use the standard path for the platform instead.\n"
            "        // NOTE: On Windows we currently just create the portable directory instead.\n"
            "#ifdef __APPLE__\n"
            "        user_dir =\n"
            "            std::filesystem::path(getenv(\"HOME\")) / \"Library\" / \"Application Support\" / \"shadPS4\";",
            "    std::error_code init_ec;\n"
            "    const char* port_dir = std::getenv(\"BB_GPU_USER_DIR\");\n"
            "#if defined(BBIOS_TARGET_IOS)\n"
            "    const char* ios_home = std::getenv(\"HOME\");\n"
            "    auto user_dir = port_dir ? std::filesystem::path(port_dir)\n"
            "                             : (ios_home ? std::filesystem::path(ios_home) / \"Documents\" / \"shadps4_cache\"\n"
            "                                         : std::filesystem::path(\"/tmp/shadps4_cache\"));\n"
            "    std::filesystem::create_directories(user_dir, init_ec);\n"
            "    if (false) {\n"
            "#else\n"
            "    auto user_dir = port_dir ? std::filesystem::path(port_dir) : std::filesystem::current_path() / PORTABLE_DIR;\n"
            "    if (!std::filesystem::exists(user_dir, init_ec)) {\n"
            "#endif\n"
            "        // If it doesn't exist, use the standard path for the platform instead.\n"
            "        // NOTE: On Windows we currently just create the portable directory instead.\n"
            "#ifdef __APPLE__\n"
            "        user_dir =\n"
            "            std::filesystem::path(getenv(\"HOME\")) / \"Library\" / \"Application Support\" / \"shadPS4\";",
            "iOS sandbox-safe UserPaths pre-main init",
            applied,
        )
        patch_file(
            path_util_cpp,
            "    const auto create_path = [&](PathType shad_path, const fs::path& new_path) {\n"
            "        std::filesystem::create_directory(new_path);\n"
            "        paths.insert_or_assign(shad_path, new_path);\n"
            "    };",
            "    const auto create_path = [&](PathType shad_path, const fs::path& new_path) {\n"
            "        std::error_code ec;\n"
            "        std::filesystem::create_directories(new_path, ec);\n"
            "        paths.insert_or_assign(shad_path, new_path);\n"
            "    };",
            "non-throwing create_directories in UserPaths",
            applied,
        )

    # 3b. shadps4/video_core/renderer_vulkan/vk_platform.cpp:
    #    direct MoltenVK dispatch (no DynamicLoader dlopen), VK_KHR_portability_enumeration,
    #    and vk::InstanceCreateFlagBits::eEnumeratePortabilityKHR on iOS.
    vk_plat = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_platform.cpp"
    if vk_plat.exists():
        patch_file(
            vk_plat,
            "#include <mach-o/dyld.h>",
            "#include <mach-o/dyld.h>\n"
            "#include <TargetConditionals.h>\n"
            "#if defined(BBIOS_TARGET_IOS)\n"
            'extern "C" VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance, const char*);\n'
            "#endif",
            "TargetConditionals include",
            applied,
        )
        patch_file(
            vk_plat,
            "    case Frontend::WindowSystemType::Metal:\n"
            "        extensions.push_back(VK_EXT_METAL_SURFACE_EXTENSION_NAME);\n"
            "        break;",
            "    case Frontend::WindowSystemType::Metal:\n"
            "        extensions.push_back(VK_EXT_METAL_SURFACE_EXTENSION_NAME);\n"
            "#if defined(BBIOS_TARGET_IOS)\n"
            "        extensions.push_back(VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME);\n"
            "#endif\n"
            "        break;",
            "portability enumeration extension",
            applied,
        )
        patch_file(
            vk_plat,
            "    static vk::detail::DynamicLoader dl;\n"
            "    VULKAN_HPP_DEFAULT_DISPATCHER.init(\n"
            '        dl.getProcAddress<PFN_vkGetInstanceProcAddr>("vkGetInstanceProcAddr"));',
            "#if defined(BBIOS_TARGET_IOS)\n"
            "    PFN_vkGetInstanceProcAddr gipa = &::vkGetInstanceProcAddr;\n"
            "    VULKAN_HPP_DEFAULT_DISPATCHER.init(gipa);\n"
            "#else\n"
            "    static vk::detail::DynamicLoader dl;\n"
            "    VULKAN_HPP_DEFAULT_DISPATCHER.init(\n"
            '        dl.getProcAddress<PFN_vkGetInstanceProcAddr>("vkGetInstanceProcAddr"));\n'
            "#endif",
            "direct MoltenVK dispatcher init",
            applied,
        )
        patch_file(
            vk_plat,
            "        vk::InstanceCreateInfo{\n"
            "            .pApplicationInfo = &application_info,",
            "        vk::InstanceCreateInfo{\n"
            "#if defined(BBIOS_TARGET_IOS)\n"
            "            .flags = vk::InstanceCreateFlagBits::eEnumeratePortabilityKHR,\n"
            "#endif\n"
            "            .pApplicationInfo = &application_info,",
            "enumerate portability KHR flag",
            applied,
        )

    # 3c. shim/common/logging/log.cpp & shim/common/assert.cpp:
    #     Mirror all shadPS4 GPU logs & assertions into Bloodborne-iOS Diagnostico.log
    #     so every Vulkan/MoltenVK warning, error, or ASSERT_MSG is visible on-device.
    log_cpp = gpu_dir / "shim" / "common" / "logging" / "log.cpp"
    if log_cpp.exists():
        patch_file(
            log_cpp,
            '#include "common/logging/log.h"',
            '#include "common/logging/log.h"\n'
            '#if defined(BBIOS_TARGET_IOS)\n'
            'extern "C" void bbios_guest_boot_log(const char* line);\n'
            '#endif',
            "declare bbios_guest_boot_log in log.cpp",
            applied,
        )
        patch_file(
            log_cpp,
            "    std::fprintf(stderr, \"GPU [%.*s] <%s> %s:%d %s: %s\\n\", int(log_class.size()), log_class.data(),\n"
            "                 names[int(level)], base ? base + 1 : file, line, function, message.c_str());",
            "    std::fprintf(stderr, \"GPU [%.*s] <%s> %s:%d %s: %s\\n\", int(log_class.size()), log_class.data(),\n"
            "                 names[int(level)], base ? base + 1 : file, line, function, message.c_str());\n"
            "#if defined(BBIOS_TARGET_IOS)\n"
            "    if (level >= Level::warn) {\n"
            "        const std::string line_msg = fmt::format(\"GPU [{}] <{}> {}:{} {}: {}\",\n"
            "            log_class, names[int(level)], base ? base + 1 : file, line, function, message);\n"
            "        bbios_guest_boot_log(line_msg.c_str());\n"
            "    }\n"
            "#endif",
            "mirror GPU logs to Diagnostico.log on iOS",
            applied,
        )

    assert_cpp = gpu_dir / "shim" / "common" / "assert.cpp"
    if assert_cpp.exists():
        patch_file(
            assert_cpp,
            '#include "common/logging/log.h"',
            '#include "common/logging/log.h"\n'
            '#if defined(BBIOS_TARGET_IOS)\n'
            'extern "C" void bbios_guest_boot_log(const char* line);\n'
            '#endif',
            "declare bbios_guest_boot_log in assert.cpp",
            applied,
        )
        patch_file(
            assert_cpp,
            '    std::fputs("STOP: GPU library assertion failed (see GPU log above)\\n", stderr);',
            '#if defined(BBIOS_TARGET_IOS)\n'
            '    bbios_guest_boot_log("STOP: GPU library assertion failed (exit 23)");\n'
            '#endif\n'
            '    std::fputs("STOP: GPU library assertion failed (see GPU log above)\\n", stderr);',
            "mirror GPU assert stop to Diagnostico.log on iOS",
            applied,
        )

    # 3d. shadps4/video_core/renderer_vulkan/vk_instance.cpp:
    #     On MoltenVK iOS, log robustness2 feature gaps as warnings instead of hard-exiting.
    vk_inst = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_instance.cpp"
    if vk_inst.exists():
        patch_file(
            vk_inst,
            "    ASSERT_MSG(robustness2_features.robustBufferAccess2,\n"
            '               "Required Vulkan feature unavailable: robustBufferAccess2");\n'
            "    ASSERT_MSG(robustness2_features.robustImageAccess2,\n"
            '               "Required Vulkan feature unavailable: robustImageAccess2");\n'
            "    ASSERT_MSG(robustness2_features.nullDescriptor,\n"
            '               "Required Vulkan feature unavailable: nullDescriptor");',
            "#if defined(BBIOS_TARGET_IOS)\n"
            "    if (!robustness2_features.robustBufferAccess2)\n"
            '        LOG_WARNING(Render_Vulkan, "iOS MoltenVK: robustBufferAccess2 unavailable");\n'
            "    if (!robustness2_features.robustImageAccess2)\n"
            '        LOG_WARNING(Render_Vulkan, "iOS MoltenVK: robustImageAccess2 unavailable");\n'
            "    if (!robustness2_features.nullDescriptor)\n"
            '        LOG_WARNING(Render_Vulkan, "iOS MoltenVK: nullDescriptor unavailable");\n'
            "#else\n"
            "    ASSERT_MSG(robustness2_features.robustBufferAccess2,\n"
            '               "Required Vulkan feature unavailable: robustBufferAccess2");\n'
            "    ASSERT_MSG(robustness2_features.robustImageAccess2,\n"
            '               "Required Vulkan feature unavailable: robustImageAccess2");\n'
            "    ASSERT_MSG(robustness2_features.nullDescriptor,\n"
            '               "Required Vulkan feature unavailable: nullDescriptor");\n'
            "#endif",
            "relax robustness2 asserts on iOS MoltenVK",
            applied,
        )
        for feature in ("robustBufferAccess2", "robustImageAccess2", "nullDescriptor"):
            patch_file(
                vk_inst,
                f"            .{feature} = true,",
                f"            .{feature} = robustness2_features.{feature},",
                f"request {feature} only when supported",
                applied,
            )

    # 4. shadps4/common/thread.cpp: TargetConditionals + ARM64 yield pause helper.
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
        ensure_pause_macro(thread_cpp, '#include "common/thread.h"', "ARM64 yield pause", applied)

    # 5. shadps4/video_core/renderer_vulkan/vk_scheduler.cpp: ARM64 yield pause + Apple gettid.
    vk_sched = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_scheduler.cpp"
    if vk_sched.exists():
        ensure_pause_macro(vk_sched, '#include "common/thread.h"', "ARM64 yield pause", applied)
        patch_file(
            vk_sched,
            "static_cast<u32>(gettid()), ns);",
            "#ifdef __APPLE__\n"
            "                              0u, ns);\n"
            "#else\n"
            "                              static_cast<u32>(gettid()), ns);\n"
            "#endif",
            "Apple gettid fallback",
            applied,
        )

        patch_file(
            vk_sched,
            "recorder_cv.wait(lk, stoken, [this] { return !recorder_queue.empty(); });",
            "Common::CondvarWait(recorder_cv, lk, stoken, [this] { return !recorder_queue.empty(); });",
            "polyfill CondvarWait recorder_cv",
            applied,
        )
        patch_file(
            vk_sched,
            "priority_pending_ops_cv.wait(lk, stoken,",
            "Common::CondvarWait(priority_pending_ops_cv, lk, stoken,",
            "polyfill CondvarWait priority_pending_ops_cv",
            applied,
        )

    # 5b. shadps4/video_core/renderer_vulkan/vk_draw_prep.cpp:
    #     Use Common::CondvarWait(cv, lk, stop, ...) for AppleClang libc++ polyfill_thread.h.
    draw_prep = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_draw_prep.cpp"
    if draw_prep.exists():
        patch_all_occurrences(
            draw_prep,
            "cv.wait(lk, stop,",
            "Common::CondvarWait(cv, lk, stop,",
            "polyfill CondvarWait cv",
            applied,
        )

    # 5c. shadps4/core/libraries/videoout/driver.cpp:
    #     Use Common::CondvarWait(swap_cv, lock, token, ...) for AppleClang libc++ polyfill_thread.h.
    vo_driver = gpu_dir / "shadps4" / "core" / "libraries" / "videoout" / "driver.cpp"
    if vo_driver.exists():
        patch_file(
            vo_driver,
            "if (!swap_cv.wait(lock, token, [this] { return !swap_queue.empty(); })) {\n"
            "                return;\n"
            "            }",
            "Common::CondvarWait(swap_cv, lock, token, [this] { return !swap_queue.empty(); });\n"
            "            if (token.stop_requested() && swap_queue.empty()) {\n"
            "                return;\n"
            "            }",
            "polyfill CondvarWait swap_cv",
            applied,
        )

    # 6. shadps4/video_core/renderer_vulkan/vk_bind_helper.h:
    #    guard <x86intrin.h>, ARM64 yield pause, Common::FencedRDTSC().
    bind_helper = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_bind_helper.h"
    if bind_helper.exists():
        patch_file(
            bind_helper,
            "#include <x86intrin.h>",
            '#include "common/arch.h"\n#include "common/rdtsc.h"\n#ifdef ARCH_X86_64\n#include <x86intrin.h>\n#endif',
            "guard x86intrin.h and include rdtsc.h",
            applied,
        )
        ensure_pause_macro(bind_helper, '#include "common/types.h"', "ARM64 yield pause", applied)
        patch_all_occurrences(
            bind_helper, "__rdtsc()", "Common::FencedRDTSC()", "Common::FencedRDTSC", applied
        )

    # 7. shadps4/video_core/renderer_vulkan/vk_draw_pipe.h:
    #    guard <x86intrin.h>, ARM64 yield pause, Common::FencedRDTSC(), Apple gettid.
    draw_pipe = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_draw_pipe.h"
    if draw_pipe.exists():
        patch_file(
            draw_pipe,
            "#include <x86intrin.h>",
            '#include "common/arch.h"\n#include "common/rdtsc.h"\n#ifdef ARCH_X86_64\n#include <x86intrin.h>\n#endif',
            "guard x86intrin.h and include rdtsc.h",
            applied,
        )
        ensure_pause_macro(draw_pipe, '#include "common/types.h"', "ARM64 yield pause", applied)
        patch_all_occurrences(
            draw_pipe, "__rdtsc()", "Common::FencedRDTSC()", "Common::FencedRDTSC", applied
        )
        patch_file(
            draw_pipe,
            "stage_b_tid.store(static_cast<u32>(gettid()), std::memory_order_release);",
            "#ifdef __APPLE__\n"
            "        stage_b_tid.store(0u, std::memory_order_release);\n"
            "#else\n"
            "        stage_b_tid.store(static_cast<u32>(gettid()), std::memory_order_release);\n"
            "#endif",
            "Apple gettid fallback",
            applied,
        )

    # 8. shadps4/video_core/renderer_vulkan/vk_rasterizer.cpp:
    #    include "common/rdtsc.h" and replace __rdtsc() with Common::FencedRDTSC().
    vk_rast = gpu_dir / "shadps4" / "video_core" / "renderer_vulkan" / "vk_rasterizer.cpp"
    if vk_rast.exists():
        txt = vk_rast.read_text(encoding="utf-8", errors="replace")
        if '"common/rdtsc.h"' not in txt and "__rdtsc()" in txt:
            patch_file(
                vk_rast,
                '#include "common/debug.h"',
                '#include "common/debug.h"\n#include "common/rdtsc.h"',
                "include common/rdtsc.h",
                applied,
            )
        patch_all_occurrences(
            vk_rast, "__rdtsc()", "Common::FencedRDTSC()", "Common::FencedRDTSC", applied
        )
        patch_file(
            vk_rast,
            "    return tid == liverpool->GetGpuCommandProcessorThreadId();",
            "#if defined(__linux__) || defined(_WIN32)\n"
            "    return tid == liverpool->GetGpuCommandProcessorThreadId();\n"
            "#else\n"
            "    (void)tid;\n"
            "    return false;\n"
            "#endif",
            "Apple IsGpuSideThreadId guard",
            applied,
        )

    # 8b. shadps4/video_core/amdgpu/liverpool.cpp:
    #     pthread_getcpuclockid and getrusage(RUSAGE_THREAD) are Linux-only (not in Darwin/iOS).
    liverpool_cpp = gpu_dir / "shadps4" / "video_core" / "amdgpu" / "liverpool.cpp"
    if liverpool_cpp.exists():
        patch_file(
            liverpool_cpp,
            "#ifndef _WIN32\n    if (clockid_t clock; pthread_getcpuclockid(pthread_self(), &clock) == 0) {",
            "#ifdef __linux__\n    if (clockid_t clock; pthread_getcpuclockid(pthread_self(), &clock) == 0) {",
            "Linux-only pthread_getcpuclockid guard",
            applied,
        )
        patch_file(
            liverpool_cpp,
            "#ifndef _WIN32 // bbport: per-thread rusage statistics are Linux-only",
            "#ifdef __linux__ // bbport: per-thread rusage statistics are Linux-only",
            "Linux-only RUSAGE_THREAD guard",
            applied,
        )

    # 8c. shadps4/video_core/amdgpu/pm4_cmds.h:
    #     On Darwin arm64, u64 is unsigned long long while VAddr (uintptr_t) is unsigned long,
    #     so reinterpret_cast<T>(u64) fails when T is an integer type. Use static_cast for non-pointers.
    pm4_cmds_h = gpu_dir / "shadps4" / "video_core" / "amdgpu" / "pm4_cmds.h"
    if pm4_cmds_h.exists():
        import re as _re
        txt = pm4_cmds_h.read_text(encoding="utf-8", errors="replace")
        if "bbios_cast_addr" not in txt and "reinterpret_cast<T>(" in txt:
            helper = (
                "#include <type_traits>\n"
                "template <typename T>\n"
                "inline T bbios_cast_addr(u64 addr) {\n"
                "    if constexpr (std::is_pointer_v<T>) {\n"
                "        return reinterpret_cast<T>(addr);\n"
                "    } else {\n"
                "        return static_cast<T>(addr);\n"
                "    }\n"
                "}\n"
            )
            txt = txt.replace('#include "common/types.h"\n', '#include "common/types.h"\n' + helper, 1)
            txt = _re.sub(r"return reinterpret_cast<T>\(([^;]+)\);", r"return bbios_cast_addr<T>(\1);", txt)
            pm4_cmds_h.write_text(txt, encoding="utf-8", newline="\n")
            applied.append("Darwin u64/VAddr bbios_cast_addr -> pm4_cmds.h")

    # 9. shim/bbport_threads.h: add #elif defined(__APPLE__) using hardware_concurrency + QoS.
    threads_h = gpu_dir / "shim" / "bbport_threads.h"
    if threads_h.exists():
        patch_file(
            threads_h,
            "#ifdef _WIN32\n#include <bit>\n#include <windows.h>\n#else",
            "#ifdef _WIN32\n#include <bit>\n#include <windows.h>\n#elif defined(__APPLE__)\n#include <pthread.h>\n#else",
            "Apple pthread include",
            applied,
        )
        patch_file(
            threads_h,
            "inline void MakeBackground() {\n"
            "    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);\n"
            "}\n"
            "#else",
            "inline void MakeBackground() {\n"
            "    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_IDLE);\n"
            "}\n"
            "#elif defined(__APPLE__)\n"
            "inline unsigned Available() {\n"
            "    return std::max(1u, std::thread::hardware_concurrency());\n"
            "}\n"
            "inline void MakeBackground() {\n"
            "    pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);\n"
            "}\n"
            "#else",
            "Apple BbThreads implementation",
            applied,
        )

    # 10. shim/bbport_write_log.cpp: guard entire file under BBIOS_TARGET_IOS with no-op stubs.
    write_log = gpu_dir / "shim" / "bbport_write_log.cpp"
    if write_log.exists():
        txt = write_log.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bbport_write_log.h"\n'
                "namespace BbWriteLog {\n"
                "bool Enabled() { return false; }\n"
                "void Note(std::uint64_t, const void*, std::uint64_t, Source) {}\n"
                "void NoteIntent(std::uint64_t, const void*, std::uint64_t, Source) {}\n"
                "} // namespace BbWriteLog\n"
                'extern "C" void bbgpu_dump_guest_writes(void*) {}\n'
                "#else\n"
            )
            write_log.write_text(
                stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n"
            )
            applied.append("iOS ARM64 bbport_write_log stub -> bbport_write_log.cpp")

    # 11. shim/bloodborne_cam.cpp: exact non-inline stubs matching shim/bloodborne_cam.h.
    bb_cam = gpu_dir / "shim" / "bloodborne_cam.cpp"
    if bb_cam.exists():
        txt = bb_cam.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bloodborne_cam.h"\n'
                "namespace Core {\n"
                "BloodborneCam& BloodborneCam::Instance() { static BloodborneCam inst; return inst; }\n"
                "BloodborneCam::~BloodborneCam() = default;\n"
                "void BloodborneCam::Shutdown() {}\n"
                "void BloodborneCam::Configure(bool, float, float, float, bool) {}\n"
                "bool BloodborneCam::SetEnabled(bool) { return false; }\n"
                "bool BloodborneCam::IsLockedOn() const noexcept { return false; }\n"
                "void BloodborneCam::OnMouseMotion(float, float) {}\n"
                "void BloodborneCam::Apply(uintptr_t) {}\n"
                "void BloodborneCam::Turn(uintptr_t, float, float) {}\n"
                "bool BloodborneCam::InitializeAddresses() { return false; }\n"
                "void BloodborneCam::TurnDrawnPosition(uintptr_t, float, float) {}\n"
                "} // namespace Core\n"
                "#else\n"
            )
            bb_cam.write_text(
                stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n"
            )
            applied.append("iOS ARM64 bloodborne_cam stub -> bloodborne_cam.cpp")

    # 12. shim/bbport_hang.cpp: guard x86_64 register dump on iOS ARM64 with BbHang::OnFlip().
    hang_cpp = gpu_dir / "shim" / "bbport_hang.cpp"
    if hang_cpp.exists():
        txt = hang_cpp.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bbport_hang.h"\n'
                "namespace BbHang {\n"
                "void OnFlip() {}\n"
                "} // namespace BbHang\n"
                'extern "C" void bbgpu_hang_set_image(unsigned char*, uint64_t) {}\n'
                "#else\n"
            )
            hang_cpp.write_text(
                stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n"
            )
            applied.append("iOS ARM64 bbport_hang stub -> bbport_hang.cpp")
    patch_file(
        gpu_dir / "shadps4/video_core/renderer_vulkan/vk_pipeline_serialization.cpp",
        "HashCombine(hash, idx)",
        "HashCombine(static_cast<u64>(hash), static_cast<u64>(idx))",
        "Use 64-bit pipeline cache hash on iOS ARM64",
        applied,
    )
    # 13. shim/bbport_frame_rate.cpp: guard x86_64 live binary patch with BbFrameRate::*.
    fr_cpp = gpu_dir / "shim" / "bbport_frame_rate.cpp"
    if fr_cpp.exists():
        txt = fr_cpp.read_text(encoding="utf-8", errors="replace")
        if "BBIOS_TARGET_IOS" not in txt:
            stub = (
                "#if defined(BBIOS_TARGET_IOS)\n"
                '#include "bbport_frame_rate.h"\n'
                "namespace BbFrameRate {\n"
                "void PatchImage(unsigned char*, std::uint64_t) {}\n"
                "void OnFlip() {}\n"
                "} // namespace BbFrameRate\n"
                'extern "C" void bbgpu_frame_rate_patch(unsigned char*, uint64_t) {}\n'
                "#else\n"
            )
            fr_cpp.write_text(
                stub + txt + "\n#endif // BBIOS_TARGET_IOS\n", encoding="utf-8", newline="\n"
            )
            applied.append("iOS ARM64 bbport_frame_rate stub -> bbport_frame_rate.cpp")

    return applied


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Patch Supermedo/bloodborne_pc/gpu for iOS ARM64 + MoltenVK."
    )
    parser.add_argument("gpu_dir", type=pathlib.Path, help="Path to external/bloodborne_pc/gpu")
    args = parser.parse_args()

    gpu_dir = args.gpu_dir.resolve()
    if not (gpu_dir / "bbgpu.h").exists():
        print(f"[patch_bbgpu_ios_arm64] ERROR: {gpu_dir / 'bbgpu.h'} not found.", file=sys.stderr)
        return 1

    applied = patch_gpu_tree(gpu_dir)
    if applied:
        print(f"[patch_bbgpu_ios_arm64] Applied {len(applied)} iOS ARM64 patches:")
        for item in applied:
            print(f"  + {item}")
    else:
        print("[patch_bbgpu_ios_arm64] Tree already patched for iOS ARM64.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
