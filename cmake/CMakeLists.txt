# ==============================================================================
# Bloodborne-iOS — Caminho B CMake Build for libbbgpu_ios.a (iphoneos arm64)
#
# Cross-compiles Supermedo/bloodborne_pc/gpu (shadPS4 video_core + shader_recompiler
# + sirit + GnmDriver + VideoOut) as a static ARM64 iOS library backed by
# MoltenVK.xcframework (VK_EXT_metal_surface on CAMetalLayer) with ZERO SDL3,
# ZERO X11, ZERO FFmpeg, and ZERO desktop DX12/DLSS dependencies.
#
# Strictly enforces:
#   - -fno-fast-math (GCN IEEE-754 NaN/Inf accuracy)
#   - Zero-JIT / W^X compliance (no xbyak, no executable heap)
#   - C++23 / Objective-C++20
# ==============================================================================
cmake_minimum_required(VERSION 3.24)
project(bbgpu_ios_project LANGUAGES C CXX OBJCXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_OBJCXX_STANDARD 20)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(BBIOS_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." CACHE PATH "Bloodborne-iOS repo root")
set(BBPC_GPU_DIR "${BBIOS_REPO_ROOT}/external/bloodborne_pc/gpu" CACHE PATH "Path to Supermedo/bloodborne_pc/gpu")
set(BBIOS_DEPS_DIR "${BBIOS_REPO_ROOT}/external/ios-deps" CACHE PATH "Path to external/ios-deps")
set(BBIOS_BOOST_INCLUDE "/opt/homebrew/include" CACHE PATH "Path to Boost headers")

if(NOT EXISTS "${BBPC_GPU_DIR}/bbgpu.h")
    message(FATAL_ERROR "BBPC_GPU_DIR (${BBPC_GPU_DIR}) missing bbgpu.h. Run scripts/setup_ios_moltenvk.sh first.")
endif()

find_program(GLSLANG_COMPILER NAMES glslangValidator glslang REQUIRED)

# Strict IEEE-754 floating-point math for GCN shader accuracy on Apple A19 Pro.
add_compile_options(-fno-fast-math -fno-omit-frame-pointer)

# ---- 1. Header-only & lightweight vendored C/C++ dependencies ----
add_library(bbios_vulkan_headers INTERFACE)
target_include_directories(bbios_vulkan_headers INTERFACE "${BBIOS_DEPS_DIR}/Vulkan-Headers/include")

add_library(bbios_boost_headers INTERFACE)
target_include_directories(bbios_boost_headers INTERFACE "${BBIOS_BOOST_INCLUDE}")

add_library(bbios_robin_map INTERFACE)
target_include_directories(bbios_robin_map INTERFACE "${BBIOS_DEPS_DIR}/robin-map/include")

add_library(bbios_vma INTERFACE)
target_include_directories(bbios_vma INTERFACE "${BBIOS_DEPS_DIR}/VulkanMemoryAllocator/include")

add_library(bbios_magic_enum INTERFACE)
target_include_directories(bbios_magic_enum INTERFACE
    "${BBPC_GPU_DIR}/third_party/magic_enum/include"
    "${BBPC_GPU_DIR}/third_party/magic_enum/include/magic_enum")

# fmt (static)
set(FMT_DOC OFF CACHE BOOL "" FORCE)
set(FMT_TEST OFF CACHE BOOL "" FORCE)
set(FMT_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory("${BBIOS_DEPS_DIR}/fmt" "${CMAKE_CURRENT_BINARY_DIR}/fmt" EXCLUDE_FROM_ALL)

# xxHash (static C)
add_library(bbios_xxhash STATIC "${BBIOS_DEPS_DIR}/xxHash/xxhash.c")
target_include_directories(bbios_xxhash PUBLIC "${BBIOS_DEPS_DIR}/xxHash")

# miniz (static C)
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_FUZZERS OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
add_subdirectory("${BBPC_GPU_DIR}/third_party/miniz" "${CMAKE_CURRENT_BINARY_DIR}/miniz" EXCLUDE_FROM_ALL)
unset(CMAKE_POLICY_VERSION_MINIMUM)

# Zydis (static C99 — decodes PS4 x86_64 SRT walkers inside shader_recompiler)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_MAN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ZYCORE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(ZYCORE_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
add_subdirectory("${BBIOS_DEPS_DIR}/zydis" "${CMAKE_CURRENT_BINARY_DIR}/zydis" EXCLUDE_FROM_ALL)

# sirit (SPIR-V emitter used by shader_recompiler)
set(SIRIT_USE_SYSTEM_SPIRV_HEADERS OFF CACHE BOOL "" FORCE)
add_subdirectory("${BBPC_GPU_DIR}/third_party/sirit" "${CMAKE_CURRENT_BINARY_DIR}/sirit" EXCLUDE_FROM_ALL)

# ---- 2. Host shaders compiled to SPIR-V headers via glslangValidator ----
set(SHADER_SRC "${BBPC_GPU_DIR}/shadps4/video_core/host_shaders")
set(SHADER_INCLUDE "${CMAKE_CURRENT_BINARY_DIR}/include")
set(SHADER_DIR "${SHADER_INCLUDE}/video_core/host_shaders")
set(SHADER_HEADERS "")

function(bbios_add_host_shader FILENAME SHADER_NAME)
    set(OUT "${SHADER_DIR}/${SHADER_NAME}.h")
    string(TOUPPER "${SHADER_NAME}" SYMBOL)
    set(DEFINES ${ARGN})
    list(TRANSFORM DEFINES PREPEND "-D")
    add_custom_command(OUTPUT "${OUT}"
        COMMAND ${CMAKE_COMMAND} -E make_directory "${SHADER_DIR}"
        COMMAND ${GLSLANG_COMPILER} --target-env vulkan1.3 -o "${OUT}" --vn "${SYMBOL}" ${DEFINES} "${SHADER_SRC}/${FILENAME}"
        COMMAND ${CMAKE_COMMAND} "-DHEADER_FILE=${OUT}" -P "${SHADER_SRC}/AddShaderHeaderInclude.cmake"
        DEPENDS "${SHADER_SRC}/${FILENAME}" VERBATIM)
    set(SHADER_HEADERS ${SHADER_HEADERS} "${OUT}" PARENT_SCOPE)
endfunction()

bbios_add_host_shader(color_to_ms_depth.frag color_to_ms_depth_frag)
bbios_add_host_shader(ms_image_blit.frag ms_image_blit_frag)
bbios_add_host_shader(ms_image_blit.frag ms_image_blit_msaa_frag SRC_MSAA=1)
bbios_add_host_shader(fault_buffer_process.comp fault_buffer_process_comp)
bbios_add_host_shader(fs_tri.vert fs_tri_vert)
bbios_add_host_shader(fsr.comp fsr_easu_comp SAMPLE_EASU=1)
bbios_add_host_shader(fsr.comp fsr_rcas_comp SAMPLE_RCAS=1)
bbios_add_host_shader(post_process.frag post_process_frag)
bbios_add_host_shader(camera_motion.comp camera_motion_comp)
bbios_add_host_shader(upscale_merge.comp upscale_merge_comp)
bbios_add_host_shader(upscale_motion_debug.comp upscale_motion_debug_comp)
bbios_add_host_shader(upscale_reactive.comp upscale_reactive_comp)
bbios_add_host_shader(fsr4vk_prepare.comp fsr4vk_prepare_comp)
bbios_add_host_shader(test_fsr411_consume.comp test_fsr411_consume_comp)
bbios_add_host_shader(taa.comp taa_comp)
bbios_add_host_shader(taa_sharpen.comp taa_sharpen_comp)
bbios_add_host_shader(taa_sharpen.comp taa_sharpen_ldr_comp LDR_OUTPUT=1)
bbios_add_host_shader(taa_sharpen.comp taa_sharpen_direct_comp DIRECT_HALF_INPUT=1)
bbios_add_host_shader(taa_sharpen.comp taa_sharpen_fused_comp DIRECT_HALF_INPUT=1 LDR_OUTPUT=1 FUSED_LDR_OUTPUT=1)
bbios_add_host_shader(buffer_multi_copy.comp buffer_multi_copy_comp)
bbios_add_host_shader(indirect_dispatch_guard.comp indirect_dispatch_guard_comp)
bbios_add_host_shader(test_indirect_groups.comp test_indirect_groups_comp)
bbios_add_host_shader(depth_resample.frag depth_resample_frag)
bbios_add_host_shader(depth_resample.frag depth_stencil_resample_frag HAS_STENCIL=1)
bbios_add_host_shader(depth_resample.frag depth_stencil_bits_frag STENCIL_BITS=1)
bbios_add_host_shader(camera_motion.comp camera_motion_debug_comp DEBUG_OVERLAY=1)
bbios_add_host_shader(frame_gen_inputs.comp frame_gen_inputs_comp)
bbios_add_host_shader(frame_gen_ui.comp frame_gen_ui_comp)
bbios_add_host_shader(frame_gen_fused_ui.comp frame_gen_fused_ui_comp)
foreach(BPP IN ITEMS 8 16 32 64 96 128)
    bbios_add_host_shader(tiling.comp tiling_micro_${BPP}_comp BITS_PER_PIXEL=${BPP} IS_MACRO_TILED=0)
    bbios_add_host_shader(tiling.comp tiling_macro_${BPP}_comp BITS_PER_PIXEL=${BPP} IS_MACRO_TILED=1)
endforeach()
add_custom_target(bbios_host_shaders DEPENDS ${SHADER_HEADERS})

# Generate shader_build.h fingerprint
file(MAKE_DIRECTORY "${SHADER_INCLUDE}/video_core")
file(WRITE "${SHADER_INCLUDE}/video_core/shader_build.h" "#pragma once\n#define BB_SHADER_BUILD \"bbios-moltenvk-1\"\n")

# ---- 3. shadPS4 video_core + shader_recompiler + GnmDriver + VideoOut ----
file(GLOB_RECURSE VIDEO_CORE CONFIGURE_DEPENDS "${BBPC_GPU_DIR}/shadps4/video_core/*.cpp")
file(GLOB_RECURSE RECOMPILER CONFIGURE_DEPENDS "${BBPC_GPU_DIR}/shadps4/shader_recompiler/*.cpp")

# Exclude desktop-only RenderDoc and Windows-only DX12/FSR4/FG401/DLSS files
list(FILTER VIDEO_CORE EXCLUDE REGEX "renderdoc\\.cpp$")
list(FILTER VIDEO_CORE EXCLUDE REGEX "vk_fsr4\\.cpp$")
list(FILTER VIDEO_CORE EXCLUDE REGEX "vk_fsr411_native\\.cpp$")
list(FILTER VIDEO_CORE EXCLUDE REGEX "vk_fsr412_driver\\.cpp$")
list(FILTER VIDEO_CORE EXCLUDE REGEX "fsr411/fsr411\\.cpp$")
list(FILTER VIDEO_CORE EXCLUDE REGEX "vk_temporal_upscaler\\.cpp$")
list(FILTER VIDEO_CORE EXCLUDE REGEX "vk_frame_generation\\.cpp$")

set(SHADPS4_COMMON
    "${BBPC_GPU_DIR}/shadps4/common/decoder.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/error.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/io_file.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/native_clock.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/number_utils.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/path_util.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/rdtsc.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/spin_lock.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/recursive_lock.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/string_util.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/thread.cpp"
    "${BBPC_GPU_DIR}/shadps4/common/signal_context.cpp"
    "${BBPC_GPU_DIR}/shim/common/logging/log.cpp"
    "${BBPC_GPU_DIR}/shim/common/assert.cpp"
    "${BBPC_GPU_DIR}/shim/common/slot_vector_pages.cpp"
)

# Portable shim files (excluding SDL3/ImGui/desktop mouse/window files)
set(PORTABLE_SHIM_SOURCES
    "${BBPC_GPU_DIR}/shim/bbport_copy.cpp"
    "${BBPC_GPU_DIR}/shim/bbport_frame_rate.cpp"
    "${BBPC_GPU_DIR}/shim/bbport_hang.cpp"
    "${BBPC_GPU_DIR}/shim/bbport_process_memory.cpp"
    "${BBPC_GPU_DIR}/shim/bbport_settings.cpp"
    "${BBPC_GPU_DIR}/shim/bbport_write_log.cpp"
    "${BBPC_GPU_DIR}/shim/bloodborne_cam.cpp"
)

# Native iOS replacements for shim/window.cpp and shim/bbgpu.cpp
set(BBIOS_IOS_SHIMS
    "${BBIOS_REPO_ROOT}/src/gpu/bbgpu_ios_window_shim.mm"
    "${BBIOS_REPO_ROOT}/src/gpu/bbgpu_ios_runtime_bridge.cpp"
    "${BBIOS_REPO_ROOT}/src/gpu/bbgpu_ios_stubs.cpp"
)

add_library(bbgpu_ios STATIC
    ${VIDEO_CORE}
    ${RECOMPILER}
    ${SHADPS4_COMMON}
    ${PORTABLE_SHIM_SOURCES}
    ${BBIOS_IOS_SHIMS}
    "${BBPC_GPU_DIR}/shadps4/core/libraries/gnmdriver/gnmdriver.cpp"
    "${BBPC_GPU_DIR}/shadps4/core/libraries/videoout/driver.cpp"
    "${BBPC_GPU_DIR}/shadps4/core/libraries/videoout/video_out.cpp"
    "${BBPC_GPU_DIR}/shadps4/core/libraries/kernel/equeue.cpp"
)

add_dependencies(bbgpu_ios bbios_host_shaders)

target_include_directories(bbgpu_ios PRIVATE
    "${BBIOS_REPO_ROOT}/include"
    "${BBPC_GPU_DIR}"
    "${BBPC_GPU_DIR}/shim"
    "${BBPC_GPU_DIR}/shadps4"
    "${SHADER_INCLUDE}"
    "${BBPC_GPU_DIR}/third_party/gcn/include"
    "${BBPC_GPU_DIR}/third_party/half/include"
    "${BBPC_GPU_DIR}/third_party/imgui"
)

target_compile_definitions(bbgpu_ios PRIVATE
    BBIOS_TARGET_IOS=1
    BBIOS_HAS_BBGPU_MOLTENVK=1
    VK_USE_PLATFORM_METAL_EXT=1
    BOOST_ASIO_STANDALONE=1
    NDEBUG=1
)

target_compile_options(bbgpu_ios PRIVATE
    -Wno-deprecated-declarations
    -Wno-missing-field-initializers
    -Wno-unused-parameter
    -fno-fast-math
    "$<$<COMPILE_LANGUAGE:CXX,OBJCXX>:SHELL:-include \"${BBPC_GPU_DIR}/shadps4/common/polyfill_thread.h\">"
)

target_link_libraries(bbgpu_ios PUBLIC
    bbios_vulkan_headers
    bbios_boost_headers
    bbios_robin_map
    bbios_vma
    bbios_magic_enum
    fmt::fmt
    bbios_xxhash
    miniz
    Zydis
    sirit
)
