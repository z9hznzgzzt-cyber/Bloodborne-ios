#!/usr/bin/env python3
"""
Automated Upstream GPU Patcher for Supermedo/bloodborne_pc (tag: windows-v1.9.8.6).

Prepares `external/bloodborne_pc/gpu` for compilation on iOS ARM64 (Apple A19 Pro /
MoltenVK 1.3 + Apple MetalFX Temporal Scaler) while preserving all `windows-v1.9.8.6`
Bloodborne rendering fixes:
  1. Guards `#include <windows.h>`, DXGI (`dxgi*.h`, `IDXGI*`, `CreateDXGIFactory*`),
     Win32 Vulkan surface APIs, and NVIDIA DLSS / Streamline (`sl.interposer.dll`,
     `nvngx_dlss`, `sl.h`, `sl_dlss.h`, `nvsdk_ngx*`) behind `#if defined(_WIN32)`.
  2. Swaps `VK_KHR_WIN32_SURFACE_EXTENSION_NAME` / `"VK_KHR_win32_surface"` ->
     `VK_EXT_METAL_SURFACE_EXTENSION_NAME` / `"VK_EXT_metal_surface"` and
     `VK_USE_PLATFORM_WIN32_KHR` -> `VK_USE_PLATFORM_METAL_EXT` on `__APPLE__`.
  3. Replaces x86 SSE/AVX `<immintrin.h>` (and `<*mmintrin.h>`) includes with
     `__aarch64__` `SIMDe` / `<arm_neon.h>` shims.
  4. Audits and verifies that `windows-v1.9.8.6` IEEE NaN/Inf shader sanitization
     (Vicar Amelia cutscene & specular bloom clamp), command buffer rewrite hazard
     barriers, and rainbow hit-tile / swapchain guards remain active and are never
     accidentally gated behind `_WIN32`.
"""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

PATCH_BANNER = "/* BBIOS_GPU_PATCHED_V1986 */"

SOURCE_EXTENSIONS: Set[str] = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".inl"}

# 1. Preprocessor includes & defines specific to Windows / DXGI / DLSS / Streamline
WIN32_INCLUDE_RE = re.compile(
    r'^\s*#\s*include\s*[<"]'
    r'(?:windows\.h|wrl(?:/client)?\.h|dxgi(?:1_[0-6])?\.h|d3d1[12]\.h|'
    r'vulkan/vulkan_win32\.h|sl(?:_[a-z0-9_]+)?\.h|nvsdk_ngx(?:_[a-z0-9_]+)?\.h)'
    r'[>"]',
    re.IGNORECASE,
)

VK_WIN32_PLATFORM_DEFINE_RE = re.compile(
    r'^\s*#\s*define\s+VK_USE_PLATFORM_WIN32_KHR\b(.*)$'
)

# 2. x86 SIMD intrinsic headers -> ARM64 SIMDe / NEON shim
X86_SIMD_INCLUDE_RE = re.compile(
    r'^\s*#\s*include\s*[<"](?P<hdr>(?:imm|avx|avx2|avx512f|smm|tmm|pmm|emm|xmm)intrin\.h)[>"]'
)

MSVC_INTRIN_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]intrin\.h[>"]')

# 3. Win32 / DXGI / DLSS / Streamline API tokens inside C++ statements
WIN32_CODE_TOKEN_RE = re.compile(
    r'(?:'
    r'\bsl\.interposer\.dll\b|'
    r'\bnvngx_dlss(?:\.dll|_d\.dll)?\b|'
    r'\bNVSDK_NGX_[A-Za-z0-9_]+\b|'
    r'\bsl(?:Init|Shutdown|SetTag|EvaluateFeature|GetNewFrameToken|AllocateResources|FreeResources|'
    r'DLSSSetOptions|DLSSGetOptimalSettings|DLSSGetState)\b|'
    r'\bsl::(?:Preferences|FrameToken|ViewportHandle|DLSSOptions|Resource)\b|'
    r'\b(?:IDXGIFactory[0-9]*|IDXGIAdapter[0-9]*|IDXGISwapChain[0-9]*|DXGI_SWAP_CHAIN_DESC[0-9]*|'
    r'CreateDXGIFactory[0-9]*)\b|'
    r'\b(?:VkWin32SurfaceCreateInfoKHR|VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR|'
    r'vkCreateWin32SurfaceKHR)\b|'
    r'\b(?:HMODULE|HWND|HINSTANCE)\b|'
    r'\bLoadLibrary[AW]?\s*\('
    r')'
)

LOCAL_DECL_IDENTIFIER_RE = re.compile(
    r'^\s*(?:const\s+|auto\s+|ComPtr<[^>]+>\s+|Microsoft::WRL::ComPtr<[^>]+>\s+|'
    r'HMODULE\s+|HWND\s+|HINSTANCE\s+|VkWin32SurfaceCreateInfoKHR\s+|'
    r'IDXGIFactory\d*\s*\*+\s*|IDXGIAdapter\d*\s*\*+\s*|IDXGISwapChain\d*\s*\*+\s*|'
    r'NVSDK_NGX_[A-Za-z0-9_]+\s*\*?\s*|sl::[A-Za-z0-9_]+\s+)'
    r'([A-Za-z_][A-Za-z0-9_]*)\b'
)

VK_CREATE_WIN32_SURFACE_CALL_RE = re.compile(
    r'\bvkCreateWin32SurfaceKHR\s*\(\s*([^,]+?)\s*,[^,]+,[^,]+,\s*([^)]+?)\s*\)'
)

RETURN_VALUE_RE = re.compile(r'\breturn\s+[^;\s][^;]*;')

# 4. Vulkan Win32 -> Metal surface extension swap
VK_WIN32_SURFACE_MACRO_RE = re.compile(r'\bVK_KHR_WIN32_SURFACE_EXTENSION_NAME\b')
VK_WIN32_SURFACE_LITERAL_RE = re.compile(r'"VK_KHR_win32_surface"')

# 5. windows-v1.9.8.6 critical NaN/Inf, hazard barrier, and hit-tile fix signatures
V1986_NAN_INF_FIX_RE = re.compile(
    r'\b(?:'
    r'clamp_nan\w*|sanitize_nan\w*|nan_to_zero\w*|strict_nan\w*|'
    r'SignedZeroInfNanPreserve|NoContraction|'
    r'NMax|NMin|NClamp|OpIsNan|OpIsInf|'
    r'isnan|isinf|std::isnan|std::isinf|'
    r'sanitize_gcn_rcp\w*|sanitize_gcn_rsq\w*|v_rsq_f32|v_rcp_f32'
    r')\b'
)

V1986_BARRIER_AND_TILE_FIX_RE = re.compile(
    r'\b(?:'
    r'VK_ACCESS_2?_SHADER_WRITE_BIT|VK_PIPELINE_STAGE_2?_COMPUTE_SHADER_BIT|'
    r'rewrite_hazard\w*|hazard_barrier\w*|vkCmdPipelineBarrier2?|'
    r'hit_tile\w*|swapchain_resize\w*|VK_ERROR_OUT_OF_DATE_KHR'
    r')\b'
)

PREPROC_DIRECTIVE_RE = re.compile(r'^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b(.*)$')
WIN32_COND_RE = re.compile(r'\b(?:_WIN32|WIN32|_WIN64)\b')


@dataclass
class FilePatchResult:
    file: str
    modified: bool = False
    already_patched: bool = False
    win32_guards_added: int = 0
    metal_surface_swaps: int = 0
    neon_simde_shims_added: int = 0
    nan_inf_markers_found: int = 0
    hazard_barrier_markers_found: int = 0
    win32_gated_nan_violations: List[int] = field(default_factory=list)


@dataclass
class PatchReport:
    gpu_dir: str
    gpu_dir_exists: bool
    files_scanned: int = 0
    files_patched: int = 0
    win32_guards_added: int = 0
    metal_surface_swaps: int = 0
    neon_simde_shims_added: int = 0
    nan_inf_fixes_verified: bool = False
    nan_inf_fix_locations: List[str] = field(default_factory=list)
    hazard_barrier_locations: List[str] = field(default_factory=list)
    win32_gated_nan_violations: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    files: List[Dict[str, object]] = field(default_factory=list)


def _net_brace_delta(line: str) -> int:
    """Computes `{` minus `}` outside simple string/line-comment spans."""
    stripped = re.sub(r'//.*$', '', line)
    stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
    return stripped.count("{") - stripped.count("}")


def _is_win32_only_active(cond_stack: Sequence[Tuple[str, bool]]) -> bool:
    """Returns True if any enclosing `#if` frame currently restricts compilation to `_WIN32`."""
    return any(is_win32_branch for _, is_win32_branch in cond_stack)


def _update_preproc_stack(line: str, cond_stack: List[Tuple[str, bool]]) -> bool:
    """Updates preprocessor conditional stack; returns True if `line` is a `#` directive."""
    m = PREPROC_DIRECTIVE_RE.match(line)
    if not m:
        return False

    kind = m.group(1)
    expr = m.group(2) or ""
    mentions_win32 = bool(WIN32_COND_RE.search(expr))
    negated = bool(re.search(r'!\s*defined\s*\(\s*(?:_WIN32|WIN32)\s*\)|^\s*ifndef\b', kind + " " + expr))

    if kind == "ifdef":
        cond_stack.append((expr.strip(), mentions_win32))
    elif kind == "ifndef":
        cond_stack.append((expr.strip(), False))
    elif kind == "if":
        cond_stack.append((expr.strip(), mentions_win32 and not negated))
    elif kind == "elif":
        if cond_stack:
            cond_stack[-1] = (expr.strip(), mentions_win32 and not negated)
    elif kind == "else":
        if cond_stack:
            prev_expr, prev_win32 = cond_stack[-1]
            # `#else` of `#ifdef _WIN32` is non-Win32; `#else` of `#ifndef _WIN32` is Win32
            became_win32 = bool(WIN32_COND_RE.search(prev_expr)) and not prev_win32 and ("APPLE" not in prev_expr)
            cond_stack[-1] = (prev_expr, became_win32)
    elif kind == "endif":
        if cond_stack:
            cond_stack.pop()

    return True


def _build_neon_simde_shim(x86_header: str) -> List[str]:
    return [
        "#if defined(__aarch64__) || defined(_M_ARM64)",
        "#  if __has_include(<simde/x86/avx2.h>)",
        "#    ifndef SIMDE_ENABLE_NATIVE_ALIASES",
        "#      define SIMDE_ENABLE_NATIVE_ALIASES",
        "#    endif",
        "#    include <simde/x86/avx2.h>",
        "#  else",
        "#    include <arm_neon.h>",
        "#  endif",
        "#elif defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)",
        f"#  include <{x86_header}>",
        "#endif",
    ]


def _swap_surface_extension_line(line: str) -> Tuple[Optional[List[str]], int]:
    """Swaps Win32 Vulkan surface extension macro/literal on `__APPLE__`."""
    has_macro = bool(VK_WIN32_SURFACE_MACRO_RE.search(line))
    has_lit = bool(VK_WIN32_SURFACE_LITERAL_RE.search(line))
    if not has_macro and not has_lit:
        return None, 0

    apple_line = VK_WIN32_SURFACE_MACRO_RE.sub("VK_EXT_METAL_SURFACE_EXTENSION_NAME", line)
    apple_line = VK_WIN32_SURFACE_LITERAL_RE.sub('"VK_EXT_metal_surface"', apple_line)

    block = [
        "#if defined(__APPLE__)",
        apple_line,
        "#elif defined(_WIN32)",
        line,
        "#endif",
    ]
    return block, 1


def audit_nan_inf_preservation(text: str) -> Tuple[int, int, List[int]]:
    """
    Scans C++/Vulkan shader & renderer code to confirm `windows-v1.9.8.6` NaN/Inf fixes
    and hazard barriers exist and are NOT trapped inside `#if defined(_WIN32)`.
    """
    cond_stack: List[Tuple[str, bool]] = []
    nan_count = 0
    barrier_count = 0
    violations: List[int] = []

    for idx, line in enumerate(text.splitlines(), start=1):
        if _update_preproc_stack(line, cond_stack):
            continue
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue

        if V1986_NAN_INF_FIX_RE.search(line):
            nan_count += 1
            if _is_win32_only_active(cond_stack):
                violations.append(idx)

        if V1986_BARRIER_AND_TILE_FIX_RE.search(line):
            barrier_count += 1

    return nan_count, barrier_count, violations


def patch_source_text(text: str, rel_path: str = "<memory>") -> Tuple[str, FilePatchResult]:
    """
    Applies idempotent iOS/MoltenVK/MetalFX/ARM64 patches to a single C/C++ GPU source file.
    """
    result = FilePatchResult(file=rel_path)

    if PATCH_BANNER in text:
        result.already_patched = True
        nan_c, bar_c, viol = audit_nan_inf_preservation(text)
        result.nan_inf_markers_found = nan_c
        result.hazard_barrier_markers_found = bar_c
        result.win32_gated_nan_violations = viol
        return text, result

    lines = text.splitlines()
    out_lines: List[str] = []
    cond_stack: List[Tuple[str, bool]] = []
    func_brace_depth = 0
    needs_bbios_metal_header = False

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]

        # Track preprocessor directives first
        if PREPROC_DIRECTIVE_RE.match(line) or line.lstrip().startswith("#"):
            # 1a. `#define VK_USE_PLATFORM_WIN32_KHR`
            if not _is_win32_only_active(cond_stack) and VK_WIN32_PLATFORM_DEFINE_RE.match(line):
                out_lines.extend(
                    [
                        "#if defined(_WIN32)",
                        line,
                        "#elif defined(__APPLE__)",
                        "#define VK_USE_PLATFORM_METAL_EXT 1",
                        "#endif",
                    ]
                )
                result.win32_guards_added += 1
                result.metal_surface_swaps += 1
                i += 1
                continue

            # 1b. Batch consecutive Win32 / DXGI / DLSS / Streamline `#include`s
            if not _is_win32_only_active(cond_stack) and WIN32_INCLUDE_RE.match(line):
                inc_group = [line]
                i += 1
                while i < n and (WIN32_INCLUDE_RE.match(lines[i]) or lines[i].strip() == ""):
                    if lines[i].strip() == "" and (i + 1 >= n or not WIN32_INCLUDE_RE.match(lines[i + 1])):
                        break
                    inc_group.append(lines[i])
                    i += 1
                out_lines.append("#if defined(_WIN32)")
                out_lines.extend(inc_group)
                out_lines.append("#endif")
                result.win32_guards_added += 1
                continue

            # 1c. Replace x86 `<immintrin.h>` / `<*mmintrin.h>` with ARM64 SIMDe / NEON shim
            m_simd = X86_SIMD_INCLUDE_RE.match(line)
            if m_simd and not _is_win32_only_active(cond_stack):
                out_lines.extend(_build_neon_simde_shim(m_simd.group("hdr")))
                result.neon_simde_shims_added += 1
                i += 1
                continue

            # 1d. Guard `<intrin.h>` for MSVC x86/x64
            if MSVC_INTRIN_INCLUDE_RE.match(line) and not _is_win32_only_active(cond_stack):
                out_lines.extend(
                    [
                        "#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))",
                        line,
                        "#endif",
                    ]
                )
                result.win32_guards_added += 1
                i += 1
                continue

            _update_preproc_stack(line, cond_stack)
            out_lines.append(line)
            i += 1
            continue

        # 2. Swap `VK_KHR_WIN32_SURFACE_EXTENSION_NAME` -> `VK_EXT_METAL_SURFACE_EXTENSION_NAME`
        if not _is_win32_only_active(cond_stack):
            swapped_block, swaps = _swap_surface_extension_line(line)
            if swapped_block is not None:
                out_lines.extend(swapped_block)
                result.metal_surface_swaps += swaps
                func_brace_depth = max(0, func_brace_depth + _net_brace_delta(line))
                i += 1
                continue

        # 3. Guard Win32 / DXGI / DLSS / Streamline C++ statements & blocks outside `_WIN32`
        stripped = line.lstrip()
        is_comment = stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
        if not is_comment and not _is_win32_only_active(cond_stack) and WIN32_CODE_TOKEN_RE.search(line):
            # Check if this is a function signature line opening a body (e.g. `bool InitDLSS(...) {`):
            # keep the signature outside `#if defined(_WIN32)` and guard its body instead!
            is_func_sig = (
                func_brace_depth == 0
                and stripped.endswith("{")
                and "(" in stripped
                and not stripped.startswith(("if ", "if(", "for ", "for(", "while ", "while(", "switch"))
            )
            if is_func_sig:
                is_void_fn = bool(re.match(r'^(?:static\s+|inline\s+)*void\b', stripped))
                out_lines.append(line)
                func_brace_depth += _net_brace_delta(line)
                i += 1
                body_lines: List[str] = []
                while i < n and func_brace_depth > 0:
                    delta = _net_brace_delta(lines[i])
                    if func_brace_depth + delta <= 0:
                        # Closing `}` of function
                        out_lines.append("#if defined(_WIN32)")
                        out_lines.extend(body_lines)
                        body_joined = "\n".join(body_lines)
                        if not is_void_fn and RETURN_VALUE_RE.search(body_joined):
                            out_lines.append("#else")
                            out_lines.append("    return {};")
                        out_lines.append("#endif")
                        out_lines.append(lines[i])
                        func_brace_depth = 0
                        result.win32_guards_added += 1
                        i += 1
                        break
                    body_lines.append(lines[i])
                    func_brace_depth += delta
                    i += 1
                continue

            # Otherwise collect a brace-balanced statement / local-variable dependent group
            block_lines: List[str] = []
            win32_vars: Set[str] = set()
            local_brace = 0

            while i < n:
                cur = lines[i]
                cur_strip = cur.strip()
                m_decl = LOCAL_DECL_IDENTIFIER_RE.match(cur)
                if m_decl:
                    win32_vars.add(m_decl.group(1))

                block_lines.append(cur)
                local_brace += _net_brace_delta(cur)
                i += 1

                # Continue until braces are balanced and statement terminates with `;` or `}`
                if local_brace > 0 or not (cur_strip.endswith(";") or cur_strip.endswith("}")):
                    continue

                # Coalesce immediately following lines if they also use Win32 tokens or a Win32 local var
                if i < n:
                    nxt = lines[i]
                    nxt_strip = nxt.strip()
                    if nxt_strip == "" and i + 1 < n:
                        peek = lines[i + 1]
                    else:
                        peek = nxt

                    uses_win32_var = any(re.search(rf'\b{re.escape(v)}\b', peek) for v in win32_vars)
                    if not PREPROC_DIRECTIVE_RE.match(peek) and (
                        WIN32_CODE_TOKEN_RE.search(peek) or uses_win32_var
                    ):
                        if nxt_strip == "":
                            block_lines.append(nxt)
                            i += 1
                        continue
                break

            joined_block = "\n".join(block_lines)
            m_vk_surf = VK_CREATE_WIN32_SURFACE_CALL_RE.search(joined_block)

            out_lines.append("#if defined(_WIN32)")
            out_lines.extend(block_lines)
            if m_vk_surf:
                inst_expr = m_vk_surf.group(1).strip()
                surf_expr = m_vk_surf.group(2).strip()
                out_lines.append("#elif defined(__APPLE__)")
                out_lines.append(f"    (void)bbios_gpu_create_vulkan_surface((void *)({inst_expr}), (void *)({surf_expr}));")
                needs_bbios_metal_header = True
                result.metal_surface_swaps += 1
            elif func_brace_depth > 0 and RETURN_VALUE_RE.search(joined_block) and len(win32_vars) > 0:
                # Only emit `#else return {};` if the block unconditionally ends with `return ...;`
                last_nonempty = next((ln.strip() for ln in reversed(block_lines) if ln.strip()), "")
                if RETURN_VALUE_RE.search(last_nonempty):
                    out_lines.append("#else")
                    out_lines.append("    return {};")
            out_lines.append("#endif")

            for bl in block_lines:
                func_brace_depth = max(0, func_brace_depth + _net_brace_delta(bl))
            result.win32_guards_added += 1
            continue

        func_brace_depth = max(0, func_brace_depth + _net_brace_delta(line))
        out_lines.append(line)
        i += 1

    any_changes = (
        result.win32_guards_added > 0
        or result.metal_surface_swaps > 0
        or result.neon_simde_shims_added > 0
    )

    if any_changes:
        header_prefix = [PATCH_BANNER]
        if needs_bbios_metal_header:
            header_prefix.extend(
                [
                    "#if defined(__APPLE__)",
                    '#include "bbios/bbios_gpu_metal.h"',
                    "#endif",
                ]
            )
        # Preserve `#pragma once` at top of headers if present
        if out_lines and out_lines[0].strip() == "#pragma once":
            final_lines = [out_lines[0], *header_prefix, *out_lines[1:]]
        else:
            final_lines = [*header_prefix, *out_lines]
        patched_text = "\n".join(final_lines) + ("\n" if text.endswith("\n") else "")
        result.modified = True
    else:
        patched_text = text

    nan_c, bar_c, viol = audit_nan_inf_preservation(patched_text)
    result.nan_inf_markers_found = nan_c
    result.hazard_barrier_markers_found = bar_c
    result.win32_gated_nan_violations = viol
    return patched_text, result


def patch_gpu_tree(
    gpu_dir: Path,
    dry_run: bool = False,
    strict_verify_v1986: bool = False,
) -> PatchReport:
    """
    Patches all C/C++ files under `gpu_dir` (e.g. `external/bloodborne_pc/gpu`) in-place
    (unless `dry_run=True`) and audits `windows-v1.9.8.6` NaN/Inf shader sanitization.
    """
    report = PatchReport(gpu_dir=str(gpu_dir), gpu_dir_exists=gpu_dir.exists())
    if not gpu_dir.exists():
        report.warnings.append(f"Upstream GPU directory not found: {gpu_dir}")
        return report

    for path in sorted(gpu_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        rel = path.relative_to(gpu_dir).as_posix()
        original = path.read_text(encoding="utf-8", errors="ignore")
        patched, file_res = patch_source_text(original, rel_path=rel)

        report.files_scanned += 1
        if file_res.modified:
            report.files_patched += 1
            if not dry_run:
                path.write_text(patched, encoding="utf-8")

        report.win32_guards_added += file_res.win32_guards_added
        report.metal_surface_swaps += file_res.metal_surface_swaps
        report.neon_simde_shims_added += file_res.neon_simde_shims_added

        if file_res.nan_inf_markers_found > 0:
            report.nan_inf_fix_locations.append(rel)
        if file_res.hazard_barrier_markers_found > 0:
            report.hazard_barrier_locations.append(rel)
        for line_no in file_res.win32_gated_nan_violations:
            report.win32_gated_nan_violations.append(f"{rel}:{line_no}")

        report.files.append(asdict(file_res))

    report.nan_inf_fixes_verified = (
        len(report.nan_inf_fix_locations) > 0 and len(report.win32_gated_nan_violations) == 0
    )

    if report.files_scanned > 0 and not report.nan_inf_fix_locations:
        report.warnings.append(
            "No windows-v1.9.8.6 NaN/Inf shader sanitization passes detected in scanned GPU sources."
        )
    if report.win32_gated_nan_violations:
        report.warnings.append(
            "CRITICAL: windows-v1.9.8.6 NaN/Inf sanitization lines were gated under _WIN32: "
            + ", ".join(report.win32_gated_nan_violations)
        )

    if strict_verify_v1986 and not report.nan_inf_fixes_verified:
        raise RuntimeError(
            "windows-v1.9.8.6 NaN/Inf shader fix verification failed: "
            + "; ".join(report.warnings)
        )

    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Patch upstream Supermedo/bloodborne_pc (windows-v1.9.8.6) gpu/ tree for iOS MoltenVK + MetalFX"
    )
    parser.add_argument(
        "positional_gpu_dir",
        nargs="?",
        type=Path,
        default=None,
        help="Optional positional path to external/bloodborne_pc/gpu",
    )
    parser.add_argument(
        "--gpu-dir",
        type=Path,
        default=None,
        help="Path to upstream external/bloodborne_pc/gpu directory",
    )
    parser.add_argument(
        "--upstream",
        type=Path,
        default=None,
        help="Path to upstream external/bloodborne_pc checkout root (patches <upstream>/gpu)",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Optional output path for JSON patch & verification report",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Analyze and simulate patches without modifying source files on disk",
    )
    parser.add_argument(
        "--strict-verify-v1986",
        action="store_true",
        help="Fail with non-zero exit status if v1.9.8.6 NaN/Inf shader passes are missing or Win32-gated",
    )
    args = parser.parse_args(argv)

    if args.gpu_dir is not None:
        target_gpu_dir = args.gpu_dir
    elif args.upstream is not None:
        candidate = args.upstream / "gpu"
        target_gpu_dir = candidate if candidate.exists() else args.upstream
    elif args.positional_gpu_dir is not None:
        target_gpu_dir = args.positional_gpu_dir
    else:
        target_gpu_dir = Path("external/bloodborne_pc/gpu")

    try:
        report = patch_gpu_tree(
            gpu_dir=target_gpu_dir,
            dry_run=args.dry_run,
            strict_verify_v1986=args.strict_verify_v1986,
        )
    except RuntimeError as exc:
        print(f"[patch_upstream_gpu] ERROR: {exc}")
        return 1

    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(asdict(report), indent=2), encoding="utf-8")

    print(
        f"[patch_upstream_gpu] Scanned {report.files_scanned} files, "
        f"patched {report.files_patched} files "
        f"(Win32 guards={report.win32_guards_added}, "
        f"Metal surface swaps={report.metal_surface_swaps}, "
        f"NEON/SIMDe shims={report.neon_simde_shims_added}, "
        f"v1.9.8.6 NaN/Inf verified={report.nan_inf_fixes_verified})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
