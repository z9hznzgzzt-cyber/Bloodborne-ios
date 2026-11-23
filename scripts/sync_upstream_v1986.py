#!/usr/bin/env python3
"""
Upstream Auditor for Supermedo/bloodborne_pc (tag: windows-v1.9.8.6).

Scans an upstream checkout of `Supermedo/bloodborne_pc` and classifies source files into:
  1. `portable`: Ready to compile for iOS ARM64 with Clang.
  2. `win32_api_dep`: Uses Win32 APIs (VirtualAlloc2, SRWLOCK, wepoll, DXGI, DLSS) -> map to `src/platform/ios_*`.
  3. `x86_64_arch_dep`: Uses x86-64 intrinsics/inline asm/direct RIP jumps -> map to `src/cpu/bbcpu_arm64_bridge.c`.
  4. `vulkan_moltenvk_ready`: Vulkan 1.3 renderer files (`gpu/`) ready to bind via MoltenVK + MetalFX.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Dict, List

WIN32_PATTERNS = re.compile(
    r"\b(windows\.h|VirtualAlloc|VirtualAlloc2|MapViewOfFile3|AddVectoredExceptionHandler|"
    r"SRWLOCK|CreateThread|GetModuleHandle|dxgi|sl_dlss|nvngx)\b",
    re.IGNORECASE,
)

X86_PATTERNS = re.compile(
    r"\b(__cpuid|_xgetbv|__readgsqword|__writegsqword|immintrin\.h|_mm256_|__asm__|asm\s+volatile)\b"
)

VULKAN_PATTERNS = re.compile(r"\b(vulkan\.h|VkDevice|VkCommandBuffer|vkCmd)\b")

SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}


def classify_source_text(text: str, rel_path: str) -> List[str]:
    tags: List[str] = []
    if WIN32_PATTERNS.search(text):
        tags.append("win32_api_dep")
    if X86_PATTERNS.search(text):
        tags.append("x86_64_arch_dep")
    if VULKAN_PATTERNS.search(text) or rel_path.replace("\\", "/").startswith("gpu/"):
        tags.append("vulkan_moltenvk_ready")
    if not tags:
        tags.append("portable")
    return tags


def audit_upstream_tree(upstream_root: Path) -> Dict[str, object]:
    summary: Dict[str, int] = {
        "portable": 0,
        "win32_api_dep": 0,
        "x86_64_arch_dep": 0,
        "vulkan_moltenvk_ready": 0,
    }
    files_report: List[Dict[str, object]] = []

    if not upstream_root.exists():
        return {
            "upstream_found": False,
            "upstream_path": str(upstream_root),
            "summary": summary,
            "files": [],
        }

    for path in sorted(upstream_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SOURCE_EXTS:
            continue
        rel = path.relative_to(upstream_root).as_posix()
        if rel.startswith(".git/"):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        tags = classify_source_text(content, rel)
        for t in tags:
            summary[t] = summary.get(t, 0) + 1
        files_report.append({"file": rel, "classifications": tags})

    return {
        "upstream_found": True,
        "upstream_path": str(upstream_root),
        "summary": summary,
        "total_scanned": len(files_report),
        "files": files_report,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Supermedo/bloodborne_pc (windows-v1.9.8.6) for iOS port")
    parser.add_argument("--upstream", type=Path, required=True, help="Path to external/bloodborne_pc")
    parser.add_argument("--report", type=Path, required=True, help="Output JSON report path")
    args = parser.parse_args()

    result = audit_upstream_tree(args.upstream)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Audit complete -> {args.report} (scanned {result.get('total_scanned', 0)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
