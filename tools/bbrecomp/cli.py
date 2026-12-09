"""
Command-Line Driver for Bloodborne-iOS Static AOT Recompiler (`tools.bbrecomp.cli`).

Usage:
    python -m tools.bbrecomp.cli --eboot external/local_dump/eboot.bin --out-dir build/aot_preview --max-funcs 600
"""

from __future__ import annotations

import argparse
import json
import struct
import time
from collections import deque
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from .c_emitter import emit_aot_shards_and_registry
from .dynlib_imports import analyze_dynlib_imports
from .ehframe_analyzer import DiscoveredFunction, analyze_functions
from .fself_loader import load_eboot_binary
from .x64_lifter import FunctionLiftResult, decode_and_lift_one, lift_function


def _expand_call_graph_bfs(
    image,
    func_map: Dict[int, DiscoveredFunction],
    roots: Iterable[int],
    *,
    max_nodes: int,
    already_selected: Optional[Set[int]] = None,
) -> List[int]:
    """Performs bounded BFS over decoded direct `CALL rel32` / `JMP rel32` edges from `roots`."""
    visited: List[int] = []
    seen: Set[int] = set(already_selected) if already_selected else set()
    q: deque[int] = deque()

    for r in roots:
        if r in func_map and r not in seen:
            q.append(r)

    while q and len(visited) < max_nodes:
        rva = q.popleft()
        if rva in seen or rva not in func_map:
            continue
        seen.add(rva)
        visited.append(rva)

        fn = func_map[rva]
        code_view = image.get_vaddr_view(fn.start_rva, fn.size)
        pos = 0
        while pos < len(code_view):
            inst = decode_and_lift_one(
                code_view,
                pos,
                fn.start_rva + pos,
                func_start_rva=fn.start_rva,
                func_end_rva=fn.end_rva,
                emitted_rvas=set(),
            )
            if inst.size == 5 and code_view[pos] in (0xE8, 0xE9):
                rel32 = struct.unpack_from("<i", code_view, pos + 1)[0]
                target = (fn.start_rva + pos + 5 + rel32) & 0xFFFFFFFFFFFFFFFF
                if target in func_map and target not in seen:
                    q.append(target)
            pos += inst.size

    return visited


def _detect_main_from_start(image, entry_rva: int, func_map: Dict[int, DiscoveredFunction]) -> int:
    """Identifies `main()` RVA from Orbis CRT `_start` (the last non-PLT `CALL rel32` before `mov ebx, eax`)."""
    if entry_rva not in func_map:
        return 0
    fn = func_map[entry_rva]
    view = image.get_vaddr_view(fn.start_rva, fn.size)
    pos = 0
    last_code_call = 0
    while pos < len(view):
        inst = decode_and_lift_one(
            view,
            pos,
            fn.start_rva + pos,
            func_start_rva=fn.start_rva,
            func_end_rva=fn.end_rva,
            emitted_rvas=set(),
        )
        if inst.size == 5 and view[pos] == 0xE8:
            rel32 = struct.unpack_from("<i", view, pos + 1)[0]
            target = (fn.start_rva + pos + 5 + rel32) & 0xFFFFFFFFFFFFFFFF
            callee = func_map.get(target)
            if callee is not None and callee.source != "plt_stub" and target != entry_rva:
                last_code_call = target
        # Orbis `_start` stores `main` return value via `89 c3` (`mov ebx, eax`) immediately after `call main`
        if inst.size == 2 and bytes(view[pos : pos + 2]) == b"\x89\xc3" and last_code_call > 0:
            return last_code_call
        pos += inst.size
    return last_code_call


def run_pipeline(
    eboot_path: Path,
    out_dir: Path,
    *,
    max_funcs: int = 600,
    funcs_per_shard: int = 64,
    seed_rvas: Optional[List[int]] = None,
) -> Dict[str, object]:
    t0 = time.perf_counter()
    raw_file_size = eboot_path.stat().st_size
    image = load_eboot_binary(eboot_path)

    # 1. Scan Orbis dynamic imports (`PT_DYNAMIC` + `PT_SCE_DYNLIBDATA`) + `.init_array` / `.ctors`
    dynlib = analyze_dynlib_imports(image)

    all_ctor_rvas = list(dynlib.init_array_rvas) + list(dynlib.ctors_rvas)
    extra_roots = [
        *[r for r in (image.entry_rva, dynlib.dt_init_rva, dynlib.dt_fini_rva) if r > 0],
        *all_ctor_rvas,
    ]

    # 2. Index 100% of `.eh_frame_hdr` / `.eh_frame` functions + `CALL rel32` helpers/PLT stubs
    catalog = analyze_functions(image, discover_calls=True, extra_roots=extra_roots)
    func_map = catalog.get_by_rva()

    main_rva = _detect_main_from_start(image, image.entry_rva, func_map)

    # 3. Build Headless Boot Slice:
    #    - Phase A: `_start` -> `_init` -> `main()` reachable direct `CALL rel32` tree (VideoOut/Gnm/Kernel/Fios2 init)
    #    - Phase B: Global C++ constructors (`.init_array` + `.ctors` in exact `_init` execution order) + their callees
    #    - Phase C: Sequential fill from start of `.text` if budget remains
    main_tree_rvas: List[int] = []
    ctor_slice_rvas: List[int] = []

    if max_funcs <= 0 or max_funcs >= len(catalog.functions):
        selected_funcs = list(catalog.functions)
        main_tree_rvas = [r for r in (image.entry_rva, dynlib.dt_init_rva, main_rva) if r in func_map]
        ctor_slice_rvas = [r for r in all_ctor_rvas if r in func_map]
    else:
        selected_rvas: Set[int] = set()
        # Priority runtime-profiled seeds (e.g. Heartbeat RVAs from live iOS device)
        if seed_rvas:
            sorted_starts = [fn.start_rva for fn in catalog.functions]
            import bisect
            resolved_seeds: List[int] = []
            for raw_rva in seed_rvas:
                idx = bisect.bisect_right(sorted_starts, raw_rva) - 1
                if 0 <= idx < len(catalog.functions):
                    fn_s = catalog.functions[idx]
                    if fn_s.start_rva <= raw_rva < fn_s.start_rva + max(fn_s.size, 1):
                        if fn_s.start_rva not in resolved_seeds:
                            resolved_seeds.append(fn_s.start_rva)
            if resolved_seeds:
                seed_budget = max(len(resolved_seeds), int(max_funcs * 0.45))
                seed_slice = _expand_call_graph_bfs(
                    image,
                    func_map,
                    resolved_seeds,
                    max_nodes=min(seed_budget, max_funcs),
                    already_selected=selected_rvas,
                )
                selected_rvas.update(seed_slice)

        boot_roots = [r for r in (image.entry_rva, dynlib.dt_init_rva, main_rva, dynlib.dt_fini_rva) if r > 0]
        # Allocate ~60% of remaining budget to `_start` + `_init` + `main()` bootstrap call tree when `.ctors` exist, else 75%
        avail_after_seeds = max(0, max_funcs - len(selected_rvas))
        main_budget = int(avail_after_seeds * 0.60) if all_ctor_rvas else int(avail_after_seeds * 0.75)
        main_budget = max(min(64, avail_after_seeds), min(main_budget, avail_after_seeds))

        main_tree_rvas = _expand_call_graph_bfs(
            image,
            func_map,
            boot_roots,
            max_nodes=main_budget,
            already_selected=selected_rvas,
        )
        selected_rvas.update(main_tree_rvas)

        if all_ctor_rvas and len(selected_rvas) < max_funcs:
            rem_budget = max_funcs - len(selected_rvas)
            # Interleave execution-ordered `.ctors` roots + their immediate callees via BFS
            ctor_seed_count = max(1, (rem_budget * 2) // 3)
            ctor_slice_rvas = _expand_call_graph_bfs(
                image,
                func_map,
                all_ctor_rvas[:ctor_seed_count],
                max_nodes=rem_budget,
                already_selected=selected_rvas,
            )
            selected_rvas.update(ctor_slice_rvas)

            # Top up with additional execution-ordered `.ctors` if BFS finished early
            if len(selected_rvas) < max_funcs:
                extra_ctors = _expand_call_graph_bfs(
                    image,
                    func_map,
                    all_ctor_rvas[ctor_seed_count:],
                    max_nodes=max_funcs - len(selected_rvas),
                    already_selected=selected_rvas,
                )
                ctor_slice_rvas.extend(extra_ctors)
                selected_rvas.update(extra_ctors)

        # Fill any remaining budget sequentially from start of catalog
        for fn in catalog.functions:
            if len(selected_rvas) >= max_funcs:
                break
            selected_rvas.add(fn.start_rva)

        selected_funcs = [func_map[r] for r in sorted(selected_rvas)]

    emitted_rvas = {fn.start_rva for fn in selected_funcs}

    # 4. Lift selected functions to C17
    lifted_results: List[FunctionLiftResult] = []
    total_insts = 0
    total_lifted_insts = 0
    total_fallback_insts = 0
    agg_fallbacks: Dict[str, int] = {}

    for fn in selected_funcs:
        code_slice = image.get_vaddr_view(fn.start_rva, fn.size)
        res = lift_function(
            fn,
            code_slice,
            emitted_rvas=emitted_rvas,
            got_imports=dynlib.got_jump_slots,
        )
        lifted_results.append(res)
        total_insts += len(res.instructions)
        total_lifted_insts += res.lifted_inst_count
        total_fallback_insts += res.fallback_inst_count
        for k, v in res.fallback_opcodes.items():
            agg_fallbacks[k] = agg_fallbacks.get(k, 0) + v

    # 5. Emit C17 shards + sorted registry
    out_dir.mkdir(parents=True, exist_ok=True)
    emitted = emit_aot_shards_and_registry(
        lifted_results,
        out_dir,
        funcs_per_shard=funcs_per_shard,
    )

    coverage_pct = round((total_lifted_insts * 100.0 / total_insts), 2) if total_insts > 0 else 100.0
    elapsed_sec = round(time.perf_counter() - t0, 3)

    # 6. Write `eboot_manifest.json`
    manifest = {
        "source_binary": str(eboot_path),
        "file_size_bytes": raw_file_size,
        "container_format": image.format_type,
        "elf_type": hex(image.elf_type),
        "machine": image.machine,
        "entry_rva": hex(image.entry_rva),
        "dt_init_rva": hex(dynlib.dt_init_rva),
        "dt_fini_rva": hex(dynlib.dt_fini_rva),
        "main_rva": hex(main_rva) if main_rva > 0 else None,
        "tls": {
            "vaddr": hex(image.tls_vaddr),
            "filesz": image.tls_filesz,
            "memsz": image.tls_memsz,
            "memsz_hex": hex(image.tls_memsz),
        },
        "global_constructors": {
            "init_array_count": len(dynlib.init_array_rvas),
            "ctors_start_rva": hex(dynlib.ctors_start_rva) if dynlib.ctors_start_rva else None,
            "ctors_end_rva": hex(dynlib.ctors_end_rva) if dynlib.ctors_end_rva else None,
            "ctors_count": len(dynlib.ctors_rvas),
            "total_global_constructors": len(all_ctor_rvas),
            "first_16_executed_rvas": [hex(r) for r in all_ctor_rvas[:16]],
        },
        "segments": [
            {
                "index": p.index,
                "p_type": hex(p.p_type),
                "p_flags": hex(p.p_flags),
                "vaddr": hex(p.p_vaddr),
                "filesz": p.p_filesz,
                "memsz": p.p_memsz,
                "align": hex(p.p_align),
            }
            for p in image.phdrs
        ],
        "function_catalog": {
            "eh_frame_hdr_rva": hex(catalog.eh_frame_hdr_rva),
            "eh_frame_rva": hex(catalog.eh_frame_rva),
            "total_cies": catalog.total_cies,
            "total_raw_fdes": catalog.total_raw_fdes,
            "eh_frame_functions": catalog.eh_frame_function_count,
            "call_discovered_helpers": catalog.call_discovered_count,
            "plt_stubs": catalog.plt_stub_count,
            "total_cataloged_functions": len(catalog.functions),
            "total_cataloged_code_bytes": sum(f.size for f in catalog.functions),
        },
        "aot_lift_summary": {
            "functions_emitted": emitted.total_functions,
            "boot_main_tree_functions": len(main_tree_rvas),
            "boot_ctor_tree_functions": len(ctor_slice_rvas),
            "shards_emitted": len(emitted.shard_paths),
            "shard_files": [p.name for p in emitted.shard_paths],
            "registry_file": emitted.registry_path.name,
            "total_instructions_decoded": total_insts,
            "natively_lifted_instructions": total_lifted_insts,
            "fallback_trap_instructions": total_fallback_insts,
            "instruction_lift_coverage_pct": coverage_pct,
            "top_fallback_mnemonics": dict(
                sorted(agg_fallbacks.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
            ),
            "elapsed_seconds": elapsed_sec,
        },
    }
    (out_dir / "eboot_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    # 7. Write `eboot_imports.json`
    grouped_syms = dynlib.symbols_by_module()
    total_nids = len(dynlib.imported_symbols)
    resolved_nids = dynlib.resolved_nid_count
    resolution_pct = round((resolved_nids * 100.0 / total_nids), 2) if total_nids > 0 else 100.0

    imports_doc = {
        "needed_prx_count": len(dynlib.needed_prx),
        "needed_prx": dynlib.needed_prx,
        "import_module_count": len(dynlib.import_modules),
        "import_library_count": len(dynlib.import_libraries),
        "active_imported_module_count": len(grouped_syms),
        "total_imported_nids": total_nids,
        "resolved_nid_count": resolved_nids,
        "nid_resolution_pct": resolution_pct,
        "jmprel_plt_slots": dynlib.jmprel_count,
        "rela_entries": dynlib.rela_count,
        "nid_counts_by_module": dynlib.counts_by_module(),
        "modules": {
            mod: [
                {
                    "nid": s.nid,
                    "library": s.library_name,
                    "resolved_name": s.resolved_name,
                    "plt_rva": hex(s.plt_rva) if s.plt_rva is not None else None,
                    "got_rva": hex(s.got_rva) if s.got_rva is not None else None,
                    "data_rva": hex(s.data_rva) if s.data_rva is not None else None,
                }
                for s in syms
            ]
            for mod, syms in grouped_syms.items()
        },
    }
    (out_dir / "eboot_imports.json").write_text(json.dumps(imports_doc, indent=2), encoding="utf-8")

    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Bloodborne-iOS Static x86-64 -> C17 AOT Recompiler")
    parser.add_argument("--eboot", type=Path, required=True, help="Path to PS4 FSELF or ELF64 eboot.bin")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for manifests & C17 shards")
    parser.add_argument(
        "--max-funcs",
        type=int,
        default=600,
        help="Max functions to emit into C17 shards (boot slice: _start + _init + main + .ctors; <=0 lifts all)",
    )
    parser.add_argument(
        "--funcs-per-shard",
        type=int,
        default=64,
        help="Number of C17 functions per emitted aot_shard_XXX.c file",
    )
    parser.add_argument(
        "--seed-rvas",
        type=str,
        default="",
        help="Comma-separated hex/int runtime RVAs to prioritize via call-graph BFS",
    )
    args = parser.parse_args()

    parsed_seeds: Optional[List[int]] = None
    if args.seed_rvas.strip():
        parsed_seeds = [int(tok.strip(), 0) for tok in args.seed_rvas.split(",") if tok.strip()]

    manifest = run_pipeline(
        args.eboot,
        args.out_dir,
        max_funcs=args.max_funcs,
        funcs_per_shard=args.funcs_per_shard,
        seed_rvas=parsed_seeds,
    )
    print(json.dumps(manifest["global_constructors"], indent=2))
    print(json.dumps(manifest["aot_lift_summary"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
