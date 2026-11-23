"""
DWARF `.eh_frame_hdr` / `.eh_frame` & Direct `CALL rel32` Function Cataloger (`ehframe_analyzer.py`).

Extracts 100% of C/C++ functions from `PT_GNU_EH_FRAME` + `.eh_frame` CIE/FDE
records (supporting DWARF Exception Header pointer encodings such as
`DW_EH_PE_pcrel | DW_EH_PE_sdata4`, `DW_EH_PE_datarel | DW_EH_PE_sdata4`,
`DW_EH_PE_udata4`, `DW_EH_PE_absptr`, LEB128, etc.) and augments the sorted
catalog with non-FDE internal helpers and PLT thunks discovered via `CALL rel32` (`0xE8`).
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from .fself_loader import LoadedEbootImage, PT_GNU_EH_FRAME, PT_INTERP

# DWARF Exception Header value format (low nibble)
DW_EH_PE_absptr = 0x00
DW_EH_PE_uleb128 = 0x01
DW_EH_PE_udata2 = 0x02
DW_EH_PE_udata4 = 0x03
DW_EH_PE_udata8 = 0x04
DW_EH_PE_sleb128 = 0x09
DW_EH_PE_sdata2 = 0x0A
DW_EH_PE_sdata4 = 0x0B
DW_EH_PE_sdata8 = 0x0C

# DWARF Exception Header application base (high nibble & 0x70)
DW_EH_PE_pcrel = 0x10
DW_EH_PE_textrel = 0x20
DW_EH_PE_datarel = 0x30
DW_EH_PE_funcrel = 0x40
DW_EH_PE_aligned = 0x50

DW_EH_PE_indirect = 0x80
DW_EH_PE_omit = 0xFF


@dataclass(frozen=True)
class DiscoveredFunction:
    start_rva: int
    size: int
    source: str  # "eh_frame", "call_target", "plt_stub", "entry"
    name: str

    @property
    def end_rva(self) -> int:
        return self.start_rva + self.size


@dataclass(frozen=True)
class EhFrameCatalog:
    eh_frame_hdr_rva: int
    eh_frame_rva: int
    total_cies: int
    total_raw_fdes: int
    eh_frame_function_count: int
    call_discovered_count: int
    plt_stub_count: int
    functions: List[DiscoveredFunction]

    def get_by_rva(self) -> Dict[int, DiscoveredFunction]:
        return {fn.start_rva: fn for fn in self.functions}


def read_uleb128(buf: memoryview | bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7


def read_sleb128(buf: memoryview | bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if (byte & 0x80) == 0:
            if byte & 0x40:
                result |= -(1 << shift)
            return result, pos


def decode_eh_pointer(
    buf: memoryview | bytes,
    pos: int,
    encoding: int,
    *,
    field_rva: int,
    datarel_base: int = 0,
    ptr_size: int = 8,
) -> Tuple[int, int]:
    """Decodes a DWARF `.eh_frame` / `.eh_frame_hdr` encoded pointer."""
    if encoding == DW_EH_PE_omit:
        return 0, pos

    fmt = encoding & 0x0F
    rel = encoding & 0x70

    if fmt == DW_EH_PE_absptr:
        if ptr_size == 8:
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
        else:
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
    elif fmt == DW_EH_PE_uleb128:
        val, pos = read_uleb128(buf, pos)
    elif fmt == DW_EH_PE_sleb128:
        val, pos = read_sleb128(buf, pos)
    elif fmt == DW_EH_PE_udata2:
        val = struct.unpack_from("<H", buf, pos)[0]
        pos += 2
    elif fmt == DW_EH_PE_udata4:
        val = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
    elif fmt == DW_EH_PE_udata8:
        val = struct.unpack_from("<Q", buf, pos)[0]
        pos += 8
    elif fmt == DW_EH_PE_sdata2:
        val = struct.unpack_from("<h", buf, pos)[0]
        pos += 2
    elif fmt == DW_EH_PE_sdata4:
        val = struct.unpack_from("<i", buf, pos)[0]
        pos += 4
    elif fmt == DW_EH_PE_sdata8:
        val = struct.unpack_from("<q", buf, pos)[0]
        pos += 8
    else:
        raise ValueError(f"Unsupported DWARF pointer value encoding: 0x{encoding:02x}")

    if rel == DW_EH_PE_pcrel:
        val = (field_rva + val) & 0xFFFFFFFFFFFFFFFF
    elif rel == DW_EH_PE_datarel:
        val = (datarel_base + val) & 0xFFFFFFFFFFFFFFFF
    elif rel == 0:
        val = val & 0xFFFFFFFFFFFFFFFF
    else:
        raise ValueError(f"Unsupported DWARF pointer base modifier: 0x{encoding:02x}")

    return val, pos


def decode_eh_range(buf: memoryview | bytes, pos: int, encoding: int, ptr_size: int = 8) -> Tuple[int, int]:
    """Decodes an FDE `address_range` (size uses the low-nibble format of `fde_encoding` without relocation base)."""
    fmt = encoding & 0x0F
    val, next_pos = decode_eh_pointer(buf, pos, fmt, field_rva=0, ptr_size=ptr_size)
    return int(val), next_pos


def parse_eh_frame_stream(
    buf: memoryview | bytes,
    stream_base_rva: int,
    max_end_offset: Optional[int] = None,
) -> Tuple[int, int, List[Tuple[int, int]]]:
    """
    Linearly parses a DWARF `.eh_frame` stream of CIE and FDE records.

    Returns `(num_cies, num_raw_fdes, [(pc_begin_rva, pc_range_bytes), ...])`.
    """
    limit = len(buf) if max_end_offset is None else min(len(buf), max_end_offset)
    pos = 0
    cies_fde_enc: Dict[int, int] = {}
    raw_fdes = 0
    ranges: List[Tuple[int, int]] = []

    while pos + 4 <= limit:
        length = struct.unpack_from("<I", buf, pos)[0]
        if length == 0:
            break
        rec_start = pos
        pos += 4
        if length == 0xFFFFFFFF:
            if pos + 8 > limit:
                break
            length = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8

        rec_end = pos + length
        if rec_end > limit or pos + 4 > rec_end:
            break

        cie_id = struct.unpack_from("<I", buf, pos)[0]
        if cie_id == 0:
            # Common Information Entry (CIE)
            ver = buf[pos + 4]
            aug_start = pos + 5
            aug_end = aug_start
            while aug_end < rec_end and buf[aug_end] != 0:
                aug_end += 1
            aug = bytes(buf[aug_start:aug_end]).decode("ascii", errors="replace")
            p = aug_end + 1
            _, p = read_uleb128(buf, p)  # code_alignment_factor
            _, p = read_sleb128(buf, p)  # data_alignment_factor
            if ver == 1:
                p += 1  # return_address_register (ubyte)
            else:
                _, p = read_uleb128(buf, p)

            fde_enc = DW_EH_PE_absptr
            if aug.startswith("z"):
                aug_len, p = read_uleb128(buf, p)
                aug_end_p = p + aug_len
                for ch in aug[1:]:
                    if p >= aug_end_p:
                        break
                    if ch == "L":
                        p += 1  # lsda_encoding
                    elif ch == "P":
                        p_enc = buf[p]
                        p += 1
                        _, p = decode_eh_pointer(buf, p, p_enc, field_rva=stream_base_rva + p)
                    elif ch == "R":
                        fde_enc = buf[p]
                        p += 1
                    elif ch == "S":
                        pass
                p = aug_end_p

            cies_fde_enc[rec_start] = fde_enc
        else:
            # Frame Description Entry (FDE): cie_pointer is backward offset from current `pos`
            raw_fdes += 1
            cie_offset = pos - cie_id
            fde_enc = cies_fde_enc.get(cie_offset, DW_EH_PE_pcrel | DW_EH_PE_sdata4)
            p = pos + 4
            # Fast path for standard x86-64 PIC encoding (DW_EH_PE_pcrel | DW_EH_PE_sdata4 = 0x1b)
            if fde_enc == 0x1B and p + 8 <= rec_end:
                pc_rel, pc_range = struct.unpack_from("<ii", buf, p)
                pc_begin = (stream_base_rva + p + pc_rel) & 0xFFFFFFFFFFFFFFFF
                if pc_range > 0:
                    ranges.append((pc_begin, pc_range))
            else:
                pc_begin, p = decode_eh_pointer(buf, p, fde_enc, field_rva=stream_base_rva + p)
                pc_range, p = decode_eh_range(buf, p, fde_enc)
                if pc_range > 0:
                    ranges.append((pc_begin, pc_range))

        pos = rec_end

    return len(cies_fde_enc), raw_fdes, ranges


def _estimate_helper_size(code_view: memoryview, start_rel: int, max_size: int) -> int:
    """Estimates exact instruction-aligned size of a non-FDE helper, constructor stub, or PLT thunk."""
    avail = min(max_size, len(code_view) - start_rel)
    if avail <= 0:
        return 0
    # Standard 16-byte PS4 Orbis PLT entry: ff 25 <disp32> 68 <idx32> e9 <rel32>
    if (
        avail >= 16
        and code_view[start_rel] == 0xFF
        and code_view[start_rel + 1] == 0x25
        and code_view[start_rel + 6] == 0x68
        and code_view[start_rel + 11] == 0xE9
    ):
        return 16
    if avail >= 6 and code_view[start_rel] == 0xFF and code_view[start_rel + 1] == 0x25:
        return 6

    # Walk linear control flow to find exact end (`ret` / unconditional tail `jmp`) without chopping multi-byte NOPs
    from .x64_lifter import decode_and_lift_one

    limit = min(avail, 1024)
    sub_view = code_view[start_rel : start_rel + limit]
    pos = 0
    max_branch_rel = 0
    while pos < limit:
        inst = decode_and_lift_one(
            sub_view,
            pos,
            pos,
            func_start_rva=0,
            func_end_rva=limit,
            emitted_rvas=set(),
        )
        if not inst.lifted and inst.mnemonic == "truncated":
            break
        if inst.branch_target_rva is not None and inst.branch_target_rva > max_branch_rel:
            max_branch_rel = inst.branch_target_rva
        pos += inst.size
        if inst.unconditional_stop and pos > max_branch_rel:
            return max(1, pos)

    end = limit
    while end > 1 and code_view[start_rel + end - 1] == 0xCC:
        end -= 1
    return max(1, end)


def _is_plt_stub(code_view: memoryview, start_rel: int) -> bool:
    return (
        start_rel + 6 <= len(code_view)
        and code_view[start_rel] == 0xFF
        and code_view[start_rel + 1] == 0x25
    )


def analyze_functions(
    image: LoadedEbootImage,
    *,
    discover_calls: bool = True,
    extra_roots: Optional[List[int]] = None,
) -> EhFrameCatalog:
    """
    Catalogs all functions in `image` from `.eh_frame_hdr` + `.eh_frame` and
    augments them with internal leaf/helper/PLT targets reached by `CALL rel32`.
    """
    eh_hdr_phdr, eh_hdr_view = image.get_phdr_payload_by_type(PT_GNU_EH_FRAME)

    eh_hdr_rva = 0
    eh_frame_rva = 0
    total_cies = 0
    total_raw_fdes = 0
    live_hdr_rvas: Set[int] = set()
    fde_map: Dict[int, int] = {}

    interp_phdr = image.find_phdr_by_type(PT_INTERP)
    min_valid_code_rva = (
        (interp_phdr.p_vaddr + interp_phdr.p_filesz) if interp_phdr is not None else 0
    )

    if eh_hdr_phdr is not None and len(eh_hdr_view) >= 12:
        eh_hdr_rva = eh_hdr_phdr.p_vaddr
        ver, eh_ptr_enc, fde_cnt_enc, tab_enc = struct.unpack_from("<BBBB", eh_hdr_view, 0)
        if ver == 1 and eh_ptr_enc != DW_EH_PE_omit:
            pos = 4
            eh_frame_rva, pos = decode_eh_pointer(
                eh_hdr_view,
                pos,
                eh_ptr_enc,
                field_rva=eh_hdr_rva + pos,
                datarel_base=eh_hdr_rva,
            )
            fde_cnt = 0
            if fde_cnt_enc != DW_EH_PE_omit:
                fde_cnt, pos = decode_eh_pointer(
                    eh_hdr_view,
                    pos,
                    fde_cnt_enc,
                    field_rva=eh_hdr_rva + pos,
                    datarel_base=eh_hdr_rva,
                )

            if fde_cnt > 0 and tab_enc == (DW_EH_PE_datarel | DW_EH_PE_sdata4):
                # Fast path for standard 8-byte binary-search table entries
                max_entries = min(int(fde_cnt), (len(eh_hdr_view) - pos) // 8)
                for idx in range(max_entries):
                    init_rel, _fde_rel = struct.unpack_from("<ii", eh_hdr_view, pos + idx * 8)
                    live_hdr_rvas.add((eh_hdr_rva + init_rel) & 0xFFFFFFFFFFFFFFFF)
            elif fde_cnt > 0 and tab_enc != DW_EH_PE_omit:
                p = pos
                for _ in range(int(fde_cnt)):
                    if p >= len(eh_hdr_view):
                        break
                    init_rva, p = decode_eh_pointer(
                        eh_hdr_view, p, tab_enc, field_rva=eh_hdr_rva + p, datarel_base=eh_hdr_rva
                    )
                    _fde_rva, p = decode_eh_pointer(
                        eh_hdr_view, p, tab_enc, field_rva=eh_hdr_rva + p, datarel_base=eh_hdr_rva
                    )
                    live_hdr_rvas.add(init_rva)

            # Locate the PT_LOAD segment holding `.eh_frame`
            for seg in image.load_segments:
                if seg.p_vaddr <= eh_frame_rva < seg.p_vaddr + seg.p_filesz:
                    seg_view = image.get_phdr_payload(seg)
                    start_off = eh_frame_rva - seg.p_vaddr
                    end_off = (
                        (eh_hdr_rva - seg.p_vaddr)
                        if eh_hdr_rva > eh_frame_rva and eh_hdr_rva <= seg.p_vaddr + seg.p_filesz
                        else len(seg_view)
                    )
                    total_cies, total_raw_fdes, raw_ranges = parse_eh_frame_stream(
                        seg_view[start_off:end_off],
                        eh_frame_rva,
                    )
                    for start_rva, size in raw_ranges:
                        if live_hdr_rvas:
                            if start_rva not in live_hdr_rvas:
                                continue
                        else:
                            if start_rva < min_valid_code_rva or not image.is_executable_rva(start_rva):
                                continue
                        if size > fde_map.get(start_rva, 0):
                            fde_map[start_rva] = size
                    break

    functions_by_rva: Dict[int, DiscoveredFunction] = {}
    for rva, sz in sorted(fde_map.items()):
        name = "_start" if rva == image.entry_rva else f"sub_{rva:08x}"
        functions_by_rva[rva] = DiscoveredFunction(
            start_rva=rva,
            size=sz,
            source="eh_frame",
            name=name,
        )

    eh_frame_func_count = len(functions_by_rva)

    # Build sorted interval index of known FDEs so mid-function CALL rel32 false-positives are rejected in O(log N)
    sorted_fde_starts = sorted(functions_by_rva.keys())
    sorted_fde_ends = [functions_by_rva[s].end_rva for s in sorted_fde_starts]

    def _inside_existing_fde(candidate_rva: int) -> bool:
        idx = bisect.bisect_right(sorted_fde_starts, candidate_rva) - 1
        if idx >= 0 and candidate_rva < sorted_fde_ends[idx]:
            return True
        return False

    call_targets: Set[int] = set()
    if image.entry_rva and image.is_executable_rva(image.entry_rva) and not _inside_existing_fde(image.entry_rva):
        call_targets.add(image.entry_rva)

    if extra_roots:
        for root_rva in extra_roots:
            if root_rva >= min_valid_code_rva and image.is_executable_rva(root_rva) and not _inside_existing_fde(root_rva):
                call_targets.add(root_rva)

    if discover_calls and image.code_segments:
        code_seg = image.code_segments[0]
        code_view = image.get_phdr_payload(code_seg)
        code_bytes = bytes(code_view)
        code_base = code_seg.p_vaddr

        # Bound scan to actual text + PLT region rather than non-code rodata/eh_frame tail
        max_fde_end = sorted_fde_ends[-1] if sorted_fde_ends else (code_base + len(code_bytes))
        scan_end_rva = min(
            eh_frame_rva if eh_frame_rva > code_base else (code_base + len(code_bytes)),
            max_fde_end + 0x20000,
            code_base + len(code_bytes),
        )
        scan_limit = max(0, scan_end_rva - code_base - 5)

        is_large_image = len(code_bytes) > (2 * 1024 * 1024)
        pos = max(0, min_valid_code_rva - code_base)
        while True:
            idx = code_bytes.find(0xE8, pos, scan_limit)
            if idx < 0:
                break
            pos = idx + 1
            rel32 = struct.unpack_from("<i", code_view, idx + 1)[0]
            target_rva = (code_base + idx + 5 + rel32) & 0xFFFFFFFFFFFFFFFF
            if target_rva < max(min_valid_code_rva, code_base) or target_rva >= scan_end_rva:
                continue
            if _inside_existing_fde(target_rva):
                continue

            t_off = target_rva - code_base
            first_b = code_view[t_off]
            if first_b in (0x00, 0xCC):
                continue

            if _is_plt_stub(code_view, t_off):
                # Validate alignment to 16-byte or 8-byte PLT slot
                if (target_rva & 0x7) == 0:
                    call_targets.add(target_rva)
                continue

            # For large binaries, require 16-byte function alignment or authentic prologue bytes to avoid data-in-code immediates
            if is_large_image:
                if (target_rva & 0xF) != 0 and first_b not in (0x55, 0x53, 0x41, 0x48):
                    continue
                if first_b not in (0x55, 0x53, 0x41, 0x48, 0x31, 0x89, 0x8B, 0xC3, 0xE9):
                    continue

            call_targets.add(target_rva)

    plt_count = 0
    helper_count = 0
    if call_targets and image.code_segments:
        code_seg = image.code_segments[0]
        code_view = image.get_phdr_payload(code_seg)
        code_base = code_seg.p_vaddr
        code_end = code_base + code_seg.p_filesz

        all_known_starts = sorted(set(functions_by_rva.keys()) | call_targets)
        next_start_map: Dict[int, int] = {}
        for i, s in enumerate(all_known_starts):
            next_start_map[s] = all_known_starts[i + 1] if i + 1 < len(all_known_starts) else code_end

        for t_rva in sorted(call_targets):
            if t_rva in functions_by_rva:
                continue
            t_off = t_rva - code_base
            max_sz = max(1, next_start_map[t_rva] - t_rva)
            est_sz = _estimate_helper_size(code_view, t_off, max_sz)
            if _is_plt_stub(code_view, t_off):
                src = "plt_stub"
                plt_count += 1
                fn_name = f"plt_{t_rva:08x}"
            elif t_rva == image.entry_rva:
                src = "entry"
                helper_count += 1
                fn_name = "_start"
            else:
                src = "call_target"
                helper_count += 1
                fn_name = f"sub_{t_rva:08x}"

            functions_by_rva[t_rva] = DiscoveredFunction(
                start_rva=t_rva,
                size=est_sz,
                source=src,
                name=fn_name,
            )

    sorted_funcs = [functions_by_rva[k] for k in sorted(functions_by_rva.keys())]
    return EhFrameCatalog(
        eh_frame_hdr_rva=eh_hdr_rva,
        eh_frame_rva=eh_frame_rva,
        total_cies=total_cies,
        total_raw_fdes=total_raw_fdes,
        eh_frame_function_count=eh_frame_func_count,
        call_discovered_count=helper_count,
        plt_stub_count=plt_count,
        functions=sorted_funcs,
    )
