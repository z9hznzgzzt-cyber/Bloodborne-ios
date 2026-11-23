"""
PlayStation 4 Orbis `PT_DYNAMIC` & `PT_SCE_DYNLIBDATA` NID Import & Constructor Scanner (`dynlib_imports.py`).

Extracts:
- `DT_NEEDED` PRX shared library dependencies (`libScePad.prx`, `libkernel.prx`, etc.).
- `DT_SCE_IMPORT_MODULE` & `DT_SCE_IMPORT_LIB` ID tables.
- All 11-character Orbis NIDs (`<NID>#<lib_code>#<mod_code>`) from `DT_SCE_SYMTAB` +
  `DT_SCE_STRTAB`, resolved against `ORBIS_NID_DATABASE` (~1,960 PS4 symbols).
- Exact `got_rva` AND `plt_rva` jump-slot bindings from `DT_SCE_JMPREL` + `.plt` scan,
  plus `data_rva` bindings from `DT_SCE_RELA` (`R_X86_64_GLOB_DAT` / `R_X86_64_64`).
- Global C++ constructor arrays from `.init_array` (`DT_INIT_ARRAY`) and `.ctors`
  (`__CTOR_END__` -> `__CTOR_LIST__` referenced by `_init` via `DT_SCE_RELA`).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .fself_loader import LoadedEbootImage, PT_DYNAMIC, PT_SCE_DYNLIBDATA
from .nid_database import ORBIS_NID_DATABASE

# Backward-compatible alias
KNOWN_NID_TO_NAME: Dict[str, str] = ORBIS_NID_DATABASE

# Standard + Sony Orbis ELF64 Dynamic Tags
DT_NULL = 0x0
DT_NEEDED = 0x1
DT_INIT = 0xC
DT_FINI = 0xD
DT_INIT_ARRAY = 0x19
DT_FINI_ARRAY = 0x1A
DT_INIT_ARRAYSZ = 0x1B
DT_FINI_ARRAYSZ = 0x1C
DT_SCE_IMPORT_MODULE = 0x6100000F
DT_SCE_IMPORT_LIB = 0x61000015
DT_SCE_PLTGOT = 0x61000027
DT_SCE_JMPREL = 0x61000029
DT_SCE_PLTRELSZ = 0x6100002D
DT_SCE_RELA = 0x6100002F
DT_SCE_RELASZ = 0x61000031
DT_SCE_STRTAB = 0x61000035
DT_SCE_STRSZ = 0x61000037
DT_SCE_SYMTAB = 0x61000039
DT_SCE_SYMENT = 0x6100003B
DT_SCE_SYMTABSZ = 0x6100003F

# x86-64 ELF relocation types
R_X86_64_64 = 1
R_X86_64_GLOB_DAT = 6
R_X86_64_JUMP_SLOT = 7
R_X86_64_RELATIVE = 8

# Sony Orbis symbol suffix Base64 alphabet (`#lib#mod`)
ORBIS_ID_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-"
_ORBIS_CHAR_TO_VAL = {ch: idx for idx, ch in enumerate(ORBIS_ID_ALPHABET)}


def decode_orbis_id(encoded: str) -> Optional[int]:
    if not encoded:
        return None
    val = 0
    for ch in encoded:
        digit = _ORBIS_CHAR_TO_VAL.get(ch)
        if digit is None:
            return None
        val = (val << 6) | digit
    return val


@dataclass(frozen=True)
class ImportedNidSymbol:
    nid: str
    module_name: str
    library_name: str
    raw_symbol: str
    resolved_name: Optional[str] = None
    got_rva: Optional[int] = None
    plt_rva: Optional[int] = None
    data_rva: Optional[int] = None


@dataclass(frozen=True)
class OrbisDynlibCatalog:
    dt_init_rva: int
    dt_fini_rva: int
    needed_prx: List[str]
    import_modules: Dict[int, str]
    import_libraries: Dict[int, str]
    imported_symbols: List[ImportedNidSymbol]
    got_jump_slots: Dict[int, ImportedNidSymbol]
    rela_count: int
    jmprel_count: int
    init_array_rvas: List[int] = field(default_factory=list)
    ctors_start_rva: int = 0
    ctors_end_rva: int = 0
    ctors_rvas: List[int] = field(default_factory=list)

    @property
    def resolved_nid_count(self) -> int:
        return sum(1 for s in self.imported_symbols if s.resolved_name is not None)

    def counts_by_module(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for sym in self.imported_symbols:
            counts[sym.module_name] = counts.get(sym.module_name, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    def symbols_by_module(self) -> Dict[str, List[ImportedNidSymbol]]:
        grouped: Dict[str, List[ImportedNidSymbol]] = {}
        for sym in self.imported_symbols:
            grouped.setdefault(sym.module_name, []).append(sym)
        return dict(sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0])))


def _read_c_string(strtab: memoryview | bytes, offset: int) -> str:
    if offset < 0 or offset >= len(strtab):
        return ""
    raw = bytes(strtab[offset:])
    nul = raw.find(b"\x00")
    if nul >= 0:
        raw = raw[:nul]
    return raw.decode("ascii", errors="replace")


def _scan_plt_for_got_slots(image: LoadedEbootImage, target_got_rvas: Set[int]) -> Dict[int, int]:
    """Maps `got_rva -> plt_rva` by scanning `FF 25 <disp32>` (`jmp qword ptr [rip + disp32]`) in executable segments."""
    got_to_plt: Dict[int, int] = {}
    if not target_got_rvas:
        return got_to_plt
    for seg in image.code_segments:
        view = image.get_phdr_payload(seg)
        raw = bytes(view)
        base = seg.p_vaddr
        pos = 0
        limit = len(raw) - 6
        while pos <= limit:
            idx = raw.find(b"\xff\x25", pos, limit + 2)
            if idx < 0:
                break
            disp32 = struct.unpack_from("<i", view, idx + 2)[0]
            got_candidate = (base + idx + 6 + disp32) & 0xFFFFFFFFFFFFFFFF
            if got_candidate in target_got_rvas and got_candidate not in got_to_plt:
                got_to_plt[got_candidate] = base + idx
                if len(got_to_plt) == len(target_got_rvas):
                    return got_to_plt
            pos = idx + 2
    return got_to_plt


def _discover_init_and_ctors(
    image: LoadedEbootImage,
    *,
    dt_init_rva: int,
    init_array_rva: int,
    init_array_sz: int,
    relative_relas: Dict[int, int],
) -> tuple[List[int], int, int, List[int]]:
    """
    Extracts C++ global constructors from both `.init_array` and `.ctors` (`_init` CRT walk).

    Returns `(init_array_rvas, ctors_start_rva, ctors_end_rva, ctors_rvas_in_exec_order)`.
    """
    init_array_rvas: List[int] = []
    if init_array_rva > 0 and init_array_sz >= 8:
        for slot in range(init_array_rva, init_array_rva + init_array_sz, 8):
            fn_rva = relative_relas.get(slot)
            if fn_rva is None:
                try:
                    fn_rva = struct.unpack("<Q", image.read_vaddr(slot, 8))[0]
                except ValueError:
                    fn_rva = 0
            if fn_rva and fn_rva != 0xFFFFFFFFFFFFFFFF and image.is_executable_rva(fn_rva):
                init_array_rvas.append(fn_rva)

    ctors_end_rva = 0
    if dt_init_rva > 0 and image.is_executable_rva(dt_init_rva):
        try:
            init_code = image.read_vaddr(dt_init_rva, 64)
            # Match Orbis CRT `_init` pattern: `48 8d 1d <disp32>` (`lea rbx, [rip + __CTOR_END__]`)
            idx = init_code.find(b"\x48\x8d\x1d")
            if idx >= 0 and idx + 7 <= len(init_code):
                disp32 = struct.unpack_from("<i", init_code, idx + 3)[0]
                ctors_end_rva = (dt_init_rva + idx + 7 + disp32) & 0xFFFFFFFFFFFFFFFF
        except ValueError:
            ctors_end_rva = 0

    ctors_rvas: List[int] = []
    ctors_start_rva = 0
    if ctors_end_rva >= 8:
        # Find the writable PT_LOAD segment containing `__CTOR_END__`
        target_seg = None
        for seg in image.load_segments:
            if seg.p_vaddr <= ctors_end_rva <= seg.p_vaddr + seg.p_memsz:
                target_seg = seg
                break
        if target_seg is not None:
            seg_view = image.get_phdr_payload(target_seg)
            seg_base = target_seg.p_vaddr
            cursor = ctors_end_rva - 8
            while cursor >= seg_base:
                rel_off = cursor - seg_base
                raw_qword = (
                    struct.unpack_from("<Q", seg_view, rel_off)[0]
                    if rel_off + 8 <= len(seg_view)
                    else 0
                )
                # `__CTOR_LIST__` sentinel is un-relocated `-1` (`0xFFFFFFFFFFFFFFFF`)
                if raw_qword == 0xFFFFFFFFFFFFFFFF and cursor not in relative_relas:
                    ctors_start_rva = cursor + 8
                    break
                fn_rva = relative_relas.get(cursor, raw_qword)
                if fn_rva and fn_rva != 0xFFFFFFFFFFFFFFFF and image.is_executable_rva(fn_rva):
                    ctors_rvas.append(fn_rva)
                elif cursor not in relative_relas and raw_qword == 0 and len(ctors_rvas) > 0:
                    # Reached leading zero padding before .ctors without -1 sentinel
                    ctors_start_rva = cursor + 8
                    break
                cursor -= 8

    return init_array_rvas, ctors_start_rva, ctors_end_rva, ctors_rvas


def analyze_dynlib_imports(image: LoadedEbootImage) -> OrbisDynlibCatalog:
    """Scans `PT_DYNAMIC` + `PT_SCE_DYNLIBDATA` to extract all Orbis modules, 11-char NIDs, PLT/GOT slots, and `.ctors`."""
    _dyn_phdr, dyn_view = image.get_phdr_payload_by_type(PT_DYNAMIC)
    _dynlib_phdr, dynlib_view = image.get_phdr_payload_by_type(PT_SCE_DYNLIBDATA)

    if len(dyn_view) < 16 or len(dynlib_view) == 0:
        return OrbisDynlibCatalog(
            dt_init_rva=0,
            dt_fini_rva=0,
            needed_prx=[],
            import_modules={},
            import_libraries={},
            imported_symbols=[],
            got_jump_slots={},
            rela_count=0,
            jmprel_count=0,
        )

    dt_init = 0
    dt_fini = 0
    init_array_rva = 0
    init_array_sz = 0
    strtab_off = 0
    strtab_sz = 0
    symtab_off = 0
    symtab_sz = 0
    syment_sz = 24
    jmprel_off = 0
    jmprel_sz = 0
    rela_off = 0
    relasz = 0

    needed_offsets: List[int] = []
    mod_offsets: Dict[int, int] = {}
    lib_offsets: Dict[int, int] = {}

    for pos in range(0, len(dyn_view) - 15, 16):
        d_tag, d_val = struct.unpack_from("<QQ", dyn_view, pos)
        if d_tag == DT_NULL:
            break
        if d_tag == DT_NEEDED:
            needed_offsets.append(d_val)
        elif d_tag == DT_INIT:
            dt_init = d_val
        elif d_tag == DT_FINI:
            dt_fini = d_val
        elif d_tag == DT_INIT_ARRAY:
            init_array_rva = d_val
        elif d_tag == DT_INIT_ARRAYSZ:
            init_array_sz = d_val
        elif d_tag == DT_SCE_STRTAB:
            strtab_off = d_val
        elif d_tag == DT_SCE_STRSZ:
            strtab_sz = d_val
        elif d_tag == DT_SCE_SYMTAB:
            symtab_off = d_val
        elif d_tag == DT_SCE_SYMENT and d_val > 0:
            syment_sz = d_val
        elif d_tag == DT_SCE_SYMTABSZ:
            symtab_sz = d_val
        elif d_tag == DT_SCE_JMPREL:
            jmprel_off = d_val
        elif d_tag == DT_SCE_PLTRELSZ:
            jmprel_sz = d_val
        elif d_tag == DT_SCE_RELA:
            rela_off = d_val
        elif d_tag == DT_SCE_RELASZ:
            relasz = d_val
        elif d_tag == DT_SCE_IMPORT_MODULE:
            mod_id = (d_val >> 48) & 0xFFFF
            mod_offsets[mod_id] = d_val & 0xFFFFFFFF
        elif d_tag == DT_SCE_IMPORT_LIB:
            lib_id = (d_val >> 48) & 0xFFFF
            lib_offsets[lib_id] = d_val & 0xFFFFFFFF

    strtab = dynlib_view[strtab_off : strtab_off + strtab_sz]
    needed_prx = [_read_c_string(strtab, off) for off in needed_offsets]
    import_modules = {mid: _read_c_string(strtab, off) for mid, off in sorted(mod_offsets.items())}
    import_libraries = {lid: _read_c_string(strtab, off) for lid, off in sorted(lib_offsets.items())}

    # 1. Parse DT_SCE_JMPREL (`R_X86_64_JUMP_SLOT`)
    sym_to_got_rva: Dict[int, int] = {}
    jmprel_count = 0
    if jmprel_sz >= 24 and jmprel_off + jmprel_sz <= len(dynlib_view):
        jmprel_view = dynlib_view[jmprel_off : jmprel_off + jmprel_sz]
        jmprel_count = len(jmprel_view) // 24
        for i in range(jmprel_count):
            r_offset, r_info, _r_addend = struct.unpack_from("<QQq", jmprel_view, i * 24)
            sym_idx = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            if r_type == R_X86_64_JUMP_SLOT:
                sym_to_got_rva[sym_idx] = r_offset

    # 2. Scan `.plt` stubs to map `got_rva -> plt_rva`
    got_to_plt_rva = _scan_plt_for_got_slots(image, set(sym_to_got_rva.values()))

    # 3. Parse DT_SCE_RELA (`R_X86_64_RELATIVE` for `.ctors`/`.init_array`, `R_X86_64_GLOB_DAT`/`R_X86_64_64` for data imports)
    relative_relas: Dict[int, int] = {}
    sym_to_data_rva: Dict[int, int] = {}
    rela_count = 0
    if relasz >= 24 and rela_off + relasz <= len(dynlib_view):
        rela_view = dynlib_view[rela_off : rela_off + relasz]
        rela_count = len(rela_view) // 24
        for pos in range(0, rela_count * 24, 24):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", rela_view, pos)
            r_type = r_info & 0xFFFFFFFF
            if r_type == R_X86_64_RELATIVE:
                relative_relas[r_offset] = r_addend & 0xFFFFFFFFFFFFFFFF
            elif r_type in (R_X86_64_GLOB_DAT, R_X86_64_64):
                sym_idx = r_info >> 32
                if sym_idx > 0 and sym_idx not in sym_to_data_rva:
                    sym_to_data_rva[sym_idx] = r_offset

    # 4. Extract global constructor tables (`.init_array` + `.ctors`)
    init_array_rvas, ctors_start_rva, ctors_end_rva, ctors_rvas = _discover_init_and_ctors(
        image,
        dt_init_rva=dt_init,
        init_array_rva=init_array_rva,
        init_array_sz=init_array_sz,
        relative_relas=relative_relas,
    )

    # 5. Parse Orbis NID symbol table
    imported_symbols: List[ImportedNidSymbol] = []
    got_jump_slots: Dict[int, ImportedNidSymbol] = {}

    if symtab_sz >= syment_sz and symtab_off + symtab_sz <= len(dynlib_view):
        sym_view = dynlib_view[symtab_off : symtab_off + symtab_sz]
        num_syms = len(sym_view) // syment_sz
        for idx in range(num_syms):
            st_name, _st_info, _st_other, st_shndx, _st_val, _st_sz = struct.unpack_from(
                "<IBBHQQ", sym_view, idx * syment_sz
            )
            if st_shndx != 0 or st_name == 0:
                continue
            raw_sym = _read_c_string(strtab, st_name)
            if not raw_sym:
                continue

            parts = raw_sym.split("#")
            nid = parts[0]
            lib_id = decode_orbis_id(parts[1]) if len(parts) > 1 else None
            mod_id = decode_orbis_id(parts[2]) if len(parts) > 2 else None

            lib_name = import_libraries.get(lib_id, "unknown") if lib_id is not None else "unknown"
            mod_name = import_modules.get(mod_id, lib_name) if mod_id is not None else lib_name
            got_rva = sym_to_got_rva.get(idx)
            plt_rva = got_to_plt_rva.get(got_rva) if got_rva is not None else None
            data_rva = sym_to_data_rva.get(idx)

            entry = ImportedNidSymbol(
                nid=nid,
                module_name=mod_name,
                library_name=lib_name,
                raw_symbol=raw_sym,
                resolved_name=ORBIS_NID_DATABASE.get(nid),
                got_rva=got_rva,
                plt_rva=plt_rva,
                data_rva=data_rva,
            )
            imported_symbols.append(entry)
            if got_rva is not None:
                got_jump_slots[got_rva] = entry
            elif data_rva is not None:
                got_jump_slots[data_rva] = entry

    return OrbisDynlibCatalog(
        dt_init_rva=dt_init,
        dt_fini_rva=dt_fini,
        needed_prx=needed_prx,
        import_modules=import_modules,
        import_libraries=import_libraries,
        imported_symbols=imported_symbols,
        got_jump_slots=got_jump_slots,
        rela_count=rela_count,
        jmprel_count=jmprel_count,
        init_array_rvas=init_array_rvas,
        ctors_start_rva=ctors_start_rva,
        ctors_end_rva=ctors_end_rva,
        ctors_rvas=ctors_rvas,
    )
