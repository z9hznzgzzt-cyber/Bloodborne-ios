"""
PS4 FSELF & ELF64 Unwrapper / Virtual Address Mapper (`fself_loader.py`).

Supports:
- Unencrypted PlayStation 4 FSELF containers (`0x4F 0x15 0x3D 0x1D`), handling
  both uncompressed and zlib-compressed (`SF_COMP = 0x8`) blocked segments.
- Raw decrypted 64-bit Orbis / System V AMD64 ELF binaries (`0x7F 'E' 'L' 'F'`).
- Direct guest virtual address (`vaddr` / RVA) slice mapping across `PT_LOAD`
  segments, plus sub-slice extraction for `PT_GNU_EH_FRAME`, `PT_DYNAMIC`,
  `PT_TLS`, and `PT_SCE_DYNLIBDATA`.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SELF_MAGIC = b"\x4f\x15\x3d\x1d"
ELF64_MAGIC = b"\x7fELF"

# ELF Program Header types
PT_LOAD = 0x1
PT_DYNAMIC = 0x2
PT_INTERP = 0x3
PT_TLS = 0x7
PT_SCE_DYNLIBDATA = 0x61000000
PT_SCE_PROCPARAM = 0x61000001
PT_SCE_RELRO = 0x61000010
PT_GNU_EH_FRAME = 0x6474E550

# ELF Program Header permission flags
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# PS4 SELF segment flags
SF_ENCR = 0x2
SF_COMP = 0x8
SF_BFLG = 0x800


@dataclass(frozen=True)
class SelfSegment:
    index: int
    flags: int
    offset: int
    compressed_size: int
    uncompressed_size: int

    @property
    def phdr_id(self) -> int:
        return (self.flags >> 20) & 0xFFF

    @property
    def is_encrypted(self) -> bool:
        return (self.flags & SF_ENCR) != 0

    @property
    def is_compressed(self) -> bool:
        return (self.flags & SF_COMP) != 0

    @property
    def is_blocked(self) -> bool:
        return (self.flags & SF_BFLG) != 0


@dataclass(frozen=True)
class ElfProgramHeader:
    index: int
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int

    @property
    def is_executable(self) -> bool:
        return (self.p_flags & PF_X) != 0

    @property
    def is_writable(self) -> bool:
        return (self.p_flags & PF_W) != 0

    @property
    def is_readable(self) -> bool:
        return (self.p_flags & PF_R) != 0


def _decompress_segment_bytes(raw_chunk: memoryview, expected_size: int) -> bytes:
    raw = bytes(raw_chunk)
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            out = zlib.decompress(raw, wbits)
            if len(out) >= expected_size:
                return out[:expected_size]
            return out + b"\x00" * (expected_size - len(out))
        except zlib.error:
            continue
    raise ValueError("Failed to zlib-decompress FSELF segment payload")


class LoadedEbootImage:
    """In-memory unwrapped view of a PS4 FSELF or ELF64 Bloodborne executable."""

    def __init__(
        self,
        *,
        format_type: str,
        elf_type: int,
        machine: int,
        entry_rva: int,
        phdrs: List[ElfProgramHeader],
        phdr_payloads: Dict[int, memoryview],
        self_segments: List[SelfSegment],
        backing_buf: bytes,
    ) -> None:
        self.format_type = format_type
        self.elf_type = elf_type
        self.machine = machine
        self.entry_rva = entry_rva
        self.phdrs = phdrs
        self._phdr_payloads = phdr_payloads
        self.self_segments = self_segments
        self._backing_buf = backing_buf

        self.load_segments: List[ElfProgramHeader] = [
            p for p in phdrs if p.p_type == PT_LOAD
        ]
        self.code_segments: List[ElfProgramHeader] = [
            p for p in self.load_segments if p.is_executable
        ]

        tls_phdr = self.find_phdr_by_type(PT_TLS)
        self.tls_vaddr: int = tls_phdr.p_vaddr if tls_phdr else 0
        self.tls_filesz: int = tls_phdr.p_filesz if tls_phdr else 0
        self.tls_memsz: int = tls_phdr.p_memsz if tls_phdr else 0

    @property
    def total_code_filesz(self) -> int:
        return sum(p.p_filesz for p in self.code_segments)

    @property
    def total_load_memsz(self) -> int:
        return sum(p.p_memsz for p in self.load_segments)

    def find_phdr_by_type(self, p_type: int) -> Optional[ElfProgramHeader]:
        for p in self.phdrs:
            if p.p_type == p_type:
                return p
        return None

    def get_phdr_payload(self, phdr_or_index: ElfProgramHeader | int) -> memoryview:
        idx = phdr_or_index.index if isinstance(phdr_or_index, ElfProgramHeader) else phdr_or_index
        return self._phdr_payloads.get(idx, memoryview(b""))

    def get_phdr_payload_by_type(self, p_type: int) -> Tuple[Optional[ElfProgramHeader], memoryview]:
        phdr = self.find_phdr_by_type(p_type)
        if phdr is None:
            return None, memoryview(b"")
        return phdr, self.get_phdr_payload(phdr.index)

    def is_executable_rva(self, rva: int) -> bool:
        for seg in self.code_segments:
            if seg.p_vaddr <= rva < seg.p_vaddr + seg.p_filesz:
                return True
        return False

    def read_vaddr(self, vaddr: int, size: int) -> bytes:
        """Reads `size` bytes starting at guest `vaddr` across `PT_LOAD` segments (including zero-filled BSS)."""
        if size <= 0:
            return b""
        for seg in self.load_segments:
            seg_start = seg.p_vaddr
            seg_end = seg.p_vaddr + seg.p_memsz
            if seg_start <= vaddr < seg_end:
                if vaddr + size > seg_end:
                    raise ValueError(
                        f"Read [0x{vaddr:x}..0x{vaddr + size:x}) crosses PT_LOAD end 0x{seg_end:x}"
                    )
                rel = vaddr - seg_start
                payload = self._phdr_payloads.get(seg.index, memoryview(b""))
                file_avail = max(0, min(size, len(payload) - rel))
                file_part = bytes(payload[rel : rel + file_avail]) if file_avail > 0 else b""
                if file_avail < size:
                    return file_part + b"\x00" * (size - file_avail)
                return file_part
        raise ValueError(f"Guest vaddr 0x{vaddr:x} is not mapped by any PT_LOAD segment")

    def get_vaddr_view(self, vaddr: int, size: int) -> memoryview:
        """Zero-copy memoryview into file-backed `PT_LOAD` bytes at `vaddr`."""
        for seg in self.load_segments:
            if seg.p_vaddr <= vaddr and vaddr + size <= seg.p_vaddr + seg.p_filesz:
                rel = vaddr - seg.p_vaddr
                payload = self._phdr_payloads[seg.index]
                return payload[rel : rel + size]
        return memoryview(self.read_vaddr(vaddr, size))


def _parse_elf64_headers(elf_view: memoryview) -> Tuple[int, int, int, List[ElfProgramHeader]]:
    if len(elf_view) < 64 or bytes(elf_view[:4]) != ELF64_MAGIC:
        raise ValueError("Invalid ELF64 magic in container")
    if elf_view[4] != 2:
        raise ValueError(f"Expected ELFCLASS64 (2), got {elf_view[4]}")

    (
        e_type,
        e_machine,
        _e_version,
        e_entry,
        e_phoff,
        _e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        _e_shentsize,
        _e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", elf_view, 16)

    if e_phentsize < 56:
        raise ValueError(f"Invalid ELF64 program header entry size: {e_phentsize}")

    phdrs: List[ElfProgramHeader] = []
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(elf_view):
            raise ValueError(f"Truncated ELF64 program header table at index {idx}")
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
            struct.unpack_from("<IIQQQQQQ", elf_view, off)
        )
        phdrs.append(
            ElfProgramHeader(
                index=idx,
                p_type=p_type,
                p_flags=p_flags,
                p_offset=p_offset,
                p_vaddr=p_vaddr,
                p_paddr=p_paddr,
                p_filesz=p_filesz,
                p_memsz=p_memsz,
                p_align=p_align,
            )
        )
    return e_type, e_machine, e_entry, phdrs


def load_eboot_bytes(raw_bytes: bytes) -> LoadedEbootImage:
    """Unwraps an in-memory FSELF or raw ELF64 buffer into a `LoadedEbootImage`."""
    if len(raw_bytes) < 64:
        raise ValueError("Binary too small to be a valid ELF64 or PS4 FSELF image")

    mv = memoryview(raw_bytes)

    if bytes(mv[:4]) == SELF_MAGIC:
        num_segs = struct.unpack_from("<H", mv, 24)[0]
        elf_off = 32 + num_segs * 32
        if num_segs == 0 or elf_off + 64 > len(mv):
            raise ValueError("Malformed or truncated PS4 SELF/FSELF header")

        self_segs: List[SelfSegment] = []
        for i in range(num_segs):
            s_flags, s_off, s_csz, s_usz = struct.unpack_from("<QQQQ", mv, 32 + i * 32)
            seg = SelfSegment(
                index=i,
                flags=s_flags,
                offset=s_off,
                compressed_size=s_csz,
                uncompressed_size=s_usz,
            )
            if seg.is_encrypted:
                raise ValueError(
                    f"PS4 SELF segment {i} has SF_ENCR set (encrypted retail SELF cannot be unwrapped without console dump)"
                )
            self_segs.append(seg)

        e_type, e_machine, e_entry, phdrs = _parse_elf64_headers(mv[elf_off:])

        # Map blocked data segments to their target ELF program header indices
        direct_phdr_payloads: Dict[int, memoryview] = {}
        decompressed_keepalive: List[bytes] = []

        for seg in self_segs:
            if not seg.is_blocked:
                continue
            phdr_idx = seg.phdr_id
            if phdr_idx >= len(phdrs):
                continue
            target_phdr = phdrs[phdr_idx]
            if seg.offset + seg.compressed_size > len(mv):
                raise ValueError(
                    f"FSELF segment {seg.index} [0x{seg.offset:x}+0x{seg.compressed_size:x}] exceeds file size"
                )
            chunk = mv[seg.offset : seg.offset + seg.compressed_size]
            if seg.is_compressed:
                unpacked = _decompress_segment_bytes(chunk, max(seg.uncompressed_size, target_phdr.p_filesz))
                decompressed_keepalive.append(unpacked)
                direct_phdr_payloads[phdr_idx] = memoryview(unpacked)[: target_phdr.p_filesz]
            else:
                usable_len = min(len(chunk), target_phdr.p_filesz) if target_phdr.p_filesz > 0 else len(chunk)
                direct_phdr_payloads[phdr_idx] = chunk[:usable_len]

        # Resolve sub-slice program headers (e.g. PT_GNU_EH_FRAME inside PT_LOAD[0], PT_DYNAMIC inside PT_SCE_DYNLIBDATA)
        phdr_payloads: Dict[int, memoryview] = dict(direct_phdr_payloads)
        for p in phdrs:
            if p.index in phdr_payloads or p.p_filesz == 0:
                continue
            for parent_idx, parent_view in direct_phdr_payloads.items():
                parent = phdrs[parent_idx]
                if (
                    parent.p_offset <= p.p_offset
                    and p.p_offset + p.p_filesz <= parent.p_offset + len(parent_view)
                ):
                    rel = p.p_offset - parent.p_offset
                    phdr_payloads[p.index] = parent_view[rel : rel + p.p_filesz]
                    break
            else:
                # Fallback if vaddr-contained inside a PT_LOAD
                for load_p in phdrs:
                    if (
                        load_p.p_type == PT_LOAD
                        and load_p.index in direct_phdr_payloads
                        and p.p_vaddr != 0
                        and load_p.p_vaddr <= p.p_vaddr
                        and p.p_vaddr + p.p_filesz <= load_p.p_vaddr + load_p.p_filesz
                    ):
                        rel = p.p_vaddr - load_p.p_vaddr
                        phdr_payloads[p.index] = direct_phdr_payloads[load_p.index][rel : rel + p.p_filesz]
                        break

        img = LoadedEbootImage(
            format_type="FSELF_ELF64",
            elf_type=e_type,
            machine=e_machine,
            entry_rva=e_entry,
            phdrs=phdrs,
            phdr_payloads=phdr_payloads,
            self_segments=self_segs,
            backing_buf=raw_bytes,
        )
        img._decompressed_keepalive = decompressed_keepalive  # type: ignore[attr-defined]
        return img

    if bytes(mv[:4]) == ELF64_MAGIC:
        e_type, e_machine, e_entry, phdrs = _parse_elf64_headers(mv)
        phdr_payloads = {}
        for p in phdrs:
            if p.p_filesz == 0:
                phdr_payloads[p.index] = memoryview(b"")
                continue
            if p.p_offset + p.p_filesz > len(mv):
                raise ValueError(
                    f"ELF64 phdr {p.index} [0x{p.p_offset:x}+0x{p.p_filesz:x}] exceeds file size {len(mv)}"
                )
            phdr_payloads[p.index] = mv[p.p_offset : p.p_offset + p.p_filesz]

        return LoadedEbootImage(
            format_type="ELF64",
            elf_type=e_type,
            machine=e_machine,
            entry_rva=e_entry,
            phdrs=phdrs,
            phdr_payloads=phdr_payloads,
            self_segments=[],
            backing_buf=raw_bytes,
        )

    raise ValueError(f"Unsupported binary magic: {bytes(mv[:4])!r}")


def load_eboot_binary(path: Path | str) -> LoadedEbootImage:
    """Reads and unwraps an `eboot.bin` (PS4 FSELF or raw ELF64) from disk."""
    p = Path(path)
    return load_eboot_bytes(p.read_bytes())
