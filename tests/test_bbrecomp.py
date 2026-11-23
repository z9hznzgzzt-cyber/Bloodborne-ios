import json
import shutil
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from tests import ios_target_flags

from scripts.orbis_nid_thunk_gen import (
    ELF64_MAGIC,
    PT_LOAD,
    SELF_MAGIC,
    analyze_binary_header,
    compute_orbis_nid,
)
from tools.bbrecomp.c_emitter import emit_aot_shards_and_registry
from tools.bbrecomp.cli import run_pipeline
from tools.bbrecomp.dynlib_imports import (
    DT_INIT,
    DT_NEEDED,
    DT_NULL,
    DT_SCE_IMPORT_LIB,
    DT_SCE_IMPORT_MODULE,
    DT_SCE_JMPREL,
    DT_SCE_PLTRELSZ,
    DT_SCE_STRSZ,
    DT_SCE_STRTAB,
    DT_SCE_SYMENT,
    DT_SCE_SYMTAB,
    DT_SCE_SYMTABSZ,
    R_X86_64_JUMP_SLOT,
    analyze_dynlib_imports,
    decode_orbis_id,
)
from tools.bbrecomp.ehframe_analyzer import (
    DW_EH_PE_datarel,
    DW_EH_PE_pcrel,
    DW_EH_PE_sdata4,
    DW_EH_PE_udata4,
    DiscoveredFunction,
    analyze_functions,
    decode_eh_pointer,
    parse_eh_frame_stream,
)
from tools.bbrecomp.fself_loader import (
    PF_R,
    PF_W,
    PF_X,
    PT_DYNAMIC,
    PT_GNU_EH_FRAME,
    PT_SCE_DYNLIBDATA,
    PT_TLS,
    SF_BFLG,
    SF_COMP,
    SF_ENCR,
    load_eboot_binary,
    load_eboot_bytes,
)
from tools.bbrecomp.x64_lifter import lift_function

REPO_ROOT = Path(__file__).resolve().parents[1]
REAL_EBOOT_PATH = REPO_ROOT / "external" / "local_dump" / "eboot.bin"
AOT_PREVIEW_DIR = REPO_ROOT / "build" / "aot_preview"


def _build_synthetic_fself(
    *,
    code_payload: bytes,
    data_payload: bytes = b"\x11\x22\x33\x44" * 8,
    data_memsz: int = 0x100,
    eh_hdr_offset_in_code: int = 0,
    eh_hdr_size: int = 0,
    dynlib_payload: bytes = b"",
    dyn_offset_in_dynlib: int = 0,
    dyn_size: int = 0,
    compress_code: bool = False,
    encrypt_code: bool = False,
    entry_rva: int = 0x40,
) -> bytes:
    """Constructs a valid minimal PS4 FSELF image wrapping an Orbis 64-bit ELF."""
    phdrs = [
        # phdr 0: PT_LOAD (RX) at vaddr 0x0
        (PT_LOAD, PF_R | PF_X, 0x4000, 0x0, 0x0, len(code_payload), len(code_payload), 0x4000),
        # phdr 1: PT_LOAD (RW) at vaddr 0x10000
        (PT_LOAD, PF_R | PF_W, 0x8000, 0x10000, 0x10000, len(data_payload), data_memsz, 0x4000),
        # phdr 2: PT_TLS at vaddr 0x10000
        (PT_TLS, PF_R, 0x8000, 0x10000, 0x10000, 0x0, 0x750, 0x10),
    ]
    if eh_hdr_size > 0:
        phdrs.append(
            (
                PT_GNU_EH_FRAME,
                PF_R,
                0x4000 + eh_hdr_offset_in_code,
                eh_hdr_offset_in_code,
                eh_hdr_offset_in_code,
                eh_hdr_size,
                eh_hdr_size,
                4,
            )
        )
    dynlib_phdr_idx = None
    if dynlib_payload:
        dynlib_phdr_idx = len(phdrs)
        phdrs.append((PT_SCE_DYNLIBDATA, PF_R, 0xC000, 0, 0, len(dynlib_payload), 0, 0x10))
        if dyn_size > 0:
            phdrs.append(
                (
                    PT_DYNAMIC,
                    PF_R | PF_W,
                    0xC000 + dyn_offset_in_dynlib,
                    0,
                    0,
                    dyn_size,
                    dyn_size,
                    8,
                )
            )

    e_ident = ELF64_MAGIC + bytes([2, 1, 1, 9]) + b"\x00" * 8
    ehdr_rest = struct.pack(
        "<HHIQQQIHHHHHH",
        0xFE10,
        62,
        1,
        entry_rva,
        64,
        0,
        0,
        64,
        56,
        len(phdrs),
        0,
        0,
        0,
    )
    elf_bytes = bytearray(e_ident + ehdr_rest)
    for p in phdrs:
        elf_bytes.extend(struct.pack("<IIQQQQQQ", *p))

    seg0_bytes = zlib.compress(code_payload) if compress_code else code_payload
    seg0_flags = (0 << 20) | SF_BFLG | (SF_COMP if compress_code else 0) | (SF_ENCR if encrypt_code else 0)
    seg1_flags = (1 << 20) | SF_BFLG

    num_segs = 3 if dynlib_phdr_idx is not None else 2
    elf_off = 32 + num_segs * 32
    data_cursor = (elf_off + len(elf_bytes) + 0xFF) & ~0xFF

    seg_entries = []
    payload_blobs = []

    seg_entries.append((seg0_flags, data_cursor, len(seg0_bytes), len(code_payload)))
    payload_blobs.append((data_cursor, seg0_bytes))
    data_cursor = (data_cursor + len(seg0_bytes) + 0xFF) & ~0xFF

    seg_entries.append((seg1_flags, data_cursor, len(data_payload), len(data_payload)))
    payload_blobs.append((data_cursor, data_payload))
    data_cursor = (data_cursor + len(data_payload) + 0xFF) & ~0xFF

    if dynlib_phdr_idx is not None:
        seg_dyn_flags = (dynlib_phdr_idx << 20) | SF_BFLG
        seg_entries.append((seg_dyn_flags, data_cursor, len(dynlib_payload), len(dynlib_payload)))
        payload_blobs.append((data_cursor, dynlib_payload))
        data_cursor = (data_cursor + len(dynlib_payload) + 0xFF) & ~0xFF

    self_hdr = struct.pack(
        "<4sIBBHHHQHHI",
        SELF_MAGIC,
        0x00010112,
        1,
        1,
        0,
        0x400,
        0x100,
        data_cursor,
        num_segs,
        0x22,
        0,
    )

    out = bytearray(data_cursor)
    out[:32] = self_hdr
    for idx, seg_tuple in enumerate(seg_entries):
        struct.pack_into("<QQQQ", out, 32 + idx * 32, *seg_tuple)
    out[elf_off : elf_off + len(elf_bytes)] = elf_bytes
    for off, blob in payload_blobs:
        out[off : off + len(blob)] = blob
    return bytes(out)


def _build_cie_and_fde_records(func_specs):
    """Builds a valid DWARF `.eh_frame` + `.eh_frame_hdr` pair at their target RVAs."""
    # CIE: len=20 (0x14), id=0, ver=1, aug="zR\0", code_align=1, data_align=-8 (0x78), ret_reg=16, aug_len=1, fde_enc=0x1b, pad
    cie_body = bytes([
        0, 0, 0, 0,             # cie_id = 0
        1,                      # version = 1
        ord("z"), ord("R"), 0,  # augmentation = "zR"
        1,                      # code_alignment_factor = 1
        0x78,                   # data_alignment_factor = -8
        16,                     # return_address_register = RIP (16)
        1,                      # augmentation_data_length = 1
        0x1B,                   # DW_EH_PE_pcrel | DW_EH_PE_sdata4
        0x0C, 0x07, 0x08, 0x90, 0x01, 0x00, 0x00,
    ])
    assert len(cie_body) == 20
    cie_rec = struct.pack("<I", len(cie_body)) + cie_body

    def pack_at(eh_frame_rva: int):
        stream = bytearray(cie_rec)
        fde_offsets = []
        for fn_start, fn_size in func_specs:
            fde_pos = len(stream)
            fde_offsets.append((fn_start, eh_frame_rva + fde_pos))
            cie_ptr = fde_pos + 4  # distance from cie_pointer field back to CIE @ 0
            pc_field_rva = eh_frame_rva + fde_pos + 8
            pc_rel = fn_start - pc_field_rva
            fde_body = struct.pack("<Iii", cie_ptr, pc_rel, fn_size)
            stream.extend(struct.pack("<I", len(fde_body)) + fde_body)
        stream.extend(struct.pack("<I", 0))  # zero terminator

        eh_hdr_rva = eh_frame_rva + len(stream)
        hdr = bytearray(
            struct.pack(
                "<BBBBii",
                1,
                DW_EH_PE_pcrel | DW_EH_PE_sdata4,
                DW_EH_PE_udata4,
                DW_EH_PE_datarel | DW_EH_PE_sdata4,
                eh_frame_rva - (eh_hdr_rva + 4),
                len(fde_offsets),
            )
        )
        for fn_start, fde_rva in fde_offsets:
            hdr.extend(struct.pack("<ii", fn_start - eh_hdr_rva, fde_rva - eh_hdr_rva))
        return bytes(stream), bytes(hdr)

    return pack_at


class TestBbrecompSuite(unittest.TestCase):
    def test_orbis_nid_thunk_gen_supports_fself_and_encrypted_self(self) -> None:
        unencrypted_fself = _build_synthetic_fself(code_payload=b"\x90" * 128, encrypt_code=False)
        info_fself = analyze_binary_header(unencrypted_fself)
        self.assertEqual(info_fself.format_type, "FSELF_ELF64")
        self.assertEqual(info_fself.machine, 62)
        self.assertEqual(info_fself.entry_point, 0x40)
        self.assertEqual(len(info_fself.load_segments), 2)

        encrypted_self = _build_synthetic_fself(code_payload=b"\x90" * 128, encrypt_code=True)
        info_enc = analyze_binary_header(encrypted_self)
        self.assertEqual(info_enc.format_type, "ENCRYPTED_SELF")

    def test_fself_loader_unwraps_uncompressed_and_zlib_compressed_segments(self) -> None:
        code = b"\x90" * 0x40 + b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" + b"\x90" * 0x38
        raw_fself = _build_synthetic_fself(code_payload=code, compress_code=True, data_memsz=0x200)
        img = load_eboot_bytes(raw_fself)
        self.assertEqual(img.format_type, "FSELF_ELF64")
        self.assertEqual(img.entry_rva, 0x40)
        self.assertEqual(img.tls_memsz, 0x750)
        self.assertEqual(img.read_vaddr(0x40, 8), b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3")
        # Verify zero-filled BSS read past data_payload filesz (32 bytes)
        self.assertEqual(img.read_vaddr(0x10020, 16), b"\x00" * 16)

        with self.assertRaises(ValueError):
            load_eboot_bytes(_build_synthetic_fself(code_payload=code, encrypt_code=True))

    def test_ehframe_analyzer_parses_cies_fdes_and_discovers_call_helpers(self) -> None:
        # Layout in code segment:
        #   0x20: non-FDE leaf helper `mov eax, 42; ret` (b8 2a 00 00 00 c3)
        #   0x40: _start (with FDE): `push rbp; mov rbp, rsp; call 0x20; pop rbp; ret`
        code_buf = bytearray(0x200)
        code_buf[0x20:0x26] = b"\xb8\x2a\x00\x00\x00\xc3"
        # At 0x44: E8 rel32 to 0x20 -> next_rva=0x49, rel32 = 0x20 - 0x49 = -0x29
        call_rel = struct.pack("<i", 0x20 - 0x49)
        fn_40 = b"\x55\x48\x89\xe5\xe8" + call_rel + b"\x5d\xc3"
        code_buf[0x40 : 0x40 + len(fn_40)] = fn_40

        eh_frame_rva = 0x100
        pack_fn = _build_cie_and_fde_records([(0x40, len(fn_40))])
        eh_stream, eh_hdr = pack_fn(eh_frame_rva)
        eh_hdr_rva = eh_frame_rva + len(eh_stream)
        code_buf[eh_frame_rva:eh_hdr_rva] = eh_stream
        code_buf[eh_hdr_rva : eh_hdr_rva + len(eh_hdr)] = eh_hdr

        fself = _build_synthetic_fself(
            code_payload=bytes(code_buf),
            eh_hdr_offset_in_code=eh_hdr_rva,
            eh_hdr_size=len(eh_hdr),
            entry_rva=0x40,
        )
        img = load_eboot_bytes(fself)
        cat = analyze_functions(img, discover_calls=True)

        self.assertEqual(cat.total_cies, 1)
        self.assertEqual(cat.eh_frame_function_count, 1)
        self.assertEqual(cat.call_discovered_count, 1)
        rvas = [f.start_rva for f in cat.functions]
        self.assertEqual(rvas, [0x20, 0x40])

        # Also unit-test standalone DWARF pointer encodings
        val, next_p = decode_eh_pointer(struct.pack("<i", -16), 0, DW_EH_PE_pcrel | DW_EH_PE_sdata4, field_rva=0x100)
        self.assertEqual((val, next_p), (0xF0, 4))
        cies, fdes, ranges = parse_eh_frame_stream(eh_stream, eh_frame_rva)
        self.assertEqual((cies, fdes, ranges), (1, 1, [(0x40, len(fn_40))]))

    def test_dynlib_imports_decodes_orbis_modules_and_nids(self) -> None:
        self.assertEqual(decode_orbis_id("A"), 0)
        self.assertEqual(decode_orbis_id("N"), 13)
        self.assertEqual(decode_orbis_id("q"), 42)

        nid_time = compute_orbis_nid("sceKernelGetProcessTime")
        strtab = (
            b"\x00"
            b"libkernel.prx\x00"        # off 1
            b"libkernel\x00"            # off 15
            + f"{nid_time}#B#B\x00".encode("ascii")  # off 25 (lib_id=1='B', mod_id=1='B')
        )
        sym0 = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)
        sym1 = struct.pack("<IBBHQQ", 25, 0x12, 0, 0, 0, 0)
        symtab = sym0 + sym1
        jmprel = struct.pack("<QQq", 0x10080, (1 << 32) | R_X86_64_JUMP_SLOT, 0)

        dynlib_blob = bytearray()
        str_off = len(dynlib_blob)
        dynlib_blob.extend(strtab)
        while len(dynlib_blob) % 8:
            dynlib_blob.append(0)
        sym_off = len(dynlib_blob)
        dynlib_blob.extend(symtab)
        jmp_off = len(dynlib_blob)
        dynlib_blob.extend(jmprel)
        dyn_off = len(dynlib_blob)

        dyn_entries = [
            (DT_INIT, 0x20),
            (DT_NEEDED, 1),
            (DT_SCE_STRTAB, str_off),
            (DT_SCE_STRSZ, len(strtab)),
            (DT_SCE_SYMTAB, sym_off),
            (DT_SCE_SYMENT, 24),
            (DT_SCE_SYMTABSZ, len(symtab)),
            (DT_SCE_JMPREL, jmp_off),
            (DT_SCE_PLTRELSZ, len(jmprel)),
            (DT_SCE_IMPORT_MODULE, (1 << 48) | 15),
            (DT_SCE_IMPORT_LIB, (1 << 48) | 15),
            (DT_NULL, 0),
        ]
        for tag, val in dyn_entries:
            dynlib_blob.extend(struct.pack("<QQ", tag, val))
        dyn_sz = len(dyn_entries) * 16

        # Place a PLT stub at RVA 0x60: `ff 25 1a 00 01 00` -> 0x66 + 0x1001a = 0x10080 (GOT slot!)
        code_with_plt = bytearray(b"\x90" * 128)
        code_with_plt[0x60:0x66] = b"\xff\x25" + struct.pack("<i", 0x10080 - 0x66)

        fself = _build_synthetic_fself(
            code_payload=bytes(code_with_plt),
            dynlib_payload=bytes(dynlib_blob),
            dyn_offset_in_dynlib=dyn_off,
            dyn_size=dyn_sz,
        )
        img = load_eboot_bytes(fself)
        imp = analyze_dynlib_imports(img)
        self.assertEqual(imp.needed_prx, ["libkernel.prx"])
        self.assertEqual(len(imp.imported_symbols), 1)
        sym = imp.imported_symbols[0]
        self.assertEqual(sym.nid, nid_time)
        self.assertEqual(sym.module_name, "libkernel")
        self.assertEqual(sym.resolved_name, "sceKernelGetProcessTime")
        self.assertEqual(sym.got_rva, 0x10080)
        self.assertEqual(sym.plt_rva, 0x60)

    def test_orbis_nid_database_resolves_crt_cpp_and_sdk_symbols(self) -> None:
        from tools.bbrecomp.nid_database import ORBIS_NID_DATABASE

        self.assertGreater(len(ORBIS_NID_DATABASE), 1900)
        for expected_sym in (
            "init_env",
            "catchReturnFromMain",
            "__cxa_atexit",
            "_Znwm",
            "_ZdlPv",
            "_ZNSt8ios_base4InitC1Ev",
            "sceKernelAllocateDirectMemory",
            "sceVideoOutOpen",
            "sceGnmSubmitAndFlipCommandBuffers",
            "sceFiosInitialize",
            "scePadReadState",
        ):
            self.assertEqual(ORBIS_NID_DATABASE.get(compute_orbis_nid(expected_sym)), expected_sym)

    def test_packed_simd_vex256_shuffles_conversions_and_bmi_lifting(self) -> None:
        # Exercise Wave 2 Jaguar AVX1/SSE packed ops + BMI1/ABM/atomics:
        #   c5 fc 28 c1          vmovaps ymm0, ymm1 (256-bit)
        #   c5 f0 58 d2          vaddps xmm2, xmm1, xmm2
        #   c5 e8 5d db          vminps xmm3, xmm2, xmm3
        #   c5 e0 c2 e3 01       vcmpps xmm4, xmm3, xmm3, 1 (LT_OS)
        #   c5 d8 c6 ed 1b       vshufps xmm5, xmm4, xmm5, 0x1b
        #   c5 f9 70 f5 e4       vpshufd xmm6, xmm5, 0xe4
        #   c4 e3 71 21 fe 10    vinsertps xmm7, xmm1, xmm6, 0x10
        #   c4 e3 79 0a c7 01    vroundss xmm0, xmm0, xmm7, 1 (floor)
        #   c5 fa 5b c8          vcvttps2dq xmm1, xmm0
        #   c4 e3 71 4a d0 40    vblendvps xmm2, xmm1, xmm0, xmm4
        #   0f ba e8 05          bts eax, 5
        #   f3 0f bc c8          tzcnt ecx, eax
        #   f3 0f bd d0          lzcnt edx, eax
        #   f3 0f b8 f0          popcnt esi, eax
        #   0f b1 ce             cmpxchg esi, ecx
        #   c4 e2 70 f2 c1       andn eax, edx, ecx
        #   c4 e2 70 f3 d8       blsr edx, eax
        #   c4 e2 70 f7 c8       bextr ecx, eax, edx
        #   c3                   ret
        simd_bmi_bytes = bytes.fromhex(
            "c5fc28c1"
            "c5f058d2"
            "c5e85ddb"
            "c5e0c2e301"
            "c5d8c6ed1b"
            "c5f970f5e4"
            "c4e37121fe10"
            "c4e3790ac701"
            "c5fa5bc8"
            "c4e3714ad040"
            "0fbae805"
            "f30fbcc8"
            "f30fbdd0"
            "f30fb8f0"
            "0fb1ce"
            "c4e270f2c1"
            "c4e270f3d8"
            "c4e270f7c8"
            "c3"
        )
        fn = DiscoveredFunction(start_rva=0x300, size=len(simd_bmi_bytes), source="eh_frame", name="sub_00000300")
        res = lift_function(fn, simd_bmi_bytes, emitted_rvas={0x300})
        self.assertEqual(res.fallback_inst_count, 0)
        self.assertEqual(res.lifted_inst_count, 19)

        with tempfile.TemporaryDirectory() as tmp:
            summary = emit_aot_shards_and_registry([res], Path(tmp), funcs_per_shard=8)
            clang = shutil.which("clang")
            if clang:
                proc = subprocess.run(
                    [
                        clang,
                        *ios_target_flags("17.0"),
                        "-std=c17",
                        "-fno-fast-math",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-Wno-comment",
                        f"-I{REPO_ROOT / 'include'}",
                        "-fsyntax-only",
                        str(summary.shard_paths[0]),
                        str(summary.registry_path),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_lifter_and_c_emitter_cover_alu_cfg_rip_tls_sse_vex_and_fallback(self) -> None:
        # Assemble a rich x86-64 function @ RVA 0x100 exercising:
        #   55                      push rbp
        #   48 89 e5                mov rbp, rsp
        #   64 48 8b 04 25 28 00 00 00  mov rax, qword ptr fs:[0x28]   (TLS via ctx->fs_base)
        #   48 8d 0d 10 00 00 00    lea rcx, [rip + 0x10]              (RIP-rel via ctx->guest_image_base)
        #   31 d2                   xor edx, edx
        #   ff c2                   inc edx
        #   83 fa 03                cmp edx, 3
        #   72 f9                   jb -7 (loop back to `inc edx`!)
        #   c5 fa 58 c1             vaddss xmm0, xmm0, xmm1            (Jaguar VEX scalar float)
        #   0f 2e c1                ucomiss xmm0, xmm1                 (NaN-safe IEEE-754 compare)
        #   ff d1                   call rcx                           (indirect call via bbios_aot_indirect_call)
        #   5d                      pop rbp
        #   c3                      ret
        inst_bytes = bytes.fromhex(
            "55"
            "4889e5"
            "64488b042528000000"
            "488d0d10000000"
            "31d2"
            "ffc2"
            "83fa03"
            "72f9"
            "c5fa58c1"
            "0f2ec1"
            "ffd1"
            "5d"
            "c3"
        )
        fn = DiscoveredFunction(start_rva=0x100, size=len(inst_bytes), source="eh_frame", name="sub_00000100")
        res = lift_function(fn, inst_bytes, emitted_rvas={0x100})
        self.assertEqual(res.fallback_inst_count, 0)
        self.assertEqual(res.lifted_inst_count, 13)

        # Second function @ RVA 0x200 with an intentional unlifted opcode (0F 31 = RDTSC) -> graceful fallback trap
        fn2_bytes = bytes.fromhex("0f31c3")
        fn2 = DiscoveredFunction(start_rva=0x200, size=len(fn2_bytes), source="eh_frame", name="sub_00000200")
        res2 = lift_function(fn2, fn2_bytes, emitted_rvas={0x100, 0x200})
        self.assertEqual(res2.fallback_inst_count, 1)
        self.assertIn("ctx->rip = bb_rva_ptr(ctx, 0x200ULL); return;", res2.instructions[0].c_lines[0])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            # Pass out-of-order to verify emitter sorts ascending by guest_rva
            summary = emit_aot_shards_and_registry([res2, res], out_dir, funcs_per_shard=8)
            shard_code = summary.shard_paths[0].read_text(encoding="utf-8")
            reg_code = summary.registry_path.read_text(encoding="utf-8")

            self.assertIn("ctx->fs_base", shard_code)
            self.assertIn("ctx->guest_image_base", shard_code)
            self.assertIn("bbios_aot_indirect_call", shard_code)
            self.assertIn("bb_flags_ucomiss", shard_code)
            self.assertLess(reg_code.index("0x00000100ULL"), reg_code.index("0x00000200ULL"))

            clang = shutil.which("clang")
            if clang:
                proc = subprocess.run(
                    [
                        clang,
                        *ios_target_flags("17.0"),
                        "-std=c17",
                        "-fno-fast-math",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-Wno-comment",
                        f"-I{REPO_ROOT / 'include'}",
                        "-fsyntax-only",
                        str(summary.shard_paths[0]),
                        str(summary.registry_path),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    @unittest.skipUnless(REAL_EBOOT_PATH.exists(), "Real Bloodborne v1.09 eboot.bin not staged")
    def test_real_bloodborne_eboot_preview_artifacts_and_metrics(self) -> None:
        manifest_path = AOT_PREVIEW_DIR / "eboot_manifest.json"
        imports_path = AOT_PREVIEW_DIR / "eboot_imports.json"
        if not manifest_path.exists() or not imports_path.exists():
            run_pipeline(REAL_EBOOT_PATH, AOT_PREVIEW_DIR, max_funcs=600)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        imports = json.loads(imports_path.read_text(encoding="utf-8"))

        self.assertEqual(manifest["container_format"], "FSELF_ELF64")
        self.assertEqual(manifest["entry_rva"], "0xa0")
        self.assertEqual(manifest["main_rva"], "0x1e4a6c0")
        self.assertEqual(manifest["tls"]["memsz"], 0x750)
        self.assertEqual(manifest["global_constructors"]["ctors_count"], 18443)
        self.assertEqual(manifest["function_catalog"]["eh_frame_functions"], 162959)
        self.assertGreaterEqual(manifest["aot_lift_summary"]["functions_emitted"], 600)
        self.assertGreaterEqual(manifest["aot_lift_summary"]["instruction_lift_coverage_pct"], 99.8)

        self.assertEqual(imports["needed_prx_count"], 42)
        self.assertEqual(imports["total_imported_nids"], 701)
        self.assertGreaterEqual(imports["resolved_nid_count"], 670)
        self.assertIn("libkernel", imports["modules"])
        self.assertIn("libSceGnmDriver", imports["modules"])
        self.assertIn("libSceVideoOut", imports["modules"])
        # Verify PLT + GOT RVA mapping on resolved imports
        video_syms = {s["resolved_name"]: s for s in imports["modules"]["libSceVideoOut"] if s["resolved_name"]}
        self.assertIn("sceVideoOutOpen", video_syms)
        self.assertIsNotNone(video_syms["sceVideoOutOpen"]["plt_rva"])
        self.assertIsNotNone(video_syms["sceVideoOutOpen"]["got_rva"])

        # Verify analyze_binary_header on real eboot.bin prefix
        with REAL_EBOOT_PATH.open("rb") as f:
            hdr_prefix = f.read(65536)
        hdr_info = analyze_binary_header(hdr_prefix)
        self.assertEqual(hdr_info.format_type, "FSELF_ELF64")
        self.assertEqual(hdr_info.entry_point, 0xA0)


if __name__ == "__main__":
    unittest.main()
