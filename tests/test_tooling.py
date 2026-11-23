import struct
import tempfile
import unittest
from pathlib import Path

from scripts.orbis_nid_thunk_gen import (
    ELF64_MAGIC,
    PT_LOAD,
    SELF_MAGIC,
    analyze_binary_header,
    compute_orbis_nid,
    generate_c_hle_table,
)
from scripts.sync_upstream_v1986 import audit_upstream_tree, classify_source_text


class TestBloodborneIosTooling(unittest.TestCase):
    def test_orbis_nid_format_and_determinism(self) -> None:
        nid = compute_orbis_nid("sceKernelGetProcessTime")
        self.assertEqual(len(nid), 11)
        self.assertNotIn("/", nid)
        self.assertNotIn("=", nid)
        # Deterministic across runs
        self.assertEqual(nid, compute_orbis_nid("sceKernelGetProcessTime"))

    def test_detects_encrypted_ps4_self_binary(self) -> None:
        fake_self = SELF_MAGIC + b"\x00" * 128
        info = analyze_binary_header(fake_self)
        self.assertEqual(info.format_type, "ENCRYPTED_SELF")

    def test_parses_decrypted_elf64_eboot_header(self) -> None:
        # Construct a valid minimal 64-bit x86-64 ELF header + 1 PT_LOAD segment (16 MiB)
        e_ident = ELF64_MAGIC + bytes([2, 1, 1, 9]) + b"\x00" * 8
        ehdr_rest = struct.pack(
            "<HHIQQQIHHHHHH",
            2,          # ET_EXEC
            62,         # EM_X86_64
            1,          # EV_CURRENT
            0x400100,   # e_entry
            64,         # e_phoff
            0,          # e_shoff
            0,          # e_flags
            64,         # e_ehsize
            56,         # e_phentsize
            1,          # e_phnum
            0,
            0,
            0,
        )
        phdr = struct.pack(
            "<IIQQQQQQ",
            PT_LOAD,
            5,                  # PF_R | PF_X
            0x4000,             # p_offset
            0x0000000800000000, # p_vaddr
            0x0000000800000000, # p_paddr
            16 * 1024 * 1024,   # p_filesz
            16 * 1024 * 1024,   # p_memsz
            0x4000,             # 16 KiB Orbis/iOS alignment
        )
        info = analyze_binary_header(e_ident + ehdr_rest + phdr)
        self.assertEqual(info.format_type, "ELF64")
        self.assertEqual(info.machine, 62)
        self.assertEqual(info.entry_point, 0x400100)
        self.assertEqual(len(info.load_segments), 1)
        self.assertEqual(info.total_load_memsz, 16 * 1024 * 1024)

    def test_generates_c_hle_registration_header(self) -> None:
        code = generate_c_hle_table({"libScePad": ["scePadInit", "scePadReadState"]})
        self.assertIn("bbios_thunk_scePadInit", code)
        self.assertIn('bbios_hle_register_nid("libScePad"', code)

    def test_upstream_classifier_detects_win32_x86_and_vulkan(self) -> None:
        win_code = "#include <windows.h>\nvoid* p = VirtualAlloc2(0,0,0,0,0,0,0);\n__cpuid(info, 0);"
        tags = classify_source_text(win_code, "src/probe.c")
        self.assertIn("win32_api_dep", tags)
        self.assertIn("x86_64_arch_dep", tags)

        vk_code = "#include <vulkan/vulkan.h>\nvoid draw(VkCommandBuffer cmd) {}"
        vk_tags = classify_source_text(vk_code, "gpu/renderer.cpp")
        self.assertIn("vulkan_moltenvk_ready", vk_tags)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "probe.c").write_text(win_code, encoding="utf-8")
            report = audit_upstream_tree(root)
            self.assertTrue(report["upstream_found"])
            self.assertEqual(report["total_scanned"], 1)


if __name__ == "__main__":
    unittest.main()
