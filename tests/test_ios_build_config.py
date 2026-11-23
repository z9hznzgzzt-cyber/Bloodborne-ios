from __future__ import annotations

import plistlib
import struct
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent


def swift_equivalent_classify_eboot_header(header_bytes: bytes, file_size_bytes: int) -> Tuple[str, str, float]:
    """Exact Python mirror of `GameDumpValidator.classifyEbootHeader(_:fileSizeBytes:)`."""
    if len(header_bytes) < 4:
        return ("invalidBinaryFormat", "", 0.0)

    size_mb = file_size_bytes / 1_048_576.0
    magic = header_bytes[:4]

    if magic == b"\x7fELF":
        return ("ready", "ELF64 Puro", size_mb)

    if magic == b"\x4f\x15\x3d\x1d":
        if len(header_bytes) < 0x20:
            return ("encryptedRetailSelfDetected", "", 0.0)

        (num_segments,) = struct.unpack_from("<H", header_bytes, 0x18)
        if num_segments <= 0 or num_segments > 64:
            return ("encryptedRetailSelfDetected", "", 0.0)

        elf_offset = 0x20 + num_segments * 32
        if len(header_bytes) < elf_offset + 4:
            return ("encryptedRetailSelfDetected", "", 0.0)

        for seg_idx in range(num_segments):
            (seg_flags,) = struct.unpack_from("<Q", header_bytes, 0x20 + seg_idx * 32)
            if (seg_flags & 0x2) != 0:
                return ("encryptedRetailSelfDetected", "", 0.0)

        if header_bytes[elf_offset : elf_offset + 4] != b"\x7fELF":
            return ("encryptedRetailSelfDetected", "", 0.0)

        return ("ready", "FSELF v1.09 Desencriptado", size_mb)

    return ("invalidBinaryFormat", "", 0.0)


class TestIosBuildAndAppConfig(unittest.TestCase):
    def test_info_plist_xml_and_iphone_air_promotion_keys(self) -> None:
        plist_path = REPO_ROOT / "ios-app" / "Info.plist"
        raw = plist_path.read_bytes()

        # Verify strict XML well-formedness and Apple PropertyList schema
        ET.fromstring(raw.decode("utf-8"))
        info = plistlib.loads(raw)

        self.assertIs(info.get("CADisableMinimumFrameDurationOnPhone"), True)
        self.assertIs(info.get("UIFileSharingEnabled"), True)
        self.assertIs(info.get("LSSupportsOpeningDocumentsInPlace"), True)
        self.assertIs(info.get("UIRequiresFullScreen"), True)
        self.assertIs(info.get("GCSupportsControllerUserInteraction"), True)
        self.assertEqual(
            info.get("UISupportedInterfaceOrientations"),
            [
                "UIInterfaceOrientationLandscapeLeft",
                "UIInterfaceOrientationLandscapeRight",
            ],
        )

    def test_entitlements_xml_sideload_friendly_zero_jit(self) -> None:
        ent_path = REPO_ROOT / "ios-app" / "Bloodborne.entitlements"
        raw = ent_path.read_bytes()

        ET.fromstring(raw.decode("utf-8"))
        ent = plistlib.loads(raw)

        self.assertIs(ent.get("com.apple.developer.kernel.increased-memory-limit"), True)
        self.assertIs(ent.get("com.apple.developer.kernel.extended-virtual-addressing"), True)

        # Must stay 100% sideload-friendly (no JIT / private dynamic-codesigning entitlements)
        forbidden_jit_keys = {
            "dynamic-codesigning",
            "com.apple.security.cs.allow-jit",
            "com.apple.security.cs.allow-unsigned-executable-memory",
            "get-task-allow",
        }
        self.assertTrue(forbidden_jit_keys.isdisjoint(ent.keys()))

    def test_bridging_header_includes_aot_abi_and_all_subsystems(self) -> None:
        bridging = (REPO_ROOT / "ios-app" / "BloodborneiOS-Bridging-Header.h").read_text(encoding="utf-8")
        for header in (
            '"bbios/aot_abi.h"',
            '"bbios/bbios_memory.h"',
            '"bbios/bbios_cpu.h"',
            '"bbios/bbios_hle.h"',
            '"bbios/bbios_gpu_metal.h"',
        ):
            self.assertIn(header, bridging)

    def test_fself_validator_logic_and_local_dump_equivalence(self) -> None:
        swift_src = (REPO_ROOT / "ios-app" / "Sources" / "GameDumpValidator.swift").read_text(encoding="utf-8")
        self.assertIn('"FSELF v1.09 Desencriptado"', swift_src)
        self.assertIn('"ELF64 Puro"', swift_src)
        self.assertIn("encryptedRetailSelfDetected", swift_src)
        self.assertIn("iPhoneAir12GB", swift_src)
        self.assertIn("0x18", swift_src)
        self.assertIn("0x20", swift_src)

        # 1. Synthetic unencrypted 8-segment Bloodborne v1.09 FSELF (matching real segment flags)
        fself_buf = bytearray(512)
        fself_buf[0:4] = b"\x4f\x15\x3d\x1d"
        struct.pack_into("<H", fself_buf, 0x18, 8)
        real_flags = [0x110004, 0x2804, 0x310004, 0x102804, 0x510004, 0x702804, 0x710004, 0x802804]
        for idx, flg in enumerate(real_flags):
            struct.pack_into("<Q", fself_buf, 0x20 + idx * 32, flg)
        fself_buf[0x120:0x124] = b"\x7fELF"

        state, fmt, _ = swift_equivalent_classify_eboot_header(bytes(fself_buf), 93_825_704)
        self.assertEqual(state, "ready")
        self.assertEqual(fmt, "FSELF v1.09 Desencriptado")

        # 2. Retail encrypted PS4 SELF (seg0_flags has bit 0x2 set, even with embedded ELF header)
        encrypted_self = bytearray(fself_buf)
        struct.pack_into("<Q", encrypted_self, 0x20, 0x110004 | 0x2)
        state_enc, _, _ = swift_equivalent_classify_eboot_header(bytes(encrypted_self), 93_825_704)
        self.assertEqual(state_enc, "encryptedRetailSelfDetected")

        # 3. SELF missing embedded ELF64 magic
        missing_elf_self = bytearray(fself_buf)
        missing_elf_self[0x120:0x124] = b"\x00\x00\x00\x00"
        state_no_elf, _, _ = swift_equivalent_classify_eboot_header(bytes(missing_elf_self), 93_825_704)
        self.assertEqual(state_no_elf, "encryptedRetailSelfDetected")

        # 4. Pure unwrapped ELF64
        pure_elf = b"\x7fELF" + b"\x02\x01\x01\x09" + b"\x00" * 120
        state_elf, fmt_elf, _ = swift_equivalent_classify_eboot_header(pure_elf, 90 * 1024 * 1024)
        self.assertEqual((state_elf, fmt_elf), ("ready", "ELF64 Puro"))

        # 5. Invalid arbitrary file
        state_bad, _, _ = swift_equivalent_classify_eboot_header(b"MZ\x90\x00\x03\x00", 1024)
        self.assertEqual(state_bad, "invalidBinaryFormat")

        # 6. Validate directly against user's real Bloodborne v1.09 eboot.bin when present locally
        local_eboot = REPO_ROOT / "external" / "local_dump" / "eboot.bin"
        if local_eboot.exists():
            with local_eboot.open("rb") as fh:
                real_header = fh.read(4096)
            real_size = local_eboot.stat().st_size
            real_state, real_fmt, real_mb = swift_equivalent_classify_eboot_header(real_header, real_size)
            self.assertEqual(real_state, "ready")
            self.assertEqual(real_fmt, "FSELF v1.09 Desencriptado")
            self.assertGreater(real_mb, 80.0)
            self.assertLess(real_mb, 100.0)

    def test_swift_touch_overlay_and_iphone_air_presets(self) -> None:
        overlay_src = (REPO_ROOT / "ios-app" / "Sources" / "GamepadAndTouchOverlay.swift").read_text(encoding="utf-8")
        self.assertIn("struct VirtualThumbstickView", overlay_src)
        self.assertIn("leftStick", overlay_src)
        self.assertIn("rightStick", overlay_src)
        self.assertIn("overlayOpacity", overlay_src)
        self.assertIn("GCDualSenseGamepad", overlay_src)
        self.assertIn("pulseButton(.r3)", overlay_src)
        self.assertIn("pulseButton(.l3)", overlay_src)

        app_src = (REPO_ROOT / "ios-app" / "Sources" / "BloodborneApp.swift").read_text(encoding="utf-8")
        self.assertIn("Air Balanced 40 FPS (ProMotion 120Hz)", app_src)
        self.assertIn("Air Performance 60 FPS", app_src)
        self.assertIn("Air Quality 30 FPS", app_src)
        self.assertIn("16:9 Clássico 1080p", app_src)
        self.assertIn("1482", app_src)
        self.assertIn("684", app_src)
        self.assertIn("2736", app_src)
        self.assertIn("1260", app_src)
        self.assertIn("100% AOT Estático — Sem JIT", app_src)
        self.assertIn("CompactTelemetryPillView", app_src)
        self.assertIn("bbios_guest_boot_run(", app_src)
        boot_src = (REPO_ROOT / "src" / "platform" / "guest_boot.c").read_text(encoding="utf-8")
        self.assertIn("bbios_load_fself_or_elf_eboot(", boot_src)
        self.assertIn("bbios_cpu_init(false)", boot_src)
        self.assertIn("bbios_cpu_step_or_run(", boot_src)

    def test_cmakelists_glob_aot_only_and_nan_flags(self) -> None:
        cmake_src = (REPO_ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertRegex(cmake_src, r"option\(\s*BBIOS_AOT_ONLY\b[^\n]*\bON\s*\)")
        self.assertIn("CONFIGURE_DEPENDS", cmake_src)
        self.assertIn("src/platform/*.c", cmake_src)
        self.assertIn("src/hle/*.c", cmake_src)
        self.assertIn("src/cpu/*.c", cmake_src)
        self.assertIn("src/gpu/*.mm", cmake_src)
        self.assertIn("src/gpu/*.cpp", cmake_src)
        self.assertIn("BBIOS_AOT_SHARDS_DIR", cmake_src)
        self.assertIn("generated/aot", cmake_src)
        self.assertIn("BBIOS_AOT_ONLY=1", cmake_src)
        self.assertIn("-fno-fast-math", cmake_src)

    def test_project_yml_sources_and_xcodegen_settings(self) -> None:
        project_yml_path = REPO_ROOT / "project.yml"
        project_txt = project_yml_path.read_text(encoding="utf-8")

        for expected in (
            "path: ios-app/Sources",
            "path: src/platform",
            "path: src/hle",
            "path: src/cpu",
            "path: src/gpu",
            "path: generated/aot",
            "INFOPLIST_FILE: ios-app/Info.plist",
            "CODE_SIGN_ENTITLEMENTS: ios-app/Bloodborne.entitlements",
            "SWIFT_OBJC_BRIDGING_HEADER: ios-app/BloodborneiOS-Bridging-Header.h",
            '"BBIOS_AOT_ONLY=1"',
            '"-fno-fast-math"',
        ):
            self.assertIn(expected, project_txt)

        try:
            import yaml  # type: ignore

            parsed = yaml.safe_load(project_txt)
            self.assertEqual(parsed["name"], "BloodborneiOS")
            target = parsed["targets"]["BloodborneiOS"]
            source_paths = [
                (item["path"] if isinstance(item, dict) else item)
                for item in target["sources"]
            ]
            for req_path in ("ios-app/Sources", "src/platform", "src/hle", "src/cpu", "src/gpu", "generated/aot"):
                self.assertIn(req_path, source_paths)
        except ImportError:
            # No tabs allowed in valid YAML
            self.assertNotIn("\t", project_txt)

    def test_github_workflow_ci_pipeline_structure(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "build-ios-ipa.yml"
        wf_txt = wf_path.read_text(encoding="utf-8")

        self.assertIn("patch_upstream_gpu.py", wf_txt)
        self.assertIn("sync_upstream_v1986.py", wf_txt)
        self.assertIn('unittest discover -s tests -p "test_*.py"', wf_txt)
        self.assertIn("-DBBIOS_AOT_ONLY=", wf_txt)
        self.assertIn("-DBBIOS_AOT_SHARDS_DIR=", wf_txt)
        self.assertIn("generated/aot", wf_txt)
        self.assertIn("xcodegen generate", wf_txt)
        self.assertIn("Bloodborne-iOS-unsigned.ipa", wf_txt)

        try:
            import yaml  # type: ignore

            parsed = yaml.safe_load(wf_txt)
            self.assertIn("build-ipa", parsed["jobs"])
            steps = parsed["jobs"]["build-ipa"]["steps"]
            self.assertGreaterEqual(len(steps), 6)
        except ImportError:
            self.assertNotIn("\t", wf_txt)


if __name__ == "__main__":
    unittest.main()
