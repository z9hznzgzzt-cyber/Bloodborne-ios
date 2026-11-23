import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import ios_target_flags

from tests.test_hle_darwin import MOCK_DARWIN_IOS_HEADERS

REPO_ROOT = Path(__file__).resolve().parent.parent
INCLUDE_DIR = REPO_ROOT / "include"
SRC_DIR = REPO_ROOT / "src"
PREVIEW_DIR = REPO_ROOT / "build" / "aot_preview"


class TestFullStackIosArm64Integration(unittest.TestCase):
    """
    Coordinator Full-Stack Verification:
    Compiles ALL C17 modules across Track 1 (Real Bloodborne v1.09 AOT C17 shards),
    Track 2 (AOT Dispatcher + Zero-JIT Interpreter), and Track 3 (Darwin Memory + Orbis HLE)
    into `arm64-apple-ios17.0` Mach-O object files and verifies 100% cross-module symbol linkage!
    """

    @unittest.skipUnless(shutil.which("clang") and shutil.which("llvm-nm"), "clang + llvm-nm required")
    def test_unified_arm64_ios_macho_link_consistency_with_real_eboot_aot_shards(self) -> None:
        clang_bin = shutil.which("clang")
        nm_bin = shutil.which("llvm-nm")
        assert clang_bin is not None and nm_bin is not None

        all_c_sources = sorted(
            list((SRC_DIR / "platform").glob("*.c"))
            + list((SRC_DIR / "hle").glob("*.c"))
            + list((SRC_DIR / "cpu").glob("*.c"))
        )
        has_preview = PREVIEW_DIR.exists() and any(PREVIEW_DIR.glob("aot_shard_*.c"))
        if has_preview:
            all_c_sources.extend(sorted(PREVIEW_DIR.glob("*.c")))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sdk_inc = tmp_path / "mock_ios_sdk"
            for rel_hdr, content in MOCK_DARWIN_IOS_HEADERS.items():
                hdr_file = sdk_inc / rel_hdr
                hdr_file.parent.mkdir(parents=True, exist_ok=True)
                hdr_file.write_text(content, encoding="utf-8")

            # Extend minimal C17 prototypes in mock iOS SDK (without replacing existing malloc/memcpy/read decls)
            with (sdk_inc / "stdlib.h").open("a", encoding="utf-8") as fp:
                fp.write(
                    "\nchar *getenv(const char *name);\n"
                    "void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));\n"
                )
            with (sdk_inc / "string.h").open("a", encoding="utf-8") as fp:
                fp.write("\nvoid *memmove(void *dst, const void *src, size_t n);\n")
            with (sdk_inc / "unistd.h").open("a", encoding="utf-8") as fp:
                fp.write("\ntypedef int pid_t;\npid_t getpid(void);\n")

            obj_files: list[Path] = []
            for idx, src in enumerate(all_c_sources):
                obj = tmp_path / f"{idx:02d}_{src.stem}.o"
                cmd = [
                    clang_bin,
                    *ios_target_flags("17.0"),
                    "-std=c17",
                    "-O2",
                    "-fno-fast-math",
                    "-Wall",
                    "-Wextra",
                    "-Wno-unused-parameter",
                    "-Wno-comment",
                    "-Werror",
                    "-DBBIOS_AOT_ONLY=1",
                    f"-I{INCLUDE_DIR}",
                    f"-I{SRC_DIR}",
                    f"-isystem{sdk_inc}",
                ]
                if has_preview:
                    cmd.extend(["-DBBIOS_HAS_AOT_SHARDS=1", f"-I{PREVIEW_DIR}"])
                cmd.extend(["-c", str(src), "-o", str(obj)])

                proc = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"Unified ARM64 iOS Mach-O compile failed for {src}:\n{proc.stderr}",
                )
                obj_files.append(obj)

            defined_globals: dict[str, str] = {}
            undefined_refs: set[str] = set()
            optional_registry_is_weak = False

            for obj in obj_files:
                if not has_preview and obj.stem.endswith("_bbcpu_arm64_bridge"):
                    symbols = subprocess.check_output([nm_bin, "-m", str(obj)], text=True)
                    optional_registry_is_weak = any(
                        "weak external _bbios_aot_get_registry" in line
                        for line in symbols.splitlines()
                    )
                nm_proc = subprocess.run([nm_bin, "-g", str(obj)], capture_output=True, text=True, check=True)
                for line in nm_proc.stdout.splitlines():
                    parts = line.split()
                    if len(parts) == 2 and parts[0] == "U":
                        undefined_refs.add(parts[1])
                    elif len(parts) >= 3 and parts[1] in ("T", "D", "S", "C"):
                        sym = parts[2]
                        self.assertNotIn(
                            sym,
                            defined_globals,
                            f"Symbol collision across tracks: {sym} in {obj.name} vs {defined_globals.get(sym)}",
                        )
                        defined_globals[sym] = obj.name

            unresolved_internal = sorted(
                s for s in undefined_refs
                if (s.startswith("_bbios_") or s.startswith("_bb_aot_")) and s not in defined_globals
                and not (s == "_bbios_aot_get_registry" and optional_registry_is_weak)
            )
            self.assertEqual(
                unresolved_internal,
                [],
                f"Unresolved cross-track symbols: {unresolved_internal}",
            )

            if has_preview:
                # Verify real Bloodborne _start (0xa0), _init (0x20), and main (0x1e4a6c0) are compiled ARM64 symbols!
                self.assertIn("_bb_aot_sub_000000a0", defined_globals)
                self.assertIn("_bb_aot_sub_00000020", defined_globals)
                self.assertIn("_bb_aot_sub_01e4a6c0", defined_globals)
                self.assertIn("_bbios_aot_get_registry", defined_globals)


if __name__ == "__main__":
    unittest.main()
