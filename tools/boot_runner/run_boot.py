#!/usr/bin/env python3
"""Compiles and runs the Zero-JIT AOT Headless Boot Runner against C:\\Bloodborne\\game."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.test_hle_darwin import KERNEL32_DEF, MOCK_WIN32_HEADERS, UCRTBASE_DEF

USE_AOT = os.environ.get("BBIOS_TEST_AOT") == "1"
USE_THREADS = os.environ.get("BBIOS_TEST_THREADS") == "1"
VULKAN_SPIRV = os.environ.get("BBIOS_TEST_VULKAN_SPIRV")
MODE = ("aot" if USE_AOT else "interpreter") + ("-threads" if USE_THREADS else "")
if VULKAN_SPIRV:
    MODE += "-vulkan"
BUILD_DIR = REPO_ROOT / "build" / "boot_runner" / MODE
PREVIEW_DIR = REPO_ROOT / "build" / "aot_preview"
AOT_FLAGS = ["-DBBIOS_HAS_AOT_SHARDS=1"] if USE_AOT else []
TRACE_FLAGS = ["-DBBIOS_TRACE_BOOT=1"]
if USE_THREADS:
    TRACE_FLAGS.append("-DBBIOS_TEST_THREADS=1")


def main() -> int:
    clang = shutil.which("clang")
    dlltool = shutil.which("llvm-dlltool")
    lld_link = shutil.which("lld-link")
    if not clang:
        print("ERROR: clang not found in PATH", file=sys.stderr)
        return 1
    sdk = None
    if VULKAN_SPIRV:
        sdk_path = os.environ.get("VULKAN_SDK")
        if sys.platform != "win32" or not USE_THREADS or not sdk_path:
            print("Vulkan boot diagnostic requires Windows, BBIOS_TEST_THREADS=1 and VULKAN_SDK",
                  file=sys.stderr)
            return 1
        sdk = Path(sdk_path)
        if not (sdk / "Include" / "vulkan" / "vulkan.h").is_file() or not (
            sdk / "Lib" / "vulkan-1.lib"
        ).is_file() or not Path(VULKAN_SPIRV).is_file():
            print("Vulkan SDK or local SPIR-V diagnostic module missing", file=sys.stderr)
            return 1

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    exe_path = BUILD_DIR / "bbios_headless_boot.exe"

    sources = (
        sorted((REPO_ROOT / "src" / "platform").glob("*.c"))
        + sorted((REPO_ROOT / "src" / "hle").glob("*.c"))
        + sorted((REPO_ROOT / "src" / "cpu").glob("*.c"))
        + (sorted(PREVIEW_DIR.glob("*.c")) if USE_AOT else [])
        + [REPO_ROOT / "tools" / "boot_runner" / "headless_boot.c"]
    )

    if sys.platform == "win32":
        assert dlltool is not None and lld_link is not None
        win_inc = BUILD_DIR / "win_inc"
        for rel_hdr, content in MOCK_WIN32_HEADERS.items():
            hdr_file = win_inc / rel_hdr
            hdr_file.parent.mkdir(parents=True, exist_ok=True)
            hdr_file.write_text(content, encoding="utf-8")

        # Extend minimal string/stdlib declarations needed by src/cpu/* and headless_boot.c
        with (win_inc / "string.h").open("a", encoding="utf-8") as fp:
            fp.write("\nvoid *memmove(void *dst, const void *src, size_t n);\n"
                     "int memcmp(const void *lhs, const void *rhs, size_t n);\n")
        with (win_inc / "stdlib.h").open("a", encoding="utf-8") as fp:
            fp.write(
                "\nchar *getenv(const char *name);\n"
                "unsigned long long strtoull(const char *s, char **endptr, int base);\n"
                "void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));\n"
            )

        k32_def, k32_lib = BUILD_DIR / "k32.def", BUILD_DIR / "k32.lib"
        ucrt_def, ucrt_lib = BUILD_DIR / "ucrt.def", BUILD_DIR / "ucrt.lib"
        with (win_inc / "windows.h").open("a", encoding="utf-8") as fp:
            fp.write(
                "\nHANDLE GetCurrentProcess(void);\n"
                "BOOL ReadProcessMemory(HANDLE process, const void *address, void *buffer, "
                "size_t size, size_t *bytes_read);\n"
                "BOOL WriteProcessMemory(HANDLE process, void *address, const void *buffer, "
                "size_t size, size_t *bytes_written);\n"
            )
        k32_def.write_text(
            KERNEL32_DEF + "\nSetUnhandledExceptionFilter\nGetCurrentProcess\nReadProcessMemory\nWriteProcessMemory\n",
            encoding="utf-8",
        )
        ucrt_def.write_text(
            UCRTBASE_DEF
            + "\nputchar\nfputc\nwcslen\nmemmove\nmemcmp\ngetenv\nstrtoull\nqsort\n"
            + "_configure_narrow_argv\n_initialize_narrow_environment\n__p___argc\n__p___argv\n",
            encoding="utf-8",
        )
        subprocess.run([dlltool, "-m", "i386:x86-64", "-d", str(k32_def), "-l", str(k32_lib)], check=True)
        subprocess.run([dlltool, "-m", "i386:x86-64", "-d", str(ucrt_def), "-l", str(ucrt_lib)], check=True)

        entry_c = BUILD_DIR / "win_entry.c"
        entry_c.write_text(
            """
            int _fltused = 0;
            void exit(int code);
            extern char ***__p___argv(void);
            extern int *__p___argc(void);
            int _configure_narrow_argv(int mode);
            int _initialize_narrow_environment(void);
            int main(int argc, char **argv);
            void mainCRTStartup(void) {
                _configure_narrow_argv(1);
                _initialize_narrow_environment();
                int rc = main(*__p___argc(), *__p___argv());
                exit(rc);
            }
            """,
            encoding="utf-8",
        )

        all_srcs = [*sources, entry_c]
        if USE_THREADS:
            all_srcs.append(Path(__file__).with_name("windows_tls.c"))
        if sdk:
            all_srcs.append(Path(__file__).with_name("vulkan_compute.c"))
            rectlist_spv = BUILD_DIR / "rectlist.spv"
            rectlist_geom = Path(__file__).with_name("rectlist_replay.geom")
            glslang = sdk / "Bin" / "glslangValidator.exe"
            if glslang.is_file() and rectlist_geom.is_file() and not rectlist_spv.is_file():
                subprocess.run([str(glslang), "-V", "-o", str(rectlist_spv), str(rectlist_geom)], check=True)
            if rectlist_spv.is_file():
                os.environ.setdefault("BBIOS_TEST_RECTLIST_SPIRV", str(rectlist_spv))
        print(f"Compiling {len(all_srcs)} C17 translation units | AOT preview={USE_AOT}", flush=True)
        objs: list[str] = []
        for idx, src in enumerate(all_srcs):
            obj = BUILD_DIR / f"{idx:02d}_{src.stem}.obj"
            if obj.exists() and obj.stat().st_mtime >= src.stat().st_mtime and src.stem != "aot_dispatcher":
                objs.append(str(obj))
                continue
            c_proc = subprocess.run(
                [
                    clang,
                    "--target=x86_64-pc-windows-msvc",
                    "-std=c17",
                    "-O2",
                    "-fno-fast-math",
                    "-mno-stack-arg-probe",
                    "-Wno-comment",
                    "-Wno-unused-parameter",
                    "-D_declspec(x)=",
                    *([] if USE_THREADS else ["-D_Thread_local="]),
                    "-DBBIOS_AOT_ONLY=1",
                    *AOT_FLAGS,
                    *TRACE_FLAGS,
                    *([f"-I{sdk / 'Include'}", "-DBBIOS_TEST_VULKAN=1"] if sdk else []),
                    f"-I{REPO_ROOT / 'include'}",
                    f"-I{REPO_ROOT / 'src'}",
                    f"-I{PREVIEW_DIR}",
                    f"-isystem{win_inc}",
                    "-c",
                    str(src),
                    "-o",
                    str(obj),
                ],
                capture_output=True,
                text=True,
            )
            if c_proc.returncode != 0:
                print(f"Compile failed on {src.name}:\n{c_proc.stderr}", file=sys.stderr)
                return c_proc.returncode
            objs.append(str(obj))

        l_proc = subprocess.run(
            [
                lld_link,
                "/SUBSYSTEM:CONSOLE",
                "/STACK:16777216,2097152",
                "/ENTRY:mainCRTStartup",
                *(["/INCLUDE:_tls_used"] if USE_THREADS else []),
                f"/OUT:{exe_path}",
                f"/MAP:{exe_path.with_suffix('.map')}",
                *objs,
                str(k32_lib),
                str(ucrt_lib),
                *([str(sdk / "Lib" / "vulkan-1.lib")] if sdk else []),
            ],
            capture_output=True,
            text=True,
        )
        if l_proc.returncode != 0:
            print(f"Link failed:\n{l_proc.stderr}\n{l_proc.stdout}", file=sys.stderr)
            return l_proc.returncode
    else:
        c_proc = subprocess.run(
            [
                clang,
                "-std=c17",
                "-O2",
                "-fno-fast-math",
                "-DBBIOS_AOT_ONLY=1",
                *AOT_FLAGS,
                *TRACE_FLAGS,
                f"-I{REPO_ROOT / 'include'}",
                f"-I{REPO_ROOT / 'src'}",
                f"-I{PREVIEW_DIR}",
                *[str(s) for s in sources],
                "-o",
                str(exe_path),
            ],
            capture_output=True,
            text=True,
        )
        if c_proc.returncode != 0:
            print(c_proc.stderr, file=sys.stderr)
            return c_proc.returncode

    game_dir = sys.argv[1] if len(sys.argv) > 1 else r"C:\Bloodborne\game"
    eboot_path = sys.argv[2] if len(sys.argv) > 2 else str(Path(game_dir) / "eboot.bin")
    max_steps = sys.argv[3] if len(sys.argv) > 3 else "3000000"

    timeout = float(os.environ.get("BBIOS_BOOT_TIMEOUT", "20"))
    try:
        run = subprocess.run([str(exe_path), game_dir, eboot_path, max_steps], timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"Boot timed out after {timeout:g} seconds.", file=sys.stderr)
        return 124
    return run.returncode


if __name__ == "__main__":
    raise SystemExit(main())
