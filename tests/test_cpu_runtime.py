import ctypes
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests import ios_target_flags


REPO_ROOT = Path(__file__).resolve().parents[1]
INCLUDE_DIR = REPO_ROOT / "include" / "bbios"
CPU_SRC_DIR = REPO_ROOT / "src" / "cpu"

AOT_ABI_H = INCLUDE_DIR / "aot_abi.h"
BBIOS_CPU_H = INCLUDE_DIR / "bbios_cpu.h"
BBIOS_HLE_H = INCLUDE_DIR / "bbios_hle.h"
BRIDGING_H = REPO_ROOT / "ios-app" / "BloodborneiOS-Bridging-Header.h"

AOT_DISPATCHER_C = CPU_SRC_DIR / "aot_dispatcher.c"
X64_INTERP_C = CPU_SRC_DIR / "x64_zerojit_interp.c"
ARM64_BRIDGE_C = CPU_SRC_DIR / "bbcpu_arm64_bridge.c"


def strip_c_comments_and_strings(source: str) -> str:
    """Remove C block comments, line comments, and string/char literals for syntax checks."""
    pattern = re.compile(
        r'//.*?$|/\*.*?\*/|\'(?:\\.|[^\\\'])*\'|"(?:\\.|[^\\"])*"',
        re.DOTALL | re.MULTILINE,
    )
    return re.sub(pattern, " ", source)


def extract_global_function_defs(c_source: str) -> list[str]:
    """Extract top-level non-static C function definition names from stripped C17 source."""
    cleaned = strip_c_comments_and_strings(c_source)
    cleaned = re.sub(r"^\s*#.*$", "", cleaned, flags=re.MULTILINE)

    defs: list[str] = []
    depth = 0
    token_buf: list[str] = []

    for ch in cleaned:
        if ch == "{":
            if depth == 0:
                header = "".join(token_buf).strip()
                token_buf.clear()
                if "(" in header and ")" in header:
                    before_paren = header.split("(", 1)[0].strip()
                    qualifiers = before_paren.split()
                    if (
                        qualifiers
                        and "static" not in qualifiers
                        and "typedef" not in qualifiers
                        and "extern" not in qualifiers
                    ):
                        fn_name = qualifiers[-1].lstrip("*")
                        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn_name):
                            defs.append(fn_name)
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                token_buf.clear()
        elif ch == ";" and depth == 0:
            token_buf.clear()
        else:
            if depth == 0:
                token_buf.append(ch)
    return defs


def find_clang_binary() -> str | None:
    clang = shutil.which("clang")
    if clang:
        return clang
    win_llvm = Path(r"C:\Program Files\LLVM\bin\clang.exe")
    if win_llvm.exists():
        return str(win_llvm)
    return None


class TestCpuRuntimeStaticConsistency(unittest.TestCase):
    def test_required_files_exist(self) -> None:
        for path in (
            AOT_ABI_H,
            BBIOS_CPU_H,
            BBIOS_HLE_H,
            AOT_DISPATCHER_C,
            X64_INTERP_C,
            ARM64_BRIDGE_C,
        ):
            self.assertTrue(path.is_file(), f"Missing required file: {path}")

    def test_header_guards_and_extern_c(self) -> None:
        headers = [
            (AOT_ABI_H, "BBIOS_AOT_ABI_H"),
            (BBIOS_CPU_H, "BBIOS_CPU_H"),
            (BBIOS_HLE_H, "BBIOS_HLE_H"),
        ]
        for hdr_path, guard in headers:
            text = hdr_path.read_text(encoding="utf-8")
            self.assertIn(f"#ifndef {guard}", text, f"{hdr_path.name} missing #ifndef {guard}")
            self.assertIn(f"#define {guard}", text, f"{hdr_path.name} missing #define {guard}")
            self.assertIn('#ifdef __cplusplus\nextern "C" {', text)
            self.assertTrue(text.rstrip().endswith("#endif") or f"#endif /* {guard} */" in text)

    def test_balanced_delimiters_and_no_nested_block_comments_in_cpu_files(self) -> None:
        owned_files = [BBIOS_CPU_H, AOT_DISPATCHER_C, X64_INTERP_C, ARM64_BRIDGE_C]
        for path in owned_files:
            raw = path.read_text(encoding="utf-8")
            for block in re.findall(r"/\*.*?\*/", raw, flags=re.DOTALL):
                inner = block[2:-2]
                self.assertNotIn("/*", inner, f"Nested '/*' inside block comment in {path.name}")

            cleaned = strip_c_comments_and_strings(raw)
            pairs = {"(": ")", "[": "]", "{": "}"}
            closing = set(pairs.values())
            stack: list[str] = []
            for ch in cleaned:
                if ch in pairs:
                    stack.append(pairs[ch])
                elif ch in closing:
                    self.assertTrue(stack, f"Unmatched '{ch}' in {path.name}")
                    expected = stack.pop()
                    self.assertEqual(ch, expected, f"Mismatched delimiter '{ch}' != '{expected}' in {path.name}")
            self.assertEqual(stack, [], f"Unclosed delimiters {stack} in {path.name}")

    def test_no_duplicate_type_redefinitions_and_swift_bridging_safety(self) -> None:
        aot_text = strip_c_comments_and_strings(AOT_ABI_H.read_text(encoding="utf-8"))
        cpu_text = strip_c_comments_and_strings(BBIOS_CPU_H.read_text(encoding="utf-8"))
        raw_cpu = BBIOS_CPU_H.read_text(encoding="utf-8")

        self.assertIn("typedef struct bbios_x64_context", aot_text)
        self.assertIn("bbios_aot_fn_t", aot_text)

        self.assertIn('#include "bbios/aot_abi.h"', raw_cpu)
        self.assertNotIn("typedef struct bbios_x64_context", cpu_text)
        self.assertNotRegex(cpu_text, r"typedef\s+void\s*\(\s*\*\s*bbios_aot_fn_t\s*\)")

        # Public headers bridged into Swift must not expose C11 _Atomic / <stdatomic.h>
        self.assertNotIn("<stdatomic.h>", raw_cpu)
        self.assertNotIn("_Atomic", cpu_text)
        self.assertIn('#include "bbios/bbios_cpu.h"', BRIDGING_H.read_text(encoding="utf-8"))

    def test_trap_info_struct_and_symbol_consistency(self) -> None:
        cpu_hdr = strip_c_comments_and_strings(BBIOS_CPU_H.read_text(encoding="utf-8"))
        aot_hdr = strip_c_comments_and_strings(AOT_ABI_H.read_text(encoding="utf-8"))

        # Verify bbios_trap_info_t fields for Wave 2 headless boot diagnostics
        for field in (
            "typedef struct bbios_trap_info",
            "trap_reason",
            "trap_rip",
            "trap_rva",
            "insn_bytes[16]",
            "recent_rips[16]",
            "bbios_trap_info_t",
        ):
            self.assertIn(field, cpu_hdr, f"Missing trap diagnostics token '{field}' in bbios_cpu.h")

        expected_cpu_decls = [
            "bbios_ios_is_jit_available",
            "bbios_cpu_init",
            "bbios_cpu_register_aot_table",
            "bbios_cpu_register_aot_function",
            "bbios_cpu_get_telemetry",
            "bbios_cpu_get_last_trap_info",
            "bbios_interp_step",
            "bbios_cpu_step_or_run",
        ]
        for sym in expected_cpu_decls:
            self.assertIn(sym, cpu_hdr, f"Declaration {sym} missing from bbios_cpu.h")

        for sym in ("bbios_aot_indirect_call", "bbios_aot_syscall_or_hle"):
            self.assertIn(sym, aot_hdr, f"Declaration {sym} missing from aot_abi.h")

        all_defs: dict[str, str] = {}
        for c_file in sorted(CPU_SRC_DIR.glob("*.c")):
            fn_names = extract_global_function_defs(c_file.read_text(encoding="utf-8"))
            for fn in fn_names:
                self.assertNotIn(
                    fn,
                    all_defs,
                    f"Duplicate global symbol '{fn}' defined in both {all_defs.get(fn)} and {c_file.name}",
                )
                all_defs[fn] = c_file.name

        expected_owners = {
            "bbios_cpu_register_aot_table": "aot_dispatcher.c",
            "bbios_cpu_register_aot_function": "aot_dispatcher.c",
            "bbios_aot_indirect_call": "aot_dispatcher.c",
            "bbios_aot_syscall_or_hle": "aot_dispatcher.c",
            "bbios_cpu_get_telemetry": "aot_dispatcher.c",
            "bbios_cpu_get_last_trap_info": "aot_dispatcher.c",
            "bbios_interp_step": "x64_zerojit_interp.c",
            "bbios_ios_is_jit_available": "bbcpu_arm64_bridge.c",
            "bbios_cpu_init": "bbcpu_arm64_bridge.c",
            "bbios_cpu_step_or_run": "bbcpu_arm64_bridge.c",
        }
        for sym, owner in expected_owners.items():
            self.assertEqual(all_defs.get(sym), owner, f"Expected {sym} in {owner}, got {all_defs.get(sym)}")

    def test_zero_jit_wx_compliance_and_aot_shard_autoregistration_preserved(self) -> None:
        for c_file in sorted(CPU_SRC_DIR.glob("*.c")):
            code = strip_c_comments_and_strings(c_file.read_text(encoding="utf-8"))
            self.assertNotIn("MAP_JIT", code, f"{c_file.name} must not use MAP_JIT")
            self.assertNotIn("PROT_EXEC", code, f"{c_file.name} must not request PROT_EXEC")
            self.assertNotIn("pthread_jit_write_protect_np", code)

        bridge_raw = ARM64_BRIDGE_C.read_text(encoding="utf-8")
        self.assertIn("BBIOS_FORCE_AOT_ONLY", bridge_raw)
        self.assertIn("BBIOS_HAS_AOT_SHARDS", bridge_raw)
        self.assertIn("bbios_aot_get_registry", bridge_raw)
        self.assertIn("csops", bridge_raw)
        self.assertIn("BBIOS_EXEC_AOT_OR_INTERP", bridge_raw)
        self.assertIn("bbios_hle_try_dispatch", bridge_raw)
        self.assertIn("bbios_aot_try_dispatch", bridge_raw)
        self.assertIn("bbios_interp_step", bridge_raw)

    def test_aot_dispatcher_nested_subframe_cache_bsearch_and_telemetry(self) -> None:
        disp = AOT_DISPATCHER_C.read_text(encoding="utf-8")
        cpu_h = BBIOS_CPU_H.read_text(encoding="utf-8")

        self.assertIn("BBIOS_AOT_CACHE_BITS               12U", cpu_h)
        self.assertIn("BBIOS_DEFAULT_INDIRECT_STEP_BUDGET 250000U", cpu_h)
        self.assertIn("BBIOS_MAX_INDIRECT_DEPTH           32U", cpu_h)
        self.assertIn("_Thread_local", disp)
        self.assertIn("tls_indirect_depth", disp)
        self.assertIn("caller_entry_rsp", disp)
        self.assertRegex(disp, r"\(\s*rva\s*>>\s*2U?\s*\)\s*&\s*BBIOS_AOT_CACHE_MASK")
        self.assertIn("lo + ((hi - lo) >> 1U)", disp)

        self.assertIn("<stdatomic.h>", disp)
        for field in (
            "aot_registered_funcs",
            "aot_direct_dispatches",
            "aot_indirect_cache_hits",
            "interp_fallback_insts",
            "hle_trampoline_calls",
        ):
            self.assertIn(f"out->{field}", disp)

    def test_zerojit_interpreter_vex_avx1_atomics_and_isa_completeness(self) -> None:
        interp = X64_INTERP_C.read_text(encoding="utf-8")

        # Legacy prefixes + 2-byte VEX (0xC5) + 3-byte VEX (0xC4) + 0F/0F38/0F3A maps
        for token in (
            "0x66U", "0x67U", "0x64U", "ctx->fs_base", "0xF0U", "0xF2U", "0xF3U",
            "0xC5U", "0xC4U", "vex_vvvv", "vex_l", "vex_map",
            "interp_step_0f", "interp_step_0f38", "interp_step_0f3a",
        ):
            self.assertIn(token, interp, f"Missing VEX/prefix token: {token}")

        # Core integer, VEX/SSE packed & scalar, conversions, atomics, BMI1, string ops, CPUID/RDTSC
        required_opcodes = [
            # Stack / frame / return / NOP
            "0x50U", "0x58U", "0x68U", "0x6AU", "0xC9U", "0xC3U", "0xC2U", "0x90U",
            # Moves / extends / LEA / XCHG / string ops / flags
            "0x88U", "0x89U", "0x8AU", "0x8BU", "0x63U", "0x8DU", "0x86U", "0x87U",
            "0xA4U", "0xA5U", "0xAAU", "0xABU", "0xFCU", "0xFDU",
            # Atomics, bit tests, bit scans, POPCNT, CPUID, RDTSC, BMI1, MOVBE
            "0xB0U", "0xB1U", "0xC0U", "0xC1U", "0xC7U",
            "0xA3U", "0xABU", "0xB3U", "0xBBU", "0xBAU",
            "0xB8U", "0xBCU", "0xBDU", "0xA2U", "0x31U",
            "0xF0U", "0xF1U", "0xF2U", "0xF3U", "0xF7U",
            # SSE / AVX1 moves, unpacks, shuffles, math, min/max, sqrt, compares, conversions
            "0x10U", "0x11U", "0x12U", "0x13U", "0x14U", "0x15U", "0x16U", "0x17U",
            "0x28U", "0x29U", "0x2AU", "0x2CU", "0x2DU", "0x2EU", "0x2FU",
            "0x50U", "0x51U", "0x52U", "0x53U", "0x54U", "0x55U", "0x56U", "0x57U",
            "0x58U", "0x59U", "0x5AU", "0x5BU", "0x5CU", "0x5DU", "0x5EU", "0x5FU",
            "0x6EU", "0x6FU", "0x70U", "0x77U", "0x7EU", "0x7FU", "0xC6U", "0xD6U", "0xD7U",
        ]
        for op_hex in required_opcodes:
            self.assertIn(op_hex, interp, f"Interpreter missing opcode handler {op_hex}")

        self.assertIn("atomic_compare_exchange_strong_explicit", interp)
        self.assertIn("memory_order_acquire", interp)
        self.assertIn("memory_order_release", interp)
        self.assertIn("FP_CONTRACT OFF", interp)
        self.assertIn("f32_bits_is_nan", interp)


class TestCpuRuntimeCompilationAndExecution(unittest.TestCase):
    def test_clang_c17_arm64_ios_cross_syntax_and_native_execution(self) -> None:
        clang = find_clang_binary()
        if clang is None:
            self.skipTest("Clang compiler not installed on host; static C17 checks passed.")

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            isys = tmp / "isys"
            isys.mkdir()

            (isys / "string.h").write_text(
                "#ifndef S_STRING_H\n#define S_STRING_H\n#include <stddef.h>\n"
                "void *memcpy(void *, const void *, size_t);\n"
                "void *memmove(void *, const void *, size_t);\n"
                "void *memset(void *, int, size_t);\n"
                "int strcmp(const char *, const char *);\n#endif\n",
                encoding="utf-8",
            )
            (isys / "stdlib.h").write_text(
                "#ifndef S_STDLIB_H\n#define S_STDLIB_H\nchar *getenv(const char *);\n#endif\n",
                encoding="utf-8",
            )
            (isys / "TargetConditionals.h").write_text(
                "#ifndef S_TC_H\n#define S_TC_H\n#define TARGET_OS_IPHONE 1\n#endif\n",
                encoding="utf-8",
            )
            (isys / "unistd.h").write_text(
                "#ifndef S_UNISTD_H\n#define S_UNISTD_H\ntypedef int pid_t;\npid_t getpid(void);\n#endif\n",
                encoding="utf-8",
            )

            c_sources = [str(AOT_DISPATCHER_C), str(X64_INTERP_C), str(ARM64_BRIDGE_C)]

            # 1. Compile real Mach-O ARM64 iOS object files with strict C17 + -Werror + -fno-fast-math
            for src in c_sources:
                obj_out = tmp / (Path(src).stem + ".arm64.o")
                cmd = [
                    clang,
                    *ios_target_flags("18.0"),
                    "-std=c17",
                    "-Wall",
                    "-Wextra",
                    "-Wshadow",
                    "-Wconversion",
                    "-Werror",
                    "-Wno-comment",
                    "-pedantic",
                    "-fno-fast-math",
                    "-isystem",
                    str(isys),
                    f"-I{REPO_ROOT / 'include'}",
                    "-c",
                    src,
                    "-o",
                    str(obj_out),
                ]
                proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"ARM64 iOS C17 compile failed for {src}:\n{proc.stderr}",
                )
                magic = struct.unpack("<I", obj_out.read_bytes()[:4])[0]
                self.assertEqual(magic, 0xFEEDFACF)

            # 2. On 64-bit Windows with lld-link, link freestanding DLL and execute Wave 1 + Wave 2 self-tests
            lld_link = Path(clang).parent / "lld-link.exe"
            if sys.platform == "win32" and lld_link.exists() and ctypes.sizeof(ctypes.c_void_p) == 8:
                self._run_live_windows_dll_execution(clang, str(lld_link), tmp, isys, c_sources)

    def _run_live_windows_dll_execution(
        self,
        clang: str,
        lld_link: str,
        tmp: Path,
        isys: Path,
        c_sources: list[str],
    ) -> None:
        shim_c = tmp / "freestanding_shim.c"
        shim_c.write_text(
            '#include "bbios/bbios_cpu.h"\n'
            '#include "bbios/bbios_hle.h"\n'
            "int _fltused = 0;\n"
            "void *memcpy(void *d, const void *s, size_t n) {\n"
            "    unsigned char *dp = (unsigned char *)d;\n"
            "    const unsigned char *sp = (const unsigned char *)s;\n"
            "    for (size_t i = 0; i < n; ++i) dp[i] = sp[i];\n"
            "    return d;\n"
            "}\n"
            "void *memmove(void *d, const void *s, size_t n) {\n"
            "    unsigned char *dp = (unsigned char *)d;\n"
            "    const unsigned char *sp = (const unsigned char *)s;\n"
            "    if (dp < sp) { for (size_t i = 0; i < n; ++i) dp[i] = sp[i]; }\n"
            "    else if (dp > sp) { for (size_t i = n; i > 0; --i) dp[i - 1] = sp[i - 1]; }\n"
            "    return d;\n"
            "}\n"
            "void *memset(void *s, int c, size_t n) {\n"
            "    unsigned char *p = (unsigned char *)s;\n"
            "    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)c;\n"
            "    return s;\n"
            "}\n"
            "int strcmp(const char *a, const char *b) {\n"
            "    while (*a && (*a == *b)) { ++a; ++b; }\n"
            "    return (int)(unsigned char)*a - (int)(unsigned char)*b;\n"
            "}\n"
            "char *getenv(const char *name) { (void)name; return (char *)0; }\n"
            "bool bbios_hle_try_dispatch(bbios_x64_context_t *ctx) {\n"
            "    if (ctx && ctx->rip == 0x00007FFF00000000ULL) {\n"
            "        ctx->rax = ctx->rdi + ctx->rsi;\n"
            "        uint64_t ret = *(const uint64_t *)(uintptr_t)ctx->rsp;\n"
            "        ctx->rsp += 8ULL;\n"
            "        ctx->rip = ret;\n"
            "        return true;\n"
            "    }\n"
            "    return false;\n"
            "}\n"
            "static uint64_t g_ctor_trace = 0ULL;\n"
            "/* Pure AOT helper @ RVA 0x1000 */\n"
            "static void aot_helper_1000(bbios_x64_context_t *ctx) {\n"
            "    g_ctor_trace = (g_ctor_trace * 10ULL) + 1ULL;\n"
            "    ctx->rax = (ctx->rdi * 3ULL) + 7ULL;\n"
            "    uint64_t ret = *(const uint64_t *)(uintptr_t)ctx->rsp;\n"
            "    ctx->rsp += 8ULL;\n"
            "    ctx->rip = ret;\n"
            "}\n"
            "/* Partially-lifted AOT ctor @ RVA 0x1200 that bails out mid-function to VEX bytes @ 0x1220! */\n"
            "static void aot_partial_ctor_1200(bbios_x64_context_t *ctx) {\n"
            "    g_ctor_trace = (g_ctor_trace * 10ULL) + 3ULL;\n"
            "    ctx->rip = (uint64_t)(uintptr_t)(ctx->guest_image_base + 0x1220ULL);\n"
            "}\n"
            "/* Simulated `_init` @ RVA 0x0020 iterating 3 C++ `.init_array` constructors via bbios_aot_indirect_call */\n"
            "static void aot_init_0020(bbios_x64_context_t *ctx) {\n"
            "    uint64_t ctors[3];\n"
            "    ctors[0] = (uint64_t)(uintptr_t)(ctx->guest_image_base + 0x1000ULL); /* Pure AOT */\n"
            "    ctors[1] = (uint64_t)(uintptr_t)(ctx->guest_image_base + 0x1100ULL); /* Unlifted Interp -> AOT + HLE */\n"
            "    ctors[2] = (uint64_t)(uintptr_t)(ctx->guest_image_base + 0x1200ULL); /* Partial AOT -> VEX Interp */\n"
            "    uint64_t ret_site = (uint64_t)(uintptr_t)(ctx->guest_image_base + 0x0084ULL);\n"
            "    for (int i = 0; i < 3; ++i) {\n"
            "        bbios_aot_indirect_call(ctx, ctors[i], ret_site);\n"
            "        if (ctx->rip != ret_site) return; /* Would abort early if nested subframe failed! */\n"
            "    }\n"
            "    g_ctor_trace = (g_ctor_trace * 10ULL) + 9ULL;\n"
            "    uint64_t ret = *(const uint64_t *)(uintptr_t)ctx->rsp;\n"
            "    ctx->rsp += 8ULL;\n"
            "    ctx->rip = ret;\n"
            "}\n"
            "static const bbios_aot_func_entry_t k_test_table[3] = {\n"
            '    { 0x0020ULL, 113U, 0U, aot_init_0020,         "sub_00000020" },\n'
            '    { 0x1000ULL,  64U, 0U, aot_helper_1000,       "sub_00001000" },\n'
            '    { 0x1200ULL,  64U, 0U, aot_partial_ctor_1200, "sub_00001200" }\n'
            "};\n"
            "__declspec(dllexport) int run_cpu_self_test(void) {\n"
            "    g_ctor_trace = 0ULL;\n"
            "    if (bbios_cpu_init(true) != BBIOS_EXEC_AOT_OR_INTERP) return 1;\n"
            "    bbios_cpu_register_aot_table(k_test_table, 3U);\n"
            "    static uint8_t image[16384];\n"
            "    uint64_t stack[128];\n"
            "    uint8_t tls[0x750];\n"
            "    memset(image, 0x90, sizeof(image));\n"
            "    memset(stack, 0, sizeof(stack));\n"
            "    memset(tls, 0, sizeof(tls));\n"
            "    *(uint64_t *)(tls + 0x28) = 0xCAFEBABE12345678ULL;\n"
            "    bbios_x64_context_t ctx;\n"
            "    bbios_cpu_reset_context(&ctx, image, (uint64_t)(uintptr_t)&stack[120], (uint64_t)(uintptr_t)tls);\n"
            "\n"
            "    /* Populate unlifted ctor_1 @ RVA 0x1100: calls AOT 0x1000 (rel32), calls HLE trampoline, returns */\n"
            "    static const uint8_t ctor1_code[] = {\n"
            "        0x55,                                     /* push rbp */\n"
            "        0x48, 0x89, 0xE5,                         /* mov rbp, rsp */\n"
            "        0xBF, 0x0A, 0x00, 0x00, 0x00,             /* mov edi, 10 */\n"
            "        0xE8, 0xF2, 0xFE, 0xFF, 0xFF,             /* call 0x1000 (next=0x110E, rel=-0x10E) */\n"
            "        0x48, 0x89, 0xC7,                         /* mov rdi, rax (37) */\n"
            "        0xBE, 0x05, 0x00, 0x00, 0x00,             /* mov esi, 5 */\n"
            "        0x48, 0xB8, 0,0,0,0, 0xFF,0x7F,0,0,       /* movabs rax, 0x00007FFF00000000 */\n"
            "        0xFF, 0xD0,                               /* call rax (HLE -> rax = 42) */\n"
            "        0x5D,                                     /* pop rbp */\n"
            "        0xC3                                      /* ret */\n"
            "    };\n"
            "    memcpy(image + 0x1100, ctor1_code, sizeof(ctor1_code));\n"
            "\n"
            "    /* Populate mid-function VEX tail @ RVA 0x1220 for partial AOT ctor_2: 2-byte VEX vaddps + ret */\n"
            "    static const uint8_t ctor2_tail[] = {\n"
            "        0xC5, 0xE8, 0x58, 0xCB,                   /* vaddps xmm1, xmm2, xmm3 (clears ymm1[255:128]) */\n"
            "        0xC5, 0xE1, 0x14, 0xD2,                   /* vunpcklpd xmm2, xmm3, xmm2 (from real eboot!) */\n"
            "        0xC3                                      /* ret */\n"
            "    };\n"
            "    memcpy(image + 0x1220, ctor2_tail, sizeof(ctor2_tail));\n"
            "    ctx.ymm[1].u64[2] = 0xFFFFFFFFFFFFFFFFULL; ctx.ymm[1].u64[3] = 0xFFFFFFFFFFFFFFFFULL;\n"
            "    ctx.ymm[2].f32[0] = 1.5f; ctx.ymm[2].f64[0] = 10.0;\n"
            "    ctx.ymm[3].f32[0] = 2.5f; ctx.ymm[3].f64[0] = 20.0;\n"
            "\n"
            "    /* 1. Run `_init` (0x0020): tests AOT -> Interp -> AOT + HLE -> Partial AOT -> VEX Interp -> AOT */\n"
            "    stack[119] = 0ULL;\n"
            "    ctx.rsp = (uint64_t)(uintptr_t)&stack[119];\n"
            "    ctx.rip = (uint64_t)(uintptr_t)(image + 0x0020);\n"
            "    if (bbios_cpu_step_or_run(&ctx, 128U) != BBIOS_STEP_OK) return 10;\n"
            "    if (ctx.rip != 0ULL || ctx.rsp != (uint64_t)(uintptr_t)&stack[120]) return 11;\n"
            "    /* Trace: ctor0 (+1) -> ctor1 calls helper (+1) -> ctor2 (+3) -> _init done (+9) == 1139 */\n"
            "    if (g_ctor_trace != 1139ULL) return 12;\n"
            "    if (ctx.rax != 42ULL) return 13;\n"
            "    if (ctx.ymm[1].u64[2] != 0ULL || ctx.ymm[1].u64[3] != 0ULL) return 14;\n"
            "    if (ctx.ymm[2].f64[0] != 20.0) return 15;\n"
            "\n"
            "    /* 2. Test 3-byte VEX BMI1 (`andn`, `blsi`), 256-bit AVX `vaddps`, `lock cmpxchg`, `rep stosb`, `cpuid` */\n"
            "    uint64_t atomic_slot = 100ULL;\n"
            "    uint8_t  rep_buf[16];\n"
            "    memset(rep_buf, 0, sizeof(rep_buf));\n"
            "    static const uint8_t wave2_prog[] = {\n"
            "        0xC4, 0xE2, 0xF0, 0xF2, 0xC2,             /* andn rax, rcx, rdx (~rcx & rdx) */\n"
            "        0xC4, 0xE2, 0xE0, 0xF3, 0xDA,             /* blsi rbx, rdx ((-rdx) & rdx) */\n"
            "        0xF3, 0x48, 0x0F, 0xB8, 0xF2,             /* popcnt rsi, rdx */\n"
            "        0xC5, 0xF4, 0x58, 0xE5,                   /* vaddps ymm4, ymm1, ymm5 (256-bit AVX!) */\n"
            "        0xC4, 0xE2, 0x75, 0x02, 0xF5,             /* vphaddd ymm6, ymm1, ymm5 */\n"
            "        0xC4, 0xE2, 0x71, 0x02, 0xFD,             /* vphaddd xmm7, xmm1, xmm5 */\n"
            "        0x48, 0x89, 0xF8,                         /* mov rax, rdi (save buf ptr) */\n"
            "        0xFC,                                     /* cld */\n"
            "        0xB0, 0x5A,                               /* mov al, 0x5A */\n"
            "        0xB9, 0x0C, 0x00, 0x00, 0x00,             /* mov ecx, 12 */\n"
            "        0xF3, 0xAA,                               /* rep stosb */\n"
            "        0x49, 0x89, 0xC0,                         /* mov r8, rax */\n"
            "        0xB8, 0x64, 0x00, 0x00, 0x00,             /* mov eax, 100 */\n"
            "        0xBA, 0xC8, 0x00, 0x00, 0x00,             /* mov edx, 200 */\n"
            "        0xF0, 0x49, 0x0F, 0xB1, 0x11,             /* lock cmpxchg qword ptr [r9], rdx */\n"
            "        0x31, 0xC0,                               /* xor eax, eax */\n"
            "        0x0F, 0xA2,                               /* cpuid (leaf 0 -> AuthenticAMD) */\n"
            "        0xC3                                      /* ret */\n"
            "    };\n"
            "    memcpy(image + 0x2000, wave2_prog, sizeof(wave2_prog));\n"
            "    ctx.rcx = 0x0F0FULL; ctx.rdx = 0xFF08ULL;\n"
            "    ctx.rdi = (uint64_t)(uintptr_t)rep_buf;\n"
            "    ctx.r9  = (uint64_t)(uintptr_t)&atomic_slot;\n"
            "    ctx.ymm[7].u64[2] = ctx.ymm[7].u64[3] = UINT64_MAX;\n"
            "    for (int lane = 0; lane < 8; ++lane) {\n"
            "        ctx.ymm[1].f32[lane] = (float)(lane + 1);\n"
            "        ctx.ymm[5].f32[lane] = 10.0f;\n"
            "    }\n"
            "    stack[119] = 0ULL;\n"
            "    ctx.rsp = (uint64_t)(uintptr_t)&stack[119];\n"
            "    ctx.rip = (uint64_t)(uintptr_t)(image + 0x2000);\n"
            "    if (bbios_cpu_step_or_run(&ctx, 64U) != BBIOS_STEP_OK) return 20;\n"
            "    if (atomic_slot != 200ULL) return 21;\n"
            "    if (rep_buf[0] != 0x5AU || rep_buf[11] != 0x5AU || rep_buf[12] != 0U) return 22;\n"
            "    if (ctx.ymm[4].f32[7] != 18.0f) return 23; /* 256-bit lane 7: 8.0 + 10.0 */\n"
            "    if (ctx.rbx != 0x68747541ULL) return 24;   /* CPUID EBX = 'Auth' */\n"
            "    if (ctx.ymm[6].u32[0] != 0x7F800000U || ctx.ymm[6].u32[2] != 0x82400000U ||\n"
            "        ctx.ymm[6].u32[4] != 0x81600000U || ctx.ymm[6].u32[6] != 0x82400000U) return 25;\n"
            "    if (ctx.ymm[7].u64[0] != ctx.ymm[6].u64[0] || ctx.ymm[7].u64[1] != ctx.ymm[6].u64[1] ||\n"
            "        ctx.ymm[7].u64[2] || ctx.ymm[7].u64[3]) return 26;\n"
            "\n"
            "    static const uint8_t locked_dec[] = {0xF0, 0x41, 0xFF, 0x09};\n"
            "    uint32_t jobs = 1;\n"
            "    ctx.r9 = (uint64_t)(uintptr_t)&jobs;\n"
            "    ctx.rflags |= BBIOS_RFLAG_CF;\n"
            "    ctx.rip = (uint64_t)(uintptr_t)locked_dec;\n"
            "    if (bbios_interp_step(&ctx) != BBIOS_STEP_OK || jobs != 0 ||\n"
            "        (ctx.rflags & (BBIOS_RFLAG_CF | BBIOS_RFLAG_ZF)) != (BBIOS_RFLAG_CF | BBIOS_RFLAG_ZF)) return 27;\n"
            "    /* 3. Test Trap Diagnostics & 16-entry RIP Ring Buffer on UD2 @ RVA 0x2504 */\n"
            "    static const uint8_t trap_prog[] = {\n"
            "        0x90,             /* 0x2500: nop */\n"
            "        0x48, 0x31, 0xC0, /* 0x2501: xor rax, rax */\n"
            "        0x0F, 0x0B        /* 0x2504: ud2 */\n"
            "    };\n"
            "    memcpy(image + 0x2500, trap_prog, sizeof(trap_prog));\n"
            "    ctx.rip = (uint64_t)(uintptr_t)(image + 0x2500);\n"
            "    if (bbios_cpu_step_or_run(&ctx, 16U) != BBIOS_STEP_TRAP) return 30;\n"
            "    bbios_trap_info_t tinfo;\n"
            "    bbios_cpu_get_last_trap_info(&tinfo);\n"
            "    if (tinfo.trap_reason != BBIOS_TRAP_UD2_FAULT) return 31;\n"
            "    if (tinfo.trap_rva != 0x2504ULL) return 32;\n"
            "    if (tinfo.insn_bytes[0] != 0x0FU || tinfo.insn_bytes[1] != 0x0BU) return 33;\n"
            "    bool saw_2500 = false, saw_2504 = false;\n"
            "    for (int i = 0; i < 16; ++i) {\n"
            "        if (tinfo.recent_rips[i] == (uint64_t)(uintptr_t)(image + 0x2500)) saw_2500 = true;\n"
            "        if (tinfo.recent_rips[i] == (uint64_t)(uintptr_t)(image + 0x2504)) saw_2504 = true;\n"
            "    }\n"
            "    if (!saw_2500 || !saw_2504) return 34;\n"
            "    static const uint8_t null_field[] = {0x48, 0x8B, 0x47, 0x20};\n"
            "    memcpy(image + 0x2520, null_field, sizeof(null_field));\n"
            "    ctx.rip = (uint64_t)(uintptr_t)(image + 0x2520);\n"
            "    ctx.rdi = 0;\n"
            "    ctx.trap_reason = BBIOS_TRAP_NONE;\n"
            "    if (bbios_cpu_step_or_run(&ctx, 1U) != BBIOS_STEP_TRAP) return 35;\n"
            "    bbios_cpu_get_last_trap_info(&tinfo);\n"
            "    if (tinfo.trap_reason != BBIOS_TRAP_NULL_MEMORY || tinfo.trap_rva != 0x2520ULL) return 36;\n"
            "    return 0;\n"
            "}\n",
            encoding="utf-8",
        )

        objs: list[str] = []
        for src in c_sources + [str(shim_c)]:
            obj = tmp / (Path(src).stem + ".win64.obj")
            cmd = [
                clang,
                "--target=x86_64-pc-windows-msvc",
                "-std=c17",
                "-O2",
                "-fno-fast-math",
                "-fno-builtin",
                "-mno-stack-arg-probe",
                # This freestanding DLL runs one test on one thread and has no TLS startup.
                "-D_Thread_local=",
                "-Wno-comment",
                "-isystem",
                str(isys),
                f"-I{REPO_ROOT / 'include'}",
                "-c",
                src,
                "-o",
                str(obj),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"Win64 object build failed:\n{proc.stderr}")
            objs.append(str(obj))

        dll_path = tmp / "bbios_cpu_test_wave2.dll"
        link_cmd = [
            lld_link,
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            f"/OUT:{dll_path}",
            *objs,
        ]
        link_proc = subprocess.run(link_cmd, capture_output=True, text=True, check=False)
        self.assertEqual(link_proc.returncode, 0, f"lld-link failed:\n{link_proc.stderr}")

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
        kernel32.LoadLibraryW.restype = ctypes.c_void_p
        kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        kernel32.GetProcAddress.restype = ctypes.c_void_p
        kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
        kernel32.FreeLibrary.restype = ctypes.c_int

        handle = kernel32.LoadLibraryW(str(dll_path))
        self.assertIsNotNone(handle, "Failed to LoadLibraryW freestanding test DLL")
        try:
            fn_addr = kernel32.GetProcAddress(handle, b"run_cpu_self_test")
            self.assertIsNotNone(fn_addr, "Missing exported run_cpu_self_test")
            fn_type = ctypes.CFUNCTYPE(ctypes.c_int)
            rc = fn_type(fn_addr)()
            self.assertEqual(rc, 0, f"Live Wave 2 CPU runtime self-test failed with code {rc}")
        finally:
            kernel32.FreeLibrary(handle)


if __name__ == "__main__":
    unittest.main()
