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
GNM_GFX_DRAW_H = REPO_ROOT / "include" / "bbios" / "gnm_gfx_draw.h"
GNM_GFX_DRAW_C = REPO_ROOT / "src" / "platform" / "gnm_gfx_draw.c"


def find_clang_binary() -> str | None:
    clang = shutil.which("clang")
    if clang:
        return clang
    win_llvm = Path(r"C:\Program Files\LLVM\bin\clang.exe")
    if win_llvm.exists():
        return str(win_llvm)
    return None


C_SELF_TEST_SOURCE = r"""
#include "bbios/gnm_gfx_draw.h"

int _fltused = 0;

void *memcpy(void *d, const void *s, size_t n) {
    unsigned char *dp = (unsigned char *)d;
    const unsigned char *sp = (const unsigned char *)s;
    for (size_t i = 0; i < n; ++i) dp[i] = sp[i];
    return d;
}

void *memset(void *s, int c, size_t n) {
    unsigned char *p = (unsigned char *)s;
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)c;
    return s;
}

int strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == 0U) return 0;
    }
    return 0;
}

typedef struct test_mem_region {
    uint64_t       base;
    const uint8_t *data;
    size_t         size;
} test_mem_region_t;

typedef struct test_guest_mem {
    test_mem_region_t regions[8];
    size_t            count;
} test_guest_mem_t;

static bool test_guest_read(void *ctx, uint64_t addr, void *out, size_t size) {
    const test_guest_mem_t *mem = (const test_guest_mem_t *)ctx;
    if (!mem || !out || size == 0U) return false;
    for (size_t i = 0; i < mem->count; ++i) {
        const test_mem_region_t *r = &mem->regions[i];
        if (addr >= r->base && addr - r->base <= r->size &&
            size <= r->size - (size_t)(addr - r->base)) {
            memcpy(out, r->data + (size_t)(addr - r->base), size);
            return true;
        }
    }
    return false;
}

static void build_orbshdr_blob(uint8_t *buf, uint32_t hash_lo, uint32_t hash_hi) {
    memset(buf, 0, 128);
    uint32_t *w = (uint32_t *)buf;
    w[0] = 0xBEEB03FFU;
    w[1] = 3U; /* offset = (3 + 1) * 8 = 32 bytes */
    memcpy(buf + 32, "OrbShdr", 7);
    w[8 + 4] = hash_lo;
    w[8 + 5] = hash_hi;
}

static uint32_t f32_bits(float v) {
    uint32_t u = 0U;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static void set_ctx_reg(bbios_pm4_gfx_state_t *st, uint32_t reg, uint32_t val) {
    uint32_t pkt[3] = { 0U, reg, val };
    bbios_pm4_gfx_apply_register_packet(st, 0x69U, pkt, 3U);
}

static void set_sh_reg(bbios_pm4_gfx_state_t *st, uint32_t reg, uint32_t val) {
    uint32_t pkt[3] = { 0U, reg, val };
    bbios_pm4_gfx_apply_register_packet(st, 0x76U, pkt, 3U);
}

static void set_uconfig_reg(bbios_pm4_gfx_state_t *st, uint32_t reg, uint32_t val) {
    uint32_t pkt[3] = { 0U, reg, val };
    bbios_pm4_gfx_apply_register_packet(st, 0x79U, pkt, 3U);
}

#ifdef _WIN32
__declspec(dllexport)
#endif
int run_gnm_generic_draw_self_test(void) {
    static uint8_t vs_blob[128];
    static uint8_t ps_blob[128];
    static uint8_t fs_vs_blob[128];
    static uint8_t fs_ps_blob[128];
    static uint32_t lut_table[8];
    static uint32_t lut_desc[8];

    build_orbshdr_blob(vs_blob, 0x11223344U, 0U);
    build_orbshdr_blob(ps_blob, 0xAABBCCDDU, 0U);
    build_orbshdr_blob(fs_vs_blob, 0x89CDA9E4U, 0U);
    build_orbshdr_blob(fs_ps_blob, 0x38D65B32U, 0U);

    memset(lut_desc, 0, sizeof(lut_desc));
    lut_desc[0] = 0x00400000U; /* lut_addr = 0x40000000 */
    lut_desc[1] = (4U << 20) | (7U << 26);
    lut_desc[2] = (1024U) | (0U << 14); /* w=1025, h=1 */
    lut_desc[3] = (12U << 28) | (13U << 20);
    lut_desc[4] = (2U) | (1031U << 13); /* depth=3, pitch=1032 */
    (void)lut_table;

    const uint64_t vs_addr    = 0x0000000100001000ULL;
    const uint64_t ps_addr    = 0x0000000100002000ULL;
    const uint64_t fs_vs_addr = 0x0000000100003000ULL;
    const uint64_t fs_ps_addr = 0x0000000100004000ULL;
    const uint64_t tbl_addr   = 0x0000000100005000ULL;

    test_guest_mem_t mem;
    memset(&mem, 0, sizeof(mem));
    mem.regions[0] = (test_mem_region_t){ vs_addr,    vs_blob,    sizeof(vs_blob) };
    mem.regions[1] = (test_mem_region_t){ ps_addr,    ps_blob,    sizeof(ps_blob) };
    mem.regions[2] = (test_mem_region_t){ fs_vs_addr, fs_vs_blob, sizeof(fs_vs_blob) };
    mem.regions[3] = (test_mem_region_t){ fs_ps_addr, fs_ps_blob, sizeof(fs_ps_blob) };
    mem.regions[4] = (test_mem_region_t){ tbl_addr,   (const uint8_t *)lut_desc, sizeof(lut_desc) };
    mem.count = 5U;

    bbios_pm4_gfx_state_t st;
    bbios_pm4_gfx_reset_state(&st);

    /* 1. Indexed draw with VS + PS, CB0, DB, Scissor, User Data, and Viewport */
    set_uconfig_reg(&st, 0x242U, 4U); /* DI_PT_TRILIST */
    {
        uint32_t idx_type[2] = { 0U, 1U }; /* 32-bit indices */
        bbios_pm4_gfx_apply_register_packet(&st, 0x2AU, idx_type, 2U);
        uint32_t idx_base[3] = { 0U, 0x00200000U, 0x0002U };
        bbios_pm4_gfx_apply_register_packet(&st, 0x26U, idx_base, 3U);
        uint32_t idx_sz[2] = { 0U, 1024U };
        bbios_pm4_gfx_apply_register_packet(&st, 0x32U, idx_sz, 2U);
        uint32_t inst[2] = { 0U, 3U };
        bbios_pm4_gfx_apply_register_packet(&st, 0x2FU, inst, 2U);
    }

    set_sh_reg(&st, 0x48U, (uint32_t)(vs_addr >> 8));
    set_sh_reg(&st, 0x49U, (uint32_t)(vs_addr >> 40));
    set_sh_reg(&st, 0x08U, (uint32_t)(ps_addr >> 8));
    set_sh_reg(&st, 0x09U, (uint32_t)(ps_addr >> 40));
    for (uint32_t i = 0U; i < 16U; ++i) {
        set_sh_reg(&st, 0x4CU + i, 0x1000U + i);
        set_sh_reg(&st, 0x0CU + i, 0x2000U + i);
    }

    /* CB_COLOR0: base=0x50000000, pitch=1280 ((159+1)*8), slice=1280*720 ((14399+1)*64) */
    set_ctx_reg(&st, 0x318U, 0x00500000U);
    set_ctx_reg(&st, 0x319U, 159U);
    set_ctx_reg(&st, 0x31AU, 14399U);
    set_ctx_reg(&st, 0x31CU, (10U << 2) | (1U << 11)); /* RGBA8 + BGRA swap */
    set_ctx_reg(&st, 0x31DU, 14U); /* macro tile mode */

    set_ctx_reg(&st, 0x10U, 0x00D00003U); /* DB_Z_INFO: Z_32_FLOAT */
    set_ctx_reg(&st, 0x0CU, (10U << 16) | 20U); /* screen scissor TL (20, 10) */
    set_ctx_reg(&st, 0x0DU, (710U << 16) | 1260U); /* screen scissor BR (1260, 710) */

    set_ctx_reg(&st, 0x10FU, f32_bits(640.0f));
    set_ctx_reg(&st, 0x110U, f32_bits(640.0f));
    set_ctx_reg(&st, 0x111U, f32_bits(-360.0f));
    set_ctx_reg(&st, 0x112U, f32_bits(360.0f));

    bbios_gfx_generic_draw_t draw;
    if (!bbios_decode_generic_draw(&st, 0x28U, 360U, 0U, test_guest_read, &mem, &draw)) return 10;
    if (draw.vs_hash != 0x11223344U || draw.ps_hash != 0xAABBCCDDU) return 11;
    if (draw.vs_address != vs_addr || draw.ps_address != ps_addr) return 12;
    if (draw.opcode != 0x28U || draw.primitive_type != 4U || draw.index_type != 1U) return 13;
    if (draw.index_count != 360U || draw.num_instances != 3U || !draw.is_indexed) return 14;
    if (draw.index_base != 0x000200200000ULL) return 15;
    if (!draw.has_color_target || draw.cb0_address != 0x50000000ULL) return 16;
    if (draw.cb0_pitch != 1280U || draw.cb0_slice != 921600U) return 17;
    if (draw.cb0_width != 1280U || draw.cb0_height != 720U) return 18;
    if (draw.cb0_info != ((10U << 2) | (1U << 11)) || draw.cb0_attrib != 14U) return 19;
    if (draw.db_z_info != 0x00D00003U) return 20;
    if (draw.scissor_rect.min_x != 20U || draw.scissor_rect.min_y != 10U ||
        draw.scissor_rect.max_x != 1260U || draw.scissor_rect.max_y != 710U) return 21;
    if (draw.vs_user_data[0] != 0x1000U || draw.vs_user_data[15] != 0x100FU) return 22;
    if (draw.ps_user_data[0] != 0x2000U || draw.ps_user_data[15] != 0x200FU) return 23;
    if (!draw.viewport.valid || draw.viewport.xscale != 640.0f || draw.viewport.xoffset != 640.0f ||
        draw.viewport.yscale != -360.0f || draw.viewport.yoffset != 360.0f) return 24;

    /* 2. Auto-index (non-indexed) draw without viewport */
    set_ctx_reg(&st, 0x10FU, 0U);
    set_ctx_reg(&st, 0x110U, 0U);
    set_ctx_reg(&st, 0x111U, 0U);
    set_ctx_reg(&st, 0x112U, 0U);
    if (!bbios_decode_generic_draw(&st, 0x2DU, 6U, 2U, test_guest_read, &mem, &draw)) return 30;
    if (draw.is_indexed || draw.index_base != 0ULL || draw.index_type != 0U || draw.index_count != 6U) return 31;
    if (draw.viewport.valid) return 32;

    /* 3. Depth-only pass: PS = 0, CB0 = 0, DB_Z_INFO != 0 */
    set_sh_reg(&st, 0x08U, 0U);
    set_sh_reg(&st, 0x09U, 0U);
    set_ctx_reg(&st, 0x318U, 0U);
    if (!bbios_decode_generic_draw(&st, 0x28U, 120U, 0U, test_guest_read, &mem, &draw)) return 40;
    if (draw.ps_address != 0ULL || draw.ps_hash != 0U || draw.has_color_target) return 41;
    if (draw.db_z_info != 0x00D00003U || draw.vs_hash != 0x11223344U) return 42;

    /* 4. Fail-closed checks */
    /* 4a. Null args */
    if (bbios_decode_generic_draw(NULL, 0x2DU, 3U, 2U, test_guest_read, &mem, &draw)) return 50;
    if (bbios_decode_generic_draw(&st, 0x2DU, 3U, 2U, NULL, &mem, &draw)) return 51;
    if (bbios_decode_generic_draw(&st, 0x2DU, 3U, 2U, test_guest_read, &mem, NULL)) return 52;
    /* 4b. Unsupported opcode */
    if (bbios_decode_generic_draw(&st, 0x15U, 3U, 2U, test_guest_read, &mem, &draw)) return 53;
    /* 4c. Zero count */
    if (bbios_decode_generic_draw(&st, 0x2DU, 0U, 2U, test_guest_read, &mem, &draw)) return 54;
    /* 4d. Index count > index_buffer_size */
    if (bbios_decode_generic_draw(&st, 0x28U, 2048U, 0U, test_guest_read, &mem, &draw)) return 55;
    /* 4e. Missing both color target and depth target */
    set_ctx_reg(&st, 0x10U, 0U);
    if (bbios_decode_generic_draw(&st, 0x28U, 120U, 0U, test_guest_read, &mem, &draw)) return 56;
    set_ctx_reg(&st, 0x10U, 0x00D00003U);
    /* 4f. Bad PS address (non-zero but unreadable/invalid OrbShdr) */
    set_sh_reg(&st, 0x08U, 0xDEADBEEFU);
    if (bbios_decode_generic_draw(&st, 0x28U, 120U, 0U, test_guest_read, &mem, &draw)) return 57;
    set_sh_reg(&st, 0x08U, 0U);
    /* 4g. Bad VS address */
    set_sh_reg(&st, 0x48U, 0U);
    set_sh_reg(&st, 0x49U, 0U);
    if (bbios_decode_generic_draw(&st, 0x28U, 120U, 0U, test_guest_read, &mem, &draw)) return 58;
    /* 4h. Invalid scissor (inverted) */
    set_sh_reg(&st, 0x48U, (uint32_t)(vs_addr >> 8));
    set_sh_reg(&st, 0x49U, (uint32_t)(vs_addr >> 40));
    set_ctx_reg(&st, 0x0CU, (800U << 16) | 20U);
    if (bbios_decode_generic_draw(&st, 0x28U, 120U, 0U, test_guest_read, &mem, &draw)) return 59;
    /* 4i. Zero primitive_type */
    set_ctx_reg(&st, 0x0CU, 0U);
    set_uconfig_reg(&st, 0x242U, 0U);
    if (bbios_decode_generic_draw(&st, 0x28U, 120U, 0U, test_guest_read, &mem, &draw)) return 60;

    /* 5. Backward compatibility check for bbios_decode_fullscreen_draw */
    bbios_pm4_gfx_reset_state(&st);
    set_uconfig_reg(&st, 0x242U, 17U); /* DI_PT_RECTLIST */
    set_sh_reg(&st, 0x48U, (uint32_t)(fs_vs_addr >> 8));
    set_sh_reg(&st, 0x49U, (uint32_t)(fs_vs_addr >> 40));
    set_sh_reg(&st, 0x08U, (uint32_t)(fs_ps_addr >> 8));
    set_sh_reg(&st, 0x09U, (uint32_t)(fs_ps_addr >> 40));
    set_sh_reg(&st, 0x0EU, (uint32_t)tbl_addr);
    set_sh_reg(&st, 0x0FU, (uint32_t)(tbl_addr >> 32));
    set_sh_reg(&st, 0x10U, 0x00600000U); /* scene addr */
    set_sh_reg(&st, 0x11U, (10U << 20));
    set_sh_reg(&st, 0x12U, (1279U) | (719U << 14));
    set_sh_reg(&st, 0x13U, (9U << 28) | (14U << 20) | 0xF2EU);
    set_sh_reg(&st, 0x14U, (1279U << 13));
    set_ctx_reg(&st, 0x318U, 0x00700000U);
    set_ctx_reg(&st, 0x319U, 159U);
    set_ctx_reg(&st, 0x31AU, 14399U);
    set_ctx_reg(&st, 0x31CU, (10U << 2) | (1U << 11));
    set_ctx_reg(&st, 0x31DU, 14U);
    set_ctx_reg(&st, 0x0DU, (720U << 16) | 1280U);

    bbios_gfx_fullscreen_draw_t fs_draw;
    if (!bbios_decode_fullscreen_draw(&st, 0x2DU, 3U, 2U, test_guest_read, &mem, &fs_draw)) return 70;
    if (fs_draw.vs_hash != 0x89CDA9E4U || fs_draw.ps_hash != 0x38D65B32U) return 71;
    if (fs_draw.width != 1280U || fs_draw.height != 720U) return 72;

    return 0;
}
"""


class TestGnmGenericDraw(unittest.TestCase):
    def test_header_and_source_expose_generic_draw_api(self) -> None:
        hdr = GNM_GFX_DRAW_H.read_text(encoding="utf-8")
        src = GNM_GFX_DRAW_C.read_text(encoding="utf-8")

        for token in (
            "bbios_gfx_scissor_rect_t",
            "bbios_gfx_viewport_t",
            "bbios_gfx_generic_draw_t",
            "bbios_decode_generic_draw",
            "bbios_decode_fullscreen_draw",
            "has_color_target",
            "db_z_info",
            "vs_user_data[16]",
            "ps_user_data[16]",
        ):
            self.assertIn(token, hdr)

        self.assertIn("bool bbios_decode_generic_draw(", src)
        self.assertIn("bool bbios_decode_fullscreen_draw(", src)
        self.assertRegex(hdr, r'#ifdef __cplusplus\s+extern "C" \{')

    def test_compile_c17_and_run_generic_draw_self_tests(self) -> None:
        clang = find_clang_binary()
        if clang is None:
            self.skipTest("Clang compiler not installed on host; static checks passed.")

        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            isys = tmp / "isys"
            isys.mkdir()
            (isys / "string.h").write_text(
                "#ifndef S_STRING_H\n#define S_STRING_H\n#include <stddef.h>\n"
                "void *memcpy(void *, const void *, size_t);\n"
                "void *memset(void *, int, size_t);\n"
                "int strncmp(const char *, const char *, size_t);\n#endif\n",
                encoding="utf-8",
            )

            # 1. Cross-compile ARM64 iOS Mach-O object with strict C17 flags
            arm64_obj = tmp / "gnm_gfx_draw.arm64.o"
            arm64_cmd = [
                clang,
                *ios_target_flags("17.0"),
                "-std=c17",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wno-comment",
                "-fno-fast-math",
                "-isystem",
                str(isys),
                f"-I{REPO_ROOT / 'include'}",
                "-c",
                str(GNM_GFX_DRAW_C),
                "-o",
                str(arm64_obj),
            ]
            proc = subprocess.run(arm64_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(
                proc.returncode,
                0,
                f"ARM64 iOS C17 compile failed:\n{proc.stderr}",
            )
            self.assertEqual(struct.unpack("<I", arm64_obj.read_bytes()[:4])[0], 0xFEEDFACF)

            # 2. Live execution via ctypes
            test_c = tmp / "test_generic_draw_shim.c"
            test_c.write_text(C_SELF_TEST_SOURCE, encoding="utf-8")

            lld_link = Path(clang).parent / "lld-link.exe"
            if sys.platform == "win32" and lld_link.exists() and ctypes.sizeof(ctypes.c_void_p) == 8:
                objs = []
                for src_path in (GNM_GFX_DRAW_C, test_c):
                    obj = tmp / f"{src_path.stem}.win64.obj"
                    c_cmd = [
                        clang,
                        "--target=x86_64-pc-windows-msvc",
                        "-std=c17",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-Wno-comment",
                        "-fno-fast-math",
                        "-fno-builtin",
                        "-mno-stack-arg-probe",
                        "-isystem",
                        str(isys),
                        f"-I{REPO_ROOT / 'include'}",
                        "-c",
                        str(src_path),
                        "-o",
                        str(obj),
                    ]
                    c_proc = subprocess.run(c_cmd, capture_output=True, text=True, check=False)
                    self.assertEqual(c_proc.returncode, 0, f"Win64 compile failed:\n{c_proc.stderr}")
                    objs.append(str(obj))

                dll_path = tmp / "gnm_generic_draw_test.dll"
                l_proc = subprocess.run(
                    [str(lld_link), "/DLL", "/NOENTRY", "/NODEFAULTLIB", f"/OUT:{dll_path}", *objs],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(l_proc.returncode, 0, f"lld-link failed:\n{l_proc.stderr}")

                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
                kernel32.LoadLibraryW.restype = ctypes.c_void_p
                kernel32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
                kernel32.GetProcAddress.restype = ctypes.c_void_p
                kernel32.FreeLibrary.argtypes = [ctypes.c_void_p]
                kernel32.FreeLibrary.restype = ctypes.c_int

                handle = kernel32.LoadLibraryW(str(dll_path))
                self.assertIsNotNone(handle, "LoadLibraryW failed")
                try:
                    fn_addr = kernel32.GetProcAddress(handle, b"run_gnm_generic_draw_self_test")
                    self.assertIsNotNone(fn_addr, "Missing exported run_gnm_generic_draw_self_test")
                    rc = ctypes.CFUNCTYPE(ctypes.c_int)(fn_addr)()
                    self.assertEqual(rc, 0, f"Live C generic draw self-test failed with code {rc}")
                finally:
                    kernel32.FreeLibrary(handle)
            elif sys.platform != "win32":
                so_path = tmp / "gnm_generic_draw_test.so"
                so_cmd = [
                    clang,
                    "-shared",
                    "-fPIC",
                    "-std=c17",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-comment",
                    "-fno-fast-math",
                    f"-I{REPO_ROOT / 'include'}",
                    str(GNM_GFX_DRAW_C),
                    str(test_c),
                    "-o",
                    str(so_path),
                ]
                so_proc = subprocess.run(so_cmd, capture_output=True, text=True, check=False)
                self.assertEqual(so_proc.returncode, 0, f"Shared lib build failed:\n{so_proc.stderr}")
                lib = ctypes.CDLL(str(so_path))
                rc = lib.run_gnm_generic_draw_self_test()
                self.assertEqual(rc, 0, f"Live C generic draw self-test failed with code {rc}")


if __name__ == "__main__":
    unittest.main()
