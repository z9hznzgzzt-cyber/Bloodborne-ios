#!/usr/bin/env python3
"""Replay the captured fullscreen draw on Windows using the installed shader cache."""

from pathlib import Path
import argparse
import os
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build"
WIDTH = 1920
HEIGHT = 1080
LOOKUP_WIDTH = 1025
LOOKUP_PITCH = 1032


def prepare_inputs(directory: Path) -> tuple[Path, Path, Path]:
    state_path = BUILD / "pm4-first-draw-state.bin"
    scene_path = BUILD / "pm4-draw-scene.tiled"
    lut_path = BUILD / "pm4-draw-lut.tiled"
    if state_path.stat().st_mtime_ns < max(scene_path.stat().st_mtime_ns, lut_path.stat().st_mtime_ns):
        raise ValueError("Draw capture is incomplete")
    snapshot = state_path.read_bytes()
    if len(snapshot) != 6188:
        raise ValueError("Unexpected draw register snapshot size")
    state = struct.unpack("<1547I", snapshot)
    shader, context = state[2:514], state[514:1538]
    scene, lookup = shader[0x10:0x18], state[1539:1547]
    if (state[:2] != (3, 2) or state[1538] != 17 or
            context[0x0D] != (HEIGHT << 16 | WIDTH) or
            context[0x206] & 0x3F != 0x3F or context[0x8E] & 0xF != 0xF or
            context[0x31C] != 0x28828 or shader[0x18:0x1C] != (2, 0, 0x00500000, 0) or
            scene[1:5] != (0x00A00000, 0x010DC77F, 0x94E00F2E, 0x00EFE000) or
            lookup[1:6] != (0x1C400000, 0x00000400, 0xC4D00204, 0x0080E002, 0x00004000)):
        raise ValueError("Draw state differs from the validated fullscreen pipeline")

    scene_bytes = scene_path.read_bytes()
    if len(scene_bytes) != WIDTH * ((HEIGHT + 63) & ~63) * 4 or any(scene_bytes):
        raise ValueError("Scene capture requires general Thin2DThin detiling")
    # A permutation of all-zero texels is identical in tiled and linear layouts.
    scene_input = directory / "scene.bgra"
    scene_input.write_bytes(scene_bytes[:WIDTH * HEIGHT * 4])

    tiled_lookup = lut_path.read_bytes()
    stride = LOOKUP_PITCH * 8 * 4
    if len(tiled_lookup) != 3 * stride:
        raise ValueError("Unexpected lookup texture size")
    linear_lookup = bytearray()
    for layer in range(3):
        for x in range(LOOKUP_WIDTH):
            # Thin1DThin 8x8 microtile at y=0.
            texel = (x // 8) * 64 + (x & 1) + ((x & 2) << 1) + ((x & 4) << 2)
            start = layer * stride + texel * 4
            linear_lookup.extend(tiled_lookup[start:start + 4])
    lookup_input = directory / "lookup.f32"
    lookup_input.write_bytes(linear_lookup)

    push_input = directory / "shader-push.bin"
    push = [0] * 32
    push[:4] = [context[i] for i in (0x110, 0x112, 0x10F, 0x111)]
    push_input.write_bytes(struct.pack("<32I", *push))
    return scene_input, lookup_input, push_input


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shader_cache", type=Path)
    args = parser.parse_args()
    sdk = Path(os.environ["VULKAN_SDK"])
    runner = BUILD / "boot_runner" / "aot-threads-vulkan"
    directory = BUILD / "first-draw-replay"
    directory.mkdir(exist_ok=True)
    scene, lookup, push = prepare_inputs(directory)
    exe = directory / "vulkan_draw_replay.exe"
    obj = directory / "vulkan_draw_replay.obj"
    entry = directory / "win_entry.obj"
    geometry = directory / "rectlist.spv"
    subprocess.run([str(sdk / "Bin" / "glslangValidator.exe"), "-V", "-o", str(geometry),
                    str(Path(__file__).with_name("rectlist_replay.geom"))], check=True)
    compile_c = ["clang", "--target=x86_64-pc-windows-msvc", "-std=c17", "-O2",
                 "-mno-stack-arg-probe", f"-I{sdk / 'Include'}", f"-isystem{runner / 'win_inc'}"]
    for source, target in ((Path(__file__).with_name("vulkan_draw_replay.c"), obj),
                           (runner / "win_entry.c", entry)):
        subprocess.run([*compile_c, "-c", str(source), "-o", str(target)], check=True)
    subprocess.run(["lld-link", "/SUBSYSTEM:CONSOLE", "/ENTRY:mainCRTStartup", f"/OUT:{exe}",
                    str(obj), str(entry), str(runner / "k32.lib"), str(runner / "ucrt.lib"),
                    str(sdk / "Lib" / "vulkan-1.lib")], check=True)
    output = directory / "target.rgba"
    subprocess.run([str(exe), str(args.shader_cache / "0x0000000089cda9e4_0_v16.spv"),
                    str(args.shader_cache / "0x0000000038d65b32_0_v16.spv"), str(geometry), str(scene), str(lookup),
                    str(push), str(output)], check=True)

    lut = lookup.read_bytes()
    lookup_first = [struct.unpack_from("<f", lut, i * LOOKUP_WIDTH * 4)[0] for i in range(3)]
    expected = bytes(round(min(1, max(0, channel)) * 255) for channel in reversed(lookup_first)) + b"\0"
    if output.read_bytes() != expected * (WIDTH * HEIGHT):
        raise ValueError("GPU readback differs from the expected color of the captured inputs")
    print(f"CPU reference | RGBA={tuple(expected)} | mismatches=0")


if __name__ == "__main__":
    main()
