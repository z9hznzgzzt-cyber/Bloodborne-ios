#!/usr/bin/env python3
"""Translate the locally installed boot & draw shaders into the app's external Metal cache."""

import argparse
from pathlib import Path
import subprocess

COMPUTE_SHADERS = [
    (0x306CE628, range(1)),
    (0x83450E2F, range(1)),
    (0xE2C27F0C, range(7)),
    (0x8B355B5A, range(1)),
    (0xA224D59E, range(1)),
    (0xFEFEBF9F, range(1)),
]

GRAPHICS_SHADERS = [
    (0x89CDA9E4, 0, "vertex main0_out main0("),
    (0x38D65B32, 0, "fragment main0_out main0("),
]


def translate_spv(source: Path, destination: Path, expected_sig: str) -> None:
    if not source.is_file():
        raise FileNotFoundError(f"Missing SPIR-V shader: {source}")
    subprocess.run(["spirv-val", "--target-env", "vulkan1.3", str(source)], check=True)
    subprocess.run(
        [
            "spirv-cross",
            str(source),
            "--msl",
            "--msl-ios",
            "--msl-version",
            "20300",
            "--msl-texture-1d-as-2d",
            "--output",
            str(destination),
        ],
        check=True,
    )
    if expected_sig not in destination.read_text(encoding="utf-8"):
        raise ValueError(f"Unexpected entry signature in {destination.name}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("shader_cache", type=Path)
    parser.add_argument("output", type=Path, help="An external DiagnosticoMetal folder")
    args = parser.parse_args()

    compute_dir = args.output / "Compute" if args.output.name != "Compute" else args.output
    graphics_dir = compute_dir.parent / "Graphics"
    compute_dir.mkdir(parents=True, exist_ok=True)
    graphics_dir.mkdir(parents=True, exist_ok=True)

    for shader, variants in COMPUTE_SHADERS:
        for variant in variants:
            source = args.shader_cache / f"0x{shader:016x}_{variant}_v16.spv"
            destination = compute_dir / f"{shader:08x}_{variant}.metal"
            translate_spv(source, destination, "kernel void main0(")

    for shader, variant, sig in GRAPHICS_SHADERS:
        source = args.shader_cache / f"0x{shader:016x}_{variant}_v16.spv"
        destination = graphics_dir / f"{shader:08x}_{variant}.metal"
        translate_spv(source, destination, sig)


if __name__ == "__main__":
    main()
