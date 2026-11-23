"""
Bloodborne-iOS Static AOT Recompiler (`bbrecomp`).

Unwraps PlayStation 4 FSELF / ELF64 binaries, extracts full function catalogs
from `.eh_frame_hdr` / `.eh_frame` plus direct `CALL` targets, parses Orbis
`PT_SCE_DYNLIBDATA` NID imports + reverse NID database + `.ctors`/`.init_array`,
and lifts x86-64 Jaguar/AMD64 machine code into portable, `-fno-fast-math` safe
C17 shards adhering to `bbios/aot_abi.h`.
"""

from .fself_loader import ElfProgramHeader, LoadedEbootImage, SelfSegment, load_eboot_binary
from .ehframe_analyzer import DiscoveredFunction, EhFrameCatalog, analyze_functions
from .nid_database import ORBIS_NID_DATABASE, build_orbis_nid_dictionary
from .dynlib_imports import ImportedNidSymbol, OrbisDynlibCatalog, analyze_dynlib_imports
from .x64_lifter import DecodedInstruction, FunctionLiftResult, lift_function
from .c_emitter import emit_aot_shards_and_registry

__all__ = [
    "ElfProgramHeader",
    "LoadedEbootImage",
    "SelfSegment",
    "load_eboot_binary",
    "DiscoveredFunction",
    "EhFrameCatalog",
    "analyze_functions",
    "ORBIS_NID_DATABASE",
    "build_orbis_nid_dictionary",
    "ImportedNidSymbol",
    "OrbisDynlibCatalog",
    "analyze_dynlib_imports",
    "DecodedInstruction",
    "FunctionLiftResult",
    "lift_function",
    "emit_aot_shards_and_registry",
]
