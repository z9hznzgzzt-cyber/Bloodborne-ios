"""
Pure-Python x86-64 (PS4 AMD Jaguar / System V AMD64) Decoder & Static C17 Lifter (`x64_lifter.py`).

Decodes x86-64 instructions (legacy prefixes, REX, 2-byte/3-byte VEX, primary,
`0F`, `0F 38`, `0F 3A` maps, ModR/M + SIB + RIP-relative + `FS:` TLS addressing)
and lifts them into clean, `-fno-fast-math` safe C17 statements targeting
`bbios_x64_context_t` (`include/bbios/aot_abi.h`).

Any complex/unimplemented SIMD/system instruction is decoded to its exact byte
length so intra-function control-flow labels stay synchronized, and emits a
graceful fallback trap (`ctx->rip = bb_rva_ptr(ctx, <rva>ULL); return;`) so the
Zero-JIT Fallback Interpreter executes that instruction and resumes seamlessly.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .dynlib_imports import ImportedNidSymbol
from .ehframe_analyzer import DiscoveredFunction

GPR64_NAMES = (
    "rax", "rcx", "rdx", "rbx",
    "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11",
    "r12", "r13", "r14", "r15",
)

CC_MNEMONICS = (
    "o", "no", "b", "ae", "e", "ne", "be", "a",
    "s", "ns", "p", "np", "l", "ge", "le", "g",
)

# 1-byte opcodes that take a ModR/M byte
_MAP0_HAS_MODRM: Set[int] = {
    *range(0x00, 0x04), *range(0x08, 0x0C), *range(0x10, 0x14), *range(0x18, 0x1C),
    *range(0x20, 0x24), *range(0x28, 0x2C), *range(0x30, 0x34), *range(0x38, 0x3C),
    0x62, 0x63, 0x69, 0x6B,
    *range(0x80, 0x90),
    0xC0, 0xC1, 0xC6, 0xC7,
    *range(0xD0, 0xE0),  # shifts + x87 D8..DF
    0xF6, 0xF7, 0xFE, 0xFF,
}

# 0F (2-byte map) opcodes WITHOUT ModR/M
_MAP1_NO_MODRM: Set[int] = {
    0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37,
    0x77,
    *range(0x80, 0x90),
    0xA0, 0xA1, 0xA8, 0xA9, 0xAA,
    *range(0xC8, 0xD0),
}

# 0F (2-byte map) opcodes with ModR/M + 1-byte immediate
_MAP1_IMM8: Set[int] = {
    0x70, 0x71, 0x72, 0x73,
    0xA4, 0xAC, 0xBA,
    0xC2, 0xC4, 0xC5, 0xC6,
}


@dataclass(frozen=True)
class ModRmOperand:
    mod: int
    reg: int      # 0..15 (includes REX.R / VEX.R)
    rm: int       # 0..15 (includes REX.B / VEX.B)
    is_mem: bool
    addr_expr: str  # C uint64_t address expression when `is_mem` is True
    rip_target_rva: Optional[int] = None


@dataclass
class DecodedInstruction:
    rva: int
    size: int
    raw_hex: str
    mnemonic: str
    lifted: bool
    c_lines: List[str]
    unconditional_stop: bool = False
    branch_target_rva: Optional[int] = None
    direct_call_rva: Optional[int] = None


@dataclass
class FunctionLiftResult:
    func: DiscoveredFunction
    c_ident: str
    instructions: List[DecodedInstruction]
    lifted_inst_count: int
    fallback_inst_count: int
    local_labels: Set[int] = field(default_factory=set)
    external_func_refs: Set[int] = field(default_factory=set)
    fallback_opcodes: Dict[str, int] = field(default_factory=dict)


def c_ident_for_func(rva: int, is_entry: bool = False) -> str:
    return f"bb_aot_sub_{rva:08x}"


def _read_gpr_expr(reg_idx: int, bits: int, has_rex: bool) -> str:
    if bits == 64:
        return f"ctx->{GPR64_NAMES[reg_idx]}"
    if bits == 32:
        return f"((uint32_t)ctx->{GPR64_NAMES[reg_idx]})"
    if bits == 16:
        return f"((uint16_t)ctx->{GPR64_NAMES[reg_idx]})"
    if bits == 8:
        if not has_rex and 4 <= reg_idx <= 7:
            base_reg = GPR64_NAMES[reg_idx - 4]
            return f"((uint8_t)(ctx->{base_reg} >> 8))"
        return f"((uint8_t)ctx->{GPR64_NAMES[reg_idx]})"
    raise ValueError(f"Unsupported GPR bit width: {bits}")


def _write_gpr_stmt(reg_idx: int, bits: int, has_rex: bool, val_expr: str) -> str:
    if bits == 64:
        return f"ctx->{GPR64_NAMES[reg_idx]} = (uint64_t)({val_expr});"
    if bits == 32:
        # Architectural x86-64 rule: 32-bit GPR writes zero-extend to 64 bits
        return f"ctx->{GPR64_NAMES[reg_idx]} = (uint64_t)(uint32_t)({val_expr});"
    if bits == 16:
        name = GPR64_NAMES[reg_idx]
        return f"ctx->{name} = (ctx->{name} & ~0xFFFFULL) | (uint64_t)(uint16_t)({val_expr});"
    if bits == 8:
        if not has_rex and 4 <= reg_idx <= 7:
            name = GPR64_NAMES[reg_idx - 4]
            return f"ctx->{name} = (ctx->{name} & ~0xFF00ULL) | (((uint64_t)(uint8_t)({val_expr})) << 8);"
        name = GPR64_NAMES[reg_idx]
        return f"ctx->{name} = (ctx->{name} & ~0xFFULL) | (uint64_t)(uint8_t)({val_expr});"
    raise ValueError(f"Unsupported GPR bit width: {bits}")


def _read_rm_expr(op: ModRmOperand, bits: int, has_rex: bool) -> str:
    if not op.is_mem:
        return _read_gpr_expr(op.rm, bits, has_rex)
    return f"bb_mem_read{bits}({op.addr_expr})"


def _write_rm_stmt(op: ModRmOperand, bits: int, has_rex: bool, val_expr: str, addr_var: Optional[str] = None) -> str:
    if not op.is_mem:
        return _write_gpr_stmt(op.rm, bits, has_rex, val_expr)
    addr = addr_var if addr_var is not None else op.addr_expr
    return f"bb_mem_write{bits}({addr}, (uint{bits}_t)({val_expr}));"


def _decode_modrm_and_addr(
    buf: memoryview | bytes,
    pos: int,
    *,
    rex_r: int,
    rex_x: int,
    rex_b: int,
    addr32: bool,
    fs_seg: bool,
) -> Tuple[int, int, int, bool, Optional[int], str, int]:
    """
    Parses ModR/M + optional SIB + displacement starting at `pos`.

    Returns `(mod, reg, rm, is_mem, rip_disp32, raw_addr_expr, next_pos)`.
    Note: for RIP-relative (`mod == 0 && rm_low == 5`), `rip_disp32` is returned
    so the caller can finalize `inst_rva + final_inst_len + rip_disp32` once any
    trailing immediate bytes have also been consumed!
    """
    modrm = buf[pos]
    pos += 1
    mod = (modrm >> 6) & 0x3
    reg_low = (modrm >> 3) & 0x7
    rm_low = modrm & 0x7

    reg = reg_low | (rex_r << 3)
    if mod == 3:
        rm = rm_low | (rex_b << 3)
        return mod, reg, rm, False, None, "", pos

    # Memory operand
    if rm_low == 4:
        # SIB byte follows
        sib = buf[pos]
        pos += 1
        scale_shift = (sib >> 6) & 0x3
        idx_low = (sib >> 3) & 0x7
        base_low = sib & 0x7

        idx_reg = idx_low | (rex_x << 3)
        base_reg = base_low | (rex_b << 3)

        terms: List[str] = []
        if mod == 0 and base_low == 5:
            disp32 = struct.unpack_from("<i", buf, pos)[0]
            pos += 4
            disp = disp32
        else:
            b_expr = f"((uint32_t)ctx->{GPR64_NAMES[base_reg]})" if addr32 else f"ctx->{GPR64_NAMES[base_reg]}"
            terms.append(b_expr)
            if mod == 1:
                disp = struct.unpack_from("<b", buf, pos)[0]
                pos += 1
            elif mod == 2:
                disp = struct.unpack_from("<i", buf, pos)[0]
                pos += 4
            else:
                disp = 0

        # RSP (idx_reg == 4) means no index register; R12 (idx_reg == 12) IS a valid index!
        if idx_reg != 4:
            i_expr = f"((uint32_t)ctx->{GPR64_NAMES[idx_reg]})" if addr32 else f"ctx->{GPR64_NAMES[idx_reg]}"
            if scale_shift == 0:
                terms.append(i_expr)
            else:
                terms.append(f"({i_expr} << {scale_shift})")

        if disp > 0:
            terms.append(f"0x{disp:x}ULL")
        elif disp < 0:
            terms.append(f"((uint64_t)(int64_t)({disp}LL))")

        if fs_seg:
            terms.insert(0, "ctx->fs_base")

        expr = " + ".join(terms) if terms else "0ULL"
        return mod, reg, base_reg, True, None, f"({expr})", pos

    if mod == 0 and rm_low == 5:
        # RIP-relative [rip + disp32]
        rip_disp32 = struct.unpack_from("<i", buf, pos)[0]
        pos += 4
        return mod, reg, 5, True, rip_disp32, "__RIP_PENDING__", pos

    base_reg = rm_low | (rex_b << 3)
    b_expr = f"((uint32_t)ctx->{GPR64_NAMES[base_reg]})" if addr32 else f"ctx->{GPR64_NAMES[base_reg]}"
    if mod == 1:
        disp = struct.unpack_from("<b", buf, pos)[0]
        pos += 1
    elif mod == 2:
        disp = struct.unpack_from("<i", buf, pos)[0]
        pos += 4
    else:
        disp = 0

    terms = []
    if fs_seg:
        terms.append("ctx->fs_base")
    terms.append(b_expr)
    if disp > 0:
        terms.append(f"0x{disp:x}ULL")
    elif disp < 0:
        terms.append(f"((uint64_t)(int64_t)({disp}LL))")

    return mod, reg, base_reg, True, None, f"({' + '.join(terms)})", pos


def _finalize_modrm(
    raw_tuple: Tuple[int, int, int, bool, Optional[int], str, int],
    inst_rva: int,
    inst_len: int,
    fs_seg: bool,
) -> ModRmOperand:
    mod, reg, rm, is_mem, rip_disp32, raw_expr, _ = raw_tuple
    if is_mem and rip_disp32 is not None:
        target_rva = (inst_rva + inst_len + rip_disp32) & 0xFFFFFFFFFFFFFFFF
        addr_expr = f"((uint64_t)(uintptr_t)(ctx->guest_image_base + 0x{target_rva:x}ULL))"
        if fs_seg:
            addr_expr = f"(ctx->fs_base + {addr_expr})"
        return ModRmOperand(mod=mod, reg=reg, rm=rm, is_mem=True, addr_expr=addr_expr, rip_target_rva=target_rva)
    return ModRmOperand(mod=mod, reg=reg, rm=rm, is_mem=is_mem, addr_expr=raw_expr, rip_target_rva=None)


def _alu_group_lines(
    alu_idx: int,
    bits: int,
    dst_read: str,
    src_read: str,
    write_fn,
) -> Optional[List[str]]:
    """Generates C17 statements + flag updates for standard ALU ops 0..7 (ADD, OR, ADC, SBB, AND, SUB, XOR, CMP)."""
    utype = f"uint{bits}_t"
    if alu_idx == 0:  # ADD
        return [
            f"{{ {utype} _a = {dst_read}, _b = {src_read}, _r = ({utype})(_a + _b);",
            f"  {write_fn('_r')} bb_flags_add{bits}(ctx, _a, _b, _r); }}",
        ]
    if alu_idx == 1:  # OR
        return [
            f"{{ {utype} _r = ({utype})({dst_read} | {src_read});",
            f"  {write_fn('_r')} bb_flags_logic{bits}(ctx, _r); }}",
        ]
    if alu_idx == 2:  # ADC
        return [
            f"{{ {utype} _a = {dst_read}, _b = {src_read}, _c = ({utype})((ctx->rflags & BBIOS_RFLAG_CF) ? 1U : 0U);",
            f"  {utype} _r = ({utype})(_a + _b + _c);",
            f"  {write_fn('_r')} bb_flags_adc{bits}(ctx, _a, _b, _c, _r); }}",
        ]
    if alu_idx == 3:  # SBB
        return [
            f"{{ {utype} _a = {dst_read}, _b = {src_read}, _c = ({utype})((ctx->rflags & BBIOS_RFLAG_CF) ? 1U : 0U);",
            f"  {utype} _r = ({utype})(_a - _b - _c);",
            f"  {write_fn('_r')} bb_flags_sbb{bits}(ctx, _a, _b, _c, _r); }}",
        ]
    if alu_idx == 4:  # AND
        return [
            f"{{ {utype} _r = ({utype})({dst_read} & {src_read});",
            f"  {write_fn('_r')} bb_flags_logic{bits}(ctx, _r); }}",
        ]
    if alu_idx == 5:  # SUB
        return [
            f"{{ {utype} _a = {dst_read}, _b = {src_read}, _r = ({utype})(_a - _b);",
            f"  {write_fn('_r')} bb_flags_sub{bits}(ctx, _a, _b, _r); }}",
        ]
    if alu_idx == 6:  # XOR
        return [
            f"{{ {utype} _r = ({utype})({dst_read} ^ {src_read});",
            f"  {write_fn('_r')} bb_flags_logic{bits}(ctx, _r); }}",
        ]
    if alu_idx == 7:  # CMP
        return [
            f"{{ {utype} _a = {dst_read}, _b = {src_read}, _r = ({utype})(_a - _b);",
            f"  bb_flags_sub{bits}(ctx, _a, _b, _r); }}",
        ]
    return None


ALU_NAMES = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")


def decode_and_lift_one(
    code: memoryview | bytes,
    offset: int,
    inst_rva: int,
    *,
    func_start_rva: int,
    func_end_rva: int,
    emitted_rvas: Set[int],
    got_imports: Optional[Dict[int, ImportedNidSymbol]] = None,
) -> DecodedInstruction:
    """Decodes and lifts a single x86-64 instruction at `code[offset:]` (guest RVA `inst_rva`)."""
    start = offset
    limit = len(code)
    p = start

    # 1. Legacy prefixes
    op_size_66 = False
    addr_size_67 = False
    rep_f2 = False
    rep_f3 = False
    fs_seg = False
    has_rex = False
    rex_w = rex_r = rex_x = rex_b = 0

    while p < limit:
        b = code[p]
        if b == 0x66:
            op_size_66 = True
            p += 1
        elif b == 0x67:
            addr_size_67 = True
            p += 1
        elif b == 0xF2:
            rep_f2 = True
            rep_f3 = False
            p += 1
        elif b == 0xF3:
            rep_f3 = True
            rep_f2 = False
            p += 1
        elif b == 0x64:
            fs_seg = True
            p += 1
        elif b in (0xF0, 0x2E, 0x36, 0x3E, 0x26, 0x65):
            p += 1
        elif 0x40 <= b <= 0x4F:
            has_rex = True
            rex_w = (b >> 3) & 1
            rex_r = (b >> 2) & 1
            rex_x = (b >> 1) & 1
            rex_b = b & 1
            p += 1
        else:
            break

    def _make_fallback(end_pos: int, mnem: str = "unhandled") -> DecodedInstruction:
        sz = max(1, min(end_pos, limit) - start)
        raw_hex = bytes(code[start : start + sz]).hex()
        return DecodedInstruction(
            rva=inst_rva,
            size=sz,
            raw_hex=raw_hex,
            mnemonic=mnem,
            lifted=False,
            c_lines=[f"ctx->rip = bb_rva_ptr(ctx, 0x{inst_rva:x}ULL); return; /* fallback {mnem}: {raw_hex} */"],
            unconditional_stop=True,
        )

    if p >= limit:
        return _make_fallback(start + 1, "truncated")

    # 2. Check VEX2 (0xC5) / VEX3 (0xC4) vs legacy opcode maps
    is_vex = False
    vex_vvvv = 0
    vex_l = 0
    map_select = 0  # 0=primary, 1=0F, 2=0F38, 3=0F3A

    b0 = code[p]
    if b0 == 0xC5 and not has_rex:
        if p + 2 >= limit:
            return _make_fallback(limit, "truncated_vex2")
        is_vex = True
        v1 = code[p + 1]
        rex_r = ((v1 >> 7) & 1) ^ 1
        rex_x = 0
        rex_b = 0
        rex_w = 0
        vex_vvvv = ((~v1) >> 3) & 0xF
        vex_l = (v1 >> 2) & 1
        pp = v1 & 0x3
        op_size_66 = pp == 1
        rep_f3 = pp == 2
        rep_f2 = pp == 3
        map_select = 1
        opcode = code[p + 2]
        p += 3
    elif b0 == 0xC4 and not has_rex:
        if p + 3 >= limit:
            return _make_fallback(limit, "truncated_vex3")
        is_vex = True
        v1 = code[p + 1]
        v2 = code[p + 2]
        rex_r = ((v1 >> 7) & 1) ^ 1
        rex_x = ((v1 >> 6) & 1) ^ 1
        rex_b = ((v1 >> 5) & 1) ^ 1
        map_select = v1 & 0x1F
        rex_w = (v2 >> 7) & 1
        vex_vvvv = ((~v2) >> 3) & 0xF
        vex_l = (v2 >> 2) & 1
        pp = v2 & 0x3
        op_size_66 = pp == 1
        rep_f3 = pp == 2
        rep_f2 = pp == 3
        opcode = code[p + 3]
        p += 4
    elif b0 == 0x0F:
        if p + 1 >= limit:
            return _make_fallback(limit, "truncated_0f")
        b1 = code[p + 1]
        if b1 == 0x38:
            if p + 2 >= limit:
                return _make_fallback(limit, "truncated_0f38")
            map_select = 2
            opcode = code[p + 2]
            p += 3
        elif b1 == 0x3A:
            if p + 2 >= limit:
                return _make_fallback(limit, "truncated_0f3a")
            map_select = 3
            opcode = code[p + 2]
            p += 3
        else:
            map_select = 1
            opcode = b1
            p += 2
    else:
        map_select = 0
        opcode = b0
        p += 1

    op_bits = 64 if rex_w else (16 if op_size_66 else 32)

    try:
        # =====================================================================
        # MAP 0: PRIMARY 1-BYTE OPCODES
        # =====================================================================
        if map_select == 0:
            # NOP / PAUSE (`90` / `F3 90`) or XCHG rax, r
            if opcode == 0x90 and rex_b == 0:
                sz = p - start
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "nop", True, ["/* nop */"])

            if 0x90 <= opcode <= 0x97:
                reg = (opcode - 0x90) | (rex_b << 3)
                sz = p - start
                r_a = _read_gpr_expr(0, op_bits, has_rex)
                r_b = _read_gpr_expr(reg, op_bits, has_rex)
                lines = [
                    f"{{ uint{op_bits}_t _t = {r_a};",
                    f"  {_write_gpr_stmt(0, op_bits, has_rex, r_b)}",
                    f"  {_write_gpr_stmt(reg, op_bits, has_rex, '_t')} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "xchg", True, lines)

            # PUSH r64 (50..57)
            if 0x50 <= opcode <= 0x57:
                reg = (opcode - 0x50) | (rex_b << 3)
                sz = p - start
                if op_size_66 and not rex_w:
                    return _make_fallback(p, "push16")
                val = _read_gpr_expr(reg, 64, True)
                lines = [f"{{ uint64_t _v = {val}; ctx->rsp -= 8ULL; bb_mem_write64(ctx->rsp, _v); }}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "push", True, lines)

            # POP r64 (58..5F)
            if 0x58 <= opcode <= 0x5F:
                reg = (opcode - 0x58) | (rex_b << 3)
                sz = p - start
                if op_size_66 and not rex_w:
                    return _make_fallback(p, "pop16")
                lines = [
                    "{ uint64_t _v = bb_mem_read64(ctx->rsp); ctx->rsp += 8ULL;",
                    f"  {_write_gpr_stmt(reg, 64, True, '_v')} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "pop", True, lines)

            # PUSH imm8 (6A) / PUSH imm32 (68)
            if opcode in (0x6A, 0x68):
                if opcode == 0x6A:
                    imm = struct.unpack_from("<b", code, p)[0]
                    p += 1
                else:
                    imm = struct.unpack_from("<h" if (op_size_66 and not rex_w) else "<i", code, p)[0]
                    p += 2 if (op_size_66 and not rex_w) else 4
                sz = p - start
                uval = imm & 0xFFFFFFFFFFFFFFFF
                lines = [f"ctx->rsp -= 8ULL; bb_mem_write64(ctx->rsp, 0x{uval:x}ULL);"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "push_imm", True, lines)

            # LEAVE (C9)
            if opcode == 0xC9:
                sz = p - start
                lines = [
                    "ctx->rsp = ctx->rbp;",
                    "ctx->rbp = bb_mem_read64(ctx->rsp); ctx->rsp += 8ULL;",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "leave", True, lines)

            # RET (C3) / RET imm16 (C2)
            if opcode in (0xC3, 0xC2):
                extra_sp = 0
                if opcode == 0xC2:
                    extra_sp = struct.unpack_from("<H", code, p)[0]
                    p += 2
                sz = p - start
                lines = [
                    f"ctx->rip = bb_mem_read64(ctx->rsp); ctx->rsp += {8 + extra_sp}ULL; return;",
                ]
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "ret", True, lines, unconditional_stop=True
                )

            # INT3 (CC)
            if opcode == 0xCC:
                sz = p - start
                lines = [f"ctx->rip = bb_rva_ptr(ctx, 0x{inst_rva:x}ULL); ctx->trap_reason = 3U; return;"]
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "int3", True, lines, unconditional_stop=True
                )

            # CBW / CWDE / CDQE (98) & CWD / CDQ / CQO (99)
            if opcode == 0x98:
                sz = p - start
                if rex_w:
                    lines = ["ctx->rax = (uint64_t)(int64_t)(int32_t)(uint32_t)ctx->rax;"]
                elif op_size_66:
                    lines = ["ctx->rax = (ctx->rax & ~0xFFFFULL) | (uint64_t)(uint16_t)(int16_t)(int8_t)(uint8_t)ctx->rax;"]
                else:
                    lines = ["ctx->rax = (uint64_t)(uint32_t)(int32_t)(int16_t)(uint16_t)ctx->rax;"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "cdqe", True, lines)

            if opcode == 0x99:
                sz = p - start
                if rex_w:
                    lines = ["ctx->rdx = ((int64_t)ctx->rax < 0) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;"]
                elif op_size_66:
                    lines = ["ctx->rdx = (ctx->rdx & ~0xFFFFULL) | (((int16_t)(uint16_t)ctx->rax < 0) ? 0xFFFFULL : 0ULL);"]
                else:
                    lines = ["ctx->rdx = ((int32_t)(uint32_t)ctx->rax < 0) ? 0xFFFFFFFFULL : 0ULL;"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "cqo", True, lines)

            # MOV r8, imm8 (B0..B7) & MOV r16/32/64, imm (B8..BF)
            if 0xB0 <= opcode <= 0xB7:
                reg = (opcode - 0xB0) | (rex_b << 3)
                imm8 = code[p]
                p += 1
                sz = p - start
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "mov_imm8", True,
                    [_write_gpr_stmt(reg, 8, has_rex, f"0x{imm8:x}U")]
                )

            if 0xB8 <= opcode <= 0xBF:
                reg = (opcode - 0xB8) | (rex_b << 3)
                if rex_w:
                    imm64 = struct.unpack_from("<Q", code, p)[0]
                    p += 8
                    stmt = _write_gpr_stmt(reg, 64, True, f"0x{imm64:x}ULL")
                elif op_size_66:
                    imm16 = struct.unpack_from("<H", code, p)[0]
                    p += 2
                    stmt = _write_gpr_stmt(reg, 16, has_rex, f"0x{imm16:x}U")
                else:
                    imm32 = struct.unpack_from("<I", code, p)[0]
                    p += 4
                    stmt = _write_gpr_stmt(reg, 32, has_rex, f"0x{imm32:x}U")
                sz = p - start
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "mov_imm", True, [stmt])

            # Standard ALU opcodes: 00..05, 08..0D, 10..15, 18..1D, 20..25, 28..2D, 30..35, 38..3D
            if (opcode & 0xC0) == 0x00 and (opcode & 0x07) <= 0x05:
                alu_idx = (opcode >> 3) & 0x7
                sub_op = opcode & 0x7
                mnem = ALU_NAMES[alu_idx]
                if sub_op in (4, 5):
                    # AL / rAX, imm
                    bits = 8 if sub_op == 4 else op_bits
                    if bits == 8:
                        imm = code[p]
                        p += 1
                        imm_expr = f"0x{imm:x}U"
                    elif bits == 16:
                        imm = struct.unpack_from("<H", code, p)[0]
                        p += 2
                        imm_expr = f"0x{imm:x}U"
                    else:
                        imm_s = struct.unpack_from("<i", code, p)[0]
                        p += 4
                        uval = imm_s & ((1 << bits) - 1)
                        imm_expr = f"0x{uval:x}ULL" if bits == 64 else f"0x{uval:x}U"
                    sz = p - start
                    lines = _alu_group_lines(
                        alu_idx,
                        bits,
                        _read_gpr_expr(0, bits, has_rex),
                        imm_expr,
                        lambda r_var: _write_gpr_stmt(0, bits, has_rex, r_var),
                    )
                    if lines:
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)
                else:
                    bits = 8 if (sub_op & 1) == 0 else op_bits
                    raw_m = _decode_modrm_and_addr(
                        code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                    )
                    p = raw_m[6]
                    sz = p - start
                    op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                    if (sub_op & 2) == 0:
                        # r/m, r
                        if op.is_mem:
                            addr_decl = f"uint64_t _addr = {op.addr_expr}; "
                            dst_r = f"bb_mem_read{bits}(_addr)"
                            w_fn = lambda r_var: _write_rm_stmt(op, bits, has_rex, r_var, addr_var="_addr")
                        else:
                            addr_decl = ""
                            dst_r = _read_gpr_expr(op.rm, bits, has_rex)
                            w_fn = lambda r_var: _write_gpr_stmt(op.rm, bits, has_rex, r_var)
                        src_r = _read_gpr_expr(op.reg, bits, has_rex)
                        lines = _alu_group_lines(alu_idx, bits, dst_r, src_r, w_fn)
                        if lines and addr_decl:
                            lines[0] = "{ " + addr_decl + lines[0][2:]
                    else:
                        # r, r/m
                        dst_r = _read_gpr_expr(op.reg, bits, has_rex)
                        src_r = _read_rm_expr(op, bits, has_rex)
                        lines = _alu_group_lines(
                            alu_idx, bits, dst_r, src_r, lambda r_var: _write_gpr_stmt(op.reg, bits, has_rex, r_var)
                        )
                    if lines:
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # Group 1 immediate ALU: 80, 81, 82, 83
            if opcode in (0x80, 0x81, 0x83):
                bits = 8 if opcode == 0x80 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode in (0x80, 0x83):
                    imm_s = struct.unpack_from("<b", code, p)[0]
                    p += 1
                elif bits == 16:
                    imm_s = struct.unpack_from("<h", code, p)[0]
                    p += 2
                else:
                    imm_s = struct.unpack_from("<i", code, p)[0]
                    p += 4
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                alu_idx = op.reg & 0x7
                uval = imm_s & ((1 << bits) - 1)
                imm_expr = f"0x{uval:x}ULL" if bits == 64 else f"0x{uval:x}U"
                if op.is_mem and alu_idx != 7:
                    addr_decl = f"uint64_t _addr = {op.addr_expr}; "
                    dst_r = f"bb_mem_read{bits}(_addr)"
                    w_fn = lambda r_var: _write_rm_stmt(op, bits, has_rex, r_var, addr_var="_addr")
                else:
                    addr_decl = ""
                    dst_r = _read_rm_expr(op, bits, has_rex)
                    w_fn = lambda r_var: _write_rm_stmt(op, bits, has_rex, r_var)
                lines = _alu_group_lines(alu_idx, bits, dst_r, imm_expr, w_fn)
                if lines:
                    if addr_decl:
                        lines[0] = "{ " + addr_decl + lines[0][2:]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), ALU_NAMES[alu_idx], True, lines
                    )

            # TEST r/m, r (84, 85) & TEST AL/rAX, imm (A8, A9)
            if opcode in (0x84, 0x85):
                bits = 8 if opcode == 0x84 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lines = [
                    f"{{ uint{bits}_t _r = (uint{bits}_t)({_read_rm_expr(op, bits, has_rex)} & {_read_gpr_expr(op.reg, bits, has_rex)});",
                    f"  bb_flags_logic{bits}(ctx, _r); }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "test", True, lines)

            if opcode in (0xA8, 0xA9):
                bits = 8 if opcode == 0xA8 else op_bits
                if bits == 8:
                    imm = code[p]
                    p += 1
                elif bits == 16:
                    imm = struct.unpack_from("<H", code, p)[0]
                    p += 2
                else:
                    imm = struct.unpack_from("<i", code, p)[0] & ((1 << bits) - 1)
                    p += 4
                sz = p - start
                imm_lit = f"0x{imm:x}ULL" if bits == 64 else f"0x{imm:x}U"
                lines = [
                    f"{{ uint{bits}_t _r = (uint{bits}_t)({_read_gpr_expr(0, bits, has_rex)} & {imm_lit});",
                    f"  bb_flags_logic{bits}(ctx, _r); }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "test_imm", True, lines)

            # XCHG r/m, r (86, 87)
            if opcode in (0x86, 0x87):
                bits = 8 if opcode == 0x86 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if op.is_mem:
                    lines = [
                        f"{{ uint64_t _addr = {op.addr_expr}; uint{bits}_t _m = bb_mem_read{bits}(_addr);",
                        f"  uint{bits}_t _g = {_read_gpr_expr(op.reg, bits, has_rex)};",
                        f"  bb_mem_write{bits}(_addr, _g); {_write_gpr_stmt(op.reg, bits, has_rex, '_m')} }}",
                    ]
                else:
                    lines = [
                        f"{{ uint{bits}_t _t = {_read_gpr_expr(op.rm, bits, has_rex)};",
                        f"  {_write_gpr_stmt(op.rm, bits, has_rex, _read_gpr_expr(op.reg, bits, has_rex))}",
                        f"  {_write_gpr_stmt(op.reg, bits, has_rex, '_t')} }}",
                    ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "xchg", True, lines)

            # MOV r/m, r (88, 89) & MOV r, r/m (8A, 8B)
            if opcode in (0x88, 0x89, 0x8A, 0x8B):
                bits = 8 if opcode in (0x88, 0x8A) else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if opcode in (0x88, 0x89):
                    stmt = _write_rm_stmt(op, bits, has_rex, _read_gpr_expr(op.reg, bits, has_rex))
                else:
                    stmt = _write_gpr_stmt(op.reg, bits, has_rex, _read_rm_expr(op, bits, has_rex))
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "mov", True, [stmt])

            # MOV r/m, imm (C6 /0, C7 /0)
            if opcode in (0xC6, 0xC7):
                bits = 8 if opcode == 0xC6 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode == 0xC6:
                    imm = code[p]
                    p += 1
                elif bits == 16:
                    imm = struct.unpack_from("<H", code, p)[0]
                    p += 2
                else:
                    imm = struct.unpack_from("<i", code, p)[0] & ((1 << bits) - 1)
                    p += 4
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if (op.reg & 0x7) != 0:
                    return _make_fallback(p, "mov_grp11_ext")
                lit = f"0x{imm:x}ULL" if bits == 64 else f"0x{imm:x}U"
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "mov_imm", True,
                    [_write_rm_stmt(op, bits, has_rex, lit)]
                )

            # LEA r, m (8D)
            if opcode == 0x8D:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if not op.is_mem:
                    return _make_fallback(p, "lea_reg")
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "lea", True,
                    [_write_gpr_stmt(op.reg, op_bits, has_rex, op.addr_expr)]
                )

            # POP r/m64 (8F /0)
            if opcode == 0x8F:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                if (raw_m[1] & 7) != 0 or (op_size_66 and not rex_w):
                    return _make_fallback(p, "pop_rm_ext")
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lines = [
                    "{ uint64_t _v = bb_mem_read64(ctx->rsp); ctx->rsp += 8ULL;",
                    f"  {_write_rm_stmt(op, 64, True, '_v')} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "pop_rm", True, lines)

            # MOVSXD r, r/m32 (63)
            if opcode == 0x63:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                src32 = _read_rm_expr(op, 32, has_rex)
                if rex_w:
                    stmt = _write_gpr_stmt(op.reg, 64, True, f"(uint64_t)(int64_t)(int32_t){src32}")
                else:
                    stmt = _write_gpr_stmt(op.reg, op_bits, has_rex, src32)
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "movsxd", True, [stmt])

            # 3-operand IMUL r, r/m, imm (69, 6B)
            if opcode in (0x69, 0x6B):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode == 0x6B:
                    imm_s = struct.unpack_from("<b", code, p)[0]
                    p += 1
                elif op_bits == 16:
                    imm_s = struct.unpack_from("<h", code, p)[0]
                    p += 2
                else:
                    imm_s = struct.unpack_from("<i", code, p)[0]
                    p += 4
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                src = _read_rm_expr(op, op_bits, has_rex)
                lines = [
                    f"{{ int64_t _p = (int64_t)(int{op_bits}_t){src} * (int64_t)({imm_s}LL);",
                    f"  {_write_gpr_stmt(op.reg, op_bits, has_rex, f'(uint{op_bits}_t)_p')}",
                    f"  bb_flags_imul{op_bits}(ctx, _p); }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "imul_imm", True, lines)

            # Shifts & rotates: C0, C1, D0, D1, D2, D3
            if opcode in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
                bits = 8 if opcode in (0xC0, 0xD0, 0xD2) else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode in (0xC0, 0xC1):
                    cnt_expr = f"{code[p]}U"
                    p += 1
                elif opcode in (0xD0, 0xD1):
                    cnt_expr = "1U"
                else:
                    cnt_expr = "((uint8_t)ctx->rcx)"
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                sub = op.reg & 0x7
                if sub in (0, 1, 4, 5, 6, 7):  # ROL(0), ROR(1), SHL/SAL(4/6), SHR(5), SAR(7)
                    helper = {0: "rol", 1: "ror", 4: "shl", 6: "shl", 5: "shr", 7: "sar"}[sub]
                    if op.is_mem:
                        lines = [
                            f"{{ uint64_t _addr = {op.addr_expr}; uint{bits}_t _v = bb_mem_read{bits}(_addr);",
                            f"  _v = bb_{helper}{bits}(ctx, _v, {cnt_expr}); bb_mem_write{bits}(_addr, _v); }}",
                        ]
                    else:
                        lines = [
                            f"{{ uint{bits}_t _v = bb_{helper}{bits}(ctx, {_read_gpr_expr(op.rm, bits, has_rex)}, {cnt_expr});",
                            f"  {_write_gpr_stmt(op.rm, bits, has_rex, '_v')} }}",
                        ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), helper, True, lines)
                return _make_fallback(p, "rcl_rcr")

            # Group 3 unary/mul/div: F6, F7
            if opcode in (0xF6, 0xF7):
                bits = 8 if opcode == 0xF6 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sub = raw_m[1] & 0x7
                imm_val = 0
                if sub in (0, 1):
                    if bits == 8:
                        imm_val = code[p]
                        p += 1
                    elif bits == 16:
                        imm_val = struct.unpack_from("<H", code, p)[0]
                        p += 2
                    else:
                        imm_val = struct.unpack_from("<i", code, p)[0] & ((1 << bits) - 1)
                        p += 4
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if sub in (0, 1):  # TEST r/m, imm
                    lit = f"0x{imm_val:x}ULL" if bits == 64 else f"0x{imm_val:x}U"
                    lines = [
                        f"{{ uint{bits}_t _r = (uint{bits}_t)({_read_rm_expr(op, bits, has_rex)} & {lit});",
                        f"  bb_flags_logic{bits}(ctx, _r); }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "test_imm", True, lines)
                if sub == 2:  # NOT (does not modify flags)
                    if op.is_mem:
                        lines = [
                            f"{{ uint64_t _addr = {op.addr_expr}; bb_mem_write{bits}(_addr, (uint{bits}_t)(~bb_mem_read{bits}(_addr))); }}"
                        ]
                    else:
                        lines = [_write_gpr_stmt(op.rm, bits, has_rex, f"(uint{bits}_t)(~{_read_gpr_expr(op.rm, bits, has_rex)})")]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "not", True, lines)
                if sub == 3:  # NEG
                    if op.is_mem:
                        lines = [
                            f"{{ uint64_t _addr = {op.addr_expr}; uint{bits}_t _a = bb_mem_read{bits}(_addr), _r = (uint{bits}_t)(0U - _a);",
                            f"  bb_mem_write{bits}(_addr, _r); bb_flags_sub{bits}(ctx, 0U, _a, _r); }}",
                        ]
                    else:
                        lines = [
                            f"{{ uint{bits}_t _a = {_read_gpr_expr(op.rm, bits, has_rex)}, _r = (uint{bits}_t)(0U - _a);",
                            f"  {_write_gpr_stmt(op.rm, bits, has_rex, '_r')} bb_flags_sub{bits}(ctx, 0U, _a, _r); }}",
                        ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "neg", True, lines)
                if sub in (4, 5) and bits in (32, 64):  # MUL / IMUL one-operand
                    fn_name = f"bb_{'mul' if sub == 4 else 'imul1_'}{bits}"
                    lines = [f"{fn_name}(ctx, {_read_rm_expr(op, bits, has_rex)});"]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "mul" if sub == 4 else "imul", True, lines
                    )
                if sub in (6, 7) and bits in (32, 64):  # DIV / IDIV
                    fn_name = f"bb_{'div' if sub == 6 else 'idiv'}{bits}"
                    lines = [f"{fn_name}(ctx, {_read_rm_expr(op, bits, has_rex)});"]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "div" if sub == 6 else "idiv", True, lines
                    )
                return _make_fallback(p, f"grp3_{sub}")

            # Group 4 / Group 5: FE, FF (INC, DEC, CALL r/m64, JMP r/m64, PUSH r/m64)
            if opcode in (0xFE, 0xFF):
                bits = 8 if opcode == 0xFE else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                sub = op.reg & 0x7

                if sub in (0, 1):  # INC / DEC (preserve CF!)
                    delta = "+ 1U" if sub == 0 else "- 1U"
                    fl_fn = f"bb_flags_{'inc' if sub == 0 else 'dec'}{bits}"
                    if op.is_mem:
                        lines = [
                            f"{{ uint64_t _addr = {op.addr_expr}; uint{bits}_t _a = bb_mem_read{bits}(_addr), _r = (uint{bits}_t)(_a {delta});",
                            f"  bb_mem_write{bits}(_addr, _r); {fl_fn}(ctx, _a, _r); }}",
                        ]
                    else:
                        lines = [
                            f"{{ uint{bits}_t _a = {_read_gpr_expr(op.rm, bits, has_rex)}, _r = (uint{bits}_t)(_a {delta});",
                            f"  {_write_gpr_stmt(op.rm, bits, has_rex, '_r')} {fl_fn}(ctx, _a, _r); }}",
                        ]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "inc" if sub == 0 else "dec", True, lines
                    )

                if opcode == 0xFF and sub == 2:  # CALL r/m64
                    next_rva = inst_rva + sz
                    target_expr = _read_rm_expr(op, 64, True)
                    comment = ""
                    if got_imports and op.rip_target_rva in got_imports:
                        imp = got_imports[op.rip_target_rva]
                        sym_lbl = imp.resolved_name or imp.nid
                        comment = f" /* HLE {imp.module_name}::{sym_lbl} [{imp.nid}] */"
                    lines = [
                        f"{{ uint64_t _t = {target_expr}, _ret = bb_rva_ptr(ctx, 0x{next_rva:x}ULL);{comment}",
                        "  bbios_aot_indirect_call(ctx, _t, _ret);",
                        "  if (ctx->rip != _ret) return; }",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "call_ind", True, lines)

                if opcode == 0xFF and sub == 4:  # JMP r/m64 (indirect tail-jump / PLT / switch)
                    target_expr = _read_rm_expr(op, 64, True)
                    comment = ""
                    if got_imports and op.rip_target_rva in got_imports:
                        imp = got_imports[op.rip_target_rva]
                        sym_lbl = imp.resolved_name or imp.nid
                        comment = f" /* PLT -> {imp.module_name}::{sym_lbl} [{imp.nid}] */"
                    lines = [
                        f"{{ uint64_t _t = {target_expr};{comment}",
                        "  bbios_aot_indirect_call(ctx, _t, 0ULL); return; }",
                    ]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "jmp_ind", True, lines, unconditional_stop=True
                    )

                if opcode == 0xFF and sub == 6 and not (op_size_66 and not rex_w):  # PUSH r/m64
                    val = _read_rm_expr(op, 64, True)
                    lines = [f"{{ uint64_t _v = {val}; ctx->rsp -= 8ULL; bb_mem_write64(ctx->rsp, _v); }}"]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "push_rm", True, lines)

                return _make_fallback(p, f"grp5_{sub}")

            # Conditional short jumps: Jcc rel8 (70..7F)
            if 0x70 <= opcode <= 0x7F:
                cc = opcode & 0xF
                rel8 = struct.unpack_from("<b", code, p)[0]
                p += 1
                sz = p - start
                target_rva = (inst_rva + sz + rel8) & 0xFFFFFFFFFFFFFFFF
                mnem = f"j{CC_MNEMONICS[cc]}"
                if func_start_rva <= target_rva < func_end_rva:
                    lines = [f"if (bb_cond(ctx->rflags, {cc}U)) goto lbl_{target_rva:08x};"]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines, branch_target_rva=target_rva
                    )
                if target_rva in emitted_rvas:
                    callee = c_ident_for_func(target_rva)
                    lines = [
                        f"if (bb_cond(ctx->rflags, {cc}U)) {{ ctx->rip = bb_rva_ptr(ctx, 0x{target_rva:x}ULL); {callee}(ctx); return; }}"
                    ]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines, direct_call_rva=target_rva
                    )
                lines = [
                    f"if (bb_cond(ctx->rflags, {cc}U)) {{ bbios_aot_indirect_call(ctx, bb_rva_ptr(ctx, 0x{target_rva:x}ULL), 0ULL); return; }}"
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # Unconditional JMP rel8 (EB) & JMP rel32 (E9)
            if opcode in (0xEB, 0xE9):
                if opcode == 0xEB:
                    rel = struct.unpack_from("<b", code, p)[0]
                    p += 1
                else:
                    rel = struct.unpack_from("<i", code, p)[0]
                    p += 4
                sz = p - start
                target_rva = (inst_rva + sz + rel) & 0xFFFFFFFFFFFFFFFF
                if func_start_rva <= target_rva < func_end_rva:
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "jmp", True,
                        [f"goto lbl_{target_rva:08x};"],
                        unconditional_stop=True,
                        branch_target_rva=target_rva,
                    )
                if target_rva in emitted_rvas:
                    callee = c_ident_for_func(target_rva)
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "jmp_tail", True,
                        [f"ctx->rip = bb_rva_ptr(ctx, 0x{target_rva:x}ULL); {callee}(ctx); return;"],
                        unconditional_stop=True,
                        direct_call_rva=target_rva,
                    )
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "jmp_ext", True,
                    [f"bbios_aot_indirect_call(ctx, bb_rva_ptr(ctx, 0x{target_rva:x}ULL), 0ULL); return;"],
                    unconditional_stop=True,
                )

            # Direct CALL rel32 (E8)
            if opcode == 0xE8:
                rel32 = struct.unpack_from("<i", code, p)[0]
                p += 4
                sz = p - start
                next_rva = inst_rva + sz
                target_rva = (next_rva + rel32) & 0xFFFFFFFFFFFFFFFF
                if target_rva in emitted_rvas:
                    callee = c_ident_for_func(target_rva)
                    lines = [
                        f"{{ uint64_t _ret = bb_rva_ptr(ctx, 0x{next_rva:x}ULL);",
                        f"  ctx->rsp -= 8ULL; bb_mem_write64(ctx->rsp, _ret);",
                        f"  ctx->rip = bb_rva_ptr(ctx, 0x{target_rva:x}ULL); {callee}(ctx);",
                        "  if (ctx->rip != _ret) return; }",
                    ]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "call", True, lines, direct_call_rva=target_rva
                    )
                lines = [
                    f"{{ uint64_t _ret = bb_rva_ptr(ctx, 0x{next_rva:x}ULL);",
                    f"  bbios_aot_indirect_call(ctx, bb_rva_ptr(ctx, 0x{target_rva:x}ULL), _ret);",
                    "  if (ctx->rip != _ret) return; }",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "call_ext", True, lines)

            # MOV moffs <-> AL/rAX (A0..A3)
            if 0xA0 <= opcode <= 0xA3:
                bits = 8 if opcode in (0xA0, 0xA1) else op_bits
                addr_bytes = 4 if addr_size_67 else 8
                moffs = struct.unpack_from("<I" if addr_bytes == 4 else "<Q", code, p)[0]
                p += addr_bytes
                sz = p - start
                addr_expr = f"(ctx->fs_base + 0x{moffs:x}ULL)" if fs_seg else f"0x{moffs:x}ULL"
                if opcode in (0xA0, 0xA1):
                    stmt = _write_gpr_stmt(0, bits, has_rex, f"bb_mem_read{bits}({addr_expr})")
                else:
                    stmt = f"bb_mem_write{bits}({addr_expr}, {_read_gpr_expr(0, bits, has_rex)});"
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "mov_moffs", True, [stmt])

            # Compute exact byte length for any unlifted Map 0 instruction so basic-block boundaries stay aligned!
            if opcode in _MAP0_HAS_MODRM:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode in (0x6B, 0x80, 0x82, 0x83, 0xC0, 0xC1, 0xC6):
                    p += 1
                elif opcode in (0x69, 0x81, 0xC7):
                    p += 2 if op_bits == 16 else 4
            elif opcode in (0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0x6A, 0xA8, 0xD4, 0xD5, 0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7):
                p += 1
            elif opcode in (0xC2,):
                p += 2
            elif opcode == 0xC8:
                p += 3
            elif opcode in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0x68, 0xA9):
                p += 2 if op_bits == 16 else 4
            return _make_fallback(p, f"op_{opcode:02x}")

        # =====================================================================
        # MAP 1: 0x0F (2-BYTE LEGACY & VEX MAP 1)
        # =====================================================================
        if map_select == 1:
            # SYSCALL (0F 05)
            if opcode == 0x05 and not is_vex:
                sz = p - start
                next_rva = inst_rva + sz
                lines = [
                    f"ctx->rip = bb_rva_ptr(ctx, 0x{next_rva:x}ULL);",
                    "bbios_aot_syscall_or_hle(ctx);",
                    f"if (ctx->rip != bb_rva_ptr(ctx, 0x{next_rva:x}ULL)) return;",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "syscall", True, lines)

            # UD2 (0F 0B)
            if opcode == 0x0B and not is_vex:
                sz = p - start
                lines = [f"ctx->rip = bb_rva_ptr(ctx, 0x{inst_rva:x}ULL); ctx->trap_reason = 6U; return;"]
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "ud2", True, lines, unconditional_stop=True
                )

            # VZEROUPPER / VZEROALL / EMMS (0F 77)
            if opcode == 0x77 and is_vex:
                sz = p - start
                if vex_l == 0:
                    lines = ["for (int _i = 0; _i < 16; ++_i) { ctx->ymm[_i].u64[2] = 0ULL; ctx->ymm[_i].u64[3] = 0ULL; }"]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vzeroupper", True, lines)
                lines = ["bb_raw_memset(ctx->ymm, 0, sizeof(ctx->ymm));"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vzeroall", True, lines)

            # XADD r/m, r (0F C0, 0F C1) - heavily used by C++ atomic refcounting in Bloodborne
            if opcode in (0xC0, 0xC1) and not is_vex:
                bits = 8 if opcode == 0xC0 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                src = _read_gpr_expr(op.reg, bits, has_rex)
                if op.is_mem:
                    lines = [
                        f"{{ uint64_t _addr = {op.addr_expr}; uint{bits}_t _a = bb_mem_read{bits}(_addr), _b = {src}, _r = (uint{bits}_t)(_a + _b);",
                        f"  bb_mem_write{bits}(_addr, _r); {_write_gpr_stmt(op.reg, bits, has_rex, '_a')} bb_flags_add{bits}(ctx, _a, _b, _r); }}",
                    ]
                else:
                    lines = [
                        f"{{ uint{bits}_t _a = {_read_gpr_expr(op.rm, bits, has_rex)}, _b = {src}, _r = (uint{bits}_t)(_a + _b);",
                        f"  {_write_gpr_stmt(op.rm, bits, has_rex, '_r')} {_write_gpr_stmt(op.reg, bits, has_rex, '_a')} bb_flags_add{bits}(ctx, _a, _b, _r); }}",
                    ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "xadd", True, lines)

            # Multi-byte NOP & HINT_NOP (0F 1F /r, 0F 18..1E)
            if opcode in (0x1F, 0x18) and not is_vex:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "nop", True, ["/* nop */"])

            # BSWAP r32 / r64 (0F C8..CF)
            if 0xC8 <= opcode <= 0xCF and not is_vex:
                reg = (opcode - 0xC8) | (rex_b << 3)
                sz = p - start
                if rex_w:
                    stmt = _write_gpr_stmt(reg, 64, True, f"bb_bswap64({_read_gpr_expr(reg, 64, True)})")
                else:
                    stmt = _write_gpr_stmt(reg, 32, has_rex, f"bb_bswap32({_read_gpr_expr(reg, 32, has_rex)})")
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "bswap", True, [stmt])

            # Conditional near jumps: Jcc rel32 (0F 80..8F)
            if 0x80 <= opcode <= 0x8F and not is_vex:
                cc = opcode & 0xF
                rel32 = struct.unpack_from("<i", code, p)[0]
                p += 4
                sz = p - start
                target_rva = (inst_rva + sz + rel32) & 0xFFFFFFFFFFFFFFFF
                mnem = f"j{CC_MNEMONICS[cc]}"
                if func_start_rva <= target_rva < func_end_rva:
                    lines = [f"if (bb_cond(ctx->rflags, {cc}U)) goto lbl_{target_rva:08x};"]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines, branch_target_rva=target_rva
                    )
                if target_rva in emitted_rvas:
                    callee = c_ident_for_func(target_rva)
                    lines = [
                        f"if (bb_cond(ctx->rflags, {cc}U)) {{ ctx->rip = bb_rva_ptr(ctx, 0x{target_rva:x}ULL); {callee}(ctx); return; }}"
                    ]
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines, direct_call_rva=target_rva
                    )
                lines = [
                    f"if (bb_cond(ctx->rflags, {cc}U)) {{ bbios_aot_indirect_call(ctx, bb_rva_ptr(ctx, 0x{target_rva:x}ULL), 0ULL); return; }}"
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # CMOVcc (0F 40..4F)
            if 0x40 <= opcode <= 0x4F and not is_vex:
                cc = opcode & 0xF
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                src = _read_rm_expr(op, op_bits, has_rex)
                if op_bits == 32:
                    # Note: 32-bit CMOVcc ALWAYS zero-extends upper 32 bits even when condition is false!
                    cur = _read_gpr_expr(op.reg, 32, has_rex)
                    lines = [
                        f"{{ uint32_t _s = {src};",
                        f"  if (bb_cond(ctx->rflags, {cc}U)) {{ {_write_gpr_stmt(op.reg, 32, has_rex, '_s')} }}",
                        f"  else {{ {_write_gpr_stmt(op.reg, 32, has_rex, cur)} }} }}",
                    ]
                else:
                    lines = [
                        f"{{ uint{op_bits}_t _s = {src};",
                        f"  if (bb_cond(ctx->rflags, {cc}U)) {{ {_write_gpr_stmt(op.reg, op_bits, has_rex, '_s')} }} }}",
                    ]
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), f"cmov{CC_MNEMONICS[cc]}", True, lines
                )

            # SETcc (0F 90..9F)
            if 0x90 <= opcode <= 0x9F and not is_vex:
                cc = opcode & 0xF
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                val = f"(bb_cond(ctx->rflags, {cc}U) ? 1U : 0U)"
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), f"set{CC_MNEMONICS[cc]}", True,
                    [_write_rm_stmt(op, 8, has_rex, val)]
                )

            # MOVZX (0F B6, 0F B7) & MOVSX (0F BE, 0F BF)
            if opcode in (0xB6, 0xB7, 0xBE, 0xBF) and not is_vex:
                src_bits = 8 if opcode in (0xB6, 0xBE) else 16
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                src = _read_rm_expr(op, src_bits, has_rex)
                if opcode in (0xB6, 0xB7):
                    stmt = _write_gpr_stmt(op.reg, op_bits, has_rex, f"(uint{op_bits}_t){src}")
                    mnem = "movzx"
                else:
                    stmt = _write_gpr_stmt(
                        op.reg, op_bits, has_rex, f"(uint{op_bits}_t)(int{op_bits}_t)(int{src_bits}_t){src}"
                    )
                    mnem = "movsx"
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, [stmt])

            # 2-operand IMUL r, r/m (0F AF)
            if opcode == 0xAF and not is_vex:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                a = _read_gpr_expr(op.reg, op_bits, has_rex)
                b = _read_rm_expr(op, op_bits, has_rex)
                lines = [
                    f"{{ int64_t _p = (int64_t)(int{op_bits}_t){a} * (int64_t)(int{op_bits}_t){b};",
                    f"  {_write_gpr_stmt(op.reg, op_bits, has_rex, f'(uint{op_bits}_t)_p')}",
                    f"  bb_flags_imul{op_bits}(ctx, _p); }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "imul", True, lines)

            # -----------------------------------------------------------------
            # Bit Manipulation, Atomics & Double-Precision Shifts (Map 1, non-VEX)
            # -----------------------------------------------------------------
            # CMPXCHG r/m, r (0F B0 8-bit, 0F B1 16/32/64-bit)
            if opcode in (0xB0, 0xB1) and not is_vex:
                bits = 8 if opcode == 0xB0 else op_bits
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                acc_expr = _read_gpr_expr(0, bits, has_rex)
                src_expr = _read_gpr_expr(op.reg, bits, has_rex)
                if op.is_mem:
                    lines = [
                        f"{{ uint64_t _addr = {op.addr_expr}; uint{bits}_t _acc = {acc_expr}, _d = bb_mem_read{bits}(_addr), _s = {src_expr};",
                        f"  bb_flags_sub{bits}(ctx, _acc, _d, (uint{bits}_t)(_acc - _d));",
                        f"  if (_acc == _d) {{ bb_mem_write{bits}(_addr, _s); }} else {{ {_write_gpr_stmt(0, bits, has_rex, '_d')} }} }}",
                    ]
                else:
                    lines = [
                        f"{{ uint{bits}_t _acc = {acc_expr}, _d = {_read_gpr_expr(op.rm, bits, has_rex)}, _s = {src_expr};",
                        f"  bb_flags_sub{bits}(ctx, _acc, _d, (uint{bits}_t)(_acc - _d));",
                        f"  if (_acc == _d) {{ {_write_gpr_stmt(op.rm, bits, has_rex, '_s')} }} else {{ {_write_gpr_stmt(0, bits, has_rex, '_d')} }} }}",
                    ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "cmpxchg", True, lines)

            # BT(A3), BTS(AB), BTR(B3), BTC(BB) & 0F BA /4../7 (imm8)
            if opcode in (0xA3, 0xAB, 0xB3, 0xBB, 0xBA) and not is_vex:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                imm_b = 0
                if opcode == 0xBA:
                    imm_b = code[p]
                    p += 1
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if opcode == 0xBA:
                    sub = op.reg & 7
                    if sub not in (4, 5, 6, 7):
                        return _make_fallback(p, "0f_ba_ext")
                    mode = {4: "bt", 5: "bts", 6: "btr", 7: "btc"}[sub]
                else:
                    mode = {0xA3: "bt", 0xAB: "bts", 0xB3: "btr", 0xBB: "btc"}[opcode]

                mask_bits = op_bits - 1
                if not op.is_mem:
                    bit_expr = f"{imm_b & mask_bits}U" if opcode == 0xBA else f"({_read_gpr_expr(op.reg, op_bits, has_rex)} & {mask_bits}U)"
                    cur = _read_gpr_expr(op.rm, op_bits, has_rex)
                    mut = ""
                    if mode == "bts":
                        mut = _write_gpr_stmt(op.rm, op_bits, has_rex, f"(_v | ((uint{op_bits}_t)1U << _b))")
                    elif mode == "btr":
                        mut = _write_gpr_stmt(op.rm, op_bits, has_rex, f"(_v & ~((uint{op_bits}_t)1U << _b))")
                    elif mode == "btc":
                        mut = _write_gpr_stmt(op.rm, op_bits, has_rex, f"(_v ^ ((uint{op_bits}_t)1U << _b))")
                    lines = [
                        f"{{ uint{op_bits}_t _v = {cur}; unsigned _b = (unsigned)({bit_expr});",
                        f"  if ((_v >> _b) & 1U) ctx->rflags |= BBIOS_RFLAG_CF; else ctx->rflags &= ~BBIOS_RFLAG_CF; {mut} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mode, True, lines)
                else:
                    if opcode == 0xBA:
                        b_idx = imm_b & 7
                        byte_off = (imm_b >> 3) & 0x1F
                        addr_e = f"({op.addr_expr} + {byte_off}ULL)"
                        mut = {
                            "bt": "",
                            "bts": f"bb_mem_write8(_a, (uint8_t)(_v | (1U << {b_idx}U)));",
                            "btr": f"bb_mem_write8(_a, (uint8_t)(_v & ~(1U << {b_idx}U)));",
                            "btc": f"bb_mem_write8(_a, (uint8_t)(_v ^ (1U << {b_idx}U)));",
                        }[mode]
                        lines = [
                            f"{{ uint64_t _a = {addr_e}; uint8_t _v = bb_mem_read8(_a);",
                            f"  if ((_v >> {b_idx}U) & 1U) ctx->rflags |= BBIOS_RFLAG_CF; else ctx->rflags &= ~BBIOS_RFLAG_CF; {mut} }}",
                        ]
                    else:
                        s_idx = f"(int64_t)(int{op_bits}_t){_read_gpr_expr(op.reg, op_bits, has_rex)}"
                        mut = {
                            "bt": "",
                            "bts": "bb_mem_write8(_a, (uint8_t)(_v | (1U << _b)));",
                            "btr": "bb_mem_write8(_a, (uint8_t)(_v & ~(1U << _b)));",
                            "btc": "bb_mem_write8(_a, (uint8_t)(_v ^ (1U << _b)));",
                        }[mode]
                        lines = [
                            f"{{ int64_t _i = {s_idx}; uint64_t _a = {op.addr_expr} + (uint64_t)(_i >> 3); unsigned _b = (unsigned)(_i & 7);",
                            f"  uint8_t _v = bb_mem_read8(_a);",
                            f"  if ((_v >> _b) & 1U) ctx->rflags |= BBIOS_RFLAG_CF; else ctx->rflags &= ~BBIOS_RFLAG_CF; {mut} }}",
                        ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mode, True, lines)

            # BSF / TZCNT (0F BC), BSR / LZCNT (0F BD), POPCNT (F3 0F B8)
            if opcode in (0xBC, 0xBD, 0xB8) and not is_vex:
                if opcode == 0xB8 and not rep_f3:
                    pass
                else:
                    raw_m = _decode_modrm_and_addr(
                        code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                    )
                    p = raw_m[6]
                    sz = p - start
                    op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                    src = f"(uint64_t){_read_rm_expr(op, op_bits, has_rex)}"
                    if opcode == 0xB8:
                        expr = f"bb_popcnt64(ctx, {src})"
                        mnem = "popcnt"
                    elif opcode == 0xBC:
                        expr = (
                            f"bb_tzcnt_op(ctx, {src}, {op_bits}U)"
                            if rep_f3
                            else f"bb_bsf_op(ctx, {src}, (uint64_t){_read_gpr_expr(op.reg, op_bits, has_rex)}, {op_bits}U)"
                        )
                        mnem = "tzcnt" if rep_f3 else "bsf"
                    else:
                        expr = (
                            f"bb_lzcnt_op(ctx, {src}, {op_bits}U)"
                            if rep_f3
                            else f"bb_bsr_op(ctx, {src}, (uint64_t){_read_gpr_expr(op.reg, op_bits, has_rex)}, {op_bits}U)"
                        )
                        mnem = "lzcnt" if rep_f3 else "bsr"
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), mnem, True,
                        [_write_gpr_stmt(op.reg, op_bits, has_rex, expr)]
                    )

            # SHLD (0F A4 imm8, 0F A5 CL) & SHRD (0F AC imm8, 0F AD CL)
            if opcode in (0xA4, 0xA5, 0xAC, 0xAD) and not is_vex and op_bits in (32, 64):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode in (0xA4, 0xAC):
                    cnt_e = f"{code[p]}U"
                    p += 1
                else:
                    cnt_e = "((uint8_t)ctx->rcx)"
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                mask = 63 if op_bits == 64 else 31
                fill = _read_gpr_expr(op.reg, op_bits, has_rex)
                is_left = opcode in (0xA4, 0xA5)
                shift_expr = (
                    f"((_d << _c) | (_s >> ({op_bits}U - _c)))"
                    if is_left
                    else f"((_d >> _c) | (_s << ({op_bits}U - _c)))"
                )
                if op.is_mem:
                    lines = [
                        f"{{ unsigned _c = ({cnt_e}) & {mask}U; if (_c != 0U) {{ uint64_t _a = {op.addr_expr};",
                        f"  uint{op_bits}_t _d = bb_mem_read{op_bits}(_a), _s = {fill}, _r = (uint{op_bits}_t){shift_expr};",
                        f"  bb_mem_write{op_bits}(_a, _r); bb_flags_logic{op_bits}(ctx, _r); }} }}",
                    ]
                else:
                    lines = [
                        f"{{ unsigned _c = ({cnt_e}) & {mask}U; if (_c != 0U) {{",
                        f"  uint{op_bits}_t _d = {_read_gpr_expr(op.rm, op_bits, has_rex)}, _s = {fill}, _r = (uint{op_bits}_t){shift_expr};",
                        f"  {_write_gpr_stmt(op.rm, op_bits, has_rex, '_r')} bb_flags_logic{op_bits}(ctx, _r); }} }}",
                    ]
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "shld" if is_left else "shrd", True, lines
                )

            # -----------------------------------------------------------------
            # SSE & VEX (Jaguar AVX1 128-bit & 256-bit) Scalar & Packed SIMD
            # -----------------------------------------------------------------
            def _vex_zero_upper(reg_idx: int) -> str:
                return f" ctx->ymm[{reg_idx}].u64[2] = 0ULL; ctx->ymm[{reg_idx}].u64[3] = 0ULL;" if (is_vex and vex_l == 0) else ""

            def _vec_rhs_expr(op_arg: ModRmOperand) -> str:
                if not op_arg.is_mem:
                    return f"ctx->ymm[{op_arg.rm}]"
                return f"bb_vec_load256({op_arg.addr_expr})" if vex_l == 1 else f"bb_vec_load128({op_arg.addr_expr})"

            def _commit_vec_dst(dst_idx: int) -> str:
                if vex_l == 1:
                    return f"ctx->ymm[{dst_idx}] = _d;"
                if is_vex:
                    return f"_d.u64[2] = 0ULL; _d.u64[3] = 0ULL; ctx->ymm[{dst_idx}] = _d;"
                return f"ctx->ymm[{dst_idx}].u64[0] = _d.u64[0]; ctx->ymm[{dst_idx}].u64[1] = _d.u64[1];"

            # MOVSS / MOVSD / MOVUPS / MOVUPD / MOVAPS / MOVAPD (0x10, 0x11, 0x28, 0x29)
            if opcode in (0x10, 0x11, 0x28, 0x29):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)

                # Scalar float (F3 0F 10 / 11)
                if rep_f3 and opcode in (0x10, 0x11) and vex_l == 0:
                    if opcode == 0x10:
                        if op.is_mem:
                            lines = [
                                f"{{ uint32_t _u = bb_mem_read32({op.addr_expr});",
                                f"  ctx->ymm[{op.reg}].u32[0] = _u; ctx->ymm[{op.reg}].u32[1] = 0U; ctx->ymm[{op.reg}].u64[1] = 0ULL;{_vex_zero_upper(op.reg)} }}",
                            ]
                        elif is_vex:
                            lines = [
                                f"{{ uint32_t _u = ctx->ymm[{op.rm}].u32[0];",
                                f"  ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{vex_vvvv}].u64[0]; ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{vex_vvvv}].u64[1];",
                                f"  ctx->ymm[{op.reg}].u32[0] = _u;{_vex_zero_upper(op.reg)} }}",
                            ]
                        else:
                            lines = [f"ctx->ymm[{op.reg}].u32[0] = ctx->ymm[{op.rm}].u32[0];"]
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovss" if is_vex else "movss", True, lines)
                    else:
                        if op.is_mem:
                            lines = [f"bb_mem_write32({op.addr_expr}, ctx->ymm[{op.reg}].u32[0]);"]
                        elif is_vex:
                            lines = [
                                f"{{ uint32_t _u = ctx->ymm[{op.reg}].u32[0];",
                                f"  ctx->ymm[{op.rm}].u64[0] = ctx->ymm[{vex_vvvv}].u64[0]; ctx->ymm[{op.rm}].u64[1] = ctx->ymm[{vex_vvvv}].u64[1];",
                                f"  ctx->ymm[{op.rm}].u32[0] = _u;{_vex_zero_upper(op.rm)} }}",
                            ]
                        else:
                            lines = [f"ctx->ymm[{op.rm}].u32[0] = ctx->ymm[{op.reg}].u32[0];"]
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovss" if is_vex else "movss", True, lines)

                # Scalar double (F2 0F 10 / 11)
                if rep_f2 and opcode in (0x10, 0x11) and vex_l == 0:
                    if opcode == 0x10:
                        if op.is_mem:
                            lines = [
                                f"{{ uint64_t _u = bb_mem_read64({op.addr_expr});",
                                f"  ctx->ymm[{op.reg}].u64[0] = _u; ctx->ymm[{op.reg}].u64[1] = 0ULL;{_vex_zero_upper(op.reg)} }}",
                            ]
                        elif is_vex:
                            lines = [
                                f"{{ uint64_t _u = ctx->ymm[{op.rm}].u64[0], _hi = ctx->ymm[{vex_vvvv}].u64[1];",
                                f"  ctx->ymm[{op.reg}].u64[0] = _u; ctx->ymm[{op.reg}].u64[1] = _hi;{_vex_zero_upper(op.reg)} }}",
                            ]
                        else:
                            lines = [f"ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{op.rm}].u64[0];"]
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovsd" if is_vex else "movsd", True, lines)
                    else:
                        if op.is_mem:
                            lines = [f"bb_mem_write64({op.addr_expr}, ctx->ymm[{op.reg}].u64[0]);"]
                        elif is_vex:
                            lines = [
                                f"{{ uint64_t _u = ctx->ymm[{op.reg}].u64[0], _hi = ctx->ymm[{vex_vvvv}].u64[1];",
                                f"  ctx->ymm[{op.rm}].u64[0] = _u; ctx->ymm[{op.rm}].u64[1] = _hi;{_vex_zero_upper(op.rm)} }}",
                            ]
                        else:
                            lines = [f"ctx->ymm[{op.rm}].u64[0] = ctx->ymm[{op.reg}].u64[0];"]
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovsd" if is_vex else "movsd", True, lines)

                # Packed 128-bit & 256-bit MOVUPS/MOVAPS/MOVUPD/MOVAPD
                if not rep_f2 and not rep_f3:
                    if opcode in (0x10, 0x28):
                        lines = [f"{{ bbios_vec256_t _d = {_vec_rhs_expr(op)}; {_commit_vec_dst(op.reg)} }}"]
                    else:
                        if op.is_mem:
                            st_fn = "bb_vec_store256" if vex_l == 1 else "bb_vec_store128"
                            lines = [f"{st_fn}({op.addr_expr}, &ctx->ymm[{op.reg}]);"]
                        else:
                            lines = [f"{{ bbios_vec256_t _d = ctx->ymm[{op.reg}]; {_commit_vec_dst(op.rm)} }}"]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovups" if is_vex else "movups", True, lines)

            # MOVLPS / MOVHLPS / MOVDDUP / MOVSLDUP (0F 12, 13) & MOVHPS / MOVLHPS / MOVSHDUP (0F 16, 17)
            if opcode in (0x12, 0x13, 0x16, 0x17):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs = vex_vvvv if is_vex else op.reg
                if opcode == 0x13 and op.is_mem and not rep_f2 and not rep_f3 and vex_l == 0:
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "movlps_st", True,
                        [f"bb_mem_write64({op.addr_expr}, ctx->ymm[{op.reg}].u64[0]);"]
                    )
                if opcode == 0x17 and op.is_mem and not rep_f2 and not rep_f3 and vex_l == 0:
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "movhps_st", True,
                        [f"bb_mem_write64({op.addr_expr}, ctx->ymm[{op.reg}].u64[1]);"]
                    )
                if opcode == 0x12 and rep_f2:  # MOVDDUP
                    if vex_l == 0:
                        s_lo = f"bb_mem_read64({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u64[0]"
                        lines = [f"{{ uint64_t _q = {s_lo}; bbios_vec256_t _d; _d.u64[0] = _q; _d.u64[1] = _q; {_commit_vec_dst(op.reg)} }}"]
                    else:
                        lines = [
                            f"{{ bbios_vec256_t _s = {_vec_rhs_expr(op)}, _d;",
                            f"  _d.u64[0] = _s.u64[0]; _d.u64[1] = _s.u64[0]; _d.u64[2] = _s.u64[2]; _d.u64[3] = _s.u64[2]; {_commit_vec_dst(op.reg)} }}",
                        ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovddup", True, lines)
                if opcode in (0x12, 0x16) and rep_f3:  # MOVSLDUP (12) / MOVSHDUP (16)
                    lanes = 8 if vex_l == 1 else 4
                    odd = 1 if opcode == 0x16 else 0
                    assigns = " ".join(f"_d.u32[{i}] = _s.u32[{(i & ~1) | odd}];" for i in range(lanes))
                    lines = [f"{{ bbios_vec256_t _s = {_vec_rhs_expr(op)}, _d = {{0}}; {assigns} {_commit_vec_dst(op.reg)} }}"]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovshdup" if odd else "vmovsldup", True, lines)
                if opcode == 0x12 and not rep_f2 and not rep_f3 and vex_l == 0:
                    q_expr = f"bb_mem_read64({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u64[1]"
                    lines = [
                        f"{{ bbios_vec256_t _d = ctx->ymm[{lhs}]; _d.u64[0] = {q_expr}; {_commit_vec_dst(op.reg)} }}"
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "movhlps" if not op.is_mem else "movlps", True, lines)
                if opcode == 0x16 and not rep_f2 and not rep_f3 and vex_l == 0:
                    q_expr = f"bb_mem_read64({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u64[0]"
                    lines = [
                        f"{{ bbios_vec256_t _d = ctx->ymm[{lhs}]; _d.u64[1] = {q_expr}; {_commit_vec_dst(op.reg)} }}"
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "movlhps" if not op.is_mem else "movhps", True, lines)

            # UNPCKLPS/PD (0F 14) & UNPCKHPS/PD (0F 15)
            if opcode in (0x14, 0x15) and not rep_f2 and not rep_f3:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs = vex_vvvv if is_vex else op.reg
                blocks = 2 if vex_l == 1 else 1
                stmts: List[str] = []
                for blk in range(blocks):
                    if op_size_66:  # 64-bit lanes per 128-bit lane
                        off = blk * 2 + (1 if opcode == 0x15 else 0)
                        stmts.append(f"_d.u64[{blk * 2}] = _a.u64[{off}]; _d.u64[{blk * 2 + 1}] = _b.u64[{off}];")
                    else:  # 32-bit lanes per 128-bit lane
                        base_i = blk * 4 + (2 if opcode == 0x15 else 0)
                        out_i = blk * 4
                        stmts.append(
                            f"_d.u32[{out_i}] = _a.u32[{base_i}]; _d.u32[{out_i + 1}] = _b.u32[{base_i}]; "
                            f"_d.u32[{out_i + 2}] = _a.u32[{base_i + 1}]; _d.u32[{out_i + 3}] = _b.u32[{base_i + 1}];"
                        )
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  {' '.join(stmts)} {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vunpckhps" if opcode == 0x15 else "vunpcklps", True, lines)

            # MOVDQA / MOVDQU / LDDQU (66/F3 0F 6F load, F2 0F F0 lddqu, 66/F3 0F 7F store)
            if (opcode in (0x6F, 0x7F) and (op_size_66 or rep_f3)) or (opcode == 0xF0 and rep_f2):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if opcode in (0x6F, 0xF0):
                    lines = [f"{{ bbios_vec256_t _d = {_vec_rhs_expr(op)}; {_commit_vec_dst(op.reg)} }}"]
                else:
                    if op.is_mem:
                        st_fn = "bb_vec_store256" if vex_l == 1 else "bb_vec_store128"
                        lines = [f"{st_fn}({op.addr_expr}, &ctx->ymm[{op.reg}]);"]
                    else:
                        lines = [f"{{ bbios_vec256_t _d = ctx->ymm[{op.reg}]; {_commit_vec_dst(op.rm)} }}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovdqu" if is_vex else "movdqu", True, lines)

            # MOVD / MOVQ GPR <-> XMM (66 0F 6E, 66 0F 7E, F3 0F 7E, 66 0F D6)
            if opcode == 0x6E and op_size_66 and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if rex_w:
                    src = _read_rm_expr(op, 64, True)
                    lines = [f"ctx->ymm[{op.reg}].u64[0] = {src}; ctx->ymm[{op.reg}].u64[1] = 0ULL;{_vex_zero_upper(op.reg)}"]
                else:
                    src = _read_rm_expr(op, 32, has_rex)
                    lines = [f"ctx->ymm[{op.reg}].u64[0] = (uint64_t){src}; ctx->ymm[{op.reg}].u64[1] = 0ULL;{_vex_zero_upper(op.reg)}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "movq_xmm" if rex_w else "movd_xmm", True, lines)

            if opcode == 0x7E and rep_f3 and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                src64 = f"bb_mem_read64({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u64[0]"
                lines = [f"ctx->ymm[{op.reg}].u64[0] = {src64}; ctx->ymm[{op.reg}].u64[1] = 0ULL;{_vex_zero_upper(op.reg)}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovq" if is_vex else "movq", True, lines)

            if opcode == 0xD6 and op_size_66 and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if op.is_mem:
                    lines = [f"bb_mem_write64({op.addr_expr}, ctx->ymm[{op.reg}].u64[0]);"]
                else:
                    lines = [f"ctx->ymm[{op.rm}].u64[0] = ctx->ymm[{op.reg}].u64[0]; ctx->ymm[{op.rm}].u64[1] = 0ULL;{_vex_zero_upper(op.rm)}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovq" if is_vex else "movq", True, lines)

            if opcode == 0x7E and op_size_66 and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                bits = 64 if rex_w else 32
                val = f"ctx->ymm[{op.reg}].u64[0]" if rex_w else f"ctx->ymm[{op.reg}].u32[0]"
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "movq_gpr" if rex_w else "movd_gpr", True,
                    [_write_rm_stmt(op, bits, True if rex_w else has_rex, val)]
                )

            # Bitwise 128-bit & 256-bit vector AND/ANDN/OR/XOR: 0F 54..57 & 66 0F DB(PAND)/DF(PANDN)/EB(POR)/EF(PXOR)
            if (
                (opcode in (0x54, 0x55, 0x56, 0x57) and not rep_f2 and not rep_f3)
                or (opcode in (0xDB, 0xDF, 0xEB, 0xEF) and op_size_66)
            ):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs = vex_vvvv if is_vex else op.reg
                qwords = 4 if vex_l == 1 else 2
                if opcode in (0x55, 0xDF):  # ANDN: (~lhs) & rhs
                    expr_fn = lambda k: f"(~_a.u64[{k}]) & _b.u64[{k}]"
                    mnem = "vandnps"
                elif opcode in (0x54, 0xDB):
                    expr_fn = lambda k: f"_a.u64[{k}] & _b.u64[{k}]"
                    mnem = "vandps"
                elif opcode in (0x56, 0xEB):
                    expr_fn = lambda k: f"_a.u64[{k}] | _b.u64[{k}]"
                    mnem = "vorps"
                else:
                    expr_fn = lambda k: f"_a.u64[{k}] ^ _b.u64[{k}]"
                    mnem = "vxorps"
                body = " ".join(f"_d.u64[{k}] = {expr_fn(k)};" for k in range(qwords))
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  {body} {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # Scalar & Packed IEEE-754 Floating-Point Arithmetic:
            # SQRT(51), RSQRT(52), RCP(53), ADD(58), MUL(59), SUB(5C), MIN(5D), DIV(5E), MAX(5F)
            if opcode in (0x51, 0x52, 0x53, 0x58, 0x59, 0x5C, 0x5D, 0x5E, 0x5F):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg

                # Scalar SS / SD
                if (rep_f3 or rep_f2) and vex_l == 0 and not (rep_f2 and opcode in (0x52, 0x53)):
                    is_f64 = rep_f2
                    ctype = "double" if is_f64 else "float"
                    field_arr = "f64" if is_f64 else "f32"
                    read_mem = f"bb_mem_read_{ctype}({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].{field_arr}[0]"

                    if opcode in (0x51, 0x52, 0x53):
                        if opcode == 0x51:
                            u_expr = f"{'bb_sqrt_f64' if is_f64 else 'bb_sqrt_f32'}(_b)"
                            mnem = "sqrt" + ("sd" if is_f64 else "ss")
                        elif opcode == 0x52:
                            u_expr = "(1.0f / bb_sqrt_f32(_b))"
                            mnem = "rsqrtss"
                        else:
                            u_expr = "(1.0f / _b)"
                            mnem = "rcpss"
                        if is_vex:
                            lines = [
                                f"{{ {ctype} _b = {read_mem}, _r = {u_expr};",
                                f"  ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{lhs_idx}].u64[0]; ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];",
                                f"  ctx->ymm[{op.reg}].{field_arr}[0] = _r;{_vex_zero_upper(op.reg)} }}",
                            ]
                        else:
                            lines = [f"{{ {ctype} _b = {read_mem}; ctx->ymm[{op.reg}].{field_arr}[0] = {u_expr}; }}"]
                        return DecodedInstruction(
                            inst_rva, sz, bytes(code[start:p]).hex(), ("v" + mnem) if is_vex else mnem, True, lines
                        )

                    op_expr = {
                        0x58: "(_a + _b)",
                        0x59: "(_a * _b)",
                        0x5C: "(_a - _b)",
                        0x5D: "((_a < _b) ? _a : _b)",
                        0x5E: "(_a / _b)",
                        0x5F: "((_a > _b) ? _a : _b)",
                    }[opcode]
                    mnem = {0x58: "add", 0x59: "mul", 0x5C: "sub", 0x5D: "min", 0x5E: "div", 0x5F: "max"}[opcode] + (
                        "sd" if is_f64 else "ss"
                    )
                    if is_vex:
                        lines = [
                            f"{{ {ctype} _a = ctx->ymm[{lhs_idx}].{field_arr}[0], _b = {read_mem}, _r = {op_expr};",
                            f"  ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{lhs_idx}].u64[0]; ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];",
                            f"  ctx->ymm[{op.reg}].{field_arr}[0] = _r;{_vex_zero_upper(op.reg)} }}",
                        ]
                    else:
                        lines = [
                            f"{{ {ctype} _a = ctx->ymm[{lhs_idx}].{field_arr}[0], _b = {read_mem};",
                            f"  ctx->ymm[{op.reg}].{field_arr}[0] = {op_expr}; }}",
                        ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), ("v" + mnem) if is_vex else mnem, True, lines)

                # Packed PS / PD (128-bit & 256-bit)
                if not rep_f3 and not rep_f2 and not (op_size_66 and opcode in (0x52, 0x53)):
                    is_f64 = op_size_66
                    arr = "f64" if is_f64 else "f32"
                    lanes = (4 if vex_l == 1 else 2) if is_f64 else (8 if vex_l == 1 else 4)
                    if opcode in (0x51, 0x52, 0x53):
                        if opcode == 0x51:
                            l_expr = f"{'bb_sqrt_f64' if is_f64 else 'bb_sqrt_f32'}(_b.{arr}[_i])"
                            mnem = "vsqrtpd" if is_f64 else "vsqrtps"
                        elif opcode == 0x52:
                            l_expr = "(1.0f / bb_sqrt_f32(_b.f32[_i]))"
                            mnem = "vrsqrtps"
                        else:
                            l_expr = "(1.0f / _b.f32[_i])"
                            mnem = "vrcpps"
                        lines = [
                            f"{{ bbios_vec256_t _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                            f"  for (int _i = 0; _i < {lanes}; ++_i) {{ _d.{arr}[_i] = {l_expr}; }}",
                            f"  {_commit_vec_dst(op.reg)} }}",
                        ]
                        return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

                    bin_expr = {
                        0x58: f"(_a.{arr}[_i] + _b.{arr}[_i])",
                        0x59: f"(_a.{arr}[_i] * _b.{arr}[_i])",
                        0x5C: f"(_a.{arr}[_i] - _b.{arr}[_i])",
                        0x5D: f"((_a.{arr}[_i] < _b.{arr}[_i]) ? _a.{arr}[_i] : _b.{arr}[_i])",
                        0x5E: f"(_a.{arr}[_i] / _b.{arr}[_i])",
                        0x5F: f"((_a.{arr}[_i] > _b.{arr}[_i]) ? _a.{arr}[_i] : _b.{arr}[_i])",
                    }[opcode]
                    mnem = "v" + {0x58: "add", 0x59: "mul", 0x5C: "sub", 0x5D: "min", 0x5E: "div", 0x5F: "max"}[opcode] + (
                        "pd" if is_f64 else "ps"
                    )
                    lines = [
                        f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                        f"  for (int _i = 0; _i < {lanes}; ++_i) {{ _d.{arr}[_i] = {bin_expr}; }}",
                        f"  {_commit_vec_dst(op.reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # Horizontal ADD/SUB: HADDPS/PD (0F 7C), HSUBPS/PD (0F 7D)
            if opcode in (0x7C, 0x7D) and (op_size_66 or rep_f2):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg
                sym_op = "+" if opcode == 0x7C else "-"
                blocks = 2 if vex_l == 1 else 1
                stmts = []
                for blk in range(blocks):
                    if op_size_66:  # HADDPD / HSUBPD
                        b2 = blk * 2
                        stmts.append(
                            f"_d.f64[{b2}] = _a.f64[{b2}] {sym_op} _a.f64[{b2 + 1}]; "
                            f"_d.f64[{b2 + 1}] = _b.f64[{b2}] {sym_op} _b.f64[{b2 + 1}];"
                        )
                    else:  # HADDPS / HSUBPS (`F2 0F 7C / 7D`!)
                        b4 = blk * 4
                        stmts.append(
                            f"_d.f32[{b4}] = _a.f32[{b4}] {sym_op} _a.f32[{b4 + 1}]; "
                            f"_d.f32[{b4 + 1}] = _a.f32[{b4 + 2}] {sym_op} _a.f32[{b4 + 3}]; "
                            f"_d.f32[{b4 + 2}] = _b.f32[{b4}] {sym_op} _b.f32[{b4 + 1}]; "
                            f"_d.f32[{b4 + 3}] = _b.f32[{b4 + 2}] {sym_op} _b.f32[{b4 + 3}];"
                        )
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  {' '.join(stmts)} {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vhaddps", True, lines)

            # VCMPPS / VCMPPD / VCMPSS / VCMPSD (0F C2 imm8)
            if opcode == 0xC2:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                pred = code[p]
                p += 1
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg

                if rep_f3 and vex_l == 0:  # CMPSS
                    rhs = f"bb_mem_read_float({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f32[0]"
                    lines = [
                        f"{{ uint32_t _m = bb_vcmp_f32(ctx->ymm[{lhs_idx}].f32[0], {rhs}, 0x{pred:x}U);",
                        *(
                            [f"  ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{lhs_idx}].u64[0]; ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];"]
                            if is_vex
                            else []
                        ),
                        f"  ctx->ymm[{op.reg}].u32[0] = _m;{_vex_zero_upper(op.reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vcmpss", True, lines)
                if rep_f2 and vex_l == 0:  # CMPSD
                    rhs = f"bb_mem_read_double({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f64[0]"
                    lines = [
                        f"{{ uint64_t _m = bb_vcmp_f64(ctx->ymm[{lhs_idx}].f64[0], {rhs}, 0x{pred:x}U);",
                        *([f"  ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];"] if is_vex else []),
                        f"  ctx->ymm[{op.reg}].u64[0] = _m;{_vex_zero_upper(op.reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vcmpsd", True, lines)
                if not rep_f2 and not rep_f3:  # CMPPS / CMPPD
                    if op_size_66:
                        lanes = 4 if vex_l == 1 else 2
                        lines = [
                            f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                            f"  for (int _i = 0; _i < {lanes}; ++_i) {{ _d.u64[_i] = bb_vcmp_f64(_a.f64[_i], _b.f64[_i], 0x{pred:x}U); }}",
                            f"  {_commit_vec_dst(op.reg)} }}",
                        ]
                    else:
                        lanes = 8 if vex_l == 1 else 4
                        lines = [
                            f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                            f"  for (int _i = 0; _i < {lanes}; ++_i) {{ _d.u32[_i] = bb_vcmp_f32(_a.f32[_i], _b.f32[_i], 0x{pred:x}U); }}",
                            f"  {_commit_vec_dst(op.reg)} }}",
                        ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vcmppd" if op_size_66 else "vcmpps", True, lines)

            # SHUFPS / SHUFPD (0F C6 imm8)
            if opcode == 0xC6 and not rep_f2 and not rep_f3:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                imm8 = code[p]
                p += 1
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg
                blocks = 2 if vex_l == 1 else 1
                stmts = []
                for blk in range(blocks):
                    if op_size_66:  # SHUFPD
                        b2 = blk * 2
                        s0 = b2 + ((imm8 >> (blk * 2)) & 1)
                        s1 = b2 + ((imm8 >> (blk * 2 + 1)) & 1)
                        stmts.append(f"_d.u64[{b2}] = _a.u64[{s0}]; _d.u64[{b2 + 1}] = _b.u64[{s1}];")
                    else:  # SHUFPS
                        b4 = blk * 4
                        stmts.append(
                            f"_d.u32[{b4}] = _a.u32[{b4 + (imm8 & 3)}]; "
                            f"_d.u32[{b4 + 1}] = _a.u32[{b4 + ((imm8 >> 2) & 3)}]; "
                            f"_d.u32[{b4 + 2}] = _b.u32[{b4 + ((imm8 >> 4) & 3)}]; "
                            f"_d.u32[{b4 + 3}] = _b.u32[{b4 + ((imm8 >> 6) & 3)}];"
                        )
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  {' '.join(stmts)} {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vshufpd" if op_size_66 else "vshufps", True, lines)

            # PSHUFD (66 0F 70), PSHUFHW (F3 0F 70), PSHUFLW (F2 0F 70)
            if opcode == 0x70 and (op_size_66 or rep_f2 or rep_f3):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                imm8 = code[p]
                p += 1
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                blocks = 2 if vex_l == 1 else 1
                stmts = []
                for blk in range(blocks):
                    if op_size_66:  # PSHUFD
                        b4 = blk * 4
                        for k in range(4):
                            stmts.append(f"_d.u32[{b4 + k}] = _s.u32[{b4 + ((imm8 >> (k * 2)) & 3)}];")
                    elif rep_f2:  # PSHUFLW
                        b8 = blk * 8
                        for k in range(4):
                            stmts.append(f"_d.u16[{b8 + k}] = _s.u16[{b8 + ((imm8 >> (k * 2)) & 3)}];")
                        stmts.append(f"_d.u64[{blk * 2 + 1}] = _s.u64[{blk * 2 + 1}];")
                    else:  # PSHUFHW
                        b8 = blk * 8
                        stmts.append(f"_d.u64[{blk * 2}] = _s.u64[{blk * 2}];")
                        for k in range(4):
                            stmts.append(f"_d.u16[{b8 + 4 + k}] = _s.u16[{b8 + 4 + ((imm8 >> (k * 2)) & 3)}];")
                lines = [f"{{ bbios_vec256_t _s = {_vec_rhs_expr(op)}, _d = {{0}}; {' '.join(stmts)} {_commit_vec_dst(op.reg)} }}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpshufd", True, lines)

            # MOVMSKPS / MOVMSKPD (0F 50) & PMOVMSKB (66 0F D7)
            if (opcode == 0x50 and not rep_f2 and not rep_f3 and not is_vex or (opcode == 0x50 and not rep_f2 and not rep_f3)) or (
                opcode == 0xD7 and op_size_66
            ):
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if op.is_mem:
                    return _make_fallback(p, "movmsk_mem")
                if opcode == 0xD7:
                    cnt = 32 if vex_l == 1 else 16
                    lines = [
                        f"{{ uint32_t _m = 0U; for (int _i = 0; _i < {cnt}; ++_i) {{ if (ctx->ymm[{op.rm}].u8[_i] & 0x80U) _m |= (1U << _i); }}",
                        f"  {_write_gpr_stmt(op.reg, 32, True, '_m')} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "pmovmskb", True, lines)
                if op_size_66:
                    cnt = 4 if vex_l == 1 else 2
                    lines = [
                        f"{{ uint32_t _m = 0U; for (int _i = 0; _i < {cnt}; ++_i) {{ if (ctx->ymm[{op.rm}].u64[_i] >> 63) _m |= (1U << _i); }}",
                        f"  {_write_gpr_stmt(op.reg, 32, True, '_m')} }}",
                    ]
                else:
                    cnt = 8 if vex_l == 1 else 4
                    lines = [
                        f"{{ uint32_t _m = 0U; for (int _i = 0; _i < {cnt}; ++_i) {{ if (ctx->ymm[{op.rm}].u32[_i] >> 31) _m |= (1U << _i); }}",
                        f"  {_write_gpr_stmt(op.reg, 32, True, '_m')} }}",
                    ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vmovmskps", True, lines)

            # Integer unpacks: PUNPCKLBW(60), WD(61), DQ(62), QDQ(6C) & PUNPCKHBW(68), WD(69), DQ(6A), QDQ(6D)
            if opcode in (0x60, 0x61, 0x62, 0x68, 0x69, 0x6A, 0x6C, 0x6D) and op_size_66:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg
                is_hi = opcode in (0x68, 0x69, 0x6A, 0x6D)
                elem_info = {
                    0x60: ("u8", 8), 0x68: ("u8", 8),
                    0x61: ("u16", 4), 0x69: ("u16", 4),
                    0x62: ("u32", 2), 0x6A: ("u32", 2),
                    0x6C: ("u64", 1), 0x6D: ("u64", 1),
                }[opcode]
                arr, half_cnt = elem_info
                blocks = 2 if vex_l == 1 else 1
                stmts = []
                for blk in range(blocks):
                    blk_base = blk * half_cnt * 2
                    src_off = blk_base + (half_cnt if is_hi else 0)
                    stmts.append(
                        f"for (int _i = 0; _i < {half_cnt}; ++_i) {{ "
                        f"_d.{arr}[{blk_base} + _i * 2] = _a.{arr}[{src_off} + _i]; "
                        f"_d.{arr}[{blk_base} + _i * 2 + 1] = _b.{arr}[{src_off} + _i]; }}"
                    )
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  {' '.join(stmts)} {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpunpck", True, lines)

            # Integer SIMD Add / Sub / Compare:
            # PADDB/W/D/Q (FC, FD, FE, D4), PSUBB/W/D/Q (F8, F9, FA, FB), PCMPEQB/W/D (74, 75, 76), PCMPGTB/W/D (64, 65, 66)
            if opcode in (0xFC, 0xFD, 0xFE, 0xD4, 0xF8, 0xF9, 0xFA, 0xFB, 0x74, 0x75, 0x76, 0x64, 0x65, 0x66) and op_size_66:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg
                scale = 2 if vex_l == 1 else 1
                spec = {
                    0xFC: ("u8", 16, "+", None, "paddb"),
                    0xFD: ("u16", 8, "+", None, "paddw"),
                    0xFE: ("u32", 4, "+", None, "paddd"),
                    0xD4: ("u64", 2, "+", None, "paddq"),
                    0xF8: ("u8", 16, "-", None, "psubb"),
                    0xF9: ("u16", 8, "-", None, "psubw"),
                    0xFA: ("u32", 4, "-", None, "psubd"),
                    0xFB: ("u64", 2, "-", None, "psubq"),
                    0x74: ("u8", 16, "==", "0xFFU", "pcmpeqb"),
                    0x75: ("u16", 8, "==", "0xFFFFU", "pcmpeqw"),
                    0x76: ("u32", 4, "==", "0xFFFFFFFFU", "pcmpeqd"),
                    0x64: ("u8", 16, ">s8", "0xFFU", "pcmpgtb"),
                    0x65: ("u16", 8, ">s16", "0xFFFFU", "pcmpgtw"),
                    0x66: ("u32", 4, ">s32", "0xFFFFFFFFU", "pcmpgtd"),
                }[opcode]
                arr, base_cnt, kind, mask_lit, mnem = spec
                cnt = base_cnt * scale
                if kind in ("+", "-"):
                    l_expr = f"_a.{arr}[_i] {kind} _b.{arr}[_i]"
                elif kind == "==":
                    l_expr = f"(_a.{arr}[_i] == _b.{arr}[_i]) ? {mask_lit} : 0U"
                else:
                    s_type = {"s8": "int8_t", "s16": "int16_t", "s32": "int32_t"}[kind[1:]]
                    l_expr = f"((({s_type})_a.{arr}[_i]) > (({s_type})_b.{arr}[_i])) ? {mask_lit} : 0U"
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  for (int _i = 0; _i < {cnt}; ++_i) {{ _d.{arr}[_i] = {l_expr}; }}",
                    f"  {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # Immediate Vector Shifts: 66 0F 71 (16-bit), 72 (32-bit), 73 (64-bit & byte-shifts PSRLDQ/PSLLDQ)
            if opcode in (0x71, 0x72, 0x73) and op_size_66:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                imm8 = code[p]
                p += 1
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if op.is_mem:
                    return _make_fallback(p, "pshift_imm_mem")
                sub = op.reg & 7
                dst_reg = vex_vvvv if is_vex else op.rm
                src_reg = op.rm
                blocks = 2 if vex_l == 1 else 1

                if opcode == 0x73 and sub in (3, 7):  # PSRLDQ (/3) & PSLLDQ (/7) by `imm8` bytes per 128-bit lane!
                    shift_b = min(16, imm8)
                    stmts = []
                    for blk in range(blocks):
                        b16 = blk * 16
                        if shift_b == 16:
                            stmts.append(f"/* zeroed lane {blk} */")
                        elif sub == 3:  # right byte shift
                            stmts.append(f"for (int _i = 0; _i < {16 - shift_b}; ++_i) _d.u8[{b16} + _i] = _s.u8[{b16 + shift_b} + _i];")
                        else:  # left byte shift
                            stmts.append(f"for (int _i = 0; _i < {16 - shift_b}; ++_i) _d.u8[{b16 + shift_b} + _i] = _s.u8[{b16} + _i];")
                    lines = [f"{{ bbios_vec256_t _s = ctx->ymm[{src_reg}], _d = {{0}}; {' '.join(stmts)} {_commit_vec_dst(dst_reg)} }}"]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpsrldq" if sub == 3 else "vpslldq", True, lines)

                if sub in (2, 4, 6) and not (opcode == 0x73 and sub == 4):
                    ebits = {0x71: 16, 0x72: 32, 0x73: 64}[opcode]
                    arr = f"u{ebits}"
                    cnt = (32 if vex_l == 1 else 16) // (ebits // 8)
                    if sub == 2:  # SRL
                        l_e = "0U" if imm8 >= ebits else f"(_s.{arr}[_i] >> {imm8}U)"
                    elif sub == 6:  # SLL
                        l_e = "0U" if imm8 >= ebits else f"(_s.{arr}[_i] << {imm8}U)"
                    else:  # SRA (16 or 32)
                        clamped = min(ebits - 1, imm8)
                        l_e = f"(uint{ebits}_t)(((int{ebits}_t)_s.{arr}[_i]) >> {clamped}U)"
                    lines = [
                        f"{{ bbios_vec256_t _s = ctx->ymm[{src_reg}], _d = {{0}};",
                        f"  for (int _i = 0; _i < {cnt}; ++_i) {{ _d.{arr}[_i] = {l_e}; }}",
                        f"  {_commit_vec_dst(dst_reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpshift_imm", True, lines)

            # Register/Mem Count Vector Shifts: 66 0F D1..D3 (SRL), E1..E2 (SRA), F1..F3 (SLL)
            if opcode in (0xD1, 0xD2, 0xD3, 0xE1, 0xE2, 0xF1, 0xF2, 0xF3) and op_size_66:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg
                ebits = {1: 16, 2: 32, 3: 64}[opcode & 3]
                arr = f"u{ebits}"
                cnt_lanes = (32 if vex_l == 1 else 16) // (ebits // 8)
                cnt_q = f"bb_mem_read64({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u64[0]"
                if (opcode & 0xF0) == 0xD0:
                    op_body = f"(_c >= {ebits}ULL) ? 0U : (_a.{arr}[_i] >> _c)"
                elif (opcode & 0xF0) == 0xF0:
                    op_body = f"(_c >= {ebits}ULL) ? 0U : (_a.{arr}[_i] << _c)"
                else:
                    op_body = f"(uint{ebits}_t)(((int{ebits}_t)_a.{arr}[_i]) >> ((_c >= {ebits}ULL) ? {ebits - 1}ULL : _c))"
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _d = {{0}}; uint64_t _c = {cnt_q};",
                    f"  for (int _i = 0; _i < {cnt_lanes}; ++_i) {{ _d.{arr}[_i] = {op_body}; }}",
                    f"  {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpshift", True, lines)

            # UCOMISS / COMISS (0F 2E / 2F) & UCOMISD / COMISD (66 0F 2E / 2F)
            if opcode in (0x2E, 0x2F) and not rep_f2 and not rep_f3 and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if op_size_66:
                    rhs = f"bb_mem_read_double({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f64[0]"
                    lines = [f"bb_flags_ucomisd(ctx, ctx->ymm[{op.reg}].f64[0], {rhs});"]
                    mnem = "vucomisd" if is_vex else "ucomisd"
                else:
                    rhs = f"bb_mem_read_float({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f32[0]"
                    lines = [f"bb_flags_ucomiss(ctx, ctx->ymm[{op.reg}].f32[0], {rhs});"]
                    mnem = "vucomiss" if is_vex else "ucomiss"
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # Scalar & Packed Conversions:
            # CVTSI2SS/SD (F3/F2 0F 2A), CVTTSS2SI/CVTTSD2SI (F3/F2 0F 2C), CVTSS2SI/SD2SI (F3/F2 0F 2D)
            if opcode == 0x2A and (rep_f3 or rep_f2) and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                ibits = 64 if rex_w else 32
                isrc = f"(int{ibits}_t){_read_rm_expr(op, ibits, has_rex)}"
                ctype = "double" if rep_f2 else "float"
                arr = "f64" if rep_f2 else "f32"
                lhs_idx = vex_vvvv if is_vex else op.reg
                if is_vex:
                    lines = [
                        f"{{ {ctype} _r = ({ctype})({isrc});",
                        f"  ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{lhs_idx}].u64[0]; ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];",
                        f"  ctx->ymm[{op.reg}].{arr}[0] = _r;{_vex_zero_upper(op.reg)} }}",
                    ]
                else:
                    lines = [f"ctx->ymm[{op.reg}].{arr}[0] = ({ctype})({isrc});"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "cvtsi2ss", True, lines)

            if opcode in (0x2C, 0x2D) and (rep_f3 or rep_f2) and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                obits = 64 if rex_w else 32
                if rep_f2:
                    fsrc = f"bb_mem_read_double({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f64[0]"
                    if opcode == 0x2D:
                        fsrc = f"bb_round_f64({fsrc}, 0x4U, ctx->mxcsr)"
                    fn = f"bb_cvttsd2si{obits}({fsrc})"
                else:
                    fsrc = f"bb_mem_read_float({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f32[0]"
                    if opcode == 0x2D:
                        fsrc = f"bb_round_f32({fsrc}, 0x4U, ctx->mxcsr)"
                    fn = f"bb_cvttss2si{obits}({fsrc})"
                return DecodedInstruction(
                    inst_rva, sz, bytes(code[start:p]).hex(), "cvttss2si" if opcode == 0x2C else "cvtss2si", True,
                    [_write_gpr_stmt(op.reg, obits, True if rex_w else has_rex, fn)]
                )

            # 0F 5A: CVTSS2SD(F3), CVTSD2SS(F2), CVTPS2PD(none), CVTPD2PS(66)
            if opcode == 0x5A:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                lhs_idx = vex_vvvv if is_vex else op.reg
                if rep_f3 and vex_l == 0:  # CVTSS2SD
                    fsrc = f"bb_mem_read_float({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f32[0]"
                    lines = [
                        f"{{ double _r = (double)({fsrc});",
                        *([f"  ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];"] if is_vex else []),
                        f"  ctx->ymm[{op.reg}].f64[0] = _r;{_vex_zero_upper(op.reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "cvtss2sd", True, lines)
                if rep_f2 and vex_l == 0:  # CVTSD2SS
                    fsrc = f"bb_mem_read_double({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f64[0]"
                    lines = [
                        f"{{ float _r = (float)({fsrc});",
                        *(
                            [f"  ctx->ymm[{op.reg}].u64[0] = ctx->ymm[{lhs_idx}].u64[0]; ctx->ymm[{op.reg}].u64[1] = ctx->ymm[{lhs_idx}].u64[1];"]
                            if is_vex
                            else []
                        ),
                        f"  ctx->ymm[{op.reg}].f32[0] = _r;{_vex_zero_upper(op.reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "cvtsd2ss", True, lines)
                if not rep_f2 and not rep_f3 and not op_size_66:  # CVTPS2PD (2 or 4 floats -> 2 or 4 doubles)
                    cnt = 4 if vex_l == 1 else 2
                    if op.is_mem:
                        src_decl = f"bbios_vec256_t _s = {'bb_vec_load128' if vex_l == 1 else 'bb_vec_load128'}({op.addr_expr});" if vex_l == 1 else f"uint64_t _q = bb_mem_read64({op.addr_expr}); bbios_vec256_t _s = {{0}}; _s.u64[0] = _q;"
                    else:
                        src_decl = f"bbios_vec256_t _s = ctx->ymm[{op.rm}];"
                    lines = [
                        f"{{ {src_decl} bbios_vec256_t _d = {{0}};",
                        f"  for (int _i = 0; _i < {cnt}; ++_i) {{ _d.f64[_i] = (double)_s.f32[_i]; }}",
                        f"  {_commit_vec_dst(op.reg)} }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vcvtps2pd", True, lines)
                if op_size_66 and not rep_f2 and not rep_f3:  # CVTPD2PS (2 or 4 doubles -> low 128-bit floats)
                    cnt = 4 if vex_l == 1 else 2
                    lines = [
                        f"{{ bbios_vec256_t _s = {_vec_rhs_expr(op)}, _d = {{0}};",
                        f"  for (int _i = 0; _i < {cnt}; ++_i) {{ _d.f32[_i] = (float)_s.f64[_i]; }}",
                        f"  ctx->ymm[{op.reg}] = _d; }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vcvtpd2ps", True, lines)

            # 0F 5B: CVTDQ2PS(none), CVTPS2DQ(66), CVTTPS2DQ(F3)
            if opcode == 0x5B and not rep_f2:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                cnt = 8 if vex_l == 1 else 4
                if not op_size_66 and not rep_f3:  # CVTDQ2PS
                    conv = "_d.f32[_i] = (float)(int32_t)_s.u32[_i];"
                    mnem = "vcvtdq2ps"
                elif rep_f3:  # CVTTPS2DQ
                    conv = "_d.u32[_i] = bb_cvttss2si32(_s.f32[_i]);"
                    mnem = "vcvttps2dq"
                else:  # CVTPS2DQ
                    conv = "_d.u32[_i] = bb_cvtps2dq_i32(_s.f32[_i], ctx->mxcsr);"
                    mnem = "vcvtps2dq"
                lines = [
                    f"{{ bbios_vec256_t _s = {_vec_rhs_expr(op)}, _d = {{0}};",
                    f"  for (int _i = 0; _i < {cnt}; ++_i) {{ {conv} }}",
                    f"  {_commit_vec_dst(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), mnem, True, lines)

            # PEXTRW reg, xmm, imm8 (66 0F C5) & PINSRW xmm, r32/m16, imm8 (66 0F C4)
            if opcode in (0xC4, 0xC5) and op_size_66 and vex_l == 0:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                imm8 = code[p] & 7
                p += 1
                sz = p - start
                op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
                if opcode == 0xC5 and not op.is_mem:
                    return DecodedInstruction(
                        inst_rva, sz, bytes(code[start:p]).hex(), "pextrw", True,
                        [_write_gpr_stmt(op.reg, 32, True, f"(uint32_t)ctx->ymm[{op.rm}].u16[{imm8}]")]
                    )
                if opcode == 0xC4:
                    lhs_idx = vex_vvvv if is_vex else op.reg
                    w_expr = f"bb_mem_read16({op.addr_expr})" if op.is_mem else f"(uint16_t){_read_gpr_expr(op.rm, 32, has_rex)}"
                    lines = [
                        f"{{ bbios_vec256_t _d = ctx->ymm[{lhs_idx}]; _d.u16[{imm8}] = {w_expr}; {_commit_vec_dst(op.reg)} }}"
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "pinsrw", True, lines)

            # Exact length decoding for remaining Map 1 (0F / VEX1) opcodes
            if opcode not in _MAP1_NO_MODRM:
                raw_m = _decode_modrm_and_addr(
                    code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
                )
                p = raw_m[6]
                if opcode in _MAP1_IMM8:
                    p += 1
                elif opcode == 0x78 and (op_size_66 or rep_f2):
                    p += 2
            return _make_fallback(p, f"{'vex0f' if is_vex else '0f'}_{opcode:02x}")

        # =====================================================================
        # MAP 2 (0F 38): ALL HAVE MODRM + 0 IMMEDIATE BYTES
        # =====================================================================
        if map_select == 2:
            raw_m = _decode_modrm_and_addr(
                code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
            )
            p = raw_m[6]
            sz = p - start
            op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
            lhs_idx = vex_vvvv if is_vex else op.reg

            def _vec_rhs2() -> str:
                if not op.is_mem:
                    return f"ctx->ymm[{op.rm}]"
                return f"bb_vec_load256({op.addr_expr})" if vex_l == 1 else f"bb_vec_load128({op.addr_expr})"

            def _commit2(dst_idx: int) -> str:
                if vex_l == 1:
                    return f"ctx->ymm[{dst_idx}] = _d;"
                if is_vex:
                    return f"_d.u64[2] = 0ULL; _d.u64[3] = 0ULL; ctx->ymm[{dst_idx}] = _d;"
                return f"ctx->ymm[{dst_idx}].u64[0] = _d.u64[0]; ctx->ymm[{dst_idx}].u64[1] = _d.u64[1];"

            # PSHUFB (66 0F 38 00)
            if opcode == 0x00 and op_size_66:
                blocks = 2 if vex_l == 1 else 1
                stmts = []
                for blk in range(blocks):
                    b16 = blk * 16
                    stmts.append(
                        f"for (int _i = 0; _i < 16; ++_i) {{ uint8_t _c = _b.u8[{b16} + _i]; "
                        f"_d.u8[{b16} + _i] = (_c & 0x80U) ? 0U : _a.u8[{b16} + (_c & 0xFU)]; }}"
                    )
                lines = [f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs2()}, _d = {{0}}; {' '.join(stmts)} {_commit2(op.reg)} }}"]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpshufb", True, lines)

            # PTEST (66 0F 38 17)
            if opcode == 0x17 and op_size_66:
                qcnt = 4 if vex_l == 1 else 2
                and_terms = " | ".join(f"(_a.u64[{k}] & _b.u64[{k}])" for k in range(qcnt))
                andn_terms = " | ".join(f"((~_a.u64[{k}]) & _b.u64[{k}])" for k in range(qcnt))
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{op.reg}], _b = {_vec_rhs2()};",
                    "  uint64_t _f = ctx->rflags & ~BB_ARITH_MASK;",
                    f"  if (({and_terms}) == 0ULL) _f |= BBIOS_RFLAG_ZF;",
                    f"  if (({andn_terms}) == 0ULL) _f |= BBIOS_RFLAG_CF;",
                    "  ctx->rflags = _f; }",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vptest", True, lines)

            # VBROADCASTSS (66 0F 38 18) & VBROADCASTSD (66 0F 38 19, vex_l=1)
            if opcode == 0x18 and op_size_66 and is_vex:
                cnt = 8 if vex_l == 1 else 4
                src_e = f"bb_mem_read32({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u32[0]"
                lines = [
                    f"{{ uint32_t _u = {src_e}; bbios_vec256_t _d = {{0}};",
                    f"  for (int _i = 0; _i < {cnt}; ++_i) _d.u32[_i] = _u; {_commit2(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vbroadcastss", True, lines)

            # PMULLD (66 0F 38 40)
            if opcode == 0x40 and op_size_66:
                cnt = 8 if vex_l == 1 else 4
                lines = [
                    f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs2()}, _d = {{0}};",
                    f"  for (int _i = 0; _i < {cnt}; ++_i) _d.u32[_i] = _a.u32[_i] * _b.u32[_i]; {_commit2(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpmulld", True, lines)

            # AMD Jaguar BMI1 GPR instructions (VEX.0F38, pp=0): ANDN (F2), BLSR/BLSMSK/BLSI (F3), BEXTR (F7)
            if is_vex and not op_size_66 and not rep_f2 and not rep_f3 and vex_l == 0 and opcode in (0xF2, 0xF3, 0xF7):
                bits = 64 if rex_w else 32
                src_rm = _read_rm_expr(op, bits, True)
                if opcode == 0xF2:  # ANDN reg, vvvv, r/m: (~vvvv) & r/m
                    src_v = _read_gpr_expr(vex_vvvv, bits, True)
                    lines = [
                        f"{{ uint{bits}_t _r = (uint{bits}_t)((~{src_v}) & {src_rm});",
                        f"  {_write_gpr_stmt(op.reg, bits, True, '_r')} bb_flags_logic{bits}(ctx, _r); }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "andn", True, lines)
                if opcode == 0xF3 and (op.reg & 7) in (1, 2, 3):  # BLSR(/1), BLSMSK(/2), BLSI(/3): dst = vex_vvvv!
                    sub_b = op.reg & 7
                    b_expr = {
                        1: "(_s & (_s - 1U))",
                        2: "(_s ^ (_s - 1U))",
                        3: "(_s & (0U - _s))",
                    }[sub_b]
                    lines = [
                        f"{{ uint{bits}_t _s = {src_rm}, _r = (uint{bits}_t){b_expr};",
                        f"  {_write_gpr_stmt(vex_vvvv, bits, True, '_r')} bb_flags_logic{bits}(ctx, _r);",
                        "  if (_s == 0U) ctx->rflags |= BBIOS_RFLAG_CF; }",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "blsr", True, lines)
                if opcode == 0xF7:  # BEXTR reg, r/m, vvvv (start=vvvv[7:0], len=vvvv[15:8])
                    ctl_v = _read_gpr_expr(vex_vvvv, bits, True)
                    lines = [
                        f"{{ uint64_t _s = (uint64_t){src_rm}, _ctl = (uint64_t){ctl_v};",
                        "  unsigned _st = (unsigned)(_ctl & 0xFFU), _ln = (unsigned)((_ctl >> 8) & 0xFFU);",
                        f"  uint64_t _shifted = (_st >= {bits}U) ? 0ULL : (_s >> _st);",
                        f"  uint64_t _mask = (_ln >= {bits}U) ? ~0ULL : ((_ln == 0U) ? 0ULL : ((1ULL << _ln) - 1ULL));",
                        f"  uint{bits}_t _r = (uint{bits}_t)(_shifted & _mask);",
                        f"  {_write_gpr_stmt(op.reg, bits, True, '_r')} bb_flags_logic{bits}(ctx, _r); }}",
                    ]
                    return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "bextr", True, lines)

            return _make_fallback(p, f"map2_{opcode:02x}")

        # =====================================================================
        # MAP 3 (0F 3A): ALL HAVE MODRM + 1 IMMEDIATE BYTE
        # =====================================================================
        raw_m = _decode_modrm_and_addr(
            code, p, rex_r=rex_r, rex_x=rex_x, rex_b=rex_b, addr32=addr_size_67, fs_seg=fs_seg
        )
        p = raw_m[6]
        imm8 = code[p]
        p += 1
        sz = p - start
        op = _finalize_modrm(raw_m, inst_rva, sz, fs_seg)
        lhs_idx = vex_vvvv if is_vex else op.reg

        def _vec_rhs3() -> str:
            if not op.is_mem:
                return f"ctx->ymm[{op.rm}]"
            return f"bb_vec_load256({op.addr_expr})" if vex_l == 1 else f"bb_vec_load128({op.addr_expr})"

        def _commit3(dst_idx: int) -> str:
            if vex_l == 1:
                return f"ctx->ymm[{dst_idx}] = _d;"
            if is_vex:
                return f"_d.u64[2] = 0ULL; _d.u64[3] = 0ULL; ctx->ymm[{dst_idx}] = _d;"
            return f"ctx->ymm[{dst_idx}].u64[0] = _d.u64[0]; ctx->ymm[{dst_idx}].u64[1] = _d.u64[1];"

        # ROUNDPS(08), ROUNDPD(09), ROUNDSS(0A), ROUNDSD(0B)
        if opcode in (0x08, 0x09, 0x0A, 0x0B) and op_size_66:
            if opcode == 0x0A and vex_l == 0:  # ROUNDSS
                rhs = f"bb_mem_read_float({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f32[0]"
                lines = [
                    f"{{ bbios_vec256_t _d = ctx->ymm[{lhs_idx}]; _d.f32[0] = bb_round_f32({rhs}, 0x{imm8:x}U, ctx->mxcsr); {_commit3(op.reg)} }}"
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vroundss", True, lines)
            if opcode == 0x0B and vex_l == 0:  # ROUNDSD
                rhs = f"bb_mem_read_double({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].f64[0]"
                lines = [
                    f"{{ bbios_vec256_t _d = ctx->ymm[{lhs_idx}]; _d.f64[0] = bb_round_f64({rhs}, 0x{imm8:x}U, ctx->mxcsr); {_commit3(op.reg)} }}"
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vroundsd", True, lines)
            if opcode == 0x08:  # ROUNDPS
                cnt = 8 if vex_l == 1 else 4
                lines = [
                    f"{{ bbios_vec256_t _s = {_vec_rhs3()}, _d = {{0}};",
                    f"  for (int _i = 0; _i < {cnt}; ++_i) _d.f32[_i] = bb_round_f32(_s.f32[_i], 0x{imm8:x}U, ctx->mxcsr); {_commit3(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vroundps", True, lines)
            if opcode == 0x09:  # ROUNDPD
                cnt = 4 if vex_l == 1 else 2
                lines = [
                    f"{{ bbios_vec256_t _s = {_vec_rhs3()}, _d = {{0}};",
                    f"  for (int _i = 0; _i < {cnt}; ++_i) _d.f64[_i] = bb_round_f64(_s.f64[_i], 0x{imm8:x}U, ctx->mxcsr); {_commit3(op.reg)} }}",
                ]
                return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vroundpd", True, lines)

        # BLENDPS (0C), BLENDPD (0D)
        if opcode in (0x0C, 0x0D) and op_size_66:
            arr = "u64" if opcode == 0x0D else "u32"
            cnt = (4 if vex_l == 1 else 2) if opcode == 0x0D else (8 if vex_l == 1 else 4)
            stmts = [
                f"_d.{arr}[{k}] = {f'_b.{arr}[{k}]' if ((imm8 >> k) & 1) else f'_a.{arr}[{k}]'};"
                for k in range(cnt)
            ]
            lines = [
                f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs3()}, _d = {{0}};",
                f"  {' '.join(stmts)} {_commit3(op.reg)} }}",
            ]
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vblendps", True, lines)

        # INSERTPS (66 0F 3A 21) - top Havok/Bloodborne vector lane assembly instruction!
        if opcode == 0x21 and op_size_66 and vex_l == 0:
            count_s = (imm8 >> 6) & 3
            count_d = (imm8 >> 4) & 3
            zmask = imm8 & 0xF
            val_e = f"bb_mem_read32({op.addr_expr})" if op.is_mem else f"ctx->ymm[{op.rm}].u32[{count_s}]"
            z_stmts = " ".join(f"_d.u32[{k}] = 0U;" for k in range(4) if (zmask >> k) & 1)
            lines = [
                f"{{ uint32_t _tmp = {val_e}; bbios_vec256_t _d = ctx->ymm[{lhs_idx}];",
                f"  _d.u32[{count_d}] = _tmp; {z_stmts} {_commit3(op.reg)} }}",
            ]
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vinsertps", True, lines)

        # EXTRACTPS (66 0F 3A 17) & PEXTRB/D/Q (14, 16) & PINSRB/D/Q (20, 22)
        if opcode == 0x17 and op_size_66 and vex_l == 0:
            lane = imm8 & 3
            stmt = _write_rm_stmt(op, 32, True, f"ctx->ymm[{op.reg}].u32[{lane}]")
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vextractps", True, [stmt])

        if opcode == 0x16 and op_size_66 and vex_l == 0:
            if rex_w:
                stmt = _write_rm_stmt(op, 64, True, f"ctx->ymm[{op.reg}].u64[{imm8 & 1}]")
            else:
                stmt = _write_rm_stmt(op, 32, True, f"ctx->ymm[{op.reg}].u32[{imm8 & 3}]")
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpextrd", True, [stmt])

        if opcode == 0x22 and op_size_66 and vex_l == 0:
            if rex_w:
                v_e = _read_rm_expr(op, 64, True)
                lines = [f"{{ bbios_vec256_t _d = ctx->ymm[{lhs_idx}]; _d.u64[{imm8 & 1}] = {v_e}; {_commit3(op.reg)} }}"]
            else:
                v_e = _read_rm_expr(op, 32, has_rex)
                lines = [f"{{ bbios_vec256_t _d = ctx->ymm[{lhs_idx}]; _d.u32[{imm8 & 3}] = {v_e}; {_commit3(op.reg)} }}"]
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vpinsrd", True, lines)

        # VBLENDVPS (66 0F 3A 4A), VBLENDVPD (4B), VPBLENDVB (4C) — VEX 4-operand `imm8[7:4]` mask register!
        if opcode in (0x4A, 0x4B, 0x4C) and op_size_66 and is_vex:
            mask_reg = (imm8 >> 4) & 0xF
            if opcode == 0x4A:
                cnt = 8 if vex_l == 1 else 4
                body = f"for (int _i = 0; _i < {cnt}; ++_i) _d.u32[_i] = (_m.u32[_i] & 0x80000000U) ? _b.u32[_i] : _a.u32[_i];"
            elif opcode == 0x4B:
                cnt = 4 if vex_l == 1 else 2
                body = f"for (int _i = 0; _i < {cnt}; ++_i) _d.u64[_i] = (_m.u64[_i] >> 63) ? _b.u64[_i] : _a.u64[_i];"
            else:
                cnt = 32 if vex_l == 1 else 16
                body = f"for (int _i = 0; _i < {cnt}; ++_i) _d.u8[_i] = (_m.u8[_i] & 0x80U) ? _b.u8[_i] : _a.u8[_i];"
            lines = [
                f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs3()}, _m = ctx->ymm[{mask_reg}], _d = {{0}};",
                f"  {body} {_commit3(op.reg)} }}",
            ]
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vblendvps", True, lines)

        # DPPS (66 0F 3A 40)
        if opcode == 0x40 and op_size_66:
            blocks = 2 if vex_l == 1 else 1
            stmts = []
            for blk in range(blocks):
                b4 = blk * 4
                terms = [f"(_a.f32[{b4 + k}] * _b.f32[{b4 + k}])" for k in range(4) if (imm8 >> (4 + k)) & 1]
                sum_e = " + ".join(terms) if terms else "0.0f"
                assigns = " ".join(
                    f"_d.f32[{b4 + k}] = { '_s' if ((imm8 >> k) & 1) else '0.0f' };" for k in range(4)
                )
                stmts.append(f"{{ float _s = {sum_e}; {assigns} }}")
            lines = [
                f"{{ bbios_vec256_t _a = ctx->ymm[{lhs_idx}], _b = {_vec_rhs3()}, _d = {{0}};",
                f"  {' '.join(stmts)} {_commit3(op.reg)} }}",
            ]
            return DecodedInstruction(inst_rva, sz, bytes(code[start:p]).hex(), "vdpps", True, lines)

        return _make_fallback(p, f"map3_{opcode:02x}")

    except (IndexError, struct.error):
        return _make_fallback(limit, "truncated")


def lift_function(
    func: DiscoveredFunction,
    code_bytes: memoryview | bytes,
    *,
    emitted_rvas: Set[int],
    got_imports: Optional[Dict[int, ImportedNidSymbol]] = None,
) -> FunctionLiftResult:
    """
    Decodes and lifts an entire discovered function `[func.start_rva, func.end_rva)`
    from `code_bytes` (slice of length `func.size` starting at `func.start_rva`).
    """
    mv = memoryview(code_bytes)
    size = min(func.size, len(mv))

    inst_by_rva: Dict[int, DecodedInstruction] = {}
    local_labels: Set[int] = set()
    ext_refs: Set[int] = set()
    fallback_opcodes: Dict[str, int] = {}

    # Worklist ensures both linear entry stream AND any intra-function branch targets after unconditional stops are decoded
    worklist: List[int] = [func.start_rva]
    while worklist:
        cur_rva = worklist.pop(0)
        while func.start_rva <= cur_rva < func.start_rva + size:
            if cur_rva in inst_by_rva:
                break
            rel_off = cur_rva - func.start_rva
            inst = decode_and_lift_one(
                mv,
                rel_off,
                cur_rva,
                func_start_rva=func.start_rva,
                func_end_rva=func.start_rva + size,
                emitted_rvas=emitted_rvas,
                got_imports=got_imports,
            )
            inst_by_rva[cur_rva] = inst

            if inst.branch_target_rva is not None:
                local_labels.add(inst.branch_target_rva)
                if inst.branch_target_rva not in inst_by_rva:
                    worklist.append(inst.branch_target_rva)

            if inst.direct_call_rva is not None:
                ext_refs.add(inst.direct_call_rva)

            if not inst.lifted:
                fallback_opcodes[inst.mnemonic] = fallback_opcodes.get(inst.mnemonic, 0) + 1

            # Even when an instruction traps to fallback, continue linear decoding across known-length instructions
            # so subsequent branch target basic blocks inside the same function remain synchronized!
            cur_rva += inst.size

    ordered_insts = [inst_by_rva[k] for k in sorted(inst_by_rva.keys())]
    lifted_cnt = sum(1 for i in ordered_insts if i.lifted)
    fallback_cnt = len(ordered_insts) - lifted_cnt

    return FunctionLiftResult(
        func=func,
        c_ident=c_ident_for_func(func.start_rva),
        instructions=ordered_insts,
        lifted_inst_count=lifted_cnt,
        fallback_inst_count=fallback_cnt,
        local_labels=local_labels,
        external_func_refs=ext_refs,
        fallback_opcodes=fallback_opcodes,
    )
