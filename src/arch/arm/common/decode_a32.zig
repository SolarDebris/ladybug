//! Decoding A32 (the ARM instruction set of the A profile) into the same
//! `Insn` the T32 decoder produces, so the shared lifter lowers both.
//!
//! Versions: ARMv4T (ARM7TDMI), ARMv5TE (ARM926EJ-S; adds CLZ, BLX, BKPT,
//! LDRD/STRD, PLD, QADD and the halfword multiplies) and ARMv7-A (adds
//! MOVW/MOVT and the ARMv6/v7 instructions, as they are implemented). An
//! encoding a version lacks decodes as `undefined`, the Undefined Instruction
//! exception.
//!
//! Every instruction carries its condition in `cond` (`nv` is the
//! unconditional space, decoded separately). Differences from T32 the lifter
//! must know: `s` on a data-processing write to PC is an exception return;
//! LDM/STM with `s` set (`^`) are the user-bank or exception-return forms;
//! MUL-family `s` sets N and Z only.

const std = @import("std");
const decode = @import("decode.zig");
const Insn = decode.Insn;
const Op = decode.Op;
const Cond = decode.Cond;
const Shift = decode.Shift;
const ShiftType = decode.ShiftType;
const DspOp = decode.DspOp;

pub const Arch = enum {
    v4t,
    v5te,
    v7a,

    fn atLeast(self: Arch, other: Arch) bool {
        return @intFromEnum(self) >= @intFromEnum(other);
    }
};

const PC: u4 = 15;

fn bits(x: u32, comptime hi: u5, comptime lo: u5) u32 {
    const width = hi - lo + 1;
    const mask: u32 = if (width == 32) 0xffff_ffff else (@as(u32, 1) << width) - 1;
    return (x >> lo) & mask;
}

fn bit(x: u32, comptime n: u5) u1 {
    return @truncate(x >> n);
}

fn reg(x: u32, comptime lo: u5) u4 {
    return @truncate(x >> lo);
}

fn undef(x: u32) Insn {
    return .{ .op = .undefined, .len = 4, .raw = x };
}

/// ARMExpandImm_C: an 8-bit value rotated right by twice the rotation
/// field. A rotation of zero leaves C alone.
fn expandImm(x: u32) decode.Operand2 {
    const rot: u5 = @intCast(bits(x, 11, 8) * 2);
    const v = std.math.rotr(u32, bits(x, 7, 0), rot);
    return .{ .imm = .{ .value = v, .carry = if (rot == 0) null else @truncate(v >> 31) } };
}

fn immShift(x: u32) Shift {
    return decode.decodeImmShift(@intCast(bits(x, 6, 5)), @intCast(bits(x, 11, 7)));
}

/// Decode one A32 instruction for `arch`.
pub fn decodeA32(arch: Arch, x: u32) Insn {
    const cond = bits(x, 31, 28);
    if (cond == 0xf) return unconditional(arch, x);
    var i = decodeCond(arch, x);
    if (i.op == .undefined) return i;
    // Branches carry the condition in `cond` too; everything else as well.
    i.cond = @enumFromInt(cond);
    return i;
}

fn unconditional(arch: Arch, x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    if (!arch.atLeast(.v5te)) return i;
    if (bits(x, 27, 25) == 0b101) {
        // BLX <label>: H is bit 24, the offset in halfwords.
        i.op = .blx_i;
        const imm = (bits(x, 23, 0) << 2) | (@as(u32, bit(x, 24)) << 1);
        i.imm = @bitCast(@as(i32, @bitCast(imm << 6)) >> 6);
        return i;
    }
    // PLD [Rn, #imm] / [Rn, Rm, shift]: 1111 01x1 U101 Rn 1111 ...
    if (bits(x, 27, 26) == 0b01 and bits(x, 22, 20) == 0b101 and bits(x, 15, 12) == 0xf) {
        i.op = .pld;
        return i;
    }
    if (!arch.atLeast(.v7a)) return i;
    // The ARMv7 memory hints and barriers, in the misc space
    // 1111 0101 0111 1111 1111 0000 op imm4 (DDI 0406, A5.7.1). Like the
    // Thumb forms, the barriers order nothing here -- one guest thread,
    // in order -- but ISB ends the block, because the architecture wants
    // one after changing how instructions are fetched or translated.
    if (bits(x, 27, 20) == 0b0101_0111 and bits(x, 19, 16) == 0xf and bits(x, 15, 12) == 0xf and bits(x, 11, 8) == 0) {
        i.op = switch (bits(x, 7, 4)) {
            0b0001 => .clrex,
            0b0100 => .dsb,
            0b0101 => .dmb,
            0b0110 => .isb,
            else => return i,
        };
        return i;
    }
    // PLI (instruction preload): 1111 0100 U101 Rn 1111 imm12, and the
    // register form. A hint, as PLD is.
    if (bits(x, 27, 26) == 0b01 and bits(x, 24, 20) == 0b00101 and bits(x, 15, 12) == 0xf) {
        i.op = .pld;
        return i;
    }
    // CPS: 1111 0001 0000 imod M 0 0 0000 0000 A I F 0 mode (DDI 0406,
    // B9.3.1). `imm` carries the A, I and F bits as the Thumb form does
    // (A = 4, I = 2, F = 1) and `imm2` the mode plus 0x100 when M says to
    // change it. Linux uses `cpsid i` everywhere.
    if (bits(x, 27, 20) == 0b0001_0000 and bit(x, 16) == 0 and bits(x, 15, 9) == 0 and bit(x, 5) == 0) {
        const imod = bits(x, 19, 18);
        const m = bit(x, 17);
        if (imod == 1 or (imod == 0 and m == 0)) return i; // UNPREDICTABLE
        i.op = if (imod == 3) .cpsid else .cpsie;
        i.imm = (bits(x, 8, 8) << 2) | (bits(x, 7, 7) << 1) | bits(x, 6, 6);
        if (imod == 0) i.imm = 0; // mode only
        i.imm2 = if (m == 1) 0x100 | bits(x, 4, 0) else 0;
        return i;
    }
    // SETEND is not decoded yet: it needs CPSR.E in the block key, which
    // comes with the big-endian (BE8) work, and decoding it as anything
    // else would run the wrong program quietly.
    return i;
}

fn decodeCond(arch: Arch, x: u32) Insn {
    return switch (bits(x, 27, 25)) {
        0b000 => dataOrMisc(arch, x, false),
        0b001 => dataOrMisc(arch, x, true),
        0b010 => loadStore(arch, x, false),
        0b011 => if (bit(x, 4) == 1) media(arch, x) else loadStore(arch, x, true),
        0b100 => blockTransfer(x),
        0b101 => blk: {
            var i = Insn{ .op = if (bit(x, 24) == 1) .bl else .b, .len = 4, .raw = x };
            i.imm = @bitCast(@as(i32, @bitCast(bits(x, 23, 0) << 8)) >> 6);
            break :blk i;
        },
        0b110 => coproc64(arch, x), // MCRR/MRRC; no LDC/STC coprocessor
        0b111 => if (bit(x, 24) == 1) blk: {
            var i = Insn{ .op = .svc, .len = 4, .raw = x };
            i.imm = bits(x, 23, 0);
            break :blk i;
        } else coproc(x),
        else => unreachable,
    };
}

/// The 64-bit coprocessor transfers, which the A profile uses for LPAE's
/// translation table bases and for every generic-timer register:
/// `cond 1100 010L Rt2 Rt coproc opc1 CRm` (DDI 0406, A8.8.98/99). The
/// rest of this encoding space is LDC/STC, which has no coprocessor here.
fn coproc64(arch: Arch, x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    if (!arch.atLeast(.v7a)) return i;
    if (bits(x, 27, 21) != 0b1100_010) return i;
    i.op = if (bit(x, 20) == 1) .mrrc else .mcrr;
    i.ra = reg(x, 12); // Rt, the low word
    i.rm = reg(x, 16); // Rt2, the high word
    // The same packing as MRC/MCR, with opc1 where op1 sits and no CRn.
    i.imm = (bits(x, 11, 8) << 16) | (bits(x, 7, 4) << 12) | bits(x, 3, 0);
    return i;
}

fn coproc(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    if (bit(x, 4) == 0) return i; // CDP
    i.op = if (bit(x, 20) == 1) .mrc else .mcr;
    i.ra = reg(x, 12);
    i.imm = (bits(x, 11, 8) << 16) | (bits(x, 23, 21) << 12) | (bits(x, 19, 16) << 8) | (bits(x, 3, 0) << 4) | bits(x, 7, 5);
    return i;
}

/// Data processing and the miscellaneous instructions in its space:
/// multiplies, swaps, halfword transfers, status register moves, BX, CLZ,
/// the DSP instructions, MOVW/MOVT.
fn dataOrMisc(arch: Arch, x: u32, imm: bool) Insn {
    const opc = bits(x, 24, 21);
    const s = bit(x, 20) == 1;
    if (!imm) {
        if (bits(x, 7, 4) == 0b1001) {
            if (bits(x, 24, 23) == 0b00) return multiply(x);
            if (bits(x, 24, 23) == 0b01) return longMultiply(x);
            if (bits(x, 24, 23) == 0b10 and bits(x, 21, 20) == 0 and bits(x, 11, 8) == 0) {
                // SWP/SWPB
                var i = Insn{ .op = if (bit(x, 22) == 1) .swpb else .swp, .len = 4, .raw = x };
                i.ra = reg(x, 12);
                i.rm = reg(x, 0);
                i.mem = .{ .rn = reg(x, 16), .size = if (bit(x, 22) == 1) 1 else 4 };
                if (i.ra == PC or i.rm == PC or i.mem.rn == PC) return undef(x);
                return i;
            }
            return undef(x);
        }
        if (bit(x, 7) == 1 and bit(x, 4) == 1) return extraLoadStore(arch, x);
        if (opc >> 2 == 0b10 and !s) return misc(arch, x);
    } else if (opc >> 2 == 0b10 and !s) {
        // MSR immediate (opc 1x01 / 1x11), MOVW (1000), MOVT (1010).
        switch (bits(x, 22, 20)) {
            0b010, 0b110 => {
                var i = Insn{ .op = .msr_psr, .len = 4, .raw = x };
                i.imm2 = bit(x, 22);
                i.imm = bits(x, 19, 16);
                i.op2 = expandImm(x);
                return i;
            },
            0b000, 0b100 => {
                if (!arch.atLeast(.v7a)) return undef(x);
                var i = Insn{ .op = if (bit(x, 22) == 1) .movt else .movw, .len = 4, .raw = x };
                i.rd = reg(x, 12);
                i.imm = (bits(x, 19, 16) << 12) | bits(x, 11, 0);
                if (i.rd == PC) return undef(x);
                return i;
            },
            else => return undef(x),
        }
    }

    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    i.s = s;
    i.rn = reg(x, 16);
    i.rd = reg(x, 12);
    i.op = switch (opc) {
        0x0 => .@"and",
        0x1 => .eor,
        0x2 => .sub,
        0x3 => .rsb,
        0x4 => .add,
        0x5 => .adc,
        0x6 => .sbc,
        0x7 => .rsc,
        0x8 => .tst,
        0x9 => .teq,
        0xa => .cmp,
        0xb => .cmn,
        0xc => .orr,
        0xd => .mov,
        0xe => .bic,
        0xf => .mvn,
        else => unreachable,
    };
    if (imm) {
        i.op2 = expandImm(x);
    } else if (bit(x, 4) == 0) {
        i.op2 = .{ .reg = .{ .rm = reg(x, 0), .shift = immShift(x) } };
    } else {
        const t: ShiftType = switch (bits(x, 6, 5)) {
            0 => .lsl,
            1 => .lsr,
            2 => .asr,
            else => .ror,
        };
        i.op2 = .{ .reg_shift = .{ .rm = reg(x, 0), .rs = reg(x, 8), .t = t } };
        // PC in a register-shifted register form is UNPREDICTABLE.
        if (i.rd == PC or i.rn == PC or reg(x, 0) == PC or reg(x, 8) == PC) return undef(x);
    }
    // MOV and MVN take no Rn, the compares no Rd: those fields must be
    // zero (QEMU, like the architecture's SBZ, decodes nothing else).
    if ((i.op == .mov or i.op == .mvn) and i.rn != 0) return undef(x);
    if ((i.op == .tst or i.op == .teq or i.op == .cmp or i.op == .cmn) and i.rd != 0) return undef(x);
    if (i.op == .mov) {
        // A shifted MOV is the shift, as T32 names it.
        switch (i.op2) {
            .reg => |r| if (!r.shift.isNone()) {
                i.op = switch (r.shift.t) {
                    .lsl => .lsl,
                    .lsr => .lsr,
                    .asr => .asr,
                    .ror => .ror,
                    .rrx => .rrx,
                };
            },
            .reg_shift => |r| i.op = switch (r.t) {
                .lsl => .lsl,
                .lsr => .lsr,
                .asr => .asr,
                else => .ror,
            },
            else => {},
        }
    }
    return i;
}

fn multiply(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    i.s = bit(x, 20) == 1;
    i.rd = reg(x, 16);
    i.ra = reg(x, 12);
    i.rn = reg(x, 0); // Rm (A32 names): multiplicand
    i.rm = reg(x, 8); // Rs
    switch (bits(x, 23, 21)) {
        0b000 => {
            i.op = .mul;
            if (i.ra != 0) return undef(x); // SBZ
        },
        0b001 => i.op = .mla,
        0b011 => {
            // MLS (ARMv6T2), no S.
            if (i.s) return undef(x);
            i.op = .mls;
        },
        else => return undef(x),
    }
    if (i.rd == PC or i.rn == PC or i.rm == PC) return undef(x);
    return i;
}

fn longMultiply(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    i.s = bit(x, 20) == 1;
    i.ra = reg(x, 16); // RdHi
    i.rd = reg(x, 12); // RdLo
    i.rn = reg(x, 0);
    i.rm = reg(x, 8);
    i.op = switch (bits(x, 22, 21)) {
        0b00 => .umull,
        0b01 => .umlal,
        0b10 => .smull,
        else => .smlal,
    };
    // RdLo == RdHi is UNPREDICTABLE; QEMU runs it (RdHi written last), and so do we.
    if (i.rd == PC or i.ra == PC or i.rn == PC or i.rm == PC) return undef(x);
    return i;
}

/// LDRH/STRH/LDRSB/LDRSH, and LDRD/STRD (ARMv5TE).
fn extraLoadStore(arch: Arch, x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    const p = bit(x, 24) == 1;
    const u = bit(x, 23) == 1;
    const imm_form = bit(x, 22) == 1;
    const w = bit(x, 21) == 1;
    const load = bit(x, 20) == 1;
    const sh = bits(x, 6, 5);
    const rn = reg(x, 16);
    const rt = reg(x, 12);
    i.ra = rt;
    var size: u8 = 2;
    var signed = false;
    switch (sh) {
        0b01 => i.op = if (load) .ldrh else .strh,
        0b10 => if (load) {
            i.op = .ldrsb;
            size = 1;
            signed = true;
        } else {
            if (!arch.atLeast(.v5te)) return undef(x);
            i.op = .ldrd;
            size = 8;
        },
        0b11 => if (load) {
            i.op = .ldrsh;
            signed = true;
        } else {
            if (!arch.atLeast(.v5te)) return undef(x);
            i.op = .strd;
            size = 8;
        },
        else => return undef(x),
    }
    if (size == 8) {
        // LDRD/STRD Rt, Rt+1: Rt even, not LR.
        if (rt & 1 == 1 or rt == 14) return undef(x);
        i.rm = rt + 1;
    }
    i.mem = .{ .rn = rn, .index = p, .wback = !p or w, .size = size, .signed = signed };
    if (imm_form) {
        const off: i32 = @intCast((bits(x, 11, 8) << 4) | bits(x, 3, 0));
        i.mem.offset = .{ .imm = if (u) off else -off };
        if (rn == PC and !i.mem.wback) i.mem.literal = true;
    } else {
        if (bits(x, 11, 8) != 0) return undef(x);
        i.mem.offset = .{ .reg_shift = .{ .rm = reg(x, 0), .sub = !u } };
    }
    if (!p and w) return undef(x); // the T forms: not for these
    if (i.mem.wback and (rn == PC or rn == rt or (size == 8 and rn == rt + 1))) return undef(x);
    if (rt == PC and size != 8 and !load) return undef(x);
    return i;
}

/// The miscellaneous space (opc 10xx, S clear, not immediate).
fn misc(arch: Arch, x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    const op2 = bits(x, 6, 4);
    const op = bits(x, 22, 21);
    if (bit(x, 7) == 1) {
        // The halfword multiplies (bit 4 clear), ARMv5TE.
        if (!arch.atLeast(.v5te) or bit(x, 4) == 1) return i;
        const xb = bit(x, 5);
        const yb = bit(x, 6);
        const nm: u8 = (@as(u8, xb) << 1) | yb;
        i.op = .dsp;
        i.rd = reg(x, 16);
        i.ra = reg(x, 12);
        i.rn = reg(x, 0); // Rm
        i.rm = reg(x, 8); // Rs
        switch (op) {
            0b00 => i.dsp = @enumFromInt(@intFromEnum(DspOp.smlabb) + nm),
            0b01 => {
                if (xb == 0) {
                    i.dsp = if (yb == 0) .smlawb else .smlawt;
                } else {
                    i.dsp = if (yb == 0) .smulwb else .smulwt;
                    if (i.ra != 0) return undef(x);
                }
            },
            0b10 => {
                // SMLALxy RdLo, RdHi: RdHi is bits 19:16.
                i.dsp = @enumFromInt(@intFromEnum(DspOp.smlalbb) + nm);
                i.ra = reg(x, 16);
                i.rd = reg(x, 12);
            },
            else => {
                i.dsp = @enumFromInt(@intFromEnum(DspOp.smulbb) + nm);
                if (i.ra != 0) return undef(x);
            },
        }
        return i;
    }
    switch (op2) {
        0b000 => {
            if (bit(x, 21) == 0) {
                // MRS Rd, CPSR/SPSR
                i.op = .mrs_psr;
                i.rd = reg(x, 12);
                i.imm2 = bit(x, 22);
                if (i.rd == PC) return undef(x);
            } else {
                // MSR <psr>_<fields>, Rm
                i.op = .msr_psr;
                i.imm2 = bit(x, 22);
                i.imm = bits(x, 19, 16);
                i.op2 = .{ .reg = .{ .rm = reg(x, 0) } };
            }
        },
        0b001 => {
            if (op == 0b01) {
                i.op = .bx;
                i.rm = reg(x, 0);
            } else if (op == 0b11) {
                if (!arch.atLeast(.v5te)) return i;
                i.op = .clz;
                i.rd = reg(x, 12);
                i.rm = reg(x, 0);
                if (i.rd == PC or i.rm == PC) return undef(x);
            }
        },
        0b011 => {
            if (op != 0b01 or !arch.atLeast(.v5te)) return i;
            i.op = .blx;
            i.rm = reg(x, 0);
            if (i.rm == PC) return undef(x);
        },
        0b101 => {
            // QADD, QSUB, QDADD, QDSUB: Rd, Rm, Rn.
            if (!arch.atLeast(.v5te)) return i;
            i.op = .dsp;
            i.dsp = switch (op) {
                0 => .qadd,
                1 => .qsub,
                2 => .qdadd,
                else => .qdsub,
            };
            i.rd = reg(x, 12);
            i.rm = reg(x, 0);
            i.rn = reg(x, 16);
            if (i.rd == PC or i.rm == PC or i.rn == PC) return undef(x);
        },
        0b111 => {
            // BKPT (always, condition AL).
            if (op != 0b01 or !arch.atLeast(.v5te) or bits(x, 31, 28) != 0xe) return i;
            i.op = .bkpt;
            i.imm = (bits(x, 19, 8) << 4) | bits(x, 3, 0);
        },
        else => {},
    }
    return i;
}

/// LDR/STR/LDRB/STRB, with the T forms.
fn loadStore(arch: Arch, x: u32, reg_form: bool) Insn {
    _ = arch;
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    const p = bit(x, 24) == 1;
    const u = bit(x, 23) == 1;
    const byte = bit(x, 22) == 1;
    const w = bit(x, 21) == 1;
    const load = bit(x, 20) == 1;
    const rn = reg(x, 16);
    i.ra = reg(x, 12);
    i.op = if (load) (if (byte) .ldrb else .ldr) else (if (byte) .strb else .str);
    i.mem = .{ .rn = rn, .index = p, .wback = !p or w, .size = if (byte) 1 else 4, .unpriv = !p and w };
    if (reg_form) {
        const rm = reg(x, 0);
        if (rm == PC) return undef(x);
        i.mem.offset = .{ .reg_shift = .{ .rm = rm, .shift = immShift(x), .sub = !u } };
    } else {
        const off: i32 = @intCast(bits(x, 11, 0));
        i.mem.offset = .{ .imm = if (u) off else -off };
        if (rn == PC and !i.mem.wback) i.mem.literal = true;
    }
    if (i.mem.wback and (rn == PC or rn == i.ra)) return undef(x);
    if (byte and i.ra == PC) return undef(x);
    return i;
}

/// ARMv6 media instructions: none implemented before ARMv7-A support.
fn media(arch: Arch, x: u32) Insn {
    _ = arch;
    return undef(x);
}

fn blockTransfer(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    const p = bit(x, 24) == 1;
    const u = bit(x, 23) == 1;
    const load = bit(x, 20) == 1;
    i.rn = reg(x, 16);
    i.list = @intCast(bits(x, 15, 0));
    i.wback = bit(x, 21) == 1;
    i.s = bit(x, 22) == 1;
    if (i.list == 0 or i.rn == PC) return undef(x);
    i.op = if (load) switch (@as(u2, @intFromBool(p)) << 1 | @intFromBool(u)) {
        0b01 => .ldm,
        0b11 => .ldmib,
        0b00 => .ldmda,
        else => .ldmdb,
    } else switch (@as(u2, @intFromBool(p)) << 1 | @intFromBool(u)) {
        0b01 => .stm,
        0b11 => .stmib,
        0b00 => .stmda,
        else => .stmdb,
    };
    // The user-bank forms (S without PC in an LDM) take no writeback.
    if (i.s and i.wback and !(load and i.list & 0x8000 != 0)) return undef(x);
    return i;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "A32 data processing, with the rotated immediate and its carry" {
    // adds r0, r1, #0xff000000 : e29104ff
    var i = decodeA32(.v5te, 0xe29104ff);
    try testing.expectEqual(Op.add, i.op);
    try testing.expect(i.s);
    try testing.expectEqual(0xff00_0000, i.op2.imm.value);
    try testing.expectEqual(@as(?u1, 1), i.op2.imm.carry);
    // movne r2, r3, lsl #4 : 11a02203
    i = decodeA32(.v5te, 0x11a02203);
    try testing.expectEqual(Op.lsl, i.op);
    try testing.expectEqual(Cond.ne, i.cond);
    // rsc r0, r1, r2, ror r3 : e0e10372
    i = decodeA32(.v5te, 0xe0e10372);
    try testing.expectEqual(Op.rsc, i.op);
    try testing.expectEqual(ShiftType.ror, i.op2.reg_shift.t);
}

test "A32 loads, stores, multiplies and the v5TE additions" {
    // ldr r0, [r1, -r2, lsl #2]! : e7310102
    var i = decodeA32(.v5te, 0xe7310102);
    try testing.expectEqual(Op.ldr, i.op);
    try testing.expect(i.mem.wback and i.mem.index);
    try testing.expect(i.mem.offset.reg_shift.sub);
    // ldrd r2, r3, [r4, #8] : e1c420d8
    i = decodeA32(.v5te, 0xe1c420d8);
    try testing.expectEqual(Op.ldrd, i.op);
    try testing.expectEqual(3, i.rm);
    try testing.expectEqual(Op.undefined, decodeA32(.v4t, 0xe1c420d8).op);
    // umull r0, r1, r2, r3 : e0810392
    i = decodeA32(.v5te, 0xe0810392);
    try testing.expectEqual(Op.umull, i.op);
    try testing.expectEqual(0, i.rd);
    try testing.expectEqual(1, i.ra);
    // smlabt r0, r1, r2, r3 : e10030c1 (x=0 bottom of Rm, y=1 top of Rs)
    i = decodeA32(.v5te, 0xe10032c1);
    try testing.expectEqual(Op.dsp, i.op);
    try testing.expectEqual(DspOp.smlabt, i.dsp);
    // clz r0, r1 : e16f0f11
    try testing.expectEqual(Op.clz, decodeA32(.v5te, 0xe16f0f11).op);
    try testing.expectEqual(Op.undefined, decodeA32(.v4t, 0xe16f0f11).op);
    // blx r3 : e12fff33 ; bx lr : e12fff1e
    try testing.expectEqual(Op.blx, decodeA32(.v5te, 0xe12fff33).op);
    try testing.expectEqual(Op.bx, decodeA32(.v4t, 0xe12fff1e).op);
    // ldmfd sp!, {r4, pc}^ : e8fd8010
    i = decodeA32(.v5te, 0xe8fd8010);
    try testing.expectEqual(Op.ldm, i.op);
    try testing.expect(i.s and i.wback);
    // mrs r0, spsr : e14f0000 ; msr cpsr_c, #0xd3 : e321f0d3
    try testing.expectEqual(@as(u32, 1), decodeA32(.v5te, 0xe14f0000).imm2);
    i = decodeA32(.v5te, 0xe321f0d3);
    try testing.expectEqual(Op.msr_psr, i.op);
    try testing.expectEqual(1, i.imm);
    // mrc p15, 0, r0, c1, c0, 0 : ee110f10
    i = decodeA32(.v5te, 0xee110f10);
    try testing.expectEqual(Op.mrc, i.op);
    try testing.expectEqual(0xf_0100, i.imm);
    // swi 0x42 : ef000042 ; blx label: fa000001
    try testing.expectEqual(Op.svc, decodeA32(.v4t, 0xef000042).op);
    i = decodeA32(.v5te, 0xfb000001);
    try testing.expectEqual(Op.blx_i, i.op);
    try testing.expectEqual(6, i.imm);
}
