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
const neon = decode.neon;

pub const Arch = enum {
    v4t,
    v5te,
    v7a,
    /// ARMv8-A's AArch32 (PLAN.md M29 CV-1): ARMv7-A plus load-acquire/
    /// store-release (and their exclusives, LDAEXD/STLEXD among them),
    /// CRC32, and -- with the FPU's `v8` -- VSEL, VMAXNM/VMINNM, VRINT,
    /// VCVTA/N/P/M and the Advanced SIMD crypto, VMAXNM, VRINT and VCVT
    /// forms.
    v8a,

    pub fn atLeast(self: Arch, other: Arch) bool {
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

/// Decode one A32 instruction for `arch`, with no floating point.
pub fn decodeA32(arch: Arch, x: u32) Insn {
    return decodeA32With(arch, null, x);
}

/// Decode one A32 instruction for `arch` and its FPU, if it has one: the
/// VFP instructions are coprocessors 10 and 11.
pub fn decodeA32With(arch: Arch, fpu: ?decode.vfp.Features, x: u32) Insn {
    const cond = bits(x, 31, 28);
    if (cond == 0xf) {
        // SB (FEAT_SB, QEMU's max): 1111 0101 0111 1111 1111 0000 0111 0000.
        if (x == 0xf57f_f070) if (fpu) |f| if (f.max) return .{ .op = .sb, .len = 4, .raw = x };
        if (fpu) |f| if (f.neon) {
            if (neon.isDataProcessing(x) or neon.isShared(x)) return if (neon.validFor(x, arch == .v8a, f.max)) .{ .op = .neon, .len = 4, .raw = x, .imm = x } else undef(x);
            if (bits(x, 27, 24) == 0b0100 and bit(x, 20) == 0) return if (neon.decodeLoadStore(x) != null) .{ .op = .neon_ls, .len = 4, .raw = x, .imm = x } else undef(x);
        };
        // ARMv8's unconditional VFP data processing (VSEL, VMAXNM/VMINNM,
        // VRINTA/N/P/M, VCVTA/N/P/M): 1111 1110 ... 101x ...0 ...., the
        // FPv5 encodings the T32 decoder knows.
        if (fpu) |f| if (arch == .v8a and f.v8 and bits(x, 27, 24) == 0b1110 and fpCoproc(f, x) and bit(x, 4) == 0) {
            return decode.coprocessorA32(x, f);
        };
        return unconditional(arch, x);
    }
    const op = bits(x, 27, 25);
    if ((op == 0b110 or (op == 0b111 and bit(x, 24) == 0)) and (bits(x, 11, 9) == 0b101 or (fpu != null and fpCoproc(fpu.?, x)))) {
        // Coprocessors 10 and 11: the FPU, or nothing.
        const f = fpu orelse return undef(x);
        var v = decode.coprocessorA32(x, f);
        if (v.op == .undefined) {
            // VMOV of an 8- or 16-bit scalar, and VDUP: Advanced SIMD.
            if (!(f.neon and neon.isTransfer(x) and neon.valid(x))) return v;
            v = .{ .op = .neon, .len = 4, .raw = x, .imm = x };
        }
        v.cond = @enumFromInt(cond);
        return v;
    }
    var i = decodeCond(arch, x);
    if (i.op == .undefined) return i;
    // Branches carry the condition in `cond` too; everything else as well.
    i.cond = @enumFromInt(cond);
    return i;
}

/// Coprocessors 10 and 11, and 9 (FEAT_FP16's halves) on a `max` FPU.
fn fpCoproc(f: decode.vfp.Features, x: u32) bool {
    return bits(x, 11, 9) == 0b101 or (f.max and bits(x, 11, 8) == 0b1001);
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
    // PLDW (the Multiprocessing Extensions'): 1111 01x1 U001 Rn 1111 ...,
    // which Linux's SMP alternatives use on a core whose MPIDR says MP. A
    // hint, as PLD is.
    if (bits(x, 27, 26) == 0b01 and bits(x, 22, 20) == 0b001 and bits(x, 15, 12) == 0xf) {
        i.op = .pld;
        return i;
    }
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
    // SRS{DA,IA,DB,IB} SP{!}, #mode: 1111 100P U1W0 1101 0000 0101 000 mode.
    if (x & 0xfe5f_ffe0 == 0xf84d_0500 and arch.atLeast(.v7a)) {
        i.op = .srs;
        i.imm = bits(x, 4, 0);
        i.imm2 = (@as(u32, bit(x, 24)) << 2) | (@as(u32, bit(x, 23)) << 1) | bit(x, 21);
        return i;
    }
    // RFE{DA,IA,DB,IB} Rn{!}: 1111 100P U0W1 Rn 0000 1010 0000 0000.
    if (x & 0xfe50_ffff == 0xf810_0a00 and arch.atLeast(.v7a)) {
        i.rn = reg(x, 16);
        if (i.rn == PC) return i;
        i.op = .rfe;
        i.imm2 = (@as(u32, bit(x, 24)) << 2) | (@as(u32, bit(x, 23)) << 1) | bit(x, 21);
        return i;
    }
    // SETEND: 1111 0001 0000 0001 0000 00E0 0000 0000 (ARMv6 on).
    if (x & 0xffff_fdff == 0xf101_0000 and arch.atLeast(.v7a)) {
        i.op = .setend;
        i.imm = bits(x, 9, 9);
    }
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
            if (bits(x, 24, 23) == 0b00) return multiply(arch, x);
            if (bits(x, 24, 23) == 0b01) return longMultiply(x);
            if (bits(x, 24, 23) == 0b11) return exclusive(arch, x);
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
                if (bits(x, 22, 16) == 0b010_0000 and arch.atLeast(.v7a)) return hint(arch, x);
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

/// The hints, MSR immediate's encoding with no fields written (ARMv6K
/// and ARMv7, A5.2.11): NOP, YIELD, WFE, WFI, SEV and DBG. Anything else
/// in the space is a NOP too, as the architecture reserves it.
fn hint(arch: Arch, x: u32) Insn {
    var i = Insn{ .op = .nop, .len = 4, .raw = x };
    i.op = switch (bits(x, 7, 0)) {
        1 => .yield,
        2 => .wfe,
        3 => .wfi,
        4 => .sev,
        // SEVL: ARMv8-A's (QEMU's trans_SEVL); a NOP before.
        5 => if (arch == .v8a) .sevl else .nop,
        else => .nop,
    };
    return i;
}

/// LDREX{,D,B,H} and STREX{,D,B,H} (ARMv6K/v7): `cond 0001 1 op L Rn Rt
/// 1111 1001 Rt2`, where a store's status register is bits 15:12 and its
/// value bits 3:0. op is word, doubleword, byte, halfword. The doubleword
/// forms take an even Rt (not LR) and Rt+1.
fn exclusive(arch: Arch, x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    if (!arch.atLeast(.v7a) or bits(x, 11, 10) != 0b11) return i;
    // ARMv8: bits 9:8 are 11 for the plain exclusives, 10 for the
    // acquire/release exclusives (LDAEX/STLEX), 00 for the non-exclusive
    // LDA/STL; 01 is unallocated.
    switch (bits(x, 9, 8)) {
        0b11 => {},
        0b10 => {
            if (arch != .v8a) return i;
            var e = exclusive(arch, x | 0x100);
            if (e.op == .undefined) return undef(x);
            e.raw = x;
            e.op = switch (e.op) {
                .ldrex => .ldaex,
                .ldrexb => .ldaexb,
                .ldrexh => .ldaexh,
                .ldrexd => .ldaexd,
                .strex => .stlex,
                .strexb => .stlexb,
                .strexh => .stlexh,
                else => .stlexd,
            };
            return e;
        },
        0b00 => {
            if (arch != .v8a) return i;
            // LDA{,B,H} Rt, [Rn]: Rt in 15:12, 3:0 all ones; STL{,B,H}
            // Rt, [Rn]: 15:12 all ones, Rt in 3:0. No doubleword form.
            const load = bit(x, 20) == 1;
            const size: u8 = switch (bits(x, 22, 21)) {
                0 => 4,
                2 => 1,
                3 => 2,
                else => return undef(x),
            };
            i.mem = .{ .rn = reg(x, 16), .size = size };
            if (load) {
                if (bits(x, 3, 0) != 0xf) return undef(x);
                i.ra = reg(x, 12);
                i.op = switch (size) {
                    4 => .lda,
                    1 => .ldab,
                    else => .ldah,
                };
            } else {
                if (bits(x, 15, 12) != 0xf) return undef(x);
                i.ra = reg(x, 0);
                i.op = switch (size) {
                    4 => .stl,
                    1 => .stlb,
                    else => .stlh,
                };
            }
            if (i.mem.rn == PC or i.ra == PC) return undef(x);
            return i;
        },
        else => return i,
    }
    const load = bit(x, 20) == 1;
    const size: u8 = switch (bits(x, 22, 21)) {
        0 => 4,
        1 => 8,
        2 => 1,
        else => 2,
    };
    const rn = reg(x, 16);
    i.mem = .{ .rn = rn, .size = size };
    if (load) {
        if (bits(x, 3, 0) != 0xf) return undef(x);
        i.ra = reg(x, 12);
    } else {
        i.rd = reg(x, 12);
        i.ra = reg(x, 0);
        if (i.rd == PC or i.rd == rn or i.rd == i.ra or (size == 8 and i.rd == i.ra + 1)) return undef(x);
    }
    i.op = switch (size) {
        4 => if (load) .ldrex else .strex,
        8 => if (load) .ldrexd else .strexd,
        1 => if (load) .ldrexb else .strexb,
        else => if (load) .ldrexh else .strexh,
    };
    if (size == 8) {
        if (i.ra & 1 == 1 or i.ra == 14) return undef(x);
        i.rm = i.ra + 1;
    }
    if (rn == PC or i.ra == PC) return undef(x);
    return i;
}

fn multiply(arch: Arch, x: u32) Insn {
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
        0b010 => {
            // UMAAL RdLo, RdHi, Rn, Rm (ARMv6): RdHi in 19:16, RdLo in 15:12.
            if (i.s or !arch.atLeast(.v7a)) return undef(x);
            i.op = .dsp;
            i.dsp = .umaal;
            i.ra = reg(x, 16);
            i.rd = reg(x, 12);
            if (i.rd == i.ra) return undef(x);
        },
        0b011 => {
            // MLS (ARMv6T2), no S.
            if (i.s or !arch.atLeast(.v7a)) return undef(x);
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
                // MRS Rd, CPSR/SPSR (or, with bit 9, a banked register)
                i.op = if (bit(x, 9) == 1) .mrs_bank else .mrs_psr;
                i.rd = reg(x, 12);
                i.imm2 = bit(x, 22);
                if (i.rd == PC) return undef(x);
            } else {
                // MSR <psr>_<fields>, Rm (or, with bit 9, a banked register)
                i.op = if (bit(x, 9) == 1) .msr_bank else .msr_psr;
                i.imm2 = bit(x, 22);
                i.imm = bits(x, 19, 16);
                i.op2 = .{ .reg = .{ .rm = reg(x, 0) } };
            }
            // SYSm: bit 8 above bits 19:16 (QEMU's %sysm).
            i.list = @intCast((@as(u32, bit(x, 8)) << 4) | bits(x, 19, 16));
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
        0b100 => {
            // CRC32{,C}{B,H,W} Rd, Rn, Rm (ARMv8): cond 0001 0 sz 0 Rn Rd
            // 00 C 0 0100 Rm; sz 3 is unallocated.
            if (arch != .v8a or op == 0b11 or bits(x, 11, 10) != 0 or bit(x, 8) != 0) return i;
            i.op = .crc32;
            i.rd = reg(x, 12);
            i.rn = reg(x, 16);
            i.rm = reg(x, 0);
            i.imm = op | (@as(u32, bit(x, 9)) << 2);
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
        0b110 => {
            // ERET: cond 0001 0110 0000 0000 0000 0110 1110.
            if (op == 0b11 and arch.atLeast(.v7a) and x & 0x0fff_ffff == 0x0160_006e) i.op = .eret;
        },
        0b111 => {
            if (op == 0b10 and arch.atLeast(.v7a) and bits(x, 31, 28) == 0xe) {
                // HVC #imm16 (always, condition AL). SMC (op 0b11) is
                // left undefined: there are no Security Extensions.
                i.op = .hvc;
                i.imm = (bits(x, 19, 8) << 4) | bits(x, 3, 0);
                return i;
            }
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

/// The media space, `cond 011 op1(24:20) ... op2(7:5) 1 ...` (DDI 0406,
/// A5.4): the ARMv6 SIMD adds and subtracts, packing, extends, saturation
/// and reversal, the dual and most-significant-word multiplies, the
/// divides, USAD8 and the ARMv6T2 bitfields. Each decodes to the `Insn`
/// the T32 decoder makes for the same instruction, so the lifter has one
/// lowering for both. PC as a destination is UNPREDICTABLE throughout and
/// decodes as undefined.
fn media(arch: Arch, x: u32) Insn {
    if (!arch.atLeast(.v7a)) return undef(x);
    const i = switch (bits(x, 24, 23)) {
        0b00 => parallelAddSub(x),
        0b01 => packSatRev(x),
        0b10 => signedMultiply(x),
        else => mediaOther(x),
    };
    if (i.op != .undefined and i.rd == PC) return undef(x);
    return i;
}

/// SADD16 ... UHSUB8: `Rd = Rn op Rm`. op1 bit 22 is U, bits 21:20 plain,
/// saturating or halving; op2 the shape. `DspOp` lists them in the same
/// order, six shapes per kind.
fn parallelAddSub(x: u32) Insn {
    var i = Insn{ .op = .dsp, .len = 4, .raw = x };
    const k = bits(x, 21, 20);
    if (k == 0 or bits(x, 11, 8) != 0xf) return undef(x);
    const shape: u32 = switch (bits(x, 7, 5)) {
        0b000 => 0, // add16
        0b001 => 1, // asx
        0b010 => 2, // sax
        0b011 => 3, // sub16
        0b100 => 4, // add8
        0b111 => 5, // sub8
        else => return undef(x),
    };
    const kind = (k - 1) + 3 * bits(x, 22, 22);
    i.dsp = @enumFromInt(kind * 6 + shape);
    i.rn = reg(x, 16);
    i.rd = reg(x, 12);
    i.rm = reg(x, 0);
    return i;
}

/// Packing, unpacking, saturation and reversal (A5.4.3): op1 is bits
/// 22:20, op2 bits 7:5.
fn packSatRev(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    const op1 = bits(x, 22, 20);
    const op2 = bits(x, 7, 5);
    i.rd = reg(x, 12);
    i.rn = reg(x, 16);
    i.rm = reg(x, 0);
    if (op1 >> 1 == 0b01 or op1 >> 1 == 0b11) {
        if (op2 & 1 == 0) {
            // SSAT/USAT Rd, #sat, Rn{, shift}: sat_imm in 20:16, the
            // shift LSL or ASR (ASR #0 is ASR #32 here, unlike T32).
            const sat = bits(x, 20, 16);
            i.op = if (op1 >> 1 == 0b01) .ssat else .usat;
            const sh: u2 = @intCast(@as(u32, bit(x, 6)) << 1);
            i.op2 = .{ .reg = .{ .rm = reg(x, 0), .shift = decode.decodeImmShift(sh, @intCast(bits(x, 11, 7))) } };
            i.imm2 = if (i.op == .ssat) sat + 1 else sat;
            return i;
        }
    }
    if (op2 == 0b011) {
        // The extends, with an optional add when Rn is not PC; the
        // rotation is in bytes, bits 11:10. Bits 9:8 are zero.
        if (bits(x, 9, 8) != 0) return undef(x);
        i.imm = bits(x, 11, 10) * 8;
        const add = i.rn != PC;
        i.op = switch (op1) {
            0b000, 0b100 => blk: {
                i.dsp = if (op1 == 0b000) (if (add) .sxtab16 else .sxtb16) else (if (add) .uxtab16 else .uxtb16);
                break :blk .dsp;
            },
            0b010 => if (add) .sxtab else .sxtb,
            0b011 => if (add) .sxtah else .sxth,
            0b110 => if (add) .uxtab else .uxtb,
            0b111 => if (add) .uxtah else .uxth,
            else => return undef(x),
        };
        if (i.rm == PC) return undef(x);
        return i;
    }
    if (op1 == 0b000 and op2 & 1 == 0) {
        // PKHBT/PKHTB Rd, Rn, Rm{, shift}: tb (bit 6) is ASR, else LSL.
        i.op = .dsp;
        i.dsp = if (bit(x, 6) == 1) .pkhtb else .pkhbt;
        const sh: u2 = @intCast(@as(u32, bit(x, 6)) << 1);
        i.imm = decode.decodeImmShift(sh, @intCast(bits(x, 11, 7))).n;
        return i;
    }
    if (op1 == 0b000 and op2 == 0b101) {
        if (bits(x, 11, 8) != 0xf) return undef(x);
        i.op = .dsp;
        i.dsp = .sel;
        return i;
    }
    if ((op1 == 0b010 or op1 == 0b110) and op2 == 0b001) {
        // SSAT16/USAT16 Rd, #sat, Rn: sat_imm in 19:16, Rn in 3:0.
        if (bits(x, 11, 8) != 0xf) return undef(x);
        i.op = .dsp;
        i.dsp = if (op1 == 0b010) .ssat16 else .usat16;
        i.imm = if (i.dsp == .ssat16) bits(x, 19, 16) + 1 else bits(x, 19, 16);
        i.rn = reg(x, 0);
        return i;
    }
    // REV, REV16, RBIT, REVSH Rd, Rm: 19:16 and 11:8 are should-be-one.
    if (bits(x, 19, 16) != 0xf or bits(x, 11, 8) != 0xf) return undef(x);
    i.op = switch ((op1 << 3) | op2) {
        0b011_001 => .rev,
        0b011_101 => .rev16,
        0b111_001 => .rbit,
        0b111_101 => .revsh,
        else => return undef(x),
    };
    if (i.rm == PC) return undef(x);
    return i;
}

/// The signed multiplies and the divides (A5.4.4): `Rd` in 19:16, `Ra`
/// in 15:12, `Rm` in 11:8, `Rn` in 3:0; bit 5 is X (or R).
fn signedMultiply(x: u32) Insn {
    var i = Insn{ .op = .dsp, .len = 4, .raw = x };
    const op1 = bits(x, 22, 20);
    const op2 = bits(x, 7, 5);
    const m = bit(x, 5) == 1;
    i.rd = reg(x, 16);
    i.ra = reg(x, 12);
    i.rm = reg(x, 8);
    i.rn = reg(x, 0);
    const acc = i.ra != PC;
    switch (op1) {
        0b000 => i.dsp = switch (op2 >> 1) {
            0b00 => if (acc) (if (m) .smladx else .smlad) else (if (m) .smuadx else .smuad),
            0b01 => if (acc) (if (m) .smlsdx else .smlsd) else (if (m) .smusdx else .smusd),
            else => return undef(x),
        },
        0b001, 0b011 => {
            // SDIV/UDIV Rd, Rn, Rm (ARMv7VE); 15:12 are should-be-one.
            if (op2 != 0 or i.ra != PC) return undef(x);
            i.op = if (op1 == 0b001) .sdiv else .udiv;
            if (i.rn == PC or i.rm == PC) return undef(x);
            return i;
        },
        0b100 => {
            // SMLALD/SMLSLD RdLo, RdHi: RdHi in 19:16, RdLo in 15:12.
            i.dsp = switch (op2 >> 1) {
                0b00 => if (m) .smlaldx else .smlald,
                0b01 => if (m) .smlsldx else .smlsld,
                else => return undef(x),
            };
            i.ra = reg(x, 16);
            i.rd = reg(x, 12);
            if (i.ra == PC) return undef(x);
        },
        0b101 => i.dsp = switch (op2 >> 1) {
            0b00 => if (acc) (if (m) .smmlar else .smmla) else (if (m) .smmulr else .smmul),
            0b11 => if (!acc) return undef(x) else if (m) .smmlsr else .smmls,
            else => return undef(x),
        },
        else => return undef(x),
    }
    return i;
}

/// USAD8/USADA8 and the bitfield instructions (op1 11xxx).
fn mediaOther(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = x };
    const op1 = bits(x, 24, 20);
    const op2 = bits(x, 7, 5);
    const lsb = bits(x, 11, 7);
    const hi = bits(x, 20, 16); // msb, or the width less one
    i.rd = reg(x, 12);
    i.rn = reg(x, 0);
    if (op1 == 0b11000 and op2 == 0) {
        // USAD8/USADA8 Rd, Rn, Rm{, Ra}: Rd in 19:16, Ra in 15:12.
        i.op = .dsp;
        i.rd = reg(x, 16);
        i.ra = reg(x, 12);
        i.rm = reg(x, 8);
        i.dsp = if (i.ra == PC) .usad8 else .usada8;
        return i;
    }
    switch (op1 >> 1) {
        0b1101, 0b1111 => {
            if (op2 & 0b011 != 0b010) return undef(x);
            i.op = if (op1 >> 1 == 0b1101) .sbfx else .ubfx;
            i.imm = lsb;
            i.imm2 = hi + 1;
            if (i.rn == PC) return undef(x);
        },
        0b1110 => {
            if (op2 & 0b011 != 0) return undef(x);
            if (hi < lsb) return undef(x);
            i.op = if (i.rn == PC) .bfc else .bfi;
            i.rn = if (i.op == .bfc) 0 else i.rn;
            i.imm = lsb;
            i.imm2 = hi - lsb + 1;
        },
        else => return undef(x),
    }
    return i;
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

test "A32 media: the ARMv6/v7 instructions decode as T32 does, and not before v7" {
    // Encodings from the LLVM assembler (-mcpu=cortex-a15 -marm).
    // uxtab r1, r2, r3, ror #16
    var i = decodeA32(.v7a, 0xe6e21873);
    try testing.expectEqual(Op.uxtab, i.op);
    try testing.expectEqual(.{ 1, 2, 3, 16 }, .{ i.rd, i.rn, i.rm, i.imm });
    try testing.expectEqual(Op.undefined, decodeA32(.v5te, 0xe6e21873).op);
    // uxth r0, r4 (Rn 15: no add)
    try testing.expectEqual(Op.uxth, decodeA32(.v7a, 0xe6ff0074).op);
    // ubfx r0, r1, #3, #9 ; sbfx r2, r3, #31, #1
    i = decodeA32(.v7a, 0xe7e801d1);
    try testing.expectEqual(Op.ubfx, i.op);
    try testing.expectEqual(.{ 0, 1, 3, 9 }, .{ i.rd, i.rn, i.imm, i.imm2 });
    i = decodeA32(.v7a, 0xe7a02fd3);
    try testing.expectEqual(Op.sbfx, i.op);
    try testing.expectEqual(.{ 31, 1 }, .{ i.imm, i.imm2 });
    // bfc r5, #7, #17 ; bfi r5, r6, #4, #12
    i = decodeA32(.v7a, 0xe7d7539f);
    try testing.expectEqual(Op.bfc, i.op);
    try testing.expectEqual(.{ 5, 7, 17 }, .{ i.rd, i.imm, i.imm2 });
    i = decodeA32(.v7a, 0xe7cf5216);
    try testing.expectEqual(Op.bfi, i.op);
    try testing.expectEqual(.{ 5, 6, 4, 12 }, .{ i.rd, i.rn, i.imm, i.imm2 });
    // ssat r0, #32, r1, asr #32: A32's ASR #0 is ASR #32, not SSAT16.
    i = decodeA32(.v7a, 0xe6bf0051);
    try testing.expectEqual(Op.ssat, i.op);
    try testing.expectEqual(32, i.imm2);
    try testing.expectEqual(ShiftType.asr, i.op2.reg.shift.t);
    try testing.expectEqual(32, i.op2.reg.shift.n);
    // usat r0, #8, r1, lsl #3 ; usat16 r0, #7, r1
    i = decodeA32(.v7a, 0xe6e80191);
    try testing.expectEqual(Op.usat, i.op);
    try testing.expectEqual(8, i.imm2);
    i = decodeA32(.v7a, 0xe6e70f31);
    try testing.expectEqual(DspOp.usat16, i.dsp);
    try testing.expectEqual(.{ 7, 1 }, .{ i.imm, i.rn });
    // pkhtb r0, r1, r2, asr #32 ; pkhbt r0, r1, r2, lsl #12
    i = decodeA32(.v7a, 0xe6810052);
    try testing.expectEqual(DspOp.pkhtb, i.dsp);
    try testing.expectEqual(32, i.imm);
    i = decodeA32(.v7a, 0xe6810612);
    try testing.expectEqual(DspOp.pkhbt, i.dsp);
    try testing.expectEqual(.{ 0, 1, 2, 12 }, .{ i.rd, i.rn, i.rm, i.imm });
    // uqsub8, shasx, sel r0, r1, r2
    try testing.expectEqual(DspOp.uqsub8, decodeA32(.v7a, 0xe6610ff2).dsp);
    try testing.expectEqual(DspOp.shasx, decodeA32(.v7a, 0xe6310f32).dsp);
    try testing.expectEqual(DspOp.sel, decodeA32(.v7a, 0xe6810fb2).dsp);
    // rev16, revsh, rbit r0, r1
    try testing.expectEqual(Op.rev16, decodeA32(.v7a, 0xe6bf0fb1).op);
    try testing.expectEqual(Op.revsh, decodeA32(.v7a, 0xe6ff0fb1).op);
    i = decodeA32(.v7a, 0xe6ff0f31);
    try testing.expectEqual(Op.rbit, i.op);
    try testing.expectEqual(.{ 0, 1 }, .{ i.rd, i.rm });
    // smlald r0, r1, r2, r3: RdLo r0, RdHi r1.
    i = decodeA32(.v7a, 0xe7410312);
    try testing.expectEqual(DspOp.smlald, i.dsp);
    try testing.expectEqual(.{ 0, 1, 2, 3 }, .{ i.rd, i.ra, i.rn, i.rm });
    // smmulr r0, r1, r2 ; smlsdx r0, r1, r2, r3 ; usada8 r0, r1, r2, r3
    i = decodeA32(.v7a, 0xe750f231);
    try testing.expectEqual(DspOp.smmulr, i.dsp);
    try testing.expectEqual(.{ 0, 1, 2 }, .{ i.rd, i.rn, i.rm });
    i = decodeA32(.v7a, 0xe7003271);
    try testing.expectEqual(DspOp.smlsdx, i.dsp);
    try testing.expectEqual(3, i.ra);
    i = decodeA32(.v7a, 0xe7803211);
    try testing.expectEqual(DspOp.usada8, i.dsp);
    try testing.expectEqual(.{ 0, 1, 2, 3 }, .{ i.rd, i.rn, i.rm, i.ra });
    // udiv, sdiv r0, r1, r2
    i = decodeA32(.v7a, 0xe730f211);
    try testing.expectEqual(Op.udiv, i.op);
    try testing.expectEqual(.{ 0, 1, 2 }, .{ i.rd, i.rn, i.rm });
    try testing.expectEqual(Op.sdiv, decodeA32(.v7a, 0xe710f211).op);
    // umaal r0, r1, r2, r3
    i = decodeA32(.v7a, 0xe0410392);
    try testing.expectEqual(DspOp.umaal, i.dsp);
    try testing.expectEqual(.{ 0, 1, 2, 3 }, .{ i.rd, i.ra, i.rn, i.rm });
    try testing.expectEqual(Op.undefined, decodeA32(.v5te, 0xe0410392).op);
}

test "A32 exclusives and hints" {
    // ldrexd r4, r5, [r6] ; strexd r0, r4, r5, [r6]
    var i = decodeA32(.v7a, 0xe1b64f9f);
    try testing.expectEqual(Op.ldrexd, i.op);
    try testing.expectEqual(.{ 4, 5, 6, 8 }, .{ i.ra, i.rm, i.mem.rn, i.mem.size });
    i = decodeA32(.v7a, 0xe1a60f94);
    try testing.expectEqual(Op.strexd, i.op);
    try testing.expectEqual(.{ 0, 4, 5 }, .{ i.rd, i.ra, i.rm });
    // An odd first register is UNPREDICTABLE: ldrexd r5, r6, [r6]
    try testing.expectEqual(Op.undefined, decodeA32(.v7a, 0xe1b65f9f).op);
    // strexh r1, r2, [r3] ; ldrexb r1, [r3]
    i = decodeA32(.v7a, 0xe1e31f92);
    try testing.expectEqual(Op.strexh, i.op);
    try testing.expectEqual(.{ 1, 2, 3 }, .{ i.rd, i.ra, i.mem.rn });
    i = decodeA32(.v7a, 0xe1d31f9f);
    try testing.expectEqual(Op.ldrexb, i.op);
    try testing.expectEqual(1, i.ra);
    try testing.expectEqual(Op.undefined, decodeA32(.v5te, 0xe1d31f9f).op);
    // wfi ; yield ; and on v5TE MSR with no fields stays an MSR.
    try testing.expectEqual(Op.wfi, decodeA32(.v7a, 0xe320f003).op);
    try testing.expectEqual(Op.yield, decodeA32(.v7a, 0xe320f001).op);
    try testing.expectEqual(Op.msr_psr, decodeA32(.v5te, 0xe320f003).op);
}

test "T32 MRC/MCR/MRRC/MCRR on ARMv7-A decode as their A32 forms" {
    // The low 28 bits of each are the same word in both instruction sets.
    const words = [_]u32{
        0xee110f50, // mrc p15, 0, r0, c1, c0, 2 (CPACR)
        0xee1d3f70, // mrc p15, 0, r3, c13, c0, 3 (TPIDRURO)
        0xee07cf15, // mcr p15, 0, r12, c7, c5, 0
        0xee3e1e5e, // mrc p14, 1, r1, c14, c14, 2
        0xec510f2e, // mrrc p15, 2, r0, r1, c14
        0xec4a3f02, // mcrr p15, 0, r3, r10, c2
    };
    for (words) |w| {
        const a = decodeA32(.v7a, w);
        const t = decode.decodeWith(.a_v7a, null, @truncate(w >> 16), @truncate(w), false);
        try testing.expectEqual(a.op, t.op);
        try testing.expectEqual(a.ra, t.ra);
        try testing.expectEqual(a.imm, t.imm);
        if (a.op == .mrrc or a.op == .mcrr) try testing.expectEqual(a.rm, t.rm);
    }
    // Coprocessors 10 and 11 stay the FPU's; CDP and MRC2 are undefined.
    try testing.expectEqual(Op.undefined, decode.decodeWith(.a_v7a, null, 0xee11, 0x0f00, false).op);
    try testing.expectEqual(Op.undefined, decode.decodeWith(.a_v7a, null, 0xfe11, 0x0f10, false).op);
    // vmax.f32 q10, q8, q9 (ef40 4fe2) has 1111 where a coprocessor
    // number would be: Advanced SIMD's, not CP15's.
    const a15 = decode.vfp.Features{ .double = true, .d32 = true, .neon = true };
    try testing.expectEqual(Op.neon, decode.decodeWith(.a_v7a, a15, 0xef40, 0x4fe2, false).op);
    // vmov.s8 r2, d16[5]: a scalar transfer VFP does not have.
    try testing.expectEqual(Op.neon, decode.decodeWith(.a_v7a, a15, 0xee70, 0x2bb0, false).op);
}

test "T32 VLDM of D16-D31 decodes where the FPU has 32 D registers" {
    const a15 = decode.vfp.Features{ .double = true, .d32 = true, .neon = true };
    const m7 = decode.vfp.Features{ .double = true };
    // vldmia r10, {d16-d17} : ecda 0b04
    try testing.expectEqual(Op.vldst, decode.decodeWith(.a_v7a, a15, 0xecda, 0x0b04, false).op);
    try testing.expectEqual(Op.undefined, decode.decodeWith(.v7em, m7, 0xecda, 0x0b04, false).op);
    try testing.expectEqual(Op.vldst, decode.decodeWith(.v7em, m7, 0xec9a, 0x0b04, false).op);
}

test "T32 system instructions on ARMv7-A decode as their A32 forms" {
    // { A32 word, T32 hw1, T32 hw2 } from the assembler.
    const pairs = [_][3]u32{
        .{ 0xe10f3000, 0xf3ef, 0x8300 }, // mrs r3, cpsr
        .{ 0xe14f3000, 0xf3ff, 0x8300 }, // mrs r3, spsr
        .{ 0xe129f002, 0xf382, 0x8900 }, // msr cpsr_fc, r2
        .{ 0xe16ff001, 0xf391, 0x8f00 }, // msr spsr_fsxc, r1
        .{ 0xf10a01d3, 0xf3af, 0x85f3 }, // cpsie aif, #0x13
        .{ 0xf102001f, 0xf3af, 0x811f }, // cps #0x1f
    };
    for (pairs) |p| {
        const a = decodeA32(.v7a, p[0]);
        const t = decode.decodeWith(.a_v7a, null, @intCast(p[1]), @intCast(p[2]), false);
        try testing.expectEqual(a.op, t.op);
        try testing.expectEqual(a.rd, t.rd);
        try testing.expectEqual(a.imm, t.imm);
        try testing.expectEqual(a.imm2, t.imm2);
        if (a.op == .msr_psr) try testing.expectEqual(a.op2.reg.rm, t.op2.reg.rm);
    }
    // SETEND BE in both; the M profile has no SETEND, nor A32's on ARMv5.
    try testing.expectEqual(Op.setend, decodeA32(.v7a, 0xf1010200).op);
    try testing.expectEqual(@as(u32, 1), decodeA32(.v7a, 0xf1010200).imm);
    try testing.expectEqual(Op.undefined, decodeA32(.v5te, 0xf1010200).op);
    try testing.expectEqual(Op.setend, decode.decodeWith(.a_v7a, null, 0xb658, 0, false).op);
    try testing.expectEqual(Op.undefined, decode.decodeWith(.v7m, null, 0xb658, 0, false).op);
    // The M profile keeps its own MRS: APSR, not CPSR.
    try testing.expectEqual(Op.mrs, decode.decodeWith(.v7m, null, 0xf3ef, 0x8300, false).op);
}

test "T32 LDREXD/STREXD on ARMv7-A decode as their A32 forms; not on the M profile" {
    const pairs = [_][3]u32{
        .{ 0xe1bc2f9f, 0xe8dc, 0x237f }, // ldrexd r2, r3, [r12]
        .{ 0xe1a10f92, 0xe8c1, 0x2370 }, // strexd r0, r2, r3, [r1]
    };
    for (pairs) |p| {
        const a = decodeA32(.v7a, p[0]);
        const t = decode.decodeWith(.a_v7a, null, @intCast(p[1]), @intCast(p[2]), false);
        try testing.expectEqual(a.op, t.op);
        try testing.expectEqual(a.ra, t.ra);
        try testing.expectEqual(a.rm, t.rm);
        try testing.expectEqual(a.mem.rn, t.mem.rn);
        try testing.expectEqual(a.mem.size, t.mem.size);
        if (a.op == .strexd) try testing.expectEqual(a.rd, t.rd);
        try testing.expectEqual(Op.undefined, decode.decodeWith(.v7em, null, @intCast(p[1]), @intCast(p[2]), false).op);
    }
}

test "SRS and RFE: T32 forms decode as their A32 twins" {
    const pairs = [_][3]u32{
        .{ 0xf96d0512, 0xe82d, 0xc012 }, // srsdb sp!, #0x12
        .{ 0xf8cd0517, 0xe98d, 0xc017 }, // srsia sp, #0x17
        .{ 0xf8b30a00, 0xe9b3, 0xc000 }, // rfeia r3!
        .{ 0xf9150a00, 0xe815, 0xc000 }, // rfedb r5
    };
    for (pairs) |p| {
        const a = decodeA32(.v7a, p[0]);
        const t = decode.decodeWith(.a_v7a, null, @intCast(p[1]), @intCast(p[2]), false);
        try testing.expect(a.op == .srs or a.op == .rfe);
        try testing.expectEqual(a.op, t.op);
        try testing.expectEqual(a.imm, t.imm);
        try testing.expectEqual(a.imm2, t.imm2);
        if (a.op == .rfe) try testing.expectEqual(a.rn, t.rn);
        // Not on the M profile, nor A32 before ARMv6.
        try testing.expect(decode.decodeWith(.v7em, null, @intCast(p[1]), @intCast(p[2]), false).op != a.op);
        try testing.expectEqual(Op.undefined, decodeA32(.v5te, p[0]).op);
    }
}

test "T32 SUBS PC, LR, #imm8 (the exception return; MOVS PC, LR in Thumb) decodes as A32's (PLAN.md M33 FT-2)" {
    const pairs = [_][3]u32{
        .{ 0xe25ef004, 0xf3de, 0x8f04 }, // subs pc, lr, #4
        .{ 0xe25ef000, 0xf3de, 0x8f00 }, // subs pc, lr, #0 (movs pc, lr; ERET)
        .{ 0xe25ef0ff, 0xf3de, 0x8fff }, // subs pc, lr, #255
    };
    for (pairs) |p| {
        const a = decodeA32(.v7a, p[0]);
        try testing.expectEqual(Op.sub, a.op);
        for ([_]decode.Profile{ .a_v7a, .a_v8a }) |prof| {
            const t = decode.decodeWith(prof, null, @intCast(p[1]), @intCast(p[2]), false);
            try testing.expectEqual(a.op, t.op);
            try testing.expect(t.s);
            try testing.expectEqual(@as(u4, 15), t.rd);
            try testing.expectEqual(@as(u4, 14), t.rn);
            try testing.expectEqual(a.op2.imm.value, t.op2.imm.value);
            try testing.expectEqual(@as(u8, 4), t.len);
        }
        // The M profile has no such instruction.
        try testing.expectEqual(Op.undefined, decode.decodeWith(.v7em, null, @intCast(p[1]), @intCast(p[2]), false).op);
    }
}

test "what QEMU's max adds to AArch32 decodes with max alone and prints as the reference does" {
    const cases = @import("gen/max_disas_tests.zig").cases;
    const disas = @import("disas.zig");
    const maxfp = decode.vfp.Features{ .double = true, .d32 = true, .neon = true, .v8 = true, .max = true };
    const v8fp = decode.vfp.Features{ .double = true, .d32 = true, .neon = true, .v8 = true };
    var bad: usize = 0;
    for (cases) |c| {
        const hw1: u16 = @truncate(c.word >> 16);
        const hw2: u16 = @truncate(c.word);
        const i = if (c.t32) decode.decodeWith(.a_v8a, maxfp, hw1, hw2, false) else decodeA32With(.v8a, maxfp, c.word);
        const old = if (c.t32) decode.decodeWith(.a_v8a, v8fp, hw1, hw2, false) else decodeA32With(.v8a, v8fp, c.word);
        var buf: [96]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try disas.format(&w, i, 0);
        // Without max, A32's VMOV.F16 is a coprocessor-9 MRC/MCR, which
        // the core makes UNDEFINED when it runs.
        const old_undef = old.op == .undefined or (!c.t32 and (old.op == .mrc or old.op == .mcr) and (c.word >> 8) & 0xf == 9);
        const ok = i.op != .undefined and std.mem.eql(u8, w.buffered(), c.text) and old_undef;
        if (!ok) {
            bad += 1;
            std.debug.print("{s} {x:0>8}: ladybug '{s}' ({s}; v8: {s}), reference '{s}'\n", .{ if (c.t32) "t32" else "a32", c.word, w.buffered(), @tagName(i.op), @tagName(old.op), c.text });
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
}

test "ARMv8-A's AArch32 additions decode on ARMv8 alone and print as capstone does" {
    const cases = @import("gen/v8_disas_tests.zig").cases;
    const disas = @import("disas.zig");
    const v8fp = decode.vfp.Features{ .double = true, .d32 = true, .neon = true, .v8 = true };
    const v7fp = decode.vfp.Features{ .double = true, .d32 = true, .neon = true };
    var bad: usize = 0;
    for (cases) |c| {
        const hw1: u16 = @truncate(c.word >> 16);
        const hw2: u16 = @truncate(c.word);
        const i = if (c.t32) decode.decodeWith(.a_v8a, v8fp, hw1, hw2, false) else decodeA32With(.v8a, v8fp, c.word);
        const old = if (c.t32) decode.decodeWith(.a_v7a, v7fp, hw1, hw2, false) else decodeA32With(.v7a, v7fp, c.word);
        var buf: [96]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try disas.format(&w, i, 0);
        const ok = std.mem.eql(u8, w.buffered(), c.text) and old.op == .undefined;
        if (!ok) {
            bad += 1;
            std.debug.print("{s} {x:0>8}: ladybug '{s}' (v7: {s}), capstone '{s}'\n", .{ if (c.t32) "t32" else "a32", c.word, w.buffered(), @tagName(old.op), c.text });
        }
    }
    try testing.expectEqual(@as(usize, 0), bad);
}

test "A32 and T32 banked MRS/MSR, ERET and T32 HVC (the Virtualization Extensions)" {
    // mrs r5, sp_svc: R 0, SYSm 0x13 (bit 8 and bits 19:16).
    var i = decodeA32(.v8a, 0xe1035300);
    try testing.expectEqual(Op.mrs_bank, i.op);
    try testing.expectEqual(.{ 5, 0, 0x13 }, .{ i.rd, i.imm2, i.list });
    // msr spsr_fiq, r1: R 1, SYSm 0x0e; the mask field kept for the old lifting.
    i = decodeA32(.v8a, 0xe16ef201);
    try testing.expectEqual(Op.msr_bank, i.op);
    try testing.expectEqual(.{ 1, 0x0e, 0xe }, .{ i.imm2, i.list, i.imm });
    // mrs r1, elr_hyp: R 0, SYSm 0x1e.
    i = decodeA32(.v8a, 0xe10e1300);
    try testing.expectEqual(.{ Op.mrs_bank, 0x1e }, .{ i.op, i.list });
    // eret, from ARMv7 on; a plain MRS stays one.
    try testing.expectEqual(Op.eret, decodeA32(.v8a, 0xe160006e).op);
    try testing.expectEqual(Op.undefined, decodeA32(.v5te, 0xe160006e).op);
    try testing.expectEqual(Op.mrs_psr, decodeA32(.v8a, 0xe10f0000).op);
    // T32: mrs r1, lr_irq (f3e0 8130); msr sp_und, r2 (f382 8730); hvc #0x1234.
    i = decode.decodeWith(.a_v7a, null, 0xf3e0, 0x8130, false);
    try testing.expectEqual(.{ Op.mrs_bank, 1, 0x10 }, .{ i.op, i.rd, i.list });
    i = decode.decodeWith(.a_v7a, null, 0xf382, 0x8730, false);
    try testing.expectEqual(.{ Op.msr_bank, 0x17 }, .{ i.op, i.list });
    try testing.expectEqual(2, i.op2.reg.rm);
    i = decode.decodeWith(.a_v7a, null, 0xf7e1, 0x8234, false);
    try testing.expectEqual(.{ Op.hvc, 0x1234, 1 }, .{ i.op, i.imm, i.imm2 });
}
