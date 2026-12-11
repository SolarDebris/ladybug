//! Thumb and Thumb-2 decoding, for ARMv7-M.
//!
//! Turns one or two halfwords into an `Insn`: what operation, on which
//! registers, with what operand. Stateless apart from `in_it`, which the
//! architecture makes part of decoding -- a 16-bit `ADDS` inside an IT block
//! is `ADD`, without the S -- so the caller has to say.
//!
//! The decoder does not know what an instruction *does*; that is `lift.zig`.
//! Keeping the two apart is what lets `ladybug disas` reuse this, and lets the
//! decoder be tested against capstone on its own.
//!
//! References are to the ARMv7-M Architecture Reference Manual (DDI 0403),
//! section A5 for the encoding tables.

const std = @import("std");
pub const DspOp = @import("dsp.zig").DspOp;
pub const vfp = @import("vfp.zig");
pub const neon = @import("neon.zig");

pub const Cond = enum(u4) {
    eq = 0,
    ne = 1,
    cs = 2,
    cc = 3,
    mi = 4,
    pl = 5,
    vs = 6,
    vc = 7,
    hi = 8,
    ls = 9,
    ge = 10,
    lt = 11,
    gt = 12,
    le = 13,
    al = 14,
    /// Only meaningful as an IT block's base condition; never decoded as a
    /// branch condition.
    nv = 15,

    pub fn name(self: Cond) []const u8 {
        return if (self == .al) "" else @tagName(self);
    }
};

pub const ShiftType = enum(u3) { lsl, lsr, asr, ror, rrx };

/// A shift by an immediate, already decoded: `lsr #0` in the encoding is
/// `lsr #32` here, and `ror #0` is `rrx`.
pub const Shift = struct {
    t: ShiftType = .lsl,
    n: u8 = 0,

    pub fn isNone(self: Shift) bool {
        return self.t == .lsl and self.n == 0;
    }
};

/// The flexible second operand of a data-processing instruction.
pub const Operand2 = union(enum) {
    none,
    /// A (possibly rotated) immediate. `carry` is the shifter carry-out a
    /// rotated modified immediate produces; null means C is unchanged.
    imm: struct { value: u32, carry: ?u1 = null },
    /// A register, shifted by an immediate.
    reg: struct { rm: u4, shift: Shift = .{} },
    /// A register shifted by the bottom byte of another: `lsl r0, r1, r2`.
    reg_shift: struct { rm: u4, rs: u4, t: ShiftType },
};

/// A load or store's addressing.
pub const Mem = struct {
    rn: u4 = 0,
    /// Offset form: an immediate (already signed by U), or a register
    /// shifted left.
    offset: union(enum) {
        imm: i32,
        reg: struct { rm: u4, lsl: u2 = 0 },
        /// A32: a register, shifted by any immediate shift, added or (sub)
        /// subtracted.
        reg_shift: struct { rm: u4, shift: Shift = .{}, sub: bool = false },
    } = .{ .imm = 0 },
    /// P: apply the offset before the access. False is post-indexed.
    index: bool = true,
    /// W: write the address back to `rn`.
    wback: bool = false,
    /// Bytes accessed: 1, 2, 4, or 8 for the doubleword pair.
    size: u8 = 4,
    signed: bool = false,
    /// PC-relative, from `Align(PC, 4)`.
    literal: bool = false,
    /// The unprivileged (`ldrt`, `strt`...) form. Accesses as if from
    /// thread mode; without an MPU that is no different, but a listing
    /// should still say which instruction it was.
    unpriv: bool = false,
};

pub const Op = enum {
    // Data processing.
    @"and",
    eor,
    orr,
    orn,
    bic,
    mov,
    mvn,
    add,
    adc,
    sub,
    sbc,
    rsb,
    cmp,
    cmn,
    tst,
    teq,
    /// Shifts are `mov` with an operand-2 shift, but print by their own name.
    lsl,
    lsr,
    asr,
    ror,
    rrx,
    // Multiply and divide.
    mul,
    mla,
    mls,
    umull,
    smull,
    umlal,
    smlal,
    udiv,
    sdiv,
    // Bit manipulation.
    clz,
    rbit,
    rev,
    rev16,
    revsh,
    sxtb,
    sxth,
    uxtb,
    uxth,
    sxtab,
    sxtah,
    uxtab,
    uxtah,
    bfi,
    bfc,
    ubfx,
    sbfx,
    ssat,
    usat,
    movw,
    movt,
    adr,
    // Loads and stores.
    ldr,
    ldrb,
    ldrh,
    ldrsb,
    ldrsh,
    ldrd,
    str,
    strb,
    strh,
    strd,
    ldrex,
    ldrexb,
    ldrexh,
    strex,
    strexb,
    strexh,
    /// A32 LDREXD/STREXD: `ra` Rt, `rm` Rt+1 (the high word); a store's
    /// status register is `rd`.
    ldrexd,
    strexd,
    /// ARMv8-M load-acquire / store-release (plain and exclusive).
    lda,
    ldab,
    ldah,
    stl,
    stlb,
    stlh,
    ldaex,
    ldaexb,
    ldaexh,
    stlex,
    stlexb,
    stlexh,
    /// ARMv8-A LDAEXD/STLEXD: LDREXD/STREXD's operands (`ra` Rt, `rm`
    /// Rt2, a store's status in `rd`).
    ldaexd,
    stlexd,
    /// ARMv8-A CRC32{B,H,W} and CRC32C{B,H,W} Rd, Rn, Rm: `imm` bits 1:0
    /// the size (0 byte, 1 halfword, 2 word), bit 2 the Castagnoli
    /// polynomial (the C forms).
    crc32,
    clrex,
    ldm,
    ldmdb,
    stm,
    stmdb,
    push,
    pop,
    // Branches.
    b,
    bl,
    bx,
    blx,
    cbz,
    cbnz,
    tbb,
    tbh,
    // Hints, barriers and system.
    it,
    nop,
    yield,
    wfe,
    wfi,
    sev,
    /// SEVL (ARMv8-A's AArch32 only; an unallocated NOP hint before).
    sevl,
    dmb,
    dsb,
    isb,
    /// SB, the speculation barrier (FEAT_SB, QEMU's max): ends the block,
    /// as QEMU's trans_SB ends its TB.
    sb,
    pld,
    svc,
    bkpt,
    udf,
    mrs,
    msr,
    cpsie,
    cpsid,
    /// SETEND (A profile, ARMv6 on): `imm` the new CPSR.E.
    setend,
    /// SRS (A profile): LR and SPSR to the stack of mode `imm`. `imm2` is
    /// P << 2 | U << 1 | W: before, increment, writeback, as for LDM.
    srs,
    /// RFE (A profile): PC and CPSR from [`rn`]; `imm2` as for SRS.
    rfe,
    /// ARMv8-M Security Extension: Test Target (`imm` bit 0 T, bit 1 A:
    /// TT, TTT, TTA, TTAT), Secure Gateway, and the non-secure branches.
    tt,
    sg,
    bxns,
    blxns,
    /// VLSTM/VLLDM Rn: Secure code saving (and restoring) the FP state
    /// around a call into Non-secure code.
    vlstm,
    vlldm,
    /// ARMv8.1-M: CSEL/CSINC/CSINV/CSNEG (`imm` the op, `imm2` the
    /// condition; rn/rm of 15 read as zero), the low-overhead loops (`imm`
    /// the branch offset; for LE `imm2` 1 is the loop-forever form without
    /// LR), branch future (a hint), CLRM (`list`, bit 15 the APSR) and
    /// VSCCLRM (`rd` the first S register, `imm` how many).
    csel,
    wls,
    dls,
    le,
    bf,
    clrm,
    vscclrm,
    /// A DSP-extension instruction (ARMv7E-M); which one is `Insn.dsp`.
    dsp,
    /// Floating point (VFP): data processing (`Insn.fp.dp`), load/store
    /// (`Insn.fp.ls`), or a core/system-register transfer (`Insn.fp.xfer`).
    vfp,
    vldst,
    vxfer,
    // -- A32 (the A profile's ARM state) ------------------------------------
    /// Reverse subtract with carry.
    rsc,
    /// LDM/STM increment-before and decrement-after (A32 only).
    ldmib,
    ldmda,
    stmib,
    stmda,
    /// SWP/SWPB Rt, Rt2, [Rn]: `ra` Rt (loaded), `rm` Rt2 (stored).
    swp,
    swpb,
    /// MRC/MCR: `ra` Rt; `imm` the coprocessor operand, packed
    /// coproc << 16 | opc1 << 12 | CRn << 8 | CRm << 4 | opc2.
    mrc,
    mcr,
    /// The 64-bit coprocessor transfers: `ra` is Rt (the low word) and
    /// `rm` is Rt2 (the high word).
    mrrc,
    mcrr,
    /// MRS Rd, CPSR/SPSR (`imm2` 1 for SPSR) and MSR CPSR/SPSR_<fields>,
    /// op2 (`imm` the field mask, bit 0 c, 1 x, 2 s, 3 f).
    mrs_psr,
    msr_psr,
    /// Banked MRS/MSR (ARMv8, or ARMv7 with the Virtualization
    /// Extensions): `rd` (MRS) or op2's register (MSR) with the register R
    /// (`imm2`) and SYSm (`list`) name -- another mode's r8-r14 or SPSR,
    /// ELR_hyp. `imm` keeps bits 19:16 (MSR's mask field), which is what
    /// the A32 forms meant when ladybug decoded them as `mrs_psr` /
    /// `msr_psr`, as it still lifts them on a core without Hyp mode.
    mrs_bank,
    msr_bank,
    /// ERET (A32; ARMv7VE on): SUBS PC, LR, #0 everywhere but Hyp mode,
    /// where it returns to ELR_hyp. Lifted only for a core with Hyp mode.
    eret,
    /// BLX <label>: a call that switches between ARM and Thumb state.
    blx_i,
    /// Advanced SIMD: a data-processing instruction or a core-register
    /// transfer (`neon`), or an element/structure load or store
    /// (`neon_ls`); `imm` is the encoding in its A32 form.
    neon,
    neon_ls,
    /// HVC #imm16 (`imm`): a hypervisor call. With no Hyp mode here, it
    /// is what the machine's firmware answers (PSCI), or UNDEFINED.
    hvc,
    /// Nothing ARMv7-M defines, or something ladybug does not implement.
    undefined,
};

pub const FpDetail = union(enum) {
    none,
    dp: vfp.Insn,
    ls: vfp.LoadStore,
    xfer: vfp.Transfer,
};

pub const Insn = struct {
    op: Op,
    /// 2 or 4 bytes.
    len: u8,
    /// The encoding: one halfword, or `hw1 << 16 | hw2`.
    raw: u32,
    /// Branch condition for a conditional `b`; `al` for everything else.
    /// An IT block's condition is the lifter's business, not the decoder's.
    cond: Cond = .al,
    /// Sets the flags.
    s: bool = false,
    rd: u4 = 0,
    rn: u4 = 0,
    /// `rt` for loads and stores; the accumulator for `mla`/`mls`; RdHi for
    /// the long multiplies (where `rd` is RdLo).
    ra: u4 = 0,
    /// Second transfer register for `ldrd`/`strd`, and `rm` for ops that take
    /// a plain register outside operand 2 (multiplies, extends, `clz`).
    rm: u4 = 0,
    op2: Operand2 = .none,
    mem: Mem = .{},
    /// Branch offset (as a two's-complement i32), immediate, SYSm, lsb,
    /// rotation or IT firstcond, depending on `op`.
    imm: u32 = 0,
    /// Bitfield width, MSR mask, or IT mask.
    imm2: u32 = 0,
    /// Register list for ldm/stm/push/pop.
    list: u16 = 0,
    wback: bool = false,
    /// For `op == .dsp`: which DSP instruction. Operands per `DspOp.form`:
    /// rd, rn, rm; `ra` the accumulator (or RdHi, with `rd` RdLo, for the
    /// long forms); `imm` the PKH shift, extend rotation or SSAT16 width.
    dsp: DspOp = .sel,
    /// For the floating-point ops.
    fp: FpDetail = .{ .none = {} },

    pub fn offset(self: Insn) i32 {
        return @bitCast(self.imm);
    }
};

pub const PC: u4 = 15;
pub const LR: u4 = 14;
pub const SP: u4 = 13;

/// Is this halfword the first of a 32-bit instruction?
pub fn is32(hw1: u16) bool {
    return (hw1 >> 11) >= 0b11101;
}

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

/// A 3-bit register field, as most 16-bit encodings have: r0-r7 only.
fn r3(x: u32, comptime lo: u5) u4 {
    return @intCast((x >> lo) & 7);
}

fn sext(value: u32, comptime width: u6) u32 {
    const shift: u5 = @intCast(32 - width);
    return @bitCast(@as(i32, @bitCast(value << shift)) >> shift);
}

pub fn decodeImmShift(t: u2, imm5: u5) Shift {
    return switch (t) {
        0 => .{ .t = .lsl, .n = imm5 },
        1 => .{ .t = .lsr, .n = if (imm5 == 0) 32 else imm5 },
        2 => .{ .t = .asr, .n = if (imm5 == 0) 32 else imm5 },
        3 => if (imm5 == 0) .{ .t = .rrx, .n = 1 } else .{ .t = .ror, .n = imm5 },
    };
}

/// ThumbExpandImm_C: the value, and the carry-out if the encoding rotates.
pub fn thumbExpandImm(imm12: u32) Operand2 {
    const imm8 = imm12 & 0xff;
    if (bits(imm12, 11, 10) == 0) {
        const v: u32 = switch (bits(imm12, 9, 8)) {
            0 => imm8,
            1 => imm8 | (imm8 << 16),
            2 => (imm8 << 8) | (imm8 << 24),
            else => imm8 | (imm8 << 8) | (imm8 << 16) | (imm8 << 24),
        };
        return .{ .imm = .{ .value = v } };
    }
    const unrotated: u32 = 0x80 | (imm12 & 0x7f);
    const rot: u5 = @intCast(bits(imm12, 11, 7));
    const v = std.math.rotr(u32, unrotated, rot);
    return .{ .imm = .{ .value = v, .carry = @truncate(v >> 31) } };
}

/// Decode one instruction. `hw2` is ignored for a 16-bit encoding.
pub fn decode(hw1: u16, hw2: u16, in_it: bool) Insn {
    if (is32(hw1)) return decode32(hw1, hw2);
    return decode16(hw1, in_it);
}

/// Which M-profile architecture the decoder accepts.
pub const Profile = enum {
    /// ARMv6-M (Cortex-M0/M0+/M1): the 16-bit Thumb subset plus BL, MRS,
    /// MSR, DMB, DSB and ISB. No IT, CBZ/CBNZ, divide or other Thumb-2.
    v6m,
    /// ARMv7-M (Cortex-M3): full Thumb-2, without the DSP extension.
    v7m,
    /// ARMv7E-M (Cortex-M4/M7): ARMv7-M plus the DSP extension.
    v7em,
    /// ARMv8-M Baseline (Cortex-M23): ARMv6-M plus CBZ/CBNZ, MOVW/MOVT,
    /// SDIV/UDIV, B.W, the exclusives, load-acquire/store-release, and the
    /// Security Extension's TT, SG, BXNS and BLXNS. Still no IT.
    v8m_base,
    /// ARMv8-M Mainline (Cortex-M33/M35P), with the DSP extension as QEMU's
    /// Cortex-M33 has it: ARMv7E-M plus the v8-M additions.
    v8m_main,
    /// ARMv8.1-M Mainline (Cortex-M55) without MVE: v8-M Mainline plus the
    /// low-overhead loops (WLS/DLS/LE), branch future (NOPs here), CSEL and
    /// friends, CLRM and VSCCLRM.
    v81m_main,
    /// Thumb on the A profile: ARMv4T and ARMv5TE (16-bit Thumb, with BL
    /// and, from v5, BLX as the only 32-bit instructions).
    a_v4t,
    a_v5te,
    /// Thumb-2 on the A profile (ARMv7-A, Cortex-A9/A15): the same 32-bit
    /// set as ARMv7E-M for everything that is architecture rather than
    /// profile -- IT, the data-processing and load/store forms, the DSP
    /// extension -- without the M profile's own encodings (TT, SG, the
    /// BXNS/BLXNS pair, the MSPLIM registers) and with BLX (immediate),
    /// which the M profile does not have because it has no A32 to go to.
    /// The A profile's own system instructions (MRS/MSR of CPSR, SPSR and
    /// the banked registers, CPS with a mode, SRS, RFE, SMC) are not
    /// decoded yet: a machine built for them stops at the instruction
    /// rather than running something else.
    a_v7a,
    /// Thumb-2 on ARMv8-A's AArch32 (PLAN.md M29 CV-1): ARMv7-A's plus
    /// load-acquire/store-release and their exclusives (LDAEXD/STLEXD
    /// too), CRC32, and with the FPU's `v8` the FPv5-style data processing
    /// and the Advanced SIMD v8 forms.
    a_v8a,

    /// ARMv8-M, any variant.
    pub fn isV8m(self: Profile) bool {
        return self == .v8m_base or self == .v8m_main or self == .v81m_main;
    }

    /// The A profile, where Thumb is a second instruction set beside A32
    /// rather than the only one.
    pub fn isA(self: Profile) bool {
        return self == .a_v4t or self == .a_v5te or self == .a_v7a or self == .a_v8a;
    }

    /// The DSP extension.
    pub fn hasDsp(self: Profile) bool {
        return self == .v7em or self == .v8m_main or self == .v81m_main or self == .a_v7a or self == .a_v8a;
    }

    /// Thumb-2 as ARMv7-M has it (IT, the 32-bit data-processing forms):
    /// the Main Extension, as ARMv8-M calls it. ARMv7-A has all of it.
    pub fn hasMain(self: Profile) bool {
        return self == .v7m or self == .v7em or self == .v8m_main or self == .v81m_main or self == .a_v7a or self == .a_v8a;
    }
};

/// Decode for `profile`: an encoding the profile does not have decodes as
/// `undefined`, which the CPU turns into the profile's fault (UsageFault
/// UNDEFINSTR on v7-M, HardFault on v6-M). No floating point.
pub fn decodeFor(profile: Profile, hw1: u16, hw2: u16, in_it: bool) Insn {
    return decodeWith(profile, null, hw1, hw2, in_it);
}

/// `decodeFor`, with the floating-point unit the core has (null: none, so
/// every FP encoding is UNDEFINED -- a NOCP fault is the CPU's business,
/// when the FPU exists but is disabled).
pub fn decodeWith(profile: Profile, fpu: ?vfp.Features, hw1: u16, hw2: u16, in_it: bool) Insn {
    // SB (FEAT_SB): 1111 0011 1011 1111 1000 1111 0111 0000, on QEMU's max.
    if (profile == .a_v8a and hw1 == 0xf3bf and hw2 == 0x8f70) if (fpu) |f| if (f.max)
        return .{ .op = .sb, .len = 4, .raw = 0xf3bf_8f70 };
    var i = decode(hw1, hw2, in_it);
    // SEVL, the hint ARMv8-A adds (QEMU's trans_SEVL): a NOP before.
    if (profile == .a_v8a and i.op == .nop and ((i.len == 2 and hw1 == 0xbf50) or (i.len == 4 and hw1 == 0xf3af and hw2 == 0x8005))) i.op = .sevl;
    switch (profile) {
        .a_v4t, .a_v5te => return if (thumb1Has(profile, i)) i else undef(i.raw, i.len),
        .v6m => if (!v6mHas(i)) return undef(i.raw, i.len),
        .v8m_base => if (!v8mBaseHas(i)) return undef(i.raw, i.len),
        else => {},
    }
    // The A profile's own meanings of encodings the M profile reads
    // otherwise, before any M-profile check sees them.
    if ((profile == .a_v7a or profile == .a_v8a) and i.len == 4) {
        if (systemCoprocessor(hw1, hw2)) |c| return c;
        if (systemA(hw1, hw2)) |s| return s;
    }
    // BLX (immediate) goes to A32, which the M profile does not have; nor
    // has it an E bit for SETEND.
    if ((i.op == .blx_i or i.op == .setend or i.op == .ldrexd or i.op == .strexd) and !profile.isA()) return undef(i.raw, i.len);
    if (!profile.hasDsp() and isDsp(i)) return undef(i.raw, i.len);
    if (profile == .a_v8a) {
        if (isV8mSecurity(i)) return undef(i.raw, i.len);
    } else {
        if (!profile.isV8m() and isV8mOnly(i)) return undef(i.raw, i.len);
        if (isV8aOnly(i)) return undef(i.raw, i.len);
    }
    if (profile != .v81m_main and isV81mOnly(i)) return undef(i.raw, i.len);
    if (i.op == .mrs or i.op == .msr) {
        if (!validSysm(profile, i.imm)) return undef(i.raw, i.len);
    }
    if (fpu) |f| if (f.neon and i.len == 4) {
        // QEMU max's neon-shared space is the same word in T32 and A32.
        if (neon.isShared(i.raw)) return if (neon.validFor(i.raw, profile == .a_v8a, f.max)) .{ .op = .neon, .len = 4, .raw = i.raw, .imm = i.raw } else undef(i.raw, 4);
        // Advanced SIMD in T32: data processing and loads/stores map onto
        // their A32 forms; transfers are in the coprocessor space below.
        if (neon.fromT32(i.raw)) |a| {
            if (neon.isDataProcessing(a) and neon.validFor(a, profile == .a_v8a, f.max)) return .{ .op = .neon, .len = 4, .raw = i.raw, .imm = a };
            if (!neon.isDataProcessing(a) and neon.decodeLoadStore(a) != null) return .{ .op = .neon_ls, .len = 4, .raw = i.raw, .imm = a };
            return undef(i.raw, 4);
        }
    };
    // Coprocessors 10 and 11 again, with this core's features; also what
    // plain `decode` left undefined there, which may be Advanced SIMD's.
    const fp_space = i.op == .undefined and i.len == 4 and hw1 & 0xec00 == 0xec00 and
        (bits(hw2, 11, 9) == 0b101 or bits(hw2, 11, 8) == 0b1001);
    if (i.op == .vfp or i.op == .vldst or i.op == .vxfer or fp_space) {
        const f = fpu orelse return undef(i.raw, i.len);
        const v = coprocessor(hw1, hw2, i.raw, f);
        // A core-register transfer VFP does not know may be Advanced SIMD's
        // (8- and 16-bit scalars, VDUP).
        if (v.op == .undefined and f.neon and neon.isTransfer(i.raw) and neon.valid(i.raw)) return .{ .op = .neon, .len = 4, .raw = i.raw, .imm = i.raw };
        return v;
    }
    return i;
}

/// MRC/MCR and MRRC/MCRR of coprocessors 14 and 15 in T32 on the A
/// profile (CP15's system registers, TPIDRURO for TLS, the generic timer),
/// packed as `decode_a32` packs their A32 forms; null for anything else
/// in the coprocessor space. The other encodings of 14 and 15 (CDP,
/// LDC/STC) are undefined. Only 1110 110x / 1110 1110: 1111 11xx holds
/// the unconditional `2` forms, and 111x 1111 is Advanced SIMD, whose
/// operands can look like coprocessor 15.
fn systemCoprocessor(hw1: u16, hw2: u16) ?Insn {
    if (hw1 >> 8 < 0xec or hw1 >> 8 > 0xee) return null;
    const cp = bits(hw2, 11, 8);
    if (cp != 14 and cp != 15) return null;
    var i = Insn{ .op = .undefined, .len = 4, .raw = (@as(u32, hw1) << 16) | hw2 };
    if (hw1 & 0xff00 == 0xee00 and bit(hw2, 4) == 1) {
        i.op = if (bit(hw1, 4) == 1) .mrc else .mcr;
        i.ra = reg(hw2, 12);
        i.imm = (cp << 16) | (bits(hw1, 7, 5) << 12) | (bits(hw1, 3, 0) << 8) | (bits(hw2, 3, 0) << 4) | bits(hw2, 7, 5);
    } else if (hw1 & 0xffe0 == 0xec40) {
        i.op = if (bit(hw1, 4) == 1) .mrrc else .mcrr;
        i.ra = reg(hw2, 12); // Rt, the low word
        i.rm = reg(hw1, 0); // Rt2, the high word
        i.imm = (cp << 16) | (bits(hw2, 7, 4) << 12) | bits(hw2, 3, 0);
    }
    return i;
}

/// The A profile's system instructions in T32 where the M profile has
/// others (or none) in the same encodings, decoded as their A32 forms are
/// so they share the lifting: MRS and MSR of CPSR/SPSR (the M profile's
/// MRS/MSR name special registers there), CPS with A and a mode (in the
/// hints' space when imod or M is set), SRS, RFE and SUBS PC, LR. Null for anything
/// else. Banked MRS/MSR (bit 5; the Virtualization Extensions) are not
/// decoded: undefined.
fn systemA(hw1: u16, hw2: u16) ?Insn {
    const raw = (@as(u32, hw1) << 16) | hw2;
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    // MRS Rd, <psr>: 1111 0011 111R 1111 | 1000 Rd 00x0 0000.
    // MRS Rd, <banked>: 1111 0011 111R M1 | 1000 Rd 001M 0000 (QEMU's
    // MRS_bank; SYSm M:M1). Lifted only for a core with Hyp mode.
    if (hw1 & 0xffe0 == 0xf3e0 and hw2 & 0xf0ef == 0x8020) {
        i.op = .mrs_bank;
        i.rd = reg(hw2, 8);
        i.imm2 = bit(hw1, 4);
        i.list = @intCast((@as(u32, bit(hw2, 4)) << 4) | bits(hw1, 3, 0));
        if (i.rd == 15) i.op = .undefined;
        return i;
    }
    // MSR <banked>, Rn: 1111 0011 100R Rn | 1000 M1 001M 0000.
    if (hw1 & 0xffe0 == 0xf380 and hw2 & 0xf0ef == 0x8020) {
        const rn = reg(hw1, 0);
        if (rn == 15) return i;
        i.op = .msr_bank;
        i.imm2 = bit(hw1, 4);
        i.list = @intCast((@as(u32, bit(hw2, 4)) << 4) | bits(hw2, 11, 8));
        i.op2 = .{ .reg = .{ .rm = rn } };
        return i;
    }
    // HVC #imm16: 1111 0111 1110 imm4 | 1000 imm12. Lifted only for a
    // core with Hyp mode (UNDEFINED otherwise, as before).
    if (hw1 & 0xfff0 == 0xf7e0 and hw2 & 0xf000 == 0x8000) {
        i.op = .hvc;
        i.imm = (bits(hw1, 3, 0) << 12) | bits(hw2, 11, 0);
        i.imm2 = 1; // T32's: the lifter's mark
        return i;
    }
    if (hw1 & 0xffef == 0xf3ef and hw2 & 0xf000 == 0x8000 and hw2 & 0xdf == 0) {
        if (bit(hw2, 5) == 1) return i;
        i.op = .mrs_psr;
        i.rd = reg(hw2, 8);
        i.imm2 = bit(hw1, 4);
        if (i.rd == 13 or i.rd == 15) i.op = .undefined;
        return i;
    }
    // MSR <psr>_<fields>, Rn: 1111 0011 100R Rn | 1000 mask 00x0 0000.
    if (hw1 & 0xffe0 == 0xf380 and hw2 & 0xf000 == 0x8000 and hw2 & 0xdf == 0) {
        if (bit(hw2, 5) == 1) return i;
        const rn = reg(hw1, 0);
        if (bits(hw2, 11, 8) == 0 or rn == 13 or rn == 15) return i;
        i.op = .msr_psr;
        i.imm2 = bit(hw1, 4);
        i.imm = bits(hw2, 11, 8);
        i.op2 = .{ .reg = .{ .rm = rn } };
        return i;
    }
    // SRS{DB,IA} SP!, #mode: 1110 100x x0W0 1101 | 1100 0000 000 mode.
    if ((hw1 & 0xffdf == 0xe80d or hw1 & 0xffdf == 0xe98d) and hw2 & 0xffe0 == 0xc000) {
        i.op = .srs;
        const ia: u32 = if (hw1 & 0x0100 != 0) 1 else 0;
        i.imm = bits(hw2, 4, 0);
        i.imm2 = ((ia ^ 1) << 2) | (ia << 1) | bit(hw1, 5);
        return i;
    }
    // RFE{DB,IA} Rn{!}: 1110 100x x0W1 Rn | 1100 0000 0000 0000.
    if ((hw1 & 0xffd0 == 0xe810 or hw1 & 0xffd0 == 0xe990) and hw2 == 0xc000) {
        const ia: u32 = if (hw1 & 0x0100 != 0) 1 else 0;
        i.rn = reg(hw1, 0);
        if (i.rn == 15) return i;
        i.op = .rfe;
        i.imm2 = ((ia ^ 1) << 2) | (ia << 1) | bit(hw1, 5);
        return i;
    }
    // SUBS PC, LR, #imm8: 1111 0011 1101 1110 | 1000 1111 imm8 -- the
    // exception return (MOVS PC, LR is its imm8 = 0; ERET from v7VE on,
    // which differs only in Hyp mode). As A32's SUBS PC, LR, #imm8: the
    // lifter's exception return for an S-flagged SUB to PC.
    if (hw1 == 0xf3de and hw2 & 0xff00 == 0x8f00) {
        i.op = .sub;
        i.s = true;
        i.rd = 15;
        i.rn = 14;
        i.op2 = .{ .imm = .{ .value = bits(hw2, 7, 0) } };
        return i;
    }
    // CPS: 1111 0011 1010 1111 | 1000 0 imod M A I F mode, with imod or M
    // set (otherwise a hint). `imm` A, I, F as A = 4, I = 2, F = 1, and
    // `imm2` the mode plus 0x100 when M says to change it, as in A32.
    if (hw1 == 0xf3af and hw2 & 0xf800 == 0x8000 and bits(hw2, 10, 8) != 0) {
        const imod = bits(hw2, 10, 9);
        const m = bit(hw2, 8);
        if (imod == 1 or (imod == 0 and m == 0)) return i; // UNPREDICTABLE
        if ((imod == 0) != (bits(hw2, 7, 5) == 0)) return i; // AIF with no imod, or none with one
        if (m == 0 and bits(hw2, 4, 0) != 0) return i;
        i.op = if (imod == 3) .cpsid else .cpsie;
        i.imm = if (imod == 0) 0 else bits(hw2, 7, 5);
        i.imm2 = if (m == 1) 0x100 | bits(hw2, 4, 0) else 0;
        return i;
    }
    return null;
}

/// Every feature, for plain `decode` (the disassembler's view).
/// `decodeWith` decodes the FP space again with the core's own features,
/// so nothing here may be missing: a D16-D31 encoding that came back
/// undefined would never get there.
const all_fp = vfp.Features{ .double = true, .v8 = true, .d32 = true };

/// The VFP encodings of an A32 word: coprocessors 10 and 11 in the
/// coprocessor space, which are the T32 encodings in the low 28 bits.
pub fn coprocessorA32(x: u32, f: vfp.Features) Insn {
    // The unconditional space (ARMv8's VSEL and friends) is T32's 1111 1110.
    const top: u32 = if (x >> 28 == 0xf) 0xf000 else 0xe000;
    var i = coprocessor(top | ((x >> 16) & 0x0fff), x & 0xffff, x, f);
    i.raw = x;
    return i;
}

/// The coprocessor space: on ARMv7-M, coprocessors 10 and 11 are the FPU.
fn coprocessor(h1: u32, h2: u32, raw: u32, f: vfp.Features) Insn {
    const hw1 = h1;
    const hw2 = h2;
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    // Coprocessors 10 and 11, and 9 for FEAT_FP16's half-precision forms.
    if (bits(hw2, 11, 9) != 0b101 and !(f.max and bits(hw2, 11, 8) == 0b1001)) return i;
    if (bit(hw1, 12) == 1) {
        // 1111 11..: only FPv5's unconditional data-processing forms.
        if (bits(hw1, 9, 8) != 0b10 or bit(hw2, 4) != 0) return i;
        const d = vfp.decodeDataProcessing(hw1, hw2, f) orelse return i;
        i.op = .vfp;
        i.fp = .{ .dp = d };
        return i;
    }
    const op1 = bits(hw1, 9, 4);
    if (op1 & 0b111110 == 0b000100) {
        const x = vfp.decodeTransfer64(hw1, hw2, f) orelse return i;
        i.op = .vxfer;
        i.fp = .{ .xfer = x };
    } else if (op1 & 0b100000 == 0) {
        if (op1 & 0b111010 == 0) return i;
        const ls = vfp.decodeLoadStore(hw1, hw2, f) orelse return i;
        i.op = .vldst;
        i.fp = .{ .ls = ls };
    } else if (op1 & 0b110000 == 0b100000) {
        if (bit(hw2, 4) == 0) {
            const d = vfp.decodeDataProcessing(hw1, hw2, f) orelse return i;
            i.op = .vfp;
            i.fp = .{ .dp = d };
        } else {
            const x = vfp.decodeTransfer(hw1, hw2, f) orelse return i;
            i.op = .vxfer;
            i.fp = .{ .xfer = x };
        }
    }
    return i;
}

/// The DSP extension: ARMv7E-M only. That includes the extend-and-add forms
/// (SXTAB, SXTAH, UXTAB, UXTAH), which DDI 0403 lists as ARMv7E-M.
fn isDsp(i: Insn) bool {
    return switch (i.op) {
        .dsp, .sxtab, .sxtah, .uxtab, .uxtah => true,
        else => false,
    };
}

/// Is a (v7-M-decoded) instruction also an ARMv6-M instruction? DDI 0419,
/// A5.2 and A5.3: the 16-bit table is v7-M's minus CBZ/CBNZ and IT, and CPS
/// only affects PRIMASK; the only 32-bit instructions are BL, MSR, MRS and
/// the barriers (and the permanently-undefined UDF.W).
fn v6mHas(i: Insn) bool {
    if (i.len == 4) return switch (i.op) {
        .bl, .mrs, .msr, .dmb, .dsb, .isb, .udf => true,
        else => false,
    };
    return switch (i.op) {
        .cbz, .cbnz, .it => false,
        // CPS decodes as on v7-M; the F bit (FAULTMASK does not exist) is
        // ignored when it runs, as on QEMU's Cortex-M0.
        else => true,
    };
}

/// Thumb as ARMv4T and ARMv5TE have it: the ARMv6-M 16-bit set without
/// the ARMv6 additions (CPS, REV*, the extends), BL, and from v5 BLX (both
/// forms) and BKPT.
fn thumb1Has(profile: Profile, i: Insn) bool {
    const v5 = profile == .a_v5te;
    if (i.len == 4) return i.op == .bl or (v5 and i.op == .blx_i);
    return switch (i.op) {
        .cbz, .cbnz, .it, .cpsie, .cpsid, .setend, .rev, .rev16, .revsh, .sxtb, .sxth, .uxtb, .uxth, .udf => false,
        .blx, .bkpt => v5,
        .bxns, .blxns => false,
        else => true,
    };
}

/// The ARMv8-M additions, on any v8-M profile.
fn isV8mOnly(i: Insn) bool {
    return switch (i.op) {
        .lda, .ldab, .ldah, .stl, .stlb, .stlh, .ldaex, .ldaexb, .ldaexh, .stlex, .stlexb, .stlexh, .tt, .sg, .bxns, .blxns, .vlstm, .vlldm => true,
        else => isV81mOnly(i),
    };
}

/// What ARMv8-M has and ARMv8-A's T32 does not: the Security
/// Extension's instructions (the acquire/release forms the two share).
fn isV8mSecurity(i: Insn) bool {
    return switch (i.op) {
        .tt, .sg, .bxns, .blxns, .vlstm, .vlldm => true,
        else => isV81mOnly(i),
    };
}

/// The ARMv8-A additions no M profile has: CRC32 and the doubleword
/// acquire/release exclusives.
fn isV8aOnly(i: Insn) bool {
    return switch (i.op) {
        .crc32, .ldaexd, .stlexd => true,
        else => false,
    };
}

/// The ARMv8.1-M additions.
fn isV81mOnly(i: Insn) bool {
    return switch (i.op) {
        .csel, .wls, .dls, .le, .bf, .clrm, .vscclrm => true,
        else => false,
    };
}

/// Is a (fully decoded) instruction in ARMv8-M Baseline? DDI 0553, C1: the
/// ARMv6-M set plus CBZ/CBNZ, and among the 32-bit encodings BL, B (T4, not
/// the conditional T3), MOVW, MOVT, SDIV, UDIV, the barriers, MRS/MSR, UDF,
/// the word/byte/halfword exclusives and the v8-M additions.
fn v8mBaseHas(i: Insn) bool {
    if (i.len == 4) return switch (i.op) {
        .bl, .mrs, .msr, .dmb, .dsb, .isb, .udf, .movw, .movt, .sdiv, .udiv, .clrex => true,
        .ldrex, .ldrexb, .ldrexh, .strex, .strexb, .strexh => true,
        .b => i.cond == .al,
        else => isV8mOnly(i),
    };
    return switch (i.op) {
        .it => false,
        else => true,
    };
}

fn undef(raw: u32, len: u8) Insn {
    return .{ .op = .undefined, .len = len, .raw = raw };
}

// -- 16-bit ------------------------------------------------------------------

fn decode16(hw: u16, in_it: bool) Insn {
    const x: u32 = hw;
    var i = Insn{ .op = .undefined, .len = 2, .raw = x };
    // Outside an IT block, the 16-bit data-processing forms set flags.
    const s = !in_it;

    switch (bits(x, 15, 10)) {
        // Shift (immediate), add, subtract, move, compare. A5.2.1
        0b000000...0b001111 => {
            const opc = bits(x, 13, 9);
            switch (opc) {
                0b00000...0b01011 => {
                    // LSL/LSR/ASR (immediate); LSL #0 is MOVS.
                    const t: u2 = @intCast(bits(x, 12, 11));
                    const imm5: u5 = @intCast(bits(x, 10, 6));
                    i.rd = r3(x, 0);
                    i.s = s;
                    if (t == 0 and imm5 == 0) {
                        i.op = .mov;
                        i.op2 = .{ .reg = .{ .rm = r3(x, 3) } };
                    } else {
                        i.op = switch (t) {
                            0 => .lsl,
                            1 => .lsr,
                            else => .asr,
                        };
                        i.op2 = .{ .reg = .{ .rm = r3(x, 3), .shift = decodeImmShift(t, imm5) } };
                    }
                },
                0b01100, 0b01101 => {
                    i.op = if (opc == 0b01100) .add else .sub;
                    i.s = s;
                    i.rd = r3(x, 0);
                    i.rn = r3(x, 3);
                    i.op2 = .{ .reg = .{ .rm = r3(x, 6) } };
                },
                0b01110, 0b01111 => {
                    i.op = if (opc == 0b01110) .add else .sub;
                    i.s = s;
                    i.rd = r3(x, 0);
                    i.rn = r3(x, 3);
                    i.op2 = .{ .imm = .{ .value = bits(x, 8, 6) } };
                },
                else => {
                    const rdn = r3(x, 8);
                    const imm8 = bits(x, 7, 0);
                    i.op2 = .{ .imm = .{ .value = imm8 } };
                    switch (bits(x, 12, 11)) {
                        0 => {
                            i.op = .mov;
                            i.s = s;
                            i.rd = rdn;
                        },
                        1 => {
                            i.op = .cmp;
                            i.s = true;
                            i.rn = rdn;
                        },
                        2 => {
                            i.op = .add;
                            i.s = s;
                            i.rd = rdn;
                            i.rn = rdn;
                        },
                        else => {
                            i.op = .sub;
                            i.s = s;
                            i.rd = rdn;
                            i.rn = rdn;
                        },
                    }
                },
            }
        },
        // Data processing. A5.2.2
        0b010000 => {
            const rdn = r3(x, 0);
            const rm = r3(x, 3);
            i.s = s;
            i.rd = rdn;
            i.rn = rdn;
            i.op2 = .{ .reg = .{ .rm = rm } };
            switch (bits(x, 9, 6)) {
                0b0000 => i.op = .@"and",
                0b0001 => i.op = .eor,
                0b0010, 0b0011, 0b0100, 0b0111 => {
                    const t: ShiftType = switch (bits(x, 9, 6)) {
                        0b0010 => .lsl,
                        0b0011 => .lsr,
                        0b0100 => .asr,
                        else => .ror,
                    };
                    i.op = switch (t) {
                        .lsl => .lsl,
                        .lsr => .lsr,
                        .asr => .asr,
                        else => .ror,
                    };
                    i.op2 = .{ .reg_shift = .{ .rm = rdn, .rs = rm, .t = t } };
                },
                0b0101 => i.op = .adc,
                0b0110 => i.op = .sbc,
                0b1000 => {
                    i.op = .tst;
                    i.s = true;
                },
                0b1001 => {
                    // RSBS Rd, Rn, #0 -- NEG.
                    i.op = .rsb;
                    i.rn = rm;
                    i.op2 = .{ .imm = .{ .value = 0 } };
                },
                0b1010 => {
                    i.op = .cmp;
                    i.s = true;
                },
                0b1011 => {
                    i.op = .cmn;
                    i.s = true;
                },
                0b1100 => i.op = .orr,
                0b1101 => {
                    // MULS Rdm, Rn, Rdm
                    i.op = .mul;
                    i.rn = rm;
                    i.rm = rdn;
                    i.op2 = .none;
                },
                0b1110 => i.op = .bic,
                0b1111 => {
                    i.op = .mvn;
                    i.rn = 0;
                },
                else => unreachable,
            }
        },
        // Special data instructions and branch and exchange. A5.2.3
        0b010001 => {
            const rdn: u4 = @intCast((bits(x, 7, 7) << 3) | bits(x, 2, 0));
            const rm = reg(x, 3);
            switch (bits(x, 9, 8)) {
                0 => {
                    i.op = .add;
                    i.rd = rdn;
                    i.rn = rdn;
                    i.op2 = .{ .reg = .{ .rm = rm } };
                },
                1 => {
                    i.op = .cmp;
                    i.s = true;
                    i.rn = rdn;
                    i.op2 = .{ .reg = .{ .rm = rm } };
                },
                2 => {
                    i.op = .mov;
                    i.rd = rdn;
                    i.op2 = .{ .reg = .{ .rm = rm } };
                },
                else => {
                    // Bits 2:0 should be zero; bits 1:0 are ignored, as
                    // capstone and the hardware do. Bit 2 set is ARMv8-M's
                    // BXNS/BLXNS, whose bits 1:0 must be zero.
                    if (bit(x, 2) != 0) {
                        if (bits(x, 1, 0) != 0) return undef(x, 2);
                        i.op = if (bit(x, 7) == 1) .blxns else .bxns;
                        i.rm = rm;
                        return i;
                    }
                    i.op = if (bit(x, 7) == 1) .blx else .bx;
                    i.rm = rm;
                },
            }
        },
        // LDR (literal)
        0b010010, 0b010011 => {
            i.op = .ldr;
            i.ra = r3(x, 8);
            i.mem = .{ .rn = PC, .offset = .{ .imm = @intCast(bits(x, 7, 0) << 2) }, .literal = true };
        },
        // Load/store single data item, register offset. A5.2.4
        0b010100...0b010111 => {
            const ops = [_]struct { Op, u8, bool }{
                .{ .str, 4, false }, .{ .strh, 2, false }, .{ .strb, 1, false }, .{ .ldrsb, 1, true },
                .{ .ldr, 4, false }, .{ .ldrh, 2, false }, .{ .ldrb, 1, false }, .{ .ldrsh, 2, true },
            };
            const e = ops[bits(x, 11, 9)];
            i.op = e[0];
            i.ra = r3(x, 0);
            i.mem = .{ .rn = r3(x, 3), .offset = .{ .reg = .{ .rm = r3(x, 6) } }, .size = e[1], .signed = e[2] };
        },
        // Load/store, immediate offset.
        0b011000...0b011111 => {
            const load = bit(x, 11) == 1;
            const byte = bit(x, 12) == 1;
            const imm5 = bits(x, 10, 6);
            i.op = if (byte) (if (load) .ldrb else .strb) else (if (load) .ldr else .str);
            i.ra = r3(x, 0);
            i.mem = .{
                .rn = r3(x, 3),
                .offset = .{ .imm = @intCast(if (byte) imm5 else imm5 << 2) },
                .size = if (byte) 1 else 4,
            };
        },
        0b100000...0b100011 => {
            i.op = if (bit(x, 11) == 1) .ldrh else .strh;
            i.ra = r3(x, 0);
            i.mem = .{ .rn = r3(x, 3), .offset = .{ .imm = @intCast(bits(x, 10, 6) << 1) }, .size = 2 };
        },
        0b100100...0b100111 => {
            i.op = if (bit(x, 11) == 1) .ldr else .str;
            i.ra = r3(x, 8);
            i.mem = .{ .rn = SP, .offset = .{ .imm = @intCast(bits(x, 7, 0) << 2) } };
        },
        // ADR
        0b101000, 0b101001 => {
            i.op = .adr;
            i.rd = r3(x, 8);
            i.imm = bits(x, 7, 0) << 2;
        },
        // ADD (SP plus immediate)
        0b101010, 0b101011 => {
            i.op = .add;
            i.rd = r3(x, 8);
            i.rn = SP;
            i.op2 = .{ .imm = .{ .value = bits(x, 7, 0) << 2 } };
        },
        // Miscellaneous 16-bit instructions. A5.2.5
        0b101100...0b101111 => return decodeMisc16(x),
        // STM / LDM
        0b110000...0b110011 => {
            const rn = r3(x, 8);
            const list: u16 = @intCast(bits(x, 7, 0));
            if (list == 0) return undef(x, 2);
            i.rn = rn;
            i.list = list;
            if (bit(x, 11) == 1) {
                i.op = .ldm;
                // Writeback unless the base is in the list.
                i.wback = (list >> rn) & 1 == 0;
            } else {
                i.op = .stm;
                i.wback = true;
            }
        },
        // Conditional branch, and supervisor call. A5.2.6
        0b110100...0b110111 => {
            const cond = bits(x, 11, 8);
            if (cond == 0b1110) {
                i.op = .udf;
                i.imm = bits(x, 7, 0);
            } else if (cond == 0b1111) {
                i.op = .svc;
                i.imm = bits(x, 7, 0);
            } else {
                i.op = .b;
                i.cond = @enumFromInt(cond);
                i.imm = sext(bits(x, 7, 0) << 1, 9);
            }
        },
        // Unconditional branch
        0b111000, 0b111001 => {
            i.op = .b;
            i.imm = sext(bits(x, 10, 0) << 1, 12);
        },
        else => {},
    }
    return i;
}

fn decodeMisc16(x: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 2, .raw = x };
    const opc = bits(x, 11, 5);
    switch (opc) {
        0b0000000...0b0000011 => {
            i.op = .add;
            i.rd = SP;
            i.rn = SP;
            i.op2 = .{ .imm = .{ .value = bits(x, 6, 0) << 2 } };
        },
        0b0000100...0b0000111 => {
            i.op = .sub;
            i.rd = SP;
            i.rn = SP;
            i.op2 = .{ .imm = .{ .value = bits(x, 6, 0) << 2 } };
        },
        0b0001000...0b0001111, 0b0011000...0b0011111, 0b1001000...0b1001111, 0b1011000...0b1011111 => {
            i.op = if (bit(x, 11) == 1) .cbnz else .cbz;
            i.rn = r3(x, 0);
            i.imm = (bits(x, 9, 9) << 6) | (bits(x, 7, 3) << 1);
        },
        0b0010000...0b0010111 => {
            i.op = switch (bits(x, 7, 6)) {
                0 => .sxth,
                1 => .sxtb,
                2 => .uxth,
                else => .uxtb,
            };
            i.rd = r3(x, 0);
            i.rm = r3(x, 3);
        },
        0b0100000...0b0101111 => {
            i.op = .push;
            i.list = @intCast(bits(x, 7, 0) | (bits(x, 8, 8) << 14));
            if (i.list == 0) return undef(x, 2);
        },
        0b0110010 => {
            // SETEND: 1011 0110 0101 E000.
            if (x & 0xfff7 != 0xb650) return undef(x, 2);
            i.op = .setend;
            i.imm = bits(x, 3, 3);
        },
        0b0110011 => {
            // CPS: bit 4 is `im`, bits 1:0 are I and F.
            if (bits(x, 3, 3) != 0 or bits(x, 2, 2) != 0) return undef(x, 2);
            i.op = if (bit(x, 4) == 1) .cpsid else .cpsie;
            i.imm = bits(x, 1, 0);
        },
        0b1010000...0b1010111 => {
            i.op = switch (bits(x, 7, 6)) {
                0 => .rev,
                1 => .rev16,
                3 => .revsh,
                else => return undef(x, 2),
            };
            i.rd = r3(x, 0);
            i.rm = r3(x, 3);
        },
        0b1100000...0b1101111 => {
            i.op = .pop;
            i.list = @intCast(bits(x, 7, 0) | (bits(x, 8, 8) << 15));
            if (i.list == 0) return undef(x, 2);
        },
        0b1110000...0b1110111 => {
            i.op = .bkpt;
            i.imm = bits(x, 7, 0);
        },
        0b1111000...0b1111111 => {
            const mask = bits(x, 3, 0);
            if (mask != 0) {
                // A base condition of 1111 is UNPREDICTABLE.
                if (bits(x, 7, 4) == 0b1111) return undef(x, 2);
                i.op = .it;
                i.imm = bits(x, 7, 4);
                i.imm2 = mask;
            } else {
                i.op = switch (bits(x, 7, 4)) {
                    0 => .nop,
                    1 => .yield,
                    2 => .wfe,
                    3 => .wfi,
                    4 => .sev,
                    // Unallocated hints execute as NOP.
                    else => .nop,
                };
            }
        },
        else => {},
    }
    return i;
}

// -- 32-bit ------------------------------------------------------------------

fn decode32(h1: u16, h2: u16) Insn {
    const hw1: u32 = h1;
    const hw2: u32 = h2;
    const raw = (hw1 << 16) | hw2;
    const op1 = bits(hw1, 12, 11);
    const op2 = bits(hw1, 10, 4);

    // VLSTM/VLLDM (ARMv8-M): in the coprocessor space, but not FP data.
    if (hw1 & 0xffe0 == 0xec20 and hw2 == 0x0a00) {
        return .{ .op = if (bit(hw1, 4) == 1) .vlldm else .vlstm, .len = 4, .raw = raw, .rn = reg(hw1, 0) };
    }
    // VSCCLRM (ARMv8.1-M): 1110 1100 1D01 1111 | Vd 101 sz imm8.
    if (hw1 & 0xffbf == 0xec9f and hw2 & 0x0e00 == 0x0a00) {
        const dp = bit(hw2, 8) == 1;
        const d: u32 = bits(hw2, 15, 12);
        const dbit: u32 = bit(hw1, 6);
        const imm8 = bits(hw2, 7, 0);
        const first = if (dp) (dbit << 4 | d) * 2 else d << 1 | dbit;
        const count = if (dp) imm8 & ~@as(u32, 1) else imm8;
        if (count == 0 or first + count > 64 or (dp and imm8 & 1 != 0)) return undef(raw, 4);
        return .{ .op = .vscclrm, .len = 4, .raw = raw, .rd = 0, .imm = first, .imm2 = count };
    }
    // The coprocessor space (111x 11xx): the FPU's coprocessors 10/11.
    if (hw1 & 0xec00 == 0xec00) return coprocessor(hw1, hw2, raw, all_fp);

    return switch (op1) {
        0b01 => if (bits(op2, 6, 5) == 0b00)
            (if (bit(op2, 2) == 0) ldmStm(hw1, hw2, raw) else dualExclusiveTable(hw1, hw2, raw))
        else if (bits(op2, 6, 5) == 0b01)
            dpShiftedReg(hw1, hw2, raw)
        else
            undef(raw, 4), // coprocessor
        0b10 => if (bit(hw2, 15) == 0)
            (if (bit(op2, 5) == 0) dpModifiedImm(hw1, hw2, raw) else dpPlainImm(hw1, hw2, raw))
        else
            branchMisc(hw1, hw2, raw),
        0b11 => if (bits(op2, 6, 4) == 0b000 or bits(op2, 6, 4) == 0b001)
            loadStoreSingle(hw1, hw2, raw)
        else if (bits(op2, 6, 4) == 0b010)
            dpRegister(hw1, hw2, raw)
        else if (bits(op2, 6, 3) == 0b0110)
            multiply(hw1, hw2, raw)
        else if (bits(op2, 6, 3) == 0b0111)
            longMultiply(hw1, hw2, raw)
        else
            undef(raw, 4),
        else => unreachable,
    };
}

fn ldmStm(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    // CLRM (ARMv8.1-M) is LDMIA with Rn = PC, no writeback.
    if (hw1 == 0xe89f) {
        if (hw2 & (1 << 13) != 0 or hw2 == 0) return undef(raw, 4);
        i.op = .clrm;
        i.list = @intCast(hw2);
        return i;
    }
    const opc = bits(hw1, 8, 7);
    const load = bit(hw1, 4) == 1;
    const w = bit(hw1, 5) == 1;
    const rn = reg(hw1, 0);
    const list: u16 = @intCast(hw2);
    i.rn = rn;
    i.list = list;
    i.wback = w;
    switch (opc) {
        0b01 => {
            if (load and w and rn == SP) {
                i.op = .pop;
                i.wback = false;
            } else i.op = if (load) .ldm else .stm;
        },
        0b10 => {
            if (!load and w and rn == SP) {
                i.op = .push;
                i.wback = false;
            } else i.op = if (load) .ldmdb else .stmdb;
        },
        else => return undef(raw, 4),
    }
    return i;
}

fn dualExclusiveTable(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    const p = bit(hw1, 8) == 1;
    const u = bit(hw1, 7) == 1;
    const w = bit(hw1, 5) == 1;
    const load = bit(hw1, 4) == 1;
    const rn = reg(hw1, 0);

    // SG sits in the (UNPREDICTABLE) LDRD-literal-with-writeback space.
    if (raw == 0xe97f_e97f) {
        i.op = .sg;
        return i;
    }
    if (p or w) {
        const imm: i32 = @intCast(bits(hw2, 7, 0) << 2);
        i.op = if (load) .ldrd else .strd;
        i.ra = reg(hw2, 12);
        i.rm = reg(hw2, 8);
        i.mem = .{
            .rn = rn,
            .offset = .{ .imm = if (u) imm else -imm },
            .index = p,
            .wback = w,
            .size = 8,
            .literal = rn == PC,
        };
        return i;
    }
    switch (bits(hw1, 8, 7)) {
        0b00 => {
            // LDREX / STREX, word, imm8*4. SP or PC as a transfer or status
            // register is UNPREDICTABLE (and is ARMv8-M's TT when it is PC).
            if (!load and reg(hw2, 12) == PC and bits(hw2, 5, 0) == 0) {
                // TT{A}{T} Rd, Rn: bit 7 A (alternate domain), bit 6 T
                // (unprivileged).
                i.op = .tt;
                i.rn = rn;
                i.rd = reg(hw2, 8);
                i.imm = bits(hw2, 7, 6);
                if (i.rd >= SP or rn == PC) return undef(raw, 4);
                return i;
            }
            i.op = if (load) .ldrex else .strex;
            i.ra = reg(hw2, 12);
            i.rd = reg(hw2, 8);
            if (i.ra >= SP or (!load and i.rd >= SP)) return undef(raw, 4);
            // LDREX's bits 11:8 are should-be-one; QEMU (and LLVM) decode
            // nothing else.
            if (load and i.rd != 0xf) return undef(raw, 4);
            i.mem = .{ .rn = rn, .offset = .{ .imm = @intCast(bits(hw2, 7, 0) << 2) } };
        },
        0b01 => {
            const op3 = bits(hw2, 7, 4);
            i.rn = rn;
            if (load) {
                switch (op3) {
                    0b0000 => {
                        i.op = .tbb;
                        i.rm = reg(hw2, 0);
                    },
                    0b0001 => {
                        i.op = .tbh;
                        i.rm = reg(hw2, 0);
                    },
                    0b0100, 0b0101 => {
                        if (bits(hw2, 11, 8) != 0xf or bits(hw2, 3, 0) != 0xf) return undef(raw, 4);
                        i.op = if (op3 == 0b0100) .ldrexb else .ldrexh;
                        i.ra = reg(hw2, 12);
                        i.mem = .{ .rn = rn, .size = if (op3 == 0b0100) 1 else 2 };
                    },
                    0b0111 => {
                        // LDREXD Rt, Rt2, [Rn] (A profile): Rt Rt2 0111 1111.
                        if (bits(hw2, 3, 0) != 0xf) return undef(raw, 4);
                        i.op = .ldrexd;
                        i.ra = reg(hw2, 12);
                        i.rm = reg(hw2, 8);
                        if (i.ra >= SP or i.rm >= SP or i.ra == i.rm or rn == PC) return undef(raw, 4);
                        i.mem = .{ .rn = rn, .size = 8 };
                    },
                    0b1111 => {
                        // LDAEXD Rt, Rt2, [Rn] (ARMv8-A): Rt Rt2 1111 1111.
                        if (bits(hw2, 3, 0) != 0xf) return undef(raw, 4);
                        i.op = .ldaexd;
                        i.ra = reg(hw2, 12);
                        i.rm = reg(hw2, 8);
                        if (i.ra == PC or i.rm == PC or i.ra == i.rm or rn == PC) return undef(raw, 4);
                        i.mem = .{ .rn = rn, .size = 8 };
                    },
                    0b1000, 0b1001, 0b1010, 0b1100, 0b1101, 0b1110 => {
                        // LDA{B,H}, LDAEX{B,H}: Rt 1111 1 ex sz 1111.
                        if (bits(hw2, 11, 8) != 0xf or bits(hw2, 3, 0) != 0xf) return undef(raw, 4);
                        const ops = [_]Op{ .ldab, .ldah, .lda, .undefined, .ldaexb, .ldaexh, .ldaex };
                        i.op = ops[op3 - 0b1000];
                        i.ra = reg(hw2, 12);
                        i.mem = .{ .rn = rn, .size = acqRelSize(op3) };
                    },
                    else => return undef(raw, 4),
                }
            } else {
                switch (op3) {
                    0b0100, 0b0101 => {
                        if (bits(hw2, 11, 8) != 0xf) return undef(raw, 4);
                        i.op = if (op3 == 0b0100) .strexb else .strexh;
                        i.ra = reg(hw2, 12);
                        i.rd = reg(hw2, 0);
                        i.mem = .{ .rn = rn, .size = if (op3 == 0b0100) 1 else 2 };
                    },
                    0b0111 => {
                        // STREXD Rd, Rt, Rt2, [Rn] (A profile): Rt Rt2 0111 Rd.
                        i.op = .strexd;
                        i.ra = reg(hw2, 12);
                        i.rm = reg(hw2, 8);
                        i.rd = reg(hw2, 0);
                        if (i.ra >= SP or i.rm >= SP or i.rd >= SP or rn == PC) return undef(raw, 4);
                        if (i.rd == rn or i.rd == i.ra or i.rd == i.rm) return undef(raw, 4);
                        i.mem = .{ .rn = rn, .size = 8 };
                    },
                    0b1000, 0b1001, 0b1010 => {
                        // STL{B,H}: Rt 1111 10 sz 1111.
                        if (bits(hw2, 11, 8) != 0xf or bits(hw2, 3, 0) != 0xf) return undef(raw, 4);
                        const ops = [_]Op{ .stlb, .stlh, .stl };
                        i.op = ops[op3 - 0b1000];
                        i.ra = reg(hw2, 12);
                        i.mem = .{ .rn = rn, .size = acqRelSize(op3) };
                    },
                    0b1111 => {
                        // STLEXD Rd, Rt, Rt2, [Rn] (ARMv8-A): Rt Rt2 1111 Rd.
                        i.op = .stlexd;
                        i.ra = reg(hw2, 12);
                        i.rm = reg(hw2, 8);
                        i.rd = reg(hw2, 0);
                        if (i.ra == PC or i.rm == PC or i.rd == PC or rn == PC) return undef(raw, 4);
                        if (i.rd == rn or i.rd == i.ra or i.rd == i.rm) return undef(raw, 4);
                        i.mem = .{ .rn = rn, .size = 8 };
                    },
                    0b1100, 0b1101, 0b1110 => {
                        // STLEX{B,H} Rd, Rt, [Rn]: Rt 1111 11 sz Rd.
                        if (bits(hw2, 11, 8) != 0xf) return undef(raw, 4);
                        const ops = [_]Op{ .stlexb, .stlexh, .stlex };
                        i.op = ops[op3 - 0b1100];
                        i.ra = reg(hw2, 12);
                        i.rd = reg(hw2, 0);
                        i.mem = .{ .rn = rn, .size = acqRelSize(op3) };
                    },
                    else => return undef(raw, 4),
                }
            }
        },
        else => return undef(raw, 4),
    }
    return i;
}

/// The access size of a load-acquire / store-release: op3 bits 1:0.
fn acqRelSize(op3: u32) u8 {
    return switch (op3 & 3) {
        0 => 1,
        1 => 2,
        else => 4,
    };
}

/// The data-processing opcode shared by the shifted-register and
/// modified-immediate forms (A5.3.1, A5.3.11), with the Rd==PC / Rn==PC
/// aliases resolved.
fn dpCommon(i: *Insn, opc: u32, s: bool, rn: u4, rd: u4) bool {
    i.s = s;
    i.rn = rn;
    i.rd = rd;
    switch (opc) {
        0b0000 => i.op = if (rd == PC and s) .tst else .@"and",
        0b0001 => i.op = .bic,
        0b0010 => i.op = if (rn == PC) .mov else .orr,
        0b0011 => i.op = if (rn == PC) .mvn else .orn,
        0b0100 => i.op = if (rd == PC and s) .teq else .eor,
        0b1000 => i.op = if (rd == PC and s) .cmn else .add,
        0b1010 => i.op = .adc,
        0b1011 => i.op = .sbc,
        0b1101 => i.op = if (rd == PC and s) .cmp else .sub,
        0b1110 => i.op = .rsb,
        else => return false,
    }
    return true;
}

fn dpShiftedReg(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    if (bit(hw2, 15) == 1) {
        // Bit 15 is zero in every data-processing form; set, it is
        // ARMv8.1-M's CSEL family: 1110 1010 0101 Rn | 10 op Rd cond Rm.
        if (hw1 & 0xfff0 != 0xea50 or bit(hw2, 14) != 0) return undef(raw, 4);
        i.op = .csel;
        i.rn = reg(hw1, 0);
        i.rd = reg(hw2, 8);
        i.rm = reg(hw2, 0);
        i.imm = bits(hw2, 13, 12);
        i.imm2 = bits(hw2, 7, 4);
        // SP anywhere, PC as Rd, and the AL/NV conditions are UNPREDICTABLE
        // (Rm == SP is MVE's shift space).
        if (i.rd == SP or i.rd == PC or i.rn == SP or i.rm == SP or i.imm2 >= 14) return undef(raw, 4);
        return i;
    }
    const imm5: u5 = @intCast((bits(hw2, 14, 12) << 2) | bits(hw2, 7, 6));
    const t: u2 = @intCast(bits(hw2, 5, 4));
    const shift = decodeImmShift(t, imm5);
    if (bits(hw1, 8, 5) == 0b0110) {
        // PKHBT/PKHTB: S must be 0, and the shift is LSL or ASR by tb.
        if (bit(hw1, 4) != 0 or bit(hw2, 4) != 0) return undef(raw, 4);
        i.op = .dsp;
        i.dsp = if (bit(hw2, 5) == 1) .pkhtb else .pkhbt;
        i.rn = reg(hw1, 0);
        i.rd = reg(hw2, 8);
        i.rm = reg(hw2, 0);
        i.imm = shift.n;
        return i;
    }
    if (!dpCommon(&i, bits(hw1, 8, 5), bit(hw1, 4) == 1, reg(hw1, 0), reg(hw2, 8))) return undef(raw, 4);
    i.op2 = .{ .reg = .{ .rm = reg(hw2, 0), .shift = shift } };
    // MOV with a shift prints as the shift.
    if (i.op == .mov and !shift.isNone()) {
        i.op = switch (shift.t) {
            .lsl => .lsl,
            .lsr => .lsr,
            .asr => .asr,
            .ror => .ror,
            .rrx => .rrx,
        };
    }
    return i;
}

fn dpModifiedImm(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    const imm12 = (bits(hw1, 10, 10) << 11) | (bits(hw2, 14, 12) << 8) | bits(hw2, 7, 0);
    if (!dpCommon(&i, bits(hw1, 8, 5), bit(hw1, 4) == 1, reg(hw1, 0), reg(hw2, 8))) return undef(raw, 4);
    i.op2 = thumbExpandImm(imm12);
    return i;
}

fn dpPlainImm(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    const rn = reg(hw1, 0);
    const rd = reg(hw2, 8);
    const imm12 = (bits(hw1, 10, 10) << 11) | (bits(hw2, 14, 12) << 8) | bits(hw2, 7, 0);
    const imm16 = (bits(hw1, 3, 0) << 12) | imm12;
    const lsb = (bits(hw2, 14, 12) << 2) | bits(hw2, 7, 6);
    const low5 = bits(hw2, 4, 0);
    i.rd = rd;
    i.rn = rn;
    switch (bits(hw1, 8, 4)) {
        0b00000 => {
            if (rn == PC) {
                i.op = .adr;
                i.imm = imm12;
            } else {
                i.op = .add;
                i.op2 = .{ .imm = .{ .value = imm12 } };
            }
        },
        0b01010 => {
            if (rn == PC) {
                i.op = .adr;
                i.imm = @bitCast(-@as(i32, @intCast(imm12)));
            } else {
                i.op = .sub;
                i.op2 = .{ .imm = .{ .value = imm12 } };
            }
        },
        0b00100 => {
            i.op = .movw;
            i.imm = imm16;
        },
        0b01100 => {
            i.op = .movt;
            i.imm = imm16;
        },
        0b10100, 0b11100 => {
            i.op = if (bits(hw1, 8, 4) == 0b10100) .sbfx else .ubfx;
            i.imm = lsb;
            i.imm2 = low5 + 1;
        },
        0b10110 => {
            if (low5 < lsb) return undef(raw, 4);
            i.op = if (rn == PC) .bfc else .bfi;
            i.imm = lsb;
            i.imm2 = low5 - lsb + 1;
        },
        0b10000, 0b10010, 0b11000, 0b11010 => {
            // SSAT/USAT, with an optional shift (sh ? ASR : LSL).
            i.op = if (bit(hw1, 7) == 0) .ssat else .usat;
            const sh: u2 = @intCast(bits(hw1, 5, 5) << 1);
            const imm5: u5 = @intCast(lsb);
            if (sh == 2 and imm5 == 0) {
                // SSAT16/USAT16: bits 5:4 of hw2 are zero.
                if (bits(hw2, 5, 4) != 0) return undef(raw, 4);
                i.op = .dsp;
                i.dsp = if (bit(hw1, 7) == 0) .ssat16 else .usat16;
                i.imm = if (i.dsp == .ssat16) bits(hw2, 3, 0) + 1 else bits(hw2, 3, 0);
                return i;
            }
            i.op2 = .{ .reg = .{ .rm = rn, .shift = decodeImmShift(sh, imm5) } };
            i.imm2 = if (i.op == .ssat) low5 + 1 else low5;
        },
        else => return undef(raw, 4),
    }
    return i;
}

fn branchMisc(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    const s = bits(hw1, 10, 10);
    const j1 = bits(hw2, 13, 13);
    const j2 = bits(hw2, 11, 11);
    const op = bits(hw1, 10, 4);

    switch (bits(hw2, 14, 12)) {
        0b000, 0b010 => {
            if (bits(op, 5, 3) != 0b111) {
                // B<c>.W, T3.
                i.op = .b;
                i.cond = @enumFromInt(bits(hw1, 9, 6));
                const imm = (s << 20) | (j2 << 19) | (j1 << 18) | (bits(hw1, 5, 0) << 12) | (bits(hw2, 10, 0) << 1);
                i.imm = sext(imm, 21);
                return i;
            }
            if (bits(hw2, 14, 12) == 0b010) {
                if (op == 0b1111111) {
                    i.op = .udf;
                    i.imm = (bits(hw1, 3, 0) << 12) | bits(hw2, 11, 0);
                }
                return i;
            }
            switch (op) {
                0b0111000, 0b0111001 => {
                    // MSR: 1111 0011 100 0 Rn | 10 0 0 mask 0 0 SYSm.
                    if (bit(hw1, 4) != 0 or bits(hw2, 9, 8) != 0 or bit(hw2, 13) != 0) return undef(raw, 4);
                    if (!anySysm(bits(hw2, 7, 0))) return undef(raw, 4);
                    i.op = .msr;
                    i.rn = reg(hw1, 0);
                    i.imm = bits(hw2, 7, 0);
                    i.imm2 = bits(hw2, 11, 10);
                },
                0b0111010 => i.op = switch (bits(hw2, 7, 0)) {
                    1 => .yield,
                    2 => .wfe,
                    3 => .wfi,
                    4 => .sev,
                    else => .nop,
                },
                0b0111011 => {
                    i.op = switch (bits(hw2, 7, 4)) {
                        0b0010 => .clrex,
                        0b0100 => .dsb,
                        0b0101 => .dmb,
                        0b0110 => .isb,
                        else => .undefined,
                    };
                    i.imm = bits(hw2, 3, 0); // barrier option
                },
                0b0111110, 0b0111111 => {
                    // MRS: 1111 0011 1110 1111 | 10 0 0 Rd SYSm.
                    if (hw1 & 0x1f != 0xf or bit(hw2, 13) != 0) return undef(raw, 4);
                    if (!anySysm(bits(hw2, 7, 0))) return undef(raw, 4);
                    i.op = .mrs;
                    i.rd = reg(hw2, 8);
                    i.imm = bits(hw2, 7, 0);
                },
                else => {},
            }
        },
        0b001, 0b011, 0b101, 0b111 => {
            const bit_i1 = ~(j1 ^ s) & 1;
            const bit_i2 = ~(j2 ^ s) & 1;
            const imm = (s << 24) | (bit_i1 << 23) | (bit_i2 << 22) | (bits(hw1, 9, 0) << 12) | (bits(hw2, 10, 0) << 1);
            i.op = if (bit(hw2, 14) == 1) .bl else .b;
            i.imm = sext(imm, 25);
        },
        else => {
            // BLX (immediate), to A32: A profile only (bit 0 is H, zero).
            if (bit(hw2, 0) == 0 and bit(hw2, 14) == 1) {
                const bit_i1 = ~(j1 ^ s) & 1;
                const bit_i2 = ~(j2 ^ s) & 1;
                const imm = (s << 24) | (bit_i1 << 23) | (bit_i2 << 22) | (bits(hw1, 9, 0) << 12) | (bits(hw2, 10, 0) << 1);
                i.op = .blx_i;
                i.imm = sext(imm, 25);
                return i;
            }
            // The M profile's space holds ARMv8.1-M's loop and branch-future
            // instructions instead.
            if (bit(hw2, 0) != 1 or bits(hw2, 14, 13) == 0b01) return i;
            const boff = bits(hw1, 10, 7);
            const lob_imm = ((bits(hw2, 10, 1) << 1) | bits(hw2, 11, 11)) << 1;
            if (boff != 0) {
                // BF, BFX, BFL, BFLX, BFCSEL: hints; execution may ignore
                // them (the branch still happens where it is written).
                i.op = .bf;
                return i;
            }
            if (bits(hw1, 6, 4) == 0b100 and hw2 == 0xe001) {
                i.op = .dls;
                i.rn = reg(hw1, 0);
            } else if (bits(hw1, 6, 4) == 0b100 and hw2 & 0xf001 == 0xc001) {
                i.op = .wls;
                i.rn = reg(hw1, 0);
                i.imm = lob_imm;
            } else if (hw1 & 0xffdf == 0xf00f and hw2 & 0xf001 == 0xc001) {
                i.op = .le;
                i.imm = lob_imm;
                i.imm2 = bit(hw1, 5);
            } else return i;
            if ((i.op == .dls or i.op == .wls) and (i.rn == SP or i.rn == PC)) return undef(raw, 4);
        },
    }
    return i;
}

/// The special registers MRS and MSR can name. Anything else is
/// UNPREDICTABLE, and treated as undefined rather than guessed at. The plain
/// decoder (no profile) accepts every one some profile has.
fn anySysm(sysm: u32) bool {
    return switch (sysm) {
        0...3, 5...11, 16...20, 0x88...0x8b, 0x90, 0x91, 0x93, 0x94, 0x98 => true,
        else => false,
    };
}

/// ...and on `profile`: ARMv8-M adds MSPLIM/PSPLIM (10, 11) and, with the
/// Security Extension, the non-secure aliases (0x88 on); Baseline has no
/// BASEPRI or FAULTMASK.
pub fn validSysm(profile: Profile, sysm: u32) bool {
    if (!anySysm(sysm)) return false;
    return switch (profile) {
        // The A profile's MRS/MSR name CPSR, SPSR and the banked
        // registers, not the M profile's numbered specials.
        .a_v4t, .a_v5te, .a_v7a, .a_v8a => false,
        .v6m, .v7m, .v7em => sysm < 10 or (sysm >= 16 and sysm <= 20),
        .v8m_main, .v81m_main => true,
        .v8m_base => switch (sysm) {
            17, 18, 19, 0x91, 0x93 => false,
            else => true,
        },
    };
}

fn loadStoreSingle(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    const signed = bit(hw1, 8) == 1;
    const pos12 = bit(hw1, 7) == 1;
    const size_bits = bits(hw1, 6, 5);
    const load = bit(hw1, 4) == 1;
    const rn = reg(hw1, 0);
    const rt = reg(hw2, 12);

    if (size_bits == 0b11) return undef(raw, 4);
    if (!load and signed) return undef(raw, 4);
    const size: u8 = @as(u8, 1) << @intCast(size_bits);
    if (signed and size == 4) return undef(raw, 4);

    i.op = if (load) switch (size) {
        1 => if (signed) .ldrsb else .ldrb,
        2 => if (signed) .ldrsh else .ldrh,
        else => .ldr,
    } else switch (size) {
        1 => .strb,
        2 => .strh,
        else => .str,
    };
    i.ra = rt;
    i.mem = .{ .rn = rn, .size = size, .signed = signed };

    if (load and rn == PC) {
        const imm: i32 = @intCast(bits(hw2, 11, 0));
        i.mem.offset = .{ .imm = if (pos12) imm else -imm };
        i.mem.literal = true;
    } else if (pos12) {
        i.mem.offset = .{ .imm = @intCast(bits(hw2, 11, 0)) };
    } else if (bit(hw2, 11) == 1) {
        const imm: i32 = @intCast(bits(hw2, 7, 0));
        const p = bit(hw2, 10) == 1;
        const u = bit(hw2, 9) == 1;
        const w = bit(hw2, 8) == 1;
        if (!p and !w) return undef(raw, 4);
        i.mem.offset = .{ .imm = if (u) imm else -imm };
        i.mem.index = p;
        i.mem.wback = w;
        i.mem.unpriv = p and u and !w;
    } else if (bits(hw2, 11, 6) == 0) {
        i.mem.offset = .{ .reg = .{ .rm = reg(hw2, 0), .lsl = @intCast(bits(hw2, 5, 4)) } };
    } else return undef(raw, 4);

    // A byte or halfword load to PC is a preload hint -- in the offset
    // forms only. With writeback, or the unprivileged form, it is still a
    // load (an UNPREDICTABLE one).
    if (load and rt == PC and size != 4 and !i.mem.wback and !i.mem.unpriv) {
        i.op = .pld;
    }
    return i;
}

fn dpRegister(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    if (bits(hw2, 15, 12) != 0b1111) return undef(raw, 4);
    const op1 = bits(hw1, 7, 4);
    const op2 = bits(hw2, 7, 4);
    const rn = reg(hw1, 0);
    const rd = reg(hw2, 8);
    const rm = reg(hw2, 0);
    i.rd = rd;
    i.rn = rn;
    i.rm = rm;

    if (op2 == 0 and op1 < 0b1000) {
        const t: ShiftType = switch (op1 >> 1) {
            0 => .lsl,
            1 => .lsr,
            2 => .asr,
            else => .ror,
        };
        i.op = switch (t) {
            .lsl => .lsl,
            .lsr => .lsr,
            .asr => .asr,
            else => .ror,
        };
        i.s = op1 & 1 == 1;
        i.op2 = .{ .reg_shift = .{ .rm = rn, .rs = rm, .t = t } };
        return i;
    }
    if (op1 < 0b1000 and bit(op2, 3) == 1) {
        // Extend (and add). Rotation in bits 5:4, in bytes.
        i.imm = bits(hw2, 5, 4) * 8;
        const add = rn != PC;
        i.op = switch (op1) {
            0b0000 => if (add) .sxtah else .sxth,
            0b0001 => if (add) .uxtah else .uxth,
            0b0010, 0b0011 => blk: {
                i.dsp = if (op1 == 0b0010) (if (add) .sxtab16 else .sxtb16) else (if (add) .uxtab16 else .uxtb16);
                break :blk .dsp;
            },
            0b0100 => if (add) .sxtab else .sxtb,
            0b0101 => if (add) .uxtab else .uxtb,
            else => return undef(raw, 4),
        };
        return i;
    }
    if (op1 >= 0b1000 and bit(op2, 3) == 0) {
        // SIMD add/subtract. op2 bit 2 is U; bits 1:0 plain/saturating/halving.
        const shape: u8 = switch (bits(hw1, 6, 4)) {
            0b001 => 0, // add16
            0b010 => 1, // asx
            0b110 => 2, // sax
            0b101 => 3, // sub16
            0b000 => 4, // add8
            0b100 => 5, // sub8
            else => return undef(raw, 4),
        };
        const k = bits(op2, 1, 0);
        if (k == 3) return undef(raw, 4);
        const kind: u8 = @intCast(k + 3 * bits(op2, 2, 2));
        i.op = .dsp;
        i.dsp = @enumFromInt(kind * 6 + shape);
        return i;
    }
    if (bits(op1, 3, 1) == 0b110 and bits(op2, 3, 2) == 0b10) {
        // CRC32{,C}{B,H,W} Rd, Rn, Rm (ARMv8-A): op1 110C, op2 10 sz.
        if (bits(op2, 1, 0) == 3) return undef(raw, 4);
        i.op = .crc32;
        i.imm = bits(op2, 1, 0) | (@as(u32, bit(op1, 0)) << 2);
        return i;
    }
    if (bits(op1, 3, 2) == 0b10 and bits(op2, 3, 2) == 0b10) {
        // Miscellaneous: Rn and Rm name the same register.
        i.op = switch (op1 & 3) {
            0b00 => blk: {
                i.dsp = switch (op2 & 3) {
                    0 => .qadd,
                    1 => .qdadd,
                    2 => .qsub,
                    else => .qdsub,
                };
                break :blk .dsp;
            },
            0b10 => blk: {
                if (op2 & 3 != 0) return undef(raw, 4);
                i.dsp = .sel;
                break :blk .dsp;
            },
            0b01 => switch (op2 & 3) {
                0 => .rev,
                1 => .rev16,
                2 => .rbit,
                else => .revsh,
            },
            0b11 => if (op2 & 3 == 0) .clz else return undef(raw, 4),
            else => return undef(raw, 4),
        };
        return i;
    }
    return undef(raw, 4);
}

fn multiply(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    i.rn = reg(hw1, 0);
    i.ra = reg(hw2, 12);
    i.rd = reg(hw2, 8);
    i.rm = reg(hw2, 0);
    if (bits(hw1, 6, 4) != 0) {
        // The DSP multiplies. Bits 7:6 of hw2 are zero throughout.
        if (bits(hw2, 7, 6) != 0) return undef(raw, 4);
        const nm = bits(hw2, 5, 4);
        const x = bit(hw2, 4) == 1;
        const acc = i.ra != PC;
        const sub_ok = bit(hw2, 5) == 0;
        i.op = .dsp;
        i.dsp = switch (bits(hw1, 6, 4)) {
            0b001 => @enumFromInt(@intFromEnum(if (acc) DspOp.smlabb else DspOp.smulbb) + ((nm & 2) | (nm & 1))),
            0b010 => if (!sub_ok) return undef(raw, 4) else if (acc) (if (x) .smladx else .smlad) else (if (x) .smuadx else .smuad),
            0b011 => if (!sub_ok) return undef(raw, 4) else if (acc) (if (x) .smlawt else .smlawb) else (if (x) .smulwt else .smulwb),
            0b100 => if (!sub_ok) return undef(raw, 4) else if (acc) (if (x) .smlsdx else .smlsd) else (if (x) .smusdx else .smusd),
            0b101 => if (!sub_ok) return undef(raw, 4) else if (acc) (if (x) .smmlar else .smmla) else (if (x) .smmulr else .smmul),
            0b110 => if (!sub_ok or !acc) return undef(raw, 4) else if (x) .smmlsr else .smmls,
            else => if (nm != 0) return undef(raw, 4) else if (acc) .usada8 else .usad8,
        };
        return i;
    }
    i.op = switch (bits(hw2, 5, 4)) {
        0 => if (i.ra == PC) .mul else .mla,
        1 => .mls,
        else => return undef(raw, 4),
    };
    return i;
}

fn longMultiply(hw1: u32, hw2: u32, raw: u32) Insn {
    var i = Insn{ .op = .undefined, .len = 4, .raw = raw };
    const op1 = bits(hw1, 6, 4);
    const op2 = bits(hw2, 7, 4);
    i.rn = reg(hw1, 0);
    i.rm = reg(hw2, 0);
    i.rd = reg(hw2, 12); // RdLo
    i.ra = reg(hw2, 8); // RdHi
    i.op = switch (op1) {
        0b000 => if (op2 == 0) .smull else return undef(raw, 4),
        0b001 => if (op2 == 0b1111) .sdiv else return undef(raw, 4),
        0b010 => if (op2 == 0) .umull else return undef(raw, 4),
        0b011 => if (op2 == 0b1111) .udiv else return undef(raw, 4),
        0b100 => if (op2 == 0) .smlal else if (op2 >> 2 == 0b10) blk: {
            i.dsp = @enumFromInt(@intFromEnum(DspOp.smlalbb) + (op2 & 3));
            break :blk .dsp;
        } else if (op2 >> 1 == 0b110) blk: {
            i.dsp = if (op2 & 1 == 1) .smlaldx else .smlald;
            break :blk .dsp;
        } else return undef(raw, 4),
        0b101 => if (op2 >> 1 == 0b110) blk: {
            i.dsp = if (op2 & 1 == 1) .smlsldx else .smlsld;
            break :blk .dsp;
        } else return undef(raw, 4),
        0b110 => if (op2 == 0) .umlal else if (op2 == 0b0110) blk: {
            i.dsp = .umaal;
            break :blk .dsp;
        } else return undef(raw, 4),
        else => return undef(raw, 4),
    };
    if (i.op == .sdiv or i.op == .udiv) {
        // Bits 15:12 are should-be-one; SP or PC anywhere is UNPREDICTABLE.
        i.rd = reg(hw2, 8);
        if (bits(hw2, 15, 12) != 0xf) return undef(raw, 4);
        for ([_]u4{ i.rd, i.rn, i.rm }) |r| if (r == SP or r == PC) return undef(raw, 4);
    }
    return i;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn d16(hw: u16) Insn {
    return decode(hw, 0, false);
}

fn d32(hw1: u16, hw2: u16) Insn {
    return decode(hw1, hw2, false);
}

test "16-bit data processing, with flags outside an IT block only" {
    // movs r0, #42
    var i = d16(0x202a);
    try testing.expectEqual(Op.mov, i.op);
    try testing.expect(i.s);
    try testing.expectEqual(42, i.op2.imm.value);
    // ...and the same encoding inside an IT block does not set flags.
    i = decode(0x202a, 0, true);
    try testing.expect(!i.s);

    // adds r1, r2, r3
    i = d16(0x18d1);
    try testing.expectEqual(Op.add, i.op);
    try testing.expectEqual(1, i.rd);
    try testing.expectEqual(2, i.rn);
    try testing.expectEqual(3, i.op2.reg.rm);

    // lsls r0, r1, #2
    i = d16(0x0088);
    try testing.expectEqual(Op.lsl, i.op);
    try testing.expectEqual(Shift{ .t = .lsl, .n = 2 }, i.op2.reg.shift);

    // lsrs r0, r1, #32 is encoded with imm5 == 0
    i = d16(0x0808);
    try testing.expectEqual(Shift{ .t = .lsr, .n = 32 }, i.op2.reg.shift);

    // negs r0, r1 (rsbs r0, r1, #0)
    i = d16(0x4248);
    try testing.expectEqual(Op.rsb, i.op);
    try testing.expectEqual(1, i.rn);
    try testing.expectEqual(0, i.op2.imm.value);

    // muls r0, r1, r0
    i = d16(0x4348);
    try testing.expectEqual(Op.mul, i.op);
    try testing.expectEqual(1, i.rn);
    try testing.expectEqual(0, i.rm);
}

test "high-register forms and branch-exchange" {
    // mov r8, sp
    var i = d16(0x46e8);
    try testing.expectEqual(Op.mov, i.op);
    try testing.expectEqual(8, i.rd);
    try testing.expectEqual(SP, i.op2.reg.rm);
    try testing.expect(!i.s);
    // bx lr
    i = d16(0x4770);
    try testing.expectEqual(Op.bx, i.op);
    try testing.expectEqual(LR, i.rm);
    // blx r3
    i = d16(0x4798);
    try testing.expectEqual(Op.blx, i.op);
    try testing.expectEqual(3, i.rm);
}

test "16-bit loads and stores" {
    // ldr r0, [pc, #8]
    var i = d16(0x4802);
    try testing.expectEqual(Op.ldr, i.op);
    try testing.expect(i.mem.literal);
    try testing.expectEqual(8, i.mem.offset.imm);
    // str r1, [r2, #4]
    i = d16(0x6051);
    try testing.expectEqual(Op.str, i.op);
    try testing.expectEqual(1, i.ra);
    try testing.expectEqual(2, i.mem.rn);
    try testing.expectEqual(4, i.mem.offset.imm);
    // ldrsh r0, [r1, r2]
    i = d16(0x5e88);
    try testing.expectEqual(Op.ldrsh, i.op);
    try testing.expect(i.mem.signed);
    try testing.expectEqual(2, i.mem.offset.reg.rm);
    // ldr r0, [sp, #16]
    i = d16(0x9804);
    try testing.expectEqual(SP, i.mem.rn);
    try testing.expectEqual(16, i.mem.offset.imm);
}

test "push, pop, cbz, it and hints" {
    // push {r4, lr}
    var i = d16(0xb510);
    try testing.expectEqual(Op.push, i.op);
    try testing.expectEqual(0x4010, i.list);
    // pop {r4, pc}
    i = d16(0xbd10);
    try testing.expectEqual(Op.pop, i.op);
    try testing.expectEqual(0x8010, i.list);
    // cbz r0, +8  (target = pc + 4 + 8)
    i = d16(0xb120);
    try testing.expectEqual(Op.cbz, i.op);
    try testing.expectEqual(8, i.imm);
    // ite eq
    i = d16(0xbf0c);
    try testing.expectEqual(Op.it, i.op);
    try testing.expectEqual(0, i.imm);
    try testing.expectEqual(0xc, i.imm2);
    // wfi
    try testing.expectEqual(Op.wfi, d16(0xbf30).op);
    // cpsid i
    i = d16(0xb672);
    try testing.expectEqual(Op.cpsid, i.op);
    try testing.expectEqual(2, i.imm);
}

test "16-bit branches" {
    // b.n -4 (e7fe is `b .`)
    var i = d16(0xe7fe);
    try testing.expectEqual(Op.b, i.op);
    try testing.expectEqual(-4, i.offset());
    // bne -8
    i = d16(0xd1fa);
    try testing.expectEqual(Cond.ne, i.cond);
    try testing.expectEqual(-12, i.offset());
    // svc #1
    i = d16(0xdf01);
    try testing.expectEqual(Op.svc, i.op);
    try testing.expectEqual(1, i.imm);
}

test "32-bit branches and bl" {
    // bl +0x100  -> f000 f880
    var i = d32(0xf000, 0xf880);
    try testing.expectEqual(Op.bl, i.op);
    try testing.expectEqual(0x100, i.offset());
    // bl -4 -> f7ff fffe
    i = d32(0xf7ff, 0xfffe);
    try testing.expectEqual(-4, i.offset());
    // beq.w +0x200 -> f000 8100
    i = d32(0xf000, 0x8100);
    try testing.expectEqual(Op.b, i.op);
    try testing.expectEqual(Cond.eq, i.cond);
    try testing.expectEqual(0x200, i.offset());
}

test "modified immediates expand, and report a carry only when rotated" {
    try testing.expectEqual(Operand2{ .imm = .{ .value = 0xab } }, thumbExpandImm(0x0ab));
    try testing.expectEqual(Operand2{ .imm = .{ .value = 0x00ab00ab } }, thumbExpandImm(0x1ab));
    try testing.expectEqual(Operand2{ .imm = .{ .value = 0xabababab } }, thumbExpandImm(0x3ab));
    // 0x80000000 is 1:0000000 rotated right by 8.
    try testing.expectEqual(Operand2{ .imm = .{ .value = 0x8000_0000, .carry = 1 } }, thumbExpandImm(0x400));
}

test "32-bit data processing" {
    // mov.w r0, #0x100 -> f44f 7080
    var i = d32(0xf44f, 0x7080);
    try testing.expectEqual(Op.mov, i.op);
    try testing.expectEqual(0x100, i.op2.imm.value);
    // movw r1, #0x1234 -> f241 2134
    i = d32(0xf241, 0x2134);
    try testing.expectEqual(Op.movw, i.op);
    try testing.expectEqual(1, i.rd);
    try testing.expectEqual(0x1234, i.imm);
    // movt r1, #0x4000 -> f2c4 0100
    i = d32(0xf2c4, 0x0100);
    try testing.expectEqual(Op.movt, i.op);
    try testing.expectEqual(0x4000, i.imm);
    // cmp.w r0, #1 -> f1b0 0f01
    i = d32(0xf1b0, 0x0f01);
    try testing.expectEqual(Op.cmp, i.op);
    // add.w r0, r1, r2, lsl #2 -> eb01 0082
    i = d32(0xeb01, 0x0082);
    try testing.expectEqual(Op.add, i.op);
    try testing.expectEqual(Shift{ .t = .lsl, .n = 2 }, i.op2.reg.shift);
    // ubfx r0, r1, #4, #8 -> f3c1 1007
    i = d32(0xf3c1, 0x1007);
    try testing.expectEqual(Op.ubfx, i.op);
    try testing.expectEqual(4, i.imm);
    try testing.expectEqual(8, i.imm2);
    // bfi r0, r1, #8, #4 -> f361 200b
    i = d32(0xf361, 0x200b);
    try testing.expectEqual(Op.bfi, i.op);
    try testing.expectEqual(8, i.imm);
    try testing.expectEqual(4, i.imm2);
}

test "32-bit multiply, divide and misc" {
    // udiv r0, r1, r2 -> fbb1 f0f2
    var i = d32(0xfbb1, 0xf0f2);
    try testing.expectEqual(Op.udiv, i.op);
    try testing.expectEqual(0, i.rd);
    try testing.expectEqual(1, i.rn);
    try testing.expectEqual(2, i.rm);
    // umull r0, r1, r2, r3 -> fba2 0103
    i = d32(0xfba2, 0x0103);
    try testing.expectEqual(Op.umull, i.op);
    try testing.expectEqual(0, i.rd);
    try testing.expectEqual(1, i.ra);
    // mla r0, r1, r2, r3 -> fb01 3002
    i = d32(0xfb01, 0x3002);
    try testing.expectEqual(Op.mla, i.op);
    try testing.expectEqual(3, i.ra);
    // clz r0, r1 -> fab1 f081
    i = d32(0xfab1, 0xf081);
    try testing.expectEqual(Op.clz, i.op);
    try testing.expectEqual(1, i.rm);
}

test "32-bit loads, stores and table branches" {
    // ldr.w r0, [r1, #0x100] -> f8d1 0100
    var i = d32(0xf8d1, 0x0100);
    try testing.expectEqual(Op.ldr, i.op);
    try testing.expectEqual(0x100, i.mem.offset.imm);
    // ldr r0, [r1], #4 -> f851 0b04
    i = d32(0xf851, 0x0b04);
    try testing.expect(!i.mem.index);
    try testing.expect(i.mem.wback);
    try testing.expectEqual(4, i.mem.offset.imm);
    // str r0, [r1, #-4]! -> f841 0d04
    i = d32(0xf841, 0x0d04);
    try testing.expectEqual(Op.str, i.op);
    try testing.expectEqual(-4, i.mem.offset.imm);
    try testing.expect(i.mem.index and i.mem.wback);
    // ldrd r0, r1, [sp, #8] -> e9dd 0102
    i = d32(0xe9dd, 0x0102);
    try testing.expectEqual(Op.ldrd, i.op);
    try testing.expectEqual(8, i.mem.offset.imm);
    // tbb [pc, r0] -> e8df f000
    i = d32(0xe8df, 0xf000);
    try testing.expectEqual(Op.tbb, i.op);
    try testing.expectEqual(PC, i.rn);
    // push.w {r4-r11, lr} -> e92d 4ff0
    i = d32(0xe92d, 0x4ff0);
    try testing.expectEqual(Op.push, i.op);
    try testing.expectEqual(0x4ff0, i.list);
}

test "system instructions" {
    // mrs r0, primask -> f3ef 8010
    var i = d32(0xf3ef, 0x8010);
    try testing.expectEqual(Op.mrs, i.op);
    try testing.expectEqual(16, i.imm);
    // msr basepri, r0 -> f380 8811
    i = d32(0xf380, 0x8811);
    try testing.expectEqual(Op.msr, i.op);
    try testing.expectEqual(17, i.imm);
    // dsb sy -> f3bf 8f4f
    try testing.expectEqual(Op.dsb, d32(0xf3bf, 0x8f4f).op);
    // udf.w -> f7f0 a000
    try testing.expectEqual(Op.udf, d32(0xf7f0, 0xa000).op);
}

test "ARMv6-M decoding keeps the v6-M set and turns the rest undefined" {
    const v6 = Profile.v6m;
    // 16-bit Thumb that v6-M has.
    try std.testing.expectEqual(Op.add, decodeFor(v6, 0x1842, 0, false).op); // adds r2, r0, r1
    try std.testing.expectEqual(Op.push, decodeFor(v6, 0xb510, 0, false).op);
    try std.testing.expectEqual(Op.wfi, decodeFor(v6, 0xbf30, 0, false).op);
    try std.testing.expectEqual(Op.cpsid, decodeFor(v6, 0xb672, 0, false).op); // cpsid i
    // 16-bit Thumb-2 additions it does not.
    try std.testing.expectEqual(Op.undefined, decodeFor(v6, 0xb100, 0, false).op); // cbz
    try std.testing.expectEqual(Op.undefined, decodeFor(v6, 0xbf08, 0, false).op); // it eq
    // The only 32-bit instructions: BL, MRS, MSR, barriers.
    try std.testing.expectEqual(Op.bl, decodeFor(v6, 0xf000, 0xf880, false).op);
    try std.testing.expectEqual(Op.mrs, decodeFor(v6, 0xf3ef, 0x8010, false).op);
    try std.testing.expectEqual(Op.msr, decodeFor(v6, 0xf380, 0x8810, false).op);
    try std.testing.expectEqual(Op.dsb, decodeFor(v6, 0xf3bf, 0x8f4f, false).op);
    try std.testing.expectEqual(Op.undefined, decodeFor(v6, 0xfb90, 0xf0f1, false).op); // sdiv
    try std.testing.expectEqual(Op.undefined, decodeFor(v6, 0xf000, 0xb800, false).op); // b.w
    try std.testing.expectEqual(Op.undefined, decodeFor(v6, 0xf851, 0x0b04, false).op); // ldr.w post
    // And the same encodings stay valid on v7-M.
    try std.testing.expectEqual(Op.cbz, decodeFor(.v7m, 0xb100, 0, false).op);
    try std.testing.expectEqual(Op.sdiv, decodeFor(.v7m, 0xfb90, 0xf0f1, false).op);
}

test "ARMv8-M additions decode, and only on v8-M" {
    const m = Profile.v8m_main;
    // Load-acquire / store-release, plain and exclusive (llvm-mc encodings).
    try testing.expectEqual(Op.lda, decodeFor(m, 0xe8d1, 0x0faf, false).op);
    try testing.expectEqual(Op.ldab, decodeFor(m, 0xe8d3, 0x2f8f, false).op);
    try testing.expectEqual(Op.stlh, decodeFor(m, 0xe8c5, 0x4f9f, false).op);
    var i = decodeFor(m, 0xe8c1, 0x0fe6, false); // stlex r6, r0, [r1]
    try testing.expectEqual(Op.stlex, i.op);
    try testing.expectEqual(6, i.rd);
    try testing.expectEqual(0, i.ra);
    try testing.expectEqual(4, i.mem.size);
    try testing.expectEqual(Op.ldaexh, decodeFor(m, 0xe8d5, 0x4fdf, false).op);
    // TT, TTT, TTA, TTAT: imm is A:T.
    i = decodeFor(m, 0xe847, 0xf6c0, false); // ttat r6, r7
    try testing.expectEqual(Op.tt, i.op);
    try testing.expectEqual(6, i.rd);
    try testing.expectEqual(7, i.rn);
    try testing.expectEqual(3, i.imm);
    try testing.expectEqual(1, decodeFor(m, 0xe843, 0xf240, false).imm); // ttt
    // SG, BXNS, BLXNS.
    try testing.expectEqual(Op.sg, decodeFor(m, 0xe97f, 0xe97f, false).op);
    i = decodeFor(m, 0x4774, 0, false);
    try testing.expectEqual(Op.bxns, i.op);
    try testing.expectEqual(LR, i.rm);
    try testing.expectEqual(Op.blxns, decodeFor(m, 0x479c, 0, false).op);
    try testing.expectEqual(Op.undefined, decodeFor(m, 0x4775, 0, false).op); // bits 1:0 set
    // MSPLIM and the _NS aliases.
    try testing.expectEqual(Op.mrs, decodeFor(m, 0xf3ef, 0x800a, false).op);
    try testing.expectEqual(Op.msr, decodeFor(m, 0xf384, 0x888b, false).op);
    try testing.expectEqual(Op.mrs, decodeFor(m, 0xf3ef, 0x8098, false).op);
    // None of it exists before v8-M.
    for ([_]Profile{ .v6m, .v7m, .v7em }) |p| {
        try testing.expectEqual(Op.undefined, decodeFor(p, 0xe8d1, 0x0faf, false).op);
        try testing.expectEqual(Op.undefined, decodeFor(p, 0xe847, 0xf6c0, false).op);
        try testing.expectEqual(Op.undefined, decodeFor(p, 0xe97f, 0xe97f, false).op);
        try testing.expectEqual(Op.undefined, decodeFor(p, 0x4774, 0, false).op);
        try testing.expectEqual(Op.undefined, decodeFor(p, 0xf3ef, 0x800a, false).op);
    }
    // The plain LDREX keeps its offset.
    i = decodeFor(m, 0xe851, 0x0f02, false); // ldrex r0, [r1, #8]
    try testing.expectEqual(Op.ldrex, i.op);
    try testing.expectEqual(8, i.mem.offset.imm);
}

test "ARMv8-M Baseline is v6-M plus a short list" {
    const b = Profile.v8m_base;
    // The additions.
    try testing.expectEqual(Op.cbz, decodeFor(b, 0xb100, 0, false).op);
    try testing.expectEqual(Op.movw, decodeFor(b, 0xf241, 0x2134, false).op);
    try testing.expectEqual(Op.movt, decodeFor(b, 0xf2c4, 0x0100, false).op);
    try testing.expectEqual(Op.sdiv, decodeFor(b, 0xfb90, 0xf0f1, false).op);
    try testing.expectEqual(Op.udiv, decodeFor(b, 0xfbb1, 0xf0f2, false).op);
    try testing.expectEqual(Op.b, decodeFor(b, 0xf000, 0xb800, false).op); // b.w
    try testing.expectEqual(Op.ldrex, decodeFor(b, 0xe851, 0x0f02, false).op);
    try testing.expectEqual(Op.strexb, decodeFor(b, 0xe8c1, 0x0f42, false).op);
    try testing.expectEqual(Op.lda, decodeFor(b, 0xe8d1, 0x0faf, false).op);
    try testing.expectEqual(Op.tt, decodeFor(b, 0xe841, 0xf000, false).op);
    try testing.expectEqual(Op.sg, decodeFor(b, 0xe97f, 0xe97f, false).op);
    try testing.expectEqual(Op.bxns, decodeFor(b, 0x4774, 0, false).op);
    try testing.expectEqual(Op.mrs, decodeFor(b, 0xf3ef, 0x800a, false).op); // msplim
    // Still not Thumb-2: no IT, no conditional B.W, no wide data processing,
    // no BASEPRI/FAULTMASK.
    try testing.expectEqual(Op.undefined, decodeFor(b, 0xbf08, 0, false).op);
    try testing.expectEqual(Op.undefined, decodeFor(b, 0xf000, 0x8100, false).op); // beq.w
    try testing.expectEqual(Op.undefined, decodeFor(b, 0xeb01, 0x0082, false).op);
    try testing.expectEqual(Op.undefined, decodeFor(b, 0xf851, 0x0b04, false).op); // ldr.w post
    try testing.expectEqual(Op.undefined, decodeFor(b, 0xf380, 0x8811, false).op); // msr basepri
    try testing.expectEqual(Op.undefined, decodeFor(b, 0xfb01, 0x3002, false).op); // mla
    // Mainline keeps DSP (as QEMU's Cortex-M33 has it).
    try testing.expectEqual(Op.dsp, decodeFor(.v8m_main, 0xfa91, 0xf002, false).op); // sadd16
    try testing.expectEqual(Op.undefined, decodeFor(.v8m_base, 0xfa91, 0xf002, false).op);
}
