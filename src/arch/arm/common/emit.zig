//! IR emitters shared by the ARM lifters (T32 and A32): temporaries and
//! arithmetic, condition codes, the flag-setting add, and the barrel
//! shifter. Each works on one block and the NZCV flag globals it is given.

const std = @import("std");
const ir = @import("../../../ir.zig");
const Block = ir.Block;
const TempRef = ir.TempRef;
const Opcode = ir.Opcode;
const decode = @import("decode.zig");
const Cond = decode.Cond;
const Shift = decode.Shift;
const ShiftType = decode.ShiftType;

/// A shifter result: the value, and its carry-out if the caller asked.
pub const Operand = struct { v: TempRef, c: ?TempRef = null };

/// The NZCV flag globals (each 0 or 1).
pub const Flags = struct { nf: TempRef, zf: TempRef, cf: TempRef, vf: TempRef };

pub const Emit = struct {
    b: *Block,
    f: Flags,

    pub fn c(self: *Emit, v: u32) !TempRef {
        return self.b.constant(.i32, v);
    }

    pub fn c64(self: *Emit, v: u64) !TempRef {
        return self.b.constant(.i64, v);
    }

    pub fn tmp(self: *Emit) !TempRef {
        return self.b.newTemp(.i32);
    }

    /// A temporary that survives a branch or label within the instruction.
    pub fn local(self: *Emit) !TempRef {
        return self.b.newLocal(.i32);
    }

    pub fn tmp64(self: *Emit) !TempRef {
        return self.b.newTemp(.i64);
    }

    pub fn bin(self: *Emit, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.binop(o, .i32, d, a, x);
        return d;
    }

    pub fn un(self: *Emit, o: Opcode, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(o, .i32, d, a);
        return d;
    }

    pub fn bin64(self: *Emit, o: Opcode, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp64();
        try self.b.binop(o, .i64, d, a, x);
        return d;
    }

    pub fn widen(self: *Emit, a: TempRef, signed: bool) !TempRef {
        const d = try self.tmp64();
        try self.b.unop(if (signed) .ext_i32_i64 else .extu_i32_i64, .i64, d, a);
        return d;
    }

    pub fn low(self: *Emit, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(.extrl_i64_i32, .i32, d, a);
        return d;
    }

    pub fn high(self: *Emit, a: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.unop(.extrh_i64_i32, .i32, d, a);
        return d;
    }

    pub fn bit(self: *Emit, a: TempRef, pos: u8) !TempRef {
        const d = try self.tmp();
        try self.b.extract(.i32, d, a, pos, 1, false);
        return d;
    }

    pub fn setcondT(self: *Emit, cond: ir.Cond, a: TempRef, x: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.setcond(.i32, cond, d, a, x);
        return d;
    }

    pub fn movcondT(self: *Emit, cond: ir.Cond, a: TempRef, x: TempRef, yes: TempRef, no: TempRef) !TempRef {
        const d = try self.tmp();
        try self.b.movcond(.i32, cond, d, a, x, yes, no);
        return d;
    }

    // -- conditions and flags ----------------------------------------------

    /// 1 if `cond` holds on the current flags, else 0.
    pub fn condTemp(self: *Emit, cond: Cond) !TempRef {
        const g = self.f;
        const one = try self.c(1);
        return switch (cond) {
            .eq => g.zf,
            .ne => self.bin(.bit_xor, g.zf, one),
            .cs => g.cf,
            .cc => self.bin(.bit_xor, g.cf, one),
            .mi => g.nf,
            .pl => self.bin(.bit_xor, g.nf, one),
            .vs => g.vf,
            .vc => self.bin(.bit_xor, g.vf, one),
            .hi => self.bin(.bit_andc, g.cf, g.zf),
            .ls => self.bin(.bit_xor, try self.bin(.bit_andc, g.cf, g.zf), one),
            .ge => self.setcondT(.eq, g.nf, g.vf),
            .lt => self.setcondT(.ne, g.nf, g.vf),
            .gt => self.bin(.bit_andc, try self.setcondT(.eq, g.nf, g.vf), g.zf),
            .le => self.bin(.bit_xor, try self.bin(.bit_andc, try self.setcondT(.eq, g.nf, g.vf), g.zf), one),
            .al, .nv => one,
        };
    }

    pub fn setNZ(self: *Emit, res: TempRef) !void {
        try self.b.binop(.shr, .i32, self.f.nf, res, try self.c(31));
        try self.b.setcond(.i32, .eq, self.f.zf, res, try self.c(0));
    }

    /// AddWithCarry(a, x, cin), setting NZCV if `s`.
    pub fn addc(self: *Emit, a: TempRef, x: TempRef, cin: TempRef, s: bool) !TempRef {
        if (!s) {
            const sum = try self.bin(.add, a, x);
            return self.bin(.add, sum, cin);
        }
        // A constant carry-in (ADD, CMN; the SUB/CMP forms go through
        // `subc`) needs no 64-bit sum: the carry out is an unsigned compare.
        const kc = self.b.temps.items[cin.index()];
        var res: TempRef = undefined;
        var carry: TempRef = undefined;
        if (kc.kind == .constant) {
            const sum = try self.bin(.add, a, x);
            res = if (kc.value & 1 == 0) sum else try self.bin(.add, sum, try self.c(1));
            carry = try self.setcondT(if (kc.value & 1 == 0) .ltu else .leu, res, a);
        } else {
            const wide = try self.bin64(.add, try self.bin64(.add, try self.widen(a, false), try self.widen(x, false)), try self.widen(cin, false));
            res = try self.low(wide);
            carry = try self.high(wide);
        }
        const ov = try self.bin(.shr, try self.bin(.bit_and, try self.bin(.bit_xor, a, res), try self.bin(.bit_xor, x, res)), try self.c(31));
        // All inputs are consumed; now commit the flags.
        try self.b.mov(.i32, self.f.cf, carry);
        try self.b.mov(.i32, self.f.vf, ov);
        try self.setNZ(res);
        return res;
    }

    /// `a - x` as AddWithCarry(a, NOT x, 1) computes it (SUB, CMP, RSB),
    /// setting NZCV if `s`: C is "no borrow", a >= x unsigned.
    pub fn subc(self: *Emit, a: TempRef, x: TempRef, s: bool) !TempRef {
        const res = try self.bin(.sub, a, x);
        if (!s) return res;
        const carry = try self.setcondT(.geu, a, x);
        const ov = try self.bin(.shr, try self.bin(.bit_and, try self.bin(.bit_xor, a, x), try self.bin(.bit_xor, a, res)), try self.c(31));
        try self.b.mov(.i32, self.f.cf, carry);
        try self.b.mov(.i32, self.f.vf, ov);
        try self.setNZ(res);
        return res;
    }

    // -- the shifter -------------------------------------------------------

    pub fn shiftImm(self: *Emit, rm: TempRef, sh: Shift, want_carry: bool) !Operand {
        const n = sh.n;
        switch (sh.t) {
            .lsl => {
                if (n == 0) return .{ .v = rm };
                return .{ .v = try self.bin(.shl, rm, try self.c(n)), .c = if (want_carry) try self.bit(rm, @intCast(32 - @as(u16, n))) else null };
            },
            .lsr => {
                if (n == 32) return .{ .v = try self.c(0), .c = if (want_carry) try self.bit(rm, 31) else null };
                return .{ .v = try self.bin(.shr, rm, try self.c(n)), .c = if (want_carry) try self.bit(rm, @intCast(n - 1)) else null };
            },
            .asr => {
                if (n == 32) return .{ .v = try self.bin(.sar, rm, try self.c(31)), .c = if (want_carry) try self.bit(rm, 31) else null };
                return .{ .v = try self.bin(.sar, rm, try self.c(n)), .c = if (want_carry) try self.bit(rm, @intCast(n - 1)) else null };
            },
            .ror => {
                const v = try self.bin(.rotr, rm, try self.c(n));
                return .{ .v = v, .c = if (want_carry) try self.bit(v, 31) else null };
            },
            .rrx => {
                const shifted = try self.bin(.shr, rm, try self.c(1));
                const v = try self.tmp();
                try self.b.deposit(.i32, v, shifted, self.f.cf, 31, 1);
                return .{ .v = v, .c = if (want_carry) try self.bit(rm, 0) else null };
            },
        }
    }

    /// A shift by the bottom byte of a register: counts of 32 and more are
    /// meaningful here (unlike the IR's shifts, which wrap), so work in 64
    /// bits with the count clamped.
    pub fn shiftReg(self: *Emit, rm: TempRef, rs: TempRef, st: ShiftType, want_carry: bool) !Operand {
        const amt = try self.bin(.bit_and, rs, try self.c(0xff));
        const zero = try self.c(0);
        var v: TempRef = undefined;
        var cy: ?TempRef = null;
        switch (st) {
            .lsl, .lsr => {
                const capped = try self.movcondT(.gtu, amt, try self.c(33), try self.c(33), amt);
                const cap64 = try self.widen(capped, false);
                const r64 = try self.widen(rm, false);
                if (st == .lsl) {
                    const s = try self.bin64(.shl, r64, cap64);
                    v = try self.low(s);
                    if (want_carry) cy = try self.bin(.bit_and, try self.high(s), try self.c(1));
                } else {
                    v = try self.low(try self.bin64(.shr, r64, cap64));
                    if (want_carry) {
                        const s = try self.bin64(.shr, try self.bin64(.shl, r64, try self.c64(1)), cap64);
                        cy = try self.bin(.bit_and, try self.low(s), try self.c(1));
                    }
                }
            },
            .asr => {
                const capped = try self.movcondT(.gtu, amt, try self.c(32), try self.c(32), amt);
                const cap64 = try self.widen(capped, false);
                const s64 = try self.widen(rm, true);
                v = try self.low(try self.bin64(.sar, s64, cap64));
                if (want_carry) {
                    const s = try self.bin64(.sar, try self.bin64(.shl, s64, try self.c64(1)), cap64);
                    cy = try self.bin(.bit_and, try self.low(s), try self.c(1));
                }
            },
            .ror, .rrx => {
                v = try self.bin(.rotr, rm, try self.bin(.bit_and, amt, try self.c(31)));
                if (want_carry) cy = try self.bit(v, 31);
            },
        }
        // A shift by zero leaves the carry alone.
        if (cy) |x| cy = try self.movcondT(.eq, amt, zero, self.f.cf, x);
        return .{ .v = v, .c = cy };
    }
};
