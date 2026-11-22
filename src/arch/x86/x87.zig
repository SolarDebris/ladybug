//! The x87 as the `x87` helper executes it (PLAN.md M14, X86-4): QEMU
//! 11's target/i386 x87 model (tcg/fpu_helper.c and translate.c's
//! gen_x87), on the 80-bit registers in `State` by physical number.
//!
//! QEMU's model, which is the oracle's and not the hardware's: there are no
//! stack faults (a push onto a full stack or a read of an empty register
//! uses what is there), C1 is never set for a rounded-up result, FLDCW
//! keeps all 16 bits, only FWAIT (and FNOP) raise #MF, FOP is not kept and
//! FDS is the data segment's selector only where QEMU stores it. The
//! transcendental instructions are in x87_trans.zig.

const std = @import("std");
const cpu = @import("cpu.zig");
const State = cpu.State;
const xf = @import("xfloat.zig");
const F80 = xf.F80;
const F32 = xf.F32;
const F64 = xf.F64;
const trans = @import("x87_trans.zig");

pub const SE: u16 = 1 << 7;
pub const B: u16 = 1 << 15;
pub const C0: u16 = 0x100;
pub const C1: u16 = 0x200;
pub const C2: u16 = 0x400;
pub const C3: u16 = 0x4000;

pub const one: u80 = 0x3fff_8000_0000_0000_0000;
pub const zero: u80 = 0;

pub fn get(s: *const State, p: u3) u80 {
    return (@as(u80, s.fpr_se[p]) << 64) | s.fpr[p];
}

pub fn put(s: *State, p: u3, v: u80) void {
    s.fpr[p] = @truncate(v);
    s.fpr_se[p] = @truncate(v >> 64);
}

fn phys(s: *const State, i: u3) u3 {
    return @truncate(s.fpstt +% i);
}

pub fn st(s: *const State, i: u3) u80 {
    return get(s, phys(s, i));
}

pub fn setSt(s: *State, i: u3, v: u80) void {
    put(s, phys(s, i), v);
}

pub fn push(s: *State) void {
    s.fpstt = (s.fpstt -% 1) & 7;
    s.fptags[s.fpstt] = 0;
}

pub fn pop(s: *State) void {
    s.fptags[s.fpstt] = 1;
    s.fpstt = (s.fpstt +% 1) & 7;
}

/// The arithmetic's environment: FCW's rounding and precision.
pub fn env(s: *const State) xf.Env {
    return xf.Env.fromFcw(s.fpuc);
}

/// QEMU's fpu_set_exception: the flags, and ES and B while any is
/// unmasked.
pub fn raise(s: *State, flags: u32) void {
    s.fpus |= @truncate(flags & 0x3f);
    if (s.fpus & (~s.fpuc & 0x3f) != 0) s.fpus |= SE | B;
}

pub fn fninit(s: *State) void {
    s.fpus = 0;
    s.fpstt = 0;
    s.fpcs = 0;
    s.fpds = 0;
    s.fpip = 0;
    s.fpdp = 0;
    s.fpuc = 0x37f;
    s.fptags = @splat(1);
}

/// FXSAVE's and FSTENV's status word: TOP in place.
pub fn fsw(s: *const State) u16 {
    return s.fsw();
}

/// What FLDENV and FXRSTOR do with a status word (QEMU's cpu_set_fpus).
pub fn setFsw(s: *State, v: u16) void {
    s.fpstt = @truncate((v >> 11) & 7);
    s.fpus = v & ~@as(u16, 0x3800) & ~B;
    if (s.fpus & SE != 0) s.fpus |= B;
}

/// FSTENV's full tag word, from the registers.
pub fn fullTags(s: *const State) u16 {
    var t: u16 = 0;
    var i: u4 = 8;
    while (i > 0) {
        i -= 1;
        t <<= 2;
        const p: u3 = @intCast(i);
        if (s.fptags[p] != 0) {
            t |= 3;
        } else {
            const e = s.fpr_se[p] & 0x7fff;
            const m = s.fpr[p];
            if (e == 0 and m == 0) {
                t |= 1;
            } else if (e == 0 or e == 0x7fff or m >> 63 == 0) t |= 2;
        }
    }
    return t;
}

// -- the operations ----------------------------------------------------------------

/// What the lifter asks of the helper: `op` is gen_x87's (`(b & 7) << 3 |
/// ModRM.reg`), `rm` ModRM.rm for a register form.
pub const Code = packed struct(u64) {
    op: u6,
    rm: u3 = 0,
    mem: bool = false,
    /// For a memory form that stores: 0 computes (and returns) the value,
    /// 1 is the step after the store (pops), 2 returns the high 16 bits
    /// of an 80-bit store.
    phase: u2 = 0,
    _: u52 = 0,
};

/// The result of ST0 op FT0 (gen_helper_fp_arith_ST0_FT0).
fn arithSt0(s: *State, op: u3, ft0: u80, e: *xf.Env) void {
    const a = st(s, 0);
    switch (op) {
        0 => setSt(s, 0, xf.add(F80, a, ft0, e)),
        1 => setSt(s, 0, xf.mul(F80, a, ft0, e)),
        2, 3 => {
            fcom(s, a, ft0, false, e);
            if (op == 3) {
                raise(s, e.flags);
                e.flags = 0;
                pop(s);
            }
        },
        4 => setSt(s, 0, xf.sub(F80, a, ft0, e)),
        5 => setSt(s, 0, xf.sub(F80, ft0, a, e)),
        6 => setSt(s, 0, xf.div(F80, a, ft0, e)),
        7 => setSt(s, 0, xf.div(F80, ft0, a, e)),
    }
}

/// ST(i) op ST0 (gen_helper_fp_arith_STN_ST0: 4 is FSUBR's encoding).
fn arithStn(s: *State, op: u3, i: u3, e: *xf.Env) void {
    const a = st(s, i);
    const b = st(s, 0);
    setSt(s, i, switch (op) {
        0 => xf.add(F80, a, b, e),
        1 => xf.mul(F80, a, b, e),
        4 => xf.sub(F80, b, a, e),
        5 => xf.sub(F80, a, b, e),
        6 => xf.div(F80, b, a, e),
        7 => xf.div(F80, a, b, e),
        else => a,
    });
}

fn fcom(s: *State, a: u80, b: u80, quiet: bool, e: *xf.Env) void {
    const r = xf.compare(F80, a, b, quiet, e);
    const cc: u16 = switch (r) {
        .less => C0,
        .equal => C3,
        .greater => 0,
        .unordered => C3 | C2 | C0,
    };
    s.fpus = (s.fpus & ~@as(u16, C3 | C2 | C0)) | cc;
}

/// FCOMI's RFLAGS: ZF PF CF.
fn fcomi(a: u80, b: u80, quiet: bool, e: *xf.Env) u64 {
    return switch (xf.compare(F80, a, b, quiet, e)) {
        .less => 1,
        .equal => 0x40,
        .greater => 0,
        .unordered => 0x45,
    };
}

fn fromInt(v: i64) u80 {
    var e: xf.Env = .{};
    return xf.fromInt(F80, v, &e);
}

/// FIST and FISTT: `bits` 16, 32 or 64; QEMU converts a 16-bit one at 32
/// bits and then checks the range (IE alone, -32768).
fn toInt(s: *State, bits: u8, trunc: bool, e: *xf.Env) u64 {
    const x = st(s, 0);
    const rc: xf.RC = if (trunc) .zero else e.rc;
    const w: u8 = if (bits == 16) 32 else bits;
    const v = xf.toInt(F80, x, w, rc, e);
    if (bits == 16) {
        const r = v orelse std.math.minInt(i32);
        if (r != @as(i16, @truncate(r))) {
            e.flags = xf.IE;
            return 0x8000;
        }
        return @as(u16, @bitCast(@as(i16, @intCast(r))));
    }
    const r = v orelse return @as(u64, 1) << @intCast(bits - 1);
    return @as(u64, @bitCast(r)) & (if (bits == 64) ~@as(u64, 0) else 0xffff_ffff);
}

/// A constant, rounded down where FCW's RC says (QEMU's fld* helpers).
fn constant(s: *const State, rm: u3) u80 {
    const rc = (s.fpuc >> 10) & 3;
    const down = rc == 1 or rc == 3;
    return switch (rm) {
        0 => one,
        1 => if (rc == 2) 0x4000_d49a_784b_cd1b_8aff else 0x4000_d49a_784b_cd1b_8afe,
        2 => if (down) 0x3fff_b8aa_3b29_5c17_f0bb else 0x3fff_b8aa_3b29_5c17_f0bc,
        3 => if (down) 0x4000_c90f_daa2_2168_c234 else 0x4000_c90f_daa2_2168_c235,
        4 => if (down) 0x3ffd_9a20_9a84_fbcf_f798 else 0x3ffd_9a20_9a84_fbcf_f799,
        5 => if (down) 0x3ffe_b172_17f7_d1cf_79ab else 0x3ffe_b172_17f7_d1cf_79ac,
        else => zero,
    };
}

fn fxam(s: *State) void {
    const x = st(s, 0);
    s.fpus &= ~@as(u16, 0x4700);
    if (x >> 79 != 0) s.fpus |= C1;
    if (s.fptags[s.fpstt] != 0) {
        s.fpus |= 0x4100;
        return;
    }
    const e: u16 = @truncate((x >> 64) & 0x7fff);
    const m: u64 = @truncate(x);
    if (e == 0x7fff) {
        if (m == 1 << 63) {
            s.fpus |= 0x500;
        } else if (m >> 63 != 0) s.fpus |= 0x100;
    } else if (e == 0) {
        s.fpus |= if (m == 0) 0x4000 else 0x4400;
    } else if (m >> 63 != 0) s.fpus |= 0x400;
}

/// Does QEMU's helper for it merge the softfloat flags into the status
/// word (save_exception_flags / merge_exception_flags)? Only those set
/// ES and B again for an exception FLDCW unmasked.
fn merges(code: Code) bool {
    const op = code.op;
    if (code.mem) return switch (op) {
        0x00...0x08, 0x10...0x17, 0x20...0x28, 0x30...0x37 => true,
        0x0a, 0x0b, 0x2a, 0x2b, 0x1a, 0x1b, 0x3a, 0x3b, 0x19, 0x29, 0x39, 0x3f => true,
        else => false,
    };
    return switch (op) {
        0x00...0x07, 0x22, 0x23, 0x32, 0x20, 0x21, 0x24...0x27, 0x30, 0x31, 0x34...0x37 => true,
        0x15, 0x33, 0x1d, 0x3d, 0x1e, 0x3e, 0x2c, 0x2d => true,
        0x0c => code.rm == 4,
        0x0e => code.rm != 2 and code.rm < 6,
        0x0f => code.rm != 3 and code.rm < 6,
        else => false,
    };
}

/// FBSTP's packed decimal (QEMU's helper_fbst_ST0): ST0 to an integer by
/// RC; 10^18 or more is the indefinite (IE alone). The low 8 bytes; the
/// flags merged here.
fn fbstLow(s: *State, e: *xf.Env) u64 {
    const bcd = fbst(s, e);
    raise(s, e.flags);
    return @truncate(bcd);
}

fn fbstHigh(s: *State) u64 {
    var e = env(s);
    return @truncate(fbst(s, &e) >> 64);
}

fn fbst(s: *State, e: *xf.Env) u80 {
    const x = st(s, 0);
    const v = xf.toInt(F80, x, 64, e.rc, e) orelse std.math.minInt(i64);
    if (v >= 1_000_000_000_000_000_000 or v <= -1_000_000_000_000_000_000) {
        e.flags = xf.IE;
        return @as(u80, 0xffff_c0) << 56;
    }
    var mag: u64 = @abs(v);
    var r: u80 = if (x >> 79 != 0) @as(u80, 0x80) << 72 else 0;
    var k: u7 = 0;
    while (k < 9 and mag != 0) : (k += 1) {
        const d = mag % 100;
        mag /= 100;
        r |= @as(u80, ((d / 10) << 4) | (d % 10)) << (8 * k);
    }
    return r;
}

/// Run one x87 instruction (or one phase of a store). `a`/`b`: a memory
/// operand's value (an 80-bit one's low and high parts), FCMOV's
/// condition. Returns the value to store, FNSTSW AX's word, or FCOMI's
/// RFLAGS bits.
pub fn exec(s: *State, code: Code, a: u64, b: u64) u64 {
    var e = env(s);
    var ret: u64 = 0;
    const op = code.op;
    if (code.mem) {
        if (code.phase == 1) {
            // After the store: FSTP & co. pop.
            switch (op) {
                0x0b, 0x1b, 0x2b, 0x3b, 0x19, 0x29, 0x39, 0x1f, 0x3f, 0x3e => pop(s),
                else => {},
            }
            return 0;
        }
        if (code.phase == 2) return if (op == 0x3e) fbstHigh(s) else @truncate(st(s, 0) >> 64);
        switch (op) {
            0x00...0x07 => arithSt0(s, @truncate(op), xf.convert(F80, F32, @truncate(a), &e), &e),
            0x10...0x17 => arithSt0(s, @truncate(op), fromInt(@as(i32, @bitCast(@as(u32, @truncate(a))))), &e),
            0x20...0x27 => arithSt0(s, @truncate(op), xf.convert(F80, F64, a, &e), &e),
            0x30...0x37 => arithSt0(s, @truncate(op), fromInt(@as(i16, @bitCast(@as(u16, @truncate(a))))), &e),
            0x08 => {
                const v = xf.convert(F80, F32, @truncate(a), &e);
                push(s);
                setSt(s, 0, v);
            },
            0x28 => {
                const v = xf.convert(F80, F64, a, &e);
                push(s);
                setSt(s, 0, v);
            },
            0x18, 0x38, 0x3d => {
                push(s);
                setSt(s, 0, fromInt(switch (op) {
                    0x18 => @as(i32, @bitCast(@as(u32, @truncate(a)))),
                    0x38 => @as(i16, @bitCast(@as(u16, @truncate(a)))),
                    else => @bitCast(a),
                }));
            },
            0x1d => {
                push(s);
                setSt(s, 0, (@as(u80, @as(u16, @truncate(b))) << 64) | a);
            },
            0x19 => ret = toInt(s, 32, true, &e),
            0x29 => ret = toInt(s, 64, true, &e),
            0x39 => ret = toInt(s, 16, true, &e),
            0x0a, 0x0b => ret = xf.convert(F32, F80, st(s, 0), &e),
            0x2a, 0x2b => ret = xf.convert(F64, F80, st(s, 0), &e),
            0x1a, 0x1b => ret = toInt(s, 32, false, &e),
            0x3a, 0x3b => ret = toInt(s, 16, false, &e),
            0x3f => ret = toInt(s, 64, false, &e),
            0x1f => ret = @truncate(st(s, 0)),
            0x3c => {
                // FBLD: 18 digits, rounded at the precision (QEMU's
                // int64_to_floatx80, flags dropped), the sign from byte 9.
                var v: i64 = 0;
                var k: usize = 9;
                while (k > 0) {
                    k -= 1;
                    const byte: u8 = if (k == 8) @truncate(b) else @truncate(a >> @intCast(8 * k));
                    v = v * 100 + @as(i64, byte >> 4) * 10 + (byte & 0xf);
                }
                var te = e;
                var r = xf.fromInt(F80, v, &te);
                if ((b >> 8) & 0x80 != 0) r ^= @as(u80, 1) << 79;
                push(s);
                setSt(s, 0, r);
                return 0;
            },
            0x3e => return fbstLow(s, &e),
            0x0d => s.fpuc = @truncate(a),
            0x0f => return s.fpuc,
            0x2f => return fsw(s),
            else => {},
        }
        if (merges(code)) raise(s, e.flags);
        return ret;
    }
    const rm = code.rm;
    switch (op) {
        0x08 => {
            push(s);
            setSt(s, 0, st(s, (rm +% 1) & 7));
        },
        0x09, 0x29, 0x39 => {
            const t = st(s, rm);
            setSt(s, rm, st(s, 0));
            setSt(s, 0, t);
        },
        0x0c => switch (rm) {
            0 => setSt(s, 0, st(s, 0) ^ (@as(u80, 1) << 79)),
            1 => setSt(s, 0, st(s, 0) & ~(@as(u80, 1) << 79)),
            4 => fcom(s, st(s, 0), zero, false, &e),
            5 => fxam(s),
            else => {},
        },
        0x0d => {
            push(s);
            setSt(s, 0, constant(s, rm));
        },
        0x0e => switch (rm) {
            6 => {
                s.fpstt = (s.fpstt -% 1) & 7;
                s.fpus &= ~@as(u16, 0x4700);
            },
            7 => {
                s.fpstt = (s.fpstt +% 1) & 7;
                s.fpus &= ~@as(u16, 0x4700);
            },
            else => trans.exec(s, op, rm, &e),
        },
        0x0f => switch (rm) {
            2 => {
                if (st(s, 0) >> 79 != 0) {
                    s.fpus &= ~@as(u16, 0x4700);
                    s.fpus |= C2;
                }
                setSt(s, 0, xf.sqrt(F80, st(s, 0), &e));
            },
            4 => setSt(s, 0, xf.roundInt(F80, st(s, 0), &e)),
            else => trans.exec(s, op, rm, &e),
        },
        0x00...0x07, 0x22, 0x23, 0x32 => {
            arithSt0(s, @truncate(op), st(s, rm), &e);
            if (op >= 0x30) pop(s);
        },
        0x20, 0x21, 0x24...0x27, 0x30, 0x31, 0x34...0x37 => {
            arithStn(s, @truncate(op), rm, &e);
            raise(s, e.flags);
            e.flags = 0;
            if (op >= 0x30) pop(s);
        },
        0x15 => {
            fcom(s, st(s, 0), st(s, 1), true, &e);
            raise(s, e.flags);
            e.flags = 0;
            pop(s);
            pop(s);
        },
        0x33 => {
            fcom(s, st(s, 0), st(s, 1), false, &e);
            raise(s, e.flags);
            e.flags = 0;
            pop(s);
            pop(s);
        },
        0x1c => switch (rm) {
            2 => s.fpus &= 0x7f00,
            3 => fninit(s),
            else => {},
        },
        0x1d, 0x3d, 0x1e, 0x3e => {
            ret = fcomi(st(s, 0), st(s, rm), op & 0xf == 0xd, &e);
            raise(s, e.flags);
            e.flags = 0;
            if (op >= 0x30) pop(s);
        },
        0x28, 0x38 => {
            s.fptags[phys(s, rm)] = 1;
            if (op >= 0x30) pop(s);
        },
        0x2a, 0x2b, 0x0b, 0x3a, 0x3b => {
            setSt(s, rm, st(s, 0));
            if (op != 0x2a) pop(s);
        },
        0x2c, 0x2d => {
            fcom(s, st(s, 0), st(s, rm), true, &e);
            raise(s, e.flags);
            e.flags = 0;
            if (op == 0x2d) pop(s);
        },
        0x3c => return fsw(s),
        0x10...0x13, 0x18...0x1b => if (a != 0) setSt(s, 0, st(s, rm)),
        else => {},
    }
    if (merges(code)) raise(s, e.flags);
    return ret;
}

test "x87 loads, arithmetic, stores and the stack" {
    const t = std.testing;
    var s: State = .{};
    fninit(&s);
    // fld1; fld1; faddp; fistp m32
    _ = exec(&s, .{ .op = 0x0d, .rm = 0 }, 0, 0);
    _ = exec(&s, .{ .op = 0x0d, .rm = 0 }, 0, 0);
    _ = exec(&s, .{ .op = 0x30, .rm = 1 }, 0, 0);
    try t.expectEqual(@as(u8, 7), s.fpstt);
    try t.expectEqual(@as(u64, 2), exec(&s, .{ .op = 0x1b, .mem = true }, 0, 0));
    _ = exec(&s, .{ .op = 0x1b, .mem = true, .phase = 1 }, 0, 0);
    try t.expectEqual(@as(u8, 0), s.fpstt);
    try t.expectEqual(@as(u8, 1), s.fptags[7]);
    // fldl 1.5; fistl rounds to even: 2, PE.
    _ = exec(&s, .{ .op = 0x28, .mem = true }, @bitCast(@as(f64, 2.5)), 0);
    try t.expectEqual(@as(u64, 2), exec(&s, .{ .op = 0x1a, .mem = true }, 0, 0));
    try t.expectEqual(@as(u16, 0x20), s.fpus & 0x3f);
    // fists of 1e6: IE, -32768.
    _ = exec(&s, .{ .op = 0x28, .mem = true }, @bitCast(@as(f64, 1e6)), 0);
    try t.expectEqual(@as(u64, 0x8000), exec(&s, .{ .op = 0x3a, .mem = true }, 0, 0));
    try t.expectEqual(@as(u16, 0x21), s.fpus & 0x3f);
    // 1/0 with ZE unmasked: ES and B.
    fninit(&s);
    s.fpuc = 0x37b;
    _ = exec(&s, .{ .op = 0x0d, .rm = 0 }, 0, 0);
    _ = exec(&s, .{ .op = 0x0d, .rm = 6 }, 0, 0);
    _ = exec(&s, .{ .op = 0x37, .rm = 1 }, 0, 0);
    try t.expectEqual(@as(u16, 0x8084), s.fpus & 0x80ff);
}

test "FBLD and FBSTP: packed decimal in and out" {
    const t = std.testing;
    var s: State = .{};
    fninit(&s);
    // -1234567890123 in BCD.
    _ = exec(&s, .{ .op = 0x3c, .mem = true }, 0x0000_0123_4567_8901_23, 0x8000);
    try t.expectEqual(@as(u80, 0xc027_8fb8_fd82_6580_0000), st(&s, 0));
    try t.expectEqual(@as(u64, 0x0000_0123_4567_8901_23), exec(&s, .{ .op = 0x3e, .mem = true }, 0, 0));
    try t.expectEqual(@as(u64, 0x8000), exec(&s, .{ .op = 0x3e, .mem = true, .phase = 2 }, 0, 0));
}
