//! The x87's transcendental and remainder instructions (PLAN.md M14,
//! X86-4), ported from QEMU 11's target/i386/tcg/fpu_helper.c so the
//! results are its bit for bit: F2XM1, FYL2X, FYL2XP1 and FPATAN with
//! QEMU's polynomial approximations and 128-bit arithmetic (and its
//! out-of-range rules: F2XM1 outside [-1, 1] and FYL2XP1 outside its
//! domain are invalid), FPREM and FPREM1 (FPREM1's quotient bits stay
//! clear: QEMU never passes it the quotient), FSCALE, FXTRACT, and FSIN,
//! FCOS, FSINCOS and FPTAN through the host C library's double sin, cos
//! and tan, as QEMU does (the range check is |x| > 2^63; the flags of
//! those conversions are lost, as QEMU's are).

const std = @import("std");
const cpu = @import("cpu.zig");
const State = cpu.State;
const xf = @import("xfloat.zig");
const F80 = xf.F80;
const F64 = xf.F64;
const x87 = @import("x87.zig");

extern "c" fn sin(f64) f64;
extern "c" fn cos(f64) f64;
extern "c" fn tan(f64) f64;

fn mk(se: u16, m: u64) u80 {
    return (@as(u80, se) << 64) | m;
}
fn fracOf(x: u80) u64 {
    return @truncate(x);
}
fn expOf(x: u80) i32 {
    return @intCast((x >> 64) & 0x7fff);
}
fn signOf(x: u80) bool {
    return x >> 79 != 0;
}
fn isZero(x: u80) bool {
    return x & ~(@as(u80, 1) << 79) == 0;
}
fn isNan(x: u80) bool {
    return expOf(x) == 0x7fff and fracOf(x) << 1 != 0;
}
fn isSnan(x: u80) bool {
    return isNan(x) and fracOf(x) & (1 << 62) == 0;
}
fn isInf(x: u80) bool {
    return expOf(x) == 0x7fff and fracOf(x) << 1 == 0;
}
fn silence(x: u80) u80 {
    return x | (@as(u80, 1) << 62);
}
fn chs(x: u80) u80 {
    return x ^ (@as(u80, 1) << 79);
}
const default_nan = F80.default_nan;
const one = x87.one;

fn inf(sign: bool) u80 {
    return mk(if (sign) 0xffff else 0x7fff, 1 << 63);
}

fn normSub(sig: u64) struct { i32, u64 } {
    const sh: u6 = @intCast(@clz(sig));
    return .{ 1 - @as(i32, sh), sig << sh };
}

/// Shift right, the bits lost ORed into bit 0.
fn shrJam(a: u128, n: i32) u128 {
    if (n <= 0) return a;
    if (n >= 128) return @intFromBool(a != 0);
    const s: u7 = @intCast(n);
    return (a >> s) | @intFromBool(a & ((@as(u128, 1) << s) - 1) != 0);
}

fn hi(a: u128) u64 {
    return @truncate(a >> 64);
}
fn lo(a: u128) u64 {
    return @truncate(a);
}
fn cat(a: u64, b: u64) u128 {
    return (@as(u128, a) << 64) | b;
}

/// softfloat-macros' estimateDiv128To64: an estimate, as QEMU's.
fn estDiv(a0: u64, a1: u64, b: u64) u64 {
    if (b <= a0) return std.math.maxInt(u64);
    const b0 = b >> 32;
    var z: u64 = if (b0 << 32 <= a0) 0xffff_ffff_0000_0000 else (a0 / b0) << 32;
    var rem: u128 = cat(a0, a1) -% (@as(u128, b) * z);
    while (@as(i64, @bitCast(hi(rem))) < 0) {
        z -%= 0x1_0000_0000;
        rem +%= cat(b0, b << 32);
    }
    const r0 = (hi(rem) << 32) | (lo(rem) >> 32);
    z |= if (b0 << 32 <= r0) 0xffff_ffff else r0 / b0;
    return z;
}

/// softfloat's roundAndPackFloatx80 (QEMU: tininess after rounding, no
/// flush to zero on the x87).
fn rap(prec: u8, sign: bool, exp0: i32, s0: u64, s1: u64, e: *xf.Env) u80 {
    var zExp = exp0;
    var zSig0 = s0;
    var zSig1 = s1;
    const ne = e.rc == .nearest;
    const sbit: u16 = if (sign) 0x8000 else 0;
    if (prec != 64) {
        var roundIncrement: u64 = if (prec == 53) 0x400 else 0x80_0000_0000;
        var roundMask: u64 = if (prec == 53) 0x7ff else 0xff_ffff_ffff;
        zSig0 |= @intFromBool(zSig1 != 0);
        switch (e.rc) {
            .nearest => {},
            .zero => roundIncrement = 0,
            .up => roundIncrement = if (sign) 0 else roundMask,
            .down => roundIncrement = if (sign) roundMask else 0,
        }
        var roundBits = zSig0 & roundMask;
        if (@as(u32, @bitCast(zExp -% 1)) >= 0x7ffd) {
            if (zExp > 0x7ffe or (zExp == 0x7ffe and zSig0 +% roundIncrement < zSig0)) return overflow(sign, roundMask, e);
            if (zExp <= 0) {
                const tiny = zExp < 0 or zSig0 <= zSig0 +% roundIncrement;
                zSig0 = lo(shrJam(zSig0, 1 - zExp));
                zExp = 0;
                roundBits = zSig0 & roundMask;
                if (tiny and roundBits != 0) e.flags |= xf.UE;
                if (roundBits != 0) e.flags |= xf.PE;
                zSig0 +%= roundIncrement;
                if (@as(i64, @bitCast(zSig0)) < 0) zExp = 1;
                roundIncrement = roundMask + 1;
                if (ne and roundBits << 1 == roundIncrement) roundMask |= roundIncrement;
                zSig0 &= ~roundMask;
                return mk(sbit | @as(u16, @intCast(zExp)), zSig0);
            }
        }
        if (roundBits != 0) e.flags |= xf.PE;
        zSig0 +%= roundIncrement;
        if (zSig0 < roundIncrement) {
            zExp += 1;
            zSig0 = 1 << 63;
        }
        roundIncrement = roundMask + 1;
        if (ne and roundBits << 1 == roundIncrement) roundMask |= roundIncrement;
        zSig0 &= ~roundMask;
        if (zSig0 == 0) zExp = 0;
        return mk(sbit | @as(u16, @intCast(zExp)), zSig0);
    }
    var inc = switch (e.rc) {
        .nearest => @as(i64, @bitCast(zSig1)) < 0,
        .zero => false,
        .up => !sign and zSig1 != 0,
        .down => sign and zSig1 != 0,
    };
    if (@as(u32, @bitCast(zExp -% 1)) >= 0x7ffd) {
        if (zExp > 0x7ffe or (zExp == 0x7ffe and zSig0 == std.math.maxInt(u64) and inc)) return overflow(sign, 0, e);
        if (zExp <= 0) {
            const tiny = zExp < 0 or !inc or zSig0 < std.math.maxInt(u64);
            const v = shrJam(cat(zSig0, zSig1), 1 - zExp);
            // shift64ExtraRightJamming: what falls off sig1 only jams.
            zSig0 = hi(v);
            zSig1 = lo(v);
            zExp = 0;
            if (tiny and zSig1 != 0) e.flags |= xf.UE;
            if (zSig1 != 0) e.flags |= xf.PE;
            inc = switch (e.rc) {
                .nearest => @as(i64, @bitCast(zSig1)) < 0,
                .zero => false,
                .up => !sign and zSig1 != 0,
                .down => sign and zSig1 != 0,
            };
            if (inc) {
                zSig0 +%= 1;
                if (zSig1 << 1 == 0 and ne) zSig0 &= ~@as(u64, 1);
                if (@as(i64, @bitCast(zSig0)) < 0) zExp = 1;
            }
            return mk(sbit | @as(u16, @intCast(zExp)), zSig0);
        }
    }
    if (zSig1 != 0) e.flags |= xf.PE;
    if (inc) {
        zSig0 +%= 1;
        if (zSig0 == 0) {
            zExp += 1;
            zSig0 = 1 << 63;
        } else if (zSig1 << 1 == 0 and ne) zSig0 &= ~@as(u64, 1);
    } else if (zSig0 == 0) zExp = 0;
    return mk(sbit | @as(u16, @intCast(zExp)), zSig0);
}

fn overflow(sign: bool, roundMask: u64, e: *xf.Env) u80 {
    e.flags |= xf.OE | xf.PE;
    if (e.rc == .zero or (sign and e.rc == .up) or (!sign and e.rc == .down))
        return mk((if (sign) @as(u16, 0x8000) else 0) | 0x7ffe, ~roundMask);
    return inf(sign);
}

fn nrap(sign: bool, exp0: i32, s0: u64, s1: u64, e: *xf.Env) u80 {
    var zExp = exp0;
    var v = cat(s0, s1);
    if (s0 == 0) {
        v = cat(s1, 0);
        zExp -= 64;
    }
    const sh: u7 = @intCast(@clz(hi(v)));
    v <<= sh;
    zExp -= sh;
    return rap(64, sign, zExp, hi(v), lo(v), e);
}

/// Round to nearest at full precision for the duration (QEMU sets both
/// around its polynomial steps), the flags going on.
fn exact(e: *const xf.Env) xf.Env {
    var t = e.*;
    t.rc = .nearest;
    t.prec = 64;
    return t;
}

// -- F2XM1 ---------------------------------------------------------------------

const ln2_sig: u128 = 0xb17217f7d1cf79ab_c9e3b39803f2f6af;

const f2xm1_coeff = [_]u80{
    mk(0x3ffe, 0xb17217f7d1cf79ac), mk(0x3ffc, 0xf5fdeffc162c7543), mk(0x3ffa, 0xe35846b82505fcc7),
    mk(0x3ff8, 0x9d955b7dd273b899), mk(0x3ff5, 0xaec3ff3c4ef4ac0c), mk(0x3ff2, 0xa184897c3a7f0de9),
    mk(0x3fee, 0xffe634d0ec30d504), mk(0x3feb, 0xb160111d2db515e4),
};
const f2xm1_coeff_0_low = mk(0xbfbc, 0xd87edabf495b3762);

const F2 = struct { t: u80, exp2: u80, exp2m1: u80 };
const f2xm1_table = [65]F2{
    .{ .t = mk(0xbfff, 0x8000000000000000), .exp2 = mk(0x3ffe, 0x8000000000000000), .exp2m1 = mk(0xbffe, 0x8000000000000000) },
    .{ .t = mk(0xbffe, 0xf800000000002e7e), .exp2 = mk(0x3ffe, 0x82cd8698ac2b9160), .exp2m1 = mk(0xbffd, 0xfa64f2cea7a8dd40) },
    .{ .t = mk(0xbffe, 0xefffffffffffe960), .exp2 = mk(0x3ffe, 0x85aac367cc488345), .exp2m1 = mk(0xbffd, 0xf4aa7930676ef976) },
    .{ .t = mk(0xbffe, 0xe800000000006f10), .exp2 = mk(0x3ffe, 0x88980e8092da5c14), .exp2m1 = mk(0xbffd, 0xeecfe2feda4b47d8) },
    .{ .t = mk(0xbffe, 0xe000000000008a45), .exp2 = mk(0x3ffe, 0x8b95c1e3ea8ba2a5), .exp2m1 = mk(0xbffd, 0xe8d47c382ae8bab6) },
    .{ .t = mk(0xbffe, 0xd7ffffffffff8a9e), .exp2 = mk(0x3ffe, 0x8ea4398b45cd8116), .exp2m1 = mk(0xbffd, 0xe2b78ce97464fdd4) },
    .{ .t = mk(0xbffe, 0xd0000000000019a0), .exp2 = mk(0x3ffe, 0x91c3d373ab11b919), .exp2m1 = mk(0xbffd, 0xdc785918a9dc8dce) },
    .{ .t = mk(0xbffe, 0xc7ffffffffff14df), .exp2 = mk(0x3ffe, 0x94f4efa8fef76836), .exp2m1 = mk(0xbffd, 0xd61620ae02112f94) },
    .{ .t = mk(0xbffe, 0xc000000000006530), .exp2 = mk(0x3ffe, 0x9837f0518db87fbb), .exp2m1 = mk(0xbffd, 0xcf901f5ce48f008a) },
    .{ .t = mk(0xbffe, 0xb7ffffffffff1723), .exp2 = mk(0x3ffe, 0x9b8d39b9d54eb74c), .exp2m1 = mk(0xbffd, 0xc8e58c8c55629168) },
    .{ .t = mk(0xbffe, 0xb00000000000b5e1), .exp2 = mk(0x3ffe, 0x9ef5326091a0c366), .exp2m1 = mk(0xbffd, 0xc2159b3edcbe7934) },
    .{ .t = mk(0xbffe, 0xa800000000006f8a), .exp2 = mk(0x3ffe, 0xa27043030c49370a), .exp2m1 = mk(0xbffd, 0xbb1f79f9e76d91ec) },
    .{ .t = mk(0xbffe, 0x9fffffffffff816a), .exp2 = mk(0x3ffe, 0xa5fed6a9b15171cf), .exp2m1 = mk(0xbffd, 0xb40252ac9d5d1c62) },
    .{ .t = mk(0xbffe, 0x97ffffffffffb621), .exp2 = mk(0x3ffe, 0xa9a15ab4ea7c30e6), .exp2m1 = mk(0xbffd, 0xacbd4a962b079e34) },
    .{ .t = mk(0xbffe, 0x8fffffffffff162b), .exp2 = mk(0x3ffe, 0xad583eea42a1b886), .exp2m1 = mk(0xbffd, 0xa54f822b7abc8ef4) },
    .{ .t = mk(0xbffe, 0x87ffffffffff4d34), .exp2 = mk(0x3ffe, 0xb123f581d2ac7b51), .exp2m1 = mk(0xbffd, 0x9db814fc5aa7095e) },
    .{ .t = mk(0xbffe, 0x800000000000227d), .exp2 = mk(0x3ffe, 0xb504f333f9de539d), .exp2m1 = mk(0xbffd, 0x95f619980c4358c6) },
    .{ .t = mk(0xbffd, 0xefffffffffff3978), .exp2 = mk(0x3ffe, 0xb8fbaf4762fbd0a1), .exp2m1 = mk(0xbffd, 0x8e08a1713a085ebe) },
    .{ .t = mk(0xbffd, 0xe00000000000df81), .exp2 = mk(0x3ffe, 0xbd08a39f580bfd8c), .exp2m1 = mk(0xbffd, 0x85eeb8c14fe804e8) },
    .{ .t = mk(0xbffd, 0xd00000000000bccf), .exp2 = mk(0x3ffe, 0xc12c4cca667062f6), .exp2m1 = mk(0xbffc, 0xfb4eccd6663e7428) },
    .{ .t = mk(0xbffd, 0xc00000000000eff0), .exp2 = mk(0x3ffe, 0xc5672a1155069abe), .exp2m1 = mk(0xbffc, 0xea6357baabe59508) },
    .{ .t = mk(0xbffd, 0xb000000000000fe6), .exp2 = mk(0x3ffe, 0xc9b9bd866e2f234b), .exp2m1 = mk(0xbffc, 0xd91909e6474372d4) },
    .{ .t = mk(0xbffd, 0x9fffffffffff2172), .exp2 = mk(0x3ffe, 0xce248c151f84bf00), .exp2m1 = mk(0xbffc, 0xc76dcfab81ed0400) },
    .{ .t = mk(0xbffd, 0x8fffffffffffafff), .exp2 = mk(0x3ffe, 0xd2a81d91f12afb2b), .exp2m1 = mk(0xbffc, 0xb55f89b83b541354) },
    .{ .t = mk(0xbffc, 0xffffffffffff81a3), .exp2 = mk(0x3ffe, 0xd744fccad69d7d5e), .exp2m1 = mk(0xbffc, 0xa2ec0cd4a58a0a88) },
    .{ .t = mk(0xbffc, 0xdfffffffffff1568), .exp2 = mk(0x3ffe, 0xdbfbb797daf25a44), .exp2m1 = mk(0xbffc, 0x901121a0943696f0) },
    .{ .t = mk(0xbffc, 0xbfffffffffff68da), .exp2 = mk(0x3ffe, 0xe0ccdeec2a94f811), .exp2m1 = mk(0xbffb, 0xf999089eab583f78) },
    .{ .t = mk(0xbffc, 0x9fffffffffff4690), .exp2 = mk(0x3ffe, 0xe5b906e77c83657e), .exp2m1 = mk(0xbffb, 0xd237c8c41be4d410) },
    .{ .t = mk(0xbffb, 0xffffffffffff8aee), .exp2 = mk(0x3ffe, 0xeac0c6e7dd24427c), .exp2m1 = mk(0xbffb, 0xa9f9c8c116ddec20) },
    .{ .t = mk(0xbffb, 0xbfffffffffff2d18), .exp2 = mk(0x3ffe, 0xefe4b99bdcdb06eb), .exp2m1 = mk(0xbffb, 0x80da33211927c8a8) },
    .{ .t = mk(0xbffa, 0xffffffffffff8ccb), .exp2 = mk(0x3ffe, 0xf5257d152486d0f4), .exp2m1 = mk(0xbffa, 0xada82eadb792f0c0) },
    .{ .t = mk(0xbff9, 0xffffffffffff11fe), .exp2 = mk(0x3ffe, 0xfa83b2db722a0846), .exp2m1 = mk(0xbff9, 0xaf89a491babef740) },
    .{ .t = 0, .exp2 = mk(0x3fff, 0x8000000000000000), .exp2m1 = 0 },
    .{ .t = mk(0x3ff9, 0xffffffffffff2680), .exp2 = mk(0x3fff, 0x82cd8698ac2b9f6f), .exp2m1 = mk(0x3ff9, 0xb361a62b0ae7dbc0) },
    .{ .t = mk(0x3ffb, 0x800000000000b500), .exp2 = mk(0x3fff, 0x85aac367cc488345), .exp2m1 = mk(0x3ffa, 0xb5586cf9891068a0) },
    .{ .t = mk(0x3ffb, 0xbfffffffffff4b67), .exp2 = mk(0x3fff, 0x88980e8092da7cce), .exp2m1 = mk(0x3ffb, 0x8980e8092da7cce0) },
    .{ .t = mk(0x3ffb, 0xffffffffffffff57), .exp2 = mk(0x3fff, 0x8b95c1e3ea8bd6df), .exp2m1 = mk(0x3ffb, 0xb95c1e3ea8bd6df0) },
    .{ .t = mk(0x3ffc, 0x9fffffffffff811f), .exp2 = mk(0x3fff, 0x8ea4398b45cd4780), .exp2m1 = mk(0x3ffb, 0xea4398b45cd47800) },
    .{ .t = mk(0x3ffc, 0xbfffffffffff9980), .exp2 = mk(0x3fff, 0x91c3d373ab11b919), .exp2m1 = mk(0x3ffc, 0x8e1e9b9d588dc8c8) },
    .{ .t = mk(0x3ffc, 0xdffffffffffff631), .exp2 = mk(0x3fff, 0x94f4efa8fef70864), .exp2m1 = mk(0x3ffc, 0xa7a77d47f7b84320) },
    .{ .t = mk(0x3ffc, 0xffffffffffff2499), .exp2 = mk(0x3fff, 0x9837f0518db892d4), .exp2m1 = mk(0x3ffc, 0xc1bf828c6dc496a0) },
    .{ .t = mk(0x3ffd, 0x8fffffffffff80fb), .exp2 = mk(0x3fff, 0x9b8d39b9d54e3a79), .exp2m1 = mk(0x3ffc, 0xdc69cdceaa71d3c8) },
    .{ .t = mk(0x3ffd, 0x9fffffffffffbc23), .exp2 = mk(0x3fff, 0x9ef5326091a10313), .exp2m1 = mk(0x3ffc, 0xf7a993048d081898) },
    .{ .t = mk(0x3ffd, 0xafffffffffff20ec), .exp2 = mk(0x3fff, 0xa27043030c49370a), .exp2m1 = mk(0x3ffd, 0x89c10c0c3124dc28) },
    .{ .t = mk(0x3ffd, 0xc00000000000fd2c), .exp2 = mk(0x3fff, 0xa5fed6a9b15171cf), .exp2m1 = mk(0x3ffd, 0x97fb5aa6c545c73c) },
    .{ .t = mk(0x3ffd, 0xd0000000000093be), .exp2 = mk(0x3fff, 0xa9a15ab4ea7c30e6), .exp2m1 = mk(0x3ffd, 0xa6856ad3a9f0c398) },
    .{ .t = mk(0x3ffd, 0xe00000000000c2ae), .exp2 = mk(0x3fff, 0xad583eea42a17876), .exp2m1 = mk(0x3ffd, 0xb560fba90a85e1d8) },
    .{ .t = mk(0x3ffd, 0xefffffffffff1e3f), .exp2 = mk(0x3fff, 0xb123f581d2abef6c), .exp2m1 = mk(0x3ffd, 0xc48fd6074aafbdb0) },
    .{ .t = mk(0x3ffd, 0xffffffffffff1c23), .exp2 = mk(0x3fff, 0xb504f333f9de2cad), .exp2m1 = mk(0x3ffd, 0xd413cccfe778b2b4) },
    .{ .t = mk(0x3ffe, 0x8800000000006344), .exp2 = mk(0x3fff, 0xb8fbaf4762fbd0a1), .exp2m1 = mk(0x3ffd, 0xe3eebd1d8bef4284) },
    .{ .t = mk(0x3ffe, 0x9000000000005d67), .exp2 = mk(0x3fff, 0xbd08a39f580c668d), .exp2m1 = mk(0x3ffd, 0xf4228e7d60319a34) },
    .{ .t = mk(0x3ffe, 0x9800000000009127), .exp2 = mk(0x3fff, 0xc12c4cca6670e042), .exp2m1 = mk(0x3ffe, 0x82589994cce1c084) },
    .{ .t = mk(0x3ffe, 0x9fffffffffff06f9), .exp2 = mk(0x3fff, 0xc5672a11550655c3), .exp2m1 = mk(0x3ffe, 0x8ace5422aa0cab86) },
    .{ .t = mk(0x3ffe, 0xa7fffffffffff80d), .exp2 = mk(0x3fff, 0xc9b9bd866e2f234b), .exp2m1 = mk(0x3ffe, 0x93737b0cdc5e4696) },
    .{ .t = mk(0x3ffe, 0xafffffffffff1470), .exp2 = mk(0x3fff, 0xce248c151f83fd69), .exp2m1 = mk(0x3ffe, 0x9c49182a3f07fad2) },
    .{ .t = mk(0x3ffe, 0xb800000000000e0a), .exp2 = mk(0x3fff, 0xd2a81d91f12aec5c), .exp2m1 = mk(0x3ffe, 0xa5503b23e255d8b8) },
    .{ .t = mk(0x3ffe, 0xc00000000000b7fa), .exp2 = mk(0x3fff, 0xd744fccad69dd630), .exp2m1 = mk(0x3ffe, 0xae89f995ad3bac60) },
    .{ .t = mk(0x3ffe, 0xc800000000003aa6), .exp2 = mk(0x3fff, 0xdbfbb797daf25a44), .exp2m1 = mk(0x3ffe, 0xb7f76f2fb5e4b488) },
    .{ .t = mk(0x3ffe, 0xd00000000000a6ae), .exp2 = mk(0x3fff, 0xe0ccdeec2a954685), .exp2m1 = mk(0x3ffe, 0xc199bdd8552a8d0a) },
    .{ .t = mk(0x3ffe, 0xd800000000004165), .exp2 = mk(0x3fff, 0xe5b906e77c837155), .exp2m1 = mk(0x3ffe, 0xcb720dcef906e2aa) },
    .{ .t = mk(0x3ffe, 0xe00000000000582c), .exp2 = mk(0x3fff, 0xeac0c6e7dd24713a), .exp2m1 = mk(0x3ffe, 0xd5818dcfba48e274) },
    .{ .t = mk(0x3ffe, 0xe800000000001a5d), .exp2 = mk(0x3fff, 0xefe4b99bdcdb06eb), .exp2m1 = mk(0x3ffe, 0xdfc97337b9b60dd6) },
    .{ .t = mk(0x3ffe, 0xefffffffffffc1ef), .exp2 = mk(0x3fff, 0xf5257d152486a2fa), .exp2m1 = mk(0x3ffe, 0xea4afa2a490d45f4) },
    .{ .t = mk(0x3ffe, 0xf800000000001069), .exp2 = mk(0x3fff, 0xfa83b2db722a0e5c), .exp2m1 = mk(0x3ffe, 0xf50765b6e4541cb8) },
    .{ .t = mk(0x3fff, 0x8000000000000000), .exp2 = mk(0x4000, 0x8000000000000000), .exp2m1 = mk(0x3fff, 0x8000000000000000) },
};

fn f2xm1(s: *State, e: *xf.Env) void {
    const x = x87.st(s, 0);
    var sig = fracOf(x);
    var exp = expOf(x);
    const sign = signOf(x);
    if (xf.invalidX80(x)) {
        e.flags |= xf.IE;
        x87.setSt(s, 0, default_nan);
    } else if (isNan(x)) {
        if (isSnan(x)) {
            e.flags |= xf.IE;
            x87.setSt(s, 0, silence(x));
        }
    } else if (exp > 0x3fff or (exp == 0x3fff and sig != 1 << 63)) {
        e.flags |= xf.IE;
        x87.setSt(s, 0, default_nan);
    } else if (exp == 0x3fff) {
        if (sign) x87.setSt(s, 0, mk(0xbffe, 1 << 63));
    } else if (exp < 0x3fb0) {
        if (!isZero(x)) {
            if (exp == 0) {
                const n = normSub(sig);
                exp = n[0];
                sig = n[1];
            }
            const p: u192 = @as(u192, ln2_sig) * sig;
            const s0: u64 = @truncate(p >> 128);
            const s1: u64 = @as(u64, @truncate(p >> 64)) | 1;
            x87.setSt(s, 0, nrap(sign, exp, s0, s1, e));
        }
    } else {
        var t = exact(e);
        const tmp = xf.scale(F80, x, 5, &t);
        const n: usize = @intCast(32 + (xf.toInt(F80, tmp, 32, .nearest, &t) orelse 0));
        const y = xf.sub(F80, x, f2xm1_table[n].t, &t);
        if (isZero(y)) {
            x87.setSt(s, 0, f2xm1_table[n].t);
            e.flags = xf.PE;
            return;
        }
        var accum = xf.mul(F80, f2xm1_coeff[7], y, &t);
        var k: usize = 6;
        while (k >= 1) : (k -= 1) {
            accum = xf.add(F80, f2xm1_coeff[k], accum, &t);
            accum = xf.mul(F80, accum, y, &t);
        }
        accum = xf.add(F80, f2xm1_coeff_0_low, accum, &t);
        var aexp = expOf(f2xm1_coeff[0]);
        var asign = signOf(f2xm1_coeff[0]);
        var a: u128 = shrJam(cat(fracOf(accum), 0), aexp - expOf(accum));
        const b: u128 = cat(fracOf(f2xm1_coeff[0]), 0);
        a = if (asign == signOf(accum)) b +% a else b -% a;
        var m: u192 = @as(u192, a) * fracOf(y);
        a = @truncate(m >> 64);
        aexp += expOf(y) - 0x3ffe;
        asign = asign != signOf(y);
        if (n != 32) {
            m = @as(u192, a) * fracOf(f2xm1_table[n].exp2);
            a = @truncate(m >> 64);
            aexp += expOf(f2xm1_table[n].exp2) - 0x3ffe;
            const bexp = expOf(f2xm1_table[n].exp2m1);
            var bs: u128 = cat(fracOf(f2xm1_table[n].exp2m1), 0);
            if (bexp < aexp) {
                bs = shrJam(bs, aexp - bexp);
            } else if (aexp < bexp) {
                a = shrJam(a, bexp - aexp);
                aexp = bexp;
            }
            const bsign = signOf(f2xm1_table[n].exp2m1);
            if (asign == bsign) {
                a = shrJam(a, 1);
                bs = shrJam(bs, 1);
                aexp += 1;
                a +%= bs;
            } else {
                a = bs -% a;
                asign = bsign;
            }
        }
        e.flags = t.flags;
        x87.setSt(s, 0, nrap(asign, aexp, hi(a), lo(a) | 1, e));
    }
}

// -- FPATAN --------------------------------------------------------------------

const pi_4: struct { i32, u128 } = .{ 0x3ffe, 0xc90fdaa22168c234_c4c6628b80dc1cd1 };
const pi_2: struct { i32, u128 } = .{ 0x3fff, 0xc90fdaa22168c234_c4c6628b80dc1cd1 };
const pi_34: struct { i32, u128 } = .{ 0x4000, 0x96cbe3f9990e91a7_9394c9e8a0a5159d };
const pi_: struct { i32, u128 } = .{ 0x4000, 0xc90fdaa22168c234_c4c6628b80dc1cd1 };

const fpatan_coeff = [_]u80{
    mk(0x3fff, 0x8000000000000000), mk(0xbffd, 0xaaaaaaaaaaaaaa43), mk(0x3ffc, 0xccccccccccbfe4f8),
    mk(0xbffc, 0x92492491fbab2e66), mk(0x3ffb, 0xe38e372881ea1e0b), mk(0xbffb, 0xba2c0104bbdd0615),
    mk(0x3ffb, 0x9baf7ebf898b42ef),
};

const fpatan_table = [9][2]u80{
    .{ 0, 0 },
    .{ mk(0x3ffb, 0xfeadd4d5617b6e33), mk(0xbfb9, 0xdda19d8305ddc420) },
    .{ mk(0x3ffc, 0xfadbafc96406eb15), mk(0x3fbb, 0xdb8f3debef442fcc) },
    .{ mk(0x3ffd, 0xb7b0ca0f26f78474), mk(0xbfbc, 0xeab9bdba460376fa) },
    .{ mk(0x3ffd, 0xed63382b0dda7b45), mk(0x3fbc, 0xdfc88bd978751a06) },
    .{ mk(0x3ffe, 0x8f005d5ef7f59f9b), mk(0x3fbd, 0xb906bc2ccb886e90) },
    .{ mk(0x3ffe, 0xa4bc7d1934f70924), mk(0x3fbb, 0xcd43f9522bed64f8) },
    .{ mk(0x3ffe, 0xb8053e2bc2319e74), mk(0xbfbc, 0xd3496ab7bd6eef0c) },
    .{ mk(0x3ffe, 0xc90fdaa22168c235), mk(0xbfbc, 0xece675d1fc8f8cbc) },
};

/// The leading zeros of a 128-bit value as (sig0, sig1).
fn clz128(v: u128) u7 {
    return @intCast(@clz(v));
}

fn fpatan(s: *State, e: *xf.Env) void {
    const st0 = x87.st(s, 0);
    const st1 = x87.st(s, 1);
    var arg0_sig = fracOf(st0);
    var arg0_exp = expOf(st0);
    const arg0_sign = signOf(st0);
    var arg1_sig = fracOf(st1);
    var arg1_exp = expOf(st1);
    const arg1_sign = signOf(st1);
    if (xf.invalidX80(st0) or xf.invalidX80(st1)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, default_nan);
    } else if (isSnan(st0)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, silence(st0));
    } else if (isSnan(st1)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, silence(st1));
    } else if (isNan(st0)) {
        x87.setSt(s, 1, st0);
    } else if (isNan(st1)) {
        // passed through
    } else if (isZero(st1) and !arg0_sign) {
        // passed through
    } else if (((isInf(st0) and !isInf(st1)) or arg0_exp - arg1_exp >= 80) and !arg0_sign) {
        var t = e.*;
        t.prec = 64;
        t.flags = 0;
        var r = xf.div(F80, st1, st0, &t);
        e.flags |= t.flags;
        if (!isZero(r) and t.flags & xf.PE == 0) {
            var sig = fracOf(r);
            var exp = expOf(r);
            const sign = signOf(r);
            if (exp == 0) {
                const n = normSub(sig);
                exp = n[0];
                sig = n[1];
            }
            r = nrap(sign, exp, sig - 1, std.math.maxInt(u64), e);
        }
        x87.setSt(s, 1, r);
    } else {
        const rsign = arg1_sign;
        var rexp: i32 = undefined;
        var rsig: u128 = undefined;
        if (isZero(st1)) {
            rexp = pi_[0];
            rsig = pi_[1];
        } else if (isInf(st1)) {
            const c = if (isInf(st0)) (if (arg0_sign) pi_34 else pi_4) else pi_2;
            rexp = c[0];
            rsig = c[1];
        } else if (isZero(st0) or arg1_exp - arg0_exp >= 80) {
            rexp = pi_2[0];
            rsig = pi_2[1];
        } else if (isInf(st0) or arg0_exp - arg1_exp >= 80) {
            rexp = pi_[0];
            rsig = pi_[1];
        } else {
            var t = exact(e);
            if (arg0_exp == 0) {
                const n = normSub(arg0_sig);
                arg0_exp = n[0];
                arg0_sig = n[1];
            }
            if (arg1_exp == 0) {
                const n = normSub(arg1_sig);
                arg1_exp = n[0];
                arg1_sig = n[1];
            }
            var num_exp: i32 = undefined;
            var num_sig: u64 = undefined;
            var den_exp: i32 = undefined;
            var den_sig: u64 = undefined;
            var adj_exp: i32 = 0;
            var adj_sig: u128 = 0;
            var adj_sub = false;
            if (arg0_exp > arg1_exp or (arg0_exp == arg1_exp and arg0_sig >= arg1_sig)) {
                num_exp = arg1_exp;
                num_sig = arg1_sig;
                den_exp = arg0_exp;
                den_sig = arg0_sig;
                if (arg0_sign) {
                    adj_exp = pi_[0];
                    adj_sig = pi_[1];
                    adj_sub = true;
                }
            } else {
                num_exp = arg0_exp;
                num_sig = arg0_sig;
                den_exp = arg1_exp;
                den_sig = arg1_sig;
                adj_exp = pi_2[0];
                adj_sig = pi_2[1];
                adj_sub = !arg0_sign;
            }
            // x = num/den.
            var xexp = num_exp - den_exp + 0x3ffe;
            var rem: u128 = cat(num_sig, 0);
            if (den_sig <= hi(rem)) {
                rem >>= 1;
                xexp += 1;
            }
            var xsig0 = estDiv(hi(rem), lo(rem), den_sig);
            rem -%= @as(u128, den_sig) * xsig0;
            while (@as(i64, @bitCast(hi(rem))) < 0) {
                xsig0 -%= 1;
                rem +%= den_sig;
            }
            const xsig1 = estDiv(lo(rem), 0, den_sig);
            const xsig: u128 = cat(xsig0, xsig1);
            // x = t + y, t = n/8.
            const x8 = nrap(false, xexp + 3, xsig0, xsig1, &t);
            const n: i32 = @intCast(xf.toInt(F80, x8, 32, .nearest, &t) orelse 0);
            var ysign = false;
            var yexp: i32 = 0;
            var ysig: u128 = 0;
            var texp: i32 = 0;
            var tsig: u64 = 0;
            if (n == 0) {
                yexp = xexp;
                ysig = xsig;
            } else {
                const shift: u7 = @intCast(@clz(@as(u32, @intCast(n))) + 32);
                texp = 0x403b - @as(i32, shift);
                tsig = @as(u64, @intCast(n)) << @intCast(shift);
                if (texp == xexp) {
                    ysig = xsig -% cat(tsig, 0);
                    if (@as(i64, @bitCast(hi(ysig))) >= 0) {
                        if (ysig == 0) {
                            yexp = 0;
                        } else {
                            const sh = clz128(ysig);
                            yexp = xexp - sh;
                            ysig <<= sh;
                        }
                    } else {
                        ysign = true;
                        ysig = 0 -% ysig;
                        const sh = clz128(ysig);
                        yexp = xexp - sh;
                        ysig <<= sh;
                    }
                } else {
                    const u = shrJam(xsig, texp - xexp);
                    ysign = true;
                    ysig = cat(tsig, 0) -% u;
                    const sh = clz128(ysig);
                    yexp = texp - sh;
                    ysig <<= sh;
                }
            }
            // z = y/(1+tx).
            const zsign = ysign;
            var zexp: i32 = undefined;
            var zsig: u128 = undefined;
            if (texp == 0 or yexp == 0) {
                zexp = yexp;
                zsig = ysig;
            } else {
                const dexp = texp + xexp - 0x3ffe;
                var d: u128 = @truncate((@as(u192, xsig) * tsig) >> 64);
                d = shrJam(d, 0x3fff - dexp);
                d |= @as(u128, 1) << 127;
                zexp = yexp - 1;
                var r192: u192 = @as(u192, ysig) << 64;
                if (hi(d) <= hi(ysig)) {
                    r192 = @as(u192, ysig >> 1) << 64;
                    zexp += 1;
                }
                var zsig0 = estDiv(@truncate(r192 >> 128), @truncate(r192 >> 64), hi(d));
                r192 -%= @as(u192, d) * zsig0;
                while (@as(i64, @bitCast(@as(u64, @truncate(r192 >> 128)))) < 0) {
                    zsig0 -%= 1;
                    r192 +%= d;
                }
                const zsig1 = estDiv(@truncate(r192 >> 64), @truncate(r192), hi(d));
                zsig = cat(zsig0, zsig1);
            }
            var azexp: i32 = 0;
            var azsig: u128 = 0;
            if (zexp != 0) {
                const z2full: u256 = @as(u256, zsig) * zsig;
                const z2 = nrap(false, zexp + zexp - 0x3ffe, @truncate(z2full >> 192), @truncate(z2full >> 128), &t);
                var accum = xf.mul(F80, fpatan_coeff[6], z2, &t);
                var k: usize = 5;
                while (k >= 1) : (k -= 1) {
                    accum = xf.add(F80, fpatan_coeff[k], accum, &t);
                    accum = xf.mul(F80, accum, z2, &t);
                }
                const aexp = expOf(fpatan_coeff[0]);
                var a = shrJam(cat(fracOf(accum), 0), aexp - expOf(accum));
                a = cat(fracOf(fpatan_coeff[0]), 0) -% a;
                azexp = aexp + zexp - 0x3ffe;
                azsig = @truncate((@as(u256, a) * zsig) >> 128);
            }
            var axexp: i32 = undefined;
            var axsig: u128 = undefined;
            if (texp == 0) {
                axexp = azexp;
                axsig = azsig;
            } else {
                const nn: usize = @intCast(n);
                const low = fpatan_table[nn][1];
                var low_sig = cat(fracOf(low), 0);
                axexp = expOf(fpatan_table[nn][0]);
                axsig = cat(fracOf(fpatan_table[nn][0]), 0);
                low_sig = shrJam(low_sig, axexp - expOf(low));
                axsig = if (signOf(low)) axsig -% low_sig else axsig +% low_sig;
                if (azexp >= axexp) {
                    axsig = shrJam(axsig, azexp - axexp + 1);
                    axexp = azexp + 1;
                    azsig = shrJam(azsig, 1);
                } else {
                    axsig = shrJam(axsig, 1);
                    azsig = shrJam(azsig, axexp - azexp + 1);
                    axexp += 1;
                }
                axsig = if (zsign) axsig -% azsig else axsig +% azsig;
            }
            if (adj_exp == 0) {
                rexp = axexp;
                rsig = axsig;
            } else {
                if (adj_exp >= axexp) {
                    axsig = shrJam(axsig, adj_exp - axexp + 1);
                    rexp = adj_exp + 1;
                    adj_sig = shrJam(adj_sig, 1);
                } else {
                    axsig = shrJam(axsig, 1);
                    adj_sig = shrJam(adj_sig, axexp - adj_exp + 1);
                    rexp = axexp + 1;
                }
                rsig = if (adj_sub) adj_sig -% axsig else adj_sig +% axsig;
            }
            e.flags = t.flags;
        }
        x87.setSt(s, 1, nrap(rsign, rexp, hi(rsig), lo(rsig) | 1, e));
    }
    x87.pop(s);
}

// -- FYL2X and FYL2XP1 ---------------------------------------------------------

const log2_e_sig: u128 = 0xb8aa3b295c17f0bb_be87fed0691d3e89;

const fyl2x_coeff_0 = mk(0x4000, 0xb8aa3b295c17f0bc);
const fyl2x_coeff_0_low = mk(0xbfbf, 0x834972fe2d7bab1b);
const fyl2x_coeff = [_]u80{
    fyl2x_coeff_0,                  mk(0x3ffe, 0xf6384ee1d01febb8), mk(0x3ffe, 0x93bb62877cdfa2e3),
    mk(0x3ffd, 0xd30bb153d808f269), mk(0x3ffd, 0xa42589eaf451499e), mk(0x3ffd, 0x864d42c0f8f17517),
    mk(0x3ffc, 0xe3476578adf26272), mk(0x3ffc, 0xc506c5f874e6d80f), mk(0x3ffc, 0xac5cf50cc57d6372),
    mk(0x3ffc, 0xb1ed0066d971a103),
};

/// log2(1 + arg) for 1 + arg in [sqrt(2)/2, sqrt(2)]: (exponent, 128-bit
/// significand). `t` rounds to nearest at full precision.
fn fyl2xCommon(arg: u80, t: *xf.Env) struct { i32, u128 } {
    const arg0_sig = fracOf(arg);
    const arg0_exp = expOf(arg);
    const arg0_sign = signOf(arg);
    var dexp: i32 = undefined;
    var d: u128 = undefined;
    if (arg0_sign) {
        dexp = 0x3fff;
        d = 0 -% shrJam(cat(arg0_sig, 0), dexp - arg0_exp);
    } else {
        dexp = 0x4000;
        d = shrJam(cat(arg0_sig, 0), dexp - arg0_exp) | (@as(u128, 1) << 127);
    }
    var texp = arg0_exp - dexp + 0x3ffe;
    var r: u192 = @as(u192, arg0_sig) << 128;
    if (hi(d) <= arg0_sig) {
        r = @as(u192, @as(u128, cat(arg0_sig, 0)) >> 1) << 64;
        texp += 1;
    }
    var tsig0 = estDiv(@truncate(r >> 128), @truncate(r >> 64), hi(d));
    r -%= @as(u192, d) * tsig0;
    while (@as(i64, @bitCast(@as(u64, @truncate(r >> 128)))) < 0) {
        tsig0 -%= 1;
        r +%= d;
    }
    const tsig1 = estDiv(@truncate(r >> 64), @truncate(r), hi(d));
    const tsig = cat(tsig0, tsig1);
    const t2full: u256 = @as(u256, tsig) * tsig;
    const t2 = nrap(false, texp + texp - 0x3ffe, @truncate(t2full >> 192), @truncate(t2full >> 128), t);
    var accum = xf.mul(F80, fyl2x_coeff[9], t2, t);
    var k: usize = 8;
    while (k >= 1) : (k -= 1) {
        accum = xf.add(F80, fyl2x_coeff[k], accum, t);
        accum = xf.mul(F80, accum, t2, t);
    }
    accum = xf.add(F80, fyl2x_coeff_0_low, accum, t);
    var aexp = expOf(fyl2x_coeff_0);
    const asign = signOf(fyl2x_coeff_0);
    var a = shrJam(cat(fracOf(accum), 0), aexp - expOf(accum));
    const b = cat(fracOf(fyl2x_coeff_0), 0);
    a = if (asign == signOf(accum)) b +% a else b -% a;
    const prod: u256 = @as(u256, a) * tsig;
    aexp += texp - 0x3ffe;
    return .{ aexp, @truncate(prod >> 128) };
}

/// The common argument checks of FYL2X and FYL2XP1; true if they decided.
fn nanArgs(s: *State, st0: u80, st1: u80, e: *xf.Env) bool {
    if (xf.invalidX80(st0) or xf.invalidX80(st1)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, default_nan);
    } else if (isSnan(st0)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, silence(st0));
    } else if (isSnan(st1)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, silence(st1));
    } else if (isNan(st0)) {
        x87.setSt(s, 1, st0);
    } else if (isNan(st1)) {
        // passed through
    } else return false;
    return true;
}

fn fyl2xp1(s: *State, e: *xf.Env) void {
    const st0 = x87.st(s, 0);
    const st1 = x87.st(s, 1);
    var arg0_sig = fracOf(st0);
    var arg0_exp = expOf(st0);
    const arg0_sign = signOf(st0);
    var arg1_sig = fracOf(st1);
    var arg1_exp = expOf(st1);
    const arg1_sign = signOf(st1);
    if (nanArgs(s, st0, st1, e)) {
        // done
    } else if (arg0_exp > 0x3ffd or (arg0_exp == 0x3ffd and arg0_sig > (if (arg0_sign) @as(u64, 0x95f619980c4336f7) else 0xd413cccfe7799211))) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, default_nan);
    } else if (isZero(st0) or isZero(st1) or arg1_exp == 0x7fff) {
        x87.setSt(s, 1, xf.mul(F80, st0, st1, e));
    } else if (arg0_exp < 0x3fb0) {
        if (arg0_exp == 0) {
            const n = normSub(arg0_sig);
            arg0_exp = n[0];
            arg0_sig = n[1];
        }
        if (arg1_exp == 0) {
            const n = normSub(arg1_sig);
            arg1_exp = n[0];
            arg1_sig = n[1];
        }
        var sig: u128 = @truncate((@as(u192, log2_e_sig) * arg0_sig) >> 64);
        var exp = arg0_exp + 1;
        sig = @truncate((@as(u192, sig) * arg1_sig) >> 64);
        exp += arg1_exp - 0x3ffe;
        x87.setSt(s, 1, nrap(arg0_sign != arg1_sign, exp, hi(sig), lo(sig) | 1, e));
    } else {
        var t = exact(e);
        var r = fyl2xCommon(st0, &t);
        if (arg1_exp == 0) {
            const n = normSub(arg1_sig);
            arg1_exp = n[0];
            arg1_sig = n[1];
        }
        r[1] = @truncate((@as(u192, r[1]) * arg1_sig) >> 64);
        r[0] += arg1_exp - 0x3ffe;
        e.flags = t.flags;
        x87.setSt(s, 1, nrap(arg0_sign != arg1_sign, r[0], hi(r[1]), lo(r[1]) | 1, e));
    }
    x87.pop(s);
}

fn fyl2x(s: *State, e: *xf.Env) void {
    const st0 = x87.st(s, 0);
    const st1 = x87.st(s, 1);
    var arg0_sig = fracOf(st0);
    var arg0_exp = expOf(st0);
    const arg0_sign = signOf(st0);
    var arg1_sig = fracOf(st1);
    var arg1_exp = expOf(st1);
    const arg1_sign = signOf(st1);
    if (nanArgs(s, st0, st1, e)) {
        // done
    } else if (arg0_sign and !isZero(st0)) {
        e.flags |= xf.IE;
        x87.setSt(s, 1, default_nan);
    } else if (isInf(st1)) {
        switch (xf.compare(F80, st0, one, false, e)) {
            .less => x87.setSt(s, 1, chs(st1)),
            .greater => {},
            else => {
                e.flags |= xf.IE;
                x87.setSt(s, 1, default_nan);
            },
        }
    } else if (isInf(st0)) {
        if (isZero(st1)) {
            e.flags |= xf.IE;
            x87.setSt(s, 1, default_nan);
        } else x87.setSt(s, 1, if (arg1_sign) chs(st0) else st0);
    } else if (isZero(st0)) {
        if (isZero(st1)) {
            e.flags |= xf.IE;
            x87.setSt(s, 1, default_nan);
        } else {
            e.flags |= xf.ZE;
            x87.setSt(s, 1, mk(if (arg1_sign) 0x7fff else 0xffff, 1 << 63));
        }
    } else if (isZero(st1)) {
        if (xf.compare(F80, st0, one, false, e) == .less) x87.setSt(s, 1, chs(st1));
    } else if (xf.compare(F80, st0, one, true, e) == .equal) {
        x87.setSt(s, 1, if (arg1_sign) chs(0) else 0);
    } else {
        var t = exact(e);
        if (arg0_exp == 0) {
            const n = normSub(arg0_sig);
            arg0_exp = n[0];
            arg0_sig = n[1];
        }
        if (arg1_exp == 0) {
            const n = normSub(arg1_sig);
            arg1_exp = n[0];
            arg1_sig = n[1];
        }
        var int_exp = arg0_exp - 0x3fff;
        if (arg0_sig > 0xb504f333f9de6484) int_exp += 1;
        const arg0_m1 = xf.sub(F80, xf.scale(F80, st0, -int_exp, &t), one, &t);
        if (isZero(arg0_m1)) {
            t.rc = e.rc;
            var ie: xf.Env = .{};
            const iv = xf.fromInt(F80, int_exp, &ie);
            x87.setSt(s, 1, xf.mul(F80, iv, st1, &t));
            e.flags = t.flags;
        } else {
            var asign = signOf(arg0_m1);
            var r = fyl2xCommon(arg0_m1, &t);
            if (int_exp != 0) {
                const isign = int_exp < 0;
                const mag: u32 = @intCast(@abs(int_exp));
                const shift: u7 = @intCast(@clz(mag) + 32);
                const isig = @as(u64, mag) << @intCast(shift);
                const iexp = 0x403e - @as(i32, shift);
                r[1] = shrJam(r[1], iexp - r[0]);
                r[1] = if (asign == isign) cat(isig, 0) +% r[1] else cat(isig, 0) -% r[1];
                r[0] = iexp;
                asign = isign;
            }
            r[1] = @truncate((@as(u192, r[1]) * arg1_sig) >> 64);
            r[0] += arg1_exp - 0x3ffe;
            e.flags = t.flags;
            x87.setSt(s, 1, nrap(asign != arg1_sign, r[0], hi(r[1]), lo(r[1]) | 1, e));
        }
    }
    x87.pop(s);
}

// -- FPREM, FPREM1, FSCALE, FXTRACT -------------------------------------------------

/// QEMU's floatx80_modrem: the exact remainder of a / b, truncated
/// (FPREM, `mod`) or to nearest (FPREM1), packed at the precision; and the
/// quotient's low bits for FPREM (FPREM1's stay 0, as QEMU passes none).
fn modrem(a: u80, b: u80, mod: bool, e: *xf.Env) struct { u80, u64 } {
    if (xf.invalidX80(a) or xf.invalidX80(b)) {
        e.flags |= xf.IE;
        return .{ default_nan, 0 };
    }
    if (isNan(a) or isNan(b)) {
        // pick_nan's x87 rule: what an add of the two gives.
        var t = e.*;
        const r = xf.add(F80, a, b, &t);
        e.flags |= t.flags & xf.IE;
        return .{ r, 0 };
    }
    if (isInf(a) or isZero(b)) {
        e.flags |= xf.IE;
        return .{ default_nan, 0 };
    }
    if ((expOf(a) == 0 and fracOf(a) != 0) or (expOf(b) == 0 and fracOf(b) != 0)) e.flags |= xf.DE;
    // N % inf and 0 % N: a, packed at the precision.
    if (isInf(b) or isZero(a)) return .{ xf.repack(F80, a, e), 0 };
    // Both finite and non-zero: a = A * 2^ea, b = B * 2^eb.
    const ea: i32 = @as(i32, @max(expOf(a), 1)) - 0x3fff - 63;
    const eb: i32 = @as(i32, @max(expOf(b), 1)) - 0x3fff - 63;
    const A: u256 = fracOf(a);
    const B: u256 = fracOf(b);
    var sign = signOf(a);
    var r: u256 = A;
    var q: u256 = 0;
    var re: i32 = ea;
    if (ea >= eb) {
        const N = A << @intCast(ea - eb);
        q = N / B;
        r = N % B;
        re = eb;
    }
    if (eb - ea < 128) {
        const Bq: u256 = if (ea >= eb) B else B << @intCast(eb - ea);
        if (ea < eb) {
            q = A / Bq;
            r = A % Bq;
        }
        if (!mod and (2 * r > Bq or (2 * r == Bq and q & 1 == 1))) {
            r = Bq - r;
            sign = !sign;
            q += 1;
        }
    }
    const quot: u64 = @truncate(q);
    if (r == 0) return .{ if (sign) chs(0) else 0, if (mod) quot else 0 };
    // At most 64 + 200 bits: shift into a u128 for the rounding.
    var shift: i32 = 0;
    while (r >> 127 != 0) {
        r = (r >> 1) | (r & 1);
        shift += 1;
    }
    const res = xf.fromParts(F80, sign, @intCast(r), re + shift, e);
    return .{ res, if (mod) quot else 0 };
}

fn fprem(s: *State, mod: bool, e: *xf.Env) void {
    const st0 = x87.st(s, 0);
    const st1 = x87.st(s, 1);
    var exp0 = expOf(st0);
    var exp1 = expOf(st1);
    s.fpus &= ~@as(u16, 0x4700);
    if (isZero(st0) or isZero(st1) or exp0 == 0x7fff or exp1 == 0x7fff or xf.invalidX80(st0) or xf.invalidX80(st1)) {
        x87.setSt(s, 0, modrem(st0, st1, mod, e)[0]);
        return;
    }
    if (exp0 == 0) exp0 = 1 - @as(i32, @clz(fracOf(st0)));
    if (exp1 == 0) exp1 = 1 - @as(i32, @clz(fracOf(st1)));
    const expdiff = exp0 - exp1;
    if (expdiff < 64) {
        const r = modrem(st0, st1, mod, e);
        x87.setSt(s, 0, r[0]);
        const quot = r[1];
        s.fpus |= @truncate((quot & 4) << 6);
        s.fpus |= @truncate((quot & 2) << 13);
        s.fpus |= @truncate((quot & 1) << 9);
    } else {
        const n = 32 + @mod(expdiff, 32);
        const t1 = xf.scale(F80, st1, expdiff - n, e);
        x87.setSt(s, 0, modrem(st0, t1, true, e)[0]);
        s.fpus |= x87.C2;
    }
}

fn fscale(s: *State, e: *xf.Env) void {
    const st0 = x87.st(s, 0);
    const st1 = x87.st(s, 1);
    if (xf.invalidX80(st1) or xf.invalidX80(st0)) {
        e.flags |= xf.IE;
        x87.setSt(s, 0, default_nan);
    } else if (isNan(st1)) {
        if (isSnan(st0)) e.flags |= xf.IE;
        var r = st1;
        if (isSnan(r)) {
            e.flags |= xf.IE;
            r = silence(r);
        }
        x87.setSt(s, 0, r);
    } else if (isInf(st1) and !isNan(st0)) {
        if (signOf(st1)) {
            if (isInf(st0)) {
                e.flags |= xf.IE;
                x87.setSt(s, 0, default_nan);
            } else x87.setSt(s, 0, if (signOf(st0)) chs(0) else 0);
        } else {
            if (isZero(st0)) {
                e.flags |= xf.IE;
                x87.setSt(s, 0, default_nan);
            } else x87.setSt(s, 0, inf(signOf(st0)));
        }
    } else {
        var ti: xf.Env = .{};
        // QEMU's float_to_sint saturates (a NaN cannot be here).
        const sat: i64 = if (signOf(st1)) std.math.minInt(i32) else std.math.maxInt(i32);
        const n: i32 = @intCast(xf.toInt(F80, st1, 32, .zero, &ti) orelse sat);
        var t = e.*;
        t.prec = 64;
        x87.setSt(s, 0, xf.scale(F80, st0, n, &t));
        e.flags = t.flags;
    }
}

fn fxtract(s: *State, e: *xf.Env) void {
    const x = x87.st(s, 0);
    if (isZero(x)) {
        x87.setSt(s, 0, xf.div(F80, chs(one), 0, e));
        x87.push(s);
        x87.setSt(s, 0, x);
    } else if (xf.invalidX80(x)) {
        e.flags |= xf.IE;
        x87.setSt(s, 0, default_nan);
        x87.push(s);
        x87.setSt(s, 0, x87.st(s, 1));
    } else if (isNan(x)) {
        if (isSnan(x)) {
            e.flags |= xf.IE;
            x87.setSt(s, 0, silence(x));
        }
        x87.push(s);
        x87.setSt(s, 0, x87.st(s, 1));
    } else if (isInf(x)) {
        x87.push(s);
        x87.setSt(s, 0, x87.st(s, 1));
        x87.setSt(s, 1, inf(false));
    } else {
        var m = fracOf(x);
        var expdif: i32 = undefined;
        if (expOf(x) == 0) {
            const sh: u6 = @intCast(@clz(m));
            m <<= sh;
            expdif = 1 - 16383 - @as(i32, sh);
        } else expdif = expOf(x) - 16383;
        var ie: xf.Env = .{};
        x87.setSt(s, 0, xf.fromInt(F80, expdif, &ie));
        x87.push(s);
        x87.setSt(s, 0, mk((@as(u16, @truncate(x >> 64)) & 0x8000) | 0x3fff, m));
    }
}

// -- through the host's libm ---------------------------------------------------

const max_tan: f64 = 9223372036854775808.0;

fn toDouble(x: u80, rc: xf.RC) f64 {
    var t: xf.Env = .{ .rc = rc };
    return @bitCast(xf.convert(F64, F80, x, &t));
}

fn fromDouble(d: f64) u80 {
    var t: xf.Env = .{};
    return xf.convert(F80, F64, @bitCast(d), &t);
}

fn libm(s: *State, rm: u3, e: *const xf.Env) void {
    const d = toDouble(x87.st(s, 0), e.rc);
    if (d > max_tan or d < -max_tan) {
        s.fpus |= x87.C2;
        return;
    }
    switch (rm) {
        2 => {
            x87.setSt(s, 0, fromDouble(tan(d)));
            x87.push(s);
            x87.setSt(s, 0, one);
        },
        3 => {
            x87.setSt(s, 0, fromDouble(sin(d)));
            x87.push(s);
            x87.setSt(s, 0, fromDouble(cos(d)));
        },
        6 => x87.setSt(s, 0, fromDouble(sin(d))),
        else => x87.setSt(s, 0, fromDouble(cos(d))),
    }
    s.fpus &= ~x87.C2;
}

/// D9 F0-F5 (`op` 0x0e) and D9 F8-FF (`op` 0x0f) but FDECSTP, FINCSTP,
/// FSQRT and FRNDINT.
pub fn exec(s: *State, op: u6, rm: u3, e: *xf.Env) void {
    if (op == 0x0e) switch (rm) {
        0 => f2xm1(s, e),
        1 => fyl2x(s, e),
        2 => libm(s, 2, e),
        3 => fpatan(s, e),
        4 => fxtract(s, e),
        5 => fprem(s, false, e),
        else => {},
    } else switch (rm) {
        0 => fprem(s, true, e),
        1 => fyl2xp1(s, e),
        3, 6, 7 => libm(s, rm, e),
        5 => fscale(s, e),
        else => {},
    }
}
