//! `bignum`, a Lua sandbox library for the big-number accelerators Lua
//! models emulate (plugins/esp32c3.lua's RSA and Digital Signature blocks,
//! as Espressif's QEMU fork computes them with libgcrypt): unsigned
//! integers as little-endian byte strings, at most `max_bytes` long.
//!
//!   bignum.mul(x, y)       x * y
//!   bignum.mulm(x, y, m)   x * y mod m
//!   bignum.powm(x, y, m)   x ^ y mod m
//!
//! Results are little-endian strings without high zero bytes ("" is 0). A
//! zero modulus gives 0. Everything is computed before anything is pushed,
//! so a Lua error (out of memory) never leaves Zig state behind.

const std = @import("std");

pub const max_bytes = 1024;
const max_limbs = max_bytes / 4;

/// A number: `n` 32-bit limbs, least significant first.
const Num = struct {
    l: [2 * max_limbs + 1]u32 = undefined,
    n: usize = 0,

    fn fromBytes(b: []const u8) Num {
        var r: Num = .{};
        r.n = (b.len + 3) / 4;
        @memset(r.l[0..r.n], 0);
        for (b, 0..) |byte, i| r.l[i / 4] |= @as(u32, byte) << @intCast(8 * (i % 4));
        r.trim();
        return r;
    }

    fn trim(self: *Num) void {
        while (self.n > 0 and self.l[self.n - 1] == 0) self.n -= 1;
    }

    fn toBytes(self: *const Num, out: []u8) []u8 {
        var len: usize = self.n * 4;
        for (0..len) |i| out[i] = @truncate(self.l[i / 4] >> @intCast(8 * (i % 4)));
        while (len > 0 and out[len - 1] == 0) len -= 1;
        return out[0..len];
    }
};

fn mul(a: *const Num, b: *const Num) Num {
    var r: Num = .{};
    r.n = a.n + b.n;
    @memset(r.l[0..r.n], 0);
    for (a.l[0..a.n], 0..) |x, i| {
        var carry: u64 = 0;
        for (b.l[0..b.n], 0..) |y, j| {
            const t = @as(u64, x) * y + r.l[i + j] + carry;
            r.l[i + j] = @truncate(t);
            carry = t >> 32;
        }
        r.l[i + b.n] = @truncate(carry);
    }
    r.trim();
    return r;
}

/// a mod m (m nonzero): Knuth's algorithm D, the remainder only.
fn mod(a: *const Num, m: *const Num) Num {
    if (a.n < m.n) return a.*;
    if (m.n == 1) {
        var rem: u64 = 0;
        var i = a.n;
        while (i > 0) {
            i -= 1;
            rem = ((rem << 32) | a.l[i]) % m.l[0];
        }
        var r: Num = .{};
        r.l[0] = @truncate(rem);
        r.n = 1;
        r.trim();
        return r;
    }
    const s: u5 = @intCast(@clz(m.l[m.n - 1]));
    const n = m.n;
    var v: [max_limbs * 2 + 1]u32 = undefined;
    var u: [max_limbs * 2 + 2]u32 = undefined;
    // Normalise: shift both left by s.
    for (0..n) |i| {
        const lo = m.l[i];
        const hi: u32 = if (i > 0 and s != 0) m.l[i - 1] >> @intCast(32 - @as(u6, s)) else 0;
        v[i] = (lo << s) | hi;
    }
    u[a.n] = if (s != 0) a.l[a.n - 1] >> @intCast(32 - @as(u6, s)) else 0;
    var i: usize = a.n;
    while (i > 0) {
        i -= 1;
        const hi: u32 = if (i > 0 and s != 0) a.l[i - 1] >> @intCast(32 - @as(u6, s)) else 0;
        u[i] = (a.l[i] << s) | hi;
    }
    var j: usize = a.n - n + 1;
    while (j > 0) {
        j -= 1;
        const num = (@as(u64, u[j + n]) << 32) | u[j + n - 1];
        var qhat = num / v[n - 1];
        var rhat = num % v[n - 1];
        while (qhat >= (1 << 32) or qhat * v[n - 2] > ((rhat << 32) | u[j + n - 2])) {
            qhat -= 1;
            rhat += v[n - 1];
            if (rhat >= (1 << 32)) break;
        }
        // u[j..j+n] -= qhat * v
        var borrow: i64 = 0;
        var carry: u64 = 0;
        for (0..n) |k| {
            const p = qhat * v[k] + carry;
            carry = p >> 32;
            const t = @as(i64, u[j + k]) - @as(i64, @as(u32, @truncate(p))) + borrow;
            u[j + k] = @truncate(@as(u64, @bitCast(t)));
            borrow = t >> 32;
        }
        const t = @as(i64, u[j + n]) - @as(i64, @intCast(carry)) + borrow;
        u[j + n] = @truncate(@as(u64, @bitCast(t)));
        if (t < 0) {
            // Add back.
            var c: u64 = 0;
            for (0..n) |k| {
                const sum = @as(u64, u[j + k]) + v[k] + c;
                u[j + k] = @truncate(sum);
                c = sum >> 32;
            }
            u[j + n] +%= @truncate(c);
        }
    }
    // Unnormalise the remainder u[0..n].
    var r: Num = .{};
    r.n = n;
    for (0..n) |k| {
        const lo = u[k] >> s;
        const hi: u32 = if (s != 0) u[k + 1] << @intCast(32 - @as(u6, s)) else 0;
        r.l[k] = lo | hi;
    }
    r.trim();
    return r;
}

fn mulm(x: *const Num, y: *const Num, m: *const Num) Num {
    if (m.n == 0) return .{};
    const xr = mod(x, m);
    const yr = mod(y, m);
    const p = mul(&xr, &yr);
    return mod(&p, m);
}

fn powm(x: *const Num, y: *const Num, m: *const Num) Num {
    if (m.n == 0) return .{};
    var r: Num = .{};
    r.l[0] = 1;
    r.n = 1;
    r = mod(&r, m);
    const base = mod(x, m);
    var i = y.n * 32;
    while (i > 0) {
        i -= 1;
        r = mulm(&r, &r, m);
        if ((y.l[i / 32] >> @intCast(i % 32)) & 1 != 0) r = mulm(&r, &base, m);
    }
    return r;
}

pub const Op = enum { mul, mulm, powm };

/// The operation on byte strings; null if an operand is too long.
pub fn run(op: Op, a: []const u8, b: []const u8, m: []const u8, out: *[2 * max_bytes]u8) ?[]u8 {
    if (a.len > max_bytes or b.len > max_bytes or m.len > max_bytes) return null;
    const x = Num.fromBytes(a);
    const y = Num.fromBytes(b);
    const mm = Num.fromBytes(m);
    const r = switch (op) {
        .mul => mul(&x, &y),
        .mulm => mulm(&x, &y, &mm),
        .powm => powm(&x, &y, &mm),
    };
    return r.toBytes(out);
}

fn big(v: u64) [8]u8 {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .little);
    return b;
}

test "bignum: small values against u128 arithmetic" {
    var out: [2 * max_bytes]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(7);
    const r = prng.random();
    for (0..2000) |_| {
        const x = r.int(u64);
        const y = r.int(u64);
        var m = r.int(u64);
        if (r.boolean()) m >>= r.intRangeAtMost(u6, 0, 60);
        if (m == 0) m = 1;
        const xb = big(x);
        const yb = big(y);
        const mb = big(m);
        const p = run(.mul, &xb, &yb, "", &out).?;
        var pv: u128 = 0;
        for (p, 0..) |byte, i| pv |= @as(u128, byte) << @intCast(8 * i);
        try std.testing.expectEqual(@as(u128, x) * y, pv);
        const q = run(.mulm, &xb, &yb, &mb, &out).?;
        var qv: u64 = 0;
        for (q, 0..) |byte, i| qv |= @as(u64, byte) << @intCast(8 * i);
        try std.testing.expectEqual(@as(u64, @intCast((@as(u128, x) * y) % m)), qv);
        // powm with a small exponent, by repeated multiplication.
        const e = r.intRangeAtMost(u8, 0, 40);
        var want: u128 = 1 % m;
        for (0..e) |_| want = (want * (x % m)) % m;
        const eb = [_]u8{e};
        const w = run(.powm, &xb, &eb, &mb, &out).?;
        var wv: u64 = 0;
        for (w, 0..) |byte, i| wv |= @as(u64, byte) << @intCast(8 * i);
        try std.testing.expectEqual(@as(u64, @intCast(want)), wv);
    }
}

test "bignum: a 1024-bit modular exponentiation (Fermat)" {
    // 2^1279 - 1 is prime (a Mersenne prime): a^(p-1) = 1 mod p.
    var p: [160]u8 = [_]u8{0xff} ** 160;
    p[159] = 0x7f;
    var pm1 = p;
    pm1[0] = 0xfe;
    var out: [2 * max_bytes]u8 = undefined;
    const a = [_]u8{ 0x12, 0x34, 0x56, 0x78, 0x9a };
    const r = run(.powm, &a, &pm1, &p, &out).?;
    try std.testing.expectEqualSlices(u8, &.{1}, r);
}
