//! The ARMv8.0 Cryptographic Extension and CRC32, as the Cortex-A53/A57
//! have them (ID_AA64ISAR0: AES with 64-bit PMULL, SHA1, SHA256, CRC32):
//! pure functions on 128-bit values, following the Arm ARM's pseudocode
//! (DDI 0487, the shared/functions/crypto and CRC32 pages). A Q register's
//! byte i is bits 8i+7:8i of the value, which is how AES lays out its state
//! (column-major: byte 4c + r is row r of column c).

const std = @import("std");

const sbox = [256]u8{
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

const inv_sbox = blk: {
    var t: [256]u8 = undefined;
    for (sbox, 0..) |v, i| t[v] = i;
    break :blk t;
};

fn toBytes(v: u128) [16]u8 {
    return @bitCast(std.mem.nativeToLittle(u128, v));
}

fn fromBytes(b: [16]u8) u128 {
    return std.mem.littleToNative(u128, @bitCast(b));
}

/// GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x + 1.
fn gmul(a: u8, b: u8) u8 {
    var x = a;
    var y = b;
    var r: u8 = 0;
    while (y != 0) : (y >>= 1) {
        if (y & 1 != 0) r ^= x;
        x = (x << 1) ^ (if (x & 0x80 != 0) @as(u8, 0x1b) else 0);
    }
    return r;
}

/// AESE: SubBytes(ShiftRows(d ^ n)).
pub fn aese(d: u128, n: u128) u128 {
    const s = toBytes(d ^ n);
    var o: [16]u8 = undefined;
    for (0..4) |c| for (0..4) |r| {
        o[4 * c + r] = sbox[s[4 * ((c + r) % 4) + r]];
    };
    return fromBytes(o);
}

/// AESD: InvSubBytes(InvShiftRows(d ^ n)).
pub fn aesd(d: u128, n: u128) u128 {
    const s = toBytes(d ^ n);
    var o: [16]u8 = undefined;
    for (0..4) |c| for (0..4) |r| {
        o[4 * c + r] = inv_sbox[s[4 * ((c + 4 - r) % 4) + r]];
    };
    return fromBytes(o);
}

fn mixColumns(v: u128, m: [4]u8) u128 {
    const s = toBytes(v);
    var o: [16]u8 = undefined;
    for (0..4) |c| for (0..4) |r| {
        var acc: u8 = 0;
        for (0..4) |k| acc ^= gmul(m[(k + 4 - r) % 4], s[4 * c + k]);
        o[4 * c + r] = acc;
    };
    return fromBytes(o);
}

/// AESMC: MixColumns.
pub fn aesmc(n: u128) u128 {
    return mixColumns(n, .{ 2, 3, 1, 1 });
}

/// AESIMC: InvMixColumns.
pub fn aesimc(n: u128) u128 {
    return mixColumns(n, .{ 14, 11, 13, 9 });
}

fn word(v: u128, e: u7) u32 {
    return @truncate(v >> (32 * e));
}

fn setWord(v: *u128, e: u7, w: u32) void {
    const sh: u7 = 32 * e;
    v.* = (v.* & ~(@as(u128, 0xffff_ffff) << sh)) | (@as(u128, w) << sh);
}

fn rol(x: u32, n: u5) u32 {
    return std.math.rotl(u32, x, n);
}

fn ror(x: u32, n: u5) u32 {
    return std.math.rotr(u32, x, n);
}

fn choose(x: u32, y: u32, z: u32) u32 {
    return ((y ^ z) & x) ^ z;
}

fn majority(x: u32, y: u32, z: u32) u32 {
    return (x & y) | ((x | y) & z);
}

fn parity(x: u32, y: u32, z: u32) u32 {
    return x ^ y ^ z;
}

pub const Sha1Op = enum { c, p, m };

/// SHA1C/SHA1P/SHA1M Qd, Sn, Vm.4S: four rounds on (Qd, Sn) with the
/// choose, parity or majority function.
pub fn sha1Hash(d: u128, n: u32, m: u128, op: Sha1Op) u128 {
    var x = d;
    var y = n;
    for (0..4) |e| {
        const b = word(x, 1);
        const c = word(x, 2);
        const dd = word(x, 3);
        const t = switch (op) {
            .c => choose(b, c, dd),
            .p => parity(b, c, dd),
            .m => majority(b, c, dd),
        };
        y = y +% rol(word(x, 0), 5) +% t +% word(m, @intCast(e));
        setWord(&x, 1, rol(b, 30));
        // <Y, X> = ROL(Y:X, 32), Y 32 bits and X 128.
        const top = word(x, 3);
        x = (x << 32) | y;
        y = top;
    }
    return x;
}

/// SHA1H Sd, Sn.
pub fn sha1h(n: u32) u32 {
    return rol(n, 30);
}

/// SHA1SU0 Vd.4S, Vn.4S, Vm.4S.
pub fn sha1su0(d: u128, n: u128, m: u128) u128 {
    const r = (n << 64) | (d >> 64);
    return r ^ d ^ m;
}

/// SHA1SU1 Vd.4S, Vn.4S.
pub fn sha1su1(d: u128, n: u128) u128 {
    const t = d ^ (n >> 32);
    var r: u128 = 0;
    setWord(&r, 0, rol(word(t, 0), 1));
    setWord(&r, 1, rol(word(t, 1), 1));
    setWord(&r, 2, rol(word(t, 2), 1));
    setWord(&r, 3, rol(word(t, 3), 1) ^ rol(word(t, 0), 2));
    return r;
}

/// SHA256H (part 1, the new X) and SHA256H2 (part 2, the new Y): four
/// rounds of the SHA-256 compression with the state split across X and Y.
pub fn sha256Hash(x0: u128, y0: u128, w: u128, part1: bool) u128 {
    var x = x0;
    var y = y0;
    for (0..4) |e| {
        const chs = choose(word(y, 0), word(y, 1), word(y, 2));
        const maj = majority(word(x, 0), word(x, 1), word(x, 2));
        const y0w = word(y, 0);
        const sigma1 = ror(y0w, 6) ^ ror(y0w, 11) ^ ror(y0w, 25);
        const t = word(y, 3) +% sigma1 +% chs +% word(w, @intCast(e));
        setWord(&x, 3, t +% word(x, 3));
        const x0w = word(x, 0);
        const sigma0 = ror(x0w, 2) ^ ror(x0w, 13) ^ ror(x0w, 22);
        setWord(&y, 3, t +% sigma0 +% maj);
        // <Y, X> = ROL(Y:X, 32), both 128 bits.
        const xt = word(x, 3);
        const yt = word(y, 3);
        x = (x << 32) | yt;
        y = (y << 32) | xt;
    }
    return if (part1) x else y;
}

/// SHA256H Qd, Qn, Vm.4S: the new ABCD, from ABCD in Qd and EFGH in Qn.
pub fn sha256h(d: u128, n: u128, m: u128) u128 {
    return sha256Hash(d, n, m, true);
}

/// SHA256H2 Qd, Qn, Vm.4S: the new EFGH, from EFGH in Qd and the old ABCD
/// in Qn.
pub fn sha256h2(d: u128, n: u128, m: u128) u128 {
    return sha256Hash(n, d, m, false);
}

/// SHA256SU0 Vd.4S, Vn.4S.
pub fn sha256su0(d: u128, n: u128) u128 {
    const t = (@as(u128, word(n, 0)) << 96) | (d >> 32);
    var r: u128 = 0;
    for (0..4) |e| {
        const i: u7 = @intCast(e);
        const elt = word(t, i);
        setWord(&r, i, (ror(elt, 7) ^ ror(elt, 18) ^ (elt >> 3)) +% word(d, i));
    }
    return r;
}

/// SHA256SU1 Vd.4S, Vn.4S, Vm.4S.
pub fn sha256su1(d: u128, n: u128, m: u128) u128 {
    const t0 = (@as(u128, word(m, 0)) << 96) | (n >> 32);
    var r: u128 = 0;
    for (0..4) |e| {
        const i: u7 = @intCast(e);
        // The first two take their input from Vm's top half, the last
        // two from the first two results.
        const elt = if (e < 2) word(m, i + 2) else word(r, i - 2);
        const s = ror(elt, 17) ^ ror(elt, 19) ^ (elt >> 10);
        setWord(&r, i, s +% word(d, i) +% word(t0, i));
    }
    return r;
}

/// PMULL/PMULL2 Vd.1Q: the 128-bit carry-less product of two doublewords.
pub fn pmull64(a: u64, b: u64) u128 {
    var r: u128 = 0;
    var i: u7 = 0;
    while (i < 64) : (i += 1) {
        if (b >> @intCast(i) & 1 != 0) r ^= @as(u128, a) << i;
    }
    return r;
}

/// CRC32B/H/W/X (`castagnoli` false: the polynomial 0x04C11DB7) and
/// CRC32CB/H/W/X (0x1EDC6F41): the accumulator updated with `bytes` bytes
/// of `data`, bit-reflected, with no inversion before or after.
pub fn crc32(acc: u32, data: u64, bytes: u4, castagnoli: bool) u32 {
    const poly: u32 = if (castagnoli) 0x82f6_3b78 else 0xedb8_8320;
    var crc = acc;
    var d = data;
    for (0..bytes) |_| {
        crc ^= @as(u8, @truncate(d));
        d >>= 8;
        for (0..8) |_| crc = (crc >> 1) ^ (poly & (0 -% (crc & 1)));
    }
    return crc;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn hexBytes(comptime s: []const u8) u128 {
    var b: [16]u8 = undefined;
    _ = std.fmt.hexToBytes(&b, s) catch unreachable;
    return fromBytes(b);
}

test "AES-128 through AESE/AESMC matches FIPS-197 Appendix B" {
    // Key expansion (FIPS-197 5.2), then the rounds as the instructions
    // do them: AESE (AddRoundKey, ShiftRows, SubBytes) and AESMC.
    const key = hexBytes("2b7e151628aed2a6abf7158809cf4f3c");
    var w: [44]u32 = undefined;
    const kb = toBytes(key);
    for (0..4) |i| w[i] = std.mem.readInt(u32, kb[4 * i ..][0..4], .little);
    var rcon: u8 = 1;
    for (4..44) |i| {
        var t = w[i - 1];
        if (i % 4 == 0) {
            t = std.math.rotr(u32, t, 8);
            var tb: [4]u8 = @bitCast(t);
            for (&tb) |*b| b.* = sbox[b.*];
            t = @as(u32, @bitCast(tb)) ^ rcon;
            rcon = gmul(rcon, 2);
        }
        w[i] = w[i - 4] ^ t;
    }
    var rk: [11]u128 = undefined;
    for (0..11) |r| rk[r] = @as(u128, w[4 * r]) | (@as(u128, w[4 * r + 1]) << 32) | (@as(u128, w[4 * r + 2]) << 64) | (@as(u128, w[4 * r + 3]) << 96);
    var s = hexBytes("3243f6a8885a308d313198a2e0370734");
    for (0..9) |r| s = aesmc(aese(s, rk[r]));
    s = aese(s, rk[9]) ^ rk[10];
    try testing.expectEqual(hexBytes("3925841d02dc09fbdc118597196a0b32"), s);
    // And back: AESD/AESIMC with the round keys reversed (the equivalent
    // inverse cipher's keys are InvMixColumns of the middle ones).
    s ^= rk[10];
    s = aesd(s, 0);
    var r: usize = 9;
    while (r > 0) : (r -= 1) s = aesd(aesimc(s ^ rk[r]), 0);
    s ^= rk[0];
    try testing.expectEqual(hexBytes("3243f6a8885a308d313198a2e0370734"), s);
}

fn padAbc() [16]u32 {
    // "abc", padded: one 512-bit block, as big-endian words.
    var m: [16]u32 = @splat(0);
    m[0] = 0x61626380;
    m[15] = 24;
    return m;
}

fn quad(a: u32, b: u32, c: u32, d: u32) u128 {
    return @as(u128, a) | (@as(u128, b) << 32) | (@as(u128, c) << 64) | (@as(u128, d) << 96);
}

test "SHA-256 of \"abc\" through SHA256H/H2/SU0/SU1" {
    const k = [64]u32{
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };
    const m = padAbc();
    var msg = [4]u128{ quad(m[0], m[1], m[2], m[3]), quad(m[4], m[5], m[6], m[7]), quad(m[8], m[9], m[10], m[11]), quad(m[12], m[13], m[14], m[15]) };
    const h0 = quad(0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a);
    const h1 = quad(0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19);
    var abcd = h0;
    var efgh = h1;
    for (0..16) |i| {
        const wk = msg[i % 4];
        var kw: u128 = 0;
        for (0..4) |e| setWord(&kw, @intCast(e), word(wk, @intCast(e)) +% k[4 * i + e]);
        const prev = abcd;
        abcd = sha256h(abcd, efgh, kw);
        efgh = sha256h2(efgh, prev, kw);
        // The schedule for four rounds on.
        if (i < 12) msg[i % 4] = sha256su1(sha256su0(msg[i % 4], msg[(i + 1) % 4]), msg[(i + 2) % 4], msg[(i + 3) % 4]);
    }
    abcd = addWords(abcd, h0);
    efgh = addWords(efgh, h1);
    try testing.expectEqual(quad(0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223), abcd);
    try testing.expectEqual(quad(0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad), efgh);
}

fn addWords(a: u128, b: u128) u128 {
    var r: u128 = 0;
    for (0..4) |e| setWord(&r, @intCast(e), word(a, @intCast(e)) +% word(b, @intCast(e)));
    return r;
}

test "SHA-1 of \"abc\" through SHA1C/P/M/H/SU0/SU1" {
    const m = padAbc();
    var msg = [4]u128{ quad(m[0], m[1], m[2], m[3]), quad(m[4], m[5], m[6], m[7]), quad(m[8], m[9], m[10], m[11]), quad(m[12], m[13], m[14], m[15]) };
    const ks = [4]u32{ 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6 };
    const h_abcd = quad(0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    const h_e: u32 = 0xc3d2e1f0;
    var abcd = h_abcd;
    var e: u32 = h_e;
    for (0..20) |i| {
        var wk: u128 = 0;
        for (0..4) |j| setWord(&wk, @intCast(j), word(msg[i % 4], @intCast(j)) +% ks[i / 5]);
        const next_e = sha1h(word(abcd, 0));
        abcd = sha1Hash(abcd, e, wk, switch (i / 5) {
            0 => .c,
            2 => .m,
            else => .p,
        });
        e = next_e;
        if (i < 16) msg[i % 4] = sha1su1(sha1su0(msg[i % 4], msg[(i + 1) % 4], msg[(i + 2) % 4]), msg[(i + 3) % 4]);
    }
    abcd = addWords(abcd, h_abcd);
    e +%= h_e;
    try testing.expectEqual(quad(0xa9993e36, 0x4706816a, 0xba3e2571, 0x7850c26c), abcd);
    try testing.expectEqual(0x9cd0d89d, e);
}

test "CRC32 and CRC32C check values, and PMULL" {
    var a: u32 = 0xffff_ffff;
    var c: u32 = 0xffff_ffff;
    for ("123456789") |b| {
        a = crc32(a, b, 1, false);
        c = crc32(c, b, 1, true);
    }
    try testing.expectEqual(0xcbf4_3926, ~a);
    try testing.expectEqual(0xe306_9283, ~c);
    // Wider steps are byte steps, least significant first.
    try testing.expectEqual(crc32(crc32(7, 0x34, 1, false), 0x12, 1, false), crc32(7, 0x1234, 2, false));
    try testing.expectEqual((@as(u128, 1) << 126) | (1 << 63), pmull64(1 << 63, (1 << 63) | 1));
    try testing.expectEqual(0b101, pmull64(0b11, 0b11));
}
