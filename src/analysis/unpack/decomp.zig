//! Every decompressor `ladybug unpack` uses, behind one error set
//! (PLAN.md M33 FT-1): a corrupt or cut stream is `error.Corrupt`, more
//! output than allowed `error.TooLarge`, never a panic. Deflate goes
//! through core/inflate.zig (which works around Zig 0.16's flate bug);
//! xz, lzma and zstd are Zig's std; LZO1X, LZ4 blocks and JFFS2's rtime
//! are small decoders here, every index checked.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const inflate_mod = @import("../../core/inflate.zig");
const types = @import("types.zig");
const Error = types.Error;

pub const Method = enum {
    gzip,
    zlib,
    /// Raw deflate.
    deflate,
    xz,
    /// The .lzma ("alone") format: 13-byte header.
    lzma,
    zstd,
    lzo,
    lz4,

    pub fn name(m: Method) []const u8 {
        return @tagName(m);
    }
};

/// A whole stream, up to `max` bytes out. `used`, when given, is set to the
/// stream's length in `data` (for gzip, xz, zstd and the deflates; for the
/// others `data.len`). `made`, when given, is set to the bytes the
/// decompressor made, and on failure the most it held if more: the work a
/// bad stream cost (at most memoryFor(max)).
pub fn stream(gpa: Allocator, m: Method, data: []const u8, max: usize, used: ?*usize) Error![]u8 {
    return streamMade(gpa, m, data, max, used, null);
}

pub fn streamMade(gpa: Allocator, m: Method, data: []const u8, max: usize, used: ?*usize, made: ?*usize) Error![]u8 {
    var u: usize = data.len;
    var k: usize = 0;
    defer if (used) |p| {
        p.* = u;
    };
    // A decoder holds at most memoryFor(max): its output's room (a MiB
    // past `max` for deflate), as much again while that doubles, std xz's
    // block buffer, a dictionary; past it the stream is TooLarge.
    var meter = types.Meter{ .child = gpa, .quota = memoryFor(max) };
    const out = streamIn(meter.allocator(), gpa, m, data, max, &u, &k) catch |e| {
        // What it made and held, the work a bad stream cost.
        if (made) |p| p.* = @max(k, meter.peak);
        return if (meter.hit) Error.TooLarge else e;
    };
    if (made) |p| p.* = out.len;
    if (out.len > max) {
        gpa.free(out);
        return Error.TooLarge;
    }
    return out;
}

/// The most a decoder of `max` bytes out may hold.
pub fn memoryFor(max: usize) usize {
    return (max +| (1 << 20)) *| 4 +| (16 << 20);
}

/// `a` (metered) for what the decoder grows; `gpa` for its fixed window.
fn streamIn(a: Allocator, gpa: Allocator, m: Method, data: []const u8, max: usize, u: *usize, k: *usize) Error![]u8 {
    return switch (m) {
        .gzip, .zlib, .deflate => inflate_mod.inflateMade(a, data, switch (m) {
            .gzip => .gzip,
            .zlib => .zlib,
            else => .raw,
        }, .{ .at_most = max }, u, k) catch |e| return switch (e) {
            error.Corrupt => Error.Corrupt,
            error.TooLarge => Error.TooLarge,
            error.OutOfMemory => Error.OutOfMemory,
        },
        // std's readers are asked for one byte past `max`: a limit
        // reached exactly is StreamTooLong to them.
        .xz => try xz(a, data, max, u, k),
        .lzma => try lzma(a, data, max, null, k),
        .zstd => try zstd(a, gpa, data, max, u, k),
        // Block formats: the output size is the caller's (`block`).
        .lzo, .lz4 => return Error.Unsupported,
    };
}

/// A block of a known output size `out.len` (a filesystem block):
/// `out` filled exactly, or an error. Returns the bytes written for the
/// formats that may end short (`at_most`).
pub fn block(gpa: Allocator, m: Method, data: []const u8, out: []u8, at_most: bool) Error!usize {
    switch (m) {
        .lzo => return lzo1x(data, out, at_most),
        .lz4 => return lz4Block(data, out, at_most),
        else => {
            const got = try stream(gpa, m, data, out.len, null);
            defer gpa.free(got);
            if (got.len > out.len or (!at_most and got.len != out.len)) return Error.Corrupt;
            @memcpy(out[0..got.len], got);
            return got.len;
        },
    }
}

/// All of `reader` up to `max` + 1 bytes, `made` said also on failure.
fn drain(gpa: Allocator, reader: *Io.Reader, max: usize, made: *usize) Io.Reader.LimitedAllocError![]u8 {
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    defer made.* = list.items.len;
    try reader.appendRemaining(gpa, &list, .limited(max +| 1));
    made.* = list.items.len;
    return list.toOwnedSlice(gpa);
}

fn xz(gpa: Allocator, data: []const u8, max: usize, used: *usize, made: *usize) Error![]u8 {
    var r = Io.Reader.fixed(data);
    const buf = try gpa.alloc(u8, 1 << 16);
    var d = std.compress.xz.Decompress.init(&r, gpa, buf) catch {
        gpa.free(buf);
        return Error.Corrupt;
    };
    defer d.deinit();
    const out = drain(gpa, &d.reader, max, made) catch |e| return switch (e) {
        error.StreamTooLong => Error.TooLarge,
        error.OutOfMemory => Error.OutOfMemory,
        error.ReadFailed => if (d.err) |de| switch (de) {
            error.OutOfMemory => Error.OutOfMemory,
            error.Unsupported => Error.Unsupported,
            else => Error.Corrupt,
        } else Error.Corrupt,
    };
    used.* = r.seek;
    errdefer gpa.free(out);
    try xzVerify(data[0..r.seek], out);
    return out;
}

/// xz's integrity check, which std's decoder reads past (a `// TODO` in
/// xz/Decompress.zig) and never compares: each block's CRC32, CRC64 or
/// SHA-256 over what it decompressed to. `stream` is one whole xz
/// stream as std accepted it (its header, index and footer CRCs good),
/// `out` all it made. The index at the stream's end says where each
/// block ends in both -- std does not compare its records with the
/// blocks either, so they must add up exactly, to the stream and to the
/// output, or the stream is Corrupt.
fn xzVerify(stream_bytes: []const u8, out: []const u8) Error!void {
    const s = stream_bytes;
    if (s.len < 12 + 8 + 12) return Error.Corrupt;
    const footer = s[s.len - 12 ..];
    // The footer's flags are the header's (std checks neither against
    // the other).
    if (!std.mem.eql(u8, footer[8..10], s[6..8]) or !std.mem.eql(u8, footer[10..12], "YZ")) return Error.Corrupt;
    const check: u4 = @truncate(s[7]);
    // The check's size by its id (the xz format, 2.1.1.2): ids std does
    // not know never get here (Unsupported).
    const check_len: usize = switch (check) {
        0 => 0,
        1...3 => 4,
        4...6 => 8,
        7...9 => 16,
        10...12 => 32,
        13...15 => 64,
    };
    const backward = (@as(u64, std.mem.readInt(u32, footer[4..8], .little)) + 1) * 4;
    if (backward > s.len - 24) return Error.Corrupt;
    const index_at: usize = s.len - 12 - @as(usize, @intCast(backward));
    var ip: usize = index_at;
    const index_end = s.len - 12;
    if (s[ip] != 0) return Error.Corrupt;
    ip += 1;
    const records = try xzVarint(s[0..index_end], &ip);
    var pos: u64 = 12;
    var made: u64 = 0;
    for (0..std.math.cast(usize, records) orelse return Error.Corrupt) |_| {
        const unpadded = try xzVarint(s[0..index_end], &ip);
        const unpacked = try xzVarint(s[0..index_end], &ip);
        // A block: its header (at least 8 bytes), data, padding to four
        // bytes, the check. It ends before the index; its output within
        // what was made.
        if (unpadded < 8 + check_len or unpadded > index_at - pos) return Error.Corrupt;
        if (unpacked > out.len - made) return Error.Corrupt;
        // The unpadded size leaves the padding out; the check is after it.
        const padded = std.mem.alignForward(u64, unpadded, 4);
        if (padded > index_at - pos) return Error.Corrupt;
        const stored = s[@intCast(pos + padded - check_len)..][0..check_len];
        const body = out[@intCast(made)..][0..@intCast(unpacked)];
        switch (check) {
            1 => if (std.hash.Crc32.hash(body) != std.mem.readInt(u32, stored[0..4], .little)) return Error.Corrupt,
            4 => if (std.hash.crc.Crc64Xz.hash(body) != std.mem.readInt(u64, stored[0..8], .little)) return Error.Corrupt,
            10 => {
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(body, &digest, .{});
                if (!std.mem.eql(u8, &digest, stored)) return Error.Corrupt;
            },
            else => {},
        }
        pos += std.mem.alignForward(u64, unpadded, 4);
        made += unpacked;
        if (pos > index_at) return Error.Corrupt;
    }
    if (pos != index_at or made != out.len) return Error.Corrupt;
}

/// An xz multibyte integer (at most nine bytes, 63 bits) at `ip.*`.
fn xzVarint(s: []const u8, ip: *usize) Error!u64 {
    var v: u64 = 0;
    for (0..9) |i| {
        if (ip.* >= s.len) return Error.Corrupt;
        const b = s[ip.*];
        ip.* += 1;
        v |= @as(u64, b & 0x7f) << @intCast(7 * i);
        if (b & 0x80 == 0) {
            if (b == 0 and i != 0) return Error.Corrupt;
            return v;
        }
    }
    return Error.Corrupt;
}

/// The .lzma format, or with `size` the raw stream after a 5-byte
/// properties header whose size is the caller's (squashfs's lzma has the
/// 13-byte header itself).
fn lzma(gpa: Allocator, data: []const u8, max: usize, size: ?u64, made: *usize) Error![]u8 {
    const L = std.compress.lzma;
    var r = Io.Reader.fixed(data);
    const params = L.Decode.Params.readHeader(&r, if (size) |s| .{ .unpacked_size = .{ .use_provided = s } } else .{}) catch return Error.Corrupt;
    return lzmaParams(gpa, &r, max, params, made);
}

/// A bare LZMA1 stream -- no properties, no size, ended by its end
/// marker -- with lc=3 lp=0 pb=2: a block of OpenWrt's squashfs-lzma
/// (SquashFS 3.x). `out` filled at most; the bytes made.
pub fn lzmaRaw(gpa: Allocator, data: []const u8, out: []u8) Error!usize {
    var meter = types.Meter{ .child = gpa, .quota = memoryFor(out.len) };
    var made: usize = 0;
    var r = Io.Reader.fixed(data);
    const got = lzmaParams(meter.allocator(), &r, out.len, .{
        .properties = .{ .lc = 3, .lp = 0, .pb = 2 },
        .dict_size = std.math.maxInt(u32),
        .unpacked_size = null,
    }, &made) catch |e| return if (meter.hit) Error.TooLarge else e;
    defer gpa.free(got);
    @memcpy(out[0..got.len], got);
    return got.len;
}

/// What an LZMA1 stream has made so far, as the dictionary too. std's
/// own (lzma.Decode.CircularBuffer) appends where it should overwrite
/// once it has wrapped, so any stream longer than its dictionary --
/// `xz --format=lzma --lzma1=dict=4096` of 20 kB -- ran into an
/// assertion (PLAN.md M33 FT-1): the decoder (std's `Decode.process`,
/// which takes its buffer as `anytype`) is driven over this instead.
const LzmaOut = struct {
    list: std.ArrayList(u8) = .empty,
    /// The format's name for `list.items.len`.
    len: usize = 0,
    max: usize,
    dict_size: usize,
    /// More than `max` was asked for.
    over: bool = false,

    pub fn lastOr(o: LzmaOut, lit: u8) u8 {
        return if (o.len == 0) lit else o.list.items[o.len - 1];
    }

    pub fn lastN(o: LzmaOut, dist: usize) !u8 {
        if (dist == 0 or dist > o.len or dist > o.dict_size) return error.CorruptInput;
        return o.list.items[o.len - dist];
    }

    pub fn appendLiteral(o: *LzmaOut, gpa: Allocator, lit: u8, _: *Io.Writer) !void {
        if (o.len >= o.max) {
            o.over = true;
            return error.CorruptInput;
        }
        try o.list.append(gpa, lit);
        o.len += 1;
    }

    pub fn appendLz(o: *LzmaOut, gpa: Allocator, len: usize, dist: usize, _: *Io.Writer) !void {
        if (dist == 0 or dist > o.len or dist > o.dict_size) return error.CorruptInput;
        if (len > o.max - o.len) {
            o.over = true;
            return error.CorruptInput;
        }
        try o.list.ensureUnusedCapacity(gpa, len);
        // Byte by byte: a match may overlap what it writes.
        for (0..len) |_| o.list.appendAssumeCapacity(o.list.items[o.list.items.len - dist]);
        o.len += len;
    }
};

fn lzmaParams(gpa: Allocator, r: *Io.Reader, max: usize, params: std.compress.lzma.Decode.Params, made: *usize) Error![]u8 {
    const L = std.compress.lzma;
    if (params.unpacked_size) |s| if (s > max) return Error.TooLarge;
    var out = LzmaOut{ .max = max, .dict_size = params.dict_size };
    errdefer out.list.deinit(gpa);
    defer made.* = out.len;
    var rc = L.RangeDecoder.init(r) catch return Error.Corrupt;
    var dec = L.Decode.init(gpa, params.properties) catch return Error.OutOfMemory;
    defer dec.deinit(gpa);
    // `process` asks for a writer for its buffer's sake: unused here.
    var unused = Io.Writer.Allocating.init(gpa);
    defer unused.deinit();
    var n_read: u64 = 0;
    while (true) {
        // A stream of unknown size ends at its end marker and nowhere
        // else: the range coder's code is 0 there, but it can be 0
        // between any two symbols (std ends on that; a valid stream was
        // then cut short and called good).
        if (params.unpacked_size) |size| {
            if (out.len >= size) break;
        }
        const status = dec.process(r, &unused, &out, &rc, &n_read) catch |e| return switch (e) {
            error.OutOfMemory => Error.OutOfMemory,
            else => if (out.over) Error.TooLarge else Error.Corrupt,
        };
        if (status == .finished) break;
    }
    if (params.unpacked_size) |size| if (out.len != size) return Error.Corrupt;
    return out.list.toOwnedSlice(gpa);
}

/// The length of the zstd frame at the start of `data`, from its block
/// headers: std's decoder reads on into whatever follows a frame.
pub fn zstdFrameLen(data: []const u8) Error!usize {
    if (data.len < 6 or !std.mem.eql(u8, data[0..4], "\x28\xb5\x2f\xfd")) return Error.Corrupt;
    const fhd = data[4];
    const fcs_flag = fhd >> 6;
    const single = (fhd >> 5) & 1 == 1;
    if ((fhd >> 3) & 1 == 1) return Error.Corrupt;
    const did: usize = switch (fhd & 3) {
        0 => 0,
        1 => 1,
        2 => 2,
        else => 4,
    };
    const fcs: usize = switch (fcs_flag) {
        0 => if (single) 1 else 0,
        1 => 2,
        2 => 4,
        else => 8,
    };
    var p: usize = 5 + @as(usize, if (single) 0 else 1) + did + fcs;
    while (true) {
        if (data.len < 3 or p > data.len - 3) return Error.Corrupt;
        const h: u32 = std.mem.readInt(u24, data[p..][0..3], .little);
        p += 3;
        const size: usize = h >> 3;
        const body: usize = switch ((h >> 1) & 3) {
            0, 2 => size,
            1 => 1,
            else => return Error.Corrupt,
        };
        if (body > data.len - p) return Error.Corrupt;
        p += body;
        if (h & 1 == 1) break;
    }
    if ((fhd >> 2) & 1 == 1) {
        if (data.len - p < 4) return Error.Corrupt;
        p += 4;
    }
    return p;
}

fn zstd(gpa: Allocator, scratch: Allocator, all: []const u8, max: usize, used: *usize, made: *usize) Error![]u8 {
    const Z = std.compress.zstd;
    const data = all[0..try zstdFrameLen(all)];
    var r = Io.Reader.fixed(data);
    const window = Z.default_window_len;
    // The window is fixed (8 MiB): not what a bad stream is charged.
    const buf = try scratch.alloc(u8, window + Z.block_size_max);
    defer scratch.free(buf);
    var d = Z.Decompress.init(&r, buf, .{ .window_len = window });
    const out = drain(gpa, &d.reader, max, made) catch |e| return switch (e) {
        error.StreamTooLong => Error.TooLarge,
        error.OutOfMemory => Error.OutOfMemory,
        error.ReadFailed => Error.Corrupt,
    };
    used.* = r.seek;
    return out;
}

/// LZO1X (lzo1x_decompress_safe, the classic bitstream): `out` filled
/// exactly unless `at_most`.
pub fn lzo1x(in: []const u8, out: []u8, at_most: bool) Error!usize {
    var ip: usize = 0;
    var op: usize = 0;
    const L = struct {
        fn byte(src: []const u8, i: *usize) Error!usize {
            if (i.* >= src.len) return Error.Corrupt;
            i.* += 1;
            return src[i.* - 1];
        }
        /// A run length: `base` plus 255 per zero byte plus the next.
        fn run(src: []const u8, i: *usize, base: usize) Error!usize {
            var t: usize = 0;
            while (true) {
                const b = try byte(src, i);
                if (b != 0) return t + base + b;
                t += 255;
                if (t > 1 << 30) return Error.Corrupt;
            }
        }
        fn lits(src: []const u8, i: *usize, dst: []u8, o: *usize, n: usize) Error!void {
            if (n > src.len - i.* or n > dst.len - o.*) return Error.Corrupt;
            @memcpy(dst[o.*..][0..n], src[i.*..][0..n]);
            i.* += n;
            o.* += n;
        }
        fn copy(dst: []u8, o: *usize, back: usize, n: usize) Error!void {
            if (back == 0 or back > o.* or n > dst.len - o.*) return Error.Corrupt;
            var s = o.* - back;
            for (0..n) |_| {
                dst[o.*] = dst[s];
                o.* += 1;
                s += 1;
            }
        }
    };
    if (in.len < 3) return Error.Corrupt;
    var t: usize = 0;
    // The state machine of lzo1x_d.ch; `state` is where the goto went.
    var state: enum { loop, first_literal_run, match, match_next } = .loop;
    if (in[0] > 17) {
        ip = 1;
        t = in[0] - 17;
        if (t < 4) {
            state = .match_next;
        } else {
            try L.lits(in, &ip, out, &op, t);
            state = .first_literal_run;
        }
    }
    while (true) switch (state) {
        .loop => {
            t = try L.byte(in, &ip);
            if (t >= 16) {
                state = .match;
                continue;
            }
            if (t == 0) t = try L.run(in, &ip, 15);
            try L.lits(in, &ip, out, &op, t + 3);
            state = .first_literal_run;
        },
        .first_literal_run => {
            t = try L.byte(in, &ip);
            if (t >= 16) {
                state = .match;
                continue;
            }
            const b = try L.byte(in, &ip);
            try L.copy(out, &op, 1 + 0x0800 + (t >> 2) + (b << 2), 3);
            t = in[ip - 2] & 3;
            if (t == 0) state = .loop else state = .match_next;
        },
        .match_next => {
            try L.lits(in, &ip, out, &op, t);
            t = try L.byte(in, &ip);
            state = .match;
        },
        .match => {
            if (t >= 64) {
                const b = try L.byte(in, &ip);
                try L.copy(out, &op, 1 + ((t >> 2) & 7) + (b << 3), (t >> 5) - 1 + 2);
            } else if (t >= 32) {
                t &= 31;
                if (t == 0) t = try L.run(in, &ip, 31);
                const b0 = try L.byte(in, &ip);
                const b1 = try L.byte(in, &ip);
                try L.copy(out, &op, 1 + (b0 >> 2) + (b1 << 6), t + 2);
            } else if (t >= 16) {
                var back: usize = (t & 8) << 11;
                t &= 7;
                if (t == 0) t = try L.run(in, &ip, 7);
                const b0 = try L.byte(in, &ip);
                const b1 = try L.byte(in, &ip);
                back += (b0 >> 2) + (b1 << 6);
                if (back == 0) {
                    // End of stream (with t == 1).
                    if (t != 1) return Error.Corrupt;
                    if (!at_most and op != out.len) return Error.Corrupt;
                    return op;
                }
                try L.copy(out, &op, back + 0x4000, t + 2);
            } else {
                const b = try L.byte(in, &ip);
                try L.copy(out, &op, 1 + (t >> 2) + (b << 2), 2);
            }
            t = in[ip - 2] & 3;
            state = if (t == 0) .loop else .match_next;
        },
    };
}

/// An LZ4 block (LZ4_decompress_safe): `out` filled exactly unless
/// `at_most`.
pub fn lz4Block(in: []const u8, out: []u8, at_most: bool) Error!usize {
    var ip: usize = 0;
    var op: usize = 0;
    while (true) {
        if (ip >= in.len) return Error.Corrupt;
        const token = in[ip];
        ip += 1;
        var lit: usize = token >> 4;
        if (lit == 15) while (true) {
            if (ip >= in.len) return Error.Corrupt;
            lit += in[ip];
            ip += 1;
            if (in[ip - 1] != 255) break;
        };
        if (lit > in.len - ip or lit > out.len - op) return Error.Corrupt;
        @memcpy(out[op..][0..lit], in[ip..][0..lit]);
        ip += lit;
        op += lit;
        if (ip == in.len) break;
        if (in.len - ip < 2) return Error.Corrupt;
        const back: usize = std.mem.readInt(u16, in[ip..][0..2], .little);
        ip += 2;
        var n: usize = (token & 15) + 4;
        if ((token & 15) == 15) while (true) {
            if (ip >= in.len) return Error.Corrupt;
            n += in[ip];
            ip += 1;
            if (in[ip - 1] != 255) break;
        };
        if (back == 0 or back > op or n > out.len - op) return Error.Corrupt;
        for (0..n) |_| {
            out[op] = out[op - back];
            op += 1;
        }
    }
    if (!at_most and op != out.len) return Error.Corrupt;
    return op;
}

/// JFFS2's rtime: `out` filled exactly.
pub fn rtime(in: []const u8, out: []u8) Error!void {
    var positions = [_]usize{0} ** 256;
    var ip: usize = 0;
    var op: usize = 0;
    while (op < out.len) {
        if (in.len - ip < 2) return Error.Corrupt;
        const value = in[ip];
        var repeat: usize = in[ip + 1];
        ip += 2;
        out[op] = value;
        op += 1;
        var back = positions[value];
        positions[value] = op;
        if (repeat > out.len - op) return Error.Corrupt;
        while (repeat > 0) : (repeat -= 1) {
            out[op] = out[back];
            op += 1;
            back += 1;
        }
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "lzo1x: literals only, a match, the end marker" {
    // 0x11 0 0 is the end; a first byte > 17 is a literal run.
    var out: [8]u8 = undefined;
    // 21-17 = 4 literals "abcd", then end.
    try testing.expectEqual(4, try lzo1x("\x15abcd\x11\x00\x00", out[0..4], false));
    try testing.expectEqualStrings("abcd", out[0..4]);
    try testing.expectError(Error.Corrupt, lzo1x("\x15abcd\x11\x00\x00", out[0..5], false));
    try testing.expectError(Error.Corrupt, lzo1x("\x15abc", out[0..4], false));
}

test "lz4 block: literals and an overlapping match" {
    var out: [12]u8 = undefined;
    // token 0x24: 2 literals "ab", match len 4+4=8 at offset 2; then a
    // last token of 2 literals.
    const n = try lz4Block("\x24ab\x02\x00\x20xy", &out, false);
    try testing.expectEqual(12, n);
    try testing.expectEqualStrings("ababababab" ++ "xy", &out);
    try testing.expectError(Error.Corrupt, lz4Block("\x24ab\x03\x00\x20xy", &out, false));
}

test "xz: a block's check is verified -- a flipped byte anywhere in the stream is refused" {
    const gpa = testing.allocator;
    const text = @embedFile("testdata/text.txt");
    // xz --check=crc32 / crc64 / sha256; four blocks (--block-size=6000)
    // with crc64; --check=none.
    const streams = [_][]const u8{
        @embedFile("testdata/text.xz"),
        @embedFile("testdata/text-crc64.xz"),
        @embedFile("testdata/text-sha256.xz"),
        @embedFile("testdata/text-blocks.xz"),
    };
    for (streams, [_]usize{ 4, 8, 32, 8 }) |z, check_len| {
        const o = try stream(gpa, .xz, z, 1 << 20, null);
        defer gpa.free(o);
        try testing.expectEqualStrings(text, o);
        const copy = try gpa.dupe(u8, z);
        defer gpa.free(copy);
        // The last block's check is just before the index: backward size
        // from the footer.
        const index_at = z.len - 12 - (@as(usize, std.mem.readInt(u32, z[z.len - 8 ..][0..4], .little)) + 1) * 4;
        var i: usize = 0;
        var accepted: usize = 0;
        while (i < z.len) : (i += if (i + 80 >= z.len or (i + check_len + 8 >= index_at and i < index_at)) 1 else 7) {
            @memcpy(copy, z);
            copy[i] ^= 0x10;
            if (stream(gpa, .xz, copy, 1 << 20, null)) |got| {
                // Refused, or the same bytes: std does not ask that the
                // range coder end at zero, so the last byte of a chunk
                // can change under it without changing what it decodes
                // to (xz refuses that too). Never other bytes.
                defer gpa.free(got);
                try testing.expectEqualStrings(text, got);
                accepted += 1;
            } else |e| switch (e) {
                error.OutOfMemory => return e,
                else => {},
            }
        }
        try testing.expect(accepted <= 4);
        // The check itself, each byte: std alone accepted all of these.
        for (index_at - check_len..index_at) |k| {
            @memcpy(copy, z);
            copy[k] ^= 1;
            try testing.expectError(Error.Corrupt, stream(gpa, .xz, copy, 1 << 20, null));
        }
    }
    // No check: nothing to verify, the stream reads.
    const o = try stream(gpa, .xz, @embedFile("testdata/text-none.xz"), 1 << 20, null);
    defer gpa.free(o);
    try testing.expectEqualStrings(text, o);
    try mutateBlock(.xz, @embedFile("testdata/text-blocks.xz"), text.len);
    try mutateBlock(.xz, @embedFile("testdata/text-sha256.xz"), text.len);
}

test "xz: an index that does not add up to its blocks is refused" {
    // The index's records are not compared with the blocks by std: one
    // that names a shorter block (its CRC made good) would move where
    // the check is looked for.
    const gpa = testing.allocator;
    const z = @embedFile("testdata/text.xz");
    const copy = try gpa.dupe(u8, z);
    defer gpa.free(copy);
    const index_at = z.len - 12 - (@as(usize, std.mem.readInt(u32, z[z.len - 8 ..][0..4], .little)) + 1) * 4;
    // 0, one record, unpadded size (two bytes here), uncompressed size.
    try testing.expectEqual(0, z[index_at]);
    try testing.expectEqual(1, z[index_at + 1]);
    for ([_]usize{ index_at + 2, index_at + 4 }) |k| {
        @memcpy(copy, z);
        copy[k] -%= 4;
        const crc_at = z.len - 16;
        std.mem.writeInt(u32, copy[crc_at..][0..4], std.hash.Crc32.hash(copy[index_at..crc_at]), .little);
        try testing.expectError(Error.Corrupt, stream(gpa, .xz, copy, 1 << 20, null));
    }
    var ip: usize = 0;
    try testing.expectEqual(300, try xzVarint("\xac\x02", &ip));
    ip = 0;
    try testing.expectError(Error.Corrupt, xzVarint("\xac\x80\x00", &ip));
    ip = 0;
    try testing.expectError(Error.Corrupt, xzVarint("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff", &ip));
}

test "an .lzma stream longer than its dictionary (std's buffer asserted once it wrapped)" {
    // xz -c --format=lzma --lzma1=dict=4096 < testdata/text.txt
    const text = @embedFile("testdata/text.txt");
    const o = try stream(testing.allocator, .lzma, @embedFile("testdata/text-dict4k.lzma"), 1 << 20, null);
    defer testing.allocator.free(o);
    try testing.expectEqualStrings(text, o);
    try testing.expectError(Error.TooLarge, stream(testing.allocator, .lzma, @embedFile("testdata/text-dict4k.lzma"), text.len - 1, null));
    try mutateBlock(.lzma, @embedFile("testdata/text-dict4k.lzma"), text.len);
}

test "an .lzma stream of unknown size ends at its end marker, not where the range coder's code is 0" {
    // Proofreading (PLAN.md M33 FT-1): the loop (as std's) took a code of
    // 0 between two symbols for the end, so a valid stream was cut there
    // and reported good -- 1.4 MB of 24 MB with xz's own output. In
    // images.py's lzma_literals a run of zero bytes coded as literals
    // holds the code at 0 from the fifth byte on: 4 bytes were returned.
    var want: [6009]u8 = @splat(0);
    @memcpy(want[0..4], "run ");
    @memcpy(want[6004..], " end\n");
    const o = try stream(testing.allocator, .lzma, @embedFile("testdata/run-literals.lzma"), 1 << 20, null);
    defer testing.allocator.free(o);
    try testing.expectEqualSlices(u8, &want, o);
    // The same without its marker: `xz -t` says "Unexpected end of
    // input", and so it is refused here.
    try testing.expectError(Error.Corrupt, stream(testing.allocator, .lzma, @embedFile("testdata/run-nomarker.lzma"), 1 << 20, null));
    try mutateBlock(.lzma, @embedFile("testdata/run-literals.lzma"), want.len);
}

test "a bare LZMA stream: to its end marker, an error without one or past the room" {
    // python3: lzma.compress(b"squashfs-lzma " * 40, format=FORMAT_RAW,
    // filters=[{id: FILTER_LZMA1, lc: 3, lp: 0, pb: 2, dict_size: 1 << 20}])
    const z = "\x00\x39\x9c\x4b\x02\x08\x68\x2d\x1c\x39\x4e\x6d\xa5\x84\x64\xe1\x02\x47\x63\x87\x22\xe0\x4f\xff\xff\xf5\x73\x00\x00";
    var out: [600]u8 = undefined;
    try testing.expectEqual(560, try lzmaRaw(testing.allocator, z, &out));
    try testing.expectEqualStrings("squashfs-lzma " ** 40, out[0..560]);
    // Room for less than it makes; cut before its end marker; nothing.
    try testing.expectError(Error.TooLarge, lzmaRaw(testing.allocator, z, out[0..559]));
    try testing.expectError(Error.Corrupt, lzmaRaw(testing.allocator, z[0 .. z.len - 6], &out));
    try testing.expectError(Error.Corrupt, lzmaRaw(testing.allocator, "", &out));
    var prng = std.Random.DefaultPrng.init(0x3a);
    const rand = prng.random();
    var copy: [z.len]u8 = undefined;
    for (0..2000) |round| {
        @memcpy(&copy, z);
        for (0..1 + rand.uintLessThan(usize, 3)) |_| copy[rand.uintLessThan(usize, copy.len)] = rand.int(u8);
        const len = if (round % 2 == 0) rand.uintLessThan(usize, copy.len + 1) else copy.len;
        _ = lzmaRaw(testing.allocator, copy[0..len], &out) catch |e| switch (e) {
            error.OutOfMemory => return e,
            else => {},
        };
    }
}

test "rtime: a run copies from the last place of the byte" {
    var out: [6]u8 = undefined;
    try rtime("a\x00b\x00a\x02", &out[0..5].*);
    try testing.expectEqualStrings("ababa", out[0..5]);
}

fn mutateBlock(m: Method, seed: []const u8, n: usize) !void {
    var prng = std.Random.DefaultPrng.init(0x10a4 + @as(u64, @intFromEnum(m)));
    const rand = prng.random();
    const copy = try testing.allocator.dupe(u8, seed);
    defer testing.allocator.free(copy);
    var out: [32768]u8 = undefined;
    for (0..600) |round| {
        @memcpy(copy, seed);
        for (0..1 + rand.uintLessThan(usize, 3)) |_| {
            const i = rand.uintLessThan(usize, copy.len);
            copy[i] = if (rand.boolean()) rand.int(u8) else copy[i] ^ (@as(u8, 1) << rand.int(u3));
        }
        const len = if (round % 2 == 0) rand.uintLessThan(usize, copy.len + 1) else copy.len;
        _ = block(testing.allocator, m, copy[0..len], out[0..n], round % 4 == 0) catch {};
        if (stream(testing.allocator, m, copy[0..len], 1 << 16, null)) |o| testing.allocator.free(o) else |e| switch (e) {
            error.OutOfMemory => return e,
            else => {},
        }
        rtime(copy[0..len], out[0..n]) catch {};
    }
}

test "mutated streams of every method: an error or bytes, never a panic" {
    // Streams made by the system's tools from the same text
    // (testdata/README says how).
    const text = @embedFile("testdata/text.txt");
    try mutateBlock(.lzo, @embedFile("testdata/text.lzo1x"), text.len);
    try mutateBlock(.lz4, @embedFile("testdata/text.lz4b"), text.len);
    try mutateBlock(.xz, @embedFile("testdata/text.xz"), text.len);
    try mutateBlock(.lzma, @embedFile("testdata/text.lzma"), text.len);
    try mutateBlock(.zstd, @embedFile("testdata/text.zst"), text.len);
    try mutateBlock(.gzip, @embedFile("testdata/text.gz"), text.len);
}

test "a stream that fails says what it made; a decoder past its quota is TooLarge" {
    const gpa = testing.allocator;
    const text = @embedFile("testdata/text.txt");
    // gzip and xz whose checks fail at the end: the whole text was made.
    {
        const z = try gpa.dupe(u8, @embedFile("testdata/text.gz"));
        defer gpa.free(z);
        z[z.len - 8] ^= 0xff;
        var made: usize = 0;
        try testing.expectError(Error.Corrupt, streamMade(gpa, .gzip, z, 1 << 20, null, &made));
        try testing.expect(made >= text.len);
    }
    // Asked for 100 bytes, each decoder stops having held at most
    // memoryFor(100), and says so.
    inline for (.{ .{ Method.xz, "testdata/text.xz" }, .{ Method.lzma, "testdata/text.lzma" }, .{ Method.zstd, "testdata/text.zst" }, .{ Method.gzip, "testdata/text.gz" } }) |c| {
        var made: usize = 0;
        try testing.expectError(Error.TooLarge, streamMade(gpa, c[0], @embedFile(c[1]), 100, null, &made));
        try testing.expect(made > 100 and made <= memoryFor(100));
    }
    // A decoder that would hold more than its quota is stopped there: std
    // xz holds a whole block (here 20000 bytes) whatever its limit.
    var meter = types.Meter{ .child = gpa, .quota = 4096 };
    var u: usize = 0;
    var k: usize = 0;
    try testing.expectError(Error.OutOfMemory, xz(meter.allocator(), @embedFile("testdata/text.xz"), 10, &u, &k));
    try testing.expect(meter.hit and meter.peak <= 4096);
}

test "the tools' streams decode to the text" {
    const gpa = testing.allocator;
    const text = @embedFile("testdata/text.txt");
    var out: [text.len]u8 = undefined;
    try testing.expectEqual(text.len, try lzo1x(@embedFile("testdata/text.lzo1x"), &out, false));
    try testing.expectEqualStrings(text, &out);
    try testing.expectEqual(text.len, try lz4Block(@embedFile("testdata/text.lz4b"), &out, false));
    try testing.expectEqualStrings(text, &out);
    inline for (.{ .{ Method.xz, "testdata/text.xz" }, .{ Method.lzma, "testdata/text.lzma" }, .{ Method.zstd, "testdata/text.zst" }, .{ Method.gzip, "testdata/text.gz" } }) |c| {
        const z = @embedFile(c[1]);
        const more = try std.mem.concat(gpa, u8, &.{ z, "after" });
        defer gpa.free(more);
        var used: usize = 0;
        const o = try stream(gpa, c[0], more, 1 << 20, &used);
        defer gpa.free(o);
        try testing.expectEqualStrings(text, o);
        if (c[0] != .lzma) try testing.expectEqual(z.len, used);
        try testing.expectError(Error.TooLarge, stream(gpa, c[0], z, 100, null));
    }
}
