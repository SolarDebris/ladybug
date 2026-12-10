//! The one way ladybug inflates a deflate stream (PLAN.md M32 BUG-3): a
//! gzip payload in a uImage, FIT or Android image, a snapshot's MEM
//! section. A stream that is corrupt or cut short is `error.Corrupt`,
//! never a panic.
//!
//! Why a wrapper and not std.compress.flate.Decompress alone: in Zig
//! 0.16.0 a truncated stream can panic inside it. `tossBitsShort`
//! (Decompress.zig:581) checks `bufferedLen() * 8 + consumed_bits < n`
//! where the bits left are `bufferedLen() * 8 - consumed_bits`, so near
//! the end of the input it lets a symbol through that is longer than what
//! is left. `tossBits` then tosses more bytes than are buffered (the
//! assertion in Reader.toss, reached from Decompress.zig:548), or leaves
//! `consumed_bits` set with nothing buffered, and the next `peekBitsEnding`
//! computes `0 * 8 - consumed_bits` (Decompress.zig:540: an integer
//! overflow). Both are on the path only when the input reports
//! EndOfStream with fewer than four bytes buffered: the "ending" functions
//! run only then. For an upstream report: the fix there is `-` for `+` in
//! `tossBitsShort`; a reproduction is any gzip stream of a few KiB cut at
//! each length (this file's test does that).
//!
//! What is done here instead of vendoring the inflater: the input is
//! given to it through a reader that never reports EndOfStream. It serves
//! the stream, then `PAD` zero bytes, then fails (ReadFailed). With the
//! padding, every peek of up to 32 bits inside the real stream succeeds,
//! so the buggy ending path is never taken; past the padding the read
//! fails cleanly. A stream that needed bits from the padding was cut
//! short, which `inflate` checks after it: more bytes consumed than the
//! stream has is `error.Corrupt`. A valid stream never reads past its own
//! end (the inflater consumes only the bits it decodes), so its output is
//! byte for byte what Decompress gives it. Chosen over validating the
//! framing first (that is a second inflater) and over a pinned copy of
//! Decompress.zig (1,200 lines to keep in step with std).

const std = @import("std");
const Allocator = std.mem.Allocator;
const flate = std.compress.flate;
const Io = std.Io;

pub const Error = error{
    /// Not a deflate stream of the container's kind, cut short, a bad
    /// trailer checksum or length, or decoding past `max`'s cousin
    /// `exactly` without reaching it.
    Corrupt,
    /// More than `at_most` bytes.
    TooLarge,
} || Allocator.Error;

/// How much output to take.
pub const Limit = union(enum) {
    /// The whole stream, up to its end, failing past this many bytes.
    at_most: usize,
    /// Exactly this many bytes (what follows them is not read): a
    /// snapshot's MEM section, whose length is in its header.
    exactly: usize,
};

/// Inflate `data` (a `container` stream). For gzip and zlib with
/// `.at_most`, the trailer's checksum (and gzip's length) is checked.
/// The caller owns the result, allocated in `gpa`.
pub fn inflate(gpa: Allocator, data: []const u8, container: flate.Container, limit: Limit) Error![]u8 {
    var used: usize = 0;
    return inflateUsed(gpa, data, container, limit, &used);
}

/// `inflate`, also saying how many bytes of `data` the stream took
/// (trailer included): a stream found inside a larger blob ends there
/// (`ladybug unpack`, PLAN.md M33 FT-1).
pub fn inflateUsed(gpa: Allocator, data: []const u8, container: flate.Container, limit: Limit, used: *usize) Error![]u8 {
    var made: usize = 0;
    return inflateMade(gpa, data, container, limit, used, &made);
}

/// `inflateUsed`, also saying how many bytes it made, whether or not the
/// stream turned out good: the work a corrupt stream cost (`ladybug
/// unpack` charges it to --max-bytes, PLAN.md M33 FT-1).
pub fn inflateMade(gpa: Allocator, data: []const u8, container: flate.Container, limit: Limit, used: *usize, made: *usize) Error![]u8 {
    var in_buf: [16 << 10]u8 = undefined;
    var src = Padded.init(data, &in_buf);
    made.* = 0;
    switch (limit) {
        // Into a window, then out of it: the direct mode would stall on a
        // match longer than what is left to take.
        .exactly => |n| {
            made.* = n;
            const out = try gpa.alloc(u8, n);
            errdefer gpa.free(out);
            const window = try std.heap.page_allocator.alloc(u8, flate.max_window_len);
            defer std.heap.page_allocator.free(window);
            var d: flate.Decompress = .init(&src.reader, container, window);
            d.reader.readSliceAll(out) catch return Error.Corrupt;
            // Bits from the padding: the stream was cut short. (What the
            // window decoded ahead of `out` counts too: it is the stream's.)
            if (src.consumed() > data.len) return Error.Corrupt;
            used.* = src.consumed();
            return out;
        },
        .at_most => |max| {
            var aw: Io.Writer.Allocating = .init(gpa);
            errdefer aw.deinit();
            var d: flate.Decompress = .init(&src.reader, container, &.{});
            while (true) {
                // (A limit smaller than a match stalls the direct mode: a
                // MiB at a time, so what is made is at most `max` + 1 MiB.)
                defer made.* = aw.written().len;
                _ = d.reader.stream(&aw.writer, .limited(1 << 20)) catch |e| switch (e) {
                    error.EndOfStream => break,
                    error.ReadFailed => return Error.Corrupt,
                    error.WriteFailed => return Error.OutOfMemory,
                };
                if (aw.written().len > max) return Error.TooLarge;
            }
            if (src.consumed() > data.len) return Error.Corrupt;
            // The decompressor reads the trailer but leaves checking it.
            const out = aw.written();
            switch (d.container_metadata) {
                .gzip => |g| if (g.crc != std.hash.Crc32.hash(out) or g.count != @as(u32, @truncate(out.len))) return Error.Corrupt,
                .zlib => |z| if (z.adler != std.hash.Adler32.hash(out)) return Error.Corrupt,
                .raw => {},
            }
            used.* = src.consumed();
            return aw.toOwnedSlice();
        },
    }
}

/// Bytes past the end of the stream: enough for a 32-bit peek at its last
/// byte.
const PAD = 4;

/// A reader of `data` then `PAD` zeros, then ReadFailed: never
/// EndOfStream (see the top of the file).
const Padded = struct {
    data: []const u8,
    /// How many bytes of data and padding have been put in the buffer.
    served: usize = 0,
    reader: Io.Reader,

    fn init(data: []const u8, buffer: []u8) Padded {
        return .{ .data = data, .reader = .{
            .vtable = &.{ .stream = stream, .readVec = readVec },
            .buffer = buffer,
            .seek = 0,
            .end = 0,
        } };
    }

    /// Bytes the reader of this has taken.
    fn consumed(self: *const Padded) usize {
        return self.served - (self.reader.end - self.reader.seek);
    }

    /// More into the buffer, as much as fits.
    fn fill(r: *Io.Reader) Io.Reader.Error!void {
        const self: *Padded = @alignCast(@fieldParentPtr("reader", r));
        if (r.seek == r.end) {
            r.seek = 0;
            r.end = 0;
        } else if (r.end == r.buffer.len) {
            const keep = r.buffer[r.seek..r.end];
            @memmove(r.buffer[0..keep.len], keep);
            r.end = keep.len;
            r.seek = 0;
        }
        const room = r.buffer[r.end..];
        const total = self.data.len + PAD;
        if (self.served >= total) return error.ReadFailed;
        const n = @min(room.len, total - self.served);
        for (room[0..n], self.served..) |*b, i| b.* = if (i < self.data.len) self.data[i] else 0;
        self.served += n;
        r.end += n;
    }

    fn readVec(r: *Io.Reader, data: [][]u8) Io.Reader.Error!usize {
        _ = data;
        try fill(r);
        return 0;
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        _ = w;
        _ = limit;
        try fill(r);
        return 0;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

fn compress(gpa: Allocator, data: []const u8, container: flate.Container) ![]u8 {
    var aw: Io.Writer.Allocating = try .initCapacity(gpa, 64);
    errdefer aw.deinit();
    const buf = try gpa.alloc(u8, flate.max_window_len);
    defer gpa.free(buf);
    var c = try flate.Compress.init(&aw.writer, buf, container, .default);
    try c.writer.writeAll(data);
    try c.finish();
    return aw.toOwnedSlice();
}

fn sample(gpa: Allocator, n: usize, seed: u64) ![]u8 {
    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();
    const raw = try gpa.alloc(u8, n);
    for (raw, 0..) |*b, i| b.* = if (i % 5 == 0) rand.int(u8) else "inflate me"[i % 10];
    return raw;
}

test "every container round-trips, and every cut of it is Corrupt, never a panic" {
    const gpa = testing.allocator;
    const raw = try sample(gpa, 5000, 1);
    defer gpa.free(raw);
    for ([_]flate.Container{ .gzip, .zlib, .raw }) |container| {
        const z = try compress(gpa, raw, container);
        defer gpa.free(z);
        const out = try inflate(gpa, z, container, .{ .at_most = 1 << 20 });
        defer gpa.free(out);
        try testing.expectEqualSlices(u8, raw, out);
        const ex = try inflate(gpa, z, container, .{ .exactly = raw.len });
        defer gpa.free(ex);
        try testing.expectEqualSlices(u8, raw, ex);
        // Trailing bytes after the stream are not read.
        const more = try std.mem.concat(gpa, u8, &.{ z, "trailing" });
        defer gpa.free(more);
        const out2 = try inflate(gpa, more, container, .{ .at_most = 1 << 20 });
        defer gpa.free(out2);
        try testing.expectEqualSlices(u8, raw, out2);
        // A raw stream cut at its very end may still hold every byte (the
        // final block's padding bits): Corrupt or the same bytes.
        for (0..z.len) |cut| {
            if (inflate(gpa, z[0..cut], container, .{ .at_most = 1 << 20 })) |o| {
                defer gpa.free(o);
                try testing.expect(container == .raw and std.mem.eql(u8, o, raw));
            } else |e| try testing.expectEqual(Error.Corrupt, e);
            if (inflate(gpa, z[0..cut], container, .{ .exactly = raw.len })) |o| {
                defer gpa.free(o);
                try testing.expectEqualSlices(u8, raw, o);
            } else |e| try testing.expectEqual(Error.Corrupt, e);
        }
    }
}

test "inflateUsed says where the stream ends" {
    const gpa = testing.allocator;
    const raw = try sample(gpa, 3000, 4);
    defer gpa.free(raw);
    for ([_]flate.Container{ .gzip, .zlib, .raw }) |container| {
        const z = try compress(gpa, raw, container);
        defer gpa.free(z);
        const more = try std.mem.concat(gpa, u8, &.{ z, "trailing bytes" });
        defer gpa.free(more);
        var used: usize = 0;
        const out = try inflateUsed(gpa, more, container, .{ .at_most = 1 << 20 }, &used);
        defer gpa.free(out);
        try testing.expectEqual(z.len, used);
    }
}

test "past at_most is TooLarge; short of exactly is Corrupt" {
    const gpa = testing.allocator;
    const raw = try sample(gpa, 4000, 2);
    defer gpa.free(raw);
    const z = try compress(gpa, raw, .gzip);
    defer gpa.free(z);
    try testing.expectError(Error.TooLarge, inflate(gpa, z, .gzip, .{ .at_most = 100 }));
    try testing.expectError(Error.Corrupt, inflate(gpa, z, .gzip, .{ .exactly = raw.len + 1 }));
    const part = try inflate(gpa, z, .gzip, .{ .exactly = 10 });
    defer gpa.free(part);
    try testing.expectEqualSlices(u8, raw[0..10], part);
}

test "mutated streams: Corrupt, TooLarge or bytes, never a panic" {
    const gpa = testing.allocator;
    const raw = try sample(gpa, 2000, 3);
    defer gpa.free(raw);
    var prng = std.Random.DefaultPrng.init(0x1f1a7e);
    const rand = prng.random();
    for ([_]flate.Container{ .gzip, .raw }) |container| {
        const z = try compress(gpa, raw, container);
        defer gpa.free(z);
        const copy = try gpa.dupe(u8, z);
        defer gpa.free(copy);
        for (0..400) |round| {
            @memcpy(copy, z);
            for (0..1 + rand.uintLessThan(usize, 3)) |_| {
                const i = rand.uintLessThan(usize, copy.len);
                copy[i] = if (rand.boolean()) rand.int(u8) else copy[i] ^ (@as(u8, 1) << rand.int(u3));
            }
            const len = if (round % 2 == 0) rand.uintLessThan(usize, copy.len + 1) else copy.len;
            const limit: Limit = if (round % 3 == 0) .{ .exactly = raw.len } else .{ .at_most = 1 << 16 };
            if (inflate(gpa, copy[0..len], container, limit)) |o| gpa.free(o) else |_| {}
        }
    }
}
