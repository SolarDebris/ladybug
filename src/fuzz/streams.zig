//! Typed fuzz inputs: a stream per device (PLAN.md M33 FT-5).
//!
//! A plain fuzz input is one stream of bytes, and every consumer --
//! `"unmapped": "fuzz"`, the MMIO models, `"net"`/`"usb"` with `"fuzz":
//! true`, injections, a Lua model's `dev:fuzz_input` -- takes its next
//! bytes in turn, so a mutation meant for one device moves what every later
//! reader sees. A *typed* input is a container of named records:
//!
//!     "LBS1"                       the magic
//!     repeated to the end:
//!       u8     name length         0: the default stream
//!       name
//!       u8     kind                what the mutator knows of the data
//!       u16le  data length         cut to what is left of the input
//!       data
//!
//! The record with the empty name is the default stream, what all of
//! today's consumers read; a named record is read only by the device that
//! names it (busdev.lua's `"fuzz": true`, through `dev:fuzz_stream`). An
//! input without the magic is all default stream, so every plain input
//! means what it always meant. A malformed container is read as far as it
//! parses: never an error, since a mutator makes them.
//!
//! The kinds, and what `Mutator` does to each beside byte-level havoc:
//!
//!   bytes    raw bytes
//!   replies  entries `u8 register, u8 n, n bytes`: register-addressed
//!            replies (a sensor) -- lengths, boundary values, entries
//!            duplicated, dropped or re-addressed
//!   deltas   `u32le` instruction counts between events (an interrupt's
//!            timing) -- halved, doubled, set small, bursts inserted
//!   patches  entries `u32le offset, u16le n, n bytes` over a storage's
//!            contents (a SPI flash) -- length-like windows set to
//!            boundary values, offsets nudged, patches grown or added

const std = @import("std");

pub const magic = "LBS1";

pub const Kind = enum(u8) {
    bytes = 0,
    replies = 1,
    deltas = 2,
    patches = 3,
    _,
};

pub const Record = struct {
    name: []const u8,
    kind: Kind,
    data: []const u8,
};

/// Is `input` a container?
pub fn isTyped(input: []const u8) bool {
    return input.len >= magic.len and std.mem.eql(u8, input[0..magic.len], magic);
}

/// The records of a container, in order, as far as it parses.
pub const Iterator = struct {
    input: []const u8,
    pos: usize = magic.len,

    pub fn next(self: *Iterator) ?Record {
        const in = self.input;
        if (self.pos >= in.len) return null;
        const nl = in[self.pos];
        // A header that does not fit ends the container.
        if (self.pos + 1 + nl + 3 > in.len) {
            self.pos = in.len;
            return null;
        }
        const name = in[self.pos + 1 ..][0..nl];
        const kind: Kind = @enumFromInt(in[self.pos + 1 + nl]);
        const at = self.pos + 1 + nl + 1;
        const want = std.mem.readInt(u16, in[at..][0..2], .little);
        const start = at + 2;
        const n = @min(@as(usize, want), in.len - start);
        self.pos = start + n;
        return .{ .name = name, .kind = kind, .data = in[start..][0..n] };
    }
};

pub fn iterate(input: []const u8) Iterator {
    return .{ .input = input, .pos = if (isTyped(input)) magic.len else input.len };
}

/// The default stream: all of a plain input, the first unnamed record of a
/// container (none: empty).
pub fn defaultOf(input: []const u8) []const u8 {
    if (!isTyped(input)) return input;
    var it = iterate(input);
    while (it.next()) |r| if (r.name.len == 0) return r.data;
    return &.{};
}

/// The first record named `name`, or null (a plain input has none).
pub fn find(input: []const u8, name: []const u8) ?Record {
    var it = iterate(input);
    while (it.next()) |r| if (r.name.len > 0 and std.mem.eql(u8, r.name, name)) return r;
    return null;
}

/// A bounded writer: what does not fit is dropped.
const Out = struct {
    buf: []u8,
    len: usize = 0,

    fn put(self: *Out, bytes: []const u8) void {
        const n = @min(bytes.len, self.buf.len - self.len);
        @memcpy(self.buf[self.len..][0..n], bytes[0..n]);
        self.len += n;
    }
    fn byte(self: *Out, b: u8) void {
        self.put(&.{b});
    }
    fn int(self: *Out, comptime T: type, v: T) void {
        var b: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &b, v, .little);
        self.put(&b);
    }
    fn room(self: *const Out) usize {
        return self.buf.len - self.len;
    }
    fn slice(self: *const Out) []u8 {
        return self.buf[0..self.len];
    }
};

/// Write a container of `records` into `buf`; returns the bytes written. A
/// record's data is cut to 65535 bytes and to what fits.
pub fn build(records: []const Record, buf: []u8) []u8 {
    var o = Out{ .buf = buf };
    o.put(magic);
    for (records) |r| {
        const nl = @min(r.name.len, 255);
        if (o.room() < 1 + nl + 3) break;
        o.byte(@intCast(nl));
        o.put(r.name[0..nl]);
        o.byte(@intFromEnum(r.kind));
        const n = @min(r.data.len, 0xffff, o.room() - 2);
        o.int(u16, @intCast(n));
        o.put(r.data[0..n]);
    }
    return o.slice();
}

// -- mutation ------------------------------------------------------------------

/// The byte-level mutator the caller already has (fuzz_cli's havoc): what
/// a record's data gets one time in three, and a plain input always.
pub const Havoc = *const fn (rand: std.Random, seed: []const u8, buf: []u8) []u8;

pub const max_records = 32;
const max_data = 1 << 16;

/// Values at the edges of what a length or a count usually holds.
const boundary8 = [_]u8{ 0, 1, 2, 0x0f, 0x10, 0x11, 0x20, 0x21, 0x3f, 0x40, 0x41, 0x7f, 0x80, 0x81, 0xfe, 0xff };
const boundary16 = [_]u16{ 0, 1, 0x10, 0x11, 0x20, 0x21, 0x40, 0x41, 0x80, 0xff, 0x100, 0x101, 0x200, 0x7fff, 0x8000, 0xffff };
const boundary32 = [_]u32{ 0, 1, 0x40, 0x41, 0x100, 0x1000, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff };

/// The structure-aware mutator. Heap-allocate it (two 64 KiB buffers).
pub const Mutator = struct {
    data: [max_data]u8 = undefined,
    scratch: [max_data]u8 = undefined,

    /// A mutation of `seed` into `buf`. A plain seed goes to `havoc` as it
    /// always did (the same random numbers, so a plain campaign is
    /// unchanged). A container has one record picked and mutated by its
    /// kind -- or by `havoc` on its data, one time in three -- and the rest
    /// copied through as they are; a container with no records gets havoc
    /// on all of it. Only a record a device reads is picked -- the first of
    /// its name (`find`, `defaultOf`), among the first `max_records` --
    /// and what is not picked, a later record of the same name and every
    /// record past those included, is kept byte for byte.
    pub fn mutate(self: *Mutator, rand: std.Random, seed: []const u8, buf: []u8, havoc: Havoc) []u8 {
        if (!isTyped(seed)) return havoc(rand, seed, buf);
        const Span = struct { rec: Record, start: usize, end: usize };
        var names: [max_records][]const u8 = undefined;
        var live: [max_records]Span = undefined;
        var n: usize = 0;
        var it = iterate(seed);
        for (0..max_records) |i| {
            const start = it.pos;
            const r = it.next() orelse break;
            names[i] = r.name;
            const first = for (names[0..i]) |earlier| {
                if (std.mem.eql(u8, earlier, r.name)) break false;
            } else true;
            if (!first) continue;
            live[n] = .{ .rec = r, .start = start, .end = it.pos };
            n += 1;
        }
        if (n == 0) return havoc(rand, seed, buf);
        const pick = live[rand.intRangeLessThan(usize, 0, n)];
        const r = pick.rec;
        const structured = r.kind == .replies or r.kind == .deltas or r.kind == .patches;
        const new = if (!structured or rand.intRangeLessThan(u8, 0, 3) == 0)
            havoc(rand, r.data, &self.data)
        else switch (r.kind) {
            .replies => self.replies(rand, r.data),
            .deltas => self.deltas(rand, r.data),
            .patches => self.patches(rand, r.data),
            else => unreachable,
        };
        var o = Out{ .buf = buf };
        o.put(seed[0..pick.start]);
        o.byte(@intCast(r.name.len));
        o.put(r.name);
        o.byte(@intFromEnum(r.kind));
        const len = @min(new.len, 0xffff);
        o.int(u16, @intCast(len));
        o.put(new[0..len]);
        o.put(seed[pick.end..]);
        return o.slice();
    }

    // replies: u8 register, u8 n, n bytes.
    const Entry = struct { at: usize, reg: u8, n: usize };

    fn entries(comptime header: usize, data: []const u8, list: []Entry, comptime lenOf: fn ([]const u8) usize, comptime regOf: fn ([]const u8) u8) usize {
        var k: usize = 0;
        var at: usize = 0;
        while (at + header <= data.len and k < list.len) {
            const n = @min(lenOf(data[at..]), data.len - at - header);
            list[k] = .{ .at = at, .reg = regOf(data[at..]), .n = n };
            k += 1;
            at += header + n;
        }
        return k;
    }

    fn replyLen(d: []const u8) usize {
        return d[1];
    }
    fn replyReg(d: []const u8) u8 {
        return d[0];
    }

    fn replies(self: *Mutator, rand: std.Random, data: []const u8) []u8 {
        var list: [256]Entry = undefined;
        const k = entries(2, data, &list, replyLen, replyReg);
        var o = Out{ .buf = &self.data };
        if (k == 0) {
            o.put(&.{ rand.int(u8), 1, boundary8[rand.intRangeLessThan(usize, 0, boundary8.len)] });
            o.put(data);
            return o.slice();
        }
        const e = rand.intRangeLessThan(usize, 0, k);
        const op = rand.intRangeLessThan(u8, 0, 5);
        for (list[0..k], 0..) |x, i| {
            const body = data[x.at + 2 ..][0..x.n];
            if (i != e) {
                o.put(&.{ x.reg, @intCast(x.n) });
                o.put(body);
                continue;
            }
            switch (op) {
                // A byte of the reply at a boundary value (a count, a length).
                0 => {
                    o.put(&.{ x.reg, @intCast(@max(x.n, 1)) });
                    const at = o.len;
                    o.put(body);
                    if (x.n == 0) o.byte(0);
                    const j = rand.intRangeLessThan(usize, 0, @max(x.n, 1));
                    if (at + j < o.len) o.buf[at + j] = boundary8[rand.intRangeLessThan(usize, 0, boundary8.len)];
                },
                // The reply's length: shorter, longer (its last byte repeated).
                1 => {
                    const lens = [_]usize{ 0, 1, x.n -| 1, x.n + 1, x.n * 2, 16, 17, 32, 33, 255 };
                    const m = @min(lens[rand.intRangeLessThan(usize, 0, lens.len)], 255);
                    o.put(&.{ x.reg, @intCast(m) });
                    for (0..m) |j| o.byte(if (j < x.n) body[j] else if (x.n > 0) body[x.n - 1] else 0);
                },
                // Duplicated: the register answers the same twice.
                2 => for (0..2) |_| {
                    o.put(&.{ x.reg, @intCast(x.n) });
                    o.put(body);
                },
                // Dropped: the model answers that read.
                3 => {},
                // Re-addressed: to another entry's register, or a neighbour.
                4 => {
                    const other = list[rand.intRangeLessThan(usize, 0, k)].reg;
                    const reg = if (rand.boolean()) other else x.reg +% @as(u8, if (rand.boolean()) 1 else 0xff);
                    o.put(&.{ reg, @intCast(x.n) });
                    o.put(body);
                },
                else => unreachable,
            }
        }
        // What is past the entries it can reach (the 257th on, a partial
        // entry) is kept as it is.
        o.put(data[tailOf(2, list[0..k], data.len)..]);
        return o.slice();
    }

    /// Where the bytes after the listed entries start.
    fn tailOf(comptime header: usize, list: []const Entry, len: usize) usize {
        if (list.len == 0) return 0;
        const last = list[list.len - 1];
        return @min(last.at + header + last.n, len);
    }

    fn deltas(self: *Mutator, rand: std.Random, data: []const u8) []u8 {
        const k = data.len / 4;
        var o = Out{ .buf = &self.data };
        if (k == 0) {
            o.int(u32, rand.intRangeAtMost(u32, 1, 64));
            o.put(data);
            return o.slice();
        }
        const e = rand.intRangeLessThan(usize, 0, k);
        const op = rand.intRangeLessThan(u8, 0, 6);
        for (0..k) |i| {
            const v = std.mem.readInt(u32, data[i * 4 ..][0..4], .little);
            if (i != e) {
                o.int(u32, v);
                continue;
            }
            switch (op) {
                0 => o.int(u32, @max(v / 2, 1)),
                1 => o.int(u32, v *| 2),
                // Small: events closer than the code can take them.
                2 => o.int(u32, rand.intRangeAtMost(u32, 1, 256)),
                // A burst of small gaps before this one.
                3 => {
                    const b = rand.intRangeAtMost(usize, 2, 16);
                    const gap = rand.intRangeAtMost(u32, 1, 512);
                    for (0..b) |_| o.int(u32, gap);
                    o.int(u32, v);
                },
                4 => {}, // dropped: the model's period for that one
                5 => o.int(u32, v +% rand.intRangeAtMost(u32, 0, 0x1ff) -% 0x100),
                else => unreachable,
            }
        }
        o.put(data[k * 4 ..]); // a partial gap, kept
        return o.slice();
    }

    // patches: u32le offset, u16le n, n bytes.
    fn patchLen(d: []const u8) usize {
        return std.mem.readInt(u16, d[4..6], .little);
    }
    fn patchReg(d: []const u8) u8 {
        _ = d;
        return 0;
    }

    fn patches(self: *Mutator, rand: std.Random, data: []const u8) []u8 {
        var list: [256]Entry = undefined;
        const k = entries(6, data, &list, patchLen, patchReg);
        var o = Out{ .buf = &self.data };
        if (k == 0) {
            o.int(u32, 0);
            o.int(u16, 4);
            o.int(u32, rand.int(u32));
            o.put(data);
            return o.slice();
        }
        const e = rand.intRangeLessThan(usize, 0, k);
        const op = rand.intRangeLessThan(u8, 0, 5);
        for (list[0..k], 0..) |x, i| {
            const off = std.mem.readInt(u32, data[x.at..][0..4], .little);
            const body = data[x.at + 6 ..][0..x.n];
            if (i != e) {
                o.int(u32, off);
                o.int(u16, @intCast(x.n));
                o.put(body);
                continue;
            }
            switch (op) {
                // A length-like window (1, 2 or 4 bytes) at a boundary value,
                // or its own value nudged.
                0 => {
                    o.int(u32, off);
                    o.int(u16, @intCast(x.n));
                    const at = o.len;
                    o.put(body);
                    if (x.n == 0) continue;
                    const widths = [_]usize{ 1, 2, 4 };
                    var w = widths[rand.intRangeLessThan(usize, 0, widths.len)];
                    while (w > x.n) w /= 2;
                    const j = rand.intRangeLessThan(usize, 0, x.n - w + 1);
                    const win = o.buf[at + j ..][0..w];
                    const nudge = rand.intRangeLessThan(u8, 0, 4) == 0;
                    switch (w) {
                        1 => win[0] = if (nudge) win[0] +% 1 else boundary8[rand.intRangeLessThan(usize, 0, boundary8.len)],
                        2 => std.mem.writeInt(u16, win[0..2], if (nudge) std.mem.readInt(u16, win[0..2], .little) *% 2 +% 1 else boundary16[rand.intRangeLessThan(usize, 0, boundary16.len)], .little),
                        4 => std.mem.writeInt(u32, win[0..4], if (nudge) std.mem.readInt(u32, win[0..4], .little) *% 2 +% 1 else boundary32[rand.intRangeLessThan(usize, 0, boundary32.len)], .little),
                        else => unreachable,
                    }
                },
                // The offset nudged.
                1 => {
                    const d = rand.intRangeAtMost(u32, 1, 4);
                    o.int(u32, if (rand.boolean()) off +% d else off -% d);
                    o.int(u16, @intCast(x.n));
                    o.put(body);
                },
                // Grown by bytes of its own end, or shrunk.
                2 => {
                    const m = if (rand.boolean()) @min(x.n + rand.intRangeAtMost(usize, 1, 8), 0xffff) else x.n -| rand.intRangeAtMost(usize, 1, 8);
                    o.int(u32, off);
                    o.int(u16, @intCast(m));
                    for (0..m) |j| o.byte(if (j < x.n) body[j] else if (x.n > 0) body[x.n - 1] else 0xff);
                },
                // A new small patch just past this one.
                3 => {
                    o.int(u32, off);
                    o.int(u16, @intCast(x.n));
                    o.put(body);
                    o.int(u32, off +% @as(u32, @intCast(x.n)) +% rand.intRangeAtMost(u32, 0, 16));
                    const m = rand.intRangeAtMost(u16, 1, 4);
                    o.int(u16, m);
                    for (0..m) |_| o.byte(boundary8[rand.intRangeLessThan(usize, 0, boundary8.len)]);
                },
                // Dropped: the storage's own bytes there.
                4 => {},
                else => unreachable,
            }
        }
        o.put(data[tailOf(6, list[0..k], data.len)..]);
        return o.slice();
    }
};

// -- tests ---------------------------------------------------------------------

const testing = std.testing;

test "a plain input is all default stream; a container's records by name" {
    try testing.expectEqualStrings("abc", defaultOf("abc"));
    try testing.expect(find("abc", "x") == null);

    var buf: [128]u8 = undefined;
    const c = build(&.{
        .{ .name = "i2c1.sensor", .kind = .replies, .data = &.{ 0x3a, 1, 0x20 } },
        .{ .name = "", .kind = .bytes, .data = "dflt" },
        .{ .name = "spi1.spinor", .kind = .patches, .data = &.{ 4, 0, 0, 0, 1, 0, 0x99 } },
    }, &buf);
    try testing.expect(isTyped(c));
    try testing.expectEqualStrings("dflt", defaultOf(c));
    const s = find(c, "i2c1.sensor").?;
    try testing.expectEqual(Kind.replies, s.kind);
    try testing.expectEqualSlices(u8, &.{ 0x3a, 1, 0x20 }, s.data);
    try testing.expectEqual(@as(usize, 7), find(c, "spi1.spinor").?.data.len);
    try testing.expect(find(c, "spi1") == null);
    // No unnamed record: an empty default stream.
    const d = build(&.{.{ .name = "a", .kind = .bytes, .data = "x" }}, &buf);
    try testing.expectEqual(@as(usize, 0), defaultOf(d).len);
}

test "a malformed container is read as far as it parses" {
    // A record whose length runs past the end is cut there.
    const c = magic ++ "\x01a\x00\x10\x00xy";
    try testing.expectEqualStrings("xy", find(c, "a").?.data);
    // A header that does not fit ends it.
    try testing.expect(find(magic ++ "\x05ab", "ab") == null);
    try testing.expectEqual(@as(usize, 0), defaultOf(magic).len);
    var it = iterate(magic ++ "\xff");
    try testing.expect(it.next() == null);
}

fn testHavoc(rand: std.Random, seed: []const u8, buf: []u8) []u8 {
    const n = @min(seed.len, buf.len);
    @memcpy(buf[0..n], seed[0..n]);
    if (n > 0) buf[rand.intRangeLessThan(usize, 0, n)] ^= 1;
    return buf[0..n];
}

test "the mutator: a plain input goes to havoc with the same random numbers" {
    const m = try testing.allocator.create(Mutator);
    defer testing.allocator.destroy(m);
    var p1 = std.Random.DefaultPrng.init(7);
    var p2 = std.Random.DefaultPrng.init(7);
    var b1: [64]u8 = undefined;
    var b2: [64]u8 = undefined;
    for (0..50) |_| {
        const a = m.mutate(p1.random(), "hello world", &b1, testHavoc);
        const b = testHavoc(p2.random(), "hello world", &b2);
        try testing.expectEqualSlices(u8, b, a);
    }
}

test "the mutator: every kind keeps the container's records and names, and its entries parse" {
    const m = try testing.allocator.create(Mutator);
    defer testing.allocator.destroy(m);
    var seed_buf: [256]u8 = undefined;
    const seed = build(&.{
        .{ .name = "", .kind = .bytes, .data = "DEF" },
        .{ .name = "i2c1.sensor", .kind = .replies, .data = &.{ 0x3a, 1, 0x08, 0x3b, 2, 1, 2 } },
        .{ .name = "i2c1.sensor.int", .kind = .deltas, .data = &.{ 0x40, 0x0d, 3, 0, 0x40, 0x0d, 3, 0 } },
        .{ .name = "spi1.flash", .kind = .patches, .data = "\x00\x00\x00\x00\x08\x00CFG1\x20\x00\x00\x00" },
    }, &seed_buf);
    var prng = std.Random.DefaultPrng.init(1);
    var buf: [1 << 16]u8 = undefined;
    var changed = [_]bool{false} ** 4;
    var long_reply = false;
    var small_gap = false;
    var len_window = false;
    var cur: [1 << 16]u8 = undefined;
    @memcpy(cur[0..seed.len], seed);
    var cur_len = seed.len;
    for (0..2000) |i| {
        const out = m.mutate(prng.random(), cur[0..cur_len], &buf, testHavoc);
        try testing.expect(isTyped(out));
        var it = iterate(out);
        var names: usize = 0;
        while (it.next()) |r| : (names += 1) {
            const want = [_][]const u8{ "", "i2c1.sensor", "i2c1.sensor.int", "spi1.flash" };
            try testing.expectEqualStrings(want[names], r.name);
            const orig = find(seed, r.name) orelse Record{ .name = "", .kind = .bytes, .data = defaultOf(seed) };
            if (!std.mem.eql(u8, orig.data, r.data)) changed[names] = true;
            switch (r.kind) {
                .replies => {
                    var at: usize = 0;
                    while (at + 2 <= r.data.len) {
                            if (r.data[at] == 0x3a and r.data[at + 1] == 1 and at + 2 < r.data.len and r.data[at + 2] > 0x10) long_reply = true;
                        at += 2 + @as(usize, r.data[at + 1]);
                    }
                },
                .deltas => {
                    var j: usize = 0;
                    while (j + 4 <= r.data.len) : (j += 4) if (std.mem.readInt(u32, r.data[j..][0..4], .little) <= 512) {
                        small_gap = true;
                    };
                },
                .patches => if (r.data.len >= 12 and std.mem.readInt(u16, r.data[10..12], .little) > 0x40) {
                    len_window = true;
                },
                else => {},
            }
        }
        try testing.expectEqual(@as(usize, 4), names);
        // Walk from the seed every few, else from the last mutation.
        if (i % 8 == 0) {
            @memcpy(cur[0..seed.len], seed);
            cur_len = seed.len;
        } else {
            @memcpy(cur[0..out.len], out);
            cur_len = out.len;
        }
    }
    for (changed) |c| try testing.expect(c);
    try testing.expect(long_reply and small_gap and len_window);
}

test "the mutator keeps what it cannot mutate: records past the 32nd, entries past the 256th, partial tails" {
    const m = try testing.allocator.create(Mutator);
    defer testing.allocator.destroy(m);
    var prng = std.Random.DefaultPrng.init(3);
    var buf: [1 << 16]u8 = undefined;

    // 40 records, the last 8 out of reach, then a header that does not fit.
    var recs: [40]Record = undefined;
    var names: [40][3]u8 = undefined;
    for (&recs, 0..) |*r, i| {
        names[i] = .{ 'r', '0' + @as(u8, @intCast(i / 10)), '0' + @as(u8, @intCast(i % 10)) };
        r.* = .{ .name = &names[i], .kind = .bytes, .data = "abcd" };
    }
    var seed_buf: [1024]u8 = undefined;
    const body = build(&recs, &seed_buf);
    const tail = "\x05ab";
    @memcpy(seed_buf[body.len..][0..tail.len], tail);
    const seed = seed_buf[0 .. body.len + tail.len];
    var first32_changed = false;
    for (0..300) |_| {
        const out = m.mutate(prng.random(), seed, &buf, testHavoc);
        var it = iterate(out);
        var k: usize = 0;
        while (it.next()) |r| : (k += 1) {
            try testing.expectEqualStrings(&names[k], r.name);
            if (k >= max_records) try testing.expectEqualStrings("abcd", r.data);
            if (k < max_records and !std.mem.eql(u8, r.data, "abcd")) first32_changed = true;
        }
        try testing.expectEqual(@as(usize, 40), k);
        try testing.expect(std.mem.endsWith(u8, out, tail));
    }
    try testing.expect(first32_changed);

    // Entries: 300 replies (the last 44 out of reach) and a partial byte;
    // 260 patches and a partial header; deltas and two odd bytes.
    var data: [2048]u8 = undefined;
    for (0..300) |i| {
        data[i * 2] = @intCast(i % 256);
        data[i * 2 + 1] = 0;
    }
    data[600] = 0x77;
    const rep = data[0..601];
    for (0..200) |_| {
        const out = m.replies(prng.random(), rep);
        try testing.expect(std.mem.endsWith(u8, out, rep[512..]));
    }
    var pdata: [2048]u8 = undefined;
    for (0..260) |i| {
        std.mem.writeInt(u32, pdata[i * 6 ..][0..4], @intCast(i * 8), .little);
        std.mem.writeInt(u16, pdata[i * 6 + 4 ..][0..2], 0, .little);
    }
    @memcpy(pdata[1560..1563], "\x01\x02\x03");
    const pat = pdata[0..1563];
    for (0..200) |_| {
        const out = m.patches(prng.random(), pat);
        try testing.expect(std.mem.endsWith(u8, out, pat[256 * 6 ..]));
    }
    const del = "\x10\x00\x00\x00\x20\x00\x00\x00\xaa\xbb";
    for (0..50) |_| {
        const out = m.deltas(prng.random(), del);
        try testing.expect(std.mem.endsWith(u8, out, "\xaa\xbb"));
    }
}

test "the mutator mutates the record that is read: a duplicate name's later record is kept as it is" {
    const m = try testing.allocator.create(Mutator);
    defer testing.allocator.destroy(m);
    var seed_buf: [256]u8 = undefined;
    const seed = build(&.{
        .{ .name = "", .kind = .bytes, .data = "d1" },
        .{ .name = "a", .kind = .bytes, .data = "a1" },
        .{ .name = "a", .kind = .bytes, .data = "a2" },
        .{ .name = "", .kind = .bytes, .data = "d2" },
    }, &seed_buf);
    var prng = std.Random.DefaultPrng.init(5);
    var buf: [1024]u8 = undefined;
    var read_changed = [_]bool{ false, false };
    for (0..200) |_| {
        const out = m.mutate(prng.random(), seed, &buf, testHavoc);
        var it = iterate(out);
        var k: usize = 0;
        while (it.next()) |r| : (k += 1) {
            const want = [_][]const u8{ "d1", "a1", "a2", "d2" };
            if (k >= 2) {
                try testing.expectEqualStrings(want[k], r.data);
            } else if (!std.mem.eql(u8, want[k], r.data)) read_changed[k] = true;
        }
        try testing.expectEqual(@as(usize, 4), k);
    }
    try testing.expect(read_changed[0] and read_changed[1]);
}
