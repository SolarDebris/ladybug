//! Input-to-state mutation (PLAN.md M28 FZ-3, after REDQUEEN): from the
//! compares one run logged (`ir/cmplog.zig`), the inputs that put one
//! operand's value where the input held the other's.
//!
//! A compare of x with y, where x came straight from the input, is a
//! check the input can pass by holding y where it held x. So wherever x's
//! bytes are in the input -- at each width both values fit (1, 2, 4 or 8
//! bytes, zero- or sign-extended from it) and in both byte orders --
//! a candidate has y's bytes there; and the same the other way round,
//! since either operand may be the input's. A function compare (memcmp,
//! strcmp) gives its buffers the same way, a string's NUL included.
//!
//! Pure: no random numbers, so a campaign that runs the candidates stays
//! a function of its seed. Duplicates (and the input itself) are dropped;
//! at most `cap` are made.

const std = @import("std");
const Allocator = std.mem.Allocator;
const cmplog = @import("../../ir/cmplog.zig");

pub const Candidates = struct {
    gpa: Allocator,
    /// The candidates, in the order made: by logged compare, then
    /// operand, width, byte order and position.
    list: std.ArrayList([]u8) = .empty,
    seen: std.AutoHashMapUnmanaged(u64, void) = .empty,
    cap: usize,
    input: []const u8,

    pub fn deinit(self: *Candidates) void {
        for (self.list.items) |c| self.gpa.free(c);
        self.list.deinit(self.gpa);
        self.seen.deinit(self.gpa);
    }

    fn full(self: *const Candidates) bool {
        return self.list.items.len >= self.cap;
    }

    /// `input` with `rep` over the bytes at `pos`.
    fn emit(self: *Candidates, pos: usize, rep: []const u8) Allocator.Error!void {
        if (self.full()) return;
        const end = @min(pos + rep.len, self.input.len);
        if (std.mem.eql(u8, self.input[pos..end], rep[0 .. end - pos])) return;
        var h = std.hash.Wyhash.init(0);
        h.update(self.input[0..pos]);
        h.update(rep[0 .. end - pos]);
        h.update(self.input[end..]);
        const gop = try self.seen.getOrPut(self.gpa, h.final());
        if (gop.found_existing) return;
        const c = try self.gpa.dupe(u8, self.input);
        @memcpy(c[pos..end], rep[0 .. end - pos]);
        try self.list.append(self.gpa, c);
    }

    /// Every position `pat` occurs at, replaced by `rep` (same length).
    fn replaceAll(self: *Candidates, pat: []const u8, rep: []const u8) Allocator.Error!void {
        if (pat.len == 0 or pat.len > self.input.len) return;
        var pos: usize = 0;
        while (pos + pat.len <= self.input.len) : (pos += 1) {
            if (self.full()) return;
            if (std.mem.eql(u8, self.input[pos..][0..pat.len], pat)) try self.emit(pos, rep);
        }
    }

    fn pair(self: *Candidates, from: u64, to: u64, size: u8) Allocator.Error!void {
        const widths = [_]u8{ 1, 2, 4, 8 };
        for (widths) |k| {
            if (k > size) break;
            if (!fits(from, k, size) or !fits(to, k, size)) continue;
            var pat: [8]u8 = undefined;
            var rep: [8]u8 = undefined;
            for ([_]std.builtin.Endian{ .little, .big }) |e| {
                if (k == 1 and e == .big) break;
                encode(from, pat[0..k], e);
                encode(to, rep[0..k], e);
                try self.replaceAll(pat[0..k], rep[0..k]);
            }
        }
    }

    fn bytes(self: *Candidates, e: *const cmplog.Bytes) Allocator.Error!void {
        const sides = [_][2][]const u8{ .{ e.left(), e.right() }, .{ e.right(), e.left() } };
        for (sides) |s| {
            var pat: [cmplog.Bytes.max_bytes + 1]u8 = undefined;
            var rep: [cmplog.Bytes.max_bytes + 1]u8 = undefined;
            // The replacement covers what the other buffer holds; the
            // pattern is as much of this one as that (a string's NUL is
            // compared too, so it is part of both).
            var plen = s[0].len;
            var rlen = s[1].len;
            @memcpy(pat[0..plen], s[0]);
            @memcpy(rep[0..rlen], s[1]);
            if (e.string) {
                pat[plen] = 0;
                plen += 1;
                rep[rlen] = 0;
                rlen += 1;
            }
            const n = @min(plen, rlen);
            if (n == 0) continue;
            // A pattern shorter than the replacement: the replacement is
            // written over what follows it.
            var pos: usize = 0;
            while (pos + n <= self.input.len) : (pos += 1) {
                if (self.full()) return;
                if (std.mem.eql(u8, self.input[pos..][0..n], pat[0..n])) try self.emit(pos, rep[0..rlen]);
            }
        }
    }
};

/// The candidates for `input` from `log`, at most `cap` of them.
pub fn candidates(gpa: Allocator, input: []const u8, log: *const cmplog.Log, cap: usize) Allocator.Error!Candidates {
    var c = Candidates{ .gpa = gpa, .cap = cap, .input = input };
    errdefer c.deinit();
    for (log.byteItems()) |*e| try c.bytes(e);
    for (log.items()) |p| {
        if (c.full()) break;
        try c.pair(p.a, p.b, p.size);
        try c.pair(p.b, p.a, p.size);
    }
    return c;
}

/// The input-to-state stage of a campaign: for each queue entry handed
/// to `add`, in order, the execs that make its candidates and then the
/// candidates themselves. The caller runs each `Step` `next` gives and
/// reports how it went (`done`).
///
///   baseline   the entry, for the path it takes (its `pathHash`)
///   color      the entry with a range of bytes replaced by others
///              (colorization, after REDQUEEN): kept if the path is the
///              same, else the range is split and its halves tried. Bytes
///              that do not decide the path end up unlike anything else,
///              so a compare's operand that came from them matches the
///              input in one place only, not wherever a zero is.
///   log        the colored entry with comparison logging
///   candidate  each input-to-state candidate of the colored entry
///
/// No random numbers: the colors are a hash of the position.
pub const Stage = struct {
    pub const Kind = enum { baseline, color, log, candidate };
    pub const Step = struct { input: []const u8, kind: Kind };

    /// Colorization execs per entry, at most.
    pub const color_budget = 64;

    gpa: Allocator,
    cap: usize,
    pending: std.ArrayList([]const u8) = .empty,
    phase: enum { idle, colorize, candidates } = .idle,
    entry: []const u8 = &.{},
    colored: []u8 = &.{},
    work: []u8 = &.{},
    ranges: std.ArrayList([2]usize) = .empty,
    trying: [2]usize = .{ 0, 0 },
    color_left: usize = 0,
    h0: u64 = 0,
    cands: ?Candidates = null,
    next_cand: usize = 0,
    /// A step handed out and not yet `done`.
    waiting: ?Kind = null,

    pub fn init(gpa: Allocator, cap: usize) Stage {
        return .{ .gpa = gpa, .cap = cap };
    }

    pub fn deinit(self: *Stage) void {
        self.pending.deinit(self.gpa);
        self.ranges.deinit(self.gpa);
        self.gpa.free(self.colored);
        self.gpa.free(self.work);
        if (self.cands) |*c| c.deinit();
        self.* = undefined;
    }

    /// An entry to run the stage on. It must stay valid until its stage is
    /// over (a queue entry does).
    pub fn add(self: *Stage, entry: []const u8) Allocator.Error!void {
        try self.pending.append(self.gpa, entry);
    }

    /// Has the stage something to run?
    pub fn busy(self: *const Stage) bool {
        return self.phase != .idle or self.pending.items.len > 0;
    }

    pub fn next(self: *Stage) Allocator.Error!?Step {
        std.debug.assert(self.waiting == null);
        const st = try self.pick() orelse return null;
        self.waiting = st.kind;
        return st;
    }

    fn pick(self: *Stage) Allocator.Error!?Step {
        while (true) switch (self.phase) {
            .idle => {
                if (self.pending.items.len == 0) return null;
                self.entry = self.pending.orderedRemove(0);
                self.gpa.free(self.colored);
                self.colored = &.{};
                self.colored = try self.gpa.dupe(u8, self.entry);
                self.gpa.free(self.work);
                self.work = &.{};
                self.work = try self.gpa.alloc(u8, self.entry.len);
                self.ranges.clearRetainingCapacity();
                if (self.entry.len > 0) try self.ranges.append(self.gpa, .{ 0, self.entry.len });
                self.color_left = color_budget;
                self.phase = .colorize;
                return .{ .input = self.entry, .kind = .baseline };
            },
            .colorize => {
                if (self.ranges.items.len == 0 or self.color_left == 0) {
                    return .{ .input = self.colored, .kind = .log };
                }
                const r = self.ranges.orderedRemove(0);
                self.trying = r;
                self.color_left -= 1;
                @memcpy(self.work, self.colored);
                for (r[0]..r[1]) |pos| self.work[pos] = colorOf(self.entry[pos], pos);
                return .{ .input = self.work, .kind = .color };
            },
            .candidates => {
                const c = &self.cands.?;
                if (self.next_cand < c.list.items.len) {
                    self.next_cand += 1;
                    return .{ .input = c.list.items[self.next_cand - 1], .kind = .candidate };
                }
                c.deinit();
                self.cands = null;
                self.phase = .idle;
            },
        };
    }

    /// The step `next` gave has run: the path it took and, for a `log`
    /// step, the log it filled.
    pub fn done(self: *Stage, path: u64, log: ?*const cmplog.Log) Allocator.Error!void {
        const kind = self.waiting.?;
        self.waiting = null;
        switch (kind) {
            .baseline => self.h0 = path,
            .color => {
                const r = self.trying;
                if (path == self.h0) {
                    @memcpy(self.colored, self.work);
                } else if (r[1] - r[0] > 1) {
                    const mid = r[0] + (r[1] - r[0]) / 2;
                    try self.ranges.append(self.gpa, .{ r[0], mid });
                    try self.ranges.append(self.gpa, .{ mid, r[1] });
                }
            },
            .log => {
                self.cands = try candidates(self.gpa, self.colored, log.?, self.cap);
                self.next_cand = 0;
                self.phase = .candidates;
            },
            .candidate => {},
        }
    }
};

/// A byte unlike `orig` and unlike zero, from its position.
fn colorOf(orig: u8, pos: usize) u8 {
    var x: u64 = pos +% 0x9e37_79b9_7f4a_7c15;
    x = (x ^ (x >> 30)) *% 0xbf58_476d_1ce4_e5b9;
    x = (x ^ (x >> 27)) *% 0x94d0_49bb_1331_11eb;
    x ^= x >> 31;
    var v: u8 = @truncate(x);
    if (v == orig) v +%= 0x55;
    if (v == 0) v = 0xa5;
    return v;
}

/// Does `v` (a `size`-byte value) say the same in `k` bytes: zero- or
/// sign-extended from them?
fn fits(v: u64, k: u8, size: u8) bool {
    if (k >= size) return true;
    const bits: u6 = @intCast(8 * @as(u32, k));
    if (v >> bits == 0) return true;
    const mask: u64 = if (size >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(8 * @as(u32, size))) - 1;
    const sext: u64 = @bitCast(@as(i64, @bitCast(v << (63 - bits + 1))) >> (63 - bits + 1));
    return sext & mask == v & mask;
}

fn encode(v: u64, out: []u8, e: std.builtin.Endian) void {
    for (out, 0..) |*b, i| {
        const shift: u6 = @intCast(8 * (if (e == .little) i else out.len - 1 - i));
        b.* = @truncate(v >> shift);
    }
}

const testing = std.testing;

test "a byte compare against a constant puts the constant where the input had the operand" {
    var log: cmplog.Log = .{};
    // `p[1] != 'Z'` with p[1] = 0.
    log.add(0, 'Z', 4, 0x100);
    const input = [_]u8{ 'F', 0, 7 };
    var c = try candidates(testing.allocator, &input, &log, 100);
    defer c.deinit();
    // Byte width: the one zero byte. Wider widths find no 0x0000 here.
    try testing.expectEqual(1, c.list.items.len);
    try testing.expectEqualSlices(u8, "FZ\x07", c.list.items[0]);
}

test "wider values are tried in both byte orders, and either operand may be the input's" {
    var log: cmplog.Log = .{};
    log.add(0x1234, 0xbeef, 4, 0);
    var c = try candidates(testing.allocator, &.{ 0x34, 0x12, 0x12, 0x34 }, &log, 100);
    defer c.deinit();
    // 0x1234 little-endian at 0 and big-endian at 2 (and 0x34/0x12 alone
    // fit no byte: 0xbeef does not).
    try testing.expectEqual(2, c.list.items.len);
    try testing.expectEqualSlices(u8, &.{ 0xef, 0xbe, 0x12, 0x34 }, c.list.items[0]);
    try testing.expectEqualSlices(u8, &.{ 0x34, 0x12, 0xbe, 0xef }, c.list.items[1]);
}

test "sign-extended values fit a narrower width" {
    try testing.expect(fits(0xffff_ffff, 1, 4));
    try testing.expect(fits(0x7f, 1, 4));
    try testing.expect(fits(0x80, 1, 4));
    try testing.expect(!fits(0x1ff, 1, 4));
    try testing.expect(fits(0xffff_ff80, 1, 4));
    try testing.expect(!fits(0xffff_ff7f, 1, 4));
    try testing.expect(fits(0xffff_ffff_ffff_fffe, 2, 8));
}

test "the stage colors what does not decide the path, logs, then hands out candidates" {
    var stage = Stage.init(testing.allocator, 100);
    defer stage.deinit();
    const entry = [_]u8{ 0, 0, 0, 0 };
    try stage.add(&entry);
    try testing.expect(stage.busy());
    const b = (try stage.next()).?;
    try testing.expectEqual(Stage.Kind.baseline, b.kind);
    try stage.done(7, null);
    // Pretend byte 0 decides the path: any range holding it changes it.
    var steps: usize = 0;
    while (true) {
        const st = (try stage.next()).?;
        if (st.kind == .log) break;
        try testing.expectEqual(Stage.Kind.color, st.kind);
        try stage.done(if (st.input[0] != 0) 8 else 7, null);
        steps += 1;
    }
    // [0,4) fails, [0,2) fails, [2,4) passes, [0,1) fails, [1,2) passes.
    try testing.expectEqual(5, steps);
    try testing.expectEqual(0, stage.colored[0]);
    for (stage.colored[1..]) |x| try testing.expect(x != 0);
    var log: cmplog.Log = .{};
    log.add(stage.colored[2], 'Q', 4, 0);
    try stage.done(7, &log);
    const c = (try stage.next()).?;
    try testing.expectEqual(Stage.Kind.candidate, c.kind);
    try testing.expectEqual('Q', c.input[2]);
    try stage.done(9, null);
    try testing.expectEqual(null, try stage.next());
    try testing.expect(!stage.busy());
}

test "string compares replace up to the NUL, and the cap holds" {
    var log: cmplog.Log = .{};
    log.addBytes("", "key", 0x200, true);
    var c = try candidates(testing.allocator, &.{ 1, 0, 2, 0, 3 }, &log, 100);
    defer c.deinit();
    // The empty string is its NUL, at 1 and 3; "key\0" overwrites from
    // there, cut at the input's end.
    try testing.expectEqual(2, c.list.items.len);
    try testing.expectEqualSlices(u8, &.{ 1, 'k', 'e', 'y', 0 }, c.list.items[0]);
    try testing.expectEqualSlices(u8, &.{ 1, 0, 2, 'k', 'e' }, c.list.items[1]);

    var zeros: [64]u8 = @splat(0);
    var log2: cmplog.Log = .{};
    log2.add(0, 0x41, 4, 0);
    var capped = try candidates(testing.allocator, &zeros, &log2, 10);
    defer capped.deinit();
    try testing.expectEqual(10, capped.list.items.len);
}
