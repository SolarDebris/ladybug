//! Console markers (PLAN.md M23 FZ-2): the guest's console output, scanned
//! for strings as it is written.
//!
//! A booted system does not stop when a fuzz input has been handled or when
//! a program crashes: the kernel delivers the fault as a signal and says so
//! on the console, and the program asks for its next input. What it prints
//! is then the way to tell: `--crash-output S` makes an exec that prints S a
//! crash, `--end-output S` ends it as ok, and `emu --snapshot-at output=S`
//! snapshots where S is first printed.
//!
//! The watch is an `Io.Writer` put where the console writer goes (the
//! devices' `console_write`, semihosting): every byte passes through it to
//! the inner writer, if any. It has no buffer of its own, so a match is
//! seen during the write that completes it -- inside the device's MMIO
//! callback -- and the hit callback (a stop request) takes effect at the
//! next block boundary.

const std = @import("std");
const Io = std.Io;

pub const Action = enum {
    /// The exec is a crash.
    crash,
    /// The exec ends here, as a clean stop.
    end,
    /// Just stop the run (a snapshot point).
    stop,
};

pub const Pattern = struct {
    /// Borrowed; nonempty, at most `max_len` bytes.
    text: []const u8,
    action: Action,
};

pub const max_patterns = 8;
pub const max_len = 128;

pub const OnHit = struct {
    ctx: ?*anyopaque,
    func: *const fn (ctx: ?*anyopaque) void,
};

pub const OutputWatch = struct {
    patterns: [max_patterns]Pattern = undefined,
    n: usize = 0,
    /// The last bytes written, newest at `win[len - 1]`.
    win: [2 * max_len]u8 = undefined,
    len: usize = 0,
    /// The first pattern seen since `reset` (an index into `patterns`).
    hit: ?usize = null,
    /// While false, output is passed on but not matched (a fuzzer's boot
    /// before its start point).
    armed: bool = true,
    on_hit: ?OnHit = null,
    inner: ?*Io.Writer,
    interface: Io.Writer,

    pub fn init(inner: ?*Io.Writer) OutputWatch {
        return .{ .inner = inner, .interface = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &.{} } };
    }

    pub const AddError = error{ TooManyPatterns, BadPattern };

    pub fn add(self: *OutputWatch, text: []const u8, action: Action) AddError!void {
        if (text.len == 0 or text.len > max_len) return error.BadPattern;
        if (self.n == max_patterns) return error.TooManyPatterns;
        self.patterns[self.n] = .{ .text = text, .action = action };
        self.n += 1;
    }

    pub fn active(self: *const OutputWatch) bool {
        return self.n > 0;
    }

    /// Forget what has been seen: a new exec starts matching afresh.
    pub fn reset(self: *OutputWatch) void {
        self.len = 0;
        self.hit = null;
    }

    pub fn hitPattern(self: *const OutputWatch) ?Pattern {
        const i = self.hit orelse return null;
        return self.patterns[i];
    }

    /// Match `bytes`, as if the guest had written them.
    pub fn feed(self: *OutputWatch, bytes: []const u8) void {
        if (!self.armed or self.n == 0) return;
        for (bytes) |b| {
            if (self.len == self.win.len) {
                // Keep the newest max_len bytes: all a match can need.
                std.mem.copyForwards(u8, self.win[0..max_len], self.win[self.len - max_len .. self.len]);
                self.len = max_len;
            }
            self.win[self.len] = b;
            self.len += 1;
            if (self.hit != null) continue;
            for (self.patterns[0..self.n], 0..) |p, i| {
                if (p.text[p.text.len - 1] != b or self.len < p.text.len) continue;
                if (!std.mem.eql(u8, self.win[self.len - p.text.len .. self.len], p.text)) continue;
                self.hit = i;
                if (self.on_hit) |h| h.func(h.ctx);
                break;
            }
        }
    }

    fn pass(self: *OutputWatch, b: []const u8) Io.Writer.Error!void {
        self.feed(b);
        if (self.inner) |w| try w.writeAll(b);
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *OutputWatch = @alignCast(@fieldParentPtr("interface", w));
        try self.pass(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try self.pass(d);
            n += d.len;
        }
        for (0..splat) |_| {
            try self.pass(data[data.len - 1]);
            n += data[data.len - 1].len;
        }
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const self: *OutputWatch = @alignCast(@fieldParentPtr("interface", w));
        if (self.inner) |i| try i.flush();
    }
};

const testing = std.testing;

test "a marker is found across writes, once, and passed on" {
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var w = OutputWatch.init(&out.writer);
    try w.add("unhandled signal", .crash);
    try w.add("fuzz: ready\n", .end);
    var hits: u32 = 0;
    w.on_hit = .{ .ctx = &hits, .func = struct {
        fn f(ctx: ?*anyopaque) void {
            const h: *u32 = @ptrCast(@alignCast(ctx.?));
            h.* += 1;
        }
    }.f };
    try w.interface.writeAll("[  1.0] fz[42]: unhandled ");
    try testing.expectEqual(null, w.hit);
    try w.interface.writeAll("sig");
    try w.interface.writeByte('n');
    try w.interface.writeAll("al 11 code 0x1\nfuzz: ready\n");
    try testing.expectEqual(0, w.hit.?);
    try testing.expectEqual(.crash, w.hitPattern().?.action);
    // The first hit only, until a reset.
    try testing.expectEqual(1, hits);
    try testing.expectEqualStrings("[  1.0] fz[42]: unhandled signal 11 code 0x1\nfuzz: ready\n", out.written());

    w.reset();
    try w.interface.writeAll("al 11\n");
    try testing.expectEqual(null, w.hit);
    try w.interface.writeAll("fuzz: ready\n");
    try testing.expectEqual(1, w.hit.?);
    try testing.expectEqual(2, hits);
}

test "a long run of output keeps matching at the window's edge" {
    var w = OutputWatch.init(null);
    try w.add("abcab", .end);
    var buf: [1000]u8 = undefined;
    for (&buf, 0..) |*b, i| b.* = "xyzab"[i % 5];
    w.feed(&buf);
    try testing.expectEqual(null, w.hit);
    w.feed("ca");
    try testing.expectEqual(null, w.hit);
    w.feed("b");
    try testing.expectEqual(0, w.hit.?);
}

test "an unarmed watch matches nothing" {
    var w = OutputWatch.init(null);
    try w.add("ready", .stop);
    w.armed = false;
    w.feed("ready");
    try testing.expectEqual(null, w.hit);
    w.armed = true;
    w.feed("ready");
    try testing.expectEqual(0, w.hit.?);
}
