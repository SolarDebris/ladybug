//! A CAN port: one CAN controller's place on a bus (PLAN.md M33 FT-12).
//!
//! A machine file's peripheral entry gives its model one with `"can": {}`,
//! and the model sends and receives whole frames:
//!
//!   - `dev:can_send(frame)`: offer a frame to the bus;
//!   - `dev:can_recv()`: the next frame for the controller, or nil;
//!   - `dev:can_pending()`: is one waiting? Consumes nothing;
//!   - `dev:can_online(mode)`: where the controller is now -- 0 off the bus
//!     (initialisation, sleep), 1 on it (receives and acknowledges), 2
//!     listening only (receives, acknowledges nothing, sends nothing);
//!   - `dev:can_abort(tag)`: take back the frame tagged `tag`; false with
//!     no link (no confirmation will come).
//!
//! Only an end on the bus (mode 1) transmits: a frame offered while it is
//! not, or not yet on the bus when it leaves it or listens only, or when
//! it is aborted, is confirmed `withdrawn` and never sent.
//!
//! A frame is 16 bytes, SocketCAN's `struct can_frame` in little-endian
//! order: the identifier (bits 0-28; bit 31 extended, bit 30 remote), the
//! DLC (0-8), a flags byte, a tag byte and a reserved one, then 8 data
//! bytes. The tag is the model's own (its mailbox), given back with the
//! frame's confirmation. Flags on a frame sent: `one_shot` (no automatic
//! retransmission). On a frame received: none for another node's frame;
//! `confirm` for the confirmation of this controller's own frame, with
//! `no_ack` (nobody acknowledged it: a one-shot frame), `arb_lost` (a
//! one-shot frame that lost arbitration) or `withdrawn` (taken back before
//! it went on the bus), none when it was sent.
//!
//! Only a linked set's CAN link (src/core/linkset.zig) carries frames: it
//! takes what is sent (`linkTo`) and puts what arrives -- other nodes'
//! frames and confirmations -- in a timed queue (`arrive`), each given once
//! the device's clock reaches its tick. Unlinked, a frame goes nowhere and
//! is never acknowledged: a controller alone on its bus.

const std = @import("std");
const Allocator = std.mem.Allocator;
const netdev = @import("netdev.zig");

pub const FRAME_LEN = 16;
pub const Frame = [FRAME_LEN]u8;

pub const EFF: u32 = 1 << 31;
pub const RTR: u32 = 1 << 30;

/// The flags byte (byte 5).
pub const Flags = struct {
    /// Sent: retransmit never (bxCAN's NART).
    pub const one_shot: u8 = 0x01;
    /// Received: the confirmation of this controller's own frame.
    pub const confirm: u8 = 0x80;
    /// ... which nobody acknowledged.
    pub const no_ack: u8 = 0x02;
    /// ... which lost arbitration.
    pub const arb_lost: u8 = 0x04;
    /// ... which never went on the bus: taken back by an abort, or by the
    /// controller leaving the bus (or listening only) before it won.
    pub const withdrawn: u8 = 0x08;
};

/// Where a controller is on its bus (`dev:can_online`).
pub const Mode = enum(u8) { off = 0, on = 1, listen = 2, _ };

/// Where a linked port's frames and mode changes go (src/core/linkset.zig).
pub const LinkHook = struct {
    ctx: *anyopaque,
    send: *const fn (ctx: *anyopaque, frame: *const Frame) void,
    online: *const fn (ctx: *anyopaque, mode: Mode) void,
    abort: *const fn (ctx: *anyopaque, tag: u8) void,
};

/// The frame's fields, from its 16 bytes.
pub const Fields = struct {
    id: u32,
    ext: bool,
    rtr: bool,
    dlc: u4,
    flags: u8,
    tag: u8,
    data: [8]u8,

    pub fn of(f: *const Frame) Fields {
        const w = std.mem.readInt(u32, f[0..4], .little);
        const ext = w & EFF != 0;
        return .{
            .id = w & if (ext) @as(u32, 0x1fff_ffff) else 0x7ff,
            .ext = ext,
            .rtr = w & RTR != 0,
            .dlc = @intCast(@min(f[4], 8)),
            .flags = f[5],
            .tag = f[6],
            .data = f[8..16].*,
        };
    }

    /// The data bytes a frame carries on the bus (none for a remote frame).
    pub fn dataLen(self: Fields) usize {
        return if (self.rtr) 0 else self.dlc;
    }
};

/// Why `frame` is no frame, or null.
pub fn check(frame: []const u8) ?[]const u8 {
    if (frame.len != FRAME_LEN) return "a CAN frame is 16 bytes (SocketCAN's can_frame)";
    const w = std.mem.readInt(u32, frame[0..4], .little);
    if (w & (1 << 29) != 0) return "bit 29 of the identifier word is SocketCAN's error flag, not a frame";
    if (w & EFF == 0 and w & 0x1fff_f800 != 0) return "a standard identifier is 11 bits";
    if (frame[4] > 8) return "the DLC is at most 8";
    return null;
}

/// The arbitration field as one number, the least winning: the base
/// identifier, then RTR (standard) or SRR (extended, recessive), IDE, the
/// 18-bit extension and its RTR. So a standard frame beats an extended
/// one of the same base, and a data frame its remote frame.
pub fn arbitrationKey(f: Fields) u64 {
    const base: u64 = if (f.ext) f.id >> 18 else f.id;
    var k: u64 = base << 21;
    if (f.ext) {
        k |= 1 << 20 | 1 << 19 | @as(u64, f.id & 0x3ffff) << 1 | @intFromBool(f.rtr);
    } else {
        k |= @as(u64, @intFromBool(f.rtr)) << 20;
    }
    return k;
}

/// CAN's CRC-15 (x^15 + x^14 + x^10 + x^8 + x^7 + x^4 + x^3 + 1) of `n`
/// bits, most significant first.
const Bits = struct {
    buf: [160]u1 = undefined,
    n: usize = 0,

    fn put(self: *Bits, v: u64, width: u6) void {
        var i: u6 = width;
        while (i > 0) {
            i -= 1;
            self.buf[self.n] = @intCast(v >> i & 1);
            self.n += 1;
        }
    }
};

fn crc15(bits: []const u1) u15 {
    var crc: u15 = 0;
    for (bits) |b| {
        const top: u1 = @intCast(crc >> 14);
        crc <<= 1;
        if (top ^ b == 1) crc ^= 0x4599;
    }
    return crc;
}

/// How many bits a frame holds the bus: SOF to the end of EOF, with the
/// stuff bits counted exactly (one after every five equal bits, from SOF
/// to the CRC's end; the CRC computed), but no intermission.
pub fn frameBits(f: Fields) u32 {
    var b: Bits = .{};
    b.put(0, 1); // SOF
    if (f.ext) {
        b.put(f.id >> 18, 11);
        b.put(1, 1); // SRR
        b.put(1, 1); // IDE
        b.put(f.id & 0x3ffff, 18);
        b.put(@intFromBool(f.rtr), 1);
        b.put(0, 2); // r1, r0
    } else {
        b.put(f.id, 11);
        b.put(@intFromBool(f.rtr), 1);
        b.put(0, 2); // IDE, r0
    }
    b.put(f.dlc, 4);
    for (f.data[0..f.dataLen()]) |x| b.put(x, 8);
    b.put(crc15(b.buf[0..b.n]), 15);
    var stuff: u32 = 0;
    var run: u32 = 0;
    var last: u1 = 0;
    for (b.buf[0..b.n], 0..) |x, i| {
        if (i > 0 and x == last) run += 1 else run = 1;
        last = x;
        if (run == 5) {
            // The stuff bit, the complement, starts the next run.
            stuff += 1;
            last = ~x;
            run = 1;
        }
    }
    // CRC delimiter, ACK slot and delimiter, EOF.
    return @intCast(b.n + stuff + 1 + 1 + 1 + 7);
}

/// The fewest bits any frame holds the bus: a standard frame with no data
/// and no stuff bits.
pub const min_frame_bits: u32 = 44;

pub const Stats = struct {
    tx_frames: u64 = 0,
    rx_frames: u64 = 0,
};

pub const Port = struct {
    gpa: Allocator,
    name: []const u8 = "",
    /// A linked set's link (`linkTo`); null: a bus with nobody else on it.
    link: ?LinkHook = null,
    /// Frames put in by the link (owned copies), ordered.
    timed: std.ArrayList(netdev.Timed) = .empty,
    /// The frame last handed out.
    last: Frame = @splat(0),
    mode: Mode = .off,
    stats: Stats = .{},

    pub fn create(gpa: Allocator) Allocator.Error!*Port {
        const self = try gpa.create(Port);
        self.* = .{ .gpa = gpa };
        return self;
    }

    pub fn destroy(self: *Port) void {
        for (self.timed.items) |t| self.gpa.free(t.data);
        self.timed.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    pub fn linkTo(self: *Port, hook: LinkHook) void {
        self.link = hook;
    }

    /// Offer a frame (checked by `check`) to the bus.
    pub fn send(self: *Port, frame: *const Frame) void {
        self.stats.tx_frames += 1;
        if (self.link) |h| h.send(h.ctx, frame);
    }

    /// Take back the frame tagged `tag`: a link confirms it withdrawn if it
    /// was not yet on the bus, sent if it was. False with no link (nothing
    /// will be confirmed: the controller completes its abort itself).
    pub fn abort(self: *Port, tag: u8) bool {
        const h = self.link orelse return false;
        h.abort(h.ctx, tag);
        return true;
    }

    /// The controller is now `mode` on the bus; a link hears of changes.
    pub fn setMode(self: *Port, mode: Mode) void {
        if (mode == self.mode) return;
        self.mode = mode;
        if (self.link) |h| h.online(h.ctx, mode);
    }

    /// A frame the link put in (copied), after every frame ordered before
    /// it or equal to it.
    pub fn arrive(self: *Port, t: netdev.Timed) Allocator.Error!void {
        std.debug.assert(t.data.len == FRAME_LEN);
        const data = try self.gpa.dupe(u8, t.data);
        errdefer self.gpa.free(data);
        var i = self.timed.items.len;
        while (i > 0 and t.before(self.timed.items[i - 1])) i -= 1;
        try self.timed.insert(self.gpa, i, .{ .at = t.at, .ns = t.ns, .ord = t.ord, .data = data });
    }

    /// Is a frame waiting at clock `now`?
    pub fn pending(self: *const Port, now: u64) bool {
        return self.timed.items.len != 0 and now >= self.timed.items[0].at;
    }

    /// The next frame at clock `now`, or null; valid until the next call.
    pub fn recv(self: *Port, now: u64) ?*const Frame {
        if (!self.pending(now)) return null;
        const t = self.timed.orderedRemove(0);
        defer self.gpa.free(t.data);
        @memcpy(&self.last, t.data);
        self.stats.rx_frames += 1;
        return &self.last;
    }
};

/// Parse a peripheral's `"can"` object: `{}` (a `"comment"` allowed).
pub fn parseSpec(v: std.json.Value, why: *[]const u8) error{BadValue}!void {
    const o = switch (v) {
        .object => |x| x,
        else => {
            why.* = "can (an object)";
            return error.BadValue;
        },
    };
    var it = o.iterator();
    while (it.next()) |e| if (!std.mem.eql(u8, e.key_ptr.*, "comment")) {
        why.* = "can (no keys: a CAN port's frames come from a linked set's CAN link)";
        return error.BadValue;
    };
}

/// A frame's 16 bytes from its fields (tests, the link's confirmations).
pub fn make(id: u32, ext: bool, rtr: bool, data: []const u8, dlc: u4, flags: u8, tag: u8) Frame {
    var f: Frame = @splat(0);
    std.mem.writeInt(u32, f[0..4], id | (if (ext) EFF else 0) | (if (rtr) RTR else 0), .little);
    f[4] = dlc;
    f[5] = flags;
    f[6] = tag;
    @memcpy(f[8..][0..data.len], data);
    return f;
}

const testing = std.testing;

test "CAN frames: bits on the bus with stuff bits, against frames worked by hand and an independent stuffer" {
    // A standard frame, ID 0, no data: 19 zero bits and a zero CRC, 34
    // zeros stuffed after every fifth (6 stuff bits), then 10 bits: 50.
    try testing.expectEqual(@as(u32, 50), frameBits(Fields.of(&make(0, false, false, &.{}, 0, 0, 0))));
    // The rest computed by tests/firmware/link_can_check.py's stuffer, a
    // separate implementation (Python, bit strings): ID, ext, rtr, data.
    const cases = [_]struct { u32, bool, bool, []const u8, u32 }{
        .{ 0x7ff, false, false, &.{}, 47 },
        .{ 0x123, false, false, &.{ 0x11, 0x22, 0x33, 0x44 }, 77 },
        .{ 0x0f0, false, false, &.{ 0xde, 0xad, 0xbe, 0xef }, 78 },
        .{ 0x18ff0001, true, false, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, 141 },
        .{ 0x150, false, true, &.{}, 46 },
    };
    for (cases) |c| {
        const f = make(c[0], c[1], c[2], c[3], @intCast(c[3].len), 0, 0);
        try testing.expectEqual(c[4], frameBits(Fields.of(&f)));
        try testing.expect(frameBits(Fields.of(&f)) >= min_frame_bits);
    }
}

test "CAN arbitration's order: base ID, then a standard frame before an extended one, data before remote" {
    const k = struct {
        fn f(id: u32, ext: bool, rtr: bool) u64 {
            return arbitrationKey(Fields.of(&make(id, ext, rtr, &.{}, 0, 0, 0)));
        }
    }.f;
    try testing.expect(k(0x0f0, false, false) < k(0x123, false, false));
    try testing.expect(k(0x123, false, false) < k(0x123, false, true));
    // Extended 0x123 << 18 has the same base as standard 0x123.
    try testing.expect(k(0x123, false, true) < k(0x123 << 18, true, false));
    try testing.expect(k(0x123 << 18, true, false) < k(0x123 << 18, true, true));
    try testing.expect(k(0x123 << 18 | 5, true, false) < k(0x124, false, false));
    try testing.expect(k(0x122, false, true) < k(0x123 << 18, true, false));
}

test "a CAN port: frames checked, sends and mode changes to the link, arrivals in order from their tick" {
    const gpa = testing.allocator;
    try testing.expect(check(&make(0x7ff, false, false, &.{}, 0, 0, 0)) == null);
    try testing.expect(check(&make(0x800, false, false, &.{}, 0, 0, 0)) != null);
    try testing.expect(check(&make(0x1fffffff, true, false, &.{}, 0, 0, 0)) == null);
    try testing.expect(check(&make(1, false, false, &.{}, 9, 0, 0)) != null);
    try testing.expect(check("short") != null);
    const p = try Port.create(gpa);
    defer p.destroy();
    const Sink = struct {
        sent: usize = 0,
        modes: [4]Mode = undefined,
        n: usize = 0,
        aborted: ?u8 = null,
        fn send(ctx: *anyopaque, _: *const Frame) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.sent += 1;
        }
        fn online(ctx: *anyopaque, m: Mode) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.modes[self.n] = m;
            self.n += 1;
        }
        fn abort(ctx: *anyopaque, tag: u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.aborted = tag;
        }
    };
    var sink: Sink = .{};
    p.send(&make(1, false, false, &.{}, 0, 0, 0)); // no link: goes nowhere
    try testing.expect(!p.abort(1)); // no link: nothing will confirm it
    p.linkTo(.{ .ctx = &sink, .send = Sink.send, .online = Sink.online, .abort = Sink.abort });
    try testing.expect(p.abort(5));
    try testing.expectEqual(@as(?u8, 5), sink.aborted);
    p.setMode(.on);
    p.setMode(.on);
    p.setMode(.off);
    try testing.expectEqual(@as(usize, 2), sink.n);
    try testing.expectEqual(Mode.off, sink.modes[1]);
    p.send(&make(2, false, false, &.{}, 0, 0, 0));
    try testing.expectEqual(@as(usize, 1), sink.sent);
    const a = make(0x10, false, false, "a", 1, 0, 0);
    const b = make(0x20, false, false, "b", 1, 0, 0);
    try p.arrive(.{ .at = 20, .ns = 800, .ord = 1, .data = &b });
    try p.arrive(.{ .at = 20, .ns = 790, .ord = 2, .data = &a });
    try testing.expect(!p.pending(19));
    try testing.expectEqual(@as(u32, 0x10), Fields.of(p.recv(20).?).id);
    try testing.expectEqual(@as(u32, 0x20), Fields.of(p.recv(25).?).id);
    try testing.expect(p.recv(99) == null);
}
