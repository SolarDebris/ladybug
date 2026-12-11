//! A linked set's snapshot, `LBLINK` (PLAN.md M33 FT-12 stage 2;
//! docs/link.md): every member's own snapshot and what the coordinator
//! (linkset.zig) holds that no member's does, taken at a boundary -- where
//! every wire is empty, each link's `deliver` having run -- so that a set
//! restored from it goes on as the set that was saved went on.
//!
//! The file, little-endian: magic `LBLINK\0\0`, u16 version, u16 zero, then
//! sections `tag[4] u64-length payload`, then the SHA-256 of everything
//! before it (version 2 on): a file changed or cut anywhere is refused
//! before anything in it is believed. Nothing in it is optional to a
//! restore, so a reader refuses a tag it does not know. Every count is a
//! u64 bounded by the bytes left in its section before anything is
//! allocated for it.
//!
//!   HEAD  ladybug's version; a SHA-256 of the set's description
//!         (`describe`: the members in order, each one's `hz` or that it
//!         is a script, every link's kind, ends and speed -- not paths, the
//!         stop rule or the slice); the set time; the slice; the layout
//!         hash of `Stop`; how many members and links of each kind follow
//!   MEMB  per member, in the set's order: its name, what stopped it (if
//!         anything: `Stop` field by field, tags as numbers, checked on
//!         the way in -- no pointer is taken from a file) and the boundary
//!         the set sees the stop at (after set time when `--max-time` cut
//!         the slice short); the boundary it stopped
//!         at, its console so far, the pc of the trace line each core
//!         holds (a traced run's: the last instruction's line is not final
//!         until the next starts, so the restored run writes it), and its
//!         state -- a machine's LBSNAP file whole (snapfile.zig), a
//!         scripted peer's own (linkpeer.zig)
//!   UART  per UART link: each line's free time and count; per end the
//!         bytes received, the read position and the timeline (what has
//!         arrived and when, the last query)
//!   ETH   per Ethernet link: per end the line's free time, the counts, the
//!         port's timed queue, the arrivals not yet in its link log; the
//!         frames not yet in the link's pcap
//!   CAN   per CAN link: when the bus is free, the rounds resolved, the
//!         offers pending; per end its mode and the changes not yet
//!         history, its counts, its port's mode and queue, the arrivals
//!         not yet logged
//!   LOGS  only from a run that wrote link logs: each end's log as written
//!         so far and each link's pcap so far, so that a resumed run writes
//!         them whole
//!
//! A restore checks the whole file against the set before it changes
//! anything (`restore`): the description, `Stop`'s layout, every member's
//! snapshot against its machine (`Session.checkSnapshot`), every count
//! and length. There is no forcing a set.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const emu = @import("../emu.zig");
const linkset = @import("linkset.zig");
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const Set = linkset.Set;
pub const Diagnostic = linkset.Diagnostic;
const input_log = emu.input_log;
const netdev = emu.netdev;
const candev = emu.candev;
const snapfile = emu.snapfile;

pub const magic = "LBLINK\x00\x00";
pub const version: u16 = 2;
const sum_len = 32;

pub const Error = error{Refused} || Allocator.Error;

/// A writer that keeps what goes through it: a link log or a pcap being
/// written to a file, whose bytes so far a snapshot needs. Unbuffered (the
/// set writes whole records). Must not move once `interface` is in use.
pub const Tee = struct {
    gpa: Allocator,
    inner: ?*Io.Writer,
    kept: std.ArrayList(u8) = .empty,
    interface: Io.Writer,

    pub fn init(gpa: Allocator, inner: ?*Io.Writer) Tee {
        return .{ .gpa = gpa, .inner = inner, .interface = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} } };
    }

    pub fn deinit(self: *Tee) void {
        self.kept.deinit(self.gpa);
    }

    fn put(self: *Tee, b: []const u8) Io.Writer.Error!void {
        if (b.len == 0) return;
        self.kept.appendSlice(self.gpa, b) catch return error.WriteFailed;
        if (self.inner) |w| try w.writeAll(b);
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Tee = @alignCast(@fieldParentPtr("interface", w));
        try self.put(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try self.put(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try self.put(last);
            n += last.len;
        }
        return n;
    }
};

/// What identifies a set to its snapshots: the members in order, what each
/// is and how fast it runs, and every link's kind, ends and speed. Not the
/// paths (each member's snapshot carries its machine's and image's
/// hashes), nor the stop rule, the slice or a pcap's name, which a restore
/// may change as it may `--max-time`.
pub fn describe(file: *const linkset.LinkFile) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    const put = struct {
        fn int(hh: *std.crypto.hash.sha2.Sha256, v: u64) void {
            hh.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, v)));
        }
        fn str(hh: *std.crypto.hash.sha2.Sha256, s: []const u8) void {
            int(hh, s.len);
            hh.update(s);
        }
    };
    h.update("ladybug linked set 1");
    put.int(&h, file.members.len);
    for (file.members) |m| {
        put.str(&h, m.name);
        put.int(&h, @intFromBool(m.script != null)); // a machine, or a scripted peer
        put.int(&h, m.hz orelse 0);
    }
    put.int(&h, file.links.len);
    for (file.links) |l| {
        put.int(&h, @intFromEnum(l.kind));
        put.int(&h, switch (l.kind) {
            .uart => l.baud,
            .ethernet => l.rate,
            .can => l.bitrate,
            .radio => (@as(u64, l.loss_ppm) << 32) ^ l.seed,
        });
        put.int(&h, l.delay_ns);
        put.int(&h, l.ends.len);
        for (l.ends) |e| {
            put.int(&h, e.member);
            put.str(&h, e.device);
        }
    }
    return h.finalResult();
}

// -- writing ---------------------------------------------------------------------

const W = struct {
    gpa: Allocator,
    b: std.ArrayList(u8) = .empty,

    fn int(self: *W, comptime T: type, v: T) Allocator.Error!void {
        var x: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &x, v, .little);
        try self.b.appendSlice(self.gpa, &x);
    }

    fn bytes(self: *W, x: []const u8) Allocator.Error!void {
        try self.int(u64, x.len);
        try self.b.appendSlice(self.gpa, x);
    }

    fn optBytes(self: *W, x: ?[]const u8) Allocator.Error!void {
        try self.int(u8, @intFromBool(x != null));
        try self.bytes(x orelse "");
    }

    fn opt(self: *W, v: ?u64) Allocator.Error!void {
        try self.int(u8, @intFromBool(v != null));
        try self.int(u64, v orelse 0);
    }

    fn key(self: *W, k: ?input_log.Key) Allocator.Error!void {
        try self.int(u8, @intFromBool(k != null));
        try self.int(u64, if (k) |x| x.at else 0);
        try self.int(u32, if (k) |x| x.ord else 0);
    }

    fn timed(self: *W, at: u64, ns: u64, ord: u64, data: []const u8) Allocator.Error!void {
        try self.int(u64, at);
        try self.int(u64, ns);
        try self.int(u64, ord);
        try self.bytes(data);
    }

    /// `v` field by field: integers as u64, an enum or a union's tag as
    /// its number, an error by its name. A slice (a plugin error's text)
    /// has no place in a file: nothing is written for it, and `R.value`
    /// refuses its tag.
    fn value(self: *W, comptime T: type, v: T) Allocator.Error!void {
        switch (@typeInfo(T)) {
            .void => {},
            .bool => try self.int(u8, @intFromBool(v)),
            .int => try self.int(u64, v),
            .@"enum" => try self.int(u64, @intFromEnum(v)),
            .error_set => try self.bytes(@errorName(v)),
            .optional => |o| {
                try self.int(u8, @intFromBool(v != null));
                if (v) |x| try self.value(o.child, x);
            },
            .@"struct" => |s| inline for (s.fields) |f| try self.value(f.type, @field(v, f.name)),
            .@"union" => {
                try self.int(u64, @intFromEnum(v));
                switch (v) {
                    inline else => |x| try self.value(@TypeOf(x), x),
                }
            },
            .pointer => {},
            else => @compileError("LBLINK cannot hold a " ++ @typeName(T)),
        }
    }

    fn begin(self: *W, tag: *const [4]u8) Allocator.Error!usize {
        try self.b.appendSlice(self.gpa, tag);
        try self.int(u64, 0);
        return self.b.items.len;
    }

    fn end(self: *W, start: usize) void {
        std.mem.writeInt(u64, self.b.items[start - 8 ..][0..8], self.b.items.len - start, .little);
    }
};

/// What a snapshot holds that the set does not: the frontend's.
pub const Extra = struct {
    /// Each member's console so far, in the set's order (none: empty).
    consoles: []const Console = &.{},
    /// The link logs and pcaps as written so far, when the run writes
    /// them: per UART end, Ethernet end and CAN end, per Ethernet link and
    /// CAN link, each in the set's order (null: that one is not written).
    logs: ?Logs = null,

    pub const Console = struct { bytes: []const u8 = "", dropped: u64 = 0 };
    pub const Logs = struct {
        uart: []const ?[]const u8,
        eth: []const ?[]const u8,
        can: []const ?[]const u8,
        eth_pcap: []const ?[]const u8,
        can_pcap: []const ?[]const u8,
    };
};

/// The set now, as an `LBLINK` file's bytes (the caller's). Between slices
/// only: at a boundary. Refused (why in `diag`) for a member replayed
/// alone, a member a plugin error stopped, or one that cannot save itself.
pub fn save(gpa: Allocator, set: *Set, extra: Extra, diag: *Diagnostic) Error![]u8 {
    if (set.replaying) {
        diag.set("a member replayed alone is not the set: nothing to save", .{});
        return error.Refused;
    }
    var w: W = .{ .gpa = gpa };
    errdefer w.b.deinit(gpa);
    try w.b.appendSlice(gpa, magic);
    try w.int(u16, version);
    try w.int(u16, 0);

    var at = try w.begin("HEAD");
    try w.bytes(@import("../root.zig").version);
    try w.b.appendSlice(gpa, &describe(set.file));
    try w.int(u64, set.now_ns);
    try w.int(u64, set.quantum_ns);
    try w.int(u64, comptime snapfile.layoutHash(Stop));
    try w.int(u32, @intCast(set.members.len));
    try w.int(u32, @intCast(set.links.len));
    try w.int(u32, @intCast(set.eth_links.len));
    try w.int(u32, @intCast(set.can_links.len));
    w.end(at);

    for (set.members, 0..) |*m, i| {
        at = try w.begin("MEMB");
        try w.bytes(m.name);
        try w.int(u8, @intFromBool(m.peer != null));
        if (m.stop) |st| {
            if (st == .plugin_error) {
                diag.set("member \"{s}\" was stopped by a plugin error: there is nothing to resume", .{m.name});
                return error.Refused;
            }
            try w.int(u8, 1);
            try w.value(Stop, st);
        } else try w.int(u8, 0);
        try w.int(u64, m.stop_ns);
        const con: Extra.Console = if (i < extra.consoles.len) extra.consoles[i] else .{};
        try w.bytes(con.bytes);
        try w.int(u64, con.dropped);
        if (m.peer) |p| {
            const state = p.save(gpa) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    diag.set("member \"{s}\": {s}", .{ m.name, p.failure.message() orelse "the script cannot save its state" });
                    return error.Refused;
                },
            };
            defer gpa.free(state);
            try w.bytes(state);
        } else if (m.s) |s| {
            const held = try s.heldTraces(gpa);
            defer gpa.free(held);
            try w.int(u64, held.len);
            for (held) |h| try w.opt(h);
            var snap = s.capture() catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Unsavable => {
                    diag.set("member \"{s}\": {s}", .{ m.name, s.sys.failure.message() orelse "a peripheral cannot save its state" });
                    return error.Refused;
                },
                else => {
                    diag.set("member \"{s}\": cannot snapshot it: {t}", .{ m.name, e });
                    return error.Refused;
                },
            };
            defer snap.deinit();
            var bytes: Io.Writer.Allocating = .init(gpa);
            defer bytes.deinit();
            snap.write(gpa, &bytes.writer) catch return error.OutOfMemory;
            try w.bytes(bytes.written());
        } else {
            diag.set("member \"{s}\" is not built: nothing to save", .{m.name});
            return error.Refused;
        }
        w.end(at);
    }

    for (set.links) |l| {
        at = try w.begin("UART");
        for (l.free_at) |x| try w.int(u64, x);
        for (l.sent) |x| try w.int(u64, x);
        for (l.ends) |e| {
            try w.bytes(e.rx_data.items);
            try w.int(u64, e.rx.pos);
            try w.int(u8, @intFromBool(e.rx.exhausted));
            try w.int(u64, e.timeline.q_at);
            try w.int(u32, e.timeline.q_ord);
            try w.key(e.timeline.high);
            try w.int(u64, e.timeline.arrivals.items.len);
            for (e.timeline.arrivals.items) |a| {
                try w.int(u64, a.key.at);
                try w.int(u32, a.key.ord);
                try w.int(u64, a.end);
            }
        }
        w.end(at);
    }

    for (set.eth_links) |l| {
        at = try w.begin("ETH ");
        try w.int(u64, l.ends.len);
        for (l.ends) |e| {
            try w.int(u64, e.free_at);
            try w.int(u64, e.frames);
            try w.int(u64, e.bytes);
            const q: []const netdev.Timed = if (e.port) |p| p.timed.items else &.{};
            try w.int(u64, q.len);
            for (q) |t| try w.timed(t.at, t.ns, t.ord, t.data);
            try w.int(u64, e.unlogged.items.len);
            for (e.unlogged.items) |u| try w.timed(u.t.at, u.t.ns, u.t.ord, u.data);
            try w.key(e.last_key);
        }
        try w.int(u64, l.unwritten.items.len);
        for (l.unwritten.items) |f| {
            try w.int(u64, f.leave);
            try w.int(u64, f.at);
            try w.int(u32, f.from);
            try w.int(u64, f.seq);
            try w.bytes(f.data);
        }
        w.end(at);
    }

    for (set.can_links) |l| {
        at = try w.begin("CAN ");
        try w.int(u64, l.bus_free);
        try w.int(u64, l.rounds);
        try w.int(u64, l.pending.items.len);
        for (l.pending.items) |o| {
            try w.int(u64, o.ready);
            try w.int(u32, o.from);
            try w.int(u64, o.seq);
            try w.int(u64, o.key);
            try w.b.appendSlice(gpa, &o.frame);
            try w.opt(o.gone);
        }
        try w.int(u64, l.ends.len);
        for (l.ends) |e| {
            try w.int(u8, @intFromEnum(e.mode));
            try w.int(u8, if (e.port) |p| @intFromEnum(p.mode) else 0);
            try w.int(u64, e.offers);
            try w.int(u64, e.frames);
            try w.int(u64, e.bytes);
            try w.int(u64, e.changes.items.len);
            for (e.changes.items) |ch| {
                try w.int(u64, ch.t);
                try w.int(u8, @intFromEnum(ch.mode));
            }
            const q: []const netdev.Timed = if (e.port) |p| p.timed.items else &.{};
            try w.int(u64, q.len);
            for (q) |t| try w.timed(t.at, t.ns, t.ord, t.data);
            try w.int(u64, e.flog.unlogged.items.len);
            for (e.flog.unlogged.items) |u| try w.timed(u.t.at, u.t.ns, u.t.ord, u.data);
            try w.key(e.flog.last_key);
        }
        w.end(at);
    }

    if (extra.logs) |lg| {
        std.debug.assert(lg.uart.len == set.ends.len and lg.eth.len == set.eth_ends.len and lg.can.len == set.can_ends.len);
        std.debug.assert(lg.eth_pcap.len == set.eth_links.len and lg.can_pcap.len == set.can_links.len);
        at = try w.begin("LOGS");
        for ([_][]const ?[]const u8{ lg.uart, lg.eth, lg.can, lg.eth_pcap, lg.can_pcap }) |list| {
            try w.int(u64, list.len);
            for (list) |x| try w.optBytes(x);
        }
        w.end(at);
    }
    try w.b.appendSlice(gpa, &snapfile.sha256(w.b.items));
    return w.b.toOwnedSlice(gpa);
}

// -- reading ---------------------------------------------------------------------

const R = struct {
    b: []const u8,
    at: usize = 0,

    const Bad = error{ Truncated, Corrupt };

    /// What `W.value` wrote, every tag and flag checked: a value no
    /// ladybug writes is `Corrupt`, never a `T` with bits out of range.
    fn value(self: *R, comptime T: type, out: *T) Bad!void {
        switch (@typeInfo(T)) {
            .void => {},
            .bool => out.* = switch (try self.int(u8)) {
                0 => false,
                1 => true,
                else => return error.Corrupt,
            },
            .int => out.* = std.math.cast(T, try self.int(u64)) orelse return error.Corrupt,
            .@"enum" => |e| {
                const n = std.math.cast(e.tag_type, try self.int(u64)) orelse return error.Corrupt;
                out.* = std.enums.fromInt(T, n) orelse return error.Corrupt;
            },
            .error_set => |es| {
                const name = try self.bytes();
                inline for (es.?) |e| if (std.mem.eql(u8, name, e.name)) {
                    out.* = @field(T, e.name);
                    return;
                };
                return error.Corrupt;
            },
            .optional => |o| switch (try self.int(u8)) {
                0 => out.* = null,
                1 => {
                    var x: o.child = undefined;
                    try self.value(o.child, &x);
                    out.* = x;
                },
                else => return error.Corrupt,
            },
            .@"struct" => |st| inline for (st.fields) |f| try self.value(f.type, &@field(out.*, f.name)),
            .@"union" => |u| {
                const n = try self.int(u64);
                inline for (u.fields) |f| {
                    if (n == @intFromEnum(@field(u.tag_type.?, f.name))) {
                        // A slice would be a pointer out of a file.
                        if (@typeInfo(f.type) == .pointer) return error.Corrupt;
                        var x: f.type = undefined;
                        try self.value(f.type, &x);
                        out.* = @unionInit(T, f.name, x);
                        return;
                    }
                }
                return error.Corrupt;
            },
            .pointer => return error.Corrupt,
            else => @compileError("LBLINK cannot hold a " ++ @typeName(T)),
        }
    }

    fn take(self: *R, n: u64) Bad![]const u8 {
        if (self.b.len - self.at < n) return error.Truncated;
        defer self.at += @intCast(n);
        return self.b[self.at..][0..@intCast(n)];
    }

    fn int(self: *R, comptime T: type) Bad!T {
        return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }

    fn bytes(self: *R) Bad![]const u8 {
        return self.take(try self.int(u64));
    }

    fn optBytes(self: *R) Bad!?[]const u8 {
        const has = try self.int(u8);
        const x = try self.bytes();
        return if (has != 0) x else null;
    }

    fn opt(self: *R) Bad!?u64 {
        const has = try self.int(u8);
        const v = try self.int(u64);
        return if (has != 0) v else null;
    }

    fn key(self: *R) Bad!?input_log.Key {
        const has = try self.int(u8);
        const k: input_log.Key = .{ .at = try self.int(u64), .ord = try self.int(u32) };
        return if (has != 0) k else null;
    }

    fn timed(self: *R) Bad!netdev.Timed {
        return .{ .at = try self.int(u64), .ns = try self.int(u64), .ord = try self.int(u64), .data = try self.bytes() };
    }

    /// A CAN controller's place on its bus: one of the three there are.
    fn mode(self: *R) Bad!candev.Mode {
        const b = try self.int(u8);
        if (b > @intFromEnum(candev.Mode.listen)) return error.Corrupt;
        return @enumFromInt(b);
    }

    /// A count of items each at least `min` bytes: never more than the
    /// payload could hold, so a corrupt count cannot ask for the moon.
    fn count(self: *R, min: usize) Bad!usize {
        const n = try self.int(u64);
        if (n > (self.b.len - self.at) / @max(min, 1)) return error.Truncated;
        return @intCast(n);
    }
};

pub const MemberImage = struct {
    name: []const u8,
    /// 0: a machine (its state an LBSNAP file); 1: a scripted peer.
    kind: u8,
    stop: ?Stop,
    stop_ns: u64,
    console: []const u8,
    console_dropped: u64,
    /// A machine's: the pc of the trace line each core held.
    held: []?u64 = &.{},
    state: []const u8,
};

pub const UartEndImage = struct {
    rx_data: []const u8,
    pos: u64,
    exhausted: bool,
    q_at: u64,
    q_ord: u32,
    high: ?input_log.Key,
    arrivals: []input_log.Arrival,
};

pub const UartImage = struct { free_at: [2]u64, sent: [2]u64, ends: [2]UartEndImage };

pub const EthEndImage = struct {
    free_at: u64,
    frames: u64,
    bytes: u64,
    timed: []netdev.Timed,
    unlogged: []netdev.Timed,
    last_key: ?input_log.Key,
};

pub const EthFrameImage = struct { leave: u64, at: u64, from: u32, seq: u64, data: []const u8 };

pub const EthImage = struct { ends: []EthEndImage, unwritten: []EthFrameImage };

pub const CanOfferImage = struct { ready: u64, from: u32, seq: u64, key: u64, frame: candev.Frame, gone: ?u64 };

pub const CanChange = struct { t: u64, mode: candev.Mode };

pub const CanEndImage = struct {
    mode: candev.Mode,
    port_mode: candev.Mode,
    offers: u64,
    frames: u64,
    bytes: u64,
    changes: []CanChange,
    timed: []netdev.Timed,
    unlogged: []netdev.Timed,
    last_key: ?input_log.Key,
};

pub const CanImage = struct { bus_free: u64, rounds: u64, pending: []CanOfferImage, ends: []CanEndImage };

pub const LogsImage = struct {
    uart: []?[]const u8,
    eth: []?[]const u8,
    can: []?[]const u8,
    eth_pcap: []?[]const u8,
    can_pcap: []?[]const u8,
};

/// An `LBLINK` file, read: everything points into its own copy of the
/// bytes.
pub const Image = struct {
    arena: std.heap.ArenaAllocator,
    ladybug: []const u8 = "",
    desc: [32]u8 = @splat(0),
    now_ns: u64 = 0,
    quantum_ns: u64 = 0,
    stop_layout: u64 = 0,
    members: []MemberImage = &.{},
    uart: []UartImage = &.{},
    eth: []EthImage = &.{},
    can: []CanImage = &.{},
    logs: ?LogsImage = null,

    pub fn deinit(self: *Image) void {
        self.arena.deinit();
    }

    /// Parse `bytes` (not borrowed afterwards). Refused, saying why, when
    /// it is not an `LBLINK` file of this version, or is cut short.
    pub fn read(gpa: Allocator, bytes: []const u8, diag: *Diagnostic) Error!Image {
        var img: Image = .{ .arena = std.heap.ArenaAllocator.init(gpa) };
        errdefer img.arena.deinit();
        if (bytes.len >= 8 and std.mem.eql(u8, bytes[0..8], snapfile.magic)) {
            diag.set("it is one machine's snapshot (LBSNAP), not a linked set's: `ladybug emu --restore` takes it", .{});
            return error.Refused;
        }
        if (bytes.len < 12 or !std.mem.eql(u8, bytes[0..8], magic)) {
            diag.set("not a linked set's snapshot (no LBLINK header)", .{});
            return error.Refused;
        }
        const v = std.mem.readInt(u16, bytes[8..10], .little);
        if (v != version) {
            diag.set("LBLINK version {d}; this ladybug reads version {d}", .{ v, version });
            return error.Refused;
        }
        // The checksum first: nothing in a file that fails it is looked at.
        if (bytes.len < 12 + sum_len or !std.mem.eql(u8, bytes[bytes.len - sum_len ..], &snapfile.sha256(bytes[0 .. bytes.len - sum_len]))) {
            diag.set("truncated or corrupt: its checksum does not match its {d} bytes (cut short, or changed after it was written)", .{bytes.len});
            return error.Refused;
        }
        const a = img.arena.allocator();
        const own = try a.dupe(u8, bytes[0 .. bytes.len - sum_len]);
        img.parse(a, own) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Truncated => {
                diag.set("truncated or corrupt: a section runs past the file's {d} bytes, or a count past its section", .{bytes.len});
                return error.Refused;
            },
            error.Corrupt => {
                diag.set("corrupt: a value no ladybug writes (a stop, a mode or a flag out of range)", .{});
                return error.Refused;
            },
            error.UnknownSection => {
                diag.set("corrupt: a section this ladybug does not know, or one out of place", .{});
                return error.Refused;
            },
        };
        return img;
    }

    fn parse(img: *Image, a: Allocator, own: []const u8) (R.Bad || error{UnknownSection} || Allocator.Error)!void {
        var top: R = .{ .b = own, .at = 12 };
        var members: std.ArrayList(MemberImage) = .empty;
        var uart: std.ArrayList(UartImage) = .empty;
        var eth: std.ArrayList(EthImage) = .empty;
        var can: std.ArrayList(CanImage) = .empty;
        var n_members: u32 = 0;
        var n_uart: u32 = 0;
        var n_eth: u32 = 0;
        var n_can: u32 = 0;
        var head = false;
        while (top.at < own.len) {
            const tag = (try top.take(4))[0..4];
            var r: R = .{ .b = try top.bytes() };
            if (std.mem.eql(u8, tag, "HEAD")) {
                if (head) return error.UnknownSection;
                head = true;
                img.ladybug = try r.bytes();
                img.desc = (try r.take(32))[0..32].*;
                img.now_ns = try r.int(u64);
                img.quantum_ns = try r.int(u64);
                img.stop_layout = try r.int(u64);
                n_members = try r.int(u32);
                n_uart = try r.int(u32);
                n_eth = try r.int(u32);
                n_can = try r.int(u32);
                continue;
            }
            if (!head) return error.UnknownSection;
            if (std.mem.eql(u8, tag, "MEMB")) {
                const m_name = try r.bytes();
                const m_kind = try r.int(u8);
                var m_stop: ?Stop = null;
                try r.value(?Stop, &m_stop);
                var m: MemberImage = .{
                    .name = m_name,
                    .kind = m_kind,
                    .stop = m_stop,
                    .stop_ns = try r.int(u64),
                    .console = try r.bytes(),
                    .console_dropped = try r.int(u64),
                    .state = &.{},
                };
                if (m.kind == 0) {
                    m.held = try a.alloc(?u64, try r.count(9));
                    for (m.held) |*h| h.* = try r.opt();
                }
                m.state = try r.bytes();
                try members.append(a, m);
            } else if (std.mem.eql(u8, tag, "UART")) {
                var u: UartImage = undefined;
                for (&u.free_at) |*x| x.* = try r.int(u64);
                for (&u.sent) |*x| x.* = try r.int(u64);
                for (&u.ends) |*e| {
                    e.rx_data = try r.bytes();
                    e.pos = try r.int(u64);
                    e.exhausted = try r.int(u8) != 0;
                    e.q_at = try r.int(u64);
                    e.q_ord = try r.int(u32);
                    e.high = try r.key();
                    e.arrivals = try a.alloc(input_log.Arrival, try r.count(20));
                    for (e.arrivals) |*x| x.* = .{ .key = .{ .at = try r.int(u64), .ord = try r.int(u32) }, .end = @intCast(try r.int(u64)) };
                }
                try uart.append(a, u);
            } else if (std.mem.eql(u8, tag, "ETH ")) {
                var l: EthImage = undefined;
                l.ends = try a.alloc(EthEndImage, try r.count(53));
                for (l.ends) |*e| {
                    e.free_at = try r.int(u64);
                    e.frames = try r.int(u64);
                    e.bytes = try r.int(u64);
                    e.timed = try a.alloc(netdev.Timed, try r.count(32));
                    for (e.timed) |*t| t.* = try r.timed();
                    e.unlogged = try a.alloc(netdev.Timed, try r.count(32));
                    for (e.unlogged) |*t| t.* = try r.timed();
                    e.last_key = try r.key();
                }
                l.unwritten = try a.alloc(EthFrameImage, try r.count(36));
                for (l.unwritten) |*f| f.* = .{ .leave = try r.int(u64), .at = try r.int(u64), .from = try r.int(u32), .seq = try r.int(u64), .data = try r.bytes() };
                try eth.append(a, l);
            } else if (std.mem.eql(u8, tag, "CAN ")) {
                var l: CanImage = undefined;
                l.bus_free = try r.int(u64);
                l.rounds = try r.int(u64);
                l.pending = try a.alloc(CanOfferImage, try r.count(53));
                for (l.pending) |*o| o.* = .{
                    .ready = try r.int(u64),
                    .from = try r.int(u32),
                    .seq = try r.int(u64),
                    .key = try r.int(u64),
                    .frame = (try r.take(candev.FRAME_LEN))[0..candev.FRAME_LEN].*,
                    .gone = try r.opt(),
                };
                l.ends = try a.alloc(CanEndImage, try r.count(63));
                for (l.ends) |*e| {
                    e.mode = try r.mode();
                    e.port_mode = try r.mode();
                    e.offers = try r.int(u64);
                    e.frames = try r.int(u64);
                    e.bytes = try r.int(u64);
                    e.changes = try a.alloc(CanChange, try r.count(9));
                    for (e.changes) |*ch| ch.* = .{ .t = try r.int(u64), .mode = try r.mode() };
                    e.timed = try a.alloc(netdev.Timed, try r.count(32));
                    for (e.timed) |*t| t.* = try r.timed();
                    e.unlogged = try a.alloc(netdev.Timed, try r.count(32));
                    for (e.unlogged) |*t| t.* = try r.timed();
                    e.last_key = try r.key();
                }
                try can.append(a, l);
            } else if (std.mem.eql(u8, tag, "LOGS")) {
                if (img.logs != null) return error.UnknownSection;
                var lists: [5][]?[]const u8 = undefined;
                for (&lists) |*list| {
                    list.* = try a.alloc(?[]const u8, try r.count(9));
                    for (list.*) |*x| x.* = try r.optBytes();
                }
                img.logs = .{ .uart = lists[0], .eth = lists[1], .can = lists[2], .eth_pcap = lists[3], .can_pcap = lists[4] };
            } else return error.UnknownSection;
            // A section read short of its length is not the section this
            // ladybug writes.
            if (r.at != r.b.len) return error.Truncated;
        }
        if (!head or members.items.len != n_members or uart.items.len != n_uart or eth.items.len != n_eth or can.items.len != n_can)
            return error.Truncated;
        img.members = members.items;
        img.uart = uart.items;
        img.eth = eth.items;
        img.can = can.items;
    }
};

// -- restoring -------------------------------------------------------------------

fn refuse(diag: *Diagnostic, comptime fmt: []const u8, args: anytype) Error {
    diag.set(fmt, args);
    return error.Refused;
}

fn timedSorted(q: []const netdev.Timed) bool {
    for (q[0..q.len -| 1], q[@min(1, q.len)..]) |x, y| if (y.before(x)) return false;
    return true;
}

/// Is `img` this set's? Everything `restore` relies on, checked before it
/// changes anything; the members' own snapshots are read into `snaps`
/// (null for a peer), the caller's to free.
fn check(gpa: Allocator, set: *Set, img: *const Image, snaps: []?Session.Snapshot, diag: *Diagnostic) Error!void {
    if (set.replaying) return refuse(diag, "a member replayed alone is not the set: its link log, not a snapshot, is what it runs from", .{});
    if (!std.mem.eql(u8, &img.desc, &describe(set.file)))
        return refuse(diag, "the link file differs from the one the snapshot was taken on (its members, their order or speed, or its links)", .{});
    if (img.stop_layout != comptime snapfile.layoutHash(Stop))
        return refuse(diag, "it was written by another ladybug build ({s}), whose stops are laid out otherwise", .{img.ladybug});
    if (img.members.len != set.members.len or img.uart.len != set.links.len or img.eth.len != set.eth_links.len or img.can.len != set.can_links.len)
        return refuse(diag, "corrupt: it holds {d} member(s) and {d} link(s), the set {d} and {d}", .{
            img.members.len, img.uart.len + img.eth.len + img.can.len,
            set.members.len, set.links.len + set.eth_links.len + set.can_links.len,
        });
    {
        // The slice the set would go on at: within what `Set.init` allows.
        var qd: Diagnostic = .{};
        set.file.checkQuantum(img.quantum_ns, &qd) catch return refuse(diag, "corrupt: its slice is not one this set can run at: {s}", .{qd.message()});
    }
    // A stop is seen at the slice's next boundary at the latest.
    const next_boundary = (img.now_ns / img.quantum_ns +| 1) *| img.quantum_ns;
    for (img.members, set.members, snaps) |mi, *m, *slot| {
        if (!std.mem.eql(u8, mi.name, m.name)) return refuse(diag, "corrupt: member \"{s}\" where the set has \"{s}\"", .{ mi.name, m.name });
        if (mi.kind > 1) return refuse(diag, "corrupt: member \"{s}\" is neither a machine nor a scripted peer", .{m.name});
        if (if (mi.stop != null) mi.stop_ns > next_boundary else mi.stop_ns != 0)
            return refuse(diag, "corrupt: member \"{s}\" stopped at {d} ns, the set is at {d}", .{ m.name, mi.stop_ns, img.now_ns });
        if (m.peer) |p| {
            if (mi.kind != 1) return refuse(diag, "member \"{s}\" is a scripted peer, the snapshot's a machine", .{m.name});
            if (mi.stop != null) return refuse(diag, "corrupt: the scripted peer \"{s}\" stopped", .{m.name});
            if (p.checkState(mi.state)) |why| return refuse(diag, "member \"{s}\": {s}", .{ m.name, why });
            continue;
        }
        const s = m.s orelse return refuse(diag, "member \"{s}\" is not built", .{m.name});
        if (mi.kind != 0) return refuse(diag, "member \"{s}\" is a machine, the snapshot's a scripted peer", .{m.name});
        slot.* = Session.Snapshot.read(gpa, mi.state) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return refuse(diag, "member \"{s}\": its snapshot is not usable ({t})", .{ m.name, e }),
        };
        if (s.threads != null) return refuse(diag, "member \"{s}\": restoring a snapshot{s}", .{ m.name, Session.threads_refused });
        if (try s.checkSnapshot(&slot.*.?)) |why| return refuse(diag, "member \"{s}\": {s}", .{ m.name, why });
        const held = try s.heldTraces(gpa);
        defer gpa.free(held);
        if (mi.held.len != held.len) return refuse(diag, "corrupt: member \"{s}\" has {d} core(s), the snapshot trace lines for {d}", .{ m.name, held.len, mi.held.len });
    }
    for (img.uart) |u| for (u.ends) |e| {
        var last: usize = 0;
        for (e.arrivals) |x| {
            if (x.end < last or x.end > e.rx_data.len) return refuse(diag, "corrupt: a UART end's arrivals do not fit its bytes", .{});
            last = x.end;
        }
        if (e.pos > e.rx_data.len) return refuse(diag, "corrupt: a UART end has read past its bytes", .{});
    };
    for (img.eth, set.eth_links) |li, l| {
        if (li.ends.len != l.ends.len) return refuse(diag, "corrupt: an Ethernet link of {d} end(s), the set's has {d}", .{ li.ends.len, l.ends.len });
        for (li.ends) |e| if (!timedSorted(e.timed) or !timedSorted(e.unlogged)) return refuse(diag, "corrupt: an Ethernet end's frames are out of order", .{});
        for (li.unwritten) |f| if (f.from >= l.ends.len) return refuse(diag, "corrupt: a frame from an end the link does not have", .{});
    }
    for (img.can, set.can_links) |li, l| {
        if (li.ends.len != l.ends.len) return refuse(diag, "corrupt: a CAN link of {d} end(s), the set's has {d}", .{ li.ends.len, l.ends.len });
        for (li.pending) |o| if (o.from >= l.ends.len) return refuse(diag, "corrupt: a CAN frame offered by an end the bus does not have", .{});
        for (li.ends) |e| {
            if (!timedSorted(e.timed) or !timedSorted(e.unlogged)) return refuse(diag, "corrupt: a CAN end's frames are out of order", .{});
            for (e.timed) |t| if (t.data.len != candev.FRAME_LEN) return refuse(diag, "corrupt: a CAN frame of {d} bytes", .{t.data.len});
            for (e.unlogged) |t| if (t.data.len != candev.FRAME_LEN) return refuse(diag, "corrupt: a CAN frame of {d} bytes", .{t.data.len});
        }
    }
    if (img.logs) |lg| {
        if (lg.uart.len != set.ends.len or lg.eth.len != set.eth_ends.len or lg.can.len != set.can_ends.len or
            lg.eth_pcap.len != set.eth_links.len or lg.can_pcap.len != set.can_links.len)
            return refuse(diag, "corrupt: its link logs are not the set's ends'", .{});
    }
}

/// Put the set in the state `img` holds: every member's, and the
/// coordinator's. Checked whole first (`check`): a refusal there (why in
/// `diag`) has changed nothing. One past it -- a device that will not take
/// its saved state -- leaves the set unusable, and says so. The slice is
/// the caller's to choose (`img.quantum_ns` is the saved run's); set time
/// becomes the snapshot's.
pub fn restore(gpa: Allocator, set: *Set, img: *const Image, diag: *Diagnostic) Error!void {
    const snaps = try gpa.alloc(?Session.Snapshot, set.members.len);
    defer gpa.free(snaps);
    @memset(snaps, null);
    defer for (snaps) |*x| if (x.*) |*sn| sn.deinit();
    try check(gpa, set, img, snaps, diag);

    for (img.members, set.members, snaps) |mi, *m, *slot| {
        if (m.peer) |p| {
            p.restore(mi.state) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.RestoreRefused => return refuse(diag, "member \"{s}\": {s}; the set is part restored and cannot run", .{ m.name, p.failure.message() orelse "the script did not take its saved state" }),
            };
            m.stop = null;
            m.stop_ns = 0;
            continue;
        }
        const s = m.s.?;
        s.apply(&slot.*.?, false) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Refused => return refuse(diag, "member \"{s}\": {s}; the set is part restored and cannot run", .{ m.name, s.snap_diag.message() }),
        };
        s.holdTraces(mi.held);
        m.stop = mi.stop;
        m.stop_ns = mi.stop_ns;
    }
    // The coordinator's, last: a device restoring itself may have spoken
    // to its link (a controller's mode), which is not the saved state.
    for (img.uart, set.links) |u, l| {
        l.free_at = u.free_at;
        l.sent = u.sent;
        for (&l.wire) |*w| w.clearRetainingCapacity();
        for (u.ends, l.ends) |ei, e| {
            e.rx_data.clearRetainingCapacity();
            try e.rx_data.appendSlice(gpa, ei.rx_data);
            e.rx.data = e.rx_data.items;
            e.rx.pos = @intCast(ei.pos);
            e.rx.exhausted = ei.exhausted;
            e.timeline.arrivals.clearRetainingCapacity();
            try e.timeline.arrivals.appendSlice(e.timeline.gpa, ei.arrivals);
            e.timeline.q_at = ei.q_at;
            e.timeline.q_ord = ei.q_ord;
            e.timeline.high = ei.high;
        }
    }
    for (img.eth, set.eth_links) |li, l| {
        const lg = l.gpa;
        for (l.wire.items) |f| lg.free(f.data);
        l.wire.clearRetainingCapacity();
        for (l.unwritten.items) |f| lg.free(f.data);
        l.unwritten.clearRetainingCapacity();
        for (li.unwritten) |f| {
            const data = try lg.dupe(u8, f.data);
            errdefer lg.free(data);
            try l.unwritten.append(lg, .{ .leave = f.leave, .at = f.at, .from = f.from, .seq = f.seq, .data = data });
        }
        for (li.ends, l.ends) |ei, e| {
            e.free_at = ei.free_at;
            e.frames = ei.frames;
            e.bytes = ei.bytes;
            e.last_key = ei.last_key;
            if (e.port) |p| {
                for (p.timed.items) |t| p.gpa.free(t.data);
                p.timed.clearRetainingCapacity();
                for (ei.timed) |t| try p.arrive(t);
            }
            for (e.unlogged.items) |u| lg.free(u.data);
            e.unlogged.clearRetainingCapacity();
            for (ei.unlogged) |t| {
                const copy = try lg.dupe(u8, t.data);
                errdefer lg.free(copy);
                try e.unlogged.append(lg, .{ .t = .{ .at = t.at, .ns = t.ns, .ord = t.ord, .data = copy }, .data = copy });
            }
        }
    }
    for (img.can, set.can_links) |li, l| {
        const lg = l.gpa;
        l.bus_free = li.bus_free;
        l.rounds = li.rounds;
        l.pending.clearRetainingCapacity();
        for (li.pending) |o| try l.pending.append(lg, .{ .ready = o.ready, .from = o.from, .seq = o.seq, .key = o.key, .frame = o.frame, .gone = o.gone });
        for (li.ends, l.ends) |ei, e| {
            e.mode = ei.mode;
            e.offers = ei.offers;
            e.frames = ei.frames;
            e.bytes = ei.bytes;
            e.changes.clearRetainingCapacity();
            for (ei.changes) |ch| try e.changes.append(lg, .{ .t = ch.t, .mode = ch.mode });
            if (e.port) |p| {
                p.mode = ei.port_mode;
                for (p.timed.items) |t| p.gpa.free(t.data);
                p.timed.clearRetainingCapacity();
                for (ei.timed) |t| try p.arrive(t);
            }
            for (e.flog.unlogged.items) |u| lg.free(u.data);
            e.flog.unlogged.clearRetainingCapacity();
            e.flog.last_key = ei.last_key;
            for (ei.unlogged) |t| {
                const copy = try lg.dupe(u8, t.data);
                errdefer lg.free(copy);
                try e.flog.unlogged.append(lg, .{ .t = .{ .at = t.at, .ns = t.ns, .ord = t.ord, .data = copy }, .data = copy });
            }
        }
    }
    set.now_ns = img.now_ns;
}

// -- tests -----------------------------------------------------------------------

const testing = std.testing;

/// A set of links only (no members): what the links' tests have.
fn bareSet(gpa: Allocator, file: *const linkset.LinkFile) Set {
    return .{ .gpa = gpa, .file = file, .members = &.{}, .links = &.{}, .ends = &.{}, .quantum_ns = 1_000 };
}

test "Tee keeps what goes through it" {
    const gpa = testing.allocator;
    var inner: Io.Writer.Allocating = .init(gpa);
    defer inner.deinit();
    var t = Tee.init(gpa, &inner.writer);
    defer t.deinit();
    try t.interface.writeAll("abc");
    try t.interface.print("{d}-{s}", .{ 12, "xyz" });
    try t.interface.splatByteAll('.', 3);
    try testing.expectEqualStrings("abc12-xyz...", t.kept.items);
    try testing.expectEqualStrings("abc12-xyz...", inner.written());
}

test "LBLINK: a file that is not one, of another version, cut short or with a section it does not know is refused, saying why" {
    const gpa = testing.allocator;
    var lf: linkset.LinkFile = .{ .arena = undefined };
    var set = bareSet(gpa, &lf);
    var d: Diagnostic = .{};
    const good = try save(gpa, &set, .{}, &d);
    defer gpa.free(good);
    var img = try Image.read(gpa, good, &d);
    try testing.expectEqual(@as(u64, 1_000), img.quantum_ns);
    try testing.expectEqualSlices(u8, &describe(&lf), &img.desc);
    img.deinit();

    try testing.expectError(error.Refused, Image.read(gpa, "LBINPUT\x00xxxxxxxxxxxx", &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "LBLINK") != null);
    try testing.expectError(error.Refused, Image.read(gpa, "LBSNAP\x00\x00\x02\x00\x00\x00", &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "emu --restore") != null);
    const other = try gpa.dupe(u8, good);
    defer gpa.free(other);
    other[8] = 9;
    try testing.expectError(error.Refused, Image.read(gpa, other, &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "version 9") != null);
    // Cut anywhere: never a short file taken for a whole one.
    for (0..good.len) |n| try testing.expectError(error.Refused, Image.read(gpa, good[0..n], &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "checksum") != null);
    // Any one bit changed, anywhere after the version: the checksum.
    const flip = try gpa.dupe(u8, good);
    defer gpa.free(flip);
    for (12..good.len) |n| {
        flip[n] ^= @as(u8, 1) << @intCast(n % 8);
        try testing.expectError(error.Refused, Image.read(gpa, flip, &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), "checksum") != null);
        flip[n] = good[n];
    }
    // What the checksum cannot tell: a file some other writer summed. A
    // section cut short inside, and one this ladybug does not know.
    const body = good[0 .. good.len - sum_len];
    for (12..body.len) |n| {
        const cut = try sealed(gpa, &.{body[0..n]});
        defer gpa.free(cut);
        try testing.expectError(error.Refused, Image.read(gpa, cut, &d));
    }
    try testing.expect(std.mem.indexOf(u8, d.message(), "truncated") != null);
    const more = try sealed(gpa, &.{ body, "WHAT", &std.mem.toBytes(@as(u64, 0)) });
    defer gpa.free(more);
    try testing.expectError(error.Refused, Image.read(gpa, more, &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "does not know") != null);
}

/// `parts` in a row with the checksum a writer would put after them.
fn sealed(gpa: Allocator, parts: []const []const u8) ![]u8 {
    const body = try std.mem.concat(gpa, u8, parts);
    defer gpa.free(body);
    return std.mem.concat(gpa, u8, &.{ body, &snapfile.sha256(body) });
}

/// A MEMB section of a machine with `stop` (already encoded) and `held`
/// trace lines claimed, for a file a writer never made.
fn membSection(gpa: Allocator, stop: []const u8, held: u64) ![]u8 {
    var w: W = .{ .gpa = gpa };
    errdefer w.b.deinit(gpa);
    const at = try w.begin("MEMB");
    try w.bytes("a");
    try w.int(u8, 0);
    try w.b.appendSlice(gpa, stop);
    try w.int(u64, 0);
    try w.bytes("");
    try w.int(u64, 0);
    try w.int(u64, held);
    w.end(at);
    return w.b.toOwnedSlice(gpa);
}

test "LBLINK: a stop no ladybug writes, a pointer in one, a count past its section and a mode there is not are refused, not believed" {
    const gpa = testing.allocator;
    var lf: linkset.LinkFile = .{ .arena = undefined };
    var set = bareSet(gpa, &lf);
    var d: Diagnostic = .{};
    const good = try save(gpa, &set, .{}, &d);
    defer gpa.free(good);
    // The header says one member (the count is after the description).
    const head = try gpa.dupe(u8, good[0 .. good.len - sum_len]);
    defer gpa.free(head);
    std.mem.writeInt(u32, head[head.len - 16 ..][0..4], 1, .little);

    // A stop round trip, every tag: what is written is what is read.
    inline for (.{
        Stop{ .halt = 0x1234 },
        Stop{ .mem_fault = .{ .pc = 1, .addr = 2, .kind = .write, .err = error.Unmapped } },
        Stop{ .security_fault = .{ .pc = 3, .sfsr = 4, .addr = null } },
        Stop{ .security_fault = .{ .pc = 3, .sfsr = 4, .addr = 5 } },
        Stop{ .bkpt = .{ .pc = 6, .imm = 0xab } },
        Stop.max_insns,
    }) |st| {
        var w: W = .{ .gpa = gpa };
        defer w.b.deinit(gpa);
        try w.value(?Stop, st);
        var r: R = .{ .b = w.b.items };
        var back: ?Stop = null;
        try r.value(?Stop, &back);
        try testing.expectEqual(@as(?Stop, st), back);
        try testing.expectEqual(w.b.items.len, r.at);
    }

    const Case = struct { stop: []const u8, held: u64, want: []const u8 };
    const ff = [_]u8{0xff} ** 9;
    var plugin: [9]u8 = undefined;
    plugin[0] = 1;
    std.mem.writeInt(u64, plugin[1..9], @intFromEnum(std.meta.Tag(Stop).plugin_error), .little);
    for ([_]Case{
        // A tag there is not; a flag that is neither 0 nor 1.
        .{ .stop = &ff, .held = 0, .want = "no ladybug writes" },
        .{ .stop = &.{ 1, 0xff, 0xff, 0, 0, 0, 0, 0, 0 }, .held = 0, .want = "no ladybug writes" },
        // A plugin error's text would be a pointer out of the file.
        .{ .stop = &plugin, .held = 0, .want = "no ladybug writes" },
        // 2^32 - 1 and 2^64 - 1 trace lines in a section of a few bytes.
        .{ .stop = &.{0}, .held = 0xffff_ffff, .want = "truncated" },
        .{ .stop = &.{0}, .held = std.math.maxInt(u64), .want = "truncated" },
    }) |c| {
        const memb = try membSection(gpa, c.stop, c.held);
        defer gpa.free(memb);
        const file = try sealed(gpa, &.{ head, memb });
        defer gpa.free(file);
        // No allocation follows the count: the testing allocator would
        // fail the test on 2^32 optionals (and leak-check the rest).
        try testing.expectError(error.Refused, Image.read(gpa, file, &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), c.want) != null);
    }
    // Ends and log lists by the billion.
    for ([_][]const u8{ "ETH ", "LOGS" }) |tag| {
        var w: W = .{ .gpa = gpa };
        defer w.b.deinit(gpa);
        const at = try w.begin(tag[0..4]);
        try w.int(u64, 0xffff_ffff);
        w.end(at);
        const file = try sealed(gpa, &.{ good[0 .. good.len - sum_len], w.b.items });
        defer gpa.free(file);
        try testing.expectError(error.Refused, Image.read(gpa, file, &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), "truncated") != null);
    }
    var r: R = .{ .b = &.{3} };
    try testing.expectError(error.Corrupt, r.mode());
}

test "LBLINK: a set saved in a sleep and restored into a fresh one runs on as the set that was not cut; another link file is refused untouched" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var d: Diagnostic = .{};
    // 1 MHz: a tick is 1 us, the slice (no links: 1 ms) SysTick's period.
    var lf = try linkset.LinkFile.parse(gpa, "{\"link\": 1, \"members\": {\"a\": {\"machine\": \"m\", \"image\": \"i\", \"hz\": 1000000}}}", "", &d);
    defer lf.deinit();
    var lf2 = try linkset.LinkFile.parse(gpa, "{\"link\": 1, \"members\": {\"a\": {\"machine\": \"m\", \"image\": \"i\", \"hz\": 2000000}}}", "", &d);
    defer lf2.deinit();
    const end: u64 = 25_437_000;
    const cut: u64 = 7_300_500;

    const whole = try linkset.sleeperSession(gpa, &tmp);
    defer whole.destroy();
    const set_w = try Set.init(gpa, &lf, &.{whole}, .{}, &d);
    defer set_w.deinit();
    try testing.expectEqual(Set.Ended.max_time, try set_w.run(end));

    const first = try linkset.sleeperSession(gpa, &tmp);
    defer first.destroy();
    const set_a = try Set.init(gpa, &lf, &.{first}, .{}, &d);
    defer set_a.deinit();
    _ = try set_a.run(cut);
    const bytes = try save(gpa, set_a, .{ .consoles = &.{.{ .bytes = "so far" }} }, &d);
    defer gpa.free(bytes);
    var img = try Image.read(gpa, bytes, &d);
    defer img.deinit();
    try testing.expectEqual(cut, img.now_ns);
    try testing.expectEqualStrings("so far", img.members[0].console);

    const second = try linkset.sleeperSession(gpa, &tmp);
    defer second.destroy();
    // Under a link file whose member runs at another speed: refused, and
    // the set is as it was.
    const set_x = try Set.init(gpa, &lf2, &.{second}, .{}, &d);
    try testing.expectError(error.Refused, restore(gpa, set_x, &img, &d));
    try testing.expect(std.mem.indexOf(u8, d.message(), "link file differs") != null);
    try testing.expectEqual(@as(u64, 0), set_x.now_ns);
    try testing.expectEqual(@as(u64, 0), second.machineClock());
    set_x.deinit();

    // A slice or a stop's boundary no run could have left: refused too.
    {
        const set_y = try Set.init(gpa, &lf, &.{second}, .{}, &d);
        defer set_y.deinit();
        const q = img.quantum_ns;
        img.quantum_ns = 0;
        try testing.expectError(error.Refused, restore(gpa, set_y, &img, &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), "slice") != null);
        img.quantum_ns = q;
        img.members[0].stop_ns = 5;
        try testing.expectError(error.Refused, restore(gpa, set_y, &img, &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), "stopped at") != null);
        img.members[0].stop_ns = 0;
        try testing.expectEqual(@as(u64, 0), set_y.now_ns);
    }

    const set_b = try Set.init(gpa, &lf, &.{second}, .{}, &d);
    defer set_b.deinit();
    try restore(gpa, set_b, &img, &d);
    try testing.expectEqual(cut, set_b.now_ns);
    try testing.expectEqual(first.machineClock(), second.machineClock());
    try testing.expectEqual(Set.Ended.max_time, try set_b.run(end));
    try testing.expectEqual(whole.retired(), second.retired());
    try testing.expectEqual(whole.machineClock(), second.machineClock());
    try testing.expectEqualSlices(u8, whole.stateBytes(), second.stateBytes());
    var a: [4]u8 = undefined;
    var b: [4]u8 = undefined;
    try whole.sys.space.readBytes(0x2000_0000, &a);
    try second.sys.space.readBytes(0x2000_0000, &b);
    try testing.expectEqual(@as(u32, 25), std.mem.readInt(u32, &a, .little));
    try testing.expectEqualSlices(u8, &a, &b);
}

test "LBLINK: an Ethernet hub saved with frames in its queues, one behind a busy line and none logged yet delivers as the hub that was not cut" {
    const gpa = testing.allocator;
    var lf: linkset.LinkFile = .{ .arena = undefined };
    var d: Diagnostic = .{};
    const big = [_]u8{0xaa} ** 1514;
    const Hub = struct {
        h: linkset.TestHub,
        pcap: Io.Writer.Allocating,

        fn init(self: *@This(), a: Allocator) !void {
            try self.h.init(a);
            self.pcap = .init(a);
            self.h.link.pcap = &self.pcap.writer;
        }

        fn deinit(self: *@This(), a: Allocator) void {
            self.h.deinit(a);
            self.pcap.deinit();
        }

        /// To the first boundary: a's long frame, and its short one
        /// behind it on the line.
        fn before(self: *@This(), frame: []const u8) !void {
            try self.h.link.depart(&self.h.ends[0], 0, frame); // arrives at 123040
            try self.h.link.depart(&self.h.ends[0], 10, "a-short"); // leaves at 123040
            try self.h.link.deliver(100);
        }

        /// The rest: c's frame, the next boundary, everything written.
        fn after(self: *@This()) !void {
            try self.h.link.depart(&self.h.ends[2], 122_000, "c-short"); // arrives at 128720
            try self.h.link.deliver(122_500);
            self.h.ends[1].flushLog(null);
            self.h.link.flush(null);
        }
    };
    var whole: Hub = undefined;
    try whole.init(gpa);
    defer whole.deinit(gpa);
    try whole.before(&big);
    try whole.after();

    var first: Hub = undefined;
    try first.init(gpa);
    defer first.deinit(gpa);
    try first.before(&big);
    var links = [_]*linkset.EthLink{&first.h.link};
    var set = bareSet(gpa, &lf);
    set.eth_links = &links;
    set.eth_ends = &first.h.end_ptrs;
    set.now_ns = 100;
    const bytes = try save(gpa, &set, .{}, &d);
    defer gpa.free(bytes);
    var img = try Image.read(gpa, bytes, &d);
    defer img.deinit();
    // The big frame at b and c and a-short behind it; a-short not yet in
    // the pcap; neither of b's arrivals in its log.
    try testing.expectEqual(@as(usize, 2), img.eth[0].ends[1].timed.len);
    try testing.expectEqual(@as(usize, 2), img.eth[0].ends[1].unlogged.len);
    try testing.expectEqual(@as(usize, 1), img.eth[0].unwritten.len);

    var second: Hub = undefined;
    try second.init(gpa);
    defer second.deinit(gpa);
    var links2 = [_]*linkset.EthLink{&second.h.link};
    var set2 = bareSet(gpa, &lf);
    set2.eth_links = &links2;
    set2.eth_ends = &second.h.end_ptrs;
    try restore(gpa, &set2, &img, &d);
    try testing.expectEqual(@as(u64, 100), set2.now_ns);
    try second.after();

    try testing.expectEqual(whole.h.ends[0].free_at, second.h.ends[0].free_at);
    try testing.expectEqual(@as(u64, 2), second.h.ends[0].frames);
    var input: emu.space.InputStream = .{};
    const p = second.h.ports[1];
    try testing.expectEqual(@as(usize, 1514), p.recv(3076, &input).?.len);
    try testing.expect(p.recv(3217, &input) == null);
    try testing.expectEqualStrings("c-short", p.recv(3218, &input).?);
    try testing.expectEqualStrings("a-short", p.recv(3244, &input).?);
    const log = try std.mem.concat(gpa, u8, &.{ first.h.log.written(), second.h.log.written() });
    defer gpa.free(log);
    try testing.expectEqualSlices(u8, whole.h.log.written(), log);
    try testing.expectEqual(@as(usize, 3 * (17 + 4) + 1514 + 7 + 7), log.len);
    const pcap = try std.mem.concat(gpa, u8, &.{ first.pcap.written(), second.pcap.written() });
    defer gpa.free(pcap);
    try testing.expectEqualSlices(u8, whole.pcap.written(), pcap);
    try testing.expectEqual(@as(usize, 3 * 16 + 1514 + 7 + 7), pcap.len);
}

test "LBLINK: a CAN bus saved with a frame on it, offers waiting and two taken back resolves the rounds the bus that was not cut resolves" {
    const gpa = testing.allocator;
    var lf: linkset.LinkFile = .{ .arena = undefined };
    var d: Diagnostic = .{};
    const TestBus = linkset.TestBus;
    const Ev = struct { t: u64, end: u2, what: enum { offer, on, off }, id: u32 = 0, n: u8 = 0 };
    const evs = [_]Ev{
        .{ .t = 0, .end = 0, .what = .on },
        .{ .t = 10, .end = 1, .what = .on },
        .{ .t = 20, .end = 2, .what = .on },
        .{ .t = 1_000, .end = 0, .what = .offer, .id = 0x300, .n = 8 },
        .{ .t = 1_200, .end = 1, .what = .offer, .id = 0x100, .n = 2 },
        .{ .t = 1_600, .end = 2, .what = .offer, .id = 0x010, .n = 1 },
        .{ .t = 1_999, .end = 1, .what = .offer, .id = 0x200, .n = 0 },
        .{ .t = 60_000, .end = 1, .what = .off },
        .{ .t = 90_000, .end = 0, .what = .offer, .id = 0x080, .n = 1 },
        .{ .t = 400_000, .end = 1, .what = .on },
        .{ .t = 401_000, .end = 1, .what = .offer, .id = 0x222, .n = 5 },
    };
    const q: u64 = 44_000;
    const end_t: u64 = 2_000_000;
    const feed = struct {
        fn f(b: *TestBus, from: u64, to: u64) !void {
            var bnd = from;
            while (bnd < to) {
                const lo = bnd;
                bnd = @min(to, bnd + q);
                for (evs) |e| {
                    if (e.t < lo or e.t >= bnd) continue;
                    const ce = &b.ends[e.end];
                    const data = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
                    switch (e.what) {
                        .offer => try b.link.offer(ce, e.t, &TestBus.frame(e.id, data[0..e.n])),
                        .on => try ce.setMode(e.t, .on),
                        .off => try ce.setMode(e.t, .off),
                    }
                }
                try b.link.deliver(bnd);
            }
        }
    }.f;
    var whole: TestBus = undefined;
    try whole.init(gpa);
    defer whole.deinit(gpa);
    try feed(&whole, 0, end_t);
    for (&whole.ends) |*e| e.flog.flush(gpa, null);

    // Cut at 88 us: 0x010 is on the bus (2000 to 112000) and already in
    // the others' queues, 0x300 waits, b's two were taken back at 60 us.
    const cut: u64 = 2 * q;
    var a: TestBus = undefined;
    try a.init(gpa);
    defer a.deinit(gpa);
    try feed(&a, 0, cut);
    var links = [_]*linkset.CanLink{&a.link};
    var set = bareSet(gpa, &lf);
    set.can_links = &links;
    set.can_ends = &a.end_ptrs;
    set.now_ns = cut;
    const bytes = try save(gpa, &set, .{}, &d);
    defer gpa.free(bytes);
    var img = try Image.read(gpa, bytes, &d);
    defer img.deinit();
    try testing.expect(img.can[0].pending.len >= 1);
    try testing.expectEqual(@as(u64, 1), img.can[0].rounds);
    try testing.expect(img.can[0].ends[0].timed.len >= 1 and img.can[0].ends[0].unlogged.len >= 1);
    try testing.expectEqual(candev.Mode.off, img.can[0].ends[1].mode);

    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    var links2 = [_]*linkset.CanLink{&b.link};
    var set2 = bareSet(gpa, &lf);
    set2.can_links = &links2;
    set2.can_ends = &b.end_ptrs;
    try restore(gpa, &set2, &img, &d);
    try feed(&b, cut, end_t);
    for (&b.ends) |*e| e.flog.flush(gpa, null);
    for (0..3) |i| {
        const joined = try std.mem.concat(gpa, u8, &.{ a.logs[i].written(), b.logs[i].written() });
        defer gpa.free(joined);
        try testing.expectEqualSlices(u8, whole.logs[i].written(), joined);
        try testing.expect(whole.logs[i].written().len > 0);
        // What the ports hold (nothing was received in either run).
        var x: [16][3]u64 = undefined;
        var y: [16][3]u64 = undefined;
        const n = whole.got(i, &x);
        try testing.expectEqual(n, b.got(i, &y));
        try testing.expectEqualSlices([3]u64, x[0..n], y[0..n]);
        try testing.expectEqual(whole.ends[i].frames, b.ends[i].frames);
        try testing.expectEqual(whole.ends[i].offers, b.ends[i].offers);
    }
    // The pcap: the cut bus's, then the restored one's records (after its
    // own 24-byte header).
    const pc = try std.mem.concat(gpa, u8, &.{ a.pcap.written(), b.pcap.written()[24..] });
    defer gpa.free(pc);
    try testing.expectEqualSlices(u8, whole.pcap.written(), pc);
    try testing.expectEqual(whole.link.bus_free, b.link.bus_free);
    try testing.expectEqual(whole.link.rounds, b.link.rounds);
}
