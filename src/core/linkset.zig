//! A linked set of machines (PLAN.md M33 FT-12): several machines in one
//! process, each an unchanged `Session`, on one clock, joined by links.
//!
//! **One clock.** Set time is in ns. A member's time is its machine clock
//! (instructions plus the time skipped asleep, every core's with several)
//! times its timebase's `tick_ns`, or without a timebase its clock at the
//! link file's `hz` for it (floored). The set runs in slices of Q ns: each
//! member in link-file order runs until its time reaches the slice's end
//! (`Session.runUntil`, a cut the guest cannot see), then the links carry
//! what was sent. Every link has a latency L -- a UART's character time
//! plus a delay -- and Q <= the least L, so nothing sent in a slice arrives
//! before the next boundary: no member sees another's present, and the
//! order members run in cannot change anything.
//!
//! **A UART link** joins two UARTs named in the link file (`member:device`).
//! What the device writes to its console (`dev:console_write`) goes on the
//! wire instead: each byte leaves when the line is free, no sooner than the
//! sender's time, and arrives a character time (10 bits at the baud) plus the
//! delay later. What arrives is the device's console input
//! (`dev:console_read`/`console_pending`): at each boundary the bytes on the
//! wire are put into the receiving end's timeline (input_log.zig) at the
//! receiver's clock for their arrival, so the device sees each byte from
//! its time on, whatever the slice -- a UART whose `rx` is "console" (uart.lua)
//! receives; no model changes.
//!
//! **Replayable.** Each member is deterministic given its arrivals, and the
//! arrivals follow from the senders' runs. The set writes, per end, a link
//! log -- an input log (`LBINPUT`, the member's machine and image) of the
//! arrivals at the keys they were put in at -- and a member replays alone
//! against it (`ladybug link FILE --replay-member M --link-log DIR`).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const emu = @import("../emu.zig");
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const input_log = emu.input_log;
const InputStream = emu.space.InputStream;
const Instance = emu.device.Instance;

/// The ns a slice takes when no link sets it (`"quantum": "auto"` with no
/// links).
pub const default_quantum_ns: u64 = 1_000_000;

/// Why a link file or a set was refused, as one line for the user.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn message(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        var w = Io.Writer.fixed(&self.buf);
        w.print(fmt, args) catch {};
        self.len = w.buffered().len;
    }
};

pub const Error = error{ BadLinkFile, BadSet } || Allocator.Error;

// -- the link file ---------------------------------------------------------------

/// A link file (docs/link.md): `{"link": 1, "quantum": "auto" | NS,
/// "members": {NAME: {"machine": M, "image": I, "hz": N}, ...}, "links":
/// [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200,
/// "delay_ns": 0}], "stop": "any" | "all" | NAME}`. Paths are relative to
/// the file's directory. Members keep the file's order: the order they run
/// in each slice, which changes nothing but the order of the work.
pub const LinkFile = struct {
    arena: std.heap.ArenaAllocator,
    /// Null: "auto", the least latency of the links.
    quantum_ns: ?u64 = null,
    members: []MemberSpec = &.{},
    links: []Link = &.{},
    stop: StopRule = .any,

    pub const MemberSpec = struct {
        name: []const u8,
        machine: []const u8,
        image: []const u8,
        hz: ?u64 = null,
    };

    pub const Kind = enum { uart };

    pub const EndSpec = struct { member: usize, device: []const u8 };

    pub const Link = struct {
        kind: Kind,
        ends: [2]EndSpec,
        baud: u32 = 115200,
        delay_ns: u64 = 0,

        /// The time a character takes on the wire: a start bit, eight data
        /// bits and a stop bit at the baud (floored to the ns).
        pub fn charNs(self: Link) u64 {
            return 10 * std.time.ns_per_s / @as(u64, self.baud);
        }

        /// The least time from a byte's sending to its arrival.
        pub fn latencyNs(self: Link) u64 {
            return self.charNs() + self.delay_ns;
        }
    };

    pub const StopRule = union(enum) {
        /// At the boundary after any member stops.
        any,
        /// At the boundary after the last running member stops.
        all,
        /// At the boundary after this member stops.
        member: usize,
    };

    pub fn deinit(self: *LinkFile) void {
        self.arena.deinit();
    }

    /// The slice length: the file's, or the least latency of the links.
    pub fn quantum(self: *const LinkFile) u64 {
        if (self.quantum_ns) |q| return q;
        var q: ?u64 = null;
        for (self.links) |l| q = if (q) |x| @min(x, l.latencyNs()) else l.latencyNs();
        return q orelse default_quantum_ns;
    }

    /// A slice no longer than every link's latency, or why not.
    pub fn checkQuantum(self: *const LinkFile, q: u64, diag: *Diagnostic) Error!void {
        if (q == 0) {
            diag.set("the quantum is 0 ns", .{});
            return error.BadLinkFile;
        }
        for (self.links, 0..) |l, i| if (q > l.latencyNs()) {
            diag.set("the quantum ({d} ns) is longer than link {d}'s latency ({d} ns): a byte could arrive before the boundary it was sent in ends", .{ q, i, l.latencyNs() });
            return error.BadLinkFile;
        };
    }

    pub fn memberIndex(self: *const LinkFile, name: []const u8) ?usize {
        for (self.members, 0..) |m, i| if (std.mem.eql(u8, m.name, name)) return i;
        return null;
    }

    /// Parse `text`; relative paths are joined to `dir`.
    pub fn parse(gpa: Allocator, text: []const u8, dir: []const u8, diag: *Diagnostic) Error!LinkFile {
        var lf: LinkFile = .{ .arena = std.heap.ArenaAllocator.init(gpa) };
        errdefer lf.arena.deinit();
        const a = lf.arena.allocator();
        const root = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.DuplicateField => {
                diag.set("a key is given twice in one object (a member named twice?)", .{});
                return error.BadLinkFile;
            },
            else => {
                diag.set("not JSON ({t})", .{e});
                return error.BadLinkFile;
            },
        };
        const obj = switch (root) {
            .object => |o| o,
            else => return bad(diag, "the file is not a JSON object", .{}),
        };
        const ver = obj.get("link") orelse return bad(diag, "no \"link\": 1 (the format's version)", .{});
        if (ver != .integer or ver.integer != 1) return bad(diag, "\"link\" must be 1, the format this ladybug reads", .{});
        var it = obj.iterator();
        while (it.next()) |kv| {
            const known = [_][]const u8{ "link", "quantum", "members", "links", "stop", "description" };
            for (known) |k| {
                if (std.mem.eql(u8, k, kv.key_ptr.*)) break;
            } else return bad(diag, "unknown key \"{s}\"", .{kv.key_ptr.*});
        }
        if (obj.get("quantum")) |q| switch (q) {
            .string => |s| if (!std.mem.eql(u8, s, "auto")) return bad(diag, "\"quantum\" is \"auto\" or a number of ns", .{}),
            .integer => |n| lf.quantum_ns = std.math.cast(u64, n) orelse return bad(diag, "\"quantum\" is negative", .{}),
            else => return bad(diag, "\"quantum\" is \"auto\" or a number of ns", .{}),
        };

        const mobj = switch (obj.get("members") orelse return bad(diag, "no \"members\"", .{})) {
            .object => |o| o,
            else => return bad(diag, "\"members\" is an object of name: member", .{}),
        };
        if (mobj.count() == 0) return bad(diag, "no members", .{});
        const members = try a.alloc(MemberSpec, mobj.count());
        var mit = mobj.iterator();
        var i: usize = 0;
        while (mit.next()) |kv| : (i += 1) {
            const name = kv.key_ptr.*;
            if (name.len == 0 or std.mem.indexOfScalar(u8, name, ':') != null or std.mem.indexOfScalar(u8, name, '/') != null)
                return bad(diag, "member name \"{s}\" is empty or holds ':' or '/'", .{name});
            const mo = switch (kv.value_ptr.*) {
                .object => |o| o,
                else => return bad(diag, "member \"{s}\" is not an object", .{name}),
            };
            var mk = mo.iterator();
            while (mk.next()) |e| {
                const known = [_][]const u8{ "machine", "image", "hz", "script" };
                for (known) |k| {
                    if (std.mem.eql(u8, k, e.key_ptr.*)) break;
                } else return bad(diag, "member \"{s}\": unknown key \"{s}\"", .{ name, e.key_ptr.* });
            }
            if (mo.get("script") != null) return bad(diag, "member \"{s}\": a scripted peer is not built yet (PLAN.md M33 FT-12, stage 2)", .{name});
            const machine = try str(mo, "machine", name, diag);
            const image = try str(mo, "image", name, diag);
            var hz: ?u64 = null;
            if (mo.get("hz")) |h| {
                if (h != .integer or h.integer <= 0) return bad(diag, "member \"{s}\": \"hz\" is a positive number", .{name});
                hz = @intCast(h.integer);
            }
            members[i] = .{ .name = name, .machine = try join(a, dir, machine), .image = try join(a, dir, image), .hz = hz };
        }
        lf.members = members;

        if (obj.get("links")) |lv| {
            const arr = switch (lv) {
                .array => |x| x.items,
                else => return bad(diag, "\"links\" is an array", .{}),
            };
            const links = try a.alloc(Link, arr.len);
            for (arr, 0..) |item, li| {
                const lo = switch (item) {
                    .object => |o| o,
                    else => return bad(diag, "link {d} is not an object", .{li}),
                };
                var lk = lo.iterator();
                while (lk.next()) |e| {
                    const known = [_][]const u8{ "kind", "ends", "baud", "delay_ns" };
                    for (known) |k| {
                        if (std.mem.eql(u8, k, e.key_ptr.*)) break;
                    } else return bad(diag, "link {d}: unknown key \"{s}\"", .{ li, e.key_ptr.* });
                }
                const kind_s = switch (lo.get("kind") orelse return bad(diag, "link {d}: no \"kind\"", .{li})) {
                    .string => |s| s,
                    else => return bad(diag, "link {d}: \"kind\" is a string", .{li}),
                };
                const kind = std.meta.stringToEnum(Kind, kind_s) orelse
                    return bad(diag, "link {d}: kind \"{s}\" is not one this ladybug has (uart)", .{ li, kind_s });
                const ends_v = switch (lo.get("ends") orelse return bad(diag, "link {d}: no \"ends\"", .{li})) {
                    .array => |x| x.items,
                    else => return bad(diag, "link {d}: \"ends\" is an array", .{li}),
                };
                if (ends_v.len != 2) return bad(diag, "link {d}: a UART link has two ends", .{li});
                var ends: [2]EndSpec = undefined;
                for (ends_v, 0..) |ev, k| {
                    const s = switch (ev) {
                        .string => |x| x,
                        else => return bad(diag, "link {d}: an end is \"member:device\"", .{li}),
                    };
                    const colon = std.mem.indexOfScalar(u8, s, ':') orelse return bad(diag, "link {d}: end \"{s}\" is not \"member:device\"", .{ li, s });
                    const m = lf.memberIndex(s[0..colon]) orelse return bad(diag, "link {d}: no member \"{s}\"", .{ li, s[0..colon] });
                    ends[k] = .{ .member = m, .device = s[colon + 1 ..] };
                }
                if (ends[0].member == ends[1].member and std.mem.eql(u8, ends[0].device, ends[1].device))
                    return bad(diag, "link {d}: both ends are {s}:{s} -- a link joins a device to another, not to itself", .{ li, lf.members[ends[0].member].name, ends[0].device });
                var l: Link = .{ .kind = kind, .ends = ends };
                if (lo.get("baud")) |b| {
                    if (b != .integer or b.integer <= 0 or b.integer > 100_000_000) return bad(diag, "link {d}: \"baud\" is a positive number", .{li});
                    l.baud = @intCast(b.integer);
                }
                if (lo.get("delay_ns")) |d| {
                    if (d != .integer or d.integer < 0) return bad(diag, "link {d}: \"delay_ns\" is a number of ns", .{li});
                    l.delay_ns = @intCast(d.integer);
                }
                links[li] = l;
            }
            // An end is on one link only.
            try checkEnds(links, lf.members, diag);
            lf.links = links;
        }

        if (obj.get("stop")) |sv| {
            const s = switch (sv) {
                .string => |x| x,
                else => return bad(diag, "\"stop\" is \"any\", \"all\" or a member's name", .{}),
            };
            lf.stop = if (std.mem.eql(u8, s, "any")) .any else if (std.mem.eql(u8, s, "all")) .all else .{
                .member = lf.memberIndex(s) orelse return bad(diag, "\"stop\": no member \"{s}\"", .{s}),
            };
        }
        if (lf.quantum_ns) |q| try lf.checkQuantum(q, diag);
        return lf;
    }

    fn checkEnds(links: []const Link, members: []const MemberSpec, diag: *Diagnostic) Error!void {
        for (links, 0..) |l, li| for (l.ends, 0..) |e, ki| {
            for (links[0 .. li + 1], 0..) |l2, lj| for (l2.ends, 0..) |e2, kj| {
                if (lj == li and kj >= ki) break;
                if (e.member == e2.member and std.mem.eql(u8, e.device, e2.device))
                    return bad(diag, "{s}:{s} is the end of more than one link", .{ members[e.member].name, e.device });
            };
        };
    }

    fn str(o: std.json.ObjectMap, key: []const u8, name: []const u8, diag: *Diagnostic) Error![]const u8 {
        const v = o.get(key) orelse return bad(diag, "member \"{s}\": no \"{s}\"", .{ name, key });
        return switch (v) {
            .string => |s| s,
            else => bad(diag, "member \"{s}\": \"{s}\" is a path", .{ name, key }),
        };
    }

    fn join(a: Allocator, dir: []const u8, path: []const u8) Allocator.Error![]const u8 {
        if (std.fs.path.isAbsolute(path) or dir.len == 0) return a.dupe(u8, path);
        return std.fs.path.join(a, &.{ dir, path });
    }

    fn bad(diag: *Diagnostic, comptime fmt: []const u8, args: anytype) Error {
        diag.set(fmt, args);
        return error.BadLinkFile;
    }
};

// -- time ------------------------------------------------------------------------

/// How a member's machine clock reads as set time.
pub const Clock = union(enum) {
    /// The machine's timebase: ns per tick.
    tick_ns: u64,
    /// No timebase: ticks (instructions) per second, from the link file.
    hz: u64,

    /// The set time at machine clock `c`.
    pub fn ns(self: Clock, c: u64) u64 {
        return switch (self) {
            .tick_ns => |t| c *| t,
            .hz => |h| @intCast(@min(@as(u128, c) * std.time.ns_per_s / h, std.math.maxInt(u64))),
        };
    }

    /// The first machine clock whose set time is `t` or later.
    pub fn ticksFor(self: Clock, t: u64) u64 {
        return switch (self) {
            .tick_ns => |k| std.math.divCeil(u64, t, k) catch unreachable,
            .hz => |h| @intCast(@min(std.math.divCeil(u128, @as(u128, t) * h, std.time.ns_per_s) catch unreachable, std.math.maxInt(u64))),
        };
    }
};

// -- the set ---------------------------------------------------------------------

pub const Member = struct {
    name: []const u8,
    /// Null for a member not built (another's replay alone).
    s: ?*Session,
    clock: Clock,
    /// What stopped it, and the set time of the boundary it stopped at.
    stop: ?Stop = null,
    stop_ns: u64 = 0,
};

/// A byte on the wire: when it arrives, in set time.
const InFlight = struct { at: u64, byte: u8 };

/// One end of a UART link: the device's console output goes to the wire,
/// its console input comes from it. On the heap: the device holds pointers
/// to `tx` and `rx`.
pub const End = struct {
    link: *UartLink,
    side: u1,
    member: *Member,
    device: []const u8,
    inst: ?*Instance = null,
    tx: Io.Writer,
    rx: InputStream = .{},
    rx_data: std.ArrayList(u8) = .empty,
    timeline: input_log.Timeline,
    /// The link log being written, if any.
    log: ?*Io.Writer = null,
    log_failed: bool = false,
    /// The link log this end replays (the member alone), owned.
    replay: ?input_log.Log = null,

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *End = @alignCast(@fieldParentPtr("tx", w));
        try self.send(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try self.send(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try self.send(last);
            n += last.len;
        }
        return n;
    }

    /// Bytes the device wrote, at the time of the instruction writing them:
    /// the member's clock to the instruction (`Session.accessClock`), not
    /// the block's start a device reads (`icount`) -- a block a slice's
    /// boundary cut began in the slice before, and a byte stamped with it
    /// could arrive before the boundary it is put in at (docs/link.md).
    fn send(self: *End, bytes: []const u8) Io.Writer.Error!void {
        if (bytes.len == 0) return;
        if (self.inst == null) return;
        const s = self.member.s orelse return;
        const t = self.member.clock.ns(s.accessClock());
        self.link.depart(self.side, t, bytes) catch return error.WriteFailed;
    }
};

/// A UART link: two ends, a wire each way.
pub const UartLink = struct {
    spec: LinkFile.Link,
    ends: [2]*End,
    /// Per direction (0: ends[0] to ends[1]): the bytes on the wire, when
    /// the line is next free, and the bytes sent.
    wire: [2]std.ArrayList(InFlight) = .{ .empty, .empty },
    free_at: [2]u64 = .{ 0, 0 },
    sent: [2]u64 = .{ 0, 0 },
    gpa: Allocator,

    fn depart(self: *UartLink, side: u1, t: u64, bytes: []const u8) Allocator.Error!void {
        const ch = self.spec.charNs();
        try self.wire[side].ensureUnusedCapacity(self.gpa, bytes.len);
        for (bytes) |b| {
            const leave = @max(t, self.free_at[side]);
            self.free_at[side] = leave + ch;
            self.wire[side].appendAssumeCapacity(.{ .at = leave + ch + self.spec.delay_ns, .byte = b });
        }
        self.sent[side] += bytes.len;
    }

    /// At a boundary: what is on the wire goes into the receiving ends'
    /// timelines, each byte at the receiver's clock for its arrival (bytes
    /// arriving at one clock together), and into their link logs.
    fn deliver(self: *UartLink, scratch: *std.ArrayList(u8)) Allocator.Error!void {
        for (0..2) |side| {
            const to = self.ends[1 - side];
            const items = self.wire[side].items;
            defer self.wire[side].clearRetainingCapacity();
            // A member replayed alone gets its arrivals from its log; a
            // member not built gets nothing.
            if (to.replay != null or to.member.s == null) continue;
            var i: usize = 0;
            while (i < items.len) {
                const at = to.member.clock.ticksFor(items[i].at);
                scratch.clearRetainingCapacity();
                while (i < items.len and to.member.clock.ticksFor(items[i].at) == at) : (i += 1) {
                    try scratch.append(self.gpa, items[i].byte);
                }
                const key = try to.timeline.arrive(&to.rx, &to.rx_data, at, scratch.items);
                if (to.log) |w| if (!to.log_failed) {
                    input_log.writeRecord(w, 'A', key, scratch.items) catch {
                        to.log_failed = true;
                    };
                };
            }
        }
    }
};

/// Options for `Set.init` beyond the link file.
pub const Options = struct {
    /// Overrides the file's quantum (checked against the links the same).
    quantum_ns: ?u64 = null,
};

pub const Set = struct {
    gpa: Allocator,
    file: *const LinkFile,
    members: []Member,
    links: []*UartLink,
    ends: []*End,
    quantum_ns: u64,
    /// Set time: the last boundary.
    now_ns: u64 = 0,
    scratch: std.ArrayList(u8) = .empty,
    /// A member replayed alone (`replayFrom`): the stop rule is its own
    /// stop, or the set's end its link log recorded (`replay_end`).
    replaying: bool = false,
    replay_end: ?input_log.SetEnd = null,

    /// A set over `sessions` (the file's members, in its order; null for a
    /// member not built). Each end's device must exist on its member;
    /// `threads` members are refused, as is a member with no timebase and
    /// no "hz" (or with both).
    pub fn init(gpa: Allocator, file: *const LinkFile, sessions: []const ?*Session, opts: Options, diag: *Diagnostic) Error!*Set {
        std.debug.assert(sessions.len == file.members.len);
        const q = opts.quantum_ns orelse file.quantum();
        try file.checkQuantum(q, diag);
        const self = try gpa.create(Set);
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .file = file, .members = &.{}, .links = &.{}, .ends = &.{}, .quantum_ns = q };
        self.members = try gpa.alloc(Member, file.members.len);
        errdefer gpa.free(self.members);
        for (file.members, sessions, self.members) |spec, s, *m| {
            var clock: Clock = .{ .hz = spec.hz orelse 1 };
            if (s) |se| {
                if (se.threads != null) {
                    diag.set("member \"{s}\": \"schedule\": \"threads\" is not exact, and a linked set is", .{spec.name});
                    return error.BadSet;
                }
                if (se.desc.timebase) |tb| {
                    if (spec.hz != null) {
                        diag.set("member \"{s}\": its machine has a timebase ({d} ns a tick), which is its time; drop \"hz\"", .{ spec.name, tb.tick_ns });
                        return error.BadSet;
                    }
                    clock = .{ .tick_ns = tb.tick_ns };
                } else if (spec.hz == null) {
                    diag.set("member \"{s}\": its machine has no timebase, so the link file must say how fast it runs (\"hz\": instructions per second)", .{spec.name});
                    return error.BadSet;
                }
            }
            m.* = .{ .name = spec.name, .s = s, .clock = clock };
        }
        var ends: std.ArrayList(*End) = .empty;
        errdefer {
            for (ends.items) |e| e.timeline.deinit();
            for (ends.items) |e| gpa.destroy(e);
            ends.deinit(gpa);
        }
        var links: std.ArrayList(*UartLink) = .empty;
        errdefer {
            for (links.items) |l| gpa.destroy(l);
            links.deinit(gpa);
        }
        for (file.links) |spec| {
            const l = try gpa.create(UartLink);
            links.append(gpa, l) catch |e| {
                gpa.destroy(l);
                return e;
            };
            l.* = .{ .spec = spec, .ends = undefined, .gpa = gpa };
            for (spec.ends, 0..) |es, k| {
                const e = try gpa.create(End);
                ends.append(gpa, e) catch |err| {
                    gpa.destroy(e);
                    return err;
                };
                e.* = .{
                    .link = l,
                    .side = @intCast(k),
                    .member = &self.members[es.member],
                    .device = es.device,
                    .tx = .{ .vtable = &.{ .drain = End.drain }, .buffer = &.{} },
                    .timeline = .{ .gpa = gpa, .replaying = true, .link = true },
                };
                e.rx.timeline = &e.timeline;
                l.ends[k] = e;
                const s = e.member.s orelse continue;
                const p = for (s.sys.peripherals.items) |p| {
                    if (std.mem.eql(u8, p.name, es.device)) break p;
                } else {
                    diag.set("{s}:{s}: member \"{s}\"'s machine has no device \"{s}\"", .{ e.member.name, es.device, e.member.name, es.device });
                    return error.BadSet;
                };
                e.inst = p.instance;
                p.instance.host.console = &e.tx;
                p.instance.host.console_in = &e.rx;
            }
        }
        self.links = try links.toOwnedSlice(gpa);
        self.ends = ends.toOwnedSlice(gpa) catch |e| {
            gpa.free(self.links);
            return e;
        };
        return self;
    }

    pub fn deinit(self: *Set) void {
        const gpa = self.gpa;
        for (self.ends) |e| {
            e.timeline.deinit();
            e.rx_data.deinit(gpa);
            if (e.replay) |*r| r.deinit(gpa);
            gpa.destroy(e);
        }
        for (self.links) |l| {
            for (&l.wire) |*w| w.deinit(gpa);
            gpa.destroy(l);
        }
        gpa.free(self.ends);
        gpa.free(self.links);
        gpa.free(self.members);
        self.scratch.deinit(gpa);
        gpa.destroy(self);
    }

    /// The end `member:device`, if it is one.
    pub fn end(self: *Set, member: usize, device: []const u8) ?*End {
        for (self.ends) |e| if (e.member == &self.members[member] and std.mem.eql(u8, e.device, device)) return e;
        return null;
    }

    /// Write `e`'s arrivals as a link log to `w` (its header now, its
    /// records as they come).
    pub fn logTo(self: *Set, e: *End, w: *Io.Writer) Io.Writer.Error!void {
        _ = self;
        const s = e.member.s.?;
        try input_log.writeHeader(w, s.inputIdentity(), s.retired());
        e.log = w;
    }

    /// Replay `e`'s arrivals from its link log `bytes` (the member alone):
    /// checked against the member's machine and image.
    pub fn replayFrom(self: *Set, e: *End, bytes: []const u8, diag: *Diagnostic) Error!void {
        var d: input_log.Diagnostic = .{};
        var log = input_log.parse(self.gpa, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                diag.set("{s}", .{d.message()});
                return error.BadSet;
            },
        };
        errdefer log.deinit(self.gpa);
        const s = e.member.s.?;
        if (log.check(s.inputIdentity(), &d)) |m| {
            diag.set("{s}", .{m});
            return error.BadSet;
        }
        if (log.set_end) |se| {
            if (self.replay_end) |had| if (!std.meta.eql(had, se)) {
                diag.set("the member's link logs disagree on where the set ended ({d} ns and {d} ns)", .{ had.ns, se.ns });
                return error.BadSet;
            };
            self.replay_end = se;
        }
        self.replaying = true;
        e.replay = log;
        e.timeline.deinit();
        e.timeline = try input_log.Timeline.replay(self.gpa, &e.rx, &e.replay.?);
        e.timeline.link = true;
        // The replay reset the stream: it answers through the timeline.
        e.rx.timeline = &e.timeline;
    }

    /// One slice: every member that has not stopped runs to the slice's end
    /// (`until`, set time), in the file's order; then the links carry what
    /// was sent.
    pub fn step(self: *Set, until: u64) session_mod.RunError!void {
        for (self.members) |*m| {
            if (m.stop != null) continue;
            const s = m.s orelse continue;
            const st = try s.runUntil(m.clock.ticksFor(until));
            if (st != .max_insns) {
                m.stop = st;
                m.stop_ns = until;
            }
        }
        self.now_ns = until;
        for (self.links) |l| try l.deliver(&self.scratch);
    }

    /// Why a set ended; the values are a link log's 'S' record's.
    pub const Ended = enum(u32) { stopped = 0, max_time = 1 };

    /// Slices until the stop rule holds at a boundary, or set time reaches
    /// `max_time` (ns). A member replayed alone stops on its own or where
    /// the set ended (its link log's record), with the set's reason.
    pub fn run(self: *Set, max_time: ?u64) session_mod.RunError!Ended {
        while (true) {
            if (self.stopRuleMet()) return .stopped;
            if (self.replay_end) |e| if (self.now_ns >= e.ns) return if (e.why == @intFromEnum(Ended.max_time)) .max_time else .stopped;
            if (max_time) |mt| if (self.now_ns >= mt) return .max_time;
            var until = self.now_ns +| self.quantum_ns;
            if (max_time) |mt| until = @min(until, mt);
            if (self.replay_end) |e| until = @min(until, e.ns);
            try self.step(until);
        }
    }

    /// Each link log's last record: where and why the set ended, so a
    /// member replayed alone stops there (`--replay-member`).
    pub fn endLogs(self: *Set, ended: Ended) void {
        for (self.ends) |e| if (e.log) |w| if (!e.log_failed) {
            input_log.writeSetEnd(w, .{ .ns = self.now_ns, .why = @intFromEnum(ended) }) catch {
                e.log_failed = true;
            };
        };
    }

    fn stopRuleMet(self: *Set) bool {
        var any = false;
        var all = true;
        for (self.members) |m| {
            if (m.s == null) continue;
            if (m.stop != null) any = true else all = false;
        }
        // Replayed alone: the other members are not there, so no rule
        // about them can be judged; the member stopping ends it, and the
        // set's recorded end does (`run`).
        if (self.replaying) return all;
        return switch (self.file.stop) {
            .any => any,
            .all => all,
            .member => |i| self.members[i].s == null or self.members[i].stop != null,
        };
    }

    /// Every member's held trace line out (the end of the run).
    pub fn releaseTraces(self: *Set) void {
        for (self.members) |m| if (m.s) |s| s.releaseTraces();
    }
};

// -- tests -----------------------------------------------------------------------

const testing = std.testing;

test "a member's clock as set time, and the first tick at a set time (PLAN.md M33 FT-12)" {
    const tb: Clock = .{ .tick_ns = 8 };
    try testing.expectEqual(@as(u64, 80), tb.ns(10));
    try testing.expectEqual(@as(u64, 10), tb.ticksFor(80));
    try testing.expectEqual(@as(u64, 11), tb.ticksFor(81));
    try testing.expectEqual(@as(u64, 0), tb.ticksFor(0));
    // 64 MHz: 15.625 ns a tick, floored.
    const hz: Clock = .{ .hz = 64_000_000 };
    try testing.expectEqual(@as(u64, 15), hz.ns(1));
    try testing.expectEqual(@as(u64, 31), hz.ns(2));
    for ([_]u64{ 0, 1, 15, 16, 31, 32, 1000, 86_805, 1_000_000_007 }) |t| {
        const c = hz.ticksFor(t);
        try testing.expect(hz.ns(c) >= t);
        if (c > 0) try testing.expect(hz.ns(c - 1) < t);
    }
}

test "a link file: members in order, ends, the quantum no longer than a link's latency" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    const text =
        \\{"link": 1, "members": {"b": {"machine": "m.json", "image": "/abs/b.elf", "hz": 50000000},
        \\                        "a": {"machine": "m.json", "image": "a.elf", "hz": 50000000}},
        \\ "links": [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200}], "stop": "a"}
    ;
    var lf = try LinkFile.parse(gpa, text, "dir", &d);
    defer lf.deinit();
    try testing.expectEqual(2, lf.members.len);
    try testing.expectEqualStrings("b", lf.members[0].name);
    try testing.expectEqualStrings("/abs/b.elf", lf.members[0].image);
    try testing.expectEqualStrings("dir/a.elf", lf.members[1].image);
    try testing.expectEqual(@as(usize, 1), lf.links[0].ends[0].member);
    try testing.expectEqualStrings("uart1", lf.links[0].ends[1].device);
    try testing.expectEqual(LinkFile.StopRule{ .member = 1 }, lf.stop);
    // 115200 baud: 86805 ns a character.
    try testing.expectEqual(@as(u64, 86_805), lf.quantum());
    try testing.expectError(error.BadLinkFile, lf.checkQuantum(86_806, &d));
    try lf.checkQuantum(43_402, &d);

    const refused = [_][]const u8{
        \\{"members": {"a": {"machine": "m", "image": "i"}}}
        ,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "quantum": 100000,
        \\ "links": [{"kind": "uart", "ends": ["a:u0", "a:u1"]}]}
        ,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}},
        \\ "links": [{"kind": "uart", "ends": ["a:u0", "a:u1"]}, {"kind": "uart", "ends": ["a:u1", "a:u2"]}]}
        ,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "can", "ends": ["a:u0", "a:u1"]}]}
        ,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i", "speed": 1}}}
        ,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "stop": "z"}
        ,
    };
    for (refused) |t| try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa, t, "", &d));

    // Refusals that say what is wrong, not how the parser failed.
    const said = [_]struct { []const u8, []const u8 }{
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}, "a": {"machine": "m", "image": "j"}}}
            ,
            "twice",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "uart", "ends": ["a:u0", "a:u0"]}]}
            ,
            "itself",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "uart", "ends": ["a:u0", "a:u1"], "baud": 0}]}
            ,
            "baud",
        },
    };
    for (said) |c| {
        try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa, c[0], "", &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), c[1]) != null);
    }
}

test "a UART link: each byte leaves when the line is free, arrives a character later" {
    const gpa = testing.allocator;
    var l: UartLink = .{ .spec = .{ .kind = .uart, .ends = undefined, .baud = 1_000_000, .delay_ns = 5 }, .ends = undefined, .gpa = gpa };
    defer for (&l.wire) |*w| w.deinit(gpa);
    try l.depart(0, 100, "ab");
    try l.depart(0, 105, "c");
    try l.depart(1, 7, "z");
    // 10 us a character: a at 100..10100, b after it, c queued behind b.
    try testing.expectEqual(InFlight{ .at = 10_105, .byte = 'a' }, l.wire[0].items[0]);
    try testing.expectEqual(InFlight{ .at = 20_105, .byte = 'b' }, l.wire[0].items[1]);
    try testing.expectEqual(InFlight{ .at = 30_105, .byte = 'c' }, l.wire[0].items[2]);
    try testing.expectEqual(InFlight{ .at = 10_012, .byte = 'z' }, l.wire[1].items[0]);
    try testing.expectEqual([2]u64{ 3, 1 }, l.sent);
}

/// A Cortex-M4 that sets SysTick going (reload 999, its interrupt on) and
/// sleeps in WFI; the handler counts in RAM's first word. Built with clang
/// from:
///   start: ldr r0, =0xE000E010; movw r1, #999; str r1, [r0, #4]
///          movs r1, #7; str r1, [r0]
///   loop:  wfi; b loop
///   handler (0x140): mov.w r0, #0x20000000; ldr r1, [r0]; adds r1, #1
///          str r1, [r0]; bx lr
fn sleeperImage() [0x200]u8 {
    var flash: [0x200]u8 = @splat(0);
    std.mem.writeInt(u32, flash[0..4], 0x2000_1000, .little);
    std.mem.writeInt(u32, flash[4..8], 0x101, .little);
    std.mem.writeInt(u32, flash[0x3c..][0..4], 0x141, .little); // SysTick
    const code = [_]u8{ 0x12, 0x48, 0x40, 0xf2, 0xe7, 0x31, 0x41, 0x60, 0x07, 0x21, 0x01, 0x60, 0x30, 0xbf, 0xfd, 0xe7 };
    @memcpy(flash[0x100..][0..code.len], &code);
    const handler = [_]u8{ 0x4f, 0xf0, 0x00, 0x50, 0x01, 0x68, 0x01, 0x31, 0x01, 0x60, 0x70, 0x47 };
    @memcpy(flash[0x140..][0..handler.len], &handler);
    std.mem.writeInt(u32, flash[0x14c..][0..4], 0xe000_e010, .little);
    return flash;
}

fn sleeperSession(gpa: Allocator, tmp: *testing.TmpDir) !*Session {
    const flash = sleeperImage();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "fw.bin", .data = &flash });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    var d = session_mod.Diagnostic{};
    const s = session_mod.Session.create(gpa, testing.io, .{
        .machine_path = "sleeper.json",
        .machine_text = "{\"name\": \"t\", \"arch\": \"armv7m\", \"cpu\": \"cortex-m4\", \"memory\": [{\"name\": \"flash\", \"kind\": \"rom\", \"base\": \"0x0\", \"size\": \"0x10000\"}, {\"name\": \"ram\", \"kind\": \"ram\", \"base\": \"0x20000000\", \"size\": \"0x10000\"}], \"flash\": \"flash\", \"vector_table\": \"0x0\"}",
        .image_path = img_path,
    }, &d) catch |e| {
        std.debug.print("session: {s}\n", .{d.message()});
        return e;
    };
    errdefer s.destroy();
    if (s.boot()) |st| {
        std.debug.print("boot: {any}\n", .{st});
        return error.TestUnexpectedResult;
    }
    return s;
}

test "a run bounded by time: the sleep's skip stops at the limit, and a run in slices is the run in one" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const whole = try sleeperSession(gpa, &tmp);
    defer whole.destroy();
    const sliced = try sleeperSession(gpa, &tmp);
    defer sliced.destroy();

    const end: u64 = 25_437;
    try testing.expectEqual(Stop.max_insns, try whole.runUntil(end));
    try testing.expectEqual(end, whole.machineClock());
    // Slices that end inside the sleeps, and one at the very next tick.
    var t: u64 = 0;
    var step: u64 = 1;
    while (t < end) {
        t = @min(end, t + step);
        try testing.expectEqual(Stop.max_insns, try sliced.runUntil(t));
        try testing.expectEqual(t, sliced.machineClock());
        step = step * 7 % 1013 + 1;
    }
    try testing.expectEqual(whole.retired(), sliced.retired());
    try testing.expectEqualSlices(u8, whole.stateBytes(), sliced.stateBytes());
    var a: [4]u8 = undefined;
    var b: [4]u8 = undefined;
    try whole.sys.space.readBytes(0x2000_0000, &a);
    try sliced.sys.space.readBytes(0x2000_0000, &b);
    // SysTick fired every 1000 ticks: 25 times by 25437.
    try testing.expectEqual(@as(u32, 25), std.mem.readInt(u32, &a, .little));
    try testing.expectEqualSlices(u8, &a, &b);
}

test "a run bounded by time ends at its limit before what is due there: a deadline on the limit's tick is the next run's" {
    // A linked set puts its arrivals in at the boundary; a timer due on
    // that very tick must fire after them, so not in the run that ends
    // there (PLAN.md M33 FT-12). The sleeper's SysTick is due every 1000
    // ticks: a run ending on any tick never leaves the core in the
    // exception it would take there -- at the handler's first instruction.
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const s = try sleeperSession(gpa, &tmp);
    defer s.destroy();
    var t: u64 = 1;
    while (t <= 3_100) : (t += 1) {
        try testing.expectEqual(Stop.max_insns, try s.runUntil(t));
        try testing.expectEqual(t, s.machineClock());
        try testing.expect(s.programCounter() != 0x140);
    }
    var a: [4]u8 = undefined;
    try s.sys.space.readBytes(0x2000_0000, &a);
    try testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, &a, .little));
}
