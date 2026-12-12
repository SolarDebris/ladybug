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
//! **An Ethernet link** (stage 3) joins two or more devices with packet
//! ports (netdev.zig; more than two make a hub: a frame goes to every
//! other end). A frame the device sends (`dev:net_send`) leaves its end's
//! line at max(the sender's time, the line free), takes its wire time
//! (preamble, the frame padded to 60 bytes, FCS and gap at the link's rate)
//! and arrives that plus the delay after it leaves. At each boundary the
//! frames on the wire go into the other ends' timed queues
//! (`Port.arrive`) at the receiver's first tick at or after their arrival;
//! the device takes each from that tick on (`dev:net_pending`/`net_recv`).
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
const netdev = emu.netdev;
const candev = emu.candev;
const linkpeer = @import("linkpeer.zig");
const Peer = linkpeer.Peer;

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
/// "members": {NAME: {"machine": M, "image": I, "hz": N} | {"script": S,
/// "model": "peer", "args": {...}} (a scripted peer, linkpeer.zig), ...}, "links":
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
        /// A scripted peer's script (then no machine and no image), the
        /// model of it the peer is, and the model's arguments (JSON).
        script: ?[]const u8 = null,
        model: []const u8 = "peer",
        args_json: []const u8 = "{}",
    };

    pub const Kind = enum { uart, ethernet, can, radio };

    pub const EndSpec = struct { member: usize, device: []const u8 };

    pub const Link = struct {
        kind: Kind,
        /// Two for a UART; two or more for Ethernet (a hub) and CAN (a bus).
        ends: []const EndSpec,
        baud: u32 = 115200,
        /// Ethernet's line rate, bits a second.
        rate: u64 = 100_000_000,
        delay_ns: u64 = 0,
        /// CAN's bit rate, bits a second.
        bitrate: u64 = 500_000,
        /// Ethernet, CAN, radio: a pcap of every frame as it left, in set
        /// time.
        pcap: ?[]const u8 = null,
        /// Radio: `pcap` was named by "pcap_154" and holds the IEEE
        /// 802.15.4 frames (LINKTYPE_IEEE802_15_4_WITHFCS), not the BLE ones.
        pcap_154: bool = false,
        /// Radio: how many frames in a million a receiver loses, and the
        /// seed of which.
        loss_ppm: u32 = 0,
        seed: u64 = 1,

        /// The time a character takes on the wire: a start bit, eight data
        /// bits and a stop bit at the baud (floored to the ns).
        pub fn charNs(self: Link) u64 {
            return 10 * std.time.ns_per_s / @as(u64, self.baud);
        }

        /// The time an Ethernet frame of `len` bytes (no FCS, as a MAC
        /// model sends it) holds the line: preamble and SFD (8), the frame
        /// padded to 60, the FCS (4) and the gap (12), at the rate (floored
        /// to the ns).
        pub fn wireNs(self: Link, len: usize) u64 {
            const bits: u64 = (8 + @as(u64, @max(len, 60)) + 4 + 12) * 8;
            return @intCast(@as(u128, bits) * std.time.ns_per_s / self.rate);
        }

        /// A CAN bit's time (floored to the ns).
        pub fn bitNs(self: Link) u64 {
            return std.time.ns_per_s / self.bitrate;
        }

        /// The least time from a byte's or a frame's sending to its arrival
        /// (CAN: the shortest frame's, `candev.min_frame_bits`).
        pub fn latencyNs(self: Link) u64 {
            return switch (self.kind) {
                .uart => self.charNs(),
                .ethernet => self.wireNs(0),
                .can => candev.min_frame_bits * self.bitNs(),
                .radio => radio.slice_ns,
            } + self.delay_ns;
        }

        /// How long before a boundary a frame handed over after it may
        /// have left (a radio model's START, handled a block late).
        pub fn lateNs(self: Link) u64 {
            return if (self.kind == .radio) radio.late_ns else 0;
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
                const known = [_][]const u8{ "machine", "image", "hz", "script", "model", "args" };
                for (known) |k| {
                    if (std.mem.eql(u8, k, e.key_ptr.*)) break;
                } else return bad(diag, "member \"{s}\": unknown key \"{s}\"", .{ name, e.key_ptr.* });
            }
            if (mo.get("script")) |sv| {
                // A scripted peer: a Lua model in place of a machine.
                if (sv != .string) return bad(diag, "member \"{s}\": \"script\" is a path", .{name});
                for ([_][]const u8{ "machine", "image", "hz" }) |k| if (mo.get(k) != null)
                    return bad(diag, "member \"{s}\": a scripted peer (\"script\") has no \"{s}\": it is no machine, and its time is the set's", .{ name, k });
                var model: []const u8 = "peer";
                if (mo.get("model")) |mv| {
                    if (mv != .string) return bad(diag, "member \"{s}\": \"model\" is the name of one of the script's models", .{name});
                    model = mv.string;
                }
                var args_json: []const u8 = "{}";
                if (mo.get("args")) |av| {
                    if (av != .object) return bad(diag, "member \"{s}\": \"args\" is an object", .{name});
                    args_json = std.json.Stringify.valueAlloc(a, av, .{}) catch return error.OutOfMemory;
                }
                members[i] = .{ .name = name, .machine = "", .image = "", .script = try join(a, dir, sv.string), .model = model, .args_json = args_json };
                continue;
            }
            for ([_][]const u8{ "model", "args" }) |k| if (mo.get(k) != null)
                return bad(diag, "member \"{s}\": \"{s}\" is a scripted peer's (a member with a \"script\")", .{ name, k });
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
                    const known = [_][]const u8{ "kind", "ends", "baud", "rate", "bitrate", "delay_ns", "pcap", "pcap_154", "loss", "seed" };
                    for (known) |k| {
                        if (std.mem.eql(u8, k, e.key_ptr.*)) break;
                    } else return bad(diag, "link {d}: unknown key \"{s}\"", .{ li, e.key_ptr.* });
                }
                const kind_s = switch (lo.get("kind") orelse return bad(diag, "link {d}: no \"kind\"", .{li})) {
                    .string => |s| s,
                    else => return bad(diag, "link {d}: \"kind\" is a string", .{li}),
                };
                const kind = std.meta.stringToEnum(Kind, kind_s) orelse
                    return bad(diag, "link {d}: kind \"{s}\" is not one this ladybug has (uart, ethernet, can, radio)", .{ li, kind_s });
                const ends_v = switch (lo.get("ends") orelse return bad(diag, "link {d}: no \"ends\"", .{li})) {
                    .array => |x| x.items,
                    else => return bad(diag, "link {d}: \"ends\" is an array", .{li}),
                };
                switch (kind) {
                    .uart => {
                        if (ends_v.len != 2) return bad(diag, "link {d}: a UART link has two ends", .{li});
                        if (lo.get("rate") != null or lo.get("pcap") != null) return bad(diag, "link {d}: \"rate\" and \"pcap\" are an Ethernet or CAN link's; a UART's speed is its \"baud\"", .{li});
                    },
                    .ethernet => {
                        if (ends_v.len < 2) return bad(diag, "link {d}: an Ethernet link has two ends or more (a hub)", .{li});
                        if (lo.get("baud") != null) return bad(diag, "link {d}: \"baud\" is a UART link's; an Ethernet link's speed is its \"rate\" (bits a second)", .{li});
                    },
                    .can => {
                        if (ends_v.len < 2) return bad(diag, "link {d}: a CAN link has two ends or more (a bus)", .{li});
                        if (lo.get("baud") != null or lo.get("rate") != null) return bad(diag, "link {d}: a CAN link's speed is its \"bitrate\" (bits a second), not \"baud\" or \"rate\"", .{li});
                        if (lo.get("delay_ns") != null) return bad(diag, "link {d}: a CAN link has no \"delay_ns\": a bus's propagation is inside its bit time", .{li});
                    },
                    .radio => {
                        if (ends_v.len < 2) return bad(diag, "link {d}: a radio link has two ends or more (one medium)", .{li});
                        for ([_][]const u8{ "baud", "rate", "delay_ns" }) |k| if (lo.get(k) != null)
                            return bad(diag, "link {d}: a radio link has no \"{s}\": a frame's time on air is its mode's, from the radio that sends it", .{ li, k });
                    },
                }
                if (kind != .radio) for ([_][]const u8{ "loss", "seed", "pcap_154" }) |k| if (lo.get(k) != null)
                    return bad(diag, "link {d}: \"{s}\" is a radio link's", .{ li, k });
                if (kind != .can and lo.get("bitrate") != null) return bad(diag, "link {d}: \"bitrate\" is a CAN link's", .{li});
                const ends = try a.alloc(EndSpec, ends_v.len);
                for (ends_v, 0..) |ev, k| {
                    const s = switch (ev) {
                        .string => |x| x,
                        else => return bad(diag, "link {d}: an end is \"member:device\"", .{li}),
                    };
                    const colon = std.mem.indexOfScalar(u8, s, ':') orelse return bad(diag, "link {d}: end \"{s}\" is not \"member:device\"", .{ li, s });
                    const m = lf.memberIndex(s[0..colon]) orelse return bad(diag, "link {d}: no member \"{s}\"", .{ li, s[0..colon] });
                    ends[k] = .{ .member = m, .device = s[colon + 1 ..] };
                }
                for (ends, 0..) |x, k| for (ends[0..k]) |y| {
                    if (x.member == y.member and std.mem.eql(u8, x.device, y.device))
                        return bad(diag, "link {d}: two ends are {s}:{s} -- a link joins a device to another, not to itself", .{ li, lf.members[x.member].name, x.device });
                };
                var l: Link = .{ .kind = kind, .ends = ends };
                if (lo.get("baud")) |b| {
                    if (b != .integer or b.integer <= 0 or b.integer > 100_000_000) return bad(diag, "link {d}: \"baud\" is a positive number", .{li});
                    l.baud = @intCast(b.integer);
                }
                if (lo.get("rate")) |r| {
                    // At most 100 Gb/s: the shortest frame still takes a ns.
                    if (r != .integer or r.integer <= 0 or r.integer > 100_000_000_000) return bad(diag, "link {d}: \"rate\" is a positive number of bits a second, at most 100 Gb/s", .{li});
                    l.rate = @intCast(r.integer);
                }
                if (lo.get("bitrate")) |r| {
                    // Classic CAN: at most 1 Mb/s.
                    if (r != .integer or r.integer <= 0 or r.integer > 1_000_000) return bad(diag, "link {d}: \"bitrate\" is a positive number of bits a second, at most 1 Mb/s (classic CAN)", .{li});
                    l.bitrate = @intCast(r.integer);
                }
                if (lo.get("loss")) |v| {
                    // A probability, kept as parts in a million.
                    const x: f64 = switch (v) {
                        .integer => |n| @floatFromInt(n),
                        .float => |f| f,
                        else => -1,
                    };
                    if (!(x >= 0 and x <= 1)) return bad(diag, "link {d}: \"loss\" is a probability, 0 to 1", .{li});
                    l.loss_ppm = @intFromFloat(@round(x * 1_000_000));
                }
                if (lo.get("seed")) |v| {
                    if (v != .integer or v.integer < 0) return bad(diag, "link {d}: \"seed\" is a number", .{li});
                    l.seed = @intCast(v.integer);
                }
                if (lo.get("pcap")) |p| {
                    const s = switch (p) {
                        .string => |x| x,
                        else => return bad(diag, "link {d}: \"pcap\" is a path", .{li}),
                    };
                    l.pcap = try join(a, dir, s);
                }
                if (lo.get("pcap_154")) |p| {
                    // One capture a link: a pcap has one link type, and a
                    // snapshot of the set holds one file a link.
                    if (l.pcap != null) return bad(diag, "link {d}: \"pcap\" (the BLE frames) or \"pcap_154\" (the IEEE 802.15.4 frames), not both: a link writes one capture", .{li});
                    const s = switch (p) {
                        .string => |x| x,
                        else => return bad(diag, "link {d}: \"pcap_154\" is a path", .{li}),
                    };
                    l.pcap = try join(a, dir, s);
                    l.pcap_154 = true;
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

// -- a radio frame ---------------------------------------------------------------

/// What a radio model hands its packet port (docs/link.md "A radio link"):
/// a 12-byte header -- the frequency in MHz (u16), the mode (u8), a
/// reserved byte, the member-clock tick of the first preamble bit (u64),
/// all little endian -- then the bytes on air after the preamble: the
/// address, then the PDU and the CRC as whitened.
pub const radio = struct {
    pub const header_len = 12;
    /// The latency a slice is held to: the shortest time from a frame's
    /// start to its ADDRESS (2 Mb/s: two preamble and four address bytes,
    /// 24 us) less `late_ns`.
    pub const slice_ns: u64 = 16_000;
    /// A model's event is handled at the first block boundary at or after
    /// its time: 64 instructions at most, 8 us at 8 MHz.
    pub const late_ns: u64 = 8_000;

    /// The shortest sync time the slice allows for: a frame whose
    /// preamble and address are shorter (2 Mb/s with a two-byte address)
    /// arrives this long after its first bit all the same.
    pub const min_sync_ns: u64 = slice_ns + late_ns;

    /// Bluetooth LE at 1 and 2 Mb/s; Nordic's own modes at those rates;
    /// IEEE 802.15.4's O-QPSK at 250 kb/s (the address byte is the SFD,
    /// then the PHR and the PSDU with its FCS).
    pub const Mode = enum(u8) {
        ble_1m = 0,
        ble_2m = 1,
        nrf_1m = 2,
        nrf_2m = 3,
        ieee802154 = 4,
        _,

        pub fn ble(m: Mode) bool {
            return m == .ble_1m or m == .ble_2m;
        }
    };

    /// `whitened`: S0 to the CRC were whitened by the sender (flags bit
    /// 0). `address`, `preamble`: their bytes on air (flags bits 1-3 and
    /// 4-7; 0: the mode's own lengths -- BLE's 4 and 1 or 2, IEEE
    /// 802.15.4's SFD and four bytes of preamble).
    pub const Header = struct {
        mhz: u16,
        mode: Mode,
        whitened: bool,
        address: u8,
        preamble: u8,
        start: u64,
    };

    pub fn header(frame: []const u8) ?Header {
        if (frame.len < header_len) return null;
        return .{
            .mhz = std.mem.readInt(u16, frame[0..2], .little),
            .mode = @enumFromInt(frame[2]),
            .whitened = frame[3] & 1 != 0,
            .address = (frame[3] >> 1) & 7,
            .preamble = frame[3] >> 4,
            .start = std.mem.readInt(u64, frame[4..12], .little),
        };
    }

    /// ns a byte takes on air (an unknown mode as 1 Mb/s).
    pub fn byteNs(mode: Mode) u64 {
        return if (mode == .ieee802154) 32_000 else if (mode == .ble_2m or mode == .nrf_2m) 4_000 else 8_000;
    }

    /// From a frame's first bit to its arrival at the other ends: at its
    /// ADDRESS -- but an IEEE 802.15.4 frame as soon as the slice allows
    /// (`min_sync_ns`), 136 us before its SFD ends: a receiver's clear
    /// channel assessment must know of the energy from the preamble on,
    /// and works the frame's own times out from the arrival.
    pub fn arriveNs(h: Header) u64 {
        if (h.mode == .ieee802154) return min_sync_ns;
        return @max(syncNs(h), min_sync_ns);
    }

    /// From the first preamble bit to the last address bit: when a
    /// receiver's ADDRESS can first be.
    pub fn syncNs(h: Header) u64 {
        const ieee = h.mode == .ieee802154;
        const pre: u64 = if (h.preamble != 0) h.preamble else if (ieee) 4 else if (byteNs(h.mode) == 4_000) 2 else 1;
        const addr: u64 = if (h.address != 0) h.address else if (ieee) 1 else 4;
        return (pre + addr) * byteNs(h.mode);
    }

    /// The BLE channel index of a frequency (37, 38, 39 the advertising
    /// channels), or null off the BLE grid.
    pub fn bleChannel(mhz: u16) ?u8 {
        if (mhz < 2402 or mhz > 2480 or mhz % 2 != 0) return null;
        return switch (mhz) {
            2402 => 37,
            2426 => 38,
            2480 => 39,
            else => @intCast(if (mhz < 2426) (mhz - 2404) / 2 else (mhz - 2428) / 2 + 11),
        };
    }

    /// Whiten or dewhiten `data` in place with BLE's sequence for
    /// `channel` (x^7 + x^4 + 1, the register started at 1 and the
    /// channel index; Core 5.4 Vol 6 Part B 3.2).
    pub fn whiten(channel: u8, data: []u8) void {
        var lfsr: u8 = 0x40 | (channel & 0x3f);
        for (data) |*b| {
            var m: u8 = 0;
            for (0..8) |i| {
                const out = lfsr & 1;
                m |= out << @intCast(i);
                lfsr >>= 1;
                if (out != 0) lfsr ^= 0x44;
            }
            b.* ^= m;
        }
    }

    /// Does this receiver lose this frame (`loss_ppm` of them, by a hash
    /// of the seed, the sender's end, its sequence number and the
    /// receiver's end)?
    pub fn lost(spec: LinkFile.Link, from: u32, seq: u64, to: u32) bool {
        if (spec.loss_ppm == 0) return false;
        var b: [24]u8 = undefined;
        std.mem.writeInt(u64, b[0..8], seq, .little);
        std.mem.writeInt(u64, b[8..16], from, .little);
        std.mem.writeInt(u64, b[16..24], to, .little);
        return std.hash.Wyhash.hash(spec.seed, &b) % 1_000_000 < spec.loss_ppm;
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
    /// Null for a member not built (another's replay alone), and for a
    /// scripted peer.
    s: ?*Session,
    clock: Clock,
    /// What stopped it, and the set time of the boundary the set sees it
    /// at: the first on the slice's grid at or after the slice it stopped
    /// in (`Set.stopAt`). After set time when `--max-time` cut that slice
    /// short: the stop rule does not hold yet (`seenStopped`), so a set
    /// saved there and restored ends where the uncut one does.
    stop: ?Stop = null,
    stop_ns: u64 = 0,
    /// A scripted peer (linkpeer.zig; the caller's): its clock is set time.
    peer: ?*Peer = null,

    pub fn built(m: *const Member) bool {
        return m.s != null or m.peer != null;
    }

    /// The set time of what it is doing now -- the instruction writing to a
    /// device (`Session.accessClock`), the event a peer handles: when what
    /// it sends leaves. Null for a member not built.
    fn sendNs(m: *const Member) ?u64 {
        if (m.peer) |p| return p.now;
        const s = m.s orelse return null;
        return m.clock.ns(s.accessClock());
    }

    /// What its link logs are recorded on (a built member's).
    fn identity(m: *const Member) input_log.Identity {
        if (m.peer) |p| return p.identity();
        return m.s.?.inputIdentity();
    }

    fn retired(m: *const Member) u64 {
        return if (m.s) |s| s.retired() else 0;
    }
};

/// A byte on the wire: when it arrives, in set time.
pub const InFlight = struct { at: u64, byte: u8 };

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
        if (self.inst == null and self.member.peer == null) return;
        const t = self.member.sendNs() orelse return;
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
            if (to.replay != null or !to.member.built()) continue;
            var i: usize = 0;
            while (i < items.len) {
                const at = to.member.clock.ticksFor(items[i].at);
                scratch.clearRetainingCapacity();
                while (i < items.len and to.member.clock.ticksFor(items[i].at) == at) : (i += 1) {
                    try scratch.append(self.gpa, items[i].byte);
                }
                const key = try to.timeline.arrive(&to.rx, &to.rx_data, at, scratch.items);
                if (to.member.peer) |p| try p.wake(at);
                if (to.log) |w| if (!to.log_failed) {
                    input_log.writeRecord(w, 'A', key, scratch.items) catch {
                        to.log_failed = true;
                    };
                };
            }
        }
    }
};

/// A frame on an Ethernet link: when it left and arrives (set time), the
/// end that sent it and its place among that end's frames.
pub const EthFrame = struct {
    leave: u64,
    at: u64,
    from: u32,
    seq: u64,
    data: []u8,

    /// The order frames are written to the link's pcap in.
    fn leftBefore(_: void, a: EthFrame, b: EthFrame) bool {
        if (a.leave != b.leave) return a.leave < b.leave;
        if (a.from != b.from) return a.from < b.from;
        return a.seq < b.seq;
    }

    /// The tie-break among frames arriving at one ns (`Port.Timed.ord`).
    fn ord(self: EthFrame) u64 {
        return (@as(u64, self.from) << 48) | (self.seq & 0xffff_ffff_ffff);
    }
};

/// A frame that arrived at an end and is not yet in its link log.
pub const Unlogged = struct { t: netdev.Timed, data: []u8 };

/// One end of an Ethernet link: the device's packet port (netdev.zig),
/// joined to the link (`Port.linkTo`). On the heap: the port holds it.
pub const EthEnd = struct {
    link: *EthLink,
    /// Its place among the link's ends.
    index: u32,
    member: *Member,
    device: []const u8,
    port: ?*netdev.Port = null,
    /// A radio end's device on a machine, or an Ethernet end's whose port
    /// asks (`"net": {"wake": true}`): an arrival arms its timer `wake_key`
    /// at the head of the port's queue.
    inst: ?*Instance = null,
    /// When its transmit line is next free (set time).
    free_at: u64 = 0,
    frames: u64 = 0,
    bytes: u64 = 0,
    /// The link log being written, if any, and what arrived and is not in
    /// it yet (ordered as the port orders it).
    log: ?*Io.Writer = null,
    log_failed: bool = false,
    unlogged: std.ArrayList(Unlogged) = .empty,
    last_key: ?input_log.Key = null,
    /// Its arrivals come from a link log (the member replayed alone).
    replaying: bool = false,

    /// `Port.send`'s hook: the frame leaves at the time of the instruction
    /// whose write sent it (`Session.accessClock`), as a UART byte does.
    fn hookSend(ctx: *anyopaque, frame: []const u8) void {
        const self: *EthEnd = @ptrCast(@alignCast(ctx));
        const t = self.member.sendNs() orelse return;
        self.link.depart(self, t, frame) catch {
            self.link.failed = true;
        };
    }

    /// Write the arrivals no later boundary can put a frame before: those
    /// whose tick is before the first tick at or after `final_ns` (all
    /// with null).
    pub fn flushLog(self: *EthEnd, final_ns: ?u64) void {
        const w = self.log orelse return;
        const lim: ?u64 = if (final_ns) |f| self.member.clock.ticksFor(f) else null;
        var n: usize = 0;
        for (self.unlogged.items) |u| {
            if (lim) |l| if (u.t.at >= l) break;
            n += 1;
            const key: input_log.Key = .{
                .at = u.t.at,
                .ord = if (self.last_key) |k| (if (k.at == u.t.at) k.ord + 1 else 0) else 0,
            };
            self.last_key = key;
            if (!self.log_failed) input_log.writeRecord(w, 'A', key, u.data) catch {
                self.log_failed = true;
            };
            self.link.gpa.free(u.data);
        }
        self.unlogged.replaceRangeAssumeCapacity(0, n, &.{});
    }

    /// The timer key a radio end's device (and an Ethernet end's with
    /// `wake`) is told of arrivals by: `tick`
    /// with it at the first queued frame's tick (the key a scripted peer
    /// hears of its arrivals by).
    pub const wake_key = 15;

    /// Arm the device's timer at the head of the port's queue.
    pub fn wake(self: *EthEnd) void {
        const inst = self.inst orelse return;
        const port = self.port orelse return;
        if (port.timed.items.len != 0) inst.scheduleKeyed(wake_key, @max(port.timed.items[0].at, 1));
    }

    fn deinit(self: *EthEnd, gpa: Allocator) void {
        for (self.unlogged.items) |u| gpa.free(u.data);
        self.unlogged.deinit(gpa);
    }
};

/// An Ethernet link: two ends or more, each with its own transmit line
/// (full duplex; no collisions), every frame to every other end.
///
/// A radio link (`spec.kind == .radio`) is the same carrier with another
/// clock: a frame (`radio`'s header and the bytes on air) leaves at the
/// tick its header names, waits for no line, and arrives at every other
/// end at its ADDRESS time; the receiving device's timer is armed there.
/// Who hears it is each receiving model's to say.
pub const EthLink = struct {
    spec: LinkFile.Link,
    ends: []*EthEnd = &.{},
    gpa: Allocator,
    /// Sent since the last boundary.
    wire: std.ArrayList(EthFrame) = .empty,
    /// The pcap being written, and the frames delivered and not yet in it.
    pcap: ?*Io.Writer = null,
    pcap_failed: bool = false,
    unwritten: std.ArrayList(EthFrame) = .empty,
    /// Out of memory while a frame was sent: the run cannot be trusted.
    failed: bool = false,
    /// Radio: frames with no header, dropped.
    malformed: u64 = 0,
    /// Radio: frames whose header put the first bit more than
    /// `radio.late_ns` before the hand-over (`late`: a model heard of its
    /// event later than a block, or says a time it made up) or after it
    /// (`early`), and were timed at that bound instead. Of this run: a
    /// restored run counts from the restore.
    late: u64 = 0,
    early: u64 = 0,

    pub fn depart(self: *EthLink, from: *EthEnd, t: u64, frame: []const u8) Allocator.Error!void {
        if (self.spec.kind == .radio) {
            const h = radio.header(frame) orelse {
                self.malformed += 1;
                return;
            };
            // The model's own time for the first bit: at most `late_ns`
            // before the access that hands it over (an event heard of a
            // block late) and at most that after it (the transmitter's
            // chain delay, START to the first bit, when the event woke a
            // sleeping core at its own tick).
            const said = from.member.clock.ns(h.start);
            const leave = @max(@min(said, t + radio.late_ns), t -| radio.late_ns);
            if (said < leave) self.late += 1;
            if (said > leave) self.early += 1;
            const data = try self.gpa.dupe(u8, frame);
            errdefer self.gpa.free(data);
            try self.wire.append(self.gpa, .{ .leave = leave, .at = leave + radio.arriveNs(h), .from = from.index, .seq = from.frames, .data = data });
            from.frames += 1;
            from.bytes += frame.len - radio.header_len;
            return;
        }
        const leave = @max(t, from.free_at);
        const wire = self.spec.wireNs(frame.len);
        from.free_at = leave + wire;
        const data = try self.gpa.dupe(u8, frame);
        errdefer self.gpa.free(data);
        try self.wire.append(self.gpa, .{ .leave = leave, .at = leave + wire + self.spec.delay_ns, .from = from.index, .seq = from.frames, .data = data });
        from.frames += 1;
        from.bytes += frame.len;
    }

    /// At the boundary `now`: what is on the wire goes into the other ends'
    /// timed queues at each receiver's first tick at or after its arrival
    /// (and to their logs and the pcap once nothing can come before it).
    pub fn deliver(self: *EthLink, now: u64) Allocator.Error!void {
        defer self.wire.clearRetainingCapacity();
        const is_radio = self.spec.kind == .radio;
        for (self.wire.items, 0..) |f, i| {
            errdefer for (self.wire.items[i..]) |g| self.gpa.free(g.data);
            for (self.ends) |to| {
                if (to.index == f.from or to.replaying) continue;
                const port = to.port orelse continue;
                if (is_radio and radio.lost(self.spec, f.from, f.seq, to.index)) continue;
                const t: netdev.Timed = .{ .at = to.member.clock.ticksFor(f.at), .ns = f.at, .ord = f.ord(), .data = f.data };
                try port.arrive(t);
                if (to.member.peer) |p| try p.wake(t.at);
                // No-op without `inst`: an Ethernet end that polls.
                to.wake();
                if (to.log != null) {
                    const copy = try self.gpa.dupe(u8, f.data);
                    errdefer self.gpa.free(copy);
                    var k = to.unlogged.items.len;
                    while (k > 0 and t.before(to.unlogged.items[k - 1].t)) k -= 1;
                    try to.unlogged.insert(self.gpa, k, .{ .t = t, .data = copy });
                }
            }
            if (self.pcap != null) {
                try self.unwritten.append(self.gpa, f);
            } else self.gpa.free(f.data);
        }
        // A frame sent after this boundary leaves at `now` or later (a
        // radio's, whose model may hear of it late, `lateNs` before).
        self.flush(now -| self.spec.lateNs());
        // One put in after it arrives after it.
        for (self.ends) |e| e.flushLog(now + 1);
    }

    /// Write the pcap's frames that left before `final_ns` (all with null).
    pub fn flush(self: *EthLink, final_ns: ?u64) void {
        const w = self.pcap orelse return;
        std.mem.sort(EthFrame, self.unwritten.items, {}, EthFrame.leftBefore);
        var n: usize = 0;
        for (self.unwritten.items) |f| {
            if (final_ns) |fin| if (f.leave >= fin) break;
            n += 1;
            if (!self.pcap_failed) (if (self.spec.kind == .radio) writeRadioPcapRecord(w, self.spec.pcap_154, f.leave, f.data) else writePcapRecord(w, f.leave, f.data)) catch {
                self.pcap_failed = true;
            };
            self.gpa.free(f.data);
        }
        self.unwritten.replaceRangeAssumeCapacity(0, n, &.{});
    }

    /// Start the link's pcap on `w`: nanosecond timestamps, Ethernet (a
    /// radio link's: LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR, or with
    /// "pcap_154" LINKTYPE_IEEE802_15_4_WITHFCS).
    pub fn pcapTo(self: *EthLink, w: *Io.Writer) Io.Writer.Error!void {
        try w.writeInt(u32, 0xa1b23c4d, .little);
        try w.writeInt(u16, 2, .little);
        try w.writeInt(u16, 4, .little);
        try w.writeInt(u32, 0, .little);
        try w.writeInt(u32, 0, .little);
        try w.writeInt(u32, 65535, .little);
        try w.writeInt(u32, if (self.spec.kind != .radio) 1 else if (self.spec.pcap_154) 195 else 256, .little);
        self.pcap = w;
    }

    /// A radio frame as LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR: the channel of
    /// its frequency, the access address as the reference one, then the
    /// address, the PDU and the CRC -- dewhitened here with the channel's
    /// sequence (flag 0x0001) on a BLE frequency, as sent off it. Flags:
    /// the reference address valid (0x0010), the PHY (bits 14-15).
    /// A BLE frame as LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR; a frame in
    /// another mode is not Bluetooth and is left out. The PDU and CRC are
    /// written dewhitened (and flagged so) when the sender did not whiten
    /// them, or whitened them on a BLE channel's frequency -- with that
    /// channel's sequence, as BLE does; whitened off the grid they are
    /// written as sent, the flag clear.
    /// With `ieee` (the link file's "pcap_154") the file is
    /// LINKTYPE_IEEE802_15_4_WITHFCS instead: an 802.15.4 frame's PSDU
    /// with its FCS, as many bytes as its PHR says and were sent, at its
    /// first preamble bit; a frame in another mode is left out.
    fn writeRadioPcapRecord(w: *Io.Writer, ieee: bool, ns: u64, frame: []const u8) Io.Writer.Error!void {
        const h = radio.header(frame) orelse return;
        if (ieee) {
            if (h.mode != .ieee802154 or frame.len < radio.header_len + 2) return;
            const rest = frame[radio.header_len + 2 ..];
            return writePcapRecord(w, ns, rest[0..@min(rest.len, frame[radio.header_len + 1] & 0x7f)]);
        }
        if (!h.mode.ble()) return;
        const air = frame[radio.header_len..];
        const len: u32 = @intCast(10 + air.len);
        try w.writeInt(u32, @truncate(ns / std.time.ns_per_s), .little);
        try w.writeInt(u32, @intCast(ns % std.time.ns_per_s), .little);
        try w.writeInt(u32, len, .little);
        try w.writeInt(u32, len, .little);
        const chan: ?u8 = if (h.whitened) radio.bleChannel(h.mhz) else null;
        // The pseudo-header's RF channel counts 2 MHz steps from 2402.
        try w.writeByte(if (h.mhz >= 2402) @truncate((h.mhz - 2402) / 2) else 0);
        try w.writeByte(0); // signal power: not valid
        try w.writeByte(0); // noise power: not valid
        try w.writeByte(0); // access address offenses: not valid
        var aa: [4]u8 = @splat(0);
        @memcpy(aa[0..@min(4, air.len)], air[0..@min(4, air.len)]);
        try w.writeAll(&aa);
        var flags: u16 = 0x0010;
        if (!h.whitened or chan != null) flags |= 0x0001;
        if (h.mode == .ble_2m) flags |= 1 << 14;
        try w.writeInt(u16, flags, .little);
        try w.writeAll(air[0..@min(4, air.len)]);
        if (air.len > 4) {
            // One sequence over the whole PDU and CRC (a BLE frame is at
            // most 2 + 255 + 3 bytes).
            var buf: [512]u8 = undefined;
            var rest = air[4..];
            if (rest.len > buf.len) rest = rest[0..buf.len];
            @memcpy(buf[0..rest.len], rest);
            if (chan) |c| radio.whiten(c, buf[0..rest.len]);
            try w.writeAll(buf[0..rest.len]);
            if (air.len - 4 > rest.len) try w.writeAll(air[4 + rest.len ..]);
        }
    }

    fn writePcapRecord(w: *Io.Writer, ns: u64, data: []const u8) Io.Writer.Error!void {
        try w.writeInt(u32, @truncate(ns / std.time.ns_per_s), .little);
        try w.writeInt(u32, @intCast(ns % std.time.ns_per_s), .little);
        try w.writeInt(u32, @intCast(data.len), .little);
        try w.writeInt(u32, @intCast(data.len), .little);
        try w.writeAll(data);
    }

    fn deinit(self: *EthLink) void {
        for (self.wire.items) |f| self.gpa.free(f.data);
        self.wire.deinit(self.gpa);
        for (self.unwritten.items) |f| self.gpa.free(f.data);
        self.unwritten.deinit(self.gpa);
    }
};

/// Arrivals at an end not yet in its link log, written once no later
/// boundary can put one before them (a CAN end's; the Ethernet end keeps
/// its own, the same).
pub const FrameLog = struct {
    log: ?*Io.Writer = null,
    failed: bool = false,
    unlogged: std.ArrayList(Unlogged) = .empty,
    last_key: ?input_log.Key = null,

    /// A copy of `t`'s frame, in the port's order.
    fn add(self: *FrameLog, gpa: Allocator, t: netdev.Timed) Allocator.Error!void {
        if (self.log == null) return;
        const copy = try gpa.dupe(u8, t.data);
        errdefer gpa.free(copy);
        var k = self.unlogged.items.len;
        while (k > 0 and t.before(self.unlogged.items[k - 1].t)) k -= 1;
        try self.unlogged.insert(gpa, k, .{ .t = .{ .at = t.at, .ns = t.ns, .ord = t.ord, .data = copy }, .data = copy });
    }

    /// Write those whose tick is before `lim` (all with null).
    pub fn flush(self: *FrameLog, gpa: Allocator, lim: ?u64) void {
        const w = self.log orelse return;
        var n: usize = 0;
        for (self.unlogged.items) |u| {
            if (lim) |l| if (u.t.at >= l) break;
            n += 1;
            const key: input_log.Key = .{
                .at = u.t.at,
                .ord = if (self.last_key) |k| (if (k.at == u.t.at) k.ord + 1 else 0) else 0,
            };
            self.last_key = key;
            if (!self.failed) input_log.writeRecord(w, 'A', key, u.data) catch {
                self.failed = true;
            };
            gpa.free(u.data);
        }
        self.unlogged.replaceRangeAssumeCapacity(0, n, &.{});
    }

    fn deinit(self: *FrameLog, gpa: Allocator) void {
        for (self.unlogged.items) |u| gpa.free(u.data);
        self.unlogged.deinit(gpa);
    }
};

/// A frame offered to a CAN bus and not yet sent: ready from the bit
/// boundary `ready` (set time), from end `from`, its place among that end's
/// offers, and its arbitration field (`candev.arbitrationKey`). `gone`: when
/// it was taken back (an abort, or its end leaving the bus): it contends
/// in no round beginning then or later.
pub const CanOffer = struct {
    ready: u64,
    from: u32,
    seq: u64,
    key: u64,
    frame: candev.Frame,
    gone: ?u64 = null,

    /// Does it contend in the round beginning at `s`?
    fn contends(o: CanOffer, s: u64) bool {
        return o.ready <= s and (o.gone == null or o.gone.? > s);
    }

    /// Who wins among offers ready together: the least arbitration field;
    /// equal fields (a bus error on hardware) by end, an end's own by its
    /// offering order.
    fn beats(a: CanOffer, b: CanOffer) bool {
        if (a.key != b.key) return a.key < b.key;
        if (a.from != b.from) return a.from < b.from;
        return a.seq < b.seq;
    }
};

/// One end of a CAN link: the device's CAN port (candev.zig) joined to the
/// bus. On the heap: the port holds it.
pub const CanEnd = struct {
    link: *CanLink,
    index: u32,
    member: *Member,
    device: []const u8,
    port: ?*candev.Port = null,
    /// Its place on the bus: `mode` as of the last boundary, and the
    /// changes since (time-ordered: a member's time only grows).
    mode: candev.Mode = .off,
    changes: std.ArrayList(struct { t: u64, mode: candev.Mode }) = .empty,
    offers: u64 = 0,
    /// Frames it sent and were acknowledged, and their data bytes.
    frames: u64 = 0,
    bytes: u64 = 0,
    flog: FrameLog = .{},
    replaying: bool = false,

    /// Its mode at set time `t` (not before the last boundary).
    fn modeAt(self: *const CanEnd, t: u64) candev.Mode {
        var m = self.mode;
        for (self.changes.items) |c| {
            if (c.t > t) break;
            m = c.mode;
        }
        return m;
    }

    /// `Port.send`'s hook: the frame is offered at the time of the
    /// instruction whose write sent it (`Session.accessClock`).
    fn hookSend(ctx: *anyopaque, frame: *const candev.Frame) void {
        const self: *CanEnd = @ptrCast(@alignCast(ctx));
        // Replayed alone: what it sends goes nowhere (its confirmations
        // come from its link log).
        if (self.replaying) return;
        const t = self.member.sendNs() orelse return;
        self.link.offer(self, t, frame) catch {
            self.link.failed = true;
        };
    }

    fn hookOnline(ctx: *anyopaque, mode: candev.Mode) void {
        const self: *CanEnd = @ptrCast(@alignCast(ctx));
        const t = self.member.sendNs() orelse return;
        self.setMode(t, mode) catch {
            self.link.failed = true;
        };
    }

    fn hookAbort(ctx: *anyopaque, tag: u8) void {
        const self: *CanEnd = @ptrCast(@alignCast(ctx));
        if (self.replaying) return;
        const t = self.member.sendNs() orelse return;
        self.link.abort(self, t, tag);
    }

    /// A mode change at `t`: an end that is no longer on the bus (off, or
    /// listening only) takes back every frame it offered -- one already
    /// on the bus at `t` is sent all the same (a round beginning before
    /// `t` still has it).
    pub fn setMode(self: *CanEnd, t: u64, mode: candev.Mode) Allocator.Error!void {
        try self.changes.append(self.link.gpa, .{ .t = t, .mode = mode });
        if (mode != .on) self.link.withdraw(self, t, null);
    }

    fn deinit(self: *CanEnd, gpa: Allocator) void {
        self.changes.deinit(gpa);
        self.flog.deinit(gpa);
    }
};

/// A CAN bus: two ends or more on one medium. A frame offered at t is
/// ready from the first bit boundary at or after t; when the bus is idle
/// at a bit boundary S, the frames ready by S arbitrate and the winner
/// holds the bus for its bits (`candev.frameBits`), then 3 bits of
/// intermission. It is acknowledged if another end is on the bus at S, and
/// arrives at its end (EOF) at every other end on the bus or listening;
/// its sender gets its confirmation then. Unacknowledged, it is tried
/// again at the next idle bit (a one-shot frame is confirmed "not
/// acknowledged"; one that loses arbitration, "arbitration lost"). Only an
/// end on the bus transmits: an offer made off it or listening, or not yet
/// on the bus when its end leaves or an abort comes, is confirmed
/// "withdrawn" (PLAN.md M33 FT-12's fixes).
pub const CanLink = struct {
    spec: LinkFile.Link,
    ends: []*CanEnd = &.{},
    gpa: Allocator,
    pending: std.ArrayList(CanOffer) = .empty,
    /// When the bus is next idle (a bit boundary, set time).
    bus_free: u64 = 0,
    /// Rounds resolved: the tie-break of arrivals at one ns.
    rounds: u64 = 0,
    pcap: ?*Io.Writer = null,
    pcap_failed: bool = false,
    failed: bool = false,

    pub fn offer(self: *CanLink, from: *CanEnd, t: u64, frame: *const candev.Frame) Allocator.Error!void {
        const bit = self.spec.bitNs();
        const ready = (std.math.divCeil(u64, t, bit) catch unreachable) * bit;
        // Only an end on the bus may offer (a listening one cannot start a
        // transmission): offered otherwise, it is taken back at once.
        const gone: ?u64 = if (from.modeAt(t) == .on) null else t;
        try self.pending.append(self.gpa, .{ .ready = ready, .from = from.index, .seq = from.offers, .key = candev.arbitrationKey(candev.Fields.of(frame)), .frame = frame.*, .gone = gone });
        from.offers += 1;
    }

    /// `from` takes back, at `t`, its frames tagged `tag` (all of them when
    /// null) not taken back already.
    fn withdraw(self: *CanLink, from: *CanEnd, t: u64, tag: ?u8) void {
        for (self.pending.items) |*o| {
            if (o.from != from.index or o.gone != null) continue;
            if (tag) |x| if (o.frame[6] != x) continue;
            o.gone = t;
        }
    }

    /// An abort at `t` (bxCAN's ABRQ) of `from`'s frame tagged `tag`: one
    /// not yet on the bus is confirmed withdrawn, one already on it sent.
    pub fn abort(self: *CanLink, from: *CanEnd, t: u64, tag: u8) void {
        self.withdraw(from, t, tag);
    }

    /// At the boundary `now`: the rounds that begin before it, in time
    /// order. Every offer and mode change made before `now` is in, so a
    /// round beginning before it has all its contenders; it ends at least
    /// the shortest frame later, at or after `now` when the slice is no
    /// longer than the link's latency (docs/link.md's invariant).
    pub fn deliver(self: *CanLink, now: u64) Allocator.Error!void {
        const bit = self.spec.bitNs();
        while (self.pending.items.len > 0) {
            // The next round: the first bit the bus is idle at with an offer
            // ready and not taken back by then.
            var first: ?u64 = null;
            var gone: ?u64 = null;
            for (self.pending.items) |o| {
                const at = @max(self.bus_free, o.ready);
                if (o.contends(at)) first = if (first) |x| @min(x, at) else at;
                if (o.gone) |g| gone = if (gone) |x| @min(x, g) else g;
            }
            // Offers taken back before it (or before `now`, no round
            // sooner) are done first: confirmed a latency later, so at or
            // after the boundary they are learnt at.
            if (gone) |g| if (g < now and (first == null or g <= first.?)) {
                try self.confirmWithdrawn(g);
                continue;
            };
            const s = first orelse break;
            if (s >= now) break;
            var w: ?usize = null;
            for (self.pending.items, 0..) |o, i| {
                if (!o.contends(s)) continue;
                if (w == null or o.beats(self.pending.items[w.?])) w = i;
            }
            const win = self.pending.items[w.?];
            const sender = self.ends[win.from];
            const f = candev.Fields.of(&win.frame);
            const end = s + @as(u64, candev.frameBits(f)) * bit;
            var acked = false;
            for (self.ends) |e| if (e != sender and e.modeAt(s) == .on) {
                acked = true;
            };
            const round = self.rounds;
            self.rounds += 1;
            if (acked) {
                var rx = win.frame;
                rx[5] = 0;
                rx[6] = 0;
                // What the bus carried: no data bytes past the DLC, none of
                // a remote frame's.
                @memset(rx[8 + f.dataLen() ..], 0);
                for (self.ends) |e| if (e != sender and e.modeAt(s) != .off) try self.put(e, end, round, 0, &rx);
                if (self.pcap) |pw| if (!self.pcap_failed) writeCanPcapRecord(pw, s, f) catch {
                    self.pcap_failed = true;
                };
                sender.frames += 1;
                sender.bytes += f.dataLen();
            }
            // One-shot frames are done whether they won or lost.
            var i: usize = 0;
            while (i < self.pending.items.len) {
                const o = self.pending.items[i];
                const won = o.from == win.from and o.seq == win.seq;
                const one_shot = o.frame[5] & candev.Flags.one_shot != 0;
                if (!o.contends(s) or !(won and acked) and !one_shot) {
                    i += 1;
                    continue;
                }
                var conf = o.frame;
                conf[5] = candev.Flags.confirm | if (won) (if (acked) 0 else candev.Flags.no_ack) else candev.Flags.arb_lost;
                // Several confirmations at one end and ns: by their offering order.
                try self.put(self.ends[o.from], end, round, 1 + o.seq, &conf);
                _ = self.pending.orderedRemove(i);
            }
            self.bus_free = end + 3 * bit;
        }
        // Every future round begins at `now` or later: the changes before
        // it are history.
        for (self.ends) |e| {
            e.mode = e.modeAt(now);
            var k: usize = 0;
            while (k < e.changes.items.len and e.changes.items[k].t <= now) k += 1;
            e.changes.replaceRangeAssumeCapacity(0, k, &.{});
        }
        for (self.ends) |e| e.flog.flush(self.gpa, e.member.clock.ticksFor(now + 1));
    }

    /// Confirm the offers taken back at `g`, a latency later (at or after
    /// any boundary the withdrawal is learnt at), after every round before
    /// `g`; at one end by their offering order.
    fn confirmWithdrawn(self: *CanLink, g: u64) Allocator.Error!void {
        const at = g + self.spec.latencyNs();
        var i: usize = 0;
        while (i < self.pending.items.len) {
            const o = self.pending.items[i];
            if (o.gone != g) {
                i += 1;
                continue;
            }
            var conf = o.frame;
            conf[5] = candev.Flags.confirm | candev.Flags.withdrawn;
            try self.put(self.ends[o.from], at, self.rounds, 1 + o.seq, &conf);
            _ = self.pending.orderedRemove(i);
        }
    }

    /// A frame (or confirmation) for `e` at set time `at`.
    fn put(self: *CanLink, e: *CanEnd, at: u64, round: u64, sub: u64, frame: *const candev.Frame) Allocator.Error!void {
        if (e.replaying) return;
        const port = e.port orelse return;
        // A reception is a round's first; confirmations after it, by the
        // offers' sequence (`sub`, 1 on): never the order they sit in.
        const t: netdev.Timed = .{ .at = e.member.clock.ticksFor(at), .ns = at, .ord = round << 32 | (sub & 0xffff_ffff), .data = frame };
        try port.arrive(t);
        if (e.member.peer) |p| try p.wake(t.at);
        try e.flog.add(self.gpa, t);
    }

    /// Start the link's pcap on `w`: nanosecond timestamps, SocketCAN.
    pub fn pcapTo(self: *CanLink, w: *Io.Writer) Io.Writer.Error!void {
        try w.writeInt(u32, 0xa1b23c4d, .little);
        try w.writeInt(u16, 2, .little);
        try w.writeInt(u16, 4, .little);
        try w.writeInt(u32, 0, .little);
        try w.writeInt(u32, 0, .little);
        try w.writeInt(u32, 65535, .little);
        try w.writeInt(u32, 227, .little); // LINKTYPE_CAN_SOCKETCAN
        self.pcap = w;
    }

    /// A frame as SocketCAN's pcap has it: the identifier word big-endian,
    /// the length, three bytes of padding, the data.
    fn writeCanPcapRecord(w: *Io.Writer, ns: u64, f: candev.Fields) Io.Writer.Error!void {
        const n: u32 = @intCast(8 + f.dataLen());
        try w.writeInt(u32, @truncate(ns / std.time.ns_per_s), .little);
        try w.writeInt(u32, @intCast(ns % std.time.ns_per_s), .little);
        try w.writeInt(u32, n, .little);
        try w.writeInt(u32, n, .little);
        try w.writeInt(u32, f.id | (if (f.ext) candev.EFF else 0) | (if (f.rtr) candev.RTR else 0), .big);
        try w.writeByte(f.dlc);
        try w.writeAll(&.{ 0, 0, 0 });
        try w.writeAll(f.data[0..f.dataLen()]);
    }

    fn deinit(self: *CanLink) void {
        self.pending.deinit(self.gpa);
    }
};

/// Options for `Set.init` beyond the link file.
pub const Options = struct {
    /// Overrides the file's quantum (checked against the links the same).
    quantum_ns: ?u64 = null,
    /// The scripted peers, by member (null for a machine and for a peer
    /// not built); none when empty. Made by `Peer.create`, not started:
    /// `startPeers` does that once the set has joined their ends.
    peers: []const ?*Peer = &.{},
};

pub const Set = struct {
    gpa: Allocator,
    file: *const LinkFile,
    members: []Member,
    links: []*UartLink,
    ends: []*End,
    eth_links: []*EthLink = &.{},
    eth_ends: []*EthEnd = &.{},
    can_links: []*CanLink = &.{},
    can_ends: []*CanEnd = &.{},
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
        if (file.stop == .member and file.members[file.stop.member].script != null) {
            diag.set("\"stop\": member \"{s}\" is a scripted peer, which never stops", .{file.members[file.stop.member].name});
            return error.BadSet;
        }
        for (file.members, sessions, self.members, 0..) |spec, s, *m, mi| {
            if (spec.script != null) {
                std.debug.assert(s == null);
                // A peer's clock is set time.
                m.* = .{ .name = spec.name, .s = null, .clock = .{ .tick_ns = 1 }, .peer = if (opts.peers.len > 0) opts.peers[mi] else null };
                continue;
            }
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
        var eth_ends: std.ArrayList(*EthEnd) = .empty;
        errdefer {
            for (eth_ends.items) |e| {
                if (e.port) |p| p.link = null;
                gpa.destroy(e);
            }
            eth_ends.deinit(gpa);
        }
        var eth_links: std.ArrayList(*EthLink) = .empty;
        errdefer {
            for (eth_links.items) |l| {
                gpa.free(l.ends);
                gpa.destroy(l);
            }
            eth_links.deinit(gpa);
        }
        var can_ends: std.ArrayList(*CanEnd) = .empty;
        errdefer {
            for (can_ends.items) |e| {
                if (e.port) |p| p.link = null;
                gpa.destroy(e);
            }
            can_ends.deinit(gpa);
        }
        var can_links: std.ArrayList(*CanLink) = .empty;
        errdefer {
            for (can_links.items) |l| {
                gpa.free(l.ends);
                gpa.destroy(l);
            }
            can_links.deinit(gpa);
        }
        for (file.links) |spec| {
            if (spec.kind == .ethernet or spec.kind == .radio) {
                try self.initEth(spec, &eth_links, &eth_ends, diag);
                continue;
            }
            if (spec.kind == .can) {
                try self.initCan(spec, &can_links, &can_ends, diag);
                continue;
            }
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
                if (e.member.peer) |p| {
                    if (p.uart) {
                        diag.set("{s}:{s}: a scripted peer has one UART end (its dev:console_*), and \"{s}\" has one already", .{ e.member.name, es.device, e.member.name });
                        return error.BadSet;
                    }
                    p.uart = true;
                    p.host.console = &e.tx;
                    p.host.console_in = &e.rx;
                    continue;
                }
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
        // The lists' slices: each taken one freed if a later one fails.
        const eth_l = try eth_links.toOwnedSlice(gpa);
        errdefer {
            for (eth_l) |l| {
                gpa.free(l.ends);
                gpa.destroy(l);
            }
            gpa.free(eth_l);
        }
        const eth_e = try eth_ends.toOwnedSlice(gpa);
        errdefer {
            for (eth_e) |e| {
                if (e.port) |p| p.link = null;
                gpa.destroy(e);
            }
            gpa.free(eth_e);
        }
        const can_l = try can_links.toOwnedSlice(gpa);
        errdefer {
            for (can_l) |l| {
                gpa.free(l.ends);
                gpa.destroy(l);
            }
            gpa.free(can_l);
        }
        const can_e = try can_ends.toOwnedSlice(gpa);
        errdefer {
            for (can_e) |e| {
                if (e.port) |p| p.link = null;
                gpa.destroy(e);
            }
            gpa.free(can_e);
        }
        self.links = try links.toOwnedSlice(gpa);
        self.ends = ends.toOwnedSlice(gpa) catch |e| {
            gpa.free(self.links);
            return e;
        };
        self.eth_links = eth_l;
        self.eth_ends = eth_e;
        self.can_links = can_l;
        self.can_ends = can_e;
        return self;
    }

    /// An Ethernet link's ends: each device's packet port joined to it.
    fn initEth(self: *Set, spec: LinkFile.Link, links: *std.ArrayList(*EthLink), ends: *std.ArrayList(*EthEnd), diag: *Diagnostic) Error!void {
        const gpa = self.gpa;
        const l = try gpa.create(EthLink);
        l.* = .{ .spec = spec, .gpa = gpa };
        l.ends = gpa.alloc(*EthEnd, spec.ends.len) catch |e| {
            gpa.destroy(l);
            return e;
        };
        links.append(gpa, l) catch |e| {
            gpa.free(l.ends);
            gpa.destroy(l);
            return e;
        };
        for (spec.ends, 0..) |es, k| {
            const e = try gpa.create(EthEnd);
            ends.append(gpa, e) catch |err| {
                gpa.destroy(e);
                return err;
            };
            e.* = .{ .link = l, .index = @intCast(k), .member = &self.members[es.member], .device = es.device };
            l.ends[k] = e;
            if (e.member.peer) |p| {
                if (p.net != null) {
                    diag.set("{s}:{s}: a scripted peer has one Ethernet end (its dev:net_*), and \"{s}\" has one already", .{ e.member.name, es.device, e.member.name });
                    return error.BadSet;
                }
                const port = try p.netPort();
                port.linkTo(.{ .ctx = e, .send = EthEnd.hookSend });
                e.port = port;
                continue;
            }
            const s = e.member.s orelse continue;
            const p = for (s.sys.peripherals.items) |p| {
                if (std.mem.eql(u8, p.name, es.device)) break p;
            } else {
                diag.set("{s}:{s}: member \"{s}\"'s machine has no device \"{s}\"", .{ e.member.name, es.device, e.member.name, es.device });
                return error.BadSet;
            };
            const what: []const u8 = if (spec.kind == .radio) "a radio" else "an Ethernet";
            const port = p.instance.host.net orelse {
                diag.set("{s}:{s}: the device has no packet port; {s} link's end needs one (\"net\": {{}} in its machine file)", .{ e.member.name, es.device, what });
                return error.BadSet;
            };
            if (port.hasSource()) {
                diag.set("{s}:{s}: its packet port has a source of its own ({s}); {s} link's end takes its frames from the link", .{ e.member.name, es.device, if (port.loopback) "loopback" else port.spec_backend, what });
                return error.BadSet;
            }
            port.linkTo(.{ .ctx = e, .send = EthEnd.hookSend });
            e.port = port;
            if (spec.kind == .radio or port.wake) e.inst = p.instance;
        }
    }

    /// A CAN link's ends: each device's CAN port joined to the bus.
    fn initCan(self: *Set, spec: LinkFile.Link, links: *std.ArrayList(*CanLink), ends: *std.ArrayList(*CanEnd), diag: *Diagnostic) Error!void {
        const gpa = self.gpa;
        const l = try gpa.create(CanLink);
        l.* = .{ .spec = spec, .gpa = gpa };
        l.ends = gpa.alloc(*CanEnd, spec.ends.len) catch |e| {
            gpa.destroy(l);
            return e;
        };
        links.append(gpa, l) catch |e| {
            gpa.free(l.ends);
            gpa.destroy(l);
            return e;
        };
        for (spec.ends, 0..) |es, k| {
            const e = try gpa.create(CanEnd);
            ends.append(gpa, e) catch |err| {
                gpa.destroy(e);
                return err;
            };
            e.* = .{ .link = l, .index = @intCast(k), .member = &self.members[es.member], .device = es.device };
            l.ends[k] = e;
            if (e.member.peer) |p| {
                if (p.can != null) {
                    diag.set("{s}:{s}: a scripted peer has one CAN end (its dev:can_*), and \"{s}\" has one already", .{ e.member.name, es.device, e.member.name });
                    return error.BadSet;
                }
                const port = try p.canPort();
                e.mode = port.mode;
                port.linkTo(.{ .ctx = e, .send = CanEnd.hookSend, .online = CanEnd.hookOnline, .abort = CanEnd.hookAbort });
                e.port = port;
                continue;
            }
            const s = e.member.s orelse continue;
            const p = for (s.sys.peripherals.items) |p| {
                if (std.mem.eql(u8, p.name, es.device)) break p;
            } else {
                diag.set("{s}:{s}: member \"{s}\"'s machine has no device \"{s}\"", .{ e.member.name, es.device, e.member.name, es.device });
                return error.BadSet;
            };
            const port = p.instance.host.can orelse {
                diag.set("{s}:{s}: the device has no CAN port; a CAN link's end needs one (\"can\": {{}} in its machine file)", .{ e.member.name, es.device });
                return error.BadSet;
            };
            if (port.link != null) {
                diag.set("{s}:{s} is the end of more than one link", .{ e.member.name, es.device });
                return error.BadSet;
            }
            // Where the controller is already (a reset that put it on the
            // bus): from the set's start.
            e.mode = port.mode;
            port.linkTo(.{ .ctx = e, .send = CanEnd.hookSend, .online = CanEnd.hookOnline, .abort = CanEnd.hookAbort });
            e.port = port;
        }
    }

    /// Start every scripted peer: its model's `create` runs, at set time 0,
    /// its ends joined. Once, after `init` (a restore comes after it).
    pub fn startPeers(self: *Set, diag: *Diagnostic) Error!void {
        for (self.members) |*m| {
            const p = m.peer orelse continue;
            var ld: emu.lua_plugin.Diagnostic = .{};
            p.start(&ld) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.PeerFailed => {
                    diag.set("member \"{s}\": {s}", .{ m.name, ld.text() });
                    return error.BadSet;
                },
            };
            if (p.failure.message()) |msg| {
                diag.set("member \"{s}\": {s}", .{ m.name, msg });
                return error.BadSet;
            }
        }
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
        for (self.eth_ends) |e| {
            // The port outlives the set (its session's): unhook it.
            if (e.port) |p| p.link = null;
            e.deinit(gpa);
            gpa.destroy(e);
        }
        for (self.eth_links) |l| {
            l.deinit();
            gpa.free(l.ends);
            gpa.destroy(l);
        }
        gpa.free(self.eth_ends);
        gpa.free(self.eth_links);
        for (self.can_ends) |e| {
            if (e.port) |p| p.link = null;
            e.deinit(gpa);
            gpa.destroy(e);
        }
        for (self.can_links) |l| {
            l.deinit();
            gpa.free(l.ends);
            gpa.destroy(l);
        }
        gpa.free(self.can_ends);
        gpa.free(self.can_links);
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
        try input_log.writeHeader(w, e.member.identity(), e.member.retired());
        e.log = w;
    }

    /// Replay `e`'s arrivals from its link log `bytes` (the member alone):
    /// checked against the member's machine and image.
    pub fn replayFrom(self: *Set, e: *End, bytes: []const u8, diag: *Diagnostic) Error!void {
        var log = try self.takeLog(e.member, bytes, .console, diag);
        errdefer log.deinit(self.gpa);
        e.replay = log;
        e.timeline.deinit();
        e.timeline = try input_log.Timeline.replay(self.gpa, &e.rx, &e.replay.?);
        e.timeline.link = true;
        // The replay reset the stream: it answers through the timeline.
        e.rx.timeline = &e.timeline;
        if (e.member.peer) |p| for (e.replay.?.arrivals) |a| try p.wake(a.key.at);
    }

    /// A link log of `kind` read for `m`, checked against its machine and
    /// image; its set end taken as the replay's.
    fn takeLog(self: *Set, m: *Member, bytes: []const u8, kind: input_log.Kind, diag: *Diagnostic) Error!input_log.Log {
        var d: input_log.Diagnostic = .{};
        var log = input_log.parse(self.gpa, bytes, &d) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                diag.set("{s}", .{d.message()});
                return error.BadSet;
            },
        };
        errdefer log.deinit(self.gpa);
        if (log.kind != kind) {
            const what = struct {
                fn f(k: input_log.Kind) []const u8 {
                    return switch (k) {
                        .frames => "Ethernet frames",
                        .can => "CAN frames",
                        else => "a UART's bytes",
                    };
                }
            }.f;
            diag.set("it is a link log of {s}, and this end's link carries {s}", .{ what(log.kind), what(kind) });
            return error.BadSet;
        }
        if (log.check(m.identity(), &d)) |msg| {
            diag.set("{s}", .{msg});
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
        return log;
    }

    /// The Ethernet end `member:device`, if it is one.
    pub fn ethEnd(self: *Set, member: usize, device: []const u8) ?*EthEnd {
        for (self.eth_ends) |e| if (e.member == &self.members[member] and std.mem.eql(u8, e.device, device)) return e;
        return null;
    }

    /// Write `e`'s arrivals, a frame a record, as a link log to `w`.
    pub fn logEthTo(self: *Set, e: *EthEnd, w: *Io.Writer) Io.Writer.Error!void {
        _ = self;
        try input_log.writeHeaderOf(w, .frames, e.member.identity(), e.member.retired());
        e.log = w;
    }

    /// Replay `e`'s arrivals from its link log `bytes` (the member alone):
    /// every frame into the port's queue at its tick, in the log's order.
    pub fn replayEthFrom(self: *Set, e: *EthEnd, bytes: []const u8, diag: *Diagnostic) Error!void {
        var log = try self.takeLog(e.member, bytes, .frames, diag);
        defer log.deinit(self.gpa);
        const port = e.port.?;
        var start: usize = 0;
        for (log.arrivals, 0..) |a, i| {
            try port.arrive(.{ .at = a.key.at, .ord = i, .data = log.data[start..a.end] });
            if (e.member.peer) |p| try p.wake(a.key.at);
            start = a.end;
        }
        e.wake();
        e.replaying = true;
    }

    /// The CAN end `member:device`, if it is one.
    pub fn canEnd(self: *Set, member: usize, device: []const u8) ?*CanEnd {
        for (self.can_ends) |e| if (e.member == &self.members[member] and std.mem.eql(u8, e.device, device)) return e;
        return null;
    }

    /// Write `e`'s arrivals (frames and confirmations) as a link log to `w`.
    pub fn logCanTo(self: *Set, e: *CanEnd, w: *Io.Writer) Io.Writer.Error!void {
        _ = self;
        try input_log.writeHeaderOf(w, .can, e.member.identity(), e.member.retired());
        e.flog.log = w;
    }

    /// Replay `e`'s arrivals from its link log `bytes` (the member alone).
    pub fn replayCanFrom(self: *Set, e: *CanEnd, bytes: []const u8, diag: *Diagnostic) Error!void {
        var log = try self.takeLog(e.member, bytes, .can, diag);
        defer log.deinit(self.gpa);
        const port = e.port.?;
        var start: usize = 0;
        for (log.arrivals, 0..) |a, i| {
            if (a.end - start != candev.FRAME_LEN) {
                diag.set("record {d} of the link log is {d} bytes, not a CAN frame's 16", .{ i, a.end - start });
                return error.BadSet;
            }
            try port.arrive(.{ .at = a.key.at, .ord = i, .data = log.data[start..a.end] });
            if (e.member.peer) |p| try p.wake(a.key.at);
            start = a.end;
        }
        e.replaying = true;
    }

    /// One slice: every member that has not stopped runs to the slice's end
    /// (`until`, set time), in the file's order -- a scripted peer handles
    /// its events before it; then the links carry what was sent.
    pub fn step(self: *Set, until: u64) session_mod.RunError!void {
        for (self.members) |*m| {
            if (m.stop != null) continue;
            if (m.peer) |p| {
                p.runUntil(until);
                // A script's error stops the set, as a plugin's stops a
                // machine.
                if (p.failure.message()) |msg| {
                    m.stop = .{ .plugin_error = msg };
                    m.stop_ns = self.stopAt(until);
                }
                continue;
            }
            const s = m.s orelse continue;
            const st = try s.runUntil(m.clock.ticksFor(until));
            if (st != .max_insns) {
                m.stop = st;
                m.stop_ns = self.stopAt(until);
            }
        }
        self.now_ns = until;
        for (self.links) |l| try l.deliver(&self.scratch);
        for (self.eth_links) |l| {
            if (l.failed) return error.OutOfMemory;
            try l.deliver(until);
        }
        for (self.can_links) |l| {
            if (l.failed) return error.OutOfMemory;
            try l.deliver(until);
        }
    }

    /// The boundary a stop in the slice ending at `until` is seen at:
    /// `until` on the slice's grid, the next multiple of the slice when
    /// `--max-time` (or a replay's end) cut the slice short of it -- where
    /// the run not cut would have its boundary.
    fn stopAt(self: *const Set, until: u64) u64 {
        const q = self.quantum_ns;
        return (std.math.divCeil(u64, until, q) catch unreachable) *| q;
    }

    /// Has the set seen `m` stop (its stop's boundary reached)?
    fn seenStopped(self: *const Set, m: *const Member) bool {
        return m.stop != null and m.stop_ns <= self.now_ns;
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
            // The next boundary on the slice's grid: now + Q from a boundary
            // on it; sooner from one off it (a set stopped at --max-time
            // and saved there, then restored: its later boundaries, and so
            // where it ends, are the uncut run's).
            var until = (self.now_ns / self.quantum_ns +| 1) *| self.quantum_ns;
            if (max_time) |mt| until = @min(until, mt);
            if (self.replay_end) |e| until = @min(until, e.ns);
            try self.step(until);
        }
    }

    /// Each link log's last record: where and why the set ended, so a
    /// member replayed alone stops there (`--replay-member`).
    pub fn endLogs(self: *Set, ended: Ended) void {
        const se: input_log.SetEnd = .{ .ns = self.now_ns, .why = @intFromEnum(ended) };
        for (self.ends) |e| if (e.log) |w| if (!e.log_failed) {
            input_log.writeSetEnd(w, se) catch {
                e.log_failed = true;
            };
        };
        // Ethernet: the pcaps' last frames, those that left before the end
        // (one still queued behind a busy line never went on the wire in
        // a slice the set ran); the logs' arrivals the members could still
        // see (a frame arriving after the end never reached its member),
        // then the end.
        for (self.eth_links) |l| l.flush(self.now_ns);
        for (self.eth_ends) |e| if (e.log) |w| {
            e.flushLog(self.now_ns + 1);
            if (!e.log_failed) input_log.writeSetEnd(w, se) catch {
                e.log_failed = true;
            };
        };
        // CAN: the pcaps hold the frames of the rounds begun before the
        // end already; the logs as Ethernet's.
        for (self.can_ends) |e| if (e.flog.log) |w| {
            e.flog.flush(self.gpa, e.member.clock.ticksFor(self.now_ns + 1));
            if (!e.flog.failed) input_log.writeSetEnd(w, se) catch {
                e.flog.failed = true;
            };
        };
    }

    fn stopRuleMet(self: *Set) bool {
        var any = false;
        var all = true;
        var machines: usize = 0;
        for (self.members) |*m| {
            // A peer stops only by its script's error, which ends the set
            // whatever the rule; else it has no say in it.
            if (m.peer != null and self.seenStopped(m)) return true;
            if (m.s == null) continue;
            machines += 1;
            // A member replayed alone ends when it stops: its boundary is
            // the set's recorded end, or none.
            if (if (self.replaying) m.stop != null else self.seenStopped(m)) any = true else all = false;
        }
        // Replayed alone: the other members are not there, so no rule
        // about them can be judged; the member stopping ends it, and the
        // set's recorded end does (`run`) -- a peer's only end, so one
        // whose logs record none does not start.
        if (self.replaying) return if (machines > 0) all else self.replay_end == null;
        return switch (self.file.stop) {
            .any => any,
            .all => all and machines > 0,
            .member => |i| self.members[i].s == null or self.seenStopped(&self.members[i]),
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
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "wifi", "ends": ["a:u0", "a:u1"]}]}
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

test "an Ethernet link file: a hub's ends, the rate, the latency of the shortest frame (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    const text =
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i", "hz": 25000000}, "b": {"machine": "m", "image": "j", "hz": 25000000},
        \\                        "c": {"machine": "m", "image": "k", "hz": 25000000}},
        \\ "links": [{"kind": "ethernet", "ends": ["a:eth", "b:eth", "c:eth"], "pcap": "w.pcap"},
        \\           {"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200}]}
    ;
    var lf = try LinkFile.parse(gpa, text, "dir", &d);
    defer lf.deinit();
    try testing.expectEqual(@as(usize, 3), lf.links[0].ends.len);
    try testing.expectEqual(@as(u64, 100_000_000), lf.links[0].rate);
    try testing.expectEqualStrings("dir/w.pcap", lf.links[0].pcap.?);
    // 100 Mb/s: preamble, 60 bytes, FCS and gap -- 84 bytes, 6.72 us.
    try testing.expectEqual(@as(u64, 6_720), lf.links[0].latencyNs());
    try testing.expectEqual(@as(u64, 6_720), lf.quantum());
    try testing.expectEqual(@as(u64, 6_720), lf.links[0].wireNs(42));
    try testing.expectEqual(@as(u64, 123_040), lf.links[0].wireNs(1514));
    const said = [_]struct { []const u8, []const u8 }{
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "ethernet", "ends": ["a:eth"]}]}
            ,
            "two ends or more",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "ethernet", "ends": ["a:e0", "a:e1"], "baud": 9600}]}
            ,
            "\"rate\"",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "uart", "ends": ["a:u0", "a:u1"], "rate": 9600}]}
            ,
            "\"baud\"",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "ethernet", "ends": ["a:e0", "a:e1"], "rate": 0}]}
            ,
            "rate",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "ethernet", "ends": ["a:e0", "a:e1", "a:e0"]}]}
            ,
            "itself",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "quantum": 6721, "links": [{"kind": "ethernet", "ends": ["a:e0", "a:e1"]}]}
            ,
            "latency",
        },
    };
    for (said) |c| {
        try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa, c[0], "", &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), c[1]) != null);
    }
}

/// A three-end hub with no sessions (the members' clocks only): its ends'
/// ports, and b's link log written to `log`.
pub const TestHub = struct {
    members: [3]Member,
    ends: [3]EthEnd,
    end_ptrs: [3]*EthEnd,
    ports: [3]*netdev.Port,
    link: EthLink,
    log: Io.Writer.Allocating,

    pub fn init(self: *TestHub, gpa: Allocator) !void {
        self.link = .{ .spec = .{ .kind = .ethernet, .ends = &.{} }, .gpa = gpa };
        self.log = .init(gpa);
        for (0..3) |i| {
            self.members[i] = .{ .name = "m", .s = null, .clock = .{ .hz = 25_000_000 } };
            self.ports[i] = try netdev.Port.create(gpa, null, ".", .{});
            self.ends[i] = .{ .link = &self.link, .index = @intCast(i), .member = &self.members[i], .device = "eth", .port = self.ports[i] };
            self.ports[i].linkTo(.{ .ctx = &self.ends[i], .send = EthEnd.hookSend });
            self.end_ptrs[i] = &self.ends[i];
        }
        self.link.ends = &self.end_ptrs;
        self.ends[1].log = &self.log.writer;
    }

    pub fn deinit(self: *TestHub, gpa: Allocator) void {
        self.link.deinit();
        for (&self.ends) |*e| e.deinit(gpa);
        for (self.ports) |p| p.destroy();
        self.log.deinit();
    }
};

test "an Ethernet hub: a frame's order at its receiver and in its log do not depend on the boundary that put it in" {
    // PLAN.md M33 FT-12: a's long frame holds its line, so its short one
    // leaves behind it and arrives after c's, which was sent later -- and,
    // with short slices, put in at a later boundary.
    const gpa = testing.allocator;
    var logs: [2][]u8 = undefined;
    for (0..2) |case| {
        var h: TestHub = undefined;
        try h.init(gpa);
        defer h.deinit(gpa);
        const big = [_]u8{0xaa} ** 1514;
        try h.link.depart(&h.ends[0], 0, &big); // leaves at 0, arrives at 123040
        try h.link.depart(&h.ends[0], 10, "a-short"); // leaves at 123040, arrives at 129760
        if (case == 1) try h.link.deliver(100);
        try h.link.depart(&h.ends[2], 122_000, "c-short"); // arrives at 128720
        try h.link.deliver(122_500);
        try testing.expectEqual(@as(u64, 129_760), h.ends[0].free_at);
        var input: InputStream = .{};
        const p = h.ports[1];
        // 25 MHz: 40 ns a tick. Nothing before the first arrival's tick.
        try testing.expect(!p.pending(3075, &input));
        try testing.expectEqual(@as(usize, 1514), p.recv(3076, &input).?.len);
        try testing.expect(p.recv(3217, &input) == null);
        try testing.expectEqualStrings("c-short", p.recv(3218, &input).?);
        try testing.expectEqualStrings("a-short", p.recv(3244, &input).?);
        // c got a's two; a got c's; nobody got its own.
        try testing.expectEqual(@as(usize, 2), h.ports[2].timed.items.len);
        try testing.expectEqual(@as(usize, 1), h.ports[0].timed.items.len);
        h.ends[1].flushLog(null);
        logs[case] = try gpa.dupe(u8, h.log.written());
    }
    defer for (logs) |l| gpa.free(l);
    try testing.expectEqualSlices(u8, logs[0], logs[1]);
    // Three 'A' records, keyed by b's ticks of arrival.
    try testing.expectEqual(@as(usize, 3 * (17 + 4) + 1514 + 7 + 7), logs[0].len);
    try testing.expectEqual(@as(u64, 3218), std.mem.readInt(u64, logs[0][21 + 1514 + 1 ..][0..8], .little));
}

test "a set's end writes to an Ethernet link's pcap only the frames that left before it" {
    // PLAN.md M33 FT-12 (Ethernet's proofreading): a frame queued behind a
    // long one leaves after the set's end, so it never went on the wire.
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    var lf = try LinkFile.parse(gpa,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i", "hz": 25000000}, "b": {"machine": "m", "image": "j", "hz": 25000000}},
        \\ "links": [{"kind": "ethernet", "ends": ["a:eth", "b:eth"]}]}
    , "", &d);
    defer lf.deinit();
    const set = try Set.init(gpa, &lf, &.{ null, null }, .{}, &d);
    defer set.deinit();
    var pcap: Io.Writer.Allocating = .init(gpa);
    defer pcap.deinit();
    const l = set.eth_links[0];
    try l.pcapTo(&pcap.writer);
    const big = [_]u8{0xaa} ** 1514;
    try l.depart(l.ends[0], 0, &big); // leaves at 0, the line busy to 123040
    try l.depart(l.ends[0], 10, "a-short"); // leaves at 123040
    try set.step(100_000);
    set.endLogs(.max_time);
    try testing.expectEqual(@as(usize, 24 + 16 + 1514), pcap.written().len);
}

test "a radio link file: ends on one medium, loss and seed, the slice shorter than the shortest sync time (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    var lf = try LinkFile.parse(gpa,
        \\{"link": 1, "quantum": "auto",
        \\ "members": {"a": {"machine": "m", "image": "i", "hz": 64000000}, "b": {"machine": "m", "image": "j", "hz": 64000000},
        \\             "c": {"machine": "m", "image": "k", "hz": 64000000}},
        \\ "links": [{"kind": "radio", "ends": ["a:radio", "b:radio", "c:radio"], "loss": 0.25, "seed": 7, "pcap": "air.pcap"}]}
    , "/d", &d);
    defer lf.deinit();
    const l = lf.links[0];
    try testing.expectEqual(LinkFile.Kind.radio, l.kind);
    try testing.expectEqual(@as(usize, 3), l.ends.len);
    try testing.expectEqual(@as(u32, 250_000), l.loss_ppm);
    try testing.expectEqual(@as(u64, 7), l.seed);
    try testing.expectEqualStrings("/d/air.pcap", l.pcap.?);
    // 24 us from a 2 Mb/s frame's first bit to its ADDRESS, less 8 us for
    // a START its model hears of a block late.
    try testing.expectEqual(@as(u64, 16_000), l.latencyNs());
    try testing.expectEqual(@as(u64, 16_000), lf.quantum());
    try testing.expectEqual(@as(u64, 40_000), radio.syncNs(radio.header(&(.{ 0x62, 9, 0, 0 } ++ .{0} ** 8)).?));
    try testing.expectEqual(@as(u64, 24_000), radio.syncNs(radio.header(&(.{ 0x62, 9, 1, 0 } ++ .{0} ** 8)).?));
    // A Nordic frame says its own: one preamble byte and three of address at 2 Mb/s.
    try testing.expectEqual(@as(u64, 16_000), radio.syncNs(radio.header(&(.{ 0x62, 9, 3, (1 << 4) | (3 << 1) } ++ .{0} ** 8)).?));

    const bad = [_][2][]const u8{
        .{ "\"links\": [{\"kind\": \"radio\", \"ends\": [\"a:radio\"]}]", "two ends or more" },
        .{ "\"links\": [{\"kind\": \"radio\", \"ends\": [\"a:radio\", \"b:radio\"], \"baud\": 9600}]", "no \"baud\"" },
        .{ "\"links\": [{\"kind\": \"radio\", \"ends\": [\"a:radio\", \"b:radio\"], \"delay_ns\": 5}]", "no \"delay_ns\"" },
        .{ "\"links\": [{\"kind\": \"radio\", \"ends\": [\"a:radio\", \"b:radio\"], \"loss\": 1.5}]", "a probability" },
        .{ "\"links\": [{\"kind\": \"ethernet\", \"ends\": [\"a:eth\", \"b:eth\"], \"loss\": 0.5}]", "a radio link's" },
        .{ "\"quantum\": 20000, \"links\": [{\"kind\": \"radio\", \"ends\": [\"a:radio\", \"b:radio\"]}]", "longer than link 0's latency" },
    };
    for (bad) |c| {
        var buf: [512]u8 = undefined;
        const text = try std.fmt.bufPrint(&buf, "{{\"link\": 1, \"members\": {{\"a\": {{\"machine\": \"m\", \"image\": \"i\"}}, \"b\": {{\"machine\": \"m\", \"image\": \"i\"}}}}, {s}}}", .{c[0]});
        try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa, text, "", &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), c[1]) != null);
    }
}

test "a radio frame: BLE's channels by frequency and its whitening sequence (Core 5.4 Vol 6 Part B 1.4.1, 3.2)" {
    try testing.expectEqual(@as(?u8, 37), radio.bleChannel(2402));
    try testing.expectEqual(@as(?u8, 0), radio.bleChannel(2404));
    try testing.expectEqual(@as(?u8, 10), radio.bleChannel(2424));
    try testing.expectEqual(@as(?u8, 38), radio.bleChannel(2426));
    try testing.expectEqual(@as(?u8, 11), radio.bleChannel(2428));
    try testing.expectEqual(@as(?u8, 36), radio.bleChannel(2478));
    try testing.expectEqual(@as(?u8, 39), radio.bleChannel(2480));
    try testing.expectEqual(@as(?u8, null), radio.bleChannel(2405));
    try testing.expectEqual(@as(?u8, null), radio.bleChannel(2360));
    // The sequence itself (zeros whitened) for channel 37: the bytes the
    // specification's register gives written out position by position
    // (position 0 a one, 1 to 6 the channel index from its top bit, the
    // output position 6; lua_plugin.zig's RadioBench.whiten is that form).
    var z = [_]u8{0} ** 8;
    radio.whiten(37, &z);
    try testing.expectEqualSlices(u8, &.{ 0x8d, 0xd2, 0x57, 0xa1, 0x3d, 0xa7, 0x66, 0xb0 }, &z);
    radio.whiten(37, &z);
    try testing.expectEqualSlices(u8, &(.{0} ** 8), &z);
}

/// A radio frame as a model sends it.
fn testRadioFrame(buf: []u8, mhz: u16, mode: u16, start: u64, air: []const u8) []u8 {
    std.mem.writeInt(u16, buf[0..2], mhz, .little);
    buf[2] = @truncate(mode);
    buf[3] = @truncate(mode >> 8); // the flags, for a test that wants them
    std.mem.writeInt(u64, buf[4..12], start, .little);
    @memcpy(buf[12..][0..air.len], air);
    return buf[0 .. 12 + air.len];
}

test "a radio link: a frame leaves at its header's tick, waits for no line and arrives at every other end at its ADDRESS time; the same at one boundary or two (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var logs: [2][]u8 = undefined;
    for (0..2) |case| {
        var h: TestHub = undefined;
        try h.init(gpa);
        defer h.deinit(gpa);
        h.link.spec.kind = .radio;
        var b0: [64]u8 = undefined;
        var b1: [64]u8 = undefined;
        var b2: [64]u8 = undefined;
        // 25 MHz: 40 ns a tick. a's frame starts at tick 1000 (40000 ns),
        // handed over 4 ticks later: it leaves at 40000 and its ADDRESS
        // is 40 us on, tick 2000.
        try h.link.depart(&h.ends[0], 40_160, testRadioFrame(&b0, 2402, 0, 1000, "\xd6\xbe\x89\x8e-one-"));
        // a again at once, while the first is on air (no line to wait
        // for), and c over both at 2 Mb/s: 24 us to its ADDRESS.
        try h.link.depart(&h.ends[0], 40_200, testRadioFrame(&b1, 2402, 0, 1001, "\xd6\xbe\x89\x8e-two-"));
        if (case == 1) try h.link.deliver(48_000);
        try h.link.depart(&h.ends[2], 50_000, testRadioFrame(&b2, 2426, 1, 1250, "\xd6\xbe\x89\x8e-c-"));
        try h.link.deliver(64_000);
        try testing.expectEqual(@as(u64, 0), h.ends[0].free_at);
        var input: InputStream = .{};
        const p = h.ports[1];
        // b: c's first (50000 + 24000 ns: tick 1850), then a's two.
        try testing.expectEqual(@as(usize, 3), p.timed.items.len);
        try testing.expectEqual(@as(u64, 1850), p.timed.items[0].at);
        try testing.expect(!p.pending(1849, &input));
        try testing.expectEqualStrings("-c-", p.recv(1850, &input).?[16..]);
        try testing.expect(p.recv(1999, &input) == null);
        try testing.expectEqualStrings("-one-", p.recv(2000, &input).?[16..]);
        try testing.expectEqualStrings("-two-", p.recv(2001, &input).?[16..]);
        try testing.expectEqual(@as(usize, 2), h.ports[2].timed.items.len);
        try testing.expectEqual(@as(usize, 1), h.ports[0].timed.items.len);
        try testing.expectEqual(@as(u64, 2), h.ends[0].frames);
        try testing.expectEqual(@as(u64, 18), h.ends[0].bytes);
        h.ends[1].flushLog(null);
        logs[case] = try gpa.dupe(u8, h.log.written());
    }
    defer for (logs) |l| gpa.free(l);
    try testing.expectEqualSlices(u8, logs[0], logs[1]);
}

test "a radio link: a header's tick is believed only within 8 us of the hand-over; no header, no frame; loss by the seed (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var h: TestHub = undefined;
    try h.init(gpa);
    defer h.deinit(gpa);
    h.link.spec.kind = .radio;
    var b: [64]u8 = undefined;
    // Long before: 8 us before at most, so its ADDRESS (40 us on) is past
    // the boundary of the slice that handed it over.
    try h.link.depart(&h.ends[0], 100_000, testRadioFrame(&b, 2402, 0, 0, "\xd6\xbe\x89\x8e"));
    try testing.expectEqual(@as(u64, 92_000), h.link.wire.items[0].leave);
    try testing.expectEqual(@as(u64, 132_000), h.link.wire.items[0].at);
    // Far in the future: 8 us after at most. A chain delay after the
    // hand-over (tick 2515 is 100600 ns): as it says.
    try h.link.depart(&h.ends[0], 100_000, testRadioFrame(&b, 2402, 1, 1 << 40, "\xd6\xbe\x89\x8e"));
    try testing.expectEqual(@as(u64, 108_000), h.link.wire.items[1].leave);
    try testing.expectEqual(@as(u64, 132_000), h.link.wire.items[1].at);
    try h.link.depart(&h.ends[0], 100_000, testRadioFrame(&b, 2402, 1, 2515, "\xd6\xbe\x89\x8e"));
    try testing.expectEqual(@as(u64, 100_600), h.link.wire.items[2].leave);
    // The two that were moved are counted, the one believed is not
    // (PLAN.md M33 FT-12 proofreading 6).
    try testing.expectEqual(@as(u64, 1), h.link.late);
    try testing.expectEqual(@as(u64, 1), h.link.early);
    // A sync shorter than the slice allows for (2 Mb/s, one preamble
    // byte and two of address: 12 us) arrives at the least, 24 us.
    try h.link.depart(&h.ends[0], 100_000, testRadioFrame(&b, 2402, 3 | (((1 << 4) | (2 << 1)) << 8), 2500, "\xd6\xbe"));
    try testing.expectEqual(@as(u64, 124_000), h.link.wire.items[3].at);
    gpa.free(h.link.wire.orderedRemove(3).data);
    gpa.free(h.link.wire.orderedRemove(2).data);
    try h.link.depart(&h.ends[0], 100_000, "short");
    try testing.expectEqual(@as(u64, 1), h.link.malformed);
    try testing.expectEqual(@as(usize, 2), h.link.wire.items.len);
    try h.link.deliver(116_000);
    try testing.expectEqual(@as(usize, 2), h.ports[1].timed.items.len);
    // Every frame lost: nobody gets any. Half of them: the same ones for
    // the same seed, others for another, and about half.
    h.link.spec.loss_ppm = 1_000_000;
    try h.link.depart(&h.ends[0], 200_000, testRadioFrame(&b, 2402, 0, 5000, "\xd6\xbe\x89\x8e"));
    try h.link.deliver(216_000);
    try testing.expectEqual(@as(usize, 2), h.ports[1].timed.items.len);
    var spec = h.link.spec;
    spec.loss_ppm = 500_000;
    var n: usize = 0;
    var other: usize = 0;
    for (0..1000) |seq| {
        const lost = radio.lost(spec, 0, seq, 1);
        try testing.expectEqual(lost, radio.lost(spec, 0, seq, 1));
        if (lost) n += 1;
        var s2 = spec;
        s2.seed = 2;
        if (radio.lost(s2, 0, seq, 1) != lost) other += 1;
    }
    try testing.expect(n > 400 and n < 600);
    try testing.expect(other > 300);
}

test "a radio link's pcap: LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR, the channel of the frequency, the PDU and CRC dewhitened (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var h: TestHub = undefined;
    try h.init(gpa);
    defer h.deinit(gpa);
    h.link.spec.kind = .radio;
    var pcap: Io.Writer.Allocating = .init(gpa);
    defer pcap.deinit();
    try h.link.pcapTo(&pcap.writer);
    // An advertising PDU and a CRC, whitened for channel 38 (2426 MHz).
    var air = [_]u8{ 0xd6, 0xbe, 0x89, 0x8e, 0x42, 0x02, 0xaa, 0xbb, 0x11, 0x22, 0x33 };
    radio.whiten(38, air[4..]);
    var b: [64]u8 = undefined;
    // (0x100: the header's flags say whitened.)
    try h.link.depart(&h.ends[0], 2_000_000_100, testRadioFrame(&b, 2426, 0x100, 50_000_000, &air));
    // The same bytes sent unwhitened (a test mode: PCNF1.WHITEEN off) are
    // written as they are; a Nordic-mode frame is not Bluetooth: no record
    // (PLAN.md M33 FT-12 proofreading 7).
    var b2: [64]u8 = undefined;
    try h.link.depart(&h.ends[0], 2_000_100_000, testRadioFrame(&b2, 2426, 0, 50_002_500, &air));
    try h.link.depart(&h.ends[0], 2_000_200_000, testRadioFrame(&b2, 2426, 2, 50_005_000, &air));
    try h.link.deliver(2_000_416_000);
    h.link.flush(null);
    const all = pcap.written();
    try testing.expectEqual(@as(usize, 24 + 2 * (16 + 10 + 11)), all.len);
    const plain = all[24 + 16 + 10 + 11 + 16 ..];
    try testing.expectEqual(@as(u16, 0x0011), std.mem.readInt(u16, plain[8..10], .little));
    try testing.expectEqualSlices(u8, &air, plain[10..]);
    const w = all[0 .. 24 + 16 + 10 + 11];
    try testing.expectEqual(@as(u32, 256), std.mem.readInt(u32, w[20..24], .little));
    try testing.expectEqual(@as(usize, 24 + 16 + 10 + 11), w.len);
    // 50000000 ticks at 25 MHz: 2 s.
    try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, w[24..28], .little));
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, w[28..32], .little));
    try testing.expectEqual(@as(u32, 21), std.mem.readInt(u32, w[32..36], .little));
    const rec = w[40..];
    try testing.expectEqual(@as(u8, 12), rec[0]); // (2426 - 2402) / 2
    try testing.expectEqualSlices(u8, &.{ 0xd6, 0xbe, 0x89, 0x8e }, rec[4..8]);
    try testing.expectEqual(@as(u16, 0x0011), std.mem.readInt(u16, rec[8..10], .little));
    try testing.expectEqualSlices(u8, &.{ 0xd6, 0xbe, 0x89, 0x8e, 0x42, 0x02, 0xaa, 0xbb, 0x11, 0x22, 0x33 }, rec[10..]);
}

test "a radio link's IEEE 802.15.4 frame arrives 24 us after its first bit; \"pcap_154\" is LINKTYPE_IEEE802_15_4_WITHFCS with the PSDU (PLAN.md M33 FT-12 stage 5)" {
    const gpa = testing.allocator;
    var h: TestHub = undefined;
    try h.init(gpa);
    defer h.deinit(gpa);
    h.link.spec.kind = .radio;
    h.link.spec.pcap_154 = true;
    var pcap: Io.Writer.Allocating = .init(gpa);
    defer pcap.deinit();
    try h.link.pcapTo(&pcap.writer);
    // An ACK: SFD, PHR 5, frame control 0x0002, sequence number 0x3a, FCS.
    const air = [_]u8{ 0xa7, 0x05, 0x02, 0x00, 0x3a, 0x12, 0x34 };
    var b: [64]u8 = undefined;
    // Mode 4, not whitened, one address byte, four of preamble; first bit
    // at tick 2500 of 25 MHz, 100 us.
    const flags: u16 = ((4 << 4) | (1 << 1)) << 8;
    const f = testRadioFrame(&b, 2480, 4 | flags, 2500, &air);
    try testing.expectEqual(@as(u64, 32_000), radio.byteNs(.ieee802154));
    try testing.expectEqual(@as(u64, 160_000), radio.syncNs(radio.header(f).?));
    // Flags 0 are the mode's own lengths: the same frame.
    var b0: [64]u8 = undefined;
    try testing.expectEqual(@as(u64, 160_000), radio.syncNs(radio.header(testRadioFrame(&b0, 2480, 4, 2500, &air)).?));
    try h.link.depart(&h.ends[0], 100_000, f);
    try testing.expectEqual(@as(u64, 100_000), h.link.wire.items[0].leave);
    // Not at the SFD's end, 260 us: at the first bit and 24 us.
    try testing.expectEqual(@as(u64, 124_000), h.link.wire.items[0].at);
    // A BLE frame on the same frequency is not in this capture.
    var b2: [64]u8 = undefined;
    try h.link.depart(&h.ends[0], 500_000, testRadioFrame(&b2, 2480, 0, 12_500, "\xd6\xbe\x89\x8e\x00\x00"));
    try testing.expectEqual(@as(u64, 540_000), h.link.wire.items[1].at);
    try h.link.deliver(600_000);
    try testing.expectEqual(@as(usize, 2), h.ports[1].timed.items.len);
    try testing.expectEqual(@as(u64, 124_000), h.ports[1].timed.items[0].ns);
    h.link.flush(null);
    const all = pcap.written();
    try testing.expectEqual(@as(usize, 24 + 16 + 5), all.len);
    try testing.expectEqual(@as(u32, 195), std.mem.readInt(u32, all[20..24], .little));
    try testing.expectEqual(@as(u32, 100_000), std.mem.readInt(u32, all[28..32], .little));
    try testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, all[32..36], .little));
    try testing.expectEqualSlices(u8, air[2..], all[40..]);
    // The link file: one capture a link, a radio link's key.
    var d: Diagnostic = .{};
    var lf = try LinkFile.parse(gpa,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i", "hz": 64000000}, "b": {"machine": "m", "image": "j", "hz": 64000000}},
        \\ "links": [{"kind": "radio", "ends": ["a:radio", "b:radio"], "pcap_154": "air.pcap"}]}
    , "/d", &d);
    defer lf.deinit();
    try testing.expect(lf.links[0].pcap_154);
    try testing.expectEqualStrings("/d/air.pcap", lf.links[0].pcap.?);
    try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i", "hz": 64000000}, "b": {"machine": "m", "image": "j", "hz": 64000000}},
        \\ "links": [{"kind": "radio", "ends": ["a:radio", "b:radio"], "pcap": "b.pcap", "pcap_154": "air.pcap"}]}
    , "/d", &d));
    try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}, "b": {"machine": "m", "image": "j"}},
        \\ "links": [{"kind": "ethernet", "ends": ["a:eth", "b:eth"], "pcap_154": "air.pcap"}]}
    , "/d", &d));
}

test "a CAN link file: ends on a bus, the bit rate, the latency of the shortest frame (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var d: Diagnostic = .{};
    var lf = try LinkFile.parse(gpa,
        \\{"link": 1, "members": {"a": {"machine": "m", "image": "i", "hz": 168000000}, "b": {"machine": "m", "image": "j", "hz": 168000000},
        \\                        "c": {"machine": "m", "image": "k", "hz": 168000000}},
        \\ "links": [{"kind": "can", "ends": ["a:can1", "b:can1", "c:can1"], "pcap": "bus.pcap"}]}
    , "dir", &d);
    defer lf.deinit();
    try testing.expectEqual(LinkFile.Kind.can, lf.links[0].kind);
    try testing.expectEqual(@as(u64, 500_000), lf.links[0].bitrate);
    try testing.expectEqualStrings("dir/bus.pcap", lf.links[0].pcap.?);
    // 500 kb/s: 2 us a bit, 44 bits.
    try testing.expectEqual(@as(u64, 88_000), lf.quantum());
    const said = [_]struct { []const u8, []const u8 }{
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "can", "ends": ["a:c"]}]}
            ,
            "two ends or more",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "can", "ends": ["a:c", "a:d"], "baud": 9600}]}
            ,
            "\"bitrate\"",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "can", "ends": ["a:c", "a:d"], "delay_ns": 5}]}
            ,
            "propagation",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "can", "ends": ["a:c", "a:d"], "bitrate": 2000000}]}
            ,
            "1 Mb/s",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "links": [{"kind": "uart", "ends": ["a:c", "a:d"], "bitrate": 500000}]}
            ,
            "CAN link's",
        },
        .{
            \\{"link": 1, "members": {"a": {"machine": "m", "image": "i"}}, "quantum": 88001, "links": [{"kind": "can", "ends": ["a:c", "a:d"]}]}
            ,
            "latency",
        },
    };
    for (said) |c| {
        try testing.expectError(error.BadLinkFile, LinkFile.parse(gpa, c[0], "", &d));
        try testing.expect(std.mem.indexOf(u8, d.message(), c[1]) != null);
    }
}

/// A CAN bus of three ends with no sessions (the members' clocks only, 25
/// MHz: 40 ns a tick), 500 kb/s; every end's link log and the pcap written.
pub const TestBus = struct {
    members: [3]Member,
    ends: [3]CanEnd,
    end_ptrs: [3]*CanEnd,
    ports: [3]*candev.Port,
    link: CanLink,
    logs: [3]Io.Writer.Allocating,
    pcap: Io.Writer.Allocating,

    pub fn init(self: *TestBus, gpa: Allocator) !void {
        self.link = .{ .spec = .{ .kind = .can, .ends = &.{} }, .gpa = gpa };
        self.pcap = .init(gpa);
        try self.link.pcapTo(&self.pcap.writer);
        for (0..3) |i| {
            self.members[i] = .{ .name = "m", .s = null, .clock = .{ .hz = 25_000_000 } };
            self.ports[i] = try candev.Port.create(gpa);
            self.ends[i] = .{ .link = &self.link, .index = @intCast(i), .member = &self.members[i], .device = "can1", .port = self.ports[i] };
            self.end_ptrs[i] = &self.ends[i];
            self.logs[i] = .init(gpa);
            self.ends[i].flog.log = &self.logs[i].writer;
        }
        self.link.ends = &self.end_ptrs;
    }

    pub fn deinit(self: *TestBus, gpa: Allocator) void {
        self.link.deinit();
        for (&self.ends) |*e| e.deinit(gpa);
        for (self.ports) |p| p.destroy();
        for (&self.logs) |*l| l.deinit();
        self.pcap.deinit();
    }

    pub fn frame(id: u32, data: []const u8) candev.Frame {
        return candev.make(id, id > 0x7ff, false, data, @intCast(data.len), 0, 0);
    }

    /// The (ns, id, flags) of what `e` was given, in order.
    pub fn got(self: *TestBus, e: usize, out: [][3]u64) usize {
        for (self.ports[e].timed.items, 0..) |t, i| {
            const f = candev.Fields.of(t.data[0..16]);
            out[i] = .{ t.ns, f.id, f.flags };
        }
        return self.ports[e].timed.items.len;
    }
};

test "a CAN bus: the lowest identifier wins a bit time's arbitration, the losers follow it after the intermission" {
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    for (&b.ends) |*e| e.mode = .on;
    // All three offered within the first bit (2000 ns): ready at 2000.
    try b.link.offer(&b.ends[0], 100, &TestBus.frame(0x123, &.{ 0x11, 0x22, 0x33, 0x44 }));
    try b.link.offer(&b.ends[1], 1999, &TestBus.frame(0x0f0, &.{ 0xde, 0xad, 0xbe, 0xef }));
    try b.link.offer(&b.ends[2], 1500, &TestBus.frame(0x7ff, &.{}));
    // Nothing begins at or after a boundary: at 2000, no round yet.
    try b.link.deliver(2000);
    try testing.expectEqual(@as(usize, 0), b.ports[0].timed.items.len);
    try b.link.deliver(1_000_000);
    // 0x0f0 (78 bits): 2000 to 158000; then 3 bits; 0x123 (77 bits) from
    // 164000 to 318000; 0x7ff (47 bits) from 324000 to 418000.
    var g: [8][3]u64 = undefined;
    try testing.expectEqual(@as(usize, 3), b.got(0, &g));
    try testing.expectEqual([3]u64{ 158_000, 0x0f0, 0 }, g[0]);
    try testing.expectEqual([3]u64{ 318_000, 0x123, candev.Flags.confirm }, g[1]);
    try testing.expectEqual([3]u64{ 418_000, 0x7ff, 0 }, g[2]);
    try testing.expectEqual(@as(usize, 3), b.got(2, &g));
    try testing.expectEqual([3]u64{ 418_000, 0x7ff, candev.Flags.confirm }, g[2]);
    try testing.expectEqual(@as(u64, 424_000), b.link.bus_free);
    // The pcap: three frames at their starts, SocketCAN's big-endian id.
    const p = b.pcap.written();
    try testing.expectEqual(@as(usize, 24 + (16 + 12) + (16 + 12) + (16 + 8)), p.len);
    try testing.expectEqual(@as(u32, 2000), std.mem.readInt(u32, p[24 + 4 ..][0..4], .little));
    try testing.expectEqual(@as(u32, 0x0f0), std.mem.readInt(u32, p[24 + 16 ..][0..4], .big));
    try testing.expectEqual(@as(u32, 164_000), std.mem.readInt(u32, p[24 + 28 + 4 ..][0..4], .little));
    try testing.expectEqual(@as(u64, 1), b.ends[0].frames);
    try testing.expectEqual(@as(u64, 4), b.ends[0].bytes);
}

test "a CAN bus: a standard frame beats an extended one of the same base, a data frame its remote frame" {
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    for (&b.ends) |*e| e.mode = .on;
    try b.link.offer(&b.ends[0], 0, &TestBus.frame(0x123 << 18, &.{}));
    try b.link.offer(&b.ends[1], 0, &candev.make(0x123, false, true, &.{}, 2, 0, 0));
    try b.link.offer(&b.ends[2], 0, &TestBus.frame(0x123, &.{}));
    try b.link.deliver(10_000_000);
    var g: [8][3]u64 = undefined;
    try testing.expectEqual(@as(usize, 3), b.got(0, &g));
    try testing.expectEqual(@as(u64, 0x123), g[0][1]); // the data frame
    try testing.expectEqual(@as(u64, 0x123), g[1][1]); // its remote frame
    try testing.expect(candev.Fields.of(b.ports[0].timed.items[1].data[0..16]).rtr);
    try testing.expectEqual(@as(u64, candev.Flags.confirm), g[2][2]); // its own, last
}

test "a CAN bus: acknowledged only while another end is on it; retried until then; one-shot frames confirmed with why" {
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    b.ends[0].mode = .on;
    b.ends[2].mode = .listen; // receives, acknowledges nothing
    try b.link.offer(&b.ends[0], 0, &TestBus.frame(0x100, &.{}));
    try b.link.deliver(500_000);
    // Tried and not acknowledged, again and again: nothing given to anyone.
    for (b.ports) |p| try testing.expectEqual(@as(usize, 0), p.timed.items.len);
    try testing.expectEqual(@as(usize, 1), b.link.pending.items.len);
    // b comes on the bus at 600 us: the first try beginning there or after.
    try b.ends[1].setMode(600_000, .on);
    try b.link.deliver(2_000_000);
    var g: [8][3]u64 = undefined;
    try testing.expectEqual(@as(usize, 1), b.got(1, &g));
    const at = g[0][0];
    // Tries take 48 + 3 bits (0x100, no data: 44 bits and 4 stuff bits, as
    // link_can_check.py's stuffer has it).
    const bits: u64 = candev.frameBits(candev.Fields.of(&TestBus.frame(0x100, &.{})));
    try testing.expectEqual(@as(u64, 48), bits);
    const s = at - bits * 2000;
    try testing.expect(s >= 600_000 and s < 600_000 + (bits + 3) * 2000);
    try testing.expectEqual(@as(u64, 0), s % ((bits + 3) * 2000));
    try testing.expectEqual(@as(usize, 1), b.got(2, &g)); // the listener received it
    try testing.expectEqual(@as(usize, 1), b.got(0, &g));
    try testing.expectEqual([3]u64{ at, 0x100, candev.Flags.confirm }, g[0]);
    // One-shot: b goes off the bus; a's one-shot is not acknowledged, and
    // c's one-shot loses to a frame of a's.
    try b.ends[1].setMode(2_100_000, .off);
    try b.link.offer(&b.ends[0], 2_200_000, &candev.make(0x200, false, false, &.{}, 0, candev.Flags.one_shot, 7));
    try b.link.deliver(3_000_000);
    try testing.expectEqual(@as(usize, 2), b.got(0, &g));
    try testing.expectEqual(@as(u64, candev.Flags.confirm | candev.Flags.no_ack), g[1][2]);
    try testing.expectEqual(@as(u8, 7), b.ports[0].timed.items[1].data[6]);
    b.ends[2].mode = .on;
    try b.link.offer(&b.ends[0], 3_100_000, &TestBus.frame(0x050, &.{}));
    try b.link.offer(&b.ends[2], 3_100_000, &candev.make(0x060, false, false, &.{}, 0, candev.Flags.one_shot, 1));
    try b.link.deliver(4_000_000);
    try testing.expectEqual(@as(usize, 0), b.link.pending.items.len);
    // c (an unacknowledged frame reached nobody): 0x100, then the frame it
    // lost to before its confirmation, at one ns.
    try testing.expectEqual(@as(usize, 3), b.got(2, &g));
    try testing.expectEqual(@as(u64, 0x050), g[1][1]);
    try testing.expectEqual([3]u64{ g[1][0], 0x060, candev.Flags.confirm | candev.Flags.arb_lost }, g[2]);
}

test "a CAN bus: a receiver gets only the data bytes a frame carries -- none of a remote frame's, none past the DLC (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    for (&b.ends) |*e| e.mode = .on;
    var f = candev.make(0x150, false, true, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, 4, 0, 0);
    try b.link.offer(&b.ends[0], 0, &f);
    f = candev.make(0x151, false, false, &.{ 1, 2, 3, 4, 5, 6, 7, 8 }, 2, 0, 1);
    try b.link.offer(&b.ends[0], 0, &f);
    try b.link.deliver(1_000_000);
    try testing.expectEqual(@as(usize, 2), b.ports[1].timed.items.len);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0, 0 }, b.ports[1].timed.items[0].data[8..16]);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 0, 0, 0, 0, 0, 0 }, b.ports[1].timed.items[1].data[8..16]);
    b.ends[1].flog.flush(gpa, null);
    try testing.expect(std.mem.indexOf(u8, b.logs[1].written(), &.{ 1, 2, 3 }) == null);
}

test "a CAN bus: an end that goes off the bus takes back its offers; it is confirmed withdrawn, nobody receives it (PLAN.md M33 FT-12)" {
    // HAL_CAN_Stop (INRQ) or HAL_CAN_DeInit (MCR.RESET) with a frame
    // nobody acknowledged yet: bxCAN in initialisation transmits nothing.
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    b.ends[0].mode = .on;
    try b.link.offer(&b.ends[0], 0, &candev.make(0x100, false, false, &.{}, 0, 0, 3));
    try b.ends[0].setMode(10_000, .off);
    try b.ends[1].setMode(100_000, .on);
    try b.link.deliver(1_000_000);
    var g: [8][3]u64 = undefined;
    try testing.expectEqual(@as(usize, 0), b.got(1, &g));
    try testing.expectEqual(@as(usize, 1), b.got(0, &g));
    // Confirmed a latency (the shortest frame) after it was withdrawn:
    // at or after any boundary the withdrawal can be learnt at.
    try testing.expectEqual([3]u64{ 10_000 + candev.min_frame_bits * 2000, 0x100, candev.Flags.confirm | candev.Flags.withdrawn }, g[0]);
    try testing.expectEqual(@as(u8, 3), b.ports[0].timed.items[0].data[6]);
    try testing.expectEqual(@as(usize, 0), b.link.pending.items.len);
    try testing.expectEqual(@as(usize, 24), b.pcap.written().len);
    try testing.expectEqual(@as(u64, 0), b.ends[0].frames);
}

test "a CAN bus: a listening end (silent mode) neither wins arbitration nor is acknowledged; it still receives (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    b.ends[0].mode = .listen;
    b.ends[1].mode = .on;
    b.ends[2].mode = .on;
    try b.link.offer(&b.ends[0], 0, &TestBus.frame(0x050, &.{}));
    try b.link.offer(&b.ends[1], 0, &TestBus.frame(0x100, &.{9}));
    try b.link.deliver(1_000_000);
    var g: [8][3]u64 = undefined;
    // 0x100 alone on the bus from 0; the listener receives it.
    try testing.expectEqual(@as(usize, 1), b.got(2, &g));
    try testing.expectEqual(@as(u64, 0x100), g[0][1]);
    // The listener's own frame, offered while listening: taken back at
    // once, confirmed 88 us on, before 0x100 ends.
    try testing.expectEqual(@as(usize, 2), b.got(0, &g));
    try testing.expectEqual([3]u64{ candev.min_frame_bits * 2000, 0x050, candev.Flags.confirm | candev.Flags.withdrawn }, g[0]);
    try testing.expectEqual(@as(u64, 0x100), g[1][1]);
    try testing.expectEqual(@as(usize, 24 + 16 + 9), b.pcap.written().len);
}

test "a CAN bus: an abort takes back a frame not yet on the bus; one already on it is sent (PLAN.md M33 FT-12)" {
    const gpa = testing.allocator;
    var b: TestBus = undefined;
    try b.init(gpa);
    defer b.deinit(gpa);
    for (&b.ends) |*e| e.mode = .on;
    // 0x010 wins at 0; 0x300 (tag 0) and 0x301 (tag 1) wait behind it.
    try b.link.offer(&b.ends[1], 0, &TestBus.frame(0x010, &.{}));
    try b.link.offer(&b.ends[0], 0, &candev.make(0x300, false, false, &.{}, 0, 0, 0));
    try b.link.offer(&b.ends[0], 0, &candev.make(0x301, false, false, &.{}, 0, 0, 1));
    const b1: u64 = candev.frameBits(candev.Fields.of(&TestBus.frame(0x010, &.{})));
    const s2 = (b1 + 3) * 2000;
    b.link.abort(&b.ends[0], 50_000, 0);
    // 0x301 goes at s2; aborted while on the bus, it is sent.
    b.link.abort(&b.ends[0], s2 + 1000, 1);
    try b.link.deliver(1_000_000);
    var g: [8][3]u64 = undefined;
    try testing.expectEqual(@as(usize, 2), b.got(2, &g));
    try testing.expectEqual(@as(u64, 0x010), g[0][1]);
    try testing.expectEqual(@as(u64, 0x301), g[1][1]);
    const b2: u64 = candev.frameBits(candev.Fields.of(&TestBus.frame(0x301, &.{})));
    try testing.expectEqual(s2 + b2 * 2000, g[1][0]);
    try testing.expectEqual(@as(usize, 3), b.got(0, &g));
    try testing.expectEqual([3]u64{ 50_000 + candev.min_frame_bits * 2000, 0x300, candev.Flags.confirm | candev.Flags.withdrawn }, g[1]);
    try testing.expectEqual([3]u64{ s2 + b2 * 2000, 0x301, candev.Flags.confirm }, g[2]);
    try testing.expectEqual(@as(usize, 0), b.link.pending.items.len);
}

test "a CAN bus: what each end is given, and its link log, do not depend on the boundaries the rounds were resolved at" {
    // PLAN.md M33 FT-12: offers and mode changes made in a slice are known
    // at its end; a round is resolved at the first boundary after it
    // begins. One boundary at the end (every offer known) and boundaries
    // every Q for several Q no longer than the latency give the same.
    const gpa = testing.allocator;
    const Ev = struct { t: u64, end: u2, what: enum { offer, offer1, on, off, listen }, id: u32 = 0, n: u8 = 0 };
    // In time order (the feed below stops at the first event at or after
    // a boundary). 0x010 is offered at 1600, inside the bit before the
    // round at 2000 and after the boundary at 1500 (q = 1500): a round
    // resolved before it begins would miss its winner.
    const evs = [_]Ev{
        .{ .t = 0, .end = 0, .what = .on },
        .{ .t = 10, .end = 1, .what = .on },
        .{ .t = 20, .end = 2, .what = .on },
        .{ .t = 1_000, .end = 0, .what = .offer, .id = 0x300, .n = 8 },
        .{ .t = 1_200, .end = 1, .what = .offer, .id = 0x100, .n = 2 },
        .{ .t = 1_600, .end = 2, .what = .offer, .id = 0x010, .n = 1 },
        .{ .t = 1_999, .end = 1, .what = .offer, .id = 0x200, .n = 0 },
        .{ .t = 2_001, .end = 0, .what = .offer, .id = 0x080, .n = 1 },
        .{ .t = 30_000, .end = 2, .what = .listen },
        .{ .t = 90_000, .end = 2, .what = .on },
        .{ .t = 91_000, .end = 2, .what = .offer1, .id = 0x7f0, .n = 3 },
        .{ .t = 91_000, .end = 0, .what = .offer, .id = 0x18ff0001, .n = 8 },
        .{ .t = 250_000, .end = 1, .what = .off },
        .{ .t = 260_000, .end = 0, .what = .offer1, .id = 0x111, .n = 0 },
        .{ .t = 400_000, .end = 0, .what = .off },
        .{ .t = 401_000, .end = 2, .what = .offer, .id = 0x222, .n = 5 },
        .{ .t = 700_000, .end = 1, .what = .on },
    };
    for (evs[1..], evs[0 .. evs.len - 1]) |x, y| try testing.expect(x.t >= y.t);
    const end_t: u64 = 3_000_000;
    var want: ?[4][]u8 = null;
    defer if (want) |w| for (w) |x| gpa.free(x);
    for ([_]u64{ end_t, 88_000, 44_000, 1_000, 1_500, 30_011 }) |q| {
        var b: TestBus = undefined;
        try b.init(gpa);
        defer b.deinit(gpa);
        var next: usize = 0;
        var bnd: u64 = 0;
        while (bnd < end_t) {
            bnd = @min(end_t, bnd + q);
            while (next < evs.len and evs[next].t < bnd) : (next += 1) {
                const e = evs[next];
                const ce = &b.ends[e.end];
                const data = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
                switch (e.what) {
                    .offer => try b.link.offer(ce, e.t, &TestBus.frame(e.id, data[0..e.n])),
                    .offer1 => try b.link.offer(ce, e.t, &candev.make(e.id, e.id > 0x7ff, false, data[0..e.n], @intCast(e.n), candev.Flags.one_shot, 0)),
                    .on => try ce.setMode(e.t, .on),
                    .off => try ce.setMode(e.t, .off),
                    .listen => try ce.setMode(e.t, .listen),
                }
            }
            try b.link.deliver(bnd);
        }
        for (&b.ends) |*e| e.flog.flush(gpa, null);
        var got: [4][]u8 = undefined;
        for (0..3) |i| got[i] = try gpa.dupe(u8, b.logs[i].written());
        got[3] = try gpa.dupe(u8, b.pcap.written());
        if (want) |w| {
            defer for (got) |x| gpa.free(x);
            for (w, got) |x, y| try testing.expectEqualSlices(u8, x, y);
        } else want = got;
    }
    // Something happened: every log holds records; the pcap five frames
    // (0x010 -- on the bus before c listens at 30 us, so sent -- 0x080,
    // 0x100, 0x111, and 0x222 once b is back; 0x7f0, a one-shot, lost; b's
    // 0x200 taken back when b left the bus at 250 us, a's 0x300 and its
    // extended frame when a left at 400 us).
    for (want.?[0..3]) |l| try testing.expect(l.len > 2 * (17 + 4 + 16));
    var ids: [8]u32 = undefined;
    var n: usize = 0;
    var at: usize = 24;
    while (at < want.?[3].len) : (n += 1) {
        ids[n] = std.mem.readInt(u32, want.?[3][at + 16 ..][0..4], .big);
        at += 16 + std.mem.readInt(u32, want.?[3][at + 8 ..][0..4], .little);
    }
    try testing.expectEqualSlices(u32, &.{ 0x010, 0x080, 0x100, 0x111, 0x222 }, ids[0..n]);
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

pub fn sleeperSession(gpa: Allocator, tmp: *testing.TmpDir) !*Session {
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

test "a refused restore says whether --force would override it: another image yes, another CPU layout no" {
    // PLAN.md M33 FT-2's finding: emu offered "--force to restore anyway"
    // after a layout mismatch, which --force does not override.
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const s = try sleeperSession(gpa, &tmp);
    defer s.destroy();
    _ = try s.runUntil(1_500);
    var snap = try s.capture();
    defer snap.deinit();
    // Its own snapshot goes back.
    try s.apply(&snap, false);
    try testing.expect(!s.snap_forcible);
    // Another image: refused, and --force would restore it.
    const image = snap.prov.image;
    snap.prov.image[0] ^= 0xff;
    try testing.expectError(error.Refused, s.apply(&snap, false));
    try testing.expect(s.snap_forcible);
    try testing.expect(std.mem.indexOf(u8, s.snap_diag.message(), "image") != null);
    try s.apply(&snap, true);
    try testing.expect(!s.snap_forcible);
    // The refusal is told apart by its kind, not by its words: an image
    // whose path has every word a structural refusal uses is still only
    // another image (M33 FT-12 proofreading, 8).
    const path = snap.prov.image_path;
    snap.prov.image_path = "layout/memory map/peripherals/core, x.elf";
    try testing.expectError(error.Refused, s.apply(&snap, false));
    try testing.expect(s.snap_forcible);
    try testing.expect(std.mem.indexOf(u8, s.snap_diag.message(), "layout/memory map") != null);
    try s.apply(&snap, true);
    snap.prov.image_path = path;
    snap.prov.image = image;
    // Another build's core: refused forced or not, so no hint.
    snap.core_layout ^= 1;
    try testing.expectError(error.Refused, s.apply(&snap, false));
    try testing.expect(!s.snap_forcible);
    try testing.expect(std.mem.indexOf(u8, s.snap_diag.message(), "layout") != null);
    try testing.expectError(error.Refused, s.apply(&snap, true));
    try testing.expect(!s.snap_forcible);
}
