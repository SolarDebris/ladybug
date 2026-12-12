//! A packet port: one Ethernet link between a MAC model and the host
//! (PLAN.md M28 IO-1).
//!
//! A machine file's peripheral entry gives its model one with
//!
//!     "net": { "socket": "peer.sock", "pcap": "out.pcap" }
//!
//! and the model sends and receives whole frames (`dev:net_send`,
//! `dev:net_recv`, `dev:net_pending`). Where received frames come from is
//! one of:
//!
//!   - `"pcap_in": FILE`: the frames of a pcap file, in order. Each is
//!     available `gap` instructions after the one before it was taken
//!     (default 0); with `"timestamps": true` a frame is available once the
//!     machine clock reaches its timestamp in microseconds (one instruction
//!     per microsecond, as the pcap this port writes).
//!   - `"socket": PATH`: a Unix stream socket ladybug connects to, framed
//!     as QEMU's `-netdev stream` (and `-netdev socket`) are: a 4-byte
//!     big-endian length, then the frame. A test's scripted peer listens on
//!     it, or QEMU itself. What arrives when is the host's: not reproducible.
//!   - `"tap": IFNAME`: a Linux TAP interface (needs CAP_NET_ADMIN, or a
//!     persistent tap the user owns: `ip tuntap add NAME mode tap user U`).
//!   - `"fuzz": true`: the fuzz input, a frame at a time -- a 2-byte
//!     little-endian length, then that many bytes -- once the run has an
//!     input (`fuzz_active`); running out ends the run, as for any input.
//!
//! A linked set's Ethernet link (PLAN.md M33 FT-12, src/core/linkset.zig)
//! takes a port with none of these: `linkTo` hands every sent frame to the
//! set, and the set puts what arrives in a timed queue (`arrive`), each
//! frame given once the device's clock reaches its tick. `"wake": true`
//! asks an Ethernet link to arm the device's timer 15 at each arrival's
//! tick as well (a MAC that takes frames as events, not by polling:
//! plugins/lib/opencores_eth.lua); it means nothing to an unlinked port.
//!
//! `"pcap": FILE` writes every frame both ways to a pcap file (Ethernet
//! link type), timestamped with the machine clock as microseconds.
//! Sent frames go to the socket or TAP if there is one, else only to the
//! pcap. `"loopback": true` sends every transmitted frame back to the
//! receiver (a self-test).

const std = @import("std");
const Allocator = std.mem.Allocator;
const InputStream = @import("../space.zig").InputStream;
const hostio = @import("hostio.zig");

pub const Spec = struct {
    pcap_in: ?[]const u8 = null,
    gap: u64 = 0,
    timestamps: bool = false,
    pcap_out: ?[]const u8 = null,
    socket: ?[]const u8 = null,
    tap: ?[]const u8 = null,
    fuzz: bool = false,
    /// With `fuzz`: the typed input's record to read; empty, the default stream.
    stream: []const u8 = "",
    loopback: bool = false,
    /// Linked to an Ethernet link: arm the device's timer at arrivals.
    wake: bool = false,
};

pub const MAX_FRAME = 16384;

pub const Stats = struct {
    tx_frames: u64 = 0,
    tx_bytes: u64 = 0,
    rx_frames: u64 = 0,
    rx_bytes: u64 = 0,
    /// Frames a model dropped: given to it while it could not take them.
    dropped: u64 = 0,
};

pub const Error = error{ BadPcap, ConnectFailed, TapFailed, FileNotFound, ReadFailed, WriteFailed } || Allocator.Error;

const Frame = struct { at: u64, data: []u8 };

/// Where a linked port's sent frames go (src/core/linkset.zig).
pub const LinkHook = struct {
    ctx: *anyopaque,
    send: *const fn (ctx: *anyopaque, frame: []const u8) void,
};

/// A frame a link put in, in the receiver's time: given once the device's
/// clock reaches `at`. Ordered by (`at`, `ns`, `ord`) -- its tick, then the
/// arrival in set time and the sender's end and sequence -- so the order
/// does not depend on which boundary put it in.
pub const Timed = struct {
    at: u64,
    ns: u64 = 0,
    ord: u64 = 0,
    data: []const u8,

    pub fn before(a: Timed, b: Timed) bool {
        if (a.at != b.at) return a.at < b.at;
        if (a.ns != b.ns) return a.ns < b.ns;
        return a.ord < b.ord;
    }
};

pub const Port = struct {
    gpa: Allocator,
    name: []const u8 = "",
    spec_backend: []const u8 = "none",
    // pcap_in
    frames: []Frame = &.{},
    next: usize = 0,
    gap: u64 = 0,
    timestamps: bool = false,
    /// The clock when the last pcap frame was taken.
    last_at: u64 = 0,
    // socket / tap
    fd: std.posix.fd_t = -1,
    is_tap: bool = false,
    fuzz: bool = false,
    /// `"fuzz": "NAME"`: the typed input's record this port reads in place
    /// of the default stream (PLAN.md M33 FT-5), with its own cursor,
    /// started again at every new input (`InputStream.epoch`).
    stream_buf: [64]u8 = undefined,
    stream_len: u8 = 0,
    own: InputStream = .{},
    own_epoch: u32 = 0,
    /// The cursor a snapshot held, until `resumeFuzz` applies it.
    restored_pos: usize = 0,
    /// Bytes read from the socket not yet a whole frame.
    sbuf: std.ArrayList(u8) = .empty,
    /// Frames arrived whole (socket, tap, loopback), oldest first.
    queue: std.ArrayList([]u8) = .empty,
    /// The frame last handed to the model; valid until the next recv.
    last: []u8 = &.{},
    out: ?std.posix.fd_t = null,
    stats: Stats = .{},
    loopback: bool = false,
    /// `Spec.wake`: an Ethernet link arms the device's timer at arrivals.
    wake: bool = false,
    /// A linked set's link (`linkTo`): frames sent go to it, frames
    /// received come from `timed` (owned copies).
    link: ?LinkHook = null,
    timed: std.ArrayList(Timed) = .empty,
    /// A message for the user when setup failed.
    why: [256]u8 = undefined,
    why_len: usize = 0,

    pub fn create(gpa: Allocator, io: ?std.Io, machine_dir: []const u8, spec: Spec) Error!*Port {
        const self = try gpa.create(Port);
        self.* = .{ .gpa = gpa, .gap = spec.gap, .timestamps = spec.timestamps, .fuzz = spec.fuzz, .loopback = spec.loopback, .wake = spec.wake };
        self.stream_len = @intCast(@min(spec.stream.len, self.stream_buf.len));
        @memcpy(self.stream_buf[0..self.stream_len], spec.stream[0..self.stream_len]);
        errdefer self.destroy();
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (spec.pcap_in) |p| {
            self.spec_backend = "pcap";
            const io_ = io orelse return Error.ReadFailed;
            const path = resolve(&pbuf, machine_dir, p);
            const bytes = std.Io.Dir.cwd().readFileAlloc(io_, path, gpa, .limited(hostio.MAX_FILE)) catch |e| switch (e) {
                error.FileNotFound => return Error.FileNotFound,
                error.OutOfMemory => return error.OutOfMemory,
                else => return Error.ReadFailed,
            };
            defer gpa.free(bytes);
            self.frames = try parsePcap(gpa, bytes);
        }
        if (spec.socket) |p| {
            self.spec_backend = "socket";
            // "@NAME": Linux's abstract namespace (no file, no 108-byte
            // path limit on where the checks run).
            self.fd = try connectUnix(if (p[0] == '@') p else resolve(&pbuf, machine_dir, p));
        }
        if (spec.tap) |name| {
            self.spec_backend = "tap";
            self.fd = try openTap(name);
            self.is_tap = true;
        }
        if (spec.fuzz) self.spec_backend = "fuzz";
        if (spec.pcap_out) |p| {
            const path = resolve(&pbuf, machine_dir, p);
            var zbuf: [std.fs.max_path_bytes + 1]u8 = undefined;
            const z = std.fmt.bufPrintZ(&zbuf, "{s}", .{path}) catch return Error.WriteFailed;
            const fd = std.c.open(z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, @as(std.c.mode_t, 0o644));
            if (fd < 0) return Error.WriteFailed;
            self.out = fd;
            var hdr: [24]u8 = undefined;
            std.mem.writeInt(u32, hdr[0..4], 0xa1b2c3d4, .little);
            std.mem.writeInt(u16, hdr[4..6], 2, .little);
            std.mem.writeInt(u16, hdr[6..8], 4, .little);
            std.mem.writeInt(u32, hdr[8..12], 0, .little);
            std.mem.writeInt(u32, hdr[12..16], 0, .little);
            std.mem.writeInt(u32, hdr[16..20], 65535, .little);
            std.mem.writeInt(u32, hdr[20..24], 1, .little); // LINKTYPE_ETHERNET
            writeAll(fd, &hdr);
        }
        return self;
    }

    pub fn destroy(self: *Port) void {
        const gpa = self.gpa;
        for (self.frames) |f| gpa.free(f.data);
        gpa.free(self.frames);
        for (self.queue.items) |q| gpa.free(q);
        self.queue.deinit(gpa);
        for (self.timed.items) |t| gpa.free(t.data);
        self.timed.deinit(gpa);
        self.sbuf.deinit(gpa);
        if (self.last.len != 0) gpa.free(self.last);
        if (self.fd >= 0) _ = std.c.close(self.fd);
        if (self.out) |o| _ = std.c.close(o);
        gpa.destroy(self);
    }

    /// Has the port a source of its own (pcap_in, socket, TAP, fuzz or
    /// loopback)? A link's end must not: the link is its source.
    pub fn hasSource(self: *const Port) bool {
        return !std.mem.eql(u8, self.spec_backend, "none") or self.loopback;
    }

    /// Join the port to a linked set's link: sent frames go to `hook`,
    /// received ones come from `arrive`.
    pub fn linkTo(self: *Port, hook: LinkHook) void {
        self.link = hook;
        self.spec_backend = "link";
    }

    /// A frame the link put in (copied), in its place in the timed queue:
    /// after every frame ordered before it or equal to it.
    pub fn arrive(self: *Port, t: Timed) Allocator.Error!void {
        const data = try self.gpa.dupe(u8, t.data);
        errdefer self.gpa.free(data);
        var i = self.timed.items.len;
        while (i > 0 and t.before(self.timed.items[i - 1])) i -= 1;
        try self.timed.insert(self.gpa, i, .{ .at = t.at, .ns = t.ns, .ord = t.ord, .data = data });
    }

    fn resolve(buf: []u8, dir: []const u8, p: []const u8) []const u8 {
        if (std.fs.path.isAbsolute(p)) return p;
        return std.fmt.bufPrint(buf, "{s}/{s}", .{ dir, p }) catch p;
    }

    /// Read what the socket or TAP has, without blocking, into whole frames.
    fn poll(self: *Port) void {
        if (self.fd < 0) return;
        var buf: [MAX_FRAME + 4]u8 = undefined;
        while (true) {
            const n = std.c.read(self.fd, &buf, buf.len);
            if (n <= 0) break;
            const got = buf[0..@intCast(n)];
            if (self.is_tap) {
                // One read is one frame.
                const f = self.gpa.dupe(u8, got) catch return;
                self.queue.append(self.gpa, f) catch self.gpa.free(f);
                continue;
            }
            self.sbuf.appendSlice(self.gpa, got) catch return;
            while (self.sbuf.items.len >= 4) {
                const len = std.mem.readInt(u32, self.sbuf.items[0..4], .big);
                if (len > MAX_FRAME) {
                    // A peer speaking something else: drop what is buffered.
                    self.sbuf.clearRetainingCapacity();
                    break;
                }
                if (self.sbuf.items.len < 4 + len) break;
                const f = self.gpa.dupe(u8, self.sbuf.items[4 .. 4 + len]) catch return;
                self.queue.append(self.gpa, f) catch self.gpa.free(f);
                const rest = self.sbuf.items.len - 4 - len;
                std.mem.copyForwards(u8, self.sbuf.items[0..rest], self.sbuf.items[4 + len ..]);
                self.sbuf.shrinkRetainingCapacity(rest);
            }
        }
    }

    /// Where this port's fuzz bytes come from: `input`, or its named
    /// record of `input`'s typed whole (empty with none).
    fn src(self: *Port, input: *InputStream) *InputStream {
        if (self.stream_len == 0) return input;
        const rec = self.streamData(input);
        // A new input (`setFuzz`), or its slices put in place directly (a
        // snapshot's own input, the C API's goto): from the start.
        if (self.own_epoch != input.epoch or self.own.data.len != rec.len or (rec.len != 0 and self.own.data.ptr != rec.ptr)) {
            self.own_epoch = input.epoch;
            self.own = .{ .data = rec };
        }
        return &self.own;
    }

    /// The typed input's record this port reads, "" for the default stream.
    pub fn streamName(self: *const Port) []const u8 {
        return self.stream_buf[0..self.stream_len];
    }

    /// The kind of record a named port reads; one of the name and another
    /// kind is not its record (the port is then silent, as with none).
    pub const stream_kind = .frames;

    fn streamData(self: *const Port, input: *const InputStream) []const u8 {
        const r = input.named(self.streamName()) orelse return &.{};
        return if (r.kind == stream_kind) r.data else &.{};
    }

    /// Before a snapshot: the cursor is the current input's.
    pub fn settle(self: *Port, input: *InputStream) void {
        _ = self.src(input);
    }

    /// After `restoreFrom`: the snapshot's cursor, in the input the
    /// machine has now (the restore's caller put the snapshot's input
    /// back first, as it does for the default stream's position). An
    /// input given later starts from 0 again.
    pub fn resumeFuzz(self: *Port, input: *InputStream) void {
        if (self.stream_len == 0) return;
        const rec = self.streamData(input);
        self.own = .{ .data = rec, .pos = @min(self.restored_pos, rec.len) };
        self.own_epoch = input.epoch;
    }

    /// A named record used up ends the run as the default stream does.
    fn sync(self: *Port, input: *InputStream) void {
        if (self.stream_len != 0 and self.own.exhausted) input.exhausted = true;
    }

    /// Is a frame waiting for the model at clock `now`? Consumes nothing.
    pub fn pending(self: *Port, now: u64, input: *InputStream) bool {
        if (self.link != null) return self.timed.items.len != 0 and now >= self.timed.items[0].at;
        if (self.queue.items.len != 0) return true;
        if (self.next < self.frames.len) return now >= self.dueAt(self.next);
        if (self.fuzz) {
            const in = self.src(input);
            defer self.sync(input);
            if (in.data.len == 0) return false;
            // Every frame taken: the input is used up, and the run ends as
            // for any device fed from it.
            if (in.remaining() < 2) {
                in.exhausted = true;
                return false;
            }
            return true;
        }
        self.poll();
        return self.queue.items.len != 0;
    }

    fn dueAt(self: *const Port, i: usize) u64 {
        if (self.timestamps) return self.frames[i].at;
        return if (i == 0) self.gap else self.last_at + self.gap;
    }

    /// The next frame, or null. The slice is the port's until the next call.
    pub fn recv(self: *Port, now: u64, input: *InputStream) ?[]const u8 {
        if (self.last.len != 0) {
            self.gpa.free(self.last);
            self.last = &.{};
        }
        if (self.queue.items.len == 0 and self.next >= self.frames.len and !self.fuzz) self.poll();
        var frame: []u8 = undefined;
        if (self.link != null) {
            if (self.timed.items.len == 0 or now < self.timed.items[0].at) return null;
            frame = @constCast(self.timed.orderedRemove(0).data);
        } else if (self.queue.items.len != 0) {
            frame = self.queue.orderedRemove(0);
        } else if (self.next < self.frames.len) {
            if (now < self.dueAt(self.next)) return null;
            frame = self.gpa.dupe(u8, self.frames[self.next].data) catch return null;
            self.next += 1;
            self.last_at = now;
        } else if (self.fuzz) {
            const in = self.src(input);
            defer self.sync(input);
            if (in.data.len == 0) return null;
            const len: usize = @intCast(in.take(2) catch return null);
            if (in.remaining() < len) {
                in.exhausted = true;
                return null;
            }
            frame = self.gpa.dupe(u8, in.data[in.pos .. in.pos + len]) catch return null;
            in.pos += len;
        } else return null;
        self.last = frame;
        self.stats.rx_frames += 1;
        self.stats.rx_bytes += frame.len;
        self.record(now, frame);
        return frame;
    }

    pub fn send(self: *Port, now: u64, frame: []const u8) void {
        self.stats.tx_frames += 1;
        self.stats.tx_bytes += frame.len;
        self.record(now, frame);
        if (self.link) |h| return h.send(h.ctx, frame);
        if (self.loopback) {
            if (self.gpa.dupe(u8, frame)) |f| {
                self.queue.append(self.gpa, f) catch self.gpa.free(f);
            } else |_| {}
        }
        if (self.fd < 0) return;
        if (self.is_tap) {
            _ = std.c.write(self.fd, frame.ptr, frame.len);
            return;
        }
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(frame.len), .big);
        setBlocking(self.fd, true);
        writeAll(self.fd, &len);
        writeAll(self.fd, frame);
        setBlocking(self.fd, false);
    }

    fn record(self: *Port, now: u64, frame: []const u8) void {
        const fd = self.out orelse return;
        var rec: [16]u8 = undefined;
        std.mem.writeInt(u32, rec[0..4], @truncate(now / 1_000_000), .little);
        std.mem.writeInt(u32, rec[4..8], @intCast(now % 1_000_000), .little);
        std.mem.writeInt(u32, rec[8..12], @intCast(frame.len), .little);
        std.mem.writeInt(u32, rec[12..16], @intCast(frame.len), .little);
        writeAll(fd, &rec);
        writeAll(fd, frame);
    }

    // -- snapshots: the pcap cursor, or a named fuzz stream's (a port has
    // one source; a socket's or TAP's traffic is the host's). The default
    // stream's position is the machine's (session.zig).
    pub const STATE_LEN = 16;
    pub fn saveInto(self: *const Port, gpa: Allocator, out: *std.ArrayList(u8)) Allocator.Error!void {
        var b: [STATE_LEN]u8 = undefined;
        std.mem.writeInt(u64, b[0..8], if (self.stream_len != 0) self.own.pos else self.next, .little);
        std.mem.writeInt(u64, b[8..16], self.last_at, .little);
        try out.appendSlice(gpa, &b);
    }
    pub fn restoreFrom(self: *Port, blob: []const u8) ?usize {
        if (blob.len < STATE_LEN) return null;
        const at = std.mem.readInt(u64, blob[0..8], .little);
        if (self.stream_len != 0) {
            // Applied by `resumeFuzz`, which knows the input.
            self.restored_pos = @intCast(@min(at, 0xffff));
            self.own.pos = @min(self.restored_pos, self.own.data.len);
        } else self.next = @intCast(@min(at, self.frames.len));
        self.last_at = std.mem.readInt(u64, blob[8..16], .little);
        self.resetTransient();
        return STATE_LEN;
    }

    /// What no snapshot holds, dropped at every restore (PLAN.md M32
    /// BUG-5): the frames queued and not yet received -- a loopback frame
    /// the last fuzz exec sent would otherwise be pending in the next --
    /// and the frame last handed out. A socket's partial frame (`sbuf`)
    /// stays: it is the host stream's framing, and dropping half a frame
    /// would read its rest as a length. (Frames the socket delivered
    /// whole and the guest had not taken are lost, as on a wire.)
    pub fn resetTransient(self: *Port) void {
        for (self.queue.items) |q| self.gpa.free(q);
        self.queue.clearRetainingCapacity();
        if (self.last.len != 0) self.gpa.free(self.last);
        self.last = &.{};
    }
};

fn writeAll(fd: std.posix.fd_t, bytes: []const u8) void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = std.c.write(fd, bytes[off..].ptr, bytes.len - off);
        if (n <= 0) return;
        off += @intCast(n);
    }
}

fn setBlocking(fd: std.posix.fd_t, on: bool) void {
    const fl = std.c.fcntl(fd, std.c.F.GETFL);
    if (fl < 0) return;
    const nb: c_int = @bitCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
    _ = std.c.fcntl(fd, std.c.F.SETFL, if (on) fl & ~nb else fl | nb);
}

fn connectUnix(path: []const u8) Error!std.posix.fd_t {
    const fd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM, 0);
    if (fd < 0) return Error.ConnectFailed;
    var addr: std.c.sockaddr.un = .{ .family = std.c.AF.UNIX, .path = @splat(0) };
    if (path.len >= addr.path.len) {
        _ = std.c.close(fd);
        return Error.ConnectFailed;
    }
    @memcpy(addr.path[0..path.len], path);
    var len: std.c.socklen_t = @sizeOf(std.c.sockaddr.un);
    if (path.len > 0 and path[0] == '@') {
        addr.path[0] = 0;
        len = @intCast(@offsetOf(std.c.sockaddr.un, "path") + path.len);
    }
    if (std.c.connect(fd, @ptrCast(&addr), len) != 0) {
        _ = std.c.close(fd);
        return Error.ConnectFailed;
    }
    setBlocking(fd, false);
    return fd;
}

fn openTap(name: []const u8) Error!std.posix.fd_t {
    if (@import("builtin").os.tag != .linux) return Error.TapFailed;
    const fd = std.c.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .NONBLOCK = true });
    if (fd < 0) return Error.TapFailed;
    // struct ifreq: the name, then ifr_flags.
    var ifr: [40]u8 = @splat(0);
    if (name.len >= 16) {
        _ = std.c.close(fd);
        return Error.TapFailed;
    }
    @memcpy(ifr[0..name.len], name);
    std.mem.writeInt(u16, ifr[16..18], 0x0002 | 0x1000, .little); // IFF_TAP | IFF_NO_PI
    const TUNSETIFF: c_int = @bitCast(@as(u32, 0x400454ca));
    if (std.c.ioctl(fd, TUNSETIFF, &ifr) != 0) {
        _ = std.c.close(fd);
        return Error.TapFailed;
    }
    return fd;
}

/// The frames of a pcap file (microsecond or nanosecond, either byte
/// order; Ethernet frames only).
pub fn parsePcap(gpa: Allocator, b: []const u8) Error![]Frame {
    if (b.len < 24) return Error.BadPcap;
    const magic = std.mem.readInt(u32, b[0..4], .little);
    const endian: std.builtin.Endian, const nano = switch (magic) {
        0xa1b2c3d4 => .{ .little, false },
        0xd4c3b2a1 => .{ .big, false },
        0xa1b23c4d => .{ .little, true },
        0x4d3cb2a1 => .{ .big, true },
        else => return Error.BadPcap,
    };
    if (std.mem.readInt(u32, b[20..24], endian) != 1) return Error.BadPcap;
    var list: std.ArrayList(Frame) = .empty;
    errdefer {
        for (list.items) |f| gpa.free(f.data);
        list.deinit(gpa);
    }
    var at: usize = 24;
    while (at + 16 <= b.len) {
        const sec = std.mem.readInt(u32, b[at..][0..4], endian);
        const frac = std.mem.readInt(u32, b[at + 4 ..][0..4], endian);
        const incl = std.mem.readInt(u32, b[at + 8 ..][0..4], endian);
        at += 16;
        if (incl > MAX_FRAME or at + incl > b.len) return Error.BadPcap;
        const us = @as(u64, sec) * 1_000_000 + (if (nano) frac / 1000 else frac);
        try list.append(gpa, .{ .at = us, .data = try gpa.dupe(u8, b[at .. at + incl]) });
        at += incl;
    }
    return list.toOwnedSlice(gpa);
}

/// Parse a peripheral's `"net"` object.
pub fn parseSpec(v: std.json.Value, why: *[]const u8) error{BadValue}!Spec {
    const o = switch (v) {
        .object => |x| x,
        else => {
            why.* = "net (an object)";
            return error.BadValue;
        },
    };
    var s: Spec = .{};
    var it = o.iterator();
    var sources: u32 = 0;
    while (it.next()) |e| {
        const k = e.key_ptr.*;
        const val = e.value_ptr.*;
        why.* = k;
        if (std.mem.eql(u8, k, "pcap_in")) {
            s.pcap_in = str(val) orelse return error.BadValue;
            sources += 1;
        } else if (std.mem.eql(u8, k, "pcap")) {
            s.pcap_out = str(val) orelse return error.BadValue;
        } else if (std.mem.eql(u8, k, "socket")) {
            s.socket = str(val) orelse return error.BadValue;
            sources += 1;
        } else if (std.mem.eql(u8, k, "tap")) {
            s.tap = str(val) orelse return error.BadValue;
            sources += 1;
        } else if (std.mem.eql(u8, k, "fuzz")) {
            s.fuzz = switch (val) {
                .bool => |b| b,
                // A name: the typed input's record of that name.
                .string => |n| blk: {
                    if (n.len == 0 or n.len > 64) return error.BadValue;
                    s.stream = n;
                    break :blk true;
                },
                else => return error.BadValue,
            };
            if (s.fuzz) sources += 1;
        } else if (std.mem.eql(u8, k, "loopback")) {
            s.loopback = switch (val) {
                .bool => |b| b,
                else => return error.BadValue,
            };
        } else if (std.mem.eql(u8, k, "wake")) {
            s.wake = switch (val) {
                .bool => |b| b,
                else => return error.BadValue,
            };
        } else if (std.mem.eql(u8, k, "timestamps")) {
            s.timestamps = switch (val) {
                .bool => |b| b,
                else => return error.BadValue,
            };
        } else if (std.mem.eql(u8, k, "gap")) {
            s.gap = hostio.numberOf(val) orelse return error.BadValue;
        } else if (!std.mem.eql(u8, k, "comment")) return error.BadValue;
    }
    if (sources > 1) {
        why.* = "net (at most one of pcap_in, socket, tap, fuzz)";
        return error.BadValue;
    }
    return s;
}

fn str(v: std.json.Value) ?[]const u8 {
    return switch (v) {
        .string => |s| if (s.len == 0) null else s,
        else => null,
    };
}

test "netdev: pcap in, gap, pcap out round trip" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var dirbuf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &dirbuf);
    const dir = dirbuf[0..n];
    var input: InputStream = .{};
    // Write a pcap through one port, read it back through another.
    {
        const p = try Port.create(gpa, io, dir, .{ .pcap_out = "a.pcap" });
        defer p.destroy();
        p.send(5, "hello-frame-1");
        p.send(2_000_007, "frame-2");
        try std.testing.expectEqual(@as(u64, 2), p.stats.tx_frames);
        try std.testing.expect(p.recv(9, &input) == null);
    }
    const p = try Port.create(gpa, io, dir, .{ .pcap_in = "a.pcap", .gap = 100 });
    defer p.destroy();
    try std.testing.expectEqual(@as(usize, 2), p.frames.len);
    try std.testing.expectEqual(@as(u64, 2_000_007), p.frames[1].at);
    try std.testing.expect(!p.pending(50, &input));
    try std.testing.expectEqualStrings("hello-frame-1", p.recv(100, &input).?);
    try std.testing.expect(p.recv(150, &input) == null);
    var snap: std.ArrayList(u8) = .empty;
    defer snap.deinit(gpa);
    try p.saveInto(gpa, &snap);
    try std.testing.expectEqualStrings("frame-2", p.recv(200, &input).?);
    try std.testing.expect(p.recv(1000, &input) == null);
    _ = p.restoreFrom(snap.items).?;
    try std.testing.expectEqualStrings("frame-2", p.recv(200, &input).?);
}

test "netdev: frames from the fuzz input, and loopback" {
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, null, ".", .{ .fuzz = true, .loopback = false });
    defer p.destroy();
    var input: InputStream = .{};
    try std.testing.expect(!p.pending(0, &input));
    input.reset("\x03\x00abc\x05\x00xy");
    try std.testing.expect(p.pending(0, &input));
    try std.testing.expectEqualStrings("abc", p.recv(0, &input).?);
    try std.testing.expect(p.recv(0, &input) == null);
    try std.testing.expect(input.exhausted);
    const l = try Port.create(gpa, null, ".", .{ .loopback = true });
    defer l.destroy();
    l.send(1, "ping");
    try std.testing.expectEqualStrings("ping", l.recv(2, &input).?);
}

test "netdev: \"fuzz\": \"NAME\" reads the typed input's record of that name, from its start at every input" {
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, null, ".", .{ .fuzz = true, .stream = "eth0" });
    defer p.destroy();
    var input: InputStream = .{};
    try std.testing.expect(!p.pending(0, &input));
    // The default stream's bytes are not this port's; its record's are.
    input.setFuzz("LBS1" ++ "\x00\x00\x05\x00\x03\x00zzz" ++ "\x04eth0\x04\x09\x00\x03\x00abc\x02\x00de");
    try std.testing.expect(p.pending(0, &input));
    try std.testing.expectEqualStrings("abc", p.recv(0, &input).?);
    try std.testing.expectEqualStrings("de", p.recv(0, &input).?);
    try std.testing.expectEqual(@as(usize, 5), input.remaining()); // the default stream untouched
    try std.testing.expect(!input.exhausted);
    // Used up: the run ends, as on the default stream.
    try std.testing.expect(!p.pending(0, &input));
    try std.testing.expect(input.exhausted);
    // The next input (the same bytes, as a fuzzer's buffer is): from its start.
    input.setFuzz("LBS1" ++ "\x00\x00\x05\x00\x03\x00zzz" ++ "\x04eth0\x04\x09\x00\x03\x00abc\x02\x00de");
    try std.testing.expectEqualStrings("abc", p.recv(0, &input).?);
    // An input without the record, typed or plain: silent, and nothing ends.
    input.setFuzz("LBS1" ++ "\x00\x00\x05\x00\x03\x00zzz");
    try std.testing.expect(!p.pending(0, &input) and p.recv(0, &input) == null and !input.exhausted);
    input.setFuzz("\x03\x00zzz");
    try std.testing.expect(!p.pending(0, &input) and p.recv(0, &input) == null and !input.exhausted);
    // The machine file's spelling.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), "{\"fuzz\": \"eth0\"}", .{});
    var why: []const u8 = "";
    const spec = try parseSpec(v, &why);
    try std.testing.expect(spec.fuzz);
    try std.testing.expectEqualStrings("eth0", spec.stream);
}

test "netdev: a named stream's place is in the port's snapshot state; a record of another kind is not frames" {
    // Proofreading (PLAN.md M33 FT-5): the cursor was the port's alone, so
    // a restore left it where the run had got to.
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, null, ".", .{ .fuzz = true, .stream = "eth0" });
    defer p.destroy();
    var input: InputStream = .{};
    const typed = "LBS1" ++ "\x04eth0\x04\x0d\x00\x03\x00abc\x02\x00de\x02\x00fg";
    input.setFuzz(typed);
    try std.testing.expectEqualStrings("abc", p.recv(0, &input).?);
    var snap: std.ArrayList(u8) = .empty;
    defer snap.deinit(gpa);
    p.settle(&input);
    try p.saveInto(gpa, &snap);
    try std.testing.expectEqual(Port.STATE_LEN, snap.items.len);
    try std.testing.expectEqualStrings("de", p.recv(1, &input).?);
    try std.testing.expectEqualStrings("fg", p.recv(2, &input).?);
    // Back to the snapshot: the second frame again.
    _ = p.restoreFrom(snap.items).?;
    p.resumeFuzz(&input);
    try std.testing.expectEqualStrings("de", p.recv(1, &input).?);
    // A snapshot from before any input (a fuzzer's start point), then an
    // input: from the record's start.
    var zero: [Port.STATE_LEN]u8 = @splat(0);
    _ = p.restoreFrom(&zero).?;
    p.resumeFuzz(&input);
    input.setFuzz(typed);
    try std.testing.expectEqualStrings("abc", p.recv(0, &input).?);
    // The input's slices swapped without setFuzz (the C API's goto): seen.
    const other = "LBS1" ++ "\x04eth0\x04\x04\x00\x02\x00zz";
    input.typed = other;
    try std.testing.expectEqualStrings("zz", p.recv(0, &input).?);
    // "eth0" as replies (1), as transfers (5), as a kind nobody knows: not
    // this port's record, so it is silent.
    inline for (.{ "\x01", "\x05", "\x63" }) |kind| {
        input.setFuzz("LBS1" ++ "\x04eth0" ++ kind ++ "\x05\x00\x03\x00abc");
        try std.testing.expect(!p.pending(0, &input) and p.recv(0, &input) == null and !input.exhausted);
    }
}

test "netdev: a restore drops the loopback frames queued after the snapshot" {
    // PLAN.md M32 BUG-5: restoreFrom reset `next` and `last_at` only, so a
    // frame queued late in one fuzz exec was pending in the next.
    const gpa = std.testing.allocator;
    var input: InputStream = .{};
    const l = try Port.create(gpa, null, ".", .{ .loopback = true });
    defer l.destroy();
    var snap: std.ArrayList(u8) = .empty;
    defer snap.deinit(gpa);
    try l.saveInto(gpa, &snap);
    l.send(1, "late");
    l.send(2, "later");
    try std.testing.expectEqualStrings("late", l.recv(3, &input).?);
    _ = l.restoreFrom(snap.items).?;
    try std.testing.expect(!l.pending(4, &input));
    try std.testing.expect(l.recv(4, &input) == null);
}

test "netdev: a linked port: sends go to the link, arrivals in (tick, ns, ord) order from their tick on" {
    // PLAN.md M33 FT-12: a linked set puts frames in at its boundaries, not
    // in the order they arrive; the queue's order is theirs.
    const gpa = std.testing.allocator;
    var input: InputStream = .{};
    const p = try Port.create(gpa, null, ".", .{});
    defer p.destroy();
    try std.testing.expect(!p.hasSource());
    const Sink = struct {
        got: std.ArrayList(u8) = .empty,
        fn send(ctx: *anyopaque, frame: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.got.appendSlice(std.testing.allocator, frame) catch {};
        }
    };
    var sink: Sink = .{};
    defer sink.got.deinit(gpa);
    p.linkTo(.{ .ctx = &sink, .send = Sink.send });
    p.send(3, "out");
    try std.testing.expectEqualStrings("out", sink.got.items);
    try p.arrive(.{ .at = 20, .ns = 800, .ord = 1, .data = "late" });
    try p.arrive(.{ .at = 10, .ns = 400, .ord = 0, .data = "first" });
    try p.arrive(.{ .at = 20, .ns = 790, .ord = 2, .data = "early" });
    try p.arrive(.{ .at = 20, .ns = 800, .ord = 1, .data = "tie" });
    try std.testing.expect(!p.pending(9, &input));
    try std.testing.expect(p.recv(9, &input) == null);
    try std.testing.expect(p.pending(10, &input));
    try std.testing.expectEqualStrings("first", p.recv(15, &input).?);
    try std.testing.expect(!p.pending(19, &input));
    try std.testing.expectEqualStrings("early", p.recv(20, &input).?);
    try std.testing.expectEqualStrings("late", p.recv(20, &input).?);
    try std.testing.expectEqualStrings("tie", p.recv(25, &input).?);
    try std.testing.expect(p.recv(1000, &input) == null);
    try std.testing.expectEqual(@as(u64, 4), p.stats.rx_frames);
    const s = try Port.create(gpa, null, ".", .{ .loopback = true });
    defer s.destroy();
    try std.testing.expect(s.hasSource());
}

test "netdev: the socket's stream framing" {
    const gpa = std.testing.allocator;
    var fds: [2]std.c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer _ = std.c.close(fds[1]);
    const p = try Port.create(gpa, null, ".", .{});
    defer p.destroy();
    p.fd = fds[0];
    setBlocking(p.fd, false);
    var input: InputStream = .{};
    writeAll(fds[1], "\x00\x00\x00\x02hi\x00\x00\x00\x03");
    try std.testing.expectEqualStrings("hi", p.recv(0, &input).?);
    try std.testing.expect(p.recv(0, &input) == null);
    writeAll(fds[1], "abc");
    try std.testing.expectEqualStrings("abc", p.recv(0, &input).?);
    p.send(0, "xyz");
    var got: [7]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 7), std.c.read(fds[1], &got, 7));
    try std.testing.expectEqualSlices(u8, "\x00\x00\x00\x03xyz", &got);
}

test "netdev: parse the machine file's object" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"pcap_in\": \"x.pcap\", \"gap\": \"1K\", \"pcap\": \"o.pcap\"}", .{});
    const s = try parseSpec(v, &why);
    try std.testing.expectEqual(@as(u64, 1024), s.gap);
    const two = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"pcap_in\": \"x\", \"socket\": \"s\"}", .{});
    try std.testing.expectError(error.BadValue, parseSpec(two, &why));
    // "wake" (PLAN.md M33 FT-12 stage 6): a flag, no source -- the port is
    // still a link's end -- and off unless asked for.
    try std.testing.expect(!s.wake);
    const w = try parseSpec(try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"wake\": true}", .{}), &why);
    try std.testing.expect(w.wake);
    const port = try Port.create(std.testing.allocator, null, ".", w);
    defer port.destroy();
    try std.testing.expect(port.wake and !port.hasSource());
    try std.testing.expectError(error.BadValue, parseSpec(try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"wake\": 1}", .{}), &why));
}
