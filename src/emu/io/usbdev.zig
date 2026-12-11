//! A USB port: the host side of a USB device controller model (PLAN.md
//! M28 IO-3). A machine file's peripheral entry gives its model one with
//!
//!     "usb": { "usbip": "@ladybug-usb" }
//!
//! and the model -- a device controller such as plugins/lib/stm32_otg.lua --
//! takes what the host does from it one event at a time (`dev:usb_next`) and
//! hands back each URB's result (`dev:usb_done`). Events are a bus reset, an
//! URB (an endpoint, a direction, a setup packet for endpoint 0, OUT data or
//! the IN length wanted) and the cancellation of one. What the model does
//! with an URB -- SETUP into its receive FIFO, IN packets from its transmit
//! FIFOs, NAKs and STALLs -- is the model's; this side only moves URBs.
//!
//! Where URBs come from is one of:
//!
//!   - `"usbip": ADDR`: a USB/IP server (src/emu/io/usbip.zig) on a Unix socket
//!     (a path, or `@NAME` in Linux's abstract namespace) or TCP
//!     (`HOST:PORT`, `:PORT` or `PORT`, on 127.0.0.1 unless a host is
//!     given). It answers OP_REQ_DEVLIST and OP_REQ_IMPORT with what the
//!     device's own descriptors say: when the device first connects the
//!     port resets it and reads its device and configuration descriptors,
//!     as a hub's driver would, before answering. After an import, every
//!     USBIP_CMD_SUBMIT is an URB for the model and its USBIP_RET_SUBMIT the
//!     model's result; USBIP_CMD_UNLINK cancels one. A SET_FEATURE(PORT_
//!     RESET) to the port (vhci-hcd's reset, as usbip-host takes it) is a bus
//!     reset. A client may disconnect and another connect. What arrives
//!     when is the host's: not reproducible.
//!   - `"fuzz": true`: the fuzz input, once the run has one: a bus reset,
//!     then records, one URB at a time (the next once the last is done or
//!     timed out). A record is a byte `h` -- 0x40 set: a bus reset; else
//!     the endpoint in bits 3:0 -- then for endpoint 0 an 8-byte setup
//!     packet and, for an OUT request, wLength bytes of data (fewer if the
//!     input ends: a short data stage); for another endpoint a 2-byte
//!     little-endian length and, unless bit 7 (IN) is set, that many bytes.
//!     When the input is used up and the last URB done, the run ends
//!     `grace` instructions later (so the firmware handles the last one).
//!
//! `"record": FILE` writes every URB the model is given from a USB/IP
//! client in the fuzz input's format: a session recorded is a seed.
//! `"exit_on_detach": true` ends the run (as input running out does) once a
//! client that imported the device disconnects.
//! `"timeout": N` completes an URB the model has not finished in N
//! instructions with -ETIMEDOUT (default 50000 for fuzz, none for usbip:
//! its client unlinks).

const std = @import("std");
const Allocator = std.mem.Allocator;
const InputStream = @import("../space.zig").InputStream;
const hostio = @import("hostio.zig");
pub const usbip = @import("usbip.zig");

pub const Spec = struct {
    usbip: ?[]const u8 = null,
    fuzz: bool = false,
    /// With `fuzz`: the typed input's record to read; empty, the default stream.
    stream: []const u8 = "",
    record: ?[]const u8 = null,
    timeout: ?u64 = null,
    grace: u64 = 20000,
    exit_on_detach: bool = false,
};

/// The most an URB may carry: a firmware's endpoint, not a disk.
pub const MAX_URB = 1 << 20;
/// The most of a client's stream held unread: one whole largest message
/// (a CMD_SUBMIT with MAX_URB bytes and 1024 ISO descriptors) and one
/// read. Past it the port stops reading until a message is consumed; the
/// rest waits in the socket (PLAN.md M32 BUG-5: `rbuf` had no bound).
pub const MAX_RBUF = usbip.HEADER_LEN + MAX_URB + 1024 * 16 + READ_CHUNK;
const READ_CHUNK = 16384;

pub const Stats = struct {
    urbs: u64 = 0,
    setups: u64 = 0,
    in_bytes: u64 = 0,
    out_bytes: u64 = 0,
    stalls: u64 = 0,
    errors: u64 = 0,
    resets: u64 = 0,
    unlinks: u64 = 0,
    timeouts: u64 = 0,
    imports: u64 = 0,
};

pub const Error = error{ ListenFailed, WriteFailed } || Allocator.Error;

pub const Source = enum { probe, usbip, fuzz };

pub const Urb = struct {
    id: u32,
    /// The USB/IP sequence number (source usbip).
    seq: u32 = 0,
    source: Source,
    ep: u8,
    in: bool,
    setup: ?[8]u8 = null,
    /// OUT data (owned).
    data: []u8 = &.{},
    /// transfer_buffer_length: the IN length wanted, or the OUT length.
    len: u32,
    flags: u32 = 0,
    taken_at: u64 = 0,
};

pub const Event = union(enum) {
    reset,
    urb: Urb,
    /// The model drops this URB (unlinked, timed out, the client left).
    unlink: u32,
};

const Conn = struct {
    fd: std.posix.fd_t,
    rbuf: std.ArrayList(u8) = .empty,
    imported: bool = false,
    /// An OP_REQ_DEVLIST or OP_REQ_IMPORT waiting for the probe.
    waiting: ?u16 = null,
};

pub const Port = struct {
    gpa: Allocator,
    name: []const u8 = "",
    backend: []const u8 = "none",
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
    timeout: u64 = 0,
    grace: u64 = 20000,
    events: std.ArrayList(Event) = .empty,
    inflight: std.ArrayList(Urb) = .empty,
    next_id: u32 = 1,
    // usbip
    listen_fd: std.posix.fd_t = -1,
    conn: ?Conn = null,
    unix_path: ?[]u8 = null,
    // The probe: reset, device descriptor, configuration (9, then whole).
    probe_step: u8 = 0,
    probe_done: bool = false,
    info: usbip.DeviceInfo = .{},
    ifaces: [16][3]u8 = undefined,
    /// The configuration descriptor's wTotalLength, as the probe read it.
    cfg_total: u16 = 9,
    /// The last device descriptor the firmware gave (any reader).
    vid: ?u16 = null,
    pid: ?u16 = null,
    /// SET_CONFIGURATION's value, once one completed.
    configuration: ?u8 = null,
    // fuzz
    fuzz_started: bool = false,
    drained_at: ?u64 = null,
    record_fd: ?std.posix.fd_t = null,
    exit_on_detach: bool = false,
    /// A client that imported the device left (and exit_on_detach).
    ended: bool = false,
    stats: Stats = .{},
    /// The last event's OUT data, freed at the next call.
    last_data: []u8 = &.{},

    pub fn create(gpa: Allocator, machine_dir: []const u8, spec: Spec) Error!*Port {
        const self = try gpa.create(Port);
        self.* = .{ .gpa = gpa, .fuzz = spec.fuzz, .grace = spec.grace, .exit_on_detach = spec.exit_on_detach };
        self.stream_len = @intCast(@min(spec.stream.len, self.stream_buf.len));
        @memcpy(self.stream_buf[0..self.stream_len], spec.stream[0..self.stream_len]);
        errdefer self.destroy();
        self.timeout = spec.timeout orelse if (spec.fuzz) 50000 else 0;
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        if (spec.usbip) |addr| {
            self.backend = "usbip";
            try self.listen(addr, machine_dir);
            // The hub's look at a newly connected device.
            try self.events.append(gpa, .reset);
            try self.probe(0);
        }
        if (spec.fuzz) self.backend = "fuzz";
        if (spec.record) |p| {
            const path = resolve(&pbuf, machine_dir, p);
            var zbuf: [std.fs.max_path_bytes + 1]u8 = undefined;
            const z = std.fmt.bufPrintZ(&zbuf, "{s}", .{path}) catch return Error.WriteFailed;
            const fd = std.c.open(z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, @as(std.c.mode_t, 0o644));
            if (fd < 0) return Error.WriteFailed;
            self.record_fd = fd;
        }
        return self;
    }

    pub fn destroy(self: *Port) void {
        const gpa = self.gpa;
        for (self.events.items) |e| switch (e) {
            .urb => |u| gpa.free(u.data),
            else => {},
        };
        self.events.deinit(gpa);
        for (self.inflight.items) |u| gpa.free(u.data);
        self.inflight.deinit(gpa);
        if (self.last_data.len != 0) gpa.free(self.last_data);
        self.closeConn();
        if (self.listen_fd >= 0) _ = std.c.close(self.listen_fd);
        if (self.unix_path) |p| {
            var zbuf: [std.fs.max_path_bytes + 1]u8 = undefined;
            if (std.fmt.bufPrintZ(&zbuf, "{s}", .{p})) |z| {
                _ = std.c.unlink(z);
            } else |_| {}
            gpa.free(p);
        }
        if (self.record_fd) |fd| _ = std.c.close(fd);
        gpa.destroy(self);
    }

    fn resolve(buf: []u8, dir: []const u8, p: []const u8) []const u8 {
        if (std.fs.path.isAbsolute(p)) return p;
        return std.fmt.bufPrint(buf, "{s}/{s}", .{ dir, p }) catch p;
    }

    // -- the model's side ---------------------------------------------------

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
    pub const stream_kind = .transfers;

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

    /// Is an event waiting? Consumes nothing (but polls the socket).
    pub fn pending(self: *Port, now: u64, input: *InputStream) bool {
        self.service(now);
        if (self.ended) input.exhausted = true;
        self.expire(now);
        if (self.events.items.len != 0) return true;
        if (!self.fuzz) return false;
        if (self.src(input).data.len == 0) return false;
        // The next record, or (input used up) the grace period's end: next()
        // decides which.
        return self.inflight.items.len == 0;
    }

    /// The next event for the model, or null. An URB's data slice is the
    /// port's until the next call.
    pub fn next(self: *Port, now: u64, input: *InputStream) ?Event {
        if (self.last_data.len != 0) {
            self.gpa.free(self.last_data);
            self.last_data = &.{};
        }
        self.service(now);
        if (self.ended) input.exhausted = true;
        self.expire(now);
        if (self.fuzz) {
            const in = self.src(input);
            if (in.data.len != 0) self.fuzzNext(now, in);
            self.sync(input);
        }
        if (self.events.items.len == 0) return null;
        const e = self.events.orderedRemove(0);
        switch (e) {
            .urb => |taken| {
                var u = taken;
                u.taken_at = now;
                self.stats.urbs += 1;
                if (u.setup != null) self.stats.setups += 1;
                if (!u.in) self.stats.out_bytes += u.data.len;
                if (u.source == .usbip) self.recordUrb(&u);
                // The model copies the data now; the port keeps the URB
                // (without its data) until it is done.
                self.last_data = u.data;
                var kept = u;
                kept.data = &.{};
                self.inflight.append(self.gpa, kept) catch {};
                return .{ .urb = u };
            },
            .reset => {
                self.stats.resets += 1;
                if (self.record_fd != null and self.conn != null and self.conn.?.imported) self.recordBytes(&.{0x40});
            },
            .unlink => {},
        }
        return e;
    }

    /// The model is done with URB `id`: its status (0, or a negative
    /// errno: -EPIPE for a STALL) and, for IN, the data (else `actual`,
    /// the OUT bytes taken).
    pub fn complete(self: *Port, now: u64, id: u32, status: i32, in_data: []const u8, actual: u32) void {
        _ = now;
        const i = for (self.inflight.items, 0..) |u, k| {
            if (u.id == id) break k;
        } else return;
        const u = self.inflight.orderedRemove(i);
        if (status == -usbip.EPIPE) self.stats.stalls += 1 else if (status != 0) self.stats.errors += 1;
        if (u.in) self.stats.in_bytes += in_data.len;
        self.learn(&u, status, in_data);
        switch (u.source) {
            .usbip => self.reply(u.seq, status, if (u.in) @intCast(in_data.len) else actual, if (u.in) in_data else ""),
            .probe => self.probeDone(&u, status, in_data),
            .fuzz => {},
        }
    }

    /// What the firmware's answers say about the device, for `emu --json`.
    fn learn(self: *Port, u: *const Urb, status: i32, in_data: []const u8) void {
        const s = u.setup orelse return;
        if (status != 0) return;
        if (s[0] == 0x80 and s[1] == 6 and s[3] == 1 and in_data.len >= 12) {
            self.vid = std.mem.readInt(u16, in_data[8..10], .little);
            self.pid = std.mem.readInt(u16, in_data[10..12], .little);
        } else if (s[0] == 0x00 and s[1] == 9) {
            self.configuration = s[2];
        }
    }

    fn expire(self: *Port, now: u64) void {
        if (self.timeout == 0) return;
        var i: usize = 0;
        while (i < self.inflight.items.len) {
            const u = self.inflight.items[i];
            if (now -| u.taken_at < self.timeout) {
                i += 1;
                continue;
            }
            _ = self.inflight.orderedRemove(i);
            self.stats.timeouts += 1;
            self.events.append(self.gpa, .{ .unlink = u.id }) catch {};
            switch (u.source) {
                .usbip => self.reply(u.seq, -usbip.ETIMEDOUT, 0, ""),
                .probe => self.probeDone(&u, -usbip.ETIMEDOUT, ""),
                .fuzz => {},
            }
        }
    }

    // -- the fuzz input -----------------------------------------------------

    fn fuzzNext(self: *Port, now: u64, input: *InputStream) void {
        if (!self.fuzz_started) {
            self.fuzz_started = true;
            self.events.append(self.gpa, .reset) catch {};
            return;
        }
        if (self.events.items.len != 0 or self.inflight.items.len != 0) return;
        if (input.remaining() == 0) {
            // Used up: end the run once the firmware had time for the last.
            const at = self.drained_at orelse blk: {
                self.drained_at = now;
                break :blk now;
            };
            if (now -| at >= self.grace) input.exhausted = true;
            return;
        }
        const h: u8 = @intCast(input.take(1) catch return);
        if (h & 0x40 != 0) {
            self.events.append(self.gpa, .reset) catch {};
            return;
        }
        const ep: u8 = h & 0x0f;
        var u: Urb = .{ .id = self.newId(), .source = .fuzz, .ep = ep, .in = false, .len = 0 };
        if (ep == 0) {
            if (input.remaining() < 8) {
                input.pos = input.data.len;
                return;
            }
            var s: [8]u8 = undefined;
            @memcpy(&s, input.data[input.pos..][0..8]);
            input.pos += 8;
            const wlen = std.mem.readInt(u16, s[6..8], .little);
            u.setup = s;
            u.in = s[0] & 0x80 != 0;
            u.len = wlen;
            if (!u.in and wlen > 0) {
                const n = @min(wlen, input.remaining());
                u.data = self.gpa.dupe(u8, input.data[input.pos..][0..n]) catch return;
                input.pos += n;
                u.len = @intCast(n);
            }
        } else {
            if (input.remaining() < 2) {
                input.pos = input.data.len;
                return;
            }
            const n: u32 = @intCast(input.take(2) catch return);
            u.len = n;
            u.in = h & 0x80 != 0;
            if (!u.in) {
                const k = @min(n, input.remaining());
                u.data = self.gpa.dupe(u8, input.data[input.pos..][0..k]) catch return;
                input.pos += k;
                u.len = @intCast(k);
            }
        }
        self.events.append(self.gpa, .{ .urb = u }) catch self.gpa.free(u.data);
    }

    fn newId(self: *Port) u32 {
        const id = self.next_id;
        self.next_id +%= 1;
        if (self.next_id == 0) self.next_id = 1;
        return id;
    }

    /// One URB in the fuzz input's format.
    pub fn encodeRecord(out: *std.ArrayList(u8), gpa: Allocator, u: *const Urb) Allocator.Error!void {
        if (u.setup) |s| {
            try out.append(gpa, if (u.in) 0x80 else 0x00);
            try out.appendSlice(gpa, &s);
            if (!u.in) {
                const wlen = std.mem.readInt(u16, s[6..8], .little);
                const n = @min(u.data.len, wlen);
                try out.appendSlice(gpa, u.data[0..n]);
                try out.appendNTimes(gpa, 0, wlen - n);
            }
            return;
        }
        try out.append(gpa, (u.ep & 0x0f) | (if (u.in) @as(u8, 0x80) else 0));
        const n: u16 = @intCast(@min(if (u.in) u.len else u.data.len, 0xffff));
        var b: [2]u8 = undefined;
        std.mem.writeInt(u16, &b, n, .little);
        try out.appendSlice(gpa, &b);
        if (!u.in) try out.appendSlice(gpa, u.data[0..n]);
    }

    fn recordUrb(self: *Port, u: *const Urb) void {
        if (self.record_fd == null) return;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        encodeRecord(&out, self.gpa, u) catch return;
        self.recordBytes(out.items);
    }

    fn recordBytes(self: *Port, b: []const u8) void {
        if (self.record_fd) |fd| writeAll(fd, b);
    }

    // -- the probe ----------------------------------------------------------

    fn probe(self: *Port, which: u8) Allocator.Error!void {
        self.probe_step = which;
        const len: u16 = switch (which) {
            0 => 18,
            1 => 9,
            else => @intCast(@min(self.cfg_total, 1024)),
        };
        const desc: u8 = if (which == 0) 1 else 2;
        const s: [8]u8 = .{ 0x80, 6, 0, desc, 0, 0, @truncate(len), @truncate(len >> 8) };
        try self.events.append(self.gpa, .{ .urb = .{ .id = self.newId(), .source = .probe, .ep = 0, .in = true, .setup = s, .len = len } });
    }

    fn probeDone(self: *Port, u: *const Urb, status: i32, d: []const u8) void {
        _ = u;
        if (status != 0) return self.finishProbe();
        switch (self.probe_step) {
            0 => {
                if (d.len >= 18) {
                    self.info.bcd_device = std.mem.readInt(u16, d[12..14], .little);
                    self.info.vid = std.mem.readInt(u16, d[8..10], .little);
                    self.info.pid = std.mem.readInt(u16, d[10..12], .little);
                    self.info.class = d[4];
                    self.info.subclass = d[5];
                    self.info.protocol = d[6];
                    self.info.num_configs = d[17];
                }
                self.probe(1) catch self.finishProbe();
            },
            1 => {
                if (d.len >= 4) self.cfg_total = std.mem.readInt(u16, d[2..4], .little);
                self.probe(2) catch self.finishProbe();
            },
            else => {
                var cv: u8 = 0;
                const n = usbip.parseConfig(d, &cv, &self.ifaces);
                self.info.interfaces = self.ifaces[0..n];
                self.finishProbe();
            },
        }
    }

    fn finishProbe(self: *Port) void {
        self.probe_done = true;
        // vhci's enumeration starts from the default state, as after a
        // plug-in: the probe left the device unaddressed and unconfigured.
        if (self.conn) |*c| if (c.waiting) |code| {
            c.waiting = null;
            self.answerOp(code);
        };
    }

    // -- the USB/IP server --------------------------------------------------

    fn listen(self: *Port, addr: []const u8, machine_dir: []const u8) Error!void {
        const colon = std.mem.lastIndexOfScalar(u8, addr, ':');
        const is_tcp = addr.len > 0 and addr[0] != '@' and addr[0] != '/' and addr[0] != '.' and
            (colon != null or allDigits(addr));
        if (is_tcp) {
            const host = if (colon) |c| addr[0..c] else "";
            const port_s = if (colon) |c| addr[c + 1 ..] else addr;
            const port = std.fmt.parseInt(u16, port_s, 10) catch return Error.ListenFailed;
            var ip: [4]u8 = .{ 127, 0, 0, 1 };
            if (host.len != 0 and !std.mem.eql(u8, host, "localhost")) {
                var it = std.mem.splitScalar(u8, host, '.');
                var k: usize = 0;
                while (it.next()) |part| : (k += 1) {
                    if (k >= 4) return Error.ListenFailed;
                    ip[k] = std.fmt.parseInt(u8, part, 10) catch return Error.ListenFailed;
                }
                if (k != 4) return Error.ListenFailed;
            }
            const fd = std.c.socket(std.c.AF.INET, std.c.SOCK.STREAM, 0);
            if (fd < 0) return Error.ListenFailed;
            errdefer _ = std.c.close(fd);
            const one: c_int = 1;
            _ = std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.REUSEADDR, &one, @sizeOf(c_int));
            var sa: std.c.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast(ip) };
            if (std.c.bind(fd, @ptrCast(&sa), @sizeOf(std.c.sockaddr.in)) != 0) return Error.ListenFailed;
            if (std.c.listen(fd, 4) != 0) return Error.ListenFailed;
            setBlocking(fd, false);
            self.listen_fd = fd;
            return;
        }
        var pbuf: [std.fs.max_path_bytes]u8 = undefined;
        const path = if (addr.len > 0 and addr[0] == '@') addr else resolve(&pbuf, machine_dir, addr);
        const fd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM, 0);
        if (fd < 0) return Error.ListenFailed;
        errdefer _ = std.c.close(fd);
        var sa: std.c.sockaddr.un = .{ .family = std.c.AF.UNIX, .path = @splat(0) };
        if (path.len == 0 or path.len >= sa.path.len) return Error.ListenFailed;
        @memcpy(sa.path[0..path.len], path);
        var len: std.c.socklen_t = @sizeOf(std.c.sockaddr.un);
        if (path[0] == '@') {
            sa.path[0] = 0;
            len = @intCast(@offsetOf(std.c.sockaddr.un, "path") + path.len);
        } else {
            var zbuf: [std.fs.max_path_bytes + 1]u8 = undefined;
            const z = std.fmt.bufPrintZ(&zbuf, "{s}", .{path}) catch return Error.ListenFailed;
            _ = std.c.unlink(z);
            self.unix_path = try self.gpa.dupe(u8, path);
        }
        if (std.c.bind(fd, @ptrCast(&sa), len) != 0) return Error.ListenFailed;
        if (std.c.listen(fd, 4) != 0) return Error.ListenFailed;
        setBlocking(fd, false);
        self.listen_fd = fd;
    }

    fn closeConn(self: *Port) void {
        var c = self.conn orelse return;
        _ = std.c.close(c.fd);
        c.rbuf.deinit(self.gpa);
        self.conn = null;
    }

    /// The client went away: its URBs are dropped, the model told.
    fn detach(self: *Port) void {
        const was = self.conn.?.imported;
        self.closeConn();
        if (!was) return;
        if (self.exit_on_detach) self.ended = true;
        var i: usize = 0;
        while (i < self.events.items.len) {
            switch (self.events.items[i]) {
                .urb => |u| if (u.source == .usbip) {
                    self.gpa.free(u.data);
                    _ = self.events.orderedRemove(i);
                    continue;
                },
                else => {},
            }
            i += 1;
        }
        i = 0;
        while (i < self.inflight.items.len) {
            const u = self.inflight.items[i];
            if (u.source == .usbip) {
                _ = self.inflight.orderedRemove(i);
                self.events.append(self.gpa, .{ .unlink = u.id }) catch {};
                continue;
            }
            i += 1;
        }
    }

    /// Accept a client, read what it sent, act on whole messages.
    fn service(self: *Port, now: u64) void {
        _ = now;
        if (self.listen_fd < 0) return;
        if (self.conn == null) {
            const fd = std.c.accept(self.listen_fd, null, null);
            if (fd < 0) return;
            setBlocking(fd, false);
            self.conn = .{ .fd = fd };
        }
        var buf: [READ_CHUNK]u8 = undefined;
        while (self.conn) |*c| {
            if (c.rbuf.items.len + buf.len > MAX_RBUF) break;
            const n = std.c.read(c.fd, &buf, buf.len);
            if (n == 0) return self.detach();
            if (n < 0) {
                if (std.c._errno().* == @intFromEnum(std.c.E.AGAIN)) break;
                return self.detach();
            }
            c.rbuf.appendSlice(self.gpa, buf[0..@intCast(n)]) catch return self.detach();
        }
        while (self.conn != null and self.step()) {}
    }

    /// Handle one whole message from the client; false if there is none.
    fn step(self: *Port) bool {
        const c = &(self.conn.?);
        const b = c.rbuf.items;
        if (!c.imported) {
            if (c.waiting != null or b.len < 8) return false;
            const code = std.mem.readInt(u16, b[2..4], .big);
            const need: usize = switch (code) {
                usbip.OP_REQ_DEVLIST => 8,
                usbip.OP_REQ_IMPORT => 8 + 32,
                else => {
                    self.detach();
                    return false;
                },
            };
            if (b.len < need) return false;
            // OP_REQ_IMPORT names a bus ID: the probe's device is the only
            // one, so a client asking for another is refused (status 1).
            if (code == usbip.OP_REQ_IMPORT and !std.mem.eql(u8, std.mem.sliceTo(b[8..40], 0), self.info.busid)) {
                self.consume(need);
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(self.gpa);
                usbip.repImport(&out, self.gpa, null) catch return false;
                self.send(out.items);
                return self.conn != null;
            }
            self.consume(need);
            if (!self.probe_done) {
                c.waiting = code;
                return false;
            }
            self.answerOp(code);
            return self.conn != null;
        }
        if (b.len < usbip.HEADER_LEN) return false;
        const h = usbip.parseHeader(b[0..usbip.HEADER_LEN]);
        switch (h.command) {
            usbip.CMD_SUBMIT => {
                if (h.length > MAX_URB or h.isoCount() > 1024) {
                    self.detach();
                    return false;
                }
                const out_len: usize = if (h.direction == usbip.DIR_OUT) h.length else 0;
                const need = usbip.HEADER_LEN + out_len + @as(usize, h.isoCount()) * 16;
                if (b.len < need) return false;
                const data = self.gpa.dupe(u8, b[usbip.HEADER_LEN..][0..out_len]) catch {
                    self.detach();
                    return false;
                };
                self.consume(need);
                self.submit(h, data);
            },
            usbip.CMD_UNLINK => {
                self.consume(usbip.HEADER_LEN);
                self.unlink(h.seqnum, h.unlink_seqnum);
            },
            else => {
                self.detach();
                return false;
            },
        }
        return self.conn != null;
    }

    fn consume(self: *Port, n: usize) void {
        const c = &(self.conn.?);
        const rest = c.rbuf.items.len - n;
        std.mem.copyForwards(u8, c.rbuf.items[0..rest], c.rbuf.items[n..]);
        c.rbuf.shrinkRetainingCapacity(rest);
    }

    fn answerOp(self: *Port, code: u16) void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        if (code == usbip.OP_REQ_DEVLIST) {
            usbip.repDevlist(&out, self.gpa, &self.info) catch return;
            self.send(out.items);
            return;
        }
        // OP_REQ_IMPORT: the bus ID asked for is the probe's (`step`
        // refused any other).
        usbip.repImport(&out, self.gpa, &self.info) catch return;
        self.send(out.items);
        if (self.conn) |*c| c.imported = true;
        self.stats.imports += 1;
    }

    fn submit(self: *Port, h: usbip.Header, data: []u8) void {
        const ep: u8 = @intCast(h.ep & 0x0f);
        const is_in = h.direction == usbip.DIR_IN;
        // A SET_FEATURE(PORT_RESET) to the hub port: usbip-host resets the
        // device and completes the URB itself.
        if (ep == 0 and h.setup[0] == 0x23 and h.setup[1] == 3 and h.setup[2] == 4 and h.setup[3] == 0) {
            self.gpa.free(data);
            self.events.append(self.gpa, .reset) catch {};
            self.reply(h.seqnum, 0, 0, "");
            return;
        }
        if (h.isoCount() != 0) {
            self.gpa.free(data);
            self.reply(h.seqnum, -usbip.EPROTO, 0, "");
            return;
        }
        const u: Urb = .{ .id = self.newId(), .seq = h.seqnum, .source = .usbip, .ep = ep, .in = is_in, .setup = if (ep == 0) h.setup else null, .data = data, .len = h.length, .flags = h.flags };
        self.events.append(self.gpa, .{ .urb = u }) catch self.gpa.free(data);
    }

    fn unlink(self: *Port, seq: u32, target: u32) void {
        self.stats.unlinks += 1;
        for (self.events.items, 0..) |e, i| switch (e) {
            .urb => |u| if (u.source == .usbip and u.seq == target) {
                self.gpa.free(u.data);
                _ = self.events.orderedRemove(i);
                return self.replyUnlink(seq, -usbip.ECONNRESET);
            },
            else => {},
        };
        for (self.inflight.items, 0..) |u, i| if (u.source == .usbip and u.seq == target) {
            _ = self.inflight.orderedRemove(i);
            self.events.append(self.gpa, .{ .unlink = u.id }) catch {};
            return self.replyUnlink(seq, -usbip.ECONNRESET);
        };
        // Done already: its RET_SUBMIT went.
        self.replyUnlink(seq, 0);
    }

    fn reply(self: *Port, seq: u32, status: i32, actual: u32, in_data: []const u8) void {
        const c = self.conn orelse return;
        if (!c.imported) return;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        usbip.retSubmit(&out, self.gpa, seq, status, actual, in_data) catch return;
        self.send(out.items);
    }

    fn replyUnlink(self: *Port, seq: u32, status: i32) void {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(self.gpa);
        usbip.retUnlink(&out, self.gpa, seq, status) catch return;
        self.send(out.items);
    }

    fn send(self: *Port, bytes: []const u8) void {
        const c = self.conn orelse return;
        setBlocking(c.fd, true);
        writeAll(c.fd, bytes);
        setBlocking(c.fd, false);
    }

    // -- snapshots: the fuzz cursor (a client's traffic is the host's) ------
    pub const STATE_LEN = 16;
    pub fn saveInto(self: *const Port, gpa: Allocator, out: *std.ArrayList(u8)) Allocator.Error!void {
        var b: [STATE_LEN]u8 = @splat(0);
        b[0] = @intFromBool(self.fuzz_started);
        b[1] = @intFromBool(self.drained_at != null);
        // A named stream's cursor (a record holds at most 65535 bytes).
        std.mem.writeInt(u16, b[2..4], if (self.stream_len != 0) @intCast(@min(self.own.pos, 0xffff)) else 0, .little);
        std.mem.writeInt(u32, b[4..8], self.next_id, .little);
        std.mem.writeInt(u64, b[8..16], self.drained_at orelse 0, .little);
        try out.appendSlice(gpa, &b);
    }
    pub fn restoreFrom(self: *Port, blob: []const u8) ?usize {
        if (blob.len < STATE_LEN) return null;
        self.fuzz_started = blob[0] != 0;
        if (self.stream_len != 0) {
            // Applied by `resumeFuzz`, which knows the input.
            self.restored_pos = std.mem.readInt(u16, blob[2..4], .little);
            self.own.pos = @min(self.restored_pos, self.own.data.len);
        }
        self.drained_at = if (blob[1] != 0) std.mem.readInt(u64, blob[8..16], .little) else null;
        self.next_id = std.mem.readInt(u32, blob[4..8], .little);
        self.resetTransient();
        return STATE_LEN;
    }

    /// What no snapshot holds, dropped at every restore. A fuzzer's
    /// events and URBs in flight came from the last input and go (the
    /// model's own state is restored with them); a USB/IP client's are
    /// the host's, and dropping them would leave the client waiting on
    /// URBs nobody answers, so they stay.
    pub fn resetTransient(self: *Port) void {
        if (!self.fuzz) return;
        for (self.events.items) |e| switch (e) {
            .urb => |u| self.gpa.free(u.data),
            else => {},
        };
        self.events.clearRetainingCapacity();
        self.inflight.clearRetainingCapacity();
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

/// Parse a peripheral's `"usb"` object.
pub fn parseSpec(v: std.json.Value, why: *[]const u8) error{BadValue}!Spec {
    const o = switch (v) {
        .object => |x| x,
        else => {
            why.* = "usb (an object)";
            return error.BadValue;
        },
    };
    var s: Spec = .{};
    var it = o.iterator();
    while (it.next()) |e| {
        const k = e.key_ptr.*;
        const val = e.value_ptr.*;
        why.* = k;
        if (std.mem.eql(u8, k, "usbip")) {
            s.usbip = switch (val) {
                .string => |x| if (x.len == 0) return error.BadValue else x,
                else => return error.BadValue,
            };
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
        } else if (std.mem.eql(u8, k, "record")) {
            s.record = switch (val) {
                .string => |x| if (x.len == 0) return error.BadValue else x,
                else => return error.BadValue,
            };
        } else if (std.mem.eql(u8, k, "timeout")) {
            s.timeout = hostio.numberOf(val) orelse return error.BadValue;
        } else if (std.mem.eql(u8, k, "exit_on_detach")) {
            s.exit_on_detach = switch (val) {
                .bool => |b| b,
                else => return error.BadValue,
            };
        } else if (std.mem.eql(u8, k, "grace")) {
            s.grace = hostio.numberOf(val) orelse return error.BadValue;
        } else if (!std.mem.eql(u8, k, "comment")) return error.BadValue;
    }
    if (s.fuzz and s.usbip != null) {
        why.* = "usb (at most one of usbip, fuzz)";
        return error.BadValue;
    }
    return s;
}

fn allDigits(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| if (ch < '0' or ch > '9') return false;
    return true;
}

// -- tests --------------------------------------------------------------------

fn drainUrb(p: *Port, now: u64, input: *InputStream) ?Urb {
    while (p.next(now, input)) |e| switch (e) {
        .urb => |u| return u,
        else => {},
    };
    return null;
}

test "usbdev: URBs from the fuzz input, one at a time" {
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, ".", .{ .fuzz = true, .grace = 10 });
    defer p.destroy();
    var input: InputStream = .{};
    try std.testing.expect(p.next(0, &input) == null);
    // GET_DESCRIPTOR(device), SET_CONFIGURATION with OUT data of 2 (a
    // made-up OUT request), a bulk OUT of 3 on EP1, a bulk IN of 64 on EP1.
    input.reset("\x80\x80\x06\x00\x01\x00\x00\x12\x00" ++ "\x00\x21\x20\x00\x00\x00\x00\x02\x00AB" ++ "\x01\x03\x00xyz" ++ "\x81\x40\x00");
    try std.testing.expect(p.pending(0, &input));
    try std.testing.expect(p.next(0, &input).? == .reset);
    const a = drainUrb(p, 1, &input).?;
    try std.testing.expect(a.in and a.ep == 0 and a.len == 18 and a.setup.?[1] == 6);
    // Nothing more until it is done.
    try std.testing.expect(p.next(2, &input) == null);
    p.complete(3, a.id, 0, "\x12\x01\x00\x02\x00\x00\x00\x40\x83\x04\x40\x57\x00\x02\x01\x02\x03\x01", 0);
    try std.testing.expectEqual(@as(?u16, 0x5740), p.pid);
    const b = drainUrb(p, 4, &input).?;
    try std.testing.expect(!b.in and b.len == 2);
    try std.testing.expectEqualStrings("AB", b.data);
    p.complete(5, b.id, 0, "", 2);
    const c = drainUrb(p, 6, &input).?;
    try std.testing.expect(!c.in and c.ep == 1);
    try std.testing.expectEqualStrings("xyz", c.data);
    p.complete(7, c.id, 0, "", 3);
    const d = drainUrb(p, 8, &input).?;
    try std.testing.expect(d.in and d.ep == 1 and d.len == 64);
    p.complete(9, d.id, -usbip.EPIPE, "", 0);
    try std.testing.expectEqual(@as(u64, 1), p.stats.stalls);
    try std.testing.expect(p.next(10, &input) == null);
    try std.testing.expect(!input.exhausted);
    try std.testing.expect(p.next(25, &input) == null);
    try std.testing.expect(input.exhausted);
    try std.testing.expectEqual(@as(u64, 4), p.stats.urbs);
}

test "usbdev: \"fuzz\": \"NAME\" reads the typed input's record of that name, from its start at every input" {
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, ".", .{ .fuzz = true, .stream = "usb0", .grace = 10 });
    defer p.destroy();
    var input: InputStream = .{};
    try std.testing.expect(p.next(0, &input) == null);
    // The default stream holds an OUT on endpoint 3 nobody is to see; the
    // record a GET_DESCRIPTOR and an OUT of "xyz" on endpoint 1.
    const typed = "LBS1" ++ "\x00\x00\x05\x00\x03\x02\x00QQ" ++
        "\x04usb0\x05\x0f\x00" ++ "\x80\x80\x06\x00\x01\x00\x00\x12\x00" ++ "\x01\x03\x00xyz";
    for (0..2) |round| {
        const t0: u64 = round * 100;
        input.setFuzz(typed);
        p.resetTransient();
        try std.testing.expect(p.pending(t0, &input));
        const a = drainUrb(p, t0 + 1, &input).?;
        try std.testing.expect(a.in and a.ep == 0 and a.len == 18);
        p.complete(t0 + 2, a.id, 0, "\x12\x01\x00\x02\x00\x00\x00\x40\x83\x04\x40\x57\x00\x02\x01\x02\x03\x01", 0);
        const b = drainUrb(p, t0 + 3, &input).?;
        try std.testing.expect(!b.in and b.ep == 1);
        try std.testing.expectEqualStrings("xyz", b.data);
        p.complete(t0 + 4, b.id, 0, "", 3);
        try std.testing.expectEqual(@as(usize, 5), input.remaining()); // the default stream untouched
        // Used up: the run ends after the grace period.
        try std.testing.expect(p.next(t0 + 5, &input) == null);
        try std.testing.expect(!input.exhausted);
        try std.testing.expect(p.next(t0 + 20, &input) == null);
        try std.testing.expect(input.exhausted);
        // What a snapshot restore does between a fuzzer's execs.
        p.fuzz_started = false;
        p.drained_at = null;
    }
    // Without the record: silent, and nothing ends.
    input.setFuzz("\x03\x02\x00QQ");
    try std.testing.expect(!p.pending(300, &input) and p.next(300, &input) == null and p.next(400, &input) == null);
    try std.testing.expect(!input.exhausted);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), "{\"fuzz\": \"usb0\"}", .{});
    var why: []const u8 = "";
    const spec = try parseSpec(v, &why);
    try std.testing.expect(spec.fuzz);
    try std.testing.expectEqualStrings("usb0", spec.stream);
}

test "usbdev: a named stream's place is in the port's snapshot state; a record of another kind is not transfers" {
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, ".", .{ .fuzz = true, .stream = "usb0", .grace = 10 });
    defer p.destroy();
    var input: InputStream = .{};
    // Three OUTs on endpoint 1: "a", "b", "c".
    const typed = "LBS1" ++ "\x04usb0\x05\x0c\x00" ++ "\x01\x01\x00a" ++ "\x01\x01\x00b" ++ "\x01\x01\x00c";
    input.setFuzz(typed);
    const a = drainUrb(p, 1, &input).?;
    try std.testing.expectEqualStrings("a", a.data);
    p.complete(2, a.id, 0, "", 1);
    var snap: std.ArrayList(u8) = .empty;
    defer snap.deinit(gpa);
    p.settle(&input);
    try p.saveInto(gpa, &snap);
    try std.testing.expectEqual(Port.STATE_LEN, snap.items.len);
    const b = drainUrb(p, 3, &input).?;
    try std.testing.expectEqualStrings("b", b.data);
    p.complete(4, b.id, 0, "", 1);
    const c = drainUrb(p, 5, &input).?;
    try std.testing.expectEqualStrings("c", c.data);
    p.complete(6, c.id, 0, "", 1);
    // Back to the snapshot: "b" again.
    _ = p.restoreFrom(snap.items).?;
    p.resumeFuzz(&input);
    const b2 = drainUrb(p, 3, &input).?;
    try std.testing.expectEqualStrings("b", b2.data);
    p.complete(4, b2.id, 0, "", 1);
    // "usb0" as frames (4) or replies (1): not this port's record.
    inline for (.{ "\x04", "\x01", "\x63" }) |kind| {
        var zero: [Port.STATE_LEN]u8 = @splat(0);
        _ = p.restoreFrom(&zero).?;
        p.resumeFuzz(&input);
        input.setFuzz("LBS1" ++ "\x04usb0" ++ kind ++ "\x04\x00\x01\x01\x00a");
        try std.testing.expect(!p.pending(0, &input) and p.next(0, &input) == null and p.next(100, &input) == null);
        try std.testing.expect(!input.exhausted);
    }
}

test "usbdev: an URB the model never finishes times out" {
    const gpa = std.testing.allocator;
    const p = try Port.create(gpa, ".", .{ .fuzz = true, .timeout = 100 });
    defer p.destroy();
    var input: InputStream = .{};
    input.reset("\x81\x40\x00\x81\x40\x00");
    const a = drainUrb(p, 0, &input).?;
    try std.testing.expect(p.next(50, &input) == null);
    try std.testing.expect(!p.pending(60, &input));
    // The model asks only when something is pending: the timeout is.
    try std.testing.expect(p.pending(150, &input));
    const e = p.next(150, &input).?;
    try std.testing.expectEqual(a.id, e.unlink);
    try std.testing.expect(drainUrb(p, 151, &input) != null);
    try std.testing.expectEqual(@as(u64, 1), p.stats.timeouts);
}

test "usbdev: records round-trip through the fuzz format" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var data = "hi".*;
    try Port.encodeRecord(&out, gpa, &.{ .id = 1, .source = .usbip, .ep = 0, .in = false, .setup = .{ 0x21, 0x20, 0, 0, 0, 0, 2, 0 }, .data = &data, .len = 2 });
    try Port.encodeRecord(&out, gpa, &.{ .id = 2, .source = .usbip, .ep = 2, .in = true, .len = 64 });
    try std.testing.expectEqualSlices(u8, "\x00\x21\x20\x00\x00\x00\x00\x02\x00hi\x82\x40\x00", out.items);
}

test "usbdev: a USB/IP session over a socket pair" {
    const gpa = std.testing.allocator;
    var fds: [2]std.c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer _ = std.c.close(fds[1]);
    const p = try Port.create(gpa, ".", .{});
    defer p.destroy();
    p.backend = "usbip";
    p.listen_fd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM, 0); // never accepted from
    setBlocking(fds[0], false);
    p.conn = .{ .fd = fds[0] };
    var input: InputStream = .{};
    // The probe first: reset, the device descriptor, the configuration.
    try p.events.append(gpa, .reset);
    try p.probe(0);
    writeAll(fds[1], "\x01\x11\x80\x05\x00\x00\x00\x00");
    try std.testing.expect(p.next(0, &input).? == .reset);
    try std.testing.expect(p.conn.?.waiting != null); // DEVLIST waits for the probe
    const d = drainUrb(p, 1, &input).?;
    p.complete(2, d.id, 0, "\x12\x01\x00\x02\xef\x02\x01\x40\x83\x04\x40\x57\x00\x02\x01\x02\x03\x01", 0);
    const c9 = drainUrb(p, 3, &input).?;
    try std.testing.expectEqual(@as(u32, 9), c9.len);
    p.complete(4, c9.id, 0, "\x09\x02\x12\x00\x01\x01\x00\x80\x32", 0);
    const cf = drainUrb(p, 5, &input).?;
    try std.testing.expectEqual(@as(u32, 18), cf.len);
    p.complete(6, cf.id, 0, "\x09\x02\x12\x00\x01\x01\x00\x80\x32\x09\x04\x00\x00\x00\x03\x00\x00\x00", 0);
    var rep: [8 + 4 + 312 + 4]u8 = undefined;
    setBlocking(fds[1], true);
    try std.testing.expectEqual(@as(isize, rep.len), std.c.read(fds[1], &rep, rep.len));
    try std.testing.expectEqual(@as(u8, 1), rep[11]);
    try std.testing.expectEqual(@as(u16, 0x0483), std.mem.readInt(u16, rep[12 + 256 + 32 + 12 ..][0..2], .big));
    try std.testing.expectEqualSlices(u8, &.{ 3, 0, 0, 0 }, rep[rep.len - 4 ..]);
    // Import, then GET_DESCRIPTOR and an unlinked bulk IN.
    writeAll(fds[1], "\x01\x11\x80\x03\x00\x00\x00\x00" ++ "1-1" ++ "\x00" ** 29);
    _ = p.next(7, &input);
    var imp: [8 + 312]u8 = undefined;
    try std.testing.expectEqual(@as(isize, imp.len), std.c.read(fds[1], &imp, imp.len));
    try std.testing.expectEqual(@as(u8, 0), imp[7]);
    try std.testing.expect(p.conn.?.imported);
    var cmd: std.ArrayList(u8) = .empty;
    defer cmd.deinit(gpa);
    try usbip.cmdSubmit(&cmd, gpa, 1, 0x10002, true, 0, 0, 18, .{ 0x80, 6, 0, 1, 0, 0, 18, 0 });
    try usbip.cmdSubmit(&cmd, gpa, 2, 0x10002, true, 1, 0, 64, @splat(0));
    writeAll(fds[1], cmd.items);
    const g = drainUrb(p, 8, &input).?;
    try std.testing.expectEqual(@as(u32, 1), g.seq);
    const bulk = drainUrb(p, 8, &input).?;
    try std.testing.expectEqual(@as(u8, 1), bulk.ep);
    p.complete(9, g.id, 0, "\x12\x01" ++ "\x00" ** 16, 0);
    var ret: [48 + 18]u8 = undefined;
    try std.testing.expectEqual(@as(isize, ret.len), std.c.read(fds[1], &ret, ret.len));
    try std.testing.expectEqual(@as(u32, 3), std.mem.readInt(u32, ret[0..4], .big));
    try std.testing.expectEqual(@as(u32, 18), std.mem.readInt(u32, ret[24..28], .big));
    // CMD_UNLINK seq 3 of seq 2: the model is told, RET_UNLINK -ECONNRESET.
    var ul: [48]u8 = @splat(0);
    std.mem.writeInt(u32, ul[0..4], usbip.CMD_UNLINK, .big);
    std.mem.writeInt(u32, ul[4..8], 3, .big);
    std.mem.writeInt(u32, ul[20..24], 2, .big);
    writeAll(fds[1], &ul);
    const e = p.next(10, &input).?;
    try std.testing.expectEqual(bulk.id, e.unlink);
    var ru: [48]u8 = undefined;
    try std.testing.expectEqual(@as(isize, 48), std.c.read(fds[1], &ru, 48));
    try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, ru[0..4], .big));
    try std.testing.expectEqual(@as(i32, -104), @as(i32, @bitCast(std.mem.readInt(u32, ru[20..24], .big))));
    // A late completion of the unlinked URB is dropped.
    p.complete(11, bulk.id, 0, "late", 0);
    try std.testing.expectEqual(@as(u64, 18 + 9 + 18 + 18), p.stats.in_bytes); // the probe too
}

test "usbdev: an import of another bus ID is refused" {
    const gpa = std.testing.allocator;
    var fds: [2]std.c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer _ = std.c.close(fds[1]);
    const p = try Port.create(gpa, ".", .{});
    defer p.destroy();
    p.backend = "usbip";
    p.listen_fd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM, 0);
    setBlocking(fds[0], false);
    p.conn = .{ .fd = fds[0] };
    p.probe_done = true;
    writeAll(fds[1], "\x01\x11\x80\x03\x00\x00\x00\x00" ++ "2-9" ++ "\x00" ** 29);
    p.service(0);
    var rep: [8]u8 = undefined;
    setBlocking(fds[1], true);
    try std.testing.expectEqual(@as(isize, 8), std.c.read(fds[1], &rep, 8));
    try std.testing.expectEqual(@as(u8, 1), rep[7]); // status 1
    try std.testing.expect(!p.conn.?.imported);
    try std.testing.expectEqual(@as(u64, 0), p.stats.imports);
}

test "usbdev: a client's unread stream is bounded" {
    const gpa = std.testing.allocator;
    var fds: [2]std.c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer _ = std.c.close(fds[1]);
    const p = try Port.create(gpa, ".", .{});
    defer p.destroy();
    p.backend = "usbip";
    p.listen_fd = std.c.socket(std.c.AF.UNIX, std.c.SOCK.STREAM, 0);
    setBlocking(fds[0], false);
    setBlocking(fds[1], false);
    p.conn = .{ .fd = fds[0] };
    // A DEVLIST that waits for the probe, then a flood behind it: nothing
    // is consumed while it waits.
    writeAll(fds[1], "\x01\x11\x80\x05\x00\x00\x00\x00");
    const junk: [65536]u8 = @splat(0x5a);
    var sent: usize = 0;
    var rounds: usize = 0;
    while (sent < 3 * MAX_RBUF and rounds < 10_000) : (rounds += 1) {
        const n = std.c.write(fds[1], &junk, junk.len);
        if (n > 0) sent += @intCast(n);
        p.service(0);
        try std.testing.expect(p.conn != null);
        try std.testing.expect(p.conn.?.rbuf.items.len <= MAX_RBUF);
        if (n <= 0 and p.conn.?.rbuf.items.len + READ_CHUNK > MAX_RBUF) break;
    }
    try std.testing.expect(p.conn.?.rbuf.items.len > MAX_RBUF / 2);
}

test "usbdev: parse the machine file's object" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var why: []const u8 = "";
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"usbip\": \"@lb\", \"record\": \"s.bin\", \"timeout\": \"10K\"}", .{});
    const s = try parseSpec(v, &why);
    try std.testing.expectEqualStrings("@lb", s.usbip.?);
    try std.testing.expectEqual(@as(?u64, 10240), s.timeout);
    const t = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"usbip\": 3240}", .{});
    try std.testing.expectError(error.BadValue, parseSpec(t, &why));
    const two = try std.json.parseFromSliceLeaky(std.json.Value, a, "{\"usbip\": \"x\", \"fuzz\": true}", .{});
    try std.testing.expectError(error.BadValue, parseSpec(two, &why));
}
