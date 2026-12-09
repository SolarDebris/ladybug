//! A GDB stub (PLAN.md M16): GDB's remote serial protocol over TCP, for
//! `ladybug emu --gdb [HOST:]PORT` and the emu debugger's `gdb` command.
//! gdb, IDA, Ghidra and Binary Ninja attach to any architecture ladybug
//! runs.
//!
//! It is a front end to the emu debugger (src/frontend/emu_debug.zig) and has no
//! execution model of its own: a software breakpoint is the debugger's pc
//! breakpoint (guest memory is never written, so code hashes, traces and
//! snapshots do not see it), a hardware watchpoint is its watchpoint, a
//! step is its step, and `bs`/`bc` are its reverse execution over
//! keyframes. `monitor` passes a line to the debugger's REPL and returns
//! what it printed.
//!
//! Registers come from the frontend's `gdb` table (src/frontend/gdbstub/regs.zig):
//! GDB's standard features, numbered as GDB numbers them, each register
//! a register of the state schema or one the frontend computes. Memory
//! is read and written through the MMU as the core would now (`m` on a
//! virtual address), or physically after `monitor phys on`.
//!
//! One connection, all-stop, a thread per core (PLAN.md M19: thread n is
//! core n - 1; `Hg` picks the one whose registers and memory are read, a
//! stop reports the core that stopped).
//! While the guest runs (`c`), the stub runs it in slices and polls the
//! socket between them, so Ctrl-C stops it.

const std = @import("std");
const Io = std.Io;
const posix = std.posix;
const Allocator = std.mem.Allocator;

const emu = @import("../emu.zig");
const debugger = @import("debugger.zig");
const emu_debug = @import("emu_debug.zig");
const EmuDebug = emu_debug.EmuDebug;
pub const packet = @import("gdbstub/packet.zig");
pub const regs = @import("gdbstub/regs.zig");

/// The largest packet either side sends (hex: half of it in memory).
pub const packet_size = 0x4000;

/// Instructions between two looks at the socket while running.
const run_slice: u64 = 200_000;

/// How a session with gdb ended.
pub const End = enum {
    /// `D`: the guest goes on without gdb.
    detached,
    /// `k` or `vKill`.
    killed,
    /// The connection closed without either.
    disconnected,
};

/// Where a register's bytes come from, resolved against the state schema
/// at compile time.
const Src = union(enum) { state: u32, special: u16, zero };

/// A register as this session serves it.
const Active = struct { num: u32, bytes: u16, src: Src };

/// `[HOST:]PORT` (no host: 127.0.0.1, so a stub is not on the network
/// unless asked to be).
pub fn parseAddress(text: []const u8) !Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, text, ':');
    var host = if (colon) |c| text[0..c] else "127.0.0.1";
    const port_text = if (colon) |c| text[c + 1 ..] else text;
    if (host.len == 0 or std.mem.eql(u8, host, "localhost")) host = "127.0.0.1";
    // [::1]:1234
    if (host.len > 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    const port = std.fmt.parseInt(u16, port_text, 10) catch return error.BadPort;
    return Io.net.IpAddress.parse(host, port) catch error.BadHost;
}

/// Listen at `where`, take one connection and serve it until gdb detaches,
/// kills or goes. What the stub says (where it listens) goes to `log`.
pub fn serve(d: *EmuDebug, where: []const u8, log: *Io.Writer) !End {
    const addr = parseAddress(where) catch |e| {
        try log.print("ladybug: gdb: '{s}' is not [HOST:]PORT ({t})\n", .{ where, e });
        return error.BadAddress;
    };
    var server = addr.listen(d.io, .{ .reuse_address = true }) catch |e| {
        try log.print("ladybug: gdb: cannot listen on {f}: {t}\n", .{ addr, e });
        return error.CannotListen;
    };
    defer server.deinit(d.io);
    // Port 0 is the kernel's choice: say which, so a script can connect.
    try log.print("ladybug: gdb: waiting for a connection on {f}\n", .{server.socket.address});
    try log.flush();
    const stream = try server.accept(d.io);
    defer stream.close(d.io);
    const stub = try d.gpa.create(Stub);
    defer d.gpa.destroy(stub);
    try stub.init(d, stream, log);
    defer stub.deinit();
    return stub.loop();
}

const Stub = struct {
    d: *EmuDebug,
    gpa: Allocator,
    log: *Io.Writer,
    fd: posix.fd_t,
    out: Io.net.Stream.Writer,
    out_buf: [packet_size + 64]u8 = undefined,
    dec: packet.Decoder,
    /// Bytes read from the socket and not yet decoded.
    rbuf: [4096]u8 = undefined,
    rpos: usize = 0,
    rlen: usize = 0,
    /// The packet being handled (a copy: the decoder's buffer moves on
    /// while the guest runs), and the reply being built.
    cmd: std.ArrayList(u8) = .empty,
    reply: Io.Writer.Allocating,
    /// The last packet sent, for a `-`.
    last: std.ArrayList(u8) = .empty,
    no_ack: bool = false,
    /// `monitor phys on`: memory addresses are physical.
    phys: bool = false,
    regs: std.ArrayList(Active) = .empty,
    xml: Io.Writer.Allocating,
    big: bool = false,
    /// Addresses wrap at the core's width (a 32-bit core: 32 bits).
    addr_mask: u64 = std.math.maxInt(u64),
    /// The frontend's watchpoints stop before the access in GDB's model
    /// (GDB steps over the access itself): ARM, AArch64 and MIPS.
    watch_before: bool = false,
    /// Why the last run stopped, beyond the debugger's `why`.
    interrupted: bool = false,
    history_end: bool = false,
    gone: bool = false,

    fn init(self: *Stub, d: *EmuDebug, stream: Io.net.Stream, log: *Io.Writer) !void {
        self.* = .{
            .d = d,
            .gpa = d.gpa,
            .log = log,
            .fd = stream.socket.handle,
            .out = undefined,
            .dec = .init(d.gpa),
            .reply = .init(d.gpa),
            .xml = .init(d.gpa),
        };
        self.out = .init(stream, d.io, &self.out_buf);
        errdefer self.deinit();
        try self.describe();
    }

    fn deinit(self: *Stub) void {
        self.dec.deinit();
        self.cmd.deinit(self.gpa);
        self.reply.deinit();
        self.last.deinit(self.gpa);
        self.regs.deinit(self.gpa);
        self.xml.deinit();
    }

    // -- the register table ------------------------------------------------------

    /// The registers and the target description, from the frontend's table
    /// and what this core has.
    fn describe(self: *Stub) !void {
        switch (self.d.s.cur().*) {
            inline else => |c| {
                const F = @TypeOf(c).Frontend;
                if (comptime !@hasDecl(F, "gdb")) {
                    try self.log.print("ladybug: gdb: {s} has no GDB register table yet\n", .{F.name});
                    return error.NoRegisterTable;
                } else {
                    const G = F.gdb;
                    const srcs = comptime resolveAll(F);
                    var present: [G.features.len]bool = undefined;
                    var next: u32 = 0;
                    inline for (G.features, 0..) |f, i| {
                        present[i] = if (comptime (@hasDecl(G, "has") and f.id.len > 0)) G.has(c.cpu, f.id) else true;
                        if (present[i]) {
                            inline for (f.regs, 0..) |r, j| {
                                const num: u32 = r.regnum orelse next;
                                next = num + 1;
                                try self.regs.append(self.gpa, .{ .num = num, .bytes = r.bits / 8, .src = srcs[i][j] });
                                if (comptime std.mem.eql(u8, r.type, "code_ptr") and r.bits == 32) self.addr_mask = 0xffff_ffff;
                            }
                        }
                    }
                    try regs.writeXml(&self.xml.writer, G.arch, &G.features, &present);
                    if (comptime @hasDecl(G, "bigEndian")) self.big = G.bigEndian(c.cpu);
                    if (comptime @hasDecl(G, "watch_before")) self.watch_before = G.watch_before;
                }
            },
        }
        std.mem.sort(Active, self.regs.items, {}, struct {
            fn lt(_: void, a: Active, b: Active) bool {
                return a.num < b.num;
            }
        }.lt);
    }

    /// Every register of `F`'s table, by feature, resolved against its
    /// state schema (once per frontend: comptime calls are memoized).
    fn resolveAll(comptime F: type) [F.gdb.features.len][]const Src {
        @setEvalBranchQuota(1_000_000);
        const schema = emu.trace.schemaOf(F.State);
        var out: [F.gdb.features.len][]const Src = undefined;
        for (F.gdb.features, &out) |f, *o| {
            var srcs: [f.regs.len]Src = undefined;
            for (f.regs, &srcs) |r, *x| x.* = resolve(F.State, schema, r);
            const final = srcs;
            o.* = &final;
        }
        return out;
    }

    fn resolve(comptime State: type, comptime schema: []const emu.trace.Reg, comptime r: regs.Reg) Src {
        return switch (r.from) {
            .state => |n| for (schema) |e| {
                if (std.mem.eql(u8, e.name, n)) {
                    if (e.offset + r.bits / 8 > @sizeOf(State)) @compileError("gdb register " ++ r.name ++ " runs past the state");
                    break .{ .state = e.offset };
                }
            } else @compileError("gdb register " ++ r.name ++ ": no '" ++ n ++ "' in the state schema"),
            .special => |id| .{ .special = id },
            .zero => .zero,
        };
    }

    fn special(self: *Stub, id: u16) u64 {
        return switch (self.d.s.cur().*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c).Frontend, "gdb")) @TypeOf(c).Frontend.gdb.read(c.cpu, id) else 0,
        };
    }

    fn setSpecial(self: *Stub, id: u16, v: u64) bool {
        return switch (self.d.s.cur().*) {
            inline else => |c| if (comptime @hasDecl(@TypeOf(c).Frontend, "gdb")) @TypeOf(c).Frontend.gdb.write(c.cpu, id, v) else false,
        };
    }

    /// Register `a`'s bytes, in the target's byte order, into `out`.
    fn readReg(self: *Stub, a: Active, out: []u8) void {
        const b = out[0..a.bytes];
        switch (a.src) {
            .state => |off| @memcpy(b, self.d.s.stateBytes()[off..][0..a.bytes]),
            .special => |id| {
                const v = self.special(id);
                for (b, 0..) |*x, i| x.* = if (i < 8) @truncate(v >> @intCast(8 * i)) else 0;
            },
            .zero => @memset(b, 0),
        }
        // The state is little-endian (the host's order).
        if (self.big) std.mem.reverse(u8, b);
    }

    /// Set register `a` from `bytes` (target order). False: read-only.
    fn writeReg(self: *Stub, a: Active, bytes: []const u8) !bool {
        var tmp: [64]u8 = undefined;
        const b = tmp[0..a.bytes];
        @memcpy(b, bytes[0..a.bytes]);
        if (self.big) std.mem.reverse(u8, b);
        switch (a.src) {
            .state => |off| @memcpy(self.d.s.stateBytes()[off..][0..a.bytes], b),
            .special => |id| {
                var v: u64 = 0;
                for (b[0..@min(b.len, 8)], 0..) |x, i| v |= @as(u64, x) << @intCast(8 * i);
                if (!self.setSpecial(id, v)) return false;
            },
            .zero => return true,
        }
        if (self.d.s.trace_rec) |rec| rec.stateChanged(self.d.s.stateBytes());
        try self.d.diverged();
        return true;
    }

    fn find(self: *Stub, num: u64) ?Active {
        for (self.regs.items) |a| if (a.num == num) return a;
        return null;
    }

    // -- the wire -------------------------------------------------------------------

    /// The next packet from gdb (null: the connection closed). Acks it.
    fn nextPacket(self: *Stub) !?[]const u8 {
        while (true) {
            while (self.rpos < self.rlen) {
                const b = self.rbuf[self.rpos];
                self.rpos += 1;
                const ev = try self.dec.feed(b) orelse continue;
                switch (ev) {
                    .packet => |p| {
                        if (!self.no_ack) try self.raw("+");
                        self.cmd.clearRetainingCapacity();
                        try self.cmd.appendSlice(self.gpa, p);
                        return self.cmd.items;
                    },
                    .bad_checksum => try self.raw("-"),
                    .nak => try self.raw(self.last.items),
                    // A Ctrl-C that crossed a stop reply: the guest is
                    // stopped already.
                    .ack, .interrupt => {},
                }
            }
            const n = posix.read(self.fd, &self.rbuf) catch return null;
            if (n == 0) return null;
            self.rpos = 0;
            self.rlen = n;
        }
    }

    /// Has gdb sent Ctrl-C (or gone)? Never waits.
    fn interruptPending(self: *Stub) bool {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        const ready = posix.poll(&fds, 0) catch return false;
        if (ready == 0) return false;
        const n = posix.read(self.fd, &self.rbuf) catch 0;
        if (n == 0) {
            self.gone = true;
            return true;
        }
        var stop = false;
        // All-stop: nothing but Ctrl-C comes while the guest runs.
        for (self.rbuf[0..n]) |b| if (self.dec.feed(b) catch null) |ev| {
            if (ev == .interrupt) stop = true;
        };
        self.rpos = 0;
        self.rlen = 0;
        return stop;
    }

    fn raw(self: *Stub, bytes: []const u8) !void {
        try self.out.interface.writeAll(bytes);
        try self.out.interface.flush();
    }

    /// Send the reply built in `reply`.
    fn send(self: *Stub) !void {
        const payload = self.reply.written();
        self.last.clearRetainingCapacity();
        var w: Io.Writer.Allocating = .fromArrayList(self.gpa, &self.last);
        defer self.last = w.toArrayList();
        try packet.writePacket(&w.writer, payload);
        try self.raw(w.written());
        self.reply.clearRetainingCapacity();
    }

    fn sendText(self: *Stub, text: []const u8) !void {
        try self.reply.writer.writeAll(text);
        try self.send();
    }

    // -- the session ----------------------------------------------------------------

    fn loop(self: *Stub) !End {
        while (true) {
            const p = (try self.nextPacket()) orelse return .disconnected;
            if (p.len == 0) {
                try self.sendText("");
                continue;
            }
            if (try self.handle(p)) |end| return end;
            if (self.gone) return .disconnected;
        }
    }

    fn handle(self: *Stub, p: []const u8) !?End {
        const w = &self.reply.writer;
        switch (p[0]) {
            '?' => try self.stopReply(),
            'q' => try self.query(p),
            'Q' => {
                if (std.mem.eql(u8, p, "QStartNoAckMode")) {
                    try self.sendText("OK");
                    self.no_ack = true;
                } else try self.sendText("");
            },
            'g' => {
                var buf: [64]u8 = undefined;
                for (self.regs.items) |a| {
                    self.readReg(a, &buf);
                    try packet.writeHex(w, buf[0..a.bytes]);
                }
                try self.send();
            },
            'G' => {
                const bytes = try self.gpa.alloc(u8, p.len / 2);
                defer self.gpa.free(bytes);
                const all = packet.decodeHex(p[1..], bytes) orelse return self.err(1);
                var at: usize = 0;
                for (self.regs.items) |a| {
                    if (at + a.bytes > all.len) break;
                    // A read-only register keeps its value.
                    _ = try self.writeReg(a, all[at..][0..a.bytes]);
                    at += a.bytes;
                }
                try self.sendText("OK");
            },
            'p' => {
                const a = self.find(packet.parseHex(p[1..]) orelse return self.err(1)) orelse return self.err(0x45);
                var buf: [64]u8 = undefined;
                self.readReg(a, &buf);
                try packet.writeHex(w, buf[0..a.bytes]);
                try self.send();
            },
            'P' => {
                const eq = std.mem.indexOfScalar(u8, p, '=') orelse return self.err(1);
                const a = self.find(packet.parseHex(p[1..eq]) orelse return self.err(1)) orelse return self.err(0x45);
                var buf: [64]u8 = undefined;
                const v = packet.decodeHex(p[eq + 1 ..], &buf) orelse return self.err(1);
                if (v.len < a.bytes) return self.err(1);
                if (!try self.writeReg(a, v)) return self.err(0x45);
                try self.sendText("OK");
            },
            'm' => {
                const al = packet.parseAddrLen(p[1..], null) orelse return self.err(1);
                var buf: [packet_size / 2]u8 = undefined;
                const n = self.readMem(al.addr, buf[0..@min(al.len, buf.len)]);
                if (n == 0 and al.len != 0) return self.err(0x14);
                try packet.writeHex(w, buf[0..n]);
                try self.send();
            },
            'M', 'X' => {
                var rest: []const u8 = "";
                const al = packet.parseAddrLen(p[1..], &rest) orelse return self.err(1);
                if (rest.len == 0 or rest[0] != ':') return self.err(1);
                var buf: [packet_size]u8 = undefined;
                const data = if (p[0] == 'X') rest[1..] else packet.decodeHex(rest[1..], &buf) orelse return self.err(1);
                if (data.len != al.len) return self.err(1);
                if (data.len > 0) {
                    if (!self.writeMem(al.addr, data)) return self.err(0x14);
                    try self.d.diverged();
                }
                try self.sendText("OK");
            },
            'c', 'C' => {
                try self.resume_(.cont, 0, 0);
                try self.stopReply();
            },
            's', 'S' => {
                try self.resume_(.step, 0, 0);
                try self.stopReply();
            },
            'v' => return self.vPacket(p),
            'Z', 'z' => try self.breakpoint(p),
            'b' => {
                if (std.mem.eql(u8, p, "bs")) {
                    try self.reverseStep();
                } else if (std.mem.eql(u8, p, "bc")) {
                    try self.reverseCont();
                } else {
                    try self.sendText("");
                    return null;
                }
                try self.stopReply();
            },
            'H' => {
                // Hg/Hc <thread>: 0 and -1 mean any, which keeps the one
                // in focus.
                if (p.len >= 2 and p[1] == 'g' and p.len > 2 and p[2] != '-') {
                    const t = packet.parseHex(p[2..]) orelse return self.err(1);
                    if (t > self.d.s.coreCount()) return self.err(1);
                    if (t != 0) self.d.s.setFocus(@intCast(t - 1));
                }
                try self.sendText("OK");
            },
            'T' => {
                const t = packet.parseHex(p[1..]) orelse return self.err(1);
                if (t == 0 or t > self.d.s.coreCount()) return self.err(1);
                try self.sendText("OK");
            },
            'D' => {
                try self.sendText("OK");
                return .detached;
            },
            'k' => return .killed,
            else => try self.sendText(""),
        }
        return null;
    }

    fn err(self: *Stub, code: u8) !?End {
        try self.reply.writer.print("E{x:0>2}", .{code});
        try self.send();
        return null;
    }

    fn query(self: *Stub, p: []const u8) !void {
        const w = &self.reply.writer;
        if (std.mem.startsWith(u8, p, "qSupported")) {
            try w.print("PacketSize={x};qXfer:features:read+;swbreak+;hwbreak+;ReverseStep+;ReverseContinue+;vContSupported+;QStartNoAckMode+", .{packet_size});
        } else if (std.mem.startsWith(u8, p, "qXfer:features:read:")) {
            const rest = p["qXfer:features:read:".len..];
            const colon = std.mem.indexOfScalar(u8, rest, ':') orelse return self.sendText("E00");
            if (!std.mem.eql(u8, rest[0..colon], "target.xml")) return self.sendText("E00");
            const al = packet.parseAddrLen(rest[colon + 1 ..], null) orelse return self.sendText("E00");
            const xml = self.xml.written();
            const from = @min(al.addr, xml.len);
            const to = @min(from + @min(al.len, packet_size - 16), xml.len);
            try w.writeByte(if (to == xml.len) 'l' else 'm');
            try w.writeAll(xml[from..to]);
        } else if (std.mem.eql(u8, p, "qfThreadInfo")) {
            try w.writeAll("m1");
            for (2..self.d.s.coreCount() + 1) |t| try w.print(",{x}", .{t});
        } else if (std.mem.eql(u8, p, "qsThreadInfo")) {
            try w.writeAll("l");
        } else if (std.mem.eql(u8, p, "qC")) {
            try w.print("QC{x}", .{self.thread()});
        } else if (std.mem.eql(u8, p, "qAttached")) {
            try w.writeAll("1");
        } else if (std.mem.startsWith(u8, p, "qSymbol")) {
            try w.writeAll("OK");
        } else if (std.mem.startsWith(u8, p, "qRcmd,")) {
            return self.monitor(p["qRcmd,".len..]);
        }
        try self.send();
    }

    fn vPacket(self: *Stub, p: []const u8) !?End {
        if (std.mem.eql(u8, p, "vCont?")) {
            try self.sendText("vCont;c;C;s;S;r");
        } else if (std.mem.startsWith(u8, p, "vCont;")) {
            // One thread: the first action is the one for it.
            var it = std.mem.splitScalar(u8, p["vCont;".len..], ';');
            const act = it.next() orelse "";
            const a = act[0 .. std.mem.indexOfScalar(u8, act, ':') orelse act.len];
            if (a.len == 0) return self.err(1);
            switch (a[0]) {
                'c', 'C' => try self.resume_(.cont, 0, 0),
                's', 'S' => try self.resume_(.step, 0, 0),
                'r' => {
                    const al = packet.parseAddrLen(a[1..], null) orelse return self.err(1);
                    // `r start,end`: the second number is an address, not
                    // a length.
                    try self.resume_(.range, al.addr, al.len);
                },
                else => return self.err(1),
            }
            try self.stopReply();
        } else if (std.mem.startsWith(u8, p, "vKill")) {
            try self.sendText("OK");
            return .killed;
        } else try self.sendText("");
        return null;
    }

    // -- memory -------------------------------------------------------------------

    /// As much of `[addr, addr+buf.len)` as can be read, a page at a time;
    /// the bytes read.
    fn readMem(self: *Stub, addr: u64, buf: []u8) usize {
        const space = &self.d.s.sys.space;
        var i: usize = 0;
        while (i < buf.len) {
            const at = (addr +% i) & self.addr_mask;
            const n = @min(buf.len - i, 0x1000 - @as(usize, @intCast(at & 0xfff)));
            const pa = if (self.phys) at else space.debugPa(at) orelse break;
            space.readBytes(pa, buf[i..][0..n]) catch {
                // The end of a region inside the page: what there is of it.
                var k: usize = 0;
                while (k < n) : (k += 1) space.readBytes(pa + k, buf[i + k ..][0..1]) catch break;
                return i + k;
            };
            i += n;
        }
        return i;
    }

    fn writeMem(self: *Stub, addr: u64, data: []const u8) bool {
        const space = &self.d.s.sys.space;
        const at = addr & self.addr_mask;
        if (self.phys) {
            space.writeBytes(at, data) catch return false;
        } else space.writeVirtual(at, data) catch return false;
        return true;
    }

    // -- breakpoints and watchpoints ----------------------------------------------

    fn breakpoint(self: *Stub, p: []const u8) !void {
        const insert = p[0] == 'Z';
        if (p.len < 3 or p[2] != ',') return self.sendText("E01");
        const kind = p[1];
        const al = packet.parseAddrLen(p[3..], null) orelse return self.sendText("E01");
        const addr = al.addr & self.addr_mask;
        const d = self.d;
        switch (kind) {
            // Software and hardware breakpoints are the same thing here: a
            // pc the debugger stops before.
            '0', '1' => if (insert) {
                try d.breaks.put(d.gpa, addr, {});
            } else {
                _ = d.breaks.remove(addr);
            },
            // Write, read, access: an access watchpoint is both.
            '2', '3', '4' => {
                const kinds: []const bool = switch (kind) {
                    '2' => &.{true},
                    '3' => &.{false},
                    else => &.{ true, false },
                };
                for (kinds) |write| {
                    // Clamped as it is made, so `z` finds what `Z` made.
                    const want = emu_debug.Watch.make(addr, al.len, write);
                    if (insert) {
                        try d.watches.append(d.gpa, want);
                    } else for (d.watches.items, 0..) |wt, i| {
                        if (wt.addr == want.addr and wt.len == want.len and wt.write == write) {
                            _ = d.watches.orderedRemove(i);
                            break;
                        }
                    }
                }
            },
            else => return self.sendText(""),
        }
        try self.sendText("OK");
    }

    // -- running ------------------------------------------------------------------

    const Mode = enum { cont, step, range };

    /// Run the guest: on until something stops it (a slice at a time, so
    /// Ctrl-C is seen), one instruction, or while the pc is in
    /// `[start, end)`.
    fn resume_(self: *Stub, mode: Mode, start: u64, end: u64) !void {
        const d = self.d;
        self.interrupted = false;
        self.history_end = false;
        if (!d.resumable()) return;
        switch (mode) {
            .step => try d.go(1),
            .range => {
                var n: u64 = 0;
                while (true) : (n += 1) {
                    try d.go(1);
                    if (d.why != .step) break;
                    const pc = d.s.programCounter();
                    if (pc < start or pc >= end) return;
                    if (d.breaks.contains(pc)) {
                        d.why = .breakpoint;
                        return;
                    }
                    if (n % 4096 == 4095 and self.interruptPending()) {
                        self.interrupted = true;
                        return;
                    }
                }
            },
            .cont => while (true) {
                try d.go(run_slice);
                if (d.why != .step) break;
                // A slice that ends on a breakpoint has arrived at it: the
                // next would start there and step past it.
                if (d.breaks.contains(d.s.programCounter())) {
                    d.why = .breakpoint;
                    return;
                }
                if (self.interruptPending()) {
                    self.interrupted = true;
                    return;
                }
            },
        }
        // GDB's ARM and AArch64 expect a watchpoint to stop before the
        // access, and step over it themselves (with the watchpoint out):
        // go back the one instruction, deterministically, from a keyframe.
        // A step that hits one makes no progress, as on the hardware.
        if (d.why == .watchpoint and self.watch_before) {
            const hit = d.hit;
            const now = d.s.retired();
            if (now > 0) d.seek(now - 1) catch {};
            d.why = .watchpoint;
            d.hit = hit;
        }
    }

    fn reverseStep(self: *Stub) !void {
        const d = self.d;
        self.interrupted = false;
        self.history_end = false;
        const now = d.s.retired();
        const first = if (d.timeline.items.len > 0) d.timeline.items[0].retired else 0;
        if (now <= first) {
            self.history_end = true;
            return;
        }
        d.seek(now - 1) catch {
            self.history_end = true;
        };
    }

    fn reverseCont(self: *Stub) !void {
        const d = self.d;
        self.interrupted = false;
        self.history_end = false;
        const ev = d.lastEvent() catch null;
        if (ev) |e| {
            // Going backwards, GDB wants a watched store undone the way it
            // was done going forwards: where watchpoints stop before the
            // access it steps back over it itself, so stop after it; else
            // stop before it, where the old value is.
            var at = e.at;
            if (e.why == .watchpoint and !self.watch_before and at > 0) at -= 1;
            try d.seek(at);
            d.why = e.why;
            d.hit = e.hit;
        } else {
            const first = if (d.timeline.items.len > 0) d.timeline.items[0].retired else 0;
            try d.seek(first);
            self.history_end = true;
        }
    }

    /// The thread in focus: its core's number plus one.
    fn thread(self: *Stub) usize {
        return @as(usize, self.d.s.focus) + 1;
    }

    /// Why the guest stopped, as gdb wants it.
    fn stopReply(self: *Stub) !void {
        const tid = self.thread();
        const w = &self.reply.writer;
        const d = self.d;
        if (self.history_end) {
            try w.print("T05replaylog:begin;thread:{x};", .{tid});
        } else if (self.interrupted) {
            try w.print("T02thread:{x};", .{tid});
        } else switch (d.why) {
            .breakpoint => try w.print("T05swbreak:;thread:{x};", .{tid}),
            .watchpoint => {
                const h = d.hit orelse emu_debug.Hit{ .addr = 0, .size = 1, .value = 0, .write = true, .pc = 0 };
                // The watchpoint it matched, as gdb set it: its kind, and
                // an address inside it.
                var kind: []const u8 = if (h.write) "watch" else "rwatch";
                var addr = h.addr;
                for (d.watches.items) |wt| {
                    if (emu_debug.overlaps(h.addr, h.size, wt.addr, wt.len)) {
                        addr = @max(wt.addr, h.addr);
                        // Both kinds on the range: gdb set an access one.
                        for (d.watches.items) |o| if (o.addr == wt.addr and o.len == wt.len and o.write != wt.write) {
                            kind = "awatch";
                        };
                        break;
                    }
                }
                try w.print("T05{s}:{x};thread:{x};", .{ kind, addr, tid });
            },
            .stop => switch (d.stop) {
                // The guest finished: a semihosting exit, a halt.
                .halt => try w.writeAll("W00"),
                .mem_fault, .unmapped_fetch => try w.print("T0bthread:{x};", .{tid}),
                .undefined_instruction => try w.print("T04thread:{x};", .{tid}),
                else => try w.print("T05thread:{x};", .{tid}),
            },
            .start, .step, .budget, .restored => try w.print("T05thread:{x};", .{tid}),
        }
        try self.send();
    }

    // -- monitor --------------------------------------------------------------------

    const monitor_help =
        \\  phys [on|off]         memory addresses are physical (or through the MMU)
        \\  icount                instructions retired
        \\
    ;

    /// `qRcmd`: a line for the debugger's REPL; what it prints comes back
    /// as `O` packets.
    fn monitor(self: *Stub, hex: []const u8) !void {
        var line_buf: [1024]u8 = undefined;
        const line = std.mem.trim(u8, packet.decodeHex(hex, &line_buf) orelse return self.sendText("E01"), " \t\r\n");
        var text: Io.Writer.Allocating = .init(self.gpa);
        defer text.deinit();
        const tw = &text.writer;
        var words = std.mem.tokenizeAny(u8, line, " \t");
        const verb = words.next() orelse "";
        if (std.mem.eql(u8, verb, "phys")) {
            const arg = words.next() orelse "";
            if (std.mem.eql(u8, arg, "on")) self.phys = true else if (std.mem.eql(u8, arg, "off")) self.phys = false;
            try tw.print("memory addresses are {s}\n", .{if (self.phys) "physical" else "virtual (through the MMU)"});
        } else if (std.mem.eql(u8, verb, "icount")) {
            try tw.print("{d}\n", .{self.d.s.retired()});
        } else {
            var typed: []const u8 = "";
            if (debugger.parseVerb(line, &typed)) |cmd| switch (cmd) {
                .quit, .gdb => try tw.writeAll("not from gdb: `detach` or `kill` ends this session\n"),
                .help => {
                    try tw.writeAll(debugger.EMU_HELP);
                    try tw.writeAll("and the stub's own:\n" ++ monitor_help);
                },
                else => {
                    _ = try debugger.execute(self.d.target(), &cmd, typed, tw);
                    // What moved the guest moved it under gdb's register
                    // cache.
                    switch (cmd) {
                        .cont, .step, .rstep, .rcont, .goto, .restore, .set_reg, .write_mem => try tw.writeAll("(gdb: `maint flush register-cache` to see the change)\n"),
                        else => {},
                    }
                },
            } else |e| try tw.print("{s}\n", .{debugger.explain(e)});
        }
        // O packets of hex text, then OK.
        var rest = text.written();
        while (rest.len > 0) {
            const n = @min(rest.len, packet_size / 2 - 8);
            try self.reply.writer.writeByte('O');
            try packet.writeHex(&self.reply.writer, rest[0..n]);
            try self.send();
            rest = rest[n..];
        }
        try self.sendText("OK");
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test {
    _ = packet;
    _ = regs;
}

test "a stub's address is [HOST:]PORT, on the loopback without a host" {
    const a = try parseAddress("1234");
    try testing.expectEqual(1234, a.getPort());
    try testing.expect(a == .ip4);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &a.ip4.bytes);
    const b = try parseAddress("0.0.0.0:0");
    try testing.expectEqual(0, b.getPort());
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, &b.ip4.bytes);
    try testing.expectError(error.BadPort, parseAddress("host:"));
    try testing.expectError(error.BadPort, parseAddress("99999"));
}

test "every frontend's GDB table resolves against its state schema" {
    // `describe` resolves each register at compile time: referencing the
    // tables is the test.
    inline for (@import("../core/session.zig").frontends) |F| {
        if (@hasDecl(F, "gdb")) {
            _ = comptime Stub.resolveAll(F);
        }
    }
}
