//! A scripted peer (PLAN.md M33 FT-12 stage 2; docs/link.md): a member of a
//! linked set that is a Lua model with no machine.
//!
//! The script is a plugin as any other (docs/plugins.md: the sandbox, the
//! `models` table); the peer is one instance of one of its models, on a
//! host the set builds. The model's `dev` is its ends: `dev:console_write`,
//! `console_read` and `console_pending` its UART end, `dev:can_*` its CAN
//! end, `dev:net_*` its Ethernet end. Its clock (`dev:icount()`) is set
//! time in ns, and `dev:schedule(key, deadline)` its timers.
//!
//! A peer runs no instructions. In a slice it handles, in time order, what
//! is due before the slice's end: its timers (`tick(self, dev, key, now)`),
//! and at the time something arrived for it -- a UART byte, a frame, a CAN
//! confirmation -- `tick` with key 15 (`rx_key`), the link's. Timers due
//! at a time fire before the arrival at that time. What it sends leaves at
//! the time of the event it sends from, so a link's latency holds for it
//! as for a machine, an event at a boundary waits for the next slice (after
//! that boundary's arrivals, as a machine's deadline there does), and
//! nothing it does depends on the slice.
//!
//! Its state is a device's: `self` (the model's `save`, or a deep copy),
//! its timers, its time and the arrivals it has yet to be told of
//! (`save`/`restore`, for linksnap.zig).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const emu = @import("../emu.zig");
const device = emu.device;
const Instance = device.Instance;
const lua = emu.lua_plugin;
const netdev = emu.netdev;
const candev = emu.candev;
const input_log = emu.input_log;
const InputStream = emu.space.InputStream;

/// The timer key a peer's `tick` gets when something arrived for it.
pub const rx_key: u32 = device.MAX_TIMER_KEYS - 1;

/// Events at one set time before the peer is taken to be stuck (a timer
/// armed for now or the past, again and again).
const max_events_at_once = 100_000;

const state_magic = "LBPEER\x00\x02";

pub const Error = error{PeerFailed} || Allocator.Error;

pub const Peer = struct {
    gpa: Allocator,
    name: []const u8,
    path: []const u8,
    model: []const u8,
    args_json: []const u8,
    script: *lua.Script,
    /// Null until `start`.
    inst: ?*Instance = null,
    /// What the instance is created with; the set puts its UART end's
    /// writer and stream, and the ports, in before `start`.
    host: device.Host,
    irq: device.IrqSink = .{},
    input: InputStream = .{},
    failure: device.Failure = .{},
    /// Set time, ns: the event being handled, or the last boundary.
    now: u64 = 0,
    clock_src: ?*const u64 = null,
    can: ?*candev.Port = null,
    net: ?*netdev.Port = null,
    /// It is the end of a UART link.
    uart: bool = false,
    /// The times of arrivals it has yet to be told of, ascending, each once.
    wakes: std.ArrayList(u64) = .empty,
    /// Callbacks made so far.
    events: u64 = 0,
    /// SHA-256 of the script's text: what its link logs and snapshots are
    /// checked against.
    hash: [32]u8,
    /// SHA-256 of the script's hash, the model's name and its arguments:
    /// what a saved state is this peer's by.
    made_of: [32]u8,

    /// Load `path` (why not in `diag`). The instance is made by `start`,
    /// once the set has joined the peer's ends to their links.
    pub fn create(gpa: Allocator, io: Io, name: []const u8, path: []const u8, model: []const u8, args_json: []const u8, log_out: ?*Io.Writer, diag: *lua.Diagnostic) Error!*Peer {
        const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 22)) catch |e| {
            diag.set("cannot read {s}: {t}", .{ path, e });
            return error.PeerFailed;
        };
        defer gpa.free(text);
        const script = lua.Script.loadPeer(gpa, io, path, log_out, .{}, diag) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.PeerFailed,
        };
        errdefer script.destroy();
        if (!script.hasModel(model)) {
            diag.set("{s} has no model \"{s}\" (a peer's \"model\"; \"peer\" by default)", .{ std.fs.path.basename(path), model });
            return error.PeerFailed;
        }
        const self = try gpa.create(Peer);
        errdefer gpa.destroy(self);
        self.* = .{
            .gpa = gpa,
            .name = name,
            .path = path,
            .model = model,
            .args_json = args_json,
            .script = script,
            .host = undefined,
            .hash = emu.snapfile.sha256(text),
            .made_of = undefined,
        };
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(&self.hash);
        h.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, model.len)));
        h.update(model);
        h.update(args_json);
        self.made_of = h.finalResult();
        self.clock_src = &self.now;
        self.host = .{
            .log_out = log_out,
            .irq = &self.irq,
            .input = &self.input,
            .clock = &self.clock_src,
            .instance_name = name,
            .failure = &self.failure,
            .reserved_timer_key = rx_key,
        };
        return self;
    }

    pub fn destroy(self: *Peer) void {
        const gpa = self.gpa;
        if (self.inst) |i| i.destroy(gpa);
        self.script.destroy();
        if (self.can) |p| p.destroy();
        if (self.net) |p| p.destroy();
        self.wakes.deinit(gpa);
        gpa.destroy(self);
    }

    /// Its CAN port (made on first use): a CAN link's end. Before `start`.
    pub fn canPort(self: *Peer) Allocator.Error!*candev.Port {
        if (self.can == null) {
            self.can = try candev.Port.create(self.gpa);
            self.host.can = self.can;
        }
        return self.can.?;
    }

    /// Its packet port (made on first use): an Ethernet link's end.
    pub fn netPort(self: *Peer) Allocator.Error!*netdev.Port {
        if (self.net == null) {
            self.net = netdev.Port.create(self.gpa, null, ".", .{}) catch return error.OutOfMemory;
            self.host.net = self.net;
        }
        return self.net.?;
    }

    /// Make the instance: the model's `create` runs, at set time 0, with
    /// the ends joined -- what it sends leaves then.
    pub fn start(self: *Peer, diag: *lua.Diagnostic) Error!void {
        std.debug.assert(self.inst == null);
        self.inst = self.script.createInstance(self.gpa, self.model, self.host, self.args_json, diag) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.CreateRefused => return error.PeerFailed,
        };
    }

    /// Something arrives for the peer at set time `at`.
    pub fn wake(self: *Peer, at: u64) Allocator.Error!void {
        var i = self.wakes.items.len;
        while (i > 0 and self.wakes.items[i - 1] > at) i -= 1;
        if (i > 0 and self.wakes.items[i - 1] == at) return;
        try self.wakes.insert(self.gpa, i, at);
    }

    /// Handle what is due before `until` (set time), in time order; the
    /// peer's time is `until` after. A script error is in `failure`.
    pub fn runUntil(self: *Peer, until: u64) void {
        const inst = self.inst orelse return;
        var here: u32 = 0;
        while (self.failure.message() == null) {
            const arrival: ?u64 = if (self.wakes.items.len > 0) self.wakes.items[0] else null;
            const timer = inst.timers.soonest();
            const next = if (arrival) |a| (if (timer) |t| @min(a, t) else a) else (timer orelse break);
            if (next >= until) break;
            if (next > self.now) {
                self.now = next;
                here = 0;
            } else {
                here += 1;
                if (here > max_events_at_once) {
                    self.failure.set("{s}: {d} events at {d} ns and still more: a timer armed for now or the past each time it fires?", .{ self.name, here, self.now });
                    break;
                }
            }
            // Timers first, then the arrival at this time.
            if (timer != null and timer.? <= self.now) {
                inst.service(self.now);
                self.events += 1;
                continue;
            }
            var n: usize = 0;
            while (n < self.wakes.items.len and self.wakes.items[n] <= self.now) n += 1;
            self.wakes.replaceRangeAssumeCapacity(0, n, &.{});
            inst.backend.vtable.tick(inst.backend.ctx, rx_key, self.now);
            self.events += 1;
        }
        if (until > self.now) self.now = until;
    }

    /// What its link logs are recorded on: the script, and no image.
    pub fn identity(self: *const Peer) input_log.Identity {
        return .{ .machine = self.hash, .image = @splat(0) };
    }

    // -- snapshots ---------------------------------------------------------------

    /// Its state, the caller's: the script's hash, its time, its timers,
    /// the arrivals not yet told of, and the instance's own (`self`).
    pub fn save(self: *Peer, gpa: Allocator) device.SaveError![]u8 {
        const inst = self.inst.?;
        const blob = try inst.save(gpa);
        defer if (blob) |b| gpa.free(b);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        try out.appendSlice(gpa, state_magic);
        try out.appendSlice(gpa, &self.hash);
        try out.appendSlice(gpa, &self.made_of);
        try putInt(&out, gpa, self.now);
        try putInt(&out, gpa, self.events);
        try putOpt(&out, gpa, inst.timers.plain);
        for (inst.timers.keyed) |k| try putOpt(&out, gpa, k);
        try putInt(&out, gpa, self.wakes.items.len);
        for (self.wakes.items) |w| try putInt(&out, gpa, w);
        try out.append(gpa, @intFromBool(blob != null));
        try putInt(&out, gpa, if (blob) |b| b.len else 0);
        if (blob) |b| try out.appendSlice(gpa, b);
        return out.toOwnedSlice(gpa);
    }

    const head_len = state_magic.len + 32 + 32 + 8 + 8 + 9 * (1 + device.MAX_TIMER_KEYS) + 8;

    /// Is `state` this peer's (`save`'s, of this script)? Null if so; else
    /// why not.
    pub fn checkState(self: *const Peer, state: []const u8) ?[]const u8 {
        if (state.len < head_len or !std.mem.eql(u8, state[0..state_magic.len], state_magic)) return "its saved state is not a scripted peer's";
        if (!std.mem.eql(u8, state[state_magic.len..][0..32], &self.hash)) return "the peer's script differs from the one the snapshot was taken on";
        if (!std.mem.eql(u8, state[state_magic.len + 32 ..][0..32], &self.made_of)) return "the peer's \"model\" or \"args\" differ from the ones the snapshot was taken with";
        // A timer flag or a count no peer writes.
        var k: usize = state_magic.len + 64 + 16;
        while (k < head_len - 8) : (k += 9) if (state[k] > 1) return "its saved state is corrupt";
        const n = std.mem.readInt(u64, state[head_len - 8 ..][0..8], .little);
        if (n > (state.len - head_len) / 8) return "its saved state is cut short";
        const at = head_len + @as(usize, @intCast(n)) * 8;
        if (state.len - at < 9) return "its saved state is cut short";
        if (std.mem.readInt(u64, state[at + 1 ..][0..8], .little) != state.len - at - 9) return "its saved state is cut short";
        return null;
    }

    /// Put `state` (checked by `checkState`) back.
    pub fn restore(self: *Peer, state: []const u8) (device.RestoreError || Allocator.Error)!void {
        const inst = self.inst.?;
        var at: usize = state_magic.len + 64;
        const now = takeInt(state, &at);
        const events = takeInt(state, &at);
        var timers: device.Timers = .{};
        timers.set(null, takeOpt(state, &at));
        for (0..device.MAX_TIMER_KEYS) |k| timers.set(k, takeOpt(state, &at));
        const n: usize = @intCast(takeInt(state, &at));
        self.wakes.clearRetainingCapacity();
        try self.wakes.ensureTotalCapacity(self.gpa, n);
        for (0..n) |_| self.wakes.appendAssumeCapacity(takeInt(state, &at));
        const has = state[at] != 0;
        at += 9;
        // The clock first: a model's restore may read it.
        self.now = now;
        try inst.restore(if (has) state[at..] else null);
        inst.timers = timers;
        self.events = events;
        if (self.failure.message() != null) return error.RestoreRefused;
    }
};

fn putInt(out: *std.ArrayList(u8), gpa: Allocator, v: u64) Allocator.Error!void {
    try out.appendSlice(gpa, &std.mem.toBytes(std.mem.nativeToLittle(u64, v)));
}

fn putOpt(out: *std.ArrayList(u8), gpa: Allocator, v: ?u64) Allocator.Error!void {
    try out.append(gpa, @intFromBool(v != null));
    try putInt(out, gpa, v orelse 0);
}

fn takeInt(b: []const u8, at: *usize) u64 {
    defer at.* += 8;
    return std.mem.readInt(u64, b[at.*..][0..8], .little);
}

fn takeOpt(b: []const u8, at: *usize) ?u64 {
    const has = b[at.*] != 0;
    at.* += 1;
    const v = takeInt(b, at);
    return if (has) v else null;
}

// -- tests -----------------------------------------------------------------------

const testing = std.testing;

/// A peer that counts: a timer every 300 ns from 100, and what arrives.
const counter_lua =
    \\local peer = {}
    \\function peer.create(dev, args)
    \\  dev:schedule(0, args.first)
    \\  return { ticks = 0, rx = 0, log = "" }
    \\end
    \\function peer.tick(self, dev, key, now)
    \\  if key == 15 then
    \\    self.rx = self.rx + 1
    \\    self.log = self.log .. "r" .. now .. " "
    \\  elseif key == 0 then
    \\    self.ticks = self.ticks + 1
    \\    self.log = self.log .. "t" .. now .. " "
    \\    dev:schedule(0, now + 300)
    \\  elseif key == 2 then
    \\    dev:schedule(15, now + 1)
    \\  elseif key == 1 then
    \\    dev:schedule(1, now)
    \\  end
    \\  assert(dev:icount() == now)
    \\  dev:log(self.log)
    \\end
    \\function peer.read() return 0 end
    \\function peer.write() end
    \\return { name = "counter", models = { peer = peer, other = peer } }
;

fn testPeer(gpa: Allocator, tmp: *testing.TmpDir, path_buf: []u8, log: *Io.Writer, args: []const u8) !*Peer {
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "peer.lua", .data = counter_lua });
    const path = try std.fmt.bufPrint(path_buf, ".zig-cache/tmp/{s}/peer.lua", .{tmp.sub_path});
    var d: lua.Diagnostic = .{};
    const p = Peer.create(gpa, testing.io, "p", path, "peer", args, log, &d) catch |e| {
        std.debug.print("peer: {s}\n", .{d.text()});
        return e;
    };
    errdefer p.destroy();
    p.start(&d) catch |e| {
        std.debug.print("peer: {s}\n", .{d.text()});
        return e;
    };
    return p;
}

/// The last line `log` holds, after its "[p] " prefix.
fn lastLog(log: *Io.Writer.Allocating) []const u8 {
    const all = std.mem.trimEnd(u8, log.written(), "\n");
    const at = if (std.mem.lastIndexOfScalar(u8, all, '\n')) |i| i + 1 else 0;
    return all[at + 4 ..];
}

test "a scripted peer: timers and arrivals in time order, a timer before the arrival at its time, an event at the slice's end the next slice's; the same in any slices" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var want: ?[]u8 = null;
    defer if (want) |w| gpa.free(w);
    // One slice, then many: boundaries on events (400, 700) and between.
    for ([_][]const u64{ &.{2000}, &.{ 400, 700, 2000 }, &.{ 1, 99, 100, 101, 399, 401, 1000, 1001, 2000 }, &.{ 650, 1300, 1950, 2000 } }) |bounds| {
        var log: Io.Writer.Allocating = .init(gpa);
        defer log.deinit();
        var buf: [256]u8 = undefined;
        const p = try testPeer(gpa, &tmp, &buf, &log.writer, "{\"first\": 100}");
        defer p.destroy();
        // Arrivals at 250, 400 (a timer's time) and 1000 (twice: told once).
        const arrivals = [_]u64{ 250, 400, 1000, 1000 };
        var from: u64 = 0;
        for (bounds) |b| {
            // What arrives in this slice is put in before it runs (a set
            // puts it in a boundary sooner still).
            for (arrivals) |a| if (a >= from and a < b) try p.wake(a);
            p.runUntil(b);
            try testing.expectEqual(b, p.now);
            from = b;
        }
        try testing.expect(p.failure.message() == null);
        const got = lastLog(&log);
        try testing.expectEqualStrings("t100 r250 t400 r400 t700 t1000 r1000 t1300 t1600 t1900 ", got);
        if (want) |w| try testing.expectEqualStrings(w, got) else want = try gpa.dupe(u8, got);
        try testing.expectEqual(@as(u64, 10), p.events);
    }
}

test "a scripted peer: saved between events and restored into a fresh one, it goes on as the one that was not cut; another script's state is refused" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var log_a: Io.Writer.Allocating = .init(gpa);
    defer log_a.deinit();
    const a = try testPeer(gpa, &tmp, &buf, &log_a.writer, "{\"first\": 100}");
    defer a.destroy();
    try a.wake(250);
    try a.wake(900);
    a.runUntil(500);
    const state = try a.save(gpa);
    defer gpa.free(state);
    a.runUntil(2000);

    var log_b: Io.Writer.Allocating = .init(gpa);
    defer log_b.deinit();
    var buf2: [256]u8 = undefined;
    // The same script, model and arguments: what a saved state is checked by.
    const b = try testPeer(gpa, &tmp, &buf2, &log_b.writer, "{\"first\": 100}");
    defer b.destroy();
    try testing.expectEqual(@as(?[]const u8, null), b.checkState(state));
    try b.restore(state);
    try testing.expectEqual(@as(u64, 500), b.now);
    try testing.expectEqualSlices(u64, &.{900}, b.wakes.items);
    b.runUntil(2000);
    try testing.expectEqualStrings(lastLog(&log_a), lastLog(&log_b));
    try testing.expectEqualStrings("t100 r250 t400 t700 r900 t1000 t1300 t1600 t1900 ", lastLog(&log_b));
    try testing.expectEqual(a.events, b.events);

    // Other arguments, or another model of the same script: not its state.
    var log_c: Io.Writer.Allocating = .init(gpa);
    defer log_c.deinit();
    var buf3: [256]u8 = undefined;
    const other_args = try testPeer(gpa, &tmp, &buf3, &log_c.writer, "{\"first\": 77}");
    defer other_args.destroy();
    try testing.expect(std.mem.indexOf(u8, other_args.checkState(state).?, "\"model\" or \"args\"") != null);
    var d: lua.Diagnostic = .{};
    const other_model = try Peer.create(gpa, testing.io, "p", b.path, "other", "{\"first\": 100}", null, &d);
    defer other_model.destroy();
    try testing.expect(std.mem.indexOf(u8, other_model.checkState(state).?, "\"model\" or \"args\"") != null);

    // Cut short, and of another script.
    try testing.expect(b.checkState(state[0 .. state.len - 1]) != null);
    try testing.expect(b.checkState(state[0..40]) != null);
    const other = try gpa.dupe(u8, state);
    defer gpa.free(other);
    other[state_magic.len] ^= 1;
    try testing.expect(std.mem.indexOf(u8, b.checkState(other).?, "script differs") != null);
}

test "a scripted peer whose timer never advances is stopped, saying so; a model that is not there is refused" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [256]u8 = undefined;
    var log: Io.Writer.Allocating = .init(gpa);
    defer log.deinit();
    const p = try testPeer(gpa, &tmp, &buf, &log.writer, "{\"first\": 100}");
    defer p.destroy();
    // Key 15 is the link's: a script that arms it is told so.
    p.inst.?.backend.vtable.tick(p.inst.?.backend.ctx, 2, 10);
    try testing.expect(std.mem.indexOf(u8, p.failure.message().?, "the link's") != null);
    p.failure = .{};
    // Key 1 arms itself for now.
    p.inst.?.scheduleKeyed(1, 50);
    p.runUntil(1000);
    try testing.expect(std.mem.indexOf(u8, p.failure.message().?, "timer armed for now") != null);

    var d: lua.Diagnostic = .{};
    const path = try std.fmt.bufPrint(&buf, ".zig-cache/tmp/{s}/peer.lua", .{tmp.sub_path});
    try testing.expectError(error.PeerFailed, Peer.create(gpa, testing.io, "p", path, "nobody", "{}", null, &d));
    try testing.expect(std.mem.indexOf(u8, d.text(), "no model \"nobody\"") != null);
}
