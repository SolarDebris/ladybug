//! One peripheral instance, whatever implements it.
//!
//! A peripheral model is either native (a shared object speaking the C ABI in
//! `include/ladybug_plugin.h`, see `plugin.zig`) or a Lua script (see
//! `lua_plugin.zig`). Both are a `Backend` behind the same `Instance`, which
//! owns everything that must behave identically whichever it is:
//!
//!   - the host services a model calls (IRQ lines through the machine's
//!     wired-OR, console, DMA, the clock, the fuzz input),
//!   - timers: the plain deadline and the keyed ones, their servicing, the
//!     soonest deadline for WFI skip-ahead, and their place in a snapshot,
//!   - reset kinds (cold at power-on, warm at SYSRESETREQ),
//!   - aligned-only access delivery and bus errors,
//!   - flash-controller routing of ROM stores,
//!   - snapshot save/restore (a device that cannot save is reset instead),
//!   - and a script error, which stops the run.
//!
//! A backend only turns those calls into its own: C function pointers, or
//! Lua functions.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("../space.zig");
const Device = space_mod.Device;
const InputStream = space_mod.InputStream;
const AddressSpace = space_mod.AddressSpace;
const AccessError = space_mod.AccessError;
const hostio = @import("../io/hostio.zig");
const netdev = @import("../io/netdev.zig");
const usbdev = @import("../io/usbdev.zig");
const candev = @import("../io/candev.zig");

/// How many independent keyed timers one device may hold.
pub const MAX_TIMER_KEYS = 16;
/// `Instance.notifyEventAll`'s deadline: no clock, a kick of every core.
pub const NOTIFY_ALL: u64 = std.math.maxInt(u64);

/// Deliver only aligned 4-byte accesses to the backend.
pub const ALIGNED32: u32 = 1 << 0;

/// Where a peripheral's interrupt lines go. Set by whoever owns the
/// interrupt controller -- for Cortex-M, the NVIC (through the wired-OR).
pub const IrqSink = struct {
    ctx: ?*anyopaque = null,
    /// `source` identifies the driving device, so several devices sharing one
    /// machine interrupt are wired-OR rather than overwriting each other.
    func: ?*const fn (ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void = null,
};

pub const ResetKind = enum(u32) { cold = 0, warm = 1 };

/// Brings the machine clock up to date (the engine's `ClockHook`, without
/// a dependency on the engine).
pub const ClockSync = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque) void,
};

/// A script error that stops the run: the first one wins. The machine owns
/// one; every instance points at it.
pub const Failure = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn message(self: *const Failure) ?[]const u8 {
        return if (self.len == 0) null else self.buf[0..self.len];
    }

    pub fn set(self: *Failure, comptime fmt: []const u8, args: anytype) void {
        if (self.len != 0) return;
        const s = std.fmt.bufPrint(&self.buf, fmt, args) catch self.buf[0..];
        self.len = @max(s.len, 1);
    }
};

/// What the host side of one device instance can reach.
pub const Host = struct {
    console: ?*std.Io.Writer = null,
    log_out: ?*std.Io.Writer = null,
    irq: *IrqSink,
    input: *InputStream,
    /// Machine interrupt numbers for the device's lines 0, 1, ... Borrowed;
    /// must outlive the instance.
    irq_lines: []const u32 = &.{},
    /// Guest memory, for DMA. Null refuses every DMA request.
    space: ?*AddressSpace = null,
    /// Indirection to the machine's clock source (the engine's retired
    /// counter), which is wired up after instances are created -- so a
    /// pointer to the source pointer, read at call time. Null reads as 0.
    clock: ?*const ?*const u64 = null,
    /// Brings the clock up to the instruction now running before a read,
    /// on a machine with exact time (`System.setClockSync`).
    clock_sync: ?*const ?ClockSync = null,
    /// Console receive stream (`--console-in`), for a UART whose rx is
    /// "console". Non-terminating: EOF is "no data", not the end of the run.
    console_in: ?*InputStream = null,
    /// For log lines, so a user can tell two UARTs apart.
    instance_name: []const u8 = "",
    /// The instance's identity as an interrupt source, the same in every
    /// process for the same machine (its place among the machine file's
    /// peripherals, from 1): a snapshot records which sources hold a line
    /// high, and a restore in another process must recognise them. 0: the
    /// instance's address stands in (a host that never restores).
    source_id: usize = 0,
    /// Where the instance is mapped.
    base: u64 = 0,
    size: u64 = 0,
    /// Where a script error is recorded to stop the run. Null: nowhere (the
    /// error is still logged).
    failure: ?*Failure = null,
    /// Host files the machine file gave this instance (`"files"`). Owned by
    /// the system.
    files: ?*hostio.Files = null,
    /// Its Ethernet port (`"net"`). Owned by the system.
    net: ?*netdev.Port = null,
    /// Its USB port (`"usb"`). Owned by the system.
    usb: ?*usbdev.Port = null,
    /// Its CAN port (`"can"`). Owned by the system.
    can: ?*candev.Port = null,
    /// A timer key the host keeps for itself, which the model may not arm
    /// (a scripted peer's arrivals come as ticks of key 15: linkpeer.zig).
    reserved_timer_key: ?u32 = null,
};

/// A device's pending timer deadlines: the plain one and the keyed ones.
/// Part of the device's saved state, so a fuzzer's restore keeps pending
/// timers.
pub const Timers = struct {
    plain: ?u64 = null,
    keyed: [MAX_TIMER_KEYS]?u64 = @splat(null),
    /// `soonest()`, kept up to date by `set`, so the engine's check before
    /// every block is one compare per device.
    due: u64 = std.math.maxInt(u64),

    /// Set the plain timer (key null) or keyed timer `key` to `deadline`
    /// (null: cancel).
    pub fn set(self: *Timers, key: ?usize, deadline: ?u64) void {
        if (key) |k| self.keyed[k] = deadline else self.plain = deadline;
        self.due = self.soonest() orelse std.math.maxInt(u64);
    }

    /// The soonest pending deadline, or null.
    pub fn soonest(self: *const Timers) ?u64 {
        var best = self.plain;
        for (self.keyed) |k| {
            const d = k orelse continue;
            if (best == null or d < best.?) best = d;
        }
        return best;
    }

    pub const DueBy = struct { n: usize, earlier: bool };

    /// How many timers (but the keys set in `skip`) are due at or before
    /// `at`, and whether one is due before it: QEMU's timer list keeps a
    /// timer armed for `at` after those already there for `at`, so the one
    /// just armed heads it only when it is the one such.
    pub fn dueBy(self: *const Timers, at: u64, skip: u64) DueBy {
        var r: DueBy = .{ .n = 0, .earlier = false };
        if (self.plain) |d| if (d <= at) {
            r.n += 1;
            r.earlier = r.earlier or d < at;
        };
        for (self.keyed, 0..) |k, i| {
            const d = k orelse continue;
            if (skip >> @intCast(i) & 1 != 0) continue;
            if (d <= at) {
                r.n += 1;
                r.earlier = r.earlier or d < at;
            }
        }
        return r;
    }
};

test "Timers.dueBy counts the timers due by a time, a skipped key's left out" {
    var t: Timers = .{};
    try std.testing.expectEqual(Timers.DueBy{ .n = 0, .earlier = false }, t.dueBy(100, 0));
    t.set(0, 100);
    try std.testing.expectEqual(Timers.DueBy{ .n = 1, .earlier = false }, t.dueBy(100, 0));
    t.set(1, 100);
    try std.testing.expectEqual(Timers.DueBy{ .n = 2, .earlier = false }, t.dueBy(100, 0));
    try std.testing.expectEqual(Timers.DueBy{ .n = 1, .earlier = false }, t.dueBy(100, 0b10));
    t.set(null, 50);
    try std.testing.expectEqual(Timers.DueBy{ .n = 3, .earlier = true }, t.dueBy(100, 0));
    t.set(2, 200);
    try std.testing.expectEqual(Timers.DueBy{ .n = 1, .earlier = false }, t.dueBy(50, 0));
}

/// What a peripheral implementation provides.
pub const Backend = struct {
    ctx: *anyopaque,
    vtable: *const VTable,
    /// `ALIGNED32` or 0.
    flags: u32 = 0,

    pub const VTable = struct {
        /// One raw access, at the size and offset given. `error.BusError` is a
        /// bus error; `error.PluginError` a script failure already recorded.
        read: *const fn (ctx: *anyopaque, offset: u64, size: u8) AccessError!u64,
        write: *const fn (ctx: *anyopaque, offset: u64, size: u8, value: u64) AccessError!void,
        reset: *const fn (ctx: *anyopaque, kind: ResetKind) void,
        /// A timer is due: `key` null for the plain one.
        tick: *const fn (ctx: *anyopaque, key: ?u32, now: u64) void,
        /// Null if the model cannot act as a flash controller.
        rom_write: ?*const fn (ctx: *anyopaque, addr: u64, size: u8, value: u64) AccessError!void = null,
        /// The device state, or null if it has none to save (it is reset on
        /// restore). Caller owns the bytes.
        save: *const fn (ctx: *anyopaque, gpa: Allocator) SaveError!?[]u8,
        restore: *const fn (ctx: *anyopaque, blob: []const u8) RestoreError!void,
        destroy: *const fn (ctx: *anyopaque) void,
    };
};

pub const SaveError = error{
    /// The model's state cannot be snapshotted (a script keeps a function in
    /// `self` and has no save/restore); the message is in the failure slot.
    Unsavable,
} || Allocator.Error;

pub const RestoreError = error{
    /// The model did not recognise its own saved state.
    RestoreRefused,
};

/// One live peripheral: a backend plus the host side it was given.
///
/// Heap-allocated and never moved: backends keep a pointer to it for the
/// host services.
/// How a device tells the system it set a deadline (`Instance.wake`).
pub const Wake = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, deadline: u64) void,
};

pub const Instance = struct {
    gpa: Allocator,
    host: Host,
    timers: Timers = .{},
    /// Keyed timers that poll the host (console input) rather than stand
    /// for a timer of the machine's: QEMU has no such deadline, so the
    /// scheduler of several cores leaves them out of its budgets
    /// (`nextMachineDeadline`). Set by the model (`dev:host_poll(key)`).
    poll_keys: u32 = 0,
    /// Told of every deadline of the machine's set (`System.armed`).
    armed: ?Wake = null,
    /// Told of every deadline set (`System.wake`): the system keeps the
    /// soonest deadline over all devices, so the engine's check before
    /// each block is one compare.
    wake: ?Wake = null,
    backend: Backend = undefined,

    pub const CreateError = error{
        /// The model refused to create the instance (C `create` returned
        /// NULL, or a script's create raised an error).
        CreateRefused,
    } || Allocator.Error;

    /// Make an instance whose backend `init` builds. `init` gets the instance
    /// so the model can call host services while it is created.
    pub fn create(
        gpa: Allocator,
        host: Host,
        init_ctx: anytype,
        comptime init: fn (@TypeOf(init_ctx), *Instance) CreateError!Backend,
    ) CreateError!*Instance {
        const self = try gpa.create(Instance);
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .host = host };
        self.backend = try init(init_ctx, self);
        return self;
    }

    pub fn destroy(self: *Instance, gpa: Allocator) void {
        self.backend.vtable.destroy(self.backend.ctx);
        gpa.destroy(self);
    }

    /// A power-on reset, or a warm one (SYSRESETREQ) that keeps the device's
    /// non-volatile state.
    pub fn reset(self: *Instance, kind: ResetKind) void {
        self.timers = .{};
        self.backend.vtable.reset(self.backend.ctx, kind);
    }

    // -- timers ---------------------------------------------------------------

    /// The soonest pending deadline across this device's timers.
    pub fn nextDeadline(self: *const Instance) ?u64 {
        return self.timers.soonest();
    }

    /// The soonest deadline of the machine's own timers: `nextDeadline`
    /// less the host polls (`poll_keys`).
    pub fn nextMachineDeadline(self: *const Instance) ?u64 {
        if (self.poll_keys == 0) return self.timers.soonest();
        var best = self.timers.plain;
        for (self.timers.keyed, 0..) |k, i| {
            const d = k orelse continue;
            if (self.poll_keys >> @intCast(i) & 1 != 0) continue;
            if (best == null or d < best.?) best = d;
        }
        return best;
    }

    /// `Timers.dueBy` for the machine's own timers (as `nextMachineDeadline`
    /// has them, a host poll's left out).
    pub fn machineDeadlinesBy(self: *const Instance, at: u64) Timers.DueBy {
        return self.timers.dueBy(at, self.poll_keys);
    }

    /// Deliver every timer due at `now`, clearing each before its callback so
    /// the model can schedule the next one from inside it.
    pub fn service(self: *Instance, now: u64) void {
        if (now < self.timers.due) return;
        if (self.timers.plain) |d| {
            if (d <= now) {
                self.timers.set(null, null);
                self.backend.vtable.tick(self.backend.ctx, null, now);
            }
        }
        for (0..MAX_TIMER_KEYS) |k| {
            const d = self.timers.keyed[k] orelse continue;
            if (d > now) continue;
            self.timers.set(k, null);
            self.backend.vtable.tick(self.backend.ctx, @intCast(k), now);
        }
    }

    /// Schedule the plain timer (0 cancels).
    pub fn schedule(self: *Instance, deadline: u64) void {
        self.timers.set(null, if (deadline == 0) null else deadline);
        if (deadline != 0) if (self.wake) |w| w.func(w.ctx, deadline);
        if (deadline != 0) if (self.armed) |w| w.func(w.ctx, deadline);
    }

    /// QEMU's qemu_notify_event from a device (a character front end's
    /// accept_input, as a UART's receive register read does): it schedules
    /// a bottom half, and under -icount aio_bh_enqueue then kicks the
    /// running vCPU (icount_notify_exit), so its turn ends after this
    /// instruction (PLAN.md M25 MC-3). To a scheduler of several cores it
    /// is a deadline armed at clock 0, which no other comes before; with
    /// one core nothing hears it.
    pub fn notifyEvent(self: *Instance) void {
        if (self.armed) |w| w.func(w.ctx, 0);
    }

    /// The same as rr's kick_vcpu_thread does it (rr_kick_vcpu_thread:
    /// cpu_exit on every vCPU, PLAN.md M23 ESP-3): the running core's turn
    /// ends after this instruction and every other core's exit request is
    /// set, so the round ends at the next one, which starts the next round
    /// with a budget worked out afresh.
    pub fn notifyEventAll(self: *Instance) void {
        if (self.armed) |w| w.func(w.ctx, NOTIFY_ALL);
    }

    /// Schedule keyed timer `key` (0 cancels). An out-of-range key is logged
    /// and ignored.
    pub fn scheduleKeyed(self: *Instance, key: u64, deadline: u64) void {
        if (key >= MAX_TIMER_KEYS) {
            self.log("schedule: timer key {d} out of range (0 to {d})", .{ key, MAX_TIMER_KEYS - 1 });
            return;
        }
        self.timers.set(@intCast(key), if (deadline == 0) null else deadline);
        if (deadline != 0) if (self.wake) |w| w.func(w.ctx, deadline);
        // A deadline of the machine's (not a host poll), for a scheduler of
        // several cores.
        if (deadline != 0 and self.poll_keys >> @intCast(key) & 1 == 0) if (self.armed) |w| w.func(w.ctx, deadline);
    }

    // -- snapshots ------------------------------------------------------------

    pub fn save(self: *Instance, gpa: Allocator) SaveError!?[]u8 {
        const own = try self.backend.vtable.save(self.backend.ctx, gpa);
        if (!self.hasHostState()) return own;
        // Writable host files and a pcap cursor are the device's state too:
        // HOST_MAGIC, the backend's blob (u64 length, all ones for none),
        // then the files (hostio) and the port (netdev).
        defer if (own) |o| gpa.free(o);
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        var hdr: [12]u8 = undefined;
        std.mem.writeInt(u32, hdr[0..4], HOST_MAGIC, .little);
        std.mem.writeInt(u64, hdr[4..12], if (own) |o| o.len else std.math.maxInt(u64), .little);
        try out.appendSlice(gpa, &hdr);
        if (own) |o| try out.appendSlice(gpa, o);
        if (self.host.files) |f| try f.saveInto(gpa, &out);
        // A port on a named fuzz stream saves its place in the input the
        // machine has now.
        if (self.host.net) |n| {
            n.settle(self.host.input);
            try n.saveInto(gpa, &out);
        }
        if (self.host.usb) |u| {
            u.settle(self.host.input);
            try u.saveInto(gpa, &out);
        }
        return try out.toOwnedSlice(gpa);
    }

    const HOST_MAGIC: u32 = 0x4648424c; // "LBHF"

    fn hasHostState(self: *const Instance) bool {
        if (self.host.net != null or self.host.usb != null) return true;
        const f = self.host.files orelse return false;
        return f.hasState();
    }

    /// Put a saved state back; null (nothing saved) means a cold reset.
    pub fn restore(self: *Instance, blob: ?[]const u8) RestoreError!void {
        const b = blob orelse return self.reset(.cold);
        if (!self.hasHostState()) return self.backend.vtable.restore(self.backend.ctx, b);
        if (b.len < 12 or std.mem.readInt(u32, b[0..4], .little) != HOST_MAGIC) return RestoreError.RestoreRefused;
        const own_len = std.mem.readInt(u64, b[4..12], .little);
        var at: usize = 12;
        if (own_len == std.math.maxInt(u64)) {
            self.reset(.cold);
        } else {
            if (b.len - at < own_len) return RestoreError.RestoreRefused;
            try self.backend.vtable.restore(self.backend.ctx, b[at..][0..@intCast(own_len)]);
            at += @intCast(own_len);
        }
        if (self.host.files) |f| at += f.restoreFrom(b[at..]) orelse return RestoreError.RestoreRefused;
        if (self.host.net) |n| {
            at += n.restoreFrom(b[at..]) orelse return RestoreError.RestoreRefused;
            n.resumeFuzz(self.host.input);
        }
        if (self.host.usb) |u| {
            at += u.restoreFrom(b[at..]) orelse return RestoreError.RestoreRefused;
            u.resumeFuzz(self.host.input);
        }
    }

    // -- accesses -------------------------------------------------------------

    /// The address space's view of this device.
    pub fn device(self: *Instance) Device {
        return .{
            .ctx = self,
            .read = devRead,
            .write = devWrite,
            .read_checked = devReadChecked,
            .write_checked = devWriteChecked,
        };
    }

    /// Where guest stores to a ROM region go when this device is its flash
    /// controller. Null if the model cannot be one.
    pub fn romWriter(self: *Instance) ?space_mod.RomWriter {
        if (self.backend.vtable.rom_write == null) return null;
        return .{ .ctx = self, .write = romWrite };
    }

    fn romWrite(ctx: *anyopaque, addr: u64, size: u8, value: u64) AccessError!void {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        return self.backend.vtable.rom_write.?(self.backend.ctx, addr, size, value);
    }

    fn rawRead(self: *Instance, offset: u64, size: u8) AccessError!u64 {
        return self.backend.vtable.read(self.backend.ctx, offset, size);
    }

    fn rawWrite(self: *Instance, offset: u64, size: u8, value: u64) AccessError!void {
        return self.backend.vtable.write(self.backend.ctx, offset, size, value);
    }

    fn devReadChecked(ctx: *anyopaque, offset: u64, size: u8) AccessError!u64 {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        if (self.backend.flags & ALIGNED32 == 0) return self.rawRead(offset, size);
        // Aligned delivery: read the word(s) covering the access and pick out
        // its bytes, little-endian (values cross as logical values).
        var v: u64 = 0;
        var i: u8 = 0;
        while (i < size) {
            const at = offset + i;
            const word_off = at & ~@as(u64, 3);
            const word = try self.rawRead(word_off, 4);
            const first: u8 = @intCast(at - word_off);
            const n: u8 = @min(4 - first, size - i);
            const bits: u6 = @intCast(first * 8);
            const mask: u64 = (@as(u64, 1) << @intCast(n * 8)) - 1;
            v |= ((word >> bits) & mask) << @intCast(i * 8);
            i += n;
        }
        return v;
    }

    fn devWriteChecked(ctx: *anyopaque, offset: u64, size: u8, value: u64) AccessError!void {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        if (self.backend.flags & ALIGNED32 == 0) return self.rawWrite(offset, size, value);
        var i: u8 = 0;
        while (i < size) {
            const at = offset + i;
            const word_off = at & ~@as(u64, 3);
            const first: u8 = @intCast(at - word_off);
            const n: u8 = @min(4 - first, size - i);
            const part = (value >> @intCast(i * 8)) & ((@as(u64, 1) << @intCast(n * 8)) - 1);
            if (n == 4) {
                try self.rawWrite(word_off, 4, part);
            } else {
                // A partial word: read-modify-write the containing register.
                const bits: u6 = @intCast(first * 8);
                const mask: u64 = ((@as(u64, 1) << @intCast(n * 8)) - 1) << bits;
                const old = try self.rawRead(word_off, 4);
                try self.rawWrite(word_off, 4, ((old & ~mask) | (part << bits)) & 0xffff_ffff);
            }
            i += n;
        }
    }

    // The unchecked view, for callers that cannot take an error: a bus error
    // reads as zero and drops the write.
    fn devRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        return devReadChecked(ctx, offset, size) catch 0;
    }

    fn devWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        devWriteChecked(ctx, offset, size, value) catch {};
    }

    // -- host services, for backends --------------------------------------------

    /// Drive the device's interrupt line `line` (its own numbering).
    pub fn irq(self: *Instance, line: u64, level: bool) void {
        // The machine file maps the device's lines to machine interrupts; an
        // unmapped line is not wired to anything.
        if (line >= self.host.irq_lines.len) return;
        const sink = self.host.irq;
        // The instance is the source token; each line is a distinct source,
        // so a device driving two lines to one IRQ is handled too.
        const id = if (self.host.source_id != 0) self.host.source_id else @intFromPtr(self);
        const source = id ^ (@as(usize, @intCast(line)) << 48);
        if (sink.func) |f| f(sink.ctx, source, self.host.irq_lines[@intCast(line)], level);
    }

    pub fn consoleWrite(self: *Instance, data: []const u8) void {
        const w = self.host.console orelse return;
        w.writeAll(data) catch {};
        // Guest output is what a user is watching for; do not let it sit in a
        // buffer behind a long-running guest.
        w.flush() catch {};
    }

    /// One byte of console receive data, or null when none is available.
    pub fn consoleRead(self: *Instance) ?u8 {
        const stream = self.host.console_in orelse return null;
        if (stream.timeline) |t| return t.read(stream, self.icount());
        return stream.nextByteSoft();
    }

    /// Is console receive data waiting? Consumes nothing: for a UART that
    /// raises its receive interrupt on its own.
    pub fn consolePending(self: *Instance) bool {
        const stream = self.host.console_in orelse return false;
        if (stream.timeline) |t| return t.pending(stream, self.icount());
        return stream.pending();
    }

    /// Is console receive data waiting, or can more still come (a live
    /// source that is open, a replayed log with input ahead)? A UART that
    /// polls for input (plugins/lib/console_rx.lua) polls only while this
    /// holds, so a run with no console input has no poll timer at all.
    pub fn consoleLive(self: *Instance) bool {
        const stream = self.host.console_in orelse return false;
        return self.consolePending() or stream.awaiting();
    }

    /// A diagnostic line, prefixed with the instance name.
    pub fn log(self: *Instance, comptime fmt: []const u8, args: anytype) void {
        const w = self.host.log_out orelse return;
        w.print("[{s}] " ++ fmt ++ "\n", .{self.host.instance_name} ++ args) catch {};
        w.flush() catch {};
    }

    /// The next `n` (1 to 8) bytes of the fuzz input, little-endian, or null
    /// once it is exhausted (which ends the run).
    /// Has this run been given a fuzz input (a fuzzer's exec, `emu
    /// --input`)? False while the stream holds none -- the boot to a
    /// fuzzing start point -- so a device feeding the guest from the input
    /// can stay quiet until fuzzing begins. Consumes nothing.
    pub fn fuzzActive(self: *Instance) bool {
        return self.host.input.data.len > 0;
    }

    /// A typed fuzz input's record named `name` (PLAN.md M33 FT-5): its
    /// bytes; empty when an input is given but has no such record (or is
    /// plain); null while no input is given at all (the boot to a fuzzing
    /// start point), so a device knows not to settle on "none" yet.
    pub fn fuzzStream(self: *Instance, name: []const u8) ?[]const u8 {
        const in = self.host.input;
        if (!in.given()) return null;
        return if (in.named(name)) |r| r.data else &.{};
    }

    /// The device is handing the guest `n` bytes at `offset` of the
    /// named stream `name` (the next device reads return them): told to
    /// a concolic run's watcher (PLAN.md M33 FT-13 S5), which makes them
    /// variables. Nothing on any other run.
    pub fn fuzzTook(self: *Instance, name: []const u8, offset: u64, n: u8) void {
        const w = self.host.input.watch orelse return;
        if (name.len == 0 or n == 0) return;
        w.took(w.ctx, .{ .pos = std.math.cast(usize, offset) orelse return, .len = n, .by = .device, .stream = name });
    }

    pub fn fuzzInput(self: *Instance, n: u64) ?u64 {
        if (n == 0 or n > 8) return null;
        return self.host.input.take(@intCast(n)) catch null;
    }

    pub fn memRead(self: *Instance, addr: u64, buf: []u8) bool {
        const space = self.host.space orelse return false;
        if (buf.len == 0) return true;
        space.readBytes(addr, buf) catch return false;
        return true;
    }

    pub fn memWrite(self: *Instance, addr: u64, data: []const u8) bool {
        const space = self.host.space orelse return false;
        if (data.len == 0) return true;
        // On the guest's behalf: watchpoints, the debugger's store log and
        // the binary trace are told (`space.Access.host`).
        space.writeBytesHooked(addr, data) catch return false;
        return true;
    }

    pub fn memFill(self: *Instance, addr: u64, value: u8, len: u64) bool {
        const space = self.host.space orelse return false;
        space.fillBytesHooked(addr, value, len) catch return false;
        return true;
    }

    /// The machine's clock (instructions retired plus sleep).
    /// The core making the access now (0 on a machine with one): an
    /// RP2040's SIO answers CPUID and its FIFOs by it (PLAN.md M32 RE-6).
    pub fn core(self: *const Instance) u8 {
        const space = self.host.space orelse return 0;
        return space.core;
    }

    pub fn icount(self: *Instance) u64 {
        if (self.host.clock_sync) |ps| if (ps.*) |s| s.func(s.ctx);
        const pp = self.host.clock orelse return 0;
        const p = pp.* orelse return 0;
        return p.*;
    }

    /// Record a script error that stops the run.
    pub fn fail(self: *Instance, comptime fmt: []const u8, args: anytype) void {
        if (self.host.failure) |f| f.set(fmt, args);
    }
};
