//! A system: the address space, plugins and peripherals a machine file
//! describes, put together. Everything except the CPU, which belongs to an
//! architecture and is attached by whoever runs it.
//!
//! Named `system` rather than `machine` because `machine.zig` is the KVM
//! machine, and the two should not be confused in a stack trace.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;
const machine_file = @import("../core/machine_file.zig");
const engine_mod = @import("engine.zig");
const plugin_mod = @import("plugins/plugin.zig");
const native_mmio = @import("plugins/native_mmio.zig");
const lua_plugin = @import("plugins/lua_plugin.zig");
const Script = lua_plugin.Script;
const Plugin = plugin_mod.Plugin;
const device = @import("plugins/device.zig");
const Instance = device.Instance;
const IrqSink = device.IrqSink;
const hostio = @import("io/hostio.zig");
const netdev = @import("io/netdev.zig");
const usbdev = @import("io/usbdev.zig");
const candev = @import("io/candev.zig");
/// The machine's scheduling policy: the machine file picks it, the
/// address space carries it to the cores (`AddressSpace.schedule`).
pub const Schedule = @import("schedule.zig").Schedule;

pub const Options = struct {
    /// Plugins to load before looking at the machine file, in addition to
    /// anything it names by path. `--plugin` on the command line.
    plugin_paths: []const []const u8 = &.{},
    /// Where to look for a plugin the machine file names without a path: for
    /// a name `uart`, `<dir>/liblb_uart.so` and `<dir>/libuart.so`.
    search_dirs: []const []const u8 = &.{},
    /// Directory the machine file is in, for plugin paths relative to it.
    machine_dir: []const u8 = ".",
    /// Guest console output (UART TX).
    console: ?*std.Io.Writer = null,
    /// Diagnostics: plugin log lines, unmapped-access lines.
    log_out: ?*std.Io.Writer = null,
    /// For reading Lua plugin scripts. Without it only native plugins load.
    io: ?std.Io = null,
    /// Per-callback and memory limits for Lua plugins. A peripheral's
    /// `"memory_limit"` raises its script's memory limit.
    lua_limits: lua_plugin.Limits = .{},
};

pub const Error = error{
    /// A built-in MMIO model (`"plugin": "builtin"`) was misconfigured.
    BadBuiltin,
    /// A peripheral's `"files"` could not be read (missing, too large).
    HostFileFailed,
    /// A peripheral's `"net"` port could not be set up (a pcap file that is
    /// missing or not one, a socket nobody listens on, a TAP refused).
    NetFailed,
    UsbFailed,
    /// A plugin could not be loaded; see the diagnostic.
    PluginLoadFailed,
    /// A peripheral names a plugin that was not loaded and could not be found.
    PluginNotFound,
    /// The plugin has no peripheral model by that name.
    ModelNotFound,
    /// A region or peripheral overlaps another, or has a bad range.
    BadMemoryMap,
    /// A ROM region's "writes" names no plugin peripheral, or one without a
    /// `rom_write` callback.
    FlashControllerNotFound,
} || Instance.CreateError || Allocator.Error;

pub const Diagnostic = struct {
    /// What was being set up when it failed: a path, a plugin or a
    /// peripheral name.
    subject: [256]u8 = undefined,
    subject_len: usize = 0,
    plugin: plugin_mod.Diagnostic = .{},
    /// A Lua plugin's load or create error.
    lua: lua_plugin.Diagnostic = .{},

    pub fn subjectText(self: *const Diagnostic) []const u8 {
        return self.subject[0..self.subject_len];
    }

    fn set(self: *Diagnostic, s: []const u8) void {
        self.subject_len = @min(s.len, self.subject.len);
        @memcpy(self.subject[0..self.subject_len], s[0..self.subject_len]);
    }
};

pub const Peripheral = struct {
    name: []const u8,
    base: u64,
    instance: *Instance,
};

/// A peripheral's Ethernet port, for `emu --json`'s `net`.
pub const NetPort = struct {
    name: []const u8,
    port: *netdev.Port,
};

/// A peripheral's USB port, for `emu --json`'s `usb`.
pub const UsbPort = struct {
    name: []const u8,
    port: *usbdev.Port,
};

/// The machine's clock, as plugins see it through `icount`. Points at the
/// engine's retired-instruction count once there is an engine; reads 0
/// before.
pub const IrqHigh = struct { source: usize, irq: u32 };

pub const Clock = struct {
    src: ?*const u64 = null,
    zero: u64 = 0,
    /// On a machine with exact time, how a device read brings `src` up to
    /// the instruction doing it.
    sync: ?device.ClockSync = null,

    fn ptr(self: *const Clock) *const u64 {
        return self.src orelse &self.zero;
    }
};

/// Heap-allocated through `create`, and never moved: device instances hold
/// pointers into it (the fuzz input, the interrupt sink, the clock).
///
/// Borrows every name and argument string from the `machine_file.Machine`
/// it was built from, which must outlive it.
pub const System = struct {
    gpa: Allocator,
    space: AddressSpace,
    plugins: std.ArrayList(Plugin) = .empty,
    /// Lua plugin scripts, one lua_State each.
    scripts: std.ArrayList(*Script) = .empty,
    peripherals: std.ArrayList(Peripheral) = .empty,
    /// A lower bound on the soonest pending device deadline: the engine's
    /// per-block timer check is one compare against it (`serviceTimers`).
    /// Lowered as devices schedule (`wake`), recomputed after a service,
    /// zero (scan) after a restore.
    next_due: u64 = 0,
    /// Built-in MMIO models (`"plugin": "builtin"`), owned here.
    natives: std.ArrayList(*native_mmio.NativeMmio) = .empty,
    /// The sink peripherals drive: wired-OR routing that combines several
    /// sources on one machine interrupt before forwarding downstream.
    irq: IrqSink = .{},
    /// The interrupt controller the wired-OR forwards to (the NVIC).
    downstream: IrqSink = .{},
    /// Forward a source's raise even when the line is high already: an x86
    /// board's IOAPIC takes each qemu_irq_raise of an edge-triggered pin
    /// as a new interrupt, as QEMU's does (serial.c raises again on most
    /// register accesses).
    repeat_raises: bool = false,
    /// (source, irq) pairs currently driven high, for the wired-OR.
    irq_high: std.ArrayList(IrqHigh) = .empty,
    clock: Clock = .{},
    /// The first script error in any peripheral: it stops the run.
    failure: device.Failure = .{},
    /// Owned copies of plugin paths, since `Plugin.path` borrows.
    paths: std.ArrayList([:0]u8) = .empty,
    /// Peripherals' host files (`"files"`), written back at teardown.
    host_files: std.ArrayList(*hostio.Files) = .empty,
    /// Peripherals' Ethernet ports (`"net"`).
    net_ports: std.ArrayList(NetPort) = .empty,
    /// Peripherals' CAN ports (`"can"`).
    can_ports: std.ArrayList(*candev.Port) = .empty,
    /// Peripherals' USB ports (`"usb"`).
    usb_ports: std.ArrayList(UsbPort) = .empty,

    pub fn create(
        gpa: Allocator,
        desc: *const machine_file.Machine,
        opts: Options,
        diag: *Diagnostic,
    ) Error!*System {
        const self = try gpa.create(System);
        self.* = .{ .gpa = gpa, .space = AddressSpace.init(gpa) };
        self.irq = .{ .ctx = self, .func = wiredOr };
        errdefer self.destroy();

        self.space.policy = desc.unmapped;
        self.space.schedule = desc.schedule;
        self.space.log_out = opts.log_out;

        for (desc.memory) |r| {
            diag.set(r.name);
            self.space.forCores(r.cores);
            const mapped = switch (r.kind) {
                .ram => self.space.addMemory(r.name, r.base, r.size, r.fill orelse 0x00, false),
                .rom => self.space.addMemory(r.name, r.base, r.size, r.fill orelse 0xff, true),
                .alias => self.space.addAlias(r.name, r.base, r.size, r.target),
            };
            mapped catch |e| return mapError(e);
        }

        // The Cortex-M bit-band windows, mapped over any target region they
        // alias. Skipped if the machine already put something there.
        if (desc.isMProfile() and desc.hasBitband()) {
            self.space.addBitband("sram-bitband", 0x2200_0000, 0x0200_0000, 0x2000_0000) catch {};
            self.space.addBitband("periph-bitband", 0x4200_0000, 0x0200_0000, 0x4000_0000) catch {};
        }

        for (opts.plugin_paths) |p| {
            if (std.mem.endsWith(u8, p, ".lua")) {
                _ = try self.loadScript(p, opts, diag);
            } else _ = try self.loadPlugin(p, diag);
        }

        for (desc.peripherals, 0..) |p, index| {
            diag.set(p.name);
            if (std.mem.eql(u8, p.plugin, "builtin")) {
                const nat = native_mmio.NativeMmio.create(gpa, p.model, p.args_json, p.size) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return Error.BadBuiltin,
                };
                self.natives.append(gpa, nat) catch {
                    nat.destroy();
                    return error.OutOfMemory;
                };
                self.space.forCores(p.cores);
                self.space.addMmio(p.name, p.base, p.size, nat.device()) catch |e| return mapError(e);
                continue;
            }
            const host = device.Host{
                .console = opts.console,
                .log_out = opts.log_out,
                .irq = &self.irq,
                .input = &self.space.input,
                .console_in = &self.space.console_in,
                .irq_lines = p.irqs,
                .space = &self.space,
                .clock = &self.clock.src,
                .clock_sync = &self.clock.sync,
                .instance_name = p.name,
                .source_id = index + 1,
                .base = p.base,
                .size = p.size,
                .failure = &self.failure,
                .files = try self.openFiles(p, opts, diag),
                .net = try self.openNet(p, opts, diag),
                .usb = try self.openUsb(p, opts, diag),
                .can = try self.openCan(p),
            };
            try self.peripherals.ensureUnusedCapacity(gpa, 1);
            const inst = switch (try self.resolve(p.plugin, opts, diag)) {
                .script => |sc| blk: {
                    if (!sc.hasModel(p.model)) {
                        var w = std.Io.Writer.fixed(&diag.subject);
                        w.print("'{s}' in plugin '{s}' (has:", .{ p.model, sc.name }) catch {};
                        sc.modelNames(&w);
                        w.writeByte(')') catch {};
                        diag.subject_len = w.buffered().len;
                        return Error.ModelNotFound;
                    }
                    diag.set(p.name);
                    if (p.memory_limit) |lim| sc.raiseMemoryLimit(lim);
                    break :blk try sc.createInstance(gpa, p.model, host, p.args_json, &diag.lua);
                },
                .native => |plug| blk: {
                    const model = plug.findPeripheral(p.model) orelse {
                        var w = std.Io.Writer.fixed(&diag.subject);
                        w.print("'{s}' in plugin '{s}' (has:", .{ p.model, plug.name() }) catch {};
                        for (0..plug.peripheralCount()) |k| {
                            w.print(" {s}", .{std.mem.span(plug.peripheral(k).name.?)}) catch {};
                        }
                        w.writeByte(')') catch {};
                        diag.subject_len = w.buffered().len;
                        return Error.ModelNotFound;
                    };
                    break :blk try plugin_mod.createInstance(gpa, model, host, p.args_json);
                },
            };
            errdefer inst.destroy(gpa);
            diag.set(p.name);
            self.space.forCores(p.cores);
            self.space.addMmio(p.name, p.base, p.size, inst.device()) catch |e| return mapError(e);
            inst.wake = .{ .ctx = self, .func = wake };
            inst.armed = .{ .ctx = self, .func = armed };
            self.next_due = 0;
            self.peripherals.appendAssumeCapacity(.{ .name = p.name, .base = p.base, .instance = inst });
        }

        // Flash controllers: route guest stores to each ROM region that names
        // one in "writes" to that peripheral's `rom_write`.
        for (desc.memory) |r| {
            const ctl = r.writes orelse continue;
            diag.set(ctl);
            const inst = for (self.peripherals.items) |p| {
                if (std.mem.eql(u8, p.name, ctl)) break p.instance;
            } else return Error.FlashControllerNotFound;
            const writer = inst.romWriter() orelse return Error.FlashControllerNotFound;
            self.space.setRomWriter(r.name, writer) catch return Error.BadMemoryMap;
        }
        diag.subject_len = 0;
        return self;
    }

    fn openFiles(self: *System, p: machine_file.Peripheral, opts: Options, diag: *Diagnostic) Error!?*hostio.Files {
        if (p.files.len == 0) return null;
        try self.host_files.ensureUnusedCapacity(self.gpa, 1);
        var failed: []const u8 = "";
        const f = hostio.Files.open(self.gpa, opts.io, opts.machine_dir, p.files, &failed) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                var w = std.Io.Writer.fixed(&diag.subject);
                w.print("{s}: files.{s}: {s}", .{ p.name, failed, @errorName(e) }) catch {};
                diag.subject_len = w.buffered().len;
                return Error.HostFileFailed;
            },
        };
        self.host_files.appendAssumeCapacity(f);
        return f;
    }

    /// The port already reading the typed fuzz input's record `name`: two
    /// ports with cursors of their own over one record would each be
    /// given every entry (busdev.lua refuses the same for bus devices).
    fn streamTaken(self: *const System, name: []const u8) ?[]const u8 {
        if (name.len == 0) return null;
        for (self.net_ports.items) |q| if (std.mem.eql(u8, q.port.streamName(), name)) return q.name;
        for (self.usb_ports.items) |q| if (std.mem.eql(u8, q.port.streamName(), name)) return q.name;
        return null;
    }

    fn streamRefusal(diag: *Diagnostic, port: []const u8, what: []const u8, name: []const u8, other: []const u8) void {
        var w = std.Io.Writer.fixed(&diag.subject);
        w.print("{s}: {s}: the fuzz stream '{s}' is {s}'s too; give each port its own", .{ port, what, name, other }) catch {};
        diag.subject_len = w.buffered().len;
    }

    fn openNet(self: *System, p: machine_file.Peripheral, opts: Options, diag: *Diagnostic) Error!?*netdev.Port {
        const spec = p.net orelse return null;
        try self.net_ports.ensureUnusedCapacity(self.gpa, 1);
        if (spec.fuzz) if (self.streamTaken(spec.stream)) |other| {
            streamRefusal(diag, p.name, "net", spec.stream, other);
            return Error.NetFailed;
        };
        const port = netdev.Port.create(self.gpa, opts.io, opts.machine_dir, spec) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                var w = std.Io.Writer.fixed(&diag.subject);
                const hint: []const u8 = switch (e) {
                    error.TapFailed => " (TAP needs CAP_NET_ADMIN, or a persistent tap you own: ip tuntap add NAME mode tap user $USER)",
                    error.ConnectFailed => " (nothing listening on the socket)",
                    else => "",
                };
                w.print("{s}: net: {s}{s}", .{ p.name, @errorName(e), hint }) catch {};
                diag.subject_len = w.buffered().len;
                return Error.NetFailed;
            },
        };
        port.name = p.name;
        self.net_ports.appendAssumeCapacity(.{ .name = p.name, .port = port });
        return port;
    }

    fn openCan(self: *System, p: machine_file.Peripheral) Error!?*candev.Port {
        if (!p.can) return null;
        try self.can_ports.ensureUnusedCapacity(self.gpa, 1);
        const port = try candev.Port.create(self.gpa);
        port.name = p.name;
        self.can_ports.appendAssumeCapacity(port);
        return port;
    }

    fn openUsb(self: *System, p: machine_file.Peripheral, opts: Options, diag: *Diagnostic) Error!?*usbdev.Port {
        const spec = p.usb orelse return null;
        try self.usb_ports.ensureUnusedCapacity(self.gpa, 1);
        if (spec.fuzz) if (self.streamTaken(spec.stream)) |other| {
            streamRefusal(diag, p.name, "usb", spec.stream, other);
            return Error.UsbFailed;
        };
        const port = usbdev.Port.create(self.gpa, opts.machine_dir, spec) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                var w = std.Io.Writer.fixed(&diag.subject);
                const hint: []const u8 = switch (e) {
                    error.ListenFailed => " (cannot listen there: in use, or not a socket address)",
                    else => "",
                };
                w.print("{s}: usb: {s}{s}", .{ p.name, @errorName(e), hint }) catch {};
                diag.subject_len = w.buffered().len;
                return Error.UsbFailed;
            },
        };
        port.name = p.name;
        self.usb_ports.appendAssumeCapacity(.{ .name = p.name, .port = port });
        return port;
    }

    /// Write every peripheral's changed host files back now.
    pub fn flushFiles(self: *System) void {
        for (self.host_files.items) |f| f.flush() catch {};
    }

    pub fn destroy(self: *System) void {
        const gpa = self.gpa;
        for (self.peripherals.items) |p| p.instance.destroy(gpa);
        self.peripherals.deinit(gpa);
        for (self.host_files.items) |f| f.destroy();
        self.host_files.deinit(gpa);
        for (self.net_ports.items) |n| n.port.destroy();
        self.net_ports.deinit(gpa);
        for (self.can_ports.items) |c| c.destroy();
        self.can_ports.deinit(gpa);
        for (self.usb_ports.items) |u| u.port.destroy();
        self.usb_ports.deinit(gpa);
        for (self.natives.items) |n| n.destroy();
        self.natives.deinit(gpa);
        for (self.scripts.items) |sc| sc.destroy();
        self.scripts.deinit(gpa);
        self.irq_high.deinit(gpa);
        // After the instances: a plugin's code must outlive its objects.
        for (self.plugins.items) |*p| p.unload();
        self.plugins.deinit(gpa);
        for (self.paths.items) |p| gpa.free(p);
        self.paths.deinit(gpa);
        self.space.deinit();
        gpa.destroy(self);
    }

    /// Point the plugins' clock at a retired-instruction counter, normally
    /// the engine's. The counter must outlive the system.
    pub fn setClock(self: *System, retired: *const u64) void {
        self.clock.src = retired;
    }

    /// Have every device read of the clock first bring it up to the
    /// instruction doing the read (a machine with exact time: QEMU's
    /// icount, where a device sees the time of the access itself).
    pub fn setClockSync(self: *System, sync: device.ClockSync) void {
        self.clock.sync = sync;
    }

    /// Install the interrupt controller the wired-OR forwards to.
    pub fn setIrqSink(self: *System, sink: IrqSink) void {
        self.downstream = sink;
    }

    /// Wired-OR routing: a machine interrupt is high while any source holds
    /// it high. On a rising or falling edge of the OR, forward to the NVIC.
    fn wiredOr(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        const self: *System = @ptrCast(@alignCast(ctx.?));
        const before = self.orLevel(irq);
        if (level) {
            if (!self.hasSource(source, irq))
                self.irq_high.append(self.gpa, .{ .source = source, .irq = irq }) catch {};
        } else {
            var i: usize = 0;
            while (i < self.irq_high.items.len) {
                const e = self.irq_high.items[i];
                if (e.source == source and e.irq == irq) {
                    _ = self.irq_high.swapRemove(i);
                } else i += 1;
            }
        }
        const after = self.orLevel(irq);
        if (after != before or (level and self.repeat_raises)) {
            if (self.downstream.func) |f| f(self.downstream.ctx, source, irq, after);
        }
    }

    fn orLevel(self: *System, irq: u32) bool {
        for (self.irq_high.items) |e| {
            if (e.irq == irq) return true;
        }
        return false;
    }

    fn hasSource(self: *System, source: usize, irq: u32) bool {
        for (self.irq_high.items) |e| {
            if (e.source == source and e.irq == irq) return true;
        }
        return false;
    }

    /// Put every peripheral back in its power-on state.
    pub fn reset(self: *System, kind: device.ResetKind) void {
        for (self.peripherals.items) |p| p.instance.reset(kind);
    }

    /// Every peripheral's state, for a snapshot: one entry per peripheral,
    /// null where the plugin cannot save (it is reset on restore instead).
    /// Each peripheral's pending timer deadline is captured too.
    pub fn saveDevices(self: *System, gpa: Allocator) device.SaveError!DeviceState {
        const n = self.peripherals.items.len;
        const blobs = try gpa.alloc(?[]u8, n);
        var done: usize = 0;
        errdefer {
            for (blobs[0..done]) |b| if (b) |x| gpa.free(x);
            gpa.free(blobs);
        }
        const deadlines = try gpa.alloc(device.Timers, n);
        errdefer gpa.free(deadlines);
        for (self.peripherals.items, 0..) |p, i| {
            blobs[i] = try p.instance.save(gpa);
            done = i + 1;
            deadlines[i] = p.instance.timers;
        }
        // Built-in MMIO models carry state too (a `set` cursor, passthrough
        // bytes), so include them or a fuzzer's restore is nondeterministic.
        const nat = try gpa.alloc([]u8, self.natives.items.len);
        var ndone: usize = 0;
        errdefer {
            for (nat[0..ndone]) |b| gpa.free(b);
            gpa.free(nat);
        }
        for (self.natives.items, 0..) |m, i| {
            nat[i] = try m.save(gpa);
            ndone = i + 1;
        }
        const irqs = try gpa.dupe(IrqHigh, self.irq_high.items);
        return .{ .gpa = gpa, .blobs = blobs, .deadlines = deadlines, .natives = nat, .irq_high = irqs };
    }

    pub fn restoreDevices(self: *System, state: *const DeviceState) device.RestoreError!void {
        for (self.peripherals.items, state.blobs, state.deadlines) |p, b, d| {
            try p.instance.restore(b);
            p.instance.timers = d;
        }
        self.timersReplaced();
        for (self.natives.items, state.natives) |m, b| m.restore(b);
        self.irq_high.clearRetainingCapacity();
        self.irq_high.appendSlice(self.gpa, state.irq_high) catch {};
    }

    /// The peripherals' timers were set from outside (a restore): the
    /// cached soonest deadline is worked out again. Not left at 0 for
    /// `serviceTimers` to do: a run restored inside a boundary's work
    /// (`resume_at` after the timers' service: a cut at an instruction
    /// count or a pc) goes on without that call, and the engine read the 0
    /// as "nothing is due inside this block" -- the block the cut fell in
    /// ran whole, and under exact time a deadline inside it was ticked at
    /// the block's end, not on its instruction (PLAN.md M33 FT-12).
    pub fn timersReplaced(self: *System) void {
        var soonest: u64 = std.math.maxInt(u64);
        for (self.peripherals.items) |p| soonest = @min(soonest, p.instance.timers.due);
        self.next_due = soonest;
    }

    /// Tick every peripheral whose timer deadline has arrived (<= now). Called
    /// by the engine before each block.
    pub fn serviceTimers(self: *System, now: u64) void {
        if (now < self.next_due) return;
        for (self.peripherals.items) |p| p.instance.service(now);
        var soonest: u64 = std.math.maxInt(u64);
        for (self.peripherals.items) |p| soonest = @min(soonest, p.instance.timers.due);
        self.next_due = soonest;
    }

    /// A device armed a timer of the machine's: the address space's
    /// deadline hook hears of it (several cores).
    fn armed(ctx: *anyopaque, deadline: u64) void {
        const self: *System = @ptrCast(@alignCast(ctx));
        self.space.deadlineArmed(deadline, null);
    }

    fn wake(ctx: *anyopaque, deadline: u64) void {
        const self: *System = @ptrCast(@alignCast(ctx));
        if (deadline < self.next_due) self.next_due = deadline;
    }

    /// The soonest deadline of the machine's own timers, the host polls
    /// left out (`Instance.nextMachineDeadline`): what QEMU's icount limit
    /// would see.
    pub fn nextMachineDeadline(self: *System) ?u64 {
        var soonest: ?u64 = null;
        for (self.peripherals.items) |p| {
            if (p.instance.nextMachineDeadline()) |d| {
                if (soonest == null or d < soonest.?) soonest = d;
            }
        }
        return soonest;
    }

    /// The soonest pending timer deadline across all peripherals, or null.
    pub fn nextDeadline(self: *System) ?u64 {
        var soonest: ?u64 = null;
        for (self.peripherals.items) |p| {
            if (p.instance.nextDeadline()) |d| {
                if (soonest == null or d < soonest.?) soonest = d;
            }
        }
        return soonest;
    }

    /// During WFI: tick the peripheral with the soonest deadline (jumping the
    /// clock to it), so a sleeping CPU still wakes on a plugin timer. Returns
    /// true if anything was ticked.
    pub fn wakeSoonestTimer(self: *System) bool {
        var soonest: ?*Instance = null;
        var when: u64 = 0;
        for (self.peripherals.items) |p| {
            const d = p.instance.nextDeadline() orelse continue;
            if (soonest == null or d < when) {
                soonest = p.instance;
                when = d;
            }
        }
        const inst = soonest orelse return false;
        inst.service(when);
        return true;
    }

    /// The engine's health check for this system: a script error stops the
    /// run.
    pub fn health(self: *System) engine_mod.Health {
        return .{ .ctx = self, .func = healthCheck, .failed = &self.failure.len };
    }

    fn healthCheck(ctx: *anyopaque) ?[]const u8 {
        const self: *System = @ptrCast(@alignCast(ctx));
        return self.failure.message();
    }

    /// The engine's timer source for this system.
    pub fn timerSource(self: *System) engine_mod.TimerSource {
        return .{ .ctx = self, .service = timerService, .nextDeadline = timerNext, .dueBy = timerDueBy, .due = &self.next_due };
    }

    fn timerService(ctx: *anyopaque, now: u64) void {
        serviceTimers(@ptrCast(@alignCast(ctx)), now);
    }
    fn timerNext(ctx: *anyopaque) ?u64 {
        return nextDeadline(@ptrCast(@alignCast(ctx)));
    }
    fn timerDueBy(ctx: *anyopaque) u64 {
        const self: *System = @ptrCast(@alignCast(ctx));
        return self.next_due;
    }

    /// Does any plugin want to see block starts? (Decided once the plugins
    /// are loaded, so the engine calls nothing per block otherwise.)
    pub fn hasBlockHooks(self: *System) bool {
        for (self.plugins.items) |p| {
            const h = p.hooks() orelse continue;
            if (h.on_block != null) return true;
        }
        return false;
    }

    /// Plugins' block hooks, for the engine to call.
    pub fn onBlock(self: *System, pc: u64) void {
        for (self.plugins.items) |p| {
            const h = p.hooks() orelse continue;
            if (h.on_block) |f| f(h.ctx, pc);
        }
    }

    fn loadPlugin(self: *System, path: []const u8, diag: *Diagnostic) Error!*Plugin {
        diag.set(path);
        // Make room first, so nothing can fail between dlopen and keeping
        // the handle -- a failure there would leak the loaded object.
        try self.paths.ensureUnusedCapacity(self.gpa, 1);
        try self.plugins.ensureUnusedCapacity(self.gpa, 1);
        const z = try self.gpa.dupeZ(u8, path);
        errdefer self.gpa.free(z);
        const p = Plugin.load(z, &diag.plugin) catch return Error.PluginLoadFailed;
        self.paths.appendAssumeCapacity(z);
        self.plugins.appendAssumeCapacity(p);
        return &self.plugins.items[self.plugins.items.len - 1];
    }

    fn loadScript(self: *System, path: []const u8, opts: Options, diag: *Diagnostic) Error!*Script {
        diag.set(path);
        const io = opts.io orelse {
            diag.lua.set("Lua plugins need file access (no io given)", .{});
            return Error.PluginLoadFailed;
        };
        try self.scripts.ensureUnusedCapacity(self.gpa, 1);
        const sc = Script.load(self.gpa, io, path, opts.log_out, opts.lua_limits, &diag.lua) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ReadFailed => return Error.PluginNotFound,
            error.ScriptFailed => return Error.PluginLoadFailed,
        };
        self.scripts.appendAssumeCapacity(sc);
        return sc;
    }

    const Provider = union(enum) { native: Plugin, script: *Script };

    /// A plugin by name among those loaded, else by path, else by searching:
    /// a native shared object or a Lua script.
    fn resolve(self: *System, ref: []const u8, opts: Options, diag: *Diagnostic) Error!Provider {
        // A script file beside the machine file is that file, even when a
        // script of the same file name was loaded from elsewhere first: a
        // local copy of a library script (nrf.lua edited in the rehost
        // directory) is not the library's (PLAN.md M31 RE-3).
        if (std.mem.endsWith(u8, ref, ".lua") and !std.fs.path.isAbsolute(ref)) {
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            const local = std.fmt.bufPrint(&buf, "{s}/{s}", .{ opts.machine_dir, ref }) catch return Error.PluginNotFound;
            for (self.scripts.items) |sc| {
                if (std.mem.eql(u8, sc.path, local)) return .{ .script = sc };
            }
            if (self.loadScript(local, opts, diag)) |sc| return .{ .script = sc } else |e| if (e != Error.PluginNotFound) return e;
        }
        for (self.scripts.items) |sc| {
            if (std.mem.eql(u8, sc.name, ref) or std.mem.eql(u8, std.fs.path.basename(sc.path), ref)) return .{ .script = sc };
        }
        if (std.mem.endsWith(u8, ref, ".lua")) {
            // Relative to the machine file, then in each search directory.
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            const first = if (std.fs.path.isAbsolute(ref)) ref else std.fmt.bufPrint(&buf, "{s}/{s}", .{ opts.machine_dir, ref }) catch return Error.PluginNotFound;
            // The same file named again by a path: one script, as a bare
            // name is (its instances share the script's globals, which is
            // how the library's SPI sees its GPIO's chip select).
            for (self.scripts.items) |sc| {
                if (std.mem.eql(u8, sc.path, first)) return .{ .script = sc };
            }
            if (self.loadScript(first, opts, diag)) |sc| return .{ .script = sc } else |e| if (e != Error.PluginNotFound) return e;
            if (!std.fs.path.isAbsolute(ref)) for (opts.search_dirs) |dir| {
                const cand = std.fmt.bufPrint(&buf, "{s}/{s}", .{ dir, ref }) catch continue;
                if (self.loadScript(cand, opts, diag)) |sc| return .{ .script = sc } else |e| if (e != Error.PluginNotFound) return e;
            };
            diag.set(ref);
            return Error.PluginNotFound;
        }
        if (self.resolvePlugin(ref, opts, diag)) |p| return .{ .native = p } else |e| {
            if (e != Error.PluginNotFound) return e;
        }
        // A bare name: `<name>.lua` in the search directories.
        if (std.mem.indexOfScalar(u8, ref, '/') == null) {
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            for (opts.search_dirs) |dir| {
                const cand = std.fmt.bufPrint(&buf, "{s}/{s}.lua", .{ dir, ref }) catch continue;
                if (self.loadScript(cand, opts, diag)) |sc| return .{ .script = sc } else |e| if (e != Error.PluginNotFound) return e;
            }
        }
        diag.set(ref);
        return Error.PluginNotFound;
    }

    /// A native plugin by name among those loaded, else by path, else by
    /// searching.
    fn resolvePlugin(self: *System, ref: []const u8, opts: Options, diag: *Diagnostic) Error!Plugin {
        for (self.plugins.items) |p| {
            if (std.mem.eql(u8, p.name(), ref)) return p;
        }

        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const is_path = std.mem.indexOfScalar(u8, ref, '/') != null or std.mem.endsWith(u8, ref, ".so");
        if (is_path) {
            const full = if (std.fs.path.isAbsolute(ref))
                ref
            else
                std.fmt.bufPrint(&buf, "{s}/{s}", .{ opts.machine_dir, ref }) catch return Error.PluginNotFound;
            return (try self.loadPlugin(full, diag)).*;
        }

        for (opts.search_dirs) |dir| {
            for ([_][]const u8{ "liblb_", "lib" }) |prefix| {
                const candidate = std.fmt.bufPrint(&buf, "{s}/{s}{s}.so", .{ dir, prefix, ref }) catch continue;
                // Try it rather than stat it first: dlopen reports why a file
                // that exists will not load, which a stat would hide.
                if (self.loadPlugin(candidate, diag)) |p| {
                    if (std.mem.eql(u8, p.name(), ref)) return p.*;
                } else |e| switch (e) {
                    error.PluginLoadFailed => if (diag.plugin.plugin_abi != 0 and
                        (diag.plugin.plugin_abi < plugin_mod.ABI_MIN_COMPAT or
                            diag.plugin.plugin_abi > plugin_mod.ABI_VERSION)) return e,
                    else => return e,
                }
            }
        }
        diag.set(ref);
        return Error.PluginNotFound;
    }
};

/// Saved peripheral state, from `System.saveDevices`.
pub const DeviceState = struct {
    gpa: Allocator,
    blobs: []?[]u8,
    deadlines: []device.Timers,
    natives: [][]u8,
    irq_high: []IrqHigh,

    pub fn deinit(self: *DeviceState) void {
        for (self.blobs) |b| if (b) |x| self.gpa.free(x);
        self.gpa.free(self.blobs);
        self.gpa.free(self.deadlines);
        for (self.natives) |b| self.gpa.free(b);
        self.gpa.free(self.natives);
        self.gpa.free(self.irq_high);
        self.* = undefined;
    }
};

fn mapError(e: AddressSpace.MapError) Error {
    return switch (e) {
        error.Overlap, error.BadRange, error.RegionTooLarge => Error.BadMemoryMap,
        error.OutOfMemory => error.OutOfMemory,
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const build_options = @import("build_options");

test "a system assembles memory and plugin peripherals from a machine file" {
    const uart_path: []const u8 = build_options.uart_plugin;
    if (uart_path.len == 0) return error.SkipZigTest;

    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{
        \\  "arch": "armv7m",
        \\  "memory": [
        \\    { "name": "flash", "kind": "rom", "base": "0x0", "size": "64K" },
        \\    { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "16K" }
        \\  ],
        \\  "peripherals": [
        \\    { "name": "uart0", "plugin": "uart", "model": "pl011", "base": "0x4000c000", "size": "0x1000" }
        \\  ]
        \\}
    , &mdiag);
    defer desc.deinit();

    var out_buf: [32]u8 = undefined;
    var out = std.Io.Writer.fixed(&out_buf);
    var diag = Diagnostic{};
    // The plugin is found by searching its directory for `liblb_uart.so`,
    // the way the CLI finds it next to the ladybug binary.
    const sys = try System.create(testing.allocator, &desc, .{
        .search_dirs = &.{std.fs.path.dirname(uart_path).?},
        .console = &out,
    }, &diag);
    defer sys.destroy();

    try sys.space.store(0x4000_c000, 4, .little, 'o');
    try sys.space.store(0x4000_c000, 4, .little, 'k');
    try testing.expectEqualStrings("ok", out.buffered());
    try sys.space.store(0x2000_0000, 4, .little, 1);
    try testing.expectEqual(1, try sys.space.load(0x2000_0000, 4, .little));
}

test "a peripheral naming a missing plugin or model is reported" {
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "x", "plugin": "nonesuch", "model": "m", "base": 0, "size": 4 } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = Diagnostic{};
    try testing.expectError(Error.PluginNotFound, System.create(testing.allocator, &desc, .{}, &diag));
    try testing.expectEqualStrings("nonesuch", diag.subjectText());

    const uart_path: []const u8 = build_options.uart_plugin;
    if (uart_path.len == 0) return error.SkipZigTest;
    var desc2 = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "x", "plugin": "uart", "model": "nope", "base": 0, "size": 4 } ] }
    , &mdiag);
    defer desc2.deinit();
    try testing.expectError(Error.ModelNotFound, System.create(testing.allocator, &desc2, .{
        .plugin_paths = &.{uart_path},
    }, &diag));
}

test "device state saves and restores through the system" {
    const uart_path: []const u8 = build_options.uart_plugin;
    if (uart_path.len == 0) return error.SkipZigTest;
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "u", "plugin": "uart", "model": "pl011", "base": "0x4000c000", "size": "0x1000" } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = Diagnostic{};
    const sys = try System.create(testing.allocator, &desc, .{ .plugin_paths = &.{uart_path} }, &diag);
    defer sys.destroy();

    try sys.space.store(0x4000_c024, 4, .little, 0x55); // IBRD
    var saved = try sys.saveDevices(testing.allocator);
    defer saved.deinit();
    try sys.space.store(0x4000_c024, 4, .little, 0x66);
    try sys.restoreDevices(&saved);
    try testing.expectEqual(0x55, try sys.space.load(0x4000_c024, 4, .little));
}

test "a timer plugin schedules, ticks, raises its IRQ, and snapshots its deadline" {
    const timer_path: []const u8 = build_options.timer_plugin;
    if (timer_path.len == 0) return error.SkipZigTest;
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [ { "name": "sram", "kind": "ram", "base": 0, "size": "4K" } ],
        \\  "peripherals": [ { "name": "t0", "plugin": "timer", "model": "systimer", "base": "0x40000000", "size": "0x1000", "irq": 7 } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = Diagnostic{};
    const sys = try System.create(testing.allocator, &desc, .{ .plugin_paths = &.{timer_path} }, &diag);
    defer sys.destroy();

    // A clock the plugin reads through icount().
    var clock: u64 = 0;
    sys.setClock(&clock);
    // Catch the IRQ line the timer raises.
    const Seen = struct {
        var line: u32 = 999;
        var level: bool = false;
        fn f(ctx: ?*anyopaque, source: usize, irq: u32, lvl: bool) void {
            _ = ctx;
            _ = source;
            line = irq;
            level = lvl;
        }
    };
    sys.setIrqSink(.{ .func = Seen.f });

    // Program period 100 and start.
    try sys.space.store(0x4000_0004, 4, .little, 100);
    try sys.space.store(0x4000_0000, 4, .little, 1);
    // It scheduled a tick at now(0)+100.
    try testing.expectEqual(100, sys.nextDeadline().?);

    // Nothing is due before 100.
    clock = 50;
    sys.serviceTimers(clock);
    try testing.expectEqual(100, sys.nextDeadline().?);
    // At 100 it ticks: raises IRQ 7 (line 0 mapped by "irq": 7) and reschedules.
    clock = 100;
    sys.serviceTimers(clock);
    try testing.expectEqual(7, Seen.line);
    try testing.expect(Seen.level);
    try testing.expectEqual(200, sys.nextDeadline().?);

    // The deadline is part of the snapshot.
    var saved = try sys.saveDevices(testing.allocator);
    defer saved.deinit();
    sys.peripherals.items[0].instance.timers = .{};
    try sys.restoreDevices(&saved);
    try testing.expectEqual(200, sys.nextDeadline().?);
    // And is what the engine reads as the soonest at once, without a
    // `serviceTimers` in between (a run restored past a boundary's
    // service makes none before its first block: PLAN.md M33 FT-12).
    try testing.expectEqual(200, sys.next_due);
    try testing.expectEqual(200, sys.timerSource().dueNow());

    // wakeSoonest ticks the soonest pending timer regardless of `now` (the
    // WFI path); the plugin reschedules relative to the current clock.
    clock = 200;
    _ = sys.wakeSoonestTimer();
    try testing.expectEqual(300, sys.nextDeadline().?);
    // Two ticks have fired (one via serviceTimers, one via wakeSoonest);
    // reading COUNT clears the IRQ line.
    try testing.expectEqual(2, try sys.space.load(0x4000_0008, 4, .little));
    try testing.expect(!Seen.level);
}

test "a builtin MMIO model needs no plugin" {
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [
        \\    { "name": "status", "plugin": "builtin", "model": "constant",
        \\      "base": "0x40000000", "size": "0x100", "args": { "value": "0xffffffff" } },
        \\    { "name": "adc", "plugin": "builtin", "model": "set",
        \\      "base": "0x40001000", "size": "0x100", "args": { "values": ["0x10", "0x20"] } },
        \\    { "name": "scratch", "plugin": "builtin", "model": "passthrough",
        \\      "base": "0x40002000", "size": "0x100" } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = Diagnostic{};
    const sys = try System.create(testing.allocator, &desc, .{}, &diag);
    defer sys.destroy();

    try testing.expectEqual(0xffff_ffff, try sys.space.load(0x4000_0000, 4, .little));
    try testing.expectEqual(0x10, try sys.space.load(0x4000_1000, 4, .little));
    try testing.expectEqual(0x20, try sys.space.load(0x4000_1000, 4, .little));
    try sys.space.store(0x4000_2004, 4, .little, 0x1234);
    try testing.expectEqual(0x1234, try sys.space.load(0x4000_2004, 4, .little));
}

test "two sources on one IRQ are wired-OR" {
    const sys = try testing.allocator.create(System);
    sys.* = .{ .gpa = testing.allocator, .space = AddressSpace.init(testing.allocator) };
    sys.irq = .{ .ctx = sys, .func = System.wiredOr };
    defer {
        sys.irq_high.deinit(testing.allocator);
        sys.space.deinit();
        testing.allocator.destroy(sys);
    }
    const Down = struct {
        var level: bool = false;
        var edges: u32 = 0;
        fn f(ctx: ?*anyopaque, source: usize, irq: u32, lvl: bool) void {
            _ = ctx;
            _ = source;
            _ = irq;
            level = lvl;
            edges += 1;
        }
    };
    Down.edges = 0;
    sys.setIrqSink(.{ .func = Down.f });

    const a: usize = 0xAAAA;
    const b: usize = 0xBBBB;
    // A raises IRQ 5: one rising edge.
    System.wiredOr(sys, a, 5, true);
    try testing.expect(Down.level);
    try testing.expectEqual(1, Down.edges);
    // B raises the same IRQ: no edge, still high.
    System.wiredOr(sys, b, 5, true);
    try testing.expectEqual(1, Down.edges);
    // A lowers: B still holds it, no edge.
    System.wiredOr(sys, a, 5, false);
    try testing.expect(Down.level);
    try testing.expectEqual(1, Down.edges);
    // B lowers: now a falling edge.
    System.wiredOr(sys, b, 5, false);
    try testing.expect(!Down.level);
    try testing.expectEqual(2, Down.edges);
}

test "a flash controller programs and erases ROM through rom_write and mem_fill" {
    const path: []const u8 = build_options.abi4_plugin;
    if (path.len == 0) return error.SkipZigTest;
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m",
        \\  "memory": [ { "name": "flash", "kind": "rom", "base": 0, "size": "8K", "writes": "nvmc" },
        \\              { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K", "fill": "0xa5" } ],
        \\  "peripherals": [ { "name": "nvmc", "plugin": "abi4", "model": "flashctl", "base": "0x4001e000", "size": "0x100" } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = Diagnostic{};
    const sys = try System.create(testing.allocator, &desc, .{ .plugin_paths = &.{path} }, &diag);
    defer sys.destroy();

    // "fill": RAM starts at the requested byte; ROM defaults to erased 0xff.
    try testing.expectEqual(0xa5a5a5a5, try sys.space.load(0x2000_0000, 4, .little));
    try testing.expectEqual(0xffffffff, try sys.space.load(0x400, 4, .little));
    // Write-disabled: a store to flash is a bus error, and changes nothing.
    try testing.expectError(error.BusError, sys.space.store(0x400, 4, .little, 0x12345678));
    try testing.expectEqual(0xffffffff, try sys.space.load(0x400, 4, .little));
    // Write-enabled: the controller programs it (NOR: 1 -> 0 only).
    try sys.space.store(0x4001_e000, 4, .little, 1);
    try sys.space.store(0x400, 4, .little, 0x12345678);
    try testing.expectEqual(0x12345678, try sys.space.load(0x400, 4, .little));
    try sys.space.store(0x400, 4, .little, 0xffff0000);
    try testing.expectEqual(0x12340000, try sys.space.load(0x400, 4, .little));
    // Erase the page through the controller.
    try sys.space.store(0x4001_e000, 4, .little, 2);
    try sys.space.store(0x4001_e004, 4, .little, 0x410);
    try testing.expectEqual(0xffffffff, try sys.space.load(0x400, 4, .little));
}

test "a rom region naming a missing flash controller is refused" {
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [ { "name": "flash", "kind": "rom", "base": 0, "size": "4K", "writes": "nope" } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = Diagnostic{};
    try testing.expectError(Error.FlashControllerNotFound, System.create(testing.allocator, &desc, .{}, &diag));
    // "writes" on RAM, and a fill over 0xff, are schema errors.
    try testing.expectError(machine_file.Error.BadValue, machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [ { "name": "r", "kind": "ram", "base": 0, "size": "4K", "writes": "x" } ] }
    , &mdiag));
    try testing.expectError(machine_file.Error.BadValue, machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [ { "name": "r", "kind": "ram", "base": 0, "size": "4K", "fill": 256 } ] }
    , &mdiag));
}
