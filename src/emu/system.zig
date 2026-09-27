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
const machine_file = @import("machine_file.zig");
const engine_mod = @import("engine.zig");
const plugin_mod = @import("plugin.zig");
const native_mmio = @import("native_mmio.zig");
const Plugin = plugin_mod.Plugin;
const Instance = plugin_mod.Instance;
const IrqSink = plugin_mod.IrqSink;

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
};

pub const Error = error{
    /// A built-in MMIO model (`"plugin": "builtin"`) was misconfigured.
    BadBuiltin,
    /// A plugin could not be loaded; see the diagnostic.
    PluginLoadFailed,
    /// A peripheral names a plugin that was not loaded and could not be found.
    PluginNotFound,
    /// The plugin has no peripheral model by that name.
    ModelNotFound,
    /// A region or peripheral overlaps another, or has a bad range.
    BadMemoryMap,
} || Instance.CreateError || Allocator.Error;

pub const Diagnostic = struct {
    /// What was being set up when it failed: a path, a plugin or a
    /// peripheral name.
    subject: [256]u8 = undefined,
    subject_len: usize = 0,
    plugin: plugin_mod.Diagnostic = .{},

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

/// The machine's clock, as plugins see it through `icount`. Points at the
/// engine's retired-instruction count once there is an engine; reads 0
/// before.
pub const IrqHigh = struct { source: usize, irq: u32 };

pub const Clock = struct {
    src: ?*const u64 = null,
    zero: u64 = 0,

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
    peripherals: std.ArrayList(Peripheral) = .empty,
    /// Built-in MMIO models (`"plugin": "builtin"`), owned here.
    natives: std.ArrayList(*native_mmio.NativeMmio) = .empty,
    /// The sink peripherals drive: wired-OR routing that combines several
    /// sources on one machine interrupt before forwarding downstream.
    irq: IrqSink = .{},
    /// The interrupt controller the wired-OR forwards to (the NVIC).
    downstream: IrqSink = .{},
    /// (source, irq) pairs currently driven high, for the wired-OR.
    irq_high: std.ArrayList(IrqHigh) = .empty,
    clock: Clock = .{},
    /// Owned copies of plugin paths, since `Plugin.path` borrows.
    paths: std.ArrayList([:0]u8) = .empty,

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
        self.space.log_out = opts.log_out;

        for (desc.memory) |r| {
            diag.set(r.name);
            const mapped = switch (r.kind) {
                .ram => self.space.addRam(r.name, r.base, r.size),
                .rom => self.space.addRom(r.name, r.base, r.size),
                .alias => self.space.addAlias(r.name, r.base, r.size, r.target),
            };
            mapped catch |e| return mapError(e);
        }

        // The Cortex-M bit-band windows, mapped over any target region they
        // alias. Skipped if the machine already put something there.
        if (desc.bitband and std.mem.eql(u8, desc.arch, "armv7m")) {
            self.space.addBitband("sram-bitband", 0x2200_0000, 0x0200_0000, 0x2000_0000) catch {};
            self.space.addBitband("periph-bitband", 0x4200_0000, 0x0200_0000, 0x4000_0000) catch {};
        }

        for (opts.plugin_paths) |p| _ = try self.loadPlugin(p, diag);

        for (desc.peripherals) |p| {
            diag.set(p.name);
            if (std.mem.eql(u8, p.plugin, "builtin")) {
                const nat = native_mmio.NativeMmio.create(gpa, p.model, p.args_json) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return Error.BadBuiltin,
                };
                self.natives.append(gpa, nat) catch {
                    nat.destroy();
                    return error.OutOfMemory;
                };
                self.space.addMmio(p.name, p.base, p.size, nat.device()) catch |e| return mapError(e);
                continue;
            }
            const plug = try self.resolvePlugin(p.plugin, opts, diag);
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
            try self.peripherals.ensureUnusedCapacity(gpa, 1);
            const inst = try Instance.create(gpa, model, .{
                .console = opts.console,
                .log_out = opts.log_out,
                .irq = &self.irq,
                .input = &self.space.input,
                .console_in = &self.space.console_in,
                .irq_lines = p.irqs,
                .space = &self.space,
                .clock = &self.clock.src,
                .instance_name = p.name,
            }, p.args_json);
            errdefer inst.destroy(gpa);
            diag.set(p.name);
            self.space.addMmio(p.name, p.base, p.size, inst.device()) catch |e| return mapError(e);
            self.peripherals.appendAssumeCapacity(.{ .name = p.name, .base = p.base, .instance = inst });
        }
        diag.subject_len = 0;
        return self;
    }

    pub fn destroy(self: *System) void {
        const gpa = self.gpa;
        for (self.peripherals.items) |p| p.instance.destroy(gpa);
        self.peripherals.deinit(gpa);
        for (self.natives.items) |n| n.destroy();
        self.natives.deinit(gpa);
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
        if (after != before) {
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
    pub fn reset(self: *System) void {
        for (self.peripherals.items) |p| p.instance.reset();
    }

    /// Every peripheral's state, for a snapshot: one entry per peripheral,
    /// null where the plugin cannot save (it is reset on restore instead).
    /// Each peripheral's pending timer deadline is captured too.
    pub fn saveDevices(self: *System, gpa: Allocator) Allocator.Error!DeviceState {
        const n = self.peripherals.items.len;
        const blobs = try gpa.alloc(?[]u8, n);
        var done: usize = 0;
        errdefer {
            for (blobs[0..done]) |b| if (b) |x| gpa.free(x);
            gpa.free(blobs);
        }
        const deadlines = try gpa.alloc(?u64, n);
        errdefer gpa.free(deadlines);
        for (self.peripherals.items, 0..) |p, i| {
            blobs[i] = try p.instance.save(gpa);
            done = i + 1;
            deadlines[i] = p.instance.deadline;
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

    pub fn restoreDevices(self: *System, state: *const DeviceState) Instance.RestoreError!void {
        for (self.peripherals.items, state.blobs, state.deadlines) |p, b, d| {
            try p.instance.restore(b);
            p.instance.deadline = d;
        }
        for (self.natives.items, state.natives) |m, b| m.restore(b);
        self.irq_high.clearRetainingCapacity();
        self.irq_high.appendSlice(self.gpa, state.irq_high) catch {};
    }

    /// Tick every peripheral whose timer deadline has arrived (<= now). Called
    /// by the engine before each block.
    pub fn serviceTimers(self: *System, now: u64) void {
        for (self.peripherals.items) |p| {
            if (p.instance.deadline) |d| {
                if (d <= now) p.instance.tick(now);
            }
        }
    }

    /// The soonest pending timer deadline across all peripherals, or null.
    pub fn nextDeadline(self: *System) ?u64 {
        var soonest: ?u64 = null;
        for (self.peripherals.items) |p| {
            if (p.instance.deadline) |d| {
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
        for (self.peripherals.items) |p| {
            const d = p.instance.deadline orelse continue;
            if (soonest == null or d < soonest.?.deadline.?) soonest = p.instance;
        }
        const inst = soonest orelse return false;
        inst.tick(inst.deadline.?);
        return true;
    }

    /// The engine's timer source for this system.
    pub fn timerSource(self: *System) engine_mod.TimerSource {
        return .{ .ctx = self, .service = timerService, .nextDeadline = timerNext };
    }

    fn timerService(ctx: *anyopaque, now: u64) void {
        serviceTimers(@ptrCast(@alignCast(ctx)), now);
    }
    fn timerNext(ctx: *anyopaque) ?u64 {
        return nextDeadline(@ptrCast(@alignCast(ctx)));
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

    /// A plugin by name among those loaded, else by path, else by searching.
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
                        diag.plugin.plugin_abi != plugin_mod.ABI_VERSION) return e,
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
    deadlines: []?u64,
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
    sys.peripherals.items[0].instance.deadline = null;
    try sys.restoreDevices(&saved);
    try testing.expectEqual(200, sys.nextDeadline().?);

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
