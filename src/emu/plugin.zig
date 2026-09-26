//! Peripheral plugins: shared objects with a C ABI, loaded with `dlopen`.
//!
//! The contract is `include/ladybug_plugin.h`. The structs below are its
//! hand-written mirror, for the same reason `kvm/abi.zig` is: the build does
//! not need the header to compile ladybug. `plugin_abi_verify.zig`
//! `@cImport`s the header and checks every size and offset here against it,
//! so the two cannot drift apart quietly.
//!
//! This is the one place ladybug uses libc, and it uses it only for `dl*`.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("space.zig");
const Device = space_mod.Device;
const InputStream = space_mod.InputStream;
const AddressSpace = space_mod.AddressSpace;

pub const ABI_VERSION: u32 = 3;
/// The oldest plugin ABI this host still accepts. Every version from here to
/// `ABI_VERSION` only appended fields to the end of the structs, so an older
/// plugin loads: the host reads just its `struct_size` bytes and treats the
/// fields it does not have as absent (a NULL callback). A future
/// incompatible change bumps both this and `ABI_VERSION`.
pub const ABI_MIN_COMPAT: u32 = 1;
pub const INIT_SYMBOL = "ladybug_plugin_init";

pub const HostApi = extern struct {
    abi_version: u32,
    struct_size: u32,
    host: ?*anyopaque,
    irq_set: *const fn (host: ?*anyopaque, line: u32, level: c_int) callconv(.c) void,
    console_write: *const fn (host: ?*anyopaque, data: [*]const u8, len: usize) callconv(.c) void,
    log: *const fn (host: ?*anyopaque, message: [*:0]const u8) callconv(.c) void,
    fuzz_input: *const fn (host: ?*anyopaque, size: u32, out: *u64) callconv(.c) c_int,
    mem_read: *const fn (host: ?*anyopaque, addr: u64, buf: ?*anyopaque, len: usize) callconv(.c) c_int,
    mem_write: *const fn (host: ?*anyopaque, addr: u64, buf: ?*const anyopaque, len: usize) callconv(.c) c_int,
    icount: *const fn (host: ?*anyopaque) callconv(.c) u64,
    schedule: *const fn (host: ?*anyopaque, deadline: u64) callconv(.c) void,
    /// One byte of console receive data (from --console-in) into *out.
    /// Returns 0 on success, nonzero when none is available -- which, unlike
    /// fuzz_input, does not end the run. For a UART whose rx is "console".
    console_read: *const fn (host: ?*anyopaque, out: *u8) callconv(.c) c_int,
};

/// Pointers a plugin supplies are optional here, even where the header
/// says they must be set, so the loader can check rather than crash.
pub const Peripheral = extern struct {
    struct_size: u32,
    name: ?[*:0]const u8,
    create: ?*const fn (host: *const HostApi, args_json: [*:0]const u8) callconv(.c) ?*anyopaque,
    destroy: ?*const fn (dev: ?*anyopaque) callconv(.c) void,
    reset: ?*const fn (dev: ?*anyopaque) callconv(.c) void,
    read: ?*const fn (dev: ?*anyopaque, offset: u64, size: u32) callconv(.c) u64,
    write: ?*const fn (dev: ?*anyopaque, offset: u64, size: u32, value: u64) callconv(.c) void,
    save: ?*const fn (dev: ?*anyopaque, buf: ?*anyopaque, cap: usize) callconv(.c) usize,
    restore: ?*const fn (dev: ?*anyopaque, buf: ?*const anyopaque, len: usize) callconv(.c) c_int,
    tick: ?*const fn (dev: ?*anyopaque, now: u64) callconv(.c) void,

    /// The smallest a plugin's `lb_peripheral` may be: through `write`, the
    /// last field every ABI version has. `save`/`restore`/`tick` were
    /// appended later and are read only when the plugin's `struct_size`
    /// covers them.
    pub const MIN_SIZE = @offsetOf(Peripheral, "save");

    fn has(self: *const Peripheral, comptime field: []const u8) bool {
        return self.struct_size >= @offsetOf(Peripheral, field) + @sizeOf(@FieldType(Peripheral, field));
    }
};

pub const Hooks = extern struct {
    struct_size: u32,
    ctx: ?*anyopaque,
    on_block: ?*const fn (ctx: ?*anyopaque, pc: u64) callconv(.c) void,
};

pub const Desc = extern struct {
    abi_version: u32,
    struct_size: u32,
    name: ?[*:0]const u8,
    num_peripherals: u32,
    /// Strided by the first element's `struct_size`, not by
    /// `@sizeOf(Peripheral)`: see `Plugin.peripheral`.
    peripherals: ?[*]const u8,
    hooks: ?*const Hooks,
};

pub const InitFn = *const fn () callconv(.c) ?*const Desc;

pub const LoadError = error{
    /// `dlopen` failed: no such file, not an ELF, a missing dependency.
    OpenFailed,
    /// The object does not export `ladybug_plugin_init`.
    NoInitSymbol,
    /// `ladybug_plugin_init` returned NULL.
    InitFailed,
    /// Built against a different `LB_PLUGIN_ABI_VERSION`.
    AbiMismatch,
    /// A struct smaller than this ABI version's, or a peripheral with no
    /// read or write callback.
    Malformed,
};

/// Context for a load failure, for the message the user sees.
pub const Diagnostic = struct {
    /// `dlerror()` text, or the plugin's reported ABI version.
    buf: [256]u8 = undefined,
    len: usize = 0,
    plugin_abi: u32 = 0,

    pub fn text(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    fn set(self: *Diagnostic, s: []const u8) void {
        self.len = @min(s.len, self.buf.len);
        @memcpy(self.buf[0..self.len], s[0..self.len]);
    }
};

/// A loaded shared object and the description it returned.
pub const Plugin = struct {
    handle: *anyopaque,
    desc: *const Desc,
    path: []const u8,

    /// Load `path` and check it speaks this ABI.
    pub fn load(path: [:0]const u8, diag: *Diagnostic) LoadError!Plugin {
        // NOW: resolve every symbol up front, so a plugin missing one fails
        // here with a message rather than mid-run with a crash.
        const handle = std.c.dlopen(path.ptr, .{ .NOW = true }) orelse {
            if (std.c.dlerror()) |e| diag.set(std.mem.span(e));
            return LoadError.OpenFailed;
        };
        errdefer _ = std.c.dlclose(handle);

        const sym = std.c.dlsym(handle, INIT_SYMBOL) orelse return LoadError.NoInitSymbol;
        const init_fn: InitFn = @ptrCast(@alignCast(sym));
        const desc = init_fn() orelse return LoadError.InitFailed;

        diag.plugin_abi = desc.abi_version;
        if (desc.abi_version < ABI_MIN_COMPAT or desc.abi_version > ABI_VERSION) return LoadError.AbiMismatch;
        if (desc.struct_size < @sizeOf(Desc)) return LoadError.Malformed;
        if (desc.name == null) return LoadError.Malformed;
        const self = Plugin{ .handle = handle, .desc = desc, .path = path };
        if (desc.num_peripherals > 0) {
            if (desc.peripherals == null) return LoadError.Malformed;
            // The stride is the first element's size; every element must
            // agree, and must be big enough to hold what ladybug reads.
            const step = self.stride();
            if (step < Peripheral.MIN_SIZE or step % @alignOf(Peripheral) != 0) return LoadError.Malformed;
            for (0..desc.num_peripherals) |i| {
                const p = self.peripheral(i);
                if (p.struct_size != step) return LoadError.Malformed;
                if (p.name == null or p.read == null or p.write == null or p.create == null) return LoadError.Malformed;
            }
        }
        return self;
    }

    pub fn unload(self: *Plugin) void {
        _ = std.c.dlclose(self.handle);
        self.* = undefined;
    }

    pub fn name(self: Plugin) []const u8 {
        return std.mem.span(self.desc.name.?);
    }

    fn stride(self: Plugin) usize {
        const first: *align(1) const u32 = @ptrCast(self.desc.peripherals.?);
        return first.*;
    }

    /// Peripheral `i`, found by the plugin's own stride. A plugin built
    /// against a later minor revision has a longer struct; indexing by
    /// ladybug's `@sizeOf` would land in the middle of its second element.
    pub fn peripheral(self: Plugin, i: usize) *const Peripheral {
        return @ptrCast(@alignCast(self.desc.peripherals.? + i * self.stride()));
    }

    pub fn peripheralCount(self: Plugin) usize {
        return self.desc.num_peripherals;
    }

    pub fn findPeripheral(self: Plugin, model: []const u8) ?*const Peripheral {
        for (0..self.peripheralCount()) |i| {
            const p = self.peripheral(i);
            if (std.mem.eql(u8, std.mem.span(p.name.?), model)) return p;
        }
        return null;
    }

    pub fn hooks(self: Plugin) ?*const Hooks {
        const h = self.desc.hooks orelse return null;
        if (h.struct_size < @sizeOf(Hooks)) return null;
        return h;
    }
};

/// Where a peripheral's interrupt lines go. Set by whoever owns the
/// interrupt controller -- for Cortex-M, the NVIC.
pub const IrqSink = struct {
    ctx: ?*anyopaque = null,
    /// `source` identifies the driving device, so several devices sharing one
    /// machine interrupt are wired-OR rather than overwriting each other.
    func: ?*const fn (ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void = null,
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
    /// Console receive stream (`--console-in`), for a UART whose rx is
    /// "console". Non-terminating: EOF is "no data", not the end of the run.
    console_in: ?*InputStream = null,
    /// For log lines, so a user can tell two UARTs apart.
    instance_name: []const u8 = "",
};

/// One live peripheral: the plugin's object plus the host API it was given.
///
/// Heap-allocated by `create` and never moved, because the plugin keeps the
/// `HostApi` pointer for as long as the device lives.
pub const Instance = struct {
    periph: *const Peripheral,
    dev: ?*anyopaque,
    api: HostApi,
    host: Host,
    /// The clock value this device asked to be `tick`ed at, or null. Part of
    /// the device's saved state, so a fuzzer's restore keeps pending timers.
    deadline: ?u64 = null,

    pub const CreateError = error{
        /// The plugin's `create` returned NULL.
        CreateRefused,
    } || Allocator.Error;

    pub fn create(
        gpa: Allocator,
        periph: *const Peripheral,
        host: Host,
        args_json: [:0]const u8,
    ) CreateError!*Instance {
        const self = try gpa.create(Instance);
        errdefer gpa.destroy(self);
        self.* = .{
            .periph = periph,
            .dev = null,
            .host = host,
            .api = .{
                .abi_version = ABI_VERSION,
                .struct_size = @sizeOf(HostApi),
                .host = null,
                .irq_set = irqSet,
                .console_write = consoleWrite,
                .log = logLine,
                .fuzz_input = fuzzInput,
                .mem_read = memRead,
                .mem_write = memWrite,
                .icount = icount,
                .schedule = schedule,
                .console_read = consoleRead,
            },
        };
        self.api.host = self;
        self.dev = periph.create.?(&self.api, args_json.ptr) orelse return CreateError.CreateRefused;
        return self;
    }

    pub fn destroy(self: *Instance, gpa: Allocator) void {
        if (self.periph.destroy) |d| d(self.dev);
        gpa.destroy(self);
    }

    pub fn reset(self: *Instance) void {
        self.deadline = null;
        if (self.periph.reset) |r| r(self.dev);
    }

    /// Deliver the scheduled callback, clearing the pending deadline first so
    /// the plugin can set a new one from inside `tick`.
    pub fn tick(self: *Instance, now: u64) void {
        self.deadline = null;
        if (self.periph.has("tick")) {
            if (self.periph.tick) |f| f(self.dev, now);
        }
    }

    /// The device's state, for a snapshot. Null if the plugin cannot save
    /// it, in which case restoring means resetting. Caller owns the bytes.
    pub fn save(self: *Instance, gpa: Allocator) Allocator.Error!?[]u8 {
        if (!self.periph.has("save")) return null;
        const f = self.periph.save orelse return null;
        const need = f(self.dev, null, 0);
        const buf = try gpa.alloc(u8, need);
        errdefer gpa.free(buf);
        // A device whose state grew between the two calls is a plugin bug;
        // take what fits rather than overrun.
        const got = f(self.dev, buf.ptr, buf.len);
        return buf[0..@min(got, buf.len)];
    }

    pub const RestoreError = error{
        /// The plugin did not recognise its own saved state.
        RestoreRefused,
    };

    /// Put a saved state back; null (nothing saved) means reset.
    pub fn restore(self: *Instance, blob: ?[]const u8) RestoreError!void {
        const b = blob orelse return self.reset();
        const f = (if (self.periph.has("restore")) self.periph.restore else null) orelse return self.reset();
        if (f(self.dev, b.ptr, b.len) != 0) return RestoreError.RestoreRefused;
    }

    /// The address space's view of this device.
    pub fn device(self: *Instance) Device {
        return .{ .ctx = self, .read = devRead, .write = devWrite };
    }

    fn devRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        return self.periph.read.?(self.dev, offset, size);
    }

    fn devWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        self.periph.write.?(self.dev, offset, size, value);
    }

    fn from(host: ?*anyopaque) *Instance {
        return @ptrCast(@alignCast(host.?));
    }

    fn irqSet(host: ?*anyopaque, line: u32, level: c_int) callconv(.c) void {
        const self = from(host);
        // The device's line numbering, mapped to the machine's through the
        // machine file. An unmapped line is not wired to anything.
        if (line >= self.host.irq_lines.len) return;
        const sink = self.host.irq;
        // The device instance is the source token; each line is a distinct
        // source so a device driving two lines to one IRQ is handled too.
        const source = @intFromPtr(self) ^ (@as(usize, line) << 48);
        if (sink.func) |f| f(sink.ctx, source, self.host.irq_lines[line], level != 0);
    }

    fn memRead(host: ?*anyopaque, addr: u64, buf: ?*anyopaque, len: usize) callconv(.c) c_int {
        const self = from(host);
        const space = self.host.space orelse return 1;
        if (len == 0) return 0;
        const dst: [*]u8 = @ptrCast(buf orelse return 1);
        space.readBytes(addr, dst[0..len]) catch return 1;
        return 0;
    }

    fn memWrite(host: ?*anyopaque, addr: u64, buf: ?*const anyopaque, len: usize) callconv(.c) c_int {
        const self = from(host);
        const space = self.host.space orelse return 1;
        if (len == 0) return 0;
        const src: [*]const u8 = @ptrCast(buf orelse return 1);
        space.writeBytes(addr, src[0..len]) catch return 1;
        return 0;
    }

    fn icount(host: ?*anyopaque) callconv(.c) u64 {
        const self = from(host);
        const pp = self.host.clock orelse return 0;
        const p = pp.* orelse return 0;
        return p.*;
    }

    fn schedule(host: ?*anyopaque, deadline: u64) callconv(.c) void {
        const self = from(host);
        self.deadline = if (deadline == 0) null else deadline;
    }

    fn consoleRead(host: ?*anyopaque, out: *u8) callconv(.c) c_int {
        const self = from(host);
        const stream = self.host.console_in orelse return 1;
        out.* = stream.nextByteSoft() orelse return 1;
        return 0;
    }

    fn consoleWrite(host: ?*anyopaque, data: [*]const u8, len: usize) callconv(.c) void {
        const self = from(host);
        const w = self.host.console orelse return;
        w.writeAll(data[0..len]) catch {};
        // Guest output is the thing a user is watching for; do not let it sit
        // in a buffer behind a long-running guest.
        w.flush() catch {};
    }

    fn logLine(host: ?*anyopaque, message: [*:0]const u8) callconv(.c) void {
        const self = from(host);
        const w = self.host.log_out orelse return;
        w.print("[{s}] {s}\n", .{ self.host.instance_name, std.mem.span(message) }) catch {};
        w.flush() catch {};
    }

    fn fuzzInput(host: ?*anyopaque, size: u32, out: *u64) callconv(.c) c_int {
        const self = from(host);
        if (size == 0 or size > 8) return 1;
        out.* = self.host.input.take(@intCast(size)) catch return 1;
        return 0;
    }
};

// ---------------------------------------------------------------------------
// Tests that load the real example plugin. `build.zig` builds it and passes
// its path in; a build without the option skips these, loudly.

const testing = std.testing;
const build_options = @import("build_options");

/// The build hands paths over as plain slices; `dlopen` wants a C string.
fn pathZ(comptime p: []const u8) [:0]const u8 {
    return p ++ "";
}

fn examplePath() ![:0]const u8 {
    const p = pathZ(build_options.uart_plugin);
    if (p.len == 0) {
        std.debug.print("\n    SKIPPED: no example plugin path from the build.\n", .{});
        return error.SkipZigTest;
    }
    return p;
}

test "the example UART plugin loads and describes itself" {
    var diag = Diagnostic{};
    var p = try Plugin.load(try examplePath(), &diag);
    defer p.unload();
    try testing.expectEqualStrings("uart", p.name());
    try testing.expect(p.findPeripheral("pl011") != null);
    try testing.expect(p.findPeripheral("nonesuch") == null);
    try testing.expect(p.hooks() == null);
}

test "a UART write reaches the plugin and comes out on the console" {
    var diag = Diagnostic{};
    var p = try Plugin.load(try examplePath(), &diag);
    defer p.unload();

    var out_buf: [64]u8 = undefined;
    var out = std.Io.Writer.fixed(&out_buf);
    var sink = IrqSink{};
    var input = InputStream{};
    const inst = try Instance.create(testing.allocator, p.findPeripheral("pl011").?, .{
        .console = &out,
        .irq = &sink,
        .input = &input,
    }, "{}");
    defer inst.destroy(testing.allocator);

    var s = space_mod.AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addMmio("uart0", 0x4000_c000, 0x1000, inst.device());

    // Through the address space, as a guest store would arrive.
    for ("hi\n") |c| try s.store(0x4000_c000, 4, .little, c);
    try testing.expectEqualStrings("hi\n", out.buffered());
    // The flag register says transmit is empty and there is nothing to read.
    try testing.expectEqual(0x90, try s.load(0x4000_c018, 4, .little));
}

test "a UART told to receive from the fuzzer reads the input stream" {
    var diag = Diagnostic{};
    var p = try Plugin.load(try examplePath(), &diag);
    defer p.unload();

    var sink = IrqSink{};
    var input = InputStream{};
    input.reset("AB");
    const inst = try Instance.create(testing.allocator, p.findPeripheral("pl011").?, .{
        .irq = &sink,
        .input = &input,
    }, "{\"rx\": \"fuzz\"}");
    defer inst.destroy(testing.allocator);

    const dev = inst.device();
    try testing.expectEqual('A', dev.read(dev.ctx, 0, 4));
    try testing.expectEqual('B', dev.read(dev.ctx, 0, 4));
    try testing.expectEqual(0, dev.read(dev.ctx, 0, 4));
}

test "a UART told to receive from the console reads --console-in" {
    var diag = Diagnostic{};
    var p = try Plugin.load(try examplePath(), &diag);
    defer p.unload();
    var sink = IrqSink{};
    var input = InputStream{};
    var console = InputStream{};
    console.reset("Hi");
    const inst = try Instance.create(testing.allocator, p.findPeripheral("pl011").?, .{
        .irq = &sink,
        .input = &input,
        .console_in = &console,
    }, "{\"rx\": \"console\"}");
    defer inst.destroy(testing.allocator);
    const dev = inst.device();
    try testing.expectEqual('H', dev.read(dev.ctx, 0, 4));
    try testing.expectEqual('i', dev.read(dev.ctx, 0, 4));
    // Running out of console data returns 0 but does NOT latch exhausted.
    try testing.expectEqual(0, dev.read(dev.ctx, 0, 4));
    try testing.expect(!console.exhausted);
}

test "a missing file is an open failure with dlerror's text" {
    var diag = Diagnostic{};
    try testing.expectError(LoadError.OpenFailed, Plugin.load("/nonexistent/liblb_nope.so", &diag));
    try testing.expect(std.mem.indexOf(u8, diag.text(), "nonexistent") != null);
}

test "a plugin built against another ABI version is refused" {
    const p = pathZ(build_options.bad_abi_plugin);
    if (p.len == 0) return error.SkipZigTest;
    var diag = Diagnostic{};
    try testing.expectError(LoadError.AbiMismatch, Plugin.load(p, &diag));
    try testing.expectEqual(99, diag.plugin_abi);
}

test "a UART's state survives a save and restore" {
    var diag = Diagnostic{};
    var p = try Plugin.load(try examplePath(), &diag);
    defer p.unload();
    var sink = IrqSink{};
    var input = InputStream{};
    const inst = try Instance.create(testing.allocator, p.findPeripheral("pl011").?, .{ .irq = &sink, .input = &input }, "{}");
    defer inst.destroy(testing.allocator);
    const dev = inst.device();

    dev.write(dev.ctx, 0x24, 4, 0x1234); // IBRD
    const saved = (try inst.save(testing.allocator)).?;
    defer testing.allocator.free(saved);
    dev.write(dev.ctx, 0x24, 4, 0x9999);
    try inst.restore(saved);
    try testing.expectEqual(0x1234, dev.read(dev.ctx, 0x24, 4));
    try testing.expectError(Instance.RestoreError.RestoreRefused, inst.restore("junk"));
}

test "a device's interrupt lines are mapped to the machine's" {
    var diag = Diagnostic{};
    var p = try Plugin.load(try examplePath(), &diag);
    defer p.unload();
    const Seen = struct {
        var irq: u32 = 0;
        var level: bool = false;
        fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
            _ = ctx;
            _ = source;
            irq = i;
            level = l;
        }
    };
    var sink = IrqSink{ .func = Seen.f };
    var input = InputStream{};
    const inst = try Instance.create(testing.allocator, p.findPeripheral("pl011").?, .{
        .irq = &sink,
        .input = &input,
        .irq_lines = &.{33},
    }, "{}");
    defer inst.destroy(testing.allocator);
    // Line 0 is IRQ 33; line 1 is not wired and goes nowhere.
    inst.api.irq_set(inst.api.host, 0, 1);
    try testing.expectEqual(33, Seen.irq);
    try testing.expect(Seen.level);
    Seen.irq = 0;
    inst.api.irq_set(inst.api.host, 1, 1);
    try testing.expectEqual(0, Seen.irq);
}

test "a v2 plugin loads on a v3 host" {
    const path: [:0]const u8 = pathZ(build_options.v2_plugin);
    if (path.len == 0) return error.SkipZigTest;
    var diag = Diagnostic{};
    var p = try Plugin.load(path, &diag);
    defer p.unload();
    try testing.expectEqualStrings("v2demo", p.name());
    const per = p.findPeripheral("old").?;
    // It has no tick; save/restore are present (v2 added them).
    try testing.expect(!per.has("tick"));
    try testing.expect(per.has("save"));
}
