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

pub const ABI_VERSION: u32 = 1;
pub const INIT_SYMBOL = "ladybug_plugin_init";

pub const HostApi = extern struct {
    abi_version: u32,
    struct_size: u32,
    host: ?*anyopaque,
    irq_set: *const fn (host: ?*anyopaque, irq: u32, level: c_int) callconv(.c) void,
    console_write: *const fn (host: ?*anyopaque, data: [*]const u8, len: usize) callconv(.c) void,
    log: *const fn (host: ?*anyopaque, message: [*:0]const u8) callconv(.c) void,
    fuzz_input: *const fn (host: ?*anyopaque, size: u32, out: *u64) callconv(.c) c_int,
};

pub const Peripheral = extern struct {
    struct_size: u32,
    name: [*:0]const u8,
    create: ?*const fn (host: *const HostApi, args_json: [*:0]const u8) callconv(.c) ?*anyopaque,
    destroy: ?*const fn (dev: ?*anyopaque) callconv(.c) void,
    reset: ?*const fn (dev: ?*anyopaque) callconv(.c) void,
    read: ?*const fn (dev: ?*anyopaque, offset: u64, size: u32) callconv(.c) u64,
    write: ?*const fn (dev: ?*anyopaque, offset: u64, size: u32, value: u64) callconv(.c) void,
};

pub const Hooks = extern struct {
    struct_size: u32,
    ctx: ?*anyopaque,
    on_block: ?*const fn (ctx: ?*anyopaque, pc: u64) callconv(.c) void,
};

pub const Desc = extern struct {
    abi_version: u32,
    struct_size: u32,
    name: [*:0]const u8,
    num_peripherals: u32,
    peripherals: [*]const Peripheral,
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
        if (desc.abi_version != ABI_VERSION) return LoadError.AbiMismatch;
        if (desc.struct_size < @sizeOf(Desc)) return LoadError.Malformed;
        for (desc.peripherals[0..desc.num_peripherals]) |p| {
            if (p.struct_size < @sizeOf(Peripheral)) return LoadError.Malformed;
            if (p.read == null or p.write == null or p.create == null) return LoadError.Malformed;
        }
        return .{ .handle = handle, .desc = desc, .path = path };
    }

    pub fn unload(self: *Plugin) void {
        _ = std.c.dlclose(self.handle);
        self.* = undefined;
    }

    pub fn name(self: Plugin) []const u8 {
        return std.mem.span(self.desc.name);
    }

    pub fn peripherals(self: Plugin) []const Peripheral {
        return self.desc.peripherals[0..self.desc.num_peripherals];
    }

    pub fn findPeripheral(self: Plugin, model: []const u8) ?*const Peripheral {
        for (self.peripherals()) |*p| {
            if (std.mem.eql(u8, std.mem.span(p.name), model)) return p;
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
    func: ?*const fn (ctx: ?*anyopaque, irq: u32, level: bool) void = null,
};

/// What the host side of one device instance can reach.
pub const Host = struct {
    console: ?*std.Io.Writer = null,
    log_out: ?*std.Io.Writer = null,
    irq: *IrqSink,
    input: *InputStream,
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
        if (self.periph.reset) |r| r(self.dev);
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

    fn irqSet(host: ?*anyopaque, irq: u32, level: c_int) callconv(.c) void {
        const self = from(host);
        const sink = self.host.irq;
        if (sink.func) |f| f(sink.ctx, irq, level != 0);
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
