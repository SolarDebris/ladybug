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
const AccessError = space_mod.AccessError;

pub const ABI_VERSION: u32 = 5;
/// The oldest plugin ABI this host still accepts. Every version from here to
/// `ABI_VERSION` only appended fields to the end of the structs, so an older
/// plugin loads: the host reads just its `struct_size` bytes and treats the
/// fields it does not have as absent (a NULL callback). A future
/// incompatible change bumps both this and `ABI_VERSION`.
pub const ABI_MIN_COMPAT: u32 = 1;
pub const INIT_SYMBOL = "ladybug_plugin_init";
/// How many independent keyed timers (`schedule_keyed`) one device may hold.
pub const MAX_TIMER_KEYS = 16;
/// `Peripheral.flags`: deliver only aligned 4-byte accesses.
pub const PERIPH_ALIGNED32: u32 = 1 << 0;

pub const ArgMapFn = *const fn (ctx: ?*anyopaque, key: u64, value: u64) callconv(.c) void;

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
    // ABI 4.
    dev_base: u64,
    dev_size: u64,
    instance_name: [*:0]const u8,
    arg_u64: *const fn (host: ?*anyopaque, key: [*:0]const u8, dflt: u64) callconv(.c) u64,
    arg_str: *const fn (host: ?*anyopaque, key: [*:0]const u8, buf: ?[*]u8, cap: usize) callconv(.c) i64,
    arg_map: *const fn (host: ?*anyopaque, key: [*:0]const u8, f: ?ArgMapFn, ctx: ?*anyopaque) callconv(.c) c_int,
    schedule_keyed: *const fn (host: ?*anyopaque, key: u32, deadline: u64) callconv(.c) void,
    mem_fill: *const fn (host: ?*anyopaque, addr: u64, value: u8, len: usize) callconv(.c) c_int,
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
    // ABI 4.
    read2: ?*const fn (dev: ?*anyopaque, offset: u64, size: u32, out: *u64) callconv(.c) c_int,
    write2: ?*const fn (dev: ?*anyopaque, offset: u64, size: u32, value: u64) callconv(.c) c_int,
    tick_keyed: ?*const fn (dev: ?*anyopaque, key: u32, now: u64) callconv(.c) void,
    rom_write: ?*const fn (dev: ?*anyopaque, addr: u64, size: u32, value: u64) callconv(.c) c_int,
    flags: u32,
    // ABI 5.
    reset2: ?*const fn (dev: ?*anyopaque, kind: u32) callconv(.c) void,

    /// The smallest a plugin's `lb_peripheral` may be: through `write`, the
    /// last field every ABI version has. `save`/`restore`/`tick` were
    /// appended later and are read only when the plugin's `struct_size`
    /// covers them.
    pub const MIN_SIZE = @offsetOf(Peripheral, "save");

    pub fn has(self: *const Peripheral, comptime field: []const u8) bool {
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
    /// Where the instance is mapped, handed to the plugin (ABI 4).
    base: u64 = 0,
    size: u64 = 0,
};

/// `lb_peripheral.reset2`'s kind.
pub const ResetKind = enum(u32) { cold = 0, warm = 1 };

/// A device's pending timer deadlines: the single `schedule` one and the
/// keyed ones. Part of the device's saved state, so a fuzzer's restore keeps
/// pending timers.
pub const Timers = struct {
    plain: ?u64 = null,
    keyed: [MAX_TIMER_KEYS]?u64 = @splat(null),

    /// The soonest pending deadline, or null.
    pub fn soonest(self: *const Timers) ?u64 {
        var best = self.plain;
        for (self.keyed) |k| {
            const d = k orelse continue;
            if (best == null or d < best.?) best = d;
        }
        return best;
    }
};

/// One live peripheral: the plugin's object plus the host API it was given.
///
/// Heap-allocated by `create` and never moved, because the plugin keeps the
/// `HostApi` pointer for as long as the device lives.
pub const Instance = struct {
    gpa: Allocator,
    periph: *const Peripheral,
    dev: ?*anyopaque,
    api: HostApi,
    host: Host,
    timers: Timers = .{},
    /// The instance name, NUL-terminated for the C side.
    name_z: [:0]u8,
    /// The machine-file args, parsed once for the `arg_*` helpers. Null when
    /// they are not a JSON object.
    args_arena: std.heap.ArenaAllocator,
    args: ?std.json.ObjectMap = null,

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
        const name_z = try gpa.dupeZ(u8, host.instance_name);
        errdefer gpa.free(name_z);
        self.* = .{
            .gpa = gpa,
            .periph = periph,
            .dev = null,
            .host = host,
            .name_z = name_z,
            .args_arena = std.heap.ArenaAllocator.init(gpa),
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
                .dev_base = host.base,
                .dev_size = host.size,
                .instance_name = name_z.ptr,
                .arg_u64 = argU64,
                .arg_str = argStr,
                .arg_map = argMap,
                .schedule_keyed = scheduleKeyed,
                .mem_fill = memFill,
            },
        };
        errdefer self.args_arena.deinit();
        self.api.host = self;
        const root = std.json.parseFromSliceLeaky(std.json.Value, self.args_arena.allocator(), args_json, .{}) catch null;
        if (root) |r| switch (r) {
            .object => |o| self.args = o,
            else => {},
        };
        self.dev = periph.create.?(&self.api, args_json.ptr) orelse return CreateError.CreateRefused;
        return self;
    }

    pub fn destroy(self: *Instance, gpa: Allocator) void {
        if (self.periph.destroy) |d| d(self.dev);
        self.args_arena.deinit();
        gpa.free(self.name_z);
        gpa.destroy(self);
    }

    /// A power-on reset, or a warm one (SYSRESETREQ) that keeps the device's
    /// non-volatile state. Plugins without `reset2` get plain `reset` for
    /// both, as before ABI 5.
    pub fn reset(self: *Instance, kind: ResetKind) void {
        self.timers = .{};
        if (self.periph.has("reset2")) {
            if (self.periph.reset2) |r| return r(self.dev, @intFromEnum(kind));
        }
        if (self.periph.reset) |r| r(self.dev);
    }

    fn flags(self: *const Instance) u32 {
        return if (self.periph.has("flags")) self.periph.flags else 0;
    }

    // -- timers ---------------------------------------------------------------

    /// The soonest pending deadline across this device's timers.
    pub fn nextDeadline(self: *const Instance) ?u64 {
        return self.timers.soonest();
    }

    /// Deliver every timer due at `now`, clearing each before its callback so
    /// the plugin can schedule the next one from inside it.
    pub fn service(self: *Instance, now: u64) void {
        if (self.timers.plain) |d| {
            if (d <= now) self.tick(now);
        }
        for (0..MAX_TIMER_KEYS) |k| {
            const d = self.timers.keyed[k] orelse continue;
            if (d > now) continue;
            self.timers.keyed[k] = null;
            if (self.periph.has("tick_keyed")) {
                if (self.periph.tick_keyed) |f| f(self.dev, @intCast(k), now);
            }
        }
    }

    /// Deliver the plain scheduled callback, clearing the pending deadline
    /// first so the plugin can set a new one from inside `tick`.
    pub fn tick(self: *Instance, now: u64) void {
        self.timers.plain = null;
        if (self.periph.has("tick")) {
            if (self.periph.tick) |f| f(self.dev, now);
        }
    }

    // -- snapshots ------------------------------------------------------------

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
        const b = blob orelse return self.reset(.cold);
        const f = (if (self.periph.has("restore")) self.periph.restore else null) orelse return self.reset(.cold);
        if (f(self.dev, b.ptr, b.len) != 0) return RestoreError.RestoreRefused;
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
    /// controller. Null if the plugin has no `rom_write`.
    pub fn romWriter(self: *Instance) ?space_mod.RomWriter {
        if (!self.periph.has("rom_write") or self.periph.rom_write == null) return null;
        return .{ .ctx = self, .write = romWrite };
    }

    fn romWrite(ctx: *anyopaque, addr: u64, size: u8, value: u64) AccessError!void {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        if (self.periph.rom_write.?(self.dev, addr, size, value) != 0) return error.BusError;
    }

    /// One raw access to the plugin, through read2/write2 when it has them.
    fn rawRead(self: *Instance, offset: u64, size: u8) AccessError!u64 {
        if (self.periph.has("read2")) {
            if (self.periph.read2) |f| {
                var v: u64 = 0;
                if (f(self.dev, offset, size, &v) != 0) return error.BusError;
                return v;
            }
        }
        return self.periph.read.?(self.dev, offset, size);
    }

    fn rawWrite(self: *Instance, offset: u64, size: u8, value: u64) AccessError!void {
        if (self.periph.has("write2")) {
            if (self.periph.write2) |f| {
                if (f(self.dev, offset, size, value) != 0) return error.BusError;
                return;
            }
        }
        self.periph.write.?(self.dev, offset, size, value);
    }

    fn devReadChecked(ctx: *anyopaque, offset: u64, size: u8) AccessError!u64 {
        const self: *Instance = @ptrCast(@alignCast(ctx));
        if (self.flags() & PERIPH_ALIGNED32 == 0) return self.rawRead(offset, size);
        // Aligned delivery: read the word(s) covering the access and pick out
        // its bytes, little-endian (values cross the ABI as logical values).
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
        if (self.flags() & PERIPH_ALIGNED32 == 0) return self.rawWrite(offset, size, value);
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

    fn from(host: ?*anyopaque) *Instance {
        return @ptrCast(@alignCast(host.?));
    }

    // -- host services ----------------------------------------------------------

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

    fn memFill(host: ?*anyopaque, addr: u64, value: u8, len: usize) callconv(.c) c_int {
        const self = from(host);
        const space = self.host.space orelse return 1;
        space.fillBytes(addr, value, len) catch return 1;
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
        self.timers.plain = if (deadline == 0) null else deadline;
    }

    fn scheduleKeyed(host: ?*anyopaque, key: u32, deadline: u64) callconv(.c) void {
        const self = from(host);
        if (key >= MAX_TIMER_KEYS) {
            if (self.host.log_out) |w| {
                w.print("[{s}] schedule_keyed: key {d} out of range (max {d})\n", .{ self.host.instance_name, key, MAX_TIMER_KEYS - 1 }) catch {};
            }
            return;
        }
        self.timers.keyed[key] = if (deadline == 0) null else deadline;
    }

    fn argValue(self: *Instance, key: [*:0]const u8) ?std.json.Value {
        const o = self.args orelse return null;
        return o.get(std.mem.span(key));
    }

    fn jsonU64(v: std.json.Value) ?u64 {
        return switch (v) {
            .integer => |n| std.math.cast(u64, n),
            .bool => |b| @intFromBool(b),
            .string => |str| machineNumber(str),
            else => null,
        };
    }

    fn argU64(host: ?*anyopaque, key: [*:0]const u8, dflt: u64) callconv(.c) u64 {
        const v = from(host).argValue(key) orelse return dflt;
        return jsonU64(v) orelse dflt;
    }

    fn argStr(host: ?*anyopaque, key: [*:0]const u8, buf: ?[*]u8, cap: usize) callconv(.c) i64 {
        const v = from(host).argValue(key) orelse return -1;
        const str = switch (v) {
            .string => |x| x,
            else => return -1,
        };
        if (buf) |b| {
            if (cap > 0) {
                const n = @min(str.len, cap - 1);
                @memcpy(b[0..n], str[0..n]);
                b[n] = 0;
            }
        }
        return @intCast(str.len);
    }

    fn argMap(host: ?*anyopaque, key: [*:0]const u8, f: ?ArgMapFn, ctx: ?*anyopaque) callconv(.c) c_int {
        const v = from(host).argValue(key) orelse return 0;
        const func = f orelse return -1;
        var n: c_int = 0;
        switch (v) {
            .object => |o| {
                var it = o.iterator();
                while (it.next()) |kv| {
                    const k = machineNumber(kv.key_ptr.*) orelse return -1;
                    const val = jsonU64(kv.value_ptr.*) orelse return -1;
                    func(ctx, k, val);
                    n += 1;
                }
            },
            .array => |arr| for (arr.items, 0..) |item, i| {
                const val = jsonU64(item) orelse return -1;
                func(ctx, i, val);
                n += 1;
            },
            else => return -1,
        }
        return n;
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

/// A number as machine files write them: decimal, 0x hex, with an optional
/// K/M/G suffix.
fn machineNumber(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    const mult: u64 = switch (s[s.len - 1]) {
        'k', 'K' => 1 << 10,
        'm', 'M' => 1 << 20,
        'g', 'G' => 1 << 30,
        else => 1,
    };
    const digits = if (mult == 1) s else s[0 .. s.len - 1];
    const n = std.fmt.parseInt(u64, digits, 0) catch return null;
    return std.math.mul(u64, n, mult) catch null;
}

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

test "a v2 plugin behaves identically through the ABI 4 device path" {
    const path: [:0]const u8 = pathZ(build_options.v2_plugin);
    if (path.len == 0) return error.SkipZigTest;
    var diag = Diagnostic{};
    var p = try Plugin.load(path, &diag);
    defer p.unload();
    var sink = IrqSink{};
    var input = InputStream{};
    const inst = try Instance.create(testing.allocator, p.findPeripheral("old").?, .{ .irq = &sink, .input = &input }, "{}");
    defer inst.destroy(testing.allocator);
    var s = space_mod.AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addMmio("old", 0x4000_0000, 0x100, inst.device());
    // No read2/write2/flags: raw delivery, no bus errors, reads as before.
    try testing.expectEqual(0x2222, try s.load(0x4000_0000, 4, .little));
    try testing.expectEqual(0x22, try s.load(0x4000_0005, 1, .little));
    try s.store(0x4000_00fc, 4, .little, 1);
    try testing.expect(inst.nextDeadline() == null);
}

test "a v3 plugin loads on an ABI 4 host and its schedule/tick still work" {
    const path: [:0]const u8 = pathZ(build_options.v3_plugin);
    if (path.len == 0) return error.SkipZigTest;
    var diag = Diagnostic{};
    var p = try Plugin.load(path, &diag);
    defer p.unload();
    const per = p.findPeripheral("old3").?;
    try testing.expect(per.has("tick"));
    try testing.expect(!per.has("read2"));
    try testing.expect(!per.has("flags"));

    var sink = IrqSink{};
    var input = InputStream{};
    var now: u64 = 10;
    const src: ?*const u64 = &now;
    const inst = try Instance.create(testing.allocator, per, .{ .irq = &sink, .input = &input, .clock = &src }, "{}");
    defer inst.destroy(testing.allocator);
    const dev = inst.device();
    dev.write(dev.ctx, 0, 4, 0xabcd);
    try testing.expectEqual(0xabcd, dev.read(dev.ctx, 0, 4));
    dev.write(dev.ctx, 8, 4, 5); // schedule at 15
    try testing.expectEqual(15, inst.nextDeadline().?);
    inst.service(14);
    try testing.expectEqual(0, dev.read(dev.ctx, 4, 4));
    inst.service(15);
    try testing.expectEqual(1, dev.read(dev.ctx, 4, 4));
    try testing.expect(inst.nextDeadline() == null);
}

test "ABI 4: base/size/name, arg helpers, aligned delivery, bus errors and keyed timers" {
    const path: [:0]const u8 = pathZ(build_options.abi4_plugin);
    if (path.len == 0) return error.SkipZigTest;
    var diag = Diagnostic{};
    var p = try Plugin.load(path, &diag);
    defer p.unload();

    var sink = IrqSink{};
    var input = InputStream{};
    var now: u64 = 0;
    const src: ?*const u64 = &now;
    const inst = try Instance.create(testing.allocator, p.findPeripheral("regs").?, .{
        .irq = &sink,
        .input = &input,
        .clock = &src,
        .instance_name = "r0",
        .base = 0x4000_0000,
        .size = 0x40,
    },
        \\{ "mode": "fast", "num": "0x10", "reset": { "0x0": "0x11223344", "0x8": 7 } }
    );
    defer inst.destroy(testing.allocator);
    var s = space_mod.AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addMmio("r0", 0x4000_0000, 0x40, inst.device());

    // create() saw its base, size, parsed args and the reset map.
    try testing.expectEqual(0x4000_0000, try s.load(0x4000_0020, 4, .little));
    try testing.expectEqual(0x40, try s.load(0x4000_0024, 4, .little));
    try testing.expectEqual(0x10, try s.load(0x4000_0028, 4, .little));
    try testing.expectEqual(4, try s.load(0x4000_002c, 4, .little)); // strlen("fast")
    try testing.expectEqual(7, try s.load(0x4000_0008, 4, .little));
    try testing.expectEqualStrings("r0", std.mem.span(inst.api.instance_name));

    // Aligned delivery: the plugin only ever sees aligned words (it returns a
    // bus error otherwise), yet byte/halfword/straddling guest accesses work.
    try testing.expectEqual(0x33, try s.load(0x4000_0001, 1, .little));
    try testing.expectEqual(0x1122, try s.load(0x4000_0002, 2, .little));
    try s.store(0x4000_0001, 1, .little, 0xaa); // RMW of word 0
    try testing.expectEqual(0x1122aa44, try s.load(0x4000_0000, 4, .little));
    try s.store(0x4000_0006, 4, .little, 0xddccbbaa); // straddles words 1 and 2
    try testing.expectEqual(0xbbaa0000, try s.load(0x4000_0004, 4, .little));
    try testing.expectEqual(0xddcc, try s.load(0x4000_0008, 4, .little));

    // A reserved register is a bus error, for loads and stores.
    try testing.expectError(error.BusError, s.load(0x4000_003c, 4, .little));
    try testing.expectError(error.BusError, s.store(0x4000_003c, 4, .little, 1));

    // Keyed timers: key 3 at +10, key 7 at +20, independent of each other.
    try s.store(0x4000_0030, 4, .little, 10);
    try s.store(0x4000_0034, 4, .little, 20);
    try testing.expectEqual(10, inst.nextDeadline().?);
    var saved = inst.timers; // part of the snapshot
    inst.service(15); // key 3 fires: +4
    try testing.expectEqual(4, try s.load(0x4000_0038, 4, .little));
    try testing.expectEqual(20, inst.nextDeadline().?);
    inst.service(25); // key 7 fires: +8
    try testing.expectEqual(12, try s.load(0x4000_0038, 4, .little));
    try testing.expect(inst.nextDeadline() == null);
    inst.timers = saved;
    try testing.expectEqual(10, inst.nextDeadline().?);
    saved = .{};
    // An out-of-range key is ignored, not a crash.
    inst.api.schedule_keyed(inst.api.host, MAX_TIMER_KEYS, 5);
    // Absent args read as absent.
    try testing.expectEqual(42, inst.api.arg_u64(inst.api.host, "nonesuch", 42));
    try testing.expectEqual(-1, inst.api.arg_str(inst.api.host, "nonesuch", null, 0));
}

test "ABI 5: reset2 separates a warm reset (non-volatile state kept) from a cold one" {
    const path: [:0]const u8 = pathZ(build_options.abi4_plugin);
    if (path.len == 0) return error.SkipZigTest;
    var diag = Diagnostic{};
    var p = try Plugin.load(path, &diag);
    defer p.unload();
    var sink = IrqSink{};
    var input = InputStream{};
    const inst = try Instance.create(testing.allocator, p.findPeripheral("regs").?, .{ .irq = &sink, .input = &input }, "{}");
    defer inst.destroy(testing.allocator);
    const dev = inst.device();
    dev.write(dev.ctx, 0x0, 4, 0x11);
    dev.write(dev.ctx, 0x4, 4, 0x22); // the "non-volatile" word
    inst.reset(.warm);
    try testing.expectEqual(0, dev.read(dev.ctx, 0x0, 4));
    try testing.expectEqual(0x22, dev.read(dev.ctx, 0x4, 4));
    inst.reset(.cold);
    try testing.expectEqual(0, dev.read(dev.ctx, 0x4, 4));
}

test "a plugin without reset2 gets plain reset for both kinds" {
    const path: [:0]const u8 = pathZ(build_options.uart_plugin);
    var diag = Diagnostic{};
    var p = try Plugin.load(path, &diag);
    defer p.unload();
    var sink = IrqSink{};
    var input = InputStream{};
    const inst = try Instance.create(testing.allocator, p.findPeripheral("pl011").?, .{ .irq = &sink, .input = &input }, "{}");
    defer inst.destroy(testing.allocator);
    const dev = inst.device();
    dev.write(dev.ctx, 0x24, 4, 0x1234); // IBRD
    inst.reset(.warm);
    try testing.expectEqual(0, dev.read(dev.ctx, 0x24, 4));
}
