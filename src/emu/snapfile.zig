//! The emulator's snapshot file (`emu --snapshot-out`, `--restore`).
//!
//! A versioned file of self-describing sections. What a machine is --
//! the machine file, the plugins, the image -- is recorded as hashes of
//! their contents, so a restore on anything else is refused, saying which.
//! What the machine holds:
//!
//!   HEAD  provenance: ladybug's version, arch, cpu, the hashes, the image
//!         path, the instructions retired
//!   CPUS  the CPU state, with its schema (`trace.schemaOf`): register
//!         names, offsets and widths, so a layout change is detected
//!   CORE  the rest of the core (the NVIC, banked registers, the exclusive
//!         monitor, sleep state), as the core's `Core`, behind a hash of
//!         that type's layout
//!   MEM   the memory map, and the RAM/ROM pages written since the image
//!         was loaded, deflate-compressed
//!   DEVS  each peripheral's state by instance name (a native plugin's
//!         blob, a Lua plugin's serialised `self`, its timers), built-in
//!         models, raised IRQ lines
//!   ENGN  the clock (retired, time slept), where a stopped run resumes,
//!         the reset count, the fuzz input and console input positions,
//!         the MMIO models' passthrough values
//!
//! Every section is `tag[4] u32-length payload`; a reader skips tags it
//! does not know. Integers are little-endian. docs/snapshot-format.md has
//! the byte layout.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const trace = @import("trace.zig");
const device = @import("device.zig");
const system = @import("system.zig");

pub const magic = "LBSNAP\x00\x00";
pub const version: u16 = 2;

pub const Plugin = struct { name: []const u8, hash: [32]u8 };

/// What the snapshot was taken on.
pub const Provenance = struct {
    ladybug: []const u8 = "",
    arch: []const u8 = "",
    cpu: []const u8 = "",
    machine: [32]u8 = @splat(0),
    image: [32]u8 = @splat(0),
    image_path: []const u8 = "",
    plugins: []const Plugin = &.{},
};

pub const Region = struct { name: []const u8, base: u64, size: u64, kind: u8 };
pub const Page = struct { region: u32, index: u32, data: []const u8 };
pub const Device = struct { name: []const u8, blob: ?[]const u8, timers: device.Timers };

pub const Engine = struct {
    retired: u64 = 0,
    sleep_offset: u64 = 0,
    /// The machine clock of the block being run. Equal to `retired +
    /// sleep_offset` except where a run stopped inside a block
    /// (`resume_at == after_hooks`), which keeps the clock that block
    /// began with.
    clock: u64 = 0,
    /// The engine's `Resume`, as its integer.
    resume_at: u8 = 0,
    resets: u32 = 0,
    input_pos: u64 = 0,
    input_exhausted: bool = false,
    console_pos: u64 = 0,
};

/// A machine's state, in memory: what `Session.capture` makes and
/// `Session.apply` puts back. Everything lives in `arena`.
pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    prov: Provenance = .{},
    schema: []const trace.Reg = &.{},
    state: []const u8 = &.{},
    core_layout: u64 = 0,
    core: []const u8 = &.{},
    regions: []const Region = &.{},
    pages: []const Page = &.{},
    devices: []const Device = &.{},
    natives: []const []const u8 = &.{},
    irq_high: []const system.IrqHigh = &.{},
    engine: Engine = .{},
    models: []const u64 = &.{},

    pub fn init(gpa: Allocator) Snapshot {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
    }

    pub fn allocator(self: *Snapshot) Allocator {
        return self.arena.allocator();
    }

    /// The page `index` of region `region`, if the snapshot has it.
    pub fn page(self: *const Snapshot, region: u32, index: u32) ?[]const u8 {
        for (self.pages) |p| if (p.region == region and p.index == index) return p.data;
        return null;
    }

    /// A register's value by schema name.
    pub fn reg(self: *const Snapshot, name: []const u8) ?u64 {
        for (self.schema) |r| if (std.mem.eql(u8, r.name, name)) return readLe(self.state[r.offset..][0..r.size]);
        return null;
    }

    // -- writing ---------------------------------------------------------------

    pub fn write(self: *const Snapshot, gpa: Allocator, w: *Io.Writer) (Io.Writer.Error || Allocator.Error)!void {
        try w.writeAll(magic);
        try w.writeInt(u16, version, .little);
        try w.writeInt(u16, 0, .little);
        var sec: Io.Writer.Allocating = .init(gpa);
        defer sec.deinit();
        const s = &sec.writer;

        // HEAD
        try str16(s, self.prov.ladybug);
        try str16(s, self.prov.arch);
        try str16(s, self.prov.cpu);
        try s.writeAll(&self.prov.machine);
        try s.writeAll(&self.prov.image);
        try str16(s, self.prov.image_path);
        try s.writeInt(u32, @intCast(self.prov.plugins.len), .little);
        for (self.prov.plugins) |p| {
            try str16(s, p.name);
            try s.writeAll(&p.hash);
        }
        try s.writeInt(u64, self.engine.retired, .little);
        try section(w, "HEAD", &sec);

        // CPUS
        try s.writeInt(u32, @intCast(self.schema.len), .little);
        for (self.schema) |r| {
            try str16(s, r.name);
            try s.writeInt(u32, r.offset, .little);
            try s.writeByte(r.size);
        }
        try s.writeInt(u32, @intCast(self.state.len), .little);
        try s.writeAll(self.state);
        try section(w, "CPUS", &sec);

        // CORE
        try s.writeInt(u64, self.core_layout, .little);
        try s.writeInt(u32, @intCast(self.core.len), .little);
        try s.writeAll(self.core);
        try section(w, "CORE", &sec);

        // MEM
        try s.writeInt(u32, @intCast(self.regions.len), .little);
        for (self.regions) |r| {
            try str16(s, r.name);
            try s.writeInt(u64, r.base, .little);
            try s.writeInt(u64, r.size, .little);
            try s.writeByte(r.kind);
        }
        try s.writeInt(u32, @intCast(self.pages.len), .little);
        var raw_len: u64 = 0;
        for (self.pages) |p| {
            try s.writeInt(u32, p.region, .little);
            try s.writeInt(u32, p.index, .little);
            try s.writeInt(u32, @intCast(p.data.len), .little);
            raw_len += p.data.len;
        }
        try s.writeInt(u64, raw_len, .little);
        {
            var z: Io.Writer.Allocating = try .initCapacity(gpa, 1 << 16);
            defer z.deinit();
            const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
            defer gpa.free(window);
            const c = try gpa.create(std.compress.flate.Compress);
            defer gpa.destroy(c);
            c.* = try .init(&z.writer, window, .raw, .level_1);
            for (self.pages) |p| try c.writer.writeAll(p.data);
            try c.finish();
            try s.writeInt(u64, z.written().len, .little);
            try s.writeAll(z.written());
        }
        try section(w, "MEM ", &sec);

        // DEVS
        try s.writeInt(u64, comptime layoutHash(device.Timers), .little);
        try s.writeInt(u32, @intCast(self.devices.len), .little);
        for (self.devices) |d| {
            try str16(s, d.name);
            if (d.blob) |b| {
                try s.writeByte(1);
                try s.writeInt(u32, @intCast(b.len), .little);
                try s.writeAll(b);
            } else try s.writeByte(0);
            try s.writeAll(std.mem.asBytes(&d.timers));
        }
        try s.writeInt(u32, @intCast(self.natives.len), .little);
        for (self.natives) |b| {
            try s.writeInt(u32, @intCast(b.len), .little);
            try s.writeAll(b);
        }
        try s.writeInt(u32, @intCast(self.irq_high.len), .little);
        for (self.irq_high) |e| {
            try s.writeInt(u64, e.source, .little);
            try s.writeInt(u32, e.irq, .little);
        }
        try section(w, "DEVS", &sec);

        // ENGN
        const e = self.engine;
        try s.writeInt(u64, e.retired, .little);
        try s.writeInt(u64, e.sleep_offset, .little);
        try s.writeInt(u64, e.clock, .little);
        try s.writeByte(e.resume_at);
        try s.writeInt(u32, e.resets, .little);
        try s.writeInt(u64, e.input_pos, .little);
        try s.writeByte(@intFromBool(e.input_exhausted));
        try s.writeInt(u64, e.console_pos, .little);
        try s.writeInt(u32, @intCast(self.models.len), .little);
        for (self.models) |m| try s.writeInt(u64, m, .little);
        try section(w, "ENGN", &sec);
    }

    fn section(w: *Io.Writer, comptime tag: *const [4]u8, sec: *Io.Writer.Allocating) !void {
        try w.writeAll(tag);
        try w.writeInt(u32, @intCast(sec.written().len), .little);
        try w.writeAll(sec.written());
        sec.clearRetainingCapacity();
    }

    fn str16(w: *Io.Writer, s: []const u8) !void {
        try w.writeInt(u16, @intCast(@min(s.len, 0xffff)), .little);
        try w.writeAll(s[0..@min(s.len, 0xffff)]);
    }

    // -- reading ---------------------------------------------------------------

    pub const ReadError = error{ NotASnapshot, UnsupportedVersion, Truncated, BadSection, MissingSection, BadCompression } || Allocator.Error;

    /// Parse a snapshot file. Nothing borrows `bytes` afterwards.
    pub fn read(gpa: Allocator, bytes: []const u8) ReadError!Snapshot {
        if (bytes.len < 12 or !std.mem.eql(u8, bytes[0..8], magic)) return error.NotASnapshot;
        if (std.mem.readInt(u16, bytes[8..10], .little) != version) return error.UnsupportedVersion;
        var snap = Snapshot.init(gpa);
        errdefer snap.deinit();
        const a = snap.allocator();
        var at: usize = 12;
        var seen: u8 = 0;
        while (at < bytes.len) {
            if (bytes.len - at < 8) return error.Truncated;
            const tag = bytes[at..][0..4];
            const len = std.mem.readInt(u32, bytes[at + 4 ..][0..4], .little);
            at += 8;
            if (bytes.len - at < len) return error.Truncated;
            var r = Cursor{ .b = bytes[at..][0..len] };
            at += len;
            if (std.mem.eql(u8, tag, "HEAD")) {
                seen |= 1;
                snap.prov.ladybug = try a.dupe(u8, try r.str16());
                snap.prov.arch = try a.dupe(u8, try r.str16());
                snap.prov.cpu = try a.dupe(u8, try r.str16());
                snap.prov.machine = (try r.take(32))[0..32].*;
                snap.prov.image = (try r.take(32))[0..32].*;
                snap.prov.image_path = try a.dupe(u8, try r.str16());
                const n = try r.int(u32);
                const ps = try a.alloc(Plugin, n);
                for (ps) |*p| {
                    p.name = try a.dupe(u8, try r.str16());
                    p.hash = (try r.take(32))[0..32].*;
                }
                snap.prov.plugins = ps;
                snap.engine.retired = try r.int(u64);
            } else if (std.mem.eql(u8, tag, "CPUS")) {
                seen |= 2;
                const n = try r.int(u32);
                const regs = try a.alloc(trace.Reg, n);
                for (regs) |*x| {
                    x.name = try a.dupe(u8, try r.str16());
                    x.offset = try r.int(u32);
                    x.size = try r.int(u8);
                }
                snap.schema = regs;
                snap.state = try a.dupe(u8, try r.take(try r.int(u32)));
                // Every register inside the state, and at most 8 bytes.
                for (regs) |x| if (x.size == 0 or x.size > 8 or @as(usize, x.offset) + x.size > snap.state.len) return error.BadSection;
            } else if (std.mem.eql(u8, tag, "CORE")) {
                seen |= 4;
                snap.core_layout = try r.int(u64);
                snap.core = try a.dupe(u8, try r.take(try r.int(u32)));
            } else if (std.mem.eql(u8, tag, "MEM ")) {
                seen |= 8;
                const nr = try r.int(u32);
                const regions = try a.alloc(Region, nr);
                for (regions) |*x| {
                    x.name = try a.dupe(u8, try r.str16());
                    x.base = try r.int(u64);
                    x.size = try r.int(u64);
                    x.kind = try r.int(u8);
                }
                snap.regions = regions;
                const np = try r.int(u32);
                const pages = try a.alloc(Page, np);
                var total: u64 = 0;
                for (pages) |*p| {
                    p.region = try r.int(u32);
                    p.index = try r.int(u32);
                    const l = try r.int(u32);
                    if (p.region >= regions.len or l > 4096) return error.BadSection;
                    p.data = @as([*]const u8, undefined)[0..l];
                    total += l;
                }
                const raw_len = try r.int(u64);
                if (raw_len != total) return error.BadSection;
                const zlen = try r.int(u64);
                const zbytes = try r.take(std.math.cast(usize, zlen) orelse return error.BadSection);
                const raw = try a.alloc(u8, std.math.cast(usize, raw_len) orelse return error.BadSection);
                var in: Io.Reader = .fixed(zbytes);
                const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
                defer gpa.free(window);
                var d: std.compress.flate.Decompress = .init(&in, .raw, window);
                d.reader.readSliceAll(raw) catch return error.BadCompression;
                var off: usize = 0;
                for (pages) |*p| {
                    p.data = raw[off..][0..p.data.len];
                    off += p.data.len;
                }
                snap.pages = pages;
            } else if (std.mem.eql(u8, tag, "DEVS")) {
                seen |= 16;
                if (try r.int(u64) != comptime layoutHash(device.Timers)) return error.BadSection;
                const nd = try r.int(u32);
                const devs = try a.alloc(Device, nd);
                for (devs) |*d| {
                    d.name = try a.dupe(u8, try r.str16());
                    d.blob = if (try r.int(u8) != 0) try a.dupe(u8, try r.take(try r.int(u32))) else null;
                    d.timers = std.mem.bytesToValue(device.Timers, try r.take(@sizeOf(device.Timers)));
                }
                snap.devices = devs;
                const nn = try r.int(u32);
                const nat = try a.alloc([]const u8, nn);
                for (nat) |*b| b.* = try a.dupe(u8, try r.take(try r.int(u32)));
                snap.natives = nat;
                const ni = try r.int(u32);
                const irqs = try a.alloc(system.IrqHigh, ni);
                for (irqs) |*e| {
                    e.source = @intCast(try r.int(u64));
                    e.irq = try r.int(u32);
                }
                snap.irq_high = irqs;
            } else if (std.mem.eql(u8, tag, "ENGN")) {
                seen |= 32;
                snap.engine.retired = try r.int(u64);
                snap.engine.sleep_offset = try r.int(u64);
                snap.engine.clock = try r.int(u64);
                snap.engine.resume_at = try r.int(u8);
                snap.engine.resets = try r.int(u32);
                snap.engine.input_pos = try r.int(u64);
                snap.engine.input_exhausted = try r.int(u8) != 0;
                snap.engine.console_pos = try r.int(u64);
                const nm = try r.int(u32);
                const ms = try a.alloc(u64, nm);
                for (ms) |*m| m.* = try r.int(u64);
                snap.models = ms;
            }
        }
        if (seen != 63) return error.MissingSection;
        return snap;
    }

    const Cursor = struct {
        b: []const u8,
        at: usize = 0,

        fn take(self: *Cursor, n: usize) ReadError![]const u8 {
            if (self.b.len - self.at < n) return error.Truncated;
            defer self.at += n;
            return self.b[self.at..][0..n];
        }

        fn int(self: *Cursor, comptime T: type) ReadError!T {
            return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
        }

        fn str16(self: *Cursor) ReadError![]const u8 {
            return self.take(try self.int(u16));
        }
    };
};

pub fn readLe(b: []const u8) u64 {
    var v: u64 = 0;
    for (b, 0..) |x, k| v |= @as(u64, x) << @intCast(8 * k);
    return v;
}

/// A hash of a type's layout: field names, offsets and sizes, recursively.
/// A snapshot stores a core as the bytes of its `Core` behind this, so a
/// build whose `Core` differs refuses the snapshot instead of misreading it.
pub fn layoutHash(comptime T: type) u64 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var h = std.hash.Fnv1a_64.init();
        feed(&h, T, 0);
        return h.final();
    }
}

fn feed(comptime h: *std.hash.Fnv1a_64, comptime T: type, comptime depth: u32) void {
    h.update(@typeName(T));
    h.update(&std.mem.toBytes(@as(u64, @sizeOf(T))));
    if (depth > 8) return;
    switch (@typeInfo(T)) {
        .@"struct" => |s| for (s.fields) |f| {
            h.update(f.name);
            if (s.layout != .@"packed") h.update(&std.mem.toBytes(@as(u64, @offsetOf(T, f.name))));
            feed(h, f.type, depth + 1);
        },
        .array => |a| feed(h, a.child, depth + 1),
        .optional => |o| feed(h, o.child, depth + 1),
        .@"union" => |u| for (u.fields) |f| {
            h.update(f.name);
            feed(h, f.type, depth + 1);
        },
        .@"enum" => |e| for (e.fields) |f| h.update(f.name),
        else => {},
    }
}

/// sha256 of some bytes.
pub fn sha256(b: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b, &out, .{});
    return out;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a snapshot survives writing and reading" {
    var s = Snapshot.init(testing.allocator);
    defer s.deinit();
    const a = s.allocator();
    const St = extern struct { r: [2]u32 = .{ 7, 9 } };
    const st = St{};
    s.prov = .{ .ladybug = "x", .arch = "arm-m", .cpu = "cortex-m3", .image_path = "fw.elf", .plugins = &.{.{ .name = "uart.lua", .hash = @splat(3) }} };
    s.schema = comptime trace.schemaOf(St);
    s.state = std.mem.asBytes(&st);
    s.core_layout = 42;
    s.core = "core";
    s.regions = &.{.{ .name = "sram", .base = 0x2000_0000, .size = 0x2000, .kind = 0 }};
    const pg = try a.alloc(u8, 4096);
    for (pg, 0..) |*b, i| b.* = @truncate(i);
    s.pages = try a.dupe(Page, &.{.{ .region = 0, .index = 1, .data = pg }});
    s.devices = &.{ .{ .name = "uart0", .blob = "self", .timers = .{ .plain = 5 } }, .{ .name = "timer", .blob = null, .timers = .{} } };
    s.natives = &.{"n"};
    s.irq_high = &.{.{ .source = 1, .irq = 16 }};
    s.engine = .{ .retired = 1000, .sleep_offset = 3, .clock = 1002, .resume_at = 2, .resets = 1, .input_pos = 4, .console_pos = 5 };
    s.models = &.{ 1, 2 };

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try s.write(testing.allocator, &out.writer);
    var r = try Snapshot.read(testing.allocator, out.written());
    defer r.deinit();
    try testing.expectEqualStrings("cortex-m3", r.prov.cpu);
    try testing.expectEqual(@as([32]u8, @splat(3)), r.prov.plugins[0].hash);
    try testing.expectEqual(9, r.reg("r1").?);
    try testing.expectEqualStrings("core", r.core);
    try testing.expectEqualSlices(u8, pg, r.page(0, 1).?);
    try testing.expectEqual(5, r.devices[0].timers.plain.?);
    try testing.expect(r.devices[1].blob == null);
    try testing.expectEqual(16, r.irq_high[0].irq);
    try testing.expectEqual(1000, r.engine.retired);
    try testing.expectEqual(1002, r.engine.clock);
    try testing.expectEqual(2, r.engine.resume_at);
    try testing.expectEqualSlices(u64, &.{ 1, 2 }, r.models);
    // Truncated or foreign bytes are refused.
    try testing.expectError(error.Truncated, Snapshot.read(testing.allocator, out.written()[0 .. out.written().len - 3]));
    try testing.expectError(error.NotASnapshot, Snapshot.read(testing.allocator, "hello, world"));
}
