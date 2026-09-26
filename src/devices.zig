//! The device model: port I/O and MMIO dispatch.
//!
//! Anything the guest touches that is not RAM comes back from KVM as an exit
//! and lands here. For reverse engineering the point is not that the devices
//! are faithful -- mostly they are not -- but that every access is observable
//! and can be answered with whatever value you want.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const serial = @import("devices/serial.zig");
pub const debug = @import("devices/debug.zig");

pub const Serial = serial.Serial;
pub const DebugExit = debug.DebugExit;
pub const DebugCon = debug.DebugCon;
pub const CtrlPort = debug.CtrlPort;
pub const Signal = @import("devices/signal.zig").Signal;

pub const Error = error{
    /// Two devices claim the same port. Left unchecked, which one answers
    /// would depend on registration order.
    PortRangeOverlap,
};

/// Every device ladybug can put on a bus.
///
/// A closed union rather than an interface: the set is ours, it is small, and
/// this way dispatch is a switch with no indirection and no lifetime puzzle
/// about who owns the device object.
pub const Device = union(enum) {
    serial: Serial,
    debug_exit: DebugExit,
    debugcon: DebugCon,
    ctrl: CtrlPort,

    pub fn name(self: Device) []const u8 {
        return switch (self) {
            .serial => "serial",
            .debug_exit => "debug-exit",
            .debugcon => "debugcon",
            .ctrl => "ladybug-ctrl",
        };
    }

    pub fn read(self: *Device, offset: u16, data: []u8) void {
        switch (self.*) {
            // The UART is byte-wide; a wider access walks successive registers.
            .serial => |*dev| for (data, 0..) |*b, i| {
                b.* = dev.read(offset + @as(u16, @intCast(i)));
            },
            .debug_exit => |*dev| dev.read(offset, data),
            .debugcon => |*dev| dev.read(offset, data),
            .ctrl => |*dev| dev.read(offset, data),
        }
    }

    pub fn write(self: *Device, offset: u16, data: []const u8) ?Signal {
        switch (self.*) {
            .serial => |*dev| {
                for (data, 0..) |b, i| dev.write(offset + @as(u16, @intCast(i)), b);
                return null;
            },
            .debug_exit => |*dev| return dev.write(offset, data),
            .debugcon => |*dev| return dev.write(offset, data),
            .ctrl => |*dev| return dev.write(offset, data),
        }
    }
};

/// Dispatches port I/O exits to devices, keyed by port range.
pub const PioBus = struct {
    gpa: Allocator,
    entries: std.ArrayList(Entry) = .empty,
    /// Ports with no device, and how many times each was touched. Ordered, so
    /// the end-of-run report is stable.
    unhandled: std.AutoArrayHashMapUnmanaged(u16, u64) = .empty,
    /// Log every access, not just the unhandled ones.
    trace: bool = false,
    trace_out: ?*std.Io.Writer = null,

    const Entry = struct {
        base: u16,
        len: u16,
        device: Device,
    };

    pub fn init(gpa: Allocator) PioBus {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *PioBus) void {
        self.entries.deinit(self.gpa);
        self.unhandled.deinit(self.gpa);
        self.* = undefined;
    }

    /// Put `device` at `[base, base+len)`.
    pub fn register(self: *PioBus, base: u16, len: u16, device: Device) !void {
        const end = @as(u32, base) + len;
        for (self.entries.items) |e| {
            const e_end = @as(u32, e.base) + e.len;
            if (base < e_end and e.base < end) return Error.PortRangeOverlap;
        }
        try self.entries.append(self.gpa, .{ .base = base, .len = len, .device = device });
    }

    /// The device claiming `port`, if any.
    pub fn deviceAt(self: *PioBus, port: u16) ?*Device {
        for (self.entries.items) |*e| {
            if (port >= e.base and @as(u32, port) < @as(u32, e.base) + e.len) return &e.device;
        }
        return null;
    }

    fn offsetIn(self: *PioBus, port: u16) u16 {
        for (self.entries.items) |e| {
            if (port >= e.base and @as(u32, port) < @as(u32, e.base) + e.len) return port - e.base;
        }
        return 0;
    }

    fn noteUnhandled(self: *PioBus, port: u16) void {
        const slot = self.unhandled.getOrPut(self.gpa, port) catch return;
        if (!slot.found_existing) slot.value_ptr.* = 0;
        slot.value_ptr.* += 1;
    }

    /// Handle an `IN`. Unclaimed ports read as all-ones, which is what an
    /// unpopulated ISA bus does and what probe code expects to see.
    pub fn read(self: *PioBus, port: u16, data: []u8) void {
        const offset = self.offsetIn(port);
        if (self.deviceAt(port)) |dev| {
            dev.read(offset, data);
            self.traceAccess("in ", port, data);
        } else {
            @memset(data, 0xff);
            self.noteUnhandled(port);
            self.traceAccess("in ", port, data);
        }
    }

    /// Handle an `OUT`.
    pub fn write(self: *PioBus, port: u16, data: []const u8) ?Signal {
        self.traceAccess("out", port, data);
        const offset = self.offsetIn(port);
        if (self.deviceAt(port)) |dev| return dev.write(offset, data);
        self.noteUnhandled(port);
        return null;
    }

    fn traceAccess(self: *PioBus, dir: []const u8, port: u16, data: []const u8) void {
        if (!self.trace) return;
        const w = self.trace_out orelse return;
        w.print("[pio]  {s} 0x{x:0>4} ", .{ dir, port }) catch return;
        for (data) |b| w.print("{x:0>2}", .{b}) catch return;
        w.writeByte('\n') catch return;
        w.flush() catch {};
    }
};

/// How an MMIO region answers the guest.
pub const MmioPolicy = union(enum) {
    /// Reads return zero, writes are dropped.
    zero,
    /// Reads return the low bytes of this value, writes are dropped.
    fixed: u64,
    /// Plain memory, but every access is still visible. Useful for standing in
    /// for a device whose registers a driver reads back. Owned by the bus.
    backing: []u8,
};

/// A watched span of the physical address space that is not RAM.
pub const MmioRegion = struct {
    base: u64,
    len: u64,
    /// Owned by the bus.
    name: []const u8,
    policy: MmioPolicy,
    reads: u64 = 0,
    writes: u64 = 0,

    pub fn contains(self: MmioRegion, addr: u64) bool {
        return addr >= self.base and addr < self.base + self.len;
    }
};

/// One recorded MMIO access.
pub const MmioAccess = struct {
    addr: u64,
    len: u32,
    is_write: bool,
    /// The bytes written, or the bytes we answered a read with.
    data: [8]u8,
    /// Guest RIP at the time of the access, where known.
    rip: u64,

    pub fn describe(self: MmioAccess, w: *std.Io.Writer) !void {
        try w.print("[mmio] {s} 0x{x:0>12} ({d} byte{s}) ", .{
            if (self.is_write) "write" else "read ",
            self.addr,
            self.len,
            if (self.len == 1) "" else "s",
        });
        for (self.data[0..@min(self.len, 8)]) |b| try w.print("{x:0>2}", .{b});
        try w.print("  rip=0x{x}\n", .{self.rip});
    }
};

/// Dispatches MMIO exits, and keeps a log of them.
pub const MmioBus = struct {
    gpa: Allocator,
    regions: std.ArrayList(MmioRegion) = .empty,
    /// Every access, when `record` is on.
    log: std.ArrayList(MmioAccess) = .empty,
    record: bool = false,
    trace: bool = false,
    trace_out: ?*std.Io.Writer = null,
    /// Stop recording at this many entries, so a guest hammering a device
    /// cannot exhaust memory.
    log_limit: usize = 1 << 20,

    pub fn init(gpa: Allocator) MmioBus {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *MmioBus) void {
        for (self.regions.items) |r| {
            self.gpa.free(r.name);
            switch (r.policy) {
                .backing => |buf| self.gpa.free(buf),
                else => {},
            }
        }
        self.regions.deinit(self.gpa);
        self.log.deinit(self.gpa);
        self.* = undefined;
    }

    /// Declare a region. The bus takes ownership of `policy`'s backing store;
    /// `name` is copied.
    pub fn addRegion(self: *MmioBus, base: u64, len: u64, name: []const u8, policy: MmioPolicy) !void {
        const owned_name = try self.gpa.dupe(u8, name);
        errdefer self.gpa.free(owned_name);
        try self.regions.append(self.gpa, .{
            .base = base,
            .len = len,
            .name = owned_name,
            .policy = policy,
        });
    }

    fn regionFor(self: *MmioBus, addr: u64) ?*MmioRegion {
        for (self.regions.items) |*r| {
            if (r.contains(addr)) return r;
        }
        return null;
    }

    /// Answer an MMIO exit. Returns the bytes to hand back for a read.
    pub fn dispatch(self: *MmioBus, addr: u64, len: u32, is_write: bool, data: []const u8, rip: u64) [8]u8 {
        const n = @min(@as(usize, len), 8);
        var out: [8]u8 = @splat(0);

        if (self.regionFor(addr)) |region| {
            const off: usize = @intCast(addr - region.base);
            if (is_write) {
                region.writes += 1;
                switch (region.policy) {
                    .backing => |buf| {
                        const end = @min(off + n, buf.len);
                        if (off < buf.len) @memcpy(buf[off..end], data[0 .. end - off]);
                    },
                    else => {},
                }
            } else {
                region.reads += 1;
                switch (region.policy) {
                    .zero => {},
                    .fixed => |v| std.mem.writeInt(u64, &out, v, .little),
                    .backing => |buf| {
                        const end = @min(off + n, buf.len);
                        if (off < buf.len) @memcpy(out[0 .. end - off], buf[off..end]);
                    },
                }
            }
        }
        // An access outside every declared region reads as zero. Unlike port
        // I/O, all-ones here tends to be taken for a valid pointer and sends
        // the guest somewhere confusing.

        var record: [8]u8 = @splat(0);
        const src = if (is_write) data[0..@min(n, data.len)] else out[0..n];
        @memcpy(record[0..src.len], src);
        const access = MmioAccess{
            .addr = addr,
            .len = len,
            .is_write = is_write,
            .data = record,
            .rip = rip,
        };

        if (self.trace) {
            if (self.trace_out) |w| {
                access.describe(w) catch {};
                w.flush() catch {};
            }
        }
        if (self.record and self.log.items.len < self.log_limit) {
            self.log.append(self.gpa, access) catch {};
        }
        return out;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "unclaimed ports read as all ones and are counted" {
    var bus = PioBus.init(testing.allocator);
    defer bus.deinit();

    var data: [1]u8 = undefined;
    bus.read(0x1234, &data);
    try testing.expectEqual(0xff, data[0]);
    try testing.expectEqual(1, bus.unhandled.get(0x1234).?);

    _ = bus.write(0x1234, &.{0});
    try testing.expectEqual(2, bus.unhandled.get(0x1234).?);
}

test "overlapping registrations are refused" {
    var bus = PioBus.init(testing.allocator);
    defer bus.deinit();

    try bus.register(0x3f8, 8, .{ .serial = .{} });
    try testing.expectError(Error.PortRangeOverlap, bus.register(0x3fc, 8, .{ .ctrl = .{} }));
    // A range that merely abuts is fine.
    try bus.register(0x400, 8, .{ .ctrl = .{} });
}

test "the serial port is reachable through the bus" {
    var buf: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);

    var bus = PioBus.init(testing.allocator);
    defer bus.deinit();
    try bus.register(serial.COM1_BASE, serial.NUM_REGS, .{ .serial = Serial.init(&w) });

    try testing.expectEqual(null, bus.write(serial.COM1_BASE, "A"));
    // Offset 5 is LSR: the transmitter must look ready.
    var lsr: [1]u8 = undefined;
    bus.read(serial.COM1_BASE + serial.REG_LSR, &lsr);
    try testing.expectEqual(0x20, lsr[0] & 0x20);
    try testing.expectEqualStrings("A", w.buffered());
}

test "a signal from a device reaches the caller" {
    var bus = PioBus.init(testing.allocator);
    defer bus.deinit();
    try bus.register(debug.PORT_DEBUG_EXIT, 1, .{ .debug_exit = .{} });

    try testing.expectEqual(
        Signal{ .shutdown = 3 },
        bus.write(debug.PORT_DEBUG_EXIT, &.{3}).?,
    );
}

test "a wide access to the UART walks successive registers" {
    var bus = PioBus.init(testing.allocator);
    defer bus.deinit();
    try bus.register(serial.COM1_BASE, serial.NUM_REGS, .{ .serial = .{} });

    // Read LCR and MCR in one two-byte IN.
    var data: [2]u8 = undefined;
    bus.read(serial.COM1_BASE + serial.REG_LCR, &data);
    try testing.expectEqual(0x03, data[0]); // LCR reset value
    try testing.expectEqual(0x08, data[1]); // MCR reset value
}

test "mmio backing regions round-trip" {
    var bus = MmioBus.init(testing.allocator);
    defer bus.deinit();
    try bus.addRegion(0xfebf_0000, 0x1000, "nic", .{ .backing = try testing.allocator.alloc(u8, 0x1000) });
    @memset(bus.regions.items[0].policy.backing, 0);

    _ = bus.dispatch(0xfebf_0010, 4, true, &.{ 0xef, 0xbe, 0xad, 0xde }, 0x1000);
    const out = bus.dispatch(0xfebf_0010, 4, false, &.{}, 0x1004);
    try testing.expectEqualSlices(u8, &.{ 0xef, 0xbe, 0xad, 0xde }, out[0..4]);
    try testing.expectEqual(1, bus.regions.items[0].reads);
    try testing.expectEqual(1, bus.regions.items[0].writes);
}

test "mmio zero and fixed policies" {
    var bus = MmioBus.init(testing.allocator);
    defer bus.deinit();
    try bus.addRegion(0x1000, 0x10, "zero", .zero);
    try bus.addRegion(0x2000, 0x10, "fixed", .{ .fixed = 0x5555 });

    try testing.expectEqual([_]u8{0} ** 8, bus.dispatch(0x1000, 4, false, &.{}, 0));
    const v = bus.dispatch(0x2000, 2, false, &.{}, 0);
    try testing.expectEqual(0x5555, std.mem.readInt(u16, v[0..2], .little));
}

test "undeclared mmio reads as zero and is recorded" {
    var bus = MmioBus.init(testing.allocator);
    defer bus.deinit();
    bus.record = true;

    const out = bus.dispatch(0xfee0_0000, 4, false, &.{}, 0x400);
    try testing.expectEqual([_]u8{0} ** 8, out);
    try testing.expectEqual(1, bus.log.items.len);
    try testing.expectEqual(0xfee0_0000, bus.log.items[0].addr);
    try testing.expectEqual(0x400, bus.log.items[0].rip);
    try testing.expect(!bus.log.items[0].is_write);
}

test "an mmio write records the bytes written" {
    var bus = MmioBus.init(testing.allocator);
    defer bus.deinit();
    bus.record = true;

    _ = bus.dispatch(0x3000, 2, true, &.{ 0x34, 0x12 }, 0x99);
    try testing.expectEqualSlices(u8, &.{ 0x34, 0x12 }, bus.log.items[0].data[0..2]);
    try testing.expect(bus.log.items[0].is_write);
}

test "the mmio log is bounded" {
    var bus = MmioBus.init(testing.allocator);
    defer bus.deinit();
    bus.record = true;
    bus.log_limit = 2;

    for (0..10) |i| _ = bus.dispatch(0x1000 + i, 1, false, &.{}, 0);
    try testing.expectEqual(2, bus.log.items.len);
}

test "an mmio access describes itself" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const access = MmioAccess{
        .addr = 0xfebf_0000,
        .len = 4,
        .is_write = true,
        .data = .{ 0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0 },
        .rip = 0x10_000a,
    };
    try access.describe(&w);
    const text = w.buffered();
    try testing.expect(std.mem.indexOf(u8, text, "write") != null);
    try testing.expect(std.mem.indexOf(u8, text, "febf0000") != null);
    try testing.expect(std.mem.indexOf(u8, text, "efbeadde") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rip=0x10000a") != null);
}
