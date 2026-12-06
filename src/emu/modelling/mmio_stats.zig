//! Per-register MMIO access statistics, Fuzzware-style.
//!
//! Installed as an address-space hook, this records every access to a
//! peripheral or unmapped address: the pc that made it, the address, the
//! width, how many times it happened, and a sample of the values. Printed at
//! the end of a run (`--mmio-stats`), it shows which registers a firmware
//! polls and what it reads back -- the first thing you look at when a harness
//! is stuck spinning on a status bit that never changes.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("../space.zig");
const AddressSpace = space_mod.AddressSpace;
const Access = space_mod.Access;

const MAX_SAMPLES = 8;

const Entry = struct {
    reads: u64 = 0,
    writes: u64 = 0,
    /// The widest access seen, in bytes.
    width: u8 = 0,
    /// A first pc that touched it, for orientation.
    first_pc: u64 = 0,
    /// Distinct read values seen, up to a few -- a register that always
    /// reads the same value, or cycles through a small set, stands out.
    samples: [MAX_SAMPLES]u64 = @splat(0),
    n_samples: u8 = 0,
    /// True once more than `MAX_SAMPLES` distinct values were seen.
    many: bool = false,

    fn note(self: *Entry, v: u64) void {
        for (self.samples[0..self.n_samples]) |s| {
            if (s == v) return;
        }
        if (self.n_samples < MAX_SAMPLES) {
            self.samples[self.n_samples] = v;
            self.n_samples += 1;
        } else self.many = true;
    }
};

pub const MmioStats = struct {
    gpa: Allocator,
    space: *AddressSpace,
    entries: std.AutoArrayHashMapUnmanaged(u64, Entry) = .empty,

    pub fn init(gpa: Allocator, space: *AddressSpace) MmioStats {
        return .{ .gpa = gpa, .space = space };
    }

    pub fn deinit(self: *MmioStats) void {
        self.entries.deinit(self.gpa);
    }

    /// The address-space hook. Records reads and writes to MMIO and to
    /// unmapped addresses (never plain RAM/ROM, which is not interesting).
    pub fn hook(self: *MmioStats) space_mod.Hook {
        return .{ .ctx = self, .func = onAccess };
    }

    fn onAccess(ctx: ?*anyopaque, a: Access) ?u64 {
        const self: *MmioStats = @ptrCast(@alignCast(ctx.?));
        // Only the after-phase, once, and only for device or unmapped space.
        if (a.phase != .after) return null;
        if (a.kind == .fetch) return null;
        // Is it a register? Ask where the access *landed*: a write through
        // a Cortex-M bit-band window names a window address that resolves
        // to the window itself, and only the landing says which device
        // byte it changes; behind an MMU only the translation says what
        // the address is. The table is still keyed by the address the
        // guest named, which is what a reader of the firmware sees.
        // Behind an MMU, the physical address the access used.
        const landed = a.phys orelse if (a.pa != 0) a.pa else a.addr;
        if (self.space.resolve(landed)) |found| {
            switch (found[0].kind) {
                .mmio => {},
                else => return null, // RAM/ROM/alias: not a register
            }
        }
        const gop = self.entries.getOrPut(self.gpa, a.addr) catch return null;
        if (!gop.found_existing) gop.value_ptr.* = .{ .first_pc = a.pc };
        const e = gop.value_ptr;
        if (a.size > e.width) e.width = a.size;
        if (a.kind == .write) {
            e.writes += 1;
        } else {
            e.reads += 1;
            e.note(a.value);
        }
        return null;
    }

    /// Print the table, busiest register first.
    pub fn report(self: *MmioStats, w: *std.Io.Writer) !void {
        if (self.entries.count() == 0) return;
        const Row = struct { addr: u64, e: Entry };
        var rows = try self.gpa.alloc(Row, self.entries.count());
        defer self.gpa.free(rows);
        var it = self.entries.iterator();
        var i: usize = 0;
        while (it.next()) |kv| : (i += 1) rows[i] = .{ .addr = kv.key_ptr.*, .e = kv.value_ptr.* };
        std.mem.sort(Row, rows, {}, struct {
            fn lt(_: void, a: Row, b: Row) bool {
                return (a.e.reads + a.e.writes) > (b.e.reads + b.e.writes);
            }
        }.lt);

        try w.writeAll("mmio-stats: address     w   reads  writes  first-pc   values\n");
        for (rows) |r| {
            const e = r.e;
            try w.print("  0x{x:0>8}  {d}  {d:>6}  {d:>6}  0x{x:0>8}  ", .{
                r.addr, e.width, e.reads, e.writes, e.first_pc,
            });
            for (e.samples[0..e.n_samples], 0..) |s, k| {
                if (k != 0) try w.writeByte(' ');
                try w.print("0x{x}", .{s});
            }
            if (e.many) try w.writeAll(" ...");
            try w.writeByte('\n');
        }
        w.flush() catch {};
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "stats record device reads and writes but not RAM" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0x2000_0000, 0x1000);

    const Dev = struct {
        fn read(ctx: *anyopaque, off: u64, size: u8) u64 {
            _ = ctx;
            _ = off;
            _ = size;
            return 0x55;
        }
        fn write(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
            _ = ctx;
            _ = off;
            _ = size;
            _ = value;
        }
    };
    var dummy: u8 = 0;
    try s.addMmio("uart", 0x4000_0000, 0x1000, .{ .ctx = &dummy, .read = Dev.read, .write = Dev.write });

    var stats = MmioStats.init(testing.allocator, &s);
    defer stats.deinit();
    try s.addHook(stats.hook());

    _ = try s.load(0x4000_0004, 4, .little);
    _ = try s.load(0x4000_0004, 4, .little);
    try s.store(0x4000_0004, 4, .little, 1);
    try s.store(0x2000_0000, 4, .little, 1); // RAM: ignored

    try testing.expectEqual(1, stats.entries.count());
    const e = stats.entries.get(0x4000_0004).?;
    try testing.expectEqual(2, e.reads);
    try testing.expectEqual(1, e.writes);
    // Both reads returned 0x55, so one distinct value.
    try testing.expectEqual(1, e.n_samples);
    try testing.expectEqual(0x55, e.samples[0]);
}

test "a device write through a bit-band window is still a register access" {
    // The window address resolves to the window, not to the device: only
    // where the access lands says which register byte changed. Before this
    // was looked up by the landing, --mmio-stats missed the access.
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    const Dev = struct {
        var byte: u64 = 0;
        fn read(ctx: *anyopaque, off: u64, size: u8) u64 {
            _ = ctx;
            _ = off;
            _ = size;
            return byte;
        }
        fn write(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
            _ = ctx;
            _ = off;
            _ = size;
            byte = value;
        }
    };
    var dummy: u8 = 0;
    try s.addMmio("gpio", 0x4002_0000, 0x1000, .{ .ctx = &dummy, .read = Dev.read, .write = Dev.write });
    // The standard Cortex-M peripheral window: 32 words per byte.
    try s.addBitband("periph-bitband", 0x4200_0000, 0x0200_0000, 0x4000_0000);

    var stats = MmioStats.init(testing.allocator, &s);
    defer stats.deinit();
    try s.addHook(stats.hook());

    // Bit 1 of 0x40020000: word 0x42000000 + 0x20000 * 32 + 1 * 4.
    const window = 0x4200_0000 + 0x2_0000 * 32 + 4;
    try s.store(window, 4, .little, 1);
    try testing.expectEqual(1, stats.entries.count());
    const e = stats.entries.get(window).?;
    try testing.expectEqual(1, e.writes);
    try testing.expectEqual(0, e.reads);
}
