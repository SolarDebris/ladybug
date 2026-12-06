//! A log of every device access, in the recorded-hardware format (PLAN.md
//! M28 IO-4; docs/hw-trace.md): `emu --mmio-log FILE`.
//!
//! One JSON object per line, after a header line:
//!
//!   {"schema": "ladybug.hw-trace/1", "source": "ladybug"}
//!   {"op": "r", "addr": 1073874968, "size": 4, "value": 192, "t": 1234, "pc": 134218000}
//!
//! `t` is the machine clock (instructions), `pc` the instruction that made
//! the access. Only accesses that land on a peripheral (MMIO) or on
//! unmapped space are logged, optionally only those inside the windows of
//! `--mmio-log-range LO-HI` (repeatable). `ladybug diff --reference
//! hw:FILE` compares this against a recording made on real hardware.

const std = @import("std");
const Allocator = std.mem.Allocator;
const space_mod = @import("../space.zig");
const AddressSpace = space_mod.AddressSpace;
const Access = space_mod.Access;

pub const Range = struct { lo: u64, hi: u64 };

pub const MmioLog = struct {
    space: *AddressSpace,
    out: *std.Io.Writer,
    ranges: []const Range = &.{},
    count: u64 = 0,
    /// The machine clock, read per access.
    clock: ?*const u64 = null,

    pub fn init(space: *AddressSpace, out: *std.Io.Writer, ranges: []const Range) MmioLog {
        return .{ .space = space, .out = out, .ranges = ranges };
    }

    pub fn header(self: *MmioLog) !void {
        try self.out.writeAll("{\"schema\": \"ladybug.hw-trace/1\", \"source\": \"ladybug\"}\n");
    }

    pub fn hook(self: *MmioLog) space_mod.Hook {
        return .{ .ctx = self, .func = onAccess };
    }

    fn wanted(self: *const MmioLog, addr: u64) bool {
        if (self.ranges.len == 0) return true;
        for (self.ranges) |r| if (addr >= r.lo and addr <= r.hi) return true;
        return false;
    }

    fn onAccess(ctx: ?*anyopaque, a: Access) ?u64 {
        const self: *MmioLog = @ptrCast(@alignCast(ctx.?));
        if (a.phase != .after or a.kind == .fetch) return null;
        const landed = a.phys orelse if (a.pa != 0) a.pa else a.addr;
        if (self.space.resolve(landed)) |found| {
            if (found[0].kind != .mmio) return null;
        }
        if (!self.wanted(a.addr)) return null;
        const t: u64 = if (self.clock) |c| c.* else 0;
        self.out.print("{{\"op\": \"{s}\", \"addr\": {d}, \"size\": {d}, \"value\": {d}, \"t\": {d}, \"pc\": {d}}}\n", .{
            if (a.kind == .write) "w" else "r", a.addr, a.size, a.value, t, a.pc,
        }) catch {};
        self.count += 1;
        return null;
    }
};

/// "LO-HI" or "LO+LEN" (machine-file numbers).
pub fn parseRange(s: []const u8) ?Range {
    const num = @import("../io/hostio.zig").parseNumber;
    if (std.mem.indexOfScalar(u8, s, '-')) |i| {
        const lo = num(s[0..i]) orelse return null;
        const hi = num(s[i + 1 ..]) orelse return null;
        return if (hi >= lo) .{ .lo = lo, .hi = hi } else null;
    }
    if (std.mem.indexOfScalar(u8, s, '+')) |i| {
        const lo = num(s[0..i]) orelse return null;
        const len = num(s[i + 1 ..]) orelse return null;
        if (len == 0) return null;
        return .{ .lo = lo, .hi = lo + len - 1 };
    }
    return null;
}

const testing = std.testing;

test "mmio log: device accesses as hw-trace lines, filtered by range" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0x2000_0000, 0x1000);
    const Dev = struct {
        fn read(ctx: *anyopaque, off: u64, size: u8) u64 {
            _ = ctx;
            _ = size;
            return 0x40 + off;
        }
        fn write(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
            _ = ctx;
            _ = off;
            _ = size;
            _ = v;
        }
    };
    var dummy: u8 = 0;
    try s.addMmio("dev", 0x4000_0000, 0x100, .{ .ctx = &dummy, .read = Dev.read, .write = Dev.write });
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const ranges = [_]Range{.{ .lo = 0x4000_0000, .hi = 0x4000_000f }};
    var log = MmioLog.init(&s, &w, &ranges);
    try s.addHook(log.hook());
    _ = try s.load(0x2000_0000, 4, .little);
    _ = try s.load(0x4000_0004, 4, .little);
    try s.store(0x4000_0008, 2, .little, 0x1234);
    _ = try s.load(0x4000_0020, 4, .little); // outside the range
    try testing.expectEqual(@as(u64, 2), log.count);
    try testing.expectEqualStrings(
        "{\"op\": \"r\", \"addr\": 1073741828, \"size\": 4, \"value\": 68, \"t\": 0, \"pc\": 0}\n" ++
            "{\"op\": \"w\", \"addr\": 1073741832, \"size\": 2, \"value\": 4660, \"t\": 0, \"pc\": 0}\n",
        w.buffered(),
    );
    try testing.expectEqual(Range{ .lo = 0x10, .hi = 0x1f }, parseRange("0x10+16").?);
    try testing.expect(parseRange("9-1") == null);
}
