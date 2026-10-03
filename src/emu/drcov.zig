//! Block coverage in DynamoRIO's `drcov` format (M12.SI I4), which
//! Lighthouse (IDA, Binary Ninja) and Ghidra's coverage plugins read.
//!
//! `emu --coverage FILE` records every block the guest ran -- its guest
//! address and how far it reached -- and writes them as one module (the
//! image) and a basic-block table. A block the guest entered more than
//! once is one entry: coverage, not counts.
//!
//! The format, as Lighthouse parses it:
//!
//!     DRCOV VERSION: 2
//!     DRCOV FLAVOR: ladybug
//!     Module Table: version 2, count 1
//!     Columns: id, base, end, entry, path
//!     0, 0x8000000, 0x8040000, 0x8000f00, /path/to/fw.elf
//!     BB Table: 1234 bbs
//!     <1234 x { u32 start (from the module's base), u16 size, u16 mod }>

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Block = struct { start: u64, size: u32 };

/// The blocks a run reached, and the module they belong to.
pub const Coverage = struct {
    gpa: Allocator,
    /// Every block entered, by start address. The value is the largest
    /// reach seen: one entry per block start, as drcov has.
    blocks: std.AutoArrayHashMapUnmanaged(u64, u32) = .empty,
    /// Each block's reach, from the translate hook: a block that ran is
    /// recorded with the size it was lifted with, not with a guess.
    sizes: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    /// The address range the module covers (the image's segments).
    base: u64 = 0,
    end: u64 = 0,
    entry: u64 = 0,
    path: []const u8 = "",

    pub fn init(gpa: Allocator) Coverage {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Coverage) void {
        self.blocks.deinit(self.gpa);
        self.sizes.deinit(self.gpa);
    }

    /// A block ran: `pc` to `pc_end`. With `pc_end` equal to `pc` the
    /// reach recorded when it was translated is used.
    pub fn visit(self: *Coverage, pc: u64, pc_end: u64) void {
        const size: u32 = if (pc_end > pc)
            @intCast(@min(pc_end - pc, std.math.maxInt(u16)))
        else
            self.sizes.get(pc) orelse 2;
        const e = self.blocks.getOrPut(self.gpa, pc) catch return;
        if (!e.found_existing or e.value_ptr.* < size) e.value_ptr.* = size;
    }

    /// Only blocks inside the module are written: a drcov entry's start is
    /// an offset from its module's base, and Lighthouse checks it lies
    /// inside. Code the guest ran elsewhere (a ROM routine, RAM) is
    /// counted here and reported, so the number is not silently wrong.
    pub fn write(self: *Coverage, w: *Io.Writer) (Io.Writer.Error)!usize {
        var n: usize = 0;
        for (self.blocks.keys(), self.blocks.values()) |pc, size| {
            if (pc >= self.base and pc + size <= self.end) n += 1;
        }
        try w.writeAll("DRCOV VERSION: 2\n");
        try w.writeAll("DRCOV FLAVOR: ladybug\n");
        try w.writeAll("Module Table: version 2, count 1\n");
        try w.writeAll("Columns: id, base, end, entry, path\n");
        try w.print("0, 0x{x}, 0x{x}, 0x{x}, {s}\n", .{ self.base, self.end, self.entry, self.path });
        try w.print("BB Table: {d} bbs\n", .{n});
        for (self.blocks.keys(), self.blocks.values()) |pc, size| {
            if (pc < self.base or pc + size > self.end) continue;
            try w.writeInt(u32, @intCast(pc - self.base), .little);
            try w.writeInt(u16, @intCast(size), .little);
            try w.writeInt(u16, 0, .little);
        }
        try w.flush();
        return n;
    }

    /// Blocks the guest ran outside the module (not in the file).
    pub fn outside(self: *const Coverage) usize {
        var n: usize = 0;
        for (self.blocks.keys(), self.blocks.values()) |pc, size| {
            if (pc < self.base or pc + size > self.end) n += 1;
        }
        return n;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a drcov file says what Lighthouse expects" {
    var c = Coverage.init(testing.allocator);
    defer c.deinit();
    c.base = 0x0800_0000;
    c.end = 0x0800_1000;
    c.entry = 0x0800_0100;
    c.path = "/tmp/fw.elf";
    c.visit(0x0800_0100, 0x0800_0110);
    c.visit(0x0800_0100, 0x0800_0108); // the same block, seen again
    c.visit(0x0800_0200, 0x0800_0204);
    c.visit(0x2000_0000, 0x2000_0010); // RAM: outside the module
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const n = try c.write(&out.writer);
    try testing.expectEqual(2, n);
    try testing.expectEqual(1, c.outside());
    const text = out.written();
    const bb = std.mem.indexOf(u8, text, "BB Table: 2 bbs\n").? + "BB Table: 2 bbs\n".len;
    try testing.expect(std.mem.startsWith(u8, text, "DRCOV VERSION: 2\nDRCOV FLAVOR: ladybug\n"));
    try testing.expect(std.mem.indexOf(u8, text, "Module Table: version 2, count 1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "0, 0x8000000, 0x8001000, 0x8000100, /tmp/fw.elf\n") != null);
    // Two 8-byte entries, nothing after; the first is the longer reach.
    try testing.expectEqual(16, text.len - bb);
    try testing.expectEqual(0x100, std.mem.readInt(u32, text[bb..][0..4], .little));
    try testing.expectEqual(0x10, std.mem.readInt(u16, text[bb + 4 ..][0..2], .little));
    try testing.expectEqual(0, std.mem.readInt(u16, text[bb + 6 ..][0..2], .little));
    try testing.expectEqual(0x200, std.mem.readInt(u32, text[bb + 8 ..][0..4], .little));
}
