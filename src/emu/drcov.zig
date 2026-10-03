//! Block coverage in DynamoRIO's `drcov` format (M12.SI I4), which
//! Lighthouse (IDA, Binary Ninja) and Ghidra's coverage plugins read.
//!
//! `emu --coverage FILE` records every block the guest ran -- its guest
//! address and how far it reached -- and writes them as a module per
//! loaded code segment of the image and a basic-block table. A block the
//! guest entered more than once is one entry: coverage, not counts.
//!
//! One module per segment, not one spanning them all: a drcov entry's
//! address is an offset into its module, and a disassembler resolves it
//! against the file. An image with code at 0x0 and at 0x10000000 is two
//! modules; a block in neither (code copied to RAM) is counted and
//! reported, since drcov has nowhere to put it.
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

/// One loaded range of the image: what a disassembler has open.
pub const Module = struct { base: u64, end: u64 };

/// The blocks a run reached, and the module they belong to.
pub const Coverage = struct {
    gpa: Allocator,
    /// Every block entered, by start address. The value is the largest
    /// reach seen: one entry per block start, as drcov has.
    blocks: std.AutoArrayHashMapUnmanaged(u64, u32) = .empty,
    /// Each block's reach, from the translate hook: a block that ran is
    /// recorded with the size it was lifted with, not with a guess.
    sizes: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    /// The modules, in order; a block belongs to the one that contains
    /// it. `addModule` keeps them sorted by base.
    modules: std.ArrayList(Module) = .empty,
    entry: u64 = 0,
    path: []const u8 = "",

    pub fn init(gpa: Allocator) Coverage {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Coverage) void {
        self.blocks.deinit(self.gpa);
        self.sizes.deinit(self.gpa);
        self.modules.deinit(self.gpa);
    }

    /// Add a loaded range. Ranges that touch are merged, so a segment
    /// split only by permissions is one module.
    pub fn addModule(self: *Coverage, base: u64, end: u64) Allocator.Error!void {
        if (end <= base) return;
        for (self.modules.items) |*m| {
            if (base <= m.end and m.base <= end) {
                m.base = @min(m.base, base);
                m.end = @max(m.end, end);
                return;
            }
        }
        try self.modules.append(self.gpa, .{ .base = base, .end = end });
        std.mem.sort(Module, self.modules.items, {}, struct {
            fn lt(_: void, a: Module, b: Module) bool {
                return a.base < b.base;
            }
        }.lt);
    }

    /// The module a block of `size` bytes at `pc` lies inside.
    fn moduleOf(self: *const Coverage, pc: u64, size: u32) ?usize {
        for (self.modules.items, 0..) |m, i| {
            if (pc >= m.base and pc + size <= m.end) return i;
        }
        return null;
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
            if (self.moduleOf(pc, size) != null) n += 1;
        }
        try w.writeAll("DRCOV VERSION: 2\n");
        try w.writeAll("DRCOV FLAVOR: ladybug\n");
        try w.print("Module Table: version 2, count {d}\n", .{self.modules.items.len});
        try w.writeAll("Columns: id, base, end, entry, path\n");
        for (self.modules.items, 0..) |m, i| {
            // Every module is the same file: a disassembler matches by
            // path, and the base is what its addresses are relative to.
            try w.print("{d}, 0x{x}, 0x{x}, 0x{x}, {s}\n", .{ i, m.base, m.end, if (self.entry >= m.base and self.entry < m.end) self.entry else m.base, self.path });
        }
        try w.print("BB Table: {d} bbs\n", .{n});
        for (self.blocks.keys(), self.blocks.values()) |pc, size| {
            const i = self.moduleOf(pc, size) orelse continue;
            try w.writeInt(u32, @intCast(pc - self.modules.items[i].base), .little);
            try w.writeInt(u16, @intCast(size), .little);
            try w.writeInt(u16, @intCast(i), .little);
        }
        try w.flush();
        return n;
    }

    /// Blocks the guest ran that no module covers (code copied to RAM, a
    /// ROM routine): counted, and reported, since drcov cannot name them.
    pub fn outside(self: *const Coverage) usize {
        var n: usize = 0;
        for (self.blocks.keys(), self.blocks.values()) |pc, size| {
            if (self.moduleOf(pc, size) == null) n += 1;
        }
        return n;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a drcov file says what Lighthouse expects" {
    var c = Coverage.init(testing.allocator);
    defer c.deinit();
    try c.addModule(0x0800_0000, 0x0800_1000);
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

test "an image loaded in two places is two modules" {
    var c = Coverage.init(testing.allocator);
    defer c.deinit();
    try c.addModule(0x0000_0000, 0x0004_0000);
    try c.addModule(0x1000_10c0, 0x1000_4000);
    // Touching ranges merge: a segment split by permissions is one module.
    try c.addModule(0x0004_0000, 0x0005_0000);
    try testing.expectEqual(2, c.modules.items.len);
    try testing.expectEqual(0x0005_0000, c.modules.items[0].end);
    c.path = "upy.elf";
    c.visit(0x1234, 0x1240);
    c.visit(0x1000_2000, 0x1000_2010);
    c.visit(0x2000_0000, 0x2000_0004); // RAM: in no module
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const n = try c.write(&out.writer);
    try testing.expectEqual(2, n);
    try testing.expectEqual(1, c.outside());
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "Module Table: version 2, count 2\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "1, 0x100010c0, 0x10004000,") != null);
    // Each entry's start is an offset into *its* module, and names it.
    const bb = std.mem.indexOf(u8, text, "BB Table: 2 bbs\n").? + "BB Table: 2 bbs\n".len;
    try testing.expectEqual(16, text.len - bb);
    var seen_mod1 = false;
    var i: usize = 0;
    while (i < 16) : (i += 8) {
        const start = std.mem.readInt(u32, text[bb + i ..][0..4], .little);
        const mod = std.mem.readInt(u16, text[bb + i + 6 ..][0..2], .little);
        if (mod == 1) {
            seen_mod1 = true;
            try testing.expectEqual(0x2000 - 0x10c0, start);
        } else try testing.expectEqual(0x1234, start);
    }
    try testing.expect(seen_mod1);
}
