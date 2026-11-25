//! Block-edge coverage, in AFL's shape.
//!
//! Each translated block gets a location derived from its guest address; an
//! edge is `prev ^ cur`, and `prev` is shifted so that A->B and B->A land in
//! different cells. The map is plain bytes an AFL-compatible fuzzer can read
//! (or have shared with it) without knowing anything about ladybug.

const std = @import("std");

pub const DEFAULT_MAP_SIZE: usize = 1 << 16;

pub const Coverage = struct {
    /// Hit counts per edge. Power-of-two length; counts wrap as AFL's do.
    map: []u8,
    prev: u64 = 0,

    /// `map.len` must be a power of two.
    pub fn init(map: []u8) Coverage {
        std.debug.assert(std.math.isPowerOfTwo(map.len));
        return .{ .map = map };
    }

    /// Record entry to the block at `pc`.
    pub fn visit(self: *Coverage, pc: u64) void {
        const mask: u64 = self.map.len - 1;
        const cur = location(pc) & mask;
        const idx = (cur ^ self.prev) & mask;
        self.map[@intCast(idx)] +%= 1;
        self.prev = cur >> 1;
    }

    /// Start a new run: clear the map and forget the previous block, so the
    /// first edge of the next input is not attributed to the last one.
    pub fn reset(self: *Coverage) void {
        @memset(self.map, 0);
        self.prev = 0;
    }

    /// How many distinct edges have been hit.
    pub fn edgesHit(self: Coverage) usize {
        var n: usize = 0;
        for (self.map) |c| n += @intFromBool(c != 0);
        return n;
    }
};

/// AFL assigns each block a random location at compile time. There is no
/// compile time here, so a guest address is hashed instead: Thumb code is
/// 2-byte aligned and firmware is dense, so the low bits alone would cluster.
fn location(pc: u64) u64 {
    var x = pc;
    x ^= x >> 33;
    x *%= 0xff51_afd7_ed55_8ccd;
    x ^= x >> 33;
    return x;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "two blocks in sequence mark the edge between them" {
    var buf: [1 << 10]u8 = @splat(0);
    var cov = Coverage.init(&buf);

    cov.visit(0x100);
    cov.visit(0x200);
    // Entering the first block marks the edge from "nowhere", the second the
    // edge 0x100 -> 0x200.
    try testing.expectEqual(2, cov.edgesHit());

    const mask: u64 = buf.len - 1;
    const a = location(0x100) & mask;
    const b = location(0x200) & mask;
    try testing.expectEqual(1, buf[@intCast((b ^ (a >> 1)) & mask)]);
}

test "an edge and its reverse are different edges" {
    var buf: [1 << 10]u8 = @splat(0);
    var cov = Coverage.init(&buf);
    cov.visit(0x100);
    cov.visit(0x200);
    cov.visit(0x100);
    try testing.expectEqual(3, cov.edgesHit());
}

test "repeating a path bumps counts rather than adding edges" {
    var buf: [1 << 10]u8 = @splat(0);
    var cov = Coverage.init(&buf);
    for (0..3) |_| {
        cov.reset();
        cov.visit(0x100);
        cov.visit(0x200);
    }
    try testing.expectEqual(2, cov.edgesHit());
    cov.visit(0x100);
    cov.visit(0x200);
    try testing.expectEqual(3, cov.edgesHit());
}
