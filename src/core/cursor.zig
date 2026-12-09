//! One bounds-checked view of untrusted bytes (PLAN.md M32 BUG-3): the
//! ELF section walk, the device tree reader, FIT's external data and the
//! KVM snapshot reader all read through it, so an offset or a length from
//! the file is checked in one place and an overflowing `off + len` is an
//! error, never a wrapped index or a panic.
//!
//! `Bytes(err)` is parameterised by the error a short read returns, so
//! each parser keeps its own (`error.TruncatedElf`, `error.TruncatedFdt`,
//! ...) and `try` works unchanged.

const std = @import("std");
const builtin = @import("builtin");

pub fn Bytes(comptime err: anytype) type {
    const E = @TypeOf(err);
    return struct {
        data: []const u8,
        /// Where `take` reads next.
        pos: usize = 0,

        const Self = @This();

        pub fn init(data: []const u8) Self {
            return .{ .data = data };
        }

        /// The `len` bytes at `off`, or `err` if any of them is past the end.
        pub fn at(self: Self, off: u64, len: u64) E![]const u8 {
            if (off > self.data.len or len > self.data.len - off) return err;
            const o: usize = @intCast(off);
            return self.data[o..][0..@intCast(len)];
        }

        /// The bytes from `off` to the end.
        pub fn from(self: Self, off: u64) E![]const u8 {
            if (off > self.data.len) return err;
            return self.data[@intCast(off)..];
        }

        pub fn int(self: Self, comptime T: type, off: u64, endian: std.builtin.Endian) E!T {
            const n = @divExact(@typeInfo(T).int.bits, 8);
            return std.mem.readInt(T, (try self.at(off, n))[0..n], endian);
        }

        /// A plain struct of integers at `off`, its fields in `endian`.
        pub fn structAt(self: Self, comptime T: type, off: u64, endian: std.builtin.Endian) E!T {
            var v = std.mem.bytesToValue(T, try self.at(off, @sizeOf(T)));
            if (endian != builtin.cpu.arch.endian()) std.mem.byteSwapAllFields(T, &v);
            return v;
        }

        /// The NUL-terminated string at `off`, without its NUL.
        pub fn cstr(self: Self, off: u64) E![]const u8 {
            const rest = try self.from(off);
            const nul = std.mem.indexOfScalar(u8, rest, 0) orelse return err;
            return rest[0..nul];
        }

        /// The next `n` bytes, moving on past them.
        pub fn take(self: *Self, n: u64) E![]const u8 {
            const b = try self.at(self.pos, n);
            self.pos += b.len;
            return b;
        }

        pub fn takeInt(self: *Self, comptime T: type, endian: std.builtin.Endian) E!T {
            const n = @divExact(@typeInfo(T).int.bits, 8);
            return std.mem.readInt(T, (try self.take(n))[0..n], endian);
        }
    };
}

/// `base + i * stride`, or null when it does not fit in a u64: the offset
/// of a table's `i`th entry.
pub fn entry(base: u64, i: u64, stride: u64) ?u64 {
    const o = std.math.mul(u64, i, stride) catch return null;
    return std.math.add(u64, base, o) catch null;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "every read is checked, and an overflowing offset is the error" {
    const C = Bytes(error.Short);
    const c = C.init("abc\x00\x01\x02\x03\x04");
    try testing.expectEqualStrings("bc", try c.at(1, 2));
    try testing.expectEqualStrings("", try c.at(8, 0));
    try testing.expectError(error.Short, c.at(9, 0));
    try testing.expectError(error.Short, c.at(7, 2));
    try testing.expectError(error.Short, c.at(std.math.maxInt(u64), 2));
    try testing.expectError(error.Short, c.at(1, std.math.maxInt(u64)));
    try testing.expectEqual(0x01020304, try c.int(u32, 4, .big));
    try testing.expectError(error.Short, c.int(u32, 5, .big));
    try testing.expectEqualStrings("abc", try c.cstr(0));
    try testing.expectError(error.Short, c.cstr(4));
    const S = extern struct { a: u16, b: u16 };
    try testing.expectEqual(S{ .a = 0x0102, .b = 0x0304 }, try c.structAt(S, 4, .big));
    var r = C.init("\x01\x00xyz");
    try testing.expectEqual(1, try r.takeInt(u16, .little));
    try testing.expectEqualStrings("xy", try r.take(2));
    try testing.expectError(error.Short, r.take(2));
    try testing.expectEqualStrings("z", try r.take(1));
    try testing.expectEqual(null, entry(1, std.math.maxInt(u64), 2));
    try testing.expectEqual(null, entry(std.math.maxInt(u64), 1, 1));
    try testing.expectEqual(0x34, entry(4, 3, 0x10));
}
