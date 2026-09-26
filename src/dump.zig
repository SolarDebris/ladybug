//! Rendering bytes for a human: hexdumps.

const std = @import("std");

/// Bytes per hexdump row.
pub const ROW = 16;

/// Write an `xxd`-style dump: address, hex bytes, then the printable ASCII.
///
/// Short final rows are padded so the ASCII column stays put -- lining up is
/// the entire reason to read a hexdump rather than a byte list.
pub fn hexdump(w: *std.Io.Writer, addr: u64, data: []const u8) !void {
    var offset: usize = 0;
    while (offset < data.len) : (offset += ROW) {
        const row = data[offset..@min(offset + ROW, data.len)];
        try w.print("{x:0>16}  ", .{addr + offset});

        for (0..ROW) |i| {
            if (i < row.len) {
                try w.print("{x:0>2} ", .{row[i]});
            } else {
                try w.writeAll("   ");
            }
            // A gap down the middle, so counting to an offset is easier.
            if (i == 7) try w.writeByte(' ');
        }

        try w.writeAll(" |");
        for (row) |b| {
            try w.writeByte(if (std.ascii.isPrint(b)) b else '.');
        }
        try w.writeAll("|\n");
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn dumpToBuf(buf: []u8, addr: u64, data: []const u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try hexdump(&w, addr, data);
    return w.buffered();
}

test "a hexdump shows address, bytes and ASCII" {
    var buf: [256]u8 = undefined;
    const text = try dumpToBuf(&buf, 0x1000, "ladybug!");
    try testing.expect(std.mem.startsWith(u8, text, "0000000000001000  6c 61 64 79 62 75 67 21"));
    try testing.expect(std.mem.endsWith(u8, text, "|ladybug!|\n"));
}

test "the ASCII column lines up whatever the row length" {
    var full_buf: [256]u8 = undefined;
    var short_buf: [256]u8 = undefined;
    const full = try dumpToBuf(&full_buf, 0, &[_]u8{0x41} ** ROW);
    const short = try dumpToBuf(&short_buf, 0, &[_]u8{0x41} ** 3);
    try testing.expectEqual(
        std.mem.indexOfScalar(u8, full, '|').?,
        std.mem.indexOfScalar(u8, short, '|').?,
    );
}

test "unprintable bytes render as dots" {
    var buf: [256]u8 = undefined;
    const text = try dumpToBuf(&buf, 0, &.{ 0x00, 0x1f, 0x7f, 0x80 });
    try testing.expect(std.mem.indexOf(u8, text, "|....|") != null);
}

test "a long dump wraps every sixteen bytes" {
    var buf: [1024]u8 = undefined;
    const text = try dumpToBuf(&buf, 0x2000, &[_]u8{0x90} ** 40);
    var rows: usize = 0;
    var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, text, "\n"), '\n');
    while (it.next()) |_| rows += 1;
    try testing.expectEqual(3, rows); // 16 + 16 + 8

    // Each row is labelled with its own address.
    try testing.expect(std.mem.indexOf(u8, text, "0000000000002010") != null);
    try testing.expect(std.mem.indexOf(u8, text, "0000000000002020") != null);
}

test "an empty dump writes nothing" {
    var buf: [64]u8 = undefined;
    try testing.expectEqual(0, (try dumpToBuf(&buf, 0, "")).len);
}
