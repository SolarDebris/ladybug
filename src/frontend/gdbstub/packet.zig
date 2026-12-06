//! GDB's remote serial protocol, the framing: `$payload#cs`, acks, the
//! escapes and run-length encoding inside a payload, and the hex that
//! most payloads are made of. No sockets here: bytes in, packets out, so
//! the layer is tested on its own (src/frontend/gdbstub.zig is the server).
//!
//! A payload as sent may hold `}` followed by a byte XOR 0x20 (an escaped
//! `#`, `$`, `}` or `*`), and `X*n`: X repeated n - 29 more times. The
//! checksum covers the bytes as sent. `Decoder` undoes both, so an `X`
//! packet's binary data arrives as the bytes gdb meant.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// What the bytes from gdb amount to, one at a time.
pub const Event = union(enum) {
    /// A whole packet, checksum good: its payload, unescaped and expanded
    /// (valid until the next `feed`).
    packet: []const u8,
    /// A packet whose checksum was wrong: answer `-` and gdb sends it again.
    bad_checksum,
    /// Ctrl-C, outside a packet: stop the guest.
    interrupt,
    ack,
    nak,
};

pub const Decoder = struct {
    gpa: Allocator,
    /// The payload as decoded so far.
    buf: std.ArrayList(u8) = .empty,
    state: enum { idle, body, escape, rle, cs1, cs2 } = .idle,
    /// The checksum of the raw bytes, and the one sent.
    sum: u8 = 0,
    sent: u8 = 0,
    /// The longest payload taken; past it the packet is dropped (nak'd).
    limit: usize = 1 << 20,
    too_long: bool = false,

    pub fn init(gpa: Allocator) Decoder {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Decoder) void {
        self.buf.deinit(self.gpa);
    }

    /// Take one byte. Returns an event when one is complete.
    pub fn feed(self: *Decoder, b: u8) Allocator.Error!?Event {
        switch (self.state) {
            .idle => switch (b) {
                '$' => {
                    self.buf.clearRetainingCapacity();
                    self.sum = 0;
                    self.too_long = false;
                    self.state = .body;
                },
                '+' => return .ack,
                '-' => return .nak,
                0x03 => return .interrupt,
                else => {}, // line noise between packets
            },
            .body => {
                if (b == '#') {
                    self.state = .cs1;
                    return null;
                }
                self.sum +%= b;
                switch (b) {
                    '}' => self.state = .escape,
                    '*' => self.state = .rle,
                    // A new packet inside one: the first was cut short.
                    '$' => {
                        self.buf.clearRetainingCapacity();
                        self.sum = 0;
                    },
                    else => try self.put(b),
                }
            },
            .escape => {
                self.sum +%= b;
                try self.put(b ^ 0x20);
                self.state = .body;
            },
            .rle => {
                self.sum +%= b;
                // `X*n`: n - 29 more of X (n is printable, 32 to 126).
                if (self.buf.items.len > 0 and b >= 29) {
                    const x = self.buf.items[self.buf.items.len - 1];
                    for (0..b - 29) |_| try self.put(x);
                }
                self.state = .body;
            },
            .cs1 => {
                self.sent = @as(u8, hexDigit(b) orelse 0) << 4;
                self.state = .cs2;
            },
            .cs2 => {
                self.sent |= hexDigit(b) orelse 0;
                self.state = .idle;
                if (self.sent != self.sum or self.too_long) return .bad_checksum;
                return .{ .packet = self.buf.items };
            },
        }
        return null;
    }

    fn put(self: *Decoder, b: u8) Allocator.Error!void {
        if (self.buf.items.len >= self.limit) {
            self.too_long = true;
            return;
        }
        try self.buf.append(self.gpa, b);
    }
};

/// Write `payload` as a packet: `$`, the payload with `#$}*` escaped, `#`
/// and the checksum. (No run-length encoding: it is optional, and the
/// stub's packets are short.)
pub fn writePacket(w: *Io.Writer, payload: []const u8) Io.Writer.Error!void {
    var sum: u8 = 0;
    try w.writeByte('$');
    for (payload) |b| {
        if (needsEscape(b)) {
            try w.writeByte('}');
            try w.writeByte(b ^ 0x20);
            sum +%= '}' +% (b ^ 0x20);
        } else {
            try w.writeByte(b);
            sum +%= b;
        }
    }
    try w.print("#{x:0>2}", .{sum});
}

pub fn needsEscape(b: u8) bool {
    return b == '#' or b == '$' or b == '}' or b == '*';
}

pub fn hexDigit(c: u8) ?u4 {
    return switch (c) {
        '0'...'9' => @intCast(c - '0'),
        'a'...'f' => @intCast(c - 'a' + 10),
        'A'...'F' => @intCast(c - 'A' + 10),
        else => null,
    };
}

/// A hex number, as an address or a length is written (no `0x`).
pub fn parseHex(text: []const u8) ?u64 {
    if (text.len == 0 or text.len > 16) return null;
    var v: u64 = 0;
    for (text) |c| v = (v << 4) | (hexDigit(c) orelse return null);
    return v;
}

/// Hex digit pairs into `out`; the bytes decoded, or null for a bad digit
/// or an odd count.
pub fn decodeHex(text: []const u8, out: []u8) ?[]u8 {
    if (text.len % 2 != 0 or text.len / 2 > out.len) return null;
    for (0..text.len / 2) |i| {
        const hi = hexDigit(text[2 * i]) orelse return null;
        const lo = hexDigit(text[2 * i + 1]) orelse return null;
        out[i] = (@as(u8, hi) << 4) | lo;
    }
    return out[0 .. text.len / 2];
}

pub fn writeHex(w: *Io.Writer, bytes: []const u8) Io.Writer.Error!void {
    for (bytes) |b| try w.print("{x:0>2}", .{b});
}

/// `addr,len` (an `m` packet, a `Z` packet's tail); `rest` gets what
/// follows the length (`:data` for `M` and `X`, `;cond` for `Z`).
pub fn parseAddrLen(text: []const u8, rest: ?*[]const u8) ?struct { addr: u64, len: u64 } {
    const comma = std.mem.indexOfScalar(u8, text, ',') orelse return null;
    const tail = text[comma + 1 ..];
    const end = std.mem.indexOfAny(u8, tail, ":;") orelse tail.len;
    if (rest) |r| r.* = tail[end..];
    return .{
        .addr = parseHex(text[0..comma]) orelse return null,
        .len = parseHex(tail[0..end]) orelse return null,
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn decodeAll(d: *Decoder, bytes: []const u8, out: *std.ArrayList(Event)) !void {
    for (bytes) |b| if (try d.feed(b)) |e| try out.append(testing.allocator, e);
}

test "a packet's checksum is the sum of its bytes, mod 256" {
    var buf: [64]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try writePacket(&w, "OK");
    try testing.expectEqualStrings("$OK#9a", w.buffered());
    w = Io.Writer.fixed(&buf);
    try writePacket(&w, "");
    try testing.expectEqualStrings("$#00", w.buffered());
}

test "the decoder takes packets, acks and Ctrl-C, and refuses a bad checksum" {
    var d = Decoder.init(testing.allocator);
    defer d.deinit();
    var evs: std.ArrayList(Event) = .empty;
    defer evs.deinit(testing.allocator);

    // One at a time: a packet's payload is valid until the next feed.
    // "qC" is 0x71 + 0x43 = 0xb4.
    try decodeAll(&d, "+$qC#b", &evs);
    try testing.expectEqual(1, evs.items.len);
    try testing.expect(evs.items[0] == .ack);
    const e = (try d.feed('4')).?;
    try testing.expectEqualStrings("qC", e.packet);

    evs.clearRetainingCapacity();
    try decodeAll(&d, "$OK#00\x03-", &evs);
    try testing.expectEqual(3, evs.items.len);
    try testing.expect(evs.items[0] == .bad_checksum);
    try testing.expect(evs.items[1] == .interrupt);
    try testing.expect(evs.items[2] == .nak);
}

test "escapes and run-length encoding come out as the bytes meant" {
    var d = Decoder.init(testing.allocator);
    defer d.deinit();
    // What writePacket escapes, the decoder unescapes.
    const raw = "X1000,4:\x23\x24\x7d\x2a";
    var buf: [64]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try writePacket(&w, raw);
    try testing.expect(std.mem.indexOf(u8, w.buffered()[1 .. w.buffered().len - 3], "#") == null);
    var got: ?[]const u8 = null;
    for (w.buffered()) |b| if (try d.feed(b)) |e| {
        got = e.packet;
    };
    try testing.expectEqualStrings(raw, got.?);

    // "0* " is "0" and 32 - 29 = 3 more: "0000". The checksum covers the
    // bytes as sent.
    var sum: u8 = 0;
    for ("m0* ") |b| sum +%= b;
    var pkt: [32]u8 = undefined;
    const text = try std.fmt.bufPrint(&pkt, "$m0* #{x:0>2}", .{sum});
    got = null;
    for (text) |b| if (try d.feed(b)) |e| {
        got = e.packet;
    };
    try testing.expectEqualStrings("m0000", got.?);
}

test "binary X data and hex helpers" {
    var out: [8]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 0xde, 0xad, 0x00 }, decodeHex("dead00", &out).?);
    try testing.expect(decodeHex("abc", &out) == null);
    try testing.expect(decodeHex("zz", &out) == null);
    try testing.expectEqual(0x8000_1234, parseHex("80001234").?);
    try testing.expect(parseHex("") == null);
    var rest: []const u8 = "";
    const al = parseAddrLen("20000000,3:\x00\x01\x02", &rest).?;
    try testing.expectEqual(0x2000_0000, al.addr);
    try testing.expectEqual(3, al.len);
    try testing.expectEqualSlices(u8, ":\x00\x01\x02", rest);
    try testing.expectEqual(4, parseAddrLen("1f0,4;X1,0", &rest).?.len);
    try testing.expectEqualStrings(";X1,0", rest);
}
