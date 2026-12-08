//! A flattened device tree reader (the DTB format, devicetree.org spec
//! v0.4 ch. 5): enough to walk nodes and read properties, which is what a
//! FIT image (U-Boot's FDT-wrapped kernel, device tree and ramdisk) needs.
//!
//! The blob is untrusted: every offset is checked against the blob, every
//! walk only moves forward, and a malformed tree is an error, never a
//! panic or a loop.

const std = @import("std");

pub const Error = error{
    /// Not a device tree (no 0xd00dfeed magic).
    NotFdt,
    /// The header or a block runs past the end of the blob.
    TruncatedFdt,
    /// A token, name or property that is not well formed.
    BadFdt,
};

pub const MAGIC: u32 = 0xd00d_feed;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// Deeper than any real tree; a hostile one stops here.
const MAX_DEPTH = 64;

pub const Fdt = struct {
    /// The blob, cut to its `totalsize`.
    blob: []const u8,
    structs: []const u8,
    strings: []const u8,

    /// A node: its name (unit address included) and where its contents
    /// (properties, then children) start in the structure block.
    pub const Node = struct { name: []const u8, off: usize };

    pub fn init(bytes: []const u8) Error!Fdt {
        if (bytes.len < 4 or be32(bytes, 0) != MAGIC) return Error.NotFdt;
        if (bytes.len < 40) return Error.TruncatedFdt;
        const total = be32(bytes, 4);
        if (total < 40) return Error.BadFdt;
        if (total > bytes.len) return Error.TruncatedFdt;
        const blob = bytes[0..total];
        const s_off = be32(blob, 8);
        const t_off = be32(blob, 12);
        const version = be32(blob, 20);
        // Before version 17 the structure block's size is not recorded;
        // it runs to the strings (or the end).
        const t_size: usize = be32(blob, 32);
        const s_size: usize = if (version >= 17) be32(blob, 36) else (if (t_off > s_off) t_off - s_off else total - s_off);
        if (s_off > total or s_size > total - s_off) return Error.TruncatedFdt;
        if (t_off > total or t_size > total - t_off) return Error.TruncatedFdt;
        if (s_off % 4 != 0) return Error.BadFdt;
        return .{ .blob = blob, .structs = blob[s_off..][0..s_size], .strings = blob[t_off..][0..t_size] };
    }

    /// The size the header claims: where a FIT's external data starts
    /// (rounded up to 4).
    pub fn totalSize(self: Fdt) usize {
        return self.blob.len;
    }

    pub fn root(self: Fdt) Error!Node {
        var off: usize = 0;
        while (true) {
            const tok = try self.token(off);
            off += 4;
            switch (tok) {
                NOP => continue,
                BEGIN_NODE => {
                    const name = try self.cstr(self.structs, off);
                    return .{ .name = name, .off = align4(off + name.len + 1) };
                },
                else => return Error.BadFdt,
            }
        }
    }

    /// A property of `node` (not of its children), or null.
    pub fn prop(self: Fdt, node: Node, name: []const u8) Error!?[]const u8 {
        var it = self.items(node);
        while (try it.next()) |item| switch (item) {
            .prop => |p| if (std.mem.eql(u8, p.name, name)) return p.value,
            .node => {},
        };
        return null;
    }

    /// A direct child by name: "images" matches "images" and
    /// "images@0"; "images@0" matches only itself.
    pub fn child(self: Fdt, node: Node, name: []const u8) Error!?Node {
        var it = self.items(node);
        while (try it.next()) |item| switch (item) {
            .node => |n| if (nameMatches(n.name, name)) return n,
            .prop => {},
        };
        return null;
    }

    /// The node at an absolute path ("/images/kernel-1"), or null.
    pub fn path(self: Fdt, p: []const u8) Error!?Node {
        var n = try self.root();
        var parts = std.mem.tokenizeScalar(u8, p, '/');
        while (parts.next()) |part| n = (try self.child(n, part)) orelse return null;
        return n;
    }

    /// The properties and direct children of a node, in order.
    pub fn items(self: Fdt, node: Node) Items {
        return .{ .fdt = self, .off = node.off };
    }

    pub const Item = union(enum) {
        prop: struct { name: []const u8, value: []const u8 },
        node: Node,
    };

    pub const Items = struct {
        fdt: Fdt,
        off: usize,
        done: bool = false,

        pub fn next(it: *Items) Error!?Item {
            if (it.done) return null;
            const f = it.fdt;
            while (true) {
                const tok = try f.token(it.off);
                it.off += 4;
                switch (tok) {
                    NOP => continue,
                    END_NODE => {
                        it.done = true;
                        return null;
                    },
                    PROP => {
                        if (it.off + 8 > f.structs.len) return Error.TruncatedFdt;
                        const len = be32(f.structs, it.off);
                        const nameoff = be32(f.structs, it.off + 4);
                        it.off += 8;
                        if (len > f.structs.len - it.off) return Error.TruncatedFdt;
                        const value = f.structs[it.off..][0..len];
                        it.off = align4(it.off + len);
                        if (nameoff >= f.strings.len) return Error.BadFdt;
                        return .{ .prop = .{ .name = try f.cstr(f.strings, nameoff), .value = value } };
                    },
                    BEGIN_NODE => {
                        const name = try f.cstr(f.structs, it.off);
                        const n = Node{ .name = name, .off = align4(it.off + name.len + 1) };
                        it.off = try f.skipNode(n.off);
                        return .{ .node = n };
                    },
                    else => return Error.BadFdt,
                }
            }
        }
    };

    /// Past the END_NODE that closes the node whose contents start at `off`.
    fn skipNode(self: Fdt, start: usize) Error!usize {
        var off = start;
        var depth: usize = 1;
        while (depth > 0) {
            const tok = try self.token(off);
            off += 4;
            switch (tok) {
                NOP => {},
                END_NODE => depth -= 1,
                BEGIN_NODE => {
                    depth += 1;
                    if (depth > MAX_DEPTH) return Error.BadFdt;
                    const name = try self.cstr(self.structs, off);
                    off = align4(off + name.len + 1);
                },
                PROP => {
                    if (off + 8 > self.structs.len) return Error.TruncatedFdt;
                    const len = be32(self.structs, off);
                    off += 8;
                    if (len > self.structs.len - off) return Error.TruncatedFdt;
                    off = align4(off + len);
                },
                else => return Error.BadFdt,
            }
        }
        return off;
    }

    fn token(self: Fdt, off: usize) Error!u32 {
        if (off > self.structs.len or self.structs.len - off < 4) return Error.TruncatedFdt;
        const t = be32(self.structs, off);
        if (t == END) return Error.BadFdt; // the tree ended inside a node
        return t;
    }

    /// The NUL-terminated string at `off` in `block`, without the NUL.
    fn cstr(self: Fdt, block: []const u8, off: usize) Error![]const u8 {
        _ = self;
        if (off >= block.len) return Error.TruncatedFdt;
        const nul = std.mem.indexOfScalarPos(u8, block, off, 0) orelse return Error.TruncatedFdt;
        return block[off..nul];
    }
};

fn nameMatches(have: []const u8, want: []const u8) bool {
    if (std.mem.eql(u8, have, want)) return true;
    if (std.mem.indexOfScalar(u8, want, '@') != null) return false;
    const at = std.mem.indexOfScalar(u8, have, '@') orelse return false;
    return std.mem.eql(u8, have[0..at], want);
}

fn align4(x: usize) usize {
    return (x + 3) & ~@as(usize, 3);
}

fn be32(b: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, b[off..][0..4], .big);
}

/// A property as a string (its value up to the first NUL), or null if it
/// is not NUL-terminated.
pub fn str(value: []const u8) ?[]const u8 {
    const nul = std.mem.indexOfScalar(u8, value, 0) orelse return null;
    return value[0..nul];
}

/// The `i`th string of a string-list property ("a\0b\0").
pub fn strAt(value: []const u8, i: usize) ?[]const u8 {
    var it = std.mem.splitScalar(u8, value, 0);
    var k: usize = 0;
    while (it.next()) |s| : (k += 1) {
        if (it.index == null and s.len == 0) return null; // the trailing empty piece
        if (k == i) return s;
    }
    return null;
}

/// A one- or two-cell number (an address or a size), or null.
pub fn cells(value: []const u8) ?u64 {
    return switch (value.len) {
        4 => std.mem.readInt(u32, value[0..4], .big),
        8 => std.mem.readInt(u64, value[0..8], .big),
        else => null,
    };
}

/// A property to add (`withChosen`).
pub const NewProp = struct { name: []const u8, value: []const u8 };

/// A copy of the tree with `props` added to /chosen (the node made if
/// there is none), as QEMU adds -initrd's linux,initrd-start/-end to a
/// -dtb tree. The copy is laid out afresh: header, memory reservations,
/// structure, strings. A property /chosen already has is an error, not a
/// second copy.
pub fn withChosen(gpa: std.mem.Allocator, bytes: []const u8, props: []const NewProp) (Error || std.mem.Allocator.Error)![]u8 {
    const f = try Fdt.init(bytes);
    if (be32(f.blob, 20) < 17) return Error.BadFdt;
    const root_node = try f.root();
    // Where the new properties go: after /chosen's own, or, for a new
    // /chosen, before the root's END_NODE.
    var at: usize = undefined;
    const chosen = try f.child(root_node, "chosen");
    if (chosen) |ch| {
        at = ch.off;
        while (true) {
            const tok = try f.token(at);
            if (tok == NOP) {
                at += 4;
                continue;
            }
            if (tok != PROP) break;
            if (at + 12 > f.structs.len) return Error.TruncatedFdt;
            const len = be32(f.structs, at + 4);
            const nameoff = be32(f.structs, at + 8);
            if (nameoff >= f.strings.len) return Error.BadFdt;
            const name = try f.cstr(f.strings, nameoff);
            for (props) |p| if (std.mem.eql(u8, p.name, name)) return Error.BadFdt;
            if (len > f.structs.len - at - 12) return Error.TruncatedFdt;
            at = align4(at + 12 + len);
        }
    } else {
        at = (try f.skipNode(root_node.off)) - 4;
    }

    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var strs: std.ArrayList(u8) = .empty;
    defer strs.deinit(gpa);
    const put32 = struct {
        fn put(l: *std.ArrayList(u8), a: std.mem.Allocator, v: u32) !void {
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, v, .big);
            try l.appendSlice(a, &b);
        }
    }.put;
    const pad = struct {
        fn pad(l: *std.ArrayList(u8), a: std.mem.Allocator) !void {
            while (l.items.len % 4 != 0) try l.append(a, 0);
        }
    }.pad;
    if (chosen == null) {
        try put32(&ins, gpa, BEGIN_NODE);
        try ins.appendSlice(gpa, "chosen\x00");
        try pad(&ins, gpa);
    }
    for (props) |p| {
        try put32(&ins, gpa, PROP);
        try put32(&ins, gpa, @intCast(p.value.len));
        try put32(&ins, gpa, @intCast(f.strings.len + strs.items.len));
        try ins.appendSlice(gpa, p.value);
        try pad(&ins, gpa);
        try strs.appendSlice(gpa, p.name);
        try strs.append(gpa, 0);
    }
    if (chosen == null) try put32(&ins, gpa, END_NODE);

    // The memory reservation block: 16-byte entries up to a (0, 0).
    const rsv_off = be32(f.blob, 16);
    var rsv_end: usize = rsv_off;
    while (true) {
        if (rsv_end > f.blob.len or f.blob.len - rsv_end < 16) return Error.TruncatedFdt;
        const done = std.mem.allEqual(u8, f.blob[rsv_end..][0..16], 0);
        rsv_end += 16;
        if (done) break;
    }
    const rsv = f.blob[rsv_off..rsv_end];
    const struct_off: usize = 40 + rsv.len;
    const struct_len = f.structs.len + ins.items.len;
    const strings_off = struct_off + struct_len;
    const strings_len = f.strings.len + strs.items.len;
    const total = strings_off + strings_len;

    const out = try gpa.alloc(u8, total);
    @memcpy(out[0..40], f.blob[0..40]);
    const set = struct {
        fn set(b: []u8, off: usize, v: usize) void {
            std.mem.writeInt(u32, b[off..][0..4], @intCast(v), .big);
        }
    }.set;
    set(out, 4, total);
    set(out, 8, struct_off);
    set(out, 12, strings_off);
    set(out, 16, 40);
    set(out, 32, strings_len);
    set(out, 36, struct_len);
    @memcpy(out[40..struct_off], rsv);
    var o = struct_off;
    for ([_][]const u8{ f.structs[0..at], ins.items, f.structs[at..], f.strings, strs.items }) |part| {
        @memcpy(out[o..][0..part.len], part);
        o += part.len;
    }
    return out;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A tiny tree writer for the tests: enough to build what the FIT parser
/// reads. Not general (no memory reservations beyond the terminator).
pub const TestWriter = struct {
    structs: std.ArrayList(u8) = .empty,
    strings: std.ArrayList(u8) = .empty,
    gpa: std.mem.Allocator,

    pub fn deinit(w: *TestWriter) void {
        w.structs.deinit(w.gpa);
        w.strings.deinit(w.gpa);
    }

    fn word(w: *TestWriter, v: u32) !void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try w.structs.appendSlice(w.gpa, &b);
    }

    fn pad(w: *TestWriter) !void {
        while (w.structs.items.len % 4 != 0) try w.structs.append(w.gpa, 0);
    }

    pub fn begin(w: *TestWriter, name: []const u8) !void {
        try w.word(BEGIN_NODE);
        try w.structs.appendSlice(w.gpa, name);
        try w.structs.append(w.gpa, 0);
        try w.pad();
    }

    pub fn end(w: *TestWriter) !void {
        try w.word(END_NODE);
    }

    pub fn prop(w: *TestWriter, name: []const u8, value: []const u8) !void {
        const off = w.strings.items.len;
        try w.strings.appendSlice(w.gpa, name);
        try w.strings.append(w.gpa, 0);
        try w.word(PROP);
        try w.word(@intCast(value.len));
        try w.word(@intCast(off));
        try w.structs.appendSlice(w.gpa, value);
        try w.pad();
    }

    pub fn propStr(w: *TestWriter, name: []const u8, value: []const u8) !void {
        const z = try w.gpa.alloc(u8, value.len + 1);
        defer w.gpa.free(z);
        @memcpy(z[0..value.len], value);
        z[value.len] = 0;
        try w.prop(name, z);
    }

    pub fn propU32(w: *TestWriter, name: []const u8, v: u32) !void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try w.prop(name, &b);
    }

    /// The finished blob; the caller owns it.
    pub fn finish(w: *TestWriter) ![]u8 {
        try w.word(END);
        const hdr = 40;
        const rsv = 16;
        const s_off = hdr + rsv;
        const t_off = s_off + w.structs.items.len;
        const total = t_off + w.strings.items.len;
        const out = try w.gpa.alloc(u8, total);
        @memset(out, 0);
        const fields = [_]u32{ MAGIC, @intCast(total), @intCast(s_off), @intCast(t_off), hdr, 17, 16, 0, @intCast(w.strings.items.len), @intCast(w.structs.items.len) };
        for (fields, 0..) |f, i| std.mem.writeInt(u32, out[i * 4 ..][0..4], f, .big);
        @memcpy(out[s_off..t_off], w.structs.items);
        @memcpy(out[t_off..], w.strings.items);
        return out;
    }
};

fn sampleTree(gpa: std.mem.Allocator) ![]u8 {
    var w = TestWriter{ .gpa = gpa };
    defer w.deinit();
    try w.begin("");
    try w.propStr("description", "test");
    try w.begin("images");
    try w.begin("kernel@1");
    try w.propU32("load", 0x8000);
    try w.prop("data", "abc");
    try w.end();
    try w.end();
    try w.begin("configurations");
    try w.prop("list", "a\x00bb\x00");
    try w.end();
    try w.end();
    return w.finish();
}

test "a tree's nodes and properties are found by path and name" {
    const blob = try sampleTree(testing.allocator);
    defer testing.allocator.free(blob);
    const f = try Fdt.init(blob);
    const root = try f.root();
    try testing.expectEqualStrings("test", str((try f.prop(root, "description")).?).?);
    const k = (try f.path("/images/kernel")).?;
    try testing.expectEqualStrings("kernel@1", k.name);
    try testing.expectEqual(0x8000, cells((try f.prop(k, "load")).?).?);
    try testing.expectEqualStrings("abc", (try f.prop(k, "data")).?);
    try testing.expect((try f.prop(k, "entry")) == null);
    try testing.expect((try f.path("/images/kernel@2")) == null);
    const c = (try f.path("/configurations")).?;
    const list = (try f.prop(c, "list")).?;
    try testing.expectEqualStrings("a", strAt(list, 0).?);
    try testing.expectEqualStrings("bb", strAt(list, 1).?);
    try testing.expect(strAt(list, 2) == null);
    // The root's own properties do not include its children's.
    try testing.expect((try f.prop(root, "load")) == null);
}

test "a malformed tree is an error, never a panic" {
    const blob = try sampleTree(testing.allocator);
    defer testing.allocator.free(blob);
    try testing.expectError(Error.NotFdt, Fdt.init("not a tree"));
    // Every truncation, and every single-byte corruption, fails cleanly.
    for (0..blob.len) |cut| {
        if (Fdt.init(blob[0..cut])) |f| {
            _ = f.path("/images/kernel") catch continue;
        } else |_| {}
    }
    const copy = try testing.allocator.dupe(u8, blob);
    defer testing.allocator.free(copy);
    var prng = std.Random.DefaultPrng.init(1);
    const rand = prng.random();
    for (0..4000) |_| {
        @memcpy(copy, blob);
        for (0..1 + rand.uintLessThan(usize, 4)) |_| copy[rand.uintLessThan(usize, copy.len)] = rand.int(u8);
        const f = Fdt.init(copy) catch continue;
        const k = f.path("/images/kernel") catch continue;
        if (k) |n| _ = f.prop(n, "data") catch {};
        _ = f.path("/configurations/x") catch {};
    }
}

test "properties go into /chosen, made if missing, and the rest stays" {
    for ([_]bool{ true, false }) |has_chosen| {
        var w = TestWriter{ .gpa = testing.allocator };
        defer w.deinit();
        try w.begin("");
        try w.propU32("#address-cells", 2);
        if (has_chosen) {
            try w.begin("chosen");
            try w.propStr("stdout-path", "/soc/serial@10000000");
            try w.begin("child");
            try w.propU32("x", 7);
            try w.end();
            try w.end();
        }
        try w.begin("memory@80000000");
        try w.propStr("device_type", "memory");
        try w.end();
        try w.end();
        const blob = try w.finish();
        defer testing.allocator.free(blob);

        var start: [8]u8 = undefined;
        std.mem.writeInt(u64, &start, 0x8840_0000, .big);
        var end_: [8]u8 = undefined;
        std.mem.writeInt(u64, &end_, 0x8841_0000, .big);
        const out = try withChosen(testing.allocator, blob, &.{
            .{ .name = "linux,initrd-start", .value = &start },
            .{ .name = "linux,initrd-end", .value = &end_ },
        });
        defer testing.allocator.free(out);

        const f = try Fdt.init(out);
        try testing.expectEqual(out.len, f.totalSize());
        const ch = (try f.path("/chosen")).?;
        try testing.expectEqual(0x8840_0000, cells((try f.prop(ch, "linux,initrd-start")).?).?);
        try testing.expectEqual(0x8841_0000, cells((try f.prop(ch, "linux,initrd-end")).?).?);
        try testing.expectEqualStrings("memory", str((try f.prop((try f.path("/memory")).?, "device_type")).?).?);
        try testing.expectEqual(2, cells((try f.prop(try f.root(), "#address-cells")).?).?);
        if (has_chosen) {
            try testing.expectEqualStrings("/soc/serial@10000000", str((try f.prop(ch, "stdout-path")).?).?);
            try testing.expectEqual(7, cells((try f.prop((try f.path("/chosen/child")).?, "x")).?).?);
            // A property it has already is not added twice.
            try testing.expectError(Error.BadFdt, withChosen(testing.allocator, out, &.{.{ .name = "linux,initrd-end", .value = &end_ }}));
        }
    }
}
