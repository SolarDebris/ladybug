//! `ladybug disas` of an ELF with its symbols as labels (PLAN.md M32
//! RE-4: both of RE-3's round-a agents grepped a listing for a function
//! and found nothing). The disassemblers print `ADDR:  BYTES  TEXT` lines;
//! this puts a label line before the instruction a symbol names, in
//! objdump's form:
//!
//!     08000188 <main>:
//!     08000188:  b580       push {r7, lr}
//!
//! and, under `--json`, gives each instruction's `ladybug.disas/1` object a
//! `label` (the symbol that starts there, or null). A label line never
//! matches an instruction line's `ADDR:` form, so a reader of instruction
//! lines (tools/disasdiff.py) skips it as it skips a blank.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const loader = @import("../core/loader.zig");
const agent_json = @import("agent_json.zig");

pub const Label = struct { addr: u64, name: []const u8, sized: bool };

/// An image's symbols as labels, by address; at one address a sized
/// symbol (a function) before an unsized one, then by name.
pub const Labels = struct {
    items: []Label = &.{},

    pub fn deinit(self: *Labels, gpa: Allocator) void {
        gpa.free(self.items);
        self.* = .{};
    }

    /// The image's named symbols, the assembler's local and mapping
    /// symbols (`.L...`, `$t`, `$d`, `$x`) left out. `thumb`: an address's
    /// low bit is the Thumb bit, not part of it. The names are the image's
    /// bytes: the Labels live no longer than the image.
    pub fn fromImage(gpa: Allocator, image: loader.Image, thumb: bool) !Labels {
        var list: std.ArrayList(Label) = .empty;
        errdefer list.deinit(gpa);
        const Ctx = struct { gpa: Allocator, list: *std.ArrayList(Label), thumb: bool, failed: bool = false };
        var ctx = Ctx{ .gpa = gpa, .list = &list, .thumb = thumb };
        image.eachSymbol(&ctx, struct {
            fn each(c: *Ctx, s: loader.Image.Symbol) void {
                if (s.name[0] == '$' or std.mem.startsWith(u8, s.name, ".L")) return;
                const addr = if (c.thumb) s.addr & ~@as(u64, 1) else s.addr;
                c.list.append(c.gpa, .{ .addr = addr, .name = s.name, .sized = s.size > 0 }) catch {
                    c.failed = true;
                };
            }
        }.each);
        if (ctx.failed) return error.OutOfMemory;
        std.mem.sort(Label, list.items, {}, lessThan);
        // One label per name and address (a symbol in .symtab twice).
        var n: usize = 0;
        for (list.items) |l| {
            if (n > 0 and list.items[n - 1].addr == l.addr and std.mem.eql(u8, list.items[n - 1].name, l.name)) continue;
            list.items[n] = l;
            n += 1;
        }
        list.shrinkRetainingCapacity(n);
        return .{ .items = try list.toOwnedSlice(gpa) };
    }

    fn lessThan(_: void, x: Label, y: Label) bool {
        if (x.addr != y.addr) return x.addr < y.addr;
        if (x.sized != y.sized) return x.sized;
        return std.mem.lessThan(u8, x.name, y.name);
    }

    /// The labels in `[lo, hi)`.
    pub fn within(self: Labels, lo: u64, hi: u64) Labels {
        var i: usize = 0;
        while (i < self.items.len and self.items[i].addr < lo) i += 1;
        var j = i;
        while (j < self.items.len and self.items[j].addr < hi) j += 1;
        return .{ .items = self.items[i..j] };
    }
};

/// A listing line's address and how its address is written (the digits
/// before the colon), or null for a line that is not an instruction.
fn lineAddr(line: []const u8) ?struct { addr: u64, text: []const u8 } {
    const colon = std.mem.indexOf(u8, line, ": ") orelse return null;
    const t = std.mem.trim(u8, line[0..colon], " ");
    const addr = std.fmt.parseInt(u64, t, 16) catch return null;
    return .{ .addr = addr, .text = t };
}

/// One segment's `listing` to `w`, each label before the first instruction
/// at or past its address (a symbol inside an instruction, or on data the
/// disassembler read as code, still shows where it is), or as JSON lines
/// with each instruction's `label`. `labels` sorted, all in the segment.
pub fn annotate(w: *Io.Writer, listing: []const u8, labels: Labels, json: bool) !void {
    var k: usize = 0;
    var lines = std.mem.splitScalar(u8, listing, '\n');
    while (lines.next()) |line| {
        const at = lineAddr(line) orelse {
            if (!json and line.len > 0) try w.print("{s}\n", .{line});
            continue;
        };
        var here: ?[]const u8 = null;
        while (k < labels.items.len and labels.items[k].addr <= at.addr) : (k += 1) {
            const l = labels.items[k];
            if (l.addr == at.addr and here == null) here = l.name;
            if (!json) try w.print("\n{[addr]x:0>[w]} <{[name]s}>:\n", .{ .addr = l.addr, .name = l.name, .w = at.text.len });
        }
        if (json) {
            try agent_json.writeListingLineLabel(w, line, here);
        } else try w.print("{s}\n", .{line});
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "labels go before the instruction a symbol names, objdump's way (M32 RE-4)" {
    const labels = Labels{ .items = @constCast(&[_]Label{
        .{ .addr = 0x0800_0188, .name = "main", .sized = true },
        .{ .addr = 0x0800_0188, .name = "main_alias", .sized = false },
        .{ .addr = 0x0800_018b, .name = "odd", .sized = false },
    }) };
    const listing =
        \\08000188:  b580       push {r7, lr}
        \\0800018a:  af00       add r7, sp, #0
        \\0800018c:  e7fe       b 0x800018c
        \\
    ;
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try annotate(&out.writer, listing, labels, false);
    try testing.expectEqualStrings(
        \\
        \\08000188 <main>:
        \\
        \\08000188 <main_alias>:
        \\08000188:  b580       push {r7, lr}
        \\0800018a:  af00       add r7, sp, #0
        \\
        \\0800018b <odd>:
        \\0800018c:  e7fe       b 0x800018c
        \\
    , out.written());
    // The listing's own lines are kept whole: a reader of instruction lines
    // sees the same instructions.
    var it = std.mem.splitScalar(u8, out.written(), '\n');
    var insns: usize = 0;
    while (it.next()) |l| {
        if (lineAddr(l) != null) insns += 1;
    }
    try testing.expectEqual(3, insns);

    out.clearRetainingCapacity();
    try annotate(&out.writer, listing, labels, true);
    try testing.expectEqualStrings(
        \\{"schema":"ladybug.disas/1","addr":"0x08000188","bytes":"b580","text":"push {r7, lr}","label":"main"}
        \\{"schema":"ladybug.disas/1","addr":"0x0800018a","bytes":"af00","text":"add r7, sp, #0","label":null}
        \\{"schema":"ladybug.disas/1","addr":"0x0800018c","bytes":"e7fe","text":"b 0x800018c","label":null}
        \\
    , out.written());
}

test "an ELF's symbols, the Thumb bit and mapping symbols aside (M32 RE-4)" {
    const build_options = @import("build_options");
    var image = try loader.loadFileFor(testing.allocator, testing.io, build_options.hello_elf, 0, .arm);
    defer image.deinit();
    var labels = try Labels.fromImage(testing.allocator, image, true);
    defer labels.deinit(testing.allocator);
    try testing.expect(labels.items.len > 0);
    var main_at: ?u64 = null;
    for (labels.items, 0..) |l, i| {
        try testing.expect(l.name[0] != '$');
        try testing.expect(l.addr & 1 == 0 or !l.sized);
        if (i > 0) try testing.expect(labels.items[i - 1].addr <= l.addr);
        if (std.mem.eql(u8, l.name, "main")) main_at = l.addr;
    }
    try testing.expect(main_at != null);
    try testing.expect(labels.within(main_at.?, main_at.? + 1).items.len >= 1);
}
