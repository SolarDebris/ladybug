//! `emu --profile`: where the guest spent its instructions (M12.SI I4).
//!
//! Every block run adds its instruction count to the block's tally, and
//! the report groups the tallies by ELF symbol, so the answer reads as
//! "87% in `memcpy`" rather than as a list of addresses. Built on the
//! block hook, so it costs one add per block and nothing when it is off.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const loader = @import("../core/loader.zig");

pub const Profile = struct {
    gpa: Allocator,
    /// Block start -> instructions retired in it, and how many times it
    /// ran. A block's length is fixed, so the two are proportional; both
    /// are reported because "called once, 40000 instructions" and "called
    /// 40000 times" are different stories.
    blocks: std.AutoArrayHashMapUnmanaged(u64, Entry) = .empty,
    /// Each block's instruction count, from the translate hook.
    lengths: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    total: u64 = 0,

    pub const Entry = struct { insns: u64 = 0, runs: u64 = 0, per_run: u32 = 0 };

    pub fn init(gpa: Allocator) Profile {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Profile) void {
        self.blocks.deinit(self.gpa);
        self.lengths.deinit(self.gpa);
    }

    /// A block of `insns` instructions is about to run. The count is of
    /// instructions *offered*: a block cut short by an exception is still
    /// counted whole, which is within a few instructions of the truth and
    /// costs nothing to keep.
    pub fn visit(self: *Profile, pc: u64, insns: u64) void {
        const e = self.blocks.getOrPut(self.gpa, pc) catch return;
        if (!e.found_existing) e.value_ptr.* = .{ .per_run = @intCast(@min(insns, std.math.maxInt(u32))) };
        e.value_ptr.insns += insns;
        e.value_ptr.runs += 1;
        self.total += insns;
    }

    const Row = struct {
        name: []const u8,
        addr: u64,
        insns: u64,
        /// Times one of the function's blocks ran, which is not the number
        /// of calls: a loop inside it runs its blocks over and over.
        runs: u64,
        /// Times the block at the function's own address ran: how often it
        /// was entered, as long as it is entered at its first instruction.
        entries: u64,
        blocks: u32,
    };

    /// The report: the hottest functions, then the hottest blocks of the
    /// hottest one, so a loop inside a big function is visible too.
    pub fn report(self: *Profile, image: *const loader.Image, w: *Io.Writer, top: usize) !void {
        // The symbols, sorted by address, so a pc can be attributed.
        var syms: std.ArrayList(loader.Image.Symbol) = .empty;
        defer syms.deinit(self.gpa);
        const Collect = struct {
            list: *std.ArrayList(loader.Image.Symbol),
            gpa: Allocator,
            fn each(c: *@This(), sym: loader.Image.Symbol) void {
                if (sym.size == 0) return;
                c.list.append(c.gpa, .{ .name = sym.name, .addr = sym.addr & ~@as(u64, 1), .size = sym.size }) catch {};
            }
        };
        var collect = Collect{ .list = &syms, .gpa = self.gpa };
        image.eachSymbol(&collect, Collect.each);
        std.mem.sort(loader.Image.Symbol, syms.items, {}, struct {
            fn lt(_: void, a: loader.Image.Symbol, b: loader.Image.Symbol) bool {
                return a.addr < b.addr;
            }
        }.lt);

        // Group the blocks by the symbol they fall in.
        var rows: std.StringArrayHashMapUnmanaged(Row) = .empty;
        defer rows.deinit(self.gpa);
        var unknown = Row{ .name = "(no symbol)", .addr = 0, .insns = 0, .runs = 0, .entries = 0, .blocks = 0 };
        for (self.blocks.keys(), self.blocks.values()) |pc, e| {
            const sym = find(syms.items, pc);
            if (sym) |sy| {
                const r = try rows.getOrPut(self.gpa, sy.name);
                if (!r.found_existing) r.value_ptr.* = .{ .name = sy.name, .addr = sy.addr, .insns = 0, .runs = 0, .entries = 0, .blocks = 0 };
                r.value_ptr.insns += e.insns;
                r.value_ptr.runs += e.runs;
                if (pc == sy.addr) r.value_ptr.entries += e.runs;
                r.value_ptr.blocks += 1;
            } else {
                unknown.insns += e.insns;
                unknown.runs += e.runs;
                unknown.blocks += 1;
            }
        }
        var list: std.ArrayList(Row) = .empty;
        defer list.deinit(self.gpa);
        for (rows.values()) |r| try list.append(self.gpa, r);
        if (unknown.blocks > 0) try list.append(self.gpa, unknown);
        std.mem.sort(Row, list.items, {}, struct {
            fn lt(_: void, a: Row, b: Row) bool {
                return a.insns > b.insns;
            }
        }.lt);

        try w.print("profile: {d} instructions in {d} block(s)", .{ self.total, self.blocks.count() });
        if (syms.items.len == 0) try w.writeAll(" (the image has no symbols)");
        try w.writeAll("\n");
        // "entries" is runs of the block at the function's address, so it
        // is the call count for a function entered at its first
        // instruction; "runs" counts every block of it, which a loop
        // inflates. Both, rather than one that is sometimes wrong.
        try w.writeAll("     insns     share  blocks     entries   block runs  function\n");
        for (list.items, 0..) |r, i| {
            if (i == top) {
                try w.print("  ... and {d} more\n", .{list.items.len - top});
                break;
            }
            try w.print("{d:>10}  {d:>6.2}%  {d:>6}  {d:>10}  {d:>11}  {s}", .{
                r.insns,
                if (self.total == 0) 0 else 100.0 * @as(f64, @floatFromInt(r.insns)) / @as(f64, @floatFromInt(self.total)),
                r.blocks,
                r.entries,
                r.runs,
                r.name,
            });
            if (r.addr != 0) try w.print(" (0x{x:0>8})", .{r.addr});
            try w.writeByte('\n');
        }

        // The hottest blocks, with the function each is in.
        var hot: std.ArrayList(struct { pc: u64, e: Entry }) = .empty;
        defer hot.deinit(self.gpa);
        for (self.blocks.keys(), self.blocks.values()) |pc, e| try hot.append(self.gpa, .{ .pc = pc, .e = e });
        std.mem.sort(@TypeOf(hot.items[0]), hot.items, {}, struct {
            fn lt(_: void, a: @TypeOf(hot.items[0]), b: @TypeOf(hot.items[0])) bool {
                return a.e.insns > b.e.insns;
            }
        }.lt);
        try w.writeAll("the hottest blocks (runs, not calls):\n");
        for (hot.items, 0..) |h, i| {
            if (i == @min(top, 10)) break;
            const sym = find(syms.items, h.pc);
            try w.print("{d:>10}  {d:>6.2}%  {d:>11}  0x{x:0>8}  {s}", .{
                h.e.insns,
                if (self.total == 0) 0 else 100.0 * @as(f64, @floatFromInt(h.e.insns)) / @as(f64, @floatFromInt(self.total)),
                h.e.runs,
                h.pc,
                if (sym) |s| s.name else "(no symbol)",
            });
            if (sym) |s| if (h.pc > s.addr) try w.print("+0x{x}", .{h.pc - s.addr});
            try w.print("  ({d} insns/run)\n", .{h.e.per_run});
        }
        try w.flush();
    }

    /// The symbol `pc` falls inside.
    fn find(syms: []const loader.Image.Symbol, pc: u64) ?loader.Image.Symbol {
        var lo: usize = 0;
        var hi: usize = syms.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (syms[mid].addr <= pc) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const s = syms[lo - 1];
        return if (pc < s.addr + s.size) s else null;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "the profile attributes blocks to the function they are in" {
    var p = Profile.init(testing.allocator);
    defer p.deinit();
    p.visit(0x1000, 10); // in `work`
    p.visit(0x1000, 10);
    p.visit(0x1010, 5); // also in `work`
    p.visit(0x2000, 1); // in `idle`
    p.visit(0x9000, 3); // nowhere
    try testing.expectEqual(29, p.total);
    const syms = [_]loader.Image.Symbol{
        .{ .name = "work", .addr = 0x1000, .size = 0x40 },
        .{ .name = "idle", .addr = 0x2000, .size = 0x10 },
    };
    try testing.expectEqualStrings("work", Profile.find(&syms, 0x1010).?.name);
    try testing.expectEqualStrings("idle", Profile.find(&syms, 0x2000).?.name);
    try testing.expect(Profile.find(&syms, 0x1040) == null);
    try testing.expect(Profile.find(&syms, 0x900) == null);
}
