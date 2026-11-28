//! Comparison logging (CmpLog, PLAN.md M28 FZ-3): the operand values of
//! the compares one run made, for an input-to-state mutator.
//!
//! The interpreter fills it while `Env.cmplog` is set: every `brcond`,
//! `setcond` and `movcond` on i32/i64 logs its two operands. That is a
//! compare-and-branch on RISC-V, MIPS and Xtensa, and the carry of a
//! flag-setting compare on the M profile and A32 (`setcond geu a, x` on
//! the operands themselves). Where a compare tests a result -- the Z
//! flag's `res == 0`, A64's carry `res <= a` for SUBS, which it lifts as
//! `a + ~x + 1` -- the operands the result was computed from are logged
//! too: the log remembers, for the temps a block's `sub`, `add` and
//! `bit_not` write, what they were computed from (`Origin`).
//!
//! Function compares (memcmp, strcmp, ...) are logged by the fuzzer at
//! the function's entry, as two byte strings (`addBytes`).
//!
//! Deduplicated, and bounded: a run that compares more distinct pairs
//! than the table holds counts the rest as `dropped`.

const std = @import("std");

/// One logged compare: two values of `size` bytes (4 or 8, the IR type's
/// width; the values may well be narrower).
pub const Pair = struct {
    a: u64,
    b: u64,
    size: u8,
    /// The guest instruction that compared them.
    pc: u64,
};

/// One function compare: up to `max_bytes` of each buffer.
pub const Bytes = struct {
    pub const max_bytes = 32;
    a: [max_bytes]u8 = @splat(0),
    a_len: u8 = 0,
    b: [max_bytes]u8 = @splat(0),
    b_len: u8 = 0,
    pc: u64 = 0,
    /// A string compare: each buffer ended at its NUL (which is not in
    /// it, but was compared too).
    string: bool = false,

    pub fn left(self: *const Bytes) []const u8 {
        return self.a[0..self.a_len];
    }
    pub fn right(self: *const Bytes) []const u8 {
        return self.b[0..self.b_len];
    }
};

pub const Log = struct {
    pub const max_pairs = 512;
    pub const max_bytes = 64;
    const seen_slots = 2048;
    const origin_slots = 64;
    /// Distinct pairs one compare (by pc) may log: a loop's counter
    /// compared on every iteration (a boot's memset) would fill the table
    /// before the code that reads the input runs.
    pub const per_site = 16;
    const site_slots = 1024;

    pairs: [max_pairs]Pair = undefined,
    n_pairs: usize = 0,
    bytes: [max_bytes]Bytes = undefined,
    n_bytes: usize = 0,
    /// Distinct compares the table had no room for.
    dropped: u64 = 0,
    /// Hashes of the pairs and byte strings logged, for deduplication
    /// (0: empty).
    seen: [seen_slots]u64 = @splat(0),
    /// What a temp of the current block was computed from, by temp index
    /// (direct-mapped; cleared at each block's start).
    origin: [origin_slots]Origin = @splat(.{}),
    /// Pairs logged per compare site: (pc + 1, count), open-addressed.
    sites: [site_slots]struct { pc: u64 = 0, n: u32 = 0 } = @splat(.{}),

    pub const Origin = struct {
        /// The temp index + 1 (0: empty).
        tag: u32 = 0,
        kind: enum { none, not, pair } = .none,
        a: u64 = 0,
        b: u64 = 0,
    };

    pub fn reset(self: *Log) void {
        self.n_pairs = 0;
        self.n_bytes = 0;
        self.dropped = 0;
        self.seen = @splat(0);
        self.origin = @splat(.{});
        self.sites = @splat(.{});
    }

    pub fn items(self: *const Log) []const Pair {
        return self.pairs[0..self.n_pairs];
    }

    pub fn byteItems(self: *const Log) []const Bytes {
        return self.bytes[0..self.n_bytes];
    }

    /// A block starts: the temps of the last one mean nothing now.
    pub fn newBlock(self: *Log) void {
        self.origin = @splat(.{});
    }

    /// Record a compare of `a` and `b`, `size` bytes wide. Equal operands
    /// are not logged: there is nothing to replace one with.
    pub fn add(self: *Log, a: u64, b: u64, size: u8, pc: u64) void {
        if (a == b) return;
        var h = std.hash.Wyhash.init(size);
        h.update(std.mem.asBytes(&a));
        h.update(std.mem.asBytes(&b));
        if (!self.markSeen(h.final())) return;
        if (self.n_pairs == max_pairs or !self.siteRoom(pc)) {
            self.dropped += 1;
            return;
        }
        self.pairs[self.n_pairs] = .{ .a = a, .b = b, .size = size, .pc = pc };
        self.n_pairs += 1;
    }

    /// Record a function compare of two buffers (each cut to `max_bytes`).
    pub fn addBytes(self: *Log, a: []const u8, b: []const u8, pc: u64, string: bool) void {
        const la = @min(a.len, Bytes.max_bytes);
        const lb = @min(b.len, Bytes.max_bytes);
        if (std.mem.eql(u8, a[0..la], b[0..lb])) return;
        var h = std.hash.Wyhash.init(0xb7e5);
        h.update(a[0..la]);
        h.update(&.{0xff});
        h.update(b[0..lb]);
        if (!self.markSeen(h.final())) return;
        if (self.n_bytes == max_bytes) {
            self.dropped += 1;
            return;
        }
        var e = Bytes{ .a_len = @intCast(la), .b_len = @intCast(lb), .pc = pc, .string = string };
        @memcpy(e.a[0..la], a[0..la]);
        @memcpy(e.b[0..lb], b[0..lb]);
        self.bytes[self.n_bytes] = e;
        self.n_bytes += 1;
    }

    /// Can the compare at `pc` log another pair? Counts it if so.
    fn siteRoom(self: *Log, pc: u64) bool {
        const key = pc +% 1;
        var i: usize = @intCast((key *% 0x9e37_79b9_7f4a_7c15) >> 54);
        for (0..site_slots) |_| {
            const s = &self.sites[i];
            if (s.pc == key or s.pc == 0) {
                s.pc = key;
                if (s.n >= per_site) return false;
                s.n += 1;
                return true;
            }
            i = (i + 1) & (site_slots - 1);
        }
        return false;
    }

    /// False if `hash` was logged already (or the set is full: a run with
    /// that many distinct compares has more than the table holds anyway).
    fn markSeen(self: *Log, hash: u64) bool {
        const hv = hash | 1;
        var i: usize = @intCast(hv & (seen_slots - 1));
        for (0..seen_slots) |_| {
            if (self.seen[i] == hv) return false;
            if (self.seen[i] == 0) {
                self.seen[i] = hv;
                return true;
            }
            i = (i + 1) & (seen_slots - 1);
        }
        self.dropped += 1;
        return false;
    }

    fn slot(self: *Log, temp: usize) *Origin {
        return &self.origin[temp & (origin_slots - 1)];
    }

    pub fn originOf(self: *Log, temp: usize) ?Origin {
        const o = self.slot(temp).*;
        if (o.tag != temp + 1 or o.kind == .none) return null;
        return o;
    }

    /// Temp `dst` now holds a value of no interest.
    pub fn clearOrigin(self: *Log, dst: usize) void {
        const s = self.slot(dst);
        if (s.tag == dst + 1) s.* = .{};
    }

    pub fn setNot(self: *Log, dst: usize, x: u64) void {
        self.slot(dst).* = .{ .tag = @intCast(dst + 1), .kind = .not, .a = x };
    }

    pub fn setPair(self: *Log, dst: usize, a: u64, b: u64) void {
        self.slot(dst).* = .{ .tag = @intCast(dst + 1), .kind = .pair, .a = a, .b = b };
    }
};

const testing = std.testing;

test "pairs are deduplicated, equal operands skipped, and the overflow counted" {
    var log: Log = .{};
    log.add(1, 2, 4, 0x100);
    log.add(1, 2, 4, 0x200);
    log.add(1, 2, 8, 0x200);
    log.add(5, 5, 4, 0x300);
    try testing.expectEqual(2, log.items().len);
    try testing.expectEqual(0x100, log.items()[0].pc);
    // One site logs at most `per_site` pairs.
    for (0..100) |i| log.add(1000 + i, 7, 4, 0x500);
    try testing.expectEqual(2 + Log.per_site, log.items().len);
    try testing.expectEqual(100 - Log.per_site, log.dropped);
    for (0..Log.max_pairs) |i| log.add(5000 + i, 7, 4, 0x1000 + 2 * i);
    try testing.expectEqual(Log.max_pairs, log.items().len);
    log.reset();
    try testing.expectEqual(0, log.items().len);
    log.add(1, 2, 4, 0x100);
    try testing.expectEqual(1, log.items().len);
}

test "byte compares keep both buffers" {
    var log: Log = .{};
    log.addBytes("\x00\x00\x00", "abc", 0x40, false);
    log.addBytes("abc", "abc", 0x40, false);
    log.addBytes("\x00\x00\x00", "abc", 0x44, false);
    try testing.expectEqual(1, log.byteItems().len);
    try testing.expectEqualStrings("abc", log.byteItems()[0].right());
}

test "origins are per temp and forgotten at a new block" {
    var log: Log = .{};
    log.setPair(3, 10, 20);
    try testing.expectEqual(10, log.originOf(3).?.a);
    try testing.expectEqual(null, log.originOf(3 + 64));
    log.newBlock();
    try testing.expectEqual(null, log.originOf(3));
}
