//! The 24Kc's joint TLB (PLAN.md M13, MIPS-3): 16 entries, each mapping
//! an even/odd pair of pages of the size its PageMask gives, as QEMU's
//! r4k TLB has them (target/mips/tcg/sysemu/tlb_helper.c) -- which is
//! what tests/firmware/mips t_tlb records.

const std = @import("std");

pub const ENTRIES = 16;
/// QEMU's MIPS_TLB_MAX: the entries and the shadows behind them.
pub const MAX = 128;

/// EntryHi's writable bits: VPN2 (31:13) and the ASID (7:0).
pub const ENTRYHI_MASK: u32 = 0xffff_e0ff;
/// EntryLo's writable bits: PFN (25:6), C, D, V, G.
pub const ENTRYLO_MASK: u32 = 0x03ff_ffff;
/// PageMask's writable bits.
pub const PAGEMASK_MASK: u32 = 0x1fff_e000;

pub const Entry = extern struct {
    /// VPN2 (EntryHi & ~0x1fff, not reduced by the mask) and the ASID.
    vpn2: u32 = 0,
    asid: u32 = 0,
    pagemask: u32 = 0,
    /// EntryLo0/1 without G: PFN, C, D, V.
    lo: [2]u32 = .{ 0, 0 },
    g: u32 = 0,

    /// The address bits within the pair (the page and the even/odd bit).
    fn pairMask(self: Entry) u32 {
        return self.pagemask | 0x1fff;
    }

    pub fn matches(self: Entry, va: u32, asid: u32) bool {
        const m = self.pairMask();
        return (self.vpn2 & ~m) == (va & ~m) and (self.g != 0 or self.asid == asid);
    }

    /// The first and last address the pair maps.
    pub fn span(self: Entry) struct { lo: u32, hi: u32 } {
        const m = self.pairMask();
        return .{ .lo = self.vpn2 & ~m, .hi = (self.vpn2 & ~m) | m };
    }
};

pub const Tlb = extern struct {
    e: [ENTRIES]Entry = @splat(.{}),
    /// QEMU keeps an entry TLBWR replaces as a shadow behind the 16, which
    /// still translates "as long as the guest can not tell that it's
    /// there" -- until a TLBWI changes a mapping, a TLBR, or a TLBP that
    /// finds one. Software sees it all the same: a store hits a page a
    /// real 24Kc would have taken a refill for.
    shadow: [MAX - ENTRIES]Entry = @splat(.{}),
    shadows: u32 = 0,
    /// QEMU's Random: a linear congruential generator, never the same
    /// index twice running. Process-wide statics in QEMU, so a reset
    /// keeps them.
    seed: u32 = 1,
    prev: u32 = 0,

    pub const Miss = enum { refill, invalid, modified };

    pub const Hit = struct { pa: u32, index: u32 };

    /// Translate `va` for ASID `asid`: the physical address, or why not.
    pub fn lookup(self: *const Tlb, va: u32, asid: u32, store: bool) union(enum) { hit: Hit, miss: Miss } {
        for (self.inUse(), 0..) |en, i| {
            if (!en.matches(va, asid)) continue;
            const m = en.pairMask();
            const odd: u1 = @intFromBool(va & m & ~(m >> 1) != 0);
            const lo = en.lo[odd];
            if (lo & 2 == 0) return .{ .miss = .invalid };
            if (store and lo & 4 == 0) return .{ .miss = .modified };
            const pfn = (lo >> 6) & 0xf_ffff;
            return .{ .hit = .{ .pa = (pfn << 12) | (va & (m >> 1)), .index = @intCast(i) } };
        }
        return .{ .miss = .refill };
    }

    /// The entries, then the shadows: the order lookups go in.
    pub fn inUseEntries(self: *const Tlb) []const Entry {
        return self.inUse();
    }

    fn inUse(self: *const Tlb) []const Entry {
        const all: *const [MAX]Entry = @ptrCast(&self.e);
        return all[0 .. ENTRIES + self.shadows];
    }

    /// Drop the shadows from `first` on; they are returned, for remapping
    /// the pages they mapped (valid until the next TLB write).
    pub fn dropShadows(self: *Tlb, first: u32) []const Entry {
        if (first >= self.shadows) return &.{};
        const gone = self.shadow[first..self.shadows];
        self.shadows = first;
        return gone;
    }

    /// TLBP: the matching entry's index, or null -- and on a miss, any
    /// shadow that matches goes, with those after it.
    pub fn probe(self: *Tlb, entryhi: u32) struct { index: ?u32, dropped: []const Entry } {
        const va = entryhi & ~@as(u32, 0x1fff);
        for (self.e, 0..) |en, i| {
            if (en.matches(va, entryhi & 0xff)) return .{ .index = @intCast(i), .dropped = &.{} };
        }
        for (self.shadow[0..self.shadows], 0..) |en, i| {
            if (en.matches(va, entryhi & 0xff)) return .{ .index = null, .dropped = self.dropShadows(@intCast(i)) };
        }
        return .{ .index = null, .dropped = &.{} };
    }

    /// TLBWR: entry `i`, the one it replaces kept as a shadow if there is
    /// room and it could be in use (global, or the current ASID's).
    pub fn writeRandom(self: *Tlb, i: u32, entryhi: u32, lo0: u32, lo1: u32, pagemask: u32) void {
        const old = self.e[i % ENTRIES];
        if ((old.g != 0 or old.asid == entryhi & 0xff) and self.shadows < self.shadow.len) {
            self.shadow[self.shadows] = old;
            self.shadows += 1;
        }
        self.write(i, entryhi, lo0, lo1, pagemask);
    }

    /// TLBWI: entry `i`; unless the write only upgrades the entry's
    /// permissions, every shadow goes (returned).
    pub fn writeIndexed(self: *Tlb, i: u32, entryhi: u32, lo0: u32, lo1: u32, pagemask: u32) []const Entry {
        const old = self.e[i % ENTRIES];
        const vpn = entryhi & ~@as(u32, 0x1fff);
        const g = lo0 & lo1 & 1;
        const lost = struct {
            fn bit(was: u32, now: u32, m: u32) bool {
                return was & m != 0 and now & m == 0;
            }
        }.bit;
        const changed = old.vpn2 != vpn or old.asid != entryhi & 0xff or old.g != g or
            lost(old.lo[0], lo0, 2) or lost(old.lo[0], lo0, 4) or lost(old.lo[1], lo1, 2) or lost(old.lo[1], lo1, 4);
        const gone = if (changed) self.dropShadows(0) else &.{};
        self.write(i, entryhi, lo0, lo1, pagemask);
        return gone;
    }

    /// Entry `i` from EntryHi, EntryLo0/1 and PageMask.
    pub fn write(self: *Tlb, i: u32, entryhi: u32, lo0: u32, lo1: u32, pagemask: u32) void {
        self.e[i % ENTRIES] = .{
            .vpn2 = entryhi & ~@as(u32, 0x1fff),
            .asid = entryhi & 0xff,
            .pagemask = pagemask,
            .lo = .{ lo0 & ~@as(u32, 1), lo1 & ~@as(u32, 1) },
            .g = lo0 & lo1 & 1,
        };
    }

    /// TLBR: EntryHi, EntryLo0, EntryLo1 and PageMask of entry `i`.
    pub fn read(self: *const Tlb, i: u32) [4]u32 {
        const en = self.e[i % ENTRIES];
        return .{ en.vpn2 | en.asid, en.lo[0] | en.g, en.lo[1] | en.g, en.pagemask };
    }

    /// The next Random, in [wired, 15]: QEMU's cpu_mips_get_random.
    pub fn random(self: *Tlb, wired: u32) u32 {
        const n = ENTRIES - wired;
        if (n <= 1) return ENTRIES - 1;
        while (true) {
            self.seed = self.seed *% 1103515245 +% 12345;
            const idx = (self.seed >> 16) % n + wired;
            if (idx != self.prev) {
                self.prev = idx;
                return idx;
            }
        }
    }
};

const testing = std.testing;

test "Random follows QEMU's sequence" {
    var t: Tlb = .{};
    // tests/firmware/mips/expected/eb/t_tlb.uart: 6, e, 1, b with Wired 0,
    // then f, e, f, c with Wired 12.
    for ([_]u32{ 6, 0xe, 1, 0xb }) |want| try testing.expectEqual(want, t.random(0));
    for ([_]u32{ 0xf, 0xe, 0xf, 0xc }) |want| try testing.expectEqual(want, t.random(12));
}

test "a pair of 4K pages: even, odd, ASID, global, invalid, clean" {
    var t: Tlb = .{};
    // PFN 0x200 C=2 D V, and PFN 0x201 C=2 V (clean).
    t.write(3, 0x0040_0005, 0x8016, 0x8052, 0);
    try testing.expectEqual(@as(u32, 0x200123), t.lookup(0x0040_0123, 5, false).hit.pa);
    try testing.expectEqual(@as(u32, 0x201ffc), t.lookup(0x0040_1ffc, 5, false).hit.pa);
    try testing.expectEqual(Tlb.Miss.refill, t.lookup(0x0040_0000, 6, false).miss);
    try testing.expectEqual(Tlb.Miss.modified, t.lookup(0x0040_1000, 5, true).miss);
    try testing.expectEqual(@as(?u32, 3), t.probe(0x0040_0005).index);
    try testing.expectEqual([4]u32{ 0x0040_0005, 0x8016, 0x8052, 0 }, t.read(3));
    t.write(4, 0x0060_0009, 0x8017, 0x8057, 0);
    try testing.expectEqual(@as(u32, 0x200000), t.lookup(0x0060_0000, 6, false).hit.pa);
    t.write(5, 0x0080_0006, 0x8014, 0x8054, 0);
    try testing.expectEqual(Tlb.Miss.invalid, t.lookup(0x0080_0000, 6, false).miss);
}

test "16K pages: the odd page of a 32K pair" {
    var t: Tlb = .{};
    t.write(6, 0x0100_0005, (0x400 << 6) | 0x16, (0x404 << 6) | 0x16, 0x6000);
    try testing.expectEqual(@as(u32, 0x405000), t.lookup(0x0100_5000, 5, false).hit.pa);
    try testing.expectEqual(@as(u32, 0x403ffc), t.lookup(0x0100_3ffc, 5, false).hit.pa);
}

test "TLBWR shadows the entry it replaces; TLBWI and TLBP drop shadows" {
    var t: Tlb = .{};
    t.write(2, 0x0040_0005, 0x8016, 0x8052, 0);
    t.writeRandom(2, 0x0060_0005, 0x8016, 0x8056, 0);
    // The old mapping still translates, behind the new one.
    try testing.expectEqual(@as(u32, 0x200123), t.lookup(0x0040_0123, 5, false).hit.pa);
    try testing.expectEqual(@as(u32, 1), t.shadows);
    // A probe that misses the 16 but finds the shadow drops it.
    try testing.expectEqual(@as(?u32, null), t.probe(0x0040_0005).index);
    try testing.expectEqual(Tlb.Miss.refill, t.lookup(0x0040_0123, 5, false).miss);
    // Not a shadow when the entry is another ASID's and not global.
    t.writeRandom(2, 0x0080_0006, 0x8016, 0x8056, 0);
    try testing.expectEqual(@as(u32, 0), t.shadows);
    t.writeRandom(2, 0x00a0_0006, 0x8016, 0x8056, 0);
    try testing.expectEqual(@as(u32, 1), t.shadows);
    // A TLBWI that only adds permission keeps them; one that moves a page drops them.
    try testing.expectEqual(@as(usize, 0), t.writeIndexed(2, 0x00a0_0006, 0x8016, 0x8056, 0).len);
    try testing.expectEqual(@as(usize, 1), t.writeIndexed(2, 0x00c0_0006, 0x8016, 0x8056, 0).len);
    try testing.expectEqual(@as(u32, 0), t.shadows);
}
