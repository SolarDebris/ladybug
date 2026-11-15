//! The 24Kc's joint TLB (PLAN.md M13, MIPS-3): 16 entries, each mapping
//! an even/odd pair of pages of the size its PageMask gives, as QEMU's
//! r4k TLB has them (target/mips/tcg/sysemu/tlb_helper.c) -- which is
//! what tests/firmware/mips t_tlb records.

const std = @import("std");

pub const ENTRIES = 16;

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
    /// QEMU's Random: a linear congruential generator, never the same
    /// index twice running. Process-wide statics in QEMU, so a reset
    /// keeps them.
    seed: u32 = 1,
    prev: u32 = 0,

    pub const Miss = enum { refill, invalid, modified };

    pub const Hit = struct { pa: u32, index: u32 };

    /// Translate `va` for ASID `asid`: the physical address, or why not.
    pub fn lookup(self: *const Tlb, va: u32, asid: u32, store: bool) union(enum) { hit: Hit, miss: Miss } {
        for (self.e, 0..) |en, i| {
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

    /// TLBP: the matching entry's index, or null.
    pub fn probe(self: *const Tlb, entryhi: u32) ?u32 {
        const va = entryhi & ~@as(u32, 0x1fff);
        for (self.e, 0..) |en, i| {
            if (en.matches(va, entryhi & 0xff)) return @intCast(i);
        }
        return null;
    }

    /// TLBWI/TLBWR: entry `i` from EntryHi, EntryLo0/1 and PageMask.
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
    try testing.expectEqual(@as(?u32, 3), t.probe(0x0040_0005));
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
