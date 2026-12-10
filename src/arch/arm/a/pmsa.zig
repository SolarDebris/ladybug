//! The R profile's Memory Protection Unit (PLAN.md M33 FT-2): PMSAv7 as
//! the Cortex-R5 has it, in CP15 c6 -- DRBAR, DRSR and DRACR of the region
//! RGNR selects -- and the lookup every access goes through, as QEMU 11
//! models them (target/arm/ptw.c's get_phys_addr_pmsav7 and
//! get_phys_addr_pmsav7_default for a core that is not M-profile;
//! helper.c's pmsav7_cp_reginfo).
//!
//! The registers and the lookup only: whether an access is refused, and
//! what a refusal becomes, is the core's (cpu.zig).

const std = @import("std");

/// The most regions a modelled core has (QEMU's Cortex-R5: 16).
pub const MAX_REGIONS = 16;

/// Access permissions, as a bit set.
pub const R: u3 = 1;
pub const W: u3 = 2;
pub const X: u3 = 4;

/// Why a lookup refused, as QEMU's ARMMMUFaultInfo type: a region's
/// permission, or no region and no background (DFSR/IFSR 0x0d and 0x00,
/// arm_fi_to_sfsc's codes for level 1).
pub const Fault = enum { permission, background };

pub const FS_PERMISSION: u32 = 0x0d;
pub const FS_BACKGROUND: u32 = 0x00;

/// What a lookup found.
pub const Result = struct {
    /// The permissions the access has (a refused access's kind is not in
    /// them), or a background fault: no region and no background map.
    prot: u3,
    background_fault: bool = false,
};

/// The SCTLR bits the lookup reads.
pub const SCTLR_M: u32 = 1 << 0;
pub const SCTLR_V: u32 = 1 << 13;
pub const SCTLR_BR: u32 = 1 << 17;

pub const Mpu = extern struct {
    drbar: [MAX_REGIONS]u32 = @splat(0),
    drsr: [MAX_REGIONS]u32 = @splat(0),
    dracr: [MAX_REGIONS]u32 = @splat(0),
    rgnr: u32 = 0,

    /// The register of the region RGNR selects (`reg` 0 DRBAR, 2 DRSR,
    /// 4 DRACR: c6, c1's opc2), as QEMU's pmsav7_read; zero past the
    /// implemented regions.
    pub fn readRegion(self: *const Mpu, regions: u8, reg: u32) u32 {
        const n = self.rgnr;
        if (n >= regions or n >= MAX_REGIONS) return 0;
        return switch (reg) {
            0 => self.drbar[n],
            2 => self.drsr[n],
            4 => self.dracr[n],
            else => 0,
        };
    }

    /// pmsav7_write: the whole word, as written.
    pub fn writeRegion(self: *Mpu, regions: u8, reg: u32, v: u32) void {
        const n = self.rgnr;
        if (n >= regions or n >= MAX_REGIONS) return;
        switch (reg) {
            0 => self.drbar[n] = v,
            2 => self.drsr[n] = v,
            4 => self.dracr[n] = v,
            else => {},
        }
    }

    /// pmsav7_rgnr_write: a region past the last implemented is ignored.
    pub fn writeRgnr(self: *Mpu, regions: u8, v: u32) void {
        if (v < regions) self.rgnr = v;
    }

    /// The permissions of an access at `addr` (QEMU's get_phys_addr_pmsav7
    /// on an A/R-profile core). `sctlr` says whether the MPU is on (M),
    /// whether the privileged have the background map (BR) and whether
    /// the high vectors are executable (V).
    pub fn lookup(self: *const Mpu, regions: u8, addr: u32, sctlr: u32, priv: bool) Result {
        if (sctlr & SCTLR_M == 0) return .{ .prot = defaultMap(addr, sctlr) };
        const n = self.hit(regions, addr) orelse {
            if (!priv or sctlr & SCTLR_BR == 0) return .{ .prot = 0, .background_fault = true };
            return .{ .prot = defaultMap(addr, sctlr) };
        };
        const ap = (self.dracr[n] >> 8) & 7;
        const xn = (self.dracr[n] >> 12) & 1 != 0;
        // AP 7 is reserved on the R profile: no access, as QEMU decodes it.
        var prot: u3 = if (priv) switch (ap) {
            1, 2, 3 => R | W | X,
            5, 6 => R | X,
            else => 0,
        } else switch (ap) {
            3 => R | W | X,
            2, 6 => R | X,
            else => 0,
        };
        if (xn) prot &= ~X;
        return .{ .prot = prot };
    }

    /// The highest enabled region holding `addr` whose subregion there is
    /// not disabled.
    fn hit(self: *const Mpu, regions: u8, addr: u32) ?usize {
        var n: usize = @min(regions, MAX_REGIONS);
        while (n > 0) {
            n -= 1;
            const drsr = self.drsr[n];
            if (drsr & 1 == 0) continue;
            const f: u6 = @intCast((drsr >> 1) & 0x1f);
            if (f == 0) continue;
            const rsize: u6 = f + 1;
            const rmask: u64 = (@as(u64, 1) << rsize) - 1;
            const base: u64 = self.drbar[n];
            if (base & rmask != 0) continue;
            if (addr < base or addr > base + rmask) continue;
            // Regions of 256 bytes and up have eight subregions.
            if (rsize >= 8) {
                const snd: u5 = @intCast(((addr - base) >> (rsize - 3)) & 7);
                if ((drsr >> (@as(u5, snd) + 8)) & 1 != 0) continue;
            }
            return n;
        }
        return null;
    }

    /// Does every byte of the 4 KiB page at `page` get the same answer?
    /// True when no enabled region has an edge inside it, nor a disabled
    /// subregion smaller than it. Conservative: a false only keeps the page
    /// off the fast path.
    pub fn uniform(self: *const Mpu, regions: u8, page: u32, sctlr: u32) bool {
        if (sctlr & SCTLR_M == 0) return true;
        const lo: u64 = page;
        const hi: u64 = lo + 0xfff;
        for (0..@min(regions, MAX_REGIONS)) |n| {
            const drsr = self.drsr[n];
            if (drsr & 1 == 0) continue;
            const f: u6 = @intCast((drsr >> 1) & 0x1f);
            if (f == 0) continue;
            const rsize: u6 = f + 1;
            const base: u64 = self.drbar[n];
            const last = base + (@as(u64, 1) << rsize) - 1;
            if (base & ((@as(u64, 1) << rsize) - 1) != 0) continue;
            if (base > hi or last < lo) continue;
            if (base > lo or last < hi) return false;
            if (rsize >= 8 and rsize - 3 < 12 and drsr & 0xff00 != 0) return false;
        }
        return true;
    }
};

/// The default memory map's permissions on the A and R profiles
/// (get_phys_addr_pmsav7_default): everything readable and writable, the
/// low half executable, and 0xf0000000 up only with the high vectors.
pub fn defaultMap(addr: u32, sctlr: u32) u3 {
    if (addr < 0x8000_0000) return R | W | X;
    if (addr >= 0xf000_0000 and sctlr & SCTLR_V != 0) return R | W | X;
    return R | W;
}

const testing = std.testing;

/// A region through the registers, as firmware writes it.
fn set(m: *Mpu, n: u32, base: u32, size_field: u32, srd: u32, ap: u32, xn: bool) void {
    m.writeRgnr(16, n);
    m.writeRegion(16, 0, base);
    m.writeRegion(16, 2, (srd << 8) | (size_field << 1) | 1);
    m.writeRegion(16, 4, (@as(u32, @intFromBool(xn)) << 12) | (ap << 8));
}

test "PMSAv7-R: the default map with the MPU off, and its execute-never" {
    const m: Mpu = .{};
    try testing.expectEqual(R | W | X, m.lookup(16, 0x0010_0000, 0, true).prot);
    try testing.expectEqual(R | W, m.lookup(16, 0x8000_0000, 0, true).prot);
    try testing.expectEqual(R | W, m.lookup(16, 0xffff_0000, 0, false).prot);
    try testing.expectEqual(R | W | X, m.lookup(16, 0xffff_0000, SCTLR_V, false).prot);
    try testing.expectEqual(R | W, m.lookup(16, 0xe000_0000, SCTLR_V, false).prot);
}

test "PMSAv7-R: the highest region wins, AP and XN decide, AP 7 is no access" {
    var m: Mpu = .{};
    set(&m, 0, 0x0000_0000, 27, 0, 3, false); // 256 MiB, full access
    set(&m, 1, 0x0020_0000, 11, 0, 5, true); // 4 KiB, privileged read-only, XN
    set(&m, 2, 0x0030_0000, 11, 0, 7, false); // reserved AP
    const on = SCTLR_M;
    try testing.expectEqual(R | W | X, m.lookup(16, 0x0010_0000, on, false).prot);
    try testing.expectEqual(R, m.lookup(16, 0x0020_0010, on, true).prot);
    try testing.expectEqual(@as(u3, 0), m.lookup(16, 0x0020_0010, on, false).prot);
    try testing.expectEqual(@as(u3, 0), m.lookup(16, 0x0030_0000, on, true).prot);
    // Outside every region: a background fault, unless privileged with BR.
    try testing.expect(m.lookup(16, 0x2000_0000, on, true).background_fault);
    try testing.expectEqual(R | W | X, m.lookup(16, 0x2000_0000, on | SCTLR_BR, true).prot);
    try testing.expect(m.lookup(16, 0x2000_0000, on | SCTLR_BR, false).background_fault);
    try testing.expectEqual(R | W, m.lookup(16, 0x9000_0000, on | SCTLR_BR, true).prot);
    // The registers read back as written; RGNR past the last is ignored.
    m.writeRgnr(16, 1);
    try testing.expectEqual(@as(u32, 0x0020_0000), m.readRegion(16, 0));
    try testing.expectEqual(@as(u32, 0x1500), m.readRegion(16, 4));
    m.writeRgnr(16, 16);
    try testing.expectEqual(@as(u32, 1), m.rgnr);
}

test "PMSAv7-R: subregions, a misaligned base, a zero size, uniform pages" {
    var m: Mpu = .{};
    set(&m, 0, 0x0000_0000, 27, 0, 3, false);
    // 8 KiB at 0x00400000, 1 KiB subregions, the second disabled, RO for all.
    set(&m, 3, 0x0040_0000, 12, 0b10, 6, false);
    const on = SCTLR_M;
    try testing.expectEqual(R | X, m.lookup(16, 0x0040_0000, on, false).prot);
    try testing.expectEqual(R | W | X, m.lookup(16, 0x0040_0400, on, false).prot);
    try testing.expectEqual(R | X, m.lookup(16, 0x0040_0800, on, false).prot);
    try testing.expect(!m.uniform(16, 0x0040_0000, on));
    try testing.expect(m.uniform(16, 0x0050_0000, on));
    // A 4 KiB region at a 1 KiB boundary, and a zero size: neither matches.
    set(&m, 4, 0x0060_0400, 11, 0, 0, false);
    set(&m, 5, 0x0060_0000, 0, 0, 0, false);
    try testing.expectEqual(R | W | X, m.lookup(16, 0x0060_0400, on, true).prot);
}
