//! ARMv8-R AArch32's Memory Protection Units (PLAN.md M33 FT-2 stage 3):
//! PMSAv8-32 as the Cortex-R52 has it -- the EL1 MPU (PRBAR, PRLAR of the
//! region PRSELR selects, or of PRBARn/PRLARn directly) and the EL2 MPU
//! (HPRBAR, HPRLAR, HPRSELR, HPRENR) -- and the lookup every access goes
//! through, as QEMU 11 models them (target/arm/ptw.c's pmsav8_mpu_lookup
//! and get_phys_addr_pmsav7_default for a core that is not M-profile,
//! get_phys_addr_twostage's combination; helper.c's pmsav8r_cp_reginfo).
//!
//! The registers and the lookup only: which regime an access is in, and
//! what a refusal becomes, are the core's (cpu.zig).

const std = @import("std");

/// The most regions a modelled MPU has (QEMU's Cortex-R52: 16 at each EL).
pub const MAX_REGIONS = 16;

/// Access permissions, as a bit set (pmsa.zig's).
pub const R: u3 = 1;
pub const W: u3 = 2;
pub const X: u3 = 4;

/// The SCTLR/HSCTLR bits the lookup reads.
pub const SCTLR_M: u32 = 1 << 0;
pub const SCTLR_V: u32 = 1 << 13;
pub const SCTLR_BR: u32 = 1 << 17;
pub const SCTLR_WXN: u32 = 1 << 19;
pub const SCTLR_UWXN: u32 = 1 << 20;

/// The long-descriptor fault status of every refusal: a permission fault
/// at level 0 (arm_fi_to_lfsc; QEMU's non-M PMSAv8 reports no background
/// fault). PMSAv8 always reports in the long format (regime_using_lpae_format).
pub const FS_PERMISSION: u32 = 0x0c;

/// Which translation regime the lookup is for: the EL1&0 regime's stage 1
/// (the EL1 MPU), EL2's own (the EL2 MPU for Hyp mode), or the EL1&0
/// regime's stage 2 (the EL2 MPU under HCR.VM).
pub const Regime = enum { el10, el2, stage2 };

pub const Mpu = extern struct {
    prbar: [MAX_REGIONS]u32 = @splat(0),
    prlar: [MAX_REGIONS]u32 = @splat(0),
    prselr: u32 = 0,
    hprbar: [MAX_REGIONS]u32 = @splat(0),
    hprlar: [MAX_REGIONS]u32 = @splat(0),
    hprselr: u32 = 0,

    /// PRBAR/PRLAR (`lar` false/true) of the region PRSELR selects, at EL1
    /// (`hyp` false) or EL2's HPRBAR/HPRLAR of HPRSELR's.
    pub fn selected(self: *Mpu, hyp: bool, lar: bool) *u32 {
        if (hyp) return if (lar) &self.hprlar[self.hprselr] else &self.hprbar[self.hprselr];
        return if (lar) &self.prlar[self.prselr] else &self.prbar[self.prselr];
    }

    /// PRBARn/PRLARn and HPRBARn/HPRLARn (pmsav8r_regn_read/write): the
    /// region numbered by opc1 bit 0, CRm's low three bits and opc2 bit 2,
    /// or null past the implemented regions (reads 0, writes ignored).
    pub fn numbered(self: *Mpu, regions: u8, hregions: u8, op1: u32, crm: u32, op2: u32) ?*u32 {
        const index = ((op1 & 1) << 4) | ((crm & 7) << 1) | ((op2 >> 2) & 1);
        const lar = op2 & 1 != 0;
        if (op1 & 4 != 0) {
            if (index >= hregions) return null;
            return if (lar) &self.hprlar[index] else &self.hprbar[index];
        }
        if (index >= regions) return null;
        return if (lar) &self.prlar[index] else &self.prbar[index];
    }

    /// HPRENR: the enable bits of the first 32 EL2 regions.
    pub fn hprenr(self: *const Mpu, hregions: u8) u32 {
        var v: u32 = 0;
        for (0..@min(hregions, MAX_REGIONS)) |n| v |= (self.hprlar[n] & 1) << @intCast(n);
        return v;
    }

    pub fn setHprenr(self: *Mpu, hregions: u8, v: u32) void {
        for (0..@min(hregions, MAX_REGIONS)) |n| self.hprlar[n] = (self.hprlar[n] & ~@as(u32, 1)) | ((v >> @intCast(n)) & 1);
    }

    fn regs(self: *const Mpu, regime: Regime) struct { []const u32, []const u32 } {
        return switch (regime) {
            .el10 => .{ &self.prbar, &self.prlar },
            .el2, .stage2 => .{ &self.hprbar, &self.hprlar },
        };
    }

    /// The permissions of an access at `addr` in `regime` (QEMU's
    /// pmsav8_mpu_lookup on an A/R-profile core), or null: refused whatever
    /// the access (no region and no background, or two regions). `sctlr` is
    /// the regime's (SCTLR for EL1&0, HSCTLR for EL2 and stage 2); `off`
    /// says translation is disabled (its M clear, or HCR.DC for stage 1);
    /// `user` an EL0 access. A refused access of a kind the permissions
    /// lack is a permission fault too.
    pub fn lookup(self: *const Mpu, regions: u8, regime: Regime, addr: u32, sctlr: u32, off: bool, user: bool) ?u3 {
        if (off) return defaultMap(addr, sctlr);
        const rbar, const rlar = self.regs(regime);
        // pmsav7_use_background_region: privileged, not stage 2, BR.
        var hit = !user and regime != .stage2 and sctlr & SCTLR_BR != 0;
        var match: ?usize = null;
        var n: usize = @min(regions, MAX_REGIONS);
        while (n > 0) {
            n -= 1;
            if (rlar[n] & 1 == 0) continue;
            const base = rbar[n] & ~@as(u32, 0x3f);
            const limit = rlar[n] | 0x3f;
            if (addr < base or addr > limit) continue;
            // Two regions: always a fault (unlike PMSAv7).
            if (match != null) return null;
            match = n;
            hit = true;
        }
        if (!hit) return null;
        const m = match orelse return defaultMap(addr, sctlr);
        const ap = (rbar[m] >> 1) & 3;
        var xn = rbar[m] & 1 != 0;
        var pxn = false;
        // The AP decode: EL2's own regime is never User's; stage 2's
        // always is (simple_ap_to_rw_prot_is_user(ap, mmu_idx != E2)).
        const ap_user = switch (regime) {
            .el10 => user,
            .el2 => false,
            .stage2 => true,
        };
        var prot: u3 = switch (ap) {
            0 => if (ap_user) 0 else R | W,
            1 => R | W,
            2 => if (ap_user) 0 else R,
            else => R,
        };
        if (sctlr & SCTLR_WXN != 0 and prot & W != 0 and regime != .stage2) xn = true;
        if (regime == .el10 and sctlr & SCTLR_UWXN != 0 and ap == 1) pxn = true;
        // regime_is_user: only an EL0 stage-1 access.
        const is_user = regime == .el10 and user;
        if (prot != 0 and !xn and !(pxn and !is_user)) prot |= X;
        return prot;
    }

    /// The memory attributes an address translation operation reports
    /// (PAR's ATTR and SH): of the one region `addr` hits with translation
    /// on -- MAIR's byte its PRLAR.AttrIndx (bits 3:1) names, and SH from
    /// PRLAR bits 4:3, as QEMU's pmsav8_mpu_lookup reads it -- or zero (no
    /// region: the background or the default map).
    pub fn attrs(self: *const Mpu, regions: u8, regime: Regime, addr: u32, off: bool, mair: u64) struct { u8, u2 } {
        if (off) return .{ 0, 0 };
        const rbar, const rlar = self.regs(regime);
        var match: ?usize = null;
        for (0..@min(regions, MAX_REGIONS)) |n| {
            if (rlar[n] & 1 == 0) continue;
            if (addr < rbar[n] & ~@as(u32, 0x3f) or addr > rlar[n] | 0x3f) continue;
            if (match != null) return .{ 0, 0 };
            match = n;
        }
        const m = match orelse return .{ 0, 0 };
        const idx: u6 = @intCast((rlar[m] >> 1) & 7);
        return .{ @truncate(mair >> (idx * 8)), @truncate(rlar[m] >> 3) };
    }

    /// Does every byte of the 4 KiB page at `page` get the same answer in
    /// `regime`? True when no enabled region has an edge inside it.
    /// Conservative: a false only keeps the page off the fast path.
    pub fn uniform(self: *const Mpu, regions: u8, regime: Regime, page: u32) bool {
        const rbar, const rlar = self.regs(regime);
        const lo: u64 = page;
        const hi: u64 = lo + 0xfff;
        for (0..@min(regions, MAX_REGIONS)) |n| {
            if (rlar[n] & 1 == 0) continue;
            const base: u64 = rbar[n] & ~@as(u32, 0x3f);
            const end: u64 = @as(u64, rlar[n] | 0x3f) + 1;
            if (base > lo and base <= hi) return false;
            if (end > lo and end <= hi) return false;
        }
        return true;
    }
};

/// get_phys_addr_pmsav7_default for the A/R profile: read and write
/// everywhere, execute below 0x80000000, and from 0xf0000000 up with the
/// regime's SCTLR.V.
pub fn defaultMap(addr: u32, sctlr: u32) u3 {
    if (addr < 0x8000_0000) return R | W | X;
    if (addr >= 0xf000_0000 and sctlr & SCTLR_V != 0) return R | W | X;
    return R | W;
}

test "PMSAv8-32: regions, overlap, AP at EL1 and EL0, XN, WXN, UWXN, the background, stage 2" {
    var m: Mpu = .{};
    // Region 0: 0x1000-0x1fff, AP 0 (EL1 RW), executable; region 1:
    // 0x1800-0x18ff overlapping it, AP 1.
    m.prbar[0] = 0x1000;
    m.prlar[0] = 0x1fc0 | 1;
    try std.testing.expectEqual(@as(?u3, R | W | X), m.lookup(16, .el10, 0x1004, SCTLR_M, false, false));
    try std.testing.expectEqual(@as(?u3, 0), m.lookup(16, .el10, 0x1004, SCTLR_M, false, true));
    m.prbar[1] = 0x1800 | (1 << 1);
    m.prlar[1] = 0x18c0 | 1;
    try std.testing.expectEqual(@as(?u3, null), m.lookup(16, .el10, 0x1810, SCTLR_M, false, false));
    // No region, no BR: refused; BR: the default map, privileged only.
    try std.testing.expectEqual(@as(?u3, null), m.lookup(16, .el10, 0x9000_0000, SCTLR_M, false, false));
    try std.testing.expectEqual(@as(?u3, R | W), m.lookup(16, .el10, 0x9000_0000, SCTLR_M | SCTLR_BR, false, false));
    try std.testing.expectEqual(@as(?u3, null), m.lookup(16, .el10, 0x9000_0000, SCTLR_M | SCTLR_BR, false, true));
    // XN; WXN on a writable region; UWXN on AP 1 at EL1 but not EL0.
    m.prbar[0] |= 1;
    try std.testing.expectEqual(@as(?u3, R | W), m.lookup(16, .el10, 0x1004, SCTLR_M, false, false));
    m.prbar[0] &= ~@as(u32, 1);
    try std.testing.expectEqual(@as(?u3, R | W), m.lookup(16, .el10, 0x1004, SCTLR_M | SCTLR_WXN, false, false));
    m.prbar[0] = 0x1000 | (1 << 1);
    try std.testing.expectEqual(@as(?u3, R | W), m.lookup(16, .el10, 0x1004, SCTLR_M | SCTLR_UWXN, false, false));
    try std.testing.expectEqual(@as(?u3, R | W | X), m.lookup(16, .el10, 0x1004, SCTLR_M | SCTLR_UWXN, false, true));
    // Stage 2 decodes AP as EL0's and has no background.
    m.hprbar[0] = 0x1000;
    m.hprlar[0] = 0x1fc0 | 1;
    try std.testing.expectEqual(@as(?u3, 0), m.lookup(16, .stage2, 0x1004, SCTLR_M | SCTLR_BR, false, false));
    try std.testing.expectEqual(@as(?u3, R | W | X), m.lookup(16, .el2, 0x1004, SCTLR_M, false, false));
    try std.testing.expectEqual(@as(?u3, null), m.lookup(16, .stage2, 0x4000, SCTLR_M | SCTLR_BR, false, false));
    // Off: the default map, 0xf0000000 up executable with V.
    try std.testing.expectEqual(@as(?u3, R | W), m.lookup(16, .el2, 0xf000_0000, 0, true, false));
    try std.testing.expectEqual(@as(?u3, R | W | X), m.lookup(16, .el2, 0xf000_0000, SCTLR_V, true, false));
    // Edges inside a page keep it off the fast path.
    try std.testing.expect(!m.uniform(16, .el10, 0x1000));
    try std.testing.expect(m.uniform(16, .el10, 0x3000));
    // HPRENR is the enable bits.
    try std.testing.expectEqual(@as(u32, 1), m.hprenr(16));
    m.setHprenr(16, 2);
    try std.testing.expectEqual(@as(u32, 1), m.hprlar[1] & 1);
    try std.testing.expectEqual(@as(u32, 0), m.hprlar[0] & 1);
    // PRBAR5 is opc1 0, CRm 0b1010, opc2 4; HPRLAR17 opc1 5, CRm 0b1000, opc2 1.
    try std.testing.expectEqual(&m.prbar[5], m.numbered(16, 16, 0, 0b1010, 4).?);
    try std.testing.expectEqual(@as(?*u32, null), m.numbered(16, 16, 5, 0b1000, 1));
}
