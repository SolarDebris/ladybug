//! The M-profile Memory Protection Unit (PLAN.md M33 FT-2): its registers
//! in the System Control Space and the lookup an access goes through.
//!
//! PMSAv7 (ARMv7-M: the Cortex-M3, M4, M7) and PMSAv8 (ARMv8-M: the M23,
//! M33, M55), as QEMU 11 models them -- target/arm/ptw.c's
//! get_phys_addr_pmsav7 and pmsav8_mpu_lookup, the registers as
//! hw/intc/armv7m_nvic.c has them. Everything is banked by Security state
//! on a core with the Security Extension: index 1 is the Secure bank (and
//! the only one without it), 0 the Non-secure, as the NVIC's banks are.
//!
//! The registers only: whether an access is checked at all, and what a
//! refusal becomes, is the core's (cpu.zig).

const std = @import("std");

/// The most regions any modelled core has (QEMU's M33 and M55: 16).
pub const MAX_REGIONS = 16;

/// MPU_CTRL's bits.
pub const CTRL_ENABLE: u32 = 1 << 0;
pub const CTRL_HFNMIENA: u32 = 1 << 1;
pub const CTRL_PRIVDEFENA: u32 = 1 << 2;

/// Access permissions, as a bit set.
pub const R: u3 = 1;
pub const W: u3 = 2;
pub const X: u3 = 4;

/// What a lookup found: the permissions the access has, and the region
/// that gave them (null: the background map, or no region at all).
pub const Result = struct {
    prot: u3,
    region: ?u8 = null,
};

/// Who is asking, beyond the address.
pub const Regime = struct {
    /// The Security state whose MPU is consulted (its bank).
    secure: bool,
    /// Privileged (handler mode, or thread mode without CONTROL.nPRIV).
    priv: bool,
    /// The requested execution priority is negative (FAULTMASK, or
    /// HardFault or NMI active) -- the MPU is off then unless HFNMIENA.
    negpri: bool = false,
};

pub const Mpu = struct {
    /// Regions implemented (MPU_TYPE.DREGION); zero for no MPU at all.
    regions: u8 = 0,
    /// PMSAv8 (ARMv8-M) rather than PMSAv7.
    v8: bool = false,
    /// ARMv8.1-M: RLAR's PXN.
    v81: bool = false,

    ctrl: [2]u32 = .{ 0, 0 },
    rnr: [2]u32 = .{ 0, 0 },
    /// PMSAv7: DRBAR (the base, bits 4:0 clear). PMSAv8: RBAR as written.
    rbar: [2][MAX_REGIONS]u32 = @splat(@splat(0)),
    /// PMSAv7: DRACR in 31:16 and DRSR in 15:0, as MPU_RASR reads.
    /// PMSAv8: RLAR as written.
    rasr: [2][MAX_REGIONS]u32 = @splat(@splat(0)),
    mair0: [2]u32 = .{ 0, 0 },
    mair1: [2]u32 = .{ 0, 0 },

    /// Back to reset, keeping what the core is.
    pub fn reset(self: *Mpu) void {
        self.* = .{ .regions = self.regions, .v8 = self.v8, .v81 = self.v81 };
    }

    /// Restored bytes made safe to index with.
    pub fn sanitize(self: *Mpu) void {
        if (self.regions > MAX_REGIONS) self.regions = MAX_REGIONS;
    }

    /// Is the MPU of this bank checking accesses in this regime? (QEMU's
    /// regime_translation_disabled, negated.)
    pub fn active(self: *const Mpu, g: Regime) bool {
        if (self.regions == 0) return false;
        const c = self.ctrl[@intFromBool(g.secure)];
        if (c & CTRL_ENABLE == 0) return false;
        return !g.negpri or c & CTRL_HFNMIENA != 0;
    }

    /// Is either bank enabled? (Whether the core needs its access hook.)
    pub fn anyEnabled(self: *const Mpu) bool {
        if (self.regions == 0) return false;
        return (self.ctrl[0] | self.ctrl[1]) & CTRL_ENABLE != 0;
    }

    // -- the registers ------------------------------------------------------

    /// Does this SCS word belong to the MPU? 0xd90-0xdb8, and MAIR0/1 on
    /// v8-M.
    pub fn owns(self: *const Mpu, off: u32) bool {
        if (self.regions == 0) return false;
        return (off >= 0xd90 and off <= 0xdb8) or (self.v8 and (off == 0xdc0 or off == 0xdc4));
    }

    /// The region a region register at `off` names: MPU_RNR's, with
    /// PMSAv8's aliases A1-A3 overriding its low two bits.
    fn regionAt(self: *const Mpu, b: u1, off: u32) u32 {
        var region = self.rnr[b];
        if (self.v8) {
            const alias = ((off - 0xd9c) / 8) & 3;
            if (alias != 0) region = (region & ~@as(u32, 3)) | alias;
        }
        return region;
    }

    pub fn read(self: *const Mpu, off: u32, secure: bool) u32 {
        const b: u1 = @intFromBool(secure);
        return switch (off) {
            0xd90 => @as(u32, self.regions) << 8,
            0xd94 => self.ctrl[b],
            0xd98 => self.rnr[b],
            0xd9c, 0xda4, 0xdac, 0xdb4 => blk: {
                const r = self.regionAt(b, off);
                if (r >= self.regions) break :blk 0;
                if (self.v8) break :blk self.rbar[b][r];
                break :blk (self.rbar[b][r] & ~@as(u32, 0x1f)) | (r & 0xf);
            },
            0xda0, 0xda8, 0xdb0, 0xdb8 => blk: {
                const r = self.regionAt(b, off);
                if (r >= self.regions) break :blk 0;
                break :blk self.rasr[b][r];
            },
            0xdc0 => self.mair0[b],
            0xdc4 => self.mair1[b],
            else => 0,
        };
    }

    /// A 32-bit write. True when what the lookup answers may have
    /// changed (QEMU flushes its TLB on exactly these).
    pub fn write(self: *Mpu, off: u32, v: u32, secure: bool) bool {
        const b: u1 = @intFromBool(secure);
        switch (off) {
            0xd94 => {
                self.ctrl[b] = v & (CTRL_ENABLE | CTRL_HFNMIENA | CTRL_PRIVDEFENA);
                return true;
            },
            0xd98 => if (v < self.regions) {
                self.rnr[b] = v;
            },
            0xd9c, 0xda4, 0xdac, 0xdb4 => {
                if (self.v8) {
                    const r = self.regionAt(b, off);
                    if (r >= self.regions) return false;
                    self.rbar[b][r] = v;
                    return true;
                }
                var r = self.rnr[b];
                // VALID: the region number is in the value, and goes to
                // MPU_RNR too.
                if (v & (1 << 4) != 0) {
                    r = v & 0xf;
                    if (r >= self.regions) return false;
                    self.rnr[b] = r;
                }
                if (r >= self.regions) return false;
                self.rbar[b][r] = v & ~@as(u32, 0x1f);
                return true;
            },
            0xda0, 0xda8, 0xdb0, 0xdb8 => {
                const r = self.regionAt(b, off);
                if (r >= self.regions) return false;
                // PMSAv7 keeps DRSR's 0xff3f and DRACR's 0x173f.
                self.rasr[b][r] = if (self.v8) v else v & 0x173f_ff3f;
                return true;
            },
            0xdc0 => self.mair0[b] = v,
            0xdc4 => self.mair1[b] = v,
            else => {},
        }
        return false;
    }

    // -- the lookup ---------------------------------------------------------

    /// The permissions an access at `addr` has in regime `g` (the MPU
    /// assumed active: `active`). A refused access is one whose kind is
    /// not in `prot`.
    pub fn lookup(self: *const Mpu, addr: u32, g: Regime) Result {
        // The PPB is always the default map's.
        if (isPpb(addr)) return .{ .prot = defaultMap(addr) };
        return if (self.v8) self.lookupV8(addr, g) else self.lookupV7(addr, g);
    }

    /// The background region is in use: privileged, with PRIVDEFENA.
    fn background(self: *const Mpu, g: Regime) bool {
        return g.priv and self.ctrl[@intFromBool(g.secure)] & CTRL_PRIVDEFENA != 0;
    }

    fn lookupV7(self: *const Mpu, addr: u32, g: Regime) Result {
        const b: u1 = @intFromBool(g.secure);
        var n: u32 = self.regions;
        const hit: ?u8 = while (n > 0) {
            n -= 1;
            if (self.v7Matches(b, n, addr)) break @intCast(n);
        } else null;
        const r = hit orelse {
            if (!self.background(g)) return .{ .prot = 0 };
            return .{ .prot = defaultMap(addr) };
        };
        const dracr = self.rasr[b][r] >> 16;
        const ap = (dracr >> 8) & 7;
        var xn = (dracr >> 12) & 1 != 0;
        if (isSystem(addr)) xn = true;
        var prot: u3 = if (g.priv) switch (ap) {
            1, 2, 3 => R | W | X,
            5, 6, 7 => R | X,
            else => 0,
        } else switch (ap) {
            3 => R | W | X,
            2, 6, 7 => R | X,
            else => 0,
        };
        if (xn) prot &= ~X;
        return .{ .prot = prot, .region = r };
    }

    /// Region `n` of bank `b` (PMSAv7) holds `addr` and its subregion
    /// there is not disabled.
    fn v7Matches(self: *const Mpu, b: u1, n: u32, addr: u32) bool {
        const drsr = self.rasr[b][n] & 0xffff;
        if (drsr & 1 == 0) return false;
        var rsize: u6 = @intCast((drsr >> 1) & 0x1f);
        if (rsize == 0) return false;
        rsize += 1;
        const rmask: u64 = (@as(u64, 1) << rsize) - 1;
        const base: u64 = self.rbar[b][n];
        if (base & rmask != 0) return false;
        if (addr < base or addr > base + rmask) return false;
        // Regions of 256 bytes and up have eight subregions.
        if (rsize >= 8) {
            const snd: u5 = @intCast(((addr - base) >> (rsize - 3)) & 7);
            if ((drsr >> (snd + 8)) & 1 != 0) return false;
        }
        return true;
    }

    fn lookupV8(self: *const Mpu, addr: u32, g: Regime) Result {
        const b: u1 = @intFromBool(g.secure);
        var hit = self.background(g);
        var match: ?u8 = null;
        var n: u32 = self.regions;
        while (n > 0) {
            n -= 1;
            const rlar = self.rasr[b][n];
            if (rlar & 1 == 0) continue;
            const base = self.rbar[b][n] & ~@as(u32, 0x1f);
            const limit = rlar | 0x1f;
            if (addr < base or addr > limit) continue;
            // Two regions holding the address: always a fault.
            if (match != null) return .{ .prot = 0 };
            match = @intCast(n);
            hit = true;
        }
        if (!hit) return .{ .prot = 0 };
        const r = match orelse return .{ .prot = defaultMap(addr) };
        const rbar = self.rbar[b][r];
        const ap = (rbar >> 1) & 3;
        var xn = rbar & 1 != 0;
        const pxn = self.v81 and (self.rasr[b][r] >> 4) & 1 != 0;
        if (isSystem(addr)) xn = true;
        // AP[2:1]: bit 1 read-only, bit 0 unprivileged access too.
        var prot: u3 = 0;
        if (g.priv or ap & 1 != 0) prot = if (ap & 2 != 0) R else R | W;
        if (prot != 0 and !xn and !(pxn and g.priv)) prot |= X;
        return .{ .prot = prot, .region = r };
    }

    /// Does every byte of the 4 KiB page at `page` get the same answer?
    /// True when no enabled region has an edge inside it (nor a PMSAv7
    /// subregion smaller than it, with any disabled). Conservative: a
    /// false only keeps the page off the fast path.
    pub fn uniform(self: *const Mpu, page: u32, g: Regime) bool {
        const b: u1 = @intFromBool(g.secure);
        const lo: u64 = page;
        const hi: u64 = lo + 0xfff;
        for (0..self.regions) |n| {
            var base: u64 = undefined;
            var last: u64 = undefined;
            if (self.v8) {
                const rlar = self.rasr[b][n];
                if (rlar & 1 == 0) continue;
                base = self.rbar[b][n] & ~@as(u32, 0x1f);
                last = rlar | 0x1f;
                if (last < base) continue;
            } else {
                const drsr = self.rasr[b][n] & 0xffff;
                if (drsr & 1 == 0) continue;
                const f: u6 = @intCast((drsr >> 1) & 0x1f);
                if (f == 0) continue;
                const rsize: u6 = f + 1;
                base = self.rbar[b][n];
                last = base + (@as(u64, 1) << rsize) - 1;
                if (base & ((@as(u64, 1) << rsize) - 1) != 0) continue;
                // Subregions smaller than the page, some disabled.
                if (rsize >= 8 and rsize - 3 < 12 and drsr & 0xff00 != 0 and base <= hi and last >= lo) return false;
            }
            if (base > hi or last < lo) continue;
            if (base > lo or last < hi) return false;
        }
        return true;
    }
};

/// The Private Peripheral Bus, 0xe0000000-0xe00fffff.
pub fn isPpb(addr: u32) bool {
    return addr >> 20 == 0xe00;
}

/// The system space, 0xe0000000 and up: always execute-never.
pub fn isSystem(addr: u32) bool {
    return addr >> 29 == 7;
}

/// The default memory map's permissions (QEMU's
/// get_phys_addr_pmsav7_default for the M profile): the code, SRAM and
/// RAM spaces executable, the peripheral, device and system ones not.
pub fn defaultMap(addr: u32) u3 {
    return switch (addr >> 29) {
        0, 1, 3, 4 => R | W | X,
        else => R | W,
    };
}

const testing = std.testing;

fn v7(regions: u8) Mpu {
    return .{ .regions = regions };
}

/// A PMSAv7 region through the registers, as firmware writes it.
fn setV7(m: *Mpu, n: u32, base: u32, size_field: u32, srd: u32, ap: u32, xn: bool) void {
    _ = m.write(0xd9c, base | (1 << 4) | n, true);
    _ = m.write(0xda0, (@as(u32, @intFromBool(xn)) << 28) | (ap << 24) | (srd << 8) | (size_field << 1) | 1, true);
}

test "PMSAv7: the highest region holding the address wins, its AP and XN decide" {
    var m = v7(8);
    m.ctrl[1] = CTRL_ENABLE;
    // Region 0: 0x20000000, 64 KiB (size field 15), full access.
    setV7(&m, 0, 0x2000_0000, 15, 0, 3, false);
    // Region 1: 0x20004000, 1 KiB, privileged read-only, execute-never.
    setV7(&m, 1, 0x2000_4000, 9, 0, 5, true);
    const user = Regime{ .secure = true, .priv = false };
    const priv = Regime{ .secure = true, .priv = true };
    try testing.expectEqual(Result{ .prot = R | W | X, .region = 0 }, m.lookup(0x2000_0100, user));
    try testing.expectEqual(Result{ .prot = R, .region = 1 }, m.lookup(0x2000_4010, priv));
    try testing.expectEqual(Result{ .prot = 0, .region = 1 }, m.lookup(0x2000_4010, user));
    // Outside every region: no background for the unprivileged, nor for
    // the privileged without PRIVDEFENA.
    try testing.expectEqual(Result{ .prot = 0 }, m.lookup(0x0000_1000, user));
    try testing.expectEqual(Result{ .prot = 0 }, m.lookup(0x0000_1000, priv));
    m.ctrl[1] |= CTRL_PRIVDEFENA;
    try testing.expectEqual(Result{ .prot = R | W | X }, m.lookup(0x0000_1000, priv));
    try testing.expectEqual(Result{ .prot = R | W }, m.lookup(0x4000_4000, priv));
    try testing.expectEqual(Result{ .prot = 0 }, m.lookup(0x0000_1000, user));
    // The PPB is the default map's whoever asks.
    try testing.expectEqual(Result{ .prot = R | W }, m.lookup(0xe000_ed00, user));
    // RBAR reads back the region number; RASR the attributes and size.
    try testing.expectEqual(@as(u32, 0x2000_4001), m.read(0xd9c, true));
    try testing.expectEqual(@as(u32, 1), m.read(0xd98, true));
    try testing.expectEqual(@as(u32, 0x1500_0013), m.read(0xda0, true));
    try testing.expectEqual(@as(u32, 0x800), m.read(0xd90, true));
}

test "PMSAv7: a disabled subregion falls through to the region below" {
    var m = v7(8);
    m.ctrl[1] = CTRL_ENABLE;
    setV7(&m, 0, 0x2000_0000, 15, 0, 3, false);
    // Region 2: 0x20000000, 8 KiB (size field 12), 1 KiB subregions, the
    // second disabled; read-only for everyone.
    setV7(&m, 2, 0x2000_0000, 12, 0b10, 6, false);
    const user = Regime{ .secure = true, .priv = false };
    try testing.expectEqual(Result{ .prot = R | X, .region = 2 }, m.lookup(0x2000_0000, user));
    try testing.expectEqual(Result{ .prot = R | W | X, .region = 0 }, m.lookup(0x2000_0400, user));
    try testing.expectEqual(Result{ .prot = R | X, .region = 2 }, m.lookup(0x2000_0800, user));
    // The system space is execute-never whatever the region says.
    setV7(&m, 3, 0xe010_0000, 19, 0, 3, false);
    try testing.expectEqual(Result{ .prot = R | W, .region = 3 }, m.lookup(0xe010_0000, user));
    // A page with a region edge in it is not uniform.
    try testing.expect(!m.uniform(0x2000_0000, user));
    try testing.expect(m.uniform(0x2000_8000, user));
    try testing.expect(m.uniform(0x3000_0000, user));
}

test "PMSAv7: a misaligned base or a zero size disables the region" {
    var m = v7(8);
    m.ctrl[1] = CTRL_ENABLE;
    setV7(&m, 0, 0x2000_0400, 11, 0, 3, false); // 4 KiB at a 1 KiB boundary
    const priv = Regime{ .secure = true, .priv = true };
    try testing.expectEqual(Result{ .prot = 0 }, m.lookup(0x2000_0400, priv));
    // VALID with a region past the last implemented: ignored entirely.
    _ = m.write(0xd9c, 0x3000_0000 | (1 << 4) | 9, true);
    try testing.expectEqual(@as(u32, 0), m.read(0xd98, true));
    // MPU_RNR past the last region is ignored too.
    _ = m.write(0xd98, 8, true);
    try testing.expectEqual(@as(u32, 0), m.read(0xd98, true));
}

test "PMSAv8: limits, two hits fault, AP, XN, the aliases, the banks" {
    var m = Mpu{ .regions = 16, .v8 = true };
    m.ctrl[1] = CTRL_ENABLE | CTRL_PRIVDEFENA;
    // Region 4 by RNR, region 5 by the A1 alias of RNR=4.
    _ = m.write(0xd98, 4, true);
    _ = m.write(0xd9c, 0x3800_0000 | (1 << 1) | 1, true); // unpriv RW, XN
    _ = m.write(0xda0, 0x3800_0fe0 | 1, true);
    _ = m.write(0xda4, 0x3800_0800 | (3 << 1), true); // RO for all
    _ = m.write(0xda8, 0x3800_1fe0 | 1, true);
    const user = Regime{ .secure = true, .priv = false };
    const priv = Regime{ .secure = true, .priv = true };
    try testing.expectEqual(Result{ .prot = R | W, .region = 4 }, m.lookup(0x3800_0000, user));
    // 0x38000800-0x38000fff is in both: a fault, for anyone.
    try testing.expectEqual(Result{ .prot = 0 }, m.lookup(0x3800_0900, priv));
    try testing.expectEqual(Result{ .prot = R | X, .region = 5 }, m.lookup(0x3800_1000, user));
    // Background for the privileged only.
    try testing.expectEqual(Result{ .prot = R | W | X }, m.lookup(0x1000_0000, priv));
    try testing.expectEqual(Result{ .prot = 0 }, m.lookup(0x1000_0000, user));
    // RBAR has no region field on v8-M; the A1 alias reads region 5.
    try testing.expectEqual(@as(u32, 0x3800_0003), m.read(0xd9c, true));
    try testing.expectEqual(@as(u32, 0x3800_0806), m.read(0xda4, true));
    try testing.expectEqual(@as(u32, 0x3800_1fe1), m.read(0xda8, true));
    // The Non-secure bank is its own.
    try testing.expectEqual(@as(u32, 0), m.read(0xda8, false));
    try testing.expect(!m.active(.{ .secure = false, .priv = true }));
    // Negative priority turns it off unless HFNMIENA.
    try testing.expect(!m.active(.{ .secure = true, .priv = true, .negpri = true }));
    m.ctrl[1] |= CTRL_HFNMIENA;
    try testing.expect(m.active(.{ .secure = true, .priv = true, .negpri = true }));
}

test "PMSAv8: v8.1-M's PXN takes execute from the privileged only" {
    var m = Mpu{ .regions = 16, .v8 = true, .v81 = true };
    m.ctrl[1] = CTRL_ENABLE;
    _ = m.write(0xd9c, 0x1000_0000 | (1 << 1), true); // RW for all
    _ = m.write(0xda0, 0x1000_ffe0 | (1 << 4) | 1, true);
    try testing.expectEqual(Result{ .prot = R | W, .region = 0 }, m.lookup(0x1000_0000, .{ .secure = true, .priv = true }));
    try testing.expectEqual(Result{ .prot = R | W | X, .region = 0 }, m.lookup(0x1000_0000, .{ .secure = true, .priv = false }));
}
