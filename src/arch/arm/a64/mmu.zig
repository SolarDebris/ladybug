//! VMSAv8-64 stage 1 translation for the EL1&0 regime (DDI 0487, D8): what
//! an AArch64 core at EL1 with no EL2 has -- and the EL2 and EL3 regimes'
//! (`Regs.single`): one range (TTBR0_ELx, T0SZ, TG0, TCR_ELx.TBI at bit
//! 20), no ASID, one privilege: AP[2] says read-only, XN (bit 54, and
//! XNTable) execute-never, AP[1], PXN and APTable[0] mean nothing.
//!
//! The VA picks TTBR0_EL1 or TTBR1_EL1 by its top bits (bit 55 when
//! TCR_EL1.TBIx ignores the top byte), each half with its own size
//! (T0SZ/T1SZ), granule (4K, 16K or 64K) and walk-disable bit. Tables
//! carry the hierarchical APTable/UXNTable/PXNTable limits down to the
//! block or page, whose AP[2:1], PXN, UXN, AF and nG decide the rest: the
//! access flag is not set by hardware (ARMv8.0), so a clear one faults;
//! memory EL0 can write is never executable at EL1; SCTLR_EL1.WXN makes
//! writable memory execute-never. A fault reports its level in the status
//! code ESR's DFSC/IFSC wants.
//!
//! Translations are cached per 4 KiB page, tagged with the ASID (or
//! global), in a direct-mapped TLB the core flushes on TLBI and whenever
//! the registers that select translation change.

const std = @import("std");
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const AccessKind = emu.space.AccessKind;
const AccessError = emu.space.AccessError;

/// The registers translation reads, and whether the core has the 16K
/// granule (ID_AA64MMFR0.TGran16; the Cortex-A53 and A57 do not).
pub const Regs = struct {
    sctlr: u64,
    tcr: u64,
    ttbr0: u64,
    ttbr1: u64,
    gran16: bool = false,
    /// The EL2 or EL3 regime: one range, one privilege, no ASIDs.
    single: bool = false,
    /// EL1&0 under HCR_EL2.VM: the IPA stage 1 gives (and every address
    /// its walk reads) goes through stage 2.
    s2: ?Stage2 = null,
    /// Stage 1 off (SCTLR_EL1.M clear) with stage 2 on: the VA is the IPA.
    s1_off: bool = false,
    /// AT S1E1x/S1E0x: stage 2 for the walk's table reads only, the
    /// output stage 1's IPA.
    s2_tables_only: bool = false,
};

/// Stage 2's registers, and the core's physical address size
/// (ID_AA64MMFR0.PARange) its start level is checked against.
pub const Stage2 = struct { vtcr: u64, vttbr: u64, pa_bits: u7 = 40 };

/// The status code of the last failed translation: ESR's DFSC/IFSC. On
/// a walk that succeeds, the leaf descriptor (for AT's PAR_EL1).
pub const Fault = struct {
    fsc: u6 = 0,
    leaf: u64 = 0,
    /// The fault is stage 2's: taken to EL2, with the IPA for HPFAR_EL2 --
    /// on a read of stage 1's tables (S1PTW) or of the access itself.
    stage2: bool = false,
    s1ptw: bool = false,
    ipa: u64 = 0,

    pub fn translation(level: u2) u6 {
        return 0x04 | @as(u6, level);
    }
    pub fn accessFlag(level: u2) u6 {
        return 0x08 | @as(u6, level);
    }
    pub fn permission(level: u2) u6 {
        return 0x0c | @as(u6, level);
    }
    pub fn walkAbort(level: u2) u6 {
        return 0x14 | @as(u6, level);
    }
};

/// What a translation allows, per EL.
const Perms = packed struct(u8) {
    r1: bool = false,
    w1: bool = false,
    x1: bool = false,
    r0: bool = false,
    w0: bool = false,
    x0: bool = false,
    _pad: u2 = 0,
};

pub const Tlb = struct {
    pub const size = 512;
    entries: [size]Entry = @splat(.{}),
    /// A non-global translation in the upper (TTBR1) half has been seen:
    /// then an ASID change can change what upper-half addresses mean, and
    /// otherwise (Linux without KPTI) it cannot. Sticky.
    upper_ng: bool = false,

    pub const Entry = struct {
        valid: bool = false,
        global: bool = false,
        /// The VA's page number, the top byte cleaned of a TBI tag.
        vpn: u64 = 0,
        asid: u16 = 0,
        ppn: u64 = 0,
        perms: Perms = .{},
        /// The level of the leaf descriptor, for a permission fault.
        level: u2 = 3,
        /// Under stage 2: what it allows (read, write, execute, for any
        /// EL), its leaf's level, and the IPA's page.
        s2: S2Perms = .{},
        s2level: u2 = 3,
        ipa_pn: u64 = 0,
    };

    pub const S2Perms = packed struct(u3) { r: bool = true, w: bool = true, x: bool = true };

    pub fn flush(self: *Tlb) void {
        for (&self.entries) |*e| e.valid = false;
    }

    fn slot(vpn: u64) usize {
        return @intCast((vpn ^ (vpn >> 9)) % size);
    }

    /// TLBI by VA: forget `vpn`'s translation, for every ASID (more than
    /// a by-ASID operation must, which is allowed).
    pub fn flushVpn(self: *Tlb, vpn: u64) void {
        const e = &self.entries[slot(vpn)];
        if (e.vpn == vpn) e.valid = false;
    }

    /// TLBI by ASID: forget the non-global translations (of any ASID).
    pub fn flushNonGlobal(self: *Tlb) void {
        for (&self.entries) |*e| if (!e.global) {
            e.valid = false;
        };
    }

    fn find(self: *Tlb, vpn: u64, asid: u16) ?*Entry {
        const e = &self.entries[slot(vpn)];
        if (e.valid and e.vpn == vpn and (e.global or e.asid == asid)) return e;
        return null;
    }

    fn put(self: *Tlb, e: Entry) void {
        self.entries[slot(e.vpn)] = e;
    }
};

/// The granule a TG0/TG1 field names, as its page shift. One the core
/// does not have is, as the architecture allows and QEMU chooses, the
/// smallest it does: 4K.
fn granuleShift(half: u1, tg: u64, gran16: bool) u6 {
    const s: u6 = if (half == 0) switch (tg) {
        0b01 => 16,
        0b10 => 14,
        else => 12,
    } else switch (tg) {
        0b01 => 14,
        0b11 => 16,
        else => 12,
    };
    return if (s == 14 and !gran16) 12 else s;
}

fn readDesc(space: *AddressSpace, pa: u64) ?u64 {
    var buf: [8]u8 = undefined;
    space.readBytes(pa, &buf) catch return null;
    return std.mem.readInt(u64, &buf, .little);
}

fn s2Allowed(p: Tlb.S2Perms, kind: AccessKind) bool {
    return switch (kind) {
        .read => p.r,
        .write => p.w,
        .fetch => p.x,
    };
}

const S2Out = struct { pa: u64, perms: Tlb.S2Perms, level: u2 };

/// Stage 2's walk of `ipa` (VTCR_EL2: T0SZ, SL0, TG0; VTTBR_EL2), with
/// the starting level's tables concatenated as wide as T0SZ needs. On a
/// fault, `fault` has its status code, the IPA and `stage2`.
fn stage2Walk(space: *AddressSpace, s2: Stage2, ipa: u64, gran16: bool, fault: *Fault) AccessError!S2Out {
    const vtcr = s2.vtcr;
    const tsz: u6 = std.math.clamp(@as(u6, @truncate(vtcr & 0x3f)), 16, 39);
    const inputsize: u7 = 64 - @as(u7, tsz);
    const g = granuleShift(0, (vtcr >> 14) & 3, gran16);
    const sl0: u2 = @truncate(vtcr >> 6);
    fault.stage2 = true;
    fault.ipa = ipa;
    if (ipa >> @intCast(inputsize) != 0) {
        fault.fsc = Fault.translation(0);
        return AccessError.Translation;
    }
    const stride: u6 = g - 3;
    // SL0 counts from level 2 with the 4K granule, from 3 with 16K and
    // 64K. A start the granule cannot have, or one whose concatenated
    // tables T0SZ would not fill or would need more than 16 of, is a
    // translation fault at level 0 (QEMU's check_s2_mmu_setup).
    const start: i8 = if (g == 12) 2 - @as(i8, sl0) else 3 - @as(i8, sl0);
    const startsize: i16 = @as(i16, inputsize) - ((3 - start) * @as(i16, stride) + g);
    const bad_start = start < 0 or (start == 0 and (g != 12 or s2.pa_bits <= 42)) or
        (start == 1 and ((g == 16 and s2.pa_bits <= 42) or (g == 14 and s2.pa_bits <= 40)));
    if (bad_start or inputsize > s2.pa_bits or startsize < 1 or startsize > @as(i16, stride) + 4) {
        fault.fsc = Fault.translation(0);
        return AccessError.Translation;
    }
    var level: u3 = @intCast(start);
    var table: u64 = s2.vttbr & 0x0000_ffff_ffff_fffe;
    var first = true;
    while (true) {
        const shift: u7 = @as(u7, g) + @as(u7, stride) * (3 - @as(u7, level));
        const width: u7 = if (first) inputsize - shift else @min(@as(u7, stride), inputsize - shift);
        first = false;
        const idx = (ipa >> @intCast(shift)) & ((@as(u64, 1) << @intCast(width)) - 1);
        const base = table & ~((@as(u64, 1) << @intCast(width + 3)) - 1);
        const lvl: u2 = @intCast(level);
        const desc = readDesc(space, base + idx * 8) orelse {
            fault.fsc = Fault.walkAbort(lvl);
            return AccessError.Translation;
        };
        if (desc & 1 == 0) {
            fault.fsc = Fault.translation(lvl);
            return AccessError.Translation;
        }
        const is_table = desc & 2 != 0;
        if (level < 3 and is_table) {
            table = desc & 0x0000_ffff_ffff_f000 & ~((@as(u64, 1) << g) - 1);
            level += 1;
            continue;
        }
        const block_ok = level == 2 or (level == 1 and g == 12);
        if ((level == 3 and !is_table) or (level < 3 and !block_ok)) {
            fault.fsc = Fault.translation(lvl);
            return AccessError.Translation;
        }
        if ((desc >> 10) & 1 == 0) {
            fault.fsc = Fault.accessFlag(lvl);
            return AccessError.Translation;
        }
        const pa = (desc & 0x0000_ffff_ffff_ffff & ~((@as(u64, 1) << @intCast(shift)) - 1)) | (ipa & ((@as(u64, 1) << @intCast(shift)) - 1));
        return .{
            .pa = pa,
            .perms = .{ .r = (desc >> 6) & 1 != 0, .w = (desc >> 7) & 1 != 0, .x = (desc >> 54) & 1 == 0 },
            .level = lvl,
        };
    }
}

/// A read of stage 1's tables: through stage 2 when there is one, where a
/// fault is a stage 2 fault on the walk (S1PTW).
fn readTable(space: *AddressSpace, regs: Regs, addr: u64, fault: *Fault, lvl: u2) AccessError!u64 {
    var pa = addr;
    if (regs.s2) |s2| {
        const o = stage2Walk(space, s2, addr, regs.gran16, fault) catch |e| {
            fault.s1ptw = true;
            return e;
        };
        if (!o.perms.r) {
            fault.fsc = Fault.permission(o.level);
            fault.s1ptw = true;
            return AccessError.Translation;
        }
        pa = o.pa;
        fault.stage2 = false;
    }
    return readDesc(space, pa) orelse {
        fault.fsc = Fault.walkAbort(lvl);
        return AccessError.Translation;
    };
}

/// Stage 2 for the IPA stage 1 gave (or the VA, stage 1 off): the PA, the
/// TLB entry finished with what stage 2 allows, a stage 2 fault if it
/// does not allow `kind`.
fn finishStage2(space: *AddressSpace, tlb: *Tlb, regs: Regs, e: *Tlb.Entry, ipa: u64, va: u64, kind: AccessKind, fault: *Fault) AccessError!u64 {
    const s2 = regs.s2 orelse return ipa;
    const o = try stage2Walk(space, s2, ipa, regs.gran16, fault);
    fault.stage2 = false;
    e.ipa_pn = ipa >> 12;
    e.ppn = o.pa >> 12;
    e.s2 = o.perms;
    e.s2level = o.level;
    tlb.put(e.*);
    if (!s2Allowed(o.perms, kind)) {
        fault.stage2 = true;
        fault.ipa = ipa;
        fault.fsc = Fault.permission(o.level);
        return AccessError.Translation;
    }
    return (o.pa & ~@as(u64, 0xfff)) | (va & 0xfff);
}

/// Translate `va` for an access of `kind`, at EL1 (`priv`) or EL0. The
/// physical address, or `error.Translation` with `fault.fsc` saying why.
pub fn translate(space: *AddressSpace, tlb: *Tlb, regs: Regs, va: u64, kind: AccessKind, priv: bool, fault: *Fault) AccessError!u64 {
    fault.stage2 = false;
    fault.s1ptw = false;
    if (regs.s1_off) {
        // Stage 2 alone: the VA is the IPA, and stage 1 allows anything.
        const vpn0 = va >> 12;
        if (tlb.find(vpn0, 0)) |e| return hit(e, va, kind, priv, fault);
        var e: Tlb.Entry = .{ .valid = true, .global = true, .vpn = vpn0, .perms = .{ .r1 = true, .w1 = true, .x1 = true, .r0 = true, .w0 = true, .x0 = true } };
        return finishStage2(space, tlb, regs, &e, va, va, kind, fault);
    }
    const tcr = regs.tcr;
    const half: u1 = if (regs.single) 0 else @truncate(va >> 55);
    const tbi = if (regs.single) (tcr >> 20) & 1 == 1 else (tcr >> (37 + @as(u6, half))) & 1 == 1;
    // With TBI the top byte is a tag: what counts is bit 55, extended --
    // or, with one range, nothing (the top byte reads as zero).
    const clean: u64 = if (!tbi) va else if (regs.single) va & 0x00ff_ffff_ffff_ffff else @bitCast(@as(i64, @bitCast(va << 8)) >> 8);
    const tsz_raw: u6 = @truncate(if (half == 0) tcr & 0x3f else (tcr >> 16) & 0x3f);
    const tsz: u6 = std.math.clamp(tsz_raw, 16, 39);
    const inputsize: u7 = 64 - @as(u7, tsz);
    const top = clean >> @intCast(inputsize);
    const fits = if (half == 0) top == 0 else top == (~@as(u64, 0) >> @intCast(inputsize));
    const epd = !regs.single and (tcr >> (if (half == 0) @as(u6, 7) else 23)) & 1 == 1;
    if (!fits or epd) {
        fault.fsc = Fault.translation(0);
        return AccessError.Translation;
    }
    const ttbr = if (half == 0) regs.ttbr0 else regs.ttbr1;
    const asid_ttbr = if ((tcr >> 22) & 1 == 1) regs.ttbr1 else regs.ttbr0;
    const asid: u16 = if (regs.single) 0 else if ((tcr >> 36) & 1 == 1) @truncate(asid_ttbr >> 48) else @as(u16, @truncate(asid_ttbr >> 48)) & 0xff;
    const vpn = clean >> 12;
    if (tlb.find(vpn, asid)) |e| return hit(e, va, kind, priv, fault);

    const g = granuleShift(half, (tcr >> (if (half == 0) @as(u6, 14) else 30)) & 3, regs.gran16);
    const stride: u6 = g - 3;
    const levels: u7 = @intCast((@as(u32, inputsize) - g + stride - 1) / stride);
    var level: u3 = @intCast(4 - levels);
    var table: u64 = ttbr & 0x0000_ffff_ffff_fffe;
    var ap_table: u2 = 0;
    var uxn_table = false;
    var pxn_table = false;
    while (true) {
        const shift: u7 = @as(u7, g) + @as(u7, stride) * (3 - @as(u7, level));
        const width: u7 = @min(@as(u7, stride), inputsize - shift);
        const idx = (clean >> @intCast(shift)) & ((@as(u64, 1) << @intCast(width)) - 1);
        // The table is aligned to its own size.
        const base = table & ~((@as(u64, 1) << @intCast(width + 3)) - 1);
        const lvl: u2 = @intCast(level);
        const desc = try readTable(space, regs, base + idx * 8, fault, lvl);
        if (desc & 1 == 0) {
            fault.fsc = Fault.translation(lvl);
            return AccessError.Translation;
        }
        const is_table = desc & 2 != 0;
        if (level < 3 and is_table) {
            ap_table |= @truncate(desc >> 61);
            uxn_table = uxn_table or (desc >> 60) & 1 == 1;
            pxn_table = pxn_table or (desc >> 59) & 1 == 1;
            table = desc & 0x0000_ffff_ffff_f000 & ~((@as(u64, 1) << g) - 1);
            level += 1;
            continue;
        }
        // A block (levels 1-2; not at level 1 for 16K/64K, nor at level 0),
        // or a page at level 3 (which must say so with bit 1).
        const block_ok = level == 2 or (level == 1 and g == 12);
        if ((level == 3 and !is_table) or (level < 3 and !block_ok)) {
            fault.fsc = Fault.translation(lvl);
            return AccessError.Translation;
        }
        if ((desc >> 10) & 1 == 0) {
            fault.fsc = Fault.accessFlag(lvl);
            return AccessError.Translation;
        }
        var ap: u2 = @truncate(desc >> 6); // AP[2:1]
        if (ap_table & 1 != 0 and !regs.single) ap &= 0b10; // no EL0 access below
        if (ap_table & 2 != 0) ap |= 0b10; // read-only below
        const el0_rw = ap == 0b01;
        const wxn = (regs.sctlr >> 19) & 1 == 1;
        const writable1 = ap & 0b10 == 0;
        const writable0 = ap == 0b01;
        var p = Perms{
            .r1 = true,
            .w1 = writable1,
            .r0 = ap & 1 != 0,
            .w0 = writable0,
        };
        if (regs.single) {
            p = .{ .r1 = true, .w1 = writable1 };
            p.x1 = (desc >> 54) & 1 == 0 and !uxn_table and !(wxn and writable1);
        } else {
            p.x1 = (desc >> 53) & 1 == 0 and !pxn_table and !el0_rw and !(wxn and writable1);
            p.x0 = (desc >> 54) & 1 == 0 and !uxn_table and !(wxn and writable0);
        }
        const out = (desc & 0x0000_ffff_ffff_ffff & ~((@as(u64, 1) << @intCast(shift)) - 1)) | (clean & ((@as(u64, 1) << @intCast(shift)) - 1));
        fault.leaf = desc;
        if (!regs.single and (desc >> 11) & 1 != 0 and half == 1) tlb.upper_ng = true;
        var e: Tlb.Entry = .{
            .valid = true,
            .global = regs.single or (desc >> 11) & 1 == 0,
            .vpn = vpn,
            .asid = asid,
            .ppn = out >> 12,
            .perms = p,
            .level = lvl,
        };
        if (!allowed(p, kind, priv)) {
            // Under stage 2 the entry would want its IPA's translation too.
            if (regs.s2 == null or regs.s2_tables_only) tlb.put(e);
            fault.fsc = Fault.permission(lvl);
            return AccessError.Translation;
        }
        if (regs.s2 != null and !regs.s2_tables_only) return finishStage2(space, tlb, regs, &e, out, va, kind, fault);
        tlb.put(e);
        return out;
    }
}

/// A TLB hit: stage 1's permission, then stage 2's.
fn hit(e: *const Tlb.Entry, va: u64, kind: AccessKind, priv: bool, fault: *Fault) AccessError!u64 {
    if (!allowed(e.perms, kind, priv)) {
        fault.fsc = Fault.permission(e.level);
        return AccessError.Translation;
    }
    if (!s2Allowed(e.s2, kind)) {
        fault.stage2 = true;
        fault.ipa = (e.ipa_pn << 12) | (va & 0xfff);
        fault.fsc = Fault.permission(e.s2level);
        return AccessError.Translation;
    }
    return (e.ppn << 12) | (va & 0xfff);
}

fn allowed(p: Perms, kind: AccessKind, priv: bool) bool {
    return switch (kind) {
        .read => if (priv) p.r1 else p.r0,
        .write => if (priv) p.w1 else p.w0,
        .fetch => if (priv) p.x1 else p.x0,
    };
}

const testing = std.testing;

test "a 4K-granule walk: a 1 GiB block, a 4K page, faults by level" {
    // 64K of RAM at 0, the tables in it.
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x10000);
    var tlb: Tlb = .{};
    var f: Fault = .{};
    // T0SZ 25 (39-bit VA, start at level 1), 4K granule.
    const regs = Regs{ .sctlr = 1, .tcr = 25, .ttbr0 = 0x1000, .ttbr1 = 0 };
    const put = struct {
        fn write(s: *AddressSpace, at: u64, v: u64) !void {
            var b: [8]u8 = undefined;
            std.mem.writeInt(u64, &b, v, .little);
            try s.writeBytes(at, &b);
        }
    }.write;
    // L1[1]: a block 0x40000000..0x7fffffff -> PA 0, AF, EL1 RW.
    try put(&space, 0x1000 + 8, 0x0000_0000 | (1 << 10) | 1);
    // L1[0]: a table at 0x2000; L2[0]: a table at 0x3000; L3[5]: a page
    // at VA 0x5000 -> PA 0x8000, AF, EL0 read-only (AP 11), UXN.
    try put(&space, 0x1000, 0x2000 | 3);
    try put(&space, 0x2000, 0x3000 | 3);
    try put(&space, 0x3000 + 5 * 8, 0x8000 | (1 << 10) | (3 << 6) | (1 << 54) | 3);
    try testing.expectEqual(@as(u64, 0x1234), try translate(&space, &tlb, regs, 0x4000_1234, .read, true, &f));
    try testing.expectEqual(@as(u64, 0x8abc), try translate(&space, &tlb, regs, 0x5abc, .read, false, &f));
    // Read-only at both ELs, and not executable at EL0.
    try testing.expectError(AccessError.Translation, translate(&space, &tlb, regs, 0x5abc, .write, true, &f));
    try testing.expectEqual(Fault.permission(3), f.fsc);
    try testing.expectError(AccessError.Translation, translate(&space, &tlb, regs, 0x5abc, .fetch, false, &f));
    // Nothing at L3[6]; nothing at L1[2].
    try testing.expectError(AccessError.Translation, translate(&space, &tlb, regs, 0x6000, .read, true, &f));
    try testing.expectEqual(Fault.translation(3), f.fsc);
    try testing.expectError(AccessError.Translation, translate(&space, &tlb, regs, 0x8000_0000, .read, true, &f));
    try testing.expectEqual(Fault.translation(1), f.fsc);
    // Beyond the 39-bit input range: level 0.
    try testing.expectError(AccessError.Translation, translate(&space, &tlb, regs, 0x80_0000_0000, .read, true, &f));
    try testing.expectEqual(Fault.translation(0), f.fsc);
}
