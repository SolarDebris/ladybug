//! The ARMv7-A MMU: the short-descriptor translation table walk, with
//! domains, access permissions and the fault status an abort reports
//! (DDI 0406C, B3.3 and B3.5).
//!
//! The walk reads the tables through the address space's *host* side, so a
//! table that lives in guest RAM is read without recursing into
//! translation, and a table in a device or in nothing at all is an
//! external abort rather than a hang.
//!
//! Results are cached in a small direct-mapped TLB at 4 KiB granularity --
//! a section is cached as the 4 KiB page the access touched -- keyed by the
//! virtual page, the ASID (a global page matches any) and nothing else,
//! because every change that can invalidate a translation already flushes
//! this TLB: TTBR0/TTBR1/TTBCR, DACR, SCTLR.M/AFE, the ASID in CONTEXTIDR,
//! and every c8 TLB maintenance operation. Permissions are *not* baked
//! into the cached entry's usability: the entry keeps them and every hit
//! checks them again for the access it is serving, so a permission or
//! domain fault stays exact.

const std = @import("std");
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const AccessKind = emu.space.AccessKind;
const AccessError = emu.space.AccessError;

/// Short-format FS[4:0] codes, as DFSR and IFSR report them.
pub const Fs = struct {
    pub const alignment: u5 = 0b00001;
    pub const translation_section: u5 = 0b00101;
    pub const translation_page: u5 = 0b00111;
    pub const access_flag_section: u5 = 0b00011;
    pub const access_flag_page: u5 = 0b00110;
    pub const domain_section: u5 = 0b01001;
    pub const domain_page: u5 = 0b01011;
    pub const permission_section: u5 = 0b01101;
    pub const permission_page: u5 = 0b01111;
    pub const external_first: u5 = 0b01100; // on a first-level table walk
    pub const external_second: u5 = 0b01110; // on a second-level walk
    pub const external: u5 = 0b01000; // synchronous, not on a walk
};

/// Why a translation failed, as the fault registers want it.
pub const Fault = struct {
    fs: u5,
    domain: u4 = 0,
};

/// The registers the walk reads. Passed in rather than reached for, so the
/// walk is a pure function of the state and can be tested on its own.
pub const Regs = struct {
    ttbr0: u64 = 0,
    ttbr1: u64 = 0,
    ttbcr: u32 = 0,
    dacr: u32 = 0,
    /// SCTLR.AFE: AP[0] is an access flag and permissions come from
    /// AP[2:1] -- the model Linux uses.
    afe: bool = false,
    /// The current ASID (CONTEXTIDR[7:0]).
    asid: u8 = 0,
};

/// What a page allows, kept so a TLB hit can be checked again.
pub const Perms = struct {
    /// AP[2:0] as the descriptor spelled it.
    ap: u3 = 0,
    xn: bool = false,
    pxn: bool = false,
    domain: u4 = 0,
    /// A section or supersection, rather than a second-level page: the
    /// fault codes differ.
    section: bool = false,
};

const Entry = struct {
    valid: bool = false,
    /// This entry is one 4 KiB slice of a bigger mapping -- a section, a
    /// supersection or a large page -- so invalidating any address in
    /// that mapping has to drop the other slices too.
    big: bool = false,
    /// The virtual page (va >> 12) and the physical one.
    vpn: u32 = 0,
    ppn: u32 = 0,
    asid: u8 = 0,
    global: bool = false,
    perms: Perms = .{},
};

pub const Tlb = struct {
    /// 1024 entries: four pages' worth of struct, and enough that a loop
    /// over a few hundred kilobytes of code and data does not thrash.
    pub const size = 1024;
    entries: [size]Entry = @splat(.{}),
    /// Any entry is a slice of a section, supersection or large page, so
    /// invalidating one address may have to drop entries at other slots.
    any_big: bool = false,

    pub fn flush(self: *Tlb) void {
        self.entries = @splat(.{});
        self.any_big = false;
    }

    /// Forget the entries for one virtual address (TLBIMVA/TLBIMVAA).
    ///
    /// A section or large page is cached as the 4 KiB slices that were
    /// touched, at different slots; invalidating one address of it has to
    /// drop all of them, so while any such mapping is cached this flushes
    /// the lot. That is what the architecture asks for -- the whole
    /// mapping goes -- and the alternative, keeping a base and size per
    /// entry and scanning, costs more than a flush of a cache this size.
    pub fn flushVa(self: *Tlb, va: u32) void {
        if (self.any_big) {
            self.flush();
            return;
        }
        const i = (va >> 12) % size;
        self.entries[i] = .{};
    }

    /// Forget every non-global entry of one ASID (TLBIASID).
    pub fn flushAsid(self: *Tlb, asid: u8) void {
        for (&self.entries) |*e| {
            if (e.valid and !e.global and e.asid == asid) e.* = .{};
        }
    }

    fn find(self: *const Tlb, vpn: u32, asid: u8) ?*const Entry {
        const e = &self.entries[vpn % size];
        if (!e.valid or e.vpn != vpn) return null;
        if (!e.global and e.asid != asid) return null;
        return e;
    }

    fn put(self: *Tlb, e: Entry) void {
        self.entries[e.vpn % size] = e;
        if (e.big) self.any_big = true;
    }
};

/// Is this access allowed? Null if it is, else why not.
pub fn check(p: Perms, afe: bool, kind: AccessKind, priv: bool) ?Fault {
    const dom_fault: u5 = if (p.section) Fs.domain_section else Fs.domain_page;
    _ = dom_fault;
    const perm_fault: u5 = if (p.section) Fs.permission_section else Fs.permission_page;
    // Execute-never, which is a permission fault for a fetch only.
    if (kind == .fetch and (p.xn or (priv and p.pxn))) return .{ .fs = perm_fault, .domain = p.domain };
    const write = kind == .write;
    const ok = if (afe) switch (@as(u2, @truncate(p.ap >> 1))) {
        // AP[2:1], with AP[0] the access flag checked during the walk.
        0b00 => priv, // privileged read/write, no user access
        0b01 => true, // read/write at both levels
        0b10 => priv and !write, // privileged read-only
        0b11 => !write, // read-only at both levels
    } else switch (p.ap) {
        0b000 => false, // no access at either level
        0b001 => priv, // privileged read/write
        0b010 => priv or !write, // privileged read/write, user read-only
        0b011 => true,
        0b100 => false, // reserved
        0b101 => priv and !write, // privileged read-only
        0b110, 0b111 => !write, // read-only at both levels
    };
    if (!ok) return .{ .fs = perm_fault, .domain = p.domain };
    return null;
}

/// Translate `va` for `kind`, at `priv` or not. On success the physical
/// address; on failure `error.Translation`, with `fault.*` set to what the
/// fault registers should say.
pub fn translate(
    space: *AddressSpace,
    tlb: *Tlb,
    regs: Regs,
    va: u32,
    kind: AccessKind,
    priv: bool,
    fault: *Fault,
) AccessError!u64 {
    const vpn = va >> 12;
    if (tlb.find(vpn, regs.asid)) |e| {
        if (check(e.perms, regs.afe, kind, priv)) |f| {
            fault.* = f;
            return AccessError.Translation;
        }
        return (@as(u64, e.ppn) << 12) | (va & 0xfff);
    }

    // -- the first level ----------------------------------------------------
    const n: u5 = @truncate(regs.ttbcr & 7);
    const use_ttbr1 = n != 0 and (va >> @intCast(32 - @as(u6, n))) != 0;
    const base: u64 = if (use_ttbr1)
        regs.ttbr1 & ~@as(u64, 0x3fff)
    else
        regs.ttbr0 & ~((@as(u64, 1) << @intCast(14 - @as(u6, n))) - 1);
    const l1_index: u32 = if (use_ttbr1)
        va >> 20
    else
        (va >> 20) & ((@as(u32, 1) << @intCast(12 - @as(u6, n))) - 1);

    const l1 = readTable(space, base + @as(u64, l1_index) * 4) orelse {
        fault.* = .{ .fs = Fs.external_first };
        return AccessError.Translation;
    };
    const l1_type: u2 = @truncate(l1);

    var perms = Perms{};
    var ppn: u32 = 0;
    var global = false;
    var big = false;

    switch (l1_type) {
        0b00 => {
            fault.* = .{ .fs = Fs.translation_section };
            return AccessError.Translation;
        },
        0b01 => {
            // A second-level table. The domain and PXN come from here.
            perms.domain = @truncate((l1 >> 5) & 0xf);
            perms.pxn = (l1 >> 2) & 1 != 0;
            if (domainFault(regs.dacr, perms.domain)) |skip| {
                if (!skip) {
                    fault.* = .{ .fs = Fs.domain_page, .domain = perms.domain };
                    return AccessError.Translation;
                }
            }
            const l2_base = @as(u64, l1) & ~@as(u64, 0x3ff);
            const l2_index = (va >> 12) & 0xff;
            const l2 = readTable(space, l2_base + @as(u64, l2_index) * 4) orelse {
                fault.* = .{ .fs = Fs.external_second, .domain = perms.domain };
                return AccessError.Translation;
            };
            const l2_type: u2 = @truncate(l2);
            if (l2_type == 0b00) {
                fault.* = .{ .fs = Fs.translation_page, .domain = perms.domain };
                return AccessError.Translation;
            }
            perms.ap = @truncate(((l2 >> 4) & 3) | ((l2 >> 7) & 4));
            global = (l2 >> 11) & 1 == 0;
            if (l2_type == 0b01) {
                // A large page: 64 KiB, cached as the 4 KiB slice touched.
                big = true;
                perms.xn = (l2 >> 15) & 1 != 0;
                ppn = ((l2 & 0xffff_0000) | (va & 0x0000_f000)) >> 12;
            } else {
                // A small page: 4 KiB, with XN in bit 0.
                perms.xn = l2 & 1 != 0;
                ppn = (l2 & 0xffff_f000) >> 12;
            }
        },
        0b10, 0b11 => {
            // A section (1 MiB) or supersection (16 MiB), cached as the
            // 4 KiB slice touched.
            perms.section = true;
            big = true;
            // A supersection has no domain field: bits [8:5] are part of
            // the extended base address, and it is always domain 0.
            perms.domain = if ((l1 >> 18) & 1 != 0) 0 else @as(u4, @truncate((l1 >> 5) & 0xf));
            perms.pxn = l1 & 1 != 0;
            perms.xn = (l1 >> 4) & 1 != 0;
            perms.ap = @truncate(((l1 >> 10) & 3) | ((l1 >> 13) & 4));
            global = (l1 >> 17) & 1 == 0;
            if (domainFault(regs.dacr, perms.domain)) |skip| {
                if (!skip) {
                    fault.* = .{ .fs = Fs.domain_section, .domain = perms.domain };
                    return AccessError.Translation;
                }
            }
            if ((l1 >> 18) & 1 != 0) {
                // A supersection: the extended physical bits are not
                // modelled (this core reports a 32-bit physical space).
                ppn = ((l1 & 0xff00_0000) | (va & 0x00ff_f000)) >> 12;
            } else {
                ppn = ((l1 & 0xfff0_0000) | (va & 0x000f_f000)) >> 12;
            }
        },
    }

    // The access flag, when SCTLR.AFE selects the simplified model.
    if (regs.afe and perms.ap & 1 == 0) {
        fault.* = .{
            .fs = if (perms.section) Fs.access_flag_section else Fs.access_flag_page,
            .domain = perms.domain,
        };
        return AccessError.Translation;
    }

    // A manager domain skips the permission check but is still cached, so
    // the entry records the domain and every hit asks again.
    const manager = (regs.dacr >> @intCast(2 * @as(u6, perms.domain))) & 3 == 3;
    if (!manager) {
        if (check(perms, regs.afe, kind, priv)) |f| {
            fault.* = f;
            // Cache it anyway: the next access may be allowed (a read of a
            // read-only page after a refused write), and the check runs on
            // every hit.
            tlb.put(.{ .valid = true, .vpn = vpn, .ppn = ppn, .asid = regs.asid, .global = global, .perms = perms, .big = big });
            return AccessError.Translation;
        }
    } else {
        // Record it as full access, which is what a manager domain means.
        perms.ap = 0b011;
        perms.xn = false;
        perms.pxn = false;
    }

    tlb.put(.{ .valid = true, .vpn = vpn, .ppn = ppn, .asid = regs.asid, .global = global, .perms = perms, .big = big });
    return (@as(u64, ppn) << 12) | (va & 0xfff);
}

/// DACR for one domain: null to check permissions (client), true to skip
/// them (manager), false for a domain fault.
fn domainFault(dacr: u32, domain: u4) ?bool {
    return switch ((dacr >> @intCast(2 * @as(u6, domain))) & 3) {
        0b00, 0b10 => false, // no access, and reserved as no access
        0b11 => true, // manager
        else => null, // client: check the permissions
    };
}

/// One table entry, read host-side (little-endian: a big-endian table
/// needs SCTLR.EE, which comes with the BE8 work).
fn readTable(space: *AddressSpace, pa: u64) ?u32 {
    var buf: [4]u8 = undefined;
    space.readBytes(pa, &buf) catch return null;
    return std.mem.readInt(u32, &buf, .little);
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A space with 1 MiB of RAM at 0x40000000 for the tables, and a second
/// megabyte to map.
fn testSpace(s: *AddressSpace) !void {
    try s.addRam("ram", 0x4000_0000, 0x20_0000);
}

test "a section maps, and its permissions are checked" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try testSpace(&s);
    // One L1 table at 0x40000000: identity-map 0x40100000 as a section,
    // read/write at both levels (AP = 0b011).
    const ttb: u64 = 0x4000_0000;
    const desc: u32 = 0x4010_0000 | (0b11 << 10) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&desc));
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    const regs = Regs{ .ttbr0 = ttb, .dacr = 0x5555_5555 };

    try testing.expectEqual(0x4010_0abc, try translate(&s, &tlb, regs, 0x4010_0abc, .read, true, &f));
    try testing.expectEqual(0x4010_0abc, try translate(&s, &tlb, regs, 0x4010_0abc, .write, true, &f));
    // The second one came from the TLB; the answer is the same either way.
    try testing.expectEqual(0x4010_1000, try translate(&s, &tlb, regs, 0x4010_1000, .read, false, &f));

    // Nothing maps 0x50000000: a section translation fault.
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x5000_0000, .read, true, &f));
    try testing.expectEqual(Fs.translation_section, f.fs);
}

test "a read-only section refuses a write but allows a read" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try testSpace(&s);
    const ttb: u64 = 0x4000_0000;
    // AP = 0b101: privileged read-only, no user access.
    const desc: u32 = 0x4010_0000 | (1 << 15) | (1 << 10) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&desc));
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    const regs = Regs{ .ttbr0 = ttb, .dacr = 0x5555_5555 };

    try testing.expectEqual(0x4010_0000, try translate(&s, &tlb, regs, 0x4010_0000, .read, true, &f));
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_0000, .write, true, &f));
    try testing.expectEqual(Fs.permission_section, f.fs);
    // ...and the read still works afterwards, from the cached entry.
    try testing.expectEqual(0x4010_0004, try translate(&s, &tlb, regs, 0x4010_0004, .read, true, &f));
    // Unprivileged has no access at all.
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_0000, .read, false, &f));
}

test "a no-access domain faults whatever the page says" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try testSpace(&s);
    const ttb: u64 = 0x4000_0000;
    // Domain 1, AP = 0b011 (full access), but DACR says no access.
    const desc: u32 = 0x4010_0000 | (0b11 << 10) | (1 << 5) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&desc));
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    var regs = Regs{ .ttbr0 = ttb, .dacr = 0 };
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_0000, .read, true, &f));
    try testing.expectEqual(Fs.domain_section, f.fs);
    try testing.expectEqual(1, f.domain);

    // A manager domain ignores the page's permissions.
    const ro: u32 = 0x4010_0000 | (1 << 15) | (1 << 10) | (1 << 5) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&ro));
    tlb.flush();
    regs.dacr = 0b11 << 2; // domain 1: manager
    try testing.expectEqual(0x4010_0000, try translate(&s, &tlb, regs, 0x4010_0000, .write, true, &f));
}

test "a small page through a second-level table, and execute-never" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try testSpace(&s);
    const ttb: u64 = 0x4000_0000;
    const l2: u64 = 0x4000_4000;
    const l1: u32 = @intCast(l2 | (1 << 0)); // a page table, domain 0
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&l1));
    // A small page at 0x40100000 -> 0x40110000, full access, XN.
    const page: u32 = 0x4011_0000 | (0b11 << 4) | (0b10) | 1;
    try s.writeBytes(l2 + (0 * 4), std.mem.asBytes(&page));
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    const regs = Regs{ .ttbr0 = ttb, .dacr = 0x5555_5555 };

    try testing.expectEqual(0x4011_0010, try translate(&s, &tlb, regs, 0x4010_0010, .read, true, &f));
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_0010, .fetch, true, &f));
    try testing.expectEqual(Fs.permission_page, f.fs);
    // The next page of the same table is not mapped.
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_1000, .read, true, &f));
    try testing.expectEqual(Fs.translation_page, f.fs);
}

test "the access flag faults when AFE is on and AP[0] is clear" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try testSpace(&s);
    const ttb: u64 = 0x4000_0000;
    // AFE: AP[2:1] = 01 (read/write both levels), AP[0] = 0 (not accessed).
    const desc: u32 = 0x4010_0000 | (0b01 << 11) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&desc));
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    var regs = Regs{ .ttbr0 = ttb, .dacr = 0x5555_5555, .afe = true };
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_0000, .read, true, &f));
    try testing.expectEqual(Fs.access_flag_section, f.fs);

    // With the flag set it translates, and AP[2:1] = 10 is read-only.
    const seen: u32 = desc | (1 << 10);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&seen));
    tlb.flush();
    try testing.expectEqual(0x4010_0000, try translate(&s, &tlb, regs, 0x4010_0000, .write, true, &f));
    // Privileged read-only under AFE is AP[2:1] = 0b10, which is AP2
    // (bit 15) set and AP[1] (bit 11) clear, with the access flag on.
    const ro: u32 = 0x4010_0000 | (1 << 15) | (1 << 10) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&ro));
    tlb.flush();
    try testing.expectEqual(0x4010_0000, try translate(&s, &tlb, regs, 0x4010_0000, .read, true, &f));
    try testing.expectError(AccessError.Translation, translate(&s, &tlb, regs, 0x4010_0000, .write, true, &f));
    regs.afe = false;
}

test "TTBCR.N splits the address space between the two bases" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("low", 0x0000_0000, 0x10_0000);
    try s.addRam("ram", 0x4000_0000, 0x20_0000);
    // N = 1: VA[31] selects, TTBR0 covers the low half with a 2 KiB table.
    const ttb0: u64 = 0x4000_0000;
    const ttb1: u64 = 0x4000_8000;
    // Section bases are 1 MiB aligned: bits[31:20] of the descriptor.
    const low: u32 = 0x4010_0000 | (0b11 << 10) | (1 << 1);
    const high: u32 = 0x4000_0000 | (0b11 << 10) | (1 << 1);
    try s.writeBytes(ttb0 + (0x001 * 4), std.mem.asBytes(&low)); // VA 0x00100000
    try s.writeBytes(ttb1 + (0x801 * 4), std.mem.asBytes(&high)); // VA 0x80100000
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    const regs = Regs{ .ttbr0 = ttb0, .ttbr1 = ttb1, .ttbcr = 1, .dacr = 0x5555_5555 };
    try testing.expectEqual(0x4010_0abc, try translate(&s, &tlb, regs, 0x0010_0abc, .read, true, &f));
    try testing.expectEqual(0x4000_0abc, try translate(&s, &tlb, regs, 0x8010_0abc, .read, true, &f));
}

test "the TLB forgets what maintenance tells it to" {
    var tlb = Tlb{};
    tlb.put(.{ .valid = true, .vpn = 0x4010_0, .ppn = 0x4010_0, .asid = 7 });
    tlb.put(.{ .valid = true, .vpn = 0x4020_0, .ppn = 0x4020_0, .asid = 7, .global = true });
    try testing.expect(tlb.find(0x4010_0, 7) != null);
    try testing.expect(tlb.find(0x4010_0, 8) == null); // another ASID
    try testing.expect(tlb.find(0x4020_0, 8) != null); // global: any ASID

    tlb.flushVa(0x4010_0123);
    try testing.expect(tlb.find(0x4010_0, 7) == null);

    tlb.put(.{ .valid = true, .vpn = 0x4010_0, .ppn = 0x4010_0, .asid = 7 });
    tlb.flushAsid(7);
    try testing.expect(tlb.find(0x4010_0, 7) == null);
    try testing.expect(tlb.find(0x4020_0, 7) != null); // global survives
    tlb.flush();
    try testing.expect(tlb.find(0x4020_0, 7) == null);
}

test "invalidating one address of a section drops the whole mapping" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0x4000_0000, 0x20_0000);
    const ttb: u64 = 0x4000_0000;
    const first: u32 = 0x4010_0000 | (0b11 << 10) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&first));
    var tlb = Tlb{};
    var f = Fault{ .fs = 0 };
    const regs = Regs{ .ttbr0 = ttb, .dacr = 0x5555_5555 };
    // Two pages of the one section, at two different TLB slots.
    try testing.expectEqual(0x4010_0000, try translate(&s, &tlb, regs, 0x4010_0000, .read, true, &f));
    try testing.expectEqual(0x4010_1000, try translate(&s, &tlb, regs, 0x4010_1000, .read, true, &f));
    // Remap the section and invalidate only its base: the guest expects
    // the whole section to go, which is what the architecture says.
    // (1 MiB aligned: a section base is bits [31:20].)
    const second: u32 = 0x4000_0000 | (0b11 << 10) | (1 << 1);
    try s.writeBytes(ttb + (0x401 * 4), std.mem.asBytes(&second));
    tlb.flushVa(0x4010_0000);
    try testing.expectEqual(0x4000_0000, try translate(&s, &tlb, regs, 0x4010_0000, .read, true, &f));
    try testing.expectEqual(0x4000_1000, try translate(&s, &tlb, regs, 0x4010_1000, .read, true, &f));
}
