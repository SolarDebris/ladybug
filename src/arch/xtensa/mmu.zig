//! The Xtensa MMUs (PLAN.md M20, XT-5), as QEMU's mmu_helper.c keeps them:
//! the full MMU with page table (`ptp`: dc233c's ITLB of 7 ways and DTLB of
//! 10, autorefill ways 0-3 refilled from the page table at PTEVADDR, ways
//! 4-6 configured by ITLBCFG/DTLBCFG, the spanning way 6 mapping 1:1 out of
//! reset, rings by RASID) and region protection (`region`: lx106's 8 x
//! 512 MiB regions, way 0 of each TLB, attributes only).

const std = @import("std");
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const AccessKind = emu.space.AccessKind;
const config = @import("config.zig");
const Config = config.Config;
const SR = config.SR;

pub const Cause = struct {
    pub const inst_tlb_miss: u32 = 16;
    pub const inst_tlb_multi_hit: u32 = 17;
    pub const inst_fetch_privilege: u32 = 18;
    pub const inst_fetch_prohibited: u32 = 20;
    pub const ls_tlb_miss: u32 = 24;
    pub const ls_tlb_multi_hit: u32 = 25;
    pub const ls_privilege: u32 = 26;
    pub const load_prohibited: u32 = 28;
    pub const store_prohibited: u32 = 29;
};

pub const Entry = extern struct {
    vaddr: u32 = 0,
    paddr: u32 = 0,
    asid: u8 = 0,
    attr: u8 = 0,
    variable: bool = true,
    _pad: u8 = 0,
};

pub const Access = struct {
    read: bool,
    write: bool,
    exec: bool,
    isolate: bool,
    /// The cache attribute (S32C1I's ATOMCTL field goes by it).
    cache: Cache = .none,
};

pub const Cache = enum { none, bypass, wt, wb };

const region_mask: u32 = 0xe0000000;

pub fn Mmu(comptime cfg: Config) type {
    return extern struct {
        const Self = @This();
        const ptp = cfg.mmu == .ptp;
        const iways = if (ptp) 7 else 1;
        const dways = if (ptp) 10 else 1;
        const way_size = [10]u32{ 4, 4, 4, 4, 4, 4, 8, 1, 1, 1 };

        itlb: [iways][8]Entry = @splat(@splat(.{})),
        dtlb: [dways][8]Entry = @splat(@splat(.{})),
        autorefill_idx: u32 = 0,
        /// The cause of the last translation that failed.
        cause: u32 = 0,
        /// An entry changed since the CPU last looked (QEMU flushes the
        /// pages concerned): what was cached of the translation goes.
        dirty: bool = false,

        pub fn reset(self: *Self, sr: *[256]u32) void {
            self.* = .{};
            if (ptp) {
                sr[SR.RASID] = 0x04030201;
                sr[SR.ITLBCFG] = 0;
                sr[SR.DTLBCFG] = 0;
                // The spanning way: 8 x 512 MiB, 1:1, ring 0, bypass.
                for (0..8) |ei| {
                    const v: u32 = @as(u32, @intCast(ei)) << 29;
                    self.itlb[6][ei] = .{ .vaddr = v, .paddr = v, .asid = 1, .attr = 3, .variable = true };
                    self.dtlb[6][ei] = .{ .vaddr = v, .paddr = v, .asid = 1, .attr = 3, .variable = true };
                }
            } else {
                for (0..8) |ei| {
                    const v: u32 = @as(u32, @intCast(ei)) << 29;
                    self.itlb[0][ei] = .{ .vaddr = v, .paddr = v, .asid = 1, .attr = 2, .variable = true };
                    self.dtlb[0][ei] = .{ .vaddr = v, .paddr = v, .asid = 1, .attr = 2, .variable = true };
                }
            }
        }

        fn tlb(self: *Self, dtlb: bool) [][8]Entry {
            return if (dtlb) &self.dtlb else &self.itlb;
        }

        fn nways(dtlb: bool) u32 {
            return if (dtlb) dways else iways;
        }

        fn pageSize(sr: *const [256]u32, dtlb: bool, way: u32) u5 {
            const c = sr[if (dtlb) SR.DTLBCFG else SR.ITLBCFG];
            return switch (way) {
                4 => @truncate((c >> 16) & 3),
                5 => @truncate((c >> 20) & 1),
                6 => @truncate((c >> 24) & 1),
                else => 0,
            };
        }

        /// The VA bits way `way` translates.
        fn addrMask(sr: *const [256]u32, dtlb: bool, way: u32) u32 {
            if (!ptp) return region_mask;
            const ps = pageSize(sr, dtlb, way);
            return switch (way) {
                4 => @as(u32, 0xfff00000) << (ps * 2),
                5 => @as(u32, 0xf8000000) << ps,
                6 => @as(u32, 0xf0000000) << (1 - ps),
                else => 0xfffff000,
            };
        }

        fn vpnMask(sr: *const [256]u32, dtlb: bool, way: u32) u32 {
            if (way < 4) return 0xffffc000;
            if (way == 4) return addrMask(sr, dtlb, way) << 2;
            if (way <= 6) return addrMask(sr, dtlb, way) << (if (way == 5) 2 else 3);
            return 0xfffff000;
        }

        /// QEMU's split_tlb_entry_spec_way: the VPN and entry index of `v`
        /// in way `wi`.
        fn split(sr: *const [256]u32, v: u32, dtlb: bool, wi_in: u32) struct { vpn: u32, ei: u32 } {
            const wi = if (dtlb) wi_in else wi_in & 7;
            const ps = pageSize(sr, dtlb, wi);
            const ei: u32 = switch (wi) {
                0...3 => (v >> 12) & 3,
                4 => (v >> (20 + @as(u5, ps) * 2)) & 3,
                5 => (v >> (27 + ps)) & 3,
                6 => (v >> (29 - ps)) & 7,
                else => 0,
            };
            return .{ .vpn = v & addrMask(sr, dtlb, wi), .ei = ei };
        }

        fn getRing(sr: *const [256]u32, asid: u8) u8 {
            for (0..4) |i| {
                if ((sr[SR.RASID] >> @intCast(i * 8)) & 0xff == asid) return @intCast(i);
            }
            return 0xff;
        }

        const Hit = struct { wi: u32, ei: u32, ring: u8 };

        /// QEMU's xtensa_tlb_lookup.
        fn lookupTlb(self: *Self, sr: *const [256]u32, addr: u32, dtlb: bool) error{Fault}!Hit {
            var nhits: u32 = 0;
            var hit: Hit = undefined;
            const t = self.tlb(dtlb);
            for (0..nways(dtlb)) |wi| {
                const sp = split(sr, addr, dtlb, @intCast(wi));
                const e = &t[wi][sp.ei];
                if (e.vaddr == sp.vpn and e.asid != 0) {
                    const ring = getRing(sr, e.asid);
                    if (ring < 4) {
                        nhits += 1;
                        if (nhits > 1) {
                            self.cause = if (dtlb) Cause.ls_tlb_multi_hit else Cause.inst_tlb_multi_hit;
                            return error.Fault;
                        }
                        hit = .{ .wi = @intCast(wi), .ei = sp.ei, .ring = ring };
                    }
                }
            }
            if (nhits == 0) {
                self.cause = if (dtlb) Cause.ls_tlb_miss else Cause.inst_tlb_miss;
                return error.Fault;
            }
            return hit;
        }

        fn setEntryMmu(sr: *const [256]u32, e: *Entry, dtlb: bool, wi: u32, vpn: u32, pte: u32) void {
            e.vaddr = vpn;
            e.paddr = pte & addrMask(sr, dtlb, wi);
            e.asid = @truncate(sr[SR.RASID] >> @intCast((pte >> 1) & 0x18));
            e.attr = @truncate(pte & 0xf);
        }

        fn setEntry(self: *Self, sr: *const [256]u32, dtlb: bool, wi: u32, ei: u32, vpn: u32, pte: u32) void {
            const e = &self.tlb(dtlb)[wi][ei];
            if (ptp) {
                if (e.variable) setEntryMmu(sr, e, dtlb, wi, vpn, pte);
            } else {
                e.attr = @truncate(pte & 0xf);
            }
            self.dirty = true;
        }

        fn mmuAccess(attr: u8) Access {
            var a = Access{ .read = false, .write = false, .exec = false, .isolate = false };
            if (attr < 12) {
                a.read = true;
                a.exec = attr & 1 != 0;
                a.write = attr & 2 != 0;
                a.cache = switch (attr & 0xc) {
                    0 => .bypass,
                    4 => .wb,
                    else => .wt,
                };
            } else if (attr == 13) {
                a.read = true;
                a.write = true;
                a.isolate = true;
            }
            return a;
        }

        fn regionAccess(attr: u8) Access {
            return switch (attr & 0xf) {
                0 => .{ .read = true, .write = true, .exec = false, .isolate = false, .cache = .wt },
                1 => .{ .read = true, .write = true, .exec = true, .isolate = false, .cache = .wt },
                2 => .{ .read = true, .write = true, .exec = true, .isolate = false, .cache = .bypass },
                4, 5 => .{ .read = true, .write = true, .exec = true, .isolate = false, .cache = .wb },
                3 => .{ .read = false, .write = false, .exec = true, .isolate = false, .cache = .wb },
                14 => .{ .read = true, .write = true, .exec = false, .isolate = true },
                else => .{ .read = false, .write = false, .exec = false, .isolate = false },
            };
        }

        fn granted(a: Access, kind: AccessKind) bool {
            return switch (kind) {
                .read => a.read,
                .write => a.write,
                .fetch => a.exec,
            };
        }

        fn prohibited(kind: AccessKind) u32 {
            return switch (kind) {
                .read => Cause.load_prohibited,
                .write => Cause.store_prohibited,
                .fetch => Cause.inst_fetch_prohibited,
            };
        }

        const Result = struct { pa: u32, access: Access, size: u32 };

        /// QEMU's get_physical_addr_mmu (`update`: a real access, which may
        /// autorefill; else a probe, which may not change anything).
        fn physMmu(self: *Self, sr: *[256]u32, va: u32, kind: AccessKind, ring: u2, space: ?*AddressSpace, update: bool, may_pt: bool) error{Fault}!Result {
            const dtlb = kind != .fetch;
            var e: Entry = undefined;
            var wi: u32 = undefined;
            var ering: u8 = undefined;
            if (self.lookupTlb(sr, va, dtlb)) |hit| {
                e = self.tlb(dtlb)[hit.wi][hit.ei];
                wi = hit.wi;
                ering = hit.ring;
            } else |err| {
                const miss = self.cause == Cause.ls_tlb_miss or self.cause == Cause.inst_tlb_miss;
                if (!miss or !may_pt) return err;
                const saved = self.cause;
                const pte = self.getPte(sr, va, space) orelse {
                    self.cause = saved;
                    return err;
                };
                if (!update) {
                    // A probe: no refill. The fast path declines the page.
                    self.cause = saved;
                    return err;
                }
                ering = @truncate((pte >> 4) & 3);
                const sp = split(sr, va, dtlb, 0);
                self.autorefill_idx +%= 1;
                wi = self.autorefill_idx & 3;
                self.setEntry(sr, dtlb, wi, sp.ei, sp.vpn, pte);
                sr[SR.EXCVADDR] = va;
                e = self.tlb(dtlb)[wi][sp.ei];
            }
            if (ering < ring) {
                self.cause = if (dtlb) Cause.ls_privilege else Cause.inst_fetch_privilege;
                return error.Fault;
            }
            var a = mmuAccess(e.attr);
            if (dtlb) a.exec = false else {
                a.read = false;
                a.write = false;
            }
            if (!granted(a, kind)) {
                self.cause = prohibited(kind);
                return error.Fault;
            }
            const mask = addrMask(sr, dtlb, wi);
            return .{ .pa = e.paddr | (va & ~mask), .access = a, .size = ~mask +% 1 };
        }

        /// The PTE for `va` from the page table at PTEVADDR, itself mapped
        /// through the DTLB (not refilled).
        fn getPte(self: *Self, sr: *[256]u32, va: u32, space: ?*AddressSpace) ?u32 {
            const pt_va = (sr[SR.PTEVADDR] | (va >> 10)) & 0xfffffffc;
            const saved = self.cause;
            defer self.cause = saved;
            const r = self.physMmu(sr, pt_va, .read, 0, space, false, false) catch return null;
            const sp = space orelse return null;
            var buf: [4]u8 = undefined;
            sp.readBytes(r.pa, &buf) catch return null;
            return std.mem.readInt(u32, &buf, .little);
        }

        fn physRegion(self: *Self, va: u32, kind: AccessKind) error{Fault}!Result {
            const dtlb = kind != .fetch;
            const e = self.tlb(dtlb)[0][(va >> 29) & 7];
            const a = regionAccess(e.attr);
            if (!granted(a, kind)) {
                self.cause = prohibited(kind);
                return error.Fault;
            }
            return .{ .pa = e.paddr | (va & ~region_mask), .access = a, .size = 0x20000000 };
        }

        fn phys(self: *Self, sr: *[256]u32, va: u32, kind: AccessKind, ring: u2, space: ?*AddressSpace, update: bool) error{Fault}!Result {
            if (ptp) return self.physMmu(sr, va, kind, ring, space, update, true);
            return self.physRegion(va, kind);
        }

        pub fn translate(self: *Self, sr: *[256]u32, va: u32, kind: AccessKind, ring: u2, space: *AddressSpace) error{Fault}!u64 {
            const r = try self.phys(sr, va, kind, ring, space, true);
            return r.pa;
        }

        /// The fast path's question: the page's physical address, if all of
        /// it allows `kind` with nothing to refill.
        pub fn probe(self: *Self, sr: *[256]u32, page: u32, kind: AccessKind, ring: u2) ?u64 {
            const saved = self.cause;
            defer self.cause = saved;
            const r = self.phys(sr, page, kind, ring, null, false) catch return null;
            if (r.size < 0x1000) return null;
            return r.pa;
        }

        /// S32C1I's check: the translation for a write, and its access.
        pub fn lookup(self: *Self, sr: *[256]u32, va: u32, kind: AccessKind, ring: u2, space: *AddressSpace) error{Fault}!Access {
            const r = try self.phys(sr, va, kind, ring, space, true);
            return r.access;
        }

        /// The TLB instructions (`lift.Tlb`): RxTLB0/1, IxTLB, PxTLB, WxTLB.
        pub fn op(self: *Self, sr: *[256]u32, o: u32, a: u32, b: u32, cur_ring: u2, space: *AddressSpace) error{Fault}!u32 {
            _ = space;
            _ = cur_ring;
            const dtlb = o & 16 != 0;
            switch (o & 0xf) {
                0 => {
                    // RxTLB0.
                    if (!ptp) return a & region_mask;
                    const sp = self.spec(sr, a, dtlb) orelse return 0;
                    const e = self.tlb(dtlb)[sp.wi][sp.ei];
                    return (e.vaddr & vpnMask(sr, dtlb, sp.wi)) | e.asid;
                },
                1 => {
                    // RxTLB1.
                    const sp = self.spec(sr, a, dtlb) orelse return 0;
                    const e = self.tlb(dtlb)[sp.wi][sp.ei];
                    return e.paddr | e.attr;
                },
                2 => {
                    // IxTLB.
                    if (!ptp) return 0;
                    const sp = self.spec(sr, a, dtlb) orelse return 0;
                    const e = &self.tlb(dtlb)[sp.wi][sp.ei];
                    if (e.variable and e.asid != 0) {
                        e.asid = 0;
                        self.dirty = true;
                    }
                    return 0;
                },
                3 => {
                    // PxTLB: the ring of the current PS, not EXCM's.
                    if (!ptp) return (a & region_mask) | 1;
                    const ring: u8 = @truncate((sr[config.SR.PS] >> 6) & 3);
                    const hit = self.lookupTlb(sr, a, dtlb) catch {
                        if (self.cause == Cause.ls_tlb_multi_hit or self.cause == Cause.inst_tlb_multi_hit) return error.Fault;
                        return 0;
                    };
                    if (hit.ring >= ring) return (a & 0xfffff000) | hit.wi | (if (dtlb) @as(u32, 0x10) else 0x8);
                    return 0;
                },
                4 => {
                    // WxTLB at, as: a is the entry spec (as), b the PTE (at).
                    const sp = self.spec(sr, a, dtlb) orelse return 0;
                    self.setEntry(sr, dtlb, sp.wi, sp.ei, sp.vpn, b);
                    return 0;
                },
                else => return 0,
            }
        }

        /// QEMU's split_tlb_entry_spec: the way (from the low bits), entry and
        /// VPN an entry spec names, or null for a way the TLB lacks.
        fn spec(self: *Self, sr: *const [256]u32, v: u32, dtlb: bool) ?struct { wi: u32, ei: u32, vpn: u32 } {
            _ = self;
            if (!ptp) return .{ .wi = 0, .ei = (v >> 29) & 7, .vpn = v & region_mask };
            const wi = v & (if (dtlb) @as(u32, 0xf) else 0x7);
            if (wi >= nways(dtlb)) return null;
            const sp = split(sr, v, dtlb, wi);
            if (sp.ei >= way_size[wi]) return null;
            return .{ .wi = wi, .ei = sp.ei, .vpn = sp.vpn };
        }
    };
}
