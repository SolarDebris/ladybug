//! x86 paging (PLAN.md M14, X86-3): the walk QEMU's `mmu_translate` does
//! for qemu64 -- 32-bit paging (4 KiB pages, and 4 MiB ones under CR4.PSE,
//! with PSE-36's high bits), PAE and 4-level paging (4 KiB and 2 MiB pages;
//! 1 GiB ones only with PDPE1GB, which qemu64 lacks, so a PDPTE's PS is a
//! reserved bit there) -- with the U/S, R/W, NX and CR0.WP checks, the A
//! and D bits, and #PF's error code. A canonical check comes first in long
//! mode (a non-canonical address is #GP, the stack's too, as QEMU raises).
//!
//! The walk reads and writes the tables through `Phys`, physical memory.
//! QEMU's order: at each level the entry must be present, then free of
//! reserved bits, then its A bit is set before the walk goes down (so a
//! fault further down still leaves the upper levels accessed); the leaf's A
//! (and D, for a write) only once the access is allowed.

const std = @import("std");
const AccessKind = @import("../../emu.zig").space.AccessKind;

/// #PF error code bits.
pub const Err = struct {
    pub const p: u32 = 1;
    pub const w: u32 = 2;
    pub const u: u32 = 4;
    pub const rsvd: u32 = 8;
    pub const id: u32 = 16;
};

/// Page table entry bits.
const P: u64 = 1;
const RW: u64 = 2;
const US: u64 = 4;
const A: u64 = 0x20;
const D: u64 = 0x40;
const PS: u64 = 0x80;
const NX: u64 = 1 << 63;

/// qemu64's MAXPHYADDR (CPUID 0x80000008: 40 bits).
pub const phys_bits = 40;
/// Bits of a PAE or 4-level entry an address may not use: above
/// MAXPHYADDR, up to bit 51.
const rsvd_hi: u64 = ((@as(u64, 1) << 52) - 1) & ~((@as(u64, 1) << phys_bits) - 1);
const addr_mask: u64 = ((@as(u64, 1) << phys_bits) - 1) & ~@as(u64, 0xfff);

/// What the walk depends on.
pub const Regs = struct {
    cr0: u64,
    cr3: u64,
    cr4: u64,
    efer: u64,
    /// CPUID's PDPE1GB (qemu64: no).
    pdpe1gb: bool = false,
};

pub const CR0 = struct {
    pub const pe: u64 = 1;
    pub const mp: u64 = 2;
    pub const em: u64 = 4;
    pub const ts: u64 = 8;
    pub const ne: u64 = 1 << 5;
    pub const wp: u64 = 1 << 16;
    pub const pg: u64 = 1 << 31;
};

pub const CR4 = struct {
    pub const tsd: u64 = 1 << 2;
    pub const de: u64 = 1 << 3;
    pub const pse: u64 = 1 << 4;
    pub const pae: u64 = 1 << 5;
    pub const pge: u64 = 1 << 7;
    pub const osfxsr: u64 = 1 << 9;
};

const lma: u64 = 1 << 10;
const nxe: u64 = 1 << 11;

/// Physical memory as the walk sees it: an entry that cannot be read is
/// zero (QEMU's unassigned memory), a write that cannot land is dropped.
pub const Phys = struct {
    ctx: *anyopaque,
    read: *const fn (ctx: *anyopaque, pa: u64, size: u8) u64,
    write: *const fn (ctx: *anyopaque, pa: u64, size: u8, v: u64) void,
};

pub const Result = union(enum) {
    pa: u64,
    /// #PF with this error code.
    pf: u32,
    /// #GP(0): a non-canonical address.
    gp,
    /// The walk would have to set an A or D bit, which `update` forbids
    /// (the fast path's probe).
    none,
};

/// Is `va` canonical for 48-bit linear addresses?
pub fn canonical(va: u64) bool {
    const top = @as(i64, @bitCast(va)) >> 47;
    return top == 0 or top == -1;
}

/// Translate linear `va` for a `kind` access, by user code (`user`: CPL 3)
/// or the supervisor. `update`: set the A and D bits as the walk goes.
pub fn walk(r: Regs, mem: Phys, va: u64, kind: AccessKind, user: bool, update: bool) Result {
    const long = r.efer & lma != 0;
    if (long and !canonical(va)) return .gp;
    if (r.cr0 & CR0.pg == 0) return .{ .pa = va & 0xffff_ffff };
    const write = kind == .write;
    const fetch = kind == .fetch;
    const pae = r.cr4 & CR4.pae != 0;
    const nx_on = r.efer & nxe != 0;
    var err: u32 = 0;
    if (write) err |= Err.w;
    if (user) err |= Err.u;
    if (fetch and nx_on and pae) err |= Err.id;

    // The permissions the levels add up to: RW and US only if every level
    // has them, NX if any level has it (QEMU's `ptep`, NX inverted).
    var ptep: u64 = NX | US | RW;
    var leaf: u64 = undefined;
    var leaf_at: u64 = undefined;
    var pa: u64 = undefined;

    if (!pae) {
        const pde_at = (r.cr3 & 0xffff_f000) + ((va >> 20) & 0xffc);
        const pde = mem.read(mem.ctx, pde_at, 4);
        if (pde & P == 0) return .{ .pf = err };
        ptep &= pde | NX;
        if (pde & PS != 0 and r.cr4 & CR4.pse != 0) {
            // 4 MiB, PSE-36: bits 13-20 are physical bits 32-39; bit 21
            // is reserved.
            if (pde & (1 << 21) != 0) return .{ .pf = err | Err.rsvd };
            leaf = pde;
            leaf_at = pde_at;
            pa = (pde & 0xffc0_0000) | ((pde & 0x1f_e000) << 19) | (va & 0x3f_ffff);
        } else {
            if (!setBits(mem, pde_at, pde, A, update)) return .none;
            const pte_at = (pde & 0xffff_f000) + ((va >> 10) & 0xffc);
            const pte = mem.read(mem.ctx, pte_at, 4);
            if (pte & P == 0) return .{ .pf = err };
            ptep &= pte | NX;
            leaf = pte;
            leaf_at = pte_at;
            pa = (pte & 0xffff_f000) | (va & 0xfff);
        }
        return finish(r, mem, ptep, leaf, leaf_at, pa, write, fetch, user, update, err, 4);
    }

    var rsvd = rsvd_hi;
    if (!nx_on) rsvd |= NX;
    var table: u64 = undefined;
    if (long) {
        const e_at = (r.cr3 & addr_mask) + ((va >> 39) & 511) * 8;
        const e = mem.read(mem.ctx, e_at, 8);
        if (e & P == 0) return .{ .pf = err };
        if (e & (rsvd | PS) != 0) return .{ .pf = err | Err.rsvd };
        if (!setBits(mem, e_at, e, A, update)) return .none;
        ptep &= e ^ NX;
        const p_at = (e & addr_mask) + ((va >> 30) & 511) * 8;
        const p = mem.read(mem.ctx, p_at, 8);
        if (p & P == 0) return .{ .pf = err };
        if (p & PS != 0) {
            if (!r.pdpe1gb or p & (rsvd | 0x3fff_e000) != 0) return .{ .pf = err | Err.rsvd };
            ptep &= p ^ NX;
            return finish(r, mem, ptep, p, p_at, (p & addr_mask & ~@as(u64, 0x3fff_ffff)) | (va & 0x3fff_ffff), write, fetch, user, update, err, 8);
        }
        if (p & rsvd != 0) return .{ .pf = err | Err.rsvd };
        if (!setBits(mem, p_at, p, A, update)) return .none;
        ptep &= p ^ NX;
        table = p & addr_mask;
    } else {
        // PAE: four PDPTEs at CR3, which take no part in the permissions
        // and get no A bit.
        const p_at = (r.cr3 & 0xffff_ffe0) + ((va >> 27) & 0x18);
        const p = mem.read(mem.ctx, p_at, 8);
        if (p & P == 0) return .{ .pf = err };
        if (p & (rsvd | NX | (0x7ff << 52)) != 0) return .{ .pf = err | Err.rsvd };
        table = p & addr_mask;
    }
    const d_at = table + ((va >> 21) & 511) * 8;
    const de = mem.read(mem.ctx, d_at, 8);
    if (de & P == 0) return .{ .pf = err };
    if (de & PS != 0) {
        // 2 MiB: bits 13-20 are reserved.
        if (de & (rsvd | 0x1f_e000) != 0) return .{ .pf = err | Err.rsvd };
        ptep &= de ^ NX;
        return finish(r, mem, ptep, de, d_at, (de & addr_mask & ~@as(u64, 0x1f_ffff)) | (va & 0x1f_ffff), write, fetch, user, update, err, 8);
    }
    if (de & rsvd != 0) return .{ .pf = err | Err.rsvd };
    if (!setBits(mem, d_at, de, A, update)) return .none;
    ptep &= de ^ NX;
    const t_at = (de & addr_mask) + ((va >> 12) & 511) * 8;
    const te = mem.read(mem.ctx, t_at, 8);
    if (te & P == 0) return .{ .pf = err };
    if (te & rsvd != 0) return .{ .pf = err | Err.rsvd };
    ptep &= te ^ NX;
    return finish(r, mem, ptep, te, t_at, (te & addr_mask) | (va & 0xfff), write, fetch, user, update, err, 8);
}

/// The leaf: the permissions, then its A and D bits.
fn finish(r: Regs, mem: Phys, ptep: u64, leaf: u64, at: u64, pa: u64, write: bool, fetch: bool, user: bool, update: bool, err: u32, size: u8) Result {
    _ = size;
    if (user and ptep & US == 0) return .{ .pf = err | Err.p };
    if (write and ptep & RW == 0 and (user or r.cr0 & CR0.wp != 0)) return .{ .pf = err | Err.p };
    if (fetch and r.efer & nxe != 0 and ptep & NX == 0) return .{ .pf = err | Err.p };
    if (!setBits(mem, at, leaf, if (write) A | D else A, update)) return .none;
    return .{ .pa = pa };
}

/// Set `bits` in the entry at `at` (its low dword: A and D live there)
/// unless they are set already. False when they are not and `update`
/// forbids writing.
fn setBits(mem: Phys, at: u64, e: u64, bits: u64, update: bool) bool {
    if (e & bits == bits) return true;
    if (!update) return false;
    mem.write(mem.ctx, at, 4, (e | bits) & 0xffff_ffff);
    return true;
}

const testing = std.testing;

const TestMem = struct {
    b: [0x10000]u8 = @splat(0),

    fn rd(ctx: *anyopaque, pa: u64, size: u8) u64 {
        const self: *TestMem = @ptrCast(@alignCast(ctx));
        if (pa + size > self.b.len) return 0;
        var v: u64 = 0;
        for (0..size) |i| v |= @as(u64, self.b[@intCast(pa + i)]) << @intCast(8 * i);
        return v;
    }

    fn wr(ctx: *anyopaque, pa: u64, size: u8, v: u64) void {
        const self: *TestMem = @ptrCast(@alignCast(ctx));
        if (pa + size > self.b.len) return;
        for (0..size) |i| self.b[@intCast(pa + i)] = @truncate(v >> @intCast(8 * i));
    }

    fn set(self: *TestMem, at: u64, v: u64) void {
        wr(self, at, 8, v);
    }

    fn phys(self: *TestMem) Phys {
        return .{ .ctx = self, .read = rd, .write = wr };
    }
};

test "4-level paging: permissions, error codes, A and D" {
    var m: TestMem = .{};
    // PML4 0x1000 -> PDPT 0x2000 -> PD 0x3000 -> PT 0x4000.
    m.set(0x1000, 0x2000 | P | RW | US);
    m.set(0x2000, 0x3000 | P | RW | US);
    m.set(0x3000, 0x4000 | P | RW | US);
    m.set(0x3008, 0x20_0000 | P | PS); // 2 MiB at 2 MiB: supervisor RO
    m.set(0x4000 + 5 * 8, 0x9000 | P | US); // user RO
    m.set(0x4000 + 6 * 8, 0xa000 | P | RW | NX);
    const r: Regs = .{ .cr0 = CR0.pg | CR0.pe | CR0.wp, .cr3 = 0x1000, .cr4 = CR4.pae, .efer = lma | nxe };
    const ph = m.phys();
    try testing.expectEqual(Result{ .pa = 0x9123 }, walk(r, ph, 0x5123, .read, true, true));
    try testing.expectEqual(@as(u64, 0x9000 | P | US | A), TestMem.rd(&m, 0x4028, 8));
    try testing.expectEqual(@as(u64, 0x2000 | P | RW | US | A), TestMem.rd(&m, 0x1000, 8));
    try testing.expectEqual(Result{ .pf = Err.p | Err.w | Err.u }, walk(r, ph, 0x5000, .write, true, true));
    try testing.expectEqual(Result{ .pf = Err.p | Err.w }, walk(r, ph, 0x5000, .write, false, true));
    try testing.expectEqual(Result{ .pf = Err.p | Err.id }, walk(r, ph, 0x6000, .fetch, false, true));
    try testing.expectEqual(Result{ .pf = Err.u }, walk(r, ph, 0x7000, .read, true, true));
    try testing.expectEqual(Result.none, walk(r, ph, 0x6000, .write, false, false));
    try testing.expectEqual(Result{ .pa = 0xa010 }, walk(r, ph, 0x6010, .write, false, true));
    try testing.expectEqual(@as(u64, 0xa000 | P | RW | NX | A | D), TestMem.rd(&m, 0x4030, 8));
    try testing.expectEqual(Result{ .pa = 0x21_2345 }, walk(r, ph, 0x21_2345, .read, false, true));
    try testing.expectEqual(Result.gp, walk(r, ph, 0x0000_8000_0000_0000, .read, false, true));
    // A PDPTE's PS without PDPE1GB is reserved.
    m.set(0x2008, P | PS);
    try testing.expectEqual(Result{ .pf = Err.rsvd }, walk(r, ph, 0x4000_0000, .read, false, true));
}

test "32-bit paging with 4 MiB pages" {
    var m: TestMem = .{};
    m.set(0x1000, 0x0000_0083 | US); // 0..4 MiB, P RW PS
    m.set(0x1000 + 0x100 * 4, 0x83);
    const r: Regs = .{ .cr0 = CR0.pg | CR0.pe, .cr3 = 0x1000, .cr4 = CR4.pse, .efer = 0 };
    try testing.expectEqual(Result{ .pa = 0x12350 }, walk(r, m.phys(), 0x4001_2350, .read, false, true));
    try testing.expectEqual(@as(u64, 0xa3), TestMem.rd(&m, 0x1400, 4));
    try testing.expectEqual(Result{ .pa = 0x12354 }, walk(r, m.phys(), 0x4001_2354, .write, false, true));
    try testing.expectEqual(@as(u64, 0xe3), TestMem.rd(&m, 0x1400, 4));
}
