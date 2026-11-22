//! Building the machine state a guest starts in: control registers,
//! descriptors and page tables.
//!
//! All of this is pure data manipulation over `GuestMemory` and `kvm_sregs`,
//! so it is testable without `/dev/kvm` -- which matters, because it is also
//! where the subtle mistakes live. See the notes on `segmentFromGdt` and
//! `buildIdentityPageTables` in particular.

const std = @import("std");
const abi = @import("../kvm/abi.zig");
const GuestMemory = @import("../mem.zig").GuestMemory;

// --- CR0 -------------------------------------------------------------------
pub const CR0_PE: u64 = 1 << 0; // protected mode enable
pub const CR0_MP: u64 = 1 << 1;
pub const CR0_EM: u64 = 1 << 2;
pub const CR0_TS: u64 = 1 << 3;
pub const CR0_ET: u64 = 1 << 4;
pub const CR0_NE: u64 = 1 << 5;
pub const CR0_WP: u64 = 1 << 16;
pub const CR0_AM: u64 = 1 << 18;
pub const CR0_PG: u64 = 1 << 31; // paging enable

// --- CR4 -------------------------------------------------------------------
pub const CR4_VME: u64 = 1 << 0;
pub const CR4_PSE: u64 = 1 << 4;
pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_OSFXSR: u64 = 1 << 9;
pub const CR4_OSXMMEXCPT: u64 = 1 << 10;

// --- EFER ------------------------------------------------------------------
pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_LME: u64 = 1 << 8; // long mode enable
pub const EFER_LMA: u64 = 1 << 10; // long mode active
pub const EFER_NXE: u64 = 1 << 11;

// --- Page table entry flags ------------------------------------------------
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_ACCESSED: u64 = 1 << 5;
pub const PTE_DIRTY: u64 = 1 << 6;
pub const PTE_HUGE: u64 = 1 << 7; // PS: a 2 MiB page when set in a PD entry
pub const PTE_GLOBAL: u64 = 1 << 8;

/// Physical address bits of a page table entry.
pub const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

// --- MSRs ------------------------------------------------------------------
pub const MSR_IA32_TSC: u32 = 0x0000_0010;
pub const MSR_IA32_APICBASE: u32 = 0x0000_001b;
pub const MSR_IA32_SYSENTER_CS: u32 = 0x0000_0174;
pub const MSR_IA32_SYSENTER_ESP: u32 = 0x0000_0175;
pub const MSR_IA32_SYSENTER_EIP: u32 = 0x0000_0176;
pub const MSR_IA32_MISC_ENABLE: u32 = 0x0000_01a0;
pub const MSR_EFER: u32 = 0xc000_0080;
pub const MSR_STAR: u32 = 0xc000_0081;
pub const MSR_LSTAR: u32 = 0xc000_0082;
pub const MSR_CSTAR: u32 = 0xc000_0083;
pub const MSR_SYSCALL_MASK: u32 = 0xc000_0084;
pub const MSR_FS_BASE: u32 = 0xc000_0100;
pub const MSR_GS_BASE: u32 = 0xc000_0101;
pub const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;

pub const MSR_IA32_MISC_ENABLE_FAST_STRING: u64 = 1 << 0;
pub const MSR_IA32_CR_PAT: u32 = 0x0000_0277;

/// The MSRs a snapshot keeps beside `kvm_sregs` (which has EFER and the
/// APIC base already): the ones the interpreter models (src/arch/x86/cpu.zig),
/// so `emu --from-kvm` starts with what the guest set.
pub const SNAPSHOT_MSRS = [_]u32{
    MSR_IA32_TSC,          MSR_IA32_SYSENTER_CS, MSR_IA32_SYSENTER_ESP, MSR_IA32_SYSENTER_EIP,
    MSR_IA32_CR_PAT,       MSR_STAR,             MSR_LSTAR,             MSR_CSTAR,
    MSR_SYSCALL_MASK,      MSR_FS_BASE,          MSR_GS_BASE,           MSR_KERNEL_GS_BASE,
};

/// RFLAGS bit 1 is reserved and must be set, or VM-entry fails outright.
pub const RFLAGS_RESERVED1: u64 = 1 << 1;

pub const Error = error{
    /// The identity map asked for is larger than one PDPT can describe.
    IdentityMapTooLarge,
    /// The page tables would not fit in the RAM the guest has.
    PageTablesDoNotFit,
};

/// Which execution mode the guest starts in.
pub const CpuMode = enum {
    /// 16-bit real mode, as if the CPU just came out of reset. For BIOS code,
    /// boot sectors and option ROMs.
    real,
    /// 32-bit protected mode, flat segments, paging off.
    protected,
    /// 64-bit long mode, flat segments, identity-mapped paging.
    long,

    pub fn bits(self: CpuMode) u32 {
        return switch (self) {
            .real => 16,
            .protected => 32,
            .long => 64,
        };
    }

    /// Where a flat image is loaded, and where execution starts, unless the
    /// user overrides it. Real mode uses the address a BIOS loads an MBR to;
    /// the others the conventional 1 MiB kernel load address.
    pub fn defaultLoadAddr(self: CpuMode) u64 {
        return switch (self) {
            .real => 0x7c00,
            .protected, .long => 0x10_0000,
        };
    }

    pub fn parse(word: []const u8) ?CpuMode {
        const table = .{
            .{ "real", CpuMode.real },           .{ "rm", CpuMode.real },        .{ "16", CpuMode.real },
            .{ "protected", CpuMode.protected }, .{ "prot", CpuMode.protected }, .{ "pm", CpuMode.protected },
            .{ "32", CpuMode.protected },        .{ "long", CpuMode.long },      .{ "lm", CpuMode.long },
            .{ "64", CpuMode.long },
        };
        inline for (table) |entry| {
            if (std.mem.eql(u8, word, entry[0])) return entry[1];
        }
        return null;
    }
};

/// Guest-physical addresses ladybug reserves for the structures it builds on
/// the guest's behalf. All within the first 64 KiB, below every default load
/// address, so a loaded image does not normally collide with it.
pub const BootLayout = struct {
    /// Where the boot GDT is written.
    gdt_addr: u64 = 0x500,
    /// Where an (empty) IDT is written.
    idt_addr: u64 = 0x520,
    /// Base of the identity-mapping page table hierarchy (long mode only).
    page_table_base: u64 = 0x9000,
    /// How much of the physical address space to identity map.
    identity_map_size: u64 = 4 << 30,
    /// Initial stack pointer.
    stack_addr: u64 = 0x8000,

    pub fn pml4Addr(self: BootLayout) u64 {
        return self.page_table_base;
    }

    pub fn pdptAddr(self: BootLayout) u64 {
        return self.page_table_base + 0x1000;
    }

    pub fn pdAddr(self: BootLayout, gib: u64) u64 {
        return self.page_table_base + 0x2000 + gib * 0x1000;
    }

    /// One page directory per GiB mapped.
    pub fn numPageDirectories(self: BootLayout) u64 {
        return std.math.divCeil(u64, self.identity_map_size, 1 << 30) catch unreachable;
    }

    /// PML4 + PDPT + one PD per GiB.
    pub fn pageTableBytes(self: BootLayout) u64 {
        return (2 + self.numPageDirectories()) * 0x1000;
    }
};

/// Build a GDT entry from the packed flag pair, base and limit, in the shape
/// the Intel manual draws it.
///
/// `flags` is the descriptor's two scattered bytes packed into a `u16`:
/// the granularity/size nibble in the high byte, the access byte in the low
/// one. `0xa09b` is a 64-bit ring-0 code segment, `0xc093` a flat data segment.
pub fn gdtEntry(flags: u16, base: u32, limit: u32) u64 {
    const b: u64 = base;
    const l: u64 = limit;
    const f: u64 = flags;
    return ((b & 0xff00_0000) << 32) |
        ((f & 0x0000_f0ff) << 40) |
        ((l & 0x000f_0000) << 32) |
        ((b & 0x00ff_ffff) << 16) |
        (l & 0x0000_ffff);
}

/// Decode a GDT entry into the `kvm_segment` KVM wants, for a given selector
/// index.
///
/// The subtle part: KVM's `limit` field is the *effective byte* limit, not the
/// raw 20-bit descriptor field. `emulator_get_segment` does
/// `if (var.g) var.limit >>= 12` when it rebuilds a descriptor, so a flat
/// segment is `limit = 0xffff_ffff, g = 1`. Passing the raw `0xfffff` appears
/// to work only because 64-bit mode ignores segment limits entirely; it breaks
/// as soon as the guest is in 32-bit protected mode.
pub fn segmentFromGdt(entry: u64, index: u8) abi.kvm_segment {
    const g: u8 = @intCast((entry & 0x0080_0000_0000_0000) >> 55);
    const raw_limit: u32 = @intCast(((entry & 0x000f_0000_0000_0000) >> 32) | (entry & 0xffff));
    return .{
        .base = ((entry & 0xff00_0000_0000_0000) >> 32) |
            ((entry & 0x0000_00ff_0000_0000) >> 16) |
            ((entry & 0x0000_0000_ffff_0000) >> 16),
        .limit = if (g == 1) (raw_limit << 12) | 0xfff else raw_limit,
        .selector = @as(u16, index) << 3,
        .type = @intCast((entry & 0x0000_0f00_0000_0000) >> 40),
        .present = @intCast((entry & 0x0000_8000_0000_0000) >> 47),
        .dpl = @intCast((entry & 0x0000_6000_0000_0000) >> 45),
        .db = @intCast((entry & 0x0040_0000_0000_0000) >> 54),
        .s = @intCast((entry & 0x0000_1000_0000_0000) >> 44),
        .l = @intCast((entry & 0x0020_0000_0000_0000) >> 53),
        .g = g,
        .avl = @intCast((entry & 0x0010_0000_0000_0000) >> 52),
        .unusable = 0,
        .padding = 0,
    };
}

/// A real-mode segment: the base is just the selector shifted left by four.
fn realModeSegment(selector: u16, code: bool) abi.kvm_segment {
    return .{
        .base = @as(u64, selector) << 4,
        .limit = 0xffff,
        .selector = selector,
        .type = if (code) 0xb else 0x3,
        .present = 1,
        .dpl = 0,
        .db = 0,
        .s = 1,
        .l = 0,
        .g = 0,
        .avl = 0,
        .unusable = 0,
        .padding = 0,
    };
}

/// Selector indices within the boot GDT.
pub const GDT_INDEX_CODE: u8 = 1;
pub const GDT_INDEX_DATA: u8 = 2;
pub const GDT_INDEX_TSS: u8 = 3;

/// The boot GDT for a mode: null, code, flat data, TSS.
pub fn bootGdt(mode: CpuMode) [4]u64 {
    const code_flags: u16 = switch (mode) {
        // L=1 (64-bit), D=0, G=1, present, ring 0, code exec/read.
        .long => 0xa09b,
        // D=1 (32-bit), G=1, present, ring 0, code exec/read.
        .protected, .real => 0xc09b,
    };
    return .{
        gdtEntry(0, 0, 0),
        gdtEntry(code_flags, 0, 0xfffff),
        gdtEntry(0xc093, 0, 0xfffff),
        gdtEntry(0x808b, 0, 0xfffff),
    };
}

/// Write the GDT into guest memory and point `sregs.gdt` at it.
fn installGdt(mem: *const GuestMemory, sregs: *abi.kvm_sregs, layout: BootLayout, gdt: []const u64) !void {
    for (gdt, 0..) |entry, i| {
        try mem.writeInt(u64, layout.gdt_addr + i * 8, entry);
    }
    sregs.gdt = .{ .base = layout.gdt_addr, .limit = @intCast(gdt.len * 8 - 1), .padding = .{ 0, 0, 0 } };
    // An empty IDT on purpose: any exception the guest takes becomes a triple
    // fault, which surfaces as a clean KVM_EXIT_SHUTDOWN with registers rather
    // than disappearing into a handler we did not write.
    sregs.idt = .{ .base = layout.idt_addr, .limit = 0, .padding = .{ 0, 0, 0 } };
}

/// Put the vCPU into 16-bit real mode covering the linear address `entry`.
///
/// Returns the `(segment, offset)` pair, since the caller needs the offset for
/// `rip`. The address is split so images above 64 KiB stay reachable.
pub fn setupRealMode(sregs: *abi.kvm_sregs, entry: u64) struct { u16, u16 } {
    const segment: u16 = @intCast((entry >> 4) & 0xf000);
    const offset: u16 = @intCast(entry - (@as(u64, segment) << 4));

    sregs.cs = realModeSegment(segment, true);
    sregs.ds = realModeSegment(segment, false);
    sregs.es = realModeSegment(segment, false);
    sregs.fs = realModeSegment(segment, false);
    sregs.gs = realModeSegment(segment, false);
    sregs.ss = realModeSegment(segment, false);
    sregs.tr = .{ .base = 0, .limit = 0xffff, .selector = 0, .type = 0xb, .present = 1, .dpl = 0, .db = 0, .s = 0, .l = 0, .g = 0, .avl = 0, .unusable = 0, .padding = 0 };
    sregs.ldt = .{ .base = 0, .limit = 0xffff, .selector = 0, .type = 0x2, .present = 1, .dpl = 0, .db = 0, .s = 0, .l = 0, .g = 0, .avl = 0, .unusable = 0, .padding = 0 };
    sregs.gdt = .{ .base = 0, .limit = 0xffff, .padding = .{ 0, 0, 0 } };
    sregs.idt = .{ .base = 0, .limit = 0xffff, .padding = .{ 0, 0, 0 } };

    sregs.cr0 = CR0_ET | CR0_NE;
    sregs.cr3 = 0;
    sregs.cr4 = 0;
    sregs.efer = 0;
    return .{ segment, offset };
}

/// Put the vCPU into 32-bit protected mode: flat segments, paging off.
pub fn setupProtectedMode(mem: *const GuestMemory, sregs: *abi.kvm_sregs, layout: BootLayout) !void {
    const gdt = bootGdt(.protected);
    try installGdt(mem, sregs, layout, &gdt);

    const code = segmentFromGdt(gdt[1], GDT_INDEX_CODE);
    const data = segmentFromGdt(gdt[2], GDT_INDEX_DATA);

    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    sregs.tr = segmentFromGdt(gdt[3], GDT_INDEX_TSS);
    sregs.ldt = std.mem.zeroInit(abi.kvm_segment, .{ .unusable = 1 });

    sregs.cr0 = CR0_PE | CR0_ET | CR0_NE;
    sregs.cr3 = 0;
    sregs.cr4 = 0;
    sregs.efer = 0;
}

/// Put the vCPU into 64-bit long mode with an identity-mapped address space.
pub fn setupLongMode(mem: *const GuestMemory, sregs: *abi.kvm_sregs, layout: BootLayout) !void {
    const gdt = bootGdt(.long);
    try installGdt(mem, sregs, layout, &gdt);

    const code = segmentFromGdt(gdt[1], GDT_INDEX_CODE);
    const data = segmentFromGdt(gdt[2], GDT_INDEX_DATA);

    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    sregs.tr = segmentFromGdt(gdt[3], GDT_INDEX_TSS);
    sregs.ldt = std.mem.zeroInit(abi.kvm_segment, .{ .unusable = 1 });

    try buildIdentityPageTables(mem, layout);

    sregs.cr3 = layout.pml4Addr();
    sregs.cr4 = CR4_PAE | CR4_OSFXSR | CR4_OSXMMEXCPT;
    sregs.cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_NE | CR0_WP | CR0_AM | CR0_PG;
    sregs.efer = EFER_LME | EFER_LMA | EFER_NXE | EFER_SCE;
}

/// Write a PML4/PDPT/PD hierarchy identity-mapping
/// `[0, layout.identity_map_size)` with 2 MiB pages.
///
/// The map deliberately covers more than RAM. A mapped page over a hole
/// produces an MMIO exit ladybug can answer and log; an unmapped one produces
/// a page fault the guest cannot survive with no IDT. Clamping this to the
/// amount of RAM silently breaks every MMIO feature.
///
/// Two-megabyte leaves keep the table to one 4 KiB page per GiB mapped.
pub fn buildIdentityPageTables(mem: *const GuestMemory, layout: BootLayout) !void {
    const n_pd = layout.numPageDirectories();
    if (n_pd > 512) return Error.IdentityMapTooLarge;
    if (!mem.isBacked(layout.page_table_base, @intCast(layout.pageTableBytes()))) {
        return Error.PageTablesDoNotFit;
    }

    // Zero the whole hierarchy first: an absent entry must read as not-present.
    try mem.zero(layout.page_table_base, @intCast(layout.pageTableBytes()));

    try mem.writeInt(u64, layout.pml4Addr(), layout.pdptAddr() | PTE_PRESENT | PTE_WRITABLE);

    var gib: u64 = 0;
    while (gib < n_pd) : (gib += 1) {
        const pd = layout.pdAddr(gib);
        try mem.writeInt(u64, layout.pdptAddr() + gib * 8, pd | PTE_PRESENT | PTE_WRITABLE);

        var i: u64 = 0;
        while (i < 512) : (i += 1) {
            const phys = gib * (1 << 30) + i * (2 << 20);
            try mem.writeInt(u64, pd + i * 8, phys | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE);
        }
    }
}

/// Walk page tables in guest memory, translating a virtual address without a
/// running vCPU. Returns null for an unmapped page. Handles 1 GiB, 2 MiB and
/// 4 KiB leaves.
pub fn walkPageTables(mem: *const GuestMemory, cr3: u64, gva: u64) !?u64 {
    const indices = [4]u64{
        (gva >> 39) & 0x1ff,
        (gva >> 30) & 0x1ff,
        (gva >> 21) & 0x1ff,
        (gva >> 12) & 0x1ff,
    };
    var table = cr3 & PTE_ADDR_MASK;
    for (indices, 0..) |index, level| {
        const entry = try mem.readInt(u64, table + index * 8);
        if (entry & PTE_PRESENT == 0) return null;
        const next = entry & PTE_ADDR_MASK;

        // A PS bit at the PDPT (level 1) or PD (level 2) ends the walk early.
        if ((level == 1 or level == 2) and entry & PTE_HUGE != 0) {
            const page_shift: u6 = if (level == 1) 30 else 21;
            const mask = (@as(u64, 1) << page_shift) - 1;
            return (next & ~mask) | (gva & mask);
        }
        if (level == 3) return next | (gva & 0xfff);
        table = next;
    }
    return null;
}

/// What a hardware breakpoint traps on.
pub const WatchKind = enum {
    /// Trap before the instruction at the address executes.
    execute,
    /// Trap after a write to the address lands.
    write,
    /// Trap after a read or a write.
    read_write,

    fn rwBits(self: WatchKind) u64 {
        return switch (self) {
            .execute => 0b00,
            .write => 0b01,
            .read_write => 0b11,
        };
    }
};

/// A debug-register breakpoint request.
pub const HwBreakpoint = struct {
    addr: u64,
    kind: WatchKind,
    /// 1, 2, 4 or 8 bytes. Must be 1 for an execute breakpoint.
    len: u8,
};

/// x86 has four debug address registers, so four hardware breakpoints.
pub const NUM_DEBUG_REGS: usize = 4;

pub const DebugRegError = error{
    /// More than four breakpoints requested.
    TooManyBreakpoints,
    /// A length that is not 1, 2, 4 or 8.
    BadWatchLength,
    /// A data breakpoint must be aligned to its own length.
    MisalignedWatch,
};

/// Encode breakpoints into the `debugreg[8]` array KVM expects: DR0-DR3 hold
/// the addresses and index 7 is the DR7 control word.
///
/// The encodings are the Intel ones and are easy to get backwards: the R/W
/// field is 00 execute, 01 write, 11 read-or-write, and the length field is 00
/// one byte, 01 two, 11 four, 10 eight -- note that four and eight are *not* in
/// numeric order.
pub fn encodeDebugRegs(bps: []const HwBreakpoint) DebugRegError![8]u64 {
    if (bps.len > NUM_DEBUG_REGS) return DebugRegError.TooManyBreakpoints;

    var regs: [8]u64 = @splat(0);
    // LE/GE: exact data-breakpoint reporting. Modern parts ignore these, but
    // the SDM still recommends setting them and they cost nothing.
    var dr7: u64 = (1 << 8) | (1 << 9);

    for (bps, 0..) |bp, i| {
        const len_bits: u64 = switch (bp.kind) {
            .execute => 0b00, // an execute breakpoint is always one byte
            else => switch (bp.len) {
                1 => 0b00,
                2 => 0b01,
                8 => 0b10,
                4 => 0b11,
                else => return DebugRegError.BadWatchLength,
            },
        };
        if (bp.kind != .execute and bp.addr % bp.len != 0) {
            return DebugRegError.MisalignedWatch;
        }

        regs[i] = bp.addr;
        dr7 |= @as(u64, 1) << @intCast(2 * i); // local enable
        dr7 |= bp.kind.rwBits() << @intCast(16 + 4 * i);
        dr7 |= len_bits << @intCast(18 + 4 * i);
    }

    regs[7] = dr7;
    return regs;
}

/// Render RFLAGS as the usual `[ZF CF ...]` shorthand into `buf`.
pub fn formatRflags(rflags: u64, buf: []u8) []const u8 {
    const flags = [_]struct { u64, []const u8 }{
        .{ 1 << 0, "CF" }, .{ 1 << 2, "PF" },  .{ 1 << 4, "AF" },
        .{ 1 << 6, "ZF" }, .{ 1 << 7, "SF" },  .{ 1 << 8, "TF" },
        .{ 1 << 9, "IF" }, .{ 1 << 10, "DF" }, .{ 1 << 11, "OF" },
    };
    var w: usize = 0;
    buf[w] = '[';
    w += 1;
    var first = true;
    for (flags) |f| {
        if (rflags & f[0] == 0) continue;
        if (!first and w < buf.len) {
            buf[w] = ' ';
            w += 1;
        }
        for (f[1]) |ch| {
            if (w >= buf.len - 1) break;
            buf[w] = ch;
            w += 1;
        }
        first = false;
    }
    buf[w] = ']';
    return buf[0 .. w + 1];
}

/// Enough room for every flag name plus separators and brackets.
pub const RFLAGS_BUF_LEN: usize = 32;

// ---------------------------------------------------------------------------

const testing = std.testing;

test "gdt entries match the Intel layout" {
    // Flat 64-bit ring-0 code.
    try testing.expectEqual(0x00af_9b00_0000_ffff, gdtEntry(0xa09b, 0, 0xfffff));
    // Flat 32-bit data.
    try testing.expectEqual(0x00cf_9300_0000_ffff, gdtEntry(0xc093, 0, 0xfffff));
    try testing.expectEqual(0, gdtEntry(0, 0, 0));
}

test "gdt entries scatter base and limit the way the hardware wants" {
    const e = gdtEntry(0xc093, 0xdead_beef, 0x0001_2345);
    // base[31:24] -> bits 63:56, base[23:0] -> bits 39:16
    try testing.expectEqual(0xde, (e >> 56) & 0xff);
    try testing.expectEqual(0xad_beef, (e >> 16) & 0xff_ffff);
    // limit[15:0] -> bits 15:0, limit[19:16] -> bits 51:48
    try testing.expectEqual(0x2345, e & 0xffff);
    try testing.expectEqual(0x1, (e >> 48) & 0xf);
}

test "the long mode code segment decodes correctly" {
    const gdt = bootGdt(.long);
    const cs = segmentFromGdt(gdt[1], GDT_INDEX_CODE);
    try testing.expectEqual(0x08, cs.selector);
    try testing.expectEqual(0, cs.base);
    try testing.expectEqual(1, cs.g);
    // The scaled limit, not the raw 0xfffff -- see segmentFromGdt.
    try testing.expectEqual(0xffff_ffff, cs.limit);
    try testing.expectEqual(1, cs.l); // 64-bit code
    try testing.expectEqual(0, cs.db); // D must be clear when L is set
    try testing.expectEqual(0xb, cs.type);
    try testing.expectEqual(1, cs.s);
    try testing.expectEqual(1, cs.present);
    try testing.expectEqual(0, cs.dpl);
}

test "the protected mode code segment is 32-bit" {
    const gdt = bootGdt(.protected);
    const cs = segmentFromGdt(gdt[1], GDT_INDEX_CODE);
    try testing.expectEqual(1, cs.db);
    try testing.expectEqual(0, cs.l);
    try testing.expectEqual(0xffff_ffff, cs.limit);
}

test "the data segment decodes correctly" {
    const gdt = bootGdt(.long);
    const ds = segmentFromGdt(gdt[2], GDT_INDEX_DATA);
    try testing.expectEqual(0x10, ds.selector);
    try testing.expectEqual(0x3, ds.type); // data, read/write, accessed
    try testing.expectEqual(1, ds.s);
    try testing.expectEqual(1, ds.db);
    try testing.expectEqual(0xffff_ffff, ds.limit);
}

test "real mode splits an address into segment and offset" {
    var sregs = std.mem.zeroes(abi.kvm_sregs);

    // A classic boot sector stays reachable at offset 0x7c00.
    const a = setupRealMode(&sregs, 0x7c00);
    try testing.expectEqual(0, a[0]);
    try testing.expectEqual(0x7c00, a[1]);
    try testing.expectEqual(0, sregs.cs.base);
    try testing.expectEqual(0xffff, sregs.cs.limit);
    try testing.expectEqual(0, sregs.cr0 & CR0_PE);

    // Above 64 KiB the segment has to carry the high bits.
    const b = setupRealMode(&sregs, 0x1_2345);
    try testing.expectEqual(0x1_2345, (@as(u64, b[0]) << 4) + b[1]);
    try testing.expectEqual(@as(u64, b[0]) << 4, sregs.cs.base);
}

fn testMemory() !GuestMemory {
    return GuestMemory.init(testing.allocator, 16 << 20);
}

test "the identity map is actually the identity" {
    var mem = try testMemory();
    defer mem.deinit();
    // 1 GiB, so the tables fit in 16 MiB of test RAM.
    const layout = BootLayout{ .identity_map_size = 1 << 30 };
    try buildIdentityPageTables(&mem, layout);

    for ([_]u64{ 0, 0x1000, 0x7c00, 0x10_0000, 0x3fff_ffff }) |gva| {
        try testing.expectEqual(gva, (try walkPageTables(&mem, layout.pml4Addr(), gva)).?);
    }
    // Past the mapped region there is no PDPT entry.
    try testing.expectEqual(null, try walkPageTables(&mem, layout.pml4Addr(), 1 << 30));
}

test "the identity map uses 2 MiB leaves" {
    var mem = try testMemory();
    defer mem.deinit();
    const layout = BootLayout{ .identity_map_size = 1 << 30 };
    try buildIdentityPageTables(&mem, layout);

    const pml4e = try mem.readInt(u64, layout.pml4Addr());
    try testing.expectEqual(layout.pdptAddr(), pml4e & ~@as(u64, 0xfff));
    try testing.expectEqual(PTE_PRESENT, pml4e & PTE_PRESENT);
    try testing.expectEqual(0, pml4e & PTE_HUGE); // never set at PML4 level

    const pde = try mem.readInt(u64, layout.pdAddr(0) + 8);
    try testing.expectEqual(PTE_HUGE, pde & PTE_HUGE);
    try testing.expectEqual(2 << 20, pde & ~@as(u64, 0x1f_ffff));
}

test "page tables that do not fit are rejected rather than corrupting RAM" {
    // 48 KiB cannot hold six table pages starting at 0x9000.
    var mem = try GuestMemory.init(testing.allocator, 48 * 1024);
    defer mem.deinit();
    const layout = BootLayout{ .identity_map_size = 4 << 30 };
    try testing.expectError(Error.PageTablesDoNotFit, buildIdentityPageTables(&mem, layout));
}

test "an identity map larger than one PDPT is rejected" {
    var mem = try testMemory();
    defer mem.deinit();
    const layout = BootLayout{ .identity_map_size = 1024 << 30 };
    try testing.expectError(Error.IdentityMapTooLarge, buildIdentityPageTables(&mem, layout));
}

test "long mode sregs are internally consistent" {
    var mem = try testMemory();
    defer mem.deinit();
    const layout = BootLayout{ .identity_map_size = 1 << 30 };
    var sregs = std.mem.zeroes(abi.kvm_sregs);
    try setupLongMode(&mem, &sregs, layout);

    try testing.expectEqual(CR0_PG, sregs.cr0 & CR0_PG); // paging required
    try testing.expectEqual(CR0_PE, sregs.cr0 & CR0_PE);
    try testing.expectEqual(CR4_PAE, sregs.cr4 & CR4_PAE); // PAE required
    try testing.expectEqual(EFER_LME | EFER_LMA, sregs.efer & (EFER_LME | EFER_LMA));
    try testing.expectEqual(layout.pml4Addr(), sregs.cr3);
    try testing.expectEqual(1, sregs.cs.l);
    try testing.expectEqual(layout.gdt_addr, sregs.gdt.base);
    try testing.expectEqual(31, sregs.gdt.limit); // four 8-byte descriptors, less one
    try testing.expectEqual(0, sregs.idt.limit); // empty on purpose
}

test "protected mode has paging off" {
    var mem = try testMemory();
    defer mem.deinit();
    var sregs = std.mem.zeroes(abi.kvm_sregs);
    try setupProtectedMode(&mem, &sregs, .{});
    try testing.expectEqual(CR0_PE, sregs.cr0 & CR0_PE);
    try testing.expectEqual(0, sregs.cr0 & CR0_PG);
    try testing.expectEqual(0, sregs.efer);
    try testing.expectEqual(1, sregs.cs.db);
}

test "the GDT lands in guest memory where sregs says it is" {
    var mem = try testMemory();
    defer mem.deinit();
    var sregs = std.mem.zeroes(abi.kvm_sregs);
    const layout = BootLayout{};
    try setupProtectedMode(&mem, &sregs, layout);
    try testing.expectEqual(0, try mem.readInt(u64, layout.gdt_addr)); // null descriptor
    try testing.expectEqual(gdtEntry(0xc09b, 0, 0xfffff), try mem.readInt(u64, layout.gdt_addr + 8));
}

test "boot layout page table sizing" {
    const l = BootLayout{ .identity_map_size = 4 << 30 };
    try testing.expectEqual(4, l.numPageDirectories());
    try testing.expectEqual(6 * 4096, l.pageTableBytes());
    try testing.expectEqual(l.pdptAddr() + 0x1000, l.pdAddr(0));

    const small = BootLayout{ .identity_map_size = 1 << 20 };
    try testing.expectEqual(1, small.numPageDirectories()); // always at least one
}

test "rflags decoding" {
    var buf: [RFLAGS_BUF_LEN]u8 = undefined;
    try testing.expectEqualStrings("[PF ZF IF]", formatRflags(0x246, &buf));
    try testing.expectEqualStrings("[]", formatRflags(0x2, &buf));
    try testing.expectEqualStrings("[CF]", formatRflags(0x3, &buf));
}

test "an execute breakpoint encodes as one byte" {
    const regs = try encodeDebugRegs(&.{.{ .addr = 0x1000, .kind = .execute, .len = 1 }});
    try testing.expectEqual(0x1000, regs[0]);
    // L0 set, RW0 = 00, LEN0 = 00, plus LE and GE.
    try testing.expectEqual(0b11_0000_0001, regs[7]);
    try testing.expectEqual(0b00, (regs[7] >> 16) & 0b11);
    try testing.expectEqual(0b00, (regs[7] >> 18) & 0b11);
}

test "write and read/write watchpoints encode their length" {
    const regs = try encodeDebugRegs(&.{
        .{ .addr = 0x2000, .kind = .write, .len = 4 },
        .{ .addr = 0x3000, .kind = .read_write, .len = 8 },
    });
    try testing.expectEqual(0x2000, regs[0]);
    try testing.expectEqual(0x3000, regs[1]);
    try testing.expectEqual(1, regs[7] & 0b1); // L0
    try testing.expectEqual(1, (regs[7] >> 2) & 0b1); // L1
    try testing.expectEqual(0b01, (regs[7] >> 16) & 0b11); // RW0 = write
    try testing.expectEqual(0b11, (regs[7] >> 18) & 0b11); // LEN0 = 4 bytes
    try testing.expectEqual(0b11, (regs[7] >> 20) & 0b11); // RW1 = read/write
    try testing.expectEqual(0b10, (regs[7] >> 22) & 0b11); // LEN1 = 8 bytes
}

test "an execute breakpoint ignores a length it cannot honour" {
    // The hardware has no way to express a multi-byte execute breakpoint, so
    // the length field must come out as one byte rather than being rejected.
    const regs = try encodeDebugRegs(&.{.{ .addr = 0x1000, .kind = .execute, .len = 4 }});
    try testing.expectEqual(0b00, (regs[7] >> 18) & 0b11);
}

test "bad watchpoints are rejected" {
    try testing.expectError(DebugRegError.MisalignedWatch, encodeDebugRegs(
        &.{.{ .addr = 0x2001, .kind = .write, .len = 4 }},
    ));
    try testing.expectError(DebugRegError.BadWatchLength, encodeDebugRegs(
        &.{.{ .addr = 0x2000, .kind = .write, .len = 3 }},
    ));
    const five = [_]HwBreakpoint{.{ .addr = 0, .kind = .execute, .len = 1 }} ** 5;
    try testing.expectError(DebugRegError.TooManyBreakpoints, encodeDebugRegs(&five));
}

test "all four debug registers can be used at once" {
    const regs = try encodeDebugRegs(&.{
        .{ .addr = 0x1000, .kind = .execute, .len = 1 },
        .{ .addr = 0x2000, .kind = .write, .len = 1 },
        .{ .addr = 0x3000, .kind = .write, .len = 2 },
        .{ .addr = 0x4000, .kind = .read_write, .len = 4 },
    });
    for (0..4) |i| {
        try testing.expectEqual(1, (regs[7] >> @intCast(2 * i)) & 1);
    }
    try testing.expectEqual(0x4000, regs[3]);
}

test "cpu mode parsing and defaults" {
    try testing.expectEqual(CpuMode.long, CpuMode.parse("long").?);
    try testing.expectEqual(CpuMode.long, CpuMode.parse("64").?);
    try testing.expectEqual(CpuMode.real, CpuMode.parse("real").?);
    try testing.expectEqual(CpuMode.protected, CpuMode.parse("32").?);
    try testing.expectEqual(null, CpuMode.parse("sideways"));

    try testing.expectEqual(0x7c00, CpuMode.real.defaultLoadAddr());
    try testing.expectEqual(0x10_0000, CpuMode.long.defaultLoadAddr());
    try testing.expectEqual(64, CpuMode.long.bits());
}
