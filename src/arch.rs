//! x86/x86_64 machine-state construction: control registers, descriptors,
//! page tables and debug registers.
//!
//! Everything here is pure data manipulation over [`GuestMemory`] and
//! `kvm_sregs`, so it is testable without a working `/dev/kvm`.

use std::io;

use crate::kvm::bindings::{kvm_dtable, kvm_segment, kvm_sregs};
use crate::mem::GuestMemory;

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
pub const PTE_HUGE: u64 = 1 << 7; // PS: 2 MiB page at PD level
pub const PTE_GLOBAL: u64 = 1 << 8;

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

/// RFLAGS bit 1 is reserved and must be set, or VM-entry fails.
pub const RFLAGS_RESERVED1: u64 = 1 << 1;

/// Which execution mode the guest starts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuMode {
    /// 16-bit real mode, like the CPU just came out of reset. Good for BIOS,
    /// boot sectors and option ROMs.
    Real,
    /// 32-bit protected mode, flat segments, paging off.
    Protected,
    /// 64-bit long mode, flat segments, identity-mapped paging.
    Long,
}

impl CpuMode {
    pub fn bits(&self) -> u32 {
        match self {
            CpuMode::Real => 16,
            CpuMode::Protected => 32,
            CpuMode::Long => 64,
        }
    }

    /// Where a flat image is loaded, and where execution starts, unless the
    /// user overrides it. Real mode defaults to the address the BIOS loads an
    /// MBR to; the other modes to the conventional 1 MiB kernel load address.
    pub fn default_load_addr(&self) -> u64 {
        match self {
            CpuMode::Real => 0x7c00,
            CpuMode::Protected | CpuMode::Long => 0x10_0000,
        }
    }
}

impl std::str::FromStr for CpuMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "real" | "16" | "rm" => Ok(CpuMode::Real),
            "protected" | "prot" | "32" | "pm" => Ok(CpuMode::Protected),
            "long" | "64" | "lm" => Ok(CpuMode::Long),
            other => Err(format!(
                "unknown cpu mode {other:?} (real, protected, long)"
            )),
        }
    }
}

/// Fixed guest-physical addresses ladybug reserves for the structures it builds
/// on the guest's behalf. All of it sits in the first 64 KiB, below every
/// default load address, so a loaded image will not normally collide with it.
#[derive(Debug, Clone, Copy)]
pub struct BootLayout {
    /// Where the boot GDT is written.
    pub gdt_addr: u64,
    /// Where an (empty) IDT is written.
    pub idt_addr: u64,
    /// Base of the identity-mapping page table hierarchy (long mode only).
    pub page_table_base: u64,
    /// How much of the physical address space to identity map, in bytes.
    pub identity_map_size: u64,
    /// Initial stack pointer.
    pub stack_addr: u64,
}

impl Default for BootLayout {
    fn default() -> Self {
        BootLayout {
            gdt_addr: 0x500,
            idt_addr: 0x520,
            // PML4 at 0x9000, PDPT at 0xa000, then one PD page per GiB mapped.
            page_table_base: 0x9000,
            identity_map_size: 4 << 30,
            stack_addr: 0x8000,
        }
    }
}

impl BootLayout {
    pub fn pml4_addr(&self) -> u64 {
        self.page_table_base
    }

    pub fn pdpt_addr(&self) -> u64 {
        self.page_table_base + 0x1000
    }

    pub fn pd_addr(&self, gib: u64) -> u64 {
        self.page_table_base + 0x2000 + gib * 0x1000
    }

    /// Number of GiB-sized page directories the identity map needs.
    pub fn num_page_directories(&self) -> u64 {
        self.identity_map_size.div_ceil(1 << 30)
    }

    /// Total bytes the page tables occupy: PML4 + PDPT + one PD per GiB.
    pub fn page_table_bytes(&self) -> u64 {
        (2 + self.num_page_directories()) * 0x1000
    }
}

/// Build a GDT entry from the packed flag byte pair, base and limit, in the
/// same shape the Intel manual draws it.
///
/// `flags` is `(granularity/size/limit-high nibble) << 8 | access byte`, i.e.
/// the two scattered bytes of a descriptor packed into a `u16`. For example
/// `0xa09b` is a 64-bit ring-0 code segment and `0xc093` a flat data segment.
pub fn gdt_entry(flags: u16, base: u32, limit: u32) -> u64 {
    ((base as u64 & 0xff00_0000) << 32)
        | ((flags as u64 & 0x0000_f0ff) << 40)
        | ((limit as u64 & 0x000f_0000) << 32)
        | ((base as u64 & 0x00ff_ffff) << 16)
        | (limit as u64 & 0x0000_ffff)
}

/// Decode a GDT entry into the `kvm_segment` KVM wants for the given selector
/// index.
///
/// Note that KVM's `limit` field is the *effective* byte limit, not the raw
/// 20-bit descriptor field: it divides by 4 KiB itself when granularity is set.
/// So a flat segment is `limit = 0xffff_ffff, g = 1`.
pub fn segment_from_gdt(entry: u64, index: u8) -> kvm_segment {
    let g = ((entry & 0x0080_0000_0000_0000) >> 55) as u8;
    let raw_limit = (((entry & 0x000f_0000_0000_0000) >> 32) | (entry & 0xffff)) as u32;
    let limit = if g == 1 {
        (raw_limit << 12) | 0xfff
    } else {
        raw_limit
    };
    kvm_segment {
        base: ((entry & 0xff00_0000_0000_0000) >> 32)
            | ((entry & 0x0000_00ff_0000_0000) >> 16)
            | ((entry & 0x0000_0000_ffff_0000) >> 16),
        limit,
        selector: (index as u16) << 3,
        type_: ((entry & 0x0000_0f00_0000_0000) >> 40) as u8,
        present: ((entry & 0x0000_8000_0000_0000) >> 47) as u8,
        dpl: ((entry & 0x0000_6000_0000_0000) >> 45) as u8,
        db: ((entry & 0x0040_0000_0000_0000) >> 54) as u8,
        s: ((entry & 0x0000_1000_0000_0000) >> 44) as u8,
        l: ((entry & 0x0020_0000_0000_0000) >> 53) as u8,
        g,
        avl: ((entry & 0x0010_0000_0000_0000) >> 52) as u8,
        unusable: 0,
        padding: 0,
    }
}

/// A real-mode segment: base is just the selector shifted left by four.
fn real_mode_segment(selector: u16, code: bool) -> kvm_segment {
    kvm_segment {
        base: (selector as u64) << 4,
        limit: 0xffff,
        selector,
        type_: if code { 0xb } else { 0x3 },
        present: 1,
        dpl: 0,
        db: 0,
        s: 1,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

/// Selector indices within the boot GDT.
pub const GDT_INDEX_CODE: u8 = 1;
pub const GDT_INDEX_DATA: u8 = 2;
pub const GDT_INDEX_TSS: u8 = 3;

/// Descriptor table for the requested mode.
pub fn boot_gdt(mode: CpuMode) -> [u64; 4] {
    let code_flags = match mode {
        // L=1 (64-bit), D=0, G=1, present, ring 0, code exec/read.
        CpuMode::Long => 0xa09b,
        // D=1 (32-bit), G=1, present, ring 0, code exec/read.
        CpuMode::Protected | CpuMode::Real => 0xc09b,
    };
    [
        gdt_entry(0, 0, 0),
        gdt_entry(code_flags, 0, 0xfffff),
        gdt_entry(0xc093, 0, 0xfffff),
        gdt_entry(0x808b, 0, 0xfffff),
    ]
}

/// Write the GDT into guest memory and point `sregs.gdt` at it.
fn install_gdt(
    mem: &GuestMemory,
    sregs: &mut kvm_sregs,
    layout: &BootLayout,
    gdt: &[u64],
) -> io::Result<()> {
    for (i, entry) in gdt.iter().enumerate() {
        mem.write_u64(layout.gdt_addr + (i * 8) as u64, *entry)?;
    }
    sregs.gdt = kvm_dtable {
        base: layout.gdt_addr,
        limit: (gdt.len() * 8 - 1) as u16,
        padding: [0; 3],
    };
    // An empty IDT: any exception the guest takes becomes a triple fault, which
    // surfaces to us as KVM_EXIT_SHUTDOWN instead of vanishing into a handler.
    sregs.idt = kvm_dtable {
        base: layout.idt_addr,
        limit: 0,
        padding: [0; 3],
    };
    Ok(())
}

/// Put the vCPU into 16-bit real mode with `cs:ip` covering `entry`.
///
/// `entry` is a linear address; it is split into a segment/offset pair so that
/// offsets stay in range for images loaded above 64 KiB.
pub fn setup_real_mode(sregs: &mut kvm_sregs, entry: u64) -> (u16, u16) {
    let segment = ((entry >> 4) & 0xf000) as u16;
    let offset = (entry - ((segment as u64) << 4)) as u16;

    sregs.cs = real_mode_segment(segment, true);
    sregs.ds = real_mode_segment(segment, false);
    sregs.es = real_mode_segment(segment, false);
    sregs.fs = real_mode_segment(segment, false);
    sregs.gs = real_mode_segment(segment, false);
    sregs.ss = real_mode_segment(segment, false);
    sregs.tr = kvm_segment {
        type_: 0xb,
        present: 1,
        s: 0,
        limit: 0xffff,
        ..Default::default()
    };
    sregs.ldt = kvm_segment {
        type_: 0x2,
        present: 1,
        s: 0,
        limit: 0xffff,
        ..Default::default()
    };
    sregs.gdt = kvm_dtable {
        base: 0,
        limit: 0xffff,
        padding: [0; 3],
    };
    sregs.idt = kvm_dtable {
        base: 0,
        limit: 0xffff,
        padding: [0; 3],
    };

    sregs.cr0 = CR0_ET | CR0_NE;
    sregs.cr3 = 0;
    sregs.cr4 = 0;
    sregs.efer = 0;
    (segment, offset)
}

/// Put the vCPU into 32-bit protected mode with flat segments and paging off.
pub fn setup_protected_mode(
    mem: &GuestMemory,
    sregs: &mut kvm_sregs,
    layout: &BootLayout,
) -> io::Result<()> {
    let gdt = boot_gdt(CpuMode::Protected);
    install_gdt(mem, sregs, layout, &gdt)?;

    let code = segment_from_gdt(gdt[1], GDT_INDEX_CODE);
    let data = segment_from_gdt(gdt[2], GDT_INDEX_DATA);
    let tss = segment_from_gdt(gdt[3], GDT_INDEX_TSS);

    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    sregs.tr = tss;
    sregs.ldt = kvm_segment {
        unusable: 1,
        ..Default::default()
    };

    sregs.cr0 = CR0_PE | CR0_ET | CR0_NE;
    sregs.cr3 = 0;
    sregs.cr4 = 0;
    sregs.efer = 0;
    Ok(())
}

/// Put the vCPU into 64-bit long mode with an identity-mapped address space.
pub fn setup_long_mode(
    mem: &GuestMemory,
    sregs: &mut kvm_sregs,
    layout: &BootLayout,
) -> io::Result<()> {
    let gdt = boot_gdt(CpuMode::Long);
    install_gdt(mem, sregs, layout, &gdt)?;

    let code = segment_from_gdt(gdt[1], GDT_INDEX_CODE);
    let data = segment_from_gdt(gdt[2], GDT_INDEX_DATA);
    let tss = segment_from_gdt(gdt[3], GDT_INDEX_TSS);

    sregs.cs = code;
    sregs.ds = data;
    sregs.es = data;
    sregs.fs = data;
    sregs.gs = data;
    sregs.ss = data;
    sregs.tr = tss;
    sregs.ldt = kvm_segment {
        unusable: 1,
        ..Default::default()
    };

    build_identity_page_tables(mem, layout)?;

    sregs.cr3 = layout.pml4_addr();
    sregs.cr4 = CR4_PAE | CR4_OSFXSR | CR4_OSXMMEXCPT;
    sregs.cr0 = CR0_PE | CR0_MP | CR0_ET | CR0_NE | CR0_WP | CR0_AM | CR0_PG;
    sregs.efer = EFER_LME | EFER_LMA | EFER_NXE | EFER_SCE;
    Ok(())
}

/// Write a PML4/PDPT/PD hierarchy that identity-maps
/// `[0, layout.identity_map_size)` using 2 MiB pages.
///
/// Two megabyte leaves keep the table small (one 4 KiB page per GiB mapped) and
/// mean an image loaded anywhere in low memory is reachable without any further
/// setup by the guest.
pub fn build_identity_page_tables(mem: &GuestMemory, layout: &BootLayout) -> io::Result<()> {
    let pml4 = layout.pml4_addr();
    let pdpt = layout.pdpt_addr();
    let n_pd = layout.num_page_directories();

    if n_pd > 512 {
        return Err(io::Error::other(format!(
            "identity map of {} bytes needs {n_pd} page directories; only 512 (512 GiB) fit \
             under one PDPT",
            layout.identity_map_size
        )));
    }
    if !mem.is_backed(layout.page_table_base, layout.page_table_bytes() as usize) {
        return Err(io::Error::other(format!(
            "page tables at {:#x} (+{:#x}) do not fit in guest RAM",
            layout.page_table_base,
            layout.page_table_bytes()
        )));
    }

    // Zero the whole hierarchy first: absent entries must read as not-present.
    let zero = vec![0u8; layout.page_table_bytes() as usize];
    mem.write(layout.page_table_base, &zero)?;

    mem.write_u64(pml4, pdpt | PTE_PRESENT | PTE_WRITABLE)?;
    for gib in 0..n_pd {
        let pd = layout.pd_addr(gib);
        mem.write_u64(pdpt + gib * 8, pd | PTE_PRESENT | PTE_WRITABLE)?;
        for i in 0..512u64 {
            let phys = gib * (1 << 30) + i * (2 << 20);
            mem.write_u64(pd + i * 8, phys | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE)?;
        }
    }
    Ok(())
}

/// Walk the page tables ladybug (or the guest) built, translating a virtual
/// address without needing a running vCPU. Returns `None` for an unmapped page.
///
/// Supports 4-level paging with 1 GiB, 2 MiB and 4 KiB leaves.
pub fn walk_page_tables(mem: &GuestMemory, cr3: u64, gva: u64) -> io::Result<Option<u64>> {
    let indices = [
        (gva >> 39) & 0x1ff,
        (gva >> 30) & 0x1ff,
        (gva >> 21) & 0x1ff,
        (gva >> 12) & 0x1ff,
    ];
    let mut table = cr3 & 0x000f_ffff_ffff_f000;
    for (level, index) in indices.iter().enumerate() {
        let entry = mem.read_u64(table + index * 8)?;
        if entry & PTE_PRESENT == 0 {
            return Ok(None);
        }
        let next = entry & 0x000f_ffff_ffff_f000;
        // A PS bit at the PDPT (level 1) or PD (level 2) ends the walk early.
        if (1..=2).contains(&level) && entry & PTE_HUGE != 0 {
            let page_shift = if level == 1 { 30 } else { 21 };
            let mask = (1u64 << page_shift) - 1;
            return Ok(Some((next & !mask) | (gva & mask)));
        }
        if level == 3 {
            return Ok(Some(next | (gva & 0xfff)));
        }
        table = next;
    }
    Ok(None)
}

/// What a hardware breakpoint should trap on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchKind {
    Execute,
    Write,
    ReadWrite,
}

impl WatchKind {
    fn rw_bits(&self) -> u64 {
        match self {
            WatchKind::Execute => 0b00,
            WatchKind::Write => 0b01,
            WatchKind::ReadWrite => 0b11,
        }
    }
}

/// A debug-register breakpoint request.
#[derive(Debug, Clone, Copy)]
pub struct HwBreakpoint {
    pub addr: u64,
    pub kind: WatchKind,
    /// 1, 2, 4 or 8 bytes. Must be 1 for execute breakpoints.
    pub len: u8,
}

/// Encode up to four breakpoints into the `debugreg[8]` array KVM expects
/// (DR0-DR3 are addresses, DR7 is the control word at index 7).
pub fn encode_debugregs(bps: &[HwBreakpoint]) -> io::Result<[u64; 8]> {
    if bps.len() > 4 {
        return Err(io::Error::other(format!(
            "x86 has only 4 debug address registers, {} requested",
            bps.len()
        )));
    }
    let mut regs = [0u64; 8];
    // LE/GE: exact data-breakpoint reporting. Ignored by modern CPUs but
    // recommended by the SDM and harmless.
    let mut dr7: u64 = (1 << 8) | (1 << 9);
    for (i, bp) in bps.iter().enumerate() {
        let len_bits: u64 = match (bp.kind, bp.len) {
            (WatchKind::Execute, _) => 0b00,
            (_, 1) => 0b00,
            (_, 2) => 0b01,
            (_, 8) => 0b10,
            (_, 4) => 0b11,
            (_, n) => {
                return Err(io::Error::other(format!(
                    "watchpoint length {n} is not 1, 2, 4 or 8 bytes"
                )))
            }
        };
        if bp.kind != WatchKind::Execute && bp.addr % bp.len as u64 != 0 {
            return Err(io::Error::other(format!(
                "watchpoint at {:#x} must be aligned to its {}-byte length",
                bp.addr, bp.len
            )));
        }
        regs[i] = bp.addr;
        dr7 |= 1 << (2 * i); // local enable
        dr7 |= bp.kind.rw_bits() << (16 + 4 * i);
        dr7 |= len_bits << (18 + 4 * i);
    }
    regs[7] = dr7;
    Ok(regs)
}

/// Decode RFLAGS into the usual `[ZF CF ...]` shorthand.
pub fn format_rflags(rflags: u64) -> String {
    const FLAGS: [(u64, &str); 9] = [
        (1 << 0, "CF"),
        (1 << 2, "PF"),
        (1 << 4, "AF"),
        (1 << 6, "ZF"),
        (1 << 7, "SF"),
        (1 << 8, "TF"),
        (1 << 9, "IF"),
        (1 << 10, "DF"),
        (1 << 11, "OF"),
    ];
    let set: Vec<&str> = FLAGS
        .iter()
        .filter(|(b, _)| rflags & b != 0)
        .map(|(_, n)| *n)
        .collect();
    format!("[{}]", set.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdt_entry_matches_intel_layout() {
        // Flat 64-bit ring-0 code segment.
        let e = gdt_entry(0xa09b, 0, 0xfffff);
        assert_eq!(e, 0x00af_9b00_0000_ffff);
        // Flat 32-bit data segment.
        let d = gdt_entry(0xc093, 0, 0xfffff);
        assert_eq!(d, 0x00cf_9300_0000_ffff);
        // The null descriptor.
        assert_eq!(gdt_entry(0, 0, 0), 0);
    }

    #[test]
    fn gdt_entry_scatters_base_and_limit() {
        let e = gdt_entry(0xc093, 0xdead_beef, 0x0001_2345);
        // base[31:24] -> bits 63:56, base[23:0] -> bits 39:16
        assert_eq!((e >> 56) & 0xff, 0xde);
        assert_eq!((e >> 16) & 0xff_ffff, 0xad_beef);
        // limit[15:0] -> bits 15:0, limit[19:16] -> bits 51:48
        assert_eq!(e & 0xffff, 0x2345);
        assert_eq!((e >> 48) & 0xf, 0x1);
    }

    #[test]
    fn long_mode_code_segment_decodes() {
        let gdt = boot_gdt(CpuMode::Long);
        let cs = segment_from_gdt(gdt[1], GDT_INDEX_CODE);
        assert_eq!(cs.selector, 0x08);
        assert_eq!(cs.base, 0);
        // Granularity is set, so KVM wants the scaled limit.
        assert_eq!(cs.g, 1);
        assert_eq!(cs.limit, 0xffff_ffff);
        assert_eq!(cs.l, 1, "CS.L must be set for 64-bit code");
        assert_eq!(cs.db, 0, "CS.D must be clear when CS.L is set");
        assert_eq!(cs.type_, 0xb);
        assert_eq!(cs.s, 1);
        assert_eq!(cs.present, 1);
        assert_eq!(cs.dpl, 0);
    }

    #[test]
    fn protected_mode_code_segment_is_32_bit() {
        let gdt = boot_gdt(CpuMode::Protected);
        let cs = segment_from_gdt(gdt[1], GDT_INDEX_CODE);
        assert_eq!(cs.db, 1, "CS.D must be set for 32-bit code");
        assert_eq!(cs.l, 0, "CS.L must be clear outside long mode");
        assert_eq!(cs.limit, 0xffff_ffff);
    }

    #[test]
    fn data_segment_decodes() {
        let gdt = boot_gdt(CpuMode::Long);
        let ds = segment_from_gdt(gdt[2], GDT_INDEX_DATA);
        assert_eq!(ds.selector, 0x10);
        assert_eq!(ds.type_, 0x3, "data, read/write, accessed");
        assert_eq!(ds.s, 1);
        assert_eq!(ds.db, 1);
        assert_eq!(ds.limit, 0xffff_ffff);
    }

    #[test]
    fn real_mode_splits_entry_into_segment_and_offset() {
        let mut sregs = kvm_sregs::default();
        // A classic boot sector: linear 0x7c00 stays reachable at offset 0x7c00.
        let (seg, off) = setup_real_mode(&mut sregs, 0x7c00);
        assert_eq!(seg, 0);
        assert_eq!(off, 0x7c00);
        assert_eq!(sregs.cs.base, 0);
        assert_eq!(sregs.cs.limit, 0xffff);
        assert_eq!(sregs.cr0 & CR0_PE, 0, "real mode must not have PE set");

        // Above 64 KiB the segment has to carry the high bits.
        let (seg, off) = setup_real_mode(&mut sregs, 0x1_2345);
        assert_eq!(((seg as u64) << 4) + off as u64, 0x1_2345);
        assert_eq!(sregs.cs.base, (seg as u64) << 4);
    }

    fn test_mem() -> GuestMemory {
        GuestMemory::new(16 << 20).unwrap()
    }

    #[test]
    fn identity_map_is_walkable() {
        let mem = test_mem();
        // Map 1 GiB so the tables fit in our 16 MiB of test RAM.
        let layout = BootLayout {
            identity_map_size: 1 << 30,
            ..Default::default()
        };
        build_identity_page_tables(&mem, &layout).unwrap();

        for gva in [0u64, 0x1000, 0x7c00, 0x10_0000, 0x3fff_ffff] {
            assert_eq!(
                walk_page_tables(&mem, layout.pml4_addr(), gva).unwrap(),
                Some(gva),
                "identity map should be the identity at {gva:#x}"
            );
        }
        // Past the mapped region there is no PDPT entry.
        assert_eq!(
            walk_page_tables(&mem, layout.pml4_addr(), 1 << 30).unwrap(),
            None
        );
    }

    #[test]
    fn identity_map_uses_2mib_leaves() {
        let mem = test_mem();
        let layout = BootLayout {
            identity_map_size: 1 << 30,
            ..Default::default()
        };
        build_identity_page_tables(&mem, &layout).unwrap();

        let pml4e = mem.read_u64(layout.pml4_addr()).unwrap();
        assert_eq!(pml4e & !0xfff, layout.pdpt_addr());
        assert_eq!(pml4e & PTE_PRESENT, PTE_PRESENT);
        assert_eq!(pml4e & PTE_HUGE, 0, "PML4 entries never have PS set");

        let pde = mem.read_u64(layout.pd_addr(0) + 8).unwrap();
        assert_eq!(pde & PTE_HUGE, PTE_HUGE, "PD entries map 2 MiB pages");
        assert_eq!(pde & !0x1fffff, 2 << 20);
    }

    #[test]
    fn page_tables_that_do_not_fit_are_rejected() {
        // 48 KiB of RAM cannot hold a 4 GiB identity map's six table pages
        // starting at 0x9000.
        let mem = GuestMemory::new(48 * 1024).unwrap();
        let layout = BootLayout {
            identity_map_size: 4 << 30,
            ..Default::default()
        };
        let err = build_identity_page_tables(&mem, &layout).unwrap_err();
        assert!(err.to_string().contains("do not fit"), "{err}");
    }

    #[test]
    fn long_mode_sregs_are_consistent() {
        let mem = test_mem();
        let layout = BootLayout {
            identity_map_size: 1 << 30,
            ..Default::default()
        };
        let mut sregs = kvm_sregs::default();
        setup_long_mode(&mem, &mut sregs, &layout).unwrap();

        assert_eq!(sregs.cr0 & CR0_PG, CR0_PG, "long mode requires paging");
        assert_eq!(sregs.cr0 & CR0_PE, CR0_PE);
        assert_eq!(sregs.cr4 & CR4_PAE, CR4_PAE, "long mode requires PAE");
        assert_eq!(sregs.efer & (EFER_LME | EFER_LMA), EFER_LME | EFER_LMA);
        assert_eq!(sregs.cr3, layout.pml4_addr());
        assert_eq!(sregs.cs.l, 1);
        assert_eq!(sregs.gdt.base, layout.gdt_addr);
        assert_eq!(sregs.gdt.limit, 31, "four 8-byte descriptors, minus one");
    }

    #[test]
    fn protected_mode_sregs_have_paging_off() {
        let mem = test_mem();
        let layout = BootLayout::default();
        let mut sregs = kvm_sregs::default();
        setup_protected_mode(&mem, &mut sregs, &layout).unwrap();
        assert_eq!(sregs.cr0 & CR0_PE, CR0_PE);
        assert_eq!(sregs.cr0 & CR0_PG, 0);
        assert_eq!(sregs.efer, 0);
        assert_eq!(sregs.cs.db, 1);
    }

    #[test]
    fn gdt_lands_in_guest_memory() {
        let mem = test_mem();
        let layout = BootLayout::default();
        let mut sregs = kvm_sregs::default();
        setup_protected_mode(&mem, &mut sregs, &layout).unwrap();
        assert_eq!(
            mem.read_u64(layout.gdt_addr).unwrap(),
            0,
            "null descriptor first"
        );
        assert_eq!(
            mem.read_u64(layout.gdt_addr + 8).unwrap(),
            gdt_entry(0xc09b, 0, 0xfffff)
        );
    }

    #[test]
    fn execute_breakpoint_encoding() {
        let regs = encode_debugregs(&[HwBreakpoint {
            addr: 0x1000,
            kind: WatchKind::Execute,
            len: 1,
        }])
        .unwrap();
        assert_eq!(regs[0], 0x1000);
        // L0 set, RW0 = 00, LEN0 = 00, plus LE|GE.
        assert_eq!(regs[7], 0b11_0000_0001);
        assert_eq!((regs[7] >> 16) & 0xf, 0b0000);
    }

    #[test]
    fn write_watchpoint_encoding() {
        let regs = encode_debugregs(&[
            HwBreakpoint {
                addr: 0x2000,
                kind: WatchKind::Write,
                len: 4,
            },
            HwBreakpoint {
                addr: 0x3000,
                kind: WatchKind::ReadWrite,
                len: 8,
            },
        ])
        .unwrap();
        assert_eq!(regs[0], 0x2000);
        assert_eq!(regs[1], 0x3000);
        assert_eq!(regs[7] & 0b1, 1, "L0");
        assert_eq!((regs[7] >> 2) & 0b1, 1, "L1");
        assert_eq!((regs[7] >> 16) & 0b11, 0b01, "RW0 = write");
        assert_eq!((regs[7] >> 18) & 0b11, 0b11, "LEN0 = 4 bytes");
        assert_eq!((regs[7] >> 20) & 0b11, 0b11, "RW1 = read/write");
        assert_eq!((regs[7] >> 22) & 0b11, 0b10, "LEN1 = 8 bytes");
    }

    #[test]
    fn bad_watchpoints_are_rejected() {
        assert!(
            encode_debugregs(&[HwBreakpoint {
                addr: 0x2001,
                kind: WatchKind::Write,
                len: 4
            }])
            .is_err(),
            "misaligned watchpoint"
        );

        assert!(
            encode_debugregs(&[HwBreakpoint {
                addr: 0x2000,
                kind: WatchKind::Write,
                len: 3
            }])
            .is_err(),
            "length must be a power of two up to 8"
        );

        let five = vec![
            HwBreakpoint {
                addr: 0,
                kind: WatchKind::Execute,
                len: 1
            };
            5
        ];
        assert!(
            encode_debugregs(&five).is_err(),
            "only four debug registers exist"
        );
    }

    #[test]
    fn rflags_decoding() {
        assert_eq!(format_rflags(0x246), "[PF ZF IF]");
        assert_eq!(format_rflags(0x2), "[]");
    }

    #[test]
    fn mode_parsing() {
        use std::str::FromStr;
        assert_eq!(CpuMode::from_str("long").unwrap(), CpuMode::Long);
        assert_eq!(CpuMode::from_str("64").unwrap(), CpuMode::Long);
        assert_eq!(CpuMode::from_str("REAL").unwrap(), CpuMode::Real);
        assert_eq!(CpuMode::from_str("32").unwrap(), CpuMode::Protected);
        assert!(CpuMode::from_str("arm").is_err());
    }

    #[test]
    fn boot_layout_page_table_sizing() {
        let l = BootLayout {
            identity_map_size: 4 << 30,
            ..Default::default()
        };
        assert_eq!(l.num_page_directories(), 4);
        assert_eq!(l.page_table_bytes(), 6 * 4096);
        assert_eq!(l.pd_addr(0), l.pdpt_addr() + 0x1000);

        let small = BootLayout {
            identity_map_size: 1 << 20,
            ..Default::default()
        };
        assert_eq!(small.num_page_directories(), 1, "always at least one PD");
    }
}
