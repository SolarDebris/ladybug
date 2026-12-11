//! The A-profile ARM CPU (ARMv4T, ARMv5TE; ARMv7-A as it lands): the
//! register banks, CPSR/SPSR, the exception model, CP15, and the engine
//! interface. A32 and Thumb are lifted by the shared lifter
//! (`../common/lift.zig`); everything system-level is a helper here.
//!
//! Banked registers are swapped in and out of `State` on a mode change, as
//! QEMU does, so lifted code always sees the current mode's r8-r14 and SPSR
//! at fixed offsets.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../../ir.zig");
const interp = ir.interp;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("../common/lift.zig");
const decode = @import("../common/decode.zig");
const decode_a32 = @import("../common/decode_a32.zig");
const dsp = @import("../common/dsp.zig");
const vic_mod = @import("vic.zig");
const gic_mod = @import("gic.zig");
const timer_mod = @import("timer.zig");
const mmu_mod = @import("mmu.zig");
const pmsa_mod = @import("pmsa.zig");
const pmsa8_mod = @import("pmsa8.zig");

pub const HelperId = lift.HelperId;

/// The state the IR sees: 32-bit fields at fixed offsets.
pub const State = extern struct {
    /// The current mode's r0-r15 (r15 the address of the next instruction).
    r: [16]u32 = @splat(0),
    nf: u32 = 0,
    zf: u32 = 0,
    cf: u32 = 0,
    vf: u32 = 0,
    qf: u32 = 0,
    /// Thumb-2 ITSTATE (ARMv6T2 on; zero before).
    itstate: u32 = 0,
    /// CPSR.GE[3:0] (ARMv6 on).
    ge: u32 = 0,
    /// The rest of the CPSR: mode (4:0), T (5), F (6), I (7), A (8), E (9).
    /// The flags, Q, GE and IT live in their own fields.
    ctl: u32 = 0,
    /// The current mode's SPSR (zero in User/System mode).
    spsr: u32 = 0,
    /// The VFP register file, D0-D31 as 32-bit words (S<n> is word n, D<n>
    /// words 2n and 2n+1), FPSCR, and FPEXC (bit 30 EN: the FPU is on).
    fp: [64]u32 = @splat(0),
    fpscr: u32 = 0,
    fpexc: u32 = 0,
};

const layout = lift.Layout{
    .r = @offsetOf(State, "r"),
    .nf = @offsetOf(State, "nf"),
    .zf = @offsetOf(State, "zf"),
    .cf = @offsetOf(State, "cf"),
    .vf = @offsetOf(State, "vf"),
    .itstate = @offsetOf(State, "itstate"),
    .qf = @offsetOf(State, "qf"),
    .ge = @offsetOf(State, "ge"),
    .fp = @offsetOf(State, "fp"),
    .fpscr = @offsetOf(State, "fpscr"),
    .sp_align = false,
};

pub const MODE_USR: u5 = 0x10;
pub const MODE_FIQ: u5 = 0x11;
pub const MODE_IRQ: u5 = 0x12;
pub const MODE_SVC: u5 = 0x13;
pub const MODE_ABT: u5 = 0x17;
pub const MODE_UND: u5 = 0x1b;
pub const MODE_SYS: u5 = 0x1f;
/// Hyp mode (EL2), on a core with `Model.el2` alone.
pub const MODE_HYP: u5 = 0x1a;

/// ARMv7-A SCTLR bits that read as one whatever is written (DDI 0406,
/// B4.1.130), which is what QEMU's Cortex-A15 resets to (0x00c50078) and
/// what a guest reading SCTLR back expects to see.
const SCTLR_RAO: u32 = (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 16) | (1 << 18) | (1 << 22) | (1 << 23);

/// The bits a write can change. The rest are RAO above, or reserved.
const SCTLR_V7_MASK: u32 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 10) | (1 << 11) | (1 << 12) |
    (1 << 13) | (1 << 14) | (1 << 17) | (1 << 19) | (1 << 20) | (1 << 21) |
    (1 << 24) | (1 << 25) | (1 << 27) | (1 << 28) | (1 << 29) | (1 << 30);

const CTL_T: u32 = 1 << 5;
/// CPSR.E: data accesses are big-endian (BE8).
const CTL_E: u32 = 1 << 9;
const CTL_F: u32 = 1 << 6;
const CTL_I: u32 = 1 << 7;
const CTL_A: u32 = 1 << 8;

/// What differs between the A-profile cores ladybug models.
pub const Model = struct {
    arch: decode_a32.Arch,
    /// MIDR (CP15 c0, c0, 0), as QEMU reports it.
    midr: u32,
    /// CP15 c0 cache type register.
    ctr: u32 = 0,
    /// The FPU: VFPv3 or VFPv4 with 32 double registers on the Cortex-A
    /// cores, none before. With `fpsid`, MVFR0 and MVFR1 as QEMU reports.
    fpu: ?decode.vfp.Features = null,
    fpsid: u32 = 0,
    mvfr0: u32 = 0,
    mvfr1: u32 = 0,
    /// ARMv8: MVFR2 (VMRS reg 5) and ID_ISAR5 (CRC32, AES, SHA1, SHA2).
    mvfr2: u32 = 0,
    isar5: u32 = 0,
    /// ID_ISAR6 (JSCVT, DotProd, FHM, SB, SPECRES, BF16, I8MM): QEMU's max.
    isar6: u32 = 0,
    /// SDIV/UDIV in A32 and T32 (ID_ISAR0.Divide_instrs 2), as ARMv7VE
    /// has them; without, neither (0).
    idiv: bool = false,
    /// The identification registers as QEMU reports them for this core
    /// (the Cortex-A15 and `max` on virt, no EL2 or EL3; the Cortex-A9 on
    /// vexpress-a9): a guest decides from them -- Linux's
    /// tlb_ops_need_broadcast reads ID_MMFR3, its cache maintenance CCSIDR
    /// (PLAN.md M30 EX-4, M32 EX-7). Null (the pre-v7 cores, which have
    /// none of them): ladybug's own description.
    ids: ?Ids = null,
    /// A PMSAv7 core (the R profile, PLAN.md M33 FT-2): the regions of its
    /// MPU, as QEMU's pmsav7_dregion, in place of the VMSA's MMU. Zero for
    /// every A-profile core, which takes none of the MPU's paths.
    pmsa: u8 = 0,
    /// MPIDR.U: the core is a uniprocessor (QEMU's mp_is_up).
    mp_is_up: bool = false,
    /// ARMv8-R AArch32 (the Cortex-R52; PLAN.md M33 FT-2 stage 3): the
    /// EL1 MPU is PMSAv8-32 (`pmsa` its regions), EL2 has an MPU of its own
    /// (`hregions`), and there is Hyp mode (`el2`). False and zero for every
    /// other core, which takes none of their paths.
    pmsa8: bool = false,
    hregions: u8 = 0,
    el2: bool = false,
    /// ID_MMFR4 (c0, c2, 6), where QEMU's core has one.
    mmfr4: u32 = 0,

    pub const Ids = struct {
        revidr: u32,
        pfr0: u32,
        /// With the generic timer (a GIC to deliver it); without, its
        /// GenTimer field clear.
        pfr1: u32,
        dfr0: u32,
        mmfr: [4]u32,
        isar: [5]u32,
        /// By CSSELR: L1 data, L1 instruction, L2.
        ccsidr: [3]u32,
        clidr: u32 = 0x0a20_0023,
    };

    pub fn named(name: []const u8) ?Model {
        const eql = std.ascii.eqlIgnoreCase;
        if (eql(name, "arm926") or eql(name, "arm926ej-s")) return .{ .arch = .v5te, .midr = 0x4106_9265, .ctr = 0x1dd2_0d2 };
        if (eql(name, "arm7tdmi")) return .{ .arch = .v4t, .midr = 0x4107_0700 };
        if (eql(name, "arm946") or eql(name, "arm946e-s")) return .{ .arch = .v5te, .midr = 0x4105_9461, .ctr = 0x0f00_4006 };
        // The MIDR and CTR QEMU reports for these, because that is what
        // the guests being compared against see: Linux prints the MIDR
        // ("CPU: ARMv7 Processor [414fc0f0]") and sizes its cache
        // maintenance from the CTR.
        // The Cortex-A9's are QEMU's (cpu32.c's cortex_a9_initfn, as
        // vexpress-a9 reports them: REVIDR the MIDR, no L2 in CLIDR), read
        // back by v7a t_idregs_a9.
        if (eql(name, "cortex-a9")) return .{ .arch = .v7a, .midr = 0x410f_c090, .ctr = 0x8003_8003, .fpu = .{ .double = true, .d32 = true, .neon = true }, .fpsid = 0x4103_3090, .mvfr0 = 0x1111_0222, .mvfr1 = 0x0111_1111, .ids = .{
            .revidr = 0x410f_c090,
            .pfr0 = 0x0000_1031,
            .pfr1 = 0x0000_0011,
            .dfr0 = 0x0000_0000,
            .mmfr = .{ 0x0010_0103, 0x2000_0000, 0x0123_0000, 0x0000_2111 },
            .isar = .{ 0x0010_1111, 0x1311_2111, 0x2123_2041, 0x1111_2131, 0x0011_1142 },
            .ccsidr = .{ 0xe00f_e019, 0x200f_e019, 0 },
            .clidr = 0x0900_0003,
        } };
        // The Cortex-A15's identification registers are QEMU's (cpu32.c's
        // cortex_a15_initfn, less EL2's and EL3's fields as virt clears
        // them), read back by tests/firmware/arch/v7a t_idregs.
        if (eql(name, "cortex-a15")) return .{ .arch = .v7a, .midr = 0x414f_c0f0, .ctr = 0x8444_c004, .idiv = true, .fpu = .{ .double = true, .d32 = true, .neon = true }, .fpsid = 0x4104_30f0, .mvfr0 = 0x1011_0222, .mvfr1 = 0x1111_1111, .ids = .{
            .revidr = 0x414f_c0f0,
            .pfr0 = 0x0000_1131,
            .pfr1 = 0x0001_0001,
            .dfr0 = 0x0200_0505,
            .mmfr = .{ 0x1020_1105, 0x2000_0000, 0x0124_0000, 0x0210_2211 },
            .isar = .{ 0x0210_1110, 0x1311_2111, 0x2123_2041, 0x1111_2131, 0x1001_1142 },
            .ccsidr = .{ 0x701f_e00a, 0x201f_e00a, 0x711f_e07a },
        } };
        // QEMU's qemu-system-arm `-cpu max`: its Cortex-A57 in AArch32
        // only (aarch64_aa32_a57_init) -- ARMv8-A's AArch32 with the
        // Cryptographic Extension and CRC32 -- and what aa32_max_features
        // adds (PLAN.md M30 CV-3): FP16, RDM, DotProd, FHM, BF16, I8MM,
        // FCMA, JSCVT, SB, as ID_ISAR5 (RDM, VCMA), ID_ISAR6 and MVFR1
        // (FPHP 3, SIMDHP 2) say. Its other identification registers are
        // QEMU's too (cpu-max.c: aarch64_aa32_a57_init with
        // aa32_max_features' CSV2, DIT, RAS, PAN2, COPDBG, PerfMon; less
        // EL2's and EL3's fields as virt clears them), read back by v8a32
        // t_idregs (PLAN.md M32 EX-7).
        if (eql(name, "max")) return .{ .arch = .v8a, .midr = 0x411f_d070, .ctr = 0x8444_c004, .idiv = true, .fpu = .{ .double = true, .d32 = true, .neon = true, .v8 = true, .max = true }, .fpsid = 0x4103_4070, .mvfr0 = 0x1011_0222, .mvfr1 = 0x1321_1111, .mvfr2 = 0x0000_0043, .isar5 = 0x1101_1121, .isar6 = 0x0111_1111, .ids = .{
            .revidr = 0,
            .pfr0 = 0x1102_0131,
            .pfr1 = 0x0001_0001,
            .dfr0 = 0x0600_000a,
            .mmfr = .{ 0x1010_1105, 0x4000_0000, 0x0126_0000, 0x0212_2211 },
            .isar = .{ 0x0210_1110, 0x1311_2111, 0x2123_2042, 0x0111_2131, 0x0001_1142 },
            .ccsidr = .{ 0x700f_e01a, 0x201f_e012, 0x70ff_e07a },
        } };
        // The Cortex-R5 and R5F (ARMv7-R) as QEMU's cortex_r5_initfn and
        // cortex_r5f_initfn have them, read back by tests/firmware/arch/r5
        // t_cp15 on xlnx-zcu102's RPU (PLAN.md M33 FT-2): SDIV/UDIV, a
        // 16-region PMSAv7 MPU, no generic timer; the R5F's VFPv3-D16.
        // QEMU's ID_DFR0 reads 0x400; no CTR, caches or REVIDR (the MIDR
        // space's other words read the MIDR).
        if (eql(name, "cortex-r5") or eql(name, "cortex-r5f")) {
            var m: Model = .{ .arch = .v7a, .midr = 0x411f_c153, .idiv = true, .pmsa = 16, .mp_is_up = true, .ids = .{
                .revidr = 0x411f_c153,
                .pfr0 = 0x0000_0131,
                .pfr1 = 0x0000_0001,
                .dfr0 = 0x0000_0400,
                .mmfr = .{ 0x0021_0030, 0x0000_0000, 0x0120_0000, 0x0000_0211 },
                .isar = .{ 0x0210_1111, 0x1311_2111, 0x2123_2141, 0x0111_2131, 0x0001_0142 },
                .ccsidr = .{ 0, 0, 0 },
                .clidr = 0,
            } };
            if (eql(name, "cortex-r5f")) {
                m.fpu = .{ .double = true, .vfpv3 = true };
                m.mvfr0 = 0x1011_0221;
                m.mvfr1 = 0x0000_0011;
            }
            return m;
        }
        // The Cortex-R52 (ARMv8-R AArch32) as QEMU's cortex_r52_initfn has
        // it on mps3-an536 (PLAN.md M33 FT-2 stage 3): ARMv8's A32/T32 with
        // CRC32 and no Cryptographic Extension, VFPv5 and NEON with 32
        // double registers, Hyp mode, 16-region PMSAv8-32 MPUs at EL1 and
        // EL2, the generic timer.
        if (eql(name, "cortex-r52")) return .{ .arch = .v8a, .midr = 0x411f_d133, .ctr = 0x8144_c004, .idiv = true, .fpu = .{ .double = true, .d32 = true, .neon = true, .v8 = true }, .fpsid = 0x4103_4023, .mvfr0 = 0x1011_0222, .mvfr1 = 0x1211_1111, .mvfr2 = 0x0000_0043, .isar5 = 0x0001_0001, .pmsa = 16, .pmsa8 = true, .hregions = 16, .el2 = true, .mmfr4 = 0x0000_0010, .ids = .{
            .revidr = 0,
            .pfr0 = 0x0000_0131,
            .pfr1 = 0x1011_1001,
            .dfr0 = 0x0301_0006,
            .mmfr = .{ 0x0021_1040, 0x4000_0000, 0x0120_0000, 0xf010_2211 },
            .isar = .{ 0x0210_1110, 0x1311_2111, 0x2123_2142, 0x0111_2131, 0x0001_0142 },
            .ccsidr = .{ 0x700f_e01a, 0x201f_e00a, 0 },
            .clidr = 0x0900_0003,
        } };
        return null;
    }

    pub const known = "arm7tdmi, arm926, arm946, cortex-a9, cortex-a15, max, cortex-r5, cortex-r5f, cortex-r52";
};

/// The CP15 system registers an ARMv7-A core keeps. Not part of `State`:
/// the IR never addresses them, they move through the `cp_read`/`cp_write`
/// helpers -- but they are core state, so they go in a snapshot.
///
/// ARMv4T/v5TE use only `sctlr` (kept beside this, as it always was).
pub const Cp15 = extern struct {
    /// c1: auxiliary control and coprocessor access.
    actlr: u32 = 0,
    cpacr: u32 = 0,
    /// c2, c3: translation table bases and their control, domain access.
    /// The bases are 64-bit registers: the long-descriptor format uses all
    /// of it, and a 32-bit MCR writes the low word (the architecture leaves
    /// the rest alone, as QEMU does).
    ttbr0: u64 = 0,
    ttbr1: u64 = 0,
    ttbcr: u32 = 0,
    dacr: u32 = 0,
    /// c5, c6: what the last fault was, and where.
    dfsr: u32 = 0,
    ifsr: u32 = 0,
    dfar: u32 = 0,
    ifar: u32 = 0,
    adfsr: u32 = 0,
    aifsr: u32 = 0,
    /// c7: the result of an address-translation operation, 64-bit under
    /// the long-descriptor format.
    par: u64 = 0,
    /// c10: the remap registers, and LPAE's memory attributes.
    prrr: u32 = 0,
    nmrr: u32 = 0,
    mair0: u32 = 0,
    mair1: u32 = 0,
    /// c12: where the vectors are when SCTLR.V is clear.
    vbar: u32 = 0,
    /// c13: the context (ASID in 7:0) and the thread-ID registers.
    contextidr: u32 = 0,
    tpidrurw: u32 = 0,
    tpidruro: u32 = 0,
    tpidrprw: u32 = 0,
    /// c0: which cache CCSIDR describes.
    csselr: u32 = 0,
    /// c14: the generic timer.
    timer: timer_mod.Timer = .{},
    /// CP14: the ThumbEE configuration (bit 0 XED, User access to TEEHBR
    /// disabled) and handler base registers, which ID_PFR0 promises and
    /// Linux's __v7_setup initialises.
    teecr: u32 = 0,
    teehbr: u32 = 0,
    /// A PMSA core's MPU (c6: DRBAR, DRSR, DRACR, RGNR).
    mpu: pmsa_mod.Mpu = .{},
    /// ARMv8-R: the PMSAv8-32 MPUs of EL1 and EL2, and EL2's registers.
    mpu8: pmsa8_mod.Mpu = .{},
    hyp: Hyp = .{},
    pmu: Pmu = .{},
};

/// ARMv8-R's performance monitors as QEMU's Cortex-R52 has them
/// (cpregs-pmu.c): no event counters (PMCR.N 0), so of each counter mask
/// only the cycle counter's bit 31 (`PMU_C`). The registers are kept as
/// QEMU keeps them; the cycle counter does not count (QEMU's counts host
/// time, which no trace can match: PLAN.md M33 FT-2's notes).
pub const Pmu = extern struct {
    pmcr: u32 = 0,
    /// PMCNTENSET/CLR, PMOVSR/PMOVSSET, PMINTENSET/CLR.
    cnten: u32 = 0,
    ovs: u32 = 0,
    inten: u32 = 0,
    selr: u32 = 0,
    userenr: u32 = 0,
    /// PMCCFILTR_EL0 (its M bit too, which AArch32's view hides).
    ccfiltr: u32 = 0,
    ccntr: u64 = 0,
};

/// pmu_counter_mask with no event counters: the cycle counter's bit.
const PMU_C: u32 = 1 << 31;
/// PMCR's bits a write keeps (PMCR_WRITABLE_MASK: LP, LC, DP, X, D, E).
const PMCR_WRITABLE: u32 = 0xf9;
const PMCCFILTR: u32 = 0xf800_0000;
const PMCCFILTR_M: u32 = 1 << 26;

/// EL2's AArch32 registers on a core with Hyp mode (the Cortex-R52), as
/// QEMU keeps them: what an access traps or routes by is read from them,
/// the rest is stored as written.
pub const Hyp = extern struct {
    hsctlr: u32 = 0,
    hcr: u32 = 0,
    hcr2: u32 = 0,
    hdcr: u32 = 0,
    hcptr: u32 = 0,
    hstr: u32 = 0,
    hacr: u32 = 0,
    hvbar: u32 = 0,
    /// The syndrome, and the fault addresses (HPFAR the IPA's page << 4).
    hsr: u32 = 0,
    hdfar: u32 = 0,
    hifar: u32 = 0,
    hpfar: u32 = 0,
    hmair0: u32 = 0,
    hmair1: u32 = 0,
    hamair0: u32 = 0,
    hamair1: u32 = 0,
    amair0: u32 = 0,
    amair1: u32 = 0,
    htpidr: u32 = 0,
    vpidr: u32 = 0,
    vmpidr: u32 = 0,
    /// ELR_hyp: where ERET returns to from Hyp mode.
    elr: u32 = 0,
    /// CNTHCTL (reset 3: PL1PCTEN and PL1PCEN, as QEMU's) and the Hyp
    /// timer (CNTHP_*, PPI 26). CNTVOFF is the A profile's `Timer.voff`.
    cnthctl: u32 = 0,
    cnthp: timer_mod.Channel = .{},
    /// HTCR, VTCR and the word at opc1 4, c2, c0, 0: stored as written
    /// (no translation tables to control); FCSEIDR, which ARMv8 keeps.
    htcr: u32 = 0,
    vtcr: u32 = 0,
    hc2: u32 = 0,
    fcseidr: u32 = 0,
    /// HTTBR and VTTBR (MCRR/MRRC opc1 4 and 6, c2), likewise.
    httbr: u64 = 0,
    vttbr: u64 = 0,
};

/// HCR's bits the core acts on.
pub const HCR_VM: u32 = 1 << 0;
pub const HCR_FMO: u32 = 1 << 3;
pub const HCR_IMO: u32 = 1 << 4;
pub const HCR_AMO: u32 = 1 << 5;
pub const HCR_VF: u32 = 1 << 6;
pub const HCR_VI: u32 = 1 << 7;
pub const HCR_VA: u32 = 1 << 8;
pub const HCR_DC: u32 = 1 << 12;
pub const HCR_TGE: u32 = 1 << 27;
pub const HCR_TWI: u32 = 1 << 13;
pub const HCR_TWE: u32 = 1 << 14;
pub const HCR_HCD: u32 = 1 << 29;

pub const Config = struct {
    model: Model,
    /// Where the vectors are with SCTLR.V clear (0) -- or 0xffff0000 set.
    high_vectors: bool = false,
    /// The interrupt controller, if the machine has one in the core: a
    /// PL190 VIC, or a GICv2 (distributor and CPU interface) -- or, on a
    /// core with Hyp mode, a GICv3 (`v3`: `cpu` the redistributor, `irqs`
    /// its interrupt count; PLAN.md M33 FT-2 stage 3).
    vic_base: ?u32 = null,
    gic: ?struct { v3: bool = false, dist: u32, cpu: u32, irqs: u16 = gic_mod.N } = null,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
    semihosting: bool = false,
    /// HVC is answered by PSCI firmware, as QEMU's virt board does for a
    /// guest with no Hyp mode of its own; otherwise it is UNDEFINED.
    psci: bool = false,
    /// A Linux boot: at reset r0 = 0, r1 = ~0 (no machine number: the
    /// device tree describes the board) and r2 = the device tree's address.
    linux_dtb: ?u32 = null,
    /// This core's number (MPIDR's Aff0), of `cpus` (PLAN.md M25 MC-2).
    index: u8 = 0,
    /// Added to it in MPIDR: QEMU's CPU index of the first core where the
    /// board has others before it (xlnx-zcu102's RPU: 4).
    affinity: u8 = 0,
    cpus: u8 = 1,
    /// The machine has a timebase (QEMU's -icount): the counter and the
    /// timer registers are read at the instruction's own count, and a
    /// faulting instruction takes its time as QEMU's icount has it
    /// (PLAN.md M30 EX-4).
    exact_time: bool = false,
};

/// Bank indices: User/System share one.
fn bankOf(mode: u5) usize {
    return switch (mode) {
        MODE_FIQ => 1,
        MODE_IRQ => 2,
        MODE_SVC => 3,
        MODE_ABT => 4,
        MODE_UND => 5,
        MODE_HYP => 6,
        else => 0,
    };
}

/// The bank of mode's r14: Hyp mode's LR is User mode's (QEMU's
/// r14_bank_number).
fn lrBankOf(mode: u5) usize {
    return if (mode == MODE_HYP) 0 else bankOf(mode);
}

fn validMode(mode: u5) bool {
    return switch (mode) {
        MODE_USR, MODE_FIQ, MODE_IRQ, MODE_SVC, MODE_ABT, MODE_UND, MODE_SYS => true,
        else => false,
    };
}

/// The fast path's set of entries for a mode (`Tlb.select`): User mode's,
/// Hyp mode's (its own MPU) and the rest's.
fn tlbSet(mode: u5) u8 {
    return switch (mode) {
        MODE_USR => 1,
        MODE_HYP => 2,
        else => 0,
    };
}

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    /// The banked r13, r14 and SPSR of every mode (by `bankOf`), while
    /// that mode is not current; and the r8-r12 of the two r8 banks.
    bank: Banks = .{},
    /// CP15 c1: the system control register.
    sctlr: u32 = 0,
    /// The ARMv7-A system registers (zero, and unused, on v4T/v5TE).
    cp15: Cp15 = .{},
    /// Set by the engine: what to call at a block boundary a superblock
    /// trace swallowed.
    clock_hook: ?emu.engine.ClockHook = null,

    /// SCTLR changed what every translated block means. Polled by the
    /// engine (`takeTbFlush`).
    tb_flush: bool = false,
    /// Translation may have changed: the engine checks each block's pages
    /// again before it next runs (`takeRemap`; one half, the whole space).
    remap: u2 = 0,
    /// The translation cache (ARMv7-A). Not snapshotted: it caches what
    /// the tables say, and a restore flushes it.
    mmu_tlb: mmu_mod.Tlb = .{},
    /// What the last failed translation was, for DFSR/IFSR (and on
    /// ARMv8-R which stage refused it). Read only for a fault that is a
    /// translation's (`error.Translation`): an alignment fault is raised
    /// before any lookup, so what is here then is another access's.
    mmu_fault: mmu_mod.Fault = .{ .fs = 0 },
    vic: ?*vic_mod.Vic = null,
    gic: ?*gic_mod.Gic = null,
    stop: ?Stop = null,
    redirect: bool = false,
    /// Exception entry and return, for the binary trace (`emu.trace`).
    trace_events: ?emu.trace.EventSink = null,
    /// `off`: powered off, for PSCI's CPU_ON (a secondary core); `wfe`:
    /// halted in WFE until an event or an interrupt (QEMU 11's HALT_WFE).
    sleeping: enum { awake, wfi, idle, off, wfe } = .awake,
    sleep_pc: u32 = 0,
    /// The event register (SEV, SEVL, the event stream) and, while in WFE
    /// with the event stream on, when its timer is armed for (QEMU's
    /// wfxt_timer; PLAN.md M30 EX-4).
    event_reg: bool = false,
    wfe_due: ?u64 = null,
    /// The exception a helper raised takes its instruction's time
    /// (`exceptionTimed`).
    exc_timed: bool = false,
    /// Several cores: a CPU_ON waiting to be carried out (QEMU's queued
    /// work), and WFE or YIELD having ended the turn (`takeYield`).
    pending_on: ?PowerOn = null,
    yielded: bool = false,
    /// Several cores: every core, from any of them.
    peers: ?*Peers = null,
    /// The local exclusive monitor (LDREX/STREX), which the interpreter's
    /// exclusive ops use; taking or returning from an exception clears it.
    monitor: interp.Monitor = .{},
    /// SCTLR.A, as a live flag for the interpreter.
    unalign_trap: bool = false,
    exit_request: bool = false,
    last_retired: u64 = 0,
    /// `takeExtraTicks`: zero between boundaries.
    extra_ticks: u64 = 0,

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures (the M profile's `Core`).
    ///
    /// `stop` and `redirect` are not in it: both are set and consumed
    /// inside one `run` -- a helper raises them and the engine reads them
    /// before the next block -- so a snapshot, which is taken between
    /// blocks, never has one pending. `restoreCore` clears them.
    pub const PowerOn = struct { entry: u32, context: u32 };

    pub const Peers = struct {
        cpus: [AddressSpace.max_cores]*Cpu = undefined,
        n: u8 = 1,
    };

    pub const Core = struct {
        pending_on: ?PowerOn,
        yielded: bool,
        state: State,
        bank: Banks,
        sctlr: u32,
        cp15: Cp15,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u32,
        monitor: interp.Monitor,
        unalign_trap: bool,
        exit_request: bool,
        last_retired: u64,
        event_reg: bool,
        wfe_due: ?u64,
        /// The VIC's registers (its `notify` is the core's own).
        vic: ?[@sizeOf(vic_mod.Vic)]u8,
        /// The GIC's, likewise.
        gic: ?[@sizeOf(gic_mod.Gic)]u8,
    };

    /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig), and
    /// every field that is not snapshot state, with why.
    pub const snap = emu.snapcopy.Copy(Cpu, Core, .{
        // The interrupt controllers' registers, as canonical bytes.
        .custom = &.{ "vic", "gic" },
        .not_state = &.{
            // Configuration and wiring, the same before and after.
            "space",
            "cfg",
            "clock_hook",
            "trace_events",
            "peers",
            // Engine polls: set by a write inside a block, read at its end
            // (the session checks every block again after a restore).
            "tb_flush",
            // Taken by the engine at the boundary that set it.
            "extra_ticks",
            "remap",
            // The translation cache, flushed by `afterRestore`.
            "mmu_tlb",
            // Raised by a helper and consumed before the next block (see
            // `Core`): the fault a translation failed with, the stop, the
            // redirect, an exception's timing.
            "mmu_fault",
            "stop",
            "redirect",
            "exc_timed",
        },
    });

    // The contract functions every core writes the same way, and the
    // helpers' shared ones (src/emu/cpumixin.zig, PLAN.md M32 ST-15).
    const mix = emu.cpumixin.Mixin(Cpu);
    pub const saveCore = mix.saveCore;
    pub const restoreCore = mix.restoreCore;
    pub const stateBytes = mix.stateBytes;
    pub const helpers = mix.helpers;
    pub const takeStop = mix.takeStop;
    pub const redirected = mix.redirected;
    /// Drop every translated block: translation, or where the vectors are,
    /// changed under them.
    pub const takeTbFlush = mix.takeTbFlush;
    pub const takeRemap = mix.takeRemap;
    pub const takeYield = mix.takeYield;
    /// The exception a helper raised takes its instruction's time, as
    /// QEMU's does for one it raises without rewinding (an UNDEFINED
    /// instruction or coprocessor access, decided at translation or in a
    /// helper that does not unwind); memory faults (`onMemFault`) take
    /// none.
    pub const exceptionTimed = mix.exceptionTimed;
    pub const trapUnalignedPtr = mix.trapUnalignedPtr;
    pub const exitRequestPtr = mix.exitRequestPtr;
    pub const monitorPtr = mix.monitorPtr;
    pub const lastRetiredPtr = mix.lastRetiredPtr;
    pub const setClockHook = mix.setClockHook;
    pub const exactTime = mix.exactTime;
    pub const resyncClock = mix.resyncClock;
    pub const isSleeping = mix.isSleeping;
    pub const hasQueuedWork = mix.hasQueuedWork;
    pub const writeTrace = mix.writeTrace;
    /// With exact time, the machine clock brought up to the instruction
    /// running, mid-block: the timer registers are ARM_CP_IO on QEMU, so
    /// the access ends its TB and its count is exact (PLAN.md M30 EX-4).
    const syncClock = mix.syncClock;
    const hClockSync = mix.hClockSync;
    const from = mix.from;
    const stopWith = mix.stopWith;

    pub fn saveCustom(self: *const Cpu, c: *Core) void {
        c.vic = null;
        c.gic = null;
        // The pointers are not state (and not the same twice): zero, and
        // the bytes canonical (no padding garbage; PLAN.md M22, D1).
        if (self.vic) |v| {
            var copy = v.*;
            @memset(std.mem.asBytes(&copy.notify), 0);
            c.vic = emu.snapfile.canonicalBytes(vic_mod.Vic, &copy);
        }
        if (self.gic) |g| {
            var copy = g.*;
            @memset(std.mem.asBytes(&copy.notify), 0);
            copy.peers = null;
            copy.space = null;
            c.gic = emu.snapfile.canonicalBytes(gic_mod.Gic, &copy);
        }
    }

    /// What `restoreCore` derives once `Core`'s fields are back, and the
    /// interrupt controllers' registers under their own pointers.
    pub fn afterRestore(self: *Cpu, c: *const Core) void {
        self.space.tlb.flush();
        // The translation cache is a cache: whatever it held described the
        // machine before this one.
        self.mmu_tlb.flush();
        self.syncMmu();
        self.stop = null;
        self.redirect = false;
        if (self.vic) |v| if (c.vic) |bytes| {
            const notify = v.notify;
            v.* = std.mem.bytesToValue(vic_mod.Vic, &bytes);
            v.notify = notify;
        };
        if (self.gic) |g| if (c.gic) |bytes| {
            const notify = g.notify;
            const peers = g.peers;
            const space = g.space;
            g.* = std.mem.bytesToValue(gic_mod.Gic, &bytes);
            g.notify = notify;
            g.peers = peers;
            g.space = space;
        };
    }

    pub const Banks = struct {
        /// By `bankOf`; slot 6 Hyp mode's (its LR is slot 0's).
        sp: [7]u32 = @splat(0),
        lr: [7]u32 = @splat(0),
        spsr: [7]u32 = @splat(0),
        r8_usr: [5]u32 = @splat(0),
        r8_fiq: [5]u32 = @splat(0),
    };

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        self.* = .{ .space = space, .cfg = cfg };
        if (cfg.cpus > 1) {
            if (cfg.gic == null) return error.SmpNeedsGic;
            const p = try gpa.create(Peers);
            p.* = .{ .n = cfg.cpus };
            p.cpus[0] = self;
            self.peers = p;
        }
        errdefer if (self.peers) |p| gpa.destroy(p);
        if (cfg.vic_base) |base| {
            self.vic = try vic_mod.Vic.create(gpa, space, base, .{ .ctx = self, .func = vicLines });
        }
        if (cfg.gic) |g| {
            const n: gic_mod.Notify = .{ .ctx = self, .func = vicLines };
            self.gic = if (g.v3)
                try gic_mod.Gic.createV3Irqs(gpa, space, g.dist, g.cpu, n, cfg.cpus, g.irqs)
            else
                try gic_mod.Gic.createFor(gpa, space, g.dist, g.cpu, n, cfg.cpus);
        }
        return self;
    }

    /// Core `index` of the machine core 0 (`primary`) leads (PLAN.md M25
    /// MC-2): its own banked GIC (`Gic.createBanked`), the rest shared.
    pub fn createSecondary(gpa: Allocator, primary: *Cpu, index: u8) !*Cpu {
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        var cfg = primary.cfg;
        cfg.index = index;
        // The tree describes the machine to core 0 only.
        cfg.linux_dtb = null;
        self.* = .{ .space = primary.space, .cfg = cfg, .peers = primary.peers };
        self.gic = try gic_mod.Gic.createBanked(gpa, primary.gic.?, index, .{ .ctx = self, .func = vicLines });
        primary.peers.?.cpus[index] = self;
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.vic) |v| v.destroy(gpa);
        if (self.gic) |g| g.destroy(gpa);
        if (self.cfg.index == 0) if (self.peers) |p| gpa.destroy(p);
        gpa.destroy(self);
    }

    /// MPIDR: the multiprocessing extensions' format (bit 31) with this
    /// core's number in Aff0, as QEMU's Cortex-A15 on virt reads it (one
    /// cluster of up to eight; the U bit clear, as QEMU leaves it).
    fn mpidr(self: *const Cpu) u32 {
        if (!self.cfg.model.arch.atLeast(.v7a)) return 0;
        const up: u32 = if (self.cfg.model.mp_is_up) 0x4000_0000 else 0;
        return 0x8000_0000 | up | (@as(u32, self.cfg.index) +% self.cfg.affinity);
    }

    /// Its turn (several cores): the address space translates as this core
    /// does.
    pub fn bindSpace(self: *Cpu) void {
        if (self.cfg.model.pmsa != 0) {
            self.space.mmu = self.pmsaHook();
            return;
        }
        const on = self.cfg.model.arch.atLeast(.v7a) and self.sctlr & 1 != 0;
        self.space.mmu = if (on) .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe } else null;
    }

    /// The hints (args: the instruction's address, the hint): YIELD ends
    /// the turn of one of several cores (QEMU's EXCP_YIELD); WFE, SEV and
    /// SEVL as QEMU 11 has them (helper_wfe, helper_sev; PLAN.md M30 EX-4).
    fn hYield(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const hint = if (args.len > 1) args[1] else 1;
        switch (hint) {
            2 => return self.wfe(@truncate(args[0])),
            4 => {
                // helper_sev: every core's event register (qemu_cpu_kick of
                // the others is a no-op on round-robin's one thread).
                if (self.peers) |p| {
                    for (p.cpus[0..p.n]) |c| c.event_reg = true;
                } else self.event_reg = true;
                return 0;
            },
            5 => {
                self.event_reg = true;
                return 0;
            },
            else => {
                self.yielded = true;
                return 0;
            },
        }
    }

    /// helper_wfe (QEMU 11) at the instruction `at`: an event pending is
    /// taken and WFE goes on; from PL0 on an ARMv8 core SCTLR.nTWE clear
    /// traps it (UNDEFINED: no EL2 or EL3 here); with the exclusive monitor
    /// set it goes on (QEMU does not model the global monitor's event);
    /// else the core halts until an event or an interrupt -- with the
    /// event stream on, its timer armed first (gt_calc_next_event_stream,
    /// whose "absolute" tick is the counter's, taken as ns: due at once).
    fn wfe(self: *Cpu, at: u32) interp.HelperError!u64 {
        if (self.event_reg) {
            self.event_reg = false;
            return 0;
        }
        if (self.wfxTrap(at, true)) |r| return r;
        if (self.cfg.model.arch == .v8a and self.curMode() == MODE_USR and self.sctlr & (1 << 18) == 0) {
            self.state.r[15] = at;
            return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        }
        if (self.monitor.valid) return 0;
        if (self.eventStream()) |next| {
            self.wfe_due = next;
            if (self.peers != null) self.space.deadlineArmed(next, self.cfg.index);
        }
        self.sleeping = .wfe;
        self.sleep_pc = self.state.r[15];
        return 0;
    }

    /// gt_calc_next_event_stream as QEMU 11 computes it on a core with no
    /// EL2: CNTKCTL's stream of the virtual counter, or null.
    fn eventStream(self: *const Cpu) ?u64 {
        if (self.gic == null) return null;
        const t = &self.cp15.timer;
        const control = t.kctl;
        if (control & (1 << 2) == 0) return null;
        const bit: u6 = @intCast((control >> 4) & 0xf);
        // EVNTI 0: QEMU's MAKE_64BIT_MASK(0, bit - 1) is a shift by 65,
        // which x86-64 takes as 1 -- every bit but the top: the event comes
        // so far ahead that its timer never fires (t_smp's own EVNTI 0
        // halted QEMU for good; PLAN.md M30 EX-4).
        if (bit == 0) return null;
        const count = (self.last_retired + 1) -% t.voff;
        const target: u64 = @as(u64, 1) << bit;
        const lower: u64 = (@as(u64, 1) << (bit - 1)) - 1;
        var next = target - (count & lower);
        if ((count & target != 0) != (control & (1 << 3) != 0)) next += target;
        return next +% t.voff;
    }

    /// Something to do at clock `now` (QEMU's cpu_has_work): awake, a
    /// CPU_ON to carry out, or asleep with an interrupt that wakes it.
    pub fn hasWork(self: *Cpu, now: u64) bool {
        if (self.pending_on != null) return true;
        switch (self.sleeping) {
            .awake => return true,
            .off => return false,
            .wfi, .idle, .wfe => {
                // arm_cpu_has_work: in WFE, an event wakes it too.
                if (self.sleeping == .wfe and self.event_reg) return true;
                self.updateTimer(now);
                const g = self.gic orelse return false;
                return g.irqOut() or g.fiqOut() or self.virqLine() or self.vfiqLine() or self.vaLine();
            },
        }
    }

    /// Carry out the CPU_ON: the core reset (its GIC's banked state is not
    /// the core's) and entered in SVC mode at the entry point -- Thumb if
    /// its bit 0 is set -- with r0 the context ID (QEMU's
    /// arm_set_cpu_on_async_work).
    pub fn runQueuedWork(self: *Cpu) void {
        const on = self.pending_on orelse return;
        self.pending_on = null;
        self.resetRegs(on.entry);
        self.state.r[0] = on.context;
        self.sleeping = .awake;
        // The MMU is off again, and what was translated means nothing.
        self.bindSpace();
        self.space.tlb.flush();
        self.remap = 3;
        self.tb_flush = true;
    }

    /// Reset into SVC mode with IRQ, FIQ and aborts masked, at `entry` (the
    /// image's entry point for a bare-metal boot) -- QEMU's -kernel ELF.
    pub fn resetAt(self: *Cpu, entry: u32) ?Stop {
        self.resetRegs(entry);
        if (self.vic) |v| v.reset();
        if (self.gic) |g| {
            g.reset();
            g.setInput(gic_mod.PPI_PHYS_TIMER, false);
            g.setInput(gic_mod.PPI_VIRT_TIMER, false);
            if (self.cfg.model.el2) g.setInput(gic_mod.PPI_HYP_TIMER, false);
        }
        // Several cores: all but core 0 start powered off, for PSCI's
        // CPU_ON.
        if (self.cfg.index != 0 and self.cfg.psci) self.sleeping = .off;
        self.pending_on = null;
        self.yielded = false;
        self.event_reg = false;
        self.wfe_due = null;
        return null;
    }

    /// The core's own reset, at `entry`.
    fn resetRegs(self: *Cpu, entry: u32) void {
        self.state = .{};
        self.bank = .{};
        self.sctlr = if (self.cfg.high_vectors) 1 << 13 else 0;
        self.cp15 = .{};
        self.mmu_tlb.flush();
        if (self.cfg.model.pmsa8) {
            // QEMU's R52: SCTLR its reset_sctlr, HSCTLR zero; VPIDR and
            // VMPIDR the MIDR and MPIDR.
            self.sctlr = 0x30c5_0838;
            self.cp15.hyp.cnthctl = 3;
            self.cp15.hyp.vpidr = self.cfg.model.midr;
            self.cp15.hyp.vmpidr = 0x8000_0000 | (@as(u32, self.cfg.index) +% self.cfg.affinity);
        } else if (self.cfg.model.pmsa != 0) {
            // QEMU's R5 resets SCTLR to zero but for V (reset_sctlr 0,
            // reset-hivecs), and CPACR as cpacr_write(0) leaves it: ASEDIS
            // and D32DIS read as one on an FPU without NEON or D16-D31.
            if (self.cfg.model.fpu != null) self.cp15.cpacr = 0xc000_0000;
        } else if (self.cfg.model.arch.atLeast(.v7a)) {
            // Out of reset an ARMv7-A core has the MMU and caches off and
            // unaligned access allowed (SCTLR.A clear); the read-as-one
            // bits are already one, which is the 0x00c50078 a guest reads
            // back on QEMU's Cortex-A15.
            self.sctlr |= SCTLR_RAO;
        }
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        // A core with EL2 and no EL3 resets in Hyp mode (QEMU's
        // arm_cpu_reset_hold).
        self.state.ctl = (if (self.cfg.model.el2) MODE_HYP else MODE_SVC) | CTL_A | CTL_I | CTL_F;
        if (self.cfg.model.el2) self.space.tlb.select(tlbSet(MODE_HYP));
        // QEMU's reset leaves Z set (its internal ZF is zero).
        self.state.zf = 1;
        self.state.r[15] = entry & ~@as(u32, 1);
        if (entry & 1 != 0) self.state.ctl |= CTL_T;
        if (self.cfg.linux_dtb) |dtb| {
            self.state.r[0] = 0;
            self.state.r[1] = 0xffff_ffff;
            self.state.r[2] = dtb;
        }
        self.syncUnalign();
        // A PMSA core's every access is looked up, MPU on or off.
        if (self.cfg.model.pmsa != 0) self.syncMmu();
    }

    // -- engine interface --------------------------------------------------

    pub fn pc(self: *Cpu) u64 {
        return self.state.r[15];
    }

    /// The state the engine reads between blocks (`pc`, `mode`): r15,
    /// ITSTATE and the control bits (the T bit).
    pub const engine_state: []const [2]u32 = &.{
        .{ @offsetOf(State, "r") + 15 * 4, 4 },
        .{ @offsetOf(State, "itstate"), 4 },
        .{ @offsetOf(State, "ctl"), 4 },
    };

    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        self.state.r[15] = @truncate(at);
        self.state.itstate = @truncate(extra);
    }

    fn thumb(self: *const Cpu) bool {
        return self.state.ctl & CTL_T != 0;
    }

    pub fn mode(self: *Cpu) u64 {
        var m: u64 = self.state.itstate;
        if (self.thumb()) m |= lift.MODE_THUMB;
        // Privilege, where there is an MMU to care: a block fetched from a
        // privileged-only page must not be reused in User mode, where the
        // fetch aborts. Keyed rather than flushed, so switching mode does
        // not throw away the blocks of the mode being left.
        if (self.cfg.model.arch.atLeast(.v7a) and self.curMode() == MODE_USR) m |= lift.MODE_UNPRIV;
        if (self.curMode() == MODE_HYP) m |= lift.MODE_HYP;
        if (self.fpReady()) m |= lift.MODE_FP_READY;
        if (self.state.ctl & CTL_E != 0) m |= lift.MODE_BE;
        return m;
    }

    /// May an FP instruction run now: FPEXC.EN set, and CPACR granting
    /// coprocessors 10 and 11 at this privilege level (01: PL1 only, 11:
    /// PL0 too)? Otherwise it is UNDEFINED -- which is how Linux switches
    /// FP contexts lazily.
    fn fpReady(self: *const Cpu) bool {
        return self.fpAccess() and self.state.fpexc & (1 << 30) != 0;
    }

    /// CPACR's grant of coprocessors 10 and 11 at the current level.
    fn fpAccess(self: *const Cpu) bool {
        if (self.cfg.model.fpu == null) return false;
        const cp10 = (self.cp15.cpacr >> 20) & 3;
        const cp11 = (self.cp15.cpacr >> 22) & 3;
        // Hyp mode: CPACR is EL1's, and HCPTR is not modelled (PLAN.md M33
        // FT-2 stage 3).
        if (self.curMode() == MODE_HYP) return true;
        const need: u32 = if (self.curMode() == MODE_USR) 3 else 1;
        return cp10 & need == need and cp11 & need == need and cp10 != 2 and cp11 != 2;
    }

    fn thumbProfile(self: *const Cpu) decode.Profile {
        return switch (self.cfg.model.arch) {
            .v4t => .a_v4t,
            .v5te => .a_v5te,
            .v7a => .a_v7a,
            .v8a => .a_v8a,
        };
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        return lift.translate(space, .{ .profile = self.thumbProfile(), .layout = layout, .a_arch = self.cfg.model.arch, .idiv = self.cfg.model.idiv, .fpu = self.cfg.model.fpu, .smp = self.space.schedule.takesTurns(), .el2 = self.cfg.model.el2 }, @truncate(at), m, max_insns, b);
    }

    /// Unaligned word and halfword accesses fault with SCTLR.A -- and, on
    /// ARMv7-A, whenever the MMU is off: every data access is then to
    /// Strongly-ordered memory, where an unaligned one faults whatever A
    /// says (DDI 0406C A3.5.1, B3.2.1). QEMU does the same.
    fn syncUnalign(self: *Cpu) void {
        // PMSA: the default map is Normal memory, so only SCTLR.A
        // (QEMU's aprofile_require_alignment).
        const mmu_off = self.cfg.model.arch.atLeast(.v7a) and self.sctlr & 1 == 0 and self.cfg.model.pmsa == 0;
        // In Hyp mode, HSCTLR.A (the regime's SCTLR).
        const a = if (self.cfg.model.el2 and self.curMode() == MODE_HYP) self.cp15.hyp.hsctlr else self.sctlr;
        self.unalign_trap = a & 2 != 0 or mmu_off;
    }

    /// The generic timer's next rising output, the only thing the core
    /// wakes itself for.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        if (self.gic == null) return null;
        const t = self.timersDue(now);
        const w = self.wfe_due orelse return t;
        return if (t) |x| @min(x, w) else w;
    }

    /// QEMU fires the timers due at `now` at the top of rr's loop and as a
    /// core with no budget is prepared (several cores; PLAN.md M29 EX-1):
    /// the timer PPIs follow the counter at `now`, and what was due is gone.
    pub fn fireTimers(self: *Cpu, now: u64) void {
        if (self.gic == null or self.sleeping == .off) return;
        // arm_wfxt_timer_cb: a core in WFE gets the event.
        if (self.wfe_due) |d| if (d <= now) {
            self.wfe_due = null;
            if (self.sleeping == .wfe) self.event_reg = true;
        };
        const due = self.timersDue(self.last_retired) orelse return;
        if (due > now) return;
        self.last_retired = now;
        self.updateTimer(now);
    }

    /// When timer `ch` (0 the physical, 1 the virtual) is armed for on
    /// QEMU's timer list, on the machine clock, as gt_recalc_timer arms
    /// it: enabled and its condition not met yet -- IMASK or not -- or
    /// null (timer_del; met, it is armed for the counter's wrap, which no
    /// deadline here reaches).
    fn channelArmed(self: *const Cpu, ch: usize, now: u64) ?u64 {
        const t = &self.cp15.timer;
        const c = if (ch == 0) t.phys else t.virt;
        if (c.ctl & timer_mod.CTL_ENABLE == 0) return null;
        const count = if (ch == 1) t.virtCount(now) else now;
        if (count >= c.cval) return null;
        return if (ch == 1) c.cval +% t.voff else c.cval;
    }

    /// The soonest clock at which the core has something to do by itself
    /// (the generic timer firing), so a superblock trace is not run past
    /// the boundary where it would have been taken.
    pub fn nextDue(self: *const Cpu) u64 {
        if (self.gic == null) return std.math.maxInt(u64);
        var t = self.timersDue(self.last_retired) orelse std.math.maxInt(u64);
        // Several cores: the deadlines QEMU's timer list holds, which the
        // round's budget runs to -- each timer enabled and not met, IMASK
        // or not (gt_recalc_timer; PLAN.md M30 EX-4).
        if (self.peers != null) for (0..2) |ch| {
            if (self.channelArmed(ch, self.last_retired)) |d| t = @min(t, d);
        };
        return @min(t, self.wfe_due orelse std.math.maxInt(u64));
    }

    /// A block that leaves through a lookup of its successor (a computed
    /// branch, or a direct one to another page) has QEMU's
    /// helper_lookup_tb_ptr translate the next pc with a fault: a Prefetch
    /// Abort there is taken at that block's end, before the interrupts and
    /// before a turn ends (PLAN.md M31 EX-6).
    pub const lookup_probes_fetch = {};

    /// The counter as a timer register access sees it: with exact time,
    /// with the instruction itself counted, as QEMU's icount has it; else
    /// the block's start.
    fn timerNow(self: *Cpu) u64 {
        if (!self.cfg.exact_time) return self.last_retired;
        self.syncClock();
        return self.last_retired + 1;
    }

    /// Several cores: timer `ch` was written -- the scheduler hears of it
    /// armed (QEMU's gt_recalc_timer: timer_mod of that timer) when it
    /// comes before this core's other one; it counts every other deadline
    /// itself (PLAN.md M29 EX-1, M30 EX-4).
    fn timerArmed(self: *Cpu, ch: usize) void {
        if (self.peers == null) return;
        const at = self.channelArmed(ch, self.last_retired) orelse return;
        if (self.channelArmed(1 - ch, self.last_retired)) |o| if (o <= at) return;
        self.space.deadlineArmed(at, self.cfg.index);
    }

    /// Drive the timer PPIs from the counter at `now`: on a core with Hyp
    /// mode the Hyp timer's too (PPI 26).
    fn updateTimer(self: *Cpu, now: u64) void {
        const g = self.gic orelse return;
        const t = &self.cp15.timer;
        g.setInput(gic_mod.PPI_PHYS_TIMER, t.phys.output(now));
        g.setInput(gic_mod.PPI_VIRT_TIMER, t.virt.output(t.virtCount(now)));
        if (self.cfg.model.el2) g.setInput(gic_mod.PPI_HYP_TIMER, self.cp15.hyp.cnthp.output(now));
    }

    /// The soonest clock at which a timer output rises: the physical and
    /// virtual timers', and on a core with Hyp mode the Hyp timer's.
    fn timersDue(self: *const Cpu, now: u64) ?u64 {
        var d = self.cp15.timer.nextDue(now);
        if (self.cfg.model.el2) if (self.cp15.hyp.cnthp.due(now)) |h| {
            d = if (d) |x| @min(x, h) else h;
        };
        return d;
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return if (self.sleeping == .wfi or self.sleeping == .wfe) .{ .wfi = self.sleep_pc } else .{ .halt = self.sleep_pc };
    }

    // -- CPSR and the banks ------------------------------------------------

    /// The mode CPSR says the core is in. Not `mode()`, which is the
    /// block-cache key (the IT state and the instruction set) and is never
    /// a mode number -- a privilege check written against it is dead code,
    /// which is exactly how User mode came to be treated as privileged by
    /// the MMU and by CP15.
    fn curMode(self: *const Cpu) u5 {
        return @truncate(self.state.ctl);
    }

    pub fn cpsr(self: *const Cpu) u32 {
        return cpsrOf(&self.state);
    }

    /// Switch to `new` mode, swapping the banked registers.
    fn setMode(self: *Cpu, new: u5) void {
        const s = &self.state;
        const old = self.curMode();
        const ob = bankOf(old);
        const nb = bankOf(new);
        if (ob != nb) {
            self.bank.sp[ob] = s.r[13];
            self.bank.lr[lrBankOf(old)] = s.r[14];
            self.bank.spsr[ob] = s.spsr;
            if (old == MODE_FIQ) {
                @memcpy(&self.bank.r8_fiq, s.r[8..13]);
                @memcpy(s.r[8..13], &self.bank.r8_usr);
            } else if (new == MODE_FIQ) {
                @memcpy(&self.bank.r8_usr, s.r[8..13]);
                @memcpy(s.r[8..13], &self.bank.r8_fiq);
            }
            s.r[13] = self.bank.sp[nb];
            s.r[14] = self.bank.lr[lrBankOf(new)];
            s.spsr = if (nb == 0) 0 else self.bank.spsr[nb];
        }
        s.ctl = (s.ctl & ~@as(u32, 0x1f)) | new;
        // Privilege decides what the fast path may cache under the MMU:
        // User mode and the rest have a set of entries each (QEMU's
        // mmu_idx), and Hyp mode one of its own (EL2's MPU), so crossing
        // between them switches sets.
        if (tlbSet(old) != tlbSet(new)) self.space.tlb.select(tlbSet(new));
        // Hyp mode's alignment check is HSCTLR's.
        if (self.cfg.model.el2 and (old == MODE_HYP) != (new == MODE_HYP)) self.syncUnalign();
    }

    /// The exception level of the current mode (a core with Hyp mode).
    fn curEl(self: *const Cpu) u2 {
        return switch (self.curMode()) {
            MODE_USR => 0,
            MODE_HYP => 2,
            else => 1,
        };
    }

    /// May a CPSR write change the mode to `m`? A mode that exists, and on
    /// a core with Hyp mode, not into or out of Hyp by MSR or CPS (QEMU's
    /// bad_mode_switch; it also sets PSTATE.IL, which ladybug does not
    /// model) nor into Hyp by an exception return from below EL2.
    fn modeSwitchOk(self: *const Cpu, m: u5, by_instr: bool) bool {
        if (!self.cfg.model.el2) return validMode(m);
        const cur = self.curMode();
        if (by_instr and (cur == MODE_HYP or m == MODE_HYP)) return false;
        if (m == MODE_HYP) return cur == MODE_HYP;
        return validMode(m);
    }

    /// Write the CPSR (an exception return, or MSR with `mask` per byte:
    /// bit 0 control, 1 extension, 2 status, 3 flags).
    fn writeCpsr(self: *Cpu, v: u32, mask: u4, allow_t: bool) void {
        const s = &self.state;
        const privileged = self.curMode() != MODE_USR;
        if (mask & 8 != 0) {
            s.nf = (v >> 31) & 1;
            s.zf = (v >> 30) & 1;
            s.cf = (v >> 29) & 1;
            s.vf = (v >> 28) & 1;
            if (self.cfg.model.arch != .v4t) s.qf = (v >> 27) & 1;
            if (allow_t) s.itstate = (s.itstate & 0xfc) | ((v >> 25) & 3);
        }
        // E may be written at any privilege (DDI 0406C B1.3.3), as SETEND
        // can; the rest of that byte only at PL1.
        if (mask & 2 != 0 and self.cfg.model.arch.atLeast(.v7a)) s.ctl = (s.ctl & ~CTL_E) | (v & CTL_E);
        if (!privileged) return;
        if (mask & 4 != 0 and self.cfg.model.arch.atLeast(.v7a)) s.ge = (v >> 16) & 0xf;
        if (mask & 2 != 0) {
            if (allow_t) s.itstate = (s.itstate & 3) | (((v >> 10) & 0x3f) << 2);
            if (self.cfg.model.arch.atLeast(.v7a)) s.ctl = (s.ctl & ~@as(u32, 0x300)) | (v & 0x300);
        }
        if (mask & 1 != 0) {
            const t_bit = if (allow_t) v & CTL_T else s.ctl & CTL_T;
            s.ctl = (s.ctl & ~@as(u32, 0xe0)) | (v & 0xc0) | t_bit;
            const m: u5 = @truncate(v);
            if (self.modeSwitchOk(m, !allow_t)) self.setMode(m);
        }
    }

    // -- exceptions --------------------------------------------------------

    pub const Exception = enum(u3) { reset, undef, svc, pabt, dabt, irq = 6, fiq = 7 };

    /// Take exception `e` with LR `lr`.
    fn takeException(self: *Cpu, e: Exception, lr: u32) void {
        const s = &self.state;
        const old = self.cpsr();
        const new: u5 = switch (e) {
            .reset, .svc => MODE_SVC,
            .undef => MODE_UND,
            .pabt, .dabt => MODE_ABT,
            .irq => MODE_IRQ,
            .fiq => MODE_FIQ,
        };
        self.setMode(new);
        s.spsr = old;
        s.r[14] = lr;
        s.ctl &= ~CTL_T;
        // SCTLR.TE: exceptions are taken in Thumb state. On the PMSA cores
        // only (the A profile's exceptions are ARM: PLAN.md M33 FT-2's notes).
        if (self.cfg.model.pmsa != 0 and self.sctlr & (1 << 30) != 0) s.ctl |= CTL_T;
        s.ctl |= CTL_I;
        if (e == .fiq or e == .reset) s.ctl |= CTL_F;
        // Exceptions are taken in the endianness SCTLR.EE names.
        if (self.cfg.model.arch.atLeast(.v7a)) s.ctl = (s.ctl & ~CTL_E) | (if (self.sctlr & (1 << 25) != 0) CTL_E else 0);
        if (self.cfg.model.arch.atLeast(.v7a) and (e == .pabt or e == .dabt or e == .irq or e == .fiq)) s.ctl |= CTL_A;
        s.itstate = 0;
        self.monitor.clear();
        // SCTLR.V picks the high vectors; otherwise ARMv7-A takes the base
        // from VBAR, where earlier architectures always used 0.
        const base: u32 = if (self.sctlr & (1 << 13) != 0)
            0xffff_0000
        else if (self.cfg.model.arch.atLeast(.v7a))
            self.cp15.vbar & ~@as(u32, 0x1f)
        else
            0;
        s.r[15] = base + @as(u32, @intFromEnum(e)) * 4;
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = @intFromEnum(e), .from = lr, .to = s.r[15] });
    }

    /// An exception taken to Hyp mode, by its vector offset (QEMU's
    /// arm_cpu_do_interrupt_aarch32_hyp).
    pub const HypVector = enum(u5) { undef = 0x04, svc = 0x08, pabt = 0x0c, dabt = 0x10, trap = 0x14, irq = 0x18, fiq = 0x1c };

    /// Syndrome classes (HSR.EC) and IL.
    const EC_UNCATEGORIZED: u32 = 0x00;
    const EC_WFX: u32 = 0x01;
    const EC_CP15_32: u32 = 0x03;
    const EC_CP15_64: u32 = 0x04;
    const EC_SVC: u32 = 0x11;
    const EC_HVC: u32 = 0x12;
    const EC_IABORT: u32 = 0x20;
    const EC_PC_ALIGNMENT: u32 = 0x22;
    const EC_DABORT: u32 = 0x24;
    const HSR_IL: u32 = 1 << 25;

    /// Take an exception to Hyp mode (arm_cpu_do_interrupt_aarch32_hyp and
    /// take_aarch32_exception): the vector at HVBAR -- 0x14 for any
    /// synchronous one from below EL2 -- with ELR_hyp `ret` (the preferred
    /// return address: no offset), the old CPSR in SPSR_hyp, HSR `hsr` for
    /// all but IRQ and FIQ, A, I and F masked, T from HSCTLR.TE and E from
    /// HSCTLR.EE.
    fn takeHyp(self: *Cpu, v: HypVector, hsr: u32, ret: u32) void {
        const s = &self.state;
        const h = &self.cp15.hyp;
        const old = self.cpsr();
        var off: u32 = @intFromEnum(v);
        if (v != .irq and v != .fiq) h.hsr = hsr;
        if (self.curMode() != MODE_HYP and off < 0x14) off = 0x14;
        self.setMode(MODE_HYP);
        s.spsr = old;
        h.elr = ret;
        s.ctl &= ~(CTL_T | CTL_E);
        if (h.hsctlr & (1 << 30) != 0) s.ctl |= CTL_T;
        if (h.hsctlr & (1 << 25) != 0) s.ctl |= CTL_E;
        s.ctl |= CTL_A | CTL_I | CTL_F;
        s.itstate = 0;
        self.monitor.clear();
        s.r[15] = (h.hvbar & ~@as(u32, 0x1f)) + off;
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = @intFromEnum(v), .from = ret, .to = s.r[15] });
    }

    /// Is an exception raised now taken to Hyp mode? Anything raised in
    /// Hyp mode (exception_target_el: EL2 stays at EL2).
    fn atHyp(self: *const Cpu) bool {
        return self.cfg.model.el2 and self.curMode() == MODE_HYP;
    }

    /// HCR.TGE below Hyp mode: what EL1 would take, Hyp mode's trap vector
    /// takes, with the syndrome it had (QEMU's raise_exception). QEMU does
    /// not stop SVC mode from running with TGE set, so "below" is EL1 too.
    fn tge(self: *const Cpu) bool {
        return self.cfg.model.el2 and self.cp15.hyp.hcr & HCR_TGE != 0 and self.curMode() != MODE_HYP;
    }

    /// An exception raised inside a helper at the instruction `at`: taken,
    /// or a stop.
    fn raise(self: *Cpu, e: Exception, lr: u32, at: u32, why: Stop) interp.HelperError!u64 {
        return self.raiseSyn(e, lr, at, why, (EC_UNCATEGORIZED << 26) | HSR_IL);
    }

    /// `raise`, with the syndrome Hyp mode reads if HCR.TGE sends the
    /// exception there: uncategorized for an UNDEFINED instruction (a
    /// trapped FP access too: raise_exception), its own for User mode's
    /// WFI or WFE under SCTLR.nTWI/nTWE.
    fn raiseSyn(self: *Cpu, e: Exception, lr: u32, at: u32, why: Stop, syn: u32) interp.HelperError!u64 {
        if (e == .undef and self.tge()) {
            if (why == .undefined_instruction and why.undefined_instruction.insn != 0) {
                if (self.cfg.fault_log) |w| {
                    w.print("fault: undef at pc=0x{x:0>8} (insn 0x{x:0>8})\n", .{ at, why.undefined_instruction.insn }) catch {};
                    w.flush() catch {};
                }
            } else self.logFault(e, at);
            if (self.cfg.stop_on_fault) return self.stopWith(why);
            self.takeHyp(.trap, syn, at);
            self.redirect = true;
            self.exc_timed = true;
            return interp.HelperError.Stop;
        }
        if (e == .undef and self.atHyp()) {
            // UNDEFINED in Hyp mode: HVBAR + 4, the syndrome uncategorized
            // (IL set on ARMv8), ELR_hyp the instruction itself.
            if (why == .undefined_instruction and why.undefined_instruction.insn != 0) {
                if (self.cfg.fault_log) |w| {
                    w.print("fault: undef at pc=0x{x:0>8} (insn 0x{x:0>8})\n", .{ at, why.undefined_instruction.insn }) catch {};
                    w.flush() catch {};
                }
            } else self.logFault(e, at);
            if (self.cfg.stop_on_fault) return self.stopWith(why);
            self.takeHyp(.undef, (EC_UNCATEGORIZED << 26) | HSR_IL, at);
            self.redirect = true;
            self.exc_timed = true;
            return interp.HelperError.Stop;
        }
        if (why == .undefined_instruction and why.undefined_instruction.insn != 0) {
            if (self.cfg.fault_log) |w| {
                w.print("fault: undef at pc=0x{x:0>8} (insn 0x{x:0>8})\n", .{ at, why.undefined_instruction.insn }) catch {};
                w.flush() catch {};
            }
        } else self.logFault(e, at);
        if (self.cfg.stop_on_fault) return self.stopWith(why);
        self.takeException(e, lr);
        self.redirect = true;
        self.exc_timed = true;
        return interp.HelperError.Stop;
    }

    fn logFault(self: *Cpu, e: Exception, at: u32) void {
        const w = self.cfg.fault_log orelse return;
        w.print("fault: {t} at pc=0x{x:0>8}\n", .{ e, at }) catch {};
        w.flush() catch {};
    }

    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        const at: u32 = @truncate(f.pc);
        if (self.cfg.stop_on_fault) {
            return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        self.state.r[15] = at;
        if (self.cfg.model.el2 and (self.stage2(f) or self.curMode() == MODE_HYP or self.tge())) {
            self.hypAbort(f);
            return null;
        }
        if (self.cfg.model.arch.atLeast(.v7a)) {
            self.setFaultRegs(f);
        } else if (f.kind == .fetch and at & 3 != 0 and self.state.ctl & CTL_T == 0) {
            // Below ARMv7 no other abort writes its status here (a
            // finding, PLAN.md M33 FT-2): QEMU's IFSR has the PC
            // alignment fault's.
            self.cp15.ifsr = mmu_mod.Fs.alignment & 0xf;
        }
        if (f.kind == .fetch) {
            self.logFault(.pabt, at);
            self.takeException(.pabt, at +% 4);
        } else {
            self.logFault(.dabt, at);
            self.takeException(.dabt, at +% 8);
        }
        return null;
    }

    /// DFSR/DFAR (or IFSR/IFAR) for the fault being taken, in the
    /// short-descriptor format: FS[3:0] in bits 3:0, the domain in 7:4,
    /// FS[4] in bit 10 and, for a data abort, WnR in bit 11. A failure
    /// that was not a translation fault -- nothing mapped at the physical
    /// address, a device refusing the access -- is a synchronous external
    /// abort, which is what it is.
    fn setFaultRegs(self: *Cpu, f: emu.engine.MemFault) void {
        // With TTBCR.EAE every abort reports in the long format (bit 9),
        // as a PMSAv8 core's always does (regime_using_lpae_format).
        var v: u32 = if (self.lpae() or self.cfg.model.pmsa8) @as(u32, switch (f.err) {
            error.Translation => self.mmu_fault.fs,
            error.Unaligned => mmu_mod.LongFs.alignment,
            else => mmu_mod.LongFs.external,
        }) | (1 << 9) else blk: {
            const fs: u32 = switch (f.err) {
                error.Translation => self.mmu_fault.fs,
                error.Unaligned => mmu_mod.Fs.alignment,
                else => mmu_mod.Fs.external,
            };
            const domain: u32 = if (f.err == error.Translation) self.mmu_fault.domain else 0;
            break :blk (fs & 0xf) | (domain << 4) | ((fs >> 4) << 10);
        };
        if (f.kind == .fetch) {
            self.cp15.ifsr = v;
            self.cp15.ifar = @truncate(f.va);
            return;
        }
        if (f.kind == .write) v |= 1 << 11; // WnR
        self.cp15.dfsr = v;
        self.cp15.dfar = @truncate(f.va);
    }

    /// Was the fault `f` a refusal by EL2's MPU as stage 2? A property of
    /// the fault itself: only a translation fault has a stage, and its
    /// lookup has just said which (`pmsa8Translate`).
    fn stage2(self: *const Cpu, f: emu.engine.MemFault) bool {
        return f.err == error.Translation and self.mmu_fault.stage2;
    }

    /// An abort taken to Hyp mode (arm_deliver_fault with target EL2):
    /// EC 0x21/0x25 ("same EL") when raised in Hyp mode, 0x20/0x24 from
    /// below -- the current level, as QEMU's, so Hyp mode's LDRT refused
    /// by stage 2 is 0x25. A stage-2 refusal sets HPFAR (the address's
    /// page << 4: the IPA is the address, stage 1 being an MPU). The
    /// status is the long format's; a stage-2 data abort of a single load
    /// or store without writeback carries its instruction syndrome
    /// (`dataIss`).
    fn hypAbort(self: *Cpu, f: emu.engine.MemFault) void {
        const h = &self.cp15.hyp;
        const at: u32 = @truncate(f.pc);
        const va: u32 = @truncate(f.va);
        const s2 = self.stage2(f);
        // Stage 1's own fault from SVC mode under HCR.TGE: its syndrome was
        // made for EL1 (arm_deliver_fault's same_el) before raise_exception
        // sent it here, so it says "same EL"; DFSR and DFAR stay.
        const same: u32 = @intFromBool(self.curMode() == MODE_HYP or (!s2 and self.curMode() != MODE_USR));
        const fsc: u32 = switch (f.err) {
            error.Translation => self.mmu_fault.fs,
            error.Unaligned => mmu_mod.LongFs.alignment,
            else => mmu_mod.LongFs.external,
        };
        if (s2) h.hpfar = (va >> 12) << 4;
        if (f.kind == .fetch) {
            self.logFault(.pabt, at);
            h.hifar = va;
            self.takeHyp(.pabt, ((EC_IABORT + same) << 26) | HSR_IL | fsc, at);
            return;
        }
        self.logFault(.dabt, at);
        h.hdfar = va;
        const wnr: u32 = if (f.kind == .write) 1 << 6 else 0;
        const iss: u32 = if (s2) self.dataIss(at) orelse HSR_IL else HSR_IL;
        self.takeHyp(.dabt, ((EC_DABORT + same) << 26) | iss | wnr | fsc, at);
    }

    /// The instruction syndrome QEMU records for a single load or store
    /// (disas_set_da_iss through make_issinfo): ISV, SAS, SSE, SRT and IL,
    /// for the immediate and register forms without writeback whose
    /// register is not PC. Null for every other instruction (no ISS).
    fn dataIss(self: *Cpu, at: u32) ?u32 {
        // The image is identity-mapped (an MPU): read it where it is.
        var b: [4]u8 = undefined;
        self.space.readBytes(at, &b) catch return null;
        const w = std.mem.readInt(u32, &b, .little);
        const i: decode.Insn = if (self.thumb())
            decode.decodeWith(self.thumbProfile(), self.cfg.model.fpu, @truncate(w), @truncate(w >> 16), false)
        else
            decode_a32.decodeA32(self.cfg.model.arch, w);
        const sas: u32, const sse: u32 = switch (i.op) {
            .ldr, .str => .{ 2, 0 },
            .ldrb, .strb => .{ 0, 0 },
            .ldrh, .strh => .{ 1, 0 },
            .ldrsb => .{ 0, 1 },
            .ldrsh => .{ 1, 1 },
            else => return null,
        };
        if (!i.mem.index or i.mem.wback or i.mem.unpriv or i.ra == 15) return null;
        const il: u32 = if (i.len == 2) 0 else HSR_IL;
        return il | (1 << 24) | (sas << 22) | (sse << 21) | (@as(u32, i.ra) << 16);
    }

    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        if (self.wfe_due) |d| if (d <= now) {
            self.wfe_due = null;
            if (self.sleeping == .wfe) self.event_reg = true;
        };
        self.updateTimer(now);
        const s = &self.state;
        const irq = if (self.vic) |v| v.irqOut() else if (self.gic) |g| g.irqOut() else false;
        const fiq = if (self.vic) |v| v.fiqOut() else if (self.gic) |g| g.fiqOut() else false;
        if (self.cfg.model.el2) {
            self.hypInterrupts(irq, fiq, settle);
        } else if (fiq and s.ctl & CTL_F == 0) {
            settle.run(); // the entry reads the CPSR and banks registers
            self.takeException(.fiq, s.r[15] +% 4);
        } else if (irq and s.ctl & CTL_I == 0) {
            settle.run();
            self.takeException(.irq, s.r[15] +% 4);
        } else if ((self.sleeping == .wfi or self.sleeping == .idle or self.sleeping == .wfe) and (irq or fiq)) {
            self.sleeping = .awake; // masked, but WFI still wakes
        }
        if (self.sleeping == .wfe and self.event_reg) self.sleeping = .awake;
        // After the interrupts, as QEMU's (they are taken between blocks,
        // the fault by the block itself).
        if (s.r[15] & 3 != 0 and s.ctl & CTL_T == 0 and self.sleeping == .awake) return self.pcAlignment();
        return null;
    }

    /// HCR as QEMU's arm_hcr_el2_eff gives the interrupt routing and the
    /// GIC's views: TGE sets IMO, FMO and AMO. (The bits TGE clears --
    /// VI, VF, the traps -- are not used through it.)
    fn hcrEff(self: *const Cpu) u32 {
        const h = self.cp15.hyp.hcr;
        if (h & HCR_TGE == 0) return h;
        // SWIO, PTW, VF, VI, VA, FB, TID1, TID3, TSC, TACR, TSW, TTLB, TVM,
        // HCD and TRVM read as clear.
        const gone: u32 = (1 << 1) | (1 << 2) | HCR_VF | HCR_VI | (1 << 8) | (1 << 9) | (1 << 17) | (1 << 18) | (1 << 19) | (1 << 21) | (1 << 22) | (1 << 25) | (1 << 26) | HCR_HCD | (1 << 30);
        return (h | HCR_IMO | HCR_FMO | HCR_AMO) & ~gone;
    }

    /// IRQ and FIQ on a core with Hyp mode (QEMU's arm_excp_unmasked for
    /// AArch32 with EL2 and no EL3): HCR.IMO/FMO route them to Hyp mode,
    /// where from EL1 or EL0 CPSR's mask does not apply and in Hyp mode it
    /// does; without, they go to EL1 and are never taken in Hyp mode. WFI
    /// wakes for either, masked or not.
    fn hypInterrupts(self: *Cpu, irq: bool, fiq: bool, settle: emu.engine.Settle) void {
        const s = &self.state;
        const el = self.curEl();
        const hcr = self.hcrEff();
        const Line = struct { pending: bool, route: u32, mask: u32, hyp: HypVector, el1: Exception };
        const lines = [_]Line{
            .{ .pending = fiq, .route = HCR_FMO, .mask = CTL_F, .hyp = .fiq, .el1 = .fiq },
            .{ .pending = irq, .route = HCR_IMO, .mask = CTL_I, .hyp = .irq, .el1 = .irq },
        };
        for (lines) |l| {
            if (!l.pending) continue;
            // QEMU's target_el_table (32-bit, no EL3, Non-secure): from
            // Hyp mode an interrupt is Hyp mode's whatever HCR says, masked
            // by CPSR; from below, HCR.IMO/FMO route it there unmasked.
            const target: u2 = if (hcr & l.route != 0 or el == 2) 2 else 1;
            if (target < el) continue;
            if (target == el or target == 1) {
                if (s.ctl & l.mask != 0) continue;
            }
            settle.run();
            if (target == 2) self.takeHyp(l.hyp, 0, s.r[15]) else self.takeException(l.el1, s.r[15] +% 4);
            return;
        }
        // The virtual interrupts, after the physical ones (QEMU's
        // arm_cpu_exec_interrupt: FIQ, IRQ, VIRQ, VFIQ): EL1's and EL0's
        // alone, under HCR.IMO/FMO and not TGE, masked by CPSR, taken as
        // an IRQ or FIQ at EL1 (PLAN.md M33 FT-2, virtual interrupts).
        const virq = self.virqLine();
        const vfiq = self.vfiqLine();
        if (el < 2 and self.cp15.hyp.hcr & HCR_TGE == 0) {
            if (virq and hcr & HCR_IMO != 0 and s.ctl & CTL_I == 0) {
                settle.run();
                return self.takeException(.irq, s.r[15] +% 4);
            }
            if (vfiq and hcr & HCR_FMO != 0 and s.ctl & CTL_F == 0) {
                settle.run();
                return self.takeException(.fiq, s.r[15] +% 4);
            }
        }
        // The virtual abort, last (EXCP_VSERR): HCR.VA under AMO and not
        // TGE, masked by CPSR.A, is EL1's data abort -- an asynchronous
        // external abort in DFSR, LR the next instruction + 8 -- and being
        // taken clears HCR.VA (PLAN.md M33 FT-2's proofreading).
        const va = self.vaLine();
        if (va and el < 2 and hcr & HCR_AMO != 0 and self.cp15.hyp.hcr & HCR_TGE == 0 and s.ctl & CTL_A == 0) {
            settle.run();
            self.cp15.hyp.hcr &= ~HCR_VA;
            self.cp15.dfsr = (1 << 9) | 0x11;
            self.logFault(.dabt, s.r[15]);
            return self.takeException(.dabt, s.r[15] +% 8);
        }
        // arm_cpu_has_work: any of the five lines wakes WFI, in any mode.
        if ((self.sleeping == .wfi or self.sleeping == .idle or self.sleeping == .wfe) and (irq or fiq or virq or vfiq or va)) {
            self.sleeping = .awake;
        }
    }

    /// The core's virtual SError input (arm_cpu_update_vserr): HCR.VA as
    /// written, whatever TGE.
    fn vaLine(self: *const Cpu) bool {
        return self.cfg.model.el2 and self.cp15.hyp.hcr & HCR_VA != 0;
    }

    /// The core's virtual IRQ and FIQ inputs (QEMU's arm_cpu_update_virq
    /// and _vfiq): the GIC's virtual CPU interface's output, or HCR.VI /
    /// HCR.VF -- which TGE takes away (arm_hcr_el2_eff).
    fn virqLine(self: *const Cpu) bool {
        if (!self.cfg.model.el2) return false;
        const h = self.cp15.hyp.hcr;
        if (h & HCR_VI != 0 and h & HCR_TGE == 0) return true;
        return if (self.gic) |g| g.virqOut() else false;
    }
    fn vfiqLine(self: *const Cpu) bool {
        if (!self.cfg.model.el2) return false;
        const h = self.cp15.hyp.hcr;
        if (h & HCR_VF != 0 and h & HCR_TGE == 0) return true;
        return if (self.gic) |g| g.vfiqOut() else false;
    }

    /// Would `beforeBlock` at `now` do anything but note the time? Not if
    /// the VIC or GIC asked to be looked at (`exit_request`), translation
    /// or the blocks are to change, or the timer outputs are no longer
    /// what the GIC was last given; an interrupt cannot have become
    /// deliverable otherwise, since MSR, CPS and every exception return end
    /// their block with `exit_tb` or a computed exit, never a direct one.
    pub fn quietBoundary(self: *Cpu, now: u64) bool {
        if (self.exit_request or self.tb_flush or self.remap != 0 or self.sleeping != .awake) return false;
        if (self.gic) |g| {
            const t = &self.cp15.timer;
            if (g.inputLevel(gic_mod.PPI_PHYS_TIMER) != t.phys.output(now)) return false;
            if (g.inputLevel(gic_mod.PPI_VIRT_TIMER) != t.virt.output(t.virtCount(now))) return false;
            if (self.cfg.model.el2 and g.inputLevel(gic_mod.PPI_HYP_TIMER) != self.cp15.hyp.cnthp.output(now)) return false;
        }
        self.last_retired = now;
        return true;
    }

    /// The clock from which `quietBoundary` could first answer otherwise
    /// with nothing changed but time -- a timer output's rise, which the GIC
    /// has not seen yet -- or `nextDue` could bind a block boundary: what
    /// of it is still to come (a deadline passed binds none).
    pub fn quietUntil(self: *const Cpu, now: u64) u64 {
        if (self.gic == null) return std.math.maxInt(u64);
        var t = self.timersDue(now) orelse std.math.maxInt(u64);
        if (self.peers != null) for (0..2) |ch| {
            if (self.channelArmed(ch, now)) |d| t = @min(t, d);
        };
        if (self.wfe_due) |d| if (d > now) {
            t = @min(t, d);
        };
        return t;
    }

    /// The mode at a direct exit is its block's: every instruction that
    /// changes it is a helper call or ends its block otherwise, or changes
    /// it the same way on every path (the IT state's advance), so a direct exit
    /// may be patched to its target once (PLAN.md M31 SP-5).
    pub const direct_exit_mode_fixed = {};

    fn vicLines(ctx: ?*anyopaque) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        self.exit_request = true;
    }

    /// A text trace line from a state alone: what `writeTrace` writes, and
    /// what `ladybug trace render` uses on a binary trace.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        _ = flags;
        var st: State = .{};
        // A short state (a hostile trace) renders with the rest zero.
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        const r = st.r;
        try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
        for (0..13) |i| try w.print(" r{d}={x:0>8}", .{ i, r[i] });
        try w.print(" sp={x:0>8} lr={x:0>8} cpsr={x:0>8}\n", .{ r[13], r[14], cpsrOf(&st) });
    }

    fn cpsrOf(s: *const State) u32 {
        const it = s.itstate & 0xff;
        return (s.nf << 31) | (s.zf << 30) | (s.cf << 29) | (s.vf << 28) | (s.qf << 27) |
            ((it & 3) << 25) | ((s.ge & 0xf) << 16) | ((it >> 2) << 10) | (s.ctl & 0x3ff);
    }

    pub fn regSink(self: *Cpu) emu.inject.RegSink {
        return .{ .ctx = self, .set = regSet };
    }

    fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (reg < 16) self.state.r[reg] = @truncate(value);
    }

    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        if (self.vic) |v| v.setLine(irq, level);
        if (self.gic) |g| g.setLine(irq, level);
    }

    // -- helpers -------------------------------------------------------------

    /// BXWritePC: bit 0 picks the instruction set and is all that is
    /// cleared (QEMU's gen_bx): bit 1 set in ARM state is a PC alignment
    /// fault where the next instruction would be (`pcAlignment`).
    fn bxWritePc(self: *Cpu, target: u32) void {
        self.state.r[15] = target & ~@as(u32, 1);
        if (target & 1 != 0) {
            self.state.ctl |= CTL_T;
        } else {
            self.state.ctl &= ~CTL_T;
            if (target & 2 != 0) self.exit_request = true;
        }
    }

    /// The instruction about to run is at a PC that is not a multiple of
    /// four, in ARM state (QEMU's arm_tr_translate_insn and
    /// helper_exception_pc_alignment, on every core): a prefetch abort
    /// before any fetch -- at EL1 with IFSR an alignment fault and IFAR
    /// the PC; in Hyp mode, or below it under HCR.TGE, Hyp mode's with
    /// EC 0x22 and HIFAR the PC.
    fn pcAlignment(self: *Cpu) ?Stop {
        const at = self.state.r[15];
        if (self.cfg.stop_on_fault) return .{ .unmapped_fetch = at };
        // QEMU's block for it holds one instruction and the helper raises
        // without rewinding: icount has it, though no instruction ran and
        // the trace has no line (`takeExtraTicks`).
        if (self.cfg.exact_time) {
            self.extra_ticks += 1;
            self.last_retired +%= 1;
        }
        if (self.atHyp() or self.tge()) {
            self.logFault(.pabt, at);
            self.cp15.hyp.hifar = at;
            self.takeHyp(.pabt, (EC_PC_ALIGNMENT << 26) | HSR_IL, at);
            return null;
        }
        return self.onMemFault(.{ .kind = .fetch, .va = at, .pa = null, .pc = at, .err = error.Unaligned });
    }

    /// Time QEMU counts for an instruction that did not run (the PC
    /// alignment fault's): the engine adds it to the clock at the boundary
    /// that took the fault.
    pub fn takeExtraTicks(self: *Cpu) u64 {
        const k = self.extra_ticks;
        self.extra_ticks = 0;
        return k;
    }

    fn hBxWritePc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        from(ctx).bxWritePc(@truncate(args[0]));
        return 0;
    }

    fn hExcReturn(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const target: u32 = @truncate(args[0]);
        if (self.curMode() == MODE_USR) {
            const at: u32 = @truncate(args[1]);
            // No SPSR in User mode: UNPREDICTABLE. QEMU UNDEFs the
            // data-processing forms (its ALUExceptionReturn note); LDM ^
            // with PC stays a plain branch here (PLAN.md M33 FT-2's notes).
            if (args.len > 2 and args[2] != 0) {
                self.state.r[15] = at;
                return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
            }
            self.state.r[15] = target & ~@as(u32, if (self.thumb()) 1 else 3);
            return 0;
        }
        // Hyp mode (alu 2: ERET, or T32's SUBS PC, LR, #0): to ELR_hyp.
        // The other data-processing forms are UNDEFINED there (QEMU's
        // ALUExceptionReturn note).
        var to = target;
        if (self.atHyp() and args.len > 2) {
            if (args[2] == 1) {
                const at: u32 = @truncate(args[1]);
                self.state.r[15] = at;
                return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
            }
            if (args[2] == 2) to = self.cp15.hyp.elr;
        }
        // System mode too, as QEMU: CPSR from the SPSR it reads there (0
        // here: no mode in it, so the mode stays).
        const old_mode = self.curMode();
        self.writeCpsr(self.state.spsr, 0xf, true);
        self.state.r[15] = to & ~@as(u32, if (self.thumb()) 1 else 3);
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_return, .number = old_mode, .from = target, .to = self.state.r[15] });
        return 0;
    }

    fn hUndefined(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const raw: u32 = @truncate(args[1]);
        return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = raw } });
    }

    /// Where mode `m`'s SP lives now: r13 if it is the current bank's,
    /// else its bank slot.
    fn bankedSp(self: *Cpu, m: u5) *u32 {
        return if (bankOf(m) == bankOf(self.curMode())) &self.state.r[13] else &self.bank.sp[bankOf(m)];
    }

    fn hBankedSp(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const m: u5 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        // SRS is UNDEFINED in User mode; in System mode, or to a mode that
        // does not exist, UNPREDICTABLE -- undefined here too.
        if (bankOf(self.curMode()) == 0 or !validMode(m) or m == MODE_USR or m == MODE_SYS) {
            self.state.r[15] = at;
            return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        }
        return self.bankedSp(m).*;
    }

    fn hBankedSpSet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.bankedSp(@truncate(args[0])).* = @truncate(args[1]);
        return 0;
    }

    /// RFE: as an exception return, with the CPSR from memory. In User
    /// mode (UNPREDICTABLE) only the flags change, as MSR's would.
    fn hRfe(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const target: u32 = @truncate(args[1]);
        const old_mode = self.curMode();
        self.writeCpsr(@truncate(args[0]), 0xf, true);
        self.state.r[15] = target & ~@as(u32, if (self.thumb()) 1 else 3);
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_return, .number = old_mode, .from = target, .to = self.state.r[15] });
        return 0;
    }

    fn hSetend(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.state.ctl = (self.state.ctl & ~CTL_E) | (if (args[0] != 0) CTL_E else 0);
        return 0;
    }

    /// HVC: PSCI, as QEMU implements it for a guest without EL2/EL3
    /// (target/arm/psci.c) -- one CPU, so CPU_ON finds it already on. With
    /// no PSCI on the machine HVC is UNDEFINED, as on a core with no Hyp
    /// mode; with it, every HVC is a PSCI call and a function it does not
    /// know answers NOT_SUPPORTED. r15 already holds the next instruction.
    fn hHvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const r = &self.state.r;
        const NOT_SUPPORTED: u32 = @bitCast(@as(i32, -1));
        const INVALID: u32 = @bitCast(@as(i32, -2));
        const DENIED: u32 = @bitCast(@as(i32, -3));
        const ALREADY_ON: u32 = @bitCast(@as(i32, -4));
        const known = [_]u32{ 0x8400_0000, 0x8400_0001, 0x8400_0002, 0x8400_0003, 0x8400_0004, 0x8400_0005, 0x8400_0006, 0x8400_0008, 0x8400_0009, 0x8400_000a, 0xc400_0001, 0xc400_0003, 0xc400_0004, 0xc400_0005 };
        if (self.cfg.model.el2 and !self.cfg.psci) {
            // Hyp mode's HVC (trans_HVC, pre_hvc): UNDEFINED in User mode
            // and with HCR.HCD; else the hypervisor call, after the
            // instruction -- HVBAR + 8 from Hyp mode, the Hyp trap from
            // below -- with ELR_hyp the next instruction.
            if (self.curMode() == MODE_USR or self.hcrEff() & HCR_HCD != 0) {
                self.state.r[15] = at;
                return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
            }
            const imm: u32 = @truncate(args[1]);
            self.takeHyp(.svc, (EC_HVC << 26) | HSR_IL | (imm & 0xffff), self.state.r[15]);
            return 0;
        }
        if (!self.cfg.psci) {
            return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        }
        // With PSCI on the HVC conduit every HVC is a PSCI call, as in
        // QEMU: a function it does not know answers NOT_SUPPORTED.
        if (std.mem.indexOfScalar(u32, &known, r[0]) == null) {
            r[0] = NOT_SUPPORTED;
            return 0;
        }
        const mpidr_ok = struct {
            fn f(m: u32) bool {
                return m & 0x00ff_ffff == 0; // affinity 0.0.0: the only CPU
            }
        }.f;
        if (self.peers) |p| if (self.psciSmp(p, at)) return 0;
        r[0] = switch (r[0]) {
            0x8400_0000 => 0x0001_0001, // PSCI_VERSION: 1.1
            0x8400_0006 => 2, // MIGRATE_INFO_TYPE: no Trusted OS to migrate
            0x8400_000a => switch (r[1]) {
                // PSCI_FEATURES: what QEMU implements.
                0x8400_0000, 0x8400_0001, 0x8400_0002, 0x8400_0003, 0x8400_0004, 0x8400_0006, 0x8400_0008, 0x8400_0009, 0x8400_000a, 0xc400_0001, 0xc400_0003, 0xc400_0004 => 0,
                else => NOT_SUPPORTED,
            },
            0x8400_0004, 0xc400_0004 => if (r[2] != 0 or !mpidr_ok(r[1])) INVALID else 0, // AFFINITY_INFO: on
            0x8400_0003, 0xc400_0003 => if (mpidr_ok(r[1])) ALREADY_ON else INVALID, // CPU_ON
            0x8400_0005, 0xc400_0005 => NOT_SUPPORTED, // MIGRATE
            0x8400_0001, 0xc400_0001 => blk: {
                // CPU_SUSPEND: a power-down state is refused; standby is WFI.
                if (r[1] & (1 << 16) != 0) break :blk DENIED;
                self.sleeping = .wfi;
                self.sleep_pc = at;
                break :blk 0;
            },
            0x8400_0002, 0x8400_0008 => return self.stopWith(.{ .halt = at }), // CPU_OFF, SYSTEM_OFF
            0x8400_0009 => return self.stopWith(.{ .reset_request = at }), // SYSTEM_RESET
            else => unreachable,
        };
        return 0;
    }

    /// PSCI with several cores (target/arm/psci.c, arm-powerctl.c): CPU_ON
    /// queues the target's power-on (`runQueuedWork`) and answers at once,
    /// AFFINITY_INFO reports ON, OFF or ON_PENDING, CPU_OFF powers the
    /// calling core off. False: a function answered as with one core.
    fn psciSmp(self: *Cpu, p: *Peers, at: u32) bool {
        const r = &self.state.r;
        const INVALID: u32 = @bitCast(@as(i32, -2));
        const ALREADY_ON: u32 = @bitCast(@as(i32, -4));
        const ON_PENDING: u32 = @bitCast(@as(i32, -5));
        // The core an MPIDR names: Aff0 its number, the rest zero.
        const target: ?*Cpu = if (r[1] & 0x00ff_ff00 == 0 and r[1] & 0xff < p.n) p.cpus[@intCast(r[1] & 0xff)] else null;
        switch (r[0]) {
            0x8400_0003 => { // CPU_ON
                const t = target orelse {
                    r[0] = INVALID;
                    return true;
                };
                if (t.pending_on != null) {
                    r[0] = ON_PENDING;
                } else if (t.sleeping != .off) {
                    r[0] = ALREADY_ON;
                } else {
                    t.pending_on = .{ .entry = r[2], .context = r[3] };
                    r[0] = 0;
                    // async_run_on_cpu's cpu_exit: QEMU 11's kicks every vCPU.
                    self.space.kickRunning(null);
                }
                return true;
            },
            0x8400_0004 => { // AFFINITY_INFO
                const t = target orelse {
                    r[0] = INVALID;
                    return true;
                };
                r[0] = if (r[2] != 0) INVALID else if (t.pending_on != null) 2 else if (t.sleeping == .off) 1 else 0;
                return true;
            },
            0x8400_0002 => { // CPU_OFF
                self.sleeping = .off;
                self.sleep_pc = at;
                r[0] = 0;
                // arm_set_cpu_off's async_run_on_cpu: every vCPU kicked.
                self.space.kickRunning(null);
                return true;
            },
            else => return false,
        }
    }

    fn hSvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.atHyp()) {
            // Hyp mode's SVC stays in Hyp mode: HVBAR + 8, syn_aa32_svc
            // (IL clear for a 16-bit Thumb SVC; every T32 SVC is one).
            const imm: u32 = @truncate(args[1]);
            const il: u32 = if (self.thumb()) 0 else HSR_IL;
            self.takeHyp(.svc, (EC_SVC << 26) | il | (imm & 0xffff), self.state.r[15]);
            return 0;
        }
        if (self.tge()) {
            // HCR.TGE: Hyp mode's trap vector, syn_aa32_svc.
            const imm: u32 = @truncate(args[1]);
            const il: u32 = if (self.thumb()) 0 else HSR_IL;
            self.takeHyp(.trap, (EC_SVC << 26) | il | (imm & 0xffff), self.state.r[15]);
            return 0;
        }
        // r15 already holds the next instruction: the return address.
        self.takeException(.svc, self.state.r[15]);
        return 0;
    }

    /// WFI or WFE (`wfe`) at `at` trapped by a core with Hyp mode
    /// (check_wfx_trap): from User mode SCTLR.nTWI/nTWE clear makes it
    /// UNDEFINED at EL1; from EL1 or User mode HCR.TWI/TWE takes it to Hyp
    /// mode (EC 0x01, CV and COND AL, TI for WFE; IL clear for a 16-bit
    /// Thumb one). Null: not trapped.
    fn wfxTrap(self: *Cpu, at: u32, is_wfe: bool) ?interp.HelperError!u64 {
        if (!self.cfg.model.el2) return null;
        // helper_wfi: an interrupt already there (cpu_has_work) ends it
        // before any trap.
        if (!is_wfe) if (self.gic) |g| if (g.irqOut() or g.fiqOut() or self.virqLine() or self.vfiqLine() or self.vaLine()) return null;
        const el = self.curEl();
        const il: u32 = if (self.thumb() and !self.thumb32At(at)) 0 else HSR_IL;
        const syn: u32 = (EC_WFX << 26) | il | (1 << 24) | (0xe << 20) | @intFromBool(is_wfe);
        if (el == 0 and self.sctlr & (@as(u32, 1) << if (is_wfe) 18 else 16) == 0) {
            self.state.r[15] = at;
            return self.raiseSyn(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } }, syn);
        }
        if (el < 2 and self.cp15.hyp.hcr & (if (is_wfe) HCR_TWE else HCR_TWI) != 0) {
            self.state.r[15] = at;
            self.takeHyp(.trap, syn, at);
            self.redirect = true;
            self.exc_timed = true;
            return interp.HelperError.Stop;
        }
        return null;
    }

    /// Is the Thumb instruction at `at` a 32-bit one (its first halfword
    /// 0b11101 and up)? The image is where the MPU says it is.
    fn thumb32At(self: *Cpu, at: u32) bool {
        var b: [2]u8 = undefined;
        self.space.readBytes(at, &b) catch return false;
        return std.mem.readInt(u16, &b, .little) >> 11 >= 0x1d;
    }

    fn hWfi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.wfxTrap(@truncate(args[0]), false)) |r| return r;
        self.sleeping = .wfi;
        self.sleep_pc = @truncate(args[0]);
        return 0;
    }

    fn hIdle(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        // A branch to itself with interrupts that can come: keep running.
        if ((self.vic != null or self.gic != null) and self.state.ctl & CTL_I == 0) return 0;
        self.sleeping = .idle;
        self.sleep_pc = @truncate(args[0]);
        return 0;
    }

    fn hBkpt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.stopWith(.{ .bkpt = .{ .pc = args[0], .imm = @truncate(args[1]) } });
    }

    fn hDiv0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = ctx;
        _ = args;
        return 0; // the A profile's divide by zero gives zero
    }

    fn hUserGet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const r: usize = @intCast(args[0]);
        const m = self.curMode();
        if (r <= 12) {
            if (m == MODE_FIQ and r >= 8) return self.bank.r8_usr[r - 8];
            return self.state.r[r];
        }
        if (bankOf(m) == 0 or (r == 14 and lrBankOf(m) == 0)) return self.state.r[r];
        return if (r == 13) self.bank.sp[0] else self.bank.lr[0];
    }

    fn hUserSet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const r: usize = @intCast(args[0]);
        const v: u32 = @truncate(args[1]);
        const m = self.curMode();
        if (r <= 12) {
            if (m == MODE_FIQ and r >= 8) self.bank.r8_usr[r - 8] = v else self.state.r[r] = v;
        } else if (bankOf(m) == 0 or (r == 14 and lrBankOf(m) == 0)) {
            self.state.r[r] = v;
        } else if (r == 13) self.bank.sp[0] = v else self.bank.lr[0] = v;
        return 0;
    }

    /// The register a banked MRS/MSR names (R and SYSm), or null: an access
    /// QEMU UNDEFs (msr_banked_access_decode, msr_mrs_banked_exc_checks) --
    /// from User mode, to a register of the current mode, to Monitor mode's
    /// (no EL3), to SP_hyp, and to ELR_hyp or SPSR_hyp from below Hyp mode;
    /// r8-r12 of User mode only from FIQ mode, SP_usr not from System
    /// mode, LR_usr from neither System nor Hyp mode.
    fn bankedReg(self: *Cpu, r: bool, sysm: u5) ?*u32 {
        const cur = self.curMode();
        if (cur == MODE_USR) return null;
        var tgt: u5 = undefined;
        var regno: u5 = undefined;
        if (r) {
            tgt = switch (sysm) {
                0xe => MODE_FIQ,
                0x10 => MODE_IRQ,
                0x12 => MODE_SVC,
                0x14 => MODE_ABT,
                0x16 => MODE_UND,
                0x1e => MODE_HYP,
                else => return null,
            };
            regno = 16;
        } else switch (sysm) {
            0x0...0x6 => {
                tgt = MODE_USR;
                regno = sysm + 8;
            },
            0x8...0xe => {
                tgt = MODE_FIQ;
                regno = sysm;
            },
            0x10...0x17 => {
                tgt = switch (sysm >> 1) {
                    0x8 => MODE_IRQ,
                    0x9 => MODE_SVC,
                    0xa => MODE_ABT,
                    else => MODE_UND,
                };
                regno = if (sysm & 1 != 0) 13 else 14;
            },
            0x1e, 0x1f => {
                tgt = MODE_HYP;
                regno = if (sysm & 1 != 0) 13 else 17;
            },
            else => return null,
        }
        if (tgt == MODE_HYP) {
            if (cur != MODE_HYP or regno == 13) return null;
        } else {
            if (cur == tgt) return null;
            if (tgt == MODE_USR) switch (regno) {
                8...12 => if (cur != MODE_FIQ) return null,
                13 => if (cur == MODE_SYS) return null,
                14 => if (cur == MODE_HYP or cur == MODE_SYS) return null,
                else => {},
            };
        }
        return switch (regno) {
            16 => if (tgt == cur) &self.state.spsr else &self.bank.spsr[bankOf(tgt)],
            17 => &self.cp15.hyp.elr,
            13 => &self.bank.sp[bankOf(tgt)],
            14 => &self.bank.lr[lrBankOf(tgt)],
            else => if (tgt == MODE_USR) &self.bank.r8_usr[regno - 8] else &self.bank.r8_fiq[regno - 8],
        };
    }

    /// A banked MRS/MSR's selector (`psr_read`/`psr_write`'s first argument
    /// above 1): bit 1 set, R in bit 2, SYSm from bit 3.
    fn bankedSel(sel: u64) struct { bool, u5 } {
        return .{ sel & 4 != 0, @truncate(sel >> 3) };
    }

    fn hPsrRead(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] >= 2) {
            const r, const sysm = bankedSel(args[0]);
            const at: u32 = @truncate(args[1]);
            const p = self.bankedReg(r, sysm) orelse return self.undefAt(at);
            return p.*;
        }
        if (args[0] == 1) return self.state.spsr;
        // MRS reads CPSR without the execution state bits (T, IT).
        return self.cpsr() & ~@as(u32, 0x0600_fc20);
    }

    fn hPsrWrite(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const mask: u4 = @truncate(args[1]);
        const v: u32 = @truncate(args[2]);
        if (args[0] >= 2) {
            const r, const sysm = bankedSel(args[0]);
            const at: u32 = @truncate(args[3]);
            const p = self.bankedReg(r, sysm) orelse return self.undefAt(at);
            p.* = v;
            return 0;
        }
        if (args[0] == 1) {
            if (bankOf(self.curMode()) == 0) return 0;
            var m: u32 = 0;
            for (0..4) |i| {
                if (mask & (@as(u4, 1) << @intCast(i)) != 0) m |= @as(u32, 0xff) << @intCast(i * 8);
            }
            self.state.spsr = (self.state.spsr & ~m) | (v & m);
            return 0;
        }
        self.writeCpsr(v, mask, false);
        return 0;
    }

    /// CP15 on the ARMv5 cores: the ID registers, the control register
    /// (MMU off: the V bit and alignment checking matter), and the cache
    /// and TLB maintenance operations (nothing to do); wait for interrupt.
    fn hCpRead(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        if (self.thumbEeReg(enc, false)) |r| return r.*;
        if ((enc >> 16) & 0xf != 15) return self.undefAt(at);
        const op1 = (enc >> 12) & 7;
        const crn = (enc >> 8) & 0xf;
        const crm = (enc >> 4) & 0xf;
        const op2 = enc & 7;
        if (self.cfg.model.arch.atLeast(.v7a)) {
            // User mode may read the two thread-ID registers meant for it
            // and nothing else; everything else is UNDEFINED there.
            const priv = self.curMode() != MODE_USR;
            if (self.cfg.model.pmsa8) {
                if (self.gic != null and r52IccReg(op1, crn, crm, op2)) return self.r52Icc(at, enc, null);
                if (!self.r52Access(op1, crn, crm, op2, false)) return self.undefAt(at);
                if (self.r52TimerTraps(r52Key(op1, crn, crm, op2), false)) return self.cpTrap(at, enc, false, true);
                return self.r52CpRead(op1, crn, crm, op2) orelse self.undefAt(at);
            }
            if (self.cfg.model.pmsa != 0) {
                // TPIDRURO and TPIDRURW are User mode's; the rest PL1's.
                if (!priv and !(op1 == 0 and crn == 13 and crm == 0 and (op2 == 2 or op2 == 3))) return self.undefAt(at);
                return self.pmsaCpRead(op1, crn, crm, op2) orelse self.undefAt(at);
            }
            if (!priv and !(op1 == 0 and crn == 13 and crm == 0 and op2 == 3) and
                !(crn == 14 and self.pl0Timer(crm, op2, false))) return self.undefAt(at);
            return self.cp15Read(op1, crn, crm, op2);
        }
        return switch (crn) {
            0 => switch (op2) {
                1 => self.cfg.model.ctr,
                else => if (crm == 0) self.cfg.model.midr else 0,
            },
            1 => self.sctlr,
            // IFSR: the PC alignment fault's status (`onMemFault`); the
            // other fault registers are not kept below ARMv7.
            5 => if (crm == 0 and op2 == 1) self.cp15.ifsr else 0,
            // Test-and-clean the data cache: always clean (Z set in APSR).
            7 => if (crm == 10 or crm == 14) @as(u64, 1 << 30) else 0,
            else => 0,
        };
    }

    /// ARMv7-A's CP15 read side. The feature registers report what this
    /// core actually does, because a guest -- Linux above all -- decides
    /// what to use from them: no Security or Virtualization Extensions, a
    /// VMSAv7 MMU with the short and long descriptor formats, Thumb-2 and
    /// the DSP instructions, and no cache to maintain.
    fn cp15Read(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32) u64 {
        const c = &self.cp15;
        return switch (crn) {
            0 => switch (op1) {
                0 => switch (crm) {
                    0 => switch (op2) {
                        0 => self.cfg.model.midr,
                        1 => self.cfg.model.ctr,
                        2 => 0, // TCMTR: no tightly coupled memory
                        3 => 0, // TLBTR: unified, not separate
                        5 => self.mpidr(),
                        6 => if (self.cfg.model.ids) |ids| ids.revidr else 0x0f0f_0f0f, // REVIDR
                        else => self.cfg.model.midr,
                    },
                    1 => if (self.cfg.model.ids) |ids| switch (op2) {
                        0 => ids.pfr0,
                        1 => if (self.gic != null) ids.pfr1 else ids.pfr1 & ~@as(u32, 0xf_0000),
                        2 => ids.dfr0,
                        3 => 0, // ID_AFR0
                        else => ids.mmfr[op2 - 4],
                    } else switch (op2) {
                        0 => 0x0000_1131, // ID_PFR0: A32 and T32, no ThumbEE
                        // ID_PFR1: programmers model v7, no Security/Virt;
                        // the generic timer with a GIC to deliver it.
                        1 => if (self.gic != null) 0x0001_0011 else 0x0000_0011,
                        2 => 0x0000_0000, // ID_DFR0: no debug
                        3 => 0, // ID_AFR0
                        4 => 0x1010_1105, // ID_MMFR0: VMSAv7, PXN, no shareability levels
                        5 => 0x4000_0000, // ID_MMFR1
                        6 => 0x0122_0000, // ID_MMFR2: TLB maintenance
                        7 => 0x0001_1142, // ID_MMFR3: hierarchical maintenance, no coherent walk
                        else => 0,
                    },
                    2 => if (self.cfg.model.ids) |ids| switch (op2) {
                        0...4 => ids.isar[op2],
                        5 => self.cfg.model.isar5,
                        7 => self.cfg.model.isar6,
                        else => 0,
                    } else switch (op2) {
                        0 => 0x0001_0110 | @as(u32, if (self.cfg.model.idiv) 0x0200_0000 else 0), // ID_ISAR0
                        1 => 0x1311_1011, // ID_ISAR1
                        2 => 0x2111_2041, // ID_ISAR2
                        3 => 0x1111_2131, // ID_ISAR3
                        4 => 0x0010_1142, // ID_ISAR4
                        5 => self.cfg.model.isar5, // ID_ISAR5
                        7 => self.cfg.model.isar6, // ID_ISAR6
                        else => 0,
                    },
                    else => 0,
                },
                1 => switch (op2) {
                    0 => if (self.cfg.model.ids) |ids| (if (c.csselr < 3) ids.ccsidr[c.csselr] else 0) else 0x700f_e01a, // CCSIDR, as QEMU reports for a 32K L1
                    1 => if (self.cfg.model.ids) |ids| ids.clidr else 0x0a20_0023, // CLIDR
                    7 => 0, // AIDR
                    else => 0,
                },
                2 => c.csselr,
                else => 0,
            },
            1 => switch (op1) {
                0 => switch (op2) {
                    0 => self.sctlr,
                    // ACTLR: QEMU's is a constant (reset_auxcr, 0 on its
                    // Cortex-A9, A15 and max) that ignores writes; Linux's
                    // secondary_startup reads its SMP bit back. As QEMU's
                    // on the cores whose ID registers are QEMU's (`ids`;
                    // PLAN.md M30 EX-4, M32 EX-7).
                    1 => if (self.cfg.model.ids != null) 0 else c.actlr,
                    2 => c.cpacr,
                    else => 0,
                },
                else => 0,
            },
            2 => switch (op2) {
                0 => @as(u32, @truncate(c.ttbr0)),
                1 => @as(u32, @truncate(c.ttbr1)),
                2 => c.ttbcr,
                else => 0,
            },
            3 => c.dacr,
            5 => switch (crm) {
                0 => if (op2 == 0) c.dfsr else c.ifsr,
                1 => if (op2 == 0) c.adfsr else c.aifsr,
                else => 0,
            },
            6 => switch (op2) {
                0 => c.dfar,
                2 => c.ifar,
                else => 0,
            },
            7 => if (crm == 4 and op2 == 0) @as(u32, @truncate(c.par)) else 0,
            9, 11 => 0, // performance monitors, implementation defined
            10 => switch (crm) {
                2 => switch (op2) {
                    0 => if (self.lpae()) c.mair0 else c.prrr,
                    1 => if (self.lpae()) c.mair1 else c.nmrr,
                    else => 0,
                },
                3 => if (op2 == 0) c.mair0 else c.mair1, // AMAIR
                else => 0,
            },
            // VBAR; ISR, the GIC's two lines (QEMU's isr_read).
            12 => if (crm == 0 and op2 == 0) c.vbar else if (crm == 1 and op2 == 0 and op1 == 0 and self.cfg.model.arch.atLeast(.v7a)) self.r52Isr() else 0,
            14 => self.timerRead(op1, crm, op2),
            13 => switch (op2) {
                0 => 0, // FCSEIDR: not implemented (reads as zero)
                1 => c.contextidr,
                2 => c.tpidrurw,
                3 => c.tpidruro,
                4 => c.tpidrprw,
                else => 0,
            },
            else => 0,
        };
    }

    /// MRRC: the 64-bit coprocessor registers. `enc` packs the
    /// coprocessor (19:16), opc1 (15:12) and CRm (3:0) -- there is no CRn
    /// in this form.
    fn hCpRead64(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        if ((enc >> 16) & 0xf != 15 or !self.cfg.model.arch.atLeast(.v7a)) return self.undefAt(at);
        if (self.cfg.model.pmsa8) {
            if (r52Gt64(enc)) return self.r52Cp64Gt(at, enc, null);
            return self.r52Cp64(enc, null) orelse self.undefAt(at);
        }
        if (self.curMode() == MODE_USR and !self.pl0Timer64(enc, false)) return self.undefAt(at);
        const op1 = (enc >> 12) & 0xf;
        const crm = enc & 0xf;
        return switch (crm) {
            2 => switch (op1) {
                0 => self.cp15.ttbr0,
                1 => self.cp15.ttbr1,
                else => 0,
            },
            7 => self.cp15.par,
            14 => switch (op1) {
                0 => self.timerNow(), // CNTPCT
                1 => self.cp15.timer.virtCount(self.timerNow()), // CNTVCT
                2 => self.cp15.timer.phys.cval,
                3 => self.cp15.timer.virt.cval,
                else => 0,
            },
            else => 0,
        };
    }

    /// MCRR, likewise.
    fn hCpWrite64(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const v = args[1];
        const at: u32 = @truncate(args[2]);
        if ((enc >> 16) & 0xf != 15 or !self.cfg.model.arch.atLeast(.v7a)) return self.undefAt(at);
        if (self.cfg.model.pmsa8) {
            if (r52Gt64(enc)) return self.r52Cp64Gt(at, enc, v);
            return if (self.r52Cp64(enc, v) != null) 0 else self.undefAt(at);
        }
        if (self.curMode() == MODE_USR and !self.pl0Timer64(enc, true)) return self.undefAt(at);
        const op1 = (enc >> 12) & 0xf;
        const crm = enc & 0xf;
        switch (crm) {
            2 => switch (op1) {
                0 => {
                    self.cp15.ttbr0 = v;
                    self.flushTranslations();
                },
                1 => {
                    self.cp15.ttbr1 = v;
                    self.flushTranslations();
                },
                else => {},
            },
            7 => self.cp15.par = v,
            14 => {
                _ = self.timerNow();
                switch (op1) {
                    2 => self.cp15.timer.phys.cval = v,
                    3 => self.cp15.timer.virt.cval = v,
                    else => {},
                }
                self.updateTimer(self.last_retired);
                if (op1 == 2 or op1 == 3) self.timerArmed(op1 - 2);
            },
            else => {},
        }
        return 0;
    }

    /// CP14 opc1 6 on ARMv7-A: TEECR (c0, c0, 0) and TEEHBR (c1, c0, 0),
    /// if this access may reach them. TEECR is privileged; User mode may
    /// use TEEHBR unless TEECR.XED says not.
    fn thumbEeReg(self: *Cpu, enc: u32, write: bool) ?*u32 {
        _ = write;
        if (!self.cfg.model.arch.atLeast(.v7a) or (enc >> 16) & 0xf != 14) return null;
        // No ThumbEE on the R profile (ID_PFR0's State3 0).
        if (self.cfg.model.pmsa != 0) return null;
        if ((enc >> 12) & 7 != 6 or (enc >> 4) & 0xf != 0 or enc & 7 != 0) return null;
        const user = self.curMode() == MODE_USR;
        return switch ((enc >> 8) & 0xf) {
            0 => if (user) null else &self.cp15.teecr,
            1 => if (user and self.cp15.teecr & 1 != 0) null else &self.cp15.teehbr,
            else => null,
        };
    }

    /// May User mode reach this c14 register? CNTKCTL decides: PL0PCTEN
    /// (bit 0) and PL0VCTEN (1) open the counters and, either, CNTFRQ for
    /// reading; PL0VTEN (8) and PL0PTEN (9) the virtual and physical timer
    /// registers. Linux opens the virtual counter for its vDSO.
    fn pl0Timer(self: *const Cpu, crm: u32, op2: u32, write: bool) bool {
        if (self.gic == null) return false;
        const k = self.cp15.timer.kctl;
        return switch (crm) {
            0 => op2 == 0 and !write and k & 3 != 0,
            2 => op2 <= 1 and k & (1 << 9) != 0,
            3 => op2 <= 1 and k & (1 << 8) != 0,
            else => false,
        };
    }

    fn pl0Timer64(self: *const Cpu, enc: u32, write: bool) bool {
        if (self.gic == null or enc & 0xf != 14) return false;
        const k = self.cp15.timer.kctl;
        return switch ((enc >> 12) & 0xf) {
            0 => !write and k & 1 != 0, // CNTPCT
            1 => !write and k & 2 != 0, // CNTVCT
            2 => k & (1 << 9) != 0, // CNTP_CVAL
            3 => k & (1 << 8) != 0, // CNTV_CVAL
            else => false,
        };
    }

    /// The generic timer's 32-bit registers (c14). With no GIC to deliver
    /// its interrupts there is no timer, and they read as zero.
    fn timerRead(self: *Cpu, op1: u32, crm: u32, op2: u32) u32 {
        if (self.gic == null or op1 != 0) return 0;
        const t = &self.cp15.timer;
        const now = self.timerNow();
        return switch (crm) {
            0 => if (op2 == 0) t.frq else 0,
            1 => if (op2 == 0) t.kctl else 0,
            2 => switch (op2) {
                0 => t.phys.readTval(now),
                1 => t.phys.readCtl(now),
                else => 0,
            },
            3 => switch (op2) {
                0 => t.virt.readTval(t.virtCount(now)),
                1 => t.virt.readCtl(t.virtCount(now)),
                else => 0,
            },
            else => 0,
        };
    }

    fn timerWrite(self: *Cpu, op1: u32, crm: u32, op2: u32, v: u32) void {
        if (self.gic == null or op1 != 0) return;
        const t = &self.cp15.timer;
        const now = self.timerNow();
        // gt_ctl_write recalculates (timer_mod) only when ENABLE toggles;
        // an IMASK change leaves QEMU's timer as it was. A TVAL write always.
        const recalc = switch (crm) {
            2 => op2 == 0 or (op2 == 1 and (t.phys.ctl ^ v) & 1 != 0),
            3 => op2 == 0 or (op2 == 1 and (t.virt.ctl ^ v) & 1 != 0),
            else => false,
        };
        switch (crm) {
            0 => if (op2 == 0) {
                t.frq = v;
            },
            // QEMU's CNTKCTL keeps what is written (the R52's, read back
            // by t_cp15); the A profile's keeps the ARMv7 fields.
            1 => if (op2 == 0) {
                t.kctl = if (self.cfg.model.pmsa8) v else v & 0x3ff;
            },
            2 => switch (op2) {
                0 => t.phys.writeTval(now, v),
                1 => t.phys.writeCtl(v),
                else => {},
            },
            3 => switch (op2) {
                0 => t.virt.writeTval(t.virtCount(now), v),
                1 => t.virt.writeCtl(v),
                else => {},
            },
            else => {},
        }
        self.updateTimer(self.last_retired);
        if (recalc) self.timerArmed(crm - 2);
    }

    /// Is the long-descriptor (LPAE) format selected? TTBCR.EAE.
    pub fn lpae(self: *const Cpu) bool {
        return self.cfg.model.arch.atLeast(.v7a) and self.cp15.ttbcr & (1 << 31) != 0;
    }

    fn hCpWrite(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const v: u32 = @truncate(args[1]);
        const at: u32 = @truncate(args[2]);
        if (self.thumbEeReg(enc, true)) |r| {
            r.* = if (r == &self.cp15.teecr) v & 1 else v & ~@as(u32, 3);
            return 0;
        }
        if ((enc >> 16) & 0xf != 15) return self.undefAt(at);
        const op1 = (enc >> 12) & 7;
        const crn = (enc >> 8) & 0xf;
        const crm = (enc >> 4) & 0xf;
        const op2 = enc & 7;
        if (self.cfg.model.pmsa8) {
            if (self.gic != null and r52IccReg(op1, crn, crm, op2)) return self.r52Icc(at, enc, v);
            if (!self.r52Access(op1, crn, crm, op2, true)) return self.undefAt(at);
            if (self.r52TimerTraps(r52Key(op1, crn, crm, op2), false)) return self.cpTrap(at, enc, false, false);
            if (!self.r52CpWrite(op1, crn, crm, op2, v)) return self.undefAt(at);
            return 0;
        }
        if (self.cfg.model.pmsa != 0) {
            // User mode may write TPIDRURW, and the barriers (ISB, DSB,
            // DMB) as v6 had them, alone.
            const pl0 = op1 == 0 and ((crn == 13 and crm == 0 and op2 == 2) or
                (crn == 7 and ((crm == 5 and op2 == 4) or (crm == 10 and (op2 == 4 or op2 == 5)))));
            if (self.curMode() == MODE_USR and !pl0) return self.undefAt(at);
            if (!self.pmsaCpWrite(op1, crn, crm, op2, v)) return self.undefAt(at);
            return 0;
        }
        if (self.cfg.model.arch.atLeast(.v7a)) {
            // Writing any of these from User mode is UNDEFINED, including
            // the thread-ID register User mode may read -- but for the
            // timers CNTKCTL hands it.
            if (self.curMode() == MODE_USR and !(crn == 14 and op1 == 0 and self.pl0Timer(crm, op2, true))) return self.undefAt(at);
            self.cp15Write(op1, crn, crm, op2, v, at);
            return 0;
        }
        switch (crn) {
            1 => {
                // ARM926: V (13), I (12), R/S (9:8), B (7), C (2), A (1), M (0).
                self.sctlr = v & 0x0000_3387;
                self.syncUnalign();
            },
            5 => if (crm == 0 and op2 == 1) {
                self.cp15.ifsr = v;
            },
            7 => if (crm == 0 and op2 == 4) {
                self.sleeping = .wfi; // wait for interrupt
                self.sleep_pc = at;
            },
            else => {},
        }
        return 0;
    }

    /// ARMv7-A's CP15 write side. A write that changes how addresses are
    /// translated, or where the vectors are, also has to reach the block
    /// cache and the soft TLB -- the architecture requires an ISB after
    /// such a write, but a guest that forgets one should not see stale
    /// translations, and QEMU does not make it.
    fn cp15Write(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32, v: u32, at: u32) void {
        const c = &self.cp15;
        switch (crn) {
            0 => if (op1 == 2) {
                c.csselr = v & 0xf;
            },
            1 => switch (op2) {
                0 => {
                    const old = self.sctlr;
                    self.sctlr = (v & SCTLR_V7_MASK) | SCTLR_RAO;
                    self.syncUnalign();
                    // M, V, TE and EE change what a block means or where
                    // it is fetched from; M also turns translation on.
                    if ((old ^ self.sctlr) & ((1 << 0) | (1 << 13) | (1 << 29) | (1 << 30) | (1 << 25)) != 0) {
                        self.flushTranslations();
                        self.tb_flush = true;
                        self.syncMmu();
                    }
                },
                1 => c.actlr = v,
                2 => c.cpacr = v & 0x0fff_ffff,
                else => {},
            },
            2 => switch (op2) {
                0 => {
                    c.ttbr0 = (c.ttbr0 & 0xffff_ffff_0000_0000) | v;
                    self.flushTranslations();
                },
                1 => {
                    c.ttbr1 = (c.ttbr1 & 0xffff_ffff_0000_0000) | v;
                    self.flushTranslations();
                },
                2 => {
                    c.ttbcr = v;
                    self.flushTranslations();
                },
                else => {},
            },
            3 => {
                c.dacr = v;
                self.flushTranslations();
            },
            5 => switch (crm) {
                0 => if (op2 == 0) {
                    c.dfsr = v;
                } else {
                    c.ifsr = v;
                },
                1 => if (op2 == 0) {
                    c.adfsr = v;
                } else {
                    c.aifsr = v;
                },
                else => {},
            },
            6 => switch (op2) {
                0 => c.dfar = v,
                2 => c.ifar = v,
                else => {},
            },
            7 => if (crm == 0 and op2 == 4) {
                self.sleeping = .wfi; // WFI, as c7 on v5TE
                self.sleep_pc = at;
            },
            // Cache maintenance (c7) is a no-op: ladybug has no caches, and
            // a write to the code is noticed by the engine itself.
            8 => {
                // TLB maintenance (DDI 0406, B4.2.2). The unified and the
                // instruction/data forms are the same here. With several
                // cores the Inner Shareable forms (CRm 3: TLBIALLIS,
                // TLBIMVAIS, TLBIASIDIS, TLBIMVAAIS) reach every core's TLB,
                // as QEMU's *_all_cpus do; with one they are the local ones.
                // QEMU 11 does this through async_run_on_cpu on the others
                // and async_safe_run_on_cpu on this one, whose cpu_exit kicks
                // every vCPU; the machine's schedule says whether that kick
                // is modelled (`kickOnBroadcastTlbi`, PLAN.md M31 ST-3): on
                // QEMU's -icount, yes (PLAN.md M30 EX-4 -- whose armv7 boot
                // spends 31 guest seconds in free_initmem's
                // flush_tlb_kernel_range, a TLBIMVAAIS and a kick per page
                // while the other core spins in stop_machine, as QEMU's
                // does); without it, no: its reference turns are bounded by
                // host time, and a kick per page made armv7-smp2 take 600 s
                // to its prompt (PLAN.md M29 SP-3).
                if (self.peers) |p| if (crm == 3) {
                    // Under threads each other core does it on its own
                    // thread, at its next block boundary (PLAN.md M32 SP-6).
                    for (p.cpus[0..p.n]) |o| if (o != self) {
                        if (self.space.mt) |m| {
                            m.runOn(o.cfg.index, .{ .func = remoteTlbMaint, .ctx = o, .args = .{ op2, v, 0, 0 } });
                        } else o.tlbMaint(op2, v);
                    };
                    if (self.space.schedule.kickOnBroadcastTlbi()) self.space.kickRunning(null);
                };
                self.tlbMaint(op2, v);
            },
            10 => switch (crm) {
                2 => switch (op2) {
                    0 => {
                        if (self.lpae()) c.mair0 = v else c.prrr = v;
                        self.flushTranslations();
                    },
                    1 => {
                        if (self.lpae()) c.mair1 = v else c.nmrr = v;
                        self.flushTranslations();
                    },
                    else => {},
                },
                3 => if (op2 == 0) {
                    c.mair0 = v;
                } else {
                    c.mair1 = v;
                },
                else => {},
            },
            12 => if (crm == 0 and op2 == 0) {
                c.vbar = v;
            },
            14 => self.timerWrite(op1, crm, op2, v),
            13 => switch (op2) {
                1 => {
                    // The ASID changes which translations apply.
                    const old = c.contextidr;
                    c.contextidr = v;
                    if ((old ^ v) & 0xff != 0) self.flushTranslations();
                },
                2 => c.tpidrurw = v,
                3 => c.tpidruro = v,
                4 => c.tpidrprw = v,
                else => {},
            },
            else => {},
        }
    }

    fn remoteTlbMaint(ctx: *anyopaque, args: [4]u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        self.tlbMaint(@intCast(args[0]), @intCast(args[1]));
    }

    fn tlbMaint(self: *Cpu, op2: u32, v: u32) void {
        switch (op2) {
            1 => self.mmu_tlb.flushVa(v & ~@as(u32, 0xfff)), // TLBIMVA
            2 => self.mmu_tlb.flushAsid(@truncate(v)), // TLBIASID
            3 => self.mmu_tlb.flushVa(v & ~@as(u32, 0xfff)), // TLBIMVAA
            else => self.mmu_tlb.flush(), // TLBIALL and the rest
        }
        // The block cache and the fast path follow whatever the TLB just
        // forgot: a block translated through a mapping that is gone must
        // not run again.
        self.remap = 3;
        self.space.tlb.flush();
    }

    /// Everything translated so far may now mean something else: the
    /// address space's fast-path TLB and the MMU's own translation cache
    /// go, and the engine checks its blocks' pages again.
    fn flushTranslations(self: *Cpu) void {
        self.remap = 3;
        self.space.tlb.flush();
        self.mmu_tlb.flush();
    }

    /// Install or remove the MMU as SCTLR.M says. While it is off, the
    /// address space translates nothing and keeps its fast path, which is
    /// what a bootloader (and every v4T/v5TE machine) runs with.
    fn syncMmu(self: *Cpu) void {
        if (self.cfg.model.pmsa != 0) {
            if (self.space.mmu == null) {
                self.space.mmu = self.pmsaHook();
                self.space.tlb.flush();
            }
            return;
        }
        const want = self.cfg.model.arch.atLeast(.v7a) and self.sctlr & 1 != 0;
        const have = self.space.mmu != null;
        if (want == have) return;
        self.space.mmu = if (want) .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe } else null;
        self.space.tlb.flush();
    }

    /// The fast path's question (`Mmu.probe`): the physical page for a
    /// virtual one at the current privilege, if `kind` is allowed. The
    /// walk works at 4 KiB granularity at the finest, so a page has one
    /// answer. The fault it may compute goes to a scratch record, not to
    /// the one DFSR/DFAR are built from.
    fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (kind == .fetch) return null;
        var scratch: mmu_mod.Fault = .{ .fs = 0 };
        const pa = mmu_mod.translate(self.space, &self.mmu_tlb, self.mmuRegs(), @truncate(page), kind, self.curMode() != MODE_USR, &scratch) catch return null;
        return pa;
    }

    fn mmuRegs(self: *const Cpu) mmu_mod.Regs {
        const lpae_on = self.lpae();
        // With LPAE the ASID is in the TTBR TTBCR.A1 names, bits 55:48.
        const asid: u8 = if (lpae_on)
            @truncate((if (self.cp15.ttbcr & (1 << 22) != 0) self.cp15.ttbr1 else self.cp15.ttbr0) >> 48)
        else
            @truncate(self.cp15.contextidr);
        return .{
            .ttbr0 = self.cp15.ttbr0,
            .ttbr1 = self.cp15.ttbr1,
            .ttbcr = self.cp15.ttbcr,
            .dacr = self.cp15.dacr,
            .afe = self.sctlr & (1 << 29) != 0,
            .asid = asid,
            .lpae = lpae_on,
        };
    }

    /// The address space's translation hook: the ARMv7-A walk, with this
    /// core's registers and privilege.
    fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const priv = self.curMode() != MODE_USR and !unpriv;
        return mmu_mod.translate(self.space, &self.mmu_tlb, self.mmuRegs(), @truncate(va), kind, priv, &self.mmu_fault);
    }

    // -- the R profile's MPU (PMSAv7; PLAN.md M33 FT-2) ------------------------

    /// A PMSA core's access hook: every access looked up (`pmsa.zig`),
    /// the address unchanged.
    fn pmsaHook(self: *Cpu) emu.space.Mmu {
        // QEMU's PMSA cores have 1 KiB pages: an access across one is two
        // lookups (target/arm/cpu.c's pagebits).
        if (self.cfg.model.pmsa8) return .{ .ctx = self, .translate = pmsa8Translate, .probe = pmsa8Probe, .identity = true, .granule = 0x400 };
        return .{ .ctx = self, .translate = pmsaTranslate, .probe = pmsaProbe, .identity = true, .granule = 0x400 };
    }

    fn pmsaNeed(kind: emu.space.AccessKind) u3 {
        return switch (kind) {
            .fetch => pmsa_mod.X,
            .read => pmsa_mod.R,
            .write => pmsa_mod.W,
        };
    }

    /// `Mmu.translate`: the access allowed, or refused with the fault QEMU's
    /// get_phys_addr_pmsav7 reports (a level-1 permission fault, or a
    /// background fault) for DFSR/IFSR.
    fn pmsaTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const priv = self.curMode() != MODE_USR and !unpriv;
        const r = self.cp15.mpu.lookup(self.cfg.model.pmsa, @truncate(va), self.sctlr, priv);
        if (r.prot & pmsaNeed(kind) != 0) return va;
        self.mmu_fault = .{ .fs = @intCast(if (r.background_fault) pmsa_mod.FS_BACKGROUND else pmsa_mod.FS_PERMISSION) };
        return error.Translation;
    }

    /// `Mmu.probe`: a data page every byte of which gets the same answer,
    /// and that answer allows `kind` at the current privilege (the fast
    /// path keeps a set of entries per privilege: `setMode`).
    fn pmsaProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (kind == .fetch) return null;
        const regions = self.cfg.model.pmsa;
        if (!self.cp15.mpu.uniform(regions, @truncate(page), self.sctlr)) return null;
        const r = self.cp15.mpu.lookup(regions, @truncate(page), self.sctlr, self.curMode() != MODE_USR);
        return if (r.prot & pmsaNeed(kind) != 0) page else null;
    }

    // -- ARMv8-R's MPUs (PMSAv8-32; PLAN.md M33 FT-2 stage 3) ----------------

    /// What the MPUs of an access's regime answer: allowed, or which stage
    /// refused it.
    const Pmsa8Answer = enum { allowed, stage1, stage2 };

    /// The answer an access gets from the MPUs of its regime (QEMU's
    /// get_phys_addr_pmsav8, and get_phys_addr_twostage under HCR.VM or
    /// DC). Hyp mode is EL2's MPU under HSCTLR; EL1 and User mode the EL1
    /// MPU under SCTLR (off with SCTLR.M clear or HCR.DC), then EL2's as
    /// stage 2. An unprivileged access (LDRT) is User mode's, from Hyp
    /// mode too (get_a32_user_mem_index). No state is changed.
    fn pmsa8Lookup(self: *const Cpu, addr: u32, need: u3, unpriv: bool) Pmsa8Answer {
        const m = &self.cp15.mpu8;
        const h = &self.cp15.hyp;
        const regions = self.cfg.model.pmsa;
        const hregions = self.cfg.model.hregions;
        const cur = self.curMode();
        if (cur == MODE_HYP and !unpriv) {
            const p = m.lookup(hregions, .el2, addr, h.hsctlr, h.hsctlr & pmsa8_mod.SCTLR_M == 0, false) orelse 0;
            return if (p & need != 0) .allowed else .stage1;
        }
        const user = cur == MODE_USR or unpriv;
        const s1off = self.sctlr & pmsa8_mod.SCTLR_M == 0 or h.hcr & HCR_DC != 0;
        const p1 = m.lookup(regions, .el10, addr, self.sctlr, s1off, user) orelse 0;
        if (p1 & need == 0) return .stage1;
        if (h.hcr & (HCR_VM | HCR_DC) == 0) return .allowed;
        const p2 = m.lookup(hregions, .stage2, addr, h.hsctlr, false, false) orelse 0;
        return if (p2 & need != 0) .allowed else .stage2;
    }

    /// `Mmu.translate`: allowed, or a level-0 permission fault (the only
    /// fault QEMU's PMSAv8 reports) of the stage that refused it.
    fn pmsa8Translate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const a = self.pmsa8Lookup(@truncate(va), pmsaNeed(kind), unpriv);
        if (a == .allowed) return va;
        self.mmu_fault = .{ .fs = @intCast(pmsa8_mod.FS_PERMISSION), .stage2 = a == .stage2 };
        return error.Translation;
    }

    /// `Mmu.probe`: a data page no region edge of the regime's MPUs cuts,
    /// whose answer allows `kind` (a set of fast-path entries per
    /// privilege and one for Hyp mode: `tlbSet`).
    fn pmsa8Probe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (kind == .fetch) return null;
        const m = &self.cp15.mpu8;
        const a: u32 = @truncate(page);
        if (self.curMode() == MODE_HYP) {
            if (!m.uniform(self.cfg.model.hregions, .el2, a)) return null;
        } else {
            if (!m.uniform(self.cfg.model.pmsa, .el10, a)) return null;
            if (self.cp15.hyp.hcr & (HCR_VM | HCR_DC) != 0 and !m.uniform(self.cfg.model.hregions, .stage2, a)) return null;
        }
        return if (self.pmsa8Lookup(a, pmsaNeed(kind), false) == .allowed) page else null;
    }

    /// What the MPU answers may have changed (QEMU's tlb_flush): the fast
    /// path and every block, whose fetches were checked when lifted.
    fn pmsaChanged(self: *Cpu) void {
        self.flushTranslations();
        self.tb_flush = true;
    }

    /// ATS1CPR/CPW/CUR/CUW (c7, c8, 0-3): the lookup as the access would
    /// make it, into PAR's short format as QEMU's do_ats_write -- the page
    /// with NS (no Security Extensions), or the fault status and F.
    fn pmsaAts(self: *Cpu, op2: u32, va: u32) void {
        const priv = op2 < 2 and self.curMode() != MODE_USR;
        const need: u3 = if (op2 & 1 != 0) pmsa_mod.W else pmsa_mod.R;
        const r = self.cp15.mpu.lookup(self.cfg.model.pmsa, va, self.sctlr, priv);
        if (r.prot & need != 0) {
            self.cp15.par = (va & 0xffff_f000) | (1 << 9);
        } else {
            const fs = if (r.background_fault) pmsa_mod.FS_BACKGROUND else pmsa_mod.FS_PERMISSION;
            self.cp15.par = ((fs & 0xf) << 1) | 1;
        }
    }

    /// A PMSA core's CP15 read, as QEMU's tables for the Cortex-R5 have it
    /// (null: no such register, UNDEFINED) -- read back by
    /// tests/firmware/arch/r5 t_cp15.
    fn pmsaCpRead(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32) ?u32 {
        const c = &self.cp15;
        const m = &self.cfg.model;
        const ids = m.ids.?;
        if (op1 != 0 and crn != 0) return null;
        return switch (crn) {
            0 => switch (op1) {
                0 => switch (crm) {
                    0 => switch (op2) {
                        1 => m.ctr,
                        2 => 0, // TCMTR
                        4 => @as(u32, m.pmsa) << 8, // MPUIR: DREGION
                        5 => self.mpidr(),
                        else => m.midr, // the MIDR space's other words
                    },
                    1 => switch (op2) {
                        0 => ids.pfr0,
                        1 => ids.pfr1,
                        2 => ids.dfr0,
                        3 => 0, // ID_AFR0
                        else => ids.mmfr[op2 - 4],
                    },
                    2 => if (op2 <= 4) ids.isar[op2] else 0,
                    3...7 => 0,
                    else => null,
                },
                1 => if (crm != 0) null else switch (op2) {
                    0 => if (c.csselr < 3) ids.ccsidr[c.csselr] else 0, // CCSIDR
                    1 => ids.clidr,
                    7 => 0, // AIDR
                    else => null,
                },
                2 => if (crm == 0 and op2 == 0) c.csselr else null,
                else => null,
            },
            1 => if (crm != 0) null else switch (op2) {
                0 => self.sctlr,
                1 => 0, // ACTLR: a constant, as QEMU's
                2 => c.cpacr,
                else => null,
            },
            3 => if (crm == 0 and op2 == 0) c.dacr else null,
            5 => switch (crm) {
                0 => switch (op2) {
                    0 => c.dfsr,
                    1 => c.ifsr,
                    else => null,
                },
                1 => if (op2 <= 1) 0 else null, // ADFSR, AIFSR: RAZ/WI
                else => null,
            },
            6 => switch (crm) {
                0 => switch (op2) {
                    0 => c.dfar,
                    1 => 0, // WFAR: RAZ/WI
                    2 => c.ifar,
                    else => null,
                },
                1 => switch (op2) {
                    0, 2, 4 => c.mpu.readRegion(m.pmsa, op2),
                    else => null,
                },
                2 => if (op2 == 0) c.mpu.rgnr else null,
                else => null,
            },
            7 => if (crm == 4 and op2 == 0) @as(u32, @truncate(c.par)) else null,
            9 => switch (crm) {
                1 => if (op2 <= 1) 0 else null, // BTCM, ATCM region: RAZ/WI
                // The performance monitors, as constants (PMCR as QEMU
                // resets it): PLAN.md M33 FT-2's notes.
                12 => if (op2 == 0) 0x4115_1800 else 0,
                13, 14 => 0,
                else => null,
            },
            10 => if (crm == 2 and op2 <= 1) (if (op2 == 0) c.prrr else c.nmrr) else null,
            12 => if (crm == 0 and op2 == 0) c.vbar else null,
            13 => if (crm != 0) null else switch (op2) {
                0 => 0, // FCSEIDR
                1 => c.contextidr,
                2 => c.tpidrurw,
                3 => c.tpidruro,
                4 => c.tpidrprw,
                else => null,
            },
            else => null,
        };
    }

    /// The R52's 64-bit registers of the GIC (CRm 12: the SGI registers)
    /// and the generic timer (CRm 14), `r52Cp64Gt`'s.
    fn r52Gt64(enc: u32) bool {
        return enc & 0xf == 12 or enc & 0xf == 14;
    }

    /// A Cortex-R52's MRRC (`write` null) or MCRR of the GIC's or the
    /// generic timer's 64-bit registers, as QEMU's: MCRR c12 opc1 0, 1, 2
    /// are ICC_SGI1R, ICC_ASGI1R and ICC_SGI0R (write-only, PL1; from EL1
    /// under HCR.IMO/FMO or ICH_HCR.TC trapped to Hyp mode,
    /// gicv3_sgi_access); c14 opc1 0-3 CNTPCT, CNTVCT, CNTP_CVAL and
    /// CNTV_CVAL (User mode by CNTKCTL; from EL1 and User mode the physical
    /// ones trapped to Hyp mode by CNTHCTL), opc1 4 CNTVOFF and 6
    /// CNTHP_CVAL (Hyp mode's).
    fn r52Cp64Gt(self: *Cpu, at: u32, enc: u32, write: ?u64) interp.HelperError!u64 {
        const op1 = (enc >> 12) & 0xf;
        const el = self.curEl();
        if (enc & 0xf == 12) {
            const g = self.gic orelse return self.undefAt(at);
            const v = write orelse return self.undefAt(at);
            if (op1 > 2 or el == 0) return self.undefAt(at);
            if (self.gicTraps(0x0cb5)) return self.cpTrap(at, enc, true, false);
            g.iccSgi(v, op1 == 0);
            return 0;
        }
        const t = &self.cp15.timer;
        const h = &self.cp15.hyp;
        switch (op1) {
            0, 1, 2, 3 => {
                if ((op1 <= 1 and write != null) or (el == 0 and !self.pl0Timer64(enc, write != null))) return self.undefAt(at);
                if (self.r52TimerTraps(@intCast(0x00e0 | op1 << 12), true)) return self.cpTrap(at, enc, true, write == null);
            },
            4, 6 => if (el != 2) return self.undefAt(at),
            else => return self.undefAt(at),
        }
        const now = self.timerNow();
        if (write) |v| {
            switch (op1) {
                2 => t.phys.cval = v,
                3 => t.virt.cval = v,
                4 => t.voff = v,
                6 => h.cnthp.cval = v,
                else => unreachable,
            }
            self.updateTimer(self.last_retired);
            if (op1 == 2 or op1 == 3) self.timerArmed(op1 - 2);
            return 0;
        }
        return switch (op1) {
            0 => now,
            1 => t.virtCount(now),
            2 => t.phys.cval,
            3 => t.virt.cval,
            4 => t.voff,
            6 => h.cnthp.cval,
            else => unreachable,
        };
    }

    /// Does CNTHCTL send this access of EL1 or User mode to Hyp mode
    /// (gt_counter_access, gt_timer_access with EL2 and no E2H)? PL1PCTEN
    /// clear: CNTPCT (`is64` opc1 0); PL1PCEN clear: the physical timer's
    /// CNTP_TVAL, CNTP_CTL and CNTP_CVAL. `k` is `r52Key`'s (64-bit: opc1
    /// and CRm alone).
    fn r52TimerTraps(self: *const Cpu, k: u16, is64: bool) bool {
        if (self.curEl() == 2 or self.gic == null) return false;
        const c = self.cp15.hyp.cnthctl;
        if (is64) return switch (k) {
            0x00e0 => c & 1 == 0,
            0x20e0 => c & 2 == 0,
            else => false,
        };
        return (k == 0x0e20 or k == 0x0e21) and c & 2 == 0;
    }

    /// An access of CP15 trapped to Hyp mode (an access function's
    /// CP_ACCESS_TRAP_EL2): HVBAR + 0x14 with QEMU's syndrome -- EC 0x03
    /// for MCR/MRC, 0x04 for MCRR/MRRC, IL, CV and COND AL, the encoding,
    /// Rt (and Rt2) as the instruction at `at` names them, the direction
    /// (syn_cp15_rt_trap, syn_cp15_rrt_trap).
    fn cpTrap(self: *Cpu, at: u32, enc: u32, is64: bool, read: bool) interp.HelperError!u64 {
        var b: [4]u8 = @splat(0);
        self.space.readBytes(at, &b) catch {};
        const w = std.mem.readInt(u32, &b, .little);
        // T32's second halfword holds what A32's bits 15:0 do.
        const lo: u32 = if (self.thumb()) w >> 16 else w & 0xffff;
        const hi: u32 = if (self.thumb()) w & 0xffff else w >> 16;
        var iss: u32 = (1 << 24) | (0xe << 20) | (((lo >> 12) & 0xf) << 5) | @intFromBool(read);
        if (is64) {
            iss |= (((enc >> 12) & 0xf) << 16) | ((hi & 0xf) << 10) | ((enc & 0xf) << 1);
        } else {
            iss |= ((enc & 7) << 17) | (((enc >> 12) & 7) << 14) | (((enc >> 8) & 0xf) << 10) | (((enc >> 4) & 0xf) << 1);
        }
        const ec: u32 = if (is64) EC_CP15_64 else EC_CP15_32;
        self.state.r[15] = at;
        if (self.cfg.fault_log) |fl| {
            fl.print("fault: cp15 trap to hyp at pc=0x{x:0>8}\n", .{at}) catch {};
            fl.flush() catch {};
        }
        if (self.cfg.stop_on_fault) return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        self.takeHyp(.trap, (ec << 26) | HSR_IL | iss, at);
        self.redirect = true;
        self.exc_timed = true;
        return interp.HelperError.Stop;
    }

    /// Is this CP15 encoding the GICv3 CPU interface's (c12, CRm 8-15;
    /// ICC_PMR at c4, c6, 0)?
    fn r52IccReg(op1: u32, crn: u32, crm: u32, op2: u32) bool {
        return (crn == 12 and crm >= 8) or (op1 == 0 and crn == 4 and crm == 6 and op2 == 0);
    }

    /// From EL1 (Non-secure: the R52 has no EL3), does this ICC access go to
    /// Hyp mode (QEMU's gicv3_irqfiq_access, gicv3_dir_access,
    /// gicv3_sgi_access, gicv3_fiq_access, gicv3_irq_access)? ICH_HCR.TC
    /// for the registers of both groups, TDIR (or TC) for DIR, HCR.IMO or
    /// FMO (or TC) for the SGI registers (`k` 0x0cb5 for all three), TALL0
    /// and TALL1 for each group's. `k` is `r52Key`'s.
    fn gicTraps(self: *const Cpu, k: u16) bool {
        if (self.curEl() != 1) return false;
        const g = self.gic orelse return false;
        const h = g.ichHcr();
        const H = gic_mod.Gic.ICH_HCR;
        return switch (k) {
            0x0460, 0x0cb3, 0x0cc4 => h & H.TC != 0,
            0x0cb1 => h & (H.TDIR | H.TC) != 0,
            0x0cb5 => self.hcrEff() & (HCR_IMO | HCR_FMO) != 0 or h & H.TC != 0,
            0x0c80...0x0c87, 0x0cc6 => h & H.TALL0 != 0,
            0x0c90...0x0c93, 0x0cc0...0x0cc3, 0x0cc7 => h & H.TALL1 != 0,
            else => false,
        };
    }

    /// The GICv3 CPU interface through CP15 on the R52 (QEMU's
    /// arm_gicv3_cpuif.c, its AArch32 views): MRC (`write` null) or MCR
    /// of the ICC registers at PL1 and up -- at EL1 under HCR.IMO/FMO the
    /// group's ICV view -- ICC_HSRE and the ICH registers in Hyp mode,
    /// what EL1 traps to Hyp mode (`gicTraps`) taken there; the rest
    /// UNDEFINED. As a64/cpu.zig's iccRead/iccWrite, with the same calls;
    /// ICH_LRn and ICH_LRCn are the low and high halves of the 64-bit list
    /// registers.
    fn r52Icc(self: *Cpu, at: u32, enc: u32, write: ?u32) interp.HelperError!u64 {
        const g = self.gic.?;
        const k = r52Key((enc >> 12) & 7, (enc >> 8) & 0xf, (enc >> 4) & 0xf, enc & 7);
        const el = self.curEl();
        if (el == 0) return self.undefAt(at);
        if ((k >> 12) == 4) {
            if (el != 2) return self.undefAt(at);
            return if (self.ichAccess(g, k, write)) |v| v else self.undefAt(at);
        }
        if ((k >> 12) != 0) return self.undefAt(at);
        // Read-only and write-only registers.
        const ro = switch (k) {
            0x0c80, 0x0c82, 0x0cb3, 0x0cc0, 0x0cc2 => true,
            else => false,
        };
        const wo = k == 0x0c81 or k == 0x0cc1 or k == 0x0cb1;
        const known = switch (k) {
            0x0460, 0x0c80...0x0c84, 0x0c90, 0x0cb1, 0x0cb3, 0x0cc0...0x0cc7 => true,
            else => false,
        };
        if (!known or (ro and write != null) or (wo and write == null)) return self.undefAt(at);
        if (self.gicTraps(k)) return self.cpTrap(at, enc, false, write == null);
        const hcr = self.hcrEff();
        const icv = el == 1;
        const both = icv and hcr & (HCR_IMO | HCR_FMO) != 0;
        const v0 = icv and hcr & HCR_FMO != 0;
        const v1 = icv and hcr & HCR_IMO != 0;
        if (write) |w| {
            const v: u64 = w;
            switch (k) {
                0x0460 => if (both) g.icvSetPmr(v) else g.iccSetPmr(v),
                0x0c81 => if (v0) g.icvEoi(false, v) else g.iccEoi(false, v),
                0x0cc1 => if (v1) g.icvEoi(true, v) else g.iccEoi(true, v),
                0x0c83 => if (v0) g.icvSetBpr(false, v) else g.iccSetBpr(false, v),
                0x0cc3 => if (v1) g.icvSetBpr(true, v) else g.iccSetBpr(true, v),
                // The active priorities are the guest's to write; the
                // virtual ones are ICH_AP0R0/AP1R0.
                0x0c84 => if (v0) g.ichSetApr(false, v) else g.iccSetApr(false, v),
                0x0c90 => if (v1) g.ichSetApr(true, v) else g.iccSetApr(true, v),
                0x0cb1 => if (both) g.icvDir(v) else g.iccDir(v),
                0x0cc4 => if (both) g.icvSetCtlr(v) else g.iccSetCtlr(v),
                0x0cc5 => {}, // SRE: RAO/WI
                0x0cc6 => if (v0) g.icvSetIgrpen(false, v) else g.iccSetIgrpen(false, v),
                0x0cc7 => if (v1) g.icvSetIgrpen(true, v) else g.iccSetIgrpen(true, v),
                else => unreachable,
            }
            return 0;
        }
        return @as(u32, @truncate(switch (k) {
            0x0460 => if (both) g.icvPmr() else g.iccPmr(),
            0x0c80 => if (v0) g.icvAck(false) else g.iccAck(false),
            0x0c82 => if (v0) g.icvHppir(false) else g.iccHppir(false),
            0x0c83 => if (v0) g.icvBpr(false) else g.iccBpr(false),
            0x0c84 => if (v0) g.ichApr(false) else g.iccApr(false),
            0x0c90 => if (v1) g.ichApr(true) else g.iccApr(true),
            0x0cb3 => if (both) g.icvRpr() else g.iccRpr(),
            0x0cc0 => if (v1) g.icvAck(true) else g.iccAck(true),
            0x0cc2 => if (v1) g.icvHppir(true) else g.iccHppir(true),
            0x0cc3 => if (v1) g.icvBpr(true) else g.iccBpr(true),
            0x0cc4 => if (both) g.icvCtlr() else g.iccCtlr(),
            0x0cc5 => 7, // SRE, DFB, DIB
            0x0cc6 => if (v0) g.icvIgrpen(false) else g.iccIgrpen(false),
            0x0cc7 => if (v1) g.icvIgrpen(true) else g.iccIgrpen(true),
            else => unreachable,
        }));
    }

    /// Hyp mode's GIC registers (opc1 4, c12): ICC_HSRE (SRE, DFB, DIB
    /// and Enable: RAO/WI), ICH_AP0R0, ICH_AP1R0, ICH_HCR, ICH_VTR,
    /// ICH_MISR, ICH_EISR, ICH_ELRSR, ICH_VMCR, ICH_LR0-3 and ICH_LRC0-3.
    /// The value read (0 for a write), or null for UNDEFINED.
    fn ichAccess(self: *Cpu, g: *gic_mod.Gic, k: u16, write: ?u32) ?u64 {
        _ = self;
        if (write) |w| {
            const v: u64 = w;
            switch (k) {
                0x4c95 => {},
                0x4c80 => g.ichSetApr(false, v),
                0x4c90 => g.ichSetApr(true, v),
                0x4cb0 => g.ichSetHcr(v),
                0x4cb7 => g.ichSetVmcr(v),
                0x4cc0...0x4cc3 => g.ichSetLr(k & 3, (g.ichLr(k & 3) & ~@as(u64, 0xffff_ffff)) | v),
                0x4ce0...0x4ce3 => g.ichSetLr(k & 3, (g.ichLr(k & 3) & 0xffff_ffff) | (v << 32)),
                else => return null,
            }
            return 0;
        }
        return @as(u32, @truncate(switch (k) {
            0x4c95 => 0xf,
            0x4c80 => g.ichApr(false),
            0x4c90 => g.ichApr(true),
            0x4cb0 => g.ichHcr(),
            0x4cb1 => g.ichVtr(),
            0x4cb2 => g.ichMisr(),
            0x4cb3 => g.ichEisr(),
            0x4cb5 => g.ichElrsr(),
            0x4cb7 => g.ichVmcr(),
            0x4cc0...0x4cc3 => g.ichLr(k & 3),
            0x4ce0...0x4ce3 => g.ichLr(k & 3) >> 32,
            else => return null,
        }));
    }

    /// A Cortex-R52's MRRC (`write` null) or MCRR of `write`: the value
    /// read (0 for a write), or null for UNDEFINED -- QEMU's 64-bit
    /// registers, as tests/firmware/arch/r52's t_cp15 reads them: TTBR0,
    /// TTBR1, PAR and CPUACTLR at EL1 (stored, but CPUACTLR, a constant 0),
    /// HTTBR and VTTBR in Hyp mode alone, PMCCNTR as the PMU's rules.
    fn r52Cp64(self: *Cpu, enc: u32, write: ?u64) ?u64 {
        const c = &self.cp15;
        const el = self.curEl();
        const r: *u64 = switch (r52Key((enc >> 12) & 0xf, 0, enc & 0xf, 0)) {
            0x0020 => &c.ttbr0,
            0x1020 => &c.ttbr1,
            0x0070 => &c.par,
            0x0090 => {
                if (el == 0 and !self.pmuEl0(0x09d0, write != null)) return null;
                if (write) |v| c.pmu.ccntr = v;
                return if (write == null) c.pmu.ccntr else 0;
            },
            0x00f0 => return if (el == 0) null else 0, // CPUACTLR
            0x4020 => &c.hyp.httbr,
            0x6020 => &c.hyp.vttbr,
            else => return null,
        };
        if (el == 0 or ((enc >> 12) & 0xf >= 4 and el != 2)) return null;
        if (write) |v| {
            r.* = v;
            return 0;
        }
        return r.*;
    }

    /// May User mode reach this performance monitors register (QEMU's
    /// pmreg_access and its variants)? PMUSERENR.EN opens them all but
    /// PMINTENSET/CLR (EL1's alone) and PMUSERENR itself (always readable,
    /// never writable); ER opens PMSELR and reading PMXEVCNTR, CR reading
    /// PMCCNTR, SW writing PMSWINC. HDCR's trap bits are not acted on.
    fn pmuEl0(self: *const Cpu, k: u16, write: bool) bool {
        const u = self.cp15.pmu.userenr;
        if (k == 0x09e0) return !write;
        if (k == 0x09e1 or k == 0x09e2) return false;
        if (u & 1 != 0) return true;
        return switch (k) {
            0x09c4 => write and u & 2 != 0,
            0x09c5 => u & 8 != 0,
            0x09d0 => !write and u & 4 != 0,
            0x09d2 => !write and u & 8 != 0,
            else => false,
        };
    }

    /// Is this a performance monitors register (c9, c12-c14; PMCCFILTR)?
    fn pmuReg(k: u16) bool {
        return (k >= 0x09c0 and k <= 0x09c7) or (k >= 0x09d0 and k <= 0x09d2) or (k >= 0x09e0 and k <= 0x09e3) or k == 0x0ef7;
    }

    /// A PMU register's read (as QEMU's readfns): PMCR's N from EL1 or
    /// User mode is HDCR.HPMN (pmcr_read, EL2 being enabled); PMXEVTYPER
    /// with PMSELR.SEL 31 is PMCCFILTR_EL0 whole; no event counter.
    fn pmuRead(self: *const Cpu, k: u16) u32 {
        const p = &self.cp15.pmu;
        return switch (k) {
            0x09c0 => p.pmcr | if (self.curEl() <= 1) (self.cp15.hyp.hdcr & 0x1f) << 11 else 0,
            0x09c1, 0x09c2 => p.cnten,
            0x09c3, 0x09e3 => p.ovs,
            0x09c5 => p.selr,
            0x09d0 => @truncate(p.ccntr),
            0x09d1 => if (p.selr == 31) p.ccfiltr else 0,
            0x09e0 => p.userenr,
            0x09e1, 0x09e2 => p.inten,
            0x0ef7 => p.ccfiltr & PMCCFILTR,
            else => 0, // PMCEID0/1, PMXEVCNTR
        };
    }

    /// ... and its write (QEMU's writefns): PMCR.C zeroes the cycle
    /// counter, the set/clear pairs, PMCCNTR's low word.
    fn pmuWrite(self: *Cpu, k: u16, v: u32) void {
        const p = &self.cp15.pmu;
        switch (k) {
            0x09c0 => {
                if (v & 4 != 0) p.ccntr = 0;
                p.pmcr = (p.pmcr & ~PMCR_WRITABLE) | (v & PMCR_WRITABLE);
            },
            0x09c1 => p.cnten |= v & PMU_C,
            0x09c2 => p.cnten &= ~(v & PMU_C),
            0x09c3 => p.ovs &= ~(v & PMU_C),
            0x09e3 => p.ovs |= v & PMU_C,
            0x09c5 => p.selr = v & 0x1f,
            0x09d0 => p.ccntr = (p.ccntr & ~@as(u64, 0xffff_ffff)) | v,
            0x09d1 => if (p.selr == 31) {
                p.ccfiltr = v & (PMCCFILTR | PMCCFILTR_M);
            },
            0x09e0 => p.userenr = v & 0xf,
            0x09e1 => p.inten |= v & PMU_C,
            0x09e2 => p.inten &= ~(v & PMU_C),
            0x0ef7 => p.ccfiltr = (p.ccfiltr & PMCCFILTR_M) | (v & PMCCFILTR),
            else => {}, // PMSWINC, PMXEVCNTR: no event counters
        }
    }

    /// A Cortex-R52's CP15 register by opc1, CRn, CRm and opc2 as hex
    /// digits.
    fn r52Key(op1: u32, crn: u32, crm: u32, op2: u32) u16 {
        return @intCast((op1 << 12) | (crn << 8) | (crm << 4) | op2);
    }

    /// May the current mode reach this R52 register at all? EL2's (opc1 4,
    /// but the IMPLEMENTATION DEFINED c15 one; c12, c0, 1; ATS12NSO*) from
    /// Hyp mode alone; from User mode TPIDRURW, TPIDRURO to read, the CP15
    /// barriers, and the timer registers CNTKCTL opens.
    fn r52Access(self: *const Cpu, op1: u32, crn: u32, crm: u32, op2: u32, write: bool) bool {
        const k = r52Key(op1, crn, crm, op2);
        const el = self.curEl();
        if ((op1 == 4 and k != 0x4f00) or k == 0x0c01 or (k >= 0x0784 and k <= 0x0787)) return el == 2;
        if (el != 0) return true;
        if (pmuReg(k)) return self.pmuEl0(k, write);
        return switch (k) {
            0x0d02 => true,
            0x0d03 => !write,
            0x0754, 0x07a4, 0x07a5 => write,
            else => crn == 14 and op1 == 0 and self.pl0Timer(crm, op2, write),
        };
    }

    /// Is this a generic timer register of EL1's (c14: CNTFRQ, CNTKCTL,
    /// the physical and virtual TVAL and CTL)?
    fn r52Timer(op1: u32, crn: u32, crm: u32, op2: u32) bool {
        return crn == 14 and op1 == 0 and crm <= 3 and op2 <= 1 and !(crm <= 1 and op2 == 1);
    }

    /// A Cortex-R52's CP15 read (null: UNDEFINED), as QEMU 11's tables
    /// have it -- every encoding tests/firmware/arch/r52's t_cp15 scans.
    /// The generic timer is the A profile's; the performance monitors as
    /// QEMU keeps them (`Pmu`: no event counters, and the cycle counter
    /// does not count -- PLAN.md M33 FT-2's notes).
    fn r52CpRead(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32) ?u32 {
        const c = &self.cp15;
        const h = &c.hyp;
        const m = &self.cfg.model;
        const ids = m.ids.?;
        const k = r52Key(op1, crn, crm, op2);
        if (op1 == 0 and crn == 0 and crm >= 3) return 0; // the unallocated ID space
        if (op1 & 3 == 0 and crn == 6 and crm >= 8) {
            // PRBARn/PRLARn (opc2 bit 1 clear), HPRBARn/HPRLARn.
            if (op2 & 2 != 0) return null;
            const p = c.mpu8.numbered(m.pmsa, m.hregions, op1, crm, op2) orelse return 0;
            return p.*;
        }
        if (r52Timer(op1, crn, crm, op2)) return self.timerRead(op1, crm, op2);
        return switch (k) {
            0x0000, 0x0007 => m.midr,
            0x0001 => m.ctr,
            0x0002, 0x0006 => 0, // TCMTR, REVIDR
            0x0004 => @as(u32, m.pmsa) << 8, // MPUIR
            0x0005 => 0x8000_0000 | (@as(u32, self.cfg.index) +% self.cfg.affinity),
            0x0010 => ids.pfr0,
            0x0011 => ids.pfr1,
            0x0012 => ids.dfr0 & ~@as(u32, 0xf << 24 | 0xf << 16), // PerfMon, MMapTrc: QEMU has no PMU or trace here
            0x0013 => 0, // ID_AFR0
            0x0014...0x0017 => ids.mmfr[op2 - 4],
            0x0020...0x0024 => ids.isar[op2],
            0x0025 => m.isar5,
            0x0026 => m.mmfr4,
            0x0027 => 0, // ID_ISAR6
            0x0100 => self.sctlr,
            0x0101, 0x0103 => 0, // ACTLR, ACTLR2
            0x0102 => c.cpacr,
            0x0112 => 0xc00, // NSACR
            0x0300 => c.dacr,
            0x0500 => c.dfsr,
            0x0501 => c.ifsr,
            0x0510, 0x0511 => 0, // ADFSR, AIFSR
            0x0600 => c.dfar,
            0x0601 => 0,
            0x0602 => c.ifar,
            0x0610, 0x0612, 0x0614, 0x0620 => 0,
            0x0621 => c.mpu8.prselr,
            0x0630 => c.mpu8.selected(false, false).*,
            0x0631 => c.mpu8.selected(false, true).*,
            0x0740 => @truncate(c.par),
            0x0910, 0x0911, 0x0912 => 0, // the TCM region registers
            0x09c0...0x09c3, 0x09c5...0x09c7, 0x09d0...0x09d2, 0x09e0...0x09e3, 0x0ef7 => self.pmuRead(k),
            0x0a20 => c.mair0,
            0x0a21 => c.mair1,
            0x0a30, 0x0a31 => 0, // AMAIR0, AMAIR1
            0x0b00 => 0,
            0x0c00 => c.vbar,
            0x0c01 => 0,
            0x0c10 => self.r52Isr(),
            0x0d00 => h.fcseidr,
            0x0d01 => c.contextidr,
            0x0d02 => c.tpidrurw,
            0x0d03 => c.tpidruro,
            0x0d04 => c.tpidrprw,
            0x0f00, 0x0f01, 0x0f20, 0x0f27 => 0,
            0x1000 => if (c.csselr < 2) ids.ccsidr[c.csselr] else 0, // CCSIDR
            0x1001 => ids.clidr,
            0x1007 => 0, // AIDR
            0x1910, 0x1911, 0x1912 => 0,
            0x1f30 => 0xf000_0000, // CBAR: the GIC's base
            0x1f31, 0x1f32, 0x1f34 => 0,
            0x2000 => c.csselr,
            0x2f00, 0x2f01, 0x2f10, 0x2f11, 0x2f20...0x2f23, 0x2f30, 0x2f31, 0x3f00, 0x3f01 => 0,
            0x4000 => h.vpidr,
            0x4004 => m.hregions, // HMPUIR
            0x4005 => h.vmpidr,
            0x4100 => h.hsctlr,
            0x4101, 0x4103, 0x4117 => 0, // HACTLR, HACTLR2, HACR
            0x4110 => h.hcr,
            0x4111 => h.hdcr,
            0x4112 => h.hcptr,
            0x4113 => h.hstr,
            0x4114 => h.hcr2,
            0x4200 => h.hc2,
            0x4202 => h.htcr,
            0x4212 => h.vtcr,
            0x4510, 0x4511 => 0, // HADFSR, HAIFSR
            0x4520 => h.hsr,
            0x4600 => h.hdfar,
            0x4602 => h.hifar,
            0x4604 => h.hpfar,
            0x4611 => c.mpu8.hprenr(m.hregions),
            0x4621 => c.mpu8.hprselr,
            0x4630 => c.mpu8.selected(true, false).*,
            0x4631 => c.mpu8.selected(true, true).*,
            0x4a20 => h.hmair0,
            0x4a21 => h.hmair1,
            0x4a30, 0x4a31 => 0, // HAMAIR0, HAMAIR1
            0x4c00 => h.hvbar,
            0x4d02 => h.htpidr,
            0x4e10 => if (self.gic != null) h.cnthctl else null,
            0x4e20 => if (self.gic != null) h.cnthp.readTval(self.timerNow()) else null,
            0x4e21 => if (self.gic != null) h.cnthp.readCtl(self.timerNow()) else null,
            0x4f00 => 0,
            else => null,
        };
    }

    /// ISR (isr_read): I and F from the GIC's IRQ and FIQ -- at EL1 under
    /// HCR.IMO/FMO from its virtual interface's -- and A at EL1 under
    /// HCR.AMO for a pending virtual abort (there is no physical SError
    /// source).
    fn r52Isr(self: *const Cpu) u32 {
        const g = self.gic orelse return 0;
        const hcr = if (self.curEl() == 1) self.hcrEff() else 0;
        var v: u32 = 0;
        if (if (hcr & HCR_IMO != 0) self.virqLine() else g.irqOut()) v |= CTL_I;
        if (if (hcr & HCR_FMO != 0) self.vfiqLine() else g.fiqOut()) v |= CTL_F;
        if (hcr & HCR_AMO != 0 and self.vaLine()) v |= CTL_A;
        return v;
    }

    /// ATS1CPR/CPW/CUR/CUW, ATS12NSOPR/PW/UR/UW and ATS1HR/HW on the R52
    /// (QEMU's do_ats_write): the lookup of the regime and stage(s) the
    /// operation names, into PAR's long format, which a PMSAv8 core always
    /// uses -- the page, NS, the region's attributes and shareability, or
    /// the permission fault with S for stage 2. Stage 2's own attributes
    /// are not combined in (PLAN.md M33 FT-2's notes).
    fn r52Ats(self: *Cpu, k: u16, va: u32) void {
        const m = &self.cp15.mpu8;
        const h = &self.cp15.hyp;
        const regions = self.cfg.model.pmsa;
        const hregions = self.cfg.model.hregions;
        const need: u3 = if (k & 1 != 0) pmsa8_mod.W else pmsa8_mod.R;
        var ok: bool = undefined;
        var s2 = false;
        var attr: u8 = undefined;
        var sh: u2 = undefined;
        if (k >= 0x4780) {
            const off = h.hsctlr & pmsa8_mod.SCTLR_M == 0;
            ok = (m.lookup(hregions, .el2, va, h.hsctlr, off, false) orelse 0) & need != 0;
            attr, sh = m.attrs(hregions, .el2, va, off, (@as(u64, h.hmair1) << 32) | h.hmair0);
        } else {
            const off = self.sctlr & pmsa8_mod.SCTLR_M == 0 or h.hcr & HCR_DC != 0;
            ok = (m.lookup(regions, .el10, va, self.sctlr, off, k & 2 != 0) orelse 0) & need != 0;
            attr, sh = m.attrs(regions, .el10, va, off, (@as(u64, self.cp15.mair1) << 32) | self.cp15.mair0);
            if (ok and k >= 0x0784 and h.hcr & (HCR_VM | HCR_DC) != 0) {
                ok = (m.lookup(hregions, .stage2, va, h.hsctlr, false, false) orelse 0) & need != 0;
                s2 = !ok;
            }
        }
        var par: u64 = 1 << 11;
        if (ok) {
            // par_el1_shareability: Device and Normal Non-cacheable are 0b10.
            const share: u64 = if (attr & 0xf0 == 0 or attr == 0x44 or attr == 0x40) 2 else sh;
            par |= (va & 0xffff_f000) | (1 << 9) | (share << 7) | (@as(u64, attr) << 56);
        } else {
            par |= 1 | (pmsa8_mod.FS_PERMISSION << 1);
            if (s2) par |= 1 << 9;
        }
        self.cp15.par = par;
    }

    /// The write side (false: UNDEFINED). What changes an MPU's answer --
    /// a region, SCTLR, HSCTLR, HCR's VM or DC -- flushes what was decided
    /// with it.
    fn r52CpWrite(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32, v: u32) bool {
        const c = &self.cp15;
        const h = &c.hyp;
        const m = &self.cfg.model;
        const k = r52Key(op1, crn, crm, op2);
        if (op1 & 3 == 0 and crn == 6 and crm >= 8) {
            if (op2 & 2 != 0) return false;
            if (c.mpu8.numbered(m.pmsa, m.hregions, op1, crm, op2)) |p| {
                p.* = v;
                self.pmsaChanged();
            }
            return true;
        }
        if (r52Timer(op1, crn, crm, op2)) {
            // CNTFRQ is Hyp mode's to write.
            if (crm == 0 and self.curEl() != 2) return false;
            self.timerWrite(op1, crm, op2, v);
            return true;
        }
        switch (k) {
            0x0100 => {
                self.sctlr = v;
                self.syncUnalign();
                self.pmsaChanged();
            },
            0x0102 => c.cpacr = v,
            0x0300 => c.dacr = v,
            0x0500 => c.dfsr = v,
            0x0501 => c.ifsr = v,
            0x0600 => c.dfar = v,
            0x0602 => c.ifar = v,
            0x0621 => if (v < m.pmsa) {
                c.mpu8.prselr = v;
            },
            0x0630, 0x0631 => {
                c.mpu8.selected(false, k == 0x0631).* = v;
                self.pmsaChanged();
            },
            0x0740 => c.par = v,
            0x0a20 => c.mair0 = v,
            0x0a21 => c.mair1 = v,
            0x0c00 => c.vbar = v & ~@as(u32, 0x1f),
            0x0d00 => h.fcseidr = v,
            0x0d01 => c.contextidr = v,
            0x0d02 => c.tpidrurw = v,
            0x0d03 => c.tpidruro = v,
            0x0d04 => c.tpidrprw = v,
            0x2000 => c.csselr = v & 0xf,
            0x4000 => h.vpidr = v,
            0x4005 => h.vmpidr = v,
            0x4100 => {
                h.hsctlr = v;
                self.syncUnalign();
                self.pmsaChanged();
            },
            0x4110 => {
                if ((h.hcr ^ v) & (HCR_VM | HCR_DC) != 0) self.pmsaChanged();
                h.hcr = v & 0xfff7_ffff;
                // VI and VF are interrupt lines; IMO, FMO and TGE route.
                self.exit_request = true;
            },
            0x4111 => h.hdcr = v,
            0x4112 => h.hcptr = v,
            0x4113 => h.hstr = v,
            0x4114 => h.hcr2 = v & 3,
            0x4200 => h.hc2 = v,
            0x4202 => h.htcr = v,
            0x4212 => h.vtcr = v,
            0x4520 => h.hsr = v,
            0x4600 => h.hdfar = v,
            0x4602 => h.hifar = v,
            0x4604 => h.hpfar = v,
            0x4611 => {
                c.mpu8.setHprenr(m.hregions, v);
                self.pmsaChanged();
            },
            0x4621 => if (v < m.hregions) {
                c.mpu8.hprselr = v;
            },
            0x4630, 0x4631 => {
                c.mpu8.selected(true, k == 0x4631).* = v;
                self.pmsaChanged();
            },
            0x4a20 => h.hmair0 = v,
            0x4a21 => h.hmair1 = v,
            0x4c00 => h.hvbar = v & ~@as(u32, 0x1f),
            0x4d02 => h.htpidr = v,
            // CNTHCTL keeps QEMU's valid mask (gt_cnthctl_write, no ECV or
            // RME); the Hyp timer as the others (gt_hyp_*_write).
            0x4e10, 0x4e20, 0x4e21 => {
                if (self.gic == null) return false;
                const now = self.timerNow();
                switch (k) {
                    0x4e10 => h.cnthctl = v & 0xfff,
                    0x4e20 => h.cnthp.writeTval(now, v),
                    else => h.cnthp.writeCtl(v),
                }
                self.updateTimer(self.last_retired);
            },
            // RAZ/WI: auxiliary control and fault status, the TCM regions,
            // the IMPLEMENTATION DEFINED ones; and the operations
            // -- caches, branch predictors, barriers, TLBs (nothing to
            // keep), address translation (PLAN.md M33 FT-2's notes).
            0x0101, 0x0103, 0x0510, 0x0511, 0x0601, 0x0610, 0x0612, 0x0614, 0x0620 => {},
            0x09c0...0x09c5, 0x09d0...0x09d2, 0x09e0...0x09e3, 0x0ef7 => self.pmuWrite(k, v),
            0x0910...0x0912 => {},
            0x0a30, 0x0a31, 0x0b00, 0x0f00, 0x0f01, 0x1910...0x1912, 0x1f31, 0x1f32, 0x1f34 => {},
            0x2f00, 0x2f01, 0x2f10, 0x2f11, 0x2f20, 0x2f21, 0x2f30, 0x2f31 => {},
            0x4101, 0x4103, 0x4117, 0x4510, 0x4511, 0x4a30, 0x4a31 => {},
            0x0704, 0x0710, 0x0716, 0x0750, 0x0751, 0x0754, 0x0756, 0x0757, 0x0761, 0x0762 => {},
            0x0780...0x0787, 0x4780, 0x4781 => self.r52Ats(k, v),
            0x07a1, 0x07a2, 0x07a4, 0x07a5, 0x07b1, 0x07d1, 0x07e1, 0x07e2 => {},
            0x0835, 0x0837, 0x0850...0x0852, 0x0860...0x0862, 0x0870...0x0873, 0x0875, 0x0877 => {},
            0x4801, 0x4805, 0x4830, 0x4831, 0x4834, 0x4835, 0x4841, 0x4845, 0x4870, 0x4871, 0x4874, 0x4875 => {},
            else => return false,
        }
        return true;
    }

    /// The write side (false: UNDEFINED).
    fn pmsaCpWrite(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32, v: u32) bool {
        const c = &self.cp15;
        const regions = self.cfg.model.pmsa;
        if (op1 != 0 and !(crn == 0 and op1 == 2)) return false;
        switch (crn) {
            0 => {
                if (op1 != 2 or crm != 0 or op2 != 0) return false;
                c.csselr = v & 0xf;
            },
            1 => {
                if (crm != 0) return false;
                switch (op2) {
                    0 => {
                        // Kept as written, as QEMU's sctlr_write.
                        const old = self.sctlr;
                        self.sctlr = v;
                        self.syncUnalign();
                        const bits: u32 = pmsa_mod.SCTLR_M | (1 << 1) | pmsa_mod.SCTLR_V | pmsa_mod.SCTLR_BR | (1 << 25) | (1 << 30);
                        if ((old ^ v) & bits != 0) self.pmsaChanged();
                    },
                    1 => {}, // ACTLR: a constant
                    2 => c.cpacr = if (self.cfg.model.fpu != null) (v | 0xc000_0000) & 0xc0f0_0000 else 0,
                    else => return false,
                }
            },
            3 => {
                if (crm != 0 or op2 != 0) return false;
                c.dacr = v;
            },
            5 => switch (crm) {
                0 => switch (op2) {
                    0 => c.dfsr = v,
                    1 => c.ifsr = v,
                    else => return false,
                },
                1 => if (op2 > 1) return false,
                else => return false,
            },
            6 => switch (crm) {
                0 => switch (op2) {
                    0 => c.dfar = v,
                    1 => {},
                    2 => c.ifar = v,
                    else => return false,
                },
                1 => switch (op2) {
                    0, 2, 4 => {
                        c.mpu.writeRegion(regions, op2, v);
                        self.pmsaChanged();
                    },
                    else => return false,
                },
                2 => {
                    if (op2 != 0) return false;
                    c.mpu.writeRgnr(regions, v);
                },
                else => return false,
            },
            7 => switch (crm) {
                // The old WFI (a NOP on v7), the cache and branch
                // predictor maintenance, and the barriers: nothing here.
                0 => if (op2 != 4) return false,
                1 => if (op2 != 0 and op2 != 6) return false,
                5 => if (op2 != 0 and op2 != 1 and op2 != 4 and op2 != 6 and op2 != 7) return false,
                6 => if (op2 != 1 and op2 != 2) return false,
                10 => if (op2 != 1 and op2 != 2 and op2 != 4 and op2 != 5) return false,
                11 => if (op2 != 1) return false,
                13 => if (op2 != 1) return false,
                14 => if (op2 != 1 and op2 != 2) return false,
                4 => {
                    if (op2 != 0) return false;
                    c.par = v & 0xffff_f6ff;
                },
                8 => {
                    if (op2 > 3) return false;
                    self.pmsaAts(op2, v);
                },
                else => return false,
            },
            // TLB maintenance: no TLB to keep (the fast path follows the MPU).
            8 => switch (crm) {
                5, 6 => if (op2 > 2) return false,
                7 => if (op2 > 3) return false,
                else => return false,
            },
            9 => switch (crm) {
                1 => if (op2 > 1) return false,
                12, 13, 14 => {},
                else => return false,
            },
            10 => {
                if (crm != 2 or op2 > 1) return false;
                if (op2 == 0) c.prrr = v else c.nmrr = v;
            },
            12 => {
                if (crm != 0 or op2 != 0) return false;
                c.vbar = v & ~@as(u32, 0x1f);
            },
            13 => {
                if (crm != 0) return false;
                switch (op2) {
                    0 => {}, // FCSEIDR: PLAN.md M33 FT-2's notes
                    1 => c.contextidr = v,
                    2 => c.tpidrurw = v,
                    3 => c.tpidruro = v,
                    4 => c.tpidrprw = v,
                    else => return false,
                }
            },
            15 => if (crm != 5 or op2 != 0) return false, // DCACHE_INVAL
            else => return false,
        }
        return true;
    }

    fn undefAt(self: *Cpu, at: u32) interp.HelperError!u64 {
        self.state.r[15] = at;
        return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// LR_und for an UNDEFINED instruction at `at`: +4 in ARM state, +2 in
    /// Thumb whatever the instruction's length (QEMU's EXCP_UDEF offset; a
    /// 32-bit T32 one got +4 before PLAN.md M30 CV-3's fuzzer found it).
    fn undefLr(self: *const Cpu, at: u32) u32 {
        return at +% @as(u32, if (self.thumb()) 2 else 4);
    }

    /// Helpers only the M profile has: an A-profile block never calls them.
    fn hNeon(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const x: u32 = @truncate(args[0]);
        return decode.neon.exec(x, &self.state.fp, &self.state.fpscr, @truncate(args[1])) catch {
            // The decoder only lets defined encodings through.
            return self.stopWith(.{ .lifter_error = self.state.r[15] });
        };
    }

    fn hFpCheck(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.fpReady()) return 0;
        const at: u32 = @truncate(args[0]);
        return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// May VMRS/VMSR reach `reg` now? FPSCR needs the FPU on; FPSID, MVFR0/1
    /// and FPEXC need only CPACR's grant and privilege.
    fn fpSysOk(self: *const Cpu, reg: u64) bool {
        if (!self.fpAccess()) return false;
        if (reg == 1) return self.state.fpexc & (1 << 30) != 0;
        if (self.curMode() == MODE_USR) return false;
        return switch (reg) {
            0, 6, 7, 8 => true,
            5 => self.cfg.model.arch == .v8a, // MVFR2
            else => false,
        };
    }

    fn hVmrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[1]);
        if (!self.fpSysOk(args[0])) return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        const m = &self.cfg.model;
        return switch (args[0]) {
            0 => m.fpsid,
            1 => self.state.fpscr,
            5 => m.mvfr2,
            6 => m.mvfr1,
            7 => m.mvfr0,
            8 => self.state.fpexc,
            else => 0,
        };
    }

    fn hVmsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[2]);
        if (!self.fpSysOk(args[0])) return self.raise(.undef, self.undefLr(at), at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        const v: u32 = @truncate(args[1]);
        switch (args[0]) {
            // NZCV, QC, AHP, DN, FZ, RMode and the cumulative flags; no
            // short vectors and no trapped exceptions on these cores; FZ16
            // with FEAT_FP16 (`max`).
            1 => self.state.fpscr = v & (0xffc0_009f | @as(u32, if (self.cfg.model.fpu != null and self.cfg.model.fpu.?.max) 0x0008_0000 else 0)),
            8 => self.state.fpexc = v & 0x4000_0000,
            else => {},
        }
        return 0;
    }

    fn hNotA(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    pub const helper_table = blk: {
        const impl = .{
            .bx_write_pc = hBxWritePc,
            .undefined_insn = hUndefined,
            .svc = hSvc,
            .wfi = hWfi,
            .idle = hIdle,
            .bkpt = hBkpt,
            .mrs = hNotA,
            .msr = hNotA,
            .cps = hCps,
            .div0 = hDiv0,
            .fp_check = hFpCheck,
            .vmrs = hVmrs,
            .vmsr = hVmsr,
            .tt = hNotA,
            .sg = hNotA,
            .bxns = hNotA,
            .blxns = hNotA,
            .stack_limit = hNotA,
            .sec_fetch = hNotA,
            .vlsm = hNotA,
            .exc_return = hExcReturn,
            .user_get = hUserGet,
            .user_set = hUserSet,
            .clock_sync = hClockSync,
            .cp_read = hCpRead,
            .cp_write = hCpWrite,
            .cp_read64 = hCpRead64,
            .cp_write64 = hCpWrite64,
            .psr_read = hPsrRead,
            .psr_write = hPsrWrite,
            .hvc = hHvc,
            .neon = hNeon,
            .setend = hSetend,
            .banked_sp = hBankedSp,
            .banked_sp_set = hBankedSpSet,
            .rfe = hRfe,
            .yield = hYield,
            .crc32 = lift.crc32Helper,
        };
        const ids = std.enums.values(HelperId);
        var t: [ids.len]interp.Helper = undefined;
        for (ids) |id| t[@intFromEnum(id)] = @field(impl, @tagName(id));
        break :blk t;
    };

    /// Which helper a trace calls at a boundary it swallowed.
    pub fn clockSyncHelper() u64 {
        return @intFromEnum(lift.HelperId.clock_sync);
    }

    /// CPS: set or clear the A, I and F masks, and optionally change
    /// mode (DDI 0406, B9.3.1). Nothing at all in User mode, which is
    /// what makes it safe for a guest to use unconditionally.
    fn hCps(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.curMode() == MODE_USR) return 0;
        const mask: u32 = @truncate(args[0]);
        const set = args[1] != 0;
        var ctl = self.state.ctl;
        if (mask & 4 != 0) ctl = if (set) ctl | CTL_A else ctl & ~CTL_A;
        if (mask & 2 != 0) ctl = if (set) ctl | CTL_I else ctl & ~CTL_I;
        if (mask & 1 != 0) ctl = if (set) ctl | CTL_F else ctl & ~CTL_F;
        self.state.ctl = ctl;
        const m: u32 = @truncate(args[2]);
        if (m & 0x100 != 0) {
            const want: u5 = @truncate(m & 0x1f);
            if (self.modeSwitchOk(want, true)) self.setMode(want);
        }
        return 0;
    }
};

test "two cores on qemu-rr: an Inner Shareable TLBI reaches the other core's TLB and kicks no core" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.schedule = .qemu_rr;
    const cfg = Config{ .model = Model.named("cortex-a15").?, .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 }, .cpus = 2 };
    const c0 = try Cpu.create(gpa, &space, cfg);
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    const Kicks = struct {
        n: u32 = 0,
        fn f(ctx: *anyopaque, at: u64, core: ?u8) void {
            _ = at;
            _ = core;
            const k: *@This() = @ptrCast(@alignCast(ctx));
            k.n += 1;
        }
    };
    var kicks: Kicks = .{};
    space.kick_hook = .{ .ctx = &kicks, .func = Kicks.f };
    c1.remap = 0;
    // TLBIMVAAIS (c8, c3, 3), as v7wbi_flush_kern_tlb_range issues per page.
    c0.cp15Write(0, 8, 3, 3, 0xc000_1000, 0);
    try std.testing.expectEqual(@as(u2, 3), c1.remap);
    try std.testing.expectEqual(@as(u32, 0), kicks.n);
}

test "two cores on qemu-rr-icount: an Inner Shareable TLBI kicks every core, as QEMU 11's async_safe_run_on_cpu (PLAN.md M30 EX-4)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.schedule = .qemu_rr_icount;
    const cfg = Config{ .model = Model.named("cortex-a15").?, .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 }, .cpus = 2, .exact_time = true };
    const c0 = try Cpu.create(gpa, &space, cfg);
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    const Kicks = struct {
        n: u32 = 0,
        fn f(ctx: *anyopaque, at: u64, core: ?u8) void {
            _ = at;
            _ = core;
            const k: *@This() = @ptrCast(@alignCast(ctx));
            k.n += 1;
        }
    };
    var kicks: Kicks = .{};
    space.kick_hook = .{ .ctx = &kicks, .func = Kicks.f };
    c0.cp15Write(0, 8, 3, 3, 0xc000_1000, 0);
    try std.testing.expectEqual(@as(u32, 1), kicks.n);
    // The local form kicks nothing.
    c0.cp15Write(0, 8, 7, 3, 0xc000_1000, 0);
    try std.testing.expectEqual(@as(u32, 1), kicks.n);
}

test "WFE, SEV and SEVL as QEMU 11's helpers: an event taken, the monitor, a halt woken by another core's SEV (PLAN.md M30 EX-4)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.schedule = .qemu_rr_icount;
    try space.addRam("ram", 0x4000_0000, 0x10000);
    const cfg = Config{ .model = Model.named("cortex-a15").?, .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 }, .cpus = 2, .psci = true };
    const c0 = try Cpu.create(gpa, &space, cfg);
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    _ = c0.resetAt(0x4000_0000);
    _ = c1.resetAt(0x4000_0000);
    c1.sleeping = .awake;
    const hint = struct {
        fn f(c: *Cpu, h: u64) void {
            _ = Cpu.hYield(c, &.{ 0x4000_0100, h }) catch unreachable;
        }
    }.f;
    // SEV sets every core's event register; WFE takes it and goes on.
    hint(c0, 4);
    try std.testing.expect(c0.event_reg and c1.event_reg);
    hint(c1, 2);
    try std.testing.expect(c1.sleeping == .awake and !c1.event_reg);
    // No event: WFE halts, and only an event (or an interrupt) is work.
    hint(c1, 2);
    try std.testing.expect(c1.sleeping == .wfe);
    try std.testing.expect(!c1.hasWork(0));
    hint(c0, 4);
    try std.testing.expect(c1.hasWork(0));
    // With the exclusive monitor set WFE goes on.
    c0.event_reg = false;
    c0.monitor.valid = true;
    hint(c0, 2);
    try std.testing.expect(c0.sleeping == .awake);
    // SEVL: this core's register only. YIELD on several cores ends the turn.
    c0.monitor.clear();
    c1.event_reg = false;
    hint(c0, 5);
    try std.testing.expect(c0.event_reg and !c1.event_reg);
    hint(c0, 1);
    try std.testing.expect(c0.takeYield());
}

test "the A32 generic timer on exact time: QEMU's timer list -- an IMASK change re-arms nothing, a masked timer is still a deadline (PLAN.md M30 EX-4)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.schedule = .qemu_rr_icount;
    const cfg = Config{ .model = Model.named("cortex-a15").?, .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 }, .cpus = 2, .exact_time = true };
    const c0 = try Cpu.create(gpa, &space, cfg);
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    const Rec = struct {
        n: u32 = 0,
        at: u64 = 0,
        fn hook(ctx: *anyopaque, at: u64, core: ?u8) void {
            _ = core;
            const r: *@This() = @ptrCast(@alignCast(ctx));
            r.n += 1;
            r.at = at;
        }
    };
    var rec: Rec = .{};
    space.deadline_hook = .{ .ctx = &rec, .func = Rec.hook };
    c0.last_retired = 1000;
    c0.timerWrite(0, 3, 1, 1); // CNTV_CTL enable: CVAL 0, met -- no deadline
    c0.timerWrite(0, 3, 0, 500); // CNTV_TVAL: armed for 1001 + 500
    try std.testing.expectEqual(@as(u32, 1), rec.n);
    try std.testing.expectEqual(@as(u64, 1501), rec.at);
    // CNTV_TVAL reads at the instruction's own count.
    try std.testing.expectEqual(@as(u32, 500), c0.timerRead(0, 3, 0));
    c0.timerWrite(0, 3, 1, 3); // IMASK: gt_ctl_write recalculates only on ENABLE
    c0.timerWrite(0, 3, 1, 1);
    try std.testing.expectEqual(@as(u32, 1), rec.n);
    c0.timerWrite(0, 3, 1, 3);
    try std.testing.expectEqual(@as(u64, 1501), c0.nextDue());
    // The physical timer after the virtual: armed later, so not the head.
    c0.timerWrite(0, 2, 1, 1);
    c0.timerWrite(0, 2, 0, 900);
    try std.testing.expectEqual(@as(u32, 1), rec.n);
}

test "the Cortex-A15's identification registers and ACTLR are QEMU's (PLAN.md M30 EX-4)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-a15").?, .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 } });
    defer c.destroy(gpa);
    try std.testing.expectEqual(@as(u64, 0x0210_2211), c.cp15Read(0, 0, 1, 7)); // ID_MMFR3: TLB maintenance broadcast
    try std.testing.expectEqual(@as(u64, 0x0001_0001), c.cp15Read(0, 0, 1, 1)); // ID_PFR1
    c.cp15.csselr = 2;
    try std.testing.expectEqual(@as(u64, 0x711f_e07a), c.cp15Read(1, 0, 0, 0)); // CCSIDR, L2
    c.cp15Write(0, 1, 0, 1, 0x40, 0); // ACTLR.SMP: ignored
    try std.testing.expectEqual(@as(u64, 0), c.cp15Read(0, 1, 0, 1));
}

test "the Cortex-R5F: QEMU's IDs and resets, and every access through its PMSAv7 MPU (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r5f").?, .high_vectors = true, .affinity = 4 });
    defer c.destroy(gpa);
    _ = c.resetAt(0x10_0000);
    try std.testing.expectEqual(@as(?u32, 0xc000_0004), c.pmsaCpRead(0, 0, 0, 5)); // MPIDR: U, CPU index 4
    try std.testing.expectEqual(@as(?u32, 0x1000), c.pmsaCpRead(0, 0, 0, 4)); // MPUIR: 16 regions
    try std.testing.expectEqual(@as(?u32, 0x2000), c.pmsaCpRead(0, 1, 0, 0)); // SCTLR: V alone
    try std.testing.expectEqual(@as(?u32, 0xc000_0000), c.pmsaCpRead(0, 1, 0, 2)); // CPACR
    try std.testing.expectEqual(@as(?u32, null), c.pmsaCpRead(0, 2, 0, 0)); // no TTBR0
    try std.testing.expect(!c.pmsaCpWrite(0, 0, 0, 4, 0)); // MPUIR is read-only
    // MPU off: the default map; 0x80000000 up is execute-never.
    const mmu = space.mmu.?;
    try std.testing.expectEqual(@as(u64, 0x9000_0000), try mmu.translate(mmu.ctx, 0x9000_0000, .write, false));
    try std.testing.expectError(error.Translation, mmu.translate(mmu.ctx, 0x9000_0000, .fetch, false));
    try std.testing.expectEqual(@as(u6, pmsa_mod.FS_PERMISSION), c.mmu_fault.fs);
    // Region 0, 4 KiB at 0x1000 privileged read-only; the MPU on, no BR:
    // a background fault outside it, a permission fault on a write in it.
    try std.testing.expect(c.pmsaCpWrite(0, 6, 2, 0, 0));
    try std.testing.expect(c.pmsaCpWrite(0, 6, 1, 0, 0x1000));
    try std.testing.expect(c.pmsaCpWrite(0, 6, 1, 4, 5 << 8));
    try std.testing.expect(c.pmsaCpWrite(0, 6, 1, 2, (11 << 1) | 1));
    try std.testing.expect(c.pmsaCpWrite(0, 1, 0, 0, 0x2001));
    try std.testing.expectEqual(@as(u64, 0x1004), try mmu.translate(mmu.ctx, 0x1004, .read, false));
    try std.testing.expectError(error.Translation, mmu.translate(mmu.ctx, 0x1004, .write, false));
    try std.testing.expectEqual(@as(u6, pmsa_mod.FS_PERMISSION), c.mmu_fault.fs);
    try std.testing.expectError(error.Translation, mmu.translate(mmu.ctx, 0x2000, .read, false));
    try std.testing.expectEqual(@as(u6, pmsa_mod.FS_BACKGROUND), c.mmu_fault.fs);
    // ATS1CPR into PAR: the page and NS.
    try std.testing.expect(c.pmsaCpWrite(0, 7, 8, 0, 0x1234));
    try std.testing.expectEqual(@as(?u32, 0x1200), c.pmsaCpRead(0, 7, 4, 0));
}

test "the Cortex-R52: a fault's level is the fault's own -- an alignment fault after a stage-2 refusal is EL1's, Hyp's LDRT refused by stage 2 is EC 0x25 (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").? });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const mmu = space.mmu.?;
    // SVC mode, EL1's MPU off, HCR.VM with no EL2 region: stage 2 refuses
    // everything -- here a fetch, as lifting a block asks.
    c.setMode(MODE_SVC);
    c.cp15.hyp.hcr = HCR_VM;
    try std.testing.expectError(error.Translation, mmu.translate(mmu.ctx, 0x2800_2040, .fetch, false));
    try std.testing.expect(c.mmu_fault.stage2);
    // Then an unaligned load (checked before any lookup): EL1's data
    // abort, DFSR the long format's alignment fault, not Hyp's.
    _ = c.onMemFault(.{ .kind = .read, .va = 0x2800_0001, .pa = null, .pc = 0x2800_2030, .err = error.Unaligned });
    try std.testing.expectEqual(MODE_ABT, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x221), c.cp15.dfsr);
    try std.testing.expectEqual(@as(u32, 0), c.cp15.hyp.hsr);
    // A stage-2 refusal from SVC mode: Hyp, EC 0x24 (from below).
    c.setMode(MODE_SVC);
    try std.testing.expectError(error.Translation, mmu.translate(mmu.ctx, 0x2800_8000, .read, false));
    _ = c.onMemFault(.{ .kind = .read, .va = 0x2800_8000, .pa = null, .pc = 0x2000_0100, .err = error.Translation });
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x24), c.cp15.hyp.hsr >> 26);
    // In Hyp mode, LDRT (User's regime, so stage 2 applies) refused by
    // stage 2: Hyp's own abort, EC 0x25, HPFAR set.
    c.cp15.hyp.hpfar = 0;
    try std.testing.expectError(error.Translation, mmu.translate(mmu.ctx, 0x2800_9000, .read, true));
    try std.testing.expect(c.mmu_fault.stage2);
    _ = c.onMemFault(.{ .kind = .read, .va = 0x2800_9000, .pa = null, .pc = 0x2000_0200, .err = error.Translation });
    try std.testing.expectEqual(@as(u32, 0x9600_000c), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u32, 0x0028_0090), c.cp15.hyp.hpfar);
}

test "the Cortex-R52's GICv3 and timers: CNTHCTL, the Hyp timer on PPI 26, ISR, the ICC registers, the traps to Hyp mode (PLAN.md M33 FT-2 stage 3)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").?, .gic = .{ .v3 = true, .dist = 0xf000_0000, .cpu = 0xf010_0000, .irqs = 128 } });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const g = c.gic.?;
    try std.testing.expectEqual(@as(u16, 128), g.nirq);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(?u32, 3), c.r52CpRead(4, 14, 1, 0)); // CNTHCTL
    // The Hyp timer, PPI 26 as group 1 through the redistributor.
    try space.store(0xf000_0000, 4, .little, 2); // GICD_CTLR: EnableGrp1
    try space.store(0xf011_0080, 4, .little, 1 << 26); // GICR_IGROUPR0
    try space.store(0xf011_0100, 4, .little, 1 << 26); // GICR_ISENABLER0
    try std.testing.expectEqual(@as(u64, 0), try c.r52Icc(0x2000_0000, 0x000f_0cc7, 1)); // ICC_IGRPEN1
    try std.testing.expectEqual(@as(u64, 0), try c.r52Icc(0x2000_0000, 0x000f_0460, 0xff)); // ICC_PMR
    c.last_retired = 100;
    try std.testing.expect(c.r52CpWrite(4, 14, 2, 0, 10)); // CNTHP_TVAL
    try std.testing.expect(c.r52CpWrite(4, 14, 2, 1, 1)); // CNTHP_CTL: enabled
    try std.testing.expectEqual(@as(?u64, 110), c.timersDue(100));
    try std.testing.expect(!g.inputLevel(gic_mod.PPI_HYP_TIMER));
    c.updateTimer(110);
    try std.testing.expect(g.inputLevel(gic_mod.PPI_HYP_TIMER));
    try std.testing.expectEqual(@as(?u32, CTL_I), c.r52CpRead(0, 12, 1, 0)); // ISR
    try std.testing.expectEqual(@as(u64, 26), try c.r52Icc(0x2000_0000, 0x000f_0cc2, null)); // ICC_HPPIR1
    try std.testing.expectEqual(@as(u64, 26), try c.r52Icc(0x2000_0000, 0x000f_0cc0, null)); // ICC_IAR1
    try std.testing.expectEqual(@as(?u32, 0), c.r52CpRead(0, 12, 1, 0)); // active: not signalled
    try std.testing.expectEqual(@as(u64, 0), try c.r52Icc(0x2000_0000, 0x000f_0cc1, 26)); // ICC_EOIR1
    // From SVC mode with CNTHCTL 0, MRRC CNTPCT goes to Hyp mode: EC 0x04,
    // IL, CV, COND AL, CRm 14, a read.
    try std.testing.expect(c.r52CpWrite(4, 14, 1, 0, 0));
    c.cp15.hyp.hvbar = 0x2000_1000;
    c.setMode(MODE_SVC);
    try std.testing.expectError(error.Stop, c.r52Cp64Gt(0x2000_0040, 0x000f_000e, null));
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x13e0_001d), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u32, 0x2000_0040), c.cp15.hyp.elr);
    try std.testing.expectEqual(@as(u32, 0x2000_1014), c.state.r[15]);
    // An SGI written from EL1 under HCR.IMO: EC 0x04, CRm 12, a write.
    c.cp15.hyp.hcr = HCR_IMO;
    c.setMode(MODE_SVC);
    try std.testing.expectError(error.Stop, c.r52Cp64Gt(0x2000_0080, 0x000f_000c, 1 << 24));
    try std.testing.expectEqual(@as(u32, 0x13e0_0018), c.cp15.hyp.hsr);
    // In Hyp mode the same write is the SGI's (INTID 1, this core).
    try space.store(0xf011_0080, 4, .little, 0xffff);
    try space.store(0xf011_0100, 4, .little, 1 << 1);
    try std.testing.expectEqual(@as(u64, 0), try c.r52Cp64Gt(0x2000_0080, 0x000f_000c, (1 << 24) | 1));
    try std.testing.expectEqual(@as(u64, 1), g.iccHppir(true));
}

test "the Cortex-R52's interrupts as QEMU's target_el_table: Hyp mode takes one whatever HCR.IMO, masked by CPSR.I; from SVC mode IMO routes it to Hyp mode past CPSR.I (PLAN.md M33 FT-2 stage 3)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").? });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const Nop = struct {
        fn f(_: *anyopaque) void {}
    };
    var dummy: u8 = 0;
    const settle: emu.engine.Settle = .{ .ctx = &dummy, .func = Nop.f };
    c.cp15.hyp.hvbar = 0x2000_1000;
    c.cp15.vbar = 0x2000_2000;
    // Hyp mode, IMO clear: masked by I, then taken at HVBAR + 0x18.
    c.state.ctl |= CTL_I;
    c.hypInterrupts(true, false, settle);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_0000), c.state.r[15]);
    c.state.ctl &= ~CTL_I;
    c.hypInterrupts(true, false, settle);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_1018), c.state.r[15]);
    // SVC mode, I set, IMO set: Hyp mode's.
    c.setMode(MODE_SVC);
    c.state.ctl |= CTL_I;
    c.cp15.hyp.hcr = HCR_IMO;
    c.state.r[15] = 0x2000_0100;
    c.hypInterrupts(true, false, settle);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_1018), c.state.r[15]);
}

test "the Cortex-R52's HCR.TGE routes IRQ and FIQ as IMO and FMO do (QEMU's arm_hcr_el2_eff): from User mode to Hyp mode past CPSR's masks (PLAN.md M33 FT-2 stage 3 C's proofreading)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").? });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const Nop = struct {
        fn f(_: *anyopaque) void {}
    };
    var dummy: u8 = 0;
    const settle: emu.engine.Settle = .{ .ctx = &dummy, .func = Nop.f };
    c.cp15.hyp.hvbar = 0x2000_1000;
    c.cp15.vbar = 0x2000_2000;
    c.cp15.hyp.hcr = HCR_TGE;
    try std.testing.expectEqual(HCR_TGE | HCR_IMO | HCR_FMO | HCR_AMO, c.hcrEff());
    c.setMode(MODE_USR);
    c.state.ctl |= CTL_I | CTL_F;
    c.state.r[15] = 0x2000_0100;
    c.hypInterrupts(false, true, settle);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_101c), c.state.r[15]);
}

test "the Cortex-R52's virtual interrupts (QEMU's arm_cpu_exec_interrupt): HCR.VI under IMO is EL1's IRQ, masked by CPSR.I, never Hyp mode's, gone under TGE; ISR and WFI see it (PLAN.md M33 FT-2, virtual interrupts)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").?, .gic = .{ .v3 = true, .dist = 0xf000_0000, .cpu = 0xf010_0000, .irqs = 128 } });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const Nop = struct {
        fn f(_: *anyopaque) void {}
    };
    var dummy: u8 = 0;
    const settle: emu.engine.Settle = .{ .ctx = &dummy, .func = Nop.f };
    c.cp15.hyp.hvbar = 0x2000_1000;
    c.cp15.vbar = 0x2000_2000;
    c.cp15.hyp.hcr = HCR_IMO | HCR_FMO | HCR_VI;
    // Hyp mode, unmasked: a virtual interrupt is not Hyp mode's.
    c.state.ctl &= ~(CTL_I | CTL_F);
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_0000), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0), c.r52Isr());
    // SVC mode: masked by CPSR.I (ISR shows it), then EL1's IRQ vector.
    c.setMode(MODE_SVC);
    c.state.ctl |= CTL_I;
    c.state.r[15] = 0x2000_0100;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_SVC, c.curMode());
    try std.testing.expectEqual(CTL_I, c.r52Isr());
    c.sleeping = .wfi;
    try std.testing.expect(c.hasWork(0));
    c.sleeping = .awake;
    c.state.ctl &= ~CTL_I;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_IRQ, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_2018), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x2000_0104), c.state.r[14]);
    // HCR.VF, the FIQ; without FMO it is not taken.
    c.setMode(MODE_SVC);
    c.state.ctl &= ~(CTL_I | CTL_F);
    c.state.r[15] = 0x2000_0100;
    c.cp15.hyp.hcr = HCR_IMO | HCR_VF;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_SVC, c.curMode());
    c.cp15.hyp.hcr = HCR_FMO | HCR_VF;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_FIQ, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_201c), c.state.r[15]);
    // TGE takes VI and VF away.
    c.setMode(MODE_USR);
    c.state.ctl &= ~(CTL_I | CTL_F);
    c.state.r[15] = 0x2000_0100;
    c.cp15.hyp.hcr = HCR_TGE | HCR_VI | HCR_VF;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_USR, c.curMode());
    try std.testing.expect(!c.virqLine() and !c.vfiqLine());
}

test "the Cortex-R52's virtual abort (QEMU's EXCP_VSERR): HCR.VA under AMO is EL1's data abort, masked by CPSR.A, cleared by being taken, never Hyp mode's or under TGE; ISR.A and WFI see it (PLAN.md M33 FT-2's proofreading)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").?, .gic = .{ .v3 = true, .dist = 0xf000_0000, .cpu = 0xf010_0000, .irqs = 128 } });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const Nop = struct {
        fn f(_: *anyopaque) void {}
    };
    var dummy: u8 = 0;
    const settle: emu.engine.Settle = .{ .ctx = &dummy, .func = Nop.f };
    c.cp15.vbar = 0x2000_2000;
    c.cp15.hyp.hcr = HCR_AMO | HCR_VA;
    // Hyp mode, A open: not taken, not in ISR.
    c.state.ctl &= ~CTL_A;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0), c.r52Isr());
    // SVC mode, masked: pending in ISR, wakes WFI.
    c.setMode(MODE_SVC);
    c.state.ctl |= CTL_A;
    c.state.r[15] = 0x2000_0100;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_SVC, c.curMode());
    try std.testing.expectEqual(CTL_A, c.r52Isr());
    c.sleeping = .wfi;
    try std.testing.expect(c.hasWork(0));
    c.sleeping = .awake;
    // Under TGE: never.
    c.cp15.hyp.hcr |= HCR_TGE;
    c.state.ctl &= ~CTL_A;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_SVC, c.curMode());
    c.cp15.hyp.hcr &= ~HCR_TGE;
    // Open: the data abort vector, DFSR an asynchronous external abort
    // in the long format, LR the next instruction + 8, VA gone.
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_ABT, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_2010), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x2000_0108), c.state.r[14]);
    try std.testing.expectEqual(@as(u32, 0x211), c.cp15.dfsr);
    try std.testing.expectEqual(HCR_AMO, c.cp15.hyp.hcr);
    // Without AMO: never, and not in ISR.
    c.setMode(MODE_SVC);
    c.state.ctl &= ~CTL_A;
    c.cp15.hyp.hcr = HCR_VA;
    c.hypInterrupts(false, false, settle);
    try std.testing.expectEqual(MODE_SVC, c.curMode());
    try std.testing.expectEqual(@as(u32, 0), c.r52Isr());
}

test "a PC that is not a multiple of four in ARM state is a PC alignment fault (QEMU's arm_tr_translate_insn): EL1's prefetch abort with IFSR alignment, Hyp mode's with EC 0x22 (PLAN.md M33 FT-2's proofreading)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").?, .gic = .{ .v3 = true, .dist = 0xf000_0000, .cpu = 0xf010_0000, .irqs = 128 } });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    const Nop = struct {
        fn f(_: *anyopaque) void {}
    };
    var dummy: u8 = 0;
    const settle: emu.engine.Settle = .{ .ctx = &dummy, .func = Nop.f };
    c.cp15.hyp.hvbar = 0x2000_1000;
    c.cp15.vbar = 0x2000_2000;
    // BX keeps bit 1 and asks for the boundary; bit 0 is Thumb, no fault.
    c.exit_request = false;
    c.bxWritePc(0x2800_0002);
    try std.testing.expectEqual(@as(u32, 0x2800_0002), c.state.r[15]);
    try std.testing.expect(c.exit_request);
    // Hyp mode: HVBAR + 0x0c, HSR EC 0x22 with IL, HIFAR and ELR the PC.
    try std.testing.expect(c.beforeBlock(&space, 0, settle) == null);
    try std.testing.expectEqual(@as(u32, 0x2000_100c), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x8a00_0000), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u32, 0x2800_0002), c.cp15.hyp.hifar);
    try std.testing.expectEqual(@as(u32, 0x2800_0002), c.cp15.hyp.elr);
    // SVC mode: EL1's prefetch abort, IFSR the long format's alignment
    // fault, IFAR the PC, LR the PC + 4.
    c.setMode(MODE_SVC);
    c.bxWritePc(0x2800_0006);
    try std.testing.expect(c.beforeBlock(&space, 0, settle) == null);
    try std.testing.expectEqual(MODE_ABT, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_200c), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x221), c.cp15.ifsr);
    try std.testing.expectEqual(@as(u32, 0x2800_0006), c.cp15.ifar);
    try std.testing.expectEqual(@as(u32, 0x2800_000a), c.state.r[14]);
    // Under HCR.TGE: Hyp mode's trap vector. With exact time the fault
    // takes one instruction's (QEMU's icount has its block), which the
    // engine collects; without, none.
    try std.testing.expectEqual(@as(u64, 0), c.takeExtraTicks());
    c.cfg.exact_time = true;
    c.setMode(MODE_SVC);
    c.cp15.hyp.hcr = HCR_TGE;
    c.bxWritePc(0x2800_0002);
    try std.testing.expect(c.beforeBlock(&space, 100, settle) == null);
    try std.testing.expectEqual(@as(u32, 0x2000_1014), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x8a00_0000), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u64, 101), c.last_retired);
    try std.testing.expectEqual(@as(u64, 1), c.takeExtraTicks());
    try std.testing.expectEqual(@as(u64, 0), c.takeExtraTicks());
    // Thumb: bit 1 is an address.
    c.bxWritePc(0x2800_0003);
    try std.testing.expectEqual(@as(u32, 0x2800_0002), c.state.r[15]);
    try std.testing.expect(c.state.ctl & CTL_T != 0);
}

test "the Cortex-R52's HCR.TGE (QEMU's raise_exception): what EL1 would take -- SVC, UNDEFINED, an abort -- goes to Hyp mode's trap vector with its syndrome, from SVC mode and from User mode (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-r52").?, .gic = .{ .v3 = true, .dist = 0xf000_0000, .cpu = 0xf010_0000, .irqs = 128 } });
    defer c.destroy(gpa);
    _ = c.resetAt(0x2000_0000);
    c.cp15.hyp.hvbar = 0x2000_1000;
    c.cp15.vbar = 0x2000_2000;
    c.cp15.hyp.hcr = HCR_TGE | HCR_HCD | HCR_VI;
    try std.testing.expectEqual(HCR_TGE | HCR_IMO | HCR_FMO | HCR_AMO, c.hcrEff());
    // SVC #5 in User mode: the trap vector, syn_aa32_svc, ELR_hyp the
    // next instruction.
    c.setMode(MODE_USR);
    c.state.r[15] = 0x2000_0104;
    _ = try Cpu.hSvc(c, &.{ 0x2000_0100, 5 });
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_1014), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x4600_0005), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u32, 0x2000_0104), c.cp15.hyp.elr);
    try std.testing.expectEqual(MODE_USR, @as(u5, @truncate(c.state.spsr)));
    // UNDEFINED in SVC mode: uncategorized, ELR_hyp the instruction.
    c.setMode(MODE_SVC);
    c.state.r[15] = 0x2000_0200;
    try std.testing.expectError(interp.HelperError.Stop, Cpu.hUndefined(c, &.{ 0x2000_0200, 0xe7f0_00f0 }));
    try std.testing.expectEqual(MODE_HYP, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_1014), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0x0200_0000), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u32, 0x2000_0200), c.cp15.hyp.elr);
    // An alignment fault: a data abort's syndrome as EL1 would have had
    // it -- "same EL" from SVC mode, "lower EL" from User mode -- HDFAR
    // set, DFSR and DFAR left.
    c.setMode(MODE_SVC);
    try std.testing.expect(c.onMemFault(.{ .kind = .read, .va = 0x2800_0101, .pa = null, .pc = 0x2000_0300, .err = error.Unaligned }) == null);
    try std.testing.expectEqual(@as(u32, 0x9600_0021), c.cp15.hyp.hsr);
    try std.testing.expectEqual(@as(u32, 0x2800_0101), c.cp15.hyp.hdfar);
    try std.testing.expectEqual(@as(u32, 0), c.cp15.dfsr);
    c.setMode(MODE_USR);
    try std.testing.expect(c.onMemFault(.{ .kind = .write, .va = 0x2800_0101, .pa = null, .pc = 0x2000_0300, .err = error.Unaligned }) == null);
    try std.testing.expectEqual(@as(u32, 0x9200_0061), c.cp15.hyp.hsr);
    // Without TGE they are EL1's.
    c.cp15.hyp.hcr = 0;
    c.setMode(MODE_USR);
    c.state.r[15] = 0x2000_0104;
    _ = try Cpu.hSvc(c, &.{ 0x2000_0100, 5 });
    try std.testing.expectEqual(MODE_SVC, c.curMode());
    try std.testing.expectEqual(@as(u32, 0x2000_2008), c.state.r[15]);
}

test "two Cortex-R52s (QEMU's mps3-an536 -smp 2): both start at the entry in Hyp mode with no PSCI, each with its MPIDR, VMPIDR, MPU registers and redistributor frame (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    space.schedule = .qemu_rr_icount;
    const cfg = Config{ .model = Model.named("cortex-r52").?, .gic = .{ .v3 = true, .dist = 0xf000_0000, .cpu = 0xf010_0000, .irqs = 128 }, .cpus = 2 };
    const c0 = try Cpu.create(gpa, &space, cfg);
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    _ = c0.resetAt(0x2000_0000);
    _ = c1.resetAt(0x2000_0000);
    for ([_]*Cpu{ c0, c1 }, 0..) |c, i| {
        try std.testing.expect(c.sleeping == .awake);
        try std.testing.expectEqual(MODE_HYP, c.curMode());
        try std.testing.expectEqual(@as(u32, 0x2000_0000), c.state.r[15]);
        try std.testing.expectEqual(@as(u32, 0x8000_0000 | @as(u32, @intCast(i))), c.mpidr());
        try std.testing.expectEqual(@as(u32, 0x8000_0000 | @as(u32, @intCast(i))), c.cp15.hyp.vmpidr);
    }
    // Each core's MPU is its own.
    c1.setMode(MODE_HYP);
    _ = c1.r52CpWrite(0, 6, 2, 1, 3);
    _ = c1.r52CpWrite(0, 6, 3, 0, 0x3100_0000);
    _ = c0.r52CpWrite(0, 6, 2, 1, 3);
    try std.testing.expectEqual(@as(?u32, 0), c0.r52CpRead(0, 6, 3, 0));
    try std.testing.expectEqual(@as(?u32, 0x3100_0000), c1.r52CpRead(0, 6, 3, 0));
    // An SGI from core 0's ICC_SGI1R to core 1 (target list bit 1).
    const g0 = c0.gic.?;
    const g1 = c1.gic.?;
    try std.testing.expect(g0 != g1);
    // Each core's redistributor frame: GICR_TYPER's processor number and
    // affinity, Last on the second (QEMU's 0xf0100000 + 0x20000 n).
    try std.testing.expectEqual(@as(u64, 0x0100_0000), try space.load(0xf010_0008, 4, .little));
    try std.testing.expectEqual(@as(u64, 0), try space.load(0xf010_000c, 4, .little));
    try std.testing.expectEqual(@as(u64, 0x0100_0110), try space.load(0xf012_0008, 4, .little));
    try std.testing.expectEqual(@as(u64, 1), try space.load(0xf012_000c, 4, .little));
    try space.store(0xf000_0000, 4, .little, 2); // GICD_CTLR: EnableGrp1
    // SGI 5 group 1 and enabled in core 1's frame only.
    try space.store(0xf013_0080, 4, .little, 1 << 5); // GICR_IGROUPR0
    try space.store(0xf013_0100, 4, .little, 1 << 5); // GICR_ISENABLER0
    try std.testing.expectEqual(@as(u64, 0), try space.load(0xf011_0100, 4, .little) & (1 << 5));
    g0.iccSetPmr(0xff);
    g1.iccSetPmr(0xff);
    g0.iccSetIgrpen(true, 1);
    g1.iccSetIgrpen(true, 1);
    // ICC_SGI1R from core 0: INTID 5, target list bit 1.
    g0.iccSgi((5 << 24) | (1 << 1), true);
    try std.testing.expect(!g0.irqOut());
    try std.testing.expect(g1.irqOut());
    try std.testing.expectEqual(@as(u64, 1 << 5), try space.load(0xf013_0200, 4, .little) & (1 << 5)); // GICR_ISPENDR0
    try std.testing.expectEqual(@as(u64, SPURIOUS_ID), g0.iccAck(true));
    try std.testing.expectEqual(@as(u64, 5), g1.iccAck(true));
    g1.iccEoi(true, 5);
    try std.testing.expect(!g1.irqOut());
    // To itself (target list bit 0) it is core 0's own frame's.
    g0.iccSgi((5 << 24) | (1 << 0), true);
    try std.testing.expect(!g1.irqOut());
}

const SPURIOUS_ID: u32 = 1023;

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Cpu.snap.check();
}
