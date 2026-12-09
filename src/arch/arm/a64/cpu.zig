//! The AArch64 CPU (ARMv8-A, PLAN.md M12.4 part 5): register state, the
//! exception model, the system registers, and the engine interface; the
//! MMU, timer and GIC as the steps land.
//!
//! By default EL1 and EL0 only, as QEMU's `virt` gives a guest without
//! `virtualization=on` or `secure=on`: HVC is PSCI (when the machine says
//! so) and otherwise UNDEFINED, SMC is UNDEFINED. With `el_max` 2 or 3
//! (PLAN.md M20, EL3-1) the core has EL2, and EL3 with the two Security
//! states (SCR_EL3.NS): SMC goes to EL3, HVC to EL2, and exceptions are
//! routed as the architecture says (SCR_EL3, HCR_EL2) to the EL they
//! target, at its VBAR_ELx, with its ESR, FAR, ELR and SPSR (DDI 0487, D1).
//! The stack pointer the guest sees is `State.sp`; SP_EL0 to SP_EL3 are
//! banked here and swapped as the EL and SPSel change. The physical
//! address space is one: QEMU's secure-only regions are ordinary memory.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../../ir.zig");
const interp = ir.interp;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");
const mmu_mod = @import("mmu.zig");
const advsimd = @import("advsimd.zig");
const crypto = @import("crypto.zig");
// The GIC and the generic timer are the ARMv7-A core's: the same devices,
// the timer's registers system registers here instead of CP15.
const gic_mod = @import("../a/gic.zig");
const timer_mod = @import("../a/timer.zig");
const sysreg = lift.sysreg;
// AArch32 at EL0: the 32-bit profiles' lifter, run on this core's state.
const a32_lift = @import("../common/lift.zig");
const a32_neon = @import("../common/neon.zig");

pub const HelperId = lift.HelperId;

/// The state the IR sees. X0-X30, the current stack pointer (SP_EL0 or
/// SP_EL1, by SPSel; the other is banked in the CPU), the PC, NZCV as four
/// 0/1 words, PSTATE's EL, SPSel and DAIF, and the SIMD&FP registers with
/// FPCR/FPSR (used from A64-5): Q<n> is `v[2n]` (low half) and `v[2n+1]`,
/// so a trace's schema entries stay 8 bytes wide.
pub const State = extern struct {
    x: [31]u64 = @splat(0),
    sp: u64 = 0,
    pc: u64 = 0,
    nf: u32 = 0,
    zf: u32 = 0,
    cf: u32 = 0,
    vf: u32 = 0,
    /// CurrentEL.EL (0 or 1).
    el: u32 = 1,
    /// PSTATE.SP: 0 SP_EL0, 1 SP_ELx.
    spsel: u32 = 1,
    /// PSTATE.{D,A,I,F} in bits 3:0 (DAIF's bits 9:6).
    daif: u32 = 0xf,
    fpcr: u32 = 0,
    fpsr: u32 = 0,
    v: [64]u64 = @splat(0),
    // AArch32 at EL0 (PLAN.md M25 EL-2). r0-r14 are the low words of
    // x0-x14 and r15 the low word of `pc` (`aa32_layout`), NZCV the flags
    // above, D0-D31 the halves of V0-V15; what AArch64 has no place for is
    // here, meaningful only while `aa32` is set.
    /// PSTATE.nRW: 1 while the core runs AArch32 at EL0.
    aa32: u32 = 0,
    /// The rest of the CPSR: M[4:0] (0x10, User), T (5), E (9), IL (20).
    /// NZCV, Q, GE, IT and A/I/F live in their own fields.
    cpsr_ctl: u32 = 0,
    /// Thumb-2 ITSTATE, Q, GE[3:0] and FPSCR (FPSR and FPCR's AArch32
    /// view: split into them on the way out to AArch64).
    itstate: u32 = 0,
    qf: u32 = 0,
    ge: u32 = 0,
    fpscr: u32 = 0,
};

/// The shared A32/T32 lifter's view of the same state, for AArch32 at EL0.
const aa32_layout = a32_lift.Layout{
    .r = @offsetOf(State, "x"),
    .stride = 8,
    .pc = @offsetOf(State, "pc"),
    .nf = @offsetOf(State, "nf"),
    .zf = @offsetOf(State, "zf"),
    .cf = @offsetOf(State, "cf"),
    .vf = @offsetOf(State, "vf"),
    .itstate = @offsetOf(State, "itstate"),
    .qf = @offsetOf(State, "qf"),
    .ge = @offsetOf(State, "ge"),
    .fp = @offsetOf(State, "v"),
    .fpscr = @offsetOf(State, "fpscr"),
    .sp_align = false,
};

const layout = lift.Layout{
    .x = @offsetOf(State, "x"),
    .sp = @offsetOf(State, "sp"),
    .pc = @offsetOf(State, "pc"),
    .nf = @offsetOf(State, "nf"),
    .zf = @offsetOf(State, "zf"),
    .cf = @offsetOf(State, "cf"),
    .vf = @offsetOf(State, "vf"),
    .v = @offsetOf(State, "v"),
    .fpcr = @offsetOf(State, "fpcr"),
    .fpsr = @offsetOf(State, "fpsr"),
};

/// What differs between the cores ladybug models: the ID registers, with
/// QEMU's values for the core (target/arm/cpu64.c), the EL2 and EL3 fields
/// of ID_AA64PFR0 cleared as QEMU clears them on `virt` without either.
pub const Model = struct {
    midr: u64,
    /// REVIDR_EL1 (QEMU's cpu->revidr: 0x100 on the A53, 0 on the A57).
    revidr: u64 = 0,
    ctr: u64,
    sctlr_reset: u64,
    aa64pfr0: u64 = 0x0000_0022,
    aa64dfr0: u64 = 0x1030_5106,
    aa64isar0: u64 = 0x0001_1120,
    aa64mmfr0: u64,
    clidr: u64 = 0x0a20_0023,
    ccsidr: [3]u64,
    /// DCZID_EL0.BS: DC ZVA zeroes 4 << BS bytes.
    dcz_bs: u6 = 4,
    /// PMCR_EL0 at reset: IMP Arm, the core's IDCODE, 6 counters.
    pmcr: u64 = 0x4105_3000,
    /// AArch32 (EL0) decodes what QEMU's `-cpu max` adds to it
    /// (aa32_max_features: FP16, RDM, DotProd, FHM, BF16, I8MM, FCMA,
    /// JSCVT, SB; PLAN.md M30 CV-3).
    aa32_max: bool = false,

    pub fn named(name: []const u8) ?Model {
        const eql = std.mem.eql;
        if (eql(u8, name, "cortex-a53")) return .{
            .revidr = 0x100,
            .midr = 0x410f_d034,
            .ctr = 0x8444_8004,
            .sctlr_reset = 0x00c5_0838,
            .aa64mmfr0 = 0x0000_1122,
            .ccsidr = .{ 0x700f_e01a, 0x201f_e00a, 0x707f_e07a },
        };
        if (eql(u8, name, "cortex-a57")) return .{
            .midr = 0x411f_d070,
            .ctr = 0x8444_c004,
            .sctlr_reset = 0x00c5_0838,
            .aa64mmfr0 = 0x0000_1124,
            .pmcr = 0x4101_3000,
            .ccsidr = .{ 0x701f_e00a, 0x201f_e012, 0x70ff_e07a },
        };
        // QEMU's `-cpu max` as far as this core goes (PLAN.md M30 CV-3):
        // the A57 in AArch64 -- none of max's later AArch64 features, and
        // the A57's ID registers -- with max's AArch32 additions at EL0.
        if (eql(u8, name, "max")) {
            var m = named("cortex-a57").?;
            m.aa32_max = true;
            return m;
        }
        return null;
    }

    pub const known = "cortex-a53, cortex-a57, max";
};

pub const Config = struct {
    model: Model,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
    /// HVC is answered by PSCI firmware, as QEMU's virt does for a guest
    /// with no EL2 of its own; otherwise HVC is UNDEFINED.
    psci: bool = false,
    /// A GICv2 in the core (distributor and CPU interface), which the
    /// generic timer's PPIs and every peripheral's line go to.
    /// The GIC: a GICv2's distributor and CPU interface, or with `v3` a
    /// GICv3's distributor and this core's redistributor (`cpu`), whose
    /// CPU interface is the ICC_* system registers.
    gic: ?struct { v3: bool = false, dist: u32, cpu: u32 } = null,
    /// Text traces carry the SIMD&FP registers, FPCR and FPSR too (the
    /// machine file names an "fpu").
    trace_fp: bool = false,
    /// A Linux boot: at reset x0 = the device tree's address (x1-x3 zero).
    linux_dtb: ?u64 = null,
    /// The highest exception level, which reset enters: 1 (QEMU's plain
    /// virt), 2 (`virtualization=on`) or 3 (`secure=on`, Secure). With 2 or
    /// 3 and `psci`, PSCI is QEMU's SMC conduit, as virt has it then.
    el_max: u2 = 1,
    /// Time as QEMU's icount keeps it (the machine's "timebase"): a timer
    /// deadline inside a block stops it on its instruction, and a memory
    /// fault takes no time.
    exact_time: bool = false,
    /// This core's number (MPIDR_EL1's Aff0), of `cpus` (PLAN.md M19).
    /// Core 0 owns the GIC and starts; the others start powered off, for
    /// PSCI CPU_ON.
    index: u8 = 0,
    cpus: u8 = 1,
};

/// The EL1 and EL0 system registers the core keeps: core state (in a
/// snapshot), reached only through MRS/MSR.
pub const Sys = extern struct {
    sctlr: u64 = 0,
    actlr: u64 = 0,
    cpacr: u64 = 0,
    ttbr0: u64 = 0,
    ttbr1: u64 = 0,
    tcr: u64 = 0,
    mair: u64 = 0,
    amair: u64 = 0,
    vbar: u64 = 0,
    esr: u64 = 0,
    far: u64 = 0,
    elr: u64 = 0,
    spsr: u64 = 0,
    afsr0: u64 = 0,
    afsr1: u64 = 0,
    par: u64 = 0,
    contextidr: u64 = 0,
    tpidr_el1: u64 = 0,
    tpidr_el0: u64 = 0,
    tpidrro_el0: u64 = 0,
    csselr: u64 = 0,
    /// The generic timer, CNTKCTL_EL1 included (as `kctl`).
    timer: timer_mod.Timer = .{},
    mdscr: u64 = 0,
    mdccint: u64 = 0,
    oslsr: u64 = 0xa, // OSLK set out of reset (OSLM 0b10)
    pmuserenr: u64 = 0,
    pmcr: u64 = 0x4105_3000, // IMP Arm, 6 counters, as QEMU's A53
    pmcntenset: u64 = 0,
    pmintenset: u64 = 0,
    pmovsset: u64 = 0,
    pmselr: u64 = 0,
    pmccfiltr: u64 = 0,
    pmccntr: u64 = 0,
    disr: u64 = 0,
    // EL2 (`el_max` 2 or 3).
    sctlr2: u64 = 0,
    actlr2: u64 = 0,
    hcr: u64 = 0,
    mdcr2: u64 = 0,
    cptr2: u64 = 0,
    hstr: u64 = 0,
    hacr: u64 = 0,
    ttbr0_2: u64 = 0,
    tcr2: u64 = 0,
    vttbr: u64 = 0,
    vtcr: u64 = 0,
    esr2: u64 = 0,
    far2: u64 = 0,
    hpfar: u64 = 0,
    elr2: u64 = 0,
    spsr2: u64 = 0,
    afsr0_2: u64 = 0,
    afsr1_2: u64 = 0,
    mair2: u64 = 0,
    amair2: u64 = 0,
    vbar2: u64 = 0,
    tpidr2: u64 = 0,
    vpidr: u64 = 0,
    vmpidr: u64 = 0,
    /// The AArch32 registers EL2 keeps for an AArch32 EL1 (which this core
    /// has not): DACR32, IFSR32, FPEXC32, and SPSR_irq/abt/und/fiq. Kept.
    dacr32: u64 = 0,
    ifsr32: u64 = 0,
    fpexc32: u64 = 0,
    spsr_aa32: [4]u64 = @splat(0),
    /// CNTHCTL_EL2: QEMU resets it to EL1PCEN and EL1PCTEN (3).
    cnthctl: u64 = 3,
    /// The EL2 physical timer (CNTHP_*).
    cnthp: timer_mod.Channel = .{},
    // EL3 (`el_max` 3).
    sctlr3: u64 = 0,
    actlr3: u64 = 0,
    scr: u64 = 0,
    sder32: u64 = 0,
    cptr3: u64 = 0,
    mdcr3: u64 = 0,
    ttbr0_3: u64 = 0,
    tcr3: u64 = 0,
    esr3: u64 = 0,
    far3: u64 = 0,
    elr3: u64 = 0,
    spsr3: u64 = 0,
    afsr0_3: u64 = 0,
    afsr1_3: u64 = 0,
    mair3: u64 = 0,
    amair3: u64 = 0,
    vbar3: u64 = 0,
    tpidr3: u64 = 0,
    /// The secure physical timer (CNTPS_*).
    cntps: timer_mod.Channel = .{},
};

/// HCR_EL2's bits the core acts on.
const HCR = struct {
    const VM: u64 = 1 << 0;
    const FMO: u64 = 1 << 3;
    const IMO: u64 = 1 << 4;
    const AMO: u64 = 1 << 5;
    const VF: u64 = 1 << 6;
    const VI: u64 = 1 << 7;
    const VSE: u64 = 1 << 8;
    const DC: u64 = 1 << 12;
    const TWI: u64 = 1 << 13;
    const TWE: u64 = 1 << 14;
    const TID1: u64 = 1 << 16;
    const TID2: u64 = 1 << 17;
    const TID3: u64 = 1 << 18;
    const TSC: u64 = 1 << 19;
    const TIDCP: u64 = 1 << 20;
    const TACR: u64 = 1 << 21;
    const TSW: u64 = 1 << 22;
    const TPCP: u64 = 1 << 23;
    const TPU: u64 = 1 << 24;
    const TVM: u64 = 1 << 26;
    const TRVM: u64 = 1 << 30;
    const TGE: u64 = 1 << 27;
    const RW: u64 = 1 << 31;
    const HCD: u64 = 1 << 29;
};

/// SCR_EL3's.
const SCR = struct {
    const NS: u64 = 1 << 0;
    const IRQ: u64 = 1 << 1;
    const FIQ: u64 = 1 << 2;
    const EA: u64 = 1 << 3;
    const SMD: u64 = 1 << 7;
    const HCE: u64 = 1 << 8;
    const RW: u64 = 1 << 10;
    const ST: u64 = 1 << 11;
    const TWI: u64 = 1 << 12;
    const TWE: u64 = 1 << 13;
};

/// SCTLR_ELx's MTE bits (ITFSB, TCF0, TCF, ATA0, ATA), RES0 on a core
/// without MTE, as QEMU's sctlr_write clears them; SCTLR_EL3 has no TCF0
/// or ATA0.
const SCTLR_MTE: u64 = (1 << 37) | (3 << 38) | (3 << 40) | (1 << 42) | (1 << 43);
const SCTLR_MTE3: u64 = (1 << 37) | (3 << 40) | (1 << 43);

/// MPIDR_EL1: one CPU, affinity 0 (and VMPIDR_EL2's reset).
const MPIDR: u64 = 0x8000_0000;

/// The exception classes ladybug raises (ESR_ELx.EC).
const EC = struct {
    const unknown: u6 = 0x00;
    const wfx: u6 = 0x01;
    const fp: u6 = 0x07;
    const svc64: u6 = 0x15;
    const hvc64: u6 = 0x16;
    const smc64: u6 = 0x17;
    const sysreg_trap: u6 = 0x18;
    const illegal_state: u6 = 0x0e;
    const iabt_lower: u6 = 0x20;
    const iabt_same: u6 = 0x21;
    const pc_align: u6 = 0x22;
    const dabt_lower: u6 = 0x24;
    const dabt_same: u6 = 0x25;
    const sp_align: u6 = 0x26;
    const brk: u6 = 0x3c;
};

/// The four vector entries in each group.
const Vector = enum(u2) { sync, irq, fiq, serror };

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    sys: Sys = .{},
    /// The stack pointers not currently in `state.sp`.
    sp_el0: u64 = 0,
    sp_el1: u64 = 0,
    sp_el2: u64 = 0,
    sp_el3: u64 = 0,
    /// The last helper-raised exception takes its time (`exceptionTimed`).
    exc_timed: bool = false,
    /// PSTATE.IL: an illegal exception return happened, and the next
    /// instruction is an Illegal State exception (`lift.MODE_IL`).
    il: bool = false,
    /// The translation regime and Security state translation was last set
    /// up for (`regimeKey`): when it changes, what translation caches goes.
    regime: u8 = 0,
    clock_hook: ?emu.engine.ClockHook = null,
    stop: ?Stop = null,
    redirect: bool = false,
    trace_events: ?emu.trace.EventSink = null,
    /// Awake, in WFI, in WFE, or (one of several cores) powered off.
    sleeping: enum { awake, wfi, off, wfe } = .awake,
    /// The event register (SEV, SEVL, the event stream; PLAN.md M29 EX-1,
    /// one core too since M31 EX-6) and, while in WFE with the event stream on, when its
    /// timer fires (QEMU's wfxt_timer), on the machine clock.
    event_reg: bool = false,
    wfe_due: ?u64 = null,
    sleep_pc: u64 = 0,
    monitor: interp.Monitor = .{},
    /// The second doubleword LDXP of two X registers read (`hExclHi`).
    excl_hi: u64 = 0,
    /// Several cores: YIELD or WFE ran (`takeYield`), and a PSCI CPU_ON
    /// waiting to power this core on (QEMU's queued CPU work).
    yielded: bool = false,
    pending_on: ?PowerOn = null,
    /// Every core of a machine with several, core 0's to own.
    peers: ?*Peers = null,
    /// Unaligned single accesses fault: SCTLR_EL1.A, or the MMU off (every
    /// data access is then to Device memory, where they always fault).
    unalign_trap: bool = true,
    exit_request: bool = false,
    last_retired: u64 = 0,
    /// Every translated block goes (reset, a restored snapshot): polled by
    /// the engine.
    tb_flush: bool = false,
    /// The translation epoch of each half (bit 55 of the VA), for the
    /// engine's `codeEpochs`: it changes whenever what the half translates
    /// to may have, and the engine then checks that half's blocks again.
    /// The lower half's belongs to its context -- TTBR0's table and the
    /// ASID -- so going back to a context nothing has touched since (no
    /// TLBI, no TCR or SCTLR write: a valid translation cannot change
    /// without one) gets its old epoch back, and its blocks need no check.
    /// Linux swaps TTBR0 to an empty table and back on every kernel entry
    /// and exit.
    epochs: [2]u32 = .{ 1, 2 },
    /// What the engine last read (`codeEpochs`): a block boundary where
    /// they differ is not a quiet one.
    epochs_polled: [2]u32 = .{ 0, 0 },
    epoch_next: u32 = 3,
    lower_gen: u32 = 0,
    lower_ctx: [8]LowerCtx = @splat(.{}),
    lower_ctx_next: u3 = 0,
    /// The translation cache. Not snapshotted: it caches what the tables
    /// say, and a restore flushes it.
    mmu_tlb: mmu_mod.Tlb = .{},
    /// Why the last translation failed, for ESR's DFSC/IFSC.
    mmu_fault: mmu_mod.Fault = .{},
    gic: ?*gic_mod.Gic = null,

    pub const PowerOn = struct { entry: u64, context: u64 };

    pub const Peers = struct {
        cpus: [AddressSpace.max_cores]*Cpu = undefined,
        n: u8 = 1,
    };

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        pending_on: ?PowerOn,
        yielded: bool,
        state: State,
        sys: Sys,
        sp_el0: u64,
        sp_el1: u64,
        sp_el2: u64,
        sp_el3: u64,
        il: bool,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u64,
        event_reg: bool,
        wfe_due: ?u64,
        monitor: interp.Monitor,
        unalign_trap: bool,
        exit_request: bool,
        last_retired: u64,
        /// The GIC's registers (its `notify` is the core's own).
        gic: ?[@sizeOf(gic_mod.Gic)]u8,
    };

    /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig), and
    /// every field that is not snapshot state, with why.
    pub const snap = emu.snapcopy.Copy(Cpu, Core, .{
        // The GIC's registers, as canonical bytes.
        .custom = &.{"gic"},
        .not_state = &.{
            // Configuration and wiring, the same before and after.
            "space",
            "cfg",
            "clock_hook",
            "trace_events",
            "peers",
            // Re-derived by `afterRestore` (`regimeKey`).
            "regime",
            // An engine poll, set by `afterRestore`.
            "tb_flush",
            // The translation epochs and the lower half's contexts: what
            // the engine's block checks are keyed by, not guest state (the
            // session checks every block again after a restore).
            "epochs",
            "epochs_polled",
            "epoch_next",
            "lower_gen",
            "lower_ctx",
            "lower_ctx_next",
            // The translation cache, flushed by `afterRestore`.
            "mmu_tlb",
            // Raised by a helper and consumed before the next block: the
            // fault a translation failed with, the stop, the redirect, an
            // exception's timing.
            "mmu_fault",
            "stop",
            "redirect",
            "exc_timed",
            // LDXP's second doubleword, which STXP compares. Guest state
            // between the two, and not in `Core`: a snapshot between them
            // loses it (PLAN.md M32 ST-9, a layout change left for a
            // decision; the test "snapshot: excl_hi ..." below).
            "excl_hi",
        },
    });

    pub fn saveCore(self: *const Cpu) Core {
        return snap.save(self);
    }

    pub fn saveCustom(self: *const Cpu, c: *Core) void {
        c.gic = null;
        if (self.gic) |g| {
            var copy = g.*;
            @memset(std.mem.asBytes(&copy.notify), 0); // a pointer: not state, and not the same twice
            copy.peers = null;
            copy.space = null;
            c.gic = emu.snapfile.canonicalBytes(gic_mod.Gic, &copy);
        }
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        snap.restore(self, &c);
    }

    /// What `restoreCore` derives once `Core`'s fields are back, and the
    /// GIC's registers under its own pointers.
    pub fn afterRestore(self: *Cpu, c: *const Core) void {
        self.stop = null;
        self.redirect = false;
        if (self.gic) |g| if (c.gic) |bytes| {
            const notify = g.notify;
            const peers = g.peers;
            const space = g.space;
            g.* = std.mem.bytesToValue(gic_mod.Gic, &bytes);
            g.notify = notify;
            g.peers = peers;
            g.space = space;
        };
        self.regime = self.regimeKey();
        self.syncUnalign();
        self.flushTranslation();
        self.tb_flush = true;
        self.syncMmu();
    }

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
        if (cfg.gic) |g| {
            // A GICv2 on a core with EL3 has the Security Extensions, as
            // QEMU's virt,secure=on: it asks whether an access is Secure.
            const n: gic_mod.Notify = .{ .ctx = self, .func = gicNotify, .secure = if (cfg.el_max == 3 and !g.v3) gicSecure else null };
            self.gic = if (g.v3)
                try gic_mod.Gic.createV3(gpa, space, g.dist, g.cpu, n, cfg.cpus)
            else
                try gic_mod.Gic.createFor(gpa, space, g.dist, g.cpu, n, cfg.cpus);
        }
        return self;
    }

    /// Core `index` of the machine core 0 (`primary`) leads: its own banked
    /// GIC (`Gic.createBanked`), the rest shared.
    pub fn createSecondary(gpa: Allocator, primary: *Cpu, index: u8) !*Cpu {
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        var cfg = primary.cfg;
        cfg.index = index;
        self.* = .{ .space = primary.space, .cfg = cfg, .peers = primary.peers };
        const n: gic_mod.Notify = .{ .ctx = self, .func = gicNotify, .secure = if (cfg.el_max == 3) gicSecure else null };
        self.gic = try gic_mod.Gic.createBanked(gpa, primary.gic.?, index, n);
        primary.peers.?.cpus[index] = self;
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.gic) |g| g.destroy(gpa);
        if (self.cfg.index == 0) if (self.peers) |p| gpa.destroy(p);
        gpa.destroy(self);
    }

    /// MPIDR_EL1: this core's number in Aff0, as QEMU's virt numbers them.
    fn mpidr(self: *const Cpu) u64 {
        return MPIDR | self.cfg.index;
    }

    /// Its turn (several cores): the address space translates as this core
    /// does.
    pub fn bindSpace(self: *Cpu) void {
        self.space.mmu = if (self.mmuOn()) .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe } else null;
    }

    /// YIELD or WFE ran on one of several cores: its turn is over.
    pub fn takeYield(self: *Cpu) bool {
        defer self.yielded = false;
        return self.yielded;
    }

    fn hExclHi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        from(ctx).excl_hi = args[0];
        return 0;
    }

    fn hExclHiCheck(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] != self.excl_hi) self.monitor.clear();
        return 0;
    }

    /// The hints (args: pc of the next instruction, the hint): YIELD ends
    /// the turn of one of several cores (QEMU's EXCP_YIELD); WFE, SEV and
    /// SEVL as QEMU 11 has them, on one core or several (PLAN.md M29 EX-1,
    /// M31 EX-6).
    fn hYield(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const hint = if (args.len > 1) args[1] else 1;
        switch (hint) {
            2 => return self.wfe(args[0] -% 4),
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

    /// helper_wfe (QEMU 11): an event pending is taken and WFE goes on; the
    /// WFx traps; with the exclusive monitor set it goes on (QEMU does not
    /// model the global monitor's event); else the core halts until an
    /// event or an interrupt -- with the event stream on, its timer armed
    /// first (gt_calc_next_event_stream, whose "absolute" tick is the
    /// counter delta plus the offset, taken as ns: due at once, here as in
    /// QEMU).
    fn wfe(self: *Cpu, at: u64) interp.HelperError!u64 {
        if (self.event_reg) {
            self.event_reg = false;
            return 0;
        }
        const el = self.state.el;
        const esr = esrOf(EC.wfx, (1 << 24) | (0xe << 20) | 1);
        const why: Stop = .{ .undefined_instruction = .{ .pc = at, .insn = 0 } };
        if (el == 0 and self.sys.sctlr & (1 << 18) == 0) return self.raise(at, at, esr, null, why);
        if (el < 2 and self.hcrEff() & (1 << 14) != 0) return self.raiseTo(2, at, at, esr, null, why);
        if (el < 3 and self.hasEl3() and self.sys.scr & (1 << 13) != 0) return self.raiseTo(3, at, at, esr, null, why);
        if (self.monitor.valid) return 0;
        // The deadline QEMU arms is a few counter ticks plus CNTVOFF, as ns:
        // long past by any clock a booted machine has (at most this many
        // instructions), so due at once.
        if (self.eventStreamNs()) |ns| {
            self.wfe_due = ns;
            if (self.peers != null) self.space.deadlineArmed(ns, self.cfg.index);
        }
        self.sleeping = .wfe;
        self.sleep_pc = at +% 4;
        return 0;
    }

    /// gt_calc_next_event_stream, as QEMU 11 computes it: the next event of
    /// CNTHCTL_EL2's stream (with EL2) or CNTKCTL_EL1's, or null.
    fn eventStreamNs(self: *const Cpu) ?u64 {
        const now = self.last_retired + 1;
        var next: ?u64 = null;
        if (self.hasEl2()) next = evtOne(@truncate(self.sys.cnthctl), now, 0);
        if (evtOne(self.sys.timer.kctl, now, self.sys.timer.voff)) |v| {
            if (next == null or v < next.?) next = v;
        }
        return next;
    }

    /// gt_recalc_one_evt: EVNTEN (bit 2), EVNTDIR (3), EVNTI (7:4); EVNTIS
    /// is not there on this core.
    fn evtOne(control: u32, count_now: u64, offset: u64) ?u64 {
        if (control & (1 << 2) == 0) return null;
        const bit: u6 = @intCast((control >> 4) & 0xf);
        // EVNTI 0: QEMU's MAKE_64BIT_MASK(0, bit - 1) shifts by 65, which
        // x86-64 takes as 1: the next event is so far ahead its timer never
        // fires (PLAN.md M30 EX-4, v7a t_smp's first form).
        if (bit == 0) return null;
        const count = count_now -% offset;
        const target: u64 = @as(u64, 1) << bit;
        const lower: u64 = (@as(u64, 1) << (bit - 1)) - 1;
        var next = target - (count & lower);
        if ((count & target != 0) != (control & (1 << 3) != 0)) next += target;
        return next +% offset;
    }

    /// Something to do at clock `now` (QEMU's cpu_has_work): awake, a
    /// CPU_ON to carry out, or in WFI with an interrupt that wakes it.
    pub fn hasWork(self: *Cpu, now: u64) bool {
        if (self.pending_on != null) return true;
        switch (self.sleeping) {
            .awake => return true,
            .off => return false,
            .wfi, .wfe => {
                // arm_cpu_has_work: in WFE, an event wakes it too.
                if (self.sleeping == .wfe and self.event_reg) return true;
                self.updateTimer(now);
                const g = self.gic orelse return false;
                const hcr = self.hcrEff();
                const virt = self.state.el <= 1 and hcr & HCR.TGE == 0 and
                    ((hcr & HCR.IMO != 0 and (hcr & HCR.VI != 0 or g.virqOut())) or
                        (hcr & HCR.FMO != 0 and (hcr & HCR.VF != 0 or g.vfiqOut())));
                return g.irqOut() or g.fiqOut() or virt;
            },
        }
    }

    /// A PSCI CPU_ON waits (QEMU's queued work, which the round-robin loop
    /// runs at its top).
    pub fn hasQueuedWork(self: *const Cpu) bool {
        return self.pending_on != null;
    }

    /// Carry out the CPU_ON: the core reset (its GIC's banked state is not
    /// the core's) and entered at EL1 at the entry point, x0 the context ID
    /// (QEMU's arm_set_cpu_on_async_work).
    pub fn runQueuedWork(self: *Cpu) void {
        const on = self.pending_on orelse return;
        self.pending_on = null;
        self.resetRegs(on.entry);
        self.state.x[0] = on.context;
        // QEMU's arm_emulate_firmware_reset: the new core starts at the
        // highest Non-secure EL -- EL2, which a core with EL3 here always
        // has -- with SCR_EL3.NS, RW and HCE set for it.
        if (self.hasEl3()) {
            self.sys.scr |= SCR.NS | SCR.RW | SCR.HCE;
            self.state.el = 2;
            self.regimeChanged();
        }
        self.sleeping = .awake;
    }

    fn gicSecure(ctx: ?*anyopaque) bool {
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        return self.isSecure();
    }

    fn gicNotify(ctx: ?*anyopaque) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        self.exit_request = true;
    }

    /// Reset at the highest EL (EL1h, or EL2h, or EL3h Secure) with every
    /// exception masked, at `entry` -- what QEMU's `-kernel` does for a
    /// bare ELF on `virt`, and its reset for `-bios`.
    pub fn resetAt(self: *Cpu, entry: u64) ?Stop {
        self.resetRegs(entry);
        if (self.gic) |g| {
            g.reset();
            g.setInput(gic_mod.PPI_PHYS_TIMER, false);
            g.setInput(gic_mod.PPI_VIRT_TIMER, false);
            g.setInput(gic_mod.PPI_HYP_TIMER, false);
            g.setInput(gic_mod.PPI_SEC_PHYS_TIMER, false);
        }
        // Several cores: all but core 0 start powered off, for PSCI's
        // CPU_ON. Without PSCI (QEMU's virt booting a bare ELF at EL3) every
        // core starts at the entry.
        if (self.cfg.index != 0 and self.cfg.psci) self.sleeping = .off;
        self.pending_on = null;
        self.yielded = false;
        return null;
    }

    /// The core's own reset, at `entry`.
    fn resetRegs(self: *Cpu, entry: u64) void {
        self.state = .{};
        self.state.pc = entry;
        self.state.el = self.cfg.el_max;
        // QEMU's reset leaves Z set (its internal ZF is zero), as on A32.
        self.state.zf = 1;
        if (self.cfg.linux_dtb) |dtb| self.state.x[0] = dtb;
        const m = &self.cfg.model;
        self.sys = .{
            .sctlr = m.sctlr_reset,
            .sctlr3 = m.sctlr_reset,
            // SCR_EL3's RES1 bits 5:4, as QEMU's scr_write leaves them.
            .scr = 0x30,
            .vpidr = m.midr,
            .vmpidr = self.mpidr(),
            .pmcr = m.pmcr,
        };
        self.sp_el0 = 0;
        self.sp_el1 = 0;
        self.sp_el2 = 0;
        self.sp_el3 = 0;
        self.il = false;
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.regime = self.regimeKey();
        self.syncUnalign();
        self.flushTranslation();
        self.tb_flush = true;
        self.syncMmu();
    }

    // -- engine interface ----------------------------------------------------

    pub fn stateBytes(self: *Cpu) []u8 {
        return std.mem.asBytes(&self.state);
    }

    pub fn pc(self: *Cpu) u64 {
        return self.state.pc;
    }

    /// What `pc` and `mode` read between blocks.
    pub const engine_state: []const [2]u32 = &.{
        .{ @offsetOf(State, "pc"), 8 },
        .{ @offsetOf(State, "el"), 4 },
        .{ @offsetOf(State, "aa32"), 4 },
        .{ @offsetOf(State, "cpsr_ctl"), 4 },
        .{ @offsetOf(State, "itstate"), 4 },
    };

    /// Back to the start of the instruction at `at`; for AArch32, with
    /// its ITSTATE (the `insn_start` word the A32/T32 lifter gives it).
    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        self.state.pc = at;
        if (self.state.aa32 != 0) self.state.itstate = @truncate(extra);
    }

    pub fn mode(self: *Cpu) u64 {
        if (self.state.aa32 != 0) return self.aa32Mode();
        var m: u64 = self.state.el & lift.MODE_EL_MASK;
        if (self.fpTrapEl() == null) m |= lift.MODE_FP;
        if (self.il) m |= lift.MODE_IL;
        return m;
    }

    /// AArch32's key: the A32/T32 lifter's mode word (ITSTATE, Thumb,
    /// FP-ready, big-endian data) under `MODE_AA32`.
    fn aa32Mode(self: *Cpu) u64 {
        const s = &self.state;
        var m: u64 = lift.MODE_AA32 | (s.itstate & 0xff);
        if (s.cpsr_ctl & CPSR_T != 0) m |= a32_lift.MODE_THUMB;
        if (s.cpsr_ctl & CPSR_E != 0) m |= a32_lift.MODE_BE;
        if (self.fpTrapEl() == null) m |= a32_lift.MODE_FP_READY;
        if (self.il) m |= lift.MODE_AA32_IL;
        return m;
    }

    /// The EL an access to SIMD&FP at this EL traps to, or null when they
    /// may run (QEMU's fp_exception_el): CPACR_EL1.FPEN at EL0 and EL1
    /// (0b11 both, 0b01 EL1 only), then CPTR_EL2.TFP below EL3 while EL2
    /// is enabled, then CPTR_EL3.TFP.
    fn fpTrapEl(self: *const Cpu) ?u2 {
        const el = self.state.el;
        if (el <= 1) {
            const fpen = (self.sys.cpacr >> 20) & 3;
            if (!(fpen == 3 or (fpen == 1 and el == 1))) return 1;
        }
        if (el <= 2 and self.el2Enabled() and self.sys.cptr2 & (1 << 10) != 0) return 2;
        if (self.hasEl3() and self.sys.cptr3 & (1 << 10) != 0) return 3;
        return null;
    }

    // -- exception levels and Security states --------------------------------

    fn hasEl2(self: *const Cpu) bool {
        return self.cfg.el_max >= 2;
    }

    fn hasEl3(self: *const Cpu) bool {
        return self.cfg.el_max == 3;
    }

    /// The Security state below EL3 is Secure (SCR_EL3.NS clear); with no
    /// EL3 there is only the one state, and it is Non-secure.
    fn secureBelowEl3(self: *const Cpu) bool {
        return self.hasEl3() and self.sys.scr & SCR.NS == 0;
    }

    fn isSecure(self: *const Cpu) bool {
        return self.state.el == 3 or self.secureBelowEl3();
    }

    /// EL2 is enabled in the current Security state (no Secure EL2 here).
    fn el2Enabled(self: *const Cpu) bool {
        return self.hasEl2() and !self.secureBelowEl3();
    }

    /// HCR_EL2 as it acts (QEMU's arm_hcr_el2_eff): nothing while EL2 is
    /// not enabled; with TGE, FMO, IMO and AMO as set and the EL1 traps off.
    fn hcrEff(self: *const Cpu) u64 {
        if (!self.el2Enabled()) return 0;
        var v = self.sys.hcr;
        if (v & HCR.TGE != 0) {
            v |= HCR.FMO | HCR.IMO | HCR.AMO;
            // SWIO, PTW, VF, VI, VSE, FB, TID1, TID3, TSC, TACR, TSW,
            // TTLB, TVM, HCD, TRVM, TLOR.
            const off: u64 = (1 << 1) | (1 << 2) | HCR.VF | HCR.VI | HCR.VSE | (1 << 9) | (1 << 16) | (1 << 18) | HCR.TSC |
                (1 << 21) | (1 << 22) | (1 << 25) | (1 << 26) | HCR.HCD | (1 << 30) | (1 << 35);
            v &= ~off;
        }
        return v;
    }

    /// Is ELn AArch64? EL3 always; EL2 by SCR_EL3.RW; EL1 by that and, with
    /// EL2 enabled, HCR_EL2.RW. (An AArch32 EL1 or EL2 is a state this
    /// core does not have: returning to one is illegal.)
    fn isAa64(self: *const Cpu, el: u2) bool {
        if (el == 3) return true;
        var aa64 = true;
        if (self.hasEl3()) aa64 = self.sys.scr & SCR.RW != 0;
        if (el == 2) return aa64;
        if (self.el2Enabled()) aa64 = aa64 and self.sys.hcr & HCR.RW != 0;
        return aa64;
    }

    /// The translation regime of the current EL (EL3, EL2, EL1&0) and the
    /// Security state, as one key.
    fn regimeKey(self: *const Cpu) u8 {
        const r: u8 = switch (self.state.el) {
            3 => 3,
            2 => 2,
            else => 1,
        };
        return r | (if (self.isSecure()) @as(u8, 4) else 0);
    }

    /// The EL or Security state changed: when that is another regime, what
    /// caches translation goes, and the MMU and alignment checking are the
    /// new regime's.
    fn regimeChanged(self: *Cpu) void {
        const k = self.regimeKey();
        if (k == self.regime) {
            // EL0 and EL1 share a regime but not permissions (a fill asks
            // whether the EL is 0): each has its set of the fast path's
            // entries, as each has its mmu_idx in QEMU.
            self.space.tlb.select(@intFromBool(self.state.el == 0));
            return;
        }
        self.regime = k;
        self.flushTranslation();
        self.syncMmu();
        self.syncUnalign();
    }

    /// The SCTLR of the current regime.
    fn curSctlr(self: *const Cpu) u64 {
        return switch (self.state.el) {
            3 => self.sys.sctlr3,
            2 => self.sys.sctlr2,
            else => self.sys.sctlr,
        };
    }

    /// Is stage 1 translation on in the current regime? SCTLR_ELx.M, and
    /// for EL1&0 not HCR_EL2.TGE or DC, which turn it off.
    fn mmuOn(self: *const Cpu) bool {
        if (self.state.el <= 1 and self.hcrEff() & (HCR.VM | HCR.DC) != 0) return true;
        if (self.curSctlr() & 1 == 0) return false;
        if (self.state.el <= 1 and self.hcrEff() & (HCR.TGE | HCR.DC) != 0) return false;
        return true;
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        const target: lift.Target = .{ .dcz_bytes = @as(u64, 4) << self.cfg.model.dcz_bs, .smp = self.space.schedule.takesTurns() };
        if (m & lift.MODE_AA32 == 0) return lift.translate(space, layout, target, at, m, max_insns, b);
        // AArch32 with PSTATE.IL: the Illegal State exception, as A64's.
        if (m & lift.MODE_AA32_IL != 0) return lift.translate(space, layout, target, at, lift.MODE_IL, 1, b);
        try a32_lift.translate(space, .{
            .profile = .a_v8a,
            .layout = aa32_layout,
            .a_arch = .v8a,
            .idiv = true,
            .fpu = .{ .double = true, .d32 = true, .neon = true, .v8 = true, .max = self.cfg.model.aa32_max },
            .smp = self.space.schedule.takesTurns(),
        }, @truncate(at), m & ~(lift.MODE_AA32 | lift.MODE_AA32_IL), max_insns, b);
        try aa32Calls(b);
    }

    /// An A32/T32 block's helper calls go to this core's AArch32 table
    /// (after A64's), and those that may raise an exception at the
    /// instruction get what they need for its ELR and SPSR: the
    /// instruction's address where they have none, then its ITSTATE before
    /// it (`aa32Extra`) -- the state holds ITSTATE after it by then.
    fn aa32Calls(b: *ir.Block) !void {
        var at: u64 = 0;
        var it: u64 = 0;
        for (b.insts.items) |*inst| switch (inst.op) {
            .insn_start => {
                at = inst.imm;
                it = inst.extra;
            },
            .call => {
                const id: a32_lift.HelperId = @enumFromInt(inst.imm);
                inst.imm += aa32_helper_base;
                const add = aa32Extra(id);
                var n = inst.argCount();
                if (add.pc) {
                    inst.args[n] = try b.constant(.i32, at);
                    n += 1;
                }
                if (add.it) inst.args[n] = try b.constant(.i32, it);
            },
            else => {},
        };
    }

    pub fn monitorPtr(self: *Cpu) *interp.Monitor {
        return &self.monitor;
    }

    pub fn trapUnalignedPtr(self: *Cpu) *const bool {
        return &self.unalign_trap;
    }

    pub fn exitRequestPtr(self: *Cpu) *bool {
        return &self.exit_request;
    }

    pub fn takeTbFlush(self: *Cpu) bool {
        defer self.tb_flush = false;
        return self.tb_flush;
    }

    pub fn codeEpochs(self: *Cpu) [2]u32 {
        self.epochs_polled = self.epochs;
        return self.epochs;
    }

    /// Would `beforeBlock` at `now` do anything but note the time? Not if
    /// a device or the GIC asked to be looked at (`exit_request`), the
    /// blocks are to go or translation moved, or the timer outputs are no
    /// longer what the GIC was last given; an interrupt cannot have become
    /// deliverable otherwise, since a PSTATE.DAIF write ends its block
    /// with `exit_tb`, never a direct exit.
    /// A fetch that faults (a Prefetch Abort) is no instruction of the
    /// count and has no trace line, as in QEMU's trace and icount: the
    /// branch before it shows the abort taken (what run_arch.py's
    /// fold_fetch_faults made of ladybug's old extra line).
    pub const fetch_fault_uncounted = {};

    /// A block that leaves through a lookup of its successor (a computed
    /// branch, or a direct one to another page) has QEMU's
    /// helper_lookup_tb_ptr translate the next pc with a fault: a Prefetch
    /// Abort there is taken at that block's end, before the interrupts and
    /// before a turn ends (PLAN.md M31 EX-6).
    pub const lookup_probes_fetch = {};

    pub fn exactTime(self: *const Cpu) bool {
        return self.cfg.exact_time;
    }

    /// The exception a helper raised takes its instruction's time, as
    /// QEMU's does for one it raises without rewinding: what A64 raises
    /// from a helper (UNDEFINED, traps, illegal state) QEMU decides at
    /// translation or in a helper that does not unwind; only memory faults
    /// (`onMemFault`) take none.
    pub fn exceptionTimed(self: *Cpu) bool {
        defer self.exc_timed = false;
        return self.exc_timed;
    }

    pub fn quietBoundary(self: *Cpu, now: u64) bool {
        if (self.exit_request or self.tb_flush or self.sleeping != .awake) return false;
        if (self.epochs[0] != self.epochs_polled[0] or self.epochs[1] != self.epochs_polled[1]) return false;
        if (self.gic) |g| {
            const t = &self.sys.timer;
            if (g.inputLevel(gic_mod.PPI_PHYS_TIMER) != t.phys.output(now)) return false;
            if (g.inputLevel(gic_mod.PPI_VIRT_TIMER) != t.virt.output(t.virtCount(now))) return false;
            if (g.inputLevel(gic_mod.PPI_HYP_TIMER) != self.sys.cnthp.output(now)) return false;
            if (g.inputLevel(gic_mod.PPI_SEC_PHYS_TIMER) != self.sys.cntps.output(now)) return false;
        }
        self.last_retired = now;
        return true;
    }

    /// The clock from which `quietBoundary` could first answer otherwise
    /// with nothing changed but time -- one of the four timer outputs'
    /// rise -- or `nextDue` could bind a block boundary: what of it is
    /// still to come (a deadline passed binds none).
    pub fn quietUntil(self: *const Cpu, now: u64) u64 {
        if (self.gic == null) return std.math.maxInt(u64);
        var t = self.timerDue(now) orelse std.math.maxInt(u64);
        if (self.peers != null) for (0..4) |ch| {
            if (self.channelArmed(ch, now)) |d| t = @min(t, d);
        };
        if (self.wfe_due) |d| if (d > now) {
            t = @min(t, d);
        };
        return t;
    }

    /// The time `quietBoundary` notes, for a patched jump between blocks
    /// to note it as it does (PLAN.md M31 SP-5).
    pub fn lastRetiredPtr(self: *Cpu) *u64 {
        return &self.last_retired;
    }

    /// The mode at a direct exit is its block's: every instruction that
    /// changes it is a helper call or ends its block otherwise, or changes
    /// it the same way on every path (AArch32's IT state's advance), so a direct exit
    /// may be patched to its target once (PLAN.md M31 SP-5).
    pub const direct_exit_mode_fixed = {};

    /// A lower-half context seen recently, and the epoch it had.
    const LowerCtx = struct { valid: bool = false, base: u64 = 0, asid: u16 = 0, gen: u32 = 0, epoch: u32 = 0 };

    fn freshEpoch(self: *Cpu) u32 {
        const e = self.epoch_next;
        self.epoch_next +%= 1;
        if (self.epoch_next == 0) self.epoch_next = 1;
        return e;
    }

    /// The upper half's translations may have changed.
    fn remapUpper(self: *Cpu) void {
        self.epochs[1] = self.freshEpoch();
    }

    /// Any lower-half context's translations may have changed: none of
    /// the remembered ones is good any more.
    fn remapLower(self: *Cpu) void {
        self.lower_gen +%= 1;
        self.enterLowerContext();
    }

    fn remapHalves(self: *Cpu, halves: u2) void {
        if (halves & 1 != 0) self.remapLower();
        if (halves & 2 != 0) self.remapUpper();
    }

    /// TTBR0 or the ASID changed: the lower half is now the context they
    /// name, with its old epoch if it is one remembered and untouched.
    fn enterLowerContext(self: *Cpu) void {
        const base = self.sys.ttbr0 & 0x0000_ffff_ffff_fffe;
        const asid = self.currentAsid();
        for (self.lower_ctx) |c| {
            if (c.valid and c.gen == self.lower_gen and c.base == base and c.asid == asid) {
                self.epochs[0] = c.epoch;
                return;
            }
        }
        const e = self.freshEpoch();
        self.lower_ctx[self.lower_ctx_next] = .{ .valid = true, .base = base, .asid = asid, .gen = self.lower_gen, .epoch = e };
        self.lower_ctx_next +%= 1;
        self.epochs[0] = e;
    }

    /// The ASID translation tags non-global entries with: from TTBR1 or
    /// TTBR0 as TCR_EL1.A1 says, 16 bits or 8 as TCR_EL1.AS does (as
    /// `mmu.translate` reads it).
    fn currentAsid(self: *const Cpu) u16 {
        const t = if ((self.sys.tcr >> 22) & 1 == 1) self.sys.ttbr1 else self.sys.ttbr0;
        const a: u16 = @truncate(t >> 48);
        return if ((self.sys.tcr >> 36) & 1 == 1) a else a & 0xff;
    }

    /// TTBR0's half or TTBR1's: bit 55, whether or not the top byte is a
    /// tag.
    pub fn codeHalf(va: u64) u1 {
        return @truncate(va >> 55);
    }

    pub fn takeStop(self: *Cpu) ?Stop {
        defer self.stop = null;
        return self.stop;
    }

    pub fn redirected(self: *Cpu) bool {
        defer self.redirect = false;
        return self.redirect;
    }

    pub fn isSleeping(self: *Cpu) bool {
        return self.sleeping != .awake;
    }

    /// The generic timer's next rising output and, in WFE, the event
    /// stream's next event: what the core wakes itself for.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        if (self.gic == null) return null;
        const t = self.timerDue(now);
        const w = self.wfe_due orelse return t;
        return if (t) |x| @min(x, w) else w;
    }

    /// The soonest a timer output rises: EL1's physical and virtual
    /// timers, EL2's and the secure physical one.
    fn timerDue(self: *const Cpu, now: u64) ?u64 {
        var d = self.sys.timer.nextDue(now);
        for ([_]timer_mod.Channel{ self.sys.cnthp, self.sys.cntps }) |c| {
            if (c.due(now)) |at| d = if (d) |x| @min(x, at) else at;
        }
        return d;
    }

    /// The timer channel a timer register is of: 0 the physical, 1 the
    /// virtual, 2 EL2's, 3 the secure physical.
    fn channelOf(which: TimerReg) ?usize {
        return switch (which) {
            .p_tval, .p_ctl, .p_cval => 0,
            .v_tval, .v_ctl, .v_cval => 1,
            .hp_tval, .hp_ctl, .hp_cval => 2,
            .ps_tval, .ps_ctl, .ps_cval => 3,
            .frq, .pct, .vct => null,
        };
    }

    /// Channel `ch`'s CTL (as `channelOf` numbers them).
    fn channelCtl(self: *const Cpu, ch: usize) u32 {
        return switch (ch) {
            0 => self.sys.timer.phys.ctl,
            1 => self.sys.timer.virt.ctl,
            2 => self.sys.cnthp.ctl,
            else => self.sys.cntps.ctl,
        };
    }

    /// When channel `ch`'s QEMU timer is armed for, on the machine clock, as
    /// gt_recalc_timer arms it: enabled and its condition not met yet --
    /// IMASK or not -- or null (timer_del; met, it is armed for the
    /// counter's wrap, which no deadline here reaches).
    fn channelArmed(self: *const Cpu, ch: usize, now: u64) ?u64 {
        const t = &self.sys.timer;
        const c = switch (ch) {
            0 => t.phys,
            1 => t.virt,
            2 => self.sys.cnthp,
            else => self.sys.cntps,
        };
        if (c.ctl & timer_mod.CTL_ENABLE == 0) return null;
        const count = if (ch == 1) t.virtCount(now) else now;
        if (count >= c.cval) return null;
        return if (ch == 1) c.cval +% t.voff else c.cval;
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
        const due = self.timerDue(self.last_retired) orelse return;
        if (due > now) return;
        self.last_retired = now;
        self.updateTimer(now);
    }

    /// The soonest clock at which the core has something to do by itself,
    /// so a superblock trace is not run past it.
    pub fn nextDue(self: *const Cpu) u64 {
        if (self.gic == null) return std.math.maxInt(u64);
        var t = self.timerDue(self.last_retired) orelse std.math.maxInt(u64);
        // Several cores: the deadlines QEMU's timer list holds, which the
        // round's budget runs to -- every channel enabled and not met,
        // IMASK or not (gt_recalc_timer; PLAN.md M30 EX-4).
        if (self.peers != null) for (0..4) |ch| {
            if (self.channelArmed(ch, self.last_retired)) |d| t = @min(t, d);
        };
        return @min(t, self.wfe_due orelse std.math.maxInt(u64));
    }

    /// Drive the timer PPIs from the counter at `now`.
    fn updateTimer(self: *Cpu, now: u64) void {
        const g = self.gic orelse return;
        const t = &self.sys.timer;
        g.setInput(gic_mod.PPI_PHYS_TIMER, t.phys.output(now));
        g.setInput(gic_mod.PPI_VIRT_TIMER, t.virt.output(t.virtCount(now)));
        g.setInput(gic_mod.PPI_HYP_TIMER, self.sys.cnthp.output(now));
        g.setInput(gic_mod.PPI_SEC_PHYS_TIMER, self.sys.cntps.output(now));
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return .{ .wfi = self.sleep_pc };
    }

    /// With exact time, the machine clock brought up to the instruction
    /// running, mid-block (PLAN.md M30 EX-4: a timer register access in the
    /// middle of a block read the block's start).
    fn syncClock(self: *Cpu) void {
        if (!self.cfg.exact_time) return;
        if (self.clock_hook) |h| {
            h.func(h.ctx);
            self.last_retired = h.now.*;
        }
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    /// Stage 1 off makes memory Device, which must be aligned -- but for
    /// HCR_EL2.DC's, which makes it Normal.
    fn syncUnalign(self: *Cpu) void {
        const low = self.state.el <= 1;
        const dc = low and self.hcrEff() & HCR.DC != 0;
        const s1_off = self.curSctlr() & 1 == 0 or (low and self.hcrEff() & (HCR.TGE | HCR.DC) != 0);
        self.unalign_trap = self.curSctlr() & 2 != 0 or (s1_off and !dc);
    }

    /// The physical address size, ID_AA64MMFR0_EL1.PARange's.
    fn paBits(self: *const Cpu) u7 {
        return switch (self.cfg.model.aa64mmfr0 & 0xf) {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 => 48,
            else => 52,
        };
    }

    // -- translation --------------------------------------------------------------

    /// Whatever caches translation -- the core's TLB, the fast path's, the
    /// translated blocks -- forgets it.
    fn flushTranslation(self: *Cpu) void {
        self.mmu_tlb.flush();
        self.space.tlb.flush();
        self.remapHalves(3);
    }

    /// TTBR`half` was written, from `old`: the upper half remaps if its
    /// table moved, the lower changes context if its table or the ASID
    /// did, and an ASID change remaps the upper half too once a non-global
    /// translation has been seen there (never, without KPTI).
    fn ttbrWritten(self: *Cpu, half: u1, old: u64) void {
        const new = if (half == 0) self.sys.ttbr0 else self.sys.ttbr1;
        const a1: u1 = @truncate(self.sys.tcr >> 22);
        const asid_moved = a1 == half and (old ^ new) >> 48 != 0;
        const base_moved = (old ^ new) & 0x0000_ffff_ffff_ffff != 0;
        if (half == 1 and base_moved) self.remapUpper();
        if ((half == 0 and base_moved) or asid_moved) self.enterLowerContext();
        if (asid_moved and self.mmu_tlb.upper_ng) self.remapUpper();
    }

    fn asidRemap(self: *const Cpu) u2 {
        return if (self.mmu_tlb.upper_ng) 3 else 1;
    }

    /// The MMU is in the address space while the current regime has it on.
    fn syncMmu(self: *Cpu) void {
        const want = self.mmuOn();
        if (want == (self.space.mmu != null)) return;
        self.space.mmu = if (want) .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe } else null;
        self.space.tlb.flush();
    }

    /// The registers of a regime's stage 1: EL1&0's (two ranges), EL2's or
    /// EL3's (one).
    fn regimeRegs(self: *const Cpu, el: u2) mmu_mod.Regs {
        const r = &self.sys;
        return switch (el) {
            3 => .{ .sctlr = r.sctlr3, .tcr = r.tcr3, .ttbr0 = r.ttbr0_3, .ttbr1 = 0, .single = true },
            2 => .{ .sctlr = r.sctlr2, .tcr = r.tcr2, .ttbr0 = r.ttbr0_2, .ttbr1 = 0, .single = true },
            else => .{ .sctlr = r.sctlr, .tcr = r.tcr, .ttbr0 = r.ttbr0, .ttbr1 = r.ttbr1 },
        };
    }

    fn mmuRegs(self: *const Cpu) mmu_mod.Regs {
        var r = self.regimeRegs(@intCast(self.state.el));
        if (self.state.el <= 1) self.withStage2(&r);
        return r;
    }

    /// EL1&0 under HCR_EL2.VM, or HCR_EL2.DC (which acts as VM set): stage
    /// 2 after stage 1 (or alone, with stage 1 off).
    fn withStage2(self: *const Cpu, r: *mmu_mod.Regs) void {
        const hcr = self.hcrEff();
        if (hcr & (HCR.VM | HCR.DC) == 0) return;
        r.s2 = .{ .vtcr = self.sys.vtcr, .vttbr = self.sys.vttbr, .pa_bits = self.paBits() };
        r.s1_off = self.sys.sctlr & 1 == 0 or hcr & (HCR.TGE | HCR.DC) != 0;
    }

    /// Accesses at EL1 and above are privileged, but for EL1's
    /// unprivileged loads and stores (LDTR/STTR), which are EL0's.
    fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const el = self.state.el;
        const priv = el >= 2 or (el == 1 and !unpriv);
        return mmu_mod.translate(self.space, &self.mmu_tlb, self.mmuRegs(), va, kind, priv, &self.mmu_fault);
    }

    /// The fast path's question: the physical page for a virtual one at the
    /// current EL, if `kind` is allowed. The fault it may compute goes to a
    /// scratch record, not to the one ESR is built from.
    fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (kind == .fetch) return null;
        var scratch: mmu_mod.Fault = .{};
        return mmu_mod.translate(self.space, &self.mmu_tlb, self.mmuRegs(), page, kind, self.state.el != 0, &scratch) catch null;
    }

    /// A fetch, load or store failed: an Instruction or Data Abort (or a
    /// stop, with --stop-on-fault).
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        if (self.cfg.stop_on_fault) {
            return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        if (f.err == error.Translation and self.mmu_fault.stage2) return self.stage2Abort(f);
        const lower = self.syncTarget() > self.state.el;
        const fsc: u64 = switch (f.err) {
            error.Unaligned => 0x21,
            error.Translation => self.mmu_fault.fsc,
            else => 0x10, // synchronous external abort
        };
        if (f.kind == .fetch) {
            self.logFault("iabt", f.pc);
            self.takeException(.sync, f.pc, esrOf(if (lower) EC.iabt_lower else EC.iabt_same, fsc), f.va);
        } else {
            self.logFault("dabt", f.pc);
            const wnr: u64 = if (f.kind == .write) 1 << 6 else 0;
            self.takeException(.sync, f.pc, esrOf(if (lower) EC.dabt_lower else EC.dabt_same, fsc | wnr), f.va);
        }
        return null;
    }

    /// A stage 2 fault: to EL2, as an abort from a lower EL, with the IPA's
    /// page in HPFAR_EL2, S1PTW on a fault reading stage 1's tables, and --
    /// for a data abort by a single load or store that does not write its
    /// base back -- the instruction syndrome QEMU gives (ISV, SAS, SSE, SRT,
    /// SF, AR).
    fn stage2Abort(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        const mf = self.mmu_fault;
        var iss: u64 = mf.fsc;
        if (mf.s1ptw) iss |= 1 << 7;
        self.sys.hpfar = (mf.ipa >> 12) << 4;
        if (f.kind == .fetch) {
            self.logFault("iabt (stage 2)", f.pc);
            self.takeExceptionTo(2, .sync, f.pc, esrOf(EC.iabt_lower, iss), f.va);
            return null;
        }
        self.logFault("dabt (stage 2)", f.pc);
        if (f.kind == .write and !mf.s1ptw) iss |= 1 << 6;
        if (!mf.s1ptw) {
            const raw = self.space.fetch(f.pc, 4, .little) catch null;
            if (raw) |w| iss |= dataAbortSyndrome(@truncate(w));
        }
        self.takeExceptionTo(2, .sync, f.pc, esrOf(EC.dabt_lower, iss), f.va);
        return null;
    }

    /// The instruction syndrome of a data abort (ISS[24:14]) for the loads
    /// and stores QEMU gives one: single general-register loads and stores
    /// with an unsigned offset, a register offset, unscaled, unprivileged or
    /// literal (not pre- or post-indexed), and LDAR/STLR; zero otherwise.
    fn dataAbortSyndrome(x: u32) u64 {
        const rt: u64 = x & 0x1f;
        var size: u64 = x >> 30;
        var opc: u64 = (x >> 22) & 3;
        var ar: u64 = 0;
        if (x & 0x3b00_0000 == 0x3900_0000) {
            // Unsigned offset.
        } else if (x & 0x3b20_0c00 == 0x3820_0800) {
            // Register offset.
        } else if (x & 0x3b20_0000 == 0x3800_0000) {
            const idx = (x >> 10) & 3;
            if (idx == 1 or idx == 3) return 0; // post-, pre-index
        } else if (x & 0x3b00_0000 == 0x1800_0000) {
            // Literal: opc 00 W, 01 X, 10 LDRSW, 11 PRFM.
            const lopc = x >> 30;
            if (lopc == 3) return 0;
            size = if (lopc == 0) 2 else if (lopc == 1) 3 else 2;
            opc = if (lopc == 2) 2 else 1;
        } else if ((x >> 24) & 0x3f == 0b001000 and (x >> 23) & 1 == 1 and (x >> 21) & 1 == 0 and (x >> 15) & 1 == 1) {
            // LDAR/STLR (and the byte and halfword forms).
            ar = 1;
            opc = if ((x >> 22) & 1 == 1) 1 else 0;
        } else return 0;
        if (x & (1 << 26) != 0 and ar == 0) return 0; // SIMD&FP
        if (opc >= 2 and size == 3) return 0; // PRFM
        const sign: u64 = @intFromBool(opc >= 2);
        const sf: u64 = if (sign == 1) @intFromBool(opc == 2) else @intFromBool(size == 3);
        return (1 << 24) | (size << 22) | (sign << 21) | (rt << 16) | (sf << 15) | (ar << 14);
    }

    /// Between blocks: the timer's outputs, then an IRQ or FIQ the GIC
    /// signals and PSTATE does not mask (D A I F in bits 3:0) -- taken
    /// with the next instruction as the return address. A pending one wakes
    /// WFI even when masked.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        // Powered off (one of several cores): nothing to take.
        if (self.sleeping == .off) return null;
        if (self.wfe_due) |d| if (d <= now) {
            self.wfe_due = null;
            if (self.sleeping == .wfe) self.event_reg = true;
        };
        self.updateTimer(now);
        const g = self.gic;
        const irq = if (g) |x| x.irqOut() else false;
        const fiq = if (g) |x| x.fiqOut() else false;
        const s = &self.state;
        if (fiq) if (self.physTarget(true)) |t| {
            settle.run();
            self.takeExceptionTo(t, .fiq, s.pc, null, null);
            return null;
        };
        if (irq) if (self.physTarget(false)) |t| {
            settle.run();
            self.takeExceptionTo(t, .irq, s.pc, null, null);
            return null;
        };
        // The virtual interrupts HCR_EL2.VI/VF hold pending, at EL1 and EL0
        // while IMO/FMO route the physical ones to EL2 (and not TGE): to
        // EL1, masked by PSTATE.I/F (QEMU's order: VIRQ before VFIQ).
        const hcr = self.hcrEff();
        const virt_ok = s.el <= 1 and hcr & HCR.TGE == 0;
        // ... or the GIC's virtual CPU interface signals (PLAN.md M25 EL-1).
        const gv = if (g) |x| x.virqOut() else false;
        const gf = if (g) |x| x.vfiqOut() else false;
        const virq = virt_ok and hcr & HCR.IMO != 0 and (hcr & HCR.VI != 0 or gv);
        const vfiq = virt_ok and hcr & HCR.FMO != 0 and (hcr & HCR.VF != 0 or gf);
        if (virq and s.daif & 2 == 0) {
            settle.run();
            self.takeExceptionTo(1, .irq, s.pc, null, null);
            return null;
        }
        if (vfiq and s.daif & 1 == 0) {
            settle.run();
            self.takeExceptionTo(1, .fiq, s.pc, null, null);
            return null;
        }
        if (self.sleeping != .awake and (irq or fiq or virq or vfiq)) self.sleeping = .awake;
        if (self.sleeping == .wfe and self.event_reg) self.sleeping = .awake;
        return null;
    }

    /// The EL a physical FIQ or IRQ is taken to now, or null if it is not
    /// taken (QEMU's arm_phys_excp_target_el and arm_excp_unmasked): EL3
    /// when SCR_EL3 routes it there, EL2 when HCR_EL2 does (FMO/IMO, or
    /// TGE), EL1 otherwise; never to an EL below the current one; masked
    /// by PSTATE.F or I unless it goes up to EL2 or EL3, where it cannot be.
    fn physTarget(self: *const Cpu, fiq: bool) ?u2 {
        const el = self.state.el;
        const to_el3 = self.hasEl3() and self.sys.scr & (if (fiq) SCR.FIQ else SCR.IRQ) != 0;
        const to_el2 = self.hcrEff() & (if (fiq) HCR.FMO else HCR.IMO) != 0;
        const target: u2 = if (to_el3) 3 else if (to_el2) 2 else 1;
        if (el > target) return null;
        if (target > el and target >= 2) return target;
        const masked = self.state.daif & (if (fiq) @as(u32, 1) else 2) != 0;
        return if (masked) null else target;
    }

    pub fn setClockHook(self: *Cpu, h: emu.engine.ClockHook) void {
        self.clock_hook = h;
    }

    pub fn clockSyncHelper() u64 {
        return @intFromEnum(HelperId.clock_sync);
    }

    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        return formatTrace(std.mem.asBytes(&self.state), self.traceFlags(), w, at);
    }

    pub fn traceFlags(self: *const Cpu) u32 {
        return if (self.cfg.trace_fp) emu.trace.FLAG_FP else 0;
    }

    /// The pinned A64 trace line (tests/firmware/oracle_a64.py): `pc x0-x30
    /// sp` in %016x, then `nzcv el daif spsel` in %x (NZCV as one nibble).
    /// With FLAG_FP, `q0..q31` (%032x) and `fpcr fpsr` (%08x) follow.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        var st: State = .{};
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        try w.print("pc={x:0>16}", .{at});
        if (st.aa32 != 0) return formatTrace32(&st, flags, w);
        for (0..31) |i| try w.print(" x{d}={x:0>16}", .{ i, st.x[i] });
        const nzcv: u64 = (@as(u64, st.nf) << 3) | (@as(u64, st.zf) << 2) | (@as(u64, st.cf) << 1) | st.vf;
        try w.print(" sp={x:0>16} nzcv={x} el={x} daif={x} spsel={x}", .{ st.sp, nzcv, st.el, st.daif, st.spsel });
        if (flags & emu.trace.FLAG_FP != 0) {
            for (0..32) |i| try w.print(" q{d}={x:0>16}{x:0>16}", .{ i, st.v[2 * i + 1], st.v[2 * i] });
            try w.print(" fpcr={x:0>8} fpsr={x:0>8}", .{ st.fpcr, st.fpsr });
        }
        try w.writeByte('\n');
    }

    /// After an instruction that leaves the core in AArch32 (PLAN.md M25
    /// EL-2): what QEMU's AArch32 register dump has -- `r0-r12 sp lr` (the
    /// low words of x0-x14) and `cpsr` in %08x; with FLAG_FP, `d0..d31`
    /// (%016x) and `fpscr`.
    fn formatTrace32(st: *const State, flags: u32, w: *std.Io.Writer) std.Io.Writer.Error!void {
        for (0..13) |i| try w.print(" r{d}={x:0>8}", .{ i, @as(u32, @truncate(st.x[i])) });
        try w.print(" sp={x:0>8} lr={x:0>8} cpsr={x:0>8}", .{ @as(u32, @truncate(st.x[13])), @as(u32, @truncate(st.x[14])), Cpu.cpsr32Of(st) });
        if (flags & emu.trace.FLAG_FP != 0) {
            for (0..32) |i| try w.print(" d{d}={x:0>16}", .{ i, st.v[i] });
            try w.print(" fpscr={x:0>8}", .{st.fpscr});
        }
        try w.writeByte('\n');
    }

    /// PSTATE as SPSR holds it: NZCV, IL, DAIF, and M[3:0] = EL << 2 | SP.
    pub fn pstate(self: *const Cpu) u64 {
        const s = &self.state;
        return (@as(u64, s.nf) << 31) | (@as(u64, s.zf) << 30) | (@as(u64, s.cf) << 29) | (@as(u64, s.vf) << 28) |
            (@as(u64, @intFromBool(self.il)) << 20) | (@as(u64, s.daif & 0xf) << 6) | (@as(u64, s.el) << 2) | s.spsel;
    }

    pub fn regSink(self: *Cpu) emu.inject.RegSink {
        return .{ .ctx = self, .set = regSet };
    }

    fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (reg < 31) self.state.x[reg] = value;
    }

    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        if (self.gic) |g| g.setLine(irq, level);
    }

    // -- the exception model ---------------------------------------------------

    fn esrOf(ec: u6, iss: u64) u64 {
        return (@as(u64, ec) << 26) | (1 << 25) | (iss & 0x1ff_ffff);
    }

    /// The stack pointer SP_ELn's bank.
    fn spBank(self: *Cpu, el: u32) *u64 {
        return switch (el) {
            0 => &self.sp_el0,
            1 => &self.sp_el1,
            2 => &self.sp_el2,
            else => &self.sp_el3,
        };
    }

    /// The EL whose stack pointer SP names now: EL0's at EL0 or with SPSel 0.
    fn spEl(self: *const Cpu) u32 {
        return if (self.state.spsel == 0) 0 else self.state.el;
    }

    /// Put `state.sp` back where it belongs before EL or SPSel changes.
    fn spStash(self: *Cpu) void {
        self.spBank(self.spEl()).* = self.state.sp;
    }

    /// And load the stack pointer the new EL and SPSel select.
    fn spLoad(self: *Cpu) void {
        self.state.sp = self.spBank(self.spEl()).*;
    }

    /// SP_ELn as MRS/MSR name it: the live one if it is current.
    fn spRead(self: *Cpu, el: u32) u64 {
        return if (self.spEl() == el) self.state.sp else self.spBank(el).*;
    }

    fn spWrite(self: *Cpu, el: u32, v: u64) void {
        if (self.spEl() == el) self.state.sp = v else self.spBank(el).* = v;
    }

    /// The exception registers of ELn (1-3).
    const ExcRegs = struct { elr: *u64, spsr: *u64, esr: *u64, far: *u64, vbar: u64 };

    fn excRegs(self: *Cpu, el: u2) ExcRegs {
        const r = &self.sys;
        return switch (el) {
            3 => .{ .elr = &r.elr3, .spsr = &r.spsr3, .esr = &r.esr3, .far = &r.far3, .vbar = r.vbar3 },
            2 => .{ .elr = &r.elr2, .spsr = &r.spsr2, .esr = &r.esr2, .far = &r.far2, .vbar = r.vbar2 },
            else => .{ .elr = &r.elr, .spsr = &r.spsr, .esr = &r.esr, .far = &r.far, .vbar = r.vbar },
        };
    }

    /// Where a synchronous exception from the current EL goes: the EL
    /// itself, EL1 from EL0 -- EL2 from EL0 with HCR_EL2.TGE.
    fn syncTarget(self: *const Cpu) u2 {
        const el: u2 = @intCast(self.state.el);
        if (el == 0) return if (self.hcrEff() & HCR.TGE != 0) 2 else 1;
        return el;
    }

    /// Take a synchronous exception where it goes from here.
    fn takeException(self: *Cpu, v: Vector, ret: u64, esr: ?u64, far: ?u64) void {
        self.takeExceptionTo(self.syncTarget(), v, ret, esr, far);
    }

    /// Take an exception to ELn: its SPSR and ELR, ESR (and FAR when the
    /// syndrome has an address), then ELnh with D, A, I and F masked and
    /// PSTATE.IL clear, at its VBAR plus the offset of the group it came
    /// from (the current EL with SP_EL0 or SP_ELn, or a lower one).
    fn takeExceptionTo(self: *Cpu, target: u2, v: Vector, ret: u64, esr: ?u64, far: ?u64) void {
        const s = &self.state;
        const from_el = s.el;
        const from_aa32 = s.aa32 != 0;
        // From a lower EL: the group for a lower EL in AArch64 (0x400) or
        // AArch32 (0x600) -- the EL just below the target's state, as
        // QEMU's arm_cpu_do_interrupt_aarch64 decides it: the current one
        // for EL1, HCR_EL2.RW for EL2, SCR_EL3.RW for EL3 (only looked at
        // coming from AArch32, which an AArch64 EL1 or EL2 never is).
        const lower: u64 = if (!from_aa32) 0x400 else switch (target) {
            1 => 0x600,
            2 => if (self.hcrEff() & HCR.RW != 0) 0x400 else 0x600,
            else => if (self.sys.scr & SCR.RW != 0) 0x400 else 0x600,
        };
        const group: u64 = if (target > from_el) lower else if (s.spsel == 0) 0x000 else 0x200;
        const x = self.excRegs(target);
        x.spsr.* = if (from_aa32) cpsr32Of(s) else self.pstate();
        x.elr.* = ret;
        if (esr) |e| x.esr.* = e;
        if (far) |a| x.far.* = a;
        if (from_aa32) self.leaveAa32();
        self.spStash();
        s.el = target;
        s.spsel = 1;
        self.spLoad();
        s.daif = 0xf;
        self.il = false;
        // NZCV start clear, as QEMU writes the whole of PSTATE on entry
        // (the guest's flags are in SPSR).
        s.nf = 0;
        s.zf = 0;
        s.cf = 0;
        s.vf = 0;
        s.pc = x.vbar +% group + @as(u64, @intFromEnum(v)) * 0x80;
        self.monitor.clear();
        self.sleeping = .awake;
        self.regimeChanged();
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = @intFromEnum(v), .from = ret, .to = s.pc });
    }

    /// An exception a helper raises at the instruction `at`: taken, or a
    /// stop with --stop-on-fault.
    fn raise(self: *Cpu, at: u64, ret: u64, esr: u64, far: ?u64, why: Stop) interp.HelperError!u64 {
        return self.raiseTo(self.syncTarget(), at, ret, esr, far, why);
    }

    fn raiseTo(self: *Cpu, target: u2, at: u64, ret: u64, esr: u64, far: ?u64, why: Stop) interp.HelperError!u64 {
        if (self.cfg.stop_on_fault) return self.stopWith(why);
        self.takeExceptionTo(target, .sync, ret, esr, far);
        self.redirect = true;
        self.exc_timed = true;
        _ = at;
        return interp.HelperError.Stop;
    }

    fn undefAt(self: *Cpu, at: u64) interp.HelperError!u64 {
        return self.raise(at, at, esrOf(EC.unknown, 0), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    fn logFault(self: *Cpu, what: []const u8, at: u64) void {
        const w = self.cfg.fault_log orelse return;
        w.print("fault: {s} at pc=0x{x:0>16}\n", .{ what, at }) catch {};
        w.flush() catch {};
    }

    // -- helpers ---------------------------------------------------------------

    fn from(ctx: ?*anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
        self.stop = s;
        return interp.HelperError.Stop;
    }

    fn hUndefined(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const raw: u32 = @truncate(args[1]);
        if (self.cfg.fault_log) |w| {
            w.print("fault: undef at pc=0x{x:0>16} (insn 0x{x:0>8})\n", .{ at, raw }) catch {};
            w.flush() catch {};
        }
        return self.raise(at, at, esrOf(EC.unknown, 0), null, .{ .undefined_instruction = .{ .pc = at, .insn = raw } });
    }

    /// SVC: the lifter has pointed PC at the next instruction, the return
    /// address.
    fn hSvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.takeException(.sync, self.state.pc, esrOf(EC.svc64, args[1]), null);
        return 0;
    }

    /// SMC, as QEMU's pre_smc orders it: UNDEFINED with no EL3 (unless
    /// PSCI's SMC conduit stands in for one); trapped to EL2 from EL1 by
    /// HCR_EL2.TSC (returning to the SMC itself); UNDEFINED with
    /// SCR_EL3.SMD, at any EL; a PSCI call on the SMC conduit; otherwise
    /// to EL3, returning past it.
    fn hSmc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const s = &self.state;
        if (s.el == 0) return self.undefAt(at);
        const conduit = self.cfg.psci and self.hasEl2();
        const is_psci = conduit and psciKnown(@truncate(s.x[0]));
        if (!self.hasEl3() and !conduit) return self.undefAt(at);
        if (s.el == 1 and self.hcrEff() & HCR.TSC != 0) {
            return self.raiseTo(2, at, at, esrOf(EC.smc64, args[1]), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
        }
        if (!is_psci and (self.sys.scr & SCR.SMD != 0 or !self.hasEl3())) return self.undefAt(at);
        if (is_psci) return self.psciCall(at);
        self.takeExceptionTo(3, .sync, s.pc, esrOf(EC.smc64, args[1]), null);
        return 0;
    }

    /// The PSCI functions QEMU answers (arm_is_psci_call): any other ID
    /// on its conduit is an ordinary HVC or SMC.
    fn psciKnown(fid: u32) bool {
        const known = [_]u32{ 0x8400_0000, 0x8400_0006, 0x8400_0004, 0xc400_0004, 0x8400_0009, 0x8400_0008, 0x8400_0003, 0xc400_0003, 0x8400_0002, 0x8400_0001, 0xc400_0001, 0x8400_0005, 0xc400_0005, 0x8400_000a, 0x8400_000e, 0xc400_000e };
        return std.mem.indexOfScalar(u32, &known, fid) != null;
    }

    /// BRK: a Breakpoint Instruction exception (EC 0x3c, the immediate in
    /// the ISS), returning to the BRK itself -- or, with --stop-on-fault,
    /// a stop, which is what a debugger or a test harness wants.
    fn hBrk(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        if (self.cfg.stop_on_fault) return self.stopWith(.{ .bkpt = .{ .pc = at, .imm = @truncate(args[1]) } });
        self.takeException(.sync, at, esrOf(EC.brk, args[1]), null);
        return 0;
    }

    /// HVC. With EL2: UNDEFINED unless SCR_EL3.HCE (or, with no EL3,
    /// unless HCR_EL2.HCD), else to EL2 -- to EL3 from EL3 -- returning past
    /// it. Without EL2: PSCI, as QEMU implements it for a guest without
    /// EL2/EL3 (target/arm/psci.c), one CPU. With PSCI on the HVC conduit
    /// every HVC is a PSCI call, and a function it does not know answers
    /// NOT_SUPPORTED; with no PSCI on the machine HVC is UNDEFINED, as it is
    /// with no EL2.
    fn hHvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        if (self.hasEl2()) {
            const s = &self.state;
            if (s.el == 0) return self.undefAt(at);
            const undef = if (self.hasEl3()) self.sys.scr & SCR.HCE == 0 else self.sys.hcr & HCR.HCD != 0;
            if (undef) return self.undefAt(at);
            self.takeExceptionTo(if (s.el == 3) 3 else 2, .sync, s.pc, esrOf(EC.hvc64, args[1]), null);
            return 0;
        }
        const x = &self.state.x;
        const fid: u32 = @truncate(x[0]);
        const NOT_SUPPORTED: u64 = @bitCast(@as(i64, -1));
        const known = [_]u32{ 0x8400_0000, 0x8400_0001, 0x8400_0002, 0x8400_0003, 0x8400_0004, 0x8400_0005, 0x8400_0006, 0x8400_0008, 0x8400_0009, 0x8400_000a, 0xc400_0001, 0xc400_0003, 0xc400_0004, 0xc400_0005 };
        if (!self.cfg.psci) return self.undefAt(at);
        if (std.mem.indexOfScalar(u32, &known, fid) == null) {
            x[0] = NOT_SUPPORTED;
            return 0;
        }
        return self.psciCall(at);
    }

    /// A PSCI call, answered as the firmware QEMU stands in for answers it.
    fn psciCall(self: *Cpu, at: u64) interp.HelperError!u64 {
        const x = &self.state.x;
        const fid: u32 = @truncate(x[0]);
        const NOT_SUPPORTED: u64 = @bitCast(@as(i64, -1));
        const INVALID: u64 = @bitCast(@as(i64, -2));
        const DENIED: u64 = @bitCast(@as(i64, -3));
        const ALREADY_ON: u64 = @bitCast(@as(i64, -4));
        const mpidr_ok = struct {
            fn f(m: u64) bool {
                return m & 0xff_00ff_ffff == 0; // affinity 0.0.0.0: the only CPU
            }
        }.f;
        if (self.peers) |p| return self.psciSmp(p, at, fid);
        x[0] = switch (fid) {
            0x8400_0000 => 0x0001_0001, // PSCI_VERSION: 1.1
            0x8400_0006 => 2, // MIGRATE_INFO_TYPE: no Trusted OS to migrate
            0x8400_000a => switch (@as(u32, @truncate(x[1]))) {
                0x8400_0000, 0x8400_0001, 0x8400_0002, 0x8400_0003, 0x8400_0004, 0x8400_0006, 0x8400_0008, 0x8400_0009, 0x8400_000a, 0xc400_0001, 0xc400_0003, 0xc400_0004 => 0,
                else => NOT_SUPPORTED,
            },
            0x8400_0004, 0xc400_0004 => if (x[2] != 0 or !mpidr_ok(x[1])) INVALID else 0, // AFFINITY_INFO
            0x8400_0003, 0xc400_0003 => if (mpidr_ok(x[1])) ALREADY_ON else INVALID, // CPU_ON
            0x8400_0005, 0xc400_0005 => NOT_SUPPORTED, // MIGRATE
            0x8400_0001, 0xc400_0001 => blk: {
                // CPU_SUSPEND: a power-down state is refused; standby is WFI.
                if (x[1] & (1 << 16) != 0) break :blk DENIED;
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
    /// calling core off; the rest as with one core.
    fn psciSmp(self: *Cpu, p: *Peers, at: u64, fid: u32) interp.HelperError!u64 {
        const x = &self.state.x;
        const INVALID: u64 = @bitCast(@as(i64, -2));
        const ALREADY_ON: u64 = @bitCast(@as(i64, -4));
        const ON_PENDING: u64 = @bitCast(@as(i64, -5));
        // The core an MPIDR names: Aff0 its number, the rest zero.
        const target: ?*Cpu = if (x[1] & 0xff_00ff_ff00 == 0 and x[1] & 0xff < p.n) p.cpus[@intCast(x[1] & 0xff)] else null;
        switch (fid) {
            0x8400_0003, 0xc400_0003 => { // CPU_ON
                const t = target orelse {
                    x[0] = INVALID;
                    return 0;
                };
                if (t.pending_on != null) {
                    x[0] = ON_PENDING;
                } else if (t.sleeping != .off) {
                    x[0] = ALREADY_ON;
                } else {
                    const entry = if (fid == 0x8400_0003) x[2] & 0xffff_ffff else x[2];
                    const context = if (fid == 0x8400_0003) x[3] & 0xffff_ffff else x[3];
                    t.pending_on = .{ .entry = entry, .context = context };
                    x[0] = 0;
                    // async_run_on_cpu's cpu_exit: QEMU 11's kicks every vCPU.
                    self.space.kickRunning(null);
                }
                return 0;
            },
            0x8400_0004, 0xc400_0004 => { // AFFINITY_INFO
                const t = target orelse {
                    x[0] = INVALID;
                    return 0;
                };
                x[0] = if (x[2] != 0) INVALID else if (t.pending_on != null) 2 else if (t.sleeping == .off) 1 else 0;
                return 0;
            },
            0x8400_0002 => { // CPU_OFF
                self.sleeping = .off;
                self.sleep_pc = at;
                x[0] = 0;
                // arm_set_cpu_off's async_run_on_cpu: every vCPU kicked.
                self.space.kickRunning(null);
                return 0;
            },
            else => {
                // The rest as with one core: no peers while it answers.
                self.peers = null;
                defer self.peers = p;
                return self.psciCall(at);
            },
        }
    }

    /// WFI, unless trapped (QEMU's check_wfx_trap): at EL0 by
    /// SCTLR_EL1.nTWI clear (to EL1, or EL2 under TGE), below EL2 by
    /// HCR_EL2.TWI, below EL3 by SCR_EL3.TWI -- EC 0x01, returning to the
    /// WFI itself.
    fn hWfi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const el = self.state.el;
        const esr = esrOf(EC.wfx, (1 << 24) | (0xe << 20));
        const why: Stop = .{ .undefined_instruction = .{ .pc = at, .insn = 0 } };
        if (el == 0 and self.sys.sctlr & (1 << 16) == 0) return self.raise(at, at, esr, null, why);
        if (el < 2 and self.hcrEff() & HCR.TWI != 0) return self.raiseTo(2, at, at, esr, null, why);
        if (el < 3 and self.hasEl3() and self.sys.scr & SCR.TWI != 0) return self.raiseTo(3, at, at, esr, null, why);
        self.sleeping = .wfi;
        self.sleep_pc = args[0];
        return 0;
    }

    /// ERET: PSTATE from the current EL's SPSR, PC from its ELR.
    /// UNDEFINED at EL0. A return the architecture calls illegal (QEMU's
    /// exception_return) -- to AArch32 anywhere but EL0's User mode (an
    /// AArch32 EL1 or EL2 is a state this core does not have), or
    /// with a reserved M, to a higher EL, to EL2 where it is not enabled
    /// (Secure, or absent), to an EL whose SCR_EL3.RW or HCR_EL2.RW say
    /// AArch32, to EL1 under HCR_EL2.TGE -- keeps the EL and stack pointer,
    /// takes NZCV and DAIF from SPSR and PC from ELR, and sets PSTATE.IL:
    /// the next instruction is then an Illegal State exception.
    fn hEret(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const s = &self.state;
        if (s.el == 0) return self.undefAt(at);
        const cur: u2 = @intCast(s.el);
        const x = self.excRegs(cur);
        const spsr = x.spsr.*;
        const m = spsr & 0x1f;
        // M[4] (nRW): a return to AArch32 (PLAN.md M25 EL-2), legal to EL0
        // in User mode on a core whose EL0 has AArch32 (ID_AA64PFR0.EL0 2)
        // and not to an AArch32 EL1 or EL2, which this core has not.
        const to_aa32 = m & 0x10 != 0;
        const new: u2 = if (to_aa32) (if (m == 0x10) 0 else 1) else @truncate(m >> 2);
        const illegal = if (to_aa32)
            m != 0x10 or self.cfg.model.aa64pfr0 & 0xf != 2
        else
            m & 2 != 0 or m == 1 or new > cur or
                (new == 2 and !self.el2Enabled()) or (new != 0 and !self.isAa64(new)) or
                (new == 1 and self.hcrEff() & HCR.TGE != 0);
        s.nf = @truncate((spsr >> 31) & 1);
        s.zf = @truncate((spsr >> 30) & 1);
        s.cf = @truncate((spsr >> 29) & 1);
        s.vf = @truncate((spsr >> 28) & 1);
        if (illegal) {
            s.daif = @truncate((spsr >> 6) & 0xf);
            self.il = true;
            s.pc = x.elr.*;
        } else if (to_aa32) {
            self.enterAa32(@truncate(spsr), x.elr.*);
        } else {
            s.daif = @truncate((spsr >> 6) & 0xf);
            self.spStash();
            s.el = new;
            s.spsel = @truncate(m & 1);
            self.spLoad();
            self.il = (spsr >> 20) & 1 != 0;
            s.pc = x.elr.*;
        }
        self.monitor.clear();
        self.regimeChanged();
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_return, .number = 0, .from = at, .to = s.pc });
        return 0;
    }

    /// The instruction after an illegal exception return (PSTATE.IL): the
    /// Illegal State exception, at the instruction.
    fn hIllegalState(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        return self.raise(at, at, esrOf(EC.illegal_state, 0), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// MSR (immediate) to a PSTATE field: SPSel, DAIFSet, DAIFClr. The
    /// ARMv8.1-and-later fields are UNDEFINED on these cores.
    fn hMsrPstate(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const op: u32 = @truncate(args[0]);
        const imm: u32 = @truncate(args[1]);
        const at = args[2];
        const s = &self.state;
        switch (op) {
            0b000_101 => { // SPSel
                if (s.el == 0) return self.undefAt(at);
                self.spStash();
                s.spsel = imm & 1;
                self.spLoad();
            },
            0b011_110, 0b011_111 => { // DAIFSet, DAIFClr
                if (s.el == 0 and self.sys.sctlr & (1 << 9) == 0) return self.trapSysreg(at);
                if (op == 0b011_110) s.daif |= imm & 0xf else s.daif &= ~(imm & 0xf);
            },
            else => return self.undefAt(at),
        }
        return 0;
    }

    /// A system-register access EL0 may not make: trapped to EL1 with EC
    /// 0x18 would need the full ISS; UNDEFINED is what QEMU reports for an
    /// EL1 register at EL0, and is what this does.
    fn trapSysreg(self: *Cpu, at: u64) interp.HelperError!u64 {
        return self.undefAt(at);
    }

    /// MRS and MSR: args[0] is the register's encoding (`sysreg`) with Rt
    /// in bits 20:16.
    fn hMrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0] & 0xffff);
        const at = args[1];
        try self.sysAccessTrap(enc, @truncate(args[0] >> 16), true, at);
        return self.readSys(enc) orelse self.undefAt(at);
    }

    fn hMsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0] & 0xffff);
        const at = args[2];
        try self.sysAccessTrap(enc, @truncate(args[0] >> 16), false, at);
        if (!self.writeSys(enc, args[1])) return self.undefAt(at);
        return 0;
    }

    /// An MRS or MSR a control at a higher EL traps (QEMU's CP_ACCESS_TRAP_*):
    /// taken there with EC 0x18 and the access in the syndrome -- op0, op2,
    /// op1, CRn, Rt, CRm and the direction (1 a read). Returns when nothing
    /// traps it; UNDEFINED is readSys/writeSys's to say.
    fn sysAccessTrap(self: *Cpu, enc: u32, rt: u5, read: bool, at: u64) interp.HelperError!void {
        try self.hcrSysregTrap(enc, rt, read, at);
        try self.gicSysTrap(enc, rt, read, at);
        const which = self.timerReg(enc) orelse return;
        // The counters are read-only, and CNTFRQ is at EL0: a
        // write is UNDEFINED before any trap is looked at.
        if (!read and (which == .pct or which == .vct or (which == .frq and self.state.el == 0))) return;
        const target = self.timerTrap(which) orelse return;
        const op0: u64 = enc >> 14;
        const op1: u64 = (enc >> 11) & 7;
        const crn: u64 = (enc >> 7) & 0xf;
        const crm: u64 = (enc >> 3) & 0xf;
        const op2: u64 = enc & 7;
        const iss = (op0 << 20) | (op2 << 17) | (op1 << 14) | (crn << 10) | (@as(u64, rt) << 5) | (crm << 1) | @intFromBool(read);
        _ = try self.raiseTo(target, at, at, esrOf(EC.sysreg_trap, iss), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// HCR_EL2's traps of EL1's system registers (PLAN.md M25 EL-1; QEMU's
    /// access_aa64_tid1, access_tid4/ctr_el0_access, access_aa64_tid3,
    /// access_tvm_trvm, access_tacr and helper_tidcp_el1): to EL2 with EC
    /// 0x18 and the access in the syndrome. All of them apply at EL1 only
    /// (EL0 cannot name these registers, but CTR_EL0, which TID2 traps only
    /// once SCTLR_EL1.UCT let EL0 read it). TIDCP (CRn 11 or 15) traps
    /// whether or not the register exists; TID3 takes all of op0 3, op1 0,
    /// CRn 0, CRm 1-7, every one of which QEMU defines.
    fn hcrSysregTrap(self: *Cpu, enc: u32, rt: u5, read: bool, at: u64) interp.HelperError!void {
        const el = self.state.el;
        if (el >= 2) return;
        const h = self.hcrEff();
        if (h == 0) return;
        const crn = (enc >> 7) & 0xf;
        const crm = (enc >> 3) & 0xf;
        const top = enc & ~@as(u32, 0x7f); // op0, op1, CRn
        const trap = if (el == 0)
            h & HCR.TID2 != 0 and enc == sysreg(3, 3, 0, 0, 1) and self.sys.sctlr & (1 << 15) != 0
        else if (h & HCR.TIDCP != 0 and (crn == 11 or crn == 15))
            true
        else if (h & HCR.TID1 != 0 and (enc == sysreg(3, 0, 0, 0, 6) or enc == sysreg(3, 1, 0, 0, 7)))
            true
        else if (h & HCR.TID2 != 0 and (enc == sysreg(3, 1, 0, 0, 0) or enc == sysreg(3, 1, 0, 0, 1) or enc == sysreg(3, 2, 0, 0, 0) or enc == sysreg(3, 3, 0, 0, 1)))
            true
        else if (h & HCR.TID3 != 0 and top == sysreg(3, 0, 0, 0, 0) and crm >= 1 and crm <= 7)
            true
        else if (h & (if (read) HCR.TRVM else HCR.TVM) != 0 and tvmReg(enc))
            true
        else
            h & HCR.TACR != 0 and enc == sysreg(3, 0, 1, 0, 1);
        if (!trap) return;
        _ = try self.raiseTo(2, at, at, esrOf(EC.sysreg_trap, sysregIss(enc, rt, read)), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// HCR_EL2's traps of EL1's cache maintenance (QEMU's access_tsw,
    /// access_tpcp, access_tpu): DC ISW/CSW/CISW by TSW at EL1; DC IVAC,
    /// CVAC, CIVAC by TPCP and IC IVAU, DC CVAU, IC IALLU(IS) by TPU, at
    /// EL1 and at EL0 where EL0 may issue them at all (SCTLR_EL1.UCI). EC
    /// 0x18, op0 1, a write.
    fn hcrSysTrap(self: *Cpu, op1: u32, crn: u32, crm: u32, op2: u32, rt: u5, at: u64) interp.HelperError!void {
        const el = self.state.el;
        if (el >= 2 or crn != 7) return;
        const h = self.hcrEff();
        if (h == 0) return;
        const k = (op1 << 8) | (crm << 4) | op2;
        const el0_ok = self.sys.sctlr & (1 << 26) != 0;
        const trap = switch (k) {
            0x062, 0x0a2, 0x0e2 => el == 1 and h & HCR.TSW != 0,
            0x061 => el == 1 and h & HCR.TPCP != 0,
            0x3a1, 0x3e1 => (el == 1 or el0_ok) and h & HCR.TPCP != 0,
            0x351, 0x3b1 => (el == 1 or el0_ok) and h & HCR.TPU != 0,
            0x050, 0x010 => el == 1 and h & HCR.TPU != 0,
            else => false,
        };
        if (!trap) return;
        const enc = sysreg(1, op1, crn, crm, op2);
        _ = try self.raiseTo(2, at, at, esrOf(EC.sysreg_trap, sysregIss(enc, rt, false)), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// The stage 1 controls HCR_EL2.TVM and TRVM trap (PAR_EL1 not among
    /// them).
    fn tvmReg(enc: u32) bool {
        return switch (enc) {
            sysreg(3, 0, 1, 0, 0), sysreg(3, 0, 2, 0, 0), sysreg(3, 0, 2, 0, 1), sysreg(3, 0, 2, 0, 2), sysreg(3, 0, 5, 2, 0), sysreg(3, 0, 6, 0, 0), sysreg(3, 0, 5, 1, 0), sysreg(3, 0, 5, 1, 1), sysreg(3, 0, 10, 2, 0), sysreg(3, 0, 10, 3, 0), sysreg(3, 0, 13, 0, 1) => true,
            else => false,
        };
    }

    /// EC 0x18's ISS (QEMU's syn_aa64_sysregtrap): op0, op2, op1, CRn, Rt,
    /// CRm, and the direction (1 a read).
    fn sysregIss(enc: u32, rt: u5, read: bool) u64 {
        const op0: u64 = enc >> 14;
        const op1: u64 = (enc >> 11) & 7;
        const crn: u64 = (enc >> 7) & 0xf;
        const crm: u64 = (enc >> 3) & 0xf;
        const op2: u64 = enc & 7;
        return (op0 << 20) | (op2 << 17) | (op1 << 14) | (crn << 10) | (@as(u64, rt) << 5) | (crm << 1) | @intFromBool(read);
    }

    /// Where an access to a generic-timer register from here traps, if it
    /// does (QEMU's gt_counter_access, gt_timer_access, gt_stimer_access;
    /// HCR_EL2.E2H is never set on these cores): from EL0, to EL1 -- EL2
    /// under TGE -- when CNTKCTL_EL1 closes it; from EL0 and EL1 with EL2
    /// enabled, to EL2 when CNTHCTL_EL2.EL1PCTEN (bit 0) closes the physical
    /// counter or EL1PCEN (bit 1) the physical timer; the secure timer from
    /// Secure EL1 without SCR_EL3.ST, to EL3.
    fn timerTrap(self: *const Cpu, which: TimerReg) ?u2 {
        const el = self.state.el;
        if (el >= 2) return null;
        switch (which) {
            .hp_tval, .hp_ctl, .hp_cval => return null,
            .ps_tval, .ps_ctl, .ps_cval => {
                if (el == 1 and self.hasEl3() and self.secureBelowEl3() and self.sys.scr & SCR.ST == 0) return 3;
                return null;
            },
            else => {},
        }
        if (el == 0 and !self.el0Timer(which, false)) {
            return if (self.hcrEff() & HCR.TGE != 0) 2 else 1;
        }
        if (self.el2Enabled()) {
            const h = self.sys.cnthctl;
            switch (which) {
                .pct => if (h & 1 == 0) return 2,
                .p_tval, .p_ctl, .p_cval => if (h & 2 == 0) return 2,
                else => {},
            }
        }
        return null;
    }

    /// SYS: DC, IC, TLBI, AT. Cache maintenance has nothing to do (DC ZVA
    /// is lifted as stores); TLB maintenance drops what translation
    /// caches; AT comes with the MMU.
    fn hSys(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const x: u32 = @truncate(args[0]);
        const at = args[2];
        const op1 = (x >> 16) & 7;
        const crn = (x >> 12) & 0xf;
        const crm = (x >> 8) & 0xf;
        const op2 = (x >> 5) & 7;
        try self.hcrSysTrap(op1, crn, crm, op2, @truncate(x & 0x1f), at);
        if (crn == 7 and crm == 8 and (op1 == 0 or op1 == 4 or op1 == 6)) {
            // AT: translate, and say how in PAR_EL1. S1E1R/W and S1E0R/W
            // (op1 0) from EL1; S1E2R/W and S12E1R/W/S12E0R/W (op1 4) from
            // EL2; S1E3R/W (op1 6) from EL3.
            const need: u32 = switch (op1) {
                0 => 1,
                4 => 2,
                else => 3,
            };
            if (self.state.el < need) return self.undefAt(at);
            if (op1 == 0 and op2 >= 4) return self.undefAt(at);
            if (op1 == 6 and op2 >= 2) return self.undefAt(at);
            if (op1 == 4 and (op2 == 2 or op2 == 3)) return self.undefAt(at);
            if (op1 == 4 and !self.hasEl2()) return self.undefAt(at);
            const el: u2 = switch (op1) {
                0 => 1,
                4 => if (op2 < 2) 2 else 1,
                else => 3,
            };
            const el0 = (op1 == 0 and op2 >= 2) or (op1 == 4 and op2 >= 6);
            const write = op2 & 1 == 1;
            if (self.addressTranslate(el, args[1], write, el0, op1 == 4 and op2 >= 4)) |f| {
                // A stage 2 fault on stage 1's walk for an AT from EL1: a
                // Data Abort to EL2 (S1PTW, CM, and WnR for the W forms).
                self.sys.hpfar = (f.ipa >> 12) << 4;
                const iss = @as(u64, f.fsc) | (1 << 7) | (1 << 8) | (if (write) @as(u64, 1 << 6) else 0);
                return self.raiseTo(2, at, at, esrOf(EC.dabt_lower, iss), args[1], .{ .mem_fault = .{ .pc = at, .addr = args[1], .kind = if (write) .write else .read, .err = error.Translation } });
            }
            return 0;
        }
        if (crn == 7) {
            // EL0 may use the cache operations SCTLR.UCI allows; nothing else.
            if (self.state.el == 0 and (op1 != 3 or self.sys.sctlr & (1 << 26) == 0)) return self.undefAt(at);
            return 0;
        }
        if (crn == 8) {
            if (self.state.el == 0) return self.undefAt(at);
            // The EL2 forms (op1 4) from EL2, the EL3 ones (op1 6) from EL3.
            if (op1 == 4 and (self.state.el < 2 or !self.hasEl2())) return self.undefAt(at);
            if (op1 == 6 and self.state.el < 3) return self.undefAt(at);
            self.tlbi(op1, crm, op2, args[1]);
            return 0;
        }
        return self.undefAt(at);
    }

    /// TLB maintenance. The EL1 forms by VA forget that page (for every
    /// ASID) and remap its half; by ASID, the non-global translations and
    /// the halves that have them; anything else (VMALLE1, the EL2/EL3
    /// forms an EL1 core never needs) all of it. Inner-shareable and not
    /// are the same here (one core).
    fn tlbi(self: *Cpu, op1: u32, crm: u32, op2: u32, xt: u64) void {
        // Several cores: an Inner Shareable form (CRm 3: VMALLE1IS,
        // VAE1IS, ...) reaches every core's TLB, as QEMU's *_all_cpus does.
        if (self.peers) |p| if (crm == 3) {
            for (p.cpus[0..p.n]) |c| if (c != self) c.tlbiLocal(op1, crm, op2, xt);
            // ... through async_run_on_cpu on the others and
            // async_safe_run_on_cpu on this one (tlb_flush_*_all_cpus_synced),
            // whose cpu_exit kicks every vCPU on QEMU 11 (PLAN.md M29 EX-1),
            // where the machine's schedule models it (PLAN.md M31 ST-3).
            if (self.space.schedule.kickOnBroadcastTlbi()) self.space.kickRunning(null);
        };
        self.tlbiLocal(op1, crm, op2, xt);
    }

    fn tlbiLocal(self: *Cpu, op1: u32, crm: u32, op2: u32, xt: u64) void {
        self.space.tlb.flush();
        if (op1 == 0 and (crm == 3 or crm == 7)) switch (op2) {
            // VAE1, VALE1, VAAE1, VAALE1: Xt[43:0] is VA[55:12].
            1, 3, 5, 7 => {
                const va: u64 = @bitCast(@as(i64, @bitCast(xt << 20)) >> 8);
                self.mmu_tlb.flushVpn(va >> 12);
                self.remapHalves(@as(u2, 1) << codeHalf(va));
                return;
            },
            2 => { // ASIDE1
                self.mmu_tlb.flushNonGlobal();
                self.remapHalves(self.asidRemap());
                return;
            },
            else => {},
        };
        self.flushTranslation();
    }

    /// AT: PAR_EL1 = the physical page, with the memory attributes MAIR
    /// names (63:56), NS (9) and the shareability (8:7) -- or F set with the
    /// fault's status code (6:1); bit 11 reads as one either way, as QEMU
    /// has it. The walk is a fresh one (the TLB keeps no attributes). With
    /// the MMU off the address is its own translation. A stage 2 fault
    /// says so (S, 9) and whether it was on stage 1's walk (PTW, 8).
    ///
    /// Under stage 2 (HCR_EL2.VM or DC) the EL1&0 forms read stage 1's
    /// tables through it, as every stage 1 walk does; S1E1x and S1E0x give
    /// stage 1's IPA, S12E1x and S12E0x the PA. A stage 2 fault on that
    /// walk for an AT from EL1 is not reported in PAR_EL1 but taken to EL2
    /// (QEMU's do_ats_write): returned, for the caller to take.
    fn addressTranslate(self: *Cpu, el: u2, va: u64, write: bool, el0: bool, two_stage: bool) ?mmu_mod.Fault {
        const kind: emu.space.AccessKind = if (write) .write else .read;
        var regs = self.regimeRegs(el);
        if (el <= 1) {
            self.withStage2(&regs);
            regs.s2_tables_only = !two_stage;
        }
        const dc = el <= 1 and self.hcrEff() & HCR.DC != 0;
        const s1_off = regs.sctlr & 1 == 0 or (el <= 1 and self.hcrEff() & (HCR.TGE | HCR.DC) != 0);
        // PAR_EL1.NS: a Non-secure regime's always; a Secure one's from the
        // descriptor (QEMU's do_ats_write).
        const secure = el == 3 or (el <= 1 and self.secureBelowEl3());
        if (s1_off and (regs.s2 == null or !two_stage)) {
            // Translation off: Device-nGnRnE, reported outer shareable --
            // or under HCR_EL2.DC Normal write-back, non-shareable.
            const attrs: u64 = if (dc) 0xff << 56 else 2 << 7;
            self.sys.par = (va & 0x0000_ffff_ffff_f000) | (1 << 11) | attrs | (if (secure) 0 else @as(u64, 1 << 9));
            return null;
        }
        var tlb: mmu_mod.Tlb = .{};
        var f: mmu_mod.Fault = .{};
        const pa = mmu_mod.translate(self.space, &tlb, regs, va, kind, !el0, &f) catch {
            if (f.stage2 and f.s1ptw and !two_stage and self.state.el == 1) return f;
            self.sys.par = (1 << 11) | (if (f.stage2) @as(u64, 1 << 9) else 0) | (if (f.s1ptw) @as(u64, 1 << 8) else 0) |
                (@as(u64, f.fsc) << 1) | 1;
            return null;
        };
        const attr_idx: u6 = @truncate((f.leaf >> 2) & 7);
        const mair = switch (el) {
            3 => self.sys.mair3,
            2 => self.sys.mair2,
            else => self.sys.mair,
        };
        const attr = (mair >> (attr_idx * 8)) & 0xff;
        // Device and Normal Non-cacheable memory read as outer shareable
        // (QEMU's par_el1_shareability).
        const sh = if (attr & 0xf0 == 0 or attr == 0x44) 2 else (f.leaf >> 8) & 3;
        const ns: u64 = if (!secure) 1 else (f.leaf >> 5) & 1;
        self.sys.par = (pa & 0x0000_ffff_ffff_f000) | (attr << 56) | (1 << 11) | (ns << 9) | (sh << 7);
        return null;
    }

    /// Access to SIMD&FP trapped by CPACR_EL1.FPEN, CPTR_EL2.TFP or
    /// CPTR_EL3.TFP (`fpTrapEl`): EC 0x07, with the condition-valid
    /// "always" syndrome QEMU gives an AArch64 trap -- uncategorized when
    /// HCR_EL2.TGE sends EL1's trap from EL0 to EL2 instead.
    fn hFpTrap(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        var target = self.fpTrapEl() orelse 1;
        var esr = esrOf(EC.fp, (1 << 24) | (0xe << 20));
        if (target == 1 and self.hcrEff() & HCR.TGE != 0) {
            target = 2;
            esr = esrOf(EC.unknown, 0);
        }
        return self.raiseTo(target, at, at, esr, null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// Advanced SIMD data processing, on the register file; an encoding it
    /// does not have is UNDEFINED.
    fn hSimd(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[1];
        if (advsimd.exec(@truncate(args[0]), &self.state.v, self.state.fpcr, &self.state.fpsr)) |_| return 0 else |_| {}
        if (self.cfg.fault_log) |w| {
            w.print("fault: undef at pc=0x{x:0>16} (insn 0x{x:0>8}: Advanced SIMD)\n", .{ at, @as(u32, @truncate(args[0])) }) catch {};
            w.flush() catch {};
        }
        return self.raise(at, at, esrOf(EC.unknown, 0), null, .{ .undefined_instruction = .{ .pc = at, .insn = @truncate(args[0]) } });
    }

    fn hCrc32(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = ctx;
        return crypto.crc32(@truncate(args[0]), args[1], @truncate(args[2] & 0xf), args[2] >> 8 & 1 != 0);
    }

    fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        if (self.clock_hook) |h| h.func(h.ctx);
        return 0;
    }

    // -- system registers ----------------------------------------------------------

    /// MRS: the value, or null when the register does not exist here or
    /// this EL may not read it.
    /// A GICv3's CPU interface: the ICC_*_EL1 registers (op0 3, op1 0, CRn
    /// 4 or 12), at EL1 and up. ICC_SRE_EL1 reads SRE, DFB and DIB as one
    /// (ICC_SRE_EL2 those and Enable): there is no memory-mapped interface
    /// to fall back on. At EL1 while HCR_EL2.FMO/IMO route group 0/1 to
    /// EL2, the ICC encodings are the virtual interface's ICV_* (PLAN.md
    /// M29 CV-1, QEMU's icv_access); the ICH_*_EL2 registers are EL2's.
    fn iccRead(self: *Cpu, enc: u32) ?u64 {
        const g = self.gic orelse return null;
        if (g.version != .v3 or self.state.el == 0) return null;
        if (self.ichRead(g, enc)) |v| return v;
        if (enc == sysreg(3, 4, 12, 9, 5)) return if (self.state.el >= 2 and self.hasEl2()) 0xf else null; // ICC_SRE_EL2
        const both = self.icvRoute(HCR.IMO | HCR.FMO);
        const v0 = self.icvRoute(HCR.FMO);
        const v1 = self.icvRoute(HCR.IMO);
        return switch (enc) {
            sysreg(3, 0, 4, 6, 0) => if (both) g.icvPmr() else g.iccPmr(),
            sysreg(3, 0, 12, 8, 0) => if (v0) g.icvAck(false) else g.iccAck(false),
            sysreg(3, 0, 12, 8, 2) => if (v0) g.icvHppir(false) else g.iccHppir(false),
            sysreg(3, 0, 12, 8, 3) => if (v0) g.icvBpr(false) else g.iccBpr(false),
            sysreg(3, 0, 12, 8, 4) => if (v0) g.ichApr(false) else g.iccApr(false),
            sysreg(3, 0, 12, 8, 5), sysreg(3, 0, 12, 8, 6), sysreg(3, 0, 12, 8, 7) => 0,
            sysreg(3, 0, 12, 9, 0) => if (v1) g.ichApr(true) else g.iccApr(true),
            sysreg(3, 0, 12, 9, 1), sysreg(3, 0, 12, 9, 2), sysreg(3, 0, 12, 9, 3) => 0,
            sysreg(3, 0, 12, 11, 3) => if (both) g.icvRpr() else g.iccRpr(),
            sysreg(3, 0, 12, 12, 0) => if (v1) g.icvAck(true) else g.iccAck(true),
            sysreg(3, 0, 12, 12, 2) => if (v1) g.icvHppir(true) else g.iccHppir(true),
            sysreg(3, 0, 12, 12, 3) => if (v1) g.icvBpr(true) else g.iccBpr(true),
            sysreg(3, 0, 12, 12, 4) => if (both) g.icvCtlr() else g.iccCtlr(),
            sysreg(3, 0, 12, 12, 5) => 7,
            sysreg(3, 0, 12, 12, 6) => if (v0) g.icvIgrpen(false) else g.iccIgrpen(false),
            sysreg(3, 0, 12, 12, 7) => if (v1) g.icvIgrpen(true) else g.iccIgrpen(true),
            else => null,
        };
    }

    fn iccWrite(self: *Cpu, enc: u32, v: u64) bool {
        const g = self.gic orelse return false;
        if (g.version != .v3 or self.state.el == 0) return false;
        if (self.ichWrite(g, enc, v)) |ok| return ok;
        if (enc == sysreg(3, 4, 12, 9, 5)) return self.state.el >= 2 and self.hasEl2(); // ICC_SRE_EL2: RAO/WI
        const both = self.icvRoute(HCR.IMO | HCR.FMO);
        const v0 = self.icvRoute(HCR.FMO);
        const v1 = self.icvRoute(HCR.IMO);
        switch (enc) {
            sysreg(3, 0, 4, 6, 0) => if (both) g.icvSetPmr(v) else g.iccSetPmr(v),
            sysreg(3, 0, 12, 8, 1) => if (v0) g.icvEoi(false, v) else g.iccEoi(v),
            sysreg(3, 0, 12, 12, 1) => if (v1) g.icvEoi(true, v) else g.iccEoi(v),
            sysreg(3, 0, 12, 8, 3) => if (v0) g.icvSetBpr(false, v) else g.iccSetBpr(false, v),
            sysreg(3, 0, 12, 12, 3) => if (v1) g.icvSetBpr(true, v) else g.iccSetBpr(true, v),
            // The active priorities: Linux clears them at start; there is
            // nothing to clear that an EOI would not. The virtual ones are
            // ICH_AP0R0/AP1R0.
            sysreg(3, 0, 12, 8, 4) => if (v0) g.ichSetApr(false, v),
            sysreg(3, 0, 12, 9, 0) => if (v1) g.ichSetApr(true, v),
            sysreg(3, 0, 12, 8, 5), sysreg(3, 0, 12, 8, 6), sysreg(3, 0, 12, 8, 7) => {},
            sysreg(3, 0, 12, 9, 1), sysreg(3, 0, 12, 9, 2), sysreg(3, 0, 12, 9, 3) => {},
            sysreg(3, 0, 12, 11, 1) => if (both) g.icvDir(v) else g.iccDir(v),
            sysreg(3, 0, 12, 11, 5) => g.iccSgi(v, true),
            sysreg(3, 0, 12, 11, 6), sysreg(3, 0, 12, 11, 7) => g.iccSgi(v, false),
            sysreg(3, 0, 12, 12, 4) => if (both) g.icvSetCtlr(v) else g.iccSetCtlr(v),
            sysreg(3, 0, 12, 12, 5) => {}, // SRE: RAO/WI
            sysreg(3, 0, 12, 12, 6) => if (v0) g.icvSetIgrpen(false, v) else g.iccSetIgrpen(false, v),
            sysreg(3, 0, 12, 12, 7) => if (v1) g.icvSetIgrpen(true, v) else g.iccSetIgrpen(true, v),
            else => return false,
        }
        return true;
    }

    /// An ICC access at EL1 goes to the virtual interface: HCR_EL2 routes
    /// the group (`flags`, IMO and/or FMO) to EL2, Non-secure (QEMU's
    /// icv_access).
    fn icvRoute(self: *const Cpu, flags: u64) bool {
        return self.state.el == 1 and !self.secureBelowEl3() and self.hcrEff() & flags & (HCR.IMO | HCR.FMO) != 0;
    }

    /// The ICH_*_EL2 registers (op0 3, op1 4, CRn 12, CRm 8-12): EL2's
    /// and EL3's, on a core with EL2. Null: not one of them.
    fn ichRead(self: *Cpu, g: *gic_mod.Gic, enc: u32) ??u64 {
        if (!isIch(enc)) return null;
        if (self.state.el < 2 or !self.hasEl2()) return @as(?u64, null);
        return @as(?u64, switch (enc) {
            sysreg(3, 4, 12, 8, 0) => g.ichApr(false),
            sysreg(3, 4, 12, 9, 0) => g.ichApr(true),
            sysreg(3, 4, 12, 11, 0) => g.ichHcr(),
            sysreg(3, 4, 12, 11, 1) => g.ichVtr(),
            sysreg(3, 4, 12, 11, 2) => g.ichMisr(),
            sysreg(3, 4, 12, 11, 3) => g.ichEisr(),
            sysreg(3, 4, 12, 11, 5) => g.ichElrsr(),
            sysreg(3, 4, 12, 11, 7) => g.ichVmcr(),
            sysreg(3, 4, 12, 12, 0), sysreg(3, 4, 12, 12, 1), sysreg(3, 4, 12, 12, 2), sysreg(3, 4, 12, 12, 3) => g.ichLr(enc & 7),
            else => null,
        });
    }

    /// And their writes: null when not one of them, else whether the
    /// write was allowed.
    fn ichWrite(self: *Cpu, g: *gic_mod.Gic, enc: u32, v: u64) ?bool {
        if (!isIch(enc)) return null;
        if (self.state.el < 2 or !self.hasEl2()) return false;
        switch (enc) {
            sysreg(3, 4, 12, 8, 0) => g.ichSetApr(false, v),
            sysreg(3, 4, 12, 9, 0) => g.ichSetApr(true, v),
            sysreg(3, 4, 12, 11, 0) => g.ichSetHcr(v),
            sysreg(3, 4, 12, 11, 7) => g.ichSetVmcr(v),
            sysreg(3, 4, 12, 12, 0), sysreg(3, 4, 12, 12, 1), sysreg(3, 4, 12, 12, 2), sysreg(3, 4, 12, 12, 3) => g.ichSetLr(enc & 7, v),
            else => return false,
        }
        return true;
    }

    fn isIch(enc: u32) bool {
        const crm = (enc >> 3) & 0xf;
        return enc & ~@as(u32, 0x7f) == sysreg(3, 4, 12, 0, 0) and crm >= 8 and crm <= 13 and enc != sysreg(3, 4, 12, 9, 5);
    }

    /// The GICv3 CPU interface's traps of EL1 (Non-secure) to EL2, EC
    /// 0x18 (QEMU's gicv3_sgi_access, gicv3_dir_access,
    /// gicv3_irqfiq_access, gicv3_fiq_access, gicv3_irq_access): the
    /// SGI registers while HCR_EL2.IMO or FMO is set; ICH_HCR_EL2.TDIR
    /// for DIR; TC for the registers of both groups (PMR, RPR, CTLR, DIR,
    /// the SGI registers); TALL0 and TALL1 for each group's.
    fn gicSysTrap(self: *Cpu, enc: u32, rt: u5, read: bool, at: u64) interp.HelperError!void {
        if (self.state.el != 1 or self.secureBelowEl3()) return;
        const g = self.gic orelse return;
        if (g.version != .v3) return;
        const h = g.ichHcr();
        const H = gic_mod.Gic.ICH_HCR;
        const Kind = enum { none, both, dir, sgi, g0, g1 };
        const kind: Kind = switch (enc) {
            sysreg(3, 0, 4, 6, 0), sysreg(3, 0, 12, 11, 3), sysreg(3, 0, 12, 12, 4) => .both,
            sysreg(3, 0, 12, 11, 1) => .dir,
            sysreg(3, 0, 12, 11, 5), sysreg(3, 0, 12, 11, 6), sysreg(3, 0, 12, 11, 7) => .sgi,
            sysreg(3, 0, 12, 8, 0), sysreg(3, 0, 12, 8, 1), sysreg(3, 0, 12, 8, 2), sysreg(3, 0, 12, 8, 3), sysreg(3, 0, 12, 8, 4), sysreg(3, 0, 12, 12, 6) => .g0,
            sysreg(3, 0, 12, 9, 0), sysreg(3, 0, 12, 12, 0), sysreg(3, 0, 12, 12, 1), sysreg(3, 0, 12, 12, 2), sysreg(3, 0, 12, 12, 3), sysreg(3, 0, 12, 12, 7) => .g1,
            else => .none,
        };
        const trap = switch (kind) {
            .none => false,
            .both => h & H.TC != 0,
            .dir => h & (H.TDIR | H.TC) != 0,
            .sgi => self.hcrEff() & (HCR.IMO | HCR.FMO) != 0 or h & H.TC != 0,
            .g0 => h & H.TALL0 != 0,
            .g1 => h & H.TALL1 != 0,
        };
        if (!trap) return;
        _ = try self.raiseTo(2, at, at, esrOf(EC.sysreg_trap, sysregIss(enc, rt, read)), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    fn readSys(self: *Cpu, enc: u32) ?u64 {
        if (self.iccRead(enc)) |v| return v;
        const el0 = self.state.el == 0;
        const r = &self.sys;
        const m = &self.cfg.model;
        // Readable at EL0.
        switch (enc) {
            sysreg(3, 3, 4, 2, 1) => return if (el0 and r.sctlr & (1 << 9) == 0) null else @as(u64, self.state.daif & 0xf) << 6, // DAIF
            sysreg(3, 3, 4, 4, 0) => return self.state.fpcr, // FPCR
            sysreg(3, 3, 4, 4, 1) => return self.state.fpsr, // FPSR
            sysreg(3, 3, 13, 0, 2) => return r.tpidr_el0,
            sysreg(3, 3, 13, 0, 3) => return r.tpidrro_el0,
            sysreg(3, 3, 0, 0, 1) => return if (el0 and r.sctlr & (1 << 15) == 0) null else m.ctr, // CTR_EL0 (UCT)
            sysreg(3, 3, 0, 0, 7) => return @as(u64, m.dcz_bs) | (if (el0 and r.sctlr & (1 << 14) == 0) @as(u64, 1 << 4) else 0), // DCZID_EL0 (DZP)
            sysreg(3, 3, 9, 14, 0) => return r.pmuserenr,
            else => {},
        }
        if (self.timerReg(enc)) |which| {
            if (el0 and !self.el0Timer(which, false)) return null;
            if (!self.highTimerOk(which)) return null;
            const t = &r.timer;
            // The counter as the reading (or TVAL-writing) instruction sees
            // it: with itself counted, as QEMU's icount has it (the timer
            // registers are ARM_CP_IO: the instruction ends its TB, so the
            // count is exact -- here, the clock brought up to it).
            self.syncClock();
            const now = self.last_retired + 1;
            return switch (which) {
                .hp_tval => r.cnthp.readTval(now),
                .hp_ctl => r.cnthp.readCtl(now),
                .hp_cval => r.cnthp.cval,
                .ps_tval => r.cntps.readTval(now),
                .ps_ctl => r.cntps.readCtl(now),
                .ps_cval => r.cntps.cval,
                .frq => t.frq,
                .pct => now,
                .vct => t.virtCount(now),
                .p_tval => t.phys.readTval(now),
                .p_ctl => t.phys.readCtl(now),
                .p_cval => t.phys.cval,
                .v_tval => t.virt.readTval(t.virtCount(now)),
                .v_ctl => t.virt.readCtl(t.virtCount(now)),
                .v_cval => t.virt.cval,
            };
        }
        if (el0) return null;
        if (self.state.el < minEl(enc)) return null;
        if (minEl(enc) >= 2) return self.readSysHigh(enc);
        // EL1 under an enabled EL2 sees VPIDR_EL2 and VMPIDR_EL2 as its MIDR
        // and MPIDR.
        const virt_id = self.state.el == 1 and self.el2Enabled();
        return switch (enc) {
            sysreg(3, 0, 4, 2, 2) => @as(u64, self.state.el) << 2, // CurrentEL
            sysreg(3, 0, 4, 2, 0) => self.state.spsel, // SPSel
            sysreg(3, 0, 4, 1, 0) => if (self.state.spsel == 0) null else self.sp_el0, // SP_EL0
            sysreg(3, 0, 4, 0, 0) => r.spsr,
            sysreg(3, 0, 4, 0, 1) => r.elr,
            sysreg(3, 0, 1, 0, 0) => r.sctlr,
            sysreg(3, 0, 1, 0, 1) => r.actlr,
            sysreg(3, 0, 1, 0, 2) => r.cpacr,
            sysreg(3, 0, 2, 0, 0) => r.ttbr0,
            sysreg(3, 0, 2, 0, 1) => r.ttbr1,
            sysreg(3, 0, 2, 0, 2) => r.tcr,
            sysreg(3, 0, 5, 1, 0) => r.afsr0,
            sysreg(3, 0, 5, 1, 1) => r.afsr1,
            sysreg(3, 0, 5, 2, 0) => r.esr,
            sysreg(3, 0, 6, 0, 0) => r.far,
            sysreg(3, 0, 7, 4, 0) => r.par,
            sysreg(3, 0, 10, 2, 0) => r.mair,
            sysreg(3, 0, 10, 3, 0) => r.amair,
            sysreg(3, 0, 12, 0, 0) => r.vbar,
            sysreg(3, 0, 12, 1, 1) => r.disr,
            sysreg(3, 0, 13, 0, 1) => r.contextidr,
            sysreg(3, 0, 13, 0, 4) => r.tpidr_el1,
            sysreg(3, 0, 14, 1, 0) => r.timer.kctl,
            sysreg(3, 0, 12, 1, 0) => blk: { // ISR_EL1: I (7) and F (6) pending
                const g = self.gic orelse break :blk 0;
                break :blk (@as(u64, @intFromBool(g.irqOut())) << 7) | (@as(u64, @intFromBool(g.fiqOut())) << 6);
            },
            // Identification.
            sysreg(3, 0, 0, 0, 0) => if (virt_id) r.vpidr else m.midr,
            sysreg(3, 0, 0, 0, 5) => if (virt_id) r.vmpidr else self.mpidr(),
            sysreg(3, 0, 0, 0, 6) => m.revidr, // REVIDR
            sysreg(3, 0, 0, 4, 0) => self.pfr0(),
            sysreg(3, 0, 0, 5, 0) => m.aa64dfr0,
            sysreg(3, 0, 0, 6, 0) => m.aa64isar0,
            sysreg(3, 0, 0, 7, 0) => m.aa64mmfr0,
            sysreg(3, 1, 0, 0, 1) => m.clidr,
            sysreg(3, 1, 0, 0, 0) => m.ccsidr[@min(r.csselr >> 1, 2)] | 0, // CCSIDR (CSSELR's level)
            sysreg(3, 1, 0, 0, 7) => 0, // AIDR
            sysreg(3, 2, 0, 0, 0) => r.csselr,
            // Debug and the performance monitors: kept, not acted on.
            sysreg(2, 0, 0, 2, 2) => r.mdscr,
            sysreg(2, 0, 0, 2, 0) => r.mdccint,
            sysreg(2, 0, 1, 1, 4) => r.oslsr, // OSLSR_EL1
            sysreg(3, 3, 9, 12, 0) => r.pmcr,
            sysreg(3, 3, 9, 12, 1) => r.pmcntenset,
            sysreg(3, 3, 9, 12, 3) => r.pmovsset,
            sysreg(3, 3, 9, 12, 5) => r.pmselr,
            sysreg(3, 3, 9, 13, 0) => r.pmccntr,
            sysreg(3, 3, 14, 15, 7) => r.pmccfiltr,
            sysreg(3, 0, 9, 14, 1) => r.pmintenset,
            // The Cortex-A53/A57's IMPLEMENTATION DEFINED registers QEMU
            // has (cortexa72_a57_a53_cp_reginfo), constant: L2CTLR (one
            // core), L2ECTLR, L2ACTLR, CPUACTLR, CPUECTLR, CPUMERRSR,
            // L2MERRSR read as zero; CBAR as virt's peripheral base.
            sysreg(3, 1, 11, 0, 2), sysreg(3, 1, 11, 0, 3), sysreg(3, 1, 15, 0, 0), sysreg(3, 1, 15, 2, 0), sysreg(3, 1, 15, 2, 1), sysreg(3, 1, 15, 2, 2), sysreg(3, 1, 15, 2, 3) => 0,
            sysreg(3, 1, 15, 3, 0) => 0x0800_0000,
            // The AArch32 ID registers, as QEMU's A53 and A57 have them
            // (the same values; read from QEMU 11.1.1): ID_PFR1 says the
            // Security and Virtualization Extensions with EL3 and EL2,
            // ID_DFR0 the secure debug with EL3.
            sysreg(3, 0, 0, 1, 0) => 0x0000_0131, // ID_PFR0
            sysreg(3, 0, 0, 1, 1) => 0x0001_0001 | (if (self.hasEl3()) @as(u64, 0x10) else 0) | (if (self.hasEl2()) @as(u64, 0x1000) else 0) | (if (self.gicV3()) @as(u64, 1 << 28) else 0),
            sysreg(3, 0, 0, 1, 2) => 0x0300_0006 | (if (self.hasEl3()) @as(u64, 0x60) else 0), // ID_DFR0
            sysreg(3, 0, 0, 1, 4) => 0x1010_1105, // ID_MMFR0
            sysreg(3, 0, 0, 1, 5) => 0x4000_0000,
            sysreg(3, 0, 0, 1, 6) => 0x0126_0000,
            sysreg(3, 0, 0, 1, 7) => 0x0210_2211,
            sysreg(3, 0, 0, 2, 0) => 0x0210_1110, // ID_ISAR0
            sysreg(3, 0, 0, 2, 1) => 0x1311_2111,
            sysreg(3, 0, 0, 2, 2) => 0x2123_2042,
            sysreg(3, 0, 0, 2, 3) => 0x0111_2131,
            sysreg(3, 0, 0, 2, 4) => 0x0001_1142,
            sysreg(3, 0, 0, 2, 5) => 0x0001_1121,
            sysreg(3, 0, 0, 3, 0) => 0x1011_0222, // MVFR0
            sysreg(3, 0, 0, 3, 1) => 0x1211_1111,
            sysreg(3, 0, 0, 3, 2) => 0x0000_0043,
            else => blk: {
                // The rest of the ID space (op0 3, op1 0, CRn 0, CRm 1-7):
                // reads as zero, which says "not implemented" field by
                // field -- what the architecture reserves it for.
                if (enc >> 7 == (3 << 7) | (0 << 4) | 0 and (enc >> 3) & 0xf >= 1 and (enc >> 3) & 0xf <= 7) break :blk 0;
                break :blk null;
            },
        };
    }

    /// MSR: false when the register does not exist here or this EL may not
    /// write it.
    fn writeSys(self: *Cpu, enc: u32, v: u64) bool {
        if (self.iccWrite(enc, v)) return true;
        const el0 = self.state.el == 0;
        const r = &self.sys;
        switch (enc) {
            sysreg(3, 3, 4, 2, 1) => {
                if (el0 and r.sctlr & (1 << 9) == 0) return false;
                self.state.daif = @truncate((v >> 6) & 0xf);
                return true;
            },
            sysreg(3, 3, 4, 4, 0) => {
                self.state.fpcr = @truncate(v & (0x07f7_9f00 | @as(u64, if (self.cfg.model.aa32_max) 0x0008_0000 else 0)));
                return true;
            },
            sysreg(3, 3, 4, 4, 1) => {
                self.state.fpsr = @truncate(v & 0xf800_009f);
                return true;
            },
            sysreg(3, 3, 13, 0, 2) => {
                r.tpidr_el0 = v;
                return true;
            },
            sysreg(3, 3, 9, 14, 0) => {
                if (el0) return false;
                r.pmuserenr = v & 0xf;
                return true;
            },
            else => {},
        }
        if (self.timerReg(enc)) |which| {
            if (el0 and !self.el0Timer(which, true)) return false;
            if (!self.highTimerOk(which)) return false;
            const t = &r.timer;
            // The counter as the reading (or TVAL-writing) instruction sees
            // it: with itself counted, as QEMU's icount has it (the timer
            // registers are ARM_CP_IO: the instruction ends its TB, so the
            // count is exact -- here, the clock brought up to it).
            self.syncClock();
            const now = self.last_retired + 1;
            // gt_ctl_write recalculates (timer_mod) only when ENABLE
            // toggles; an IMASK change leaves QEMU's timer as it was.
            const recalc = switch (which) {
                .p_ctl, .v_ctl, .hp_ctl, .ps_ctl => (self.channelCtl(channelOf(which).?) ^ v) & 1 != 0,
                else => true,
            };
            switch (which) {
                .hp_tval => r.cnthp.writeTval(now, @truncate(v)),
                .hp_ctl => r.cnthp.writeCtl(@truncate(v)),
                .hp_cval => r.cnthp.cval = v,
                .ps_tval => r.cntps.writeTval(now, @truncate(v)),
                .ps_ctl => r.cntps.writeCtl(@truncate(v)),
                .ps_cval => r.cntps.cval = v,
                .frq => {
                    if (el0) return false;
                    t.frq = @truncate(v);
                },
                .pct, .vct => return false,
                .p_tval => t.phys.writeTval(now, @truncate(v)),
                .p_ctl => t.phys.writeCtl(@truncate(v)),
                .p_cval => t.phys.cval = v,
                .v_tval => t.virt.writeTval(t.virtCount(now), @truncate(v)),
                .v_ctl => t.virt.writeCtl(@truncate(v)),
                .v_cval => t.virt.cval = v,
            }
            self.updateTimer(self.last_retired);
            // Several cores: the scheduler hears of the timer armed (QEMU's
            // gt_recalc_timer: timer_mod of that channel's timer, any write
            // to it) when it comes before this core's other channels -- the
            // scheduler counts every other deadline (PLAN.md M29 EX-1).
            if (self.peers != null and recalc) if (channelOf(which)) |ch| if (self.channelArmed(ch, self.last_retired)) |at| {
                var others: u64 = std.math.maxInt(u64);
                for (0..4) |k| {
                    if (k == ch) continue;
                    if (self.channelArmed(k, self.last_retired)) |d| others = @min(others, d);
                }
                if (at < others) self.space.deadlineArmed(at, self.cfg.index);
            };
            return true;
        }
        if (el0) return false;
        if (self.state.el < minEl(enc)) return false;
        if (minEl(enc) >= 2) return self.writeSysHigh(enc, v);
        switch (enc) {
            sysreg(3, 0, 4, 2, 0) => {
                self.spStash();
                self.state.spsel = @truncate(v & 1);
                self.spLoad();
            },
            sysreg(3, 0, 4, 1, 0) => {
                if (self.state.spsel == 0) return false;
                self.sp_el0 = v;
            },
            sysreg(3, 0, 4, 0, 0) => r.spsr = v,
            sysreg(3, 0, 4, 0, 1) => r.elr = v,
            sysreg(3, 0, 1, 0, 0) => {
                r.sctlr = v & ~SCTLR_MTE;
                self.translationRegsWritten();
            },
            sysreg(3, 0, 1, 0, 1) => r.actlr = v,
            sysreg(3, 0, 1, 0, 2) => {
                r.cpacr = v & (3 << 20);
                // Whether SIMD&FP may run is in the block key (MODE_FP,
                // `mode`), and an MSR ends its block with exit_tb, so the next
                // lookup sees it: the blocks stay. (They all went here once;
                // KVM writes CPTR_EL2 on every guest entry and exit.)
            },
            // A new table base or ASID changes what a VA means: the fast
            // path's TLB and the translated blocks (keyed by VA) go. The
            // core's TLB is tagged by ASID and keeps its entries.
            sysreg(3, 0, 2, 0, 0) => {
                const old = r.ttbr0;
                r.ttbr0 = v;
                self.space.tlb.flush();
                self.ttbrWritten(0, old);
            },
            sysreg(3, 0, 2, 0, 1) => {
                const old = r.ttbr1;
                r.ttbr1 = v;
                self.space.tlb.flush();
                self.ttbrWritten(1, old);
            },
            sysreg(3, 0, 2, 0, 2) => {
                r.tcr = v;
                self.flushTranslation();
            },
            sysreg(3, 0, 5, 1, 0) => r.afsr0 = v,
            sysreg(3, 0, 5, 1, 1) => r.afsr1 = v,
            sysreg(3, 0, 5, 2, 0) => r.esr = v,
            sysreg(3, 0, 6, 0, 0) => r.far = v,
            sysreg(3, 0, 7, 4, 0) => r.par = v,
            sysreg(3, 0, 10, 2, 0) => r.mair = v,
            sysreg(3, 0, 10, 3, 0) => r.amair = v,
            sysreg(3, 0, 12, 0, 0) => r.vbar = v & ~@as(u64, 0x1f),
            sysreg(3, 0, 12, 1, 1) => r.disr = v,
            sysreg(3, 0, 13, 0, 1) => r.contextidr = v,
            sysreg(3, 0, 13, 0, 4) => r.tpidr_el1 = v,
            sysreg(3, 0, 14, 1, 0) => r.timer.kctl = @truncate(v & 0x3ff),
            sysreg(3, 3, 13, 0, 3) => r.tpidrro_el0 = v,
            sysreg(3, 2, 0, 0, 0) => r.csselr = v & 0xf,
            sysreg(2, 0, 0, 2, 2) => r.mdscr = v,
            sysreg(2, 0, 0, 2, 0) => r.mdccint = v,
            sysreg(2, 0, 1, 0, 4) => r.oslsr = (r.oslsr & ~@as(u64, 2)) | ((v & 1) << 1), // OSLAR_EL1
            sysreg(2, 0, 1, 3, 4) => {}, // OSDLR_EL1
            sysreg(2, 0, 0, 0, 2), sysreg(2, 0, 0, 0, 5), sysreg(2, 0, 0, 0, 4), sysreg(2, 0, 0, 0, 6), sysreg(2, 0, 0, 0, 7) => {}, // the debug watch/breakpoint registers: no debug here
            sysreg(3, 3, 9, 12, 0) => r.pmcr = (r.pmcr & ~@as(u64, 0x7f)) | (v & 0x79),
            sysreg(3, 3, 9, 12, 1) => r.pmcntenset |= v,
            sysreg(3, 3, 9, 12, 2) => r.pmcntenset &= ~v,
            sysreg(3, 3, 9, 12, 3) => r.pmovsset &= ~v, // PMOVSCLR
            sysreg(3, 3, 9, 14, 3) => r.pmovsset |= v,
            sysreg(3, 3, 9, 12, 5) => r.pmselr = v & 0x1f,
            sysreg(3, 3, 9, 13, 0) => r.pmccntr = v,
            sysreg(3, 3, 14, 15, 7) => r.pmccfiltr = v,
            sysreg(3, 0, 9, 14, 1) => r.pmintenset |= v,
            sysreg(3, 0, 9, 14, 2) => r.pmintenset &= ~v,
            // The IMPLEMENTATION DEFINED registers above: writes ignored.
            sysreg(3, 1, 11, 0, 2), sysreg(3, 1, 11, 0, 3), sysreg(3, 1, 15, 0, 0), sysreg(3, 1, 15, 2, 0), sysreg(3, 1, 15, 2, 1), sysreg(3, 1, 15, 2, 2), sysreg(3, 1, 15, 2, 3) => {},
            else => return false,
        }
        return true;
    }

    /// The lowest EL a system register is reached from, by its op1 (the
    /// EL0 ones, op1 3, are sorted out before): EL2's at op1 4 (and 5, the
    /// EL12/EL02 aliases this core has not), EL3's at 6; the rest EL1.
    fn minEl(enc: u32) u2 {
        return switch ((enc >> 11) & 7) {
            4, 5 => 2,
            6 => 3,
            else => 1,
        };
    }

    /// ID_AA64PFR0_EL1: the model's EL0/EL1 fields, and EL2's and EL3's
    /// (AArch64 and AArch32, as QEMU's A53/A57) where the core has them;
    /// GIC 1 with a GICv3 (its system register interface), as QEMU's
    /// id_aa64pfr0_read.
    fn pfr0(self: *const Cpu) u64 {
        var v = self.cfg.model.aa64pfr0;
        if (self.hasEl2()) v |= 0x200;
        if (self.hasEl3()) v |= 0x2000;
        if (self.gicV3()) v |= 1 << 24;
        return v;
    }

    /// A GICv3, whose CPU interface is the ICC_* system registers.
    fn gicV3(self: *const Cpu) bool {
        const g = self.gic orelse return false;
        return g.version == .v3;
    }

    /// MRS of an EL2 or EL3 register (op1 4-6), at an EL allowed it.
    fn readSysHigh(self: *Cpu, enc: u32) ?u64 {
        const r = &self.sys;
        if (!self.hasEl2()) return null;
        if (enc >> 11 & 7 == 6 and !self.hasEl3()) return null;
        return switch (enc) {
            sysreg(3, 4, 0, 0, 0) => r.vpidr,
            sysreg(3, 4, 0, 0, 5) => r.vmpidr,
            sysreg(3, 4, 1, 0, 0) => r.sctlr2,
            sysreg(3, 4, 1, 0, 1) => r.actlr2,
            sysreg(3, 4, 1, 1, 0) => r.hcr,
            sysreg(3, 4, 1, 1, 1) => r.mdcr2,
            sysreg(3, 4, 1, 1, 2) => r.cptr2,
            sysreg(3, 4, 1, 1, 3) => r.hstr,
            sysreg(3, 4, 1, 1, 7) => r.hacr,
            sysreg(3, 4, 2, 0, 0) => r.ttbr0_2,
            sysreg(3, 4, 2, 0, 2) => r.tcr2,
            sysreg(3, 4, 2, 1, 0) => r.vttbr,
            sysreg(3, 4, 2, 1, 2) => r.vtcr,
            sysreg(3, 4, 3, 0, 0) => r.dacr32,
            sysreg(3, 4, 4, 0, 0) => r.spsr2,
            sysreg(3, 4, 4, 0, 1) => r.elr2,
            sysreg(3, 4, 4, 1, 0) => self.spRead(1), // SP_EL1
            sysreg(3, 4, 4, 3, 0), sysreg(3, 4, 4, 3, 1), sysreg(3, 4, 4, 3, 2), sysreg(3, 4, 4, 3, 3) => r.spsr_aa32[enc & 3],
            sysreg(3, 4, 5, 0, 1) => r.ifsr32,
            sysreg(3, 4, 5, 1, 0) => r.afsr0_2,
            sysreg(3, 4, 5, 1, 1) => r.afsr1_2,
            sysreg(3, 4, 5, 2, 0) => r.esr2,
            sysreg(3, 4, 5, 3, 0) => r.fpexc32,
            sysreg(3, 4, 6, 0, 0) => r.far2,
            sysreg(3, 4, 6, 0, 4) => r.hpfar,
            sysreg(3, 4, 10, 2, 0) => r.mair2,
            sysreg(3, 4, 10, 3, 0) => r.amair2,
            sysreg(3, 4, 12, 0, 0) => r.vbar2,
            sysreg(3, 4, 12, 0, 1) => if (self.hasEl3()) null else 0, // RVBAR_EL2
            sysreg(3, 4, 13, 0, 2) => r.tpidr2,
            sysreg(3, 4, 14, 0, 3) => r.timer.voff,
            sysreg(3, 4, 14, 1, 0) => r.cnthctl,
            sysreg(3, 6, 1, 0, 0) => r.sctlr3,
            sysreg(3, 6, 1, 0, 1) => r.actlr3,
            sysreg(3, 6, 1, 1, 0) => r.scr,
            sysreg(3, 6, 1, 1, 1) => r.sder32,
            sysreg(3, 6, 1, 1, 2) => r.cptr3,
            sysreg(3, 6, 1, 3, 1) => r.mdcr3,
            sysreg(3, 6, 2, 0, 0) => r.ttbr0_3,
            sysreg(3, 6, 2, 0, 2) => r.tcr3,
            sysreg(3, 6, 4, 0, 0) => r.spsr3,
            sysreg(3, 6, 4, 0, 1) => r.elr3,
            sysreg(3, 6, 4, 1, 0) => self.spRead(2), // SP_EL2
            sysreg(3, 6, 5, 1, 0) => r.afsr0_3,
            sysreg(3, 6, 5, 1, 1) => r.afsr1_3,
            sysreg(3, 6, 5, 2, 0) => r.esr3,
            sysreg(3, 6, 6, 0, 0) => r.far3,
            sysreg(3, 6, 10, 2, 0) => r.mair3,
            sysreg(3, 6, 10, 3, 0) => r.amair3,
            sysreg(3, 6, 12, 0, 0) => r.vbar3,
            sysreg(3, 6, 12, 0, 1) => 0, // RVBAR_EL3
            sysreg(3, 6, 13, 0, 2) => r.tpidr3,
            else => null,
        };
    }

    /// MSR of an EL2 or EL3 register.
    fn writeSysHigh(self: *Cpu, enc: u32, v: u64) bool {
        const r = &self.sys;
        if (!self.hasEl2()) return false;
        if (enc >> 11 & 7 == 6 and !self.hasEl3()) return false;
        switch (enc) {
            sysreg(3, 4, 0, 0, 0) => r.vpidr = v,
            sysreg(3, 4, 0, 0, 5) => r.vmpidr = v,
            sysreg(3, 4, 1, 0, 0) => {
                r.sctlr2 = v & ~SCTLR_MTE;
                self.translationRegsWritten();
            },
            sysreg(3, 4, 1, 0, 1) => r.actlr2 = v,
            sysreg(3, 4, 1, 1, 0) => {
                // ARMv8.0's bits 33:0, HCD RES0 with EL3 present.
                var mask: u64 = (1 << 34) - 1;
                if (self.hasEl3()) mask &= ~HCR.HCD;
                r.hcr = v & mask;
                self.translationRegsWritten();
                self.exit_request = true;
            },
            sysreg(3, 4, 1, 1, 1) => r.mdcr2 = v,
            sysreg(3, 4, 1, 1, 2) => {
                r.cptr2 = v;
                // Whether SIMD&FP may run is in the block key (MODE_FP,
                // `mode`), and an MSR ends its block with exit_tb, so the next
                // lookup sees it: the blocks stay. (They all went here once;
                // KVM writes CPTR_EL2 on every guest entry and exit.)
            },
            sysreg(3, 4, 1, 1, 3) => r.hstr = v,
            sysreg(3, 4, 1, 1, 7) => r.hacr = v,
            sysreg(3, 4, 2, 0, 0) => {
                r.ttbr0_2 = v;
                self.translationRegsWritten();
            },
            sysreg(3, 4, 2, 0, 2) => {
                r.tcr2 = v;
                self.translationRegsWritten();
            },
            sysreg(3, 4, 2, 1, 0) => {
                r.vttbr = v;
                self.translationRegsWritten();
            },
            sysreg(3, 4, 2, 1, 2) => {
                r.vtcr = v;
                self.translationRegsWritten();
            },
            sysreg(3, 4, 3, 0, 0) => r.dacr32 = v,
            sysreg(3, 4, 4, 0, 0) => r.spsr2 = v,
            sysreg(3, 4, 4, 0, 1) => r.elr2 = v,
            sysreg(3, 4, 4, 1, 0) => self.spWrite(1, v),
            sysreg(3, 4, 4, 3, 0), sysreg(3, 4, 4, 3, 1), sysreg(3, 4, 4, 3, 2), sysreg(3, 4, 4, 3, 3) => r.spsr_aa32[enc & 3] = v,
            sysreg(3, 4, 5, 0, 1) => r.ifsr32 = v,
            sysreg(3, 4, 5, 1, 0) => r.afsr0_2 = v,
            sysreg(3, 4, 5, 1, 1) => r.afsr1_2 = v,
            sysreg(3, 4, 5, 2, 0) => r.esr2 = v,
            sysreg(3, 4, 5, 3, 0) => r.fpexc32 = v,
            sysreg(3, 4, 6, 0, 0) => r.far2 = v,
            sysreg(3, 4, 6, 0, 4) => r.hpfar = v,
            sysreg(3, 4, 10, 2, 0) => r.mair2 = v,
            sysreg(3, 4, 10, 3, 0) => r.amair2 = v,
            sysreg(3, 4, 12, 0, 0) => r.vbar2 = v & ~@as(u64, 0x1f),
            sysreg(3, 4, 13, 0, 2) => r.tpidr2 = v,
            sysreg(3, 4, 14, 0, 3) => {
                r.timer.voff = v;
                self.updateTimer(self.last_retired);
            },
            sysreg(3, 4, 14, 1, 0) => r.cnthctl = v & 0xfff, // EL0* and EL1* enables, EVNT*
            sysreg(3, 6, 1, 0, 0) => {
                r.sctlr3 = v & ~SCTLR_MTE3;
                self.translationRegsWritten();
            },
            sysreg(3, 6, 1, 0, 1) => r.actlr3 = v,
            sysreg(3, 6, 1, 1, 0) => {
                // ARMv8.0's bits 13:0 less NET (6); FW and AW (5:4) RES1;
                // HCE RES0 with no EL2. A change of NS changes the Security
                // state below EL3 (the regime is checked on the way down).
                var mask: u64 = 0x3fff & ~@as(u64, 0x40);
                if (!self.hasEl2()) mask &= ~SCR.HCE;
                r.scr = (v | 0x30) & mask;
                self.exit_request = true;
            },
            sysreg(3, 6, 1, 1, 1) => r.sder32 = v,
            sysreg(3, 6, 1, 1, 2) => {
                r.cptr3 = v;
                // Whether SIMD&FP may run is in the block key (MODE_FP,
                // `mode`), and an MSR ends its block with exit_tb, so the next
                // lookup sees it: the blocks stay. (They all went here once;
                // KVM writes CPTR_EL2 on every guest entry and exit.)
            },
            sysreg(3, 6, 1, 3, 1) => r.mdcr3 = v,
            sysreg(3, 6, 2, 0, 0) => {
                r.ttbr0_3 = v;
                self.translationRegsWritten();
            },
            sysreg(3, 6, 2, 0, 2) => {
                r.tcr3 = v;
                self.translationRegsWritten();
            },
            sysreg(3, 6, 4, 0, 0) => r.spsr3 = v,
            sysreg(3, 6, 4, 0, 1) => r.elr3 = v,
            sysreg(3, 6, 4, 1, 0) => self.spWrite(2, v),
            sysreg(3, 6, 5, 1, 0) => r.afsr0_3 = v,
            sysreg(3, 6, 5, 1, 1) => r.afsr1_3 = v,
            sysreg(3, 6, 5, 2, 0) => r.esr3 = v,
            sysreg(3, 6, 6, 0, 0) => r.far3 = v,
            sysreg(3, 6, 10, 2, 0) => r.mair3 = v,
            sysreg(3, 6, 10, 3, 0) => r.amair3 = v,
            sysreg(3, 6, 12, 0, 0) => r.vbar3 = v & ~@as(u64, 0x1f),
            sysreg(3, 6, 12, 0, 2) => {}, // RMR_EL3: no warm reset asked for
            sysreg(3, 6, 13, 0, 2) => r.tpidr3 = v,
            else => return false,
        }
        return true;
    }

    /// A register translation reads changed (an SCTLR, TCR, TTBR, HCR):
    /// whatever caches it goes, and the MMU and alignment checks follow
    /// the current regime.
    fn translationRegsWritten(self: *Cpu) void {
        self.syncUnalign();
        self.flushTranslation();
        self.syncMmu();
    }

    const TimerReg = enum { frq, pct, vct, p_tval, p_ctl, p_cval, v_tval, v_ctl, v_cval, hp_tval, hp_ctl, hp_cval, ps_tval, ps_ctl, ps_cval };

    /// EL2's timer (CNTHP_*) from EL2 and EL3; the secure physical timer
    /// (CNTPS_*) from EL3, or Secure EL1 with SCR_EL3.ST (QEMU's
    /// gt_stimer_access; without ST, timerTrap's trap to EL3 came first).
    fn highTimerOk(self: *const Cpu, which: TimerReg) bool {
        const el = self.state.el;
        return switch (which) {
            .hp_tval, .hp_ctl, .hp_cval => self.hasEl2() and el >= 2,
            .ps_tval, .ps_ctl, .ps_cval => self.hasEl3() and (el == 3 or (el == 1 and self.secureBelowEl3() and self.sys.scr & SCR.ST != 0)),
            else => true,
        };
    }

    /// Which generic-timer register an encoding is (op0 3, op1 3, CRn 14),
    /// if the core has the timer (a GIC to deliver it); CNTFRQ and the
    /// counters read without one, as on QEMU.
    fn timerReg(self: *const Cpu, enc: u32) ?TimerReg {
        const always: ?TimerReg = switch (enc) {
            sysreg(3, 3, 14, 0, 0) => .frq,
            sysreg(3, 3, 14, 0, 1) => .pct,
            sysreg(3, 3, 14, 0, 2) => .vct,
            else => null,
        };
        if (always) |w| return w;
        if (self.gic == null) return null;
        return switch (enc) {
            sysreg(3, 3, 14, 2, 0) => .p_tval,
            sysreg(3, 3, 14, 2, 1) => .p_ctl,
            sysreg(3, 3, 14, 2, 2) => .p_cval,
            sysreg(3, 3, 14, 3, 0) => .v_tval,
            sysreg(3, 3, 14, 3, 1) => .v_ctl,
            sysreg(3, 3, 14, 3, 2) => .v_cval,
            sysreg(3, 4, 14, 2, 0) => .hp_tval,
            sysreg(3, 4, 14, 2, 1) => .hp_ctl,
            sysreg(3, 4, 14, 2, 2) => .hp_cval,
            sysreg(3, 7, 14, 2, 0) => .ps_tval,
            sysreg(3, 7, 14, 2, 1) => .ps_ctl,
            sysreg(3, 7, 14, 2, 2) => .ps_cval,
            else => null,
        };
    }

    /// May EL0 reach this timer register? CNTKCTL_EL1 decides: EL0PCTEN
    /// (bit 0) and EL0VCTEN (1) open the counters and, either, CNTFRQ for
    /// reading; EL0VTEN (8) and EL0PTEN (9) the timers.
    fn el0Timer(self: *const Cpu, which: TimerReg, write: bool) bool {
        const k = self.sys.timer.kctl;
        return switch (which) {
            .frq => !write and k & 3 != 0,
            .pct => !write and k & 1 != 0,
            .vct => !write and k & 2 != 0,
            .p_tval, .p_ctl, .p_cval => k & (1 << 9) != 0,
            .v_tval, .v_ctl, .v_cval => k & (1 << 8) != 0,
            else => false,
        };
    }

    // -- AArch32 at EL0 (PLAN.md M25 EL-2) ------------------------------------
    //
    // An AArch64 EL1 (or EL2) may ERET to AArch32 at EL0: SPSR.M[4] set,
    // M[3:0] User. The core then runs the 32-bit profiles' A32/T32 lifter
    // over its own state (`aa32_layout`: r0-r14 the low words of x0-x14,
    // r15 of the PC), keyed by `lift.MODE_AA32`, and its helpers are these
    // (`aa32_helper_table`, after A64's). Exceptions go back to AArch64 at
    // the 0x600 group with the AArch32 syndromes QEMU gives them.

    /// CPSR.T, CPSR.E and PSTATE.IL's bit in an AArch32 PSR.
    const CPSR_T: u32 = 1 << 5;
    const CPSR_E: u32 = 1 << 9;
    const CPSR_IL: u32 = 1 << 20;

    /// The AArch32 exception classes (ESR_ELx.EC) beside A64's.
    const EC32 = struct {
        const cp15_rt: u6 = 0x03;
        const cp15_rrt: u6 = 0x04;
        const svc: u6 = 0x11;
        const bkpt: u6 = 0x38;
    };

    /// FPSCR's AArch32 view of FPCR (AHP, DN, FZ, RMode, Stride, Len) and of
    /// FPSR (NZCV, QC, the cumulative flags).
    const FPSCR_FPCR: u32 = 0x07f7_0000;
    const FPSCR_FPSR: u32 = 0xf800_009f;

    /// The CPSR an AArch32 state has (QEMU's cpsr_read): the flags, Q, IT,
    /// GE, A/I/F from DAIF, and M, T, E and IL.
    pub fn cpsr32Of(st: *const State) u32 {
        return (st.nf << 31) | (st.zf << 30) | (st.cf << 29) | (st.vf << 28) | (st.qf << 27) |
            ((st.itstate & 3) << 25) | (st.ge << 16) | ((st.itstate & 0xfc) << 8) | ((st.daif & 7) << 6) | st.cpsr_ctl;
    }

    /// ERET to AArch32 EL0 (QEMU's exception_return, cpsr_write_from_spsr_elx
    /// and aarch64_sync_64_to_32): SP_ELx put away and SP_EL0 current (no
    /// AArch32 register reaches it), the CPSR from SPSR -- A, I and F into
    /// DAIF, D left as it is -- FPSCR made from FPCR and FPSR, PC from ELR
    /// with its low bit (Thumb) or two (A32) clear.
    fn enterAa32(self: *Cpu, spsr: u32, elr: u64) void {
        const s = &self.state;
        self.spStash();
        s.el = 0;
        s.spsel = 0;
        self.spLoad();
        s.aa32 = 1;
        s.cpsr_ctl = spsr & (0x1f | CPSR_T | CPSR_E | CPSR_IL);
        self.il = spsr & CPSR_IL != 0;
        s.qf = (spsr >> 27) & 1;
        s.ge = (spsr >> 16) & 0xf;
        s.itstate = ((spsr >> 25) & 3) | ((spsr >> 8) & 0xfc);
        s.daif = (s.daif & 8) | ((spsr >> 6) & 7);
        s.fpscr = (s.fpcr & self.fpscrFpcr()) | (s.fpsr & FPSCR_FPSR);
        const pc32: u32 = @truncate(elr);
        s.pc = pc32 & ~@as(u32, if (spsr & CPSR_T != 0) 1 else 3);
    }

    /// An exception from AArch32 EL0 (QEMU's aarch64_sync_32_to_64): the X
    /// registers are the AArch32 ones zero-extended -- x0-x14 r0-r14, x15-x30
    /// the other modes' banked registers, which EL0 cannot change, so what
    /// they held truncated -- FPSCR goes back into FPSR and FPCR, and the
    /// AArch32-only state is cleared.
    fn leaveAa32(self: *Cpu) void {
        const s = &self.state;
        for (&s.x) |*r| r.* &= 0xffff_ffff;
        s.fpsr = s.fpscr & FPSCR_FPSR;
        s.fpcr = (s.fpcr & ~self.fpscrFpcr()) | (s.fpscr & self.fpscrFpcr());
        s.aa32 = 0;
        s.cpsr_ctl = 0;
        s.itstate = 0;
        s.qf = 0;
        s.ge = 0;
        s.fpscr = 0;
    }

    /// FPSCR's FPCR bits: and FZ16 where AArch32 has FEAT_FP16 (`max`).
    fn fpscrFpcr(self: *const Cpu) u32 {
        return FPSCR_FPCR | @as(u32, if (self.cfg.model.aa32_max) 0x0008_0000 else 0);
    }

    fn thumb32(self: *const Cpu) bool {
        return self.state.cpsr_ctl & CPSR_T != 0;
    }

    /// An ESR with its IL bit as given (a 16-bit Thumb instruction has it
    /// clear).
    fn esr32(ec: u6, wide: bool, iss: u64) u64 {
        return (@as(u64, ec) << 26) | (if (wide) @as(u64, 1 << 25) else 0) | (iss & 0x1ff_ffff);
    }

    /// The A32 or T32 instruction at `at`, as one word (T32: hw1 high).
    fn insn32(self: *Cpu, at: u64) u32 {
        if (!self.thumb32()) return @truncate(self.space.fetch(at, 4, .little) catch 0);
        const hw1: u32 = @truncate(self.space.fetch(at, 2, .little) catch 0);
        if (hw1 >> 11 < 0b11101) return hw1;
        const hw2: u32 = @truncate(self.space.fetch(at +% 2, 2, .little) catch 0);
        return (hw1 << 16) | hw2;
    }

    /// An exception at the AArch32 instruction `at` (its ELR), SPSR with
    /// the ITSTATE `it` it had before it.
    fn raise32(self: *Cpu, at: u64, it: u64, target: ?u2, esr: u64, why: Stop) interp.HelperError!u64 {
        self.state.itstate = @truncate(it);
        return self.raiseTo(target orelse self.syncTarget(), at, at, esr, null, why);
    }

    /// UNDEFINED: EC 0, IL set (QEMU's syn_uncategorized).
    fn undef32(self: *Cpu, at: u64, it: u64) interp.HelperError!u64 {
        return self.raise32(at, it, null, esrOf(EC.unknown, 0), .{ .undefined_instruction = .{ .pc = at, .insn = self.insn32(at) } });
    }

    /// SIMD&FP trapped (`fpTrapEl`): EC 0x07 with QEMU's AArch32 syndrome
    /// squashed to AArch64's (CV, COND 0xe), uncategorized when HCR_EL2.TGE
    /// sends EL1's trap to EL2 -- as `hFpTrap`.
    fn fpTrap32(self: *Cpu, at: u64, it: u64) interp.HelperError!u64 {
        var target = self.fpTrapEl() orelse 1;
        var esr = esrOf(EC.fp, (1 << 24) | (0xe << 20));
        if (target == 1 and self.hcrEff() & HCR.TGE != 0) {
            target = 2;
            esr = esrOf(EC.unknown, 0);
        }
        return self.raise32(at, it, target, esr, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// What `aa32Calls` appends to a helper call: the instruction's
    /// address (for those not given it) and its ITSTATE before it (for
    /// those that may raise an exception at the instruction, which QEMU
    /// takes with the instruction's own ITSTATE; SVC's and a trapped WFI's
    /// are the state after it, as QEMU's are, so they need none).
    fn aa32Extra(id: a32_lift.HelperId) struct { pc: bool = false, it: bool = false } {
        return switch (id) {
            .undefined_insn, .bkpt, .cp_read, .cp_write, .cp_read64, .cp_write64, .fp_check, .vmrs, .vmsr, .hvc, .exc_return, .banked_sp => .{ .it = true },
            .neon, .user_get, .user_set, .rfe, .setend, .psr_read => .{ .pc = true, .it = true },
            else => .{},
        };
    }

    /// The helpers of the shared lifter's table that only the M profile
    /// calls: a stop.
    fn h32NotHere(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.pc });
    }

    fn h32Nop(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = ctx;
        _ = args;
        return 0;
    }

    /// BXWritePC as QEMU's gen_bx has it: bit 0 the Thumb bit, cleared from
    /// the PC (bit 1 of an A32 target is left for the fetch to fault on).
    fn h32BxWritePc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const s = &from(ctx).state;
        const t: u32 = @truncate(args[0]);
        if (t & 1 != 0) s.cpsr_ctl |= CPSR_T else s.cpsr_ctl &= ~CPSR_T;
        s.pc = t & ~@as(u32, 1);
        return 0;
    }

    /// (pc, encoding, it).
    fn h32Undefined(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.cfg.fault_log) |w| {
            w.print("fault: undef at pc=0x{x:0>16} (AArch32 insn 0x{x:0>8})\n", .{ args[0], @as(u32, @truncate(args[1])) }) catch {};
            w.flush() catch {};
        }
        return self.undef32(args[0], args[2]);
    }

    /// SVC (pc, imm): EC 0x11, the immediate's low 16 bits, IL clear for
    /// Thumb's (QEMU's syn_aa32_svc); ELR the next instruction, which PC
    /// already is.
    fn h32Svc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.takeException(.sync, self.state.pc, esr32(EC32.svc, !self.thumb32(), args[1] & 0xffff), null);
        return 0;
    }

    /// WFI, trapped as `hWfi` traps it, with the AArch32 syndrome (QEMU's
    /// syn_wfx(1, 0xe, 0, false, WFI, 16-bit)) and ITSTATE after it.
    fn h32Wfi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const wide = !self.thumb32() or self.insn32(at) > 0xffff;
        const esr = esr32(EC.wfx, wide, (1 << 24) | (0xe << 20));
        const why: Stop = .{ .undefined_instruction = .{ .pc = at, .insn = 0 } };
        if (self.sys.sctlr & (1 << 16) == 0) return self.raise(at, at, esr, null, why);
        if (self.hcrEff() & HCR.TWI != 0) return self.raiseTo(2, at, at, esr, null, why);
        if (self.hasEl3() and self.sys.scr & SCR.TWI != 0) return self.raiseTo(3, at, at, esr, null, why);
        self.sleeping = .wfi;
        self.sleep_pc = at;
        return 0;
    }

    /// BKPT (pc, imm, it): EC 0x38 (QEMU's syn_aa32_bkpt), or a stop with
    /// --stop-on-fault, as A64's BRK.
    fn h32Bkpt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        if (self.cfg.stop_on_fault) return self.stopWith(.{ .bkpt = .{ .pc = at, .imm = @truncate(args[1]) } });
        return self.raise32(at, args[2], null, esr32(EC32.bkpt, !self.thumb32(), args[1] & 0xffff), .{ .bkpt = .{ .pc = at, .imm = @truncate(args[1]) } });
    }

    /// HVC (pc, imm, it): UNDEFINED at EL0.
    fn h32Hvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        return from(ctx).undef32(args[0], args[2]);
    }

    /// (target, pc, it): an exception return (MOVS PC, LR; LDM with PC
    /// and ^), UNDEFINED in User mode as QEMU chooses.
    fn h32ExcReturn(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        return from(ctx).undef32(args[1], args[2]);
    }

    /// LDM/STM of the User registers (r, [v,] pc, it): UNDEFINED in User
    /// mode (QEMU).
    fn h32UserGet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        return from(ctx).undef32(args[1], args[2]);
    }

    fn h32UserSet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        return from(ctx).undef32(args[2], args[3]);
    }

    /// SRS (mode, pc, next, it) and RFE (cpsr, target, pc, it): UNDEFINED
    /// in User mode.
    fn h32BankedSp(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        return from(ctx).undef32(args[1], args[3]);
    }

    fn h32Rfe(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        return from(ctx).undef32(args[2], args[3]);
    }

    /// SETEND (e, pc, it): CPSR.E (QEMU has no SCTLR_EL1.SED trap).
    fn h32Setend(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const s = &from(ctx).state;
        if (args[0] != 0) s.cpsr_ctl |= CPSR_E else s.cpsr_ctl &= ~CPSR_E;
        return 0;
    }

    /// MRS (spsr, pc, it): the CPSR less its execution-state bits (T, IT,
    /// J, IL: QEMU's helper_cpsr_read); SPSR is UNDEFINED in User mode.
    fn h32PsrRead(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] == 1) return self.undef32(args[1], args[2]);
        return cpsr32Of(&self.state) & ~@as(u32, 0x0710_fc20);
    }

    /// MSR (spsr, mask, value, pc): User mode writes only NZCV, Q and GE
    /// (QEMU's msr_mask, CPSR_USER); SPSR is UNDEFINED (with the ITSTATE
    /// the state holds: this call has no room for the one before it).
    fn h32PsrWrite(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const s = &self.state;
        if (args[0] == 1) return self.undef32(args[3], s.itstate);
        const mask: u4 = @truncate(args[1]);
        const v: u32 = @truncate(args[2]);
        if (mask & 8 != 0) {
            s.nf = v >> 31;
            s.zf = (v >> 30) & 1;
            s.cf = (v >> 29) & 1;
            s.vf = (v >> 28) & 1;
            s.qf = (v >> 27) & 1;
        }
        if (mask & 4 != 0) s.ge = (v >> 16) & 0xf;
        return 0;
    }

    /// The AArch64 register a CP15 access at EL0 reaches, as its MRS/MSR
    /// encoding: the thread ID registers and the generic timer's, the ones
    /// User mode can name at all. `wide` is MRRC/MCRR's (opc1, CRm).
    fn cp15Reg(enc: u32, wide: bool) ?u32 {
        if (wide) {
            const op1 = (enc >> 12) & 0xf;
            if (enc & 0xf != 14) return null;
            return switch (op1) {
                0 => sysreg(3, 3, 14, 0, 1), // CNTPCT
                1 => sysreg(3, 3, 14, 0, 2), // CNTVCT
                2 => sysreg(3, 3, 14, 2, 2), // CNTP_CVAL
                3 => sysreg(3, 3, 14, 3, 2), // CNTV_CVAL
                else => null,
            };
        }
        const op1 = (enc >> 12) & 7;
        const crn = (enc >> 8) & 0xf;
        const crm = (enc >> 4) & 0xf;
        const op2 = enc & 7;
        if (op1 != 0) return null;
        if (crn == 13 and crm == 0 and (op2 == 2 or op2 == 3)) return sysreg(3, 3, 13, 0, @intCast(op2));
        if (crn == 14 and ((crm == 0 and op2 == 0) or ((crm == 2 or crm == 3) and op2 <= 1))) return sysreg(3, 3, 14, @intCast(crm), @intCast(op2));
        return null;
    }

    /// A CP15 access at EL0, before it is made: UNDEFINED for a register
    /// User mode has none of (or may not write: TPIDRURO, the counters,
    /// CNTFRQ), a trap where CNTKCTL_EL1 or CNTHCTL_EL2 close a timer
    /// register (EC 0x03, or 0x04 for MRRC/MCRR, with QEMU's syndrome:
    /// CV 1, COND 0xe, the fields and AArch64's numbers of Rt and Rt2), or
    /// the AArch64 encoding to read or write.
    fn cp15Access(self: *Cpu, enc: u32, wide: bool, read: bool, at: u64, it: u64) interp.HelperError!u32 {
        if ((enc >> 16) & 0xf != 15) return @intCast(try self.undef32(at, it));
        const a64 = cp15Reg(enc, wide) orelse return @intCast(try self.undef32(at, it));
        if (!read) switch (a64) {
            sysreg(3, 3, 13, 0, 3), sysreg(3, 3, 14, 0, 0), sysreg(3, 3, 14, 0, 1), sysreg(3, 3, 14, 0, 2) => return @intCast(try self.undef32(at, it)),
            else => {},
        };
        if (self.timerReg(a64)) |which| if (self.timerTrap(which)) |target| {
            const raw = self.insn32(at);
            const rt: u64 = (raw >> 12) & 0xf;
            const dir: u64 = @intFromBool(read);
            const iss = if (wide)
                (1 << 24) | (0xe << 20) | (@as(u64, (enc >> 12) & 0xf) << 16) | (@as(u64, (raw >> 16) & 0xf) << 10) | (rt << 5) | (@as(u64, enc & 0xf) << 1) | dir
            else
                (1 << 24) | (0xe << 20) | (@as(u64, enc & 7) << 17) | (@as(u64, (enc >> 12) & 7) << 14) | (@as(u64, (enc >> 8) & 0xf) << 10) | (rt << 5) | (@as(u64, (enc >> 4) & 0xf) << 1) | dir;
            return @intCast(try self.raise32(at, it, target, esrOf(if (wide) EC32.cp15_rrt else EC32.cp15_rt, iss), .{ .undefined_instruction = .{ .pc = at, .insn = raw } }));
        };
        return a64;
    }

    /// MRC (enc, pc, it): TPIDRURW and TPIDRURO are TPIDR_EL0's and
    /// TPIDRRO_EL0's low words; the timer's 32-bit registers.
    fn h32CpRead(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const a64 = try self.cp15Access(enc, false, true, args[1], args[2]);
        const v = self.readSys(a64) orelse return self.undef32(args[1], args[2]);
        return v & 0xffff_ffff;
    }

    /// MCR (enc, value, pc, it): the CP15 barriers (CP15ISB, CP15DSB,
    /// CP15DMB: QEMU's v6_cp_reginfo, writable at EL0, no CP15BEN check);
    /// TPIDRURW's low word.
    fn h32CpWrite(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const v: u32 = @truncate(args[1]);
        if ((enc >> 16) & 0xf == 15 and (enc >> 12) & 7 == 0 and (enc >> 8) & 0xf == 7) {
            const crm = (enc >> 4) & 0xf;
            const op2 = enc & 7;
            if ((crm == 5 and op2 == 4) or (crm == 10 and (op2 == 4 or op2 == 5))) return 0;
        }
        const a64 = try self.cp15Access(enc, false, false, args[2], args[3]);
        if (a64 == sysreg(3, 3, 13, 0, 2)) {
            self.sys.tpidr_el0 = (self.sys.tpidr_el0 & ~@as(u64, 0xffff_ffff)) | v;
            return 0;
        }
        if (!self.writeSys(a64, v)) return self.undef32(args[2], args[3]);
        return 0;
    }

    /// MRRC (enc, pc, it) and MCRR (enc, value, pc, it): the timer's 64-bit
    /// registers.
    fn h32CpRead64(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const a64 = try self.cp15Access(@truncate(args[0]), true, true, args[1], args[2]);
        return self.readSys(a64) orelse self.undef32(args[1], args[2]);
    }

    fn h32CpWrite64(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const a64 = try self.cp15Access(@truncate(args[0]), true, false, args[2], args[3]);
        if (!self.writeSys(a64, args[1])) return self.undef32(args[2], args[3]);
        return 0;
    }

    /// (pc, it): before an FP instruction of a block not keyed FP-ready.
    fn h32FpCheck(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.fpTrapEl() == null) return 0;
        return self.fpTrap32(args[0], args[1]);
    }

    /// VMRS (reg, pc, it) and VMSR (reg, value, pc, it): only FPSCR at EL0
    /// (QEMU: FPSID, FPEXC and the MVFRs are UNDEFINED there, before the
    /// FP access check); a write keeps what VFPv4 has (as the A profile's).
    fn h32Vmrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] != 1) return self.undef32(args[1], args[2]);
        if (self.fpTrapEl() != null) return self.fpTrap32(args[1], args[2]);
        return self.state.fpscr;
    }

    fn h32Vmsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] != 1) return self.undef32(args[2], args[3]);
        if (self.fpTrapEl() != null) return self.fpTrap32(args[2], args[3]);
        self.state.fpscr = @as(u32, @truncate(args[1])) & (0xffc0_009f | @as(u32, if (self.cfg.model.aa32_max) 0x0008_0000 else 0));
        return 0;
    }

    /// Advanced SIMD (enc, core, pc, it), on D0-D31: V0-V15's halves.
    fn h32Neon(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const d: *[64]u32 = @ptrCast(&self.state.v);
        return a32_neon.exec(@truncate(args[0]), d, &self.state.fpscr, @truncate(args[1])) catch self.undef32(args[2], args[3]);
    }

    const aa32_helper_base: u64 = std.enums.values(HelperId).len;

    const aa32_helper_table = blk: {
        const impl = .{
            .bx_write_pc = h32BxWritePc,
            .undefined_insn = h32Undefined,
            .svc = h32Svc,
            .wfi = h32Wfi,
            .idle = h32Nop,
            .bkpt = h32Bkpt,
            .mrs = h32NotHere,
            .msr = h32NotHere,
            .cps = h32Nop,
            .div0 = h32Nop,
            .fp_check = h32FpCheck,
            .vmrs = h32Vmrs,
            .vmsr = h32Vmsr,
            .tt = h32NotHere,
            .sg = h32NotHere,
            .bxns = h32NotHere,
            .blxns = h32NotHere,
            .stack_limit = h32NotHere,
            .sec_fetch = h32NotHere,
            .vlsm = h32NotHere,
            .exc_return = h32ExcReturn,
            .user_get = h32UserGet,
            .user_set = h32UserSet,
            .cp_read = h32CpRead,
            .cp_write = h32CpWrite,
            .cp_read64 = h32CpRead64,
            .cp_write64 = h32CpWrite64,
            .clock_sync = hClockSync,
            .psr_read = h32PsrRead,
            .psr_write = h32PsrWrite,
            .hvc = h32Hvc,
            .neon = h32Neon,
            .setend = h32Setend,
            .banked_sp = h32BankedSp,
            .banked_sp_set = h32Nop,
            .rfe = h32Rfe,
            .yield = hYield,
            .crc32 = a32_lift.crc32Helper,
        };
        const ids = std.enums.values(a32_lift.HelperId);
        var t: [ids.len]interp.Helper = undefined;
        for (ids) |id| t[@intFromEnum(id)] = @field(impl, @tagName(id));
        break :blk t;
    };

    const helper_table = blk: {
        const impl = .{
            .undefined_insn = hUndefined,
            .svc = hSvc,
            .hvc = hHvc,
            .smc = hSmc,
            .brk = hBrk,
            .wfi = hWfi,
            .mrs = hMrs,
            .msr = hMsr,
            .msr_pstate = hMsrPstate,
            .sys = hSys,
            .eret = hEret,
            .clock_sync = hClockSync,
            .fp_trap = hFpTrap,
            .simd = hSimd,
            .crc32 = hCrc32,
            .illegal_state = hIllegalState,
            .yield = hYield,
            .excl_hi = hExclHi,
            .excl_hi_check = hExclHiCheck,
        };
        const ids = std.enums.values(HelperId);
        var t: [ids.len]interp.Helper = undefined;
        for (ids) |id| t[@intFromEnum(id)] = @field(impl, @tagName(id));
        break :blk t ++ aa32_helper_table;
    };

    pub fn helpers(self: *Cpu) []const interp.Helper {
        _ = self;
        return &helper_table;
    }
};

// -- tests -----------------------------------------------------------------------

const testing = std.testing;
const Schedule = emu.schedule.Schedule;

/// A Cortex-A53 at EL1 with RAM at 0x40000000, `code` words written at
/// their addresses; with `stop_on_fault`, BRK stops.
const TestCore = struct {
    space: AddressSpace,
    cpu: *Cpu,

    fn init(self: *TestCore, code: []const struct { u64, u32 }, stop_on_fault: bool) !void {
        self.space = AddressSpace.init(testing.allocator);
        errdefer self.space.deinit();
        try self.space.addRam("ram", 0x4000_0000, 0x10000);
        for (code) |c| {
            var w: [4]u8 = undefined;
            std.mem.writeInt(u32, &w, c[1], .little);
            try self.space.writeBytes(c[0], &w);
        }
        self.cpu = try Cpu.create(testing.allocator, &self.space, .{ .model = Model.named("cortex-a53").?, .stop_on_fault = stop_on_fault });
        _ = self.cpu.resetAt(0x4000_0000);
    }

    fn run(self: *TestCore, max: u64) !Stop {
        var e = emu.engine.Engine(Cpu).init(testing.allocator, self.cpu, &self.space);
        defer e.deinit();
        return e.run(max);
    }

    fn deinit(self: *TestCore) void {
        self.cpu.destroy(testing.allocator);
        self.space.deinit();
    }
};

test "ERET to AArch32 EL0 and an SVC back: registers, ESR, ELR and SPSR as QEMU has them" {
    // EL1: ERET to A32 at 0x40002000 (SPSR 0x10: User, A32); the A32
    // program adds 1 to r0 and SVCs; the lower-EL AArch32 group's
    // synchronous vector (VBAR + 0x600) is a BRK.
    var t: TestCore = undefined;
    try t.init(&.{
        .{ 0x4000_0000, 0xd69f03e0 }, // eret
        .{ 0x4000_2000, 0xe2900001 }, // adds r0, r0, #1
        .{ 0x4000_2004, 0xef123456 }, // svc #0x123456
        .{ 0x4000_1600, 0xd4200000 }, // brk #0
    }, true);
    defer t.deinit();
    const c = t.cpu;
    c.sys.vbar = 0x4000_1000;
    c.sys.elr = 0x4000_2000;
    c.sys.spsr = 0x10;
    c.state.x[0] = 0xffff_ffff_ffff_ffff;
    c.state.x[20] = 0xaaaa_0000_0000_0014;
    const stop = try t.run(100);
    try testing.expect(stop == .bkpt);
    const s = &c.state;
    try testing.expectEqual(@as(u32, 1), s.el);
    try testing.expectEqual(@as(u32, 0), s.aa32);
    // r0 wrapped to 0 (Z and C set); x0 and x20 zero-extended.
    try testing.expectEqual(@as(u64, 0), s.x[0]);
    try testing.expectEqual(@as(u64, 0x14), s.x[20]);
    try testing.expectEqual(@as(u64, 0x4600_3456), c.sys.esr); // EC 0x11, IL, imm16
    try testing.expectEqual(@as(u64, 0x4000_2008), c.sys.elr);
    try testing.expectEqual(@as(u64, 0x6000_0010), c.sys.spsr); // Z C, User
    try testing.expectEqual(@as(u64, 0x4000_1600), s.pc);
}

test "an UNDEFINED T32 instruction in an IT block: SPSR has its own ITSTATE, ELR the instruction" {
    // Thumb at EL0: ITE EQ; MRCEQ p15 (SCTLR, EL1's: UNDEFINED); MOVNE.
    var t: TestCore = undefined;
    try t.init(&.{
        .{ 0x4000_0000, 0xd69f03e0 }, // eret
        .{ 0x4000_2000, 0xee11_bf0c }, // ite eq; mrceq (first half)
        .{ 0x4000_2004, 0x22072f10 }, // (second half); movne r2, #7
    }, false);
    defer t.deinit();
    const c = t.cpu;
    c.sys.vbar = 0x4000_1000;
    c.sys.elr = 0x4000_2000;
    c.sys.spsr = 0x4000_0030; // Z, Thumb, User
    // ERET, ITE, and the MRC that takes the exception.
    _ = try t.run(3);
    try testing.expectEqual(@as(u64, 0x4000_1600), c.state.pc);
    try testing.expectEqual(@as(u64, 0x0200_0000), c.sys.esr); // EC 0, IL
    try testing.expectEqual(@as(u64, 0x4000_2002), c.sys.elr);
    // ITSTATE 0x0c (EQ, then one more): IT[1:0] in 26:25, IT[7:2] in 15:10.
    try testing.expectEqual(@as(u64, 0x4000_0c30), c.sys.spsr);
}

test "an AArch32 state's trace line is QEMU's AArch32 dump" {
    var st: State = .{};
    st.aa32 = 1;
    st.cpsr_ctl = 0x10 | Cpu.CPSR_T;
    st.nf = 1;
    st.itstate = 0x0c;
    st.daif = 0;
    st.x[0] = 0xdead_0000_0000_0001;
    st.x[13] = 0x4000_8000;
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try Cpu.formatTrace(std.mem.asBytes(&st), 0, &w, 0x4000_2002);
    try testing.expectEqualStrings("pc=0000000040002002 r0=00000001 r1=00000000 r2=00000000 r3=00000000 r4=00000000 r5=00000000 r6=00000000 r7=00000000 r8=00000000 r9=00000000 r10=00000000 r11=00000000 r12=00000000 sp=40008000 lr=00000000 cpsr=80000c30\n", w.buffered());
}

test "two cores: an Inner Shareable TLBI kicks every core as the schedule says (PLAN.md M31 ST-3)" {
    const Kicks = struct {
        n: u32 = 0,
        fn f(ctx: *anyopaque, at: u64, core: ?u8) void {
            _ = at;
            _ = core;
            const k: *@This() = @ptrCast(@alignCast(ctx));
            k.n += 1;
        }
    };
    for ([_]Schedule{ .qemu_rr_icount, .qemu_rr }) |sched| {
        var space = AddressSpace.init(testing.allocator);
        defer space.deinit();
        space.schedule = sched;
        const cfg: Config = .{ .model = Model.named("cortex-a57").?, .cpus = 2, .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 } };
        const c0 = try Cpu.create(testing.allocator, &space, cfg);
        defer c0.destroy(testing.allocator);
        const c1 = try Cpu.createSecondary(testing.allocator, c0, 1);
        defer c1.destroy(testing.allocator);
        var kicks: Kicks = .{};
        space.kick_hook = .{ .ctx = &kicks, .func = Kicks.f };
        c0.tlbi(0, 3, 0, 0); // TLBI VMALLE1IS
        try testing.expectEqual(@as(u32, @intFromBool(sched == .qemu_rr_icount)), kicks.n);
        c0.tlbi(0, 7, 0, 0); // TLBI VMALLE1: local, no kick
        try testing.expectEqual(@as(u32, @intFromBool(sched == .qemu_rr_icount)), kicks.n);
    }
}

test "two cores: QEMU's timer list -- an IMASK change re-arms nothing, a masked timer is still a deadline (PLAN.md M30 EX-4)" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    space.schedule = .qemu_rr_icount;
    try space.addRam("ram", 0x4000_0000, 0x10000);
    const cpu = try Cpu.create(testing.allocator, &space, .{
        .model = Model.named("cortex-a57").?,
        .cpus = 2,
        .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 },
    });
    defer cpu.destroy(testing.allocator);
    _ = cpu.resetAt(0x4000_0000);
    cpu.state.el = 1;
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
    cpu.last_retired = 1000;
    const tval = sysreg(3, 3, 14, 3, 0);
    const ctl = sysreg(3, 3, 14, 3, 1);
    try testing.expect(cpu.writeSys(ctl, 1)); // enable: no deadline yet (CVAL 0, met)
    try testing.expect(cpu.writeSys(tval, 500)); // armed for 1001 + 500
    try testing.expectEqual(@as(u32, 1), rec.n);
    try testing.expectEqual(@as(u64, 1501), rec.at);
    // IMASK set and cleared: gt_ctl_write recalculates only on ENABLE.
    try testing.expect(cpu.writeSys(ctl, 3));
    try testing.expect(cpu.writeSys(ctl, 1));
    try testing.expectEqual(@as(u32, 1), rec.n);
    // Masked, the timer is still on QEMU's list: the round's budget runs to it.
    try testing.expect(cpu.writeSys(ctl, 3));
    try testing.expectEqual(@as(u64, 1501), cpu.nextDue());
}

test "one core: WFE halts as QEMU 11's helper_wfe, SEV and SEVL reach it, the event stream wakes it (PLAN.md M31 EX-6)" {
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try testing.expectEqual(Schedule.single, space.schedule);
    try space.addRam("ram", 0x4000_0000, 0x10000);
    const cpu = try Cpu.create(testing.allocator, &space, .{
        .model = Model.named("cortex-a57").?,
        .gic = .{ .dist = 0x0800_0000, .cpu = 0x0801_0000 },
    });
    defer cpu.destroy(testing.allocator);
    _ = cpu.resetAt(0x4000_0000);
    cpu.state.el = 1;
    // The lifter hands WFE, SEV and SEVL to the helper on one core too
    // (YIELD only with several): WFE (d503205f) ends its block.
    var b = ir.Block.init(testing.allocator);
    defer b.deinit();
    try space.writeBytes(0x4000_0000, &.{ 0x5f, 0x20, 0x03, 0xd5 });
    try cpu.translate(&space, 0x4000_0000, cpu.mode(), 1, &b);
    var calls: u32 = 0;
    for (b.insts.items) |inst| if (inst.op == .call) {
        calls += 1;
    };
    try testing.expectEqual(@as(u32, 1), calls);
    const hint = struct {
        fn f(c: *Cpu, h: u64) void {
            _ = Cpu.hYield(c, &.{ 0x4000_0104, h }) catch unreachable;
        }
    }.f;
    hint(cpu, 5); // SEVL: WFE takes the event and goes on
    hint(cpu, 2);
    try testing.expect(cpu.sleeping == .awake and !cpu.event_reg);
    hint(cpu, 4); // SEV: the same
    hint(cpu, 2);
    try testing.expect(cpu.sleeping == .awake);
    hint(cpu, 2); // nothing: it halts
    try testing.expect(cpu.sleeping == .wfe and cpu.isSleeping());
    // The event stream (EVNTEN, EVNTI 4) arms a wake the engine sleeps to.
    cpu.sleeping = .awake;
    cpu.sys.timer.kctl = 0x44;
    cpu.last_retired = 100;
    hint(cpu, 2);
    try testing.expect(cpu.sleeping == .wfe);
    const due = cpu.wakeDeadline(100).?;
    try testing.expectEqual(cpu.wfe_due.?, due);
    const nop = struct {
        fn f(_: *anyopaque) void {}
    }.f;
    var dummy: u8 = 0;
    _ = cpu.beforeBlock(&space, due, .{ .ctx = &dummy, .func = nop });
    try testing.expect(cpu.sleeping == .awake);
}

test "the event stream's next event as QEMU 11's gt_recalc_one_evt computes it (PLAN.md M29 EX-1)" {
    // EVNTEN, EVNTI 4, rising edge (EVNTDIR 0): bit 4 next rises at 16 from
    // 0, after the low bits QEMU's mask keeps (three of them) at 0x13.
    try std.testing.expectEqual(@as(?u64, 16), Cpu.evtOne(0x44, 0, 0));
    try std.testing.expectEqual(@as(?u64, 13), Cpu.evtOne(0x44, 3, 0));
    // The bit set already: twice round.
    try std.testing.expectEqual(@as(?u64, 32), Cpu.evtOne(0x44, 0x10, 0));
    // EVNTDIR: the falling edge.
    try std.testing.expectEqual(@as(?u64, 16), Cpu.evtOne(0x4c, 0x10, 0));
    // Off without EVNTEN.
    try std.testing.expectEqual(@as(?u64, null), Cpu.evtOne(0x40, 0, 0));
}

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Cpu.snap.check();
}

test "snapshot: excl_hi, LDXP's second doubleword, is not in Core -- a restore between LDXP and STXP fails the STXP (PLAN.md M32 ST-9)" {
    const code = [_]struct { u64, u32 }{
        .{ 0x4000_0000, 0xc87f0c22 }, // ldxp x2, x3, [x1]
        .{ 0x4000_0004, 0xc8240c22 }, // stxp w4, x2, x3, [x1]
        .{ 0x4000_0008, 0xd4200000 }, // brk #0
    };
    const Run = struct {
        fn setUp(t: *TestCore) !void {
            try t.init(&code, true);
            var pair: [16]u8 = undefined;
            std.mem.writeInt(u64, pair[0..8], 0x1111, .little);
            std.mem.writeInt(u64, pair[8..16], 0x2222, .little);
            try t.space.writeBytes(0x4000_8000, &pair);
            t.cpu.state.x[1] = 0x4000_8000;
            t.cpu.state.x[4] = 0xff;
        }
    };
    // Uninterrupted: the pair is unchanged, so the STXP succeeds (w4 0).
    var whole: TestCore = undefined;
    try Run.setUp(&whole);
    defer whole.deinit();
    try testing.expect(try whole.run(100) == .bkpt);
    try testing.expectEqual(@as(u64, 0), whole.cpu.state.x[4]);
    // Snapshot after the LDXP, restored into a fresh core with the same
    // memory: the monitor comes back armed, excl_hi does not (0, not
    // 0x2222), so the STXP's second compare clears the monitor and it
    // fails (w4 1). When `Core` carries excl_hi this becomes 0.
    var first: TestCore = undefined;
    try Run.setUp(&first);
    defer first.deinit();
    _ = try first.run(1);
    try testing.expectEqual(@as(u64, 0x4000_0004), first.cpu.state.pc);
    const saved = first.cpu.saveCore();
    var second: TestCore = undefined;
    try Run.setUp(&second);
    defer second.deinit();
    second.cpu.restoreCore(saved);
    try testing.expect(try second.run(100) == .bkpt);
    try testing.expectEqual(@as(u64, 1), second.cpu.state.x[4]);
    // excl_hi is all that is missing: put it back too and the STXP
    // succeeds as in the uninterrupted run.
    var third: TestCore = undefined;
    try Run.setUp(&third);
    defer third.deinit();
    third.cpu.restoreCore(saved);
    third.cpu.excl_hi = first.cpu.excl_hi;
    try testing.expect(try third.run(100) == .bkpt);
    try testing.expectEqual(@as(u64, 0), third.cpu.state.x[4]);
}
