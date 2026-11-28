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

    pub fn named(name: []const u8) ?Model {
        const eql = std.mem.eql;
        if (eql(u8, name, "cortex-a53")) return .{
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
        return null;
    }

    pub const known = "cortex-a53, cortex-a57";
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
    const TSC: u64 = 1 << 19;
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
    /// Awake, in WFI, or (one of several cores) powered off.
    sleeping: enum { awake, wfi, off } = .awake,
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
        monitor: interp.Monitor,
        unalign_trap: bool,
        exit_request: bool,
        last_retired: u64,
        /// The GIC's registers (its `notify` is the core's own).
        gic: ?[@sizeOf(gic_mod.Gic)]u8,
    };

    pub fn saveCore(self: *const Cpu) Core {
        var gic_bytes: ?[@sizeOf(gic_mod.Gic)]u8 = null;
        if (self.gic) |g| {
            var copy = g.*;
            @memset(std.mem.asBytes(&copy.notify), 0); // a pointer: not state, and not the same twice
            copy.peers = null;
            copy.space = null;
            gic_bytes = emu.snapfile.canonicalBytes(gic_mod.Gic, &copy);
        }
        return .{
            .pending_on = self.pending_on,
            .yielded = self.yielded,
            .gic = gic_bytes,
            .state = self.state,
            .sys = self.sys,
            .sp_el0 = self.sp_el0,
            .sp_el1 = self.sp_el1,
            .sp_el2 = self.sp_el2,
            .sp_el3 = self.sp_el3,
            .il = self.il,
            .sleeping = self.sleeping,
            .sleep_pc = self.sleep_pc,
            .monitor = self.monitor,
            .unalign_trap = self.unalign_trap,
            .exit_request = self.exit_request,
            .last_retired = self.last_retired,
        };
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        self.state = c.state;
        self.sys = c.sys;
        self.sp_el0 = c.sp_el0;
        self.sp_el1 = c.sp_el1;
        self.sp_el2 = c.sp_el2;
        self.sp_el3 = c.sp_el3;
        self.il = c.il;
        self.sleeping = c.sleeping;
        self.sleep_pc = c.sleep_pc;
        self.monitor = c.monitor;
        self.unalign_trap = c.unalign_trap;
        self.exit_request = c.exit_request;
        self.last_retired = c.last_retired;
        self.stop = null;
        self.redirect = false;
        self.pending_on = c.pending_on;
        self.yielded = c.yielded;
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

    fn hYield(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        self.yielded = true;
        return 0;
    }

    /// Something to do at clock `now` (QEMU's cpu_has_work): awake, a
    /// CPU_ON to carry out, or in WFI with an interrupt that wakes it.
    pub fn hasWork(self: *Cpu, now: u64) bool {
        if (self.pending_on != null) return true;
        switch (self.sleeping) {
            .awake => return true,
            .off => return false,
            .wfi => {
                self.updateTimer(now);
                const g = self.gic orelse return false;
                const hcr = self.hcrEff();
                const virt = self.state.el <= 1 and hcr & HCR.TGE == 0 and
                    (hcr & (HCR.IMO | HCR.VI) == HCR.IMO | HCR.VI or hcr & (HCR.FMO | HCR.VF) == HCR.FMO | HCR.VF);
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
    };

    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        _ = extra;
        self.state.pc = at;
    }

    pub fn mode(self: *Cpu) u64 {
        var m: u64 = self.state.el & lift.MODE_EL_MASK;
        if (self.fpTrapEl() == null) m |= lift.MODE_FP;
        if (self.il) m |= lift.MODE_IL;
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
        if (k == self.regime) return;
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
        return lift.translate(space, layout, .{ .dcz_bytes = @as(u64, 4) << self.cfg.model.dcz_bs, .smp = self.cfg.cpus > 1 }, at, m, max_insns, b);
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

    /// The generic timer's next rising output, the only thing the core
    /// wakes itself for.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        if (self.gic == null) return null;
        return self.timerDue(now);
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

    /// The soonest clock at which the core has something to do by itself,
    /// so a superblock trace is not run past it.
    pub fn nextDue(self: *const Cpu) u64 {
        if (self.gic == null) return std.math.maxInt(u64);
        return self.timerDue(self.last_retired) orelse std.math.maxInt(u64);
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
        const virq = virt_ok and hcr & (HCR.IMO | HCR.VI) == HCR.IMO | HCR.VI;
        const vfiq = virt_ok and hcr & (HCR.FMO | HCR.VF) == HCR.FMO | HCR.VF;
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
        for (0..31) |i| try w.print(" x{d}={x:0>16}", .{ i, st.x[i] });
        const nzcv: u64 = (@as(u64, st.nf) << 3) | (@as(u64, st.zf) << 2) | (@as(u64, st.cf) << 1) | st.vf;
        try w.print(" sp={x:0>16} nzcv={x} el={x} daif={x} spsel={x}", .{ st.sp, nzcv, st.el, st.daif, st.spsel });
        if (flags & emu.trace.FLAG_FP != 0) {
            for (0..32) |i| try w.print(" q{d}={x:0>16}{x:0>16}", .{ i, st.v[2 * i + 1], st.v[2 * i] });
            try w.print(" fpcr={x:0>8} fpsr={x:0>8}", .{ st.fpcr, st.fpsr });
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
        const group: u64 = if (target > from_el) 0x400 else if (s.spsel == 0) 0x000 else 0x200;
        const x = self.excRegs(target);
        x.spsr.* = self.pstate();
        x.elr.* = ret;
        if (esr) |e| x.esr.* = e;
        if (far) |a| x.far.* = a;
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
    /// exception_return) -- to AArch32, which this core does not have, or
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
        const new: u2 = @truncate(m >> 2);
        const illegal = m & 0x10 != 0 or m & 2 != 0 or m == 1 or new > cur or
            (new == 2 and !self.el2Enabled()) or (new != 0 and !self.isAa64(new)) or
            (new == 1 and self.hcrEff() & HCR.TGE != 0);
        s.nf = @truncate((spsr >> 31) & 1);
        s.zf = @truncate((spsr >> 30) & 1);
        s.cf = @truncate((spsr >> 29) & 1);
        s.vf = @truncate((spsr >> 28) & 1);
        s.daif = @truncate((spsr >> 6) & 0xf);
        if (illegal) {
            self.il = true;
        } else {
            self.spStash();
            s.el = new;
            s.spsel = @truncate(m & 1);
            self.spLoad();
            self.il = (spsr >> 20) & 1 != 0;
        }
        s.pc = x.elr.*;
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
    /// 4 or 12), EL1 only. ICC_SRE_EL1 reads SRE, DFB and DIB as one: there
    /// is no memory-mapped interface to fall back on.
    fn iccRead(self: *Cpu, enc: u32) ?u64 {
        const g = self.gic orelse return null;
        if (g.version != .v3 or self.state.el == 0) return null;
        return switch (enc) {
            sysreg(3, 0, 4, 6, 0) => g.iccPmr(),
            sysreg(3, 0, 12, 8, 0) => g.iccAck(false),
            sysreg(3, 0, 12, 8, 2) => g.iccHppir(false),
            sysreg(3, 0, 12, 8, 3) => g.iccBpr(false),
            sysreg(3, 0, 12, 8, 4) => g.iccApr(false),
            sysreg(3, 0, 12, 8, 5), sysreg(3, 0, 12, 8, 6), sysreg(3, 0, 12, 8, 7) => 0,
            sysreg(3, 0, 12, 9, 0) => g.iccApr(true),
            sysreg(3, 0, 12, 9, 1), sysreg(3, 0, 12, 9, 2), sysreg(3, 0, 12, 9, 3) => 0,
            sysreg(3, 0, 12, 11, 3) => g.iccRpr(),
            sysreg(3, 0, 12, 12, 0) => g.iccAck(true),
            sysreg(3, 0, 12, 12, 2) => g.iccHppir(true),
            sysreg(3, 0, 12, 12, 3) => g.iccBpr(true),
            sysreg(3, 0, 12, 12, 4) => g.iccCtlr(),
            sysreg(3, 0, 12, 12, 5) => 7,
            sysreg(3, 0, 12, 12, 6) => g.iccIgrpen(false),
            sysreg(3, 0, 12, 12, 7) => g.iccIgrpen(true),
            else => null,
        };
    }

    fn iccWrite(self: *Cpu, enc: u32, v: u64) bool {
        const g = self.gic orelse return false;
        if (g.version != .v3 or self.state.el == 0) return false;
        switch (enc) {
            sysreg(3, 0, 4, 6, 0) => g.iccSetPmr(v),
            sysreg(3, 0, 12, 8, 1), sysreg(3, 0, 12, 12, 1) => g.iccEoi(v),
            sysreg(3, 0, 12, 8, 3) => g.iccSetBpr(false, v),
            sysreg(3, 0, 12, 12, 3) => g.iccSetBpr(true, v),
            // The active priorities: Linux clears them at start; there is
            // nothing to clear that an EOI would not.
            sysreg(3, 0, 12, 8, 4), sysreg(3, 0, 12, 8, 5), sysreg(3, 0, 12, 8, 6), sysreg(3, 0, 12, 8, 7) => {},
            sysreg(3, 0, 12, 9, 0), sysreg(3, 0, 12, 9, 1), sysreg(3, 0, 12, 9, 2), sysreg(3, 0, 12, 9, 3) => {},
            sysreg(3, 0, 12, 11, 1) => g.iccDir(v),
            sysreg(3, 0, 12, 11, 5) => g.iccSgi(v, true),
            sysreg(3, 0, 12, 11, 6), sysreg(3, 0, 12, 11, 7) => g.iccSgi(v, false),
            sysreg(3, 0, 12, 12, 4) => g.iccSetCtlr(v),
            sysreg(3, 0, 12, 12, 5) => {}, // SRE: RAO/WI
            sysreg(3, 0, 12, 12, 6) => g.iccSetIgrpen(false, v),
            sysreg(3, 0, 12, 12, 7) => g.iccSetIgrpen(true, v),
            else => return false,
        }
        return true;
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
            // it: with itself counted, as QEMU's icount has it.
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
            sysreg(3, 0, 0, 0, 6) => 0, // REVIDR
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
                self.state.fpcr = @truncate(v & 0x07f7_9f00);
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
            // it: with itself counted, as QEMU's icount has it.
            const now = self.last_retired + 1;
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
            // gt_recalc_timer, timer_mod).
            if (self.peers != null) if (self.timerDue(self.last_retired)) |due| self.space.deadlineArmed(due, self.cfg.index);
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
                self.tb_flush = true;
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
                self.tb_flush = true;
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
                self.tb_flush = true;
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
        break :blk t;
    };

    pub fn helpers(self: *Cpu) []const interp.Helper {
        _ = self;
        return &helper_table;
    }
};
