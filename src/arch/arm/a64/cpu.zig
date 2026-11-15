//! The AArch64 CPU (ARMv8-A, PLAN.md M12.4 part 5): register state, the
//! exception model, the system registers, and the engine interface; the
//! MMU, timer and GIC as the steps land.
//!
//! EL1 and EL0 only, as QEMU's `virt` gives a guest without
//! `virtualization=on` or `secure=on`: HVC is PSCI (when the machine says
//! so) and otherwise UNDEFINED, SMC is UNDEFINED. Exceptions are taken to
//! EL1 at VBAR_EL1, with ESR_EL1, FAR_EL1, ELR_EL1 and SPSR_EL1 as the
//! architecture defines them (DDI 0487, D1). The stack pointer the guest
//! sees is `State.sp`; SP_EL0 and SP_EL1 are banked here and swapped as
//! the EL and SPSel change.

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
};

/// The exception classes ladybug raises (ESR_ELx.EC).
const EC = struct {
    const unknown: u6 = 0x00;
    const wfx: u6 = 0x01;
    const fp: u6 = 0x07;
    const illegal: u6 = 0x0e;
    const svc64: u6 = 0x15;
    const hvc64: u6 = 0x16;
    const smc64: u6 = 0x17;
    const sysreg_trap: u6 = 0x18;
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
    clock_hook: ?emu.engine.ClockHook = null,
    stop: ?Stop = null,
    redirect: bool = false,
    trace_events: ?emu.trace.EventSink = null,
    sleeping: enum { awake, wfi } = .awake,
    sleep_pc: u64 = 0,
    monitor: interp.Monitor = .{},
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

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        state: State,
        sys: Sys,
        sp_el0: u64,
        sp_el1: u64,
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
            copy.notify = undefined;
            gic_bytes = std.mem.toBytes(copy);
        }
        return .{
            .gic = gic_bytes,
            .state = self.state,
            .sys = self.sys,
            .sp_el0 = self.sp_el0,
            .sp_el1 = self.sp_el1,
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
        self.sleeping = c.sleeping;
        self.sleep_pc = c.sleep_pc;
        self.monitor = c.monitor;
        self.unalign_trap = c.unalign_trap;
        self.exit_request = c.exit_request;
        self.last_retired = c.last_retired;
        self.stop = null;
        self.redirect = false;
        if (self.gic) |g| if (c.gic) |bytes| {
            const notify = g.notify;
            g.* = std.mem.bytesToValue(gic_mod.Gic, &bytes);
            g.notify = notify;
        };
        self.flushTranslation();
        self.tb_flush = true;
        self.syncMmu();
    }

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        self.* = .{ .space = space, .cfg = cfg };
        if (cfg.gic) |g| {
            const n: gic_mod.Notify = .{ .ctx = self, .func = gicNotify };
            self.gic = if (g.v3)
                try gic_mod.Gic.createV3(gpa, space, g.dist, g.cpu, n)
            else
                try gic_mod.Gic.create(gpa, space, g.dist, g.cpu, n);
        }
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.gic) |g| g.destroy(gpa);
        gpa.destroy(self);
    }

    fn gicNotify(ctx: ?*anyopaque) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        self.exit_request = true;
    }

    /// Reset at EL1h with every exception masked, at `entry` -- what QEMU's
    /// `-kernel` does for a bare ELF on `virt`.
    pub fn resetAt(self: *Cpu, entry: u64) ?Stop {
        self.state = .{};
        self.state.pc = entry;
        // QEMU's reset leaves Z set (its internal ZF is zero), as on A32.
        self.state.zf = 1;
        if (self.cfg.linux_dtb) |dtb| self.state.x[0] = dtb;
        self.sys = .{ .sctlr = self.cfg.model.sctlr_reset };
        self.sp_el0 = 0;
        self.sp_el1 = 0;
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.syncUnalign();
        self.flushTranslation();
        self.tb_flush = true;
        self.syncMmu();
        if (self.gic) |g| {
            g.reset();
            g.setInput(gic_mod.PPI_PHYS_TIMER, false);
            g.setInput(gic_mod.PPI_VIRT_TIMER, false);
        }
        return null;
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
        if (self.fpEnabled()) m |= lift.MODE_FP;
        return m;
    }

    /// May SIMD&FP instructions run at this EL? CPACR_EL1.FPEN: 0b11 at
    /// EL0 and EL1, 0b01 at EL1 only, otherwise neither (QEMU's reset).
    fn fpEnabled(self: *const Cpu) bool {
        const fpen = (self.sys.cpacr >> 20) & 3;
        return fpen == 3 or (fpen == 1 and self.state.el == 1);
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        return lift.translate(space, layout, .{ .dcz_bytes = @as(u64, 4) << self.cfg.model.dcz_bs }, at, m, max_insns, b);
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
    pub fn quietBoundary(self: *Cpu, now: u64) bool {
        if (self.exit_request or self.tb_flush or self.sleeping != .awake) return false;
        if (self.epochs[0] != self.epochs_polled[0] or self.epochs[1] != self.epochs_polled[1]) return false;
        if (self.gic) |g| {
            const t = &self.sys.timer;
            if (g.inputLevel(gic_mod.PPI_PHYS_TIMER) != t.phys.output(now)) return false;
            if (g.inputLevel(gic_mod.PPI_VIRT_TIMER) != t.virt.output(t.virtCount(now))) return false;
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
        return self.sys.timer.nextDue(now);
    }

    /// The soonest clock at which the core has something to do by itself,
    /// so a superblock trace is not run past it.
    pub fn nextDue(self: *const Cpu) u64 {
        if (self.gic == null) return std.math.maxInt(u64);
        return self.sys.timer.nextDue(self.last_retired) orelse std.math.maxInt(u64);
    }

    /// Drive the timer PPIs from the counter at `now`.
    fn updateTimer(self: *Cpu, now: u64) void {
        const g = self.gic orelse return;
        const t = &self.sys.timer;
        g.setInput(gic_mod.PPI_PHYS_TIMER, t.phys.output(now));
        g.setInput(gic_mod.PPI_VIRT_TIMER, t.virt.output(t.virtCount(now)));
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return .{ .wfi = self.sleep_pc };
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    fn syncUnalign(self: *Cpu) void {
        self.unalign_trap = self.sys.sctlr & 2 != 0 or self.sys.sctlr & 1 == 0;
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

    /// The MMU is in the address space while SCTLR_EL1.M is set.
    fn syncMmu(self: *Cpu) void {
        const want = self.sys.sctlr & 1 != 0;
        if (want == (self.space.mmu != null)) return;
        self.space.mmu = if (want) .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe } else null;
        self.space.tlb.flush();
    }

    fn mmuRegs(self: *const Cpu) mmu_mod.Regs {
        return .{ .sctlr = self.sys.sctlr, .tcr = self.sys.tcr, .ttbr0 = self.sys.ttbr0, .ttbr1 = self.sys.ttbr1 };
    }

    fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const priv = self.state.el == 1 and !unpriv;
        return mmu_mod.translate(self.space, &self.mmu_tlb, self.mmuRegs(), va, kind, priv, &self.mmu_fault);
    }

    /// The fast path's question: the physical page for a virtual one at the
    /// current EL, if `kind` is allowed. The fault it may compute goes to a
    /// scratch record, not to the one ESR is built from.
    fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (kind == .fetch) return null;
        var scratch: mmu_mod.Fault = .{};
        return mmu_mod.translate(self.space, &self.mmu_tlb, self.mmuRegs(), page, kind, self.state.el == 1, &scratch) catch null;
    }

    /// A fetch, load or store failed: an Instruction or Data Abort (or a
    /// stop, with --stop-on-fault).
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        if (self.cfg.stop_on_fault) {
            return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        const lower = self.state.el == 0;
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

    /// Between blocks: the timer's outputs, then an IRQ or FIQ the GIC
    /// signals and PSTATE does not mask (D A I F in bits 3:0) -- taken
    /// with the next instruction as the return address. A pending one wakes
    /// WFI even when masked.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        self.updateTimer(now);
        const g = self.gic orelse return null;
        const irq = g.irqOut();
        const fiq = g.fiqOut();
        const s = &self.state;
        if (fiq and s.daif & 1 == 0) {
            settle.run();
            self.takeException(.fiq, s.pc, null, null);
        } else if (irq and s.daif & 2 == 0) {
            settle.run();
            self.takeException(.irq, s.pc, null, null);
        } else if (self.sleeping != .awake and (irq or fiq)) {
            self.sleeping = .awake;
        }
        return null;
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

    /// PSTATE as SPSR holds it: NZCV, DAIF, and M[3:0] = EL << 2 | SP.
    pub fn pstate(self: *const Cpu) u64 {
        const s = &self.state;
        return (@as(u64, s.nf) << 31) | (@as(u64, s.zf) << 30) | (@as(u64, s.cf) << 29) | (@as(u64, s.vf) << 28) |
            (@as(u64, s.daif & 0xf) << 6) | (@as(u64, s.el) << 2) | s.spsel;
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

    /// Put `state.sp` back where it belongs before EL or SPSel changes.
    fn spStash(self: *Cpu) void {
        if (self.state.el == 0 or self.state.spsel == 0) self.sp_el0 = self.state.sp else self.sp_el1 = self.state.sp;
    }

    /// And load the stack pointer the new EL and SPSel select.
    fn spLoad(self: *Cpu) void {
        self.state.sp = if (self.state.el == 0 or self.state.spsel == 0) self.sp_el0 else self.sp_el1;
    }

    /// Take an exception to EL1: SPSR and ELR, ESR (and FAR when the
    /// syndrome has an address), then EL1h with D, A, I and F masked, at
    /// VBAR_EL1 plus the offset of the group it came from.
    fn takeException(self: *Cpu, v: Vector, ret: u64, esr: ?u64, far: ?u64) void {
        const s = &self.state;
        const from_el = s.el;
        const group: u64 = if (from_el == 0) 0x400 else if (s.spsel == 0) 0x000 else 0x200;
        self.sys.spsr = self.pstate();
        self.sys.elr = ret;
        if (esr) |e| self.sys.esr = e;
        if (far) |a| self.sys.far = a;
        self.spStash();
        s.el = 1;
        s.spsel = 1;
        self.spLoad();
        s.daif = 0xf;
        // NZCV start clear, as QEMU writes the whole of PSTATE on entry
        // (the guest's flags are in SPSR).
        s.nf = 0;
        s.zf = 0;
        s.cf = 0;
        s.vf = 0;
        s.pc = (self.sys.vbar & ~@as(u64, 0x7ff)) + group + @as(u64, @intFromEnum(v)) * 0x80;
        self.monitor.clear();
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = @intFromEnum(v), .from = ret, .to = s.pc });
    }

    /// An exception a helper raises at the instruction `at`: taken, or a
    /// stop with --stop-on-fault.
    fn raise(self: *Cpu, at: u64, ret: u64, esr: u64, far: ?u64, why: Stop) interp.HelperError!u64 {
        if (self.cfg.stop_on_fault) return self.stopWith(why);
        self.takeException(.sync, ret, esr, far);
        self.redirect = true;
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

    /// SMC: no EL3 here, so UNDEFINED, as on QEMU's virt.
    fn hSmc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.undefAt(args[0]);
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

    /// HVC: PSCI, as QEMU implements it for a guest without EL2/EL3
    /// (target/arm/psci.c), one CPU. With PSCI on the HVC conduit every HVC
    /// is a PSCI call, and a function it does not know answers
    /// NOT_SUPPORTED; with no PSCI on the machine HVC is UNDEFINED, as it is
    /// with no EL2.
    fn hHvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const x = &self.state.x;
        const fid: u32 = @truncate(x[0]);
        const NOT_SUPPORTED: u64 = @bitCast(@as(i64, -1));
        const INVALID: u64 = @bitCast(@as(i64, -2));
        const DENIED: u64 = @bitCast(@as(i64, -3));
        const ALREADY_ON: u64 = @bitCast(@as(i64, -4));
        const known = [_]u32{ 0x8400_0000, 0x8400_0001, 0x8400_0002, 0x8400_0003, 0x8400_0004, 0x8400_0005, 0x8400_0006, 0x8400_0008, 0x8400_0009, 0x8400_000a, 0xc400_0001, 0xc400_0003, 0xc400_0004, 0xc400_0005 };
        if (!self.cfg.psci) return self.undefAt(at);
        if (std.mem.indexOfScalar(u32, &known, fid) == null) {
            x[0] = NOT_SUPPORTED;
            return 0;
        }
        const mpidr_ok = struct {
            fn f(m: u64) bool {
                return m & 0xff_00ff_ffff == 0; // affinity 0.0.0.0: the only CPU
            }
        }.f;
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

    fn hWfi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.sleeping = .wfi;
        self.sleep_pc = args[0];
        return 0;
    }

    /// ERET: PSTATE from SPSR_EL1, PC from ELR_EL1. UNDEFINED at EL0; a
    /// return to an EL or state this core does not have is an illegal
    /// exception return, which here is UNDEFINED too.
    fn hEret(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const s = &self.state;
        if (s.el == 0) return self.undefAt(at);
        const spsr = self.sys.spsr;
        const m = spsr & 0x1f;
        if (m != 0b00000 and m != 0b00100 and m != 0b00101) return self.undefAt(at);
        self.spStash();
        s.nf = @truncate((spsr >> 31) & 1);
        s.zf = @truncate((spsr >> 30) & 1);
        s.cf = @truncate((spsr >> 29) & 1);
        s.vf = @truncate((spsr >> 28) & 1);
        s.daif = @truncate((spsr >> 6) & 0xf);
        s.el = @truncate((m >> 2) & 3);
        s.spsel = @truncate(m & 1);
        self.spLoad();
        s.pc = self.sys.elr;
        self.monitor.clear();
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_return, .number = 0, .from = at, .to = s.pc });
        return 0;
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

    fn hMrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const at = args[1];
        return self.readSys(enc) orelse self.undefAt(at);
    }

    fn hMsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const at = args[2];
        if (!self.writeSys(enc, args[1])) return self.undefAt(at);
        return 0;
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
        if (crn == 7 and crm == 8 and op1 == 0 and op2 < 4) {
            // AT S1E1R/W, S1E0R/W: translate, and say how in PAR_EL1.
            if (self.state.el == 0) return self.undefAt(at);
            self.addressTranslate(args[1], op2 & 1 == 1, op2 >= 2);
            return 0;
        }
        if (crn == 7) {
            // EL0 may use the cache operations SCTLR.UCI allows; nothing else.
            if (self.state.el == 0 and (op1 != 3 or self.sys.sctlr & (1 << 26) == 0)) return self.undefAt(at);
            return 0;
        }
        if (crn == 8) {
            if (self.state.el == 0) return self.undefAt(at);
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
    /// the MMU off the address is its own translation.
    fn addressTranslate(self: *Cpu, va: u64, write: bool, el0: bool) void {
        const kind: emu.space.AccessKind = if (write) .write else .read;
        if (self.sys.sctlr & 1 == 0) {
            self.sys.par = (va & 0x0000_ffff_ffff_f000) | (1 << 11);
            return;
        }
        var tlb: mmu_mod.Tlb = .{};
        var f: mmu_mod.Fault = .{};
        const pa = mmu_mod.translate(self.space, &tlb, self.mmuRegs(), va, kind, !el0, &f) catch {
            self.sys.par = (1 << 11) | (@as(u64, f.fsc) << 1) | 1;
            return;
        };
        const attr_idx: u6 = @truncate((f.leaf >> 2) & 7);
        const attr = (self.sys.mair >> (attr_idx * 8)) & 0xff;
        const sh = (f.leaf >> 8) & 3;
        self.sys.par = (pa & 0x0000_ffff_ffff_f000) | (attr << 56) | (1 << 11) | (1 << 9) | (sh << 7);
    }

    /// Access to SIMD&FP trapped by CPACR_EL1.FPEN: EC 0x07, with the
    /// condition-valid "always" syndrome QEMU gives an AArch64 trap.
    fn hFpTrap(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        return self.raise(at, at, esrOf(EC.fp, (1 << 24) | (0xe << 20)), null, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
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
            sysreg(3, 0, 12, 11, 5), sysreg(3, 0, 12, 11, 6), sysreg(3, 0, 12, 11, 7) => g.iccSgi(v),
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
            const t = &r.timer;
            const now = self.last_retired;
            return switch (which) {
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
            sysreg(3, 0, 0, 0, 0) => m.midr,
            sysreg(3, 0, 0, 0, 5) => 0x8000_0000, // MPIDR: one CPU, affinity 0
            sysreg(3, 0, 0, 0, 6) => 0, // REVIDR
            sysreg(3, 0, 0, 4, 0) => m.aa64pfr0,
            sysreg(3, 0, 0, 5, 0) => m.aa64dfr0,
            sysreg(3, 0, 0, 6, 0) => m.aa64isar0,
            sysreg(3, 0, 0, 7, 0) => m.aa64mmfr0,
            sysreg(3, 1, 0, 0, 1) => m.clidr,
            sysreg(3, 1, 0, 0, 0) => m.ccsidr[@min(r.csselr >> 1, 2)] | 0, // CCSIDR (CSSELR's level)
            sysreg(3, 1, 0, 0, 7) => 0, // AIDR
            sysreg(3, 2, 0, 0, 0) => r.csselr,
            // Debug and the performance monitors: kept, not acted on.
            sysreg(2, 0, 0, 2, 2) => r.mdscr,
            sysreg(2, 0, 1, 1, 4) => r.oslsr, // OSLSR_EL1
            sysreg(3, 3, 9, 12, 0) => r.pmcr,
            sysreg(3, 3, 9, 12, 1) => r.pmcntenset,
            sysreg(3, 3, 9, 12, 3) => r.pmovsset,
            sysreg(3, 3, 9, 12, 5) => r.pmselr,
            sysreg(3, 3, 9, 13, 0) => r.pmccntr,
            sysreg(3, 3, 14, 15, 7) => r.pmccfiltr,
            sysreg(3, 0, 9, 14, 1) => r.pmintenset,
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
            const t = &r.timer;
            const now = self.last_retired;
            switch (which) {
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
            self.updateTimer(now);
            return true;
        }
        if (el0) return false;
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
                r.sctlr = v;
                self.syncUnalign();
                self.flushTranslation();
                self.syncMmu();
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
            sysreg(3, 0, 12, 0, 0) => r.vbar = v,
            sysreg(3, 0, 12, 1, 1) => r.disr = v,
            sysreg(3, 0, 13, 0, 1) => r.contextidr = v,
            sysreg(3, 0, 13, 0, 4) => r.tpidr_el1 = v,
            sysreg(3, 0, 14, 1, 0) => r.timer.kctl = @truncate(v & 0x3ff),
            sysreg(3, 3, 13, 0, 3) => r.tpidrro_el0 = v,
            sysreg(3, 2, 0, 0, 0) => r.csselr = v & 0xf,
            sysreg(2, 0, 0, 2, 2) => r.mdscr = v,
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
            else => return false,
        }
        return true;
    }

    const TimerReg = enum { frq, pct, vct, p_tval, p_ctl, p_cval, v_tval, v_ctl, v_cval };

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
