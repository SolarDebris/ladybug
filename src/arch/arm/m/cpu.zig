//! The Cortex-M CPU: register state, exceptions, and the engine interface.
//!
//! The IR works on `State`, a plain struct whose fields are the IR globals.
//! Anything too awkward to express as IR -- exception entry and return, the
//! special registers, semihosting -- is a helper here, called from lifted
//! code through `call`.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../../ir.zig");
const interp = ir.interp;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const nvic_mod = @import("nvic.zig");
const mpu_mod = @import("mpu.zig");
const Nvic = nvic_mod.Nvic;
const lift = @import("../common/lift.zig");
const decode = @import("../common/decode.zig");
const dsp = @import("../common/dsp.zig");
const vfp = @import("../common/vfp.zig");
const sf = @import("../../../ir/softfloat.zig");

/// The architectural state the IR sees. Each field is a 32-bit IR global at
/// its offset. The flags are one field each holding 0 or 1, rather than
/// packed into a PSR, so lifted code can set and test them with plain moves
/// and compares.
pub const State = extern struct {
    /// r0-r12, then r13 (the *current* stack pointer, MSP or PSP), r14 (LR)
    /// and r15 (the address of the next instruction to run).
    r: [16]u32 = @splat(0),
    nf: u32 = 0,
    zf: u32 = 0,
    cf: u32 = 0,
    vf: u32 = 0,
    qf: u32 = 0,
    /// ITSTATE: firstcond[3:1] in bits 7:5, then the 5-bit advancing mask.
    /// Zero outside an IT block.
    itstate: u32 = 0,
    /// The exception being handled; 0 in thread mode.
    ipsr: u32 = 0,
    primask: u32 = 0,
    faultmask: u32 = 0,
    basepri: u32 = 0,
    /// Bit 0 nPRIV, bit 1 SPSEL (thread mode uses PSP).
    control: u32 = 0,
    /// Whichever of MSP and PSP is not in r13 right now.
    other_sp: u32 = 0,
    /// APSR.GE[3:0], set by the DSP SIMD add/subtract and read by SEL
    /// (ARMv7E-M; always zero on cores without the DSP extension).
    ge: u32 = 0,
    /// The FP registers, S0-S31 (D0-D15 are pairs of these), and FPSCR.
    s: [32]u32 = @splat(0),
    fpscr: u32 = 0,
    /// ARMv8-M: the stack limit in force -- MSPLIM or PSPLIM of the current
    /// Security state, for whichever stack r13 is -- which lifted code
    /// checks SP writes against. Derived (`syncSplim`); zero before v8-M.
    splim: u32 = 0,
    /// The Security state: 1 Secure, 0 Non-secure. Always 1 without the
    /// Security Extension, whose single bank ladybug keeps as the Secure one.
    secure: u32 = 1,
};

/// CONTROL bits beyond nPRIV (0) and SPSEL (1).
const CONTROL_FPCA: u32 = 1 << 2;
const CONTROL_SFPA: u32 = 1 << 3;

/// The magic return addresses: EXC_RETURN (0xFFxxxxxx) and the Security
/// Extension's FNC_RETURN.
const EXC_RETURN_MIN: u32 = 0xff00_0000;
const FNC_RETURN_MIN: u32 = 0xfeff_fffe;

/// The helpers the shared T32 lifter calls, implemented by this core.
pub const HelperId = lift.HelperId;

/// Where the shared lifter finds the registers in `State`.
const layout = lift.Layout{
    .r = @offsetOf(State, "r"),
    .nf = @offsetOf(State, "nf"),
    .zf = @offsetOf(State, "zf"),
    .cf = @offsetOf(State, "cf"),
    .vf = @offsetOf(State, "vf"),
    .itstate = @offsetOf(State, "itstate"),
    .qf = @offsetOf(State, "qf"),
    .ge = @offsetOf(State, "ge"),
    .fp = @offsetOf(State, "s"),
    .fpscr = @offsetOf(State, "fpscr"),
};

/// A periodic interrupt trigger: fires an IRQ every `every` instructions, to
/// drive interrupt-driven firmware that would otherwise spin in a main loop
/// waiting for a peripheral ladybug does not model. Fuzzware does the same.
pub const IrqTrigger = struct {
    pub const Mode = enum { round_robin, fuzzed };
    mode: Mode = .round_robin,
    /// Instructions between firings.
    every: u64 = 1000,
    /// The IRQs (exception numbers, IRQ0 = 16) to cycle through. Empty means
    /// every currently enabled IRQ.
    irqs: []const u32 = &.{},
};

/// What differs between the M-profile cores ladybug models.
pub const Model = struct {
    /// The architecture the decoder accepts and the exception model follows.
    profile: decode.Profile = .v7m,
    /// CPUID, as QEMU reports it for that `-cpu`.
    cpuid: u32 = 0x410f_c231,
    /// Whether SCB.VTOR is implemented (optional on ARMv6-M: Cortex-M0 has
    /// none, most M0+ parts do).
    vtor: bool = true,
    /// Whether CONTROL.nPRIV (unprivileged thread mode) is implemented. Every
    /// ARMv7-M core has it; on ARMv6-M only the M0+'s unprivileged extension.
    npriv: bool = true,
    /// The floating-point unit, or null for none: FPv4-SP on the Cortex-M4
    /// (single precision), FPv5-D16 on the Cortex-M7 (double too, and the
    /// VRINT/VSEL/VMAXNM/VCVTA additions).
    fpu: ?vfp.Features = null,
    /// ARMv8-M's Security Extension (TrustZone-M).
    security: bool = false,
    /// MVFR0-2, where they differ from what the FPU implies.
    mvfr: ?[3]u32 = null,
    /// MPU regions (MPU_TYPE.DREGION), as QEMU's boards give each core: 8
    /// on the M3, M4 and M33, 16 on the M7 and M55, none on ARMv6-M
    /// (PLAN.md M33 FT-2).
    mpu_regions: u8 = 8,

    /// The model for a machine file's `"cpu"` string; an empty name is the
    /// Cortex-M3, the long-standing default. Null for a name ladybug does not
    /// model -- refused, so an unknown core cannot quietly run as another.
    pub fn named(cpu_name: []const u8) ?Model {
        const eql = std.ascii.eqlIgnoreCase;
        // Keep in step with emu.machine_file.v6m_cpus.
        if (cpu_name.len == 0 or eql(cpu_name, "cortex-m3")) return .{};
        if (eql(cpu_name, "cortex-m0")) return .{ .profile = .v6m, .cpuid = 0x410c_c200, .vtor = false, .npriv = false, .mpu_regions = 0 };
        if (eql(cpu_name, "cortex-m0+") or eql(cpu_name, "cortex-m0plus"))
            return .{ .profile = .v6m, .cpuid = 0x410c_c601, .vtor = true, .mpu_regions = 0 };
        if (eql(cpu_name, "cortex-m1")) return .{ .profile = .v6m, .cpuid = 0x411c_c210, .vtor = false, .npriv = false, .mpu_regions = 0 };
        if (eql(cpu_name, "cortex-m4")) return .{ .profile = .v7em, .cpuid = 0x410f_c241, .fpu = fpv4_sp };
        if (eql(cpu_name, "cortex-m7")) return .{ .profile = .v7em, .cpuid = 0x411f_c272, .fpu = fpv5_dp, .mpu_regions = 16 };
        // ARMv8-M, with the Security Extension as QEMU's MPS2/MPS3 boards
        // configure them. (QEMU has no Cortex-M23; its CPUID is Arm's r1p0.)
        if (eql(cpu_name, "cortex-m23")) return .{ .profile = .v8m_base, .cpuid = 0x411c_d200, .security = true };
        // ARMv8.1-M without MVE: the scalar core of QEMU's mps3-an547.
        if (eql(cpu_name, "cortex-m55")) return .{ .profile = .v81m_main, .cpuid = 0x410f_d221, .fpu = fpv5_dp, .security = true, .mvfr = .{ 0x1011_0221, 0x1210_0211, 0x0000_0040 }, .mpu_regions = 16 };
        // QEMU's M33 has 16 regions, but every board it has one on (the
        // IoTKit and SSE-200 of mps2-an505/an521, mps3-an524) builds it
        // with 8, as Arm's SSE-200 does.
        if (eql(cpu_name, "cortex-m33")) return .{ .profile = .v8m_main, .cpuid = 0x410f_d213, .fpu = fpv5_sp, .security = true, .mvfr = .{ 0x1011_0021, 0x1100_0011, 0x0000_0040 } };
        return null;
    }

    pub const fpv4_sp = vfp.Features{};
    pub const fpv5_sp = vfp.Features{ .v8 = true };
    pub const fpv5_dp = vfp.Features{ .double = true, .v8 = true };

    /// A machine file's `"fpu"`: "none", "fpv4-sp", "fpv5-sp", "fpv5-dp".
    /// The outer null is an unknown name.
    pub fn fpuNamed(name: []const u8) ??vfp.Features {
        const eql = std.ascii.eqlIgnoreCase;
        if (eql(name, "none")) return @as(?vfp.Features, null);
        if (eql(name, "fpv4-sp")) return @as(?vfp.Features, fpv4_sp);
        if (eql(name, "fpv5-sp")) return @as(?vfp.Features, fpv5_sp);
        if (eql(name, "fpv5-dp")) return @as(?vfp.Features, fpv5_dp);
        return null;
    }

    /// The names `named` accepts, for an error message.
    pub const known = "cortex-m0, cortex-m0+, cortex-m1, cortex-m3, cortex-m4, cortex-m7, cortex-m23, cortex-m33, cortex-m55";
};

pub const Config = struct {
    /// The core: profile, CPUID, optional features.
    model: Model = .{},
    /// Whether SysTick is implemented (optional on ARMv6-M; the nRF51 has
    /// none). Unimplemented, its registers read as zero.
    systick: bool = true,
    /// Where the vector table is at reset (VTOR).
    vector_table: u32 = 0,
    /// External interrupts the NVIC implements.
    num_irq: u32 = 64,
    /// Implemented priority bits (3 on the Stellaris parts, 8 at most).
    prio_bits: u4 = 8,
    /// Where semihosting output goes.
    console: ?*std.Io.Writer = null,
    /// A periodic interrupt trigger, or null.
    irq_trigger: ?IrqTrigger = null,
    /// Treat `BKPT 0xAB` as an ARM semihosting call. Off by default, as in
    /// QEMU: production firmware can contain that encoding for its own
    /// reasons, and turning it into console output or an exit would be wrong.
    semihosting: bool = false,
    /// Stop the run at the first fault instead of delivering it as an
    /// exception. What a reverse engineer usually wants -- to look at where
    /// the firmware went wrong -- rather than watch it run its fault handler.
    /// The fault is logged either way. Off by default (deliver like hardware).
    stop_on_fault: bool = false,
    /// Where a one-line note about each fault goes.
    fault_log: ?*std.Io.Writer = null,
    /// Append the FP registers (s0..s31, fpscr) to each trace line. Set when
    /// the machine file names an FPU explicitly, so traces of machines that
    /// do not are unchanged.
    trace_fp: bool = false,
    /// With the Security Extension: the SoC's IDAU, and the Non-secure
    /// vector table at reset (VTOR_NS).
    idau: nvic_mod.Idau = .none,
    vector_table_ns: u32 = 0,
    /// Several cores (the RP2040's two Cortex-M0+, PLAN.md M32 RE-6): how
    /// many, and this one's number. Each has its own NVIC, SysTick and
    /// registers; the address space, the devices and their interrupt
    /// lines (wired to every core's NVIC) are shared.
    cpus: u8 = 1,
    index: u8 = 0,
};

/// A synchronous fault, ready to record and deliver.
pub const Fault = struct {
    /// The fault exception: MemManage, BusFault or UsageFault.
    exception: u32,
    /// The CFSR bit(s) to set.
    cfsr: u32 = 0,
    /// The faulting instruction's address, for the stop message and the log.
    pc: u32,
    /// The access address, for MMFAR/BFAR, if this is a fault with one.
    addr: ?u32 = null,
    /// A short name for the log line.
    name: []const u8,
    /// The faulting encoding, for an UNDEFINSTR stop message.
    insn: u32 = 0,
    /// For a memory-fault stop message: the access direction and error, so a
    /// store to ROM is not reported as an unmapped read.
    mem_kind: interp.AccessKind = .read,
    mem_err: interp.MemError = error.Unmapped,
    /// For a SecureFault: the SFSR bit(s) to set (the address, if any, goes
    /// to SFAR).
    sfsr: u32 = 0,

    // CFSR bit positions (MMFSR 7:0, BFSR 15:8, UFSR 31:16).
    pub const IACCVIOL = 1 << 0;
    pub const DACCVIOL = 1 << 1;
    pub const MUNSTKERR = 1 << 3;
    pub const MSTKERR = 1 << 4;
    pub const MLSPERR = 1 << 5;
    pub const MMARVALID = 1 << 7;
    pub const IBUSERR = 1 << 8;
    pub const PRECISERR = 1 << 9;
    pub const IMPRECISERR = 1 << 10;
    pub const UNSTKERR = 1 << 11;
    pub const STKERR = 1 << 12;
    pub const BFARVALID = 1 << 15;
    pub const UNDEFINSTR = 1 << 16;
    pub const INVSTATE = 1 << 17;
    pub const INVPC = 1 << 18;
    pub const NOCP = 1 << 19;
    pub const LSPERR = 1 << 13;
    pub const STKOF = 1 << 20;
    pub const UNALIGNED = 1 << 24;
    pub const DIVBYZERO = 1 << 25;

    // SFSR bits (SecureFault).
    pub const INVEP = 1 << 0;
    pub const INVIS = 1 << 1;
    pub const INVER = 1 << 2;
    pub const AUVIOL = 1 << 3;
    pub const INVTRAN = 1 << 4;
    pub const SLSPERR = 1 << 5;
    pub const SFARVALID = 1 << 6;
};

/// Where the Non-secure alias of the System Control Space is.
const SCS_NS_BASE: u32 = 0xe002_e000;

pub const Cpu = struct {
    state: State = .{},
    nvic: Nvic = .{},
    space: *AddressSpace,
    cfg: Config,
    /// Why a helper stopped the guest, for the engine's `takeStop`.
    stop: ?Stop = null,
    /// A stop that has to wait for a block boundary: a reset request from
    /// an SCS write, which happens inside a store.
    deferred_stop: ?Stop = null,
    /// `wfe` only on one of several cores. On one, WFE is a NOP -- which
    /// QEMU 11's M profile is not (it sleeps on an empty event register
    /// until an interrupt), but every single-core trace is on it; PLAN.md
    /// M32 EX-7.
    sleeping: enum { awake, wfi, idle, wfe } = .awake,
    sleep_pc: u32 = 0,
    /// Several cores: the event register SEV sets on every core, an
    /// exception entry or return on its own, and WFE takes (SEVONPEND is
    /// not modelled); and YIELD's end of the turn (`takeYield`).
    event_reg: bool = false,
    yielded: bool = false,
    /// Several cores: every core of the machine, core 0's owning it.
    peers: ?*Peers = null,
    /// Set when a helper delivered an exception (changed PC to a handler),
    /// so the engine leaves PC alone and just ends the block.
    redirect: bool = false,
    /// Exception entry and return, for the binary trace (`emu.trace`).
    trace_events: ?emu.trace.EventSink = null,
    /// The local exclusive monitor: the address a LDREX tagged, and whether
    /// it is still armed. A STREX succeeds only against a matching tag;
    /// CLREX, and taking or returning from any exception, clear it.
    /// The local exclusive monitor (LDREX/STREX), which the interpreter's
    /// exclusive ops use; taking or returning from an exception clears it.
    monitor: interp.Monitor = .{},
    /// Cached CCR.UNALIGN_TRP, kept in sync by `syncUnalign`.
    unalign_trap: bool = false,
    /// The periodic interrupt trigger, if the machine has one.
    trigger: ?IrqTrigger = null,
    /// Clock of the next trigger firing, and the round-robin cursor. Part of
    /// the snapshot, so a fuzzer's restore is deterministic.
    trigger_next: u64 = 0,
    trigger_cursor: u32 = 0,
    /// Retired-instruction count at the last `beforeBlock`, to time SysTick.
    last_retired: u64 = 0,
    /// ARMv8-M state that lifted code does not touch: the other Security
    /// state's banked registers, and the stack limits.
    v8: V8 = .{},
    /// Set by the engine: what to call at a block boundary a superblock
    /// trace swallowed.
    clock_hook: ?emu.engine.ClockHook = null,

    /// The SAU changed: every translated block's attribution checks are
    /// stale. Polled by the engine (`takeTbFlush`).
    tb_flush: bool = false,
    /// The core's own accesses on behalf of Secure state made while
    /// Non-secure (a function return popping the Secure stack, lazy
    /// preservation of a Secure FP context): exempt from the SAU check.
    as_secure: bool = false,
    /// The exception a fault during ARMv8-M stacking derived, if any.
    derived: ?u32 = null,
    /// The MPU (not the SAU) refused the access the access hook last
    /// refused: a MemManage fault rather than a SecureFault.
    mpu_refused: bool = false,
    /// The core's own reads that skip the MPU: the vector table (QEMU's
    /// arm_v7m_load_vector reads it directly).
    mpu_bypass: bool = false,
    /// The privilege the MPU checks the core's own accesses at when it is
    /// not the current one: unstacking checks at the privilege returned
    /// to (QEMU's do_v7m_exception_exit).
    mpu_priv: ?bool = null,
    /// Who the core's own accesses are made as when it is someone else
    /// altogether: lazy FP preservation, as the context FPCCR recorded
    /// (Security state S, privilege USER, negative priority HFRDY), for the
    /// SAU and the MPU (QEMU's v7m_preserve_fp_state).
    acc_regime: ?mpu_mod.Regime = null,
    /// The derived exception a stacking fault pended could not be taken,
    /// even escalated: the entry locks up.
    derived_lockup: bool = false,
    /// Set when an interrupt may have become takeable mid-block (an SCS
    /// write, an IRQ line going high): the interpreter ends the block
    /// before the next instruction so it is taken there, where QEMU takes
    /// it.
    exit_request: bool = false,

    /// The banked registers of the Security state not running now. The
    /// running state's are in `State` (r13/other_sp, CONTROL's nPRIV and
    /// SPSEL, the masks).
    pub const Bank = struct {
        msp: u32 = 0,
        psp: u32 = 0,
        control: u32 = 0,
        primask: u32 = 0,
        basepri: u32 = 0,
        faultmask: u32 = 0,
    };

    pub const V8 = struct {
        other: Bank = .{},
        /// MSPLIM and PSPLIM, indexed by Security state (0 Non-secure).
        msplim: [2]u32 = .{ 0, 0 },
        psplim: [2]u32 = .{ 0, 0 },
    };

    /// Make a CPU and map its System Control Space into `space`. Heap
    /// allocated, because the SCS device and the helpers hold pointers to it.
    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        self.* = .{ .space = space, .cfg = cfg };
        const is_v6m = cfg.model.profile == .v6m;
        // ARMv6-M: at most 32 external interrupts.
        const max_irq: u32 = if (is_v6m) 32 else nvic_mod.NUM_EXCEPTIONS - nvic_mod.IRQ0;
        self.nvic.num_irq = @min(cfg.num_irq, max_irq);
        self.nvic.cpuid = cfg.model.cpuid;
        // No Main Extension: ARMv6-M's small SCB, and ARMv8-M Baseline's.
        self.nvic.v6m = is_v6m or cfg.model.profile == .v8m_base;
        self.nvic.v8m = cfg.model.profile.isV8m();
        self.nvic.security = cfg.model.security and cfg.model.profile.isV8m();
        self.nvic.has_vtor = cfg.model.vtor;
        self.nvic.has_systick = cfg.systick;
        // ARMv6-M has no MPU here (QEMU's Cortex-M0 has none).
        self.nvic.mpu = .{
            // Several cores share the one access hook: no MPU there (the
            // RP2040's Cortex-M0+ have none).
            .regions = if (is_v6m or cfg.cpus > 1) 0 else @min(cfg.model.mpu_regions, mpu_mod.MAX_REGIONS),
            .v8 = cfg.model.profile.isV8m(),
            .v81 = cfg.model.profile == .v81m_main,
        };
        if (cfg.model.fpu) |f| {
            self.nvic.has_fpu = true;
            // MVFR0-2 as QEMU reports them for the Cortex-M4 / M7.
            self.nvic.mvfr = cfg.model.mvfr orelse if (f.double) .{ 0x1011_0221, 0x1200_0011, 0x0000_0040 } else if (f.v8) .{ 0x1011_0021, 0x1200_0011, 0x0000_0040 } else .{ 0x1011_0021, 0x1100_0011, 0 };
        }
        self.nvic.reset(cfg.vector_table);
        const bits: u4 = @min(@max(cfg.prio_bits, 1), 8);
        self.nvic.prio_mask = @truncate(@as(u16, 0xff) << @intCast(8 - bits));
        try space.addMmio("scs", nvic_mod.SCS_BASE, nvic_mod.SCS_SIZE, .{ .ctx = self, .read = scsRead, .write = scsWrite });
        if (self.nvic.security) {
            // The Non-secure alias of the SCS, for Secure code.
            try space.addMmio("scs_ns", SCS_NS_BASE, nvic_mod.SCS_SIZE, .{ .ctx = self, .read = scsNsRead, .write = scsNsWrite });
        }
        // Non-secure data accesses are checked against the SAU/IDAU; and
        // every access against an enabled MPU.
        self.syncMmu();
        self.trigger = cfg.irq_trigger;
        if (cfg.cpus > 1) {
            // The SCS alias and the SAU's view of the space are one core's.
            if (self.nvic.security) return error.SmpNeedsNoSecurity;
            const p = try gpa.create(Peers);
            p.* = .{ .n = cfg.cpus };
            p.cpus[0] = self;
            self.peers = p;
        }
        return self;
    }

    /// Several M-profile cores (PLAN.md M32 RE-6): what each has.
    pub const Peers = struct {
        cpus: [AddressSpace.max_cores]*Cpu = undefined,
        n: u8 = 1,
    };

    /// Core `index` of the machine core 0 (`primary`) leads: its own
    /// registers, NVIC and SysTick, reset from the same vector table (the
    /// RP2040's two cores both start in the boot ROM, which parks core 1).
    /// The SCS core 0 mapped answers for the core making the access.
    pub fn createSecondary(gpa: Allocator, primary: *Cpu, index: u8) !*Cpu {
        const p = primary.peers orelse return error.NotSmp;
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        var cfg = primary.cfg;
        cfg.index = index;
        self.* = .{ .space = primary.space, .cfg = cfg, .peers = p };
        self.nvic = primary.nvic;
        self.nvic.reset(cfg.vector_table);
        self.trigger = cfg.irq_trigger;
        p.cpus[index] = self;
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.cfg.index == 0) if (self.peers) |p| gpa.destroy(p);
        gpa.destroy(self);
    }

    /// The core an SCS access is from: the address space's (`switchCore`).
    fn view(self: *Cpu) *Cpu {
        const p = self.peers orelse return self;
        return p.cpus[self.space.core];
    }

    /// Everything that changes as the guest runs -- registers, the NVIC, the
    /// sleep and stop state -- with no pointers or configuration. A fuzzer
    /// captures this once and puts it back before every input.
    pub const Core = struct {
        state: State,
        nvic: Nvic,
        stop: ?Stop,
        deferred_stop: ?Stop,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u32,
        event_reg: bool,
        yielded: bool,
        last_retired: u64,
        monitor: interp.Monitor,
        trigger_next: u64,
        trigger_cursor: u32,
        v8: V8,
    };

    /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig), and
    /// every field that is not snapshot state, with why.
    pub const snap = emu.snapcopy.Copy(Cpu, Core, .{
        .not_state = &.{
            // Configuration and wiring, the same before and after.
            "space",
            "cfg",
            "peers",
            "trace_events",
            "clock_hook",
            // `cfg.irq_trigger`, copied at create.
            "trigger",
            // Raised by a helper and read by the engine before the next block.
            "redirect",
            // CCR.UNALIGN_TRP, re-derived by `afterRestore` (`syncUnalign`).
            "unalign_trap",
            // An engine poll: `afterRestore` sets it (the SAU may differ).
            "tb_flush",
            // Set only inside one access (`as_secure`) or one exception
            // entry's stacking (`derived`).
            "as_secure",
            "derived",
            // Set only inside one access or one exception entry or return.
            "mpu_refused",
            "mpu_bypass",
            "mpu_priv",
            "acc_regime",
            "derived_lockup",
            // An interrupt may have become takeable mid-block: cleared, the
            // restored core looks at its next boundary anyway.
            "exit_request",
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
    /// Drop every translated block: the SAU changed.
    pub const takeTbFlush = mix.takeTbFlush;
    /// A live flag for `CCR.UNALIGN_TRP`, kept in sync on every CCR write, so
    /// the interpreter sees a change on the very next access in the same
    /// block.
    pub const trapUnalignedPtr = mix.trapUnalignedPtr;
    pub const exitRequestPtr = mix.exitRequestPtr;
    pub const monitorPtr = mix.monitorPtr;
    pub const setClockHook = mix.setClockHook;
    pub const isSleeping = mix.isSleeping;
    pub const traceFlags = mix.traceFlags;
    pub const writeTrace = mix.writeTrace;
    const from = mix.from;
    const stopWith = mix.stopWith;

    /// What `restoreCore` derives once `Core`'s fields are back.
    pub fn afterRestore(self: *Cpu, _: *const Core) void {
        // The fast path's permissions were the old machine's.
        self.space.tlb.flush();
        // The bytes may come from a snapshot file: make the NVIC
        // self-consistent before anything looks at it.
        self.nvic.sanitize();
        self.exit_request = false;
        // The NVIC was just replaced wholesale, so any state cached out of it
        // must be re-derived, or a restored run diverges from a fresh one.
        self.syncUnalign();
        // The SAU (and the MPU) may differ from the one the cached blocks
        // were checked against.
        self.tb_flush = self.mpuFlushNeeded();
        self.syncMmu();
    }

    /// Must the block cache go when the core's state is replaced wholesale
    /// (a restore or a reset)? Every block lifted under the SAU was checked
    /// against it; blocks lifted under the MPU carry MODE_MPU in their key,
    /// so with the new state's MPU off none of them can match, and with it
    /// on its regions may not be the ones they were lifted under. A core
    /// whose MPU is off keeps its cache: a fuzzer restores thousands of
    /// times a second (PLAN.md M33 FT-2's proofreading).
    fn mpuFlushNeeded(self: *const Cpu) bool {
        return self.nvic.security or self.nvic.mpu.anyEnabled();
    }

    /// Power-on reset: SP and PC from the vector table, as the hardware does.
    /// Returns a stop if the vector table makes that impossible.
    pub fn reset(self: *Cpu) ?Stop {
        self.state = .{};
        self.nvic.reset(self.cfg.vector_table);
        self.nvic.vtor_ns = self.cfg.vector_table_ns & 0xffff_ff80;
        self.v8 = .{};
        self.tb_flush = self.mpuFlushNeeded();
        self.syncMmu();
        self.exit_request = false;
        self.stop = null;
        self.deferred_stop = null;
        self.sleeping = .awake;
        self.event_reg = false;
        self.yielded = false;
        self.last_retired = 0;
        self.monitor.clear();
        self.syncUnalign();
        self.trigger_cursor = 0;
        self.trigger_next = if (self.trigger) |t| t.every else 0;

        const vt = self.cfg.vector_table;
        const sp = self.read32(vt) orelse return .{ .lockup = vt };
        const entry = self.read32(vt +% 4) orelse return .{ .lockup = vt +% 4 };
        self.state.r[13] = sp & ~@as(u32, 3);
        self.state.r[14] = 0xffff_ffff;
        // The flags are UNKNOWN at reset. QEMU (and unicorn, built on it)
        // come up with Z set, so ladybug does too: a trace diffed against
        // either then agrees from the first instruction.
        self.state.zf = 1;
        self.state.r[15] = entry & ~@as(u32, 1);
        // A reset vector without the Thumb bit faults on the first
        // instruction; there is nothing before it to recover.
        if (entry & 1 == 0) return .{ .invalid_state = .{ .pc = vt +% 4, .target = entry } };
        return null;
    }

    fn read32(self: *Cpu, addr: u32) ?u32 {
        const v = self.space.load(addr, 4, .little) catch return null;
        return @truncate(v);
    }

    /// A vector table entry: read with no MPU check, as QEMU's
    /// arm_v7m_load_vector reads it.
    fn vectorRead(self: *Cpu, addr: u32) ?u32 {
        self.mpu_bypass = true;
        defer self.mpu_bypass = false;
        return self.read32(addr);
    }

    fn write32(self: *Cpu, addr: u32, value: u32) bool {
        self.space.store(addr, 4, .little, value) catch return false;
        return true;
    }

    // -- the engine's interface ------------------------------------------------

    pub fn pc(self: *Cpu) u64 {
        return self.state.r[15];
    }

    /// The state the engine reads between blocks (`pc`, `mode`): r15,
    /// ITSTATE, CONTROL (the FP-ready bit) and the Security state.
    pub const engine_state: []const [2]u32 = &.{
        .{ @offsetOf(State, "r") + 15 * 4, 4 },
        .{ @offsetOf(State, "itstate"), 4 },
        .{ @offsetOf(State, "control"), 4 },
        .{ @offsetOf(State, "secure"), 4 },
        // The privilege and the execution priority's sign, under an MPU.
        .{ @offsetOf(State, "ipsr"), 4 },
        .{ @offsetOf(State, "faultmask"), 4 },
    };

    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        self.state.r[15] = @truncate(at);
        self.state.itstate = @truncate(extra);
    }

    /// Decoding depends on the IT state, so it is part of the block cache key.
    pub fn mode(self: *Cpu) u64 {
        var m: u64 = self.state.itstate;
        if (self.fpReady()) m |= lift.MODE_FP_READY;
        if (self.state.secure == 0) m |= lift.MODE_NS;
        // Under an MPU a fetch's permission depends on who fetches, and
        // was decided when the block was lifted (PLAN.md M33 FT-2).
        if (self.mpuActive()) {
            m |= lift.MODE_MPU;
            if (!self.privileged()) m |= lift.MODE_UNPRIV;
        }
        return m;
    }

    /// The soonest machine-clock value at which this core has something
    /// to do by itself: SysTick reaching zero, or the periodic interrupt
    /// trigger. `maxInt` when it has nothing pending. The engine asks so
    /// that a superblock trace is not run past a boundary where SysTick
    /// would have fired.
    pub fn nextDue(self: *const Cpu) u64 {
        var due: u64 = std.math.maxInt(u64);
        if (self.nvic.systick.enabled()) {
            const left: u64 = if (self.nvic.systick.cvr == 0) 1 else self.nvic.systick.cvr;
            due = @min(due, self.last_retired + left);
        }
        if (self.nvic.security and self.nvic.systick_ns.enabled()) {
            const left: u64 = if (self.nvic.systick_ns.cvr == 0) 1 else self.nvic.systick_ns.cvr;
            due = @min(due, self.last_retired + left);
        }
        if (self.trigger != null) due = @min(due, self.trigger_next);
        return due;
    }

    // -- ARMv8-M: Security states and stack limits ------------------------------

    pub fn isSecure(self: *const Cpu) bool {
        return self.state.secure != 0;
    }

    /// The current Security state as a bank index: 1 Secure (or the only
    /// bank), 0 Non-secure.
    fn secIdx(self: *const Cpu) u1 {
        return @intFromBool(self.isSecure());
    }

    fn isV8(self: *const Cpu) bool {
        return self.cfg.model.profile.isV8m();
    }

    /// No Main Extension: ARMv6-M or ARMv8-M Baseline. Every fault is a
    /// HardFault.
    fn baseline(self: *const Cpu) bool {
        return self.cfg.model.profile == .v6m or self.cfg.model.profile == .v8m_base;
    }

    /// Both Security states' PRIMASK, FAULTMASK and BASEPRI.
    fn masks(self: *const Cpu) nvic_mod.Masks {
        const s = self.state;
        var m = nvic_mod.Masks.single(s.primask, s.faultmask, s.basepri);
        if (self.nvic.security) {
            const o = self.v8.other;
            const cur = self.secIdx();
            m.primask[cur] = s.primask;
            m.faultmask[cur] = s.faultmask;
            m.basepri[cur] = s.basepri;
            m.primask[cur ^ 1] = o.primask;
            m.faultmask[cur ^ 1] = o.faultmask;
            m.basepri[cur ^ 1] = o.basepri;
        }
        return m;
    }

    /// Put MSP and PSP where the current mode wants them: r13 is PSP in
    /// thread mode with SPSEL, else MSP.
    fn setMspPsp(self: *Cpu, main: u32, process: u32) void {
        if (self.usingPsp()) {
            self.state.r[13] = process;
            self.state.other_sp = main;
        } else {
            self.state.r[13] = main;
            self.state.other_sp = process;
        }
    }

    /// Switch Security state, swapping the banked registers.
    fn switchSecurity(self: *Cpu, to_secure: bool) void {
        if (self.isSecure() == to_secure) return;
        const s = &self.state;
        const cur = Bank{
            .msp = self.msp(),
            .psp = self.psp(),
            .control = s.control & 3,
            .primask = s.primask,
            .basepri = s.basepri,
            .faultmask = s.faultmask,
        };
        const next = self.v8.other;
        self.v8.other = cur;
        s.secure = @intFromBool(to_secure);
        // What the fast path cached was allowed in the state being left.
        self.space.tlb.flush();
        s.control = (s.control & ~@as(u32, 3)) | (next.control & 3);
        s.primask = next.primask;
        s.basepri = next.basepri;
        s.faultmask = next.faultmask;
        self.setMspPsp(next.msp, next.psp);
        self.syncSplim();
        self.syncUnalign();
    }

    /// Re-derive the stack limit lifted code checks against.
    fn syncSplim(self: *Cpu) void {
        if (!self.isV8()) return;
        const i = self.secIdx();
        self.state.splim = if (self.usingPsp()) self.v8.psplim[i] else self.v8.msplim[i];
    }

    /// The stack limits exist in this Security state? Baseline has only the
    /// Secure pair.
    fn hasLimits(self: *const Cpu, secure: bool) bool {
        return self.isV8() and (secure or self.cfg.model.profile != .v8m_base);
    }

    /// The security attribution of an instruction fetch, for the lifter.
    fn fetchAttr(ctx: *anyopaque, addr: u32) lift.Security.Attr {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const a = self.nvic.attribution(addr, self.cfg.idau, true, self.isSecure());
        if (a.exempt) return .exempt;
        if (a.ns) return .non_secure;
        if (a.nsc) return .nsc;
        return .secure;
    }

    /// Install the access hook the core needs now, or none: the Security
    /// Extension's attribution check is always there; the MPU's only while
    /// a bank of it is enabled, so a core whose MPU is off has no hook at
    /// all and runs exactly as without one (PLAN.md M33 FT-2).
    fn syncMmu(self: *Cpu) void {
        const want = self.nvic.security or self.nvic.mpu.anyEnabled();
        if (want) {
            // QEMU's M-profile cores have 1 KiB pages: an access across
            // one is checked part by part (target/arm/cpu.c's pagebits).
            self.space.mmu = .{ .ctx = self, .translate = accessCheck, .identity = true, .probe = accessProbe, .granule = 0x400 };
        } else self.space.mmu = null;
        self.space.tlb.flush();
    }

    /// Something the MPU's answer depends on may have changed -- the
    /// privilege, the execution priority's sign, the Security state --
    /// so the fast path's cached permissions go (`Mmu.probe`'s contract).
    fn mpuRegimeChanged(self: *Cpu) void {
        if (self.nvic.mpu.anyEnabled()) self.space.tlb.flush();
    }

    /// The requested execution priority is negative for Security state
    /// `secure`: its FAULTMASK, or HardFault or NMI active and targeting
    /// it (QEMU's armv7m_nvic_neg_prio_requested).
    fn negPri(self: *const Cpu, secure: bool) bool {
        const fm = if (!self.nvic.security or secure == self.isSecure()) self.state.faultmask else self.v8.other.faultmask;
        if (fm & 1 != 0) return true;
        for ([_]u32{ nvic_mod.HARDFAULT, nvic_mod.NMI }) |id| {
            if (self.nvic.active.isSet(id) and self.nvic.targetsSecure(id) == secure) return true;
        }
        return false;
    }

    /// Who the MPU sees making an access now: the current Security state
    /// (Secure for the core's own accesses on its behalf) at the current
    /// privilege, unless the instruction is unprivileged (LDRT) or the
    /// core says otherwise (`mpu_priv`).
    fn mpuRegime(self: *Cpu, unpriv: bool) mpu_mod.Regime {
        if (self.acc_regime) |g| return g;
        const secure = self.isSecure() or self.as_secure;
        const priv = if (unpriv) false else self.mpu_priv orelse self.privileged();
        return .{ .secure = secure, .priv = priv, .negpri = self.negPri(secure) };
    }

    /// The MPU checks accesses in the current regime (the block key's
    /// question).
    fn mpuActive(self: *Cpu) bool {
        if (!self.nvic.mpu.anyEnabled()) return false;
        return self.nvic.mpu.active(self.mpuRegime(false));
    }

    /// The access hook (`Mmu.translate`). The Security Extension first: a
    /// Non-secure data access to Secure memory is a SecureFault (AUVIOL);
    /// fetches are the lifter's to check. Then the MPU: an access its
    /// regions do not allow is a MemManage fault. Both refuse with
    /// `error.Translation`, `mpu_refused` telling which.
    fn accessCheck(ctx: *anyopaque, va: u64, kind: interp.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        const as_s = if (self.acc_regime) |g| g.secure else self.isSecure() or self.as_secure;
        if (self.nvic.security and !(as_s or kind == .fetch)) {
            const a = self.nvic.attribution(@truncate(va), self.cfg.idau, false, false);
            if (!a.ns) {
                self.mpu_refused = false;
                return error.Translation;
            }
        }
        if (self.mpu_bypass or !self.nvic.mpu.anyEnabled()) return va;
        const g = self.mpuRegime(unpriv);
        if (!self.nvic.mpu.active(g)) return va;
        const need: u3 = switch (kind) {
            .fetch => mpu_mod.X,
            .read => mpu_mod.R,
            .write => mpu_mod.W,
        };
        if (self.nvic.mpu.lookup(@truncate(va), g).prot & need != 0) return va;
        self.mpu_refused = true;
        return error.Translation;
    }

    /// The fast path's question (`Mmu.probe`): may every byte of this
    /// page be accessed now? Secure state may touch anything; Non-secure
    /// needs the whole page attributed Non-secure. The SAU's granule is 32
    /// bytes and the IDAU's and the exempt ranges' are coarser, so
    /// checking each 32-byte granule is exact. An enabled MPU must give
    /// the whole page the same answer, and allow it. Asked once per page
    /// per flush.
    fn accessProbe(ctx: *anyopaque, page: u64, kind: interp.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (kind == .fetch) return null;
        if (self.nvic.security and !self.isSecure()) {
            var a: u64 = page;
            while (a < page + 4096) : (a += 32) {
                const at = self.nvic.attribution(@truncate(a), self.cfg.idau, false, false);
                if (!at.ns) return null;
            }
        }
        if (self.nvic.mpu.anyEnabled()) {
            const g = self.mpuRegime(false);
            if (self.nvic.mpu.active(g)) {
                if (!self.nvic.mpu.uniform(@truncate(page), g)) return null;
                const need: u3 = if (kind == .write) mpu_mod.W else mpu_mod.R;
                if (self.nvic.mpu.lookup(@truncate(page), g).prot & need == 0) return null;
            }
        }
        return page;
    }

    // -- the FPU's system side (ARMv7-M B1.5.x, ExecuteFPCheck) ---------------

    fn privileged(self: *Cpu) bool {
        return self.state.ipsr != 0 or self.state.control & 1 == 0;
    }

    /// CPACR allows FP instructions at the current privilege (and, in
    /// Non-secure state, NSACR allows them at all).
    fn fpEnabled(self: *Cpu) bool {
        if (!self.nvic.has_fpu) return false;
        var cpacr = self.nvic.cpacr;
        if (!self.isSecure()) {
            if (self.nvic.nsacr & (1 << 10) == 0) return false;
            cpacr = self.nvic.cpacr_ns;
        }
        return switch ((cpacr >> 20) & 3) {
            0b11 => true,
            0b01 => self.privileged(),
            else => false,
        };
    }

    /// An FP instruction would need no check: enabled, context active, no
    /// lazy preservation pending. Part of the block key.
    fn fpReady(self: *Cpu) bool {
        if (!self.fpEnabled()) return false;
        const cc = self.nvic.fpccr;
        if (cc & nvic_mod.FPCCR_LSPACT != 0) return false;
        if (cc & nvic_mod.FPCCR_ASPEN != 0 and !self.fpContextActive()) return false;
        // FPCCR.S follows the Security state an FP instruction runs in.
        if (self.nvic.security and (cc & nvic_mod.FPCCR_S != 0) != self.isSecure()) return false;
        return true;
    }

    /// The running state has an FP context: CONTROL.FPCA, and in Secure
    /// state SFPA too (QEMU's NEW_FP_CTXT_NEEDED, negated).
    fn fpContextActive(self: *const Cpu) bool {
        const c = self.state.control;
        if (c & CONTROL_FPCA == 0) return false;
        return !(self.nvic.security and self.isSecure()) or c & CONTROL_SFPA != 0;
    }

    /// UpdateFPCCR (QEMU's v7m_update_fpccr): an FP context lazily reserved
    /// at `frameptr`, and whose it is -- unprivileged (USER), thread mode
    /// (THREAD), Secure (S, with the Security Extension) -- with which
    /// faults could have preempted it (the RDY bits), for the faults of
    /// its eventual save (`pendLazyFp`). There is no DebugMonitor, so
    /// MONRDY stays clear; SPLIMVIOL is not kept.
    fn updateFpccr(self: *Cpu, frameptr: u32) void {
        const nv = &self.nvic;
        const secure = self.isSecure();
        const running = nv.executionPriorityM(self.masks());
        nv.fpcar = frameptr & ~@as(u32, 7);
        var cc = nv.fpccr & ~@as(u32, nvic_mod.FPCCR_LSPACT | nvic_mod.FPCCR_USER | nvic_mod.FPCCR_S |
            nvic_mod.FPCCR_THREAD | nvic_mod.FPCCR_HFRDY | nvic_mod.FPCCR_MMRDY | nvic_mod.FPCCR_BFRDY |
            nvic_mod.FPCCR_SFRDY | nvic_mod.FPCCR_MONRDY | nvic_mod.FPCCR_UFRDY);
        cc |= nvic_mod.FPCCR_LSPACT;
        if (nv.security and secure) cc |= nvic_mod.FPCCR_S;
        if (!self.privileged()) cc |= nvic_mod.FPCCR_USER;
        if (self.state.ipsr == 0) cc |= nvic_mod.FPCCR_THREAD;
        if (nv.ready(nvic_mod.HARDFAULT, running)) cc |= nvic_mod.FPCCR_HFRDY;
        if (nv.ready(nvic_mod.BUSFAULT, running)) cc |= nvic_mod.FPCCR_BFRDY;
        if (nv.ready(nv.idFor(nvic_mod.MEMMANAGE, secure), running)) cc |= nvic_mod.FPCCR_MMRDY;
        // The one FPCCR here is the Secure view: the Secure UsageFault's.
        if (nv.ready(nv.idFor(nvic_mod.USAGEFAULT, true), running)) cc |= nvic_mod.FPCCR_UFRDY;
        if (nv.security and nv.ready(nvic_mod.SECUREFAULT, running)) cc |= nvic_mod.FPCCR_SFRDY;
        nv.fpccr = cc;
    }

    /// Pend a fault of lazy FP preservation (QEMU's
    /// armv7m_nvic_set_pending_lazyfp): escalated to HardFault if the FP
    /// context could not have taken it (its RDY bit clear); a lockup
    /// (false) if it could not have taken even that. The current priority
    /// does not escalate it: it may wait, pending, while the FP
    /// instruction completes.
    fn pendLazyFp(self: *Cpu, n: u32, secure: bool) bool {
        const nv = &self.nvic;
        const cc = nv.fpccr;
        var id = nv.idFor(n, secure);
        const escalate = switch (n) {
            nvic_mod.MEMMANAGE => cc & nvic_mod.FPCCR_MMRDY == 0,
            nvic_mod.USAGEFAULT => cc & nvic_mod.FPCCR_UFRDY == 0,
            nvic_mod.BUSFAULT => cc & nvic_mod.FPCCR_BFRDY == 0,
            else => cc & nvic_mod.FPCCR_SFRDY == 0,
        };
        if (escalate) id = nvic_mod.HARDFAULT;
        const running = nv.executionPriorityM(self.masks());
        if (!nv.faultEnabled(id) or running <= nv.groupOfId(id)) {
            if (cc & nvic_mod.FPCCR_HFRDY == 0) return false;
        }
        if (escalate) nv.hfsr |= 1 << 30; // FORCED
        nv.pend(id);
        return true;
    }

    const Preserve = union(enum) { saved, failed: Fault, lockup };

    /// PreserveFPState (QEMU's v7m_preserve_fp_state): the lazily reserved
    /// S0-S15 and FPSCR go to FPCAR, saved as the context FPCCR recorded --
    /// its Security state (S), privilege (USER) and negative priority
    /// (HFRDY clear) -- not as the code running now. A refusal pends its
    /// fault (`pendLazyFp`): no FPU for that context, a NOCP UsageFault;
    /// the MPU's, MemManage MLSPERR; the SAU's, SecureFault LSPERR; a bus
    /// error, BusFault LSPERR. LSPACT is the caller's to clear.
    fn preserveFp(self: *Cpu, fpc: u32) Preserve {
        const nv = &self.nvic;
        const cc = nv.fpccr;
        const sec = if (nv.security) cc & nvic_mod.FPCCR_S != 0 else self.isSecure();
        const priv = cc & nvic_mod.FPCCR_USER == 0;
        const ns_bank = nv.security and !sec;
        // The context's own access to the FPU.
        const cpacr = if (ns_bank) nv.cpacr_ns else nv.cpacr;
        const cp_ok = switch ((cpacr >> 20) & 3) {
            0b11 => true,
            0b01 => priv,
            else => false,
        };
        if (!cp_ok or (ns_bank and nv.nsacr & (1 << 10) == 0)) {
            const to_s = cp_ok or !ns_bank;
            if (!self.pendLazyFp(nvic_mod.USAGEFAULT, to_s)) return .lockup;
            if (to_s) nv.cfsr |= Fault.NOCP else nv.cfsr_ns |= Fault.NOCP;
            return .{ .failed = .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.NOCP, .pc = fpc, .name = "usagefault (lazy FP state preservation: no coprocessor)" } };
        }
        self.acc_regime = .{ .secure = sec, .priv = priv, .negpri = cc & nvic_mod.FPCCR_HFRDY == 0 };
        defer self.acc_regime = null;
        const base = nv.fpcar;
        for (0..17) |i| {
            const a = base +% (if (i == 16) @as(u32, 0x40) else @as(u32, @intCast(i)) * 4);
            const v = if (i == 16) self.state.fpscr else self.state.s[i];
            self.space.store(a, 4, .little, v) catch |e| {
                var f: Fault = .{ .exception = nvic_mod.BUSFAULT, .pc = fpc, .addr = a, .mem_kind = .write, .mem_err = e, .name = "busfault (lazy FP state preservation)" };
                var exc_secure = false;
                if (e == error.Translation and self.mpu_refused) {
                    if (ns_bank) nv.cfsr_ns |= Fault.MLSPERR else nv.cfsr |= Fault.MLSPERR;
                    f.exception = nvic_mod.MEMMANAGE;
                    f.cfsr = Fault.MLSPERR;
                    f.name = "memmanage (lazy FP state preservation)";
                    exc_secure = sec;
                } else if (e == error.Translation) {
                    nv.sfsr |= Fault.SLSPERR | Fault.SFARVALID;
                    nv.sfar = a;
                    f.exception = nvic_mod.SECUREFAULT;
                    f.sfsr = Fault.SLSPERR;
                    f.name = "securefault (lazy FP state preservation)";
                } else {
                    nv.cfsr |= Fault.LSPERR;
                    f.cfsr = Fault.LSPERR;
                }
                if (!self.pendLazyFp(f.exception, exc_secure)) return .lockup;
                return .{ .failed = f };
            };
        }
        return .saved;
    }

    fn hFpCheck(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const fpc: u32 = @truncate(args[0]);
        if (!self.fpEnabled()) {
            self.state.r[15] = fpc;
            if (self.deliverFault(.{
                .exception = nvic_mod.USAGEFAULT,
                .cfsr = Fault.NOCP,
                .pc = fpc,
                .name = "usagefault (no coprocessor: the FPU is disabled)",
            })) |st| return self.stopWith(st);
            self.redirect = true;
            return interp.HelperError.Stop;
        }
        if (self.nvic.fpccr & nvic_mod.FPCCR_LSPACT != 0) {
            switch (self.preserveFp(fpc)) {
                .saved => {},
                // Not even a HardFault could have preempted the FP
                // context (QEMU aborts the machine).
                .lockup => {
                    self.state.r[15] = fpc;
                    return self.stopWith(.{ .lockup = fpc });
                },
                .failed => |f| {
                    self.logFault(f);
                    if (self.cfg.stop_on_fault) {
                        self.state.r[15] = fpc;
                        return self.stopWith(faultStop(f));
                    }
                    // The fault is pending. Taken now if it may preempt,
                    // the FP instruction not run and LSPACT still set;
                    // otherwise the instruction completes and the fault
                    // waits (a MemManage from inside the SVC handler is
                    // taken when it returns).
                    if (self.nvic.preemptingM(self.masks())) |id| {
                        self.state.r[15] = fpc;
                        if (self.exceptionEntry(id)) |st| return self.stopWith(st);
                        self.redirect = true;
                        return interp.HelperError.Stop;
                    }
                },
            }
            self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
        }
        // FPCCR.S: the FP context is now the running Security state's.
        if (self.nvic.security) {
            if (self.isSecure()) self.nvic.fpccr |= nvic_mod.FPCCR_S else self.nvic.fpccr &= ~nvic_mod.FPCCR_S;
        }
        if (self.nvic.fpccr & nvic_mod.FPCCR_ASPEN != 0 and !self.fpContextActive()) {
            // A new FP context: FPSCR's modes come from FPDSCR; in Secure
            // state it is the Secure state's (SFPA).
            self.state.fpscr = (self.state.fpscr & ~@as(u32, 0x07c0_0000)) | (self.nvic.fpdscr & 0x07c0_0000);
            self.state.control |= CONTROL_FPCA;
            if (self.nvic.security and self.isSecure()) self.state.control |= CONTROL_SFPA;
        }
        return 0;
    }

    fn hVmrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        // FPSCR, and the read-only ID registers: MVFR0-2 (as the SCB's
        // copies, 7, 6 and 5), FPSID 0.
        return switch (args[0]) {
            1 => self.state.fpscr,
            7 => self.nvic.mvfr[0],
            6 => self.nvic.mvfr[1],
            5 => self.nvic.mvfr[2],
            else => 0,
        };
    }

    fn hVmsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] == 1) self.state.fpscr = @as(u32, @truncate(args[1])) & 0xf7c0_009f;
        return 0;
    }

    fn syncUnalign(self: *Cpu) void {
        // Without the Main Extension there is no unaligned support at all:
        // UNALIGN_TRP is RAO. The CCR is banked by Security state.
        const ccr = if (self.isSecure()) self.nvic.ccr else self.nvic.ccr_ns;
        self.unalign_trap = self.baseline() or ccr & (1 << 3) != 0;
    }

    fn v6m(self: *const Cpu) bool {
        return self.cfg.model.profile == .v6m;
    }

    /// Test-only: drive a 4-byte SCS write through the same path a guest
    /// store takes, so cached state (UNALIGN_TRP) stays in sync.
    pub fn scsWriteForTest(self: *Cpu, offset: u64, value: u32) void {
        scsWrite(self, offset, 4, value);
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        var l = layout;
        if (self.isV8()) l.splim = @offsetOf(State, "splim");
        const sec: ?lift.Security = if (self.nvic.security) .{ .ctx = self, .attr = fetchAttr } else null;
        return lift.translate(space, .{ .profile = self.cfg.model.profile, .layout = l, .fpu = self.cfg.model.fpu, .security = sec, .smp = self.peers != null }, @truncate(at), m, max_insns, b);
    }

    /// The lifter's helpers, by `HelperId`: every id must have one.
    pub const helper_table = blk: {
        const impl = .{
            .bx_write_pc = hBxWritePc,
            .undefined_insn = hUndefined,
            .svc = hSvc,
            .wfi = hWfi,
            .idle = hIdle,
            .bkpt = hBkpt,
            .mrs = hMrs,
            .msr = hMsr,
            .cps = hCps,
            .div0 = hDiv0,
            .fp_check = hFpCheck,
            .vmrs = hVmrs,
            .vmsr = hVmsr,
            .tt = hTt,
            .sg = hSg,
            .bxns = hBxns,
            .blxns = hBlxns,
            .stack_limit = hStackLimit,
            .sec_fetch = hSecFetch,
            .vlsm = hVlsm,
            // A-profile helpers: A32 is never lifted for an M core.
            .exc_return = hNotM,
            .user_get = hNotM,
            .user_set = hNotM,
            .clock_sync = hClockSync,
            .cp_read = hNotM,
            .cp_write = hNotM,
            .cp_read64 = hNotM,
            .cp_write64 = hNotM,
            .psr_read = hNotM,
            .psr_write = hNotM,
            .hvc = hNotM,
            .neon = hNotM,
            .setend = hNotM,
            .banked_sp = hNotM,
            .banked_sp_set = hNotM,
            .rfe = hNotM,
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

    /// Record a fault, then either stop (if `stop_on_fault`) or deliver it as
    /// an exception. Returns a Stop to end the run (stop mode, or a lockup),
    /// or null when it was delivered and execution continues in the handler.
    ///
    /// The faulting instruction's address must already be in `r[15]`, so the
    /// stacked return address is right and a handler that returns re-runs it.
    pub fn deliverFault(self: *Cpu, f: Fault) ?Stop {
        if (self.baseline()) return self.deliverFaultV6m(f);
        const secure = self.isSecure();
        // MemManage and UsageFault are banked: they go to the faulting
        // state, with that state's MMFSR/UFSR and MMFAR. BusFault's BFSR
        // and BFAR are shared; SecureFault has SFSR/SFAR.
        const ns_bank = self.nvic.security and !secure and nvic_mod.isBanked(f.exception);
        if (f.exception == nvic_mod.SECUREFAULT) {
            self.nvic.sfsr |= f.sfsr;
            if (f.addr) |a| {
                self.nvic.sfar = a;
                self.nvic.sfsr |= Fault.SFARVALID;
            }
        } else if (ns_bank) self.nvic.cfsr_ns |= f.cfsr else self.nvic.cfsr |= f.cfsr;
        if (f.addr) |a| {
            if (f.exception == nvic_mod.MEMMANAGE) {
                if (ns_bank) self.nvic.mmfar_ns = a else self.nvic.mmfar = a;
                if (ns_bank) self.nvic.cfsr_ns |= Fault.MMARVALID else self.nvic.cfsr |= Fault.MMARVALID;
            } else if (f.exception == nvic_mod.BUSFAULT) {
                self.nvic.bfar = a;
                self.nvic.cfsr |= Fault.BFARVALID;
            }
        }
        self.logFault(f);

        if (self.cfg.stop_on_fault) return faultStop(f);

        const m = self.masks();
        // Escalate to HardFault if the specific handler is off, or cannot
        // preempt the current priority.
        var target = self.nvic.idFor(f.exception, secure);
        if (!self.nvic.faultEnabled(target) or !self.nvic.canPreemptM(target, m)) {
            self.nvic.hfsr |= 1 << 30; // FORCED
            target = nvic_mod.HARDFAULT;
        }
        // A fault that HardFault itself cannot take -- already in HardFault or
        // NMI -- locks the processor up.
        if (target == nvic_mod.HARDFAULT and !self.nvic.canPreemptM(nvic_mod.HARDFAULT, m)) {
            return .{ .lockup = f.pc };
        }
        if (self.exceptionEntry(target)) |s| return s;
        return null; // delivered
    }

    /// ARMv6-M has no configurable faults and no fault status registers:
    /// every fault is a HardFault, and one HardFault cannot take locks up.
    fn deliverFaultV6m(self: *Cpu, f: Fault) ?Stop {
        self.logFault(f);
        if (self.cfg.stop_on_fault) return faultStop(f);
        if (!self.nvic.canPreemptM(nvic_mod.HARDFAULT, self.masks())) {
            return .{ .lockup = f.pc };
        }
        if (self.exceptionEntry(nvic_mod.HARDFAULT)) |s| return s;
        return null;
    }

    fn faultStop(f: Fault) Stop {
        if (f.exception == nvic_mod.SECUREFAULT) return .{ .security_fault = .{ .pc = f.pc, .sfsr = f.sfsr, .addr = if (f.addr) |a| a else null } };
        return switch (f.cfsr) {
            Fault.UNDEFINSTR, Fault.NOCP => .{ .undefined_instruction = .{ .pc = f.pc, .insn = f.insn } },
            Fault.INVSTATE, Fault.INVPC => .{ .invalid_state = .{ .pc = f.pc, .target = f.addr orelse 0 } },
            else => .{ .mem_fault = .{ .pc = f.pc, .addr = f.addr orelse 0, .kind = f.mem_kind, .err = f.mem_err } },
        };
    }

    fn logFault(self: *Cpu, f: Fault) void {
        const w = self.cfg.fault_log orelse return;
        if (self.baseline()) {
            // Same cause, but ARMv6-M takes every fault as a HardFault.
            const cause = if (std.mem.indexOfScalar(u8, f.name, ' ')) |sp| f.name[sp..] else "";
            w.print("fault: hardfault{s} at pc=0x{x:0>8}", .{ cause, f.pc }) catch {};
        } else w.print("fault: {s} at pc=0x{x:0>8}", .{ f.name, f.pc }) catch {};
        if (f.addr) |a| w.print(" addr=0x{x:0>8}", .{a}) catch {};
        w.writeByte('\n') catch {};
        w.flush() catch {};
    }

    /// A load or store fault, from the engine. The CPU is already at the
    /// faulting instruction.
    /// A fetch, load or store fault from the engine. The CPU is already at
    /// the faulting instruction (for a fetch, at the unfetchable address).
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        if (f.kind == .fetch and f.err == error.Translation) return self.onMpuFetchFault(f.pc);
        if (f.kind == .fetch) return self.onFetchFault(f.pc);
        return self.onDataFault(f.kind, f.va, f.pc, f.err);
    }

    fn onDataFault(self: *Cpu, kind: interp.AccessKind, addr: u64, at: u64, err: interp.MemError) ?Stop {
        // An access the MPU refused: MemManage, DACCVIOL with MMFAR.
        if (err == error.Translation and self.mpu_refused) {
            return self.deliverFault(.{
                .exception = nvic_mod.MEMMANAGE,
                .cfsr = Fault.DACCVIOL,
                .pc = @truncate(at),
                .addr = @truncate(addr),
                .name = "memmanage (data access violation)",
                .mem_kind = kind,
                .mem_err = err,
            });
        }
        // A Non-secure access to Secure memory (the Mmu hook's refusal) is a
        // SecureFault.
        if (err == error.Translation) {
            return self.deliverFault(.{
                .exception = nvic_mod.SECUREFAULT,
                .sfsr = Fault.AUVIOL,
                .pc = @truncate(at),
                .addr = @truncate(addr),
                .name = "securefault (non-secure access to secure memory)",
                .mem_kind = kind,
                .mem_err = err,
            });
        }
        // An alignment fault is a UsageFault; a bus error (nothing there, or a
        // write to ROM) is a BusFault.
        if (err == error.Unaligned) {
            return self.deliverFault(.{
                .exception = nvic_mod.USAGEFAULT,
                .cfsr = Fault.UNALIGNED,
                .pc = @truncate(at),
                .name = "usagefault (unaligned access)",
                .mem_kind = kind,
                .mem_err = err,
            });
        }
        return self.deliverFault(.{
            .exception = nvic_mod.BUSFAULT,
            .cfsr = Fault.PRECISERR,
            .pc = @truncate(at),
            .addr = @truncate(addr),
            .name = "busfault (precise data access)",
            .mem_kind = kind,
            .mem_err = err,
        });
    }

    /// A fetch from an address with nothing mapped: a prefetch BusFault. The
    /// CPU is at that address.
    fn onFetchFault(self: *Cpu, at: u64) ?Stop {
        self.state.r[15] = @truncate(at);
        return self.deliverFault(.{
            .exception = nvic_mod.BUSFAULT,
            .cfsr = Fault.IBUSERR,
            .pc = @truncate(at),
            .name = "busfault (instruction fetch)",
        });
    }

    /// A fetch the MPU refused (the SAU's are the lifter's): MemManage,
    /// IACCVIOL, no MMFAR. The CPU is at that address.
    fn onMpuFetchFault(self: *Cpu, at: u64) ?Stop {
        self.state.r[15] = @truncate(at);
        return self.deliverFault(.{
            .exception = nvic_mod.MEMMANAGE,
            .cfsr = Fault.IACCVIOL,
            .pc = @truncate(at),
            .name = "memmanage (instruction access violation)",
            .mem_kind = .fetch,
            .mem_err = error.Translation,
        });
    }

    /// SysTick brought up to the block boundary at clock `now`; whether
    /// it reached zero on the way (its exception is pended).
    fn ageSysTick(self: *Cpu, now: u64) bool {
        const delta = now -| self.last_retired;
        self.last_retired = now;
        var fired = false;
        if (self.nvic.systick.advance(delta)) {
            self.nvic.pend(nvic_mod.SYSTICK);
            fired = true;
        }
        if (self.nvic.security and self.nvic.systick_ns.advance(delta)) {
            self.nvic.pend(nvic_mod.NS_BASE + nvic_mod.SYSTICK);
            fired = true;
        }
        return fired;
    }

    /// A run bounded by time has ended at the block boundary at clock
    /// `now` (a linked set's slice): what `beforeBlock` does to the
    /// core's clock first when the next run begins there, done now. The
    /// run is the same either way; a snapshot taken in between holds the
    /// core as of this boundary, not as of whichever earlier one the loop
    /// or a trace last noted -- so a run cut and restored ends in the
    /// bytes the uncut run ends in (PLAN.md M33 FT-12).
    pub fn noteClock(self: *Cpu, now: u64) void {
        _ = self.ageSysTick(now);
    }

    /// The `clock_sync` helper a joined trace calls where a block
    /// boundary was: the engine's clock brought up to it. SysTick is not
    /// aged here (it was, at every such call of every trace: a cost per
    /// boundary for the few traces that look at it) but where a trace
    /// can see it: `ageToClock`, before any access to the SCS.
    fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        if (self.clock_hook) |h| h.boundary(h.ctx);
        return 0;
    }

    /// SysTick brought up to the engine's clock, before the guest reads
    /// or writes the SCS. Between blocks `beforeBlock` has done it and
    /// this finds nothing to do; in the tail of a joined trace the clock
    /// has moved on at the boundaries the trace swallowed (`hClockSync`)
    /// and SysTick has not -- a guest that reads SYST_CVR there would
    /// read the count as the trace's head began, not as its own block
    /// did, and a run with warm traces differ from the same run traced
    /// (PLAN.md M33 FT-12). Ageing in two steps is ageing in one, so the
    /// next boundary's finds the rest. The engine does not use a trace a
    /// SysTick would fire in (`nextDue`), and a write that changes one
    /// ends the trace (`scsWriteView`); one that fires here all the same
    /// ends it too.
    fn ageToClock(self: *Cpu) void {
        const h = self.clock_hook orelse return;
        const now = h.now.*;
        if (now <= self.last_retired) return;
        if (self.ageSysTick(now)) self.exit_request = true;
    }

    /// Between blocks: advance SysTick, take any exception that should
    /// preempt, and deal with a sleeping core.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        if (self.deferred_stop) |s| {
            self.deferred_stop = null;
            return s;
        }
        // SysTick is derived from the one machine clock: it advances by the
        // clock delta, which the engine moves forward both when instructions
        // retire and when it skips a sleep ahead. So a WFI skipped to a
        // plugin deadline still ages SysTick by the right amount.
        _ = self.ageSysTick(now);

        // Periodic interrupt trigger: pend an IRQ every `every` instructions,
        // to keep interrupt-driven firmware moving.
        if (self.trigger) |t| {
            while (now >= self.trigger_next) {
                self.fireTrigger(t);
                self.trigger_next += t.every;
            }
        }

        // Take a pending exception that can preempt; this wakes the core.
        if (self.takeException(settle)) |s| return s;
        // WFI also ends on one PRIMASK, FAULTMASK or BASEPRI keeps from
        // being taken: the core goes on after the WFI with the exception
        // still pending (B1.5.19 "Wait For Interrupt"; QEMU's NVIC raises
        // its output on the running priority alone, nvic_irq_update).
        // Zephyr's idle on ARMv7-M sleeps so: cpsid i; wfi; cpsie i.
        if (self.sleeping == .wfi and self.nvic.preemptingM(.{}) != null) self.sleeping = .awake;
        // WFE (several cores) ends on an event: another core's SEV.
        if (self.sleeping == .wfe and self.event_reg) {
            self.event_reg = false;
            self.sleeping = .awake;
        }
        return null;
    }

    /// Several cores: something to do at clock `now` -- awake, or asleep
    /// with what wakes it (an exception it would take; for a WFI one that
    /// PRIMASK holds back too; for a WFE an event). SysTick is brought up
    /// to `now` first (`fireTimers`).
    pub fn hasWork(self: *Cpu, now: u64) bool {
        if (self.sleeping == .awake) return true;
        self.fireTimers(now);
        return switch (self.sleeping) {
            .awake => true,
            .wfi => self.nvic.preemptingM(.{}) != null,
            .idle => self.nvic.preemptingM(self.masks()) != null,
            .wfe => self.event_reg or self.nvic.preemptingM(self.masks()) != null,
        };
    }

    /// Several cores: SysTick aged to `now` whether or not the core runs
    /// next, as `beforeBlock` does it.
    pub fn fireTimers(self: *Cpu, now: u64) void {
        if (now <= self.last_retired) return;
        // Both SysTicks: this had its own copy of the ageing, of the
        // Secure (or only) one alone, and took the time from the
        // Non-secure one with it (PLAN.md M33 FT-12).
        _ = self.ageSysTick(now);
    }

    /// Several cores: a YIELD (or WFE, which sleeps) ends the turn.
    pub fn takeYield(self: *Cpu) bool {
        defer self.yielded = false;
        return self.yielded;
    }

    /// The hints on one of several cores (args: the instruction's address,
    /// the hint): YIELD (1) ends the turn; WFE (2) takes a pending event or
    /// sleeps until one, or an exception, comes; SEV (4) sets every core's
    /// event register.
    fn hYield(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const hint = if (args.len > 1) args[1] else 1;
        switch (hint) {
            2 => {
                if (self.event_reg) {
                    self.event_reg = false;
                    return 0;
                }
                self.sleeping = .wfe;
                // A stop asleep names the WFE, as WFI's names the WFI.
                self.sleep_pc = @truncate(args[0]);
            },
            4 => {
                if (self.peers) |p| {
                    for (p.cpus[0..p.n]) |c| c.event_reg = true;
                } else self.event_reg = true;
            },
            else => self.yielded = true,
        }
        return 0;
    }

    /// Pend the next IRQ the trigger selects: the next enabled one in
    /// round-robin, or one drawn from the fuzz input.
    fn fireTrigger(self: *Cpu, t: IrqTrigger) void {
        const pool = t.irqs;
        if (pool.len == 0) {
            // Every enabled IRQ, in ascending order from the cursor.
            const max = nvic_mod.IRQ0 + self.nvic.num_irq;
            var i: u32 = 0;
            while (i < self.nvic.num_irq) : (i += 1) {
                const n = nvic_mod.IRQ0 + (self.trigger_cursor + i) % self.nvic.num_irq;
                if (n < max and self.nvic.enabled.isSet(n)) {
                    self.nvic.pend(n);
                    self.trigger_cursor = (n - nvic_mod.IRQ0 + 1) % self.nvic.num_irq;
                    return;
                }
            }
            return; // nothing enabled to fire
        }
        const pick = switch (t.mode) {
            .round_robin => blk: {
                const n = pool[self.trigger_cursor % pool.len];
                self.trigger_cursor = (self.trigger_cursor + 1) % @as(u32, @intCast(pool.len));
                break :blk n;
            },
            .fuzzed => blk: {
                const byte = self.space.input.nextByteSoftAs(.irq) orelse 0;
                break :blk pool[byte % pool.len];
            },
        };
        // pend() ignores an exception beyond the implemented count.
        self.nvic.pend(pick);
    }

    /// The clock value at which SysTick would next raise a preemptable
    /// interrupt, or null if it cannot wake the core. The engine takes the
    /// minimum of this and any plugin deadline.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        var wake: ?u64 = null;
        // A WFI wakes on a masked exception too (beforeBlock).
        const m: nvic_mod.Masks = if (self.sleeping == .wfi) .{} else self.masks();
        if (self.nvic.canPreemptM(nvic_mod.SYSTICK, m)) {
            if (self.nvic.systick.ticksUntilInterrupt()) |ticks| wake = now + ticks;
        }
        if (self.nvic.security and self.nvic.canPreemptM(nvic_mod.NS_BASE + nvic_mod.SYSTICK, m)) {
            if (self.nvic.systick_ns.ticksUntilInterrupt()) |ticks| wake = if (wake) |w| @min(w, now + ticks) else now + ticks;
        }
        // The periodic trigger will also wake a sleeping core.
        if (self.trigger != null) {
            const d = @max(self.trigger_next, now);
            wake = if (wake) |w| @min(w, d) else d;
        }
        return wake;
    }

    /// After a warm reset (mid-run), re-anchor the SysTick delta base and the
    /// trigger's next firing to the current clock, since `reset` zeroed them
    /// but the engine's clock keeps running.
    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
        if (self.trigger) |t| self.trigger_next = now + t.every;
    }

    /// The stop to report when a sleeping core has nothing that can wake it:
    /// a stuck fault handler, or an idle halt/wfi in thread mode.
    pub fn sleepStop(self: *Cpu) Stop {
        if (self.state.ipsr != 0) return .{ .fault_loop = self.sleep_pc };
        return if (self.sleeping == .wfi) .{ .wfi = self.sleep_pc } else .{ .halt = self.sleep_pc };
    }

    /// The entry stacks registers and the PSR: the engine settles the
    /// state first (`settle`), where an exit left some of it to its
    /// epilogue.
    fn takeException(self: *Cpu, settle: emu.engine.Settle) ?Stop {
        const n = self.nvic.preemptingM(self.masks()) orelse return null;
        settle.run();
        self.sleeping = .awake;
        return self.exceptionEntry(n);
    }

    /// A text trace line from a state alone: what `writeTrace` writes, and
    /// what `ladybug trace render` uses on a binary trace.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        var st: State = .{};
        // A short state (a hostile trace) renders with the rest zero.
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        const r = st.r;
        try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
        for (0..13) |i| try w.print(" r{d}={x:0>8}", .{ i, r[i] });
        try w.print(" sp={x:0>8} lr={x:0>8} xpsr={x:0>8}", .{ r[13], r[14], xpsrOf(&st) });
        if (flags & emu.trace.FLAG_FP != 0) {
            for (st.s, 0..) |v, i| try w.print(" s{d}={x:0>8}", .{ i, v });
            try w.print(" fpscr={x:0>8}", .{st.fpscr});
        }
        try w.writeByte('\n');
    }

    // -- the PSR and banked stack pointers ---------------------------------

    fn apsr(self: *Cpu) u32 {
        return apsrOf(&self.state);
    }

    fn apsrOf(s: *const State) u32 {
        return (s.nf << 31) | (s.zf << 30) | (s.cf << 29) | (s.vf << 28) | (s.qf << 27) | ((s.ge & 0xf) << 16);
    }

    /// The full xPSR: flags, IT/ICI bits, the T bit (always set -- ARMv7-M
    /// has no ARM state) and the exception number.
    pub fn xpsr(self: *Cpu) u32 {
        return xpsrOf(&self.state);
    }

    fn xpsrOf(s: *const State) u32 {
        const it = s.itstate & 0xff;
        return apsrOf(s) | ((it & 3) << 25) | (1 << 24) | ((it >> 2) << 10) | (s.ipsr & 0x1ff);
    }

    pub fn setXpsr(self: *Cpu, v: u32) void {
        const s = &self.state;
        s.nf = (v >> 31) & 1;
        s.zf = (v >> 30) & 1;
        s.cf = (v >> 29) & 1;
        s.vf = (v >> 28) & 1;
        s.qf = (v >> 27) & 1;
        if (self.cfg.model.profile.hasDsp()) s.ge = (v >> 16) & 0xf;
        s.itstate = ((v >> 25) & 3) | (((v >> 10) & 0x3f) << 2);
        s.ipsr = v & 0x1ff;
    }

    fn usingPsp(self: *Cpu) bool {
        return self.state.ipsr == 0 and self.state.control & 2 != 0;
    }

    pub fn msp(self: *Cpu) u32 {
        return if (self.usingPsp()) self.state.other_sp else self.state.r[13];
    }

    pub fn psp(self: *Cpu) u32 {
        return if (self.usingPsp()) self.state.r[13] else self.state.other_sp;
    }

    pub fn setMsp(self: *Cpu, v: u32) void {
        if (self.usingPsp()) self.state.other_sp = v else self.state.r[13] = v;
    }

    pub fn setPsp(self: *Cpu, v: u32) void {
        if (self.usingPsp()) self.state.r[13] = v else self.state.other_sp = v;
    }

    // -- exceptions --------------------------------------------------------

    /// Take exception `n`: stack the frame, switch to handler mode on MSP,
    /// and jump to the vector. A fault while doing any of that is a lockup.
    pub fn exceptionEntry(self: *Cpu, n: u32) ?Stop {
        const ret = self.state.r[15];
        const r = self.exceptionEntryArch(n);
        self.mpuRegimeChanged();
        // An exception entered is a WFE wake-up event (ARMv7-M B1.5.18;
        // QEMU's v7m_exception_taken sets event_register, R_BPBR): a
        // `while (!flag) __wfe();` whose IRQ comes between the test and
        // the WFE goes on. Several cores only: on one, WFE is a NOP here
        // (PLAN.md M32 EX-7 on QEMU's).
        if (self.peers != null) self.event_reg = true;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = n, .from = ret, .to = self.state.r[15] });
        return r;
    }

    fn exceptionEntryArch(self: *Cpu, n0: u32) ?Stop {
        if (self.isV8()) return self.exceptionEntryV8(n0);
        const s = &self.state;
        const sp = s.r[13];
        // With CCR.STKALIGN the frame is 8-byte aligned, and stacked xPSR bit
        // 9 records whether a word of padding was inserted.
        const realign = self.nvic.ccr & (1 << 9) != 0 and sp & 4 != 0;
        // An active FP context (CONTROL.FPCA) gets the extended frame: room
        // for S0-S15 and FPSCR after the basic eight words.
        const fp_frame = self.nvic.has_fpu and s.control & 4 != 0;
        const frame_size: u32 = if (fp_frame) 0x68 else 0x20;
        const frame = (sp -% frame_size) & ~@as(u32, if (realign) 4 else 0);
        const ret = s.r[15];
        const psr = self.xpsr() | (@as(u32, @intFromBool(realign)) << 9);
        // A fault while stacking pends a derived exception and the rest of
        // the frame is not written (`stackWrite`, QEMU's v7m_push_stack,
        // the same on ARMv7-M as on ARMv8-M).
        self.derived = null;
        self.derived_lockup = false;
        const words = [8]u32{ s.r[0], s.r[1], s.r[2], s.r[3], s.r[12], s.r[14], ret, psr };
        for (words, 0..) |w, i| self.stackWrite(frame +% @as(u32, @intCast(i)) *% 4, w);
        if (fp_frame) {
            if (self.nvic.fpccr & nvic_mod.FPCCR_LSPEN != 0) {
                // Lazy: reserve the space, save only if the handler uses FP.
                self.updateFpccr(frame +% 0x20);
            } else {
                for (0..16) |i| self.stackWrite(frame +% 0x20 +% @as(u32, @intCast(i)) * 4, s.s[i]);
                self.stackWrite(frame +% 0x60, s.fpscr);
            }
        }
        if (self.derived_lockup) {
            self.nvic.hfsr |= 1 << 30; // FORCED
            return .{ .lockup = ret };
        }
        // The derived exception is taken instead of this one if it is more
        // urgent (this one stays pending).
        const n = self.moreUrgentDerived(n0);

        // EXC_RETURN: bit 4 clear for an extended (FP) frame.
        const ftype: u32 = if (fp_frame) 0 else 0x10;
        s.r[14] = (if (s.ipsr != 0) @as(u32, 0xffff_ffe1) else if (s.control & 2 != 0) @as(u32, 0xffff_ffed) else @as(u32, 0xffff_ffe9)) | ftype;
        // The handler starts with no FP context of its own.
        if (self.nvic.has_fpu) s.control &= ~@as(u32, 4);
        // Handler mode always runs on MSP. If thread mode was on PSP, the
        // frame went onto PSP and MSP comes out of the bank.
        if (s.ipsr == 0 and s.control & 2 != 0) {
            const main = s.other_sp;
            s.other_sp = frame;
            s.r[13] = main;
        } else {
            s.r[13] = frame;
        }
        s.control &= ~@as(u32, 2);
        s.ipsr = n;
        s.itstate = 0;
        self.monitor.clear(); // taking an exception clears the monitor
        self.nvic.active.set(n);
        self.nvic.pending.unset(n);

        const vector = self.vectorRead(self.nvic.vtor +% n *% 4) orelse {
            self.nvic.hfsr |= 1 << 1; // VECTTBL
            return .{ .lockup = ret };
        };
        // A vector with bit 0 clear would enter ARM state, which ARMv7-M does
        // not have: INVSTATE. There is no room to take another exception
        // mid-entry, so it forces a lockup with the bit recorded.
        if (vector & 1 == 0) {
            self.nvic.cfsr |= Fault.INVSTATE;
            self.nvic.hfsr |= 1 << 30; // FORCED
            return .{ .lockup = ret };
        }
        s.r[15] = vector & ~@as(u32, 1);
        return null;
    }

    /// ARMv8-M exception entry (DDI 0553 PushStack and ExceptionTaken, as
    /// QEMU's v7m_push_stack/v7m_exception_taken do them): the frame goes on
    /// the background state's stack, subject to its stack limit; Secure
    /// code interrupted by a Non-secure exception also stacks r4-r11 under
    /// an integrity signature, and the registers are cleared; the handler
    /// runs in the exception's Security state. `id` is the NVIC's id (a
    /// Non-secure banked exception is `NS_BASE + n`).
    fn exceptionEntryV8(self: *Cpu, id0: u32) ?Stop {
        const s = &self.state;
        const security = self.nvic.security;
        const was_secure = security and self.isSecure();
        self.derived = null;
        self.derived_lockup = false;
        const was_thread = s.ipsr == 0;
        const ret = s.r[15];

        // -- PushStack --
        const fp_frame = self.nvic.has_fpu and s.control & CONTROL_FPCA != 0;
        const frame_size: u32 = if (fp_frame) 0x68 else 0x20;
        var frame = s.r[13];
        var psr = self.xpsr();
        if (frame & 4 != 0) { // STKALIGN is RES1 on v8-M
            frame -%= 4;
            psr |= 1 << 9;
        }
        if (was_secure and s.control & CONTROL_SFPA != 0) psr |= 1 << 20;
        frame -%= frame_size;
        var lr: u32 = 0xffff_ff80 | 0x20; // prefix, DCRS
        if (was_secure) lr |= 0x40; // S: the frame is on a Secure stack
        if (!fp_frame) lr |= 0x10; // FType
        if (was_thread) lr |= 0x08; // Mode
        if (frame < s.splim) {
            // Stack limit: SP goes to the limit, nothing is stacked, and a
            // STKOF UsageFault (HardFault on Baseline) is pended.
            self.stackOverflowPend();
            s.r[13] = s.splim;
        } else {
            const words = [8]u32{ s.r[0], s.r[1], s.r[2], s.r[3], s.r[12], s.r[14], ret, psr };
            for (words, 0..) |w, i| {
                self.stackWrite(frame +% @as(u32, @intCast(i)) *% 4, w);
            }
            if (fp_frame) {
                if (self.nvic.fpccr & nvic_mod.FPCCR_LSPEN != 0) {
                    self.updateFpccr(frame +% 0x20);
                } else {
                    for (0..16) |i| {
                        self.stackWrite(frame +% 0x20 +% @as(u32, @intCast(i)) * 4, s.s[i]);
                    }
                    self.stackWrite(frame +% 0x60, s.fpscr);
                }
            }
            s.r[13] = frame;
        }

        // -- ExceptionTaken --
        // A fault while stacking is a derived exception: taken instead of
        // this one if it is more urgent (this one stays pending), else
        // after it.
        if (self.derived_lockup) {
            self.nvic.hfsr |= 1 << 30; // FORCED
            return .{ .lockup = ret };
        }
        const id = self.moreUrgentDerived(id0);
        const n = nvic_mod.excNumber(id);
        const target_s = self.nvic.targetsSecure(id);
        if (was_secure and !target_s) {
            // Secure registers into a Non-secure handler: r4-r11 go on the
            // Secure stack too, under the integrity signature.
            const f2 = s.r[13] -% 0x28;
            if (f2 < s.splim) {
                self.stackOverflowPend();
                s.r[13] = s.splim;
            } else {
                const sig: u32 = if (fp_frame) 0xfefa_125a else 0xfefa_125b;
                self.stackWrite(f2, sig);
                for (4..12) |r| self.stackWrite(f2 +% 8 +% @as(u32, @intCast(r - 4)) * 4, s.r[r]);
                s.r[13] = f2;
            }
        }
        if (target_s or !security) lr |= 0x01; // ES
        // SPSEL: the exception's own Security state's CONTROL.SPSEL.
        const target_control = if (!security or target_s == self.isSecure()) s.control else self.v8.other.control;
        if (target_control & 2 != 0) lr |= 0x04;
        // Nothing of the Secure state leaks into a Non-secure handler (and
        // ARMv8.1-M clears the caller-saved registers on every entry).
        if (security and (!target_s or self.cfg.model.profile == .v81m_main)) {
            for ([_]usize{ 0, 1, 2, 3, 12 }) |r| s.r[r] = 0;
            // r4-r11 only when they were stacked under the integrity
            // signature: Secure background, Non-secure handler.
            if (was_secure and !target_s) {
                for (4..12) |r| s.r[r] = 0;
            }
            s.nf = 0;
            s.zf = 0;
            s.cf = 0;
            s.vf = 0;
            s.qf = 0;
            s.ge = 0;
        }

        const vtor = if (target_s) self.nvic.vtor else self.nvic.vtor_ns;
        // The vector is fetched as the exception's Security state.
        self.as_secure = target_s;
        const vector_or_null = self.vectorRead(vtor +% n *% 4);
        self.as_secure = false;
        const vector = vector_or_null orelse {
            self.nvic.hfsr |= 1 << 1; // VECTTBL
            return .{ .lockup = ret };
        };
        self.nvic.active.set(id);
        self.nvic.pending.unset(id);
        self.switchSecurity(target_s);
        // Into handler mode, on the (now current) state's MSP, with its
        // CONTROL.SPSEL cleared.
        const main = self.msp();
        const process = self.psp();
        s.control &= ~@as(u32, 2 | CONTROL_FPCA | CONTROL_SFPA);
        s.ipsr = n;
        self.setMspPsp(main, process);
        s.itstate = 0;
        self.monitor.clear();
        s.r[14] = lr;
        self.syncSplim();
        if (vector & 1 == 0) {
            self.nvic.cfsr |= Fault.INVSTATE;
            self.nvic.hfsr |= 1 << 30; // FORCED
            return .{ .lockup = ret };
        }
        s.r[15] = vector & ~@as(u32, 1);
        return null;
    }

    /// One word of an exception frame. The first failure records its cause
    /// and pends the derived exception (QEMU's v7m_stack_write): the MPU's
    /// refusal is a MemManage (MSTKERR, banked by the frame's Security
    /// state), a Non-secure frame into Secure memory a SecureFault (AUVIOL,
    /// with SFAR), anything else a BusFault (STKERR); escalated as
    /// `pendSync` does. Later words of the frame are not written.
    fn stackWrite(self: *Cpu, addr: u32, value: u32) void {
        if (self.derived != null or self.derived_lockup) return;
        self.space.store(addr, 4, .little, value) catch |e| {
            const sec = self.isSecure();
            var n: u32 = nvic_mod.BUSFAULT;
            var exc_secure = false;
            if (e == error.Translation and self.mpu_refused) {
                if (self.nvic.security and !sec) self.nvic.cfsr_ns |= Fault.MSTKERR else self.nvic.cfsr |= Fault.MSTKERR;
                n = nvic_mod.MEMMANAGE;
                exc_secure = sec;
            } else if (e == error.Translation) {
                self.nvic.sfsr |= Fault.AUVIOL | Fault.SFARVALID;
                self.nvic.sfar = addr;
                n = nvic_mod.SECUREFAULT;
            } else {
                self.nvic.cfsr |= Fault.STKERR;
            }
            if (self.pendSync(n, exc_secure)) |d| self.derived = d else self.derived_lockup = true;
        };
    }

    /// Pend fault `n` (of Security state `secure`, if banked) raised by
    /// the core's own stacking or unstacking (QEMU's
    /// armv7m_nvic_set_pending): escalated to HardFault (FORCED) if it is
    /// disabled or no more urgent than the running priority. The id
    /// pended, or null -- a lockup -- if HardFault could not preempt
    /// either.
    fn pendSync(self: *Cpu, n: u32, secure: bool) ?u32 {
        const nv = &self.nvic;
        var id = nv.idFor(n, secure);
        const running = nv.executionPriorityM(self.masks());
        if (!nv.faultEnabled(id) or nv.groupOfId(id) >= running) {
            id = nvic_mod.HARDFAULT;
            if (running <= nv.priority(id)) return null;
            nv.hfsr |= 1 << 30; // FORCED
        }
        nv.pend(id);
        return id;
    }

    /// The exception an entry takes: `id`, or the derived exception its
    /// stacking pended if that is more urgent (`id` then stays pending, as
    /// QEMU's v7m_exception_taken takes the most urgent one pending).
    fn moreUrgentDerived(self: *Cpu, id: u32) u32 {
        const d = self.derived orelse return id;
        if (self.nvic.groupOfId(d) >= self.nvic.groupOfId(id)) return id;
        if (!self.nvic.pending.isSet(id)) self.nvic.pend(id);
        self.nvic.pending.unset(d);
        return d;
    }

    /// A fault while stacking is a derived BusFault (STKERR); with no room
    /// to take it during entry, it forces a lockup.
    fn stackingLockup(self: *Cpu, ret: u32) Stop {
        self.nvic.cfsr |= Fault.STKERR;
        self.nvic.hfsr |= 1 << 30; // FORCED
        return .{ .lockup = ret };
    }

    /// Pend the STKOF UsageFault of the current Security state (HardFault
    /// on Baseline, which has no UsageFault), for exception entry.
    fn stackOverflowPend(self: *Cpu) void {
        if (self.baseline()) {
            self.nvic.pend(nvic_mod.HARDFAULT);
            return;
        }
        if (self.isSecure()) self.nvic.cfsr |= Fault.STKOF else self.nvic.cfsr_ns |= Fault.STKOF;
        self.nvic.pend(self.nvic.idFor(nvic_mod.USAGEFAULT, self.isSecure()));
    }

    /// ARMv8-M exception return (DDI 0553 ExceptionReturn, after QEMU's
    /// do_v7m_exception_exit, without tail-chaining: a pending exception is
    /// taken by the next block boundary instead, from the unstacked state).
    /// A malformed EXC_RETURN faults from the handler, before anything
    /// changes.
    fn exceptionReturnV8(self: *Cpu, excret0: u32, at: u32) ?Stop {
        const s = &self.state;
        const security = self.nvic.security;
        var excret = excret0;
        const n = s.ipsr;

        // -- validation --
        var sfault = false;
        if (security and !self.isSecure() and (excret & 0x01 != 0 or excret & 0x20 == 0)) {
            sfault = true;
            excret &= ~@as(u32, 1);
        }
        const exc_secure = !security or excret & 0x01 != 0;
        const id = if (security and !exc_secure and nvic_mod.isBanked(n)) nvic_mod.NS_BASE + n else n;
        var ufault = !self.nvic.active.isSet(id) or excret & 0x02 != 0;
        if (!security and (excret & 0x40 != 0 or excret & 0x20 == 0)) ufault = true;
        if (sfault) return self.faultAt(at, .{ .exception = nvic_mod.SECUREFAULT, .sfsr = Fault.INVER, .pc = at, .name = "securefault (invalid EXC_RETURN for the Security state)" });
        if (ufault) return self.faultAt(at, .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.INVPC, .pc = at, .addr = excret0, .name = "usagefault (invalid EXC_RETURN)" });

        var ftype = excret & 0x10 != 0;
        if (!self.nvic.has_fpu) ftype = true;
        const return_to_handler = excret & 0x08 == 0;
        const return_to_psp = excret & 0x04 != 0;
        const return_to_secure = security and excret & 0x40 != 0;

        // FAULTMASK of the exception's state clears on return from anything
        // but NMI, if the raw priority is not negative.
        if (n != nvic_mod.NMI and (!security or self.nvic.executionPriorityM(.{}) >= 0)) {
            if (exc_secure == self.isSecure()) s.faultmask = 0 else self.v8.other.faultmask = 0;
        }
        self.nvic.active.unset(id);
        self.monitor.clear();
        if (n >= nvic_mod.IRQ0 and self.nvic.level.isSet(n)) self.nvic.pending.set(n);
        // CONTROL.SPSEL of the exception's state comes from EXC_RETURN (in
        // handler mode, so no stack moves yet).
        if (exc_secure == self.isSecure()) {
            s.control = (s.control & ~@as(u32, 2)) | (if (return_to_psp) @as(u32, 2) else 0);
        } else {
            self.v8.other.control = (self.v8.other.control & ~@as(u32, 2)) | (if (return_to_psp) @as(u32, 2) else 0);
        }

        // Tail-chaining (QEMU's do_v7m_exception_exit): an exception
        // pending that may preempt what is being returned to is taken on
        // the frame already stacked, without unstacking it. Within one
        // Security state only; across them the frame is unstacked and the
        // exception taken at the next boundary, as before.
        if (self.nvic.preemptingM(self.masks())) |next| {
            if (!security or (return_to_secure == self.isSecure() and self.nvic.targetsSecure(next) == self.isSecure()))
                return self.tailChain(next, excret, null);
        }

        self.switchSecurity(return_to_secure);
        // Still in handler mode: r13 is MSP, other_sp PSP.
        var main = s.r[13];
        var process = s.other_sp;
        const frame_psp = !return_to_handler and s.control & 2 != 0;
        var frame = if (frame_psp) process else main;
        // The frame is read at the privilege being returned to.
        self.mpu_priv = return_to_handler or s.control & 1 == 0;
        defer self.mpu_priv = null;

        // A word the frame cannot be read from pends its fault, taken on
        // the frame still stacked (`unstackFailed`); before, ARMv8-M locked
        // up (PLAN.md M33 FT-2's proofreading).
        self.derived_lockup = false;
        if (return_to_secure and (excret & 0x01 == 0 or excret & 0x20 == 0)) {
            // The callee registers a Non-secure handler did not see.
            const want: u32 = if (ftype) 0xfefa_125b else 0xfefa_125a;
            const sig = self.unstackRead(frame) orelse return self.unstackFailed(excret, at, null);
            if (sig != want) return self.faultAt(at, .{ .exception = nvic_mod.SECUREFAULT, .sfsr = Fault.INVIS, .pc = at, .name = "securefault (bad integrity signature on return)" });
            for (0..8) |i| s.r[4 + i] = self.unstackRead(frame +% 8 +% @as(u32, @intCast(i)) * 4) orelse return self.unstackFailed(excret, at, null);
            frame +%= 0x28;
        }
        const w = self.unstackBasic(frame) orelse return self.unstackFailed(excret, at, null);
        if ((w[7] & 0x1ff != 0) != return_to_handler) {
            return self.faultAt(at, .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.INVPC, .pc = at, .addr = excret0, .name = "usagefault (EXC_RETURN mode does not match the stacked IPSR)" });
        }
        if (!ftype) {
            if (self.nvic.fpccr & nvic_mod.FPCCR_LSPACT != 0) {
                self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
            } else if (self.unstackFp(frame, at)) |st| return st;
        }
        var new_sp = frame +% (if (ftype) @as(u32, 0x20) else 0x68);
        if (w[7] & (1 << 9) != 0) new_sp |= 4;
        if (frame_psp) process = new_sp else main = new_sp;

        s.r[0] = w[0];
        s.r[1] = w[1];
        s.r[2] = w[2];
        s.r[3] = w[3];
        s.r[12] = w[4];
        s.r[14] = w[5];
        s.r[15] = w[6] & ~@as(u32, 1);
        self.setXpsr(w[7]);
        if (self.nvic.has_fpu) {
            if (ftype) s.control &= ~CONTROL_FPCA else s.control |= CONTROL_FPCA;
        }
        if (self.isSecure()) {
            if (w[7] & (1 << 20) != 0) s.control |= CONTROL_SFPA else s.control &= ~CONTROL_SFPA;
        }
        self.setMspPsp(main, process);
        self.syncSplim();
        return null;
    }

    /// Take exception `id` on the frame an exception return left stacked
    /// (QEMU's v7m_exception_taken with dotailchain): nothing is unstacked
    /// or stacked again, the handler's caller-saved registers stay as they
    /// are (ARMv8.1-M clears them, as on any entry), and the new handler
    /// returns with the same EXC_RETURN. Still in handler mode, on MSP.
    /// `returning` (the exception number returned from and the EXC_RETURN
    /// branch's address) is the return's trace event, emitted before the
    /// entry's, so a trace reads return, then entry.
    fn tailChain(self: *Cpu, id: u32, excret: u32, returning: ?[2]u32) ?Stop {
        const s = &self.state;
        const ret = s.r[15];
        const n = nvic_mod.excNumber(id);
        var lr = excret | 0xff00_0000;
        if (!self.nvic.has_fpu) lr |= 0x10;
        if (self.isV8()) {
            const target_s = self.nvic.targetsSecure(id);
            lr &= ~@as(u32, 0x05);
            if (target_s or !self.nvic.security) lr |= 0x01; // ES
            if (s.control & 2 != 0) lr |= 0x04; // SPSEL, as just set
            if (self.nvic.security and (!target_s or self.cfg.model.profile == .v81m_main)) {
                for ([_]usize{ 0, 1, 2, 3, 12 }) |r| s.r[r] = 0;
                s.nf = 0;
                s.zf = 0;
                s.cf = 0;
                s.vf = 0;
                s.qf = 0;
                s.ge = 0;
            }
        }
        const vtor = if (self.isV8() and !self.isSecure()) self.nvic.vtor_ns else self.nvic.vtor;
        const vector = self.vectorRead(vtor +% n *% 4) orelse {
            self.nvic.hfsr |= 1 << 1; // VECTTBL
            return .{ .lockup = ret };
        };
        self.nvic.active.set(id);
        self.nvic.pending.unset(id);
        s.control &= ~@as(u32, 2 | CONTROL_FPCA | CONTROL_SFPA);
        s.ipsr = n;
        s.itstate = 0;
        self.monitor.clear();
        s.r[14] = lr;
        self.syncSplim();
        if (self.trace_events) |t| {
            if (returning) |r| t.emit(.{ .kind = .exception_return, .number = r[0], .from = r[1], .to = vector & ~@as(u32, 1) });
            t.emit(.{ .kind = .exception_entry, .number = n, .from = ret, .to = vector & ~@as(u32, 1) });
        }
        if (vector & 1 == 0) {
            self.nvic.cfsr |= Fault.INVSTATE;
            self.nvic.hfsr |= 1 << 30; // FORCED
            return .{ .lockup = ret };
        }
        s.r[15] = vector & ~@as(u32, 1);
        return null;
    }

    /// A fault raised by a helper at instruction `at`: deliver it (the
    /// stacked return address is `at`), or stop.
    fn faultAt(self: *Cpu, at: u32, f: Fault) ?Stop {
        self.state.r[15] = at;
        if (self.deliverFault(f)) |st| return st;
        self.redirect = true;
        return null;
    }

    /// One word of an exception frame being unstacked (QEMU's
    /// v7m_stack_read), at the privilege and Security state returned to.
    /// A refusal records its cause and pends the fault (`pendSync`): the
    /// MPU's, MemManage MUNSTKERR (banked by that state); the SAU's,
    /// SecureFault AUVIOL with SFAR; a bus error, BusFault UNSTKERR. Null
    /// then, with `derived_lockup` set if the fault could not be pended.
    fn unstackRead(self: *Cpu, addr: u32) ?u32 {
        const v = self.space.load(addr, 4, .little) catch |e| {
            const sec = self.isSecure();
            var n: u32 = nvic_mod.BUSFAULT;
            var exc_secure = false;
            if (e == error.Translation and self.mpu_refused) {
                if (self.nvic.security and !sec) self.nvic.cfsr_ns |= Fault.MUNSTKERR else self.nvic.cfsr |= Fault.MUNSTKERR;
                n = nvic_mod.MEMMANAGE;
                exc_secure = sec;
            } else if (e == error.Translation) {
                self.nvic.sfsr |= Fault.AUVIOL | Fault.SFARVALID;
                self.nvic.sfar = addr;
                n = nvic_mod.SECUREFAULT;
            } else {
                self.nvic.cfsr |= Fault.UNSTKERR;
            }
            self.derived_lockup = self.pendSync(n, exc_secure) == null;
            return null;
        };
        return @truncate(v);
    }

    /// The basic frame (r0-r3, r12, LR, ReturnAddress, xPSR) at `frame`,
    /// unstacked. A failure leaves r0-r3 and r12 as far as they were read
    /// (QEMU pops straight into the registers) and returns null.
    fn unstackBasic(self: *Cpu, frame: u32) ?[8]u32 {
        var w: [8]u32 = undefined;
        for (&w, 0..) |*v, i| {
            v.* = self.unstackRead(frame +% @as(u32, @intCast(i)) *% 4) orelse {
                for (0..@min(i, 5)) |j| self.state.r[if (j == 4) 12 else j] = w[j];
                return null;
            };
        }
        return w;
    }

    /// S0-S15 and FPSCR from an extended frame at `frame`. A failure pends
    /// its fault and zeroes them, and the return goes on: the fault is
    /// taken after it, not tail-chained (QEMU's do_v7m_exception_exit).
    fn unstackFp(self: *Cpu, frame: u32, at: u32) ?Stop {
        const s = &self.state;
        var fw: [17]u32 = undefined;
        for (&fw, 0..) |*v, i| {
            v.* = self.unstackRead(frame +% 0x20 +% @as(u32, @intCast(i)) * 4) orelse {
                if (self.derived_lockup) {
                    self.derived_lockup = false;
                    return .{ .lockup = at };
                }
                @memset(s.s[0..16], 0);
                s.fpscr = 0;
                return null;
            };
        }
        @memcpy(s.s[0..16], fw[0..16]);
        s.fpscr = fw[16];
        return null;
    }

    /// The frame could not be unstacked: the fault it pended (or anything
    /// more urgent) is taken on the frame still stacked, as a tail-chain
    /// (QEMU's do_v7m_exception_exit, "derived exception on unstacking").
    fn unstackFailed(self: *Cpu, excret: u32, at: u32, returning: ?[2]u32) ?Stop {
        if (self.derived_lockup) {
            self.derived_lockup = false;
            return .{ .lockup = at };
        }
        const id = self.nvic.bestPending() orelse return .{ .lockup = at };
        return self.tailChain(id, excret, returning);
    }

    /// Return from the current exception. `exc_return` is already validated by
    /// the caller.
    fn exceptionReturn(self: *Cpu, exc_return: u32, at: u32) ?Stop {
        const s = &self.state;
        const n = s.ipsr;
        const kind = exc_return & 0xf;
        // FAULTMASK clears on return from anything but NMI (QEMU's
        // do_v7m_exception_exit; ARMv7-M B1.5.8).
        if (n != nvic_mod.NMI) s.faultmask = 0;
        self.nvic.active.unset(n);
        self.monitor.clear(); // returning from an exception clears it
        // A level-sensitive line still asserted pends again.
        if (n >= nvic_mod.IRQ0 and self.nvic.level.isSet(n)) self.nvic.pending.set(n);
        // Tail-chaining: a pending exception that may preempt what is being
        // returned to is taken on the frame already stacked.
        const returning = [2]u32{ n, at };
        if (self.nvic.preemptingM(self.masks())) |next| return self.tailChain(next, exc_return, returning);

        // In handler mode r13 is MSP and other_sp is PSP.
        const frame = if (kind == 0xd) s.other_sp else s.r[13];
        // The frame is read at the privilege being returned to. A word it
        // cannot be read from pends its fault, taken on the frame still
        // stacked, as on ARMv8-M (QEMU's v7m_stack_read; before, a lockup).
        self.mpu_priv = kind == 0x1 or s.control & 1 == 0;
        defer self.mpu_priv = null;
        self.derived_lockup = false;
        const w = self.unstackBasic(frame) orelse return self.unstackFailed(exc_return, at, returning);
        const fp_frame = self.nvic.has_fpu and exc_return & 0x10 == 0;
        if (fp_frame) {
            if (self.nvic.fpccr & nvic_mod.FPCCR_LSPACT != 0) {
                // Never saved: the registers still hold the returning context.
                self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
            } else if (self.unstackFp(frame, at)) |st| return st;
        }
        const frame_size: u32 = if (fp_frame) 0x68 else 0x20;
        const new_sp = frame +% frame_size +% (if (w[7] & (1 << 9) != 0) @as(u32, 4) else 0);
        if (self.nvic.has_fpu) {
            if (fp_frame) s.control |= 4 else s.control &= ~@as(u32, 4);
        }

        s.r[0] = w[0];
        s.r[1] = w[1];
        s.r[2] = w[2];
        s.r[3] = w[3];
        s.r[12] = w[4];
        s.r[14] = w[5];
        s.r[15] = w[6] & ~@as(u32, 1);
        self.setXpsr(w[7]);

        switch (kind) {
            0xd => {
                const main = s.r[13];
                s.r[13] = new_sp;
                s.other_sp = main;
                s.control |= 2;
            },
            0x9 => {
                s.r[13] = new_sp;
                s.control &= ~@as(u32, 2);
            },
            else => s.r[13] = new_sp,
        }
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_return, .number = n, .from = at, .to = s.r[15] });
        return null;
    }

    // -- helpers -----------------------------------------------------------

    fn hBxWritePc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const target: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        return self.bxWritePc(target, at);
    }

    fn bxWritePc(self: *Cpu, target: u32, at: u32) interp.HelperError!u64 {
        if (self.isV8()) {
            if (self.state.ipsr != 0 and target >= EXC_RETURN_MIN) {
                const r = self.exceptionReturnV8(target, at);
                self.mpuRegimeChanged();
                // A return is a WFE wake-up event (below).
                if (self.peers != null) self.event_reg = true;
                if (r) |s| return self.stopWith(s);
                return self.redirectedOrNot();
            }
            if (self.nvic.security and target >= FNC_RETURN_MIN and target < EXC_RETURN_MIN) {
                if (self.functionReturn(at)) |s| return self.stopWith(s);
                return self.redirectedOrNot();
            }
        } else if (self.state.ipsr != 0 and target >> 28 == 0xf) {
            const kind = target & 0xf;
            // A malformed EXC_RETURN is a UsageFault (INVPC), not a silent
            // stop: the low nibble must be 0x1, 0x9 or 0xd and the top bits
            // all ones.
            // Bit 4 (FType) may be clear only with an FPU.
            const top_ok = if (self.nvic.has_fpu) target | 0x1f == 0xffff_ffff else target | 0xf == 0xffff_ffff;
            if (!top_ok or (kind != 0x1 and kind != 0x9 and kind != 0xd)) {
                self.state.r[15] = at;
                if (self.deliverFault(.{
                    .exception = nvic_mod.USAGEFAULT,
                    .cfsr = Fault.INVPC,
                    .pc = at,
                    .addr = target,
                    .name = "usagefault (invalid EXC_RETURN)",
                })) |s| return self.stopWith(s);
                self.redirect = true;
                return interp.HelperError.Stop;
            }
            // The return's trace event is `exceptionReturn`'s: before a
            // tail-chained entry's.
            const r = self.exceptionReturn(target, at);
            self.mpuRegimeChanged();
            // ... and so is a return (QEMU's do_v7m_exception_exit).
            if (self.peers != null) self.event_reg = true;
            if (r) |s| return self.stopWith(s);
            return 0;
        }
        // Interworking to an even address would leave Thumb state, which
        // ARMv7-M does not have: INVSTATE. Architecturally the branch
        // completes and the fault is taken on the next fetch, so the stacked
        // return address is the (bad) target.
        if (target & 1 == 0) {
            self.state.r[15] = target;
            if (self.deliverFault(.{
                .exception = nvic_mod.USAGEFAULT,
                .cfsr = Fault.INVSTATE,
                .pc = at,
                .addr = target,
                .name = "usagefault (invalid state)",
            })) |s| return self.stopWith(s);
            self.redirect = true;
            return interp.HelperError.Stop;
        }
        self.state.r[15] = target & ~@as(u32, 1);
        return 0;
    }

    /// After a helper that may have delivered a fault instead of doing its
    /// job: end the block if it did.
    fn redirectedOrNot(self: *Cpu) interp.HelperError!u64 {
        if (self.redirect) return interp.HelperError.Stop;
        return 0;
    }

    /// The Security Extension's function return: a branch to FNC_RETURN
    /// pops the return address and IPSR that BLXNS left on the Secure stack
    /// and goes back to Secure state.
    fn functionReturn(self: *Cpu, at: u32) ?Stop {
        const s = &self.state;
        const secure_now = self.isSecure();
        const spsel = (if (secure_now) s.control else self.v8.other.control) & 2 != 0;
        const want_psp = s.ipsr == 0 and spsel;
        const frame = if (secure_now)
            (if (want_psp) self.psp() else self.msp())
        else if (want_psp) self.v8.other.psp else self.v8.other.msp;
        self.as_secure = true;
        defer self.as_secure = false;
        const new_pc = self.read32(frame) orelse return self.faultAt(at, .{ .exception = nvic_mod.BUSFAULT, .cfsr = Fault.PRECISERR, .pc = at, .addr = frame, .name = "busfault (function return frame)" });
        const new_psr = self.read32(frame +% 4) orelse return self.faultAt(at, .{ .exception = nvic_mod.BUSFAULT, .cfsr = Fault.PRECISERR, .pc = at, .addr = frame +% 4, .name = "busfault (function return frame)" });
        const exc = new_psr & 0x1ff;
        if (!((s.ipsr == 0 and exc == 0) or (s.ipsr == 1 and exc != 0))) {
            return self.faultAt(at, .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.INVPC, .pc = at, .name = "usagefault (function return: IPSR mismatch)" });
        }
        // Pop the two words off the Secure stack they came from.
        if (secure_now) {
            if (want_psp) self.setPsp(frame +% 8) else self.setMsp(frame +% 8);
        } else if (want_psp) self.v8.other.psp = frame +% 8 else self.v8.other.msp = frame +% 8;
        self.switchSecurity(true);
        s.ipsr = exc; // both handler or both thread: no stack moves
        if (new_psr & (1 << 20) != 0) s.control |= CONTROL_SFPA else s.control &= ~CONTROL_SFPA;
        s.itstate = 0;
        s.r[15] = new_pc & ~@as(u32, 1);
        self.syncSplim();
        return null;
    }

    fn hUndefined(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const fpc: u32 = @truncate(args[0]);
        self.state.r[15] = fpc; // stacked return = the faulting instruction
        if (self.deliverFault(.{
            .exception = nvic_mod.USAGEFAULT,
            .cfsr = Fault.UNDEFINSTR,
            .pc = fpc,
            .insn = @truncate(args[1]),
            .name = "usagefault (undefined instruction)",
        })) |s| return self.stopWith(s);
        self.redirect = true;
        return interp.HelperError.Stop;
    }

    fn hSvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const s = &self.state;
        // SVC is synchronous: take the exception now, not at the next block
        // boundary, so the instruction retires with the frame stacked and PC
        // at the handler -- the state QEMU's trace shows for it. r[15] is
        // already the return address (the next instruction).
        _ = s;
        const m = self.masks();
        var target: u32 = self.nvic.idFor(nvic_mod.SVCALL, self.isSecure());
        if (!self.nvic.canPreemptM(target, m)) {
            // An SVC that cannot be taken escalates to HardFault.
            if (!self.nvic.canPreemptM(nvic_mod.HARDFAULT, m)) {
                return self.stopWith(.{ .lockup = @truncate(args[0]) });
            }
            self.nvic.hfsr |= 1 << 30; // FORCED
            target = nvic_mod.HARDFAULT;
        }
        if (self.exceptionEntry(target)) |stop| return self.stopWith(stop);
        return 0;
    }

    fn hWfi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.sleeping = .wfi;
        self.sleep_pc = @truncate(args[0]);
        return 0;
    }

    fn hIdle(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.sleeping = .idle;
        self.sleep_pc = @truncate(args[0]);
        return 0;
    }

    fn hBkpt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const imm: u32 = @truncate(args[1]);
        if (imm == 0xab and self.cfg.semihosting) {
            if (self.semihost(at)) |s| return self.stopWith(s);
            return 0;
        }
        return self.stopWith(.{ .bkpt = .{ .pc = at, .imm = imm } });
    }

    fn hMrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const s = &self.state;
        // ARMv6-M has no BASEPRI, FAULTMASK or Q flag: RAZ, as QEMU does.
        if (self.v6m()) switch (args[0]) {
            17, 18, 19 => return 0,
            0...3 => return (self.apsr() & 0xf000_0000) | (if (args[0] & 1 != 0) s.ipsr & 0x3f else 0),
            5, 7 => return s.ipsr & 0x3f,
            else => {},
        };
        const sec = self.isSecure();
        const priv = self.privileged();
        const o = self.v8.other;
        return switch (args[0]) {
            0, 2 => self.apsr(),
            1, 3 => self.apsr() | (s.ipsr & 0x1ff),
            5, 7 => s.ipsr & 0x1ff,
            6 => 0, // EPSR reads as zero through MRS
            // Everything else reads as zero from unprivileged code on v8-M.
            8 => if (priv or !self.isV8()) self.msp() else 0,
            9 => if (priv or !self.isV8()) self.psp() else 0,
            10 => if (priv and self.hasLimits(sec)) self.v8.msplim[self.secIdx()] else 0,
            11 => if (priv and self.hasLimits(sec)) self.v8.psplim[self.secIdx()] else 0,
            16 => s.primask & 1,
            17, 18 => s.basepri & 0xff,
            19 => s.faultmask & 1,
            20 => blk: {
                var mask: u32 = 3;
                if (self.nvic.has_fpu) mask |= CONTROL_FPCA;
                if (self.nvic.has_fpu and sec and self.nvic.security) mask |= CONTROL_SFPA;
                break :blk s.control & mask;
            },
            // The Non-secure registers, from Secure state (else zero).
            0x88 => if (sec and priv) o.msp else 0,
            0x89 => if (sec and priv) o.psp else 0,
            0x8a => if (sec and priv and self.hasLimits(false)) self.v8.msplim[0] else 0,
            0x8b => if (sec and priv and self.hasLimits(false)) self.v8.psplim[0] else 0,
            0x90 => if (sec and priv) o.primask & 1 else 0,
            0x91 => if (sec and priv) o.basepri & 0xff else 0,
            0x93 => if (sec and priv) o.faultmask & 1 else 0,
            0x94 => if (sec and priv) (o.control & 3) | (s.control & (if (self.nvic.has_fpu) CONTROL_FPCA else 0)) else 0,
            0x98 => if (sec and priv) (if (s.ipsr == 0 and o.control & 2 != 0) o.psp else o.msp) else 0,
            else => 0,
        };
    }

    fn hMsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        // CONTROL.nPRIV or FAULTMASK may change what the MPU allows.
        defer self.mpuRegimeChanged();
        const s = &self.state;
        const mask: u32 = @truncate(args[1]);
        const v: u32 = @truncate(args[2]);
        if (self.v6m()) switch (args[0]) {
            17, 18, 19 => return 0, // WI: not implemented on ARMv6-M
            0...3 => {
                // APSR is NZCV only (no Q) and MSR has no mask field.
                s.nf = (v >> 31) & 1;
                s.zf = (v >> 30) & 1;
                s.cf = (v >> 29) & 1;
                s.vf = (v >> 28) & 1;
                return 0;
            },
            else => {},
        };
        // Only the APSR is writable from unprivileged code.
        if (args[0] > 3 and !self.privileged()) return 0;
        const sec = self.isSecure();
        switch (args[0]) {
            0...3 => {
                if (mask & 2 != 0) {
                    s.nf = (v >> 31) & 1;
                    s.zf = (v >> 30) & 1;
                    s.cf = (v >> 29) & 1;
                    s.vf = (v >> 28) & 1;
                    s.qf = (v >> 27) & 1;
                }
                // APSR_g: only with the DSP extension.
                if (mask & 1 != 0 and self.cfg.model.profile.hasDsp()) s.ge = (v >> 16) & 0xf;
            },
            // The stack limits (no limit check on the write itself).
            10 => if (self.hasLimits(sec)) {
                self.v8.msplim[self.secIdx()] = v & ~@as(u32, 7);
                self.syncSplim();
            },
            11 => if (self.hasLimits(sec)) {
                self.v8.psplim[self.secIdx()] = v & ~@as(u32, 7);
                self.syncSplim();
            },
            // The Non-secure registers, from Secure state only.
            0x88...0x98 => if (sec and self.nvic.security) {
                const o = &self.v8.other;
                switch (args[0]) {
                    0x88 => o.msp = v & ~@as(u32, 3),
                    0x89 => o.psp = v & ~@as(u32, 3),
                    0x8a => if (self.hasLimits(false)) {
                        self.v8.msplim[0] = v & ~@as(u32, 7);
                    },
                    0x8b => if (self.hasLimits(false)) {
                        self.v8.psplim[0] = v & ~@as(u32, 7);
                    },
                    0x90 => o.primask = v & 1,
                    0x91 => o.basepri = v & self.nvic.prio_mask,
                    0x93 => o.faultmask = v & 1,
                    0x94 => {
                        o.control = (o.control & ~@as(u32, 2)) | (v & 2);
                        if (self.cfg.model.npriv) o.control = (o.control & ~@as(u32, 1)) | (v & 1);
                        if (self.nvic.has_fpu) s.control = (s.control & ~CONTROL_FPCA) | (v & CONTROL_FPCA);
                    },
                    0x98 => if (s.ipsr == 0 and o.control & 2 != 0) {
                        o.psp = v & ~@as(u32, 3);
                    } else {
                        o.msp = v & ~@as(u32, 3);
                    },
                    else => {},
                }
            },
            8 => self.setMsp(v & ~@as(u32, 3)),
            9 => self.setPsp(v & ~@as(u32, 3)),
            16 => s.primask = v & 1,
            17 => s.basepri = v & self.nvic.prio_mask,
            18 => {
                const nv = v & self.nvic.prio_mask;
                if (nv != 0 and (s.basepri == 0 or nv < s.basepri)) s.basepri = nv;
            },
            19 => s.faultmask = v & 1,
            20 => {
                const new_spsel = v & 2;
                // SPSEL changes which stack r13 is in thread mode. ARMv7-M
                // ignores the write in handler mode; ARMv8-M takes it (it
                // matters once back in thread mode).
                if (s.ipsr == 0 and new_spsel != s.control & 2) {
                    const cur = s.r[13];
                    s.r[13] = s.other_sp;
                    s.other_sp = cur;
                    s.control = (s.control & ~@as(u32, 2)) | new_spsel;
                } else if (s.ipsr != 0 and self.isV8()) {
                    s.control = (s.control & ~@as(u32, 2)) | new_spsel;
                }
                if (self.cfg.model.npriv) s.control = (s.control & ~@as(u32, 1)) | (v & 1);
                if (self.nvic.has_fpu) s.control = (s.control & ~CONTROL_FPCA) | (v & CONTROL_FPCA);
                if (self.nvic.has_fpu and sec and self.nvic.security) s.control = (s.control & ~CONTROL_SFPA) | (v & CONTROL_SFPA);
                self.syncSplim();
            },
            else => {},
        }
        return 0;
    }

    fn hCps(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        defer self.mpuRegimeChanged();
        const bits = args[0];
        const on: u32 = @intFromBool(args[1] != 0);
        if (bits & 2 != 0) self.state.primask = on;
        if (bits & 1 != 0 and !self.baseline()) self.state.faultmask = on;
        return 0;
    }

    fn hDiv0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        // CCR.DIV_0_TRP is bit 4.
        if (self.nvic.ccr & (1 << 4) == 0) return 0;
        const fpc: u32 = @truncate(args[0]);
        self.state.r[15] = fpc;
        if (self.deliverFault(.{
            .exception = nvic_mod.USAGEFAULT,
            .cfsr = Fault.DIVBYZERO,
            .pc = fpc,
            .name = "usagefault (divide by zero)",
        })) |s| return self.stopWith(s);
        self.redirect = true;
        return interp.HelperError.Stop;
    }

    // -- ARMv8-M ---------------------------------------------------------------

    /// TT, TTT, TTA, TTAT (QEMU's v7m_tt): the security attribution of an
    /// address, and its MPU region and permissions for the current or the
    /// other Security state, at the current privilege or (TTT)
    /// unprivileged. The MPU is reported to privileged code, or for the
    /// other state (A); an MPU that is off gives the default map and no
    /// region.
    fn hTt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const addr: u32 = @truncate(args[0]);
        const force_unpriv = args[1] & 1 != 0;
        const alt = args[1] & 2 != 0;
        const cur_secure = self.isSecure();
        const target_sec = if (alt) !cur_secure else cur_secure;
        const target_control = if (!self.nvic.security or target_sec == cur_secure) self.state.control else self.v8.other.control;
        const target_priv = !force_unpriv and (self.state.ipsr != 0 or target_control & 1 == 0);
        var r: u32 = 0;
        var rw: u32 = 0;
        var mregion: u32 = 0;
        var mrvalid: u32 = 0;
        if (self.privileged() or alt) {
            const g = mpu_mod.Regime{ .secure = target_sec, .priv = target_priv, .negpri = self.negPri(target_sec) };
            const res: mpu_mod.Result = if (self.nvic.mpu.active(g)) self.nvic.mpu.lookup(addr, g) else .{ .prot = mpu_mod.defaultMap(addr) };
            r = @intFromBool(res.prot & mpu_mod.R != 0);
            rw = @intFromBool(res.prot & mpu_mod.W != 0);
            if (res.region) |n| {
                mregion = n;
                mrvalid = 1;
            }
        }
        var a = nvic_mod.Attribution{ .ns = true };
        var nsr: u32 = 0;
        var nsrw: u32 = 0;
        if (self.nvic.security and cur_secure) {
            a = self.nvic.attribution(addr, self.cfg.idau, false, target_sec);
            if (a.ns) {
                nsr = r;
                nsrw = rw;
            }
        }
        return (@as(u32, a.iregion) << 24) | (@as(u32, @intFromBool(a.irvalid)) << 23) |
            (@as(u32, @intFromBool(!a.ns)) << 22) | (nsrw << 21) | (nsr << 20) | (rw << 19) | (r << 18) |
            (@as(u32, @intFromBool(a.srvalid)) << 17) | (mrvalid << 16) | (@as(u32, a.sregion) << 8) | mregion;
    }

    /// SG from Non-secure state at a Non-secure-callable entry: into Secure
    /// state, with LR[0] cleared so the Secure function's BXNS LR returns
    /// to Non-secure state.
    fn hSg(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        self.state.r[14] &= ~@as(u32, 1);
        self.state.control &= ~CONTROL_SFPA;
        self.switchSecurity(true);
        return 0;
    }

    /// BXNS: a magic value returns as BX would; otherwise bit 0 of the
    /// target picks the Security state to branch into.
    fn hBxns(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const target: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        if (target >= FNC_RETURN_MIN) return self.bxWritePc(target, at);
        if (target & 1 == 0) {
            self.state.control &= ~CONTROL_SFPA;
            self.switchSecurity(false);
        }
        self.state.r[15] = target & ~@as(u32, 1);
        return 0;
    }

    /// BLXNS: a call into Non-secure state (target bit 0 clear) leaves the
    /// return address and the IPSR on the Secure stack and FNC_RETURN in
    /// LR; with bit 0 set it is an ordinary Secure call.
    fn hBlxns(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const s = &self.state;
        const target: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        const next: u32 = @truncate(args[2]);
        if (target & 1 != 0) {
            s.r[14] = next | 1;
            s.r[15] = target & ~@as(u32, 1);
            return 0;
        }
        const sp = s.r[13] -% 8;
        if (sp < s.splim) return self.stackLimitFault(at);
        var psr = s.ipsr & 0x1ff;
        if (s.control & CONTROL_SFPA != 0) psr |= 1 << 20;
        if (!self.write32(sp, next | 1) or !self.write32(sp +% 4, psr)) {
            if (self.faultAt(at, .{ .exception = nvic_mod.BUSFAULT, .cfsr = Fault.PRECISERR, .pc = at, .addr = sp, .name = "busfault (BLXNS frame)" })) |st| return self.stopWith(st);
            return interp.HelperError.Stop;
        }
        s.r[13] = sp;
        s.r[14] = 0xfeff_ffff;
        // Hide the Secure exception number from Non-secure code.
        if (s.ipsr != 0) s.ipsr = 1;
        s.control &= ~CONTROL_SFPA;
        self.switchSecurity(false);
        s.r[15] = target;
        return 0;
    }

    /// An SP write below the stack limit (lifted code checked it).
    fn hStackLimit(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.stackLimitFault(@truncate(args[0]));
    }

    fn stackLimitFault(self: *Cpu, at: u32) interp.HelperError!u64 {
        if (self.faultAt(at, .{
            .exception = nvic_mod.USAGEFAULT,
            .cfsr = Fault.STKOF,
            .pc = at,
            .name = "usagefault (stack overflow: SP below its limit)",
        })) |st| return self.stopWith(st);
        return interp.HelperError.Stop;
    }

    /// Code fetched from memory of the other Security state: Non-secure
    /// code outside an SG entry (INVEP), or Secure code falling into
    /// Non-secure memory (INVTRAN).
    fn hSecFetch(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const secure = self.isSecure();
        if (self.faultAt(at, .{
            .exception = nvic_mod.SECUREFAULT,
            .sfsr = if (secure) Fault.INVTRAN else Fault.INVEP,
            .pc = at,
            .name = if (secure) "securefault (secure code branched into non-secure memory)" else "securefault (non-secure code entered secure memory outside an SG)",
        })) |st| return self.stopWith(st);
        return interp.HelperError.Stop;
    }

    /// VLSTM / VLLDM (QEMU's v7m_vlstm/v7m_vlldm): Secure code saving the FP
    /// registers (lazily, with FPCCR.LSPEN) before calling Non-secure code,
    /// and restoring them after. Nothing to do unless the Secure state has
    /// FP context (CONTROL.SFPA).
    fn hVlsm(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const s = &self.state;
        const fptr: u32 = @truncate(args[0]);
        const load = args[1] != 0;
        const at: u32 = @truncate(args[2]);
        if (!self.nvic.has_fpu or s.control & CONTROL_SFPA == 0) return 0;
        if (!self.fpEnabled()) return self.helperFault(at, .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.NOCP, .pc = at, .name = "usagefault (no coprocessor: VLSTM/VLLDM)" });
        const lspact = self.nvic.fpccr & nvic_mod.FPCCR_LSPACT != 0;
        if (load) {
            if (lspact) {
                // Never saved: the registers still hold the Secure state.
                self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
            } else {
                if (fptr & 7 != 0) return self.helperFault(at, .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.UNALIGNED, .pc = at, .name = "usagefault (VLLDM: unaligned frame)" });
                var w: [17]u32 = undefined;
                for (&w, 0..) |*v, i| {
                    const a = fptr +% (if (i == 16) @as(u32, 0x40) else @as(u32, @intCast(i)) * 4);
                    v.* = self.read32(a) orelse return self.helperFault(at, .{ .exception = nvic_mod.BUSFAULT, .cfsr = Fault.PRECISERR, .pc = at, .addr = a, .name = "busfault (VLLDM)" });
                }
                @memcpy(s.s[0..16], w[0..16]);
                s.fpscr = w[16];
            }
            s.control |= CONTROL_FPCA;
            return 0;
        }
        if (lspact) return self.helperFault(at, .{ .exception = nvic_mod.SECUREFAULT, .sfsr = 1 << 7, .pc = at, .name = "securefault (VLSTM with lazy state already active)" });
        if (fptr & 7 != 0) return self.helperFault(at, .{ .exception = nvic_mod.USAGEFAULT, .cfsr = Fault.UNALIGNED, .pc = at, .name = "usagefault (VLSTM: unaligned frame)" });
        if (self.nvic.fpccr & nvic_mod.FPCCR_LSPEN == 0) {
            for (0..17) |i| {
                const a = fptr +% (if (i == 16) @as(u32, 0x40) else @as(u32, @intCast(i)) * 4);
                const v = if (i == 16) s.fpscr else s.s[i];
                if (!self.write32(a, v)) return self.helperFault(at, .{ .exception = nvic_mod.BUSFAULT, .cfsr = Fault.PRECISERR, .pc = at, .addr = a, .name = "busfault (VLSTM)" });
            }
        } else {
            // Lazy: reserve the space; the first FP instruction saves it.
            self.updateFpccr(fptr);
        }
        s.control &= ~CONTROL_FPCA;
        return 0;
    }

    fn hNotM(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    /// Deliver a fault from inside a helper and end the block (or stop).
    fn helperFault(self: *Cpu, at: u32, f: Fault) interp.HelperError!u64 {
        if (self.faultAt(at, f)) |st| return self.stopWith(st);
        return interp.HelperError.Stop;
    }

    // -- semihosting -------------------------------------------------------

    /// ARM semihosting through BKPT 0xAB: r0 is the operation, r1 its
    /// argument. Enough for firmware that prints with newlib's rdimon or
    /// ends a test with SYS_EXIT. Returns a stop for an exit.
    fn semihost(self: *Cpu, at: u32) ?Stop {
        const s = &self.state;
        const arg = s.r[1];
        var result: u32 = 0;
        switch (s.r[0]) {
            0x01 => result = 1, // SYS_OPEN: every file is the console
            0x02 => result = 0, // SYS_CLOSE
            0x03 => { // SYS_WRITEC
                if (self.space.load(arg, 1, .little)) |c| self.consoleWrite(&.{@truncate(c)}) else |_| {}
            },
            0x04 => { // SYS_WRITE0
                var a = arg;
                var n: usize = 0;
                while (n < 1 << 16) : (n += 1) {
                    const c = self.space.load(a, 1, .little) catch break;
                    if (c == 0) break;
                    self.consoleWrite(&.{@truncate(c)});
                    a +%= 1;
                }
            },
            0x05 => { // SYS_WRITE: {handle, buffer, length}
                const ptr = self.read32(arg +% 4) orelse 0;
                const len = self.read32(arg +% 8) orelse 0;
                var i: u32 = 0;
                while (i < len and i < 1 << 20) : (i += 1) {
                    const c = self.space.load(ptr +% i, 1, .little) catch break;
                    self.consoleWrite(&.{@truncate(c)});
                }
                result = 0;
            },
            0x06 => result = self.read32(arg +% 8) orelse 0, // SYS_READ: nothing read
            0x09 => result = 1, // SYS_ISTTY
            0x0c, 0x11, 0x13 => result = 0, // SYS_FLEN, SYS_TIME, SYS_ERRNO
            0x10 => result = @truncate(self.last_retired / 100), // SYS_CLOCK, centiseconds-ish
            0x18, 0x20 => return .{ .halt = at }, // SYS_EXIT, SYS_EXIT_EXTENDED
            else => result = 0xffff_ffff,
        }
        s.r[0] = result;
        return null;
    }

    fn consoleWrite(self: *Cpu, bytes: []const u8) void {
        const w = self.cfg.console orelse return;
        w.writeAll(bytes) catch {};
        w.flush() catch {};
    }

    // -- the SCS as a device ---------------------------------------------

    fn scsRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self = @as(*Cpu, @ptrCast(@alignCast(ctx))).view();
        self.ageToClock();
        return self.nvic.readView(@truncate(offset), size, self.state.ipsr, self.isSecure());
    }

    fn scsWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self = @as(*Cpu, @ptrCast(@alignCast(ctx))).view();
        self.ageToClock();
        self.scsWriteView(offset, size, value, self.isSecure());
    }

    fn scsWriteView(self: *Cpu, offset: u64, size: u8, value: u64, secure: bool) void {
        defer self.syncUnalign();
        self.exit_request = true;
        switch (self.nvic.writeView(@truncate(offset), size, @truncate(value), secure)) {
            .none => {},
            .reset_request => self.deferred_stop = .{ .reset_request = self.state.r[15] },
            .sau_changed => {
                self.tb_flush = true;
                self.space.tlb.flush();
            },
            // Fetch permissions were decided as blocks were lifted.
            .mpu_changed => {
                self.tb_flush = true;
                self.syncMmu();
            },
        }
    }

    /// The Non-secure alias of the SCS: Secure code's window on the
    /// Non-secure bank. Non-secure code sees nothing there.
    fn scsNsRead(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (!self.isSecure()) return 0;
        self.ageToClock();
        return self.nvic.readView(@truncate(offset), size, self.state.ipsr, false);
    }

    fn scsNsWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (!self.isSecure()) return;
        self.ageToClock();
        self.scsWriteView(offset, size, value, false);
    }

    /// Where the machine's peripherals send their interrupt lines.
    /// A register sink for data injection: r0..r15 by index.
    pub fn regSink(self: *Cpu) emu.inject.RegSink {
        return .{ .ctx = self, .set = regSet };
    }

    fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        // SP[1:0] are RES0: an injected SP is word-aligned like any write.
        if (reg == 13) self.state.r[13] = @as(u32, @truncate(value)) & ~@as(u32, 3) else if (reg < 16) self.state.r[reg] = @truncate(value);
    }

    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        // Several cores: every core's NVIC has the line (the RP2040 wires
        // each interrupt to both; a core takes the ones it enables).
        if (self.peers) |p| {
            for (p.cpus[0..p.n]) |c| {
                c.nvic.setLine(irq, level);
                if (level) c.exit_request = true;
            }
            return;
        }
        self.nvic.setLine(irq, level);
        if (level) self.exit_request = true;
    }
};

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Cpu.snap.check();
}

test "two M-profile cores: each its own NVIC through the one SCS, the lines to both, SEV and WFE (PLAN.md M32 RE-6)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    try space.addRom("flash", 0, 0x1000);
    try space.addRam("sram", 0x2000_0000, 0x1000);
    // SP, then a reset vector (Thumb) at 0x100.
    try space.writeBytes(0, &.{ 0x00, 0x10, 0x00, 0x20, 0x01, 0x01, 0x00, 0x00 });
    const c0 = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-m0+").?, .num_irq = 32, .prio_bits = 2, .cpus = 2 });
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    try space.setCores(2);
    try std.testing.expect(c0.reset() == null and c1.reset() == null);
    try std.testing.expectEqual(@as(u32, 0x100), c1.state.r[15]);

    // NVIC_ISER from core 1 enables IRQ 3 on core 1 alone.
    space.switchCore(1);
    try space.store(0xe000_e100, 4, .little, 1 << 3);
    try std.testing.expectEqual(@as(u64, 1 << 3), try space.load(0xe000_e100, 4, .little));
    space.switchCore(0);
    try std.testing.expectEqual(@as(u64, 0), try space.load(0xe000_e100, 4, .little));

    // A device's line reaches both NVICs; only core 1 takes it.
    const sink = c0.irqSink();
    sink.func.?(sink.ctx, 1, 3, true);
    try std.testing.expect(c1.nvic.preemptingM(.{}) != null);
    try std.testing.expect(c0.nvic.preemptingM(.{}) == null);
    sink.func.?(sink.ctx, 1, 3, false);
    // Pending stays latched: core 1 clears it (NVIC_ICPR).
    space.switchCore(1);
    try space.store(0xe000_e280, 4, .little, 1 << 3);
    space.switchCore(0);

    // WFE with no event sleeps: no work until another core's SEV.
    _ = try Cpu.hYield(c1, &.{ 0x100, 2 });
    try std.testing.expect(c1.sleeping == .wfe and !c1.hasWork(0));
    _ = try Cpu.hYield(c0, &.{ 0x200, 4 });
    try std.testing.expect(c1.hasWork(0) and c0.event_reg);
    // The event wakes it at its next boundary, and is taken.
    const nop = struct {
        fn f(_: *anyopaque) void {}
    };
    try std.testing.expect(c1.beforeBlock(&space, 0, .{ .ctx = c1, .func = nop.f }) == null);
    try std.testing.expect(c1.sleeping == .awake and !c1.event_reg);
    // A pending event lets WFE go on at once.
    _ = try Cpu.hYield(c0, &.{ 0x200, 2 });
    try std.testing.expect(c0.sleeping == .awake and !c0.event_reg);
    // YIELD ends the turn once.
    _ = try Cpu.hYield(c0, &.{ 0x200, 1 });
    try std.testing.expect(c0.takeYield() and !c0.takeYield());
}

test "two M-profile cores: exception entry and return set the event register, a stop in WFE is at the WFE (PLAN.md M32 EX-7)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    try space.addRom("flash", 0, 0x1000);
    try space.addRam("sram", 0x2000_0000, 0x1000);
    // SP, the reset vector (Thumb) at 0x100, IRQ 3's handler at 0x180.
    try space.writeBytes(0, &.{ 0x00, 0x10, 0x00, 0x20, 0x01, 0x01, 0x00, 0x00 });
    try space.writeBytes(0x4c, &.{ 0x81, 0x01, 0x00, 0x00 });
    const c0 = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-m0+").?, .num_irq = 32, .prio_bits = 2, .cpus = 2 });
    defer c0.destroy(gpa);
    const c1 = try Cpu.createSecondary(gpa, c0, 1);
    defer c1.destroy(gpa);
    try space.setCores(2);
    try std.testing.expect(c0.reset() == null and c1.reset() == null);

    // `while (!flag) __wfe();` with the IRQ that sets the flag taken
    // between the test and the WFE: the entry is a wake-up event (ARMv7-M
    // B1.5.18; QEMU's v7m_exception_taken, R_BPBR), so the WFE goes on
    // and the loop sees the flag -- it used to sleep with nothing to wake it.
    try std.testing.expect(c1.exceptionEntry(nvic_mod.IRQ0 + 3) == null);
    try std.testing.expectEqual(@as(u32, 0x180), c1.state.r[15]);
    try std.testing.expect(c1.event_reg);
    _ = try Cpu.hYield(c1, &.{ 0x180, 2 });
    try std.testing.expect(c1.sleeping == .awake and !c1.event_reg);
    // ... and so is the return (QEMU's do_v7m_exception_exit).
    _ = try c1.bxWritePc(0xffff_fff9, 0x182);
    try std.testing.expectEqual(@as(u32, 0x100), c1.state.r[15]);
    try std.testing.expect(c1.event_reg);
    _ = try Cpu.hYield(c1, &.{ 0x100, 2 });
    try std.testing.expect(c1.sleeping == .awake);

    // With no event it sleeps; a stop there names the WFE, as a WFI's
    // names the WFI (the pc is already past it).
    c1.state.r[15] = 0x102;
    _ = try Cpu.hYield(c1, &.{ 0x100, 2 });
    try std.testing.expect(c1.sleeping == .wfe);
    try std.testing.expectEqual(@as(u64, 0x100), c1.sleepStop().halt);
}

test "several cores: the Non-secure SysTick ages with the Secure one when the clock moves on a core that is not running (PLAN.md M33 FT-12)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    try space.addRom("flash", 0, 0x1000);
    try space.addRam("sram", 0x2000_0000, 0x1000);
    try space.writeBytes(0, &.{ 0x00, 0x10, 0x00, 0x20, 0x01, 0x01, 0x00, 0x00 });
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-m33").?, .num_irq = 32, .prio_bits = 3 });
    defer c.destroy(gpa);
    try std.testing.expect(c.nvic.security);
    for ([_]*nvic_mod.SysTick{ &c.nvic.systick, &c.nvic.systick_ns }) |st| st.* = .{ .csr = 7, .rvr = 99, .cvr = 50 };
    c.last_retired = 1000;
    c.fireTimers(1030);
    try std.testing.expectEqual(@as(u64, 1030), c.last_retired);
    try std.testing.expectEqual(@as(u32, 20), c.nvic.systick.cvr);
    try std.testing.expectEqual(@as(u32, 20), c.nvic.systick_ns.cvr);
    // Past zero: both reload, and both exceptions are pending.
    c.fireTimers(1060);
    try std.testing.expectEqual(@as(u32, 90), c.nvic.systick.cvr);
    try std.testing.expectEqual(@as(u32, 90), c.nvic.systick_ns.cvr);
    try std.testing.expect(c.nvic.pending.isSet(nvic_mod.SYSTICK));
    try std.testing.expect(c.nvic.pending.isSet(nvic_mod.NS_BASE + nvic_mod.SYSTICK));
    // A clock that has not moved on changes nothing.
    c.fireTimers(1060);
    try std.testing.expectEqual(@as(u32, 90), c.nvic.systick_ns.cvr);
}

test "a core restore drops the block cache only when the MPU it restores is on (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    try space.addRom("flash", 0, 0x1000);
    try space.addRam("sram", 0x2000_0000, 0x1000);
    try space.writeBytes(0, &.{ 0x00, 0x10, 0x00, 0x20, 0x01, 0x01, 0x00, 0x00 });
    // The Cortex-M3 has eight regions: an MPU, here off.
    const c = try Cpu.create(gpa, &space, .{ .model = Model.named("cortex-m3").?, .num_irq = 32, .prio_bits = 3 });
    defer c.destroy(gpa);
    try std.testing.expect(c.nvic.mpu.regions != 0);
    try std.testing.expect(c.reset() == null);
    _ = c.takeTbFlush();
    const off = c.saveCore();
    // A fuzzer's restore, the MPU off: the cached blocks stay.
    c.restoreCore(off);
    try std.testing.expect(!c.takeTbFlush());
    try std.testing.expect(c.reset() == null);
    try std.testing.expect(!c.takeTbFlush());
    // The MPU on (MPU_CTRL.ENABLE): the SCS write flushes, and so does every
    // restore of a core with it on, its regions maybe not the cached blocks'.
    try space.store(0xe000_ed94, 4, .little, 1);
    try std.testing.expect(c.takeTbFlush());
    const on = c.saveCore();
    c.restoreCore(on);
    try std.testing.expect(c.takeTbFlush());
    // Back to one with it off: blocks lifted under MODE_MPU are keyed so
    // and no longer match.
    c.restoreCore(off);
    try std.testing.expect(!c.takeTbFlush());
}

/// A Cortex-M3 in its SVC handler (SVCall active, MSP 0x2000_0f00 with a
/// basic frame on it), its vectors at 0: SVCall 0x201, PendSV 0x301,
/// MemManage 0x401. For the exception-return tests below.
fn testInSvc(gpa: std.mem.Allocator, space: *AddressSpace) !*Cpu {
    try space.addRom("flash", 0, 0x1000);
    try space.addRam("sram", 0x2000_0000, 0x1000);
    try space.writeBytes(0, &.{ 0x00, 0x10, 0x00, 0x20, 0x01, 0x01, 0x00, 0x00 });
    for ([_][2]u32{ .{ 11, 0x201 }, .{ 14, 0x301 }, .{ 4, 0x401 } }) |v| {
        try space.writeBytes(v[0] * 4, std.mem.asBytes(&v[1]));
    }
    const c = try Cpu.create(gpa, space, .{ .model = Model.named("cortex-m3").?, .num_irq = 32, .prio_bits = 3 });
    errdefer c.destroy(gpa);
    try std.testing.expect(c.reset() == null);
    c.state.ipsr = nvic_mod.SVCALL;
    c.nvic.active.set(nvic_mod.SVCALL);
    c.state.r[13] = 0x2000_0f00;
    // The frame: r0-r3, r12, LR, the return address 0x180, xPSR (Thumb).
    for ([_]u32{ 0xa0, 0xa1, 0xa2, 0xa3, 0xac, 0x1ff, 0x180, 0x0100_0000 }, 0..) |w, i| {
        try space.store(0x2000_0f00 + i * 4, 4, .little, w);
    }
    return c;
}

const TestEvents = struct {
    ev: [4]emu.trace.Event = undefined,
    n: usize = 0,
    fn sink(self: *TestEvents) emu.trace.EventSink {
        return .{ .ctx = self, .func = put };
    }
    fn put(ctx: *anyopaque, e: emu.trace.Event) void {
        const self: *TestEvents = @ptrCast(@alignCast(ctx));
        self.ev[self.n] = e;
        self.n += 1;
    }
};

test "a tail-chained ARMv7-M return traces the return, then the entry (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try testInSvc(gpa, &space);
    defer c.destroy(gpa);
    var events: TestEvents = .{};
    c.trace_events = events.sink();
    // PendSV pending: the return from SVCall (at 0x210) tail-chains to it.
    c.nvic.pend(nvic_mod.PENDSV);
    _ = try c.bxWritePc(0xffff_fff9, 0x210);
    try std.testing.expectEqual(@as(u32, 0x300), c.state.r[15]);
    try std.testing.expectEqual(@as(usize, 2), events.n);
    try std.testing.expectEqual(emu.trace.EventKind.exception_return, events.ev[0].kind);
    try std.testing.expectEqual(@as(u32, nvic_mod.SVCALL), events.ev[0].number);
    try std.testing.expectEqual(@as(u64, 0x210), events.ev[0].from);
    try std.testing.expectEqual(emu.trace.EventKind.exception_entry, events.ev[1].kind);
    try std.testing.expectEqual(@as(u32, nvic_mod.PENDSV), events.ev[1].number);
    // PendSV's return unstacks the frame SVCall's entry left.
    events.n = 0;
    _ = try c.bxWritePc(0xffff_fff9, 0x310);
    try std.testing.expectEqual(@as(u32, 0x180), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, 0xa0), c.state.r[0]);
    try std.testing.expectEqual(@as(usize, 1), events.n);
    try std.testing.expectEqual(@as(u64, 0x180), events.ev[0].to);
}

test "an ARMv7-M return whose frame the MPU refuses takes MemManage MUNSTKERR on it, as QEMU (PLAN.md M33 FT-2)" {
    const gpa = std.testing.allocator;
    var space = AddressSpace.init(gpa);
    defer space.deinit();
    const c = try testInSvc(gpa, &space);
    defer c.destroy(gpa);
    // MemManage enabled; the MPU on with no region and no background map:
    // the privileged return cannot read its frame.
    c.nvic.shcsr |= 1 << 16;
    try space.store(0xe000_ed94, 4, .little, 1);
    try std.testing.expect(c.takeTbFlush());
    _ = try c.bxWritePc(0xffff_fff9, 0x210);
    // Taken on the frame still stacked: no lockup, MSP where it was, the
    // same EXC_RETURN, the registers the frame did not give back.
    try std.testing.expect(c.stop == null);
    try std.testing.expectEqual(@as(u32, 0x400), c.state.r[15]);
    try std.testing.expectEqual(@as(u32, nvic_mod.MEMMANAGE), c.state.ipsr);
    try std.testing.expectEqual(@as(u32, 0xffff_fff9), c.state.r[14]);
    try std.testing.expectEqual(@as(u32, 0x2000_0f00), c.state.r[13]);
    try std.testing.expectEqual(@as(u32, Fault.MUNSTKERR), c.nvic.cfsr);
    try std.testing.expect(c.nvic.hfsr == 0);
}
