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
const Nvic = nvic_mod.Nvic;
const lift = @import("../common/lift.zig");
const decode = @import("../common/decode.zig");
const dsp = @import("../common/dsp.zig");
const vfp = @import("../common/vfp.zig");
const sf = @import("../common/softfloat.zig");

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
};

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

    /// The model for a machine file's `"cpu"` string; an empty name is the
    /// Cortex-M3, the long-standing default. Null for a name ladybug does not
    /// model -- refused, so a v8-M core cannot quietly run as v7-M.
    pub fn named(cpu_name: []const u8) ?Model {
        const eql = std.ascii.eqlIgnoreCase;
        // Keep in step with emu.machine_file.v6m_cpus.
        if (cpu_name.len == 0 or eql(cpu_name, "cortex-m3")) return .{};
        if (eql(cpu_name, "cortex-m0")) return .{ .profile = .v6m, .cpuid = 0x410c_c200, .vtor = false, .npriv = false };
        if (eql(cpu_name, "cortex-m0+") or eql(cpu_name, "cortex-m0plus"))
            return .{ .profile = .v6m, .cpuid = 0x410c_c601, .vtor = true };
        if (eql(cpu_name, "cortex-m1")) return .{ .profile = .v6m, .cpuid = 0x411c_c210, .vtor = false, .npriv = false };
        if (eql(cpu_name, "cortex-m4")) return .{ .profile = .v7em, .cpuid = 0x410f_c241, .fpu = fpv4_sp };
        if (eql(cpu_name, "cortex-m7")) return .{ .profile = .v7em, .cpuid = 0x411f_c272, .fpu = fpv5_dp };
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
    pub const known = "cortex-m0, cortex-m0+, cortex-m1, cortex-m3, cortex-m4, cortex-m7";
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
};

/// A synchronous fault, ready to record and deliver.
pub const Fault = struct {
    /// The fault exception: MemManage, BusFault or UsageFault.
    exception: u32,
    /// The CFSR bit(s) to set.
    cfsr: u32,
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

    // CFSR bit positions (MMFSR 7:0, BFSR 15:8, UFSR 31:16).
    pub const IACCVIOL = 1 << 0;
    pub const DACCVIOL = 1 << 1;
    pub const MUNSTKERR = 1 << 3;
    pub const MSTKERR = 1 << 4;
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
    pub const UNALIGNED = 1 << 24;
    pub const DIVBYZERO = 1 << 25;
};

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
    sleeping: enum { awake, wfi, idle } = .awake,
    sleep_pc: u32 = 0,
    /// Set when a helper delivered an exception (changed PC to a handler),
    /// so the engine leaves PC alone and just ends the block.
    redirect: bool = false,
    /// The local exclusive monitor: the address a LDREX tagged, and whether
    /// it is still armed. A STREX succeeds only against a matching tag;
    /// CLREX, and taking or returning from any exception, clear it.
    excl_valid: bool = false,
    excl_addr: u32 = 0,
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
        self.nvic.v6m = is_v6m;
        self.nvic.has_vtor = cfg.model.vtor;
        self.nvic.has_systick = cfg.systick;
        if (cfg.model.fpu) |f| {
            self.nvic.has_fpu = true;
            // MVFR0-2 as QEMU reports them for the Cortex-M4 / M7.
            self.nvic.mvfr = if (f.double) .{ 0x1011_0221, 0x1200_0011, 0x0000_0040 } else if (f.v8) .{ 0x1011_0021, 0x1200_0011, 0x0000_0040 } else .{ 0x1011_0021, 0x1100_0011, 0 };
        }
        if (is_v6m) self.nvic.ccr = nvic_mod.V6M_CCR;
        const bits: u4 = @min(@max(cfg.prio_bits, 1), 8);
        self.nvic.prio_mask = @truncate(@as(u16, 0xff) << @intCast(8 - bits));
        try space.addMmio("scs", nvic_mod.SCS_BASE, nvic_mod.SCS_SIZE, .{ .ctx = self, .read = scsRead, .write = scsWrite });
        self.trigger = cfg.irq_trigger;
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        gpa.destroy(self);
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
        last_retired: u64,
        excl_valid: bool,
        excl_addr: u32,
        trigger_next: u64,
        trigger_cursor: u32,
    };

    pub fn saveCore(self: *const Cpu) Core {
        return .{
            .state = self.state,
            .nvic = self.nvic,
            .stop = self.stop,
            .deferred_stop = self.deferred_stop,
            .sleeping = self.sleeping,
            .sleep_pc = self.sleep_pc,
            .last_retired = self.last_retired,
            .excl_valid = self.excl_valid,
            .excl_addr = self.excl_addr,
            .trigger_next = self.trigger_next,
            .trigger_cursor = self.trigger_cursor,
        };
    }

    /// Did the last helper deliver an exception rather than stop? Cleared by
    /// the read, for the engine to poll once per helper stop.
    pub fn redirected(self: *Cpu) bool {
        defer self.redirect = false;
        return self.redirect;
    }

    pub fn restoreCore(self: *Cpu, core: Core) void {
        self.state = core.state;
        self.nvic = core.nvic;
        self.stop = core.stop;
        self.deferred_stop = core.deferred_stop;
        self.sleeping = core.sleeping;
        self.sleep_pc = core.sleep_pc;
        self.last_retired = core.last_retired;
        self.excl_valid = core.excl_valid;
        self.excl_addr = core.excl_addr;
        self.trigger_next = core.trigger_next;
        self.trigger_cursor = core.trigger_cursor;
        // The NVIC was just replaced wholesale, so any state cached out of it
        // must be re-derived, or a restored run diverges from a fresh one.
        self.syncUnalign();
    }

    /// Power-on reset: SP and PC from the vector table, as the hardware does.
    /// Returns a stop if the vector table makes that impossible.
    pub fn reset(self: *Cpu) ?Stop {
        self.state = .{};
        self.nvic.reset(self.cfg.vector_table);
        self.stop = null;
        self.deferred_stop = null;
        self.sleeping = .awake;
        self.last_retired = 0;
        self.excl_valid = false;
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

    fn write32(self: *Cpu, addr: u32, value: u32) bool {
        self.space.store(addr, 4, .little, value) catch return false;
        return true;
    }

    // -- the engine's interface ------------------------------------------------

    pub fn stateBytes(self: *Cpu) []u8 {
        return std.mem.asBytes(&self.state);
    }

    pub fn pc(self: *Cpu) u64 {
        return self.state.r[15];
    }

    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        self.state.r[15] = @truncate(at);
        self.state.itstate = @truncate(extra);
    }

    /// Decoding depends on the IT state, so it is part of the block cache key.
    pub fn mode(self: *Cpu) u64 {
        var m: u64 = self.state.itstate;
        if (self.fpReady()) m |= lift.MODE_FP_READY;
        return m;
    }

    // -- the FPU's system side (ARMv7-M B1.5.x, ExecuteFPCheck) ---------------

    fn privileged(self: *Cpu) bool {
        return self.state.ipsr != 0 or self.state.control & 1 == 0;
    }

    /// CPACR allows FP instructions at the current privilege.
    fn fpEnabled(self: *Cpu) bool {
        if (!self.nvic.has_fpu) return false;
        return switch ((self.nvic.cpacr >> 20) & 3) {
            0b11 => true,
            0b01 => self.privileged(),
            else => false,
        };
    }

    /// An FP instruction would need no check: enabled, context active, no
    /// lazy preservation pending. Part of the block key.
    fn fpReady(self: *Cpu) bool {
        if (!self.fpEnabled()) return false;
        if (self.nvic.fpccr & nvic_mod.FPCCR_LSPACT != 0) return false;
        if (self.nvic.fpccr & nvic_mod.FPCCR_ASPEN != 0 and self.state.control & 4 == 0) return false;
        return true;
    }

    /// PreserveFPState: the lazily reserved S0-S15 and FPSCR go to FPCAR.
    fn preserveFp(self: *Cpu) bool {
        const base = self.nvic.fpcar;
        for (0..16) |i| {
            if (!self.write32(base +% @as(u32, @intCast(i)) * 4, self.state.s[i])) return false;
        }
        if (!self.write32(base +% 0x40, self.state.fpscr)) return false;
        self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
        return true;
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
            if (!self.preserveFp()) {
                self.state.r[15] = fpc;
                self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
                if (self.deliverFault(.{
                    .exception = nvic_mod.BUSFAULT,
                    .cfsr = Fault.LSPERR,
                    .pc = fpc,
                    .name = "busfault (lazy FP state preservation)",
                })) |st| return self.stopWith(st);
                self.redirect = true;
                return interp.HelperError.Stop;
            }
        }
        if (self.nvic.fpccr & nvic_mod.FPCCR_ASPEN != 0 and self.state.control & 4 == 0) {
            // A new FP context: FPSCR's modes come from FPDSCR.
            self.state.fpscr = (self.state.fpscr & ~@as(u32, 0x07c0_0000)) | (self.nvic.fpdscr & 0x07c0_0000);
            self.state.control |= 4;
        }
        return 0;
    }

    fn hVfp(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const raw: u32 = @truncate(args[0]);
        const f = self.cfg.model.fpu orelse return self.stopWith(.{ .lifter_error = self.state.r[15] });
        const insn = vfp.decodeDataProcessing(raw >> 16, raw & 0xffff, f) orelse
            return self.stopWith(.{ .lifter_error = self.state.r[15] });
        const st = &self.state;
        const nzcv: u4 = @intCast((st.nf << 3) | (st.zf << 2) | (st.cf << 1) | st.vf);
        vfp.exec(insn, .{ .w = &st.s }, &st.fpscr, nzcv);
        return 0;
    }

    fn hVmrs(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return if (args[0] == 1) self.state.fpscr else 0;
    }

    fn hVmsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] == 1) self.state.fpscr = @as(u32, @truncate(args[1])) & 0xf7c0_009f;
        return 0;
    }

    /// A live flag for `CCR.UNALIGN_TRP`, kept in sync on every CCR write, so
    /// the interpreter sees a change on the very next access in the same
    /// block.
    pub fn trapUnalignedPtr(self: *Cpu) *const bool {
        return &self.unalign_trap;
    }

    fn syncUnalign(self: *Cpu) void {
        // ARMv6-M has no unaligned support at all: UNALIGN_TRP is RAO.
        self.unalign_trap = self.v6m() or self.nvic.ccr & (1 << 3) != 0;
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
        return lift.translate(space, .{ .profile = self.cfg.model.profile, .layout = layout, .fpu = self.cfg.model.fpu }, @truncate(at), m, max_insns, b);
    }

    const helper_table = [_]interp.Helper{
        hBxWritePc, hUndefined,  hSvc,      hWfi,  hIdle, hBkpt,    hMrs, hMsr,  hCps,  hRbit, hSsat, hUsat,
        hExclSet,   hExclCheck,  hClrex,    hDiv0, hDsp,  hFpCheck, hVfp, hVmrs, hVmsr, hTt,   hSg,   hBxns,
        hBlxns,     hStackLimit, hSecFetch,
    };

    pub fn helpers(self: *Cpu) []const interp.Helper {
        _ = self;
        return &helper_table;
    }

    pub fn takeStop(self: *Cpu) ?Stop {
        defer self.stop = null;
        return self.stop;
    }

    /// Record a fault, then either stop (if `stop_on_fault`) or deliver it as
    /// an exception. Returns a Stop to end the run (stop mode, or a lockup),
    /// or null when it was delivered and execution continues in the handler.
    ///
    /// The faulting instruction's address must already be in `r[15]`, so the
    /// stacked return address is right and a handler that returns re-runs it.
    pub fn deliverFault(self: *Cpu, f: Fault) ?Stop {
        if (self.v6m()) return self.deliverFaultV6m(f);
        self.nvic.cfsr |= f.cfsr;
        if (f.addr) |a| {
            if (f.exception == nvic_mod.MEMMANAGE) {
                self.nvic.mmfar = a;
                self.nvic.cfsr |= Fault.MMARVALID;
            } else if (f.exception == nvic_mod.BUSFAULT) {
                self.nvic.bfar = a;
                self.nvic.cfsr |= Fault.BFARVALID;
            }
        }
        self.logFault(f);

        if (self.cfg.stop_on_fault) return faultStop(f);

        const st = &self.state;
        // Escalate to HardFault if the specific handler is off, or cannot
        // preempt the current priority.
        var target = f.exception;
        if (!self.nvic.faultEnabled(target) or
            !self.nvic.canPreempt(target, st.primask, st.faultmask, st.basepri))
        {
            self.nvic.hfsr |= 1 << 30; // FORCED
            target = nvic_mod.HARDFAULT;
        }
        // A fault that HardFault itself cannot take -- already in HardFault or
        // NMI -- locks the processor up.
        if (target == nvic_mod.HARDFAULT and
            !self.nvic.canPreempt(nvic_mod.HARDFAULT, st.primask, st.faultmask, st.basepri))
        {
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
        const st = &self.state;
        if (!self.nvic.canPreempt(nvic_mod.HARDFAULT, st.primask, st.faultmask, st.basepri)) {
            return .{ .lockup = f.pc };
        }
        if (self.exceptionEntry(nvic_mod.HARDFAULT)) |s| return s;
        return null;
    }

    fn faultStop(f: Fault) Stop {
        return switch (f.cfsr) {
            Fault.UNDEFINSTR, Fault.NOCP => .{ .undefined_instruction = .{ .pc = f.pc, .insn = f.insn } },
            Fault.INVSTATE, Fault.INVPC => .{ .invalid_state = .{ .pc = f.pc, .target = f.addr orelse 0 } },
            else => .{ .mem_fault = .{ .pc = f.pc, .addr = f.addr orelse 0, .kind = f.mem_kind, .err = f.mem_err } },
        };
    }

    fn logFault(self: *Cpu, f: Fault) void {
        const w = self.cfg.fault_log orelse return;
        if (self.v6m()) {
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
        if (f.kind == .fetch) return self.onFetchFault(f.pc);
        return self.onDataFault(f.kind, f.va, f.pc, f.err);
    }

    fn onDataFault(self: *Cpu, kind: interp.AccessKind, addr: u64, at: u64, err: interp.MemError) ?Stop {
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

    /// Between blocks: advance SysTick, take any exception that should
    /// preempt, and deal with a sleeping core.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64) ?Stop {
        _ = space;
        if (self.deferred_stop) |s| {
            self.deferred_stop = null;
            return s;
        }
        // SysTick is derived from the one machine clock: it advances by the
        // clock delta, which the engine moves forward both when instructions
        // retire and when it skips a sleep ahead. So a WFI skipped to a
        // plugin deadline still ages SysTick by the right amount.
        const delta = now -| self.last_retired;
        self.last_retired = now;
        if (self.nvic.systick.advance(delta)) self.nvic.pend(nvic_mod.SYSTICK);

        // Periodic interrupt trigger: pend an IRQ every `every` instructions,
        // to keep interrupt-driven firmware moving.
        if (self.trigger) |t| {
            while (now >= self.trigger_next) {
                self.fireTrigger(t);
                self.trigger_next += t.every;
            }
        }

        // Take a pending exception that can preempt; this wakes the core.
        if (self.takeException()) |s| return s;
        return null;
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
                const byte = self.space.input.nextByteSoft() orelse 0;
                break :blk pool[byte % pool.len];
            },
        };
        // pend() ignores an exception beyond the implemented count.
        self.nvic.pend(pick);
    }

    /// Is the core in WFI/idle, i.e. it wants the engine to skip ahead rather
    /// than run a block?
    pub fn isSleeping(self: *Cpu) bool {
        return self.sleeping != .awake;
    }

    /// The clock value at which SysTick would next raise a preemptable
    /// interrupt, or null if it cannot wake the core. The engine takes the
    /// minimum of this and any plugin deadline.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        var wake: ?u64 = null;
        const s = &self.state;
        if (self.nvic.canPreempt(nvic_mod.SYSTICK, s.primask, s.faultmask, s.basepri)) {
            if (self.nvic.systick.ticksUntilInterrupt()) |ticks| wake = now + ticks;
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

    fn takeException(self: *Cpu) ?Stop {
        const s = &self.state;
        const n = self.nvic.preempting(s.primask, s.faultmask, s.basepri) orelse return null;
        self.sleeping = .awake;
        return self.exceptionEntry(n);
    }

    /// One line of `--trace`: the contract in PLAN.md, M9.
    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        const r = self.state.r;
        try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
        for (0..13) |i| try w.print(" r{d}={x:0>8}", .{ i, r[i] });
        try w.print(" sp={x:0>8} lr={x:0>8} xpsr={x:0>8}", .{ r[13], r[14], self.xpsr() });
        if (self.cfg.trace_fp) {
            for (self.state.s, 0..) |v, i| try w.print(" s{d}={x:0>8}", .{ i, v });
            try w.print(" fpscr={x:0>8}", .{self.state.fpscr});
        }
        try w.writeByte('\n');
    }

    // -- the PSR and banked stack pointers ---------------------------------

    fn apsr(self: *Cpu) u32 {
        const s = self.state;
        return (s.nf << 31) | (s.zf << 30) | (s.cf << 29) | (s.vf << 28) | (s.qf << 27) | ((s.ge & 0xf) << 16);
    }

    /// The full xPSR: flags, IT/ICI bits, the T bit (always set -- ARMv7-M
    /// has no ARM state) and the exception number.
    pub fn xpsr(self: *Cpu) u32 {
        const it = self.state.itstate & 0xff;
        return self.apsr() | ((it & 3) << 25) | (1 << 24) | ((it >> 2) << 10) | (self.state.ipsr & 0x1ff);
    }

    fn setXpsr(self: *Cpu, v: u32) void {
        const s = &self.state;
        s.nf = (v >> 31) & 1;
        s.zf = (v >> 30) & 1;
        s.cf = (v >> 29) & 1;
        s.vf = (v >> 28) & 1;
        s.qf = (v >> 27) & 1;
        if (self.cfg.model.profile == .v7em) s.ge = (v >> 16) & 0xf;
        s.itstate = ((v >> 25) & 3) | (((v >> 10) & 0x3f) << 2);
        s.ipsr = v & 0x1ff;
    }

    fn usingPsp(self: *Cpu) bool {
        return self.state.ipsr == 0 and self.state.control & 2 != 0;
    }

    fn msp(self: *Cpu) u32 {
        return if (self.usingPsp()) self.state.other_sp else self.state.r[13];
    }

    fn psp(self: *Cpu) u32 {
        return if (self.usingPsp()) self.state.r[13] else self.state.other_sp;
    }

    fn setMsp(self: *Cpu, v: u32) void {
        if (self.usingPsp()) self.state.other_sp = v else self.state.r[13] = v;
    }

    fn setPsp(self: *Cpu, v: u32) void {
        if (self.usingPsp()) self.state.r[13] = v else self.state.other_sp = v;
    }

    // -- exceptions --------------------------------------------------------

    /// Take exception `n`: stack the frame, switch to handler mode on MSP,
    /// and jump to the vector. A fault while doing any of that is a lockup.
    pub fn exceptionEntry(self: *Cpu, n: u32) ?Stop {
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
        const words = [8]u32{ s.r[0], s.r[1], s.r[2], s.r[3], s.r[12], s.r[14], ret, psr };
        for (words, 0..) |w, i| {
            if (!self.write32(frame +% @as(u32, @intCast(i)) *% 4, w)) {
                // A fault while stacking is a derived BusFault (STKERR); with
                // no room to take it during entry it forces a lockup.
                self.nvic.cfsr |= Fault.STKERR;
                self.nvic.hfsr |= 1 << 30; // FORCED
                return .{ .lockup = ret };
            }
        }
        if (fp_frame) {
            const was_thread = s.ipsr == 0;
            if (self.nvic.fpccr & nvic_mod.FPCCR_LSPEN != 0) {
                // Lazy: reserve the space, save only if the handler uses FP.
                // USER (bit 1), THREAD (3) and HFRDY (4) record the context.
                self.nvic.fpcar = frame +% 0x20;
                var cc = self.nvic.fpccr & ~@as(u32, 0x17b);
                cc |= nvic_mod.FPCCR_LSPACT;
                if (!self.privileged()) cc |= 1 << 1;
                if (was_thread) cc |= 1 << 3;
                cc |= 1 << 4;
                self.nvic.fpccr = cc;
            } else {
                for (0..16) |i| {
                    if (!self.write32(frame +% 0x20 +% @as(u32, @intCast(i)) * 4, s.s[i])) {
                        self.nvic.cfsr |= Fault.STKERR;
                        self.nvic.hfsr |= 1 << 30;
                        return .{ .lockup = ret };
                    }
                }
                if (!self.write32(frame +% 0x60, s.fpscr)) {
                    self.nvic.cfsr |= Fault.STKERR;
                    self.nvic.hfsr |= 1 << 30;
                    return .{ .lockup = ret };
                }
            }
        }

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
        self.excl_valid = false; // taking an exception clears the monitor
        self.nvic.active.set(n);
        self.nvic.pending.unset(n);

        const vector = self.read32(self.nvic.vtor +% n *% 4) orelse {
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

    /// Return from the current exception through `exc_return`.
    /// Return from the current exception. `exc_return` is already validated by
    /// the caller.
    fn exceptionReturn(self: *Cpu, exc_return: u32, at: u32) ?Stop {
        const s = &self.state;
        const n = s.ipsr;
        const kind = exc_return & 0xf;
        self.nvic.active.unset(n);
        self.excl_valid = false; // returning from an exception clears it
        // A level-sensitive line still asserted pends again.
        if (n >= nvic_mod.IRQ0 and self.nvic.level.isSet(n)) self.nvic.pending.set(n);

        // In handler mode r13 is MSP and other_sp is PSP.
        const frame = if (kind == 0xd) s.other_sp else s.r[13];
        var w: [8]u32 = undefined;
        for (&w, 0..) |*v, i| v.* = self.read32(frame +% @as(u32, @intCast(i)) *% 4) orelse {
            self.nvic.cfsr |= Fault.UNSTKERR;
            self.nvic.hfsr |= 1 << 30; // FORCED
            return .{ .lockup = at };
        };
        const fp_frame = self.nvic.has_fpu and exc_return & 0x10 == 0;
        if (fp_frame) {
            if (self.nvic.fpccr & nvic_mod.FPCCR_LSPACT != 0) {
                // Never saved: the registers still hold the returning context.
                self.nvic.fpccr &= ~nvic_mod.FPCCR_LSPACT;
            } else {
                var fw: [17]u32 = undefined;
                for (&fw, 0..) |*v, i| v.* = self.read32(frame +% 0x20 +% @as(u32, @intCast(i)) * 4) orelse {
                    self.nvic.cfsr |= Fault.UNSTKERR;
                    self.nvic.hfsr |= 1 << 30;
                    return .{ .lockup = at };
                };
                @memcpy(s.s[0..16], fw[0..16]);
                s.fpscr = fw[16];
            }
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
        return null;
    }

    // -- helpers -----------------------------------------------------------

    fn from(ctx: ?*anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
        self.stop = s;
        return interp.HelperError.Stop;
    }

    fn hBxWritePc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const target: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        if (self.state.ipsr != 0 and target >> 28 == 0xf) {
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
            if (self.exceptionReturn(target, at)) |s| return self.stopWith(s);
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
        var target: u32 = nvic_mod.SVCALL;
        if (!self.nvic.canPreempt(nvic_mod.SVCALL, s.primask, s.faultmask, s.basepri)) {
            // An SVC that cannot be taken escalates to HardFault.
            if (!self.nvic.canPreempt(nvic_mod.HARDFAULT, s.primask, s.faultmask, s.basepri)) {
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
        return switch (args[0]) {
            0, 2 => self.apsr(),
            1, 3 => self.apsr() | (s.ipsr & 0x1ff),
            5, 7 => s.ipsr & 0x1ff,
            6 => 0, // EPSR reads as zero through MRS
            8 => self.msp(),
            9 => self.psp(),
            16 => s.primask & 1,
            17, 18 => s.basepri & 0xff,
            19 => s.faultmask & 1,
            20 => s.control & (if (self.nvic.has_fpu) @as(u32, 7) else 3),
            else => 0,
        };
    }

    fn hMsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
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
                if (mask & 1 != 0 and self.cfg.model.profile == .v7em) s.ge = (v >> 16) & 0xf;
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
                // SPSEL is only writable in thread mode, and changing it swaps
                // which stack r13 is.
                if (s.ipsr == 0 and new_spsel != s.control & 2) {
                    const cur = s.r[13];
                    s.r[13] = s.other_sp;
                    s.other_sp = cur;
                    s.control = (s.control & ~@as(u32, 2)) | new_spsel;
                }
                if (self.cfg.model.npriv) s.control = (s.control & ~@as(u32, 1)) | (v & 1);
                if (self.nvic.has_fpu) s.control = (s.control & ~@as(u32, 4)) | (v & 4);
            },
            else => {},
        }
        return 0;
    }

    fn hCps(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const bits = args[0];
        const on: u32 = @intFromBool(args[1] != 0);
        if (bits & 2 != 0) self.state.primask = on;
        if (bits & 1 != 0 and !self.v6m()) self.state.faultmask = on;
        return 0;
    }

    fn hRbit(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = ctx;
        return @bitReverse(@as(u32, @truncate(args[0])));
    }

    fn hSsat(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const v: i64 = @as(i32, @bitCast(@as(u32, @truncate(args[0]))));
        const n: u6 = @intCast(args[1]);
        const hi: i64 = (@as(i64, 1) << (n - 1)) - 1;
        const lo: i64 = -(@as(i64, 1) << (n - 1));
        const r = std.math.clamp(v, lo, hi);
        if (r != v) self.state.qf = 1;
        return @as(u32, @bitCast(@as(i32, @intCast(r))));
    }

    fn hUsat(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const v: i64 = @as(i32, @bitCast(@as(u32, @truncate(args[0]))));
        const n: u6 = @intCast(args[1]);
        const hi: i64 = (@as(i64, 1) << n) - 1;
        const r = std.math.clamp(v, 0, hi);
        if (r != v) self.state.qf = 1;
        return @as(u32, @intCast(r));
    }

    fn hExclSet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.excl_valid = true;
        self.excl_addr = @truncate(args[0]);
        return 0;
    }

    fn hExclCheck(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const addr: u32 = @truncate(args[0]);
        // A STREX passes only against a live tag for the same address, and
        // clears the monitor whether it passes or not.
        const ok = self.excl_valid and self.excl_addr == addr;
        self.excl_valid = false;
        return @intFromBool(ok);
    }

    fn hClrex(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        from(ctx).excl_valid = false;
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

    fn hDsp(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        // The lifter only emits valid ops, but a bad constant must be a stop,
        // never undefined behaviour.
        const op = std.enums.fromInt(dsp.DspOp, args[0]) orelse
            return self.stopWith(.{ .lifter_error = self.state.r[15] });
        return dsp.compute(op, @truncate(args[1]), @truncate(args[2]), args[3], .{ .ge = &self.state.ge, .q = &self.state.qf });
    }

    // -- ARMv8-M ---------------------------------------------------------------

    fn hTt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    fn hSg(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    fn hBxns(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    fn hBlxns(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    fn hStackLimit(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    fn hSecFetch(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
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
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        return self.nvic.read(@truncate(offset), size, self.state.ipsr);
    }

    fn scsWrite(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        defer self.syncUnalign();
        switch (self.nvic.write(@truncate(offset), size, @truncate(value))) {
            .none => {},
            .reset_request => self.deferred_stop = .{ .reset_request = self.state.r[15] },
        }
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
        self.nvic.setLine(irq, level);
    }
};
