//! The AArch64 CPU (ARMv8-A, PLAN.md M12.4 part 5): register state, the
//! engine interface, and -- as the steps land -- exceptions, system
//! registers, the MMU, the timer and GIC.
//!
//! A64-1 (this step) is the integer core at EL1: everything system-level
//! that later steps model -- SVC/HVC, system registers, ERET, aborts --
//! stops the run with a reason instead, so a test that reaches one says
//! so rather than running on wrongly.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../../ir.zig");
const interp = ir.interp;
const emu = @import("../../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");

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
};

/// What differs between the cores ladybug models.
pub const Model = struct {
    /// MIDR_EL1, as QEMU reports it.
    midr: u64,

    pub fn named(name: []const u8) ?Model {
        const eql = std.mem.eql;
        if (eql(u8, name, "cortex-a53")) return .{ .midr = 0x410f_d034 };
        if (eql(u8, name, "cortex-a57")) return .{ .midr = 0x411f_d070 };
        return null;
    }

    pub const known = "cortex-a53, cortex-a57";
};

pub const Config = struct {
    model: Model,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
};

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    /// The stack pointer not currently in `state.sp`.
    sp_el0: u64 = 0,
    sp_el1: u64 = 0,
    clock_hook: ?emu.engine.ClockHook = null,
    stop: ?Stop = null,
    redirect: bool = false,
    trace_events: ?emu.trace.EventSink = null,
    sleeping: enum { awake, wfi } = .awake,
    sleep_pc: u64 = 0,
    monitor: interp.Monitor = .{},
    /// Unaligned single accesses fault (SCTLR_EL1.A, or Device memory: the
    /// MMU off, as it is out of reset).
    unalign_trap: bool = true,
    exit_request: bool = false,
    last_retired: u64 = 0,

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        state: State,
        sp_el0: u64,
        sp_el1: u64,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u64,
        monitor: interp.Monitor,
        unalign_trap: bool,
        exit_request: bool,
        last_retired: u64,
    };

    pub fn saveCore(self: *const Cpu) Core {
        return .{
            .state = self.state,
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
        self.space.tlb.flush();
    }

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        self.* = .{ .space = space, .cfg = cfg };
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        gpa.destroy(self);
    }

    /// Reset at EL1h with every exception masked, at `entry` -- what QEMU's
    /// `-kernel` does for a bare ELF on `virt`.
    pub fn resetAt(self: *Cpu, entry: u64) ?Stop {
        self.state = .{};
        self.state.pc = entry;
        // QEMU's reset leaves Z set (its internal ZF is zero), as on A32.
        self.state.zf = 1;
        self.sp_el0 = 0;
        self.sp_el1 = 0;
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.unalign_trap = true;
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
        return self.state.el & lift.MODE_EL_MASK;
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        _ = self;
        return lift.translate(space, layout, at, m, max_insns, b);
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

    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        _ = self;
        _ = now;
        return null;
    }

    pub fn nextDue(self: *const Cpu) u64 {
        _ = self;
        return std.math.maxInt(u64);
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return .{ .wfi = self.sleep_pc };
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    /// No exception model yet: a fault stops the run.
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        _ = self;
        return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
    }

    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        _ = settle;
        self.last_retired = now;
        return null;
    }

    pub fn setClockHook(self: *Cpu, h: emu.engine.ClockHook) void {
        self.clock_hook = h;
    }

    pub fn clockSyncHelper() u64 {
        return @intFromEnum(HelperId.clock_sync);
    }

    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        return formatTrace(std.mem.asBytes(&self.state), 0, w, at);
    }

    /// The pinned A64 trace line (tests/firmware/oracle_a64.py): `pc x0-x30
    /// sp` in %016x, then `nzcv el daif spsel` in %x (NZCV as one nibble).
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        _ = flags;
        var st: State = .{};
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        try w.print("pc={x:0>16}", .{at});
        for (0..31) |i| try w.print(" x{d}={x:0>16}", .{ i, st.x[i] });
        const nzcv: u64 = (@as(u64, st.nf) << 3) | (@as(u64, st.zf) << 2) | (@as(u64, st.cf) << 1) | st.vf;
        try w.print(" sp={x:0>16} nzcv={x} el={x} daif={x} spsel={x}\n", .{ st.sp, nzcv, st.el, st.daif, st.spsel });
    }

    /// PSTATE as SPSR would hold it: NZCV, DAIF, EL and SP.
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
        _ = ctx;
        _ = source;
        _ = irq;
        _ = level;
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
        return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = raw } });
    }

    /// What A64-2 will take as an exception: for now, the run stops there.
    fn hNotYet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.stopWith(.{ .undefined_instruction = .{ .pc = args[0], .insn = 0 } });
    }

    fn hBrk(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.stopWith(.{ .bkpt = .{ .pc = args[0], .imm = @truncate(args[1]) } });
    }

    fn hWfi(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.sleeping = .wfi;
        self.sleep_pc = args[0];
        return 0;
    }

    /// MRS/MSR (args: encoding, value or pc, pc): A64-2.
    fn hSysreg(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.stopWith(.{ .undefined_instruction = .{ .pc = args[args.len - 1], .insn = 0 } });
    }

    fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        if (self.clock_hook) |h| h.func(h.ctx);
        return 0;
    }

    const helper_table = blk: {
        const impl = .{
            .undefined_insn = hUndefined,
            .svc = hNotYet,
            .hvc = hNotYet,
            .smc = hNotYet,
            .brk = hBrk,
            .wfi = hWfi,
            .mrs = hSysreg,
            .msr = hSysreg,
            .msr_pstate = hSysreg,
            .sys = hSysreg,
            .eret = hNotYet,
            .clock_sync = hClockSync,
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
