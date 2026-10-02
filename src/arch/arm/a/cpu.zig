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
    .sp_align = false,
};

pub const MODE_USR: u5 = 0x10;
pub const MODE_FIQ: u5 = 0x11;
pub const MODE_IRQ: u5 = 0x12;
pub const MODE_SVC: u5 = 0x13;
pub const MODE_ABT: u5 = 0x17;
pub const MODE_UND: u5 = 0x1b;
pub const MODE_SYS: u5 = 0x1f;

const CTL_T: u32 = 1 << 5;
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

    pub fn named(name: []const u8) ?Model {
        const eql = std.ascii.eqlIgnoreCase;
        if (eql(name, "arm926") or eql(name, "arm926ej-s")) return .{ .arch = .v5te, .midr = 0x4106_9265, .ctr = 0x1dd2_0d2 };
        if (eql(name, "arm7tdmi")) return .{ .arch = .v4t, .midr = 0x4107_0700 };
        if (eql(name, "arm946") or eql(name, "arm946e-s")) return .{ .arch = .v5te, .midr = 0x4105_9461, .ctr = 0x0f00_4006 };
        return null;
    }

    pub const known = "arm7tdmi, arm926, arm946";
};

pub const Config = struct {
    model: Model,
    /// Where the vectors are with SCTLR.V clear (0) -- or 0xffff0000 set.
    high_vectors: bool = false,
    /// The interrupt controller, if the machine has one in the core.
    vic_base: ?u32 = null,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
    semihosting: bool = false,
};

/// Bank indices: User/System share one.
fn bankOf(mode: u5) usize {
    return switch (mode) {
        MODE_FIQ => 1,
        MODE_IRQ => 2,
        MODE_SVC => 3,
        MODE_ABT => 4,
        MODE_UND => 5,
        else => 0,
    };
}

fn validMode(mode: u5) bool {
    return switch (mode) {
        MODE_USR, MODE_FIQ, MODE_IRQ, MODE_SVC, MODE_ABT, MODE_UND, MODE_SYS => true,
        else => false,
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
    vic: ?*vic_mod.Vic = null,
    stop: ?Stop = null,
    redirect: bool = false,
    /// Exception entry and return, for the binary trace (`emu.trace`).
    trace_events: ?emu.trace.EventSink = null,
    sleeping: enum { awake, wfi, idle } = .awake,
    sleep_pc: u32 = 0,
    /// The local exclusive monitor (LDREX/STREX), which the interpreter's
    /// exclusive ops use; taking or returning from an exception clears it.
    monitor: interp.Monitor = .{},
    /// SCTLR.A, as a live flag for the interpreter.
    unalign_trap: bool = false,
    exit_request: bool = false,
    last_retired: u64 = 0,

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures (the M profile's `Core`).
    ///
    /// `stop` and `redirect` are not in it: both are set and consumed
    /// inside one `run` -- a helper raises them and the engine reads them
    /// before the next block -- so a snapshot, which is taken between
    /// blocks, never has one pending. `restoreCore` clears them.
    pub const Core = struct {
        state: State,
        bank: Banks,
        sctlr: u32,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u32,
        monitor: interp.Monitor,
        unalign_trap: bool,
        exit_request: bool,
        last_retired: u64,
        /// The VIC's registers (its `notify` is the core's own).
        vic: ?[@sizeOf(vic_mod.Vic)]u8,
    };

    pub fn saveCore(self: *const Cpu) Core {
        var c = Core{
            .state = self.state,
            .bank = self.bank,
            .sctlr = self.sctlr,
            .sleeping = self.sleeping,
            .sleep_pc = self.sleep_pc,
            .monitor = self.monitor,
            .unalign_trap = self.unalign_trap,
            .exit_request = self.exit_request,
            .last_retired = self.last_retired,
            .vic = null,
        };
        if (self.vic) |v| {
            var copy = v.*;
            copy.notify = undefined;
            c.vic = std.mem.toBytes(copy);
        }
        return c;
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        self.state = c.state;
        self.bank = c.bank;
        self.sctlr = c.sctlr;
        self.sleeping = c.sleeping;
        self.sleep_pc = c.sleep_pc;
        self.monitor = c.monitor;
        self.unalign_trap = c.unalign_trap;
        self.exit_request = c.exit_request;
        self.last_retired = c.last_retired;
        self.stop = null;
        self.redirect = false;
        if (self.vic) |v| if (c.vic) |bytes| {
            const notify = v.notify;
            v.* = std.mem.bytesToValue(vic_mod.Vic, &bytes);
            v.notify = notify;
        };
    }

    pub const Banks = struct {
        sp: [6]u32 = @splat(0),
        lr: [6]u32 = @splat(0),
        spsr: [6]u32 = @splat(0),
        r8_usr: [5]u32 = @splat(0),
        r8_fiq: [5]u32 = @splat(0),
    };

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        errdefer gpa.destroy(self);
        self.* = .{ .space = space, .cfg = cfg };
        if (cfg.vic_base) |base| {
            self.vic = try vic_mod.Vic.create(gpa, space, base, .{ .ctx = self, .func = vicLines });
        }
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.vic) |v| v.destroy(gpa);
        gpa.destroy(self);
    }

    /// Reset into SVC mode with IRQ, FIQ and aborts masked, at `entry` (the
    /// image's entry point for a bare-metal boot) -- QEMU's -kernel ELF.
    pub fn resetAt(self: *Cpu, entry: u32) ?Stop {
        self.state = .{};
        self.bank = .{};
        self.sctlr = if (self.cfg.high_vectors) 1 << 13 else 0;
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.state.ctl = MODE_SVC | CTL_A | CTL_I | CTL_F;
        // QEMU's reset leaves Z set (its internal ZF is zero).
        self.state.zf = 1;
        self.state.r[15] = entry & ~@as(u32, 1);
        if (entry & 1 != 0) self.state.ctl |= CTL_T;
        self.syncUnalign();
        if (self.vic) |v| v.reset();
        return null;
    }

    // -- engine interface --------------------------------------------------

    pub fn stateBytes(self: *Cpu) []u8 {
        return std.mem.asBytes(&self.state);
    }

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
        return m;
    }

    fn thumbProfile(self: *const Cpu) decode.Profile {
        return switch (self.cfg.model.arch) {
            .v4t => .a_v4t,
            .v5te => .a_v5te,
            .v7a => .v7em, // until Thumb-2 on the A profile is gated properly
        };
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        return lift.translate(space, .{ .profile = self.thumbProfile(), .layout = layout, .a_arch = self.cfg.model.arch }, @truncate(at), m, max_insns, b);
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

    fn syncUnalign(self: *Cpu) void {
        self.unalign_trap = self.sctlr & 2 != 0;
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

    pub fn sleepStop(self: *Cpu) Stop {
        return if (self.sleeping == .wfi) .{ .wfi = self.sleep_pc } else .{ .halt = self.sleep_pc };
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    // -- CPSR and the banks ------------------------------------------------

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
            self.bank.lr[ob] = s.r[14];
            self.bank.spsr[ob] = s.spsr;
            if (old == MODE_FIQ) {
                @memcpy(&self.bank.r8_fiq, s.r[8..13]);
                @memcpy(s.r[8..13], &self.bank.r8_usr);
            } else if (new == MODE_FIQ) {
                @memcpy(&self.bank.r8_usr, s.r[8..13]);
                @memcpy(s.r[8..13], &self.bank.r8_fiq);
            }
            s.r[13] = self.bank.sp[nb];
            s.r[14] = self.bank.lr[nb];
            s.spsr = if (nb == 0) 0 else self.bank.spsr[nb];
        }
        s.ctl = (s.ctl & ~@as(u32, 0x1f)) | new;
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
        if (!privileged) return;
        if (mask & 4 != 0 and self.cfg.model.arch == .v7a) s.ge = (v >> 16) & 0xf;
        if (mask & 2 != 0) {
            if (allow_t) s.itstate = (s.itstate & 3) | (((v >> 10) & 0x3f) << 2);
            if (self.cfg.model.arch == .v7a) s.ctl = (s.ctl & ~@as(u32, 0x300)) | (v & 0x300);
        }
        if (mask & 1 != 0) {
            const t_bit = if (allow_t) v & CTL_T else s.ctl & CTL_T;
            s.ctl = (s.ctl & ~@as(u32, 0xe0)) | (v & 0xc0) | t_bit;
            const m: u5 = @truncate(v);
            if (validMode(m)) self.setMode(m);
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
        s.ctl |= CTL_I;
        if (e == .fiq or e == .reset) s.ctl |= CTL_F;
        if (self.cfg.model.arch == .v7a and (e == .pabt or e == .dabt or e == .irq or e == .fiq)) s.ctl |= CTL_A;
        s.itstate = 0;
        self.monitor.clear();
        const base: u32 = if (self.sctlr & (1 << 13) != 0) 0xffff_0000 else 0;
        s.r[15] = base + @as(u32, @intFromEnum(e)) * 4;
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = @intFromEnum(e), .from = lr, .to = s.r[15] });
    }

    /// An exception raised inside a helper at the instruction `at`: taken,
    /// or a stop.
    fn raise(self: *Cpu, e: Exception, lr: u32, at: u32, why: Stop) interp.HelperError!u64 {
        self.logFault(e, at);
        if (self.cfg.stop_on_fault) return self.stopWith(why);
        self.takeException(e, lr);
        self.redirect = true;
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
        if (f.kind == .fetch) {
            self.logFault(.pabt, at);
            self.takeException(.pabt, at +% 4);
        } else {
            self.logFault(.dabt, at);
            self.takeException(.dabt, at +% 8);
        }
        return null;
    }

    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        const s = &self.state;
        const irq = if (self.vic) |v| v.irqOut() else false;
        const fiq = if (self.vic) |v| v.fiqOut() else false;
        if (fiq and s.ctl & CTL_F == 0) {
            settle.run(); // the entry reads the CPSR and banks registers
            self.takeException(.fiq, s.r[15] +% 4);
        } else if (irq and s.ctl & CTL_I == 0) {
            settle.run();
            self.takeException(.irq, s.r[15] +% 4);
        } else if (self.sleeping != .awake and (irq or fiq)) {
            self.sleeping = .awake; // masked, but WFI still wakes
        }
        return null;
    }

    fn vicLines(ctx: ?*anyopaque) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        self.exit_request = true;
    }

    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        return formatTrace(std.mem.asBytes(&self.state), 0, w, at);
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
    }

    // -- helpers -------------------------------------------------------------

    fn from(ctx: ?*anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
        self.stop = s;
        return interp.HelperError.Stop;
    }

    /// BXWritePC: bit 0 picks the instruction set.
    fn bxWritePc(self: *Cpu, target: u32) void {
        if (target & 1 != 0) {
            self.state.ctl |= CTL_T;
            self.state.r[15] = target & ~@as(u32, 1);
        } else {
            self.state.ctl &= ~CTL_T;
            self.state.r[15] = target & ~@as(u32, 3);
        }
    }

    fn hBxWritePc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        from(ctx).bxWritePc(@truncate(args[0]));
        return 0;
    }

    fn hExcReturn(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const target: u32 = @truncate(args[0]);
        if (bankOf(self.curMode()) == 0) {
            // No SPSR in User/System mode: UNPREDICTABLE; a plain branch.
            self.state.r[15] = target & ~@as(u32, if (self.thumb()) 1 else 3);
            return 0;
        }
        const old_mode = self.curMode();
        self.writeCpsr(self.state.spsr, 0xf, true);
        self.state.r[15] = target & ~@as(u32, if (self.thumb()) 1 else 3);
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_return, .number = old_mode, .from = target, .to = self.state.r[15] });
        return 0;
    }

    fn hUndefined(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const raw: u32 = @truncate(args[1]);
        const len: u32 = if (!self.thumb()) 4 else if (raw > 0xffff) 4 else 2;
        return self.raise(.undef, at +% len, at, .{ .undefined_instruction = .{ .pc = at, .insn = raw } });
    }

    fn hSvc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        _ = args;
        // r15 already holds the next instruction: the return address.
        self.takeException(.svc, self.state.r[15]);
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
        // A branch to itself with interrupts that can come: keep running.
        if (self.vic != null and self.state.ctl & CTL_I == 0) return 0;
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
        if (bankOf(m) == 0) return self.state.r[r];
        return if (r == 13) self.bank.sp[0] else self.bank.lr[0];
    }

    fn hUserSet(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const r: usize = @intCast(args[0]);
        const v: u32 = @truncate(args[1]);
        const m = self.curMode();
        if (r <= 12) {
            if (m == MODE_FIQ and r >= 8) self.bank.r8_usr[r - 8] = v else self.state.r[r] = v;
        } else if (bankOf(m) == 0) {
            self.state.r[r] = v;
        } else if (r == 13) self.bank.sp[0] = v else self.bank.lr[0] = v;
        return 0;
    }

    fn hPsrRead(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] == 1) return self.state.spsr;
        // MRS reads CPSR without the execution state bits (T, IT).
        return self.cpsr() & ~@as(u32, 0x0600_fc20);
    }

    fn hPsrWrite(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const mask: u4 = @truncate(args[1]);
        const v: u32 = @truncate(args[2]);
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
        if ((enc >> 16) & 0xf != 15) return self.undefAt(at);
        const crn = (enc >> 8) & 0xf;
        const crm = (enc >> 4) & 0xf;
        const op2 = enc & 7;
        return switch (crn) {
            0 => switch (op2) {
                1 => self.cfg.model.ctr,
                else => if (crm == 0) self.cfg.model.midr else 0,
            },
            1 => self.sctlr,
            // Test-and-clean the data cache: always clean (Z set in APSR).
            7 => if (crm == 10 or crm == 14) @as(u64, 1 << 30) else 0,
            else => 0,
        };
    }

    fn hCpWrite(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const enc: u32 = @truncate(args[0]);
        const v: u32 = @truncate(args[1]);
        const at: u32 = @truncate(args[2]);
        if ((enc >> 16) & 0xf != 15) return self.undefAt(at);
        const crn = (enc >> 8) & 0xf;
        const crm = (enc >> 4) & 0xf;
        const op2 = enc & 7;
        switch (crn) {
            1 => {
                // ARM926: V (13), I (12), R/S (9:8), B (7), C (2), A (1), M (0).
                self.sctlr = v & 0x0000_3387;
                self.syncUnalign();
            },
            7 => if (crm == 0 and op2 == 4) {
                self.sleeping = .wfi; // wait for interrupt
                self.sleep_pc = at;
            },
            else => {},
        }
        return 0;
    }

    fn undefAt(self: *Cpu, at: u32) interp.HelperError!u64 {
        self.state.r[15] = at;
        const len: u32 = if (self.thumb()) 2 else 4;
        return self.raise(.undef, at +% len, at, .{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
    }

    /// Helpers only the M profile has: an A-profile block never calls them.
    fn hNotA(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        return self.stopWith(.{ .lifter_error = self.state.r[15] });
    }

    const helper_table = blk: {
        const impl = .{
            .bx_write_pc = hBxWritePc,
            .undefined_insn = hUndefined,
            .svc = hSvc,
            .wfi = hWfi,
            .idle = hIdle,
            .bkpt = hBkpt,
            .mrs = hNotA,
            .msr = hNotA,
            .cps = hNotA,
            .div0 = hDiv0,
            .fp_check = hNotA,
            .vmrs = hNotA,
            .vmsr = hNotA,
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
            .cp_read = hCpRead,
            .cp_write = hCpWrite,
            .psr_read = hPsrRead,
            .psr_write = hPsrWrite,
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
