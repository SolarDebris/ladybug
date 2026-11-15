//! The MIPS32 CPU (MIPS32r2, as a 24Kc; PLAN.md M13): register state, the
//! engine interface, coprocessor 0 and -- as the steps land -- exceptions,
//! the TLB and interrupts.
//!
//! The user ISA (MIPS-1) and, from MIPS-2, kernel mode with the unmapped
//! segments -- KSEG0 and KSEG1 reach physical memory directly; KUSEG,
//! KSEG2 and KSEG3 wait for the TLB (MIPS-3) -- and the exception model:
//! the exceptions an instruction raises, address errors and bus errors,
//! the six hardware interrupt lines and the two software ones, and the
//! CP0 timer (Count/Compare on IP7). The CP0 registers read and write as
//! QEMU's 24Kc has them (tests/firmware/mips t_cp0).
//!
//! Count advances once every two instructions of the machine clock (the
//! 24Kc's CCRes is 2), so a run is as deterministic with the timer as
//! without it.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../ir.zig");
const interp = ir.interp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");

pub const HelperId = lift.HelperId;

/// The state the IR sees: the GPRs (r0 stays zero), HI and LO, the PC, and
/// a delay slot pending across a block boundary (`btarget`, `ds`; see
/// lift.zig).
pub const State = extern struct {
    r: [32]u32 = @splat(0),
    hi: u32 = 0,
    lo: u32 = 0,
    pc: u32 = 0,
    btarget: u32 = 0,
    /// 1 while the instruction at `pc` is a delay slot whose branch has
    /// retired and goes to `btarget`.
    ds: u32 = 0,
};

const layout = lift.Layout{
    .r = @offsetOf(State, "r"),
    .hi = @offsetOf(State, "hi"),
    .lo = @offsetOf(State, "lo"),
    .pc = @offsetOf(State, "pc"),
    .btarget = @offsetOf(State, "btarget"),
    .ds = @offsetOf(State, "ds"),
};

/// What differs between the cores ladybug models.
pub const Model = struct {
    /// PRId, Config1-3 and IntCtl, as QEMU reports them (Config0 is built
    /// from the byte order).
    prid: u32,
    config1: u32,
    config2: u32,
    config3: u32,
    intctl: u32,

    pub fn named(name: []const u8) ?Model {
        if (std.mem.eql(u8, name, "24kc")) return .{
            .prid = 0x0001_9300,
            // 16 TLB entries; 64-set 4-way 16-byte-line I and D caches;
            // no FPU (QEMU's default Malta core, the 24Kf, has FP set).
            .config1 = 0x9e19_0c8e,
            .config2 = 0x8000_0000,
            .config3 = 0,
            // IPTI = 7: the timer is on IP7.
            .intctl = 0xe000_0000,
        };
        return null;
    }

    pub const known = "24kc";
};

pub const Config = struct {
    model: Model,
    endian: std.builtin.Endian,
    /// RAM size, which QEMU's Malta boot stub leaves in a3.
    ram_size: u32 = 128 << 20,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
};

/// Coprocessor 0: the registers MIPS-1 keeps. MIPS-2 makes them behave.
pub const Cp0 = extern struct {
    index: u32 = 0,
    random: u32 = 0,
    entrylo0: u32 = 0,
    entrylo1: u32 = 0,
    context: u32 = 0,
    pagemask: u32 = 0,
    wired: u32 = 0,
    hwrena: u32 = 0,
    badvaddr: u32 = 0,
    /// Count at clock `count_clock`.
    count: u32 = 0,
    entryhi: u32 = 0,
    compare: u32 = 0,
    status: u32 = 0,
    intctl: u32 = 0,
    srsctl: u32 = 0,
    cause: u32 = 0,
    epc: u32 = 0,
    ebase: u32 = 0x8000_0000,
    config0: u32 = 0,
    userlocal: u32 = 0,
    errorepc: u32 = 0,
    desave: u32 = 0,
    lladdr: u32 = 0,
    count_clock: u64 = 0,
    /// The clock at which Count next equals Compare.
    timer_due: u64 = std.math.maxInt(u64),
    /// The hardware interrupt lines 0-5 (Cause.IP2-IP7), as devices drive
    /// them.
    ip_hw: u32 = 0,
};

/// Status bits.
pub const ST = struct {
    pub const ie: u32 = 1 << 0;
    pub const exl: u32 = 1 << 1;
    pub const erl: u32 = 1 << 2;
    pub const bev: u32 = 1 << 22;
    /// What MTC0 can change on a 24Kc (QEMU's CP0_Status_rw_bitmask).
    pub const writable: u32 = 0x1278_ff17;
};

/// Cause bits.
pub const CA = struct {
    pub const bd: u32 = 1 << 31;
    pub const ti: u32 = 1 << 30;
    pub const iv: u32 = 1 << 23;
    /// DC, IV, WP and the software interrupts IP1:0.
    pub const writable: u32 = 0x08c0_0300;
};

/// Cause.ExcCode values the CPU raises itself.
pub const Exc = struct {
    pub const int: u32 = 0;
    pub const adel: u32 = 4;
    pub const ades: u32 = 5;
    pub const ibe: u32 = 6;
    pub const dbe: u32 = 7;
};

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    cp0: Cp0 = .{},
    clock_hook: ?emu.engine.ClockHook = null,
    stop: ?Stop = null,
    redirect: bool = false,
    trace_events: ?emu.trace.EventSink = null,
    sleeping: enum { awake, wait } = .awake,
    sleep_pc: u64 = 0,
    monitor: interp.Monitor = .{},
    /// MIPS faults every misaligned access (the lifter marks them), so
    /// the runtime flag is never needed.
    unalign_trap: bool = true,
    exit_request: bool = false,
    last_retired: u64 = 0,

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        state: State,
        cp0: Cp0,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u64,
        monitor: interp.Monitor,
        exit_request: bool,
        last_retired: u64,
    };

    pub fn saveCore(self: *const Cpu) Core {
        return .{
            .state = self.state,
            .cp0 = self.cp0,
            .sleeping = self.sleeping,
            .sleep_pc = self.sleep_pc,
            .monitor = self.monitor,
            .exit_request = self.exit_request,
            .last_retired = self.last_retired,
        };
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        self.state = c.state;
        self.cp0 = c.cp0;
        self.sleeping = c.sleeping;
        self.sleep_pc = c.sleep_pc;
        self.monitor = c.monitor;
        self.exit_request = c.exit_request;
        self.last_retired = c.last_retired;
        self.stop = null;
        self.redirect = false;
        self.space.tlb.flush();
    }

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        self.* = .{ .space = space, .cfg = cfg };
        space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe };
        space.tlb.flush();
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.space.mmu) |m| if (m.ctx == @as(*anyopaque, self)) {
            self.space.mmu = null;
        };
        gpa.destroy(self);
    }

    /// Start at `entry` as QEMU's Malta does after its boot stub (at
    /// 0xbfc00000) has run for a `-kernel` ELF: kernel mode with BEV set,
    /// a0 = 2 (argc), a1/a2 = argv/envp of the PROM environment at
    /// physical 0x2000, a3 = the RAM size, t9 = the entry, and what the
    /// stub leaves in k0, k1, sp and ra.
    pub fn resetAt(self: *Cpu, entry: u64) ?Stop {
        self.state = .{};
        const r = &self.state.r;
        r[4] = 2;
        r[5] = 0x8000_2000;
        r[6] = 0x8000_2008;
        r[7] = self.cfg.ram_size;
        r[25] = @truncate(entry);
        // The stub's last load into k0 reads the same bytes either way.
        r[26] = if (self.cfg.endian == .big) 0x0b0b_0a0a else 0x0a0a_0b0b;
        r[27] = 0xbbe0_0cfc;
        r[29] = 0x8000_1fc0;
        r[31] = 0xbfc0_066c;
        self.state.pc = @truncate(entry);
        self.cp0 = .{};
        self.cp0.status = ST.bev;
        self.cp0.config0 = self.config0();
        self.cp0.intctl = self.cfg.model.intctl;
        self.timerUpdate(0);
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.space.tlb.flush();
        return null;
    }

    /// Config0: M (Config1 follows), BE, AR = 1 (Release 2), MT = 1
    /// (standard TLB), K0 = 2 (uncached) out of reset.
    fn config0(self: *const Cpu) u32 {
        const be: u32 = if (self.cfg.endian == .big) 1 << 15 else 0;
        return (1 << 31) | be | (1 << 10) | (1 << 7) | 2;
    }

    // -- address translation ---------------------------------------------------

    /// KSEG0 (0x80000000) and KSEG1 (0xa0000000) are the low 512 MiB of
    /// physical memory; KUSEG, KSEG2 and KSEG3 go through the TLB (MIPS-3).
    fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        _ = ctx;
        _ = kind;
        _ = unpriv;
        const a: u32 = @truncate(va);
        if (a >= 0x8000_0000 and a < 0xc000_0000) return a & 0x1fff_ffff;
        return error.Translation;
    }

    fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        return mmuTranslate(ctx, page, kind, false) catch null;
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
        .{ @offsetOf(State, "pc"), 4 },
        .{ @offsetOf(State, "ds"), 4 },
    };

    /// A stop at an instruction in a delay slot leaves its branch's target
    /// pending (the branch wrote `btarget` before it).
    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        self.state.pc = @truncate(at);
        self.state.ds = if (extra & lift.EXTRA_DELAY_SLOT != 0) 1 else 0;
    }

    pub fn mode(self: *Cpu) u64 {
        return self.state.ds & lift.MODE_DS;
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        return lift.translate(space, layout, .{ .endian = self.cfg.endian }, at, m, max_insns, b);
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

    /// While waiting: when the timer will wake the core, if its
    /// interrupt could be taken then.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        _ = now;
        const c = &self.cp0;
        if (c.status & 0x8000 == 0 or !self.interruptsEnabled()) return null;
        if (c.timer_due == std.math.maxInt(u64)) return null;
        return c.timer_due;
    }

    /// The soonest clock at which the core has something to do by itself,
    /// so a superblock trace is not run past it.
    pub fn nextDue(self: *const Cpu) u64 {
        return self.cp0.timer_due;
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return .{ .wfi = self.sleep_pc };
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    /// A fetch, load or store failed: an Address Error (misaligned, or a
    /// mapped segment with no TLB yet), or a Bus Error -- or a stop, with
    /// --stop-on-fault. The engine has put the CPU on the instruction,
    /// with `ds` saying whether it is in a delay slot.
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        if (self.cfg.stop_on_fault) {
            return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        const store = f.kind == .write;
        const code: u32 = switch (f.err) {
            error.Unaligned, error.Translation => if (store) Exc.ades else Exc.adel,
            else => if (f.kind == .fetch) Exc.ibe else Exc.dbe,
        };
        const bad: ?u32 = if (code == Exc.ibe or code == Exc.dbe) null else @truncate(f.va);
        self.logFault(switch (code) {
            Exc.adel => "address error (load or fetch)",
            Exc.ades => "address error (store)",
            Exc.ibe => "bus error (fetch)",
            else => "bus error (data)",
        }, f.pc, 0);
        self.takeException(code, @truncate(f.pc), self.state.ds != 0, bad);
        return null;
    }

    /// Between blocks: the timer, then an interrupt the core would take.
    /// A pending one wakes WAIT only when it would be taken, as QEMU's
    /// pre-Release 6 cores do.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        self.timerUpdate(now);
        if (self.pendingIp() & self.cp0.status & 0xff00 != 0 and self.interruptsEnabled()) {
            settle.run();
            self.sleeping = .awake;
            self.takeException(Exc.int, self.state.pc, self.state.ds != 0, null);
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
        return formatTrace(std.mem.asBytes(&self.state), 0, w, at);
    }

    pub fn traceFlags(self: *const Cpu) u32 {
        _ = self;
        return 0;
    }

    /// The pinned MIPS trace line (tests/firmware/oracle_mips.py): `pc
    /// r1-r31 hi lo`, each %08x.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        _ = flags;
        var st: State = .{};
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
        for (1..32) |i| try w.print(" r{d}={x:0>8}", .{ i, st.r[i] });
        try w.print(" hi={x:0>8} lo={x:0>8}\n", .{ st.hi, st.lo });
    }

    /// CP0 Status, the register a debugger shows beside the GPRs.
    pub fn status(self: *const Cpu) u64 {
        return self.cp0.status;
    }

    pub fn regSink(self: *Cpu) emu.inject.RegSink {
        return .{ .ctx = self, .set = regSet };
    }

    fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (reg > 0 and reg < 32) self.state.r[reg] = @truncate(value);
    }

    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    /// The six hardware interrupt lines, 0-5, are Cause.IP2-IP7.
    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        if (irq > 5) return;
        const bit = @as(u32, 1) << @intCast(irq);
        const was = self.cp0.ip_hw;
        if (level) self.cp0.ip_hw |= bit else self.cp0.ip_hw &= ~bit;
        if (self.cp0.ip_hw != was) self.exit_request = true;
    }

    // -- the exception model ---------------------------------------------------

    fn interruptsEnabled(self: *const Cpu) bool {
        const st = self.cp0.status;
        return st & ST.ie != 0 and st & (ST.exl | ST.erl) == 0;
    }

    /// Cause.IP7:0 as software reads it: the software bits, the hardware
    /// lines, and the timer on IP7 (IntCtl.IPTI).
    fn pendingIp(self: *const Cpu) u32 {
        const c = &self.cp0;
        var ip = (c.cause & 0x300) | (c.ip_hw << 10);
        if (c.cause & CA.ti != 0) ip |= 0x8000;
        return ip;
    }

    /// Take exception `code` at the instruction `at` (`bd`: in a delay
    /// slot, whose branch is at `at` - 4): EPC and Cause.BD unless EXL is
    /// already set, Cause.ExcCode, BadVAddr for an address error, EXL,
    /// and on to the vector -- 0x180 from EBase, or from 0xbfc00200 while
    /// BEV is set; an interrupt with Cause.IV at 0x200.
    fn takeException(self: *Cpu, code: u32, at: u32, bd: bool, badvaddr: ?u32) void {
        const c = &self.cp0;
        if (c.status & ST.exl == 0) {
            c.epc = if (bd) at -% 4 else at;
            if (bd) c.cause |= CA.bd else c.cause &= ~CA.bd;
        }
        c.cause = (c.cause & ~@as(u32, 0x3000_007c)) | (code << 2);
        if (badvaddr) |v| c.badvaddr = v;
        c.status |= ST.exl;
        const base: u32 = if (c.status & ST.bev != 0) 0xbfc0_0200 else c.ebase & 0xffff_f000;
        const offset: u32 = if (code == Exc.int and c.cause & CA.iv != 0) 0x200 else 0x180;
        self.state.pc = base +% offset;
        self.state.ds = 0;
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = code, .from = at, .to = self.state.pc });
    }

    // -- the timer ---------------------------------------------------------------

    fn countAt(self: *const Cpu, now: u64) u32 {
        const c = &self.cp0;
        return c.count +% @as(u32, @truncate((now -% c.count_clock) >> 1));
    }

    /// Cause.TI once Count has reached Compare, and when it next will.
    fn timerUpdate(self: *Cpu, now: u64) void {
        const c = &self.cp0;
        if (now >= c.timer_due) {
            c.cause |= CA.ti;
            c.timer_due +|= 1 << 33;
        }
    }

    /// Count or Compare changed at `now`: when Count next equals Compare.
    fn timerReschedule(self: *Cpu, now: u64) void {
        const c = &self.cp0;
        var due = c.count_clock +% 2 * @as(u64, c.compare -% c.count);
        while (due <= now) due += 1 << 33;
        c.timer_due = due;
    }

    // -- coprocessor 0 ------------------------------------------------------

    fn cp0Read(self: *Cpu, sel: u32) u32 {
        const c = &self.cp0;
        return switch (sel) {
            0 << 3 => c.index,
            1 << 3 => c.random,
            2 << 3 => c.entrylo0,
            3 << 3 => c.entrylo1,
            4 << 3 => c.context,
            4 << 3 | 2 => c.userlocal,
            5 << 3 => c.pagemask,
            6 << 3 => c.wired,
            7 << 3 => c.hwrena,
            8 << 3 => c.badvaddr,
            9 << 3 => self.countAt(self.last_retired),
            10 << 3 => c.entryhi,
            11 << 3 => c.compare,
            12 << 3 => c.status,
            12 << 3 | 1 => c.intctl,
            12 << 3 | 2 => c.srsctl,
            13 << 3 => (c.cause & ~@as(u32, 0xfc00)) | (self.pendingIp() & 0xfc00),
            14 << 3 => c.epc,
            15 << 3 => self.cfg.model.prid,
            15 << 3 | 1 => c.ebase,
            16 << 3 => c.config0,
            16 << 3 | 1 => self.cfg.model.config1,
            16 << 3 | 2 => self.cfg.model.config2,
            16 << 3 | 3 => self.cfg.model.config3,
            17 << 3 => c.lladdr,
            30 << 3 => c.errorepc,
            31 << 3 => c.desave,
            else => 0,
        };
    }

    fn cp0Write(self: *Cpu, sel: u32, v: u32) void {
        const c = &self.cp0;
        switch (sel) {
            0 << 3 => c.index = v,
            2 << 3 => c.entrylo0 = v,
            3 << 3 => c.entrylo1 = v,
            4 << 3 => c.context = v,
            4 << 3 | 2 => c.userlocal = v,
            5 << 3 => c.pagemask = v,
            6 << 3 => c.wired = v,
            7 << 3 => c.hwrena = v,
            9 << 3 => {
                c.count = v;
                c.count_clock = self.last_retired;
                self.timerReschedule(self.last_retired);
            },
            10 << 3 => c.entryhi = v,
            11 << 3 => {
                // Writing Compare acknowledges the timer.
                c.compare = v;
                c.cause &= ~CA.ti;
                self.timerReschedule(self.last_retired);
            },
            12 << 3 => c.status = (c.status & ~ST.writable) | (v & ST.writable),
            // IntCtl.VS; vectored interrupts are not implemented (Config3).
            12 << 3 | 1 => c.intctl = (c.intctl & ~@as(u32, 0x3e0)) | (v & 0x3e0),
            13 << 3 => c.cause = (c.cause & ~CA.writable) | (v & CA.writable),
            14 << 3 => c.epc = v,
            15 << 3 | 1 => c.ebase = 0x8000_0000 | (v & 0x3fff_f000),
            16 << 3 => c.config0 = (c.config0 & ~@as(u32, 7)) | (v & 7),
            30 << 3 => c.errorepc = v,
            31 << 3 => c.desave = v,
            else => {},
        }
    }

    // -- helpers ---------------------------------------------------------------

    fn from(ctx: ?*anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
        self.stop = s;
        return interp.HelperError.Stop;
    }

    fn logFault(self: *Cpu, what: []const u8, at: u64, word: u32) void {
        if (self.cfg.fault_log) |w| {
            w.print("fault: {s} at pc=0x{x:0>8} (insn 0x{x:0>8})\n", .{ what, at, word }) catch {};
            w.flush() catch {};
        }
    }

    /// The exceptions the lifter raises, taken -- or, with
    /// --stop-on-fault, a stop: BREAK as a breakpoint, the rest as
    /// undefined.
    fn hException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const code: u32 = @truncate(args[1]);
        const word: u32 = @truncate(args[2]);
        const bd = args[3] != 0;
        if (code != lift.Exc.bp and code != lift.Exc.sys) self.logFault(switch (code) {
            lift.Exc.sys => "syscall",
            lift.Exc.ri => "reserved instruction",
            lift.Exc.cpu => "coprocessor unusable",
            lift.Exc.ov => "integer overflow",
            lift.Exc.tr => "trap",
            else => "exception",
        }, at, word);
        if (self.cfg.stop_on_fault) {
            if (code == lift.Exc.bp) return self.stopWith(.{ .bkpt = .{ .pc = at, .imm = (word >> 6) & 0xfffff } });
            return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = word } });
        }
        self.takeException(code, @truncate(at), bd, null);
        // Coprocessor Unusable names the unit in Cause.CE.
        if (code == lift.Exc.cpu) self.cp0.cause |= ((word >> 26) & 3) << 28;
        self.redirect = true;
        return interp.HelperError.Stop;
    }

    fn hMfc0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return self.cp0Read(@truncate(args[0]));
    }

    fn hMtc0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.cp0Write(@truncate(args[0]), @truncate(args[1]));
        return 0;
    }

    /// TLBR, TLBWI, TLBWR, TLBP (MIPS-3), ERET, WAIT, DI and EI.
    fn hCop0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const op: u32 = @truncate(args[0]);
        const at = args[1];
        const c = &self.cp0;
        switch (op) {
            24 => {
                // ERET: from ErrorEPC if ERL, else EPC; LLbit cleared.
                if (c.status & ST.erl != 0) {
                    self.state.pc = c.errorepc;
                    c.status &= ~ST.erl;
                } else {
                    self.state.pc = c.epc;
                    c.status &= ~ST.exl;
                }
                self.state.ds = 0;
                self.monitor.clear();
                return 0;
            },
            32 => {
                self.sleeping = .wait;
                self.sleep_pc = at;
                return 0;
            },
            0x100, 0x101 => {
                // DI, EI: the old Status.
                const old = c.status;
                if (op == 0x101) c.status |= ST.ie else c.status &= ~ST.ie;
                return old;
            },
            else => {
                self.logFault("tlb instruction", at, op);
                return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = op } });
            },
        }
    }

    /// RDHWR: CPUNum (0), SYNCI_Step (1), CC (2), CCRes (3), and
    /// UserLocal (29). Kernel mode reads them whatever HWREna says.
    fn hRdhwr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const word: u32 = @truncate(args[1]);
        return switch ((word >> 11) & 0x1f) {
            0 => 0,
            1 => 32,
            2 => self.cp0.count,
            3 => 2,
            29 => self.cp0.userlocal,
            else => self.stopWith(.{ .undefined_instruction = .{ .pc = args[0], .insn = word } }),
        };
    }

    fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        if (self.clock_hook) |h| h.func(h.ctx);
        return 0;
    }

    const helper_table = blk: {
        const impl = .{
            .exception = hException,
            .mfc0 = hMfc0,
            .mtc0 = hMtc0,
            .cop0 = hCop0,
            .clock_sync = hClockSync,
            .rdhwr = hRdhwr,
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
