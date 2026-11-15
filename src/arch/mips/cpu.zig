//! The MIPS32 CPU (MIPS32r2, as a 24Kc; PLAN.md M13): register state, the
//! engine interface, coprocessor 0 and -- as the steps land -- exceptions,
//! the TLB and interrupts.
//!
//! MIPS-1 (this step) is the user ISA in kernel mode with the unmapped
//! segments: KSEG0 and KSEG1 reach physical memory directly, everything
//! else is not mapped yet. Exceptions (SYSCALL, BREAK, traps, overflow,
//! reserved instructions, address errors) stop the run with a reason, as
//! do the TLB instructions; CP0 holds its registers and ERET, DI/EI and
//! WAIT work, so bare-metal start-up code runs.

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
    /// PRId, as QEMU reports it.
    prid: u32,

    pub fn named(name: []const u8) ?Model {
        if (std.mem.eql(u8, name, "24kc")) return .{ .prid = 0x0001_9300 };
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
};

/// Status bits.
pub const ST = struct {
    pub const ie: u32 = 1 << 0;
    pub const exl: u32 = 1 << 1;
    pub const erl: u32 = 1 << 2;
    pub const bev: u32 = 1 << 22;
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
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.space.tlb.flush();
        return null;
    }

    /// Config0: M (Config1 follows), BE, MT = standard TLB, K0 = 2
    /// (uncached) out of reset.
    fn config0(self: *const Cpu) u32 {
        const be: u32 = if (self.cfg.endian == .big) 1 << 15 else 0;
        return (1 << 31) | be | (1 << 7) | 2;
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

    /// No exception model yet (MIPS-2): a fault stops the run.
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

    /// The six hardware interrupt lines: MIPS-2.
    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = ctx;
        _ = source;
        _ = irq;
        _ = level;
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
            9 << 3 => c.count,
            10 << 3 => c.entryhi,
            11 << 3 => c.compare,
            12 << 3 => c.status,
            12 << 3 | 1 => c.intctl,
            12 << 3 | 2 => c.srsctl,
            13 << 3 => c.cause,
            14 << 3 => c.epc,
            15 << 3 => self.cfg.model.prid,
            15 << 3 | 1 => c.ebase,
            16 << 3 => c.config0,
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
            9 << 3 => c.count = v,
            10 << 3 => c.entryhi = v,
            11 << 3 => c.compare = v,
            12 << 3 => c.status = v,
            12 << 3 | 1 => c.intctl = v,
            12 << 3 | 2 => c.srsctl = v,
            13 << 3 => c.cause = (c.cause & ~@as(u32, 0x300)) | (v & 0x300),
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

    /// The exceptions the lifter raises. MIPS-2 takes them; for now BREAK
    /// is a breakpoint stop and the rest stop as undefined.
    fn hException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const code: u32 = @truncate(args[1]);
        const word: u32 = @truncate(args[2]);
        if (code == lift.Exc.bp) return self.stopWith(.{ .bkpt = .{ .pc = at, .imm = (word >> 6) & 0xfffff } });
        self.logFault(switch (code) {
            lift.Exc.sys => "syscall",
            lift.Exc.ri => "reserved instruction",
            lift.Exc.cpu => "coprocessor unusable",
            lift.Exc.ov => "integer overflow",
            lift.Exc.tr => "trap",
            else => "exception",
        }, at, word);
        return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = word } });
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
