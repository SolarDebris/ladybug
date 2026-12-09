//! The MIPS32 CPU (MIPS32r2, as a 24Kc; PLAN.md M13): register state, the
//! engine interface, coprocessor 0 and -- as the steps land -- exceptions,
//! the TLB and interrupts.
//!
//! The user ISA (MIPS-1); kernel, supervisor and user mode over the
//! segments -- KSEG0 and KSEG1 reach physical memory directly, KUSEG
//! (unmapped while ERL is set), KSEG2 and KSEG3 go through the 16-entry
//! TLB (MIPS-3, tlb.zig) -- and the exception model (MIPS-2):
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
const tlb_mod = @import("tlb.zig");

pub const HelperId = lift.HelperId;

/// The state the IR sees: the GPRs (r0 stays zero), HI and LO, the PC, and
/// a delay slot pending across a block boundary (`btarget`, `ds`; see
/// lift.zig).
pub const State = extern struct {
    r: [32]u32 = @splat(0),
    hi: u32 = 0,
    lo: u32 = 0,
    /// With the ISA mode in bit 0: set in MIPS16e code.
    pc: u32 = 0,
    btarget: u32 = 0,
    /// Nonzero while the instruction at `pc` is a delay slot whose branch
    /// has retired and goes to `btarget`: `lift.EXTRA_DELAY_SLOT`, with
    /// `lift.EXTRA_DS16` if the branch was a 16-bit MIPS16 jump.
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
    /// Time. The machine clock ticks once an instruction (plus whatever is
    /// skipped asleep), each tick `tick_ns` of virtual time, the first
    /// `boot_ticks` of it spent before the entry (QEMU's boot stub); Count
    /// runs at `count_hz`. The default is Count at half the instruction
    /// rate. QEMU's Malta under `-icount shift=9,sleep=off` is 512 ns a
    /// tick, Count at 160 MHz (half its 320 MHz CPU clock), and 61
    /// instructions of boot stub.
    tick_ns: u32 = 1,
    count_hz: u64 = 500_000_000,
    boot_ticks: u32 = 0,
    /// Time to the instruction, as QEMU's icount has it: Count reads and
    /// writes see the instruction doing them, the timer fires on the
    /// instruction it falls on (the engine stops a block there), and
    /// devices see the time of the access.
    exact_time: bool = false,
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
    /// Count is this plus the Count ticks in the virtual time (QEMU keeps
    /// it so; reset leaves Count 1 at time 0).
    count_base: u32 = 1,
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
    /// The virtual time (ns) at which Count next reaches Compare, and the
    /// first machine clock at or past it.
    timer_deadline: u64 = std.math.maxInt(u64),
    timer_due: u64 = std.math.maxInt(u64),
    /// How far virtual time is behind the machine clock (ns, less than a
    /// tick): a wake from WAIT lands on the timer's deadline itself, as
    /// QEMU's sleep=off warps there, which need not be on a tick.
    skew: u64 = 0,
    /// The machine clock after the last WAIT.
    sleep_at: u64 = 0,
    /// Registers QEMU keeps without acting on them: eight watch pairs
    /// (WatchHi.M chains them), Debug (EJTAG), ErrCtl, the cache tag and
    /// data registers, Performance0, Framemask.
    watchlo: [8]u32 = @splat(0),
    watchhi: [8]u32 = .{ 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0x8000_0000, 0 },
    debug: u32 = 1 << 25 | 1 << 15,
    errctl: u32 = 0,
    taglo: u32 = 0,
    datalo: u32 = 0,
    taghi: u32 = 0,
    datahi: u32 = 0,
    perf0: u32 = 0,
    framemask: u32 = 0,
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
    pub const mod: u32 = 1;
    pub const tlbl: u32 = 2;
    pub const tlbs: u32 = 3;
    pub const adel: u32 = 4;
    pub const ades: u32 = 5;
    pub const ibe: u32 = 6;
    pub const dbe: u32 = 7;
};

/// Why the last translation failed, for the exception it becomes.
pub const MmuFault = enum(u8) { none, refill, invalid, modified, address };

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    cp0: Cp0 = .{},
    tlb: tlb_mod.Tlb = .{},
    mmu_fault: MmuFault = .none,
    /// Halves of the address space whose translations may have changed
    /// since the engine last asked (bit 0 KUSEG, bit 1 the rest).
    remap: u2 = 0,
    clock_hook: ?emu.engine.ClockHook = null,
    stop: ?Stop = null,
    redirect: bool = false,
    /// The exception just raised takes its instruction's time (see
    /// `exceptionTimed`).
    exc_timed: bool = false,
    trace_events: ?emu.trace.EventSink = null,
    sleeping: enum { awake, wait } = .awake,
    sleep_pc: u64 = 0,
    monitor: interp.Monitor = .{},
    /// MIPS faults every misaligned access (the lifter marks them), so
    /// the runtime flag is never needed.
    unalign_trap: bool = true,
    exit_request: bool = false,
    last_retired: u64 = 0,
    /// The clock just after the last instruction QEMU ends its TB with by
    /// exit_tb (DISAS_EXIT: ERET, and outside a delay slot MTC0 -- the
    /// oracle's -icount -- and EI), which `beforeBlock` tells apart from
    /// other block boundaries. (Named for ERET, its first: the snapshot's
    /// field name.)
    eret_clock: u64 = std.math.maxInt(u64),

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        state: State,
        cp0: Cp0,
        tlb: tlb_mod.Tlb,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u64,
        monitor: interp.Monitor,
        exit_request: bool,
        last_retired: u64,
    };

    /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig), and
    /// every field that is not snapshot state, with why.
    pub const snap = emu.snapcopy.Copy(Cpu, Core, .{
        .not_state = &.{
            // Configuration and wiring, the same before and after.
            "space",
            "cfg",
            "clock_hook",
            "trace_events",
            // Always true (the lifter marks misaligned accesses).
            "unalign_trap",
            // An engine poll: `afterRestore` sets it.
            "remap",
            // Raised by a helper and consumed before the next block: the
            // fault a translation failed with, the stop, the redirect, an
            // exception's timing.
            "mmu_fault",
            "stop",
            "redirect",
            "exc_timed",
            // The clock after an ERET, which the next `beforeBlock` reads
            // and forgets -- before a budget stop at that boundary (the test
            // "snapshot: eret_clock ..."; PLAN.md M32 ST-9).
            "eret_clock",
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
    pub const takeRemap = mix.takeRemap;
    /// Does the exception a helper just raised take its instruction's
    /// time? QEMU raises SYSCALL, BREAK, the traps and what it finds while
    /// decoding (RI, CpU) without rewinding icount, so those count; RDHWR
    /// refusing a register HWREna hides rewinds, like a memory fault.
    pub const exceptionTimed = mix.exceptionTimed;
    pub const trapUnalignedPtr = mix.trapUnalignedPtr;
    pub const exitRequestPtr = mix.exitRequestPtr;
    pub const monitorPtr = mix.monitorPtr;
    pub const lastRetiredPtr = mix.lastRetiredPtr;
    pub const setClockHook = mix.setClockHook;
    pub const exactTime = mix.exactTime;
    pub const resyncClock = mix.resyncClock;
    pub const isSleeping = mix.isSleeping;
    pub const sleepStop = mix.sleepStop;
    pub const writeTrace = mix.writeTrace;
    /// The exact clock, in the middle of a block (a CP0 access).
    const syncClock = mix.syncClock;
    const hClockSync = mix.hClockSync;
    const from = mix.from;
    const stopWith = mix.stopWith;

    /// What `restoreCore` derives once `Core`'s fields are back.
    pub fn afterRestore(self: *Cpu, _: *const Core) void {
        self.remap = 3;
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
        // Reset armed the timer for Compare 0, at time 0.
        self.timerReschedule(0);
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.eret_clock = std.math.maxInt(u64);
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

    /// The privilege the segments are checked against: kernel while EXL
    /// or ERL is set, else Status.KSU.
    const Priv = enum { kernel, supervisor, user };

    fn priv(self: *const Cpu) Priv {
        const st = self.cp0.status;
        if (st & (ST.exl | ST.erl) != 0) return .kernel;
        return switch ((st >> 3) & 3) {
            0 => .kernel,
            1 => .supervisor,
            else => .user,
        };
    }

    /// `va` to a physical address, or the fault: KSEG0 and KSEG1 are the
    /// low 512 MiB of physical memory, KUSEG is unmapped while ERL is set,
    /// the rest goes through the TLB; user mode reaches only KUSEG and
    /// supervisor mode KUSEG and SSEG (KSEG2).
    fn mapVa(self: *const Cpu, va: u32, store: bool) union(enum) { pa: u32, fault: MmuFault } {
        const p = self.priv();
        if (va >= 0x8000_0000) {
            const allowed = p == .kernel or (p == .supervisor and va >= 0xc000_0000 and va < 0xe000_0000);
            if (!allowed) return .{ .fault = .address };
            if (va < 0xc000_0000) return .{ .pa = va & 0x1fff_ffff };
        } else if (self.cp0.status & ST.erl != 0) return .{ .pa = va };
        return switch (self.tlb.lookup(va, self.cp0.entryhi & 0xff, store)) {
            .hit => |h| .{ .pa = h.pa },
            .miss => |m| .{ .fault = switch (m) {
                .refill => .refill,
                .invalid => .invalid,
                .modified => .modified,
            } },
        };
    }

    fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        _ = unpriv;
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        return switch (self.mapVa(@truncate(va), kind == .write)) {
            .pa => |pa| pa,
            .fault => |f| {
                self.mmu_fault = f;
                return error.Translation;
            },
        };
    }

    /// The fast path's question: the page's physical address if the whole
    /// page maps the same way and allows `kind`. A TLB page is at least
    /// 4K, so a 4K page is always one mapping.
    fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        return switch (self.mapVa(@truncate(page), kind == .write)) {
            .pa => |pa| pa,
            .fault => null,
        };
    }

    /// What translation depends on changed (the TLB, the ASID, the
    /// privilege, ERL): the fast path forgets, and blocks in `halves`
    /// are checked again before they run.
    fn mappingChanged(self: *Cpu, halves: u2) void {
        self.space.tlb.flush();
        self.remap |= halves;
    }

    /// The privilege changed (and nothing else translation reads): the
    /// fast path has a set of entries per privilege (QEMU's mmu_idx), so
    /// this switches sets rather than flushing one.
    fn privChanged(self: *Cpu) void {
        self.space.tlb.select(@intFromEnum(self.priv()));
    }

    /// Which halves an entry's pages are in.
    fn entryHalves(en: tlb_mod.Entry) u2 {
        const sp = en.span();
        return (if (sp.lo < 0x8000_0000) @as(u2, 1) else 0) | (if (sp.hi >= 0x8000_0000) @as(u2, 2) else 0);
    }

    /// The halves an ASID change remaps: KUSEG, and the rest if a
    /// non-global entry maps any of it.
    fn asidHalves(self: *const Cpu) u2 {
        for (self.tlb.inUseEntries()) |en| {
            if (en.g == 0 and entryHalves(en) & 2 != 0) return 3;
        }
        return 1;
    }

    /// Shadow entries (tlb.zig) that went: their pages remap.
    fn dropped(self: *Cpu, gone: []const tlb_mod.Entry) void {
        var halves: u2 = 0;
        for (gone) |en| halves |= entryHalves(en);
        if (halves != 0) self.mappingChanged(halves);
    }

    /// KUSEG is the lower half, everything from 0x80000000 the upper.
    pub fn codeHalf(va: u64) u1 {
        return @truncate(va >> 31);
    }

    // -- engine interface ----------------------------------------------------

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
        self.state.ds = if (extra & lift.EXTRA_DELAY_SLOT != 0) @truncate(extra & 3) else 0;
    }

    /// The block key's mode: a pending delay slot (and its branch's size),
    /// not kernel mode, and whether CP0 is unusable (not kernel mode and
    /// Status.CU0 clear). The ISA mode is in the PC.
    pub fn mode(self: *Cpu) u64 {
        var m: u64 = self.state.ds & lift.MODE_DS;
        if (self.state.ds & lift.EXTRA_DS16 != 0) m |= lift.MODE_DS16;
        if (self.priv() != .kernel) {
            m |= lift.MODE_USER;
            if (self.cp0.status & (1 << 28) == 0) m |= lift.MODE_NO_CP0;
        }
        return m;
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        return lift.translate(space, layout, .{ .endian = self.cfg.endian }, at, m, max_insns, b);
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

    /// A fetch, load or store failed: an Address Error (misaligned, or a
    /// mapped segment with no TLB yet), or a Bus Error -- or a stop, with
    /// --stop-on-fault. The engine has put the CPU on the instruction,
    /// with `ds` saying whether it is in a delay slot.
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        if (self.cfg.stop_on_fault) {
            return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        const store = f.kind == .write;
        const tlb_fault: MmuFault = if (f.err == error.Translation) self.mmu_fault else .none;
        self.mmu_fault = .none;
        const code: u32 = switch (tlb_fault) {
            .refill, .invalid => if (store) Exc.tlbs else Exc.tlbl,
            .modified => Exc.mod,
            .address => if (store) Exc.ades else Exc.adel,
            .none => switch (f.err) {
                error.Unaligned, error.Translation => if (store) Exc.ades else Exc.adel,
                else => if (f.kind == .fetch) Exc.ibe else Exc.dbe,
            },
        };
        const bad: ?u32 = if (code == Exc.ibe or code == Exc.dbe) null else @truncate(f.va);
        if (tlb_fault != .none) {
            // What the MMU refuses -- the TLB exceptions, and an address
            // error for a segment the mode may not use -- also leaves the
            // page in Context and EntryHi (a misaligned access does not).
            const va: u32 = @truncate(f.va);
            const c = &self.cp0;
            c.context = (c.context & 0xff80_0000) | ((va >> 9) & 0x007f_fff0);
            c.entryhi = (c.entryhi & 0xff) | (va & 0xffff_e000);
            self.logFault("tlb", f.pc, 0);
            self.takeExceptionAt(code, @truncate(f.pc), self.state.ds, bad, tlb_fault == .refill);
            return null;
        }
        self.logFault(switch (code) {
            Exc.adel => "address error (load or fetch)",
            Exc.ades => "address error (store)",
            Exc.ibe => "bus error (fetch)",
            else => "bus error (data)",
        }, f.pc, 0);
        self.takeException(code, @truncate(f.pc), self.state.ds, bad);
        return null;
    }

    /// Between blocks: the timer, then an interrupt the core would take.
    /// A pending one wakes WAIT only when it would be taken, as QEMU's
    /// pre-Release 6 cores do.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        // Nothing but the time to note: what `pendingWork` says, which
        // `quietBoundary` reads too -- so a test it lacks is missed here
        // as well, on every run, not only where machine code chains.
        if (!self.pendingWork(now)) return null;
        self.timerUpdate(now);
        const after_eret = now == self.eret_clock;
        self.eret_clock = std.math.maxInt(u64);
        if (self.pendingIp() & self.cp0.status & 0xff00 != 0 and self.interruptsEnabled()) {
            // QEMU looks the next block up from inside the one that jumps
            // there (lookup_and_goto_ptr: a jump to a register or to
            // another page), before its loop checks for an interrupt --
            // so a fetch that faults there is taken first, and the
            // interrupt waits for the handler's ERET; the engine's probe
            // (`lookup_probes_fetch`) has taken that fault by now. What is
            // left here is a block that ended otherwise (DI's DISAS_STOP
            // lookup of the next pc, a TLB operation's `.end`). After a
            // block QEMU leaves by exit_tb (ERET; MTC0 and EI outside a
            // delay slot: DISAS_EXIT, back to the loop, which looks at the
            // interrupt before it looks the next block up) or in a delay
            // slot, the interrupt is first (mips t_lookup, PLAN.md M32).
            if (!after_eret and self.sleeping == .awake and self.state.ds == 0 and self.fetchFaults()) return null;
            settle.run();
            self.sleeping = .awake;
            self.takeException(Exc.int, self.state.pc, self.state.ds, null);
        }
        return null;
    }

    /// Would `beforeBlock` at `now` do anything but note the time (PLAN.md
    /// M26, M29 SP-3, M32 ST-10)? Yes with the timer due, an interrupt it
    /// would take, an ERET's clock still to forget, the core asleep,
    /// translation to check again (`remap`), or a device having asked to
    /// be looked at (`exit_request`). The one list both `beforeBlock`
    /// (which returns at once without) and `quietBoundary` read.
    fn pendingWork(self: *const Cpu, now: u64) bool {
        if (self.exit_request or self.remap != 0 or self.sleeping != .awake) return true;
        if (self.eret_clock != std.math.maxInt(u64)) return true;
        if (now >= self.cp0.timer_due) return true;
        return self.pendingIp() & self.cp0.status & 0xff00 != 0 and self.interruptsEnabled();
    }

    /// Nothing pending (`pendingWork`): machine code may jump straight on
    /// into the next block, noting the time as `beforeBlock` would.
    pub fn quietBoundary(self: *Cpu, now: u64) bool {
        if (self.pendingWork(now)) return false;
        self.last_retired = now;
        return true;
    }

    /// The clock from which `quietBoundary` could first answer otherwise
    /// with nothing changed but time: the timer's.
    pub fn quietUntil(self: *const Cpu, now: u64) u64 {
        _ = now;
        return self.cp0.timer_due;
    }

    /// The mode at a direct exit is its block's: every instruction that
    /// changes it is a helper call or ends its block otherwise, or changes
    /// it the same way on every path (a delay slot's state), so a direct exit
    /// may be patched to its target once (PLAN.md M31 SP-5).
    pub const direct_exit_mode_fixed = {};

    /// A block that leaves through a lookup of its successor (JR, JALR, a
    /// direct exit to another page: gen_goto_tb, mips_tr_tb_stop's
    /// DISAS_STOP) has QEMU's helper_lookup_tb_ptr translate the next pc
    /// with a fault: the TLB refill or address error is taken at that
    /// block's end, before the interrupts and before a turn ends. ERET
    /// leaves by exit_tb (DISAS_EXIT), as the lifter has it (PLAN.md M32
    /// EX-7; mips t_lookup).
    pub const lookup_probes_fetch = {};

    /// Does a fetch that faults retire an instruction? Not one the MMU
    /// refuses (a TLB exception, a segment the mode may not use): QEMU's
    /// tlb_fill raises it before any translation, its icount leaves it
    /// out, and the line of the instruction before (oracle_mips.py's)
    /// shows it taken -- no register a line shows changes (mips t_lookup,
    /// PLAN.md M32 EX-7). Nor a bus error (IBE): QEMU raises it fetching
    /// the instruction to translate it (do_transaction_failed), uncounted
    /// too (mips t_lookup, PLAN.md M32). Only a misaligned pc is an
    /// exception QEMU translates (decode_opc's AdEL): a line, as t_cp0 has
    /// it.
    pub fn fetchFaultCounted(self: *const Cpu, err: emu.space.AccessError) bool {
        _ = self;
        return err == error.Unaligned;
    }

    /// Would looking the next block up fault -- QEMU's
    /// get_page_addr_code translating the pc's page (a segment the mode
    /// may not use, a TLB miss)? Not a misaligned MIPS32 pc: the page is
    /// all the lookup translates, the address error comes at decode
    /// (mips t_lookup, PLAN.md M32).
    fn fetchFaults(self: *const Cpu) bool {
        return self.mapVa(self.state.pc & ~@as(u32, 1), false) == .fault;
    }

    pub fn clockSyncHelper() u64 {
        return @intFromEnum(HelperId.clock_sync);
    }

    pub fn traceFlags(self: *const Cpu) u32 {
        _ = self;
        return 0;
    }

    /// The pinned MIPS trace line (tests/firmware/oracle_mips.py): `pc
    /// r1-r31 hi lo`, each %08x; the pc without the ISA bit, as QEMU's.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        _ = flags;
        var st: State = .{};
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        try w.print("pc={x:0>8}", .{@as(u32, @truncate(at)) & ~@as(u32, 1)});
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

    /// Take exception `code` at the instruction `at` (`ds`: in a delay
    /// slot, as `State.ds` says, whose branch is at `at` - 4, or - 2 for a
    /// 16-bit one): EPC (with the ISA bit) and Cause.BD unless EXL is
    /// already set, Cause.ExcCode, BadVAddr for an address error, EXL,
    /// and on to the vector -- 0x180 from EBase, or from 0xbfc00200 while
    /// BEV is set; an interrupt with Cause.IV at 0x200.
    fn takeException(self: *Cpu, code: u32, at: u32, ds: u32, badvaddr: ?u32) void {
        self.takeExceptionAt(code, at, ds, badvaddr, false);
    }

    /// As `takeException`; `refill`: a TLB refill, at offset 0 while EXL is
    /// clear.
    fn takeExceptionAt(self: *Cpu, code: u32, at: u32, ds: u32, badvaddr: ?u32, refill: bool) void {
        const bd = ds & lift.EXTRA_DELAY_SLOT != 0;
        const c = &self.cp0;
        const was_exl = c.status & ST.exl != 0;
        const was_kernel = self.priv() == .kernel;
        if (c.status & ST.exl == 0) {
            c.epc = if (bd) at -% @as(u32, if (ds & lift.EXTRA_DS16 != 0) 2 else 4) else at;
            if (bd) c.cause |= CA.bd else c.cause &= ~CA.bd;
        }
        c.cause = (c.cause & ~@as(u32, 0x3000_007c)) | (code << 2);
        if (badvaddr) |v| c.badvaddr = v;
        c.status |= ST.exl;
        const base: u32 = if (c.status & ST.bev != 0) 0xbfc0_0200 else c.ebase & 0xffff_f000;
        const offset: u32 = if (refill and !was_exl) 0 else if (code == Exc.int and c.cause & CA.iv != 0) 0x200 else 0x180;
        if (!was_kernel) self.privChanged();
        self.state.pc = base +% offset;
        self.state.ds = 0;
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = code, .from = at, .to = self.state.pc });
    }

    // -- the timer ---------------------------------------------------------------

    /// Virtual time (ns) at machine clock `t`.
    fn nsAt(self: *const Cpu, t: u64) u64 {
        return (t + self.cfg.boot_ticks) * self.cfg.tick_ns - self.cp0.skew;
    }

    /// One Count tick, in 2^-32 ns (QEMU's Clock period).
    fn countPeriod(self: *const Cpu) u128 {
        return (@as(u128, std.time.ns_per_s) << 32) / self.cfg.count_hz;
    }

    /// The Count ticks in `ns` (QEMU's clock_ns_to_ticks).
    fn countTicks(self: *const Cpu, ns: u64) u32 {
        return @truncate((@as(u128, ns) << 32) / self.countPeriod());
    }

    /// Count as the instruction running at clock `now` reads it: QEMU's
    /// icount includes that instruction.
    fn countAt(self: *const Cpu, now: u64) u32 {
        return self.cp0.count_base +% self.countTicks(self.nsAt(now + 1));
    }

    /// Cause.TI once Count has reached Compare. Woken from WAIT by it, the
    /// time is the deadline itself.
    fn timerUpdate(self: *Cpu, now: u64) void {
        const c = &self.cp0;
        if (now >= c.timer_due) {
            if (self.sleeping != .awake and now > c.sleep_at and now == c.timer_due) {
                c.skew = (now + self.cfg.boot_ticks) * self.cfg.tick_ns - c.timer_deadline;
            }
            c.cause |= CA.ti;
            // QEMU re-arms as it fires, with Count one ahead so that a
            // Count equal to Compare is a wrap away.
            self.timerSchedule(self.nsAt(now), 1);
        }
    }

    /// Count or Compare written at time `ns`: when Count next equals
    /// Compare (QEMU's cpu_mips_timer_update).
    fn timerReschedule(self: *Cpu, ns: u64) void {
        self.timerSchedule(ns, 0);
    }

    fn timerSchedule(self: *Cpu, ns: u64, ahead: u32) void {
        const c = &self.cp0;
        const wait = c.compare -% (c.count_base +% self.countTicks(ns) +% ahead);
        c.timer_deadline = ns + @as(u64, @truncate((@as(u128, wait) * self.countPeriod()) >> 32));
        const tick = self.cfg.tick_ns;
        c.timer_due = ((c.timer_deadline + c.skew + tick - 1) / tick) -| self.cfg.boot_ticks;
    }

    // -- coprocessor 0 ------------------------------------------------------

    fn cp0Read(self: *Cpu, sel: u32) u32 {
        const c = &self.cp0;
        return switch (sel) {
            0 << 3 => c.index,
            1 << 3 => self.tlb.random(c.wired),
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
            18 << 3...18 << 3 | 7 => c.watchlo[sel & 7],
            19 << 3...19 << 3 | 7 => c.watchhi[sel & 7],
            21 << 3 => c.framemask,
            23 << 3 => c.debug,
            25 << 3 => c.perf0,
            26 << 3 => c.errctl,
            28 << 3, 28 << 3 | 2, 28 << 3 | 4, 28 << 3 | 6 => c.taglo,
            28 << 3 | 1, 28 << 3 | 3, 28 << 3 | 5, 28 << 3 | 7 => c.datalo,
            29 << 3, 29 << 3 | 2, 29 << 3 | 4, 29 << 3 | 6 => c.taghi,
            29 << 3 | 1, 29 << 3 | 3, 29 << 3 | 5, 29 << 3 | 7 => c.datahi,
            30 << 3 => c.errorepc,
            31 << 3 => c.desave,
            else => 0,
        };
    }

    fn cp0Write(self: *Cpu, sel: u32, v: u32) void {
        const c = &self.cp0;
        switch (sel) {
            // An index past the TLB is ignored; P is read-only.
            0 << 3 => if (v & 0x7fff_ffff < tlb_mod.ENTRIES) {
                c.index = (c.index & 0x8000_0000) | (v & 0x7fff_ffff);
            },
            2 << 3 => c.entrylo0 = v & tlb_mod.ENTRYLO_MASK,
            3 << 3 => c.entrylo1 = v & tlb_mod.ENTRYLO_MASK,
            // PTEBase; BadVPN2 is the hardware's.
            4 << 3 => c.context = (c.context & 0x007f_ffff) | (v & 0xff80_0000),
            4 << 3 | 2 => c.userlocal = v,
            5 << 3 => c.pagemask = v & tlb_mod.PAGEMASK_MASK,
            6 << 3 => c.wired = v % tlb_mod.ENTRIES,
            7 << 3 => c.hwrena = v & 0xf,
            9 << 3 => {
                const ns = self.nsAt(self.last_retired + 1);
                c.count_base = v -% self.countTicks(ns);
                self.timerReschedule(ns);
            },
            10 << 3 => {
                const old = c.entryhi;
                c.entryhi = v & tlb_mod.ENTRYHI_MASK;
                if ((old ^ c.entryhi) & 0xff != 0) self.mappingChanged(self.asidHalves());
            },
            11 << 3 => {
                // Writing Compare acknowledges the timer.
                c.compare = v;
                c.cause &= ~CA.ti;
                self.timerReschedule(self.nsAt(self.last_retired + 1));
            },
            12 << 3 => {
                const old_priv = self.priv();
                const old_erl = c.status & ST.erl;
                c.status = (c.status & ~ST.writable) | (v & ST.writable);
                if (c.status & ST.erl != old_erl) self.mappingChanged(1) else if (self.priv() != old_priv) self.privChanged();
            },
            // IntCtl.VS; vectored interrupts are not implemented (Config3).
            12 << 3 | 1 => c.intctl = (c.intctl & ~@as(u32, 0x3e0)) | (v & 0x3e0),
            13 << 3 => c.cause = (c.cause & ~CA.writable) | (v & CA.writable),
            14 << 3 => c.epc = v,
            15 << 3 | 1 => c.ebase = 0x8000_0000 | (v & 0x3fff_f000),
            16 << 3 => c.config0 = (c.config0 & ~@as(u32, 7)) | (v & 7),
            30 << 3 => c.errorepc = v,
            31 << 3 => c.desave = v,
            // No watch exceptions: WatchLo keeps the address, WatchHi the
            // ASID, G and mask; M is read-only.
            18 << 3...18 << 3 | 7 => c.watchlo[sel & 7] = v & ~@as(u32, 7),
            19 << 3...19 << 3 | 7 => c.watchhi[sel & 7] = (c.watchhi[sel & 7] & 0x8000_0000) | (v & 0x40ff_0ff8),
            21 << 3 => c.framemask = v,
            23 << 3 => c.debug = (c.debug & 0x8c03_fc1f) | (v & 0x1330_0120),
            25 << 3 => c.perf0 = v & 0x7ff,
            // WST and SPR.
            26 << 3 => c.errctl = v & 0x3000_0000,
            28 << 3, 28 << 3 | 2, 28 << 3 | 4, 28 << 3 | 6 => c.taglo = v & 0xffff_fcf6,
            28 << 3 | 1, 28 << 3 | 3, 28 << 3 | 5, 28 << 3 | 7 => c.datalo = v,
            29 << 3, 29 << 3 | 2, 29 << 3 | 4, 29 << 3 | 6 => c.taghi = v,
            29 << 3 | 1, 29 << 3 | 3, 29 << 3 | 5, 29 << 3 | 7 => c.datahi = v,
            else => {},
        }
    }

    // -- helpers ---------------------------------------------------------------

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
        const ds: u32 = @truncate(args[3]);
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
        self.takeException(code, @truncate(at), ds, null);
        // Coprocessor Unusable names the unit in Cause.CE: COPz and the
        // LWCz/SWCz/LDCz/SDCz family by their low bits, COP1X as 1, CP0's
        // instructions and CACHE as 0.
        if (code == lift.Exc.cpu) {
            const op = word >> 26;
            const ce: u32 = switch (op) {
                16, 17, 18 => op & 3,
                19 => 1,
                49, 50, 53, 54, 57, 58, 61, 62 => op & 3,
                else => 0,
            };
            self.cp0.cause |= ce << 28;
        }
        self.redirect = true;
        self.exc_timed = true;
        return interp.HelperError.Stop;
    }

    fn hMfc0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (args[0] == 9 << 3) self.syncClock();
        return self.cp0Read(@truncate(args[0]));
    }

    /// MTC0. QEMU's gen_mtc0 under -icount (the oracle's time, and the
    /// kernels') ends the TB by exit_tb after every write, so the loop
    /// looks at the interrupts before the next pc is translated -- except
    /// in a delay slot, where the branch's exit replaces it.
    fn hMtc0(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const exits = args[3] == 0;
        if (exits or args[0] == 9 << 3 or args[0] == 11 << 3) self.syncClock();
        if (exits) self.eret_clock = self.last_retired + 1;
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
            1 => {
                // TLBR.
                self.dropped(self.tlb.dropShadows(0));
                const r = self.tlb.read(c.index & 0xf);
                if ((c.entryhi ^ r[0]) & 0xff != 0) self.mappingChanged(self.asidHalves());
                c.entryhi = r[0];
                c.entrylo0 = r[1];
                c.entrylo1 = r[2];
                c.pagemask = r[3];
                return 0;
            },
            2, 6 => {
                // TLBWI, TLBWR.
                const i = if (op == 2) c.index & 0xf else self.tlb.random(c.wired);
                const before = entryHalves(self.tlb.e[i]);
                if (op == 2) {
                    self.dropped(self.tlb.writeIndexed(i, c.entryhi, c.entrylo0, c.entrylo1, c.pagemask));
                } else self.tlb.writeRandom(i, c.entryhi, c.entrylo0, c.entrylo1, c.pagemask);
                self.mappingChanged(before | entryHalves(self.tlb.e[i]));
                return 0;
            },
            8 => {
                // TLBP: P set on a miss, the index kept.
                const p = self.tlb.probe(c.entryhi);
                self.dropped(p.dropped);
                if (p.index) |i| c.index = i else c.index |= 0x8000_0000;
                return 0;
            },
            24 => {
                // ERET: from ErrorEPC if ERL, else EPC; LLbit cleared.
                self.syncClock();
                self.eret_clock = self.last_retired + 1;
                const old_priv = self.priv();
                if (c.status & ST.erl != 0) {
                    self.state.pc = c.errorepc;
                    c.status &= ~ST.erl;
                    self.mappingChanged(1);
                } else {
                    self.state.pc = c.epc;
                    c.status &= ~ST.exl;
                }
                if (self.priv() != old_priv) self.privChanged();
                self.state.ds = 0;
                self.monitor.clear();
                return 0;
            },
            32 => {
                self.syncClock();
                self.sleeping = .wait;
                self.sleep_pc = at;
                c.sleep_at = self.last_retired + 1;
                return 0;
            },
            0x100, 0x101 => {
                // DI, EI: the old Status. QEMU's EI leaves by exit_tb
                // (DISAS_EXIT), DI by a lookup (DISAS_STOP).
                if (op == 0x101 and args[2] == 0) {
                    self.syncClock();
                    self.eret_clock = self.last_retired + 1;
                }
                const old = c.status;
                if (op == 0x101) c.status |= ST.ie else c.status &= ~ST.ie;
                return old;
            },
            else => {
                self.logFault("cop0 operation", at, op);
                return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = op } });
            },
        }
    }

    /// RDHWR: CPUNum (0), SYNCI_Step (1), CC (2), CCRes (3), and
    /// UserLocal (29) -- this core has no UserLocal (Config3.ULRI), so a
    /// Linux kernel emulates it. Kernel mode reads what exists whatever
    /// HWREna says; anything else is a Reserved Instruction.
    fn hRdhwr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const word: u32 = @truncate(args[1]);
        const reg = (word >> 11) & 0x1f;
        const exists = reg <= 3;
        const allowed = self.priv() == .kernel or self.cp0.hwrena & (@as(u32, 1) << @intCast(reg)) != 0;
        if (!exists or !allowed) {
            if (self.cfg.stop_on_fault) return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = word } });
            self.takeException(lift.Exc.ri, at, @truncate(args[2]), null);
            self.redirect = true;
            // QEMU decodes RDHWR of a register it lacks (29, UserLocal,
            // here) as RI; 0-3 are refused at run time, rewinding icount.
            self.exc_timed = !exists;
            return interp.HelperError.Stop;
        }
        if (reg == 2) self.syncClock();
        return switch (reg) {
            0 => 0,
            1 => 32,
            2 => self.countAt(self.last_retired),
            else => 2,
        };
    }

    pub const helper_table = blk: {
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
};

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Cpu.snap.check();
}

test "snapshot: eret_clock is forgotten by the boundary after the ERET, before a budget stop there (PLAN.md M32 ST-9)" {
    // In an exception (EXL) with interrupts on, IP0 unmasked and pending,
    // an ERET to kuseg, whose fetch the empty TLB faults: the boundary
    // after it takes the interrupt first, as QEMU's loop does after an
    // ERET. A run of one instruction stops after that boundary, so a
    // snapshot there never holds an eret_clock.
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x10000);
    var w: [4]u8 = undefined;
    std.mem.writeInt(u32, &w, 0x4200_0018, .little); // eret
    try space.writeBytes(0x400, &w);
    const cpu = try Cpu.create(testing.allocator, &space, .{ .model = Model.named("24kc").?, .endian = .little });
    defer cpu.destroy(testing.allocator);
    cpu.cp0.status = ST.ie | ST.exl | 1 << 8;
    cpu.cp0.cause = 1 << 8;
    cpu.cp0.epc = 0x0010_0000;
    cpu.state.pc = 0x8000_0400;
    var e = emu.engine.Engine(Cpu).init(testing.allocator, cpu, &space);
    defer e.deinit();
    _ = try e.run(1);
    try testing.expectEqual(@as(u32, 0x8000_0180), cpu.state.pc);
    try testing.expectEqual(Exc.int, (cpu.cp0.cause >> 2) & 0x1f);
    try testing.expectEqual(std.math.maxInt(u64), cpu.eret_clock);
}

test "an interrupt pending at a jump to a misaligned pc is taken first, the address error after (PLAN.md M32 EX-7 proofreading)" {
    // QEMU's lookup translates only the page; the AdEL comes at decode,
    // after the loop has taken the interrupt (mips t_lookup's run_mis).
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x10000);
    const cpu = try Cpu.create(testing.allocator, &space, .{ .model = Model.named("24kc").?, .endian = .little });
    defer cpu.destroy(testing.allocator);
    cpu.cp0.status = ST.ie | 1 << 8;
    cpu.cp0.cause = 1 << 8;
    cpu.state.pc = 0x8000_0402;
    var e = emu.engine.Engine(Cpu).init(testing.allocator, cpu, &space);
    defer e.deinit();
    _ = try e.run(1);
    try testing.expectEqual(Exc.int, (cpu.cp0.cause >> 2) & 0x1f);
    try testing.expectEqual(@as(u32, 0x8000_0402), cpu.cp0.epc);
}

test "after an MTC0 (QEMU's DISAS_EXIT) the interrupt it raises is taken before the next page's refill (PLAN.md M32 EX-7 proofreading)" {
    // KUSEG 0x00400000-0x00401fff mapped (global) to physical 0x1000;
    // `mtc0 $t3, Cause` raising IP0 is the pair's last word, and
    // 0x00402000 has no entry. QEMU's loop takes the interrupt (EPC the
    // unmapped pc); the refill comes after the handler's ERET.
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x10000);
    var w: [4]u8 = undefined;
    std.mem.writeInt(u32, &w, 0x408b_6800, .little); // mtc0 $t3, $13
    try space.writeBytes(0x2ffc, &w);
    const cpu = try Cpu.create(testing.allocator, &space, .{ .model = Model.named("24kc").?, .endian = .little });
    defer cpu.destroy(testing.allocator);
    const lo = struct {
        fn f(pfn: u32) u32 {
            return pfn << 6 | 2 << 3 | 1 << 2 | 1 << 1 | 1;
        }
    }.f;
    _ = cpu.tlb.writeIndexed(0, 0x0040_0000, lo(1), lo(2), 0);
    cpu.cp0.status = ST.ie | 1 << 8;
    cpu.state.r[11] = 1 << 8;
    cpu.state.pc = 0x0040_1ffc;
    var e = emu.engine.Engine(Cpu).init(testing.allocator, cpu, &space);
    defer e.deinit();
    _ = try e.run(1);
    try testing.expectEqual(@as(u32, 0x8000_0180), cpu.state.pc);
    try testing.expectEqual(Exc.int, (cpu.cp0.cause >> 2) & 0x1f);
    try testing.expectEqual(@as(u32, 0x0040_2000), cpu.cp0.epc);
}
