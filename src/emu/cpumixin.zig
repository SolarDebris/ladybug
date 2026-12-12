//! What every core's `Cpu` would otherwise write out the same way (PLAN.md
//! M32 ST-15): the trivial functions of the frontend contract
//! (docs/frontends.md, src/emu/contract.zig) that only read or clear one
//! field, and the private helpers every core's helper functions share.
//!
//! Zig has no `usingnamespace`, so a core names each one it takes:
//!
//!     const mix = emu.cpumixin.Mixin(Cpu);
//!     pub const takeStop = mix.takeStop;
//!
//! The declarations are the contract's, with its signatures, so
//! `contract.checkCpu` sees no difference. Only what is the same in every
//! core that takes it is here; a core whose version differs (a sleep stop
//! that tells WFI from a fault loop, a clock resync that also re-anchors a
//! trigger) keeps its own. A function here reads its fields by name, so it
//! compiles only for a core that has them: a core takes only what fits.
//!
//! `timed` is the machine file's `timebase` as a core's configuration
//! has it, for the frontends.

const std = @import("std");
const interp = @import("../ir.zig").interp;
const engine = @import("engine.zig");
const trace = @import("trace.zig");

const Stop = engine.Stop;

pub fn Mixin(comptime Cpu: type) type {
    return struct {
        // ---- engine contract: polled flags, cleared by the read ----

        /// Why a helper stopped the guest (`stop`), and clear it.
        pub fn takeStop(self: *Cpu) ?Stop {
            defer self.stop = null;
            return self.stop;
        }

        /// Did the last helper deliver an exception (`redirect`)? Cleared
        /// by the read, for the engine to poll once per helper stop.
        pub fn redirected(self: *Cpu) bool {
            defer self.redirect = false;
            return self.redirect;
        }

        /// Drop every translated block (`tb_flush`), once.
        pub fn takeTbFlush(self: *Cpu) bool {
            defer self.tb_flush = false;
            return self.tb_flush;
        }

        /// Which halves of the address space may translate differently
        /// (`remap`), once.
        pub fn takeRemap(self: *Cpu) u2 {
            defer self.remap = 0;
            return self.remap;
        }

        /// The turn of one of several cores is over (`yielded`), once.
        pub fn takeYield(self: *Cpu) bool {
            defer self.yielded = false;
            return self.yielded;
        }

        /// Does the exception a helper just raised take its instruction's
        /// time (`exc_timed`)? Once; which ones do is the core's.
        pub fn exceptionTimed(self: *Cpu) bool {
            defer self.exc_timed = false;
            return self.exc_timed;
        }

        // ---- engine contract: state and live flags ----

        /// The state the IR's globals address.
        pub fn stateBytes(self: *Cpu) []u8 {
            return std.mem.asBytes(&self.state);
        }

        /// Do single unaligned accesses fault now (`unalign_trap`)?
        pub fn trapUnalignedPtr(self: *Cpu) *const bool {
            return &self.unalign_trap;
        }

        /// A device or another core ends the block (`exit_request`).
        pub fn exitRequestPtr(self: *Cpu) *bool {
            return &self.exit_request;
        }

        /// The exclusive monitor the IR's exclusive ops use.
        pub fn monitorPtr(self: *Cpu) *interp.Monitor {
            return &self.monitor;
        }

        /// The time `quietBoundary` notes, for a patched jump between
        /// blocks to note it as it does (PLAN.md M31 SP-5).
        pub fn lastRetiredPtr(self: *Cpu) *u64 {
            return &self.last_retired;
        }

        /// The table the IR's helper calls index (the core's
        /// `helper_table`).
        pub fn helpers(self: *Cpu) []const interp.Helper {
            _ = self;
            return &Cpu.helper_table;
        }

        // ---- time ----

        /// Where the engine wants to be told about a block boundary a
        /// trace swallowed (`clock_sync`).
        pub fn setClockHook(self: *Cpu, h: engine.ClockHook) void {
            self.clock_hook = h;
        }

        /// QEMU's -icount: the machine file has a timebase.
        pub fn exactTime(self: *const Cpu) bool {
            return self.cfg.exact_time;
        }

        /// The clock moved under the core (a warm reset): its delta base
        /// follows.
        pub fn resyncClock(self: *Cpu, now: u64) void {
            self.last_retired = now;
        }

        /// With exact time, the machine clock brought up to the
        /// instruction running, mid-block (a timer or counter register
        /// read).
        pub fn syncClock(self: *Cpu) void {
            if (!self.cfg.exact_time) return;
            if (self.clock_hook) |h| {
                h.func(h.ctx);
                self.last_retired = h.now.*;
            }
        }

        /// The `clock_sync` helper a joined trace calls where a block
        /// boundary was: the engine's clock brought up to it.
        pub fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
            _ = args;
            const self = from(ctx);
            if (self.clock_hook) |h| {
                h.boundary(h.ctx);
                // Without exact time the core's own counters (a cycle
                // CSR, CP0 Count, the generic timer) read the clock as
                // `beforeBlock` last noted it: note it here as that does
                // at a boundary the loop sees, or a read in a joined tail
                // is the count as the trace's head began. With exact time
                // each read brings the clock to its instruction itself
                // (`syncClock`).
                if (!self.exactTime()) self.last_retired = h.now.*;
            }
            return 0;
        }

        // ---- sleep ----

        /// Is the core in WFI or idle (`sleeping`: a flag, or an enum
        /// whose `.awake` is not)?
        pub fn isSleeping(self: *Cpu) bool {
            if (@FieldType(Cpu, "sleeping") == bool) return self.sleeping;
            return self.sleeping != .awake;
        }

        /// Asleep with nothing to wake it: a WFI at `sleep_pc`.
        pub fn sleepStop(self: *Cpu) Stop {
            return .{ .wfi = self.sleep_pc };
        }

        /// A PSCI CPU_ON waits (QEMU's queued work, which the round-robin
        /// loop runs at its top).
        pub fn hasQueuedWork(self: *const Cpu) bool {
            return self.pending_on != null;
        }

        // ---- trace ----

        /// The text trace's formatter flags: the FP registers when the
        /// machine has an FPU (`cfg.trace_fp`).
        pub fn traceFlags(self: *const Cpu) u32 {
            return if (self.cfg.trace_fp) trace.FLAG_FP else 0;
        }

        /// One trace line for the instruction at `at`: the core's
        /// `formatTrace` of its state, with its `traceFlags` (none without).
        pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
            const flags: u32 = if (@hasDecl(Cpu, "traceFlags")) self.traceFlags() else 0;
            return Cpu.formatTrace(std.mem.asBytes(&self.state), flags, w, at);
        }

        // ---- snapshots (src/emu/snapcopy.zig: the core's `snap`) ----

        pub fn saveCore(self: *const Cpu) Cpu.Core {
            return Cpu.snap.save(self);
        }

        pub fn restoreCore(self: *Cpu, c: Cpu.Core) void {
            Cpu.snap.restore(self, &c);
        }

        // ---- for the core's helper functions ----

        /// The core a helper's context is.
        pub fn from(ctx: ?*anyopaque) *Cpu {
            return @ptrCast(@alignCast(ctx.?));
        }

        /// Stop the guest with `s` from inside a helper.
        pub fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
            self.stop = s;
            return interp.HelperError.Stop;
        }
    };
}

/// The time fields of a core's configuration from the machine file's
/// `timebase` (`tb`, optional): `tick_ns`, `count_hz`, `boot_ticks` and
/// `exact_time`, whichever `Config` has. With a timebase they are its, and
/// time is exact; without one `cfg` keeps its own (a configuration's
/// defaults are a tick of 1 ns, no boot ticks, not exact, and its core's
/// counter frequency).
pub fn timed(comptime Config: type, tb: anytype, cfg: Config) Config {
    var c = cfg;
    const t = tb orelse return c;
    if (@hasField(Config, "tick_ns")) c.tick_ns = t.tick_ns;
    if (@hasField(Config, "count_hz")) c.count_hz = t.count_hz;
    if (@hasField(Config, "boot_ticks")) c.boot_ticks = t.boot_ticks;
    if (@hasField(Config, "exact_time")) c.exact_time = true;
    return c;
}

// ---- tests ----

const testing = std.testing;
const contract = @import("contract.zig");

const TestCpu = struct {
    state: extern struct { pc: u32 = 0x100, r: u32 = 7 } = .{},
    stop: ?Stop = null,
    redirect: bool = false,
    tb_flush: bool = false,
    remap: u2 = 0,
    yielded: bool = false,
    exc_timed: bool = false,
    unalign_trap: bool = false,
    exit_request: bool = false,
    monitor: interp.Monitor = .{},
    last_retired: u64 = 0,
    clock_hook: ?engine.ClockHook = null,
    sleeping: enum { awake, wfi } = .awake,
    sleep_pc: u64 = 0,
    pending_on: ?u64 = null,
    cfg: struct { exact_time: bool = false, trace_fp: bool = false } = .{},

    const mix = Mixin(@This());
    pub const takeStop = mix.takeStop;
    pub const redirected = mix.redirected;
    pub const takeTbFlush = mix.takeTbFlush;
    pub const takeRemap = mix.takeRemap;
    pub const takeYield = mix.takeYield;
    pub const exceptionTimed = mix.exceptionTimed;
    pub const stateBytes = mix.stateBytes;
    pub const trapUnalignedPtr = mix.trapUnalignedPtr;
    pub const exitRequestPtr = mix.exitRequestPtr;
    pub const monitorPtr = mix.monitorPtr;
    pub const lastRetiredPtr = mix.lastRetiredPtr;
    pub const helpers = mix.helpers;
    pub const setClockHook = mix.setClockHook;
    pub const exactTime = mix.exactTime;
    pub const resyncClock = mix.resyncClock;
    pub const isSleeping = mix.isSleeping;
    pub const sleepStop = mix.sleepStop;
    pub const hasQueuedWork = mix.hasQueuedWork;
    pub const traceFlags = mix.traceFlags;
    pub const writeTrace = mix.writeTrace;
    pub const saveCore = mix.saveCore;
    pub const restoreCore = mix.restoreCore;
    const syncClock = mix.syncClock;
    const from = mix.from;
    const stopWith = mix.stopWith;

    pub const helper_table = [_]interp.Helper{mix.hClockSync};

    pub const Core = struct { last_retired: u64 };
    pub const snap = @import("snapcopy.zig").Copy(@This(), Core, .{ .not_state = &.{
        "state",        "stop",    "redirect",   "tb_flush", "remap",    "yielded",    "exc_timed", "unalign_trap",
        "exit_request", "monitor", "clock_hook", "sleeping", "sleep_pc", "pending_on", "cfg",
    } });
    pub fn afterRestore(self: *@This(), _: *const Core) void {
        self.stop = null;
    }

    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        try w.print("pc={x} n={d} f={d}\n", .{ at, bytes.len, flags });
    }
};

test "Mixin: each flag is read once and cleared, each pointer is its field" {
    var c: TestCpu = .{ .stop = .{ .wfi = 4 }, .redirect = true, .tb_flush = true, .remap = 3, .yielded = true, .exc_timed = true };
    try testing.expectEqual(@as(?Stop, .{ .wfi = 4 }), c.takeStop());
    try testing.expectEqual(@as(?Stop, null), c.takeStop());
    try testing.expect(c.redirected() and !c.redirected());
    try testing.expect(c.takeTbFlush() and !c.takeTbFlush());
    try testing.expectEqual(@as(u2, 3), c.takeRemap());
    try testing.expectEqual(@as(u2, 0), c.takeRemap());
    try testing.expect(c.takeYield() and !c.takeYield());
    try testing.expect(c.exceptionTimed() and !c.exceptionTimed());
    try testing.expect(c.trapUnalignedPtr() == &c.unalign_trap);
    try testing.expect(c.exitRequestPtr() == &c.exit_request);
    try testing.expect(c.monitorPtr() == &c.monitor);
    try testing.expect(c.lastRetiredPtr() == &c.last_retired);
    try testing.expectEqual(@as(usize, 8), c.stateBytes().len);
    try testing.expectEqual(@intFromPtr(&c.state), @intFromPtr(c.stateBytes().ptr));
    try testing.expectEqual(@as(usize, 1), c.helpers().len);
    try testing.expect(TestCpu.from(&c) == &c);
    try testing.expectError(interp.HelperError.Stop, @as(interp.HelperError!void, c.stopWith(.{ .halt = 8 })));
    try testing.expectEqual(@as(?Stop, .{ .halt = 8 }), c.stop);
}

test "Mixin: sleep, time, trace and snapshot" {
    var c: TestCpu = .{};
    try testing.expect(!c.isSleeping());
    c.sleeping = .wfi;
    c.sleep_pc = 0x40;
    try testing.expect(c.isSleeping());
    try testing.expectEqual(Stop{ .wfi = 0x40 }, c.sleepStop());
    try testing.expect(!c.hasQueuedWork());
    c.pending_on = 1;
    try testing.expect(c.hasQueuedWork());

    // A bool `sleeping` is read as it is.
    const B = struct {
        sleeping: bool = true,
        const isSleeping = Mixin(@This()).isSleeping;
    };
    var b: B = .{};
    try testing.expect(b.isSleeping());

    // syncClock calls the hook, and only with exact time takes its clock;
    // the clock_sync helper calls the hook's boundary (a joined trace's
    // swallowed block boundary), not the mid-instruction sync.
    const Hook = struct {
        calls: u32 = 0,
        boundaries: u32 = 0,
        now: u64 = 55,
        fn tick(ctx: *anyopaque) void {
            const h: *@This() = @ptrCast(@alignCast(ctx));
            h.calls += 1;
        }
        fn boundary(ctx: *anyopaque) void {
            const h: *@This() = @ptrCast(@alignCast(ctx));
            h.boundaries += 1;
        }
    };
    var hook: Hook = .{};
    c.setClockHook(.{ .ctx = &hook, .func = Hook.tick, .boundary = Hook.boundary, .now = &hook.now });
    c.syncClock();
    try testing.expectEqual(@as(u32, 0), hook.calls);
    c.cfg.exact_time = true;
    try testing.expect(c.exactTime());
    c.syncClock();
    try testing.expectEqual(@as(u32, 1), hook.calls);
    try testing.expectEqual(@as(u64, 55), c.last_retired);
    _ = try TestCpu.helper_table[0](&c, &.{});
    try testing.expectEqual(@as(u32, 1), hook.calls);
    try testing.expectEqual(@as(u32, 1), hook.boundaries);
    c.resyncClock(9);
    try testing.expectEqual(@as(u64, 9), c.last_retired);

    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try c.writeTrace(&w, 0x100);
    c.cfg.trace_fp = true;
    try c.writeTrace(&w, 0x104);
    try testing.expectEqualStrings("pc=100 n=8 f=0\npc=104 n=8 f=1\n", w.buffered());

    const core = c.saveCore();
    try testing.expectEqual(@as(u64, 9), core.last_retired);
    var d: TestCpu = .{ .stop = .{ .wfi = 0 } };
    d.restoreCore(core);
    try testing.expectEqual(@as(u64, 9), d.last_retired);
    try testing.expectEqual(@as(?Stop, null), d.stop);
}

test "Mixin: what it declares meets the contract's signatures" {
    const p = comptime contract.cpuProblems(TestCpu).?;
    inline for (.{ "takeStop", "redirected", "stateBytes", "trapUnalignedPtr", "helpers", "isSleeping", "sleepStop", "writeTrace", "takeTbFlush", "takeRemap", "exitRequestPtr", "monitorPtr", "setClockHook", "exactTime", "exceptionTimed", "lastRetiredPtr", "takeYield" }) |n| {
        if (std.mem.indexOf(u8, p, " " ++ n ++ ":") != null or std.mem.indexOf(u8, p, " " ++ n ++ " -- ") != null) {
            std.debug.print("{s}", .{p});
            return error.ContractNotMet;
        }
    }
}

test "timed: a timebase's fields, and exact time; without one the defaults" {
    const Tb = struct { tick_ns: u32, count_hz: u64, boot_ticks: u32 = 0 };
    const Config = struct { tick_ns: u32 = 1, count_hz: u64 = 500, boot_ticks: u32 = 0, exact_time: bool = false, other: u8 = 0 };
    const none: ?Tb = null;
    try testing.expectEqual(Config{ .other = 3 }, timed(Config, none, .{ .other = 3 }));
    const some: ?Tb = .{ .tick_ns = 4, .count_hz = 9, .boot_ticks = 2 };
    try testing.expectEqual(Config{ .tick_ns = 4, .count_hz = 9, .boot_ticks = 2, .exact_time = true, .other = 3 }, timed(Config, some, .{ .other = 3 }));
    // A configuration with only some of the fields takes those.
    const Few = struct { exact_time: bool = false };
    try testing.expectEqual(Few{ .exact_time = true }, timed(Few, some, .{}));
    try testing.expectEqual(Few{}, timed(Few, none, .{}));
}
