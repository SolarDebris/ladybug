//! The fuzz loop, in the library.
//!
//! A fuzzer boots the machine once to a chosen start point, snapshots
//! everything that changes -- memory, device state, and the CPU core -- and
//! then, for each input, restores that snapshot, feeds the input in, runs to
//! a stop, and reports what happened and what new code it reached.
//!
//! Restoring is cheap on purpose: only the pages an input dirtied are copied
//! back (see `emu/space.zig`), and the translation-block cache is kept unless
//! the input wrote over code. So a short input after a long boot costs a
//! handful of page copies, which is what makes a high exec rate possible.
//!
//! This is the engine under `ladybug fuzz` and under the AFL forkserver; it
//! is also usable directly from a harness that wants to drive execution and
//! read coverage itself.

const std = @import("std");
const Allocator = std.mem.Allocator;

const engine_mod = @import("engine.zig");
const Stop = engine_mod.Stop;
const RunError = engine_mod.RunErrorSet;
const system_mod = @import("system.zig");
const System = system_mod.System;
const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;
const coverage_mod = @import("coverage.zig");
const Coverage = coverage_mod.Coverage;
const output_watch = @import("output_watch.zig");
const OutputWatch = output_watch.OutputWatch;

/// Where to snapshot the machine before the fuzzed part begins.
pub const StartPoint = union(enum) {
    /// Right after reset, before any instruction. The whole firmware is
    /// fuzzed.
    entry,
    /// Wherever the machine is now: it was put there (a restored snapshot)
    /// before `prime`, which neither resets nor runs it.
    current,
    /// The first time execution reaches this address. Block-granular, so it
    /// must be a block start -- a function entry or a loop head, which is the
    /// usual harness point ("fuzz from `handle_packet`").
    pc: u64,
    /// The first read from this memory region (by name). Block-granular: the
    /// snapshot is taken at the block boundary just after that read, so the
    /// driver's setup is inside the snapshot and the fuzzed reads follow.
    mmio_read: []const u8,
};

/// What an execution amounted to, from a fuzzer's point of view.
pub const Outcome = enum {
    /// The guest stopped in a way that means nothing is wrong: halt, sleep,
    /// a breakpoint, the input running out.
    ok,
    /// A fault: an unmapped fetch, a bad access, an undefined instruction, a
    /// lockup, a branch that leaves Thumb state. What a fuzzer is hunting.
    crash,
    /// The instruction budget ran out: a hang, or just a slow input.
    hang,

    pub fn of(stop: Stop) Outcome {
        return switch (stop) {
            .unmapped_fetch, .mem_fault, .undefined_instruction, .lockup, .invalid_state, .security_fault => .crash,
            .max_insns => .hang,
            else => .ok,
        };
    }
};

pub const ExecResult = struct {
    stop: Stop,
    outcome: Outcome,
    /// Instructions this input retired.
    retired: u64,
    /// Coverage buckets this input hit that no earlier input had. Nonzero
    /// means the input reached something new.
    new_edges: usize,
    /// Pages copied back at the start of this exec. The cost of the restore,
    /// and the thing a snapshot fuzzer wants small.
    pages_restored: usize,
    /// The console marker that ended this exec (`Options.watch`), if one did.
    marker: ?output_watch.Pattern = null,
};

pub const Stats = struct {
    execs: u64 = 0,
    crashes: u64 = 0,
    hangs: u64 = 0,
    /// Distinct coverage buckets hit across every input so far.
    edges: usize = 0,
};

pub const Options = struct {
    start: StartPoint = .entry,
    /// Instructions one input may run before it counts as a hang.
    max_insns: u64 = 1_000_000,
    /// Instructions the boot to the start point may take.
    boot_max_insns: u64 = 50_000_000,
    /// Coverage map size, a power of two. AFL's default is 1 << 16.
    map_size: usize = coverage_mod.DEFAULT_MAP_SIZE,
    /// Use this coverage map instead of allocating one -- AFL's shared
    /// memory. Its length must be a power of two; `map_size` is ignored.
    external_map: ?[]u8 = null,
    /// A per-run warm-reset counter (the session's boot-loop budget) to zero
    /// before every input, so the budget is per exec, not cumulative.
    reset_counter: ?*u32 = null,
    /// The input is console receive data (`AddressSpace.console_in`, what a
    /// UART with `"rx": "console"` takes in), all of it there from the
    /// start of the exec, rather than the fuzz stream -- a booted system's
    /// way in (PLAN.md M23 FZ-2).
    console_input: bool = false,
    /// Console markers: the guest printing a `crash` pattern makes the exec
    /// a crash, an `end` pattern ends it as ok. The watch must be the
    /// writer the machine's console goes to; the fuzzer arms it for each
    /// exec and has it stop the core.
    watch: ?*OutputWatch = null,
};

pub const Error = error{
    /// The machine could not be booted to the start point: it faulted, or
    /// never reached it within `boot_max_insns`.
    BootFailed,
    /// `prime` was not called, or it failed.
    NotPrimed,
    /// A plugin refused to restore its state between inputs. A fuzzer cannot
    /// go on: the machine is no longer the one that was snapshotted.
    DeviceRestoreFailed,
    /// A peripheral's state cannot be snapshotted (a script keeps a function
    /// in `self` with no save/restore); the system's failure says which.
    Unsavable,
    /// A peripheral script raised an error; the system's failure says what.
    /// A script bug, not a finding: the campaign stops.
    PluginError,
} || RunError || Allocator.Error;

/// One captured machine state: memory, devices and the CPU core.
const Snapshot = struct {
    mem: space_mod.Snapshot,
    devices: system_mod.DeviceState,
    /// The core's `Cpu.Core`, as bytes (`Core.VTable.save`).
    core: []u8,
    /// The engine's retired-instruction count at the snapshot. Restored so
    /// the machine's clock -- SysTick, plugin icount -- starts each input
    /// from the same point; otherwise every input would see time advanced by
    /// all the inputs before it, and the run would not be reproducible.
    retired: u64,
    sleep_offset: u64,
    /// The engine's fault-loop detector, which a guest that takes faults
    /// (an OS paging) leaves set at the end of an exec.
    faults: Core.Faults,
    /// The passthrough `last_write` of each MMIO model site, so a restore is
    /// deterministic. Empty when there is no model registry.
    models: []u64,

    fn deinit(self: *Snapshot, gpa: Allocator) void {
        self.mem.deinit();
        self.devices.deinit();
        gpa.free(self.core);
        gpa.free(self.models);
    }
};

/// The core a fuzzer drives, whatever its architecture: the CPU and the
/// engine running it, behind a vtable `of` builds at comptime for the
/// frontend's `Cpu`. Everything the fuzzer does to the core goes through
/// here; the rest of a snapshot (memory, devices, models) is the system's.
pub const Core = struct {
    cpu: *anyopaque,
    engine: *anyopaque,
    vt: *const VTable,
    /// The reset before an `entry`, `pc` or `mmio_read` start point: what
    /// a boot does (a session's `boot`: the peripherals' cold reset, then
    /// the frontend's reset at the image's entry), so a find replays under
    /// `ladybug emu --input` from the same state.
    boot: Boot,

    pub const Boot = struct {
        ctx: ?*anyopaque,
        func: *const fn (ctx: ?*anyopaque) ?Stop,
    };

    /// The engine's fault-loop detector (`Engine.last_fault_pc` and the rest).
    pub const Faults = struct { pc: u64, here: u32, retired: u64 };

    pub const VTable = struct {
        /// `@sizeOf(Arch.Core)`: what `save` writes and `restore` reads.
        core_size: usize,
        save: *const fn (cpu: *anyopaque, out: []u8) void,
        restore: *const fn (cpu: *anyopaque, in: []const u8) void,
        run: *const fn (engine: *anyopaque, max_insns: u64) RunError!Stop,
        retired: *const fn (engine: *anyopaque) u64,
        sleepOffset: *const fn (engine: *anyopaque) u64,
        /// Put the clock at `retired` (+ `sleep_offset`), the fault-loop
        /// detector as it was, drop any stop request, and make the next run
        /// start fresh, as the first did.
        rewind: *const fn (engine: *anyopaque, retired: u64, sleep_offset: u64, faults: Faults) void,
        faults: *const fn (engine: *anyopaque) Faults,
        setCoverage: *const fn (engine: *anyopaque, cov: ?*Coverage) void,
        setStopAt: *const fn (engine: *anyopaque, pc: ?u64) void,
        requestStop: *const fn (engine: *anyopaque) void,
        flush: *const fn (engine: *anyopaque) void,
    };

    /// The core of a frontend's `Cpu` (`Arch`) and its `Engine(Arch)`.
    pub fn of(comptime Arch: type, cpu: *Arch, engine: *engine_mod.Engine(Arch), boot: Boot) Core {
        const E = engine_mod.Engine(Arch);
        const impl = struct {
            fn c(p: *anyopaque) *Arch {
                return @ptrCast(@alignCast(p));
            }
            fn e(p: *anyopaque) *E {
                return @ptrCast(@alignCast(p));
            }
            fn save(p: *anyopaque, out: []u8) void {
                const core = c(p).saveCore();
                @memcpy(out, std.mem.asBytes(&core));
            }
            fn restore(p: *anyopaque, in: []const u8) void {
                c(p).restoreCore(std.mem.bytesToValue(Arch.Core, in));
            }
            fn run(p: *anyopaque, max: u64) RunError!Stop {
                return e(p).run(max);
            }
            fn retired(p: *anyopaque) u64 {
                return e(p).retired();
            }
            fn sleepOffset(p: *anyopaque) u64 {
                return e(p).sleep_offset;
            }
            fn rewind(p: *anyopaque, r: u64, sleep_offset: u64, f: Faults) void {
                const en = e(p);
                en.env.retired = r;
                en.sleep_offset = sleep_offset;
                en.clock = r +% sleep_offset;
                en.last_fault_pc = f.pc;
                en.faults_here = f.here;
                en.last_fault_retired = f.retired;
                // A request the last exec ended without taking (a console
                // marker as the budget ran out) is not this one's.
                en.stop_requested = false;
                // Every input starts as the first did: the between-blocks
                // work at the start point runs again.
                en.resume_at = .fresh;
            }
            fn faults(p: *anyopaque) Faults {
                const en = e(p);
                return .{ .pc = en.last_fault_pc, .here = en.faults_here, .retired = en.last_fault_retired };
            }
            fn setCoverage(p: *anyopaque, cov: ?*Coverage) void {
                e(p).coverage = cov;
            }
            fn setStopAt(p: *anyopaque, pc: ?u64) void {
                e(p).stop_at = pc;
            }
            fn requestStop(p: *anyopaque) void {
                e(p).requestStop();
            }
            fn flush(p: *anyopaque) void {
                e(p).flush();
            }
            const vt = VTable{
                .core_size = @sizeOf(Arch.Core),
                .save = save,
                .restore = restore,
                .run = run,
                .retired = retired,
                .sleepOffset = sleepOffset,
                .rewind = rewind,
                .faults = faults,
                .setCoverage = setCoverage,
                .setStopAt = setStopAt,
                .requestStop = requestStop,
                .flush = flush,
            };
        };
        return .{ .cpu = cpu, .engine = engine, .vt = &impl.vt, .boot = boot };
    }

    fn runFor(self: Core, max_insns: u64) RunError!Stop {
        return self.vt.run(self.engine, max_insns);
    }
    fn retiredNow(self: Core) u64 {
        return self.vt.retired(self.engine);
    }
};

/// A one-shot memory hook that stops the engine at the first read of a
/// region, for the `mmio_read` start point.
const RegionTrigger = struct {
    lo: u64,
    hi: u64,
    core: Core,
    armed: bool = true,

    fn hook(ctx: ?*anyopaque, access: space_mod.Access) ?u64 {
        const self: *RegionTrigger = @ptrCast(@alignCast(ctx.?));
        if (self.armed and access.kind == .read and access.phase == .before and
            access.addr >= self.lo and access.addr < self.hi)
        {
            self.armed = false;
            self.core.vt.requestStop(self.core.engine);
        }
        return null;
    }
};

pub const Fuzzer = struct {
    gpa: Allocator,
    sys: *System,
    core: Core,
    opts: Options,

    /// This input's edges; wired into the engine.
    cov: Coverage,
    map: []u8,
    /// Whether `map` is ours to free.
    owns_map: bool,
    /// Buckets ever hit, AFL-style, for counting new coverage. One byte per
    /// bucket: a bit per count-class.
    virgin: []u8,

    snapshot: ?Snapshot = null,
    stats: Stats = .{},
    /// Skip folding this exec's map into the cumulative virgin map. AFL does
    /// its own novelty classification, so under the forkserver we save the
    /// per-exec scan over the whole map.
    skip_fold: bool = false,

    /// Heap-allocated and never moved: the engine holds a pointer to
    /// `self.cov`, so the fuzzer's address has to stay put.
    pub fn create(gpa: Allocator, sys: *System, core: Core, opts: Options) Allocator.Error!*Fuzzer {
        var map: []u8 = undefined;
        var owns = false;
        if (opts.external_map) |ext| {
            std.debug.assert(std.math.isPowerOfTwo(ext.len));
            map = ext;
        } else {
            const size = std.math.ceilPowerOfTwo(usize, @max(opts.map_size, 2)) catch opts.map_size;
            map = try gpa.alloc(u8, size);
            owns = true;
        }
        errdefer if (owns) gpa.free(map);
        @memset(map, 0);
        const virgin = try gpa.alloc(u8, map.len);
        errdefer gpa.free(virgin);
        @memset(virgin, 0);

        const self = try gpa.create(Fuzzer);
        self.* = .{
            .gpa = gpa,
            .sys = sys,
            .core = core,
            .opts = opts,
            .cov = Coverage.init(map),
            .map = map,
            .owns_map = owns,
            .virgin = virgin,
        };
        return self;
    }

    pub fn destroy(self: *Fuzzer) void {
        if (self.snapshot) |*s| s.deinit(self.gpa);
        if (self.owns_map) self.gpa.free(self.map);
        self.gpa.free(self.virgin);
        self.gpa.destroy(self);
    }

    /// The shared coverage map, for AFL. Its bytes are this exec's edge hit
    /// counts; a forkserver hands AFL a view of exactly this.
    pub fn coverageMap(self: *Fuzzer) []u8 {
        return self.map;
    }

    /// Boot to the start point and snapshot there. Call once before `exec`.
    pub fn prime(self: *Fuzzer) Error!void {
        const core = self.core;
        // The boot to the start point prints what it prints; markers count
        // from the first exec on.
        if (self.opts.watch) |w| {
            w.armed = false;
            w.on_hit = .{ .ctx = self, .func = markerHit };
        }
        if (self.opts.start != .current) {
            if (core.boot.func(core.boot.ctx)) |_| return Error.BootFailed;
        }
        core.vt.setCoverage(core.engine, &self.cov);

        switch (self.opts.start) {
            .entry, .current => {},
            .pc => |target| {
                core.vt.setStopAt(core.engine, target);
                defer core.vt.setStopAt(core.engine, null);
                const stop = try core.runFor(self.opts.boot_max_insns);
                if (stop != .requested) return Error.BootFailed;
            },
            .mmio_read => |name| {
                const region = self.sys.space.regionNamed(name) orelse return Error.BootFailed;
                var trig = RegionTrigger{ .lo = region.base, .hi = region.end(), .core = core };
                try self.sys.space.addHook(.{ .ctx = &trig, .func = RegionTrigger.hook });
                defer self.removeLastHook();
                const stop = try core.runFor(self.opts.boot_max_insns);
                if (stop != .requested) return Error.BootFailed;
            },
        }

        const core_bytes = try self.gpa.alloc(u8, core.vt.core_size);
        core.vt.save(core.cpu, core_bytes);
        var snap = Snapshot{
            .mem = try self.sys.space.snapshot(self.gpa),
            .devices = try self.sys.saveDevices(self.gpa),
            .core = core_bytes,
            .retired = core.retiredNow(),
            .sleep_offset = core.vt.sleepOffset(core.engine),
            .faults = core.vt.faults(core.engine),
            .models = if (self.sys.space.models) |m| try m.saveState(self.gpa) else &.{},
        };
        errdefer snap.deinit(self.gpa);
        self.snapshot = snap;
    }

    fn markerHit(ctx: ?*anyopaque) void {
        const self: *Fuzzer = @ptrCast(@alignCast(ctx.?));
        self.core.vt.requestStop(self.core.engine);
    }

    fn removeLastHook(self: *Fuzzer) void {
        const hooks = &self.sys.space.hooks;
        if (hooks.items.len > 0) _ = hooks.pop();
    }

    /// Restore the snapshot, run one input, and report. The input is the
    /// fuzz stream: what unmapped reads return under the `fuzz` policy, and
    /// what a peripheral asking for `fuzz_input` receives.
    pub fn exec(self: *Fuzzer, input: []const u8) Error!ExecResult {
        const snap = &(self.snapshot orelse return Error.NotPrimed);

        const pages = self.sys.space.restore(&snap.mem) catch return Error.NotPrimed;
        self.sys.restoreDevices(&snap.devices) catch return Error.DeviceRestoreFailed;
        const core = self.core;
        core.vt.restore(core.cpu, snap.core);
        // Put the clock back to the snapshot, so SysTick and plugin icount
        // start each input from the same instant -- the property a
        // reproducible fuzzer needs -- and start fresh at the start point.
        core.vt.rewind(core.engine, snap.retired, snap.sleep_offset, snap.faults);
        if (self.sys.space.models) |m| m.restoreState(snap.models);
        if (self.opts.console_input) {
            self.sys.space.input.reset(&.{});
            self.sys.space.console_in.reset(input);
        } else self.sys.space.input.reset(input);
        if (self.opts.watch) |w| {
            w.reset();
            w.armed = true;
        }
        if (self.opts.reset_counter) |c| c.* = 0;
        if (self.sys.space.code_written) core.vt.flush(core.engine);

        self.cov.reset();
        const before = core.retiredNow();
        const stop = try core.runFor(self.opts.max_insns);
        if (stop == .plugin_error) return Error.PluginError;
        const retired = core.retiredNow() - before;

        const new_edges = if (self.skip_fold) 0 else self.foldCoverage();
        // A marker decides only a run it ended: a fault or a budget that
        // came first stands.
        const marker: ?output_watch.Pattern = if (stop == .requested) if (self.opts.watch) |w| w.hitPattern() else null else null;
        const outcome: Outcome = if (marker) |m| switch (m.action) {
            .crash => .crash,
            .end, .stop => .ok,
        } else Outcome.of(stop);
        self.stats.execs += 1;
        switch (outcome) {
            .crash => self.stats.crashes += 1,
            .hang => self.stats.hangs += 1,
            .ok => {},
        }
        return .{
            .stop = stop,
            .outcome = outcome,
            .retired = retired,
            .new_edges = new_edges,
            .pages_restored = pages,
            .marker = marker,
        };
    }

    /// Fold this exec's map into the cumulative one, returning how many
    /// buckets were newly reached. AFL's hit-count classes, so a loop that
    /// runs more times can count as new coverage.
    fn foldCoverage(self: *Fuzzer) usize {
        var new: usize = 0;
        for (self.map, self.virgin) |count, *seen| {
            if (count == 0) continue;
            const bit = classBit(count);
            if (seen.* & bit == 0) {
                if (seen.* == 0) self.stats.edges += 1;
                seen.* |= bit;
                new += 1;
            }
        }
        return new;
    }
};

/// AFL's count buckets: 1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+.
fn classBit(count: u8) u8 {
    return switch (count) {
        0 => 0,
        1 => 1 << 0,
        2 => 1 << 1,
        3 => 1 << 2,
        4...7 => 1 << 3,
        8...15 => 1 << 4,
        16...31 => 1 << 5,
        32...127 => 1 << 6,
        else => 1 << 7,
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const machine_file = @import("machine_file.zig");
/// The tests' core: the M profile's (any frontend's would do).
const Cpu = @import("../arch/arm.zig").m.Cpu;
const Engine = engine_mod.Engine(Cpu);

/// A machine built in memory, with `code` in flash and RAM to run in. No
/// plugins, so no clang needed: the test firmware reads the fuzz stream from
/// an unmapped address under the `fuzz` policy.
const Harness = struct {
    sys: *System,
    cpu: *Cpu,
    engine: Engine,
    desc: machine_file.Machine,

    fn init(code: []const u16) !*Harness {
        const self = try testing.allocator.create(Harness);
        errdefer testing.allocator.destroy(self);

        var mdiag = machine_file.Diagnostic{};
        self.desc = try machine_file.parse(testing.allocator,
            \\{ "arch": "armv7m", "unmapped": "fuzz",
            \\  "memory": [
            \\    { "name": "flash", "kind": "rom", "base": 0, "size": "64K" },
            \\    { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "64K" }
            \\  ] }
        , &mdiag);
        errdefer self.desc.deinit();

        var sdiag = system_mod.Diagnostic{};
        self.sys = try System.create(testing.allocator, &self.desc, .{}, &sdiag);
        errdefer self.sys.destroy();
        try self.sys.space.writeBytes(0, std.mem.sliceAsBytes(code));

        self.cpu = try Cpu.create(testing.allocator, &self.sys.space, .{ .stop_on_fault = true });
        errdefer self.cpu.destroy(testing.allocator);
        self.sys.setIrqSink(self.cpu.irqSink());

        self.engine = Engine.init(testing.allocator, self.cpu, &self.sys.space);
        self.engine.on_block = .{ .ctx = self.sys, .func = onBlockTest };
        self.engine.timer = self.sys.timerSource();
        self.sys.setClock(&self.engine.clock);
        return self;
    }

    fn onBlockTest(ctx: ?*anyopaque, pc: u64) void {
        const sys: *System = @ptrCast(@alignCast(ctx.?));
        sys.onBlock(pc);
    }

    /// A fuzzer over this machine's core, reset through the vector table.
    fn fuzzer(self: *Harness, opts: Options) !*Fuzzer {
        const core = Core.of(Cpu, self.cpu, &self.engine, .{ .ctx = self.cpu, .func = resetCpu });
        return Fuzzer.create(testing.allocator, self.sys, core, opts);
    }

    fn resetCpu(ctx: ?*anyopaque) ?Stop {
        const cpu: *Cpu = @ptrCast(@alignCast(ctx.?));
        return cpu.reset();
    }

    fn deinit(self: *Harness) void {
        self.engine.deinit();
        self.cpu.destroy(testing.allocator);
        self.sys.destroy();
        self.desc.deinit();
        testing.allocator.destroy(self);
    }
};

// reset: read a byte from 0x60000000 (unmapped -> fuzz); if it is 'A', hit an
// undefined instruction; otherwise spin. The classic byte-triggered crash.
const crash_on_A = [_]u16{
    0x8000, 0x2000, // vt: initial SP
    0x000a, 0x0000, // vt: reset = 0xa | thumb... wait, set below
    0xf240, 0x0100, // movw r1, #0
    0xf2c6, 0x0100, // movt r1, #0x6000
    0x7808, // ldrb r0, [r1]
    0x2841, // cmp r0, #0x41
    0xd100, // bne +0
    0xde00, // udf #0
    0xe7fe, // b .
};

test "the fuzzer finds a byte-triggered crash and restores cheaply" {
    var code = crash_on_A;
    code[2] = 0x0009; // reset vector = 0x08 | thumb bit -> 0x09
    const h = try Harness.init(&code);
    defer h.deinit();

    const fz = try h.fuzzer(.{ .max_insns = 1000 });
    defer fz.destroy();
    try fz.prime();

    // Every byte but 'A' spins (halt); 'A' hits the undefined instruction.
    const ok = try fz.exec("B");
    try testing.expectEqual(Outcome.ok, ok.outcome);
    try testing.expect(ok.new_edges > 0);

    const crash = try fz.exec("A");
    try testing.expectEqual(Outcome.crash, crash.outcome);
    try testing.expect(crash.stop == .undefined_instruction);
    // A new path, so new edges the 'B' run did not take.
    try testing.expect(crash.new_edges > 0);

    // The same input again is not new coverage.
    const again = try fz.exec("A");
    try testing.expectEqual(0, again.new_edges);

    // This firmware writes no memory, so a restore copies nothing back.
    try testing.expectEqual(0, again.pages_restored);
    try testing.expectEqual(3, fz.stats.execs);
    try testing.expectEqual(2, fz.stats.crashes);
    try testing.expect(fz.stats.edges > 0);
}

// reset: store the fuzz byte into SRAM, then read it back and crash on 'Z'.
// Exercises dirty-page restore between inputs.
test "an input that writes memory restores only the pages it touched" {
    // movw r1,#0 ; movt r1,#0x6000 ; ldrb r0,[r1]      ; read fuzz byte
    // movw r2,#0 ; movt r2,#0x2000 ; strb r0,[r2]      ; store to SRAM
    // ldrb r3,[r2] ; cmp r3,#0x5a ; bne skip ; udf ; skip: b .
    var code = [_]u16{
        0x8000, 0x2000, // SP
        0x0009, 0x0000, // reset = 0x08|1
        0xf240, 0x0100, 0xf2c6, 0x0100, // r1 = 0x60000000
        0x7808, // ldrb r0,[r1]
        0xf240, 0x0200, 0xf2c2, 0x0200, // r2 = 0x20000000
        0x7010, // strb r0,[r2]
        0x7813, // ldrb r3,[r2]
        0x2b5a, // cmp r3,#0x5a
        0xd100, // bne +0
        0xde00, // udf
        0xe7fe, // b .
    };
    _ = &code;
    const h = try Harness.init(&code);
    defer h.deinit();
    const fz = try h.fuzzer(.{ .max_insns = 1000 });
    defer fz.destroy();
    try fz.prime();

    const a = try fz.exec("Z");
    try testing.expectEqual(Outcome.crash, a.outcome);
    // One SRAM page was written, so restore copies exactly one back.
    const b = try fz.exec("Q");
    try testing.expectEqual(Outcome.ok, b.outcome);
    try testing.expectEqual(1, b.pages_restored);
    // And the byte from the crashing input did not survive into this one.
    try testing.expectEqual('Q', try h.sys.space.load(0x2000_0000, 1, .little));
}

test "starting at a pc snapshots there, so earlier code runs once" {
    // movs r4,#7 ; b start ; start: read fuzz byte, crash on 'A'. `start` is
    // a branch target, so it is a block boundary the pc start point can stop
    // at.
    const code = [_]u16{
        0x8000, 0x2000, // 0000: SP
        0x000a, 0x0000, // 0004: reset = 0x08|1... set below
        0x2407, // 0008: movs r4, #7
        0xe7ff, // 000a: b 0xc
        0xf240, 0x0100, // 000c: movw r1, #0
        0xf2c6, 0x0100, // 0010: movt r1, #0x6000
        0x7808, // 0014: ldrb r0, [r1]
        0x2841, // 0016: cmp r0, #0x41
        0xd100, // 0018: bne 0x1c
        0xde00, // 001a: udf #0
        0xe7fe, // 001c: b .
    };
    var c = code;
    c[2] = 0x0009; // reset = 0x08 | thumb
    const h = try Harness.init(&c);
    defer h.deinit();
    const fz = try h.fuzzer(.{ .max_insns = 1000, .start = .{ .pc = 0x0c } });
    defer fz.destroy();
    try fz.prime();
    // r4 was set before the snapshot point and is part of it.
    try testing.expectEqual(7, h.cpu.state.r[4]);
    const crash = try fz.exec("A");
    try testing.expectEqual(Outcome.crash, crash.outcome);
}

test "count classes bucket the way AFL's do" {
    try testing.expectEqual(0, classBit(0));
    try testing.expectEqual(1, classBit(1));
    try testing.expectEqual(1 << 3, classBit(5));
    try testing.expectEqual(1 << 7, classBit(200));
}

test "the same input runs identically every time" {
    var code = crash_on_A;
    code[2] = 0x0009;
    const h = try Harness.init(&code);
    defer h.deinit();
    var fz = try h.fuzzer(.{ .max_insns = 1000 });
    defer fz.destroy();
    try fz.prime();

    const first = try fz.exec("B");
    var map0: [1 << 16]u8 = undefined;
    @memcpy(map0[0..fz.map.len], fz.map);
    const regs0 = h.cpu.state.r;

    for (0..5) |_| {
        const r = try fz.exec("B");
        try testing.expectEqual(first.retired, r.retired);
        try testing.expectEqualSlices(u8, map0[0..fz.map.len], fz.map);
        try testing.expectEqual(regs0, h.cpu.state.r);
        // No new coverage: the run is byte-for-byte the earlier one.
        try testing.expectEqual(0, r.new_edges);
    }
}

test "the warm-reset budget is per input, not per campaign" {
    // Regression (proofreader round 6): the session's reset counter was never
    // cleared between inputs, so after 100 execs that each reset once, every
    // input stopped as reset_loop.
    var code = crash_on_A;
    code[2] = 0x0009;
    const h = try Harness.init(&code);
    defer h.deinit();
    var resets: u32 = 0;
    const fz = try h.fuzzer(.{ .max_insns = 1000, .reset_counter = &resets });
    defer fz.destroy();
    try fz.prime();
    resets = 99; // as if earlier inputs had reset 99 times
    _ = try fz.exec("B");
    try testing.expectEqual(0, resets);
}

test "console markers decide an exec: a crash pattern is a crash, an end pattern ok" {
    // crash_on_A reads its byte from 0x60000000; a hook there plays the
    // console, "printing" the byte read, so the watch sees it as a UART's
    // console_write would (PLAN.md M23 FZ-2).
    var code = crash_on_A;
    code[2] = 0x0009;
    const h = try Harness.init(&code);
    defer h.deinit();
    var watch = OutputWatch.init(null);
    try watch.add("C", .crash);
    try watch.add("E", .end);
    const Echo = struct {
        fn hook(ctx: ?*anyopaque, a: space_mod.Access) ?u64 {
            const w: *OutputWatch = @ptrCast(@alignCast(ctx.?));
            if (a.kind == .read and a.phase == .after and a.addr == 0x6000_0000) w.feed(&.{@truncate(a.value)});
            return null;
        }
    };
    try h.sys.space.addHook(.{ .ctx = &watch, .func = Echo.hook });
    const fz = try h.fuzzer(.{ .max_insns = 1000, .watch = &watch });
    defer fz.destroy();
    try fz.prime();

    // 'C' and 'E' take the `b .` branch, which without a marker is a halt.
    const c = try fz.exec("C");
    try testing.expectEqual(Outcome.crash, c.outcome);
    try testing.expectEqualStrings("C", c.marker.?.text);
    try testing.expect(c.stop == .requested);
    const e = try fz.exec("E");
    try testing.expectEqual(Outcome.ok, e.outcome);
    try testing.expectEqualStrings("E", e.marker.?.text);
    const b = try fz.exec("B");
    try testing.expectEqual(Outcome.ok, b.outcome);
    try testing.expectEqual(null, b.marker);
    try testing.expect(b.stop != .requested);
    // No marker: the fault is the crash, as ever.
    const a = try fz.exec("A");
    try testing.expectEqual(Outcome.crash, a.outcome);
    try testing.expectEqual(null, a.marker);
    try testing.expectEqual(2, fz.stats.crashes);
}
