//! `ladybug fuzz`: the two ways to drive the fuzz loop from the command line.
//!
//!   --afl                   speak the AFL++ forkserver protocol, so
//!                           `afl-fuzz` drives ladybug with its own scheduling,
//!                           mutation and crash triage. Coverage is shared
//!                           through `__AFL_SHM_ID`; each testcase is the file
//!                           argument (`@@`), which AFL rewrites every round.
//!   --corpus DIR --out DIR  a standalone loop: mutate the corpus in memory,
//!                           save inputs that reach new code, and save crashes.
//!                           Works with no AFL installed.
//!
//! Both share the snapshot fuzzer in `fuzz/fuzz.zig`: boot once, snapshot at
//! the start point, then restore-and-run per input.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const ladybug = @import("ladybug");
const cli = ladybug.cli;
const session_mod = ladybug.session;
const fuzz = ladybug.emu.fuzz;
const OutputWatch = ladybug.emu.output_watch.OutputWatch;
const fuzz_triage = @import("fuzz_triage.zig");
const FuzzTriage = fuzz_triage.Triage;

// The libc bits the forkserver needs. libc is already linked for dlopen.
const host = ladybug.host;

const c = struct {
    extern "c" fn fork() c_int;
    extern "c" fn waitpid(pid: c_int, status: ?*c_int, options: c_int) c_int;
    extern "c" fn shmat(shmid: c_int, shmaddr: ?*const anyopaque, shmflg: c_int) ?*anyopaque;
    extern "c" fn raise(sig: c_int) c_int;
    extern "c" fn _exit(code: c_int) noreturn;
    extern "c" fn getenv(name: [*:0]const u8) ?[*:0]u8;
    extern "c" fn pause() c_int;
};

/// Monotonic nanoseconds, for the exec-rate report.
fn monoNs() u64 {
    return host.monotonicNs();
}

/// A best-effort write to a raw fd (the forkserver pipes). Returns false on
/// error, which the caller treats as AFL going away.
fn rawWrite(fd: i32, bytes: []const u8) bool {
    return (host.write(fd, bytes) orelse 0) == bytes.len;
}

fn rawRead(fd: i32, bytes: []u8) usize {
    return host.read(fd, bytes);
}

const SIGABRT = 6;

fn startSpec(s: cli.StartSpec, sess: *session_mod.Session) fuzz.StartPoint {
    return switch (s) {
        .entry => .entry,
        .pc => |p| .{ .pc = p.addr orelse sess.symbol(p.name) orelse 0 },
        .mmio => |name| .{ .mmio_read = name },
        .snapshot => .current,
    };
}

/// Build the session and prime the fuzzer at the start point. On failure the
/// message is already printed; returns null.
fn primed(
    gpa: Allocator,
    io: Io,
    opts: cli.FuzzOptions,
    err: *Io.Writer,
    session_out: **session_mod.Session,
    external_map: ?[]u8,
    /// Where the console goes: watched for the markers, then dropped.
    watch: *OutputWatch,
    /// The calling convention and compare functions (FZ-3..5), when a
    /// feature wants them; freed by `Extras.deinit` after the fuzzer.
    extras: *Extras,
) !?*fuzz.Fuzzer {
    ladybug.emu_run.addMarkers(watch, opts.markers.items());
    var sdiag = session_mod.Diagnostic{};
    const s = session_mod.Session.create(gpa, io, .{
        .machine_path = opts.machine,
        .image_path = opts.image,
        .plugins = opts.plugins(),
        // The guest's console output is noise during fuzzing; dropped,
        // once the markers have seen it.
        .console = if (watch.active()) &watch.interface else null,
        .log_out = null,
        .semihosting = if (opts.semihosting) true else null,
        .mmio_models = opts.mmio_models,
        // Discoveries go to the out file if given, else back into the input
        // model file (the standard fuzzing discovery flow).
        .mmio_models_out = if (opts.mmio_models_out.len > 0) opts.mmio_models_out else opts.mmio_models,
        // A fuzzer wants the first fault reported as a crash, not run through
        // a fault handler -- unless --deliver-faults asks otherwise (firmware
        // whose fault handlers are part of normal flow).
        .stop_on_fault = !opts.deliver_faults,
    }, &sdiag) catch |e| switch (e) {
        error.SetupFailed => {
            try err.print("ladybug: {s}\n", .{sdiag.message()});
            return null;
        },
        else => return e,
    };
    session_out.* = s;

    // Start from a snapshot: the machine as it holds it, before priming.
    if (opts.start == .snapshot) {
        const path = opts.start.snapshot;
        var snap = (try ladybug.emu_run.readSnapshot(gpa, io, path, err)) orelse {
            s.destroy();
            return null;
        };
        defer snap.deinit();
        _ = s.boot();
        s.apply(&snap, false) catch |e| {
            switch (e) {
                error.Refused => try err.print("ladybug: cannot start from '{s}': {s}\n", .{ path, s.snap_diag.message() }),
                else => try err.print("ladybug: cannot start from '{s}': {t}\n", .{ path, e }),
            }
            s.destroy();
            return null;
        };
    }

    if (!try ladybug.emu_run.startPcKnown(s, opts.start, err)) {
        s.destroy();
        return null;
    }
    // A campaign gets no superblock traces either way -- the coverage map
    // needs every block boundary, which is exactly what a trace swallows --
    // but the flag is accepted and applied, so a campaign can say so.
    s.setTraceOpt(!opts.no_trace_opt);
    if (!opts.afl and (opts.cmplog or opts.sanitize or opts.triage or opts.json)) {
        if (ladybug.fuzz_abi.Impl.init(s)) |impl| {
            const p = try gpa.create(ladybug.fuzz_abi.Impl);
            p.* = impl;
            extras.abi_impl = p;
            extras.gpa = gpa;
            if (opts.cmplog) extras.cmp_funcs = try ladybug.fuzz_abi.cmpFuncs(gpa, s, p.abi());
            if (opts.sanitize) extras.san = try ladybug.fuzz_abi.sanitizer(gpa, s, p.abi(), &extras.san_funcs, &extras.san_code);
        }
    }
    if (opts.sanitize and extras.san == null) {
        try err.print("ladybug: --sanitize needs a calling convention, and this core ({s}) has none here\n", .{s.traceArch().arch});
        s.destroy();
        return null;
    }
    const fz = s.fuzzer(.{
        .start = startSpec(opts.start, s),
        .max_insns = opts.max_insns,
        .map_size = opts.map_size,
        .external_map = external_map,
        .console_input = opts.console_input,
        .watch = if (watch.active()) watch else null,
        .abi = if (extras.abi_impl) |p| p.abi() else null,
        .cmp_funcs = extras.cmp_funcs,
        .sanitizer = extras.san,
    }) catch |e| switch (e) {
        error.UnsupportedArch => {
            try err.print("ladybug: fuzz drives one core; this machine has {d}\n", .{s.coreCount()});
            s.destroy();
            return null;
        },
        else => return e,
    };
    errdefer fz.destroy();
    fz.prime() catch |e| {
        if (s.sys.failure.message()) |m| {
            try err.print("ladybug: stop: plugin-error {s}\n", .{m});
        } else try err.print("ladybug: could not reach the fuzzing start point: {t}\n", .{e});
        fz.destroy();
        s.destroy();
        return null;
    };
    return fz;
}

/// What `primed` builds beside the fuzzer and the session.
const Extras = struct {
    gpa: ?Allocator = null,
    abi_impl: ?*ladybug.fuzz_abi.Impl = null,
    cmp_funcs: []fuzz.CmpFunc = &.{},
    san: ?*fuzz.Sanitizer = null,
    san_funcs: []ladybug.emu.sanitizer.Func = &.{},
    san_code: [][2]u64 = &.{},

    fn deinit(self: *Extras) void {
        const gpa = self.gpa orelse return;
        if (self.san) |p| {
            p.deinit();
            gpa.destroy(p);
        }
        gpa.free(self.san_funcs);
        gpa.free(self.san_code);
        if (self.abi_impl) |p| gpa.destroy(p);
        gpa.free(self.cmp_funcs);
        self.* = .{};
    }
};

/// The table-made usage (cli.zig, PLAN.md M32 ST-13).
const fuzz_usage = cli.fuzz_usage;

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    for (args) |a| {
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try out.writeAll(fuzz_usage);
            return 0;
        }
    }
    var diag = cli.Diagnostic{};
    const opts = cli.parseFuzz(args, &diag) catch |e| {
        try err.print("ladybug: {s}", .{cli.explain(e)});
        if (diag.arg.len > 0) try err.print(": '{s}'", .{diag.arg});
        try err.writeByte('\n');
        return 2;
    };
    if (opts.solve_stalled == 0 and (opts.solver.len > 0 or opts.sym_timeout != null or opts.solve_queries != null)) {
        try err.writeAll("ladybug: --solver, --solve-queries and --sym-timeout are --solve-stalled's\n");
        return 2;
    }
    if (opts.solve_stalled > 0) {
        if (opts.afl) {
            try err.writeAll("ladybug: --solve-stalled is the standalone loop's (--corpus, --out): under --afl the queue is AFL's\n");
            return 2;
        }
        if (opts.solve_queries) |q| if (q == 0 or q > std.math.maxInt(u32)) {
            try err.print("ladybug: --solve-queries {d}: expected 1 or more\n", .{q});
            return 2;
        };
        // A solver that is not there would answer every query `failed`
        // and the campaign run to its end as if asked: said now.
        if (opts.solver.len > 0 and !std.mem.eql(u8, opts.solver, "none") and !solverThere(io, opts.solver)) {
            try err.print("ladybug: --solver {s}: no such command\n", .{opts.solver});
            return 2;
        }
        if (opts.sym_timeout) |ms| if (ms == 0 or ms > solve.max_timeout_ms) {
            try err.print("ladybug: --sym-timeout {d}: expected 1 to {d} (milliseconds, a week)\n", .{ ms, solve.max_timeout_ms });
            return 2;
        };
    }
    if (opts.afl) return runAfl(gpa, io, opts, err);
    return runStandalone(gpa, io, opts, out, err);
}

// -- the solver's hand-offs (--solve-stalled, PLAN.md M33 FT-13 S5) -----------

/// Is `cmd`'s first word a file: as it is spelled when it has a '/', on
/// the PATH otherwise? (The PATH is read for a solver that was asked
/// for by name, never to choose one.)
fn solverThere(io: Io, cmd: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, cmd, ' ');
    const prog = it.next() orelse return false;
    const cwd = Io.Dir.cwd();
    if (std.mem.indexOfScalar(u8, prog, '/') != null) return if (cwd.access(io, prog, .{})) |_| true else |_| false;
    const path = if (std.c.getenv("PATH")) |v| std.mem.span(v) else return false;
    var dirs = std.mem.tokenizeScalar(u8, path, ':');
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    while (dirs.next()) |d| {
        const full = std.fmt.bufPrint(&buf, "{s}/{s}", .{ d, prog }) catch continue;
        if (cwd.access(io, full, .{})) |_| return true else |_| {}
    }
    return false;
}

const solve = ladybug.solve;

/// What the hand-offs of a campaign did.
const SolveStats = struct {
    hand_offs: u64 = 0,
    /// Queue entries whose path is all asked about.
    entries_done: u64 = 0,
    /// The campaign's execs the hand-offs made: the entries' runs and
    /// the answers'.
    execs: u64 = 0,
    queries: u64 = 0,
    /// Answers that reached new coverage (queue finds) or crashed anew.
    finds: u64 = 0,
    tally: solve.Concolic.Tally = .{},

    fn add(self: *SolveStats, t: solve.Concolic.Tally) void {
        inline for (@typeInfo(solve.Concolic.Tally).@"struct".fields) |f| @field(self.tally, f.name) += @field(t, f.name);
    }
};

/// A queue entry as the solver sees it: where its own expansion starts
/// (past the branch a solver's answer flipped; 0 for a seed or a
/// mutator's find), where its next turn goes on, and whether its path is
/// all asked about.
const SolveEntry = struct { next: usize = 0, done: bool = false };

/// How the concolic runs are made: the fuzzer's own exec, so from its
/// snapshot, with its markers, sanitizer and budget.
const SolveRunner = struct {
    fz: *fuzz.Fuzzer,
    result: ?fuzz.ExecResult = null,
    /// The exec's own error (a plugin's, a restore's): the campaign ends.
    failed: ?anyerror = null,

    fn run(ctx: *anyopaque, input: []const u8) anyerror!void {
        const self: *SolveRunner = @ptrCast(@alignCast(ctx));
        self.result = null;
        self.result = self.fz.exec(input) catch |e| {
            self.failed = e;
            return e;
        };
    }
};

/// The standalone loop's bookkeeping of one exec: the first crash, the
/// triage's note, the saved case.
const Campaign = struct {
    gpa: Allocator,
    io: Io,
    opts: *const cli.FuzzOptions,
    err: *Io.Writer,
    queue_path: []const u8,
    crash_path: []const u8,
    /// The queue: seed inputs, plus every input that found new coverage.
    queue: std.ArrayList([]u8) = .empty,
    stage: *ladybug.emu.i2s.Stage,
    triage: *?FuzzTriage,
    saved: u64 = 0,
    crashes: u64 = 0,
    /// The first crashing exec, counting from 1, and how it ended: what a
    /// replay of its input from the start point must give again.
    first_crash: ?u64 = null,
    first_result: fuzz.ExecResult = undefined,
    i2s_finds: u64 = 0,

    /// Exec number `n` (from 1) ran `input` and ended as `r`. `replay`:
    /// a run of a queue entry, no find. Returns whether the campaign
    /// ends here (--stop-on-crash).
    fn account(self: *Campaign, n: u64, input: []const u8, r: fuzz.ExecResult, replay: bool, from_i2s: bool) !bool {
        const opts = self.opts;
        // Save a crash or a queue input only when it reached new code, so
        // the output dirs hold distinct paths rather than thousands of
        // near-identical mutations (and, with --stop-on-crash, the crash).
        const first = r.outcome == .crash and self.first_crash == null;
        if (first) {
            self.first_crash = n;
            self.first_result = r;
        }
        if (r.outcome == .crash) if (self.triage.*) |*t| try t.note(n, input, r);
        if ((r.new_edges > 0 and !(replay and r.outcome != .crash)) or (first and opts.stop_on_crash)) {
            if (r.outcome == .crash) {
                self.crashes += 1;
                try writeCase(self.io, self.crash_path, self.crashes, input, self.err);
            } else {
                self.saved += 1;
                if (from_i2s) self.i2s_finds += 1;
                try self.queue.append(self.gpa, try self.gpa.dupe(u8, input));
                try writeCase(self.io, self.queue_path, self.saved, input, self.err);
                if (opts.cmplog) try self.stage.add(self.queue.items[self.queue.items.len - 1]);
            }
        }
        return first and opts.stop_on_crash;
    }
};

/// The solver side of a campaign.
const Solver = struct {
    conc: *solve.Concolic,
    runner: *SolveRunner,
    entries: std.ArrayList(SolveEntry) = .empty,
    stats: SolveStats = .{},
    choice: solve.SolverChoice,
    /// Where an external solver's query files go ("" with the
    /// enumeration: none are kept).
    dir: []const u8,
    timeout_ms: u64,
    /// Execs in a row without new coverage.
    stale: u64 = 0,

    const Ended = enum { go_on, stop, failed };

    /// The campaign has stalled: queue entries not yet done are
    /// expanded, the newest first (a find is the entry whose path has
    /// the most that was never asked about; a solver's own find is
    /// taken up at once, as the generational search does), one after
    /// another until the hand-off's queries (`--solve-queries`) are
    /// spent or none is left. `i` is the index of the last exec made
    /// (the loop's), advanced by each exec made here; none is made at
    /// or past `limit`.
    fn handOff(self: *Solver, camp: *Campaign, io: Io, i: *u64, limit: u64) !Ended {
        var budget: u64 = camp.opts.solve_queries orelse 64;
        var first = true;
        while (budget > 0) {
            while (self.entries.items.len < camp.queue.items.len) try self.entries.append(camp.gpa, .{});
            var ei = self.entries.items.len;
            while (ei > 0 and self.entries.items[ei - 1].done) ei -= 1;
            if (ei == 0) break;
            if (limit != 0 and i.* + 1 >= limit) break;
            if (first) self.stats.hand_offs += 1;
            first = false;
            var asked: u64 = 0;
            const ended = try self.expandEntry(camp, io, i, limit, ei - 1, @intCast(budget), &asked);
            if (ended != .go_on) return ended;
            // An entry not done with nothing asked: the exec budget ran
            // out under it.
            if (asked == 0 and !self.entries.items[ei - 1].done) break;
            budget -|= asked;
        }
        return .go_on;
    }

    /// One entry's turn: its run, at most `max_queries` queries from
    /// where its last turn stopped, and each answer's run.
    fn expandEntry(self: *Solver, camp: *Campaign, io: Io, i: *u64, limit: u64, ei: usize, max_queries: u32, asked: *u64) !Ended {
        const gpa = camp.gpa;
        const err = camp.err;
        const cc = self.conc;
        const input = camp.queue.items[ei];
        i.* += 1;
        self.stats.execs += 1;
        self.runner.result = null;
        const ex = cc.expandBegin(io, self.dir, input, self.entries.items[ei].next, max_queries, self.choice, self.timeout_ms, err) catch |e| {
            if (self.runner.failed != null) return .failed;
            // The solver's side failed (its process, a file): this entry
            // is given up, the campaign goes on.
            try err.print("  solve: queue entry {d}: {t}\n", .{ ei + 1, e });
            self.entries.items[ei].done = true;
            self.stats.entries_done += 1;
            self.stats.add(cc.tally());
            cc.expandEnd();
            if (self.runner.result) |r| {
                if (try camp.account(i.* + 1, input, r, true, false)) return .stop;
            } else {
                // No run was made: no exec to count.
                i.* -= 1;
                self.stats.execs -= 1;
            }
            return .go_on;
        };
        defer cc.expandEnd();
        asked.* = ex.asked;
        self.stats.queries += ex.asked;
        self.entries.items[ei].next = ex.next;
        self.entries.items[ei].done = ex.done;
        if (ex.done) self.stats.entries_done += 1;
        var ended: Ended = .go_on;
        if (try camp.account(i.* + 1, input, self.runner.result.?, true, false)) ended = .stop;
        if (ended == .go_on) for (ex.children) |ch| {
            if (limit != 0 and i.* + 1 >= limit) break;
            i.* += 1;
            self.stats.execs += 1;
            const rp = cc.replayChild(ch) catch {
                if (self.runner.failed != null) {
                    ended = .failed;
                    break;
                }
                continue;
            };
            if (rp.verdict == .missed) {
                const q = cc.queries.items[ch.query];
                try err.print("  solve: exec {d}: the answer for 0x{x}#{d} did not take it the other way (sat+missed)\n", .{ i.* + 1, q.branch.pc, q.branch.occ });
            }
            const had = camp.queue.items.len;
            const had_crashes = camp.crashes;
            const stop = try camp.account(i.* + 1, ch.input, self.runner.result.?, false, false);
            if (camp.queue.items.len > had) {
                // A find: its own expansion starts past the branch its
                // answer flipped (the generational search's bound).
                while (self.entries.items.len < camp.queue.items.len) try self.entries.append(gpa, .{});
                self.entries.items[self.entries.items.len - 1] = .{ .next = ch.bound };
                self.stats.finds += 1;
            } else if (camp.crashes > had_crashes) self.stats.finds += 1;
            if (stop) {
                ended = .stop;
                break;
            }
        };
        self.stats.add(cc.tally());
        return ended;
    }

    fn writeText(self: *const Solver, err: *Io.Writer) !void {
        const s = self.stats;
        const t = s.tally;
        try err.print(
            "  solve: {d} hand-off(s), {d} entries done, {d} execs, {d} queries ({d} sat+reached, {d} sat+missed, {d} unsat, {d} unknown, {d} timeout, {d} no-solver, {d} failed), {d} finds\n",
            .{ s.hand_offs, s.entries_done, s.execs, s.queries, t.sat_reached, t.sat_missed, t.unsat, t.unknown, t.timeout, t.no_solver, t.failed, s.finds },
        );
    }

    fn writeJson(self: *const Solver, jw: *std.json.Stringify, opts: *const cli.FuzzOptions) !void {
        const s = self.stats;
        try jw.beginObject();
        try jw.objectField("stalled");
        try jw.write(opts.solve_stalled);
        try jw.objectField("solver");
        try jw.write(if (self.choice == .none) "enumeration" else opts.solver);
        try jw.objectField("hand_offs");
        try jw.write(s.hand_offs);
        try jw.objectField("entries_done");
        try jw.write(s.entries_done);
        try jw.objectField("execs");
        try jw.write(s.execs);
        try jw.objectField("queries");
        try jw.write(s.queries);
        try jw.objectField("flips");
        try jw.beginObject();
        inline for (@typeInfo(solve.Concolic.Tally).@"struct".fields) |f| {
            try jw.objectField(f.name);
            try jw.write(@field(s.tally, f.name));
        }
        try jw.endObject();
        try jw.objectField("finds");
        try jw.write(s.finds);
        try jw.endObject();
    }
};

// -- standalone --------------------------------------------------------------

const MAX_INPUT = 1 << 16;
/// Input-to-state candidates made from one queue entry's compares, at most.
const I2S_CAP = 4096;

fn runStandalone(gpa: Allocator, io: Io, opts: cli.FuzzOptions, out: *Io.Writer, err: *Io.Writer) !u8 {
    // The output layout first, so it is there however the run ends --
    // including a start point the boot never reaches.
    const cwd = Io.Dir.cwd();
    var queue_dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const queue_path = std.fmt.bufPrint(&queue_dir_buf, "{s}/queue", .{opts.out}) catch return 3;
    var crash_dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    const crash_path = std.fmt.bufPrint(&crash_dir_buf, "{s}/crashes", .{opts.out}) catch return 3;
    for ([_][]const u8{ opts.out, queue_path, crash_path }) |d| {
        cwd.createDirPath(io, d) catch |e| {
            try err.print("ladybug: cannot create '{s}': {t}\n", .{ d, e });
            return 3;
        };
    }

    var session: *session_mod.Session = undefined;
    var watch = OutputWatch.init(null);
    var extras: Extras = .{};
    defer extras.deinit();
    const fz = (try primed(gpa, io, opts, err, &session, null, &watch, &extras)) orelse return 3;
    defer fz.destroy();
    defer session.destroy();

    // Input-to-state (FZ-3): each queue entry, oldest first, through the
    // stage (ladybug.emu.i2s.Stage), every other exec while it has work --
    // the rest are havoc, so a check the stage cannot see past (a bit
    // test) is still mutated at.
    var stage = ladybug.emu.i2s.Stage.init(gpa, I2S_CAP);
    defer stage.deinit();
    var triage: ?FuzzTriage = null;
    defer if (triage) |*t| t.deinit();
    var camp: Campaign = .{ .gpa = gpa, .io = io, .opts = &opts, .err = err, .queue_path = queue_path, .crash_path = crash_path, .stage = &stage, .triage = &triage };
    const queue = &camp.queue;
    defer {
        for (queue.items) |q| gpa.free(q);
        queue.deinit(gpa);
    }
    try loadCorpus(gpa, io, opts.corpus, queue);
    if (queue.items.len == 0) {
        // Without a seed, start from a single zero byte.
        try queue.append(gpa, try gpa.dupe(u8, &.{0}));
    }
    try err.print("ladybug fuzz: {d} seed input(s), start {s}\n", .{ queue.items.len, @tagName(opts.start) });
    // A port on a named stream reads only its record, and no mutation
    // makes a record: with none in any seed it is silent in every exec.
    const streams = ladybug.emu.streams;
    var unfed = false;
    for (session.sys.net_ports.items) |q| {
        if (!seedsHold(queue.items, q.port.streamName(), .frames)) {
            try noRecord(err, "net", q.name, q.port.streamName(), "frames", 4);
            unfed = true;
        }
    }
    for (session.sys.usb_ports.items) |q| {
        if (!seedsHold(queue.items, q.port.streamName(), streams.Kind.transfers)) {
            try noRecord(err, "usb", q.name, q.port.streamName(), "transfers", 5);
            unfed = true;
        }
    }
    if (unfed) return 3;

    // --solve-stalled: the tracker over the session, its runs the
    // fuzzer's own.
    var runner: SolveRunner = .{ .fz = fz };
    var solve_dir_buf: [std.fs.max_path_bytes]u8 = undefined;
    var solver: ?Solver = null;
    defer if (solver) |*sv| {
        sv.entries.deinit(gpa);
        sv.conc.deinit();
        gpa.destroy(sv.conc);
    };
    if (opts.solve_stalled > 0) {
        const external = opts.solver.len > 0 and !std.mem.eql(u8, opts.solver, "none");
        const dir: []const u8 = if (external) std.fmt.bufPrint(&solve_dir_buf, "{s}/solve", .{opts.out}) catch return 3 else "";
        if (external) cwd.createDirPath(io, dir) catch |e| {
            try err.print("ladybug: cannot create '{s}': {t}\n", .{ dir, e });
            return 3;
        };
        const cc = try gpa.create(solve.Concolic);
        cc.* = try solve.Concolic.init(gpa, session);
        solver = .{ .conc = cc, .runner = &runner, .choice = if (external) .{ .cmd = opts.solver } else .none, .dir = dir, .timeout_ms = opts.sym_timeout orelse 10_000 };
        cc.runner = .{ .ctx = &runner, .run = SolveRunner.run };
        // What the campaign feeds: the console, or the fuzz input where
        // unmapped reads take it; a typed input's streams either way.
        const sp = &session.sys.space;
        if (opts.console_input) try cc.addSource(.console) else if (sp.policy == .fuzz) try cc.addSource(.fuzz);
        try cc.addSource(.{ .stream = "*" });
        cc.prepare() catch |e| {
            try err.print("ladybug: --solve-stalled: {t}\n", .{e});
            return 3;
        };
    }

    var prng = std.Random.DefaultPrng.init(opts.seed);
    const rand = prng.random();
    var buf: [MAX_INPUT]u8 = undefined;
    // A typed queue entry is mutated record by record, by kind (PLAN.md M33
    // FT-5); a plain one by `mutate`, as it always was.
    const typed = try gpa.create(ladybug.emu.streams.Mutator);
    defer gpa.destroy(typed);

    const start_ns = monoNs();
    const limit = opts.iters;

    if (opts.cmplog) for (queue.items) |q| try stage.add(q);
    var havoc_turn = false;
    var i2s_execs: u64 = 0;

    // Crash triage (FZ-5): the image's code, for telling a wild pc.
    const code = try ladybug.emu.sanitizer.codeRanges(gpa, session.image.bytes);
    defer gpa.free(code);
    if (opts.triage or opts.json) triage = FuzzTriage.init(gpa, fz, session, code);

    var i: u64 = 0;
    while (limit == 0 or i < limit) : (i += 1) {
        // What this exec runs: the stage's next step, or a havoc mutation.
        // The stage takes no random numbers.
        var step: ?ladybug.emu.i2s.Stage.Step = null;
        if (opts.cmplog and stage.busy()) {
            if (!havoc_turn) step = try stage.next();
            havoc_turn = !havoc_turn;
        }
        const input: []const u8 = if (step) |st| st.input else blk: {
            const seed = queue.items[rand.intRangeLessThan(usize, 0, queue.items.len)];
            break :blk typed.mutate(rand, seed, &buf, mutate);
        };
        const logged = step != null and step.?.kind == .log;
        const r = (if (logged) fz.execCmpLog(input) else fz.exec(input)) catch |e| return execFailed(err, fz, e);
        if (step != null) {
            try stage.done(fz.pathHash(), if (logged) fz.log.? else null);
            i2s_execs += 1;
        }
        // The stage's baseline and log runs are of a queue entry (or one
        // that takes its path): no find, though the first exec of a
        // campaign reaches new code.
        const replay = if (step) |st| st.kind == .baseline or st.kind == .log else false;
        const from_i2s = if (step) |st| st.kind == .candidate else false;

        if (try camp.account(i + 1, input, r, replay, from_i2s)) {
            i += 1;
            break;
        }
        if (i != 0 and i % 2000 == 0) try report(err, i, fz, monoNs() - start_ns);
        if (solver) |*sv| {
            sv.stale = if (r.new_edges > 0) 0 else sv.stale + 1;
            if (sv.stale >= opts.solve_stalled) {
                sv.stale = 0;
                switch (try sv.handOff(&camp, io, &i, limit)) {
                    .go_on => {},
                    .stop => {
                        i += 1;
                        break;
                    },
                    .failed => return execFailed(err, fz, runner.failed.?),
                }
            }
        }
    }
    try report(err, i, fz, monoNs() - start_ns);
    const saved = camp.saved;
    const crashes = camp.crashes;
    const first_crash = camp.first_crash;
    const first_result = camp.first_result;
    const i2s_finds = camp.i2s_finds;
    if (opts.cmplog) try err.print("  cmplog: {d} input-to-state execs, {d} of them finds\n", .{ i2s_execs, i2s_finds });
    if (solver) |*sv| try sv.writeText(err);
    // Persist any MMIO models discovered during the run.
    session.saveModels(io) catch |e| try err.print("  could not write MMIO models: {t}\n", .{e});
    // The campaign's numbers, before triage runs anything.
    const stats = fz.stats;
    if (triage) |*t| try t.finish(io, opts.out);
    const aj = ladybug.agent_json;
    var syms = try aj.Symbols.init(gpa, &session.image, std.mem.eql(u8, session.traceArch().arch, "arm-m"));
    defer syms.deinit();
    if (opts.json) {
        // `ladybug.fuzz/1` (docs/json.md): the same facts as the `done:`
        // and `first crash:` lines, and the triage's crashes.
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(aj.schema.fuzz);
        try jw.objectField("exit_code");
        try jw.write(@as(u8, if (crashes > 0) 1 else 0));
        try jw.objectField("execs");
        try jw.write(stats.execs);
        try jw.objectField("edges");
        try jw.write(stats.edges);
        try jw.objectField("queue_finds");
        try jw.write(saved);
        try jw.objectField("crashes_saved");
        try jw.write(crashes);
        try jw.objectField("crashing_execs");
        try jw.write(stats.crashes);
        if (opts.cmplog) {
            try jw.objectField("cmplog");
            try jw.beginObject();
            try jw.objectField("input_to_state_execs");
            try jw.write(i2s_execs);
            try jw.objectField("finds");
            try jw.write(i2s_finds);
            try jw.endObject();
        }
        if (solver) |*sv| {
            try jw.objectField("solve");
            try sv.writeJson(&jw, &opts);
        }
        if (triage) |*t| {
            try jw.objectField("triage_execs");
            try jw.write(t.execs);
            try jw.objectField("crashes");
            try t.writeJson(&jw, &syms);
        }
        try jw.objectField("out");
        try jw.write(opts.out);
        // Saved crash inputs are <out>/crashes/id-000001, ...
        try jw.objectField("crash_dir");
        try jw.write(crash_path);
        try jw.objectField("first_crash");
        if (first_crash) |n| {
            try jw.beginObject();
            try jw.objectField("exec");
            try jw.write(n);
            try jw.objectField("retired");
            try jw.write(first_result.retired);
            try jw.objectField("stop");
            const cause: aj.Cause = if (first_result.marker) |m| .{ .marker = .{ .action = @tagName(m.action), .text = m.text } } else .none;
            try aj.writeStop(&jw, first_result.stop, cause, &syms, 0);
            if (first_result.sanitizer) |f| {
                try jw.objectField("sanitizer");
                try fuzz_triage.writeFinding(&jw, f, &syms);
            }
            try jw.endObject();
        } else try jw.write(null);
        try jw.endObject();
        try out.writeByte('\n');
        return if (crashes > 0) 1 else 0;
    }
    try out.print(
        "done: {d} execs, {d} edges, {d} queue finds, {d} crash input(s) saved from {d} crashing exec(s)\n",
        .{ stats.execs, stats.edges, saved, crashes, stats.crashes },
    );
    if (first_crash) |n| {
        // The stop as `emu` words it, so a replay can be compared with it.
        try out.print("first crash: exec {d}, {d} instructions, stop: ", .{ n, first_result.retired });
        if (first_result.sanitizer) |f| {
            try out.writeAll("sanitizer ");
            try f.describe(out);
        } else {
            if (first_result.marker) |m| try out.print("crash-output \"{f}\", ", .{std.zig.fmtString(m.text)});
            try first_result.stop.describe(out);
        }
        try out.writeByte('\n');
    }
    if (opts.triage) if (triage) |*t| try t.writeText(out, &syms);
    return if (crashes > 0) 1 else 0;
}

fn report(err: *Io.Writer, execs: u64, fz: *fuzz.Fuzzer, ns: u64) !void {
    const secs = @as(f64, @floatFromInt(ns)) / 1e9;
    const rate = if (secs > 0) @as(f64, @floatFromInt(execs)) / secs else 0;
    try err.print(
        "  {d} execs, {d:.0}/s, {d} edges, {d} crashing, {d} hanging\n",
        .{ execs, rate, fz.stats.edges, fz.stats.crashes, fz.stats.hangs },
    );
    err.flush() catch {};
}

/// The seeds, in name order: a directory's own order is the filesystem's,
/// and the queue's order is part of what a seed reproduces.
/// Does some seed hold the record `name` of `kind`? (True for the
/// default stream, "".)
fn seedsHold(seeds: []const []u8, name: []const u8, kind: ladybug.emu.streams.Kind) bool {
    if (name.len == 0) return true;
    for (seeds) |seed| {
        if (ladybug.emu.streams.find(seed, name)) |r| if (r.kind == kind) return true;
    }
    return false;
}

fn noRecord(err: *Io.Writer, what: []const u8, port: []const u8, name: []const u8, kind: []const u8, id: u8) !void {
    try err.print(
        \\ladybug fuzz: no seed holds a {s} record "{s}" (a typed input's, kind {d}), which the {s} port '{s}'
        \\  reads ("fuzz": "{s}"): the port would be silent in every exec. Wrap the seed's bytes as that
        \\  record ("LBS1", then the name's length, the name, the kind, a u16le length, the bytes:
        \\  docs/devices.md), or give the port "fuzz": true to read a plain seed.
        \\
    , .{ kind, name, id, what, port, name });
}

fn loadCorpus(gpa: Allocator, io: Io, path: []const u8, queue: *std.ArrayList([]u8)) !void {
    var dir = Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch return;
    defer dir.close(io);
    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        try names.append(gpa, try gpa.dupe(u8, entry.name));
    }
    std.mem.sort([]u8, names.items, {}, struct {
        fn lt(_: void, a: []u8, b: []u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt);
    for (names.items) |name| {
        const data = dir.readFileAlloc(io, name, gpa, .limited(MAX_INPUT)) catch continue;
        try queue.append(gpa, data);
    }
}

fn writeCase(io: Io, dir: []const u8, n: u64, input: []const u8, err: *Io.Writer) !void {
    var name_buf: [std.fs.max_path_bytes]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "{s}/id-{d:0>6}", .{ dir, n }) catch return;
    Io.Dir.cwd().writeFile(io, .{ .sub_path = name, .data = input }) catch |e| {
        try err.print("  could not write {s}: {t}\n", .{ name, e });
    };
}

/// A small havoc mutator: a handful of random edits per input. Not AFL's, but
/// enough for a standalone run and for the tests; real campaigns use `--afl`.
fn mutate(rand: std.Random, seed: []const u8, buf: []u8) []u8 {
    const n = @min(seed.len, buf.len);
    @memcpy(buf[0..n], seed[0..n]);
    var len = n;
    if (len == 0) {
        buf[0] = rand.int(u8);
        len = 1;
    }
    const rounds = rand.intRangeAtMost(u8, 1, 6);
    for (0..rounds) |_| {
        switch (rand.intRangeLessThan(u8, 0, 6)) {
            0 => buf[rand.intRangeLessThan(usize, 0, len)] ^= @as(u8, 1) << rand.int(u3),
            1 => buf[rand.intRangeLessThan(usize, 0, len)] = rand.int(u8),
            2 => buf[rand.intRangeLessThan(usize, 0, len)] +%= 1,
            3 => buf[rand.intRangeLessThan(usize, 0, len)] -%= 1,
            4 => buf[rand.intRangeLessThan(usize, 0, len)] = rand.intRangeLessThan(u8, 0, 2) * 0xff,
            5 => if (len < buf.len) {
                buf[len] = rand.int(u8);
                len += 1;
            },
            else => unreachable,
        }
    }
    return buf[0..len];
}

// -- AFL forkserver ----------------------------------------------------------

const FORKSRV_FD = 198;
/// ladybug's coverage granularity. AFL's map may be far larger (8 MiB in
/// recent afl-fuzz); we use only this much of it and tell AFL to match, so a
/// per-exec memset/scan of megabytes does not dominate the run.
const LB_MAP_SIZE = 1 << 16;

// AFL++ forkserver option bits (config.h).
const FS_OPT_ENABLED = 0x80000001;
const FS_OPT_MAPSIZE = 0x40000000;
fn fsOptSetMapsize(x: usize) u32 {
    return @intCast((x - 1) << 1);
}

fn envInt(name: [*:0]const u8) ?c_int {
    const v = c.getenv(name) orelse return null;
    return std.fmt.parseInt(c_int, std.mem.span(v), 10) catch null;
}

/// The classic AFL++ forkserver. The parent primes once; each round it forks,
/// the child runs one input and either exits cleanly or raises a signal so
/// AFL records a crash. The snapshot lives in the parent, so every child
/// starts from it through copy-on-write.
fn runAfl(gpa: Allocator, io: Io, opts: cli.FuzzOptions, err: *Io.Writer) !u8 {
    if (opts.testcase.len == 0) {
        try err.writeAll("ladybug: --afl needs the testcase file argument (use @@)\n");
        return 3;
    }

    // Coverage goes in AFL's shared memory when run under afl-fuzz. Run by
    // hand (no __AFL_SHM_ID), a local map is used and the one testcase is
    // executed and reported -- handy for checking a harness before launching
    // afl-fuzz.
    // ladybug uses its own map size, never larger than the shared memory AFL
    // allocated (AFL_MAP_SIZE), so it neither writes past the buffer nor
    // scans megabytes of it per exec.
    var shm_size: usize = LB_MAP_SIZE;
    if (envInt("AFL_MAP_SIZE")) |n| {
        if (n > 0) shm_size = @intCast(n);
    }
    const map_size = @min(LB_MAP_SIZE, shm_size);
    var map: ?[]u8 = null;
    if (envInt("__AFL_SHM_ID")) |shm_id| {
        const shm = c.shmat(shm_id, null, 0) orelse {
            try err.writeAll("ladybug: could not attach the AFL coverage shared memory\n");
            return 3;
        };
        map = @as([*]u8, @ptrCast(shm))[0..map_size];
    }

    var session: *session_mod.Session = undefined;
    var watch = OutputWatch.init(null);
    var extras: Extras = .{};
    defer extras.deinit();
    const fz = (try primed(gpa, io, opts, err, &session, map, &watch, &extras)) orelse return 3;
    defer fz.destroy();
    defer session.destroy();
    // AFL does its own coverage novelty classification, so skip ladybug's.
    fz.skip_fold = true;

    if (map == null) return runAflOnce(io, opts, fz, err);

    const ctl_in: i32 = FORKSRV_FD;
    const ctl_out: i32 = FORKSRV_FD + 1;

    // The forkserver handshake, announcing our real map size so AFL shrinks
    // its own view to match. If AFL is not listening the write fails.
    // Announce our map size (FS_OPT_MAPSIZE). AFL reads this hello, adopts the
    // size, and goes straight to the run loop -- it sends no reply for a
    // map-size-only announcement, so do not read one (that would consume the
    // first "go" word and desync the forkserver).
    var word: [4]u8 = undefined;
    const hello: u32 = FS_OPT_ENABLED | FS_OPT_MAPSIZE | fsOptSetMapsize(map_size);
    std.mem.writeInt(u32, &word, hello, .little);
    if (!rawWrite(ctl_out, &word)) return 0;

    var input_buf: [MAX_INPUT]u8 = undefined;
    while (true) {
        var go: [4]u8 = undefined;
        if (rawRead(ctl_in, &go) < 4) break;

        const input = readCase(io, opts.testcase, &input_buf);
        const pid = c.fork();
        if (pid < 0) return 3;
        if (pid == 0) {
            // Child: one execution, then a status AFL understands.
            //   crash -> a signal, so AFL saves it as a crash
            //   hang  -> block so AFL's own timeout classifies it as a hang
            //   error -> logged, then a plain exit (not a false crash)
            const r = fz.exec(input) catch {
                _ = host.write(2, "ladybug: fuzz exec error\n");
                c._exit(2);
            };
            switch (r.outcome) {
                .crash => {
                    _ = c.raise(SIGABRT);
                    c._exit(1);
                },
                .hang => {
                    _ = c.pause(); // AFL's -t timeout fires and records a hang
                    c._exit(0);
                },
                .ok => c._exit(0),
            }
        }
        // Parent: hand AFL the child pid, wait, hand back the status.
        std.mem.writeInt(u32, &word, @intCast(pid), .little);
        if (!rawWrite(ctl_out, &word)) break;
        var status: c_int = 0;
        _ = c.waitpid(pid, &status, 0);
        std.mem.writeInt(u32, &word, @bitCast(status), .little);
        if (!rawWrite(ctl_out, &word)) break;
    }
    return 0;
}

/// An input could not be run: a peripheral script failed (a script bug,
/// not a finding) or the machine could not be restored. Exit 3.
fn execFailed(err: *Io.Writer, fz: *fuzz.Fuzzer, e: anyerror) !u8 {
    if (fz.sys.failure.message()) |m| {
        try err.print("stop: plugin-error {s}\n", .{m});
    } else try err.print("ladybug: fuzz exec error: {t}\n", .{e});
    return 3;
}

/// Not under afl-fuzz: run the one testcase file and print the outcome. Lets
/// a user sanity-check `ladybug fuzz --afl ... input` by hand.
fn runAflOnce(io: Io, opts: cli.FuzzOptions, fz: *fuzz.Fuzzer, err: *Io.Writer) !u8 {
    var input_buf: [MAX_INPUT]u8 = undefined;
    const input = readCase(io, opts.testcase, &input_buf);
    const r = fz.exec(input) catch |e| return execFailed(err, fz, e);
    try err.print("outcome: {s} (", .{@tagName(r.outcome)});
    try r.stop.describe(err);
    try err.print("), {d} insns, {d} new edges\n", .{ r.retired, r.new_edges });
    return if (r.outcome == .crash) 1 else 0;
}

fn readCase(io: Io, path: []const u8, buf: []u8) []u8 {
    const n = Io.Dir.cwd().readFile(io, path, buf) catch return buf[0..0];
    return n;
}
