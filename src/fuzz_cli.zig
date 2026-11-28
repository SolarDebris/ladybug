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
//! Both share the snapshot fuzzer in `emu/fuzz.zig`: boot once, snapshot at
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
const linux = std.os.linux;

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
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(linux.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// A best-effort write to a raw fd (the forkserver pipes). Returns false on
/// error, which the caller treats as AFL going away.
fn rawWrite(fd: i32, bytes: []const u8) bool {
    return linux.write(fd, bytes.ptr, bytes.len) == bytes.len;
}

fn rawRead(fd: i32, bytes: []u8) usize {
    return linux.read(fd, bytes.ptr, bytes.len);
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
    for (opts.markers.items()) |m| watch.add(m.text, if (m.crash) .crash else .end) catch unreachable;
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
        const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
            try err.print("ladybug: cannot read snapshot '{s}': {t}\n", .{ path, e });
            s.destroy();
            return null;
        };
        defer gpa.free(bytes);
        var snap = ladybug.emu.snapfile.Snapshot.read(gpa, bytes) catch |e| {
            try err.print("ladybug: '{s}' is not a usable snapshot: {t}\n", .{ path, e });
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

    if (opts.start == .pc and opts.start.pc.addr == null and s.symbol(opts.start.pc.name) == null) {
        try err.print("ladybug: --start pc={s}: not a number, and no such symbol in the image\n", .{opts.start.pc.name});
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

const fuzz_usage =
    \\ladybug fuzz -- snapshot fuzzing of firmware
    \\
    \\usage: ladybug fuzz --machine M.json [options] <firmware> [@@]
    \\
    \\one mode is required:
    \\      --corpus DIR       seed inputs (standalone loop)
    \\      --out DIR          where finds and crashes are written
    \\      --afl              act as an AFL++ forkserver (testcase is @@)
    \\      --no-trace-opt     no superblock traces (a campaign has none anyway:
    \\                         the coverage map needs every block boundary)
    \\
    \\options:
    \\  -M, --machine FILE     the machine description (required)
    \\      --plugin FILE      load a peripheral plugin (.lua script or .so);
    \\                         may be repeated
    \\      --start SPEC        snapshot at entry|pc=ADDR|mmio=NAME|snapshot:FILE
    \\                          (a file from emu --snapshot-out) [default: entry];
    \\                          pc= may name an ELF symbol
    \\      --max-insns N       instructions per input before a hang [default: 1000000]
    \\      --iters N          standalone: stop after N execs (0 = forever)
    \\      --seed N           standalone: the mutator's seed [default: 0xfaceb00c];
    \\                         the same seed, corpus, image and budget find the
    \\                         same inputs at the same execs
    \\      --stop-on-crash    standalone: end at the first crashing exec
    \\      --map-size N        coverage map size (power of two) [default: 64K]
    \\      --mmio-models FILE per-site MMIO models, loaded (read-only input)
    \\      --mmio-models-out F  write discovered/inferred models here
    \\                         [default: back into --mmio-models]
    \\      --deliver-faults   run fault handlers instead of stopping (for
    \\                         firmware whose handlers are part of normal flow,
    \\                         and an OS, whose page faults are)
    \\      --console-input    the input is console receive data (a UART with
    \\                         "rx": "console"), all there at the exec's start,
    \\                         not the fuzz stream; replay with emu --console-in
    \\      --crash-output TEXT  an exec whose console prints TEXT is a crash
    \\                         (a kernel's "unhandled signal"); may be repeated
    \\      --end-output TEXT  an exec whose console prints TEXT ends there, ok
    \\                         (the harness's prompt for its next input)
    \\      --semihosting      treat BKPT 0xAB as semihosting
    \\      --cmplog           standalone: input-to-state mutation -- each queue
    \\                         entry run once logging its compares (and memcmp/
    \\                         strcmp-family calls, by symbol), then inputs
    \\                         with one operand put where the input held the
    \\                         other; every exec counts against --iters
    \\      --sanitize         heap, stack, null-page and code-write checks: the
    \\                         allocator (malloc/free, newlib's _r, pvPortMalloc/
    \\                         vPortFree, k_malloc, heap_caps_*) hooked by symbol
    \\                         with redzones and a quarantine; a finding (heap-
    \\                         buffer-overflow, use-after-free, double-free, ...)
    \\                         is a crash
    \\      --triage           standalone: after the campaign, deduplicate the
    \\                         crashes (stop kind, backtrace), minimise and
    \\                         classify each, into <out>/triage/ (always with
    \\                         --json, as its "crashes")
    \\      --json             standalone: the result as one JSON object on stdout
    \\                         (docs/json.md, ladybug.fuzz/1) in place of done:
    \\
    \\A fault is a crash: fuzzing stops at the first one (use --deliver-faults
    \\to run handlers). An input is a crash, a hang (over --max-insns), or ok.
    \\`--start` must name a point the boot deterministically reaches; the input
    \\is fed only from there, so `ladybug emu --input CRASH` replays a find.
    \\Under AFL, set afl-fuzz -t above a normal run but under a runaway one.
    \\
;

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
    if (opts.afl) return runAfl(gpa, io, opts, err);
    return runStandalone(gpa, io, opts, out, err);
}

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

    // The queue: seed inputs, plus every input that found new coverage.
    var queue: std.ArrayList([]u8) = .empty;
    defer {
        for (queue.items) |q| gpa.free(q);
        queue.deinit(gpa);
    }
    try loadCorpus(gpa, io, opts.corpus, &queue);
    if (queue.items.len == 0) {
        // Without a seed, start from a single zero byte.
        try queue.append(gpa, try gpa.dupe(u8, &.{0}));
    }
    try err.print("ladybug fuzz: {d} seed input(s), start {s}\n", .{ queue.items.len, @tagName(opts.start) });

    var prng = std.Random.DefaultPrng.init(opts.seed);
    const rand = prng.random();
    var buf: [MAX_INPUT]u8 = undefined;

    var saved: u64 = 0;
    var crashes: u64 = 0;
    // The first crashing exec, counting from 1, and how it ended: what a
    // replay of its input from the start point must give again.
    var first_crash: ?u64 = null;
    var first_result: fuzz.ExecResult = undefined;
    const start_ns = monoNs();
    const limit = opts.iters;

    // Input-to-state (FZ-3): each queue entry, oldest first, through the
    // stage (ladybug.emu.i2s.Stage), every other exec while it has work --
    // the rest are havoc, so a check the stage cannot see past (a bit
    // test) is still mutated at.
    var stage = ladybug.emu.i2s.Stage.init(gpa, I2S_CAP);
    defer stage.deinit();
    if (opts.cmplog) for (queue.items) |q| try stage.add(q);
    var havoc_turn = false;
    var i2s_execs: u64 = 0;
    var i2s_finds: u64 = 0;

    // Crash triage (FZ-5): the image's code, for telling a wild pc.
    const code = try ladybug.emu.sanitizer.codeRanges(gpa, session.image.bytes);
    defer gpa.free(code);
    var triage: ?FuzzTriage = if (opts.triage or opts.json) FuzzTriage.init(gpa, fz, session, code) else null;
    defer if (triage) |*t| t.deinit();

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
            break :blk mutate(rand, seed, &buf);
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

        // Save a crash or a queue input only when it reached new code, so
        // the output dirs hold distinct paths rather than thousands of
        // near-identical mutations (and, with --stop-on-crash, the crash).
        const first = r.outcome == .crash and first_crash == null;
        if (first) {
            first_crash = i + 1;
            first_result = r;
        }
        if (r.outcome == .crash) if (triage) |*t| try t.note(i + 1, input, r);
        if ((r.new_edges > 0 and !(replay and r.outcome != .crash)) or (first and opts.stop_on_crash)) {
            if (r.outcome == .crash) {
                crashes += 1;
                try writeCase(io, crash_path, crashes, input, err);
            } else {
                saved += 1;
                if (from_i2s) i2s_finds += 1;
                try queue.append(gpa, try gpa.dupe(u8, input));
                try writeCase(io, queue_path, saved, input, err);
                if (opts.cmplog) try stage.add(queue.items[queue.items.len - 1]);
            }
        }
        if (first and opts.stop_on_crash) {
            i += 1;
            break;
        }
        if (i != 0 and i % 2000 == 0) try report(err, i, fz, monoNs() - start_ns);
    }
    try report(err, i, fz, monoNs() - start_ns);
    if (opts.cmplog) try err.print("  cmplog: {d} input-to-state execs, {d} of them finds\n", .{ i2s_execs, i2s_finds });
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
                _ = linux.write(2, "ladybug: fuzz exec error\n", 25);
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
