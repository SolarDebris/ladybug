//! One `ladybug emu` run, composed (PLAN.md M32 ST-12): the session and
//! everything a command line attaches to it -- the binary trace's tee, the
//! debugger's console gate, the console markers, a snapshot to continue
//! from, the sanitizer, the fuzz and console input, instrumentation
//! (coverage, the profile, analysis scripts, high-level handlers), the
//! peripheral report, the MMIO log, taint (triage, a data-flow query) --
//! built in one place and taken down in one place.
//!
//! A run has one way out: every stop, including one the guest makes in its
//! reset before the first instruction (BUG-6), goes through `Run.finish`,
//! which writes the stop line, the snapshot, the report, the coverage, the
//! binary trace's stop and `--json`'s object. A setup failure returns its
//! exit status before there is a stop; `deinit` takes down whatever was
//! built either way.
//!
//! The pieces `ladybug fuzz` and the C API build too are here as functions
//! of their own (`readSnapshot`, `addMarkers`, `startPcKnown`,
//! `coverageModules`, `coverageHook`, `loadSvd`), so a run feature is
//! wired once.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const ladybug = @import("../root.zig");
const cli = ladybug.cli;
const AgentJson = ladybug.agent_json;
const Session = ladybug.session.Session;
const Stop = ladybug.session.Stop;

/// Exit statuses (main.zig's, docs/json.md).
pub const EXIT_GUEST_FAULT: u8 = 1;
pub const EXIT_SETUP: u8 = 3;

/// A bad command line: the message, then the usage text; exit 2.
pub fn usageError(err: *Io.Writer, e: cli.ParseError, diag: cli.Diagnostic, usage: []const u8) !u8 {
    try err.print("ladybug: {s}", .{cli.explain(e)});
    if (diag.arg.len > 0) try err.print(": '{s}'", .{diag.arg});
    if (diag.value.len > 0) try err.print(" '{s}'", .{diag.value});
    try err.print("\n\n{s}", .{usage});
    return 2;
}

/// `ladybug emu ARGS`: parse, then run -- as text, or with `--json` as one
/// object on stdout. `usage` is the text a bad command line gets.
pub fn command(
    gpa: Allocator,
    io: Io,
    args: []const []const u8,
    out: *Io.Writer,
    err_raw: *Io.Writer,
    usage: []const u8,
) !u8 {
    var diag = cli.Diagnostic{};
    const opts = cli.parseEmu(args, &diag) catch |e| {
        const code = try usageError(err_raw, e, diag, usage);
        for (args) |a| if (std.mem.eql(u8, a, "--json")) {
            // Name the argument (AG-7: both trial agents tried an output
            // file option, `-o`, and got a bare "unknown option").
            var mb: [600]u8 = undefined;
            const msg = std.fmt.bufPrint(&mb, "{s}{s}{s}{s}{s}{s}{s}", .{
                cli.explain(e),
                if (diag.arg.len > 0) ": '" else "",
                diag.arg[0..@min(diag.arg.len, 200)],
                if (diag.arg.len > 0) "'" else "",
                if (diag.value.len > 0) " '" else "",
                diag.value[0..@min(diag.value.len, 200)],
                if (diag.value.len > 0) "'" else "",
            }) catch cli.explain(e);
            try AgentJson.writeFailure(out, AgentJson.schema.emu, code, msg);
            break;
        };
        return code;
    };
    if (!opts.json) return run(gpa, io, opts, out, err_raw, null);

    // `--json` (PLAN.md M27 AG-1): stdout is one JSON object. The guest's
    // console is kept for it rather than printed, and stderr's last words
    // are kept too, for a run that ends before it has a stop to report.
    if (opts.debug or opts.break_len > 0 or opts.gdb.len > 0) {
        try err_raw.writeAll("ladybug: --json is for a run, not a debugging session (-i, --break, --gdb)\n");
        try AgentJson.writeFailure(out, AgentJson.schema.emu, AgentJson.Exit.usage, "--json is for a run, not a debugging session (-i, --break, --gdb)");
        return AgentJson.Exit.usage;
    }
    var con_buf: [4096]u8 = undefined;
    var con = AgentJson.Keep.init(gpa, null, .head, 1 << 20, &con_buf);
    defer con.deinit();
    var tail_buf: [1024]u8 = undefined;
    var tail = AgentJson.Keep.init(gpa, err_raw, .tail, 4096, &tail_buf);
    defer tail.deinit();
    var js = Json{ .out = out, .console = &con };
    const code = try run(gpa, io, opts, &con.interface, &tail.interface, &js);
    tail.interface.flush() catch {};
    if (!js.written) {
        con.interface.flush() catch {};
        var it = std.mem.splitBackwardsScalar(u8, tail.bytes(), '\n');
        var last: ?[]const u8 = null;
        while (it.next()) |l| if (l.len > 0) {
            last = l;
            break;
        };
        try AgentJson.writeFailure(out, AgentJson.schema.emu, code, tail.lastError() orelse last);
    }
    return code;
}

/// Where `emu --json` writes, and what it has kept.
pub const Json = struct {
    out: *Io.Writer,
    console: *AgentJson.Keep,
    written: bool = false,
};

/// Run `opts` to its stop: build the run, run it, finish it. The console
/// goes to `out`, everything else to `err_raw`; with `js`, the run's
/// object goes there at the end.
pub fn run(
    gpa: Allocator,
    io: Io,
    opts: cli.EmuOptions,
    out: *Io.Writer,
    err_raw: *Io.Writer,
    js: ?*Json,
) !u8 {
    // On the heap: the run's parts point at each other (the tee at the
    // recorder, the hooks at their state), so it must not move.
    const r = try gpa.create(Run);
    defer gpa.destroy(r);
    r.* = .{
        .gpa = gpa,
        .io = io,
        .opts = opts,
        .out = out,
        .err_raw = err_raw,
        .err = err_raw,
        .js = js,
        .console = out,
        .names_arena = std.heap.ArenaAllocator.init(gpa),
        .console_live = .{ .fd = std.posix.STDIN_FILENO, .gpa = gpa },
        .timeline = .{ .gpa = gpa },
        .cov = ladybug.emu.drcov.Coverage.init(gpa),
        .prof = ladybug.emu.profile.Profile.init(gpa),
    };
    defer r.deinit();
    if (try r.setup()) |code| return code;
    const stop = switch (try r.go()) {
        .stop => |st| st,
        .exit => |code| return code,
    };
    const code = try r.finish(stop);
    if (r.conc) |c| return r.solveAfter(c, code);
    return code;
}

/// `emu --solve`'s status when a query was not answered `sat`, or its
/// answer's replay did not take the branch the other way (docs/json.md).
pub const EXIT_UNSOLVED: u8 = 5;

/// `emu --solve`'s status when an answer cannot be trusted, whatever else
/// was found: a solver's answer failed ladybug's own check (`failed`), or
/// a sat answer's replay did not take the branch the other way -- a bug,
/// the solver's or ladybug's (docs/json.md).
pub const EXIT_UNSOUND: u8 = 6;

const fuzz_policy_refusal = "ladybug: --sym fuzz: the machine's unmapped reads do not take the fuzz input (its \"unmapped\" is not \"fuzz\"), so no load would: give the machine \"unmapped\": \"fuzz\", or another source (console, mem:ADDR+LEN)\n";

const OutputWatch = ladybug.emu.output_watch.OutputWatch;
const InputLog = ladybug.emu.input_log;

/// One run's parts. Every field that holds something to take down is
/// optional (or flagged), so `deinit` takes down exactly what `setup` got
/// to, in the reverse order.
pub const Run = struct {
    gpa: Allocator,
    io: Io,
    opts: cli.EmuOptions,
    /// The console's destination, and stderr as given.
    out: *Io.Writer,
    err_raw: *Io.Writer,
    /// stderr through the binary trace's tee, with `--trace-out`.
    err: *Io.Writer,
    js: ?*Json,

    // The binary trace: everything the run writes to stderr goes through a
    // tee into it, so `trace render` reproduces stderr exactly.
    trace_file: ?Io.File = null,
    trace_buf: [1 << 16]u8 = undefined,
    trace_fw: Io.File.Writer = undefined,
    rec: ladybug.emu.trace.Recorder = undefined,
    tee_buf: [1024]u8 = undefined,
    tee: ladybug.emu.trace.Tee = undefined,

    /// The guest console: through the debugger's gate, then the markers.
    console: *Io.Writer,
    debugging: bool = false,
    gated: bool = false,
    gate_buf: [1024]u8 = undefined,
    gate: ladybug.emu_debug.Gate = undefined,
    watch: OutputWatch = undefined,

    restored: ?Session.Snapshot = null,
    restore_path: []const u8 = "",
    image_path: []const u8 = "",
    s_: ?*Session = null,

    syms: ?AgentJson.Symbols = null,
    names_arena: std.heap.ArenaAllocator,
    recent: AgentJson.Recent = .{},

    san_impl: ladybug.fuzz_abi.Impl = undefined,
    san_chain: ladybug.fuzz_abi.Attached = undefined,
    san_funcs: []ladybug.emu.sanitizer.Func = &.{},
    san_code: [][2]u64 = &.{},
    san: ?*ladybug.emu.sanitizer.Sanitizer = null,

    input: []const u8 = "",
    console_live: ladybug.emu.space.InputStream.Live,
    console_data: []const u8 = "",
    timeline: InputLog.Timeline,
    replay_log: ?InputLog.Log = null,
    rec_file: ?Io.File = null,
    rec_buf: [4096]u8 = undefined,
    rec_fw: Io.File.Writer = undefined,

    /// The guest stopped in its reset: the run's stop, with no run.
    boot_stop: ?Stop = null,

    instr: ?ladybug.instrument.Core = null,
    cov: ladybug.emu.drcov.Coverage,
    prof: ladybug.emu.profile.Profile,
    scripts: ?*ladybug.lua_instr.Scripts = null,
    hle: ?*ladybug.hle.Hle = null,

    device: ?ladybug.svd.Device = null,
    report: ?ladybug.emu.mmio_report.Report = null,
    stats: ?ladybug.emu.mmio_stats.MmioStats = null,

    mlog_ranges: [16]ladybug.emu.mmio_log.Range = undefined,
    mlog_file: ?Io.File = null,
    mlog_buf: [1 << 16]u8 = undefined,
    mlog_writer: Io.File.Writer = undefined,
    mlog: ladybug.emu.mmio_log.MmioLog = undefined,

    taint_on: bool = false,
    shadow: ladybug.emu.triage.Shadow = undefined,
    state_taint: []bool = &.{},
    temp_taint: []bool = &.{},
    tracker: ladybug.ir.taint.Tracker = undefined,
    flow: ?ladybug.dataflow.DataFlow = null,
    conc: ?*ladybug.solve.Concolic = null,

    budget: ?u64 = null,
    snap_now: bool = false,

    /// The fuzz input, fed after any start point as the fuzzer feeds it:
    /// `--input`'s bytes, or with none a typed `--console-in`'s named
    /// records (the console already holds its default record).
    fn feedInput(self: *const Run, s: *Session) void {
        if (self.input.len > 0) {
            s.sys.space.input.setFuzz(self.input);
        } else if (ladybug.emu.streams.isTyped(self.console_data)) {
            s.sys.space.input.typed = self.console_data;
        }
    }

    fn sess(self: *Run) *Session {
        return self.s_.?;
    }

    /// Build the run. Null to go on; an exit status when it cannot (the
    /// reason already on stderr).
    fn setup(self: *Run) !?u8 {
        const gpa = self.gpa;
        const io = self.io;
        const opts = self.opts;
        const out = self.out;
        const err_raw = self.err_raw;

        if (opts.trace_out.len > 0) {
            self.trace_file = Io.Dir.cwd().createFile(io, opts.trace_out, .{}) catch |e| {
                try err_raw.print("ladybug: cannot create '{s}': {t}\n", .{ opts.trace_out, e });
                return EXIT_SETUP;
            };
            self.trace_fw = .init(self.trace_file.?, io, &self.trace_buf);
            self.rec = .init(gpa, &self.trace_fw.interface);
            self.tee = .init(err_raw, &self.rec, &self.tee_buf);
            self.rec.tee = &self.tee.interface;
            self.err = &self.tee.interface;
        }
        const err = self.err;

        // Debugging: the guest console goes through a gate, so a replay (`rs`,
        // `rc`, `goto`) can mute what the guest has already said.
        self.debugging = opts.debug or opts.break_len > 0 or opts.gdb.len > 0;
        // A concolic run gates it too: its replays are not this run.
        self.gated = self.debugging or opts.solve.len > 0;
        if (self.gated) {
            self.gate = .init(out, &self.gate_buf);
            self.console = &self.gate.interface;
        }

        // Console markers (PLAN.md M23 FZ-2): `--snapshot-at output=S`,
        // `--crash-output S`, `--end-output S` watch what the guest prints.
        self.watch = OutputWatch.init(self.console);
        addMarkers(&self.watch, opts.markers.items());
        if (opts.snapshot_at) |at| if (at == .output) self.watch.add(at.output, .stop) catch {
            try err.print("ladybug: --snapshot-at output=: at most 7 --crash-output/--end-output markers with it\n", .{});
            return 2;
        };
        if (self.watch.active()) self.console = &self.watch.interface;
        const console = self.console;

        // A snapshot to continue from: read first, since it names the image.
        // `--start snapshot:FILE` (a fuzz replay) restores it too, and then
        // continues as the fuzzer's restore does.
        self.restore_path = if (opts.restore.len > 0) opts.restore else if (opts.start) |st| switch (st) {
            .snapshot => |p| p,
            else => "",
        } else "";
        const restore_path = self.restore_path;
        if (restore_path.len > 0) {
            self.restored = (try readSnapshot(gpa, io, restore_path, err)) orelse return EXIT_SETUP;
        }
        self.image_path = if (opts.image.len > 0) opts.image else if (self.restored) |r| r.prov.image_path else opts.image;
        const image_path = self.image_path;

        // `--base auto`: the base finder, before the machine is built.
        var image_base: ?u64 = null;
        if (opts.base) |b| switch (b) {
            .addr => |a| image_base = a,
            .auto => switch (try ladybug.inspect.autoBase(gpa, io, opts.machine, image_path, opts.format, err)) {
                .base => |a| image_base = a,
                .not_raw => {},
                .failed => return EXIT_SETUP,
            },
        };

        var sdiag = ladybug.session.Diagnostic{};
        self.s_ = Session.create(gpa, io, .{
            .machine_path = opts.machine,
            .image_path = image_path,
            .image_base = image_base,
            .image_entry = opts.entry,
            .image_format = opts.format,
            .plugins = opts.plugins(),
            .console = console,
            .log_out = err,
            .semihosting = if (opts.semihosting) true else null,
            // Replaying a fuzz finding (an input or a start point) stops at the
            // first fault, as the fuzzer did, so a crash reproduces exactly --
            // unless --deliver-faults asks for the hardware behaviour.
            .stop_on_fault = opts.stop_on_fault or
                (!opts.deliver_faults and (opts.input.len > 0 or opts.start != null)),
            .fault_log = err,
            .vector_table = opts.vector_table,
            .mmio_models = opts.mmio_models,
            .mmio_models_out = opts.mmio_models_out,
            .mmio_registry = opts.sym_mmio,
            .stop_on_reset = opts.stop_on_reset,
            .schedule = opts.schedule,
        }, &sdiag) catch |e| switch (e) {
            error.SetupFailed => {
                try err.print("ladybug: {s}\n", .{sdiag.message()});
                // A restore takes the image path from the snapshot, which
                // recorded it as it was typed.
                if (self.restored != null and opts.image.len == 0) {
                    try err.print("ladybug: '{s}' names the image '{s}', as it was typed when the snapshot was taken; from another directory give the image as an argument: ladybug emu -M {s} --restore {s} <image>\n", .{ restore_path, image_path, opts.machine, restore_path });
                }
                return EXIT_SETUP;
            },
            else => return e,
        };
        const s = self.sess();
        // Each core on its own host thread (PLAN.md M32 SP-6 item 3): said,
        // and nothing that needs the run to be one instant after another.
        // What it takes is an allowlist (`cli.threads_options`): any other
        // option is refused, exit 3, before anything runs.
        if (s.notExact()) {
            if (cli.threadsRefusedOption(&opts)) |name| {
                try err.print("ladybug: {s}{s}\n", .{ name, Session.threads_refused });
                return EXIT_SETUP;
            }
            try err.print("ladybug: schedule threads: {d} cores, each on its own host thread -- this run is not exact (not QEMU's schedule, not repeatable)\n", .{s.coreCount()});
        }
        // `--json` and the report name pcs by symbol; `--json` keeps the last
        // blocks entered for the stop's history.
        if (self.js != null or opts.mmio_report.len > 0) self.syms = try AgentJson.Symbols.init(gpa, &s.image, std.mem.eql(u8, s.traceArch().arch, "arm-m"));
        // `--names`: identify's or triage's names, for a stripped image.
        if (opts.names.len > 0) if (self.syms) |*sy| {
            const n = ladybug.identify.namesFromJson(self.names_arena.allocator(), io, opts.names) catch |e| {
                try err.print("ladybug: --names {s}: {t}\n", .{ opts.names, e });
                return 2;
            };
            try sy.addNames(n);
        };
        if (self.js != null) s.addBlockHook(.{ .ctx = &self.recent, .func = AgentJson.Recent.hook });
        self.watch.on_hit = .{ .ctx = s, .func = struct {
            fn f(ctx: ?*anyopaque) void {
                const se: *Session = @ptrCast(@alignCast(ctx.?));
                se.requestStop();
            }
        }.f };

        // `--sanitize` (PLAN.md M28 FZ-4): the fuzzer's checks on this run,
        // tracking allocations from the boot and armed from the start point,
        // so a sanitizer find replays.
        if (opts.sanitize) {
            self.san_impl = ladybug.fuzz_abi.Impl.init(s) orelse {
                try err.print("ladybug: --sanitize needs a calling convention, and this core ({s}) has none here\n", .{s.traceArch().arch});
                return EXIT_SETUP;
            };
            self.san = try ladybug.fuzz_abi.sanitizer(gpa, s, self.san_impl.abi(), &self.san_funcs, &self.san_code);
            self.san_chain = .{ .san = self.san.?, .abi = self.san_impl.abi() };
            ladybug.fuzz_abi.attach(s, self.san.?, &self.san_chain) catch {
                try err.print("ladybug: --sanitize drives one core; this machine has {d}\n", .{s.coreCount()});
                return EXIT_SETUP;
            };
        }

        // The fuzz input: read now, but fed only after any --start point, so a
        // crash input replays exactly what `fuzz` ran (the boot before the start
        // point must not consume it).
        if (opts.input.len > 0) {
            self.input = Io.Dir.cwd().readFileAlloc(io, opts.input, gpa, .limited(1 << 30)) catch |e| {
                try err.print("ladybug: cannot read input '{s}': {t}\n", .{ opts.input, e });
                return EXIT_SETUP;
            };
        }
        const input = self.input;
        // Recording with no --console-in records the terminal.
        if (std.mem.eql(u8, opts.console_in, "-") or (opts.console_in.len == 0 and opts.record_input.len > 0)) {
            s.sys.space.console_in.live = &self.console_live;
        } else if (opts.console_in.len > 0) {
            self.console_data = Io.Dir.cwd().readFileAlloc(io, opts.console_in, gpa, .limited(1 << 30)) catch |e| {
                try err.print("ladybug: cannot read console input '{s}': {t}\n", .{ opts.console_in, e });
                return EXIT_SETUP;
            };
            // A console-mode fuzz input that is typed (a `fuzz --console-input`
            // crash): the console gets its default record, as the fuzzer gave
            // it, and the devices their named records once the input is fed
            // (`feedInput`; PLAN.md M33 FT-5).
            s.sys.space.console_in.reset(ladybug.emu.streams.defaultOf(self.console_data));
        }
        // Console input with a timeline (src/emu/io/input_log.zig): replayed from
        // a log, recorded to one, or live -- which keeps it in memory, so the
        // debugger's reverse execution feeds the input at the times it came.
        // Where the run starts: a log recorded from a snapshot replays from it.
        const start_retired: u64 = if (self.restored) |*r| r.engine.retired else 0;
        if (opts.replay_input.len > 0) {
            if (opts.console_in.len > 0 or opts.record_input.len > 0) {
                try err.print("ladybug: --replay-input is the console input; it takes neither --console-in nor --record-input\n", .{});
                return EXIT_SETUP;
            }
            const bytes = Io.Dir.cwd().readFileAlloc(io, opts.replay_input, gpa, .limited(1 << 30)) catch |e| {
                try err.print("ladybug: cannot read input log '{s}': {t}\n", .{ opts.replay_input, e });
                return EXIT_SETUP;
            };
            defer gpa.free(bytes);
            var d: InputLog.Diagnostic = .{};
            self.replay_log = InputLog.parse(gpa, bytes, &d) catch |e| switch (e) {
                error.OutOfMemory => return e,
                else => {
                    try err.print("ladybug: cannot replay '{s}': {s}\n", .{ opts.replay_input, d.message() });
                    return EXIT_SETUP;
                },
            };
            const log = &self.replay_log.?;
            if (log.kind != .console) {
                try err.print("ladybug: cannot replay '{s}': it is {s} link end's log of frames, not console input; replay it with `ladybug link FILE --replay-member M --link-log DIR`\n", .{ opts.replay_input, if (log.kind == .can) "a CAN" else "an Ethernet" });
                return EXIT_SETUP;
            }
            if (log.check(s.inputIdentity(), &d)) |m| {
                try err.print("ladybug: cannot replay '{s}': {s}\n", .{ opts.replay_input, m });
                return EXIT_SETUP;
            }
            if (start_retired < log.start) {
                try err.print("ladybug: cannot replay '{s}': it was recorded from a snapshot at {d} instructions, and this run starts at {d}; --restore that snapshot (or one taken later under the replay)\n", .{ opts.replay_input, log.start, start_retired });
                return EXIT_SETUP;
            }
            self.timeline = try .replay(gpa, &s.sys.space.console_in, log);
            s.setConsoleTimeline(&self.timeline);
        } else if (opts.record_input.len > 0 or s.sys.space.console_in.live != null) {
            if (opts.record_input.len > 0) {
                const f = Io.Dir.cwd().createFile(io, opts.record_input, .{}) catch |e| {
                    try err.print("ladybug: cannot create '{s}': {t}\n", .{ opts.record_input, e });
                    return EXIT_SETUP;
                };
                self.rec_file = f;
                self.rec_fw = .init(f, io, &self.rec_buf);
                InputLog.writeHeader(&self.rec_fw.interface, s.inputIdentity(), start_retired) catch {};
                self.rec_fw.interface.flush() catch {};
                self.timeline.out = &self.rec_fw.interface;
            }
            s.setConsoleTimeline(&self.timeline);
        }
        if (opts.trace) s.setTrace(err_raw);
        if (self.trace_file != null) try s.setTraceRecorder(&self.rec, err);
        s.setOpt(!opts.no_opt, opts.opt_promote, !opts.no_chain, !opts.no_compact, !opts.no_fast_mem, !opts.no_exit_live, opts.do_defer, opts.opt_after, opts.defer_after, if (opts.dump_op or opts.dump_op_opt) err else null, opts.dump_op, opts.dump_op_opt);
        s.setTraceOpt(!opts.no_trace_opt);
        if (opts.trace_warmup) |n| s.setTraceWarmup(n);
        s.setJit(opts.jit, opts.jit_after, opts.jit_cache_mib);
        if (opts.no_jit_chain) s.setJitChain(false);

        if (opts.from_kvm.len > 0) {
            // A KVM snapshot: the machine as a boot builds it, then the
            // snapshot's memory and registers over it.
            const bytes = Io.Dir.cwd().readFileAlloc(io, opts.from_kvm, gpa, .unlimited) catch |e| {
                try err.print("ladybug: cannot read '{s}': {t}\n", .{ opts.from_kvm, e });
                return EXIT_SETUP;
            };
            defer gpa.free(bytes);
            var ksnap = ladybug.snapshot.Snapshot.fromBytes(gpa, bytes) catch |e| {
                try err.print("ladybug: '{s}' is not a KVM snapshot: {t}\n", .{ opts.from_kvm, e });
                return EXIT_SETUP;
            };
            defer ksnap.deinit();
            _ = s.boot();
            ladybug.x86_kvm.applyKvmSnapshot(s, &ksnap) catch |e| {
                try err.print("ladybug: cannot start from '{s}': {s}\n", .{ opts.from_kvm, switch (e) {
                    error.NotX86 => "a KVM snapshot is an x86 machine's, and this machine file is not x86",
                    error.DoesNotFit => "its memory is not where this machine has RAM or ROM",
                } });
                return EXIT_SETUP;
            };
        } else if (self.restored) |*snap| {
            // Build the machine as a boot does, then put the snapshot's state
            // over it: memory, core, devices, clock and input positions.
            _ = s.boot();
            self.feedInput(s);
            s.apply(snap, opts.force) catch |e| {
                switch (e) {
                    error.Refused => try err.print("ladybug: cannot restore '{s}': {s}{s}\n", .{ restore_path, s.snap_diag.message(), forceHint(s.snap_forcible) }),
                    else => try err.print("ladybug: cannot restore '{s}': {t}\n", .{ restore_path, e }),
                }
                return EXIT_SETUP;
            };
            if (opts.start != null) {
                // A fuzz replay from a snapshot start: the fuzzer snapshots the
                // devices (a round trip) and every input starts fresh.
                s.roundTripDevices() catch {};
                s.resumeFresh();
            }
            if (s.trace_rec) |r| r.stateChanged(s.stateBytes());
        } else self.boot_stop = s.boot();
        // Boot, reach the start point if any (without the input), then feed it.
        // A guest that stops in its reset ends the run there, and goes out the
        // same way as any other stop (PLAN.md M32 BUG-6): the stop line, the
        // JSON object, the report, the coverage and the binary trace.
        const restored = self.restored != null;
        if (!restored and self.boot_stop == null) if (opts.start) |st| {
            if (!try startPcKnown(s, st, err)) return EXIT_SETUP;
            s.reachStart(switch (st) {
                .pc => |p| p.addr orelse s.symbol(p.name),
                else => null,
            }, switch (st) {
                .mmio => |name| name,
                else => null,
            }, 50_000_000) catch |e| {
                try err.print("ladybug: could not reach the start point: {t}\n", .{e});
                return EXIT_SETUP;
            };
        };
        if (!restored and self.boot_stop == null and (input.len > 0 or opts.start != null)) {
            // Replaying a fuzz input: the fuzzer restores the snapshot before
            // every input, and a restore rebuilds Lua plugin state in its saved
            // layout (which fixes `pairs` order). Do the same round trip here so
            // a replay iterates exactly as the fuzz run did.
            s.roundTripDevices() catch |e| {
                if (s.sys.failure.message()) |m| {
                    try err.print("stop: plugin-error {s}\n", .{m});
                } else try err.print("ladybug: could not snapshot the devices: {t}\n", .{e});
                return EXIT_SETUP;
            };
        }
        if (!restored) self.feedInput(s);

        // Instrumentation (M12.SI I1): coverage, the profile and the analysis
        // scripts all attach through one core, and nothing is installed for a
        // hook nobody asked for.
        self.instr = ladybug.instrument.Core.init(gpa, s);
        const instr = &self.instr.?;
        // Under --json stdout is the JSON object: a script prints to stderr.
        instr.out = if (self.js != null) err else out;
        if (opts.coverage.len > 0) {
            try coverageModules(&self.cov, &s.image);
            self.cov.path = image_path;
            try instr.add(coverageHook(&self.cov));
        }
        if (opts.profile) try instr.add(.{ .name = "profile", .ctx = &self.prof, .on_block = profileBlock, .on_translate = profileTranslate });
        if (opts.scripts().len > 0) {
            self.scripts = ladybug.lua_instr.Scripts.load(gpa, io, s, instr, opts.scripts(), out, err) catch |e| {
                // `load` has already said what was wrong with the script;
                // anything else is ours to explain.
                if (e != error.ScriptFailed and e != error.ReadFailed) try err.print("ladybug: {t}\n", .{e});
                return EXIT_SETUP;
            };
        }
        // High-level emulation of functions (PLAN.md M28 RH-2): the machine
        // file's "hle" entries and --hle, through the same core.
        self.hle = ladybug.hle.Hle.fromMachine(gpa, io, s, instr, opts.machine, opts.hles(), console, err) catch |e| {
            if (e != error.SetupFailed) try err.print("ladybug: hle: {t}\n", .{e});
            return EXIT_SETUP;
        };
        try instr.attach();

        // The peripheral report and `--stop-on unmodelled` (PLAN.md M27 AG-2):
        // one address-space hook.
        if (opts.svd.len > 0) {
            var why_buf: [std.fs.max_path_bytes + 256]u8 = undefined;
            var why = Io.Writer.fixed(&why_buf);
            self.device = loadSvd(gpa, io, opts.svd, &why) catch {
                try err.print("ladybug: {s}\n", .{why.buffered()});
                return EXIT_SETUP;
            };
        }
        if (opts.mmio_report.len > 0 or opts.stop_on_unmodelled) {
            self.report = ladybug.emu.mmio_report.Report.init(gpa, &s.sys.space);
            const r = &self.report.?;
            r.device = if (self.device) |*d| d else null;
            if (opts.stop_on_unmodelled) r.on_unmodelled = .{ .ctx = s, .func = struct {
                fn f(ctx: ?*anyopaque) void {
                    const se: *Session = @ptrCast(@alignCast(ctx.?));
                    se.stopSoon();
                }
            }.f };
            try r.install();
        }

        if (opts.mmio_stats) {
            self.stats = ladybug.emu.mmio_stats.MmioStats.init(gpa, &s.sys.space);
            try s.sys.space.addHook(self.stats.?.hook());
        }

        // --mmio-log: every device access as hw-trace lines (PLAN.md M28 IO-4).
        if (opts.mmio_log.len > 0) {
            for (opts.mmioLogRanges(), 0..) |r, k| {
                self.mlog_ranges[k] = ladybug.emu.mmio_log.parseRange(r) orelse {
                    try err.print("ladybug: --mmio-log-range {s}: give LO-HI or LO+LEN\n", .{r});
                    return EXIT_SETUP;
                };
            }
            const f = Io.Dir.cwd().createFile(io, opts.mmio_log, .{}) catch |e| {
                try err.print("ladybug: --mmio-log {s}: {t}\n", .{ opts.mmio_log, e });
                return EXIT_SETUP;
            };
            self.mlog_file = f;
            self.mlog_writer = .init(f, io, &self.mlog_buf);
            self.mlog = ladybug.emu.mmio_log.MmioLog.init(&s.sys.space, &self.mlog_writer.interface, self.mlog_ranges[0..opts.mmio_log_range_len]);
            self.mlog.clock = s.sys.clock.src;
            try self.mlog.header();
            try s.sys.space.addHook(self.mlog.hook());
            // Exception entries and returns as lines too (PLAN.md M31 RE-2),
            // passed on to whatever sink was there (a binary trace's).
            self.mlog.next = s.eventSink();
            s.setEventSink(self.mlog.eventSink());
        }

        // Crash triage: attach a taint tracker so the fault, if any, can be traced
        // back to the input. Off the hot path -- only this opt-in replay pays for
        // it. The shadow arrays live until the run is taken down.
        if (opts.triage) {
            self.shadow = ladybug.emu.triage.Shadow.init(gpa, &s.sys.space);
            self.taint_on = true;
            self.state_taint = try gpa.alloc(bool, s.stateBytes().len);
            @memset(self.state_taint, false);
            self.temp_taint = try gpa.alloc(bool, 1 << 14); // ample for any real block
            @memset(self.temp_taint, false);
            self.tracker = ladybug.ir.taint.Tracker.init(self.state_taint, self.temp_taint, self.shadow.memShadow());
            s.setTaint(&self.tracker);
        }

        // A data-flow query (M28 AN-1): the label plane over the same tracker.
        const want_flow = opts.dataflow.len > 0 or opts.taints().len > 0 or opts.taintBranches().len > 0;
        if (want_flow) {
            if (opts.triage) {
                try err.writeAll("ladybug: --triage and a data-flow query (--taint, --dataflow) both track taint: give one\n");
                return 2;
            }
            if (opts.dataflow.len == 0) {
                try err.writeAll("ladybug: --taint and --taint-branch need --dataflow FILE for the report\n");
                return 2;
            }
            self.flow = ladybug.dataflow.DataFlow.init(gpa, s);
            const flow = &self.flow.?;
            for (opts.taints()) |t| {
                const spec = ladybug.dataflow.Spec.parse(t) catch {
                    try err.print("ladybug: --taint {s}: expected console, fuzz, devices, mmio:ADDR[+LEN] or mem:ADDR+LEN[:bytes]\n", .{t});
                    return 2;
                };
                try flow.addSource(spec);
            }
            for (opts.taintBranches()) |b| {
                const pc = flowAddr(s, b) orelse {
                    try err.print("ladybug: --taint-branch {s}: not a number, and the image has no such symbol\n", .{b});
                    return 2;
                };
                try flow.addBranch(pc);
            }
            try flow.attach();
        }

        // A concolic run (PLAN.md M33 FT-13): the symbolic tracker over the
        // exact interpreter, from where the run starts (kept for replays).
        if (opts.sym_len > 0 or opts.sym_flip.len > 0 or opts.sym_target.len > 0 or opts.sym_mmio or opts.solve.len > 0) {
            if (opts.solve.len == 0) {
                try err.writeAll("ladybug: --sym, --sym-flip, --sym-target and --sym-mmio need --solve DIR for the answers and the report\n");
                return 2;
            }
            if (opts.sym_flip.len > 0 and opts.sym_target.len > 0) {
                try err.writeAll("ladybug: --sym-flip and --sym-target are one at a time\n");
                return 2;
            }
            // The engine has one stop-at address: a search's runs stop on
            // the target with it, and `--snapshot-at pc=` would take it
            // over (the target at a block start then not stopped on).
            if (opts.sym_target.len > 0) if (opts.snapshot_at) |at| if (at == .pc) {
                try err.writeAll("ladybug: --sym-target and --snapshot-at pc= are one at a time: both stop the run at an address\n");
                return 2;
            };
            if (opts.sym_loop_bound) |k| if (k == 0 or k > std.math.maxInt(u32)) {
                try err.print("ladybug: --sym-loop-bound {d}: expected 1 to {d}\n", .{ k, std.math.maxInt(u32) });
                return 2;
            };
            if (opts.sym_max_queries) |n| if (n == 0 or n > std.math.maxInt(u32)) {
                try err.print("ladybug: --sym-max-queries {d}: expected 1 to {d}\n", .{ n, std.math.maxInt(u32) });
                return 2;
            };
            if (self.flow != null or opts.triage) {
                try err.writeAll("ladybug: a concolic run (--sym) and taint tracking (--triage, --taint, --dataflow) are one at a time\n");
                return 2;
            }
            if (self.debugging) {
                try err.writeAll("ladybug: --sym is for a run, not a debugging session (-i, --break, --gdb)\n");
                return 2;
            }
            if (opts.sym_timeout) |ms| if (ms == 0 or ms > ladybug.solve.max_timeout_ms) {
                try err.print("ladybug: --sym-timeout {d}: expected 1 to {d} (milliseconds, a week)\n", .{ ms, ladybug.solve.max_timeout_ms });
                return 2;
            };
            const c = try gpa.create(ladybug.solve.Concolic);
            c.* = try ladybug.solve.Concolic.init(gpa, s);
            self.conc = c;
            for (opts.syms()) |t| {
                const spec = ladybug.solve.Spec.parse(t) catch {
                    try err.print("ladybug: --sym {s}: expected fuzz, console or mem:ADDR+LEN\n", .{t});
                    return 2;
                };
                try c.addSource(spec);
            }
            if (opts.sym_flip.len > 0) {
                c.flip = ladybug.solve.Branch.parse(opts.sym_flip, s, flowAddr) orelse {
                    try err.print("ladybug: --sym-flip {s}: expected ADDR[#N], ADDR a number or SYMBOL[+OFF] of the image, N from 1\n", .{opts.sym_flip});
                    return 2;
                };
            }
            if (opts.sym_target.len > 0) {
                // `A,B,...,T`: T reached after A, B, ... in that order.
                var seq: std.ArrayList(u64) = .empty;
                var it = std.mem.splitScalar(u8, opts.sym_target, ',');
                while (it.next()) |part| {
                    const pc = flowAddr(s, std.mem.trim(u8, part, " ")) orelse {
                        try err.print("ladybug: --sym-target {s}: expected ADDR[,ADDR...], each a number or SYMBOL[+OFF] of the image\n", .{opts.sym_target});
                        return 2;
                    };
                    try seq.append(c.arena.allocator(), pc);
                }
                c.target = seq.items[seq.items.len - 1];
                if (seq.items.len > 1) c.seq = seq.items;
            }
            c.mmio = opts.sym_mmio;
            if (opts.sym_loop_bound) |k| c.loop_bound = @intCast(k);
            if (opts.sym_max_queries) |n| c.max_queries = @intCast(n);
            for (c.specs.items) |sp| switch (sp) {
                .fuzz => if (s.sys.space.input.typed.len > 0) {
                    try err.writeAll("ladybug: --sym fuzz: a typed input's named streams are not symbolic yet (PLAN.md M33 FT-13 S5)\n");
                    return EXIT_SETUP;
                },
                .console => if (s.sys.space.console_in.timeline != null or s.sys.space.console_in.live != null) {
                    try err.writeAll("ladybug: --sym console: console input from a file (--console-in FILE), not live or a log\n");
                    return EXIT_SETUP;
                },
                .mem => {},
            };
            c.input = input;
            c.console = self.console_data;
            Io.Dir.cwd().createDirPath(io, opts.solve) catch |e| {
                try err.print("ladybug: --solve {s}: {t}\n", .{ opts.solve, e });
                return EXIT_SETUP;
            };
            c.prepare() catch |e| switch (e) {
                error.FuzzWithoutFuzzPolicy => {
                    try err.writeAll(fuzz_policy_refusal);
                    return 2;
                },
                else => {
                    try err.print("ladybug: --sym: cannot keep the start of the run: {t}\n", .{e});
                    return EXIT_SETUP;
                },
            };
            c.attach() catch |e| {
                try err.print("ladybug: --sym: {t}\n", .{e});
                return EXIT_SETUP;
            };
        }

        // The budget is a limit on the instructions retired, which a restored
        // snapshot carries.
        self.budget = if (opts.max_insns) |m| m -| s.retired() else null;
        if (opts.snapshot_at) |at| switch (at) {
            .insn => |n| {
                const left = n -| s.retired();
                if (self.budget == null or left <= self.budget.?) {
                    self.budget = left;
                    self.snap_now = true;
                }
            },
            .pc => |spec| {
                const pc = spec.addr orelse s.symbol(spec.name) orelse {
                    try err.print("ladybug: --snapshot-at pc={s}: not a number, and no such symbol in the image\n", .{spec.name});
                    return EXIT_SETUP;
                };
                s.setStopAt(pc);
            },
            .stop, .output => {},
        };
        // Anything the machine file attached that a threads run cannot
        // honour (its "hle", its "injections"): refused here, as an option
        // is, not met by the run.
        if (s.threadsRefusal()) |why| {
            try err.print("ladybug: {s}\n", .{why});
            return EXIT_SETUP;
        }
        if (self.san) |p| p.armed = true;
        return null;
    }

    const Ended = union(enum) {
        stop: Stop,
        /// Ended with no stop to report: the debugger quit, or ladybug failed.
        exit: u8,
    };

    /// Run to the stop: the plain run, the debugger or the GDB stub (or no
    /// run at all, when the guest stopped in its reset).
    fn go(self: *Run) !Ended {
        const opts = self.opts;
        const s = self.sess();
        const out = self.out;
        const err = self.err;
        if (self.boot_stop) |b| return .{ .stop = b };
        if (opts.gdb.len > 0) {
            const r = ladybug.emu_debug.runGdb(self.gpa, self.io, s, opts.gdb, opts.break_buf[0..opts.break_len], opts.max_insns, self.console, &self.gate, opts.keyframe_every, err) catch |e| {
                out.flush() catch {};
                try err.print("ladybug: gdb stub: {t}\n", .{e});
                return .{ .exit = EXIT_SETUP };
            };
            if (r) |st| return .{ .stop = st };
            out.flush() catch {};
            return .{ .exit = 0 }; // gdb killed it
        }
        if (self.debugging) {
            const r = ladybug.emu_debug.run(self.gpa, self.io, s, opts.break_buf[0..opts.break_len], opts.debug, opts.max_insns, self.console, &self.gate, opts.keyframe_every, err) catch |e| {
                out.flush() catch {};
                try err.print("ladybug: internal error while debugging: {t}\n", .{e});
                return .{ .exit = EXIT_SETUP };
            };
            if (r) |st| return .{ .stop = st };
            out.flush() catch {};
            return .{ .exit = 0 }; // the user quit
        }
        const st = s.run(self.budget) catch |e| {
            out.flush() catch {};
            try err.print("ladybug: internal error while running: {t}\n", .{e});
            return .{ .exit = EXIT_SETUP };
        };
        return .{ .stop = st };
    }

    /// The one way out of a run that stopped: everything the options asked
    /// for at the stop, the stop line, and the exit status.
    fn finish(self: *Run, stop: Stop) !u8 {
        const gpa = self.gpa;
        const io = self.io;
        const opts = self.opts;
        const s = self.sess();
        const out = self.out;
        const err = self.err;
        s.releaseTraces();

        // Guest output first, so it cannot land after the summary.
        if (self.conc != null) self.gate.interface.flush() catch {};
        out.flush() catch {};
        // The console marker that ended the run, if one did.
        const marker = if (stop == .requested) self.watch.hitPattern() else null;
        if (opts.snapshot_at) |at| {
            const reached = switch (at) {
                .insn => self.snap_now and stop == .max_insns,
                .pc => stop == .requested,
                .stop => true,
                .output => marker != null and marker.?.action == .stop,
            };
            if (reached) {
                writeSnapshot(gpa, io, s, opts.snapshot_out, err) catch return EXIT_SETUP;
            } else {
                // A script that only checks the exit code must not take this
                // for a snapshot.
                try err.print("ladybug: the snapshot point was not reached ({s}); no snapshot written\n", .{switch (at) {
                    .insn => "the run ended first",
                    .pc => "that pc was never the start of a block",
                    .output => if (marker != null) "another console marker came first" else "the console never printed it",
                    .stop => unreachable,
                }});
                return EXIT_SETUP;
            }
        }
        s.saveModels(io) catch {};
        if (self.stats) |*st| try st.report(err);
        // What ended the run, beyond the engine's stop.
        const cause: AgentJson.Cause = if (self.report) |*r| (if (r.unmodelled) |u| .{ .unmodelled = u } else .none) else .none;
        const cause_all: AgentJson.Cause = if (cause != .none) cause else if (marker) |m| .{ .marker = .{ .action = @tagName(m.action), .text = m.text } } else .none;
        if (self.flow) |*f| {
            f.detach();
            var fbytes: Io.Writer.Allocating = .init(gpa);
            defer fbytes.deinit();
            var fsyms = try AgentJson.Symbols.init(gpa, &s.image, std.mem.eql(u8, s.traceArch().arch, "arm-m"));
            defer fsyms.deinit();
            try f.writeJson(&fbytes.writer, &fsyms, true);
            Io.Dir.cwd().writeFile(io, .{ .sub_path = opts.dataflow, .data = fbytes.written() }) catch |e| {
                try err.print("ladybug: cannot write '{s}': {t}\n", .{ opts.dataflow, e });
                return EXIT_SETUP;
            };
            try err.print("dataflow: {d} source(s), {d} decision(s) they reach -> {s}\n", .{ f.labels.items.len + f.other, f.decisions.count(), opts.dataflow });
        }
        if (self.report) |*r| if (opts.mmio_report.len > 0) {
            const rctx = ladybug.emu.mmio_report.Report.Context{
                .syms = if (self.syms) |*x| x else null,
                .device = if (self.device) |*d| d else null,
                .image = self.image_path,
                .machine = opts.machine,
                .svd_path = if (opts.svd.len > 0) opts.svd else null,
                .retired = s.retired(),
            };
            var rbytes: Io.Writer.Allocating = .init(gpa);
            defer rbytes.deinit();
            try r.writeJson(&rbytes.writer, rctx);
            Io.Dir.cwd().writeFile(io, .{ .sub_path = opts.mmio_report, .data = rbytes.written() }) catch |e| {
                try err.print("ladybug: cannot write '{s}': {t}\n", .{ opts.mmio_report, e });
                return EXIT_SETUP;
            };
            try r.summary(err, rctx, opts.mmio_report);
        };
        if (opts.engine_stats) {
            const t = s.traceStats();
            try err.print("engine: {d} instructions in {d} block run(s), {d} translation(s); {d} trace(s) built, {d} trace run(s); {d} flush(es), {d} code-page invalidation(s)\n", .{ t.insns, t.blocks, t.translations, t.built, t.runs, t.flushes, t.invalidations });
            if (t.evictions != 0) try err.print("cache: {d} eviction(s) of the blocks not current\n", .{t.evictions});
            if (t.remaps != 0) try err.print("translation: {d} remap(s), {d} block recheck(s)\n", .{ t.remaps, t.rechecks });
            try err.print("jit: {d} block(s) compiled, {d} byte(s) of machine code in the cache, {d} reset(s), {d} chained block run(s)\n", .{ t.jit_blocks, t.jit_bytes, t.jit_resets, t.chained });
            if (t.patches != 0) try err.print("jit: {d} jump(s) patched, {d} chained block run(s) through them\n", .{ t.patches, t.patched });
        }
        // The same words recording and replaying: stderr is in the trace.
        if (self.timeline.ended and stop == .requested) try err.writeAll("input: the console input log ends here\n");
        try err.writeAll("stop: ");
        if (marker) |m| try err.print("{s} \"{f}\", ", .{ switch (m.action) {
            .crash => "crash-output",
            .end => "end-output",
            .stop => "snapshot-output",
        }, std.zig.fmtString(m.text) });
        const finding = if (self.san) |p| p.finding else null;
        if (finding) |f| {
            // As `fuzz` words it, so a replay can be compared with the find.
            try err.writeAll("sanitizer ");
            try f.describe(err);
        } else switch (cause) {
            // `--stop-on unmodelled` stopped it: the access, not the budget
            // the stop spent to end the run.
            .unmodelled => |u| try err.print("unmodelled {s} {d} bytes at 0x{x:0>8} at pc=0x{x:0>8}", .{ u.kind, u.size, u.addr, u.pc }),
            else => try stop.describe(err),
        }
        try err.writeByte('\n');
        if (self.timeline.write_failed) try self.err_raw.print("ladybug: could not write all of the input log '{s}'\n", .{opts.record_input});
        if (self.trace_file != null) {
            var desc: Io.Writer.Allocating = .init(gpa);
            defer desc.deinit();
            stop.describe(&desc.writer) catch {};
            self.rec.stop(s.retired(), desc.written());
        }
        self.instr.?.finish(stop);
        out.flush() catch {};
        if (opts.coverage.len > 0) {
            var bytes: Io.Writer.Allocating = .init(gpa);
            defer bytes.deinit();
            const n = try self.cov.write(&bytes.writer);
            Io.Dir.cwd().writeFile(io, .{ .sub_path = opts.coverage, .data = bytes.written() }) catch |e| {
                try err.print("ladybug: cannot write '{s}': {t}\n", .{ opts.coverage, e });
                return EXIT_SETUP;
            };
            try err.print("coverage: {s}, {d} block(s) in {d} module(s)", .{ opts.coverage, n, self.cov.modules.items.len });
            if (self.cov.outside() > 0) try err.print(" (and {d} the image does not cover, which drcov cannot name)", .{self.cov.outside()});
            try err.writeByte('\n');
        }
        if (opts.profile) try self.prof.report(&s.image, err, 20);
        if (opts.triage and stop.isFault()) try printTriage(err, &self.tracker, stop);
        if (opts.state_hash) try err.print("state: {x:0>16} retired={d}\n", .{ std.hash.Wyhash.hash(0, s.stateBytes()), s.retired() });
        if (opts.state_dump) {
            const bytes = s.stateBytes();
            var off: usize = 0;
            while (off < bytes.len) : (off += 32) {
                try err.print("state+{x:0>4}:", .{off});
                for (bytes[off..@min(off + 32, bytes.len)], 0..) |b, k| {
                    if (k % 4 == 0) try err.writeByte(' ');
                    try err.print("{x:0>2}", .{b});
                }
                try err.writeByte('\n');
            }
        }
        // AgentJson.exitFor is a stop's status plus the markers and the
        // unmodelled stop (exit 4): the same statuses the text run always
        // gave. A sanitizer finding is a crash: exit 1, as `fuzz` counts it.
        const code = if (finding != null) EXIT_GUEST_FAULT else AgentJson.exitFor(stop, cause_all);
        if (self.js) |j| {
            j.console.interface.flush() catch {};
            try AgentJson.writeEmu(j.out, s, .{
                .image = self.image_path,
                .machine = opts.machine,
                .stop = stop,
                .cause = cause_all,
                .code = code,
                .syms = if (self.syms) |*x| x else null,
                .recent = &self.recent,
                .console = j.console.bytes(),
                .console_dropped = j.console.dropped,
                .mmio_report = if (opts.mmio_report.len > 0) opts.mmio_report else null,
                .snapshot = if (opts.snapshot_out.len > 0) opts.snapshot_out else null,
                .hle = if (self.hle) |h| h.part() else null,
            });
            j.written = true;
        }
        return code;
    }

    /// A concolic run is over (its stop said): answer the query, replay
    /// the answer, write the report. The status is the run's, or
    /// `EXIT_UNSOLVED`, or -- over both -- `EXIT_UNSOUND`.
    fn solveAfter(self: *Run, c: *ladybug.solve.Concolic, code: u8) !u8 {
        const opts = self.opts;
        const err = self.err;
        const io = self.io;
        try c.ranFirst();
        if (c.mmio) {
            self.gate.interface.flush() catch {};
            self.gate.muted = true;
            defer self.gate.muted = false;
            c.mmioRounds(self.budget) catch |e| {
                try err.print("ladybug: --sym-mmio: {t}\n", .{e});
                return EXIT_SETUP;
            };
            try err.print("solve: --sym-mmio: {d} model(s) in {d} round(s)", .{ c.mmio_models.items.len, c.mmio_rounds });
            if (opts.mmio_models_out.len > 0) {
                self.sess().saveModels(io) catch |e| {
                    try err.print("\nladybug: cannot write '{s}': {t}\n", .{ opts.mmio_models_out, e });
                    return EXIT_SETUP;
                };
                try err.print(" -> {s}", .{opts.mmio_models_out});
            }
            try err.writeByte('\n');
        }
        const choice: ladybug.solve.SolverChoice = if (opts.solver.len == 0)
            .{ .auto = if (std.c.getenv("LADYBUG_SMT")) |v| std.mem.span(v) else null }
        else if (std.mem.eql(u8, opts.solver, "none")) .none else .{ .cmd = opts.solver };
        if (c.target) |t| {
            self.gate.interface.flush() catch {};
            self.gate.muted = true;
            defer self.gate.muted = false;
            const r = c.searchTarget(io, opts.solve, choice, opts.sym_timeout orelse 10_000, self.budget, err) catch |e| {
                try err.print("ladybug: --sym-target: {t}\n", .{e});
                return EXIT_SETUP;
            };
            const tl = c.tally();
            try err.print("solve: target 0x{x}: {s} after {d} run(s), {d} query(ies): {d} sat+reached, {d} sat+missed, {d} unsat, {d} unknown, {d} timeout, {d} no-solver, {d} failed\n", .{
                t,              if (r.reached()) "reached" else if (r.stopped == .max_queries) "not reached (--sym-max-queries)" else "not reached (nothing left to flip)",
                r.runs,         c.queries.items.len,
                tl.sat_reached, tl.sat_missed,
                tl.unsat,       tl.unknown,
                tl.timeout,     tl.no_solver,
                tl.failed,
            });
            if (r.reached()) {
                if (r.by) |qi| try err.print("solve: reached by query {d}'s answer (generation {d})", .{ qi, r.generation }) else try err.writeAll("solve: reached by the seed");
                if (r.input_file.len > 0) try err.print(" -> {s}", .{r.input_file});
                try err.writeByte('\n');
            }
        }
        if (c.flip) |f| {
            // The replay's console is not this run's.
            self.gate.interface.flush() catch {};
            self.gate.muted = true;
            defer self.gate.muted = false;
            const q = c.solveFlip(io, opts.solve, choice, opts.sym_timeout orelse 10_000, self.budget, err) catch |e| {
                try err.print("ladybug: --sym-flip: {t}\n", .{e});
                return EXIT_SETUP;
            };
            try err.print("solve: flip 0x{x}#{d}: {s}", .{ f.pc, f.occ, q.outcome.name() });
            if (q.solver.len > 0) try err.print(" ({s}, {d} variable(s), {d} constraint(s))", .{ q.solver, q.vars.len, q.used.len + 1 });
            if (q.outcome == .sat) try err.print(", {d} byte(s) changed", .{q.changed.len});
            if (q.message.len > 0) try err.print(": {s}", .{q.message});
            try err.writeByte('\n');
            if (q.replay) |r| {
                try err.print("solve: replay {s}", .{@tagName(r.verdict)});
                if (r.diverged) |d| try err.print(", first branch otherwise than predicted: 0x{x}#{d}", .{ d.pc, d.occ });
                try err.writeByte('\n');
            }
        }
        // An answer that cannot be trusted is a bug, said as one, each by
        // name, in either mode.
        for (c.queries.items, 0..) |*q, i| if (ladybug.solve.Concolic.unsoundQuery(q)) {
            try err.print("solve: query {d} (0x{x}#{d}): ", .{ i, q.branch.pc, q.branch.occ });
            if (q.outcome == .failed) {
                try err.print("failed: {s}", .{if (q.message.len > 0) q.message else "the solver's answer cannot be used"});
            } else {
                try err.writeAll("its answer did not take the branch the other way");
                if (q.replay) |rp| if (rp.diverged) |d| try err.print(" (first branch otherwise than predicted: 0x{x}#{d})", .{ d.pc, d.occ });
                if (q.message.len > 0) try err.print(": {s}", .{q.message});
            }
            try err.writeByte('\n');
        };
        // The models again: a search's runs met sites the rounds did not
        // (each kept as it was first met, `fuzz`), and an input's replay
        // alone needs every one.
        if (c.mmio and opts.mmio_models_out.len > 0) self.sess().saveModels(io) catch |e| {
            try err.print("ladybug: cannot write '{s}': {t}\n", .{ opts.mmio_models_out, e });
            return EXIT_SETUP;
        };
        var bytes: Io.Writer.Allocating = .init(self.gpa);
        defer bytes.deinit();
        var syms = try AgentJson.Symbols.init(self.gpa, &self.sess().image, std.mem.eql(u8, self.sess().traceArch().arch, "arm-m"));
        defer syms.deinit();
        try c.writeJson(&bytes.writer, &syms, self.image_path);
        const path = try std.fmt.allocPrint(self.gpa, "{s}/solve.json", .{opts.solve});
        defer self.gpa.free(path);
        Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes.written() }) catch |e| {
            try err.print("ladybug: cannot write '{s}': {t}\n", .{ path, e });
            return EXIT_SETUP;
        };
        var nb: usize = 0;
        for (c.first_path.items) |it| {
            if (it.kind == .branch) nb += 1;
        }
        try err.print("solve: {d} symbolic branch(es), {d} pin(s) on the path -> {s}\n", .{ nb, c.first_path.items.len - nb, path });
        return switch (c.status()) {
            .ok => code,
            .unsolved => EXIT_UNSOLVED,
            .unsound => EXIT_UNSOUND,
        };
    }

    /// Take down what `setup` built, last first.
    fn deinit(self: *Run) void {
        const gpa = self.gpa;
        const io = self.io;
        if (self.conc) |c| {
            c.deinit();
            gpa.destroy(c);
        }
        if (self.flow) |*f| f.deinit();
        if (self.taint_on) {
            self.sess().setTaint(null);
            self.shadow.deinit();
            gpa.free(self.state_taint);
            gpa.free(self.temp_taint);
        }
        if (self.mlog_file) |f| {
            self.mlog_writer.interface.flush() catch {};
            f.close(io);
        }
        if (self.report) |*r| r.deinit();
        if (self.device) |*d| d.deinit();
        if (self.hle) |h| h.destroy();
        if (self.scripts) |x| x.destroy();
        self.prof.deinit();
        self.cov.deinit();
        if (self.instr) |*x| x.deinit();
        if (self.rec_file) |f| f.close(io);
        if (self.replay_log) |*l| l.deinit(gpa);
        self.timeline.deinit();
        if (self.console_data.len > 0) gpa.free(self.console_data);
        self.console_live.buf.deinit(gpa);
        if (self.input.len > 0) gpa.free(self.input);
        if (self.san) |p| {
            p.deinit();
            gpa.destroy(p);
            gpa.free(self.san_funcs);
            gpa.free(self.san_code);
        }
        self.names_arena.deinit();
        if (self.syms) |*x| x.deinit();
        if (self.s_) |s| s.destroy();
        if (self.restored) |*r| r.deinit();
        if (self.gated) self.gate.interface.flush() catch {};
        if (self.trace_file) |f| {
            self.rec.end();
            self.err.flush() catch {};
            self.rec.deinit();
            f.close(io);
        }
    }
};

// -- the pieces other runs share ----------------------------------------------

/// Read an emu snapshot file. Null when it cannot be (said on `err`).
pub fn readSnapshot(gpa: Allocator, io: Io, path: []const u8, err: *Io.Writer) !?Session.Snapshot {
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
        try err.print("ladybug: cannot read snapshot '{s}': {t}\n", .{ path, e });
        return null;
    };
    defer gpa.free(bytes);
    return ladybug.emu.snapfile.Snapshot.read(gpa, bytes) catch |e| {
        try err.print("ladybug: '{s}' is not a usable snapshot: {t}\n", .{ path, e });
        return null;
    };
}

/// `--crash-output` and `--end-output` (the parser keeps at most what the
/// watch holds).
pub fn addMarkers(watch: *OutputWatch, markers: []const cli.Markers.Marker) void {
    for (markers) |m| watch.add(m.text, if (m.crash) .crash else .end) catch unreachable;
}

/// Whether `--start pc=NAME` names something (false said on `err`).
pub fn startPcKnown(s: *Session, st: cli.StartSpec, err: *Io.Writer) !bool {
    if (st == .pc and st.pc.addr == null and s.symbol(st.pc.name) == null) {
        try err.print("ladybug: --start pc={s}: not a number, and no such symbol in the image\n", .{st.pc.name});
        return false;
    }
    return true;
}

/// A drcov module per loaded code segment: a drcov entry's address is an
/// offset into its own module, so an image with code at 0 and at
/// 0x10000000 is two modules, not one 256 MB one. Every segment when none
/// is code. The image's entry too; the caller names the path.
pub fn coverageModules(cov: *ladybug.emu.drcov.Coverage, image: *const ladybug.loader.Image) !void {
    var any = false;
    for (image.segments) |seg| {
        if (!seg.executable and image.format != .flat) continue;
        try cov.addModule(seg.addr, seg.addr + seg.data.len + seg.zero_len);
        any = true;
    }
    if (!any) for (image.segments) |seg| {
        try cov.addModule(seg.addr, seg.addr + seg.data.len + seg.zero_len);
    };
    cov.entry = image.entry;
}

/// Block coverage as an instrumentation hook.
pub fn coverageHook(cov: *ladybug.emu.drcov.Coverage) ladybug.instrument.Hook {
    return .{ .name = "coverage", .ctx = cov, .on_block = coverageBlock, .on_translate = coverageTranslate };
}

fn coverageBlock(ctx: ?*anyopaque, _: ladybug.instrument.Ctx, pc: u64) void {
    const c: *ladybug.emu.drcov.Coverage = @ptrCast(@alignCast(ctx.?));
    // The reach comes from the translate hook; a block seen before keeps
    // the size it was recorded with.
    c.visit(pc, pc);
}

fn coverageTranslate(ctx: ?*anyopaque, _: ladybug.instrument.Ctx, pc: u64, pc_end: u64, _: u64) void {
    const c: *ladybug.emu.drcov.Coverage = @ptrCast(@alignCast(ctx.?));
    c.sizes.put(c.gpa, pc, @intCast(@min(pc_end -| pc, 0xffff))) catch {};
}

fn profileBlock(ctx: ?*anyopaque, _: ladybug.instrument.Ctx, pc: u64) void {
    const p: *ladybug.emu.profile.Profile = @ptrCast(@alignCast(ctx.?));
    p.visit(pc, p.lengths.get(pc) orelse 1);
}

fn profileTranslate(ctx: ?*anyopaque, _: ladybug.instrument.Ctx, pc: u64, _: u64, insns: u64) void {
    const p: *ladybug.emu.profile.Profile = @ptrCast(@alignCast(ctx.?));
    p.lengths.put(p.gpa, pc, insns) catch {};
}

pub const SvdError = error{ SvdUnreadable, SvdInvalid };

/// A CMSIS-SVD file, parsed. On failure `why` gets the reason, with no
/// "ladybug: " and no newline: `SvdUnreadable` the file could not be read,
/// `SvdInvalid` it is not SVD ladybug can read.
pub fn loadSvd(gpa: Allocator, io: Io, path: []const u8, why: *Io.Writer) SvdError!ladybug.svd.Device {
    const text = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 20)) catch |e| {
        why.print("cannot read SVD '{s}': {t}", .{ path, e }) catch {};
        return error.SvdUnreadable;
    };
    defer gpa.free(text);
    return ladybug.svd.parse(gpa, text) catch |e| {
        why.print("'{s}' is not a CMSIS-SVD file ladybug can read: {t}", .{ path, e }) catch {};
        return error.SvdInvalid;
    };
}

/// What follows a refused restore's reason: the way round it, only where
/// there is one. `Session.apply` refuses a layout, memory map or
/// peripheral mismatch whether forced or not, so `--force` is offered
/// only for the refusals it overrides (PLAN.md M33 FT-2's finding).
pub fn forceHint(forcible: bool) []const u8 {
    return if (forcible) " (--force to restore anyway)" else "";
}

test "the --force hint follows only a refusal --force overrides" {
    try std.testing.expectEqualStrings(" (--force to restore anyway)", forceHint(true));
    try std.testing.expectEqualStrings("", forceHint(false));
}

/// `--snapshot-out`: the machine now, to `path`.
fn writeSnapshot(gpa: Allocator, io: Io, s: *Session, path: []const u8, err: *Io.Writer) !void {
    var snap = s.capture() catch |e| {
        switch (e) {
            error.Unsavable => try err.print("ladybug: cannot snapshot: {s}\n", .{s.sys.failure.message() orelse "a peripheral cannot save its state"}),
            error.NotExact => try err.print("ladybug: cannot snapshot: a snapshot{s}\n", .{Session.threads_refused}),
            else => try err.print("ladybug: cannot snapshot: {t}\n", .{e}),
        }
        return error.SnapshotFailed;
    };
    defer snap.deinit();
    var bytes: Io.Writer.Allocating = .init(gpa);
    defer bytes.deinit();
    try snap.write(gpa, &bytes.writer);
    Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = bytes.written() }) catch |e| {
        try err.print("ladybug: cannot write '{s}': {t}\n", .{ path, e });
        return error.SnapshotFailed;
    };
    try err.print("snapshot: {s} at {d} instructions ({d} pages)\n", .{ path, s.retired(), snap.pages.len });
}

/// A data-flow query's address: a number, or SYMBOL[+OFF] (a Thumb
/// symbol's bit 0 dropped: a pc is even).
fn flowAddr(s: *Session, text: []const u8) ?u64 {
    if (std.fmt.parseInt(u64, text, 0)) |v| return v else |_| {}
    var name = text;
    var off: u64 = 0;
    if (std.mem.lastIndexOfScalar(u8, text, '+')) |i| {
        off = std.fmt.parseInt(u64, std.mem.trim(u8, text[i + 1 ..], " "), 0) catch return null;
        name = std.mem.trim(u8, text[0..i], " ");
    }
    const base = s.symbol(name) orelse return null;
    const thumb = std.mem.eql(u8, s.traceArch().arch, "arm-m");
    return (if (thumb) base & ~@as(u64, 1) else base) + off;
}

/// Report what taint tracking learned about a crash: whether the input steered
/// the faulting address, the value written, or the program counter.
/// ARMv7-M state: r[0..16] at the top of the struct, so PC (r15) is at offset
/// 60 and the stacked link register (r14) at 56.
fn printTriage(err: *Io.Writer, tracker: *ladybug.ir.taint.Tracker, stop: Stop) !void {
    const PC_OFF: u64 = 15 * 4;
    const pc_tainted = tracker.stateRange(PC_OFF, 4);
    try err.writeAll("triage: ");
    switch (stop) {
        .mem_fault => |f| {
            if (tracker.fault) |ft| {
                if (ft.addr_tainted) {
                    try err.print("the {s} address is input-derived -- the input steered a{s} to 0x{x:0>8}.\n", .{
                        f.kind.name(),
                        if (f.kind == .write) " write (an arbitrary-write primitive)" else " read (a wild pointer)",
                        f.addr,
                    });
                } else if (ft.val_tainted) {
                    try err.writeAll("the stored value is input-derived, but the faulting address is not.\n");
                } else {
                    try err.writeAll("the fault does not appear input-derived (neither address nor value is tainted).\n");
                }
                return;
            }
            // No load/store in a block faulted: the fault is an instruction
            // fetch (the frontend delivers a corrupted-PC fetch as a bus fault
            // on the fetch address). The signal is whether PC is input-derived.
            if (pc_tainted) {
                try err.writeAll("the program counter is input-derived -- a corrupted branch/return target (control-flow hijack).\n");
            } else {
                try err.writeAll("the faulting fetch does not appear input-derived.\n");
            }
        },
        .unmapped_fetch => {
            if (pc_tainted) {
                try err.writeAll("the program counter is input-derived -- a corrupted branch/return target (control-flow hijack).\n");
            } else {
                try err.writeAll("the corrupted fetch does not appear input-derived.\n");
            }
        },
        else => {
            if (pc_tainted) {
                try err.writeAll("the program counter is input-derived.\n");
            } else {
                try err.writeAll("no input-derived value reached the fault.\n");
            }
        },
    }
}
