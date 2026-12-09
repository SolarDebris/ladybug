//! Command-line parsing.
//!
//! Kept apart from `main.zig` so the parsing is testable without running a
//! guest -- an option that silently parses to the wrong address is the kind of
//! bug that wastes an afternoon of reverse engineering.

const std = @import("std");
const arch = @import("../arch/x86_64.zig");
const HwBreakpoint = arch.HwBreakpoint;
const loader = @import("../core/loader.zig");

pub const Command = enum {
    run,
    emu,
    fuzz,
    info,
    disas,
    snapshot,
    trace,
    inspect,
    scaffold,
    kvmcheck,
    mcp,
    diff,
    // PLAN.md M28 RH-3/RH-4.
    identify,
    triage,
    hwtrace,
    // PLAN.md M28 PK-3.
    bdiff,
    // PLAN.md M31 RE-1.
    ci,
    // PLAN.md M31 RE-2.
    model,
    help,
    version,

    pub fn parse(word: []const u8) ?Command {
        const table = .{
            .{ "run", Command.run },
            .{ "emu", Command.emu },
            .{ "fuzz", Command.fuzz },
            .{ "info", Command.info },
            .{ "disas", Command.disas },
            .{ "disassemble", Command.disas },
            .{ "snapshot", Command.snapshot },
            .{ "trace", Command.trace },
            .{ "inspect", Command.inspect },
            .{ "scaffold", Command.scaffold },
            .{ "kvmcheck", Command.kvmcheck },
            .{ "mcp", Command.mcp },
            .{ "diff", Command.diff },
            .{ "identify", Command.identify },
            .{ "triage", Command.triage },
            .{ "hwtrace", Command.hwtrace },
            .{ "bdiff", Command.bdiff },
            .{ "ci", Command.ci },
            .{ "model", Command.model },
            .{ "help", Command.help },
            .{ "-h", Command.help },
            .{ "--help", Command.help },
            .{ "version", Command.version },
            .{ "-V", Command.version },
            .{ "--version", Command.version },
        };
        inline for (table) |entry| {
            if (std.mem.eql(u8, word, entry[0])) return entry[1];
        }
        return null;
    }
};

pub const ParseError = error{
    /// An option that takes a value was the last argument.
    MissingValue,
    /// More `--crash-output`/`--end-output` markers than the watch keeps,
    /// or one that is empty or too long.
    BadMarker,
    /// Not an option ladybug knows.
    UnknownOption,
    /// The value is not a number ladybug can read.
    BadNumber,
    /// A size with a suffix that does not fit a usize.
    SizeTooLarge,
    /// `--jit-cache` past `max_jit_cache_mib`.
    JitCacheTooLarge,
    /// Not one of real/protected/long.
    BadCpuMode,
    /// `run` needs an image to run.
    MissingImage,
    /// More than one non-option argument.
    TooManyImages,
    /// An `--mmio` spec that is not BASE:LEN[:POLICY[:NAME]].
    BadMmioSpec,
    /// An `--mmio` policy word ladybug does not know.
    BadMmioPolicy,
    /// A zero-length MMIO region.
    EmptyMmioRegion,
    /// A `ram` MMIO region larger than ladybug will allocate.
    MmioRegionTooLarge,
    /// More `--mmio` regions than ladybug tracks from the command line.
    TooManyMmioRegions,
    /// A `--watch` kind that is not x, w or rw.
    BadWatchKind,
    /// A `--watch` length that is not 1, 2, 4 or 8.
    BadWatchLength,
    /// A data watchpoint that is not aligned to its own length.
    MisalignedWatch,
    /// More `--break` addresses than ladybug tracks from the command line.
    TooManyBreakpoints,
    /// More than four `--watch` points: x86 has only four debug registers.
    TooManyWatchpoints,
    /// `emu` needs `--machine`.
    MissingMachine,
    /// More `--plugin` options than ladybug tracks from the command line.
    TooManyPlugins,
    /// `disas --arch` names an architecture ladybug cannot decode.
    UnknownArch,
    /// A `--start` that is not entry, pc=ADDR or mmio=NAME.
    BadStart,
    /// `fuzz` needs either --afl or --corpus/--out.
    NoFuzzMode,
    /// --corpus without --out, or the other way round.
    IncompleteFuzzDirs,
    /// A `-d` item ladybug does not know.
    BadDumpItem,
    /// `--format` names no image format ladybug reads.
    BadFormat,
    /// `--stop-on` names no stop condition ladybug knows.
    BadStopOn,
};

/// The most `--break` addresses a single command line may declare. Past this,
/// you want a script driving the library rather than a shell command.
pub const MAX_BREAKPOINTS: usize = 32;

/// The most `--mmio` regions a single command line may declare. Well past any
/// realistic use, and it keeps argument parsing allocation-free.
pub const MAX_MMIO_REGIONS: usize = 16;

/// A `ram` region is really allocated, so a typo in the length must not ask
/// for the whole address space.
pub const MAX_MMIO_RAM_BYTES: u64 = 64 << 20;

/// An MMIO region as written on the command line. The backing store for a
/// `ram` region is allocated by the caller, which keeps this parser free of
/// ownership questions.
pub const MmioSpec = struct {
    base: u64,
    len: u64,
    policy: Policy,
    name: []const u8,

    pub const Policy = union(enum) {
        zero,
        fixed: u64,
        ram,
    };
};

/// Context for an error message: which argument was being handled.
pub const Diagnostic = struct {
    arg: []const u8 = "",
    value: []const u8 = "",
};

pub const RunOptions = struct {
    image: []const u8 = "",
    memory: usize = 64 << 20,
    mode: arch.CpuMode = .long,
    load: ?u64 = null,
    entry: ?u64 = null,
    stack: ?u64 = null,
    gdt_addr: u64 = 0x500,
    pt_base: u64 = 0x9000,
    identity_map: u64 = 4 << 30,
    max_exits: u64 = 0,
    max_steps: u64 = 0,
    trace: bool = false,
    trace_regs: bool = false,
    no_serial: bool = false,
    pio_trace: bool = false,
    mmio_trace: bool = false,
    quiet: bool = false,
    dump_regs: bool = false,
    interactive: bool = false,
    /// Write a snapshot here when the guest stops.
    snapshot_out: []const u8 = "",
    /// Start from this snapshot instead of from the loaded image.
    restore_in: []const u8 = "",

    mmio_buf: [MAX_MMIO_REGIONS]MmioSpec = undefined,
    mmio_len: usize = 0,
    break_buf: [MAX_BREAKPOINTS]u64 = undefined,
    break_len: usize = 0,
    watch_buf: [arch.NUM_DEBUG_REGS]HwBreakpoint = undefined,
    watch_len: usize = 0,

    /// The MMIO regions this command line declared.
    pub fn mmio(self: *const RunOptions) []const MmioSpec {
        return self.mmio_buf[0..self.mmio_len];
    }

    /// The software breakpoint addresses this command line declared.
    pub fn breakpoints(self: *const RunOptions) []const u64 {
        return self.break_buf[0..self.break_len];
    }

    /// The hardware watchpoints this command line declared.
    pub fn watchpoints(self: *const RunOptions) []const HwBreakpoint {
        return self.watch_buf[0..self.watch_len];
    }

    /// A breakpoint or watchpoint means the user wants to stop and look, so
    /// the debugger comes up whether or not `-i` was given.
    pub fn wantsDebugger(self: *const RunOptions) bool {
        return self.interactive or self.break_len > 0 or self.watch_len > 0;
    }

    /// The `BootLayout` these options describe.
    pub fn layout(self: RunOptions) arch.BootLayout {
        return .{
            .gdt_addr = self.gdt_addr,
            .idt_addr = self.gdt_addr + 0x20,
            .page_table_base = self.pt_base,
            .identity_map_size = self.identity_map,
        };
    }
};

/// Console markers (PLAN.md M23 FZ-2, emu/io/output_watch.zig): `--crash-output
/// S` makes a run that prints S a crash, `--end-output S` ends it there.
pub const Markers = struct {
    buf: [8]Marker = undefined,
    len: usize = 0,

    pub const Marker = struct {
        /// Borrowed from argv.
        text: []const u8,
        crash: bool,
    };

    fn add(self: *Markers, text: []const u8, crash: bool) ParseError!void {
        if (self.len == self.buf.len or text.len == 0 or text.len > 128) return ParseError.BadMarker;
        self.buf[self.len] = .{ .text = text, .crash = crash };
        self.len += 1;
    }

    pub fn items(self: *const Markers) []const Marker {
        return self.buf[0..self.len];
    }

    /// `--crash-output S` / `--end-output S` at `args[i]`: true if it was one.
    fn parse(self: *Markers, args: []const []const u8, i: *usize, diag: *Diagnostic) ParseError!bool {
        const a = args[i.*];
        const crash = std.mem.eql(u8, a, "--crash-output");
        if (!crash and !std.mem.eql(u8, a, "--end-output")) return false;
        try self.add(try next(args, i, diag), crash);
        return true;
    }
};

/// `emu --base`: an address, or `auto` (the base finder).
pub const ImageBase = union(enum) { addr: u64, auto };

/// The most `--plugin` options one command line may give.
pub const MAX_PLUGINS: usize = 16;

pub const EmuOptions = struct {
    image: []const u8 = "",
    machine: []const u8 = "",
    trace: bool = false,
    /// `--trace-out FILE`: record the binary trace (`emu.trace`) there.
    trace_out: []const u8 = "",
    /// `--snapshot-at pc=ADDR|insn=N|stop` with `--snapshot-out FILE`:
    /// write a snapshot there and end the run (at `stop`: when it ends).
    snapshot_at: ?SnapshotAt = null,
    snapshot_out: []const u8 = "",
    /// `--crash-output S`, `--end-output S`: stop when the guest prints S
    /// (a crash: exit status 1).
    markers: Markers = .{},
    /// `--restore FILE`: continue from a snapshot (the image argument is
    /// then optional: the snapshot names it). `--force`: even on a machine
    /// file, image or plugin that differs from the snapshot's.
    restore: []const u8 = "",
    force: bool = false,
    /// `--from-kvm FILE`: start from a KVM snapshot (`ladybug run
    /// --snapshot`, `ladybug kvmcheck --snapshot-out`); the image is then
    /// optional, the snapshot's memory being the machine's.
    from_kvm: []const u8 = "",
    /// `--debug` (`-i`): the debugger, before the first instruction.
    debug: bool = false,
    /// `--break ADDR` (repeatable): the debugger at that pc.
    break_buf: [16]u64 = undefined,
    break_len: usize = 0,
    /// `--gdb [HOST:]PORT`: the debugger, driven by gdb over TCP.
    gdb: []const u8 = "",
    /// `--keyframe-every N`: instructions between the debugger's
    /// reverse-execution keyframes.
    keyframe_every: ?u64 = null,
    /// `--coverage FILE`: write the blocks the guest ran, in drcov format.
    coverage: []const u8 = "",
    /// `--profile`: report where the instructions went, by function.
    profile: bool = false,
    /// `--script FILE.lua`: an analysis script (may be repeated).
    script_buf: [8][]const u8 = undefined,
    script_len: usize = 0,
    /// `--hle LIB[:FN,...]` (PLAN.md M28 RH-2), in order.
    hle_buf: [8][]const u8 = undefined,
    hle_len: usize = 0,
    /// Stop after this many instructions retire. Null is no limit.
    max_insns: ?u64 = null,
    /// A file of bytes for the fuzz input stream: what unmapped reads return
    /// under the `fuzz` policy, and what a UART told to use it receives.
    input: []const u8 = "",
    /// `--semihosting`: overrides the machine file's setting to on.
    semihosting: bool = false,
    /// `--stop-on-fault`: stop at the first fault instead of delivering it.
    stop_on_fault: bool = false,
    /// `--mmio-stats`: record and print per-register MMIO access statistics.
    mmio_stats: bool = false,
    /// `--mmio-log FILE`: every device access as hw-trace JSON lines
    /// (PLAN.md M28 IO-4, docs/hw-trace.md).
    mmio_log: []const u8 = "",
    /// `--mmio-log-range LO-HI|LO+LEN` (repeatable): only these addresses.
    mmio_log_range_buf: [16][]const u8 = undefined,
    mmio_log_range_len: usize = 0,
    /// `--vector-table ADDR`: override the machine file's vector table base.
    vector_table: ?u64 = null,
    /// `--console-in FILE`: UART receive data, separate from the fuzz input.
    console_in: []const u8 = "",
    /// `--record-input FILE`: log when each byte of console input arrived,
    /// so the run can be replayed (src/emu/io/input_log.zig).
    record_input: []const u8 = "",
    /// `--replay-input FILE`: console input from such a log, not the terminal.
    replay_input: []const u8 = "",
    /// `--mmio-models FILE`: per-site MMIO model file (read-only input).
    mmio_models: []const u8 = "",
    /// `--mmio-models-out FILE`: where discovered/inferred sites are written.
    mmio_models_out: []const u8 = "",
    /// `--deliver-faults`: deliver faults as exceptions even when replaying.
    deliver_faults: bool = false,
    /// `--triage`: on a crash, run with taint tracking and report whether the
    /// input steered the fault (a wild pointer or a corrupted PC).
    triage: bool = false,
    /// `--sanitize`: `fuzz --sanitize`'s checks on this run (PLAN.md M28
    /// FZ-4), armed from the start point; a finding stops it, exit 1.
    sanitize: bool = false,
    /// `--stop-on-reset`: stop at a SYSRESETREQ instead of warm-resetting.
    stop_on_reset: bool = false,
    /// `--start`: reach this point (without consuming --input) before running
    /// with the input, to replay a fuzz finding.
    start: ?StartSpec = null,
    /// `-d op,op_opt`: print each block's IR as lifted (`op`) and as
    /// optimised (`op_opt`) when it is translated, on stderr.
    dump_op: bool = false,
    dump_op_opt: bool = false,
    /// `--no-opt`: run the lifted IR without the optimiser.
    no_opt: bool = false,
    /// `--no-chain`: look every block up in the cache (no chaining).
    no_chain: bool = false,
    /// `--no-trace-opt`: never join hot chains of blocks into one
    /// (M12.P S1's superblock traces).
    no_trace_opt: bool = false,
    /// `--engine-stats`: blocks, translations and traces at the stop.
    engine_stats: bool = false,
    /// `--trace-warmup N`: block runs before any superblock trace is built
    /// (default 200,000). 0 builds them as soon as a chain is hot, which is
    /// what a check wants that must see traces inside a short run.
    trace_warmup: ?u64 = null,
    /// `--no-compact`: run optimised blocks in the interpreter, not the
    /// compact form.
    no_compact: bool = false,
    /// `--jit` / `--no-jit`: compile hot compact blocks to machine code, or
    /// run them threaded (M12.P S4). Null: the engine's default (on).
    jit: ?bool = null,
    /// `--jit-after N`: compact runs before a block is compiled to machine
    /// code (default 64; 1: at once).
    jit_after: ?u32 = null,
    /// `--jit-cache MIB`: the machine-code cache's size (default 32).
    jit_cache_mib: ?u32 = null,
    /// `--no-jit-chain`: a direct exit of machine code always returns to
    /// the engine, never jumps into the next block's (M12.P S4 step 5).
    no_jit_chain: bool = false,
    /// `--no-fast-mem`: every guest access through the address space (no
    /// direct RAM/ROM page access from the compact form).
    no_fast_mem: bool = false,
    /// `--opt-after N`: optimise a block on its Nth run (1-255; default 8).
    opt_after: ?u8 = null,
    /// `--defer-after N`: optimise it again with deferred writes on its Nth
    /// run (default 32).
    defer_after: ?u8 = null,
    /// `--no-exit-live`: every direct exit writes every global (no
    /// optimisation against the successor's live-in set).
    no_exit_live: bool = false,
    /// `--defer`: deferred writes at stop points and exits (`ir.defer`);
    /// `--no-defer` is the default.
    do_defer: bool = false,
    /// `--opt-promote`: the optimiser keeps every global in a local between
    /// stop points (off by default: slower in this interpreter).
    opt_promote: bool = false,
    /// `--state-hash`: at the stop, print a hash of the whole CPU state and
    /// the instructions retired (to compare two runs that should agree).
    state_hash: bool = false,
    /// `--state-dump`: at the stop, print the whole CPU state as hex.
    state_dump: bool = false,
    plugin_buf: [MAX_PLUGINS][]const u8 = undefined,
    plugin_len: usize = 0,
    /// `--base ADDR|auto`: where a raw image goes (default: the machine's
    /// flash), or the base finder's answer.
    base: ?ImageBase = null,
    /// `--entry ADDR`: start here instead of the image's entry point (a
    /// raw image's is its base). Not the M profile, which resets through
    /// its vector table.
    entry: ?u64 = null,
    /// `--format F`: the image's format, instead of detecting it.
    format: ?loader.Format = null,
    /// `--json`: stdout is one JSON object (docs/json.md, `ladybug.emu/1`)
    /// with the guest's console inside it (PLAN.md M27 AG-1).
    json: bool = false,
    /// `--mmio-report FILE`: every access outside RAM/ROM, grouped by
    /// device and register, with the patterns found, as JSON
    /// (`ladybug.mmio-report/1`; PLAN.md M27 AG-2).
    mmio_report: []const u8 = "",
    /// `--taint SPEC` (repeatable), `--taint-branch ADDR` (repeatable),
    /// `--dataflow FILE`: a data-flow query over the run, its report
    /// (`ladybug.dataflow/1`) to FILE (PLAN.md M28 AN-1).
    taint_buf: [16][]const u8 = undefined,
    taint_len: usize = 0,
    taint_branch_buf: [16][]const u8 = undefined,
    taint_branch_len: usize = 0,
    dataflow: []const u8 = "",
    /// `--svd FILE`: a CMSIS-SVD file naming the report's peripherals,
    /// registers and fields.
    svd: []const u8 = "",
    /// `--stop-on unmodelled`: stop at the first access that no device
    /// or memory region claims (exit status 4).
    stop_on_unmodelled: bool = false,
    /// `--names FILE`: `ladybug identify`/`triage` JSON whose function names
    /// name pcs in `--json` and the report, beside the image's symbols
    /// (PLAN.md M28 RH-3).
    names: []const u8 = "",

    /// The analysis scripts (`--script`).
    pub fn taints(self: *const EmuOptions) []const []const u8 {
        return self.taint_buf[0..self.taint_len];
    }

    pub fn taintBranches(self: *const EmuOptions) []const []const u8 {
        return self.taint_branch_buf[0..self.taint_branch_len];
    }

    pub fn mmioLogRanges(self: *const EmuOptions) []const []const u8 {
        return self.mmio_log_range_buf[0..self.mmio_log_range_len];
    }

    pub fn hles(self: *const EmuOptions) []const []const u8 {
        return self.hle_buf[0..self.hle_len];
    }

    pub fn scripts(self: *const EmuOptions) []const []const u8 {
        return self.script_buf[0..self.script_len];
    }

    pub fn plugins(self: *const EmuOptions) []const []const u8 {
        return self.plugin_buf[0..self.plugin_len];
    }
};

/// Parse the arguments after `emu`:
///
///     --machine FILE [--plugin FILE]... [--trace] [--max-insns N] [--input FILE] IMAGE
/// The largest `--jit-cache`: a jump patched between two blocks of the
/// machine-code cache is rel32 (`ir.jit.Cache.link`), so the cache must
/// stay under 2 GiB (PLAN.md M32 BUG-7).
pub const max_jit_cache_mib = 2047;

pub fn parseEmu(args: []const []const u8, diag: *Diagnostic) ParseError!EmuOptions {
    var opts = EmuOptions{};
    var have_image = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        diag.* = .{ .arg = a };
        if (std.mem.eql(u8, a, "--machine") or std.mem.eql(u8, a, "-M")) {
            opts.machine = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--plugin")) {
            const p = try next(args, &i, diag);
            if (opts.plugin_len == MAX_PLUGINS) return ParseError.TooManyPlugins;
            opts.plugin_buf[opts.plugin_len] = p;
            opts.plugin_len += 1;
        } else if (std.mem.eql(u8, a, "--trace") or std.mem.eql(u8, a, "-t")) {
            opts.trace = true;
        } else if (std.mem.eql(u8, a, "--trace-out")) {
            opts.trace_out = try next(args, &i, diag);
        } else if (try opts.markers.parse(args, &i, diag)) {
            // --crash-output / --end-output
        } else if (std.mem.eql(u8, a, "--snapshot-at")) {
            opts.snapshot_at = try SnapshotAt.parse(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--snapshot-out")) {
            opts.snapshot_out = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--restore")) {
            opts.restore = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--force")) {
            opts.force = true;
        } else if (std.mem.eql(u8, a, "--from-kvm")) {
            opts.from_kvm = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--debug") or std.mem.eql(u8, a, "-i")) {
            opts.debug = true;
        } else if (std.mem.eql(u8, a, "--coverage")) {
            opts.coverage = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--profile")) {
            opts.profile = true;
        } else if (std.mem.eql(u8, a, "--hle")) {
            const p = try next(args, &i, diag);
            if (opts.hle_len == opts.hle_buf.len) return ParseError.TooManyPlugins;
            opts.hle_buf[opts.hle_len] = p;
            opts.hle_len += 1;
        } else if (std.mem.eql(u8, a, "--script")) {
            const p = try next(args, &i, diag);
            if (opts.script_len == opts.script_buf.len) return ParseError.TooManyPlugins;
            opts.script_buf[opts.script_len] = p;
            opts.script_len += 1;
        } else if (std.mem.eql(u8, a, "--gdb")) {
            opts.gdb = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--keyframe-every")) {
            opts.keyframe_every = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--break") or std.mem.eql(u8, a, "-b")) {
            const n = try parseAddr(try next(args, &i, diag));
            if (opts.break_len == opts.break_buf.len) return ParseError.BadNumber;
            opts.break_buf[opts.break_len] = n;
            opts.break_len += 1;
        } else if (std.mem.eql(u8, a, "--max-insns")) {
            // Zero means no limit, matching --max-exits on the KVM side.
            const n = try parseAddr(try next(args, &i, diag));
            opts.max_insns = if (n == 0) null else n;
        } else if (std.mem.eql(u8, a, "--input")) {
            opts.input = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--semihosting")) {
            opts.semihosting = true;
        } else if (std.mem.eql(u8, a, "--stop-on-fault")) {
            opts.stop_on_fault = true;
        } else if (std.mem.eql(u8, a, "--mmio-stats")) {
            opts.mmio_stats = true;
        } else if (std.mem.eql(u8, a, "--mmio-log")) {
            opts.mmio_log = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--mmio-log-range")) {
            const r = try next(args, &i, diag);
            if (opts.mmio_log_range_len == opts.mmio_log_range_buf.len) return ParseError.TooManyPlugins;
            opts.mmio_log_range_buf[opts.mmio_log_range_len] = r;
            opts.mmio_log_range_len += 1;
        } else if (std.mem.eql(u8, a, "--vector-table")) {
            opts.vector_table = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--console-in")) {
            opts.console_in = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--record-input")) {
            opts.record_input = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--replay-input")) {
            opts.replay_input = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--mmio-models")) {
            opts.mmio_models = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--mmio-models-out")) {
            opts.mmio_models_out = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--deliver-faults")) {
            opts.deliver_faults = true;
        } else if (std.mem.eql(u8, a, "--triage")) {
            opts.triage = true;
        } else if (std.mem.eql(u8, a, "--sanitize")) {
            opts.sanitize = true;
        } else if (std.mem.eql(u8, a, "--stop-on-reset")) {
            opts.stop_on_reset = true;
        } else if (std.mem.eql(u8, a, "--start")) {
            opts.start = try parseStart(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "-d")) {
            var it = std.mem.splitScalar(u8, try next(args, &i, diag), ',');
            while (it.next()) |item| {
                if (std.mem.eql(u8, item, "op")) {
                    opts.dump_op = true;
                } else if (std.mem.eql(u8, item, "op_opt")) {
                    opts.dump_op_opt = true;
                } else return ParseError.BadDumpItem;
            }
        } else if (std.mem.eql(u8, a, "--no-opt")) {
            opts.no_opt = true;
        } else if (std.mem.eql(u8, a, "--no-chain")) {
            opts.no_chain = true;
        } else if (std.mem.eql(u8, a, "--no-trace-opt")) {
            opts.no_trace_opt = true;
        } else if (std.mem.eql(u8, a, "--engine-stats")) {
            opts.engine_stats = true;
        } else if (std.mem.eql(u8, a, "--trace-warmup")) {
            opts.trace_warmup = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--no-compact")) {
            opts.no_compact = true;
        } else if (std.mem.eql(u8, a, "--jit")) {
            opts.jit = true;
        } else if (std.mem.eql(u8, a, "--no-jit")) {
            opts.jit = false;
        } else if (std.mem.eql(u8, a, "--jit-after")) {
            const n = try parseAddr(try next(args, &i, diag));
            if (n == 0 or n > std.math.maxInt(u32)) return ParseError.BadNumber;
            opts.jit_after = @intCast(n);
        } else if (std.mem.eql(u8, a, "--no-jit-chain")) {
            opts.no_jit_chain = true;
        } else if (std.mem.eql(u8, a, "--jit-cache")) {
            const n = try parseAddr(try next(args, &i, diag));
            if (n == 0) return ParseError.BadNumber;
            if (n > max_jit_cache_mib) return ParseError.JitCacheTooLarge;
            opts.jit_cache_mib = @intCast(n);
        } else if (std.mem.eql(u8, a, "--no-fast-mem")) {
            opts.no_fast_mem = true;
        } else if (std.mem.eql(u8, a, "--no-exit-live")) {
            opts.no_exit_live = true;
        } else if (std.mem.eql(u8, a, "--defer")) {
            opts.do_defer = true;
        } else if (std.mem.eql(u8, a, "--no-defer")) {
            opts.do_defer = false;
        } else if (std.mem.eql(u8, a, "--defer-after")) {
            const n = try parseAddr(try next(args, &i, diag));
            if (n < 1 or n > 255) return ParseError.BadNumber;
            opts.defer_after = @intCast(n);
        } else if (std.mem.eql(u8, a, "--opt-after")) {
            const n = try parseAddr(try next(args, &i, diag));
            if (n < 1 or n > 255) return ParseError.BadNumber;
            opts.opt_after = @intCast(n);
        } else if (std.mem.eql(u8, a, "--opt-promote")) {
            opts.opt_promote = true;
        } else if (std.mem.eql(u8, a, "--state-hash")) {
            opts.state_hash = true;
        } else if (std.mem.eql(u8, a, "--state-dump")) {
            opts.state_dump = true;
        } else if (std.mem.eql(u8, a, "--base")) {
            const v = try next(args, &i, diag);
            opts.base = if (std.mem.eql(u8, v, "auto")) .auto else .{ .addr = try parseAddr(v) };
        } else if (std.mem.eql(u8, a, "--entry")) {
            opts.entry = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--format")) {
            opts.format = loader.Format.parse(try next(args, &i, diag)) orelse return ParseError.BadFormat;
        } else if (std.mem.eql(u8, a, "--json")) {
            opts.json = true;
        } else if (std.mem.eql(u8, a, "--mmio-report")) {
            opts.mmio_report = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--taint")) {
            const p = try next(args, &i, diag);
            if (opts.taint_len == opts.taint_buf.len) return ParseError.TooManyPlugins;
            opts.taint_buf[opts.taint_len] = p;
            opts.taint_len += 1;
        } else if (std.mem.eql(u8, a, "--taint-branch")) {
            const p = try next(args, &i, diag);
            if (opts.taint_branch_len == opts.taint_branch_buf.len) return ParseError.TooManyPlugins;
            opts.taint_branch_buf[opts.taint_branch_len] = p;
            opts.taint_branch_len += 1;
        } else if (std.mem.eql(u8, a, "--dataflow")) {
            opts.dataflow = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--svd")) {
            opts.svd = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--names")) {
            opts.names = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--stop-on")) {
            const v = try next(args, &i, diag);
            if (!std.mem.eql(u8, v, "unmodelled")) return ParseError.BadStopOn;
            opts.stop_on_unmodelled = true;
        } else if (a.len > 1 and a[0] == '-') {
            return ParseError.UnknownOption;
        } else {
            if (have_image) return ParseError.TooManyImages;
            opts.image = a;
            have_image = true;
        }
    }
    diag.* = .{};
    if (opts.machine.len == 0) return ParseError.MissingMachine;
    if (!have_image and opts.restore.len == 0 and opts.from_kvm.len == 0) return ParseError.MissingImage;
    if (opts.restore.len > 0 and opts.from_kvm.len > 0) {
        diag.* = .{ .arg = "--from-kvm" };
        return ParseError.UnknownOption;
    }
    if ((opts.snapshot_at != null) != (opts.snapshot_out.len > 0)) {
        diag.* = .{ .arg = if (opts.snapshot_at != null) "--snapshot-at" else "--snapshot-out" };
        return ParseError.MissingValue;
    }
    return opts;
}

/// Where `--snapshot-at` takes its snapshot. A pc may be given as an ELF
/// symbol, which only the loaded image can resolve (`Where.resolve`).
pub const SnapshotAt = union(enum) {
    pc: Where,
    insn: u64,
    stop,
    /// Where the guest's console first prints this (borrowed from argv):
    /// the next block boundary after the write that completes it.
    output: []const u8,

    /// An address, or the name of one.
    pub const Where = struct {
        addr: ?u64 = null,
        /// Borrowed from argv.
        name: []const u8 = "",

        pub fn parse(word: []const u8) Where {
            return .{ .addr = parseAddr(word) catch null, .name = word };
        }
    };

    pub fn parse(s: []const u8) ParseError!SnapshotAt {
        if (std.mem.eql(u8, s, "stop")) return .stop;
        if (std.mem.startsWith(u8, s, "pc=")) {
            if (s.len == 3) return ParseError.BadNumber;
            return .{ .pc = Where.parse(s[3..]) };
        }
        if (std.mem.startsWith(u8, s, "insn=")) return .{ .insn = try parseAddr(s[5..]) };
        if (std.mem.startsWith(u8, s, "output=")) {
            if (s.len == 7 or s.len > 7 + 128) return ParseError.BadMarker;
            return .{ .output = s[7..] };
        }
        return ParseError.BadNumber;
    }
};

pub const StartSpec = union(enum) {
    entry,
    /// An address, or the name of one (an ELF symbol).
    pc: SnapshotAt.Where,
    /// Region name, borrowed from argv.
    mmio: []const u8,
    /// A snapshot file (`emu --snapshot-out`), borrowed from argv: start
    /// from the state it holds.
    snapshot: []const u8,
};

pub const FuzzOptions = struct {
    image: []const u8 = "",
    machine: []const u8 = "",
    /// AFL forkserver mode: coverage through __AFL_SHM_ID, testcase from the
    /// file argument each round.
    afl: bool = false,
    /// `--no-trace-opt`: do not join hot chains into superblock traces.
    /// Accepted for symmetry with `emu`; a campaign gets no traces either
    /// way, because the coverage map needs every block boundary.
    no_trace_opt: bool = false,
    /// Standalone mode: mutate `corpus`, write finds to `out`.
    corpus: []const u8 = "",
    out: []const u8 = "",
    /// AFL mode: the testcase file AFL rewrites each round (the `@@`
    /// argument). Empty in standalone mode.
    testcase: []const u8 = "",
    /// Standalone: stop after this many executions. Zero means run until
    /// interrupted.
    iters: u64 = 0,
    /// Standalone: the mutator's seed. A campaign is a function of the
    /// seed, the corpus, the image and the budget: the same ones find the
    /// same inputs at the same executions.
    seed: u64 = 0xfaceb00c,
    /// Standalone: end at the first crashing execution.
    stop_on_crash: bool = false,
    /// Where to snapshot before fuzzing.
    start: StartSpec = .entry,
    max_insns: u64 = 1_000_000,
    map_size: usize = 1 << 16,
    semihosting: bool = false,
    /// `--mmio-models FILE`: per-site MMIO model file (loaded and appended).
    mmio_models: []const u8 = "",
    /// `--mmio-models-out FILE`: separate file for discoveries (else in-place).
    mmio_models_out: []const u8 = "",
    /// `--deliver-faults`: deliver faults as exceptions instead of stopping.
    deliver_faults: bool = false,
    /// `--console-input`: the input is console receive data (a UART with
    /// `"rx": "console"`), not the fuzz stream (PLAN.md M23 FZ-2).
    console_input: bool = false,
    /// `--crash-output S`, `--end-output S`: console markers.
    markers: Markers = .{},
    /// `--json`: the campaign's result as one JSON object on stdout
    /// (`ladybug.fuzz/1`), in place of the `done:` lines.
    json: bool = false,
    /// `--cmplog`: input-to-state mutation from logged compares (PLAN.md
    /// M28 FZ-3). Off by default: a campaign without it is the one it was.
    cmplog: bool = false,
    /// `--sanitize`: heap, stack, null-page and code-write checks (PLAN.md
    /// M28 FZ-4); a finding is a crash.
    sanitize: bool = false,
    /// `--triage`: deduplicate, minimise and classify the crashes after
    /// the campaign (PLAN.md M28 FZ-5). On under `--json`.
    triage: bool = false,
    plugin_buf: [MAX_PLUGINS][]const u8 = undefined,
    plugin_len: usize = 0,

    pub fn plugins(self: *const FuzzOptions) []const []const u8 {
        return self.plugin_buf[0..self.plugin_len];
    }
};

fn parseStart(v: []const u8) ParseError!StartSpec {
    if (std.mem.eql(u8, v, "entry")) return .entry;
    if (std.mem.startsWith(u8, v, "pc=")) {
        if (v.len == 3) return ParseError.BadStart;
        return .{ .pc = SnapshotAt.Where.parse(v[3..]) };
    }
    if (std.mem.startsWith(u8, v, "mmio=")) return .{ .mmio = v[5..] };
    if (std.mem.startsWith(u8, v, "snapshot:") and v.len > 9) return .{ .snapshot = v[9..] };
    return ParseError.BadStart;
}

/// Parse the arguments after `fuzz`:
///   --machine M [--plugin P]... (--afl | --corpus DIR --out DIR)
///   [--start entry|pc=ADDR|mmio=NAME] [--max-insns N] [--iters N]
///   [--seed N] [--stop-on-crash] [--map-size N] [--semihosting] FIRMWARE
pub fn parseFuzz(args: []const []const u8, diag: *Diagnostic) ParseError!FuzzOptions {
    var opts = FuzzOptions{};
    var have_image = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        diag.* = .{ .arg = a };
        if (std.mem.eql(u8, a, "--machine") or std.mem.eql(u8, a, "-M")) {
            opts.machine = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--plugin")) {
            const p = try next(args, &i, diag);
            if (opts.plugin_len == MAX_PLUGINS) return ParseError.TooManyPlugins;
            opts.plugin_buf[opts.plugin_len] = p;
            opts.plugin_len += 1;
        } else if (std.mem.eql(u8, a, "--no-trace-opt")) {
            opts.no_trace_opt = true;
        } else if (std.mem.eql(u8, a, "--afl")) {
            opts.afl = true;
        } else if (std.mem.eql(u8, a, "--corpus")) {
            opts.corpus = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--out")) {
            opts.out = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--start")) {
            opts.start = try parseStart(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--max-insns")) {
            opts.max_insns = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--iters")) {
            opts.iters = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--seed")) {
            opts.seed = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--stop-on-crash")) {
            opts.stop_on_crash = true;
        } else if (std.mem.eql(u8, a, "--cmplog")) {
            opts.cmplog = true;
        } else if (std.mem.eql(u8, a, "--sanitize")) {
            opts.sanitize = true;
        } else if (std.mem.eql(u8, a, "--triage")) {
            opts.triage = true;
        } else if (std.mem.eql(u8, a, "--map-size")) {
            opts.map_size = try parseSize(usize, try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--semihosting")) {
            opts.semihosting = true;
        } else if (std.mem.eql(u8, a, "--mmio-models")) {
            opts.mmio_models = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--mmio-models-out")) {
            opts.mmio_models_out = try next(args, &i, diag);
        } else if (std.mem.eql(u8, a, "--deliver-faults")) {
            opts.deliver_faults = true;
        } else if (std.mem.eql(u8, a, "--console-input")) {
            opts.console_input = true;
        } else if (std.mem.eql(u8, a, "--json")) {
            opts.json = true;
        } else if (try opts.markers.parse(args, &i, diag)) {
            // --crash-output / --end-output
        } else if (a.len > 1 and a[0] == '-') {
            return ParseError.UnknownOption;
        } else {
            // First positional is the firmware; a second (AFL's `@@`) is the
            // testcase file.
            if (!have_image) {
                opts.image = a;
                have_image = true;
            } else if (opts.testcase.len == 0) {
                opts.testcase = a;
            } else return ParseError.TooManyImages;
        }
    }
    diag.* = .{};
    if (opts.machine.len == 0) return ParseError.MissingMachine;
    if (!have_image) return ParseError.MissingImage;
    if (!opts.afl and opts.corpus.len == 0 and opts.out.len == 0) return ParseError.NoFuzzMode;
    if (!opts.afl and (opts.corpus.len == 0 or opts.out.len == 0)) return ParseError.IncompleteFuzzDirs;
    return opts;
}

pub const DisasArch = enum { armv7m, armv7em, armv6m, armv8m_base, armv8m_main, armv81m_main, armv8a, mips32r2, mips32r2el, rv32imac, rv64imac, rv32gc, rv64gc, x86_16, x86_32, x86_64, xtensa_dc233c, xtensa_lx106, xtensa_esp32, xtensa_esp32s3 };

pub const DisasOptions = struct {
    image: []const u8 = "",
    arch: DisasArch = .armv7m,
    base: u64 = 0,
    /// Decode one instruction at the start of each `stride`-byte slot
    /// rather than a stream (x86 only; 0 for a stream).
    stride: u32 = 0,
    /// `--json`: JSON lines, one per instruction (`ladybug.disas/1`).
    json: bool = false,
};

/// Parse the arguments after `disas`: `--arch armv7m|armv7em|armv6m|armv8m.base|armv8m.main|armv8.1m.main|armv8a|mips32r2|mips32r2el|rv32imac|rv64imac|rv32gc|rv64gc|xtensa-dc233c|xtensa-lx106|xtensa-esp32|xtensa-esp32s3|x86-16|x86-32|x86-64 [--base ADDR] [--stride N] FILE`.
pub fn parseDisas(args: []const []const u8, diag: *Diagnostic) ParseError!DisasOptions {
    var opts = DisasOptions{};
    var have_image = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        diag.* = .{ .arg = a };
        if (std.mem.eql(u8, a, "--arch")) {
            const v = try next(args, &i, diag);
            // Accept the names people actually type for Cortex-M code.
            if (std.mem.eql(u8, v, "armv7m") or std.mem.eql(u8, v, "thumb") or std.mem.eql(u8, v, "cortex-m")) {
                opts.arch = .armv7m;
            } else if (std.mem.eql(u8, v, "armv7em") or std.mem.eql(u8, v, "cortex-m4") or std.mem.eql(u8, v, "cortex-m7")) {
                opts.arch = .armv7em;
            } else if (std.mem.eql(u8, v, "armv6m") or std.mem.eql(u8, v, "cortex-m0")) {
                opts.arch = .armv6m;
            } else if (std.mem.eql(u8, v, "armv8m.base") or std.mem.eql(u8, v, "cortex-m23")) {
                opts.arch = .armv8m_base;
            } else if (std.mem.eql(u8, v, "armv8m.main") or std.mem.eql(u8, v, "cortex-m33")) {
                opts.arch = .armv8m_main;
            } else if (std.mem.eql(u8, v, "armv8.1m.main") or std.mem.eql(u8, v, "cortex-m55")) {
                opts.arch = .armv81m_main;
            } else if (std.mem.eql(u8, v, "armv8a") or std.mem.eql(u8, v, "aarch64") or std.mem.eql(u8, v, "a64") or
                std.mem.eql(u8, v, "cortex-a53") or std.mem.eql(u8, v, "cortex-a57"))
            {
                opts.arch = .armv8a;
            } else if (std.mem.eql(u8, v, "mips32r2") or std.mem.eql(u8, v, "mips") or std.mem.eql(u8, v, "mips32")) {
                opts.arch = .mips32r2;
            } else if (std.mem.eql(u8, v, "mips32r2el") or std.mem.eql(u8, v, "mipsel")) {
                opts.arch = .mips32r2el;
            } else if (std.mem.eql(u8, v, "rv32imac") or std.mem.eql(u8, v, "riscv32") or std.mem.eql(u8, v, "rv32")) {
                opts.arch = .rv32imac;
            } else if (std.mem.eql(u8, v, "rv64imac") or std.mem.eql(u8, v, "riscv64") or std.mem.eql(u8, v, "rv64")) {
                opts.arch = .rv64imac;
            } else if (std.mem.eql(u8, v, "rv32gc")) {
                opts.arch = .rv32gc;
            } else if (std.mem.eql(u8, v, "rv64gc")) {
                opts.arch = .rv64gc;
            } else if (std.mem.eql(u8, v, "xtensa-dc233c") or std.mem.eql(u8, v, "xtensa") or std.mem.eql(u8, v, "dc233c")) {
                opts.arch = .xtensa_dc233c;
            } else if (std.mem.eql(u8, v, "xtensa-lx106") or std.mem.eql(u8, v, "lx106")) {
                opts.arch = .xtensa_lx106;
            } else if (std.mem.eql(u8, v, "xtensa-esp32s3") or std.mem.eql(u8, v, "esp32s3")) {
                opts.arch = .xtensa_esp32s3;
            } else if (std.mem.eql(u8, v, "xtensa-esp32") or std.mem.eql(u8, v, "esp32")) {
                opts.arch = .xtensa_esp32;
            } else if (std.mem.eql(u8, v, "x86-16") or std.mem.eql(u8, v, "i8086")) {
                opts.arch = .x86_16;
            } else if (std.mem.eql(u8, v, "x86-32") or std.mem.eql(u8, v, "i386") or std.mem.eql(u8, v, "x86")) {
                opts.arch = .x86_32;
            } else if (std.mem.eql(u8, v, "x86-64") or std.mem.eql(u8, v, "x86_64") or std.mem.eql(u8, v, "amd64")) {
                opts.arch = .x86_64;
            } else return ParseError.UnknownArch;
        } else if (std.mem.eql(u8, a, "--base")) {
            opts.base = try parseAddr(try next(args, &i, diag));
        } else if (std.mem.eql(u8, a, "--stride")) {
            const v = try next(args, &i, diag);
            opts.stride = std.fmt.parseInt(u32, v, 0) catch return ParseError.BadNumber;
            if (opts.stride == 0) return ParseError.BadNumber;
        } else if (std.mem.eql(u8, a, "--json")) {
            opts.json = true;
        } else if (a.len > 1 and a[0] == '-') {
            return ParseError.UnknownOption;
        } else {
            if (have_image) return ParseError.TooManyImages;
            opts.image = a;
            have_image = true;
        }
    }
    diag.* = .{};
    if (!have_image) return ParseError.MissingImage;
    return opts;
}

/// Parse the arguments after `run`.
pub fn parseRun(args: []const []const u8, diag: *Diagnostic) ParseError!RunOptions {
    var opts = RunOptions{};
    var have_image = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        diag.arg = arg;

        // A lone "-" or anything not starting with "-" is the image.
        if (arg.len == 0 or arg[0] != '-' or std.mem.eql(u8, arg, "-")) {
            if (have_image) return ParseError.TooManyImages;
            opts.image = arg;
            have_image = true;
            continue;
        }

        if (eq(arg, "-q", "--quiet")) {
            opts.quiet = true;
        } else if (eq(arg, "", "--dump-regs")) {
            opts.dump_regs = true;
        } else if (eq(arg, "-i", "--interactive")) {
            opts.interactive = true;
        } else if (eq(arg, "", "--snapshot")) {
            opts.snapshot_out = try next(args, &i, diag);
        } else if (eq(arg, "", "--restore")) {
            opts.restore_in = try next(args, &i, diag);
        } else if (eq(arg, "", "--no-serial")) {
            opts.no_serial = true;
        } else if (eq(arg, "", "--pio-trace")) {
            opts.pio_trace = true;
        } else if (eq(arg, "", "--mmio-trace")) {
            opts.mmio_trace = true;
        } else if (eq(arg, "", "--max-exits")) {
            opts.max_exits = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "", "--max-steps")) {
            opts.max_steps = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "-t", "--trace")) {
            opts.trace = true;
        } else if (eq(arg, "", "--trace-regs")) {
            opts.trace = true;
            opts.trace_regs = true;
        } else if (eq(arg, "-b", "--break")) {
            if (opts.break_len >= MAX_BREAKPOINTS) return ParseError.TooManyBreakpoints;
            opts.break_buf[opts.break_len] = try parseAddr(try next(args, &i, diag));
            opts.break_len += 1;
        } else if (eq(arg, "-w", "--watch")) {
            if (opts.watch_len >= arch.NUM_DEBUG_REGS) return ParseError.TooManyWatchpoints;
            opts.watch_buf[opts.watch_len] = try parseWatch(try next(args, &i, diag));
            opts.watch_len += 1;
        } else if (eq(arg, "", "--mmio")) {
            if (opts.mmio_len >= MAX_MMIO_REGIONS) return ParseError.TooManyMmioRegions;
            opts.mmio_buf[opts.mmio_len] = try parseMmio(try next(args, &i, diag));
            opts.mmio_len += 1;
        } else if (eq(arg, "-m", "--memory")) {
            opts.memory = try parseSize(usize, try next(args, &i, diag));
        } else if (eq(arg, "", "--mode")) {
            const word = try next(args, &i, diag);
            opts.mode = arch.CpuMode.parse(word) orelse return ParseError.BadCpuMode;
        } else if (eq(arg, "", "--load")) {
            opts.load = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "", "--entry")) {
            opts.entry = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "", "--stack")) {
            opts.stack = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "", "--gdt-addr")) {
            opts.gdt_addr = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "", "--pt-base")) {
            opts.pt_base = try parseAddr(try next(args, &i, diag));
        } else if (eq(arg, "", "--identity-map")) {
            opts.identity_map = try parseSize(u64, try next(args, &i, diag));
        } else {
            return ParseError.UnknownOption;
        }
    }

    if (!have_image) return ParseError.MissingImage;
    return opts;
}

fn eq(arg: []const u8, short: []const u8, long: []const u8) bool {
    if (short.len > 0 and std.mem.eql(u8, arg, short)) return true;
    return long.len > 0 and std.mem.eql(u8, arg, long);
}

fn next(args: []const []const u8, i: *usize, diag: *Diagnostic) ParseError![]const u8 {
    if (i.* + 1 >= args.len) return ParseError.MissingValue;
    i.* += 1;
    diag.value = args[i.*];
    return args[i.*];
}

/// Parse an address or count: decimal, or `0x`/`0b`/`0o` prefixed, with `_`
/// separators allowed.
pub fn parseAddr(s: []const u8) ParseError!u64 {
    if (s.len == 0) return ParseError.BadNumber;
    return std.fmt.parseInt(u64, s, 0) catch ParseError.BadNumber;
}

/// Parse a size, optionally suffixed `K`, `M` or `G`.
pub fn parseSize(comptime T: type, s: []const u8) ParseError!T {
    if (s.len == 0) return ParseError.BadNumber;
    const last = s[s.len - 1];
    const multiplier: u64 = switch (last) {
        'k', 'K' => 1 << 10,
        'm', 'M' => 1 << 20,
        'g', 'G' => 1 << 30,
        else => 1,
    };
    const body = if (multiplier == 1) s else s[0 .. s.len - 1];
    const n = try parseAddr(body);
    const total = std.math.mul(u64, n, multiplier) catch return ParseError.SizeTooLarge;
    return std.math.cast(T, total) orelse ParseError.SizeTooLarge;
}

/// Parse `BASE:LEN[:zero|ram|fixed=VALUE[:NAME]]`.
pub fn parseMmio(spec: []const u8) ParseError!MmioSpec {
    var it = std.mem.splitScalar(u8, spec, ':');
    const base_word = it.next() orelse return ParseError.BadMmioSpec;
    const len_word = it.next() orelse return ParseError.BadMmioSpec;

    const base = try parseAddr(base_word);
    const len = try parseSize(u64, len_word);
    if (len == 0) return ParseError.EmptyMmioRegion;

    const policy_word = it.next() orelse "";
    const policy: MmioSpec.Policy = if (policy_word.len == 0 or std.mem.eql(u8, policy_word, "zero"))
        .zero
    else if (std.mem.eql(u8, policy_word, "ram")) blk: {
        if (len > MAX_MMIO_RAM_BYTES) return ParseError.MmioRegionTooLarge;
        break :blk .ram;
    } else if (std.mem.startsWith(u8, policy_word, "fixed="))
        .{ .fixed = try parseAddr(policy_word["fixed=".len..]) }
    else
        return ParseError.BadMmioPolicy;

    const name = it.next() orelse "";
    return .{
        .base = base,
        .len = len,
        .policy = policy,
        .name = if (name.len > 0) name else "mmio",
    };
}

/// Parse `ADDR[:x|w|rw[:LEN]]`.
///
/// Defaults to a four-byte write watch, which is what you almost always want
/// when chasing "who is clobbering this". An execute watch is always one byte,
/// because the hardware cannot express anything else.
pub fn parseWatch(spec: []const u8) ParseError!HwBreakpoint {
    var it = std.mem.splitScalar(u8, spec, ':');
    const addr = try parseAddr(it.next() orelse "");

    const kind_word = it.next() orelse "";
    const kind: arch.WatchKind = if (kind_word.len == 0 or
        std.mem.eql(u8, kind_word, "w") or std.mem.eql(u8, kind_word, "write"))
        .write
    else if (std.mem.eql(u8, kind_word, "x") or std.mem.eql(u8, kind_word, "exec"))
        .execute
    else if (std.mem.eql(u8, kind_word, "rw") or std.mem.eql(u8, kind_word, "read"))
        .read_write
    else
        return ParseError.BadWatchKind;

    const len_word = it.next() orelse "";
    const len: u8 = if (kind == .execute)
        1
    else if (len_word.len == 0)
        4
    else
        std.math.cast(u8, try parseAddr(len_word)) orelse return ParseError.BadWatchLength;

    // Check the hardware's constraints here as well as in encodeDebugRegs, so
    // the message can name the argument that is wrong instead of surfacing as
    // a bare error after the image has already been read.
    if (kind != .execute) {
        switch (len) {
            1, 2, 4, 8 => {},
            else => return ParseError.BadWatchLength,
        }
        if (addr % len != 0) return ParseError.MisalignedWatch;
    }

    return .{ .addr = addr, .kind = kind, .len = len };
}

/// A human-readable reason for a parse failure.
pub fn explain(err: ParseError) []const u8 {
    return switch (err) {
        ParseError.MissingValue => "option needs a value",
        ParseError.BadMarker => "a console marker is 1 to 128 bytes, and there are at most 8",
        ParseError.UnknownOption => "unknown option",
        ParseError.BadNumber => "not a number",
        ParseError.SizeTooLarge => "size is too large",
        ParseError.JitCacheTooLarge => std.fmt.comptimePrint("the machine-code cache is at most {d} MiB (a patched jump reaches 2 GiB)", .{max_jit_cache_mib}),
        ParseError.BadCpuMode => "not a cpu mode (real, protected, long)",
        ParseError.MissingImage => "no image given",
        ParseError.TooManyImages => "more than one image given",
        ParseError.BadMmioSpec => "expected BASE:LEN[:POLICY[:NAME]]",
        ParseError.BadMmioPolicy => "unknown MMIO policy (zero, ram, fixed=VALUE)",
        ParseError.EmptyMmioRegion => "an MMIO region cannot be zero bytes",
        ParseError.MmioRegionTooLarge => "a ram MMIO region is backed by host memory and is capped",
        ParseError.TooManyMmioRegions => "too many --mmio regions",
        ParseError.BadWatchKind => "unknown watch kind (x, w, rw)",
        ParseError.BadWatchLength => "a watch length must be 1, 2, 4 or 8 bytes",
        ParseError.MisalignedWatch => "a data watchpoint must be aligned to its own length",
        ParseError.TooManyBreakpoints => "too many --break addresses",
        ParseError.TooManyWatchpoints => "x86 has only four debug registers",
        ParseError.MissingMachine => "emu needs --machine FILE",
        ParseError.TooManyPlugins => "too many --plugin options",
        ParseError.UnknownArch => "unknown architecture (armv7m)",
        ParseError.BadStart => "expected --start entry, pc=ADDR or mmio=NAME",
        ParseError.NoFuzzMode => "fuzz needs --afl or --corpus DIR --out DIR",
        ParseError.IncompleteFuzzDirs => "standalone fuzzing needs both --corpus and --out",
        ParseError.BadDumpItem => "-d takes a list of op, op_opt",
        ParseError.BadFormat => "--format takes elf, bin, ihex, srec, uimage, fit or android",
        ParseError.BadStopOn => "--stop-on takes unmodelled",
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn run(args: []const []const u8) ParseError!RunOptions {
    var diag = Diagnostic{};
    return parseRun(args, &diag);
}

test "command words map to commands" {
    try testing.expectEqual(Command.run, Command.parse("run").?);
    try testing.expectEqual(Command.info, Command.parse("info").?);
    try testing.expectEqual(Command.disas, Command.parse("disassemble").?);
    try testing.expectEqual(Command.help, Command.parse("--help").?);
    try testing.expectEqual(Command.version, Command.parse("-V").?);
    try testing.expectEqual(null, Command.parse("frobnicate"));
    try testing.expectEqual(null, Command.parse("RUN"));
}

test "--jit-cache stops below 2 GiB, where a patched jump would not reach (PLAN.md M32 BUG-7)" {
    var diag = Diagnostic{};
    const o = try parseEmu(&.{ "--machine", "m", "--jit-cache", "2047", "fw" }, &diag);
    try testing.expectEqual(@as(?u32, 2047), o.jit_cache_mib);
    try testing.expectError(ParseError.JitCacheTooLarge, parseEmu(&.{ "--machine", "m", "--jit-cache", "2048", "fw" }, &diag));
    try testing.expectError(ParseError.JitCacheTooLarge, parseEmu(&.{ "--machine", "m", "--jit-cache", "4096", "fw" }, &diag));
    try testing.expectError(ParseError.BadNumber, parseEmu(&.{ "--machine", "m", "--jit-cache", "0", "fw" }, &diag));
    try testing.expect(std.mem.indexOf(u8, explain(ParseError.JitCacheTooLarge), "2047 MiB") != null);
}

test "addresses take hex, decimal and separators" {
    try testing.expectEqual(0x7c00, try parseAddr("0x7c00"));
    try testing.expectEqual(31744, try parseAddr("31744"));
    try testing.expectEqual(0xdeadbeef, try parseAddr("0xdead_beef"));
    try testing.expectError(ParseError.BadNumber, parseAddr("0xzz"));
    try testing.expectError(ParseError.BadNumber, parseAddr(""));
}

test "sizes take suffixes" {
    try testing.expectEqual(1024, try parseSize(usize, "1024"));
    try testing.expectEqual(64 * 1024, try parseSize(usize, "64K"));
    try testing.expectEqual(128 << 20, try parseSize(usize, "128M"));
    try testing.expectEqual(2 << 30, try parseSize(usize, "2g"));
    try testing.expectEqual(0x1000, try parseSize(usize, "0x1000"));
}

test "absurd sizes are rejected rather than wrapping" {
    try testing.expectError(ParseError.SizeTooLarge, parseSize(usize, "0xffffffffffffffffG"));
    try testing.expectError(ParseError.BadNumber, parseSize(usize, "banana"));
    try testing.expectError(ParseError.BadNumber, parseSize(usize, ""));
}

test "a typical run command parses" {
    const opts = try run(&.{ "-m", "128M", "--mode", "real", "--load", "0x7c00", "boot.bin" });
    try testing.expectEqual(128 << 20, opts.memory);
    try testing.expectEqual(arch.CpuMode.real, opts.mode);
    try testing.expectEqual(0x7c00, opts.load.?);
    try testing.expectEqualStrings("boot.bin", opts.image);
}

test "mmio regions default to reading zero" {
    const r = try parseMmio("0xfee00000:4K");
    try testing.expectEqual(0xfee0_0000, r.base);
    try testing.expectEqual(4096, r.len);
    try testing.expectEqualStrings("mmio", r.name);
    try testing.expectEqual(MmioSpec.Policy.zero, r.policy);
}

test "mmio policies parse" {
    const ram = try parseMmio("0x1000:0x100:ram:nic");
    try testing.expectEqualStrings("nic", ram.name);
    try testing.expectEqual(MmioSpec.Policy.ram, ram.policy);

    const fixed = try parseMmio("0x1000:8:fixed=0xff");
    try testing.expectEqual(0xff, fixed.policy.fixed);

    // An explicit empty policy field still means zero.
    const zero = try parseMmio("0x1000:8::named");
    try testing.expectEqual(MmioSpec.Policy.zero, zero.policy);
    try testing.expectEqualStrings("named", zero.name);
}

test "bad mmio specs are rejected" {
    try testing.expectError(ParseError.BadMmioSpec, parseMmio("0x1000"));
    try testing.expectError(ParseError.EmptyMmioRegion, parseMmio("0x1000:0"));
    try testing.expectError(ParseError.BadMmioPolicy, parseMmio("0x1000:8:teleport"));
    // A ram region is really allocated, so it stays capped.
    try testing.expectError(ParseError.MmioRegionTooLarge, parseMmio("0x1000:4G:ram"));
    try testing.expectError(ParseError.BadNumber, parseMmio("nowhere:8"));
}

test "mmio regions accumulate on the command line" {
    const opts = try run(&.{
        "--mmio",    "0x1000:0x100:ram:nic",
        "--mmio",    "0xfee00000:4K",
        "image.bin",
    });
    try testing.expectEqual(2, opts.mmio().len);
    try testing.expectEqualStrings("nic", opts.mmio()[0].name);
    try testing.expectEqual(0xfee0_0000, opts.mmio()[1].base);
}

test "device and trace switches parse" {
    const opts = try run(&.{ "--no-serial", "--pio-trace", "--mmio-trace", "--max-exits", "500", "i.bin" });
    try testing.expect(opts.no_serial);
    try testing.expect(opts.pio_trace);
    try testing.expect(opts.mmio_trace);
    try testing.expectEqual(500, opts.max_exits);
}

test "watchpoints default to a four-byte write watch" {
    const w = try parseWatch("0x2000");
    try testing.expectEqual(0x2000, w.addr);
    try testing.expectEqual(arch.WatchKind.write, w.kind);
    try testing.expectEqual(4, w.len);
}

test "watch kinds and lengths parse" {
    const x = try parseWatch("0x1000:x");
    try testing.expectEqual(arch.WatchKind.execute, x.kind);
    try testing.expectEqual(1, x.len); // the hardware allows nothing else

    // ...even if a length is given, since it cannot be honoured.
    const x4 = try parseWatch("0x1000:x:4");
    try testing.expectEqual(1, x4.len);

    const rw = try parseWatch("0x3000:rw:8");
    try testing.expectEqual(arch.WatchKind.read_write, rw.kind);
    try testing.expectEqual(8, rw.len);

    try testing.expectError(ParseError.BadWatchKind, parseWatch("0x1000:sideways"));
}

test "the hardware's watchpoint constraints are checked while parsing" {
    // A data watchpoint has to be aligned to its own length...
    try testing.expectError(ParseError.MisalignedWatch, parseWatch("0x2001:w:4"));
    try testing.expectError(ParseError.MisalignedWatch, parseWatch("0x2002:rw:8"));
    // ...and the length field can only express 1, 2, 4 and 8.
    try testing.expectError(ParseError.BadWatchLength, parseWatch("0x2000:w:3"));
    try testing.expectError(ParseError.BadWatchLength, parseWatch("0x2000:w:16"));

    // An execute watch is exempt: it is always one byte, so any address goes.
    const x = try parseWatch("0x2001:x");
    try testing.expectEqual(0x2001, x.addr);
    try testing.expectEqual(1, x.len);

    // Aligned cases are accepted.
    _ = try parseWatch("0x2000:w:4");
    _ = try parseWatch("0x2002:w:2");
    _ = try parseWatch("0x2001:w:1");
}

test "breakpoints and watchpoints accumulate" {
    const opts = try run(&.{
        "-b", "0x7c00",    "--break",   "0x7c1f",
        "-w", "0x500:w:2", "image.bin",
    });
    try testing.expectEqualSlices(u64, &.{ 0x7c00, 0x7c1f }, opts.breakpoints());
    try testing.expectEqual(1, opts.watchpoints().len);
    try testing.expectEqual(2, opts.watchpoints()[0].len);
    try testing.expect(opts.wantsDebugger());
}

test "there are only four debug registers" {
    try testing.expectError(ParseError.TooManyWatchpoints, run(&.{
        "-w", "0x1000", "-w", "0x2000", "-w",    "0x3000",
        "-w", "0x4000", "-w", "0x5000", "i.bin",
    }));
}

test "snapshot and interactive switches parse" {
    const opts = try run(&.{
        "-i", "--snapshot", "out.snap", "--restore", "in.snap", "i.bin",
    });
    try testing.expect(opts.interactive);
    try testing.expectEqualStrings("out.snap", opts.snapshot_out);
    try testing.expectEqualStrings("in.snap", opts.restore_in);
    try testing.expect(opts.wantsDebugger());

    try testing.expectError(ParseError.MissingValue, run(&.{ "i.bin", "--snapshot" }));
}

test "a breakpoint brings up the debugger without -i" {
    const with_break = try run(&.{ "-b", "0x1000", "i.bin" });
    try testing.expect(with_break.wantsDebugger());
    try testing.expect(!with_break.interactive);

    const plain = try run(&.{"i.bin"});
    try testing.expect(!plain.wantsDebugger());
}

test "tracing switches parse" {
    const t = try run(&.{ "-t", "i.bin" });
    try testing.expect(t.trace);
    try testing.expect(!t.trace_regs);

    // --trace-regs implies tracing; asking for the deltas without the lines
    // they annotate would print nothing.
    const tr = try run(&.{ "--trace-regs", "i.bin" });
    try testing.expect(tr.trace);
    try testing.expect(tr.trace_regs);

    const s = try run(&.{ "--max-steps", "200", "i.bin" });
    try testing.expectEqual(200, s.max_steps);
}

test "defaults are the documented ones" {
    const opts = try run(&.{"kernel.bin"});
    try testing.expectEqual(64 << 20, opts.memory);
    try testing.expectEqual(arch.CpuMode.long, opts.mode);
    try testing.expectEqual(null, opts.load);
    try testing.expectEqual(0x9000, opts.pt_base);
    try testing.expectEqual(0x500, opts.gdt_addr);
    try testing.expectEqual(4 << 30, opts.identity_map);
    try testing.expectEqual(0, opts.max_exits);
    try testing.expectEqual(0, opts.mmio().len);
    try testing.expectEqual(0, opts.breakpoints().len);
    try testing.expectEqual(0, opts.watchpoints().len);
    try testing.expectEqual(0, opts.max_steps);
    try testing.expect(!opts.trace);
    try testing.expect(!opts.wantsDebugger());
    try testing.expect(!opts.quiet);
    try testing.expect(!opts.no_serial);
}

test "the image can come before or after the options" {
    const before = try run(&.{ "image.bin", "-q" });
    const after = try run(&.{ "-q", "image.bin" });
    try testing.expectEqualStrings("image.bin", before.image);
    try testing.expectEqualStrings("image.bin", after.image);
    try testing.expect(before.quiet and after.quiet);
}

test "boot structure addresses can be moved" {
    const opts = try run(&.{ "--pt-base", "0x200000", "--gdt-addr", "0x800", "--identity-map", "1G", "k.bin" });
    try testing.expectEqual(0x200000, opts.pt_base);
    try testing.expectEqual(0x800, opts.gdt_addr);
    try testing.expectEqual(1 << 30, opts.identity_map);

    const l = opts.layout();
    try testing.expectEqual(0x200000, l.page_table_base);
    try testing.expectEqual(0x800, l.gdt_addr);
    try testing.expectEqual(0x820, l.idt_addr);
    try testing.expectEqual(1 << 30, l.identity_map_size);
}

test "bad usage is reported, not guessed at" {
    try testing.expectError(ParseError.MissingImage, run(&.{"-q"}));
    try testing.expectError(ParseError.MissingValue, run(&.{ "image.bin", "-m" }));
    try testing.expectError(ParseError.UnknownOption, run(&.{ "--teleport", "image.bin" }));
    try testing.expectError(ParseError.BadCpuMode, run(&.{ "--mode", "sideways", "image.bin" }));
    try testing.expectError(ParseError.TooManyImages, run(&.{ "a.bin", "b.bin" }));
    try testing.expectError(ParseError.BadNumber, run(&.{ "--load", "nowhere", "image.bin" }));
}

test "the diagnostic names the argument that failed" {
    var diag = Diagnostic{};
    try testing.expectError(ParseError.UnknownOption, parseRun(&.{ "--teleport", "x.bin" }, &diag));
    try testing.expectEqualStrings("--teleport", diag.arg);

    diag = Diagnostic{};
    try testing.expectError(ParseError.BadNumber, parseRun(&.{ "--load", "nowhere", "x.bin" }, &diag));
    try testing.expectEqualStrings("--load", diag.arg);
    try testing.expectEqualStrings("nowhere", diag.value);
}

test "every parse error has an explanation" {
    inline for (@typeInfo(ParseError).error_set.?) |e| {
        const err = @field(ParseError, e.name);
        try testing.expect(explain(err).len > 0);
    }
}

test "emu parses the contract's options" {
    var diag = Diagnostic{};
    const o = try parseEmu(&.{
        "--machine", "m.json",      "--plugin", "a.so",   "--plugin", "b.so",
        "--trace",   "--max-insns", "1000",     "fw.elf",
    }, &diag);
    try testing.expectEqualStrings("m.json", o.machine);
    try testing.expectEqual(2, o.plugins().len);
    try testing.expectEqualStrings("b.so", o.plugins()[1]);
    try testing.expect(o.trace);
    try testing.expectEqual(1000, o.max_insns.?);
    try testing.expectEqualStrings("fw.elf", o.image);

    // The fault and diagnostic flags.
    const o2 = try parseEmu(&.{ "--machine", "m", "--stop-on-fault", "--mmio-stats", "--semihosting", "fw" }, &diag);
    try testing.expect(o2.stop_on_fault and o2.mmio_stats and o2.semihosting);
    try testing.expect(!o2.sanitize);
    try testing.expect((try parseEmu(&.{ "--machine", "m", "--sanitize", "fw" }, &diag)).sanitize);
    // --max-insns 0 means no limit.
    const o4 = try parseEmu(&.{ "--machine", "m", "--record-input", "a.log", "--replay-input", "b.log", "fw" }, &diag);
    try testing.expectEqualStrings("a.log", o4.record_input);
    try testing.expectEqualStrings("b.log", o4.replay_input);
    const o3 = try parseEmu(&.{ "--machine", "m", "--max-insns", "0", "fw" }, &diag);
    try testing.expect(o3.max_insns == null);

    try testing.expectError(ParseError.MissingMachine, parseEmu(&.{"fw.elf"}, &diag));
    try testing.expectError(ParseError.MissingImage, parseEmu(&.{ "--machine", "m.json" }, &diag));
    // A KVM snapshot is the machine's memory: the image is optional.
    const k = try parseEmu(&.{ "--machine", "m", "--from-kvm", "k.snap" }, &diag);
    try testing.expectEqualStrings("k.snap", k.from_kvm);
    try testing.expectError(ParseError.UnknownOption, parseEmu(&.{ "--machine", "m", "--from-kvm", "k", "--restore", "r" }, &diag));
    try testing.expectError(ParseError.UnknownOption, parseEmu(&.{ "--machine", "m", "--bogus", "x" }, &diag));
    try testing.expectEqualStrings("--bogus", diag.arg);
}

test "emu takes an image's base, entry and format" {
    var diag = Diagnostic{};
    const o = try parseEmu(&.{ "--machine", "m", "--base", "0x8000", "--entry", "0x8040", "--format", "srec", "fw" }, &diag);
    try testing.expectEqual(ImageBase{ .addr = 0x8000 }, o.base.?);
    try testing.expectEqual(0x8040, o.entry.?);
    try testing.expectEqual(loader.Format.srec, o.format.?);
    const a = try parseEmu(&.{ "--machine", "m", "--base", "auto", "fw" }, &diag);
    try testing.expectEqual(ImageBase.auto, a.base.?);
    try testing.expectError(ParseError.BadFormat, parseEmu(&.{ "--machine", "m", "--format", "cpio", "fw" }, &diag));
    try testing.expectEqual(Command.inspect, Command.parse("inspect").?);
}

test "disas parses an architecture and a base" {
    var diag = Diagnostic{};
    const o = try parseDisas(&.{ "--arch", "armv7m", "--base", "0x8000", "fw.bin" }, &diag);
    try testing.expectEqual(0x8000, o.base);
    try testing.expectEqualStrings("fw.bin", o.image);
    try testing.expectError(ParseError.UnknownArch, parseDisas(&.{ "--arch", "sparc", "x" }, &diag));
    const x = try parseDisas(&.{ "--arch", "x86-64", "--stride", "16", "c.bin" }, &diag);
    try testing.expectEqual(DisasArch.x86_64, x.arch);
    try testing.expectEqual(16, x.stride);
    try testing.expect((try parseDisas(&.{ "--json", "c.bin" }, &diag)).json);
}

test "emu parses the agent options (PLAN.md M27)" {
    var diag = Diagnostic{};
    const o = try parseEmu(&.{ "--machine", "m", "--json", "--mmio-report", "r.json", "--svd", "d.svd", "--stop-on", "unmodelled", "fw" }, &diag);
    try testing.expect(o.json);
    try testing.expectEqualStrings("r.json", o.mmio_report);
    try testing.expectEqualStrings("d.svd", o.svd);
    try testing.expect(o.stop_on_unmodelled);
    try testing.expectError(ParseError.BadStopOn, parseEmu(&.{ "--machine", "m", "--stop-on", "fault", "fw" }, &diag));
    const plain = try parseEmu(&.{ "--machine", "m", "fw" }, &diag);
    try testing.expect(!plain.json and !plain.stop_on_unmodelled and plain.mmio_report.len == 0);
    const df = try parseEmu(&.{ "--machine", "m", "--taint", "console", "--taint", "mem:0x20000000+16", "--taint-branch", "main+0x10", "--dataflow", "d.json", "fw" }, &diag);
    try testing.expectEqual(@as(usize, 2), df.taints().len);
    try testing.expectEqualStrings("mem:0x20000000+16", df.taints()[1]);
    try testing.expectEqualStrings("main+0x10", df.taintBranches()[0]);
    try testing.expectEqualStrings("d.json", df.dataflow);
    const f = try parseFuzz(&.{ "--machine", "m", "--corpus", "c", "--out", "o", "--json", "fw" }, &diag);
    try testing.expect(f.json);
}

test "fuzz parses its modes and start points" {
    var diag = Diagnostic{};
    const a = try parseFuzz(&.{ "--machine", "m.json", "--corpus", "in", "--out", "out", "--start", "pc=0x1234", "fw.elf" }, &diag);
    try testing.expectEqualStrings("in", a.corpus);
    try testing.expectEqual(0x1234, a.start.pc.addr.?);
    try testing.expect(!a.afl);

    // A pc that is not a number is a symbol for the image to resolve.
    const sym = try parseFuzz(&.{ "--machine", "m.json", "--corpus", "in", "--out", "out", "--start", "pc=handle_packet", "fw.elf" }, &diag);
    try testing.expect(sym.start.pc.addr == null);
    try testing.expectEqualStrings("handle_packet", sym.start.pc.name);

    try testing.expectEqual(0xfaceb00c, a.seed);
    try testing.expect(!a.stop_on_crash);
    const seeded = try parseFuzz(&.{ "--machine", "m.json", "--corpus", "in", "--out", "out", "--seed", "7", "--stop-on-crash", "fw.elf" }, &diag);
    try testing.expectEqual(7, seeded.seed);
    try testing.expect(seeded.stop_on_crash);
    try testing.expect(!seeded.cmplog and !seeded.sanitize and !seeded.triage);
    const fz3 = try parseFuzz(&.{ "--machine", "m.json", "--corpus", "in", "--out", "out", "--cmplog", "--sanitize", "--triage", "fw.elf" }, &diag);
    try testing.expect(fz3.cmplog and fz3.sanitize and fz3.triage);
    const b = try parseFuzz(&.{ "--machine", "m.json", "--afl", "--start", "mmio=uart0", "fw.elf", "@@" }, &diag);
    try testing.expect(b.afl);
    try testing.expectEqualStrings("uart0", b.start.mmio);

    try testing.expectError(ParseError.NoFuzzMode, parseFuzz(&.{ "--machine", "m", "fw" }, &diag));
    try testing.expectError(ParseError.IncompleteFuzzDirs, parseFuzz(&.{ "--machine", "m", "--corpus", "in", "fw" }, &diag));
    try testing.expectError(ParseError.BadStart, parseFuzz(&.{ "--machine", "m", "--afl", "--start", "huh", "fw" }, &diag));
}

test "a booted system's campaign: console input and console markers (FZ-2)" {
    var diag = Diagnostic{};
    const f = try parseFuzz(&.{ "--machine", "m.json", "--corpus", "in", "--out", "out", "--start", "snapshot:boot.snap", "--console-input", "--deliver-faults", "--crash-output", "unhandled signal", "--end-output", "fuzz: ready", "Image" }, &diag);
    try testing.expect(f.console_input and f.deliver_faults);
    try testing.expectEqual(2, f.markers.items().len);
    try testing.expectEqualStrings("unhandled signal", f.markers.items()[0].text);
    try testing.expect(f.markers.items()[0].crash and !f.markers.items()[1].crash);
    try testing.expectError(ParseError.BadMarker, parseFuzz(&.{ "--machine", "m", "--afl", "--end-output", "", "fw" }, &diag));

    const e = try parseEmu(&.{ "--machine", "m.json", "--snapshot-at", "output=fuzz: ready", "--snapshot-out", "s", "--crash-output", "Guru Meditation", "fw" }, &diag);
    try testing.expectEqualStrings("fuzz: ready", e.snapshot_at.?.output);
    try testing.expectEqualStrings("Guru Meditation", e.markers.items()[0].text);
    try testing.expectError(ParseError.BadMarker, parseEmu(&.{ "--machine", "m.json", "--snapshot-at", "output=", "--snapshot-out", "s", "fw" }, &diag));
}
