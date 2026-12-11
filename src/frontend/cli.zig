//! Command-line parsing.
//!
//! Kept apart from `main.zig` so the parsing is testable without running a
//! guest -- an option that silently parses to the wrong address is the kind of
//! bug that wastes an afternoon of reverse engineering.

const std = @import("std");
const arch = @import("../kvm/x86_64.zig");
const HwBreakpoint = arch.HwBreakpoint;
const loader = @import("../core/loader.zig");
const Schedule = @import("../emu/schedule.zig").Schedule;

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
    // PLAN.md M33 FT-1.
    unpack,
    // PLAN.md M33 FT-12.
    link,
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
            .{ "unpack", Command.unpack },
            .{ "link", Command.link },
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
    /// `--schedule` names no schedule ladybug knows.
    BadSchedule,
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
    /// `--schedule NAME`: the machine file's `"schedule"` overridden --
    /// `threads` runs each core on its own host thread, not exactly
    /// (PLAN.md M32 SP-6 item 3).
    schedule: ?Schedule = null,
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
    /// A concolic run (PLAN.md M33 FT-13): `--sym SRC` (repeatable) the
    /// symbolic sources, `--sym-flip ADDR[#N]` the branch to take the
    /// other way, `--solve DIR` where the answers and `ladybug.solve/1`
    /// go, `--solver CMD` the SMT solver (`none`: the in-tree
    /// enumeration only), `--sym-timeout MS` per query.
    sym_buf: [16][]const u8 = undefined,
    sym_len: usize = 0,
    sym_flip: []const u8 = "",
    /// `--sym-target ADDR`: search (SAGE's generational way) for an input
    /// that reaches ADDR; `--sym-loop-bound K` (a branch's occurrences
    /// past K not flipped) and `--sym-max-queries N` bound it.
    sym_target: []const u8 = "",
    sym_loop_bound: ?u64 = null,
    sym_max_queries: ?u64 = null,
    /// `--sym-mmio`: each unmodelled peripheral register read a variable,
    /// what the code around it tests of it a per-site model (`"by":
    /// "sym"`), a wait's exit solved into one (PLAN.md M33 FT-13 S4).
    sym_mmio: bool = false,
    solve: []const u8 = "",
    solver: []const u8 = "",
    sym_timeout: ?u64 = null,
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

    pub fn syms(self: *const EmuOptions) []const []const u8 {
        return self.sym_buf[0..self.sym_len];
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

// -- options from a table (PLAN.md M32 ST-13) ---------------------------------
//
// Each subcommand's options are one table: a row names the option (its
// short and long spellings), says whether it takes a value, sets it in the
// options struct, and holds its lines of the usage text. The parser walks
// the table, the help is the rows' lines in order, and the tests below
// check that every name a row accepts is in the help and in docs/*.md.

/// What an option does to its command's options: `value` is the argument
/// after it ("" for a switch).
pub fn Setter(comptime O: type) type {
    return *const fn (*O, []const u8) ParseError!void;
}

/// One row of an options table.
pub fn Row(comptime O: type) type {
    return struct {
        /// Every spelling the parser accepts ("-M", "--machine").
        names: []const []const u8 = &.{},
        /// Takes the next argument as its value.
        value: bool = false,
        set: ?Setter(O) = null,
        /// Its lines of the usage text, without the last newline. Empty when
        /// a neighbour's lines say it (`--snapshot-out` is in
        /// `--snapshot-at`'s); a row with no names is a heading or a blank.
        help: []const u8 = "",
    };
}

/// The setters most rows are: a switch, a string, a number, a list.
fn Set(comptime O: type) type {
    return struct {
        fn on(comptime f: []const u8) Setter(O) {
            return to(f, true);
        }
        fn to(comptime f: []const u8, comptime v: anytype) Setter(O) {
            return struct {
                fn s(o: *O, _: []const u8) ParseError!void {
                    @field(o, f) = v;
                }
            }.s;
        }
        fn str(comptime f: []const u8) Setter(O) {
            return struct {
                fn s(o: *O, v: []const u8) ParseError!void {
                    @field(o, f) = v;
                }
            }.s;
        }
        fn addr(comptime f: []const u8) Setter(O) {
            return struct {
                fn s(o: *O, v: []const u8) ParseError!void {
                    @field(o, f) = try parseAddr(v);
                }
            }.s;
        }
        /// Appended to `buf[0..len]`; `full` when it has no room.
        fn list(comptime buf: []const u8, comptime len: []const u8, comptime full: ParseError) Setter(O) {
            return struct {
                fn s(o: *O, v: []const u8) ParseError!void {
                    if (@field(o, len) == @field(o, buf).len) return full;
                    @field(o, buf)[@field(o, len)] = v;
                    @field(o, len) += 1;
                }
            }.s;
        }
    };
}

/// If `args[i]` is one of the table's options, apply it (taking its value)
/// and say so.
fn take(comptime O: type, table: []const Row(O), opts: *O, args: []const []const u8, i: *usize, diag: *Diagnostic) ParseError!bool {
    const a = args[i.*];
    for (table) |row| for (row.names) |n| if (std.mem.eql(u8, a, n)) {
        const v = if (row.value) try next(args, i, diag) else "";
        try row.set.?(opts, v);
        return true;
    };
    return false;
}

/// A table's usage text: its rows' lines, in order.
pub fn helpText(comptime O: type, comptime table: []const Row(O)) []const u8 {
    comptime {
        var s: []const u8 = "";
        for (table) |r| {
            if (r.help.len > 0 or r.names.len == 0) s = s ++ r.help ++ "\n";
        }
        return s;
    }
}

/// The largest `--jit-cache`: a jump patched between two blocks of the
/// machine-code cache is rel32 (`ir.jit.Cache.link`), so the cache must
/// stay under 2 GiB (PLAN.md M32 BUG-7).
pub const max_jit_cache_mib = 2047;

const E = Set(EmuOptions);

/// `ladybug emu`'s options.
pub const emu_table = [_]Row(EmuOptions){
    .{ .names = &.{ "-M", "--machine" }, .value = true, .set = E.str("machine"), .help =
    \\  -M, --machine FILE     the machine description (required)
    },
    .{ .names = &.{"--plugin"}, .value = true, .set = E.list("plugin_buf", "plugin_len", ParseError.TooManyPlugins), .help =
    \\      --plugin FILE      load a peripheral plugin (.lua script or .so);
    \\                         may be repeated
    },
    .{ .names = &.{ "-t", "--trace" }, .set = E.on("trace"), .help =
    \\  -t, --trace            one line per instruction, on stderr
    },
    .{ .names = &.{"--trace-out"}, .value = true, .set = E.str("trace_out"), .help =
    \\      --trace-out FILE   record the binary trace (docs/trace-format.md)
    },
    .{ .names = &.{"--snapshot-at"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.snapshot_at = try SnapshotAt.parse(v);
        }
    }.s, .help =
    \\      --snapshot-at WHEN --snapshot-out FILE
    \\                         write a snapshot and end the run; WHEN is
    \\                         insn=N, pc=ADDR, stop, or output=TEXT (where the
    \\                         console first prints TEXT) (docs/snapshot-format.md)
    },
    .{ .names = &.{"--snapshot-out"}, .value = true, .set = E.str("snapshot_out") },
    .{ .names = &.{"--crash-output"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            try o.markers.add(v, true);
        }
    }.s, .help =
    \\      --crash-output TEXT  stop as a crash (exit 1) when the console
    \\                         prints TEXT; may be repeated
    },
    .{ .names = &.{"--end-output"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            try o.markers.add(v, false);
        }
    }.s, .help =
    \\      --end-output TEXT  stop (exit 0) when the console prints TEXT
    },
    .{ .names = &.{"--restore"}, .value = true, .set = E.str("restore"), .help =
    \\      --restore FILE     continue from a snapshot (the image is optional)
    },
    .{ .names = &.{"--force"}, .set = E.on("force"), .help =
    \\      --force            ...even on a machine, image or plugin that differs
    },
    .{ .names = &.{"--from-kvm"}, .value = true, .set = E.str("from_kvm"), .help =
    \\      --from-kvm FILE    x86: start from a KVM snapshot (run --snapshot,
    \\                         kvmcheck --snapshot-out); the image is optional
    },
    .{ .names = &.{ "-i", "--debug" }, .set = E.on("debug"), .help =
    \\  -i, --debug            the debugger, before the first instruction
    },
    .{ .names = &.{ "-b", "--break" }, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            const n = try parseAddr(v);
            if (o.break_len == o.break_buf.len) return ParseError.BadNumber;
            o.break_buf[o.break_len] = n;
            o.break_len += 1;
        }
    }.s, .help =
    \\  -b, --break ADDR       the debugger at ADDR (repeatable)
    },
    .{ .names = &.{"--gdb"}, .value = true, .set = E.str("gdb"), .help =
    \\      --gdb [HOST:]PORT  serve GDB's remote protocol (gdb, IDA, Ghidra) there,
    \\                         stopped before the first instruction; HOST defaults
    \\                         to 127.0.0.1, and port 0 lets the system pick one
    },
    .{ .names = &.{"--keyframe-every"}, .value = true, .set = E.addr("keyframe_every"), .help =
    \\      --keyframe-every N instructions between the debugger's reverse-execution
    \\                         keyframes (default 100000)
    },
    .{ .names = &.{"--script"}, .value = true, .set = E.list("script_buf", "script_len", ParseError.TooManyPlugins), .help =
    \\      --script FILE.lua  run an analysis script (docs/instrumentation.md);
    \\                         may be repeated
    },
    .{ .names = &.{"--mmio-log"}, .value = true, .set = E.str("mmio_log"), .help =
    \\      --mmio-log FILE    every device access to FILE as hw-trace JSON lines
    \\                         (docs/hw-trace.md); --mmio-log-range LO-HI (or
    \\                         LO+LEN, repeatable) keeps only those addresses;
    \\                         exception entries and returns are lines too
    },
    .{ .names = &.{"--mmio-log-range"}, .value = true, .set = E.list("mmio_log_range_buf", "mmio_log_range_len", ParseError.TooManyPlugins) },
    .{ .names = &.{"--hle"}, .value = true, .set = E.list("hle_buf", "hle_len", ParseError.TooManyPlugins), .help =
    \\      --hle LIB[:FN,...] replace functions with high-level handlers
    \\                         (docs/hle.md): LIB a library in plugins/hle/ or
    \\                         a .lua file; FN a symbol, SYM=HANDLER or
    \\                         0xADDR=HANDLER (none: all it has); repeatable
    },
    .{ .names = &.{"--coverage"}, .value = true, .set = E.str("coverage"), .help =
    \\      --coverage FILE    write block coverage in drcov format (Lighthouse)
    },
    .{ .names = &.{"--profile"}, .set = E.on("profile"), .help =
    \\      --profile          report where the instructions went, by function
    },
    .{
        .names = &.{"--max-insns"},
        .value = true,
        .set = struct {
            fn s(o: *EmuOptions, v: []const u8) ParseError!void {
                // Zero means no limit, matching --max-exits on the KVM side.
                const n = try parseAddr(v);
                o.max_insns = if (n == 0) null else n;
            }
        }.s,
        .help =
        \\      --max-insns N      stop after N instructions
    },
    .{ .names = &.{"-d"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            var it = std.mem.splitScalar(u8, v, ',');
            while (it.next()) |item| {
                if (std.mem.eql(u8, item, "op")) {
                    o.dump_op = true;
                } else if (std.mem.eql(u8, item, "op_opt")) {
                    o.dump_op_opt = true;
                } else return ParseError.BadDumpItem;
            }
        }
    }.s, .help =
    \\  -d op,op_opt           print each block's IR as lifted / as optimised
    },
    .{ .names = &.{"--no-opt"}, .set = E.on("no_opt"), .help =
    \\      --no-opt           run the lifted IR as is (no optimiser)
    },
    .{ .names = &.{"--opt-promote"}, .set = E.on("opt_promote"), .help =
    \\      --opt-promote      optimiser: keep globals in locals between stop points
    },
    .{ .names = &.{"--no-chain"}, .set = E.on("no_chain"), .help =
    \\      --no-chain         look every block up (no block chaining)
    },
    .{ .names = &.{"--no-compact"}, .set = E.on("no_compact"), .help =
    \\      --no-compact       run optimised blocks in the IR interpreter
    },
    .{ .names = &.{"--jit"}, .set = E.to("jit", true), .help =
    \\      --jit, --no-jit    compile hot blocks to machine code (the default), or never
    },
    .{ .names = &.{"--no-jit"}, .set = E.to("jit", false) },
    .{ .names = &.{"--schedule"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.schedule = Schedule.parse(v) orelse return ParseError.BadSchedule;
        }
    }.s, .help =
    \\      --schedule NAME    how several cores run, over the machine file's: threads
    \\                         puts each on its own host thread (fast, not exact)
    },
    .{ .names = &.{"--jit-after"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            const n = try parseAddr(v);
            if (n == 0 or n > std.math.maxInt(u32)) return ParseError.BadNumber;
            o.jit_after = @intCast(n);
        }
    }.s, .help =
    \\      --jit-after N      compile a block to machine code after N compact runs (default 64)
    },
    .{ .names = &.{"--no-jit-chain"}, .set = E.on("no_jit_chain"), .help =
    \\      --no-jit-chain     machine code returns to the engine at every block exit
    },
    .{ .names = &.{"--jit-cache"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            const n = try parseAddr(v);
            if (n == 0) return ParseError.BadNumber;
            if (n > max_jit_cache_mib) return ParseError.JitCacheTooLarge;
            o.jit_cache_mib = @intCast(n);
        }
    }.s, .help = std.fmt.comptimePrint("      --jit-cache MIB    machine-code cache size, reset whole when full (default 32, at most {d})", .{max_jit_cache_mib}) },
    .{ .names = &.{"--no-trace-opt"}, .set = E.on("no_trace_opt"), .help =
    \\      --no-trace-opt     never join hot chains of blocks into one trace
    },
    .{ .names = &.{"--engine-stats"}, .set = E.on("engine_stats"), .help =
    \\      --engine-stats     at the stop, print blocks, translations and traces
    },
    .{ .names = &.{"--trace-warmup"}, .value = true, .set = E.addr("trace_warmup"), .help =
    \\      --trace-warmup N   block runs before any trace is built (default 200000)
    },
    .{ .names = &.{"--no-fast-mem"}, .set = E.on("no_fast_mem"), .help =
    \\      --no-fast-mem      every guest access through the address space (no direct page access)
    },
    .{ .names = &.{"--opt-after"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.opt_after = try oneTo255(v);
        }
    }.s, .help =
    \\      --opt-after N      optimise a block on its Nth run (default 8; 1: all)
    },
    .{ .names = &.{"--defer"}, .set = E.on("do_defer"), .help =
    \\      --defer            deferred writes at stop points and exits (ir.defer); off by default
    },
    .{ .names = &.{"--no-defer"}, .set = E.to("do_defer", false), .help =
    \\      --no-defer         no deferred writes (the default; undoes an earlier --defer)
    },
    .{ .names = &.{"--defer-after"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.defer_after = try oneTo255(v);
        }
    }.s, .help =
    \\      --defer-after N    with --defer: optimise a block again with deferred writes on its Nth run (default 32)
    },
    .{ .names = &.{"--no-exit-live"}, .set = E.on("no_exit_live"), .help =
    \\      --no-exit-live     with --defer: every direct exit writes every global
    },
    .{ .names = &.{"--state-hash"}, .set = E.on("state_hash"), .help =
    \\      --state-hash       at the stop, print a hash of the CPU state and the count retired
    },
    .{ .names = &.{"--state-dump"}, .set = E.on("state_dump"), .help =
    \\      --state-dump       at the stop, print the whole CPU state as hex
    },
    .{ .names = &.{"--input"}, .value = true, .set = E.str("input"), .help =
    \\      --input FILE       bytes for the fuzz input stream
    },
    .{ .names = &.{"--console-in"}, .value = true, .set = E.str("console_in"), .help =
    \\      --console-in FILE  UART receive data (separate from --input); `-`:
    \\                         the terminal, live (not reproducible
    \\                         unless recorded)
    },
    .{ .names = &.{"--record-input"}, .value = true, .set = E.str("record_input"), .help =
    \\      --record-input FILE  log when each byte of console input (default:
    \\                         the terminal) reached the guest; the run
    \\                         stops when the input closes and the guest
    \\                         has read it all
    },
    .{ .names = &.{"--replay-input"}, .value = true, .set = E.str("replay_input"), .help =
    \\      --replay-input FILE  console input from such a log, at the same
    \\                         instants (instead of --console-in)
    },
    .{ .names = &.{"--mmio-models"}, .value = true, .set = E.str("mmio_models"), .help =
    \\      --mmio-models FILE per-site MMIO models (read-only input)
    },
    .{ .names = &.{"--mmio-models-out"}, .value = true, .set = E.str("mmio_models_out"), .help =
    \\      --mmio-models-out F  write discovered/inferred models here
    },
    .{ .names = &.{"--deliver-faults"}, .set = E.on("deliver_faults"), .help =
    \\      --deliver-faults   deliver faults even when replaying an input
    },
    .{ .names = &.{"--stop-on-reset"}, .set = E.on("stop_on_reset"), .help =
    \\      --stop-on-reset    stop at SYSRESETREQ instead of warm-resetting
    },
    .{ .names = &.{"--start"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.start = try parseStart(v);
        }
    }.s, .help =
    \\      --start SPEC       reach entry|pc=ADDR|mmio=NAME before --input
    },
    .{ .names = &.{"--semihosting"}, .set = E.on("semihosting"), .help =
    \\      --semihosting      treat BKPT 0xAB as semihosting (or set
    \\                         "semihosting": true in the machine file)
    },
    .{ .names = &.{"--stop-on-fault"}, .set = E.on("stop_on_fault"), .help =
    \\      --stop-on-fault    stop at the first fault instead of delivering
    \\                         it (faults are logged to stderr either way)
    },
    .{ .names = &.{"--mmio-stats"}, .set = E.on("mmio_stats"), .help =
    \\      --mmio-stats       print per-register MMIO access stats at exit
    },
    .{ .names = &.{"--triage"}, .set = E.on("triage"), .help =
    \\      --triage           on a crash, taint-track and report whether the
    \\                         input steered the faulting address or PC
    },
    .{ .names = &.{"--sanitize"}, .set = E.on("sanitize"), .help =
    \\      --sanitize         fuzz --sanitize's checks (heap redzones and
    \\                         quarantine, stack guards, null page, code
    \\                         writes), armed from the start point: replays a
    \\                         sanitizer find (stop: sanitizer ..., exit 1)
    },
    .{ .names = &.{"--vector-table"}, .value = true, .set = E.addr("vector_table"), .help =
    \\      --vector-table ADDR  override the machine file's vector table
    },
    .{ .names = &.{"--base"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.base = if (std.mem.eql(u8, v, "auto")) .auto else .{ .addr = try parseAddr(v) };
        }
    }.s, .help =
    \\      --base ADDR|auto   where a raw image goes (default: the machine's
    \\                         flash); auto: find it from the image's pointers
    },
    .{ .names = &.{"--entry"}, .value = true, .set = E.addr("entry"), .help =
    \\      --entry ADDR       start here instead of the image's entry point
    },
    .{ .names = &.{"--format"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            o.format = loader.Format.parse(v) orelse return ParseError.BadFormat;
        }
    }.s, .help =
    \\      --format F         elf, bin, ihex, srec, uimage, fit or android
    \\                         (default: detected from the contents)
    },
    .{ .names = &.{"--json"}, .set = E.on("json"), .help =
    \\      --json             stdout is one JSON object: the stop, the console,
    \\                         registers, backtrace (docs/json.md)
    },
    .{ .names = &.{"--mmio-report"}, .value = true, .set = E.str("mmio_report"), .help =
    \\      --mmio-report FILE every access outside RAM/ROM by device and
    \\                         register, with poll loops, read-backs and
    \\                         read-once registers found (JSON, docs/json.md)
    },
    .{ .names = &.{"--svd"}, .value = true, .set = E.str("svd"), .help =
    \\      --svd FILE         a CMSIS-SVD file naming the report's registers
    },
    .{ .names = &.{"--names"}, .value = true, .set = E.str("names"), .help =
    \\      --names FILE       `ladybug identify`/`triage` --json output: its
    \\                         function names name pcs in --json and the
    \\                         report, beside the image's own symbols
    },
    .{ .names = &.{"--taint"}, .value = true, .set = E.list("taint_buf", "taint_len", ParseError.TooManyPlugins), .help =
    \\      --taint SPEC       a data-flow source (repeatable): console, fuzz,
    \\                         devices, mmio:ADDR[+LEN], mem:ADDR+LEN[:bytes]
    },
    .{ .names = &.{"--taint-branch"}, .value = true, .set = E.list("taint_branch_buf", "taint_branch_len", ParseError.TooManyPlugins), .help =
    \\      --taint-branch ADDR  say what decides the condition at ADDR (a
    \\                         number or SYMBOL[+OFF]; repeatable)
    },
    .{ .names = &.{"--dataflow"}, .value = true, .set = E.str("dataflow"), .help =
    \\      --dataflow FILE    where the sources reach and what they decide,
    \\                         as JSON (docs/json.md, ladybug.dataflow/1)
    },
    .{ .names = &.{"--sym"}, .value = true, .set = E.list("sym_buf", "sym_len", ParseError.TooManyPlugins), .help =
    \\      --sym SRC          a symbolic source of a concolic run (repeatable):
    \\                         fuzz, console, mem:ADDR+LEN
    },
    .{ .names = &.{"--sym-flip"}, .value = true, .set = E.str("sym_flip"), .help =
    \\      --sym-flip ADDR[#N]  solve for the input that takes the N-th branch
    \\                         at ADDR (a number or SYMBOL[+OFF]) the other way
    },
    .{ .names = &.{"--sym-target"}, .value = true, .set = E.str("sym_target"), .help =
    \\      --sym-target ADDR  search for an input that reaches ADDR (a number or
    \\                         SYMBOL[+OFF]): each run's branches flipped, each
    \\                         answer run, the best-covering one expanded next
    },
    .{ .names = &.{"--sym-loop-bound"}, .value = true, .set = E.addr("sym_loop_bound"), .help =
    \\      --sym-loop-bound K  a branch's occurrences past K are not flipped
    \\                         [default: 8]
    },
    .{ .names = &.{"--sym-max-queries"}, .value = true, .set = E.addr("sym_max_queries"), .help =
    \\      --sym-max-queries N  ask the solver at most N queries [default: 1000]
    },
    .{ .names = &.{"--sym-mmio"}, .set = E.on("sym_mmio"), .help =
    \\      --sym-mmio         model the peripheral reads the fuzz input feeds
    \\                         by what the code after each tests of it (a wait
    \\                         solved to its exit), rerun until none is new;
    \\                         with --mmio-models-out F, written there
    },
    .{ .names = &.{"--solve"}, .value = true, .set = E.str("solve"), .help =
    \\      --solve DIR        the answers, the SMT-LIB2 queries and the report
    \\                         (docs/json.md, ladybug.solve/1) go to DIR
    },
    .{ .names = &.{"--solver"}, .value = true, .set = E.str("solver"), .help =
    \\      --solver CMD       the SMT solver (its query file appended), or none
    \\                         for the in-tree enumeration only [default:
    \\                         $LADYBUG_SMT, else z3, bitwuzla or cvc5]
    },
    .{ .names = &.{"--sym-timeout"}, .value = true, .set = E.addr("sym_timeout"), .help =
    \\      --sym-timeout MS   per query [default: 10000]
    },
    .{ .names = &.{"--stop-on"}, .value = true, .set = struct {
        fn s(o: *EmuOptions, v: []const u8) ParseError!void {
            if (!std.mem.eql(u8, v, "unmodelled")) return ParseError.BadStopOn;
            o.stop_on_unmodelled = true;
        }
    }.s, .help =
    \\      --stop-on unmodelled  stop (exit 4) at the first access that no
    \\                         device or memory region claims
    },
};

fn oneTo255(v: []const u8) ParseError!u8 {
    const n = try parseAddr(v);
    if (n < 1 or n > 255) return ParseError.BadNumber;
    return @intCast(n);
}

/// Parse the arguments after `emu`:
///
///     --machine FILE [--plugin FILE]... [--trace] [--max-insns N] [--input FILE] IMAGE
pub fn parseEmu(args: []const []const u8, diag: *Diagnostic) ParseError!EmuOptions {
    var opts = EmuOptions{};
    var have_image = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        diag.* = .{ .arg = a };
        if (try take(EmuOptions, &emu_table, &opts, args, &i, diag)) {
            // an option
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
    /// `--solve-stalled N`: after N execs in a row without new coverage,
    /// a queue entry goes to the solver and the answers are run (PLAN.md
    /// M33 FT-13 S5). 0: never -- the campaign is the one it was.
    solve_stalled: u64 = 0,
    /// `--solve-queries Q`: the queries one hand-off asks, at most.
    solve_queries: ?u64 = null,
    /// `--solver CMD`: who answers them. Empty (or `none`): the in-tree
    /// enumeration, whatever is installed -- a campaign does not depend
    /// on the host's PATH.
    solver: []const u8 = "",
    /// `--sym-timeout MS`: per query, for `--solver`.
    sym_timeout: ?u64 = null,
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

const F = Set(FuzzOptions);

/// `ladybug fuzz`'s options.
pub const fuzz_table = [_]Row(FuzzOptions){
    .{ .help = "one mode is required:" },
    .{ .names = &.{"--corpus"}, .value = true, .set = F.str("corpus"), .help =
    \\      --corpus DIR       seed inputs (standalone loop)
    },
    .{ .names = &.{"--out"}, .value = true, .set = F.str("out"), .help =
    \\      --out DIR          where finds and crashes are written
    },
    .{ .names = &.{"--afl"}, .set = F.on("afl"), .help =
    \\      --afl              act as an AFL++ forkserver (testcase is @@)
    },
    .{ .names = &.{"--no-trace-opt"}, .set = F.on("no_trace_opt"), .help =
    \\      --no-trace-opt     no superblock traces (a campaign has none anyway:
    \\                         the coverage map needs every block boundary)
    },
    .{},
    .{ .help = "options:" },
    .{ .names = &.{ "-M", "--machine" }, .value = true, .set = F.str("machine"), .help =
    \\  -M, --machine FILE     the machine description (required)
    },
    .{ .names = &.{"--plugin"}, .value = true, .set = F.list("plugin_buf", "plugin_len", ParseError.TooManyPlugins), .help =
    \\      --plugin FILE      load a peripheral plugin (.lua script or .so);
    \\                         may be repeated
    },
    .{ .names = &.{"--start"}, .value = true, .set = struct {
        fn s(o: *FuzzOptions, v: []const u8) ParseError!void {
            o.start = try parseStart(v);
        }
    }.s, .help =
    \\      --start SPEC        snapshot at entry|pc=ADDR|mmio=NAME|snapshot:FILE
    \\                          (a file from emu --snapshot-out) [default: entry];
    \\                          pc= may name an ELF symbol
    },
    .{ .names = &.{"--max-insns"}, .value = true, .set = F.addr("max_insns"), .help =
    \\      --max-insns N       instructions per input before a hang [default: 1000000]
    },
    .{ .names = &.{"--iters"}, .value = true, .set = F.addr("iters"), .help =
    \\      --iters N          standalone: stop after N execs (0 = forever)
    },
    .{ .names = &.{"--seed"}, .value = true, .set = F.addr("seed"), .help =
    \\      --seed N           standalone: the mutator's seed [default: 0xfaceb00c];
    \\                         the same seed, corpus, image and budget find the
    \\                         same inputs at the same execs
    },
    .{ .names = &.{"--stop-on-crash"}, .set = F.on("stop_on_crash"), .help =
    \\      --stop-on-crash    standalone: end at the first crashing exec
    },
    .{ .names = &.{"--map-size"}, .value = true, .set = struct {
        fn s(o: *FuzzOptions, v: []const u8) ParseError!void {
            o.map_size = try parseSize(usize, v);
        }
    }.s, .help =
    \\      --map-size N        coverage map size (power of two) [default: 64K]
    },
    .{ .names = &.{"--mmio-models"}, .value = true, .set = F.str("mmio_models"), .help =
    \\      --mmio-models FILE per-site MMIO models, loaded (read-only input)
    },
    .{ .names = &.{"--mmio-models-out"}, .value = true, .set = F.str("mmio_models_out"), .help =
    \\      --mmio-models-out F  write discovered/inferred models here
    \\                         [default: back into --mmio-models]
    },
    .{ .names = &.{"--deliver-faults"}, .set = F.on("deliver_faults"), .help =
    \\      --deliver-faults   run fault handlers instead of stopping (for
    \\                         firmware whose handlers are part of normal flow,
    \\                         and an OS, whose page faults are)
    },
    .{ .names = &.{"--console-input"}, .set = F.on("console_input"), .help =
    \\      --console-input    the input is console receive data (a UART with
    \\                         "rx": "console"), all there at the exec's start,
    \\                         not the fuzz stream; replay with emu --console-in
    },
    .{ .names = &.{"--crash-output"}, .value = true, .set = struct {
        fn s(o: *FuzzOptions, v: []const u8) ParseError!void {
            try o.markers.add(v, true);
        }
    }.s, .help =
    \\      --crash-output TEXT  an exec whose console prints TEXT is a crash
    \\                         (a kernel's "unhandled signal"); may be repeated
    },
    .{ .names = &.{"--end-output"}, .value = true, .set = struct {
        fn s(o: *FuzzOptions, v: []const u8) ParseError!void {
            try o.markers.add(v, false);
        }
    }.s, .help =
    \\      --end-output TEXT  an exec whose console prints TEXT ends there, ok
    \\                         (the harness's prompt for its next input)
    },
    .{ .names = &.{"--semihosting"}, .set = F.on("semihosting"), .help =
    \\      --semihosting      treat BKPT 0xAB as semihosting
    },
    .{ .names = &.{"--cmplog"}, .set = F.on("cmplog"), .help =
    \\      --cmplog           standalone: input-to-state mutation -- each queue
    \\                         entry run once logging its compares (and memcmp/
    \\                         strcmp-family calls, by symbol), then inputs
    \\                         with one operand put where the input held the
    \\                         other; every exec counts against --iters
    },
    .{ .names = &.{"--sanitize"}, .set = F.on("sanitize"), .help =
    \\      --sanitize         heap, stack, null-page and code-write checks: the
    \\                         allocator (malloc/free, newlib's _r, pvPortMalloc/
    \\                         vPortFree, k_malloc, heap_caps_*) hooked by symbol
    \\                         with redzones and a quarantine; a finding (heap-
    \\                         buffer-overflow, use-after-free, double-free, ...)
    \\                         is a crash
    },
    .{ .names = &.{"--triage"}, .set = F.on("triage"), .help =
    \\      --triage           standalone: after the campaign, deduplicate the
    \\                         crashes (stop kind, backtrace), minimise and
    \\                         classify each, into <out>/triage/ (always with
    \\                         --json, as its "crashes")
    },
    .{ .names = &.{"--solve-stalled"}, .value = true, .set = F.addr("solve_stalled"), .help =
    \\      --solve-stalled N  standalone: after N execs in a row without new
    \\                         coverage, the queue entries not yet done are
    \\                         run concolically, the newest first, and the
    \\                         branches on their paths solved the other way
    \\                         (--solve-queries); each answer is an input,
    \\                         run at once (every such run counts against
    \\                         --iters); the input on "unmapped": "fuzz", the
    \\                         console with --console-input, a typed input's
    \\                         streams
    },
    .{ .names = &.{"--solve-queries"}, .value = true, .set = F.addr("solve_queries"), .help =
    \\      --solve-queries Q  ask at most Q queries per hand-off [default: 64]
    },
    .{ .names = &.{"--solver"}, .value = true, .set = F.str("solver"), .help =
    \\      --solver CMD       the SMT solver for --solve-stalled (z3: one
    \\                         process; another: its query file appended)
    \\                         [default: none, the in-tree enumeration (queries
    \\                         over at most 16 bits) -- never the PATH's or
    \\                         $LADYBUG_SMT's, so a campaign is the same
    \\                         wherever it runs]
    },
    .{ .names = &.{"--sym-timeout"}, .value = true, .set = F.addr("sym_timeout"), .help =
    \\      --sym-timeout MS   --solver's time per query [default: 10000]; a
    \\                         query that times out is counted, and makes the
    \\                         campaign depend on the host's speed
    },
    .{ .names = &.{"--json"}, .set = F.on("json"), .help =
    \\      --json             standalone: the result as one JSON object on stdout
    \\                         (docs/json.md, ladybug.fuzz/1) in place of done:
    },
};

/// `ladybug fuzz --help`.
pub const fuzz_usage =
    \\ladybug fuzz -- snapshot fuzzing of firmware
    \\
    \\usage: ladybug fuzz --machine M.json [options] <firmware> [@@]
    \\
    \\
++ helpText(FuzzOptions, &fuzz_table) ++
    \\
    \\A fault is a crash: fuzzing stops at the first one (use --deliver-faults
    \\to run handlers). An input is a crash, a hang (over --max-insns), or ok.
    \\`--start` must name a point the boot deterministically reaches; the input
    \\is fed only from there, so `ladybug emu --input CRASH` replays a find.
    \\Under AFL, set afl-fuzz -t above a normal run but under a runaway one.
    \\
;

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
        if (try take(FuzzOptions, &fuzz_table, &opts, args, &i, diag)) {
            // an option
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
    /// An ELF's symbols as labels (PLAN.md M32 RE-4); `--no-labels` off.
    labels: bool = true,
};

/// `disas --arch`'s words: the profile names, and the names people actually
/// type for them.
const disas_arch_names = [_]struct { []const u8, DisasArch }{
    .{ "armv7m", .armv7m },              .{ "thumb", .armv7m },                  .{ "cortex-m", .armv7m },
    .{ "armv7em", .armv7em },            .{ "cortex-m4", .armv7em },             .{ "cortex-m7", .armv7em },
    .{ "armv6m", .armv6m },              .{ "cortex-m0", .armv6m },              .{ "armv8m.base", .armv8m_base },
    .{ "cortex-m23", .armv8m_base },     .{ "armv8m.main", .armv8m_main },       .{ "cortex-m33", .armv8m_main },
    .{ "armv8.1m.main", .armv81m_main }, .{ "cortex-m55", .armv81m_main },       .{ "armv8a", .armv8a },
    .{ "aarch64", .armv8a },             .{ "a64", .armv8a },                    .{ "cortex-a53", .armv8a },
    .{ "cortex-a57", .armv8a },          .{ "mips32r2", .mips32r2 },             .{ "mips", .mips32r2 },
    .{ "mips32", .mips32r2 },            .{ "mips32r2el", .mips32r2el },         .{ "mipsel", .mips32r2el },
    .{ "rv32imac", .rv32imac },          .{ "riscv32", .rv32imac },              .{ "rv32", .rv32imac },
    .{ "rv64imac", .rv64imac },          .{ "riscv64", .rv64imac },              .{ "rv64", .rv64imac },
    .{ "rv32gc", .rv32gc },              .{ "rv64gc", .rv64gc },                 .{ "xtensa-dc233c", .xtensa_dc233c },
    .{ "xtensa", .xtensa_dc233c },       .{ "dc233c", .xtensa_dc233c },          .{ "xtensa-lx106", .xtensa_lx106 },
    .{ "lx106", .xtensa_lx106 },         .{ "xtensa-esp32s3", .xtensa_esp32s3 }, .{ "esp32s3", .xtensa_esp32s3 },
    .{ "xtensa-esp32", .xtensa_esp32 },  .{ "esp32", .xtensa_esp32 },            .{ "x86-16", .x86_16 },
    .{ "i8086", .x86_16 },               .{ "x86-32", .x86_32 },                 .{ "i386", .x86_32 },
    .{ "x86", .x86_32 },                 .{ "x86-64", .x86_64 },                 .{ "x86_64", .x86_64 },
    .{ "amd64", .x86_64 },
};

const D = Set(DisasOptions);

/// `ladybug disas`'s options.
pub const disas_table = [_]Row(DisasOptions){
    .{ .names = &.{"--arch"}, .value = true, .set = struct {
        fn s(o: *DisasOptions, v: []const u8) ParseError!void {
            for (disas_arch_names) |n| if (std.mem.eql(u8, v, n[0])) {
                o.arch = n[1];
                return;
            };
            return ParseError.UnknownArch;
        }
    }.s, .help =
    \\      --arch ARCH        armv7m (Thumb-2, Cortex-M3), armv7em (plus DSP,
    \\                         Cortex-M4/M7), armv6m (Cortex-M0 Thumb subset),
    \\                         armv8m.base (Cortex-M23), armv8m.main
    \\                         (Cortex-M33), armv8.1m.main (Cortex-M55, no
    \\                         MVE), armv8a (AArch64 A64, Cortex-A53/A57),
    \\                         mips32r2/mips32r2el (MIPS32r2, 24Kc; no MIPS16)
    \\                         rv32imac/rv64imac (RV32IMAC, RV64IMAC),
    \\                         rv32gc/rv64gc (plus F, D, Zba, Zbb, Zbc, Zbs,
    \\                         Zicond),
    \\                         xtensa-dc233c/xtensa-lx106/xtensa-esp32/
    \\                         xtensa-esp32s3 (Xtensa) or
    \\                         x86-16/x86-32/x86-64 (real, protected and
    \\                         long mode code); what the profile lacks
    \\                         shows as undefined [default: armv7m]
    },
    .{ .names = &.{"--base"}, .value = true, .set = D.addr("base"), .help =
    \\      --base ADDR        address of a flat file's first byte
    },
    .{ .names = &.{"--stride"}, .value = true, .set = struct {
        fn s(o: *DisasOptions, v: []const u8) ParseError!void {
            o.stride = std.fmt.parseInt(u32, v, 0) catch return ParseError.BadNumber;
            if (o.stride == 0) return ParseError.BadNumber;
        }
    }.s, .help =
    \\      --stride N         x86: one instruction at the start of each
    \\                         N-byte slot, not a stream
    },
    .{ .names = &.{"--json"}, .set = D.on("json"), .help =
    \\      --json             JSON lines, one per instruction (docs/json.md)
    },
    .{ .names = &.{"--no-labels"}, .set = D.to("labels", false), .help =
    \\      --no-labels        an ELF's symbols are not shown as labels (a
    \\                         `08000188 <main>:` line before the
    \\                         instruction, `label` under --json)
    },
};

/// Parse the arguments after `disas`: `--arch ARCH [--base ADDR] [--stride N] [--json] FILE`.
pub fn parseDisas(args: []const []const u8, diag: *Diagnostic) ParseError!DisasOptions {
    var opts = DisasOptions{};
    var have_image = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        diag.* = .{ .arg = a };
        if (try take(DisasOptions, &disas_table, &opts, args, &i, diag)) {
            // an option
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

const R = Set(RunOptions);

/// `ladybug run`'s options (KVM), in three groups.
pub const run_table = [_]Row(RunOptions){
    .{ .names = &.{ "-m", "--memory" }, .value = true, .set = struct {
        fn s(o: *RunOptions, v: []const u8) ParseError!void {
            o.memory = try parseSize(usize, v);
        }
    }.s, .help =
    \\  -m, --memory SIZE      guest RAM: 64M, 1G, 0x4000000     [default: 64M]
    },
    .{ .names = &.{"--mode"}, .value = true, .set = struct {
        fn s(o: *RunOptions, v: []const u8) ParseError!void {
            o.mode = arch.CpuMode.parse(v) orelse return ParseError.BadCpuMode;
        }
    }.s, .help =
    \\      --mode MODE        real | protected | long           [default: long]
    },
    .{ .names = &.{"--load"}, .value = true, .set = R.addr("load"), .help =
    \\      --load ADDR        where to put a flat image
    },
    .{ .names = &.{"--entry"}, .value = true, .set = R.addr("entry"), .help =
    \\      --entry ADDR       start here instead of the entry point
    },
    .{ .names = &.{"--stack"}, .value = true, .set = R.addr("stack"), .help =
    \\      --stack ADDR       initial stack pointer
    },
    .{ .names = &.{"--gdt-addr"}, .value = true, .set = R.addr("gdt_addr"), .help =
    \\      --gdt-addr ADDR    where to build the GDT            [default: 0x500]
    },
    .{ .names = &.{"--pt-base"}, .value = true, .set = R.addr("pt_base"), .help =
    \\      --pt-base ADDR     where to build the page tables    [default: 0x9000]
    },
    .{ .names = &.{"--identity-map"}, .value = true, .set = struct {
        fn s(o: *RunOptions, v: []const u8) ParseError!void {
            o.identity_map = try parseSize(u64, v);
        }
    }.s, .help =
    \\      --identity-map SZ  how much to identity map          [default: 4G]
    },
    .{ .names = &.{"--max-exits"}, .value = true, .set = R.addr("max_exits"), .help =
    \\      --max-exits N      stop after N VM exits
    },
    .{ .names = &.{"--dump-regs"}, .set = R.on("dump_regs"), .help =
    \\      --dump-regs        print registers when the guest stops
    },
    .{ .names = &.{ "-q", "--quiet" }, .set = R.on("quiet"), .help =
    \\  -q, --quiet            only print what the guest prints
    },
    .{},
    .{ .help = "debugging:" },
    .{ .names = &.{ "-t", "--trace" }, .set = R.on("trace"), .help =
    \\  -t, --trace            print a line for every instruction
    },
    .{ .names = &.{"--trace-regs"}, .set = struct {
        fn s(o: *RunOptions, _: []const u8) ParseError!void {
            o.trace = true;
            o.trace_regs = true;
        }
    }.s, .help =
    \\      --trace-regs       ...and the registers that changed
    },
    .{ .names = &.{"--max-steps"}, .value = true, .set = R.addr("max_steps"), .help =
    \\      --max-steps N      stop after N instructions
    },
    .{ .names = &.{ "-b", "--break" }, .value = true, .set = struct {
        fn s(o: *RunOptions, v: []const u8) ParseError!void {
            if (o.break_len >= MAX_BREAKPOINTS) return ParseError.TooManyBreakpoints;
            o.break_buf[o.break_len] = try parseAddr(v);
            o.break_len += 1;
        }
    }.s, .help =
    \\  -b, --break ADDR       software breakpoint; may be repeated
    },
    .{ .names = &.{ "-w", "--watch" }, .value = true, .set = struct {
        fn s(o: *RunOptions, v: []const u8) ParseError!void {
            if (o.watch_len >= arch.NUM_DEBUG_REGS) return ParseError.TooManyWatchpoints;
            o.watch_buf[o.watch_len] = try parseWatch(v);
            o.watch_len += 1;
        }
    }.s, .help =
    \\  -w, --watch SPEC       hardware watchpoint: ADDR[:x|w|rw[:LEN]]
    \\                         defaults to a 4-byte write watch; four at most
    },
    .{ .names = &.{ "-i", "--interactive" }, .set = R.on("interactive"), .help =
    \\  -i, --interactive      break into the debugger before the first
    \\                         instruction
    },
    .{ .names = &.{"--snapshot"}, .value = true, .set = R.str("snapshot_out"), .help =
    \\      --snapshot FILE    write a snapshot when the guest stops
    },
    .{ .names = &.{"--restore"}, .value = true, .set = R.str("restore_in"), .help =
    \\      --restore FILE     start from a snapshot instead of the image
    },
    .{},
    .{ .help = "devices:" },
    .{ .names = &.{"--no-serial"}, .set = R.on("no_serial"), .help =
    \\      --no-serial        do not attach a 16550A at 0x3f8
    },
    .{ .names = &.{"--pio-trace"}, .set = R.on("pio_trace"), .help =
    \\      --pio-trace        log every port I/O access
    },
    .{ .names = &.{"--mmio-trace"}, .set = R.on("mmio_trace"), .help =
    \\      --mmio-trace       log every MMIO access
    },
    .{ .names = &.{"--mmio"}, .value = true, .set = struct {
        fn s(o: *RunOptions, v: []const u8) ParseError!void {
            if (o.mmio_len >= MAX_MMIO_REGIONS) return ParseError.TooManyMmioRegions;
            o.mmio_buf[o.mmio_len] = try parseMmio(v);
            o.mmio_len += 1;
        }
    }.s, .help =
    \\      --mmio SPEC        declare an MMIO region; may be repeated
    \\                         BASE:LEN[:zero|ram|fixed=VALUE[:NAME]]
    },
};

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
        if (!try take(RunOptions, &run_table, &opts, args, &i, diag)) return ParseError.UnknownOption;
    }

    if (!have_image) return ParseError.MissingImage;
    return opts;
}

/// The options part of `ladybug --help`: emu's, disas's and run's.
pub const options_usage = "emu options:\n" ++ helpText(EmuOptions, &emu_table) ++
    "\ndisas options:\n" ++ helpText(DisasOptions, &disas_table) ++
    "\nrun options:\n" ++ helpText(RunOptions, &run_table);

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
        ParseError.BadSchedule => "--schedule takes qemu-rr-icount, qemu-rr, esp-fork, esp-fork-kick-one, single or threads",
    };
}

// -- what a "schedule": "threads" run takes -----------------------------------

/// The `emu` options a `"schedule": "threads"` run takes (PLAN.md M32 SP-6
/// item 3), by `EmuOptions` field: the image and machine, the budget, the
/// console in and out (and its markers), the plugins, the image's loading,
/// `--json`, and the engine's tuning. Any other option given is refused
/// (`threadsRefusedOption`), so one added to `EmuOptions` later is refused
/// too until it is shown to work with a host thread per core and listed
/// here. Refused, and why: a trace, the debuggers, snapshots, the input
/// log, the state hash and coverage promise one order of events, which the
/// cores on their own threads do not have; scripts and `--hle` run inside
/// blocks with no lock, on every core at once; the MMIO tools, the
/// sanitizer, taint and the start points hook the address space or the
/// engine in ways only one core at a time was built for.
pub const threads_options = [_][]const u8{
    "image",         "machine",      "max_insns",      "semihosting",   "stop_on_fault",
    "vector_table",  "console_in",   "deliver_faults", "stop_on_reset", "markers",
    "plugin_len",    "base",         "entry",          "format",        "json",
    "names",         "schedule",     "no_opt",         "no_chain",      "no_trace_opt",
    "engine_stats",  "trace_warmup", "no_compact",     "jit",           "jit_after",
    "jit_cache_mib", "no_jit_chain", "no_fast_mem",    "opt_after",     "defer_after",
    "no_exit_live",  "do_defer",     "opt_promote",
};

/// The first option given that a threads run refuses, as the user spells
/// it (`--trace`), or null: none is.
pub fn threadsRefusedOption(o: *const EmuOptions) ?[]const u8 {
    inline for (@typeInfo(EmuOptions).@"struct".fields) |f| {
        if (comptime std.mem.endsWith(u8, f.name, "_buf")) continue;
        if (comptime threadsTakes(f.name)) continue;
        const v = @field(o, f.name);
        const given = switch (@typeInfo(f.type)) {
            .bool => v != f.defaultValue().?,
            .optional => v != null,
            .int => v != 0, // the length of a list (`script_len`)
            .pointer => v.len != 0, // a path
            .@"struct" => v.len != 0, // `markers`
            else => @compileError("EmuOptions." ++ f.name ++ ": say in threadsRefusedOption how to tell it was given"),
        };
        if (given) return comptime optionName(f.name);
    }
    return null;
}

fn threadsTakes(comptime name: []const u8) bool {
    @setEvalBranchQuota(20_000);
    for (threads_options) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

/// An `EmuOptions` field's option: its name with dashes (a list's without
/// `_len`), but for the few spelt otherwise.
fn optionName(comptime field: []const u8) []const u8 {
    @setEvalBranchQuota(20_000);
    const special = .{
        .{ "dump_op", "-d op" },                           .{ "dump_op_opt", "-d op_opt" },
        .{ "do_defer", "--defer" },                        .{ "jit_cache_mib", "--jit-cache" },
        .{ "stop_on_unmodelled", "--stop-on unmodelled" }, .{ "markers", "--crash-output" },
        .{ "jit", "--jit" },
    };
    inline for (special) |p| if (comptime std.mem.eql(u8, p[0], field)) return p[1];
    const base = if (comptime std.mem.endsWith(u8, field, "_len")) field[0 .. field.len - 4] else field;
    comptime var out: [base.len + 2]u8 = undefined;
    out[0] = '-';
    out[1] = '-';
    inline for (base, 0..) |c, i| out[i + 2] = if (c == '_') '-' else c;
    const final = out;
    return &final;
}

test "every option a threads run refuses is named as the user spells it, and the allowlist names fields" {
    inline for (threads_options) |n| try testing.expect(@hasField(EmuOptions, n));
    inline for (@typeInfo(EmuOptions).@"struct".fields) |f| {
        if (comptime std.mem.endsWith(u8, f.name, "_buf") or threadsTakes(f.name)) continue;
        const name = comptime optionName(f.name);
        const flag = if (std.mem.indexOfScalar(u8, name, ' ')) |sp| name[0..sp] else name;
        var found = false;
        for (emu_table) |row| for (row.names) |n| {
            if (std.mem.eql(u8, n, flag)) found = true;
        };
        if (!found) std.debug.print("\n    EmuOptions.{s}: no option '{s}'\n", .{ f.name, flag });
        try testing.expect(found);
    }
}

test "a threads run refuses every option off its allowlist, the ones a proofreader found among them (PLAN.md M32 SP-6 item 3)" {
    var diag = Diagnostic{};
    const base = [_][]const u8{ "--machine", "m", "--schedule", "threads" };
    // Taken: nothing refused.
    const ok = try parseEmu(&(base ++ [_][]const u8{ "--json", "--max-insns", "5", "--end-output", "login:", "--console-in", "x", "--plugin", "p.lua", "--no-jit", "fw" }), &diag);
    try testing.expectEqual(null, threadsRefusedOption(&ok));
    const cases = .{
        .{ "--trace", &[_][]const u8{"--trace"} },
        .{ "--script", &[_][]const u8{ "--script", "count.lua" } },
        .{ "--hle", &[_][]const u8{ "--hle", "h.lua" } },
        .{ "--mmio-stats", &[_][]const u8{"--mmio-stats"} },
        .{ "--mmio-log", &[_][]const u8{ "--mmio-log", "l.txt" } },
        .{ "--mmio-report", &[_][]const u8{ "--mmio-report", "r.json" } },
        .{ "--stop-on unmodelled", &[_][]const u8{ "--stop-on", "unmodelled" } },
        .{ "--state-hash", &[_][]const u8{"--state-hash"} },
        .{ "--coverage", &[_][]const u8{ "--coverage", "c.out" } },
        .{ "--record-input", &[_][]const u8{ "--record-input", "r.bin" } },
        .{ "--taint", &[_][]const u8{ "--taint", "console" } },
        .{ "--dataflow", &[_][]const u8{ "--dataflow", "d.json" } },
        .{ "--triage", &[_][]const u8{"--triage"} },
        .{ "--sym", &[_][]const u8{ "--sym", "fuzz" } },
        .{ "--solve", &[_][]const u8{ "--solve", "d" } },
        .{ "--sanitize", &[_][]const u8{"--sanitize"} },
        .{ "--profile", &[_][]const u8{"--profile"} },
        .{ "--restore", &[_][]const u8{ "--restore", "s.snap" } },
        .{ "--break", &[_][]const u8{ "--break", "0x100" } },
    };
    inline for (cases) |c| {
        const o = try parseEmu(&(base ++ c[1].* ++ [_][]const u8{"fw"}), &diag);
        const got = threadsRefusedOption(&o) orelse "(none)";
        if (!std.mem.eql(u8, c[0], got)) std.debug.print("\n    {s}: refused as '{s}'\n", .{ c[0], got });
        try testing.expectEqualStrings(c[0], got);
    }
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
    try testing.expect((try parseDisas(&.{"c.elf"}, &diag)).labels);
    try testing.expect(!(try parseDisas(&.{ "--no-labels", "c.elf" }, &diag)).labels);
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
    // A concolic run (PLAN.md M33 FT-13).
    const sy = try parseEmu(&.{ "--machine", "m", "--sym", "fuzz", "--sym", "mem:0x20000000+4", "--sym-flip", "check+0xc#2", "--solver", "none", "--sym-timeout", "500", "--solve", "out", "fw" }, &diag);
    try testing.expectEqual(@as(usize, 2), sy.syms().len);
    try testing.expectEqualStrings("mem:0x20000000+4", sy.syms()[1]);
    try testing.expectEqualStrings("check+0xc#2", sy.sym_flip);
    try testing.expectEqualStrings("none", sy.solver);
    try testing.expectEqualStrings("out", sy.solve);
    try testing.expectEqual(@as(?u64, 500), sy.sym_timeout);
    try testing.expectEqual(@as(?u64, null), plain.sym_timeout);
    const st = try parseEmu(&.{ "--machine", "m", "--sym", "fuzz", "--sym-target", "win_lin", "--sym-loop-bound", "4", "--sym-max-queries", "50", "--solve", "out", "fw" }, &diag);
    try testing.expectEqualStrings("win_lin", st.sym_target);
    try testing.expectEqual(@as(?u64, 4), st.sym_loop_bound);
    try testing.expectEqual(@as(?u64, 50), st.sym_max_queries);
    try testing.expectEqual(@as(?u64, null), plain.sym_loop_bound);
    const sm = try parseEmu(&.{ "--machine", "m", "--sym-mmio", "--mmio-models-out", "m.json", "--solve", "out", "fw" }, &diag);
    try testing.expect(sm.sym_mmio and !plain.sym_mmio);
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
    try testing.expectEqual(0, a.solve_stalled);
    const sv = try parseFuzz(&.{ "--machine", "m.json", "--corpus", "in", "--out", "out", "--solve-stalled", "200", "--solve-queries", "16", "--solver", "z3", "--sym-timeout", "500", "fw.elf" }, &diag);
    try testing.expectEqual(200, sv.solve_stalled);
    try testing.expectEqual(@as(?u64, 16), sv.solve_queries);
    try testing.expectEqualStrings("z3", sv.solver);
    try testing.expectEqual(@as(?u64, 500), sv.sym_timeout);
    try testing.expectEqual(@as(?u64, null), a.solve_queries);
    try testing.expectEqualStrings("", a.solver);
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

/// `name` in `text` as a word of its own: not the start of a longer option
/// (`--jit` in `--jit-after`) nor the end of one.
fn mentions(text: []const u8, name: []const u8) bool {
    const part = struct {
        fn f(c: u8) bool {
            return std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
        }
    }.f;
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, text, from, name)) |at| : (from = at + 1) {
        const before_ok = at == 0 or !part(text[at - 1]);
        const end = at + name.len;
        const after_ok = end == text.len or !part(text[end]);
        if (before_ok and after_ok) return true;
    }
    return false;
}

/// Every name every row of `table` accepts, checked against `text`.
fn expectAllIn(comptime O: type, table: []const Row(O), text: []const u8, what: []const u8) !void {
    for (table) |row| for (row.names) |n| {
        if (!mentions(text, n)) {
            std.debug.print("{s} does not mention {s}\n", .{ what, n });
            return error.TestUnexpectedResult;
        }
    };
}

test "every option a table parses is in its help (PLAN.md M32 ST-13)" {
    try expectAllIn(EmuOptions, &emu_table, comptime helpText(EmuOptions, &emu_table), "emu's help");
    try expectAllIn(FuzzOptions, &fuzz_table, comptime helpText(FuzzOptions, &fuzz_table), "fuzz's help");
    try expectAllIn(DisasOptions, &disas_table, comptime helpText(DisasOptions, &disas_table), "disas's help");
    try expectAllIn(RunOptions, &run_table, comptime helpText(RunOptions, &run_table), "run's help");
    // Every named row sets something; a heading sets nothing.
    inline for (.{ &emu_table, &fuzz_table, &disas_table, &run_table }) |t| for (t) |row| {
        try testing.expect((row.names.len > 0) == (row.set != null));
    };
    // The BUG-7 cap is stated where the option is.
    try testing.expect(std.mem.indexOf(u8, comptime helpText(EmuOptions, &emu_table), "at most 2047") != null);
    try testing.expect(mentions("--jit, --no-jit", "--jit") and !mentions("--jit-after N", "--jit"));
}

test "every option a table parses is in docs/*.md (PLAN.md M32 ST-13)" {
    const gpa = testing.allocator;
    const io = testing.io;
    var docs: std.ArrayList(u8) = .empty;
    defer docs.deinit(gpa);
    var dir = try std.Io.Dir.cwd().openDir(io, "docs", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.name, ".md")) continue;
        const text = try dir.readFileAlloc(io, entry.name, gpa, .limited(16 << 20));
        defer gpa.free(text);
        try docs.appendSlice(gpa, text);
        try docs.append(gpa, '\n');
    }
    try expectAllIn(EmuOptions, &emu_table, docs.items, "docs/*.md");
    try expectAllIn(FuzzOptions, &fuzz_table, docs.items, "docs/*.md");
    try expectAllIn(DisasOptions, &disas_table, docs.items, "docs/*.md");
    try expectAllIn(RunOptions, &run_table, docs.items, "docs/*.md");
}

test "the tables parse as the if-chains did" {
    var diag = Diagnostic{};
    const o = try parseEmu(&.{ "-M", "m", "-t", "-d", "op,op_opt", "--jit", "--no-jit", "--defer", "--no-defer", "--state-dump", "--opt-after", "3", "--hle", "a", "--hle", "b", "fw" }, &diag);
    try testing.expect(o.trace and o.dump_op and o.dump_op_opt and o.state_dump and !o.do_defer);
    try testing.expectEqual(@as(?bool, false), o.jit);
    try testing.expectEqual(@as(?u8, 3), o.opt_after);
    try testing.expectEqual(@as(usize, 2), o.hles().len);
    try testing.expectError(ParseError.BadDumpItem, parseEmu(&.{ "-M", "m", "-d", "op,x", "fw" }, &diag));
    try testing.expectError(ParseError.BadNumber, parseEmu(&.{ "-M", "m", "--opt-after", "256", "fw" }, &diag));
    try testing.expectError(ParseError.MissingValue, parseEmu(&.{ "-M", "m", "fw", "--svd" }, &diag));
    try testing.expectEqualStrings("--svd", diag.arg);
    const d = try parseDisas(&.{ "--arch", "esp32s3", "x" }, &diag);
    try testing.expectEqual(DisasArch.xtensa_esp32s3, d.arch);
    try testing.expectEqual(DisasArch.xtensa_esp32, (try parseDisas(&.{ "--arch", "esp32", "x" }, &diag)).arch);
    try testing.expectEqual(DisasArch.armv7m, (try parseDisas(&.{"x"}, &diag)).arch);
    const r = try parseRun(&.{ "--trace-regs", "-w", "0x10", "--mmio", "0x1000:8", "-", "-q" }, &diag);
    try testing.expect(r.trace and r.trace_regs and r.quiet);
    try testing.expectEqualStrings("-", r.image);
}
