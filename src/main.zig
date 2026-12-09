//! `ladybug` -- command-line front end.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const ladybug = @import("ladybug");
const hostprof = @import("frontend/hostprof.zig");

const cli = ladybug.cli;
const loader = ladybug.loader;
const machine = ladybug.machine;
const kvm = ladybug.kvm;
const abi = kvm.abi;

const usage =
    \\ladybug -- a hypervisor for reverse engineering and security research
    \\
    \\usage: ladybug <command> [options]
    \\
    \\commands:
    \\  run <image>     boot an x86 image under KVM and run it
    \\  emu <firmware>  emulate firmware on a machine described in JSON
    \\  fuzz <firmware> fuzz firmware (standalone, or an AFL++ forkserver)
    \\  info [--json]   report what this host's KVM supports
    \\  disas <file>    disassemble a file without running it
    \\  snapshot <file> describe a snapshot (a KVM one, or an emu one)
    \\  snapshot info FILE      an emu snapshot: machine, registers, memory, devices
    \\  snapshot diff A B       what changed between two emu snapshots
    \\  trace render FILE [--format text|tenet]
    \\                  render a binary trace (emu --trace-out): as the
    \\                  text trace (emu --trace's stderr), or for Tenet
    \\  trace info FILE  what a binary trace holds
    \\  kvmcheck -M MACHINE IMAGE [--tenths] [--at N]... [--snapshot-out FILE]
    \\                  x86: run IMAGE under KVM from the reset vector; at each
    \\                  start point (--tenths: every tenth of the run) take a
    \\                  snapshot, start the interpreter from it, and compare
    \\                  every register after every step to the halt
    \\                  (--snapshot-out: write the first one and stop)
    \\  scaffold IMAGE --out DIR [--report R.json] [--svd F] [--machine M]
    \\                  a starting machine file for IMAGE and, from an
    \\                  emu --mmio-report file, a Lua model per device the
    \\                  firmware touched, every guess commented
    \\                  (`ladybug scaffold --help`)
    \\  inspect FILE [--machine M] [--json]
    \\                  what an image is: its format (ELF, Intel HEX,
    \\                  S-records, uImage, FIT, Android boot, raw), segments,
    \\                  entry, and for a raw image the base finder's guesses
    \\  mcp             an MCP server on stdio: one machine per session, to
    \\                  open, run, inspect, model and diff (docs/mcp.md)
    \\  identify IMAGE [--json]
    \\                  name a stripped image's library functions (newlib,
    \\                  libgcc, STM32 HAL, ESP-IDF, FreeRTOS) from
    \\                  signatures (`ladybug identify --help`)
    \\  triage IMAGE [--svd F] [--json]
    \\                  what an image is: architecture, base, entry, vectors,
    \\                  RTOS/SDK and version, compiler, strings, and which
    \\                  functions touch which device registers (static)
    \\  diff -M MACHINE IMAGE --ref REF
    \\                  run IMAGE on ladybug and on a reference (QEMU, an
    \\                  oracle, a recorded trace) and report the first
    \\                  divergence as JSON (`ladybug diff --help`); --ref
    \\                  hw:FILE against device accesses recorded on hardware
    \\  hwtrace import --from FORMAT IN -o OUT | hwtrace info FILE
    \\                  recorded hardware (docs/hw-trace.md): convert a
    \\                  debugger log, an ITM/SWO capture or a logic
    \\                  analyser's export, and summarise one
    \\  model --from-log REC [-o DRAFT.lua] [-M MACHINE] [--check IMAGE]
    \\                  draft a Lua device model from a recording: register
    \\                  map, read values, status bits, the interrupt
    \\                  (docs/hw-trace.md; `ladybug model --help`)
    \\  bdiff -M MACHINE OLD NEW [--console-in F] [--input F]
    \\                  run two versions of a firmware on the same input,
    \\                  align them by function, and report where control
    \\                  flow, device accesses or output diverge as JSON
    \\                  (`ladybug bdiff --help`)
    \\  ci [--config ladybug-ci.json] [--base OLD | --base-ref REF]
    \\                  a firmware project's checks, and bdiff against a
    \\                  pull request's base, as Markdown (a GitHub step
    \\                  summary, a PR comment) and JSON (docs/ci.md)
    \\
    \\  -h, --help      show this message
    \\  -V, --version   show the version
    \\
    \\emu options:
    \\  -M, --machine FILE     the machine description (required)
    \\      --plugin FILE      load a peripheral plugin (.lua script or .so);
    \\                         may be repeated
    \\  -t, --trace            one line per instruction, on stderr
    \\      --trace-out FILE   record the binary trace (docs/trace-format.md)
    \\      --snapshot-at WHEN --snapshot-out FILE
    \\                         write a snapshot and end the run; WHEN is
    \\                         insn=N, pc=ADDR, stop, or output=TEXT (where the
    \\                         console first prints TEXT) (docs/snapshot-format.md)
    \\      --crash-output TEXT  stop as a crash (exit 1) when the console
    \\                         prints TEXT; may be repeated
    \\      --end-output TEXT  stop (exit 0) when the console prints TEXT
    \\      --restore FILE     continue from a snapshot (the image is optional)
    \\      --force            ...even on a machine, image or plugin that differs
    \\      --from-kvm FILE    x86: start from a KVM snapshot (run --snapshot,
    \\                         kvmcheck --snapshot-out); the image is optional
    \\  -i, --debug            the debugger, before the first instruction
    \\  -b, --break ADDR       the debugger at ADDR (repeatable)
    \\      --gdb [HOST:]PORT  serve GDB's remote protocol (gdb, IDA, Ghidra) there,
    \\                         stopped before the first instruction; HOST defaults
    \\                         to 127.0.0.1, and port 0 lets the system pick one
    \\      --keyframe-every N instructions between the debugger's reverse-execution
    \\                         keyframes (default 100000)
    \\      --script FILE.lua  run an analysis script (docs/instrumentation.md);
    \\                         may be repeated
    \\      --mmio-log FILE    every device access to FILE as hw-trace JSON lines
    \\                         (docs/hw-trace.md); --mmio-log-range LO-HI (or
    \\                         LO+LEN, repeatable) keeps only those addresses;
    \\                         exception entries and returns are lines too
    \\      --hle LIB[:FN,...] replace functions with high-level handlers
    \\                         (docs/hle.md): LIB a library in plugins/hle/ or
    \\                         a .lua file; FN a symbol, SYM=HANDLER or
    \\                         0xADDR=HANDLER (none: all it has); repeatable
    \\      --coverage FILE    write block coverage in drcov format (Lighthouse)
    \\      --profile          report where the instructions went, by function
    \\      --max-insns N      stop after N instructions
    \\  -d op,op_opt           print each block's IR as lifted / as optimised
    \\      --no-opt           run the lifted IR as is (no optimiser)
    \\      --opt-promote      optimiser: keep globals in locals between stop points
    \\      --no-chain         look every block up (no block chaining)
    \\      --no-compact       run optimised blocks in the IR interpreter
    \\      --jit, --no-jit    compile hot blocks to machine code (the default), or never
    \\      --jit-after N      compile a block to machine code after N compact runs (default 64)
    \\      --no-jit-chain     machine code returns to the engine at every block exit
    \\      --jit-cache MIB    machine-code cache size, reset whole when full (default 32)
    \\      --no-trace-opt     never join hot chains of blocks into one trace
    \\      --engine-stats     at the stop, print blocks, translations and traces
    \\      --trace-warmup N   block runs before any trace is built (default 200000)
    \\      --no-fast-mem      every guest access through the address space (no direct page access)
    \\      --opt-after N      optimise a block on its Nth run (default 8; 1: all)
    \\      --defer            deferred writes at stop points and exits (ir.defer); off by default
    \\      --defer-after N    with --defer: optimise a block again with deferred writes on its Nth run (default 32)
    \\      --no-exit-live     with --defer: every direct exit writes every global
    \\      --state-hash       at the stop, print a hash of the CPU state and the count retired
    \\      --input FILE       bytes for the fuzz input stream
    \\      --console-in FILE  UART receive data (separate from --input); `-`:
    \\                         the terminal, live (not reproducible
    \\                         unless recorded)
    \\      --record-input FILE  log when each byte of console input (default:
    \\                         the terminal) reached the guest; the run
    \\                         stops when the input closes and the guest
    \\                         has read it all
    \\      --replay-input FILE  console input from such a log, at the same
    \\                         instants (instead of --console-in)
    \\      --mmio-models FILE per-site MMIO models (read-only input)
    \\      --mmio-models-out F  write discovered/inferred models here
    \\      --deliver-faults   deliver faults even when replaying an input
    \\      --stop-on-reset    stop at SYSRESETREQ instead of warm-resetting
    \\      --start SPEC       reach entry|pc=ADDR|mmio=NAME before --input
    \\      --semihosting      treat BKPT 0xAB as semihosting (or set
    \\                         "semihosting": true in the machine file)
    \\      --stop-on-fault    stop at the first fault instead of delivering
    \\                         it (faults are logged to stderr either way)
    \\      --mmio-stats       print per-register MMIO access stats at exit
    \\      --triage           on a crash, taint-track and report whether the
    \\                         input steered the faulting address or PC
    \\      --sanitize         fuzz --sanitize's checks (heap redzones and
    \\                         quarantine, stack guards, null page, code
    \\                         writes), armed from the start point: replays a
    \\                         sanitizer find (stop: sanitizer ..., exit 1)
    \\      --vector-table ADDR  override the machine file's vector table
    \\      --base ADDR|auto   where a raw image goes (default: the machine's
    \\                         flash); auto: find it from the image's pointers
    \\      --entry ADDR       start here instead of the image's entry point
    \\      --format F         elf, bin, ihex, srec, uimage, fit or android
    \\                         (default: detected from the contents)
    \\      --json             stdout is one JSON object: the stop, the console,
    \\                         registers, backtrace (docs/json.md)
    \\      --mmio-report FILE every access outside RAM/ROM by device and
    \\                         register, with poll loops, read-backs and
    \\                         read-once registers found (JSON, docs/json.md)
    \\      --svd FILE         a CMSIS-SVD file naming the report's registers
    \\      --names FILE       `ladybug identify`/`triage` --json output: its
    \\                         function names name pcs in --json and the
    \\                         report, beside the image's own symbols
    \\      --taint SPEC       a data-flow source (repeatable): console, fuzz,
    \\                         devices, mmio:ADDR[+LEN], mem:ADDR+LEN[:bytes]
    \\      --taint-branch ADDR  say what decides the condition at ADDR (a
    \\                         number or SYMBOL[+OFF]; repeatable)
    \\      --dataflow FILE    where the sources reach and what they decide,
    \\                         as JSON (docs/json.md, ladybug.dataflow/1)
    \\      --stop-on unmodelled  stop (exit 4) at the first access that no
    \\                         device or memory region claims
    \\
    \\disas options:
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
    \\      --base ADDR        address of a flat file's first byte
    \\      --stride N         x86: one instruction at the start of each
    \\                         N-byte slot, not a stream
    \\
    \\run options:
    \\  -m, --memory SIZE      guest RAM: 64M, 1G, 0x4000000     [default: 64M]
    \\      --mode MODE        real | protected | long           [default: long]
    \\      --load ADDR        where to put a flat image
    \\      --entry ADDR       start here instead of the entry point
    \\      --stack ADDR       initial stack pointer
    \\      --gdt-addr ADDR    where to build the GDT            [default: 0x500]
    \\      --pt-base ADDR     where to build the page tables    [default: 0x9000]
    \\      --identity-map SZ  how much to identity map          [default: 4G]
    \\      --max-exits N      stop after N VM exits
    \\      --dump-regs        print registers when the guest stops
    \\  -q, --quiet            only print what the guest prints
    \\
    \\debugging:
    \\  -t, --trace            print a line for every instruction
    \\      --trace-regs       ...and the registers that changed
    \\      --max-steps N      stop after N instructions
    \\  -b, --break ADDR       software breakpoint; may be repeated
    \\  -w, --watch SPEC       hardware watchpoint: ADDR[:x|w|rw[:LEN]]
    \\                         defaults to a 4-byte write watch; four at most
    \\  -i, --interactive      break into the debugger before the first
    \\                         instruction
    \\      --snapshot FILE    write a snapshot when the guest stops
    \\      --restore FILE     start from a snapshot instead of the image
    \\
    \\devices:
    \\      --no-serial        do not attach a 16550A at 0x3f8
    \\      --pio-trace        log every port I/O access
    \\      --mmio-trace       log every MMIO access
    \\      --mmio SPEC        declare an MMIO region; may be repeated
    \\                         BASE:LEN[:zero|ram|fixed=VALUE[:NAME]]
    \\
    \\A flat image is loaded at 0x7c00 in real mode, 1 MiB otherwise; an ELF
    \\image goes to the physical addresses in its program headers.
    \\
    \\emu exit status: 0 clean stop, 1 guest fault, 2 usage, 3 setup error
    \\(or a peripheral script error: stop: plugin-error), 4 an unmodelled
    \\access with --stop-on unmodelled (docs/json.md).
    \\
    \\The guest's own output goes to stdout, everything else to stderr, so
    \\`ladybug run ... > guest.log` keeps them apart.
    \\
    \\Ports a guest can use: 0x3f8 serial, 0xe9 debug console, 0xf4 exit with
    \\a status, 0xf0 ladybug control. Writing 1 or 2 to the control port turns
    \\tracing on and off from inside the guest, 3 dumps registers, and 4 stops.
    \\
    \\A breakpoint or -i brings up the debugger; type `help` at its prompt.
    \\
;

/// Exit statuses, as a harness sees them:
///   0  the guest stopped cleanly (halt, wfi, budget, breakpoint...)
///   1  the guest faulted -- to a fuzzer, a crash
///   2  bad command line
///   3  ladybug could not set up or run the machine: a bad machine file, a
///      plugin that will not load, firmware that does not fit, an internal
///      error. Never the input's fault, so never a crash.
const EXIT_GUEST_FAULT: u8 = 1;
const EXIT_SETUP: u8 = 3;
/// A command that exists but is not built yet counts as a setup error.
const EXIT_UNIMPLEMENTED: u8 = EXIT_SETUP;

pub fn main(init: std.process.Init) !void {
    // The arguments live as long as the process; everything else frees what
    // it is done with. An emulator drops translated code all the time (a
    // Linux guest on every exec), so an arena here grows without bound.
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const io = init.io;
    hostprof.start();
    heapTopPad();

    var out_buf: [4096]u8 = undefined;
    var out_file: Io.File.Writer = .init(.stdout(), io, &out_buf);
    const out = &out_file.interface;

    var err_buf: [4096]u8 = undefined;
    var err_file: Io.File.Writer = .init(.stderr(), io, &err_buf);
    const err = &err_file.interface;

    const code = dispatch(gpa, io, init.environ_map, args, out, err) catch |e| blk: {
        err.print("ladybug: {t}\n", .{e}) catch {};
        break :blk @as(u8, 1);
    };

    out.flush() catch {};
    err.flush() catch {};
    hostprof.finish();
    std.process.exit(code);
}

/// glibc's malloc moves its heap's top by brk 128 KiB at a time, up as
/// it fills and down again as soon as the top 128 KiB are free. A
/// translation keeps freeing what the last one made (a Linux guest drops
/// its blocks on every exec, the cache on a flush), so the top went down
/// and back up through the run, each time a syscall and the pages faulted
/// in afresh: 8% of the secure chain's samples were in malloc, most on its
/// first store into a chunk carved from a top it had just grown (PLAN.md
/// M30 SP-4). A 64 MiB pad makes each move of the top 64 MiB. Address
/// space, not memory: the pages are only touched as they are used.
fn heapTopPad() void {
    if (comptime !(builtin.os.tag == .linux and builtin.abi.isGnu() and builtin.link_libc)) return;
    const M_TOP_PAD: c_int = -2;
    _ = mallopt(M_TOP_PAD, 64 << 20);
}

extern "c" fn mallopt(param: c_int, value: c_int) c_int;

fn dispatch(
    gpa: std.mem.Allocator,
    io: std.Io,
    env: *std.process.Environ.Map,
    args: []const [:0]const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    if (args.len < 2) {
        try err.writeAll(usage);
        return 2;
    }

    const command = cli.Command.parse(args[1]) orelse {
        try err.print("ladybug: unknown command '{s}'\n\n{s}", .{ args[1], usage });
        return 2;
    };

    // The rest of argv, as plain slices for the parser.
    var rest = try gpa.alloc([]const u8, args.len - 2);
    defer gpa.free(rest);
    for (args[2..], 0..) |a, i| rest[i] = a;

    return switch (command) {
        .help => blk: {
            try out.writeAll(usage);
            break :blk 0;
        },
        .version => blk: {
            try out.print("ladybug {s}\n", .{ladybug.version});
            break :blk 0;
        },
        // KVM is Linux's: a build for another host (PLAN.md M28 PK-1) says so
        // rather than make Linux syscalls there.
        .run => if (ladybug.host.is_linux) cmdRun(gpa, io, rest, out, err) else kvmOnly(err),
        .info => if (ladybug.host.is_linux) cmdInfo(gpa, rest, out, err) else kvmOnly(err),
        .snapshot => cmdSnapshot(gpa, io, rest, out, err),
        .trace => cmdTrace(gpa, io, rest, out, err),
        .disas => cmdDisas(gpa, io, rest, out, err),
        .emu => ladybug.emu_run.command(gpa, io, rest, out, err, usage),
        .fuzz => @import("fuzz/fuzz_cli.zig").run(gpa, io, rest, out, err),
        .inspect => ladybug.inspect.run(gpa, io, rest, out, err),
        .scaffold => ladybug.scaffold.run(gpa, io, rest, out, err),
        .identify => ladybug.identify.run(gpa, io, rest, out, err),
        .triage => ladybug.triage.run(gpa, io, rest, out, err),
        .kvmcheck => if (ladybug.host.is_linux) cmdKvmcheck(gpa, io, rest, out, err) else kvmOnly(err),
        // Python over the C API (src/frontend/pylaunch.zig): an MCP server on stdio,
        // and the first divergence from a reference.
        .mcp => blk: {
            out.flush() catch {};
            break :blk ladybug.pylaunch.exec(gpa, io, env, .mcp, rest, err);
        },
        .diff => blk: {
            out.flush() catch {};
            break :blk ladybug.pylaunch.exec(gpa, io, env, .diff, rest, err);
        },
        // Recorded hardware (PLAN.md M28 IO-4): import and summarise.
        .hwtrace => blk: {
            out.flush() catch {};
            break :blk ladybug.pylaunch.exec(gpa, io, env, .hwtrace, rest, err);
        },
        .bdiff => blk: {
            out.flush() catch {};
            break :blk ladybug.pylaunch.exec(gpa, io, env, .bdiff, rest, err);
        },
        // A firmware project's checks in CI (PLAN.md M31 RE-1).
        .ci => blk: {
            out.flush() catch {};
            break :blk ladybug.pylaunch.exec(gpa, io, env, .ci, rest, err);
        },
        // A draft model from a recording (PLAN.md M31 RE-2).
        .model => blk: {
            out.flush() catch {};
            break :blk ladybug.pylaunch.exec(gpa, io, env, .model, rest, err);
        },
    };
}

fn kvmOnly(err: *Io.Writer) !u8 {
    try err.writeAll("ladybug: this command runs a guest under KVM, which needs a Linux host; `emu`, `fuzz` and the static tools work here\n");
    return 3;
}

fn cmdRun(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    var diag = cli.Diagnostic{};
    const opts = cli.parseRun(args, &diag) catch |e| {
        try err.print("ladybug: {s}", .{cli.explain(e)});
        if (diag.arg.len > 0) try err.print(": '{s}'", .{diag.arg});
        if (diag.value.len > 0) try err.print(" '{s}'", .{diag.value});
        try err.print("\n\n{s}", .{usage});
        return 2;
    };

    const load_addr = opts.load orelse opts.mode.defaultLoadAddr();
    var image = loader.loadFile(gpa, io, opts.image, load_addr) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ opts.image, e });
        return 1;
    };
    defer image.deinit();

    var m = machine.Machine.init(gpa, .{
        .mem_size = opts.memory,
        .mode = opts.mode,
        .load_addr = opts.load,
        .entry = opts.entry,
        .stack = opts.stack,
        .layout = opts.layout(),
        .max_exits = opts.max_exits,
        .max_steps = opts.max_steps,
        .trace = opts.trace,
        .trace_regs = opts.trace_regs,
        .breakpoints = opts.breakpoints(),
        .watchpoints = opts.watchpoints(),
        .serial = !opts.no_serial,
        .guest_out = out,
        .trace_out = err,
        .pio_trace = opts.pio_trace,
        .mmio_trace = opts.mmio_trace,
        .mmio_record = opts.mmio_trace,
    }) catch |e| {
        try explainMachineError(err, e);
        return 1;
    };
    defer m.deinit();

    for (opts.mmio()) |spec| {
        const policy: ladybug.devices.MmioPolicy = switch (spec.policy) {
            .zero => .zero,
            .fixed => |v| .{ .fixed = v },
            .ram => blk: {
                // The parser caps this length, so the allocation cannot be absurd.
                const buf = try gpa.alloc(u8, @intCast(spec.len));
                @memset(buf, 0);
                break :blk .{ .backing = buf };
            },
        };
        m.addMmioRegion(spec.base, spec.len, spec.name, policy) catch |e| {
            try err.print("ladybug: cannot declare MMIO region at 0x{x}: {t}\n", .{ spec.base, e });
            return 1;
        };
    }

    m.load(image) catch |e| {
        try err.print("ladybug: cannot load '{s}': {t}\n", .{ opts.image, e });
        return 1;
    };

    if (!opts.quiet) {
        const regs = try m.getRegs();
        try err.print("ladybug: {s} image, {d}-bit, {d} MiB RAM, entry 0x{x}\n", .{
            image.format.name(),
            opts.mode.bits(),
            opts.memory >> 20,
            try m.linearRip(regs),
        });
        try err.flush();
    }

    if (opts.restore_in.len > 0) {
        const bytes = Io.Dir.cwd().readFileAlloc(io, opts.restore_in, gpa, .unlimited) catch |e| {
            try err.print("ladybug: cannot read '{s}': {t}\n", .{ opts.restore_in, e });
            return 1;
        };
        defer gpa.free(bytes);
        if (std.mem.startsWith(u8, bytes, ladybug.emu.snapfile.magic)) {
            var es = ladybug.emu.snapfile.Snapshot.read(gpa, bytes) catch |e| {
                try err.print("ladybug: '{s}' is not a usable snapshot: {t}\n", .{ args[0], e });
                return 1;
            };
            defer es.deinit();
            try ladybug.emu.snapdiff.info(&es, out);
            return 0;
        }
        var snap = ladybug.snapshot.Snapshot.fromBytes(gpa, bytes) catch |e| {
            try err.print("ladybug: '{s}' is not a usable snapshot: {t}\n", .{ opts.restore_in, e });
            return 1;
        };
        defer snap.deinit();
        try m.restore(snap);
        if (!opts.quiet) {
            try err.print("ladybug: restored {s} ({d} MiB of RAM, rip 0x{x})\n", .{
                opts.restore_in,
                snap.memorySize() >> 20,
                snap.regs.rip,
            });
        }
    }

    machine.installInterruptHandler();

    // A breakpoint, a watchpoint or -i means the user wants to stop and look,
    // so hand the machine to the debugger rather than running it off a cliff.
    const stop = if (opts.wantsDebugger()) blk: {
        try m.arm();
        const first: machine.StopReason = if (opts.interactive)
            .{ .step = {} }
        else
            try m.resumeGuest();
        break :blk try ladybug.debugger.repl(&m, gpa, io, first, err) orelse {
            out.flush() catch {};
            return 0; // the user quit
        };
    } else try m.run();

    // Get the guest's last line out before ladybug's summary, or the two
    // interleave confusingly in a terminal.
    m.flushDevices();
    out.flush() catch {};

    if (!opts.quiet) {
        try err.writeAll("\nladybug: ");
        try stop.describe(err);
        try err.print(" after {d} exits ({d} instructions, {d} pio, {d} mmio)\n", .{
            m.stats.exits,
            m.stats.steps,
            m.stats.pio_exits,
            m.stats.mmio_exits,
        });
    }

    if (m.outputFailed()) {
        try err.writeAll("ladybug: warning: some of the guest's output could not be written\n");
    }

    if (opts.pio_trace or opts.mmio_trace) try reportDevices(&m, err);

    // Two cases want the register file without being asked: a stop that means
    // something went wrong, and a stop the user deliberately set up in order to
    // look at the machine. Printing nothing at a breakpoint would be useless.
    const wants_registers = switch (stop) {
        .triple_fault, .entry_failure, .internal_error, .unhandled => true,
        .breakpoint, .watchpoint, .step => true,
        else => false,
    };
    if (opts.dump_regs or wants_registers) try m.writeRegisters(err);

    if (opts.snapshot_out.len > 0) {
        var snap = try m.snapshot(gpa);
        defer snap.deinit();
        const bytes = try snap.toBytes(gpa);
        defer gpa.free(bytes);
        Io.Dir.cwd().writeFile(io, .{ .sub_path = opts.snapshot_out, .data = bytes }) catch |e| {
            try err.print("ladybug: cannot write '{s}': {t}\n", .{ opts.snapshot_out, e });
            return 1;
        };
        if (!opts.quiet) {
            try err.print("ladybug: wrote {d} bytes of snapshot to {s}\n", .{
                bytes.len,
                opts.snapshot_out,
            });
        }
    }

    return stop.exitCode();
}

fn usageError(err: *Io.Writer, e: cli.ParseError, diag: cli.Diagnostic) !u8 {
    return ladybug.emu_run.usageError(err, e, diag, usage);
}

fn cmdDisas(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    var diag = cli.Diagnostic{};
    const opts = cli.parseDisas(args, &diag) catch |e| return usageError(err, e, diag);
    if (!opts.json) return disasTo(gpa, io, opts, out, err);
    // `--json`: JSON lines, one per instruction (`ladybug.disas/1`), from
    // the listing the disassemblers print.
    var listing: Io.Writer.Allocating = .init(gpa);
    defer listing.deinit();
    const code = try disasTo(gpa, io, opts, &listing.writer, err);
    var lines = std.mem.splitScalar(u8, listing.written(), '\n');
    while (lines.next()) |l| try AgentJson.writeListingLine(out, l);
    return code;
}

fn disasTo(
    gpa: std.mem.Allocator,
    io: std.Io,
    opts: cli.DisasOptions,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {

    const elf_arch: loader.ElfArch = switch (opts.arch) {
        .armv8a => .aarch64,
        .mips32r2 => .mips,
        .mips32r2el => .mipsel,
        .rv32imac, .rv32gc => .riscv32,
        .rv64imac, .rv64gc => .riscv64,
        .xtensa_dc233c, .xtensa_lx106, .xtensa_esp32, .xtensa_esp32s3 => .xtensa,
        .x86_16, .x86_32, .x86_64 => .x86,
        else => .arm,
    };
    var image = loader.loadFileFor(gpa, io, opts.image, opts.base, elf_arch) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ opts.image, e });
        return 1;
    };
    defer image.deinit();

    const arm_m = ladybug.arm_m;
    for (image.segments) |seg| {
        // An ELF's data segments are not code; a flat file is all code.
        if (image.format != .flat and !seg.executable) continue;
        if (opts.arch == .armv8a) {
            try ladybug.arm.a64.disas.listing(out, seg.data, seg.addr);
            continue;
        }
        if (opts.arch == .mips32r2 or opts.arch == .mips32r2el) {
            try ladybug.mips.disas.listing(out, seg.data, @truncate(seg.addr), if (opts.arch == .mips32r2) .big else .little);
            continue;
        }
        if (opts.arch == .rv32imac) {
            try ladybug.riscv.disas.listing(out, seg.data, @truncate(seg.addr));
            continue;
        }
        if (opts.arch == .rv64imac) {
            try ladybug.riscv.disas.listing64(out, seg.data, seg.addr);
            continue;
        }
        if (opts.arch == .rv32gc or opts.arch == .rv64gc) {
            const d = ladybug.riscv.disas;
            const ext: d.Ext = .{ .f = true, .d = true, .zba = true, .zbb = true, .zbc = true, .zbs = true, .zicond = true };
            if (opts.arch == .rv32gc) {
                try d.listingExt(32, ext, out, seg.data, seg.addr);
            } else try d.listingExt(64, ext, out, seg.data, seg.addr);
            continue;
        }
        if (opts.arch == .xtensa_dc233c) {
            try ladybug.xtensa.disas.listing(ladybug.xtensa.config.dc233c, out, seg.data, @truncate(seg.addr));
            continue;
        }
        if (opts.arch == .xtensa_lx106) {
            try ladybug.xtensa.disas.listing(ladybug.xtensa.config.lx106, out, seg.data, @truncate(seg.addr));
            continue;
        }
        if (opts.arch == .xtensa_esp32) {
            try ladybug.xtensa.disas.listing(ladybug.xtensa.config.esp32, out, seg.data, @truncate(seg.addr));
            continue;
        }
        if (opts.arch == .xtensa_esp32s3) {
            try ladybug.xtensa.disas.listing(ladybug.xtensa.config.esp32s3, out, seg.data, @truncate(seg.addr));
            continue;
        }
        if (opts.arch == .x86_16 or opts.arch == .x86_32 or opts.arch == .x86_64) {
            const x86 = ladybug.x86;
            const mode: x86.decode.Mode = switch (opts.arch) {
                .x86_16 => .m16,
                .x86_32 => .m32,
                else => .m64,
            };
            if (opts.stride != 0) {
                try x86.disas.listingStride(out, seg.data, seg.addr, mode, opts.stride);
            } else try x86.disas.listing(out, seg.data, seg.addr, mode);
            continue;
        }
        const profile: arm_m.decode.Profile = switch (opts.arch) {
            .armv7m => .v7m,
            .armv7em => .v7em,
            .armv6m => .v6m,
            .armv8m_base => .v8m_base,
            .armv8m_main => .v8m_main,
            .armv81m_main => .v81m_main,
            .armv8a, .mips32r2, .mips32r2el, .rv32imac, .rv64imac, .rv32gc, .rv64gc, .x86_16, .x86_32, .x86_64, .xtensa_dc233c, .xtensa_lx106, .xtensa_esp32, .xtensa_esp32s3 => unreachable,
        };
        try arm_m.disas.listingFor(out, profile, seg.data, @truncate(seg.addr));
    }
    return 0;
}

const AgentJson = ladybug.agent_json;

fn cmdTrace(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    const use = "ladybug: usage: ladybug trace render FILE [--format text|tenet] | ladybug trace info FILE\n";
    if (args.len < 2) {
        try err.writeAll(use);
        return 2;
    }
    const verb = args[0];
    const path = args[1];
    var format: enum { text, tenet } = .text;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--format") and i + 1 < args.len) {
            i += 1;
            if (std.mem.eql(u8, args[i], "text")) {
                format = .text;
            } else if (std.mem.eql(u8, args[i], "tenet")) {
                format = .tenet;
            } else {
                try err.print("ladybug: unknown trace format '{s}' (text, tenet)\n", .{args[i]});
                return 2;
            }
        } else {
            try err.writeAll(use);
            return 2;
        }
    }
    const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ path, e });
        return 1;
    };
    defer gpa.free(bytes);
    const tr = ladybug.emu.trace;
    const result = if (std.mem.eql(u8, verb, "render")) switch (format) {
        .text => tr.renderText(gpa, bytes, out, ladybug.session.Session.traceFormatter),
        .tenet => tr.renderTenet(gpa, bytes, out),
    } else if (std.mem.eql(u8, verb, "info"))
        tr.summarize(gpa, bytes, out)
    else {
        try err.writeAll(use);
        return 2;
    };
    result catch |e| {
        out.flush() catch {};
        try err.print("ladybug: '{s}': {t}\n", .{ path, e });
        return 1;
    };
    return 0;
}

fn cmdSnapshot(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    if (args.len >= 1 and (std.mem.eql(u8, args[0], "info") or std.mem.eql(u8, args[0], "diff"))) {
        const want: usize = if (args[0][0] == 'i') 2 else 3;
        if (args.len != want) {
            try err.writeAll("ladybug: usage: ladybug snapshot info FILE | ladybug snapshot diff A B\n");
            return 2;
        }
        var snaps: [2]ladybug.emu.snapfile.Snapshot = undefined;
        var n: usize = 0;
        defer for (snaps[0..n]) |*x| x.deinit();
        for (args[1..]) |path| {
            const b = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
                try err.print("ladybug: cannot read '{s}': {t}\n", .{ path, e });
                return 1;
            };
            defer gpa.free(b);
            snaps[n] = ladybug.emu.snapfile.Snapshot.read(gpa, b) catch |e| {
                try err.print("ladybug: '{s}' is not a usable snapshot: {t}\n", .{ path, e });
                return 1;
            };
            n += 1;
        }
        if (want == 2) try ladybug.emu.snapdiff.info(&snaps[0], out) else try ladybug.emu.snapdiff.diff(gpa, &snaps[0], &snaps[1], out);
        return 0;
    }
    if (args.len != 1) {
        try err.writeAll("ladybug: usage: ladybug snapshot <file> | snapshot info FILE | snapshot diff A B\n");
        return 2;
    }
    if (!ladybug.host.is_linux) return kvmOnly(err);
    const bytes = Io.Dir.cwd().readFileAlloc(io, args[0], gpa, .unlimited) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ args[0], e });
        return 1;
    };
    defer gpa.free(bytes);

    var snap = ladybug.snapshot.Snapshot.fromBytes(gpa, bytes) catch |e| {
        try err.print("ladybug: '{s}' is not a usable snapshot: {t}\n", .{ args[0], e });
        return 1;
    };
    defer snap.deinit();

    try out.print("ladybug snapshot: {d}-bit guest\n", .{snap.cpu_bits});
    try out.print("rip    {x:0>16}\n", .{snap.regs.rip});
    try out.print("rsp    {x:0>16}\n", .{snap.regs.rsp});
    try out.print("rflags {x:0>8}\n", .{snap.regs.rflags});
    try out.print("cr0 0x{x}  cr3 0x{x}  cr4 0x{x}  efer 0x{x}\n", .{
        snap.sregs.cr0, snap.sregs.cr3, snap.sregs.cr4, snap.sregs.efer,
    });
    if (snap.msrs.len > 0) {
        try out.writeAll("msrs  ");
        for (snap.msrs) |m| try out.print(" {x}={x}", .{ m.index, m.data });
        try out.writeByte('\n');
    }
    try out.print("\nmemory regions ({d} MiB total):\n", .{snap.memorySize() >> 20});
    for (snap.regions) |r| {
        if (r.bytes.len >= 1 << 20) {
            try out.print("  0x{x:0>12}  {d} MiB\n", .{ r.addr, r.bytes.len >> 20 });
        } else try out.print("  0x{x:0>12}  {d} KiB\n", .{ r.addr, r.bytes.len >> 10 });
    }
    return 0;
}

/// What the guest touched that nothing was listening to -- usually the most
/// interesting thing a first run tells you about an unfamiliar binary.
fn reportDevices(m: *machine.Machine, err: *Io.Writer) !void {
    if (m.pio.unhandled.count() > 0) {
        try err.writeAll("ladybug: ports with no device:\n");
        var it = m.pio.unhandled.iterator();
        while (it.next()) |entry| {
            try err.print("  0x{x:0>4}  {d} access(es)\n", .{ entry.key_ptr.*, entry.value_ptr.* });
        }
    }
    for (m.mmio.regions.items) |r| {
        try err.print("ladybug: mmio {s} at 0x{x}: {d} read(s), {d} write(s)\n", .{
            r.name, r.base, r.reads, r.writes,
        });
    }
}

fn cmdInfo(gpa: std.mem.Allocator, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var json = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--json")) json = true else {
            try err.print("ladybug info: unknown option '{s}' (it takes --json)\n", .{a});
            return 2;
        }
    }
    var sys = kvm.Kvm.open() catch |e| {
        try explainMachineError(err, e);
        if (json) try AgentJson.writeFailure(out, AgentJson.schema.info, 1, @errorName(e));
        return 1;
    };
    defer sys.deinit();
    if (json) {
        // `ladybug.info/1` (docs/json.md).
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(AgentJson.schema.info);
        try jw.objectField("exit_code");
        try jw.write(0);
        try jw.objectField("version");
        try jw.write(ladybug.version);
        try jw.objectField("kvm_api_version");
        try jw.write(try sys.apiVersion());
        try jw.objectField("max_vcpus");
        try jw.write(sys.checkExtension(abi.CAP.MAX_VCPUS));
        try jw.objectField("max_memslots");
        try jw.write(sys.checkExtension(abi.CAP.NR_MEMSLOTS));
        try jw.objectField("capabilities");
        try jw.beginObject();
        const jcaps = [_]struct { []const u8, u32 }{
            .{ "user_memory", abi.CAP.USER_MEMORY },
            .{ "set_tss_address", abi.CAP.SET_TSS_ADDR },
            .{ "extended_cpuid", abi.CAP.EXT_CPUID },
            .{ "guest_debug", abi.CAP.SET_GUEST_DEBUG },
            .{ "irqchip", abi.CAP.IRQCHIP },
            .{ "xsave", abi.CAP.XSAVE },
            .{ "immediate_exit", abi.CAP.IMMEDIATE_EXIT },
        };
        for (jcaps) |c| {
            try jw.objectField(c[0]);
            try jw.write(sys.checkExtension(c[1]) != 0);
        }
        try jw.endObject();
        try jw.endObject();
        try out.writeByte('\n');
        return 0;
    }

    try out.print("KVM API version:      {d}\n", .{try sys.apiVersion()});
    try out.print("vCPU mmap size:       {d} bytes\n", .{sys.vcpu_mmap_size});
    try out.print("max vCPUs:            {d}\n", .{sys.checkExtension(abi.CAP.MAX_VCPUS)});
    try out.print("max memory slots:     {d}\n", .{sys.checkExtension(abi.CAP.NR_MEMSLOTS)});

    const caps = [_]struct { []const u8, u32 }{
        .{ "user memory", abi.CAP.USER_MEMORY },
        .{ "set TSS address", abi.CAP.SET_TSS_ADDR },
        .{ "extended CPUID", abi.CAP.EXT_CPUID },
        .{ "guest debug", abi.CAP.SET_GUEST_DEBUG },
        .{ "in-kernel irqchip", abi.CAP.IRQCHIP },
        .{ "xsave", abi.CAP.XSAVE },
        .{ "immediate exit", abi.CAP.IMMEDIATE_EXIT },
    };
    try out.writeAll("\ncapabilities:\n");
    for (caps) |cap| {
        try out.print("  {s: <20} {s}\n", .{ cap[0], if (sys.checkExtension(cap[1]) != 0) "yes" else "NO" });
    }

    if (sys.supportedCpuid(gpa, 128)) |entries| {
        defer gpa.free(entries);
        try out.print("\nCPUID leaves the guest may see: {d}\n", .{entries.len});
        for (entries) |e| {
            if (e.function != 0x8000_0001) continue;
            try out.print("  long mode:           {s}\n", .{if (e.edx & (1 << 29) != 0) "yes" else "NO"});
        }
    } else |e| {
        try out.print("\ncould not query supported CPUID: {t}\n", .{e});
    }
    return 0;
}

/// Turn the errors that mean "you cannot run a VM here" into something that
/// says what to do about it.
fn explainMachineError(err: *Io.Writer, e: anyerror) !void {
    switch (e) {
        error.KvmUnavailable => try err.writeAll(
            \\ladybug: /dev/kvm is not available on this host.
            \\
            \\  - Inside a VM, nested virtualisation has to be enabled on the host.
            \\  - On bare metal, check that kvm_intel or kvm_amd is loaded, and that
            \\    virtualisation is enabled in the firmware.
            \\
        ),
        error.KvmPermissionDenied => try err.writeAll(
            \\ladybug: permission denied opening /dev/kvm.
            \\
            \\  Add yourself to the kvm group and log back in:
            \\      sudo usermod -aG kvm "$USER"
            \\
        ),
        error.ApiVersionMismatch => try err.writeAll(
            "ladybug: this kernel reports a KVM API version ladybug does not speak.\n",
        ),
        error.NoUserMemoryCapability => try err.writeAll(
            "ladybug: this KVM lacks KVM_CAP_USER_MEMORY, which ladybug requires.\n",
        ),
        error.TooManyBreakpoints => try err.writeAll(
            "ladybug: x86 has only four debug registers, so at most four watchpoints.\n",
        ),
        error.MisalignedWatch => try err.writeAll(
            "ladybug: a data watchpoint must be aligned to its own length.\n",
        ),
        error.BadWatchLength => try err.writeAll(
            "ladybug: a watchpoint length must be 1, 2, 4 or 8 bytes.\n",
        ),
        else => try err.print("ladybug: {t}\n", .{e}),
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "the usage text lists every command a user can type" {
    for ([_][]const u8{ "run", "info", "disas", "snapshot" }) |name| {
        try testing.expect(std.mem.indexOf(u8, usage, name) != null);
    }
}

test "the usage text documents the run options the parser accepts" {
    for ([_][]const u8{
        "--memory",    "--mode", "--load",       "--entry",     "--stack",
        "--pt-base",   "--mmio", "--mmio-trace", "--pio-trace", "--no-serial",
        "--max-exits",
    }) |opt| {
        try testing.expect(std.mem.indexOf(u8, usage, opt) != null);
    }
}

fn cmdKvmcheck(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    var opts: ladybug.x86_kvm.Options = .{ .machine_path = "", .image_path = "" };
    var at: std.ArrayList(u64) = .empty;
    defer at.deinit(gpa);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const value = struct {
            fn f(xs: []const []const u8, j: *usize) ?[]const u8 {
                if (j.* + 1 >= xs.len) return null;
                j.* += 1;
                return xs[j.*];
            }
        }.f;
        if (std.mem.eql(u8, a, "-M") or std.mem.eql(u8, a, "--machine")) {
            opts.machine_path = value(args, &i) orelse return kvmcheckUsage(err, a);
        } else if (std.mem.eql(u8, a, "--tenths")) {
            opts.tenths = true;
        } else if (std.mem.eql(u8, a, "--to-end")) {
            opts.to_end = true;
        } else if (std.mem.eql(u8, a, "--at") or std.mem.eql(u8, a, "--max-steps")) {
            const v = value(args, &i) orelse return kvmcheckUsage(err, a);
            const n = std.fmt.parseInt(u64, v, 0) catch return kvmcheckUsage(err, v);
            if (a[2] == 'a') try at.append(gpa, n) else opts.max_steps = n;
        } else if (std.mem.eql(u8, a, "--snapshot-out")) {
            opts.snapshot_out = value(args, &i) orelse return kvmcheckUsage(err, a);
        } else if (std.mem.eql(u8, a, "-v") or std.mem.eql(u8, a, "--verbose")) {
            opts.verbose = true;
        } else if ((a.len > 1 and a[0] == '-') or opts.image_path.len > 0) {
            return kvmcheckUsage(err, a);
        } else opts.image_path = a;
    }
    if (opts.machine_path.len == 0 or opts.image_path.len == 0 or (at.items.len == 0 and !opts.tenths) or
        (opts.snapshot_out.len > 0 and at.items.len == 0)) return kvmcheckUsage(err, "");
    opts.at = at.items;
    const res = ladybug.x86_kvm.run(gpa, io, opts, out) catch |e| {
        try err.print("ladybug: kvmcheck: {t}\n", .{e});
        return EXIT_SETUP;
    };
    if (opts.snapshot_out.len > 0) {
        if (res.snapshot_written) return 0;
        // The guest halted (or ran out of --max-steps) before the step,
        // which the run has said.
        try err.print("ladybug: kvmcheck: '{s}' not written\n", .{opts.snapshot_out});
        return EXIT_GUEST_FAULT;
    }
    const a = res.adopted;
    try out.print("{s}: {d} steps, {d} sessions, {d} differ; taken from KVM: {d} undefined flags, {d} timestamps, {d} CPUID, {d} BSF/BSR of zero, {d} SYSCALL flags, {d} SYSRET SS, {d} IST SS, {d} double-shift results, {d} FPU states\n", .{
        opts.image_path, res.steps, res.sessions, res.failures, a.undefined_flags, a.timestamp, a.cpuid, a.bsf_zero, a.syscall_flags, a.sysret_ss, a.ist_ss, a.shift_result, a.fpu,
    });
    return if (res.failures == 0) 0 else EXIT_GUEST_FAULT;
}

fn kvmcheckUsage(err: *Io.Writer, arg: []const u8) !u8 {
    if (arg.len > 0) try err.print("ladybug: kvmcheck: '{s}'\n", .{arg});
    try err.writeAll("usage: ladybug kvmcheck -M MACHINE IMAGE (--tenths [--to-end] | --at N [--at N]...) [--snapshot-out FILE] [--max-steps N] [-v]\n");
    return 2;
}
