//! `ladybug` -- command-line front end.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const ladybug = @import("ladybug");
const hostprof = @import("frontend/hostprof.zig");

const cli = ladybug.cli;
const loader = ladybug.loader;

const usage =
    \\ladybug -- a firmware emulator (and an x86 KVM hypervisor) for reverse engineering
    \\and security research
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
    \\  unpack FILE -o DIR [--json]
    \\                  what an update file or flash image holds (vendor
    \\                  headers, partitions, archives, filesystems), written
    \\                  into DIR, recursively (`ladybug unpack --help`)
    \\  mcp            an MCP server on stdio: one machine per session, to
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
    \\  link FILE [--json] [--max-time T]
    \\                  run the machines a link file names on one clock,
    \\                  joined by UARTs (`ladybug link --help`, docs/link.md)
    \\  ci [--config ladybug-ci.json] [--base OLD | --base-ref REF]
    \\                  a firmware project's checks, and bdiff against a
    \\                  pull request's base, as Markdown (a GitHub step
    \\                  summary, a PR comment) and JSON (docs/ci.md)
    \\
    \\  -h, --help      show this message
    \\  -V, --version   show the version
    \\
++ "\n" ++ cli.options_usage ++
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
        .run => if (ladybug.host.is_linux) ladybug.kvm_cli.cmdRun(gpa, io, rest, out, err, usage) else ladybug.kvm_cli.kvmOnly(err),
        .info => if (ladybug.host.is_linux) ladybug.kvm_cli.cmdInfo(gpa, rest, out, err) else ladybug.kvm_cli.kvmOnly(err),
        .snapshot => cmdSnapshot(gpa, io, rest, out, err),
        .trace => cmdTrace(gpa, io, rest, out, err),
        .disas => cmdDisas(gpa, io, rest, out, err),
        .emu => ladybug.emu_run.command(gpa, io, rest, out, err, usage),
        .fuzz => @import("fuzz/fuzz_cli.zig").run(gpa, io, rest, out, err),
        .inspect => ladybug.inspect.run(gpa, io, rest, out, err),
        .scaffold => ladybug.scaffold.run(gpa, io, rest, out, err),
        .identify => ladybug.identify.run(gpa, io, rest, out, err),
        .triage => ladybug.triage.run(gpa, io, rest, out, err),
        .unpack => ladybug.unpack.run(gpa, io, rest, out, err),
        // A linked set of machines on one clock (PLAN.md M33 FT-12).
        .link => ladybug.link_cli.run(gpa, io, rest, out, err),
        .kvmcheck => if (ladybug.host.is_linux) ladybug.kvm_cli.cmdKvmcheck(gpa, io, rest, out, err) else ladybug.kvm_cli.kvmOnly(err),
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
    return disasTo(gpa, io, opts, out, err);
}

/// The listing of each code segment; an ELF's symbols as labels
/// (src/frontend/disas_labels.zig), and under `--json` JSON lines, one per
/// instruction (`ladybug.disas/1`), from the listing the disassemblers
/// print.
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
    const DisasLabels = ladybug.disas_labels;
    var labels: DisasLabels.Labels = .{};
    defer labels.deinit(gpa);
    if (opts.labels and image.format != .flat) labels = try DisasLabels.Labels.fromImage(gpa, image, elf_arch == .arm);

    for (image.segments) |seg| {
        // An ELF's data segments are not code; a flat file is all code.
        if (image.format != .flat and !seg.executable) continue;
        const here = labels.within(seg.addr, seg.addr + seg.data.len);
        if (!opts.json and here.items.len == 0) {
            try disasSegment(opts, out, seg);
            continue;
        }
        var listing: Io.Writer.Allocating = .init(gpa);
        defer listing.deinit();
        try disasSegment(opts, &listing.writer, seg);
        try DisasLabels.annotate(out, listing.written(), here, opts.json);
    }
    return 0;
}

fn disasSegment(opts: cli.DisasOptions, out: *Io.Writer, seg: loader.Segment) !void {
    const arm_m = ladybug.arm_m;
    switch (opts.arch) {
        .armv8a => return ladybug.arm.a64.disas.listing(out, seg.data, seg.addr),
        .mips32r2, .mips32r2el => return ladybug.mips.disas.listing(out, seg.data, @truncate(seg.addr), if (opts.arch == .mips32r2) .big else .little),
        .rv32imac => return ladybug.riscv.disas.listing(out, seg.data, @truncate(seg.addr)),
        .rv64imac => return ladybug.riscv.disas.listing64(out, seg.data, seg.addr),
        .rv32gc, .rv64gc => {
            const d = ladybug.riscv.disas;
            const ext: d.Ext = .{ .f = true, .d = true, .zba = true, .zbb = true, .zbc = true, .zbs = true, .zicond = true };
            if (opts.arch == .rv32gc) return d.listingExt(32, ext, out, seg.data, seg.addr);
            return d.listingExt(64, ext, out, seg.data, seg.addr);
        },
        .xtensa_dc233c => return ladybug.xtensa.disas.listing(ladybug.xtensa.config.dc233c, out, seg.data, @truncate(seg.addr)),
        .xtensa_lx106 => return ladybug.xtensa.disas.listing(ladybug.xtensa.config.lx106, out, seg.data, @truncate(seg.addr)),
        .xtensa_esp32 => return ladybug.xtensa.disas.listing(ladybug.xtensa.config.esp32, out, seg.data, @truncate(seg.addr)),
        .xtensa_esp32s3 => return ladybug.xtensa.disas.listing(ladybug.xtensa.config.esp32s3, out, seg.data, @truncate(seg.addr)),
        .x86_16, .x86_32, .x86_64 => {
            const x86 = ladybug.x86;
            const mode: x86.decode.Mode = switch (opts.arch) {
                .x86_16 => .m16,
                .x86_32 => .m32,
                else => .m64,
            };
            if (opts.stride != 0) return x86.disas.listingStride(out, seg.data, seg.addr, mode, opts.stride);
            return x86.disas.listing(out, seg.data, seg.addr, mode);
        },
        .armv7m, .armv7em, .armv6m, .armv8m_base, .armv8m_main, .armv81m_main => {
            const profile: arm_m.decode.Profile = switch (opts.arch) {
                .armv7m => .v7m,
                .armv7em => .v7em,
                .armv6m => .v6m,
                .armv8m_base => .v8m_base,
                .armv8m_main => .v8m_main,
                else => .v81m_main,
            };
            return arm_m.disas.listingFor(out, profile, seg.data, @truncate(seg.addr));
        },
    }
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
    return ladybug.kvm_cli.cmdSnapshotKvm(gpa, io, args, out, err);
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
