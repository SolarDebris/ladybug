//! `ladybug` -- command-line front end.

const std = @import("std");
const Io = std.Io;
const ladybug = @import("ladybug");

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
    \\  info            report what this host's KVM supports
    \\  disas <file>    disassemble a file without running it
    \\  snapshot <file> describe a snapshot                     (not yet built)
    \\
    \\  -h, --help      show this message
    \\  -V, --version   show the version
    \\
    \\emu options:
    \\  -M, --machine FILE     the machine description (required)
    \\      --plugin FILE      load a peripheral plugin; may be repeated
    \\  -t, --trace            one line per instruction, on stderr
    \\      --max-insns N      stop after N instructions
    \\      --input FILE       bytes for the fuzz input stream
    \\
    \\disas options:
    \\      --arch ARCH        armv7m (Thumb-2)                  [default: armv7m]
    \\      --base ADDR        address of a flat file's first byte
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

/// Exit status for a command that exists but is not built yet. Distinct from
/// 1 (the guest or the tool failed) and 2 (bad usage).
const EXIT_UNIMPLEMENTED: u8 = 3;

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const args = try init.minimal.args.toSlice(gpa);
    const io = init.io;

    var out_buf: [4096]u8 = undefined;
    var out_file: Io.File.Writer = .init(.stdout(), io, &out_buf);
    const out = &out_file.interface;

    var err_buf: [4096]u8 = undefined;
    var err_file: Io.File.Writer = .init(.stderr(), io, &err_buf);
    const err = &err_file.interface;

    const code = dispatch(gpa, io, args, out, err) catch |e| blk: {
        err.print("ladybug: {t}\n", .{e}) catch {};
        break :blk @as(u8, 1);
    };

    out.flush() catch {};
    err.flush() catch {};
    std.process.exit(code);
}

fn dispatch(
    gpa: std.mem.Allocator,
    io: std.Io,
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
        .run => cmdRun(gpa, io, rest, out, err),
        .info => cmdInfo(gpa, out, err),
        .snapshot => cmdSnapshot(gpa, io, rest, out, err),
        .disas => cmdDisas(gpa, io, rest, out, err),
        .emu => cmdEmu(gpa, io, rest, out, err),
    };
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
    try err.print("ladybug: {s}", .{cli.explain(e)});
    if (diag.arg.len > 0) try err.print(": '{s}'", .{diag.arg});
    if (diag.value.len > 0) try err.print(" '{s}'", .{diag.value});
    try err.print("\n\n{s}", .{usage});
    return 2;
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

    var image = loader.loadFileFor(gpa, io, opts.image, opts.base, .arm) catch |e| {
        try err.print("ladybug: cannot read '{s}': {t}\n", .{ opts.image, e });
        return 1;
    };
    defer image.deinit();

    const armv7m = ladybug.armv7m;
    for (image.segments) |seg| {
        // An ELF's data segments are not code; a flat file is all code.
        if (image.format != .flat and !seg.executable) continue;
        try armv7m.disas.listing(out, seg.data, @truncate(seg.addr));
    }
    return 0;
}

fn cmdEmu(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    const emu = ladybug.emu;
    const armv7m = ladybug.armv7m;

    var diag = cli.Diagnostic{};
    const opts = cli.parseEmu(args, &diag) catch |e| return usageError(err, e, diag);

    // The machine description. It owns every name the system borrows, so it
    // is declared first and freed last.
    const text = Io.Dir.cwd().readFileAlloc(io, opts.machine, gpa, .limited(1 << 20)) catch |e| {
        try err.print("ladybug: cannot read machine file '{s}': {t}\n", .{ opts.machine, e });
        return 1;
    };
    var mdiag = emu.machine_file.Diagnostic{};
    var desc = emu.machine_file.parse(gpa, text, &mdiag) catch |e| {
        try err.print("ladybug: {s}: {t}", .{ opts.machine, e });
        if (mdiag.fieldName().len > 0) try err.print(" at '{s}'", .{mdiag.fieldName()});
        try err.writeByte('\n');
        return 1;
    };
    defer desc.deinit();

    if (!std.mem.eql(u8, desc.arch, "armv7m")) {
        try err.print("ladybug: {s}: architecture '{s}' is not supported yet (armv7m is)\n", .{ opts.machine, desc.arch });
        return 1;
    }
    const flash = desc.flashRegion() orelse {
        try err.print("ladybug: {s}: no flash region to load a flat image into\n", .{opts.machine});
        return 1;
    };

    // Plugins named without a path are looked for next to the binary (where
    // `zig build` installs them, zig-out/lib), then next to the machine file.
    const exe_dir = std.process.executableDirPathAlloc(io, gpa) catch ".";
    const lib_dir = try std.fs.path.join(gpa, &.{ exe_dir, "..", "lib" });
    const machine_dir = std.fs.path.dirname(opts.machine) orelse ".";

    var sdiag = emu.system.Diagnostic{};
    const sys = emu.system.System.create(gpa, &desc, .{
        .plugin_paths = opts.plugins(),
        .search_dirs = &.{ lib_dir, exe_dir, machine_dir },
        .machine_dir = machine_dir,
        .console = out,
        .log_out = err,
    }, &sdiag) catch |e| {
        try err.print("ladybug: {t}", .{e});
        if (sdiag.subjectText().len > 0) try err.print(" ({s})", .{sdiag.subjectText()});
        switch (e) {
            error.PluginLoadFailed => {
                if (sdiag.plugin.plugin_abi != 0 and sdiag.plugin.plugin_abi != emu.plugin.ABI_VERSION) {
                    try err.print(": built for plugin ABI {d}, ladybug speaks {d}", .{ sdiag.plugin.plugin_abi, emu.plugin.ABI_VERSION });
                } else if (sdiag.plugin.text().len > 0) {
                    try err.print(": {s}", .{sdiag.plugin.text()});
                }
            },
            error.PluginNotFound => try err.print(": pass it with --plugin, or put lib<name>.so in {s}", .{lib_dir}),
            else => {},
        }
        try err.writeByte('\n');
        return 1;
    };
    defer sys.destroy();

    const cpu = armv7m.Cpu.create(gpa, &sys.space, .{
        .vector_table = @truncate(desc.vector_table),
        .num_irq = desc.nvic_irqs orelse 64,
        .prio_bits = @intCast(desc.nvic_prio_bits orelse 8),
        .console = out,
    }) catch |e| {
        try err.print("ladybug: cannot map the Cortex-M system control space: {t}\n", .{e});
        return 1;
    };
    defer cpu.destroy(gpa);
    sys.irq = cpu.irqSink();

    // The firmware: ELF segments at their physical addresses, or a flat image
    // at the start of flash.
    var image = loader.loadFileFor(gpa, io, opts.image, flash.base, .arm) catch |e| {
        try err.print("ladybug: cannot load '{s}': {t}\n", .{ opts.image, e });
        return 1;
    };
    defer image.deinit();
    for (image.segments) |seg| {
        sys.space.writeBytes(seg.addr, seg.data) catch |e| {
            try err.print("ladybug: '{s}': segment at 0x{x:0>8} ({d} bytes) is not in the machine's memory: {t}\n", .{ opts.image, seg.addr, seg.data.len, e });
            return 1;
        };
        if (seg.zero_len > 0) {
            const zeros = try gpa.alloc(u8, std.math.cast(usize, seg.zero_len) orelse return error.OutOfMemory);
            @memset(zeros, 0);
            sys.space.writeBytes(seg.addr + seg.data.len, zeros) catch |e| {
                try err.print("ladybug: '{s}': .bss at 0x{x:0>8} is not in the machine's memory: {t}\n", .{ opts.image, seg.addr + seg.data.len, e });
                return 1;
            };
        }
    }

    if (opts.input.len > 0) {
        const input = Io.Dir.cwd().readFileAlloc(io, opts.input, gpa, .limited(1 << 30)) catch |e| {
            try err.print("ladybug: cannot read input '{s}': {t}\n", .{ opts.input, e });
            return 1;
        };
        sys.space.input.reset(input);
    }

    var engine = emu.engine.Engine(armv7m.Cpu).init(gpa, cpu, &sys.space);
    defer engine.deinit();
    if (opts.trace) engine.trace_out = err;
    engine.on_block = .{ .ctx = sys, .func = onBlock };
    sys.setClock(&engine.env.retired);

    const stop = cpu.reset() orelse try engine.run(opts.max_insns);

    // Guest output first, so it cannot land after the summary.
    out.flush() catch {};
    try err.writeAll("stop: ");
    try stop.describe(err);
    try err.writeByte('\n');
    return if (stop.isFault()) 1 else 0;
}

fn onBlock(ctx: ?*anyopaque, pc: u64) void {
    const sys: *ladybug.emu.system.System = @ptrCast(@alignCast(ctx.?));
    sys.onBlock(pc);
}

fn cmdSnapshot(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
    if (args.len != 1) {
        try err.writeAll("ladybug: usage: ladybug snapshot <file>\n");
        return 2;
    }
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
    try out.print("\nmemory regions ({d} MiB total):\n", .{snap.memorySize() >> 20});
    for (snap.regions) |r| {
        try out.print("  0x{x:0>12}  {d} MiB\n", .{ r.addr, r.bytes.len >> 20 });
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

fn cmdInfo(gpa: std.mem.Allocator, out: *Io.Writer, err: *Io.Writer) !u8 {
    var sys = kvm.Kvm.open() catch |e| {
        try explainMachineError(err, e);
        return 1;
    };
    defer sys.deinit();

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
