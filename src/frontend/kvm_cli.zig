//! The KVM commands (`ladybug run`, `info`, `snapshot FILE` of a KVM
//! snapshot, `kvmcheck`): each one function over the library, moved out of
//! main.zig's dispatch (PLAN.md M32 ST-14). The machine they drive is
//! src/kvm/.

const std = @import("std");
const Io = std.Io;
const ladybug = @import("../root.zig");
const kvm_debugger = ladybug.kvm_debugger;

const cli = ladybug.cli;
const loader = ladybug.loader;
const machine = ladybug.machine;
const kvm = ladybug.kvm;
const abi = kvm.abi;
const AgentJson = ladybug.agent_json;

const EXIT_GUEST_FAULT: u8 = 1;
const EXIT_SETUP: u8 = 3;

pub fn kvmOnly(err: *Io.Writer) !u8 {
    try err.writeAll("ladybug: this command runs a guest under KVM, which needs a Linux host; `emu`, `fuzz` and the static tools work here\n");
    return 3;
}

pub fn cmdRun(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
    usage: []const u8,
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
        break :blk try kvm_debugger.repl(&m, gpa, io, first, err) orelse {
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

/// `ladybug snapshot FILE` of a KVM snapshot: what is in it.
pub fn cmdSnapshotKvm(
    gpa: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    out: *Io.Writer,
    err: *Io.Writer,
) !u8 {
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

pub fn cmdInfo(gpa: std.mem.Allocator, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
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

pub fn cmdKvmcheck(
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
