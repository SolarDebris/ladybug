//! The machine: memory, a vCPU, and the loop that runs it.
//!
//! Handles the exits that mean "the guest stopped" -- `hlt`, a triple fault, a
//! failed entry, KVM giving up -- and the ones that mean "the guest touched a
//! device": port I/O and MMIO, which are answered and then resumed.

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;

const kvm = @import("kvm.zig");
const abi = kvm.abi;
const arch = @import("arch/x86_64.zig");
const loader = @import("loader.zig");
const devices = @import("devices.zig");
const GuestMemory = @import("mem.zig").GuestMemory;
const Signal = devices.Signal;

const log = std.log.scoped(.ladybug);

/// Set by the SIGINT handler so a runaway guest can be stopped with Ctrl-C.
var interrupt_flag = std.atomic.Value(bool).init(false);

fn onSigint(_: posix.SIG) callconv(.c) void {
    interrupt_flag.store(true, .seq_cst);
}

/// Make Ctrl-C stop the guest instead of killing ladybug.
pub fn installInterruptHandler() void {
    const act = posix.Sigaction{
        .handler = .{ .handler = onSigint },
        .mask = std.mem.zeroes(posix.sigset_t),
        .flags = 0,
    };
    posix.sigaction(.INT, &act, null);
}

pub fn interrupted() bool {
    return interrupt_flag.load(.seq_cst);
}

pub fn clearInterrupt() void {
    interrupt_flag.store(false, .seq_cst);
}

/// Where the kernel puts the structures it needs on Intel hosts without
/// unrestricted guest mode. Above any plausible small-VM RAM size, because
/// they must not overlap guest memory.
const KERNEL_TSS_ADDR: u64 = 0xfffb_d000;
const KERNEL_IDENTITY_MAP_ADDR: u64 = 0xfffb_c000;

pub const Config = struct {
    mem_size: usize = 64 << 20,
    mode: arch.CpuMode = .long,
    /// Where a flat image goes. Null means the mode's default.
    load_addr: ?u64 = null,
    /// Where execution starts. Null means the image's entry point.
    entry: ?u64 = null,
    stack: ?u64 = null,
    layout: arch.BootLayout = .{},
    /// Create the in-kernel PIC/IOAPIC and PIT. Off by default, so that `hlt`
    /// comes back as an exit instead of blocking the vCPU in the kernel.
    irqchip: bool = false,

    /// Attach a 16550A at 0x3f8.
    serial: bool = true,
    /// Attach the bochs-style debug console at 0xe9.
    debugcon: bool = true,
    /// Attach ladybug's control port at 0xf0.
    ctrl_port: bool = true,

    /// Where the guest's own output goes: the serial port and debug console.
    guest_out: ?*std.Io.Writer = null,
    /// Where ladybug's traces and register dumps go. Kept separate so that
    /// redirecting stdout captures the guest and nothing else.
    trace_out: ?*std.Io.Writer = null,

    /// Log every port I/O access.
    pio_trace: bool = false,
    /// Log every MMIO access.
    mmio_trace: bool = false,
    /// Keep every MMIO access for the end-of-run report.
    mmio_record: bool = false,
    /// Stop after this many VM exits. Zero means no limit.
    ///
    /// Not yet exposed on the command line: it is checked between exits, and
    /// every exit M1 recognises ends the run, so it cannot fire until M2 makes
    /// the loop continue across device exits. Note that it bounds *exits*, not
    /// time -- a guest spinning in `jmp $` produces none, and is stopped by
    /// Ctrl-C (which makes KVM_RUN return EINTR) or by single-stepping in M3.
    max_exits: u64 = 0,
};

/// Why the guest stopped.
pub const StopReason = union(enum) {
    /// The guest executed `hlt`.
    halted,
    /// The guest asked to shut down; payload is the status.
    shutdown: u32,
    /// A triple fault, or anything else that resets the processor. With no IDT
    /// installed, this is what an unhandled exception looks like.
    triple_fault,
    /// Ctrl-C, or a signal during `KVM_RUN`.
    interrupted,
    /// `max_exits` was reached.
    limit_reached,
    /// KVM could not enter the guest at all.
    entry_failure: struct { reason: u64, cpu: u32 },
    /// KVM hit something it could not emulate.
    internal_error: u32,
    /// An exit ladybug does not handle yet.
    unhandled: abi.Exit,

    /// Process exit status to report for this stop.
    pub fn exitCode(self: StopReason) u8 {
        return switch (self) {
            .halted => 0,
            .shutdown => |status| std.math.lossyCast(u8, status),
            .triple_fault, .entry_failure, .internal_error, .unhandled => 1,
            .interrupted, .limit_reached => 0,
        };
    }

    pub fn describe(self: StopReason, w: *std.Io.Writer) !void {
        switch (self) {
            .halted => try w.writeAll("guest halted"),
            .shutdown => |status| try w.print("guest exited with status {d}", .{status}),
            .triple_fault => try w.writeAll("triple fault (unhandled exception, no IDT)"),
            .interrupted => try w.writeAll("interrupted"),
            .limit_reached => try w.writeAll("execution limit reached"),
            .entry_failure => |f| try w.print(
                "KVM could not enter the guest (hardware reason {x}, cpu {d}). " ++
                    "The guest state is usually inconsistent: check the mode, CR0/CR4/EFER " ++
                    "and the segment setup.",
                .{ f.reason, f.cpu },
            ),
            .internal_error => |suberror| try w.print(
                "KVM internal error, suberror {d} (often an instruction KVM cannot emulate)",
                .{suberror},
            ),
            .unhandled => |reason| try w.print(
                "unhandled exit {s} ({d}) -- not implemented until a later milestone",
                .{ reason.name(), @intFromEnum(reason) },
            ),
        }
    }
};

pub const Stats = struct {
    exits: u64 = 0,
    pio_exits: u64 = 0,
    mmio_exits: u64 = 0,
};

pub const Machine = struct {
    gpa: Allocator,
    kvm_sys: kvm.Kvm,
    vm: kvm.Vm,
    vcpu: kvm.VCpu,
    memory: GuestMemory,
    pio: devices.PioBus,
    mmio: devices.MmioBus,
    cfg: Config,
    stats: Stats = .{},

    pub fn init(gpa: Allocator, cfg: Config) !Machine {
        var sys = try kvm.Kvm.open();
        errdefer sys.deinit();

        if (sys.checkExtension(abi.CAP.USER_MEMORY) == 0) return error.NoUserMemoryCapability;

        var vm = try sys.createVm();
        errdefer vm.deinit();

        // Both of these must be set before the first vCPU exists, and must live
        // outside guest RAM. Older Intel parts without unrestricted guest mode
        // need them; newer ones ignore them, so a failure here is not fatal.
        vm.setIdentityMapAddr(KERNEL_IDENTITY_MAP_ADDR) catch {};
        vm.setTssAddr(KERNEL_TSS_ADDR) catch {};

        if (cfg.irqchip) {
            try vm.createIrqchip();
            try vm.createPit2();
        }

        var memory = try GuestMemory.init(gpa, cfg.mem_size);
        errdefer memory.deinit();

        for (memory.regions) |region| {
            try vm.setUserMemoryRegion(
                region.slot,
                region.guest_phys_addr,
                region.host.len,
                region.hostAddr(),
                0,
            );
        }

        var vcpu = try vm.createVcpu(0);
        errdefer vcpu.deinit();

        // Without this the guest sees no CPUID at all and any feature probe
        // fails. Not fatal if the host will not tell us.
        if (sys.checkExtension(abi.CAP.EXT_CPUID) != 0) {
            if (sys.supportedCpuid(gpa, 128)) |entries| {
                defer gpa.free(entries);
                vcpu.setCpuid2(gpa, entries) catch |e| {
                    log.warn("could not set guest CPUID: {t}", .{e});
                };
            } else |e| {
                log.warn("could not query host CPUID: {t}", .{e});
            }
        }

        var pio = devices.PioBus.init(gpa);
        errdefer pio.deinit();
        pio.trace = cfg.pio_trace;
        pio.trace_out = cfg.trace_out;

        if (cfg.serial) {
            try pio.register(
                devices.serial.COM1_BASE,
                devices.serial.NUM_REGS,
                .{ .serial = devices.Serial.init(cfg.guest_out) },
            );
        }
        if (cfg.debugcon) {
            try pio.register(devices.debug.PORT_DEBUGCON, 1, .{ .debugcon = .{ .out = cfg.guest_out } });
        }
        // The exit port is not optional: without it a guest has no way to stop
        // with a status, only to `hlt`.
        try pio.register(devices.debug.PORT_DEBUG_EXIT, 1, .{ .debug_exit = .{} });
        if (cfg.ctrl_port) {
            try pio.register(devices.debug.PORT_CTRL, 1, .{ .ctrl = .{} });
        }

        var mmio = devices.MmioBus.init(gpa);
        errdefer mmio.deinit();
        mmio.trace = cfg.mmio_trace;
        mmio.trace_out = cfg.trace_out;
        mmio.record = cfg.mmio_record;

        var self = Machine{
            .gpa = gpa,
            .kvm_sys = sys,
            .vm = vm,
            .vcpu = vcpu,
            .memory = memory,
            .pio = pio,
            .mmio = mmio,
            .cfg = cfg,
        };
        try self.resetCpu();
        return self;
    }

    pub fn deinit(self: *Machine) void {
        self.pio.deinit();
        self.mmio.deinit();
        self.vcpu.deinit();
        self.memory.deinit();
        self.vm.deinit();
        self.kvm_sys.deinit();
        self.* = undefined;
    }

    /// Declare a span of the physical address space that is not RAM. The
    /// machine takes ownership of any backing store in `policy`.
    pub fn addMmioRegion(
        self: *Machine,
        base: u64,
        len: u64,
        name: []const u8,
        policy: devices.MmioPolicy,
    ) !void {
        try self.mmio.addRegion(base, len, name, policy);
    }

    /// Put the vCPU into the configured mode with a clean register file.
    pub fn resetCpu(self: *Machine) !void {
        var sregs = try self.vcpu.getSregs();
        var regs = std.mem.zeroes(abi.kvm_regs);
        regs.rflags = arch.RFLAGS_RESERVED1;

        switch (self.cfg.mode) {
            .real => {
                const split = arch.setupRealMode(&sregs, 0);
                regs.rip = split[1];
            },
            .protected => try arch.setupProtectedMode(&self.memory, &sregs, self.cfg.layout),
            .long => try arch.setupLongMode(&self.memory, &sregs, self.cfg.layout),
        }
        regs.rsp = self.cfg.stack orelse self.cfg.layout.stack_addr;

        try self.vcpu.setSregs(sregs);
        try self.vcpu.setRegs(regs);

        // Fast strings. Harmless if the kernel declines.
        _ = self.vcpu.setMsrs(self.gpa, &.{.{
            .index = arch.MSR_IA32_MISC_ENABLE,
            .reserved = 0,
            .data = arch.MSR_IA32_MISC_ENABLE_FAST_STRING,
        }}) catch {};
    }

    /// Write an image into guest RAM and point the vCPU at it.
    pub fn load(self: *Machine, image: loader.Image) !void {
        for (image.segments) |seg| {
            const span = seg.data.len + seg.zero_len;
            if (self.overlapsReserved(seg.addr, span)) {
                log.warn(
                    "image segment at 0x{x} overlaps the boot structures ladybug placed at " ++
                        "0x{x}..0x{x}; move them with --gdt-addr / --pt-base",
                    .{
                        seg.addr,
                        self.cfg.layout.gdt_addr,
                        self.cfg.layout.page_table_base + self.cfg.layout.pageTableBytes(),
                    },
                );
            }
        }
        try image.loadInto(&self.memory);
        try self.setEntry(self.cfg.entry orelse image.entry);
    }

    fn overlapsReserved(self: Machine, addr: u64, len: u64) bool {
        const l = self.cfg.layout;
        const ranges: []const [2]u64 = switch (self.cfg.mode) {
            .real => &.{},
            .protected => &.{.{ l.gdt_addr, 32 }},
            .long => &.{ .{ l.gdt_addr, 32 }, .{ l.page_table_base, l.pageTableBytes() } },
        };
        for (ranges) |r| {
            if (addr < r[0] + r[1] and r[0] < addr + len) return true;
        }
        return false;
    }

    /// Set the instruction pointer, rebuilding the real-mode segment if needed.
    pub fn setEntry(self: *Machine, entry: u64) !void {
        var regs = try self.vcpu.getRegs();
        if (self.cfg.mode == .real) {
            var sregs = try self.vcpu.getSregs();
            const split = arch.setupRealMode(&sregs, entry);
            try self.vcpu.setSregs(sregs);
            regs.rip = split[1];
        } else {
            regs.rip = entry;
        }
        try self.vcpu.setRegs(regs);
    }

    pub fn getRegs(self: Machine) !abi.kvm_regs {
        return self.vcpu.getRegs();
    }

    pub fn getSregs(self: Machine) !abi.kvm_sregs {
        return self.vcpu.getSregs();
    }

    /// Operand width the vCPU is running at right now, from CR0/EFER/CS. The
    /// guest may have switched modes since it started.
    pub fn currentBits(self: Machine) !u32 {
        const s = try self.vcpu.getSregs();
        if (s.efer & arch.EFER_LMA != 0 and s.cs.l == 1) return 64;
        if (s.cr0 & arch.CR0_PE != 0) return if (s.cs.db == 1) 32 else 16;
        return 16;
    }

    /// Linear address of the current instruction (`cs.base + rip`).
    pub fn linearRip(self: Machine, r: abi.kvm_regs) !u64 {
        const s = try self.vcpu.getSregs();
        return s.cs.base +% r.rip;
    }

    /// Run until something stops the guest.
    ///
    /// Does not clear the interrupt flag on entry: a Ctrl-C that lands between
    /// installing the handler and getting here is a request to stop, and
    /// swallowing it would leave the user pressing a key that does nothing. A
    /// caller that wants to resume after an interrupt calls `clearInterrupt`
    /// itself, which is what the debugger will do in M4.
    pub fn run(self: *Machine) !StopReason {
        while (true) {
            if (interrupted()) return .interrupted;
            if (self.cfg.max_exits != 0 and self.stats.exits >= self.cfg.max_exits) {
                return .limit_reached;
            }

            try self.vcpu.enter();
            self.stats.exits += 1;

            switch (self.vcpu.exitReason()) {
                .io => {
                    self.stats.pio_exits += 1;
                    if (try self.handleIo()) |stop| return stop;
                },
                .mmio => {
                    self.stats.mmio_exits += 1;
                    try self.handleMmio();
                },
                .hlt => return .halted,
                .shutdown => return .triple_fault,
                .intr => return .interrupted,
                .system_event => {
                    const ev = self.vcpu.systemEvent();
                    return switch (ev.type) {
                        abi.SYSTEM_EVENT_SHUTDOWN => .{ .shutdown = 0 },
                        abi.SYSTEM_EVENT_RESET => .triple_fault,
                        else => .{ .internal_error = ev.type },
                    };
                },
                .fail_entry => {
                    const f = self.vcpu.failEntry();
                    return .{ .entry_failure = .{
                        .reason = f.hardware_entry_failure_reason,
                        .cpu = f.cpu,
                    } };
                },
                .internal_error => return .{ .internal_error = self.vcpu.internalError().suberror },
                else => |reason| return .{ .unhandled = reason },
            }
        }
    }

    /// Answer a port I/O exit. Returns a stop reason if a device asked for one.
    fn handleIo(self: *Machine) !?StopReason {
        const exit = self.vcpu.ioExit();
        const size: usize = exit.size;
        const count: usize = exit.count;
        if (size == 0 or count == 0) return null;

        const buf = try self.vcpu.ioData(exit);
        if (exit.direction == abi.IO_OUT) {
            // A string OUT repeats the same port with successive chunks.
            var stop: ?StopReason = null;
            for (0..count) |i| {
                const chunk = buf[i * size ..][0..size];
                if (self.pio.write(exit.port, chunk)) |signal| {
                    if (try self.handleSignal(signal)) |s| stop = s;
                }
            }
            return stop;
        }

        for (0..count) |i| {
            self.pio.read(exit.port, buf[i * size ..][0..size]);
        }
        return null;
    }

    /// Answer an MMIO exit, handing back the bytes a read produced.
    fn handleMmio(self: *Machine) !void {
        const exit = self.vcpu.mmioExit();
        // RIP makes a trace far more useful; a failure to read it is not worth
        // aborting the run over.
        const rip = if (self.vcpu.getRegs()) |r| r.rip else |_| 0;

        const out = self.mmio.dispatch(exit.phys_addr, exit.len, exit.is_write != 0, &exit.data, rip);
        if (exit.is_write == 0) {
            self.vcpu.setMmioData(out[0..@min(exit.len, 8)]);
        }
    }

    fn handleSignal(self: *Machine, signal: Signal) !?StopReason {
        switch (signal) {
            .shutdown => |status| return .{ .shutdown = status },
            .dump_regs => {
                if (self.cfg.trace_out) |w| {
                    try self.writeRegisters(w);
                    w.flush() catch {};
                }
                return null;
            },
            .set_trace => |on| {
                log.warn(
                    "the guest asked to turn instruction tracing {s} through the control port, " ++
                        "but tracing arrives in M3",
                    .{if (on) "on" else "off"},
                );
                return null;
            },
            .breakpoint => {
                log.warn(
                    "the guest asked to break in through the control port, " ++
                        "but the debugger arrives in M4",
                    .{},
                );
                return null;
            },
        }
    }

    /// Flush anything a device has buffered. Call before reporting a stop, or
    /// the guest's last line of output appears after ladybug's summary.
    pub fn flushDevices(self: *Machine) void {
        for (self.pio.entries.items) |*e| {
            switch (e.device) {
                .serial => |*dev| dev.flush(),
                else => {},
            }
        }
    }

    /// True if any device failed to write the guest's output, so the caller
    /// can say so rather than leaving the user wondering what was lost.
    pub fn outputFailed(self: *Machine) bool {
        for (self.pio.entries.items) |*e| {
            switch (e.device) {
                .serial => |*dev| if (dev.write_failed) return true,
                .debugcon => |*dev| if (dev.write_failed) return true,
                else => {},
            }
        }
        return false;
    }

    /// The register file, the way a debugger prints it.
    pub fn writeRegisters(self: Machine, w: *std.Io.Writer) !void {
        const r = try self.vcpu.getRegs();
        const s = try self.vcpu.getSregs();
        var flag_buf: [arch.RFLAGS_BUF_LEN]u8 = undefined;

        try w.print("rax {x:0>16}  rbx {x:0>16}  rcx {x:0>16}  rdx {x:0>16}\n", .{ r.rax, r.rbx, r.rcx, r.rdx });
        try w.print("rsi {x:0>16}  rdi {x:0>16}  rsp {x:0>16}  rbp {x:0>16}\n", .{ r.rsi, r.rdi, r.rsp, r.rbp });
        try w.print("r8  {x:0>16}  r9  {x:0>16}  r10 {x:0>16}  r11 {x:0>16}\n", .{ r.r8, r.r9, r.r10, r.r11 });
        try w.print("r12 {x:0>16}  r13 {x:0>16}  r14 {x:0>16}  r15 {x:0>16}\n", .{ r.r12, r.r13, r.r14, r.r15 });
        try w.print("rip {x:0>16}  rflags {x:0>8} {s}\n", .{ r.rip, r.rflags, arch.formatRflags(r.rflags, &flag_buf) });
        try w.print("cs {x:0>4} ds {x:0>4} es {x:0>4} fs {x:0>4} gs {x:0>4} ss {x:0>4}  cs.base 0x{x}\n", .{
            s.cs.selector, s.ds.selector, s.es.selector, s.fs.selector, s.gs.selector, s.ss.selector, s.cs.base,
        });
        try w.print("cr0 0x{x}  cr2 0x{x}  cr3 0x{x}  cr4 0x{x}  efer 0x{x}  [{d}-bit]\n", .{
            s.cr0, s.cr2, s.cr3, s.cr4, s.efer, try self.currentBits(),
        });
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

fn describeToBuf(reason: StopReason, buf: []u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try reason.describe(&w);
    return w.buffered();
}

test "stop reasons map to exit codes" {
    try testing.expectEqual(0, (StopReason{ .halted = {} }).exitCode());
    try testing.expectEqual(0, (StopReason{ .shutdown = 0 }).exitCode());
    try testing.expectEqual(7, (StopReason{ .shutdown = 7 }).exitCode());
    try testing.expectEqual(1, (StopReason{ .triple_fault = {} }).exitCode());
    try testing.expectEqual(1, (StopReason{ .internal_error = 2 }).exitCode());
    // A status that does not fit a process exit code is clamped, not wrapped.
    try testing.expectEqual(255, (StopReason{ .shutdown = 300 }).exitCode());
}

test "stop reasons describe themselves usefully" {
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings("guest halted", try describeToBuf(.{ .halted = {} }, &buf));
    try testing.expectEqualStrings(
        "guest exited with status 3",
        try describeToBuf(.{ .shutdown = 3 }, &buf),
    );
    const tf = try describeToBuf(.{ .triple_fault = {} }, &buf);
    try testing.expect(std.mem.indexOf(u8, tf, "triple fault") != null);
    // An unhandled exit should name what it was, so the gap is obvious.
    const unhandled = try describeToBuf(.{ .unhandled = .io }, &buf);
    try testing.expect(std.mem.indexOf(u8, unhandled, "IO") != null);
}

test "an entry failure explains where to look" {
    var buf: [256]u8 = undefined;
    const text = try describeToBuf(.{ .entry_failure = .{ .reason = 0x80000021, .cpu = 0 } }, &buf);
    try testing.expect(std.mem.indexOf(u8, text, "80000021") != null);
    try testing.expect(std.mem.indexOf(u8, text, "CR0/CR4/EFER") != null);
}

test "the interrupt flag round-trips" {
    clearInterrupt();
    try testing.expect(!interrupted());
    interrupt_flag.store(true, .seq_cst);
    try testing.expect(interrupted());
    clearInterrupt();
    try testing.expect(!interrupted());
}
