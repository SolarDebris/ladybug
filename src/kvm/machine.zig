//! The machine: memory, a vCPU, and the loop that runs it.
//!
//! Handles the exits that mean "the guest stopped" -- `hlt`, a triple fault, a
//! failed entry, KVM giving up -- and the ones that mean "the guest touched a
//! device": port I/O and MMIO, which are answered and then resumed.

const std = @import("std");
const posix = std.posix;
const Allocator = std.mem.Allocator;

const kvm = @import("../kvm.zig");
const abi = kvm.abi;
const arch = @import("x86_64.zig");
const loader = @import("../core/loader.zig");
const devices = @import("devices.zig");
const Snapshot = @import("snapshot.zig").Snapshot;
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

/// The one-byte breakpoint instruction.
const INT3: u8 = 0xcc;
/// The exception vector KVM reports in `kvm_run.debug.arch.exception` for a
/// breakpoint trap. A single step reports #DB (1) instead.
const VECTOR_BP: u32 = 3;
/// How many bytes of code a trace line shows.
const TRACE_BYTES: usize = 8;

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

    /// Print a line for every instruction as it executes.
    trace: bool = false,
    /// With `trace`, also print the registers that changed.
    trace_regs: bool = false,
    /// Stop after this many instructions retire. Zero means no limit. Unlike
    /// `max_exits` this does bound a spin loop, because tracing single-steps.
    max_steps: u64 = 0,

    /// Addresses to plant software breakpoints at before the first instruction.
    breakpoints: []const u64 = &.{},
    /// Hardware breakpoints and watchpoints. At most four; the machine copies
    /// them, and rejects an invalid set at construction rather than mid-run.
    watchpoints: []const arch.HwBreakpoint = &.{},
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
    /// Execution reached a software breakpoint. Payload is its linear address.
    breakpoint: u64,
    /// A hardware watchpoint fired.
    watchpoint: struct { addr: u64, slot: usize },
    /// A single step completed.
    step,
    /// An exit ladybug does not handle yet.
    unhandled: abi.Exit,

    /// Process exit status to report for this stop.
    pub fn exitCode(self: StopReason) u8 {
        return switch (self) {
            .halted => 0,
            .shutdown => |status| std.math.lossyCast(u8, status),
            .triple_fault, .entry_failure, .internal_error, .unhandled => 1,
            .interrupted, .limit_reached, .breakpoint, .watchpoint, .step => 0,
        };
    }

    /// Can the guest carry on from here? The debugger stops can; the others
    /// mean the guest is finished.
    pub fn isResumable(self: StopReason) bool {
        return switch (self) {
            .breakpoint, .watchpoint, .step, .limit_reached, .interrupted => true,
            else => false,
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
            .breakpoint => |addr| try w.print("breakpoint at 0x{x}", .{addr}),
            .watchpoint => |wp| try w.print("watchpoint {d} at 0x{x}", .{ wp.slot, wp.addr }),
            .step => try w.writeAll("single step"),
            .unhandled => |reason| try w.print(
                "unhandled exit {s} ({d}) -- not implemented until a later milestone",
                .{ reason.name(), @intFromEnum(reason) },
            ),
        }
    }
};

pub const Stats = struct {
    exits: u64 = 0,
    /// Instructions retired under single-step. Only counts while tracing or
    /// stepping, since that is the only time KVM reports each one.
    steps: u64 = 0,
    pio_exits: u64 = 0,
    mmio_exits: u64 = 0,
};

/// A software breakpoint: an `int3` written over the guest's own byte.
const SwBreakpoint = struct {
    /// The byte that was there before, to put back.
    original: u8,
    /// False while the breakpoint is lifted to step off it.
    inserted: bool,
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

    /// Planted software breakpoints, keyed by linear address. Ordered, so
    /// listing them is stable.
    breakpoints: std.AutoArrayHashMapUnmanaged(u64, SwBreakpoint) = .empty,
    /// Hardware breakpoints, copied from the config so the slot a watchpoint
    /// fired in can be turned back into an address.
    watchpoints: []arch.HwBreakpoint = &.{},
    /// The breakpoint whose `int3` is lifted while we step off it.
    stepping_off: ?u64 = null,
    /// Single-step even when not tracing, for `step`.
    step_mode: bool = false,
    /// Tracing, which the guest can also turn on through the control port.
    trace: bool = false,
    /// Registers as of the previous trace line, for `--trace-regs`.
    prev_regs: ?abi.kvm_regs = null,
    /// Whether the next loop iteration should emit a trace line.
    ///
    /// Set when an instruction retires (a #DB) and at the start of a run. A
    /// device exit does *not* retire an instruction -- KVM has already stepped
    /// RIP past the `out` and comes back to us for the data -- so without this
    /// every port access would print its successor twice.
    trace_pending: bool = true,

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

        // Reject an impossible watchpoint set now rather than at the first
        // KVM_RUN, where the error would be a bare EINVAL.
        _ = arch.encodeDebugRegs(cfg.watchpoints) catch |e| return e;
        const watchpoints = try gpa.dupe(arch.HwBreakpoint, cfg.watchpoints);
        errdefer gpa.free(watchpoints);

        var self = Machine{
            .gpa = gpa,
            .watchpoints = watchpoints,
            .trace = cfg.trace,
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
        self.breakpoints.deinit(self.gpa);
        self.gpa.free(self.watchpoints);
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
        // Saturating: an image segment near the top of the address space
        // must not panic here -- the loader rejects it with a proper error
        // straight after.
        for (ranges) |r| {
            if (addr < r[0] +| r[1] and r[0] < addr +| len) return true;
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

    // -- breakpoints --------------------------------------------------------

    /// Translate a linear address using the guest's own paging. Falls back to
    /// the identity when paging is off or KVM declines to walk it.
    pub fn toPhysical(self: Machine, linear: u64) u64 {
        if (self.vcpu.translate(linear)) |t| {
            if (t.valid != 0) return t.physical_address;
        } else |_| {}
        return linear;
    }

    /// Read guest memory through a linear address.
    pub fn readLinear(self: Machine, linear: u64, len: usize) ![]u8 {
        return self.memory.readClamped(self.toPhysical(linear), len);
    }

    /// Write guest memory through a linear address.
    pub fn writeLinear(self: Machine, linear: u64, data: []const u8) !void {
        return self.memory.write(self.toPhysical(linear), data);
    }

    /// Plant a software breakpoint at a linear address.
    pub fn addBreakpoint(self: *Machine, addr: u64) !void {
        if (self.breakpoints.contains(addr)) return;
        const original = try self.memory.readInt(u8, self.toPhysical(addr));
        try self.breakpoints.put(self.gpa, addr, .{ .original = original, .inserted = false });
        try self.insertBreakpoint(addr);
    }

    /// Remove a breakpoint, putting the guest's own byte back.
    pub fn removeBreakpoint(self: *Machine, addr: u64) !bool {
        const entry = self.breakpoints.fetchSwapRemove(addr) orelse return false;
        if (entry.value.inserted) {
            try self.memory.writeInt(u8, self.toPhysical(addr), entry.value.original);
        }
        if (self.stepping_off == addr) self.stepping_off = null;
        return true;
    }

    /// The addresses currently breakpointed.
    pub fn breakpointList(self: Machine) []const u64 {
        return self.breakpoints.keys();
    }

    fn insertBreakpoint(self: *Machine, addr: u64) !void {
        const bp = self.breakpoints.getPtr(addr) orelse return;
        if (bp.inserted) return;
        const phys = self.toPhysical(addr);
        // Re-read rather than trusting the byte recorded earlier: the guest may
        // have rewritten its own code, and putting back a stale byte would
        // corrupt it.
        bp.original = try self.memory.readInt(u8, phys);
        try self.memory.writeInt(u8, phys, INT3);
        bp.inserted = true;
    }

    /// Put every breakpoint's `int3` back.
    fn insertAllBreakpoints(self: *Machine) !void {
        for (self.breakpoints.keys()) |addr| try self.insertBreakpoint(addr);
    }

    /// Take every breakpoint's `int3` out, leaving the bookkeeping in place.
    fn liftAllBreakpoints(self: *Machine) !void {
        for (self.breakpoints.keys()) |addr| try self.liftBreakpoint(addr);
    }

    fn liftBreakpoint(self: *Machine, addr: u64) !void {
        const bp = self.breakpoints.getPtr(addr) orelse return;
        if (!bp.inserted) return;
        try self.memory.writeInt(u8, self.toPhysical(addr), bp.original);
        bp.inserted = false;
    }

    /// Push the current debug configuration down to KVM.
    fn applyGuestDebug(self: *Machine) !void {
        var control: u32 = abi.GUESTDBG.ENABLE;
        if (self.breakpoints.count() > 0) control |= abi.GUESTDBG.USE_SW_BP;
        // Stepping off a breakpoint needs single-step even when the user is
        // running at full speed.
        if (self.trace or self.step_mode or self.stepping_off != null) {
            control |= abi.GUESTDBG.SINGLESTEP;
        }

        var debugreg: [8]u64 = @splat(0);
        if (self.watchpoints.len > 0) {
            control |= abi.GUESTDBG.USE_HW_BP;
            debugreg = try arch.encodeDebugRegs(self.watchpoints);
        }
        try self.vcpu.setGuestDebug(control, debugreg);
    }

    // -- running ------------------------------------------------------------

    /// Turn instruction tracing on or off. The guest can do this itself
    /// through the control port, to skip past setup it does not care about.
    pub fn setTracing(self: *Machine, on: bool) void {
        self.trace = on;
        // Show the instruction tracing was turned on at, not the one after.
        if (on) self.trace_pending = true;
    }

    pub fn tracing(self: Machine) bool {
        return self.trace;
    }

    /// Plant the breakpoints the configuration asked for. Called by `run`;
    /// call it directly when starting under a debugger, so they are in place
    /// before the first instruction.
    pub fn arm(self: *Machine) !void {
        for (self.cfg.breakpoints) |addr| try self.addBreakpoint(addr);
    }

    /// Arm and run until something stops the guest.
    pub fn run(self: *Machine) !StopReason {
        try self.arm();
        return self.resumeGuest();
    }

    /// Continue a stopped guest at full speed.
    pub fn resumeGuest(self: *Machine) !StopReason {
        self.step_mode = false;
        return self.execute();
    }

    /// Execute one instruction.
    pub fn step(self: *Machine) !StopReason {
        self.step_mode = true;
        defer self.step_mode = false;
        return self.execute();
    }

    /// The exit loop.
    ///
    /// Does not clear the interrupt flag on entry: a Ctrl-C that lands between
    /// installing the handler and getting here is a request to stop, and
    /// swallowing it would leave the user pressing a key that does nothing. A
    /// caller that wants to resume after an interrupt calls `clearInterrupt`
    /// itself.
    fn execute(self: *Machine) !StopReason {
        while (true) {
            if (interrupted()) return .interrupted;
            if (self.cfg.max_exits != 0 and self.stats.exits >= self.cfg.max_exits) {
                return .limit_reached;
            }
            if (self.cfg.max_steps != 0 and self.stats.steps >= self.cfg.max_steps) {
                return .limit_reached;
            }

            if (self.trace and self.trace_pending) {
                try self.traceLine();
                self.trace_pending = false;
            }
            // Lift the breakpoint being stepped off only now, at the last
            // moment before entry. Anything between the stop and here -- a
            // snapshot, a restore -- is free to re-plant every `int3`, and
            // the step still runs the guest's own instruction.
            if (self.stepping_off) |addr| try self.liftBreakpoint(addr);
            try self.applyGuestDebug();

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
                .debug => {
                    if (try self.handleDebug()) |stop| return stop;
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

    /// Handle a debug exit: a planted `int3`, a single step, or a watchpoint.
    fn handleDebug(self: *Machine) !?StopReason {
        const dbg = self.vcpu.debugExit();

        // #BP -- an int3. KVM reports `pc` at the int3 itself, not past it, so
        // RIP needs no adjustment beyond undoing the segment base.
        if (dbg.exception == VECTOR_BP) {
            const addr = dbg.pc;
            if (self.breakpoints.contains(addr)) {
                // Put the guest's byte back and leave RIP on it, so resuming
                // runs the real instruction instead of trapping again.
                try self.liftBreakpoint(addr);
                self.stepping_off = addr;
                var regs = try self.vcpu.getRegs();
                regs.rip = addr -% (try self.vcpu.getSregs()).cs.base;
                try self.vcpu.setRegs(regs);
            }
            // An int3 the guest planted itself is still a breakpoint worth
            // stopping on; it just has no byte of ours to restore.
            return .{ .breakpoint = addr };
        }

        // #DB -- a single step, or a hardware breakpoint. An instruction
        // retired, so the next loop iteration has something new to show.
        self.stats.steps += 1;
        self.trace_pending = true;

        // Re-arm before anything below can return. A watchpoint firing on the
        // very instruction we stepped off would otherwise leave the breakpoint
        // permanently disarmed.
        if (self.stepping_off) |addr| {
            self.stepping_off = null;
            try self.insertBreakpoint(addr);
        }

        // DR6 bits 0-3 say which debug address register fired.
        const hit: u4 = @truncate(dbg.dr6 & 0xf);
        if (hit != 0) {
            const slot: usize = @ctz(hit);
            const addr = if (slot < self.watchpoints.len) self.watchpoints[slot].addr else dbg.pc;
            return .{ .watchpoint = .{ .addr = addr, .slot = slot } };
        }

        if (self.step_mode) return .step;
        // The step existed only to get past a breakpoint, or to trace. Either
        // way the guest carries on.
        return null;
    }

    // -- snapshots ----------------------------------------------------------

    /// Capture registers and all of guest RAM. Caller owns the result.
    ///
    /// Breakpoints are lifted for the capture and put back afterwards, so the
    /// snapshot holds the guest's own code. A file that baked in ladybug's
    /// `int3` bytes would trap in a later session at addresses nothing marked.
    pub fn snapshot(self: *Machine, gpa: Allocator) !Snapshot {
        try self.liftAllBreakpoints();
        // Re-plant the breakpoints whatever happens, so a failed capture does
        // not leave the guest's own bytes in place of the int3s.
        defer self.insertAllBreakpoints() catch {};
        return self.capture(gpa);
    }

    fn capture(self: *Machine, gpa: Allocator) !Snapshot {
        var regions = try gpa.alloc(Snapshot.Region, self.memory.regions.len);
        var filled: usize = 0;
        errdefer {
            for (regions[0..filled]) |r| gpa.free(r.bytes);
            gpa.free(regions);
        }
        for (self.memory.regions, 0..) |region, i| {
            regions[i] = .{
                .addr = region.guest_phys_addr,
                .bytes = try gpa.dupe(u8, region.host),
            };
            filled = i + 1;
        }

        const msrs = try captureMsrs(self.vcpu, gpa);
        errdefer gpa.free(msrs);
        return .{
            .cpu_bits = try self.currentBits(),
            .regs = try self.vcpu.getRegs(),
            .sregs = try self.vcpu.getSregs(),
            .msrs = msrs,
            .debugregs = try captureDebugRegs(self.vcpu),
            .fpu = try self.vcpu.getFpu(),
            .regions = regions,
            .gpa = gpa,
        };
    }

    /// Put a captured state back, and re-arm the breakpoints on top of it.
    pub fn restore(self: *Machine, snap: Snapshot) !void {
        try snap.restoreMemory(&self.memory);
        try self.vcpu.setSregs(snap.sregs);
        try self.vcpu.setRegs(snap.regs);
        try restoreMsrsAndDebug(self.vcpu, self.gpa, snap);

        self.prev_regs = null;
        self.trace_pending = true;

        // The snapshot's memory has no `int3` in it, so every breakpoint is
        // now lifted whether the bookkeeping thought so or not.
        for (self.breakpoints.values()) |*bp| bp.inserted = false;
        try self.insertAllBreakpoints();

        // A snapshot taken at a breakpoint restores to sitting *on* it, and
        // continuing from there has to run the instruction rather than trap
        // on it again -- the same thing gdb does when continuing from a PC
        // that carries a breakpoint. Without this a restored guest parked on
        // a breakpoint could never make progress.
        const linear = try self.linearRip(snap.regs);
        self.stepping_off = if (self.breakpoints.contains(linear)) linear else null;
    }

    /// One line of instruction trace.
    ///
    /// Without a disassembler this shows the bytes *at* RIP rather than one
    /// instruction's worth -- instruction boundaries arrive with the
    /// disassembler. The address and the register deltas are the useful part
    /// in the meantime.
    fn traceLine(self: *Machine) !void {
        const w = self.cfg.trace_out orelse return;
        const regs = try self.vcpu.getRegs();
        const linear = try self.linearRip(regs);

        try w.print("{x:0>16}  ", .{linear});
        if (self.readLinear(linear, TRACE_BYTES)) |bytes| {
            for (bytes) |b| try w.print("{x:0>2} ", .{b});
            for (bytes.len..TRACE_BYTES) |_| try w.writeAll("   ");
        } else |_| {
            try w.splatByteAll(' ', TRACE_BYTES * 3);
        }

        if (self.cfg.trace_regs) {
            if (self.prev_regs) |prev| try writeRegDiff(w, prev, regs);
            self.prev_regs = regs;
        }
        try w.writeByte('\n');
        w.flush() catch {};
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
                self.setTracing(on);
                return null;
            },
            .breakpoint => {
                // A guest asking to break in is the same stop as reaching a
                // breakpoint, reported at wherever it asked from.
                const regs = try self.vcpu.getRegs();
                return .{ .breakpoint = try self.linearRip(regs) };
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

/// The MSRs a snapshot keeps (`arch.SNAPSHOT_MSRS`), as KVM has them. One
/// the host's KVM does not know stays out. Caller owns the result.
pub fn captureMsrs(vcpu: kvm.VCpu, gpa: Allocator) ![]abi.kvm_msr_entry {
    var list: std.ArrayList(abi.kvm_msr_entry) = .empty;
    errdefer list.deinit(gpa);
    // One at a time: KVM_GET_MSRS stops at the first index it refuses.
    for (arch.SNAPSHOT_MSRS) |index| {
        var e = [1]abi.kvm_msr_entry{.{ .index = index, .reserved = 0, .data = 0 }};
        if ((vcpu.getMsrs(gpa, &e) catch 0) == 1) try list.append(gpa, e[0]);
    }
    return list.toOwnedSlice(gpa);
}

/// DR0-DR3, DR6, DR7 as `Snapshot.debugregs` keeps them.
pub fn captureDebugRegs(vcpu: kvm.VCpu) ![6]u64 {
    const d = try vcpu.getDebugRegs();
    return .{ d.db[0], d.db[1], d.db[2], d.db[3], d.dr6, d.dr7 };
}

/// Put a snapshot's MSRs and debug registers back.
pub fn restoreMsrsAndDebug(vcpu: kvm.VCpu, gpa: Allocator, snap: Snapshot) !void {
    if (snap.msrs.len > 0) _ = try vcpu.setMsrs(gpa, snap.msrs);
    var d = std.mem.zeroes(abi.kvm_debugregs);
    d.db = snap.debugregs[0..4].*;
    d.dr6 = snap.debugregs[4];
    d.dr7 = snap.debugregs[5];
    try vcpu.setDebugRegs(d);
    if (snap.fpu) |f| try vcpu.setFpu(f);
}

/// Write the registers that changed between two snapshots as `name=value`.
///
/// RIP is deliberately left out: it changes on every instruction, so including
/// it would make every line look like a change and bury the real ones.
pub fn writeRegDiff(w: *std.Io.Writer, prev: abi.kvm_regs, now: abi.kvm_regs) !void {
    const fields = [_]struct { []const u8, u64, u64 }{
        .{ "rax", prev.rax, now.rax },          .{ "rbx", prev.rbx, now.rbx },
        .{ "rcx", prev.rcx, now.rcx },          .{ "rdx", prev.rdx, now.rdx },
        .{ "rsi", prev.rsi, now.rsi },          .{ "rdi", prev.rdi, now.rdi },
        .{ "rsp", prev.rsp, now.rsp },          .{ "rbp", prev.rbp, now.rbp },
        .{ "r8", prev.r8, now.r8 },             .{ "r9", prev.r9, now.r9 },
        .{ "r10", prev.r10, now.r10 },          .{ "r11", prev.r11, now.r11 },
        .{ "r12", prev.r12, now.r12 },          .{ "r13", prev.r13, now.r13 },
        .{ "r14", prev.r14, now.r14 },          .{ "r15", prev.r15, now.r15 },
        .{ "rflags", prev.rflags, now.rflags },
    };
    var first = true;
    for (fields) |f| {
        if (f[1] == f[2]) continue;
        if (!first) try w.writeByte(' ');
        try w.print("{s}=0x{x}", .{ f[0], f[2] });
        first = false;
    }
}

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

test "the debugger stop reasons describe themselves" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings(
        "breakpoint at 0x100007",
        try describeToBuf(.{ .breakpoint = 0x10_0007 }, &buf),
    );
    try testing.expectEqualStrings(
        "watchpoint 1 at 0x200000",
        try describeToBuf(.{ .watchpoint = .{ .addr = 0x20_0000, .slot = 1 } }, &buf),
    );
    try testing.expectEqualStrings("single step", try describeToBuf(.{ .step = {} }, &buf));
}

test "debugger stops are resumable and successful; terminal ones are not" {
    try testing.expect((StopReason{ .breakpoint = 0 }).isResumable());
    try testing.expect((StopReason{ .step = {} }).isResumable());
    try testing.expect((StopReason{ .watchpoint = .{ .addr = 0, .slot = 0 } }).isResumable());
    try testing.expect((StopReason{ .interrupted = {} }).isResumable());
    try testing.expect(!(StopReason{ .halted = {} }).isResumable());
    try testing.expect(!(StopReason{ .triple_fault = {} }).isResumable());

    // Stopping at a breakpoint is not a failure of the run.
    try testing.expectEqual(0, (StopReason{ .breakpoint = 0x1000 }).exitCode());
}

test "a register diff lists only what changed" {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);

    // kvm_regs mirrors the C struct, so it has no field defaults.
    const before = std.mem.zeroInit(abi.kvm_regs, .{ .rax = 1, .rip = 0x10, .rflags = 0x2 });
    const after = std.mem.zeroInit(abi.kvm_regs, .{ .rax = 2, .rbx = 9, .rip = 0x17, .rflags = 0x2 });
    try writeRegDiff(&w, before, after);
    const text = w.buffered();

    try testing.expect(std.mem.indexOf(u8, text, "rax=0x2") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rbx=0x9") != null);
    // RIP changes every instruction; including it would bury the real changes.
    try testing.expect(std.mem.indexOf(u8, text, "rip") == null);
}

test "an unchanged register file diffs to nothing" {
    var buf: [64]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const regs = std.mem.zeroInit(abi.kvm_regs, .{ .rax = 5 });
    try writeRegDiff(&w, regs, regs);
    try testing.expectEqual(0, w.buffered().len);
}

test "the interrupt flag round-trips" {
    clearInterrupt();
    try testing.expect(!interrupted());
    interrupt_flag.store(true, .seq_cst);
    try testing.expect(interrupted());
    clearInterrupt();
    try testing.expect(!interrupted());
}
