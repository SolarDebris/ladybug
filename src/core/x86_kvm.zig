//! KVM to the interpreter (PLAN.md M14, X86-5): an x86 machine file's
//! memory under KVM, a KVM snapshot of it (`snapshot.zig`, with the MSRs
//! and debug registers) put into an emu session (`emu --from-kvm`), and
//! the check that runs both in lockstep (`ladybug kvmcheck`).
//!
//! The check: KVM runs the image from the reset vector, single-stepping;
//! at each start point it takes a snapshot and builds a session from it;
//! from there every KVM step is one interpreter step of each session, and
//! every register is compared after it (`--tenths`: the interpreter
//! alone counts the steps, then sessions start at 0 and every tenth, each
//! running to the next). The sessions lead: a step whose interpreter
//! delivered an exception, or that KVM's TF cannot step (PUSHF, INT n,
//! SYSCALL, SYSRET...), runs KVM to the interpreter's next pc with an
//! instruction breakpoint instead; port reads under KVM are answered with
//! what the interpreter read (its devices are the machine's) and port
//! writes must be the interpreter's. What hardware and QEMU (which the
//! interpreter follows) may differ on is taken from KVM and counted: the
//! flags the SDM leaves undefined, RDTSC and CPUID, BSF/BSR of zero,
//! SYSCALL's flags, SYSRET's SS and the SS of an interrupt through an IST
//! (oracle_x86.py lists the rest); TF and RF are not compared (KVM hides
//! its TF and the guest's with it, and RF is one of the differences).
//!
//! What single-stepping a Zen 3 under KVM does that this works around: a
//! REP string instruction is one step (QEMU's is a pass a step); MOV SS
//! and POP SS hold the next step back by an instruction, at that step or
//! the next; KVM moves past an OUT before it exits and completes an
//! emulated MMIO access with no single step to report (so a port or MMIO
//! exit is completed with `immediate_exit` and a finished instruction is
//! the step); a read-only memory slot makes the page walk's write of an
//! entry there an emulated instruction (so ROM is writable); KVM sets its
//! TF again only at the pc it was last told (so it is told every step),
//! and drops the guest's own TF when single-stepping stops (so it is put
//! back).

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const Allocator = std.mem.Allocator;
const Io = std.Io;

const kvm = @import("../kvm.zig");
const abi = kvm.abi;
const devices = @import("../kvm/devices.zig");
const loader = @import("loader.zig");
const machine = @import("../kvm/machine.zig");
const Snapshot = @import("../kvm/snapshot.zig").Snapshot;
const emu = @import("../emu.zig");
const MachineDesc = emu.machine_file.Machine;
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const x86 = @import("../arch/x86.zig");
const ks = x86.kvm_state;
const decode = x86.decode;
const F = x86.lift.F;
const View = ks.View;

const page = std.heap.page_size_min;

/// One port access, as the interpreter made it.
pub const PortAccess = struct { write: bool, port: u16, size: u8, value: u32 };

/// How a guest under KVM answers port I/O.
pub const Ports = struct {
    ctx: *anyopaque,
    in: *const fn (ctx: *anyopaque, port: u16, size: u8) ?u32,
    out: *const fn (ctx: *anyopaque, port: u16, size: u8, value: u32) bool,
};

/// How a step under KVM ends.
pub const How = struct {
    /// Run to an instruction breakpoint at either address (linear) rather
    /// than single-step with TF.
    at: [2]?u64 = .{ null, null },
    /// The guest's #DB (intercepted, as every #DB is while KVM debugs) is
    /// to be delivered to it: when it comes, or before anything runs.
    deliver_db: bool = false,
    inject_first: bool = false,
    /// RIP before the step, if the caller has it.
    rip: ?u64 = null,
    /// The guest's own TF is set. KVM cannot tell it from its own while it
    /// single-steps, and drops it with its own when single-stepping stops:
    /// a step to a breakpoint puts it back.
    guest_tf: bool = false,
};

pub const Outcome = union(enum) {
    stepped,
    halted,
    triple_fault,
    /// A port access the interpreter did not make.
    port_mismatch: PortAccess,
    /// An exit the check does not expect.
    exit: abi.Exit,
};

/// An x86 machine file's RAM and ROM under KVM, its vCPU in the qemu64
/// CPUID the interpreter models.
pub const Guest = struct {
    gpa: Allocator,
    sys: kvm.Kvm,
    vm: kvm.Vm,
    vcpu: kvm.VCpu,
    regions: std.ArrayList(Region) = .empty,
    /// The guest debug state last set, so a step sets it only on a change.
    dbg_control: u32 = 0xffff_ffff,
    dbg_regs: [8]u64 = @splat(0),
    /// DR6 as the last #DB exit reported it.
    last_dr6: u64 = 0xffff_0ff0,
    steps: u64 = 0,

    pub const Region = struct { base: u64, mem: []align(page) u8, rom: bool };

    pub fn init(gpa: Allocator, desc: *const MachineDesc) !*Guest {
        var sys = try kvm.Kvm.open();
        errdefer sys.deinit();
        var vm = try sys.createVm();
        errdefer vm.deinit();
        const self = try gpa.create(Guest);
        errdefer gpa.destroy(self);
        self.* = .{ .gpa = gpa, .sys = sys, .vm = vm, .vcpu = undefined };
        errdefer self.unmapAll();
        for (desc.memory) |r| {
            if (r.kind == .alias) continue;
            const len = std.mem.alignForward(usize, @intCast(r.size), page);
            const mem = try posix.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
            const fill = r.fill orelse @as(u8, if (r.kind == .rom) 0xff else 0);
            if (fill != 0) @memset(mem, fill);
            self.regions.append(gpa, .{ .base = r.base, .mem = mem, .rom = r.kind == .rom }) catch |e| {
                posix.munmap(mem);
                return e;
            };
            // ROM is writable here. Read-only, the page walk's locked
            // update of an entry in ROM (tests/firmware/x86's tables are
            // there, A and D preset) is a fault KVM answers by emulating
            // the instruction, which loses the single step.
            try vm.setUserMemoryRegion(@intCast(self.regions.items.len - 1), r.base, len, @intFromPtr(mem.ptr), 0);
        }
        self.vcpu = try vm.createVcpu(0);
        errdefer self.vcpu.deinit();
        const cpuid = ks.qemu64Cpuid();
        try self.vcpu.setCpuid2(gpa, &cpuid);
        try self.reset();
        return self;
    }

    fn unmapAll(self: *Guest) void {
        for (self.regions.items) |r| posix.munmap(r.mem);
        self.regions.deinit(self.gpa);
    }

    pub fn deinit(self: *Guest) void {
        self.vcpu.deinit();
        self.unmapAll();
        self.vm.deinit();
        self.sys.deinit();
        self.gpa.destroy(self);
    }

    /// The reset state (`Entry.reset`: real mode at the reset vector, EDX
    /// the CPUID signature), as the interpreter starts.
    pub fn reset(self: *Guest) !void {
        var regs: abi.kvm_regs = undefined;
        var sregs = try self.vcpu.getSregs();
        ks.kvmFromEntry(x86.cpu.Entry.reset, &regs, &sregs);
        try self.vcpu.setSregs(sregs);
        try self.vcpu.setRegs(regs);
    }

    fn hostSlice(self: *Guest, addr: u64, len: usize) ?[]u8 {
        for (self.regions.items) |r| {
            if (addr >= r.base and addr - r.base + len <= r.mem.len) {
                const off: usize = @intCast(addr - r.base);
                return r.mem[off..][0..len];
            }
        }
        return null;
    }

    /// Write an image's segments into guest memory (ROM included).
    pub fn loadImage(self: *Guest, image: loader.Image) !void {
        for (image.segments) |seg| {
            const d = self.hostSlice(seg.addr, seg.data.len) orelse return error.ImageDoesNotFit;
            @memcpy(d, seg.data);
            const z = self.hostSlice(seg.addr + seg.data.len, @intCast(seg.zero_len)) orelse return error.ImageDoesNotFit;
            @memset(z, 0);
        }
    }

    pub fn view(self: *Guest) !View {
        return ks.viewFromKvm(try self.vcpu.getRegs(), try self.vcpu.getSregs());
    }

    fn setDebug(self: *Guest, control: u32, regs: [8]u64) !void {
        if (control == self.dbg_control and std.mem.eql(u64, &regs, &self.dbg_regs)) return;
        try self.vcpu.setGuestDebug(control, regs);
        self.dbg_control = control;
        self.dbg_regs = regs;
    }

    /// The registers, MSRs, debug registers and memory. Caller owns it.
    pub fn capture(self: *Guest, gpa: Allocator) !Snapshot {
        // Single-stepping, KVM hides TF from KVM_GET_REGS -- the guest's
        // own too. Read them with nothing set.
        try self.setDebug(0, @splat(0));
        const regs = try self.vcpu.getRegs();
        const sregs = try self.vcpu.getSregs();
        const msrs = try machine.captureMsrs(self.vcpu, gpa);
        errdefer gpa.free(msrs);
        var regions = try gpa.alloc(Snapshot.Region, self.regions.items.len);
        var filled: usize = 0;
        errdefer {
            for (regions[0..filled]) |r| gpa.free(r.bytes);
            gpa.free(regions);
        }
        for (self.regions.items, 0..) |r, i| {
            regions[i] = .{ .addr = r.base, .bytes = try gpa.dupe(u8, r.mem) };
            filled = i + 1;
        }
        const v = ks.viewFromKvm(regs, sregs);
        return .{
            .cpu_bits = switch (v.codeMode()) {
                .m16 => 16,
                .m32 => 32,
                .m64 => 64,
            },
            .regs = regs,
            .sregs = sregs,
            .msrs = msrs,
            .debugregs = try machine.captureDebugRegs(self.vcpu),
            .fpu = try self.vcpu.getFpu(),
            .regions = regions,
            .gpa = gpa,
        };
    }

    /// Run one step as `how` says, answering port I/O with `ports`.
    pub fn step(self: *Guest, how: How, ports: Ports) !Outcome {
        const G = abi.GUESTDBG;
        var dr: [8]u64 = @splat(0);
        var control: u32 = G.ENABLE | G.SINGLESTEP;
        if (how.at[0]) |a| {
            control = G.ENABLE | G.USE_HW_BP;
            dr[0] = a;
            dr[7] = 0x401; // L0, execute
            if (how.at[1]) |b| {
                dr[1] = b;
                dr[7] |= 0x4; // L1
            }
        }
        var injected = false;
        if (how.inject_first) {
            try self.injectDb(control, dr);
            injected = true;
        } else {
            // KVM sets TF again only at the pc KVM_SET_GUEST_DEBUG saw
            // (`singlestep_rip`): anything that writes RFLAGS elsewhere
            // (completing an OUT, say) drops it. So set it every step.
            if (control & G.SINGLESTEP != 0) self.dbg_control = 0xffff_ffff;
            try self.setDebug(control, dr);
        }
        if (how.at[0] != null and how.guest_tf) {
            var r = try self.vcpu.getRegs();
            r.rflags |= F.tf;
            try self.vcpu.setRegs(r);
        }
        self.steps += 1;
        const start_rip = how.rip orelse (try self.vcpu.getRegs()).rip;
        // An exit userspace answered (port I/O, MMIO) is completed by the
        // next KVM_RUN, which under TF may report the single step there,
        // or not at all: KVM moves past an OUT before it exits, and
        // finishes an emulated MMIO access with no step to report. So it
        // is completed first without entering the guest (immediate_exit),
        // and an instruction that is then done is the step.
        var completing = false;
        while (true) {
            if (completing) {
                completing = false;
                self.vcpu.setImmediateExit(true);
                const interrupted = if (kvm.ioctl.callNone(self.vcpu.fd, abi.RUN)) |_| false else |e| switch (e) {
                    error.Interrupted => true,
                    else => return e,
                };
                self.vcpu.setImmediateExit(false);
                if (interrupted) {
                    if (how.at[0] == null and (try self.vcpu.getRegs()).rip != start_rip) return .stepped;
                    try self.vcpu.enter();
                }
            } else try self.vcpu.enter();
            switch (self.vcpu.exitReason()) {
                .io => {
                    if (try self.handleIo(ports)) |m| return .{ .port_mismatch = m };
                    completing = true;
                },
                .mmio => {
                    // Nothing the interpreter's x86 machines claim lies
                    // outside RAM and ROM: reads are 0, stores dropped.
                    const m = self.vcpu.mmioExit();
                    if (m.is_write == 0) self.vcpu.setMmioData(&@as([8]u8, @splat(0)));
                    completing = true;
                },
                .debug => {
                    const d = self.vcpu.debugExit();
                    self.last_dr6 = d.dr6;
                    if (how.at[0] == null or d.dr6 & 3 != 0) return .stepped;
                    // The guest's own #DB, which KVM intercepted.
                    if (how.deliver_db and !injected) {
                        try self.injectDb(control, dr);
                        injected = true;
                        continue;
                    }
                    return .stepped;
                },
                .hlt => return .halted,
                .shutdown => return .triple_fault,
                else => |r| return .{ .exit = r },
            }
        }
    }

    /// Queue a #DB for the guest, DR6 as hardware reported the last one
    /// (KVM's injection leaves the guest's DR6 as it was).
    fn injectDb(self: *Guest, control: u32, dr: [8]u64) !void {
        var d = try self.vcpu.getDebugRegs();
        d.dr6 = self.last_dr6;
        try self.vcpu.setDebugRegs(d);
        try self.vcpu.setGuestDebug(control | abi.GUESTDBG.INJECT_DB, dr);
        // Without INJECT_DB again next time, whatever the cache says.
        self.dbg_control = 0xffff_ffff;
    }

    fn handleIo(self: *Guest, ports: Ports) !?PortAccess {
        const x = self.vcpu.ioExit();
        const size: usize = x.size;
        const buf = try self.vcpu.ioData(x);
        for (0..x.count) |i| {
            const chunk = buf[i * size ..][0..size];
            if (x.direction == abi.IO_OUT) {
                var v: u32 = 0;
                for (chunk, 0..) |b, k| v |= @as(u32, b) << @intCast(8 * k);
                if (!ports.out(ports.ctx, x.port, x.size, v)) return .{ .write = true, .port = x.port, .size = x.size, .value = v };
            } else {
                const v = ports.in(ports.ctx, x.port, x.size) orelse return .{ .write = false, .port = x.port, .size = x.size, .value = 0 };
                for (chunk, 0..) |*b, k| b.* = @truncate(v >> @intCast(8 * k));
            }
        }
        return null;
    }

    /// Port I/O from `bus` (the solo run before a snapshot).
    pub fn busPorts(bus: *devices.PioBus) Ports {
        return .{ .ctx = bus, .in = busIn, .out = busOut };
    }

    fn busIn(ctx: *anyopaque, port: u16, size: u8) ?u32 {
        const bus: *devices.PioBus = @ptrCast(@alignCast(ctx));
        var b: [4]u8 = @splat(0);
        bus.read(port, b[0..size]);
        return std.mem.readInt(u32, &b, .little);
    }

    fn busOut(ctx: *anyopaque, port: u16, size: u8, value: u32) bool {
        const bus: *devices.PioBus = @ptrCast(@alignCast(ctx));
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, value, .little);
        _ = bus.write(port, b[0..size]);
        return true;
    }
};

// -- a KVM snapshot in a session ---------------------------------------------

/// Whether this host's paging has 1 GiB pages (CPUID 0x80000001 EDX.26):
/// a guest under KVM walks with the host's paging whatever CPUID it is
/// shown.
pub fn hostPdpe1gb() bool {
    if (builtin.cpu.arch != .x86_64) return false;
    var a: u32 = 0x8000_0000;
    var b: u32 = undefined;
    var c: u32 = 0;
    var d: u32 = undefined;
    asm volatile ("cpuid"
        : [a] "={eax}" (a),
          [b] "={ebx}" (b),
          [c] "={ecx}" (c),
          [d] "={edx}" (d),
        : [la] "{eax}" (a),
          [lc] "{ecx}" (c),
    );
    if (a < 0x8000_0001) return false;
    a = 0x8000_0001;
    c = 0;
    asm volatile ("cpuid"
        : [a] "={eax}" (a),
          [b] "={ebx}" (b),
          [c] "={ecx}" (c),
          [d] "={edx}" (d),
        : [la] "{eax}" (a),
          [lc] "{ecx}" (c),
    );
    return d & (1 << 26) != 0;
}

pub const ApplyError = error{ NotX86, DoesNotFit };

/// Put a KVM snapshot into a booted x86 session: its memory (page by
/// page, so pages that are zero on both sides are not touched), then the
/// CPU (`kvm_state.loadCpu`), paging with the host's 1 GiB pages.
pub fn applyKvmSnapshot(s: *Session, snap: *const Snapshot) ApplyError!void {
    const cpu = s.cpuOf(x86.Frontend) orelse return error.NotX86;
    const space = &s.sys.space;
    var cur: [4096]u8 = undefined;
    for (snap.regions) |r| {
        var off: usize = 0;
        while (off < r.bytes.len) : (off += cur.len) {
            const want = r.bytes[off..@min(off + cur.len, r.bytes.len)];
            const at = r.addr + off;
            const have = cur[0..want.len];
            space.readBytes(at, have) catch return error.DoesNotFit;
            if (std.mem.eql(u8, have, want)) continue;
            space.writeBytes(at, want) catch return error.DoesNotFit;
        }
    }
    cpu.cfg.pdpe1gb = hostPdpe1gb();
    ks.loadCpu(cpu, snap.regs, snap.sregs, snap.msrs, snap.debugregs);
    if (snap.fpu) |f| ks.loadFpu(&cpu.state, f);
}

// -- the lockstep check ----------------------------------------------------------

/// A session started from a KVM snapshot, with what its steps did.
pub const Emu = struct {
    gpa: Allocator,
    s: *Session,
    cpu: *x86.Cpu,
    /// The KVM step it started at, and its place in the check's list.
    start: u64,
    label: u32,
    ports: std.ArrayList(PortAccess) = .empty,
    port_pos: usize = 0,
    /// The exceptions its last step delivered.
    events: std.ArrayList(emu.trace.Event) = .empty,
    retired_last: u64 = 0,
    stop: ?emu.engine.Stop = null,
    failed: bool = false,
    done: bool = false,
    /// What was taken from KVM, by kind.
    adopted: Adopted = .{},

    pub const Adopted = struct {
        undefined_flags: u64 = 0,
        timestamp: u64 = 0,
        cpuid: u64 = 0,
        bsf_zero: u64 = 0,
        syscall_flags: u64 = 0,
        sysret_ss: u64 = 0,
        ist_ss: u64 = 0,
        shift_result: u64 = 0,
        /// The FPU state after an instruction QEMU computes otherwise
        /// (RCP/RSQRT, the x87's transcendentals; `fpuAdopt`).
        fpu: u64 = 0,
    };

    pub fn create(gpa: Allocator, io: Io, machine_path: []const u8, image_path: []const u8, snap: *const Snapshot, start: u64, label: u32) !*Emu {
        var diag: session_mod.Diagnostic = .{};
        // Not `gpa`: a session stepped one instruction at a time frees and
        // translates blocks all the time (a store near code drops them),
        // and a Debug build's allocator never reuses what is freed -- ten
        // sessions over t_alu would hold 4 GiB. This one does.
        const s = Session.create(std.heap.smp_allocator, io, .{ .machine_path = machine_path, .image_path = image_path }, &diag) catch |e| {
            std.log.err("kvmcheck: {s}", .{diag.message()});
            return e;
        };
        errdefer s.destroy();
        _ = s.boot();
        s.setJit(false, null, null);
        s.setTraceOpt(false);
        try applyKvmSnapshot(s, snap);
        const self = try gpa.create(Emu);
        self.* = .{ .gpa = gpa, .s = s, .cpu = s.cpuOf(x86.Frontend).?, .start = start, .label = label };
        errdefer gpa.destroy(self);
        try s.sys.space.addHook(.{ .ctx = self, .func = onAccess, .lo = emu.space.io_base, .hi = emu.space.io_base + 0x1_0000, .ranged = true });
        s.setEventSink(.{ .ctx = self, .func = onEvent });
        self.retired_last = s.retired();
        return self;
    }

    pub fn destroy(self: *Emu) void {
        self.ports.deinit(self.gpa);
        self.events.deinit(self.gpa);
        self.s.destroy();
        self.gpa.destroy(self);
    }

    fn onAccess(ctx: ?*anyopaque, a: emu.space.Access) ?u64 {
        const self: *Emu = @ptrCast(@alignCast(ctx.?));
        if (a.phase != .after or a.kind == .fetch) return null;
        if (a.addr < emu.space.io_base or a.addr - emu.space.io_base >= 0x1_0000) return null;
        self.ports.append(self.gpa, .{
            .write = a.kind == .write,
            .port = @intCast(a.addr - emu.space.io_base),
            .size = a.size,
            .value = @truncate(a.value),
        }) catch {};
        return null;
    }

    fn onEvent(ctx: *anyopaque, e: emu.trace.Event) void {
        const self: *Emu = @ptrCast(@alignCast(ctx));
        if (e.kind == .exception_entry) self.events.append(self.gpa, e) catch {};
    }

    /// One instruction (`n` with an interrupt shadow between them).
    pub fn step(self: *Emu, n: u32) !void {
        self.ports.clearRetainingCapacity();
        self.port_pos = 0;
        self.events.clearRetainingCapacity();
        self.retired_last = 0;
        try self.more(n);
    }

    /// `n` more, adding to what the step did.
    fn more(self: *Emu, n: u32) !void {
        const before = self.s.retired();
        var i: u32 = 0;
        while (i < n) : (i += 1) {
            const st = try self.s.run(1);
            if (st != .max_insns) {
                self.stop = st;
                break;
            }
        }
        self.retired_last += self.s.retired() - before;
    }

    /// The rest of a REP string instruction at `rip`: QEMU (and so the
    /// interpreter) retires a pass at a time, a single-stepped AMD Zen 3
    /// all of them.
    fn finishRep(self: *Emu, rip: u64) !void {
        while (self.cpu.state.rip == rip and self.stop == null and self.events.items.len == 0) try self.more(1);
    }

    fn portsFor(self: *Emu) Ports {
        return .{ .ctx = self, .in = portIn, .out = portOut };
    }

    fn portIn(ctx: *anyopaque, port: u16, size: u8) ?u32 {
        const self: *Emu = @ptrCast(@alignCast(ctx));
        if (self.port_pos >= self.ports.items.len) return null;
        const p = self.ports.items[self.port_pos];
        if (p.write or p.port != port or p.size != size) return null;
        self.port_pos += 1;
        return p.value;
    }

    fn portOut(ctx: *anyopaque, port: u16, size: u8, value: u32) bool {
        const self: *Emu = @ptrCast(@alignCast(ctx));
        if (self.port_pos >= self.ports.items.len) return false;
        const p = self.ports.items[self.port_pos];
        const mask: u32 = if (size >= 4) 0xffff_ffff else (@as(u32, 1) << @intCast(8 * size)) - 1;
        if (!p.write or p.port != port or p.size != size or p.value & mask != value & mask) return false;
        self.port_pos += 1;
        return true;
    }
};

pub const Options = struct {
    machine_path: []const u8,
    image_path: []const u8,
    /// KVM steps at which a session starts from a snapshot. Empty with
    /// `tenths`: every tenth of the run (0 through 9), after a pass that
    /// counts it.
    at: []const u64 = &.{},
    tenths: bool = false,
    /// A bound on the steps of a run.
    max_steps: u64 = 50_000_000,
    /// Write the snapshot taken at `at[0]` here and stop.
    snapshot_out: []const u8 = "",
    /// With `tenths`: each session to the halt, not only to the next
    /// tenth (ten sessions at once at the end).
    to_end: bool = false,
    verbose: bool = false,
};

pub const Result = struct {
    steps: u64 = 0,
    failures: u32 = 0,
    sessions: u32 = 0,
    adopted: Emu.Adopted = .{},
    /// `--snapshot-out` was written (the run reached the step).
    snapshot_written: bool = false,
};

/// MOV SS and POP SS: the shadow after them holds a single step back for
/// an instruction, the one after them or the one after that (Zen 3 under
/// KVM does either), so one KVM step there is two of the interpreter's.
fn shadows(insn: decode.Insn) bool {
    return switch (insn.op) {
        .mov, .pop => insn.ops[0] == .reg and insn.ops[0].reg == .ss,
        else => false,
    };
}

/// Instructions KVM's TF cannot step: PUSHF pushes it, SYSCALL saves it
/// in R11, INT n and friends push it in the frame (where the guest sees
/// it), and SYSRET and SYSEXIT lose the trap after them on a Zen 3.
fn noSingleStep(insn: decode.Insn) bool {
    return switch (insn.op) {
        .pushf, .syscall, .sysenter, .int, .int3, .into, .int1, .sysret, .sysexit => true,
        else => false,
    };
}

fn repString(insn: decode.Insn) bool {
    if (insn.rep == .none) return false;
    return switch (insn.op) {
        .movs, .cmps, .stos, .lods, .scas, .ins, .outs => true,
        else => false,
    };
}

fn decodeAt(e: *Emu, v: View) ?decode.Insn {
    var buf: [15]u8 = undefined;
    var n: usize = buf.len;
    while (n > 0) : (n -= 1) {
        if (e.s.sys.space.readVirtual(v.pc(), buf[0..n])) |_| break else |_| {}
    }
    if (n == 0) return null;
    return decode.decode(v.codeMode(), buf[0..n]) catch null;
}

pub fn run(gpa: Allocator, io: Io, opts: Options, out: *Io.Writer) !Result {
    const text = try Io.Dir.cwd().readFileAlloc(io, opts.machine_path, gpa, .limited(1 << 20));
    defer gpa.free(text);
    var mdiag = emu.machine_file.Diagnostic{};
    var desc = try emu.machine_file.parse(gpa, text, &mdiag);
    defer desc.deinit();
    const flash = desc.flashRegion() orelse return error.NoFlash;
    var image = try loader.loadFileWith(gpa, io, opts.image_path, .{ .base = flash.base, .arch = .x86 });
    defer image.deinit();

    var console: Io.Writer.Allocating = .init(gpa);
    defer console.deinit();
    var bus = devices.PioBus.init(gpa);
    defer bus.deinit();
    try bus.register(devices.serial.COM1_BASE, devices.serial.NUM_REGS, .{ .serial = devices.Serial.init(&console.writer) });

    const ctx: Run = .{ .gpa = gpa, .io = io, .opts = opts, .desc = &desc, .image = image, .bus = &bus, .out = out };
    var res: Result = .{};
    if (opts.tenths) {
        // The interpreter alone counts the steps. Not KVM alone: its TF
        // would show in exception frames (which is why the check steps
        // those to a breakpoint), and the guest would take another path.
        const total = try ctx.count();
        var points: [10]u64 = undefined;
        for (&points, 0..) |*p, k| p.* = total * k / 10;
        _ = try ctx.lockstep(&points, !opts.to_end, &res);
    } else {
        const points = try gpa.dupe(u64, opts.at);
        defer gpa.free(points);
        std.mem.sort(u64, points, {}, std.sort.asc(u64));
        _ = try ctx.lockstep(points, false, &res);
    }
    if (opts.verbose) try out.print("{s}", .{console.written()});
    return res;
}

/// What a lockstep run needs.
const Run = struct {
    gpa: Allocator,
    io: Io,
    opts: Options,
    desc: *const MachineDesc,
    image: loader.Image,
    /// The ports before the first session starts.
    bus: *devices.PioBus,
    out: *Io.Writer,

    /// The interpreter alone from the reset vector to the halt: the
    /// steps the check will make (a REP string instruction one step, as
    /// KVM single-steps it).
    fn count(self: Run) !u64 {
        var diag: session_mod.Diagnostic = .{};
        const s = Session.create(std.heap.smp_allocator, self.io, .{ .machine_path = self.opts.machine_path, .image_path = self.opts.image_path }, &diag) catch |e| {
            try self.out.print("kvmcheck: {s}\n", .{diag.message()});
            return e;
        };
        defer s.destroy();
        if (s.boot()) |_| return error.NoBoot;
        const cpu = s.cpuOf(x86.Frontend) orelse return error.NotX86;
        var n: u64 = 0;
        while (n < self.opts.max_steps) {
            const rip = cpu.state.rip;
            const st = try s.run(1);
            if (st != .max_insns) return n + 1;
            if (cpu.state.rip != rip) n += 1;
        }
        return n;
    }

    /// KVM from the reset vector, with a session from a snapshot at each
    /// of `points` (sorted); `window`: each until the next one starts.
    /// Returns the steps run.
    fn lockstep(self: Run, points: []const u64, window: bool, res: *Result) !u64 {
        const gpa = self.gpa;
        const io = self.io;
        const opts = self.opts;
        const out = self.out;
        const bus = self.bus;
        const g = try Guest.init(gpa, self.desc);
        defer g.deinit();
        try g.loadImage(self.image);

        var emus: std.ArrayList(*Emu) = .empty;
        defer {
            for (emus.items) |e| e.destroy();
            emus.deinit(gpa);
        }
        var next: usize = 0;
        var step_no: u64 = 0;
        var recent: [8]u64 = @splat(0);
        var prev_shadow = false;
        while (step_no < opts.max_steps) {
            while (next < points.len and points[next] == step_no) : (next += 1) {
                var snap = try g.capture(gpa);
                defer snap.deinit();
                if (opts.snapshot_out.len > 0) {
                    const bytes = try snap.toBytes(gpa);
                    defer gpa.free(bytes);
                    try Io.Dir.cwd().writeFile(io, .{ .sub_path = opts.snapshot_out, .data = bytes });
                    try out.print("{s}: snapshot at step {d} in {s}\n", .{ opts.image_path, step_no, opts.snapshot_out });
                    res.snapshot_written = true;
                    return step_no;
                }
                if (window) {
                    // The one before ends here: its memory goes.
                    for (emus.items) |old| {
                        addAdopted(res, old);
                        old.destroy();
                    }
                    emus.clearRetainingCapacity();
                }
                const e = try Emu.create(gpa, io, opts.machine_path, opts.image_path, &snap, step_no, @intCast(next));
                try emus.append(gpa, e);
                res.sessions += 1;
            }
            var live: ?*Emu = null;
            for (emus.items) |e| if (!e.failed and !e.done) {
                live = e;
                break;
            };
            const lead = live orelse {
                if (next >= points.len) break; // nothing left to compare
                // Before the first start point: KVM alone, the bus its ports.
                const o = try g.step(.{}, Guest.busPorts(bus));
                step_no += 1;
                switch (o) {
                    .stepped => continue,
                    .halted => break,
                    else => {
                        try out.print("{s}: KVM stopped at step {d}: {any}\n", .{ opts.image_path, step_no, o });
                        return error.KvmStopped;
                    },
                }
            };

            const pre = try g.view();
            // The guest's TF, which KVM's registers do not show.
            const guest_tf = lead.cpu.state.rflags() & F.tf != 0;
            recent[step_no % recent.len] = pre.pc();
            const insn = decodeAt(lead, pre);
            const shadow = insn != null and shadows(insn.?);
            const is_rep = insn != null and repString(insn.?);
            for (emus.items) |e| if (!e.failed and !e.done) {
                try e.step(1);
                if (is_rep) try e.finishRep(pre.rip);
            };

            // KVM's step, as the leading session's says.
            var how: How = .{ .rip = pre.rip, .guest_tf = guest_tf };
            const after = ks.viewFromCpu(lead.cpu);
            if (lead.events.items.len > 0 or (insn != null and noSingleStep(insn.?))) {
                how.at[0] = after.pc();
                // And at the next instruction, should KVM not take the
                // exception after all (not a branch's, and not the
                // instruction itself, which would stop it before it ran).
                if (insn) |i| {
                    const fall = pre.pc() +% i.len;
                    if (fall != after.pc()) how.at[1] = fall;
                }
                for (lead.events.items) |ev| if (ev.number == 1) {
                    // The guest's #DB (TF, INT1): delivered by hand. Not with
                    // a breakpoint at the next instruction, which would be
                    // reported with it.
                    how.deliver_db = true;
                    how.inject_first = lead.retired_last == 0;
                    how.at[1] = null;
                };
            }
            var o = try g.step(how, lead.portsFor());
            // A REP the hardware stepped a pass at a time after all.
            while (is_rep and o == .stepped and how.at[0] == null and (try g.view()).rip == pre.rip) o = try g.step(how, lead.portsFor());
            step_no += 1;
            res.steps += 1;
            const post = try g.view();
            if (shadow or prev_shadow) for (emus.items) |e| {
                if (!e.failed and !e.done and e.stop == null and e.cpu.state.rip != post.rip) try e.more(1);
            };
            prev_shadow = shadow;
            // HLT with IF clear: KVM's single step reports it past the HLT,
            // the interpreter stops on it.
            const hlt = insn != null and insn.?.op == .hlt and pre.rflags & F.if_ == 0;
            if (hlt and o == .stepped and post.rip == pre.rip + insn.?.len) o = .halted;

            // The FPU's state, after an instruction that can change it.
            const kfpu: ?abi.kvm_fpu = if (insn != null and touchesFpu(insn.?)) try g.vcpu.getFpu() else null;
            for (emus.items) |e| {
                if (e.failed or e.done) continue;
                var why: std.ArrayList(u8) = .empty;
                defer why.deinit(gpa);
                if (o == .halted and e.stop != null and e.cpu.state.rip == pre.rip) e.cpu.state.rip = post.rip;
                var w_ok = try compare(gpa, e, pre, insn, post, &why);
                if (kfpu) |kf| w_ok = try compareFpu(gpa, e, insn.?, kf, &why) and w_ok;
                if (o == .port_mismatch and e == lead) {
                    try why.print(gpa, " port {s} {x}:{d} {x} under KVM, not the interpreter's", .{ if (o.port_mismatch.write) "write" else "read", o.port_mismatch.port, o.port_mismatch.size, o.port_mismatch.value });
                } else if (o == .exit or o == .triple_fault) {
                    try why.print(gpa, " KVM stopped: {any}", .{o});
                } else if (e.port_pos != e.ports.items.len and e == lead) {
                    try why.print(gpa, " the interpreter's port access {any} not made under KVM", .{e.ports.items[e.port_pos]});
                }
                if (o == .halted) {
                    e.done = true;
                    if (e.stop == null) try why.appendSlice(gpa, " KVM halted, the interpreter did not");
                } else if (e.stop) |st| {
                    try why.print(gpa, " the interpreter stopped ({t}), KVM did not", .{st});
                }
                if (why.items.len > 0 or !w_ok) {
                    e.failed = true;
                    res.failures += 1;
                    try out.print("{s}: from the snapshot at step {d}: step {d} at pc {x}", .{ opts.image_path, e.start, step_no, pre.pc() });
                    if (insn) |i| try out.print(" ({t}, {d} bytes)", .{ i.op, i.len });
                    try out.print(":{s}\n  before: rflags {x} rax {x} rcx {x} rdx {x} rsp {x}\n  recent pcs:", .{ why.items, pre.rflags, pre.r[0], pre.r[1], pre.r[2], pre.r[4] });
                    for (0..recent.len) |k| try out.print(" {x}", .{recent[(step_no + 1 + k) % recent.len]});
                    try out.writeByte('\n');
                }
            }
            if (o == .halted) break;
            if (o != .stepped) {
                try out.print("{s}: KVM stopped at step {d}: {any}\n", .{ opts.image_path, step_no, o });
                res.failures += 1;
                break;
            }
        }
        if (step_no >= opts.max_steps) {
            try out.print("{s}: no halt in {d} steps\n", .{ opts.image_path, opts.max_steps });
            res.failures += 1;
        }
        if (next < points.len) {
            try out.print("{s}: the run ended at step {d}, before the start point {d}\n", .{ opts.image_path, step_no, points[next] });
            res.failures += 1;
        }
        for (emus.items) |e| addAdopted(res, e);
        return step_no;
    }
};

fn addAdopted(res: *Result, e: *const Emu) void {
    inline for (@typeInfo(Emu.Adopted).@"struct".fields) |f| {
        @field(res.adopted, f.name) += @field(e.adopted, f.name);
    }
}

/// Compare a session's state after its step with KVM's (`kv`), first
/// taking from KVM what the two may differ on (counted in `adopted`).
/// Differences go to `why`; false if there were any.
fn compare(gpa: Allocator, e: *Emu, pre: View, insn_opt: ?decode.Insn, kv: View, why: *std.ArrayList(u8)) !bool {
    const st = &e.cpu.state;
    var ev = ks.viewFromCpu(e.cpu);
    // TF: KVM hides it (its own and the guest's) while it single-steps.
    // RF: hardware's is not QEMU's (oracle_x86.py).
    var ignore: u64 = F.tf | F.rf;
    // QEMU loads a null SS on an interrupt through an IST at the same
    // CPL; hardware loads one only when the CPL changes.
    if (e.events.items.len > 0 and !ev.seg[x86.cpu.ss].present() and kv.seg[x86.cpu.ss].present() and ev.cpl == kv.cpl and pre.cpl == kv.cpl) {
        const ss = x86.cpu.ss;
        st.seg_sel[ss] = kv.seg[ss].sel;
        st.seg_base[ss] = kv.seg[ss].base;
        st.seg_limit[ss] = kv.seg[ss].limit;
        st.seg_attr[ss] = kv.seg[ss].attr;
        e.adopted.ist_ss += 1;
        ev = ks.viewFromCpu(e.cpu);
    }
    if (insn_opt) |insn| {
        const undef = ks.undefinedFlags(insn, ks.shiftCount(insn, pre.r[1]));
        if (undef != 0 and (ev.rflags ^ kv.rflags) & undef != 0) {
            st.setRflags((ev.rflags & ~undef) | (kv.rflags & undef));
            e.adopted.undefined_flags += 1;
        }
        switch (insn.op) {
            // RDMSR whatever the MSR: KVM's (the host's) values are not
            // QEMU's, which the interpreter gives (the TSC reads 0 there).
            .rdtsc, .rdtscp, .rdmsr => {
                st.r[0] = kv.r[0];
                st.r[2] = kv.r[2];
                if (insn.op == .rdtscp) st.r[1] = kv.r[1];
                e.adopted.timestamp += 1;
            },
            .cpuid => {
                // KVM answers leaf 0xd's EBX (the XSAVE area's size)
                // itself, though qemu64 has no XSAVE.
                if (!std.mem.eql(u64, ev.r[0..4], kv.r[0..4])) e.adopted.cpuid += 1;
                st.r[0..4].* = kv.r[0..4].*;
            },
            // BSF/BSR of zero: QEMU zero-extends a 32-bit destination,
            // hardware keeps all 64 bits.
            .bsf, .bsr => if (insn.ops[0] == .reg) {
                const n = insn.ops[0].reg.num();
                if (st.r[n] != kv.r[n] and kv.rflags & F.zf != 0) {
                    st.r[n] = kv.r[n];
                    e.adopted.bsf_zero += 1;
                }
            },
            // SHLD/SHRD past the operand size: the result is undefined.
            .shld, .shrd => if (undef & F.zf != 0 and insn.ops[0] == .reg) {
                const n = insn.ops[0].reg.num();
                if (st.r[n] != kv.r[n]) {
                    st.r[n] = kv.r[n];
                    e.adopted.shift_result += 1;
                }
            },
            // QEMU's SYSCALL clears every arithmetic flag with FMASK's.
            .syscall => if ((ev.rflags ^ kv.rflags) & F.arith != 0) {
                st.setRflags((ev.rflags & ~F.arith) | (kv.rflags & F.arith));
                e.adopted.syscall_flags += 1;
            },
            // SYSRET's SS RPL: QEMU ORs in 3, as Intel; AMD keeps STAR's.
            .sysret => if (ev.seg[x86.cpu.ss].sel != kv.seg[x86.cpu.ss].sel) {
                st.seg_sel[x86.cpu.ss] = kv.seg[x86.cpu.ss].sel;
                e.adopted.sysret_ss += 1;
            },
            else => {},
        }
        ev = ks.viewFromCpu(e.cpu);
    }
    const start = why.items.len;
    for (0..16) |i| if (ev.r[i] != kv.r[i]) try why.print(gpa, " {s} kvm={x} emu={x}", .{ ks.gpr_names[i], kv.r[i], ev.r[i] });
    if (ev.rip != kv.rip) try why.print(gpa, " rip kvm={x} emu={x}", .{ kv.rip, ev.rip });
    if ((ev.rflags ^ kv.rflags) & ~ignore != 0) try why.print(gpa, " rflags kvm={x} emu={x}", .{ kv.rflags, ev.rflags });
    for (0..6) |i| try segDiff(gpa, why, ks.seg_names[i], i >= 4, ev.seg[i], kv.seg[i]);
    try segDiff(gpa, why, "ldtr", false, ev.ldtr, kv.ldtr);
    try segDiff(gpa, why, "tr", false, ev.tr, kv.tr);
    inline for (.{ "gdtr_base", "gdtr_limit", "idtr_base", "idtr_limit", "cr0", "cr2", "cr3", "cr4", "efer", "cpl" }) |f| {
        if (@field(ev, f) != @field(kv, f)) try why.print(gpa, " {s} kvm={x} emu={x}", .{ f, @field(kv, f), @field(ev, f) });
    }
    ignore = 0;
    return why.items.len == start;
}

/// Can `insn` change the FPU's state (x87, MMX, SSE and their state
/// instructions)? What the check reads KVM's FPU for.
fn touchesFpu(insn: decode.Insn) bool {
    if (insn.map == .one) return (insn.opcode >= 0xd8 and insn.opcode <= 0xdf) or insn.op == .wait;
    return insn.map == .x0f and switch (insn.op) {
        .fxrstor, .fxrstor64, .ldmxcsr, .emms => true,
        else => for (insn.operands()) |o| {
            if (o == .reg and @intFromEnum(o.reg) >= @intFromEnum(decode.Reg.mm0) and
                @intFromEnum(o.reg) <= @intFromEnum(decode.Reg.xmm15)) break true;
        } else false,
    };
}

/// Where QEMU computes what hardware does not (oracle_x86.py): RCP and
/// RSQRT (exact there, approximations here), and the x87's
/// transcendentals (QEMU's own polynomials and the host's libm) -- KVM's
/// FPU state is taken.
fn fpuAdopt(insn: decode.Insn) bool {
    return switch (insn.op) {
        .rcpps, .rcpss, .rsqrtps, .rsqrtss, .f2xm1, .fyl2x, .fyl2xp1, .fptan, .fpatan, .fsin, .fcos, .fsincos => true,
        else => false,
    };
}

/// Compare the FPU with KVM's `kf`: FCW, FSW (less C1, which QEMU never
/// sets for a rounded-up result), the abridged tags, MXCSR, ST(0)-ST(7)
/// and the XMM registers. FIP, FDP and the opcode are not compared.
fn compareFpu(gpa: Allocator, e: *Emu, insn: decode.Insn, kf: abi.kvm_fpu, why: *std.ArrayList(u8)) !bool {
    const st = &e.cpu.state;
    var ef = ks.fpuFromState(st);
    const c1: u16 = 0x200;
    const same = ef.fcw == kf.fcw and (ef.fsw ^ kf.fsw) & ~c1 == 0 and ef.ftwx == kf.ftwx and ef.mxcsr == kf.mxcsr and
        std.mem.eql(u8, std.mem.sliceAsBytes(&ef.xmm), std.mem.sliceAsBytes(&kf.xmm)) and
        for (0..8) |i| {
            if (!std.mem.eql(u8, ef.fpr[i][0..10], kf.fpr[i][0..10])) break false;
        } else true;
    if (same) return true;
    if (fpuAdopt(insn)) {
        var k = kf;
        k.last_ip = st.fpip;
        k.last_dp = st.fpdp;
        const keep = .{ st.fpcs, st.fpds };
        ks.loadFpu(st, k);
        st.fpcs = keep[0];
        st.fpds = keep[1];
        e.adopted.fpu += 1;
        ef = ks.fpuFromState(st);
        return true;
    }
    try why.print(gpa, " fpu: fcw kvm={x} emu={x} fsw kvm={x} emu={x} ftw kvm={x} emu={x} mxcsr kvm={x} emu={x}", .{ kf.fcw, ef.fcw, kf.fsw, ef.fsw, kf.ftwx, ef.ftwx, kf.mxcsr, ef.mxcsr });
    for (0..8) |i| if (!std.mem.eql(u8, ef.fpr[i][0..10], kf.fpr[i][0..10]))
        try why.print(gpa, " st{d} kvm={x} emu={x}", .{ i, std.mem.readInt(u80, kf.fpr[i][0..10], .little), std.mem.readInt(u80, ef.fpr[i][0..10], .little) });
    for (0..16) |i| if (!std.mem.eql(u8, &ef.xmm[i], &kf.xmm[i]))
        try why.print(gpa, " xmm{d} kvm={x} emu={x}", .{ i, std.mem.readInt(u128, &kf.xmm[i], .little), std.mem.readInt(u128, &ef.xmm[i], .little) });
    return false;
}

fn segDiff(gpa: Allocator, why: *std.ArrayList(u8), name: []const u8, has_base: bool, e: ks.Seg, k: ks.Seg) !void {
    // A segment loaded with a null selector: the selector (and FS/GS's
    // base) is all that is left of it.
    const same = if (!e.present() and !k.present())
        e.sel == k.sel and (!has_base or e.base == k.base)
    else
        e.sel == k.sel and e.base == k.base and e.limit == k.limit and (e.attr ^ k.attr) & ks.attr_flags == 0;
    if (!same) try why.print(gpa, " {s} kvm={x}:{x}:{x}:{x} emu={x}:{x}:{x}:{x}", .{ name, k.sel, k.base, k.limit, k.attr, e.sel, e.base, e.limit, e.attr });
}
