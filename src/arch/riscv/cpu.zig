//! The RISC-V CPU (RV32IMAC, Zicsr, Zifencei; M, S and U modes; PLAN.md
//! M13): register state, the engine interface, the CSRs and the trap
//! model -- synchronous exceptions and interrupts, delegated to S-mode by
//! medeleg/mideleg, MRET/SRET, WFI -- as QEMU's virt has them with the
//! CPU oracle_riscv.py pins.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../ir.zig");
const interp = ir.interp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");

pub const HelperId = lift.HelperId;

/// The state the IR sees: the GPRs (x0 stays zero) and the PC.
pub const State = extern struct {
    x: [32]u32 = @splat(0),
    pc: u32 = 0,
};

const layout = lift.Layout{
    .x = @offsetOf(State, "x"),
    .pc = @offsetOf(State, "pc"),
};

/// What differs between the cores ladybug models.
pub const Model = struct {
    /// misa: MXL = 1 and the extensions (A C I M S U for "rv32imac").
    misa: u32,
    mvendorid: u32,
    marchid: u32,
    mimpid: u32,

    pub fn named(name: []const u8) ?Model {
        // QEMU's generic rv32, with what oracle_riscv.py turns off.
        if (std.mem.eql(u8, name, "rv32")) return .{
            .misa = 0x4014_1105,
            .mvendorid = 0,
            .marchid = 0x2a,
            .mimpid = 0,
        };
        return null;
    }

    pub const known = "rv32";
};

pub const Config = struct {
    model: Model,
    /// What QEMU's reset ROM leaves for a `-kernel`: a1 the device tree's
    /// address, a2 the fw_dynamic_info's.
    fdt_addr: u32 = 0,
    dynamic_info: u32 = 0x1028,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
};

/// The privilege levels.
pub const Priv = enum(u8) { user = 0, supervisor = 1, machine = 3 };

/// The CSRs that hold state.
pub const Csr = extern struct {
    mstatus: u32 = 0,
    medeleg: u32 = 0,
    mideleg: u32 = 0,
    mie: u32 = 0,
    /// The bits of mip software writes (SSIP, STIP, SEIP); the rest come
    /// from `ip_hw`.
    mip_sw: u32 = 0,
    mtvec: u32 = 0,
    mscratch: u32 = 0,
    mepc: u32 = 0,
    mcause: u32 = 0,
    mtval: u32 = 0,
    mcounteren: u32 = 0,
    mcountinhibit: u32 = 0,
    menvcfg: u32 = 0,
    stvec: u32 = 0,
    sscratch: u32 = 0,
    sepc: u32 = 0,
    scause: u32 = 0,
    stval: u32 = 0,
    scounteren: u32 = 0,
    senvcfg: u32 = 0,
    satp: u32 = 0,
    pmpcfg: [4]u32 = @splat(0),
    pmpaddr: [16]u32 = @splat(0),
    /// The interrupt lines devices drive, as mip bits (MSIP, MTIP, MEIP,
    /// SEIP).
    ip_hw: u32 = 0,
    /// The cycle and instret counters are the machine clock less these.
    cycle_base: u64 = 0,
    instret_base: u64 = 0,
    priv: Priv = .machine,
};

/// mstatus bits.
pub const MS = struct {
    pub const sie: u32 = 1 << 1;
    pub const mie: u32 = 1 << 3;
    pub const spie: u32 = 1 << 5;
    pub const mpie: u32 = 1 << 7;
    pub const spp: u32 = 1 << 8;
    pub const mpp: u32 = 3 << 11;
    pub const mprv: u32 = 1 << 17;
    pub const sum: u32 = 1 << 18;
    pub const mxr: u32 = 1 << 19;
    pub const tvm: u32 = 1 << 20;
    pub const tw: u32 = 1 << 21;
    pub const tsr: u32 = 1 << 22;
    /// What a write to mstatus can change.
    pub const writable: u32 = sie | mie | spie | mpie | spp | mpp | mprv | sum | mxr | tvm | tw | tsr;
    /// sstatus's view.
    pub const sview: u32 = sie | spie | spp | sum | mxr;
};

/// Interrupt bits (mip, mie) and causes.
pub const IP = struct {
    pub const ssi: u32 = 1 << 1;
    pub const msi: u32 = 1 << 3;
    pub const sti: u32 = 1 << 5;
    pub const mti: u32 = 1 << 7;
    pub const sei: u32 = 1 << 9;
    pub const mei: u32 = 1 << 11;
    /// The ones software writes in mip (SEIP is or-ed with the line).
    pub const sw: u32 = ssi | sti | sei;
    pub const all: u32 = ssi | msi | sti | mti | sei | mei;
    /// What S-mode may delegate.
    pub const s_all: u32 = ssi | sti | sei;
    /// Priority, highest first.
    pub const order = [_]u5{ 11, 3, 7, 9, 1, 5 };
};

/// The synchronous causes the CPU raises itself.
pub const Exc = struct {
    pub const fetch_access: u32 = 1;
    pub const illegal: u32 = 2;
    pub const load_misaligned: u32 = 4;
    pub const load_access: u32 = 5;
    pub const store_misaligned: u32 = 6;
    pub const store_access: u32 = 7;
    pub const fetch_page: u32 = 12;
    pub const load_page: u32 = 13;
    pub const store_page: u32 = 15;
    /// What medeleg can delegate: everything but ECALL from M (11) and
    /// the reserved causes.
    pub const delegable: u32 = 0xb3ff;
};

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    csr: Csr = .{},
    stop: ?Stop = null,
    redirect: bool = false,
    /// The exception just raised takes its instruction's time (see
    /// `exceptionTimed`).
    exc_timed: bool = false,
    trace_events: ?emu.trace.EventSink = null,
    sleeping: enum { awake, wfi } = .awake,
    sleep_pc: u64 = 0,
    monitor: interp.Monitor = .{},
    /// Misalignment faults only where an access asks for it (the A
    /// extension's): the runtime flag stays clear.
    unalign_trap: bool = false,
    exit_request: bool = false,
    last_retired: u64 = 0,

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        state: State,
        csr: Csr,
        sleeping: @FieldType(Cpu, "sleeping"),
        sleep_pc: u64,
        monitor: interp.Monitor,
        exit_request: bool,
        last_retired: u64,
    };

    pub fn saveCore(self: *const Cpu) Core {
        return .{
            .state = self.state,
            .csr = self.csr,
            .sleeping = self.sleeping,
            .sleep_pc = self.sleep_pc,
            .monitor = self.monitor,
            .exit_request = self.exit_request,
            .last_retired = self.last_retired,
        };
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        self.state = c.state;
        self.csr = c.csr;
        self.sleeping = c.sleeping;
        self.sleep_pc = c.sleep_pc;
        self.monitor = c.monitor;
        self.exit_request = c.exit_request;
        self.last_retired = c.last_retired;
        self.stop = null;
        self.redirect = false;
        self.space.tlb.flush();
    }

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        self.* = .{ .space = space, .cfg = cfg };
        space.tlb.flush();
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        gpa.destroy(self);
    }

    /// Start at `entry` as QEMU's virt does after its reset ROM (at
    /// 0x1000) has run for a `-kernel`: M-mode, a0 = the hart ID (0), a1
    /// = the device tree, a2 = the fw_dynamic_info, t0 = the entry.
    pub fn resetAt(self: *Cpu, entry: u64) ?Stop {
        self.state = .{};
        self.state.x[5] = @truncate(entry);
        self.state.x[11] = self.cfg.fdt_addr;
        self.state.x[12] = self.cfg.dynamic_info;
        self.state.pc = @truncate(entry);
        self.csr = .{};
        self.stop = null;
        self.sleeping = .awake;
        self.monitor.clear();
        self.exit_request = false;
        self.last_retired = 0;
        self.space.tlb.flush();
        return null;
    }

    // -- engine interface ----------------------------------------------------

    pub fn stateBytes(self: *Cpu) []u8 {
        return std.mem.asBytes(&self.state);
    }

    pub fn pc(self: *Cpu) u64 {
        return self.state.pc;
    }

    /// What `pc` and `mode` read between blocks.
    pub const engine_state: []const [2]u32 = &.{
        .{ @offsetOf(State, "pc"), 4 },
    };

    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        _ = extra;
        self.state.pc = @truncate(at);
    }

    /// The block key's mode: the privilege.
    pub fn mode(self: *Cpu) u64 {
        return @intFromEnum(self.csr.priv);
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        _ = self;
        return lift.translate(space, layout, .{}, at, m, max_insns, b);
    }

    pub fn monitorPtr(self: *Cpu) *interp.Monitor {
        return &self.monitor;
    }

    pub fn trapUnalignedPtr(self: *Cpu) *const bool {
        return &self.unalign_trap;
    }

    pub fn exitRequestPtr(self: *Cpu) *bool {
        return &self.exit_request;
    }

    pub fn takeStop(self: *Cpu) ?Stop {
        defer self.stop = null;
        return self.stop;
    }

    pub fn redirected(self: *Cpu) bool {
        defer self.redirect = false;
        return self.redirect;
    }

    pub fn isSleeping(self: *Cpu) bool {
        return self.sleeping != .awake;
    }

    /// While waiting: nothing of the core's own wakes it (the timer is a
    /// device).
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        _ = self;
        _ = now;
        return null;
    }

    /// Does the exception a helper just raised take its instruction's
    /// time? QEMU raises ECALL, EBREAK and an illegal instruction without
    /// rewinding icount, so they count; a memory fault does not.
    pub fn exceptionTimed(self: *Cpu) bool {
        defer self.exc_timed = false;
        return self.exc_timed;
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return .{ .wfi = self.sleep_pc };
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    /// A fetch, load or store failed: an access fault, a misaligned
    /// access (the A extension's; plain loads and stores may be
    /// misaligned) -- or a stop, with --stop-on-fault. An AMO's fault is
    /// a store's whichever half of it faulted.
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        if (self.cfg.stop_on_fault) {
            return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        const store = f.kind == .write or (f.kind == .read and self.isAmo(@truncate(f.pc)));
        const misaligned = f.err == error.Unaligned;
        const cause: u32 = switch (f.kind) {
            .fetch => Exc.fetch_access,
            else => if (store)
                (if (misaligned) Exc.store_misaligned else Exc.store_access)
            else if (misaligned) Exc.load_misaligned else Exc.load_access,
        };
        self.logFault(switch (cause) {
            Exc.fetch_access => "instruction access fault",
            Exc.load_misaligned => "load address misaligned",
            Exc.load_access => "load access fault",
            Exc.store_misaligned => "store/AMO address misaligned",
            else => "store/AMO access fault",
        }, f.pc, 0);
        self.trap(cause, false, @truncate(f.pc), @truncate(f.va));
        return null;
    }

    /// Is the instruction at `at` an AMO (not LR, which is a load)?
    fn isAmo(self: *Cpu, at: u32) bool {
        const w: u32 = @truncate(self.space.fetch(at, 4, .little) catch return false);
        return w & 0x7f == 0x2f and w >> 27 != 2;
    }

    /// Between blocks: an interrupt the hart would take. A pending and
    /// enabled one wakes WFI whether or not it is taken.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        self.last_retired = now;
        const pend = self.mip() & self.csr.mie;
        if (pend != 0) self.sleeping = .awake;
        if (self.pendingInterrupt()) |cause| {
            settle.run();
            self.trap(cause, true, self.state.pc, 0);
        }
        return null;
    }

    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        return formatTrace(std.mem.asBytes(&self.state), 0, w, at);
    }

    pub fn traceFlags(self: *const Cpu) u32 {
        _ = self;
        return 0;
    }

    /// The pinned RISC-V trace line (tests/firmware/oracle_riscv.py): `pc
    /// x1-x31`, each %08x.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        _ = flags;
        var st: State = .{};
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
        for (1..32) |i| try w.print(" x{d}={x:0>8}", .{ i, st.x[i] });
        try w.writeByte('\n');
    }

    /// mstatus, the register a debugger shows beside the GPRs.
    pub fn status(self: *const Cpu) u64 {
        return self.csr.mstatus;
    }

    pub fn regSink(self: *Cpu) emu.inject.RegSink {
        return .{ .ctx = self, .set = regSet };
    }

    fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (reg > 0 and reg < 32) self.state.x[reg] = @truncate(value);
    }

    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    /// Interrupt lines by their mip bit: 3 MSIP, 7 MTIP, 9 SEIP, 11 MEIP.
    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        if (irq > 11) return;
        const b = @as(u32, 1) << @intCast(irq);
        if (b & (IP.msi | IP.mti | IP.sei | IP.mei) == 0) return;
        const was = self.csr.ip_hw;
        if (level) self.csr.ip_hw |= b else self.csr.ip_hw &= ~b;
        if (self.csr.ip_hw != was) self.exit_request = true;
    }

    // -- the trap model --------------------------------------------------------

    fn mip(self: *const Cpu) u32 {
        return self.csr.mip_sw | self.csr.ip_hw;
    }

    /// The interrupt the hart takes now, by priority, if any: one not
    /// delegated is taken below M-mode or in M-mode with MIE; a delegated
    /// one below S-mode or in S-mode with SIE.
    fn pendingInterrupt(self: *const Cpu) ?u32 {
        const c = &self.csr;
        const pend = self.mip() & c.mie;
        if (pend == 0) return null;
        const m_on = c.priv != .machine or c.mstatus & MS.mie != 0;
        const s_on = c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.sie != 0);
        var m_pend = pend & ~c.mideleg;
        if (!m_on) m_pend = 0;
        var s_pend = pend & c.mideleg;
        if (!s_on or c.priv == .machine) s_pend = 0;
        const take = if (m_pend != 0) m_pend else s_pend;
        if (take == 0) return null;
        for (IP.order) |n| {
            if (take & (@as(u32, 1) << n) != 0) return n;
        }
        return null;
    }

    /// Take trap `cause` (an interrupt if `int`) at `at`: to S-mode if it
    /// is delegated and the hart is not in M-mode, else to M-mode.
    fn trap(self: *Cpu, cause: u32, int: bool, at: u32, tval: u32) void {
        const c = &self.csr;
        const deleg = if (int) c.mideleg else c.medeleg;
        const to_s = c.priv != .machine and deleg & (@as(u32, 1) << @intCast(cause)) != 0;
        const code = cause | (if (int) @as(u32, 1) << 31 else 0);
        const was = c.priv;
        if (to_s) {
            c.sepc = at;
            c.scause = code;
            c.stval = tval;
            var st = c.mstatus & ~(MS.spie | MS.sie | MS.spp);
            if (c.mstatus & MS.sie != 0) st |= MS.spie;
            if (was != .user) st |= MS.spp;
            c.mstatus = st;
            c.priv = .supervisor;
            self.state.pc = vector(c.stvec, cause, int);
        } else {
            c.mepc = at;
            c.mcause = code;
            c.mtval = tval;
            var st = c.mstatus & ~(MS.mpie | MS.mie | MS.mpp);
            if (c.mstatus & MS.mie != 0) st |= MS.mpie;
            st |= @as(u32, @intFromEnum(was)) << 11;
            c.mstatus = st;
            c.priv = .machine;
            self.state.pc = vector(c.mtvec, cause, int);
        }
        if (was != c.priv) self.space.tlb.flush();
        self.sleeping = .awake;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = code, .from = at, .to = self.state.pc });
    }

    /// Where a trap goes: xtvec's base, plus 4 x the cause for an
    /// interrupt in vectored mode.
    fn vector(tvec: u32, cause: u32, int: bool) u32 {
        const base = tvec & ~@as(u32, 3);
        return if (int and tvec & 3 == 1) base +% 4 *% cause else base;
    }

    // -- the CSRs ---------------------------------------------------------------

    /// The cycle and instret counters' value now.
    fn counter(self: *const Cpu, base: u64) u64 {
        return self.last_retired +% 1 -% base;
    }

    /// Read CSR `n`, or null if it does not exist or the privilege may not
    /// read it.
    fn csrRead(self: *Cpu, n: u32) ?u32 {
        const c = &self.csr;
        if (@intFromEnum(c.priv) < (n >> 8) & 3) return null;
        return switch (n) {
            // The user counters, as mcounteren/scounteren allow them.
            0xc00, 0xc02, 0xc80, 0xc82 => {
                const b: u32 = if (n & 0x7f == 0) 1 else 4;
                if (c.priv != .machine and c.mcounteren & b == 0) return null;
                if (c.priv == .user and c.scounteren & b == 0) return null;
                const v = self.counter(if (n & 0x7f == 0) c.cycle_base else c.instret_base);
                return @truncate(if (n >= 0xc80) v >> 32 else v);
            },
            0x100 => c.mstatus & MS.sview,
            0x104 => c.mie & c.mideleg,
            0x105 => c.stvec,
            0x106 => c.scounteren,
            0x10a => c.senvcfg,
            0x140 => c.sscratch,
            0x141 => c.sepc,
            0x142 => c.scause,
            0x143 => c.stval,
            0x144 => self.mip() & c.mideleg,
            0x180 => if (c.priv == .supervisor and c.mstatus & MS.tvm != 0) null else c.satp,
            0x300 => c.mstatus,
            0x301 => self.cfg.model.misa,
            0x302 => c.medeleg,
            0x303 => c.mideleg,
            0x304 => c.mie,
            0x305 => c.mtvec,
            0x306 => c.mcounteren,
            0x30a => c.menvcfg,
            0x310, 0x31a => 0, // mstatush, menvcfgh
            0x320 => c.mcountinhibit,
            0x340 => c.mscratch,
            0x341 => c.mepc,
            0x342 => c.mcause,
            0x343 => c.mtval,
            0x344 => self.mip(),
            0x3a0...0x3a3 => c.pmpcfg[n - 0x3a0],
            0x3b0...0x3bf => c.pmpaddr[n - 0x3b0],
            0xb00, 0xb02, 0xb80, 0xb82 => {
                const v = self.counter(if (n & 0x7f == 0) c.cycle_base else c.instret_base);
                return @truncate(if (n >= 0xb80) v >> 32 else v);
            },
            0xb03...0xb1f, 0xb83...0xb9f, 0x323...0x33f => 0, // hpm counters and events
            0xf11 => self.cfg.model.mvendorid,
            0xf12 => self.cfg.model.marchid,
            0xf13 => self.cfg.model.mimpid,
            0xf14 => 0, // mhartid
            0xf15 => 0, // mconfigptr
            else => null,
        };
    }

    /// Write CSR `n` (known to exist and be readable); false if it may not
    /// be written.
    fn csrWrite(self: *Cpu, n: u32, v: u32) bool {
        const c = &self.csr;
        if ((n >> 10) & 3 == 3) return false;
        switch (n) {
            0x100 => c.mstatus = (c.mstatus & ~MS.sview) | (v & MS.sview),
            0x104 => c.mie = (c.mie & ~c.mideleg) | (v & c.mideleg),
            0x105 => if (v & 3 < 2) {
                c.stvec = v;
            },
            0x106 => c.scounteren = v,
            0x10a => c.senvcfg = v & 1,
            0x140 => c.sscratch = v,
            0x141 => c.sepc = v & ~@as(u32, 1),
            0x142 => c.scause = v,
            0x143 => c.stval = v,
            0x144 => c.mip_sw = (c.mip_sw & ~(c.mideleg & IP.ssi)) | (v & c.mideleg & IP.ssi),
            0x180 => {
                // Bare or Sv32.
                c.satp = v;
                self.space.tlb.flush();
            },
            0x300 => {
                var nv = (c.mstatus & ~MS.writable) | (v & MS.writable);
                // MPP = 2 is reserved: the old value stays.
                if ((nv & MS.mpp) >> 11 == 2) nv = (nv & ~MS.mpp) | (c.mstatus & MS.mpp);
                c.mstatus = nv;
                self.space.tlb.flush();
            },
            0x301 => {}, // misa: fixed
            0x302 => c.medeleg = v & Exc.delegable,
            0x303 => c.mideleg = v & IP.s_all,
            0x304 => c.mie = v & IP.all,
            0x305 => if (v & 3 < 2) {
                c.mtvec = v;
            },
            0x306 => c.mcounteren = v,
            0x30a => c.menvcfg = v & 1,
            0x310, 0x31a => {},
            0x320 => c.mcountinhibit = v & ~@as(u32, 2),
            0x340 => c.mscratch = v,
            0x341 => c.mepc = v & ~@as(u32, 1),
            0x342 => c.mcause = v,
            0x343 => c.mtval = v,
            0x344 => c.mip_sw = v & IP.sw,
            0x3a0...0x3a3 => c.pmpcfg[n - 0x3a0] = v,
            0x3b0...0x3bf => c.pmpaddr[n - 0x3b0] = v,
            0xb00, 0xb80 => {
                const cur = self.counter(c.cycle_base);
                const nv: u64 = if (n == 0xb00) (cur & ~@as(u64, 0xffff_ffff)) | v else (cur & 0xffff_ffff) | @as(u64, v) << 32;
                c.cycle_base = self.last_retired +% 1 -% nv;
            },
            0xb02, 0xb82 => {
                const cur = self.counter(c.instret_base);
                const nv: u64 = if (n == 0xb02) (cur & ~@as(u64, 0xffff_ffff)) | v else (cur & 0xffff_ffff) | @as(u64, v) << 32;
                c.instret_base = self.last_retired +% 1 -% nv;
            },
            else => {},
        }
        return true;
    }

    // -- helpers ---------------------------------------------------------------

    fn from(ctx: ?*anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
        self.stop = s;
        return interp.HelperError.Stop;
    }

    fn logFault(self: *Cpu, what: []const u8, at: u64, word: u32) void {
        if (self.cfg.fault_log) |w| {
            w.print("fault: {s} at pc=0x{x:0>8} (insn 0x{x:0>8})\n", .{ what, at, word }) catch {};
            w.flush() catch {};
        }
    }

    /// Raise an exception from a helper: the trap is taken (or, with
    /// --stop-on-fault, a stop), and the block is left.
    fn raise(self: *Cpu, cause: u32, at: u32, tval: u32, word: u32) interp.HelperError {
        if (cause != lift.Cause.breakpoint and cause < lift.Cause.ecall_u) self.logFault(switch (cause) {
            lift.Cause.illegal => "illegal instruction",
            else => "exception",
        }, at, word);
        if (self.cfg.stop_on_fault) {
            if (cause == lift.Cause.breakpoint) return self.stopWith(.{ .bkpt = .{ .pc = at, .imm = 0 } });
            if (cause == lift.Cause.illegal) return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = word } });
        }
        self.trap(cause, false, at, tval);
        self.redirect = true;
        self.exc_timed = true;
        return interp.HelperError.Stop;
    }

    /// ECALL (by privilege), EBREAK, an illegal instruction.
    fn hException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        var cause: u32 = @truncate(args[1]);
        const tval: u32 = @truncate(args[2]);
        if (cause == lift.Cause.ecall_u) cause += @intFromEnum(self.csr.priv);
        return self.raise(cause, at, tval, tval);
    }

    /// CSRRW/CSRRS/CSRRC (and the immediate forms): read unless CSRRW
    /// writes x0, write unless CSRRS/CSRRC's source is x0 (or 0); either
    /// that the privilege may not do is an illegal instruction.
    fn hCsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at: u32 = @truncate(args[0]);
        const w: u32 = @truncate(args[1]);
        const v: u32 = @truncate(args[2]);
        const n = w >> 20;
        const f3 = (w >> 12) & 3;
        const src = (w >> 15) & 0x1f;
        const writes = f3 == 1 or src != 0;
        const old = self.csrRead(n) orelse return self.raise(lift.Cause.illegal, at, w, w);
        if (writes) {
            const nv = switch (f3) {
                1 => v,
                2 => old | v,
                else => old & ~v,
            };
            if (!self.csrWrite(n, nv)) return self.raise(lift.Cause.illegal, at, w, w);
        }
        return old;
    }

    /// MRET, SRET, WFI, SFENCE.VMA.
    fn hSystem(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const op: u32 = @truncate(args[0]);
        const at: u32 = @truncate(args[1]);
        const word: u32 = @truncate(args[2]);
        const c = &self.csr;
        switch (op) {
            lift.Sys.mret => {
                if (c.priv != .machine) return self.raise(lift.Cause.illegal, at, word, word);
                const to: Priv = @enumFromInt((c.mstatus & MS.mpp) >> 11);
                var st = c.mstatus & ~(MS.mie | MS.mpp);
                if (c.mstatus & MS.mpie != 0) st |= MS.mie;
                st |= MS.mpie;
                if (to != .machine) st &= ~MS.mprv;
                c.mstatus = st;
                c.priv = to;
                self.state.pc = c.mepc;
            },
            lift.Sys.sret => {
                if (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tsr != 0))
                    return self.raise(lift.Cause.illegal, at, word, word);
                const to: Priv = if (c.mstatus & MS.spp != 0) .supervisor else .user;
                var st = c.mstatus & ~(MS.sie | MS.spp);
                if (c.mstatus & MS.spie != 0) st |= MS.sie;
                st |= MS.spie;
                st &= ~MS.mprv;
                c.mstatus = st;
                c.priv = to;
                self.state.pc = c.sepc;
            },
            lift.Sys.wfi => {
                // Below M-mode it is illegal with TW, and always in U-mode.
                if (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tw != 0))
                    return self.raise(lift.Cause.illegal, at, word, word);
                if (self.mip() & c.mie == 0) {
                    self.sleeping = .wfi;
                    self.sleep_pc = at;
                }
                return 0;
            },
            lift.Sys.sfence_vma => {
                if (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tvm != 0))
                    return self.raise(lift.Cause.illegal, at, word, word);
                self.space.tlb.flush();
                return 0;
            },
            else => unreachable,
        }
        self.space.tlb.flush();
        return 0;
    }

    fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = ctx;
        _ = args;
        return 0;
    }

    const helper_table = blk: {
        const impl = .{
            .exception = hException,
            .csr = hCsr,
            .system = hSystem,
            .clock_sync = hClockSync,
        };
        const ids = std.enums.values(HelperId);
        var t: [ids.len]interp.Helper = undefined;
        for (ids) |id| t[@intFromEnum(id)] = @field(impl, @tagName(id));
        break :blk t;
    };

    pub fn helpers(self: *Cpu) []const interp.Helper {
        _ = self;
        return &helper_table;
    }

    pub fn clockSyncHelper() u64 {
        return @intFromEnum(HelperId.clock_sync);
    }
};
