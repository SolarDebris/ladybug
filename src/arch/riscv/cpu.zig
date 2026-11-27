//! The RISC-V CPU (RV32IMAC and RV64IMAC, Zicsr, Zifencei; M, S and U
//! modes; PLAN.md M13, M20 RV64): register state, the engine interface,
//! the CSRs and the trap model -- synchronous exceptions and interrupts,
//! delegated to S-mode by medeleg/mideleg, MRET/SRET, WFI -- as QEMU's
//! virt has them with the CPU oracle_riscv.py pins. `Hart(xlen)` is the
//! core of each width.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../ir.zig");
const interp = ir.interp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");
const sf = @import("../../ir/softfloat.zig");
const plic_mod = @import("plic.zig");
const esp = @import("esp32c3.zig");

pub const HelperId = lift.HelperId;

/// What differs between the cores ladybug models.
pub const Model = struct {
    /// misa: MXL (1 RV32, 2 RV64) and the extensions (A C I M S U for
    /// "rv32imac" and "rv64imac").
    misa: u64,
    mvendorid: u32,
    marchid: u32,
    mimpid: u32,
    /// Espressif's ESP32-C3 core as its QEMU fork has it (esp32c3.zig): its
    /// CSRs, cycle counter, mstatus mask and interrupt lines.
    esp32c3: bool = false,
    /// The extensions past IMAC (PLAN.md M24): F, D, the B parts, Zicond.
    ext: lift.Options = .{},

    /// The model `name` names on an `xlen`-bit hart.
    pub fn named(comptime xlen: u8, name: []const u8) ?Model {
        // QEMU's generic rv32 and rv64, with what oracle_riscv.py turns off.
        if (xlen == 32 and std.mem.eql(u8, name, "rv32")) return .{
            .misa = 0x4014_1105,
            .mvendorid = 0,
            .marchid = 0x2a,
            .mimpid = 0,
        };
        if (xlen == 64 and std.mem.eql(u8, name, "rv64")) return .{
            .misa = 0x8000_0000_0014_1105,
            .mvendorid = 0,
            .marchid = 0x2a,
            .mimpid = 0,
        };
        // QEMU's default rv32 and rv64 less what ladybug does not model (H,
        // Zfa, the cache-block ops, Zawrs, Sstc, Svadu; Sv57 on RV64), with
        // Zicond: oracle_riscv.py's GC_CPU and GC_CPU64 (PLAN.md M24). misa
        // reads A C D F I M S U.
        if (std.mem.eql(u8, name, if (xlen == 64) "rv64gc" else "rv32gc")) return .{
            .misa = if (xlen == 64) 0x8000_0000_0014_112d else 0x4014_112d,
            .mvendorid = 0,
            .marchid = 0x2a,
            .mimpid = 0,
            .ext = .{ .f = true, .d = true, .zba = true, .zbb = true, .zbc = true, .zbs = true, .zicond = true },
        };
        // The fork's EspRISCVCPU. It sets misa to I M C, but QEMU 9.2's
        // defaults win: misa reads A C D F H I M S U, and the hart has S and U
        // (A, F and D are there, but mstatus's WARL mask keeps FS off).
        if (xlen == 32 and std.mem.eql(u8, name, "esp32c3")) return .{
            .misa = 0x4014_11ad,
            .mvendorid = 0,
            .marchid = 0,
            .mimpid = 0,
            .esp32c3 = true,
        };
        return null;
    }

    pub fn known(comptime xlen: u8) []const u8 {
        return if (xlen == 64) "rv64, rv64gc" else "rv32, rv32gc, esp32c3";
    }
};

pub const Config = struct {
    model: Model,
    /// What QEMU's reset ROM leaves for a `-kernel`: a1 the device tree's
    /// address, a2 the fw_dynamic_info's.
    fdt_addr: u64 = 0,
    dynamic_info: u64 = 0x1028,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    console: ?*std.Io.Writer = null,
    /// Time, as QEMU's virt keeps it under -icount: each instruction
    /// `tick_ns` ns of virtual time, the first `boot_ticks` of them the
    /// reset ROM's. mcycle counts ns, minstret instructions (both with
    /// the one reading them), and `time` the ACLINT's mtime at `time_hz`
    /// (the ACLINT keeps the same).
    tick_ns: u32 = 1,
    boot_ticks: u32 = 0,
    time_hz: u64 = 10_000_000,
    /// Time to the instruction: CSR reads see the instruction doing them.
    exact_time: bool = false,
    /// The ACLINT (virt's: MSWI at +0, MTIMER's mtimecmp at +0x4000 and
    /// mtime at +0xbff8), and the PLIC whose context outputs are MEIP and
    /// SEIP -- with one, a device's interrupt lines are its sources.
    aclint_base: ?u64 = null,
    plic_base: ?u64 = null,
    /// virt's sifive_test device (its "test" node: the syscon the device
    /// tree's poweroff and reboot write): 0x5555 or 0x3333 stops the run,
    /// 0x7777 asks for a reset.
    test_base: ?u64 = null,
    /// Where a Linux boot enters (OpenSBI, at the start of RAM) instead of
    /// the image's entry; t0 holds it, as QEMU's reset ROM leaves it.
    boot_entry: ?u64 = null,
    /// The ESP32-C3's interrupt matrix (esp32c3.zig), with an `esp32c3`
    /// model: a device's interrupt lines are its sources.
    esp_matrix_base: ?u64 = null,
    /// This hart's ID (mhartid), of `harts` (PLAN.md M19). Hart 0 owns the
    /// ACLINT, the PLIC's sources and the test device; with several, every
    /// hart starts in QEMU's reset ROM at 0x1000 (`rom_start`), as virt's
    /// harts all do, and runs it.
    hart: u8 = 0,
    harts: u8 = 1,
    rom_start: bool = false,
    /// The F state in each trace line (a machine file's `"fpu"`).
    trace_fp: bool = false,
};

/// The privilege levels.
pub const Priv = enum(u8) { user = 0, supervisor = 1, machine = 3 };

/// mstatus bits in an XLEN-wide register.
pub fn MsOf(comptime T: type) type {
    return struct {
        pub const sie: T = 1 << 1;
        pub const mie: T = 1 << 3;
        pub const spie: T = 1 << 5;
        pub const mpie: T = 1 << 7;
        pub const spp: T = 1 << 8;
        pub const mpp: T = 3 << 11;
        pub const mprv: T = 1 << 17;
        pub const sum: T = 1 << 18;
        pub const mxr: T = 1 << 19;
        pub const tvm: T = 1 << 20;
        pub const tw: T = 1 << 21;
        pub const tsr: T = 1 << 22;
        /// The F extension's state: Off, Initial, Clean, Dirty (an F hart's).
        pub const fs: T = 3 << 13;
        /// FS (or XS, VS) is Dirty: read-only, computed (QEMU's add_status_sd).
        pub const sd: T = 1 << (@bitSizeOf(T) - 1);
        /// RV64's UXL and SXL (2: 64-bit), none on RV32.
        pub const uxl: T = if (@bitSizeOf(T) == 64) 3 << 32 else 0;
        pub const sxl: T = if (@bitSizeOf(T) == 64) 3 << 34 else 0;
        /// What a write to mstatus can change (and RV64's UXL, see
        /// `writeMstatus`).
        pub const writable: T = sie | mie | spie | mpie | spp | mpp | mprv | sum | mxr | tvm | tw | tsr;
        /// sstatus's view.
        pub const sview: T = sie | spie | spp | sum | mxr | uxl;
        /// Out of reset: UXL and SXL say 64-bit on RV64.
        pub const reset: T = if (@bitSizeOf(T) == 64) 0xa << 32 else 0;
    };
}

/// Interrupt bits (mip, mie) and causes.
pub const IP = struct {
    pub const ssi: u32 = 1 << 1;
    pub const msi: u32 = 1 << 3;
    pub const sti: u32 = 1 << 5;
    pub const mti: u32 = 1 << 7;
    pub const sei: u32 = 1 << 9;
    pub const mei: u32 = 1 << 11;
    /// The ones software writes in mip (SEIP is or-ed with the line):
    /// QEMU's, the VS ones and LCOFIP among them.
    pub const sw: u32 = 0x2666;
    /// What mie holds: the six, and the local interrupts 16-31.
    pub const enable: u32 = 0xffff_0aaa;
    /// What mideleg can delegate (QEMU's, as for `sw`).
    pub const delegable: u32 = 0x2666;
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
    /// What medeleg can delegate (QEMU's): everything but ECALL from M
    /// (11) and the reserved causes.
    pub const delegable: u32 = 0x00f4_b7ff;
};

/// The core of an `xlen`-bit hart (32 or 64): its register state, its
/// CSRs and the CPU. RV64's are RV32's at XLEN 64: 64-bit registers and
/// CSRs, no `h` CSRs, Sv39/Sv48 for Sv32.
pub fn Hart(comptime xlen: u8) type {
    comptime std.debug.assert(xlen == 32 or xlen == 64);
    return struct {
        /// A register's (and an XLEN-wide CSR's) value.
        pub const W = if (xlen == 64) u64 else u32;
        const MS = MsOf(W);

        /// The state the IR sees: the GPRs (x0 stays zero), the PC, and the A
        /// extension's reservation as QEMU keeps it (the address, all ones for
        /// none, and the value LR read).
        pub const State = extern struct {
            x: [32]W = @splat(0),
            pc: W = 0,
            res_addr: W = ~@as(W, 0),
            res_val: W = 0,
            /// The F and D registers (FLEN 64; a single NaN-boxed), fflags in
            /// RISC-V's layout (NV DZ OF UF NX, bits 4-0) and frm (PLAN.md M24).
            f: [32]u64 = @splat(0),
            fflags: u32 = 0,
            frm: u32 = 0,
        };

        const layout = lift.Layout{
            .x = @offsetOf(State, "x"),
            .pc = @offsetOf(State, "pc"),
            .res_addr = @offsetOf(State, "res_addr"),
            .res_val = @offsetOf(State, "res_val"),
            .f = @offsetOf(State, "f"),
            .fflags = @offsetOf(State, "fflags"),
        };

        /// The CSRs that hold state.
        pub const Csr = extern struct {
            mstatus: W = MS.reset,
            medeleg: u32 = 0,
            mideleg: u32 = 0,
            mie: W = 0,
            /// The bits of mip software writes (SSIP, STIP, SEIP); the rest come
            /// from `ip_hw`.
            mip_sw: W = 0,
            mtvec: W = 0,
            mscratch: W = 0,
            mepc: W = 0,
            mcause: W = 0,
            mtval: W = 0,
            mcounteren: u32 = 0,
            mcountinhibit: u32 = 0,
            menvcfg: W = 0,
            stvec: W = 0,
            sscratch: W = 0,
            sepc: W = 0,
            scause: W = 0,
            stval: W = 0,
            scounteren: u32 = 0,
            senvcfg: W = 0,
            satp: W = 0,
            pmpcfg: [4]u32 = @splat(0),
            pmpaddr: [16]W = @splat(0),
            /// mhpmcounter3-18 (low and high halves on RV32) and mhpmevent3-31:
            /// registers that hold what is written (no events count).
            hpm: [16]W = @splat(0),
            hpmh: [16]u32 = @splat(0),
            hpmevent: [29]W = @splat(0),
            /// Sdtrig's two triggers, as QEMU 11 has them (which oracle_riscv.py
            /// has to keep): tselect, tdata1-3 per trigger, mcontext. Triggers are
            /// not acted on -- nothing in the corpus arms one.
            tselect: u32 = 0,
            tdata1: [2]W = @splat(@as(W, 2) << (xlen - 4)),
            tdata2: [2]W = @splat(0),
            tdata3: [2]W = @splat(0),
            mcontext: W = 0,
            /// The interrupt lines devices drive, as mip bits (MSIP, MTIP, MEIP,
            /// SEIP).
            ip_hw: u32 = 0,
            /// The ACLINT's timer: mtimecmp, what writes to mtime added, and the
            /// first machine clock at which mtime reaches mtimecmp (QEMU's
            /// riscv_aclint.c arithmetic).
            mtimecmp: u64 = 0,
            mtime_delta: u64 = 0,
            timer_due: u64 = std.math.maxInt(u64),
            /// The virtual time (ns) the timer fires at.
            timer_deadline: u64 = std.math.maxInt(u64),
            /// How far virtual time is behind the machine clock (ns, less than a
            /// tick): a wake from WFI lands on the timer's deadline itself, as
            /// QEMU's sleep=off warps there, which need not be on a tick.
            skew: u64 = 0,
            /// The machine clock after the last WFI.
            sleep_at: u64 = 0,
            /// mcycle is the virtual time (ns), minstret the instructions
            /// retired, each half (QEMU keeps an RV32 counter's halves apart: a
            /// write to one never carries into the other) less its base: [0]
            /// mcycle, [1] minstret; [_][0] the low half, [_][1] the high. On
            /// RV64 [_][0] is the whole counter.
            ctr_base: [2][2]W = @splat(@splat(0)),
            /// Their halves while mcountinhibit stops them.
            ctr_frozen: [2][2]W = @splat(@splat(0)),
            /// Instructions the clock counts and minstret does not: those whose
            /// exception takes its instruction's time (`exceptionTimed`).
            instret_lost: u64 = 0,
            priv: Priv = .machine,
        };

        pub const Cpu = struct {
            state: State = .{},
            space: *AddressSpace,
            cfg: Config,
            csr: Csr = .{},
            stop: ?Stop = null,
            /// The exception just raised takes its instruction's time (see
            /// `exceptionTimed`).
            exc_timed: bool = false,
            /// A stop a device asked for, returned at the next block boundary.
            deferred_stop: ?Stop = null,
            redirect: bool = false,
            trace_events: ?emu.trace.EventSink = null,
            plic: plic_mod.Plic = .{},
            /// The ESP32-C3's additions (an `esp32c3` model only).
            esp: esp.State = .{},
            /// Halves of the address space whose translations may have changed
            /// since the engine last asked (bit 0 below 0x80000000, bit 1 above).
            remap: u2 = 0,
            /// Why the last translation failed, for the exception it becomes.
            mmu_fault: enum { page, access } = .access,
            sleeping: enum { awake, wfi } = .awake,
            sleep_pc: u64 = 0,
            clock_hook: ?emu.engine.ClockHook = null,
            monitor: interp.Monitor = .{},
            /// The CSR write under way's mask: the bits it writes (all, but
            /// for CSRRS and CSRRC). Only mip's SEIP looks.
            csr_wmask: W = ~@as(W, 0),
            /// Misalignment faults only where an access asks for it (the A
            /// extension's): the runtime flag stays clear.
            unalign_trap: bool = false,
            exit_request: bool = false,
            last_retired: u64 = 0,
            /// Every hart of a machine with several, hart 0's to own.
            peers: ?*Peers = null,
            /// This hart, as the one-element `harts()` of a machine with one.
            self_ptr: *Cpu = undefined,

            pub const Peers = struct {
                harts: [emu.space.AddressSpace.max_cores]*Cpu = undefined,
                n: u8 = 1,

                fn all(self: *Peers) []*Cpu {
                    return self.harts[0..self.n];
                }
            };

            /// The harts sharing the ACLINT and the PLIC: all of them, or this
            /// one.
            fn harts(self: *Cpu) []*Cpu {
                if (self.peers) |p| return p.all();
                return @as([*]*Cpu, @ptrCast(&self.self_ptr))[0..1];
            }

            /// The hart making the access now (the address space's core).
            fn running(self: *Cpu) *Cpu {
                const p = self.peers orelse return self;
                return p.harts[self.space.core];
            }

            /// Everything that changes as the guest runs, with no pointers: what a
            /// snapshot captures.
            pub const Core = struct {
                state: State,
                csr: Csr,
                plic: plic_mod.Plic,
                esp: esp.State,
                deferred_stop: ?Stop,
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
                    .plic = self.plic,
                    .esp = self.esp,
                    .deferred_stop = self.deferred_stop,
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
                self.plic = c.plic;
                self.esp = c.esp;
                self.deferred_stop = c.deferred_stop;
                self.sleeping = c.sleeping;
                self.sleep_pc = c.sleep_pc;
                self.monitor = c.monitor;
                self.exit_request = c.exit_request;
                self.last_retired = c.last_retired;
                self.stop = null;
                self.redirect = false;
                self.remap = 3;
                self.space.tlb.flush();
            }

            pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
                const self = try gpa.create(Cpu);
                self.* = .{ .space = space, .cfg = cfg };
                self.self_ptr = self;
                errdefer gpa.destroy(self);
                if (cfg.hart != 0) {
                    space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe, .check = mmuCheck };
                    return self;
                }
                if (cfg.harts > 1) {
                    const p = try gpa.create(Peers);
                    p.* = .{ .n = cfg.harts };
                    p.harts[0] = self;
                    self.peers = p;
                }
                errdefer if (self.peers) |p| gpa.destroy(p);
                if (cfg.aclint_base) |b| try space.addMmio("aclint", b, 0x10000, .{ .ctx = self, .read = aclintRead, .write = aclintWrite });
                if (cfg.plic_base) |b| try space.addMmio("plic", b, plic_mod.SIZE, .{ .ctx = self, .read = plicRead, .write = plicWrite });
                if (cfg.test_base) |b| try space.addMmio("test", b, 0x1000, .{ .ctx = self, .read = testRead, .write = testWrite });
                if (cfg.esp_matrix_base) |b| {
                    try space.addMmio("intmatrix", b, esp.SIZE, .{ .ctx = self, .read = matrixRead, .write = matrixWrite });
                    try space.addMmio("rtc_cntl", esp.RTC_BASE, esp.RTC_SIZE, .{ .ctx = self, .read = rtcRead, .write = rtcWrite });
                }
                space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe, .check = mmuCheck };
                space.tlb.flush();
                return self;
            }

            pub fn destroy(self: *Cpu, gpa: Allocator) void {
                if (self.space.mmu) |m| if (m.ctx == @as(*anyopaque, self)) {
                    self.space.mmu = null;
                };
                if (self.cfg.hart == 0) if (self.peers) |p| gpa.destroy(p);
                gpa.destroy(self);
            }

            /// Hart `index` of the machine hart 0 (`primary`) leads, sharing its
            /// ACLINT and PLIC.
            pub fn createSecondary(gpa: Allocator, primary: *Cpu, index: u8) !*Cpu {
                var cfg = primary.cfg;
                cfg.hart = index;
                const self = try create(gpa, primary.space, cfg);
                const p = primary.peers.?;
                p.harts[index] = self;
                self.peers = p;
                return self;
            }

            /// Its turn (several harts): the address space translates as this
            /// hart does.
            pub fn bindSpace(self: *Cpu) void {
                self.space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe, .check = mmuCheck };
            }

            /// Something to do at clock `now`: awake, or a pending interrupt
            /// enabled in mie (what wakes WFI), the timer's included.
            pub fn hasWork(self: *Cpu, now: u64) bool {
                if (self.sleeping == .awake) return true;
                // esp_cpu_has_work: an asserted matrix line wakes it, whatever mie.
                if (self.cfg.model.esp32c3 and self.esp.matrix.lines != 0) return true;
                var ip = self.mip();
                if (now >= self.csr.timer_due) ip |= IP.mti;
                return ip & self.csr.mie != 0;
            }

            /// Every hart was idle and the clock warped `by` to `now`, a
            /// deadline (several harts; one does this in `beforeBlock`): minstret
            /// did not count the warp, and a warp to a hart's timer lands on its
            /// deadline itself, which need not be on a tick.
            pub fn onWarp(self: *Cpu, now: u64, by: u64) void {
                const c = &self.csr;
                c.instret_lost +%= by;
                for (self.harts()) |h| {
                    if (h.csr.timer_due == now) {
                        c.skew = (now + self.cfg.boot_ticks) * self.cfg.tick_ns - h.csr.timer_deadline;
                        break;
                    }
                }
            }

            /// Start at `entry` as QEMU's virt does after its reset ROM (at
            /// 0x1000) has run for a `-kernel`: M-mode, a0 = the hart ID (0), a1
            /// = the device tree, a2 = the fw_dynamic_info, t0 = the entry.
            pub fn resetAt(self: *Cpu, image_entry: u64) ?Stop {
                const entry: u64 = self.cfg.boot_entry orelse image_entry;
                if (self.cfg.model.esp32c3) {
                    self.espReset(entry);
                } else if (self.cfg.rom_start) {
                    // Every hart from the reset ROM (several harts).
                    self.state = .{};
                    self.state.pc = 0x1000;
                    self.csr = .{ .ip_hw = self.csr.ip_hw & ~(IP.msi | IP.mti | IP.mei | IP.sei) };
                    self.plic = .{};
                } else {
                    self.state = .{};
                    self.state.x[5] = @truncate(entry);
                    self.state.x[11] = @truncate(self.cfg.fdt_addr);
                    self.state.x[12] = @truncate(self.cfg.dynamic_info);
                    self.state.pc = @truncate(entry);
                    // The lines of devices outside the core are theirs (reset first);
                    // the ACLINT's and the PLIC's start over.
                    self.csr = .{ .ip_hw = self.csr.ip_hw & ~(IP.msi | IP.mti | IP.mei | IP.sei) };
                    self.plic = .{};
                }
                self.stop = null;
                self.deferred_stop = null;
                self.sleeping = .awake;
                self.monitor.clear();
                self.exit_request = false;
                self.last_retired = 0;
                // mtime is cleared, then mtimecmp written 0: MTIP.
                if (self.cfg.aclint_base != null) self.writeTimecmp(0);
                self.mappingChanged();
                return null;
            }

            /// The ESP32-C3's reset, the fork's QEMU 9.2 riscv_cpu_reset_hold: the
            /// registers keep their values (power-on is all zeros), M-mode, MIE and
            /// MPRV clear, mcause and menvcfg 0, no reservation, and PMP's first
            /// n entries -- n the number that were on -- unlocked and off; then the
            /// matrix's reset, which writes mie all ones. RTC_CNTL keeps its
            /// reason and scratch registers.
            fn espReset(self: *Cpu, entry: u64) void {
                self.state.pc = @truncate(entry);
                self.state.res_addr = ~@as(W, 0);
                const c = &self.csr;
                c.priv = .machine;
                c.mstatus &= ~(MS.mie | MS.mprv);
                c.mcause = 0;
                c.menvcfg = 0;
                var on: usize = 0;
                for (0..16) |i| {
                    if (self.pmpCfg(i) & 0x18 != 0) on += 1;
                }
                for (0..on) |i| c.pmpcfg[i / 4] &= ~(@as(u32, 0x98) << @intCast(8 * (i % 4)));
                c.ip_hw &= ~IP.mei;
                const kept = self.esp.rtc;
                self.esp = .{ .rtc = kept };
                self.esp.rtc.options0 = 0;
                c.mie = 0xfff & esp_ip_enable;
            }

            // -- address translation and PMP -------------------------------------------

            /// What translation depends on changed (PMP, and with RV-3 satp): the
            /// fast path forgets, and blocks are checked again before they run.
            fn mappingChanged(self: *Cpu) void {
                self.space.tlb.flush();
                self.remap = 3;
            }

            pub fn takeRemap(self: *Cpu) u2 {
                defer self.remap = 0;
                return self.remap;
            }

            pub fn codeHalf(va: u64) u1 {
                return @truncate(va >> (xlen - 1));
            }

            /// The privilege an access is checked at: a load or store in M-mode
            /// with MPRV set is MPP's.
            fn accessPriv(self: *const Cpu, kind: emu.space.AccessKind) Priv {
                const c = &self.csr;
                if (kind != .fetch and c.priv == .machine and c.mstatus & MS.mprv != 0)
                    return @enumFromInt((c.mstatus & MS.mpp) >> 11);
                return c.priv;
            }

            /// PMP entry `i`'s configuration byte.
            fn pmpCfg(self: *const Cpu, i: usize) u8 {
                return @truncate(self.csr.pmpcfg[i / 4] >> @intCast(8 * (i % 4)));
            }

            /// The bytes entry `i` covers, [lo, hi) of the 34-bit physical space;
            /// null while it is off.
            fn pmpRange(self: *const Cpu, i: usize) ?struct { lo: u64, hi: u64 } {
                const a = self.csr.pmpaddr[i];
                return switch ((self.pmpCfg(i) >> 3) & 3) {
                    0 => null,
                    1 => .{ .lo = if (i == 0) 0 else @as(u64, self.csr.pmpaddr[i - 1]) << 2, .hi = @as(u64, a) << 2 },
                    2 => .{ .lo = @as(u64, a) << 2, .hi = (@as(u64, a) << 2) + 4 },
                    else => blk: {
                        // NAPOT: the trailing ones give the size.
                        const ones: u6 = @intCast(@min(@ctz(~@as(u64, a)), 60));
                        const size = @as(u64, 8) << ones;
                        const lo = (@as(u64, a) << 2) & ~(size - 1);
                        break :blk .{ .lo = lo, .hi = lo + size };
                    },
                };
            }

            /// The PMP's answer for [lo, hi) at privilege `p`: allowed, denied, or
            /// (`partial`) an entry covers only some of it.
            fn pmpCheck(self: *const Cpu, lo: u64, hi: u64, kind: emu.space.AccessKind, p: Priv) enum { allow, deny, partial } {
                for (0..16) |i| {
                    const r = self.pmpRange(i) orelse continue;
                    if (r.hi <= lo or r.lo >= hi) continue;
                    if (r.lo > lo or r.hi < hi) return .partial;
                    const cfg = self.pmpCfg(i);
                    // M-mode is bound by locked entries only.
                    if (p == .machine and cfg & 0x80 == 0) return .allow;
                    const need: u8 = switch (kind) {
                        .read => 1,
                        .write => 2,
                        .fetch => 4,
                    };
                    return if (cfg & need != 0) .allow else .deny;
                }
                // Nothing matched: M-mode may, S and U may not.
                return if (p == .machine) .allow else .deny;
            }

            /// Sv32 (RV32), Sv39 or Sv48 (RV64, by satp's MODE): `va` to a physical
            /// address at privilege `p`, or why not (a page fault, or an access
            /// fault when PMP refuses a PTE read). M-mode and Bare are
            /// untranslated. As QEMU's get_physical_address with neither Svade nor
            /// Svadu: the walk sets A, and D for a store, in the PTE itself --
            /// when `update` allows (the fast path's probe must not write: such a
            /// page is not cached, `none`).
            fn mapVa(self: *const Cpu, va: u64, kind: emu.space.AccessKind, p: Priv, update: bool) union(enum) { pa: u64, page, access, none } {
                const c = &self.csr;
                const vm: u4 = if (xlen == 64) @truncate(c.satp >> 60) else @truncate(c.satp >> 31);
                if (p == .machine or vm == 0) return .{ .pa = if (xlen == 64) va else va & 0xffff_ffff };
                // Levels, and the bits of a level's index and a PTE's size.
                const levels: u3 = if (xlen == 32) 2 else if (vm == 8) 3 else 4;
                const idx_bits: u6 = if (xlen == 32) 10 else 9;
                const pte_size: u64 = xlen / 8;
                if (xlen == 64) {
                    // The bits above the VA's top bit are copies of it.
                    const top: u6 = 12 + @as(u6, levels) * 9 - 1;
                    const hi = @as(i64, @bitCast(va)) >> top;
                    if (hi != 0 and hi != -1) return .page;
                }
                const ppn_mask: u64 = if (xlen == 64) 0xfff_ffff_ffff else 0x3f_ffff;
                var table = (@as(u64, c.satp) & ppn_mask) << 12;
                var level: u3 = levels - 1;
                while (true) {
                    const shift: u6 = 12 + @as(u6, level) * idx_bits;
                    const vpn = (va >> shift) & ((@as(u64, 1) << idx_bits) - 1);
                    const at = table + vpn * pte_size;
                    // The walk's reads are S-mode accesses to PMP.
                    if (self.pmpCheck(at, at + pte_size, .read, .supervisor) != .allow) return .access;
                    var buf: [xlen / 8]u8 = undefined;
                    self.space.readBytes(at, &buf) catch return .access;
                    const pte: u64 = std.mem.readInt(W, &buf, .little);
                    // RV64: bits 63-54 are N, PBMT and reserved, none of which
                    // this hart has.
                    if (xlen == 64 and pte >> 54 != 0) return .page;
                    if (pte & 1 == 0 or pte & 6 == 4) return .page;
                    const ppn = if (xlen == 64) (pte >> 10) & 0xfff_ffff_ffff else pte >> 10;
                    if (pte & 0xa == 0) {
                        // A pointer to the next level; none below level 0. RV64's
                        // D, A and U are reserved in one.
                        if (level == 0) return .page;
                        if (xlen == 64 and pte & 0xd0 != 0) return .page;
                        table = ppn << 12;
                        level -= 1;
                        continue;
                    }
                    // A leaf. U pages: not S-mode's to run, nor to touch without SUM;
                    // other pages are not U-mode's.
                    if (pte & 0x10 != 0) {
                        if (p == .supervisor and (kind == .fetch or c.mstatus & MS.sum == 0)) return .page;
                    } else if (p == .user) return .page;
                    // A superpage's lower PPNs must be zero.
                    const low = (@as(u64, 1) << (shift - 12)) - 1;
                    if (ppn & low != 0) return .page;
                    const ok = switch (kind) {
                        .read => pte & 2 != 0 or (c.mstatus & MS.mxr != 0 and pte & 8 != 0),
                        .write => pte & 4 != 0,
                        .fetch => pte & 8 != 0,
                    };
                    if (!ok) return .page;
                    const ad: u64 = if (kind == .write) 0xc0 else 0x40;
                    if (pte & ad != ad) {
                        if (!update) return .none;
                        var out: [xlen / 8]u8 = undefined;
                        std.mem.writeInt(W, &out, @truncate(pte | ad), .little);
                        self.space.writeBytesHooked(at, &out) catch return .access;
                    }
                    const pa = (ppn << 12) | (va & ((@as(u64, 1) << shift) - 1));
                    return .{ .pa = if (xlen == 32) pa & 0x3_ffff_ffff else pa };
                }
            }

            fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
                _ = unpriv;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                const p = self.accessPriv(kind);
                const pa = switch (self.mapVa(va, kind, p, true)) {
                    .pa => |pa| pa,
                    .page, .none => {
                        self.mmu_fault = .page;
                        return error.Translation;
                    },
                    .access => {
                        self.mmu_fault = .access;
                        return error.Translation;
                    },
                };
                if (self.pmpCheck(pa, pa + 1, kind, p) != .allow) {
                    self.mmu_fault = .access;
                    return error.Translation;
                }
                return pa;
            }

            /// The whole access: one that only begins inside the entry that
            /// matches it faults (QEMU's pmp_hart_has_privs).
            fn mmuCheck(ctx: *anyopaque, pa: u64, size: u8, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!void {
                _ = unpriv;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                if (self.pmpCheck(pa, pa + size, kind, self.accessPriv(kind)) != .allow) {
                    self.mmu_fault = .access;
                    return error.Translation;
                }
            }

            /// The fast path's question: the page's physical address if all of it
            /// allows `kind`.
            fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                const p = self.accessPriv(kind);
                const pa = switch (self.mapVa(page, kind, p, false)) {
                    .pa => |pa| pa,
                    else => return null,
                };
                return switch (self.pmpCheck(pa, pa + 0x1000, kind, p)) {
                    .allow => pa,
                    else => null,
                };
            }

            // -- engine interface ----------------------------------------------------

            pub fn stateBytes(self: *Cpu) []u8 {
                return std.mem.asBytes(&self.state);
            }

            pub fn pc(self: *Cpu) u64 {
                return self.state.pc;
            }

            /// A fetch that faults is no instruction of the count and has no trace
            /// line: QEMU's trace (oracle_riscv.py) has none and its icount leaves
            /// it out, and the trap changes no register a line shows.
            pub const fetch_fault_uncounted = {};

            /// What `pc` and `mode` read between blocks.
            pub const engine_state: []const [2]u32 = &.{
                .{ @offsetOf(State, "pc"), xlen / 8 },
            };

            pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
                _ = extra;
                self.state.pc = @truncate(at);
            }

            /// The block key's mode: the privilege, and on an F hart mstatus.FS
            /// and frm (lift.MODE_FS_SHIFT, MODE_FRM_SHIFT).
            pub fn mode(self: *Cpu) u64 {
                const p: u64 = @intFromEnum(self.csr.priv);
                if (!self.cfg.model.ext.f) return p;
                const fs: u64 = @truncate((self.csr.mstatus & MS.fs) >> 13);
                return p | fs << lift.MODE_FS_SHIFT | @as(u64, self.state.frm & 7) << lift.MODE_FRM_SHIFT;
            }

            pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
                return lift.Lifter(xlen).translate(space, layout, self.cfg.model.ext, at, m, max_insns, b);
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

            /// While waiting: when the timer will wake the hart (it wakes for a
            /// pending interrupt that is enabled in mie, whatever MIE says).
            pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
                _ = now;
                if (self.csr.mie & IP.mti == 0 or self.csr.timer_due == std.math.maxInt(u64)) return null;
                return self.csr.timer_due;
            }

            /// The soonest clock at which the core has something to do by itself,
            /// so a superblock trace is not run past it.
            pub fn nextDue(self: *const Cpu) u64 {
                return self.csr.timer_due;
            }

            /// Does the exception a helper just raised take its instruction's
            /// time? QEMU raises what its decoder finds -- ECALL, EBREAK, an
            /// illegal instruction -- without rewinding icount, so the clock (time,
            /// mcycle) counts the instruction; what a helper refuses at run time (a
            /// CSR, MRET/SRET/WFI/SFENCE.VMA by privilege) rewinds, as a memory
            /// fault does. minstret counts neither (`Csr.instret_lost`).
            pub fn exceptionTimed(self: *Cpu) bool {
                defer self.exc_timed = false;
                return self.exc_timed;
            }

            pub fn exactTime(self: *const Cpu) bool {
                return self.cfg.exact_time;
            }

            pub fn setClockHook(self: *Cpu, h: emu.engine.ClockHook) void {
                self.clock_hook = h;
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
                const page = f.err == error.Translation and self.mmu_fault == .page;
                self.mmu_fault = .access;
                const cause: u32 = switch (f.kind) {
                    .fetch => if (page) Exc.fetch_page else Exc.fetch_access,
                    else => if (store)
                        (if (misaligned) Exc.store_misaligned else if (page) Exc.store_page else Exc.store_access)
                    else if (misaligned) Exc.load_misaligned else if (page) Exc.load_page else Exc.load_access,
                };
                self.logFault(switch (cause) {
                    Exc.fetch_access => "instruction access fault",
                    Exc.load_misaligned => "load address misaligned",
                    Exc.load_access => "load access fault",
                    Exc.store_misaligned => "store/AMO address misaligned",
                    Exc.fetch_page => "instruction page fault",
                    Exc.load_page => "load page fault",
                    Exc.store_page => "store/AMO page fault",
                    else => "store/AMO access fault",
                }, f.pc, 0);
                self.trap(cause, false, @truncate(f.pc), @truncate(f.va));
                return null;
            }

            /// Is the instruction at `at` an AMO (not LR, which is a load)?
            fn isAmo(self: *Cpu, at: W) bool {
                const w: u32 = @truncate(self.space.fetch(at, 4, .little) catch return false);
                return w & 0x7f == 0x2f and w >> 27 != 2;
            }

            /// Between blocks: an interrupt the hart would take. A pending and
            /// enabled one wakes WFI whether or not it is taken.
            pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
                _ = space;
                if (self.deferred_stop) |s| {
                    self.deferred_stop = null;
                    return s;
                }
                self.last_retired = now;
                // The ESP32-C3's software reset, once the clock has moved on
                // (rtcWrite).
                if (self.esp.reset_pending != 0) {
                    if (now <= self.csr.sleep_at) return null;
                    self.esp.reset_pending = 0;
                    self.sleeping = .awake;
                    return .{ .reset_request = self.state.pc };
                }
                const c = &self.csr;
                if (now >= c.timer_due) {
                    // Woken from WFI by it, the time is the deadline itself.
                    if (self.peers == null and self.sleeping != .awake and now > c.sleep_at and now == c.timer_due) {
                        c.skew = (now + self.cfg.boot_ticks) * self.cfg.tick_ns - c.timer_deadline;
                    }
                    // QEMU's timer callback raises MTIP.
                    c.timer_due = std.math.maxInt(u64);
                    c.ip_hw |= IP.mti;
                }
                const pend = self.mip() & self.csr.mie;
                if (pend != 0) self.wake(now);
                if (self.pendingInterrupt()) |cause| {
                    settle.run();
                    self.trap(cause, true, self.state.pc, 0);
                }
                return null;
            }

            pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
                return formatTrace(std.mem.asBytes(&self.state), self.traceFlags(), w, at);
            }

            pub fn traceFlags(self: *const Cpu) u32 {
                return if (self.cfg.trace_fp) emu.trace.FLAG_FP else 0;
            }

            /// The pinned RISC-V trace line (tests/firmware/oracle_riscv.py): `pc
            /// x1-x31`, each %08x (%016x on RV64). With FLAG_FP (PLAN.md M24),
            /// the F state QEMU's `-d cpu,fpu` dumps follows: `fcsr` (%02x,
            /// frm and fflags) and `f0..f31` (%016x).
            pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
                var st: State = .{};
                const n = @min(bytes.len, @sizeOf(State));
                @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
                if (xlen == 64) {
                    try w.print("pc={x:0>16}", .{at});
                    for (1..32) |i| try w.print(" x{d}={x:0>16}", .{ i, st.x[i] });
                } else {
                    try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
                    for (1..32) |i| try w.print(" x{d}={x:0>8}", .{ i, st.x[i] });
                }
                if (flags & emu.trace.FLAG_FP != 0) {
                    try w.print(" fcsr={x:0>2}", .{(st.fflags & 0x1f) | (st.frm & 7) << 5});
                    for (0..32) |i| try w.print(" f{d}={x:0>16}", .{ i, st.f[i] });
                }
                try w.writeByte('\n');
            }

            /// mstatus, the register a debugger shows beside the GPRs.
            pub fn status(self: *const Cpu) u64 {
                return self.csr.mstatus;
            }

            /// CSR `n` as a debugger sees it: from M-mode, whatever mode the hart
            /// is in (null: no such CSR).
            pub fn debugCsr(self: *Cpu, n: u32) ?W {
                const saved = self.csr.priv;
                self.csr.priv = .machine;
                defer self.csr.priv = saved;
                return self.csrRead(n);
            }

            /// ... and written so (false: it may not be).
            pub fn debugCsrWrite(self: *Cpu, n: u32, v: W) bool {
                const saved = self.csr.priv;
                self.csr.priv = .machine;
                defer self.csr.priv = saved;
                if (self.csrRead(n) == null) return false;
                return self.csrWrite(n, v);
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

            /// A device's interrupt line: with a PLIC, source `irq` of it; without,
            /// a line by its mip bit (3 MSIP, 7 MTIP, 9 SEIP, 11 MEIP).
            fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
                _ = source;
                const self: *Cpu = @ptrCast(@alignCast(ctx.?));
                if (self.cfg.plic_base != null) {
                    self.plic.setLine(irq, level);
                    self.plicOutputs();
                    return;
                }
                if (self.cfg.esp_matrix_base != null) {
                    self.esp.matrix.setSource(irq, level);
                    self.matrixOutputs();
                    return;
                }
                if (irq > 11) return;
                const b = @as(u32, 1) << @intCast(irq);
                if (b & (IP.msi | IP.mti | IP.sei | IP.mei) == 0) return;
                const was = self.csr.ip_hw;
                if (level) self.csr.ip_hw |= b else self.csr.ip_hw &= ~b;
                if (self.csr.ip_hw != was) self.exit_request = true;
            }

            // -- the trap model --------------------------------------------------------

            fn mip(self: *const Cpu) W {
                return self.csr.mip_sw | self.csr.ip_hw;
            }

            /// The interrupt the hart takes now, by priority, if any: one not
            /// delegated is taken below M-mode or in M-mode with MIE; a delegated
            /// one below S-mode or in S-mode with SIE.
            fn pendingInterrupt(self: *const Cpu) ?u32 {
                const c = &self.csr;
                const pend = self.mip() & c.mie;
                if (pend == 0) return null;
                // esp_cpu_exec_interrupt: nothing is taken while no matrix line
                // is asserted, whatever mip & mie say.
                if (self.cfg.model.esp32c3 and self.esp.matrix.lines == 0) return null;
                const m_on = c.priv != .machine or c.mstatus & MS.mie != 0;
                const s_on = c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.sie != 0);
                var m_pend = pend & ~c.mideleg;
                if (!m_on) m_pend = 0;
                var s_pend = pend & c.mideleg;
                if (!s_on or c.priv == .machine) s_pend = 0;
                const take = if (m_pend != 0) m_pend else s_pend;
                if (take == 0) return null;
                for (IP.order) |n| {
                    if (take & (@as(W, 1) << n) != 0) return n;
                }
                return null;
            }

            /// Leave WFI at clock `now`: minstret did not count the time asleep.
            fn wake(self: *Cpu, now: u64) void {
                if (self.sleeping == .awake) return;
                self.sleeping = .awake;
                // Several harts: the others ran meanwhile, and only a warp
                // (`onWarp`) is time minstret did not count.
                if (self.peers != null) return;
                self.csr.instret_lost +%= now -| self.csr.sleep_at;
            }

            /// Take trap `cause` (an interrupt if `int`) at `at`: to S-mode if it
            /// is delegated and the hart is not in M-mode, else to M-mode.
            fn trap(self: *Cpu, cause: u32, int: bool, at: W, tval: W) void {
                const c = &self.csr;
                const deleg = if (int) c.mideleg else c.medeleg;
                const to_s = c.priv != .machine and deleg & (@as(u32, 1) << @intCast(cause)) != 0;
                const code = @as(W, cause) | (if (int) @as(W, 1) << (xlen - 1) else 0);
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
                    st |= @as(W, @intFromEnum(was)) << 11;
                    c.mstatus = st;
                    c.priv = .machine;
                    self.state.pc = vector(c.mtvec, cause, int);
                    // esp_cpu_exec_interrupt: whichever interrupt the RISC-V
                    // dispatcher picked, the cause is the lowest asserted line,
                    // and so is the vector.
                    if (int and self.cfg.model.esp32c3 and self.esp.matrix.lines != 0) {
                        const line: u32 = @ctz(self.esp.matrix.lines);
                        c.mcause = @as(W, line) | @as(W, 1) << (xlen - 1);
                        self.state.pc = vector(c.mtvec, line, true);
                    }
                }
                if (was != c.priv) self.space.tlb.flush();
                // QEMU's riscv_cpu_set_mode, on every trap, MRET and SRET:
                // the LR reservation goes.
                self.state.res_addr = ~@as(W, 0);
                self.wake(self.last_retired);
                if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = cause | (if (int) @as(u32, 1) << 31 else 0), .from = at, .to = self.state.pc });
            }

            /// Where a trap goes: xtvec's base, plus 4 x the cause for an
            /// interrupt in vectored mode.
            fn vector(tvec: W, cause: u32, int: bool) W {
                const base = tvec & ~@as(W, 3);
                return if (int and tvec & 3 == 1) base +% 4 *% cause else base;
            }

            // -- the CSRs ---------------------------------------------------------------

            /// Virtual time (ns) as the instruction after `t` retired ones sees
            /// it: QEMU's icount includes the instruction reading the clock.
            fn nsAt(self: *const Cpu, t: u64) u64 {
                return (t + 1 + self.cfg.boot_ticks) * self.cfg.tick_ns - self.csr.skew;
            }

            /// mcycle and minstret now, before their bases come off.
            fn cycles(self: *const Cpu) u64 {
                return self.nsAt(self.last_retired);
            }
            fn instructions(self: *const Cpu) u64 {
                return self.last_retired + 1 + self.cfg.boot_ticks -% self.csr.instret_lost;
            }

            /// mtime at virtual time `ns` (QEMU's muldiv64 of the ns, plus what
            /// writes to mtime added).
            fn rtc(self: *const Cpu, ns: u64) u64 {
                const t: u64 = @truncate(@as(u128, ns) * self.cfg.time_hz / std.time.ns_per_s);
                return t +% self.csr.mtime_delta;
            }

            /// mtime now.
            fn mtime(self: *const Cpu) u64 {
                return self.rtc(self.nsAt(self.last_retired));
            }

            /// The first machine clock at or past virtual time `ns`.
            fn clockFor(self: *const Cpu, ns: u64) u64 {
                const tick = self.cfg.tick_ns;
                return ((ns + self.csr.skew + tick - 1) / tick) -| self.cfg.boot_ticks;
            }

            /// riscv_aclint_mtimer_write_timecmp: MTIP at once if mtimecmp is not
            /// above mtime, else lowered until the clock reaches the moment it is
            /// (the difference in ns, rounded down).
            fn writeTimecmp(self: *Cpu, v: u64) void {
                const c = &self.csr;
                const ns = self.nsAt(self.last_retired);
                const r = self.rtc(ns);
                c.mtimecmp = v;
                c.timer_due = std.math.maxInt(u64);
                c.timer_deadline = std.math.maxInt(u64);
                if (v <= r) {
                    c.ip_hw |= IP.mti;
                    return;
                }
                c.ip_hw &= ~IP.mti;
                const diff = v - r;
                if (diff > @as(u64, std.math.maxInt(i64)) / std.time.ns_per_s * self.cfg.time_hz) return;
                c.timer_deadline = ns + @as(u64, @truncate(@as(u128, diff) * std.time.ns_per_s / self.cfg.time_hz));
                // Several harts: the scheduler hears first (QEMU's timer_mod).
                if (self.peers != null) self.space.deadlineArmed(self.clockFor(c.timer_deadline), self.cfg.hart);
                c.timer_due = self.clockFor(c.timer_deadline);
            }

            // -- the ACLINT and the PLIC, as devices ---------------------------------

            /// A hart's ACLINT registers (its MSIP at 4h, its mtimecmp at
            /// 0x4000 + 8h) as hart 0's offsets, on that hart; mtime as the hart
            /// making the access sees it. Null: no such hart.
            fn aclintTarget(self: *Cpu, off: u64) ?struct { *Cpu, u64 } {
                const hs = self.harts();
                if (off < 0x4000) {
                    const h = off / 4;
                    return if (h < hs.len) .{ hs[h], off % 4 } else null;
                }
                if (off < 0xbff8) {
                    const h = (off - 0x4000) / 8;
                    return if (h < hs.len) .{ hs[h], 0x4000 + (off - 0x4000) % 8 } else null;
                }
                return .{ self.running(), off };
            }

            fn aclintRead(ctx: *anyopaque, off_in: u64, size: u8) u64 {
                const hart0: *Cpu = @ptrCast(@alignCast(ctx));
                const self, const off = hart0.aclintTarget(off_in) orelse return 0;
                if (self != hart0.running()) {
                    const r = hart0.running();
                    r.syncClock();
                    self.last_retired = r.last_retired;
                }
                if (size == 8) switch (off) {
                    0x4000 => return self.csr.mtimecmp,
                    0xbff8 => {
                        self.syncClock();
                        return self.mtime();
                    },
                    else => {},
                };
                return switch (off) {
                    0 => @intFromBool(self.csr.ip_hw & IP.msi != 0),
                    0x4000 => @as(u32, @truncate(self.csr.mtimecmp)),
                    0x4004 => @as(u32, @truncate(self.csr.mtimecmp >> 32)),
                    0xbff8, 0xbffc => blk: {
                        self.syncClock();
                        const r = self.mtime();
                        break :blk @as(u32, @truncate(if (off == 0xbff8) r else r >> 32));
                    },
                    else => 0,
                };
            }

            fn aclintWrite(ctx: *anyopaque, off_in: u64, size: u8, value: u64) void {
                const hart0: *Cpu = @ptrCast(@alignCast(ctx));
                const self, const off = hart0.aclintTarget(off_in) orelse return;
                const r = hart0.running();
                // Another hart's register: at the time of the hart writing it,
                // and the writer's block ends too (an MMIO access ends the TB
                // under icount, and the interrupts are looked at again).
                if (self != r) {
                    r.syncClock();
                    self.last_retired = r.last_retired;
                    r.exit_request = true;
                }
                const v: u64 = value & 0xffff_ffff;
                const c = &self.csr;
                if (size == 8 and (off == 0x4000 or off == 0xbff8)) {
                    self.syncClock();
                    if (off == 0x4000) {
                        self.writeTimecmp(value);
                    } else {
                        const d = value -% self.mtime();
                        for (self.harts()) |h| {
                            h.last_retired = self.last_retired;
                            h.csr.mtime_delta +%= d;
                            h.writeTimecmp(h.csr.mtimecmp);
                        }
                    }
                    self.exit_request = true;
                    return;
                }
                switch (off) {
                    0 => {
                        if (v & 1 != 0) c.ip_hw |= IP.msi else c.ip_hw &= ~IP.msi;
                    },
                    0x4000, 0x4004 => {
                        self.syncClock();
                        self.writeTimecmp(if (off == 0x4000) (c.mtimecmp & ~@as(u64, 0xffff_ffff)) | v else (c.mtimecmp & 0xffff_ffff) | v << 32);
                    },
                    0xbff8, 0xbffc => {
                        self.syncClock();
                        const now = self.mtime();
                        const new = if (off == 0xbff8) (now & ~@as(u64, 0xffff_ffff)) | v else (now & 0xffff_ffff) | v << 32;
                        for (self.harts()) |h| {
                            h.last_retired = self.last_retired;
                            h.csr.mtime_delta +%= new -% now;
                            h.writeTimecmp(h.csr.mtimecmp);
                        }
                    },
                    else => return,
                }
                self.exit_request = true;
            }

            /// MEIP and SEIP as the PLIC's contexts drive them, on every hart.
            fn plicOutputs(self: *Cpu) void {
                if (self.peers) |p| {
                    for (p.all()) |h| h.plicOutputsFrom(&self.plic);
                    return;
                }
                self.plicOutputsFrom(&self.plic);
            }

            /// This hart's MEIP and SEIP from the sources hart 0 holds.
            fn plicOutputsFrom(self: *Cpu, src: *const plic_mod.Plic) void {
                const c = &self.csr;
                const was = c.ip_hw;
                c.ip_hw &= ~(IP.mei | IP.sei);
                if (src.outputFor(&self.plic, 0)) c.ip_hw |= IP.mei;
                if (src.outputFor(&self.plic, 1)) c.ip_hw |= IP.sei;
                if (c.ip_hw != was) self.exit_request = true;
            }

            /// Each hart's contexts, for the PLIC's registers.
            fn plicHarts(self: *Cpu, buf: *[emu.space.AddressSpace.max_cores]*plic_mod.Plic) []const *plic_mod.Plic {
                const hs = self.harts();
                for (hs, 0..) |h, i| buf[i] = &h.plic;
                return buf[0..hs.len];
            }

            fn testRead(ctx: *anyopaque, off: u64, size: u8) u64 {
                _ = ctx;
                _ = off;
                _ = size;
                return 0;
            }

            /// sifive_test: the low half says what (QEMU: FINISHER_PASS 0x5555 and
            /// FINISHER_FAIL 0x3333 exit, FINISHER_RESET 0x7777 resets).
            fn testWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                if (off != 0) return;
                switch (value & 0xffff) {
                    0x5555, 0x3333 => self.deferred_stop = .{ .halt = self.state.pc },
                    0x7777 => self.deferred_stop = .{ .reset_request = self.state.pc },
                    else => return,
                }
                self.exit_request = true;
            }

            fn plicRead(ctx: *anyopaque, off: u64, size: u8) u64 {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                var buf: [emu.space.AddressSpace.max_cores]*plic_mod.Plic = undefined;
                const v = self.plic.readHarts(self.plicHarts(&buf), off);
                self.plicOutputs();
                return v;
            }

            fn plicWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                var buf: [emu.space.AddressSpace.max_cores]*plic_mod.Plic = undefined;
                self.plic.writeHarts(self.plicHarts(&buf), off, @truncate(value));
                self.plicOutputs();
            }

            /// MEIP while the ESP32-C3's matrix asserts any line.
            fn matrixOutputs(self: *Cpu) void {
                const c = &self.csr;
                const was = c.ip_hw;
                if (self.esp.matrix.lines != 0) c.ip_hw |= IP.mei else c.ip_hw &= ~IP.mei;
                if (c.ip_hw != was) self.exit_request = true;
            }

            fn rtcRead(ctx: *anyopaque, off: u64, size: u8) u64 {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                return self.esp.rtc.read(off);
            }

            /// A software reset takes effect after the instruction that asked --
            /// but not at once: QEMU stops the CPU for the reset, and under
            /// -icount with sleep=off a stopped CPU's clock jumps to the next
            /// timer's deadline, whose callback runs before the reset. So the
            /// core sleeps (to the soonest device deadline) and then resets.
            fn rtcWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                if (self.esp.rtc.write(off, @truncate(value))) {
                    self.syncClock();
                    self.esp.reset_pending = 1;
                    self.sleeping = .wfi;
                    self.sleep_pc = self.state.pc;
                    self.csr.sleep_at = self.last_retired + 1;
                    self.exit_request = true;
                }
            }

            fn matrixRead(ctx: *anyopaque, off: u64, size: u8) u64 {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                return self.esp.matrix.read(off);
            }

            fn matrixWrite(ctx: *anyopaque, off: u64, size: u8, value: u64) void {
                _ = size;
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                self.esp.matrix.write(off, @truncate(value));
                self.matrixOutputs();
            }

            /// The uncorrected half `h` of counter `i` (0 cycle, 2 instret); on
            /// RV64 (h 0) the whole counter.
            fn rawHalf(self: *const Cpu, i: u32, h: u1) W {
                const v = if (i == 0) self.cycles() else self.instructions();
                return @truncate(v >> (@as(u6, h) * 32));
            }

            /// Half `h` of counter `i` (0 cycle, 1 time, 2 instret) now;
            /// mcountinhibit holds cycle and instret where they were.
            fn counterHalf(self: *const Cpu, i: u32, h: u1) W {
                const c = &self.csr;
                if (i == 1) return @truncate(self.mtime() >> (@as(u6, h) * 32));
                const k = i >> 1;
                if (c.mcountinhibit & (@as(u32, 1) << @intCast(i)) != 0) return c.ctr_frozen[k][h];
                return self.rawHalf(i, h) -% c.ctr_base[k][h];
            }

            /// Set half `h` of counter `i` (0 cycle, 2 instret) to `v` from now on.
            fn setCounterHalf(self: *Cpu, i: u32, h: u1, v: W) void {
                const c = &self.csr;
                const k = i >> 1;
                c.ctr_frozen[k][h] = v;
                c.ctr_base[k][h] = self.rawHalf(i, h) -% v;
            }

            /// The exact clock, in the middle of a block (a counter's CSR).
            fn syncClock(self: *Cpu) void {
                if (!self.cfg.exact_time) return;
                if (self.clock_hook) |h| {
                    h.func(h.ctx);
                    self.last_retired = h.now.*;
                }
            }

            /// The CSRs only RV32 has: the high halves (mstatush, medelegh,
            /// menvcfgh, the counters') and the odd pmpcfg registers (all of
            /// them, past the 16 entries too).
            fn rv32Only(n: u32) bool {
                return switch (n) {
                    0x310, 0x312, 0x31a, 0xc80...0xc9f, 0xb80...0xb9f => true,
                    0x3a0...0x3af => n & 1 != 0,
                    else => false,
                };
            }

            /// Read CSR `n`, or null if it does not exist or the privilege may not
            /// read it.
            fn csrRead(self: *Cpu, n: u32) ?W {
                const c = &self.csr;
                if (self.cfg.model.esp32c3) {
                    if (esp.isCsr(n)) return esp.readCsr(&self.esp, n, self.cycles());
                    if (!espHas(n)) return null;
                }
                if (@intFromEnum(c.priv) < (n >> 8) & 3) return null;
                if (xlen == 64 and rv32Only(n)) return null;
                return switch (n) {
                    // The user counters, as mcounteren/scounteren allow them.
                    0xc00...0xc12, 0xc80...0xc92 => {
                        const i = n & 0x1f;
                        const b = @as(u32, 1) << @intCast(i);
                        if (c.priv != .machine and c.mcounteren & b == 0) return null;
                        if (c.priv == .user and c.scounteren & b == 0) return null;
                        if (i >= 3) return if (n >= 0xc80) c.hpmh[i - 3] else c.hpm[i - 3];
                        return self.counterHalf(i, @intFromBool(n >= 0xc80));
                    },
                    0x001, 0x002, 0x003 => {
                        // fflags, frm, fcsr: an F hart's, while FS is not Off.
                        if (!self.cfg.model.ext.f or c.mstatus & MS.fs == 0) return null;
                        const st = &self.state;
                        return switch (n) {
                            1 => st.fflags & 0x1f,
                            2 => st.frm & 7,
                            else => (st.fflags & 0x1f) | (st.frm & 7) << 5,
                        };
                    },
                    0x100 => self.withSd(c.mstatus & self.sview()),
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
                    0x300 => self.withSd(c.mstatus),
                    0x301 => @truncate(self.cfg.model.misa),
                    0x302 => c.medeleg,
                    0x303 => c.mideleg,
                    0x304 => c.mie,
                    0x305 => c.mtvec,
                    0x306 => c.mcounteren,
                    0x30a => c.menvcfg,
                    0x310, 0x312, 0x31a => 0, // mstatush, medelegh, menvcfgh
                    0x320 => c.mcountinhibit,
                    0x340 => c.mscratch,
                    0x341 => c.mepc,
                    0x342 => c.mcause,
                    0x343 => c.mtval,
                    0x344 => self.mip(),
                    0x3a0...0x3a3 => if (xlen == 64)
                        // pmpcfg0 and pmpcfg2: eight entries each.
                        @as(W, c.pmpcfg[n - 0x3a0]) | @as(W, c.pmpcfg[n - 0x3a0 + 1]) << 32
                    else
                        c.pmpcfg[n - 0x3a0],
                    0x3b0...0x3bf => c.pmpaddr[n - 0x3b0],
                    // QEMU has the CSRs of 64 entries; this hart implements 16.
                    0x3a4...0x3af, 0x3c0...0x3ef => 0,
                    0xb00, 0xb02, 0xb80, 0xb82 => self.counterHalf(n & 0x1f, @intFromBool(n >= 0xb80)),
                    0xb03...0xb12 => c.hpm[n - 0xb03],
                    0xb83...0xb92 => c.hpmh[n - 0xb83],
                    0x323...0x33f => c.hpmevent[n - 0x323],
                    0x7a0 => c.tselect,
                    0x7a1 => c.tdata1[c.tselect],
                    0x7a2 => c.tdata2[c.tselect],
                    0x7a3 => c.tdata3[c.tselect],
                    0x7a4 => 0x44, // tinfo: types 2 (mcontrol) and 6 (mcontrol6)
                    0x7a8 => c.mcontext,
                    0xf11 => self.cfg.model.mvendorid,
                    0xf12 => self.cfg.model.marchid,
                    0xf13 => self.cfg.model.mimpid,
                    0xf14 => self.cfg.hart, // mhartid
                    0xf15 => 0, // mconfigptr
                    else => null,
                };
            }

            /// Write CSR `n` (known to exist and be readable); false if it may not
            /// be written.
            fn csrWrite(self: *Cpu, n: u32, v: W) bool {
                const c = &self.csr;
                if (self.cfg.model.esp32c3) {
                    if (esp.isCsr(n)) {
                        esp.writeCsr(&self.esp, n, @truncate(v), self.cycles());
                        return true;
                    }
                    if (n == 0x304) {
                        c.mie = v & esp_ip_enable;
                        return true;
                    }
                }
                if ((n >> 10) & 3 == 3) return false;
                switch (n) {
                    0x001, 0x002, 0x003 => {
                        // QEMU's write_fflags/frm/fcsr: FS goes Dirty.
                        const st = &self.state;
                        c.mstatus |= MS.fs;
                        switch (n) {
                            1 => st.fflags = @truncate(v & 0x1f),
                            2 => st.frm = @truncate(v & 7),
                            else => {
                                st.fflags = @truncate(v & 0x1f);
                                st.frm = @truncate((v >> 5) & 7);
                            },
                        }
                    },
                    0x100 => {
                        const sv = self.sview();
                        self.writeMstatus((c.mstatus & ~sv) | (v & sv));
                    },
                    0x104 => c.mie = (c.mie & ~@as(W, c.mideleg)) | (v & c.mideleg & ip_enable),
                    0x105 => if (v & 3 < 2) {
                        c.stvec = v;
                    },
                    0x106 => c.scounteren = @truncate(v & 0x7ffff),
                    0x10a => c.senvcfg = v & 0xf1,
                    0x140 => c.sscratch = v,
                    0x141 => c.sepc = v & ~@as(W, 1),
                    0x142 => c.scause = v,
                    0x143 => c.stval = v,
                    0x144 => c.mip_sw = (c.mip_sw & ~@as(W, c.mideleg & IP.ssi)) | (v & c.mideleg & IP.ssi),
                    0x180 => {
                        if (xlen == 32) {
                            // Bare or Sv32.
                            c.satp = v;
                        } else {
                            // Bare, Sv39 or Sv48; another MODE leaves satp as it was.
                            switch (v >> 60) {
                                0, 8, 9 => c.satp = v,
                                else => return true,
                            }
                        }
                        self.mappingChanged();
                    },
                    0x300 => self.writeMstatus(v),
                    0x301 => {}, // misa: fixed
                    0x302 => c.medeleg = @truncate(v & Exc.delegable),
                    0x303 => c.mideleg = @truncate(v & IP.delegable),
                    0x304 => c.mie = v & ip_enable,
                    0x305 => if (v & 3 < 2) {
                        c.mtvec = v;
                    },
                    0x306 => c.mcounteren = @truncate(v & 0x7ffff),
                    0x30a => c.menvcfg = v & 0xf1,
                    0x320 => {
                        // Stopping a counter keeps its value; starting it counts on
                        // from there.
                        var before: [2][2]W = undefined;
                        for (0..2) |k| for (0..2) |h| {
                            before[k][h] = self.counterHalf(@intCast(k * 2), @intCast(h));
                        };
                        c.mcountinhibit = @truncate(v & 0x7fffd);
                        for (0..2) |k| for (0..2) |h| self.setCounterHalf(@intCast(k * 2), @intCast(h), before[k][h]);
                    },
                    0x340 => c.mscratch = v,
                    0x341 => c.mepc = v & ~@as(W, 1),
                    0x342 => c.mcause = v,
                    0x343 => c.mtval = v,
                    0x344 => {
                        // SEIP is the PLIC's line or'ed with the software's bit,
                        // which QEMU's rmw_mip64 sets from every write whose mask
                        // has SEIP (CSRRW; CSRRS or CSRRC naming it) -- the line
                        // high or not -- and from no other.
                        const seip_sw = if (self.csr_wmask & IP.sei != 0) v & IP.sei else c.mip_sw & IP.sei;
                        c.mip_sw = (v & IP.sw & ~@as(W, IP.sei)) | seip_sw;
                    },
                    0x3a0...0x3a3 => {
                        // A locked entry's byte stays; bits 5 and 6 are zero. RV64's
                        // pmpcfg0 and pmpcfg2 hold eight entries each.
                        const r = n - 0x3a0;
                        for (0..xlen / 8) |b| {
                            const e = r * 4 + b;
                            const sh: u5 = @intCast(8 * (e % 4));
                            const old: u8 = @truncate(c.pmpcfg[e / 4] >> sh);
                            const new: u8 = @as(u8, @truncate(v >> @intCast(8 * b))) & 0x9f;
                            if (old & 0x80 != 0) continue;
                            c.pmpcfg[e / 4] = (c.pmpcfg[e / 4] & ~(@as(u32, 0xff) << sh)) | @as(u32, new) << sh;
                        }
                        self.mappingChanged();
                    },
                    0x3b0...0x3bf => {
                        // Not while the entry is locked, or the next is a locked TOR.
                        const i = n - 0x3b0;
                        if (self.pmpCfg(i) & 0x80 != 0) return true;
                        if (i + 1 < 16 and self.pmpCfg(i + 1) & 0x98 == 0x88) return true;
                        c.pmpaddr[i] = v & pmpaddr_mask;
                        self.mappingChanged();
                    },
                    0xb03...0xb12 => c.hpm[n - 0xb03] = v,
                    0xb83...0xb92 => c.hpmh[n - 0xb83] = @truncate(v),
                    0x323...0x33f => c.hpmevent[n - 0x323] = v & hpmevent_mask,
                    0x7a0 => if (v < 2) {
                        c.tselect = @truncate(v);
                    },
                    // A trigger type QEMU does not support leaves tdata1 alone.
                    0x7a1 => if (v >> (xlen - 4) == 2 or v >> (xlen - 4) == 6) {
                        c.tdata1[c.tselect] = v;
                    },
                    0x7a2 => c.tdata2[c.tselect] = v,
                    0x7a3 => c.tdata3[c.tselect] = v & tdata3_mask,
                    0x7a4 => {},
                    0x7a8 => c.mcontext = v & (if (xlen == 64) 0x1fff else 0x3f),
                    0xb00, 0xb80, 0xb02, 0xb82 => self.setCounterHalf(n & 0x1f, @intFromBool(n >= 0xb80), v),
                    else => {},
                }
                return true;
            }

            /// What mie holds: the six, and the local interrupts 16 and up.
            const ip_enable: W = if (xlen == 64) 0xffff_ffff_ffff_0aaa else IP.enable;
            /// ... on the ESP32-C3, whose QEMU keeps the S, VS and SGEI bits
            /// too (its mie reads 0xeee after the matrix's reset).
            const esp_ip_enable: W = @truncate(0xffff_eeee);

            /// The CSRs an ESP32-C3 has besides esp32c3.zig's: rv32's, but no
            /// `time` (no ACLINT).
            fn espHas(n: u32) bool {
                return switch (n) {
                    0xc01, 0xc81 => false,
                    else => true,
                };
            }

            /// sstatus's view of mstatus: FS too on an F hart.
            fn sview(self: *const Cpu) W {
                return if (self.cfg.model.ext.f) MS.sview | MS.fs else MS.sview;
            }

            /// mstatus (or sstatus) as read: SD says FS is Dirty.
            fn withSd(self: *const Cpu, v: W) W {
                _ = self;
                return if (v & MS.fs == MS.fs) v | MS.sd else v;
            }

            /// Does any PMP entry have an address-matching mode?
            fn pmpAnySet(self: *const Cpu) bool {
                for (0..16) |i| if (self.pmpCfg(i) & 0x18 != 0) return true;
                return false;
            }
            /// What a pmpaddr holds: RV32's 32 bits, RV64's 54.
            const pmpaddr_mask: W = if (xlen == 64) 0x003f_ffff_ffff_ffff else 0xffff_ffff;
            /// tdata3's writable bits (mhvalue/mhselect and the textra fields QEMU
            /// keeps).
            const tdata3_mask: W = if (xlen == 64) 0xfffc_0000_0000_0000 else 0xfe00_0000;
            /// mhpmevent's: RV64's VSINH and VUINH are not there without H.
            const hpmevent_mask: W = if (xlen == 64) 0xf3ff_ffff_ffff_ffff else 0xffff_ffff;

            /// mstatus written with `v`: the writable bits, MPP = 2 (reserved)
            /// keeping the old value. RV64's UXL takes 1 (32-bit) or 2 from
            /// a value, as QEMU's does -- Linux's compat_mode_detect writes 1
            /// and reads it back -- and keeps what it had for 0 or 3. (U-mode
            /// with UXL 1 still runs as RV64: nothing in the corpus runs
            /// 32-bit user code.)
            fn writeMstatus(self: *Cpu, v: W) void {
                const c = &self.csr;
                // The ESP32-C3's WARL mask (MIE, MPIE, MPP, TW); FS on an F hart.
                const mask = if (self.cfg.model.esp32c3) MS.mie | MS.mpie | MS.mpp | MS.tw else if (self.cfg.model.ext.f) MS.writable | MS.fs else MS.writable;
                var nv = (c.mstatus & ~mask) | (v & mask);
                if ((nv & MS.mpp) >> 11 == 2) nv = (nv & ~MS.mpp) | (c.mstatus & MS.mpp);
                if (xlen == 64) {
                    const uxl = (v & MS.uxl) >> 32;
                    if (uxl == 1 or uxl == 2) nv = (nv & ~MS.uxl) | (v & MS.uxl);
                }
                c.mstatus = nv;
                self.space.tlb.flush();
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
            /// --stop-on-fault, a stop), and the block is left. `timed`: the clock
            /// counts the instruction (see `exceptionTimed`); minstret never does.
            fn raise(self: *Cpu, cause: u32, at: W, tval: W, word: u32, timed: bool) interp.HelperError {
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
                self.exc_timed = timed;
                if (timed) for (self.harts()) |h| {
                    h.csr.instret_lost += 1;
                };
                return interp.HelperError.Stop;
            }

            /// ECALL (by privilege), EBREAK, an illegal instruction.
            fn hException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: W = @truncate(args[0]);
                var cause: u32 = @truncate(args[1]);
                const tval: W = @truncate(args[2]);
                if (cause == lift.Cause.ecall_u) cause += @intFromEnum(self.csr.priv);
                return self.raise(cause, at, tval, @truncate(tval), true);
            }

            /// CSRRW/CSRRS/CSRRC (and the immediate forms): read unless CSRRW
            /// writes x0, write unless CSRRS/CSRRC's source is x0 (or 0); either
            /// that the privilege may not do is an illegal instruction.
            fn hCsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: W = @truncate(args[0]);
                const w: u32 = @truncate(args[1]);
                const v: W = @truncate(args[2]);
                const n = w >> 20;
                const f3 = (w >> 12) & 3;
                const src = (w >> 15) & 0x1f;
                const writes = f3 == 1 or src != 0;
                switch (n) {
                    // The clock counters read (and write) the instruction's time.
                    0xb00, 0xb02, 0xb80, 0xb82, 0xc00...0xc02, 0xc80...0xc82 => self.syncClock(),
                    // The ESP32-C3's cycle counters (esp32c3.zig).
                    0x7e2, 0x802 => if (self.cfg.model.esp32c3) self.syncClock(),
                    else => {},
                }
                // QEMU's CSRRW to x0 does not read the CSR: an ESP32-C3 cycle
                // counter's read has a side effect (esp32c3.zig).
                const no_read = self.cfg.model.esp32c3 and f3 == 1 and (w >> 7) & 0x1f == 0 and esp.isCsr(n);
                const old = if (no_read) 0 else self.csrRead(n) orelse return self.raise(lift.Cause.illegal, at, w, w, false);
                if (writes) {
                    const nv = switch (f3) {
                        1 => v,
                        2 => old | v,
                        else => old & ~v,
                    };
                    // The bits the instruction writes (QEMU's write mask).
                    self.csr_wmask = if (f3 == 1) ~@as(W, 0) else v;
                    defer self.csr_wmask = ~@as(W, 0);
                    if (!self.csrWrite(n, nv)) return self.raise(lift.Cause.illegal, at, w, w, false);
                }
                return old;
            }

            /// MRET, SRET, WFI, SFENCE.VMA.
            fn hSystem(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const op: u32 = @truncate(args[0]);
                const at: W = @truncate(args[1]);
                const word: u32 = @truncate(args[2]);
                const c = &self.csr;
                switch (op) {
                    lift.Sys.mret => {
                        if (c.priv != .machine) return self.raise(lift.Cause.illegal, at, word, word, false);
                        const to: Priv = @enumFromInt((c.mstatus & MS.mpp) >> 11);
                        // The fork's QEMU 9.2 (helper_mret): leaving M-mode with PMP
                        // and no PMP entry set is an instruction access fault.
                        if (self.cfg.model.esp32c3 and to != .machine and !self.pmpAnySet())
                            return self.raise(Exc.fetch_access, at, 0, word, false);
                        var st = c.mstatus & ~(MS.mie | MS.mpp);
                        if (c.mstatus & MS.mpie != 0) st |= MS.mie;
                        st |= MS.mpie;
                        if (to != .machine) st &= ~MS.mprv;
                        c.mstatus = st;
                        c.priv = to;
                        self.state.res_addr = ~@as(W, 0); // as a trap's
                        self.state.pc = c.mepc;
                    },
                    lift.Sys.sret => {
                        if (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tsr != 0))
                            return self.raise(lift.Cause.illegal, at, word, word, false);
                        const to: Priv = if (c.mstatus & MS.spp != 0) .supervisor else .user;
                        var st = c.mstatus & ~(MS.sie | MS.spp);
                        if (c.mstatus & MS.spie != 0) st |= MS.sie;
                        st |= MS.spie;
                        st &= ~MS.mprv;
                        c.mstatus = st;
                        c.priv = to;
                        self.state.res_addr = ~@as(W, 0); // as a trap's
                        self.state.pc = c.sepc;
                    },
                    lift.Sys.wfi => {
                        // Below M-mode it is illegal with TW, and always in U-mode.
                        if (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tw != 0))
                            return self.raise(lift.Cause.illegal, at, word, word, false);
                        if (self.mip() & c.mie == 0) {
                            self.syncClock();
                            self.sleeping = .wfi;
                            self.sleep_pc = at;
                            c.sleep_at = self.last_retired + 1;
                        }
                        return 0;
                    },
                    lift.Sys.sfence_vma => {
                        if (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tvm != 0))
                            return self.raise(lift.Cause.illegal, at, word, word, false);
                        self.mappingChanged();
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

            /// mstatus.FS = Dirty (QEMU's mark_fs_dirty, riscv_cpu_check_fflags).
            fn hFsDirty(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                if (args[0] != 0) self.csr.mstatus |= MS.fs;
                return 0;
            }

            /// QEMU's helper_set_rounding_mode refusing rm (or frm).
            fn hIllegalRt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: W = @truncate(args[0]);
                const word: u32 = @truncate(args[1]);
                return self.raise(lift.Cause.illegal, at, word, word, false);
            }

            fn hFclass(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                _ = ctx;
                return if (args[1] != 0) fclass(sf.F64, args[0]) else fclass(sf.F32, @truncate(args[0]));
            }

            fn hOrcB(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                _ = ctx;
                var r: u64 = 0;
                for (0..xlen / 8) |i| {
                    if ((args[0] >> @intCast(8 * i)) & 0xff != 0) r |= @as(u64, 0xff) << @intCast(8 * i);
                }
                return r;
            }

            /// Carry-less multiplication: the low XLEN bits of the 2*XLEN-bit
            /// product (kind 0), the high (1), or bits 2*XLEN-2..XLEN-1 (2,
            /// CLMULR).
            fn hClmul(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                _ = ctx;
                const a: u128 = @as(W, @truncate(args[0]));
                const b: W = @truncate(args[1]);
                var p: u128 = 0;
                for (0..xlen) |i| {
                    if ((b >> @intCast(i)) & 1 != 0) p ^= a << @intCast(i);
                }
                const r: u128 = switch (args[2]) {
                    0 => p,
                    1 => p >> xlen,
                    else => p >> (xlen - 1),
                };
                return @as(W, @truncate(r));
            }

            const helper_table = blk: {
                const impl = .{
                    .exception = hException,
                    .csr = hCsr,
                    .system = hSystem,
                    .clock_sync = hClockSync,
                    .fs_dirty = hFsDirty,
                    .illegal_rt = hIllegalRt,
                    .fclass = hFclass,
                    .orc_b = hOrcB,
                    .clmul = hClmul,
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
    };
}

/// FCLASS.S/.D: one bit for -inf, -normal, -subnormal, -0, +0,
/// +subnormal, +normal, +inf, signalling NaN, quiet NaN (bits 0-9).
fn fclass(comptime F: type, x: F.Bits) u64 {
    const neg = F.neg(x);
    const n: u4 = if (F.isInf(x))
        (if (neg) 0 else 7)
    else if (F.isNan(x))
        (if (F.isSnan(x)) 8 else 9)
    else if (F.isZero(x))
        (if (neg) 3 else 4)
    else if (F.isDenormal(x))
        (if (neg) 2 else 5)
    else if (neg) 1 else 6;
    return @as(u64, 1) << n;
}

/// RV32's core.
pub const Rv32 = Hart(32);
/// RV64's.
pub const Rv64 = Hart(64);

