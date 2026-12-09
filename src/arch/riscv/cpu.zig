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
        // rv64gc with H (PLAN.md M24 RVF-4): oracle_riscv.py's H_CPU64, QEMU's
        // `-cpu rv64,h=on` less the same; misa reads A C D F H I M S U.
        if (xlen == 64 and std.mem.eql(u8, name, "rv64gch")) return .{
            .misa = 0x8000_0000_0014_11ad,
            .mvendorid = 0,
            .marchid = 0x2a,
            .mimpid = 0,
            .ext = .{ .f = true, .d = true, .zba = true, .zbb = true, .zbc = true, .zbs = true, .zicond = true, .h = true },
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
        return if (xlen == 64) "rv64, rv64gc, rv64gch" else "rv32, rv32gc, esp32c3";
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
        /// The vector state (never on, but a guest's vsstatus can carry it in).
        pub const vs: T = 3 << 9;
        /// ... and XS.
        pub const xs: T = 3 << 15;
        /// RV64's MPV and GVA (the H extension's; PLAN.md M24 RVF-4).
        pub const mpv: T = if (@bitSizeOf(T) == 64) 1 << 39 else 0;
        pub const gva: T = if (@bitSizeOf(T) == 64) 1 << 38 else 0;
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

        /// The hypervisor extension's state (an `h` model's; PLAN.md M24
        /// RVF-4), kept as QEMU keeps it (riscv_cpu_swap_hypervisor_regs):
        /// while V=1 the S-level registers -- sstatus's bits of mstatus,
        /// stvec, sscratch, sepc, scause, stval, satp -- are the guest's and
        /// the `*_hs` fields the hypervisor's; while V=0 the `vs*` fields
        /// hold the guest's.
        pub const Hyp = extern struct {
            virt: bool = false,
            hstatus: W = 0,
            hedeleg: W = 0,
            hideleg: W = 0,
            hcounteren: u32 = 0,
            henvcfg: W = 0,
            htval: W = 0,
            htinst: W = 0,
            hgatp: W = 0,
            htimedelta: u64 = 0,
            vsstatus: W = MS.reset,
            vstvec: W = 0,
            vsscratch: W = 0,
            vsepc: W = 0,
            vscause: W = 0,
            vstval: W = 0,
            vsatp: W = 0,
            mstatus_hs: W = MS.reset,
            stvec_hs: W = 0,
            sscratch_hs: W = 0,
            sepc_hs: W = 0,
            scause_hs: W = 0,
            stval_hs: W = 0,
            satp_hs: W = 0,
            mtval2: W = 0,
            mtinst: W = 0,
            /// QEMU's guest_phys_fault_addr: cleared by each translation
            /// (tlb_fill), set (>> 2) by a G-stage fault; what htval and
            /// mtval2 get on a trap, whichever trap.
            gpa_fault: W = 0,
            /// QEMU's badaddr: the address of the last fault (an instruction
            /// access fault raised by MRET reports it, stale).
            badaddr: W = 0,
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
            h: Hyp = .{},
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
            /// The PMP entries that are on, in order, with their ranges
            /// (`pmpSync`, wherever pmpcfg or pmpaddr can change): what
            /// pmpCheck walks. A cache of the CSRs, not state of its own.
            pmp_on: [16]PmpOn = undefined,
            pmp_n: u8 = 0,
            /// Why the last translation failed, for the exception it becomes.
            mmu_fault: enum { page, access } = .access,
            /// ... on an H hart: QEMU's raise_mmu_exception inputs.
            hfault: HFault = .{},
            /// An H hart's model of which pages QEMU's softmmu TLB holds:
            /// its tlb_fill, which clears guest_phys_fault_addr, runs only on
            /// a miss -- and what htval and mtval2 then report depends on it.
            qtlb: QTlb = .{},
            /// The permissions (QEMU's prot: 1 read, 2 write, 4 execute) of
            /// the last stage walkH translated.
            walk_prot: u3 = 0,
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
            /// Instructions QEMU's icount counted that did not run (a WFI's
            /// TB's tail, `wfiTail`), for the engine to add to the clock.
            extra_ticks: u64 = 0,
            /// QEMU's helper_wfi halts whatever is pending (cpu_loop_exit
            /// with EXCP_HLT), so with several harts (the schedule's `wfiEndsTurn`,
            /// PLAN.md M31 ST-3) a WFI ends the turn even
            /// when an interrupt wakes it at once: cpu_has_work lets it go on
            /// in its next turn (PLAN.md M30 EX-4).
            yielded: bool = false,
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

            /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig),
            /// and every field that is not snapshot state, with why.
            pub const snap = emu.snapcopy.Copy(Cpu, Core, .{ .not_state = &.{
                // Configuration and wiring, the same before and after.
                "space",
                "cfg",
                "clock_hook",
                "trace_events",
                "peers",
                "self_ptr",
                // Misalignment faults only where an access asks: always
                // clear.
                "unalign_trap",
                // An engine poll: `afterRestore` sets it.
                "remap",
                // A cache of pmpcfg and pmpaddr, re-derived by
                // `afterRestore` (`pmpSync`).
                "pmp_on",
                "pmp_n",
                // A model of QEMU's softmmu TLB, flushed by
                // `afterRestore` as QEMU's loadvm flushes the TLB.
                "qtlb",
                // Raised by a helper or a walk and consumed before the
                // next block: the stop, the redirect, an exception's
                // timing, the fault a translation failed with and its
                // H-extension inputs, the last walk's permissions, the
                // CSR write under way's mask, a WFI's uncounted tail.
                "stop",
                "redirect",
                "exc_timed",
                "mmu_fault",
                "hfault",
                "walk_prot",
                "csr_wmask",
                "extra_ticks",
                // A WFI's end of turn with several harts, taken by the
                // engine at the end of the WFI's block.
                "yielded",
            } });

            pub fn saveCore(self: *const Cpu) Core {
                return snap.save(self);
            }

            pub fn restoreCore(self: *Cpu, c: Core) void {
                snap.restore(self, &c);
            }

            /// What `restoreCore` derives once `Core`'s fields are back.
            pub fn afterRestore(self: *Cpu, _: *const Core) void {
                if (self.hasH()) self.qtlb.flush();
                self.stop = null;
                self.redirect = false;
                self.remap = 3;
                self.pmpSync();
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
            /// Has the hart H (PLAN.md M24 RVF-4)? Only an RV64 one can: on RV32
            /// this is comptime false, and none of the H code is compiled.
            inline fn hasH(self: *const Cpu) bool {
                return xlen == 64 and self.cfg.model.ext.h;
            }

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
                // QEMU's reset: mideleg's VS and SGEI bits read one with H.
                if (self.hasH()) self.csr.mideleg |= hs_ints;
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

            /// The privilege changed: the fast path keeps a set of entries per
            /// privilege (QEMU's mmu_idx), so the old one's wait for its return
            /// -- unless MPRV was set, when M-mode's entries were filled with
            /// MPP's permissions and a trap or a return changes MPP (and MRET
            /// and SRET clear MPRV): then every set goes, as before.
            fn privSwitched(self: *Cpu, mprv_before: bool) void {
                if (mprv_before) self.space.tlb.flush() else self.space.tlb.select(@intFromEnum(self.csr.priv));
            }

            /// What translation depends on changed (PMP, and with RV-3 satp): the
            /// fast path forgets, and blocks are checked again before they run.
            fn mappingChanged(self: *Cpu) void {
                self.pmpSync();
                self.space.tlb.flush();
                if (self.hasH()) self.qtlb.flush();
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
            const PmpOn = struct { lo: u64, hi: u64, cfg: u8 };
            const PmpAnswer = enum { allow, deny, partial };

            fn pmpSync(self: *Cpu) void {
                var n: u8 = 0;
                for (0..16) |i| {
                    const r = self.pmpRange(i) orelse continue;
                    self.pmp_on[n] = .{ .lo = r.lo, .hi = r.hi, .cfg = self.pmpCfg(i) };
                    n += 1;
                }
                self.pmp_n = n;
            }

            /// As `pmpCheckCsr`, from the entries `pmpSync` gathered.
            fn pmpCheck(self: *const Cpu, lo: u64, hi: u64, kind: emu.space.AccessKind, p: Priv) PmpAnswer {
                const got: PmpAnswer = for (self.pmp_on[0..self.pmp_n]) |e| {
                    if (e.hi <= lo or e.lo >= hi) continue;
                    if (e.lo > lo or e.hi < hi) break .partial;
                    if (p == .machine and e.cfg & 0x80 == 0) break .allow;
                    const need: u8 = switch (kind) {
                        .read => 1,
                        .write => 2,
                        .fetch => 4,
                    };
                    break if (e.cfg & need != 0) .allow else .deny;
                } else if (p == .machine) .allow else .deny;
                // A site that changes the PMP without pmpSync shows here.
                if (std.debug.runtime_safety) std.debug.assert(got == self.pmpCheckCsr(lo, hi, kind, p));
                return got;
            }

            /// The PMP's answer read from the CSRs themselves.
            fn pmpCheckCsr(self: *const Cpu, lo: u64, hi: u64, kind: emu.space.AccessKind, p: Priv) PmpAnswer {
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
                if (self.hasH()) return self.mmuTranslateH(va, kind);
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
                if (self.hasH()) {
                    const m = self.accessModeH(kind);
                    if (self.pmpCheck(pa, pa + size, kind, m.p) != .allow) {
                        self.hfault = .{ .kind = .access, .two_stage = m.v };
                        return error.Translation;
                    }
                    return;
                }
                if (self.pmpCheck(pa, pa + size, kind, self.accessPriv(kind)) != .allow) {
                    self.mmu_fault = .access;
                    return error.Translation;
                }
            }

            /// The fast path's question: the page's physical address if all of it
            /// allows `kind`.
            fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                if (self.hasH()) {
                    const m = self.accessModeH(kind);
                    const pa = switch (self.translateH(page, kind, m.p, m.v, m.sum, 1, false)) {
                        .pa => |pa| pa,
                        else => return null,
                    };
                    return if (self.pmpCheck(pa, pa + 0x1000, kind, m.p) == .allow) pa else null;
                }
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
                var p: u64 = @intFromEnum(self.csr.priv);
                const virt = self.hasH() and self.csr.h.virt;
                if (virt) p |= @as(u64, 1) << lift.MODE_V_SHIFT;
                if (!self.cfg.model.ext.f) return p;
                var fs: u64 = @truncate((self.csr.mstatus & MS.fs) >> 13);
                // A guest's FS is the lesser of its own and the hypervisor's
                // (QEMU's TB flags: Off stays Off, Dirty needs both).
                if (virt) fs = @min(fs, @as(u64, @truncate((self.csr.h.mstatus_hs & MS.fs) >> 13)));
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

            /// When the hart's timer fires in ns (QEMU's timer list is ordered by
            /// them): mtimecmp's deadline need not be on a tick.
            pub fn nextDueNs(self: *const Cpu) ?u64 {
                if (self.csr.timer_due == std.math.maxInt(u64)) return null;
                return self.csr.timer_deadline;
            }

            /// QEMU fires the timers due at `now` at the top of rr's loop and
            /// as a core with no budget is prepared, its timer callbacks
            /// raising the interrupt line (several harts; PLAN.md M29 EX-1):
            /// MTIP up, the deadline gone, though the hart has not run yet.
            pub fn fireTimers(self: *Cpu, now: u64) void {
                const c = &self.csr;
                if (now < c.timer_due) return;
                c.timer_due = std.math.maxInt(u64);
                c.ip_hw |= IP.mti;
                self.exit_request = true;
            }

            /// The time of instructions counted and not run, once (the engine
            /// adds it to the machine clock).
            /// A WFI with an interrupt pending on one of several harts: the
            /// turn is over (`yielded`).
            pub fn takeYield(self: *Cpu) bool {
                defer self.yielded = false;
                return self.yielded;
            }

            pub fn takeExtraTicks(self: *Cpu) u64 {
                const k = self.extra_ticks;
                self.extra_ticks = 0;
                return k;
            }

            /// QEMU's WFI does not end its TB (trans_wfi), and helper_wfi
            /// leaves by cpu_loop_exit, which gives icount none of the TB back:
            /// the instructions after the WFI to the TB's end are counted
            /// though they do not run (they run, and count again, when the hart
            /// goes on). With several harts that is time the others see
            /// (PLAN.md M29 EX-1). The TB ends at a jump or branch, a CSR or
            /// other SYSTEM instruction, FENCE.I, one that does not decode, or
            /// the page's end (TCG_MAX_INSNS and a short icount budget aside).
            fn wfiTail(self: *Cpu, at: W) u64 {
                const page = at & ~@as(W, 0xfff);
                var p = at +% 4;
                var n: u64 = 0;
                while (n < 511 and p & ~@as(W, 0xfff) == page) {
                    const lo: u32 = @truncate(self.space.fetch(p, 2, .little) catch break);
                    var w: u32 = undefined;
                    var size: W = 4;
                    if (lo & 3 != 3) {
                        size = 2;
                        n += 1;
                        w = lift.expandExt(xlen, lo, self.cfg.model.ext) orelse break;
                    } else {
                        const hi: u32 = @truncate(self.space.fetch(p +% 2, 2, .little) catch break);
                        n += 1;
                        w = hi << 16 | lo;
                    }
                    const op = w & 0x7f;
                    if (op == 0x63 or op == 0x6f or op == 0x67 or op == 0x73) break;
                    if (op == 0x0f and (w >> 12) & 7 == 1) break;
                    p +%= size;
                }
                return n;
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
                if (self.hasH()) return self.onMemFaultH(f);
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
                self.csr.h.badaddr = @truncate(f.va);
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
                // Nothing but the time to note: what `pendingWork` says,
                // which `quietBoundary` reads too -- so a test it lacks is
                // missed here as well, on every run.
                if (!self.pendingWork(now)) {
                    self.last_retired = now;
                    return null;
                }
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

            /// Would `beforeBlock` at `now` do anything but note the time
            /// (PLAN.md M26, M32 ST-10)? Yes with a stop or an ESP32-C3
            /// reset owed, the timer due, an interrupt to take, the hart
            /// asleep (an interrupt pending and enabled wakes it whether
            /// or not it is taken), translation to check again (`remap`),
            /// or a device or another hart having asked to be looked at
            /// (`exit_request`). The one list both `beforeBlock` (which
            /// returns at once without) and `quietBoundary` read.
            fn pendingWork(self: *const Cpu, now: u64) bool {
                if (self.exit_request or self.remap != 0 or self.sleeping != .awake) return true;
                if (self.deferred_stop != null or self.esp.reset_pending != 0) return true;
                if (now >= self.csr.timer_due) return true;
                return self.pendingInterrupt() != null;
            }

            /// Nothing pending (`pendingWork`): machine code may jump
            /// straight on into the next block, noting the time as
            /// `beforeBlock` would.
            pub fn quietBoundary(self: *Cpu, now: u64) bool {
                if (self.pendingWork(now)) return false;
                self.last_retired = now;
                return true;
            }

            /// The clock from which `quietBoundary` could first answer
            /// otherwise with nothing changed but time: the timer's.
            pub fn quietUntil(self: *const Cpu, now: u64) u64 {
                _ = now;
                return self.csr.timer_due;
            }

            /// The time `quietBoundary` notes, for a patched jump between
            /// blocks to note it as it does (PLAN.md M31 SP-5).
            pub fn lastRetiredPtr(self: *Cpu) *u64 {
                return &self.last_retired;
            }

            /// The mode at a direct exit is its block's: every instruction
            /// that changes it is a helper call or ends its block
            /// otherwise, so a direct exit may be patched to its target
            /// once (PLAN.md M31 SP-5).
            pub const direct_exit_mode_fixed = {};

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
                const saved_v = self.csr.h.virt;
                self.csr.priv = .machine;
                self.csr.h.virt = false;
                defer {
                    self.csr.priv = saved;
                    self.csr.h.virt = saved_v;
                }
                if (self.hasH() and isRmwH(n)) return self.rmwH(n, 0, 0) catch null;
                return self.csrRead(n);
            }

            /// ... and written so (false: it may not be).
            pub fn debugCsrWrite(self: *Cpu, n: u32, v: W) bool {
                const saved = self.csr.priv;
                const saved_v = self.csr.h.virt;
                self.csr.priv = .machine;
                self.csr.h.virt = false;
                defer {
                    self.csr.priv = saved;
                    self.csr.h.virt = saved_v;
                }
                if (self.hasH() and isRmwH(n)) {
                    _ = self.rmwH(n, v, ~@as(W, 0)) catch return false;
                    return true;
                }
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
                if (self.hasH()) return self.pendingInterruptH();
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
                // QEMU 11 without AIA (riscv_cpu_pending_to_irq): the
                // lowest-numbered of the level's (PLAN.md M29 EX-3).
                return @ctz(take);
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
                if (self.hasH()) return self.trapH(cause, int, at, tval, .{});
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
                if (was != c.priv) self.privSwitched(c.mstatus & MS.mprv != 0);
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
                c.timer_due = self.clockFor(c.timer_deadline);
                // Several harts: the scheduler hears (QEMU's timer_mod), the
                // deadline in place (`nextDueNs`).
                if (self.peers != null) self.space.deadlineArmed(c.timer_due, self.cfg.hart);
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
                // An H hart's privilege and state checks are csrCheckH's, as
                // QEMU makes them (this answers what the CSR holds).
                const h = self.hasH();
                if (!h and @intFromEnum(c.priv) < (n >> 8) & 3) return null;
                if (xlen == 64 and rv32Only(n)) return null;
                if (h) if (self.csrReadH(n)) |v| return v;
                return switch (n) {
                    // The user counters, as mcounteren/scounteren allow them.
                    0xc00...0xc12, 0xc80...0xc92 => {
                        const i = n & 0x1f;
                        const b = @as(u32, 1) << @intCast(i);
                        if (!h and c.priv != .machine and c.mcounteren & b == 0) return null;
                        if (!h and c.priv == .user and c.scounteren & b == 0) return null;
                        if (i >= 3) return if (n >= 0xc80) c.hpmh[i - 3] else c.hpm[i - 3];
                        return self.counterHalf(i, @intFromBool(n >= 0xc80));
                    },
                    0x001, 0x002, 0x003 => {
                        // fflags, frm, fcsr: an F hart's, while FS is not Off.
                        if (!self.cfg.model.ext.f or (!h and c.mstatus & MS.fs == 0)) return null;
                        const st = &self.state;
                        return switch (n) {
                            1 => st.fflags & 0x1f,
                            2 => st.frm & 7,
                            else => (st.fflags & 0x1f) | (st.frm & 7) << 5,
                        };
                    },
                    0x100 => self.sstatusSd(self.withSd(c.mstatus & self.sview())),
                    // rmw_sie64/rmw_sip64: what mideleg delegates, of the S
                    // and local interrupts only -- the VS bits and LCOFIP
                    // mideleg can hold are not there (PLAN.md M29 EX-3).
                    0x104 => c.mie & c.mideleg & (s_ints | local_ints),
                    0x105 => c.stvec,
                    0x106 => c.scounteren,
                    0x10a => c.senvcfg,
                    0x140 => c.sscratch,
                    0x141 => c.sepc,
                    0x142 => c.scause,
                    0x143 => c.stval,
                    0x144 => self.mip() & c.mideleg & (s_ints | local_ints),
                    0x180 => if (!h and c.priv == .supervisor and c.mstatus & MS.tvm != 0) null else c.satp,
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
                if (self.hasH() and self.csrWriteH(n, v)) return true;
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

            /// sstatus as read: QEMU's read_sstatus puts SD where SXL says
            /// (add_status_sd with riscv_cpu_sxl): bit 31 when an RV64 hart's
            /// mstatus.SXL was written 1 (PLAN.md M29 EX-3).
            fn sstatusSd(self: *const Cpu, v: W) W {
                if (xlen != 64 or v & MS.sd == 0) return v;
                if ((self.csr.mstatus >> 34) & 3 != 1) return v;
                return (v & ~MS.sd) | (1 << 31);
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
            /// keeping the old value. RV64's SXL and UXL take what a value
            /// has in them when it is not 0, 3 as 2 (QEMU 11's write_mstatus
            /// and riscv_write_uxl; PLAN.md M29 EX-3) -- Linux's
            /// compat_mode_detect writes UXL 1 and reads it back. (U-mode with
            /// UXL 1 still runs as RV64: nothing in the corpus runs 32-bit user
            /// code.)
            fn writeMstatus(self: *Cpu, v: W) void {
                const c = &self.csr;
                // The ESP32-C3's WARL mask (MIE, MPIE, MPP, TW); FS on an F hart.
                var mask = if (self.cfg.model.esp32c3) MS.mie | MS.mpie | MS.mpp | MS.tw else if (self.cfg.model.ext.f) MS.writable | MS.fs else MS.writable;
                var val = v;
                if (xlen == 64 and !self.cfg.model.esp32c3) {
                    if (val & MS.sxl != 0) {
                        mask |= MS.sxl;
                        val = uxlWrite(val, 34);
                    }
                    if (val & MS.uxl != 0) {
                        mask |= MS.uxl;
                        val = uxlWrite(val, 32);
                    }
                }
                var nv = (c.mstatus & ~mask) | (val & mask);
                if ((nv & MS.mpp) >> 11 == 2) nv = (nv & ~MS.mpp) | (c.mstatus & MS.mpp);
                c.mstatus = nv;
                self.space.tlb.flush();
            }

            // -- the hypervisor extension (PLAN.md M24 RVF-4) -----------------------
            //
            // An `h` model's: QEMU 11's target/riscv as it has H (cpu_helper.c's
            // get_physical_address, riscv_cpu_tlb_fill, riscv_cpu_do_interrupt
            // and riscv_cpu_local_irq_pending; csr.c; op_helper.c's MRET, SRET,
            // WFI, the fences and HLV/HSV), quirks and all. The other harts never
            // come here.

            /// hstatus's bits the trap model and the instructions use.
            const HS = struct {
                const gva: W = 1 << 6;
                const spv: W = 1 << 7;
                const spvp: W = 1 << 8;
                const hu: W = 1 << 9;
                const vtvm: W = 1 << 20;
                const vtw: W = 1 << 21;
                const vtsr: W = 1 << 22;
                /// Not writable: HUKTE (no Svukte) and HUPMM (no Ssnpm).
                const fixed: W = (1 << 24) | (3 << 48);
                /// VSXL reads 2, VSBE 0.
                const vsxl: W = 3 << 32;
                const vsbe: W = 1 << 5;
            };
            /// The VS-level interrupts, and with SGEI the ones mideleg holds as one.
            const vs_ints: W = 0x444;
            const hs_ints: W = 0x1444;
            /// The S-level interrupts, and the local ones (16 and up).
            const s_ints: W = 0x222;
            const local_ints: W = ~@as(W, 0xffff);
            /// What mie holds on an H hart (QEMU's all_ints).
            const all_ints: W = 0x888 | s_ints | hs_ints | local_ints;
            /// What mideleg and mip can be written with (delegable_ints).
            const delegable_ints: W = s_ints | vs_ints | (1 << 13);
            /// What hideleg can (vs_delegable_ints).
            const vs_delegable_ints: W = (vs_ints | local_ints) & ~@as(W, 1 << 13);
            /// What hedeleg can (vs_delegable_excps): medeleg's less the ECALLs
            /// from S, VS and M and the H extension's own causes.
            const vs_delegable_excps: W = Exc.delegable & ~@as(W, (1 << 9) | (1 << 10) | (1 << 11) | (0xf << 20));
            /// sstatus's view (sstatus_v1_10_mask; with UXL).
            const sstatus_mask: W = 0xde733 | MS.uxl;

            /// QEMU's softmmu TLB as far as when it misses goes: per mmu_idx
            /// (QEMU's: U, S, S with SUM, M; | 4 for two stages) 256 entries,
            /// direct-mapped by page, and an 8-entry victim TLB (accel/tcg
            /// cputlb.c at its default size), each page with the access kinds
            /// it allows.
            pub const QTlb = struct {
                tag: [8][256]u64 = @splat(@splat(0)),
                prot: [8][256]u3 = @splat(@splat(0)),
                vtag: [8][8]u64 = @splat(@splat(0)),
                vprot: [8][8]u3 = @splat(@splat(0)),
                vnext: [8]u3 = @splat(0),

                fn flush(self: *QTlb) void {
                    self.* = .{};
                }

                fn bit(kind: emu.space.AccessKind) u3 {
                    return switch (kind) {
                        .read => 1,
                        .write => 2,
                        .fetch => 4,
                    };
                }

                /// Would QEMU's lookup of `vpage` for `kind` hit (the victim
                /// TLB's entry swapped in, as QEMU does)?
                fn hit(self: *QTlb, idx: u3, vpage: u64, kind: emu.space.AccessKind) bool {
                    const slot: u8 = @truncate(vpage);
                    const tag = vpage + 1;
                    if (self.tag[idx][slot] == tag and self.prot[idx][slot] & bit(kind) != 0) return true;
                    for (0..8) |v| {
                        if (self.vtag[idx][v] != tag or self.vprot[idx][v] & bit(kind) == 0) continue;
                        std.mem.swap(u64, &self.vtag[idx][v], &self.tag[idx][slot]);
                        std.mem.swap(u3, &self.vprot[idx][v], &self.prot[idx][slot]);
                        return true;
                    }
                    return false;
                }

                /// tlb_set_page: the entry, the one it replaces to the victims.
                fn insert(self: *QTlb, idx: u3, vpage: u64, prot: u3) void {
                    const slot: u8 = @truncate(vpage);
                    const tag = vpage + 1;
                    const old = self.tag[idx][slot];
                    if (old != 0 and old != tag) {
                        const v = self.vnext[idx];
                        self.vtag[idx][v] = old;
                        self.vprot[idx][v] = self.prot[idx][slot];
                        self.vnext[idx] = v +% 1;
                    }
                    self.tag[idx][slot] = tag;
                    self.prot[idx][slot] = prot;
                }
            };

            pub const HFault = struct {
                kind: enum { page, guest, access } = .access,
                two_stage: bool = false,
                indirect: bool = false,
            };

            const HWalk = union(enum) { pa: u64, fail, pmp, pma, gstage: u64, none };
            const HResult = union(enum) { pa: u64, fault: HFault, none };

            /// What the S-level registers swap with on a change of V.
            fn swapMaskH(self: *const Cpu) W {
                const m = MS.mxr | MS.sum | MS.spp | MS.spie | MS.sie | MS.uxl | MS.vs;
                return if (self.cfg.model.ext.f) m | MS.fs else m;
            }

            /// riscv_cpu_swap_hypervisor_regs: the guest's S-level registers in or
            /// out, by the V the hart has now (about to change).
            fn swapHyp(self: *Cpu) void {
                const c = &self.csr;
                const h = &c.h;
                const mask = self.swapMaskH();
                if (h.virt) {
                    h.vsstatus = c.mstatus & mask;
                    c.mstatus = (c.mstatus & ~mask) | h.mstatus_hs;
                } else {
                    h.mstatus_hs = c.mstatus & mask;
                    c.mstatus = (c.mstatus & ~mask) | h.vsstatus;
                }
                const pairs = [_]struct { *W, *W, *W }{
                    .{ &c.stvec, &h.vstvec, &h.stvec_hs },
                    .{ &c.sscratch, &h.vsscratch, &h.sscratch_hs },
                    .{ &c.sepc, &h.vsepc, &h.sepc_hs },
                    .{ &c.scause, &h.vscause, &h.scause_hs },
                    .{ &c.stval, &h.vstval, &h.stval_hs },
                    .{ &c.satp, &h.vsatp, &h.satp_hs },
                };
                for (pairs) |p| {
                    const live, const guest, const host = p;
                    if (h.virt) {
                        guest.* = live.*;
                        live.* = host.*;
                    } else {
                        host.* = live.*;
                        live.* = guest.*;
                    }
                }
            }

            /// riscv_cpu_set_mode: the privilege and V; the TLB goes on a change
            /// (QEMU's flushes on V's, its mmu_idx has the privilege), and the
            /// LR reservation always.
            fn setModeH(self: *Cpu, p: Priv, virt: bool, mprv_before: bool) void {
                const c = &self.csr;
                if (virt != c.h.virt) {
                    self.space.tlb.flush();
                } else if (p != c.priv) {
                    c.priv = p;
                    self.privSwitched(mprv_before);
                }
                if (virt != c.h.virt) self.qtlb.flush();
                c.priv = p;
                c.h.virt = virt;
                self.state.res_addr = ~@as(W, 0);
            }

            /// The privilege, V and SUM an access of `kind` is made with
            /// (riscv_cpu_eff_priv, riscv_env_mmu_index): M-mode's loads and
            /// stores with MPRV are MPP's and MPV's, and SUM is then vsstatus's
            /// for a guest.
            fn accessModeH(self: *const Cpu, kind: emu.space.AccessKind) struct { p: Priv, v: bool, sum: bool } {
                const c = &self.csr;
                var p = c.priv;
                var v = c.h.virt;
                var modified = false;
                if (kind != .fetch and p == .machine and c.mstatus & MS.mprv != 0) {
                    p = @enumFromInt((c.mstatus & MS.mpp) >> 11);
                    v = c.mstatus & MS.mpv != 0 and p != .machine;
                    modified = true;
                }
                var sum = false;
                if (kind != .fetch and p == .supervisor) {
                    const st = if (modified and v) c.h.vsstatus else c.mstatus;
                    sum = st & MS.sum != 0;
                }
                return .{ .p = p, .v = v, .sum = sum };
            }

            /// QEMU's get_physical_address: one stage -- the VS (or S) stage
            /// (`first`), with its table walk through the G stage when `two`; or
            /// the G stage (Sv39x4/Sv48x4 by hgatp, every access a U-mode one).
            /// Without Svade, Svadu, Svpbmt or Svnapot: the walk sets A, and D
            /// for a store -- except in a guest's VS stage, where henvcfg.ADUE
            /// (which this hart cannot set) makes a clear A or D a page fault.
            /// `update` false: the fast path's probe, which writes nothing (`none`
            /// where it would).
            fn walkH(self: *Cpu, addr: u64, kind: emu.space.AccessKind, mode_: Priv, sum: bool, first: bool, two: bool, update: bool) HWalk {
                const c = &self.csr;
                const h = &c.h;
                self.walk_prot = 7;
                if (mode_ == .machine) return .{ .pa = addr };
                // A two-stage first stage outside V (HLV, MPRV with MPV) is
                // vsatp's, which is then not in satp.
                const atp: u64 = if (!first) h.hgatp else if (!h.virt and two) h.vsatp else c.satp;
                const vm: u4 = @truncate(atp >> 60);
                if (vm == 0) return .{ .pa = addr };
                const levels: u6 = if (vm == 8) 3 else 4;
                const widened: u6 = if (first) 0 else 2;
                const va_bits: u6 = 12 + levels * 9 + widened;
                if (first) {
                    const hi = @as(i64, @bitCast(addr)) >> (va_bits - 1);
                    if (hi != 0 and hi != -1) return .fail;
                } else if (addr >> va_bits != 0) return .fail;
                const adue = !(first and two and h.virt);
                var base = (atp & 0xfff_ffff_ffff) << 12;
                var i: u6 = 0;
                while (i < levels) : (i += 1) {
                    const ptshift: u6 = (levels - 1 - i) * 9;
                    const idx_bits: u6 = if (i == 0) 9 + widened else 9;
                    const idx = (addr >> (12 + ptshift)) & ((@as(u64, 1) << idx_bits) - 1);
                    var pte_addr: u64 = base + idx * 8;
                    if (two and first) {
                        // The table's guest-physical address through the G stage.
                        switch (self.walkH(base, .read, .user, false, false, true, update)) {
                            .pa => |pa| pte_addr = pa + idx * 8,
                            .none => return .none,
                            else => return .{ .gstage = (base + idx * 8) >> 2 },
                        }
                    }
                    if (self.pmpCheck(pte_addr, pte_addr + 8, .read, .supervisor) != .allow) return .pmp;
                    var buf: [8]u8 = undefined;
                    self.space.readBytes(pte_addr, &buf) catch return .pma;
                    var pte = std.mem.readInt(u64, &buf, .little);
                    // Bits 63-54: N, PBMT and reserved, none of which this hart has.
                    if (pte >> 54 != 0) return .fail;
                    const ppn = (pte & 0x3f_ffff_ffff_fc00) >> 10;
                    if (pte & 1 == 0) return .fail;
                    if (pte & 0xe == 0) {
                        // A pointer: D, A and U are reserved in one.
                        if (pte & 0xd0 != 0) return .fail;
                        base = ppn << 12;
                        continue;
                    }
                    if (ppn & ((@as(u64, 1) << ptshift) - 1) != 0) return .fail;
                    const rwx = pte & 0xe;
                    if (rwx == 0xc or rwx == 0x4) return .fail;
                    var r = rwx & 2 != 0;
                    const w = rwx & 4 != 0;
                    var x = rwx & 8 != 0;
                    if (x) {
                        // MXR: the stage's own status, the guest's too for a
                        // two-stage access outside V, and HS's over both in V.
                        var mxr = false;
                        if (first or !h.virt) mxr = c.mstatus & MS.mxr != 0;
                        if (first and two and !h.virt) mxr = mxr or h.vsstatus & MS.mxr != 0;
                        if (h.virt) mxr = mxr or h.mstatus_hs & MS.mxr != 0;
                        if (mxr) r = true;
                    }
                    if (pte & 0x10 != 0) {
                        if (mode_ != .user) {
                            if (!sum) return .fail;
                            x = false;
                        }
                    } else if (mode_ != .supervisor) return .fail;
                    const ok = switch (kind) {
                        .read => r,
                        .write => w,
                        .fetch => x,
                    };
                    if (!ok) return .fail;
                    const ad: u64 = if (kind == .write) 0xc0 else 0x40;
                    if (pte & ad != ad) {
                        if (!adue) return .fail;
                        if (!update) return .none;
                        if (self.pmpCheck(pte_addr, pte_addr + 8, .write, .supervisor) != .allow) return .pmp;
                        pte |= ad;
                        var out: [8]u8 = undefined;
                        std.mem.writeInt(u64, &out, pte, .little);
                        self.space.writeBytesHooked(pte_addr, &out) catch return .fail;
                    }
                    const low = (@as(u64, 1) << ptshift) - 1;
                    // QEMU's prot: no write before a store or D (so the first
                    // store misses again).
                    self.walk_prot = @as(u3, @intFromBool(r)) | @as(u3, @intFromBool(w and (kind == .write or pte & 0x80 != 0))) << 1 | @as(u3, @intFromBool(x)) << 2;
                    return .{ .pa = ((ppn | ((addr >> 12) & low)) << 12) | (addr & 0xfff) };
                }
                return .fail;
            }

            /// riscv_cpu_tlb_fill: `va` to a physical address for an access of
            /// `kind` at `mode_` (two stages if `virt`), and PMP's word on the
            /// first `size` bytes; or the fault, with guest_phys_fault_addr set.
            fn translateH(self: *Cpu, va: u64, kind: emu.space.AccessKind, mode_: Priv, virt: bool, sum: bool, size: u64, update: bool) HResult {
                const h = &self.csr.h;
                // QEMU's mmu_idx: the mode (S with SUM its own), | 4 for two stages.
                const idx: u3 = (if (mode_ == .supervisor and sum) @as(u3, 2) else @as(u3, @truncate(@intFromEnum(mode_)))) | (if (virt) @as(u3, 4) else 0);
                const vpage = va >> 12;
                // A miss in QEMU's TLB: its tlb_fill, which starts by clearing
                // guest_phys_fault_addr.
                if (update and !self.qtlb.hit(idx, vpage, kind)) h.gpa_fault = 0;
                var prot: u3 = 7;
                var first_err = true;
                var indirect = false;
                var res: HWalk = undefined;
                if (virt) {
                    res = self.walkH(va, kind, mode_, sum, true, true, update);
                    switch (res) {
                        .gstage => |g| {
                            if (update) h.gpa_fault = @truncate(g);
                            first_err = false;
                            indirect = true;
                        },
                        .pa => |im| {
                            prot = self.walk_prot;
                            const r2 = self.walkH(im, kind, .user, false, false, true, update);
                            prot &= self.walk_prot;
                            switch (r2) {
                                .pa => |pa| res = if (self.pmpCheck(pa, pa + size, kind, mode_) == .allow) .{ .pa = pa } else .pmp,
                                .none => return .none,
                                else => {
                                    first_err = false;
                                    if (r2 != .pmp and update) h.gpa_fault = @truncate((im | (va & 0xfff)) >> 2);
                                    res = r2;
                                },
                            }
                        },
                        else => {},
                    }
                } else {
                    res = self.walkH(va, kind, mode_, sum, true, false, update);
                    prot = self.walk_prot;
                    if (res == .pa and self.pmpCheck(res.pa, res.pa + size, kind, mode_) != .allow) res = .pmp;
                }
                if (update and res == .pa) {
                    // The entry QEMU fills, with PMP's permissions for the page
                    // (none when an entry covers only part of it: QEMU's
                    // smaller-than-a-page entries miss every time).
                    const page = res.pa & ~@as(u64, 0xfff);
                    var whole = true;
                    inline for (.{ .read, .write, .fetch }) |k| {
                        switch (self.pmpCheck(page, page + 0x1000, k, mode_)) {
                            .allow => {},
                            .deny => prot &= ~QTlb.bit(k),
                            .partial => whole = false,
                        }
                    }
                    if (whole) self.qtlb.insert(idx, vpage, prot);
                }
                return switch (res) {
                    .pa => |pa| .{ .pa = pa },
                    .none => .none,
                    .pmp, .pma => .{ .fault = .{ .kind = .access, .two_stage = virt, .indirect = indirect } },
                    else => .{ .fault = .{ .kind = if (first_err) .page else .guest, .two_stage = virt, .indirect = indirect } },
                };
            }

            fn mmuTranslateH(self: *Cpu, va: u64, kind: emu.space.AccessKind) emu.space.AccessError!u64 {
                const m = self.accessModeH(kind);
                switch (self.translateH(va, kind, m.p, m.v, m.sum, 1, true)) {
                    .pa => |pa| return pa,
                    .fault => |f| {
                        self.hfault = f;
                        return error.Translation;
                    },
                    .none => unreachable,
                }
            }

            /// raise_mmu_exception's cause for a fault of `f` on an access of
            /// `kind` (a store's for an AMO), or a bus error's (`f` null).
            fn faultCauseH(self: *const Cpu, f: ?HFault, kind: emu.space.AccessKind, store: bool, misaligned: bool) u32 {
                const k = if (f) |x| x.kind else .access;
                if (kind == .fetch) {
                    if (misaligned) return 0;
                    return switch (k) {
                        .access => Exc.fetch_access,
                        // Only in V: an HLVX's is an instruction page fault.
                        .guest => if (self.csr.h.virt) 20 else Exc.fetch_page,
                        .page => Exc.fetch_page,
                    };
                }
                if (store) {
                    if (misaligned) return Exc.store_misaligned;
                    return switch (k) {
                        .access => Exc.store_access,
                        .guest => 23,
                        .page => Exc.store_page,
                    };
                }
                if (misaligned) return Exc.load_misaligned;
                return switch (k) {
                    .access => Exc.load_access,
                    .guest => 21,
                    .page => Exc.load_page,
                };
            }

            /// The instruction at `at` as fetched (16 or 32 bits), or 0. The fetch
            /// is a translation like any: what the trap reports of the one that
            /// failed is saved around it.
            fn insnAt(self: *Cpu, at: W) u32 {
                const saved = self.csr.h.gpa_fault;
                defer self.csr.h.gpa_fault = saved;
                const lo: u32 = @truncate(self.space.fetch(at, 2, .little) catch return 0);
                if (lo & 3 != 3) return lo;
                const hi: u32 = @truncate(self.space.fetch(at +% 2, 2, .little) catch return lo);
                return hi << 16 | lo;
            }

            /// riscv_transformed_insn: what htinst/mtinst say of a load, store or
            /// AMO (or HLV/HSV) `insn` that faulted at `taddr` -- the
            /// instruction with its offset field zero, a compressed one as the
            /// 32-bit one with bit 1 clear, and rs1 the misalignment
            /// (QEMU's sizes, HLV's shifted twice, included).
            fn transformedInsn(self: *const Cpu, insn: u32, taddr: W) W {
                var x: u32 = 0;
                var rs1: u32 = 0;
                var imm: W = 0;
                var size: u64 = 0;
                const f3 = (insn >> 12) & 7;
                if (insn & 3 != 3) {
                    const rs2s = 8 + ((insn >> 2) & 7);
                    const rs1s = 8 + ((insn >> 7) & 7);
                    const crd = (insn >> 7) & 31;
                    const crs2 = (insn >> 2) & 31;
                    const ld_imm: W = ((insn >> 10) & 7) << 3 | ((insn >> 5) & 3) << 6;
                    const lw_imm: W = ((insn >> 6) & 1) << 2 | ((insn >> 10) & 7) << 3 | ((insn >> 5) & 1) << 6;
                    const lwsp: W = ((insn >> 4) & 7) << 2 | ((insn >> 12) & 1) << 5 | ((insn >> 2) & 3) << 6;
                    const ldsp: W = ((insn >> 5) & 3) << 3 | ((insn >> 12) & 1) << 5 | ((insn >> 2) & 7) << 6;
                    const swsp: W = ((insn >> 9) & 15) << 2 | ((insn >> 7) & 3) << 6;
                    const sdsp: W = ((insn >> 10) & 7) << 3 | ((insn >> 7) & 7) << 6;
                    const func = (insn >> 13) & 7;
                    const rv32 = xlen == 32;
                    switch (insn & 3) {
                        0 => switch (func) {
                            1 => {
                                x = 0x3007 | rs2s << 7;
                                rs1 = rs1s;
                                imm = ld_imm;
                                size = 8;
                            },
                            2 => {
                                x = 0x2003 | rs2s << 7;
                                rs1 = rs1s;
                                imm = lw_imm;
                                size = 4;
                            },
                            3 => {
                                x = (if (rv32) @as(u32, 0x2007) else 0x3003) | rs2s << 7;
                                rs1 = rs1s;
                                imm = if (rv32) lw_imm else ld_imm;
                                size = if (rv32) 4 else 8;
                            },
                            5 => {
                                x = 0x3027 | rs2s << 20;
                                rs1 = rs1s;
                                imm = ld_imm;
                                size = 8;
                            },
                            6 => {
                                x = 0x2023 | rs2s << 20;
                                rs1 = rs1s;
                                imm = lw_imm;
                                size = 4;
                            },
                            7 => {
                                x = (if (rv32) @as(u32, 0x2027) else 0x3023) | rs2s << 20;
                                rs1 = rs1s;
                                imm = if (rv32) lw_imm else ld_imm;
                                size = if (rv32) 4 else 8;
                            },
                            else => {},
                        },
                        2 => switch (func) {
                            1 => {
                                x = 0x3007 | crd << 7;
                                rs1 = 2;
                                imm = ldsp;
                                size = 8;
                            },
                            2 => {
                                x = 0x2003 | crd << 7;
                                rs1 = 2;
                                imm = lwsp;
                                size = 4;
                            },
                            3 => {
                                x = (if (rv32) @as(u32, 0x2007) else 0x3003) | crd << 7;
                                rs1 = 2;
                                imm = if (rv32) lwsp else ldsp;
                                size = if (rv32) 4 else 8;
                            },
                            5 => {
                                x = 0x3027 | crs2 << 20;
                                rs1 = 2;
                                imm = sdsp;
                                size = 8;
                            },
                            6 => {
                                x = 0x2023 | crs2 << 20;
                                rs1 = 2;
                                imm = swsp;
                                size = 4;
                            },
                            7 => {
                                x = (if (rv32) @as(u32, 0x2027) else 0x3023) | crs2 << 20;
                                rs1 = 2;
                                imm = if (rv32) swsp else sdsp;
                                size = if (rv32) 4 else 8;
                            },
                            else => {},
                        },
                        else => {},
                    }
                    x &= ~@as(u32, 2);
                } else switch (insn & 0x7f) {
                    0x2f => {
                        x = insn;
                        rs1 = (insn >> 15) & 31;
                        size = @as(u64, 1) << @intCast(f3);
                    },
                    0x03, 0x07 => {
                        x = insn & 0xfffff;
                        rs1 = (insn >> 15) & 31;
                        imm = @bitCast(@as(std.meta.Int(.signed, xlen), @as(i32, @bitCast(insn)) >> 20));
                        size = @as(u64, 1) << @intCast(f3);
                    },
                    0x23, 0x27 => {
                        x = insn & 0x01fff07f;
                        rs1 = (insn >> 15) & 31;
                        const s: i32 = (@as(i32, @bitCast(insn)) >> 25) << 5 | @as(i32, @intCast((insn >> 7) & 31));
                        imm = @bitCast(@as(std.meta.Int(.signed, xlen), s));
                        size = @as(u64, 1) << @intCast(f3);
                    },
                    0x73 => if (f3 == 4) {
                        x = insn;
                        rs1 = (insn >> 15) & 31;
                        size = @as(u64, 1) << @intCast((insn >> 26) & 3);
                        size = @as(u64, 1) << @intCast(size);
                    },
                    else => {},
                }
                if (size != 0) {
                    const off: u64 = (taddr -% (self.state.x[rs1] +% imm)) & (size - 1);
                    x = (x & ~@as(u32, 31 << 15)) | (@as(u32, @truncate(off)) & 31) << 15;
                }
                return x;
            }

            fn onMemFaultH(self: *Cpu, f: emu.engine.MemFault) ?Stop {
                const hf = self.hfault;
                self.hfault = .{};
                const translation = f.err == error.Translation;
                const misaligned = f.err == error.Unaligned;
                const insn: u32 = if (f.kind == .fetch) 0 else self.insnAt(@truncate(f.pc));
                // An AMO's fault is a store's (RISCV_UW2_ALWAYS_STORE_AMO); LR's a load's.
                const store = f.kind == .write or (f.kind == .read and insn & 0x7f == 0x2f and insn >> 27 != 2);
                const two = if (translation) hf.two_stage else self.accessModeH(f.kind).v;
                const indirect = translation and hf.indirect;
                const cause = self.faultCauseH(if (translation) hf else null, f.kind, store, misaligned);
                const tinst: W = if (indirect) (if (xlen == 32) 0x2000 else 0x3000) else if (f.kind == .fetch) 0 else self.transformedInsn(insn, @truncate(f.va));
                self.logFault(faultName(cause), f.pc, 0);
                self.csr.h.badaddr = @truncate(f.va);
                self.trapH(cause, false, @truncate(f.pc), @truncate(f.va), .{ .tinst = tinst, .gva = two });
                return null;
            }

            fn faultName(cause: u32) []const u8 {
                return switch (cause) {
                    Exc.fetch_access => "instruction access fault",
                    Exc.load_misaligned => "load address misaligned",
                    Exc.load_access => "load access fault",
                    Exc.store_misaligned => "store/AMO address misaligned",
                    Exc.fetch_page => "instruction page fault",
                    Exc.load_page => "load page fault",
                    Exc.store_page => "store/AMO page fault",
                    20 => "instruction guest-page fault",
                    21 => "load guest-page fault",
                    23 => "store/AMO guest-page fault",
                    else => "store/AMO access fault",
                };
            }

            /// riscv_cpu_local_irq_pending without AIA: the lowest-numbered
            /// pending interrupt of the first level that may take one -- M (not
            /// delegated), HS (delegated, not to VS), VS (in hideleg; VSSIP,
            /// VSTIP and VSEIP taken as SSIP, STIP and SEIP, one below).
            fn pendingInterruptH(self: *const Cpu) ?u32 {
                const c = &self.csr;
                const h = &c.h;
                const pend: W = self.mip() & c.mie;
                if (pend == 0) return null;
                var m_on: bool = true;
                var hs_on: bool = true;
                var vs_on: bool = false;
                if (h.virt) {
                    vs_on = c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.sie != 0);
                } else {
                    m_on = c.priv != .machine or c.mstatus & MS.mie != 0;
                    hs_on = c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.sie != 0);
                }
                const m = pend & ~@as(W, c.mideleg);
                if (m_on and m != 0) return @ctz(m);
                const s = pend & c.mideleg & ~h.hideleg;
                if (hs_on and s != 0) return @ctz(s);
                var v = pend & c.mideleg & h.hideleg;
                v = (v & ~vs_ints) | ((v & vs_ints) >> 1);
                if (vs_on and v != 0) {
                    const q: u32 = @ctz(v);
                    return if (q == 0 or q > 12) q else q + 1;
                }
                return null;
            }

            pub const TrapExtra = struct {
                /// htinst/mtinst.
                tinst: W = 0,
                /// A fault on a two-stage access with an address (hstatus.GVA).
                gva: bool = false,
            };

            /// riscv_cpu_do_interrupt with H: to M, HS or VS by medeleg/mideleg
            /// and hedeleg/hideleg, the S-level registers swapped on a change of
            /// V, hstatus's SPV, SPVP and GVA, mstatus's MPV and GVA, htval and
            /// mtval2 from guest_phys_fault_addr (whatever trap), htinst/mtinst.
            fn trapH(self: *Cpu, cause_in: u32, int: bool, at: W, tval: W, x: TrapExtra) void {
                const c = &self.csr;
                const h = &c.h;
                var cause = cause_in;
                const bit = @as(u64, 1) << @intCast(cause);
                const deleg: u64 = if (int) c.mideleg else c.medeleg;
                const hdeleg: u64 = if (int) h.hideleg else h.hedeleg;
                const was = c.priv;
                const to_s = c.priv != .machine and deleg & bit != 0;
                const to_vs = h.virt and hdeleg & bit != 0;
                if (to_s) {
                    var virt = h.virt;
                    var htval: W = 0;
                    var gva = x.gva;
                    if (to_vs) {
                        if (int and (cause == 2 or cause == 6 or cause == 10)) cause -= 1;
                        gva = false;
                    } else if (h.virt) {
                        self.swapHyp();
                        h.hstatus = (h.hstatus & ~HS.spvp) | (if (was == .supervisor) HS.spvp else 0);
                        h.hstatus |= HS.spv;
                        htval = h.gpa_fault;
                        virt = false;
                    } else {
                        h.hstatus &= ~HS.spv;
                        htval = h.gpa_fault;
                    }
                    h.hstatus = (h.hstatus & ~HS.gva) | (if (gva) HS.gva else 0);
                    var st = c.mstatus & ~(MS.spie | MS.sie | MS.spp);
                    if (c.mstatus & MS.sie != 0) st |= MS.spie;
                    if (was != .user) st |= MS.spp;
                    c.mstatus = st;
                    c.scause = @as(W, cause) | (if (int) @as(W, 1) << (xlen - 1) else 0);
                    c.sepc = at;
                    c.stval = tval;
                    h.htval = htval;
                    h.htinst = x.tinst;
                    self.state.pc = vector(c.stvec, cause, int);
                    self.setModeH(.supervisor, virt, c.mstatus & MS.mprv != 0);
                } else {
                    const virt = h.virt;
                    if (virt) self.swapHyp();
                    c.mstatus = (c.mstatus & ~MS.mpv) | (if (virt) MS.mpv else 0);
                    if (virt and tval != 0) c.mstatus |= MS.gva;
                    var st = c.mstatus & ~(MS.mpie | MS.mie | MS.mpp);
                    if (c.mstatus & MS.mie != 0) st |= MS.mpie;
                    st |= @as(W, @intFromEnum(was)) << 11;
                    c.mstatus = st;
                    c.mcause = @as(W, cause) | (if (int) @as(W, 1) << (xlen - 1) else 0);
                    h.mtval2 = h.gpa_fault;
                    c.mepc = at;
                    c.mtval = tval;
                    h.mtinst = x.tinst;
                    self.state.pc = vector(c.mtvec, cause, int);
                    self.setModeH(.machine, false, c.mstatus & MS.mprv != 0);
                }
                self.wake(self.last_retired);
                if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = cause | (if (int) @as(u32, 1) << 31 else 0), .from = at, .to = self.state.pc });
            }

            /// Raise exception `cause` from a helper on an H hart, with what the
            /// trap reports beyond tval.
            fn raiseH(self: *Cpu, cause: u32, at: W, tval: W, x: TrapExtra) interp.HelperError {
                if (cause == lift.Cause.illegal or cause == 22) self.logFault(if (cause == 22) "virtual instruction" else "illegal instruction", at, @truncate(tval));
                if (self.cfg.stop_on_fault and cause == lift.Cause.illegal) return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = @truncate(tval) } });
                self.trapH(cause, false, at, tval, x);
                self.redirect = true;
                return interp.HelperError.Stop;
            }

            const CsrExc = enum { none, illegal, virtual };

            /// riscv_csrrw_check on an H hart: the CSR's predicate (does it
            /// exist; the counters by mcounteren, hcounteren and scounteren;
            /// the F CSRs by FS; satp by TVM and VTVM; hgatp by TVM), then the
            /// privilege -- HS counts as one above S, and from V what is S's or
            /// H's to read is a virtual instruction, what is M's illegal.
            fn csrCheckH(self: *Cpu, n: u32, write: bool) CsrExc {
                const c = &self.csr;
                const h = &c.h;
                if (write and (n >> 10) & 3 == 3) return .illegal;
                if (self.csrExistsH(n) == false) return .illegal;
                switch (n) {
                    0xc00...0xc12 => {
                        const b = @as(u32, 1) << @intCast(n & 0x1f);
                        if (c.priv != .machine and c.mcounteren & b == 0) return .illegal;
                        if (h.virt and (h.hcounteren & b == 0 or (c.priv == .user and c.scounteren & b == 0))) return .virtual;
                        if (c.priv == .user and c.scounteren & b == 0) return .illegal;
                    },
                    0x001, 0x002, 0x003 => {
                        if (c.mstatus & MS.fs == 0 or (h.virt and h.mstatus_hs & MS.fs == 0)) return .illegal;
                    },
                    0x180 => {
                        if (c.priv == .supervisor and !h.virt and c.mstatus & MS.tvm != 0) return .illegal;
                        if (c.priv == .supervisor and h.virt and h.hstatus & HS.vtvm != 0) return .virtual;
                    },
                    0x680 => if (c.priv == .supervisor and !h.virt and c.mstatus & MS.tvm != 0) return .illegal,
                    else => {},
                }
                var eff: u32 = @intFromEnum(c.priv);
                if (c.priv == .supervisor and !h.virt) eff += 1;
                const need = (n >> 8) & 3;
                if (eff < need) return if (need <= 2 and h.virt) .virtual else .illegal;
                return .none;
            }

            /// Is `n` a CSR of this H hart (QEMU's predicate not NULL, and the
            /// extension there)?
            fn csrExistsH(self: *Cpu, n: u32) bool {
                if (isRmwH(n) or hOnly(n)) return true;
                const saved = self.csr.priv;
                const saved_v = self.csr.h.virt;
                self.csr.priv = .machine;
                self.csr.h.virt = false;
                defer {
                    self.csr.priv = saved;
                    self.csr.h.virt = saved_v;
                }
                return self.csrRead(n) != null;
            }

            /// The CSRs only an H hart has (RV64's: no hedelegh, htimedeltah).
            fn hOnly(n: u32) bool {
                return switch (n) {
                    0x200, 0x205, 0x240...0x243, 0x280 => true,
                    0x600, 0x602, 0x605, 0x606, 0x607, 0x60a, 0x643, 0x64a, 0x680, 0xe12 => true,
                    0x34a, 0x34b => true,
                    else => false,
                };
            }

            /// The CSRs QEMU reads and writes in one (their `op`): written with a
            /// mask, not a value.
            fn isRmwH(n: u32) bool {
                return switch (n) {
                    0x104, 0x144, 0x204, 0x244, 0x303, 0x304, 0x344, 0x603, 0x604, 0x644, 0x645 => true,
                    else => false,
                };
            }

            /// The H hart's reading of `n` where it differs from the others' (or
            /// null: csrRead's).
            fn csrReadH(self: *Cpu, n: u32) ?W {
                const c = &self.csr;
                const h = &c.h;
                return switch (n) {
                    0x100 => self.sstatusSd(self.sdH(c.mstatus & sstatus_mask)),
                    0x300 => self.sdH(c.mstatus),
                    0x141 => c.sepc & ~@as(W, 1),
                    0x341 => c.mepc & ~@as(W, 1),
                    // In V the guest's time: htimedelta added.
                    0xc01 => self.mtime() +% (if (h.virt) h.htimedelta else 0),
                    0x200 => h.vsstatus,
                    0x205 => h.vstvec,
                    0x240 => h.vsscratch,
                    0x241 => h.vsepc,
                    0x242 => h.vscause,
                    0x243 => h.vstval,
                    0x280 => h.vsatp,
                    0x600 => (h.hstatus & ~(HS.vsxl | HS.vsbe)) | (@as(W, 2) << 32),
                    0x602 => h.hedeleg,
                    0x605 => h.htimedelta,
                    0x606 => h.hcounteren,
                    0x607 => 0, // hgeie: GEILEN is 0
                    0x60a => h.henvcfg,
                    0x643 => h.htval,
                    0x64a => h.htinst,
                    0x680 => h.hgatp,
                    0xe12 => 0, // hgeip
                    0x34a => h.mtinst,
                    0x34b => h.mtval2,
                    else => if (isRmwH(n)) self.rmwH(n, 0, 0) catch null else null,
                };
            }

            /// mstatus or sstatus as read: SD for FS, VS or XS Dirty.
            fn sdH(self: *const Cpu, v: W) W {
                _ = self;
                if (v & MS.fs == MS.fs or v & MS.vs == MS.vs or v & MS.xs == MS.xs) return v | MS.sd;
                return v;
            }

            /// The H hart's writing of `n` with `v` where it differs (false:
            /// csrWrite's).
            fn csrWriteH(self: *Cpu, n: u32, v: W) bool {
                const c = &self.csr;
                const h = &c.h;
                switch (n) {
                    0x100 => {
                        // write_sstatus: UXL only when the value has one.
                        var mask = sstatus_mask & ~MS.uxl;
                        if (v & MS.uxl != 0) mask |= MS.uxl;
                        self.writeMstatusH((c.mstatus & ~mask) | (v & mask));
                    },
                    0x300 => self.writeMstatusH(v),
                    0x200 => {
                        // write_vsstatus: every bit (UXL as mstatus's), SDT none.
                        var val = v & ~@as(W, 1 << 24);
                        var mask = ~@as(W, 0);
                        if (val & MS.uxl == 0) mask &= ~MS.uxl else val = uxlWrite(val, 32);
                        h.vsstatus = (h.vsstatus & ~mask) | val;
                        self.space.tlb.flush();
                    },
                    0x205 => if (v & 3 < 2) {
                        h.vstvec = v;
                    },
                    0x240 => h.vsscratch = v,
                    0x241 => h.vsepc = v,
                    0x242 => h.vscause = v,
                    0x243 => h.vstval = v,
                    // satp, vsatp, hgatp: QEMU's legalize_xatp flushes its TLB
                    // only when the value changes.
                    0x180 => self.writeAtpH(&c.satp, v),
                    0x280 => self.writeAtpH(&h.vsatp, v),
                    0x600 => h.hstatus = (h.hstatus & HS.fixed) | (v & ~HS.fixed),
                    0x602 => h.hedeleg = v & vs_delegable_excps,
                    0x605 => h.htimedelta = v,
                    0x606 => h.hcounteren = @truncate(v & 0x7ffff),
                    0x607 => {},
                    0x60a => h.henvcfg = v & 0xf1,
                    0x643 => h.htval = v,
                    0x64a => {}, // htinst: writes ignored
                    0x680 => self.writeAtpH(&h.hgatp, v),
                    0x34a => h.mtinst = v,
                    0x34b => h.mtval2 = v,
                    0x7a8 => c.mcontext = v & 0x3fff,
                    // mhpmevent: VSINH and VUINH are there with H.
                    0x323...0x33f => c.hpmevent[n - 0x323] = v,
                    else => return false,
                }
                return true;
            }

            fn writeAtpH(self: *Cpu, r: *W, v: W) void {
                const nv = legalAtp(r.*, v);
                if (nv == r.*) return;
                r.* = nv;
                self.mappingChanged();
            }

            /// legalize_xatp: Bare, Sv39 or Sv48 (Sv39x4, Sv48x4 for hgatp);
            /// another mode leaves the register as it was.
            fn legalAtp(old: W, v: W) W {
                return switch (v >> 60) {
                    0, 8, 9 => v,
                    else => old,
                };
            }

            /// riscv_write_uxl: a UXL (or SXL) field at `at` of 3 is 2.
            fn uxlWrite(v: W, comptime at: u6) W {
                const f = (v >> at) & 3;
                return if (f == 3) (v & ~(@as(W, 3) << at)) | (@as(W, 2) << at) else v;
            }

            /// write_mstatus: MPP legalized, SXL and UXL when the value has them
            /// (3 as 2), FS on an F hart; never MPV or GVA.
            fn writeMstatusH(self: *Cpu, v_in: W) void {
                const c = &self.csr;
                var v = v_in;
                if ((v & MS.mpp) >> 11 == 2) v = (v & ~MS.mpp) | (c.mstatus & MS.mpp);
                var mask = MS.writable;
                if (self.cfg.model.ext.f) mask |= MS.fs;
                if (v & MS.sxl != 0) {
                    mask |= MS.sxl;
                    v = uxlWrite(v, 34);
                }
                if (v & MS.uxl != 0) {
                    mask |= MS.uxl;
                    v = uxlWrite(v, 32);
                }
                const old = c.mstatus;
                c.mstatus = (c.mstatus & ~mask) | (v & mask);
                self.space.tlb.flush();
                if ((old ^ c.mstatus) & MS.mxr != 0) self.qtlb.flush();
            }

            fn mie64H(self: *Cpu, new: W, mask: W) W {
                const c = &self.csr;
                const old = c.mie;
                const m = mask & all_ints;
                c.mie = (c.mie & ~m) | (new & m);
                return old;
            }

            /// rmw_mip64: the software's bits (and SEIP's software half).
            fn mip64H(self: *Cpu, new: W, mask: W) W {
                const c = &self.csr;
                const old = self.mip();
                const m = mask & delegable_ints;
                c.mip_sw = (c.mip_sw & ~m) | (new & m);
                if (m != 0) self.exit_request = true;
                return old;
            }

            /// Move VS-level bits from the S-level positions up (vsie, vsip).
            fn vsUp(v: W) W {
                return (v & ~(vs_ints >> 1)) | ((v & (vs_ints >> 1)) << 1);
            }

            fn rmwH(self: *Cpu, n: u32, new: W, mask: W) error{Illegal}!W {
                const c = &self.csr;
                const h = &c.h;
                const mideleg: W = c.mideleg;
                return switch (n) {
                    0x304 => self.mie64H(new, mask),
                    0x344 => self.mip64H(new, mask),
                    0x303 => blk: {
                        const old = mideleg;
                        const m = mask & delegable_ints;
                        c.mideleg = @truncate((mideleg & ~m) | (new & m) | hs_ints);
                        break :blk old;
                    },
                    0x104 => blk: {
                        const alias = (s_ints | local_ints) & mideleg;
                        if (h.virt) break :blk self.vsie64H(new, mask) & alias;
                        break :blk self.mie64H(new, mask & alias) & alias;
                    },
                    0x144 => blk: {
                        const keep = mideleg & (s_ints | local_ints);
                        if (h.virt) break :blk self.vsip64H(new, mask) & keep;
                        break :blk self.mip64H(new, mask & mideleg & ((1 << 1) | local_ints)) & keep;
                    },
                    0x204 => self.vsie64H(new, mask),
                    0x244 => self.vsip64H(new, mask),
                    0x603 => blk: {
                        const old = h.hideleg & vs_delegable_ints;
                        const m = mask & vs_delegable_ints;
                        h.hideleg = (h.hideleg & ~m) | (new & m);
                        break :blk old;
                    },
                    0x604 => self.mie64H(new, mask & hs_ints) & hs_ints,
                    0x644 => self.mip64H(new, mask & (1 << 2)) & hs_ints,
                    // hvip writes mip's VS bits and reads all of mip (QEMU's
                    // alias mask, with hvien 0).
                    0x645 => self.mip64H(new, mask & (vs_ints | local_ints)),
                    else => error.Illegal,
                };
            }

            /// rmw_vsie64: mie's VS-level bits as S-level ones, those hideleg
            /// gives the guest (and the local interrupts it gives).
            fn vsie64H(self: *Cpu, new: W, mask: W) W {
                const alias = (local_ints | vs_ints) & self.csr.h.hideleg;
                const rval = self.mie64H(vsUp(new), vsUp(mask) & alias) & alias;
                return (rval & ~vs_ints) | ((rval & vs_ints) >> 1);
            }

            /// rmw_vsip64: mip's VS-level bits hideleg gives, as S-level ones;
            /// VSSIP the one written.
            fn vsip64H(self: *Cpu, new: W, mask: W) W {
                const h = &self.csr.h;
                const m = h.hideleg & vs_ints;
                const rval = self.mip64H(vsUp(new), vsUp(mask) & m & ((1 << 2) | local_ints) & h.hideleg) & h.hideleg & m;
                return (rval & ~vs_ints) | ((rval & vs_ints) >> 1);
            }

            /// A CSR instruction on an H hart: the check, then QEMU's
            /// riscv_csrrw_do64 -- read, and write (old & ~mask) | (new & mask)
            /// when the mask is not zero; CSRRS/CSRRC write all ones/zeros
            /// under rs1's mask.
            fn csrInsnH(self: *Cpu, at: W, w: u32, v: W) interp.HelperError!u64 {
                const n = w >> 20;
                const f3 = (w >> 12) & 3;
                const src = (w >> 15) & 0x1f;
                const writes = f3 == 1 or src != 0;
                switch (n) {
                    0xb00, 0xb02, 0xb80, 0xb82, 0xc00...0xc02, 0xc80...0xc82 => self.syncClock(),
                    else => {},
                }
                switch (self.csrCheckH(n, writes)) {
                    .none => {},
                    .illegal => return self.raiseH(lift.Cause.illegal, at, w, .{}),
                    .virtual => return self.raiseH(22, at, w, .{}),
                }
                const new: W = switch (f3) {
                    1 => v,
                    2 => ~@as(W, 0),
                    else => 0,
                };
                const mask: W = if (!writes) 0 else if (f3 == 1) ~@as(W, 0) else v;
                if (isRmwH(n)) return self.rmwH(n, new, mask) catch self.raiseH(lift.Cause.illegal, at, w, .{});
                const old = self.csrRead(n) orelse return self.raiseH(lift.Cause.illegal, at, w, .{});
                if (mask != 0) {
                    self.csr_wmask = mask;
                    defer self.csr_wmask = ~@as(W, 0);
                    if (!self.csrWrite(n, (old & ~mask) | (new & mask))) return self.raiseH(lift.Cause.illegal, at, w, .{});
                }
                return old;
            }

            /// MRET, SRET, WFI and the fences on an H hart.
            fn systemH(self: *Cpu, op: u32, at: W, word: u32) interp.HelperError!u64 {
                const c = &self.csr;
                const h = &c.h;
                const virt = h.virt;
                const mprv0 = c.mstatus & MS.mprv != 0;
                switch (op) {
                    lift.Sys.mret => {
                        if (c.priv != .machine) return self.raiseH(lift.Cause.illegal, at, word, .{});
                        const ret = c.mepc & ~@as(W, 1);
                        const to: Priv = @enumFromInt((c.mstatus & MS.mpp) >> 11);
                        // check_ret_from_m_mode: no PMP rule and leaving M-mode.
                        if (to != .machine and !self.pmpAnySet()) return self.raiseH(Exc.fetch_access, at, h.badaddr, .{});
                        const to_v = c.mstatus & MS.mpv != 0 and to != .machine;
                        var st = c.mstatus & ~(MS.mie | MS.mpp | MS.mpv);
                        if (c.mstatus & MS.mpie != 0) st |= MS.mie;
                        st |= MS.mpie;
                        if (to != .machine) st &= ~MS.mprv;
                        c.mstatus = st;
                        if (to_v) self.swapHyp();
                        self.setModeH(to, to_v, mprv0);
                        self.state.pc = ret;
                    },
                    lift.Sys.sret => {
                        if (virt and (c.priv == .user or h.hstatus & HS.vtsr != 0)) return self.raiseH(22, at, word, .{});
                        if (c.priv == .user) return self.raiseH(lift.Cause.illegal, at, word, .{});
                        const ret = c.sepc & ~@as(W, 1);
                        if (c.mstatus & MS.tsr != 0 and c.priv != .machine) return self.raiseH(lift.Cause.illegal, at, word, .{});
                        const to: Priv = if (c.mstatus & MS.spp != 0) .supervisor else .user;
                        var st = c.mstatus & ~(MS.sie | MS.spp | MS.mprv);
                        if (c.mstatus & MS.spie != 0) st |= MS.sie;
                        st |= MS.spie;
                        c.mstatus = st;
                        var to_v = virt;
                        if (!virt) {
                            to_v = h.hstatus & HS.spv != 0;
                            h.hstatus &= ~HS.spv;
                            if (to_v) self.swapHyp();
                        }
                        self.setModeH(to, to_v, mprv0);
                        self.state.pc = ret;
                    },
                    lift.Sys.wfi => {
                        const u = c.priv == .user;
                        const s = c.priv == .supervisor;
                        if ((s and c.mstatus & MS.tw != 0) or (u and !virt)) return self.raiseH(lift.Cause.illegal, at, word, .{});
                        if (virt and (u or (s and h.hstatus & HS.vtw != 0))) return self.raiseH(22, at, word, .{});
                        if (self.space.schedule.wfiEndsTurn()) {
                            self.extra_ticks = self.wfiTail(at);
                            self.exit_request = true;
                        }
                        if (self.mip() & c.mie == 0) {
                            self.syncClock();
                            self.sleeping = .wfi;
                            self.sleep_pc = at;
                            c.sleep_at = self.last_retired + 1;
                        } else if (self.space.schedule.wfiEndsTurn()) self.yielded = true;
                        return 0;
                    },
                    lift.Sys.sfence_vma => {
                        if (!virt and (c.priv == .user or (c.priv == .supervisor and c.mstatus & MS.tvm != 0)))
                            return self.raiseH(lift.Cause.illegal, at, word, .{});
                        if (virt and (c.priv == .user or h.hstatus & HS.vtvm != 0)) return self.raiseH(22, at, word, .{});
                        self.mappingChanged();
                        return 0;
                    },
                    lift.Sys.hfence_vvma, lift.Sys.hfence_gvma => {
                        if (op == lift.Sys.hfence_gvma and c.priv == .supervisor and !virt and c.mstatus & MS.tvm != 0)
                            return self.raiseH(lift.Cause.illegal, at, word, .{});
                        if (virt) return self.raiseH(22, at, word, .{});
                        if (c.priv == .user) return self.raiseH(lift.Cause.illegal, at, word, .{});
                        self.mappingChanged();
                        return 0;
                    },
                    else => unreachable,
                }
                return 0;
            }

            /// check_access_hlsv: HLV/HLVX/HSV from M-mode, HS-mode, or U-mode
            /// with hstatus.HU; at hstatus.SPVP's privilege, through both of the
            /// guest's stages, SUM vsstatus's (not for HLVX).
            fn hlsvMode(self: *Cpu, at: W, word: u32, x: bool) interp.HelperError!struct { p: Priv, sum: bool } {
                const c = &self.csr;
                const h = &c.h;
                if (c.priv != .machine) {
                    if (h.virt) return self.raiseH(22, at, word, .{});
                    if (c.priv == .user and h.hstatus & HS.hu == 0) return self.raiseH(lift.Cause.illegal, at, word, .{});
                }
                const p: Priv = if (h.hstatus & HS.spvp != 0) .supervisor else .user;
                return .{ .p = p, .sum = !x and p == .supervisor and h.vsstatus & MS.sum != 0 };
            }

            /// One byte-run of an HLV/HSV access that a page holds: translate
            /// `va` as the guest would, or take the fault.
            fn hlsvTranslate(self: *Cpu, at: W, word: u32, va: W, kind: emu.space.AccessKind, m: anytype) interp.HelperError!u64 {
                switch (self.translateH(va, kind, m.p, true, m.sum, 1, true)) {
                    .pa => |pa| return pa,
                    .fault => |f| {
                        const cause = self.faultCauseH(f, kind, kind == .write, false);
                        const tinst: W = if (f.indirect) (if (xlen == 32) 0x2000 else 0x3000) else if (kind == .fetch) 0 else self.transformedInsn(word, va);
                        self.csr.h.badaddr = va;
                        return self.raiseH(cause, at, va, .{ .tinst = tinst, .gva = f.two_stage });
                    },
                    .none => unreachable,
                }
            }

            /// The physical addresses of an HLV/HSV of `size` bytes at `va`: the
            /// first page's, and the next one's if the access crosses into it
            /// (QEMU's are not aligned: two translations then).
            fn hlsvAccess(self: *Cpu, at: W, word: u32, va: W, size: u32, kind: emu.space.AccessKind, m: anytype) interp.HelperError![2]u64 {
                const first = try self.hlsvTranslate(at, word, va, kind, m);
                const page_left = 0x1000 - (va & 0xfff);
                if (page_left >= size) return .{ first, first + page_left };
                const second = try self.hlsvTranslate(at, word, va +% @as(W, @truncate(page_left)), kind, m);
                return .{ first, second };
            }

            fn hHlv(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: W = @truncate(args[0]);
                const word: u32 = @truncate(args[1]);
                const va: W = @truncate(args[2]);
                const f7 = word >> 25;
                const r2 = (word >> 20) & 31;
                const x = r2 == 3;
                const m = try self.hlsvMode(at, word, x);
                const size: u32 = @as(u32, 1) << @intCast((f7 >> 1) & 3);
                const kind: emu.space.AccessKind = if (x) .fetch else .read;
                const pas = try self.hlsvAccess(at, word, va, size, kind, m);
                var buf: [8]u8 = @splat(0);
                const page_left: u32 = @intCast(0x1000 - (va & 0xfff));
                const n1 = @min(size, page_left);
                self.space.readBytes(pas[0], buf[0..n1]) catch return self.hlsvBus(at, word, va, kind);
                if (n1 < size) self.space.readBytes(pas[1], buf[n1..size]) catch return self.hlsvBus(at, word, va +% n1, kind);
                const raw = std.mem.readInt(u64, &buf, .little);
                // The signed forms (rs2 0) sign-extend; .D is the register.
                if (r2 == 0 and size < 8) {
                    const sh: u6 = @intCast(64 - 8 * size);
                    return @bitCast(@as(i64, @bitCast(raw << sh)) >> sh);
                }
                return raw;
            }

            fn hHsv(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: W = @truncate(args[0]);
                const word: u32 = @truncate(args[1]);
                const va: W = @truncate(args[2]);
                const val: u64 = args[3];
                const f7 = word >> 25;
                const m = try self.hlsvMode(at, word, false);
                const size: u32 = @as(u32, 1) << @intCast((f7 >> 1) & 3);
                const pas = try self.hlsvAccess(at, word, va, size, .write, m);
                var buf: [8]u8 = undefined;
                std.mem.writeInt(u64, &buf, val, .little);
                const page_left: u32 = @intCast(0x1000 - (va & 0xfff));
                const n1 = @min(size, page_left);
                self.space.writeBytesHooked(pas[0], buf[0..n1]) catch return self.hlsvBus(at, word, va, .write);
                if (n1 < size) self.space.writeBytesHooked(pas[1], buf[n1..size]) catch return self.hlsvBus(at, word, va +% n1, .write);
                return 0;
            }

            /// An HLV/HSV whose physical address answers with a bus error:
            /// riscv_cpu_do_transaction_failed's access fault.
            fn hlsvBus(self: *Cpu, at: W, word: u32, va: W, kind: emu.space.AccessKind) interp.HelperError {
                const cause = self.faultCauseH(null, kind, kind == .write, false);
                self.csr.h.badaddr = va;
                return self.raiseH(cause, at, va, .{ .tinst = if (kind == .fetch) 0 else self.transformedInsn(word, va), .gva = true });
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
                // ECALL from VS-mode (the H extension's cause 10).
                if (cause == lift.Cause.ecall_u + 1 and self.hasH() and self.csr.h.virt) cause += 1;
                // EBREAK sets QEMU's badaddr (every hart: an MRET's fault
                // reports it, PLAN.md M30 EX-4).
                if (cause == lift.Cause.breakpoint) self.csr.h.badaddr = tval;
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
                if (self.hasH()) return self.csrInsnH(at, w, v);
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
                // CSRRS/CSRRC with a source register holding 0: QEMU's
                // riscv_csrrw_check refuses a read-only CSR all the same, and
                // riscv_csrrw_do64 then writes nothing (no write mask) -- an F
                // CSR leaves FS as it was (PLAN.md M29 EX-3).
                if (writes and f3 != 1 and v == 0) {
                    if ((n >> 10) & 3 == 3) return self.raise(lift.Cause.illegal, at, w, w, false);
                    return old;
                }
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
                if (self.hasH()) return self.systemH(op, at, word);
                const c = &self.csr;
                const mprv0 = c.mstatus & MS.mprv != 0;
                switch (op) {
                    lift.Sys.mret => {
                        if (c.priv != .machine) return self.raise(lift.Cause.illegal, at, word, word, false);
                        const to: Priv = @enumFromInt((c.mstatus & MS.mpp) >> 11);
                        // check_ret_from_m_mode (QEMU 11's, and the fork's 9.2):
                        // leaving M-mode with PMP and no PMP entry set is an
                        // instruction access fault (PLAN.md M29 EX-3).
                        // Its tval is QEMU's badaddr, stale: the last fault's
                        // address or EBREAK's pc (PLAN.md M30 EX-4).
                        if (to != .machine and !self.pmpAnySet())
                            return self.raise(Exc.fetch_access, at, self.csr.h.badaddr, word, false);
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
                        // With several harts, the time of QEMU's TB's tail.
                        if (self.space.schedule.wfiEndsTurn()) {
                            self.extra_ticks = self.wfiTail(at);
                            self.exit_request = true;
                        }
                        if (self.mip() & c.mie == 0) {
                            self.syncClock();
                            self.sleeping = .wfi;
                            self.sleep_pc = at;
                            c.sleep_at = self.last_retired + 1;
                        } else if (self.space.schedule.wfiEndsTurn()) self.yielded = true;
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
                // MRET and SRET: what their mstatus write changes is MPRV's
                // standing, which privSwitched sees, and bits that decide
                // nothing a fill caches (xIE, xPIE, xPP).
                self.privSwitched(mprv0);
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
                if (args[0] != 0) {
                    self.csr.mstatus |= MS.fs;
                    // A guest's marks the hypervisor's copy too (mark_fs_dirty).
                    if (self.hasH() and self.csr.h.virt) self.csr.h.mstatus_hs |= MS.fs;
                }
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
                    .hlv = hHlv,
                    .hsv = hHsv,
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


test "an H hart: CSR access from V, the swap, a VS interrupt, the transformed instruction (PLAN.md M24 RVF-4)" {
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x8000_0000, 0x10000);
    const H = Rv64.Cpu;
    const cpu = try H.create(testing.allocator, &space, .{ .model = Model.named(64, "rv64gch").? });
    defer cpu.destroy(testing.allocator);
    _ = cpu.resetAt(0x8000_0000);
    const c = &cpu.csr;
    // mideleg's VS and SGEI bits read one from reset.
    try testing.expectEqual(@as(u32, 0x1444), c.mideleg);
    // From VS: H and VS CSRs are a virtual instruction, M's illegal, S's fine.
    c.priv = .supervisor;
    c.h.virt = true;
    try testing.expectEqual(H.CsrExc.virtual, cpu.csrCheckH(0x600, false));
    try testing.expectEqual(H.CsrExc.virtual, cpu.csrCheckH(0x200, false));
    try testing.expectEqual(H.CsrExc.illegal, cpu.csrCheckH(0x300, false));
    try testing.expectEqual(H.CsrExc.none, cpu.csrCheckH(0x100, false));
    // ... a read-only one written is illegal first.
    try testing.expectEqual(H.CsrExc.illegal, cpu.csrCheckH(0xe12, true));
    // From HS the H CSRs are there.
    c.h.virt = false;
    try testing.expectEqual(H.CsrExc.none, cpu.csrCheckH(0x600, true));
    // The swap: entering V brings the guest's S registers in.
    c.sscratch = 1;
    c.h.vsscratch = 2;
    cpu.swapHyp();
    try testing.expectEqual(@as(u64, 2), c.sscratch);
    try testing.expectEqual(@as(u64, 1), c.h.sscratch_hs);
    // VSSIP in hideleg, taken in VS with SIE as cause 2 (the trap reports SSIP).
    c.h.virt = true;
    c.h.hideleg = 0x4;
    c.mie = 0x4;
    c.mip_sw = 0x4;
    c.mstatus |= MsOf(u64).sie;
    try testing.expectEqual(@as(?u32, 2), cpu.pendingInterruptH());
    c.h.hideleg = 0;
    // Not delegated to VS: HS's, which V does not mask.
    c.mstatus &= ~MsOf(u64).sie;
    try testing.expectEqual(@as(?u32, 2), cpu.pendingInterruptH());
    // ld a0, 8(a1) faulting at a1+8, and three bytes on: its offset field
    // zero, rs1 the misalignment.
    cpu.state.x[11] = 0x1000;
    try testing.expectEqual(@as(u64, 0x3503), cpu.transformedInsn(0x0085b503, 0x1008));
    try testing.expectEqual(@as(u64, 0x1b503), cpu.transformedInsn(0x0085b503, 0x100b));
    // c.ld a4, 8(a5): the 32-bit LD with bit 1 clear.
    cpu.state.x[15] = 0x2000;
    try testing.expectEqual(@as(u64, 0x3701), cpu.transformedInsn(0x6798, 0x2008));
}

test "a WFI's TB tail: the instructions after it to QEMU's TB end (PLAN.md M29 EX-1)" {
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x8000_0000, 0x10000);
    const C = Rv32.Cpu;
    const cpu = try C.create(testing.allocator, &space, .{ .model = Model.named(32, "rv32").? });
    defer cpu.destroy(testing.allocator);
    _ = cpu.resetAt(0x8000_0000);
    // wfi; c.mv a0, s1; jal ra, .: QEMU's TB goes on to the JAL.
    try space.writeBytes(0x8000_0100, &.{ 0x73, 0x00, 0x50, 0x10, 0x26, 0x85, 0xef, 0x00, 0x00, 0x00 });
    try testing.expectEqual(@as(u64, 2), cpu.wfiTail(0x8000_0100));
    // ... and a CSR instruction ends it too: wfi; csrr a0, mie.
    try space.writeBytes(0x8000_0200, &.{ 0x73, 0x00, 0x50, 0x10, 0x73, 0x25, 0x40, 0x30 });
    try testing.expectEqual(@as(u64, 1), cpu.wfiTail(0x8000_0200));
}

test "a WFI with an interrupt pending ends a hart's turn when there are several (PLAN.md M30 EX-4)" {
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x8000_0000, 0x10000);
    const C = Rv32.Cpu;
    for ([_]u8{ 1, 2 }) |n| {
        space.schedule = if (n == 2) .qemu_rr_icount else .single;
        const cpu = try C.create(testing.allocator, &space, .{ .model = Model.named(32, "rv32").?, .harts = n });
        defer cpu.destroy(testing.allocator);
        _ = cpu.resetAt(0x8000_0000);
        // wfi; jal ra, .: MSIP pending and enabled, so the hart stays awake.
        try space.writeBytes(0x8000_0100, &.{ 0x73, 0x00, 0x50, 0x10, 0xef, 0x00, 0x00, 0x00 });
        cpu.csr.ip_hw |= IP.msi;
        cpu.csr.mie = IP.msi;
        _ = try C.hSystem(cpu, &.{ lift.Sys.wfi, 0x8000_0100, 0x1050_0073 });
        try testing.expect(!cpu.isSleeping());
        // QEMU's helper_wfi halts all the same: with two harts the turn is
        // over (and the hart goes on in its next, cpu_has_work); with one
        // nothing changes.
        try testing.expectEqual(n == 2, cpu.takeYield());
        try testing.expect(!cpu.takeYield());
    }
}

test "an MRET's instruction access fault reports QEMU's stale badaddr (PLAN.md M30 EX-4)" {
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x8000_0000, 0x10000);
    const C = Rv32.Cpu;
    const cpu = try C.create(testing.allocator, &space, .{ .model = Model.named(32, "rv32").? });
    defer cpu.destroy(testing.allocator);
    _ = cpu.resetAt(0x8000_0000);
    // An EBREAK at 0x80000040 (badaddr its pc), back in M ...
    _ = C.hException(cpu, &.{ 0x8000_0040, lift.Cause.breakpoint, 0x8000_0040 }) catch {};
    try testing.expectEqual(@as(u32, 0x8000_0040), cpu.csr.mtval);
    cpu.csr.priv = .machine;
    // ... then an MRET to S with no PMP rule: the fault at the MRET, its
    // tval the EBREAK's pc (check_ret_from_m_mode raises with env->badaddr).
    cpu.csr.mstatus = (cpu.csr.mstatus & ~@as(u32, 0x1800)) | 0x0800;
    cpu.csr.mtval = 0;
    _ = C.hSystem(cpu, &.{ lift.Sys.mret, 0x8000_0100, 0x3020_0073 }) catch {};
    try testing.expectEqual(@as(u32, 1), cpu.csr.mcause);
    try testing.expectEqual(@as(u32, 0x8000_0100), cpu.csr.mepc);
    try testing.expectEqual(@as(u32, 0x8000_0040), cpu.csr.mtval);
}

test "the lowest-numbered interrupt of a level first (PLAN.md M29 EX-3)" {
    const testing = std.testing;
    var space = AddressSpace.init(testing.allocator);
    defer space.deinit();
    try space.addRam("ram", 0x8000_0000, 0x10000);
    const C = Rv32.Cpu;
    const cpu = try C.create(testing.allocator, &space, .{ .model = Model.named(32, "rv32").? });
    defer cpu.destroy(testing.allocator);
    _ = cpu.resetAt(0x8000_0000);
    // MSIP, MTIP and MEIP pending in M-mode with MIE: MSIP (3) first.
    const c = &cpu.csr;
    c.mstatus |= MsOf(u32).mie;
    c.mie = 0x888;
    c.ip_hw = 0x888;
    try testing.expectEqual(@as(?u32, 3), cpu.pendingInterrupt());
    c.ip_hw = 0x880;
    try testing.expectEqual(@as(?u32, 7), cpu.pendingInterrupt());
}

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Rv32.Cpu.snap.check();
    Rv64.Cpu.snap.check();
}
