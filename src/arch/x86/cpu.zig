//! The x86 CPU (PLAN.md M14, X86-2 and X86-3): register state, the engine
//! interface, CPUID, the TSC, the MSRs, the control and debug registers,
//! segment and descriptor loads, paging (paging.zig) as the address
//! space's MMU, far transfers, the fast system calls, and exception and
//! interrupt delivery through the IVT and the 32- and 64-bit IDTs, as
//! QEMU's `qemu64` less SVM has them (the CPU oracle_x86.py pins).
//!
//! What a helper raises is delivered there and then (the helper ends its
//! block, redirected); a fault in the delivery is a double fault, and one
//! in that a triple fault, which stops the run (`lockup`) as QEMU
//! -no-reboot exits. Not modelled: task switches (a task gate, a far
//! transfer to a TSS or through a call gate, IRET with NT: #GP), the I/O
//! permission bitmap, virtual-8086 mode's entry and exit, debug
//! breakpoints (DR0-DR7 are read and written only), and the STI/MOV SS
//! interrupt shadow (nothing interrupts the CPU before X86-6).

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../ir.zig");
const interp = ir.interp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");
const paging = @import("paging.zig");
const simd = @import("simd.zig");
const x87 = @import("x87.zig");
const vec_lift = @import("vec_lift.zig");
const board_mod = @import("board.zig");
const fw_cfg_mod = @import("fw_cfg.zig");
const pc_mod = @import("pc.zig");
const F = lift.F;
const M = lift.M;
const Vec = lift.Vec;

pub const HelperId = lift.HelperId;

/// A segment register's hidden part as QEMU keeps it: `attr` is the
/// descriptor's high dword with bits 8-23 in place (type, S, DPL, P, AVL,
/// L, D/B, G).
pub const Seg = extern struct {
    base: u64 = 0,
    limit: u32 = 0xffff,
    attr: u32 = 0,
    sel: u16 = 0,
    _pad: [3]u16 = @splat(0),
};

/// Segment attribute bits.
pub const A = struct {
    pub const accessed: u32 = 1 << 8;
    pub const s: u32 = 1 << 12;
    pub const dpl_shift = 13;
    pub const p: u32 = 1 << 15;
    pub const l: u32 = 1 << 21;
    pub const db: u32 = 1 << 22;
    pub const g: u32 = 1 << 23;
};

/// The segment registers' order (as encodings number them).
pub const es = 0;
pub const cs = 1;
pub const ss = 2;
pub const ds = 3;
pub const fs = 4;
pub const gs = 5;

/// The state the IR sees: the GPRs (in encoding order), RIP, the flags as
/// lift.zig keeps them, the segment bases; and what the trace line needs
/// beside them (selectors, CS's attributes and EFER, which choose the
/// line's format).
pub const State = extern struct {
    r: [16]u64 = @splat(0),
    rip: u64 = 0,
    cf: u64 = 0,
    /// The last result: PF is its low byte's parity.
    pf: u64 = 0,
    af: u64 = 0,
    zf: u64 = 0,
    sf: u64 = 0,
    of: u64 = 0,
    df: u64 = 0,
    /// RFLAGS less the bits above (bit 1 always set). Not named `eflags`:
    /// the trace schema would answer the 32-bit line's `eflags` with it.
    flags_rest: u64 = 2,
    seg_base: [6]u64 = @splat(0),
    seg_limit: [6]u32 = @splat(0xffff),
    seg_attr: [6]u32 = @splat(0),
    seg_sel: [6]u16 = @splat(0),
    _pad: [2]u16 = @splat(0),
    efer: u64 = 0,
    cr0: u64 = 0x6000_0010,
    /// SSE: XMM<n> is xmm[2n] (bits 0-63) and xmm[2n+1].
    xmm: [32]u64 = @splat(0),
    /// A memory operand's bytes on their way to the SSE helper
    /// (`lift.xtmp`): not architectural.
    xtmp: [2]u64 = @splat(0),
    /// The x87 registers by physical number, as QEMU keeps them: each
    /// one's significand (MMX's MM<n>) and its sign and exponent.
    fpr: [8]u64 = @splat(0),
    /// The last x87 instruction's RIP and memory operand's offset (QEMU's
    /// fpip and fpdp: what FNSTENV stores; FXSAVE stores zeros).
    fpip: u64 = 0,
    fpdp: u64 = 0,
    mxcsr: u32 = 0x1f80,
    fpr_se: [8]u16 = @splat(0),
    /// The control word, the status word less TOP, TOP (`fpstt`), and the
    /// tags (1: empty), as QEMU keeps them.
    fpuc: u16 = 0x37f,
    fpus: u16 = 0,
    fpcs: u16 = 0,
    fpds: u16 = 0,
    fpstt: u8 = 0,
    fptags: [8]u8 = @splat(1),
    _fpad: [7]u8 = @splat(0),

    /// RFLAGS with the flags folded in.
    pub fn rflags(self: *const State) u64 {
        const p: u64 = @intFromBool(@popCount(@as(u8, @truncate(self.pf))) & 1 == 0);
        return self.flags_rest | (self.cf & 1) | p << 2 | (self.af & 1) << 4 | (self.zf & 1) << 6 |
            (self.sf & 1) << 7 | (self.df & 1) << 10 | (self.of & 1) << 11;
    }

    /// Set RFLAGS, the flags into their globals.
    pub fn setRflags(self: *State, v: u64) void {
        self.cf = v & 1;
        self.pf = ((v >> 2) & 1) ^ 1;
        self.af = (v >> 4) & 1;
        self.zf = (v >> 6) & 1;
        self.sf = (v >> 7) & 1;
        self.df = (v >> 10) & 1;
        self.of = (v >> 11) & 1;
        self.flags_rest = (v & ~(F.arith | F.df)) | 2;
    }

    /// The x87 status word, TOP in place.
    pub fn fsw(self: *const State) u16 {
        return (self.fpus & ~@as(u16, 0x3800)) | (@as(u16, self.fpstt & 7) << 11);
    }

    /// 64-bit code: EFER.LMA and CS.L.
    pub fn code64(self: *const State) bool {
        return self.efer & EFER.lma != 0 and self.seg_attr[cs] & A.l != 0;
    }
};

const layout = lift.Layout{
    .r = @offsetOf(State, "r"),
    .rip = @offsetOf(State, "rip"),
    .cf = @offsetOf(State, "cf"),
    .pf = @offsetOf(State, "pf"),
    .af = @offsetOf(State, "af"),
    .zf = @offsetOf(State, "zf"),
    .sf = @offsetOf(State, "sf"),
    .of = @offsetOf(State, "of"),
    .df = @offsetOf(State, "df"),
    .eflags = @offsetOf(State, "flags_rest"),
    .seg_base = @offsetOf(State, "seg_base"),
};

pub const EFER = struct {
    pub const sce: u64 = 1 << 0;
    pub const lme: u64 = 1 << 8;
    pub const lma: u64 = 1 << 10;
    pub const nxe: u64 = 1 << 11;
    /// What WRMSR may change (LMA follows LME and CR0.PG).
    pub const writable: u64 = sce | lme | nxe;
};

/// The CPU ladybug models: QEMU's qemu64 less SVM.
pub const Model = struct {
    pub fn named(name: []const u8) ?Model {
        if (std.mem.eql(u8, name, "qemu64")) return .{};
        return null;
    }

    pub const known = "qemu64";
};

/// A segment as a machine file's entry state gives it.
pub const SegInit = struct { sel: u16 = 0, base: u64 = 0, limit: u32 = 0xffff, attr: u32 = 0 };

/// The full register state to start from (a machine file's `"entry"`,
/// what oracle_x86.py's `# entry state` comment records).
pub const Entry = struct {
    r: [16]u64 = @splat(0),
    rip: u64 = 0xfff0,
    rflags: u64 = 2,
    cpl: u2 = 0,
    segs: [6]SegInit = .{
        .{ .attr = 0x9300 }, .{ .sel = 0xf000, .base = 0xffff_0000, .attr = 0x9b00 }, .{ .attr = 0x9300 },
        .{ .attr = 0x9300 }, .{ .attr = 0x9300 },                                     .{ .attr = 0x9300 },
    },
    ldtr: SegInit = .{ .attr = 0x8200 },
    tr: SegInit = .{ .attr = 0x8b00 },
    gdtr: Table = .{},
    idtr: Table = .{},
    cr0: u64 = 0x6000_0010,
    cr2: u64 = 0,
    cr3: u64 = 0,
    cr4: u64 = 0,
    efer: u64 = 0,
    dr6: u64 = 0xffff_0ff0,
    dr7: u64 = 0x400,

    /// The reset state: real mode at the reset vector, EDX the CPUID
    /// signature.
    pub const reset: Entry = blk: {
        var e: Entry = .{};
        e.r[2] = 0x0006_0fb1;
        break :blk e;
    };
};

pub const Table = struct { base: u64 = 0, limit: u32 = 0xffff };

/// Parse an entry state as oracle_x86.py's `# entry state:` comment
/// writes it (a machine file's `"entry_state"`): `key=value` words, hex,
/// the GPRs by name, `rip`, `rflags`, `cpl`, each segment (and `ldtr`,
/// `tr`) as selector:base:limit:attributes, `gdtr`/`idtr` as base:limit,
/// `cr0`..`cr4`, `dr6`, `dr7`, `efer`. Others (`pc`, `mode`, `a20`, `ii`)
/// are ignored. Null on a malformed word.
pub fn parseEntry(text: []const u8) ?Entry {
    var e: Entry = .{};
    var it = std.mem.tokenizeAny(u8, text, " \t\r\n");
    const gprs = [16][]const u8{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    const segs = [6][]const u8{ "es", "cs", "ss", "ds", "fs", "gs" };
    words: while (it.next()) |w| {
        const eq = std.mem.indexOfScalar(u8, w, '=') orelse continue;
        const key = w[0..eq];
        const val = w[eq + 1 ..];
        for (gprs, 0..) |g, i| if (std.mem.eql(u8, key, g)) {
            e.r[i] = hex(val) orelse return null;
            continue :words;
        };
        for (segs, 0..) |g, i| if (std.mem.eql(u8, key, g)) {
            e.segs[i] = parseSeg(val) orelse return null;
            continue :words;
        };
        if (std.mem.eql(u8, key, "ldtr")) {
            e.ldtr = parseSeg(val) orelse return null;
        } else if (std.mem.eql(u8, key, "tr")) {
            e.tr = parseSeg(val) orelse return null;
        } else if (std.mem.eql(u8, key, "gdtr") or std.mem.eql(u8, key, "idtr")) {
            var p = std.mem.splitScalar(u8, val, ':');
            const t: Table = .{ .base = hex(p.next() orelse return null) orelse return null, .limit = @truncate(hex(p.next() orelse return null) orelse return null) };
            if (key[0] == 'g') e.gdtr = t else e.idtr = t;
        } else {
            const fields = .{ "rip", "rflags", "cr0", "cr2", "cr3", "cr4", "dr6", "dr7", "efer" };
            inline for (fields) |name| if (std.mem.eql(u8, key, name)) {
                @field(e, name) = hex(val) orelse return null;
            };
            if (std.mem.eql(u8, key, "cpl")) e.cpl = @truncate(hex(val) orelse return null);
        }
    }
    return e;
}

fn hex(s: []const u8) ?u64 {
    const t = if (std.mem.startsWith(u8, s, "0x")) s[2..] else s;
    return std.fmt.parseInt(u64, t, 16) catch null;
}

fn parseSeg(s: []const u8) ?SegInit {
    var p = std.mem.splitScalar(u8, s, ':');
    const sel = hex(p.next() orelse return null) orelse return null;
    const base = hex(p.next() orelse return null) orelse return null;
    const limit = hex(p.next() orelse return null) orelse return null;
    const attr = hex(p.next() orelse return null) orelse return null;
    return .{ .sel = @truncate(sel), .base = base, .limit = @truncate(limit), .attr = @truncate(attr) };
}

test "an entry state as oracle_x86.py writes it" {
    const e = parseEntry("pc=00000000ffffe056 mode=long rax=0000000080000011 rcx=00000000c0000080 rip=00000000ffffe056 rflags=00000046 cpl=0 cs=0018:0000000000000000:ffffffff:00af9b00 tr=0000:0000000000000000:0000ffff:00008b00 gdtr=00000000ffffe090:001f cr0=0000000080000011 efer=0000000000000d00 a20=1 ii=0").?;
    try std.testing.expectEqual(@as(u64, 0x8000_0011), e.r[0]);
    try std.testing.expectEqual(@as(u64, 0xffff_e056), e.rip);
    try std.testing.expectEqual(@as(u32, 0x00af_9b00), e.segs[cs].attr);
    try std.testing.expectEqual(@as(u16, 0x18), e.segs[cs].sel);
    try std.testing.expectEqual(@as(u64, 0xffff_e090), e.gdtr.base);
    try std.testing.expectEqual(@as(u32, 0x1f), e.gdtr.limit);
    try std.testing.expectEqual(@as(u64, 0xd00), e.efer);
    try std.testing.expect(parseEntry("rax=zz") == null);
}

pub const Config = struct {
    model: Model = .{},
    /// The state to start from: the reset vector's, unless a machine file
    /// enters later (its `"entry"`).
    entry: Entry = Entry.reset,
    /// Instructions QEMU retired before the entry: the TSC counts from
    /// reset.
    tsc_boot: u64 = 0,
    /// QEMU's -icount: nanoseconds an instruction (1 << shift). The TSC
    /// and the APIC timer run on that clock.
    tick_ns: u64 = 1,
    /// microvm's interrupt controllers in the core (board.zig): the
    /// i8259s, the IOAPIC and the local APIC.
    board: bool = false,
    /// QEMU's fw_cfg on its ports (0x510), for a Linux boot or the pc.
    fw_cfg: ?*fw_cfg_mod.FwCfg = null,
    /// The pc's chipset in the core (pc.zig), with `board`: the BIOS ROM's
    /// size (its top 128 KiB is the isa-bios under the PAM segments) and
    /// the RAM's.
    pc: ?struct { bios_size: u64, ram_size: u64 } = null,
    /// Time to the instruction: RDTSC sees the instruction doing it.
    exact_time: bool = true,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    /// 1 GiB pages (CPUID's PDPE1GB): qemu64 has none; a machine built
    /// from a KVM snapshot walks as the host does (`emu --from-kvm`).
    pdpe1gb: bool = false,
    /// The FPU state in each trace line (a machine file's `"fpu"`).
    trace_fp: bool = false,
};

/// System state the IR does not see.
pub const Sys = extern struct {
    cr2: u64 = 0,
    cr3: u64 = 0,
    cr4: u64 = 0,
    gdtr_base: u64 = 0,
    gdtr_limit: u32 = 0xffff,
    idtr_limit: u32 = 0xffff,
    idtr_base: u64 = 0,
    ldtr: Seg = .{ .attr = 0x8200 },
    tr: Seg = .{ .attr = 0x8b00 },
    dr: [4]u64 = @splat(0),
    dr6: u64 = 0xffff_0ff0,
    dr7: u64 = 0x400,
    star: u64 = 0,
    lstar: u64 = 0,
    cstar: u64 = 0,
    fmask: u64 = 0,
    kernel_gs_base: u64 = 0,
    pat: u64 = 0x0007_0406_0007_0406,
    apic_base: u64 = 0xfee0_0900,
    sysenter_cs: u64 = 0,
    sysenter_esp: u64 = 0,
    sysenter_eip: u64 = 0,
    /// What a TSC write added.
    tsc_adjust: u64 = 0,
    cpl: u8 = 0,
    /// The interrupt shadow (STI, MOV SS: QEMU's HF_INHIBIT_IRQ): it
    /// holds an interrupt back at one boundary, clock `Cpu.shadow_at`.
    shadow: u8 = 0,
    _pad: [6]u8 = @splat(0),
};

/// An exception raised inside a helper or a delivery, before it is
/// delivered: the error code goes with it when the vector has one.
pub const Pending = struct { vec: u8 = 0, err: u32 = 0 };

/// How an event returns: a fault to the instruction (pushing its RIP),
/// a trap or a software interrupt past it; a software interrupt (INT n,
/// INT3, INTO) also checks the gate's DPL and pushes no error code.
pub const Kind = enum { fault, trap, soft, hw };

/// Raised inside the CPU's own work; `Cpu.pending` says what.
const Fault = error{Fault};

const Cr0 = paging.CR0;
const Cr4 = paging.CR4;

/// The vectors that push an error code.
fn hasErrorCode(vec: u8) bool {
    return switch (vec) {
        8, 10, 11, 12, 13, 14, 17 => true,
        else => false,
    };
}

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    sys: Sys = .{},
    stop: ?Stop = null,
    redirect: bool = false,
    /// Where exception entry and return are reported.
    trace_events: ?emu.trace.EventSink = null,
    deferred_stop: ?Stop = null,
    sleeping: bool = false,
    sleep_pc: u64 = 0,
    clock_hook: ?emu.engine.ClockHook = null,
    unalign_trap: bool = false,
    /// Set by a store to a page that holds code (the address space's
    /// `smc_exit`), and by devices: the block ends after the instruction.
    exit_request: bool = false,
    last_retired: u64 = 0,
    /// Halves of the address space whose translations may have changed
    /// since the engine last asked (all of it: CR3, INVLPG, CR0, CR4).
    remap: u2 = 0,
    /// Why the last translation through the MMU failed.
    mmu_fault: union(enum) { none, gp, pf: u32 } = .none,
    /// The exception a `Fault` stands for.
    pending: Pending = .{},
    /// The exception being delivered, for the double-fault rules (QEMU's
    /// `old_exception`); -1 between deliveries.
    old_exception: i16 = -1,
    /// microvm's interrupt controllers (`cfg.board`).
    board: board_mod.Board = .{},
    /// The pc's chipset (`cfg.pc`).
    chipset: pc_mod.Pc = .{},
    /// What the virtual clock (ns) is behind the instruction count: a wake
    /// from HLT lands on the timer's deadline, off the tick grid.
    skew: u64 = 0,
    /// The clock at which the interrupt shadow holds (`Sys.shadow`).
    shadow_at: u64 = 0,
    /// The clock HLT began sleeping at.
    sleep_at: u64 = 0,
    /// The APIC timer's deadline as a clock (maxInt: none).
    timer_due: u64 = std.math.maxInt(u64),
    /// The exception just raised takes its instruction's time
    /// (`exceptionTimed`).
    exc_timed: bool = false,
    /// The PIT channel 0's next transition as a clock (maxInt: none).
    pit_due: u64 = std.math.maxInt(u64),

    /// Everything that changes as the guest runs, with no pointers: what a
    /// snapshot captures.
    pub const Core = struct {
        state: State,
        sys: Sys,
        deferred_stop: ?Stop,
        sleeping: bool,
        sleep_pc: u64,
        exit_request: bool,
        last_retired: u64,
        board: board_mod.Board,
        skew: u64,
        shadow_at: u64,
        sleep_at: u64,
        timer_due: u64,
        pit_due: u64,
        fw_cfg: fw_cfg_mod.State,
        pc: pc_mod.State,
    };

    /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig), and
    /// every field that is not snapshot state, with why.
    pub const snap = emu.snapcopy.Copy(Cpu, Core, .{
        // fw_cfg's state (the device is the configuration's) and the
        // chipset's (`chipset.st`).
        .custom = &.{ "fw_cfg", "pc" },
        .not_state = &.{
            // Configuration and wiring, the same before and after.
            "space",
            "cfg",
            "clock_hook",
            "trace_events",
            // Never set: x86 has no alignment faults the core checks.
            "unalign_trap",
            // Its state is `Core.pc` (custom); the rest is wiring.
            "chipset",
            // An engine poll: `afterRestore` sets it (`mappingChanged`).
            "remap",
            // Raised by a helper and consumed before the next block: the
            // stop, the redirect, an exception's timing, the fault a
            // translation failed with, the exception a `Fault` stands
            // for, and the one being delivered (-1 between deliveries).
            "stop",
            "redirect",
            "exc_timed",
            "mmu_fault",
            "pending",
            "old_exception",
        },
    });

    pub fn saveCore(self: *const Cpu) Core {
        return snap.save(self);
    }

    pub fn saveCustom(self: *const Cpu, c: *Core) void {
        c.fw_cfg = if (self.cfg.fw_cfg) |f| f.st else .{};
        c.pc = self.chipset.st;
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        snap.restore(self, &c);
    }

    /// What `restoreCore` derives once `Core`'s fields are back, and the
    /// fw_cfg and chipset state.
    pub fn afterRestore(self: *Cpu, c: *const Core) void {
        if (self.cfg.fw_cfg) |f| f.st = c.fw_cfg;
        if (self.cfg.pc != null) {
            self.chipset.st = c.pc;
            self.chipset.remapAll();
        }
        self.stop = null;
        self.redirect = false;
        self.old_exception = -1;
        self.mappingChanged();
    }

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        self.* = .{ .space = space, .cfg = cfg };
        // Code is written as it runs: a store to a code page ends the
        // block after it, so the next instruction is lifted afresh.
        space.smc_exit = &self.exit_request;
        space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe };
        space.tlb.flush();
        errdefer gpa.destroy(self);
        const io = emu.space.io_base;
        if (cfg.board) {
            try space.addMmio("pic-master", io + board_mod.PIC_MASTER, 2, .{ .ctx = self, .read = picMasterRead, .write = picMasterWrite });
            try space.addMmio("pic-slave", io + board_mod.PIC_SLAVE, 2, .{ .ctx = self, .read = picSlaveRead, .write = picSlaveWrite });
            try space.addMmio("elcr", io + board_mod.ELCR, 2, .{ .ctx = self, .read = elcrRead, .write = elcrWrite });
            try space.addMmio("pit", io + board_mod.PIT_PORT, 4, .{ .ctx = self, .read = pitRead, .write = pitWrite });
            try space.addMmio("ioapic", board_mod.IOAPIC_BASE, board_mod.IOAPIC_SIZE, .{ .ctx = self, .read = ioapicRead, .write = ioapicWrite });
            try space.addMmio("apic", board_mod.APIC_BASE, board_mod.APIC_SIZE, .{ .ctx = self, .read = apicRead, .write = apicWrite });
        }
        if (cfg.pc) |p| {
            self.chipset.log = cfg.fault_log;
            try self.chipset.map(space, p.bios_size, p.ram_size);
            try space.addMmio("pci-conf", io + pc_mod.PCI_CONF, 8, .{ .ctx = self, .read = pciConfRead, .write = pciConfWrite });
            try space.addMmio("pcspk", io + pc_mod.PORT61, 1, .{ .ctx = self, .read = port61Read, .write = port61Write });
            try space.addMmio("port92", io + pc_mod.PORT92, 1, .{ .ctx = self, .read = port92Read, .write = port92Write });
            try space.addMmio("i8042-data", io + pc_mod.KBD_DATA, 1, .{ .ctx = self, .read = kbdDataRead, .write = kbdDataWrite });
            try space.addMmio("i8042-cmd", io + pc_mod.KBD_CMD, 1, .{ .ctx = self, .read = kbdCmdRead, .write = kbdCmdWrite });
            try space.addMmio("ide0", io + pc_mod.IDE0, 8, .{ .ctx = self, .read = ideRead, .write = ideWrite });
            try space.addMmio("ide1", io + pc_mod.IDE1, 8, .{ .ctx = self, .read = ideRead, .write = ideWrite });
            try space.addMmio("ide0-ctl", io + pc_mod.IDE0_CTL, 1, .{ .ctx = self, .read = ideRead, .write = ideWrite });
            try space.addMmio("ide1-ctl", io + pc_mod.IDE1_CTL, 1, .{ .ctx = self, .read = ideRead, .write = ideWrite });
        }
        if (cfg.fw_cfg) |f| {
            try space.addMmio("fw_cfg", io + fw_cfg_mod.PORT, 2, .{ .ctx = f, .read = fwPortRead, .write = fwPortWrite });
            try space.addMmio("fw_cfg-dma", io + fw_cfg_mod.DMA_PORT, 8, .{ .ctx = f, .read = fwDmaRead, .write = fwDmaWrite });
        }
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.cfg.fw_cfg) |f| f.destroy();
        if (self.space.smc_exit == &self.exit_request) self.space.smc_exit = null;
        if (self.space.mmu) |m| if (m.ctx == @as(*anyopaque, self)) {
            self.space.mmu = null;
        };
        gpa.destroy(self);
    }

    /// Start from the configured entry state (the reset vector's by
    /// default). `image_entry` is unused: x86 starts where its state says.
    pub fn resetAt(self: *Cpu, image_entry: u64) ?Stop {
        _ = image_entry;
        self.load(self.cfg.entry);
        self.stop = null;
        self.deferred_stop = null;
        self.sleeping = false;
        self.exit_request = false;
        self.last_retired = 0;
        self.old_exception = -1;
        self.board.reset();
        if (self.cfg.pc != null) self.chipset.reset(&self.board);
        self.skew = 0;
        self.shadow_at = 0;
        self.sleep_at = 0;
        self.timer_due = std.math.maxInt(u64);
        self.armPit();
        if (self.cfg.fw_cfg) |f| f.reset();
        return null;
    }

    pub fn reset(self: *Cpu) ?Stop {
        return self.resetAt(0);
    }

    /// Put `e` in the registers.
    pub fn load(self: *Cpu, e: Entry) void {
        const st = &self.state;
        st.* = .{};
        st.r = e.r;
        st.rip = e.rip;
        st.setRflags(e.rflags);
        for (e.segs, 0..) |s, i| {
            st.seg_sel[i] = s.sel;
            st.seg_base[i] = s.base;
            st.seg_limit[i] = s.limit;
            st.seg_attr[i] = s.attr;
        }
        st.efer = e.efer;
        st.cr0 = e.cr0;
        self.sys = .{
            .cr2 = e.cr2,
            .cr3 = e.cr3,
            .cr4 = e.cr4,
            .gdtr_base = e.gdtr.base,
            .gdtr_limit = e.gdtr.limit,
            .idtr_base = e.idtr.base,
            .idtr_limit = e.idtr.limit,
            .ldtr = .{ .sel = e.ldtr.sel, .base = e.ldtr.base, .limit = e.ldtr.limit, .attr = e.ldtr.attr },
            .tr = .{ .sel = e.tr.sel, .base = e.tr.base, .limit = e.tr.limit, .attr = e.tr.attr },
            .dr6 = e.dr6,
            .dr7 = e.dr7,
            .cpl = e.cpl,
        };
        self.mappingChanged();
    }

    // -- address translation -----------------------------------------------------

    /// What translation depends on changed (CR0, CR3, CR4, EFER, INVLPG,
    /// CPL): the fast path forgets, and blocks are checked again before
    /// they run.
    fn mappingChanged(self: *Cpu) void {
        self.space.tlb.flush();
        self.remap = 3;
    }

    pub fn takeRemap(self: *Cpu) u2 {
        defer self.remap = 0;
        return self.remap;
    }

    /// The CPL now: CR0.PE clear is real mode, CPL 0.
    fn cpl(self: *const Cpu) u2 {
        return if (self.state.cr0 & Cr0.pe == 0) 0 else @intCast(self.sys.cpl & 3);
    }

    fn setCpl(self: *Cpu, c: u2) void {
        if (self.sys.cpl == c) return;
        self.sys.cpl = c;
        // The U/S checks the fast path cached were the old CPL's: CPL 3
        // and the rest have a set of entries each (QEMU's mmu_idx; a fill
        // asks only whether the CPL is 3), so a change between them
        // switches sets.
        self.space.tlb.select(@intFromBool(c == 3));
    }

    fn pagingRegs(self: *const Cpu) paging.Regs {
        return .{ .cr0 = self.state.cr0, .cr3 = self.sys.cr3, .cr4 = self.sys.cr4, .efer = self.state.efer, .pdpe1gb = self.cfg.pdpe1gb };
    }

    fn physRead(ctx: *anyopaque, pa: u64, size: u8) u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        var buf: [8]u8 = @splat(0);
        self.space.readBytes(pa, buf[0..size]) catch return 0;
        return std.mem.readInt(u64, &buf, .little);
    }

    fn physWrite(ctx: *anyopaque, pa: u64, size: u8, v: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        var buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &buf, v, .little);
        self.space.writeBytesHooked(pa, buf[0..size]) catch {};
    }

    fn phys(self: *Cpu) paging.Phys {
        return .{ .ctx = self, .read = physRead, .write = physWrite };
    }

    /// `va` translated as the MMU does: the port window (`io_base`, which
    /// only IN and OUT reach: in long mode the window is not canonical,
    /// outside it a linear address has 32 bits) is physical.
    fn mapVa(self: *Cpu, va: u64, kind: emu.space.AccessKind, user: bool, update: bool) paging.Result {
        if (va >= lift.io_base and va - lift.io_base < 0x1_0000) return .{ .pa = va };
        return paging.walk(self.pagingRegs(), self.phys(), va, kind, user, update);
    }

    fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        switch (self.mapVa(va, kind, unpriv or self.cpl() == 3, true)) {
            .pa => |pa| return pa,
            .gp => self.mmu_fault = .gp,
            .pf => |e| self.mmu_fault = .{ .pf = e },
            .none => unreachable,
        }
        return error.Translation;
    }

    /// The fast path's question: the page's physical address if all of it
    /// allows `kind` without the walk writing an A or D bit.
    fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        return switch (self.mapVa(page, kind, self.cpl() == 3, false)) {
            .pa => |pa| pa,
            else => null,
        };
    }

    /// Raise `vec` (with `err`, if it has an error code) from inside the
    /// CPU's own work.
    fn fail(self: *Cpu, vec: u8, err: u32) Fault {
        self.pending = .{ .vec = vec, .err = err };
        return error.Fault;
    }

    /// Linear `va` to physical for the CPU's own accesses (descriptor
    /// tables, the TSS, the stack an exception pushes to): supervisor ones
    /// unless `user`. A #PF sets CR2.
    fn xlate(self: *Cpu, va_in: u64, kind: emu.space.AccessKind, user: bool) Fault!u64 {
        const va = if (self.state.efer & EFER.lma != 0) va_in else va_in & 0xffff_ffff;
        return switch (paging.walk(self.pagingRegs(), self.phys(), va, kind, user, true)) {
            .pa => |pa| pa,
            .gp => self.fail(Vec.gp, 0),
            .pf => |e| {
                self.sys.cr2 = va;
                return self.fail(Vec.pf, e);
            },
            .none => unreachable,
        };
    }

    /// Read `size` bytes at linear `va` (supervisor), page by page.
    fn readLin(self: *Cpu, va: u64, size: u8) Fault!u64 {
        const first: u64 = 0x1000 - (va & 0xfff);
        const pa0 = try self.xlate(va, .read, false);
        if (size <= first) return physRead(self, pa0, size);
        const pa1 = try self.xlate(va +% first, .read, false);
        const lo = physRead(self, pa0, @intCast(first));
        const hi = physRead(self, pa1, @intCast(size - first));
        return lo | hi << @intCast(first * 8);
    }

    /// Writes the CPU makes as one: every page translated (and its fault
    /// raised) before any byte is written.
    const Writes = struct {
        n: usize = 0,
        va: [12]u64 = undefined,
        size: [12]u8 = undefined,
        v: [12]u64 = undefined,

        fn add(self: *Writes, va: u64, size: u8, v: u64) void {
            self.va[self.n] = va;
            self.size[self.n] = size;
            self.v[self.n] = v;
            self.n += 1;
        }
    };

    fn commit(self: *Cpu, w: *const Writes) Fault!void {
        var pa: [12][2]u64 = undefined;
        for (0..w.n) |i| {
            const first: u64 = 0x1000 - (w.va[i] & 0xfff);
            pa[i][0] = try self.xlate(w.va[i], .write, false);
            pa[i][1] = if (w.size[i] > first) try self.xlate(w.va[i] +% first, .write, false) else 0;
        }
        for (0..w.n) |i| {
            const first: u64 = 0x1000 - (w.va[i] & 0xfff);
            if (w.size[i] <= first) {
                physWrite(self, pa[i][0], w.size[i], w.v[i]);
            } else {
                physWrite(self, pa[i][0], @intCast(first), w.v[i]);
                physWrite(self, pa[i][1], @intCast(w.size[i] - first), w.v[i] >> @intCast(first * 8));
            }
        }
    }

    // -- engine interface ----------------------------------------------------

    pub fn stateBytes(self: *Cpu) []u8 {
        return std.mem.asBytes(&self.state);
    }

    fn linMask(self: *const Cpu) u64 {
        return if (self.state.code64()) std.math.maxInt(u64) else 0xffff_ffff;
    }

    /// The linear pc: CS.base + RIP.
    pub fn pc(self: *Cpu) u64 {
        return (self.state.seg_base[cs] +% self.state.rip) & self.linMask();
    }

    /// What `pc` and `mode` read between blocks that the IR writes.
    pub const engine_state: []const [2]u32 = &.{
        .{ @offsetOf(State, "rip"), 8 },
        .{ @offsetOf(State, "flags_rest"), 8 },
    };

    pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
        _ = extra;
        self.state.rip = (at -% self.state.seg_base[cs]) & self.linMask();
    }

    /// The block key's mode word (lift.M).
    pub fn mode(self: *Cpu) u64 {
        const st = &self.state;
        var m: u64 = 0;
        const code64 = st.code64();
        if (code64) {
            m |= 2;
        } else if (st.seg_attr[cs] & A.db != 0) m |= 1;
        if (st.seg_attr[ss] & A.db != 0) m |= M.ss32;
        m |= @as(u64, self.cpl()) << M.cpl_shift;
        if (st.cr0 & 1 != 0) m |= M.pe;
        if (st.flags_rest & F.vm != 0) m |= M.vm86;
        if (st.efer & EFER.lma != 0) m |= M.lma;
        if (st.seg_base[ds] | st.seg_base[es] | st.seg_base[ss] == 0) m |= M.flat;
        if (st.flags_rest & F.tf != 0) m |= M.tf;
        if (self.sys.shadow != 0) m |= M.shadow;
        if (st.flags_rest & F.rf != 0) m |= M.rf;
        m |= ((st.flags_rest >> 12) & 3) << M.iopl_shift;
        if (st.cr0 & Cr0.em != 0) m |= M.em;
        if (st.cr0 & Cr0.ts != 0) m |= M.ts;
        if (st.cr0 & Cr0.mp != 0) m |= M.mp;
        if (self.sys.cr4 & Cr4.osfxsr != 0) m |= M.osfxsr;
        if (!code64) m |= (st.seg_base[cs] & 0xffff_ffff) << M.cs_base_shift;
        return m;
    }

    pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
        _ = self;
        return lift.translate(space, layout, at, m, max_insns, b);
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

    /// Does the exception a helper just raised take its instruction's
    /// time? QEMU raises what its translator finds -- INT n, INT3, INTO,
    /// INT1, a decoded #UD, a privilege or IOPL #GP, #NM -- without
    /// rewinding icount, so the clock counts the instruction; what a
    /// helper raises at run time (a descriptor's #GP, #DE, #PF) rewinds.
    pub fn exceptionTimed(self: *Cpu) bool {
        defer self.exc_timed = false;
        return self.exc_timed;
    }

    pub fn redirected(self: *Cpu) bool {
        defer self.redirect = false;
        return self.redirect;
    }

    pub fn isSleeping(self: *Cpu) bool {
        return self.sleeping;
    }

    /// While halted: the APIC timer's or the PIT's next event, if any.
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        _ = now;
        const d = self.nextDue();
        if (d == std.math.maxInt(u64)) return null;
        return d;
    }

    /// The soonest clock at which the core has something to do by itself.
    pub fn nextDue(self: *const Cpu) u64 {
        return @min(self.timer_due, self.pit_due);
    }

    pub fn sleepStop(self: *Cpu) Stop {
        return .{ .wfi = self.sleep_pc };
    }

    pub fn exactTime(self: *const Cpu) bool {
        return self.cfg.exact_time;
    }

    pub fn setClockHook(self: *Cpu, h: emu.engine.ClockHook) void {
        self.clock_hook = h;
    }

    pub fn resyncClock(self: *Cpu, now: u64) void {
        self.last_retired = now;
    }

    /// A fetch that faults is no instruction of the count and has no trace
    /// line: QEMU never translates it.
    pub const fetch_fault_uncounted = {};

    /// A fetch, load or store failed. A translation that failed is #PF
    /// (CR2 the address) or, for a non-canonical address, #GP(0); anything
    /// else (a write to ROM, a fetch from nowhere) stops the run, as does
    /// every fault with --stop-on-fault.
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        const mf = self.mmu_fault;
        self.mmu_fault = .none;
        if (self.cfg.stop_on_fault or f.err != error.Translation or mf == .none) {
            self.logFault(if (f.kind == .fetch) "fetch fault" else "memory fault", f.pc);
            if (f.kind == .fetch) return .{ .unmapped_fetch = f.va };
            return .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
        }
        const rip = self.state.rip;
        switch (mf) {
            .pf => |e| {
                // An access that straddles into a page that faults: CR2
                // is that page's first byte (the address space's record).
                self.sys.cr2 = f.va;
                if (self.space.last_fault) |lf| if (lf.err == error.Translation and lf.kind == f.kind) {
                    self.sys.cr2 = lf.va;
                };
                if (!self.raiseEvent(Vec.pf, e, .fault, rip, rip, f.pc)) return .{ .lockup = f.pc };
            },
            else => if (!self.raiseEvent(Vec.gp, 0, .fault, rip, rip, f.pc)) return .{ .lockup = f.pc },
        }
        return null;
    }

    /// Between instructions: the APIC timer, the end of an interrupt
    /// shadow, and an external interrupt the CPU takes (QEMU's
    /// x86_cpu_exec_interrupt for CPU_INTERRUPT_HARD), which also ends
    /// HLT -- only with IF set, as QEMU's cpu_has_work.
    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        // Nothing but the time to note: what `pendingWork` says, which
        // `quietBoundary` reads too -- so a test it lacks is missed here
        // as well, on every run.
        if (!self.pendingWork(now)) {
            self.last_retired = now;
            return null;
        }
        if (self.deferred_stop) |s| {
            self.deferred_stop = null;
            return s;
        }
        self.last_retired = now;
        if (self.sys.shadow != 0 and now != self.shadow_at) self.sys.shadow = 0;
        if (!self.cfg.board) return null;
        // The core's timers, earliest deadline first; asleep, QEMU's
        // clock jumps to each deadline exactly (off the tick grid).
        while (true) {
            const apic = now >= self.timer_due;
            const pit = now >= self.pit_due;
            if (!apic and !pit) break;
            const ta: i64 = if (apic) self.board.lapic.timer_expiry else std.math.maxInt(i64);
            const tp: i64 = if (pit) self.board.pit[0].next_transition_time else std.math.maxInt(i64);
            const deadline: u64 = @intCast(@min(ta, tp));
            if (self.sleeping and now > self.sleep_at and now == (if (ta <= tp) self.timer_due else self.pit_due)) {
                self.skew = (now + self.cfg.tsc_boot) * self.cfg.tick_ns - deadline;
            }
            if (ta <= tp) self.board.timerFire() else self.board.pitFire();
            self.armTimer();
            self.armPit();
            // Woken by it, the CPU runs before a later deadline in the
            // same tick fires (QEMU's next budget is at least one).
            if (self.sleeping and self.board.hard and self.state.flags_rest & F.if_ != 0) break;
        }
        if (!self.board.hard) return null;
        if (self.state.flags_rest & F.if_ == 0 or self.sys.shadow != 0) return null;
        self.board.hard = false;
        const vec = self.board.getInterrupt() orelse return null;
        self.sleeping = false;
        settle.run();
        const rip = self.state.rip;
        const at = self.pc();
        if (!self.raiseEvent(vec, 0, .hw, rip, rip, at)) return .{ .lockup = at };
        return null;
    }

    /// Would `beforeBlock` at `now` do anything but note the time (PLAN.md
    /// M26, M29 SP-3, M32 ST-10)? Yes with a stop owed, an interrupt
    /// shadow to age, a timer (the LAPIC's, the PIT's) due, an interrupt
    /// line up, the core asleep, translation to check again (`remap`), or
    /// a code write or a device having asked to be looked at
    /// (`exit_request`). The one list both `beforeBlock` (which returns at
    /// once without) and `quietBoundary` read.
    fn pendingWork(self: *const Cpu, now: u64) bool {
        if (self.exit_request or self.remap != 0 or self.sleeping) return true;
        if (self.deferred_stop != null or self.sys.shadow != 0) return true;
        if (self.cfg.board) {
            if (now >= self.timer_due or now >= self.pit_due) return true;
            if (self.board.hard) return true;
        }
        return false;
    }

    /// Nothing pending (`pendingWork`): machine code may jump straight on
    /// into the next block, noting the time as `beforeBlock` would.
    pub fn quietBoundary(self: *Cpu, now: u64) bool {
        if (self.pendingWork(now)) return false;
        self.last_retired = now;
        return true;
    }

    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        return formatTrace(std.mem.asBytes(&self.state), self.traceFlags(), w, at);
    }

    pub fn traceFlags(self: *const Cpu) u32 {
        return if (self.cfg.trace_fp) emu.trace.FLAG_FP else 0;
    }

    /// The pinned x86 trace line (tests/firmware/oracle_x86.py). In 64-bit
    /// code: `pc rax rcx rdx rbx rsp rbp rsi rdi r8-r15` (%016x), `rflags`
    /// (%08x), the six selectors (%04x); in every other mode the same with
    /// the eight 32-bit registers, `eflags` and %08x. With FLAG_FP, the
    /// FPU state QEMU's `-d cpu,fpu` dumps follows: `fcw fsw` (%04x, FSW
    /// with TOP), `ftw` (%02x, a bit per physical register, 1 if in use),
    /// `mxcsr` (%08x), `fpr0..fpr7` (physical, sign and exponent then
    /// significand: %04x%016x), and `xmm0..xmm15` (%016x%016x, high
    /// half first; xmm0-7 outside 64-bit code).
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        var st: State = .{};
        const n = @min(bytes.len, @sizeOf(State));
        @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
        const names64 = [16][]const u8{ "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
        const names32 = [8][]const u8{ "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
        if (st.code64()) {
            try w.print("pc={x:0>16}", .{at});
            for (names64, 0..) |name, i| try w.print(" {s}={x:0>16}", .{ name, st.r[i] });
            try w.print(" rflags={x:0>8}", .{st.rflags()});
        } else {
            try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
            for (names32, 0..) |name, i| try w.print(" {s}={x:0>8}", .{ name, @as(u32, @truncate(st.r[i])) });
            try w.print(" eflags={x:0>8}", .{@as(u32, @truncate(st.rflags()))});
        }
        const segs = [6][]const u8{ "es", "cs", "ss", "ds", "fs", "gs" };
        for (segs, 0..) |name, i| try w.print(" {s}={x:0>4}", .{ name, st.seg_sel[i] });
        if (flags & emu.trace.FLAG_FP != 0) {
            var ftw: u8 = 0;
            for (st.fptags, 0..) |t, i| ftw |= @as(u8, @intFromBool(t == 0)) << @intCast(i);
            try w.print(" fcw={x:0>4} fsw={x:0>4} ftw={x:0>2} mxcsr={x:0>8}", .{ st.fpuc, st.fsw(), ftw, st.mxcsr });
            for (0..8) |i| try w.print(" fpr{d}={x:0>4}{x:0>16}", .{ i, st.fpr_se[i], st.fpr[i] });
            const nx: usize = if (st.code64()) 16 else 8;
            for (0..nx) |i| try w.print(" xmm{d}={x:0>16}{x:0>16}", .{ i, st.xmm[2 * i + 1], st.xmm[2 * i] });
        }
        try w.writeByte('\n');
    }

    /// RFLAGS, the register a debugger shows beside the GPRs.
    pub fn status(self: *const Cpu) u64 {
        return self.state.rflags();
    }

    pub fn regSink(self: *Cpu) emu.inject.RegSink {
        return .{ .ctx = self, .set = regSet };
    }

    fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
        const self: *Cpu = @ptrCast(@alignCast(ctx));
        if (reg < 16) self.state.r[reg] = value;
    }

    /// Devices' interrupt lines: an ISA IRQ, into the PICs and the
    /// IOAPIC (with the board; without it, nothing takes them).
    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = source;
        const self: *Cpu = @ptrCast(@alignCast(ctx.?));
        if (!self.cfg.board) return;
        self.board.setIsaIrq(irq, level);
        self.exit_request = true;
    }

    // -- the board's devices ---------------------------------------------------------

    fn cpuOf(ctx: *anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx));
    }

    fn picMasterRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        return cpuOf(ctx).board.picRead(0, off);
    }
    fn picSlaveRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        return cpuOf(ctx).board.picRead(1, off);
    }
    fn picMasterWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = size;
        const self = cpuOf(ctx);
        self.board.picWrite(0, off, @truncate(v));
        self.exit_request = true;
    }
    fn picSlaveWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = size;
        const self = cpuOf(ctx);
        self.board.picWrite(1, off, @truncate(v));
        self.exit_request = true;
    }
    fn elcrRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        return cpuOf(ctx).board.elcrRead(@intCast(off & 1));
    }
    fn elcrWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = size;
        cpuOf(ctx).board.elcrWrite(@intCast(off & 1), @truncate(v));
    }
    fn pitRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = size;
        const self = cpuOf(ctx);
        self.syncClock();
        return self.board.pitRead(off, @intCast(self.nsAt(self.last_retired)));
    }
    fn pitWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = size;
        const self = cpuOf(ctx);
        self.syncClock();
        self.board.pitWrite(off, @truncate(v), @intCast(self.nsAt(self.last_retired)));
        self.armPit();
        self.exit_request = true;
    }
    fn ioapicRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        return cpuOf(ctx).board.ioapicRead(off, size);
    }
    fn ioapicWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        const self = cpuOf(ctx);
        self.board.ioapicWrite(off, size, @truncate(v));
        self.exit_request = true;
    }
    fn apicRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        const self = cpuOf(ctx);
        self.syncClock();
        return self.board.apicRead(off, size, @intCast(self.nsAt(self.last_retired)));
    }
    fn apicWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        const self = cpuOf(ctx);
        self.syncClock();
        self.board.apicWrite(off, size, @truncate(v), @intCast(self.nsAt(self.last_retired)));
        self.armTimer();
        self.exit_request = true;
    }
    fn fwPortRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        const f: *fw_cfg_mod.FwCfg = @ptrCast(@alignCast(ctx));
        return f.portRead(off, size);
    }
    fn fwPortWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        const f: *fw_cfg_mod.FwCfg = @ptrCast(@alignCast(ctx));
        f.portWrite(off, size, v);
    }
    fn fwDmaRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        const f: *fw_cfg_mod.FwCfg = @ptrCast(@alignCast(ctx));
        return f.dmaRead(off, size);
    }
    fn fwDmaWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        const f: *fw_cfg_mod.FwCfg = @ptrCast(@alignCast(ctx));
        f.dmaWrite(off, size, v);
    }

    // -- the pc's chipset (pc.zig) ------------------------------------------------------

    fn pciConfRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        return cpuOf(ctx).chipset.confRead(off, size);
    }
    fn pciConfWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        const self = cpuOf(ctx);
        self.chipset.confWrite(off, size, v);
        // A PAM change remaps memory: what follows is fetched afresh.
        self.exit_request = true;
    }
    fn port61Read(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = off;
        _ = size;
        const self = cpuOf(ctx);
        self.syncClock();
        return self.chipset.port61Read(&self.board, @intCast(self.nsAt(self.last_retired)));
    }
    fn port61Write(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = off;
        _ = size;
        const self = cpuOf(ctx);
        self.syncClock();
        self.chipset.port61Write(&self.board, @truncate(v), @intCast(self.nsAt(self.last_retired)));
        self.armPit();
    }
    fn port92Read(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = off;
        _ = size;
        return cpuOf(ctx).chipset.st.port92;
    }
    fn port92Write(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = off;
        _ = size;
        cpuOf(ctx).chipset.port92Write(@truncate(v));
    }
    fn kbdDataRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = off;
        _ = size;
        const self = cpuOf(ctx);
        defer self.exit_request = true;
        return self.chipset.kbdDataRead(&self.board);
    }
    fn kbdDataWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = off;
        _ = size;
        const self = cpuOf(ctx);
        self.chipset.kbdDataWrite(&self.board, @truncate(v));
        self.exit_request = true;
    }
    fn kbdCmdRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = off;
        _ = size;
        return cpuOf(ctx).chipset.kbdStatusRead();
    }
    fn kbdCmdWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = off;
        _ = size;
        const self = cpuOf(ctx);
        self.chipset.kbdCommand(&self.board, @truncate(v));
        self.exit_request = true;
    }
    /// The IDE channels with no drives: every register reads 0.
    fn ideRead(ctx: *anyopaque, off: u64, size: u8) u64 {
        _ = ctx;
        _ = off;
        _ = size;
        return 0;
    }
    fn ideWrite(ctx: *anyopaque, off: u64, size: u8, v: u64) void {
        _ = ctx;
        _ = off;
        _ = size;
        _ = v;
    }

    /// The APIC timer's deadline as the clock it falls on.
    fn armTimer(self: *Cpu) void {
        const e = self.board.lapic.timer_expiry;
        self.timer_due = if (e < 0) std.math.maxInt(u64) else self.clockFor(@intCast(e));
    }

    /// ... and the PIT channel 0's (the board's only with `cfg.board`).
    fn armPit(self: *Cpu) void {
        const e = self.board.pit[0].next_transition_time;
        self.pit_due = if (!self.cfg.board or e < 0) std.math.maxInt(u64) else self.clockFor(@intCast(e));
    }

    // -- CPUID -----------------------------------------------------------------

    /// qemu64 less SVM, as oracle_x86.py records it: leaf `leaf`, subleaf
    /// `sub`, as EAX EBX ECX EDX. A leaf past the highest of its range is
    /// the highest basic leaf, as QEMU answers.
    pub fn cpuid(leaf_in: u32, sub: u32) [4]u32 {
        var leaf = leaf_in;
        if (leaf >= 0x8000_0000) {
            if (leaf > 0x8000_000a) leaf = 0xd;
        } else if (leaf >= 0x4000_0000) {
            if (leaf > 0x4000_0001) leaf = 0xd;
        } else if (leaf > 0xd) leaf = 0xd;
        const vendor = [3]u32{ 0x6874_7541, 0x444d_4163, 0x6974_6e65 };
        return switch (leaf) {
            0 => .{ 0xd, vendor[0], vendor[1], vendor[2] },
            1 => .{ 0x0006_0fb1, 0x0000_0800, 0x8000_2001, 0x078b_fbfd },
            // MONITOR's leaf: ECX's EMX and IBE bits, though the CPU has
            // no MONITOR.
            5 => .{ 0, 0, 3, 0 },
            // The topology: one thread of one core; ECX echoes the subleaf.
            0xb => switch (sub) {
                0 => .{ 0, 1, 0x100, 0 },
                1 => .{ 0, 1, 0x201, 0 },
                else => .{ 0, 0, sub & 0xff, 0 },
            },
            // The hypervisor leaves under TCG: "TCGTCGTCGTCG", 0x40000001
            // the highest (zero); past it, the highest basic leaf.
            0x4000_0000 => .{ 0x4000_0001, 0x5447_4354, 0x4354_4743, 0x4743_5447 },
            0x8000_0000 => .{ 0x8000_000a, vendor[0], vendor[1], vendor[2] },
            0x8000_0001 => .{ 0x0006_0fb1, 0, 0x0000_0001, 0x2193_fbfd },
            // "QEMU Virtual CPU version 2.5+".
            0x8000_0002 => .{ 0x554d_4551, 0x7269_5620, 0x6c61_7574, 0x5550_4320 },
            0x8000_0003 => .{ 0x7265_7620, 0x6e6f_6973, 0x352e_3220, 0x0000_002b },
            0x8000_0005 => .{ 0x01ff_01ff, 0x01ff_01ff, 0x4002_0140, 0x4002_0140 },
            0x8000_0006 => .{ 0, 0x4200_4200, 0x0200_8140, 0x0080_8140 },
            0x8000_0008 => .{ 0x0000_3028, 0, 0, 0 },
            else => .{ 0, 0, 0, 0 },
        };
    }

    // -- MSRs -------------------------------------------------------------------

    pub const Msr = struct {
        pub const tsc: u32 = 0x10;
        pub const apic_base: u32 = 0x1b;
        pub const sysenter_cs: u32 = 0x174;
        pub const sysenter_esp: u32 = 0x175;
        pub const sysenter_eip: u32 = 0x176;
        pub const pat: u32 = 0x277;
        pub const efer: u32 = 0xc000_0080;
        pub const star: u32 = 0xc000_0081;
        pub const lstar: u32 = 0xc000_0082;
        pub const cstar: u32 = 0xc000_0083;
        pub const fmask: u32 = 0xc000_0084;
        pub const fs_base: u32 = 0xc000_0100;
        pub const gs_base: u32 = 0xc000_0101;
        pub const kernel_gs_base: u32 = 0xc000_0102;
        pub const ucode_rev: u32 = 0x8b;
        pub const core_thread_count: u32 = 0x35;
        pub const mtrrcap: u32 = 0xfe;
        pub const mcg_cap: u32 = 0x179;
        pub const mcg_ctl: u32 = 0x17b;
        pub const perf_status: u32 = 0x198;
        pub const misc_enable: u32 = 0x1a0;
        pub const mc0_ctl: u32 = 0x400;
    };

    /// MSR `n` as QEMU 11's TCG RDMSR answers for qemu64: the ones it
    /// keeps, the constants it reports (MTRRCAP, MCG_CAP and MCG_CTL, the
    /// MCi_CTL of its ten banks, MISC_ENABLE, the microcode revision AMD's
    /// default, PERF_STATUS, the core/thread count); anything else reads 0
    /// without a fault -- the TSC among them (QEMU has no case for MSR
    /// 0x10). The MTRRs and the machine-check banks read their reset
    /// values: writes to them are dropped (QEMU keeps them; nothing here
    /// writes them yet).
    fn rdmsr(self: *Cpu, n: u32) u64 {
        const s = &self.sys;
        if (n >= Msr.mc0_ctl and n < Msr.mc0_ctl + 4 * 10) return if ((n - Msr.mc0_ctl) % 4 == 0) ~@as(u64, 0) else 0;
        return switch (n) {
            Msr.mtrrcap => 0x508,
            Msr.mcg_cap => 0x0100_010a,
            Msr.mcg_ctl => ~@as(u64, 0),
            Msr.misc_enable => 1,
            Msr.ucode_rev => 0x0100_0065,
            Msr.perf_status => 1000 | (4 << 40),
            Msr.core_thread_count => 0x1_0001,
            Msr.apic_base => if (self.cfg.board) self.board.lapic.apicbase else s.apic_base,
            Msr.sysenter_cs => s.sysenter_cs,
            Msr.sysenter_esp => s.sysenter_esp,
            Msr.sysenter_eip => s.sysenter_eip,
            Msr.pat => s.pat,
            Msr.efer => self.state.efer,
            Msr.star => s.star,
            Msr.lstar => s.lstar,
            Msr.cstar => s.cstar,
            Msr.fmask => s.fmask,
            Msr.fs_base => self.state.seg_base[fs],
            Msr.gs_base => self.state.seg_base[gs],
            Msr.kernel_gs_base => s.kernel_gs_base,
            else => 0,
        };
    }

    /// Write MSR `n`; one QEMU does not know is ignored -- the TSC's too.
    fn wrmsr(self: *Cpu, n: u32, v: u64) void {
        const s = &self.sys;
        switch (n) {
            Msr.apic_base => if (self.cfg.board) {
                _ = self.board.setApicBase(v);
            } else {
                s.apic_base = v;
            },
            Msr.sysenter_cs => s.sysenter_cs = v,
            Msr.sysenter_esp => s.sysenter_esp = v,
            Msr.sysenter_eip => s.sysenter_eip = v,
            Msr.pat => s.pat = v,
            Msr.efer => {
                self.state.efer = (self.state.efer & ~EFER.writable) | (v & EFER.writable);
                self.mappingChanged();
            },
            Msr.star => s.star = v,
            Msr.lstar => s.lstar = v,
            Msr.cstar => s.cstar = v,
            Msr.fmask => s.fmask = v,
            Msr.fs_base => self.state.seg_base[fs] = v,
            Msr.gs_base => self.state.seg_base[gs] = v,
            Msr.kernel_gs_base => s.kernel_gs_base = v,
            else => {},
        }
    }

    // -- time -------------------------------------------------------------------

    /// The exact clock, in the middle of a block.
    fn syncClock(self: *Cpu) void {
        if (!self.cfg.exact_time) return;
        if (self.clock_hook) |h| {
            h.func(h.ctx);
            self.last_retired = h.now.*;
        }
    }

    /// Virtual time (ns) as the instruction after `t` retired ones sees
    /// it: QEMU's icount clock counts the instruction reading it.
    fn nsAt(self: *const Cpu, t: u64) u64 {
        return (t + 1 + self.cfg.tsc_boot) * self.cfg.tick_ns - self.skew;
    }

    /// The first clock at or past virtual time `ns`.
    fn clockFor(self: *const Cpu, ns: u64) u64 {
        const tick = self.cfg.tick_ns;
        return ((ns + self.skew + tick - 1) / tick) -| self.cfg.tsc_boot;
    }

    /// The TSC: QEMU's icount clock in nanoseconds (cpu_get_ticks), the
    /// instructions retired since reset counting the one reading it.
    fn tsc(self: *const Cpu) u64 {
        return self.nsAt(self.last_retired) +% self.sys.tsc_adjust;
    }

    // -- segments ------------------------------------------------------------------

    fn setSeg(self: *Cpu, n: usize, sel: u16, base: u64, limit: u32, attr: u32) void {
        const st = &self.state;
        st.seg_sel[n] = sel;
        st.seg_base[n] = base;
        st.seg_limit[n] = limit;
        st.seg_attr[n] = attr;
    }

    fn descBase(d: u64) u64 {
        const lo: u32 = @truncate(d);
        const hi: u32 = @truncate(d >> 32);
        return (lo >> 16) | ((hi & 0xff) << 16) | (hi & 0xff00_0000);
    }

    fn descLimit(d: u64) u32 {
        const lo: u32 = @truncate(d);
        const hi: u32 = @truncate(d >> 32);
        var limit: u32 = (lo & 0xffff) | (hi & 0xf_0000);
        if (hi & A.g != 0) limit = (limit << 12) | 0xfff;
        return limit;
    }

    fn descAttr(d: u64) u32 {
        return @as(u32, @truncate(d >> 32)) & 0x00ff_ff00;
    }

    fn setSegFromDesc(self: *Cpu, n: usize, sel: u16, d: u64) void {
        self.setSeg(n, sel, descBase(d), descLimit(d), descAttr(d));
    }

    /// The 8-byte descriptor `sel` names, or null if it is beyond its
    /// table's limit. Read as the CPU reads the tables (supervisor; a #PF
    /// is the instruction's).
    fn descriptor(self: *Cpu, sel: u16) Fault!?u64 {
        const ti = sel & 4 != 0;
        const base = if (ti) self.sys.ldtr.base else self.sys.gdtr_base;
        const limit = if (ti) self.sys.ldtr.limit else self.sys.gdtr_limit;
        const off: u64 = sel & 0xfff8;
        if (off + 7 > limit) return null;
        return try self.readLin(base + off, 8);
    }

    /// Set a descriptor's accessed bit, as the CPU does on a load.
    fn setAccessed(self: *Cpu, sel: u16, d: u64) Fault!void {
        if (d & (@as(u64, A.accessed) << 32) != 0) return;
        const base = if (sel & 4 != 0) self.sys.ldtr.base else self.sys.gdtr_base;
        var w: Writes = .{};
        w.add(base + (sel & 0xfff8) + 5, 1, (d >> 40) | 1);
        // In ROM the write is dropped (the GDT the boot uses presets it).
        try self.commit(&w);
    }

    /// Load segment register `n` with `sel`: in real and virtual-8086 mode
    /// the selector times 16; otherwise the descriptor from the GDT or LDT
    /// (a null selector to DS, ES, FS or GS, and to SS in 64-bit mode at
    /// CPL 0, loads an unusable segment). The checks QEMU makes that fail
    /// raise #GP, #SS or #NP with the selector.
    fn loadSeg(self: *Cpu, n: usize, sel: u16) Fault!void {
        const st = &self.state;
        if (st.cr0 & 1 == 0 or st.flags_rest & F.vm != 0) {
            st.seg_sel[n] = sel;
            st.seg_base[n] = @as(u64, sel) << 4;
            if (st.flags_rest & F.vm != 0) {
                st.seg_limit[n] = 0xffff;
                st.seg_attr[n] = A.p | A.s | (3 << A.dpl_shift) | 0x200 | A.accessed;
            }
            return;
        }
        const c = self.cpl();
        if (sel & ~@as(u16, 3) == 0) {
            // QEMU's helper_load_seg: SS may be null in 64-bit code below
            // CPL 3, whatever the RPL.
            if (n == ss and !(st.code64() and c != 3)) return self.fail(Vec.gp, 0);
            self.setSeg(n, sel, 0, 0, if (n == ss) @as(u32, c) << A.dpl_shift else 0);
            return;
        }
        const d = try self.descriptor(sel) orelse return self.fail(Vec.gp, sel & 0xfffc);
        const hi: u32 = @truncate(d >> 32);
        const dpl: u8 = @intCast((hi >> 13) & 3);
        const rpl: u8 = @intCast(sel & 3);
        const code = hi & (1 << 11) != 0;
        const readable = hi & (1 << 9) != 0;
        const writable = !code and readable;
        if (hi & A.s == 0) return self.fail(Vec.gp, sel & 0xfffc);
        if (n == ss) {
            if (!writable or rpl != c or dpl != c) return self.fail(Vec.gp, sel & 0xfffc);
        } else {
            if (code and !readable) return self.fail(Vec.gp, sel & 0xfffc);
            const conf = code and hi & (1 << 10) != 0;
            if (!conf and (dpl < c or dpl < rpl)) return self.fail(Vec.gp, sel & 0xfffc);
        }
        if (hi & A.p == 0) return self.fail(if (n == ss) Vec.ss else Vec.np, sel & 0xfffc);
        try self.setAccessed(sel, d);
        self.setSegFromDesc(n, sel, d | (@as(u64, A.accessed) << 32));
    }

    /// A code segment's descriptor for a far transfer to `sel`, checked
    /// as QEMU's ljmp/lcall/lret do up to the privilege rules, which the
    /// callers make.
    fn codeDesc(self: *Cpu, sel: u16) Fault!u64 {
        if (sel & 0xfffc == 0) return self.fail(Vec.gp, 0);
        const d = try self.descriptor(sel) orelse return self.fail(Vec.gp, sel & 0xfffc);
        const hi: u32 = @truncate(d >> 32);
        if (hi & A.s == 0 or hi & (1 << 11) == 0) return self.fail(Vec.gp, sel & 0xfffc);
        return d;
    }

    fn dplOf(d: u64) u2 {
        return @intCast((d >> 45) & 3);
    }

    fn conforming(d: u64) bool {
        return (d >> 42) & 1 != 0;
    }

    fn present(d: u64) bool {
        return (d >> 47) & 1 != 0;
    }

    /// The stack's address mask: SS.B's 32 bits or 16 (attributes `attr`).
    fn spMask(attr: u32) u64 {
        return if (attr & A.db != 0) 0xffff_ffff else 0xffff;
    }

    /// `v` into RSP under `mask`, keeping the bits above it.
    fn setSp(self: *Cpu, v: u64, mask: u64) void {
        const r = &self.state.r[4];
        // A 32-bit stack's write zero-extends, as any 32-bit write does.
        r.* = if (mask == 0xffff_ffff) v & mask else if (mask == 0xffff) (r.* & ~mask) | (v & mask) else v;
    }

    // -- exceptions -------------------------------------------------------------

    /// QEMU's check_exception: a contributory fault while delivering one,
    /// or a #PF's or a contributory one while delivering a #PF, is a double
    /// fault; a fault while delivering a double fault shuts the CPU down
    /// (null). `err` becomes #DF's.
    fn checkException(self: *Cpu, vec: u8, err: *u32) ?u8 {
        const old = self.old_exception;
        if (old == Vec.df) return null;
        const first = old == 0 or (old >= 10 and old <= 13);
        const second = vec == 0 or (vec >= 10 and vec <= 13);
        var v = vec;
        if ((first and second) or (old == Vec.pf and (second or vec == Vec.pf))) {
            v = Vec.df;
            err.* = 0;
        }
        if (second or v == Vec.pf or v == Vec.df) self.old_exception = v;
        return v;
    }

    /// Deliver `vec`, a fault at `rip` or a trap or software interrupt
    /// returning to `next`, through the IVT or the IDT; a fault in the
    /// delivery is delivered in turn (double fault, shutdown). False when
    /// the CPU shuts down (a triple fault: QEMU -no-reboot exits).
    fn raiseEvent(self: *Cpu, vec_in: u8, err_in: u32, kind_in: Kind, rip: u64, next: u64, at: u64) bool {
        var vec = vec_in;
        var err = err_in;
        var kind = kind_in;
        if (kind == .fault) vec = self.checkException(vec, &err) orelse return false;
        while (true) {
            self.deliver(vec, err, kind, if (kind == .fault) rip else next) catch {
                err = self.pending.err;
                vec = self.checkException(self.pending.vec, &err) orelse return false;
                kind = .fault;
                continue;
            };
            break;
        }
        self.old_exception = -1;
        if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = vec, .from = at, .to = self.pc() });
        return true;
    }

    /// One delivery: everything checked and every push's page translated
    /// before any state changes (a fault in it leaves the CPU as it was).
    fn deliver(self: *Cpu, vec: u8, err: u32, kind: Kind, ret: u64) Fault!void {
        const st = &self.state;
        const has_err = kind == .fault and hasErrorCode(vec);
        // The RFLAGS pushed: QEMU 11 sets RF in it for a fault -- and for
        // an external interrupt, which exception_is_fault calls one.
        var fl = st.rflags();
        if (kind == .fault) fl |= F.rf;
        if (kind == .hw) switch (vec) {
            1, 3, 4, 8, 18 => {},
            else => fl |= F.rf,
        };
        if (st.cr0 & Cr0.pe == 0) return self.deliverReal(vec, ret, fl);
        if (st.efer & EFER.lma != 0) return self.deliver64(vec, err, has_err, kind, ret, fl);
        return self.deliverProt(vec, err, has_err, kind, ret, fl);
    }

    /// Real mode: the IVT's far pointer; FLAGS, CS and IP pushed.
    fn deliverReal(self: *Cpu, vec: u8, ret: u64, fl: u64) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        if (@as(u64, vec) * 4 + 3 > s.idtr_limit) return self.fail(Vec.gp, @as(u32, vec) * 8 + 2);
        const ent = try self.readLin(s.idtr_base + @as(u64, vec) * 4, 4);
        const ssb = st.seg_base[ss];
        var sp = st.r[4];
        var w: Writes = .{};
        for ([_]u64{ fl, st.seg_sel[cs], ret }) |v| {
            sp -%= 2;
            w.add(ssb + (sp & 0xffff), 2, v & 0xffff);
        }
        try self.commit(&w);
        st.r[4] = (st.r[4] & ~@as(u64, 0xffff)) | (sp & 0xffff);
        const sel: u16 = @truncate(ent >> 16);
        st.seg_sel[cs] = sel;
        st.seg_base[cs] = @as(u64, sel) << 4;
        st.rip = ent & 0xffff;
        st.flags_rest &= ~(F.if_ | F.tf | F.ac | F.rf);
    }

    /// A gate's checks common to both protected-mode IDTs: its type, its
    /// DPL for a software interrupt, P, then its code segment. Returns the
    /// code segment's descriptor and the DPL the handler runs at.
    fn gateTarget(self: *Cpu, vec: u8, kind: Kind, gate: u64, ok_types: []const u5) Fault!struct { d: u64, dpl: u2 } {
        const idt_err = @as(u32, vec) * 8 + 2;
        const typ: u5 = @truncate(gate >> 40);
        for (ok_types) |t| {
            if (t == typ) break;
        } else return self.fail(Vec.gp, idt_err);
        const c = self.cpl();
        if (kind == .soft and dplOf(gate) < c) return self.fail(Vec.gp, idt_err);
        if (!present(gate)) return self.fail(Vec.np, idt_err);
        const sel: u16 = @truncate(gate >> 16);
        if (sel & 0xfffc == 0) return self.fail(Vec.gp, 0);
        const d = try self.descriptor(sel) orelse return self.fail(Vec.gp, sel & 0xfffc);
        const hi: u32 = @truncate(d >> 32);
        if (hi & A.s == 0 or hi & (1 << 11) == 0) return self.fail(Vec.gp, sel & 0xfffc);
        var dpl = dplOf(d);
        if (dpl > c) return self.fail(Vec.gp, sel & 0xfffc);
        if (!present(d)) return self.fail(Vec.np, sel & 0xfffc);
        if (conforming(d)) dpl = c;
        return .{ .d = d, .dpl = dpl };
    }

    /// The 64-bit IDT: 16-byte gates, the stack from the TSS (RSP0-2 for a
    /// change of privilege, ISTn for a gate that names one), aligned to 16;
    /// SS:RSP, RFLAGS, CS:RIP and the error code pushed as quadwords.
    fn deliver64(self: *Cpu, vec: u8, err: u32, has_err: bool, kind: Kind, ret: u64, fl: u64) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        const off = @as(u64, vec) * 16;
        if (off + 15 > s.idtr_limit) return self.fail(Vec.gp, @as(u32, vec) * 8 + 2);
        const gate = try self.readLin(s.idtr_base + off, 8);
        const gate_hi = try self.readLin(s.idtr_base + off + 8, 4);
        const t = try self.gateTarget(vec, kind, gate, &.{ 14, 15 });
        const hi: u32 = @truncate(t.d >> 32);
        if (hi & A.l == 0 or hi & A.db != 0) return self.fail(Vec.gp, @as(u32, @truncate(gate >> 16)) & 0xfffc);
        const ist: u3 = @truncate(gate >> 32);
        const c = self.cpl();
        const new_stack = t.dpl < c or ist != 0;
        var rsp = st.r[4];
        if (new_stack) {
            const level: u64 = if (ist != 0) @as(u64, ist) + 3 else t.dpl;
            const index = 8 * level + 4;
            if (index + 7 > s.tr.limit) return self.fail(Vec.ts, s.tr.sel & 0xfffc);
            rsp = try self.readLin(s.tr.base + index, 8);
        } else if (st.flags_rest & F.vm != 0) return self.fail(Vec.gp, @as(u32, @truncate(gate >> 16)) & 0xfffc);
        rsp &= ~@as(u64, 0xf);
        var w: Writes = .{};
        for ([_]u64{ st.seg_sel[ss], st.r[4], fl, st.seg_sel[cs], ret }) |v| {
            rsp -%= 8;
            w.add(rsp, 8, v);
        }
        if (has_err) {
            rsp -%= 8;
            w.add(rsp, 8, err);
        }
        try self.commit(&w);
        if ((gate >> 40) & 1 == 0) st.flags_rest &= ~F.if_;
        st.flags_rest &= ~(F.tf | F.vm | F.rf | F.nt);
        if (new_stack) self.setSeg(ss, t.dpl, 0, 0, @as(u32, t.dpl) << A.dpl_shift);
        st.r[4] = rsp;
        const sel: u16 = @truncate(gate >> 16);
        self.setSegFromDesc(cs, (sel & 0xfffc) | t.dpl, t.d);
        self.setCpl(t.dpl);
        st.rip = (gate & 0xffff) | ((gate >> 32) & 0xffff_0000) | (gate_hi << 32);
    }

    /// The 32-bit IDT: 8-byte interrupt and trap gates, 32- or 16-bit
    /// (task gates are not modelled: #GP); a change of privilege takes
    /// SS:ESP from the TSS.
    fn deliverProt(self: *Cpu, vec: u8, err: u32, has_err: bool, kind: Kind, ret: u64, fl: u64) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        const off = @as(u64, vec) * 8;
        if (off + 7 > s.idtr_limit) return self.fail(Vec.gp, @as(u32, vec) * 8 + 2);
        const gate = try self.readLin(s.idtr_base + off, 8);
        const t = try self.gateTarget(vec, kind, gate, &.{ 6, 7, 14, 15 });
        const c = self.cpl();
        var ssp: u64 = st.seg_base[ss];
        var esp: u64 = st.r[4];
        var mask = spMask(st.seg_attr[ss]);
        var new_ss: ?struct { sel: u16, d: u64 } = null;
        if (t.dpl < c) {
            const tss = try self.stackFromTss(t.dpl);
            esp = tss.esp;
            new_ss = .{ .sel = tss.ss, .d = tss.d };
            ssp = descBase(tss.d);
            mask = spMask(descAttr(tss.d));
        } else if (st.flags_rest & F.vm != 0) return self.fail(Vec.gp, @as(u32, @truncate(gate >> 16)) & 0xfffc);
        const size: u8 = if ((gate >> 43) & 1 != 0) 4 else 2;
        var w: Writes = .{};
        var vals: [6]u64 = undefined;
        var n: usize = 0;
        if (new_ss != null) {
            vals[0] = st.seg_sel[ss];
            vals[1] = st.r[4];
            n = 2;
        }
        for ([_]u64{ fl, st.seg_sel[cs], ret }) |v| {
            vals[n] = v;
            n += 1;
        }
        if (has_err) {
            vals[n] = err;
            n += 1;
        }
        for (vals[0..n]) |v| {
            esp -%= size;
            w.add((ssp + (esp & mask)) & 0xffff_ffff, size, v & sizeMask(size));
        }
        try self.commit(&w);
        if ((gate >> 40) & 1 == 0) st.flags_rest &= ~F.if_;
        st.flags_rest &= ~(F.tf | F.vm | F.rf | F.nt);
        if (new_ss) |n_ss| self.setSegFromDesc(ss, (n_ss.sel & 0xfffc) | t.dpl, n_ss.d);
        self.setSp(esp, mask);
        const sel: u16 = @truncate(gate >> 16);
        self.setSegFromDesc(cs, (sel & 0xfffc) | t.dpl, t.d);
        self.setCpl(t.dpl);
        st.rip = (gate & 0xffff) | (if (size == 4) (gate >> 32) & 0xffff_0000 else 0);
    }

    /// SS:ESP for privilege `dpl` from a 32- or 16-bit TSS, with QEMU's
    /// checks (#TS with the selector at fault).
    fn stackFromTss(self: *Cpu, dpl: u2) Fault!struct { ss: u16, esp: u64, d: u64 } {
        const s = &self.sys;
        const shift: u6 = @intCast((s.tr.attr >> 11) & 1);
        const index = (@as(u64, dpl) * 4 + 2) << shift;
        if (index + (@as(u64, 4) << shift) - 1 > s.tr.limit) return self.fail(Vec.ts, s.tr.sel & 0xfffc);
        var esp: u64 = undefined;
        var sel: u16 = undefined;
        if (shift == 0) {
            esp = try self.readLin(s.tr.base + index, 2);
            sel = @truncate(try self.readLin(s.tr.base + index + 2, 2));
        } else {
            esp = try self.readLin(s.tr.base + index, 4);
            sel = @truncate(try self.readLin(s.tr.base + index + 4, 2));
        }
        if (sel & 0xfffc == 0 or sel & 3 != dpl) return self.fail(Vec.ts, sel & 0xfffc);
        const d = try self.descriptor(sel) orelse return self.fail(Vec.ts, sel & 0xfffc);
        const hi: u32 = @truncate(d >> 32);
        if (dplOf(d) != dpl or hi & A.s == 0 or hi & (1 << 11) != 0 or hi & (1 << 9) == 0 or !present(d))
            return self.fail(Vec.ts, sel & 0xfffc);
        return .{ .ss = sel, .esp = esp, .d = d };
    }

    // -- far transfers -------------------------------------------------------------

    /// JMP FAR: in real mode the selector times 16; in protected mode to a
    /// code segment (call and task gates are not modelled: #GP).
    fn farJump(self: *Cpu, sel: u16, off: u64) Fault!void {
        const st = &self.state;
        if (st.cr0 & Cr0.pe == 0 or st.flags_rest & F.vm != 0) {
            st.seg_sel[cs] = sel;
            st.seg_base[cs] = @as(u64, sel) << 4;
            st.rip = off;
            return;
        }
        const d = try self.codeDesc(sel);
        try self.checkFarTarget(sel, d);
        // The limit, unless the target is 64-bit code (QEMU's
        // helper_ljmp_protected: #GP(0)).
        if (off > descLimit(d) and (st.efer & EFER.lma == 0 or d & (@as(u64, A.l) << 32) == 0))
            return self.fail(Vec.gp, 0);
        self.setSegFromDesc(cs, (sel & 0xfffc) | self.cpl(), d);
        st.rip = off;
    }

    /// The privilege rules of JMP and CALL FAR to a code segment, and P.
    /// (The new RIP's limit check differs between the two: theirs.)
    fn checkFarTarget(self: *Cpu, sel: u16, d: u64) Fault!void {
        const c = self.cpl();
        const dpl = dplOf(d);
        if (conforming(d)) {
            if (dpl > c) return self.fail(Vec.gp, sel & 0xfffc);
        } else if (sel & 3 > c or dpl != c) return self.fail(Vec.gp, sel & 0xfffc);
        if (!present(d)) return self.fail(Vec.np, sel & 0xfffc);
    }

    /// CALL FAR: push CS and the return RIP at the operand size (`osz`
    /// bytes), then jump.
    fn farCall(self: *Cpu, sel: u16, off: u64, osz: u8, next: u64) Fault!void {
        const st = &self.state;
        const real = st.cr0 & Cr0.pe == 0 or st.flags_rest & F.vm != 0;
        var d: u64 = 0;
        if (!real) {
            d = try self.codeDesc(sel);
            try self.checkFarTarget(sel, d);
        }
        var w: Writes = .{};
        const sp = self.pushTwo(&w, st.seg_sel[cs], next, osz);
        try self.commit(&w);
        // A 16- or 32-bit call checks the limit after its pushes, before
        // RSP moves (QEMU's helper_lcall_protected: #GP(selector)); a
        // 64-bit one does not.
        if (!real and osz != 8 and off > descLimit(d)) return self.fail(Vec.gp, sel & 0xfffc);
        self.setSp(sp.sp, sp.mask);
        if (real) {
            st.seg_sel[cs] = sel;
            st.seg_base[cs] = @as(u64, sel) << 4;
        } else self.setSegFromDesc(cs, (sel & 0xfffc) | self.cpl(), d);
        st.rip = off;
    }

    /// Two pushes of `osz` bytes on the current stack (64-bit: no base,
    /// no mask); the new SP and its mask.
    fn pushTwo(self: *Cpu, w: *Writes, a: u64, b: u64, osz: u8) struct { sp: u64, mask: u64 } {
        const st = &self.state;
        var sp = st.r[4];
        const mask: u64 = if (st.code64()) std.math.maxInt(u64) else spMask(st.seg_attr[ss]);
        const base: u64 = if (st.code64()) 0 else st.seg_base[ss];
        const lin: u64 = if (st.code64()) std.math.maxInt(u64) else 0xffff_ffff;
        for ([_]u64{ a, b }) |v| {
            sp -%= osz;
            w.add((base +% (sp & mask)) & lin, osz, v & sizeMask(osz));
        }
        return .{ .sp = sp, .mask = mask };
    }

    /// A pop for RET FAR and IRET: `osz` bytes at SP, SP moved on.
    fn popFar(self: *Cpu, sp: *u64, mask: u64, osz: u8) Fault!u64 {
        const st = &self.state;
        const v = if (osz == 8)
            try self.readLin(sp.*, 8)
        else
            try self.readLin((st.seg_base[ss] +% (sp.* & mask)) & 0xffff_ffff, osz);
        sp.* +%= osz;
        return v;
    }

    /// RET FAR (`iret` false, `addend` its immediate) and IRET, at operand
    /// size `osz`, as QEMU's helper_ret_protected (and helper_iret_real in
    /// real mode).
    fn farReturn(self: *Cpu, osz: u8, iret: bool, addend: u64) Fault!void {
        const st = &self.state;
        const real = st.cr0 & Cr0.pe == 0 or st.flags_rest & F.vm != 0;
        const mask: u64 = if (osz == 8) std.math.maxInt(u64) else if (real) 0xffff else spMask(st.seg_attr[ss]);
        var sp = st.r[4];
        const new_rip = try self.popFar(&sp, mask, osz);
        const new_cs: u16 = @truncate(try self.popFar(&sp, mask, osz));
        const new_fl = if (iret) try self.popFar(&sp, mask, osz) else 0;
        if (real) {
            sp +%= addend;
            self.setSp(sp, mask);
            st.seg_sel[cs] = new_cs;
            st.seg_base[cs] = @as(u64, new_cs) << 4;
            st.rip = new_rip;
            if (iret) {
                var m: u64 = F.tf | F.ac | F.id | F.if_ | F.iopl | F.rf | F.nt;
                if (osz == 2) m &= 0xffff;
                self.loadFlags(new_fl, m);
            }
            return;
        }
        if (iret and st.flags_rest & F.nt != 0) return self.fail(Vec.gp, 0); // task return: not modelled
        const c = self.cpl();
        const d = try self.codeDesc(new_cs);
        const rpl: u2 = @truncate(new_cs);
        if (rpl < c) return self.fail(Vec.gp, new_cs & 0xfffc);
        if (conforming(d)) {
            if (dplOf(d) > rpl) return self.fail(Vec.gp, new_cs & 0xfffc);
        } else if (dplOf(d) != rpl) return self.fail(Vec.gp, new_cs & 0xfffc);
        if (!present(d)) return self.fail(Vec.np, new_cs & 0xfffc);
        sp +%= addend;
        const cs64 = st.code64();
        if (rpl == c and !(cs64 and iret)) {
            self.setSegFromDesc(cs, new_cs, d);
            self.setSp(sp, mask);
        } else {
            // To another privilege (and IRET in 64-bit code always): SS:RSP
            // come off the stack too.
            const new_sp = try self.popFar(&sp, mask, osz);
            const new_ss: u16 = @truncate(try self.popFar(&sp, mask, osz));
            var ss_attr: u32 = 0;
            if (new_ss & 0xfffc == 0) {
                // A null SS is allowed in long mode below CPL 3.
                if (!(st.efer & EFER.lma != 0 and rpl != 3)) return self.fail(Vec.gp, 0);
                ss_attr = A.g | A.db | A.p | A.s | (@as(u32, rpl) << A.dpl_shift) | 0x200 | A.accessed;
                self.setSeg(ss, new_ss, 0, 0xffff_ffff, ss_attr);
            } else {
                if (new_ss & 3 != rpl) return self.fail(Vec.gp, new_ss & 0xfffc);
                const sd = try self.descriptor(new_ss) orelse return self.fail(Vec.gp, new_ss & 0xfffc);
                const hi: u32 = @truncate(sd >> 32);
                if (hi & A.s == 0 or hi & (1 << 11) != 0 or hi & (1 << 9) == 0) return self.fail(Vec.gp, new_ss & 0xfffc);
                if (dplOf(sd) != rpl) return self.fail(Vec.gp, new_ss & 0xfffc);
                if (!present(sd)) return self.fail(Vec.np, new_ss & 0xfffc);
                self.setSegFromDesc(ss, new_ss, sd);
                ss_attr = descAttr(sd);
            }
            self.setSegFromDesc(cs, new_cs, d);
            const nmask: u64 = if (st.code64()) std.math.maxInt(u64) else spMask(ss_attr);
            // Data segments the new privilege may not use become null --
            // at the same CPL too (a 64-bit IRET), as QEMU does.
            for ([_]usize{ es, ds, fs, gs }) |n| self.validateSeg(n, rpl);
            self.setSp(new_sp +% addend, nmask);
        }
        self.setCpl(rpl);
        st.rip = new_rip;
        if (iret) {
            // What IRET may change: by the *old* CPL.
            var m: u64 = F.tf | F.ac | F.id | F.rf | F.nt;
            if (c == 0) m |= F.iopl;
            if (c <= (st.flags_rest >> 12) & 3) m |= F.if_;
            if (osz == 2) m &= 0xffff;
            self.loadFlags(new_fl, m);
        }
    }

    /// QEMU's validate_seg: a data (or non-conforming code) segment more
    /// privileged than `c` is made unusable, its selector null (a null FS
    /// or GS keeps its base).
    fn validateSeg(self: *Cpu, n: usize, c: u2) void {
        const st = &self.state;
        if ((n == fs or n == gs) and st.seg_sel[n] & 0xfffc == 0) return;
        const attr = st.seg_attr[n];
        const dpl: u2 = @truncate(attr >> A.dpl_shift);
        const code = attr & (1 << 11) != 0;
        if ((!code or attr & (1 << 10) == 0) and dpl < c) {
            st.seg_sel[n] = 0;
            st.seg_attr[n] = attr & ~A.p;
        }
    }

    /// RFLAGS from `v`: the bits of `mask` and the arithmetic flags and DF
    /// (QEMU's cpu_load_eflags), the rest kept.
    fn loadFlags(self: *Cpu, v: u64, mask: u64) void {
        const st = &self.state;
        const old = st.rflags();
        const keep = F.arith | F.df | mask;
        st.setRflags((old & ~keep) | (v & keep));
    }

    // -- fast system calls --------------------------------------------------------

    fn flatCode(long: bool, dpl: u2) u32 {
        return A.g | A.p | A.s | (@as(u32, dpl) << A.dpl_shift) | (1 << 11) | 0x200 | A.accessed | (if (long) A.l else A.db);
    }

    fn flatData(dpl: u2) u32 {
        return A.g | A.db | A.p | A.s | (@as(u32, dpl) << A.dpl_shift) | 0x200 | A.accessed;
    }

    /// SYSCALL: #UD without EFER.SCE. In long mode RCX and R11 take RIP and
    /// RFLAGS, and RFLAGS loses FMASK's bits -- and, in QEMU 11.1, every
    /// arithmetic flag (R11 is right); CS and SS from STAR, RIP from LSTAR
    /// (CSTAR in compatibility mode).
    fn syscall(self: *Cpu, next: u64) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        if (st.efer & EFER.sce == 0) return self.fail(Vec.ud, 0);
        const sel: u16 = @truncate(s.star >> 32);
        if (st.efer & EFER.lma != 0) {
            const code64 = st.code64();
            st.r[1] = next;
            st.r[11] = st.rflags() & ~F.rf;
            st.setRflags(st.rflags() & ~(s.fmask | F.rf | F.arith));
            self.setSeg(cs, sel & 0xfffc, 0, 0xffff_ffff, flatCode(true, 0));
            self.setSeg(ss, (sel +% 8) & 0xfffc, 0, 0xffff_ffff, flatData(0));
            st.rip = if (code64) s.lstar else s.cstar;
        } else {
            st.r[1] = next & 0xffff_ffff;
            st.flags_rest &= ~(F.if_ | F.rf | F.vm);
            self.setSeg(cs, sel & 0xfffc, 0, 0xffff_ffff, flatCode(false, 0));
            self.setSeg(ss, (sel +% 8) & 0xfffc, 0, 0xffff_ffff, flatData(0));
            st.rip = s.star & 0xffff_ffff;
        }
        self.setCpl(0);
    }

    /// SYSRET (`osz` 8: to 64-bit code): CS and SS from STAR's SYSRET
    /// base, RPL 3 ORed into SS's selector as Intel (and QEMU) do.
    fn sysret(self: *Cpu, osz: u8) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        if (st.efer & EFER.sce == 0) return self.fail(Vec.ud, 0);
        if (st.cr0 & Cr0.pe == 0 or self.cpl() != 0) return self.fail(Vec.gp, 0);
        const sel: u16 = @truncate(s.star >> 48);
        if (st.efer & EFER.lma != 0) {
            self.loadFlags(st.r[11], F.tf | F.ac | F.id | F.if_ | F.iopl | F.vm | F.rf | F.nt);
            if (osz == 8) {
                self.setSeg(cs, (sel +% 16) | 3, 0, 0xffff_ffff, flatCode(true, 3));
                st.rip = st.r[1];
            } else {
                self.setSeg(cs, sel | 3, 0, 0xffff_ffff, flatCode(false, 3));
                st.rip = st.r[1] & 0xffff_ffff;
            }
        } else {
            st.flags_rest |= F.if_;
            self.setSeg(cs, sel | 3, 0, 0xffff_ffff, flatCode(false, 3));
            st.rip = st.r[1] & 0xffff_ffff;
        }
        self.setSeg(ss, (sel +% 8) | 3, 0, 0xffff_ffff, flatData(3));
        self.setCpl(3);
    }

    /// SYSENTER: #GP(0) with SYSENTER_CS zero, as QEMU (which runs it in
    /// long mode too).
    fn sysenter(self: *Cpu) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        if (st.cr0 & Cr0.pe == 0 or s.sysenter_cs == 0) return self.fail(Vec.gp, 0);
        st.flags_rest &= ~(F.vm | F.if_ | F.rf);
        const sel: u16 = @truncate(s.sysenter_cs);
        self.setSeg(cs, sel & 0xfffc, 0, 0xffff_ffff, flatCode(st.efer & EFER.lma != 0, 0));
        self.setSeg(ss, (sel +% 8) & 0xfffc, 0, 0xffff_ffff, flatData(0));
        st.r[4] = s.sysenter_esp;
        st.rip = s.sysenter_eip;
        self.setCpl(0);
    }

    fn sysexit(self: *Cpu, osz: u8) Fault!void {
        const st = &self.state;
        const s = &self.sys;
        if (st.cr0 & Cr0.pe == 0 or s.sysenter_cs == 0 or self.cpl() != 0) return self.fail(Vec.gp, 0);
        const sel: u16 = @truncate(s.sysenter_cs);
        if (osz == 8) {
            self.setSeg(cs, ((sel +% 32) & 0xfffc) | 3, 0, 0xffff_ffff, flatCode(true, 3));
            self.setSeg(ss, ((sel +% 40) & 0xfffc) | 3, 0, 0xffff_ffff, flatData(3));
            st.r[4] = st.r[1];
            st.rip = st.r[2];
        } else {
            self.setSeg(cs, ((sel +% 16) & 0xfffc) | 3, 0, 0xffff_ffff, flatCode(false, 3));
            self.setSeg(ss, ((sel +% 24) & 0xfffc) | 3, 0, 0xffff_ffff, flatData(3));
            st.r[4] = st.r[1] & 0xffff_ffff;
            st.rip = st.r[2] & 0xffff_ffff;
        }
        self.setCpl(3);
    }

    // -- helpers ---------------------------------------------------------------

    fn from(ctx: ?*anyopaque) *Cpu {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
        self.stop = s;
        return interp.HelperError.Stop;
    }

    fn logFault(self: *Cpu, what: []const u8, at: u64) void {
        if (self.cfg.fault_log) |w| {
            w.print("fault: {s} at pc=0x{x:0>16}\n", .{ what, at }) catch {};
            w.flush() catch {};
        }
    }

    const vec_names = [_][]const u8{
        "#DE divide error", "#DB debug",           "NMI",                "#BP breakpoint",
        "#OF overflow",     "#BR bound",           "#UD invalid opcode", "#NM no FPU",
        "#DF double fault", "coprocessor overrun", "#TS invalid TSS",    "#NP not present",
        "#SS stack fault",  "#GP protection",      "#PF page fault",     "reserved",
        "#MF x87 error",    "#AC alignment check", "#MC machine check",  "#XM SIMD error",
    };

    /// The RIP of linear `at` in the current code segment.
    fn ripAt(self: *const Cpu, at: u64) u64 {
        return (at -% self.state.seg_base[cs]) & self.linMask();
    }

    /// Raise exception `vec` (a `kind`) from the instruction at linear
    /// `at`, whose successor is linear `next`: delivered (the helper ends
    /// the block, redirected) or, on a triple fault, the run's end.
    fn raise(self: *Cpu, vec: u8, err: u32, kind: Kind, at: u64, next: u64) interp.HelperError {
        if (vec == Vec.not_implemented) {
            self.logFault("instruction not implemented", at);
            return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = self.firstBytes(at) } });
        }
        self.logFault(if (vec < vec_names.len) vec_names[vec] else "interrupt", at);
        if (self.cfg.stop_on_fault and kind == .fault) {
            return switch (vec) {
                Vec.ud => self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = self.firstBytes(at) } }),
                else => self.stopWith(.{ .lockup = at }),
            };
        }
        if (!self.raiseEvent(vec, err, kind, self.ripAt(at), self.ripAt(next), at)) {
            self.logFault("triple fault: shutdown", at);
            return self.stopWith(.{ .lockup = at });
        }
        self.redirect = true;
        return interp.HelperError.Stop;
    }

    /// What a helper's work raised (`pending`), as a fault of the
    /// instruction at `at`.
    fn raisePending(self: *Cpu, at: u64) interp.HelperError {
        self.exc_timed = false;
        return self.raise(self.pending.vec, self.pending.err, .fault, at, at);
    }

    /// The first four bytes at `at`, for a stop's report.
    fn firstBytes(self: *Cpu, at: u64) u32 {
        var buf: [4]u8 = @splat(0);
        for (0..4) |i| {
            buf[i] = @truncate(self.space.fetch(at + i, 1, .little) catch break);
        }
        return std.mem.readInt(u32, &buf, .little);
    }

    fn hException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const code: u32 = @truncate(args[1]);
        const vec: u8 = @truncate(code);
        if (vec == Vec.ud and args[3] == args[0] and self.cfg.stop_on_fault) {
            // A decode-time #UD: the bytes came with it.
            self.logFault(vec_names[Vec.ud], args[0]);
            return self.stopWith(.{ .undefined_instruction = .{ .pc = args[0], .insn = @truncate(args[2]) } });
        }
        const kind: Kind = if (code & Vec.soft != 0) .soft else if (code & Vec.trap != 0) .trap else .fault;
        // What the lifter raises QEMU raises at translation, without
        // rewinding icount: the instruction takes its time.
        self.exc_timed = true;
        // INT1 leaves DR6 alone, as QEMU does (TF's #DB sets BS itself).
        const err: u32 = if (vec == Vec.ud and kind == .fault) 0 else @truncate(args[2]);
        return self.raise(vec, err, kind, args[0], args[3]);
    }

    fn hCpuid(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        const r = &self.state.r;
        const v = cpuid(@truncate(r[0]), @truncate(r[1]));
        r[0] = v[0];
        r[3] = v[1];
        r[1] = v[2];
        r[2] = v[3];
        return 0;
    }

    /// (pc, next): RDTSC; #GP at CPL > 0 under CR4.TSD.
    fn hRdtsc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        if (self.sys.cr4 & Cr4.tsd != 0 and self.cpl() != 0) return self.raise(Vec.gp, 0, .fault, args[0], args[0]);
        self.syncClock();
        const t = self.tsc();
        self.state.r[0] = t & 0xffff_ffff;
        self.state.r[2] = t >> 32;
        return 0;
    }

    fn hRdmsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        const n: u32 = @truncate(self.state.r[1]);
        if (n == Msr.tsc) self.syncClock();
        const v = self.rdmsr(n);
        self.state.r[0] = v & 0xffff_ffff;
        self.state.r[2] = v >> 32;
        return 0;
    }

    fn hWrmsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
        const r = &self.state.r;
        const n: u32 = @truncate(r[1]);
        if (n == Msr.tsc) self.syncClock();
        self.wrmsr(n, (r[2] << 32) | (r[0] & 0xffff_ffff));
        return 0;
    }

    /// (pc, cr | write << 4 | lmsw << 5, value) -> value: MOV from and to
    /// CRn, and LMSW (CR0's low four bits; PE cannot be cleared by it).
    fn hMovCr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const n: u32 = @truncate(args[1] & 15);
        var v = args[2];
        const s = &self.sys;
        const st = &self.state;
        if (args[1] & 16 == 0) return switch (n) {
            0 => st.cr0,
            2 => s.cr2,
            3 => s.cr3,
            4 => s.cr4,
            else => 0,
        };
        if (args[1] & 32 != 0) v = (st.cr0 & ~@as(u64, 0xe)) | (v & 0xf);
        switch (n) {
            0 => {
                // ET is hardwired; PG needs PE; LMA follows LME once paging
                // is on (with PAE, or the write is ignored, as QEMU does).
                var nv = (v & 0xffff_ffff) | 0x10;
                nv &= 0xe005_003f;
                if (nv & Cr0.pg != 0 and nv & Cr0.pe == 0) return self.raise(Vec.gp, 0, .fault, args[0], args[0]);
                const was_pg = st.cr0 & Cr0.pg != 0;
                if (!was_pg and nv & Cr0.pg != 0 and st.efer & EFER.lme != 0) {
                    if (s.cr4 & Cr4.pae == 0) return 0;
                    st.efer |= EFER.lma;
                } else if (was_pg and nv & Cr0.pg == 0 and st.efer & EFER.lma != 0) {
                    if (st.code64()) return self.raise(Vec.gp, 0, .fault, args[0], args[0]);
                    st.efer &= ~EFER.lma;
                }
                st.cr0 = nv;
            },
            2 => s.cr2 = v,
            3 => s.cr3 = if (st.efer & EFER.lma != 0) v else v & 0xffff_ffff,
            4 => {
                if (st.efer & EFER.lma != 0 and v & Cr4.pae == 0) return self.raise(Vec.gp, 0, .fault, args[0], args[0]);
                s.cr4 = v;
            },
            else => {},
        }
        self.mappingChanged();
        return 0;
    }

    /// DIV and IDIV. #DE for a zero divisor or a quotient that does not
    /// fit; the flags are left alone (QEMU's helpers do not touch them).
    fn hDiv(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const sz: u7 = @intCast(args[1] & 15);
        const signed = args[1] & 16 != 0;
        const bits: u8 = @as(u8, sz) * 8;
        const r = &self.state.r;
        const mask: u128 = (@as(u128, 1) << @intCast(bits)) - 1;
        const d: u128 = args[2] & @as(u64, @truncate(mask));
        if (d == 0) return self.raise(Vec.de, 0, .fault, at, at);
        // The dividend: AX for a byte, else rDX:rAX.
        const n: u128 = if (sz == 1)
            r[0] & 0xffff
        else
            ((@as(u128, r[2]) & mask) << @intCast(bits)) | (@as(u128, r[0]) & mask);
        var q: u128 = undefined;
        var rem: u128 = undefined;
        if (signed) {
            const sh: u8 = 128 - 2 * bits;
            const sn: i128 = @as(i128, @bitCast(n << @intCast(sh))) >> @intCast(sh);
            const dsh: u8 = 128 - bits;
            const sd: i128 = @as(i128, @bitCast(d << @intCast(dsh))) >> @intCast(dsh);
            // The one quotient i128 cannot hold overflows any size too.
            if (sd == -1 and sn == std.math.minInt(i128)) return self.raise(Vec.de, 0, .fault, at, at);
            const sq = @divTrunc(sn, sd);
            const sr = @rem(sn, sd);
            const lim: i128 = @as(i128, 1) << @intCast(bits - 1);
            if (sq >= lim or sq < -lim) return self.raise(Vec.de, 0, .fault, at, at);
            q = @as(u128, @bitCast(sq)) & mask;
            rem = @as(u128, @bitCast(sr)) & mask;
        } else {
            q = n / d;
            rem = n % d;
            if (q > mask) return self.raise(Vec.de, 0, .fault, at, at);
        }
        const q64: u64 = @truncate(q);
        const r64: u64 = @truncate(rem);
        switch (sz) {
            1 => r[0] = (r[0] & ~@as(u64, 0xffff)) | q64 | (r64 << 8),
            2 => {
                r[0] = (r[0] & ~@as(u64, 0xffff)) | q64;
                r[2] = (r[2] & ~@as(u64, 0xffff)) | r64;
            },
            else => {
                r[0] = q64;
                r[2] = r64;
            },
        }
        return 0;
    }

    fn hHlt(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        // With interrupts off nothing can wake it: the run ends at the HLT,
        // which does not retire (QEMU logs no line for it).
        if (self.state.flags_rest & F.if_ == 0) return self.stopWith(.{ .wfi = args[0] });
        self.syncClock();
        self.sleeping = true;
        self.sleep_pc = args[0];
        self.sleep_at = self.last_retired + 1;
        self.sys.shadow = 0;
        return 0;
    }

    fn hLoadSeg(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        self.loadSeg(@intCast(args[1] & 7), @truncate(args[2])) catch return self.raisePending(args[0]);
        return 0;
    }

    /// (pc, op | osize << 8 | selector << 16, value, next): the far
    /// transfers and fast system calls (`lift.Ctl`). They set CS and RIP
    /// themselves; the block ends after.
    fn hControl(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const op: u8 = @truncate(args[1]);
        const osz: u8 = @truncate(args[1] >> 8);
        const sel: u16 = @truncate(args[1] >> 16);
        const v = args[2];
        const next_rip = self.ripAt(args[3]);
        const st = &self.state;
        const r = switch (op) {
            lift.Ctl.jmp_far => self.farJump(sel, v),
            lift.Ctl.call_far => self.farCall(sel, v, osz, next_rip),
            lift.Ctl.ret_far => self.farReturn(osz, false, v),
            lift.Ctl.iret => self.farReturn(osz, true, 0),
            lift.Ctl.syscall => self.syscall(next_rip),
            lift.Ctl.sysret => self.sysret(osz),
            lift.Ctl.sysenter => self.sysenter(),
            lift.Ctl.sysexit => self.sysexit(osz),
            lift.Ctl.swapgs => blk: {
                if (self.cpl() != 0) break :blk self.fail(Vec.gp, 0);
                const t = st.seg_base[gs];
                st.seg_base[gs] = self.sys.kernel_gs_base;
                self.sys.kernel_gs_base = t;
                break :blk {};
            },
            lift.Ctl.inhibit => {
                self.syncClock();
                self.sys.shadow = @intFromBool(v != 0);
                self.shadow_at = self.last_retired + 1;
                return 0;
            },
            lift.Ctl.single_step => {
                // TF was set when the instruction began: #DB after it, at
                // the RIP it left.
                self.sys.dr6 |= 0x4000;
                self.exc_timed = true; // the instruction completed
                return self.raise(Vec.db, 0, .trap, at, (st.seg_base[cs] +% st.rip) & self.linMask());
            },
            else => unreachable,
        };
        r catch return self.raisePending(at);
        return 0;
    }

    /// (pc, op, imm): the BCD instructions on AL/AH and the flags, as
    /// QEMU's helpers compute them (`lift.Bcd`).
    fn hBcd(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const st = &self.state;
        const r = &st.r[0];
        var al: u8 = @truncate(r.*);
        var ah: u8 = @truncate(r.* >> 8);
        const af = st.af & 1 != 0;
        const cf = st.cf & 1 != 0;
        var ncf = false;
        var naf = false;
        switch (args[1]) {
            lift.Bcd.daa => {
                const old = al;
                if ((al & 0xf) > 9 or af) {
                    al +%= 6;
                    naf = true;
                }
                if (old > 0x99 or cf) {
                    al +%= 0x60;
                    ncf = true;
                }
                r.* = (r.* & ~@as(u64, 0xff)) | al;
                self.bcdFlags(al, ncf, naf);
            },
            lift.Bcd.das => {
                const old = al;
                if ((al & 0xf) > 9 or af) {
                    naf = true;
                    if (al < 6 or cf) ncf = true;
                    al -%= 6;
                }
                if (old > 0x99 or cf) {
                    al -%= 0x60;
                    ncf = true;
                }
                r.* = (r.* & ~@as(u64, 0xff)) | al;
                self.bcdFlags(al, ncf, naf);
            },
            lift.Bcd.aaa, lift.Bcd.aas => {
                // CF and AF only; the other flags stay.
                const add = args[1] == lift.Bcd.aaa;
                if ((al & 0xf) > 9 or af) {
                    if (add) {
                        ah = ah +% 1 +% @intFromBool(al > 0xf9);
                        al = (al +% 6) & 0xf;
                    } else {
                        ah = ah -% 1 -% @intFromBool(al < 6);
                        al = (al -% 6) & 0xf;
                    }
                    ncf = true;
                    naf = true;
                } else al &= 0xf;
                r.* = (r.* & ~@as(u64, 0xffff)) | @as(u64, ah) << 8 | al;
                st.cf = @intFromBool(ncf);
                st.af = @intFromBool(naf);
            },
            lift.Bcd.aam => {
                const base: u8 = @truncate(args[2]);
                if (base == 0) return self.raise(Vec.de, 0, .fault, args[0], args[0]);
                ah = al / base;
                al = al % base;
                r.* = (r.* & ~@as(u64, 0xffff)) | @as(u64, ah) << 8 | al;
                self.bcdFlags(al, false, false);
            },
            lift.Bcd.aad => {
                const base: u8 = @truncate(args[2]);
                al = al +% ah *% base;
                r.* = (r.* & ~@as(u64, 0xffff)) | al;
                self.bcdFlags(al, false, false);
            },
            else => unreachable,
        }
        return 0;
    }

    /// ZF, SF and PF of `v`; CF and AF as given; OF clear.
    fn bcdFlags(self: *Cpu, v: u8, cf: bool, af: bool) void {
        const st = &self.state;
        st.zf = @intFromBool(v == 0);
        st.sf = v >> 7;
        st.pf = v;
        st.cf = @intFromBool(cf);
        st.af = @intFromBool(af);
        st.of = 0;
    }

    fn hSys(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const s = &self.sys;
        const a = args[1];
        const b = args[2];
        switch (args[0]) {
            lift.Sys.lgdt => {
                s.gdtr_base = a;
                s.gdtr_limit = @truncate(b & 0xffff);
            },
            lift.Sys.lidt => {
                s.idtr_base = a;
                s.idtr_limit = @truncate(b & 0xffff);
            },
            lift.Sys.sgdt_base => return s.gdtr_base,
            lift.Sys.sgdt_limit => return s.gdtr_limit,
            lift.Sys.sidt_base => return s.idtr_base,
            lift.Sys.sidt_limit => return s.idtr_limit,
            lift.Sys.str => return s.tr.sel,
            lift.Sys.sldt => return s.ldtr.sel,
            lift.Sys.smsw => return self.state.cr0 & 0xffff_ffff,
            lift.Sys.clts => self.state.cr0 &= ~@as(u64, 8),
            lift.Sys.invlpg => self.mappingChanged(),
            lift.Sys.ltr, lift.Sys.lldt => self.loadSysSeg(args[0] == lift.Sys.ltr, @truncate(a)) catch return self.raisePending(b),
            lift.Sys.dr_read...lift.Sys.dr_read + 7, lift.Sys.dr_write...lift.Sys.dr_write + 7 => {
                // (op + n, pc, value); DR4 and DR5 are DR6 and DR7 unless
                // CR4.DE (then #UD).
                const write = args[0] >= lift.Sys.dr_write;
                var n: u8 = @truncate(args[0] & 7);
                if (n == 4 or n == 5) {
                    if (s.cr4 & Cr4.de != 0) return self.raise(Vec.ud, 0, .fault, a, a);
                    n += 2;
                }
                if (!write) return switch (n) {
                    6 => s.dr6,
                    7 => s.dr7,
                    else => s.dr[n],
                };
                // DR6 and DR7's upper halves are reserved: #GP(0).
                if (n >= 6 and b >> 32 != 0) return self.raise(Vec.gp, 0, .fault, a, a);
                switch (n) {
                    6 => s.dr6 = (b & 0xffff_ffff) | 0xffff_0ff0,
                    7 => s.dr7 = (b & 0xffff_ffff) | 0x400,
                    else => s.dr[n] = b,
                }
            },
            else => {
                const n = args[0] -% lift.Sys.sel_base;
                if (n < 6) return self.state.seg_sel[@intCast(n)];
            },
        }
        return 0;
    }

    /// LTR and LLDT: a system descriptor (16 bytes in long mode) from the
    /// GDT; LTR marks the TSS busy.
    fn loadSysSeg(self: *Cpu, ltr: bool, sel: u16) Fault!void {
        const s = &self.sys;
        if (sel & ~@as(u16, 3) == 0) {
            if (ltr) return self.fail(Vec.gp, 0);
            // QEMU's helper_lldt: base and limit 0, the attributes kept.
            s.ldtr = .{ .sel = sel, .limit = 0, .attr = s.ldtr.attr };
            return;
        }
        if (sel & 4 != 0) return self.fail(Vec.gp, sel & 0xfffc);
        const long = self.state.efer & EFER.lma != 0;
        const off: u64 = sel & 0xfff8;
        if (off + @as(u64, if (long) 15 else 7) > s.gdtr_limit) return self.fail(Vec.gp, sel & 0xfffc);
        const lo = try self.readLin(s.gdtr_base + off, 8);
        const hi_base: u64 = if (long) (try self.readLin(s.gdtr_base + off + 8, 4)) << 32 else 0;
        const typ = (lo >> 40) & 0x1f;
        if (ltr and typ != 1 and typ != 9) return self.fail(Vec.gp, sel & 0xfffc);
        if (!ltr and typ != 2) return self.fail(Vec.gp, sel & 0xfffc);
        if (!present(lo)) return self.fail(Vec.np, sel & 0xfffc);
        const d = if (ltr) lo | (@as(u64, 2) << 40) else lo;
        if (ltr) {
            var w: Writes = .{};
            w.add(s.gdtr_base + off + 4, 4, d >> 32);
            try self.commit(&w);
        }
        const seg: Seg = .{ .sel = sel, .base = descBase(d) | hi_base, .limit = descLimit(d), .attr = descAttr(d) };
        if (ltr) s.tr = seg else s.ldtr = seg;
    }

    fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = ctx;
        _ = args;
        return 0;
    }

    fn hSse(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return simd.exec(&self.state, @enumFromInt(args[0]), @truncate(args[1]), @truncate(args[2]), args[3]);
    }

    fn hX87(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        return x87.exec(&self.state, @bitCast(args[0]), args[1], args[2]);
    }

    /// (pc, op | data32 << 8, address, next): the FPU's state in memory,
    /// and FWAIT.
    fn hFpu(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const at = args[0];
        const op = args[1] & 0xff;
        const data32 = args[1] & 0x100 != 0;
        const va = args[2];
        const st = &self.state;
        const Fpu = vec_lift.Fpu;
        switch (op) {
            Fpu.fwait => {
                if (st.fpus & x87.SE != 0 and st.cr0 & Cr0.ne != 0) return self.raise(16, 0, .fault, at, at);
                return 0;
            },
            Fpu.fxsave, Fpu.fxrstor => {
                if (va & 0xf != 0) return self.raise(Vec.gp, 0, .fault, at, at);
                var buf: [512]u8 = undefined;
                const save = op == Fpu.fxsave;
                const pages = self.blockPages(va, buf.len, if (save) .write else .read) catch return self.raisePending(at);
                self.blockCopy(pages, va, &buf, false);
                const sse = self.sys.cr4 & Cr4.osfxsr != 0;
                const nx: usize = if (st.code64()) 16 else 8;
                if (save) {
                    fpuEnvFx(st, &buf, sse, nx);
                    self.blockCopy(pages, va, &buf, true);
                } else fpuLoadFx(st, &buf, sse, nx);
            },
            Fpu.fnstenv, Fpu.fldenv, Fpu.fnsave, Fpu.frstor => {
                const env_len: usize = if (data32) 28 else 14;
                const full = op == Fpu.fnsave or op == Fpu.frstor;
                const len = env_len + if (full) @as(usize, 80) else 0;
                var buf: [108]u8 = @splat(0);
                // QEMU's FLDENV prepares its access as a store.
                const kind: emu.space.AccessKind = if (op == Fpu.frstor) .read else .write;
                const pages = self.blockPages(va, len, kind) catch return self.raisePending(at);
                if (op == Fpu.fnstenv or op == Fpu.fnsave) {
                    fpuStoreEnv(st, buf[0..len], data32);
                    self.blockCopy(pages, va, buf[0..len], true);
                    if (op == Fpu.fnsave) x87.fninit(st);
                } else {
                    self.blockCopy(pages, va, buf[0..len], false);
                    fpuLoadEnv(st, buf[0..len], data32);
                }
            },
            else => {},
        }
        return 0;
    }

    /// The physical pages under [va, va + len) (at most two), translated
    /// for `kind` before anything is read or written.
    fn blockPages(self: *Cpu, va: u64, len: usize, kind: emu.space.AccessKind) Fault![2]u64 {
        const first: u64 = 0x1000 - (va & 0xfff);
        const p0 = try self.xlate(va, kind, self.cpl() == 3);
        const p1 = if (len > first) try self.xlate(va +% first, kind, self.cpl() == 3) else 0;
        return .{ p0, p1 };
    }

    fn blockCopy(self: *Cpu, pages: [2]u64, va: u64, buf: []u8, write: bool) void {
        const first: usize = @intCast(@min(buf.len, 0x1000 - (va & 0xfff)));
        const parts = [2][]u8{ buf[0..first], buf[first..] };
        for (parts, pages) |part, pa| {
            if (part.len == 0) continue;
            if (write) {
                self.space.writeBytesHooked(pa, part) catch {};
            } else self.space.readBytes(pa, part) catch @memset(part, 0);
        }
    }

    const helper_table = blk: {
        const impl = .{
            .exception = hException,
            .cpuid = hCpuid,
            .rdtsc = hRdtsc,
            .rdmsr = hRdmsr,
            .wrmsr = hWrmsr,
            .mov_cr = hMovCr,
            .div = hDiv,
            .hlt = hHlt,
            .load_seg = hLoadSeg,
            .sys = hSys,
            .control = hControl,
            .bcd = hBcd,
            .clock_sync = hClockSync,
            .sse = hSse,
            .x87 = hX87,
            .fpu = hFpu,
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

fn put16(b: []u8, at: usize, v: u64) void {
    std.mem.writeInt(u16, b[at..][0..2], @truncate(v), .little);
}
fn put32(b: []u8, at: usize, v: u64) void {
    std.mem.writeInt(u32, b[at..][0..4], @truncate(v), .little);
}
fn put64(b: []u8, at: usize, v: u64) void {
    std.mem.writeInt(u64, b[at..][0..8], v, .little);
}
fn get16(b: []const u8, at: usize) u16 {
    return std.mem.readInt(u16, b[at..][0..2], .little);
}
fn get32(b: []const u8, at: usize) u32 {
    return std.mem.readInt(u32, b[at..][0..4], .little);
}
fn get64(b: []const u8, at: usize) u64 {
    return std.mem.readInt(u64, b[at..][0..8], .little);
}

/// FXSAVE into the 512 bytes that were there (QEMU's do_fxsave): FOP,
/// the high six bytes of each x87 slot and 416-511 keep what they held,
/// FIP and FDP are zeros, MXCSR_MASK is 0000ffff; MXCSR and the XMM
/// registers only under CR4.OSFXSR.
fn fpuEnvFx(st: *const State, b: *[512]u8, sse: bool, nx: usize) void {
    var tags: u16 = 0;
    for (st.fptags, 0..) |t, i| tags |= @as(u16, t & 1) << @intCast(i);
    put16(b, 0, st.fpuc);
    put16(b, 2, st.fsw());
    put16(b, 4, tags ^ 0xff);
    put64(b, 8, 0);
    put64(b, 16, 0);
    for (0..8) |i| {
        const v = x87.st(st, @intCast(i));
        put64(b, 32 + 16 * i, @truncate(v));
        put16(b, 40 + 16 * i, @truncate(v >> 64));
    }
    if (!sse) return;
    put32(b, 24, st.mxcsr);
    put32(b, 28, 0xffff);
    for (0..nx) |i| {
        put64(b, 160 + 16 * i, st.xmm[2 * i]);
        put64(b, 168 + 16 * i, st.xmm[2 * i + 1]);
    }
}

fn fpuLoadFx(st: *State, b: *const [512]u8, sse: bool, nx: usize) void {
    st.fpuc = get16(b, 0);
    x87.setFsw(st, get16(b, 2));
    const tags = get16(b, 4) ^ 0xff;
    for (&st.fptags, 0..) |*t, i| t.* = @truncate((tags >> @intCast(i)) & 1);
    for (0..8) |i| x87.setSt(st, @intCast(i), (@as(u80, get16(b, 40 + 16 * i)) << 64) | get64(b, 32 + 16 * i));
    if (!sse) return;
    st.mxcsr = get32(b, 24);
    for (0..nx) |i| {
        st.xmm[2 * i] = get64(b, 160 + 16 * i);
        st.xmm[2 * i + 1] = get64(b, 168 + 16 * i);
    }
}

/// FNSTENV (and FNSAVE's first part, then the registers), as QEMU's
/// do_fstenv: FIP, FCS, FDP and FDS as it keeps them (FOP never).
fn fpuStoreEnv(st: *const State, b: []u8, data32: bool) void {
    const words = [_]u64{ st.fpuc, st.fsw(), x87.fullTags(st), st.fpip, st.fpcs, st.fpdp, st.fpds };
    for (words, 0..) |w, i| {
        if (data32) put32(b, 4 * i, w) else put16(b, 2 * i, w);
    }
    if (b.len < 80) return;
    const base: usize = if (data32) 28 else 14;
    for (0..8) |i| {
        const v = x87.st(st, @intCast(i));
        put64(b, base + 10 * i, @truncate(v));
        put16(b, base + 10 * i + 8, @truncate(v >> 64));
    }
}

fn fpuLoadEnv(st: *State, b: []const u8, data32: bool) void {
    const step: usize = if (data32) 4 else 2;
    st.fpuc = get16(b, 0);
    x87.setFsw(st, get16(b, step));
    var tags = get16(b, 2 * step);
    for (&st.fptags) |*t| {
        t.* = @intFromBool(tags & 3 == 3);
        tags >>= 2;
    }
    if (b.len < 80) return;
    const base: usize = 7 * step;
    for (0..8) |i| x87.setSt(st, @intCast(i), (@as(u80, get16(b, base + 10 * i + 8)) << 64) | get64(b, base + 10 * i));
}

fn sizeMask(sz: u8) u64 {
    return if (sz >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(sz * 8)) - 1;
}

test "CPUID answers as QEMU 11's qemu64 less SVM" {
    // Values from QEMU itself (a probe image under oracle_x86.py's command
    // line).
    const t = std.testing;
    try t.expectEqual([4]u32{ 0xd, 0x6874_7541, 0x444d_4163, 0x6974_6e65 }, Cpu.cpuid(0, 0));
    try t.expectEqual([4]u32{ 0x0006_0fb1, 0x800, 0x8000_2001, 0x078b_fbfd }, Cpu.cpuid(1, 0));
    try t.expectEqual([4]u32{ 0, 0, 3, 0 }, Cpu.cpuid(5, 0));
    try t.expectEqual([4]u32{ 0, 1, 0x201, 0 }, Cpu.cpuid(0xb, 1));
    try t.expectEqual([4]u32{ 0, 0, 2, 0 }, Cpu.cpuid(0xb, 2));
    try t.expectEqual([4]u32{ 0, 0, 0, 0 }, Cpu.cpuid(0x13, 0));
    try t.expectEqual([4]u32{ 0x0006_0fb1, 0, 1, 0x2193_fbfd }, Cpu.cpuid(0x8000_0001, 0));
    try t.expectEqual([4]u32{ 0, 0, 0, 0 }, Cpu.cpuid(0x8000_0013, 0));
}

test "the TSC MSR reads 0 and ignores writes, as QEMU's TCG; RDTSC counts on" {
    var space = AddressSpace.init(std.testing.allocator);
    defer space.deinit();
    const c = try Cpu.create(std.testing.allocator, &space, .{ .tsc_boot = 24 });
    defer c.destroy(std.testing.allocator);
    _ = c.reset();
    c.last_retired = 10;
    c.wrmsr(Cpu.Msr.tsc, 1000);
    try std.testing.expectEqual(@as(u64, 0), c.rdmsr(Cpu.Msr.tsc));
    try std.testing.expectEqual(@as(u64, 35), c.tsc());
    try std.testing.expectEqual(@as(u64, 0x508), c.rdmsr(Cpu.Msr.mtrrcap));
    try std.testing.expectEqual(~@as(u64, 0), c.rdmsr(Cpu.Msr.mc0_ctl + 36));
    try std.testing.expectEqual(@as(u64, 0), c.rdmsr(Cpu.Msr.mc0_ctl + 40));
}

test "random code runs to a stop without a panic" {
    // Guest-controlled input end to end: random bytes in flat long mode,
    // lifted, optimised (blocks run often enough) and run by the engine,
    // helpers included. A Debug build checks every cast.
    const t = std.testing;
    var prng = std.Random.DefaultPrng.init(0x86_3);
    const rnd = prng.random();
    var n: u32 = 0;
    while (n < 300) : (n += 1) {
        var space = AddressSpace.init(t.allocator);
        defer space.deinit();
        try space.addRam("ram", 0, 0x10000);
        try @import("gen/tests.zig").identityMap(&space);
        var code: [4096]u8 = undefined;
        rnd.bytes(&code);
        try space.writeBytes(0x1000, &code);
        var e = @import("gen/tests.zig").longMode(0x1000);
        for (&e.r) |*r| r.* = if (rnd.boolean()) rnd.int(u64) else rnd.uintLessThan(u64, 0x10000);
        e.r[4] = 0x8000;
        e.rflags = 2 | (rnd.int(u64) & 0x8d5);
        const c = try Cpu.create(t.allocator, &space, .{ .entry = e });
        defer c.destroy(t.allocator);
        _ = c.reset();
        var eng = emu.engine.Engine(Cpu).init(t.allocator, c, &space);
        defer eng.deinit();
        _ = try eng.run(2000);
    }
}

test "real mode: INT through the IVT and IRET back" {
    const t = std.testing;
    var space = AddressSpace.init(t.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x10000);
    // mov ax, 1; int 0x21; hlt -- the handler: inc ax; iret.
    try space.writeBytes(0x1000, &.{ 0xb8, 0x01, 0x00, 0xcd, 0x21, 0xf4 });
    try space.writeBytes(0x2000, &.{ 0x40, 0xcf });
    try space.writeBytes(0x21 * 4, &.{ 0x00, 0x20, 0x00, 0x00 });
    var e = Entry.reset;
    e.segs[cs] = .{ .attr = 0x9b00 };
    e.rip = 0x1000;
    e.r[4] = 0x8000;
    const c = try Cpu.create(t.allocator, &space, .{ .entry = e });
    defer c.destroy(t.allocator);
    _ = c.reset();
    var eng = emu.engine.Engine(Cpu).init(t.allocator, c, &space);
    defer eng.deinit();
    const stop = try eng.run(100);
    try t.expectEqual(Stop{ .wfi = 0x1005 }, stop);
    try t.expectEqual(@as(u64, 2), c.state.r[0] & 0xffff);
    try t.expectEqual(@as(u64, 0x8000), c.state.r[4]);
}

test "long mode: a #PF is delivered with its error code and CR2" {
    const t = std.testing;
    var space = AddressSpace.init(t.allocator);
    defer space.deinit();
    try space.addRam("ram", 0, 0x10000);
    const tests = @import("gen/tests.zig");
    try tests.identityMap(&space);
    // A 4 KiB page table for the first 2 MiB with page 5 not present.
    var q: [8]u8 = undefined;
    std.mem.writeInt(u64, &q, 0xb000 | 0x27, .little);
    try space.writeBytes(tests.TABLES + 0x2000, &q);
    for (0..16) |i| {
        std.mem.writeInt(u64, &q, if (i == 5) 0 else (@as(u64, i) << 12) | 0x67, .little);
        try space.writeBytes(0xb000 + i * 8, &q);
    }
    // mov rax, [0x5008]; hlt -- the handler: hlt.
    try space.writeBytes(0x1000, &.{ 0x48, 0x8b, 0x04, 0x25, 0x08, 0x50, 0x00, 0x00, 0xf4 });
    try space.writeBytes(0x3000, &.{0xf4});
    // The IDT at 0x4000, vector 14: an interrupt gate to 0x18:0x3000. The
    // GDT at 0x4800: 0x18, 64-bit code.
    std.mem.writeInt(u64, &q, 0x3000 | (0x18 << 16) | (@as(u64, 0x8e) << 40), .little);
    try space.writeBytes(0x4000 + 14 * 16, &q);
    std.mem.writeInt(u64, &q, 0x00af_9b00_0000_ffff, .little);
    try space.writeBytes(0x4800 + 0x18, &q);
    var e = tests.longMode(0x1000);
    e.r[4] = 0x8000;
    e.idtr = .{ .base = 0x4000, .limit = 0xfff };
    e.gdtr = .{ .base = 0x4800, .limit = 0x1f };
    const c = try Cpu.create(t.allocator, &space, .{ .entry = e });
    defer c.destroy(t.allocator);
    _ = c.reset();
    var eng = emu.engine.Engine(Cpu).init(t.allocator, c, &space);
    defer eng.deinit();
    const stop = try eng.run(100);
    try t.expectEqual(Stop{ .wfi = 0x3000 }, stop);
    try t.expectEqual(@as(u64, 0x5008), c.sys.cr2);
    // Error code 0 (not present, read, supervisor), then RIP, CS, RFLAGS
    // (RF set: a fault), RSP, SS.
    var frame: [48]u8 = undefined;
    try space.readBytes(0x8000 - 48, &frame);
    const w = struct {
        fn at(b: []const u8, i: usize) u64 {
            return std.mem.readInt(u64, b[i * 8 ..][0..8], .little);
        }
    };
    try t.expectEqual(@as(u64, 0), w.at(&frame, 0));
    try t.expectEqual(@as(u64, 0x1000), w.at(&frame, 1));
    try t.expectEqual(@as(u64, 0x18), w.at(&frame, 2));
    try t.expectEqual(@as(u64, 0x10002), w.at(&frame, 3));
    try t.expectEqual(@as(u64, 0x8000), w.at(&frame, 4));
}

/// A long-mode machine for the system tests: RAM at 0, identity paging,
/// code at 0x1000, RSP 0x8000, an IDT at 0x4000 whose 32 exception gates
/// go to a HLT at 0x3000, a GDT at 0x4800: 0x10 flat data, 0x18 64-bit
/// code, 0x20 and 0x28 their DPL 3 twins, 0x50 32-bit code with a 4 KiB
/// limit; and a TSS at 0x5000 whose RSP0 is 0x9000.
const SysTest = struct {
    space: AddressSpace,
    cpu: *Cpu,
    stop: Stop = undefined,

    fn run(code: []const u8, setup: ?*const fn (*Entry) void) !*SysTest {
        const t = std.testing;
        const tests = @import("gen/tests.zig");
        const self = try t.allocator.create(SysTest);
        self.space = AddressSpace.init(t.allocator);
        try self.space.addRam("ram", 0, 0x20000);
        try tests.identityMap(&self.space);
        try self.space.writeBytes(0x1000, code);
        try self.space.writeBytes(0x3000, &.{0xf4});
        var q: [8]u8 = undefined;
        std.mem.writeInt(u64, &q, 0x9000, .little);
        try self.space.writeBytes(0x5004, &q);
        for (0..32) |v| {
            std.mem.writeInt(u64, &q, 0x3000 | (0x18 << 16) | (@as(u64, 0x8e) << 40), .little);
            try self.space.writeBytes(0x4000 + v * 16, &q);
        }
        const gdt = [_]struct { sel: u64, d: u64 }{
            .{ .sel = 0x10, .d = 0x00cf_9300_0000_ffff },
            .{ .sel = 0x18, .d = 0x00af_9b00_0000_ffff },
            .{ .sel = 0x50, .d = 0x0040_9b00_0000_0fff },
            .{ .sel = 0x20, .d = 0x00cf_f300_0000_ffff },
            .{ .sel = 0x28, .d = 0x00af_fb00_0000_ffff },
        };
        for (gdt) |g| {
            std.mem.writeInt(u64, &q, g.d, .little);
            try self.space.writeBytes(0x4800 + g.sel, &q);
        }
        var e = tests.longMode(0x1000);
        e.r[4] = 0x8000;
        e.idtr = .{ .base = 0x4000, .limit = 0xfff };
        e.gdtr = .{ .base = 0x4800, .limit = 0xff };
        e.tr = .{ .sel = 0x40, .base = 0x5000, .limit = 0x67, .attr = 0x8b00 };
        if (setup) |f| f(&e);
        self.cpu = try Cpu.create(t.allocator, &self.space, .{ .entry = e });
        _ = self.cpu.reset();
        var eng = emu.engine.Engine(Cpu).init(t.allocator, self.cpu, &self.space);
        defer eng.deinit();
        self.stop = try eng.run(200);
        return self;
    }

    fn deinit(self: *SysTest) void {
        self.cpu.destroy(std.testing.allocator);
        self.space.deinit();
        std.testing.allocator.destroy(self);
    }

    /// The qword at `at`.
    fn qword(self: *SysTest, at: u64) !u64 {
        var b: [8]u8 = undefined;
        try self.space.readBytes(at, &b);
        return std.mem.readInt(u64, &b, .little);
    }
};

test "far JMP and CALL to 32-bit code check the offset against CS's limit as QEMU does" {
    const t = std.testing;
    // The far pointer 0x50:0x101060 at 0x2000; ljmpl *[0x2000], then
    // lcalll *[0x2000] in a second run.
    const ptr = [_]u8{ 0x60, 0x10, 0x10, 0x00, 0x50, 0x00 };
    const cases = [_]struct { op: [7]u8, err: u64 }{
        .{ .op = .{ 0xff, 0x2c, 0x25, 0x00, 0x20, 0x00, 0x00 }, .err = 0 },
        .{ .op = .{ 0xff, 0x1c, 0x25, 0x00, 0x20, 0x00, 0x00 }, .err = 0x50 },
    };
    for (cases) |c| {
        var code: [0x1008]u8 = @splat(0);
        @memcpy(code[0..7], &c.op);
        @memcpy(code[0x1000..0x1006], &ptr);
        const s = try SysTest.run(&code, null);
        defer s.deinit();
        try t.expectEqual(Stop{ .wfi = 0x3000 }, s.stop);
        // #GP's frame: the error code, then the faulting RIP.
        const sp = s.cpu.state.r[4];
        try t.expectEqual(c.err, try s.qword(sp));
        try t.expectEqual(@as(u64, 0x1000), try s.qword(sp + 8));
    }
}

test "INT1 raises #DB past itself and leaves DR6 alone" {
    const t = std.testing;
    const s = try SysTest.run(&.{0xf1}, null);
    defer s.deinit();
    try t.expectEqual(Stop{ .wfi = 0x3000 }, s.stop);
    try t.expectEqual(@as(u64, 0x1001), try s.qword(s.cpu.state.r[4]));
    try t.expectEqual(@as(u64, 0xffff_0ff0), s.cpu.sys.dr6);
}

test "MOV to DR7 with a bit of 63:32 set is #GP(0)" {
    const t = std.testing;
    // mov rax, 1 << 32; mov dr7, rax
    const s = try SysTest.run(&.{ 0x48, 0xb8, 0, 0, 0, 0, 1, 0, 0, 0, 0x0f, 0x23, 0xf8 }, null);
    defer s.deinit();
    try t.expectEqual(Stop{ .wfi = 0x3000 }, s.stop);
    try t.expectEqual(@as(u64, 0), try s.qword(s.cpu.state.r[4]));
    try t.expectEqual(@as(u64, 0x100a), try s.qword(s.cpu.state.r[4] + 8));
    try t.expectEqual(@as(u64, 0x400), s.cpu.sys.dr7);
}

test "a 64-bit IRET at CPL 3 nulls a DPL 0 DS, as QEMU's validate_seg does" {
    const t = std.testing;
    const code = [_]u8{
        0x48, 0x89, 0xe0, // mov rax, rsp
        0x6a, 0x23, // push 0x23
        0x50, // push rax
        0x9c, // pushfq
        0x6a, 0x2b, // push 0x2b
        0x68, 0x10, 0x10, 0x00, 0x00, // push 0x1010
        0x48, 0xcf, // iretq
        0xf4, // hlt (#GP at CPL 3)
    };
    const s = try SysTest.run(&code, struct {
        fn f(e: *Entry) void {
            e.cpl = 3;
            e.segs[cs] = .{ .sel = 0x2b, .limit = 0xffff_ffff, .attr = 0x00af_fb00 };
            e.segs[ss] = .{ .sel = 0x23, .limit = 0xffff_ffff, .attr = 0x00cf_f300 };
            e.segs[ds] = .{ .sel = 0x10, .limit = 0xffff_ffff, .attr = 0x00cf_9300 };
        }
    }.f);
    defer s.deinit();
    try t.expectEqual(Stop{ .wfi = 0x3000 }, s.stop);
    try t.expectEqual(@as(u64, 0x1010), try s.qword(s.cpu.state.r[4] + 8));
    try t.expectEqual(@as(u16, 0), s.cpu.state.seg_sel[ds]);
}

test "a null SS with RPL 3 loads at CPL 0 in 64-bit code, as QEMU's helper_load_seg" {
    const t = std.testing;
    // mov eax, 3; mov ss, eax; hlt
    const s = try SysTest.run(&.{ 0xb8, 3, 0, 0, 0, 0x8e, 0xd0, 0xf4 }, null);
    defer s.deinit();
    try t.expectEqual(Stop{ .wfi = 0x1007 }, s.stop);
    try t.expectEqual(@as(u16, 3), s.cpu.state.seg_sel[ss]);
}

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Cpu.snap.check();
}
