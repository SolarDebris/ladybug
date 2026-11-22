//! The x86 CPU (PLAN.md M14, X86-2): register state, the engine interface,
//! CPUID, the TSC, the MSRs, the control registers and segment loads, as
//! QEMU's `qemu64` less SVM has them (the CPU oracle_x86.py pins).
//!
//! X86-2 runs flat long mode at CPL 0: no MMU, and an exception stops the
//! run (with no IDT the oracle's QEMU triple-faults and exits there too).
//! X86-3 adds paging, the modes and their transitions, and delivery
//! through the IVT and IDT.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../ir.zig");
const interp = ir.interp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const lift = @import("lift.zig");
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
    /// RFLAGS less the bits above (bit 1 always set).
    eflags: u64 = 2,
    seg_base: [6]u64 = @splat(0),
    seg_limit: [6]u32 = @splat(0xffff),
    seg_attr: [6]u32 = @splat(0),
    seg_sel: [6]u16 = @splat(0),
    _pad: [2]u16 = @splat(0),
    efer: u64 = 0,
    cr0: u64 = 0x6000_0010,

    /// RFLAGS with the flags folded in.
    pub fn rflags(self: *const State) u64 {
        const p: u64 = @intFromBool(@popCount(@as(u8, @truncate(self.pf))) & 1 == 0);
        return self.eflags | (self.cf & 1) | p << 2 | (self.af & 1) << 4 | (self.zf & 1) << 6 |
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
        self.eflags = (v & ~(F.arith | F.df)) | 2;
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
    .eflags = @offsetOf(State, "eflags"),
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
    /// reset (QEMU's -icount shift=0 clock, one tick an instruction).
    tsc_boot: u64 = 0,
    /// Time to the instruction: RDTSC sees the instruction doing it.
    exact_time: bool = true,
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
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
    /// The interrupt shadow (STI, MOV SS): X86-3.
    shadow: u8 = 0,
    _pad: [6]u8 = @splat(0),
};

pub const Cpu = struct {
    state: State = .{},
    space: *AddressSpace,
    cfg: Config,
    sys: Sys = .{},
    stop: ?Stop = null,
    redirect: bool = false,
    /// Where exception entry and return are reported (X86-3 delivers
    /// them).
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
    };

    pub fn saveCore(self: *const Cpu) Core {
        return .{
            .state = self.state,
            .sys = self.sys,
            .deferred_stop = self.deferred_stop,
            .sleeping = self.sleeping,
            .sleep_pc = self.sleep_pc,
            .exit_request = self.exit_request,
            .last_retired = self.last_retired,
        };
    }

    pub fn restoreCore(self: *Cpu, c: Core) void {
        self.state = c.state;
        self.sys = c.sys;
        self.deferred_stop = c.deferred_stop;
        self.sleeping = c.sleeping;
        self.sleep_pc = c.sleep_pc;
        self.exit_request = c.exit_request;
        self.last_retired = c.last_retired;
        self.stop = null;
        self.redirect = false;
        self.space.tlb.flush();
    }

    pub fn create(gpa: Allocator, space: *AddressSpace, cfg: Config) !*Cpu {
        const self = try gpa.create(Cpu);
        self.* = .{ .space = space, .cfg = cfg };
        // Code is written as it runs: a store to a code page ends the
        // block after it, so the next instruction is lifted afresh.
        space.smc_exit = &self.exit_request;
        return self;
    }

    pub fn destroy(self: *Cpu, gpa: Allocator) void {
        if (self.space.smc_exit == &self.exit_request) self.space.smc_exit = null;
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
        self.space.tlb.flush();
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
        .{ @offsetOf(State, "eflags"), 8 },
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
        m |= @as(u64, self.sys.cpl & 3) << M.cpl_shift;
        if (st.cr0 & 1 != 0) m |= M.pe;
        if (st.eflags & F.vm != 0) m |= M.vm86;
        if (st.efer & EFER.lma != 0) m |= M.lma;
        if (st.seg_base[ds] | st.seg_base[es] | st.seg_base[ss] == 0) m |= M.flat;
        if (st.eflags & F.tf != 0) m |= M.tf;
        if (self.sys.shadow != 0) m |= M.shadow;
        if (st.eflags & F.rf != 0) m |= M.rf;
        m |= ((st.eflags >> 12) & 3) << M.iopl_shift;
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

    pub fn redirected(self: *Cpu) bool {
        defer self.redirect = false;
        return self.redirect;
    }

    pub fn isSleeping(self: *Cpu) bool {
        return self.sleeping;
    }

    /// Nothing in the core wakes HLT by itself yet (the LAPIC timer is
    /// X86-6's).
    pub fn wakeDeadline(self: *Cpu, now: u64) ?u64 {
        _ = self;
        _ = now;
        return null;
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

    /// A fetch, load or store failed. X86-2 has no exception delivery, so
    /// it stops the run (QEMU, with no IDT, triple-faults there).
    pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
        self.logFault(if (f.kind == .fetch) "fetch fault" else "memory fault", f.pc);
        if (f.kind == .fetch) return .{ .unmapped_fetch = f.va };
        return .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
    }

    pub fn beforeBlock(self: *Cpu, space: *AddressSpace, now: u64, settle: emu.engine.Settle) ?Stop {
        _ = space;
        _ = settle;
        if (self.deferred_stop) |s| {
            self.deferred_stop = null;
            return s;
        }
        self.last_retired = now;
        return null;
    }

    pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
        return formatTrace(std.mem.asBytes(&self.state), 0, w, at);
    }

    pub fn traceFlags(self: *const Cpu) u32 {
        _ = self;
        return 0;
    }

    /// The pinned x86 trace line (tests/firmware/oracle_x86.py). In 64-bit
    /// code: `pc rax rcx rdx rbx rsp rbp rsi rdi r8-r15` (%016x), `rflags`
    /// (%08x), the six selectors (%04x); in every other mode the same with
    /// the eight 32-bit registers, `eflags` and %08x.
    pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
        _ = flags;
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

    /// Devices' interrupt lines: nothing in X86-2 takes them (the PIC,
    /// IOAPIC and LAPIC are X86-6's).
    pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
        return .{ .ctx = self, .func = irqLine };
    }

    fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
        _ = ctx;
        _ = source;
        _ = irq;
        _ = level;
    }

    // -- CPUID -----------------------------------------------------------------

    /// qemu64 less SVM, as oracle_x86.py records it: leaf `leaf`, subleaf
    /// `sub`, as EAX EBX ECX EDX. A leaf past the highest of its range is
    /// the highest basic leaf, as QEMU answers.
    pub fn cpuid(leaf_in: u32, sub: u32) [4]u32 {
        var leaf = leaf_in;
        if (leaf >= 0x8000_0000) {
            if (leaf > 0x8000_000a) leaf = 0xd;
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
    };

    /// MSR `n`; one QEMU does not know reads 0 (its TCG RDMSR does not
    /// fault).
    fn rdmsr(self: *Cpu, n: u32) u64 {
        const s = &self.sys;
        return switch (n) {
            Msr.tsc => self.tsc(),
            Msr.apic_base => s.apic_base,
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

    /// Write MSR `n`; one QEMU does not know is ignored.
    fn wrmsr(self: *Cpu, n: u32, v: u64) void {
        const s = &self.sys;
        switch (n) {
            Msr.tsc => s.tsc_adjust = v -% (self.tsc() -% s.tsc_adjust),
            Msr.apic_base => s.apic_base = v,
            Msr.sysenter_cs => s.sysenter_cs = v,
            Msr.sysenter_esp => s.sysenter_esp = v,
            Msr.sysenter_eip => s.sysenter_eip = v,
            Msr.pat => s.pat = v,
            Msr.efer => self.state.efer = (self.state.efer & ~EFER.writable) | (v & EFER.writable),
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

    /// The TSC: QEMU's icount clock, the instructions retired since reset
    /// counting the one reading it.
    fn tsc(self: *const Cpu) u64 {
        return self.last_retired + 1 + self.cfg.tsc_boot +% self.sys.tsc_adjust;
    }

    // -- segments ------------------------------------------------------------------

    /// Load segment register `n` with `sel`: in real and virtual-8086 mode
    /// the selector times 16; otherwise the descriptor from the GDT or LDT
    /// (a null selector to DS, ES, FS or GS, and to SS in 64-bit mode at
    /// CPL 0, loads an unusable segment). The checks QEMU makes that fail
    /// raise #GP, #SS or #NP with the selector.
    fn loadSeg(self: *Cpu, n: usize, sel: u16, at: u64) interp.HelperError!void {
        const st = &self.state;
        if (st.cr0 & 1 == 0 or st.eflags & F.vm != 0) {
            st.seg_sel[n] = sel;
            st.seg_base[n] = @as(u64, sel) << 4;
            if (st.eflags & F.vm != 0) {
                st.seg_limit[n] = 0xffff;
                st.seg_attr[n] = A.p | A.s | (3 << A.dpl_shift) | 0x200 | A.accessed;
            }
            return;
        }
        if (sel & ~@as(u16, 3) == 0) {
            if (n == ss and !(st.code64() and self.sys.cpl != 3 and sel & 3 == self.sys.cpl)) return self.raise(Vec.gp, at, 0, true);
            st.seg_sel[n] = sel;
            st.seg_base[n] = 0;
            st.seg_limit[n] = 0;
            st.seg_attr[n] = 0;
            if (n == ss) st.seg_attr[n] = @as(u32, self.sys.cpl) << A.dpl_shift;
            return;
        }
        const d = self.descriptor(sel) orelse return self.raise(Vec.gp, at, sel & 0xfffc, true);
        const hi: u32 = @truncate(d >> 32);
        const dpl: u8 = @intCast((hi >> 13) & 3);
        const rpl: u8 = @intCast(sel & 3);
        const code = hi & (1 << 11) != 0;
        const readable = hi & (1 << 9) != 0;
        const writable = !code and readable;
        if (hi & A.s == 0) return self.raise(Vec.gp, at, sel & 0xfffc, true);
        if (n == ss) {
            if (!writable or rpl != self.sys.cpl or dpl != self.sys.cpl) return self.raise(Vec.gp, at, sel & 0xfffc, true);
        } else {
            if (code and !readable) return self.raise(Vec.gp, at, sel & 0xfffc, true);
            const conforming = code and hi & (1 << 10) != 0;
            if (!conforming and (dpl < self.sys.cpl or dpl < rpl)) return self.raise(Vec.gp, at, sel & 0xfffc, true);
        }
        if (hi & A.p == 0) return self.raise(if (n == ss) 12 else 11, at, sel & 0xfffc, true);
        self.setAccessed(sel, d);
        self.setSegFromDesc(n, sel, d | (@as(u64, A.accessed) << 32));
    }

    fn setSegFromDesc(self: *Cpu, n: usize, sel: u16, d: u64) void {
        const st = &self.state;
        const lo: u32 = @truncate(d);
        const hi: u32 = @truncate(d >> 32);
        var limit: u32 = (lo & 0xffff) | (hi & 0xf_0000);
        if (hi & A.g != 0) limit = (limit << 12) | 0xfff;
        st.seg_sel[n] = sel;
        st.seg_base[n] = (lo >> 16) | ((hi & 0xff) << 16) | (hi & 0xff00_0000);
        st.seg_limit[n] = limit;
        st.seg_attr[n] = hi & 0x00ff_ff00;
    }

    /// The 8-byte descriptor `sel` names, or null if it is beyond its
    /// table's limit.
    fn descriptor(self: *Cpu, sel: u16) ?u64 {
        const ti = sel & 4 != 0;
        const base = if (ti) self.sys.ldtr.base else self.sys.gdtr_base;
        const limit = if (ti) self.sys.ldtr.limit else self.sys.gdtr_limit;
        const off: u64 = sel & 0xfff8;
        if (off + 7 > limit) return null;
        var buf: [8]u8 = undefined;
        self.space.readBytes(base + off, &buf) catch return null;
        return std.mem.readInt(u64, &buf, .little);
    }

    /// Set a descriptor's accessed bit, as the CPU does on a load (a
    /// table in ROM keeps it clear: the write is the guest's problem).
    fn setAccessed(self: *Cpu, sel: u16, d: u64) void {
        if (d & (@as(u64, A.accessed) << 32) != 0) return;
        const base = if (sel & 4 != 0) self.sys.ldtr.base else self.sys.gdtr_base;
        const at = base + (sel & 0xfff8) + 5;
        const b: [1]u8 = .{@truncate((d >> 40) | 1)};
        self.space.writeBytesHooked(at, &b) catch {};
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

    /// Raise exception `vec` at linear `at`. X86-2 delivers none: the run
    /// stops, as QEMU's does at the triple fault that, with no IDT, it
    /// becomes.
    fn raise(self: *Cpu, vec: u32, at: u64, err: u32, has_err: bool) interp.HelperError {
        _ = err;
        _ = has_err;
        if (vec == Vec.not_implemented) {
            self.logFault("instruction not implemented", at);
            return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = self.firstBytes(at) } });
        }
        self.logFault(if (vec < vec_names.len) vec_names[vec] else "interrupt", at);
        return switch (vec) {
            Vec.ud => self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = self.firstBytes(at) } }),
            Vec.bp => self.stopWith(.{ .bkpt = .{ .pc = at, .imm = 3 } }),
            else => self.stopWith(.{ .lockup = at }),
        };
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
        if (code & 0xff == Vec.ud and args[3] == args[0]) {
            // A decode-time #UD: the bytes came with it.
            self.logFault(vec_names[Vec.ud], args[0]);
            return self.stopWith(.{ .undefined_instruction = .{ .pc = args[0], .insn = @truncate(args[2]) } });
        }
        return self.raise(code & 0xff, args[0], @truncate(args[2]), code & Vec.has_error != 0);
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

    fn hRdtsc(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self = from(ctx);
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

    fn hMovCr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        const n: u32 = @truncate(args[1] & 15);
        const v = args[2];
        const s = &self.sys;
        if (args[1] & 16 == 0) return switch (n) {
            0 => self.state.cr0,
            2 => s.cr2,
            3 => s.cr3,
            4 => s.cr4,
            else => 0,
        };
        switch (n) {
            0 => {
                // ET is hardwired; LMA follows LME once paging is on.
                var nv = (v & 0xffff_ffff) | 0x10;
                nv &= 0xe005_003f;
                self.state.cr0 = nv;
                if (nv & (1 << 31) != 0 and self.state.efer & EFER.lme != 0) self.state.efer |= EFER.lma;
                if (nv & (1 << 31) == 0) self.state.efer &= ~EFER.lma;
            },
            2 => s.cr2 = v,
            3 => s.cr3 = v,
            4 => s.cr4 = v,
            else => {},
        }
        self.space.tlb.flush();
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
        if (d == 0) return self.raise(Vec.de, at, 0, false);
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
            if (sd == -1 and sn == std.math.minInt(i128)) return self.raise(Vec.de, at, 0, false);
            const sq = @divTrunc(sn, sd);
            const sr = @rem(sn, sd);
            const lim: i128 = @as(i128, 1) << @intCast(bits - 1);
            if (sq >= lim or sq < -lim) return self.raise(Vec.de, at, 0, false);
            q = @as(u128, @bitCast(sq)) & mask;
            rem = @as(u128, @bitCast(sr)) & mask;
        } else {
            q = n / d;
            rem = n % d;
            if (q > mask) return self.raise(Vec.de, at, 0, false);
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
        if (self.state.eflags & F.if_ == 0) return self.stopWith(.{ .wfi = args[0] });
        self.syncClock();
        self.sleeping = true;
        self.sleep_pc = args[0];
        return 0;
    }

    fn hLoadSeg(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self = from(ctx);
        try self.loadSeg(@intCast(args[1] & 7), @truncate(args[2]), args[0]);
        return 0;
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
            lift.Sys.invlpg => self.space.tlb.flush(),
            lift.Sys.ltr, lift.Sys.lldt => {
                const sel: u16 = @truncate(a);
                const ltr = args[0] == lift.Sys.ltr;
                if (sel & ~@as(u16, 3) == 0 and !ltr) {
                    s.ldtr = .{ .attr = 0 };
                    return 0;
                }
                if (sel & 4 != 0) return self.raise(Vec.gp, b, sel & 0xfffc, true);
                const lo = self.descriptor(sel) orelse return self.raise(Vec.gp, b, sel & 0xfffc, true);
                // A system descriptor is 16 bytes in long mode.
                var hi_base: u64 = 0;
                if (self.state.code64()) {
                    var buf: [4]u8 = undefined;
                    self.space.readBytes(s.gdtr_base + (sel & 0xfff8) + 8, &buf) catch {};
                    hi_base = @as(u64, std.mem.readInt(u32, &buf, .little)) << 32;
                }
                const typ = (lo >> 40) & 0xf;
                if (ltr and typ != 1 and typ != 9) return self.raise(Vec.gp, b, sel & 0xfffc, true);
                if (!ltr and typ != 2) return self.raise(Vec.gp, b, sel & 0xfffc, true);
                if ((lo >> 47) & 1 == 0) return self.raise(11, b, sel & 0xfffc, true);
                // Loading TR marks the TSS busy.
                const d = if (ltr) lo | (@as(u64, 2) << 40) else lo;
                if (ltr) {
                    var buf: [8]u8 = undefined;
                    std.mem.writeInt(u64, &buf, d, .little);
                    self.space.writeBytesHooked(s.gdtr_base + (sel & 0xfff8), &buf) catch {};
                }
                const dl: u32 = @truncate(d);
                const dh: u32 = @truncate(d >> 32);
                var limit: u32 = (dl & 0xffff) | (dh & 0xf_0000);
                if (dh & A.g != 0) limit = (limit << 12) | 0xfff;
                const seg: Seg = .{
                    .sel = sel,
                    .base = ((dl >> 16) | ((dh & 0xff) << 16) | (dh & 0xff00_0000)) | hi_base,
                    .limit = limit,
                    .attr = dh & 0x00ff_ff00,
                };
                if (ltr) s.tr = seg else s.ldtr = seg;
            },
            else => {
                const n = args[0] -% lift.Sys.sel_base;
                if (n < 6) return self.state.seg_sel[@intCast(n)];
            },
        }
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
            .cpuid = hCpuid,
            .rdtsc = hRdtsc,
            .rdmsr = hRdmsr,
            .wrmsr = hWrmsr,
            .mov_cr = hMovCr,
            .div = hDiv,
            .hlt = hHlt,
            .load_seg = hLoadSeg,
            .sys = hSys,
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

test "a TSC write moves the clock, not the instruction count" {
    var space = AddressSpace.init(std.testing.allocator);
    defer space.deinit();
    const c = try Cpu.create(std.testing.allocator, &space, .{ .tsc_boot = 24 });
    defer c.destroy(std.testing.allocator);
    _ = c.reset();
    c.last_retired = 10;
    try std.testing.expectEqual(@as(u64, 35), c.rdmsr(Cpu.Msr.tsc));
    c.wrmsr(Cpu.Msr.tsc, 1000);
    try std.testing.expectEqual(@as(u64, 1000), c.rdmsr(Cpu.Msr.tsc));
    c.last_retired = 20;
    try std.testing.expectEqual(@as(u64, 1010), c.rdmsr(Cpu.Msr.tsc));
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
        var code: [4096]u8 = undefined;
        rnd.bytes(&code);
        try space.writeBytes(0x1000, &code);
        var e = @import("tests.zig").longMode(0x1000);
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
