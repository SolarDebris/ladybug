//! x86 as a session runs it (`session.frontends`): qemu64 from the state a
//! machine file's `"entry_state"` gives (oracle_x86.py's entry comment), or
//! from the reset vector in real mode.

const std = @import("std");

const emu = @import("../../emu.zig");
const loader = @import("../../loader.zig");
const session = @import("../../session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const disas = @import("disas.zig");
const lift = @import("lift.zig");
const cpu_mod = @import("cpu.zig");
const regs = @import("../../gdbstub/regs.zig");

pub const name = "x86";
pub const arch_names = "x86_64";
pub const Cpu = cpu_mod.Cpu;
pub const State = cpu_mod.State;
pub const status_reg = "rflags";

pub fn claims(desc: *const Machine) bool {
    return desc.isX86();
}

/// The TSC counts from reset: a machine file that enters later says how
/// many instructions came first (`timebase.boot_ticks`).
pub fn create(b: *Setup) session.Error!*Cpu {
    const desc = &b.s.desc;
    const opts = b.opts;
    const cpu_name = if (desc.cpu.len == 0) "qemu64" else desc.cpu;
    const model = cpu_mod.Model.named(cpu_name) orelse {
        return b.fail("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, cpu_mod.Model.known });
    };
    const entry = if (desc.entry_state) |text| cpu_mod.parseEntry(text) orelse {
        return b.fail("{s}: \"entry_state\" is not key=value words as oracle_x86.py writes them", .{opts.machine_path});
    } else cpu_mod.Entry.reset;
    const cpu = Cpu.create(b.gpa, &b.s.sys.space, .{
        .model = model,
        .entry = entry,
        .tsc_boot = if (desc.timebase) |t| t.boot_ticks else 0,
        .fault_log = opts.fault_log,
        .stop_on_fault = opts.stop_on_fault,
        .trace_fp = if (desc.fpu) |f| !std.mem.eql(u8, f, "none") else false,
    }) catch |e| {
        return b.fail("cannot create the {s} core: {t}", .{ cpu_name, e });
    };
    errdefer cpu.destroy(b.gpa);
    b.adopt(@This(), cpu);
    try b.loadImage(@This(), cpu, b.flash_base);
    return cpu;
}

pub fn elfArch(_: *const Cpu) loader.ElfArch {
    return .x86;
}

pub fn loadAddr(addr: u64) u64 {
    return addr;
}

/// Where the entry state says (an image's entry point is not where x86
/// starts).
pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
    return cpu.resetAt(entry);
}

pub fn status(cpu: *Cpu) u64 {
    return cpu.status();
}

pub fn traceFlags(cpu: *const Cpu) u32 {
    return cpu.traceFlags();
}

pub fn saveCore(cpu: *const Cpu) Cpu.Core {
    return cpu.saveCore();
}

/// In the code size of the current mode.
pub fn listing(cpu: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
    const m = lift.decodeMode(@constCast(cpu).mode());
    try disas.listing(w, bytes, addr, m);
}

/// The GDB stub's registers (src/gdbstub/regs.zig): GDB's x86-64 core
/// (64bit-core.xml: the GPRs in GDB's order, RIP, EFLAGS, the selectors,
/// then the x87's: ST0-7 read as zeros, FCTRL, FSTAT and FTAG as they are,
/// the instruction and operand pointers as zeros), SSE (XMM0-15, MXCSR)
/// and the segment bases.
/// 64-bit only: in a 16- or 32-bit mode GDB still sees the 64-bit
/// registers.
pub const gdb = struct {
    pub const arch = "i386:x86-64";
    // x86 watchpoints trap after the access, as GDB expects.

    const EFLAGS = 0;
    /// The selectors are `SEL + es..gs`.
    const SEL = 1;
    /// FCW, FSW (TOP in place) and the full tag word.
    const FPU = 8;

    const q: regs.Reg = .{ .name = "", .bits = 64, .from = .zero };
    const gprs = regs.named(&.{ "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp" }, "r", 0, q);
    const core = core: {
        @setEvalBranchQuota(100_000);
        var r: [40]regs.Reg = undefined;
        // GDB's order is rax rbx rcx rdx rsi rdi rbp rsp; the encoding's,
        // which the state keeps, rax rcx rdx rbx rsp rbp rsi rdi.
        const enc = [_]u8{ 0, 3, 1, 2, 6, 7, 5, 4 };
        for (gprs, enc, 0..) |g, e, i| {
            r[i] = g;
            r[i].from = .{ .state = std.fmt.comptimePrint("r{d}", .{e}) };
        }
        r[6].type = "data_ptr";
        r[7].type = "data_ptr";
        for (8..16) |i| r[i] = .{ .name = std.fmt.comptimePrint("r{d}", .{i}), .bits = 64, .from = .{ .state = std.fmt.comptimePrint("r{d}", .{i}) } };
        r[16] = .{ .name = "rip", .bits = 64, .type = "code_ptr", .from = .{ .state = "rip" } };
        r[17] = .{ .name = "eflags", .from = .{ .special = EFLAGS } };
        for ([_][]const u8{ "cs", "ss", "ds", "es", "fs", "gs" }, [_]u16{ 1, 2, 3, 0, 4, 5 }, 18..) |n, s, i| {
            r[i] = .{ .name = n, .from = .{ .special = SEL + s } };
        }
        for (0..8) |i| r[24 + i] = .{ .name = std.fmt.comptimePrint("st{d}", .{i}), .bits = 80, .type = "i387_ext", .from = .zero };
        for ([_][]const u8{ "fctrl", "fstat", "ftag", "fiseg", "fioff", "foseg", "fooff", "fop" }, 32..) |n, i| {
            r[i] = .{ .name = n, .group = "float", .from = if (i < 35) .{ .special = FPU + @as(u16, @intCast(i - 32)) } else .zero };
        }
        break :core r;
    };
    const sse = sse: {
        @setEvalBranchQuota(100_000);
        var r: [17]regs.Reg = undefined;
        for (0..16) |i| r[i] = .{ .name = std.fmt.comptimePrint("xmm{d}", .{i}), .bits = 128, .type = "uint128", .from = .{ .state = std.fmt.comptimePrint("xmm{d}", .{2 * i}) } };
        r[16] = .{ .name = "mxcsr", .group = "vector", .from = .{ .state = "mxcsr" } };
        break :sse r;
    };
    const segments = [_]regs.Reg{
        .{ .name = "fs_base", .bits = 64, .from = .{ .state = "seg_base4" } },
        .{ .name = "gs_base", .bits = 64, .from = .{ .state = "seg_base5" } },
    };
    pub const features = [_]regs.Feature{
        .{ .name = "org.gnu.gdb.i386.core", .regs = &core },
        .{ .name = "org.gnu.gdb.i386.sse", .regs = &sse },
        .{ .name = "org.gnu.gdb.i386.segments", .regs = &segments },
    };

    pub fn read(cpu: *Cpu, id: u16) u64 {
        if (id == EFLAGS) return cpu.status() & 0xffff_ffff;
        if (id >= SEL and id < SEL + 6) return cpu.state.seg_sel[id - SEL];
        return switch (id) {
            FPU => cpu.state.fpuc,
            FPU + 1 => cpu.state.fsw(),
            FPU + 2 => @import("x87.zig").fullTags(&cpu.state),
            else => 0,
        };
    }

    /// EFLAGS; a selector is a descriptor load, the guest's to make.
    pub fn write(cpu: *Cpu, id: u16, v: u64) bool {
        if (id != EFLAGS) return false;
        cpu.state.setRflags(v);
        return true;
    }
};
