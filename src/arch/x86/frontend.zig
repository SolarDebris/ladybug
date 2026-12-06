//! x86 as a session runs it (`session.frontends`): qemu64 from the state a
//! machine file's `"entry_state"` gives (oracle_x86.py's entry comment), or
//! from the reset vector in real mode.

const std = @import("std");

const emu = @import("../../emu.zig");
const loader = @import("../../core/loader.zig");
const session = @import("../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const disas = @import("disas.zig");
const lift = @import("lift.zig");
const cpu_mod = @import("cpu.zig");
const fw_cfg_mod = @import("fw_cfg.zig");
const regs = @import("../../frontend/gdbstub/regs.zig");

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
///
/// A Linux boot (`"boot": "linux"`, QEMU's microvm with -kernel): the
/// firmware (`"bios"`, QEMU's qboot.rom) goes in the ROM region the
/// machine file's `"flash"` names, and the image -- a bzImage -- is not
/// loaded at all but handed to fw_cfg, from which the firmware loads it.
pub fn create(b: *Setup) session.Error!*Cpu {
    const desc = &b.s.desc;
    const opts = b.opts;
    const gpa = b.gpa;
    const linux = desc.boot == .linux;
    var fw: ?*fw_cfg_mod.FwCfg = null;
    errdefer if (fw) |f| f.destroy();
    var bios: []u8 = &.{};
    defer gpa.free(bios);
    if (linux) {
        if (desc.bios == null) return b.fail("{s}: an x86 \"boot\": \"linux\" needs a \"bios\"", .{opts.machine_path});
        bios = try b.readBeside(desc.bios.?, 16 << 20, "firmware");
        var ram_size: u64 = 0;
        for (desc.memory) |r| if (std.mem.eql(u8, r.name, "ram")) {
            ram_size = r.base + r.size; // the top of RAM: below it, "ram" and what else the file maps
        };
        const kernel = std.Io.Dir.cwd().readFileAlloc(b.io, opts.image_path, gpa, .limited(256 << 20)) catch |e| {
            return b.fail("cannot read the kernel '{s}': {t}", .{ opts.image_path, e });
        };
        fw = fw_cfg_mod.FwCfg.create(gpa, &b.s.sys.space, .{ .kernel = kernel, .cmdline = desc.cmdline, .ram_size = ram_size }) catch |e| {
            return b.fail("'{s}': {t} (a Linux boot wants a bzImage)", .{ opts.image_path, e });
        };
    }
    const ic_kind = if (desc.interrupt_controller) |ic| ic.kind else null;
    const board = ic_kind == .microvm or ic_kind == .pc;
    // The pc (`"kind": "pc"`): its chipset in the core and fw_cfg with the
    // pc's items; the image, SeaBIOS, is the ROM in `"flash"`.
    var pc_cfg: @FieldType(cpu_mod.Config, "pc") = null;
    if (ic_kind == .pc) {
        if (linux) return b.fail("{s}: the pc boots its BIOS (the image), not \"boot\": \"linux\"", .{opts.machine_path});
        var ram_top: u64 = 0;
        var bios_size: u64 = 0;
        for (desc.memory) |r| {
            if (std.mem.eql(u8, r.name, "ram")) ram_top = r.base + r.size;
            if (r.base == b.flash_base) bios_size = r.size;
        }
        if (bios_size == 0 or b.flash_base + bios_size != 1 << 32) {
            return b.fail("{s}: the pc's \"flash\" (the BIOS) must end at 4 GiB", .{opts.machine_path});
        }
        pc_cfg = .{ .bios_size = bios_size, .ram_size = ram_top };
        fw = fw_cfg_mod.FwCfg.create(gpa, &b.s.sys.space, .{ .flavor = .pc, .ram_size = ram_top }) catch |e| {
            return b.fail("{s}: the pc's fw_cfg: {t} (the pc wants 128 MiB of RAM)", .{ opts.machine_path, e });
        };
    }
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
        .tick_ns = if (desc.timebase) |t| t.tick_ns else 1,
        .board = board,
        .fw_cfg = fw,
        .pc = pc_cfg,
        .fault_log = opts.fault_log,
        .stop_on_fault = opts.stop_on_fault,
        .trace_fp = if (desc.fpu) |f| !std.mem.eql(u8, f, "none") else false,
    }) catch |e| {
        return b.fail("cannot create the {s} core: {t}", .{ cpu_name, e });
    };
    fw = null; // the CPU's now
    b.s.sys.repeat_raises = board;
    errdefer cpu.destroy(b.gpa);
    b.adopt(@This(), cpu);
    if (!linux) {
        try b.loadImage(@This(), cpu, b.flash_base);
        return cpu;
    }
    // The image is fw_cfg's; the session keeps its bytes (for its hash).
    const f = cpu.cfg.fw_cfg.?;
    b.s.image = .{ .entry = 0, .segments = &.{}, .format = .flat, .bytes = gpa.dupe(u8, f.kernel) catch return error.OutOfMemory, .gpa = gpa };
    const top = b.flash_base;
    b.s.sys.space.writeBytes(top, bios) catch |e| {
        return b.fail("the firmware ({d} bytes) does not fit at 0x{x:0>8}: {t}", .{ bios.len, top, e });
    };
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

/// The GDB stub's registers (src/frontend/gdbstub/regs.zig): GDB's x86-64 core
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
