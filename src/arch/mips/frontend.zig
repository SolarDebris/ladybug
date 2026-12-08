//! MIPS32 as a session runs it (`session.frontends`): a bare-metal boot
//! in kernel mode, entered as QEMU's Malta boot stub enters a `-kernel`
//! ELF, with the PROM environment a Linux boot reads.

const std = @import("std");

const emu = @import("../../emu.zig");
const loader = @import("../../core/loader.zig");
const session = @import("../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const cpu_mod = @import("cpu.zig");
const regs = @import("../../frontend/gdbstub/regs.zig");

pub const name = "mips32";
pub const arch_names = "mips32r2, mips32r2el";
pub const Cpu = cpu_mod.Cpu;
pub const State = cpu_mod.State;
pub const status_reg = "status";

pub fn claims(desc: *const Machine) bool {
    return desc.mipsArch() != null;
}

pub fn create(b: *Setup) session.Error!*Cpu {
    const desc = &b.s.desc;
    const opts = b.opts;
    const march = desc.mipsArch().?;
    const cpu_name = if (desc.cpu.len == 0) "24kc" else desc.cpu;
    const model = cpu_mod.Model.named(cpu_name) orelse {
        return b.fail("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, cpu_mod.Model.known });
    };
    const ram = desc.flashRegion().?;
    const tb = desc.timebase;
    const cpu = Cpu.create(b.gpa, &b.s.sys.space, .{
        .model = model,
        .endian = march.endian(),
        // The low RAM: what the Malta decodes below its I/O at 256 MiB.
        .ram_size = @truncate(@min(ram.size, 256 << 20)),
        .fault_log = opts.fault_log,
        .stop_on_fault = opts.stop_on_fault,
        .console = opts.console,
        .tick_ns = if (tb) |t| t.tick_ns else 1,
        .count_hz = if (tb) |t| t.count_hz else 500_000_000,
        .boot_ticks = if (tb) |t| t.boot_ticks else 0,
        .exact_time = tb != null,
    }) catch |e| {
        return b.fail("cannot create the {s} core: {t}", .{ cpu_name, e });
    };
    errdefer cpu.destroy(b.gpa);
    b.adopt(@This(), cpu);
    try b.loadImage(@This(), cpu, b.flash_base);
    errdefer b.s.image.deinit();
    if (desc.boot == .linux) try promEnv(b, ram.size, march.endian());
    return cpu;
}

/// What QEMU's Malta leaves for a `-kernel` beside the register state
/// (hw/mips/malta.c): the PROM environment at physical 0x2000 -- a
/// table of KSEG0 pointers, argv[0], argv[1] (the command line), then
/// the variables, each string in its own 256 bytes from 0x2040, the
/// table ended by a null -- and the board ID in the boot ROM's
/// revision word (0x420: a Malta with a CoreLV).
fn promEnv(b: *Setup, ram_size: u64, endian: std.builtin.Endian) session.Error!void {
    const desc = &b.s.desc;
    const opts = b.opts;
    const space = &b.s.sys.space;
    var low_buf: [24]u8 = undefined;
    var all_buf: [24]u8 = undefined;
    const low = std.fmt.bufPrint(&low_buf, "{d}", .{@min(ram_size, 256 << 20)}) catch unreachable;
    const all = std.fmt.bufPrint(&all_buf, "{d}", .{ram_size}) catch unreachable;
    var strings: [12][]const u8 = undefined;
    var n: usize = 0;
    for ([_][]const u8{ std.fs.path.basename(opts.image_path), desc.cmdline, "memsize", low, "ememsize", all, "modetty0", "38400n8r" }) |s| {
        strings[n] = s;
        n += 1;
    }
    if (desc.rngseed) |seed| {
        strings[n] = "rngseed";
        strings[n + 1] = seed;
        n += 2;
    }
    const area = b.gpa.alloc(u8, 0x40 + (n + 1) * 0x100) catch return session.Error.OutOfMemory;
    defer b.gpa.free(area);
    @memset(area, 0);
    for (strings[0..n], 0..) |s, i| {
        if (s.len >= 0x100) {
            return b.fail("{s}: a PROM environment string is longer than 255 bytes", .{opts.machine_path});
        }
        const at = 0x40 + i * 0x100;
        std.mem.writeInt(u32, area[i * 4 ..][0..4], 0x8000_2000 + @as(u32, @intCast(at)), endian);
        @memcpy(area[at..][0..s.len], s);
    }
    space.writeBytes(0x2000, area) catch |e| {
        return b.fail("{s}: the PROM environment at 0x2000 is not in RAM: {t}", .{ opts.machine_path, e });
    };
    var id: [4]u8 = undefined;
    std.mem.writeInt(u32, &id, 0x420, endian);
    space.writeBytes(0x1fc0_0010, &id) catch |e| {
        return b.fail("{s}: a MIPS Linux boot wants the boot ROM at 0x1fc00000: {t}", .{ opts.machine_path, e });
    };
}

pub fn elfArch(cpu: *const Cpu) loader.ElfArch {
    return if (cpu.cfg.endian == .big) .mips else .mipsel;
}

/// A MIPS image is linked at KSEG0 or KSEG1 addresses, which are the low
/// 512 MiB of physical memory. (The image keeps its own addresses: they
/// are what its hash covers.)
pub fn loadAddr(addr: u64) u64 {
    return if (addr >= 0x8000_0000 and addr < 0xc000_0000) addr & 0x1fff_ffff else addr;
}

/// At the image's entry point.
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

/// The words, in the core's byte order: the session's listing has not
/// taken up the MIPS disassembler yet.
pub fn listing(cpu: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
    var off: usize = 0;
    while (off + 4 <= bytes.len) : (off += 4) {
        const word = std.mem.readInt(u32, bytes[off..][0..4], cpu.cfg.endian);
        try w.print("{x:0>8}:  {x:0>8}\n", .{ addr + off, word });
    }
}

/// The GDB stub's registers (src/frontend/gdbstub/regs.zig): GDB's MIPS numbering
/// (status 32, lo 33, hi 34, badvaddr 35, cause 36, pc 37, the FPU from
/// 38). GDB refuses a MIPS description without an FPU, so the 24Kc's
/// absent one reads as zeros.
pub const gdb = struct {
    pub const arch = "mips";
    /// GDB's MIPS takes a watchpoint as stopping before the access, and
    /// steps over the access itself.
    pub const watch_before = true;

    const STATUS = 0;
    const BADVADDR = 1;
    const CAUSE = 2;

    const cpu_regs = regs.seq("r", 32, "r", 0, 1, .{ .name = "", .from = .zero }) ++ [_]regs.Reg{
        .{ .name = "lo", .regnum = 33, .from = .{ .state = "lo" } },
        .{ .name = "hi", .regnum = 34, .from = .{ .state = "hi" } },
        .{ .name = "pc", .regnum = 37, .type = "code_ptr", .from = .{ .state = "pc" } },
    };
    const cp0 = [_]regs.Reg{
        .{ .name = "status", .regnum = 32, .from = .{ .special = STATUS } },
        .{ .name = "badvaddr", .regnum = 35, .from = .{ .special = BADVADDR } },
        .{ .name = "cause", .regnum = 36, .from = .{ .special = CAUSE } },
    };
    const fpu = fpu: {
        @setEvalBranchQuota(100_000);
        var f: [34]regs.Reg = undefined;
        for (f[0..32], 0..) |*r, i| r.* = .{ .name = std.fmt.comptimePrint("f{d}", .{i}), .type = "ieee_single", .group = "float", .from = .zero };
        f[0].regnum = 38;
        f[32] = .{ .name = "fcsr", .group = "float", .from = .zero };
        f[33] = .{ .name = "fir", .group = "float", .from = .zero };
        break :fpu f;
    };
    pub const features = [_]regs.Feature{
        .{ .name = "org.gnu.gdb.mips.cpu", .regs = &cpu_regs },
        .{ .name = "org.gnu.gdb.mips.cp0", .regs = &cp0 },
        .{ .name = "org.gnu.gdb.mips.fpu", .regs = &fpu },
    };

    pub fn bigEndian(cpu: *Cpu) bool {
        return cpu.cfg.endian == .big;
    }

    pub fn read(cpu: *Cpu, id: u16) u64 {
        return switch (id) {
            STATUS => cpu.cp0.status,
            BADVADDR => cpu.cp0.badvaddr,
            CAUSE => cpu.cp0.cause,
            else => 0,
        };
    }

    /// Read-only: Status and Cause change what the core does, and are the
    /// guest's to write.
    pub fn write(_: *Cpu, _: u16, _: u64) bool {
        return false;
    }
};
