//! The 32-bit A profile (ARMv4T/v5TE/v7-A) as a session runs it
//! (`session.frontends`): its model, the core interrupt controller, a
//! Linux boot's device tree, the A32 and Thumb listings.

const std = @import("std");

const emu = @import("../../../emu.zig");
const loader = @import("../../../core/loader.zig");
const session = @import("../../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const disas = @import("../common/disas.zig");
const decode_a32 = @import("../common/decode_a32.zig");
const cpu_mod = @import("cpu.zig");
const regs = @import("../../../frontend/gdbstub/regs.zig");

pub const name = "arm-a";
pub const arch_names = "armv4t, armv5te, armv7a";
pub const Cpu = cpu_mod.Cpu;
pub const State = cpu_mod.State;
pub const status_reg = "cpsr";

pub fn claims(desc: *const Machine) bool {
    const aarch = desc.aArch() orelse return false;
    return aarch != .v8a;
}

pub fn create(b: *Setup) session.Error!*Cpu {
    const desc = &b.s.desc;
    const opts = b.opts;
    const aarch = desc.aArch().?;
    const cpu_name = if (desc.cpu.len == 0) aarch.defaultCpu() else desc.cpu;
    const model = cpu_mod.Model.named(cpu_name) orelse {
        return b.fail("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, cpu_mod.Model.known });
    };
    const want: @TypeOf(model.arch) = switch (aarch) {
        .v4t => .v4t,
        .v5te => .v5te,
        .v7a => .v7a,
        .v8a => unreachable, // the AArch64 frontend's
    };
    // "armv7a" names the A profile's AArch32 instruction sets; an ARMv8-A
    // core running only those (QEMU's 32-bit `max`) is one of its cores.
    if (model.arch != want and !(want == .v7a and model.arch == .v8a)) {
        return b.fail("{s}: cpu '{s}' is not an {s} core", .{ opts.machine_path, cpu_name, desc.arch });
    }
    // A Linux boot puts the kernel and the device tree where QEMU's
    // `-kernel` does on the same board.
    var load_at = b.flash_base;
    var dtb_at: ?u32 = null;
    if (desc.boot == .linux) {
        const ram = desc.flashRegion().?;
        if (desc.dtb == null) {
            return b.fail("{s}: \"boot\": \"linux\" needs a \"dtb\"", .{opts.machine_path});
        }
        load_at = ram.base + 0x10000;
        dtb_at = @truncate(ram.base + @min(ram.size / 2, 128 << 20));
    }
    // QEMU's boot stub runs first, from reset (`writeBootStub`): on one
    // core, and on several with exact time (a timebase), where QEMU's
    // -icount turn list has core 0's first turn start at the stub and run
    // through it (PLAN.md M30 EX-4).
    const stub = desc.boot == .linux and (desc.cpus == 1 or desc.timebase != null);
    // A GICv3 on the A profile: the Cortex-R52's (Hyp mode and the AArch32
    // ICC registers; PLAN.md M33 FT-2 stage 3) alone.
    if (desc.interrupt_controller) |ic| if (ic.kind == .gicv3 and !model.el2) {
        return b.fail("{s}: a GICv3 needs an AArch64 core or the Cortex-R52", .{opts.machine_path});
    };
    const cpu = Cpu.create(b.gpa, &b.s.sys.space, emu.cpumixin.timed(cpu_mod.Config, desc.timebase, .{
        .model = model,
        .high_vectors = desc.high_vectors,
        .vic_base = if (desc.interrupt_controller) |ic| (if (ic.kind == .pl190) @as(u32, @truncate(ic.base)) else null) else null,
        .gic = if (desc.interrupt_controller) |ic| switch (ic.kind) {
            .gicv2 => .{
                .dist = @truncate(ic.base),
                .cpu = @truncate(ic.cpu_base orelse ic.base + 0x10000),
            },
            // mps3-an536's layout: the redistributor 1 MiB above.
            .gicv3 => .{
                .v3 = true,
                .dist = @truncate(ic.base),
                .cpu = @truncate(ic.redist_base orelse ic.base + 0x100000),
                .irqs = @intCast(ic.irqs orelse 288),
            },
            else => null,
        } else null,
        .fault_log = opts.fault_log,
        .stop_on_fault = opts.stop_on_fault,
        .console = opts.console,
        .psci = desc.psci,
        .linux_dtb = if (stub) null else dtb_at,
        .cpus = desc.cpus,
        .affinity = desc.cpu_index,
    })) catch |e| {
        return b.fail("cannot create the {s} core: {t}", .{ cpu_name, e });
    };
    errdefer cpu.destroy(b.gpa);
    b.adopt(@This(), cpu);
    // A GICv2m MSI frame beside the GICv2 (PLAN.md M25 MC-4).
    if (desc.interrupt_controller) |ic| if (ic.msi_base) |m| {
        const g = if (ic.kind == .gicv2) cpu.gic else null;
        (g orelse return b.fail("{s}: \"msi_base\" needs a GICv2", .{opts.machine_path})).addV2m(&b.s.sys.space, @truncate(m)) catch |e| {
            return b.fail("cannot map the GICv2m frame: {t}", .{e});
        };
    };
    try b.loadImage(@This(), cpu, load_at);
    errdefer b.s.image.deinit();
    if (dtb_at) |at| try b.loadDtb(at);
    if (stub) try writeBootStub(b, @truncate(desc.flashRegion().?.base), dtb_at.?, @truncate(b.s.image.entry));
    return cpu;
}

/// QEMU's `-kernel` boot stub for a board with no board setup (hw/arm/
/// boot.c's bootloader from BOOTLOADER_NO_BOARD_SETUP_OFFSET, as virt has
/// it) at the bottom of RAM, and the core's reset there: r0 0, r1 the
/// board id (virt's -1: a tree), r2 the tree, then the kernel -- four
/// instructions a trace from reset has as QEMU's does (PLAN.md M30 EX-4).
/// One core, or several with a timebase: the stub's four instructions are
/// core 0's, at the start of its first turn, as in QEMU's -icount turn list.
fn writeBootStub(b: *Setup, at: u32, dtb: u32, entry: u32) session.Error!void {
    const words = [_]u32{
        0xe3a00000, // mov r0, #0
        0xe59f1004, // ldr r1, [pc, #4]
        0xe59f2004, // ldr r2, [pc, #4]
        0xe59ff004, // ldr pc, [pc, #4]
        0xffff_ffff, // the board id
        dtb,
        entry,
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, i| std.mem.writeInt(u32, bytes[i * 4 ..][0..4], w, .little);
    b.s.sys.space.writeBytes(at, &bytes) catch |e| return b.fail("the boot stub does not fit at {x}: {t}", .{ at, e });
    b.s.image.entry = at;
}

/// Core `index` of a machine with several (PLAN.md M25 MC-2): powered off
/// until core 0 asks PSCI's CPU_ON for it, with its own banked GICv2 --
/// or, on cores with Hyp mode and no PSCI (the Cortex-R52s of QEMU's
/// mps3-an536 -smp 2 booting a bare ELF; PLAN.md M33 FT-2), started at
/// the entry with core 0, each with its redistributor frame.
pub fn createSecondary(b: *Setup, primary: *Cpu, index: u8) session.Error!*Cpu {
    if (primary.gic == null or (!b.s.desc.psci and !primary.cfg.model.el2))
        return b.fail("{s}: several A-profile cores need a GIC, and PSCI (\"psci\": true) unless the core has Hyp mode", .{b.opts.machine_path});
    return Cpu.createSecondary(b.gpa, primary, index) catch |e| {
        return b.fail("cannot create core {d}: {t}", .{ index, e });
    };
}

pub fn elfArch(_: *const Cpu) loader.ElfArch {
    return .arm;
}

pub fn loadAddr(addr: u64) u64 {
    return addr;
}

/// At the image's entry point (a bare-metal boot).
pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
    return cpu.resetAt(@truncate(entry));
}

pub fn status(cpu: *Cpu) u64 {
    return cpu.cpsr();
}

pub fn traceFlags(_: *const Cpu) u32 {
    return 0;
}

pub fn saveCore(cpu: *const Cpu) Cpu.Core {
    return cpu.saveCore();
}

/// Thumb or A32, as the T bit says.
pub fn listing(cpu: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
    if (cpu.state.ctl & (1 << 5) != 0) return disas.listingFor(w, .v7em, bytes, @truncate(addr));
    var off: usize = 0;
    while (off + 4 <= bytes.len) : (off += 4) {
        const word = std.mem.readInt(u32, bytes[off..][0..4], .little);
        const pc: u32 = @truncate(addr + off);
        try w.print("{x:0>8}:  {x:0>8}   ", .{ pc, word });
        try disas.format(w, decode_a32.decodeA32(cpu.cfg.model.arch, word), pc);
        try w.writeByte('\n');
    }
}

/// The GDB stub's registers (src/frontend/gdbstub/regs.zig): GDB's ARM core
/// feature (CPSR at 25, after the FPA registers GDB still numbers), the
/// VFP's D registers over the state's words, and the NEON feature, which
/// only says the Q registers can be made from them.
pub const gdb = struct {
    pub const arch = "arm";
    /// GDB's ARM takes a watchpoint as stopping before the access, and
    /// steps over the access itself.
    pub const watch_before = true;

    const CPSR = 0;

    const core = regs.seq("r", 13, "r", 0, 1, .{ .name = "", .from = .zero }) ++ [_]regs.Reg{
        .{ .name = "sp", .type = "data_ptr", .from = .{ .state = "r13" } },
        .{ .name = "lr", .from = .{ .state = "r14" } },
        .{ .name = "pc", .type = "code_ptr", .from = .{ .state = "r15" } },
        .{ .name = "cpsr", .regnum = 25, .from = .{ .special = CPSR } },
    };
    const d_proto: regs.Reg = .{ .name = "", .bits = 64, .type = "ieee_double", .from = .zero };
    const fpscr = [_]regs.Reg{.{ .name = "fpscr", .group = "float", .from = .{ .state = "fpscr" } }};
    const vfp32 = regs.seq("d", 32, "fp", 0, 2, d_proto) ++ fpscr;
    const vfp16 = regs.seq("d", 16, "fp", 0, 2, d_proto) ++ fpscr;
    pub const features = [_]regs.Feature{
        .{ .name = "org.gnu.gdb.arm.core", .regs = &core },
        .{ .name = "org.gnu.gdb.arm.vfp", .regs = &vfp32, .id = "vfp32" },
        .{ .name = "org.gnu.gdb.arm.vfp", .regs = &vfp16, .id = "vfp16" },
        .{ .name = "org.gnu.gdb.arm.neon", .regs = &.{}, .id = "neon" },
    };

    pub fn has(cpu: *Cpu, id: []const u8) bool {
        const fpu = cpu.cfg.model.fpu orelse return false;
        if (std.mem.eql(u8, id, "vfp32")) return fpu.d32;
        if (std.mem.eql(u8, id, "vfp16")) return !fpu.d32;
        if (std.mem.eql(u8, id, "neon")) return fpu.neon and fpu.d32;
        return true;
    }

    pub fn read(cpu: *Cpu, id: u16) u64 {
        return if (id == CPSR) cpu.cpsr() else 0;
    }

    /// CPSR's flags (NZCVQ and GE): a mode or state change is the
    /// guest's to make, through its banked registers.
    pub fn write(cpu: *Cpu, id: u16, v: u64) bool {
        if (id != CPSR) return false;
        const s = &cpu.state;
        const x: u32 = @truncate(v);
        s.nf = (x >> 31) & 1;
        s.zf = (x >> 30) & 1;
        s.cf = (x >> 29) & 1;
        s.vf = (x >> 28) & 1;
        s.qf = (x >> 27) & 1;
        s.ge = (x >> 16) & 0xf;
        return true;
    }
};
