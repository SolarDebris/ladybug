//! AArch64 (ARMv8-A) as a session runs it (`session.frontends`): a
//! bare-metal boot at EL1, or an arm64 Linux Image where QEMU's `-kernel`
//! puts it, and the A64 listing.

const std = @import("std");
const Io = std.Io;

const emu = @import("../../../emu.zig");
const loader = @import("../../../core/loader.zig");
const session = @import("../../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const disas = @import("disas.zig");
const cpu_mod = @import("cpu.zig");
const regs = @import("../../../frontend/gdbstub/regs.zig");

pub const name = "arm-a64";
pub const arch_names = "armv8a";
pub const Cpu = cpu_mod.Cpu;
pub const State = cpu_mod.State;
pub const status_reg = "pstate";

pub fn claims(desc: *const Machine) bool {
    return desc.aArch() == .v8a;
}

pub fn create(b: *Setup) session.Error!*Cpu {
    const desc = &b.s.desc;
    const opts = b.opts;
    const cpu_name = if (desc.cpu.len == 0) "cortex-a53" else desc.cpu;
    const model = cpu_mod.Model.named(cpu_name) orelse {
        return b.fail("{s}: unknown cpu '{s}' (ladybug models {s})", .{ opts.machine_path, cpu_name, cpu_mod.Model.known });
    };
    // A Linux boot puts the Image and the device tree where QEMU's
    // `-kernel` does: the Image at RAM + its text_offset, moved past
    // QEMU's 2 MiB boot stub when that is smaller; the tree at RAM +
    // min(RAM/2, 128 MiB), as on 32-bit ARM; x0 = the tree.
    var load_at = b.flash_base;
    var dtb_at: ?u64 = null;
    // Firmware ("bios"): QEMU's -bios on virt, with the kernel preloaded
    // (`-device loader`) where TF-A's PRELOADED_BL33_BASE says, RAM +
    // 512 MiB: the firmware at 0 (the secure flash), the device tree at the
    // bottom of RAM as QEMU puts it for firmware, entry at 0 from reset.
    var firmware: ?[]u8 = null;
    defer if (firmware) |f| b.gpa.free(f);
    var fw_dtb_at: ?u32 = null;
    if (desc.bios) |bios| {
        const ram = desc.flashRegion().?;
        firmware = try b.readBeside(bios, 64 << 20, "firmware");
        load_at = ram.base + (512 << 20);
        if (desc.dtb != null) fw_dtb_at = @intCast(ram.base);
    } else if (desc.boot == .linux) {
        const ram = desc.flashRegion().?;
        if (desc.dtb == null) {
            return b.fail("{s}: \"boot\": \"linux\" needs a \"dtb\"", .{opts.machine_path});
        }
        const text_offset = textOffset(b.io, opts.image_path) orelse {
            return b.fail("{s}: not an arm64 Linux Image (no \"ARM\\x64\" magic)", .{opts.image_path});
        };
        load_at = ram.base + (if (text_offset < 2 << 20) text_offset + (2 << 20) else text_offset);
        dtb_at = ram.base + @min(ram.size / 2, 128 << 20);
    }
    // One core: QEMU's boot stub runs first, from reset (`writeBootStub`).
    const stub = desc.boot == .linux and desc.bios == null and desc.cpus == 1;
    const cpu = Cpu.create(b.gpa, &b.s.sys.space, emu.cpumixin.timed(cpu_mod.Config, desc.timebase, .{
        .model = model,
        .fault_log = opts.fault_log,
        .stop_on_fault = opts.stop_on_fault,
        .console = opts.console,
        .psci = desc.psci,
        .gic = if (desc.interrupt_controller) |ic| switch (ic.kind) {
            .gicv2 => .{ .dist = @truncate(ic.base), .cpu = @truncate(ic.cpu_base orelse ic.base + 0x10000) },
            .gicv3 => .{ .v3 = true, .dist = @truncate(ic.base), .cpu = @truncate(ic.redist_base orelse ic.base + 0xa0000), .irqs = @intCast(ic.irqs orelse 288) },
            .pl190, .clint, .plic, .microvm, .pc => null,
        } else null,
        .trace_fp = desc.fpu != null,
        .linux_dtb = if (stub) null else dtb_at,
        .el_max = desc.el_max,
        .cpus = desc.cpus,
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
    // A GICv3's ITS, and LPIs (PLAN.md M29 CV-1).
    if (desc.interrupt_controller) |ic| if (ic.its_base) |its| {
        const g = if (ic.kind == .gicv3) cpu.gic else null;
        (g orelse return b.fail("{s}: \"its_base\" needs a GICv3", .{opts.machine_path})).addIts(&b.s.sys.space, @truncate(its)) catch |e| {
            return b.fail("cannot map the ITS: {t}", .{e});
        };
    };
    // The GICv2's virtualization extension (PLAN.md M25 EL-1).
    if (desc.interrupt_controller) |ic| if (ic.hyp_base) |h| {
        const g = if (ic.kind == .gicv2 and desc.el_max >= 2) cpu.gic else null;
        (g orelse return b.fail("{s}: \"hyp_base\" needs a GICv2 and EL2", .{opts.machine_path})).addVirt(&b.s.sys.space, @truncate(h), @truncate(ic.vcpu_base orelse h + 0x10000)) catch |e| {
            return b.fail("cannot map the GIC's virtual interface: {t}", .{e});
        };
    };
    try b.loadImage(@This(), cpu, load_at);
    errdefer b.s.image.deinit();
    if (dtb_at) |at| try b.loadDtb(@intCast(at));
    if (stub) try writeBootStub(b, desc.flashRegion().?.base, dtb_at.?, b.s.image.entry);
    if (firmware) |f| {
        b.s.sys.space.writeBytes(0, f) catch |e| {
            return b.fail("the firmware does not fit at 0: {t}", .{e});
        };
        if (fw_dtb_at) |at| try b.loadDtb(at);
        b.s.image.entry = 0;
    }
    return cpu;
}

/// QEMU's `-kernel` boot stub (hw/arm/boot.c's bootloader_aarch64,
/// write_bootloader) at the bottom of RAM, and the core's reset there: x0
/// the tree, x1-x3 zero, a branch to the Image -- six instructions a trace
/// from reset has as QEMU's does (PLAN.md M30 EX-4). One core only: with
/// several the stub is time (`smp_boot_ticks`), not instructions.
fn writeBootStub(b: *Setup, at: u64, dtb: u64, entry: u64) session.Error!void {
    const words = [_]u32{
        0x580000c0, // ldr x0, arg
        0xaa1f03e1, // mov x1, xzr
        0xaa1f03e2, // mov x2, xzr
        0xaa1f03e3, // mov x3, xzr
        0x58000084, // ldr x4, entry
        0xd61f0080, // br x4
        @truncate(dtb),
        @truncate(dtb >> 32),
        @truncate(entry),
        @truncate(entry >> 32),
    };
    var bytes: [words.len * 4]u8 = undefined;
    for (words, 0..) |w, i| std.mem.writeInt(u32, bytes[i * 4 ..][0..4], w, .little);
    b.s.sys.space.writeBytes(at, &bytes) catch |e| return b.fail("the boot stub does not fit at {x}: {t}", .{ at, e });
    b.s.image.entry = at;
}

/// With several cores the machine clock starts at the timebase's
/// `boot_ticks`: QEMU's `-kernel` boot stub (write_bootloader's six
/// instructions at the bottom of RAM: x0-x3, the entry, the branch) runs
/// before the Image, on icount (PLAN.md M29 EX-1).
pub const smp_boot_ticks = {};

/// Core `index` of a machine with several (PLAN.md M19): powered off until
/// core 0 asks PSCI's CPU_ON for it, with its own banked GICv2 -- or, on
/// cores with EL3 and no PSCI (QEMU's virt booting a bare ELF at EL3),
/// started at the entry with core 0.
pub fn createSecondary(b: *Setup, primary: *Cpu, index: u8) session.Error!*Cpu {
    if (!b.s.desc.psci and b.s.desc.el_max != 3) return b.fail("{s}: several cores start through PSCI (\"psci\": true) below EL3", .{b.opts.machine_path});
    return Cpu.createSecondary(b.gpa, primary, index) catch |e| {
        return b.fail("cannot create core {d}: {t}", .{ index, e });
    };
}

/// An arm64 Linux Image's text_offset (header bytes 8-15), if the file
/// is one: "ARM\x64" at offset 0x38.
fn textOffset(io: Io, path: []const u8) ?u64 {
    var file = Io.Dir.cwd().openFile(io, path, .{}) catch return null;
    defer file.close(io);
    var hdr: [64]u8 = undefined;
    var buf: [64]u8 = undefined;
    var r = file.reader(io, &buf);
    r.interface.readSliceAll(&hdr) catch return null;
    if (!std.mem.eql(u8, hdr[0x38..0x3c], "ARM\x64")) return null;
    return std.mem.readInt(u64, hdr[8..16], .little);
}

pub fn elfArch(_: *const Cpu) loader.ElfArch {
    return .aarch64;
}

pub fn loadAddr(addr: u64) u64 {
    return addr;
}

/// At the image's entry point.
pub fn reset(cpu: *Cpu, entry: u64) ?Stop {
    return cpu.resetAt(entry);
}

pub fn status(cpu: *Cpu) u64 {
    return cpu.pstate();
}

pub fn traceFlags(cpu: *const Cpu) u32 {
    return cpu.traceFlags();
}

pub fn saveCore(cpu: *const Cpu) Cpu.Core {
    return cpu.saveCore();
}

pub fn listing(_: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
    try disas.listing(w, bytes, addr);
}

/// The GDB stub's registers (src/frontend/gdbstub/regs.zig): GDB's AArch64 core
/// (CPSR as SPSR holds PSTATE) and FPU features, V<n> over the state's
/// two words of Q<n>.
pub const gdb = struct {
    pub const arch = "aarch64";
    /// GDB's AArch64 takes a watchpoint as stopping before the access, and
    /// steps over the access itself.
    pub const watch_before = true;

    const CPSR = 0;

    const core = regs.seq("x", 31, "x", 0, 1, .{ .name = "", .bits = 64, .from = .zero }) ++ [_]regs.Reg{
        .{ .name = "sp", .bits = 64, .type = "data_ptr", .from = .{ .state = "sp" } },
        .{ .name = "pc", .bits = 64, .type = "code_ptr", .from = .{ .state = "pc" } },
        .{ .name = "cpsr", .from = .{ .special = CPSR } },
    };
    const fpu = regs.seq("v", 32, "v", 0, 2, .{ .name = "", .bits = 128, .type = "uint128", .from = .zero }) ++ [_]regs.Reg{
        .{ .name = "fpsr", .group = "float", .from = .{ .state = "fpsr" } },
        .{ .name = "fpcr", .group = "float", .from = .{ .state = "fpcr" } },
    };
    pub const features = [_]regs.Feature{
        .{ .name = "org.gnu.gdb.aarch64.core", .regs = &core },
        .{ .name = "org.gnu.gdb.aarch64.fpu", .regs = &fpu },
    };

    pub fn read(cpu: *Cpu, id: u16) u64 {
        return if (id == CPSR) cpu.pstate() else 0;
    }

    /// NZCV: EL, SPSel and DAIF are the guest's to change.
    pub fn write(cpu: *Cpu, id: u16, v: u64) bool {
        if (id != CPSR) return false;
        const s = &cpu.state;
        s.nf = @truncate((v >> 31) & 1);
        s.zf = @truncate((v >> 30) & 1);
        s.cf = @truncate((v >> 29) & 1);
        s.vf = @truncate((v >> 28) & 1);
        return true;
    }
};
