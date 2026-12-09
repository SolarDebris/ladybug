//! The M profile as a session runs it (`session.frontends`): the machine
//! file's core, the vector-table reset, the T32 listing.

const std = @import("std");

const emu = @import("../../../emu.zig");
const loader = @import("../../../core/loader.zig");
const session = @import("../../../core/session.zig");
const Setup = session.Setup;
const Machine = emu.machine_file.Machine;
const Stop = emu.engine.Stop;
const disas = @import("../common/disas.zig");
const cpu_mod = @import("cpu.zig");
const regs = @import("../../../frontend/gdbstub/regs.zig");

pub const name = "arm-m";
pub const arch_names = "armv6m, armv7m, armv8m.base, armv8m.main, armv8.1m.main";
pub const Cpu = cpu_mod.Cpu;
pub const State = cpu_mod.State;
pub const status_reg = "xpsr";

pub fn claims(desc: *const Machine) bool {
    return desc.isMProfile();
}

pub fn create(b: *Setup) session.Error!*Cpu {
    const desc = &b.s.desc;
    const opts = b.opts;
    // No "cpu": the arch's representative core ("armv6m" is a Cortex-M0,
    // "armv8m.main" a Cortex-M33).
    const march = desc.mArch().?;
    const cpu_name = if (desc.cpu.len == 0) march.defaultCpu() else desc.cpu;
    var model = cpu_mod.Model.named(cpu_name) orelse {
        return b.fail("{s}: unknown cpu '{s}' (ladybug models {s}; also accepted: {s})", .{ opts.machine_path, desc.cpu, cpu_mod.Model.known, emu.machine_file.cpu_alias_help });
    };
    // "fpu" overrides the core's FPU, and puts the FP registers in traces.
    var trace_fp = false;
    if (desc.fpu) |fpu| {
        model.fpu = cpu_mod.Model.fpuNamed(fpu) orelse {
            return b.fail("{s}: unknown fpu '{s}' (none, fpv4-sp, fpv5-sp, fpv5-dp)", .{ opts.machine_path, fpu });
        };
        if (model.fpu != null and model.profile == .v6m) {
            return b.fail("{s}: an ARMv6-M core has no FPU", .{opts.machine_path});
        }
        trace_fp = model.fpu != null;
    }
    const is_v6m = model.profile == .v6m;
    const arch_ok = switch (march) {
        .v6m => is_v6m,
        // "armv7m" is also where a v6-M cpu name used to go.
        .v7m => model.profile == .v7m or model.profile == .v7em or is_v6m,
        .v8m_base => model.profile == .v8m_base,
        .v8m_main => model.profile == .v8m_main,
        .v81m_main => model.profile == .v81m_main,
    };
    if (desc.isV6m() != is_v6m or !arch_ok) {
        return b.fail("{s}: cpu '{s}' is not an {s} core", .{ opts.machine_path, cpu_name, desc.arch });
    }
    const cpu = Cpu.create(b.gpa, &b.s.sys.space, .{
        .model = model,
        .systick = desc.systick,
        .vector_table = @truncate(opts.vector_table orelse desc.vector_table),
        // ARMv6-M cores implement 32 IRQs and 2 priority bits.
        .num_irq = desc.nvic_irqs orelse if (is_v6m) 32 else 64,
        .prio_bits = @intCast(desc.nvic_prio_bits orelse if (is_v6m) @as(u32, 2) else 8),
        .console = opts.console,
        .semihosting = opts.semihosting orelse desc.semihosting,
        .stop_on_fault = opts.stop_on_fault,
        .fault_log = opts.fault_log,
        .trace_fp = trace_fp,
        .idau = switch (desc.idau) {
            .none => .none,
            .armsse => .{ .armsse = .{ .nsc = desc.idau_nsc } },
        },
        .vector_table_ns = @truncate(desc.vector_table_ns),
        .irq_trigger = if (desc.interrupts) |it| .{
            .mode = if (it.round_robin) .round_robin else .fuzzed,
            .every = it.every,
            .irqs = it.irqs,
        } else null,
        .cpus = desc.cpus,
    }) catch |e| {
        if (e == error.SmpNeedsNoSecurity) return b.fail("{s}: several cores with the Security Extension are not modelled", .{opts.machine_path});
        return b.fail("cannot map the Cortex-M system control space: {t}", .{e});
    };
    errdefer cpu.destroy(b.gpa);
    b.adopt(@This(), cpu);
    try b.loadImage(@This(), cpu, b.flash_base);
    return cpu;
}

/// Core `index` of a machine with several (PLAN.md M32 RE-6): its own
/// NVIC and SysTick, reset from the same vector table as core 0.
pub fn createSecondary(b: *Setup, primary: *Cpu, index: u8) session.Error!*Cpu {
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

/// Through the vector table: the image's entry is not where an M-profile
/// core starts.
pub fn reset(cpu: *Cpu, _: u64) ?Stop {
    return cpu.reset();
}

pub fn status(cpu: *Cpu) u64 {
    return cpu.xpsr();
}

pub fn traceFlags(cpu: *const Cpu) u32 {
    return cpu.traceFlags();
}

pub fn saveCore(cpu: *const Cpu) Cpu.Core {
    var core = cpu.saveCore();
    // A stop naming a plugin's message is not a state to carry.
    if (core.stop) |s| if (s == .plugin_error) {
        core.stop = null;
    };
    if (core.deferred_stop) |s| if (s == .plugin_error) {
        core.deferred_stop = null;
    };
    return core;
}

pub fn listing(cpu: *const Cpu, w: *std.Io.Writer, bytes: []const u8, addr: u64) !void {
    try disas.listingFor(w, cpu.cfg.model.profile, bytes, @truncate(addr));
}

/// The GDB stub's registers (src/frontend/gdbstub/regs.zig): GDB's M-profile
/// features, as QEMU serves them. xPSR is composed; MSP and PSP are r13
/// and `other_sp` by SPSEL and the mode; the Security Extension's banked
/// pair is the running state's or the other bank's.
pub const gdb = struct {
    pub const arch = "arm";
    /// GDB's ARM takes a watchpoint as stopping before the access, and
    /// steps over the access itself.
    pub const watch_before = true;

    const XPSR = 0;
    const MSP = 1;
    const PSP = 2;
    const MSP_NS = 3;
    const PSP_NS = 4;
    const MSP_S = 5;
    const PSP_S = 6;

    const core = regs.seq("r", 13, "r", 0, 1, .{ .name = "", .from = .zero }) ++ [_]regs.Reg{
        .{ .name = "sp", .type = "data_ptr", .from = .{ .state = "r13" } },
        .{ .name = "lr", .from = .{ .state = "r14" } },
        .{ .name = "pc", .type = "code_ptr", .from = .{ .state = "r15" } },
        .{ .name = "xpsr", .regnum = 25, .from = .{ .special = XPSR } },
    };
    const vfp = regs.seq("d", 16, "s", 0, 2, .{ .name = "", .bits = 64, .type = "ieee_double", .from = .zero }) ++
        [_]regs.Reg{.{ .name = "fpscr", .group = "float", .from = .{ .state = "fpscr" } }};
    const system = [_]regs.Reg{
        .{ .name = "msp", .type = "data_ptr", .group = "system", .from = .{ .special = MSP } },
        .{ .name = "psp", .type = "data_ptr", .group = "system", .from = .{ .special = PSP } },
        .{ .name = "primask", .bits = 8, .group = "system", .from = .{ .state = "primask" } },
        .{ .name = "basepri", .bits = 8, .group = "system", .from = .{ .state = "basepri" } },
        .{ .name = "faultmask", .bits = 8, .group = "system", .from = .{ .state = "faultmask" } },
        .{ .name = "control", .bits = 8, .group = "system", .from = .{ .state = "control" } },
    };
    const secext = [_]regs.Reg{
        .{ .name = "msp_ns", .type = "data_ptr", .group = "system", .from = .{ .special = MSP_NS } },
        .{ .name = "psp_ns", .type = "data_ptr", .group = "system", .from = .{ .special = PSP_NS } },
        .{ .name = "msp_s", .type = "data_ptr", .group = "system", .from = .{ .special = MSP_S } },
        .{ .name = "psp_s", .type = "data_ptr", .group = "system", .from = .{ .special = PSP_S } },
    };
    pub const features = [_]regs.Feature{
        .{ .name = "org.gnu.gdb.arm.m-profile", .regs = &core },
        .{ .name = "org.gnu.gdb.arm.vfp", .regs = &vfp, .id = "vfp" },
        .{ .name = "org.gnu.gdb.arm.m-system", .regs = &system },
        .{ .name = "org.gnu.gdb.arm.secext", .regs = &secext, .id = "secext" },
    };

    pub fn has(cpu: *Cpu, id: []const u8) bool {
        if (std.mem.eql(u8, id, "vfp")) return cpu.cfg.model.fpu != null;
        if (std.mem.eql(u8, id, "secext")) return cpu.cfg.model.security;
        return true;
    }

    pub fn read(cpu: *Cpu, id: u16) u64 {
        const sec = cpu.isSecure();
        const o = cpu.v8.other;
        return switch (id) {
            XPSR => cpu.xpsr(),
            MSP => cpu.msp(),
            PSP => cpu.psp(),
            MSP_NS => if (sec) o.msp else cpu.msp(),
            PSP_NS => if (sec) o.psp else cpu.psp(),
            MSP_S => if (sec) cpu.msp() else o.msp,
            PSP_S => if (sec) cpu.psp() else o.psp,
            else => 0,
        };
    }

    pub fn write(cpu: *Cpu, id: u16, v: u64) bool {
        const x: u32 = @truncate(v);
        const sec = cpu.isSecure();
        const o = &cpu.v8.other;
        switch (id) {
            XPSR => cpu.setXpsr(x),
            MSP => cpu.setMsp(x),
            PSP => cpu.setPsp(x),
            MSP_NS => if (sec) {
                o.msp = x;
            } else cpu.setMsp(x),
            PSP_NS => if (sec) {
                o.psp = x;
            } else cpu.setPsp(x),
            MSP_S => if (sec) cpu.setMsp(x) else {
                o.msp = x;
            },
            PSP_S => if (sec) cpu.setPsp(x) else {
                o.psp = x;
            },
            else => return false,
        }
        return true;
    }
};
