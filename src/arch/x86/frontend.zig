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
