//! The emulator: what runs a guest when KVM cannot.
//!
//! Embedded firmware is ARM, MIPS or RISC-V, and KVM on an x86 host runs none
//! of them. This half of ladybug lifts guest code to the IR and interprets it
//! against an address space of RAM, ROM and peripherals. Every guest access
//! passes through one function there, which is where tracing, fuzzing and
//! data injection attach.

pub const space = @import("emu/space.zig");
pub const coverage = @import("emu/coverage.zig");
pub const engine = @import("emu/engine.zig");
pub const contract = @import("emu/contract.zig");
pub const plugin = @import("emu/plugins/plugin.zig");
pub const device = @import("emu/plugins/device.zig");
pub const lua_plugin = @import("emu/plugins/lua_plugin.zig");
pub const machine_file = @import("core/machine_file.zig");
pub const system = @import("emu/system.zig");
pub const schedule = @import("emu/schedule.zig");
pub const mt = @import("emu/mt.zig");
pub const inject = @import("emu/modelling/inject.zig");
pub const mmio_stats = @import("emu/modelling/mmio_stats.zig");
pub const native_mmio = @import("emu/plugins/native_mmio.zig");
pub const mmio_model = @import("emu/modelling/mmio_model.zig");
pub const mmio_infer = @import("emu/modelling/mmio_infer.zig");
pub const triage = @import("fuzz/triage.zig");
pub const fuzz = @import("fuzz/fuzz.zig");
pub const i2s = @import("emu/io/i2s.zig");
pub const sanitizer = @import("fuzz/sanitizer.zig");
pub const crashes = @import("fuzz/crashes.zig");
pub const streams = @import("fuzz/streams.zig");
pub const trace = @import("emu/trace.zig");
pub const snapfile = @import("emu/snapfile.zig");
pub const snapcopy = @import("emu/snapcopy.zig");
pub const cpumixin = @import("emu/cpumixin.zig");
pub const input_log = @import("emu/io/input_log.zig");
pub const output_watch = @import("emu/io/output_watch.zig");
pub const snapdiff = @import("emu/snapdiff.zig");
pub const drcov = @import("emu/drcov.zig");
pub const profile = @import("emu/profile.zig");
pub const mmio_report = @import("emu/modelling/mmio_report.zig");
pub const hostio = @import("emu/io/hostio.zig");
pub const netdev = @import("emu/io/netdev.zig");
pub const usbdev = @import("emu/io/usbdev.zig");
pub const candev = @import("emu/io/candev.zig");
pub const usbip = @import("emu/io/usbip.zig");
pub const mmio_log = @import("emu/modelling/mmio_log.zig");

pub const AddressSpace = space.AddressSpace;
pub const Coverage = coverage.Coverage;
pub const Engine = engine.Engine;
pub const Stop = engine.Stop;

test {
    _ = space;
    _ = coverage;
    _ = engine;
    _ = contract;
    _ = plugin;
    _ = device;
    _ = lua_plugin;
    _ = machine_file;
    _ = system;
    _ = schedule;
    _ = mt;
    _ = fuzz;
    _ = snapcopy;
    _ = cpumixin;
    _ = i2s;
    _ = sanitizer;
    _ = crashes;
    _ = streams;
    _ = trace;
    _ = snapfile;
    _ = input_log;
    _ = output_watch;
    _ = snapdiff;
    _ = drcov;
    _ = profile;
    _ = inject;
    _ = mmio_stats;
    _ = mmio_report;
    _ = native_mmio;
    _ = mmio_model;
    _ = mmio_infer;
    _ = triage;
    _ = hostio;
    _ = netdev;
    _ = usbdev;
    _ = candev;
    _ = usbip;
    _ = mmio_log;
}
