//! ARMv7-M: Cortex-M3/M4 class microcontrollers, running Thumb-2.
//!
//! The first architecture the emulator runs, because it is what most
//! embedded firmware is. Everything the engine needs from an architecture is
//! here -- see `emu/engine.zig` for the interface.

pub const decode = @import("armv7m/decode.zig");
pub const disas = @import("armv7m/disas.zig");
pub const nvic = @import("armv7m/nvic.zig");
pub const cpu = @import("armv7m/cpu.zig");
pub const lift = @import("armv7m/lift.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;

test {
    _ = decode;
    _ = disas;
    _ = nvic;
    _ = cpu;
    _ = lift;
    _ = @import("armv7m/tests.zig");
    _ = @import("armv7m/system_tests.zig");
}
