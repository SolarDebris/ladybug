//! ARMv7-M: Cortex-M3/M4 class microcontrollers, running Thumb-2.
//!
//! The first architecture the emulator runs, because it is what most
//! embedded firmware is. Everything the engine needs from an architecture is
//! here -- see `emu/engine.zig` for the interface.

pub const decode = @import("armv7m/decode.zig");
pub const disas = @import("armv7m/disas.zig");

test {
    _ = decode;
    _ = disas;
}
