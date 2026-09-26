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

pub const AddressSpace = space.AddressSpace;
pub const Coverage = coverage.Coverage;
pub const Engine = engine.Engine;
pub const Stop = engine.Stop;

test {
    _ = space;
    _ = coverage;
    _ = engine;
}
