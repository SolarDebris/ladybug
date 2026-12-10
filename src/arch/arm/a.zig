//! The ARM A profile: ARMv4T/ARMv5TE (ARM7TDMI, ARM926EJ-S) now, ARMv7-A as
//! it lands. A32 and Thumb go through the shared decoders and lifter
//! (`../common`); this is the register banks, CPSR/SPSR, the exception
//! model, CP15 and the core interrupt controller.

pub const cpu = @import("a/cpu.zig");
pub const mmu = @import("a/mmu.zig");
pub const pmsa = @import("a/pmsa.zig");
pub const vic = @import("a/vic.zig");
pub const gic = @import("a/gic.zig");
pub const timer = @import("a/timer.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;
/// The session's view of this architecture (`session.frontends`).
pub const Frontend = @import("a/frontend.zig");

test {
    _ = cpu;
    _ = mmu;
    _ = pmsa;
    _ = vic;
    _ = gic;
    _ = timer;
    _ = @import("a/tests.zig");
}
