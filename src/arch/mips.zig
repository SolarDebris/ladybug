//! MIPS32 (MIPS32 Release 2, big- and little-endian; PLAN.md M13): the
//! lifter and the CPU -- register state, coprocessor 0 and, as the steps
//! land, exceptions, the TLB and interrupts.

pub const cpu = @import("mips/cpu.zig");
pub const disas = @import("mips/disas.zig");
pub const lift = @import("mips/lift.zig");
pub const tlb = @import("mips/tlb.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;
/// The session's view of this architecture (`session.frontends`).
pub const Frontend = @import("mips/frontend.zig");

test {
    _ = cpu;
    _ = disas;
    _ = lift;
    _ = tlb;
}
