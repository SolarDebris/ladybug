//! AArch64 (ARMv8-A): the A64 lifter and the AArch64 CPU -- register
//! state, exceptions, system registers, and (as PLAN.md M12.4 part 5
//! lands) the MMU, timer and GIC. Shares only the condition-code emitter
//! with the 32-bit ARM code; the encodings have nothing else in common.

pub const cpu = @import("a64/cpu.zig");
pub const lift = @import("a64/lift.zig");
pub const mmu = @import("a64/mmu.zig");
pub const fp = @import("a64/fp.zig");
pub const advsimd = @import("a64/advsimd.zig");
pub const crypto = @import("a64/crypto.zig");
pub const disas = @import("a64/disas.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;
/// The session's view of this architecture (`session.frontends`).
pub const Frontend = @import("a64/frontend.zig");

test {
    _ = cpu;
    _ = lift;
    _ = mmu;
    _ = fp;
    _ = advsimd;
    _ = crypto;
    _ = disas;
}
