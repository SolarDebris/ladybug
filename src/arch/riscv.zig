//! RISC-V: RV32IMAC and RV64IMAC with Zicsr and Zifencei; M, S and U
//! modes; Sv32, Sv39 and Sv48 (PLAN.md M13, M20 RV64): the lifter and the
//! CPU, each generic over XLEN.

pub const cpu = @import("riscv/cpu.zig");
pub const disas = @import("riscv/disas.zig");
pub const lift = @import("riscv/lift.zig");
pub const plic = @import("riscv/plic.zig");

pub const Cpu = cpu.Rv32.Cpu;
pub const State = cpu.Rv32.State;
/// The session's view of RV32 (`session.frontends`).
pub const Frontend = @import("riscv/frontend.zig").For(32);
/// ... and of RV64.
pub const Frontend64 = @import("riscv/frontend.zig").For(64);

test {
    _ = cpu;
    _ = disas;
    _ = lift;
    _ = plic;
}
