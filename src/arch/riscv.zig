//! RISC-V32 (RV32IMAC with Zicsr and Zifencei; M, S and U modes; PLAN.md
//! M13): the lifter and the CPU.

pub const cpu = @import("riscv/cpu.zig");
pub const disas = @import("riscv/disas.zig");
pub const lift = @import("riscv/lift.zig");
pub const plic = @import("riscv/plic.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;
/// The session's view of this architecture (`session.frontends`).
pub const Frontend = @import("riscv/frontend.zig");

test {
    _ = cpu;
    _ = disas;
    _ = lift;
    _ = plic;
}
