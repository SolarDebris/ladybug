//! x86 (16-, 32- and 64-bit; PLAN.md M14): the decoder, the disassembler,
//! the lifter and the CPU. The KVM half's boot state lives in x86_64.zig.

pub const cpu = @import("x86/cpu.zig");
pub const decode = @import("x86/decode.zig");
pub const disas = @import("x86/disas.zig");
pub const lift = @import("x86/lift.zig");
pub const paging = @import("x86/paging.zig");
pub const xfloat = @import("x86/xfloat.zig");
pub const simd = @import("x86/simd.zig");
pub const x87 = @import("x86/x87.zig");
pub const board = @import("x86/board.zig");
pub const fw_cfg = @import("x86/fw_cfg.zig");
pub const pc = @import("x86/pc.zig");
pub const kvm_state = @import("x86/kvm_state.zig");
pub const tests = @import("x86/gen/tests.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;
/// The session's view of this architecture (`session.frontends`).
pub const Frontend = @import("x86/frontend.zig");

test {
    _ = cpu;
    _ = decode;
    _ = disas;
    _ = lift;
    _ = paging;
    _ = xfloat;
    _ = simd;
    _ = x87;
    _ = board;
    _ = fw_cfg;
    _ = pc;
    _ = kvm_state;
    _ = tests;
}
