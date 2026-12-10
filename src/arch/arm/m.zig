//! The ARM M profile: Cortex-M0/M0+/M1 (ARMv6-M), M3 (ARMv7-M), M4/M7
//! (ARMv7E-M). The T32 decoder and lifter are shared (`../common`); this is
//! the register state, the System Control Space and the exception model.

pub const decode = @import("common/decode.zig");
pub const disas = @import("common/disas.zig");
pub const lift = @import("common/lift.zig");
pub const nvic = @import("m/nvic.zig");
pub const mpu = @import("m/mpu.zig");
pub const cpu = @import("m/cpu.zig");

pub const Cpu = cpu.Cpu;
pub const State = cpu.State;
/// The session's view of this architecture (`session.frontends`).
pub const Frontend = @import("m/frontend.zig");

test {
    _ = nvic;
    _ = mpu;
    _ = cpu;
    _ = @import("m/gen/tests.zig");
    _ = @import("m/system_tests.zig");
}
