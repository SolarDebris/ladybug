//! Xtensa (PLAN.md M20): a core lifter and CPU parameterised by a core
//! configuration (config.zig), as QEMU's target/xtensa is -- dc233c,
//! lx106, and the ESP32's esp32 with its SoC blocks (esp32.zig, PLAN.md
//! M23).

pub const config = @import("xtensa/config.zig");
pub const cpu = @import("xtensa/cpu.zig");
pub const decode = @import("xtensa/decode.zig");
pub const disas = @import("xtensa/disas.zig");
pub const lift = @import("xtensa/lift.zig");
pub const mmu = @import("xtensa/mmu.zig");
const frontend = @import("xtensa/frontend.zig");

/// The session's view of each configuration (`session.frontends`).
pub const FrontendDc233c = frontend.Dc233c;
pub const FrontendLx106 = frontend.Lx106;
pub const FrontendEsp32 = frontend.Esp32;
pub const FrontendEsp32s3 = frontend.Esp32s3;
pub const esp32s3 = @import("xtensa/esp32s3.zig");
pub const tie = @import("xtensa/tie.zig");
pub const esp32 = @import("xtensa/esp32.zig");

test {
    _ = config;
    _ = cpu;
    _ = decode;
    _ = disas;
    _ = lift;
    _ = mmu;
    _ = esp32;
    _ = esp32s3;
    _ = tie;
}
