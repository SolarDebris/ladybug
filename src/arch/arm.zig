//! ARM: what the profiles share, and each profile's system model.
//!
//!   common/  the T32 decoder, disassembler and lifter (M and A profiles
//!            share the encodings; they differ in the system instructions,
//!            which go through profile helpers), and -- as it lands -- the
//!            VFP/NEON decoder and softfloat.
//!   m/       the M profile (ARMv6-M, ARMv7-M, ARMv7E-M): register state,
//!            NVIC/SysTick/SCB, the M exception model.
//!
//! The A profile (A32/T32 with banked modes, CP15, MMU, GIC) is to live
//! beside `m/`, reusing `common/`. See PLAN.md, M12.

pub const common = struct {
    pub const decode = @import("arm/common/decode.zig");
    pub const decode_a32 = @import("arm/common/decode_a32.zig");
    pub const emit = @import("arm/common/emit.zig");
    pub const disas = @import("arm/common/disas.zig");
    pub const lift = @import("arm/common/lift.zig");
    pub const dsp = @import("arm/common/dsp.zig");
    pub const softfloat = @import("../ir/softfloat.zig");
    pub const vfp = @import("arm/common/vfp.zig");
};

pub const m = @import("arm/m.zig");
pub const a = @import("arm/a.zig");
pub const a64 = @import("arm/a64.zig");

test {
    _ = common.decode;
    _ = common.decode_a32;
    _ = common.disas;
    _ = common.lift;
    _ = common.dsp;
    _ = common.softfloat;
    _ = common.vfp;
    _ = m;
    _ = a;
    _ = a64;
}
