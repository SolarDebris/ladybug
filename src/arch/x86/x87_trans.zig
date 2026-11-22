//! The x87's transcendental and remainder instructions (PLAN.md M14,
//! X86-4), ported from QEMU 11's target/i386/tcg/fpu_helper.c.

const std = @import("std");
const cpu = @import("cpu.zig");
const State = cpu.State;
const xf = @import("xfloat.zig");

/// D9 F0-F5 (`op` 0x0e) and D9 F8-FF (`op` 0x0f) but FDECSTP, FINCSTP,
/// FSQRT and FRNDINT.
pub fn exec(s: *State, op: u6, rm: u3, e: *xf.Env) void {
    _ = s;
    _ = op;
    _ = rm;
    _ = e;
}
