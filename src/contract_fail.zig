//! Must not compile: `zig build test` builds this and expects the frontend
//! contract's error (src/emu/contract.zig), naming the declaration missing
//! and the one with the wrong signature. Here, at the top of src/, so that
//! its imports stay inside the module's directory, as
//! plugin_abi_verify.zig is.

const engine = @import("emu/engine.zig");

/// A frontend that forgot `pc` and returns `mode` as a u32.
const Half = struct {
    pub fn mode(_: *Half) u32 {
        return 0;
    }
};

comptime {
    _ = engine.Engine(Half);
}
