//! ladybug as a library.
//!
//! The binary is a thin shell over this. Anything that can be driven from a
//! harness -- snapshot, restore, step, read guest memory -- belongs here rather
//! than in the CLI, so that a fuzzer or an analysis script can use it directly.

const std = @import("std");

pub const kvm = struct {
    pub const abi = @import("kvm/abi.zig");
};

pub const version = "0.1.0-dev";

test {
    // Referencing the module pulls its `test` blocks into this compilation, so
    // `zig build test` covers the whole library rather than just this file.
    _ = kvm.abi;
    std.testing.refAllDecls(@This());
}
