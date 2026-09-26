//! ladybug as a library.
//!
//! The binary is a thin shell over this. Anything that can be driven from a
//! harness -- snapshot, restore, step, read guest memory -- belongs here rather
//! than in the CLI, so that a fuzzer or an analysis script can use it directly.

const std = @import("std");

pub const kvm = @import("kvm.zig");

pub const mem = @import("mem.zig");
pub const arch = @import("arch/x86_64.zig");
pub const armv7m = @import("arch/armv7m.zig");
pub const loader = @import("loader.zig");
pub const devices = @import("devices.zig");
pub const machine = @import("machine.zig");
pub const snapshot = @import("snapshot.zig");
pub const dump = @import("dump.zig");
pub const ir = @import("ir.zig");
pub const emu = @import("emu.zig");
pub const session = @import("session.zig");
pub const debugger = @import("debugger.zig");
pub const cli = @import("cli.zig");

pub const GuestMemory = mem.GuestMemory;
pub const CpuMode = arch.CpuMode;

pub const version = "0.1.0-dev";

test {
    // Referencing each module pulls its `test` blocks into this compilation, so
    // `zig build test` covers the whole library rather than just this file.
    _ = kvm;
    _ = mem;
    _ = arch;
    _ = armv7m;
    _ = loader;
    _ = devices;
    _ = machine;
    _ = snapshot;
    _ = dump;
    _ = ir;
    _ = emu;
    _ = session;
    _ = debugger;
    _ = cli;
    std.testing.refAllDecls(@This());
}
