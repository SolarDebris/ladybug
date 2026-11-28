//! ladybug as a library.
//!
//! The binary is a thin shell over this. Anything that can be driven from a
//! harness -- snapshot, restore, step, read guest memory -- belongs here rather
//! than in the CLI, so that a fuzzer or an analysis script can use it directly.

const std = @import("std");

pub const kvm = @import("kvm.zig");

pub const mem = @import("mem.zig");
pub const arch = @import("arch/x86_64.zig");
pub const arm = @import("arch/arm.zig");
/// The M-profile ARM frontend (Cortex-M0 to M7).
pub const arm_m = arm.m;
/// The MIPS32 frontend.
pub const mips = @import("arch/mips.zig");
/// The RISC-V32 frontend.
pub const riscv = @import("arch/riscv.zig");
pub const xtensa = @import("arch/xtensa.zig");
/// The x86 frontend's decoder and disassembler (16-, 32- and 64-bit).
pub const x86 = @import("arch/x86.zig");
pub const loader = @import("loader.zig");
/// Firmware containers: Intel HEX, S-records, uImage, FIT, Android boot.
pub const image_formats = @import("image_formats.zig");
pub const fdt = @import("fdt.zig");
/// Finding a raw image's load address (`--base auto`).
pub const basefind = @import("basefind.zig");
/// `ladybug inspect`.
pub const inspect = @import("inspect.zig");
pub const devices = @import("devices.zig");
pub const machine = @import("machine.zig");
pub const snapshot = @import("snapshot.zig");
/// KVM to the interpreter: `emu --from-kvm` and `kvmcheck` (x86).
pub const x86_kvm = @import("x86_kvm.zig");
pub const dump = @import("dump.zig");
pub const ir = @import("ir.zig");
pub const emu = @import("emu.zig");
pub const session = @import("session.zig");
pub const snaptree = @import("snaptree.zig");
pub const emu_debug = @import("emu_debug.zig");
/// The GDB stub over the emu debugger (`emu --gdb`).
pub const gdbstub = @import("gdbstub.zig");
pub const instrument = @import("instrument.zig");
pub const lua_instr = @import("lua_instr.zig");
pub const hle = @import("hle.zig");
/// Reverse execution for a driven session (PLAN.md M28 AN-2).
pub const timeline = @import("timeline.zig");
/// Data-flow queries over the taint tracker (PLAN.md M28 AN-1).
pub const dataflow = @import("dataflow.zig");
pub const capi = @import("capi.zig");
/// Host calls outside the KVM layer, portable to a non-Linux build (PLAN.md M28 PK-1).
pub const host = @import("host.zig");
pub const debugger = @import("debugger.zig");
pub const cli = @import("cli.zig");
/// `--json` output (PLAN.md M27 AG-1).
pub const agent_json = @import("agent_json.zig");
/// The calling conventions the fuzzer needs (PLAN.md M28 FZ-3..5).
pub const fuzz_abi = @import("fuzz_abi.zig");
/// CMSIS-SVD (PLAN.md M27 AG-2).
pub const svd = @import("svd.zig");
/// `ladybug scaffold` (PLAN.md M27 AG-3).
pub const scaffold = @import("scaffold.zig");
pub const modellib = @import("modellib.zig");
/// `ladybug mcp` and `ladybug diff`: the Python package (PLAN.md M27 AG-4/5).
pub const pylaunch = @import("pylaunch.zig");
/// `ladybug identify`: library functions by signature (PLAN.md M28 RH-3).
pub const identify = @import("identify.zig");
/// `ladybug triage`: what an image is, statically (PLAN.md M28 RH-4).
pub const triage = @import("triage.zig");

pub const GuestMemory = mem.GuestMemory;
pub const CpuMode = arch.CpuMode;

pub const version = "0.1.0-dev";

test {
    // Referencing each module pulls its `test` blocks into this compilation, so
    // `zig build test` covers the whole library rather than just this file.
    _ = kvm;
    _ = mem;
    _ = arch;
    _ = arm;
    _ = mips;
    _ = riscv;
    _ = xtensa;
    _ = x86;
    _ = loader;
    _ = image_formats;
    _ = fdt;
    _ = basefind;
    _ = inspect;
    _ = devices;
    _ = machine;
    _ = snapshot;
    _ = dump;
    _ = ir;
    _ = emu;
    _ = session;
    _ = snaptree;
    _ = emu_debug;
    _ = gdbstub;
    _ = instrument;
    _ = lua_instr;
    _ = hle;
    _ = capi;
    _ = host;
    _ = debugger;
    _ = cli;
    _ = agent_json;
    _ = svd;
    _ = scaffold;
    _ = modellib;
    _ = pylaunch;
    _ = identify;
    _ = triage;
    std.testing.refAllDecls(@This());
}
