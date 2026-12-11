//! ladybug as a library.
//!
//! The binary is a thin shell over this. Anything that can be driven from a
//! harness -- snapshot, restore, step, read guest memory -- belongs here rather
//! than in the CLI, so that a fuzzer or an analysis script can use it directly.

const std = @import("std");

pub const kvm = @import("kvm.zig");

pub const mem = @import("kvm/mem.zig");
pub const arch = @import("kvm/x86_64.zig");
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
pub const loader = @import("core/loader.zig");
/// Firmware containers: Intel HEX, S-records, uImage, FIT, Android boot.
pub const image_formats = @import("core/image_formats.zig");
pub const fdt = @import("core/fdt.zig");
/// Finding a raw image's load address (`--base auto`).
pub const basefind = @import("analysis/basefind.zig");
/// `ladybug inspect`.
pub const inspect = @import("analysis/inspect.zig");
pub const devices = @import("kvm/devices.zig");
pub const machine = @import("kvm/machine.zig");
pub const snapshot = @import("kvm/snapshot.zig");
/// KVM to the interpreter: `emu --from-kvm` and `kvmcheck` (x86).
pub const x86_kvm = @import("core/x86_kvm.zig");
pub const dump = @import("core/dump.zig");
pub const ir = @import("ir.zig");
pub const emu = @import("emu.zig");
pub const session = @import("core/session.zig");
pub const snaptree = @import("core/snaptree.zig");
/// A linked set of machines on one clock (PLAN.md M33 FT-12).
pub const linkset = @import("core/linkset.zig");
pub const linksnap = @import("core/linksnap.zig");
pub const linkpeer = @import("core/linkpeer.zig");
/// `ladybug link` (PLAN.md M33 FT-12).
pub const link_cli = @import("frontend/link_cli.zig");
pub const emu_debug = @import("frontend/emu_debug.zig");
/// The GDB stub over the emu debugger (`emu --gdb`).
pub const gdbstub = @import("frontend/gdbstub.zig");
pub const instrument = @import("analysis/instrument.zig");
pub const lua_instr = @import("analysis/lua_instr.zig");
pub const hle = @import("rehost/hle.zig");
/// Reverse execution for a driven session (PLAN.md M28 AN-2).
pub const timeline = @import("core/timeline.zig");
/// Data-flow queries over the taint tracker (PLAN.md M28 AN-1).
pub const dataflow = @import("analysis/dataflow.zig");
/// Concolic queries over the symbolic tracker (PLAN.md M33 FT-13).
pub const solve = @import("analysis/solve.zig");
pub const capi = @import("frontend/capi.zig");
/// Host calls outside the KVM layer, portable to a non-Linux build (PLAN.md M28 PK-1).
pub const host = @import("core/host.zig");
pub const debugger = @import("frontend/debugger.zig");
/// The KVM machine under that debugger (`ladybug run -i`).
pub const kvm_debugger = @import("kvm/debugger.zig");
/// The KVM commands: `run`, `info`, `snapshot FILE`, `kvmcheck` (PLAN.md M32 ST-14).
pub const kvm_cli = @import("frontend/kvm_cli.zig");
pub const cli = @import("frontend/cli.zig");
/// `--json` output (PLAN.md M27 AG-1).
pub const agent_json = @import("frontend/agent_json.zig");
/// `ladybug disas`'s labels from an ELF's symbols (PLAN.md M32 RE-4).
pub const disas_labels = @import("frontend/disas_labels.zig");
/// One `ladybug emu` run, composed, and the parts other runs share (PLAN.md M32 ST-12).
pub const emu_run = @import("frontend/emu_run.zig");
/// The calling conventions the fuzzer needs (PLAN.md M28 FZ-3..5).
pub const fuzz_abi = @import("fuzz/fuzz_abi.zig");
/// CMSIS-SVD (PLAN.md M27 AG-2).
pub const svd = @import("analysis/svd.zig");
/// `ladybug scaffold` (PLAN.md M27 AG-3).
pub const scaffold = @import("rehost/scaffold.zig");
pub const modellib = @import("rehost/modellib.zig");
/// `ladybug mcp` and `ladybug diff`: the Python package (PLAN.md M27 AG-4/5).
pub const pylaunch = @import("frontend/pylaunch.zig");
/// `ladybug identify`: library functions by signature (PLAN.md M28 RH-3).
pub const identify = @import("analysis/identify.zig");
/// `ladybug triage`: what an image is, statically (PLAN.md M28 RH-4).
pub const triage = @import("analysis/triage.zig");
/// `ladybug unpack`: update files and filesystems (PLAN.md M33 FT-1).
pub const unpack = @import("analysis/unpack.zig");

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
    _ = linkset;
    _ = linksnap;
    _ = linkpeer;
    _ = link_cli;
    _ = emu_debug;
    _ = gdbstub;
    _ = instrument;
    _ = lua_instr;
    _ = hle;
    _ = capi;
    _ = host;
    _ = debugger;
    _ = kvm_debugger;
    _ = kvm_cli;
    _ = cli;
    _ = agent_json;
    _ = disas_labels;
    _ = emu_run;
    _ = svd;
    _ = scaffold;
    _ = modellib;
    _ = pylaunch;
    _ = identify;
    _ = triage;
    _ = unpack;
    std.testing.refAllDecls(@This());
}
