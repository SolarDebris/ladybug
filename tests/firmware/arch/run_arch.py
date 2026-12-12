#!/usr/bin/env python3
"""Per-architecture acceptance runner: build each arch's ground-truth tests,
run them on the right QEMU board, and diff UART against the recorded expected/
output. A companion to the Cortex-M ../run.py; once ladybug grows each
frontend, point --ladybug at it and this compares its output/trace instead.

    arch/run_arch.py [--arch v6m|dspvfp|a32|v7a|v8a32|r5|r52|a64|mips|mipsel|riscv|riscv64|xtensa|xtensa-lx106|x86|all] [--ladybug BIN]

Each arch declares its QEMU board, CPU and (proposed) ladybug trace format.
With --ladybug, every test is also run through `ladybug emu` and its UART is
compared (trace diffing is left to the per-arch oracles: ../oracle_qemu.py for
Cortex-M, ../oracle_a32.py for A32/v7-A, ../oracle_mips.py for MIPS; A64 uses
Unicorn/QEMU as in ../oracle_a32.py's A64 sibling).
"""
from __future__ import annotations

import argparse
import glob
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from oracle_riscv import CPU as RISCV_CPU, CPU64 as RISCV_CPU64  # noqa: E402
from oracle_riscv import GC_CPU as RISCV_GC_CPU, GC_CPU64 as RISCV_GC_CPU64  # noqa: E402
from oracle_riscv import H_CPU64 as RISCV_H_CPU64  # noqa: E402
import oracle_x86  # noqa: E402
import oracle_xtensa  # noqa: E402
import qemu_oracle  # noqa: E402

# The Malta oracle's clock (see "mips" below).
MALTA_ICOUNT = "-icount shift=3,sleep=off"

# The RISC-V tests of the gc hart (PLAN.md M24).
RISCV_GC_TESTS = ("t_fp", "t_bitmanip", "t_fszero")
# ... and of the RV64 hart with H (M24 RVF-4).
RISCV_H_TESTS = ("t_hyp", "t_hyp2", "t_hyp3")

# arch -> (subdir, build cmd, qemu cmd template, cpu, trace-format proposal)
ARCHES = {
    "v6m": dict(
        dir="v6m", make=["make", "-s"],
        board="microbit", qemu="qemu-system-arm", cpu="cortex-m0",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr xpsr  (same as v7-M; xpsr with no IT bits)",
        oracle="oracle_qemu.py", omachine="microbit", unicorn=False,
        lmachine="../machines/nrf51-microbit.json"),
    "dspvfp": dict(
        dir="dspvfp", make=["make", "-s"],
        board="netduinoplus2", qemu="qemu-system-arm", cpu="cortex-m4",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr xpsr s0-s31 fpscr",
        oracle="oracle_qemu.py", omachine="netduinoplus2", unicorn=False, oflags=["--fpu"],
        lmachine="../machines/stm32f4-fpu.json"),
    "a32": dict(
        dir="a32", make=["make", "-s", "ARCH=v5te"],
        board="versatilepb", qemu="qemu-system-arm", cpu="arm926",
        elfs="build/v5te/*.elf",
        trace="pc r0-r12 sp lr cpsr  (pc=r15, sp=r13, lr=r14; cpsr full)",
        oracle="oracle_a32.py", omachine="versatilepb",
        # QEMU's UART run on -icount time: on real time a loaded host
        # (the gate runs its checks side by side) changed what t_irq saw.
        qemu_extra=["-icount", "shift=3,sleep=off"],
        lmachine="../../../machines/versatilepb.json"),
    "v7a": dict(
        dir="v7a", make=["make", "-s"],
        board="virt", qemu="qemu-system-arm", cpu="cortex-a15",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr cpsr  (as A32; --trace-sys adds SCTLR/TTBR/DACR)",
        oracle="oracle_a32.py", omachine="virt", oflags=["--mem", "256"],
        qemu_extra=["-icount", "shift=3,sleep=off"],   # as a32's
        lmachine="../../../machines/virt-a15.json",
        # t_smp has two cores, core 1 started by PSCI (PLAN.md M30 EX-4).
        qemu_test_extra={"t_smp": ["-smp", "2"]},
        # t_idregs_a9: the Cortex-A9's identification registers, on the
        # board QEMU has it on (virt takes no A9; PLAN.md M32 EX-7).
        boards={"t_idregs_a9": "vexpress-a9"}, cpus={"t_idregs_a9": "cortex-a9"},
        omachines={"t_idregs_a9": "vexpress-a9"}, otest_flags={"t_idregs_a9": ["--cpu", "cortex-a9"]},
        lmachines={"t_smp": "../../../machines/virt-a15-smp2.json",
                   "t_idregs_a9": "../../../machines/vexpress-a9-bare.json"}),
    # ARMv8-A's AArch32 on QEMU's 32-bit `max` (PLAN.md M29 CV-1).
    "v8a32": dict(
        dir="v8a32", make=["make", "-s"],
        board="virt", qemu="qemu-system-arm", cpu="max",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr cpsr  (as A32)",
        oracle="oracle_a32.py", omachine="virt", oflags=["--mem", "256", "--cpu", "max"],
        qemu_extra=["-icount", "shift=3,sleep=off"],   # as v7a's
        lmachine="../../../machines/virt-max.json"),
    "a64": dict(
        dir="a64", make=["make", "-s"],
        board="virt,gic-version=3", qemu="qemu-system-aarch64", cpu="cortex-a53",
        elfs="build/*.elf",
        trace="pc x0-x30 sp nzcv el daif spsel (%016x)",
        oracle="oracle_a64.py", omachine=None,
        lmachine="../../../machines/virt-a53.json",
        # Tests of the GICv2 run on virt's default GIC (oracle_a64.py's
        # board too); the rest keep gic-version=3 for t_gicv3. t_fp16
        # reports ID_AA64PFR0, whose GIC field says which.
        boards={"t_gic2": "virt", "t_timer": "virt", "t_fp16": "virt", "t_wfe": "virt",
                "t_el3": "virt,secure=on,virtualization=on", "t_el2": "virt,virtualization=on",
                "t_el3b": "virt,secure=on,virtualization=on", "t_el2b": "virt,virtualization=on",
                "t_gic2s": "virt,secure=on,virtualization=on",
                "t_el2c": "virt,virtualization=on", "t_vgic": "virt,virtualization=on",
                "t_vgic3": "virt,gic-version=3,virtualization=on",
                "t_cnthctl": "virt,virtualization=on", "t_smp3": "virt,secure=on,virtualization=on",
                "t_smp4": "virt,secure=on,virtualization=on"},
        # t_smp3 and t_smp4 have two cores.
        qemu_test_extra={"t_smp3": ["-smp", "2"], "t_smp4": ["-smp", "2"],
                         # QEMU's max, for its AArch32 additions (PLAN.md M30 CV-3).
                         "t_aa32v82": ["-cpu", "max"]},
        # ... and ladybug runs t_gicv3 on a GICv3 machine of its own, the
        # EL2/EL3 tests on cores with EL2 and EL3 (PLAN.md M20, EL3-1..3).
        lmachines={"t_aa32v82": "../../../machines/virt-max64.json",
                   "t_gicv3": "../../../machines/virt-a53-gicv3.json",
                   "t_its": "../../../machines/virt-a53-gicv3.json",
                   "t_gicv3b": "../../../machines/virt-a53-gicv3.json",
                   "t_gicv3c": "../../../machines/virt-a53-gicv3.json",
                   "t_el3": "../../../machines/virt-a53-secure.json",
                   "t_el2": "../../../machines/virt-a53-el2.json",
                   "t_el3b": "../../../machines/virt-a53-secure.json",
                   "t_gic2s": "../../../machines/virt-a53-secure.json",
                   "t_el2b": "../../../machines/virt-a53-el2.json",
                   "t_el2c": "../../../machines/virt-a53-el2.json",
                   "t_vgic": "../../../machines/virt-a53-el2.json",
                   "t_vgic3": "../../../machines/virt-a53-el2-gicv3.json",
                   "t_cnthctl": "../../../machines/virt-a53-el2.json",
                   "t_smp3": "../../../machines/virt-a53-secure-smp2.json",
                   "t_smp4": "../../../machines/virt-a53-secure-smp2.json"},
        otest_flags={"t_el3": ["--board", "virt,secure=on,virtualization=on"],
                     "t_el2": ["--board", "virt,virtualization=on"],
                     "t_el3b": ["--board", "virt,secure=on,virtualization=on"],
                     "t_gic2s": ["--board", "virt,secure=on,virtualization=on"],
                     "t_el2b": ["--board", "virt,virtualization=on"],
                     "t_el2c": ["--board", "virt,virtualization=on"],
                     "t_vgic": ["--board", "virt,virtualization=on"],
                     "t_vgic3": ["--board", "virt,gic-version=3,virtualization=on"],
                     "t_its": ["--board", "virt,gic-version=3"],
                     "t_gicv3b": ["--board", "virt,gic-version=3"],
                     "t_gicv3c": ["--board", "virt,gic-version=3"],
                     "t_cnthctl": ["--board", "virt,virtualization=on"],
                     "t_aa32v82": ["--cpu", "max"]}),
    # MIPS32r2 on QEMU's Malta, big- and little-endian (PLAN.md M13).
    "mips": dict(
        dir="../mips", make=["make", "-s"],
        board="malta", qemu="qemu-system-mips", cpu="24Kc", mem="128",
        elfs="build/eb/*.elf",
        trace="pc r1-r31 hi lo (%08x; a branch and its delay slot two lines)",
        oracle="oracle_mips.py", omachine=None, unicorn=False,
        # The oracle on -icount time (PLAN.md M22, D2): on host time Malta's
        # PIT (channel 0 armed at reset, 55 ms) raised Cause.IP2 -- masked,
        # but a handler reads Cause -- early whenever QEMU started slowly,
        # and t_except's trace differed. On instruction time it is 55M
        # instructions away, every run.
        oflags=["--qemu-args", MALTA_ICOUNT], oracle_retries=0,
        lmachine="../../../machines/malta-bare.json",
        # t_lookup's interrupt falls on QEMU's instruction: -icount for its
        # UART run too, and ladybug on that time (PLAN.md M32 EX-7).
        qemu_test_extra={"t_lookup": MALTA_ICOUNT.split()},
        lmachines={"t_lookup": "../../../machines/malta-bare-icount.json"}),
    "mipsel": dict(
        dir="../mips", make=["make", "-s", "ENDIAN=el"],
        board="malta", qemu="qemu-system-mipsel", cpu="24Kc", mem="128",
        elfs="build/el/*.elf",
        trace="pc r1-r31 hi lo (as mips)",
        oracle="oracle_mips.py", omachine=None, unicorn=False, oflags=["--el", "--qemu-args", MALTA_ICOUNT],
        oracle_retries=0,
        lmachine="../../../machines/malta-bare-el.json",
        qemu_test_extra={"t_lookup": MALTA_ICOUNT.split()},
        lmachines={"t_lookup": "../../../machines/malta-bare-el-icount.json"}),
    # RV32IMAC on QEMU's virt, the hart pinned as oracle_riscv.py has it.
    "riscv": dict(
        dir="../riscv", make=["make", "-s"],
        board="virt", qemu="qemu-system-riscv32", cpu=RISCV_CPU, mem="128",
        qemu_extra=["-bios", "none", "-icount", "shift=3,sleep=off"],
        elfs="build/*.elf",
        trace="pc x1-x31 (%08x)",
        oracle="oracle_riscv.py", omachine=None, unicorn=False,
        oflags=["--qemu-args", "-icount shift=3,sleep=off"],
        # Under -icount QEMU's time is the instruction count's, which
        # ladybug keeps: its timer tests are traced too.
        exact_time=True,
        lmachine="../../../machines/riscv-virt-bare.json",
        # The gc hart's tests (PLAN.md M24): F, D, B, Zicond, the trace with
        # the F state.
        cpus={t: RISCV_GC_CPU for t in RISCV_GC_TESTS},
        otest_flags={t: ["--gc", "--fpu"] for t in RISCV_GC_TESTS},
        lmachines={t: "../../../machines/riscv-virt-bare-gc.json" for t in RISCV_GC_TESTS}),
    # The same sources as RV64IMAC (PLAN.md M20, RV64-1): `make XLEN=64`,
    # their own expectations (XLEN-wide values print in 16 digits).
    "riscv64": dict(
        dir="../riscv", make=["make", "-s", "XLEN=64"],
        board="virt", qemu="qemu-system-riscv64", cpu=RISCV_CPU64, mem="128",
        qemu_extra=["-bios", "none", "-icount", "shift=3,sleep=off"],
        elfs="build/rv64/*.elf", expected="expected/rv64",
        trace="pc x1-x31 (%016x)",
        oracle="oracle_riscv.py", omachine=None, unicorn=False,
        oflags=["--xlen", "64", "--qemu-args", "-icount shift=3,sleep=off"],
        exact_time=True,
        lmachine="../../../machines/riscv64-virt-bare.json",
        cpus={**{t: RISCV_GC_CPU64 for t in RISCV_GC_TESTS}, **{t: RISCV_H_CPU64 for t in RISCV_H_TESTS}},
        otest_flags={**{t: ["--gc", "--fpu"] for t in RISCV_GC_TESTS}, **{t: ["--h"] for t in RISCV_H_TESTS}},
        lmachines={**{t: "../../../machines/riscv64-virt-bare-gc.json" for t in RISCV_GC_TESTS},
                   **{t: "../../../machines/riscv64-virt-bare-h.json" for t in RISCV_H_TESTS}}),
    # Xtensa (PLAN.md M20): dc233c on QEMU's lx60 (windowed ABI) and lx106
    # on lx60-nommu (CALL0), as oracle_xtensa.py runs them; under -icount,
    # so the timer tests are traced too.
    "xtensa": dict(
        dir="../xtensa", make=["make", "-s"],
        board="lx60", qemu="qemu-system-xtensa", cpu="dc233c", mem="64",
        qemu_extra=["-nic", "none", "-icount", oracle_xtensa.ICOUNT],
        elfs="build/dc233c/*.elf", expected="expected/dc233c",
        trace="pc a0-a15 sar ps lbeg lend lcount wb ws acclo acchi m0-m3 (%08x)",
        oracle="oracle_xtensa.py", omachine=None, unicorn=False,
        exact_time=True,
        lmachine="../../../machines/xtensa-lx60-bare.json"),
    "xtensa-lx106": dict(
        dir="../xtensa", make=["make", "-s", "CORE=lx106"],
        board="lx60-nommu", qemu="qemu-system-xtensa", cpu="lx106", mem="64",
        qemu_extra=["-nic", "none", "-icount", oracle_xtensa.ICOUNT],
        elfs="build/lx106/*.elf", expected="expected/lx106",
        trace="pc a0-a15 sar ps (%08x)",
        oracle="oracle_xtensa.py", omachine=None, unicorn=False, oflags=["--core", "lx106"],
        exact_time=True,
        lmachine="../../../machines/xtensa-lx60-nommu-lx106.json"),
    # x86-64 on QEMU's microvm, qemu64 less SVM (PLAN.md M14), as
    # oracle_x86.py runs it. Each test is a flat ROM (build/t_*.bin) given
    # as -bios; the ELF beside it has the symbols. X86-2's tests are traced
    # from _start64 (the ELF's entry, long mode reached), X86-3's from the
    # reset vector, X86-4's (t_sse, t_sse_int, t_fp) from _start64 again.
    # Their QEMU logs are 300-340k instructions, ~20 s and ~400 MB of
    # `-d cpu` under /tmp each: the oracle gets more than its default 30 s.
    # Inert until machines/x86-bare.json exists: without --ladybug only
    # QEMU's UART is checked.
    "x86": dict(
        dir="../x86", make=["make", "-s"],
        board=oracle_x86.MACHINE, qemu="qemu-system-x86_64", cpu=oracle_x86.CPU, mem="128M",
        image="bios",
        qemu_extra=["-smp", "1", "-nodefaults", "-no-user-config", "-no-reboot",
                    "-icount", oracle_x86.ICOUNT],
        elfs="build/*.elf",
        trace="pc rax-r15 rflags es cs ss ds fs gs (%016x, %08x, %04x; "
              "eax-edi and eflags outside 64-bit mode)",
        oracle="oracle_x86.py", omachine=None, unicorn=False, oflags=["--timeout", "120"],
        otest_flags={**{t: ["--from-reset"] for t in ("t_mode", "t_trap", "t_pf", "t_user")},
                     # X86-4's: the FPU state in every line too.
                     **{t: ["--fpu"] for t in ("t_sse", "t_sse_int", "t_fp")}},
        exact_time=True,
        lmachine="../../../machines/x86-bare.json", lmachine_optional=True,
        lmachines={**{t: "../../../machines/x86-bare-reset.json"
                      for t in ("t_mode", "t_trap", "t_pf", "t_user")},
                   # t_lookup's local APIC timer (PLAN.md M32 EX-7).
                   "t_lookup": "../../../machines/x86-bare-apic.json",
                   **{t: "../../../machines/x86-bare-fpu.json"
                      for t in ("t_sse", "t_sse_int", "t_fp")}}),
    # ARMv8-M: QEMU's mps2-an505 is the only v8-M board here (no mps2-an519, no
    # -cpu cortex-m23), so the M23 build's goldens and traces come from the
    # M33; the tests use only baseline instructions, so the traces must agree.
    # Unicorn has no v8-M, so --trace is QEMU vs ladybug only (unicorn=False).
    "v8m": dict(
        dir="v8m", make=["make", "-s"],
        board="mps2-an505", qemu="qemu-system-arm", cpu="cortex-m33", mem="16",
        elfs="build/m33/*.elf",
        trace="pc r0-r12 sp lr xpsr  (as v7-M; secure state only)",
        oracle="oracle_qemu.py", omachine="mps2-an505", unicorn=False,
        lmachine="../machines/mps2-an505.json"),
    "v8m23": dict(
        dir="v8m", make=["make", "-s", "CPU=m23"],
        board="mps2-an505", qemu="qemu-system-arm", cpu="cortex-m33", mem="16",
        elfs="build/m23/*.elf",
        trace="pc r0-r12 sp lr xpsr  (M23 build; QEMU runs it on the M33)",
        oracle="oracle_qemu.py", omachine="mps2-an505", unicorn=False,
        lmachine="../machines/mps2-an519.json"),
    # ARMv8.1-M (Cortex-M55): low-overhead loops, CSEL family, CLRM/VSCCLRM.
    "v81m": dict(
        dir="v81m", make=["make", "-s"],
        board="mps3-an547", qemu="qemu-system-arm", cpu="cortex-m55", mem="2G",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr xpsr  (as v7-M; secure state only)",
        oracle="oracle_qemu.py", omachine="mps3-an547", unicorn=False,
        lmachine="../machines/mps3-an547.json"),
    # The R profile (PLAN.md M33 FT-2): the Cortex-R5F, QEMU's xlnx-zcu102
    # booted on its first RPU core, the A53s left powered off.
    "r5": dict(
        dir="r5", make=["make", "-s"],
        board="xlnx-zcu102", qemu="qemu-system-aarch64", cpu=None, mem="256M",
        qemu_extra=["-smp", "6", "-global", "xlnx-zynqmp.boot-cpu=rpu-cpu[0]"],
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr cpsr  (as A32)",
        oracle="oracle_a32.py", omachine="xlnx-zcu102", unicorn=False,
        oflags=["--mem", "256M", "--qemu", "qemu-system-aarch64",
                "--qemu-args", "-smp 6 -global xlnx-zynqmp.boot-cpu=rpu-cpu[0]"],
        lmachine="../machines/zcu102-rpu.json"),
    # ARMv8-R AArch32 (PLAN.md M33 FT-2 stage 3): the Cortex-R52, QEMU's
    # mps3-an536 entering the ELF in Hyp mode on its first core.
    "r52": dict(
        dir="r52", make=["make", "-s"],
        board="mps3-an536", qemu="qemu-system-arm", cpu=None, mem="3G",
        # -icount: one instruction a tick of the 62.5 MHz counter, as the
        # machine file's timebase (stage C's timer and GIC tests).
        qemu_extra=["-icount", "shift=4,sleep=off"],
        exact_time=True,
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr cpsr  (as A32)",
        oracle="oracle_a32.py", omachine="mps3-an536", unicorn=False,
        oflags=["--mem", "3G", "--qemu-args", "-icount shift=4,sleep=off"],
        lmachine="../machines/mps3-an536.json",
        # t_smp has both cores (QEMU enters a bare ELF on every core at
        # once). Its trace is compared core by core (per_core_diff): which
        # core QEMU's round-robin runs first is a race at its start-up
        # (PLAN.md M33 FT-2).
        qemu_test_extra={"t_smp": ["-smp", "2"]},
        lmachines={"t_smp": "../machines/mps3-an536-smp2.json"},
        otest_flags={"t_smp": ["--per-cpu", "--qemu-args", "-icount shift=4,sleep=off -smp 2"]},
        per_core={"t_smp": 2},
        # Hyp mode's own prefetch aborts leave a line's state as it was
        # (fold_fetch_faults' `hyp_fetch`).
        hyp_fetch_fold=True),
    # The M-profile MPU (PLAN.md M33 FT-2): one source tree, built for each
    # core QEMU has an MPU on, on the board that has it -- PMSAv7 on the
    # M3/M4/M7, PMSAv8 on the M33 and M55 (Secure state).
    **{f"mpu-{c}": dict(
        dir="mpu", make=["make", "-s", f"CPU={c}"],
        board=board, qemu="qemu-system-arm", cpu=f"cortex-{c}", mem=mem,
        elfs=f"build/{c}/*.elf", expected=f"expected/{c}",
        trace="pc r0-r12 sp lr xpsr  (as v7-M)",
        oracle="oracle_qemu.py", omachine=board, oflags=["--cpu", f"cortex-{c}"], unicorn=False,
        lmachine=f"../machines/{board}.json")
       for c, board, mem in (("m3", "mps2-an385", "16"), ("m4", "mps2-an386", "16"),
                             ("m7", "mps2-an500", "16"), ("m33", "mps2-an505", "16"),
                             ("m55", "mps3-an547", "2G"))},
}


def ladybug_machine(a, t):
    """The machine file ladybug runs test `t` of arch `a` on."""
    m = a.get("lmachines", {}).get(t) or a.get("lmachine")
    m = m and os.path.join(HERE, m)
    if m and a.get("lmachine_optional") and not os.path.exists(m):
        return None         # a frontend still being written: QEMU only
    return m


def run_qemu(a, elf, timeout=25):
    board = a.get("boards", {}).get(os.path.splitext(os.path.basename(elf))[0], a["board"])
    with tempfile.TemporaryDirectory() as d:
        ser = os.path.join(d, "s")
        # A flat ROM (x86) is the .bin beside the ELF, given as -bios.
        image = ["-bios", elf[:-4] + ".bin"] if a.get("image") == "bios" else ["-kernel", elf]
        cpu = a.get("cpus", {}).get(os.path.splitext(os.path.basename(elf))[0], a["cpu"])
        # A board with its own cores (xlnx-zcu102) takes no -cpu.
        cmd = [a["qemu"], "-M", board] + (["-cpu", cpu] if cpu else []) + ["-m", a.get("mem", "256"),
               "-display", "none", "-monitor", "none", "-serial", f"file:{ser}"] + image + \
            a.get("qemu_extra", []) + a.get("qemu_test_extra", {}).get(os.path.splitext(os.path.basename(elf))[0], [])
        uart, _ = qemu_oracle.run_until_done(cmd, ser, timeout, r"DONE |UNHANDLED|FAULT",
                                             settle=0.1, grace=3)
        return uart


# Tests Unicorn cannot trace to the end: it has no A-profile exception entry
# (SVC/abort/IRQ vectors) and no GIC/MMU-fault model. For these the trace is
# diffed QEMU vs ladybug only; Unicorn is used where it can run to completion.
UNICORN_UNSUPPORTED = {"t_modes", "t_mmu", "t_gic_timer", "t_asid", "t_lpae",
                       "t_exc", "t_sys", "t_gicv3"}

# Tests whose instruction stream depends on when a timer expires, which no two
# implementations agree on: QEMU's SP804 and generic timer count real time,
# ladybug's count its machine clock, so the wait loop runs a different number
# of times. Their UART output is written to be independent of that and is
# compared as usual; only the trace diff is skipped, with the reason printed.
# Extra QEMU runs before a trace difference from ladybug counts (see
# below), for an oracle that is not deterministic; an arch's
# `oracle_retries` overrides it (Malta's, on -icount, needs none).
ORACLE_RETRIES = 2

# t_cnthctl reads the counters (QEMU's real time); t_smp3's two cores (and
# v7a t_smp's) interleave as each scheduler has them.
TIMING_DEPENDENT = {"t_irq", "t_gic_timer", "t_gic2", "t_timer", "t_gicv3", "t_cnthctl", "t_smp3", "t_smp4", "t_smp"}
FIRMWARE = os.path.dirname(HERE)


def oracle_trace(a, elf, kind, max_insns, out):
    cmd = [sys.executable, os.path.join(FIRMWARE, a["oracle"]), "--trace-file", out,
           "--max-insns", str(max_insns)]
    if kind == "unicorn":
        cmd += ["--oracle", "unicorn"]
    if a["oracle"] == "oracle_qemu.py":
        cmd += ["--timeout", "120"]
    cmd += a.get("oflags", [])
    cmd += a.get("otest_flags", {}).get(os.path.splitext(os.path.basename(elf))[0], [])
    if a.get("omachine"):
        cmd += ["--machine", a.get("omachines", {}).get(os.path.splitext(os.path.basename(elf))[0], a["omachine"])]
    subprocess.run(cmd + [elf], capture_output=True, timeout=900)
    # Comment lines (oracle_mips.py's boot state) are not instructions.
    return [l for l in open(out).read().splitlines() if not l.startswith("#")] if os.path.exists(out) else []


def ladybug_trace(ladybug, machine, elf, max_insns, out, timeout=900):
    """ladybug's trace lines, and why there are none when there are none: an
    empty trace used to be reported as "produced nothing", which says nothing
    about a setup error (a plugin .so being rebuilt underneath it, a machine
    file it cannot load) -- so the exit status and its last words come too."""
    try:
        with open(out, "w") as f:
            p = subprocess.run([ladybug, "emu", "--machine", machine, "--trace", "--max-insns",
                                str(max_insns), elf], stdout=subprocess.DEVNULL, stderr=f,
                               timeout=timeout)
    except subprocess.TimeoutExpired:
        n = sum(1 for l in open(out) if l.startswith("pc="))
        return WhyNothing(f"no end within {timeout:g}s ({n} instructions traced)")
    lines = open(out).read().splitlines()
    pcs = trace_lines(lines)
    if pcs:
        return pcs
    why = [l for l in lines if not l.startswith("pc=")][-2:]
    return WhyNothing(f"exit {p.returncode}" + (": " + " / ".join(x.strip() for x in why) if why else ""))


def ladybug_uart(ladybug, machine, elf, max_insns=50_000_000, timeout=300):
    """What the program prints on ladybug, run to its end: the same contract
    as the QEMU run (stdout is the UART; ladybug's stop line is on stderr)."""
    try:
        p = subprocess.run([ladybug, "emu", "--machine", machine, "--max-insns", str(max_insns), elf],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        return (e.stdout or b"").decode("latin-1"), f"no end within {timeout:g}s"
    stop = [l for l in p.stderr.decode("latin-1").splitlines() if l.startswith("stop:")]
    return p.stdout.decode("latin-1"), (stop[-1] if stop else f"exit {p.returncode}")


class Trace(list):
    """ladybug's trace lines, and `fetch_faults`: the indices of the lines
    that are a fetch fault ladybug logged ("fault: pabt at pc=X", then the
    line at X that the fault retired)."""

    def __init__(self, lines=(), fetch_faults=()):
        super().__init__(lines)
        self.fetch_faults = set(fetch_faults)


def trace_lines(lines) -> Trace:
    """The `pc=` lines of ladybug's --trace stderr, each logged fetch
    fault's own marked. The log line comes before the trace line of the
    branch into the address (held until the next instruction), the fault's
    line after it: the first line at the logged address that follows."""
    out, faults, pending, age = [], [], None, 0
    for line in lines:
        if line.startswith("fault: pabt at pc="):
            pending, age = int(line.split("pc=", 1)[1].split()[0], 16), 0
        elif line.startswith("pc="):
            if pending is not None:
                # The branch's line, then the fault's -- or none (a PC
                # alignment fault has no line): not a later visit there.
                age += 1
                if int(line[3:].split(" ", 1)[0], 16) == pending:
                    faults.append(len(out))
                    pending = None
                elif age >= 2:
                    pending = None
            out.append(line)
    return Trace(out, faults)


class WhyNothing(list):
    """An empty trace that knows why it is empty."""

    def __init__(self, why):
        super().__init__()
        self.why = why


def fold_fetch_faults(ref, got, hyp_fetch=False):
    """ladybug's trace in the oracle's convention for a prefetch abort.

    ladybug retires a fetch that faults as an event of its own: the branch
    to the faulting address has its line (its own state), then the fault
    has one at the address it could not fetch (the state after the abort
    was taken). QEMU's oracle writes a line per instruction it executes,
    with the state before the next one -- so the branch's line already
    shows the abort taken, and the fetch has none. Where ladybug has that
    pair and the oracle the one line, fold the pair into it.

    With `hyp_fetch` (the Cortex-R52's suite alone): an abort that changes
    nothing a line shows (Hyp mode's own: same mode, A/I/F already set,
    ELR_hyp and HSR not traced) leaves the branch lines equal and
    ladybug's fault line extra, its state the same as the oracle's next
    line -- drop that line, and only that one: a line `got.fetch_faults`
    names (a fetch fault ladybug logged at that pc). Any other extra line
    with the next line's state (a store retired twice, an extra NOP) is a
    difference, and stays one."""
    faults = getattr(got, "fetch_faults", set())
    def split(line):
        pc, _, rest = line.partition(" ")
        return pc, rest
    out, j = [], 0
    for i, want in enumerate(ref):
        if j >= len(got):
            break
        if got[j] == want:
            out.append(got[j])
            j += 1
            continue
        if j + 1 < len(got):
            wpc, wrest = split(want)
            gpc, _ = split(got[j])
            npc, nrest = split(got[j + 1])
            nxt = split(ref[i + 1])[0] if i + 1 < len(ref) else None
            if gpc == wpc and nrest == wrest and npc != nxt:
                out.append(want)
                j += 2
                continue
            _, grest = split(got[j])
            if hyp_fetch and j in faults and got[j + 1] == want and grest == wrest and gpc != wpc:
                out.append(want)
                j += 2
                continue
        out.extend(got[j:])
        return out
    out.extend(got[j:])
    return out


def fold_self_test() -> list:
    """What fold_fetch_faults must and must not fold (PLAN.md M33 FT-2's
    proofreading): run before every comparison. The failures, if any."""
    def L(pc, r0):
        return f"pc={pc:08x} r0={r0:08x} cpsr=0000001a"
    bad = []

    def check(what, ref, stderr, hyp, want_same):
        got = fold_fetch_faults(ref, trace_lines(stderr), hyp)
        if (got[:len(ref)] == ref) != want_same:
            bad.append(what)
    ref = [L(0x100, 1), L(0x104, 2), L(0x200, 2), L(0x204, 3)]
    # Hyp mode's prefetch abort at 0x300: the branch's line, then the
    # logged fault's line with the oracle's next state -- folded.
    hyp = ["pc=" + ref[0][3:], "fault: pabt at pc=0x00000300", "pc=" + ref[1][3:], L(0x300, 2), L(0x200, 2), L(0x204, 3)]
    check("a logged Hyp fetch fault folded", ref, hyp, True, True)
    check("... but only on the core that has them", ref, hyp, False, False)
    # A store retired twice (no fault logged): kept, a difference.
    twice = [L(0x100, 1), L(0x104, 2), L(0x104, 2), L(0x200, 2), L(0x204, 3)]
    check("a store retired twice not folded", ref, twice, True, False)
    # An extra line at another pc than the logged fault's: not folded.
    other = [L(0x100, 1), "fault: pabt at pc=0x00000300", L(0x104, 2), L(0x180, 2), L(0x200, 2), L(0x204, 3)]
    check("an extra line at another pc not folded", ref, other, True, False)
    # An extra NOP between two lines of equal state: not folded.
    nop = [L(0x100, 1), L(0x104, 2), L(0x108, 2), L(0x200, 2), L(0x204, 3)]
    check("an extra NOP not folded", ref, nop, True, False)
    return bad


# The longest wait loop collapse_waits looks for, in instructions.
WAIT_PERIOD = 16


def collapse_waits(lines):
    """A core's lines with each immediate repeat of a run of up to
    WAIT_PERIOD lines taken out, and how many repeats that was. A run that
    repeats with every register a line shows the same counts nothing in
    them: a wait on another core, on a device, or the idle loop at the
    end. Any such repeat is collapsed, whatever it waits for -- how often
    it goes round is not compared, on either side."""
    out, repeats = [], 0
    for line in lines:
        out.append(line)
        for p in range(1, WAIT_PERIOD + 1):
            if len(out) >= 2 * p and out[-1] == out[-1 - p] and out[-p:] == out[-2 * p:-p]:
                del out[-p:]
                repeats += 1
                break
    return out, repeats


def per_core_diff(ref, got, cores, whole):
    """Two cores' traces compared core by core (PLAN.md M33 FT-2's
    proofreading): (note, ok). Lines end in ` cpu=N`. Each core's own
    sequence of instructions and register states must be QEMU's; the order
    of the cores' turns is not compared (QEMU's first turn is a start-up
    race; what the cores do to each other in order is on the UART), nor is
    how often a loop that changes no register goes round (collapse_waits).
    With `whole` (QEMU's run ended by itself, the program at its idle
    loop) each core's two sequences must be the same to the end of both,
    less the part of one turn of the last loop either was stopped in: what
    one has past the other must be lines of its own last WAIT_PERIOD (and
    ladybug's one line for the instruction QEMU's log ends before)."""
    def of(lines, c):
        tag = f" cpu={c}"
        return collapse_waits([l[:-len(tag)] for l in lines if l.endswith(tag)])
    parts, waits = [], [0, 0]
    for c in range(cores):
        (r, rw), (g, gw) = of(ref, c), of(got, c)
        waits[0] += rw
        waits[1] += gw
        n = min(len(r), len(g))
        if n == 0:
            return f"  trace: core {c} produced nothing (QEMU {len(r)} lines, ladybug {len(g)})", False
        fd = first_diff(r[:n], g[:n])
        if fd:
            return f"  trace: DIFF vs ladybug on core {c} at its #{fd[0]} pc={fd[1]} {fd[2]}", False
        if whole:
            # Stopped at different points of the same last loop: the
            # longer one's extra lines repeat what it just had.
            longer, who = (r, "QEMU") if len(r) > n else (g, "ladybug")
            extra = longer[n:]
            # The oracle has no line for a core's last instruction (a line
            # is the next state's): ladybug's first line past is that one
            # (core 1's last WFI).
            recent = longer[max(0, n - WAIT_PERIOD):n] + (extra[:1] if who == "ladybug" else [])
            if len(extra) >= WAIT_PERIOD or any(x not in recent for x in extra):
                return (f"  trace: core {c}: {who} has {len(extra)} lines past the other's end"
                        f" that are not its last loop's"), False
        parts.append(f"core {c} {n}")
    return (f"  trace: {', '.join(parts)} insns == ladybug, core by core; not compared: the order of"
            f" the cores' turns, repeats of loops that change no register (QEMU {waits[0]}, ladybug {waits[1]})"), True


def per_core_self_test() -> list:
    """What per_core_diff must and must not let through. The failures."""
    def L(pc, r0, c):
        return f"pc={pc:08x} r0={r0:08x} cpsr=0000001a cpu={c}"
    bad = []
    wait = [L(0x10, 0, 1), L(0x14, 0, 1)]
    ref = [L(0x100, 1, 0), L(0x104, 2, 0)] + wait * 3 + [L(0x18, 5, 1), L(0x108, 3, 0)]
    # Another interleaving and another count of the wait loop: the same.
    got = wait * 5 + [L(0x100, 1, 0), L(0x18, 5, 1), L(0x104, 2, 0), L(0x108, 3, 0)]
    if not per_core_diff(ref, got, 2, True)[1]:
        bad.append("another interleaving and wait count is the same")
    # A register that differs on one core: a difference.
    if per_core_diff(ref, [x.replace("r0=00000005", "r0=00000006") for x in got], 2, True)[1]:
        bad.append("a register differing on core 1 is a difference")
    # A loop that counts is not a wait loop: one turn fewer is a difference.
    count = [L(0x20, i, 0) for i in range(4)]
    if per_core_diff(count + wait, count[:2] + count[3:] + wait, 2, True)[1]:
        bad.append("a counting loop one turn short is a difference")
    # A core that never ran, or stops early: a difference.
    if per_core_diff(ref, [x for x in got if x.endswith("cpu=0")], 2, True)[1]:
        bad.append("a core with no lines is a difference")
    long = [L(0x200 + 4 * i, i, 0) for i in range(40)] + wait
    if per_core_diff(long, long[:20] + wait, 2, True)[1]:
        bad.append("a core ending early is a difference")
    # ... by a few lines too, on either side; a part of the last loop not.
    if per_core_diff(long, long[:37] + wait, 2, True)[1]:
        bad.append("ladybug's core ending three lines early is a difference")
    if not per_core_diff(long[:39] + wait, long, 2, True)[1]:
        bad.append("ladybug's line for QEMU's last instruction is the same")
    if per_core_diff(long[:37] + wait, long, 2, True)[1]:
        bad.append("ladybug's core going on past QEMU's end is a difference")
    idle = [L(0x300, 7, 0), L(0x304, 7, 0)]
    if not per_core_diff(long + idle + idle[:1], long + idle + wait, 2, True)[1]:
        bad.append("stopped at another point of the idle loop is the same")
    return bad


def first_diff(ref, got):
    import re
    for i, (x, y) in enumerate(zip(ref, got)):
        if x != y:
            A = dict(re.findall(r"(\w+)=([0-9a-f]+)", x))
            B = dict(re.findall(r"(\w+)=([0-9a-f]+)", y))
            return i + 1, A.get("pc"), {k: (A[k], B.get(k)) for k in A if A[k] != B.get(k)}
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--arch", default="all", choices=list(ARCHES) + ["all"])
    ap.add_argument("--ladybug")
    ap.add_argument("--trace", action="store_true",
                    help="also diff per-instruction traces (A32/v7-A/A64): QEMU vs ladybug "
                         "when --ladybug is given, else QEMU vs Unicorn as a self-check")
    ap.add_argument("--machine", help="ladybug machine file for --trace with --ladybug")
    ap.add_argument("--max-insns", type=int, default=300000)
    ap.add_argument("--only", help="comma-separated test names (t_alu,t_mmu): a subset")
    ap.add_argument("--lb-timeout", type=float, default=900,
                    help="seconds a ladybug trace may take before it counts as a hang")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--self-test", action="store_true",
                    help="only check what the trace fold folds and what it must not")
    args = ap.parse_args(argv)
    bad = fold_self_test() + per_core_self_test()
    for b in bad:
        print(f"self-test FAILED: {b}")
    if bad or args.self_test:
        if not bad:
            print("self-test: ok")
        return 1 if bad else 0
    names = list(ARCHES) if args.arch == "all" else [args.arch]
    total_pass = total = 0
    broken = []   # suites whose programs did not all build: a failure, not fewer tests
    for name in names:
        a = ARCHES[name]
        d = os.path.join(HERE, a["dir"])
        mk = subprocess.run(a["make"], cwd=d, capture_output=True, text=True)
        elfs = sorted(glob.glob(os.path.join(d, a["elfs"])))
        print(f"\n== {name}  (QEMU -M {a['board']} {'-cpu ' + a['cpu'] if a['cpu'] else 'its own cores'}; trace: {a['trace']})")
        # Every test with an expected UART must have been built: a `make`
        # that failed, or built only some, would otherwise shrink the total
        # and still read N/N (PLAN.md M32 BUG-1).
        built = {os.path.basename(e)[:-4] for e in elfs}
        missing = sorted(t for t in expected_tests(a, d)
                         if t not in built and (not args.only or t in args.only.split(",")))
        if mk.returncode != 0 or missing or not elfs:
            why = (f"make exited {mk.returncode}: {(mk.stderr.strip().splitlines() or [''])[-1][:160]}"
                   if mk.returncode != 0 else
                   f"not built: {', '.join(missing[:8])}" if missing else "no test programs")
            print(f"   BUILD FAIL  {why}")
            broken.append(name)
        for elf in elfs:
            t = os.path.basename(elf)[:-4]
            if args.only and t not in args.only.split(","):
                continue
            # expected dir may be per-variant (a32/expected/v5te) or flat
            exp = os.path.join(d, a.get("expected", "expected"), t + ".uart")
            if not os.path.exists(exp) and not a.get("expected"):
                exp = os.path.join(os.path.dirname(elf).replace("build", "expected"), t + ".uart")
            got = run_qemu(a, elf)
            total += 1
            if os.path.exists(exp):
                want = open(exp, encoding="latin-1").read()
                ok = got.strip() == want.strip()
            else:
                ok = "DONE " in got
            last = (got.strip().splitlines() or ["(no output)"])[-1]
            tnote = ""
            # ladybug's own UART against the same expectation: the trace
            # diff below stops at --max-insns, and a timer-driven test has
            # none, so without this a test can pass with ladybug never
            # printing its result.
            lm = args.machine or ladybug_machine(a, t)
            if args.ladybug and lm:
                lgot, lstop = ladybug_uart(args.ladybug, lm, elf)
                lok = (lgot.strip() == want.strip()) if os.path.exists(exp) else ("DONE " in lgot)
                if not lok:
                    ok = False
                    tnote += f"  ladybug UART differs ({lstop}; last: " \
                             f"{(lgot.strip().splitlines() or ['(no output)'])[-1]!r})"
            if args.trace and t in TIMING_DEPENDENT and not a.get("exact_time"):
                tnote = "  trace: skipped (timer-driven: QEMU counts real time)"
            elif args.trace and t in a.get("per_core", {}) and args.ladybug:
                with tempfile.TemporaryDirectory() as d:
                    ref = oracle_trace(a, elf, "qemu", args.max_insns, os.path.join(d, "q"))
                    # ladybug gets as many instructions again: its wait
                    # loops need not go round as often as QEMU's.
                    with open(os.path.join(d, "l"), "w") as f:
                        subprocess.run([args.ladybug, "emu", "--machine", args.machine or ladybug_machine(a, t),
                                        "--trace", "--max-insns", str(2 * len(ref) + 1000), elf],
                                       stdout=subprocess.DEVNULL, stderr=f, timeout=args.lb_timeout)
                    got = [l for l in open(os.path.join(d, "l")).read().splitlines() if l.startswith("pc=")]
                    tnote, same = per_core_diff(ref, got, a["per_core"][t], last.startswith("DONE"))
                    ok = ok and same
            elif args.trace and a.get("oracle"):
                with tempfile.TemporaryDirectory() as d:
                    ref = oracle_trace(a, elf, "qemu", args.max_insns, os.path.join(d, "q"))
                    lm = args.machine or ladybug_machine(a, t)
                    if args.ladybug and lm:
                        other, who = ladybug_trace(args.ladybug, lm, elf, len(ref),
                                                   os.path.join(d, "l"),
                                                   args.lb_timeout), "ladybug"
                    elif t in UNICORN_UNSUPPORTED or a.get("unicorn") is False:
                        other, who = None, "unicorn"
                    else:
                        other, who = oracle_trace(a, elf, "unicorn", len(ref), os.path.join(d, "u")), "unicorn"
                    if other is None:
                        tnote = f"  trace: {who} n/a"
                    else:
                        raw = other
                        if who == "ladybug":
                            other = fold_fetch_faults(ref, other, a.get("hyp_fetch_fold", False))
                        n = min(len(ref), len(other))
                        fd = first_diff(ref[:n], other[:n])
                        # An oracle on host time is not always the same twice
                        # on a loaded host (Malta's PIT did this until its
                        # oracle moved to -icount). ladybug is deterministic, so a
                        # QEMU run that matches it exactly settles it; a real
                        # difference differs every time.
                        retried = ""
                        for k in range(a.get("oracle_retries", ORACLE_RETRIES) if who == "ladybug" and fd else 0):
                            again = oracle_trace(a, elf, "qemu", args.max_insns, os.path.join(d, "q"))
                            mine = fold_fetch_faults(again, raw, a.get("hyp_fetch_fold", False))
                            m = min(len(again), len(mine))
                            if m == n and first_diff(again[:m], mine[:m]) is None:
                                fd, retried = None, f" (QEMU's run {k + 2}; its first differed)"
                                break
                        tnote = (f"  trace: {n} insns == {who}{retried}" if fd is None and n > 0
                                 else f"  trace: DIFF vs {who} at #{fd[0]} pc={fd[1]} {fd[2]}" if fd
                                 else f"  trace: {who} produced nothing"
                                      f" ({getattr(raw, 'why', None) or getattr(ref, 'why', None) or 'no reason given'})")
                        if fd is not None or n == 0:
                            ok = False
            # Counted after the trace diff, so a trace regression fails the
            # suite rather than printing FAIL beside a passing total.
            total_pass += ok
            print(f"   {t:<16} {'ok' if ok else 'FAIL'}   {last}{tnote}")
            if not ok and args.verbose:
                print("     got:", repr(got[-160:]))
    what = "expected UART on QEMU" + (" and QEMU's trace" if args.trace else "")
    print(f"\n{total_pass}/{total} arch tests match {what}"
          + (f"; BUILD FAIL: {', '.join(broken)}" if broken else ""))
    return 0 if total_pass == total and total > 0 and not broken else 1


def expected_tests(a, d) -> list:
    """The tests a suite has an expected UART for: what its build must make.
    The expected directory is `expected`, or the ELFs' build directory with
    `build` read as `expected` (a32's build/v5te -> expected/v5te)."""
    sub = a.get("expected") or os.path.dirname(a["elfs"]).replace("build", "expected", 1)
    return [os.path.basename(u)[:-5] for u in glob.glob(os.path.join(d, sub, "*.uart"))]


if __name__ == "__main__":
    sys.exit(main())
