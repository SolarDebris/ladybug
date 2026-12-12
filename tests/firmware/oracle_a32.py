#!/usr/bin/env python3
"""A32 (ARM 32-bit) oracle: run a bare-metal image on a QEMU ARM board and/or
under Unicorn, and emit the proposed ladybug A32 trace format.

    oracle_a32.py --machine versatilepb [--uart 0x101f1000] [--trace-file F]
                  [--timeout S] [--oracle qemu|unicorn] image.elf

Proposed A32 trace line (one per retired instruction, values *after* it
retires, lowercase %08x):

    pc=XXXXXXXX r0=XXXXXXXX ... r12=XXXXXXXX sp=XXXXXXXX lr=XXXXXXXX cpsr=XXXXXXXX

  - pc is r15 (the address of the retired instruction; on ARM the stored PC
    reads as +8, so the oracle prints the instruction's own address).
  - sp = r13, lr = r14. cpsr is the full CPSR (NZCVQ, IT for Thumb, mode
    bits, T/E/A/I/F). This is what Unicorn reports for UC_ARM_REG_CPSR.
  - A mode switch (SVC/IRQ/abort) banks r13/r14/spsr; the trace shows the
    banked r13/r14 of the current mode, as the CPU sees them.

QEMU: `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain` dumps R00-R15 + PSR
before each instruction; line i = instruction i's pc + the state before i+1.
Unicorn: UC_HOOK_CODE, reading r0-r15 + cpsr after each step.

Boards: versatilepb (ARM926, ARMv5TE, PL011 @ 0x101f1000), vexpress-a9
(Cortex-A9, ARMv7-A, @ 0x10009000), virt (@ 0x09000000), realview-pbx-a9.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import sys

import qemu_oracle as Q

BOARD_UART = {
    "versatilepb": 0x101F1000,
    "versatileab": 0x101F1000,
    "vexpress-a9": 0x10009000,
    "realview-pbx-a9": 0x10009000,
    "realview-pb-a8": 0x10009000,
    "virt": 0x09000000,
    "xlnx-zcu102": 0xFF000000,
    "mps3-an536": 0xE7C00000,
}

STATE_RE = re.compile(
    r"R00=(\w+) R01=(\w+) R02=(\w+) R03=(\w+)\s+"
    r"R04=(\w+) R05=(\w+) R06=(\w+) R07=(\w+)\s+"
    r"R08=(\w+) R09=(\w+) R10=(\w+) R11=(\w+)\s+"
    r"R12=(\w+) R13=(\w+) R14=(\w+) R15=(\w+)\s+"
    r"PSR=(\w+)")
NAMES = [f"r{i}" for i in range(13)] + ["sp", "lr", "cpsr"]


def fmt(pc, vals):
    # vals: r0..r12, r13(sp), r14(lr), cpsr  (r15 is pc)
    return "pc=%08x " % pc + " ".join("%s=%08x" % (n, v) for n, v in zip(NAMES, vals))


def _state(m):
    g = [int(x, 16) & 0xFFFFFFFF for x in m.groups()]
    # A TB at a PC that is not a multiple of four in ARM state holds no
    # instruction: arm_tr_translate_insn makes it raise the PC
    # alignment fault and nothing else. Not a line; the branch before
    # it gets the state after the abort is taken, as a fetch that
    # faults gives it (PLAN.md M33 FT-2's proofreading).
    if g[15] & 3 and not g[16] & 0x20:
        return None
    return (g[15], g[0:13] + [g[13], g[14], g[16]])   # pc; r0..r12, sp, lr, cpsr


def parse_states(text):
    return Q.states_of(text, STATE_RE, _state, mask=0xFFFFFFFF)


TRACE_RE = re.compile(r"^Trace (\d+): ", re.M)


def per_cpu_lines(text, max_insns):
    """The trace of a run with several cores (-smp N): each core's own
    lines, ` cpu=N` at the end of each as ladybug's --trace has it, core 0's
    first. -d exec names the core of every block (`Trace N:`) before its
    state, and of a block that stopped before it ran; a core's line is its
    instruction's pc and that core's next state, as with one core. The
    order of the cores' turns is not in the result."""
    ev = [(m.start(), "t", m) for m in TRACE_RE.finditer(text)]
    ev += [(m.start(), "s", m) for m in STATE_RE.finditer(text)]
    ev += [(m.start(), "x", m) for m in Q.STOPPED_RE.finditer(text)]
    ev.sort(key=lambda e: e[0])
    states, cpu = {}, 0
    for _, k, m in ev:
        if k == "t":
            cpu = int(m.group(1))
        elif k == "x":
            mine = states.get(cpu)
            if mine and mine[-1][0] == int(m.group(1), 16) & 0xFFFFFFFF:
                mine.pop()
        else:
            st = _state(m)
            if st is not None:
                states.setdefault(cpu, []).append(st)
    out = []
    for c in sorted(states):
        Q.Tracer(out.append, lambda pc, s, c=c: fmt(pc, s[1]) + f" cpu={c}",
                 max_insns=max_insns).feed_all(states[c])
    return out


def run_qemu(machine, image, timeout, done_regex, trace, workdir, mem="128", cpu=None,
             qemu="qemu-system-arm", qemu_args=()):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    Q.unlink(serial, log)
    cmd = [qemu, "-M", machine, "-m", mem, "-display", "none",
           "-monitor", "none", "-serial", f"file:{serial}", "-kernel", image]
    cmd += list(qemu_args)
    if cpu:
        cmd += ["-cpu", cpu]
    if trace:
        cmd += Q.trace_args("cpu,exec,nochain", log)
    uart, reason = Q.run_until_done(cmd, serial, timeout, done_regex)
    return uart, log, reason


def unicorn_trace(image, uart_base, max_insns, trace_path, boot="bare", machine_id=0, dtb=0, machine="versatilepb"):
    from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE,
                         UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL)
    from unicorn import arm_const as A
    from elftools.elf.elffile import ELFFile
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    # CPU model per board: an ARMv5TE image on versatilepb, ARMv7-A elsewhere
    # (VBAR, CP15 c12 etc. are v7-A only).
    model = {"versatilepb": "UC_CPU_ARM_926", "versatileab": "UC_CPU_ARM_926",
             "vexpress-a9": "UC_CPU_ARM_CORTEX_A9", "realview-pbx-a9": "UC_CPU_ARM_CORTEX_A9"}.get(
        machine, "UC_CPU_ARM_CORTEX_A15")
    try:
        uc.ctl_set_cpu_model(getattr(A, model))
    except Exception:
        pass
    elf = ELFFile(open(image, "rb"))
    lo = min(s["p_paddr"] for s in elf.iter_segments() if s["p_type"] == "PT_LOAD" and s["p_filesz"])
    hi = max(s["p_paddr"] + s["p_memsz"] for s in elf.iter_segments()
             if s["p_type"] == "PT_LOAD" and s["p_memsz"])
    # Map a 16 MiB window from the image's 1 MiB-aligned base (covers the
    # image, .bss and the stacks the linker places after it), plus the low
    # 1 MiB when the image sits low (versatilepb copies its vectors to 0).
    base = lo & ~0xFFFFF
    uc.mem_map(base, 0x1000000, UC_PROT_ALL)
    if base != 0 and lo < 0x1000000:
        uc.mem_map(0, base, UC_PROT_ALL)
    elif base >= 0x1000000:
        pass
    uc.mmio_map(uart_base & ~0xFFF, 0x1000,
                lambda uc, o, s, d: (0x90 if o == (uart_base & 0xFFF) + 0x18 else 0),
                None, lambda uc, o, s, v, d: sys.stdout.write(chr(v & 0xFF))
                if o == (uart_base & 0xFFF) else None, None)
    for s in elf.iter_segments():
        if s["p_type"] == "PT_LOAD" and s["p_filesz"]:
            uc.mem_write(s["p_paddr"], s.data())
    if boot == "linux":
        # QEMU direct-kernel A32 boot convention: r0=0, r1=machine id, r2=DTB.
        uc.reg_write(A.UC_ARM_REG_R1, machine_id)
        uc.reg_write(A.UC_ARM_REG_R2, dtb)
    regs = [getattr(A, f"UC_ARM_REG_R{i}") for i in range(13)] + \
        [A.UC_ARM_REG_SP, A.UC_ARM_REG_LR, A.UC_ARM_REG_CPSR]
    out = open(trace_path, "w") if trace_path else None
    n = [0]

    prev = [None]

    def hook(uc, addr, size, _):
        # Unicorn's code hook runs *before* the instruction at addr, so the
        # registers here are the state after the previous one retired: emit
        # the previous instruction's line (the pinned after-retire format).
        if prev[0] is not None:
            if out:
                vals = [uc.reg_read(r) & 0xFFFFFFFF for r in regs]
                out.write(fmt(prev[0], vals) + "\n")
            n[0] += 1
            if n[0] >= max_insns:
                uc.emu_stop()
                return
        prev[0] = addr
    uc.hook_add(UC_HOOK_CODE, hook)
    try:
        uc.emu_start(elf["e_entry"], 0xFFFFFFFF, count=max_insns)
    except UcError as e:
        print(f"stop: unicorn {e}", file=sys.stderr)
    if out:
        out.close()
    print(f"oracle: {n[0]} instructions", file=sys.stderr)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--machine", default="versatilepb")
    ap.add_argument("--uart", type=lambda x: int(x, 0))
    ap.add_argument("--oracle", choices=["qemu", "unicorn"], default="qemu")
    ap.add_argument("--boot", choices=["bare", "linux"], default="bare",
                    help="bare: all registers zero at entry; linux: QEMU direct-kernel "
                         "convention (A32 r0=0, r1=machine id, r2=DTB)")
    ap.add_argument("--machine-id", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--dtb", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--trace-file")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{8}$|^UNHANDLED")
    ap.add_argument("--max-insns", type=int, default=20_000_000)
    ap.add_argument("--workdir")
    # The board's RAM in MiB, as the ladybug machine file being compared
    # sizes it: past the end, QEMU takes an external abort where ladybug
    # reads RAM (virt-a15.json has 256).
    ap.add_argument("--mem", default="128")
    # The CPU, where not the board's default (`max`: ARMv8-A's AArch32,
    # PLAN.md M29 CV-1).
    ap.add_argument("--cpu")
    # The QEMU and what else it needs: xlnx-zcu102's RPU is booted with
    # qemu-system-aarch64 -smp 6 -global xlnx-zynqmp.boot-cpu=rpu-cpu[0]
    # (PLAN.md M33 FT-2).
    ap.add_argument("--qemu", default="qemu-system-arm")
    ap.add_argument("--qemu-args", default="")
    # Several cores (--qemu-args "-smp N"): each core's own lines
    # (per_cpu_lines), --max-insns of each.
    ap.add_argument("--per-cpu", action="store_true")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    uart = a.uart if a.uart is not None else BOARD_UART.get(a.machine, 0x101F1000)
    if a.oracle == "unicorn":
        unicorn_trace(a.image, uart, a.max_insns, a.trace_file, a.boot, a.machine_id, a.dtb, a.machine)
        return 0
    wd = Q.workdir(a.workdir, "lb-a32-")
    text, log, reason = run_qemu(a.machine, a.image, a.timeout, a.done_regex,
                                 bool(a.trace_file), wd, a.mem, a.cpu, a.qemu, shlex.split(a.qemu_args))
    sys.stdout.write(text)
    if a.trace_file:
        with open(log, errors="replace") as f:
            text = f.read()
        if a.per_cpu:
            lines = per_cpu_lines(text, a.max_insns)
            with open(a.trace_file, "w") as f:
                f.write("".join(x + "\n" for x in lines))
            n = len(lines)
        else:
            n = Q.write_trace(a.trace_file, parse_states(text), lambda pc, s: fmt(pc, s[1]), a.max_insns)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
