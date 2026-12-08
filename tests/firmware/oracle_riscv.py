#!/usr/bin/env python3
"""RISC-V oracle (PLAN.md M13, RV-1): run an image on `qemu-system-riscv32
-M virt` with the CPU pinned to what ladybug models (RV32IMAC, Zicsr,
Zifencei, M/S/U, Sv32 -- `CPU` below), capture the UART, and convert QEMU's
per-instruction CPU log into a ladybug-style trace.

    oracle_riscv.py [--trace-file F] [--timeout S] [--max-insns N]
                    [--from-entry | --from-reset] image.elf

The trace line, one per retired instruction, values after it retires,
lowercase %08x:

    pc=XXXXXXXX x1=XXXXXXXX ... x31=XXXXXXXX

  - pc is the address of the retired instruction; x0 is omitted.
  - An instruction that raises an exception has a line, with the state
    the trap leaves (as the other oracles do).

How: `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain` makes QEMU dump
the registers before every instruction; line i = instruction i's pc + the
state logged before instruction i+1.

Boot state: with `-bios none` QEMU's reset ROM at 0x1000 runs six
instructions first and enters the ELF with a0 = the hart ID (0), a1 = the
device tree's address (the top of RAM less 2 MiB, 0x87e00000 for 128M),
a2 = the fw_dynamic_info at 0x1028 and t0 = the entry. The trace starts at
the entry (--from-entry, the default) and lists that state as a comment.

--stream: for a kernel, stream QEMU's log through a FIFO and write the
trace as it comes, stopping after --max-insns (or at --stop-pc); --bios
then names the firmware QEMU runs first (OpenSBI), and the trace starts at
the image's entry as usual -- or at --start-pc.

--xlen 64 (PLAN.md M20, RV64): qemu-system-riscv64 with the same hart at
RV64 (`CPU64`: rv64, the same extensions off, and Sv57 -- so the MMU is
Sv39/Sv48), every value %016x.

--gc (PLAN.md M24): the rv32gc/rv64gc hart instead (`GC_CPU`, `GC_CPU64`:
F, D, Zba, Zbb, Zbc, Zbs and Zicond on). --fpu: each line also has the F
state, from QEMU's `-d cpu,fpu`: ` fcsr=XX f0=X{16} ... f31=X{16}`.

--h (PLAN.md M24 RVF-4): the rv64gc hart with the hypervisor extension
(`H_CPU64`: GC_CPU64 with h=on; RV64 only). QEMU's dump then has a `V`
line after `priv`, which the trace leaves out (the pinned line has none).
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import sys

import qemu_oracle as Q

MACHINE = "virt"
# QEMU 11's rv32 less everything ladybug does not model; misa reads
# 0x40141105 (A C I M S U). Sdtrig stays: QEMU 11.1 segfaults on a
# privilege change under -icount without it (its icount-trigger code runs
# regardless), so its two triggers' CSRs are part of the hart.
CPU = ("rv32,f=off,d=off,h=off,zfa=off,zba=off,zbb=off,zbc=off,zbs=off,"
       "zicbom=off,zicbop=off,zicboz=off,zawrs=off,sstc=off,svadu=off")
# RV64: the same, less Sv57 (QEMU's rv64 defaults to it), which leaves
# Sv39 and Sv48; misa reads 0x8000000000141105.
CPU64 = "rv64" + CPU[len("rv32"):] + ",sv57=off"
# The gc harts (PLAN.md M24): QEMU 11's rv32/rv64 defaults -- F, D, C, Zba,
# Zbb, Zbc, Zbs, Zicntr, Zihpm -- less what ladybug does not model (H, Zfa,
# the cache-block ops, Zawrs, Sstc, Svadu; Sv57), with Zicond turned on;
# misa reads A C D F I M S U (0x4014112d, 0x800000000014112d).
GC_CPU = ("rv32,h=off,zfa=off,zicbom=off,zicbop=off,zicboz=off,zawrs=off,sstc=off,svadu=off,"
          "zicond=on")
GC_CPU64 = "rv64" + GC_CPU[len("rv32"):] + ",sv57=off"
# ... with H (PLAN.md M24 RVF-4): misa A C D F H I M S U (0x80000000001411ad).
H_CPU64 = GC_CPU64.replace("h=off", "h=on")

# The width the trace is in (--xlen): 32 or 64; the gc hart (--gc); the F
# state in each line (--fpu).
XLEN = 32
GC = False
FPU = False
H = False


def qemu():
    return "qemu-system-riscv64" if XLEN == 64 else "qemu-system-riscv32"


def cpu():
    if H:
        return H_CPU64
    if GC:
        return GC_CPU64 if XLEN == 64 else GC_CPU
    return CPU64 if XLEN == 64 else CPU


def dflags(base):
    """`-d` flags: `fpu` added for --fpu."""
    return base.replace("cpu,", "cpu,fpu,", 1) if FPU else base


def mask():
    return (1 << XLEN) - 1

_X = r"\s+x\d+/\w+\s+([0-9a-f]+)"
_STATE = (r"^ priv\s+(\w)\s*\n(?: V\s+\d\s*\n)? pc\s+([0-9a-f]+)\s*\n(?:.*\n)*?"
          r" x0/zero\s+[0-9a-f]+" + _X * 3 + r"\s*\n" + (r"" + _X * 4 + r"\s*\n") * 7)
STATE_RE = re.compile(_STATE, re.M)
# ... with -d fpu: fflags, frm, fcsr, then f0-f31 four to a line.
_F = r"\s+f\d+/\w+\s+([0-9a-f]+)"
STATE_FPU_RE = re.compile(_STATE + r" fflags\s+[0-9a-f]+\s*\n frm\s+[0-9a-f]+\s*\n fcsr\s+([0-9a-f]+)\s*\n"
                          + (_F * 4 + r"\s*\n") * 8, re.M)


def state_re():
    return STATE_FPU_RE if FPU else STATE_RE


def parse_states(text):
    def state(m):
        pc = int(m.group(2), 16)
        g = m.groups()
        gpr = [0] + [int(x, 16) for x in g[2:33]]
        fpu = [int(x, 16) for x in g[33:]] if FPU else None
        return (pc, gpr, m.group(1), fpu)
    return Q.states_of(text, state_re(), state, mask=mask())


def fmt(pc, gpr, fpu=None):
    if XLEN == 64:
        line = "pc=%016x " % pc + " ".join("x%d=%016x" % (i, gpr[i]) for i in range(1, 32))
    else:
        line = "pc=%08x " % pc + " ".join("x%d=%08x" % (i, gpr[i]) for i in range(1, 32))
    if fpu is not None:
        line += " fcsr=%02x " % (fpu[0] & 0xff) + " ".join("f%d=%016x" % (i, fpu[1 + i]) for i in range(32))
    return line


def entry_of(image):
    return Q.entry_of(image, mask())


def _line(pc, st):
    return fmt(pc, st[1], st[3] if len(st) > 3 else None)


def _head(st):
    return "# boot state at entry: " + fmt(st[0], st[1], st[3] if len(st) > 3 else None)


def run_qemu(image, timeout, done_regex, dflags, workdir, mem="128", extra=()):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    Q.unlink(serial, log)
    cmd = [qemu(), "-M", MACHINE, "-cpu", cpu(), "-m", mem, "-bios", "none",
           "-display", "none", "-monitor", "none", "-serial", f"file:{serial}",
           "-kernel", image] + list(extra)
    if dflags:
        cmd += Q.trace_args(dflags, log)
    uart, reason = Q.run_until_done(cmd, serial, timeout, done_regex)
    return uart, log, reason


def stream_trace(image, bios, max_insns, stop_pc, timeout, mem, append, extra, out, workdir, done_regex=None,
                 start_pc=None):
    serial = os.path.join(workdir, "serial.txt")
    with Q.Stream(workdir, serial, timeout, done_regex) as s, open(out, "w") as o:
        cmd = [qemu(), "-M", MACHINE, "-cpu", cpu(), "-m", mem, "-bios", bios,
               "-display", "none", "-monitor", "none", "-serial", f"file:{serial}", "-nic", "none",
               "-kernel", os.path.basename(image)] + Q.trace_args(dflags("cpu,exec,nochain,int"), s.fifo)
        if append is not None:
            cmd += ["-append", append]
        cmd += extra
        s.start(cmd, cwd=os.path.dirname(os.path.abspath(image)))
        entry = start_pc if start_pc is not None else entry_of(image)
        t = Q.Tracer(lambda l: o.write(l + "\n"), _line, _head, entry, max_insns, stop_pc)
        n = Q.stream_regex_trace(s, state_re(), parse_states, t, mask())
    return s.uart, n


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--trace-file")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{8}$|^EXCEPTION ")
    ap.add_argument("--max-insns", type=int, default=50_000_000)
    ap.add_argument("--from-reset", action="store_true", help="include QEMU's reset ROM")
    ap.add_argument("--stream", action="store_true", help="stream a long trace (a kernel's) through a FIFO")
    ap.add_argument("--stop-pc", type=lambda v: int(v, 16), help="with --stream: end after this pc's line")
    ap.add_argument("--bios", default="none", help="with --stream: the firmware QEMU runs first")
    ap.add_argument("--start-pc", type=lambda v: int(v, 16),
                    help="with --stream: start the trace here (a -bios's entry, or a flat image's)")
    ap.add_argument("--mem", default="128")
    ap.add_argument("--append")
    ap.add_argument("--qemu-args", default="", help="more QEMU options, e.g. \"-icount shift=9,sleep=off\"")
    ap.add_argument("--workdir")
    ap.add_argument("--xlen", type=int, choices=(32, 64), default=32)
    ap.add_argument("--gc", action="store_true", help="the rv32gc/rv64gc hart (GC_CPU, GC_CPU64)")
    ap.add_argument("--fpu", action="store_true", help="the F state in each line (-d cpu,fpu)")
    ap.add_argument("--h", action="store_true", help="the rv64gc hart with H (H_CPU64; --xlen 64)")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    global XLEN, GC, FPU, H
    XLEN = a.xlen
    GC = a.gc
    FPU = a.fpu
    H = a.h
    wd = Q.workdir(a.workdir, "lb-riscv-")
    if a.stream:
        if not a.trace_file:
            ap.error("--stream needs --trace-file")
        uart, n = stream_trace(a.image, a.bios, a.max_insns, a.stop_pc, a.timeout, a.mem,
                               a.append, shlex.split(a.qemu_args), a.trace_file, wd,
                               a.done_regex, a.start_pc)
        sys.stdout.write(uart)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
        return 0
    uart, log, reason = run_qemu(a.image, a.timeout, a.done_regex,
                                 dflags("cpu,exec,nochain,int") if a.trace_file else None, wd, a.mem,
                                 shlex.split(a.qemu_args))
    sys.stdout.write(uart)
    if a.trace_file:
        with open(log, errors="replace") as f:
            st = parse_states(f.read())
        n = Q.write_entry_trace(a.trace_file, st, _line, _head,
                                None if a.from_reset else entry_of(a.image), a.max_insns)
        if n is None:
            print("oracle: entry point never reached", file=sys.stderr)
            return 1
        print(f"oracle: {n} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
