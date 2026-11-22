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
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time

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

# The width the trace is in (--xlen): 32 or 64.
XLEN = 32


def qemu():
    return "qemu-system-riscv64" if XLEN == 64 else "qemu-system-riscv32"


def cpu():
    return CPU64 if XLEN == 64 else CPU


def mask():
    return (1 << XLEN) - 1

_X = r"\s+x\d+/\w+\s+([0-9a-f]+)"
STATE_RE = re.compile(
    r"^ priv\s+(\w)\s*\n pc\s+([0-9a-f]+)\s*\n(?:.*\n)*?"
    r" x0/zero\s+[0-9a-f]+" + _X * 3 + r"\s*\n" + (r"" + _X * 4 + r"\s*\n") * 7,
    re.M)
STOPPED_RE = re.compile(r"Stopped execution of TB chain before \S+ \[([0-9a-f]+)\]")


def parse_states(text):
    ev = [(m.start(), "s", m) for m in STATE_RE.finditer(text)]
    ev += [(m.start(), "x", m) for m in STOPPED_RE.finditer(text)]
    ev.sort(key=lambda e: e[0])
    out = []
    for _, k, m in ev:
        if k == "x":
            if out and out[-1][0] == int(m.group(1), 16) & mask():
                out.pop()
            continue
        pc = int(m.group(2), 16)
        gpr = [0] + [int(x, 16) for x in m.groups()[2:]]
        out.append((pc, gpr, m.group(1)))
    return out


def fmt(pc, gpr):
    if XLEN == 64:
        return "pc=%016x " % pc + " ".join("x%d=%016x" % (i, gpr[i]) for i in range(1, 32))
    return "pc=%08x " % pc + " ".join("x%d=%08x" % (i, gpr[i]) for i in range(1, 32))


def entry_of(image):
    from elftools.elf.elffile import ELFFile
    return ELFFile(open(image, "rb"))["e_entry"] & mask()


def run_qemu(image, timeout, done_regex, dflags, workdir, mem="128", extra=()):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    for p in (serial, log):
        if os.path.exists(p):
            os.unlink(p)
    cmd = [qemu(), "-M", MACHINE, "-cpu", cpu(), "-m", mem, "-bios", "none",
           "-display", "none", "-monitor", "none", "-serial", f"file:{serial}",
           "-kernel", image] + list(extra)
    if dflags:
        cmd += ["-accel", "tcg,one-insn-per-tb=on", "-d", dflags, "-D", log]
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    done = re.compile(done_regex, re.M) if done_regex else None
    t0 = time.time()
    reason = "timeout"
    while time.time() - t0 < timeout:
        if p.poll() is not None:
            reason = f"qemu-exited {p.returncode}"
            break
        if done and os.path.exists(serial) and done.search(open(serial, "rb").read().decode("latin-1")):
            reason = "done-marker"
            time.sleep(0.2)
            break
        time.sleep(0.05)
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
    uart = open(serial, "rb").read().decode("latin-1") if os.path.exists(serial) else ""
    return uart, log, reason


def stream_trace(image, bios, max_insns, stop_pc, timeout, mem, append, extra, out, workdir, done_regex=None,
                 start_pc=None):
    fifo = os.path.join(workdir, "trace.fifo")
    serial = os.path.join(workdir, "serial.txt")
    for f in (fifo, serial):
        if os.path.exists(f):
            os.unlink(f)
    os.mkfifo(fifo)
    cmd = [qemu(), "-M", MACHINE, "-cpu", cpu(), "-m", mem, "-bios", bios,
           "-display", "none", "-monitor", "none", "-serial", f"file:{serial}", "-nic", "none",
           "-kernel", os.path.basename(image), "-accel", "tcg,one-insn-per-tb=on",
           "-d", "cpu,exec,nochain,int", "-D", fifo]
    if append is not None:
        cmd += ["-append", append]
    cmd += extra
    p = subprocess.Popen(cmd, cwd=os.path.dirname(os.path.abspath(image)),
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    entry = start_pc if start_pc is not None else entry_of(image)
    t0 = time.time()
    n = 0
    prev = None      # the last state: final once the next one comes
    started = False
    buf = ""
    import select
    done = re.compile(done_regex, re.M) if done_regex else None
    fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    stop = False
    with open(out, "w") as o:
        while not stop and n < max_insns and time.time() - t0 < timeout:
            if not select.select([fd], [], [], 0.5)[0]:
                # Quiet: a program idle after its last line is done.
                if done and os.path.exists(serial) and done.search(open(serial, "rb").read().decode("latin-1")):
                    break
                continue
            try:
                chunk = os.read(fd, 1 << 20)
            except BlockingIOError:
                continue
            if not chunk:
                if p.poll() is not None:
                    break
                time.sleep(0.05)
                continue
            buf += chunk.decode("latin-1")
            ev = [(m.start(), m.end(), "s", m) for m in STATE_RE.finditer(buf)]
            ev += [(m.start(), m.end(), "x", m) for m in STOPPED_RE.finditer(buf)]
            ev.sort(key=lambda e: e[0])
            # The last state may be cut short at the chunk's end: keep it.
            cut = ev[-1][0] if ev else 0
            for start, _, k, m in ev[:-1] if ev else []:
                if k == "x":
                    if prev and prev[0] == int(m.group(1), 16) & mask():
                        prev = None
                    continue
                st = parse_states(m.group(0))
                if not st:
                    continue
                cur = st[0]
                if not started:
                    if cur[0] != entry:
                        continue
                    started = True
                    o.write("# boot state at entry: " + fmt(cur[0], cur[1]) + "\n")
                    prev = cur
                    continue
                if prev is not None:
                    o.write(fmt(prev[0], cur[1]) + "\n")
                    n += 1
                    if n >= max_insns or (stop_pc is not None and prev[0] == stop_pc):
                        stop = True
                        break
                prev = cur
            buf = buf[cut:]
    p.kill()
    p.wait()
    os.close(fd)
    os.unlink(fifo)
    uart = open(serial, "rb").read().decode("latin-1") if os.path.exists(serial) else ""
    return uart, n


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
    ap.add_argument("image")
    a = ap.parse_args(argv)
    global XLEN
    XLEN = a.xlen
    wd = a.workdir or tempfile.mkdtemp(prefix="lb-riscv-")
    if not a.workdir:   # a scratch dir of ours: remove it on exit
        import atexit, shutil
        atexit.register(shutil.rmtree, wd, True)
    os.makedirs(wd, exist_ok=True)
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
                                 "cpu,exec,nochain,int" if a.trace_file else None, wd, a.mem,
                                 shlex.split(a.qemu_args))
    sys.stdout.write(uart)
    if a.trace_file:
        with open(log, errors="replace") as f:
            st = parse_states(f.read())
        if not a.from_reset:
            e = entry_of(a.image)
            k = next((i for i, s in enumerate(st) if s[0] == e), None)
            if k is None:
                print("oracle: entry point never reached", file=sys.stderr)
                return 1
            st = st[k:]
        lines = []
        for i in range(len(st) - 1):
            lines.append(fmt(st[i][0], st[i + 1][1]))
            if len(lines) >= a.max_insns:
                break
        with open(a.trace_file, "w") as f:
            if st:
                f.write("# boot state at entry: " + fmt(st[0][0], st[0][1]) + "\n")
            f.write("\n".join(lines) + "\n")
        print(f"oracle: {len(lines)} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
