#!/usr/bin/env python3
"""Xtensa oracle (PLAN.md M20, XT-1): run an image on qemu-system-xtensa --
dc233c on `-M lx60`, lx106 on `-M lx60-nommu` (--core) -- capture the UART,
and convert QEMU's per-instruction CPU log into a ladybug-style trace.

    oracle_xtensa.py [--core dc233c|lx106] [--trace-file F] [--timeout S]
                     [--max-insns N] [--qemu-args ARGS] image.elf

The trace line, one per retired instruction, values after it retires,
lowercase %08x:

    pc=XXXXXXXX a0=... a15=... sar=... ps=...
        [lbeg=... lend=... lcount=... wb=... ws=... acclo=... acchi=...
         m0=... m3=...]                                   (dc233c)

  - a0-a15 are the current window (QEMU's A00-A15); wb and ws are
    WINDOWBASE and WINDOWSTART.
  - An instruction that raises an exception has a line, with the state
    the exception leaves (as the other oracles do).

How: `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain` makes QEMU dump
the registers before every instruction; line i = instruction i's pc + the
state logged before instruction i+1. The image's entry is its reset vector
(tests/firmware/xtensa/src/start.S), where the board starts the core with
a2 = its boot parameter tags; the trace starts there and lists that state
as a comment.

--stream: for a kernel, stream QEMU's log through a FIFO and write the
trace as it comes, stopping after --max-insns (or at --stop-pc), from the
image's entry or --start-pc.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import sys

import qemu_oracle as Q

# core -> (board, the SRs in a trace line: (name in the line, QEMU's name))
CORES = {
    "dc233c": ("lx60", [("sar", "SAR"), ("ps", "PS"), ("lbeg", "LBEG"), ("lend", "LEND"),
                        ("lcount", "LCOUNT"), ("wb", "WINDOWBASE"), ("ws", "WINDOWSTART"),
                        ("acclo", "ACCLO"), ("acchi", "ACCHI"), ("m0", "M0"), ("m1", "M1"),
                        ("m2", "M2"), ("m3", "M3")]),
    "lx106": ("lx60-nommu", [("sar", "SAR"), ("ps", "PS")]),
}
CORE = "dc233c"
# QEMU's time: the tests' timers read CCOUNT, so every run is on -icount.
ICOUNT = "shift=7,sleep=off"

# A TB's log: its header (the flags are the third field), then the dump.
STATE_RE = re.compile(
    r"^Trace \d+: \S+ \[[0-9a-f]+/[0-9a-f]+/([0-9a-f]+)/[0-9a-f]+\][^\n]*\n"
    r"PC=([0-9a-f]{8})\n\n((?:.*\n)*?)\n" + r"((?: A\d\d=[0-9a-f]{8}\s+){16})", re.M)
# QEMU's XTENSA_TBFLAG_YIELD: under -icount a TB with it raises EXCP_YIELD
# before its instruction runs (after a CCOMPARE or CCOUNT write), so the
# instruction is logged again when it does run. Its first log is dropped.
TBFLAG_YIELD = 0x20000
SR_RE = re.compile(r"(\w+)=([0-9a-f]{8})")


def parse_states(text):
    srs = CORES[CORE][1]

    def state(m):
        if int(m.group(1), 16) & TBFLAG_YIELD:
            return None
        pc = int(m.group(2), 16)
        sr = dict(SR_RE.findall(m.group(3)))
        a = [int(x, 16) for x in re.findall(r"A\d\d=([0-9a-f]{8})", m.group(4))]
        return (pc, a, tuple(int(sr.get(q, "0"), 16) for _, q in srs))
    return Q.states_of(text, STATE_RE, state)


def fmt(pc, a, srs):
    names = CORES[CORE][1]
    return ("pc=%08x " % pc + " ".join("a%d=%08x" % (i, a[i]) for i in range(16)) + " " +
            " ".join("%s=%08x" % (n, v) for (n, _), v in zip(names, srs)))


def _line(pc, st):
    return fmt(pc, st[1], st[2])


def _head(st):
    return "# boot state at entry: " + fmt(st[0], st[1], st[2])


def qemu_cmd(image, serial, extra=()):
    board = CORES[CORE][0]
    return (["qemu-system-xtensa", "-M", board, "-cpu", CORE, "-display", "none",
             "-monitor", "none", "-serial", f"file:{serial}", "-nic", "none",
             "-icount", ICOUNT, "-kernel", image] + list(extra))


def run_qemu(image, timeout, done_regex, dflags, workdir, extra=()):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    Q.unlink(serial, log)
    cmd = qemu_cmd(image, serial, extra)
    if dflags:
        cmd += Q.trace_args(dflags, log)
    uart, reason = Q.run_until_done(cmd, serial, timeout, done_regex)
    return uart, log, reason


def stream_trace(image, max_insns, stop_pc, timeout, extra, out, workdir, done_regex=None, start_pc=None):
    serial = os.path.join(workdir, "serial.txt")
    with Q.Stream(workdir, serial, timeout, done_regex) as s, open(out, "w") as o:
        cmd = qemu_cmd(os.path.basename(image), serial, extra) + Q.trace_args("cpu,exec,nochain,int", s.fifo)
        s.start(cmd, cwd=os.path.dirname(os.path.abspath(image)))
        entry = start_pc if start_pc is not None else Q.entry_of(image)
        t = Q.Tracer(lambda l: o.write(l + "\n"), _line, _head, entry, max_insns, stop_pc)

        def parse(text):
            st = parse_states(text)
            return st
        n = Q.stream_regex_trace(s, STATE_RE, parse, t, 0xffffffff)
    return s.uart, n


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--core", choices=list(CORES), default="dc233c")
    ap.add_argument("--trace-file")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{8}$")
    ap.add_argument("--max-insns", type=int, default=50_000_000)
    ap.add_argument("--stream", action="store_true", help="stream a long trace (a kernel's) through a FIFO")
    ap.add_argument("--stop-pc", type=lambda v: int(v, 16), help="with --stream: end after this pc's line")
    ap.add_argument("--start-pc", type=lambda v: int(v, 16), help="with --stream: start the trace here")
    ap.add_argument("--qemu-args", default="", help="more QEMU options")
    ap.add_argument("--workdir")
    ap.add_argument("image")
    a = ap.parse_args(argv)
    global CORE
    CORE = a.core
    wd = Q.workdir(a.workdir, "lb-xtensa-")
    if a.stream:
        if not a.trace_file:
            ap.error("--stream needs --trace-file")
        uart, n = stream_trace(a.image, a.max_insns, a.stop_pc, a.timeout, shlex.split(a.qemu_args),
                               a.trace_file, wd, a.done_regex, a.start_pc)
        sys.stdout.write(uart)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
        return 0
    uart, log, reason = run_qemu(a.image, a.timeout, a.done_regex,
                                 "cpu,exec,nochain,int" if a.trace_file else None, wd,
                                 shlex.split(a.qemu_args))
    sys.stdout.write(uart)
    if a.trace_file:
        with open(log, errors="replace") as f:
            st = parse_states(f.read())
        n = Q.write_entry_trace(a.trace_file, st, _line, _head, Q.entry_of(a.image), a.max_insns)
        if n is None:
            print("oracle: entry point never reached", file=sys.stderr)
            return 1
        print(f"oracle: {n} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
