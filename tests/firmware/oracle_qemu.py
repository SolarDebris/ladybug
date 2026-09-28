#!/usr/bin/env python3
"""System-level oracle: run an image on a board QEMU models, capture its UART,
and optionally convert QEMU's per-instruction CPU log into ladybug's trace
format.

    oracle_qemu.py --machine mps2-an385 [--trace-file F] [--pc-mode insn|next]
                   [--timeout S] [--done-regex RE] [--max-insns N] image.elf

UART0 goes to stdout. Unlike the Unicorn oracle this one has QEMU's full
device models, so SysTick, the NVIC and the exception model all work: it is
the reference for exception tests.

How the trace is made: `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain`
makes QEMU dump the register file before every instruction. Line i of the
converted trace is instruction i's pc plus the state logged before
instruction i+1, i.e. the state after instruction i retired.

Known artefacts, handled here:
  * QEMU resets xPSR to 0x41000000 (Z set: its internal "ZF == 0" encoding).
    That is kept as the reset convention; the Unicorn oracle and ladybug use
    the same value.
  * A faulting instruction is logged but does not retire; in the converted
    trace it appears to retire straight into the handler with the stacked
    frame. Divergences at exception boundaries deserve a manual look.
  * WFI with nothing pending halts QEMU; the run ends once the done-regex
    matches the UART output or the timeout expires.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time

STATE_RE = re.compile(
    r"R00=(\w+) R01=(\w+) R02=(\w+) R03=(\w+)\s+"
    r"R04=(\w+) R05=(\w+) R06=(\w+) R07=(\w+)\s+"
    r"R08=(\w+) R09=(\w+) R10=(\w+) R11=(\w+)\s+"
    r"R12=(\w+) R13=(\w+) R14=(\w+) R15=(\w+)\s+"
    r"XPSR=(\w+)")

NAMES = [f"r{i}" for i in range(13)] + ["sp", "lr", "xpsr"]
FP_NAMES = [f"s{i}" for i in range(32)] + ["fpscr"]


STOPPED_RE = re.compile(r"Stopped execution of TB chain before \S+ \[([0-9a-f]+)\]")


SREG_RE = re.compile(r"s(\d\d)=([0-9a-f]{8})")
FPSCR_RE = re.compile(r"FPSCR: ([0-9a-f]{8})")


def parse_states(log_text: str, fpu: bool = False):
    """Return [(pc, [r0..r12, sp, lr, xpsr])] for instructions that ran.

    QEMU logs a TB's CPU state on entry, but may then refuse to run it
    ("Stopped execution of TB chain before ...", when an interrupt or exit
    request is pending); such an entry is dropped."""
    events = [(m.start(), "state", m) for m in STATE_RE.finditer(log_text)]
    events += [(m.start(), "stopped", m) for m in STOPPED_RE.finditer(log_text)]
    events.sort(key=lambda e: e[0])
    states = []
    for _, kind, m in events:
        if kind == "stopped":
            if states and states[-1][0] == int(m.group(1), 16):
                states.pop()
            continue
        v = [int(x, 16) for x in m.groups()]
        vals = v[:15] + [v[16]]
        if fpu:
            # the FP dump follows the core registers, up to the next "Trace"
            tail = log_text[m.end():log_text.find("Trace", m.end())]
            sr = {int(a): int(b, 16) for a, b in SREG_RE.findall(tail)}
            fs = FPSCR_RE.search(tail)
            vals = vals + [sr.get(i, 0) for i in range(32)] + [int(fs.group(1), 16) if fs else 0]
        states.append((v[15], vals))
    return states


def is_wfi(image: str, pc: int) -> bool:
    import io
    with open(image, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        return data[pc:pc + 2] == b"\x30\xbf"
    from elftools.elf.elffile import ELFFile
    for seg in ELFFile(io.BytesIO(data)).iter_segments():
        if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= pc < seg["p_vaddr"] + seg["p_filesz"]:
            off = pc - seg["p_vaddr"]
            return seg.data()[off:off + 2] == b"\x30\xbf"
    return False


def states_to_trace(states, pc_mode: str, max_insns: int, image: str | None = None):
    out = []
    prev = None
    for pc, vals in states:
        if prev is not None:
            ppc = prev[0]
            line_pc = ppc if pc_mode == "insn" else pc
            names = NAMES + (FP_NAMES if len(vals) > len(NAMES) else [])
            out.append("pc=%08x " % line_pc + " ".join(
                "%s=%08x" % (n, x) for n, x in zip(names, vals)))
            if len(out) >= max_insns:
                break
        prev = (pc, vals)
    # QEMU logs nothing after a WFI that sleeps forever; WFI retires without
    # changing any register, so emit its line from the state before it.
    if prev is not None and image and len(out) < max_insns and is_wfi(image, prev[0]):
        names = NAMES + (FP_NAMES if len(prev[1]) > len(NAMES) else [])
        out.append("pc=%08x " % (prev[0] if pc_mode == "insn" else prev[0] + 2) + " ".join(
            "%s=%08x" % (n, x) for n, x in zip(names, prev[1])))
    return out


def run(machine: str, image: str, *, timeout: float, done_regex: str,
        trace: bool, workdir: str, cpu: str | None = None, fpu: bool = False):
    serial = os.path.join(workdir, "serial.txt")
    log = os.path.join(workdir, "qemu.log")
    for p in (serial, log):
        if os.path.exists(p):
            os.unlink(p)
    cmd = ["qemu-system-arm", "-M", machine, "-display", "none", "-monitor", "none",
           "-serial", f"file:{serial}", "-kernel", image]
    if cpu:
        cmd += ["-cpu", cpu]
    if trace:
        cmd += ["-accel", "tcg,one-insn-per-tb=on", "-d",
                "cpu,exec,nochain,int" + (",fpu" if fpu else ""), "-D", log]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    done = re.compile(done_regex, re.M) if done_regex else None
    t0 = time.time()
    reason = "timeout"
    while True:
        if proc.poll() is not None:
            reason = f"qemu-exited {proc.returncode}"
            break
        if done and os.path.exists(serial):
            with open(serial, "rb") as f:
                if done.search(f.read().decode("latin-1")):
                    reason = "done-marker"
                    time.sleep(0.2)  # let the log catch up
                    break
        if time.time() - t0 > timeout:
            break
        time.sleep(0.05)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    uart = open(serial, "rb").read().decode("latin-1") if os.path.exists(serial) else ""
    return uart, (log if trace else None), reason


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--machine", default="mps2-an385")
    ap.add_argument("--cpu")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=r"^DONE [0-9a-f]{8}$|^FAULT ")
    ap.add_argument("--trace-file")
    ap.add_argument("--fpu", action="store_true",
                    help="append s0..s31 fpscr to each line (QEMU -d fpu), matching "
                         "ladybug's trace for a machine with \"fpu\" set")
    ap.add_argument("--pc-mode", choices=["insn", "next"], default="insn")
    ap.add_argument("--max-insns", type=int, default=50_000_000)
    ap.add_argument("--workdir")
    ap.add_argument("image")
    a = ap.parse_args(argv)

    wd = a.workdir or tempfile.mkdtemp(prefix="lb-qemu-")
    if not a.workdir:   # a scratch dir of ours: the QEMU log there can be GBs, remove it on exit
        import atexit, shutil
        atexit.register(shutil.rmtree, wd, True)
    os.makedirs(wd, exist_ok=True)
    uart, log, reason = run(a.machine, a.image, timeout=a.timeout, done_regex=a.done_regex,
                            trace=bool(a.trace_file), workdir=wd, cpu=a.cpu, fpu=a.fpu)
    sys.stdout.write(uart)
    sys.stdout.flush()
    if log:
        with open(log, errors="replace") as f:
            lines = states_to_trace(parse_states(f.read(), a.fpu), a.pc_mode, a.max_insns, a.image)
        with open(a.trace_file, "w") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        print(f"oracle: {len(lines)} instructions traced", file=sys.stderr)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
