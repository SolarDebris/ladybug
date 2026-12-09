#!/usr/bin/env python3
"""Linux on QEMU's lx60 with the dc233c core to a shell prompt: the XT-7
acceptance boot (PLAN.md M20, Xtensa).

    xtensa_lx60.py --record OUT [--ladybug BIN] | --check FILE

The image comes from firmware/build_xtensa.sh (Buildroot 2025.11.3's
qemu_xtensa_lx60_defconfig: Linux 6.12.47 with the board's config and a
uClibc-ng BusyBox initramfs), firmware/images/linux/xtensa/Image.elf. The
reference boot (QEMU 11.1.1) and the configuration
machines/xtensa-lx60-linux.json are:

  qemu-system-xtensa -M lx60 -cpu dc233c -nic none \\
      -icount shift=7,sleep=off -display none -monitor none \\
      -serial stdio -no-reboot -kernel Image.elf

-icount makes guest time a count of instructions (CCOUNT runs at the
core's 10 MHz on it), so the boot is the same on both. The console is the
board's 16550 (ttyS0); Buildroot's getty asks for a login, and "root" (no
password) gives the shell, so ladybug runs with --console-in -.

The reference transcript is linux/expected/xtensa-lx60.qemu.console.

Modes:
  --record OUT     boot under QEMU, log in, run a few commands, and save the
                   console transcript to OUT
  --record OUT --ladybug BIN
                   ... the same under `BIN emu -M machines/xtensa-lx60-linux.json`
                   (its stderr, the fault log, goes to OUT.stderr)
  --check FILE     check a console transcript against the boot milestones
                   below, in order; exit 0 if all are there
"""
from __future__ import annotations

import argparse
import os
import re
import select
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
IMAGE = os.path.join(REPO, "firmware", "images", "linux", "xtensa", "Image.elf")
MACHINE = os.path.join(REPO, "machines", "xtensa-lx60-linux.json")
QEMU = "qemu-system-xtensa"
QEMU_ARGS = ["-M", "lx60", "-cpu", "dc233c", "-nic", "none", "-icount", "shift=7,sleep=off",
             "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot"]

MILESTONES = [
    r"Linux version 6\.12\.47 ",
    r"config ID: c56707fe:14404b21",
    r"Kernel command line: console=ttyS0,38400 memmap=0x04000000@0",
    r"Calibrating CPU frequency 10\.00 MHz",
    r"clocksource: Switched to clocksource ccount",
    r"Serial: 8250/16550 driver",
    r"serial8250\.0: ttyS0 at MMIO 0xfd050020 \(irq = 1, base_baud = 625000\) is a 16550A",
    r"printk: legacy console \[ttyS0\] enabled",
    r"Freeing unused kernel image \(initmem\) memory",
    r"Run /init as init process",
    r"Starting syslogd: OK",
    r"ladybug xtensa",
    r"ladybug login:",
    r"# ",
    r"Linux ladybug 6\.12\.47 #1 .* xtensa GNU/Linux",
    r"SHELL-OK 6",
]

COMMANDS = ["uname -a", "echo SHELL-OK $((2*3))"]
PROMPT = rb"# $"


def check(text: str) -> list[str]:
    """Return the milestones missing (in order) from a transcript."""
    lines = text.replace("\r", "").split("\n")
    i = 0
    missing = []
    for m in MILESTONES:
        rx = re.compile(m)
        j = i
        while j < len(lines) and not rx.search(lines[j]):
            j += 1
        if j == len(lines):
            missing.append(m)
        else:
            i = j + 1 if m != r"# " else j
    return missing


def record(out: str, timeout: float, ladybug: str | None = None, machine: str | None = None) -> int:
    if ladybug:
        err = open(out + ".stderr", "wb")
        p = subprocess.Popen([ladybug, "emu", "-M", machine or MACHINE, "--console-in", "-", IMAGE],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        step = 300
    else:
        p = subprocess.Popen([QEMU] + QEMU_ARGS + ["-kernel", IMAGE],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        step = 60
    buf = b""
    t0 = time.time()

    def pump(until_rx: bytes, limit: float, start: int = 0) -> bool:
        nonlocal buf
        end = time.time() + limit
        while time.time() < end:
            r, _, _ = select.select([p.stdout], [], [], 0.2)
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    return False
                buf += chunk
                if re.search(until_rx, buf[start:], re.M):
                    return True
        return False

    try:
        ok = pump(rb"login: ", timeout)
        if ok:
            mark = len(buf)
            p.stdin.write(b"root\n"); p.stdin.flush()
            ok = pump(PROMPT, step, mark)
        for cmd in COMMANDS:
            if not ok:
                break
            mark = len(buf)
            p.stdin.write(cmd.encode() + b"\n"); p.stdin.flush()
            ok = pump(rb"\n[^\n]*" + PROMPT, step, mark + len(cmd))
    finally:
        p.kill()
        p.wait()
    text = buf.decode("latin-1").replace("\r", "")
    with open(out, "w") as f:
        f.write(text)
    missing = check(text)
    print(f"recorded {len(text)} bytes in {time.time() - t0:.1f}s; missing milestones: {missing or 'none'}")
    return 0 if not missing else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--record")
    ap.add_argument("--check")
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--ladybug", help="with --record: boot under this ladybug instead of QEMU")
    ap.add_argument("--machine", help="with --ladybug: the machine file")
    a = ap.parse_args(argv)
    if a.record:
        if not os.path.exists(IMAGE):
            print(f"xtensa_lx60: no {IMAGE} (firmware/build_xtensa.sh)")
            return 77
        return record(a.record, a.timeout, a.ladybug, a.machine)
    if a.check:
        missing = check(open(a.check, encoding="latin-1").read())
        for m in missing:
            print("missing:", m)
        print("PASS" if not missing else f"FAIL ({len(missing)} of {len(MILESTONES)} milestones missing)")
        return 0 if not missing else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
