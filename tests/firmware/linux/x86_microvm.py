#!/usr/bin/env python3
"""Linux on QEMU's x86 microvm to a shell prompt: the X86-6 acceptance boot.

    x86_microvm.py --record OUT [--ladybug BIN] | --check FILE

The images come from firmware/build_x86_64.sh (Buildroot 2025.11.3: a musl
BusyBox userland as the initramfs of Linux 6.12.47, configured for microvm
-- no PCI, no ACPI -- and QEMU's own qboot.rom), in
firmware/images/linux/x86_64/.

The reference boot (QEMU 11.1.1) and the configuration
machines/x86-microvm-linux.json are:

  qemu-system-x86_64 -M microvm,acpi=off,x-option-roms=off,pic=on,pit=on,\\
      rtc=on,auto-kernel-cmdline=off -cpu qemu64,-svm -m 128M -smp 1 \\
      -nodefaults -no-user-config -bios qboot.rom -kernel bzImage \\
      -icount shift=3,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00 \\
      -display none -monitor none -serial stdio -no-reboot

-icount makes guest time a count of instructions, so the kernel's
timestamps come out the same on both. qboot runs from the reset vector and
takes the kernel from fw_cfg; the command line (console=ttyS0) is built
into the kernel.

The console is the ISA 16550 (ttyS0); Buildroot's getty asks for a login,
and "root" (no password) gives the shell, so ladybug runs with
--console-in - (the UART's "rx": "console").

The reference transcript is linux/expected/x86-microvm.qemu.console.

Modes:
  --record OUT     boot under QEMU, log in, run a few commands, and save the
                   console transcript to OUT
  --record OUT --ladybug BIN
                   ... the same under `BIN emu -M machines/x86-microvm-linux.json`
                   (its stderr, the fault log, goes to OUT.stderr)
  --check FILE     check a console transcript (from QEMU or ladybug) against
                   the boot milestones below, in order; exit 0 if all are there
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
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))
from oracle_x86 import CPU, LINUX_ARGS, LINUX_ICOUNT, LINUX_MACHINE  # noqa: E402

IMAGES = os.path.join(REPO, "firmware", "images", "linux", "x86_64")
MACHINE = os.path.join(REPO, "machines", "x86-microvm-linux.json")
QEMU_ARGS = ["-M", LINUX_MACHINE, "-cpu", CPU, "-m", "128M", "-smp", "1", "-nodefaults",
             "-no-user-config", "-bios", os.path.join(IMAGES, "qboot.rom"),
             "-icount", LINUX_ICOUNT] + LINUX_ARGS + [
             "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot"]


def image():
    return os.path.join(IMAGES, "bzImage")


# In boot order; each a regex that must match a later line than the previous
# one. Timestamps and sizes are not compared.
MILESTONES = [
    r"Linux version 6\.12\.47 ",
    r"BIOS-e820: \[mem 0x0000000000100000-0x0000000007ffffff\] usable",
    r"tsc: Detected 999\.\d+ MHz processor",
    r"MPTABLE: OEM ID: QBOOT",
    r"IOAPIC\[0\]: apic_id 2, version 32, address 0xfec00000, GSI 0-23",
    r"Kernel command line: console=ttyS0",
    r"printk: (legacy )?console \[ttyS0\] enabled",
    r"\.\.TIMER: vector=0x30 apic1=0 pin1=2",
    r"x86/fpu: x87 FPU will use FXSAVE",
    r"clocksource: Switched to clocksource tsc-early",
    r"Serial: 8250/16550 driver",
    r"serial8250: ttyS0 at I/O 0x3f8 \(irq = 4, base_baud = 115200\) is a 16550A",
    r"rtc_cmos rtc_cmos: setting system clock to 2026-10-01T00:00:\d\d UTC",
    r"Freeing unused kernel image",
    r"Run /init as init process",
    r"Welcome to Buildroot|ladybug x86_64",
    r"ladybug login:",
    r"# ",
    r"Linux ladybug 6\.12\.47 #1 .* x86_64 GNU/Linux",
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
        # ladybug's stdout is the UART alone; its fault log would interleave.
        err = open(out + ".stderr", "wb")
        p = subprocess.Popen([ladybug, "emu", "-M", machine or MACHINE, "--console-in", "-", image()],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        step = 300
    else:
        p = subprocess.Popen(["qemu-system-x86_64"] + QEMU_ARGS + ["-kernel", image()],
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
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--ladybug", help="with --record: boot under this ladybug instead of QEMU")
    ap.add_argument("--machine", help="with --ladybug: the machine file")
    a = ap.parse_args(argv)
    if a.record:
        if not os.path.exists(image()):
            print(f"x86_microvm: no {image()} (firmware/build_x86_64.sh)")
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
