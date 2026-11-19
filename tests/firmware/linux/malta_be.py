#!/usr/bin/env python3
"""OpenWrt malta-be (23.05.5) to a shell prompt: the MIPS-5 acceptance boot.

The image is firmware/images/linux/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf
(fetch it with firmware/fetch.sh --linux; GPL-2.0 kernel + OpenWrt userland,
provenance in firmware/MANIFEST.md): a big-endian MIPS32r2 kernel ELF with the
root file system linked in as an initramfs. Its userland (busybox, procd,
libc) is MIPS16e code.

The reference boot (QEMU 11.1.1), the configuration machines/malta.json is:

  qemu-system-mips -M malta -cpu 24Kc -m 256 -nodefaults -seed 1 \\
      -icount shift=9,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00 \\
      -display none -monitor none -serial stdio -no-reboot \\
      -kernel openwrt-23.05.5-malta-be-vmlinux-initramfs.elf

run from the image's directory (the PROM environment's argv[0] is the name
given). -icount makes guest time a count of instructions, so the kernel's
timestamps come out the same on both; -seed fixes the PROM rngseed.

The console is the PIIX4 Super I/O's COM1 (ttyS0, the kernel's built-in
console); procd asks "Please press Enter to activate this console." and a
newline on COM1's receive side gives the root shell, so ladybug runs with
--console-in - (malta_io's "rx": "console").

The reference transcript is linux/expected/malta-be.qemu.console.

Modes:
  --record OUT     boot under QEMU, press Enter, run a few commands, and save
                   the console transcript to OUT
  --record OUT --ladybug BIN
                   ... the same under `BIN emu -M machines/malta.json` (its
                   stderr, the fault log, goes to OUT.stderr)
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
IMAGE = os.path.join(REPO, "firmware/images/linux/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf")
QEMU = ["qemu-system-mips", "-M", "malta", "-cpu", "24Kc", "-m", "256", "-nodefaults", "-seed", "1",
        "-icount", "shift=9,sleep=off", "-rtc", "clock=vm,base=2026-10-01T00:00:00",
        "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot"]
LADYBUG_MACHINE = os.path.join(REPO, "machines/malta.json")

# Milestones in boot order; each a regex that must match a later line than
# the previous one. Timestamps and sizes are not compared.
MILESTONES = [
    r"Linux version 5\.15\.167 .*OpenWrt GCC 12\.3\.0",
    r"Config serial console: console=ttyS0,38400n8r",
    r"CPU0 revision is: 00019300 \(MIPS 24Kc\)",
    r"Early memory node ranges",
    r"Kernel command line:  console=ttyS0,38400n8r",
    r"Serial: 8250/16550 driver",
    r"serial8250\.0: ttyS0 at I/O 0x3f8 \(irq = 4, base_baud = 115200\) is a 16550A",
    r"printk: console \[ttyS0\] enabled",
    r"rtc_cmos 70\.rtc: registered as rtc0",
    r"rtc_cmos 70\.rtc: setting system clock to 2026-10-01T00:00:\d\d UTC",
    r"Freeing unused kernel (image \(initmem\) )?memory",
    r"Run /init as init process",
    r"init: Console is alive",
    r"init: - preinit -",
    r"procd: - init -",
    r"Please press Enter to activate this console\.",
    r"BusyBox v1\.36\.1 .* built-in shell \(ash\)",
    r"OpenWrt 23\.05\.5, r24106-10cc5fcd00",
    r"root@(OpenWrt|\(none\)):(/|~)#",
    r"Linux OpenWrt 5\.15\.167 #0 .* mips GNU/Linux",
    r"SHELL-OK 6",
]

COMMANDS = ["uname -a", "echo SHELL-OK $((2*3))"]
PROMPT = rb"root@(OpenWrt|\(none\)):[^\n#]*# "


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
            i = j + 1 if not m.startswith(r"root@") else j
    return missing


def record(out: str, timeout: float, ladybug: str | None = None, machine: str | None = None) -> int:
    if ladybug:
        # ladybug's stdout is the UART alone; its fault log would interleave.
        # Slower than QEMU, so every wait is longer.
        err = open(out + ".stderr", "wb")
        p = subprocess.Popen([ladybug, "emu", "-M", machine or LADYBUG_MACHINE, "--console-in", "-", IMAGE],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        step = 300
    else:
        p = subprocess.Popen(QEMU + ["-kernel", os.path.basename(IMAGE)], cwd=os.path.dirname(IMAGE),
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
                if re.search(until_rx, buf[start:]):
                    return True
        return False

    ok = pump(rb"Please press Enter to activate this console\.", timeout)
    if ok:
        # The rest of the boot (the kernel modules, /etc/init.d) runs on
        # behind the prompt; the hostname is set by /etc/init.d/system.
        # Press Enter until the prompt has it.
        end = time.time() + 4 * step
        while time.time() < end and not re.search(rb"root@OpenWrt", buf):
            mark = len(buf)
            p.stdin.write(b"\n"); p.stdin.flush()
            pump(PROMPT, 30, mark)
            pump(rb"$^", 2 if not ladybug else 10)     # let it get on
        ok = re.search(PROMPT, buf) is not None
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
        if not os.path.exists(IMAGE):
            print(f"malta_be: no {IMAGE} (firmware/fetch.sh --linux)")
            return 2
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
