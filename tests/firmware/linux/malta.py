#!/usr/bin/env python3
"""OpenWrt on QEMU's Malta to a shell prompt, either byte order: the MIPS-5
(big-endian) and MIPS-6 (little-endian) acceptance boots.

    malta.py --endian be|le --record OUT [--ladybug BIN] | --check FILE

The images (fetch them with firmware/fetch.sh --linux; GPL-2.0 kernel +
OpenWrt userland, provenance in firmware/MANIFEST.md) are MIPS32r2 kernel
ELFs with the root file system linked in as an initramfs:
  be  firmware/images/linux/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf
      (OpenWrt builds no little-endian Malta before 24.10)
  le  firmware/images/linux/openwrt-24.10.4-malta-le-vmlinux-initramfs.elf
Their userland (busybox, procd, libc) is MIPS16e code.

The reference boot (QEMU 11.1.1), the configuration machines/malta.json
(be) and machines/malta-el.json (le) are:

  qemu-system-mips[el] -M malta -cpu 24Kc -m 256 -nodefaults -seed 1 \\
      -icount shift=9,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00 \\
      -display none -monitor none -serial stdio -no-reboot -kernel IMAGE

run from the image's directory (the PROM environment's argv[0] is the name
given). -icount makes guest time a count of instructions, so the kernel's
timestamps come out the same on both; -seed fixes the PROM rngseed.

The console is the PIIX4 Super I/O's COM1 (ttyS0, the kernel's built-in
console); procd asks "Please press Enter to activate this console." and a
newline on COM1's receive side gives the root shell, so ladybug runs with
--console-in - (malta_io's "rx": "console").

The reference transcripts are linux/expected/malta-{be,le}.qemu.console.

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
BOARDS = {
    "be": dict(image="openwrt-23.05.5-malta-be-vmlinux-initramfs.elf", qemu="qemu-system-mips",
               machine="machines/malta.json", kernel="5.15.167", gcc="12.3.0", openwrt="23.05.5, r24106-10cc5fcd00"),
    "le": dict(image="openwrt-24.10.4-malta-le-vmlinux-initramfs.elf", qemu="qemu-system-mipsel",
               machine="machines/malta-el.json", kernel="6.6.110", gcc="13.3.0", openwrt="24.10.4, r28959-29397011cc"),
}
QEMU_ARGS = ["-M", "malta", "-cpu", "24Kc", "-m", "256", "-nodefaults", "-seed", "1",
        "-icount", "shift=9,sleep=off", "-rtc", "clock=vm,base=2026-10-01T00:00:00",
        "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot"]


def image(b):
    return os.path.join(REPO, "firmware/images/linux", b["image"])


def milestones(b):
    """In boot order; each a regex that must match a later line than the
    previous one. Timestamps and sizes are not compared."""
    v = re.escape
    return [
    rf"Linux version {v(b['kernel'])} .*OpenWrt GCC {v(b['gcc'])}",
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
    rf"OpenWrt {v(b['openwrt'])}",
    r"root@(OpenWrt|\(none\)):(/|~)#",
    rf"Linux OpenWrt {v(b['kernel'])} #0 .* mips GNU/Linux",
    r"SHELL-OK 6",
    ]

COMMANDS = ["uname -a", "echo SHELL-OK $((2*3))"]
PROMPT = rb"root@(OpenWrt|\(none\)):[^\n#]*# "


def check(b, text: str) -> list[str]:
    """Return the milestones missing (in order) from a transcript."""
    lines = text.replace("\r", "").split("\n")
    i = 0
    missing = []
    for m in milestones(b):
        rx = re.compile(m)
        j = i
        while j < len(lines) and not rx.search(lines[j]):
            j += 1
        if j == len(lines):
            missing.append(m)
        else:
            i = j + 1 if not m.startswith(r"root@") else j
    return missing


def record(b, out: str, timeout: float, ladybug: str | None = None, machine: str | None = None) -> int:
    if ladybug:
        # ladybug's stdout is the UART alone; its fault log would interleave.
        # Slower than QEMU, so every wait is longer.
        err = open(out + ".stderr", "wb")
        p = subprocess.Popen([ladybug, "emu", "-M", machine or os.path.join(REPO, b["machine"]), "--console-in", "-", image(b)],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
        step = 300
    else:
        p = subprocess.Popen([b["qemu"]] + QEMU_ARGS + ["-kernel", b["image"]], cwd=os.path.dirname(image(b)),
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
    missing = check(b, text)
    print(f"recorded {len(text)} bytes in {time.time() - t0:.1f}s; missing milestones: {missing or 'none'}")
    return 0 if not missing else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--endian", choices=list(BOARDS), default="be")
    ap.add_argument("--record")
    ap.add_argument("--check")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--ladybug", help="with --record: boot under this ladybug instead of QEMU")
    ap.add_argument("--machine", help="with --ladybug: the machine file")
    a = ap.parse_args(argv)
    b = BOARDS[a.endian]
    if a.record:
        if not os.path.exists(image(b)):
            print(f"malta: no {image(b)} (firmware/fetch.sh --linux)")
            return 77
        return record(b, a.record, a.timeout, a.ladybug, a.machine)
    if a.check:
        missing = check(b, open(a.check, encoding="latin-1").read())
        for m in missing:
            print("missing:", m)
        print("PASS" if not missing else f"FAIL ({len(missing)} of {len(milestones(b))} milestones missing)")
        return 0 if not missing else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
