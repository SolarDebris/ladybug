#!/usr/bin/env python3
"""OpenWrt armsr/armv7 (23.05.5) to a shell prompt: the M12.4 A32 acceptance boot.

The image is firmware/images/linux/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin
(fetch it with firmware/fetch.sh --linux; GPL-2.0 kernel + OpenWrt userland,
provenance in firmware/MANIFEST.md). It is an ARM zImage with the root file
system linked in as an initramfs, so no separate initrd or disk is needed.

The reference boot (QEMU 11.0.2):

  qemu-system-arm -M virt,highmem=off -cpu cortex-a15 -m 256 -smp 1 \
      -nographic -monitor none -serial stdio -no-reboot -nic none \
      -kernel openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin \
      -append "console=ttyAMA0"

What a ladybug machine has to provide to boot it the same way:
  - RAM 256 MiB at 0x40000000; the zImage loaded at 0x40010000 and entered in
    SVC mode, MMU off, with r0 = 0, r1 = 0xffffffff (DT boot), r2 = DTB address
    (QEMU puts the DTB at 0x48000000 for -m 256 with no initrd: RAM base +
    min(RAM/2, 128 MiB), 4 KiB aligned). Checked in QEMU's own trace: its boot
    stub at 0x40000000 enters 0x40010000 with r0=0 r1=ffffffff r2=48000000,
    CPSR 0x400001d3 (SVC, A/I/F masked). The DTB is linux/expected/
    armsr-armv7-virt.dts (build it with `dtc -I dts -O dtb -o virt.dtb`);
    `--dtb` dumps a fresh one from QEMU, whose /chosen rng-seed and
    kaslr-seed are random on every run -- use the checked-in one so runs are
    reproducible. Its /chosen/bootargs is "console=ttyAMA0";
  - no network device (-nic none; QEMU's default virtio-net is not wanted);
  - PL011 UART0 at 0x09000000 (SPI 1), GICv2 (distributor 0x08000000, CPU
    interface 0x08010000), the ARM generic timer (PPIs 13/14/11/10, 62.5 MHz
    CNTFRQ), PL031 RTC at 0x09010000, fw_cfg at 0x09020000, virtio-mmio at
    0x0a000000.. (all empty; reads of an empty slot's magic/ID are fine as 0),
    PSCI 0.2+ over HVC (QEMU emulates PSCI itself with no EL2/EL3).
  - The console: the kernel prints on ttyAMA0 via "console=ttyAMA0"; procd
    then asks "Please press Enter to activate this console." and a newline on
    the UART's receive side gives the root shell (no password), so the PL011
    needs RX from the host (stdin) and its RX interrupt.

The reference transcript is linux/expected/armsr-armv7.qemu.console
(QEMU reaches the shell in about 5 s of guest time, ~8 s wall).

Modes:
  --record OUT     boot under QEMU, press Enter, run a few commands, and save
                   the console transcript to OUT
  --record OUT --ladybug BIN
                   ... the same under `BIN emu -M machines/virt-a15-linux.json`
                   (its stderr, the fault log, goes to OUT.stderr); --machine
                   picks another machine file
  --check FILE     check a console transcript (from QEMU or ladybug) against
                   the boot milestones below, in order; exit 0 if all are there
  --record OUT --compare FILE [--agree N]
                   ... and the boot console (to the first console input)
                   against FILE's line for line, timestamps included: at least
                   N lines (0: all) before the first that differs (the --smp 2
                   boot against linux/expected/armsr-armv7-smp2.qemu.console,
                   QEMU's under -icount; PLAN.md M30 EX-4)
  --dtb OUT        write QEMU's DTB for exactly this configuration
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
IMAGE = os.path.join(REPO, "firmware/images/linux/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin")
QEMU = ["qemu-system-arm", "-M", "virt,highmem=off", "-cpu", "cortex-a15", "-m", "256", "-smp", "1",
        "-nographic", "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none"]
APPEND = "console=ttyAMA0"
LADYBUG_MACHINE = os.path.join(REPO, "machines/virt-a15-linux.json")

# Milestones in boot order; each a regex that must match a later line than
# the previous one. Timestamps and sizes are not compared.
MILESTONES = [
    r"Booting Linux on physical CPU 0x0",
    r"Linux version 5\.15\.167 .*OpenWrt GCC 12\.3\.0",
    r"CPU: ARMv7 Processor \[414fc0f0\] revision 0 \(ARMv7\)",
    r"OF: fdt: Machine model: linux,dummy-virt",
    r"psci: PSCIv\d+\.\d+ detected in firmware",
    r"Kernel command line: console=ttyAMA0",
    r"arch_timer: cp15 timer\(s\) running at 62\.50MHz",
    r"Serial: AMBA PL011 UART driver",
    r"9000000\.pl011: ttyAMA0 at MMIO 0x9000000 \(irq = \d+, base_baud = 0\) is a PL011 rev1",
    r"printk: console \[ttyAMA0\] enabled",
    r"rtc-pl031 9010000\.pl031: registered as rtc0",
    r"Freeing unused kernel (image \(initmem\) )?memory",
    r"init: Console is alive",
    r"Please press Enter to activate this console\.",
    r"BusyBox v1\.36\.1 .* built-in shell \(ash\)",
    r"OpenWrt 23\.05\.5, r24106-10cc5fcd00",
    r"root@(OpenWrt|\(none\)):(/|~)#",
    r"Linux (OpenWrt|\(none\)) 5\.15\.167 #0 SMP .* armv7l GNU/Linux",
    r"SHELL-OK 6",
]

COMMANDS = ["uname -a", "echo SHELL-OK $((2*3))"]


def configure_smp():
    """Two CPUs (PLAN.md M25 MC-2, --smp 2): QEMU's -smp 2 under -icount
    shift=4,sleep=off with machines/virt-a15-linux-smp2.dtb, ladybug's
    machines/virt-a15-linux-smp2.json; /proc/cpuinfo must list both.
    `-seed 1` (PLAN.md M30 EX-4): QEMU writes the tree's /chosen rng-seed
    afresh at every reset from its guest random source, which the kernel
    feeds to its entropy pool -- seeded, the bytes are the same every run,
    and machines/virt-a15-linux-smp2.qemu.dtb holds them."""
    global QEMU, LADYBUG_MACHINE, COMMANDS, MILESTONES
    QEMU = [("2" if a == "1" and QEMU[i - 1] == "-smp" else a) for i, a in enumerate(QEMU)] + [
        "-icount", "shift=4,sleep=off", "-rtc", "base=2026-10-01T00:00:00,clock=vm", "-seed", "1",
        "-dtb", os.path.join(REPO, "machines/virt-a15-linux-smp2.dtb")]
    LADYBUG_MACHINE = os.path.join(REPO, "machines/virt-a15-linux-smp2.json")
    COMMANDS = ["uname -a", "grep -c ^processor /proc/cpuinfo", "echo SHELL-OK $((2*3))"]
    MILESTONES = MILESTONES[:-1] + [r"^2$", r"SHELL-OK 6"]
    MILESTONES.insert(MILESTONES.index(r"Serial: AMBA PL011 UART driver"), r"SMP: Total of 2 processors activated")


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
        settle = 2.0
    else:
        p = subprocess.Popen(QEMU + ["-kernel", IMAGE, "-append", APPEND],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        step = 30
        settle = 2.0
    buf = b""
    t0 = time.time()
    stage = 0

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
        time.sleep(1.0)
        p.stdin.write(b"\n"); p.stdin.flush()
        ok = pump(PROMPT, step)
    if ladybug and ok:
        # Guest time runs slower than wall time, so init is further behind
        # than under QEMU: the hostname (/etc/init.d/system) comes after the
        # console prompt, behind first-boot work such as Dropbear's host
        # keys. Press Enter until the prompt has it.
        end = time.time() + 4 * step
        while time.time() < end and not re.search(rb"root@OpenWrt", buf):
            mark = len(buf)
            p.stdin.write(b"\n"); p.stdin.flush()
            pump(PROMPT, 30, mark)
    time.sleep(settle)   # let the boot-time kernel messages settle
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


def boot_lines(text: str) -> list[str]:
    """The console up to the first console input: the kernel's and init's
    lines before "Please press Enter", the part a turn-for-turn schedule
    decides (what follows waits on the host's keystrokes)."""
    lines = text.replace("\r", "").split("\n")
    for i, l in enumerate(lines):
        if "Please press Enter to activate this console." in l:
            return lines[:i + 1]
    return lines


def compare(got_path: str, want_path: str, agree: int) -> int:
    """The boot console against QEMU's, line for line (PLAN.md M30 EX-4):
    the first line that differs, how many timestamped lines are equal, and
    a failure if fewer than `agree` lines (all, with 0) come first."""
    got = boot_lines(open(got_path, encoding="latin-1").read())
    want = boot_lines(open(want_path, encoding="latin-1").read())
    at = next((i for i, (x, y) in enumerate(zip(got, want)) if x != y), min(len(got), len(want)))
    stamped = [l for l in want if re.match(r"\[ *\d+\.\d+\]", l)]
    same = len(set(stamped) & set(l for l in got if re.match(r"\[ *\d+\.\d+\]", l)))
    print(f"{same} of {len(stamped)} timestamped lines are {want_path}'s; the first {at} of {len(want)} lines agree")
    if at < len(want) or len(got) != len(want):
        print(f"  first different, line {at + 1}:")
        print("  want:", want[at] if at < len(want) else "(end)")
        print("  got: ", got[at] if at < len(got) else "(end)")
    need = agree or len(want)
    if at < need:
        print(f"FAIL: {at} lines agree, {need} wanted")
        return 1
    print("PASS")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--record")
    ap.add_argument("--check")
    ap.add_argument("--dtb")
    ap.add_argument("--timeout", type=float, default=120)
    ap.add_argument("--ladybug", help="with --record: boot under this ladybug instead of QEMU")
    ap.add_argument("--machine", help="with --ladybug: the machine file")
    ap.add_argument("--smp", type=int, choices=(1, 2), default=1, help="CPUs (2: the M25 machine)")
    ap.add_argument("--compare", help="with --record: the kernel's console (to the first console input) "
                                      "against this transcript's, line for line, timestamps included")
    ap.add_argument("--agree", type=int, default=0,
                    help="with --compare: at least this many lines must be the transcript's before the first "
                         "that differs (0: all of them)")
    a = ap.parse_args(argv)
    if a.smp == 2:
        configure_smp()
    if a.dtb:
        subprocess.run([QEMU[0], "-M", "virt,highmem=off,dumpdtb=" + a.dtb] + QEMU[3:9] + ["-nic", "none", "-nographic", "-kernel", IMAGE, "-append", APPEND],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"wrote {a.dtb}")
    if a.record:
        if not os.path.exists(IMAGE):
            print(f"armsr_armv7: no {IMAGE} (firmware/fetch.sh --linux)")
            return 77
        rc = record(a.record, a.timeout, a.ladybug, a.machine)
        if a.compare:
            return compare(a.record, a.compare, a.agree) or rc
        return rc
    if a.check:
        missing = check(open(a.check, encoding="latin-1").read())
        for m in missing:
            print("missing:", m)
        print("PASS" if not missing else f"FAIL ({len(missing)} of {len(MILESTONES)} milestones missing)")
        return 0 if not missing else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
