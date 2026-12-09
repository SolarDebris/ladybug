#!/usr/bin/env python3
"""Linux on QEMU's RISC-V virt to a shell prompt: the RV-4 acceptance boot.

    riscv_virt.py [--xlen 64] --record OUT [--ladybug BIN] | --check FILE

--xlen 64 is RV64's boot (PLAN.md M20, RV64-5): firmware/build_riscv64.sh's
images (an RV64IMAC lp64 userland, Linux 6.12.47's defconfig without
modules), qemu-system-riscv64 with oracle_riscv.CPU64, and
machines/riscv64-virt-linux.json / .dtb; its transcript is
linux/expected/riscv64-virt.qemu.console.

--gc is RV64GC's (PLAN.md M24, RVF-3): firmware/build_riscv64gc.sh's
images (a hard-float lp64d userland whose init prints busybox awk's
double arithmetic, "fp: ..."), qemu-system-riscv64 with
oracle_riscv.GC_CPU64 (F, D, Zba, Zbb, Zbc, Zbs, Zicond), and
machines/riscv64gc-virt-linux.json / .dtb; its transcript is
linux/expected/riscv64gc-virt.qemu.console.

--h is the hypervisor extension's (PLAN.md M24, RVF-4): firmware/
build_riscv64h.sh's images (the gc userland with kvmtool, a kernel with
KVM, and that kernel without an initramfs as the guest, which init boots
under lkvm to its panic before the shell), qemu-system-riscv64 with
oracle_riscv.H_CPU64 and machines/riscv64h-virt-linux.json / .dtb; its
transcript is linux/expected/riscv64h-virt.qemu.console.

The images come from firmware/build_riscv32.sh (Buildroot 2025.11.3: an
RV32IMAC soft-float musl userland as the initramfs of Linux 6.12.47's
rv32_defconfig, and OpenSBI 1.6's fw_dynamic), in
firmware/images/linux/riscv32/.

The reference boot (QEMU 11.1.1) and the configuration
machines/riscv-virt-linux.json are:

  qemu-system-riscv32 -M virt -cpu <oracle_riscv.CPU> -m 256 \\
      -bios fw_dynamic.bin -kernel Image -dtb machines/riscv-virt-linux.dtb \\
      -icount shift=3,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00 \\
      -display none -monitor none -serial stdio -no-reboot

-icount makes guest time a count of instructions, so the kernel's
timestamps come out the same on both; the device tree is the one ladybug
boots too (QEMU's own, less what neither uses).

The console is the 16550 (ttyS0, the device tree's stdout-path); Buildroot's
getty asks for a login, and "root" (no password) gives the shell, so
ladybug runs with --console-in - (the UART's "rx": "console").

The reference transcript is linux/expected/riscv-virt.qemu.console.

Modes:
  --record OUT     boot under QEMU, log in, run a few commands, and save the
                   console transcript to OUT
  --record OUT --ladybug BIN
                   ... the same under `BIN emu -M machines/riscv-virt-linux.json`
                   (its stderr, the fault log, goes to OUT.stderr)
  --check FILE     check a console transcript (from QEMU or ladybug) against
                   the boot milestones below, in order; exit 0 if all are there
  --record OUT --compare FILE
                   ... and the transcript must be FILE's byte for byte (the
                   QEMU one recorded: every timestamp too)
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
from oracle_riscv import CPU, CPU64, GC_CPU64, H_CPU64  # noqa: E402

IMAGES = os.path.join(REPO, "firmware", "images", "linux", "riscv32")
MACHINE = os.path.join(REPO, "machines", "riscv-virt-linux.json")
DTB = os.path.join(REPO, "machines", "riscv-virt-linux.dtb")
QEMU_ARGS = ["-M", "virt", "-cpu", CPU, "-m", "256",
             "-bios", os.path.join(IMAGES, "fw_dynamic.bin"), "-dtb", DTB,
             "-icount", "shift=3,sleep=off", "-rtc", "clock=vm,base=2026-10-01T00:00:00",
             "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot"]


QEMU = "qemu-system-riscv32"
XLEN = 32


def configure(xlen, smp=1, gc=False, h=False):
    """Point the module at RV64's images, machine and QEMU, at the
    two-hart machine (PLAN.md M19) for --smp 2, at RV64GC's (M24) for
    --gc, at the KVM boot (M24 RVF-4) for --h."""
    global IMAGES, MACHINE, DTB, QEMU_ARGS, QEMU, XLEN, MILESTONES
    if xlen == 64 or gc or h:
        configure64()
    if gc or h:
        configure_gc()
    if h:
        configure_h()
    if smp == 2:
        configure_smp(xlen)


def configure_gc():
    """RV64GC (PLAN.md M24, RVF-3): its images, hart, machine and tree; the
    boot reports F and D, and init's awk prints its numbers."""
    global IMAGES, MACHINE, DTB, QEMU_ARGS, MILESTONES
    old_images, old_dtb = IMAGES, DTB
    IMAGES = os.path.join(REPO, "firmware", "images", "linux", "riscv64gc")
    MACHINE = os.path.join(REPO, "machines", "riscv64gc-virt-linux.json")
    DTB = os.path.join(REPO, "machines", "riscv64gc-virt-linux.dtb")
    QEMU_ARGS = [GC_CPU64 if a == CPU64 else DTB if a == old_dtb else
                 os.path.join(IMAGES, "fw_dynamic.bin") if a == os.path.join(old_images, "fw_dynamic.bin") else a
                 for a in QEMU_ARGS]
    MILESTONES = [m.replace("rv64imac", "rv64imafdc").replace("acim", "acdfim")
                  .replace("ladybug riscv64", "ladybug riscv64gc") for m in MILESTONES]
    i = MILESTONES.index(r"Welcome to Buildroot|ladybug riscv64gc")
    MILESTONES[i:i] = [r"^fp: 1469\.77\d+ 4\.27854\d+ 1\.41421356\d+$",
                       r"^fp: 2\.71828\d+ 3\.14\d+ -7 142857142$",
                       r"^fp: inf -inf 3\.333333e-01 0\.667 0$"]


def configure_h():
    """The KVM boot (PLAN.md M24, RVF-4): the H hart, its images, machine
    and tree (on configure_gc's); KVM finds H, and the guest's boot under
    lkvm -- its kernel's banner, its panic, lkvm's goodbye -- comes before
    the login."""
    global IMAGES, MACHINE, DTB, QEMU_ARGS, MILESTONES
    old_images, old_dtb = IMAGES, DTB
    IMAGES = os.path.join(REPO, "firmware", "images", "linux", "riscv64h")
    MACHINE = os.path.join(REPO, "machines", "riscv64h-virt-linux.json")
    DTB = os.path.join(REPO, "machines", "riscv64h-virt-linux.dtb")
    QEMU_ARGS = [H_CPU64 if a == GC_CPU64 else DTB if a == old_dtb else
                 os.path.join(IMAGES, "fw_dynamic.bin") if a == os.path.join(old_images, "fw_dynamic.bin") else a
                 for a in QEMU_ARGS]
    MILESTONES = [m.replace("rv64imafdc", "rv64imafdch").replace("acdfim", "acdfhim")
                  .replace("ladybug riscv64gc", "ladybug riscv64h") for m in MILESTONES
                  if not m.startswith("^fp: ")]
    i = MILESTONES.index(r"Serial: 8250/16550 driver")
    MILESTONES[i:i] = [r"kvm \[1\]: hypervisor extension available",
                       r"kvm \[1\]: using Sv48x4 G-stage page table format"]
    i = MILESTONES.index(r"Welcome to Buildroot|ladybug riscv64h")
    MILESTONES[i:i] = [r"^kvm: starting the guest$",
                       r"Linux version 6\.12\.47 ",
                       r"Machine model: linux,dummy-virt",
                       r"Kernel panic - not syncing",
                       r"Info: KVM session ended normally\.",
                       r"^kvm: lkvm exited \(0\)$"]


def configure64():
    global IMAGES, MACHINE, DTB, QEMU_ARGS, QEMU, XLEN, MILESTONES
    XLEN = 64
    IMAGES = os.path.join(REPO, "firmware", "images", "linux", "riscv64")
    MACHINE = os.path.join(REPO, "machines", "riscv64-virt-linux.json")
    DTB = os.path.join(REPO, "machines", "riscv64-virt-linux.dtb")
    QEMU = "qemu-system-riscv64"
    QEMU_ARGS = [CPU64 if a == CPU else DTB if a.endswith("riscv-virt-linux.dtb") else
                 os.path.join(IMAGES, "fw_dynamic.bin") if a.endswith("fw_dynamic.bin") else a
                 for a in QEMU_ARGS]
    MILESTONES = [m.replace("rv32imac", "rv64imac").replace("riscv32", "riscv64") for m in MILESTONES]


SMP = 1


def configure_smp(xlen):
    """Two harts: QEMU's -smp 2 with the two-hart tree, ladybug's
    machines/riscv*-virt-linux-smp2.json; /proc/cpuinfo must list both."""
    global MACHINE, DTB, QEMU_ARGS, SMP, COMMANDS, MILESTONES
    SMP = 2
    stem = "riscv64-virt-linux-smp2" if xlen == 64 else "riscv-virt-linux-smp2"
    MACHINE = os.path.join(REPO, "machines", stem + ".json")
    old_dtb = DTB
    DTB = os.path.join(REPO, "machines", stem + ".dtb")
    QEMU_ARGS = [DTB if a == old_dtb else a for a in QEMU_ARGS] + ["-smp", "2"]
    COMMANDS = ["uname -a", "grep -c ^processor /proc/cpuinfo", "echo SHELL-OK $((2*3))"]
    MILESTONES = MILESTONES[:-1] + [r"^2$", r"SHELL-OK 6"]
    MILESTONES.insert(MILESTONES.index(r"Serial: 8250/16550 driver"), r"smp: Brought up 1 node, 2 CPUs")


def image():
    return os.path.join(IMAGES, "Image")


# In boot order; each a regex that must match a later line than the previous
# one. Timestamps and sizes are not compared.
MILESTONES = [
    r"OpenSBI v1\.6",
    r"Platform Console Device\s+: uart8250",
    r"Boot HART Base ISA\s+: rv32imac",
    r"Linux version 6\.12\.47 ",
    r"Machine model: riscv-virtio,qemu",
    r"SBI specification v",
    r"riscv: base ISA extensions acim",
    r"Kernel command line:",
    r"riscv-timer: Timer interrupt in S-mode is available via sstc extension|clocksource: riscv_clocksource",
    r"Serial: 8250/16550 driver",
    r"10000000\.serial: ttyS0 at MMIO 0x10000000 \(irq = \d+, base_baud = \d+\) is a 16550A",
    r"printk: (legacy )?console \[ttyS0\] enabled",
    r"goldfish_rtc 101000\.rtc: registered as rtc0",
    r"Freeing unused kernel image",
    r"Run /init as init process",
    r"Welcome to Buildroot|ladybug riscv32",
    r"ladybug login:",
    r"# ",
    r"Linux ladybug 6\.12\.47 #1 .* riscv32 GNU/Linux",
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
        p = subprocess.Popen([QEMU] + QEMU_ARGS + ["-kernel", image()],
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
    ap.add_argument("--compare", help="with --record: the transcript must be this one's")
    ap.add_argument("--timeout", type=float, default=300)
    ap.add_argument("--ladybug", help="with --record: boot under this ladybug instead of QEMU")
    ap.add_argument("--machine", help="with --ladybug: the machine file")
    ap.add_argument("--xlen", type=int, choices=(32, 64), default=32)
    ap.add_argument("--smp", type=int, choices=(1, 2), default=1, help="harts (2: the M19 machine)")
    ap.add_argument("--gc", action="store_true", help="RV64GC's boot (PLAN.md M24)")
    ap.add_argument("--h", action="store_true", help="the KVM boot on the H hart (PLAN.md M24 RVF-4)")
    a = ap.parse_args(argv)
    configure(a.xlen, a.smp, a.gc, a.h)
    if a.record:
        if not os.path.exists(image()):
            print(f"riscv_virt: no {image()} (firmware/build_riscv{XLEN}{'h' if a.h else 'gc' if a.gc else ''}.sh)")
            return 77
        rc = record(a.record, a.timeout, a.ladybug, a.machine)
        if rc == 0 and a.compare:
            got = open(a.record, encoding="latin-1").read()
            want = open(a.compare, encoding="latin-1").read()
            if got != want:
                gl, wl = got.split("\n"), want.split("\n")
                at = next((i for i, (x, y) in enumerate(zip(gl, wl)) if x != y), min(len(gl), len(wl)))
                print(f"differs from {a.compare} at line {at + 1}:")
                print("  want:", wl[at] if at < len(wl) else "(end)")
                print("  got: ", gl[at] if at < len(gl) else "(end)")
                return 1
            print(f"identical to {a.compare}")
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
