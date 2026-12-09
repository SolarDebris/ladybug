#!/usr/bin/env python3
"""PLAN.md M25 EL-1: KVM inside the guest -- an arm64 Linux at EL2 runs a
nested Linux under KVM, on QEMU and on ladybug.

firmware/build_arm64.sh's kvm/Image (Linux 6.12.47 with KVM, kvmtool, and
the plain Image as /root/guest.Image) boots as

  qemu-system-aarch64 -M virt,virtualization=on -cpu cortex-a57 -m 512
      -smp 1 -nographic -monitor none -serial stdio -no-reboot -nic none
      -kernel kvm/Image -append console=ttyAMA0

and on ladybug as machines/virt-a57-el2-linux.json (QEMU's tree for that
command line, dumped; given back to QEMU with -dtb it prints nothing --
not chased -- so QEMU makes its own, only its random seeds differing):
entered
at EL2, KVM initialises in nVHE mode over the GICv2's virtualization
extension. At its shell, `lkvm run` starts the guest (one vCPU, 128 MiB,
kvmtool's 8250 console); the check is that the guest's first console line
appears on both, and that the console up to it -- the host's boot, the
login, kvmtool's banner, the guest's line -- is the same text on both once
timestamps are taken out.

  arm64_kvm.py --ladybug BIN [--work DIR] [--gic 3]

With --gic 3 (PLAN.md M29 CV-1) the same session runs on QEMU's
virt,gic-version=3,virtualization=on and machines/virt-a57-gicv3-el2-linux
.json: KVM over the GICv3's virtual CPU interface (the ICH_*_EL2
registers, ICV_* for the guest), the host's ITS and LPIs.

Exit 0 when both reach the guest's first line and agree, 1 otherwise, 2
when the image or QEMU is absent.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import arm64_aa32 as T  # noqa: E402  (its Console)

REPO = T.REPO
IMAGE = os.path.join(REPO, "firmware/images/linux/arm64/kvm/Image")
MACHINE = os.path.join(REPO, "machines/virt-a57-el2-linux.json")
DTB = os.path.join(REPO, "machines/virt-a57-el2-linux.dtb")
QEMU = ["qemu-system-aarch64", "-M", "virt,virtualization=on", "-cpu", "cortex-a57", "-m", "512", "-smp", "1",
        "-nographic", "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none",
        "-kernel", IMAGE, "-append", "console=ttyAMA0",
        # The PL031's time, the machine file's epoch (1790812800).
        "-rtc", "base=2026-10-01T00:00:00,clock=vm"]
RUN = "lkvm run -k /root/guest.Image -m 128 -c 1 --console serial"
# The guest's first console line (the 8250 console replays the log from
# its start when it registers).
GUEST = rb"Booting Linux on physical CPU"


def gicv3():
    """The --gic 3 machine: QEMU's virt,gic-version=3,virtualization=on
    and its ladybug machine file."""
    global MACHINE, QEMU
    MACHINE = os.path.join(REPO, "machines/virt-a57-gicv3-el2-linux.json")
    QEMU = [("virt,gic-version=3,virtualization=on" if a == "virt,virtualization=on" else a) for a in QEMU]


def run(cmd, limit, step, err=None):
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err or subprocess.STDOUT)
    con = T.Console(p)
    why = None
    try:
        if not con.boot(limit, step):
            why = "no shell"
        else:
            mark = len(con.buf)
            p.stdin.write(RUN.encode() + b"\n")
            p.stdin.flush()
            if not con.pump(GUEST + rb"[^\n]*\n", limit, mark):
                why = "no guest console line"
    finally:
        p.kill()
        p.wait()
    return con.buf.decode("latin-1").replace("\r", ""), why


def comparable(text):
    """The console to the guest's first line, its timestamps taken out."""
    i = text.find(GUEST.decode(), text.find(RUN))
    if i >= 0:
        j = text.find("\n", i)
        text = text[:j if j >= 0 else len(text)]
    return [re.sub(r"^\[\s*\d+\.\d+\] ", "", l) for l in text.split("\n")]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="keep the consoles here")
    ap.add_argument("--timeout", type=float, default=3600)
    ap.add_argument("--gic", type=int, choices=(2, 3), default=2,
                    help="the GIC: 2 (GICH/GICV, M25 EL-1) or 3 (ICH/ICV and the ITS, M29 CV-1)")
    a = ap.parse_args(argv)
    if a.gic == 3:
        gicv3()
    if not os.path.exists(IMAGE):
        print(f"skipped: no {IMAGE} (firmware/build_arm64.sh)")
        return 77
    if not shutil.which(QEMU[0]):
        print(f"skipped: no {QEMU[0]}")
        return 77
    work = a.work or tempfile.mkdtemp(prefix="lb-kvm-")
    os.makedirs(work, exist_ok=True)
    t0 = time.time()
    qtext, qwhy = run(QEMU, a.timeout, 120)
    open(os.path.join(work, "qemu.console"), "w").write(qtext)
    print(f"QEMU: {qwhy or 'the guest console line'} in {time.time() - t0:.0f}s")
    if qwhy:
        return 1
    t0 = time.time()
    with open(os.path.join(work, "ladybug.stderr"), "wb") as err:
        ltext, lwhy = run([a.ladybug, "emu", "-M", MACHINE, "--console-in", "-", IMAGE], a.timeout, 600, err)
    open(os.path.join(work, "ladybug.console"), "w").write(ltext)
    print(f"ladybug: {lwhy or 'the guest console line'} in {time.time() - t0:.0f}s")
    if lwhy:
        print("FAIL")
        return 1
    q, l = comparable(qtext), comparable(ltext)
    if q != l:
        n = next((i for i, (x, y) in enumerate(zip(q, l)) if x != y), min(len(q), len(l)))
        print(f"FAIL: the consoles differ at line {n + 1} (QEMU {len(q)} lines, ladybug {len(l)})")
        print("  qemu:    " + (q[n] if n < len(q) else "(end)"))
        print("  ladybug: " + (l[n] if n < len(l) else "(end)"))
        return 1
    print(f"consoles agree: {len(q)} lines, to the guest's first")
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
