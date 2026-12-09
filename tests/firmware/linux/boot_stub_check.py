#!/usr/bin/env python3
"""The one-core arm64 Linux boot from reset, QEMU's `-kernel` boot stub
first (PLAN.md M30 EX-4): ladybug's trace against QEMU's for the first N
instructions.

    boot_stub_check.py --ladybug BIN [--max-insns N] [--work DIR]

QEMU 11 runs armsr armv8 on one Cortex-A57 under -icount shift=4 with
`-dtb machines/virt-a57-linux.dtb` (its seeds fixed); ladybug runs
machines/virt-a57-linux.json with the tree QEMU passes for that (its
dumpdtb: arm_load_dtb's rewrite, PLAN.md M30 EX-4) in place of the
machine's. Both traces start at reset, at the stub's first instruction.
Exit 0 if the N lines agree, 1 if not, 2 without the image or QEMU.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
IMAGE = os.path.join(REPO, "firmware/images/linux/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin")
MACHINE = os.path.join(REPO, "machines/virt-a57-linux.json")
QEMU = ["-M", "virt", "-cpu", "cortex-a57", "-m", "256", "-smp", "1", "-display", "none", "-monitor", "none",
        "-serial", "null", "-nic", "none", "-icount", "shift=4,sleep=off",
        "-dtb", os.path.join(REPO, "machines/virt-a57-linux.dtb"), "-kernel", IMAGE, "-append", "console=ttyAMA0"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--max-insns", type=int, default=250000)
    ap.add_argument("--work")
    a = ap.parse_args(argv)
    if not os.path.exists(IMAGE) or not shutil.which("qemu-system-aarch64"):
        print(f"boot_stub_check: no {os.path.relpath(IMAGE, REPO)} or no qemu-system-aarch64")
        return 77
    work = a.work or tempfile.mkdtemp(prefix="lb-stub-")
    os.makedirs(work, exist_ok=True)
    dtb = os.path.join(work, "passed.dtb")
    board = ["virt,dumpdtb=" + dtb] + QEMU[2:]
    subprocess.run(["qemu-system-aarch64", "-M"] + board, capture_output=True, timeout=60)
    if not os.path.exists(dtb):
        print("boot_stub_check: QEMU's dumpdtb wrote nothing")
        return 1
    m = json.load(open(MACHINE))
    m["dtb"] = dtb
    machine = os.path.join(work, "machine.json")
    # The machine's plugins are named relative to machines/.
    for p in m.get("peripherals", []):
        if "plugin" in p:
            p["plugin"] = os.path.normpath(os.path.join(REPO, "machines", p["plugin"]))
    json.dump(m, open(machine, "w"))
    q = os.path.join(work, "q.trace")
    subprocess.run([sys.executable, os.path.join(REPO, "tests/firmware/oracle_a64.py"), "--stream",
                    "--max-insns", str(a.max_insns), "--timeout", "300", "--trace-file", q,
                    "--qemu-args", " ".join(QEMU), IMAGE], capture_output=True, timeout=600)
    ref = open(q).read().splitlines() if os.path.exists(q) else []
    lb = subprocess.run([a.ladybug, "emu", "--machine", machine, "--trace", "--max-insns", str(a.max_insns), IMAGE],
                        capture_output=True, text=True, timeout=600)
    got = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
    if len(ref) < a.max_insns:
        print(f"boot_stub_check: QEMU traced {len(ref)} of {a.max_insns} instructions")
        return 1
    for i in range(a.max_insns):
        if i >= len(got) or got[i] != ref[i]:
            print(f"boot_stub_check: line {i} differs:\n  qemu    {ref[i][:150]}\n  ladybug {(got[i] if i < len(got) else '(none)')[:150]}")
            return 1
    print(f"boot_stub_check: {a.max_insns} instructions from reset agree (the stub's {ref[0][:22]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
