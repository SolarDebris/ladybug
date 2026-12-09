#!/usr/bin/env python3
"""PLAN.md M22, D1: a Linux boot snapshotted mid-way, restored in a fresh
process and run on, ends in the same snapfile, byte for byte, as the boot
run straight through -- and two straight runs end in the same snapfile.

For each machine (armsr armv8 on a GICv2, on a GICv3, with two CPUs; the
AArch64 secure chain; armsr armv7; RV32 with two harts), with N < M:

  full    emu --max-insns M --snapshot-at stop --snapshot-out A
  full2   the same again                                       -> A2
  take    emu --max-insns M --snapshot-at insn=N --snapshot-out B
  restore emu --restore B --max-insns M --snapshot-at stop --snapshot-out C

and requires A == A2 == C byte for byte, full's console == full2's, and
take's console followed by restore's == full's. A snapfile holds the
registers, memory, every device (the Lua plugins' state included), the
engines and the SMP scheduler, so this is the whole machine. On a
difference, `ladybug snapshot diff` says which part.

A machine whose images are absent is skipped; with none present the check
exits 2 (skipped). N is not a round number, so the snapshot falls inside
a block and, with two cores, inside a turn.

  snapshot_boot_check.py --ladybug L [--only armv8,smp] [--at N] [--to M] [--jobs J]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
IMG = os.path.join(REPO, "firmware", "images", "linux")
ARMV8 = os.path.join(IMG, "openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin")

# name, machine file, image (None: the machine file names everything).
MACHINES = [
    ("armv8", "virt-a57-linux.json", ARMV8),
    ("armv8-gicv3", "virt-a57-gicv3-linux.json", ARMV8),
    ("armv8-smp2", "virt-a57-linux-smp2.json", ARMV8),
    ("armv8-gicv3-smp2", "virt-a57-gicv3-linux-smp2.json", ARMV8),
    ("armv8-secure", "virt-a57-secure-linux.json", os.path.join(IMG, "tfa", "Image")),
    ("armv7", "virt-a15-linux.json", os.path.join(IMG, "openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin")),
    ("armv7-smp2", "virt-a15-linux-smp2.json", os.path.join(IMG, "openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin")),
    ("rv32-smp2", "riscv-virt-linux-smp2.json", os.path.join(IMG, "riscv32", "Image")),
]
# Files besides the image a machine needs (the secure chain's flash).
NEEDS = {"armv8-secure": [os.path.join(IMG, "tfa", "flash.bin")]}


def emu(lb, machine, image, flags, con, timeout):
    cmd = [lb, "emu", "--machine", machine] + flags + ([image] if image else [])
    with open(con, "wb") as out:
        p = subprocess.run(cmd, stdout=out, stderr=subprocess.PIPE, timeout=timeout,
                           start_new_session=True)
    if p.returncode != 0:
        tail = p.stderr.decode(errors="replace").strip().splitlines()[-3:]
        raise RuntimeError(f"{' '.join(cmd[1:4])} ... exited {p.returncode}: {' | '.join(tail)}")


def read(path):
    with open(path, "rb") as f:
        return f.read()


def diff(lb, a, b):
    p = subprocess.run([lb, "snapshot", "diff", a, b], capture_output=True, text=True, timeout=300)
    keep = [l.strip() for l in p.stdout.splitlines() if "changed" in l and "(none" not in l and "(no " not in l]
    return "; ".join(keep[:6]) or "(snapshot diff shows nothing: bytes outside what it compares)"


def check(lb, name, machine, image, n, m, root, timeout):
    w = os.path.join(root, name)
    os.makedirs(w)
    f = lambda x: os.path.join(w, x)  # noqa: E731
    mi = ["--max-insns", str(m)]
    emu(lb, machine, image, mi + ["--snapshot-at", "stop", "--snapshot-out", f("full.snap")], f("full.con"), timeout)
    emu(lb, machine, image, mi + ["--snapshot-at", "stop", "--snapshot-out", f("full2.snap")], f("full2.con"), timeout)
    emu(lb, machine, image, mi + ["--snapshot-at", f"insn={n}", "--snapshot-out", f("take.snap")], f("take.con"),
        timeout)
    emu(lb, machine, None, mi + ["--restore", f("take.snap"), "--snapshot-at", "stop", "--snapshot-out",
                                 f("restore.snap")], f("restore.con"), timeout)
    bad = []
    full = read(f("full.snap"))
    if read(f("full2.snap")) != full:
        bad.append("two straight runs' snapfiles differ: " + diff(lb, f("full.snap"), f("full2.snap")))
    if read(f("full2.con")) != read(f("full.con")):
        bad.append("two straight runs' consoles differ")
    if read(f("restore.snap")) != full:
        bad.append("restored run's snapfile differs: " + diff(lb, f("full.snap"), f("restore.snap")))
    if read(f("take.con")) + read(f("restore.con")) != read(f("full.con")):
        bad.append("take's console + restore's != the straight run's")
    con = len(read(f("full.con")))
    shutil.rmtree(w, ignore_errors=True)
    return bad, con


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", default=os.path.join(REPO, "zig-out", "bin", "ladybug"))
    ap.add_argument("--only", help="comma-separated substrings of the machine names")
    ap.add_argument("--at", type=int, default=31_234_567, help="where the snapshot is taken (N)")
    ap.add_argument("--to", type=int, default=60_000_000, help="where every run stops (M)")
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=900, help="seconds per ladybug run")
    a = ap.parse_args(argv)
    if not 0 < a.at < a.to:
        ap.error("need 0 < --at < --to")
    todo, skipped = [], []
    for name, mfile, image in MACHINES:
        if a.only and not any(p and p in name for p in a.only.split(",")):
            continue
        if not all(os.path.exists(x) for x in [image] + NEEDS.get(name, [])):
            skipped.append(name)
            continue
        todo.append((name, os.path.join(REPO, "machines", mfile), image))
    for s in skipped:
        print(f"{s:<14} skipped (no image)")
    if not todo:
        print("snapshot_boot_check: no images (firmware/fetch.sh --linux, build_riscv32.sh, build_tfa.sh)")
        return 77
    root = tempfile.mkdtemp(prefix="snapboot-")
    failed = 0
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
            futs = {ex.submit(check, a.ladybug, name, mfile, image, a.at, a.to, root, a.timeout): name
                    for name, mfile, image in todo}
            results = {}
            for fu in concurrent.futures.as_completed(futs):
                try:
                    results[futs[fu]] = fu.result()
                except Exception as e:  # noqa: BLE001 -- a run that failed is a failure
                    results[futs[fu]] = ([str(e)], 0)
        for name, _, _ in todo:
            bad, con = results[name]
            if bad:
                failed += 1
                for b in bad:
                    print(f"{name:<14} FAIL {b}")
            else:
                print(f"{name:<14} ok (snapshot at {a.at}, run to {a.to}: snapfiles and {con}-byte console identical)")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"snapshot_boot_check: {len(todo) - failed} identical, {failed} differing, {len(skipped)} skipped")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
