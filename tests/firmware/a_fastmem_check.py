#!/usr/bin/env python3
"""The fast memory path under the ARMv7-A MMU must not change any result.

M12.P S2 caches translations and permissions on the fast path. A stale entry
-- a page the guest has since mapped, unmapped or re-permissioned, or an
access whose privilege changed -- would be silent: the guest just reads the
wrong thing. fastmem_check.py covers the M profile (tracecheck's runs, the
v8-M TrustZone suites included); tracecheck has no ARMv7-A run, so this does
the A profile: every arch/v7a test, the proofreader's round-17 MMU probes,
and a demand pager, each with the fast path on and with `--no-fast-mem`.
Stop line and --state-hash must match.

The demand pager is arch/v7a/src/t_dpage.c compiled for ARMv5TE: as built
for the A15 its abort handler uses `ubfx`, which ladybug's A32 decoder does
not have yet, so it stops at the first fault and the remapping it exists to
exercise never happens. Built as v5TE it takes all 600 faults and maps 600
pages at one pc, and its output equals QEMU's (arch/v7a/expected).

  a_fastmem_check.py --ladybug L [--insns N]
"""
from __future__ import annotations

import argparse
import glob
import os
import shutil
import sys
import tempfile
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
V7A = os.path.join(HERE, "arch", "v7a")
MACHINE = os.path.join(REPO, "machines", "virt-a15.json")
OUT = os.path.join(HERE, "bench", "build")
CF = ["-O1", "-g", "-ffreestanding", "-fno-builtin", "-nostdlib", "-Wall", "-DUART_BASE=0x09000000",
      "-I", os.path.join(V7A, "src")]
A15 = ["--target=armv7a-none-eabi", "-mcpu=cortex-a15", "-marm"]
V5 = ["--target=armv5te-none-eabi", "-mcpu=arm926ej-s", "-marm"]


def build_dpage5() -> str:
    """Built afresh each time, in a private directory and renamed into
    place, so a run beside it (the gate runs checks side by side) never sees
    it half-linked."""
    os.makedirs(OUT, exist_ok=True)
    elf = os.path.join(OUT, "t_dpage_v5te.elf")
    d = tempfile.mkdtemp(dir=OUT, prefix=".build-")
    try:
        objs = []
        for src, isa in (("start.S", A15), ("t_dpage.c", V5), ("rt.c", A15), ("svc.c", A15)):
            o = os.path.join(d, f"dp5_{os.path.splitext(src)[0]}.o")
            proc.run(["clang"] + isa + CF + ["-c", "-o", o, os.path.join(V7A, "src", src)], 300,
                     check=True, stdout=None, stderr=None)
            objs.append(o)
        out = os.path.join(d, "out.elf")
        proc.run(["ld.lld", "-T", os.path.join(V7A, "src", "link.ld"), "-o", out] + objs, 300,
                 check=True, stdout=None, stderr=None)
        os.replace(out, elf)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return elf


def run(lb, elf, flags, insns):
    p = proc.run([lb, "emu", "--machine", MACHINE, "--max-insns", str(insns), "--state-hash"]
                 + flags + [elf], 600, text=True, errors="replace", raises=True)
    err = p.stderr.splitlines()
    return (next((l for l in reversed(err) if l.startswith("stop:")), "(no stop)"),
            next((l for l in reversed(err) if l.startswith("state:")), "(no state)"), p.stdout)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--insns", type=int, default=3_000_000)
    a = ap.parse_args(argv)
    lb = os.path.abspath(a.ladybug)
    proc.run(["make", "-s"], 1800, cwd=V7A)
    elfs = sorted(glob.glob(os.path.join(V7A, "build", "t_*.elf")))
    dpage = build_dpage5()
    bad = 0
    for elf in elfs + [dpage]:
        name = os.path.basename(elf)[:-4]
        on, off = run(lb, elf, [], a.insns), run(lb, elf, ["--no-fast-mem"], a.insns)
        if on[:2] != off[:2]:
            bad += 1
            print(f"{name:<14} DIFFERS\n    fast: {on[0]} {on[1]}\n    slow: {off[0]} {off[1]}")
        else:
            print(f"{name:<14} same  {on[0]}  {on[1]}")
    # The pager must have run, or the comparison above proved nothing about remapping.
    want = open(os.path.join(V7A, "expected", "t_dpage.uart")).read().strip()
    got = run(lb, dpage, [], a.insns)[2].strip()
    if got != want:
        bad += 1
        print(f"t_dpage_v5te   did not complete its paging as QEMU does:\n    got  {got!r}\n    want {want!r}")
    else:
        print("t_dpage_v5te   took all its faults and matches QEMU's output")
    print(f"{len(elfs) + 1 - (bad and 1 or 0)} of {len(elfs) + 1} agree" if not bad else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
