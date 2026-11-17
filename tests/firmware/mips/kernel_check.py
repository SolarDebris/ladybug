#!/usr/bin/env python3
"""Compare a kernel's run on ladybug with QEMU's, instruction by instruction.

    kernel_check.py --reference Q.trace[.zst] [--machine machines/malta.json]
                    [--ladybug zig-out/bin/ladybug] [--max-insns N] image.elf

The reference is a trace from ../oracle_mips.py --stream (plain, or
zstd-compressed), made with the QEMU options the machine file describes --
for machines/malta.json:

    oracle_mips.py --stream --trace-file Q.trace --max-insns N --mem 256 --seed 1 \\
        --qemu-args "-icount shift=9,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00" image.elf

ladybug runs the same image with --trace; the two streams are compared line
by line and the first difference is shown with the lines before it. Exit 0
if the first N instructions agree.
"""
from __future__ import annotations

import argparse
import collections
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))


def fields(line):
    return dict(f.split("=", 1) for f in line.split())


def describe(prev, line):
    """The registers `line` changed from `prev`."""
    a, b = fields(prev) if prev else {}, fields(line)
    return "pc=" + b.get("pc", "?") + " " + " ".join(
        f"{k}={v}" for k, v in b.items() if k != "pc" and a.get(k) != v)


def reference_lines(path):
    """The reference's trace lines, up to a last one cut short (a trace
    still being written)."""
    if path.endswith(".zst"):
        p = subprocess.Popen(["zstd", "-dcq", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, bufsize=1 << 20)
        src = p.stdout
    else:
        src = open(path, buffering=1 << 20)
    width = None
    for line in src:
        if line.startswith("#"):
            continue
        if not line.endswith("\n"):
            return
        line = line.rstrip("\n")
        width = width or len(line)
        if len(line) != width:
            return
        yield line


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--reference", required=True)
    ap.add_argument("--machine", default=os.path.join(ROOT, "machines", "malta.json"))
    ap.add_argument("--ladybug", default=os.path.join(ROOT, "zig-out", "bin", "ladybug"))
    ap.add_argument("--max-insns", type=int, default=5_000_000)
    ap.add_argument("--context", type=int, default=4)
    ap.add_argument("image")
    a = ap.parse_args(argv)

    lb = subprocess.Popen([a.ladybug, "emu", "--machine", a.machine, "--trace", "--max-insns",
                           str(a.max_insns), a.image],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, bufsize=1 << 20)
    ours = (l.rstrip("\n") for l in lb.stderr if l.startswith("pc="))
    theirs = reference_lines(a.reference)
    recent = collections.deque(maxlen=a.context + 1)
    n = 0
    status = 0
    for q, l in zip(theirs, ours):
        if q != l:
            prev = recent[-1][0] if recent else None
            print(f"kernel_check: instruction {n} differs")
            for rq, _ in list(recent)[-a.context:]:
                print("  both    " + describe(None, rq).split(" ")[0])
            print("  qemu    " + describe(prev, q))
            print("  ladybug " + describe(prev, l))
            status = 1
            break
        recent.append((q, l))
        n += 1
    else:
        if n < a.max_insns:
            print(f"kernel_check: {n} instructions agree, then one trace ended")
            status = 1 if n == 0 else 0
        else:
            print(f"kernel_check: {n} instructions agree")
    lb.kill()
    lb.wait()
    return status


if __name__ == "__main__":
    sys.exit(main())
