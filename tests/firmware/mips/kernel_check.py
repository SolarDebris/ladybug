#!/usr/bin/env python3
"""Compare a kernel's run on ladybug with QEMU's, instruction by instruction.

    kernel_check.py --reference Q.trace[.zst] [--machine machines/malta.json]
                    [--ladybug zig-out/bin/ladybug] [--max-insns N] image.elf

The reference is a trace from ../oracle_mips.py --stream (plain, or
zstd-compressed), made with the QEMU options the machine file describes --
or, for RISC-V (--machine machines/riscv-virt-linux.json), from
../oracle_riscv.py --stream with riscv_virt.py's QEMU options, --bios and
--start-pc 80000000; for the AArch64 secure chain
(machines/virt-a57-secure-linux.json), from ../oracle_a64.py --stream
--qemu-args with tfa_virt.py's QEMU command line. For machines/malta.json:

    oracle_mips.py --stream --trace-file Q.trace --max-insns N --mem 256 --seed 1 \\
        --qemu-args "-nodefaults -icount shift=9,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00" \\
        image.elf

(for machines/malta-el.json, oracle_mips.py --el as well; the reference can
be a FIFO the oracle is writing, for a run too long to keep -- give the
oracle --timeout to match). ladybug runs the same image with --trace; the two streams are compared line
by line and the first difference is shown with the lines before it. Exit 0
if the first N instructions agree.

The reference is gigabytes; what the repository keeps is its fingerprint,
a SHA-1 of each million lines:

    kernel_check.py --reference Q.trace.zst --fingerprint-out F image.elf
    kernel_check.py --fingerprint F [--max-insns N] image.elf

The second form checks ladybug against the fingerprint, a million lines at
a time; a chunk that differs is found again with --reference to see where.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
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
    still being written: no newline, or -- a fixed-width trace -- not the
    width of the others; an x86 trace's lines are as wide as the mode
    makes them, so there a line only has to end in a whole `key=value`)."""
    if path.endswith(".zst"):
        p = subprocess.Popen(["zstd", "-dcq", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True, bufsize=1 << 20)
        src = p.stdout
    else:
        src = open(path, buffering=1 << 20)
    width = None
    varying = False
    for line in src:
        if line.startswith("#"):
            continue
        if not line.endswith("\n"):
            return
        line = line.rstrip("\n")
        width = width or len(line)
        varying = varying or " gs=" in line
        if varying:
            if not line.split()[-1].startswith("gs="):
                return
        elif len(line) != width:
            return
        yield line


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--reference")
    ap.add_argument("--fingerprint", help="check against a fingerprint file instead of a reference")
    ap.add_argument("--fingerprint-out", help="write the reference's fingerprint")
    ap.add_argument("--machine", default=os.path.join(ROOT, "machines", "malta.json"))
    ap.add_argument("--ladybug", default=os.path.join(ROOT, "zig-out", "bin", "ladybug"))
    ap.add_argument("--max-insns", type=int, default=5_000_000)
    ap.add_argument("--context", type=int, default=4)
    ap.add_argument("image")
    a = ap.parse_args(argv)
    if not os.path.exists(a.image):
        print(f"kernel_check: no {a.image} (firmware/fetch.sh --linux)")
        return 77
    if a.fingerprint_out:
        if not a.reference:
            ap.error("--fingerprint-out needs --reference")
        return write_fingerprint(a.reference, a.fingerprint_out)
    if a.fingerprint:
        if not os.path.exists(a.fingerprint):
            # An image built before its fingerprint was recorded: skip.
            print(f"kernel_check: no fingerprint {a.fingerprint} (record one with --fingerprint-out)")
            return 77
        return check_fingerprint(a)
    if not a.reference:
        ap.error("give --reference or --fingerprint")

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


CHUNK = 1_000_000


def chunks(lines):
    """(count, SHA-1) of each run of CHUNK lines; the last may be short."""
    h, n = hashlib.sha1(), 0
    for line in lines:
        h.update(line.encode() + b"\n")
        n += 1
        if n == CHUNK:
            yield n, h.hexdigest()
            h, n = hashlib.sha1(), 0
    if n:
        yield n, h.hexdigest()


def write_fingerprint(reference, out):
    total = 0
    with open(out, "w") as f:
        f.write(f"# kernel_check.py fingerprint: SHA-1 of each {CHUNK} trace lines of {os.path.basename(reference)}\n")
        for n, digest in chunks(reference_lines(reference)):
            if n != CHUNK:
                break  # a short last chunk is a trace cut off, not a fingerprint
            f.write(f"{digest}\n")
            total += n
    print(f"kernel_check: fingerprint of {total} instructions written to {out}")
    return 0


def check_fingerprint(a):
    want = [l.strip() for l in open(a.fingerprint) if l.strip() and not l.startswith("#")]
    limit = min(a.max_insns, len(want) * CHUNK)
    # A little further than the lines compared: on a machine whose trace
    # pairs a core's line with its next instruction (the ESP32's), the last
    # lines of a run come out at its end.
    lb = subprocess.Popen([a.ladybug, "emu", "--machine", a.machine, "--trace", "--max-insns",
                           str(limit + 1000), a.image],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, bufsize=1 << 20)
    ours = (l.rstrip("\n") for l in lb.stderr if l.startswith("pc="))
    status, done = 0, 0
    for i, (n, digest) in enumerate(chunks(ours)):
        if n != CHUNK:
            print(f"kernel_check: ladybug's trace ended after {done + n} instructions")
            status = 1
            break
        if digest != want[i]:
            print(f"kernel_check: instructions {done}-{done + n - 1} differ from QEMU's (chunk {i}); "
                  f"find the first with --reference")
            status = 1
            break
        done += n
        if done >= limit:
            break
    lb.kill()
    lb.wait()
    if status == 0:
        print(f"kernel_check: {done} instructions agree with the fingerprint")
    return status


if __name__ == "__main__":
    sys.exit(main())
