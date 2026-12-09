#!/usr/bin/env python3
"""Hold ladybug's A64 disassembler (src/arch/arm/a64/disas.zig) to capstone's.

Random words, aimed at each encoding class, go through `ladybug disas --arch
armv8a` and capstone. Every line ladybug prints must be capstone's, exactly
(capstone's trailing space after a bare mnemonic aside); a word ladybug
prints that capstone rejects is as much a failure. A word capstone knows and
ladybug leaves as `.inst` is a coverage gap, counted by capstone's mnemonic
but not a failure: ARMv8.1+ encodings, and what is not covered yet.

Usage: tools/a64_disas_diff.py [--ladybug BIN] [--count N] [--seed S]
                               [--class CLASS] [--show K]
Exit status 1 if any line differs.
"""
import argparse
import random
import re
import struct
import sys

import capstone

import disasdiff

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
BASE = 0x400000

# (name, op0 values for bits 28:25)
CLASSES = {
    "dpimm": [0b1000, 0b1001],
    "branch": [0b1010, 0b1011],
    "ldst": [0b0100, 0b0110, 0b1100, 0b1110],
    "dpreg": [0b0101, 0b1101],
    "fpsimd": [0b0111, 0b1111],
}


def words(rng, n, cls):
    out = []
    names = list(CLASSES) if cls == "all" else [cls]
    for _ in range(n):
        w = rng.randrange(1 << 32)
        op0 = rng.choice(CLASSES[rng.choice(names)])
        out.append((w & ~(0xF << 25)) | (op0 << 25))
    return out


def capstone_text(w, pc):
    ins = list(md.disasm(struct.pack("<I", w), pc))
    if not ins:
        return None
    return (ins[0].mnemonic + " " + ins[0].op_str).rstrip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--count", type=int, default=50000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--class", dest="cls", default="all", choices=["all"] + list(CLASSES))
    ap.add_argument("--show", type=int, default=15)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    ws = words(rng, a.count, a.cls)
    out = disasdiff.listing(a.ladybug, "armv8a", BASE, b"".join(struct.pack("<I", w) for w in ws))
    lb = disasdiff.parse(out, re.compile(r"^([0-9a-f]{16}):\s+([0-9a-f]{8})\s+(.*)$"))
    t = disasdiff.Tally()
    for i, w in enumerate(ws):
        pc = BASE + 4 * i
        got = lb.get(pc)
        t.add(w, pc, capstone_text(w, pc), None if got is None or got.startswith(".inst") else got)
    t.show(a.show, lambda w, pc, want, mine: f"  {w:08x} @{pc:x}: capstone {want!r}, ladybug {mine!r}")
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.count} words ({a.cls}): {t.counts()}{t.coverage()}")
    sys.exit(1 if t.bad else 0)


if __name__ == "__main__":
    main()
