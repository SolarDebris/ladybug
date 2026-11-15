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
import collections
import os
import random
import re
import struct
import subprocess
import sys
import tempfile

import capstone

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
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "code.bin")
        open(path, "wb").write(b"".join(struct.pack("<I", w) for w in ws))
        r = subprocess.run([a.ladybug, "disas", "--arch", "armv8a", "--base", hex(BASE), path],
                           capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"ladybug disas failed: {r.stderr}")
    line_re = re.compile(r"^([0-9a-f]{16}):\s+([0-9a-f]{8})\s+(.*)$")
    lb = {}
    for line in r.stdout.splitlines():
        m = line_re.match(line)
        if m:
            lb[int(m.group(1), 16)] = m.group(3).rstrip()
    stats = collections.Counter()
    bad = []
    gaps = collections.Counter()
    for i, w in enumerate(ws):
        pc = BASE + 4 * i
        want = capstone_text(w, pc)
        got = lb.get(pc)
        mine = None if got is None or got.startswith(".inst") else got
        if want is None and mine is None:
            stats["both undefined"] += 1
        elif mine is None:
            stats["gap"] += 1
            gaps[want.split()[0]] += 1
        elif want is None:
            stats["MISMATCH"] += 1
            bad.append((w, pc, "(capstone: undefined)", mine))
        elif want == mine:
            stats["match"] += 1
        else:
            stats["MISMATCH"] += 1
            bad.append((w, pc, want, mine))
    known = stats["match"] + stats["gap"] + stats["MISMATCH"]
    for w, pc, want, mine in bad[:a.show]:
        print(f"  {w:08x} @{pc:x}: capstone {want!r}, ladybug {mine!r}")
    if gaps:
        print("  not covered, by capstone mnemonic:", ", ".join(f"{k} {v}" for k, v in gaps.most_common(25)))
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.count} words ({a.cls}): {stats['match']} match, {stats['MISMATCH']} differ, "
          f"{stats['gap']} not covered, {stats['both undefined']} undefined in both"
          + (f"; coverage {100 * stats['match'] / known:.1f}% of what capstone decodes" if known else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
