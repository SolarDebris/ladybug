#!/usr/bin/env python3
"""Hold ladybug's MIPS disassembler (src/arch/mips/disas.zig) to capstone's.

Random words, spread over the major opcodes (and SPECIAL, REGIMM, SPECIAL2,
SPECIAL3 and COP0's function fields), go through `ladybug disas --arch
mips32r2[el]` and capstone's MIPS32 in the same byte order. Every line
ladybug prints must be capstone's, exactly; a word ladybug prints that
capstone rejects is as much a failure. A word capstone knows and ladybug
leaves as `.word` is a coverage gap, counted by capstone's mnemonic but not
a failure: the FPU, COP2, MIPS64 and the ASEs a 24Kc lacks.

Usage: tools/mips_disas_diff.py [--ladybug BIN] [--count N] [--seed S]
                                [--endian eb|el] [--show K]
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

BASE = 0x80100000


def words(rng, n):
    out = []
    for _ in range(n):
        w = rng.randrange(1 << 32)
        r = rng.random()
        if r < 0.25:
            op = 0                                    # SPECIAL: funct varies
        elif r < 0.32:
            op = 1                                    # REGIMM
        elif r < 0.40:
            op = 28                                   # SPECIAL2
        elif r < 0.50:
            op = 31                                   # SPECIAL3
        elif r < 0.58:
            op = 16                                   # COP0
            if rng.random() < 0.5:
                w = (w & ~(0x1F << 21)) | (rng.choice([0, 4, 11, 16]) << 21)
        else:
            op = rng.randrange(64)
        w = (w & 0x03FFFFFF) | (op << 26)
        # Narrow fields capstone checks, so most words decode.
        if rng.random() < 0.5:
            if op == 0:
                w &= ~(0x1F << 6) if rng.random() < 0.7 else ~0
            elif op == 31 and rng.random() < 0.5:
                w = (w & ~0x7C0) | (rng.choice([2, 16, 24]) << 6)
        out.append(w)
    return out


def capstone_text(md, w, pc, fmt):
    ins = list(md.disasm(struct.pack(fmt + "I", w), pc, count=1))
    if not ins or ins[0].size != 4:
        return None
    return (ins[0].mnemonic + " " + ins[0].op_str).rstrip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--count", type=int, default=50000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--endian", default="eb", choices=["eb", "el"])
    ap.add_argument("--show", type=int, default=15)
    a = ap.parse_args()
    big = a.endian == "eb"
    fmt = ">" if big else "<"
    md = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32 |
                     (capstone.CS_MODE_BIG_ENDIAN if big else capstone.CS_MODE_LITTLE_ENDIAN))
    rng = random.Random(a.seed)
    ws = words(rng, a.count)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "code.bin")
        open(path, "wb").write(b"".join(struct.pack(fmt + "I", w) for w in ws))
        r = subprocess.run([a.ladybug, "disas", "--arch", "mips32r2" if big else "mips32r2el",
                            "--base", hex(BASE), path], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"ladybug disas failed: {r.stderr}")
    line_re = re.compile(r"^([0-9a-f]{8}):\s+([0-9a-f]{8})\s+(.*)$")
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
        want = capstone_text(md, w, pc, fmt)
        got = lb.get(pc)
        mine = None if got is None or got.startswith(".word") else got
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
    print(f"{a.count} words ({a.endian}): {stats['match']} match, {stats['MISMATCH']} differ, "
          f"{stats['gap']} not covered, {stats['both undefined']} undefined in both"
          + (f"; coverage {100 * stats['match'] / known:.1f}% of what capstone decodes" if known else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
