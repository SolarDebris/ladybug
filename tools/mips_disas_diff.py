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
import random
import re
import struct
import sys

import capstone

import disasdiff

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
    out = disasdiff.listing(a.ladybug, "mips32r2" if big else "mips32r2el", BASE,
                            b"".join(struct.pack(fmt + "I", w) for w in ws))
    lb = disasdiff.parse(out, re.compile(r"^([0-9a-f]{8}):\s+([0-9a-f]{8})\s+(.*)$"))
    t = disasdiff.Tally()
    for i, w in enumerate(ws):
        pc = BASE + 4 * i
        got = lb.get(pc)
        t.add(w, pc, capstone_text(md, w, pc, fmt), None if got is None or got.startswith(".word") else got)
    t.show(a.show, lambda w, pc, want, mine: f"  {w:08x} @{pc:x}: capstone {want!r}, ladybug {mine!r}")
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.count} words ({a.endian}): {t.counts()}{t.coverage()}")
    sys.exit(1 if t.bad else 0)


if __name__ == "__main__":
    main()
