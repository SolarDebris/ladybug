#!/usr/bin/env python3
"""Hold ladybug's RISC-V disassembler (src/arch/riscv/disas.zig) to capstone's.

Random instructions -- 32-bit words spread over the major opcodes (OP,
OP-IMM, the loads and stores, branches, JAL/JALR, LUI/AUIPC, MISC-MEM,
SYSTEM with real CSR numbers, AMO) and compressed halfwords -- go through
`ladybug disas --arch rv32imac` and capstone's RISCV32 with C. Every line
ladybug prints must be capstone's, exactly; a word ladybug prints that
capstone rejects is as much a failure. One capstone knows and ladybug
leaves as data is a coverage gap, counted by capstone's mnemonic but not a
failure: F/D and their compressed forms, RV64's, RV32 shifts by 32-63.

--xlen 64 (PLAN.md M20, RV64-4): `--arch rv64imac` against capstone's
RISCV64, with OP-IMM-32, OP-32, the six-bit shifts and the .D atomics in
the mix.

Usage: tools/riscv_disas_diff.py [--ladybug BIN] [--count N] [--seed S] [--show K] [--xlen 32|64]
Exit status 1 if any line differs.
"""
import argparse, collections, os, random, re, struct, subprocess, sys, tempfile
import capstone

BASE = 0x80000000
OPCODES = [0x33, 0x33, 0x13, 0x13, 0x03, 0x23, 0x63, 0x6f, 0x67, 0x37, 0x17, 0x0f, 0x73, 0x73, 0x2f]
CSRS = [0x001, 0x002, 0x003, 0x100, 0x104, 0x105, 0x106, 0x10a, 0x140, 0x141, 0x142, 0x143, 0x144,
        0x180, 0x300, 0x301, 0x302, 0x303, 0x304, 0x305, 0x306, 0x30a, 0x310, 0x320, 0x340, 0x341,
        0x342, 0x343, 0x344, 0x3a0, 0x3b0, 0x3bd, 0x3be, 0x3bf, 0x7a0, 0x7a4, 0xb00, 0xb02, 0xb03,
        0xb80, 0xc00, 0xc01, 0xc02, 0xc03, 0xc80, 0xc81, 0xc82, 0xf11, 0xf14]


def insns(rng, n, xlen=32):
    out = []
    opcodes = OPCODES + ([0x1b, 0x1b, 0x3b, 0x3b] if xlen == 64 else [])
    for _ in range(n):
        if rng.random() < 0.35:
            h = rng.randrange(1 << 16)
            if h & 3 == 3:
                h ^= rng.choice([1, 2, 3])
            out.append(struct.pack("<H", h))
            continue
        w = rng.randrange(1 << 32)
        op = rng.choice(opcodes)
        w = (w & ~0x7f) | op
        r = rng.random()
        if op in (0x33, 0x3b):
            w = (w & 0x01ffffff) | (rng.choice([0, 0, 0x20, 1, rng.randrange(128)]) << 25)
        elif op == 0x13 and xlen == 64 and (w >> 12) & 7 in (1, 5) and r < 0.8:
            w = (w & 0x03ffffff) | (rng.choice([0, 0x10]) << 26)
        elif op in (0x13, 0x1b) and (w >> 12) & 7 in (1, 5) and r < 0.8:
            w = (w & 0x01ffffff) | (rng.choice([0, 0x20]) << 25)
        elif op == 0x0f and r < 0.8:
            w &= ~((0x1f << 15) | (0x1f << 7))
            if r < 0.3:
                w &= ~(0xf << 28)
        elif op == 0x73:
            if r < 0.15:
                w = rng.choice([0x73, 0x00100073, 0x30200073, 0x10200073, 0x10500073,
                                0x12000073 | rng.randrange(32) << 15 | rng.randrange(32) << 20])
            else:
                w = (w & 0x000fffff) | rng.choice(CSRS) << 20
                if rng.random() < 0.3:
                    w &= ~(0x1f << 15)
                if rng.random() < 0.3:
                    w &= ~(0x1f << 7)
        elif op == 0x2f and r < 0.8:
            w = (w & ~(7 << 12)) | (rng.choice([2, 3] if xlen == 64 else [2]) << 12)
            if r < 0.3:
                w = (w & 0x07ffffff) | (rng.choice([0, 1, 2, 3, 4, 8, 12, 16, 20, 24, 28]) << 27)
        elif op in (0x13, 0x33, 0x63, 0x1b, 0x3b) and r < 0.2:
            # The aliases want zero registers and special immediates.
            w &= ~(0x1f << rng.choice([7, 15, 20]))
            if op in (0x13, 0x1b) and rng.random() < 0.5:
                w = (w & 0x000fffff) | (rng.choice([0, 1, 0xfff]) << 20)
        out.append(struct.pack("<I", w))
    return out


def capstone_text(md, b, pc):
    ins = list(md.disasm(b, pc, count=1))
    if not ins or ins[0].size != len(b):
        return None
    return (ins[0].mnemonic + " " + ins[0].op_str).rstrip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--count", type=int, default=50000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--show", type=int, default=15)
    ap.add_argument("--xlen", type=int, choices=(32, 64), default=32)
    a = ap.parse_args()
    mode = capstone.CS_MODE_RISCV64 if a.xlen == 64 else capstone.CS_MODE_RISCV32
    md = capstone.Cs(capstone.CS_ARCH_RISCV, mode | capstone.CS_MODE_RISCVC)
    rng = random.Random(a.seed)
    items = insns(rng, a.count, a.xlen)
    pcs, pc = [], BASE
    for b in items:
        pcs.append(pc)
        pc += len(b)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "code.bin")
        open(path, "wb").write(b"".join(items))
        r = subprocess.run([a.ladybug, "disas", "--arch", f"rv{a.xlen}imac", "--base", hex(BASE), path],
                           capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"ladybug disas failed: {r.stderr}")
    line_re = re.compile(r"^([0-9a-f]{8}|[0-9a-f]{16}):\s+([0-9a-f]{4}|[0-9a-f]{8})\s+(.*)$")
    lb = {}
    for line in r.stdout.splitlines():
        m = line_re.match(line)
        if m:
            lb[int(m.group(1), 16)] = m.group(3).rstrip()
    stats = collections.Counter()
    bad = []
    gaps = collections.Counter()
    for b, pc in zip(items, pcs):
        want = capstone_text(md, b, pc)
        got = lb.get(pc)
        mine = None if got is None or got.startswith((".word", ".2byte")) else got
        if want is None and mine is None:
            stats["both undefined"] += 1
        elif mine is None:
            stats["gap"] += 1
            gaps[want.split()[0]] += 1
        elif want is None:
            stats["MISMATCH"] += 1
            bad.append((b, pc, "(capstone: undefined)", mine))
        elif want == mine:
            stats["match"] += 1
        else:
            stats["MISMATCH"] += 1
            bad.append((b, pc, want, mine))
    known = stats["match"] + stats["gap"] + stats["MISMATCH"]
    for b, pc, want, mine in bad[:a.show]:
        print(f"  {b[::-1].hex()} @{pc:x}: capstone {want!r}, ladybug {mine!r}")
    if gaps:
        print("  not covered, by capstone mnemonic:", ", ".join(f"{k} {v}" for k, v in gaps.most_common(25)))
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.count} instructions: {stats['match']} match, {stats['MISMATCH']} differ, "
          f"{stats['gap']} not covered, {stats['both undefined']} undefined in both"
          + (f"; coverage {100 * stats['match'] / known:.1f}% of what capstone decodes" if known else ""))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
