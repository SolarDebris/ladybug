#!/usr/bin/env python3
"""Hold ladybug's x86 disassembler (src/arch/x86/disas.zig) to capstone's.

Random instructions for one mode (16-, 32- or 64-bit) go through `ladybug
disas --arch x86-NN --stride 16` and capstone's X86 in Intel syntax. x86 is
variable-length, so a stream would lose sync at the first length the two
disagree on: each candidate sits alone in a 16-byte slot (its tail random
bytes, which a decoder that reads too far will take), and both decode one
instruction at the slot's start. The candidates lean towards what M14
scopes -- the one-byte and 0F maps with prefix and REX combinations, every
ModRM/SIB/displacement form, x87, MMX and SSE to SSE3 with their mandatory
prefixes -- and about a tenth are the rest (0F38/0F3A, VEX, 3DNow!,
random bytes).

Every instruction ladybug prints must be capstone's: the same length and
the same text. One ladybug prints that capstone rejects is as much a
failure. One capstone knows and ladybug leaves as data is a coverage gap,
counted by capstone's mnemonic but not a failure.

With --elf FILE, the candidates are instead the instructions of FILE's .text
(or of all of a FILE that is not an ELF)
as capstone sweeps it, each in its slot with the bytes that follow it in
the file: real compiled code rather than random bytes (a check to run by
hand on whatever binaries are at hand; the gate's corpus is the random one).

Usage: tools/x86_disas_diff.py [--ladybug BIN] [--mode 16|32|64|all] [--count N] [--seed S] [--show K]
       tools/x86_disas_diff.py --elf /usr/bin/ls [--mode 64] [--count N]
Exit status 1 if any instruction differs.
"""
import argparse, collections, os, random, re, struct, subprocess, sys, tempfile
import capstone

STRIDE = 16
BASE = {16: 0x1000, 32: 0x400000, 64: 0x7ff000000000}
CS_MODE = {16: capstone.CS_MODE_16, 32: capstone.CS_MODE_32, 64: capstone.CS_MODE_64}
LEGACY = [0x66, 0x66, 0x67, 0xf2, 0xf3, 0xf0, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65]
SSE_OPS = list(range(0x10, 0x18)) + list(range(0x28, 0x30)) + list(range(0x50, 0x80)) + \
    list(range(0xc2, 0xc7)) + list(range(0xd0, 0x100))
ONE_BYTE = [b for b in range(256) if b not in LEGACY and b != 0x0f and not 0x40 <= b <= 0x4f]


def modrm_tail(rng):
    """A ModRM with the forms spread out, then random bytes for the rest."""
    r = rng.random()
    reg = rng.randrange(8)
    if r < 0.3:
        m = 0xc0 | reg << 3 | rng.randrange(8)
    elif r < 0.55:
        m = rng.randrange(3) << 6 | reg << 3 | 4
        sib = rng.randrange(256)
        if rng.random() < 0.25:
            sib = (sib & ~7) | 5
        if rng.random() < 0.2:
            sib = (sib & ~0x38) | 0x20
        return bytes([m, sib])
    elif r < 0.65:
        m = reg << 3 | 5
    else:
        m = rng.randrange(256)
    return bytes([m])


def candidate(rng, bits):
    pre = bytearray()
    if rng.random() < 0.4:
        for _ in range(rng.choice([1, 1, 1, 2, 2, 3])):
            pre.append(rng.choice(LEGACY))
    rex = bits == 64 and rng.random() < 0.4
    k = rng.random()
    if k < 0.40:
        body = bytes([rng.choice(ONE_BYTE)]) + modrm_tail(rng)
    elif k < 0.62:
        b = rng.randrange(256)
        while b in (0x38, 0x3a, 0x0f):
            b = rng.randrange(256)
        body = bytes([0x0f, b]) + modrm_tail(rng)
    elif k < 0.72:
        body = bytes([rng.randrange(0xd8, 0xe0)]) + modrm_tail(rng)
    elif k < 0.90:
        if rng.random() < 0.7:
            pre = bytearray(rng.choice([[], [0x66], [0xf3], [0xf2]])) + pre
        body = bytes([0x0f, rng.choice(SSE_OPS)]) + modrm_tail(rng)
    else:
        o = rng.random()
        if o < 0.3:
            body = bytes([0x0f, 0x38, rng.randrange(256)]) + modrm_tail(rng)
            if rng.random() < 0.6:
                pre.append(0x66)
        elif o < 0.5:
            body = bytes([0x0f, 0x3a, rng.randrange(256)]) + modrm_tail(rng)
            if rng.random() < 0.6:
                pre.append(0x66)
        elif o < 0.7:
            body = bytes([rng.choice([0xc4, 0xc5, 0x62, 0x8f])])
        elif o < 0.8:
            body = bytes([0x0f, 0x0f]) + modrm_tail(rng)
        else:
            body = b""
    if rex:
        r = bytes([0x40 | rng.randrange(16)])
        # Now and then a REX that a legacy prefix follows, which is ignored.
        if pre and rng.random() < 0.15:
            pre.insert(rng.randrange(len(pre)), r[0])
        else:
            pre += r
    slot = bytes(pre) + body
    slot += bytes(rng.randrange(256) for _ in range(STRIDE - min(len(slot), STRIDE)))
    return slot[:STRIDE]


def elf_text(path):
    """The address and bytes of an ELF's .text."""
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF":
        return 0, data  # a flat image (a BIOS, say), all of it

    is64 = data[4] == 2
    if is64:
        shoff, = struct.unpack_from("<Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3a)
    else:
        shoff, = struct.unpack_from("<I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x2e)

    def section(n):
        o = shoff + n * shentsize
        if is64:
            name, _, _, addr, off, size = struct.unpack_from("<IIQQQQ", data, o)
        else:
            name, _, _, addr, off, size = struct.unpack_from("<IIIIII", data, o)
        return name, addr, off, size

    _, _, stroff, _ = section(shstrndx)
    for n in range(shnum):
        name, addr, off, size = section(n)
        if data[stroff + name:stroff + name + 6] == b".text\0":
            return addr, data[off:off + size]
    sys.exit(f"{path}: no .text")


def elf_slots(a, md):
    """Capstone's sweep of the .text, each instruction with what follows."""
    addr, text = elf_text(a.elf)
    starts, off = [], 0
    while off < len(text):
        ins = list(md.disasm(text[off:off + 16], addr + off, count=1))
        if ins:
            starts.append(off)
            off += ins[0].size
        else:
            off += 1
    step = max(1, len(starts) // a.count) if a.count else 1
    return [text[o:o + STRIDE].ljust(STRIDE, b"\0") for o in starts[::step]]


def capstone_insn(md, b, pc):
    ins = list(md.disasm(b, pc, count=1))
    if not ins:
        return None
    return ins[0].size, (ins[0].mnemonic + " " + ins[0].op_str).rstrip()


LINE = re.compile(r"^([0-9a-f]+):\s+([0-9a-f]+)\s+(.*)$")


def run(a, bits):
    md = capstone.Cs(capstone.CS_ARCH_X86, CS_MODE[bits])
    base = BASE[bits]
    if a.elf:
        slots = elf_slots(a, md)
    else:
        rng = random.Random(a.seed * 1000 + bits)
        slots = [candidate(rng, bits) for _ in range(a.count)]
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "code.bin")
        open(path, "wb").write(b"".join(slots))
        r = subprocess.run([a.ladybug, "disas", "--arch", f"x86-{bits}", "--base", hex(base),
                            "--stride", str(STRIDE), path], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"ladybug disas failed: {r.stderr}")
    lb = {}
    for line in r.stdout.splitlines():
        m = LINE.match(line)
        if m:
            text = m.group(3).rstrip()
            lb[int(m.group(1), 16)] = None if text.startswith(".byte") else (len(m.group(2)) // 2, text)
    stats = collections.Counter()
    bad, gaps, gap_examples = [], collections.Counter(), []
    for n, b in enumerate(slots):
        pc = base + n * STRIDE
        want = capstone_insn(md, b, pc)
        mine = lb.get(pc)
        if want is None and mine is None:
            stats["both undefined"] += 1
        elif mine is None:
            stats["gap"] += 1
            gaps[want[1].split()[0]] += 1
            if len(gap_examples) < a.gap_examples:
                gap_examples.append((b, pc, want))
        elif want is None:
            stats["MISMATCH"] += 1
            bad.append((b, pc, "(capstone: undefined)", mine))
        elif want == mine:
            stats["match"] += 1
        else:
            stats["MISMATCH"] += 1
            bad.append((b, pc, want, mine))
    for b, pc, want, mine in bad[:a.show]:
        print(f"  x86-{bits} {b.hex()} @{pc:x}: capstone {want!r}, ladybug {mine!r}")
    for b, pc, want in gap_examples:
        print(f"  x86-{bits} {b.hex()} @{pc:x}: capstone {want!r}, ladybug undecoded")
    if gaps:
        print(f"  x86-{bits} not covered, by capstone mnemonic:",
              ", ".join(f"{k} {v}" for k, v in gaps.most_common(a.gaps)))
    return stats


def verdict(what, n, stats):
    known = stats["match"] + stats["gap"] + stats["MISMATCH"]
    return (f"{what}{n} instructions: {stats['match']} match, {stats['MISMATCH']} differ, "
            f"{stats['gap']} not covered, {stats['both undefined']} undefined in both"
            + (f"; coverage {100 * stats['match'] / known:.1f}% of what capstone decodes" if known else ""))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--mode", default="all", choices=["16", "32", "64", "all"])
    ap.add_argument("--count", type=int, default=50000, help="instructions per mode")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--show", type=int, default=15)
    ap.add_argument("--gaps", type=int, default=25, help="gap mnemonics to list")
    ap.add_argument("--gap-examples", type=int, default=0, help="gaps to show")
    ap.add_argument("--elf", help="take the instructions of this ELF's .text instead")
    a = ap.parse_args()
    modes = [16, 32, 64] if a.mode == "all" else [int(a.mode)]
    total = collections.Counter()
    lines = []
    for bits in modes:
        stats = run(a, bits)
        total += stats
        lines.append(verdict(f"x86-{bits}: ", sum(stats.values()), stats))
    for l in lines:
        print(l)
    # The verdict last (tests/firmware/percommit.py reads the last line).
    if len(modes) > 1:
        print(verdict("all modes: ", sum(total.values()), total))
    sys.exit(1 if total["MISMATCH"] else 0)


if __name__ == "__main__":
    main()
