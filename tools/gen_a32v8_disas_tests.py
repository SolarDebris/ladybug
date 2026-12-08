#!/usr/bin/env python3
"""Generate src/arch/arm/common/gen/v8_disas_tests.zig: ARMv8-A's AArch32
additions (PLAN.md M29 CV-1) as ladybug must decode and print them, with
the text capstone gives for each.

Random encodings of every addition -- LDA/STL and the acquire/release
exclusives, CRC32, VSEL, VMAXNM/VMINNM, VRINT, VCVTA/N/P/M, VCVTB/T to and
from f64, and the Advanced SIMD crypto, VMAXNM, VRINT, VCVT and VMULL.P64
forms -- in A32 and in T32, are run through capstone (ARMv8 mode); each one
capstone decodes becomes a case: the decoder for an ARMv8-A core must
decode it and the disassembler print capstone's text, while the decoder for
an ARMv7-A core must leave it undefined. Encodings capstone rejects are
dropped (an operand field it calls UNPREDICTABLE, which QEMU may run).

Usage: tools/gen_a32v8_disas_tests.py [--seed S] [--per N]
(from the repo root; needs the python `capstone` package, 5.x)
"""
import argparse, os, random, struct
from capstone import __version__ as capstone_version
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_V8

OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arch", "arm", "common", "gen", "v8_disas_tests.zig"))

A32 = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_V8)
T32 = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8)


def f(rng, w):
    return rng.randrange(1 << w)


def cond(rng):
    return rng.randrange(15)  # not 1111


def a32_cases(rng):
    """(name, word) per template, with random fields."""
    yield "crc32", (cond(rng) << 28) | 0x0100_0040 | (rng.randrange(3) << 21) | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (f(rng, 1) << 9) | f(rng, 4)
    sz = rng.choice([0, 2, 3])
    yield "lda", (cond(rng) << 28) | 0x0190_0c9f | (sz << 21) | (f(rng, 4) << 16) | (f(rng, 4) << 12)
    yield "stl", (cond(rng) << 28) | 0x0180_fc90 | (sz << 21) | (f(rng, 4) << 16) | f(rng, 4)
    sz = rng.randrange(4)
    yield "ldaex", (cond(rng) << 28) | 0x0190_0e9f | (sz << 21) | (f(rng, 4) << 16) | (f(rng, 4) << 12)
    yield "stlex", (cond(rng) << 28) | 0x0180_0e90 | (sz << 21) | (f(rng, 4) << 16) | (f(rng, 4) << 12) | f(rng, 4)
    yield from vfp_uncond(rng, 0)
    # (ladybug lists A32's VFP without its condition, as it always has:
    # these at AL.)
    yield from vfp_cond(rng, 0xe000_0000)
    yield from neon_v8(rng)


def vfp_regs(rng):
    """D, Vn, Vd, N, M, Vm fields."""
    return (f(rng, 1) << 22) | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (f(rng, 1) << 7) | (f(rng, 1) << 5) | f(rng, 4)


def vfp_uncond(rng, _):
    sz = rng.choice([2, 3])
    yield "vsel", 0xfe00_0800 | (rng.randrange(4) << 20) | (sz << 8) | (vfp_regs(rng) & ~(1 << 6))
    yield "vmaxnm", 0xfe80_0800 | (sz << 8) | (f(rng, 1) << 6) | (vfp_regs(rng) & ~0x000f_0000 | (f(rng, 4) << 16))
    yield "vrint_rm", 0xfeb8_0840 | (rng.randrange(4) << 16) | (sz << 8) | (vfp_regs(rng) & ~(0xf << 16) & ~(1 << 7))
    yield "vcvt_rm", 0xfebc_0840 | (rng.randrange(4) << 16) | (sz << 8) | (f(rng, 1) << 7) | (vfp_regs(rng) & ~(0xf << 16) & ~(1 << 7))


def vfp_cond(rng, c):
    sz = rng.choice([2, 3])
    regs = vfp_regs(rng) & ~(0xf << 16) & ~(1 << 7)
    yield "vrintrz", c | 0x0eb6_0840 | (sz << 8) | (f(rng, 1) << 7) | regs
    yield "vrintx", c | 0x0eb7_0840 | (sz << 8) | regs
    # VCVTB/VCVTT between f16 and f64: 1110 1D11 001o Vd 1011 T1M0 Vm.
    yield "vcvtbt64", c | 0x0eb2_0b40 | (f(rng, 1) << 16) | (f(rng, 1) << 7) | regs


def neon_v8(rng):
    D = lambda: (f(rng, 1) << 22) | (f(rng, 4) << 12)
    N = lambda: (f(rng, 1) << 7) | (f(rng, 4) << 16)
    M = lambda: (f(rng, 1) << 5) | f(rng, 4)
    even = lambda v: v & ~0x1001  # clears Vd<0>, Vm<0>
    qeven = lambda v: v & ~((1 << 12) | (1 << 16) | 1)
    yield "sha3", qeven(0xf200_0c40 | (f(rng, 1) << 24) | (rng.randrange(4) << 20) | D() | N() | M())
    q = f(rng, 1)
    v = 0xf300_0f10 | (f(rng, 1) << 21) | (q << 6) | D() | N() | M()
    yield "vmaxnm_v", qeven(v) if q else v
    yield "vmull_p64", (0xf2a0_0e00 | D() | N() | M()) & ~(1 << 12)
    yield "aes", even(0xf3b0_0300 | (f(rng, 1) << 7) | (f(rng, 1) << 6) | D() | M())
    yield "sha1h", even(0xf3b9_02c0 | D() | M())
    yield "sha1su1", even(0xf3ba_0380 | (f(rng, 1) << 6) | D() | M())
    op = rng.choice([0b1000, 0b1001, 0b1010, 0b1011, 0b1101, 0b1111])
    q = f(rng, 1)
    v = 0xf3ba_0000 | (op << 7) | (q << 6) | D() | M()
    yield "vrint_v", even(v) if q else v
    q = f(rng, 1)
    v = 0xf3bb_0000 | (rng.randrange(8) << 7) | (q << 6) | D() | M()
    yield "vcvt_v", even(v) if q else v


def t32_cases(rng):
    yield "crc32", (0xfac0_f080 | (f(rng, 1) << 20) | (f(rng, 4) << 16) | (f(rng, 4) << 8) | (rng.randrange(3) << 4) | f(rng, 4))
    sz = rng.choice([0, 1, 2])
    yield "lda", 0xe8d0_0f8f | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (sz << 4)
    yield "stl", 0xe8c0_0f8f | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (sz << 4)
    yield "ldaex", 0xe8d0_0fcf | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (rng.randrange(3) << 4)
    yield "stlex", 0xe8c0_0fc0 | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (rng.randrange(3) << 4) | f(rng, 4)
    yield "ldaexd", 0xe8d0_00ff | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (f(rng, 4) << 8)
    yield "stlexd", 0xe8c0_00f0 | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (f(rng, 4) << 8) | f(rng, 4)
    for name, w in vfp_uncond(rng, 0):
        yield name, w
    for name, w in vfp_cond(rng, 0xe000_0000):
        yield name, w
    for name, w in neon_v8(rng):
        # 1111 001U xxxx -> 111U 1111 xxxx
        u = (w >> 24) & 1
        yield name, 0xef00_0000 | (u << 28) | (w & 0x00ff_ffff)


CONDS = "eq ne cs cc mi pl vs vc hi ls ge lt gt le".split()


def normalise(txt, c):
    """capstone's spelling to ladybug's: r9 (not sb), and the condition
    suffixes cs/cc (not hs/lo)."""
    mn, _, ops = txt.partition(" ")
    ops = " ".join("r9" + t[2:] if t.startswith("sb") else t for t in ops.split(" "))
    ops = ops.replace("[sb", "[r9")
    if c in (2, 3) and mn.endswith(("hs", "lo")) or c in (2, 3) and (".hs" in mn or ".lo" in mn):
        base = mn.split(".")
        base[0] = base[0][:-2] + CONDS[c]
        mn = ".".join(base)
    return (mn + " " + ops).strip()


def t32_bytes(w):
    return struct.pack("<HH", w >> 16, w & 0xffff)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=29)
    ap.add_argument("--per", type=int, default=12, help="random draws of each template")
    ap.add_argument("--out", default=OUT, help="the file to write (default: the committed one)")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    seen = set()
    rows = []
    for t32, gen, md in ((False, a32_cases, A32), (True, t32_cases, T32)):
        for _ in range(a.per):
            for name, w in gen(rng):
                if (t32, w) in seen:
                    continue
                seen.add((t32, w))
                b = t32_bytes(w) if t32 else struct.pack("<I", w)
                ins = list(md.disasm(b, 0, count=1))
                if not ins or ins[0].size != 4:
                    continue
                txt = (ins[0].mnemonic + " " + ins[0].op_str).strip()
                # PC as an operand of these is UNPREDICTABLE: QEMU (and
                # ladybug) make it UNDEFINED, capstone prints it.
                ops = ins[0].op_str.replace(",", " ").replace("[", " ").replace("]", " ").split()
                if "pc" in ops:
                    continue
                # So is a store-exclusive's status register naming another
                # operand, or LDAEXD's two registers being one.
                if name.startswith("stlex") and ops[0] in ops[1:]:
                    continue
                if name == "ldaexd" and ops[0] == ops[1]:
                    continue
                # A32's doubleword forms take an even Rt below LR.
                if not t32 and name in ("ldaex", "stlex") and (w >> 21) & 3 == 1:
                    rt = (w >> 12) & 0xf if name == "ldaex" else w & 0xf
                    if rt & 1 or rt == 14:
                        continue
                txt = normalise(txt, None if t32 else w >> 28)
                rows.append((t32, w, name, txt))
    with open(a.out, "w") as o:
        o.write("//! Generated by tools/gen_a32v8_disas_tests.py from capstone " + capstone_version + ": do not edit.\n")
        o.write("//! ARMv8-A's AArch32 additions with capstone's text for each\n")
        o.write("//! (PLAN.md M29 CV-1); the test is in decode_a32.zig.\n\n")
        o.write("pub const Case = struct { t32: bool, word: u32, text: []const u8 };\n\n")
        o.write("pub const cases = [_]Case{\n")
        for t32, w, name, txt in rows:
            o.write(f'    .{{ .t32 = {"true" if t32 else "false"}, .word = 0x{w:08x}, .text = "{txt}" }}, // {name}\n')
        o.write("};\n")
    print(f"{len(rows)} cases -> {a.out}")


if __name__ == "__main__":
    main()
