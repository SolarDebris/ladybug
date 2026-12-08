#!/usr/bin/env python3
"""Generate src/arch/arm/common/gen/max_disas_tests.zig: what QEMU's `-cpu max`
adds to ARMv8's AArch32 (PLAN.md M30 CV-3) as ladybug must decode and print
it, with a reference disassembler's text for each.

Random encodings of every addition -- FEAT_FP16's VFP forms (coprocessor
9's arithmetic, VMOV/VLDR/VSTR of a half, VMOVX, VINS, the unconditional
VSEL/VMAXNM/VRINT/VCVT) and Advanced SIMD .f16 forms, RDM, JSCVT, SB, and
QEMU's neon-shared space (VCMLA, VCADD, VSDOT/VUDOT, VFMAL/VFMSL, the BF16
and I8MM instructions) -- in A32 and in T32. The reference is capstone 5
(ARMv8 mode), as for CV-1's table, where it decodes an encoding; where it
does not (FHM, BF16, I8MM, SB) it is LLVM's disassembler (`llvm-mc
--disassemble`, armv8.6a with the features). Each case: the decoder for a
`max` core decodes it and the disassembler prints the reference's text,
while the decoder for a plain ARMv8 core leaves it undefined. Encodings
neither reference decodes are dropped.

Usage: tools/gen_a32max_disas_tests.py [--seed S] [--per N]
(from the repo root; needs the python `capstone` package, 5.x, and llvm-mc)
"""
import argparse, os, random, struct, subprocess
from capstone import __version__ as capstone_version
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_V8

OUT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arch", "arm", "common", "gen", "max_disas_tests.zig"))

A32 = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_V8)
T32 = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_V8)
MATTR = "+fullfp16,+fp16fml,+bf16,+i8mm,+dotprod,+neon,+crypto,+crc,+v8.6a"


def f(rng, w):
    return rng.randrange(1 << w)


def vfp_regs(rng):
    """D, Vn, Vd, N, M, Vm fields."""
    return (f(rng, 1) << 22) | (f(rng, 4) << 16) | (f(rng, 4) << 12) | (f(rng, 1) << 7) | (f(rng, 1) << 5) | f(rng, 4)


def vfp(rng):
    """FEAT_FP16's VFP forms, JSCVT and BF16's VCVTB/T, at AL (A32 and T32
    share these words)."""
    r = vfp_regs(rng)
    r2 = r & ~(0xf << 16) & ~(1 << 7)   # no Vn
    three = [(0, 0), (0, 1), (1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (3, 1), (8, 0), (0xa, 0), (0xa, 1), (9, 0), (9, 1)]
    opc, op6 = rng.choice(three)
    yield "hp3", 0xee00_0900 | ((opc >> 3) << 23) | ((opc & 3) << 20) | (op6 << 6) | r
    yield "hpimm", 0xeeb0_0900 | (f(rng, 4) << 16) | (f(rng, 1) << 22) | (f(rng, 4) << 12) | f(rng, 4)
    for name, opc2, hi in (("vabs", 0, 1), ("vneg", 1, 0), ("vsqrt", 1, 1), ("vcmp", 4, f(rng, 1)),
                           ("vrintr", 6, 0), ("vrintz", 6, 1), ("vrintx", 7, 0), ("cvt_int", 8, f(rng, 1)),
                           ("to_int", 12 | f(rng, 1), f(rng, 1))):
        yield "hp_" + name, 0xeeb0_0940 | (opc2 << 16) | (hi << 7) | r2
    yield "hp_vcmpz", (0xeeb5_0940 | (f(rng, 1) << 7) | r2) & ~0x2f
    opc = rng.choice([0xa, 0xb, 0xe, 0xf])
    sx = f(rng, 1)
    imm5 = rng.randrange(33 if sx else 17)   # at most the fixed-point size
    yield "hp_fix", 0xeeb0_0940 | (opc << 16) | (sx << 7) | (r2 & ~0x2f) | (imm5 >> 1) | ((imm5 & 1) << 5)
    yield "vjcvt", 0xeeb9_0bc0 | r2
    yield "vcvt_bf16", 0xeeb3_0940 | (f(rng, 1) << 7) | r2
    yield "vsel_hp", 0xfe00_0900 | (rng.randrange(4) << 20) | (r & ~(1 << 6))
    yield "vmaxnm_hp", 0xfe80_0900 | (f(rng, 1) << 6) | r
    yield "vrint_hp", 0xfeb8_0940 | (rng.randrange(4) << 16) | r2
    yield "vcvt_rm_hp", 0xfebc_0940 | (rng.randrange(4) << 16) | (f(rng, 1) << 7) | r2
    yield "vmovx_vins", 0xfeb0_0a40 | (f(rng, 1) << 7) | r2
    rt = rng.randrange(15)
    yield "vmov_half", 0xee00_0910 | (f(rng, 1) << 20) | (f(rng, 4) << 16) | (rt << 12) | (f(rng, 1) << 7)
    yield "vldr16", 0xed10_0900 | (f(rng, 1) << 23) | (f(rng, 1) << 22) | (f(rng, 1) << 20) | (rng.randrange(15) << 16) | (f(rng, 4) << 12) | f(rng, 8)


def regs(rng, q, nd=True, nn=True, nm=True):
    """Advanced SIMD D, Vd, N, Vn, M, Vm; even registers for Q."""
    d = f(rng, 5) & (~1 if q and nd else 0x1f)
    n = f(rng, 5) & (~1 if q and nn else 0x1f)
    m = f(rng, 5) & (~1 if q and nm else 0x1f)
    return ((d >> 4) << 22) | ((d & 15) << 12) | ((n >> 4) << 7) | ((n & 15) << 16) | ((m >> 4) << 5) | (m & 15)


def neon(rng):
    """The Advanced SIMD additions, in their A32 form (1111 001U ...)."""
    ops = [(0xc, 1, 0, 0), (0xc, 1, 0, 1), (0xd, 0, 0, 0), (0xd, 0, 0, 1), (0xd, 0, 1, 0), (0xd, 0, 1, 1),
           (0xd, 1, 0, 0), (0xd, 1, 0, 1), (0xd, 1, 1, 0), (0xe, 0, 0, 0), (0xe, 0, 1, 0), (0xe, 0, 1, 1),
           (0xe, 1, 1, 0), (0xe, 1, 1, 1), (0xf, 0, 0, 0), (0xf, 0, 0, 1), (0xf, 0, 1, 0), (0xf, 0, 1, 1),
           (0xf, 1, 0, 0), (0xf, 1, 0, 1), (0xf, 1, 1, 0), (0xf, 1, 1, 1)]
    a, b4, u, op = rng.choice(ops)
    pairwise = (a == 0xd and b4 == 0 and u == 1 and op == 0) or (a == 0xf and b4 == 0 and u == 1)
    q = 0 if pairwise else f(rng, 1)
    yield "f16_3s", 0xf210_0000 | (u << 24) | (op << 21) | (a << 8) | (b4 << 4) | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    yield "rdm_3s", 0xf300_0010 | (rng.choice([1, 2]) << 20) | (rng.choice([0xb, 0xc]) << 8) | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    m = f(rng, 4)
    yield "f16_2sc", 0xf290_0040 | (q << 24) | (rng.choice([1, 5, 9]) << 8) | (regs(rng, q, nm=False) & ~0x2f) | m | (f(rng, 1) << 5)
    size = rng.choice([1, 2])
    yield "rdm_2sc", 0xf280_0040 | (q << 24) | (size << 20) | (rng.choice([0xe, 0xf]) << 8) | (regs(rng, q, nm=False) & ~0x2f) | f(rng, 4) | (f(rng, 1) << 5)
    q = f(rng, 1)
    yield "f16_2m_01", 0xf3b5_0000 | (rng.choice([8, 9, 0xa, 0xb, 0xc, 0xe, 0xf]) << 7) | (q << 6) | (regs(rng, q) & ~(0x1f << 16) & ~(1 << 7))
    q = f(rng, 1)
    yield "f16_2m_vrint", 0xf3b6_0000 | (rng.choice([8, 9, 0xa, 0xb, 0xd, 0xf]) << 7) | (q << 6) | (regs(rng, q) & ~(0x1f << 16) & ~(1 << 7))
    q = f(rng, 1)
    yield "f16_2m_11", 0xf3b7_0000 | (rng.choice(list(range(8)) + [0xa, 0xb, 0xc, 0xd, 0xe, 0xf]) << 7) | (q << 6) | (regs(rng, q) & ~(0x1f << 16) & ~(1 << 7))
    yield "vcvt_bf16_v", 0xf3b6_0640 | (regs(rng, 1, nd=False) & ~(0x1f << 16) & ~(1 << 7))
    q = f(rng, 1)
    yield "f16_fix", 0xf2b0_0c10 | (f(rng, 1) << 24) | (f(rng, 4) << 16) | (f(rng, 1) << 8) | (q << 6) | (regs(rng, q) & ~(0x1f << 16) & ~(1 << 7))


def shared(rng):
    """QEMU's neon-shared space (the same word in A32 and T32)."""
    q = f(rng, 1)
    yield "vcmla", 0xfc20_0800 | (rng.randrange(4) << 23) | (f(rng, 1) << 20) | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    yield "vcadd", 0xfc80_0800 | (f(rng, 1) << 24) | (f(rng, 1) << 20) | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    yield "vdot", 0xfc20_0d00 | (f(rng, 1) << 4) | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    yield "vusdot", 0xfca0_0d00 | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    yield "vdot_bf16", 0xfc00_0d00 | (q << 6) | regs(rng, q)
    q = f(rng, 1)
    rr = regs(rng, q, nn=False, nm=False) if q else (f(rng, 1) << 22) | (f(rng, 4) << 12) | (f(rng, 4) << 16) | (f(rng, 1) << 7) | (f(rng, 1) << 5) | f(rng, 4)
    yield "vfml", 0xfc20_0810 | (f(rng, 1) << 23) | (q << 6) | rr
    yield "vfma_bf16", 0xfc30_0810 | (f(rng, 1) << 6) | regs(rng, 1)
    yield "mmla", 0xfc20_0c40 | rng.choice([0, 1 << 4, 1 << 23]) | regs(rng, 1)
    yield "vmmla_bf16", 0xfc00_0c40 | regs(rng, 1)
    q = f(rng, 1)
    yield "vcmla_h_idx", 0xfe00_0800 | (rng.randrange(4) << 20) | (q << 6) | (regs(rng, q, nm=False) & ~0x2f) | f(rng, 4) | (f(rng, 1) << 5)
    q = f(rng, 1)
    yield "vcmla_s_idx", 0xfe80_0800 | (rng.randrange(4) << 20) | (q << 6) | regs(rng, q, nm=False)
    q = f(rng, 1)
    yield "vdot_idx", 0xfe20_0d00 | (f(rng, 1) << 4) | (q << 6) | (regs(rng, q, nm=False) & ~0x2f) | f(rng, 4) | (f(rng, 1) << 5)
    q = f(rng, 1)
    yield "vusdot_idx", 0xfe80_0d00 | (f(rng, 1) << 4) | (q << 6) | (regs(rng, q, nm=False) & ~0x2f) | f(rng, 4) | (f(rng, 1) << 5)
    q = f(rng, 1)
    yield "vdot_bf16_idx", 0xfe00_0d00 | (q << 6) | (regs(rng, q, nm=False) & ~0x2f) | f(rng, 4) | (f(rng, 1) << 5)
    q = f(rng, 1)
    base = regs(rng, q, nn=False, nm=False) if q else (f(rng, 1) << 22) | (f(rng, 4) << 12) | (f(rng, 4) << 16) | (f(rng, 1) << 7)
    yield "vfml_idx", (0xfe00_0810 | (f(rng, 1) << 20) | (q << 6) | (base & ~0x2f)) | f(rng, 3) | (f(rng, 1) << 3) | (f(rng, 1) << 5)
    yield "vfma_bf16_idx", 0xfe30_0810 | (f(rng, 1) << 6) | (regs(rng, 1, nm=False) & ~0x2f) | f(rng, 3) | (f(rng, 1) << 3) | (f(rng, 1) << 5)


def a32_cases(rng):
    yield from vfp(rng)
    yield from neon(rng)
    yield from shared(rng)
    yield "sb", 0xf57f_f070


def t32_cases(rng):
    yield from vfp(rng)
    for name, w in neon(rng):
        u = (w >> 24) & 1
        yield name, 0xef00_0000 | (u << 28) | (w & 0x00ff_ffff)
    yield from shared(rng)
    yield "sb", 0xf3bf_8f70


def t32_bytes(w):
    return struct.pack("<HH", w >> 16, w & 0xffff)


def llvm_text(t32, w):
    b = t32_bytes(w) if t32 else struct.pack("<I", w)
    p = subprocess.run(["llvm-mc", "--disassemble", "-triple=" + ("thumbv8.6a" if t32 else "armv8.6a"), "-mattr=" + MATTR],
                       input=" ".join(f"0x{x:02x}" for x in b), capture_output=True, text=True)
    lines = [l.strip() for l in p.stdout.splitlines() if l.strip() and not l.strip().startswith(".text")]
    if p.returncode != 0 or len(lines) != 1 or "warning" in p.stderr or "invalid" in p.stderr:
        return None
    mn, _, ops = lines[0].partition("\t")
    return (mn.strip() + " " + " ".join(ops.split())).strip()


def normalise(txt):
    """capstone's spelling to ladybug's: r9, not sb."""
    mn, _, ops = txt.partition(" ")
    ops = " ".join("r9" + t[2:] if t.startswith("sb") else t for t in ops.split(" "))
    ops = ops.replace("[sb", "[r9")
    return (mn + " " + ops).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=30)
    ap.add_argument("--per", type=int, default=6, help="random draws of each template")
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
                ltxt = llvm_text(t32, w)
                if ins and ins[0].size == 4:
                    txt, ref = normalise((ins[0].mnemonic + " " + ins[0].op_str).strip()), "capstone"
                    # Capstone 5 reads some T32 neon-shared words as other
                    # instructions (SHA256H for VMMLA): where it and LLVM
                    # disagree on the mnemonic, LLVM's (QEMU's reading).
                    if ltxt is not None and ltxt.split()[0] != txt.split()[0]:
                        txt, ref = ltxt, "llvm"
                else:
                    txt, ref = ltxt, "llvm"
                    if txt is None:
                        continue
                rows.append((t32, w, name, txt, ref))
    with open(a.out, "w") as o:
        o.write("//! Generated by tools/gen_a32max_disas_tests.py from capstone " + capstone_version + " and llvm-mc: do not edit.\n")
        o.write("//! What QEMU's -cpu max adds to AArch32, with capstone's text for each\n")
        o.write("//! (LLVM's where capstone has none; PLAN.md M30 CV-3); the test is in\n")
        o.write("//! decode_a32.zig.\n\n")
        o.write("pub const Case = struct { t32: bool, word: u32, text: []const u8 };\n\n")
        o.write("pub const cases = [_]Case{\n")
        for t32, w, name, txt, ref in rows:
            o.write(f'    .{{ .t32 = {"true" if t32 else "false"}, .word = 0x{w:08x}, .text = "{txt}" }}, // {name} ({ref})\n')
        o.write("};\n")
    print(f"{len(rows)} cases -> {a.out} ({sum(1 for r in rows if r[4] == 'llvm')} from llvm-mc)")


if __name__ == "__main__":
    main()
