#!/usr/bin/env python3
"""Random differential test of the A64 lifter against unicorn.

Programs of random integer data-processing instructions -- every
immediate, shifted, extended, bitfield, conditional and multiply form
capstone names, at both widths -- run under `ladybug emu --trace` on a
Cortex-A53 and single-stepped in unicorn's AArch64 from the same random
registers and flags; X0-X30 and NZCV are compared after every
instruction. Encodings come from random words filtered through capstone
and unicorn, so nothing depends on a hand-written list. Instructions that
name SP or branch are left out: a program is straight line.

With --mem, half the instructions are loads and stores (every size,
signedness and addressing mode but register offset, the pairs, the
unprivileged and acquire/release forms) through x28, which is pointed at a
scratch buffer again before each one; stores show up in the loads after
them. Offsets are multiples of 8: with the MMU off an unaligned access
faults (QEMU and ladybug), which unicorn's older QEMU does not do.

With --fp, the instructions are scalar floating point -- arithmetic, fused
multiply-add, compares, selects, FMOV, the precision, integer and
fixed-point conversions, FRINT -- from FP registers holding the special
values (zeros, infinities, NaNs, denormals) as well as random ones, under
a random FPCR (rounding mode, FZ, DN, AHP); Q0-Q31 and FPSR are compared
too (ladybug's trace carries them when the machine names an "fpu").

With --simd, the instructions are Advanced SIMD data processing, vector
and scalar (the crypto extensions left out), compared as --fp compares.

With --crypto, they are the Cryptographic Extension (AESE/AESD/AESMC/
AESIMC, SHA1C/P/M/H/SU0/SU1, SHA256H/H2/SU0/SU1, PMULL/PMULL2 .1q) and
CRC32/CRC32C of every width, compared as --fp compares.

Usage: tools/a64_fuzz_diff.py [--programs N] [--length L] [--seed S] [--mem | --fp | --simd | --crypto]
Exit status is nonzero on any difference.
"""
import argparse, json, os, random, re, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM
import unicorn.arm64_const as AC

BASE = set("""
add adds sub subs adc adcs sbc sbcs ngc ngcs neg negs cmp cmn tst
and ands orr orn eor eon bic bics mvn mov movz movn movk
lsl lsr asr ror lslv lsrv asrv rorv
sxtb sxth sxtw uxtb uxth sbfx ubfx sbfiz ubfiz bfi bfxil bfc bfm sbfm ubfm extr
madd msub mul mneg smaddl smsubl smull smnegl umaddl umsubl umull umnegl smulh umulh
udiv sdiv csel csinc csinv csneg cset csetm cinc cinv cneg ccmp ccmn
rbit rev rev16 rev32 clz cls
""".split())

LDST = set("""
ldr ldrb ldrh ldrsb ldrsh ldrsw str strb strh ldur ldurb ldurh ldursb ldursh ldursw
stur sturb sturh ldp stp ldpsw ldnp stnp ldtr ldtrb ldtrh ldtrsb ldtrsh ldtrsw
sttr sttrb sttrh ldar ldarb ldarh stlr stlrb stlrh
""".split())
SCRATCH = 0x8000
MEM = False
FP = False
FPBASE = set("""
fadd fsub fmul fdiv fnmul fmax fmin fmaxnm fminnm fabs fneg fsqrt fmov fcvt
frintn frintp frintm frintz frinta frintx frinti fmadd fmsub fnmadd fnmsub
fcmp fcmpe fccmp fccmpe fcsel fcvtns fcvtnu fcvtps fcvtpu fcvtms fcvtmu fcvtzs fcvtzu
fcvtas fcvtau scvtf ucvtf
""".split())
F32 = [0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 0x7fc00000, 0x7f800001,
       0x00000001, 0x807fffff, 0x7f7fffff, 0x4f000000, 0xcf000000, 0x3f000000, 0x40490fdb]
F64 = [0, 1 << 63, 0x3ff0000000000000, 0xbff0000000000000, 0x7ff0000000000000, 0xfff0000000000000,
       0x7ff8000000000000, 0x7ff0000000000001, 1, 0x800fffffffffffff, 0x7fefffffffffffff,
       0x43e0000000000000, 0xc3e0000000000000, 0x3fe0000000000000, 0x400921fb54442d18]

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def new_uc():
    # A Cortex-A53, as ladybug's: no FP16, dot product or other later
    # extensions for a random word to land on.
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(AC.UC_CPU_ARM64_A53)
    return uc
_probe = None


def unicorn_accepts(b):
    global _probe
    if _probe is None:
        _probe = new_uc()
        _probe.mem_map(0, 0x1000)
    _probe.mem_write(0x100, b + struct.pack("<I", 0xD4200000))  # brk #0
    _probe.ctl_remove_cache(0x100, 0x108)
    try:
        _probe.emu_start(0x100, 0x104, count=1)
        return True
    except UcError:
        return False


def random_mem_insn(rng):
    while True:
        w = rng.randrange(1 << 32)
        # Loads and stores (op0 x1x0), general registers (V = 0), base x28.
        w = (w & ~(0xf << 25)) | (rng.choice([0b0100, 0b0110, 0b1100, 0b1110]) << 25)
        w &= ~(1 << 26)
        w = (w & ~(0x1f << 5)) | (28 << 5)
        b = struct.pack("<I", w)
        ins = list(md.disasm(b, 0, count=1))
        if not ins or ins[0].mnemonic not in LDST:
            continue
        ops = ins[0].op_str
        if "[x28" not in ops or re.search(r"\b(w?sp)\b", ops):
            continue
        if re.search(r"\[x28, [wx]\d", ops):
            continue  # register offset
        if any(int(v, 0) % 8 for v in re.findall(r"#(-?0x[0-9a-f]+|-?\d+)", ops)):
            continue
        if not unicorn_accepts_mem(b):
            continue
        # x28 back at the scratch buffer first: movz x28, #SCRATCH.
        movz = struct.pack("<I", 0xD2800000 | ((SCRATCH & 0xffff) << 5) | 28)
        return movz + b, f"{ins[0].mnemonic} {ops}"


_probe_mem = None


def unicorn_accepts_mem(b):
    global _probe_mem
    if _probe_mem is None:
        _probe_mem = new_uc()
        _probe_mem.mem_map(0, 0x10000)
    _probe_mem.mem_write(0x100, b + struct.pack("<I", 0xD4200000))
    _probe_mem.ctl_remove_cache(0x100, 0x108)
    _probe_mem.reg_write(AC.UC_ARM64_REG_X28, SCRATCH)
    try:
        _probe_mem.emu_start(0x100, 0x104, count=1)
        return True
    except UcError:
        return False


def random_fp_insn(rng):
    while True:
        w = rng.randrange(1 << 32)
        # Scalar FP: bits 28:25 = 1111, bit 30 = 0.
        w = (w | (0xf << 25)) & ~(1 << 30)
        b = struct.pack("<I", w)
        ins = list(md.disasm(b, 0, count=1))
        if not ins or ins[0].mnemonic not in FPBASE:
            continue
        ops = ins[0].op_str
        if re.search(r"\bv\d|\bsp\b|wsp", ops):
            continue
        # Half precision only in the conversions between precisions.
        if re.search(r"\bh\d", ops) and ins[0].mnemonic != "fcvt":
            continue
        if not unicorn_accepts_fp(b):
            continue
        return b, f"{ins[0].mnemonic} {ops}"


_probe_fp = None


def unicorn_accepts_fp(b):
    global _probe_fp
    if _probe_fp is None:
        _probe_fp = new_uc()
        _probe_fp.mem_map(0, 0x1000)
        _probe_fp.reg_write(AC.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    _probe_fp.mem_write(0x100, b + struct.pack("<I", 0xD4200000))
    _probe_fp.ctl_remove_cache(0x100, 0x108)
    try:
        _probe_fp.emu_start(0x100, 0x104, count=1)
        return True
    except UcError:
        return False


SIMD = False
CRYPTO_MODE = False
CRYPTO = re.compile(r"^(aes|sha|sm3|sm4|eor3|bcax|rax1|xar|pmull2?$)")


def random_simd_insn(rng):
    while True:
        w = rng.randrange(1 << 32)
        if rng.random() < 0.75:
            # Vector: 0 Q U 0 111 ...
            w = (w & ~(0xf << 25) & ~(1 << 31)) | (0b0111 << 25)
        else:
            # Scalar: 0 1 U 1 111 ...
            w = (w & ~(1 << 31)) | (1 << 30) | (0b1111 << 25)
        b = struct.pack("<I", w)
        ins = list(md.disasm(b, 0, count=1))
        if not ins:
            continue
        mn = ins[0].mnemonic.split(".")[0]
        if CRYPTO.match(mn) and not (mn.startswith("pmull") and ".8h" in ins[0].op_str):
            continue
        if not unicorn_accepts_fp(b):
            continue
        return b, f"{ins[0].mnemonic} {ins[0].op_str}"


def random_crypto_insn(rng):
    r = lambda: rng.randrange(32)
    kind = rng.randrange(5)
    if kind == 0:   # AES
        w = 0x4e280800 | (rng.randrange(4, 8) << 12) | (r() << 5) | r()
    elif kind == 1:  # SHA, three registers
        w = 0x5e000000 | (r() << 16) | (rng.randrange(7) << 12) | (r() << 5) | r()
    elif kind == 2:  # SHA, two registers
        w = 0x5e280800 | (rng.randrange(3) << 12) | (r() << 5) | r()
    elif kind == 3:  # PMULL/PMULL2 .1q
        w = 0x0ee0e000 | (rng.randrange(2) << 30) | (r() << 16) | (r() << 5) | r()
    else:            # CRC32/CRC32C: X only with sf
        sz = rng.randrange(4)
        rd, rn, rm = (rng.choice([i for i in range(31) if i != 28]) for _ in range(3))
        w = 0x1ac04000 | ((sz == 3) << 31) | (rm << 16) | (rng.randrange(2) << 12) | (sz << 10) | (rn << 5) | rd
    b = struct.pack("<I", w)
    ins = list(md.disasm(b, 0, count=1))
    return b, (f"{ins[0].mnemonic} {ins[0].op_str}" if ins else f".word 0x{w:08x}")


def random_insn(rng):
    if CRYPTO_MODE:
        return random_crypto_insn(rng)
    if SIMD:
        return random_simd_insn(rng)
    if FP:
        return random_fp_insn(rng)
    if MEM and rng.random() < 0.5:
        return random_mem_insn(rng)
    while True:
        w = rng.randrange(1 << 32)
        # Aim at the data-processing spaces: op0 (bits 28:25) 100x or x101.
        w = (w & ~(0xf << 25)) | (rng.choice([0b1000, 0b1001, 0b0101, 0b1101]) << 25)
        b = struct.pack("<I", w)
        ins = list(md.disasm(b, 0, count=1))
        if not ins:
            continue
        m = ins[0].mnemonic.split(".")[0]
        if m not in BASE:
            continue
        if re.search(r"\b(w?sp)\b", ins[0].op_str):
            continue
        if not unicorn_accepts(b):
            continue
        return b, f"{ins[0].mnemonic} {ins[0].op_str}"


CODE = 0x100


def random_q(rng):
    lo = rng.choice([rng.randrange(1 << 64), rng.choice(F64), rng.choice(F32) | (rng.randrange(1 << 32) << 32),
                     rng.choice(F32)])
    return lo | (rng.randrange(1 << 64) << 64)


def build(rng, length):
    edge = [0, 1, 2, 31, 32, 63, 64, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000,
            0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff]
    regs = [rng.randrange(1 << 64) if rng.random() < 0.7 else rng.choice(edge) for _ in range(31)]
    nzcv = rng.randrange(16) << 28
    if FP:
        regs = [rng.choice(F64 + F32 + edge) if rng.random() < 0.5 else rng.randrange(1 << 64) for _ in range(31)]
        build.q = [random_q(rng) for _ in range(32)]
        build.fpcr = rng.randrange(32) << 22
    body, notes = b"", []
    for _ in range(length):
        b, t = random_insn(rng)
        if len(b) == 8:
            notes.append("movz x28, #scratch")
        body += b
        notes.append(t)
    return regs, nzcv, body, notes


def image(regs, nzcv, body):
    """At 0: a branch to CODE. At CODE: x0 = the flags, msr nzcv; x0-x30
    from a literal pool; the body; BRK #0; the pool."""
    pre = []
    n_fp = (3 + 2 + 32) if FP else 0
    n_pre = 2 + 31 + n_fp
    pool_at = CODE + n_pre * 4 + len(body) + 4
    pool_at = (pool_at + 15) & ~15
    pool = [nzcv] + regs

    def ldr_x(rt, k, at):
        off = (pool_at + 8 * k - at) >> 2
        return 0x58000000 | ((off & 0x7ffff) << 5) | rt

    at = CODE
    if FP:
        # FP on (CPACR_EL1.FPEN = 3), FPCR, then Q0-Q31 from the pool.
        q_at = pool_at + 8 * (32 + 1)
        q_at = (q_at + 15) & ~15
        pre.append(0xD2A00600); at += 4    # movz x0, #0x30, lsl #16
        pre.append(0xD5181040); at += 4    # msr cpacr_el1, x0
        pre.append(0xD5033FDF); at += 4    # isb
        pre.append(ldr_x(0, 32, at)); at += 4
        pre.append(0xD51B4400); at += 4    # msr fpcr, x0
        for r in range(32):
            off = (q_at + 16 * r - at) >> 2
            pre.append(0x9C000000 | ((off & 0x7ffff) << 5) | r); at += 4
    pre.append(ldr_x(0, 0, at)); at += 4
    pre.append(0xD51B4200); at += 4  # msr nzcv, x0
    for r in range(31):
        pre.append(ldr_x(r, r + 1, at)); at += 4
    code = b"".join(struct.pack("<I", w) for w in pre)
    body_start = CODE + len(code)
    code += body
    brk_at = body_start + len(body)
    code += struct.pack("<I", 0xD4200000)
    code += b"\0" * (pool_at - CODE - len(code))
    if FP:
        pool = pool + [build.fpcr]
    code += b"".join(struct.pack("<Q", v) for v in pool)
    if FP:
        code += b"\0" * (((len(code) + 15) & ~15) - len(code))
        assert CODE + len(code) == q_at
        code += b"".join(struct.pack("<QQ", q & (2**64 - 1), q >> 64) for q in build.q)
    img = struct.pack("<I", 0x14000000 | (CODE >> 2)) + b"\0" * (CODE - 4) + code
    # The scratch buffer: a pattern the loads can tell apart.
    img += b"\0" * (SCRATCH - 0x1000 - len(img))
    img += bytes((i * 37 + 11) & 0xff for i in range(0x2000))
    return img, body_start, brk_at


def run_unicorn(img, body_start, stop_at):
    uc = new_uc()
    uc.mem_map(0, 0x10000)
    uc.reg_write(AC.UC_ARM64_REG_CPACR_EL1, 0)
    uc.mem_write(0, img)
    pc = 0
    states = []
    for _ in range(10000):
        if pc == stop_at:
            break
        uc.emu_start(pc, 0xfffc, count=1)
        pc = uc.reg_read(AC.UC_ARM64_REG_PC)
        st = {f"x{i}": uc.reg_read(getattr(AC, f"UC_ARM64_REG_X{i}")) for i in range(29)}
        st["x29"] = uc.reg_read(AC.UC_ARM64_REG_X29)
        st["x30"] = uc.reg_read(AC.UC_ARM64_REG_X30)
        st["nzcv"] = (uc.reg_read(AC.UC_ARM64_REG_NZCV) >> 28) & 0xf
        if FP:
            for i in range(32):
                st[f"q{i}"] = uc.reg_read(getattr(AC, f"UC_ARM64_REG_Q{i}"))
            st["fpsr"] = uc.reg_read(AC.UC_ARM64_REG_FPSR)
        states.append((pc, st))
    return states


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mem", action="store_true")
    ap.add_argument("--fp", action="store_true")
    ap.add_argument("--simd", action="store_true")
    ap.add_argument("--crypto", action="store_true")
    a = ap.parse_args()
    global MEM, FP, SIMD, CRYPTO_MODE
    MEM = a.mem
    SIMD = a.simd
    CRYPTO_MODE = a.crypto
    FP = a.fp or a.simd or a.crypto
    rng = random.Random(a.seed)
    failures = checked = skipped = 0
    with tempfile.TemporaryDirectory() as d:
        mpath = os.path.join(d, "m.json")
        m = {"name": "a53-fuzz", "arch": "armv8a", "cpu": "cortex-a53",
             "memory": [{"name": "ram", "kind": "ram", "base": 0, "size": "64K"}],
             "flash": "ram", "unmapped": "log"}
        if FP:
            m["fpu"] = "neon"
        json.dump(m, open(mpath, "w"))
        path = os.path.join(d, "fw.bin")
        for prog in range(a.programs):
            regs, nzcv, body, notes = build(rng, a.length)
            img, body_start, brk_at = image(regs, nzcv, body)
            open(path, "wb").write(img)
            lb = subprocess.run(timeout=120, args=[a.ladybug, "emu", "--machine", mpath, "--trace", "--stop-on-fault", "--max-insns", "100000", path],
                                capture_output=True, text=True)
            lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            if not lb.stderr.rstrip().endswith(f"bkpt 0x00 at pc=0x{brk_at:08x}"):
                failures += 1
                print(f"program {prog}: ladybug did not reach the final brk: {lb.stderr.splitlines()[-1:]}")
                continue
            try:
                uni = run_unicorn(img, body_start, brk_at)
            except UcError:
                skipped += 1
                continue
            after = {}
            for k, line in enumerate(lines):
                nxt = int(lines[k + 1][3:19], 16) if k + 1 < len(lines) else brk_at
                after[nxt] = {x: int(v, 16) for x, v in re.findall(r"(\w+)=([0-9a-f]+)", line)}
            where, off = {}, body_start
            for n in notes:
                where[off] = n
                off += 4
            for pc, want in uni:
                if pc <= body_start:
                    continue
                got = after.get(pc)
                if got is None:
                    failures += 1
                    print(f"program {prog}: unicorn reached 0x{pc:x}, ladybug never did")
                    break
                checked += 1
                diff = [f"{r} ladybug={got.get(r, -1):x} unicorn={want[r]:x}" for r in want if got.get(r) != want[r]]
                if diff:
                    failures += 1
                    if failures <= 10:
                        prev = max(o for o in where if o < pc)
                        print(f"program {prog}, after {where[prev]!r} at 0x{prev:x}: " + ", ".join(diff))
                    break
    print(f"{a.programs} programs ({skipped} skipped), {checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
