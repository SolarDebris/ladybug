#!/usr/bin/env python3
"""Random differential test of the Thumb-2 lifter against unicorn.

Generates programs of random instructions -- data processing, shifts,
multiplies, divides, bitfields, extends, IT blocks: everything that computes
on registers and flags without touching memory, SP or PC -- runs each in
`ladybug emu --trace` and single-stepped in unicorn from the same random
registers and flags, and compares every register and the xPSR after every
instruction.

The instructions come from random encodings filtered through capstone, so
this covers encodings nobody thought to write a test for.

With `--profile v6m` the programs are ARMv6-M only (16-bit Thumb, no IT),
run on machines/microbit.json (Cortex-M0) against unicorn's Cortex-M0. With
`--profile v8m` they include the DSP extension and run on
machines/cortex-m33-generic.json against unicorn's Cortex-M33.

Usage: tools/thumb_fuzz_diff.py [--programs N] [--length L] [--seed S] [--profile v6m|v7em|v8m]
Exit status is nonzero on any difference; the first few are printed with the
instruction that caused them.
"""
import argparse, os, random, re, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS
import unicorn.arm_const as AC

CODE = 0x40
STACK = 0x20008000
ALLOWED = set("""
and ands eor eors orr orrs orn orns bic bics mov movs mvn mvns
add adds adc adcs sub subs sbc sbcs rsb rsbs cmp cmn tst teq neg negs
lsl lsls lsr lsrs asr asrs ror rors rrx rrxs
mul muls mla mls umull smull umlal smlal udiv sdiv
clz rbit rev rev16 revsh sxtb sxth uxtb uxth
bfi bfc ubfx sbfx ssat usat movw movt addw subw nop
""".split())
# The DSP extension (ARMv7E-M), for --profile v7em.
DSP = set("""
sadd16 sasx ssax ssub16 sadd8 ssub8 qadd16 qasx qsax qsub16 qadd8 qsub8
shadd16 shasx shsax shsub16 shadd8 shsub8 uadd16 uasx usax usub16 uadd8 usub8
uqadd16 uqasx uqsax uqsub16 uqadd8 uqsub8 uhadd16 uhasx uhsax uhsub16 uhadd8 uhsub8
sel qadd qsub qdadd qdsub usad8 usada8 smulbb smulbt smultb smultt smlabb smlabt
smlatb smlatt smulwb smulwt smlawb smlawt smuad smuadx smusd smusdx smlad smladx
smlsd smlsdx smmul smmulr smmla smmlar smmls smmlsr smlalbb smlalbt smlaltb
smlaltt smlald smlaldx smlsld smlsldx umaal pkhbt pkhtb sxtb16 sxtab16 uxtb16
uxtab16 ssat16 usat16
sxtab sxtah uxtab uxtah
""".split())

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)

# One unicorn kept around to ask whether it accepts an encoding. capstone is
# lenient about UNPREDICTABLE encodings (should-be-zero bits set) that unicorn
# refuses, and with no reference there is nothing to compare against.
PROFILE = "v7m"
_probe = None


def make_uc():
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    if PROFILE == "v6m":
        uc.ctl_set_cpu_model(AC.UC_CPU_ARM_CORTEX_M0)
    elif PROFILE == "v8m":
        uc.ctl_set_cpu_model(AC.UC_CPU_ARM_CORTEX_M33)
    elif PROFILE == "v7em":
        uc.ctl_set_cpu_model(AC.UC_CPU_ARM_CORTEX_M7 if FP_DP else AC.UC_CPU_ARM_CORTEX_M4)
    return uc


def probe():
    global _probe
    if _probe is None:
        _probe = make_uc()
        _probe.mem_map(0, 0x1000)
    return _probe


def unicorn_accepts(b):
    _probe = probe()
    _probe.mem_write(0x100, b + b"\x00\xbe")
    # unicorn caches translations and does not notice mem_write: without
    # this it would judge the previous candidate, not this one.
    _probe.ctl_remove_cache(0x100, 0x108)
    try:
        _probe.emu_start(0x101, 0, count=1)
        return True
    except UcError:
        return False


# Single-precision VFP data processing and moves (FPv4-SP), for --fp.
FP = set("""
vadd vsub vmul vnmul vdiv vmla vmls vnmla vnmls vfma vfms vfnma vfnms
vabs vneg vsqrt vcmp vcmpe vcvt vcvtr vcvtb vcvtt vmov vmrs vmsr
""".split())
# FPv5 only (--fp-dp): UNDEFINED on FPv4-SP, which unicorn's M4 runs anyway.
FP5 = set("""
vsel vmaxnm vminnm vrinta vrintn vrintp vrintm vrintr vrintz vrintx
vcvta vcvtn vcvtp vcvtm vseleq vselvs vselge vselgt
""".split())
FP_MODE = False
FP_DP = False

# First halfwords of the DSP encodings, to aim --profile v7em at them.
DSP_HW1 = ([range(0xfa80, 0xfb00), range(0xfa20, 0xfa40), range(0xfb10, 0xfb80),
            range(0xfbc0, 0xfbf0), range(0xeac0, 0xead0), range(0xf320, 0xf330),
            range(0xf3a0, 0xf3b0)])


def random_insn(rng):
    """One allowed instruction's bytes, found by rejection sampling."""
    while True:
        if FP_MODE and rng.random() < 0.7:
            h1 = rng.randrange(0xfe00, 0xff00) if FP_DP and rng.random() < 0.2 else rng.randrange(0xee00, 0xef00)
            h2 = (rng.randrange(0x10000) & ~0x0f00) | (0x0b00 if FP_DP and rng.random() < 0.5 else 0x0a00)
            b = struct.pack("<HH", h1, h2)
            ins = list(md.disasm(b, 0, count=1))
            if not ins or ins[0].size != 4 or ins[0].mnemonic.split(".")[0] not in (FP | FP5 if FP_DP else FP):
                continue
            if re.search(r"\b(sp|pc|r13|r15|apsr_nzcv)\b", ins[0].op_str) or not unicorn_accepts(b):
                continue
            # VCVT fixed-point with more fraction bits than the type has is
            # UNPREDICTABLE: ladybug makes it UNDEFINED, unicorn runs it.
            if ins[0].mnemonic.startswith("vcvt") and "#0xf" in ins[0].op_str:
                continue
            return b, f"{ins[0].mnemonic} {ins[0].op_str}"
        if PROFILE in ("v7em", "v8m") and rng.random() < 0.6:
            h1 = rng.choice(rng.choice(DSP_HW1))
            b = struct.pack("<HH", h1, rng.randrange(0x10000))
            ins = list(md.disasm(b, 0, count=1))
            if not ins or ins[0].size != 4 or ins[0].mnemonic.split(".")[0] not in DSP:
                continue
            if re.search(r"\b(sp|pc|r13|r15)\b", ins[0].op_str) or not unicorn_accepts(b):
                continue
            return b, f"{ins[0].mnemonic} {ins[0].op_str}"
        if PROFILE == "v6m" or rng.random() < 0.5:
            hw = rng.randrange(0x10000)
            if (hw >> 11) >= 0b11101:
                continue
            b = struct.pack("<H", hw)
        else:
            b = struct.pack("<HH", rng.randrange(0xe800, 0x10000), rng.randrange(0x10000))
            if (struct.unpack("<H", b[:2])[0] >> 11) < 0b11101:
                continue
        ins = list(md.disasm(b, 0, count=1))
        if not ins or ins[0].size != len(b):
            continue
        m = ins[0].mnemonic.split(".")[0]
        # Strip a condition suffix capstone adds inside an IT block.
        if m not in ALLOWED and not (PROFILE in ("v7em", "v8m") and m in DSP):
            continue
        if re.search(r"\b(sp|pc|r13|r15)\b", ins[0].op_str):
            continue
        if not unicorn_accepts(b):
            continue
        return b, f"{ins[0].mnemonic} {ins[0].op_str}"


def random_it(rng):
    """An IT instruction, for a block of allowed instructions after it."""
    firstcond = rng.randrange(0, 14)
    mask = rng.choice([0x8, 0x4, 0xc, 0x2, 0x6, 0xa, 0xe, 0x1, 0x3, 0x5, 0x7, 0x9, 0xb, 0xd, 0xf])
    # With firstcond[0] == 0 the mask's then/else bits are as written; the
    # encoding requires nothing else.
    hw = 0xbf00 | (firstcond << 4) | mask
    n = 4 - ((mask & -mask).bit_length() - 1)
    return struct.pack("<H", hw), n


def build(rng, length):
    regs = [rng.randrange(1 << 32) if rng.random() < 0.8 else rng.choice([0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 31, 32, 33]) for _ in range(13)]
    flags = rng.randrange(16) << 28
    body, notes = b"", []
    i = 0
    while i < length:
        if PROFILE == "v7m" and rng.random() < 0.1 and length - i > 1:
            itb, n = random_it(rng)
            body += itb
            notes.append("it")
            for _ in range(n):
                # 16-bit encodings mean something different inside an IT
                # block, so keep the block to 32-bit instructions whose
                # meaning does not change.
                while True:
                    b, t = random_insn(rng)
                    if len(b) == 4:
                        break
                body += b
                notes.append(t)
            i += n + 1
        else:
            b, t = random_insn(rng)
            body += b
            notes.append(t)
            i += 1
    return regs, flags, body, notes


def fp_prelude(rng):
    """Enable the FPU (CPACR), then random S registers and FPSCR modes."""
    out = b""
    def mov32(rd, imm):
        i, imm4, imm3, imm8 = (imm >> 11) & 1, (imm >> 12) & 0xf, (imm >> 8) & 7, imm & 0xff
        lo = struct.pack("<HH", 0xf240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)
        imm = imm >> 16
        i, imm4, imm3, imm8 = (imm >> 11) & 1, (imm >> 12) & 0xf, (imm >> 8) & 7, imm & 0xff
        return lo + struct.pack("<HH", 0xf2c0 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)
    out += mov32(0, 0xE000ED88) + mov32(1, 0x00F00000)
    out += struct.pack("<H", 0x6001)                       # str r1, [r0]
    out += struct.pack("<HH", 0xf3bf, 0x8f4f)              # dsb
    out += struct.pack("<HH", 0xf3bf, 0x8f6f)              # isb
    specials = [0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 0x7fc00000,
                0x7f800001, 0x00000001, 0x00800000, 0x7f7fffff, 0x4f000000, 0xcf000000]
    for n in range(32):
        v = rng.choice(specials) if rng.random() < 0.3 else rng.randrange(1 << 32)
        out += mov32(0, v)
        # vmov s<n>, r0: ee0n 0a10 with Vn:N
        out += struct.pack("<HH", 0xee00 | (n >> 1), 0x0a10 | ((n & 1) << 7))
    fpscr = rng.choice([0, 0, 1 << 22, 2 << 22, 3 << 22, 1 << 24, 1 << 25, (1 << 24) | (1 << 25)])
    out += mov32(0, fpscr)
    out += struct.pack("<HH", 0xeee1, 0x0a10)              # vmsr fpscr, r0
    return out


def assemble_prelude(regs, flags):
    # movw/movt each register, then set the flags through r0, then r0.
    out = b""
    if FP_MODE:
        out += fp_prelude(random.Random(regs[0] ^ flags))
    def movw(rd, imm):
        i, imm4, imm3, imm8 = (imm >> 11) & 1, (imm >> 12) & 0xf, (imm >> 8) & 7, imm & 0xff
        return struct.pack("<HH", 0xf240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)
    def movt(rd, imm):
        i, imm4, imm3, imm8 = (imm >> 11) & 1, (imm >> 12) & 0xf, (imm >> 8) & 7, imm & 0xff
        return struct.pack("<HH", 0xf2c0 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)
    out += movw(0, flags & 0xffff) + movt(0, flags >> 16)
    out += struct.pack("<HH", 0xf380, 0x8800)  # msr apsr_nzcvq, r0
    for r in range(13):
        out += movw(r, regs[r] & 0xffff) + movt(r, regs[r] >> 16)
    return out


def assemble_prelude_v6m(regs, flags, pool_at, code_at):
    """ARMv6-M has no MOVW/MOVT: load each value from a literal pool at
    `pool_at` (word-aligned, within LDR's reach). Returns (code, pool)."""
    code, pool = b"", []

    def ldr(rt, value):
        nonlocal code
        pc = code_at + len(code)
        addr = pool_at + 4 * len(pool)
        pool.append(value)
        off = addr - ((pc + 4) & ~3)
        assert 0 <= off < 1024 and off % 4 == 0
        code += struct.pack("<H", 0x4800 | (rt << 8) | (off >> 2))

    ldr(0, flags)
    code += struct.pack("<HH", 0xf380, 0x8800)  # msr apsr, r0
    for r in range(8, 13):
        ldr(0, regs[r])
        code += struct.pack("<H", 0x4600 | ((r & 8) << 4) | ((r & 7)))  # mov rN, r0
    for r in range(8):
        ldr(r, regs[r])
    return code, b"".join(struct.pack("<I", v) for v in pool)


def run_unicorn(image, start, stop_at):
    """Step unicorn from `start` to `stop_at`, returning (pc_after, state)
    after each step.

    unicorn's single step runs an IT instruction together with the one after
    it, so its steps do not line up one-to-one with instructions; states are
    matched to ladybug's by the address execution reached, not by count."""
    uc = make_uc()
    uc.mem_map(0, 0x10000)
    uc.mem_map(0x20000000, 0x10000)
    if FP_MODE:
        uc.mem_map(0xE000E000, 0x1000)  # absorbs the prelude's CPACR store
    uc.mem_write(0, image)
    uc.reg_write(AC.UC_ARM_REG_SP, STACK)
    uc.reg_write(AC.UC_ARM_REG_LR, 0xffffffff)
    uc.reg_write(AC.UC_ARM_REG_XPSR, 0x41000000)
    pc = start
    states = []
    for _ in range(10000):
        if pc == stop_at:
            break
        uc.emu_start(pc | 1, 0, count=1)
        pc = uc.reg_read(AC.UC_ARM_REG_PC)
        st = {f"r{i}": uc.reg_read(getattr(AC, f"UC_ARM_REG_R{i}")) for i in range(13)}
        st["sp"] = uc.reg_read(AC.UC_ARM_REG_SP)
        st["lr"] = uc.reg_read(AC.UC_ARM_REG_LR)
        st["xpsr"] = uc.reg_read(AC.UC_ARM_REG_XPSR)
        if FP_MODE:
            for i in range(32):
                st[f"s{i}"] = uc.reg_read(getattr(AC, f"UC_ARM_REG_S{i}"))
            st["fpscr"] = uc.reg_read(AC.UC_ARM_REG_FPSCR)
        states.append((pc, st))
    return states


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--machine", default="machines/cortex-m-generic.json")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--profile", choices=["v7m", "v6m", "v7em", "v8m"], default="v7m")
    ap.add_argument("--fp", action="store_true", help="single-precision VFP too (implies --profile v7em)")
    ap.add_argument("--fp-dp", action="store_true", help="FPv5-D16 (double precision, VRINT/VSEL...) against unicorn's Cortex-M7")
    a = ap.parse_args()
    global PROFILE, STACK, FP_MODE, FP_DP
    FP_DP = a.fp_dp
    FP_MODE = a.fp or a.fp_dp
    if a.fp:
        a.profile = "v7em"
    PROFILE = a.profile
    if PROFILE == "v6m":
        STACK = 0x20004000
        if a.machine == "machines/cortex-m-generic.json":
            a.machine = "machines/microbit.json"
    if PROFILE == "v7em" and a.machine == "machines/cortex-m-generic.json":
        a.machine = "machines/cortex-m4-generic.json"
    if PROFILE == "v8m" and a.machine == "machines/cortex-m-generic.json":
        a.machine = "machines/cortex-m33-generic.json"
    if FP_MODE:
        import json
        m = json.load(open(a.machine))
        m["fpu"] = "fpv5-dp" if FP_DP else "fpv4-sp"  # also puts s0..s31 and fpscr in the trace
        if FP_DP:
            m["cpu"] = "cortex-m7"
        fd, tmpm = tempfile.mkstemp(suffix=".json", dir=os.path.dirname(os.path.abspath(a.machine)))
        with os.fdopen(fd, "w") as f:
            json.dump(m, f)
        a.machine = tmpm
        import atexit
        atexit.register(os.remove, tmpm)
    rng = random.Random(a.seed)

    failures = 0
    checked = 0
    skipped = 0
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "fw.bin")
        for prog in range(a.programs):
            regs, flags, body, notes = build(rng, a.length)
            if PROFILE == "v6m":
                plen = 2 + 4 + 5 * 4 + 8 * 2
                total = plen + len(body) + 2
                pool_at = (CODE + total + 3) & ~3
                prelude, pool = assemble_prelude_v6m(regs, flags, pool_at, CODE)
                assert len(prelude) == plen
                code = prelude + body + struct.pack("<H", 0xbe00)
                code += b"\0" * (pool_at - CODE - len(code)) + pool
                bkpt_at = CODE + total - 2
            else:
                prelude = assemble_prelude(regs, flags)
                code = prelude + body + struct.pack("<H", 0xbe00)
                bkpt_at = CODE + len(code) - 2
            image = struct.pack("<II", STACK, CODE | 1) + b"\0" * (CODE - 8) + code
            open(path, "wb").write(image)
            body_start = CODE + len(prelude)
            lb = subprocess.run(timeout=120, args=[a.ladybug, "emu", "--machine", a.machine, "--trace", path],
                                capture_output=True, text=True)
            lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            if not lb.stderr.rstrip().endswith(f"bkpt 0x00 at pc=0x{bkpt_at:08x}"):
                failures += 1
                print(f"program {prog}: ladybug did not reach the final bkpt: {lb.stderr.splitlines()[-1]}")
                continue
            try:
                uni = run_unicorn(image, CODE, bkpt_at)
            except UcError:
                # unicorn refuses an encoding capstone accepted (usually an
                # UNPREDICTABLE one); there is no reference to compare with.
                skipped += 1
                continue

            # ladybug's state after each instruction, keyed by where
            # execution went next: the pc of the following trace line.
            after = {}
            for k, line in enumerate(lines):
                nxt = int(lines[k + 1][3:11], 16) if k + 1 < len(lines) else bkpt_at
                after[nxt] = {x: int(v, 16) for x, v in re.findall(r"(\w+)=([0-9a-f]{8})", line)}
            where = {}
            off = body_start
            for n in notes:
                where[off] = n
                off += 4 if (body[off - body_start + 1] >> 3) >= 0b11101 else 2

            for pc, want in uni:
                if pc <= body_start:
                    continue
                got = after.get(pc)
                if got is None:
                    failures += 1
                    print(f"program {prog}: unicorn reached 0x{pc:x}, ladybug never did")
                    break
                checked += 1
                diff = [f"{r} ladybug={got[r]:08x} unicorn={want[r]:08x}" for r in want if got[r] != want[r]]
                if diff:
                    failures += 1
                    if failures <= 10:
                        prev = max(o for o in where if o < pc)
                        print(f"program {prog}, after {where[prev]!r} at 0x{prev:x}: " + ", ".join(diff))
                    break
    print(f"{a.programs} programs ({skipped} skipped: unicorn rejected an encoding), "
          f"{checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
