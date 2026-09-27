#!/usr/bin/env python3
"""Random differential test of the A32 (and v5 Thumb) lifter against unicorn.

Programs of random data-processing, multiply and DSP instructions -- every
condition code, the S forms, every shifter operand -- run under
`ladybug emu --trace` on an ARM926 (ARMv5TE) and single-stepped in unicorn's
ARM926 from the same random registers and flags; every register and the
CPSR are compared after every instruction. Encodings come from random words
filtered through capstone, so nothing depends on a hand-written list.

With --thumb the body is 16-bit Thumb (ARMv5T), entered with BX.

Usage: tools/a32_fuzz_diff.py [--programs N] [--length L] [--seed S] [--thumb]
Exit status is nonzero on any difference.
"""
import argparse, json, os, random, re, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM
import unicorn.arm_const as AC

CONDS = "eq ne cs hs cc lo mi pl vs vc hi ls ge lt gt le al".split()
BASE = set("""
and eor sub rsb add adc sbc rsc tst teq cmp cmn orr mov bic mvn lsl lsr asr ror rrx
mul mla umull umlal smull smlal clz qadd qsub qdadd qdsub
smlabb smlabt smlatb smlatt smlawb smlawt smulbb smulbt smultb smultt smulwb smulwt
smlalbb smlalbt smlaltb smlaltt neg
""".split())
THUMB_BASE = set("""
ands eors subs adds adcs sbcs rsbs tst cmp cmn orrs movs bics mvns lsls lsrs asrs rors
muls negs add sub mov cmp
""".split())

md_arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
md_thumb = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
THUMB = False


def base_mnemonic(m):
    m = m.split(".")[0]
    for c in CONDS:
        if m.endswith(c) and m[: -len(c)] in BASE | {x + "s" for x in BASE}:
            m = m[: -len(c)]
            break
    if m.endswith("s") and m[:-1] in BASE:
        m = m[:-1]
    return m


def random_insn(rng):
    while True:
        if THUMB:
            w = rng.randrange(0x10000)
            if (w >> 11) >= 0b11101:
                continue
            b = struct.pack("<H", w)
            ins = list(md_thumb.disasm(b, 0, count=1))
            if not ins or ins[0].mnemonic not in THUMB_BASE:
                continue
        else:
            w = rng.randrange(1 << 32)
            # Aim at the data-processing and multiply space.
            if rng.random() < 0.8:
                w &= ~(0b110 << 25)
            b = struct.pack("<I", w)
            ins = list(md_arm.disasm(b, 0, count=1))
            if not ins or base_mnemonic(ins[0].mnemonic) not in BASE:
                continue
        if re.search(r"\b(sp|pc|lr|r13|r14|r15)\b", ins[0].op_str):
            continue
        # Should-be-zero fields: QEMU (and ladybug) decode a nonzero one as
        # UNDEFINED; capstone and unicorn's older QEMU ignore it.
        if not THUMB:
            m = base_mnemonic(ins[0].mnemonic)
            if m in ("tst", "teq", "cmp", "cmn") and (w >> 12) & 0xf:
                continue
            if m in ("mov", "mvn", "lsl", "lsr", "asr", "ror", "rrx") and (w >> 16) & 0xf:
                continue
            if m in ("mul", "smulwb", "smulwt", "smulbb", "smulbt", "smultb", "smultt") and (w >> 12) & 0xf:
                continue
        # Keep what unicorn runs.
        if not unicorn_accepts(b):
            continue
        return b, f"{ins[0].mnemonic} {ins[0].op_str}"


_probe = None


def unicorn_accepts(b):
    global _probe
    if _probe is None:
        _probe = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        _probe.ctl_set_cpu_model(AC.UC_CPU_ARM_926)
        _probe.mem_map(0, 0x1000)
    thumb = len(b) == 2
    _probe.mem_write(0x100, b + (b"\x00\xbe" if thumb else b"\x70\x00\x20\xe1"))
    _probe.ctl_remove_cache(0x100, 0x108)
    _probe.reg_write(AC.UC_ARM_REG_CPSR, 0x1d3 | (0x20 if thumb else 0))
    try:
        _probe.emu_start(0x100 | (1 if thumb else 0), 0, count=1)
        return True
    except UcError:
        return False


CODE = 0x100


def build(rng, length):
    regs = [rng.randrange(1 << 32) if rng.random() < 0.8 else rng.choice([0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 31, 32, 33]) for _ in range(13)]
    flags = rng.randrange(32) << 27
    body, notes = b"", []
    for _ in range(length):
        b, t = random_insn(rng)
        body += b
        notes.append(t)
    return regs, flags, body, notes


def image(regs, flags, body):
    """ARM prelude: load r0-r12 and the flags from a literal pool, (BX to
    Thumb,) the body, then BKPT."""
    pool = [flags] + regs
    pre = []
    # ldr r0, [pc, #off] ; msr cpsr_f, r0 ; ldr r0..r12
    n_pre = 1 + 1 + 13 + (2 if THUMB else 0)
    tail = (len(body) + 2 + 3) & ~3 if THUMB else len(body) + 4
    pool_at = CODE + n_pre * 4 + tail
    def ldr(rd, k, at):
        off = pool_at + 4 * k - (at + 8)
        return 0xe59f0000 | (rd << 12) | off
    at = CODE
    pre.append(ldr(0, 0, at)); at += 4
    pre.append(0xe128f000); at += 4  # msr cpsr_f, r0
    for r in range(13):
        pre.append(ldr(r, r + 1, at)); at += 4
    if THUMB:
        pre.append(0xe28fe001 | (0 << 16))  # add lr, pc, #1 (Thumb bit)
        pre.append(0xe12fff1e)             # bx lr
    code = b"".join(struct.pack("<I", w) for w in pre)
    body_start = CODE + len(code)
    code += body
    if THUMB:
        code += struct.pack("<H", 0xbe00)  # bkpt
        bkpt_at = body_start + len(body)
    else:
        code += struct.pack("<I", 0xe1200070)  # bkpt #0
        bkpt_at = body_start + len(body)
    code += b"\0" * (pool_at - CODE - len(code))
    code += b"".join(struct.pack("<I", v) for v in pool)
    img = b"\0" * CODE + code
    return img, body_start, bkpt_at


def run_unicorn(img, body_start, stop_at):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.ctl_set_cpu_model(AC.UC_CPU_ARM_926)
    uc.mem_map(0, 0x10000)
    uc.mem_write(0, img)
    uc.reg_write(AC.UC_ARM_REG_CPSR, 0x400001d3)
    pc = CODE
    states = []
    for _ in range(10000):
        if pc == stop_at:
            break
        thumb = uc.reg_read(AC.UC_ARM_REG_CPSR) & 0x20
        uc.emu_start(pc | (1 if thumb else 0), 0, count=1)
        pc = uc.reg_read(AC.UC_ARM_REG_PC)
        st = {f"r{i}": uc.reg_read(getattr(AC, f"UC_ARM_REG_R{i}")) for i in range(13)}
        st["cpsr"] = uc.reg_read(AC.UC_ARM_REG_CPSR)
        states.append((pc, st))
    return states


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--thumb", action="store_true")
    a = ap.parse_args()
    global THUMB
    THUMB = a.thumb
    rng = random.Random(a.seed)
    failures = checked = skipped = 0
    with tempfile.TemporaryDirectory() as d:
        mpath = os.path.join(d, "m.json")
        json.dump({"name": "arm926-fuzz", "arch": "armv5te", "cpu": "arm926",
                   "memory": [{"name": "ram", "kind": "ram", "base": 0, "size": "64K"}],
                   "flash": "ram", "unmapped": "log"}, open(mpath, "w"))
        path = os.path.join(d, "fw.bin")
        for prog in range(a.programs):
            regs, flags, body, notes = build(rng, a.length)
            img, body_start, bkpt_at = image(regs, flags, body)
            # The flat image starts at its first byte: jump over the gap.
            img = struct.pack("<I", 0xea000000 | ((CODE - 8) >> 2)) + img[4:]
            open(path, "wb").write(img)
            lb = subprocess.run([a.ladybug, "emu", "--machine", mpath, "--trace", "--max-insns", "100000", path], capture_output=True, text=True)
            lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            if not lb.stderr.rstrip().endswith(f"bkpt 0x00 at pc=0x{bkpt_at:08x}"):
                failures += 1
                print(f"program {prog}: ladybug did not reach the final bkpt: {lb.stderr.splitlines()[-1:]}")
                continue
            try:
                uni = run_unicorn(img, body_start, bkpt_at)
            except UcError:
                skipped += 1
                continue
            after = {}
            for k, line in enumerate(lines):
                nxt = int(lines[k + 1][3:11], 16) if k + 1 < len(lines) else bkpt_at
                after[nxt] = {x: int(v, 16) for x, v in re.findall(r"(\w+)=([0-9a-f]{8})", line)}
            where, off = {}, body_start
            for n in notes:
                where[off] = n
                off += 2 if THUMB else 4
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
    print(f"{a.programs} programs ({skipped} skipped), {checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
