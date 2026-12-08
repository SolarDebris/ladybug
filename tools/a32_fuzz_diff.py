#!/usr/bin/env python3
"""Random differential test of the A32 (and v5 Thumb) lifter against unicorn.

Programs of random data-processing, multiply and DSP instructions -- every
condition code, the S forms, every shifter operand -- run under
`ladybug emu --trace` on an ARM926 (ARMv5TE) and single-stepped in unicorn's
ARM926 from the same random registers and flags; every register and the
CPSR are compared after every instruction. Encodings come from random words
filtered through capstone, so nothing depends on a hand-written list.

With --thumb the body is 16-bit Thumb (ARMv5T), entered with BX.

With --max (PLAN.md M30 CV-3) the instructions are what QEMU's `-cpu max`
adds to AArch32 -- FEAT_FP16's VFP and Advanced SIMD forms, RDM, DotProd,
FHM, FCMA, BF16, I8MM, JSCVT, SB: tools/gen_a32max_disas_tests.py's
templates, with every register field's top bit clear so they name D0-D7
and D16-D23 (S0-S15) -- and the oracle is the installed QEMU 11 itself
(`-M virt -cpu max`, tests/firmware/oracle_a32.py) against ladybug on
machines/virt-max.json: unicorn's QEMU has none of these. The program
starts from random D registers (special values among them) and a random
FPSCR (rounding mode, FZ, FZ16, DN), and folds D0-D7, D16-D23 and FPSCR
into r8/r9 after every instruction, so every trace line compares them.
--thumb runs the T32 encodings.

Usage: tools/a32_fuzz_diff.py [--programs N] [--length L] [--seed S] [--thumb] [--max]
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


# -- --max: QEMU max's AArch32 additions against QEMU 11 (PLAN.md M30 CV-3) --

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
ORACLE = os.path.join(ROOT, "tests", "firmware", "oracle_a32.py")
MAX_MACHINE = os.path.join(ROOT, "machines", "virt-max.json")

HALVES = [0x0000, 0x8000, 0x3c00, 0x3e00, 0xc100, 0x7bff, 0x0001, 0x03ff, 0x0400, 0x7c00,
          0xfc00, 0x7e00, 0x7c01, 0x5640, 0x3555, 0xc8b0, 0x3800, 0x0200, 0x6400, 0xfbff]
SINGLES = [0x00000000, 0x80000000, 0x3f800000, 0x3fc00000, 0xc0200000, 0x7f7fffff, 0x00000001,
           0x7f800000, 0xff800000, 0x7fc00000, 0x7f800001, 0x4f000001, 0x3f8ccccd, 0x00800000,
           0x477fe000, 0x387fc000]


def max_insns_pool(rng, thumb):
    import gen_a32max_disas_tests as G
    gen = G.t32_cases if thumb else G.a32_cases
    while True:
        for name, w in gen(rng):
            if name in ("vldr16",):
                continue  # a random base register: memory the fold does not see
            if name == "vmov_half":
                w = (w & ~(0xf << 12)) | (rng.randrange(2, 8) << 12)  # Rt r2-r7
            # Register fields' top bit clear: D0-D7 and D16-D23 (S0-S15).
            w &= ~((1 << 15) | (1 << 19) | (1 << 3))
            yield name, w


FOLD = ["vmov r0, r1, d0", "eor r8, r0, r1, ror #7"] + [
    x for k in range(1, 8) for x in (f"vmov r0, r1, d{k}", f"eor r8, r8, r0, ror #{(5 * k) % 31 + 1}",
                                     f"eor r8, r8, r1, ror #{(11 * k) % 31 + 1}")] + [
    x for k in range(16, 24) for x in (f"vmov r0, r1, d{k}", f"eor r8, r8, r0, ror #{(7 * k) % 31 + 1}",
                                       f"eor r8, r8, r1, ror #{(13 * k) % 31 + 1}")] + ["vmrs r9, fpscr"]


def max_program(rng, length, thumb, pool):
    words = [rng.choice(HALVES) | (rng.choice(HALVES) << 16) if rng.random() < 0.5 else
             (rng.choice(SINGLES) if rng.random() < 0.6 else rng.randrange(1 << 32)) for _ in range(64)]
    fpscr = (rng.randrange(4) << 22) | (rng.randrange(2) << 24) | (rng.randrange(2) << 25) | (rng.randrange(2) << 19)
    body, notes = [], []
    for _ in range(length):
        name, w = next(pool)
        body.append(f"    .inst{'.w' if thumb else ''} 0x{w:08x}")
        body += ["    " + x for x in FOLD]
        notes.append((name, w))
    src = ["    .syntax unified", "    .text", "    .arm", "    .global _start", "_start:",
           "    mrc p15, 0, r0, c1, c0, 2", "    orr r0, r0, #0xf00000", "    mcr p15, 0, r0, c1, c0, 2",
           "    isb", "    mov r0, #0x40000000", "    vmsr fpexc, r0",
           # An UNDEFINED fuzz instruction is skipped (its 4 bytes, T32 too).
           "    ldr r0, =vectors", "    mcr p15, 0, r0, c12, c0, 0", "    isb",
           "    ldr r0, =data", "    vldm r0!, {d0-d15}", "    vldm r0, {d16-d31}",
           f"    ldr r1, =0x{fpscr:08x}", "    vmsr fpscr, r1"]
    if thumb:
        src += ["    adr r0, 1f + 1", "    bx r0"]
    else:
        src += ["    b 1f"]
    src += ["    .balign 32", "vectors:", "    b .", "    b undef_h"] + ["    b ."] * 6 + [
        "undef_h:", "    mrs r0, spsr", "    tst r0, #0x20", "    addne lr, lr, #2", "    movs pc, lr", "    .ltorg"]
    if thumb:
        src += ["    .thumb", "    .balign 4"]
    src += ["1:"]
    src += ["body:"] + body + ["    .global fuzz_body_end", "fuzz_body_end:", "    ldr r0, =0x09000000", "    adr r1, msg", "2:  ldrb r2, [r1], #1",
                               "    cmp r2, #0", "    beq 3f", "    strb r2, [r0]", "    b 2b",
                               # QEMU halts in WFI (its log goes quiet: the oracle stops), ladybug stops.
                               "    .global fuzz_end", "3:", "fuzz_end:", "    wfi", "    b 3b",
                               "    .ltorg", "    .balign 4", 'msg: .asciz "DONE 00000000\\n"', "    .balign 8", "data:"]
    src += [f"    .word 0x{v:08x}" for v in words]
    return "\n".join(src) + "\n", notes


def max_build(src, d):
    with open(os.path.join(d, "p.S"), "w") as f:
        f.write(src)
    with open(os.path.join(d, "link.ld"), "w") as f:
        f.write("ENTRY(_start)\nSECTIONS { . = 0x40010000; .text : { *(.text*) } }\n")
    subprocess.run(["clang", "--target=armv8a-none-eabi", "-march=armv8.6-a+fp16+fp16fml+bf16+i8mm+dotprod",
                    "-mfpu=crypto-neon-fp-armv8", "-c", "-o", os.path.join(d, "p.o"), os.path.join(d, "p.S")],
                   check=True, capture_output=True)
    subprocess.run(["ld.lld", "-T", os.path.join(d, "link.ld"), "-o", os.path.join(d, "p.elf"), os.path.join(d, "p.o")],
                   check=True, capture_output=True)
    return os.path.join(d, "p.elf")


def main_max(a):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    rng = random.Random(a.seed)
    pool = max_insns_pool(rng, a.thumb)
    failures = checked = 0
    with tempfile.TemporaryDirectory() as d:
        for prog in range(a.programs):
            src, notes = max_program(rng, a.length, a.thumb, pool)
            elf = max_build(src, d)
            qt, lt = os.path.join(d, "q.trace"), os.path.join(d, "l.trace")
            nm = subprocess.run(["llvm-nm", elf], capture_output=True, text=True).stdout
            end = next(int(l.split()[0], 16) for l in nm.splitlines() if l.endswith(" fuzz_body_end"))
            subprocess.run([sys.executable, ORACLE, "--machine", "virt", "--mem", "256", "--cpu", "max",
                            "--trace-file", qt, "--max-insns", str(400 + 60 * a.length), "--timeout", "60", elf],
                           capture_output=True, timeout=300)
            q = [l for l in open(qt).read().splitlines() if l.startswith("pc=")] if os.path.exists(qt) else []
            # Through the body: up to the first line after it.
            q = q[:next((k + 1 for k, l in enumerate(q) if int(l[3:11], 16) == end), len(q))]
            with open(lt, "w") as f:
                subprocess.run([a.ladybug, "emu", "--machine", MAX_MACHINE, "--trace", "--max-insns", str(len(q)), elf],
                               stdout=subprocess.DEVNULL, stderr=f, timeout=300)
            lb = [l for l in open(lt).read().splitlines() if l.startswith("pc=")]
            lb = lb[:next((k + 1 for k, l in enumerate(lb) if int(l[3:11], 16) == end), len(lb))]
            if not q:
                failures += 1
                print(f"program {prog}: QEMU traced nothing")
                continue
            bad = next((k for k in range(max(len(q), len(lb))) if k >= len(lb) or k >= len(q) or lb[k] != q[k]), None)
            if not q or int(q[-1][3:11], 16) != end:
                failures += 1
                print(f"program {prog}: QEMU's trace did not reach the end ({len(q)} lines)")
                continue
            checked += len(q)
            if bad is not None:
                failures += 1
                if failures <= 10:
                    # The fuzz instruction whose fold showed it: the last one before the line.
                    pc = int(q[bad][3:11], 16)
                    print(f"program {prog}: line {bad} pc={pc:08x} differs")
                    if bad < len(lb):
                        fq = dict(x.split("=") for x in q[bad].split())
                        fl = dict(x.split("=") for x in lb[bad].split())
                        print("  " + ", ".join(f"{k} qemu={v} ladybug={fl.get(k)}" for k, v in fq.items() if fl.get(k) != v))
                    else:
                        print(f"  qemu    {q[bad][:160]}")
                        print("  ladybug (none)")
                    print("  instructions: " + ", ".join(f"{n} {w:08x}" for n, w in notes))
    print(f"{a.programs} programs, {checked} trace lines compared, {failures} programs differing")
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--thumb", action="store_true")
    ap.add_argument("--max", action="store_true", help="QEMU max's AArch32 additions, against QEMU 11")
    a = ap.parse_args()
    if a.max:
        return main_max(a)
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
