#!/usr/bin/env python3
"""Random differential test of the MIPS32 lifter against unicorn.

Programs of random MIPS32r2 integer instructions -- every ALU, shift,
HI/LO, SPECIAL2/SPECIAL3 and trap form capstone names -- run under
`ladybug emu --trace` on a 24Kc and single-stepped in unicorn's MIPS32
from the same random registers, HI and LO; r1-r31, HI and LO are compared
after every instruction, in either byte order. Encodings come from random
words filtered through capstone and unicorn, so nothing depends on a
hand-written list. An instruction that raises an exception (a trap, an
ADD that overflows) must stop ladybug at the same instruction (MIPS-1
stops there; MIPS-2 will take it).

--mem: half the instructions are loads and stores (every size, the
signed loads, LWL/LWR/SWL/SWR, LL/SC) through $gp, which is pointed at a
scratch buffer again before each one; offsets keep to the access's
alignment (a misaligned one is an Address Error in both).

--branch: straight-line code is no test of delay slots, so programs get
forward branches and jumps (conditional, likely, linking, J/JAL, JR/JALR
through $t9) with a random ALU instruction in each delay slot and a few
skipped over. Unicorn steps a branch and its slot as one, so these are
compared once, at the end.

Usage: tools/mips_fuzz_diff.py [--programs N] [--length L] [--seed S]
                               [--endian eb|el|both] [--mem] [--branch]
Exit status is nonzero on any difference.
"""
import argparse, json, os, random, re, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_BIG_ENDIAN, CS_MODE_LITTLE_ENDIAN
from unicorn import Uc, UcError, UC_HOOK_CODE, UC_ARCH_MIPS, UC_MODE_MIPS32, UC_MODE_BIG_ENDIAN, UC_MODE_LITTLE_ENDIAN
import unicorn.mips_const as MC

ALU = set("""
add addu addi addiu sub subu and andi or ori xor xori nor lui slt slti sltu sltiu
sll srl sra sllv srlv srav rotr rotrv movz movn mult multu div divu mfhi mflo mthi mtlo
mul madd maddu msub msubu clz clo ext ins wsbh seb seh
teq tne tge tgeu tlt tltu teqi tnei tgei tgeiu tlti tltiu
nop move negu neg not
""".split())
# What can raise an exception: kept out of delay slots and --branch runs.
TRAPPING = set("add addi sub neg teq tne tge tgeu tlt tltu teqi tnei tgei tgeiu tlti tltiu".split())
LDST = {"lb": 1, "lbu": 1, "lh": 2, "lhu": 2, "lw": 4, "sb": 1, "sh": 2, "sw": 4,
        "lwl": 1, "lwr": 1, "swl": 1, "swr": 1, "ll": 4, "sc": 4}

LOAD = 0x80001000          # the program, at physical 0x1000
SCRATCH = 0x80008000       # $gp's buffer, physical 0x8000
GP = 28
BREAK = 0x0000000d


class Target:
    def __init__(self, endian):
        self.endian = endian
        self.fmt = ">" if endian == "eb" else "<"
        self.md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | (CS_MODE_BIG_ENDIAN if endian == "eb" else CS_MODE_LITTLE_ENDIAN))
        self.mode = UC_MODE_MIPS32 | (UC_MODE_BIG_ENDIAN if endian == "eb" else UC_MODE_LITTLE_ENDIAN)
        self.probe = self.uc()

    def uc(self):
        u = Uc(UC_ARCH_MIPS, self.mode)
        u.mem_map(0, 0x10000)
        return u

    def word(self, w):
        return struct.pack(self.fmt + "I", w)

    def dis(self, w):
        ins = list(self.md.disasm(self.word(w), LOAD, count=1))
        return (ins[0].mnemonic, ins[0].op_str) if ins else None

    def accepts(self, w, gp=False, exc_ok=True):
        """Does unicorn run `w` (from zeroed registers, $gp at the scratch
        buffer) without an error -- other than an exception it raises,
        with `exc_ok`?"""
        u = self.probe
        u.mem_write(0x100, self.word(w) + self.word(0))
        u.ctl_remove_cache(0x80000100, 0x80000108)
        for r in range(1, 32):
            u.reg_write(MC.UC_MIPS_REG_0 + r, SCRATCH if gp and r == GP else 0)
        try:
            u.emu_start(0x80000100, 0x80000104, count=1)
            return True
        except UcError as e:
            return exc_ok and "EXCEPTION" in str(e).upper()


def li(t, r, v):
    """lui r, hi; ori r, r, lo."""
    return [0x3C000000 | (r << 16) | (v >> 16), 0x34000000 | (r << 21) | (r << 16) | (v & 0xFFFF)]


def random_alu(t, rng, safe=False):
    while True:
        w = rng.randrange(1 << 32)
        op = rng.choice([0, 0, 0, 1, 8, 9, 10, 11, 12, 13, 14, 15, 28, 31])
        w = (w & 0x03FFFFFF) | (op << 26)
        if op == 0:
            w = (w & ~0x3F) | rng.choice([0, 2, 3, 4, 6, 7, 10, 11, 16, 17, 18, 19, 24, 25, 26, 27,
                                           32, 33, 34, 35, 36, 37, 38, 39, 42, 43, 48, 49, 50, 51, 52, 54])
        d = t.dis(w)
        if not d or d[0] not in ALU:
            continue
        # Most traps fire on random registers and end the program: rarely.
        if d[0] in TRAPPING and (safe or rng.random() < 0.9):
            continue
        if not t.accepts(w, exc_ok=not safe):
            continue
        return [w], f"{d[0]} {d[1]}"


def random_mem(t, rng):
    while True:
        w = rng.randrange(1 << 32)
        op = rng.choice([32, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 46, 48, 56])
        w = (w & 0x001FFFFF) | (op << 26) | (GP << 21)
        off = w & 0xFFFF
        off = off - 0x10000 if off & 0x8000 else off
        if abs(off) >= 0x800:
            w = (w & ~0xFFFF) | (rng.randrange(-0x800, 0x800) & 0xFFFF)
        d = t.dis(w)
        if not d or d[0] not in LDST:
            continue
        o = w & 0xFFFF
        if (o - 0x10000 if o & 0x8000 else o) % LDST[d[0]]:
            continue
        if not t.accepts(w, gp=True):
            continue
        return li(t, GP, SCRATCH) + [w], f"{d[0]} {d[1]}"


def build_straight(t, rng, length, mem):
    body, notes = [], []
    for _ in range(length):
        ws, note = random_mem(t, rng) if mem and rng.random() < 0.5 else random_alu(t, rng)
        for k, w in enumerate(ws):
            body.append(w)
            notes.append(note if k == len(ws) - 1 else "li $gp, scratch")
    return body, notes


def build_branchy(t, rng, length, body_at):
    """Forward branches with random delay slots. Each branch's target is a
    later instruction (never a delay slot's place before the branch), so
    every program ends at the final break."""
    body, notes = [], []
    while len(body) < length:
        if rng.random() < 0.35:
            skip = rng.randrange(0, 3)
            at = body_at + 4 * len(body)
            kind = rng.choice(["beq", "bne", "blez", "bgtz", "bltz", "bgez", "beql", "bnel",
                               "blezl", "bgtzl", "bltzl", "bgezl", "bltzal", "bgezal",
                               "bltzall", "bgezall", "j", "jal", "jr", "jalr"])
            rs, rt = rng.randrange(31), rng.randrange(32)   # not $ra: a linking branch reading it is UNPREDICTABLE
            pre = []
            if kind in ("jr", "jalr"):
                # $t9 = the target, which the slot may then change.
                pre = li(t, 25, at + 8 + 4 * (2 + skip) + 4 * 0)
                at += 8
            target = at + 8 + 4 * skip
            off = ((target - at - 4) >> 2) & 0xFFFF
            ri = {"bltz": 0, "bgez": 1, "bltzl": 2, "bgezl": 3, "bltzal": 16, "bgezal": 17,
                  "bltzall": 18, "bgezall": 19}
            ops = {"beq": 4, "bne": 5, "blez": 6, "bgtz": 7, "beql": 20, "bnel": 21, "blezl": 22, "bgtzl": 23}
            if kind in ops:
                w = (ops[kind] << 26) | (rs << 21) | ((0 if kind in ("blez", "bgtz", "blezl", "bgtzl") else rt) << 16) | off
            elif kind in ri:
                w = (1 << 26) | (rs << 21) | (ri[kind] << 16) | off
            elif kind in ("j", "jal"):
                w = ((2 if kind == "j" else 3) << 26) | ((target >> 2) & 0x3FFFFFF)
            elif kind == "jr":
                w = (25 << 21) | 8
            else:
                rd = rng.choice([31, rng.randrange(1, 32)])
                while rd == 25:
                    rd = rng.randrange(1, 32)
                w = (25 << 21) | (rd << 11) | 9
            slot, snote = random_alu(t, rng, safe=True)
            for x in pre:
                body.append(x)
                notes.append("li $t9, target")
            body.append(w)
            notes.append(kind)
            body += slot
            notes.append("slot: " + snote)
            for _ in range(skip):
                ws, n = random_alu(t, rng, safe=True)
                body += ws
                notes.append("skipped?: " + n)
        else:
            ws, n = random_alu(t, rng, safe=True)
            body += ws
            notes.append(n)
    return body, notes


def program(t, rng, args):
    edge = [0, 1, 2, 31, 32, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0x80000001,
            0xFFFFFFFE, 0xFFFFFFFF]
    regs = [0] + [rng.randrange(1 << 32) if rng.random() < 0.6 else rng.choice(edge) for _ in range(31)]
    hi, lo = rng.randrange(1 << 32), rng.randrange(1 << 32)
    pre = li(t, 1, hi) + [0x00200011] + li(t, 1, lo) + [0x00200013]   # mthi, mtlo $1
    for r in range(1, 32):
        pre += li(t, r, regs[r])
    body_at = LOAD + 4 * len(pre)
    if args.branch:
        body, notes = build_branchy(t, rng, args.length, body_at)
    else:
        body, notes = build_straight(t, rng, args.length, args.mem)
    code = pre + body + [BREAK, 0]
    return code, body_at, notes


def elf(t, code):
    """An ELF32 with the program at LOAD and the scratch pattern at SCRATCH,
    one segment over both."""
    seg = bytearray(SCRATCH - LOAD + 0x1000)
    blob = b"".join(t.word(w) for w in code)
    assert len(blob) < 0x7000 - 0x1000, "program too long for the scratch layout"
    seg[:len(blob)] = blob
    s = SCRATCH - LOAD
    seg[s - 0x800:s + 0x800] = bytes((i * 37 + 11) & 0xFF for i in range(0x1000))
    f = t.fmt
    ehdr = struct.pack(f + "16sHHIIIIIHHHHHH",
                       b"\x7fELF\x01" + (b"\x02" if t.endian == "eb" else b"\x01") + b"\x01" + b"\0" * 9,
                       2, 8, 1, LOAD, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    phdr = struct.pack(f + "IIIIIIII", 1, 0x1000, LOAD, LOAD, len(seg), len(seg), 7, 0x1000)
    return ehdr + phdr + b"\0" * (0x1000 - 52 - 32) + bytes(seg), bytes(seg)


REGS = [f"r{i}" for i in range(1, 32)] + ["hi", "lo"]


def uc_state(u):
    st = {f"r{i}": u.reg_read(MC.UC_MIPS_REG_0 + i) & 0xFFFFFFFF for i in range(1, 32)}
    st["hi"] = u.reg_read(MC.UC_MIPS_REG_HI) & 0xFFFFFFFF
    st["lo"] = u.reg_read(MC.UC_MIPS_REG_LO) & 0xFFFFFFFF
    return st


def parse(line):
    return {k: int(v, 16) for k, v in re.findall(r"(\w+)=([0-9a-f]+)", line)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--endian", default="both", choices=["eb", "el", "both"])
    ap.add_argument("--mem", action="store_true")
    ap.add_argument("--branch", action="store_true")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    failures = checked = traps = 0
    endians = ["eb", "el"] if a.endian == "both" else [a.endian]
    targets = {e: Target(e) for e in endians}
    with tempfile.TemporaryDirectory() as d:
        mpaths = {}
        for e in endians:
            mpaths[e] = os.path.join(d, f"m-{e}.json")
            json.dump({"name": "mips-fuzz", "arch": "mips32r2" if e == "eb" else "mips32r2el", "cpu": "24kc",
                       "memory": [{"name": "ram", "kind": "ram", "base": 0, "size": "64K"}],
                       "flash": "ram", "unmapped": "log"}, open(mpaths[e], "w"))
        path = os.path.join(d, "fw.elf")
        for prog in range(a.programs):
            e = endians[prog % len(endians)]
            t = targets[e]
            code, body_at, notes = program(t, rng, a)
            img, seg = elf(t, code)
            open(path, "wb").write(img)
            lb = subprocess.run([a.ladybug, "emu", "--machine", mpaths[e], "--trace", "--stop-on-fault", "--max-insns", "100000", path],
                                capture_output=True, text=True)
            lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            stop = next((l for l in reversed(lb.stderr.splitlines()) if l.startswith("stop:")), "")
            brk_at = LOAD + 4 * (len(code) - 2)
            u = t.uc()
            u.mem_write(LOAD & 0x1FFFFFFF, seg)
            u.emu_start(LOAD, body_at)
            if a.branch:
                # Unicorn misses an `until` that a branch lands on: a hook
                # stops it at the break instead.
                u.hook_add(UC_HOOK_CODE, lambda uc, addr, size, data: uc.emu_stop(), begin=brk_at, end=brk_at)
                try:
                    u.emu_start(body_at, 0x80008000)
                except UcError as err:
                    failures += 1
                    print(f"[{e}] program {prog}: unicorn stopped: {err}")
                    continue
                if f"bkpt 0x00 at pc=0x{brk_at:08x}" not in stop:
                    failures += 1
                    print(f"[{e}] program {prog}: ladybug did not reach the final break: {stop}")
                    continue
                want, got = uc_state(u), parse(lines[-1])
                checked += 1
                diff = [f"{r} ladybug={got[r]:08x} unicorn={want[r]:08x}" for r in REGS if got[r] != want[r]]
                if diff:
                    failures += 1
                    if failures <= 10:
                        print(f"[{e}] program {prog} differs at the end: " + ", ".join(diff))
                        for n, w in zip(notes, code[(body_at - LOAD) // 4:]):
                            print(f"      {w:08x}  {n}")
                continue
            after = {}
            for line in lines:
                after[int(line[3:11], 16)] = parse(line)
            pc = body_at
            for i, note in enumerate(notes):
                try:
                    u.emu_start(pc, pc + 4, count=1)
                except UcError as err:
                    if "EXCEPTION" not in str(err).upper():
                        raise
                    traps += 1
                    if f"at pc=0x{pc:08x}" not in stop or pc in after:
                        failures += 1
                        print(f"[{e}] program {prog}: unicorn raised an exception at {note!r} (0x{pc:x}), ladybug: {stop}")
                    break
                got = after.get(pc)
                if got is None:
                    failures += 1
                    print(f"[{e}] program {prog}: unicorn ran {note!r} at 0x{pc:x}, ladybug never did ({stop})")
                    break
                checked += 1
                want = uc_state(u)
                diff = [f"{r} ladybug={got[r]:08x} unicorn={want[r]:08x}" for r in REGS if got[r] != want[r]]
                if diff:
                    failures += 1
                    if failures <= 10:
                        print(f"[{e}] program {prog}, after {note!r} at 0x{pc:x}: " + ", ".join(diff))
                    break
                pc += 4
    what = "programs compared at the end" if a.branch else "instructions compared"
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.programs} programs ({'+'.join(endians)}), {checked} {what}, {traps} exceptions agreed, "
          f"{failures} programs differing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
