#!/usr/bin/env python3
"""Random differential test of the RISC-V lifter against unicorn.

Programs of random RV32IM instructions -- every OP, OP-IMM, LUI and AUIPC
form capstone names -- run under `ladybug emu --trace` on the rv32 hart
and single-stepped in unicorn's RISCV32 from the same random registers;
x1-x31 are compared after every instruction. Encodings come from random
words filtered through capstone and unicorn, so nothing depends on a
hand-written list (RV32IM cannot trap, so every one runs).

--mem: half the instructions are loads and stores (every size, the
signed loads, misaligned offsets included -- the virt hart performs
them), LR/SC and the AMOs, through gp, which is pointed at a scratch
buffer again before each one (offset 0 and aligned for the A extension).

--rvc: the instructions are compressed (Zca): random halfwords through
the same filters (less the shifts by 32-63, which unicorn's older QEMU
runs and QEMU 11 makes illegal), the CL/CS forms with s0 and the CI/CSS ones with sp
pointed at the scratch buffer first (with --mem; without it, ALU forms
only).

--branch: straight-line code is no test of control flow, so programs get
forward branches and jumps (BEQ..BGEU, JAL, JALR through t6, and with
--rvc C.BEQZ, C.BNEZ, C.J, C.JAL, C.JR, C.JALR) over random ALU
instructions, compared once, at the end.

--xlen 64 (PLAN.md M20, RV64): the rv64 hart against unicorn's RISCV64,
with RV64's own forms in each mode (the W instructions and six-bit shifts;
LD, LWU, SD and the .D atomics; C.ADDIW, C.ADDW, C.SUBW, C.LD, C.SD,
C.LDSP, C.SDSP -- and no C.JAL), 64-bit random registers, and the program
at 0x40001000 (below 2 GiB, so LUI reaches it).

Usage: tools/riscv_fuzz_diff.py [--programs N] [--length L] [--seed S]
                                [--mem] [--rvc] [--branch] [--xlen 32|64]
Exit status is nonzero on any difference.
"""
import argparse, json, os, random, re, struct, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_RISCV, CS_MODE_RISCV32, CS_MODE_RISCV64, CS_MODE_RISCVC
from unicorn import Uc, UcError, UC_HOOK_CODE, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_MODE_RISCV64
import unicorn.riscv_const as RC

ALU = set("""
add sub sll slt sltu xor srl sra or and addi slti sltiu xori ori andi slli srli srai
lui auipc mul mulh mulhsu mulhu div divu rem remu
nop mv not neg seqz snez sltz sgtz li
""".split())
LDST = {"lb": 1, "lbu": 1, "lh": 2, "lhu": 2, "lw": 4, "sb": 1, "sh": 2, "sw": 4}
AMO = {"lr.w", "sc.w", "amoswap.w", "amoadd.w", "amoxor.w", "amoand.w", "amoor.w",
       "amomin.w", "amomax.w", "amominu.w", "amomaxu.w"}
C_ALU = set("""
c.addi c.li c.lui c.srli c.srai c.andi c.sub c.xor c.or c.and c.slli c.mv c.add c.nop
c.addi4spn c.addi16sp
""".split())
C_MEM = {"c.lw", "c.sw", "c.lwsp", "c.swsp"}
# RV64's (`--xlen 64` adds them).
ALU64 = set("""
addw subw sllw srlw sraw addiw slliw srliw sraiw mulw divw divuw remw remuw sext.w negw
""".split())
LDST64 = {"ld": 8, "lwu": 4, "sd": 8}
AMO64 = {n[:-2] + ".d" for n in AMO}
C_ALU64 = {"c.addiw", "c.addw", "c.subw"}
C_MEM64 = {"c.ld", "c.sd", "c.ldsp", "c.sdsp"}

XLEN = 32
BASE = 0x80000000
LOAD = 0x80001000
SCRATCH = 0x80008000


def set_xlen(x):
    global XLEN, BASE, LOAD, SCRATCH
    XLEN = x
    if x == 64:
        BASE, LOAD, SCRATCH = 0x40000000, 0x40001000, 0x40008000
        ALU.update(ALU64)
        LDST.update(LDST64)
        AMO.update(AMO64)
        C_ALU.update(C_ALU64)
        C_MEM.update(C_MEM64)


def mask():
    return (1 << XLEN) - 1
GP, SP, S0, T6 = 3, 2, 8, 31
EBREAK = 0x00100073


class Target:
    def __init__(self):
        self.md = Cs(CS_ARCH_RISCV, (CS_MODE_RISCV64 if XLEN == 64 else CS_MODE_RISCV32) | CS_MODE_RISCVC)
        self.probe = self.uc()

    def uc(self):
        u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV64 if XLEN == 64 else UC_MODE_RISCV32)
        u.mem_map(BASE, 0x10000)
        return u

    def dis(self, b):
        ins = list(self.md.disasm(b, LOAD, count=1))
        return (ins[0].mnemonic, ins[0].op_str, ins[0].size) if ins else None

    def accepts(self, b, base=None):
        """Does unicorn run the instruction `b` (from zeroed registers, gp,
        s0 and sp at the scratch buffer) without an error?"""
        u = self.probe
        at = BASE + 0x100
        u.mem_write(at, b + b"\x01\x00" * 4)
        u.ctl_remove_cache(at, at + 0x10)
        for r in range(1, 32):
            u.reg_write(RC.UC_RISCV_REG_X0 + r, SCRATCH if r in (GP, SP, S0) else 0)
        try:
            u.emu_start(at, at + len(b), count=1)
            return True
        except UcError:
            return False


def li(r, v):
    """lui r, hi; addi r, r, lo -- as 32-bit words (a value LUI reaches)."""
    lo = v & 0xFFF
    hi = ((v + 0x800) >> 12) & 0xFFFFF
    return [hi << 12 | r << 7 | 0x37, (lo << 20) | r << 15 | r << 7 | 0x13]


def li64(r, v):
    """Any 64-bit value: lui/addiw the high word, then three slli/addi
    pairs bring in the low word 11, 11 and 10 bits at a time."""
    hi = (v >> 32) & 0xFFFFFFFF
    ws = li(r, hi)
    ws[1] |= 0x08   # addi -> addiw (0x13 -> 0x1b)
    for sh, bits in ((11, (v >> 21) & 0x7FF), (11, (v >> 10) & 0x7FF), (10, v & 0x3FF)):
        ws += [sh << 20 | r << 15 | 1 << 12 | r << 7 | 0x13, bits << 20 | r << 15 | r << 7 | 0x13]
    return ws


def words(ws):
    return b"".join(struct.pack("<I", w) for w in ws)


def random_alu(t, rng):
    while True:
        w = rng.randrange(1 << 32)
        ops = [0x33, 0x33, 0x13, 0x13, 0x37, 0x17]
        if XLEN == 64:
            ops += [0x3B, 0x3B, 0x1B, 0x1B]
        op = rng.choice(ops)
        w = (w & ~0x7F) | op
        if op in (0x33, 0x3B):
            w = (w & 0x01FFFFFF) | (rng.choice([0, 0, 0x20, 1]) << 25)
        if op in (0x13, 0x1B) and (w >> 12) & 7 in (1, 5):
            if XLEN == 64 and op == 0x13:
                w = (w & 0x03FFFFFF) | (rng.choice([0, 0x10]) << 26)
            else:
                w = (w & 0x01FFFFFF) | (rng.choice([0, 0x20]) << 25)
        b = struct.pack("<I", w)
        d = t.dis(b)
        if not d or d[0] not in ALU or d[2] != 4:
            continue
        if not t.accepts(b):
            continue
        return [b], f"{d[0]} {d[1]}"


def random_mem(t, rng):
    while True:
        if rng.random() < 0.3:
            # The A extension: gp the address, aligned.
            f5 = rng.choice([2, 3, 1, 0, 4, 12, 8, 16, 20, 24, 28])
            rs2 = 0 if f5 == 2 else rng.randrange(32)
            f3 = rng.choice([2, 3]) if XLEN == 64 else 2
            w = f5 << 27 | rng.randrange(4) << 25 | rs2 << 20 | GP << 15 | f3 << 12 | rng.randrange(32) << 7 | 0x2F
            names = AMO
        else:
            w = rng.randrange(1 << 32)
            st = rng.random() < 0.5
            w = (w & ~0x7F) | (0x23 if st else 0x03)
            w = (w & ~(0x1F << 15)) | GP << 15
            names = LDST
        b = struct.pack("<I", w)
        d = t.dis(b)
        if not d or d[0] not in names:
            continue
        if not t.accepts(b):
            continue
        return [words(li(GP, SCRATCH)), b], f"{d[0]} {d[1]}"


def random_c(t, rng, mem):
    """A compressed instruction; CL/CS forms with s0 (and the CI/CSS
    stack forms with sp) re-pointed at the scratch buffer."""
    while True:
        h = rng.randrange(1 << 16)
        if h & 3 == 3:
            continue
        b = struct.pack("<H", h)
        d = t.dis(b)
        if not d or d[2] != 2:
            continue
        name = d[0] if d[0].startswith("c.") else "c." + d[0]
        if name in C_MEM and mem:
            q, f3 = h & 3, h >> 13
            if q == 0:
                h = (h & ~(7 << 7)) | (S0 - 8) << 7   # base s0
                b = struct.pack("<H", h)
                d = t.dis(b)
                pre = li(S0, SCRATCH)
            else:
                pre = li(SP, SCRATCH)
            if not t.accepts(b):
                continue
            return [words(pre), b], f"{d[0]} {d[1]}"
        if name not in C_ALU:
            continue
        # Unicorn's (older) QEMU runs RV32's compressed shifts by 32-63;
        # QEMU 11, and so ladybug, makes them illegal.
        if XLEN == 32 and name in ("c.slli", "c.srli", "c.srai") and h & 0x1000:
            continue
        if not t.accepts(b):
            continue
        return [b], f"{d[0]} {d[1]}"


def build_straight(t, rng, length, mem, rvc):
    body, notes = [], []
    for _ in range(length):
        if rvc:
            bs, note = random_c(t, rng, mem)
        elif mem and rng.random() < 0.5:
            bs, note = random_mem(t, rng)
        else:
            bs, note = random_alu(t, rng)
        for k, b in enumerate(bs):
            body.append(b)
            notes.append(note if k == len(bs) - 1 else "li base, scratch")
    return body, notes


def enc_b(f3, rs1, rs2, off):
    return ((off >> 12) & 1) << 31 | ((off >> 5) & 0x3F) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | \
        ((off >> 1) & 0xF) << 8 | ((off >> 11) & 1) << 7 | 0x63


def enc_j(rd, off):
    return ((off >> 20) & 1) << 31 | ((off >> 1) & 0x3FF) << 21 | ((off >> 11) & 1) << 20 | \
        ((off >> 12) & 0xFF) << 12 | rd << 7 | 0x6F


def enc_cj(f3, off):
    v = ((off >> 11) & 1) << 12 | ((off >> 4) & 1) << 11 | ((off >> 8) & 3) << 9 | ((off >> 10) & 1) << 8 | \
        ((off >> 6) & 1) << 7 | ((off >> 7) & 1) << 6 | ((off >> 1) & 7) << 3 | ((off >> 5) & 1) << 2
    return f3 << 13 | v | 1


def enc_cb(f3, rs1p, off):
    v = ((off >> 8) & 1) << 12 | ((off >> 3) & 3) << 10 | ((off >> 6) & 3) << 5 | ((off >> 1) & 3) << 3 | \
        ((off >> 5) & 1) << 2
    return f3 << 13 | v | rs1p << 7 | 1


def build_branchy(t, rng, length, body_at, rvc):
    """Forward branches and jumps over random ALU instructions; every
    target is later, so each program ends at the final EBREAK."""
    body, notes = [], []
    at = body_at

    def filler():
        return random_c(t, rng, False) if rvc and rng.random() < 0.5 else random_alu(t, rng)

    while len(body) < length:
        if rng.random() < 0.35:
            skipped = [filler() for _ in range(rng.randrange(0, 3))]
            skip_len = sum(len(b) for bs, _ in skipped for b in bs)
            kinds = ["beq", "bne", "blt", "bge", "bltu", "bgeu", "jal", "jalr"]
            if rvc:
                kinds += ["c.beqz", "c.bnez", "c.j", "c.jr", "c.jalr"] + (["c.jal"] if XLEN == 32 else [])
            kind = rng.choice(kinds)
            pre = b""
            if kind in ("jalr", "c.jr", "c.jalr"):
                pre = words(li(T6, 0))   # patched below, once the length is known
            size = 2 if kind.startswith("c.") else 4
            br_at = at + len(pre)
            target = br_at + size + skip_len
            off = target - br_at
            if kind in ("jalr", "c.jr", "c.jalr"):
                pre = words(li(T6, target))
            rs1, rs2 = rng.randrange(1, 32), rng.randrange(32)
            if kind in ("beq", "bne", "blt", "bge", "bltu", "bgeu"):
                f3 = {"beq": 0, "bne": 1, "blt": 4, "bge": 5, "bltu": 6, "bgeu": 7}[kind]
                b = struct.pack("<I", enc_b(f3, rs1, rs2, off))
            elif kind == "jal":
                b = struct.pack("<I", enc_j(rng.choice([1, rng.randrange(32)]), off))
            elif kind == "jalr":
                rd = rng.choice([0, 1, rng.randrange(32)])
                b = struct.pack("<I", rd << 7 | T6 << 15 | 0x67)
            elif kind in ("c.beqz", "c.bnez"):
                b = struct.pack("<H", enc_cb(6 if kind == "c.beqz" else 7, rng.randrange(8), off))
            elif kind in ("c.j", "c.jal"):
                b = struct.pack("<H", enc_cj(5 if kind == "c.j" else 1, off))
            elif kind == "c.jr":
                b = struct.pack("<H", 0x8002 | T6 << 7)
            else:
                b = struct.pack("<H", 0x9002 | T6 << 7)
            if pre:
                body.append(pre)
                notes.append("li t6, target")
            body.append(b)
            notes.append(kind)
            for bs, n in skipped:
                body += bs
                notes += ["skipped?: " + n] * len(bs)
            at = target
        else:
            bs, n = filler()
            body += bs
            notes += [n] * len(bs)
            at += sum(len(x) for x in bs)
    return body, notes


def program(t, rng, args):
    edge = [0, 1, 2, 31, 32, 0x7FF, 0x800, 0xFFF, 0x7FFFFFFF, 0x80000000, 0x80000001,
            0xFFFFF800, 0xFFFFFFFE, 0xFFFFFFFF]
    if XLEN == 64:
        edge += [63, 64, 0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFF80000000,
                 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFF7FFFFFFF]
        regs = [0] + [rng.randrange(1 << 64) if rng.random() < 0.3 else
                      rng.randrange(1 << 32) if rng.random() < 0.3 else rng.choice(edge) for _ in range(31)]
        pre = b"".join(words(li64(r, regs[r])) for r in range(1, 32))
    else:
        regs = [0] + [rng.randrange(1 << 32) if rng.random() < 0.6 else rng.choice(edge) for _ in range(31)]
        pre = b"".join(words(li(r, regs[r])) for r in range(1, 32))
    body_at = LOAD + len(pre)
    if args.branch:
        body, notes = build_branchy(t, rng, args.length, body_at, args.rvc)
    else:
        body, notes = build_straight(t, rng, args.length, args.mem, args.rvc)
    return pre, body, notes, body_at


def elf(code):
    """An ELF32 with the program at LOAD and the scratch pattern at
    SCRATCH, one segment over both."""
    seg = bytearray(SCRATCH - LOAD + 0x1000)
    assert len(code) < 0x7000 - 0x1000, "program too long for the scratch layout"
    seg[:len(code)] = code
    s = SCRATCH - LOAD
    seg[s - 0x800:s + 0x800] = bytes((i * 37 + 11) & 0xFF for i in range(0x1000))
    if XLEN == 64:
        ehdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9,
                           2, 243, 1, LOAD, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        phdr = struct.pack("<IIQQQQQQ", 1, 7, 0x1000, LOAD, LOAD, len(seg), len(seg), 0x1000)
    else:
        ehdr = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01" + b"\0" * 9,
                           2, 243, 1, LOAD, 52, 0, 0, 52, 32, 1, 0, 0, 0)
        phdr = struct.pack("<IIIIIIII", 1, 0x1000, LOAD, LOAD, len(seg), len(seg), 7, 0x1000)
    return ehdr + phdr + b"\0" * (0x1000 - len(ehdr) - len(phdr)) + bytes(seg), bytes(seg)


REGS = [f"x{i}" for i in range(1, 32)]


def uc_state(u):
    return {f"x{i}": u.reg_read(RC.UC_RISCV_REG_X0 + i) & mask() for i in range(1, 32)}


def parse(line):
    return {k: int(v, 16) for k, v in re.findall(r"(\w+)=([0-9a-f]+)", line)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mem", action="store_true")
    ap.add_argument("--rvc", action="store_true")
    ap.add_argument("--branch", action="store_true")
    ap.add_argument("--xlen", type=int, choices=(32, 64), default=32)
    a = ap.parse_args()
    set_xlen(a.xlen)
    rng = random.Random(a.seed)
    failures = checked = 0
    t = Target()
    with tempfile.TemporaryDirectory() as d:
        mpath = os.path.join(d, "m.json")
        json.dump({"name": "riscv-fuzz", "arch": f"rv{XLEN}imac", "cpu": f"rv{XLEN}",
                   "memory": [{"name": "ram", "kind": "ram", "base": hex(BASE), "size": "64K"}],
                   "flash": "ram", "unmapped": "log"}, open(mpath, "w"))
        path = os.path.join(d, "fw.elf")
        for prog in range(a.programs):
            pre, body, notes, body_at = program(t, rng, a)
            code = pre + b"".join(body) + struct.pack("<I", EBREAK)
            brk_at = LOAD + len(code) - 4
            img, seg = elf(code)
            open(path, "wb").write(img)
            lb = subprocess.run([a.ladybug, "emu", "--machine", mpath, "--trace", "--stop-on-fault",
                                 "--max-insns", "100000", path], capture_output=True, text=True)
            lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            stop = next((l for l in reversed(lb.stderr.splitlines()) if l.startswith("stop:")), "")
            u = t.uc()
            u.mem_write(LOAD, seg)
            u.emu_start(LOAD, body_at)
            if a.branch:
                u.hook_add(UC_HOOK_CODE, lambda uc, addr, size, data: uc.emu_stop(), begin=brk_at, end=brk_at)
                try:
                    u.emu_start(body_at, brk_at + 4)
                except UcError as err:
                    failures += 1
                    print(f"program {prog}: unicorn stopped: {err}")
                    continue
                if f"at pc=0x{brk_at:0{XLEN // 4}x}" not in stop and f"at pc=0x{brk_at:08x}" not in stop:
                    failures += 1
                    print(f"program {prog}: ladybug did not reach the final ebreak: {stop}")
                    continue
                want, got = uc_state(u), parse(lines[-1])
                checked += 1
                diff = [f"{r} ladybug={got[r]:x} unicorn={want[r]:x}" for r in REGS if got[r] != want[r]]
                if diff:
                    failures += 1
                    if failures <= 10:
                        print(f"program {prog} differs at the end: " + ", ".join(diff))
                        for n, b in zip(notes, body):
                            print(f"      {b.hex():>8}  {n}")
                continue
            after = {}
            for line in lines:
                after[parse(line)["pc"]] = parse(line)
            pc = body_at
            for b, note in zip(body, notes):
                try:
                    u.emu_start(pc, pc + len(b), count=len(b) // 4 if len(b) >= 8 else 1)
                except UcError as err:
                    failures += 1
                    print(f"program {prog}: unicorn failed at {note!r} (0x{pc:x}): {err}")
                    break
                got = after.get(pc)
                if got is None:
                    failures += 1
                    print(f"program {prog}: unicorn ran {note!r} at 0x{pc:x}, ladybug never did ({stop})")
                    break
                # A li is two instructions or more: compare after the last.
                if len(b) >= 8:
                    got = after.get(pc + len(b) - 4, got)
                checked += 1
                want = uc_state(u)
                diff = [f"{r} ladybug={got[r]:x} unicorn={want[r]:x}" for r in REGS if got[r] != want[r]]
                if diff:
                    failures += 1
                    if failures <= 10:
                        print(f"program {prog}, after {note!r} at 0x{pc:x}: " + ", ".join(diff))
                    break
                pc += len(b)
    what = "programs compared at the end" if a.branch else "instructions compared"
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.programs} programs, {checked} {what}, {failures} programs differing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
