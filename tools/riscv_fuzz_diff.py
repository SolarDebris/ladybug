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

--oracle qemu (PLAN.md M24): against the installed QEMU 11 instead, on
the rv32gc/rv64gc hart, with --fp (random F and D: OP-FP, the fused ops,
FLW/FLD/FSW/FSD, every rounding mode static and DYN, FSRMI changing frm,
the registers from edge values -- singles boxed and not) and/or
--bitmanip (Zba, Zbb, Zbc, Zbs, Zicond); every instruction's x1-x31,
fcsr and f0-f31 compared.

--csr (PLAN.md M29 EX-3, --oracle qemu): CSR instructions mixed in --
CSRRS/CSRRC/CSRRSI/CSRRCI on fcsr, fflags, frm, mscratch, mie, mip,
mideleg, sie, sip and sstatus from random registers (zero ones among them:
no write, FS left as it is) with mstatus read back after each; and
mstatus written with random SXL/UXL (RV64), MPRV, MXR, SUM and TW, FS
Initial, Clean or Dirty, MPP M; all in M-mode with MIE clear, so nothing
is taken.

--hyp (PLAN.md M24 RVF-4, --oracle qemu --xlen 64): the hypervisor
extension, on the rv64gch hart against QEMU's rv64 with h=on. Random CSR
instructions on the M, S, H and VS CSRs (and unknown numbers), HLV/HLVX/
HSV through gp, HFENCE/SFENCE, loads and stores, ECALL/EBREAK, and
gadgets that change mode -- MRET to M/HS/U, SRET from HS into VS or VU
with hstatus.SPV, an ECALL back to M -- with satp, vsatp and hgatp only
ever Bare or the identity tables the program carries (Sv39, Sv39x4), and
a trap handler at each of M, HS and VS that keeps what the trap left
(cause, tval, htval/mtval2, htinst/mtinst, status) in registers and
returns past the instruction; x1-x31 compared after every instruction.

--trap (PLAN.md M30 EX-4, --oracle qemu): what a program needs trap
handlers for -- mip's SSIP/STIP/SEIP, mie, mideleg and medeleg written,
MSIP through the ACLINT and MTIP by mtimecmp, MIE/SIE/MPIE set and
cleared, ECALL, EBREAK, illegal words, MRET to M, S or U and SRET to S or
U, PMP open or (sometimes) no rule at all (MRET's access fault) -- with an
M and an S handler that keep cause and tval in registers and clear an
interrupt's enable bit; every instruction's line (handlers included)
compared on the gc hart under -icount shift=3.

Usage: tools/riscv_fuzz_diff.py [--programs N] [--length L] [--seed S]
                                [--mem] [--rvc] [--branch] [--xlen 32|64]
                                [--oracle unicorn|qemu [--fp] [--bitmanip] [--hyp] [--csr] [--trap]]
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


# -- --oracle qemu: F, D and the B parts against QEMU 11 (PLAN.md M24) --------

# Unicorn's QEMU (5.0) has no B extension and older F/D rules (minNum,
# NaN boxing), so these are held to the installed QEMU itself: the
# program runs under tests/firmware/oracle_riscv.py --gc --fpu (the
# rv32gc/rv64gc hart, -d cpu,fpu) and under ladybug on
# machines/riscv(64)-virt-bare-gc.json, and every line -- x1-x31, fcsr,
# f0-f31 -- is compared from the entry on.

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.join(HERE, "..", "tests", "firmware", "oracle_riscv.py")
GC_MACHINE = os.path.join(HERE, "..", "machines", "riscv{}-virt-bare-gc.json")
QBASE = 0x80000000

F32_EDGE = [0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x3fc00000, 0x7f7fffff, 0x00800000,
            0x007fffff, 0x00000001, 0x807fffff, 0x3f7fffff, 0x3f800001, 0x4b000000, 0xcf000000,
            0x4f000000, 0x7f800000, 0xff800000, 0x7fc00000, 0x7f800001, 0xffc12345, 0x5f000000,
            0x3eaaaaab, 0x40490fdb]
F64_EDGE = [0x0000000000000000, 0x8000000000000000, 0x3ff0000000000000, 0xbff0000000000000,
            0x7fefffffffffffff, 0x0010000000000000, 0x000fffffffffffff, 0x0000000000000001,
            0x3fefffffffffffff, 0x3ff0000000000001, 0x4330000000000000, 0xc1e0000000000000,
            0x41e0000000000000, 0x43e0000000000000, 0x7ff0000000000000, 0xfff0000000000000,
            0x7ff8000000000000, 0x7ff0000000000001, 0xfff8123456789abc, 0x41dfffffffc00000,
            0xc3e0000000000001, 0x400921fb54442d18]
FP_F7 = [0, 1, 4, 5, 8, 9, 0xc, 0xd, 0x2c, 0x2d, 0x10, 0x11, 0x14, 0x15, 0x20, 0x21, 0x50, 0x51,
         0x60, 0x61, 0x68, 0x69, 0x70, 0x71, 0x78, 0x79]


def fp_word(rng):
    """A random F/D instruction (no memory): OP-FP and the fused ops, any
    rounding mode QEMU takes (static or DYN), any registers (an integer
    destination never s0, the scratch pointer)."""
    rm = rng.choice([0, 1, 2, 3, 4, 7, 7])
    r = lambda: rng.randrange(32)
    if rng.random() < 0.2:
        op = rng.choice([0x43, 0x47, 0x4b, 0x4f])
        return r() << 27 | rng.randrange(2) << 25 | r() << 20 | r() << 15 | rm << 12 | r() << 7 | op
    # RV32 has no FMV.X.D/FMV.D.X (nor the L conversions, below).
    f7 = rng.choice([f for f in FP_F7 if XLEN == 64 or f not in (0x71, 0x79)] + ([0x71] if XLEN == 32 else []))
    rs2 = rng.randrange(4 if XLEN == 64 else 2) if f7 >> 2 in (0x18, 0x1a) else r()
    if f7 == 0x20:
        rs2 = 1
    if f7 in (0x21, 0x2c, 0x2d, 0x70, 0x71, 0x78, 0x79):
        rs2 = 0
    f3 = rm
    if f7 >> 2 == 0x04:
        f3 = rng.randrange(3)
    elif f7 >> 2 == 0x05:
        f3 = rng.randrange(2)
    elif f7 >> 2 == 0x1c:
        f3 = 1 if XLEN == 32 and f7 == 0x71 else rng.randrange(2)
    elif f7 >> 2 == 0x14:
        f3 = rng.randrange(3)
    elif f7 >> 2 == 0x1e:
        f3 = 0
    rd = r()
    if f7 >> 2 in (0x14, 0x18, 0x1c) and rd == S0:
        rd = 9
    return f7 << 25 | rs2 << 20 | r() << 15 | f3 << 12 | rd << 7 | 0x53


def fp_mem_word(rng):
    """FLW/FLD/FSW/FSD through s0 (the scratch buffer), any offset in it."""
    f3 = rng.choice([2, 3])
    off = rng.randrange(-256, 256) & ~(7 if f3 == 3 else 3)
    off &= 0xfff
    if rng.random() < 0.5:
        return off << 20 | S0 << 15 | f3 << 12 | rng.randrange(32) << 7 | 0x07
    return (off >> 5) << 25 | rng.randrange(32) << 20 | S0 << 15 | f3 << 12 | (off & 31) << 7 | 0x27


B_OP = [(0x10, 2), (0x10, 4), (0x10, 6), (0x20, 7), (0x20, 6), (0x20, 4), (0x05, 4), (0x05, 5), (0x05, 6),
        (0x05, 7), (0x05, 1), (0x05, 2), (0x05, 3), (0x30, 1), (0x30, 5), (0x24, 1), (0x24, 5), (0x34, 1),
        (0x14, 1), (0x07, 5), (0x07, 7)]
B_OP32 = [(0x04, 0), (0x10, 2), (0x10, 4), (0x10, 6), (0x30, 1), (0x30, 5)]


def b_word(rng):
    """A random Zba/Zbb/Zbc/Zbs/Zicond instruction (and the reserved words
    around them: they trap the same on both)."""
    rd, rs1, rs2 = rng.randrange(1, 32), rng.randrange(32), rng.randrange(32)
    if rd == S0:
        rd = 9
    k = rng.random()
    if XLEN == 64 and k < 0.2:
        f7, f3 = rng.choice(B_OP32)
        return f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 0x3b
    if XLEN == 64 and k < 0.3:
        c = rng.randrange(4)
        if c == 0:
            return 0x30 << 25 | rng.randrange(3) << 20 | rs1 << 15 | 1 << 12 | rd << 7 | 0x1b
        if c == 1:
            return 0x30 << 25 | rng.randrange(32) << 20 | rs1 << 15 | 5 << 12 | rd << 7 | 0x1b
        if c == 2:
            return 0x02 << 26 | rng.randrange(64) << 20 | rs1 << 15 | 1 << 12 | rd << 7 | 0x1b
        return 0x04 << 25 | rs1 << 15 | 4 << 12 | rd << 7 | 0x3b   # zext.h
    if k < 0.6:
        f7, f3 = rng.choice(B_OP)
        return f7 << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 0x33
    if k < 0.75:
        imm = rng.choice([0x600, 0x601, 0x602, 0x604, 0x605, 0x287, 0x6b8 if XLEN == 64 else 0x698])
        return imm << 20 | rs1 << 15 | (5 if imm in (0x287, 0x698, 0x6b8) else 1) << 12 | rd << 7 | 0x13
    if not XLEN == 64 and k < 0.8:
        return 0x04 << 25 | rs1 << 15 | 4 << 12 | rd << 7 | 0x33   # zext.h
    sel, f3 = rng.choice([(0x0c, 5), (0x09, 1), (0x09, 5), (0x0d, 1), (0x05, 1)])
    sh = rng.randrange(XLEN)
    return sel << 27 | sh << 20 | rs1 << 15 | f3 << 12 | rd << 7 | 0x13


CSR_RMW = [0x001, 0x002, 0x003, 0x340, 0x304, 0x344, 0x303, 0x104, 0x144, 0x100]


def csr_words(rng):
    """A CSR gadget (a list of words), never writing s0: a CSRRS/CSRRC (or
    the immediate forms) of a CSR from a random register -- a zero one
    writes nothing on QEMU 11 -- then mstatus read into t2; or mstatus
    written with random SXL/UXL, MPRV, MXR, SUM and TW (FS on but not
    always Dirty, MPP M, MIE clear) and read back."""
    rd = rng.choice([0, 6, 7, 9, 18, 19])
    if rng.random() < 0.3:
        v = rng.choice([0x2000, 0x4000, 0x6000]) | 0x1800   # FS on (Initial, Clean or Dirty), MPP M
        for b in (17, 19, 18, 21):   # MPRV, MXR, SUM, TW
            if rng.random() < 0.3:
                v |= 1 << b
        ws = li(28, v)
        if XLEN == 64:
            ws = li64(28, v | rng.randrange(4) << 32 | rng.randrange(4) << 34)
        ws.append(0x300 << 20 | 28 << 15 | 1 << 12 | 0x73)          # csrw mstatus, t3
        ws.append(0x300 << 20 | 2 << 12 | 7 << 7 | 0x73)            # csrr t2, mstatus
        if rng.random() < 0.5:
            # An F CSR set or cleared by a register holding zero.
            ws.append(28 << 7 | 0x13)                                 # li t3, 0
            ws.append(rng.choice([1, 2, 3]) << 20 | 28 << 15 | rng.choice([2, 3]) << 12 | 0x73)
            ws.append(0x300 << 20 | 2 << 12 | 7 << 7 | 0x73)        # csrr t2, mstatus
        return ws
    csr = rng.choice(CSR_RMW)
    f3 = rng.choice([2, 3, 6, 7])
    # Nothing that could turn FP off or make frm a mode QEMU refuses: the
    # F CSRs only cleared, sstatus only set.
    if csr in (0x001, 0x002, 0x003):
        f3 = rng.choice([3, 7])
    elif csr == 0x100:
        f3 = rng.choice([2, 6])
    src = rng.choice([0, 0, rng.randrange(32)]) if f3 >= 6 else rng.randrange(32)
    return [csr << 20 | src << 15 | f3 << 12 | rd << 7 | 0x73,
            0x300 << 20 | 2 << 12 | 7 << 7 | 0x73]                  # csrr t2, mstatus


def auipc_addi(r, delta):
    """r = pc + delta (two words; delta from the auipc)."""
    hi = ((delta + 0x800) >> 12) & 0xFFFFF
    lo = delta & 0xFFF
    return [hi << 12 | r << 7 | 0x17, lo << 20 | r << 15 | r << 7 | 0x13]


def qemu_program(rng, args):
    """The preamble (FS on, frm, every register from an edge table), then
    the random words, then `j .`. Returns the code and how many
    instructions run to the loop."""
    n = args.length
    body = []
    for _ in range(n):
        if args.csr and rng.random() < 0.3:
            body.extend(csr_words(rng))
        elif args.bitmanip and (not args.fp or rng.random() < 0.5):
            body.append(b_word(rng))
        elif rng.random() < 0.12:
            body.append(fp_mem_word(rng))
        elif rng.random() < 0.05:
            body.append(2 << 20 | rng.randrange(5) << 15 | 5 << 12 | rng.randrange(9, 16) << 7 | 0x73)  # fsrmi
        else:
            body.append(fp_word(rng))
    # The data: 32 F values (singles boxed, sometimes not), 31 X values.
    fvals = []
    for i in range(32):
        c = rng.random()
        if c < 0.45:
            fvals.append(0xFFFFFFFF00000000 | rng.choice(F32_EDGE))
        elif c < 0.9:
            fvals.append(rng.choice(F64_EDGE))
        elif c < 0.95:
            fvals.append(rng.choice(F32_EDGE))   # not boxed
        else:
            fvals.append(rng.randrange(1 << 64))
    edge = [0, 1, 2, 3, 7, 31, 32, 63, 64, 0x7F, 0x80, 0xFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000,
            0xFFFFFFFF, 0x12345678, 0xDEADBEEF]
    if XLEN == 64:
        edge += [0x100000000, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF,
                 0x0123456789ABCDEF, 0xFFFFFFFF80000000, 0x00000000FFFFFFFF]
    xvals = [rng.randrange(1 << XLEN) if rng.random() < 0.3 else rng.choice(edge) & mask() for _ in range(31)]
    # Preamble: FS Dirty; fcsr; t0 at the data; the F and X registers.
    pre = [6 << 12 | 5 << 7 | 0x37,                        # lui t0, 6 (0x6000)
           0x300 << 20 | 5 << 15 | 2 << 12 | 0x73,          # csrs mstatus, t0
           2 << 20 | rng.randrange(5) << 15 | 5 << 12 | 0x73]  # csrwi frm, rm
    lw = 3 if XLEN == 64 else 2   # ld / lw
    xb = XLEN // 8
    n_pre = len(pre) + 2 + 32 + 31 + 2 + 2
    code_words = n_pre + len(body) + 1
    data = code_words * 4
    data = (data + 7) & ~7
    words = list(pre)
    words += auipc_addi(5, data - 4 * len(words))   # t0 = data
    for i in range(32):
        words.append((8 * i) << 20 | 5 << 15 | 3 << 12 | i << 7 | 0x07)   # fld fi, 8i(t0)
    for r in range(1, 32):
        if r == 5:
            continue
        words.append((256 + xb * (r - 1)) << 20 | 5 << 15 | lw << 12 | r << 7 | 0x03)
    words += auipc_addi(S0, data + 512 - 4 * len(words))   # s0 = the scratch buffer
    words.append((256 + xb * 4) << 20 | 5 << 15 | lw << 12 | 5 << 7 | 0x03)   # t0 last
    words.append(0x13)   # nop
    assert len(words) <= n_pre, (len(words), n_pre)
    while len(words) < n_pre:
        words.append(0x13)
    words += body
    words.append(0x6F)   # j .
    code = b"".join(struct.pack("<I", w) for w in words)
    code += b"\0" * (data - len(code))
    code += b"".join(struct.pack("<Q", v) for v in fvals)
    code += b"".join(struct.pack("<Q" if XLEN == 64 else "<I", v) for v in xvals)
    code += b"\0" * (data + 512 - len(code))
    code += bytes((i * 37 + 11) & 0xFF for i in range(512))
    return code, n_pre, body


def qemu_elf(code):
    if XLEN == 64:
        ehdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01" + b"\0" * 9,
                           2, 243, 1, QBASE, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        phdr = struct.pack("<IIQQQQQQ", 1, 7, 0x1000, QBASE, QBASE, len(code), len(code), 0x1000)
    else:
        ehdr = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01" + b"\0" * 9,
                           2, 243, 1, QBASE, 52, 0, 0, 52, 32, 1, 0, 0, 0)
        phdr = struct.pack("<IIIIIIII", 1, 0x1000, QBASE, QBASE, len(code), len(code), 7, 0x1000)
    return ehdr + phdr + b"\0" * (0x1000 - len(ehdr) - len(phdr)) + code


# -- --hyp: the H extension against QEMU 11 (PLAN.md M24 RVF-4) --------------

H_MACHINE = os.path.join(HERE, "..", "machines", "riscv64-virt-bare-h.json")
# The image: code to 0x7000, the handlers at 0x7000 (M), 0x7100 (HS) and
# 0x7200 (VS); the G stage's Sv39x4 root at 0x8000 (16 KiB) with a table
# of 2M pages at 0xc000 and of the first one's 4K pages at 0xd000; the
# guest's Sv39 roots (S pages at 0xe000, U pages at 0xf000) through 4K
# tables (0x11000-0x14000) for the same first 2M; HS's (a gigapage) at
# 0x10000. Data pages at 0x18000-0x1ffff, each with something to say: G
# read-only (0x19000), G nothing (0x1a000), VS nothing (0x1b000), VS A and
# D clear (0x1c000), G without U (0x1d000), G execute-only (0x1e000), G A
# and D clear (0x1f000); gp, tp and s0 point across two of them each.
H_SIZE = 0x20000
H_HANDLERS = 0x7000
H_BASES = {3: 0x19000, 4: 0x1b000, 8: 0x1d000}
# Registers random instructions leave alone: gp, tp, s0 (the bases), s1
# (the gadgets' temporary), s2-s7 (what a handler keeps), s8-s11 (the
# vsatp, hgatp and satp values a program may write).
H_RESERVED = {3, 4, 8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27}
H_FREE = [r for r in range(1, 32) if r not in H_RESERVED]
# CSRs: (number, written with any value?). satp, vsatp and hgatp are
# written from s8-s11 only (None); the trap vectors never (False).
H_CSRS = [(0x300, True), (0x301, True), (0x302, True), (0x303, True), (0x304, True), (0x344, True),
          (0x340, True), (0x341, True), (0x342, True), (0x343, True), (0x34a, True), (0x34b, True),
          (0x306, True), (0x30a, True), (0x320, True), (0x305, False),
          (0x100, True), (0x104, True), (0x144, True), (0x140, True), (0x141, True), (0x142, True),
          (0x143, True), (0x106, True), (0x10a, True), (0x105, False), (0x180, None),
          (0x600, True), (0x602, True), (0x603, True), (0x604, True), (0x644, True), (0x645, True),
          (0x606, True), (0x607, True), (0xe12, True), (0x643, True), (0x64a, True), (0x60a, True),
          (0x605, True), (0x680, None),
          (0x200, True), (0x204, True), (0x244, True), (0x240, True), (0x241, True), (0x242, True),
          (0x243, True), (0x205, False), (0x280, None),
          (0xc00, True), (0xc01, True), (0xc02, True), (0xc03, True), (0xb00, True), (0xb02, True),
          (0x001, True), (0x002, True), (0x003, True), (0x7a0, True), (0x7a5, False), (0x5a8, False)]
H_VALS = [0, 1, 2, 0x80, 0x100, 0x180, 0x200, 0x222, 0x444, 0x666, 0x1444, 0x1800, 0x800, 0x6000,
          0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000, 0x7ffff, 0xf1, 0x4b1ff, 0xf4b7ff,
          0x8000000000, 0x4000000000, 0x200000000, 0xffffffffffffffff, 0x8000000000000000]
S1, S7 = 9, 23


def h_word(rng):
    """One random instruction, or a gadget (a list of words)."""
    rd = rng.choice(H_FREE)
    r = lambda: rng.choice(H_FREE)
    k = rng.random()
    if k < 0.45:
        n, free = rng.choice(H_CSRS)
        if rng.random() < 0.05:
            n, free = rng.randrange(0x1000), False
        f3 = rng.choice([1, 2, 3, 5, 6, 7])
        if free is None:
            src = {0x180: rng.choice([0, 26]), 0x280: rng.choice([0, 24, 27]), 0x680: rng.choice([0, 25])}[n]
            return n << 20 | src << 15 | 1 << 12 | rd << 7 | 0x73
        if not free:
            return n << 20 | rng.choice([2, 3]) << 12 | rd << 7 | 0x73      # read only (rs1 = x0)
        src = rng.randrange(32) if f3 >= 5 else r()
        return n << 20 | src << 15 | f3 << 12 | rd << 7 | 0x73
    if k < 0.6:
        # HLV/HLVX/HSV through a base. (Not a random register: the bare
        # machine has RAM and the UART, ACLINT and PLIC where QEMU's virt
        # has flash, virtio, PCIe and more -- which answer otherwise.)
        base = rng.choice(list(H_BASES))
        if rng.random() < 0.35:
            f7 = rng.choice([0x31, 0x33, 0x35, 0x37])
            return f7 << 25 | r() << 20 | base << 15 | 4 << 12 | 0x73
        f7, r2 = rng.choice([(0x30, 0), (0x30, 1), (0x32, 0), (0x32, 1), (0x32, 3), (0x34, 0), (0x34, 1),
                             (0x34, 3), (0x36, 0)])
        return f7 << 25 | r2 << 20 | base << 15 | 4 << 12 | rd << 7 | 0x73
    if k < 0.67:
        # hfence.vvma, hfence.gvma, sfence.vma, ecall, ebreak.
        return rng.choice([0x22000073, 0x62000073, 0x12000073, 0x00000073, 0x00100073])
    if k < 0.77:
        # A load or store through a base, either page.
        off = rng.randrange(-2048, 2048) & 0xfff
        f3 = rng.randrange(4)
        b = rng.choice(list(H_BASES))
        if rng.random() < 0.5:
            return off << 20 | b << 15 | f3 << 12 | rd << 7 | 0x03
        return (off >> 5) << 25 | r() << 20 | b << 15 | f3 << 12 | (off & 31) << 7 | 0x23
    if k < 0.85:
        v = rng.choice(H_VALS + [rng.randrange(1 << 32)]) & 0xffffffff
        return li(rd, v)
    ret_to = [S1 << 7 | 0x17, 16 << 20 | S1 << 15 | S1 << 7 | 0x13]     # s1 = the word after the xRET
    g = rng.random()
    if g < 0.35:
        # MRET to M, S or U (MPP; MPV as the last trap left it).
        mode = rng.choice([0, 1, 3])
        return li(S1, 0x1800) + [0x300 << 20 | S1 << 15 | 3 << 12 | 0x73] + \
            li(S1, mode << 11) + [0x300 << 20 | S1 << 15 | 2 << 12 | 0x73] + ret_to + \
            [0x341 << 20 | S1 << 15 | 1 << 12 | 0x73, 0x30200073]
    if g < 0.8:
        # SRET: into VS or VU (SPV, perhaps SPVP), or plain.
        spv = rng.choice([0x80, 0x80, 0x180, 0])
        spp = rng.choice([0, 0x100])
        return li(S1, spv) + [0x600 << 20 | S1 << 15 | 2 << 12 | 0x73] + \
            li(S1, 0x100) + [0x100 << 20 | S1 << 15 | 3 << 12 | 0x73] + \
            li(S1, spp) + [0x100 << 20 | S1 << 15 | 2 << 12 | 0x73] + ret_to + \
            [0x141 << 20 | S1 << 15 | 1 << 12 | 0x73, 0x10200073]
    # Back to M: the M handler returns there for an ECALL with s1 = 0x5a.
    return li(S1, 0x5a) + [0x00000073]


def h_handlers():
    """The M, HS and VS handlers (word lists)."""
    csrr = lambda rd, n: n << 20 | 2 << 12 | rd << 7 | 0x73
    csrw = lambda n, rs: n << 20 | rs << 15 | 1 << 12 | 0x73
    addi = lambda rd, rs, i: (i & 0xfff) << 20 | rs << 15 | rd << 7 | 0x13
    m = [csrr(18, 0x342), csrr(19, 0x343), csrr(20, 0x34b), csrr(21, 0x34a), csrr(22, 0x300),
         csrr(S7, 0x341), addi(S7, S7, 4), csrw(0x341, S7),
         addi(S7, S1, -0x5a), enc_b(1, S7, 0, 24)] + li(S7, 0x1800) + \
        [0x300 << 20 | S7 << 15 | 2 << 12 | 0x73, addi(S1, 0, 0), 0x13, 0x30200073]
    hs = [csrr(18, 0x142), csrr(19, 0x143), csrr(20, 0x643), csrr(21, 0x64a), csrr(22, 0x600),
          csrr(S7, 0x141), addi(S7, S7, 4), csrw(0x141, S7), 0x10200073,
          csrr(S7, 0x141), S7 << 15 | 0x67]                         # if SRET traps: on, in HS
    vs = [csrr(18, 0x142), csrr(19, 0x143), csrr(S7, 0x141), addi(S7, S7, 4), csrw(0x141, S7), 0x10200073,
          csrr(S7, 0x141), S7 << 15 | 0x67]
    return m, hs, vs


def hyp_program(rng, args):
    """The preamble (PMP open, the vectors, mtimecmp far, the atp values,
    registers from H_VALS and random), the random body, then `j .`; and the
    image with its tables. Returns the code, the preamble's length and the
    body (each element a word or a gadget's words)."""
    B = QBASE
    body = [h_word(rng) for _ in range(args.length)]
    flat = []
    for w in body:
        flat += w if isinstance(w, list) else [w]
    pre = li(S1, 0x1f) + [0x3a0 << 20 | S1 << 15 | 1 << 12 | 0x73]              # pmpcfg0: NAPOT RWX
    pre += li64(S1, (1 << 54) - 1) + [0x3b0 << 20 | S1 << 15 | 1 << 12 | 0x73]  # pmpaddr0: all
    for n, off in ((0x305, H_HANDLERS), (0x105, H_HANDLERS + 0x100), (0x205, H_HANDLERS + 0x200)):
        pre += li64(S1, B + off) + [n << 20 | S1 << 15 | 1 << 12 | 0x73]
    pre += li(S1, 0x2004000) + li(18, 0xffffffff) + [18 << 20 | S1 << 15 | 2 << 12 | 0x23,
                                                      18 << 20 | S1 << 15 | 2 << 12 | 4 << 7 | 0x23]
    pre += li64(24, 8 << 60 | (B + 0xe000) >> 12)    # s8: vsatp, S pages
    pre += li64(25, 8 << 60 | (B + 0x8000) >> 12)    # s9: hgatp
    pre += li64(26, 8 << 60 | (B + 0x10000) >> 12)   # s10: satp
    pre += li64(27, 8 << 60 | (B + 0xf000) >> 12)    # s11: vsatp, U pages
    for r, off in H_BASES.items():
        pre += li64(r, B + off)
    # Delegation, sometimes: to HS, and from there to VS.
    deleg = [(0x302, rng.choice([0, 0, 0xf0b1ff, 0xb1ff | 1 << 10, 0xf4b7ff])),
             (0x602, rng.choice([0, 0, 0xb1ff, 0x1100, 0x4b1ff])),
             (0x303, rng.choice([0, 0x222])), (0x603, rng.choice([0, 0x444]))]
    for n, v in deleg:
        pre += li64(S1, v) + [n << 20 | S1 << 15 | 1 << 12 | 0x73]
    # Where the body starts: M, HS, U, or (by MRET to HS, then SRET with
    # SPV) VS or VU; and the translation it starts with, often both of the
    # guest's stages (the guest's tables those its mode can run from).
    where = rng.choice(["m", "hs", "u", "vs", "vs", "vu"])
    vsatp = {"vs": [24, 24, 0], "vu": [27, 27, 0]}.get(where, [24, 27, 0])
    for n, regs in ((0x680, [25, 25, 0]), (0x280, vsatp), (0x180, [26, 0, 0])):
        pre += [n << 20 | rng.choice(regs) << 15 | 1 << 12 | 0x73]
    for r in H_FREE:
        v = rng.choice(H_VALS) if rng.random() < 0.6 else rng.randrange(1 << 64)
        pre += li64(r, v)
    ret_to = [S1 << 7 | 0x17, 16 << 20 | S1 << 15 | S1 << 7 | 0x13]
    if where != "m":
        mpp = {"u": 0}.get(where, 1)
        pre += li(S1, 0x1800) + [0x300 << 20 | S1 << 15 | 3 << 12 | 0x73] + \
            li(S1, mpp << 11) + [0x300 << 20 | S1 << 15 | 2 << 12 | 0x73] + ret_to + \
            [0x341 << 20 | S1 << 15 | 1 << 12 | 0x73, 0x30200073]
    if where in ("vs", "vu"):
        pre += li(S1, 0x80) + [0x600 << 20 | S1 << 15 | 2 << 12 | 0x73] + \
            li(S1, 0x100) + [0x100 << 20 | S1 << 15 | (2 if where == "vs" else 3) << 12 | 0x73] + ret_to + \
            [0x141 << 20 | S1 << 15 | 1 << 12 | 0x73, 0x10200073]
    pre += [0x13]
    words = pre + flat + [0x6F]
    assert len(words) * 4 <= H_HANDLERS, len(words)
    code = b"".join(struct.pack("<I", w) for w in words)
    code += b"\0" * (H_HANDLERS - len(code))
    for ws in h_handlers():
        blob = b"".join(struct.pack("<I", w) for w in ws)
        code += blob + b"\0" * (0x100 - len(blob))
    code += b"\0" * (0x8000 - len(code))
    leaf = lambda pa, f: ((pa >> 12) << 10) | f | 1
    ptr = lambda pa: ((pa >> 12) << 10) | 1
    A, D, R, W, X, U = 0x40, 0x80, 2, 4, 8, 0x10
    q = lambda ents: b"".join(struct.pack("<Q", v) for v in ents)
    groot = [0] * 2048
    groot[0] = leaf(0, U | R | W | A | D)
    groot[2] = ptr(B + 0xc000)
    gl1 = [leaf(B + i * 0x200000, U | R | W | X | A | D) for i in range(512)]
    gl1[0] = ptr(B + 0xd000)
    gl0 = [leaf(B + i * 0x1000, U | R | W | X | A | D) for i in range(512)]
    gl0[0x19] = leaf(B + 0x19000, U | R | A)
    gl0[0x1a] = 0
    gl0[0x1d] = leaf(B + 0x1d000, R | W | X | A | D)
    gl0[0x1e] = leaf(B + 0x1e000, U | X | A | D)
    gl0[0x1f] = leaf(B + 0x1f000, U | R | W)
    code += q(groot) + q(gl1) + q(gl0)
    def vs_tables(u, at):
        root = [0] * 512
        root[0] = leaf(0, u | R | W | A | D)
        root[2] = ptr(B + at)
        l1 = [leaf(B + i * 0x200000, u | R | W | X | A | D) for i in range(512)]
        l1[0] = ptr(B + at + 0x1000)
        l0 = [leaf(B + i * 0x1000, u | R | W | X | A | D) for i in range(512)]
        l0[0x1b] = 0
        l0[0x1c] = leaf(B + 0x1c000, u | R | W)
        return root, l1, l0
    s_root, s_l1, s_l0 = vs_tables(0, 0x11000)
    u_root, u_l1, u_l0 = vs_tables(U, 0x13000)
    hs = [0] * 512
    hs[0] = leaf(0, R | W | A | D)
    hs[2] = leaf(0x80000000, R | W | X | A | D)
    code += q(s_root) + q(u_root) + q(hs) + q(s_l1) + q(s_l0) + q(u_l1) + q(u_l0)
    code += b"\0" * (0x18000 - len(code))
    code += bytes((i * 37 + 11) & 0xFF for i in range(0x8000))
    assert len(code) == H_SIZE
    return code, len(pre), body


def main_hyp(a):
    rng = random.Random(a.seed)
    failures = checked = locked = 0
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "fw.elf")
        for prog in range(a.programs):
            code, n_pre, body = hyp_program(rng, a)
            open(path, "wb").write(qemu_elf(code))
            n = n_pre + 2 * sum(len(w) if isinstance(w, list) else 1 for w in body)
            q = os.path.join(d, "q.trace")
            # On -icount time, as the machine file keeps it: the counters and
            # time are read.
            subprocess.run([sys.executable, ORACLE, "--stream", "--bios", "none", "--h",
                            "--qemu-args", "-icount shift=3,sleep=off",
                            "--xlen", "64", "--trace-file", q, "--max-insns", str(n), "--timeout", "60",
                            path], capture_output=True, timeout=300)
            ref = [l for l in open(q).read().splitlines() if l.startswith("pc=")] if os.path.exists(q) else []
            lb = subprocess.run([a.ladybug, "emu", "--machine", H_MACHINE, "--trace", "--max-insns", str(n), path],
                                capture_output=True, text=True, timeout=300)
            got = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            stop = next((l for l in reversed(lb.stderr.splitlines()) if l.startswith("stop:")), "")
            m = n
            if len(ref) < n:
                # A trap loop no instruction retires in (a vector the mode
                # cannot fetch): QEMU's log stops, ladybug calls it a lockup
                # -- and has the lines QEMU's last states would have made.
                if "lockup" in stop and len(got) >= len(ref) > 0:
                    m = len(ref)
                    locked += 1
                else:
                    failures += 1
                    print(f"program {prog}: QEMU traced {len(ref)} of {n} instructions ({stop})")
                    continue
            bad = None
            for i in range(m):
                if i >= len(got) or got[i] != ref[i]:
                    bad = i
                    break
            checked += max(0, m - n_pre)
            if bad is None:
                continue
            failures += 1
            if failures > 10:
                continue
            A = parse(ref[bad])
            B = parse(got[bad]) if bad < len(got) else {}
            diff = ", ".join(f"{k} ladybug={B.get(k, 0):x} qemu={A[k]:x}" for k in A if A[k] != B.get(k))
            print(f"program {prog}, line {bad} at {A.get('pc', 0):x}: {diff or 'ladybug stopped'}")
            for j in range(max(0, bad - 4), bad + 1):
                pc = parse(ref[j]).get("pc", 0)
                w = struct.unpack_from("<I", code, pc - QBASE)[0] if QBASE <= pc < QBASE + H_SIZE - 3 else 0
                print(f"      {pc:x}: {w:08x}")
    print(f"({locked} of them ended in a trap loop: compared to there)")
    print(f"{a.programs} programs, {checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


# -- --trap: interrupts, delegation and xRET against QEMU 11 (PLAN.md M30 EX-4) --

# The image: code to 0x3000, the M handler at 0x3000, the S handler at 0x3100.
T_HANDLERS = 0x3000
T_SIZE = 0x4000
# s1 and t6 the gadgets' temporaries; s2-s6 what the handlers keep (mcause,
# mtval, scause, stval, mstatus at the M trap); s7 the handlers' own. A
# handler touches nothing else, so an interrupt between a gadget's words
# leaves its temporaries alone.
T_RESERVED = {9, 18, 19, 20, 21, 22, 23, 31}
T_FREE = [r for r in range(1, 32) if r not in T_RESERVED]
T6 = 31
ACLINT_MSIP, ACLINT_MTIMECMP = 0x2000000, 0x2004000


def t_handlers():
    """The M and S handlers (word lists). Each keeps the cause and tval; an
    exception returns past its instruction (an instruction access fault --
    an MRET below M with no PMP rule -- goes on at the target, in M), an
    interrupt returns to it with its enable bit cleared (so it is taken
    once); an ECALL with s1 = 0x5a returns in M."""
    csrr = lambda rd, n: n << 20 | 2 << 12 | rd << 7 | 0x73
    csrw = lambda n, rs: n << 20 | rs << 15 | 1 << 12 | 0x73
    csrs = lambda n, rs: n << 20 | rs << 15 | 2 << 12 | 0x73
    csrc = lambda n, rs: n << 20 | rs << 15 | 3 << 12 | 0x73
    addi = lambda rd, rs, i: (i & 0xfff) << 20 | rs << 15 | rd << 7 | 0x13
    sll = lambda rd, a, b: b << 20 | a << 15 | 1 << 12 | rd << 7 | 0x33
    S7 = 23
    mpp_m = li(S7, 0x1800) + [csrs(0x300, S7)]
    m = [csrr(18, 0x342), csrr(19, 0x343), csrr(22, 0x300)]
    irq_m = [addi(S7, 0, 1), sll(S7, S7, 18), csrc(0x304, S7), 0x30200073]
    fetch_m = mpp_m + [0x30200073]
    exc_m = [csrr(S7, 0x341), addi(S7, S7, 4), csrw(0x341, S7), addi(S7, 9, -0x5a)]
    tail_m = mpp_m                         # s1 = 0x5a: back in M
    # m; bltz s2 -> irq; addi s7, s2, -1; beqz s7 -> fetch; exc; bnez s7 -> out;
    # tail; out: mret; irq; fetch.
    exc_at = len(m) + 3
    bnez_at = exc_at + len(exc_m)
    out_at = bnez_at + 1 + len(tail_m)
    irq_at = out_at + 1
    fetch_at = irq_at + len(irq_m)
    words = m + [enc_b(4, 18, 0, 4 * (irq_at - len(m))),
                 addi(S7, 18, -1), enc_b(0, S7, 0, 4 * (fetch_at - (len(m) + 2)))]
    words += exc_m + [enc_b(1, S7, 0, 4 * (out_at - bnez_at))] + tail_m + [0x30200073] + irq_m + fetch_m
    s_ = [csrr(20, 0x142), csrr(21, 0x143), enc_b(4, 20, 0, 4 * 5),
          csrr(S7, 0x141), addi(S7, S7, 4), csrw(0x141, S7), 0x10200073,
          addi(S7, 0, 1), sll(S7, S7, 20), csrc(0x104, S7), 0x10200073]
    return words, s_


def trap_word(rng):
    """One random instruction, or a gadget (a list of words)."""
    rd = rng.choice(T_FREE)
    k = rng.random()
    csr = lambda n, rs, f3: n << 20 | rs << 15 | f3 << 12 | 0x73
    if k < 0.2:
        # ALU noise: add/sub/xor/or/and/sll/srl/addi on the free registers.
        if rng.random() < 0.5:
            f3, f7 = rng.choice([(0, 0), (0, 0x20), (4, 0), (6, 0), (7, 0), (1, 0), (5, 0)])
            return f7 << 25 | rng.choice(T_FREE) << 20 | rng.choice(T_FREE) << 15 | f3 << 12 | rd << 7 | 0x33
        return rng.randrange(4096) << 20 | rng.choice(T_FREE) << 15 | rd << 7 | 0x13
    if k < 0.35:
        # Pending bits software writes in mip (SSIP, STIP, SEIP), set or cleared.
        v = rng.choice([0x2, 0x20, 0x200, 0x22, 0x202, 0x220, 0x222])
        return li(9, v) + [csr(0x344, 9, rng.choice([2, 2, 3]))]
    if k < 0.47:
        # mie: all six, or a random subset, written, set or cleared.
        v = sum(b for b in (0x2, 0x8, 0x20, 0x80, 0x200, 0x800) if rng.random() < 0.5)
        if rng.random() < 0.4:
            v = 0xaaa
        return li(9, v) + [csr(0x304, 9, rng.choice([1, 2, 3]))]
    if k < 0.53:
        # mideleg (the S ones) and medeleg (ECALL from U, illegal, breakpoint).
        if rng.random() < 0.6:
            return li(9, rng.choice([0, 0x2, 0x20, 0x200, 0x222])) + [csr(0x303, 9, 1)]
        return li(9, rng.choice([0, 0x100, 0x104, 0x10c])) + [csr(0x302, 9, 1)]
    if k < 0.61:
        # MSIP through the ACLINT, or MTIP: mtimecmp 0 (due at once) or far.
        if rng.random() < 0.5:
            return li(9, ACLINT_MSIP) + li(T6, rng.choice([0, 1])) + [T6 << 20 | 9 << 15 | 2 << 12 | 0x23]
        hi = rng.choice([0, 0xffffffff])
        return li(9, ACLINT_MTIMECMP) + li(T6, hi) + [T6 << 20 | 9 << 15 | 2 << 12 | 4 << 7 | 0x23,
                                                      0 << 20 | 9 << 15 | 2 << 12 | 0x23]
    if k < 0.76:
        # mstatus MIE, SIE or MPIE (SIE through sstatus too), set or cleared.
        n, b = rng.choice([(0x300, 8), (0x300, 2), (0x100, 2), (0x300, 0x80)])
        if b < 32:
            return csr(n, b, rng.choice([6, 7]))
        return li(9, b) + [csr(n, 9, rng.choice([2, 3]))]
    if k < 0.82:
        # ECALL, EBREAK, an illegal word (a CSR that does not exist).
        return rng.choice([0x00000073, 0x00100073, 0x7ff02073 | rd << 7])
    ret_to = [9 << 7 | 0x17, 16 << 20 | 9 << 15 | 9 << 7 | 0x13]
    if rng.random() < 0.65:
        # MRET to M, S or U, MPIE as it falls.
        mode = rng.choice([0, 1, 3])
        mpie = rng.choice([0, 0x80])
        return li(9, 0x1880) + [csr(0x300, 9, 3)] + li(9, mode << 11 | mpie) + [csr(0x300, 9, 2)] + \
            ret_to + [csr(0x341, 9, 1), 0x30200073]
    if rng.random() < 0.5:
        # SRET (from M or S) to S or U.
        spp = rng.choice([0, 0x100])
        return li(9, 0x100) + [csr(0x100, 9, 3)] + li(9, spp) + [csr(0x100, 9, 2)] + ret_to + \
            [csr(0x141, 9, 1), 0x10200073]
    # Back to M: the M handler returns there for an ECALL with s1 = 0x5a.
    return li(9, 0x5a) + [0x00000073]


def trap_program(rng, args):
    """The preamble (PMP open or not, the vectors, mtimecmp far, the
    registers), the random body, then `j .`; and the handlers. Returns the
    code, the preamble's length and the body."""
    body = [trap_word(rng) for _ in range(args.length)]
    flat = []
    for w in body:
        flat += w if isinstance(w, list) else [w]
    csrw = lambda n, rs: n << 20 | rs << 15 | 1 << 12 | 0x73
    pre = []
    # PMP: one rule over everything (S and U run), or none -- an MRET below
    # M then faults at the target (QEMU 11's check_ret_from_m_mode).
    if rng.random() < 0.7:
        pre += li(9, 0x1f) + [csrw(0x3a0, 9)]
        pre += (li64(9, (1 << 54) - 1) if XLEN == 64 else li(9, 0xffffffff)) + [csrw(0x3b0, 9)]
    pre += auipc_addi(9, T_HANDLERS - 4 * len(pre)) + [csrw(0x305, 9)]
    pre += auipc_addi(9, T_HANDLERS + 0x100 - 4 * len(pre)) + [csrw(0x105, 9)]
    pre += li(9, ACLINT_MTIMECMP) + li(T6, 0xffffffff) + [T6 << 20 | 9 << 15 | 2 << 12 | 0x23,
                                                         T6 << 20 | 9 << 15 | 2 << 12 | 4 << 7 | 0x23]
    for r in T_FREE + [18, 19, 20, 21, 22, 23]:
        v = rng.choice([0, 1, 0x80000000, 0xffffffff, 0x5a]) if rng.random() < 0.6 else rng.randrange(1 << 32)
        pre += li64(r, v) if XLEN == 64 else li(r, v)
    pre += [0x13]
    words = pre + flat + [0x6F]
    assert len(words) * 4 <= T_HANDLERS, len(words)
    code = b"".join(struct.pack("<I", w) for w in words)
    code += b"\0" * (T_HANDLERS - len(code))
    for ws in t_handlers():
        blob = b"".join(struct.pack("<I", w) for w in ws)
        assert len(blob) <= 0x100
        code += blob + b"\0" * (0x100 - len(blob))
    code += b"\0" * (T_SIZE - len(code))
    return code, len(pre), body


def main_trap(a):
    """--trap: every instruction's trace line (x, f, pc) against QEMU's, on
    -icount time, the handlers' included."""
    rng = random.Random(a.seed)
    failures = checked = 0
    machine = GC_MACHINE.format("64" if XLEN == 64 else "")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "fw.elf")
        for prog in range(a.programs):
            code, n_pre, body = trap_program(rng, a)
            open(path, "wb").write(qemu_elf(code))
            n = n_pre + 3 * sum(len(w) if isinstance(w, list) else 1 for w in body)
            q = os.path.join(d, "q.trace")
            subprocess.run([sys.executable, ORACLE, "--stream", "--bios", "none", "--gc", "--fpu",
                            "--qemu-args", "-icount shift=3,sleep=off",
                            "--xlen", str(XLEN), "--trace-file", q, "--max-insns", str(n), "--timeout", "60",
                            path], capture_output=True, timeout=300)
            ref = [l for l in open(q).read().splitlines() if l.startswith("pc=")] if os.path.exists(q) else []
            lb = subprocess.run([a.ladybug, "emu", "--machine", machine, "--trace", "--max-insns", str(n), path],
                                capture_output=True, text=True, timeout=300)
            got = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            if len(ref) < n:
                failures += 1
                print(f"program {prog}: QEMU traced {len(ref)} of {n} instructions")
                continue
            bad = None
            for i in range(n):
                if i >= len(got) or got[i] != ref[i]:
                    bad = i
                    break
            checked += max(0, n - n_pre)
            if bad is None:
                continue
            failures += 1
            if failures > 10:
                continue
            A = parse(ref[bad])
            B = parse(got[bad]) if bad < len(got) else {}
            diff = ", ".join(f"{k} ladybug={B.get(k, 0):x} qemu={A[k]:x}" for k in A if A[k] != B.get(k))
            print(f"program {prog}, line {bad} at {A.get('pc', 0):x}: {diff or 'ladybug stopped'}")
            for j in range(max(0, bad - 5), bad + 1):
                pc = parse(ref[j]).get("pc", 0)
                w = struct.unpack_from("<I", code, pc - QBASE)[0] if QBASE <= pc < QBASE + T_SIZE - 3 else 0
                print(f"      {pc:x}: {w:08x}")
    print(f"{a.programs} programs, {checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


def main_qemu(a):
    rng = random.Random(a.seed)
    failures = checked = 0
    machine = GC_MACHINE.format("64" if XLEN == 64 else "")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "fw.elf")
        for prog in range(a.programs):
            code, n_pre, body = qemu_program(rng, a)
            open(path, "wb").write(qemu_elf(code))
            n = n_pre + len(body)
            q = os.path.join(d, "q.trace")
            subprocess.run([sys.executable, ORACLE, "--stream", "--bios", "none", "--gc", "--fpu",
                            "--xlen", str(XLEN), "--trace-file", q, "--max-insns", str(n), "--timeout", "60",
                            path], capture_output=True, timeout=300)
            ref = [l for l in open(q).read().splitlines() if l.startswith("pc=")] if os.path.exists(q) else []
            lb = subprocess.run([a.ladybug, "emu", "--machine", machine, "--trace", "--max-insns", str(n), path],
                                capture_output=True, text=True, timeout=300)
            got = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            if len(ref) < n:
                failures += 1
                print(f"program {prog}: QEMU traced {len(ref)} of {n} instructions")
                continue
            bad = None
            for i in range(n):
                if i >= len(got) or got[i] != ref[i]:
                    bad = i
                    break
            checked += max(0, n - n_pre)
            if bad is None:
                continue
            failures += 1
            if failures > 10:
                continue
            A = parse(ref[bad])
            B = parse(got[bad]) if bad < len(got) else {}
            diff = ", ".join(f"{k} ladybug={B.get(k, 0):x} qemu={A[k]:x}" for k in A if A[k] != B.get(k))
            at = bad - n_pre
            what = f"{body[at]:08x}" if 0 <= at < len(body) else "(preamble)"
            print(f"program {prog}, instruction {bad} ({what} at {A.get('pc', 0):x}): {diff or 'ladybug stopped'}")
            if 0 <= at < len(body):
                for w in body[max(0, at - 3):at + 1]:
                    print(f"      {w:08x}")
    print(f"{a.programs} programs, {checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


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
    ap.add_argument("--oracle", choices=("unicorn", "qemu"), default="unicorn")
    ap.add_argument("--fp", action="store_true", help="--oracle qemu: F and D")
    ap.add_argument("--bitmanip", action="store_true", help="--oracle qemu: Zba, Zbb, Zbc, Zbs, Zicond")
    ap.add_argument("--hyp", action="store_true", help="--oracle qemu --xlen 64: the H extension")
    ap.add_argument("--csr", action="store_true", help="--oracle qemu: CSR instructions and mstatus writes mixed in")
    ap.add_argument("--trap", action="store_true",
                    help="--oracle qemu: interrupts, delegation, MRET/SRET with trap handlers (PLAN.md M30 EX-4)")
    a = ap.parse_args()
    if a.oracle == "qemu":
        global XLEN
        XLEN = a.xlen
        if a.hyp:
            if XLEN != 64:
                ap.error("--hyp is RV64's")
            return main_hyp(a)
        if a.trap:
            return main_trap(a)
        if not (a.fp or a.bitmanip):
            ap.error("--oracle qemu wants --fp and/or --bitmanip")
        return main_qemu(a)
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
