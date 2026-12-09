#!/usr/bin/env python3
"""Random differential test of the x86 lifter against unicorn.

Programs of random 64-bit integer instructions -- the ALU, shifts and
rotates, multiply and divide, the bit instructions, SETcc and CMOVcc,
XCHG, XADD, CMPXCHG, BSWAP, the flag instructions, with every operand
size and prefix capstone and unicorn accept -- run under `ladybug emu
--trace` on the qemu64 CPU (machines like x86-bare.json, entered in flat
long mode with random registers and flags) and single-stepped in
unicorn's x86-64 from the same state; the sixteen GPRs and the arithmetic
flags and DF are compared after every instruction. Encodings come from
random bytes filtered through capstone and unicorn, so nothing depends on
a hand-written list of forms.

--mem: the instructions take a memory operand, [rbx + disp8] with RBX
pointed at a scratch buffer again before each one (and RBX itself left
out of the comparison, which the reload overwrites); the scratch buffer
(inside the image) is read back into RAX a qword at a time at the end, so
the comparison covers what the instructions stored.

What QEMU 5 (unicorn) and QEMU 11 with one instruction per TB (the
oracle, which ladybug follows) leave different is masked, not skipped:
OF after ROL/ROR by more than one (QEMU 11 takes the sign bit's change,
QEMU 5 the count-of-one formula); the forms where they differ otherwise
are left out (`unicorn_differs`). A divide that faults (#DE), and a BT*
whose register offset reaches unmapped memory, must stop ladybug at the
same instruction (ladybug runs with --stop-on-fault); the program ends
there (also where ladybug stops on a non-canonical address, which QEMU 5
wraps and X86-3 makes #GP).

--mode 32 / --mode 16: the same in 32-bit protected mode (flat, no
paging) against unicorn's UC_MODE_32, or in real mode against UC_MODE_16
(the eight 32-bit registers compared; the memory form is [ebx + disp8] or
[bx + disp8]). 64-bit runs on identity-mapped 4-level page tables in the
image, as long mode needs paging.

--sse (64-bit): SSE, SSE2 and SSE3 instead -- the FP and integer
operations, moves, conversions to and from GPRs, COMISS & co. -- on
XMM registers loaded from a table of edge values (zeros, ones,
denormals, infinities, NaNs, extremes, random) by a prologue that also
sets MXCSR's rounding control at random (all exceptions masked, no
FTZ/DAZ); the trace carries the XMM registers and MXCSR ("fpu": "sse"),
and both are compared after every instruction along with the GPRs and
flags -- MXCSR's controls only: unicorn's register never shows the flags
(QEMU 5 keeps them in its float status until STMXCSR). Left out: two of
66/F2/F3 (the last F2/F3 wins in QEMU 11, not in QEMU 5), and 66 0F 12/16 on
registers (QEMU 11's undocumented MOVLPD/MOVHPD forms, #UD here). With --mem the
memory operand is [rbx + disp8], disp8 a multiple of 16 (QEMU 5 does not
check SSE alignment). MMX is left out (unicorn's MM registers are not
compared).

Usage: tools/x86_fuzz_diff.py [--programs N] [--length L] [--seed S] [--mem] [--mode 64|32|16] [--sse]
Exit status is nonzero on any difference.
"""
import argparse, json, os, random, re, subprocess, sys, tempfile
from capstone import Cs, CS_ARCH_X86, CS_MODE_16, CS_MODE_32, CS_MODE_64
from capstone import x86_const as CX
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_16, UC_MODE_32, UC_MODE_64
import unicorn.x86_const as X

REGS = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
UREG = [getattr(X, "UC_X86_REG_" + r.upper()) for r in REGS]
REGS32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
# The layout, by mode (set in main): the code region, the scratch buffer
# in it, the stack below it in RAM; 64-bit's page tables in the image.
MODE = 64
CODE = 0x10000
SCRATCH = CODE + 0x4000
STACK = 0x8000
TABLES = CODE + 0x8000
# Arithmetic flags and DF.
FLAGS = 0xcd5

ALU = set("""
add adc sub sbb and or xor cmp test inc dec neg not mov movzx movsx movsxd lea xchg bswap
cbw cwde cdqe cwd cdq cqo shl sal shr sar rol ror rcl rcr shld shrd mul imul div idiv
bt bts btr btc bsf bsr tzcnt lzcnt xadd cmpxchg clc stc cmc cld std lahf sahf nop
seto setno setb setae sete setne setbe seta sets setns setp setnp setl setge setle setg
cmovo cmovno cmovb cmovae cmove cmovne cmovbe cmova cmovs cmovns cmovp cmovnp cmovl
cmovge cmovle cmovg movabs
""".split())
SSE = set("""
movaps movups movapd movupd movdqa movdqu movss movsd movlps movhps movlpd movhpd movhlps movlhps
movd movq movsldup movshdup movddup lddqu
addps addpd addss addsd subps subpd subss subsd mulps mulpd mulss mulsd divps divpd divss divsd
minps minpd minss minsd maxps maxpd maxss maxsd sqrtps sqrtpd sqrtss sqrtsd rcpps rcpss rsqrtps rsqrtss
andps andpd andnps andnpd orps orpd xorps xorpd haddps haddpd hsubps hsubpd addsubps addsubpd
cmpeqps cmpltps cmpleps cmpunordps cmpneqps cmpnltps cmpnleps cmpordps
cmpeqpd cmpltpd cmplepd cmpunordpd cmpneqpd cmpnltpd cmpnlepd cmpordpd
cmpeqss cmpltss cmpless cmpunordss cmpneqss cmpnltss cmpnless cmpordss
cmpeqsd cmpltsd cmplesd cmpunordsd cmpneqsd cmpnltsd cmpnlesd cmpordsd
comiss comisd ucomiss ucomisd
cvtps2pd cvtpd2ps cvtss2sd cvtsd2ss cvtdq2ps cvtps2dq cvttps2dq cvtdq2pd cvtpd2dq cvttpd2dq
cvtsi2ss cvtsi2sd cvtss2si cvttss2si cvtsd2si cvttsd2si
unpcklps unpcklpd unpckhps unpckhpd shufps shufpd movmskps movmskpd
paddb paddw paddd paddq psubb psubw psubd psubq paddsb paddsw paddusb paddusw psubsb psubsw
psubusb psubusw pmullw pmulhw pmulhuw pmuludq pmaddwd psadbw pavgb pavgw pminub pmaxub pminsw pmaxsw
pcmpeqb pcmpeqw pcmpeqd pcmpgtb pcmpgtw pcmpgtd pand pandn por pxor packsswb packssdw packuswb
punpcklbw punpcklwd punpckldq punpcklqdq punpckhbw punpckhwd punpckhdq punpckhqdq
psrlw psrld psrlq psraw psrad psllw pslld psllq psrldq pslldq pshufd pshufhw pshuflw
pmovmskb pextrw pinsrw
""".split())
SSE_MODE = False
XDATA = CODE + 0x3000   # set again in main
ROTATES = {"rol", "ror"}
PREFIXES = {0xf0, 0xf2, 0xf3, 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67} | set(range(0x40, 0x50))
GPR = re.compile(r"^(r[a-d]x|e[a-d]x|[a-d][xlh]|r[sd]i|e[sd]i|[sd]il?|r[sb]p|e[sb]p|[sb]pl?|r\d+[dwb]?)$")


class Target:
    def __init__(self):
        self.md = Cs(CS_ARCH_X86, {64: CS_MODE_64, 32: CS_MODE_32, 16: CS_MODE_16}[MODE])
        self.md.detail = True

    def insn(self, b):
        for i in self.md.disasm(b, CODE):
            return i
        return None


def accepts(t, b, mem):
    """The decoded instruction if `b` is one the fuzz covers."""
    i = t.insn(b)
    if i is None or i.size != len(b) or i.mnemonic.split()[-1] not in (SSE if SSE_MODE else ALU):
        return None
    if any(p in i.mnemonic for p in ("lock", "rep", "bnd", "notrack", "xacquire", "xrelease")):
        return None
    if 0xf0 in i.prefix:
        return None  # a LOCK capstone does not print: #UD here, QEMU 5 runs it
    if unicorn_differs(i, b):
        return None
    _, written = i.regs_access()
    names = {i.reg_name(r) for r in written}
    if names & {"rsp", "esp", "sp", "spl", "rip", "eip"}:
        return None
    for o in i.operands:
        # General registers only: no CRn, DRn or segment registers.
        if o.type == CX.X86_OP_REG and not GPR.match(i.reg_name(o.reg)) and not (
                SSE_MODE and re.match(r"^xmm\d+$", i.reg_name(o.reg))):
            return None
    mems = [o for o in i.operands if o.type == CX.X86_OP_MEM]
    if mem != bool(mems) and i.mnemonic != "lea":
        return None
    for o in mems:
        m = o.mem
        if i.reg_name(m.base) not in ("rbx", "ebx", "bx") or m.index != 0 or m.segment != 0 or not 0 <= m.disp < 0x80:
            return None
        if SSE_MODE and m.disp % 16:
            return None
    if not mem and i.mnemonic == "lea":
        # LEA reads no memory: its address is just arithmetic.
        if any(i.reg_name(o.mem.base) in ("rip",) for o in mems):
            return None
    return i


def unicorn_differs(i, b):
    """Forms where unicorn (QEMU 5) is not QEMU 11, which a probe image under
    oracle_x86.py confirmed ladybug matches: BSWAP with 66 (QEMU 11 swaps
    32 bits, QEMU 5 64), TEST's F6/F7 /1 alias (QEMU 5 rejects it), LZCNT and TZCNT (QEMU 5's
CPU has ABM and BMI1, qemu64 runs them as BSR and BSF), LAHF
    and SAHF with a REX prefix (QEMU 5 takes SPL for AH), and CMPXCHG to a
    register (QEMU 11 leaves it alone when the compare fails, so a 32-bit
    one keeps its high half), and MOV C6/C7 /0 with REX.R (QEMU 5 takes
    the R bit into the group's /n)."""
    m = i.mnemonic
    pre = bytes(x for x in i.prefix if x)
    if SSE_MODE and sum(x in b[:4] for x in (0x66, 0xf2, 0xf3)) > 1:
        return True  # two of 66/F2/F3: the last F2/F3 wins in QEMU 11, not in QEMU 5
    if SSE_MODE and m in ("movhlps", "movlhps") and 0x66 in b[:4]:
        return True  # 66 0F 12/16 on registers: QEMU 11's undocumented MOVLPD/MOVHPD forms, #UD here
    if m == "bswap" and (0x66 in pre or len(i.op_str) == 2):
        return True  # a 16-bit BSWAP (by 66, or in 16-bit code)
    if m == "test" and i.opcode[0] in (0xf6, 0xf7) and (i.modrm >> 3) & 7 == 1:
        return True
    if m in ("lahf", "sahf") and i.rex:
        return True
    # QEMU 5's CPU has ABM and BMI1; qemu64 does not (BSR and BSF).
    if m in ("lzcnt", "tzcnt"):
        return True
    if i.opcode[0] in (0xc6, 0xc7) and i.rex & 4:
        return True
    if m == "cmpxchg" and i.operands[0].type == CX.X86_OP_REG:
        return True
    return False


def random_insn(t, rng, mem):
    """Random bytes until one is an instruction the fuzz covers: prefixes,
    REX, an opcode (one-byte or 0F), and ModRM onwards."""
    while True:
        pre = b""
        if rng.random() < 0.3:
            pre += bytes([rng.choice([0x66, 0x67, 0xf2, 0xf3])])
        if MODE == 64 and rng.random() < 0.6:
            pre += bytes([0x40 | rng.randrange(16)])
        if SSE_MODE:
            pre = bytes([rng.choice([0x66, 0xf2, 0xf3])]) + pre if rng.random() < 0.7 else pre
            op = bytes([0x0f, rng.choice(list(range(0x10, 0x80)) + [0xc2, 0xc4, 0xc5, 0xc6] + list(range(0xd0, 0x100)))])
        else:
            op = bytes([0x0f, rng.randrange(256)]) if rng.random() < 0.35 else bytes([rng.randrange(256)])
        if op[0] in PREFIXES:
            continue
        if mem:
            # [rbx + disp8]: mod 01, rm 011, reg random.
            rm = 0x47 if MODE == 16 else 0x43    # [bx + disp8] in 16-bit addressing
            modrm = bytes([rm | (rng.randrange(8) << 3), rng.randrange(0x80) & (0x70 if SSE_MODE else 0x7f)])
            if pre and pre[-1] & 0xf0 == 0x40:
                pre = pre[:-1] + bytes([pre[-1] & ~0x3])  # no REX.B/X: rbx stays rbx
        else:
            modrm = bytes([0xc0 | rng.randrange(64)])
        tail = bytes(rng.randrange(256) for _ in range(8))
        cand = pre + op + modrm + tail
        for n in range(1, len(cand) + 1):
            i = accepts(t, cand[:n], mem)
            if i is not None:
                return cand[:n], f"{i.mnemonic} {i.op_str}"
            if t.insn(cand[:n]) is not None:
                break


def canonical(a):
    return a < (1 << 47) or a >= (0xffff << 48)


def mov_rbx():
    if MODE == 16:
        return b"\xbb" + SCRATCH.to_bytes(2, "little")
    if MODE == 32:
        return b"\xbb" + SCRATCH.to_bytes(4, "little")
    return b"\x48\xbb" + SCRATCH.to_bytes(8, "little")


def program(t, rng, a):
    edge = [0, 1, 2, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000,
            0xffffffff, 0x100000000, 0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff]
    regs = [rng.randrange(1 << 64) if rng.random() < 0.5 else rng.choice(edge) for _ in range(16)]
    if MODE != 64:
        regs = [r & 0xffffffff for r in regs[:8]] + [0] * 8
    regs[4] = STACK
    flags = 2 | (rng.randrange(1 << 12) & FLAGS & ~0x400)
    body, notes = [], []
    if SSE_MODE:
        # XMM0-15 from the edge table, then MXCSR (a random RC).
        body.append(b"\x48\xbb" + XDATA.to_bytes(8, "little"))
        notes.append("mov rbx, xdata")
        for n in range(16):
            rex = b"\x44" if n >= 8 else b""
            body.append(b"\xf3" + rex + b"\x0f\x6f" + bytes([0x83 | (n & 7) << 3]) + (16 * n).to_bytes(4, "little"))
            notes.append(f"movdqu xmm{n}, [rbx + {16 * n:#x}]")
        body.append(b"\x0f\xae\x93" + (256).to_bytes(4, "little"))
        notes.append("ldmxcsr [rbx + 0x100]")
        if a.mem:
            body.append(mov_rbx())
            notes.append("mov rbx, scratch")
    for _ in range(a.length):
        b, n = random_insn(t, rng, a.mem)
        if a.mem:
            body.append(mov_rbx())
            notes.append("mov rbx, scratch")
        body.append(b)
        notes.append(n)
    if a.mem:
        body.append(mov_rbx())
        notes.append("mov rbx, scratch")
        step = {64: 8, 32: 4, 16: 2}[MODE]
        for k in range(0, 0x80 + step, step):
            if MODE == 64:
                body.append(bytes([0x48, 0x8b, 0x83]) + k.to_bytes(4, "little"))
            elif MODE == 32:
                body.append(bytes([0x8b, 0x83]) + k.to_bytes(4, "little"))
            else:
                body.append(bytes([0x8b, 0x87]) + k.to_bytes(2, "little"))
            notes.append(f"mov rax, [rbx + {k:#x}]")
    return regs, flags, body, notes


def xdata(rng):
    """XMM0-15's starting values, lanes of edge cases, and MXCSR."""
    f32 = [0, 0x80000000, 0x3f800000, 0xbf800000, 0x3fc00000, 1, 0x807fffff, 0x7f800000, 0xff800000,
           0x7fc00000, 0xffc00123, 0x7f800001, 0x7f7fffff, 0x00800000, 0x4f000000, 0xcf000000, 0x5f000000]
    f64 = [0, 1 << 63, 0x3ff0000000000000, 0xbff0000000000000, 0x3ff8000000000000, 1,
           0x800fffffffffffff, 0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000,
           0xfff8000000000123, 0x7ff0000000000001, 0x7fefffffffffffff, 0x0010000000000000,
           0x41e0000000000000, 0xc1e0000000000000, 0x43e0000000000000]
    out = b""
    for _ in range(16):
        if rng.random() < 0.5:
            lanes = [rng.choice(f32) if rng.random() < 0.6 else rng.randrange(1 << 32) for _ in range(4)]
            out += b"".join(v.to_bytes(4, "little") for v in lanes)
        else:
            lanes = [rng.choice(f64) if rng.random() < 0.6 else rng.randrange(1 << 64) for _ in range(2)]
            out += b"".join(v.to_bytes(8, "little") for v in lanes)
    return out + (0x1f80 | rng.randrange(4) << 13).to_bytes(4, "little")


def entry_state(regs, flags):
    words = [f"{r}={v:016x}" for r, v in zip(REGS, regs)]
    words += [f"rip={CODE:016x}", f"rflags={flags:08x}", "cpl=0"]
    if MODE == 16:
        seg = "0000:0000000000000000:0000ffff:00009300"
        cs, crs = "0000:0000000000000000:0000ffff:00009b00", ["cr0=0000000060000010"]
    elif MODE == 32:
        seg = "0010:0000000000000000:ffffffff:00cf9300"
        cs, crs = "0008:0000000000000000:ffffffff:00cf9b00", ["cr0=0000000000000011"]
    else:
        seg = "0010:0000000000000000:ffffffff:00cf9300"
        cs = "0018:0000000000000000:ffffffff:00af9b00"
        crs = ["cr0=0000000080000011", f"cr3={TABLES:016x}", "cr4=0000000000000220" if SSE_MODE else "cr4=0000000000000020",
               "efer=0000000000000d00"]
    words += [f"es={seg}", f"cs={cs}", f"ss={seg}", f"ds={seg}", f"fs={seg}", f"gs={seg}"] + crs
    return " ".join(words)


def page_tables():
    """4-level tables at TABLES: the first GiB, identity, 2 MiB pages, A
    and D preset."""
    q = lambda v: v.to_bytes(8, "little")
    t = q((TABLES + 0x1000) | 0x27) + bytes(0xff8)
    t += q((TABLES + 0x2000) | 0x27) + bytes(0xff8)
    t += b"".join(q((i << 21) | 0xe7) for i in range(512))
    return t


def scratch_pattern():
    return bytes((i * 37 + 11) & 0xff for i in range(0x100))


def parse(line):
    return {k: int(v, 16) for k, v in re.findall(r"(\w+)=([0-9a-f]+)", line)}


def uc_state(u):
    if MODE != 64:
        s = {r: u.reg_read(getattr(X, "UC_X86_REG_" + r32.upper())) for r, r32 in zip(REGS[:8], REGS32)}
        s["rflags"] = u.reg_read(X.UC_X86_REG_EFLAGS)
        return s
    s = {r: u.reg_read(ur) for r, ur in zip(REGS, UREG)}
    s["rflags"] = u.reg_read(X.UC_X86_REG_RFLAGS)
    if SSE_MODE:
        for n in range(16):
            s[f"xmm{n}"] = u.reg_read(getattr(X, f"UC_X86_REG_XMM{n}"))
        s["mxcsr"] = u.reg_read(X.UC_X86_REG_MXCSR)
    return s


def lb_state(line):
    """A ladybug trace line as uc_state's dict (32-bit lines by the 64-bit
    names)."""
    p = parse(line)
    if MODE != 64:
        for r, r32 in zip(REGS[:8], REGS32):
            p[r] = p[r32]
        p["rflags"] = p["eflags"]
    return p


def compare(got, want, mnemonic, skip_rbx):
    diff = []
    for r in (REGS if MODE == 64 else REGS[:8]):
        if skip_rbx and r == "rbx":
            continue
        if got[r] != want[r]:
            diff.append(f"{r} ladybug={got[r]:016x} unicorn={want[r]:016x}")
    mask = FLAGS
    if mnemonic in ROTATES:
        mask &= ~0x800
    if got["rflags"] & mask != want["rflags"] & mask:
        diff.append(f"rflags ladybug={got['rflags']:08x} unicorn={want['rflags']:08x}")
    if SSE_MODE:
        for n in range(16):
            if got[f"xmm{n}"] != want[f"xmm{n}"]:
                diff.append(f"xmm{n} ladybug={got[f'xmm{n}']:032x} unicorn={want[f'xmm{n}']:032x}")
        # The flags: unicorn's MXCSR never shows them (QEMU 5 keeps them
        # in its float status until STMXCSR), so only the controls.
        if (got["mxcsr"] ^ want["mxcsr"]) & ~0x3f:
            diff.append(f"mxcsr ladybug={got['mxcsr']:08x} unicorn={want['mxcsr']:08x}")
    return diff


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--programs", type=int, default=200)
    ap.add_argument("--length", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--mem", action="store_true")
    ap.add_argument("--mode", type=int, choices=(64, 32, 16), default=64)
    ap.add_argument("--sse", action="store_true", help="SSE to SSE3 on the XMM registers (64-bit)")
    a = ap.parse_args()
    global MODE, CODE, SCRATCH, STACK, SSE_MODE, XDATA
    MODE = a.mode
    SSE_MODE = a.sse
    if SSE_MODE and MODE != 64:
        ap.error("--sse is 64-bit only")
    if MODE != 64:
        # Everything below 64 KiB, which real mode reaches with no base.
        CODE, SCRATCH, STACK = 0x8000, 0xc000, 0x7000
    rng = random.Random(a.seed)
    t = Target()
    failures = checked = 0
    with tempfile.TemporaryDirectory() as d:
        mpath = os.path.join(d, "m.json")
        path = os.path.join(d, "code.bin")
        for prog in range(a.programs):
            regs, flags, body, notes = program(t, rng, a)
            code = b"".join(body) + b"\xf4"
            assert len(code) <= SCRATCH - CODE, "program too long for the scratch layout"
            if SSE_MODE:
                assert len(code) <= XDATA - CODE, "program too long for the xdata layout"
                code += b"\xf4" * (XDATA - CODE - len(code)) + xdata(rng)
            image = code + b"\xf4" * (SCRATCH - CODE - len(code)) + scratch_pattern()
            if MODE == 64:
                image += bytes(TABLES - CODE - len(image)) + page_tables()
            size = 0x10000 if MODE == 64 else 0x8000
            json.dump({"name": "x86-fuzz", "arch": "x86_64", "cpu": "qemu64", **({"fpu": "sse"} if SSE_MODE else {}),
                       "memory": [{"name": "ram", "kind": "ram", "base": "0x0", "size": hex(size)},
                                  {"name": "code", "kind": "ram", "base": hex(CODE), "size": hex(size)}],
                       "flash": "code", "unmapped": "fault",
                       "entry_state": entry_state(regs, flags)}, open(mpath, "w"))
            open(path, "wb").write(image)
            # A fault stops the run where unicorn stops (not delivered).
            lb = subprocess.run(timeout=120, args=[a.ladybug, "emu", "--machine", mpath, "--trace", "--stop-on-fault",
                                 "--max-insns", "100000", path],
                                capture_output=True, text=True)
            lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
            stop = next((l for l in reversed(lb.stderr.splitlines()) if l.startswith("stop:")), "")
            after = {}
            for l in lines:
                st = lb_state(l)
                after[st["pc"]] = st
            u = Uc(UC_ARCH_X86, {64: UC_MODE_64, 32: UC_MODE_32, 16: UC_MODE_16}[MODE])
            u.mem_map(0, size)
            u.mem_map(CODE, size)
            u.mem_write(CODE, image)
            if MODE == 64:
                for r, v in zip(UREG, regs):
                    u.reg_write(r, v)
                u.reg_write(X.UC_X86_REG_RFLAGS, flags)
                if SSE_MODE:
                    u.reg_write(X.UC_X86_REG_MXCSR, 0x1f80)     # unicorn's reset leaves 0
            else:
                for r32, v in zip(REGS32, regs):
                    u.reg_write(getattr(X, "UC_X86_REG_" + r32.upper()), v)
                u.reg_write(X.UC_X86_REG_EFLAGS, flags)
            pc = CODE
            for b, note in zip(body, notes):
                try:
                    u.emu_start(pc, pc + len(b), count=1)
                except UcError as err:
                    if f"at pc=0x{pc:08x}" in stop:
                        break  # a #DE, or a BT* offset into unmapped memory, both stopped at
                    failures += 1
                    print(f"program {prog}: unicorn failed at {note!r} ({b.hex()}, 0x{pc:x}): {err}; ladybug {stop}")
                    break
                got = after.get(pc)
                m = re.search(r"mem-fault \w+ 0x([0-9a-f]+) .* at pc=0x%08x" % pc, stop)
                if got is None and m and not canonical(int(m.group(1), 16)):
                    break  # a non-canonical address: #GP to QEMU 11, X86-3's
                if got is None:
                    failures += 1
                    print(f"program {prog}: unicorn ran {note!r} at 0x{pc:x}, ladybug never did ({stop})")
                    break
                checked += 1
                mnemonic = note.split()[0]
                diff = compare(got, uc_state(u), mnemonic, a.mem)
                if mnemonic in ROTATES:
                    # OF was not compared: carry ladybug's on, so the next
                    # comparison is not of QEMU 5's.
                    fr = X.UC_X86_REG_RFLAGS if MODE == 64 else X.UC_X86_REG_EFLAGS
                    fl = u.reg_read(fr)
                    u.reg_write(fr, (fl & ~0x800) | (got["rflags"] & 0x800))
                if diff:
                    failures += 1
                    if failures <= 10:
                        print(f"program {prog}, after {note!r} ({b.hex()}) at 0x{pc:x}: " + ", ".join(diff))
                    break
                pc += len(b)
    # The verdict last (tests/firmware/percommit.py reads the last line).
    print(f"{a.programs} programs, {checked} instructions compared, {failures} programs differing")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
