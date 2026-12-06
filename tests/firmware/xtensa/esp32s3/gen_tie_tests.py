#!/usr/bin/env python3
"""The ESP32-S3 TIE's ISA tests (PLAN.md M23, ESP-3), generated.

    gen_tie_tests.py OUTDIR

Writes t_tie0.S .. t_tieN.S: every TIE opcode the fork translates
(src/arch/xtensa/gen/tie_esp32s3.zig, from translate_tie_esp32s3.c), each
several times with random operands -- Q registers (aliasing allowed),
immediates from the operand's own encodings, address registers in the
test's buffer, data registers random -- from a fixed seed. Each case loads
Q0-Q7, the accumulators, UA_STATE, SAR_BYTE, FFT_BIT_WIDTH, GPIO_OUT and
SAR from its data block, runs the instruction, and reads everything back
into a4 (EE.MOVI.32.A, RUR, RFR, the buffer words it may have stored), so
a trace of a4 shows every bit the instruction can change. Run by
esp32_isa.py's S3 tests against the fork's -M esp32s3 -kernel.
"""
from __future__ import annotations

import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
ISA = os.path.join(REPO, "src", "arch", "xtensa", "gen", "tie_esp32s3.zig")
SEED = 0x53e3
PER_OP = 3
FILES = 5

src = open(ISA).read()
names = re.findall(r'^    "([^"]+)",$', src[src.index("pub const names"):src.index("pub const Op")], re.M)
tables = {m.group(1): [int(x) for x in m.group(2).split(",") if x.strip()]
          for m in re.finditer(r"^const (t_\w+) = \[_\]u32\{ ([^}]*) \};", src, re.M)}
ops = {}
body = src[src.index("pub fn operands"):src.index("pub const Xl")]
for m in re.finditer(r"^        \.(\w+) => &\.\{(.*)\},$", body, re.M):
    opnds = []
    for chunk in m.group(2).split(".{ .name = ")[1:]:
        o = re.match(r'"([^"]+)", \.kind = \.(\w+), \.io = \.(\w+),', chunk)
        t = re.search(r"\.table = &(\w+)", chunk)
        opnds.append(dict(name=o.group(1), kind=o.group(2), io=o.group(3), table=t.group(1) if t else None))
    ops[m.group(1)] = opnds
sems = {m.group(1): (m.group(2), [int(x) for x in (m.group(3) or "0,0,0,0").split(",")])
        for m in re.finditer(r"^        \.(\w+) => \.\{ \.xl = \.(\w+)(?:, \.par = \.\{ ([0-9, ]+) \})? \},$", src, re.M)}
idents = {re.sub(r"[^a-z0-9]", "_", n.lower()): n for n in names}

# The address operand of each translator (its index), and the step (an AR
# for the .xp forms) -- what lift.zig's tieOp reads as addresses.
ADDR = {
    "vld_64_s3": 1, "vld_128_s3": 1, "ld_usar_128_s3": 1, "vst_64_s3": 1, "vst_128_s3": 1,
    "ld_qr_s3": 1, "st_qr_s3": 1, "ldqa_128_s3": 0, "vldbc_s3": 1, "vldhbc_s3": 2,
    "fft_vst_decp_s3": 1, "srcq_128_st_s3": 2, "r2bf_st_s3": 3, "fft_cmul_ld_s3": 1,
    "fft_cmul_st_s3": 3, "fft_ams_s16_ld_incp": 1, "fft_ams_s16_ld_decp": 1,
    "fft_ams_s16_ld_incp_uaup": 1, "fft_ams_s16_st_incp": 3, "ld_accx_ip_s3": 0,
    "ld_qacc_x_h_32_ip_s3": 0, "ld_qacc_x_l_128_ip_s3": 0, "st_qacc_x_h_32_ip_s3": 0,
    "st_qacc_x_l_128_ip_s3": 0, "st_accx_ip_s3": 0, "ld_ua_state_ip_s3": 0,
    "st_ua_state_ip_s3": 0, "ldxq_32_s3": 2, "stxq_32_s3": 2,
    "ldf_128_ip": 4, "ldf_128_xp": 4, "stf_128_ip": 4, "stf_128_xp": 4,
    "ldf_64_ip": 2, "ldf_64_xp": 2, "stf_64_ip": 2, "stf_64_xp": 2,
}
# Translators with an address only in their incp/ip/xp forms (operand 1).
ADDR_IF_MODE = {"vadds_s3", "vmul_s3", "vmax_s3", "vmin_s3", "cmul_s3", "vmulas_accx_s3",
                "vmulas_qacc_s3", "vsmulas_qacc_s3", "src_q_s3"}
# Data registers that are shift counts or byte shifts: small values (the
# fork shifts by them in C, reads outside its arrays past 16).
SHIFT = {("srcmb_qacc_s3", 1): 32, ("vrelu_s3", 2): 32, ("vprelu_s3", 3): 32,
         ("sxcxxp_2q_s3", 2): 15, ("srs_accx_s3", 1): 64}
BUF = 1024


def mode_has_addr(xl, par):
    if xl not in ADDR_IF_MODE:
        return False
    if xl == "cmul_s3":
        return par[0] != 0
    if xl == "src_q_s3":
        return par[0] != 0
    return par[1] != 0


class Case:
    def __init__(self, rng, ident, n):
        self.rng, self.ident, self.n = rng, ident, n
        self.name = idents[ident]
        self.opnds = ops[ident]
        self.xl, self.par = sems[ident]

    def gen(self, out, data):
        rng = self.rng
        lab = f"c{self.n}"
        # The case's data block: Q0-Q7, QACC_L, QACC_H, ACCX, UA_STATE, SAR
        # and the rest.
        words = [rng.getrandbits(32) for _ in range(32 + 10 + 2 + 4)]
        extra = [rng.randrange(16), rng.randrange(17), rng.getrandbits(8), rng.randrange(64)]
        data.append(f"\t.align 16\n{lab}_data:\n" + "".join(f"\t.word 0x{w:08x}\n" for w in words + extra))
        out.append(f"\t/* {self.n}: {self.name} */")
        out.append(f"\tl32r\ta2, .L{lab}")
        for q in range(8):
            out.append(f"\tee.vld.128.ip\tq{q}, a2, 16")
        for i, r in enumerate([f"qacc_l_{k}" for k in range(5)] + [f"qacc_h_{k}" for k in range(5)] +
                              ["accx_0", "accx_1"] + [f"ua_state_{k}" for k in range(4)] +
                              ["sar_byte", "fft_bit_width", "gpio_out"]):
            out.append(f"\tl32i\ta4, a2, {i * 4}")
            out.append(f"\twur.{r}\ta4")
        out.append(f"\tl32i\ta4, a2, {19 * 4}")
        out.append("\twsr.sar\ta4")
        # Operands.
        addr_i = ADDR.get(self.xl)
        if addr_i is None and mode_has_addr(self.xl, self.par):
            addr_i = 1 if not (self.xl == "src_q_s3" and self.par[0] == 0) else None
        free = list(range(5, 16))
        rng.shuffle(free)
        txt = []
        stores = False
        written = {"qr": set(), "fr": set()}

        def pick(kind, n, io):
            # The assembler refuses two writes to one register; inputs may
            # alias anything.
            while True:
                r = rng.randrange(n)
                if io == "in" or r not in written[kind]:
                    break
            if io != "in":
                written[kind].add(r)
            return r

        for i, o in enumerate(self.opnds):
            k = o["kind"]
            if k == "qr":
                txt.append(f"q{pick('qr', 8, o['io'])}")
            elif k == "fr":
                txt.append(f"f{pick('fr', 16, o['io'])}")
            elif k == "imm":
                t = tables[o["table"]]
                txt.append(str(_signed(rng.choice(t))))
            else:
                r = free.pop()
                txt.append(f"a{r}")
                if i == addr_i:
                    off = BUF // 2 + rng.randrange(-96, 96)
                    out.append(f"\tl32r\ta{r}, .Lbuf")
                    out.append(f"\taddi\ta{r}, a{r}, {off}")
                    self.addr_off = off
                elif o["io"] != "out":
                    lim = SHIFT.get((self.xl, i))
                    if lim:
                        out.append(f"\tmovi\ta{r}, {rng.randrange(lim)}")
                    elif (addr_i is not None and i == addr_i + 1 and self.xl not in ("fft_ams_s16_st_incp",)) or \
                            self.xl in ("fft_cmul_st_s3",) and i == 4:
                        out.append(f"\tmovi\ta{r}, {rng.randrange(-64, 64) * 4}")
                    else:
                        out.append(f"\tl32r\ta{r}, .L{lab}_ar{i}")
                        data.append(f"\t.align 4\n.L{lab}_ar{i}_v:\n\t.word 0x{rng.getrandbits(32):08x}\n")
                        out.literals.append((f".L{lab}_ar{i}", f".L{lab}_ar{i}_v"))
        if self.xl in ("ldxq_32_s3", "stxq_32_s3"):
            # The index lane (sel8 of qs): a small value, so the address is
            # in the buffer.
            qs = txt[1]
            sel8 = int(txt[4])
            out.append(f"\tmovi\ta4, {rng.randrange(-8, 8) & 0xffff}")
            out.append(f"\tee.movi.32.q\t{qs}, a4, {sel8 // 2}")
        out.append(f"\t{self.name}\t" + ", ".join(txt))
        # Read everything back into a4.
        for q in range(8):
            for s in range(4):
                out.append(f"\tee.movi.32.a\tq{q}, a4, {s}")
        for r in ([f"qacc_l_{k}" for k in range(5)] + [f"qacc_h_{k}" for k in range(5)] +
                  ["accx_0", "accx_1"] + [f"ua_state_{k}" for k in range(4)] +
                  ["sar_byte", "fft_bit_width", "gpio_out"]):
            out.append(f"\trur.{r}\ta4")
        if any(o["kind"] == "fr" for o in self.opnds):
            for f in range(16):
                out.append(f"\trfr\ta4, f{f}")
        if addr_i is not None:
            base = (self.addr_off & ~15) - 16
            out.append("\tl32r\ta4, .Lbuf")
            for k in range(12):
                out.append(f"\tl32i\ta5, a4, {base + 4 * k}")
        out.literals.append((f".L{lab}", f"{lab}_data"))


def _signed(v):
    return v - (1 << 32) if v & 0x80000000 else v


class Out(list):
    def __init__(self):
        super().__init__()
        self.literals = []


def main():
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    rng = random.Random(SEED)
    idents_sorted = sorted(ops)
    chunks = [idents_sorted[i::FILES] for i in range(FILES)]
    n = 0
    for fi, chunk in enumerate(chunks):
        out = Out()
        data = []
        for ident in chunk:
            for _ in range(PER_OP):
                Case(rng, ident, n).gen(out, data)
                n += 1
        lit = "".join(f"\t.literal {a}, {b}\n" for a, b in out.literals)
        text = f"""/*
 * t_tie{fi}: the ESP32-S3 TIE, generated by gen_tie_tests.py (seed 0x{SEED:x}):
 * {len(chunk)} opcodes, {PER_OP} cases each. Prints DONE.
 */
\t.section .text, "ax"
\t.literal_position
\t.literal .Lbuf, buf
\t.literal .Luart, 0x60000000
{lit}\t.align 4
\t.global _start
_start:
\tmovi\ta0, 0
""" + "\n".join(out) + """
\t/* DONE on UART0. */
\tl32r\ta2, .Luart
\tmovi\ta3, 'D'
\ts8i\ta3, a2, 0
\tmovi\ta3, 'O'
\ts8i\ta3, a2, 0
\tmovi\ta3, 'N'
\ts8i\ta3, a2, 0
\tmovi\ta3, 'E'
\ts8i\ta3, a2, 0
\tmovi\ta3, '\\n'
\ts8i\ta3, a2, 0
\tmemw
done:
\tj\tdone

\t.section .data
\t.align 16
buf:
""" + "".join(f"\t.word 0x{random.Random(SEED + k).getrandbits(32):08x}\n" for k in range(BUF // 4)) + "".join(data)
        with open(os.path.join(outdir, f"t_tie{fi}.S"), "w") as f:
            f.write(text)
    print(f"gen_tie_tests: {n} cases in {FILES} files")


if __name__ == "__main__":
    main()
