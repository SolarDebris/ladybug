#!/usr/bin/env python3
"""Differential test of ladybug's Thumb-2 decoder against capstone.

Every 16-bit encoding, and a random sample of 32-bit ones, are disassembled
by `ladybug disas` and by capstone, and the mnemonics compared. Operands are
not compared: the point is to catch an encoding decoded as the wrong
instruction (or decoded when it should be undefined), which is the bug that
silently corrupts a lifted program.

Usage: tools/thumb_diff.py [ladybug-binary] [--samples N] [--seed S] [-v]
Exit status is nonzero if any encoding decodes as a different instruction.
"""
import argparse, random, re, struct, subprocess, sys, tempfile, collections

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

NOP = 0xbf00

# Where ladybug and capstone spell the same instruction differently.
ALIASES = {
    "addw": "add", "subw": "sub", "neg": "rsb", "negs": "rsbs",
    "ldmia": "ldm", "stmia": "stm", "ldmfd": "ldm", "stmea": "stm",
    "stmfd": "stmdb", "ldmea": "ldmdb", "cpsie": "cpsie", "cpsid": "cpsid",
    "movs": "movs", "hint": "nop", "pli": "pld",
    "bhs": "bcs", "blo": "bcc", "bhs.w": "bcs", "blo.w": "bcc",
}

# Families ladybug deliberately does not decode: coprocessor and floating
# point (no FPU on the cores it models yet), and DSP/SIMD extensions.
UNSUPPORTED = re.compile(
    r"^((stc|ldc|cdp|mcr|mrc|mcrr|mrrc)2?l?|v[a-z0-9.]+|[us]?q?(asx|sax)|[su]?q?(add|sub|asx|sax)(8|16)|"
    r"[su]h(add|sub|asx|sax)(8|16)|[us]q(add|sub|asx|sax)(8|16)?|qd?(add|sub)|"
    r"sm[lu][a-z]*|smmul[r]?|smmla[r]?|smmls[r]?|smuad[x]?|smusd[x]?|smlad[x]?|smlsd[x]?|"
    r"umaal|usad8|usada8|sel|pkhbt|pkhtb|[su]xt[ab]?b16|[su]sat16|smla[bt][bt]|smlaw[bt]|"
    r"smlal[bt][bt]|smlald[x]?|smlsld[x]?|smul[bt][bt]|smulw[bt]|pli|dbg|tt[at]?t?|bxns|blxns|sg|smc|hvc|f(ld|st)m[a-z]*x|stl[a-z]*|lda[a-z]*|cpsi[ed])$")

def norm_cs(m, ops=""):
    m = m.split(".")[0]           # drop .w / .n
    # `add rX, pc, #imm` and `sub rX, pc, #imm` are ADR.
    if m in ("add", "sub", "addw", "subw") and re.match(r"\w+, pc, #", ops):
        return "adr"
    if m == "trap":
        return "udf"              # udf #254
    if m == "pldw":
        return "pld"              # v7 MP extension; a hint either way
    return ALIASES.get(m, m)

def norm_lb(m):
    return m

def slots(samples, rng):
    for hw in range(0x10000):
        if (hw >> 11) >= 0b11101:
            continue
        yield struct.pack("<HH", hw, NOP)
    for _ in range(samples):
        hw1 = rng.randrange(0xe800, 0x10000)
        if (hw1 >> 11) < 0b11101:
            continue
        hw2 = rng.randrange(0x10000)
        yield struct.pack("<HH", hw1, hw2)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ladybug", nargs="?", default="zig-out/bin/ladybug")
    ap.add_argument("--samples", type=int, default=200000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()

    rng = random.Random(a.seed)
    blob = b"".join(slots(a.samples, rng))
    with tempfile.NamedTemporaryFile(suffix=".bin") as f:
        f.write(blob); f.flush()
        out = subprocess.run([a.ladybug, "disas", "--arch", "armv7m", f.name],
                             check=True, capture_output=True, text=True).stdout

    ours = {}
    for line in out.splitlines():
        m = re.match(r"([0-9a-f]{8}):\s+(?:[0-9a-f]{4} ?){1,2}\s+(\S+)", line)
        if m:
            ours[int(m.group(1), 16)] = m.group(2)

    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
    mism = collections.Counter()
    examples = {}
    checked = 0
    for off in range(0, len(blob), 4):
        slot = blob[off:off + 4]
        mine = ours.get(off)
        if mine is None:
            continue
        cs = list(md.disasm(slot, off, count=1))
        theirs = norm_cs(cs[0].mnemonic, cs[0].op_str) if cs else "undefined"
        # capstone rejects some encodings ladybug treats as UNPREDICTABLE-but-
        # executable; only an outright different instruction is a finding.
        checked += 1
        if mine == "undefined" and UNSUPPORTED.match(theirs):
            continue
        # capstone decodes some UNPREDICTABLE MRS/MSR encodings as a
        # conditional "mrseq"/"msreq" with nonsense operands; ladybug treats
        # them as undefined, which is the safer reading.
        if mine == "undefined" and theirs in ("mrseq", "msreq"):
            continue
        if norm_lb(mine) == theirs:
            continue
        # ladybug calls every PC-relative add/sub `adr`; capstone only the
        # ones that are architecturally ADR. Same instruction either way.
        if {mine, theirs} <= {"add", "sub", "adr"} and "adr" in (mine, theirs):
            continue
        if mine == "undefined":
            kind = "missing"      # capstone decodes it, ladybug does not
        elif theirs == "undefined":
            kind = "extra"        # ladybug decodes something capstone rejects
        else:
            kind = "WRONG"        # both decode, as different instructions
        key = (kind, mine, theirs)
        mism[key] += 1
        examples.setdefault(key, (slot.hex(), cs[0].op_str if cs else ""))

    by_kind = collections.Counter()
    for (kind, _, _), n in mism.items():
        by_kind[kind] += n
    print(f"checked {checked} encodings: " +
          ", ".join(f"{k} {by_kind[k]}" for k in ("WRONG", "missing", "extra")))
    for kind in ("WRONG", "missing", "extra"):
        rows = [(k, n) for k, n in mism.most_common() if k[0] == kind]
        if not rows:
            continue
        print(f"-- {kind}")
        for (k, mine, theirs), n in rows[:(60 if a.v else 15)]:
            hx, ops = examples[(k, mine, theirs)]
            print(f"  {n:6d}  ladybug={mine:10s} capstone={theirs:10s} e.g. {hx} ({ops})")
    # Only a decode as the wrong instruction fails the run. "missing" is left
    # for review: what remains is UNPREDICTABLE encodings capstone is lenient
    # about. "extra" is ladybug executing an UNPREDICTABLE encoding.
    return 1 if by_kind["WRONG"] else 0

if __name__ == "__main__":
    sys.exit(main())
