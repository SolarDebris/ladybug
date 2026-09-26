#!/usr/bin/env python3
"""Cross-check `ladybug disas` (the Thumb-2 decoder) against capstone.

    tests/firmware/disas_check.py [--ladybug BIN] [-v] image.elf [...]
    tests/firmware/disas_check.py --all        # every test ELF + Cortex-M corpus ELF

For each line ladybug prints (address, encoding, mnemonic, operands), capstone
decodes the same bytes at the same address (M-profile Thumb, IT-state
tracked by capstone itself), and the two are compared on:

    length    16- vs 32-bit decode of the same halfword
    mnemonic  after dropping .w/.n qualifiers
    operands  after whitespace/case/immediate normalisation (reported
              separately: formatting differences are not decode bugs, but a
              wrong register or immediate is)

Prints a per-image summary and the first few mismatches of each kind.
Exit status 1 if any length or mnemonic mismatch was seen.
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import subprocess
import sys

import capstone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
LINE_RE = re.compile(r"^([0-9a-f]{8}):\s+([0-9a-f]{4})(?: ([0-9a-f]{4}))?\s+(\S+)\s*(.*)$")


ALIAS = {"addw": "add", "subw": "sub"}


def norm_mn(m: str) -> str:
    m = m.lower()
    for q in (".w", ".n"):
        if m.endswith(q):
            m = m[: -len(q)]
    # condition-code synonyms: hs == cs, lo == cc
    if len(m) > 2 and m[-2:] in ("hs", "lo") and m not in ("vcvt",):
        m = m[:-2] + {"hs": "cs", "lo": "cc"}[m[-2:]]
    return ALIAS.get(m, m)


def norm_imm(tok: str) -> str:
    def conv(m):
        v = int(m.group(1), 0)
        return "#" + str(v if v < 0x80000000 else v - (1 << 32))
    return re.sub(r"#(-?(?:0x[0-9a-f]+|\d+))", conv, tok)


REG_ALIAS = {"r9": "sb", "r10": "sl", "r11": "fp", "r12": "ip", "r13": "sp", "r14": "lr",
             "r15": "pc"}


def norm_ops(o: str, mn: str = "") -> str:
    o = o.split(";")[0].lower().replace(" ", "")
    if mn in ("adr",):
        return ""                     # absolute target vs pc offset: not comparable
    if mn in ("isb", "dsb", "dmb"):
        o = "" if o in ("", "sy") else o
    if mn == "msr" or mn == "mrs":
        o = o.replace("apsr_nzcvq", "apsr")
    if mn.startswith("it"):
        o = {"hs": "cs", "lo": "cc"}.get(o, o)
    o = re.sub(r"\br(9|1[0-5])\b", lambda m: REG_ALIAS["r" + m.group(1)], o)
    # branch targets: capstone writes "#0x..", ladybug a bare address
    if mn.startswith(("b", "cb")) and not o.startswith("#") and re.fullmatch(r"(\w+,)?0x[0-9a-f]+", o):
        o = re.sub(r"(0x[0-9a-f]+)$", r"#\1", o)
    # "op rd, rd, x" == "op rd, x" (Thumb 2-operand forms)
    parts = o.split(",")
    if len(parts) >= 3 and parts[0] == parts[1] and "[" not in o and "{" not in o:
        o = ",".join(parts[1:])
    o = norm_imm(o)
    o = re.sub(r",#0\]", "]", o)       # [rn, #0] == [rn]
    return o


def ladybug_lines(bin_, image):
    p = subprocess.run([bin_, "disas", image], capture_output=True, text=True)
    out = []
    for line in p.stdout.splitlines():
        m = LINE_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            hw = [int(m.group(2), 16)] + ([int(m.group(3), 16)] if m.group(3) else [])
            out.append((addr, hw, m.group(4), m.group(5)))
    return out, p.returncode, p.stderr.strip()


def check(bin_, image, verbose, show=5):
    lines, rc, err = ladybug_lines(bin_, image)
    stats = dict(total=len(lines), length=0, mnemonic=0, operands=0, lb_undef=0, cs_undef=0)
    ex = {k: [] for k in ("length", "mnemonic", "operands", "lb_undef", "cs_undef")}
    for addr, hw, mn, ops in lines:
        code = b"".join(h.to_bytes(2, "little") for h in hw)
        # give capstone the following halfword too, so a 16/32 disagreement shows
        # a fresh handle per instruction: capstone carries IT state across
        # calls on one handle, which would make it reject valid decodes
        md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
        insns = list(md.disasm(code + b"\x00\xbf", addr, count=1))
        lb_undef = mn.startswith(("udf", "undefined", "unknown", ".inst", "<"))
        if not insns:
            if not lb_undef:
                stats["cs_undef"] += 1
                ex["cs_undef"].append(f"{addr:08x}: {code.hex()} ladybug='{mn} {ops}' capstone=(invalid)")
            continue
        i = insns[0]
        if lb_undef and not i.mnemonic.startswith("udf"):
            stats["lb_undef"] += 1
            ex["lb_undef"].append(f"{addr:08x}: {i.bytes.hex()} ladybug='{mn} {ops}' capstone='{i.mnemonic} {i.op_str}'")
            continue
        if i.size != len(code):
            stats["length"] += 1
            ex["length"].append(f"{addr:08x}: ladybug {len(code)}B '{mn} {ops}' capstone {i.size}B '{i.mnemonic} {i.op_str}'")
            continue
        a_mn, b_mn = norm_mn(mn), norm_mn(i.mnemonic)
        # equivalent spellings: ADR vs ADDW/SUBW Rd, PC, #imm; NOP vs an
        # unallocated hint (which executes as NOP)
        if (a_mn == "adr" and b_mn in ("add", "sub") and ", pc," in i.op_str) or \
                (a_mn == "nop" and b_mn == "hint"):
            continue
        if a_mn != b_mn:
            stats["mnemonic"] += 1
            ex["mnemonic"].append(f"{addr:08x}: {code.hex()} ladybug='{mn} {ops}' capstone='{i.mnemonic} {i.op_str}'")
            continue
        if norm_ops(ops, norm_mn(mn)) != norm_ops(i.op_str, norm_mn(i.mnemonic)):
            stats["operands"] += 1
            ex["operands"].append(f"{addr:08x}: {code.hex()} ladybug='{mn} {ops}' capstone='{i.mnemonic} {i.op_str}'")
    return stats, ex, rc, err


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", default=os.path.join(ROOT, "zig-out", "bin", "ladybug"))
    ap.add_argument("--all", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("images", nargs="*")
    a = ap.parse_args(argv)
    imgs = list(a.images)
    if a.all:
        imgs += sorted(glob.glob(os.path.join(HERE, "build", "lm3s6965evb", "*.elf")))
        imgs += sorted(glob.glob(os.path.join(ROOT, "firmware", "images", "cortex-m", "*.elf")))
        import json
        cj = os.path.join(ROOT, "firmware", "corpus.json")
        if os.path.exists(cj):
            for e in json.load(open(cj))["images"]:
                p = os.path.join(ROOT, "firmware", e["image"])
                if p not in imgs and os.path.exists(p):
                    imgs.append(p)
    bad = False
    print(f"{'image':<40} {'insns':>7} {'length':>6} {'mnem':>6} {'ops':>6} {'lb-undef':>8} {'cs-undef':>8}")
    all_ex = {}
    for img in imgs:
        st, ex, rc, err = check(a.ladybug, img, a.verbose)
        name = os.path.relpath(img, ROOT)[-40:]
        print(f"{name:<40} {st['total']:>7} {st['length']:>6} {st['mnemonic']:>6} "
              f"{st['operands']:>6} {st['lb_undef']:>8} {st['cs_undef']:>8}"
              + (f"   (exit {rc}: {err[:60]})" if rc else ""))
        bad |= bool(st["length"] or st["mnemonic"])
        for k, v in ex.items():
            all_ex.setdefault(k, []).extend(v[:3 if not a.verbose else 50])
    for k, v in all_ex.items():
        if v:
            print(f"\n-- {k} mismatches (examples)")
            for line in v[: 12 if not a.verbose else 200]:
                print("  " + line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
