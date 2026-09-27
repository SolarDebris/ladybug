#!/usr/bin/env python3
"""Check which encodings ladybug's ARMv6-M decoder accepts against LLVM's
thumbv6m disassembler: every 16-bit halfword, and every 32-bit first
halfword with random second halfwords plus the MRS/MSR/barrier space.

An encoding one side decodes and the other calls unknown is a difference.
The known, deliberate ones are listed in KNOWN and not counted:

  * BX/BLX with should-be-zero low bits set: ladybug keeps its v7-M choices
    (BX with bit 2 set is v8-M's BXNS, so undefined; BLX ignores bits 1:0).
  * MRS/MSR with a reserved SYSm: ladybug rejects it (UNPREDICTABLE), LLVM
    prints the number.
  * MRS/MSR of BASEPRI/FAULTMASK: absent on v6-M. LLVM rejects; ladybug,
    like QEMU's Cortex-M0, decodes them and makes them RAZ/WI.
  * UDF.W: undefined either way (ladybug decodes it as `udf`, which faults).
  * CPS with the A or should-be-zero bit set (`cpsie a`): an A-profile form;
    ladybug keeps its v7-M choice (undefined).
  * v8-M Baseline: BXNS/BLXNS/TT with should-be-zero bits set, and LDREX/
    STREX with SP or PC operands (UNPREDICTABLE): undefined, as in QEMU.

With --profile v8m.base the same check runs against LLVM's thumbv8m.base
(with the Security Extension), for ARMv8-M Baseline (Cortex-M23).

Usage: tools/thumb_v6m_decode_diff.py [--profile v6m|v8m.base] [--ladybug zig-out/bin/ladybug]
Needs llvm-objdump and llvm-objcopy. Exit status nonzero on an unknown
difference.
"""
import argparse, collections, os, random, re, struct, subprocess, sys, tempfile

KNOWN = {("llvm-only", "bx"), ("lb-only", "blx"), ("llvm-only", "msr"), ("llvm-only", "mrs"),
         ("lb-only", "mrs"), ("lb-only", "msr"), ("lb-only", "udf"), ("llvm-only", "cpsie"),
         ("llvm-only", "cpsid"),
         # ARMv8-M Baseline: BXNS/BLXNS and TT with their should-be-zero bits
         # set, and the exclusives with SP/PC operands, are UNPREDICTABLE;
         # ladybug (like QEMU) does not decode them, LLVM ignores the bits.
         ("llvm-only", "bxns"), ("llvm-only", "blxns"), ("llvm-only", "tt"), ("llvm-only", "ttt"),
         ("llvm-only", "tta"), ("llvm-only", "ttat"), ("llvm-only", "ldrex"), ("llvm-only", "strex")}


def encodings():
    hw16 = [struct.pack("<H", h) for h in range(0x10000) if (h >> 11) < 0b11101]
    rnd = random.Random(7)
    hw32 = []
    for h1 in range(0xe800, 0x10000):
        for _ in range(6):
            hw32.append(struct.pack("<HH", h1, rnd.getrandbits(16)))
    for opt in range(16):
        for base in (0x8f40, 0x8f50, 0x8f60):
            hw32.append(struct.pack("<HH", 0xf3bf, base | opt))
    for sysm in range(256):
        hw32.append(struct.pack("<HH", 0xf3ef, 0x8000 | sysm))
        hw32.append(struct.pack("<HH", 0xf380, 0x8800 | sysm))
    return hw16, hw32


def listing(cmd, pat):
    out = {}
    for line in subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines():
        m = re.match(pat, line)
        if m:
            out[int(m.group(1), 16)] = m.group(2).strip()
    return out


PROFILES = {
    "v6m": ("thumbv6m-none-eabi", [], "armv6m"),
    "v8m.base": ("thumbv8m.base-none-eabi", ["--mattr=+8msecext"], "armv8m.base"),
}


def compare(ladybug, blob, width, d, profile="v6m"):
    triple, mattr, lbarch = PROFILES[profile]
    path = os.path.join(d, f"w{width}.bin")
    obj = path + ".o"
    open(path, "wb").write(b"".join(blob))
    subprocess.run(["llvm-objcopy", "-I", "binary", "-O", "elf32-littlearm",
                    "--rename-section", ".data=.text,alloc,load,code", path, obj], check=True)
    hexw = r"[0-9a-f]{4}" if width == 2 else r"[0-9a-f]{4} [0-9a-f]{4}"
    llvm = listing(["llvm-objdump", f"--triple={triple}", *mattr, "-d", obj], rf"\s+([0-9a-f]+):\s+{hexw}\s+(.*)")
    lb = listing([ladybug, "disas", "--arch", lbarch, path], rf"([0-9a-f]{{8}}):\s+{hexw}\s+(.*)")
    diff, ex = collections.Counter(), {}
    for off, t in lb.items():
        lo = llvm.get(off)
        if lo is None or off % width:
            continue
        a, b = not t.startswith("undefined"), "<unknown>" not in lo
        if a != b:
            k = ("lb-only" if a else "llvm-only", (t if a else lo).split()[0])
            diff[k] += 1
            ex.setdefault(k, (t, lo))
    return len(lb), diff, ex


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--profile", choices=sorted(PROFILES), default="v6m")
    a = ap.parse_args()
    hw16, hw32 = encodings()
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        for width, blob in ((2, hw16), (4, hw32)):
            n, diff, ex = compare(a.ladybug, blob, width, d, a.profile)
            print(f"{width * 8}-bit: {n} encodings compared")
            for k, v in diff.most_common():
                known = k in KNOWN
                bad += 0 if known else v
                print(f"  {'known' if known else 'NEW  '} {k[0]:9} {k[1]:6} x{v}  e.g. ladybug '{ex[k][0]}' / llvm '{ex[k][1]}'")
    print("no unexpected differences" if not bad else f"{bad} unexpected differences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
