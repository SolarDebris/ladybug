#!/usr/bin/env python3
"""Diff ladybug's Xtensa disassembler against binutils' objdump (PLAN.md M20,
XT-6): capstone 5 has no Xtensa, so the reference is the objdump of
firmware/build_xtensa.sh's toolchain (the dc233c overlay's binutils).

    tools/xtensa_disas_diff.py [--core dc233c|lx106|esp32] [--n N] [--seed S]
                               [--ladybug BIN] [--objdump OBJDUMP] [--elf F]

Random instructions -- each a random first byte's length of random bytes,
op0 14 and 15 left out (no length) -- go to a flat file at 0x1000, or the
executable segments of --elf (a kernel's vmlinux, the tests). Both
disassemble it; every line ladybug decodes must be objdump's, mnemonic and
operands. A line objdump decodes and ladybug leaves undecoded is a coverage
gap, counted. The dc233c objdump decodes all of dc233c's ISA; for lx106 the
lines are those ladybug decodes for lx106 (a subset: what the lx106 lacks
must be what ladybug leaves undecoded, which the lifter's illegal
instruction exception checks against QEMU).

Exit 0 when no line differs.
"""
from __future__ import annotations

import argparse
import os
import random
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "firmware", "images", "_build", "xtensa", "host", "bin")
OBJDUMP = os.path.join(TOOLS, "xtensa-buildroot-linux-uclibc-objdump")
ESP32_OBJDUMP = os.path.join(ROOT, "firmware", "images", "_tools", "espressif", "tools", "xtensa-esp-elf",
                             "esp-14.2.0_20260121", "xtensa-esp-elf", "bin", "xtensa-esp32-elf-objdump")
# The ESP32-S3's (PLAN.md M23, ESP-3): its TIE and format_32.
ESP32S3_OBJDUMP = ESP32_OBJDUMP.replace("xtensa-esp32-elf-", "xtensa-esp32s3-elf-")



def norm(s):
    return re.sub(r"\s+", " ", s.strip())


def objdump_lines(objdump, path, base, elf):
    if elf:
        cmd = [objdump, "-d", "--no-show-raw-insn", path]
    else:
        cmd = [objdump, "-D", "-b", "binary", "-m", "xtensa", f"--adjust-vma={base:#x}", path]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    res = {}
    for line in out.splitlines():
        parts = line.split("\t")
        m = re.match(r"^\s*([0-9a-f]+):$", parts[0])
        if not m or len(parts) < 2:
            continue
        # The raw bytes are a column of their own unless left out (ELF).
        text = " ".join(parts[1:] if elf else parts[2:])
        # objdump's symbolised targets: "0x1234 <sym+0x4>" -> "0x1234".
        text = re.sub(r"\s*<[^>]*>", "", text)
        # A literal's comment: "(1234 ...)".
        text = re.sub(r"\s*\(.*\)$", "", text)
        res[int(m.group(1), 16)] = norm(text)
    return res


def ladybug_lines(ladybug, core, path, base):
    out = subprocess.run([ladybug, "disas", "--arch", "xtensa-" + core, "--base", hex(base), path],
                         capture_output=True, text=True, check=True).stdout
    res = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        res[int(parts[0].strip().rstrip(":"), 16)] = norm(" ".join(parts[2:]))
    return res


def random_stream(rng, n, s3=False):
    """Random instructions; for the esp32s3 also format_32's 4-byte ones (op0
    14, 15) and, as often as the rest, op0 4 (MAC16's and most of the TIE's
    24-bit encodings), so the vector unit's opcodes come up."""
    out = bytearray()
    while n:
        b0 = rng.randrange(256)
        if s3 and rng.randrange(3) == 0:
            b0 = (b0 & 0xf0) | 4
        op0 = b0 & 15
        if op0 >= 14 and not s3:
            continue
        ln = 4 if op0 >= 14 else 3 if op0 < 8 else 2
        out.append(b0)
        out += bytes(rng.randrange(256) for _ in range(ln - 1))
        n -= 1
    return bytes(out)


def elf_lines(objdump, path):
    """objdump's view of an ELF's code (its own symbolised form), and a flat
    copy of each executable section for ladybug: [(addr, bytes)]."""
    from elftools.elf.elffile import ELFFile
    secs = []
    with open(path, "rb") as f:
        e = ELFFile(f)
        for s in e.iter_sections():
            if s["sh_flags"] & 0x4 and s["sh_type"] == "SHT_PROGBITS" and s.data_size:
                secs.append((s["sh_addr"], s.data()))
    return secs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--core", default="dc233c", choices=("dc233c", "lx106", "esp32", "esp32s3"))
    ap.add_argument("--n", type=int, default=100000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--ladybug", default=os.path.join(ROOT, "zig-out", "bin", "ladybug"))
    ap.add_argument("--objdump", default=None, help="default: the Buildroot toolchain's (ESP-IDF's for esp32)")
    ap.add_argument("--elf", help="disassemble this ELF's code instead of random words")
    ap.add_argument("--show", type=int, default=20, help="differences to print")
    a = ap.parse_args(argv)
    if a.objdump is None:
        # The esp32 core's ISA (booleans, the FPU) is in ESP-IDF's toolchain's
        # objdump (firmware/build_esp32.sh), not Buildroot's.
        a.objdump = {"esp32": ESP32_OBJDUMP, "esp32s3": ESP32S3_OBJDUMP}.get(a.core, OBJDUMP)
    if not os.path.exists(a.objdump):
        print(f"xtensa_disas_diff: no {a.objdump} (firmware/build_xtensa.sh)")
        return 77  # skipped (percommit.py)
    with tempfile.TemporaryDirectory() as d:
        chunks = []
        if a.elf:
            chunks = elf_lines(a.objdump, a.elf)
        else:
            chunks = [(0x1000, random_stream(random.Random(a.seed), a.n, a.core == "esp32s3"))]
        ref = {}
        if a.elf:
            ref = objdump_lines(a.objdump, a.elf, 0, True)
        got = {}
        for i, (base, data) in enumerate(chunks):
            p = os.path.join(d, f"c{i}.bin")
            with open(p, "wb") as f:
                f.write(data)
            if not a.elf:
                ref.update(objdump_lines(a.objdump, p, base, False))
            got.update(ladybug_lines(a.ladybug, a.core, p, base))
    diffs = gaps = same = 0
    for addr, text in sorted(got.items()):
        want = ref.get(addr)
        if want is None:
            continue
        if a.elf and (want == "" or want.startswith((".byte", ".word", ".literal"))):
            continue
        undecoded = text.startswith(".word") or text.startswith(".byte")
        if undecoded:
            # objdump says "excw" for an encoding it cannot decode.
            if not want.startswith((".byte", ".word")) and want != "excw":
                gaps += 1
            continue
        if a.elf:
            # objdump's ELF listing gives targets without the 0x; and what
            # it shows as data (a literal pool) is not compared.
            if want in ("",) or want.startswith((".byte", ".word", ".literal")):
                continue
            text, want = text.replace("0x", ""), want.replace("0x", "")
        if text != want:
            diffs += 1
            if diffs <= a.show:
                print(f"{addr:08x}: ladybug {text!r}\n          objdump {want!r}")
        else:
            same += 1
    print(f"xtensa_disas_diff ({a.core}): {same} lines agree, {diffs} differ, "
          f"{gaps} objdump decodes and ladybug does not")
    return 0 if diffs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
