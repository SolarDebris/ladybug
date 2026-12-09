#!/usr/bin/env python3
"""The ESP32 core's ISA against Espressif's QEMU fork (PLAN.md M23, E2-2).

    esp32_isa.py --ladybug BIN [--core esp32|esp32s3] [--keep DIR]

Each test of tests/firmware/xtensa/esp32 (built here with ESP-IDF's
xtensa-esp32-elf toolchain from firmware/build_esp32.sh) runs on the fork
as `-M esp32 -kernel test.elf` (../oracle_esp32.py: both cores, -icount
shift=3,sleep=off) and on ladybug's machines/esp32.json with the ELF as its
image (the fork's -kernel: no ROM, a stub at the reset vector jumping to the
entry), for the fork's trace's instructions (DONE on UART0 where the fork
gets that far). The two traces must be the same, line for line: t_fpu puts every
result of the FPU (arithmetic, MADD/MSUB, the MKDADJ/MKSADJ steps, the
conversions with their scales, the compares, the flags through RUR FSR, in
the four rounding modes, over awkward operands), the boolean ops and the
post-increment loads and stores in an address register.

--core esp32s3 (PLAN.md M23, ESP-3) runs tests/firmware/xtensa/esp32s3 the
same way on the fork's -M esp32s3 and machines/esp32s3.json: t_smoke, and
t_tie0-4, gen_tie_tests.py's cases of every TIE opcode the fork translates
(the vector unit's state read back into a4 after each).

Exit 0 if every test agrees, 1 if one does not, 2 without the fork or the
toolchain.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
SRC = os.path.join(HERE, "esp32")
ORACLE = os.path.join(HERE, "..", "oracle_esp32.py")
QEMU = os.path.join(REPO, "firmware", "images", "_tools", "qemu-esp", "bin", "qemu-system-xtensa")
FLASH = os.path.join(REPO, "firmware", "images", "esp32", "hello_world", "flash.bin")
MACHINE = os.path.join(REPO, "machines", "esp32.json")
TESTS = ["t_fpu", "t_core", "t_clk", "t_smp"]
INSNS = 200_000
# The ESP32-S3's (ESP-3).
CORES = {
    "esp32": dict(src=SRC, flash=FLASH, machine=MACHINE, tests=TESTS),
    "esp32s3": dict(src=os.path.join(HERE, "esp32s3"),
                    flash=os.path.join(REPO, "firmware", "images", "esp32s3", "hello_world", "flash.bin"),
                    machine=os.path.join(REPO, "machines", "esp32s3.json"),
                    tests=["t_smoke", "t_tie0", "t_tie1", "t_tie2", "t_tie3", "t_tie4"]),
}


# The fork's host race (PLAN.md §7, M32 RW-1). t_smp's reset of the APP_CPU
# is QEMU's reset request: the vCPU stops and the main loop carries the
# reset out. Under -icount sleep=off the main loop also warps the virtual
# clock to the next timer's deadline whenever it finds every vCPU idle --
# here the eFuse read the reset started, 100 ms on (4,000,000 cycles of
# the 40 MHz CCOUNT) -- and whether it looks before the reset is done is
# the host's scheduling: about 1 run in 20 alone, 1 in 9 under the gate's
# load, the fork's clock has not jumped when t_smp first reads CCOUNT
# (0xe7 where ladybug, which takes the warp, reads 0x3d09df). Every other
# field of every line is the same. No -icount option pins it: align needs
# sleep=on, which makes the clock the host's (each run another CCOUNT).
# So when the fork took that branch -- the first difference is CCOUNT's
# register alone, short of ladybug's by the warp -- the fork runs again.
WARP_CYCLES = 4_000_000
RERUNS = {"t_smp": 4}   # fork runs at most; the other branch 4 times: ~1e-4


def fields(line):
    return dict(f.split("=", 1) for f in line.split() if "=" in f)


def fork_missed_warp(fork_line, lb_line):
    """The fork's line is ladybug's but for one register, which reads the
    warp's cycles fewer (within 64: the cycle count's rounding)."""
    a, b = fields(fork_line), fields(lb_line)
    if a.keys() != b.keys():
        return False
    diff = [k for k in a if a[k] != b[k]]
    if len(diff) != 1 or not re.fullmatch(r"a\d+", diff[0]):
        return False
    return abs(int(b[diff[0]], 16) - int(a[diff[0]], 16) - WARP_CYCLES) <= 64


def self_test():
    """fork_missed_warp on t_smp's two lines 723 (the fork's other branch,
    and ladybug's), and on what it must not excuse."""
    lb = "pc=4008007f a0=00000000 a9=003d09df a10=3ff48000 ps=00000000 cpu=0"
    cases = [(lb.replace("a9=003d09df", "a9=000000e7"), True),      # the other branch
             (lb.replace("a9=003d09df", "a9=000000e8"), True),
             (lb.replace("a9=003d09df", "a9=00000001"), False),     # another amount
             (lb.replace("a9=003d09df", "a9=007a12e7"), False),     # the fork ahead
             (lb.replace("a9=003d09df", "a9=000000e7").replace("a10=3ff48000", "a10=0"), False),
             (lb.replace("pc=4008007f", "pc=40080081"), False),
             (lb, False)]
    bad = [f for f, want in cases if fork_missed_warp(f, lb) != want]
    for f in bad:
        print(f"   self-test FAIL fork_missed_warp({f!r})")
    return not bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="leave the traces in this directory")
    ap.add_argument("--core", default="esp32", choices=sorted(CORES))
    ap.add_argument("--only", help="run only this test")
    a = ap.parse_args(argv)
    c = CORES[a.core]
    src, flash, machine = c["src"], c["flash"], c["machine"]
    tests = [a.only] if a.only else c["tests"]
    if not (os.path.exists(QEMU) and os.path.exists(flash)):
        print(f"esp32_isa: no fork or images (firmware/build_{a.core}.sh)")
        return 77
    if subprocess.run(["make", "-s", "-C", src], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode != 0:
        print("esp32_isa: cannot build the tests (firmware/build_esp32.sh's toolchain)")
        return 77
    work = a.keep or tempfile.mkdtemp(prefix="lb-esp32-isa-")
    os.makedirs(work, exist_ok=True)
    if not self_test():
        return 1
    bad = 0
    try:
        for t in tests:
            elf = os.path.join(src, "build", t + ".elf")
            ref = os.path.join(work, t + ".qemu.trace")
            missed = 0
            for run in range(RERUNS.get(t, 1)):
                q = subprocess.run([sys.executable, ORACLE, "--trace-file", ref, "--max-insns", str(INSNS),
                                    "--timeout", "300", "--done-regex", "DONE", "--workdir", work,
                                    "--machine", a.core, "--qemu-args", f"-kernel {elf}", flash],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True)
                with open(ref) as f:
                    want = f.read().splitlines()
                # A little further than the fork's lines: with two cores, a
                # line comes out at its core's next instruction (oracle_esp32.py).
                p = subprocess.run([a.ladybug, "emu", "--machine", machine, "--max-insns", str(len(want) + 64),
                                    "--trace", elf], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                got = [l for l in p.stderr.splitlines() if l.startswith("pc=")][:len(want)]
                n = next((i for i, (x, y) in enumerate(zip(want, got)) if x != y), min(len(want), len(got)))
                if t in RERUNS and n < min(len(want), len(got)) and fork_missed_warp(want[n], got[n]):
                    missed += 1
                    fw, lw = fields(want[n]), fields(got[n])
                    r = next(k for k in fw if fw[k] != lw[k])
                    print(f"   {t:12} the fork's run {run + 1} missed its reset's clock warp: line {n + 1}, "
                          f"{r}={fw[r]} (ladybug's {lw[r]}), the rest the same; the fork again")
                    continue
                break
            if a.keep:
                with open(os.path.join(work, t + ".ladybug.trace"), "w") as f:
                    f.write("\n".join(got) + "\n")
            # DONE where the fork got to it within the trace's instructions.
            done = ("DONE" in p.stdout) == ("DONE" in q.stdout)
            if n == len(want) == len(got) and done:
                note = f" (on its run {missed + 1}: the warp race above)" if missed else ""
                print(f"   {t:12} ok   trace: {len(want)} insns == the fork's{note}")
                continue
            bad += 1
            print(f"   {t:12} FAIL {'(no DONE) ' if not done else ''}first difference at line {n + 1} of {len(want)}")
            if n < len(want):
                print("      fork:    " + want[n][:200])
            if n < len(got):
                print("      ladybug: " + got[n][:200])
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{len(tests) - bad}/{len(tests)} {a.core} core tests agree with the fork")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
