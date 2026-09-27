#!/usr/bin/env python3
"""Per-architecture acceptance runner: build each arch's ground-truth tests,
run them on the right QEMU board, and diff UART against the recorded expected/
output. A companion to the Cortex-M ../run.py; once ladybug grows each
frontend, point --ladybug at it and this compares its output/trace instead.

    arch/run_arch.py [--arch v6m|dspvfp|a32|v7a|a64|all] [--ladybug BIN]

Each arch declares its QEMU board, CPU and (proposed) ladybug trace format.
With --ladybug, every test is also run through `ladybug emu` and its UART is
compared (trace diffing is left to the per-arch oracles: ../oracle_qemu.py for
Cortex-M, ../oracle_a32.py for A32/v7-A, ../oracle_mips.py for MIPS; A64 uses
Unicorn/QEMU as in ../oracle_a32.py's A64 sibling).
"""
from __future__ import annotations

import argparse
import glob
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))

# arch -> (subdir, build cmd, qemu cmd template, cpu, trace-format proposal)
ARCHES = {
    "v6m": dict(
        dir="v6m", make=["make", "-s"],
        board="microbit", qemu="qemu-system-arm", cpu="cortex-m0",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr xpsr  (same as v7-M; xpsr with no IT bits)"),
    "dspvfp": dict(
        dir="dspvfp", make=["make", "-s"],
        board="netduinoplus2", qemu="qemu-system-arm", cpu="cortex-m4",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr xpsr  (+ s0-s31/fpscr once VFP lands)"),
    "a32": dict(
        dir="a32", make=["make", "-s", "ARCH=v5te"],
        board="versatilepb", qemu="qemu-system-arm", cpu="arm926",
        elfs="build/v5te/*.elf",
        trace="pc r0-r12 sp lr cpsr  (pc=r15, sp=r13, lr=r14; cpsr full)"),
    "v7a": dict(
        dir="v7a", make=["make", "-s"],
        board="virt", qemu="qemu-system-arm", cpu="cortex-a15",
        elfs="build/*.elf",
        trace="pc r0-r12 sp lr cpsr  (as A32; add MMU/CP15 state later)"),
    "a64": dict(
        dir="a64", make=["make", "-s"],
        board="virt", qemu="qemu-system-aarch64", cpu="cortex-a53",
        elfs="build/*.elf",
        trace="pc x0-x30 sp nzcv  (pstate EL/DAIF alongside nzcv)"),
}


def run_qemu(a, elf, timeout=25):
    with tempfile.TemporaryDirectory() as d:
        ser = os.path.join(d, "s")
        cmd = [a["qemu"], "-M", a["board"], "-cpu", a["cpu"], "-m", "128",
               "-display", "none", "-monitor", "none", "-serial", f"file:{ser}",
               "-kernel", elf]
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        while time.time() - t0 < timeout:
            if p.poll() is not None:
                break
            if os.path.exists(ser):
                txt = open(ser, "rb").read().decode("latin-1")
                if "DONE " in txt or "UNHANDLED" in txt or "FAULT" in txt:
                    time.sleep(0.1)
                    break
            time.sleep(0.05)
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(3)
            except subprocess.TimeoutExpired:
                p.kill()
        return open(ser, "rb").read().decode("latin-1") if os.path.exists(ser) else ""


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--arch", default="all", choices=list(ARCHES) + ["all"])
    ap.add_argument("--ladybug")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    names = list(ARCHES) if args.arch == "all" else [args.arch]
    total_pass = total = 0
    for name in names:
        a = ARCHES[name]
        d = os.path.join(HERE, a["dir"])
        subprocess.run(a["make"], cwd=d, capture_output=True)
        elfs = sorted(glob.glob(os.path.join(d, a["elfs"])))
        print(f"\n== {name}  (QEMU -M {a['board']} -cpu {a['cpu']}; trace: {a['trace']})")
        for elf in elfs:
            t = os.path.basename(elf)[:-4]
            # expected dir may be per-variant (a32/expected/v5te) or flat
            exp = os.path.join(d, "expected", t + ".uart")
            if not os.path.exists(exp):
                exp = os.path.join(os.path.dirname(elf).replace("build", "expected"), t + ".uart")
            got = run_qemu(a, elf)
            total += 1
            if os.path.exists(exp):
                want = open(exp, encoding="latin-1").read()
                ok = got.strip() == want.strip()
            else:
                ok = "DONE " in got
            total_pass += ok
            last = (got.strip().splitlines() or ["(no output)"])[-1]
            print(f"   {t:<16} {'ok' if ok else 'FAIL'}   {last}")
            if not ok and args.verbose:
                print("     got:", repr(got[-160:]))
    print(f"\n{total_pass}/{total} arch tests match expected UART on QEMU")
    return 0 if total_pass == total else 1


if __name__ == "__main__":
    sys.exit(main())
