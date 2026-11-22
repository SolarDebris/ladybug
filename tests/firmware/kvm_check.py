#!/usr/bin/env python3
"""KVM to the interpreter (PLAN.md M14, X86-5): every x86 test image
(tests/firmware/x86) under `ladybug kvmcheck --tenths` -- KVM runs it from
the reset vector, single-stepping; a session of the interpreter starts from
a KVM snapshot at the start and at every tenth of the run, and every
register is compared after every step (the first session to the halt,
the others to the next tenth; --to-end runs each to the halt, ten sessions
at once by the end). What hardware and QEMU may differ on is taken from KVM
and counted (src/x86_kvm.zig says what).

Skipped (exit 2) where /dev/kvm cannot be opened.

  kvm_check.py --ladybug L [--to-end] [--only t_alu,t_pf] [--jobs N]
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
X86 = os.path.join(HERE, "x86")
MACHINE = os.path.join(REPO, "machines", "x86-bare-reset.json")
TESTS = ("t_hello", "t_alu", "t_branch", "t_ldst", "t_muldiv", "t_string", "t_atomic",
         "t_mode", "t_trap", "t_pf", "t_user")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", default=os.path.join(REPO, "zig-out", "bin", "ladybug"))
    ap.add_argument("--to-end", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()

    try:
        os.close(os.open("/dev/kvm", os.O_RDWR))
    except OSError as e:
        print(f"kvm_check: skipped: /dev/kvm: {e.strerror}")
        return 2
    subprocess.run(["make", "-s"], cwd=X86, check=True)
    tests = [t for t in TESTS if not a.only or t in a.only.split(",")]

    def one(t):
        cmd = [a.ladybug, "kvmcheck", "-M", MACHINE, os.path.join(X86, "build", t + ".bin"), "--tenths"]
        if a.to_end:
            cmd.append("--to-end")
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        except subprocess.TimeoutExpired:
            return t, 1, "timed out"
        return t, p.returncode, (p.stdout + p.stderr).strip()

    bad = 0
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as ex:
        for t, rc, text in ex.map(one, tests):
            last = text.splitlines()[-1] if text else ""
            if rc != 0:
                bad += 1
                print(f"FAIL {t} (exit {rc})\n{text}")
            else:
                # "<image>: N steps, ... taken from KVM: ..."
                print(f"ok   {t}: {last.split(': ', 1)[-1]}")
    print(f"kvm_check: {len(tests) - bad}/{len(tests)} agree with KVM from a snapshot at every tenth")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
