#!/usr/bin/env python3
"""Record the Xtensa tests' expected UART from QEMU (oracle_xtensa.py):

    xtensa/record.py [--core dc233c|lx106] [t_name ...]

writes expected/<core>/<test>.uart for each built test (all by default)."""
import argparse
import glob
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLE = os.path.join(os.path.dirname(HERE), "oracle_xtensa.py")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--core", default="dc233c", choices=("dc233c", "lx106"))
    ap.add_argument("tests", nargs="*")
    a = ap.parse_args()
    out = os.path.join(HERE, "expected", a.core)
    os.makedirs(out, exist_ok=True)
    for elf in sorted(glob.glob(os.path.join(HERE, "build", a.core, "t_*.elf"))):
        t = os.path.basename(elf)[:-4]
        if a.tests and t not in a.tests:
            continue
        p = subprocess.run([sys.executable, ORACLE, "--core", a.core, "--timeout", "60", elf],
                           capture_output=True, text=True)
        if "DONE " not in p.stdout:
            print(f"{t}: no DONE ({p.stderr.strip()})")
            continue
        with open(os.path.join(out, t + ".uart"), "w") as f:
            f.write(p.stdout)
        print(f"{t}: {p.stdout.strip().splitlines()[-1]}")


if __name__ == "__main__":
    main()
