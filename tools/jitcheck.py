#!/usr/bin/env python3
"""Machine code changes nothing: every run, with the JIT and without it.

  jitcheck.py zig-out/bin/ladybug [--only substr,substr]

The JIT (M12.P S4, src/ir/jit.zig) compiles a block's compact form to
machine code, and has to do exactly what the threaded compact form does,
op for op: the same state, the same exits at the same places. The engine
only runs either where nothing needs every instruction boundary exact, so
a traced run never reaches JIT code; this check therefore compares runs
without --trace.

Each run of the tracecheck corpus goes twice per setting and the two must
agree on the state hash at the stop, the instruction count and the
console output:

  default     --jit (a block compiled after 64 compact runs) vs --no-jit
  eager       --jit --opt-after 1 --jit-after 1 (every block optimised and
              compiled at once, so cold code and first runs go through
              machine code too) vs the same with --no-jit

Exit 0 if every run matches, 1 otherwise, 2 if the build has no --no-jit
(so the gate reports it as skipped rather than failed).
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))
sys.path.insert(0, HERE)

import tracecheck  # noqa: E402
from tracejoin_check import one  # noqa: E402

SETTINGS = [
    ("default", ["--jit"]),
    ("eager", ["--jit", "--opt-after", "1", "--jit-after", "1"]),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("ladybug")
    ap.add_argument("--only", help="a comma-separated list of substrings of run names")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args(argv)
    lb = os.path.abspath(a.ladybug)

    runs = tracecheck.runs()
    if a.only:
        parts = [p for p in a.only.split(",") if p]
        runs = [r for r in runs if any(p in r["name"] for p in parts)]
    same = 0
    bad = []
    for r in runs:
        for label, flags in SETTINGS:
            on = one(lb, r, flags, a.timeout)
            off = one(lb, r, flags + ["--no-jit"], a.timeout)
            if on is None or off is None:
                print("this build has no --no-jit")
                return 77  # skipped (percommit.py)
            if on == off:
                same += 1
                continue
            bad.append(f"{r['name']} ({label})")
            print(f"DIFFER {r['name']} ({label})")
            for side, (state, stop, out) in (("jit", on), ("no-jit", off)):
                print(f"   {side:>6}: {state}  {stop}")
            if on[2] != off[2]:
                print(f"   console differs: {len(on[2])} vs {len(off[2])} bytes")
    print(f"{same} identical, {len(bad)} differ (of {len(runs) * len(SETTINGS)})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
