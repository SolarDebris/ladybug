#!/usr/bin/env python3
"""Superblock traces change nothing: every run, with and without them.

  tracejoin_check.py zig-out/bin/ladybug [--only substr,substr]

A trace (M12.P S1) joins a hot chain of blocks into one block, so between
its first and last instruction there is no block boundary. Everything the
engine does at a boundary therefore has to be something a trace does not
swallow -- a device deadline, SysTick, a block hook, coverage, a stop-at
pc, an instruction hook, a breakpoint, the budget -- and the engine
refuses the trace when one of them is live.

This runs the whole tracecheck corpus twice, with traces on (the default)
and off (`--no-trace-opt`), and compares what the guest did: the state
hash at the stop, the instruction count, and the console output. A
difference means a trace swallowed something, and names the run.

Exit 0 if every run matches, 1 otherwise, 2 if the build has no
`--no-trace-opt` (so the gate reports it as skipped rather than failed).
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))

import tracecheck  # noqa: E402


def one(lb, run, extra, timeout):
    cmd = [lb, "emu", "--machine", run["machine"], "--state-hash"]
    if run.get("max_insns"):
        cmd += ["--max-insns", str(run["max_insns"])]
    cmd += run.get("extra", []) + extra + [run["image"]]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    if "unknown option" in p.stderr:
        return None
    state = next((l for l in p.stderr.splitlines() if l.startswith("state:")), "(no state line)")
    stop = next((l for l in reversed(p.stderr.splitlines()) if l.startswith("stop:")), "")
    return state, stop, p.stdout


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
        on = one(lb, r, [], a.timeout)
        off = one(lb, r, ["--no-trace-opt"], a.timeout)
        if on is None or off is None:
            print("this build has no --no-trace-opt")
            return 77  # skipped (percommit.py)
        if on == off:
            same += 1
            continue
        bad.append(r["name"])
        print(f"DIFFER {r['name']}")
        for label, (state, stop, out) in (("traces", on), ("off", off)):
            print(f"   {label:>6}: {state}  {stop}")
        if on[2] != off[2]:
            print(f"   console differs: {len(on[2])} vs {len(off[2])} bytes")
    print(f"{same} identical, {len(bad)} differ (of {len(runs)})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
