#!/usr/bin/env python3
"""A long run with a feature on and off must end in the same state.

Built for M12.P's JIT, where a wrong answer is likelier to appear late than
early -- a block that is only optimised on its hundredth run, a stale
translation after self-modifying code, a register that is only spilled under
pressure. A per-instruction trace comparison cannot reach that far (the
traces are gigabytes), so this compares what a long run *ends* with:

  state     `--state-hash`'s CPU-state hash and retired count
  console   every byte the guest printed
  stop      the stop line
  mmio      the whole `--mmio-stats` table (so a device seeing different
            traffic is caught even when the CPU state happens to agree)

and it does so at a ladder of budgets, so the first budget at which the two
disagree is reported rather than just "they differ at 500M".

  soak_check.py --ladybug L --flags-off=--no-jit
  soak_check.py --ladybug L --flags-off=--no-jit --budgets 1M,10M,100M,500M
  soak_check.py --ladybug L --flags-off=--no-jit --only upy-c
  soak_check.py --ladybug L --flags-on=--jit --flags-off=""     (explicit both)

The `=` matters: an option value that starts with a dash is otherwise taken
for another option.

With a divergence, `--bisect` then narrows the first differing instruction
inside the failing budget by halving, and prints the pc each side stopped at
so a trace comparison can be aimed at a few thousand instructions instead of
a few hundred million.

The workloads are the long interpreter-bound ones (MicroPython C and Lua,
CNC), plus whatever --only names from bench.py's set.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shlex
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench  # noqa: E402

# irq-loop and smc are here because a 300M-instruction soak of the first
# three did not catch the S1 bugs they exercise: none of them has an
# interrupt landing at a stable boundary of a hot loop, or code a hot chain
# overwrites. Long is not the same as varied.
DEFAULT = ("upy-c", "upy-lua", "cnc-long", "irq-loop", "smc")
STATE = re.compile(r"^state: ([0-9a-f]+) retired=(\d+)", re.M)


def budget(s: str) -> int:
    s = s.strip().lower()
    mult = {"k": 1_000, "m": 1_000_000, "g": 1_000_000_000}.get(s[-1:], 1)
    return int(float(s[:-1] if mult > 1 else s) * mult)


def run(lb, w, image, flags, insns):
    cmd = [lb, "emu", "--machine", w["machine"], "--state-hash", "--mmio-stats",
           "--max-insns", str(insns)] + flags + [image]
    p = subprocess.run(cmd, capture_output=True)
    err = p.stderr.decode("latin-1")
    m = STATE.search(err)
    stats = [l for l in err.splitlines() if l.startswith("  0x")]
    return dict(state=m.group(1) if m else None, retired=int(m.group(2)) if m else None,
                console=hashlib.sha256(p.stdout).hexdigest(), console_len=len(p.stdout),
                stop=next((l for l in reversed(err.splitlines()) if l.startswith("stop:")), ""),
                mmio=hashlib.sha256("\n".join(stats).encode()).hexdigest(), stats=stats,
                rc=p.returncode, err=err)


def differs(a, b):
    for k in ("state", "retired", "console", "stop", "mmio"):
        if a[k] != b[k]:
            return k
    return None


def bisect(lb, w, image, on, off, lo, hi):
    """The smallest budget in (lo, hi] at which the two already differ."""
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if differs(run(lb, w, image, on, mid), run(lb, w, image, off, mid)):
            hi = mid
        else:
            lo = mid
    return hi


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--flags-on", default="", help="options for the 'on' run (default: none)")
    ap.add_argument("--flags-off", required=True, help="options that turn the feature off")
    ap.add_argument("--budgets", default="1M,10M,100M")
    ap.add_argument("--only", help="comma-separated bench.py workload names")
    ap.add_argument("--bisect", action="store_true", help="narrow the first differing budget")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    on, off = shlex.split(a.flags_on), shlex.split(a.flags_off)
    names = a.only.split(",") if a.only else list(DEFAULT)
    budgets = [budget(x) for x in a.budgets.split(",")]
    by_name = {w["name"]: w for w in bench.workloads()}
    bad = 0
    print(f"soak: on={on or '(default)'} off={off}")
    for name in names:
        w = by_name.get(name)
        if w is None:
            print(f"{name}: not a bench.py workload")
            bad += 1
            continue
        image = w["image"]
        image = image() if callable(image) else (
            bench.build_loop(image[1], image[0]) if isinstance(image, tuple) else image)
        if not os.path.exists(image):
            print(f"{name}: {image} is missing")
            continue
        prev_ok = 0
        for n in budgets:
            x, y = run(lb, w, image, on, n), run(lb, w, image, off, n)
            if x["state"] is None or y["state"] is None:
                print(f"{name:<10} {n:>12}: no state line "
                      f"({(x['err'] or y['err']).strip().splitlines()[-1:]})")
                bad += 1
                break
            what = differs(x, y)
            if not what:
                print(f"{name:<10} {n:>12}: same ({x['state']}, retired={x['retired']},"
                      f" {x['console_len']} console bytes)")
                prev_ok = n
                continue
            bad += 1
            print(f"{name:<10} {n:>12}: DIFFERS in {what}")
            for k in ("state", "retired", "stop"):
                if x[k] != y[k]:
                    print(f"    on  {k}: {x[k]}\n    off {k}: {y[k]}")
            if what == "mmio":
                sx, sy = set(x["stats"]), set(y["stats"])
                for l in sorted(sx - sy)[:3]:
                    print("    on : " + l)
                for l in sorted(sy - sx)[:3]:
                    print("    off: " + l)
            if a.bisect and prev_ok:
                first = bisect(lb, w, image, on, off, prev_ok, n)
                xf, yf = run(lb, w, image, on, first), run(lb, w, image, off, first)
                print(f"    first differing budget: {first} instructions"
                      f" (on {xf['stop']!r}, off {yf['stop']!r});"
                      f" compare traces over [{first - 1}, {first}]")
            break
    print("ok" if not bad else f"{bad} divergence(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
