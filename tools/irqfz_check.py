#!/usr/bin/env python3
"""tools/irqfz_check.py LADYBUG [--seeds A:B] [--jobs N]: superblock traces and
the optimiser against interrupts, on random programs (tools/xfz/gen3.py).

Each seed is a hot loop of short random blocks under a periodic SysTick, so
interrupts keep arriving at the same block boundaries -- where a trace that
joins a block to the handler it was interrupted into would run the handler
inline, with no exception entry. For each seed and budget, the --state-hash
line (CPU state and retired count) must be the same under every
configuration as under the reference, `--no-opt --no-trace-opt`:

  default            traces and the optimiser on (what users run)
  --no-trace-opt     the optimiser without traces
  --opt-after 1      everything optimised at once, traces on

The budgets include one past the end, so a run that locks up (the handler's
`bx lr` taken outside an exception goes to 0xfffffffe) is caught by its stop
line as well as its state. Exits 1 if any differ.

Complements tools/xfz_check.py (gen2: the optimiser with no interrupts) and
tests/firmware/soak_check.py (long real firmware).
"""
import argparse
import concurrent.futures as cf
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
X = os.path.join(HERE, "xfz")
ap = argparse.ArgumentParser()
ap.add_argument("ladybug")
ap.add_argument("--seeds", default="0:30")
ap.add_argument("--jobs", type=int, default=8)
ap.add_argument("-v", "--verbose", action="store_true")
args = ap.parse_args()
lb = os.path.abspath(args.ladybug)
lo, hi = (int(x) for x in args.seeds.split(":"))
M = os.path.join(X, "m.json")
# A build from before traces (05f2409) has no --no-trace-opt: compare it
# without one, so the check also runs as a control on a trace-free build.
HAS_TRACES = "--no-trace-opt" in subprocess.run([lb, "emu", "--help"], capture_output=True,
                                                 text=True).stdout + \
             subprocess.run([lb, "emu", "--help"], capture_output=True, text=True).stderr
REF = "--no-opt --no-trace-opt" if HAS_TRACES else "--no-opt"
CONFIGS = ["", "--no-trace-opt", "--opt-after 1"] if HAS_TRACES else ["", "--opt-after 1"]
# Budgets that land mid-loop at assorted phases of the interrupt, and one past
# the end of every seed (gen3 loops at most 90k times). The engine builds no
# trace until 200,000 block runs (Engine.trace_warmup, bc8bf9e), roughly
# 0.5-1M instructions here, so the short budgets test the optimiser and
# block chaining before traces exist, and 700,001 / 1,500,007 are the ones
# that stop a seed *mid-loop with traces running*. Without them, only the
# past-the-end budget would see a trace at all.
BUDGETS = [1000, 9973, 100003, 700_001, 1_500_007, 10_000_000]
tmp = tempfile.mkdtemp(prefix="irqfz-")


def run(elf, flags, mi):
    p = subprocess.run([lb, "emu", "--machine", M] + flags.split() + ["--state-hash", "--max-insns", str(mi), elf],
                       capture_output=True, text=True, timeout=600)
    lines = p.stderr.strip().splitlines()
    state = next((l for l in reversed(lines) if l.startswith("state:")), "")
    stop = next((l for l in reversed(lines) if l.startswith("stop:")), "")
    return state, stop


def one(seed):
    base = os.path.join(tmp, f"p{seed}")
    g = subprocess.run([sys.executable, os.path.join(X, "gen3.py"), str(seed), base], capture_output=True)
    if g.returncode:
        return seed, [f"seed={seed}: generator failed: {g.stderr.decode()[-200:]}"], 0
    bad, n = [], 0
    for mi in BUDGETS:
        ref = run(base + ".elf", REF, mi)
        for c in CONFIGS:
            n += 1
            got = run(base + ".elf", c, mi)
            if got != ref:
                bad.append(f"seed={seed} [{c or 'default'}] max={mi}: {got[1]} {got[0]}\n"
                           f"    {'':{len(str(seed)) + 5}} reference: {ref[1]} {ref[0]}")
    for ext in (".s", ".o", ".elf"):
        if os.path.exists(base + ext):
            os.unlink(base + ext)
    return seed, bad, n


total = nbad = 0
bad_seeds = []
if not HAS_TRACES:
    print("(this build has no superblock traces: comparing the optimiser only)")
with cf.ThreadPoolExecutor(args.jobs) as ex:
    for seed, bad, n in ex.map(one, range(lo, hi)):
        total += n
        if bad:
            bad_seeds.append(seed)
            for b in (bad if args.verbose else bad[:1]):
                print("DIFF", b)
        nbad += len(bad)
os.rmdir(tmp)
print(f"seeds {lo}..{hi - 1}: {total} comparisons, {nbad} differ"
      + (f" ({len(bad_seeds)} seeds: {', '.join(map(str, bad_seeds[:12]))})" if bad_seeds else ""))
sys.exit(1 if nbad else 0)
