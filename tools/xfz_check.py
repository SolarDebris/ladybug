#!/usr/bin/env python3
"""tools/xfz_check.py LADYBUG [--seeds A:B] [--jobs N]: the optimiser
against the lifted IR on random multi-block programs (tools/xfz/gen2.py).

For each seed and each of several budgets (some ending mid-block), the
--state-hash line of `--no-opt` must equal that of every optimiser
configuration: plain, no exit liveness, deferral (compact and not, with
promotion, without chaining, at other thresholds). Needs llvm-mc and
ld.lld. Complements tools/optcheck.py, which runs real firmware.
"""
import argparse, os, subprocess, sys, tempfile, concurrent.futures as cf

HERE = os.path.dirname(os.path.abspath(__file__))
X = os.path.join(HERE, "xfz")
ap = argparse.ArgumentParser()
ap.add_argument("ladybug")
ap.add_argument("--seeds", default="0:200")
ap.add_argument("--jobs", type=int, default=8)
args = ap.parse_args()
lb = os.path.abspath(args.ladybug)
lo, hi = (int(x) for x in args.seeds.split(":"))
M = os.path.join(X, "m.json")
CONFIGS = ["--opt-after 2", "--opt-after 2 --no-exit-live", "--opt-after 2 --defer --defer-after 3",
           "--opt-after 2 --defer --defer-after 3 --no-compact", "--opt-after 2 --defer --defer-after 3 --opt-promote",
           "--opt-after 2 --defer --defer-after 3 --no-chain", "--opt-after 3 --defer --defer-after 3", "--defer",
           "--opt-after 2 --defer --defer-after 3 --no-exit-live"]
BUDGETS = [300000, 13, 37, 101, 257, 555, 1999]
tmp = tempfile.mkdtemp(prefix="xfz-")


def state(elf, flags, mi):
    p = subprocess.run([lb, "emu", "--machine", M] + flags.split() + ["--state-hash", "--max-insns", str(mi), elf],
                       capture_output=True, text=True)
    return (p.stderr.strip().splitlines() or [""])[-1]


def one(seed):
    base = os.path.join(tmp, f"p{seed}")
    if subprocess.run([sys.executable, os.path.join(X, "gen2.py"), str(seed), base], capture_output=True).returncode:
        return seed, ["generator failed"], 0
    bad, n = [], 0
    for mi in BUDGETS:
        ref = state(base + ".elf", "--no-opt", mi)
        for c in CONFIGS:
            n += 1
            got = state(base + ".elf", c, mi)
            if got != ref:
                bad.append(f"seed={seed} [{c}] max={mi}: {got} vs no-opt {ref}")
    for ext in (".s", ".o", ".elf"):
        if os.path.exists(base + ext):
            os.unlink(base + ext)
    return seed, bad, n


total = nbad = 0
with cf.ThreadPoolExecutor(args.jobs) as ex:
    for seed, bad, n in ex.map(one, range(lo, hi)):
        total += n
        for b in bad:
            print("DIFF", b)
        nbad += len(bad)
os.rmdir(tmp)
print(f"seeds {lo}..{hi - 1}: {total} comparisons, {nbad} differ")
sys.exit(1 if nbad else 0)
