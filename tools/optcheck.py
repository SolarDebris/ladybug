#!/usr/bin/env python3
"""tools/optcheck.py LADYBUG [--only S]: the optimised path against the lifted IR.

For every tracecheck run, without tracing, at the run's own budget and at
three more that end mid-block, compare console, stop line and the
--state-hash line between the default run and --no-opt.
"""
import os, subprocess, sys, concurrent.futures as cf
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "firmware"))
import tracecheck

lb = os.path.abspath(sys.argv[1])
only = sys.argv[3] if len(sys.argv) > 3 and sys.argv[2] == "--only" else None

def go(w, budget, extra):
    cmd = [lb, "emu", "--machine", w["machine"], "--state-hash"] + w.get("extra", []) + extra
    if budget:
        cmd += ["--max-insns", str(budget)]
    cmd.append(w["image"])
    p = subprocess.run(cmd, capture_output=True)
    return p.stdout, p.stderr, p.returncode

def check(w):
    res = []
    budgets = [w["max_insns"]]
    base = w["max_insns"] or 200000
    budgets += [base // 3 + 1, base // 7 + 5, 12345]
    for bud in budgets:
        a = go(w, bud, [])
        b = go(w, bud, ["--no-opt"])
        if a != b:
            res.append(f"{w['name']} budget={bud}: DIFFERS\n  opt:   {a[1].decode(errors='replace')[-300:]}\n  noopt: {b[1].decode(errors='replace')[-300:]}")
    return w["name"], res

ws = [w for w in tracecheck.runs() if os.path.exists(w["image"]) and (not only or only in w["name"])]
bad = 0
with cf.ThreadPoolExecutor(8) as ex:
    for name, res in ex.map(check, ws):
        for r in res:
            print(r)
            bad += 1
print(f"{len(ws)} runs x 4 budgets: {bad} differ")
sys.exit(1 if bad else 0)
