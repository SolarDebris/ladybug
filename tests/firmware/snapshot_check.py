#!/usr/bin/env python3
"""M12.SI part S acceptance: a snapshot taken mid-run and restored in a fresh
process continues exactly as the uninterrupted run.

For every tracecheck run (arch tests, the board tests, MicroPython with C and
Lua plugins, CNC, the fuzz replays), with R = the run's retired count:

  full     emu --trace --state-hash                         (the reference)
  take     emu --trace --snapshot-at insn=N --snapshot-out F   (N = R/2, or --at)
  restore  emu --restore F --trace --state-hash

and checks that take's trace is the first N lines of full's, restore's trace
is the rest, restore's state hash and retired count equal full's, the stop
line is the same, and take's console followed by restore's is full's.

Then two checks that need no tracecheck run:

  refuse   snapshot on a copy of mps2-an385-lua; restore under (a) the same
           bytes at another path (must be accepted), (b) the machine file
           with one field changed, (c) the Lua plugin with a comment
           appended. (b) and (c) must fail, naming the machine / plugin.
  diff     bench/snapdiff.c: snapshots at scribble()'s entry and at
           after_scribble()'s; `ladybug snapshot diff` must show target[32..96)
           (the 64 bytes scribble writes) and nothing else outside the stack.

The option spellings are PLAN.md's (S2); if the ladybug under test does not
know them the script says so and exits 2. --budget says how --max-insns is
read after a restore: `total` (a limit on retired, which the snapshot
carries; the default) or `remaining` (N fewer).

  snapshot_check.py --ladybug L
  snapshot_check.py --ladybug L --only upy --at 1000000
  snapshot_check.py --ladybug L --skip-runs          (refuse + diff only)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tracecheck  # noqa: E402
import bench  # noqa: E402

STATE = re.compile(r"^state: ([0-9a-f]{16}) retired=(\d+)")


class Unknown(Exception):
    pass


def emu(lb, w, flags, trace=False, split=None, image=True, budget=None):
    """Run `emu`; returns console bytes, stop line, state hash, retired and the
    trace hashed as (first `split` lines, the rest)."""
    cmd = [lb, "emu", "--machine", w["machine"]] + w.get("extra", []) + flags
    if trace:
        cmd.append("--trace")
    mi = w["max_insns"] if budget is None else budget
    if mi:
        cmd += ["--max-insns", str(mi)]
    if image:
        cmd.append(w["image"])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    h = [hashlib.sha256(), hashlib.sha256()]
    n = 0
    log = []
    for line in p.stderr:
        if line.startswith(b"pc="):
            h[0 if split is None or n < split else 1].update(line)
            n += 1
        else:
            log.append(line.decode("latin-1").rstrip())
    console = p.stdout.read()
    rc = p.wait()
    if any("unknown option" in l or "not yet built" in l for l in log):
        raise Unknown(next(l for l in log if "unknown option" in l or "not yet built" in l))
    st = next((STATE.match(l) for l in log if STATE.match(l)), None)
    return dict(rc=rc, console=console, log=log, lines=n,
                stop=next((l for l in reversed(log) if l.startswith("stop:")), ""),
                state=st.group(1) if st else None, retired=int(st.group(2)) if st else None,
                head=h[0].hexdigest(), tail=h[1].hexdigest())


def check_run(lb, w, at, budget_mode, tmp):
    ref = emu(lb, w, ["--state-hash"])
    if ref["retired"] is None:
        return f"no state line: {ref['log'][-3:]}"
    n = at if at else ref["retired"] // 2
    if n <= 0 or n >= ref["retired"]:
        return f"skip (retired {ref['retired']})"
    full = emu(lb, w, ["--state-hash"], trace=True, split=n)
    snap = os.path.join(tmp, "s.snap")
    take = emu(lb, w, ["--snapshot-at", f"insn={n}", "--snapshot-out", snap], trace=True)
    if not os.path.exists(snap):
        return f"no snapshot written (rc {take['rc']}): {take['log'][-3:]}"
    rest = None
    if w["max_insns"] and budget_mode == "remaining":
        rest = w["max_insns"] - n
    back = emu(lb, w, ["--restore", snap, "--state-hash"], trace=True, image=False, budget=rest)
    bad = []
    if take["lines"] != n or take["head"] != full["head"]:
        bad.append(f"take trace ({take['lines']} lines) is not the first {n} of the full run")
    if back["tail"] != full["tail"]:
        bad.append(f"restored trace ({back['lines']} lines) != full[{n}:] ({full['lines'] - n} lines)")
    if back["state"] != full["state"] or back["retired"] != full["retired"]:
        bad.append(f"state {back['state']} retired={back['retired']} vs {full['state']} retired={full['retired']}")
    if back["stop"] != full["stop"]:
        bad.append(f"stop {back['stop']!r} vs {full['stop']!r}")
    if take["console"] + back["console"] != full["console"]:
        bad.append("console: take + restore != full")
    os.unlink(snap)
    return "; ".join(bad) if bad else None


def check_refuse(lb, tmp):
    """Snapshot on a private copy of mps2-an385-lua, then restore it under
    changed copies. Returns a list of findings (empty = pass)."""
    src_m = os.path.join(HERE, "machines", "mps2-an385-lua.json")
    src_p = os.path.join(HERE, "plugins", "cmsdk_uart.lua")
    image = bench.build_loop(1, "snapdiff")

    def tree(name, mach_edit=None, plug_edit=None):
        d = os.path.join(tmp, name)
        os.makedirs(os.path.join(d, "machines"), exist_ok=True)
        os.makedirs(os.path.join(d, "plugins"), exist_ok=True)
        m = open(src_m).read()
        if mach_edit:
            j = json.loads(m)
            mach_edit(j)
            m = json.dumps(j, indent=2)
        open(os.path.join(d, "machines", "m.json"), "w").write(m)
        p = open(src_p).read() + (plug_edit or "")
        open(os.path.join(d, "plugins", "cmsdk_uart.lua"), "w").write(p)
        return os.path.join(d, "machines", "m.json")

    base = tree("base")
    snap = os.path.join(tmp, "r.snap")
    w = dict(machine=base, image=image, max_insns=None)
    take = emu(lb, w, ["--snapshot-at", "insn=1500", "--snapshot-out", snap])
    if not os.path.exists(snap):
        return [f"no snapshot written: {take['log'][-3:]}"]
    ref = emu(lb, w, ["--state-hash"])
    out = []
    cases = [("same bytes, other path", tree("same"), True, None),
             ("machine field changed", tree("mach", mach_edit=lambda j: j["memory"][1].update(size="2M")),
              False, "machine"),
             ("plugin changed", tree("plug", plug_edit="\n-- changed\n"), False, "plugin")]
    for what, m, accept, word in cases:
        r = emu(lb, dict(w, machine=m), ["--restore", snap, "--state-hash"], image=False)
        text = " / ".join(r["log"][-3:])
        if accept:
            if r["rc"] != 0 or r["state"] != ref["state"]:
                out.append(f"{what}: expected accepted and equal, got rc={r['rc']} state={r['state']}: {text}")
        else:
            if r["rc"] == 0 and r["state"] is not None:
                out.append(f"{what}: restored without complaint (state {r['state']})")
            elif word not in text.lower():
                out.append(f"{what}: refused, but the message does not name the {word}: {text}")
    return out


def nm(elf):
    out = subprocess.run(["llvm-nm", elf], capture_output=True, text=True, check=True).stdout
    return {s: int(a, 16) for a, _, s in (l.split() for l in out.splitlines() if len(l.split()) == 3)}


def check_diff(lb, tmp):
    image = bench.build_loop(1, "snapdiff")
    sym = nm(image)
    w = dict(machine=os.path.join(HERE, "machines", "mps2-an385.json"), image=image, max_insns=None)
    a, b = os.path.join(tmp, "a.snap"), os.path.join(tmp, "b.snap")
    for pc, f in ((sym["scribble"], a), (sym["after_scribble"], b)):
        r = emu(lb, w, ["--snapshot-at", f"pc={pc:#x}", "--snapshot-out", f])
        if not os.path.exists(f):
            return [f"no snapshot at pc={pc:#x}: {r['log'][-3:]}"]
    p = subprocess.run([lb, "snapshot", "diff", a, b], capture_output=True, text=True)
    text = p.stdout + p.stderr
    if "unknown" in text.lower() or "not yet built" in text:
        raise Unknown(text.strip().splitlines()[0])
    lo, hi = sym["target"] + 32, sym["target"] + 96
    # Every address the diff names in guest RAM, bytes it says changed.
    named = {int(x, 16) for x in re.findall(r"\b(?:0x)?(2[0-9a-f]{7})\b", text)}
    stack_lo = 0x20000000 + 0x10000 - 0x1000     # common link.ld: stack at the top of the 64K RAM
    out = []
    if not any(lo <= x < hi for x in named) and not re.search(rf"{sym['target'] + 32:08x}|{sym['target']:08x}", text):
        out.append(f"target[32..96) at {lo:#x} is not in the diff")
    stray = sorted(x for x in named if not (sym["target"] <= x < sym["target"] + 256) and not x >= stack_lo)
    if stray:
        out.append(f"addresses outside target and the stack: {', '.join(hex(x) for x in stray[:6])}")
    if out:
        out.append("diff output was:\n    " + "\n    ".join(text.splitlines()[:40]))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only")
    ap.add_argument("--at", type=int, help="snapshot at this instruction (default: half the run)")
    ap.add_argument("--budget", choices=("total", "remaining"), default="total")
    ap.add_argument("--skip-runs", action="store_true")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    tmp = tempfile.mkdtemp(prefix="lb-snap-")
    try:
        ok = bad = 0
        try:
            if not a.skip_runs:
                for w in tracecheck.runs():
                    if a.only and a.only not in w["name"]:
                        continue
                    if not os.path.exists(w["image"]):
                        continue
                    r = check_run(lb, w, a.at, a.budget, tmp)
                    if r and not r.startswith("skip"):
                        bad += 1
                        print(f"{w['name']:<40} {r}")
                    else:
                        ok += 1
                print(f"runs: {ok} restore exactly, {bad} differ")
            for name, fn in (("refuse", check_refuse), ("diff", check_diff)):
                r = fn(lb, tmp)
                print(f"{name}: " + ("ok" if not r else "\n  " + "\n  ".join(r)))
                bad += bool(r)
        except Unknown as e:
            print(f"this ladybug has no snapshot CLI yet: {e}")
            return 2
        return 1 if bad else 0
    finally:
        shutil.rmtree(tmp, True)


if __name__ == "__main__":
    sys.exit(main())
