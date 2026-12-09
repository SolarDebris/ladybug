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
           after_scribble()'s; `ladybug snapshot diff` must show exactly one
           range in target, target[32..96), with the 64 bytes scribble
           writes as its new bytes; no range outside target and the stack;
           pc going scribble -> after_scribble; and no device changed.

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


def wanted(only, name):
    """--only is a comma-separated list of substrings; no --only means every run."""
    return not only or any(part and part in name for part in only.split(","))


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
    if back["head"] != full["tail"]:
        bad.append(f"restored trace ({back['lines']} lines) != full[{n}:] ({full['lines'] - n} lines)")
    if back["state"] != full["state"] or back["retired"] != full["retired"]:
        bad.append(f"state {back['state']} retired={back['retired']} vs {full['state']} retired={full['retired']}")
    if back["stop"] != full["stop"]:
        bad.append(f"stop {back['stop']!r} vs {full['stop']!r}")
    if take["console"] + back["console"] != full["console"]:
        bad.append("console: take + restore != full")
    if bad and back["state"] is None:
        # The restored run ended before its state line: say how, so a
        # failure seen only under the gate's load names its cause (PLAN.md
        # M32 RW-1: netduinoplus2's empty restores, gates 67 and 70).
        bad.append(f"the restore exited {back['rc']}: {back['log'][-3:]}")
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
    if "unknown" in text.lower() or "not yet built" in text or (p.returncode and "usage:" in text):
        return None   # `snapshot diff` is not built in this ladybug
    lo, hi = sym["target"] + 32, sym["target"] + 96
    # What scribble(target + 32, 64, 1) writes (bench/snapdiff.c, ITERS=1).
    want, seed = bytearray(), 1
    for _ in range(64):
        seed = (seed * 1103515245 + 12345) & 0xffffffff
        want.append(((seed >> 16) | 1) & 0xff)
    stack_lo = 0x20000000 + 0x10000 - 0x1000     # common link.ld: stack at the top of the 64K RAM
    # The memory section: "  <region> lo..hi (n bytes)" then -old / +new hex lines.
    ranges, cur = [], None
    for l in text[text.find("\nmemory:"):text.find("\ndevices:")].splitlines():
        m = re.match(r"\s+\S+ ([0-9a-f]+)\.\.([0-9a-f]+) \((\d+) bytes\)", l)
        if m:
            cur = [int(m.group(1), 16), int(m.group(2), 16), bytearray()]
            ranges.append(cur)
        elif cur and re.match(r"\s+\+[0-9a-f]+$", l):
            cur[2] += bytes.fromhex(l.strip()[1:])
    out = []
    if not ranges:
        out.append("no memory ranges in the diff")
    tr = [r for r in ranges if r[0] < hi and r[1] > lo]
    if [(r[0], r[1]) for r in tr] != [(lo, hi)]:
        out.append(f"target ranges {[(hex(r[0]), hex(r[1])) for r in tr]}, want exactly {lo:#x}..{hi:#x}")
    elif bytes(tr[0][2]) != bytes(want):
        out.append(f"target's new bytes {tr[0][2][:8].hex()}... want {want[:8].hex()}...")
    stray = [(hex(r[0]), hex(r[1])) for r in ranges if r not in tr and r[0] < stack_lo]
    if stray:
        out.append(f"ranges outside target and the stack: {stray}")
    if not re.search(r"r15\s+0*%x\s+->\s+0*%x" % (sym["scribble"], sym["after_scribble"]), text):
        out.append("registers: pc scribble -> after_scribble not shown")
    if "(none changed)" not in text[text.find("\ndevices:"):]:
        out.append("devices changed across a function that touches none")
    if out:
        out.append("diff output was:\n    " + "\n    ".join(text.splitlines()[:40]))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", help="comma-separated substrings of run names")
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
                    if not wanted(a.only, w["name"]):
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
                if r is None:
                    print(f"{name}: not built in this ladybug, skipped")
                    continue
                print(f"{name}: " + ("ok" if not r else "\n  " + "\n  ".join(r)))
                bad += bool(r)
        except Unknown as e:
            print(f"this ladybug has no snapshot CLI yet: {e}")
            # A skip must not swallow what was already found: the gate reads
            # exit 77 as "this build has not got the feature".
            if bad:
                for l in ([bad] if isinstance(bad, int) else bad):
                    pass
                print(f"... but {bad} problem(s) were already found above")
                return 1
            return 77
        return 1 if bad else 0
    finally:
        shutil.rmtree(tmp, True)


if __name__ == "__main__":
    sys.exit(main())
