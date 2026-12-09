#!/usr/bin/env python3
"""The rehosting benchmark's long tasks (PLAN.md M32 RE-5) -- never an
agent. A long task's boot takes billions of instructions to its stall, so
it is checked here with a ReleaseFast build, apart from agent_bench_check's
quick ones (which skip it).

  agent_bench_long_check.py --ladybug L   (a ReleaseFast build)

For each task with `"long": true` in tests/agent-bench/tasks.json:

  start      the task's start machine, copied as run.py gives it to an
             agent, boots to the stall its `stall` entry says: the
             console's text there (the oops in the SPI controller's
             probe), after at least `min_insns` instructions, and the goal
             not reached
  scripted   the scripted solution: that copy with the reference's model
             added (what an agent's last edit is) reaches the goal from
             reset under score.py, within the task's budget
  mcp        the short way through `ladybug mcp`: open the start machine,
             run to `stall.snapshot_at`, save a snapshot; add the model to
             the machine file, `reload` (the state kept, the new device at
             reset), run to the goal -- in a small fraction of the
             instructions a boot takes

Exit 77 (skipped) without the image.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
BENCH = os.path.join(ROOT, "tests", "agent-bench")
sys.path.insert(0, HERE)
sys.path.insert(0, BENCH)  # first: tests/firmware has a run.py of its own
import run as R  # noqa: E402
import score as S  # noqa: E402
import proc  # noqa: E402
from mcp_check import Client  # noqa: E402

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def solve(task, d):
    """The scripted solution in directory `d` (a copy of the start): the
    reference's devices the start lacks, with their models, added."""
    ref_path = os.path.join(ROOT, task["reference"])
    ref_dir = os.path.dirname(ref_path)
    ref = json.load(open(ref_path))
    mpath = os.path.join(d, "machine.json")
    m = json.load(open(mpath))
    have = {p["name"] for p in m.get("peripherals", [])}
    for p in ref.get("peripherals", []):
        if p["name"] in have:
            continue
        p = dict(p)
        src = os.path.join(ref_dir, p["plugin"])
        shutil.copy(src, os.path.join(d, os.path.basename(src)))
        p["plugin"] = os.path.basename(src)
        m["peripherals"].append(p)
    json.dump(m, open(mpath, "w"), indent=2)
    return [p["name"] for p in ref.get("peripherals", []) if p["name"] not in have]


def t_start(lb, tid, task, tmp):
    d = os.path.join(tmp, f"start-{tid}")
    os.makedirs(d)
    R.materialize_start(task, d)
    st = task["stall"]
    t = time.time()
    p = proc.run([lb, "emu", "-M", os.path.join(d, "machine.json"), "--end-output", st["end"],
                  "--max-insns", str(task["budget"]), "--json", os.path.join(ROOT, task["image"])], 1800,
                 text=True, stderr=subprocess.DEVNULL)
    secs = time.time() - t
    try:
        r = json.loads(p.stdout)
    except ValueError:
        r = {}
    con = r.get("console") or ""
    n = r.get("retired") or 0
    goal = task["goal"]["text"]
    check(st["text"] in con and st["end"] in con and n >= st["min_insns"] and goal not in con,
          f"start: {tid}'s start machine stalls at `{st['text']}` after {n:,} instructions "
          f"(at least {st['min_insns']:,}; {secs:.0f} s; stop {(r.get('stop') or {}).get('kind')})")
    return n


def t_scripted(lb, tid, task, tmp):
    d = os.path.join(tmp, f"solved-{tid}")
    os.makedirs(d)
    R.materialize_start(task, d)
    added = solve(task, d)
    p = proc.run([sys.executable, os.path.join(BENCH, "score.py"), "--ladybug", lb, tid, d], 1800,
                 text=True, errors="replace")
    try:
        r = json.loads(p.stdout)
    except ValueError:
        r = {"error": p.stderr[-400:]}
    check(p.returncode == 0 and r.get("success"),
          f"scripted: {tid} with {', '.join(added)} added reaches `{task['goal']['text']}` at instruction "
          f"{r.get('reached_at')} of {task['budget']:,} ({r.get('seconds')} s{', ' + r['error'] if r.get('error') else ''})")
    return r


def t_mcp(lb, tid, task, tmp, boot_insns):
    d = os.path.join(tmp, f"mcp-{tid}")
    os.makedirs(d)
    R.materialize_start(task, d)
    st = task["stall"]
    errlog = open(os.path.join(tmp, f"mcp-{tid}.stderr"), "wb")
    c = Client(lb, errlog)
    try:
        c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "agent_bench_long_check", "version": "1"}})
        c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        image = os.path.join(ROOT, task["image"])
        s, err = c.tool("open", machine=d, image=image, report=False)
        if not check(s and not err, f"mcp: {tid}: open the start machine{': ' + str(err) if err else ''}"):
            return
        t = time.time()
        s, err = c.tool("run", until_output=st["snapshot_at"], max_insns=task["budget"], timeout=1800)
        boot = time.time() - t
        at = (s or {}).get("retired") or 0
        ok = s and (s.get("stop") or {}).get("kind") in ("output", "end_output")
        check(ok, f"mcp: {tid}: run to `{st['snapshot_at']}` (instruction {at:,}, {boot:.0f} s){': ' + err if err else ''}")
        if not ok:
            return
        s, err = c.tool("snapshot", action="save", name="before-probe")
        check(not err, f"mcp: {tid}: snapshot saved there{': ' + err if err else ''}")
        solve(task, d)
        s, err = c.tool("reload")
        check(not err and (s or {}).get("retired", at) == at,
              f"mcp: {tid}: reload with the model added keeps the state (instruction {(s or {}).get('retired')})"
              f"{': ' + err if err else ''}")
        t = time.time()
        s, err = c.tool("run", until_output=task["goal"]["text"], max_insns=task["budget"], timeout=1800)
        took = time.time() - t
        n = ((s or {}).get("retired") or 0) - at
        ok = s and (s.get("stop") or {}).get("kind") in ("output", "end_output") and n * 20 < boot_insns
        check(ok, f"mcp: {tid}: from the snapshot to `{task['goal']['text']}` in {n:,} instructions, {took:.1f} s "
                  f"(a boot to the stall: {boot_insns:,}, {boot:.0f} s){': ' + err if err else ''}")
    except (TimeoutError, EOFError, ValueError) as e:
        check(False, f"mcp: {tid}: the session broke: {e}")
    finally:
        rc = c.close()
        errlog.close()
        check(rc == 0, f"mcp: {tid}: the server exits 0 (exit {rc})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True, help="a ReleaseFast build")
    ap.add_argument("--keep", help="keep the outputs here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    tasks = {k: t for k, t in S.load_tasks().items() if t.get("long")}
    if not tasks:
        check(False, "tasks: no long task in tests/agent-bench/tasks.json")
    missing = [t["image"] for t in tasks.values() if not os.path.exists(os.path.join(ROOT, t["image"]))]
    if missing:
        return proc.skip(f"agent_bench_long: skipped (no {', '.join(missing)}: firmware/build_riscv32.sh)")
    bad = [f"{k}: no {f}" for k, t in tasks.items() for f in ("start", "stall") if not t.get(f)]
    check(not bad, f"tasks: {len(tasks)} long task(s) with a start and a stall{': ' + '; '.join(bad) if bad else ''}")
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-bench-long-")
    os.makedirs(tmp, exist_ok=True)
    try:
        for tid, t in tasks.items():
            if bad:
                break
            n = t_start(lb, tid, t, tmp)
            t_scripted(lb, tid, t, tmp)
            t_mcp(lb, tid, t, tmp, n or t["stall"]["min_insns"])
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    nbad = sum(not ok for ok, _ in results)
    print(f"agent_bench_long: {len(results) - nbad} passed, {nbad} failed")
    return 1 if nbad else 0


if __name__ == "__main__":
    sys.exit(main())
