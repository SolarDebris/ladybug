#!/usr/bin/env python3
"""Forked MCP sessions (PLAN.md M28 AG-8): one `ladybug mcp` forks a
machine N ways from a snapshot, runs candidate models in each in parallel,
compares how far each got and keeps the best.

  fork_check.py --ladybug L [--keep DIR]

  open      AG-7's STM32G474 HAL firmware with its SVD and scaffold's
            memory map alone (`scaffold --reached-only`: since PLAN.md M32
            RE-4 a first round wires the family's models, and reaches the
            goal itself), run to HAL_RCC_OscConfig and snapshot there
  fork      four candidates from the snapshot: the agents' machine
            (tests/firmware/agent-trial/stm32g474) twice, the scaffolded one
            as it is, and the scaffolded one with an extra plugin with no
            models; each a process, each at the snapshot's instruction,
            each paying only for its own dirty pages
  compare   all five machines to `tick 2` on the console in parallel: the
            agents' two reach it and rank first, the scaffolded ones stall
            on a poll; the two long runs take about one's time
  keep      the winner comes into the server's process, its snapshot still
            restorable, and runs on to `tick 3`; the others are gone

Exit 2 (skipped) without firmware/build_agent_trial.sh's images.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
from mcp_check import Client  # noqa: E402
import proc  # noqa: E402

IMG = os.path.join(ROOT, "firmware", "images", "agent-trial", "stm32g474")
APP = os.path.join(IMG, "app.elf")
SVD = os.path.join(IMG, "STM32G474xx.svd")
TRIAL = os.path.join(HERE, "agent-trial", "stm32g474", "machine.json")
BUDGET = 120_000_000
GOAL = "tick 2"

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def session(c, tmp, lb):
    r1 = os.path.join(tmp, "r1")
    proc.run([lb, "scaffold", APP, "--svd", SVD, "--out", r1, "--reached-only", "--force"], 300)
    r, err = c.tool("open", image=APP, svd=SVD, machine=os.path.join(r1, "machine.json"))
    if not check(err is None and r["arch"] == "arm-m", f"open: scaffolded {r and r.get('machine')} ({err})"):
        return
    r, err = c.tool("run", until_pc="HAL_RCC_OscConfig", max_insns=1_000_000)
    base = r and r["stop"]
    check(err is None and base["kind"] == "pc_breakpoint", f"open: run to HAL_RCC_OscConfig ({base and base['kind']})")
    c.tool("snapshot", action="save", name="clocks")
    stub = os.path.join(tmp, "nothing.lua")
    with open(stub, "w") as f:
        f.write("-- a plugin with no models: the candidate is the scaffolded machine plus a plugin\n"
                "return { name = \"nothing\", models = {} }\n")
    r, err = c.tool("fork", **{"from": "clocks", "candidates": [
        {"name": "agents", "machine": TRIAL},
        {"name": "agents2", "machine": TRIAL},
        {"name": "scaffold"},
        {"name": "scaffold+stub", "plugins": [stub]}]})
    if not check(err is None and len(r["forks"]) == 4 and not any(f.get("error") for f in r["forks"]),
                 f"fork: four candidates ({err or [f.get('error') for f in r['forks']]})"):
        return
    at = r["base"]["retired"]
    check(all(f["retired"] == at for f in r["forks"]) and r["forks"][0]["applied"] == ["machine"]
          and r["forks"][3]["applied"] == ["plugins"],
          f"fork: each at the snapshot's instruction {at}, its models applied {[f['applied'] for f in r['forks']]}")
    ms, _ = c.tool("machines")
    pids = {m["machine"]: m.get("pid") for m in ms["machines"]}
    mem = {m["machine"]: (m.get("memory") or {}).get("private_dirty_kib") for m in ms["machines"] if m["fork"]}
    check(len(set(pids.values()) - {None}) == 4 and all(v is not None for v in mem.values()),
          f"fork: four processes, private dirty memory {mem} KiB")
    st, _ = c.tool("status")
    check(st["retired"] == at, f"fork: main is back where it was ({st['retired']})")

    # Each run on its own first, for the time a sequential compare would take.
    t = time.time()
    c.tool("compare", targets=["agents"], goal={"output": GOAL}, run={"max_insns": BUDGET})
    one = time.time() - t
    c.tool("snapshot", target="agents", action="restore", name="clocks")
    t = time.time()
    cmp_, err = c.tool("compare", goal={"output": GOAL}, run={"max_insns": BUDGET})
    wall = time.time() - t
    if not check(err is None, f"compare ({err})"):
        return
    rows = cmp_["results"]
    check(cmp_["best"] in ("agents", "agents2") and [r["reached"] for r in rows] == [True, True, False, False, False],
          f"compare: the agents' machines reach `{GOAL}` and rank first: "
          f"{[(r['machine'], r['reached'], r.get('stop'), r.get('sites'), r.get('stuck_polls')) for r in rows]}")
    check(all(r.get("sites") is not None for r in rows),
          "compare: every machine's report summary (sites, stuck polls) is in the ranking")
    # The two that run to the goal run side by side: about one's time, not two.
    check(wall < 1.6 * one, f"compare: five machines in {wall:.1f} s, the agents' alone took {one:.1f} s")

    k, err = c.tool("keep", target=cmp_["best"])
    check(err is None and len(k["closed"]) == 4,
          f"keep: the agents' machine kept, the rest closed ({err or k['closed']})")
    ms, _ = c.tool("machines")
    check([m["machine"] for m in ms["machines"]] == [cmp_["best"]] and not ms["machines"][0]["fork"],
          f"keep: one machine left, in the server's process: {ms['machines']}")
    r, err = c.tool("run", until_output="tick 3", max_insns=BUDGET)
    check(err is None and r["stop"]["kind"] == "end_output", f"keep: it runs on to `tick 3` ({err or r['stop']['kind']})")
    r, err = c.tool("snapshot", action="restore", name="clocks")
    check(err is None and r["retired"] == at, f"keep: its snapshot from before the fork restores ({err})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    if not all(os.path.exists(p) for p in (APP, SVD)):
        return proc.skip("fork: skipped (no firmware/images/agent-trial: firmware/build_agent_trial.sh)")
    if not hasattr(os, "fork"):
        return proc.skip("fork: skipped (no os.fork here)")
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-fork-")
    os.makedirs(tmp, exist_ok=True)
    errlog = open(os.path.join(tmp, "server.stderr"), "wb")
    c = Client(lb, errlog)
    try:
        r = c.request("tools/list")
        names = {t["name"] for t in r["result"]["tools"]}
        if "fork" not in names:
            print("fork: this ladybug's MCP server has no `fork` (before PLAN.md M28 AG-8): skipped")
            c.close()
            return proc.SKIP
        session(c, tmp, lb)
    except (TimeoutError, EOFError, ValueError, TypeError, KeyError) as e:
        check(False, f"the session broke: {type(e).__name__}: {e}")
    finally:
        rc = c.close()
        errlog.close()
        check(rc == 0, f"the server exits 0 when its input closes, its forks with it (exit {rc})")
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"fork: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
