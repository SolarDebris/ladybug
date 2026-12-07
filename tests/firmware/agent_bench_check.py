#!/usr/bin/env python3
"""The rehosting benchmark's scoring and fixtures (PLAN.md M28 AG-9) --
never an agent (tests/agent-bench/run.py spends tokens; this does not).

  agent_bench_check.py --ladybug L

  tasks      tests/agent-bench/tasks.json is valid, every image and
             reference machine is there
  reference  score.py on each task's reference machine: the goal reached
  negative   score.py on scaffold's first round with stubs only (no model
             library) for the console tasks: not reached
  parser     run.py's stream parser on a recorded transcript
             (tests/agent-bench/fixtures/stream.jsonl): tool calls, rounds,
             scaffold calls, errors, MCP tools, cost, the agent's last line
             and that it looked at an answer
  prompts    run.py --dry-run writes every task's prompt and command: the
             image, the output contract, the skill, an MCP config in mcp
             mode and none in cli mode, no path to an answer

Exit 2 (skipped) without the images (firmware/fetch.sh,
firmware/build_agent_trial.sh, firmware/build_agent_bench.sh).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
BENCH = os.path.join(ROOT, "tests", "agent-bench")
sys.path.insert(0, BENCH)
import run as R  # noqa: E402
import score as S  # noqa: E402

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def score(lb, tid, machine, budget=None):
    p = subprocess.run(["timeout", "-s", "KILL", "900", sys.executable, os.path.join(BENCH, "score.py"),
                        "--ladybug", lb, tid, machine] + (["--budget", str(budget)] if budget else []),
                       capture_output=True, text=True, errors="replace")
    try:
        return p.returncode, json.loads(p.stdout)
    except ValueError:
        return p.returncode, {"error": p.stderr[-400:]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    tasks = S.load_tasks()
    missing = [p for t in tasks.values() for p in [t["image"]] + [x["path"] for x in t.get("inputs", [])]
               if not os.path.exists(os.path.join(ROOT, p))]
    if missing:
        print(f"agent_bench: skipped (no {', '.join(missing)}: firmware/fetch.sh, build_agent_trial.sh, build_agent_bench.sh)")
        return 2
    bad = S.validate(tasks)
    check(not bad, f"tasks: {len(tasks)} tasks, valid{': ' + '; '.join(bad) if bad else ''}")
    refs = [t["reference"] for t in tasks.values() if not os.path.exists(os.path.join(ROOT, t["reference"]))]
    check(not refs, f"tasks: every reference machine exists{': missing ' + ', '.join(refs) if refs else ''}")

    for tid, t in tasks.items():
        rc, r = score(lb, tid, os.path.join(ROOT, t["reference"]))
        check(rc == 0 and r.get("success"), f"reference: {tid} reaches {t['goal'].get('text') or t['goal'].get('name')} "
              f"at instruction {r.get('reached_at')} ({r.get('stop')}, {r.get('seconds')} s{', ' + r['error'] if r.get('error') else ''})")

    tmp = tempfile.mkdtemp(prefix="lb-bench-")
    try:
        for tid in ("g474-hal", "fe310-hello", "zephyr-nrf52840", "freertos-rp2040"):
            t = tasks[tid]
            out = os.path.join(tmp, f"neg-{tid}")
            cmd = [lb, "scaffold", os.path.join(ROOT, t["image"]), "--out", out, "--no-library", "--json"]
            if t.get("svd"):
                cmd += ["--svd", os.path.join(ROOT, t["svd"])]
            p = subprocess.run(["timeout", "-s", "KILL", "300"] + cmd, capture_output=True, text=True)
            # Stubs spin on a poll: a short budget says no as well as the task's.
            rc, r = score(lb, tid, out, budget=20_000_000)
            check(p.returncode == 0 and rc == 1 and not r.get("success") and not r.get("error"),
                  f"negative: {tid} on scaffold's stubs does not reach its goal (exit {rc}, {r.get('stop')} at "
                  f"{r.get('symbol')})")

        with open(os.path.join(BENCH, "fixtures", "stream.jsonl")) as f:
            m = R.parse_stream(f)
        want = {"tool_calls": 9, "rounds": 3, "scaffold_calls": 2, "tool_errors": 1, "turns": 10,
                "cost_usd": 1.25, "agent_ms": 201000, "finished": True, "agent_says": "GOAL REACHED",
                "mcp_tools": {"open": 1, "run": 2, "scaffold": 1}, "mcp_servers": ["ladybug:connected"],
                "looked_at_answers": ["tests/firmware/agent-trial"]}
        diff = {k: (m.get(k), v) for k, v in want.items() if m.get(k) != v}
        check(not diff, f"parser: the recorded stream's metrics{' differ: ' + str(diff) if diff else ''}")

        for mode in ("mcp", "cli"):
            out = os.path.join(tmp, f"dry-{mode}")
            p = subprocess.run([sys.executable, os.path.join(BENCH, "run.py"), "--ladybug", lb, "--mode", mode,
                                "--dry-run", "--out", out], capture_output=True, text=True)
            doc = json.load(open(os.path.join(out, "results.json"))) if os.path.exists(os.path.join(out, "results.json")) else {}
            rows = doc.get("results", [])
            prompts = [open(os.path.join(r["dir"], "prompt.md")).read() for r in rows]
            leaks = [x for pr in prompts for x in R.ANSWERS if x in pr]
            cfgs = [os.path.exists(os.path.join(r["dir"], "mcp.json")) for r in rows]
            cmds_ok = all(("--mcp-config" in r["command"]) == (mode == "mcp") and "--strict-mcp-config" in r["command"]
                          for r in rows)
            # A task's other inputs (the RP2040's mask ROM) are named in its prompt.
            inputs_ok = all(os.path.join(ROOT, x["path"]) in pr for r, pr in zip(rows, prompts)
                            for x in tasks[r["task"]].get("inputs", []))
            check(p.returncode == 0 and len(rows) == len(tasks) and not leaks and all(c == (mode == "mcp") for c in cfgs)
                  and cmds_ok and inputs_ok and all(R.SKILL in pr and "/out/machine.json" in pr for pr in prompts),
                  f"prompts: {mode} mode, {len(rows)} prompts and commands"
                  f"{', leaking ' + str(leaks) if leaks else ''}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    nbad = sum(not ok for ok, _ in results)
    print(f"agent_bench: {len(results) - nbad} passed, {nbad} failed")
    return 1 if nbad else 0


if __name__ == "__main__":
    sys.exit(main())
