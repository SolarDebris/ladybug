#!/usr/bin/env python3
"""The rehosting benchmark's scoring and fixtures (PLAN.md M28 AG-9) --
never an agent (tests/agent-bench/run.py spends tokens; this does not).

  agent_bench_check.py --ladybug L

  tasks      tests/agent-bench/tasks.json is valid, every image and
             reference machine is there
  reference  score.py on each task's reference machine: the goal reached
             (not a `long` task's: agent_bench_long_check.py, ReleaseFast)
  negative   score.py on scaffold's first round with stubs only (no model
             library) for the console tasks: not reached
  library    scaffold's first round (every library model of the family,
             PLAN.md M32 RE-4) reaches the nRF52840's and the RP2040's
             goals, with the RP2040's boot ROM given as its note says
  parser     run.py's stream parser on a recorded transcript
             (tests/agent-bench/fixtures/stream.jsonl): tool calls, rounds,
             scaffold calls, errors, MCP tools, cost, the agent's last line
             and that it looked at an answer; and on one resumed after a
             background command (fixtures/stream-resumed.jsonl): snapshots
             saved, restores and rounds from a snapshot (RE-5)
  prompts    run.py --dry-run writes every task's prompt and command: the
             image, the output contract, the skill, an MCP config in mcp
             mode and none in cli mode, no path to an answer; a task's
             start machine copied into its output directory

Exit 77 (skipped) without the images (firmware/fetch.sh,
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
import proc  # noqa: E402

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def score(lb, tid, machine, budget=None):
    p = proc.run([sys.executable, os.path.join(BENCH, "score.py"),
                  "--ladybug", lb, tid, machine] + (["--budget", str(budget)] if budget else []), 900,
                 text=True, errors="replace")
    try:
        return p.returncode, json.loads(p.stdout)
    except ValueError:
        return p.returncode, {"error": p.stderr[-400:]}


def start_ok(work):
    """The start machine run.py copied into `work`/out: there, and every
    file it names exists."""
    try:
        m = json.load(open(os.path.join(work, "out", "machine.json")))
    except (OSError, ValueError):
        return False
    base = os.path.join(work, "out")
    paths = [m.get(k) for k in ("bios", "dtb") if m.get(k)] + [p["plugin"] for p in m.get("peripherals", [])]
    return all(os.path.exists(os.path.join(base, x)) for x in paths)


def library_rounds(lb, task, out, most):
    """Scaffold, run, scaffold from the report, ... until score.py says the
    goal is reached (at most `most` machines). Each round's run is short:
    a stuck poll shows in a few million instructions. Returns (rounds,
    reached, the last score)."""
    image = os.path.join(ROOT, task["image"])
    svd = ["--svd", os.path.join(ROOT, task["svd"])] if task.get("svd") else []
    roms = [os.path.join(ROOT, x["path"]) for x in task.get("inputs", []) if x["path"].endswith(".bin")]
    prev, r = None, {}
    for k in range(1, most + 1):
        d = os.path.join(out, f"r{k}")
        cmd = [lb, "scaffold", image, "--out", d, "--json"] + svd
        if prev:
            cmd += ["--machine", os.path.join(prev, "machine.json"), "--report", os.path.join(prev, "report.json")]
        proc.run(cmd, 300)
        mpath = os.path.join(d, "machine.json")
        if not os.path.exists(mpath):
            return k, False, {"error": f"scaffold wrote no {mpath}"}
        if roms:
            # The family's note: the boot ROM's region takes its file.
            m = json.load(open(mpath))
            for reg in m.get("memory", []):
                if reg.get("name") == "bootrom":
                    reg["file"] = roms[0]
            json.dump(m, open(mpath, "w"), indent=1)
        rc, r = score(lb, task["id"], d)
        if rc == 0 and r.get("success"):
            return k, True, r
        with open(os.path.join(d, "run.err"), "w") as ef:
            proc.run([lb, "emu", "-M", mpath, "--max-insns", "5000000", "--json",
                      "--mmio-report", os.path.join(d, "report.json")] + svd + [image], 300,
                     stdout=subprocess.DEVNULL, stderr=ef)
        prev = d
    return most, False, r


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    tasks = S.load_tasks()
    missing = [p for t in tasks.values() for p in [t["image"]] + [x["path"] for x in t.get("inputs", [])]
               if not os.path.exists(os.path.join(ROOT, p))]
    if missing:
        return proc.skip(f"agent_bench: skipped (no {', '.join(missing)}: firmware/fetch.sh, build_agent_trial.sh, build_agent_bench.sh)")
    bad = S.validate(tasks)
    check(not bad, f"tasks: {len(tasks)} tasks, valid{': ' + '; '.join(bad) if bad else ''}")
    refs = [t["reference"] for t in tasks.values() if not os.path.exists(os.path.join(ROOT, t["reference"]))]
    check(not refs, f"tasks: every reference machine exists{': missing ' + ', '.join(refs) if refs else ''}")

    for tid, t in tasks.items():
        if t.get("long"):
            continue  # billions of instructions: agent_bench_long_check.py, on a ReleaseFast build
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
            p = proc.run(cmd, 300, text=True)
            # Stubs spin on a poll: a short budget says no as well as the task's.
            rc, r = score(lb, tid, out, budget=20_000_000)
            check(p.returncode == 0 and rc == 1 and not r.get("success") and not r.get("error"),
                  f"negative: {tid} on scaffold's stubs does not reach its goal (exit {rc}, {r.get('stop')} at "
                  f"{r.get('symbol')})")

        # RE-3's follow-ups: scaffold's rounds with the model library alone
        # (the nRF PPI and UICR, the RP2040 family) reach both RTOS goals;
        # the RP2040's boot ROM is the one thing given by hand, as the
        # family's note says. Since M32 RE-4 on the first round, every
        # library model of the family wired at once (RE-3's reach loop took
        # 2 rounds and 6).
        for tid, most in (("zephyr-nrf52840", 1), ("freertos-rp2040", 1)):
            t = tasks[tid]
            rounds, ok, r = library_rounds(lb, t, os.path.join(tmp, f"lib-{tid}"), most)
            check(ok, f"library: {tid} reaches {t['goal']['text']} on scaffold's round {rounds} with the model "
                  f"library ({r.get('stop')} at {r.get('symbol')}{', ' + r['error'] if r.get('error') else ''})")

        with open(os.path.join(BENCH, "fixtures", "stream.jsonl")) as f:
            m = R.parse_stream(f)
        want = {"tool_calls": 9, "rounds": 3, "scaffold_calls": 2, "tool_errors": 1, "turns": 10,
                "cost_usd": 1.25, "agent_ms": 201000, "finished": True, "agent_says": "GOAL REACHED",
                "mcp_tools": {"open": 1, "run": 2, "scaffold": 1}, "mcp_servers": ["ladybug:connected"],
                "looked_at_answers": ["tests/firmware/agent-trial"]}
        diff = {k: (m.get(k), v) for k, v in want.items() if m.get(k) != v}
        check(not diff, f"parser: the recorded stream's metrics{' differ: ' + str(diff) if diff else ''}")
        # RE-5: the short way counted on both sides (MCP snapshot/reload, CLI
        # --snapshot-out/--restore), and a session resumed after a background
        # command (one `result` a turn) summed, its answer the one saying GOAL.
        with open(os.path.join(BENCH, "fixtures", "stream-resumed.jsonl")) as f:
            m = R.parse_stream(f)
        want = {"rounds": 5, "rounds_from_snapshot": 3, "snapshots_saved": 2, "restores": 2, "turns": 11,
                "agent_ms": 123000, "cost_usd": 0.72, "agent_says": "GOAL REACHED",
                "mcp_tools": {"open": 1, "run": 3, "snapshot": 2, "reload": 1}}
        diff = {k: (m.get(k), v) for k, v in want.items() if m.get(k) != v}
        check(not diff, f"parser: a resumed stream with snapshots and restores{' differs: ' + str(diff) if diff else ''}")

        for mode in ("mcp", "cli"):
            out = os.path.join(tmp, f"dry-{mode}")
            p = proc.run([sys.executable, os.path.join(BENCH, "run.py"), "--ladybug", lb, "--mode", mode,
                          "--dry-run", "--out", out], 1800, text=True)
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
            # A task that starts from a machine (RE-5's) finds it in its output
            # directory, every path in it resolving.
            starts_ok = all(start_ok(r["dir"]) for r in rows if tasks[r["task"]].get("start"))
            check(starts_ok, f"prompts: {mode} mode, every start machine copied into its task's out/ with its "
                  f"paths resolving")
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
