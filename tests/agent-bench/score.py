#!/usr/bin/env python3
"""Score one rehosting-benchmark task (PLAN.md M28 AG-9): run the agent's
machine on the task's image and say whether it reaches the goal.

  score.py --ladybug L TASK MACHINE [--tasks tasks.json] [--budget N]

MACHINE is the agent's machine file (or a directory with machine.json).
The run goes through the Python bindings of L's build (its
lib/libladybug.so): to the console text (`console` goals) or to the
function's first instruction (`function` goals), within the task's
budget of instructions. One `ladybug.agent-bench-score/1` object on
stdout; exit 0 when the goal is reached, 1 when not, 2 on a bad command
line or task, 3 when the machine does not open.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
SCHEMA = "ladybug.agent-bench-score/1"


def load_tasks(path: str | None = None) -> dict:
    with open(path or os.path.join(HERE, "tasks.json")) as f:
        doc = json.load(f)
    if doc.get("schema") != "ladybug.agent-bench-tasks/1":
        raise ValueError(f"{path}: not a ladybug.agent-bench-tasks/1 file")
    return {t["id"]: t for t in doc["tasks"]}


def validate(tasks: dict) -> list[str]:
    """What is wrong with the task file (empty: nothing)."""
    bad = []
    for tid, t in tasks.items():
        for k in ("image", "goal", "budget", "time_limit_s", "reference"):
            if k not in t:
                bad.append(f"{tid}: no `{k}`")
        g = t.get("goal") or {}
        if g.get("kind") == "console":
            if not g.get("text"):
                bad.append(f"{tid}: a console goal needs `text`")
        elif g.get("kind") == "function":
            if not g.get("symbol"):
                bad.append(f"{tid}: a function goal needs `symbol`")
        else:
            bad.append(f"{tid}: goal kind {g.get('kind')!r} (console or function)")
        if not isinstance(t.get("budget"), int) or t["budget"] <= 0:
            bad.append(f"{tid}: budget must be a positive instruction count")
    return bad


def lib_of(ladybug: str) -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(ladybug))), "lib", "libladybug.so")


def score(task: dict, machine: str, ladybug: str) -> dict:
    """The score object for `machine` on `task`."""
    os.environ.setdefault("LADYBUG_LIB", lib_of(ladybug))
    sys.path.insert(0, os.path.join(REPO, "python"))
    import ladybug as L

    if os.path.isdir(machine):
        machine = os.path.join(machine, "machine.json")
    goal = task["goal"]
    out = {"schema": SCHEMA, "task": task["id"], "machine": machine, "goal": goal, "success": False,
           "budget": task["budget"]}
    if not os.path.exists(machine):
        out["error"] = f"no machine file {machine}"
        return out
    image = os.path.join(REPO, task["image"])
    console = bytearray()
    t = time.time()
    try:
        m = L.Machine(machine, image, console=lambda b: console.extend(b))
    except L.LadybugError as e:
        out["error"] = f"the machine does not open: {e}"
        return out
    try:
        if goal["kind"] == "console":
            m.stop_on_output(goal["text"])
        else:
            try:
                pc = m.symbol(goal["symbol"])
            except KeyError:
                out["error"] = f"the image has no symbol {goal['symbol']}"
                return out
            if m.stop_json().get("arch") == "arm-m":
                pc &= ~1
            m.add_breakpoint(pc)
        stop = m.run(task["budget"])
        kind = stop.kind.name.lower() if hasattr(stop.kind, "name") else str(stop.kind)
        if goal["kind"] == "console":
            ok = kind == "output" or goal["text"].encode() in console
        else:
            ok = kind == "breakpoint" and m.pc == pc
        out.update(success=bool(ok), stop=kind, stop_text=str(stop), retired=m.retired,
                   reached_at=m.retired if ok else None, pc=f"0x{m.pc:08x}", symbol=m.symbol_at(m.pc),
                   console_bytes=len(console), console_tail=bytes(console[-200:]).decode("utf-8", "replace"),
                   seconds=round(time.time() - t, 2))
    finally:
        m.close()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--tasks")
    ap.add_argument("--budget", type=int, help="instructions, instead of the task's (a quicker no)")
    ap.add_argument("task")
    ap.add_argument("machine")
    a = ap.parse_args(argv)
    try:
        tasks = load_tasks(a.tasks)
    except (OSError, ValueError) as e:
        print(json.dumps({"schema": SCHEMA, "error": str(e)}))
        return 2
    if a.task not in tasks:
        print(json.dumps({"schema": SCHEMA, "error": f"no task {a.task!r}; have {', '.join(tasks)}"}))
        return 2
    task = dict(tasks[a.task])
    if a.budget:
        task["budget"] = a.budget
    r = score(task, os.path.abspath(a.machine), a.ladybug)
    print(json.dumps(r, indent=1))
    if r.get("error"):
        return 3
    return 0 if r["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
