#!/usr/bin/env python3
"""The rehosting benchmark's runner (PLAN.md M28 AG-9): give fresh agents
the rehost skill and ladybug's tools, one task each, and score what they
wrote.

  run.py --ladybug L [--tasks ID,...] [--mode mcp|cli] [--model M]
         [--repeat N] [--jobs N] [--out DIR] [--dry-run]

Each task runs a headless Claude Code (`claude -p`, the CLI on PATH or
`--claude`) in a fresh directory under OUT, with the prompt of prompt.md:
the image, the goal, the skill's path, the output contract
(`OUT/task/out/machine.json`). In `mcp` mode (the default) the agent also
gets `ladybug mcp` as its only MCP server (`--mcp-config` with
`--strict-mcp-config`); in `cli` mode it has no MCP server at all. Tools
are limited to reading, writing and editing files and running the ladybug
binary, `timeout` and a few shell commands for looking at files (SHELL_TOOLS); nothing it runs needs
the network beyond the agent's own API.

From the agent's stream (`--output-format stream-json`): tool calls, rounds
(firmware runs: `emu` on the command line, MCP `run`/`step`/`compare`/
`dataflow`), scaffold calls, which MCP tools it used, turns, wall time and
cost; whether it read files that hold answers (the repository's tests/,
machine files for the board). Then score.py runs `out/machine.json`.
Results: `OUT/results.json` (`ladybug.agent-bench/1`) and a table on
stdout. This costs agent tokens: it is not part of the gate (the gate's
`agent_bench` check runs score.py on the reference machines and this
script's parser on a recorded stream).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import score as S  # noqa: E402

SCHEMA = "ladybug.agent-bench/1"
SKILL = os.path.join(REPO, ".claude", "skills", "rehost", "SKILL.md")
# Reading any of these is looking at an answer (the references, the
# repository's own machine files and AG-7's agents' work).
ANSWERS = ("tests/agent-bench/reference", "tests/firmware/agent-trial", "tests/firmware/machines",
           "tests/firmware/fuzz/machines", "tests/agent-bench/tasks.json")
RUN_TOOLS = {"run", "step", "compare", "dataflow"}
SHELL_TOOLS = ("ls", "cat", "head", "tail", "grep", "wc", "file", "xxd", "od", "nm", "readelf", "objdump",
                   "arm-none-eabi-objdump", "arm-none-eabi-nm", "riscv32-esp-elf-objdump", "llvm-objdump", "llvm-nm",
                   "strings", "diff",
                   "mkdir", "cp", "python3", "sed", "find")


def mcp_config(ladybug: str, python: str | None) -> dict:
    env = {"LADYBUG_PYTHON": python} if python else {}
    return {"mcpServers": {"ladybug": {"command": ladybug, "args": ["mcp"], "env": env}}}


def allowed_tools(ladybug: str, mode: str) -> list[str]:
    t = ["Read", "Write", "Edit", "Glob", "Grep", f"Bash({ladybug}:*)", "Bash(timeout:*)"]
    t += [f"Bash({c}:*)" for c in SHELL_TOOLS]
    if mode == "mcp":
        t.append("mcp__ladybug")
    return t


PATH_KEYS = ("plugin", "bios", "dtb", "file", "kernel", "initrd")


def materialize_start(task: dict, out: str) -> list[str]:
    """Copy a task's `start` directory (the board's machine file so far, its
    device tree, ...) into `out`, the agent's output directory, so the agent
    edits it in place and nothing it reads names the repository's tests/.
    A relative path in machine.json that leaves the start directory (the
    repository's plugins, a firmware blob) becomes absolute; the files
    beside it stay relative. Returns the names copied."""
    src = os.path.join(REPO, task["start"])
    names = sorted(os.listdir(src))
    for n in names:
        shutil.copy(os.path.join(src, n), os.path.join(out, n))
    mpath = os.path.join(out, "machine.json")
    if os.path.exists(mpath):
        with open(mpath) as f:
            m = json.load(f)

        def fix(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k in PATH_KEYS and isinstance(v, str) and not os.path.isabs(v) \
                            and os.path.normpath(v).startswith(".." + os.sep):
                        o[k] = os.path.normpath(os.path.join(src, v))
                    else:
                        fix(v)
            elif isinstance(o, list):
                for v in o:
                    fix(v)
        fix(m)
        with open(mpath, "w") as f:
            json.dump(m, f, indent=2)
    return names


def goal_text(goal: dict) -> str:
    if goal["kind"] == "console":
        return f"the firmware prints `{goal['text']}` on its console (UART)"
    return f"the firmware's main loop reaches the function `{goal.get('name') or goal['symbol']}` " \
           f"(symbol `{goal['symbol']}`)"


def build_prompt(task: dict, work: str, out: str, ladybug: str, mode: str) -> str:
    with open(os.path.join(HERE, "prompt.md")) as f:
        tpl = f.read()
    if mode == "mcp":
        tools = ("You also have ladybug's MCP server (tools `mcp__ladybug__*`: open, run, mmio_report, "
                 "scaffold, reload, snapshot, fork, compare, dataflow, reverse, ...; docs/mcp.md): one session "
                 "you can drive without restarting the machine. Use whichever is quicker.")
    else:
        tools = "Use the command line (there is no MCP server in this run)."
    svd = f"`{os.path.join(REPO, task['svd'])}`" if task.get("svd") else "none"
    # Other files the task gives (a mask ROM): a line each.
    inputs = "".join(f"\n- **Also given:** `{os.path.join(REPO, x['path'])}`: {x.get('about', '')}"
                     for x in task.get("inputs", []))
    # A task that starts from a machine (RE-5's): it is already in `out`.
    if task.get("start"):
        names = ", ".join(f"`{n}`" for n in sorted(os.listdir(os.path.join(REPO, task["start"]))))
        inputs += (f"\n- **Start from:** `{out}` already holds the board's files so far ({names}): "
                   f"{task.get('start_about', 'the machine file to extend')}. Edit them there.")
    if task.get("start"):
        intro = ("Its machine file is not finished: your job is to add the peripheral models it\n"
                 "still needs, so the firmware reaches its goal.")
    else:
        intro = ("There is\nno machine file for it yet: your job is to write one, with the peripheral\n"
                 "models it needs, so the firmware reaches its goal.")
    return tpl.format(intro=intro, image=os.path.join(REPO, task["image"]), svd=svd, inputs=inputs, about=task.get("about", ""),
                      goal_text=goal_text(task["goal"]), budget=f"{task['budget']:,}", budget_n=task["budget"], out=out,
                      skill=SKILL, ladybug=ladybug, tools=tools, work=work, docs=os.path.join(REPO, "docs"),
                      minutes=task["time_limit_s"] // 60)


def claude_cmd(claude: str, prompt: str, mode: str, cfg: str | None, model: str | None, tools: list[str],
               work: str) -> list[str]:
    cmd = [claude, "-p", prompt, "--output-format", "stream-json", "--verbose",
           "--allowedTools", ",".join(tools), "--add-dir", work, "--add-dir", REPO, "--strict-mcp-config"]
    if mode == "mcp" and cfg:
        cmd += ["--mcp-config", cfg]
    if model:
        cmd += ["--model", model]
    return cmd


def parse_stream(lines) -> dict:
    """The metrics of a `claude -p --output-format stream-json` transcript."""
    calls, names, rounds, scaffolds, errors, peeked = 0, {}, 0, 0, 0, []
    mcp_tools: dict[str, int] = {}
    # The short way past a long boot (PLAN.md M32 RE-5): snapshots saved and
    # restored on either side, and rounds that started from one (a CLI
    # `emu --restore`; an MCP run once the session has restored, reloaded
    # with its state or forked).
    saved, restores, from_snap, restored = 0, 0, 0, False
    result, init = None, None
    # An agent that ends a turn waiting on a background command is resumed
    # when it finishes: one `result` per turn. Time and turns add up, the
    # cost is the session's total so far, and the answer is the last one
    # that says GOAL (a later turn may only be about a helper).
    results = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        kind = ev.get("type")
        if kind == "system" and ev.get("subtype") == "init":
            init = ev
        elif kind == "assistant":
            for part in (ev.get("message") or {}).get("content") or []:
                if part.get("type") != "tool_use":
                    continue
                calls += 1
                name = part.get("name", "?")
                names[name] = names.get(name, 0) + 1
                inp = part.get("input") or {}
                text = json.dumps(inp)
                for a in ANSWERS:
                    if a in text and a not in peeked:
                        peeked.append(a)
                if name.startswith("mcp__ladybug__"):
                    tool = name[len("mcp__ladybug__"):]
                    mcp_tools[tool] = mcp_tools.get(tool, 0) + 1
                    if tool in RUN_TOOLS:
                        rounds += 1
                        from_snap += 1 if restored else 0
                    elif tool == "scaffold":
                        scaffolds += 1
                    elif tool == "snapshot" and inp.get("action") == "save":
                        saved += 1
                    elif tool == "snapshot" and inp.get("action") == "restore" or tool == "fork":
                        restores += 1
                        restored = True
                    elif tool == "reload" and inp.get("keep_state", True):
                        restored = True
                    elif tool == "open":
                        restored = False
                elif name == "Bash":
                    cmd = str(inp.get("command", ""))
                    words = cmd.replace("\n", " ").split()
                    if "ladybug" in cmd and ("emu" in words or "diff" in words):
                        rounds += 1
                        if "--restore" in words:
                            restores += 1
                            from_snap += 1
                        if "--snapshot-out" in words:
                            saved += 1
                    if "scaffold" in words:
                        scaffolds += 1
        elif kind == "user":
            for part in (ev.get("message") or {}).get("content") or []:
                if isinstance(part, dict) and part.get("type") == "tool_result" and part.get("is_error"):
                    errors += 1
        elif kind == "result":
            result = ev
            results.append(ev)
    servers = [s.get("name") + ":" + s.get("status", "?") for s in (init or {}).get("mcp_servers") or []]
    said = [r for r in results if "GOAL" in (r.get("result") or "")]
    final = ((said or results or [{}])[-1]).get("result") or ""
    last = final.strip().splitlines()[-1] if final.strip() else ""
    return {"tool_calls": calls, "tools": names, "rounds": rounds, "scaffold_calls": scaffolds,
            "tool_errors": errors, "mcp_tools": mcp_tools, "mcp_servers": servers,
            "snapshots_saved": saved, "restores": restores, "rounds_from_snapshot": from_snap,
            "turns": sum(r.get("num_turns") or 0 for r in results) if results else None,
            "agent_ms": sum(r.get("duration_ms") or 0 for r in results) if results else None,
            "cost_usd": (result or {}).get("total_cost_usd"), "finished": result is not None,
            "agent_says": last[:300], "looked_at_answers": peeked}


def run_task(task: dict, k: int, a, out_root: str) -> dict:
    work = os.path.join(out_root, f"{task['id']}-{k}")
    if os.path.exists(work):
        shutil.rmtree(work)
    out = os.path.join(work, "out")
    os.makedirs(out)
    if task.get("start"):
        materialize_start(task, out)
    cfg = None
    if a.mode == "mcp":
        cfg = os.path.join(work, "mcp.json")
        with open(cfg, "w") as f:
            json.dump(mcp_config(a.ladybug, a.python), f, indent=1)
    prompt = build_prompt(task, work, out, a.ladybug, a.mode)
    with open(os.path.join(work, "prompt.md"), "w") as f:
        f.write(prompt)
    cmd = claude_cmd(a.claude, prompt, a.mode, cfg, a.model, allowed_tools(a.ladybug, a.mode), work)
    row = {"task": task["id"], "run": k, "mode": a.mode, "model": a.model, "dir": work}
    if a.dry_run:
        row["command"] = cmd
        return row
    t = time.time()
    transcript = os.path.join(work, "transcript.jsonl")
    with open(transcript, "wb") as tf, open(os.path.join(work, "agent.stderr"), "wb") as ef:
        try:
            p = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=tf, stderr=ef,
                               timeout=task["time_limit_s"] + 120)
            row["exit"] = p.returncode
        except subprocess.TimeoutExpired:
            row["exit"] = "timeout"
    row["wall_s"] = round(time.time() - t, 1)
    with open(transcript, errors="replace") as f:
        row.update(parse_stream(f))
    sc = subprocess.run([sys.executable, os.path.join(HERE, "score.py"), "--ladybug", a.ladybug, task["id"], out],
                        capture_output=True, text=True, timeout=1800)
    try:
        row["score"] = json.loads(sc.stdout)
    except ValueError:
        row["score"] = {"success": False, "error": sc.stderr[-500:]}
    row["success"] = bool(row["score"].get("success"))
    return row


def table(rows) -> str:
    head = ("| Task | Run | Mode | Success | Rounds | From a snapshot | Saved/restored | MCP tools | Tool calls | Wall "
            "| Cost | Agent says |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n")
    body = ""
    for r in rows:
        cost = f"${r['cost_usd']:.2f}" if isinstance(r.get("cost_usd"), (int, float)) else "-"
        wall = f"{r.get('wall_s', 0) / 60:.1f} min" if r.get("wall_s") is not None else "-"
        mcp = ", ".join(f"{k} {v}" for k, v in sorted((r.get("mcp_tools") or {}).items())) or "none"
        body += (f"| {r['task']} | {r['run']} | {r['mode']} | {'yes' if r.get('success') else 'no'} | "
                 f"{r.get('rounds', '-')} | {r.get('rounds_from_snapshot', '-')} | "
                 f"{r.get('snapshots_saved', '-')}/{r.get('restores', '-')} | {mcp} | {r.get('tool_calls', '-')} | "
                 f"{wall} | {cost} | {(r.get('agent_says') or '').replace('|', '/')[:60]} |\n")
    return head + body


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--tasks", help="comma-separated task ids (default: all)")
    ap.add_argument("--mode", choices=("mcp", "cli"), default="mcp")
    ap.add_argument("--model")
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=1, help="agents at once")
    ap.add_argument("--out", default=None, help="default: a directory under $TMPDIR")
    ap.add_argument("--claude", default=shutil.which("claude") or "claude")
    ap.add_argument("--python", default=os.environ.get("LADYBUG_PYTHON"), help="LADYBUG_PYTHON for ladybug mcp")
    ap.add_argument("--dry-run", action="store_true", help="write the prompts and print the commands only")
    a = ap.parse_args(argv)
    a.ladybug = os.path.abspath(a.ladybug)
    tasks = S.load_tasks()
    bad = S.validate(tasks)
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2
    ids = a.tasks.split(",") if a.tasks else list(tasks)
    for i in ids:
        if i not in tasks:
            print(f"no task {i!r}; have {', '.join(tasks)}", file=sys.stderr)
            return 2
        if not os.path.exists(os.path.join(REPO, tasks[i]["image"])):
            print(f"{i}: no image {tasks[i]['image']} (firmware/fetch.sh, build_agent_trial.sh)", file=sys.stderr)
            return 2
    if not a.dry_run and not shutil.which(a.claude):
        print(f"no `{a.claude}` (the Claude Code CLI): give --claude", file=sys.stderr)
        return 2
    out_root = os.path.abspath(a.out or os.path.join(os.environ.get("TMPDIR", "/tmp"), f"agent-bench-{int(time.time())}"))
    os.makedirs(out_root, exist_ok=True)
    jobs = [(tasks[i], k) for i in ids for k in range(1, a.repeat + 1)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, a.jobs)) as ex:
        rows = list(ex.map(lambda j: run_task(j[0], j[1], a, out_root), jobs))
    try:
        commit = subprocess.run(["git", "-C", REPO, "rev-parse", "--short", "HEAD"], capture_output=True,
                                text=True).stdout.strip()
    except OSError:
        commit = None
    doc = {"schema": SCHEMA, "commit": commit, "mode": a.mode, "model": a.model, "ladybug": a.ladybug,
           "results": rows, "succeeded": sum(1 for r in rows if r.get("success")), "runs": len(rows)}
    with open(os.path.join(out_root, "results.json"), "w") as f:
        json.dump(doc, f, indent=1)
    if a.dry_run:
        for r in rows:
            print(" ".join(json.dumps(c) if " " in c else c for c in r["command"][:3]), "...")
        print(f"prompts in {out_root}")
        return 0
    print(table(rows))
    print(f"{doc['succeeded']} of {doc['runs']} succeeded; results in {os.path.join(out_root, 'results.json')}")
    return 0 if doc["succeeded"] == doc["runs"] else 1


if __name__ == "__main__":
    sys.exit(main())
