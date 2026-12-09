#!/usr/bin/env python3
"""Data-flow queries and reverse execution as tools (PLAN.md M28 AN-1,
AN-2), on GRBL (the P2IM CNC firmware, its STM32F4 machine) given `$$\\n`
on its console -- on the command line and through a real `ladybug mcp`.

  analysis_check.py --ladybug L [--keep DIR]

  flow-cli   `emu --taint console --taint-branch ... --dataflow F`: the three
             console bytes are delivered by usart_getc's read of USART2.DR,
             they decide branches in serial_rx_hook, protocol_process and
             protocol_execute_line, land in the line buffer, and the named
             branch says which byte decides it (an unreached one says so)
  flow-mmio  `--taint mmio:0x40004404`: one label, the register
  flow-mcp   the MCP `dataflow` tool: the same decisions as the CLI
  reverse    the MCP `reverse` tool: a timeline over the same run; who last
             wrote the line buffer's first byte (the `$`), registers 1000
             instructions back with the machine left where it was, a
             register's last change, goto the write (the replay printing
             nothing) and run on

Exit 2 (skipped) without the image (firmware/fetch.sh).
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
sys.path.insert(0, HERE)
from mcp_check import Client  # noqa: E402

CNC = os.path.join(ROOT, "firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf")
MACHINE = os.path.join(HERE, "machines", "stm32f4.json")
INPUT = "$$\n"
INSNS = 6_000_000
USART2_DR = "0x40004404"
BRANCH = "protocol_execute_line+0xe"

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def syms(items):
    return {(x.get("symbol") or "").split("+")[0] for x in items}


def flow_cli(lb, tmp):
    cin = os.path.join(tmp, "grbl.in")
    with open(cin, "w") as f:
        f.write(INPUT)
    out = os.path.join(tmp, "flow.json")
    t = time.time()
    p = subprocess.run(["timeout", "-s", "KILL", "600", lb, "emu", "--machine", MACHINE, "--max-insns", str(INSNS),
                        "--console-in", cin, "--taint", "console", "--taint-branch", BRANCH,
                        "--taint-branch", "main", "--dataflow", out, CNC],
                       capture_output=True, text=True, errors="replace")
    dt = time.time() - t
    if not check(p.returncode == 0 and os.path.exists(out), f"flow-cli: emu --dataflow exits 0 ({p.returncode}, {dt:.1f} s)"):
        print(p.stderr[-800:])
        return None
    d = json.load(open(out))
    labels = d["labels"]
    check(d["schema"] == "ladybug.dataflow/1" and [l["name"] for l in labels] == ["console[0]", "console[1]", "console[2]"],
          f"flow-cli: one label per console byte: {[l['name'] for l in labels]}")
    check(all(l["address"] == USART2_DR and (l["symbol"] or "").startswith("usart_getc") for l in labels),
          f"flow-cli: each delivered by usart_getc's read of USART2.DR ({USART2_DR}): "
          f"{sorted({(l['address'], l['symbol']) for l in labels})}")
    s = syms(d["decisions"])
    check({"serial_rx_hook", "protocol_process", "protocol_execute_line"} <= s,
          f"flow-cli: the bytes decide branches in serial_rx_hook, protocol_process, protocol_execute_line "
          f"({len(d['decisions'])} decisions in {sorted(s)})")
    mem = {m["address"]: m["sources"] for m in d["memory"]}
    check(mem.get("0x20000d10") == ["console[0]"] and mem.get("0x20000d11") == ["console[1]"],
          f"flow-cli: `$$` lands in the line buffer at 0x20000d10: {d['memory'][:4]}")
    br = {b["symbol"]: b for b in d["branches"]}
    b0, bm = br.get(BRANCH), br.get("main")
    check(b0 and b0["reached"] and b0["decided_by"] == ["console[0]"] and "compared" in b0["last"],
          f"flow-cli: {BRANCH} is decided by console[0]: {b0}")
    check(bm and not bm["reached"], f"flow-cli: main's entry has no condition that ran: {bm and bm['note']}")
    return d


def flow_mmio(lb, tmp):
    cin = os.path.join(tmp, "grbl.in")
    out = os.path.join(tmp, "flow-mmio.json")
    p = subprocess.run(["timeout", "-s", "KILL", "600", lb, "emu", "--machine", MACHINE, "--max-insns", str(INSNS),
                        "--console-in", cin, "--taint", f"mmio:{USART2_DR}", "--dataflow", out, CNC],
                       capture_output=True, text=True, errors="replace")
    if not check(p.returncode == 0, f"flow-mmio: exits 0 ({p.returncode})"):
        return
    d = json.load(open(out))
    check([l["name"] for l in d["labels"]] == [f"mmio {USART2_DR}"] and
          {"protocol_process"} <= syms(d["decisions"]),
          f"flow-mmio: one label, the register, deciding protocol_process: {[l['name'] for l in d['labels']]}")
    p = subprocess.run([lb, "emu", "--machine", MACHINE, "--taint", "disk", "--dataflow", out, CNC],
                       capture_output=True, text=True, errors="replace")
    check(p.returncode == 2 and "--taint disk" in p.stderr, f"flow-mmio: a bad source is a usage error ({p.returncode})")


def flow_mcp(c, cli):
    r, err = c.tool("open", machine=MACHINE, image=CNC)
    if not check(err is None, f"flow-mcp: open ({err})"):
        return
    c.tool("snapshot", action="save", name="reset")
    t = time.time()
    r, err = c.tool("dataflow", sources=["console"], branches=[BRANCH], max_insns=INSNS, console_in=INPUT,
                    limit=200)
    dt = time.time() - t
    if not check(err is None, f"flow-mcp: dataflow ({err}, {dt:.1f} s)"):
        return
    d = r["dataflow"]
    same = cli is not None and [(x["pc"], x["sources"]) for x in d["decisions"]] == \
        [(x["pc"], x["sources"]) for x in cli["decisions"]]
    check(same and d["branches"][0]["decided_by"] == ["console[0]"],
          f"flow-mcp: the same {len(d['decisions'])} decisions as the command line, {BRANCH} by console[0]")


def reverse(c):
    c.tool("snapshot", action="restore", name="reset")
    r, err = c.tool("reverse", action="start", keyframe_every=500_000)
    if not check(err is None and r["now"] == 0, f"reverse: start ({err})"):
        return
    t = time.time()
    # The restore rewound the console input: the query's `$$\n` comes again.
    run, err = c.tool("run", max_insns=INSNS)
    dt = time.time() - t
    if not check(err is None, f"reverse: a run on the timeline ({err}, {dt:.1f} s)"):
        return
    st, _ = c.tool("reverse", action="status")
    check(st["keyframes"] >= INSNS // 500_000 and st["stores"] > 0 and st["frontier"] == INSNS,
          f"reverse: {st['keyframes']} keyframes, {st['stores']} stores logged")
    lw, err = c.tool("reverse", action="last_write", address="0x20000d10", size=1, count=2)
    w = (lw or {}).get("writes") or [{}]
    check(err is None and w[0].get("value", "").endswith("24") and w[0].get("by") == "instruction" and w[0].get("symbol"),
          f"reverse: the line buffer's `$` was last written by {w[0].get('symbol')} at instruction {w[0].get('at')}")
    back, err = c.tool("reverse", action="registers", ago=1000, names=["r0", "sp", "pc"])
    now, _ = c.tool("status")
    check(err is None and back["at"] == INSNS - 1000 and now["retired"] == INSNS,
          f"reverse: registers 1000 back (pc {back and back['pc']}), the machine left at {now['retired']}")
    t = time.time()
    ch, err = c.tool("reverse", action="last_change", register="r4")
    dt = time.time() - t
    check(err is None and ch["found"] and ch["at"] <= INSNS, f"reverse: r4 last changed at {ch and ch.get('at')} "
          f"by {ch and ch.get('symbol')} ({dt:.1f} s)")
    if not w[0].get("at"):
        return
    c.tool("console")  # read what the run printed
    g, err = c.tool("reverse", action="goto", at=w[0]["at"])
    con, _ = c.tool("console")
    check(err is None and g["retired"] == w[0]["at"] and con["output"] == "",
          f"reverse: goto the write ({g and g['retired']}), the replay printing nothing ({con['output'][:40]!r})")
    more, err = c.tool("run", max_insns=10_000)
    check(err is None and more["retired"] == w[0]["at"] + 10_000,
          f"reverse: runs on from the past ({err})")
    _, err = c.tool("reverse", action="goto", at=INSNS + 1)
    check(err and "beyond" in err, f"reverse: past the frontier is refused ({err})")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    if not os.path.exists(CNC):
        print(f"analysis: skipped (no {os.path.relpath(CNC, ROOT)}: firmware/fetch.sh)")
        return 77
    h = subprocess.run([lb, "emu", "--help"], capture_output=True, text=True)
    if "--dataflow" not in h.stdout + h.stderr:
        print("analysis: this ladybug has no --dataflow (before PLAN.md M28 AN-1): skipped")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-analysis-")
    os.makedirs(tmp, exist_ok=True)
    cli = flow_cli(lb, tmp)
    flow_mmio(lb, tmp)
    errlog = open(os.path.join(tmp, "server.stderr"), "wb")
    c = Client(lb, errlog)
    try:
        c.request("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                 "clientInfo": {"name": "analysis_check", "version": "0"}})
        flow_mcp(c, cli)
        reverse(c)
    except (TimeoutError, EOFError, ValueError, TypeError, KeyError) as e:
        check(False, f"the session broke: {type(e).__name__}: {e}")
    finally:
        rc = c.close()
        errlog.close()
        check(rc == 0, f"the server exits 0 when its input closes (exit {rc})")
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"analysis: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
