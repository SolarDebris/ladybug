#!/usr/bin/env python3
"""IR 3 part 1: the fast memory path must not change what MMIO or hooks see.

For every tracecheck run plus the MMIO polling workloads (bench/mmio_poll.c
on the C and Lua CMSDK UART), run `emu --mmio-stats` with the fast path on
(the default) and off (--no-fast-mem, or whatever --off names), and compare
the console output, the stop line and the whole --mmio-stats table: per
register reads, writes, first pc and values. Also with tracing on, the
traces themselves (tracecheck covers the default path; this compares the
two paths with each other), so a fast path that only differs when nothing
is watching is caught by the stats, and one that differs under tracing by
the trace.

  fastmem_check.py --ladybug L                  default vs --no-fast-mem
  fastmem_check.py --ladybug L --off="--no-fast-mem --no-opt"   (note the =)
  fastmem_check.py --ladybug L --only mmio
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tracecheck  # noqa: E402
import bench  # noqa: E402


def wanted(only, name):
    """--only is a comma-separated list of substrings; no --only means every run."""
    return not only or any(part and part in name for part in only.split(","))


def runs():
    r = tracecheck.runs()
    for name, mach, iters in (("mmio-poll", "mps2-an385.json", 400), ("mmio-lua", "mps2-an385-lua.json", 400)):
        r.append(dict(name=name, machine=os.path.join(HERE, "machines", mach),
                      image=bench.build_loop(iters, "mmio_poll"), max_insns=None))
    return r


def run(lb, w, flags, trace):
    cmd = [lb, "emu", "--machine", w["machine"], "--mmio-stats"] + flags + w.get("extra", [])
    if trace:
        cmd.append("--trace")
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    p = subprocess.Popen(cmd + [w["image"]], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    th = hashlib.sha256()
    other = []
    for line in p.stderr:
        if line.startswith(b"pc="):
            th.update(line)
        else:
            other.append(line.decode("latin-1").rstrip())
    console = p.stdout.read()
    p.wait()
    unknown = any("unknown option" in l for l in other)
    stats = [l for l in other if l.startswith("  0x") or l.startswith("mmio-stats")]
    stop = next((l for l in reversed(other) if l.startswith("stop:")), "")
    return dict(console=console, stats=stats, stop=stop, trace=th.hexdigest(), unknown=unknown, log=other)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--off", default="--no-fast-mem", help="options that turn the fast path off")
    ap.add_argument("--on", default="", help="options for the 'on' run (default: none)")
    ap.add_argument("--only", help="comma-separated substrings of run names")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    off, on = a.off.split(), a.on.split()
    same = diff = 0
    for w in runs():
        if not wanted(a.only, w["name"]):
            continue
        if not os.path.exists(w["image"]):
            continue
        for trace in (False, True):
            x, y = run(lb, w, on, trace), run(lb, w, off, trace)
            if y["unknown"]:
                print(f"{w['name']}: this ladybug does not know {a.off!r}: {[l for l in y['log'] if 'unknown' in l][0]}")
                return 77
            what = [k for k in ("console", "stop", "stats", "trace") if x[k] != y[k]]
            if trace and "trace" not in what:
                what = [k for k in what if k != "trace"]
            if what:
                diff += 1
                print(f"{w['name']:<40} {'traced' if trace else 'untraced'}: DIFFERS in {', '.join(what)}")
                if "stats" in what:
                    sx, sy = set(x["stats"]), set(y["stats"])
                    for l in sorted(sx - sy)[:4]:
                        print("    on : " + l)
                    for l in sorted(sy - sx)[:4]:
                        print("    off: " + l)
                if "stop" in what:
                    print(f"    stop on {x['stop']!r} off {y['stop']!r}")
            else:
                same += 1
    print(f"{same} identical, {diff} differ (of {same + diff}, on={on or 'default'} off={off})")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
