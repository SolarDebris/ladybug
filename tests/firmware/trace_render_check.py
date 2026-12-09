#!/usr/bin/env python3
"""IR 3 part 2a: the binary trace, rendered as text, must equal today's text trace.

For every tracecheck run: `emu --trace` (text, stderr) against
`emu --trace-out FILE` followed by `ladybug trace render FILE --format text`,
compared byte for byte (the pc= lines only: the log lines around them --
unmapped accesses, faults, the stop line -- come from the run, not the
trace). On a mismatch, the first differing line and the sizes of both.

  trace_render_check.py --ladybug L [--only S] [--keep DIR]
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tracecheck  # noqa: E402
import proc  # noqa: E402


def text_trace(lb, w, out):
    cmd = [lb, "emu", "--machine", w["machine"], "--trace"] + w.get("extra", [])
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    with open(out, "wb") as f:
        p = proc.popen(cmd + [w["image"]], 1800, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for line in p.stderr:
            if line.startswith(b"pc="):
                f.write(line)
        p.wait()


def binary_trace(lb, w, bin_path, out):
    cmd = [lb, "emu", "--machine", w["machine"], "--trace-out", bin_path] + w.get("extra", [])
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    p = proc.run(cmd + [w["image"]], 1800)
    if b"unknown option" in p.stderr:
        return "no --trace-out: " + p.stderr.decode("latin-1").strip().splitlines()[0]
    with open(out, "wb") as f:
        r = proc.popen([lb, "trace", "render", bin_path, "--format", "text"], 1800, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
        for line in r.stdout:
            if line.startswith(b"pc="):
                f.write(line)
        r.wait()
        if r.returncode != 0:
            return "render failed: " + r.stderr.read().decode("latin-1").strip()[-200:]
    return None


def compare(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        i = 0
        while True:
            x, y = fa.readline(), fb.readline()
            if not x and not y:
                return None
            i += 1
            if x != y:
                return i, x.decode("latin-1").strip(), y.decode("latin-1").strip()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only")
    ap.add_argument("--keep", help="keep the binary traces here")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    same = diff = 0
    with tempfile.TemporaryDirectory() as d:
        for w in tracecheck.runs():
            if a.only and a.only not in w["name"]:
                continue
            if not os.path.exists(w["image"]):
                continue
            safe = w["name"].replace("/", "_")
            t, r = os.path.join(d, safe + ".txt"), os.path.join(d, safe + ".rendered")
            bin_path = os.path.join(a.keep or d, safe + ".lbt")
            text_trace(lb, w, t)
            err = binary_trace(lb, w, bin_path, r)
            if err:
                print(f"{w['name']:<40} {err}")
                if err.startswith("no --trace-out"):
                    return proc.SKIP
                diff += 1
                continue
            fd = compare(t, r)
            size = os.path.getsize(bin_path)
            n = sum(1 for _ in open(t, "rb"))
            if fd is None:
                same += 1
                print(f"{w['name']:<40} ok  {n:>8} insns  binary {size:>10} B  ({size / max(n, 1):.1f} B/insn)")
            else:
                diff += 1
                print(f"{w['name']:<40} DIFFERS at line {fd[0]}:\n    text     {fd[1]}\n    rendered {fd[2]}")
    print(f"{same} identical, {diff} differ (of {same + diff})")
    return 1 if diff else 0


if __name__ == "__main__":
    sys.exit(main())
