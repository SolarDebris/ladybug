#!/usr/bin/env python3
"""The standing per-commit gate: every check that must pass on every commit,
one line of result each.

  percommit.py --commit HEAD                build it (bench.py's cache) and check it
  percommit.py --ladybug zig-out/bin/ladybug
  percommit.py --commit HEAD --out DIR      keep each check's full output in DIR
  percommit.py --ladybug L --only snapshot,reader
  percommit.py --list                       what it runs, and what each needs

The checks, in the order they run (every one is in-tree; the reference
binary for the trace comparison is --ref-ladybug, by default the oldest
build in bench.py's cache; its traces are recorded once, next to it, as
tracecheck.json):

  trace          tracecheck.py: all 71 runs' traces against a reference
  trace-opt1     ... with --opt-after 1 (optimise every block at once)
  trace-defer    ... with --defer (deferred global writes)
  determinism    tracecheck.py --determinism: the same run twice, bit for bit
  optcheck       tools/optcheck.py: optimised == interpreted, 4 budgets
  fastmem        fastmem_check.py: the fast memory path changes no MMIO or hook
  snapshot       snapshot_check.py: snapshot and restore == the whole run
  snapfile       snapfile_reader_check.py: the file, read from its doc alone
  reader         trace_reader_check.py: the binary trace, from its doc alone
  render         trace_render_check.py: trace render == emu --trace
  snaptree       tools/snaptree_check.py: the in-memory snapshot tree
  revcheck       tools/revcheck.py: reverse execution against a forward run
  instr          instr_check.py: the Lua hooks, --coverage (through
                 drcov_check.py) and --profile on GRBL
  run-c, run-lua run.py: the firmware tests, C and Lua plugins
  arch           arch/run_arch.py --trace: every ARM profile against QEMU

A check whose feature the build does not have (exit 2, or a tool that is
not in the tree yet) is reported as "skipped", not as a failure. The exit
code is 1 if any check failed, 0 otherwise.
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(REPO, "tools")
CACHE = os.path.join(os.environ.get("TMPDIR", "/tmp"), "ladybug-bench")

# name -> (script, args; {lb} is the build, {ref} the reference build), summary
# line pattern. A check not in the tree yet is skipped.
CHECKS = [
    ("trace", [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--compare", "{json}",
               "--ref-ladybug", "{ref}"]),
    ("trace-opt1", [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--compare", "{json}",
                    "--ref-ladybug", "{ref}", "--flags=--opt-after 1"]),
    ("trace-defer", [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--compare", "{json}",
                     "--ref-ladybug", "{ref}", "--flags=--defer"]),
    ("determinism", [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--determinism", "--repeat", "5"]),
    ("optcheck", [f"{TOOLS}/optcheck.py", "{lb}"]),
    ("fastmem", [f"{HERE}/fastmem_check.py", "--ladybug", "{lb}"]),
    ("snapshot", [f"{HERE}/snapshot_check.py", "--ladybug", "{lb}"]),
    ("snapfile", [f"{HERE}/snapfile_reader_check.py", "--ladybug", "{lb}"]),
    ("reader", [f"{HERE}/trace_reader_check.py", "--ladybug", "{lb}"]),
    ("render", [f"{HERE}/trace_render_check.py", "--ladybug", "{lb}"]),
    ("snaptree", [f"{TOOLS}/snaptree_check.py", "{lb}"]),
    ("revcheck", [f"{TOOLS}/revcheck.py", "{lb}"]),
    ("instr", [f"{HERE}/instr_check.py", "--ladybug", "{lb}"]),
    ("run-c", [f"{HERE}/run.py", "--no-build", "--ladybug", "{lb}"]),
    ("run-lua", [f"{HERE}/run.py", "--no-build", "--ladybug", "{lb}", "--lua"]),
]
# run.py's pass count at the time this gate was written: fewer means a
# regression, more means the floor should be raised.
RUN_PASS_FLOOR = 60
ARCHES = ("v6m", "dspvfp", "v8m", "v8m23", "v81m", "a32")


def build(commit) -> str:
    """Build a commit through bench.py (its cache, ReleaseFast) and return it."""
    r = subprocess.run([sys.executable, os.path.join(HERE, "bench.py"), "--commit", commit,
                        "--runs", "1", "--only", "t_alu"], capture_output=True, text=True)
    m = re.search(r"^builds: (\S+)", r.stdout, re.M)
    if not m:
        sys.exit(f"percommit: bench.py did not build {commit}:\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    lb = os.path.join(CACHE, m.group(1), "zig-out", "bin", "ladybug")
    if not os.path.exists(lb):
        sys.exit(f"percommit: {lb} is missing after a build of {commit}")
    return lb


def reference_record(ref) -> str | None:
    """The reference build's traces as tracecheck.py --record writes them, kept
    next to that build so it is recorded once per reference, not per commit."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(ref))), "tracecheck.json")
    if os.path.exists(path) and os.path.getmtime(path) >= os.path.getmtime(ref):
        return path
    r = subprocess.run([sys.executable, os.path.join(HERE, "tracecheck.py"),
                        "--ladybug", ref, "--record", path], capture_output=True, text=True)
    if not os.path.exists(path):
        print(f"percommit: could not record the reference traces: {(r.stdout + r.stderr)[-300:]}")
        return None
    return path


def reference(exclude) -> str | None:
    cands = sorted(glob.glob(os.path.join(CACHE, "*", "zig-out", "bin", "ladybug")),
                   key=os.path.getmtime)
    return next((c for c in cands if os.path.realpath(c) != os.path.realpath(exclude)), None)


def summarise(name, out, rc):
    """The last line that looks like a verdict, and whether it reads as a pass."""
    lines = [l for l in out.splitlines() if l.strip()]
    if name.startswith("run-"):
        # run.py exits 1 unless every test is a "pass", and a few are
        # permanently "unverified" (no oracle for them); the gate's rule is
        # that nothing regressed: no fail/mismatch/error, and the pass count
        # is at least what it was when this gate was written.
        s = next((l for l in reversed(lines) if l.startswith("summary:")), lines[-1] if lines else "")
        n = int((re.search(r"pass=(\d+)", s) or re.match("0", "0")).group(1) or 0)
        ok = n >= RUN_PASS_FLOOR and not re.search(r"\b(fail|mismatch|error|differ)\w*=", s)
        return s, ok
    if name == "determinism":
        n, bad = sum("deterministic" in l for l in lines), sum("NONDET" in l for l in lines)
        return f"{n} deterministic, {bad} not", rc == 0 and not bad
    if name == "snapshot":
        keep = [l for l in lines if re.match(r"^(runs|refuse|diff):", l)]
        return " ".join(keep), rc == 0
    return (lines[-1] if lines else "(no output)"), rc == 0


def run(cmd, out_path):
    t = time.time()
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    text = p.stdout + p.stderr
    if out_path:
        open(out_path, "w").write(text)
    return text, p.returncode, time.time() - t


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--commit")
    g.add_argument("--ladybug")
    ap.add_argument("--ref-ladybug", help="the build whose traces are the reference")
    ap.add_argument("--out", help="keep each check's full output in this directory")
    ap.add_argument("--only", help="a comma-separated subset of the check names")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    if a.list:
        print(__doc__)
        return 0
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug) if a.ladybug else build(a.commit or "HEAD")
    ref = a.ref_ladybug or reference(lb)
    ref_json = reference_record(ref) if ref else None
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    want = a.only.split(",") if a.only else None
    print(f"percommit: {lb}" + (f"\n  reference: {ref}" if ref else "\n  reference: none (trace checks skipped)"))
    bad = skipped = 0
    for name, cmd in CHECKS:
        if want and name not in want:
            continue
        if not os.path.exists(cmd[0]):
            print(f"{name:<12} skipped (no {os.path.relpath(cmd[0], REPO)})")
            skipped += 1
            continue
        if "{ref}" in cmd and not (ref and ref_json):
            print(f"{name:<12} skipped (no reference build)")
            skipped += 1
            continue
        full = [sys.executable] + [x.format(lb=lb, ref=ref or "", json=ref_json or "") for x in cmd]
        text, rc, secs = run(full, os.path.join(a.out, name + ".txt") if a.out else None)
        if rc == 2:
            print(f"{name:<12} skipped ({(text.strip().splitlines() or ['exit 2'])[-1][:90]})")
            skipped += 1
            continue
        line, ok = summarise(name, text, rc)
        bad += not ok
        print(f"{name:<12} {'' if ok else 'FAIL '}{line[:140]}  [{secs:.0f}s]")
    if not want or "arch" in want:
        out = []
        for arch in ARCHES:
            text, rc, _ = run([sys.executable, os.path.join(HERE, "arch", "run_arch.py"), "--arch", arch,
                               "--trace", "--ladybug", lb, "--max-insns", "300000"],
                              os.path.join(a.out, f"arch-{arch}.txt") if a.out else None)
            m = re.search(r"(\d+)/(\d+) arch tests match", text)
            out.append(f"{arch} {m.group(0).split(' ')[0] if m else 'FAIL'}")
            bad += rc != 0 or not m or m.group(1) != m.group(2)
        print(f"{'arch':<12} " + ", ".join(out))
    for d in (HERE, os.path.join(HERE, "arch"), TOOLS):
        subprocess.run(["rm", "-rf", os.path.join(d, "__pycache__")])
    print(f"percommit: {bad} failed, {skipped} skipped")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
