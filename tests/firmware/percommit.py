#!/usr/bin/env python3
"""The standing gate: every check that must pass, one line of result each.

  percommit.py --commit HEAD                build it (bench.py's cache) and check it
  percommit.py --ladybug zig-out/bin/ladybug
  percommit.py --ladybug L --quick          the per-commit tier (below)
  percommit.py --commit HEAD --out DIR      keep each check's full output in DIR
  percommit.py --ladybug L --only snapshot,reader
  percommit.py --ladybug L -j 1             one check at a time
  percommit.py --list                       what it runs, and what each needs

Two tiers. The full run (no --quick) is every check below and belongs at
each milestone boundary, and before a merge. --quick is the per-commit
tier: unit, trace, determinism, snapshot, the disassemblers and arch --
the unit tests, the trace against the reference, and every architecture
against QEMU -- in about 4 minutes on a Debug build (the full run is
16-18 at -j 12 on this 24-CPU machine with other builds beside it, 77
at -j 1). --quick also narrows the slow checks (the readers, fastmem,
jit and tracejoin to a representative subset of runs, instr without its
bench, python-harness to its API, irqfz to 40 seeds), which matters only
when one of them is named with --only.

The checks run side by side as jobs on a pool (-j N, by default half the
CPUs, or one per GB of MemAvailable if that is fewer). Each has its own
scratch directory, which is its working directory and its $TMPDIR, so
no two share a temporary file or an output. A check
that runs its own threads takes that many of the N slots, and each one
declares roughly how much memory it needs; a job starts only when its
slots are free and the memory left (--mem, by default 3/4 of what is
available when the gate starts) covers it, so the heavy ones do not all
land at once. The longest start first. A few checks are split into
jobs (arch, one per architecture; instr, four of its steps) and still
report one line. The report keeps the order below, each line printed as
soon as it and every line above it are in, and a check's verdict does
not depend on -j. Before the pool starts, the arch suites' test programs
are built, so no two jobs run one `make` together, and then the
reference traces are recorded (once per reference build and rebuild of
the test programs). --out DIR also gets jobs.txt: each job's seconds and
peak memory, which is where the checks' estimates (est=) come from.

The checks live in tests/firmware/gate/, a module per area (engine,
fuzz, tooling, io, arch, linux, esp: PLAN.md M31 ST-6), each with its
checks' --quick tier and narrowing and its entries in the list below.
They report by area, in that order. The reference binary for the trace
comparison is --ref-ladybug, by default the oldest build in bench.py's
cache; its traces are recorded once, next to it, as tracecheck.json.

Each check that ran ends its line with its seconds ([Ns]; a group's,
its jobs' total), the run ends by naming the slowest jobs, and --out's
jobs.txt has every job's.

The checks, by area, in report order (--list puts here each area's
entries, from its module's docstring):

A check skips by exiting 77 (SKIP) after saying why: a missing image,
tool or toolchain, or a feature the build has not got. Any other nonzero
exit is a failure -- exit 2 too, which is what argparse and `zig build`
give for errors of their own -- and so is a verdict line that counts no
cases ("0/0", "0 of 0"). A check split into jobs reports its worst: failed
over skipped over passed. A skip is a missing prerequisite, not a pass:
the exit code is 1 if any check failed *or skipped*, 0 otherwise;
--allow-skips makes skips exit 0 (a partial checkout, a check run on
purpose without its images). Names given to --only that no check or group
has are an error (exit 2).

The slow checks that need a fast binary run {fast}: a ReleaseFast build
of the same code as --ladybug, given as --fast-ladybug (--commit builds
ReleaseFast already, so there it is the build under test). Without one
they are skipped -- never run on the reference build, which would judge
another commit.
"""
from __future__ import annotations

import argparse
import dataclasses
import glob
import hashlib
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

# A check's exit code for "skipped": any other nonzero exit is a failure.
SKIP = 77

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(REPO, "tools")
CACHE = os.path.join(os.environ.get("TMPDIR", "/tmp"), "ladybug-bench")


sys.path.insert(0, HERE)
import gate  # noqa: E402
from gate import Check, C, TRACE, KERNEL  # noqa: E402,F401  (still percommit's names)

AREAS = gate.areas()
CHECKS = [c for _, m in AREAS for c in m.CHECKS]
QUICK_TIER = tuple(n for _, m in AREAS for n in m.QUICK_TIER)
QUICK = {k: v for _, m in AREAS for k, v in m.QUICK.items()}
SUMMARY = {k: v for _, m in AREAS for k, v in m.SUMMARY.items()}
ARCHES = gate.arch.ARCHES

# Seconds into the run after which a wide job that does not fit stops the
# ones behind it from starting: it would otherwise wait on narrow ones.
STARVE = 60

# How many of the slowest jobs the run ends by naming.
SLOWEST = 10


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
    next to that build so it is recorded once per reference, not per commit.
    Named by the build and the tree that runs it: builds installed side by
    side (--prefix DIR/bin) share that directory, and a gate run from
    another worktree records paths into its own tree."""
    key = hashlib.sha256(f"{os.path.realpath(ref)}\0{REPO}".encode()).hexdigest()[:12]
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(ref))), f"tracecheck-{key}.json")
    newest = os.path.getmtime(ref)
    built = set()
    try:   # ... and once per rebuild of the programs it runs
        sys.path.insert(0, HERE)
        import tracecheck
        ws = [w for w in tracecheck.runs() if os.path.exists(w["image"])]
        built = {w["name"] for w in ws}
        newest = max([newest] + [os.path.getmtime(w["image"]) for w in ws])
    except Exception:
        pass
    # ... and again when a run built now is not in it (a run added since,
    # or built after it was recorded): tracecheck.py fails a run the
    # record lacks rather than compare it with nothing.
    if os.path.exists(path) and os.path.getmtime(path) >= newest:
        try:
            have = set(json.load(open(path))["runs"])
        except (OSError, ValueError, KeyError):
            have = set()
        if built <= have:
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


def prebuild():
    """Each arch suite's `make`, once, before any job starts: arch-mips and
    arch-mipsel share a directory (as do the v8m pair, and arch-v7a with
    a-fastmem), and two makes of one tree at once can each see the other's
    half-written object. The jobs still run theirs, which are then no-ops.
    The firmware test programs too: run-c and run-lua each `make` them when
    tests/firmware/build is missing, and in a fresh tree they did it at once."""
    subprocess.run(["make", "-s", "-C", HERE], capture_output=True)
    sys.path.insert(0, os.path.join(HERE, "arch"))
    try:
        import run_arch
    except Exception as e:   # an older tree, or a missing oracle module
        print(f"percommit: arch suites not prebuilt ({type(e).__name__}: {e})")
        return
    seen = set()
    for a in run_arch.ARCHES.values():
        d = os.path.normpath(os.path.join(run_arch.HERE, a["dir"]))
        key = (d, tuple(a["make"]))
        if key not in seen:
            seen.add(key)
            subprocess.run(a["make"], cwd=d, capture_output=True)


# A verdict line that counts nothing: "0/0 ...", "0 of 0 ...".
NOTHING = re.compile(r"(?<![\d/])0 ?(/|of) ?0\b")


def verdict(name, r) -> tuple:
    """One job's (line, "pass" | "fail" | "skip"). Skipped only when it
    said so with SKIP; a pass that ran no cases is a failure."""
    if r.rc == SKIP:
        return (r.text.strip().splitlines() or [f"exit {SKIP}"])[-1], "skip"
    line, ok = summarise(name, r.text, r.rc)   # an area's SUMMARY reads the exit code itself
    if ok and NOTHING.search(line):
        return line + " (no cases ran)", "fail"
    return line, "pass" if ok else "fail"


def summarise(name, out, rc):
    """The last line that looks like a verdict, and whether it reads as a
    pass -- or, for a check whose area says how to read it, that."""
    if name in SUMMARY:
        return SUMMARY[name](out, rc)
    lines = [l for l in out.splitlines() if l.strip()]
    return (lines[-1] if lines else "(no output)"), rc == 0


@dataclasses.dataclass
class Result:
    text: str
    rc: int
    secs: float
    maxrss_gb: float


def run_job(argv, scratch, env, cwd, procs, lock) -> Result:
    """One check in its scratch directory; stdout then stderr, as the serial
    gate read them. Its own session, so an interrupt takes its children."""
    t = time.time()
    with open(os.path.join(scratch, ".stdout"), "w+b") as so, \
            open(os.path.join(scratch, ".stderr"), "w+b") as se:
        try:
            p = subprocess.Popen(argv, stdout=so, stderr=se, stdin=subprocess.DEVNULL, env=env, cwd=cwd,
                                 start_new_session=True)
        except OSError as e:
            return Result(f"{argv[0]}: {e}", 2, 0.0, 0.0)
        with lock:
            procs.add(p)
        _, status, ru = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
        with lock:
            procs.discard(p)
        so.seek(0)
        se.seek(0)
        text = (so.read() + se.read()).decode("utf-8", errors="replace")
    return Result(text, p.returncode, time.time() - t, ru.ru_maxrss / (1 << 20))


# Memory a job slot is budgeted by default: most checks peak well under it,
# and --mem keeps the few big ones (CHECKS' mem=) from landing together.
JOB_GB = 1.0


def default_jobs(avail) -> int:
    """Half the CPUs, but no more slots than MemAvailable has JOB_GBs: on a
    machine whose memory something else holds, the gate runs narrower
    rather than into swap."""
    n = max(1, (os.cpu_count() or 2) // 2)
    return max(1, min(n, int(avail / JOB_GB))) if avail else n


def mem_available_gb() -> float | None:
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) / (1 << 20)
    except OSError:
        pass
    return None


def listing() -> str:
    """--list: this docstring with each area's entries in place."""
    head, tail = __doc__.split("A check skips", 1)
    body = "\n\n".join(f"  -- {name} (gate/{name}.py)\n\n" + gate.entries(m) for name, m in AREAS)
    return head + body + "\n\nA check skips" + tail


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--commit")
    g.add_argument("--ladybug")
    ap.add_argument("--ref-ladybug", help="the build whose traces are the reference")
    ap.add_argument("--fast-ladybug",
                    help="a ReleaseFast build of the code under test, for the slow checks ({fast});"
                         " the default with --commit is the build itself")
    ap.add_argument("--allow-skips", action="store_true",
                    help="exit 0 when checks skipped but none failed (by default a skip fails the run)")
    ap.add_argument("--out", help="keep each check's full output in this directory")
    ap.add_argument("--only", help="a comma-separated subset of the check names")
    ap.add_argument("--quick", action="store_true",
                    help="the per-commit tier (unit, trace, determinism, snapshot, the disassemblers,"
                         " arch), with the slow checks narrowed if --only names them")
    ap.add_argument("-j", "--jobs", type=int,
                    help="checks side by side, in CPU slots (default: half the CPUs, and no more"
                         f" than one per {JOB_GB:g} GB of MemAvailable)")
    ap.add_argument("--mem", type=float,
                    help="GB the jobs together may plan to use (default: 3/4 of MemAvailable)")
    ap.add_argument("--scratch", help="where the jobs' scratch directories go (default: a new"
                                      " directory under tests/firmware/.cache, removed afterwards)")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    if a.list:
        print(listing())
        return 0
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug) if a.ladybug else build(a.commit or "HEAD")
    src = REPO if a.ladybug else os.path.dirname(os.path.dirname(os.path.dirname(lb)))
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    want = a.only.split(",") if a.only else list(QUICK_TIER) if a.quick else None
    if a.only:
        known = {c.name for c in CHECKS} | {c.group for c in CHECKS if c.group}
        unknown = [n for n in want if n not in known]
        if unknown:
            ap.error(f"--only: no check or group named {', '.join(unknown)} (--list has them)")
    fast = os.path.abspath(a.fast_ladybug) if a.fast_ladybug else None if a.ladybug else lb
    avail = mem_available_gb()
    slots = max(1, a.jobs if a.jobs else default_jobs(avail))
    mem = a.mem if a.mem else max(4.0, 0.75 * avail) if avail else 1e9
    ref = os.path.abspath(a.ref_ladybug) if a.ref_ladybug else reference(lb)
    print(f"percommit: {lb}" + (f"\n  reference: {ref}" if ref else "\n  reference: none (trace checks skipped)"))

    # Report lines in order: a check is one line, a group (arch) one line for
    # all its jobs. `lines[key]` is filled as results come in.
    order, jobs, members = [], [], {}
    lines: dict[str, list] = {}
    bad = skipped = 0

    def selected(c):
        return not want or c.name in want or (c.group and c.group in want)

    for c in CHECKS:
        if not selected(c):
            continue
        key = c.group or c.name
        if key not in members:
            order.append(key)
            members[key] = []
        members[key].append(c)
        if c.script and not os.path.exists(c.cmd[0]):
            lines[key] = [f"{c.name:<12} skipped (no {os.path.relpath(c.cmd[0], REPO)})"]
            skipped += 1
            continue
        if not c.script and not shutil.which(c.cmd[0]):
            lines[key] = [f"{c.name:<12} skipped (no {c.cmd[0]})"]
            skipped += 1
            continue
        if "{ref}" in c.cmd and not ref:
            lines[key] = [f"{c.name:<12} skipped (no reference build)"]
            skipped += 1
            continue
        if "{fast}" in c.cmd and not fast:
            lines[key] = [f"{c.name:<12} skipped (no --fast-ladybug: a ReleaseFast build of this code)"]
            skipped += 1
            continue
        if a.quick and c.name in QUICK and QUICK[c.name] is None:
            continue
        jobs.append(c)

    # The arch suites are built before the reference traces are recorded:
    # tracecheck.py runs their programs too, and a reference recorded on a
    # program `make` then rebuilds would disagree with every later run.
    if any(c.group == "arch" or c.name in ("a-fastmem", "run-c", "run-lua") or "{ref}" in c.cmd
           or "{fast}" in c.cmd for c in jobs):
        prebuild()
    ref_json = reference_record(ref) if ref and any("{ref}" in c.cmd for c in jobs) else None
    for c in jobs[:]:
        if "{ref}" in c.cmd and not ref_json:
            lines[c.name] = [f"{c.name:<12} skipped (no reference build)"]
            skipped += 1
            jobs.remove(c)

    root = os.path.abspath(a.scratch) if a.scratch else None
    if root:
        os.makedirs(root, exist_ok=True)
    else:
        os.makedirs(os.path.join(HERE, ".cache"), exist_ok=True)
        root = tempfile.mkdtemp(prefix="percommit-", dir=os.path.join(HERE, ".cache"))
    results: dict[str, Result] = {}
    done: queue.Queue = queue.Queue()
    procs: set = set()
    lock = threading.Lock()
    started: dict[str, float] = {}

    def start(c):
        started[c.name] = time.time()
        scratch = os.path.join(root, c.name)
        os.makedirs(os.path.join(scratch, "tmp"), exist_ok=True)
        fmt = dict(lb=lb, ref=ref or "", fast=fast or "", json=ref_json or "", scratch=scratch, src=src)
        full = [x.format(**fmt) for x in c.cmd]
        full = ([sys.executable] + full) if c.script else full
        if a.quick:
            full += QUICK.get(c.name) or []
        env = dict(os.environ, TMPDIR=os.path.join(scratch, "tmp"), PYTHONDONTWRITEBYTECODE="1")
        cwd = src if c.name == "unit" else scratch

        def go():
            try:
                r = run_job(full, scratch, env, cwd, procs, lock)
            except Exception as e:   # never leave the pool waiting
                r = Result(f"percommit: {type(e).__name__}: {e}", 1, 0.0, 0.0)
            done.put((c, r))
        threading.Thread(target=go, daemon=True).start()

    def report(key) -> list | None:
        """The finished line(s) for one report entry, or None while a job of
        it is still running."""
        if key in lines:
            return lines[key]
        cs = [c for c in members[key] if c in jobs]
        if any(c.name not in results for c in cs):
            return None
        nonlocal bad, skipped
        if key == "arch":
            out, worst = [], "pass"
            for c in cs:
                r = results[c.name]
                m = re.search(r"(\d+)/(\d+) arch tests match", r.text)
                if r.rc == SKIP:
                    out.append(f"{c.name[5:]} skipped")
                    worst = "fail" if worst == "fail" else "skip"
                    continue
                ok = r.rc == 0 and m and m.group(1) == m.group(2) and int(m.group(2)) > 0
                out.append(f"{c.name[5:]} {m.group(0).split(' ')[0] if m else 'FAIL'}"
                           + ("" if ok or not m else " FAIL"))
                worst = worst if ok else "fail"
            bad += worst == "fail"
            skipped += worst == "skip"
            return [f"{'arch':<12} " + ", ".join(out) + f"  [{sum(results[x.name].secs for x in cs):.0f}s]"]
        c = cs[0]
        # A check split into jobs (io, instr): its worst job speaks for it,
        # failed over skipped over passed; the first job's line otherwise.
        verdicts = [(x, results[x.name], verdict(x.name, results[x.name])) for x in cs]
        worst = next((v for v in verdicts if v[2][1] == "fail"), None) or \
            next((v for v in verdicts if v[2][1] == "skip"), None) or verdicts[0]
        secs = sum(v[1].secs for v in verdicts)
        x, r, (line, how) = worst
        who = f"{x.name}: " if len(cs) > 1 and x is not cs[0] else ""
        if how == "skip":
            skipped += 1
            return [f"{c.name:<12} skipped ({who}{line[:90]})  [{secs:.0f}s]"]
        bad += how == "fail"
        return [f"{c.name:<12} {'' if how == 'pass' else 'FAIL '}{who}{line[:140]}  [{secs:.0f}s]"]

    printed = 0

    def flush():
        nonlocal printed
        while printed < len(order):
            got = report(order[printed])
            if got is None:
                return
            lines[order[printed]] = got
            for l in got:
                print(l)
            printed += 1

    # Longest first; one at a time, in report order, so each line comes as
    # soon as its check is done.
    pending = sorted(jobs, key=lambda c: -c.est) if slots > 1 else list(jobs)
    running: dict[str, Check] = {}
    t0 = time.time()
    try:
        flush()
        while pending or running:
            used = sum(min(c.cpu, slots) for c in running.values())
            planned = sum(c.mem for c in running.values())
            for c in list(pending):
                if used + min(c.cpu, slots) <= slots and (planned + c.mem <= mem or not running):
                    pending.remove(c)
                    running[c.name] = c
                    used += min(c.cpu, slots)
                    planned += c.mem
                    start(c)
                elif c.cpu > 1 and used + min(c.cpu, slots) > slots and time.time() - t0 > STARVE:
                    # A wide job the narrow ones have overtaken for a while
                    # keeps the slots that come free, or it never runs.
                    break
            c, r = done.get()
            del running[c.name]
            results[c.name] = r
            if a.out:
                open(os.path.join(a.out, c.name + ".txt"), "w").write(r.text)
            flush()
    except KeyboardInterrupt:
        with lock:
            for p in procs:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass
        raise
    finally:
        if a.out and results:
            with open(os.path.join(a.out, "jobs.txt"), "w") as f:
                f.write(f"# -j {slots}, --mem {mem:.0f} GB, wall {time.time() - t0:.0f}s\n")
                for name, r in sorted(results.items(), key=lambda kv: -kv[1].secs):
                    f.write(f"{name:<16} {r.secs:7.0f}s  from {started[name] - t0:5.0f}s"
                            f"  maxrss {r.maxrss_gb:5.2f} GB  rc {r.rc}\n")
        if not a.scratch:
            shutil.rmtree(root, ignore_errors=True)
        for d in (HERE, os.path.join(HERE, "arch"), os.path.join(HERE, "gate"), TOOLS):
            subprocess.run(["rm", "-rf", os.path.join(d, "__pycache__")])
    # run.py used to leave each case's `ladybug.trace` in .cache/work (about
    # 1.1 GB for the whole set); the gate now gives it a scratch directory,
    # but a work directory from an older run is still dead weight. The oracle
    # traces beside it (.cache/<case>-<oracle>-...) are kept: they cost a
    # QEMU run to rebuild.
    work = os.path.join(HERE, ".cache", "work")
    if os.path.isdir(work):
        subprocess.run(["rm", "-rf", work])
    if results:
        # What slows the gate: the longest jobs (a split check's apart).
        slow = sorted(results.items(), key=lambda kv: -kv[1].secs)[:SLOWEST]
        print(f"percommit: slowest of {len(results)} jobs (wall {time.time() - t0:.0f}s): "
              + ", ".join(f"{name} {r.secs:.0f}s" for name, r in slow))
    print(f"percommit: {bad} failed, {skipped} skipped"
          + (" (a skip fails the run: --allow-skips to accept them)" if skipped and not bad
             and not a.allow_skips else ""))
    return 1 if bad or (skipped and not a.allow_skips) else 0


if __name__ == "__main__":
    sys.exit(main())
