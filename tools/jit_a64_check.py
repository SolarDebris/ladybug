#!/usr/bin/env python3
"""The AArch64 JIT, under qemu-user: every run of the trace corpus on an
aarch64-linux build of ladybug, against the x86-64 builds.

  jit_a64_check.py X86_LADYBUG --src SRC --work DIR [--compare REF.json]
                   [--a64-ladybug BIN] [--only substr,substr] [--jobs N]

The JIT has a second emitter for AArch64 hosts (src/ir/jit_a64.zig, PLAN.md
M32 SP-6 item 2). No arm64 machine runs the gate, so this builds ladybug
for aarch64-linux-gnu (as tools/release.py does) and runs it under
`qemu-aarch64 -L SYSROOT`, an arm64 glibc (firmware/build_a64_sysroot.sh
makes one in firmware/images/a64-sysroot; LADYBUG_A64_SYSROOT names
another). The C test plugins are built for aarch64 too (`zig cc`), and the
machine files that name them mirrored to name those.

Per run:
  trace     `--trace`, with --jit (the default) and --no-jit, each
            against the reference build's record (--compare, the gate's
            {json}): the trace, console and stop identical. A traced run
            retires every instruction exactly and never enters machine
            code, so both are the aarch64 build's interpreter: the JIT is
            the state runs' to show
  state     jitcheck.py's settings -- default (--jit) and eager (--jit
            --opt-after 1 --jit-after 1) -- with the JIT and without, on
            the aarch64 build, and with the JIT on X86_LADYBUG: the state
            hash, the stop and the console all one
And the eager runs must have compiled blocks, and (the whole corpus)
chained, patched jumps and run through them (`--engine-stats`), so a
build that never reached its machine code, or always fell back from a
patched site, cannot pass. A run not built, or an --only that matches
none, is a failure.

qemu-user's timings say nothing of the backend's speed: that is measured
only on arm64 hardware.

Exit 0 if every run matches, 1 otherwise, 77 (skipped) if qemu-aarch64 or
the sysroot is missing -- a missing prerequisite, not a pass.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))
sys.path.insert(0, HERE)

import proc  # noqa: E402
import tracecheck  # noqa: E402
from jitcheck import SETTINGS  # noqa: E402

TARGET = "aarch64-linux-gnu.2.28"   # tools/release.py's linux-aarch64
PLUGINS = ("cmsdk_uart", "stm32", "nrf")


def sysroot() -> str:
    return os.environ.get("LADYBUG_A64_SYSROOT") or os.path.join(REPO, "firmware", "images", "a64-sysroot")


def build(src: str, work: str) -> str:
    """ladybug for aarch64-linux, ReleaseSafe (Debug under qemu-user is too
    slow for the corpus; the safety checks stay)."""
    prefix = os.path.join(work, "a64")
    r = proc.run(["zig", "build", f"-Dtarget={TARGET}", "-Doptimize=ReleaseSafe", "--prefix", prefix,
                  "--cache-dir", os.path.join(work, "zig-cache")], 3000, cwd=src)
    if r.returncode != 0:
        print(r.stdout.decode(errors="replace")[-2000:] + r.stderr.decode(errors="replace")[-4000:])
        raise SystemExit("jit_a64_check: the aarch64 build failed")
    return os.path.join(prefix, "bin", "ladybug")


def plugins(src: str, work: str) -> str:
    out = os.path.join(work, "plugins", "build")
    os.makedirs(out, exist_ok=True)
    for p in PLUGINS:
        r = proc.run(["zig", "cc", "-target", TARGET, "-O2", "-g", "-shared", "-fPIC", "-std=c11",
                      "-fvisibility=hidden", "-I", os.path.join(src, "include"), "-o",
                      os.path.join(out, f"liblbt_{p}.so"),
                      os.path.join(REPO, "tests", "firmware", "plugins", f"{p}.c")], 600)
        if r.returncode != 0:
            print(r.stderr.decode(errors="replace")[-3000:])
            raise SystemExit(f"jit_a64_check: the aarch64 {p} plugin did not build")
    return out


def mirror(machine: str, work: str, plugdir: str, cache: dict) -> str:
    """`machine`, or a copy naming the aarch64 C plugins (every relative
    plugin path made absolute)."""
    if machine in cache:
        return cache[machine]
    text = open(machine).read()
    if ".so" not in text:
        cache[machine] = machine
        return machine
    d = json.loads(text)
    base = os.path.dirname(os.path.abspath(machine))
    for p in d.get("peripherals", []):
        f = p.get("plugin")
        if not f:
            continue
        if f.endswith(".so"):
            p["plugin"] = os.path.join(plugdir, os.path.basename(f))
        elif not os.path.isabs(f):
            p["plugin"] = os.path.normpath(os.path.join(base, f))
    mdir = os.path.join(work, "machines")
    os.makedirs(mdir, exist_ok=True)
    out = os.path.join(mdir, os.path.basename(machine))
    with open(out, "w") as f:
        json.dump(d, f)
    cache[machine] = out
    return out


def state(cmd: list, timeout: int):
    p = subprocess.run(proc.timed(cmd, timeout), capture_output=True, text=True, errors="replace")
    err = p.stderr.splitlines()
    st = next((l for l in err if l.startswith("state:")), "(no state line)")
    stop = next((l for l in reversed(err) if l.startswith("stop:")), "")
    stats = "\n".join(l for l in err if l.startswith("jit:"))
    return (st, stop, p.stdout), stats


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("ladybug", help="the x86-64 build of the same code")
    ap.add_argument("--src", default=REPO, help="the source tree to build for aarch64")
    ap.add_argument("--work", required=True, help="a directory for the build, plugins and machine files")
    ap.add_argument("--compare", help="the reference build's traces (tracecheck.py --record)")
    ap.add_argument("--a64-ladybug", help="an aarch64 build to use instead of building one")
    ap.add_argument("--only", help="a comma-separated list of substrings of run names")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)

    qemu = shutil.which("qemu-aarch64")
    root = sysroot()
    if not qemu:
        return proc.skip("jit_a64_check: no qemu-aarch64 on PATH (qemu-user): a missing prerequisite")
    if not os.path.exists(os.path.join(root, "lib", "ld-linux-aarch64.so.1")):
        return proc.skip(f"jit_a64_check: no arm64 sysroot at {root} (firmware/build_a64_sysroot.sh "
                         "makes it): a missing prerequisite")
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    x86 = os.path.abspath(a.ladybug)
    lb = os.path.abspath(a.a64_ladybug) if a.a64_ladybug else build(os.path.abspath(a.src), work)
    plugdir = plugins(os.path.abspath(a.src), work)
    a64 = [qemu, "-L", root, lb]

    runs = tracecheck.runs()
    missing = [w["name"] for w in runs if not os.path.exists(w["image"])]
    if a.only:
        parts = [p for p in a.only.split(",") if p]
        runs = [r for r in runs if any(p in r["name"] for p in parts)]
        missing = [m for m in missing if any(p in m for p in parts)]
    # A run whose image is not built is a failure, as in jitcheck, not a
    # smaller corpus; and a check that ran nothing has shown nothing (M32
    # SP-6 proofreading).
    if missing:
        print(f"jit_a64_check: {len(missing)} run(s) not built, e.g. {missing[0]} "
              "(AGENTS.md's prerequisites)")
        return 1
    if not runs:
        print(f"jit_a64_check: no run matches --only {a.only!r}")
        return 1
    base = json.load(open(a.compare))["runs"] if a.compare else None
    machines: dict = {}
    for w in runs:
        w["a64machine"] = mirror(w["machine"], work, plugdir, machines)

    def emu(w, machine):
        cmd = ["emu", "--machine", machine, "--state-hash"]
        if w.get("max_insns"):
            cmd += ["--max-insns", str(w["max_insns"])]
        return cmd

    def check(w):
        bad, stats = [], []
        if base is not None:
            for flags in ([], ["--no-jit"]):
                cmd = [qemu, "-L", root, lb, "emu", "--machine", w["a64machine"], "--trace"] + flags \
                    + w.get("extra", []) + (["--max-insns", str(w["max_insns"])] if w["max_insns"] else []) \
                    + [w["image"]]
                r = trace_one(cmd, a.timeout)
                b = base.get(w["name"])
                if b is None:
                    bad.append(f"trace{' --no-jit' if flags else ''}: not in the reference record")
                elif r != b:
                    what = [k for k in ("trace", "console", "stop") if r[k] != b[k]]
                    bad.append(f"trace{' --no-jit' if flags else ''} differs in {', '.join(what)}: "
                               f"insns {b['insns']} -> {r['insns']}; stop {b['stop']!r} -> {r['stop']!r}")
        for label, flags in SETTINGS:
            tail = w.get("extra", []) + flags
            ref, _ = state([x86] + emu(w, w["machine"]) + tail + [w["image"]], a.timeout)
            on, st = state(a64 + emu(w, w["a64machine"]) + tail + ["--engine-stats", w["image"]], a.timeout)
            off, _ = state(a64 + emu(w, w["a64machine"]) + tail + ["--no-jit", w["image"]], a.timeout)
            if label == "eager":
                stats.append(st)
            if ref[0] == "(no state line)":
                bad.append(f"state ({label}): the x86-64 run has no state line ({ref[1]!r})")
            for side, got in (("aarch64 jit", on), ("aarch64 no-jit", off)):
                if got != ref:
                    bad.append(f"state ({label}) {side}: {got[0]}  {got[1]}  vs x86-64 {ref[0]}  {ref[1]}"
                               + ("" if got[2] == ref[2] else
                                  f"; console {len(got[2])} vs {len(ref[2])} bytes"))
        return w["name"], bad, stats

    same, differ, compiled, chained, patched, taken = 0, 0, 0, 0, 0, 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as ex:
        for name, bad, stats in ex.map(check, runs):
            for s in stats:
                m = re.search(r"jit: (\d+) block\(s\) compiled.*?(\d+) chained block run", s)
                if m:
                    compiled += int(m.group(1))
                    chained += int(m.group(2))
                m = re.search(r"(\d+) jump\(s\) patched, (\d+) chained block run", s)
                if m:
                    patched += int(m.group(1))
                    taken += int(m.group(2))
            if bad:
                differ += 1
                print(f"DIFFER {name}")
                for b in bad:
                    print(f"   {b}")
            else:
                same += 1
    print(f"aarch64 machine code (eager runs): {compiled} block(s) compiled, {chained} chained block run(s), "
          f"{patched} jump(s) patched, {taken} run(s) through a patched jump")
    # The whole corpus chains and patches (MIPS, RISC-V, A-profile ARM), and
    # takes the patched jumps -- the data-only gate, literal target and `br`
    # (`taken`; `patched` counts only the links written); a part of it
    # (--only) may not.
    if compiled == 0 or (not a.only and (chained == 0 or patched == 0 or taken == 0)):
        print("jit_a64_check: the aarch64 build compiled, chained, patched or took a patched jump "
              "nowhere -- its JIT never ran that path")
        differ += 1
    print(f"{same} identical, {differ} differ (of {len(runs)} runs; aarch64 under qemu-user against x86-64)")
    return 1 if differ else 0


def trace_one(cmd, timeout):
    """tracecheck.run_one's record of one traced run, for a command made here."""
    import hashlib
    th, n = hashlib.sha256(), 0

    def traced(line):
        nonlocal n
        th.update(line)
        n += 1

    _, console, other = proc.split_trace(cmd, timeout, traced)
    stop = next((l for l in reversed(other) if l.startswith("stop:")), other[-1] if other else "")
    return dict(trace=th.hexdigest(), insns=n, console=hashlib.sha256(console).hexdigest(), stop=stop)


if __name__ == "__main__":
    sys.exit(main())
