#!/usr/bin/env python3
"""ladybug performance benchmark: MIPS and wall time for a fixed set of workloads.

  bench.py --commit HEAD            build that commit (ReleaseFast) and time it
  bench.py --ladybug PATH           time an existing binary
  bench.py ... --runs 5 --qemu      5 runs each, plus QEMU's wall time where the
                                    workload has a QEMU board
  bench.py ... --json out.json      also write the results as JSON
  bench.py ... --compare base.json  print the ratio to an earlier --json result
  bench.py ... --only loop,upy-c    a subset (names below)

A commit is exported with `git archive` into --cache (default
$TMPDIR/ladybug-bench/<sha>), deps/ copied from the working tree, and built
with `zig build -Doptimize=ReleaseFast`; the C plugins in
tests/firmware/plugins are rebuilt against that commit's include/ before its
runs. The workloads themselves (firmware, machine files, Lua models) always
come from the working tree, so every commit runs the same thing.

Instruction counts: a workload either runs to a fixed --max-insns (count =
that), or to its own end (WFI after DONE) and its count is taken once from
`ladybug emu --trace` (loop: from two short builds, count(N) = a*N + b, which
is exact because the loop is straight-line code). Every run's console output
is checked for the workload's marker, so a wrong-result run is reported, not
timed. MIPS = instructions / median wall time. QEMU (plain TCG, no tracing)
is timed from launch to its console showing the same marker, so it includes
QEMU's start-up, as ladybug's time includes its own.

Workloads:
  loop        tight ALU/load-store loop, Cortex-M3, mps2-an385 (~200M insns)
  t_alu       tests/firmware t_alu, mps2-an385 (runs to DONE)
  t_vfp       arch/dspvfp t_vfp, stm32f4-fpu (runs to DONE)
  upy-c       MicroPython micro:bit, C plugins, 100M insns
  upy-lua     MicroPython micro:bit, Lua plugins, 100M insns
  cnc         P2IM CNC (GRBL) boot to its "Grbl 0.8c ['$' for help]" prompt
  cnc-long    P2IM CNC, 50M insns (steady state after the prompt)
  a32-alu     arch/a32 t_alu (ARMv5TE), versatilepb, 250k insns (DONE by ~200k;
              the A32 runtime idles in a loop rather than stopping)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
IMAGES = os.path.join(REPO, "firmware", "images")
BENCH_BUILD = os.path.join(HERE, "bench", "build")
LOOP_ITERS = 100000   # ~ 200M instructions

CC = ["clang", "--target=thumbv7m-none-eabi", "-mcpu=cortex-m3", "-mthumb", "-mfloat-abi=soft",
      "-ffreestanding", "-fno-builtin", "-nostdlib", "-O1", "-Wall", "-DBOARD_MPS2_AN385",
      "-I", os.path.join(HERE, "src")]


def build_loop(iters: int) -> str:
    os.makedirs(BENCH_BUILD, exist_ok=True)
    elf = os.path.join(BENCH_BUILD, f"loop_{iters}.elf")
    if os.path.exists(elf):
        return elf
    objs = []
    for src, name in ((os.path.join(HERE, "bench", "loop.c"), f"loop_{iters}.o"),
                      (os.path.join(HERE, "src", "common.c"), "common.o")):
        o = os.path.join(BENCH_BUILD, name)
        subprocess.run(CC + [f"-DITERS={iters}", "-c", "-o", o, src], check=True)
        objs.append(o)
    subprocess.run(["ld.lld", "-T", os.path.join(HERE, "src", "link.ld"), "--gc-sections", "-nostdlib",
                    "--defsym=FLASH_BASE=0x00000000", "--defsym=RAM_SIZE=0x10000", "-o", elf] + objs,
                   check=True)
    return elf


def W(name, machine, image, marker, max_insns=None, qemu=None, needs=None):
    return dict(name=name, machine=machine, image=image, marker=marker, max_insns=max_insns,
                qemu=qemu, needs=needs)


def workloads():
    m = lambda f: os.path.join(HERE, "machines", f)
    upy = os.path.join(IMAGES, "cortex-m", "micropython-microbit.elf")
    cnc = os.path.join(IMAGES, "fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf")
    return [
        W("loop", m("mps2-an385.json"), ("loop", LOOP_ITERS), r"DONE [0-9a-f]{8}",
          qemu=["-M", "mps2-an385"]),
        W("t_alu", m("mps2-an385.json"), os.path.join(HERE, "build/mps2-an385/t_alu.elf"),
          r"DONE [0-9a-f]{8}", qemu=["-M", "mps2-an385"]),
        W("t_vfp", m("stm32f4-fpu.json"), os.path.join(HERE, "arch/dspvfp/build/t_vfp.elf"),
          r"DONE [0-9a-f]{8}", qemu=["-M", "netduinoplus2"]),
        W("upy-c", m("nrf51-microbit.json"), upy, r">>> ", max_insns=100_000_000),
        W("upy-lua", m("nrf51-microbit-lua.json"), upy, r">>> ", max_insns=100_000_000),
        W("cnc", m("stm32f4.json"), cnc, r"Grbl 0\.8c \['\$' for help\]", max_insns=71_000),
        W("cnc-long", m("stm32f4.json"), cnc, r"Grbl 0\.8c \['\$' for help\]", max_insns=50_000_000),
        W("a32-alu", os.path.join(REPO, "machines", "versatilepb.json"),
          os.path.join(HERE, "arch/a32/build/v5te/t_alu.elf"), r"DONE [0-9a-f]{8}",
          max_insns=250_000, qemu=["-M", "versatilepb", "-cpu", "arm926"], needs="armv5te"),
    ]


# ---------------------------------------------------------------------------

def build_commit(rev: str, cache: str) -> tuple[str, str]:
    sha = subprocess.run(["git", "-C", REPO, "rev-parse", "--short=10", rev], check=True,
                         capture_output=True, text=True).stdout.strip()
    root = os.path.join(cache, sha)
    exe = os.path.join(root, "zig-out", "bin", "ladybug")
    if not os.path.exists(exe):
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)
        archive = subprocess.run(["git", "-C", REPO, "archive", sha], check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", root], input=archive, check=True)
        deps = os.path.join(REPO, "deps")
        if os.path.isdir(deps) and not os.path.exists(os.path.join(root, "deps")):
            shutil.copytree(deps, os.path.join(root, "deps"), symlinks=True)
        r = subprocess.run(["zig", "build", "-Doptimize=ReleaseFast"], cwd=root, capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"build of {sha} failed:\n{r.stderr[-2000:]}")
    return sha, root


def build_plugins(include_dir: str):
    out = os.path.join(HERE, "plugins", "build")
    os.makedirs(out, exist_ok=True)
    for p in ("cmsdk_uart", "stm32", "nrf"):
        subprocess.run(["cc", "-O2", "-g", "-shared", "-fPIC", "-std=c11", "-fvisibility=hidden",
                        "-I", include_dir, "-o", os.path.join(out, f"liblbt_{p}.so"),
                        os.path.join(HERE, "plugins", f"{p}.c")], check=True)


def run_ladybug(exe, w, image, max_insns, trace=False):
    cmd = [exe, "emu", "--machine", w["machine"]]
    if max_insns:
        cmd += ["--max-insns", str(max_insns)]
    if trace:
        cmd += ["--trace"]
    t0 = time.perf_counter()
    p = subprocess.run(cmd + [image], capture_output=True, timeout=1800)
    dt = time.perf_counter() - t0
    return dt, p.stdout.decode("latin-1"), p.stderr.decode("latin-1")


def count_insns(exe, w, image) -> int:
    """Instructions a self-terminating workload retires (its trace length)."""
    p = subprocess.Popen([exe, "emu", "--machine", w["machine"], "--trace", "--max-insns", "20000000", image],
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    n = sum(1 for line in p.stderr if line.startswith(b"pc="))
    p.wait()
    return n


def time_qemu(w, image, timeout=600.0) -> float | None:
    rx = re.compile(w["marker"])
    with tempfile.TemporaryDirectory() as d:
        ser = os.path.join(d, "s")
        cmd = ["qemu-system-arm"] + w["qemu"] + ["-display", "none", "-monitor", "none",
                                                 "-serial", f"file:{ser}", "-kernel", image]
        t0 = time.perf_counter()
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while time.perf_counter() - t0 < timeout:
                if os.path.exists(ser) and rx.search(open(ser, "rb").read().decode("latin-1")):
                    return time.perf_counter() - t0
                if p.poll() is not None:
                    return None
                time.sleep(0.002)
            return None
        finally:
            p.kill()
            p.wait()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--commit")
    g.add_argument("--ladybug")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--qemu", action="store_true")
    ap.add_argument("--only")
    ap.add_argument("--json")
    ap.add_argument("--compare")
    ap.add_argument("--cache", default=os.path.join(tempfile.gettempdir(), "ladybug-bench"))
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)

    if a.commit:
        label, root = build_commit(a.commit, a.cache)
        exe = os.path.join(root, "zig-out", "bin", "ladybug")
        build_plugins(os.path.join(root, "include"))
    else:
        exe, label = os.path.abspath(a.ladybug), os.path.abspath(a.ladybug)
        build_plugins(os.path.join(REPO, "include"))
    base = json.load(open(a.compare))["results"] if a.compare else {}
    only = set(a.only.split(",")) if a.only else None

    results = {}
    print(f"ladybug {label}   runs={a.runs}")
    print(f"{'workload':<10} {'insns':>12} {'median s':>9} {'min s':>8} {'MIPS':>8} {'qemu s':>8} {'vs base':>8}  notes")
    for w in workloads():
        if only and w["name"] not in only:
            continue
        image = w["image"]
        if isinstance(image, tuple):
            image = build_loop(image[1])
        if not os.path.exists(image) or not os.path.exists(w["machine"]):
            print(f"{w['name']:<10} {'-':>12}  missing {image if not os.path.exists(image) else w['machine']}")
            continue
        # One validation run: does it work at this commit, and is the output right?
        dt, out, err = run_ladybug(exe, w, image, w["max_insns"])
        if not re.search(w["marker"], out):
            why = (err.strip().splitlines() or ["no output"])[-1]
            print(f"{w['name']:<10} {'-':>12}  not runnable here: {why[:90]}")
            results[w["name"]] = dict(error=why)
            continue
        if w["max_insns"]:
            if "stop: max-insns" not in err:
                print(f"{w['name']:<10} stopped before max-insns: {err.strip().splitlines()[-1]}")
            insns = w["max_insns"]
        elif w["name"] == "loop":
            # count(N) = a*N + b from two short builds, exact for this loop
            c1 = count_insns(exe, w, build_loop(100))
            c2 = count_insns(exe, w, build_loop(200))
            insns = c1 + (c2 - c1) * (LOOP_ITERS - 100) // 100
        else:
            insns = count_insns(exe, w, image)
        times, bad = [], 0
        for _ in range(a.runs):
            dt, out, err = run_ladybug(exe, w, image, w["max_insns"])
            if re.search(w["marker"], out):
                times.append(dt)
            else:
                bad += 1
        if not times:
            print(f"{w['name']:<10} every run failed its output check")
            continue
        med = statistics.median(times)
        q = None
        if a.qemu and w["qemu"]:
            qt = [t for t in (time_qemu(w, image) for _ in range(a.runs)) if t is not None]
            q = statistics.median(qt) if qt else None
        r = dict(insns=insns, median_s=med, min_s=min(times), mips=insns / med / 1e6,
                 runs=len(times), failed_runs=bad, qemu_s=q)
        results[w["name"]] = r
        vs = ""
        if w["name"] in base and "mips" in base[w["name"]]:
            vs = f"{r['mips'] / base[w['name']]['mips']:.2f}x"
        note = f"{bad} runs failed the output check" if bad else ""
        print(f"{w['name']:<10} {insns:>12} {med:>9.3f} {min(times):>8.3f} {r['mips']:>8.1f} "
              f"{(f'{q:.3f}' if q else '-'):>8} {vs:>8}  {note}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump(dict(ladybug=label, runs=a.runs, when=time.strftime("%Y-%m-%d %H:%M:%S"),
                           results=results), f, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
