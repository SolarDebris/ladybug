#!/usr/bin/env python3
"""tools/trace_hazard_check.py LADYBUG: the cases superblock traces can get
wrong, each compared with traces on and off.

A trace runs several blocks as one, so anything that must happen *between*
two of those blocks is a hazard. Each case below is a program where something
does, run under the default flags, `--opt-after 1` (everything optimised at
once) and `--no-trace-opt`; the stop line and --state-hash (CPU state and
retired count) must be the same in all three, and equal to `--no-opt
--no-trace-opt`, the reference.

  irq-loop    tests/firmware/bench/irqloop.c: a hot loop of short blocks
              under SysTick at eight different periods, so the interrupt
              lands at many block boundaries. A trace joined across an
              exception entry runs the handler inline and locks up.
  smc-chain   tools/xfz/hazard/smc_chain.s: a hot chain that patches its own
              second block once. A trace holding the stale code keeps going.
  hook-stop   tools/xfz/hazard/hook_stop.s + .lua: an on_write hook stops
              the run on one store inside a hot chain. The stop must land
              after that store, not at the end of the trace.
  smc-call    tests/firmware/bench/smc.c: a RAM function patched from a hot
              loop, through an indirect call (a control: the call ends the
              chain, so this one must pass even with the hazard present).

The random interrupt programs are tools/irqfz_check.py's job; this is the
fixed set, each a known shape. On a build without traces it compares the
optimiser alone. Exits 1 if any case differs.
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
H = os.path.join(HERE, "xfz", "hazard")
FW = os.path.join(REPO, "tests", "firmware")
sys.path.insert(0, FW)
import bench  # noqa: E402

lb = os.path.abspath(sys.argv[1])
_help = subprocess.run([lb, "emu", "--help"], capture_output=True, text=True)
HAS_TRACES = "--no-trace-opt" in _help.stdout + _help.stderr
REF = "--no-opt --no-trace-opt" if HAS_TRACES else "--no-opt"
CONFIGS = ["", "--opt-after 1", "--no-trace-opt"] if HAS_TRACES else ["", "--opt-after 1"]
BUILD = os.path.join(FW, "bench", "build")


def asm(name):
    """Assemble a hazard program to run from RAM (in a private directory,
    renamed into place: the gate runs checks side by side)."""
    os.makedirs(BUILD, exist_ok=True)
    s, elf = os.path.join(H, name + ".s"), os.path.join(BUILD, f"hz_{name}.elf")
    d = tempfile.mkdtemp(dir=BUILD, prefix=".build-")
    try:
        o, out = os.path.join(d, f"hz_{name}.o"), os.path.join(d, "out.elf")
        subprocess.run(["llvm-mc", "-triple", "thumbv7m-none-eabi", "-mattr=+thumb2", "-filetype=obj", s,
                        "-o", o], check=True)
        subprocess.run(["ld.lld", "-T", os.path.join(H, "ram.ld"), o, "-o", out], check=True,
                       stderr=subprocess.DEVNULL)
        os.replace(out, elf)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return elf


CASES = [
    ("irq-loop", os.path.join(FW, "machines", "mps2-an385.json"),
     lambda: bench.build_loop(400000, "irqloop"), []),
    ("smc-chain", os.path.join(H, "ram.json"), lambda: asm("smc_chain"), []),
    ("hook-stop", os.path.join(H, "ram.json"), lambda: asm("hook_stop"),
     ["--script", os.path.join(H, "hook_stop.lua")]),
    ("smc-call", os.path.join(FW, "machines", "mps2-an385.json"),
     lambda: bench.build_loop(200000, "smc"), []),
]


def run(machine, image, extra, flags):
    p = subprocess.run([lb, "emu", "--machine", machine, "--state-hash", "--max-insns", "50000000"]
                       + extra + flags.split() + [image], capture_output=True, text=True, timeout=600)
    lines = p.stderr.strip().splitlines()
    return (next((l for l in reversed(lines) if l.startswith("stop:")), "(no stop line)"),
            next((l for l in reversed(lines) if l.startswith("state:")), "(no state line)"))


bad = 0
if not HAS_TRACES:
    print("(this build has no superblock traces: comparing the optimiser only)")
for name, machine, build, extra in CASES:
    image = build()
    ref = run(machine, image, extra, REF)
    diffs = []
    for c in CONFIGS:
        got = run(machine, image, extra, c)
        if got != ref:
            diffs.append((c or "default", got))
    if diffs:
        bad += 1
        print(f"{name:<10} DIFFERS   reference ({REF}): {ref[0]}  {ref[1]}")
        for c, got in diffs:
            print(f"{'':<10}           {c:<16} {got[0]}  {got[1]}")
    else:
        print(f"{name:<10} ok        {ref[0]}  {ref[1]}")
print(f"{len(CASES) - bad} of {len(CASES)} hazard cases agree")
sys.exit(1 if bad else 0)
