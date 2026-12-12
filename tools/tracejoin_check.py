#!/usr/bin/env python3
"""Superblock traces change nothing: every run, with and without them.

  tracejoin_check.py zig-out/bin/ladybug [--only substr,substr]

A trace (M12.P S1) joins a hot chain of blocks into one block, so between
its first and last instruction there is no block boundary. Everything the
engine does at a boundary therefore has to be something a trace does not
swallow -- a device deadline, SysTick, a block hook, coverage, a stop-at
pc, an instruction hook, a breakpoint, the budget -- and the engine
refuses the trace when one of them is live.

This runs the whole tracecheck corpus twice, with traces on (the default)
and off (`--no-trace-opt`), and compares what the guest did: the state
hash at the stop, the instruction count, and the console output. A
difference means a trace swallowed something, and names the run.

Exit 0 if every run matches, 1 otherwise, 2 if the build has no
`--no-trace-opt` (so the gate reports it as skipped rather than failed).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))

import tracecheck  # noqa: E402


def one(lb, run, extra, timeout):
    cmd = [lb, "emu", "--machine", run["machine"], "--state-hash"]
    if run.get("max_insns"):
        cmd += ["--max-insns", str(run["max_insns"])]
    cmd += run.get("extra", []) + extra + [run["image"]]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    if "unknown option" in p.stderr:
        return None
    state = next((l for l in p.stderr.splitlines() if l.startswith("state:")), "(no state line)")
    stop = next((l for l in reversed(p.stderr.splitlines()) if l.startswith("stop:")), "")
    return state, stop, p.stdout


def injection_run(d):
    """A Thumb loop that calls a function 300,000 times, with an injection
    (`r0 = 1`) at the callee's entry, which a direct call reaches: the
    callee's entry is inside the caller's trace (PLAN.md M32 BUG-2, where a
    trace swallowed the `on_pc` hook). The callee returns r0, the loop sums
    it and ends at `bkpt 0x00` if every call saw the injection, else at
    `bkpt 0x01`."""
    code, f, pool, n = 0x40, 0x68, 0x70, 300_000
    off = (f - (0x46 + 4)) >> 1  # bl f, at 0x46
    prog = [
        (0x40, 0x2500),                                       # movs r5, #0
        (0x42, 0x4C00 | (pool - ((0x42 + 4) & ~3)) // 4),     # ldr r4, =n
        (0x44, 0x2000),                                       # loop: movs r0, #0
        (0x46, 0xF000 | (off >> 11) & 0x3ff),                 # bl f
        (0x48, 0xF800 | off & 0x7ff),
        (0x4a, 0x182D),                                       # adds r5, r5, r0
        (0x4c, 0x3C01),                                       # subs r4, #1
        (0x4e, 0xD100 | ((0x44 - (0x4e + 4)) // 2) & 0xff),   # bne loop
        (0x50, 0x4900 | (pool - ((0x50 + 4) & ~3)) // 4),     # ldr r1, =n
        (0x52, 0x428D),                                       # cmp r5, r1
        (0x54, 0xD000 | ((0x58 - (0x54 + 4)) // 2) & 0xff),   # beq ok
        (0x56, 0xBE01),                                       # bkpt 1
        (0x58, 0xBE00),                                       # ok: bkpt 0
        (f, 0x0000),                                          # f: movs r0, r0
        (f + 2, 0x4770),                                      # bx lr
    ]
    img = bytearray(pool + 4)
    struct.pack_into("<II", img, 0, 0x20004000, code | 1)
    for at, hw in prog:
        struct.pack_into("<H", img, at, hw)
    struct.pack_into("<I", img, pool, n)
    image = os.path.join(d, "inject.bin")
    with open(image, "wb") as fh:
        fh.write(img)
    with open(os.path.join(REPO, "machines", "microbit.json")) as fh:
        m = json.load(fh)
    m["injections"] = [{"pc": hex(f), "set": [{"reg": 0, "value": "0x1"}]}]
    m["unmapped"] = "fault"
    machine = os.path.join(d, "inject.json")
    with open(machine, "w") as fh:
        json.dump(m, fh)
    return dict(name="inject/hot-callee", machine=machine, image=image, max_insns=None,
                expect_stop="stop: bkpt 0x00 at pc=0x00000058")


# A model that folds the machine clock it sees at every write
# (`dev:icount()`) into a word the guest reads back at the end.
CLOCK_LUA = """\
local m = {}
function m.create(dev, args) return { h = 0 } end
function m.read(self, dev, off, size) return self.h end
function m.write(self, dev, off, size, value)
  self.h = (self.h * 31 + dev:icount()) & 0xffffffff
end
return { name = "clock", models = { fold = m } }
"""
CLOCK_DEV = 0x40001000
CLOCK_N = 20480


def clock_runs(d):
    """A loop that calls a function 20,480 times, the callee writing a
    model's register: the write is in the tail of the caller's trace, after
    the block boundary the trace swallowed. The model folds `dev:icount()`
    at each write into a word the guest reads into a register at the end
    (so the state hash holds it). The clock a model sees in a guest's write
    is the same whatever ran the instructions -- the blocks one by one,
    joined traces, a run that writes a trace, a run restored half way
    (PLAN.md M33 FT-12, the second proofreading, (b): a joined tail saw it
    one instruction early on Cortex-M, and on RISC-V, where the trace told
    the engine nothing, as its head began). One run on Cortex-M, and on
    RV32 without a timebase (one clock a block) and with (QEMU's -icount:
    the clock at the instruction)."""
    with open(os.path.join(d, "clock.lua"), "w") as fh:
        fh.write(CLOCK_LUA)
    dev = {"name": "clk", "plugin": "clock.lua", "model": "fold", "base": hex(CLOCK_DEV), "size": "0x100"}
    out = []

    # Thumb, on the micro:bit's memory map.
    code, f, pool = 0x40, 0x68, 0x70
    off = (f - (0x46 + 4)) >> 1  # bl f, at 0x46
    prog = [
        (0x40, 0x4C00 | (pool - ((0x40 + 4) & ~3)) // 4),      # ldr r4, =n
        (0x42, 0x4E00 | (pool + 4 - ((0x42 + 4) & ~3)) // 4),  # ldr r6, =dev
        (0x44, 0x2000),                                        # loop: movs r0, #0
        (0x46, 0xF000 | (off >> 11) & 0x3ff),                  # bl f
        (0x48, 0xF800 | off & 0x7ff),
        (0x4a, 0x182D),                                        # adds r5, r5, r0
        (0x4c, 0x3C01),                                        # subs r4, #1
        (0x4e, 0xD100 | ((0x44 - (0x4e + 4)) // 2) & 0xff),    # bne loop
        (0x50, 0x6830),                                        # ldr r0, [r6]
        (0x52, 0xBE00),                                        # bkpt 0
        (f, 0x6034),                                           # f: str r4, [r6]
        (f + 2, 0x4770),                                       # bx lr
    ]
    img = bytearray(pool + 8)
    struct.pack_into("<II", img, 0, 0x20004000, code | 1)
    for at, hw in prog:
        struct.pack_into("<H", img, at, hw)
    struct.pack_into("<II", img, pool, CLOCK_N, CLOCK_DEV)
    image = os.path.join(d, "clock-thumb.bin")
    with open(image, "wb") as fh:
        fh.write(img)
    with open(os.path.join(REPO, "machines", "microbit.json")) as fh:
        m = json.load(fh)
    m["peripherals"] = [dev]
    m["unmapped"] = "fault"
    machine = os.path.join(d, "clock-thumb.json")
    with open(machine, "w") as fh:
        json.dump(m, fh)
    out.append(dict(name="clock/thumb", machine=machine, image=image, max_insns=None, clock=True,
                    expect_stop="stop: bkpt 0x00 at pc=0x00000052"))

    # The core's own clock: the same loop with SysTick running (no
    # interrupt), the callee reading SYST_CVR and the loop summing it. A
    # joined tail read the count as the trace's head began.
    def lit(rt, at, k):
        return 0x4800 | rt << 8 | (pool + 4 * k - ((at + 4) & ~3)) // 4

    off = (f - (0x4e + 4)) >> 1  # bl f, at 0x4e
    prog = [
        (0x40, lit(4, 0x40, 0)),                               # ldr r4, =n
        (0x42, lit(6, 0x42, 1)),                               # ldr r6, =SYST_CSR
        (0x44, lit(1, 0x44, 2)),                               # ldr r1, =0xffffff
        (0x46, 0x6071),                                        # str r1, [r6, #4]   SYST_RVR
        (0x48, 0x2105),                                        # movs r1, #5        ENABLE | CLKSOURCE
        (0x4a, 0x6031),                                        # str r1, [r6]
        (0x4c, 0x2000),                                        # loop: movs r0, #0
        (0x4e, 0xF000 | (off >> 11) & 0x3ff),                  # bl f
        (0x50, 0xF800 | off & 0x7ff),
        (0x52, 0x182D),                                        # adds r5, r5, r0
        (0x54, 0x3C01),                                        # subs r4, #1
        (0x56, 0xD100 | ((0x4c - (0x56 + 4)) // 2) & 0xff),    # bne loop
        (0x58, 0xBE00),                                        # bkpt 0
        (f, 0x68B0),                                           # f: ldr r0, [r6, #8]  SYST_CVR
        (f + 2, 0x4770),                                       # bx lr
    ]
    img = bytearray(pool + 12)
    struct.pack_into("<II", img, 0, 0x20004000, code | 1)
    for at, hw in prog:
        struct.pack_into("<H", img, at, hw)
    struct.pack_into("<III", img, pool, CLOCK_N, 0xE000E010, 0xffffff)
    image = os.path.join(d, "clock-systick.bin")
    with open(image, "wb") as fh:
        fh.write(img)
    with open(os.path.join(REPO, "machines", "cortex-m-generic.json")) as fh:
        m = json.load(fh)
    m["unmapped"] = "fault"
    machine = os.path.join(d, "clock-systick.json")
    with open(machine, "w") as fh:
        json.dump(m, fh)
    out.append(dict(name="clock/systick", machine=machine, image=image, max_insns=None, clock=True,
                    expect_stop="stop: bkpt 0x00 at pc=0x00000058"))

    # RV32I, on the virt board's RAM.
    def i(op, rd, f3, rs1, imm):
        return (imm & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op

    def b(f3, rs1, rs2, o):
        return ((o >> 12 & 1) << 31 | (o >> 5 & 0x3f) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 |
                (o >> 1 & 0xf) << 8 | (o >> 11 & 1) << 7 | 0x63)

    def jal(rd, o):
        return (o >> 20 & 1) << 31 | (o >> 1 & 0x3ff) << 21 | (o >> 11 & 1) << 20 | (o >> 12 & 0xff) << 12 | rd << 7 | 0x6f

    t0, t1, a0, s1, ra = 5, 6, 10, 9, 1
    words = [
        (CLOCK_N >> 12) << 12 | t0 << 7 | 0x37,      # 00: lui t0, n >> 12
        (CLOCK_DEV >> 12) << 12 | t1 << 7 | 0x37,    # 04: lui t1, dev >> 12
        i(0x13, a0, 0, 0, 0),                        # 08: loop: li a0, 0
        jal(ra, 0x24 - 0x0c),                        # 0c: jal f
        s1 << 15 | a0 << 20 | s1 << 7 | 0x33,        # 10: add s1, s1, a0
        i(0x13, t0, 0, t0, -1),                      # 14: addi t0, t0, -1
        b(1, t0, 0, 0x08 - 0x18),                    # 18: bnez t0, loop
        i(0x03, a0, 2, t1, 0),                       # 1c: lw a0, 0(t1)
        0x00100073,                                  # 20: ebreak
        t0 << 20 | t1 << 15 | 2 << 12 | 0x23,        # 24: f: sw t0, 0(t1)
        i(0x67, 0, 0, ra, 0),                        # 28: ret
    ]
    image = os.path.join(d, "clock-rv32.bin")
    with open(image, "wb") as fh:
        fh.write(struct.pack(f"<{len(words)}I", *words))
    with open(os.path.join(REPO, "machines", "riscv-virt-bare.json")) as fh:
        m = json.load(fh)
    m["peripherals"] = [dev]
    for name, timed in (("clock/rv32-icount", True), ("clock/rv32", False)):
        if not timed:
            del m["timebase"]
        machine = os.path.join(d, name.replace("/", "-") + ".json")
        with open(machine, "w") as fh:
            json.dump(m, fh)
        out.append(dict(name=name, machine=machine, image=image, max_insns=None, clock=True, extra=["--base", "0x80000000"]))
    return out


def clock_check(lb, run, timeout) -> list[str]:
    """What is wrong with a `clock_runs` run, nothing if nothing: every
    way of running it leaves the state the blocks one by one leave."""
    d = os.path.dirname(run["machine"])
    snap = os.path.join(d, "clock.lbsnap")
    warm = ["--trace-warmup", "0"]
    off = one(lb, run, ["--no-trace-opt"], timeout)
    bad = []
    want = run.get("expect_stop")
    if want is not None and off[1] != want:
        bad.append(f"the blocks one by one: {off[1]}, not {want}")
    stats = subprocess.run([lb, "emu", "--machine", run["machine"], "--engine-stats"] + run.get("extra", []) + warm + [run["image"]],
                           capture_output=True, text=True, errors="replace", timeout=timeout).stderr
    built = re.search(r"(\d+) trace\(s\) built, (\d+) trace run\(s\)", stats)
    if built is None or int(built.group(1)) == 0 or int(built.group(2)) < CLOCK_N // 2:
        bad.append(f"no trace was built: the run checks nothing ({[l for l in stats.splitlines() if 'trace' in l]})")
    one(lb, run, warm + ["--snapshot-at", f"insn={CLOCK_N * 3}", "--snapshot-out", snap], timeout)
    for label, extra in (("joined traces", warm), ("a run that writes its trace", warm + ["--trace-out", os.path.join(d, "clock.trace")]),
                         ("restored half way", warm + ["--restore", snap])):
        got = one(lb, run, extra, timeout)
        if got[0] != off[0] or got[2] != off[2] or (label != "restored half way" and got[1] != off[1]):
            bad.append(f"{label}: {got[0]}  {got[1]} -- the blocks one by one: {off[0]}  {off[1]}")
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("ladybug")
    ap.add_argument("--only", help="a comma-separated list of substrings of run names")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args(argv)
    lb = os.path.abspath(a.ladybug)

    tmp = tempfile.TemporaryDirectory()
    runs = tracecheck.runs() + [injection_run(tmp.name)] + clock_runs(tmp.name)
    if a.only:
        parts = [p for p in a.only.split(",") if p]
        runs = [r for r in runs if any(p in r["name"] for p in parts)]
    same = 0
    bad = []
    for r in runs:
        if r.get("clock"):
            wrong = clock_check(lb, r, a.timeout)
            if wrong:
                bad.append(r["name"])
                print(f"DIFFER {r['name']}: the clock a model sees in a guest's write")
                for w in wrong:
                    print(f"   {w}")
            else:
                same += 1
            continue
        on = one(lb, r, [], a.timeout)
        off = one(lb, r, ["--no-trace-opt"], a.timeout)
        if on is None or off is None:
            print("this build has no --no-trace-opt")
            return 77  # skipped (percommit.py)
        want = r.get("expect_stop")
        if on == off and (want is None or on[1] == want):
            same += 1
            continue
        if on == off:
            bad.append(r["name"])
            print(f"WRONG {r['name']}: {on[1]}, not {want}")
            continue
        bad.append(r["name"])
        print(f"DIFFER {r['name']}")
        for label, (state, stop, out) in (("traces", on), ("off", off)):
            print(f"   {label:>6}: {state}  {stop}")
        if on[2] != off[2]:
            print(f"   console differs: {len(on[2])} vs {len(off[2])} bytes")
    print(f"{same} identical, {len(bad)} differ (of {len(runs)})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
