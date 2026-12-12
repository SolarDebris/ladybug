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
        0x10500073,                                  # 20: wfi (nothing can wake it: the run ends)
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
        out.append(dict(name=name, machine=machine, image=image, max_insns=None, clock=True, extra=["--base", "0x80000000"],
                        expect_stop="stop: wfi at pc=0x80000020"))
    return out + systick_runs(d) + timer_runs(d) + counter_runs(d)


def systick_runs(d):
    """`clock/systick` with a SysTick that wraps, and one that fires: the
    reload value 996 against a loop of 7 instructions, so the wrap falls
    at every place in the loop, COUNTFLAG read back, and with TICKINT a
    handler that folds the stacked pc and the count into r7 (where the
    exception was taken, and when)."""
    pool, f, h = 0x70, 0x68, 0x80

    def lit(rt, at, k):
        return 0x4800 | rt << 8 | (pool + 4 * k - ((at + 4) & ~3)) // 4

    with open(os.path.join(REPO, "machines", "cortex-m-generic.json")) as fh:
        m = json.load(fh)
    m["unmapped"] = "fault"
    machine = os.path.join(d, "clock-systick-wrap.json")
    with open(machine, "w") as fh:
        json.dump(m, fh)
    out = []
    off = (f - (0x4e + 4)) >> 1  # bl f, at 0x4e
    for name, csr, rvr, callee in (("wrap", 5, 996, 0x68B0), ("countflag", 5, 12, 0x6830), ("irq", 7, 996, 0x68B0),
                                   ("irq-quiet", 7, 30, 0x46C0)):
        prog = [
            (0x40, lit(4, 0x40, 0)),                               # ldr r4, =n
            (0x42, lit(6, 0x42, 1)),                               # ldr r6, =SYST_CSR
            (0x44, lit(1, 0x44, 2)),                               # ldr r1, =rvr
            (0x46, 0x6071),                                        # str r1, [r6, #4]   SYST_RVR
            (0x48, 0x2100 | csr),                                  # movs r1, #csr
            (0x4a, 0x6031),                                        # str r1, [r6]
            (0x4c, 0x2000),                                        # loop: movs r0, #0
            (0x4e, 0xF000 | (off >> 11) & 0x3ff),                  # bl f
            (0x50, 0xF800 | off & 0x7ff),
            (0x52, 0x182D),                                        # adds r5, r5, r0
            (0x54, 0x3C01),                                        # subs r4, #1
            (0x56, 0xD100 | ((0x4c - (0x56 + 4)) // 2) & 0xff),    # bne loop
            (0x58, 0xBE00),                                        # bkpt 0
            (f, callee),                                           # f: ldr r0, [r6, #8] (CVR), [r6] (CSR) or a nop
            (f + 2, 0x4770),                                       # bx lr
            (h, 0x9806),                                           # handler: ldr r0, [sp, #0x18]
            (h + 2, 0x183F),                                       # adds r7, r7, r0
            (h + 4, 0x68B0),                                       # ldr r0, [r6, #8]
            (h + 6, 0x183F),                                       # adds r7, r7, r0
            (h + 8, 0x3701),                                       # adds r7, #1
            (h + 10, 0x4770),                                      # bx lr
        ]
        img = bytearray(h + 12)
        struct.pack_into("<II", img, 0, 0x20004000, 0x41)
        for v in range(2, 16):
            struct.pack_into("<I", img, 4 * v, h | 1)
        for at, hw in prog:
            struct.pack_into("<H", img, at, hw)
        struct.pack_into("<III", img, pool, CLOCK_N, 0xE000E010, rvr)
        image = os.path.join(d, f"clock-systick-{name}.bin")
        with open(image, "wb") as fh:
            fh.write(img)
        # With the interrupt every 31 instructions few traces run to
        # their end; they are entered all the same.
        out.append(dict(name=f"clock/systick-{name}", machine=machine, image=image, max_insns=None, clock=True,
                        min_runs=CLOCK_N // 2 if rvr > 100 else 1000, expect_stop="stop: bkpt 0x00 at pc=0x00000058"))
    return out


# A model whose write arms a timer `delay` instructions on, and whose tick
# folds the clock it is delivered at.
TIMER_LUA = """\
local m = {}
function m.create(dev, args) return { h = 0, delay = args.delay or 1 } end
function m.read(self, dev, off, size) return self.h end
function m.write(self, dev, off, size, value)
  self.h = (self.h * 31 + dev:icount()) & 0xffffffff
  dev:schedule(1, dev:icount() + self.delay)
end
function m.tick(self, dev, key, now)
  self.h = (self.h * 33 + dev:icount() + 7 * now) & 0xffffffff
end
return { name = "clocktimer", models = { arm = m } }
"""


def timer_runs(d):
    """A timer armed from a write inside a trace (`dev:schedule(1,
    dev:icount() + k)`, as the model library's devices do), the write in
    the trace's first block of three: the deadline falls at one of the
    boundaries the trace swallowed, which the engine did not know of when
    it entered the trace. The blocks one by one tick the model at the
    first boundary at or after the deadline (with a timebase, at its
    instruction); a trace ticked it where the trace ended (PLAN.md M33
    FT-12, the third proofreading, 1). Several k, so that the deadline
    falls at each boundary, inside a block, and in a later round."""
    with open(os.path.join(d, "clocktimer.lua"), "w") as fh:
        fh.write(TIMER_LUA)

    def machine(src, name, delay, timed=True):
        with open(os.path.join(REPO, "machines", src)) as fh:
            m = json.load(fh)
        m["peripherals"] = [{"name": "t", "plugin": "clocktimer.lua", "model": "arm", "base": hex(CLOCK_DEV), "size": "0x100",
                             "args": {"delay": delay}}]
        m["unmapped"] = "fault"
        if not timed:
            del m["timebase"]
        path = os.path.join(d, name + ".json")
        with open(path, "w") as fh:
            json.dump(m, fh)
        return path

    out = []
    pool = 0x58
    prog = [
        (0x40, 0x4C00 | (pool - ((0x40 + 4) & ~3)) // 4),      # ldr r4, =n
        (0x42, 0x4E00 | (pool + 4 - ((0x42 + 4) & ~3)) // 4),  # ldr r6, =dev
        (0x44, 0x6034),                                        # loop: str r4, [r6]
        (0x46, 0xE000),                                        # b L1
        (0x48, 0x46C0),
        (0x4a, 0x192D),                                        # L1: adds r5, r5, r4
        (0x4c, 0xE000),                                        # b L2
        (0x4e, 0x46C0),
        (0x50, 0x3C01),                                        # L2: subs r4, #1
        (0x52, 0xD1F7),                                        # bne loop
        (0x54, 0x6830),                                        # ldr r0, [r6]
        (0x56, 0xBE00),                                        # bkpt 0
    ]
    img = bytearray(pool + 8)
    struct.pack_into("<II", img, 0, 0x20004000, 0x41)
    for at, hw in prog:
        struct.pack_into("<H", img, at, hw)
    struct.pack_into("<II", img, pool, CLOCK_N, CLOCK_DEV)
    image = os.path.join(d, "clock-timer-thumb.bin")
    with open(image, "wb") as fh:
        fh.write(img)
    # At 9 a deadline is always armed within the next round, and the
    # engine enters no trace (`traceUsable`): the run is there for that.
    for k in (1, 2, 3, 5, 9, 1000):
        out.append(dict(name=f"clock/timer-thumb-{k}", machine=machine("microbit.json", f"clock-timer-thumb-{k}", k), image=image,
                        max_insns=None, clock=True, min_runs=1 if k == 9 else 1000, expect_stop="stop: bkpt 0x00 at pc=0x00000056"))

    def i(op, rd, f3, rs1, imm):
        return (imm & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op

    def b(f3, rs1, rs2, o):
        return ((o >> 12 & 1) << 31 | (o >> 5 & 0x3f) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 |
                (o >> 1 & 0xf) << 8 | (o >> 11 & 1) << 7 | 0x63)

    def jal(rd, o):
        return (o >> 20 & 1) << 31 | (o >> 1 & 0x3ff) << 21 | (o >> 11 & 1) << 20 | (o >> 12 & 0xff) << 12 | rd << 7 | 0x6f

    t0, t1, a0, s1 = 5, 6, 10, 9
    words = [
        (CLOCK_N >> 12) << 12 | t0 << 7 | 0x37,      # 00: lui t0, n >> 12
        (CLOCK_DEV >> 12) << 12 | t1 << 7 | 0x37,    # 04: lui t1, dev >> 12
        t0 << 20 | t1 << 15 | 2 << 12 | 0x23,        # 08: loop: sw t0, 0(t1)
        jal(0, 8),                                   # 0c: j L1
        0x13,                                        # 10: nop
        s1 << 15 | t0 << 20 | s1 << 7 | 0x33,        # 14: L1: add s1, s1, t0
        jal(0, 8),                                   # 18: j L2
        0x13,                                        # 1c: nop
        i(0x13, t0, 0, t0, -1),                      # 20: L2: addi t0, t0, -1
        b(1, t0, 0, 0x08 - 0x24),                    # 24: bnez t0, loop
        i(0x03, a0, 2, t1, 0),                       # 28: lw a0, 0(t1)
        0x10500073,                                  # 2c: wfi
    ]
    image = os.path.join(d, "clock-timer-rv32.bin")
    with open(image, "wb") as fh:
        fh.write(struct.pack(f"<{len(words)}I", *words))
    for timed in (True, False):
        for k in (1, 3, 5, 1000):
            name = f"clock/timer-rv32{'-icount' if timed else ''}-{k}"
            out.append(dict(name=name, machine=machine("riscv-virt-bare.json", name.replace("/", "-"), k, timed), image=image,
                            max_insns=None, clock=True, min_runs=1000, extra=["--base", "0x80000000"],
                            expect_stop="stop: wfi at pc=0x8000002c"))
    return out


def elf32(path, big, machine, addr, code, flags):
    """A one-segment ELF32 executable of `code` at `addr`, entered there."""
    e = ">" if big else "<"
    ident = b"\x7fELF" + bytes([1, 2 if big else 1, 1, 0]) + b"\0" * 8
    hdr = struct.pack(e + "HHIIIIIHHHHHH", 2, machine, 1, addr, 52, 0, flags, 52, 32, 1, 0, 0, 0)
    ph = struct.pack(e + "IIIIIIII", 1, 0x1000, addr, addr, len(code), len(code), 7, 0x1000)
    blob = ident + hdr + ph
    with open(path, "wb") as fh:
        fh.write(blob + b"\0" * (0x1000 - len(blob)) + code)


def counter_runs(d):
    """`clock/systick` for the other frontends' own counters, on machines
    without a timebase (one clock a block): the callee reads the counter
    and the loop sums it. A joined tail read the count as the trace's head
    began, the swallowed boundary moving the engine's clock and not the
    core's note of it (PLAN.md M33 FT-12, the third proofreading, 2).
    RISC-V's cycle, instret and time CSRs, MIPS's CP0 Count (malta-bare as
    shipped) and ARMv7-A's CNTVCT (virt-a15 as shipped)."""
    out = []

    def i(op, rd, f3, rs1, imm):
        return (imm & 0xfff) << 20 | rs1 << 15 | f3 << 12 | rd << 7 | op

    def b(f3, rs1, rs2, o):
        return ((o >> 12 & 1) << 31 | (o >> 5 & 0x3f) << 25 | rs2 << 20 | rs1 << 15 | f3 << 12 |
                (o >> 1 & 0xf) << 8 | (o >> 11 & 1) << 7 | 0x63)

    def jal(rd, o):
        return (o >> 20 & 1) << 31 | (o >> 1 & 0x3ff) << 21 | (o >> 11 & 1) << 20 | (o >> 12 & 0xff) << 12 | rd << 7 | 0x6f

    with open(os.path.join(REPO, "machines", "riscv-virt-bare.json")) as fh:
        m = json.load(fh)
    for q in m.get("peripherals", []):
        if "plugin" in q and not os.path.isabs(q["plugin"]):
            q["plugin"] = os.path.normpath(os.path.join(REPO, "machines", q["plugin"]))
    del m["timebase"]
    machine = os.path.join(d, "clock-rv32-counter.json")
    with open(machine, "w") as fh:
        json.dump(m, fh)
    t0, a0, s1, ra = 5, 10, 9, 1
    for name, csr in (("cycle", 0xC00), ("instret", 0xC02), ("time", 0xC01)):
        words = [
            (CLOCK_N >> 12) << 12 | t0 << 7 | 0x37,      # 00: lui t0, n >> 12
            0x13,                                        # 04: nop
            i(0x13, a0, 0, 0, 0),                        # 08: loop: li a0, 0
            jal(ra, 0x24 - 0x0c),                        # 0c: jal f
            s1 << 15 | a0 << 20 | s1 << 7 | 0x33,        # 10: add s1, s1, a0
            i(0x13, t0, 0, t0, -1),                      # 14: addi t0, t0, -1
            b(1, t0, 0, 0x08 - 0x18),                    # 18: bnez t0, loop
            0x13,                                        # 1c: nop
            0x10500073,                                  # 20: wfi
            csr << 20 | 2 << 12 | a0 << 7 | 0x73,        # 24: f: csrr a0, csr
            i(0x67, 0, 0, ra, 0),                        # 28: ret
        ]
        image = os.path.join(d, f"clock-rv32-{name}.bin")
        with open(image, "wb") as fh:
            fh.write(struct.pack(f"<{len(words)}I", *words))
        out.append(dict(name=f"clock/rv32-{name}", machine=machine, image=image, max_insns=None, clock=True,
                        extra=["--base", "0x80000000"], expect_stop="stop: wfi at pc=0x80000020"))

    # MIPS32 big-endian. The loop is 7 instructions a round; the run ends
    # at an instruction count, in the spin after the loop.
    base = 0x80001000
    words = [
        0x34080000 | CLOCK_N,                            # 00: ori t0, zero, n
        0x0C000000 | ((base + 0x24) >> 2 & 0x3ffffff),   # 04: loop: jal f
        0x00000000,                                      # 08: nop
        0x02228821,                                      # 0c: addu s1, s1, v0
        0x2508FFFF,                                      # 10: addiu t0, t0, -1
        0x1500FFFB,                                      # 14: bnez t0, loop
        0x00000000,                                      # 18: nop
        0x1000FFFF,                                      # 1c: b .
        0x00000000,                                      # 20: nop
        0x40024800,                                      # 24: f: mfc0 v0, Count
        0x03E00008,                                      # 28: jr ra
        0x00000000,                                      # 2c: nop
    ]
    image = os.path.join(d, "clock-mips-count.elf")
    elf32(image, True, 8, base, struct.pack(f">{len(words)}I", *words), 0x70001000)
    out.append(dict(name="clock/mips-count", machine=os.path.join(REPO, "machines", "malta-bare.json"), image=image,
                    max_insns=CLOCK_N * 7 + 5000, clock=True, expect_stop="stop: max-insns"))

    # ARMv7-A.
    assert CLOCK_N == 0x5000
    words = [
        0xE3A04A05,  # 00: mov r4, #0x5000
        0xEB000003,  # 04: loop: bl f
        0xE0855000,  # 08: add r5, r5, r0
        0xE2544001,  # 0c: subs r4, r4, #1
        0x1AFFFFFB,  # 10: bne loop
        0xEAFFFFFE,  # 14: b .
        0xEC510F1E,  # 18: f: mrrc p15, 1, r0, r1, c14   CNTVCT
        0xE12FFF1E,  # 1c: bx lr
    ]
    image = os.path.join(d, "clock-a-cntvct.elf")
    elf32(image, False, 40, 0x40001000, struct.pack(f"<{len(words)}I", *words), 0x05000200)
    out.append(dict(name="clock/armv7a-cntvct", machine=os.path.join(REPO, "machines", "virt-a15.json"), image=image,
                    max_insns=CLOCK_N * 6 + 5000, clock=True, expect_stop="stop: halt at pc=0x40001014"))
    return out


def clock_check(lb, run, timeout) -> list[str]:
    """What is wrong with a `clock_runs` run, nothing if nothing: every
    way of running it leaves the state the blocks one by one leave."""
    d = os.path.dirname(run["image"])
    snap = os.path.join(d, "clock.lbsnap")
    warm = ["--trace-warmup", "0"]
    off = one(lb, run, ["--no-trace-opt"], timeout)
    bad = []
    want = run.get("expect_stop")
    if want is not None and off[1] != want:
        bad.append(f"the blocks one by one: {off[1]}, not {want}")
    limit = ["--max-insns", str(run["max_insns"])] if run.get("max_insns") else []
    stats = subprocess.run([lb, "emu", "--machine", run["machine"], "--engine-stats"] + limit + run.get("extra", []) + warm + [run["image"]],
                           capture_output=True, text=True, errors="replace", timeout=timeout).stderr
    built = re.search(r"(\d+) trace\(s\) built, (\d+) trace run\(s\)", stats)
    if built is None or int(built.group(1)) == 0 or int(built.group(2)) < run.get("min_runs", CLOCK_N // 2):
        bad.append(f"no trace was built: the run checks nothing ({[l for l in stats.splitlines() if 'trace' in l]})")
    # The snapshot at CLOCK_N * 3 instructions: in `clock/timer-rv32-icount-5`
    # one instruction before a deadline, inside a block -- a restore left
    # the engine's cached deadline at "none" there, and the block ran
    # whole (PLAN.md M33 FT-12).
    if os.path.exists(snap):
        os.remove(snap)
    one(lb, run, warm + ["--snapshot-at", f"insn={CLOCK_N * 3}", "--snapshot-out", snap], timeout)
    if not os.path.exists(snap) or os.path.getsize(snap) == 0:
        return bad + [f"the run to {CLOCK_N * 3} instructions wrote no snapshot"]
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
