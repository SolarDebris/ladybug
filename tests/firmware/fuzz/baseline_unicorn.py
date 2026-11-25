#!/usr/bin/env python3
"""Rough execs/sec baseline: a Unicorn snapshot-restore fuzz loop over the same
CNC target and memory map ladybug fuzzes, so the two speeds are comparable.
Not coverage-guided -- it just measures how fast a plain Unicorn harness can
restore state, feed an input through unmapped MMIO, and run to a budget."""
import os, sys, time, struct, random
from unicorn import *
from unicorn.arm_const import *
from elftools.elf.elffile import ELFFile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
ELF = os.path.join(ROOT, "firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf")
MAX_INSNS = 200000
N = 3000

uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
# memory map from the Fuzzware config
uc.mem_map(0x00000000, 0x1000)            # alias/low
uc.mem_map(0x08000000, 0x00100000)        # flash
uc.mem_map(0x20000000, 0x00040000)        # ram

segs = []
for seg in ELFFile(open(ELF,"rb")).iter_segments():
    if seg["p_type"]=="PT_LOAD" and seg["p_filesz"]:
        segs.append((seg["p_paddr"], seg.data()))
for a,d in segs: uc.mem_write(a, d)
sp, pc = struct.unpack("<II", uc.mem_read(0x08000000, 8))

# snapshot: registers + a copy of RAM (dirty restore would be faster, but this
# is the honest "plain unicorn" cost)
ram0 = bytes(uc.mem_read(0x20000000, 0x40000))

uc.mmio_map(0xE0000000, 0x10000000, lambda uc,o,s,d: 0, None, lambda uc,o,s,v,d: None, None)
inp = {"data": b"", "pos": 0}
def feed(uc, off, size, data):
    b = 0
    for i in range(size):
        if inp["pos"] < len(inp["data"]):
            b |= inp["data"][inp["pos"]] << (8*i); inp["pos"] += 1
    return b
uc.mmio_map(0x40000000, 0x20000000, feed, None, lambda uc,o,s,v,d: None, None)

def run_one(data):
    uc.mem_write(0x20000000, ram0)
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, 0xFFFFFFFF)
    uc.reg_write(UC_ARM_REG_XPSR, 0x41000000)
    inp["data"], inp["pos"] = data, 0
    try:
        uc.emu_start(pc | 1, 0xFFFFFFFF, count=MAX_INSNS)
    except UcError:
        pass

rng = random.Random(1)
# warm up
run_one(b"\x00"*256)
t0 = time.time()
for i in range(N):
    run_one(bytes(rng.getrandbits(8) for _ in range(256)))
dt = time.time() - t0
print(f"unicorn baseline: {N} execs in {dt:.1f}s = {N/dt:.0f} execs/s (max_insns={MAX_INSNS}, full-RAM restore)")
