#!/usr/bin/env python3
"""Diff `ladybug emu --trace` against qemu-system-arm on a Cortex-M board,
instruction by instruction.

Since PLAN.md M27 AG-5 this is `ladybug diff --ref qemu-m:BOARD`
(python/ladybug/diff.py) with the old command line: QEMU runs through
tests/firmware/oracle_qemu.py (one instruction per block, `-d cpu`, the
states turned into ladybug's trace lines), and the first divergence comes
with both register states and the device accesses before it.

Usage:
  tools/qemu_trace_diff.py --machine machines/lm3s6965evb.json \\
      --qemu-machine lm3s6965evb [--insns N] [--json] firmware.elf

Exit status is nonzero on the first mismatch.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "python"))
from ladybug import diff as D  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("firmware")
    ap.add_argument("--machine", required=True, help="ladybug machine file")
    ap.add_argument("--qemu-machine", required=True, help="qemu -M name")
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--insns", type=int, default=100000)
    ap.add_argument("--seconds", type=float, default=30.0, help="how long QEMU may run")
    ap.add_argument("--json", action="store_true", help="the whole ladybug.diff/1 object")
    a = ap.parse_args()
    obj = D.diff(a.firmware, f"qemu-m:{a.qemu_machine}", machine=a.machine, max_insns=a.insns,
                 ladybug=a.ladybug, timeout=a.seconds)
    print(json.dumps(obj, indent=1) if a.json else D.summary(obj))
    return obj["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
