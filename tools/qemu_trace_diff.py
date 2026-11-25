#!/usr/bin/env python3
"""Diff `ladybug emu --trace` against qemu-system-arm, instruction by
instruction.

QEMU is run with one instruction per translation block and `-d cpu`, which
logs the registers *before* each instruction; ladybug's trace has them
*after*. So QEMU's entry k+1 is compared with ladybug's line k, and QEMU's
entry k supplies the pc.

Usage:
  tools/qemu_trace_diff.py --machine machines/lm3s6965evb.json \\
      --qemu-machine lm3s6965evb [--insns N] firmware.elf

Exit status is nonzero on the first mismatch (or with -a, on any).
"""
import argparse, os, re, subprocess, sys, tempfile


def qemu_states(qmachine, fw, seconds):
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "qemu.log")
        try:
            subprocess.run(["qemu-system-arm", "-M", qmachine, "-kernel", fw, "-nographic",
                            "-accel", "tcg,one-insn-per-tb=on", "-d", "cpu,nochain", "-D", log,
                            "-monitor", "none", "-serial", "null"],
                           timeout=seconds, capture_output=True)
        except subprocess.TimeoutExpired:
            pass  # firmware that never exits is the normal case
        text = open(log).read()
    out = []
    for blk in text.split("R00=")[1:]:
        regs = dict(re.findall(r"R(\d\d)=([0-9a-f]{8})", "R00=" + blk))
        m = re.search(r"XPSR=([0-9a-f]{8})", blk)
        if m and len(regs) == 16:
            out.append((regs, m.group(1)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("firmware")
    ap.add_argument("--machine", required=True, help="ladybug machine file")
    ap.add_argument("--qemu-machine", required=True, help="qemu -M name")
    ap.add_argument("--ladybug", default="zig-out/bin/ladybug")
    ap.add_argument("--insns", type=int, default=100000)
    ap.add_argument("--seconds", type=float, default=3.0, help="how long to let QEMU run")
    ap.add_argument("-a", "--all", action="store_true", help="report every mismatch, not just the first")
    a = ap.parse_args()

    lb = subprocess.run([a.ladybug, "emu", "--machine", a.machine, "--trace", "--max-insns", str(a.insns), a.firmware],
                        capture_output=True, text=True)
    lines = [l for l in lb.stderr.splitlines() if l.startswith("pc=")]
    states = qemu_states(a.qemu_machine, a.firmware, a.seconds)

    n = min(len(lines), len(states) - 1)
    bad = 0
    for k in range(n):
        regs, xpsr = states[k + 1]
        want = {"pc": states[k][0]["15"], "sp": regs["13"], "lr": regs["14"], "xpsr": xpsr}
        for i in range(13):
            want[f"r{i}"] = regs[f"{i:02d}"]
        got = dict(re.findall(r"(\w+)=([0-9a-f]{8})", lines[k]))
        diff = {r: (got.get(r), v) for r, v in want.items() if got.get(r) != v}
        if diff:
            bad += 1
            print(f"instruction {k} at pc={want['pc']}: " +
                  ", ".join(f"{r} ladybug={g} qemu={q}" for r, (g, q) in diff.items()))
            if not a.all:
                break
    print(f"compared {n} instructions: {'no differences' if not bad else f'{bad} differing'}"
          f" (ladybug traced {len(lines)}, qemu logged {len(states)})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
