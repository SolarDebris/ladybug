#!/usr/bin/env python3
"""M27 AG-7's acceptance trial, kept as a regression (PLAN.md M27).

  agent_trial_check.py --ladybug L [--keep DIR]

The two firmwares of firmware/build_agent_trial.sh, with the machine files
and models fresh agents wrote for them from the rehost skill
(tests/firmware/agent-trial/), and the tool fixes the trial led to:

  g474      the NUCLEO-G474RE HAL application on the agents' machine: its
            banner, clocks (170 MHz) and main-loop ticks, byte for byte
            expected.txt's
  fe310     SiFive's FE310 hello on the agents' machine: QEMU sifive_e's
            console (expected.txt; the core frequency it measures against
            the RTC is the emulator's own)
  scaffold  from scratch, as an agent's first round: the G474's report
            names the bit its first poll waits for (RCC_CR bit 10, HSIRDY:
            Thumb's lsls/bpl), the FE310's ELF gets the family's map from
            the model library, and without it (--no-library) flash and
            its RAM at 0x80000000 from the ELF, whose report names PRCI's
            bit 31 (a bgez)

Exit 2 (skipped) without the images (firmware/build_agent_trial.sh).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images", "agent-trial")
G474 = os.path.join(IMG, "stm32g474", "app.elf")
G474_SVD = os.path.join(IMG, "stm32g474", "STM32G474xx.svd")
G474_EXP = os.path.join(IMG, "stm32g474", "expected.txt")
FE310 = os.path.join(IMG, "fe310", "hello.elf")
FE310_EXP = os.path.join(IMG, "fe310", "expected.txt")
TRIAL = os.path.join(HERE, "agent-trial")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def run(lb, args, timeout=600):
    r = subprocess.run(["timeout", "-s", "KILL", str(timeout), lb] + args,
                       capture_output=True)
    return r.returncode, r.stdout.decode("latin-1"), r.stderr.decode("latin-1")


def last_stop(err):
    return next((l for l in reversed(err.splitlines()) if l.startswith("stop: ")), "(no stop line)")


def g474(lb):
    exp = open(G474_EXP, "rb").read().decode()
    upto = exp[: exp.index("tick 2") + len("tick 2")]
    rc, out, err = run(lb, ["emu", "-M", os.path.join(TRIAL, "stm32g474", "machine.json"),
                            "--max-insns", "400000000", "--end-output", "tick 2", G474])
    check(rc == 0 and out == upto,
          f"g474: exit {rc}, console {out[:120]!r}{'...' if len(out) > 120 else ''} "
          f"({'expected.txt' if out == upto else 'not expected.txt'}); {last_stop(err)}")


def fe310(lb):
    exp = open(FE310_EXP, "rb").read().decode()
    pat = re.escape(exp).replace("N", r"(\d+)", 1)
    end = "Progam has exited with code:0x00000000"
    rc, out, err = run(lb, ["emu", "-M", os.path.join(TRIAL, "fe310", "machine.json"),
                            "--max-insns", "20000000", "--end-output", end, FE310])
    m = re.fullmatch(pat, out + exp[exp.index(end) + len(end):])
    check(rc == 0 and m is not None,
          f"fe310: exit {rc}, console {out!r} ({'QEMU sifive_e' if m else 'not QEMU'}'s, "
          f"core freq {m.group(1) if m else '?'} Hz); {last_stop(err)}")


def report_first_poll(lb, machine, image, rep, extra):
    rc, out, err = run(lb, ["emu", "-M", machine, "--max-insns", "3000000", "--json",
                            "--mmio-report", rep] + extra + [image])
    try:
        pats = json.load(open(rep))["patterns"]
    except (OSError, ValueError, KeyError):
        return None
    return next((p for p in pats if p.get("kind") == "poll" and p.get("stuck")), None)


def scaffold(lb, tmp):
    d = os.path.join(tmp, "g474")
    rc, out, err = run(lb, ["scaffold", G474, "--svd", G474_SVD, "--out", d, "--json"])
    p = report_first_poll(lb, os.path.join(d, "machine.json"), G474,
                          os.path.join(d, "r.json"), ["--svd", G474_SVD]) if rc == 0 else None
    s = p.get("summary", "") if p else ""
    check(p is not None and p.get("mask") == "0x00000400" and "bit 10 of RCC.RCC_CR [HSIRDY]" in s
          and not p.get("guess"), f"scaffold: G474's first poll: {s or err[-200:]!r}")
    try:
        rb = [q.get("register") for q in json.load(open(os.path.join(d, "r.json")))["patterns"]
              if q.get("kind") == "read_back"]
    except (OSError, ValueError, KeyError):
        rb = None
    check(rb is not None and "SCB.AIRCR" not in rb,
          f"scaffold: G474's read-backs leave out AIRCR's VECTKEY (0x05fa written, 0xfa05 read): {rb}")

    # With the model library (M28 RH-1) scaffold knows the FE310's family
    # and uses its map; this check's subject is the map from the ELF alone
    # (AG-7's fix), so that run is --no-library.
    dl = os.path.join(tmp, "fe310-lib")
    rc, out, err = run(lb, ["scaffold", FE310, "--out", dl, "--json"])
    try:
        meml = {r["name"]: (r["kind"], r["base"]) for r in json.load(open(os.path.join(dl, "machine.json")))["memory"]}
    except (OSError, ValueError, KeyError):
        meml = {}
    check(meml.get("flash") == ("rom", "0x20000000") and meml.get("dtim") == ("ram", "0x80000000"),
          f"scaffold: FE310's ELF with the library -> the family's map: {meml or err[-200:]}")

    d = os.path.join(tmp, "fe310")
    rc, out, err = run(lb, ["scaffold", FE310, "--no-library", "--out", d, "--json"])
    try:
        regions = json.load(open(os.path.join(d, "machine.json")))["memory"]
        mem = {r["name"]: (r["kind"], r["base"]) for r in regions}
    except (OSError, ValueError, KeyError):
        regions, mem = [], {}

    def size(v):
        t = str(v).strip().upper()
        mul = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}.get(t[-1:], 1)
        return int(t[:-1] if mul > 1 else t, 0) * mul

    def covers(kind, addr):
        return any(r["kind"] == kind and int(r["base"], 16) <= addr < int(r["base"], 16) + size(r["size"])
                   for r in regions)

    # The load image in a ROM and the RAM at 0x80000000: from the ELF's
    # headers (AG-7's fix), or since RH-1 the model library's FE310 map
    # (the whole QSPI flash at 0x20000000, the DTIM).
    check(covers("rom", 0x20400000) and covers("ram", 0x80000000),
          f"scaffold: FE310's ELF -> {mem or err[-200:]}")
    p = report_first_poll(lb, os.path.join(d, "machine.json"), FE310, os.path.join(d, "r.json"), []) if mem else None
    s = p.get("summary", "") if p else ""
    check(p is not None and p.get("mask") == "0x80000000" and "bit 31 of 0x10008000 to be set" in s,
          f"scaffold: FE310's first poll: {s!r}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the scratch files here")
    a = ap.parse_args()
    missing = [p for p in (G474, G474_SVD, G474_EXP, FE310, FE310_EXP) if not os.path.exists(p)]
    if missing:
        print(f"agent_trial: SKIP, missing {missing[0]} (firmware/build_agent_trial.sh)")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-agent-trial-")
    os.makedirs(tmp, exist_ok=True)
    try:
        g474(a.ladybug)
        fe310(a.ladybug)
        scaffold(a.ladybug, tmp)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(f"{'ok   ' if ok else 'FAIL '} {line}")
    bad = sum(1 for ok, _ in results if not ok)
    print(f"agent_trial: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
