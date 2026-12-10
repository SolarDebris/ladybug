#!/usr/bin/env python3
"""Concolic execution: one branch's input solved from a snapshot (PLAN.md
M33 FT-13 S2), on tests/firmware/fuzz/arch/sym.c's three checks cmplog
cannot pass (a*3+b, a CRC-8 over four bytes, a length-prefixed record's
checksum) on a Cortex-M3, RV32 and MIPS.

  sym_check.py --ladybug L [--z3 [--solver CMD]] [--keep DIR]

Per architecture: a snapshot at main; from it, with a seed input, `emu
--sym fuzz --solve D` lists the path's symbolic branches; each check's
branch (the last on the path in check_lin, check_crc, check_rec) is
flipped with `--sym-flip`, and every answer is replayed: in the run
(`replay: reached`, the branch the other way) and again by a plain `emu
--restore SNAP --input ANSWER` that must reach the check's win_* function
(`--snapshot-at pc=`), which the seed does not.

  (default)  the in-tree enumeration (`--solver none`), from an all-zero
             seed: check_lin's two bytes and check_rec's checksum byte
             (its length 0) are answered; check_crc's 32 bits are not
             (`no-solver`, exit 5, its query kept as a .smt2 file)
  --z3       an external solver (z3: `--solver CMD`, else z3 on the PATH;
             a missing z3 exits 77 saying so), from a seed whose record is
             three bytes long: all three checks answered, CRC included

Exit 77 (skipped) without the built images (make in tests/firmware/fuzz/arch).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import proc  # noqa: E402

FA = os.path.join(HERE, "fuzz", "arch", "build")
MACH = os.path.join(HERE, "fuzz", "machines")
ARCHES = [
    ("cm", os.path.join(MACH, "fz-heap-cm.json"), os.path.join(FA, "fz-sym-cm.elf")),
    ("rv32", os.path.join(MACH, "fz-rv32.json"), os.path.join(FA, "fz-sym-rv32.elf")),
    ("mips", os.path.join(MACH, "fz-mips.json"), os.path.join(FA, "fz-sym-mips.elf")),
]
CHECKS = [("lin", "check_lin", "win_lin"), ("crc", "check_crc", "win_crc"), ("rec", "check_rec", "win_rec")]
ZERO = bytes(16)
# a b | crc[4] | len=3 | rec[3] | check | pad: every check fails as given.
SEED3 = bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 3, 0x10, 0x20, 0x30, 0x99, 0, 0, 0, 0, 0])

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def emu(lb, machine, image, args, timeout=120):
    return proc.run([lb, "emu", "-M", machine, *args, image], timeout, text=True, errors="replace")


def reaches(lb, machine, image, snap, inp, fn, tmp):
    """Does a plain run from `snap` with `inp` reach `fn`?"""
    p = emu(lb, machine, image, ["--restore", snap, "--input", inp, "--max-insns", "200000",
                                 "--snapshot-at", f"pc={fn}", "--snapshot-out", os.path.join(tmp, "reach.snap")])
    return p.returncode == 0


def branches(lb, machine, image, snap, seed, d):
    p = emu(lb, machine, image, ["--restore", snap, "--input", seed, "--max-insns", "200000",
                                 "--sym", "fuzz", "--solve", d])
    if p.returncode != 0 or not os.path.exists(os.path.join(d, "solve.json")):
        return None, p.stderr[-600:]
    return json.load(open(os.path.join(d, "solve.json"))), ""


def run_arch(lb, tag, machine, image, tmp, z3, solver):
    snap = os.path.join(tmp, f"{tag}.snap")
    p = emu(lb, machine, image, ["--snapshot-at", "pc=main", "--snapshot-out", snap])
    if not check(p.returncode == 0 and os.path.exists(snap), f"{tag}: a snapshot at main ({p.returncode})"):
        print(p.stderr[-600:])
        return
    seed = os.path.join(tmp, f"{tag}-seed.bin")
    with open(seed, "wb") as f:
        f.write(SEED3 if z3 else ZERO)
    listing, why = branches(lb, machine, image, snap, seed, os.path.join(tmp, f"{tag}-list"))
    if not check(listing is not None, f"{tag}: --sym fuzz lists the path's symbolic branches"):
        print(why)
        return
    path = listing["path"]
    check(path["stale"] == 0 and path["lost"] == 0 and path["inconsistent"] == 0 and path["unexplained_reads"] == 0,
          f"{tag}: the tracker followed the whole path (stale {path['stale']}, lost {path['lost']}, "
          f"inconsistent {path['inconsistent']}, unexplained reads {path['unexplained_reads']})")
    for name, fn, win in CHECKS:
        br = [x for x in path["listed"] if x["kind"] == "branch" and (x["symbol"] or "").startswith(fn + "+")]
        if not check(br, f"{tag} {name}: a symbolic branch in {fn}"):
            continue
        b = br[-1]
        check(not reaches(lb, machine, image, snap, seed, win, tmp), f"{tag} {name}: the seed does not reach {win}")
        d = os.path.join(tmp, f"{tag}-{name}")
        args = ["--restore", snap, "--input", seed, "--max-insns", "200000", "--sym", "fuzz",
                "--sym-flip", f"{b['pc']}#{b['occurrence']}", "--solve", d]
        args += ["--solver", solver] if z3 else ["--solver", "none"]
        p = emu(lb, machine, image, args)
        rep = os.path.join(d, "solve.json")
        if not check(os.path.exists(rep), f"{tag} {name}: the report is written ({p.returncode})"):
            print(p.stderr[-600:])
            continue
        q = json.load(open(rep))["queries"][0]
        want_sat = z3 or name != "crc"
        if not want_sat:
            check(p.returncode == 5 and q["result"] == "no-solver" and q["query"] and os.path.exists(q["query"]),
                  f"{tag} {name}: {b['symbol']}: too wide for the enumeration: no-solver, exit 5, the query "
                  f"kept ({q['result']}, {q['variables']} variable(s), exit {p.returncode})")
            continue
        r = q["replay"] or {}
        ok = check(p.returncode == 0 and q["result"] == "sat" and r.get("verdict") == "reached",
                   f"{tag} {name}: {b['symbol']} flipped: {q['result']} ({q['solver']}, {q['variables']} "
                   f"variable(s), {len(q['changed'])} byte(s) changed), replay {r.get('verdict')} "
                   f"(exit {p.returncode})")
        if not ok:
            print(p.stderr[-600:])
            continue
        check(reaches(lb, machine, image, snap, q["input"], win, tmp),
              f"{tag} {name}: the answer, run alone from the snapshot, reaches {win}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--z3", action="store_true")
    ap.add_argument("--solver")
    ap.add_argument("--keep")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    name = "sym-z3" if a.z3 else "sym"
    missing = [img for _, _, img in ARCHES if not os.path.exists(img)]
    if missing:
        return proc.skip(f"{name}: skipped (no {os.path.relpath(missing[0], HERE)}: make in tests/firmware/fuzz/arch)")
    solver = a.solver
    if a.z3 and not solver:
        solver = os.environ.get("LADYBUG_SMT") or shutil.which("z3")
        if not solver:
            return proc.skip(f"{name}: skipped (no z3 on the PATH, nor $LADYBUG_SMT: the z3 cases need an SMT solver; "
                             "z3 4.13.0 is the reference, AGENTS.md)")
    tmp = a.keep or tempfile.mkdtemp(prefix=f"lb-{name}-")
    os.makedirs(tmp, exist_ok=True)
    try:
        for tag, machine, image in ARCHES:
            run_arch(lb, tag, machine, image, tmp, a.z3, solver)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"{name}: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
