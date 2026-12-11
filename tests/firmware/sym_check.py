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
(`--snapshot-at pc=`), which the seed does not. Then (S3) each win_* as
`--sym-target` from the all-zero seed: the generational search alone
finds the input, every query counted (none sat+missed or failed), and
the reaching input, run alone, reaches the function -- with the
enumeration check_crc's is not found (its query no-solver, exit 5).
Then (S4) sym_mmio.c's peripheral waits with `--sym-mmio` (mmio_cases),
and sym_line.c's line reader, no wait (line_cases).

  (default)  the in-tree enumeration (`--solver none`), from an all-zero
             seed: check_lin's two bytes and check_rec's checksum byte
             (its length 0) are answered; check_crc's 32 bits are not
             (`no-solver`, exit 5, its query kept as a .smt2 file).
             On the Cortex-M3 also with a `bitextract` MMIO model on the
             data register, from an all-0x00 and an all-0xff seed: the
             loads' expressions are the model's transform of their own
             bytes, so 4 bits is unsat and 7 bits shifted by 1 answered
  --z3       an external solver (z3: `--solver CMD`, else z3 on the PATH;
             a missing z3 exits 77 saying so), from a seed whose record is
             three bytes long: all three checks answered, CRC included

  --p2im     Fuzzware's own targets (groundtruth.csv) on its P2IM unit
             tests, every file checked against sym_p2im.sha256: each
             image booted on a machine from its config.yml ("unmapped":
             "fuzz", its regions in 4 KiB pages, no interrupts), from an
             all-0x00 and an all-0xff seed, each requirement searched
             with `--sym-target` and `--sym-mmio` (S4: the peripheral
             reads modelled from what the code tests, waits solved; the
             models replayed with the answer). A case is reached
             when one input's instruction trace, run alone (`emu --input`,
             no --sym), meets its requirement (`A -> B` in that order, `||`
             either). The cases recorded below must be reached (more is
             reported, to record); with --z3, z3 answers the flips. Every
             flip is counted (sat+reached, sat+missed, unsat, no-solver,
             failed): a sat answer that does not replay, or a failed
             query, fails the check. First, K64F-RIOT-GPIO_INT's bit-band
             windows: their input said unattributed from both seeds, and
             0x10c2#5 flipped over its load's own bytes

Exit 77 (skipped) without the built images (make in tests/firmware/fuzz/arch),
or with --p2im without firmware/fetch.sh's Fuzzware tree or llvm-nm; a tree
that is there but not as sym_p2im.sha256 pins it (a file missing or
changed) fails, naming the files.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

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


def reaches(lb, machine, image, snap, inp, fn, tmp, extra=()):
    """Does a plain run from `snap` with `inp` reach `fn`?"""
    p = emu(lb, machine, image, ["--restore", snap, "--input", inp, "--max-insns", "200000", *extra,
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
    if tag == "cm":
        lin = [x for x in path["listed"] if x["kind"] == "branch" and (x["symbol"] or "").startswith("check_lin+")]
        if check(lin, "cm: a symbolic branch in check_lin, for the models"):
            model_cases(lb, machine, image, snap, tmp, solver if z3 else "none",
                        f"{lin[-1]['pc']}#{lin[-1]['occurrence']}")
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
    for name, fn, win in CHECKS:
        target_case(lb, tag, machine, image, snap, tmp, z3, solver, name, win)
    if tag == "cm":
        proofread_cases(lb, machine, image, snap, tmp, z3, solver)


# A stand-in solver (a process per query, the script its argument) whose
# first answer is a lie: every variable the all-zero seed's 0x00, which
# cannot take the flipped branch the other way. Later queries go to REAL
# (z3), or are unsat.
LIAR = """d=$(dirname "$1"); n=$(cat "$d/count" 2>/dev/null || echo 0); echo $((n+1)) > "$d/count"
if [ "$n" != 0 ]; then if [ -n "REAL" ]; then exec REAL "$1"; fi; echo unsat; exit 0; fi
printf 'sat\\n('
for x in $(grep -o 'declare-const v[0-9]*' "$1" | cut -d' ' -f2); do printf '(%s #x00)' "$x"; done
printf ')\\n'
"""


def proofread_cases(lb, machine, image, snap, tmp, z3, solver):
    """FT-13 S3's proofreading fixes, on the Cortex-M3. A solver that lies
    on the first query: caught (`failed`), `sound` false naming it, exit 6
    whatever else (with z3 answering the rest the search goes on, but
    the lie is the seed's first flip, the one win_lin needs: not reached). A search from the snapshot at main (stopped there by a stop
    at a pc, so the next run goes straight into the block) for main: the
    seed, at 0 instructions, the machine left on main. The fuzz source on
    a machine whose unmapped reads are not the fuzz input: refused, exit
    2."""
    seed = os.path.join(tmp, "cm-zero.bin")
    with open(seed, "wb") as f:
        f.write(ZERO)
    liar = os.path.join(tmp, "liar.sh")
    with open(liar, "w") as f:
        f.write(LIAR.replace("REAL", solver if z3 else ""))
    d = os.path.join(tmp, "cm-liar")
    p = emu(lb, machine, image, ["--restore", snap, "--input", seed, "--max-insns", "200000", "--sym", "fuzz",
                                 "--sym-target", "win_lin", "--solve", d, "--solver", f"sh {liar}"])
    try:
        rep = json.load(open(os.path.join(d, "solve.json")))
        s = rep["search"]
    except (OSError, ValueError, KeyError):
        check(False, f"cm liar: no report ({p.returncode}) {p.stderr[-300:]}")
    else:
        named = [l for l in p.stderr.splitlines() if l.startswith("solve: query ") and "failed:" in l]
        check(p.returncode == 6 and rep["sound"] is False and len(rep["unsound"]) == 1
              and s["flips"]["failed"] == 1 and len(named) == 1,
              f"cm target win_lin, the solver's first answer a lie: failed, sound false, exit 6, named on "
              f"stderr; reached {s['reached']} (exit {p.returncode}, unsound {rep['unsound']}, {named})")
    d = os.path.join(tmp, "cm-at-main")
    p = emu(lb, machine, image, ["--restore", snap, "--input", seed, "--max-insns", "200000", "--sym", "fuzz",
                                 "--sym-target", "main", "--solve", d, "--solver", "none", "--json"])
    try:
        rep = json.load(open(os.path.join(d, "solve.json")))
        s = rep["search"]
        stop = json.loads(p.stdout)
    except (OSError, ValueError, KeyError):
        check(False, f"cm at main: no report ({p.returncode}) {p.stderr[-300:]}")
    else:
        check(p.returncode == 0 and s["reached"] and s["by_query"] is None and s["runs"] == 1
              and (stop.get("stop") or {}).get("symbol") == "main" and s["retired"] == stop.get("retired"),
              f"cm target main from the snapshot stopped on main: the seed at 0 instructions, left on main "
              f"(exit {p.returncode}, stop {(stop.get('stop') or {}).get('symbol')}, retired {stop.get('retired')} "
              f"/ {s['retired']})")
    m = json.load(open(machine))
    m["unmapped"] = "log"
    logm = os.path.join(tmp, "cm-log.json")
    with open(logm, "w") as f:
        json.dump(m, f)
    p = emu(lb, logm, image, ["--max-insns", "200000", "--sym", "fuzz", "--sym-target", "win_lin",
                              "--solve", os.path.join(tmp, "cm-log"), "--solver", "none"])
    check(p.returncode == 2 and '"unmapped" is not "fuzz"' in p.stderr,
          f"cm: --sym fuzz on a machine with \"unmapped\": \"log\": refused, exit 2 (exit {p.returncode}: "
          f"{p.stderr.strip()[-200:]})")


def target_case(lb, tag, machine, image, snap, tmp, z3, solver, name, win):
    """`--sym-target win_*` from the all-zero seed: the search alone finds
    the input (S3). Every query counted, none sat+missed or failed; the
    reaching input, run alone, reaches the function. The enumeration
    cannot answer the CRC (32 bits): the search ends with nothing left
    to flip, exit 5, its no-solver queries kept."""
    seed = os.path.join(tmp, f"{tag}-zero.bin")
    with open(seed, "wb") as f:
        f.write(ZERO)
    d = os.path.join(tmp, f"{tag}-target-{name}")
    p = emu(lb, machine, image, ["--restore", snap, "--input", seed, "--max-insns", "200000", "--sym", "fuzz",
                                 "--sym-target", win, "--solve", d, "--solver", solver if z3 else "none"])
    try:
        rep = json.load(open(os.path.join(d, "solve.json")))
        s = rep["search"]
    except (OSError, ValueError, KeyError):
        check(False, f"{tag} target {win}: no report ({p.returncode}) {p.stderr[-300:]}")
        return
    fl = s["flips"]
    want = z3 or name != "crc"
    summary = (f"{s['stopped']} after {s['runs']} run(s), {len(rep['queries'])} query(ies): "
               + ", ".join(f"{v} {k}" for k, v in fl.items() if v) + f" (exit {p.returncode})")
    check(fl["sat_missed"] == 0 and fl["failed"] == 0 and fl["sat_reached"] > 0,
          f"{tag} target {win}: every answer replays, none failed: {summary}")
    if not want:
        check(p.returncode == 5 and not s["reached"] and s["stopped"] == "exhausted" and fl["no_solver"] > 0,
              f"{tag} target {win} by the enumeration: not reached, the CRC's query no-solver: {summary}")
        return
    ok = check(p.returncode == 0 and s["reached"] and s["by_query"] is not None and s["input"],
               f"{tag} target {win} from the zero seed: reached by a solved input "
               f"(generation {s['generation']}): {summary}")
    if ok:
        check(reaches(lb, machine, image, snap, s["input"], win, tmp),
              f"{tag} target {win}: the search's input, run alone from the snapshot, reaches it")


# An MMIO model on the packet's data register: what a load reads is the
# model's transform of the bytes it takes, so its expression must be that
# transform (PLAN.md M33 FT-13's fixes). check_lin's a*3+b == 0x1fe with
# a and b each `bits` bits shifted by `shift`: 4 bits cannot (at most
# 15*3+15), 7 bits shifted by 1 can (a = 170, b = 0).
MODELS = [(4, 0, "unsat"), (7, 1, "sat+reached")]


def model_cases(lb, machine, image, snap, tmp, solver, flip):
    out = os.path.join(tmp, "cm-models-out.json")
    seed0 = os.path.join(tmp, "cm-model-seed-zero.bin")
    open(seed0, "wb").write(ZERO)
    p = emu(lb, machine, image, ["--restore", snap, "--input", seed0, "--max-insns", "200000",
                                 "--mmio-models-out", out])
    try:
        site = [s for s in json.load(open(out))["sites"] if int(s["addr"], 16) == 0x40004000][0]
    except (OSError, ValueError, IndexError):
        check(False, f"cm: the data register's read site, by --mmio-models-out ({p.returncode})")
        return
    for bits, shift, want in MODELS:
        models = os.path.join(tmp, f"cm-model-{bits}-{shift}.json")
        json.dump({"sites": [{"pc": site["pc"], "addr": site["addr"], "model": "bitextract", "bits": bits,
                              "shift": shift}]}, open(models, "w"))
        for sname, byte in (("zero", 0), ("ff", 0xff)):
            seed = os.path.join(tmp, f"cm-model-seed-{sname}.bin")
            open(seed, "wb").write(bytes([byte]) * 16)
            d = os.path.join(tmp, f"cm-model-{bits}-{shift}-{sname}")
            args = ["--restore", snap, "--input", seed, "--max-insns", "200000", "--mmio-models", models,
                    "--sym", "fuzz", "--sym-flip", flip, "--solve", d, "--solver", solver]
            p = emu(lb, machine, image, args)
            try:
                rep = json.load(open(os.path.join(d, "solve.json")))
                q = rep["queries"][0]
                names = re.findall(r"; (fuzz\[\d+\])", open(q["query"]).read()) if q["query"] else []
            except (OSError, ValueError, IndexError):
                check(False, f"cm bitextract {bits}<<{shift} from {sname}: no report ({p.returncode}) {p.stderr[-300:]}")
                continue
            path = rep["path"]
            got = outcome(q)
            ok = check(got == want and sorted(names) == ["fuzz[0]", "fuzz[1]"] and path["stale"] == 0
                       and path["unexplained_reads"] == 0,
                       f"cm bitextract {bits}<<{shift} from the {sname} seed: check_lin flipped: {got} (want "
                       f"{want}) over {names}, stale {path['stale']}, unexplained {path['unexplained_reads']}")
            if ok and want == "sat+reached":
                check(reaches(lb, machine, image, snap, q["input"], "win_lin", tmp, ["--mmio-models", models]),
                      f"cm bitextract {bits}<<{shift} from the {sname} seed: the answer alone reaches win_lin")


# -- S4: the MMIO waits (sym_mmio.c) -------------------------------------------

MMIO_SEED = 64
# What --sym-mmio must make of sym_mmio.c's three read sites, by function.
MMIO_WANT = {
    "sr_poll": ("set", [0x20, 0x0], True),
    "sr_check": ("masked", 0x9, False),
    "dr_read": ("set", [0x3c, 0xa5], False),
}
MMIO_WIN = {0x3c: "win_alt", 0xa5: "win_hs"}


def model_of(m):
    """A report's or a model file's site as (kind, params)."""
    if m["model"] == "set":
        return "set", [int(v, 16) for v in m["values"]]
    if m["model"] == "masked":
        return "masked", int(m.get("bits_mask") or m.get("mask"), 16)
    if m["model"] == "bitextract":
        return "bitextract", (m["bits"], m["shift"])
    return m["model"], None


def mmio_image(image):
    """sym_mmio.c's image beside sym.c's."""
    return image.replace("fz-sym-", "fz-symmmio-")


def mmio_cases(lb, tag, machine, image, tmp, z3, solver):
    """FT-13 S4 (PLAN.md M33): sym_mmio.c's reads, each in a function of
    its own and tested by its caller, are what M24's in-block inference
    leaves at `fuzz`. `--sym-mmio` from the all-zero seed models them from
    what the code after each read tests: SR's poll a wait (a set whose
    first value, 0x20, leaves it, then 0), SR's error bits a `masked` 0x9,
    DR's reply the set of the two constants it is compared with -- each
    `"by": "sym"` in the model file. With those models the zero seed alone
    passes the wait (without them it spins until the input runs out) and
    reaches the reply the set gives first; the other is a target the
    search reaches through the set's index (its expression in the tracker:
    the byte modulo the count), the answer alone reaching it with the
    models. With z3 also from the all-0xff seed, whose reads pass the poll
    at once: no wait, SR's poll a bitextract of bit 5."""
    sv = solver if z3 else "none"
    snap = os.path.join(tmp, f"mm-{tag}.snap")
    p = emu(lb, machine, image, ["--snapshot-at", "pc=main", "--snapshot-out", snap])
    if not check(p.returncode == 0 and os.path.exists(snap), f"mmio {tag}: a snapshot at main ({p.returncode})"):
        return
    seeds = {}
    for name, byte in (("zero", 0), ("ff", 0xff)):
        seeds[name] = os.path.join(tmp, f"mm-{tag}-{name}.bin")
        open(seeds[name], "wb").write(bytes([byte]) * MMIO_SEED)
    base = ["--restore", snap, "--max-insns", "200000"]

    def sym_run(seed, name, extra=()):
        d = os.path.join(tmp, f"mm-{tag}-{name}")
        models = os.path.join(tmp, f"mm-{tag}-{name}-models.json")
        p = emu(lb, machine, image, [*base, "--input", seeds[seed], "--sym-mmio", "--mmio-models-out", models,
                                     "--solve", d, "--solver", sv, *extra])
        try:
            return p, json.load(open(os.path.join(d, "solve.json"))), models
        except (OSError, ValueError):
            check(False, f"mmio {tag} {name}: no report ({p.returncode}) {p.stderr[-300:]}")
            return p, None, models

    p, rep, models = sym_run("zero", "models")
    if rep is None:
        return
    got = {}
    for m in rep["mmio"]["models"]:
        fn = (m["symbol"] or "").split("+")[0]
        got[fn] = m
    for fn, (kind, params, wait) in MMIO_WANT.items():
        m = got.get(fn)
        k = model_of(m) if m else None
        if k and k[0] == "set" and fn == "dr_read":
            k = ("set", sorted(k[1]))
        check(m is not None and k == (kind, params) and m["wait"] == wait,
              f"mmio {tag}: {fn}'s read modelled {kind} {params if not isinstance(params, int) else hex(params)}"
              f"{' (a wait)' if wait else ''}: {k} wait {m and m['wait']}")
    filed = {int(s["pc"], 16): s for s in json.load(open(models))["sites"]}
    ok = all(m and filed.get(int(m["pc"], 16), {}).get("by") == "sym"
             and model_of(filed[int(m["pc"], 16)]) == model_of(m) for m in got.values())
    check(p.returncode == 0 and rep["sound"] and len(got) == 3 and ok,
          f"mmio {tag}: the three models in the file, \"by\": \"sym\", in {rep['mmio']['rounds']} round(s) "
          f"(exit {p.returncode})")
    # M24 leaves them at fuzz: the value crosses a return before a test.
    m24 = os.path.join(tmp, f"mm-{tag}-m24.json")
    emu(lb, machine, image, [*base, "--input", seeds["zero"], "--mmio-models-out", m24])
    try:
        plain = {int(s["pc"], 16): s["model"] for s in json.load(open(m24))["sites"]}
    except (OSError, ValueError):
        plain = {}
    first = [plain.get(int(m["pc"], 16)) for m in got.values()]
    check(first and all(x in ("fuzz", None) for x in first),
          f"mmio {tag}: M24's in-block inference alone leaves them at fuzz (or unread): {first}")
    mm = ["--mmio-models", models]
    check(not reaches(lb, machine, image, snap, seeds["zero"], "win_wait", tmp),
          f"mmio {tag}: without the models the zero seed spins in the wait (win_wait not reached)")
    check(reaches(lb, machine, image, snap, seeds["zero"], "win_wait", tmp, mm),
          f"mmio {tag}: with them it passes the wait (win_wait reached)")
    dr = got.get("dr_read")
    if not dr:
        return
    vals = model_of(dr)[1]
    win_first, win_other = MMIO_WIN.get(vals[0]), MMIO_WIN.get(vals[-1])
    if not check(win_first and win_other, f"mmio {tag}: the reply's set names both replies ({vals})"):
        return
    check(reaches(lb, machine, image, snap, seeds["zero"], win_first, tmp, mm),
          f"mmio {tag}: the zero seed alone with the models reaches {win_first} (the set's first value)")
    for seed in (("zero", "ff") if z3 else ("zero",)):
        p, rep, sm = sym_run(seed, f"target-{seed}", ["--sym-target", win_other])
        if rep is None:
            continue
        s = rep["search"]
        fl = s["flips"]
        summary = (f"{s['stopped']} after {s['runs']} run(s), {len(rep['queries'])} query(ies): "
                   + ", ".join(f"{v} {k}" for k, v in fl.items() if v) + f" (exit {p.returncode})")
        ok = check(p.returncode == 0 and rep["sound"] and s["reached"] and s["by_query"] is not None
                   and fl["sat_missed"] == 0 and fl["failed"] == 0,
                   f"mmio {tag} target {win_other} from the {seed} seed with --sym-mmio: reached by a solved input "
                   f"(generation {s['generation']}): {summary}")
        if ok:
            check(reaches(lb, machine, image, snap, s["input"], win_other, tmp, ["--mmio-models", sm]),
                  f"mmio {tag} target {win_other} from the {seed} seed: the input alone, with the models, reaches it")
        if seed == "ff":
            poll = [m for m in rep["mmio"]["models"] if (m["symbol"] or "").startswith("sr_poll+")]
            check(poll and model_of(poll[0]) == ("bitextract", (1, 5)) and not poll[0]["wait"],
                  f"mmio {tag} from the 0xff seed: the poll passes at once, no wait: sr_poll "
                  f"{poll and model_of(poll[0])}")
    if tag == "cm":
        # S3's finding: the snapshot's stop-at replaced the target's.
        p = emu(lb, machine, image, [*base, "--input", seeds["zero"], "--sym-target", win_other,
                                     "--solve", os.path.join(tmp, "mm-cm-snapat"), "--solver", "none",
                                     "--snapshot-at", "pc=win_wait", "--snapshot-out", os.path.join(tmp, "x.snap")])
        check(p.returncode == 2 and "--snapshot-at pc=" in p.stderr,
              f"mmio cm: --sym-target with --snapshot-at pc= refused, exit 2 (exit {p.returncode}: "
              f"{p.stderr.strip()[-160:]})")


# -- S4's proofreading: a line reader (sym_line.c) ---------------------------

def line_image(image):
    """sym_line.c's image beside sym.c's."""
    return image.replace("fz-sym-", "fz-symline-")


def line_cases(lb, tag, machine, image, tmp, z3, solver):
    """FT-13 S4's proofreading (PLAN.md M33): sym_line.c's data register
    is compared with '\\n' by its loop's exit and range-tested for a digit
    inside the loop, the loop going back through the range test. S4 took
    that for a wait, solved its exit alone and modelled DR `set [0x30,
    0x0]`, 0x0a gone, win_line out of reach. --sym-mmio from the zero seed
    now keeps each branch both ways: '\\n' (recognised through the
    zero-extension, the one constant), a digit and neither. Both win_line
    and win_digit are --sym-target targets reached with --sym-mmio by a
    solved input, which alone with the models reaches them."""
    sv = solver if z3 else "none"
    snap = os.path.join(tmp, f"ln-{tag}.snap")
    p = emu(lb, machine, image, ["--snapshot-at", "pc=main", "--snapshot-out", snap])
    if not check(p.returncode == 0 and os.path.exists(snap), f"line {tag}: a snapshot at main ({p.returncode})"):
        return
    seed = os.path.join(tmp, f"ln-{tag}-zero.bin")
    open(seed, "wb").write(bytes(MMIO_SEED))
    base = ["--restore", snap, "--max-insns", "200000", "--input", seed, "--sym-mmio", "--solver", sv]
    for target in ("win_line", "win_digit"):
        d = os.path.join(tmp, f"ln-{tag}-{target}")
        models = d + "-models.json"
        p = emu(lb, machine, image, [*base, "--sym-target", target, "--mmio-models-out", models, "--solve", d])
        try:
            rep = json.load(open(os.path.join(d, "solve.json")))
        except (OSError, ValueError):
            check(False, f"line {tag} {target}: no report ({p.returncode}) {p.stderr[-300:]}")
            continue
        dr = [m for m in rep["mmio"]["models"] if (m["symbol"] or "").startswith("dr_read+")]
        k = model_of(dr[-1]) if dr else None
        vals = [v & 0xff for v in k[1]] if k and k[0] == "set" else []
        # Each branch both ways: the line's end, a digit, and neither.
        check(dr and dr[-1]["constants"] == 1 and 0x0a in vals and any(0x30 <= v <= 0x39 for v in vals)
              and any(v != 0x0a and not 0x30 <= v <= 0x39 for v in vals),
              f"line {tag} {target}: dr_read's set keeps '\\n', a digit and neither: {k}, wait "
              f"{dr and dr[-1]['wait']}, constants {dr and dr[-1]['constants']}")
        s = rep["search"]
        fl = s["flips"]
        summary = (f"{s['stopped']} after {s['runs']} run(s), {len(rep['queries'])} query(ies): "
                   + ", ".join(f"{v} {k}" for k, v in fl.items() if v) + f" (exit {p.returncode})")
        # The zero seed picks the set's first value, a digit: win_line is
        # the search's to reach.
        ok = check(p.returncode == 0 and rep["sound"] and s["reached"]
                   and (s["by_query"] is not None or target == "win_digit")
                   and fl["sat_missed"] == 0 and fl["failed"] == 0,
                   f"line {tag} target {target} with --sym-mmio: reached "
                   + (f"by a solved input (generation {s['generation']})" if s["by_query"] is not None else "by the seed")
                   + f": {summary}")
        if ok:
            check(reaches(lb, machine, image, snap, s["input"], target, tmp, ["--mmio-models", models]),
                  f"line {tag} target {target}: the input alone, with the models, reaches it")


# -- the P2IM unit tests ------------------------------------------------------

ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
P2IM = os.path.join(ROOT, "firmware", "images", "fuzzware", "01-access-modeling-for-fuzzing", "p2im-unittests")
P2IM_SUMS = os.path.join(HERE, "sym_p2im.sha256")
P2IM_RUNS = 150
# The target search's queries from the all-0x00 seed; the 0xff seed is
# tried for what it reaches itself and a few flips from it.
P2IM_QUERIES = 80
P2IM_QUERIES_FF = 5
# `flip`: S2's coverage-guided flip loop in this script instead (to compare).
P2IM_MODE = os.environ.get("SYM_P2IM_MODE", "target")
# S4: each search with --sym-mmio on the machine as Fuzzware maps it (4
# KiB pages); SYM_P2IM_MMIO=0 is S3's run, to compare. SYM_P2IM_IRQ=1 adds
# its interrupt trigger (round-robin every every_nth_tick): measured, not
# the default -- its answers do not all replay (PLAN.md M33 FT-13 S4).
P2IM_MMIO = os.environ.get("SYM_P2IM_MMIO", "1") != "0" and P2IM_MODE == "target"
P2IM_IRQ = os.environ.get("SYM_P2IM_IRQ", "0") == "1"
mmio_note: list[str] = []
P2IM_SEED = 2048
P2IM_INSNS = "3000000"
LOOP_BOUND = 8
# The cases reached, as measured (PLAN.md M33 FT-13 S2, S3): image,
# testcase. S2's flip loop: 32 of the 66, 17 of them by a solved input;
# S3's target search: those and ARDUINO-SAM3-I2C's Read, 22 by a solved
# input; with z3 also ARDUINO-F103-ADC's Read (34, 23 solved; S2's z3
# reached S2's 32, its answers not needed by these polls). Not reached:
# the 13 interrupt cases (these machines raise none), the K64F images,
# and reads behind a receive interrupt (PLAN.md; S4).
P2IM_REACHED = {
    ("ARDUINO-F103-GPIO", "Read"),
    ("ARDUINO-F103-GPIO", "Set/Clear"),
    ("ARDUINO-F103-PWM", "Write"),
    ("ARDUINO-F103-SPI", "Read"),
    ("ARDUINO-F103-SPI", "Write"),
    ("ARDUINO-SAM3-ADC", "Read"),
    ("ARDUINO-SAM3-DAC", "Write"),
    ("ARDUINO-SAM3-GPIO", "Read"),
    ("ARDUINO-SAM3-I2C", "Read"),
    ("ARDUINO-SAM3-I2C", "Write"),
    ("ARDUINO-SAM3-PWM", "Write"),
    ("ARDUINO-SAM3-SPI", "Read"),
    ("ARDUINO-SAM3-SPI", "Write"),
    ("F103-RIOT-GPIO", "Read"),
    ("F103-RIOT-GPIO", "Set/Clear"),
    ("F103-RIOT-SPI", "Read"),
    ("F103-RIOT-SPI", "Write"),
    ("F103-RIOT-TIMER", "Read"),
    ("F103-RIOT-USART", "Write"),
    ("NUTTX-F103-GPIO", "Read"),
    ("NUTTX-F103-GPIO", "Set/Clear"),
    ("NUTTX-PWM", "Write"),
    ("NUTTX-SPI", "Read"),
    ("NUTTX-USART", "Write"),
    ("SAM3-RIOT-ADC", "Read"),
    ("SAM3-RIOT-DAC", "Write"),
    ("SAM3-RIOT-GPIO", "Read"),
    ("SAM3-RIOT-GPIO", "Set/Clear"),
    ("SAM3-RIOT-PWM", "Write"),
    ("SAM3-RIOT-SPI", "Read"),
    ("SAM3-RIOT-SPI", "Write"),
    ("SAM3-RIOT-TIMER", "Read"),
    ("SAM3-RIOT-USART", "Write"),
}
# S4: --sym-mmio's waits solved on the machine with 4 KiB pages
# (kinetis_mcg_init's polls among them; PLAN.md M33 FT-13).
P2IM_REACHED_MMIO = {
    ("K64F-RIOT-ADC", "Read"),
    ("K64F-RIOT-GPIO", "Read"),
    ("K64F-RIOT-GPIO", "Set/Clear"),
    ("K64F-RIOT-PWM", "Write"),
    ("K64F-RIOT-SPI", "Read"),
    ("K64F-RIOT-SPI", "Write"),
    ("K64F-RIOT-TIMER", "Read"),
    ("K64F-RIOT-USART", "Write"),
}
if P2IM_MMIO:
    P2IM_REACHED = P2IM_REACHED | P2IM_REACHED_MMIO
P2IM_EXPECT = {"none": P2IM_REACHED, "z3": P2IM_REACHED | {("ARDUINO-F103-ADC", "Read")}}
if P2IM_MODE != "target":
    P2IM_EXPECT = {k: v - {("ARDUINO-SAM3-I2C", "Read"), ("ARDUINO-F103-ADC", "Read")} for k, v in P2IM_EXPECT.items()}


def sums_bad():
    """The pinned files that are missing or not as pinned (a partial or
    changed tree: a failure, not a skip)."""
    missing, changed = [], []
    for l in open(P2IM_SUMS):
        if l.startswith("#") or not l.strip():
            continue
        want, rel = l.split(None, 1)
        path = os.path.join(P2IM, rel.strip())
        if not os.path.exists(path):
            missing.append(rel.strip())
        elif hashlib.sha256(open(path, "rb").read()).hexdigest() != want:
            changed.append(rel.strip())
    return missing, changed


def memory_map(cfg_path):
    """config.yml's memory_map regions as (name, base, size, has_file): read
    by hand (its shape is fixed), so the check needs no YAML library."""
    out, cur, inmap = [], None, False
    for l in open(cfg_path):
        if not l.strip():
            continue
        ind = len(l) - len(l.lstrip())
        if ind == 0:
            inmap = l.startswith("memory_map:")
            continue
        if not inmap:
            continue
        k, _, v = l.strip().partition(":")
        if ind == 2:
            cur = {"name": k, "file": False}
            out.append(cur)
        elif k == "base_addr":
            cur["base"] = int(v.strip(), 0)
        elif k == "size":
            cur["size"] = int(v.strip(), 0)
        elif k == "file":
            cur["file"] = True
    return out


def irq_every(cfg_path):
    """config.yml's interrupt trigger: every_nth_tick (all 47 are
    `time_based_fuzzed`, 0x3e8)."""
    for l in open(cfg_path):
        k, _, v = l.strip().partition(":")
        if k == "every_nth_tick":
            return int(v.strip(), 0)
    return None


def p2im_machine(cfg_path, out, fuzzware=False):
    """The machine of a config.yml. `fuzzware` (S4, PLAN.md M33 FT-13):
    as Fuzzware's emulator runs it -- each region mapped in whole 4 KiB
    pages (unicorn's granularity: K64F's .stack region of 0xc94 bytes holds
    newlib's heap past its end) and, with SYM_P2IM_IRQ=1, its interrupt
    trigger, every every_nth_tick instructions, round-robin over the
    enabled interrupts (Fuzzware draws which from the input; that byte
    would be no variable of a concolic run's, so the choice is made
    without one)."""
    page = 0xfff if fuzzware else 0
    mem = [{"name": r["name"], "kind": "rom" if r["file"] else "ram", "base": hex(r["base"]),
             "size": hex((r["size"] + page) & ~page)}
           for r in memory_map(cfg_path) if r["name"] not in ("irq_ret", "mmio", "nvic")]
    flash = [m for m in mem if m["kind"] == "rom"][0]
    m = {"name": "p2im-unittest", "arch": "armv7m", "cpu": "cortex-m3", "memory": mem,
         "flash": flash["name"], "vector_table": flash["base"], "peripherals": [],
         "nvic_irqs": 64, "unmapped": "fuzz"}
    every = irq_every(cfg_path)
    if fuzzware and every and P2IM_IRQ:
        m["interrupts"] = {"mode": "round-robin", "every": every}
    json.dump(m, open(out, "w"), indent=1)


def nm(elf):
    d = {}
    for l in proc.run(["llvm-nm", elf], 60, text=True).stdout.splitlines():
        p = l.split()
        if len(p) == 3:
            d.setdefault(p[2], int(p[0], 16) & ~1)
    return d


def drcov_blocks(path):
    data = open(path, "rb").read()
    i = data.index(b"BB Table:")
    bases = [int(m.group(1), 16) for m in re.finditer(r"^\s*\d+,\s*(0x[0-9a-f]+)", data[:i].decode(), re.M)]
    n = int(re.match(rb"BB Table: (\d+)", data[i:]).group(1))
    body = data[data.index(b"\n", i) + 1:]
    return [(bases[mid] + s, sz) for s, sz, mid in (struct.unpack_from("<IHH", body, 8 * k) for k in range(n))]


def meets(alts, hit):
    """Does a run meet a requirement? `hit(addr)` gives the first index at
    or after a position where addr ran (None: never)."""
    for seq in alts:
        pos = 0
        for a in seq:
            at = hit(a, pos)
            if at is None:
                break
            pos = at + 1
        else:
            return True
    return False


def trace_meets(lb, machine, elf, inp, alts, models=None):
    """The answer alone, no --sym (with the MMIO models it was found
    under, if any): its instruction trace meets the case."""
    want = {a for s in alts for a in s}
    seen = []
    p = proc.popen([lb, "emu", "-M", machine, "--trace", "--input", inp, "--max-insns", P2IM_INSNS,
                    *(["--mmio-models", models] if models else []), elf], 600,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for l in p.stderr:
        if l.startswith(b"pc="):
            pc = int(l[3:].split()[0], 16)
            if pc in want:
                seen.append(pc)
    p.wait()

    def hit(a, pos):
        for i in range(pos, len(seen)):
            if seen[i] == a:
                return i
        return None
    return meets(alts, hit)


def groundtruth():
    rows, cur = [], None
    for r in csv.reader(open(os.path.join(P2IM, "groundtruth.csv")), delimiter="\t"):
        if not r or r[0] == "File":
            continue
        cur = r[0] or cur
        rows.append((cur, r[1].strip(), r[2].strip()))
    return rows


OUTCOMES = ("sat+reached", "sat+missed", "unsat", "no-solver", "failed", "other")


def outcome(q):
    """A flip's outcome, as the check counts it."""
    r = q["result"]
    if r == "sat":
        return "sat+reached" if (q["replay"] or {}).get("verdict") == "reached" else "sat+missed"
    return r if r in OUTCOMES else "other"


def search(lb, machine, elf, cases, tmp, solver, counts, bad):
    """Flip-search an image; returns ({testcase: input} reached, runs,
    inputs): a candidate by the --sym run's block coverage, confirmed by
    the input's own instruction trace. Each flip's outcome is counted in
    `counts`; a sat answer whose replay misses, or a failed one, is a bug
    and goes into `bad`."""
    tag = os.path.basename(elf)[:-4]
    queue = []
    for name, byte in (("00", 0), ("ff", 0xff)):
        s = os.path.join(tmp, f"{tag}-seed{name}.bin")
        with open(s, "wb") as f:
            f.write(bytes([byte]) * P2IM_SEED)
        queue.append(s)
    cov, tried, found = set(), set(), {}
    runs = qi = 0
    while qi < len(queue) and runs < P2IM_RUNS and len(found) < len(cases):
        inp = queue[qi]
        qi += 1
        out = os.path.join(tmp, f"{tag}-r{qi}")
        proc.run([lb, "emu", "-M", machine, elf, "--input", inp, "--max-insns", P2IM_INSNS, "--sym", "fuzz",
                  "--solve", out, "--coverage", out + ".cov"], 300)
        runs += 1
        try:
            listed = json.load(open(os.path.join(out, "solve.json")))["path"]["listed"]
            blocks = drcov_blocks(out + ".cov")
        except (OSError, ValueError):
            continue

        def hit(a, pos, blocks=blocks):
            return 0 if any(s <= a < s + z for s, z in blocks) else None
        for tc, alts in cases.items():
            # Block coverage is unordered: a candidate counts once the
            # input alone, traced, meets the case in order.
            if tc not in found and meets(alts, hit) and trace_meets(lb, machine, elf, inp, alts):
                found[tc] = (inp, None)
        brs = [x for x in listed if x["kind"] == "branch"]
        for x in brs:
            cov.add((x["pc"], x["taken"]))
        for x in reversed(brs):
            if runs >= P2IM_RUNS or len(found) == len(cases):
                break
            key = (x["pc"], not x["taken"])
            if x["occurrence"] > LOOP_BOUND or key in cov or key in tried:
                continue
            tried.add(key)
            fo = os.path.join(tmp, f"{tag}-f{len(tried)}")
            proc.run([lb, "emu", "-M", machine, elf, "--input", inp, "--max-insns", P2IM_INSNS, "--sym", "fuzz",
                      "--solve", fo, "--sym-flip", f"{x['pc']}#{x['occurrence']}", "--solver", solver], 300)
            runs += 1
            try:
                q = json.load(open(os.path.join(fo, "solve.json")))["queries"][0]
            except (OSError, ValueError, IndexError):
                counts["failed"] += 1
                bad.append(f"{tag} {x['pc']}#{x['occurrence']} from {os.path.basename(inp)}: no report")
                continue
            o = outcome(q)
            counts[o] += 1
            if o in ("sat+missed", "failed"):
                d = (q["replay"] or {}).get("diverged") or {}
                bad.append(f"{tag} {x['pc']}#{x['occurrence']} from {os.path.basename(inp)}: {o}"
                           + (f" ({q['message']})" if q.get("message") else "")
                           + (f", first branch otherwise {d.get('pc')}#{d.get('occurrence')}" if d else ""))
            if o == "sat+reached":
                queue.append(q["input"])
                cov.add(key)
    return found, runs, len(queue)


FLIP_NAMES = {"sat_reached": "sat+reached", "sat_missed": "sat+missed", "unsat": "unsat", "no_solver": "no-solver",
              "failed": "failed", "unknown": "other", "timeout": "other"}


def target_search(lb, machine, elf, cases, tmp, solver, counts, bad):
    """`emu --sym-target` per case (S3): each alternative of its
    requirement whole as the target (`--sym-target A,B,...`: its addresses
    in that order), from the all-0x00 seed (at most P2IM_QUERIES queries)
    and then the all-0xff one (P2IM_QUERIES_FF); the reaching input
    confirmed by its own instruction trace in order -- a search that says
    reached and a trace that disagrees is a failure. Returns ({testcase:
    input}, runs, searches)."""
    tag = os.path.basename(elf)[:-4]
    seeds = []
    for name, byte in (("00", 0), ("ff", 0xff)):
        s = os.path.join(tmp, f"{tag}-seed{name}.bin")
        with open(s, "wb") as f:
            f.write(bytes([byte]) * P2IM_SEED)
        seeds.append((name, s))
    found, runs, searches = {}, 0, 0
    for tc, alts in cases.items():
        # Each alternative whole as the target: `--sym-target A,B,...`
        # is reached when its addresses run in that order.
        for alt in alts:
            if tc in found:
                break
            t = ",".join(hex(a) for a in alt)
            for sname, seed in seeds:
                d = os.path.join(tmp, f"{tag}-t{searches}")
                searches += 1
                models = os.path.join(d, "models.json") if P2IM_MMIO else None
                p = proc.run([lb, "emu", "-M", machine, elf, "--input", seed, "--max-insns", P2IM_INSNS, "--sym", "fuzz",
                              "--sym-target", t, "--sym-max-queries",
                              str(P2IM_QUERIES if sname == "00" else P2IM_QUERIES_FF), "--solve", d,
                              *(["--sym-mmio", "--mmio-models-out", models] if models else []),
                              "--solver", solver], 900, text=True, errors="replace")
                try:
                    rep = json.load(open(os.path.join(d, "solve.json")))
                    s = rep["search"]
                except (OSError, ValueError, KeyError):
                    counts["failed"] += 1
                    bad.append(f"{tag} {tc} target {t} from {sname}: no report ({p.returncode})")
                    continue
                runs += s["runs"]
                for k, v in s["flips"].items():
                    counts[FLIP_NAMES[k]] += v
                for q in rep["queries"]:
                    o = outcome(q)
                    if o in ("sat+missed", "failed"):
                        dv = (q["replay"] or {}).get("diverged") or {}
                        bad.append(f"{tag} {q['pc']}#{q['occurrence']} (target {t} from {sname}): {o}"
                                   + (f" ({q['message']})" if q.get("message") else "")
                                   + (f", first branch otherwise {dv.get('pc')}#{dv.get('occurrence')}" if dv else ""))
                if s["reached"]:
                    # The search watched the sequence at every instruction
                    # boundary: its input's own trace must agree.
                    if not trace_meets(lb, machine, elf, s["input"], [alt], models):
                        bad.append(f"{tag} {tc}: target {t} said reached from {sname}, but its input's trace "
                                   "does not meet it")
                        continue
                    found[tc] = (s["input"] if s["by_query"] is not None else seed, models)
                    if models:
                        mm = rep["mmio"]
                        mmio_note.append(f"{tag} {tc}: {len(mm['models'])} model(s) in {mm['rounds']} round(s), "
                                         f"{sum(1 for x in mm['models'] if x['wait'])} wait(s)")
                    break
    return found, runs, searches


def run_p2im(lb, tmp, z3, solver):
    which = "z3" if z3 else "none"
    by = {}
    for f, tc, req in groundtruth():
        by.setdefault(f, []).append((tc, req))
    reached, solved = set(), set()
    counts = {o: 0 for o in OUTCOMES}
    bad = []
    t0 = time.time()
    k64f_attribution(lb, tmp, solver if z3 else "none")
    for f, cases in by.items():
        d = os.path.join(P2IM, f[:-4])
        elf = os.path.join(d, os.path.basename(f))
        tag = os.path.basename(f)[:-4]
        machine = os.path.join(tmp, f"{tag}.json")
        p2im_machine(os.path.join(d, "config.yml"), machine, fuzzware=P2IM_MMIO)
        sy = nm(elf)
        alts = {}
        for tc, req in cases:
            alts[tc] = [[int(e.strip(), 16) if e.strip().startswith("0x") else sy[e.strip()] for e in alt.split("->")]
                        for alt in req.split("||")]
        found, runs, inputs = (target_search if P2IM_MODE == "target" else search)(
            lb, machine, elf, alts, tmp, solver if z3 else "none", counts, bad)
        got = []
        for tc, (inp, models) in sorted(found.items()):
            # Again from the file the report names: what a user would run.
            ok = trace_meets(lb, machine, elf, inp, alts[tc], models)
            check(ok, f"p2im {tag} {tc}: reached; its input alone ({os.path.relpath(inp, tmp)}) meets "
                      f"{dict(cases)[tc]}")
            if ok:
                reached.add((tag, tc))
                got.append(tc if "-seed" not in os.path.basename(inp) else f"{tc} (seed)")
                if "-seed" not in os.path.basename(inp):
                    solved.add((tag, tc))
        print(f"  {tag}: {runs} runs, {inputs} {'searches' if P2IM_MODE == 'target' else 'inputs'}, reached {got or '-'} of {[tc for tc, _ in cases]}", flush=True)
    want = P2IM_EXPECT[which]
    total = sum(len(c) for c in by.values())
    check(want <= reached, f"p2im ({which}): the {len(want)} recorded case(s) reached; "
                           f"missing {sorted(want - reached) or 'none'}")
    more = sorted(reached - want)
    check(True, f"p2im ({which}): {len(reached)} of {total} cases reached, {len(solved)} by a solved input "
                f"(the rest by a seed), {time.time() - t0:.0f} s"
                + (f"; beyond the record (to record): {more}" if more else ""))
    for n in mmio_note:
        print(f"  --sym-mmio: {n}")
    # Every flip: an answer that does not replay is a bug (the concrete
    # run is the truth), and so is a failed query.
    for b in bad[:20]:
        print(f"  flip: {b}")
    check(not bad, f"p2im ({which}): the flips: " + ", ".join(f"{counts[o]} {o}" for o in OUTCOMES)
          + "; every sat answer replays, none failed")


# The search's input that reaches K64F-RIOT-GPIO_INT's 0x10c2#5 (found by
# the S2 search): all zero but these bytes.
K64F_INPUT = {24: 16, 55: 8, 66: 8, 75: 32, 83: 64, 92: 12}


def k64f_attribution(lb, tmp, solver):
    """Every input byte attributed to what took it (PLAN.md M33 FT-13's
    fixes): K64F-RIOT-GPIO_INT's bit-band stores to peripherals read their
    unmapped targets, which takes input. From the zero and the 0xff seed
    the run says so (`unexplained_by`); and the flip of 0x10c2#5, whose
    load reads fuzz[145..148] after a bit-band window took fuzz[141..144],
    is over the load's own bytes, and its answer replays."""
    tag = "K64F-RIOT-GPIO_INT"
    d = os.path.join(P2IM, "K64F", tag)
    elf = os.path.join(d, tag + ".elf")
    machine = os.path.join(tmp, f"{tag}-attr.json")
    p2im_machine(os.path.join(d, "config.yml"), machine)
    seeds = []
    for name, byte, over in (("zero", 0, {}), ("ff", 0xff, {}), ("search", 0, K64F_INPUT)):
        b = bytearray([byte]) * P2IM_SEED
        for k, v in over.items():
            b[k] = v
        s = os.path.join(tmp, f"{tag}-attr-{name}.bin")
        open(s, "wb").write(b)
        seeds.append((name, s))
    for name, s in seeds[:2]:
        out = os.path.join(tmp, f"{tag}-attr-{name}")
        p = proc.run([lb, "emu", "-M", machine, elf, "--input", s, "--max-insns", P2IM_INSNS, "--sym", "fuzz",
                      "--solve", out], 300, text=True, errors="replace")
        try:
            path = json.load(open(os.path.join(out, "solve.json")))["path"]
        except (OSError, ValueError):
            check(False, f"p2im {tag} from the {name} seed: no report ({p.returncode}) {p.stderr[-300:]}")
            continue
        by = path.get("unexplained_by", {})
        check(by.get("bitband", 0) > 0 and path["unexplained_reads"] > 0
              and path["unexplained_bytes"] == sum(by.values()),
              f"p2im {tag} from the {name} seed: the bit-band windows' input is said unattributed "
              f"({path['unexplained_reads']} take(s), {path['unexplained_bytes']} byte(s), {by})")
    out = os.path.join(tmp, f"{tag}-attr-flip")
    p = proc.run([lb, "emu", "-M", machine, elf, "--input", seeds[2][1], "--max-insns", P2IM_INSNS, "--sym", "fuzz",
                  "--sym-flip", "0x10c2#5", "--solve", out, "--solver", solver], 300, text=True, errors="replace")
    try:
        q = json.load(open(os.path.join(out, "solve.json")))["queries"][0]
        names = re.findall(r"; (fuzz\[\d+\])", open(q["query"]).read()) if q["query"] else []
    except (OSError, ValueError, IndexError):
        check(False, f"p2im {tag} 0x10c2#5: no report ({p.returncode}) {p.stderr[-300:]}")
        return
    check(outcome(q) == "sat+reached" and sorted(names) == [f"fuzz[{i}]" for i in range(145, 149)],
          f"p2im {tag} 0x10c2#5 (from the search's input): {outcome(q)}, over {names} (the load's own: "
          f"fuzz[145..148])")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--z3", action="store_true")
    ap.add_argument("--p2im", action="store_true")
    ap.add_argument("--solver")
    ap.add_argument("--keep")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    name = ("sym-p2im" if a.p2im else "sym") + ("-z3" if a.z3 else "")
    if a.p2im:
        if not os.path.isdir(P2IM):
            return proc.skip(f"{name}: skipped (no {os.path.relpath(P2IM, ROOT)}: firmware/fetch.sh)")
        missing, changed = sums_bad()
        if missing or changed:
            # The tree is there but not as pinned: a broken fetch, not a
            # missing prerequisite.
            for what, files in (("missing", missing), ("not as pinned (sha256)", changed)):
                if files:
                    print(f"FAIL  {len(files)} of sym_p2im.sha256's files {what} under "
                          f"{os.path.relpath(P2IM, ROOT)}: {', '.join(files[:8])}{' ...' if len(files) > 8 else ''}")
            print("(firmware/fetch.sh fetches the tree again)")
            return 1
        if not shutil.which("llvm-nm"):
            return proc.skip(f"{name}: skipped (no llvm-nm on the PATH, for the images' symbols: "
                             "LLVM's binutils, an AGENTS.md prerequisite)")
    else:
        missing = [img for _, _, img in ARCHES if not os.path.exists(img)]
        missing += [mmio_image(img) for _, _, img in ARCHES if not os.path.exists(mmio_image(img))]
        missing += [line_image(img) for _, _, img in ARCHES if not os.path.exists(line_image(img))]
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
        if a.p2im:
            run_p2im(lb, tmp, a.z3, solver)
        else:
            for tag, machine, image in ARCHES:
                run_arch(lb, tag, machine, image, tmp, a.z3, solver)
                mmio_cases(lb, tag, machine, mmio_image(image), tmp, a.z3, solver)
                line_cases(lb, tag, machine, line_image(image), tmp, a.z3, solver)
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
