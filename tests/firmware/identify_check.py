#!/usr/bin/env python3
"""`ladybug identify` against the truth (PLAN.md M28 RH-3).

  identify_check.py --ladybug L [--table] [--json OUT]

Each image is identified as if stripped -- identify never reads the
symbol table, and the PLC is also run with its .symtab and .strtab zeroed
to show it -- and its names are scored against the ELF's own function
symbols:

  precision  named correctly / named (a name is correct when the image has
             a function symbol of that name at that address)
  recall     named correctly / the image's functions whose name some
             signature carries (the library functions identify could know)
  coverage   named correctly / all the image's functions

Images: the P2IM firmware (STM32F4/F1 HAL, newlib; GNU Arm Embedded 6),
AG-7's STM32G474 HAL app (Arm GNU 14.2), ESP-IDF v5.5.6's ESP32-C3 apps
(hello_world and uart_echo are the RISC-V signatures' own sources; crypto
and fuzz are not), and MicroPython for the micro:bit (no symbols: its
count only). The checks hold the measured numbers (PLAN.md M28 RH-3) with
a little slack; `--table` prints them all.

Exit 2 (skipped) without the images or pyelftools.
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
P2IM = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM")

# (name, path, minimum precision, minimum recall): the floors are the
# measured numbers less a little (PLAN.md M28 RH-3 has the measurements).
IMAGES = [
    ("p2im-plc", f"{P2IM}/PLC/PLC.elf", 0.95, 0.67),
    ("p2im-cnc", f"{P2IM}/CNC/CNC.elf", 0.96, 0.50),
    ("p2im-reflow-oven", f"{P2IM}/Reflow_Oven/Reflow_Oven.elf", 0.93, 0.49),
    ("p2im-gateway", f"{P2IM}/Gateway/Gateway.elf", 0.94, 0.51),
    ("p2im-soldering-iron", f"{P2IM}/Soldering_Iron/Soldering_Iron.elf", 0.85, None),
    ("p2im-console", f"{P2IM}/Console/Console.elf", 0.98, 0.83),
    ("p2im-drone", f"{P2IM}/Drone/Drone.elf", 0.98, None),
    ("p2im-robot", f"{P2IM}/Robot/Robot.elf", 0.95, None),
    ("p2im-heat-press", f"{P2IM}/Heat_Press/Heat_Press.elf", None, None),
    ("p2im-steering", f"{P2IM}/Steering_Control/Steering_Control.elf", None, None),
    ("stm32g474-trial", f"{IMG}/agent-trial/stm32g474/app.elf", 0.98, 0.97),
    ("esp32c3-hello_world", f"{IMG}/esp32c3/hello_world/hello_world.elf", 0.98, 0.93),
    ("esp32c3-uart_echo", f"{IMG}/esp32c3/uart_echo/uart_echo.elf", 0.98, 0.94),
    ("esp32c3-crypto", f"{IMG}/esp32c3/crypto/crypto.elf", 0.96, 0.89),
    ("esp32c3-fuzz", f"{IMG}/esp32c3/fuzz/fuzz.elf", 0.98, 0.93),
]
UPY = os.path.join(IMG, "cortex-m/micropython-microbit.elf")
SIGS = os.path.join(ROOT, "src", "analysis", "sigs")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def db_names():
    names = set()
    for f in os.listdir(SIGS):
        if f.endswith(".sig.gz"):
            for ln in gzip.open(os.path.join(SIGS, f), "rt"):
                if ln.startswith("@alias "):
                    names.add(ln.split()[2])
                elif ln[0] not in "#@\n":
                    names.add(ln.split(" ", 1)[0].lstrip("*"))
    return names


def truth(path):
    from elftools.elf.elffile import ELFFile
    e = ELFFile(open(path, "rb"))
    st = e.get_section_by_name(".symtab")
    arm = e["e_machine"] == "EM_ARM"
    t = {}
    if st is None:
        return t
    for s in st.iter_symbols():
        # Size 0 too: an assembler function without .size (newlib's memchr).
        if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int):
            a = s["st_value"] & ~1 if arm else s["st_value"]
            t.setdefault(a, set()).add(s.name)
    return t


def names_of(f):
    return {f["name"], *f.get("aliases", ())}


def identify(lb, path, extra=()):
    r = subprocess.run(["timeout", "-s", "KILL", "600", lb, "identify", path, "--json", *extra],
                       capture_output=True, text=True)
    try:
        return r.returncode, json.loads(r.stdout), r.stderr
    except ValueError:
        return r.returncode, {"_bad": r.stdout[:300]}, r.stderr


def score(j, t, names):
    named = [f for f in j.get("functions", [])]
    good = [f for f in named if names_of(f) & t.get(int(f["address"], 16), set())]
    known = [a for a, ns in t.items() if ns & names]
    by_how = {}
    for f in named:
        ok = bool(names_of(f) & t.get(int(f["address"], 16), set()))
        g, n = by_how.get(f["how"], (0, 0))
        by_how[f["how"]] = (g + ok, n + 1)
    wrong = [(f["address"], f["name"], sorted(t.get(int(f["address"], 16), ()))) for f in named if f not in good]
    return {
        "named": len(named), "correct": len(good), "functions": len(t), "known": len(known),
        "precision": len(good) / len(named) if named else 1.0,
        "recall": len(good) / len(known) if known else 1.0,
        "coverage": len(good) / len(t) if t else 0.0,
        "ambiguous": len(j.get("ambiguous", [])), "by_how": by_how, "wrong": wrong[:8],
        "hal": sum(f["name"].startswith("HAL_") for f in good),
        "hal_known": sum(1 for a, ns in t.items() if ns & names and any(n.startswith("HAL_") for n in ns)),
    }


def strip_copy(src, dst):
    """A copy of an ELF with its symbol and string tables zeroed."""
    from elftools.elf.elffile import ELFFile
    data = bytearray(open(src, "rb").read())
    e = ELFFile(open(src, "rb"))
    for name in (".symtab", ".strtab"):
        s = e.get_section_by_name(name)
        if s is not None:
            data[s["sh_offset"]:s["sh_offset"] + s["sh_size"]] = bytes(s["sh_size"])
    open(dst, "wb").write(data)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--table", action="store_true", help="print every image's numbers")
    ap.add_argument("--json", help="write the numbers here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = subprocess.run([lb, "identify", "--help"], capture_output=True, text=True)
    if "--min-bytes" not in r.stdout:
        print("identify: this ladybug has no identify (before PLAN.md M28): skipped")
        return 77
    try:
        import elftools  # noqa: F401
    except ImportError:
        print("identify: skipped (no pyelftools for the truth)")
        return 77
    present = [x for x in IMAGES if os.path.exists(x[1])]
    if len(present) < len(IMAGES) or not os.path.exists(UPY):
        missing = [os.path.relpath(x[1], ROOT) for x in IMAGES if not os.path.exists(x[1])]
        print(f"identify: skipped (no {', '.join(missing[:3]) or os.path.relpath(UPY, ROOT)}"
              f"{' ...' if len(missing) > 3 else ''})")
        return 77
    names = db_names()
    rows = {}
    for name, path, pmin, rmin in IMAGES:
        rc, j, err = identify(lb, path)
        if not check(rc == 0 and j.get("schema") == "ladybug.identify/1", f"{name}: identify --json (exit {rc}) {err[-200:]}"):
            continue
        s = score(j, truth(path), names)
        rows[name] = s
        line = (f"{name}: precision {s['precision']:.3f} ({s['correct']}/{s['named']}), "
                f"recall {s['recall']:.3f} (of {s['known']} known), coverage {s['coverage']:.3f} "
                f"(of {s['functions']}), HAL {s['hal']}/{s['hal_known']}, ambiguous {s['ambiguous']}")
        ok = (pmin is None or s["precision"] >= pmin) and (rmin is None or s["recall"] >= rmin)
        if not ok:
            line += f"; wrong: {s['wrong']}"
        check(ok, line + (f" (floors {pmin}/{rmin})" if pmin or rmin else " (measured only)"))
    # Stripped for real: the same names.
    tmp = tempfile.mkdtemp(prefix="lb-identify-")
    try:
        plc = IMAGES[0][1]
        bare = os.path.join(tmp, "PLC-stripped.elf")
        strip_copy(plc, bare)
        _, j1, _ = identify(lb, plc)
        _, j2, _ = identify(lb, bare)
        same = [(f["address"], f["name"]) for f in j1.get("functions", [])] == \
               [(f["address"], f["name"]) for f in j2.get("functions", [])]
        check(same and truth(bare) == {}, f"p2im-plc stripped (.symtab and .strtab zeroed): the same {len(j2.get('functions', []))} names")
        # The names feed a run: emu --names on the stripped PLC names the
        # report's PWR.CSR poll (PLAN.md M27 AG-2's stall) by HAL function.
        names = os.path.join(tmp, "plc.identify.json")
        open(names, "w").write(json.dumps(j2))
        m = json.load(open(os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")))
        m["unmapped"] = "log"
        mp = os.path.join(tmp, "plc.json")
        json.dump(m, open(mp, "w"))
        polls = {}
        for tag, extra in (("bare", []), ("named", ["--names", names])):
            rep = os.path.join(tmp, f"{tag}.report.json")
            subprocess.run(["timeout", "-s", "KILL", "300", lb, "emu", "-M", mp, "--max-insns", "3000000",
                            "--mmio-report", rep, *extra, bare], capture_output=True, text=True)
            pats = json.load(open(rep)).get("patterns", [])
            polls[tag] = next((p.get("symbol") for p in pats if p.get("kind") == "poll" and p.get("address") == "0x40007004"), "(no poll)")
        check(polls["bare"] is None and (polls["named"] or "").startswith("HAL_PWREx_EnableOverDrive+"),
              f"emu --names: the stripped PLC's PWR.CSR poll is at {polls['named']} (without names: {polls['bare']})")
        # A raw image: the PLC's flash as a .bin, the base from the finder.
        rc, j3, err = identify(lb, os.path.join(os.path.dirname(plc), "PLC.bin"))
        check(rc == 0 and j3.get("base") == "0x08000000" and len(j3.get("functions", [])) == len(j1.get("functions", [])),
              f"p2im-plc raw PLC.bin: base {j3.get('base')}, {len(j3.get('functions', []))} names")
        # MicroPython: no symbols at all.
        rc, j4, err = identify(lb, UPY)
        n = len(j4.get("functions", []))
        libs = sorted({f["lib"].split(" ")[0] for f in j4.get("functions", []) if f.get("lib")})
        check(rc == 0 and n >= 70, f"micropython-microbit (no symbols): {n} named, from {libs}")
        rows["micropython-microbit"] = {"named": n, "libs": libs}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if a.table:
        print(f"{'image':24} {'prec':>6} {'recall':>6} {'cover':>6} {'named':>6} {'known':>6} {'funcs':>6} {'HAL':>9}  by how (correct/named)")
        for k, s in rows.items():
            if "precision" not in s:
                print(f"{k:24} {'':>6} {'':>6} {'':>6} {s['named']:>6}")
                continue
            hows = " ".join(f"{h}:{g}/{n}" for h, (g, n) in sorted(s["by_how"].items()))
            print(f"{k:24} {s['precision']:6.3f} {s['recall']:6.3f} {s['coverage']:6.3f} {s['named']:6} {s['known']:6} "
                  f"{s['functions']:6} {s['hal']:>4}/{s['hal_known']:<4}  {hows}")
    if a.json:
        json.dump(rows, open(a.json, "w"), indent=1)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"identify: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
