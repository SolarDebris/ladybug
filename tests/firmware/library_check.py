#!/usr/bin/env python3
"""The peripheral model library against scaffold's stubs (PLAN.md M28 RH-1).

  library_check.py --ladybug L [--keep DIR] [--rounds N] [--only T,...]

For each target the same rehosting loop runs twice from the same first
machine (`ladybug scaffold IMAGE`: the memory map, the family's when the
library has one): run with `--mmio-report`, `scaffold --machine --report`
the next round, until scaffold adds nothing -- once with `--no-library`
(a stub per device, the M27 AG-3 behaviour) and once with the library.
"Further" is the report's own measure (`summary`): more distinct device-
access sites reached, no more stuck polls, and the firmware's console.
The first machine is `--reached-only`'s; a third loop starts from
scaffold's own first round, every library model of the family wired
(PLAN.md M32 RE-4), and must get as far in no more rounds.

  plc     P2IM PLC (STM32F429, HAL, no SVD): the library's PWR answers
          HAL_PWREx_EnableOverDrive; it reaches its Modbus loop
  cnc     P2IM CNC (STM32F407, GRBL, no SVD): it prints GRBL's settings
  upy     MicroPython for the micro:bit (nRF51, the trimmed SVD): its REPL
          banner and prompt
  g474    AG-7's STM32G474 HAL trial firmware (its SVD): its banner and
          the clock line, on library models alone
  fe310   AG-7's FE310 trial firmware (freedom-e-sdk, no SVD): the family's
          memory map, the CLINT, "hello world!"

Exit 2 (skipped) without the images (firmware/fetch.sh; the AG-7 trial
images in firmware/images/agent-trial/).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import sys
import tempfile
import time
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
P2IM = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM")
TRIAL = os.path.join(IMG, "agent-trial")

# name: (image, svd, budget, what the library run's console must hold,
#        a symbol the library run's last stop must be in, or None)
TARGETS = {
    "plc": (os.path.join(P2IM, "PLC/PLC.elf"), None, 3_000_000, None, "Modbus"),
    "cnc": (os.path.join(P2IM, "CNC/CNC.elf"), None, 3_000_000, "$0=", "grbl_main"),
    "upy": (os.path.join(IMG, "cortex-m/micropython-microbit.elf"), os.path.join(HERE, "svd", "nrf51-trimmed.svd"),
            3_000_000, "MicroPython v1.9.2", None),
    "g474": (os.path.join(TRIAL, "stm32g474/app.elf"), os.path.join(TRIAL, "stm32g474/STM32G474xx.svd"),
             3_000_000, "SYSCLK 170000000 Hz", None),
    "fe310": (os.path.join(TRIAL, "fe310/hello.elf"), None, 3_000_000, "hello world!", None),
}


def jrun(lb, args, timeout=900):
    rc, out, err = proc.ladybug(lb, args + ["--json"], timeout)
    try:
        return rc, json.loads(out), err
    except ValueError:
        return rc, {"_bad": out[:300], "_err": err[-300:]}, err


def loop(lb, name, image, svd, budget, first, out, library, rounds):
    """The rehosting loop from `first`: one dict per round."""
    sv = ["--svd", svd] if svd else []
    machine = first
    hist = []
    for k in range(1, rounds + 1):
        d = os.path.join(out, f"r{k}")
        os.makedirs(d, exist_ok=True)
        rep = os.path.join(d, "report.json")
        rc, j, _ = jrun(lb, ["emu", "-M", machine, "--max-insns", str(budget), "--mmio-report", rep] + sv + [image])
        r = json.load(open(rep)) if os.path.exists(rep) else {}
        st = j.get("stop", {})
        hist.append({"round": k, "rc": rc, "stop": st.get("kind"), "symbol": st.get("symbol"),
                     "console": j.get("console", ""), "summary": r.get("summary") or {}, "added": []})
        nd = os.path.join(out, f"r{k + 1}")
        rc, sj, err = jrun(lb, ["scaffold", image, "--machine", machine, "--report", rep, "--out", nd, "--force"]
                           + sv + ([] if library else ["--no-library"]))
        if rc != 0:
            hist[-1]["error"] = f"scaffold exit {rc}: {err.strip()[-300:]}"
            break
        added = [(p.get("library") or os.path.basename(p.get("file") or "")) for p in sj.get("plugins", [])]
        hist[-1]["added"] = added
        if not added:
            break
        machine = os.path.join(nd, "machine.json")
    return hist


def target(lb, name, tmp, rounds):
    image, svd, budget, want, want_sym = TARGETS[name]
    out = os.path.join(tmp, name)
    t0 = time.time()
    # The same first machine for both loops: the memory map only
    # (--reached-only: no family models up front, M32 RE-4).
    rc, j, err = jrun(lb, ["scaffold", image, "--out", os.path.join(out, "r0"), "--force", "--reached-only"]
                      + (["--svd", svd] if svd else []))
    if rc != 0:
        return name, [(False, f"{name}: the first scaffold failed: exit {rc} {err.strip()[-300:]}")], 0
    first = os.path.join(out, "r0", "machine.json")
    stub = loop(lb, name, image, svd, budget, first, os.path.join(out, "stubs"), False, rounds)
    lib = loop(lb, name, image, svd, budget, first, os.path.join(out, "library"), True, rounds)
    s, l = stub[-1], lib[-1]
    ss, ls = s["summary"], l["summary"]
    res = []
    line = (f"{name}: stubs {len(stub)} round(s), sites {ss.get('sites')}, stuck {ss.get('stuck_polls')}, "
            f"console {len(s['console'])} B, stop {s['stop']} at {s['symbol']}; library {len(lib)} round(s), "
            f"sites {ls.get('sites')}, stuck {ls.get('stuck_polls')}, console {len(l['console'])} B, "
            f"stop {l['stop']} at {l['symbol']} (family {j.get('family')})")
    further = (ls.get("sites", 0) > ss.get("sites", 0) and ls.get("stuck_polls", 9) <= ss.get("stuck_polls", 0)
               and len(l["console"]) >= len(s["console"]))
    res.append((further and not l.get("error") and not s.get("error"), line + (f" -- {l.get('error') or s.get('error')}" if l.get("error") or s.get("error") else "")))
    first_line = l["console"].strip().splitlines()[0] if l["console"].strip() else ""
    if want:
        res.append((want in l["console"] and want not in s["console"],
                    f"{name}: the library's run prints {want!r} (stubs: {'also' if want in s['console'] else 'no'}): {first_line!r}"))
    if want_sym:
        res.append((want_sym in (l["symbol"] or ""), f"{name}: the library's run is in {l['symbol']} (want {want_sym})"))
    libs = sorted({a for r in lib for a in r["added"] if "." in a and not a.endswith(".lua")})
    res.append((bool(libs), f"{name}: library models wired: {', '.join(libs)}"))
    # M32 RE-4: scaffold's first round without --reached-only wires every
    # library model of the family; the loop from there gets as far, in as
    # many rounds at most.
    rc, fj, err = jrun(lb, ["scaffold", image, "--out", os.path.join(out, "f0"), "--force"]
                       + (["--svd", svd] if svd else []))
    fam_n = sum(1 for p in fj.get("plugins", []) if p.get("wired") == "family")
    fam = loop(lb, name, image, svd, budget, os.path.join(out, "f0", "machine.json"), os.path.join(out, "family"), True, rounds)
    f = fam[-1]
    ok = (rc == 0 and fam_n > 0 and len(fam) <= len(lib) and not f.get("error")
          and (not want or want in f["console"]) and (not want_sym or want_sym in (f["symbol"] or "")))
    res.append((ok, f"{name}: the first round with the family's {fam_n} library models: {len(fam)} round(s) "
                    f"(library loop: {len(lib)}), console {len(f['console'])} B, stop {f['stop']} at {f['symbol']}"
                    f"{', ' + f['error'] if f.get('error') else ''}"))
    return name, res, time.time() - t0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the rounds' files here")
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--only", help="comma-separated targets")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = proc.run([lb, "scaffold", "--help"], 60, text=True)
    if "--no-library" not in r.stdout:
        return proc.skip("library: this ladybug has no model library (before PLAN.md M28 RH-1): skipped")
    names = a.only.split(",") if a.only else list(TARGETS)
    missing = sorted({p for n in names for p in TARGETS[n][:2] if p and not os.path.exists(p)})
    if missing:
        return proc.skip(f"library: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-library-")
    os.makedirs(tmp, exist_ok=True)
    results = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(names)) as ex:
            for name, res, secs in ex.map(lambda n: target(lb, n, tmp, a.rounds), names):
                results.extend(res)
                print(f"  ({name}: {secs:.0f} s)")
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"library: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
