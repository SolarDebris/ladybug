#!/usr/bin/env python3
"""The Ghidra and IDA importers' input, and the Ghidra one headless
(PLAN.md M28 PK-2).

  ghidra_check.py --ladybug L [--ghidra DIR] [--keep DIR]

  data     what tools/ghidra/LadybugImport.java and tools/ida/ladybug_import.py
           read, from this ladybug: `triage --json` of the stripped PLC
           (identify's names, the device map) and of MicroPython with the
           trimmed nRF51 SVD (`peripherals` with registers), `identify
           --json`, and `emu --coverage`'s drcov as Lighthouse parses it
           (its header, a module per segment named by the image's file
           name, 8-byte entries inside the module)
  ghidra   analyzeHeadless imports each image with no analysis, runs
           LadybugImport (the JSON and the drcov) and tests/firmware/ghidra/
           LadybugDump: the functions carry identify's names, the device
           accesses are references with comments, the SVD's peripherals
           are volatile memory blocks with register labels, every covered
           block is bookmarked

Ghidra is found at --ghidra, $GHIDRA_INSTALL_DIR or /opt/ghidra; without it
the data checks run alone and say so. The IDA script is not run (no IDA
here): its input is the same data. Exit 2 (skipped) without the images.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
PLC = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM/PLC/PLC.elf")
UPY = os.path.join(IMG, "cortex-m/micropython-microbit.elf")
NRF_SVD = os.path.join(HERE, "svd", "nrf51-trimmed.svd")
PLC_MACHINE = os.path.join(HERE, "fuzz", "machines", "p2im-plc.json")
TOOLS = os.path.join(ROOT, "tools", "ghidra")
DUMP = os.path.join(HERE, "ghidra")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def run(cmd, timeout=600):
    return subprocess.run(["timeout", "-s", "KILL", str(timeout), *cmd], capture_output=True, text=True)


def jrun(cmd):
    r = run(cmd)
    try:
        return r.returncode, json.loads(r.stdout)
    except ValueError:
        return r.returncode, {"_bad": r.stdout[:300] + r.stderr[-300:]}


def drcov(path):
    """Parse a drcov file as Lighthouse does: (modules, blocks)."""
    data = open(path, "rb").read()
    pos, lines = 0, []
    while True:
        nl = data.index(b"\n", pos)
        line = data[pos:nl].decode()
        pos = nl + 1
        lines.append(line)
        if line.startswith("BB Table:"):
            break
    assert lines[0].startswith("DRCOV VERSION: 2"), lines[0]
    assert lines[1].startswith("DRCOV FLAVOR:"), lines[1]
    head = lines[2]
    assert head.startswith("Module Table: version 2, count "), head
    assert lines[3] == "Columns: id, base, end, entry, path", lines[3]
    mods = []
    for ln in lines[4:-1]:
        mid, base, end, entry, p = [x.strip() for x in ln.split(",", 4)]
        mods.append((int(mid), int(base, 16), int(end, 16), p))
    n = int(lines[-1].split()[2])
    bbs = [struct.unpack_from("<IHH", data, pos + 8 * i) for i in range(n)]
    assert pos + 8 * n == len(data), (pos, n, len(data))
    return mods, bbs


def strip_copy(src, dst):
    from elftools.elf.elffile import ELFFile
    data = bytearray(open(src, "rb").read())
    e = ELFFile(open(src, "rb"))
    for name in (".symtab", ".strtab"):
        s = e.get_section_by_name(name)
        if s is not None:
            data[s["sh_offset"]:s["sh_offset"] + s["sh_size"]] = bytes(s["sh_size"])
    open(dst, "wb").write(data)


def find_ghidra(arg):
    for d in (arg, os.environ.get("GHIDRA_INSTALL_DIR"), "/opt/ghidra"):
        if d and os.path.exists(os.path.join(d, "support", "analyzeHeadless")):
            return os.path.join(d, "support", "analyzeHeadless")
    return shutil.which("analyzeHeadless")


def project_dir(tmp):
    """Where Ghidra's throwaway project goes: Ghidra refuses a path with an
    element starting with '.' (percommit's scratch is under
    tests/firmware/.cache), so then $LADYBUG_GHIDRA_PROJECTS or a fresh
    directory in /tmp (removed after)."""
    if not any(p.startswith(".") for p in os.path.abspath(tmp).split(os.sep) if p):
        return tmp, False
    base = os.environ.get("LADYBUG_GHIDRA_PROJECTS") or "/tmp"
    return tempfile.mkdtemp(prefix="lb-ghidra-proj-", dir=base), True


def headless(ah, tmp, name, image, script_args, timeout=600):
    out = os.path.join(tmp, f"{name}.dump.json")
    proj, own = project_dir(tmp)
    try:
        return _headless(ah, proj, name, image, script_args, out, timeout)
    finally:
        if own:
            shutil.rmtree(proj, ignore_errors=True)


def _headless(ah, tmp, name, image, script_args, out, timeout):
    r = run([ah, tmp, f"proj_{name}","-import", image, "-overwrite", "-noanalysis",
             "-processor", "ARM:LE:32:Cortex", "-scriptPath", f"{TOOLS};{DUMP}",
             "-postScript", "LadybugImport.java", *script_args,
             "-postScript", "LadybugDump.java", out, "-deleteProject"], timeout)
    log = r.stdout + r.stderr
    try:
        return json.load(open(out)), log
    except (OSError, ValueError):
        return None, log


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--ghidra", help="a Ghidra installation (default $GHIDRA_INSTALL_DIR, /opt/ghidra)")
    ap.add_argument("--keep", help="keep the outputs here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    if "--max-blocks" not in run([lb, "triage", "--help"]).stdout:
        print("ghidra: this ladybug has no triage (before PLAN.md M28): skipped")
        return 77
    missing = [p for p in (PLC, UPY) if not os.path.exists(p)]
    if missing:
        print(f"ghidra: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
        return 77
    try:
        import elftools  # noqa: F401
    except ImportError:
        print("ghidra: skipped (no pyelftools)")
        return 77
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-ghidra-")
    os.makedirs(tmp, exist_ok=True)
    try:
        bare = os.path.join(tmp, "PLC.elf")
        strip_copy(PLC, bare)
        rc, tj = jrun([lb, "triage", bare, "--json"])
        tpath = os.path.join(tmp, "plc.triage.json")
        json.dump(tj, open(tpath, "w"))
        named = {f["name"]: f["address"] for f in (tj.get("identify") or {}).get("functions", [])}
        dm = tj.get("device_map") or {}
        n_acc = sum(len(f["accesses"]) for f in dm.get("functions", []))
        check(rc == 0 and "HAL_RCC_OscConfig" in named and n_acc > 50 and tj.get("symbols") == 0,
              f"data: triage of the stripped PLC: {len(named)} names (HAL_RCC_OscConfig at {named.get('HAL_RCC_OscConfig')}), "
              f"{n_acc} device accesses in {len(dm.get('functions', []))} functions")
        rc, ij = jrun([lb, "identify", bare, "--json"])
        check(rc == 0 and {f["name"]: f["address"] for f in ij.get("functions", [])} == named,
              f"data: identify --json names the same {len(ij.get('functions', []))} functions")
        rc, uj = jrun([lb, "triage", UPY, "--svd", NRF_SVD, "--json"])
        upath = os.path.join(tmp, "upy.triage.json")
        json.dump(uj, open(upath, "w"))
        pers = {p["name"]: p for p in uj.get("peripherals", [])}
        clock = pers.get("CLOCK", {})
        check(rc == 0 and clock.get("base") == "0x40000000" and
              any(r["name"] == "EVENTS_LFCLKSTARTED" and r["address"] == "0x40000104" for r in clock.get("registers", [])),
              f"data: triage --svd: {len(pers)} peripherals, CLOCK at {clock.get('base')} with {len(clock.get('registers', []))} registers")
        # drcov, as Lighthouse reads it.
        m = json.load(open(PLC_MACHINE))
        m["unmapped"] = "log"
        mp = os.path.join(tmp, "plc.json")
        json.dump(m, open(mp, "w"))
        cov = os.path.join(tmp, "PLC.drcov")
        r = run([lb, "emu", "-M", mp, "--max-insns", "300000", "--coverage", cov, bare])
        mods, bbs = drcov(cov)
        inside = all(mods[mod][1] + s < mods[mod][2] for s, _, mod in bbs)
        check(mods and os.path.basename(mods[0][3]) == "PLC.elf" and mods[0][1] == 0x08000000 and bbs and inside,
              f"data: drcov (Lighthouse's v2 module table): {len(mods)} module(s) {[(hex(b), os.path.basename(p)) for _, b, _, p in mods]}, "
              f"{len(bbs)} blocks, all inside their module")

        ah = find_ghidra(a.ghidra)
        if ah is None:
            check(True, "ghidra: not installed (--ghidra, $GHIDRA_INSTALL_DIR, /opt/ghidra): the importers' data above is all that was tested")
        else:
            dump, log = headless(ah, tmp, "plc", bare, [tpath, cov])
            if check(dump is not None, f"ghidra: analyzeHeadless ({ah}) ran LadybugImport and LadybugDump on the PLC"
                     + ("" if dump is not None else f": {log[-600:]}")):
                plc_checks(dump, named, dm, bbs)
            dump2, log2 = headless(ah, tmp, "upy", UPY, [upath])
            if check(dump2 is not None, "ghidra: analyzeHeadless on MicroPython with the SVD's peripherals"
                     + ("" if dump2 is not None else f": {log2[-600:]}")):
                # POWER and CLOCK share 0x40000000 on the nRF51: one block,
                # the first peripheral's name, both's register labels.
                blk = [b for b in dump2["blocks"] if b["volatile"] and int(b["start"], 16) <= 0x40000104 < int(b["start"], 16) + b["size"]]
                lab = [s for s in dump2["imported_symbols"] if s == "CLOCK_EVENTS_LFCLKSTARTED@0x40000104"]
                check(blk and lab,
                      f"ghidra: SVD peripherals as volatile blocks: {blk[:1]} holds CLOCK's registers, label {lab[:1]}; "
                      f"{sum(1 for b in dump2['blocks'] if b['volatile'])} volatile blocks")
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"ghidra: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


def plc_checks(dump, named, dm, bbs):
    """What the PLC's Ghidra program holds after the import."""
    gf = {f["address"]: f["name"] for f in dump["functions"]}
    want = {v: k for k, v in named.items()}
    hit = sum(1 for addr, nm in want.items() if gf.get(addr) == nm)
    check(hit >= len(want) * 0.95,
          f"ghidra: {hit} of identify's {len(want)} names are Ghidra functions of that name "
          f"(HAL_RCC_OscConfig: {gf.get(named.get('HAL_RCC_OscConfig'))})")
    pcs = {(x["pc"], x["address"]) for f in dm.get("functions", []) for x in f["accesses"]}
    refs = {(r["from"], r["to"]) for r in dump["refs"]}
    cm = [r for r in dump["refs"] if r.get("comment", "").startswith(("reads ", "writes "))]
    check(dump["imported_refs"] >= len(pcs) * 0.95 and len(pcs & refs) >= min(len(refs), len(pcs)) * 0.95 and cm,
          f"ghidra: {dump['imported_refs']} imported references for {len(pcs)} device accesses, e.g. {cm[:1]}")
    in_mod = sum(1 for s, _, mod in bbs if mod == 0)
    check(dump["coverage_bookmarks"] == in_mod,
          f"ghidra: {dump['coverage_bookmarks']} coverage bookmarks for {in_mod} drcov blocks")


if __name__ == "__main__":
    sys.exit(main())
