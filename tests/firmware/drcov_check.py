#!/usr/bin/env python3
"""M12.SI I4: check a `--coverage` drcov file the way Lighthouse reads it,
and against the run's own trace.

Format (DynamoRIO drcov, as lighthouse/reader/parsers/drcov.py parses it):

  DRCOV VERSION: 2
  DRCOV FLAVOR: <anything>
  Module Table: version V, count M      (V 2..5; or the v1 "Module Table: M")
  Columns: id, [containing_id,] base, end, entry, [offset,] [checksum, timestamp,] path
  <M rows, ids 0..M-1 in order>
  BB Table: N bbs
  <N x {u32 start, u16 size, u16 mod_id}, little-endian, binary>

start is relative to the module's base. Checks: the header lines and column
names are ones Lighthouse accepts, module ids are dense and in order, the
BB table holds exactly N entries with nothing after, every entry's module
exists and start+size lies inside it. With --elf/--machine it also runs
`emu --trace` and checks the coverage against it: every block start is an
executed pc, and every executed pc inside a module lies in some block.

  drcov_check.py FILE.drcov
  drcov_check.py FILE.drcov --ladybug L --machine M --elf E [--max-insns N] [-- extra emu args]
"""
from __future__ import annotations

import argparse
import re
import struct
import subprocess
import sys
import proc

KNOWN_COLS = {"id", "containing_id", "base", "start", "end", "entry", "offset", "preferred_base",
              "checksum", "timestamp", "path"}


def parse(data: bytes):
    errs = []
    pos = 0

    def line():
        nonlocal pos
        e = data.index(b"\n", pos)
        s = data[pos:e].decode("utf-8", "replace").rstrip("\r")
        pos = e + 1
        return s

    l = line()
    m = re.fullmatch(r"DRCOV VERSION: (\d+)", l)
    if not m or m.group(1) != "2":
        errs.append(f"first line {l!r}: Lighthouse wants 'DRCOV VERSION: 2'")
    l = line()
    if not l.startswith("DRCOV FLAVOR: "):
        errs.append(f"second line {l!r}: want 'DRCOV FLAVOR: ...'")
    l = line()
    m = re.fullmatch(r"Module Table: version (\d+), count (\d+)", l) or re.fullmatch(r"Module Table: (\d+)", l)
    if not m:
        raise ValueError(f"module table header {l!r}")
    if m.lastindex == 2:
        ver, count = int(m.group(1)), int(m.group(2))
        if not 2 <= ver <= 5:
            errs.append(f"module table version {ver}: Lighthouse reads 2..5")
        l = line()
        if not l.startswith("Columns: "):
            raise ValueError(f"want a Columns line, got {l!r}")
        cols = [c.strip() for c in l[len("Columns: "):].split(",")]
        bad = [c for c in cols if c not in KNOWN_COLS]
        if bad:
            errs.append(f"unknown columns {bad}")
        if cols[0] != "id" or cols[-1] != "path":
            errs.append(f"columns must start with id and end with path: {cols}")
    else:
        ver, count = 1, int(m.group(1))
        cols = ["base", "end", "entry", "path"]   # v1 rows: id, base, end, entry, path
        cols = ["id"] + cols
    mods = []
    for i in range(count):
        parts = [p.strip() for p in line().split(",", len(cols) - 1)]
        row = dict(zip(cols, parts))
        mid = int(row["id"])
        if mid != i:
            errs.append(f"module row {i} has id {mid}")
        base = int(row.get("base", row.get("start", "0")), 16)
        end = int(row["end"], 16)
        if end <= base:
            errs.append(f"module {mid}: end {end:#x} <= base {base:#x}")
        mods.append(dict(id=mid, base=base, end=end, path=row["path"]))
    l = line()
    m = re.fullmatch(r"BB Table: (\d+) bbs", l)
    if not m:
        raise ValueError(f"BB table header {l!r}")
    n = int(m.group(1))
    body = data[pos:]
    if len(body) != 8 * n:
        errs.append(f"BB table: {len(body)} bytes for {n} entries (want {8 * n})")
    bbs = []
    for k in range(min(n, len(body) // 8)):
        start, size, mid = struct.unpack_from("<IHH", body, 8 * k)
        if mid >= len(mods):
            errs.append(f"bb {k}: module {mid} of {len(mods)}")
            continue
        md = mods[mid]
        if size == 0 or md["base"] + start + size > md["end"]:
            errs.append(f"bb {k}: {md['base'] + start:#x}+{size} outside module {mid}")
        bbs.append((md["base"] + start, size, mid))
    return dict(version=ver, modules=mods, bbs=bbs), errs


def traced_pcs(a, extra):
    cmd = [a.ladybug, "emu", "--machine", a.machine, "--trace"] + extra
    if a.max_insns:
        cmd += ["--max-insns", str(a.max_insns)]
    p = proc.popen(cmd + [a.elf], 1800, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    pcs = set()
    for l in p.stderr:
        if l.startswith(b"pc="):
            pcs.add(int(l[3:].split()[0], 16))
    p.wait()
    return pcs


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    extra = argv[argv.index("--") + 1:] if "--" in argv else []
    argv = argv[:argv.index("--")] if "--" in argv else argv
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("file")
    ap.add_argument("--ladybug")
    ap.add_argument("--machine")
    ap.add_argument("--elf")
    ap.add_argument("--max-insns", type=int)
    a = ap.parse_args(argv)
    try:
        cov, errs = parse(open(a.file, "rb").read())
    except (ValueError, KeyError) as e:
        print(f"{a.file}: not drcov as Lighthouse reads it: {e}")
        return 1
    print(f"{a.file}: drcov, module table v{cov['version']}, {len(cov['modules'])} modules, {len(cov['bbs'])} blocks")
    for md in cov["modules"]:
        print(f"  module {md['id']}: {md['base']:#x}..{md['end']:#x} {md['path']}")
    if a.ladybug and a.machine and a.elf:
        pcs = traced_pcs(a, extra)
        starts = {b for b, _, _ in cov["bbs"]}
        covered = set()
        for b, s, _ in cov["bbs"]:
            covered.update(range(b, b + s))
        notrun = sorted(starts - pcs)
        inmod = {p for p in pcs if any(m["base"] <= p < m["end"] for m in cov["modules"])}
        missed = sorted(inmod - covered)
        if notrun:
            errs.append(f"{len(notrun)} block starts never executed, first {', '.join(hex(x) for x in notrun[:4])}")
        if missed:
            errs.append(f"{len(missed)} executed pcs in no block, first {', '.join(hex(x) for x in missed[:4])}")
        print(f"  trace: {len(pcs)} distinct pcs, {len(inmod)} inside modules, all covered: {not missed}")
    for e in errs:
        print("  ERROR " + e)
    print("ok" if not errs else f"{len(errs)} problems")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
