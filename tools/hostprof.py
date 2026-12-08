#!/usr/bin/env python3
"""Where ladybug's own time goes, from a LADYBUG_HOSTPROF sample file
(src/frontend/hostprof.zig): a flat profile by function, with JIT-compiled guest
code (addresses in no mapped file) as one line.

    LADYBUG_HOSTPROF=/tmp/p.txt ladybug emu ...
    tools/hostprof.py /tmp/p.txt [--top 40]
"""
from __future__ import annotations

import argparse
import bisect
import collections
import subprocess


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("samples")
    ap.add_argument("--top", type=int, default=40)
    a = ap.parse_args(argv)
    maps, addrs = [], []
    for line in open(a.samples):
        if line.startswith("# "):
            f = line[2:].split()
            lo, hi = (int(x, 16) for x in f[0].split("-"))
            path = f[5] if len(f) > 5 else ""
            maps.append((lo, hi, int(f[2], 16), path))
        elif line.strip():
            addrs.append(int(line, 16))
    exe = next(p for _, _, _, p in maps if p.endswith("/ladybug"))
    with open(exe, "rb") as f:
        pie = f.read(18)[16] == 3   # ET_DYN; an ET_EXEC's symbols are absolute
    base = min(lo - off for lo, _, off, p in maps if p == exe) if pie else 0
    syms = []
    for line in subprocess.run(["nm", "-C", "--defined-only", exe], capture_output=True, text=True).stdout.splitlines():
        f = line.split(" ", 2)
        if len(f) == 3 and f[1] in "tTwW":
            syms.append((int(f[0], 16), f[2]))
    syms.sort()
    keys = [s[0] for s in syms]
    hist = collections.Counter()
    for x in addrs:
        m = next((m for m in maps if m[0] <= x < m[1]), None)
        if m is None or not m[3]:
            hist["[jit code]"] += 1
        elif m[3] != exe:
            hist["[" + m[3].rsplit("/", 1)[-1] + "]"] += 1
        else:
            i = bisect.bisect_right(keys, x - base) - 1
            hist[syms[i][1] if i >= 0 else "?"] += 1
    n = len(addrs) or 1
    print(f"{len(addrs)} samples")
    for name, c in hist.most_common(a.top):
        print(f"{100 * c / n:6.2f}%  {name[:150]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
