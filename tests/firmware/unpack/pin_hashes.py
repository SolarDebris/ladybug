#!/usr/bin/env python3
"""requirements.txt with every pinned distribution's sha256 from PyPI, for
`pip install --require-hashes` (PLAN.md M33 FT-1).

  pin_hashes.py [tests/firmware/unpack/requirements.txt]

Rewrites the file in place: its comment lines kept, each `name==version`
followed by the hash of every file PyPI has for that release (every
wheel and the sdist), as pip-compile --generate-hashes writes them. Run
after changing a pin.
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))


def hashes(name: str, version: str) -> list[str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=60) as r:
        info = json.load(r)
    out = sorted({u["digests"]["sha256"] for u in info["urls"]})
    if not out:
        raise SystemExit(f"{name}=={version}: no files on PyPI")
    return out


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "requirements.txt")
    with open(path) as f:
        lines = f.read().splitlines()
    out = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            out.append(line)
            continue
        if s.startswith("--hash"):
            continue
        m = re.match(r"([A-Za-z0-9_.\-]+)==([^\s\\]+)", s)
        if not m:
            raise SystemExit(f"not a pin: {line}")
        hs = hashes(m.group(1), m.group(2))
        out.append(f"{m.group(1)}=={m.group(2)} \\")
        out += [f"    --hash=sha256:{h}" + (" \\" if i < len(hs) - 1 else "") for i, h in enumerate(hs)]
    with open(path, "w") as f:
        f.write("\n".join(out) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
