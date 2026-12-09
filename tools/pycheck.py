#!/usr/bin/env python3
"""The Python bindings (python/ladybug, docs/python.md) against one build.

  pycheck.py zig-out/bin/ladybug        run python/tests against that build
  pycheck.py zig-out/bin/ladybug -k snapshot    ... a subset

The gate hands it the ladybug binary it built; the shared library the
bindings need is `../lib/libladybug.so` beside it, which the same
`zig build` installs. The firmware the tests drive is that build's
`bin/hello` (examples/cortex-m/hello.c).

The interpreter is the first of `$LADYBUG_PYTHON`, the active
virtualenv, `.venv/bin/python` in the repository, and this one that has
pytest installed, so a distribution whose system Python has no pytest
only needs a venv (`python3 -m venv .venv && .venv/bin/pip install
pytest`) or `LADYBUG_PYTHON=/path/to/python`.

Exit 0 if every test passed, 1 if any failed, and 2 -- "skipped", to the
gate -- if this build has no library, no example firmware, or no
interpreter with pytest was found.
"""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
TESTS = os.path.join(REPO, "python", "tests")

LIBNAME = {"darwin": "libladybug.dylib", "win32": "ladybug.dll"}.get(sys.platform, "libladybug.so")


def interpreter() -> str | None:
    """The first interpreter with pytest, or None."""
    venv = os.environ.get("VIRTUAL_ENV")
    cands = [
        os.environ.get("LADYBUG_PYTHON"),
        os.path.join(venv, "bin", "python") if venv else None,
        os.path.join(REPO, ".venv", "bin", "python"),
        sys.executable,
    ]
    for c in cands:
        if not c or not os.path.exists(c):
            continue
        r = subprocess.run([c, "-c", "import pytest"], capture_output=True)
        if r.returncode == 0:
            return c
    return None


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    lb = os.path.abspath(argv[0])
    out = os.path.dirname(os.path.dirname(lb))  # .../zig-out
    lib = os.path.join(out, "lib", LIBNAME)
    image = os.path.join(out, "bin", "hello")
    if not os.path.exists(lib):
        print(f"no {lib} in this build (an older commit, or `zig build` did not install it)")
        return 77  # skipped (percommit.py)
    if not os.path.exists(image):
        print(f"no {image} in this build")
        return 77  # skipped (percommit.py)
    python = interpreter()
    if python is None:
        print("no interpreter with pytest: set LADYBUG_PYTHON, or make a .venv (see tools/pycheck.py)")
        return 77  # skipped (percommit.py)
    # LADYBUG_BIN: the MCP server's scaffold and diff run this build.
    env = dict(os.environ, LADYBUG_LIB=lib, LADYBUG_IMAGE=image, LADYBUG_BIN=lb)
    # No .pytest_cache: it would be written into the tree, by every run at once
    # when the gate runs checks side by side.
    r = subprocess.run([python, "-m", "pytest", TESTS, "-q", "-p", "no:cacheprovider"] + argv[1:], env=env)
    return 1 if r.returncode else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
