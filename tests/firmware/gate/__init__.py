"""The gate's checks, by area (PLAN.md M31 ST-6); percommit.py runs them.

Each area is a module holding its checks and what goes with them:

  CHECKS      the checks (Check below), in the area's report order
  QUICK_TIER  the names (or groups) of its checks in the per-commit tier
  QUICK       name -> the extra arguments that narrow it under --quick,
              or None to drop that job under --quick
  SUMMARY     name -> a function (output, exit code) -> (line, passed)
              where the check's verdict is not its last line and exit code
  and its docstring, whose entries after "--list's entries:" are what
  `percommit.py --list` prints for it.

A new check goes into its area's module (a new area into AREAS); nothing
in percommit.py names a check.
"""
from __future__ import annotations

import dataclasses
import importlib
import os

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # tests/firmware
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
TOOLS = os.path.join(REPO, "tools")


@dataclasses.dataclass
class Check:
    """One job. `cmd` is a script run with this interpreter ({lb} is the
    build, {ref} the reference build, {fast} a ReleaseFast build of the
    code under test for the checks too slow on a Debug one -- never {ref},
    which is another commit --, {json} its recorded traces, {src} the
    build's source tree), or a program when `script` is False. `cpu` is how
    many threads it keeps busy, `mem` roughly its peak in GB, `est` its
    seconds on a Debug build (only the order jobs start in depends on it).
    A check whose `group` is set reports on its group's line."""
    name: str
    cmd: list
    cpu: int = 1
    mem: float = 0.25
    est: float = 60
    script: bool = True
    group: str | None = None


def C(name, cmd, **kw):
    return Check(name, cmd, **kw)


TRACE = [f"{HERE}/tracecheck.py", "--ladybug", "{lb}", "--compare", "{json}", "--ref-ladybug", "{ref}"]
KERNEL = [f"{HERE}/mips/kernel_check.py", "--ladybug", "{lb}", "--max-insns", "20000000", "--fingerprint"]

# The areas, in report order.
AREAS = ("engine", "fuzz", "tooling", "io", "arch", "linux", "esp")


def areas():
    """(name, module) for each area, in report order."""
    return [(a, importlib.import_module(f"{__name__}.{a}")) for a in AREAS]


def entries(mod) -> str:
    """An area's --list entries: its docstring after the marker."""
    return mod.__doc__.split("--list's entries:\n\n", 1)[1].rstrip("\n")
