"""The harness of the disassembler diffs, tools/*_disas_diff.py (PLAN.md M32
ST-11): ladybug's listing of a buffer of instructions (under
tests/firmware/proc.py's timeout), its lines by address, the five-way
classification against a reference (match, differ, not covered, undefined
in both, undefined in the reference only) and the report, so that a new
ISA's diff is its instruction generator and its reference's text.

  listing(lb, arch, base, data)     `lb disas --arch ARCH --base BASE` of
                                    `data`; exits as the diffs did if it fails
  parse(text, line_re)              {address: text} of the listing's lines
  Tally.add(item, pc, want, mine)   one instruction classified
  Tally.show(...), Tally.coverage() the differences and gaps; the verdict's tail
"""
from __future__ import annotations

import collections
import dataclasses
import os
import sys
import tempfile

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "firmware"))
import proc  # noqa: E402

TIMEOUT = 600


def listing(lb, arch, base, data: bytes, extra=()) -> str:
    """ladybug's disassembly of `data` at `base`: its stdout."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "code.bin")
        with open(path, "wb") as f:
            f.write(data)
        r = proc.run([lb, "disas", "--arch", arch, "--base", hex(base), *extra, path], TIMEOUT, text=True)
    if r.returncode != 0:
        sys.exit(f"ladybug disas failed: {r.stderr}")
    return r.stdout


def parse(text, line_re, value=lambda m: m.group(3).rstrip()) -> dict:
    """{address: value(match)} of each listing line `line_re` matches."""
    out = {}
    for line in text.splitlines():
        m = line_re.match(line)
        if m:
            out[int(m.group(1), 16)] = value(m)
    return out


@dataclasses.dataclass
class Tally:
    stats: collections.Counter = dataclasses.field(default_factory=collections.Counter)
    bad: list = dataclasses.field(default_factory=list)
    gaps: collections.Counter = dataclasses.field(default_factory=collections.Counter)

    def add(self, item, pc, want, mine, mnemonic=lambda want: want.split()[0]):
        """Classify one instruction: the reference's text `want` and
        ladybug's `mine` (None where either has nothing). Returns the class."""
        if want is None and mine is None:
            k = "both undefined"
        elif mine is None:
            k = "gap"
            self.gaps[mnemonic(want)] += 1
        elif want is None:
            k = "MISMATCH"
            self.bad.append((item, pc, "(capstone: undefined)", mine))
        elif want == mine:
            k = "match"
        else:
            k = "MISMATCH"
            self.bad.append((item, pc, want, mine))
        self.stats[k] += 1
        return k

    def show(self, n, fmt, gaps=25, prefix="  "):
        """The first `n` differences, each as fmt(item, pc, want, mine), and
        the gaps' commonest mnemonics."""
        for item, pc, want, mine in self.bad[:n]:
            print(fmt(item, pc, want, mine))
        if self.gaps:
            print(f"{prefix}not covered, by capstone mnemonic:",
                  ", ".join(f"{k} {v}" for k, v in self.gaps.most_common(gaps)))

    def counts(self):
        s = self.stats
        return (f"{s['match']} match, {s['MISMATCH']} differ, {s['gap']} not covered, "
                f"{s['both undefined']} undefined in both")

    def coverage(self):
        s = self.stats
        known = s["match"] + s["gap"] + s["MISMATCH"]
        return f"; coverage {100 * s['match'] / known:.1f}% of what capstone decodes" if known else ""
