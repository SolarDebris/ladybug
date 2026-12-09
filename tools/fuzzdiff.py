"""The harness of the random differential fuzzers, tools/*_fuzz_diff.py
(PLAN.md M32 ST-11): the image writer, the ladybug runner (every run under
tests/firmware/proc.py's timeout) and the compare loop, so that a new ISA's
fuzzer is its instruction generator, its unicorn stepper and an `Isa`
table.

  machine(d, name, arch, cpu, ...)  a flat RAM machine file in `d`
  emu_trace(lb, machine, path, ...) one `emu --trace` run: (stderr, pc= lines)
  after_states(lines, ...)          ladybug's state after each instruction,
                                    keyed by where execution went next
  Isa                               what differs between ISAs: the trace's pc
                                    width and register syntax, the stop
                                    instruction, a register difference's text
  compare_states(...)               unicorn's steps against those states
  Tally                             the failures, the instructions compared,
                                    the programs skipped; the summary line
  unicorn_campaign(a, isa, ...)     the whole loop: build, run both, compare

Moved here unchanged from a32/a64/thumb_fuzz_diff.py; their output and
verdicts at a given seed are the same (PLAN.md M32 ST-11's Done note says
which seeds were compared).
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import sys
import tempfile
from typing import Callable

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "firmware"))
import proc  # noqa: E402

# An emulator run's timeout (BUG-1 gave the fuzzers 120 s each).
EMU_TIMEOUT = 120


def machine(d, name, arch, cpu, size="64K", **extra) -> str:
    """A machine file in `d`: RAM from 0 of `size`, flash in it, unmapped
    accesses logged; `extra` keys added (fpu=...)."""
    path = os.path.join(d, "m.json")
    m = {"name": name, "arch": arch, "cpu": cpu,
         "memory": [{"name": "ram", "kind": "ram", "base": 0, "size": size}],
         "flash": "ram", "unmapped": "log"}
    m.update(extra)
    with open(path, "w") as f:
        json.dump(m, f)
    return path


def write_image(path, img: bytes):
    with open(path, "wb") as f:
        f.write(img)


def emu_trace(lb, mpath, path, flags=(), timeout=EMU_TIMEOUT) -> tuple:
    """`lb emu --machine mpath --trace FLAGS path`: (its stderr, the pc= lines).
    A run past `timeout` raises subprocess.TimeoutExpired."""
    r = proc.run([lb, "emu", "--machine", mpath, "--trace", *flags, path], timeout, text=True, raises=True)
    return r.stderr, [l for l in r.stderr.splitlines() if l.startswith("pc=")]


@dataclasses.dataclass
class Isa:
    """What the compare loop needs to know of an ISA's trace."""
    pc_digits: int                  # hex digits of the trace's pc=
    reg_rx: str                     # a register in a trace line: (name, hex value)
    stop: str                       # the stop instruction's name in messages ("bkpt", "brk")
    insn_size: Callable             # (body, offset in body) -> bytes of the instruction there
    diff: Callable                  # (reg, ladybug's dict, unicorn's value) -> its text
    last_line: Callable = lambda err: err.splitlines()[-1:]   # what "did not reach" shows
    skipped_why: str = ""           # after "N skipped" in the summary


def after_states(lines, stop_at, isa: Isa) -> dict:
    """ladybug's state after each instruction, keyed by where execution went
    next: the pc of the following trace line (the last one's, `stop_at`)."""
    after = {}
    w = isa.pc_digits
    for k, line in enumerate(lines):
        nxt = int(lines[k + 1][3:3 + w], 16) if k + 1 < len(lines) else stop_at
        after[nxt] = {x: int(v, 16) for x, v in re.findall(isa.reg_rx, line)}
    return after


def where_map(notes, body, body_start, isa: Isa) -> dict:
    """Each generated instruction's note by its address."""
    where, off = {}, body_start
    for n in notes:
        where[off] = n
        off += isa.insn_size(body, off - body_start)
    return where


@dataclasses.dataclass
class Tally:
    failures: int = 0
    checked: int = 0
    skipped: int = 0

    def fail(self, msg=None, quiet_after=None):
        """Count a program that differs; print `msg` unless more than
        `quiet_after` have failed."""
        self.failures += 1
        if msg is not None and (quiet_after is None or self.failures <= quiet_after):
            print(msg)

    def summary(self, programs, isa: Isa):
        print(f"{programs} programs ({self.skipped} skipped{isa.skipped_why}), {self.checked} instructions compared, "
              f"{self.failures} programs differing")
        return 1 if self.failures else 0


def compare_states(t: Tally, prog, uni, after, body_start, where, isa: Isa):
    """unicorn's (pc, state) steps, matched to ladybug's states by the
    address execution reached (unicorn's steps need not line up one to one
    with instructions); the first difference fails the program."""
    for pc, want in uni:
        if pc <= body_start:
            continue
        got = after.get(pc)
        if got is None:
            t.fail(f"program {prog}: unicorn reached 0x{pc:x}, ladybug never did")
            return
        t.checked += 1
        diff = [isa.diff(r, got, want[r]) for r in want if got.get(r) != want[r]]
        if diff:
            prev = max(o for o in where if o < pc)
            t.fail(f"program {prog}, after {where[prev]!r} at 0x{prev:x}: " + ", ".join(diff), quiet_after=10)
            return


def unicorn_campaign(a, isa: Isa, mpath_of: Callable, make: Callable, oracle: Callable, flags=(),
                     oracle_errors=()):
    """`a.programs` programs: make(prog) -> (image, body_start, stop_at,
    body, notes) written to a file and run by ladybug on mpath_of(d)'s
    machine with `flags`, then oracle(image, body_start, stop_at) -> unicorn's
    (pc, state) steps (an exception in `oracle_errors` skips the program);
    every step compared. Prints the summary; the exit status."""
    t = Tally()
    with tempfile.TemporaryDirectory() as d:
        mpath = mpath_of(d)
        path = os.path.join(d, "fw.bin")
        for prog in range(a.programs):
            img, body_start, stop_at, body, notes = make(prog)
            write_image(path, img)
            err, lines = emu_trace(a.ladybug, mpath, path, flags)
            if not err.rstrip().endswith(f"bkpt 0x00 at pc=0x{stop_at:08x}"):
                t.fail(f"program {prog}: ladybug did not reach the final {isa.stop}: {isa.last_line(err)}")
                continue
            try:
                uni = oracle(img, body_start, stop_at)
            except oracle_errors:
                # unicorn refuses an encoding capstone accepted (usually an
                # UNPREDICTABLE one): there is no reference to compare with.
                t.skipped += 1
                continue
            compare_states(t, prog, uni, after_states(lines, stop_at, isa), body_start,
                           where_map(notes, body, body_start, isa), isa)
    return t.summary(a.programs, isa)
