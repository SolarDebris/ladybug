#!/usr/bin/env python3
"""Writes that land somewhere other than where the instruction aimed must be
reported where the bytes changed, by every observer that reports them.

The three observers, on bench/aliaswrite.c (mps2-an385, which writes one byte
of `target` 64 times through the Cortex-M SRAM bit-band window and `plain`
normally in between):

  trace       docs/trace-format.md flag 6: the mem record's `addr` is the
              byte that changed and `issued` is the window address the guest
              named; the plain writes carry neither.
  hook        docs/instrumentation.md: an `on_write` hook on the byte fires
              for every bit-band write, and one on the window address does
              not fire at all.
  lw          docs/debugger.md: `lw <byte>` names the instruction that wrote
              it through the window, and `goto` that instruction count works.

Each observer is also checked on `plain`, so a change that merely stopped
resolving everything cannot pass.

Where the three disagree about a bit-band write's *size* the check prints
what each says and, with --strict, fails: the doc says one byte, and `lw`
agrees, while the trace record and the hook report the access width. Run
with --strict once that is settled.

Host writes (a plugin's DMA or flash erase, flag 5) are not covered here:
they need a machine whose plugin does one.

  memwatch_check.py --ladybug L [--strict] [--iters 4]
"""
from __future__ import annotations

import argparse
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench  # noqa: E402
import trace_reader_check as trc  # noqa: E402

MACHINE = os.path.join(HERE, "machines", "mps2-an385.json")
WINDOW = 0x22000000
SRAM = 0x20000000


def syms(elf):
    out = subprocess.run(["llvm-nm", elf], capture_output=True, text=True, check=True).stdout
    return {p[2]: int(p[0], 16) for p in (l.split() for l in out.splitlines()) if len(p) == 3}


def bitband(addr, bit):
    return WINDOW + (addr - SRAM) * 32 + bit * 4


def emu(lb, image, flags, stdin=None):
    cmd = [lb, "emu", "--machine", MACHINE] + flags + [image]
    p = subprocess.run(cmd, capture_output=True, input=stdin, errors="replace", text=True)
    return p.stdout, p.stderr


def mem_records(lb, image, tmp):
    """Every write record, as (flags, size, pc, addr, value, old, region, len, issued)."""
    lbt = os.path.join(tmp, "a.lbt")
    emu(lb, image, ["--trace-out", lbt])
    r = trc.Reader(open(lbt, "rb").read())
    rows = []
    orig = r.mem

    def mem():
        p = r.p
        flags, size = r.d[p], r.d[p + 1]
        pc, addr, value = (struct.unpack_from("<Q", r.d, p + o)[0] for o in (2, 10, 18))
        o = p + 26
        old = None
        if flags & 8:
            old = struct.unpack_from("<Q", r.d, o)[0]
            o += 8
        region = struct.unpack_from("<H", r.d, o)[0]
        o += 2
        hlen = issued = None
        if flags & 32:
            hlen = struct.unpack_from("<Q", r.d, o)[0]
            o += 8
        if flags & 64:
            issued = struct.unpack_from("<Q", r.d, o)[0]
        if flags & 1:
            rows.append(dict(flags=flags, size=size, pc=pc, addr=addr, value=value, old=old,
                             region=region, hlen=hlen, issued=issued))
        orig()

    r.mem = mem
    for _ in r.lines():
        pass
    os.unlink(lbt)
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--iters", type=int, default=4)
    ap.add_argument("--strict", action="store_true",
                    help="also fail where the three observers disagree about a bit-band write's size")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    image = bench.build_loop(a.iters, "aliaswrite")
    s = syms(image)
    target, plain = s["target"], s["plain"]
    want_hits = a.iters * 16          # the firmware sets and clears 8 bits per iteration
    bad = []
    note = []
    tmp = tempfile.mkdtemp(prefix="lb-mw-")
    try:
        # -- the trace
        rows = mem_records(lb, image, tmp)
        al = [r for r in rows if r["addr"] == target and r["issued"] is not None]
        plainrows = [r for r in rows if r["addr"] == plain]
        if len(al) != want_hits:
            bad.append(f"trace: {len(al)} aliased writes to target, want {want_hits}")
        elif not all(r["issued"] == bitband(target, b) for r, b in
                     zip(al, [b for _ in range(a.iters) for half in (0, 1) for b in range(8)])):
            got = [hex(r["issued"]) for r in al[:4]]
            bad.append(f"trace: issued addresses are not the window's: {got}")
        if any(r["issued"] is not None or r["flags"] & 64 for r in plainrows):
            bad.append("trace: a plain write to `plain` is marked aliased")
        if not plainrows:
            bad.append("trace: no writes to `plain` at all")
        sizes = {r["size"] for r in al}
        if sizes != {1}:
            msg = (f"a bit-band write's size is {sorted(sizes)} in the trace record"
                   f" (value {al[0]['value']:#x} is the one target byte), the doc says 1")
            (bad if a.strict else note).append("size: " + msg)

        # -- an on_write hook, on the byte and on the window
        script = os.path.join(tmp, "w.lua")
        open(script, "w").write(f"""
local onbyte, onwindow, size_seen = 0, 0, {{}}
on_write({target:#x}, {target + 1:#x}, function(cpu, addr, value, size)
  onbyte = onbyte + 1
  size_seen[size] = (size_seen[size] or 0) + 1
  if addr ~= {target:#x} then print(string.format("lb: hook addr=%#x, want %#x", addr, {target:#x})) end
end)
on_write({bitband(target, 0):#x}, {bitband(target, 7) + 4:#x}, function() onwindow = onwindow + 1 end)
local onplain = 0
on_write({plain:#x}, {plain + 4:#x}, function() onplain = onplain + 1 end)
on_stop(function()
  local sizes = {{}}
  for sz, n in pairs(size_seen) do sizes[#sizes + 1] = string.format("%d x%d", sz, n) end
  table.sort(sizes)
  print(string.format("lb: byte %d window %d plain %d sizes %s",
                      onbyte, onwindow, onplain, table.concat(sizes, ",")))
end)
""")
        out, err = emu(lb, image, ["--script", script])
        said = [l for l in out.splitlines() if l.startswith("lb: ")]
        m = next((re.match(r"lb: byte (\d+) window (\d+) plain (\d+) sizes (.*)", l) for l in said
                  if l.startswith("lb: byte")), None)
        if "unknown option" in err:
            note.append("hook: this build has no --script, skipped")
        elif not m:
            bad.append(f"hook: no report from the script: {said or err.strip().splitlines()[-1:]}")
        else:
            onbyte, onwindow, onplain, hook_sizes = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
            for l in said:
                if l.startswith("lb: hook addr="):
                    bad.append("hook: " + l[4:])
            # +1: the .bss clear writes the byte once before main runs.
            if onbyte not in (want_hits, want_hits + 1):
                bad.append(f"hook: a hook on the byte fired {onbyte} times, want {want_hits} (+1 for .bss)")
            if onwindow:
                bad.append(f"hook: a hook on the window address fired {onwindow} times, want 0")
            if not onplain:
                bad.append("hook: a hook on `plain` never fired")
            if not hook_sizes.startswith("1 x"):
                (bad if a.strict else note).append(f"size: the hook reports sizes {hook_sizes}, the doc says 1")

        # -- the debugger's lw
        out, err = emu(lb, image, ["-b", "0x334"], stdin=f"c\nlw {target:#x}\nlw {plain:#x}\nq\n")
        lw = [l for l in (out + err).splitlines() if f"{target:#x}" in l and "last written" in l]
        lwp = [l for l in (out + err).splitlines() if f"{plain:#x}" in l and "last written" in l]
        if not lw:
            bad.append(f"lw: nothing for the bit-band byte: {(out + err).strip().splitlines()[-2:]}")
        else:
            n = re.search(r"instruction (\d+)", lw[0])
            b = re.search(r"\((\d+) byte", lw[0])
            if not n:
                bad.append("lw: no instruction count in " + lw[0].strip())
            if b and b.group(1) != "1":
                (bad if a.strict else note).append(f"size: lw says {b.group(1)} bytes for the bit-band write")
            if n:
                out2, err2 = emu(lb, image, ["-b", "0x334"],
                                 stdin=f"c\nlw {target:#x}\ngoto {n.group(1)}\nr\nq\n")
                if "stepped to" not in (out2 + err2) and "retired" not in (out2 + err2):
                    bad.append(f"lw: `goto {n.group(1)}` did not move: {(out2 + err2).strip().splitlines()[-2:]}")
        if not lwp:
            bad.append("lw: nothing for `plain`")
        print(f"trace: {len(al)} aliased writes to target (issued through the window), "
              f"{len(plainrows)} plain writes")
        if m:
            print(f"hook: byte {onbyte}, window {onwindow}, plain {onplain}")
        if lw:
            print("lw:    " + lw[0].strip()[:120])
        for l in note:
            print("note:  " + l)
        for l in bad:
            print("FAIL:  " + l)
        print("ok" if not bad else f"{len(bad)} problem(s)")
        return 1 if bad else 0
    finally:
        subprocess.run(["rm", "-rf", tmp])


if __name__ == "__main__":
    sys.exit(main())
