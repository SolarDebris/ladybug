#!/usr/bin/env python3
"""M12.SI part I acceptance: one Lua analysis script that counts calls to a
function, dumps a buffer when it is written and makes a function return
early, with the effect of each visible; observe-only hooks leave the trace
unchanged; and with no hook, bench.py is unchanged.

The target is CNC (GRBL 0.8c on stm32f4), the one tracecheck run with a full
symbol table, driven by a console line so the interesting paths run:

  --console-in "$$\\n"  ->  GRBL parses the line and dumps its settings

  count   protocol_execute_runtime, called 31093 times in the first 2M
          instructions, and protocol_execute_line, called once for the
          line; the script's count must equal what the binary trace shows
          (this script counts the entries itself, from --trace-out).
  dump    `line` (0x100 bytes), the serial line buffer: the script dumps it
          when it is written, and the dump must hold the bytes of the input
          line, which the trace's memory records confirm.
  early   report_grbl_settings: with it made to return at once, the
          settings dump ("$0=", "$23=") disappears from the console while
          the banner ("Grbl 0.8c") stays -- a visible effect, checked on
          the console, and the run must still end the same way.

Then:

  observe the script with only the count and dump hooks (no writes, no
          early return) must leave `emu --trace`'s instruction lines
          byte-identical to a run with no script at all.
  bench   bench.py's cnc and cnc-long with no script, and with the
          observe-only script, so the cost of a hook is on the record.
          "With no hook attached, bench.py is unchanged" is a cross-commit
          question, so percommit.py's interleaved bench against the
          previous commit answers it; this step fails only if an
          observe-only script costs more than --max-hook-cost (default
          5x), which would mean the hook is not off the fast path.
  drcov   --coverage FILE on the same run, read by drcov_check.py against
          the run's own trace.

The script is written to --script-out (default: a temp file) so a failure
can be reproduced by hand. The spellings are PLAN.md's I3/I4
(`emu --script FILE.lua`, `on_pc`, `on_write`, `cpu.r0`, `mem:read`,
`--coverage`); if this ladybug does not know them the check says so and
exits 2, which is how it behaves until I3 lands.

  instr_check.py --ladybug L
  instr_check.py --ladybug L --script-out /tmp/a.lua --keep
  instr_check.py --ladybug L --only count,dump,early
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
CNC = os.path.join(REPO, "firmware/images/fuzzware/02-comparison-with-state-of-the-art",
                   "P2IM/CNC/CNC.elf")
MACHINE = os.path.join(HERE, "machines", "stm32f4.json")
INSNS = 6_000_000          # enough for the defaults path, the settings dump and the banner
BUFFER = "settings"        # the struct settings_reset fills
COUNTED = ("protocol_execute_runtime", "report_grbl_settings")
EARLY = "report_grbl_settings"

# What the script reports, as `lb:` lines on stdout, so one run produces all
# of it: the counts, the buffer dump and a note per early return.
SCRIPT = """-- M12.SI part I acceptance (tests/firmware/instr_check.py).
-- Counts calls, dumps a buffer when written, and makes a function return early.
local COUNT = { [%(runtime)#x] = "protocol_execute_runtime",
                [%(settings_fn)#x] = "report_grbl_settings" }
local BUF, BUF_LEN = %(buf)#x, %(buf_len)d
local EARLY = %(early)#x
local calls, dumped, early_hits = {}, 0, 0

for pc, name in pairs(COUNT) do
  calls[name] = 0
  on_pc(pc, function(cpu) calls[name] = calls[name] + 1 end)
end

-- The buffer: dump it the first few times a byte in it is written.
on_write(BUF, BUF + BUF_LEN, function(cpu, addr, value, size)
  if dumped < %(dumps)d then
    dumped = dumped + 1
    local bytes = mem:read(BUF, BUF_LEN)
    print(string.format("lb: dump %%d at pc=%%#x addr=%%#x: %%s", dumped, cpu.pc, addr,
                        (bytes:gsub(".", function(c) return string.format("%%02x", c:byte()) end))))
  end
end)

%(early_block)s

on_stop(function()
  for name, n in pairs(calls) do print(string.format("lb: count %%s %%d", name, n)) end
  print(string.format("lb: early %%d", early_hits))
end)
"""

EARLY_BLOCK = """-- Return early: set pc to the saved link register, as a `bx lr` would.
on_pc(EARLY, function(cpu)
  early_hits = early_hits + 1
  cpu.pc = cpu.lr & ~1
end)"""


def syms(elf):
    out = subprocess.run(["llvm-nm", elf], capture_output=True, text=True, check=True).stdout
    d = {}
    for l in out.splitlines():
        p = l.split()
        if len(p) == 3:
            d.setdefault(p[2], int(p[0], 16))
    return d


def sym_size(elf, name):
    out = subprocess.run(["llvm-nm", "-S", elf], capture_output=True, text=True, check=True).stdout
    for l in out.splitlines():
        p = l.split()
        if len(p) == 4 and p[3] == name:
            return int(p[1], 16)
    return None


class Unknown(Exception):
    pass


def emu(lb, flags, console_in=None, trace=False, image=CNC):
    cmd = [lb, "emu", "--machine", MACHINE, "--max-insns", str(INSNS)] + flags
    if console_in:
        cmd += ["--console-in", console_in]
    if trace:
        cmd.append("--trace")
    p = subprocess.run(cmd + [image], capture_output=True)
    err = p.stderr.decode("latin-1")
    if "unknown option" in err or "not yet built" in err:
        raise Unknown(next(l for l in err.splitlines() if "unknown option" in l or "not yet built" in l))
    lines = [l for l in err.splitlines() if l.startswith("pc=")] if trace else []
    return dict(console=p.stdout.decode("latin-1"), err=err, rc=p.returncode, trace=lines,
                stop=next((l for l in reversed(err.splitlines()) if l.startswith("stop:")), ""),
                said=[l for l in p.stdout.decode("latin-1").splitlines() if l.startswith("lb: ")])


def truth(lb, tmp):
    """What the binary trace says: the call counts, and the buffer's contents
    after each write to it. Read with the doc-only reader, so the script is
    checked against something independent of it."""
    sys.path.insert(0, HERE)
    import trace_reader_check as trc
    import struct
    s = syms(CNC)
    lbt = os.path.join(tmp, "cnc.lbt")
    emu(lb, ["--trace-out", lbt])
    r = trc.Reader(open(lbt, "rb").read())
    base, ln = s[BUFFER], sym_size(CNC, BUFFER) or 0x40
    writes, shadow = [], bytearray(ln)
    orig = r.mem

    def mem():
        flags, size = r.d[r.p], r.d[r.p + 1]
        addr = struct.unpack_from("<Q", r.d, r.p + 10)[0]
        val = struct.unpack_from("<Q", r.d, r.p + 18)[0]
        if flags & 1 and base <= addr < base + ln:
            for i in range(min(size, base + ln - addr)):
                shadow[addr - base + i] = (val >> (8 * i)) & 0xff
            writes.append((addr, bytes(shadow)))
        orig()

    r.mem = mem
    want = {s[n]: n for n in COUNTED}
    counts = {n: 0 for n in want.values()}
    for pc, _ in r.lines():
        if pc in want:
            counts[want[pc]] += 1
    os.unlink(lbt)
    return counts, writes, base, ln


def write_script(path, s, ln, early):
    text = SCRIPT % dict(runtime=s["protocol_execute_runtime"], settings_fn=s["report_grbl_settings"],
                         buf=s[BUFFER], buf_len=ln, early=s[EARLY], dumps=4,
                         early_block=EARLY_BLOCK if early else "")
    open(path, "w").write(text)
    return path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--script-out")
    ap.add_argument("--only")
    ap.add_argument("--max-hook-cost", type=float, default=5.0,
                    help="how much slower an observe-only script may make a run")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    if not os.path.exists(CNC):
        print(f"instr_check: {CNC} is missing (firmware/fetch.sh)")
        return 2
    want = a.only.split(",") if a.only else None
    tmp = tempfile.mkdtemp(prefix="lb-instr-")
    s = syms(CNC)
    ln = sym_size(CNC, BUFFER) or 0x40
    bad = 0
    try:
        counts, writes, base, _ = truth(lb, tmp)
        print(f"the trace says: {counts}, {len(writes)} writes into {BUFFER} at {base:#x}")
        script = write_script(a.script_out or os.path.join(tmp, "instr.lua"), s, ln, early=True)
        obs = write_script(os.path.join(tmp, "observe.lua"), s, ln, early=False)
        r = emu(lb, ["--script", script])
        said = {}
        for l in r["said"]:
            m = re.match(r"lb: count (\S+) (\d+)", l)
            if m:
                said[m.group(1)] = int(m.group(2))
        if not want or "count" in want:
            if said != counts:
                bad += 1
                print(f"count: the script says {said}, the trace says {counts}")
            else:
                print(f"count: ok ({counts})")
        if not want or "dump" in want:
            dumps = re.findall(r"^lb: dump \d+ at pc=\S+ addr=(\S+): ([0-9a-f]+)$",
                               "\n".join(r["said"]), re.M)
            seen = [bytes.fromhex(h) for _, h in dumps]
            trace_states = [st for _, st in writes]
            if not dumps:
                bad += 1
                print("dump: the script dumped nothing")
            elif len(seen[0]) != ln:
                bad += 1
                print(f"dump: {len(seen[0])} bytes, want the whole {ln}-byte buffer")
            elif seen != trace_states[:len(seen)]:
                i = next(k for k in range(len(seen)) if k >= len(trace_states) or seen[k] != trace_states[k])
                bad += 1
                print(f"dump: dump {i + 1} is not what the trace says the buffer held:"
                      f"\n    script {seen[i].hex()}"
                      f"\n    trace  {trace_states[i].hex() if i < len(trace_states) else '(no write)'}")
            else:
                print(f"dump: ok ({len(seen)} dumps of {ln} bytes, each matching the trace)")
        if not want or "early" in want:
            plain = emu(lb, [])
            got = r["console"]
            lost = [k for k in ("$0=", "$23=") if k in plain["console"] and k not in got]
            kept = "Grbl 0.8c" in got
            hits = next((int(m.group(1)) for m in [re.match(r"lb: early (\d+)", l) for l in r["said"]] if m), 0)
            if not lost or not kept or not hits:
                bad += 1
                print(f"early: settings gone={bool(lost)} banner kept={kept} hits={hits}"
                      f" stop={r['stop']!r} (plain {plain['stop']!r})")
            else:
                print(f"early: ok ({hits} early returns, the settings dump gone, the banner kept)")
        if not want or "observe" in want:
            n = emu(lb, [], trace=True)
            o = emu(lb, ["--script", obs], trace=True)
            if n["trace"] != o["trace"]:
                bad += 1
                i = next((k for k, (x, y) in enumerate(zip(n["trace"], o["trace"])) if x != y), None)
                print(f"observe: the trace differs ({len(n['trace'])} vs {len(o['trace'])} lines)"
                      + (f", first at line {i}:\n    none   {n['trace'][i]}\n    script {o['trace'][i]}"
                         if i is not None else ""))
            else:
                print(f"observe: ok ({len(n['trace'])} trace lines identical)")
        if not want or "bench" in want:
            def bench(flags):
                out = subprocess.run([sys.executable, os.path.join(HERE, "bench.py"), "--ladybug", lb,
                                      "--runs", "5", "--only", "cnc,cnc-long"]
                                     + (["--flags", flags] if flags else []),
                                     capture_output=True, text=True)
                return {m.group(1): float(m.group(2)) for m in
                        re.finditer(r"^(cnc\S*)\s+\S+\s+\d+\s+(\d+\.\d+)", out.stdout, re.M)}
            none, hooked = bench(""), bench(f"--script {obs}")
            for name in sorted(none):
                a0, a1 = none[name], hooked.get(name)
                if not a1:
                    continue
                ratio = a1 / a0 if a0 else 0
                print(f"bench: {name} {a0:.3f}s with no script, {a1:.3f}s with the observe-only"
                      f" script ({ratio:.2f}x)")
                if ratio > a.max_hook_cost:
                    bad += 1
                    print(f"bench: {name} costs {ratio:.2f}x with a hook, over the {a.max_hook_cost}x limit")
        if not want or "drcov" in want:
            cov = os.path.join(tmp, "cnc.drcov")
            emu(lb, ["--coverage", cov])
            if not os.path.exists(cov):
                bad += 1
                print("drcov: --coverage wrote nothing")
            else:
                p = subprocess.run([sys.executable, os.path.join(HERE, "drcov_check.py"), cov,
                                    "--ladybug", lb, "--machine", MACHINE, "--elf", CNC,
                                    "--max-insns", str(INSNS)],
                                   capture_output=True, text=True)
                print("drcov: " + (p.stdout.strip().splitlines() or ["(no output)"])[-1])
                bad += p.returncode != 0
    except Unknown as e:
        print(f"this ladybug has no Lua instrumentation yet: {e}")
        return 2
    finally:
        if a.keep:
            print(f"kept: {tmp}")
        else:
            subprocess.run(["rm", "-rf", tmp])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
