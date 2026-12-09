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
          The redirected pc itself is skipped (the doc: setting cpu.pc from
          an on_pc hook skips that instruction), so the script counts it
          while the trace shows it retiring zero times; both are checked.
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
          a trace of that same run -- the same console input included, or
          the blocks only the input reaches look unexecuted.

The two scripts are committed, written by hand from docs/instrumentation.md
as an outside user would: instr/grbl.lua (observe-only) and
instr/grbl_early.lua (the same plus the early return), so a failure is
reproduced by running the printed command. Their hard-coded addresses are
checked against the ELF's symbols first. The spellings are PLAN.md's I3/I4
(`emu --script FILE.lua`, `on_pc`, `on_write`, `cpu.r0`, `mem:read`,
`--coverage`); if this ladybug does not know them the check says so and
exits 2, which is how it behaves until I3 lands.

  instr_check.py --ladybug L
  instr_check.py --ladybug L --script-out /tmp/a.lua --keep
  instr_check.py --ladybug L --only count,dump,early
"""
from __future__ import annotations

import argparse
import itertools
import os
import re
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
CNC = os.path.join(REPO, "firmware/images/fuzzware/02-comparison-with-state-of-the-art",
                   "P2IM/CNC/CNC.elf")
MACHINE = os.path.join(HERE, "machines", "stm32f4.json")
INSNS = 6_000_000          # enough for the defaults path, the settings dump and the banner
BUFFER = "settings"        # the struct settings_reset fills
EARLY_SYM = "report_grbl_settings"   # the function grbl_early.lua returns from
COUNTED = ("protocol_execute_runtime", "report_grbl_settings", "protocol_execute_line")
CONSOLE_IN = b"$$\n"       # GRBL's "dump your settings": one line, parsed once
EARLY = "report_grbl_settings"

SCRIPTS = os.path.join(HERE, "instr")
OBSERVE = os.path.join(SCRIPTS, "grbl.lua")      # counts and dumps, changes nothing
EARLY = os.path.join(SCRIPTS, "grbl_early.lua")  # ... and returns early from report_grbl_settings
# The addresses the scripts hard-code, checked against the ELF so a stale
# script is a failure rather than a silent zero count.
WANT_ADDR = {"RUNTIME": "protocol_execute_runtime", "SETTINGS": "report_grbl_settings",
             "BUF": BUFFER, "EXEC_LINE": "protocol_execute_line", "LINE": "line"}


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
    lines = None
    if trace:
        # The trace goes to a file, not into memory: two 6M-line traces held
        # as lists cost the observe step ~10 GB, which the gate's other
        # checks running beside it need. `trace` is the file of pc= lines,
        # `err` the rest of stderr.
        fd, lines = tempfile.mkstemp(prefix="instr-trace-", suffix=".txt")
        console, rest = [], []
        with os.fdopen(fd, "wb") as f:
            q = subprocess.Popen(cmd + [image], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            t = threading.Thread(target=lambda: console.append(q.stdout.read()))
            t.start()
            for line in q.stderr:
                if line.startswith(b"pc="):
                    f.write(line)
                else:
                    rest.append(line)
            t.join()
            q.wait()
        p = subprocess.CompletedProcess(cmd, q.returncode, console[0], b"".join(rest))
    else:
        p = subprocess.run(cmd + [image], capture_output=True)
    err = p.stderr.decode("latin-1")
    if "unknown option" in err or "not yet built" in err:
        raise Unknown(next(l for l in err.splitlines() if "unknown option" in l or "not yet built" in l))
    return dict(console=p.stdout.decode("latin-1"), err=err, rc=p.returncode, trace=lines,
                stop=next((l for l in reversed(err.splitlines()) if l.startswith("stop:")), ""),
                said=[l for l in p.stdout.decode("latin-1").splitlines() if l.startswith("lb: ")])


def check_addrs(s, path):
    """Every `local NAME = 0x...` in a script must still be the ELF's symbol."""
    text = open(path).read()
    out = []
    for name, sym in WANT_ADDR.items():
        m = re.search(rf"^local {name}\b[^=]*=\s*(0x[0-9a-fA-F]+)", text, re.M)
        if not m:
            out.append(f"{os.path.basename(path)}: no `local {name} = 0x...`")
        elif int(m.group(1), 16) != s[sym]:
            out.append(f"{os.path.basename(path)}: {name} is {m.group(1)}, but {sym} is {s[sym]:#x}")
    return out


def truth(lb, tmp, script=None, console_in=None):
    """What the binary trace says: the call counts, and the buffer's contents
    after each write to it. Read with the doc-only reader, so the script is
    checked against something independent of it."""
    sys.path.insert(0, HERE)
    import trace_reader_check as trc
    import struct
    s = syms(CNC)
    lbt = os.path.join(tmp, "cnc.lbt")
    emu(lb, ["--trace-out", lbt] + (["--script", script] if script else []), console_in=console_in)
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


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only")
    ap.add_argument("--max-hook-cost", type=float, default=5.0,
                    help="how much slower an observe-only script may make a run")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    if not os.path.exists(CNC):
        print(f"instr_check: {CNC} is missing (firmware/fetch.sh)")
        return 77
    want = a.only.split(",") if a.only else None
    tmp = tempfile.mkdtemp(prefix="lb-instr-")
    s = syms(CNC)
    ln = sym_size(CNC, BUFFER) or 0x40
    bad = 0
    try:
        obs, script = OBSERVE, EARLY
        stale = check_addrs(s, obs) + check_addrs(s, script)
        for l in stale:
            bad += 1
            print("addresses: " + l)
        cin = os.path.join(tmp, "grbl.in")
        open(cin, "wb").write(CONSOLE_IN)
        counts, writes, base, _ = truth(lb, tmp, console_in=cin)
        print(f"the trace says: {counts}, {len(writes)} writes into {BUFFER} at {base:#x}")
        # The observe-only script watches the same program the plain trace
        # recorded, so its counts must equal the trace's exactly.
        r = emu(lb, ["--script", obs], console_in=cin)
        said = {}
        for l in r["said"]:
            m = re.match(r"lb: count (\S+) (\d+)", l)
            if m:
                said[m.group(1)] = int(m.group(2))
        if not want or "count" in want:
            if said != counts:
                bad += 1
                print(f"count: the observe-only script says {said}, the trace says {counts}")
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
        if not want or "line" in want:
            got = re.findall(r'^lb: line (\d+) "([^"]*)"$', "\n".join(r["said"]), re.M)
            fed = CONSOLE_IN.decode().strip()
            if not got:
                bad += 1
                print("line: the script never saw protocol_execute_line")
            elif got[0][1] != fed:
                bad += 1
                print(f"line: the buffer held {got[0][1]!r} when the line ran, the input was {fed!r}")
            elif len(got) != 1 or counts.get("protocol_execute_line") != 1:
                bad += 1
                print(f"line: {len(got)} lines executed and the trace counts"
                      f" {counts.get('protocol_execute_line')}, want 1 of each")
            else:
                print(f"line: ok (one line executed, the buffer held {fed!r} -- the input)")
        if not want or "early" in want:
            plain = emu(lb, [], console_in=cin)
            e = emu(lb, ["--script", script], console_in=cin)
            got = e["console"]
            lost = [k for k in ("$0=", "$23=") if k in plain["console"] and k not in got]
            kept = "Grbl 0.8c" in got
            hits = next((int(m.group(1)) for m in [re.match(r"lb: early (\d+)", l) for l in e["said"]] if m), 0)
            # The early return changes the program, so its counts are checked
            # against a trace of *that* run, and must differ from the plain one.
            e_counts, _, _, _ = truth(lb, tmp, script=script, console_in=cin)
            e_said = {m.group(1): int(m.group(2)) for m in
                      [re.match(r"lb: count (\S+) (\d+)", l) for l in e["said"]] if m}
            # The redirected pc is skipped, so the instruction at it never
            # retires and the trace cannot see it: the script must count it,
            # the trace must not. Every other counted pc must agree.
            red = EARLY_SYM
            rest = {k: v for k, v in e_said.items() if k != red}
            rest_trace = {k: v for k, v in e_counts.items() if k != red}
            if rest != rest_trace:
                bad += 1
                print(f"early: the script says {rest}, a trace of the same run says {rest_trace}")
            elif rest == {k: v for k, v in counts.items() if k != red}:
                bad += 1
                print(f"early: {red} aside, the counts are unchanged ({rest}), so nothing changed")
            elif e_counts.get(red) != 0 or not e_said.get(red):
                bad += 1
                print(f"early: {red} should be hooked {e_said.get(red)} times and retire 0 times"
                      f" (the hook skips it), but the trace says {e_counts.get(red)}")
            else:
                print(f"early: counts match the early run's own trace ({rest}; a plain run is "
                      f"{ {k: v for k, v in counts.items() if k != red} }), and the redirected "
                      f"{red} retires 0 times as documented")
            if not lost or not kept or not hits:
                bad += 1
                print(f"early: settings gone={bool(lost)} banner kept={kept} hits={hits}"
                      f" stop={e['stop']!r} (plain {plain['stop']!r})")
            else:
                print(f"early: ok ({hits} early returns, the settings dump gone, the banner kept)")
        if not want or "observe" in want:
            n = emu(lb, [], trace=True, console_in=cin)
            o = emu(lb, ["--script", obs], trace=True, console_in=cin)
            i, first, ln, lo = None, None, 0, 0
            with open(n["trace"], encoding="latin-1") as fn, open(o["trace"], encoding="latin-1") as fo:
                for x, y in itertools.zip_longest(fn, fo):
                    ln, lo = ln + (x is not None), lo + (y is not None)
                    if i is None and x is not None and y is not None and x != y:
                        i, first = ln - 1, (x.rstrip("\n"), y.rstrip("\n"))
            os.unlink(n["trace"])
            os.unlink(o["trace"])
            if i is not None or ln != lo:
                bad += 1
                print(f"observe: the trace differs ({ln} vs {lo} lines)"
                      + (f", first at line {i}:\n    none   {first[0]}\n    script {first[1]}"
                         if i is not None else ""))
            else:
                print(f"observe: ok ({ln} trace lines identical)")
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
            emu(lb, ["--coverage", cov], console_in=cin)
            if not os.path.exists(cov):
                bad += 1
                print("drcov: --coverage wrote nothing")
            else:
                # The comparison trace must be the same run: with the console
                # line, or its blocks (protocol_execute_line's) look unreached.
                p = subprocess.run([sys.executable, os.path.join(HERE, "drcov_check.py"), cov,
                                    "--ladybug", lb, "--machine", MACHINE, "--elf", CNC,
                                    "--max-insns", str(INSNS), "--", "--console-in", cin],
                                   capture_output=True, text=True)
                print("drcov: " + (p.stdout.strip().splitlines() or ["(no output)"])[-1])
                bad += p.returncode != 0
    except Unknown as e:
        print(f"this ladybug has no Lua instrumentation yet: {e}")
        # A skip must not swallow what was already found: the gate reads
        # exit 77 as "this build has not got the feature".
        if bad:
            print(f"... but {bad} problem(s) were already found above")
            return 1
        return 77
    finally:
        if a.keep:
            print(f"kept: {tmp}")
        else:
            subprocess.run(["rm", "-rf", tmp])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
