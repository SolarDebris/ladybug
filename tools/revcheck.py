#!/usr/bin/env python3
"""tools/revcheck.py LADYBUG [--only S] [--k K]: reverse execution (IR 3
part 2b) against the forward trace.

For every tracecheck run: take the forward `--trace` and its state hash,
then in the debugger run to the end and jump about with `goto` and `rs`.
At each stop the whole register line must be the one the forward trace
has at that instruction count: after N instructions the debugger is at
the pc of trace line N+1 with the registers trace line N ended with.
For runs short enough to render, the binary trace says where the last
store to an address was: `lw` must name that instruction, and a
watchpoint plus `rc` from the end of the run must land on it.
"""
import argparse, os, re, subprocess, sys, concurrent.futures as cf
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "firmware"))
import tracecheck

ap = argparse.ArgumentParser()
ap.add_argument("ladybug")
ap.add_argument("--only")
ap.add_argument("--keyframe", type=int, default=997)
ap.add_argument("--jobs", type=int, default=6)
args = ap.parse_args()
lb = os.path.abspath(args.ladybug)
PC = re.compile(rb"^pc=([0-9a-f]+)")
STEPPED = re.compile(r"(?:stepped to|breakpoint at|watchpoint:.*now at) pc=0x([0-9a-f]+).*?\((\d+) retired\)")
# The register dump the debugger prints after each stop (formatTrace's line).
REGLINE = re.compile(r"^pc=([0-9a-f]+) (.*)$")


def forward(w, extra=()):
    cmd = [lb, "emu", "--machine", w["machine"], "--trace", "--state-hash"] + w.get("extra", []) + list(extra)
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    p = subprocess.run(cmd, capture_output=True)
    pcs, regs, tail = [], [], []
    for line in p.stderr.splitlines():
        m = PC.match(line)
        if m:
            pcs.append(int(m.group(1), 16))
            regs.append(line.decode("latin-1").split(" ", 1)[1])
        else:
            tail.append(line.decode("latin-1"))
    return pcs, regs, tail


def stores(w, tmp):
    """Every guest store as (address, instruction), from the binary trace
    rendered for Tenet (one line per instruction, in order)."""
    f = os.path.join(tmp, "t.lbt")
    cmd = [lb, "emu", "--machine", w["machine"], "--trace-out", f] + w.get("extra", [])
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    subprocess.run(cmd, capture_output=True)
    p = subprocess.run([lb, "trace", "render", f, "--format", "tenet"], capture_output=True, text=True)
    os.unlink(f)
    out = []
    for n, line in enumerate(p.stdout.splitlines(), 1):
        for m in re.finditer(r"mw=0x([0-9a-f]+):", line):
            out.append((int(m.group(1), 16), n))
    return out


def debug(w, script):
    cmd = [lb, "emu", "--machine", w["machine"], "--debug", "--keyframe-every", str(args.keyframe)] + w.get("extra", [])
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    p = subprocess.run(cmd, input=script.encode(), capture_output=True)
    return p.stderr.decode("latin-1")


def check(w):
    pcs, regs, tail = forward(w)
    total = len(pcs)
    if total < 20:
        return w["name"], None
    # Where the forward run's pc is after N instructions: pcs[N] (the pc of
    # the next instruction); after the last one the run has stopped.
    marks = sorted({1, 2, total // 7, total // 3, total // 2, total - 2, total - 1})
    marks = [m for m in marks if 1 <= m < total]
    script = "c\n" + "".join(f"goto {m}\n" for m in marks)
    # ...and walk back one instruction at a time from the last mark.
    back = [marks[-1] - i for i in range(1, 6) if marks[-1] - i >= 1]
    script += "rs 1\n" * len(back)
    script += f"goto {total - 1}\nr\nq\n"
    out = debug(w, script)
    # Each stop, with the register dump that follows it.
    stops = []
    pending = None
    for line in out.replace("(ladybug) ", "").splitlines():
        m = STEPPED.search(line)
        if m:
            pending = (int(m.group(1), 16), int(m.group(2)))
            continue
        d = REGLINE.match(line)
        if d and pending:
            stops.append((pending[0], pending[1], int(d.group(1), 16), d.group(2)))
            pending = None
    want = list(marks) + back + [total - 1]
    bad = []
    if len(stops) != len(want):
        bad.append(f"{len(stops)} stops with registers, expected {len(want)}")
    for (gp, gn, dp, dr), n in zip(stops, want):
        if gn != n or gp != pcs[n]:
            bad.append(f"at instruction {n} expected pc=0x{pcs[n]:x}, debugger says {gn} pc=0x{gp:x}")
            break
        # After n instructions: the pc of trace line n+1, and the registers
        # trace line n ended with.
        if dp != pcs[n] or dr != regs[n - 1]:
            bad.append(f"registers at instruction {n} differ:\n    debugger pc={dp:08x} {dr}\n    forward  pc={pcs[n]:08x} {regs[n - 1]}")
            break
    # lw and rc, from the binary trace's last store.
    if not bad and total <= 300_000:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            st = stores(w, tmp)
        # An address written before the last instruction, so `rc` from the
        # end has somewhere strictly earlier to go.
        earlier = [(a, n) for a, n in st if n < total]
        if earlier:
            addr = earlier[-1][0]
            lw_at = max(n for a, n in st if a == addr)
            rc_at = max(n for a, n in earlier if a == addr)
            out2 = debug(w, f"c\nlw {addr:#x} 1\nw {addr:#x} 1\nrc\nq\n")
            # "...by instruction N, pc=...", "...by an exception entry at
            # instruction N", "...through a peripheral".
            m = re.search(r"last written by .*?instruction (\d+)", out2)
            if not m:
                bad.append(f"lw 0x{addr:x} found no write (the trace says instruction {lw_at})")
            elif int(m.group(1)) != lw_at:
                bad.append(f"lw 0x{addr:x} says instruction {m.group(1)}, the trace says {lw_at}")
            else:
                h = re.search(r"watchpoint: write of \d+ byte\(s\) at 0x0*([0-9a-f]+).*?(\d+) retired", out2)
                if not h:
                    bad.append(f"rc did not reach the watchpoint at 0x{addr:x} (instruction {rc_at})")
                elif int(h.group(1), 16) != addr or int(h.group(2)) != rc_at:
                    bad.append(f"rc landed on a write to 0x{h.group(1)} at instruction {h.group(2)}; the last write before the end is 0x{addr:x} at {rc_at}")
    return w["name"], "; ".join(bad) or None


ws = [w for w in tracecheck.runs() if os.path.exists(w["image"]) and (not args.only or args.only in w["name"])]
nbad = 0
with cf.ThreadPoolExecutor(args.jobs) as ex:
    for name, bad in ex.map(check, ws):
        if bad:
            nbad += 1
            print(f"{name}: {bad}")
print(f"{len(ws)} runs: {nbad} differ")
sys.exit(1 if nbad else 0)
