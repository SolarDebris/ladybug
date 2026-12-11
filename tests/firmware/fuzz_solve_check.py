#!/usr/bin/env python3
"""`ladybug fuzz --solve-stalled` (PLAN.md M33 FT-13 S5): the fuzzer hands
a stalled queue entry to the solver, and the answers come back as inputs.

  fuzz_solve_check.py --ladybug L [--z3] [--keep DIR] [--measure]

tests/firmware/fuzz/arch/sym.c's three checks (a*3 + b == 0x1fe, a CRC-8
over four bytes, a length-prefixed record's checksum), each guarding a
win_* function, on a Cortex-M3, RV32 and MIPS: a campaign from one
all-zero 16-byte seed, `--start pc=main`, a fixed seed and budget
(BUDGET execs, `--solve-stalled STALLED`).

With `--solve-stalled`:
  - a queue entry reaches each win_* the solver path can answer -- with
    the in-tree enumeration win_lin and win_rec (the CRC's query is over
    32 bits: `no-solver`, counted), with z3 (`--z3`: `--solver z3`) win_crc
    too -- each such entry replayed alone, `emu --input ENTRY --snapshot-at
    pc=win_*` from reset;
  - no answer is sat+missed, none failed, none timed out;
  - the campaign run twice gives the same result object and the same
    queue, file for file; and the enumeration's campaign is the same with
    z3 on the PATH and with an empty PATH (the solver is never looked for).
Without it, the same seed and budget: no queue entry reaches any win_*.
And the option's refusals: with --afl, a --solver without it.

A typed input's named stream (FT-5), on firmware/io/stm32g474-busfuzz's
sensor task (fuzz_bus_check.py's machine and typed seed: the I2C sensor's
FIFO count as a reply of the stream i2c1.sensor), not with --z3:
  - `emu --sym fuzz:i2c1.sensor`: the path has symbolic branches (the
    count the device handed over, said by dev:fuzz_took); one of them
    flipped: the byte changed is named `fuzz:i2c1.sensor[i]`, the replay
    takes the branch the other way, and the answer is the seed's container
    with bytes of that record's data changed and nothing else;
    `--sym fuzz:nosuch` is refused (exit 3);
  - `fuzz --solve-stalled` from that seed: answers through the stream's
    bytes (sat+reached above 0, none missed), finds among them, twice the
    same result and queue.

`--console-input` (not with --z3): fuzz_boot_check.py's ESP-IDF packet
parser from its boot snapshot and its well-formed packet, 60 execs with
`--solve-stalled 5`: queries on console bytes, every answer sat+reached,
finds among them, twice the same.

--measure prints, per image and budget, what each campaign reached (the
numbers PLAN.md records), and checks nothing.

Exit 0 all passed, 1 a check failed, 77 skipped (the images are not built:
make in tests/firmware/fuzz/arch, firmware/build_io.sh g474busfuzz; --z3
without z3 on the PATH or $LADYBUG_SMT).
"""
from __future__ import annotations

import argparse
import filecmp
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import proc  # noqa: E402

FA = os.path.join(HERE, "fuzz", "arch", "build")
MACH = os.path.join(HERE, "fuzz", "machines")
ARCHES = [
    ("cm", os.path.join(MACH, "fz-heap-cm.json"), os.path.join(FA, "fz-sym-cm.elf")),
    ("rv32", os.path.join(MACH, "fz-rv32.json"), os.path.join(FA, "fz-sym-rv32.elf")),
    ("mips", os.path.join(MACH, "fz-mips.json"), os.path.join(FA, "fz-sym-mips.elf")),
]
WINS = ["win_lin", "win_crc", "win_rec"]
ZERO = bytes(16)
BUDGET = 120     # --iters
STALLED = 20     # --solve-stalled
SEED = 1         # --seed
MAX_INSNS = 200000

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    return ok


def campaign(lb, machine, image, d, extra, budget=BUDGET, env=None):
    """One campaign into `d`/out from the zero seed; its result object (or
    None), its process."""
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "corpus"))
    with open(os.path.join(d, "corpus", "seed"), "wb") as f:
        f.write(ZERO)
    # Relative paths, so two campaigns' result objects can be compared.
    p = proc.run([lb, "fuzz", "-M", machine, "--corpus", "corpus", "--out", "out", "--start", "pc=main",
                  "--iters", str(budget), "--seed", str(SEED), "--max-insns", str(MAX_INSNS), "--json", *extra, image],
                 300, text=True, errors="replace", cwd=d, env=env)
    try:
        return json.loads(p.stdout), p
    except ValueError:
        return None, p


def queue(d):
    q = os.path.join(d, "out", "queue")
    return [os.path.join(q, n) for n in sorted(os.listdir(q))] if os.path.isdir(q) else []


def reached(lb, machine, image, d, tmp):
    """The win_* functions some queue entry of the campaign in `d` reaches,
    replayed alone from reset: {win: entry}."""
    out = {}
    for w in WINS:
        for q in queue(d):
            p = proc.run([lb, "emu", "-M", machine, "--input", q, "--max-insns", str(MAX_INSNS),
                          "--snapshot-at", f"pc={w}", "--snapshot-out", os.path.join(tmp, "reach.snap"), image],
                         120, text=True, errors="replace")
            if p.returncode == 0:
                out[w] = os.path.basename(q)
                break
    return out


def same_queue(a, b):
    qa, qb = queue(a), queue(b)
    return [os.path.basename(x) for x in qa] == [os.path.basename(x) for x in qb] and all(
        filecmp.cmp(x, y, shallow=False) for x, y in zip(qa, qb))


def run_arch(lb, tag, machine, image, tmp, solver):
    name = "z3" if solver else "the enumeration"
    opt = ["--solve-stalled", str(STALLED)] + (["--solver", solver] if solver else [])
    want = WINS if solver else ["win_lin", "win_rec"]
    d1, d2, d0 = (os.path.join(tmp, f"{tag}-{x}") for x in ("with", "again", "without"))
    r1, p1 = campaign(lb, machine, image, d1, opt)
    if not check(r1 is not None and p1.returncode == 0 and "solve" in (r1 or {}),
                 f"{tag}: a campaign of {BUDGET} execs with --solve-stalled {STALLED}, {name} (exit {p1.returncode})"):
        print(p1.stderr[-800:])
        return
    s = r1["solve"]
    f = s["flips"]
    check(r1["execs"] == BUDGET, f"{tag}: the hand-offs' runs are execs of the budget ({r1['execs']} of {BUDGET}, "
          f"{s['execs']} of them the solver's in {s['hand_offs']} hand-offs)")
    got = reached(lb, machine, image, d1, tmp)
    for w in want:
        check(w in got, f"{tag}: with {name} a queue entry reaches {w}, replayed alone ({got.get(w, 'none')})")
    check(f["sat_reached"] > 0 and f["sat_missed"] == 0 and f["failed"] == 0 and f["timeout"] == 0,
          f"{tag}: every answer took its branch the other way ({f['sat_reached']} sat+reached, {f['sat_missed']} "
          f"sat+missed, {f['unsat']} unsat, {f['no_solver']} no-solver, {f['timeout']} timeout, {f['failed']} failed; "
          f"{s['finds']} finds)")
    if solver:
        check(f["no_solver"] == 0 and s["solver"] == solver, f"{tag}: z3 answered every query ({s['solver']})")
        # The query files are numbered through the campaign: one a query,
        # none overwritten by a later hand-off.
        # (4 queries a hand-off, so that there are several.)
        dq = os.path.join(tmp, f"{tag}-q4")
        rq, _ = campaign(lb, machine, image, dq, opt + ["--solve-queries", "4"])
        sq = (rq or {}).get("solve", {"hand_offs": 0, "queries": -1})
        qd = os.path.join(dq, "out", "solve")
        files = sorted(n for n in os.listdir(qd) if n.startswith("query-")) if os.path.isdir(qd) else []
        check(sq["hand_offs"] > 1 and len(files) == sq["queries"],
              f"{tag}: with --solve-queries 4 each query's script is kept, numbered through the hand-offs "
              f"({len(files)} files, {sq['queries']} queries in {sq['hand_offs']} hand-offs)")
    else:
        check(f["no_solver"] > 0 and s["solver"] == "enumeration" and "win_crc" not in got,
              f"{tag}: the CRC's query is past the enumeration (no-solver {f['no_solver']}), win_crc not reached")
    r2, p2 = campaign(lb, machine, image, d2, opt)
    check(r2 == r1 and same_queue(d1, d2), f"{tag}: the campaign again gives the same result and queue "
          f"({len(queue(d1))} entries)")
    if not solver:
        # No solver is looked for: a PATH with none on it changes nothing.
        # (The PATH holds `timeout` alone, which the runner needs.)
        bare = os.path.join(tmp, "bare-path")
        os.makedirs(bare, exist_ok=True)
        if not os.path.exists(os.path.join(bare, "timeout")):
            os.symlink(shutil.which("timeout"), os.path.join(bare, "timeout"))
        r3, p3 = campaign(lb, machine, image, d2, opt, env={"PATH": bare, "LADYBUG_SMT": "/nonexistent/z3"})
        check(r3 == r1 and same_queue(d1, d2), f"{tag}: and the same with no solver on the PATH and $LADYBUG_SMT "
              "naming none")
    r0, p0 = campaign(lb, machine, image, d0, [])
    if check(r0 is not None and p0.returncode == 0 and "solve" not in (r0 or {}),
             f"{tag}: the campaign without --solve-stalled (exit {p0.returncode})"):
        got0 = reached(lb, machine, image, d0, tmp)
        check(not got0, f"{tag}: without it no queue entry reaches a win_* in the same {BUDGET} execs "
              f"({r0['edges']} edges against {r1['edges']}; reached: {sorted(got0) or 'none'})")


def console_case(lb, tmp):
    """`--console-input` with `--solve-stalled`: the console's bytes are
    the variables, and an answer's byte is put where the console reads
    it in the input. fuzz_boot_check.py's ESP-IDF target (the packet
    parser behind the console, fuzzed from the boot's snapshot), from its
    well-formed packet: queries are asked on console bytes, every answer
    takes its branch the other way, some are finds, twice the same."""
    import fuzz_boot_check as fb
    t = fb.TARGETS["esp32c3"]
    d = os.path.join(tmp, "console")
    os.makedirs(d, exist_ok=True)
    snap = os.path.join(d, "boot.snap")
    try:
        fb.snapshot(lb, t, snap)
    except RuntimeError as e:
        check(False, f"console: the ESP32-C3 boot snapshot: {e}")
        return

    def camp(tag):
        cd = os.path.join(d, tag)
        shutil.rmtree(cd, ignore_errors=True)
        os.makedirs(os.path.join(cd, "seeds"))
        with open(os.path.join(cd, "seeds", "packet"), "wb") as f:
            f.write(fb.PACKET)
        p = proc.run([lb, "fuzz", "--machine", t["machine"], t["image"], "--start", "snapshot:" + snap,
                      "--console-input", "--end-output", fb.PROMPT, "--corpus", "seeds", "--out", "out", "--seed", "2",
                      "--iters", "60", "--max-insns", str(t["max_insns"]), "--solve-stalled", "5", "--json"], 600,
                     text=True, errors="replace", cwd=cd)
        try:
            return cd, json.loads(p.stdout), p
        except ValueError:
            return cd, None, p

    c1, r1, p1 = camp("camp1")
    if not check(r1 is not None and "solve" in r1, f"console: a --console-input campaign of 60 execs with "
                 f"--solve-stalled 5 (exit {p1.returncode})"):
        print(p1.stderr[-600:])
        return
    s = r1["solve"]
    f = s["flips"]
    check(s["queries"] > 0 and f["sat_reached"] > 0 and f["sat_missed"] == 0 and f["failed"] == 0 and s["finds"] > 0,
          f"console: the hand-offs ask about console bytes and every answer takes its branch the other way "
          f"({s['queries']} queries: {f['sat_reached']} sat+reached, {f['sat_missed']} sat+missed, {f['unsat']} unsat; "
          f"{s['finds']} finds)")
    c2, r2, _ = camp("camp2")
    check(r2 == r1 and same_queue(c1, c2), "console: the campaign again gives the same result and queue")


def stream_cases(lb, tmp):
    """A named stream's bytes as variables: busdev's sensor replies."""
    import fuzz_bus_check as fb
    name = "i2c1.sensor"
    seed_bytes = fb.TASKS["sensor"][1]
    d = os.path.join(tmp, "bus")
    m = fb.machine(d)
    seed = os.path.join(d, "seed")
    with open(seed, "wb") as f:
        f.write(seed_bytes)
    base = [lb, "emu", "--machine", m, "--input", seed, "--start", "pc=sensor_task", "--max-insns", "20000000"]

    def sym(tag, src, extra=()):
        out = os.path.join(d, tag)
        p = proc.run([*base, "--sym", src, "--solve", out, "--solver", "none", *extra, fb.APP], 300, text=True,
                     errors="replace")
        try:
            return p, json.load(open(os.path.join(out, "solve.json")))
        except (OSError, ValueError):
            return p, None

    p, rep = sym("list", f"fuzz:{name}")
    listed = [b for b in (rep or {}).get("path", {}).get("listed", []) if b.get("kind") == "branch"]
    if not check(p.returncode == 0 and listed, f"stream: emu --sym fuzz:{name} on the sensor task: "
                 f"{len(listed)} symbolic branches from the count the device handed over (exit {p.returncode})"):
        print(p.stderr[-600:])
        return
    p, _ = sym("nosuch", "fuzz:nosuch")
    check(p.returncode == 3 and "no stream of that name" in p.stderr, f"stream: --sym fuzz:nosuch refused, exit 3 "
          f"({p.returncode})")
    flipped = None
    for i, b in enumerate(listed[:12]):
        p, r = sym(f"flip{i}", "fuzz:*", ["--sym-flip", f"{b['pc']}#{b['occurrence']}"])
        q = (r or {}).get("queries", [{}])[0]
        if q.get("result") == "sat":
            flipped = (b, p, q)
            break
    if check(flipped, f"stream: a branch of the path flipped through the stream ({len(listed)} listed)"):
        b, p, q = flipped
        names = [c["source"] for c in q["changed"]]
        check(p.returncode == 0 and (q.get("replay") or {}).get("verdict") == "reached",
              f"stream: {b['pc']}#{b['occurrence']}: sat, the replay takes it the other way (exit {p.returncode})")
        check(names and all(n.startswith(f"fuzz:{name}[") for n in names), f"stream: the bytes changed are the "
              f"stream's ({', '.join(names)})")
        ans = open(q["input"], "rb").read()
        lo = seed_bytes.index(bytes([0x3a, 1, 4]))
        check(len(ans) == len(seed_bytes) and ans[:lo] == seed_bytes[:lo] and ans[lo:] != seed_bytes[lo:]
              and fb.records(ans).keys() == fb.records(seed_bytes).keys(),
              f"stream: the answer is the seed's container, only its record's data changed "
              f"({seed_bytes[lo:].hex()} -> {ans[lo:].hex()})")

    def camp(tag):
        cd = os.path.join(d, tag)
        shutil.rmtree(cd, ignore_errors=True)
        os.makedirs(os.path.join(cd, "seeds"))
        with open(os.path.join(cd, "seeds", "seed"), "wb") as f:
            f.write(seed_bytes)
        p = proc.run([lb, "fuzz", "--machine", m, "--corpus", "seeds", "--out", "out", "--start", "pc=sensor_task",
                      "--end-output", "sensor done", "--iters", "40", "--max-insns", str(fb.MAX_INSNS), "--seed", "1",
                      "--solve-stalled", "5", "--json", fb.APP], 300, text=True, errors="replace", cwd=cd)
        try:
            return cd, json.loads(p.stdout), p
        except ValueError:
            return cd, None, p

    c1, r1, p1 = camp("camp1")
    if not check(r1 is not None and "solve" in r1, f"stream: a campaign of 40 execs with --solve-stalled 5 from the "
                 f"typed seed (exit {p1.returncode})"):
        print(p1.stderr[-600:])
        return
    f = r1["solve"]["flips"]
    check(f["sat_reached"] > 0 and f["sat_missed"] == 0 and f["failed"] == 0 and r1["solve"]["finds"] > 0,
          f"stream: the hand-offs answer through the stream's bytes ({f['sat_reached']} sat+reached, "
          f"{f['sat_missed']} sat+missed, {f['unsat']} unsat, {f['failed']} failed; {r1['solve']['finds']} finds)")
    typed = [q for q in queue(c1) if open(q, "rb").read().startswith(b"LBS1")]
    check(len(typed) == len(queue(c1)), f"stream: every queue entry is still a typed input ({len(typed)} of "
          f"{len(queue(c1))})")
    c2, r2, _ = camp("camp2")
    check(r2 == r1 and same_queue(c1, c2), "stream: the campaign again gives the same result and queue")


def refusals(lb, tmp):
    tag, machine, image = ARCHES[0]
    d = os.path.join(tmp, "refuse")
    os.makedirs(d, exist_ok=True)
    p = proc.run([lb, "fuzz", "-M", machine, "--afl", "--solve-stalled", "10", image, "@@"], 60, text=True,
                 errors="replace", cwd=d)
    check(p.returncode == 2 and "--solve-stalled" in p.stderr, f"--solve-stalled with --afl refused, exit 2 "
          f"({p.returncode})")
    p = proc.run([lb, "fuzz", "-M", machine, "--corpus", "c", "--out", "o", "--solver", "z3", "--iters", "1", image],
                 60, text=True, errors="replace", cwd=d)
    check(p.returncode == 2 and "--solve-stalled" in p.stderr, f"--solver without --solve-stalled refused, exit 2 "
          f"({p.returncode})")
    p = proc.run([lb, "fuzz", "-M", machine, "--corpus", "c", "--out", "o", "--solve-queries", "8", "--iters", "1",
                  image], 60, text=True, errors="replace", cwd=d)
    check(p.returncode == 2 and "--solve-stalled" in p.stderr, f"--solve-queries without --solve-stalled refused, "
          f"exit 2 ({p.returncode})")
    os.makedirs(os.path.join(d, "c"), exist_ok=True)
    for cmd in ("no-such-solver-xyz", "/nonexistent/z3 -in"):
        p = proc.run([lb, "fuzz", "-M", machine, "--corpus", "c", "--out", "o", "--solve-stalled", "5", "--solver",
                      cmd, "--iters", "10", image], 60, text=True, errors="replace", cwd=d)
        check(p.returncode == 2 and "no such command" in p.stderr and not os.path.exists(os.path.join(d, "o")),
              f"--solver {cmd!r}, which is not there, refused before the campaign, exit 2 ({p.returncode})")


def measure(lb, tmp, solver):
    for tag, machine, image in ARCHES:
        for budget in (BUDGET, 1000, 10000, 100000):
            row = []
            for label, opt in (("with", ["--solve-stalled", str(STALLED)] + (["--solver", solver] if solver else [])),
                               ("without", [])):
                d = os.path.join(tmp, f"m-{tag}-{label}")
                r, p = campaign(lb, machine, image, d, opt, budget)
                got = reached(lb, machine, image, d, tmp)
                row.append(f"{label}: {r['edges'] if r else '?'} edges, {r['queue_finds'] if r else '?'} finds, "
                           f"{' '.join(sorted(got)) or 'no win'}")
            print(f"{tag} {budget:>6} execs  " + "  |  ".join(row), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--z3", action="store_true")
    ap.add_argument("--keep")
    ap.add_argument("--measure", action="store_true")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    name = "fuzz-solve" + ("-z3" if a.z3 else "")
    missing = [img for _, _, img in ARCHES if not os.path.exists(img)]
    if missing:
        return proc.skip(f"{name}: skipped (no {os.path.relpath(missing[0], HERE)}: make in tests/firmware/fuzz/arch)")
    bus = os.path.join(os.path.dirname(os.path.dirname(HERE)), "firmware", "images", "io", "stm32g474-busfuzz",
                       "app.elf")
    if not a.z3 and not a.measure and not os.path.exists(bus):
        return proc.skip(f"{name}: skipped (no firmware/images/io/stm32g474-busfuzz/app.elf: "
                         "firmware/build_io.sh g474busfuzz)")
    if not a.z3 and not a.measure:
        import fuzz_boot_check as fbc
        esp = fbc.TARGETS["esp32c3"]
        for need in [esp["image"], *esp["needs"]]:
            if not os.path.exists(need):
                return proc.skip(f"{name}: skipped (no {os.path.relpath(need, os.path.dirname(os.path.dirname(HERE)))}: "
                                 "the ESP32-C3 fuzz image, as the fuzz-boot check's)")
    solver = None
    if a.z3:
        solver = os.environ.get("LADYBUG_SMT") or shutil.which("z3")
        if not solver:
            return proc.skip(f"{name}: skipped (no z3 on the PATH, nor $LADYBUG_SMT: the z3 cases need an SMT solver; "
                             "z3 4.13.0 is the reference, AGENTS.md)")
    tmp = a.keep or tempfile.mkdtemp(prefix=f"lb-{name}-")
    os.makedirs(tmp, exist_ok=True)
    try:
        if a.measure:
            measure(lb, tmp, solver)
            return 0
        for tag, machine, image in ARCHES:
            run_arch(lb, tag, machine, image, tmp, solver)
        if not a.z3:
            stream_cases(lb, tmp)
            console_case(lb, tmp)
            refusals(lb, tmp)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"{name}: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
