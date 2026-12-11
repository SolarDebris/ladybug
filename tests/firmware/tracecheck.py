#!/usr/bin/env python3
"""Cross-commit trace identity and fuzz-replay determinism.

For the IR 2 milestone every commit must leave ladybug's instruction traces
byte-identical. This records a SHA-256 of the full `emu --trace` stream (and
of the console output and the stop line) for a fixed set of runs, and
compares a later build against that record:

  tracecheck.py --ladybug L --record base.json     at the baseline commit
  tracecheck.py --ladybug L --compare base.json    at each later commit
  tracecheck.py --ladybug L --determinism          fuzz replays, N times each
  tracecheck.py ... --flags "--opt-after 1"        extra `emu` options for every run
  tracecheck.py --ladybug L --self-test            --compare's verdicts on made-up runs

A run the record lacks fails --compare (percommit.py records the
reference again when a built run is missing from it). On a mismatch it
names the run and, when --ref-ladybug is given (the
baseline binary), diffs the two traces and prints the first diverging
instruction.

Runs: every arch-suite ELF on its ladybug machine (v6m, dspvfp with FP
registers, v8m, v8m23, v81m, a32 v5te and v4t), every tests/ ELF on its four
boards, MicroPython micro:bit (C and Lua plugins, 3M instructions), CNC
(2M), and the fuzz replays (parser overflow with --deliver-faults, the PLC
callback hijack with its MMIO models).
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import boards  # noqa: E402
import proc  # noqa: E402

M = lambda f: os.path.join(HERE, "machines", f)
RM = lambda f: os.path.join(REPO, "machines", f)
IMG = lambda f: os.path.join(REPO, "firmware", "images", f)
FZ = lambda f: os.path.join(HERE, "fuzz", f)


def v4t_machine() -> str:
    d = json.load(open(RM("versatilepb.json")))
    d["arch"], d["cpu"] = "armv4t", "arm7tdmi"
    for p in d.get("peripherals", []):
        if "plugin" in p and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.normpath(os.path.join(REPO, "machines", p["plugin"]))
    # Named by its content and written by rename: every check that lists the
    # runs writes this file, and the gate runs them side by side, so a fixed
    # name written in place let one read another's half-written copy.
    text = json.dumps(d)
    path = os.path.join(tempfile.gettempdir(),
                        f"tracecheck-versatilepb-v4t-{hashlib.sha256(text.encode()).hexdigest()[:12]}.json")
    if not os.path.exists(path):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tracecheck-v4t-")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    return path


CORPUS = os.path.join(HERE, "trace_corpus.txt")


def corpus_check() -> int:
    """The checks that walk runs() count what is built: a tree whose test
    programs were only partly built reads "69 identical (of 69)". This is
    their floor: every listed run built, and no run unlisted."""
    want = {l.strip() for l in open(CORPUS) if l.strip() and not l.startswith("#")}
    ws = runs()
    built = {w["name"] for w in ws if os.path.exists(w["image"])}
    known = {w["name"] for w in ws}
    missing = sorted(want - built)
    extra = sorted(known - want)
    for n in missing:
        print(f"missing  {n}" + ("" if n in known else " (not built, or no longer in runs())"))
    for n in extra:
        print(f"unlisted {n} (add it to trace_corpus.txt)")
    print(f"corpus: {len(want & built)} of {len(want)} runs built, {len(missing)} missing, {len(extra)} unlisted")
    return 1 if missing or extra else 0


# MIPS t_lookup is an -icount test of a fetch fault against an interrupt
# at one instruction (PLAN.md M32 EX-7): run on the icount machines
# run_arch.py traces it on against QEMU. RISC-V's runs on the corpus's own
# riscv-virt-bare, which is run_arch's.
MIPS_ICOUNT = {"t_lookup"}


def runs():
    r = []
    arch = [("v6m", "build/*.elf", M("nrf51-microbit.json")),
            ("dspvfp", "build/*.elf", M("stm32f4-fpu.json")),
            ("v8m", "build/m33/*.elf", M("mps2-an505.json")),
            ("v8m", "build/m23/*.elf", M("mps2-an519.json")),
            ("v81m", "build/*.elf", M("mps3-an547.json")),
            ("a32", "build/v5te/*.elf", RM("versatilepb.json")),
            ("a32", "build/v4t/*.elf", v4t_machine())]
    for d, pat, mach in arch:
        for elf in sorted(glob.glob(os.path.join(HERE, "arch", d, pat))):
            sub = os.path.basename(os.path.dirname(elf))
            name = f"arch/{d}/{'' if sub == 'build' else sub + '/'}{os.path.basename(elf)[:-4]}"
            r.append(dict(name=name, machine=mach, image=elf, max_insns=300_000))
    # MIPS32r2, both byte orders: the delay-slot machinery gets every
    # budget, JIT and snapshot check the ARM runs do.
    for e, mach, imach in (("eb", RM("malta-bare.json"), RM("malta-bare-icount.json")),
                           ("el", RM("malta-bare-el.json"), RM("malta-bare-el-icount.json"))):
        for elf in sorted(glob.glob(os.path.join(HERE, "mips", "build", e, "*.elf"))):
            t = os.path.basename(elf)[:-4]
            r.append(dict(name=f"mips/{e}/{t}", machine=imach if t in MIPS_ICOUNT else mach, image=elf,
                          max_insns=300_000))
    # RV32IMAC (PLAN.md M13, RV-1).
    for elf in sorted(glob.glob(os.path.join(HERE, "riscv", "build", "*.elf"))):
        r.append(dict(name=f"riscv/{os.path.basename(elf)[:-4]}", machine=RM("riscv-virt-bare.json"),
                      image=elf, max_insns=300_000))
    # x86-64 from the 64-bit entry (PLAN.md M14, X86-2), and X86-3's tests
    # (the modes, exceptions, paging, CPL 3) from the reset vector.
    for t in ("t_hello", "t_alu", "t_branch", "t_ldst", "t_muldiv", "t_string", "t_atomic"):
        elf = os.path.join(HERE, "x86", "build", t + ".elf")
        if os.path.exists(elf):
            r.append(dict(name=f"x86/{t}", machine=RM("x86-bare.json"), image=elf, max_insns=300_000))
    for t in ("t_mode", "t_trap", "t_pf", "t_user"):
        elf = os.path.join(HERE, "x86", "build", t + ".elf")
        if os.path.exists(elf):
            r.append(dict(name=f"x86/{t}", machine=RM("x86-bare-reset.json"), image=elf, max_insns=300_000))
    # X86-4's SSE and x87, with the FPU state in each line.
    for t in ("t_sse", "t_sse_int", "t_fp"):
        elf = os.path.join(HERE, "x86", "build", t + ".elf")
        if os.path.exists(elf):
            r.append(dict(name=f"x86/{t}", machine=RM("x86-bare-fpu.json"), image=elf, max_insns=300_000))
    for b in ("lm3s6965evb", "mps2-an385", "stm32vldiscovery", "netduinoplus2"):
        bm = boards.BOARDS[b].ladybug_machine if b in boards.BOARDS else None
        mach = os.path.join(REPO, bm) if bm and bm.endswith(".json") else RM(b + ".json")
        for elf in sorted(glob.glob(os.path.join(HERE, "build", b, "*.elf"))):
            r.append(dict(name=f"tests/{b}/{os.path.basename(elf)[:-4]}", machine=mach, image=elf,
                          max_insns=2_000_000))
    upy = IMG("cortex-m/micropython-microbit.elf")
    r.append(dict(name="upy-c", machine=M("nrf51-microbit.json"), image=upy, max_insns=3_000_000))
    r.append(dict(name="upy-lua", machine=M("nrf51-microbit-lua.json"), image=upy, max_insns=3_000_000))
    r.append(dict(name="cnc", machine=M("stm32f4.json"),
                  image=IMG("fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf"),
                  max_insns=2_000_000))
    r.append(dict(name="fuzz/parser-overflow", machine=FZ("machines/parser.json"), image=FZ("parser.elf"),
                  extra=["--input", FZ("crashes/parser-overflow.in"), "--deliver-faults"], max_insns=None))
    plc = IMG("fuzzware/02-comparison-with-state-of-the-art/P2IM/PLC/PLC.elf")
    r.append(dict(name="fuzz/plc-callback-hijack", machine=FZ("machines/m10f-p2im-plc.json"), image=plc,
                  extra=["--mmio-models", FZ("models/plc.json"), "--input",
                         FZ("crashes/plc-callback-hijack.in")], max_insns=None))
    return r


FLAGS: list[str] = []


def run_one(lb, w, keep=None):
    cmd = [lb, "emu", "--machine", w["machine"], "--trace"] + FLAGS + w.get("extra", [])
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    th, n = hashlib.sha256(), 0
    f = open(keep, "wb") if keep else None

    def traced(line):
        nonlocal n
        th.update(line)
        n += 1
        if f:
            f.write(line)

    # stderr (the trace) line by line, stdout (the console) beside it
    _, console, other = proc.split_trace(cmd, 1800, traced)
    if f:
        f.close()
    stop = next((l for l in reversed(other) if l.startswith("stop:")), other[-1] if other else "")
    return dict(trace=th.hexdigest(), insns=n, console=hashlib.sha256(console).hexdigest(), stop=stop)


def first_divergence(ref_lb, lb, w):
    with tempfile.TemporaryDirectory() as d:
        a, b = os.path.join(d, "a"), os.path.join(d, "b")
        run_one(ref_lb, w, a)
        run_one(lb, w, b)
        with open(a, "rb") as fa, open(b, "rb") as fb:
            i = 0
            for x, y in zip(fa, fb):
                i += 1
                if x != y:
                    return i, x.decode().strip(), y.decode().strip()
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--record")
    g.add_argument("--compare")
    g.add_argument("--determinism", action="store_true")
    g.add_argument("--corpus", action="store_true",
                   help="check that every run trace_corpus.txt lists exists and is built, and no other")
    g.add_argument("--self-test", action="store_true",
                   help="check --compare's verdicts on made-up runs (a run missing from the record fails)")
    ap.add_argument("--ref-ladybug", help="baseline binary, to locate the first diverging instruction")
    ap.add_argument("--repeat", type=int, default=5, help="--determinism: runs per replay")
    ap.add_argument("--only", help="substring filter on run names")
    ap.add_argument("--flags", default="", help="extra `emu` options for every run")
    a = ap.parse_args(argv)
    global FLAGS
    FLAGS = a.flags.split()
    sys.stdout.reconfigure(line_buffering=True)
    lb = os.path.abspath(a.ladybug)
    if a.corpus:
        return corpus_check()
    if a.self_test:
        return self_test()
    ws = [w for w in runs() if (not a.only or a.only in w["name"]) and os.path.exists(w["image"])]

    if a.determinism:
        bad = 0
        for w in ws:
            if not w["name"].startswith("fuzz/"):
                continue
            res = [run_one(lb, w) for _ in range(a.repeat)]
            distinct = {(x["trace"], x["console"], x["stop"]) for x in res}
            ok = len(distinct) == 1
            bad += not ok
            print(f"{w['name']:<32} {'deterministic' if ok else 'NONDETERMINISTIC'} "
                  f"({a.repeat} runs, {len(distinct)} distinct)  {res[0]['insns']} insns  {res[0]['stop']}")
        return 1 if bad else 0

    if a.record:
        rec = {}
        for w in ws:
            rec[w["name"]] = run_one(lb, w)
            print(f"{w['name']:<40} {rec[w['name']]['insns']:>9}  {rec[w['name']]['stop']}")
        json.dump(dict(ladybug=lb, runs=rec), open(a.record, "w"), indent=1)
        print(f"recorded {len(rec)} runs")
        return 0

    base = json.load(open(a.compare))["runs"]
    return compare(lb, ws, base, os.path.abspath(a.ref_ladybug) if a.ref_ladybug else None)


def compare(lb, ws, base, ref_lb=None, runner=None):
    """Each run of `ws` against its record in `base`. A run the record
    does not have is a failure, not a pass left out of the count: its
    trace was compared with nothing (percommit.py records the reference
    again when a built run is missing from it)."""
    runner = runner or run_one
    same = diff = missing = 0
    for w in ws:
        if w["name"] not in base:
            missing += 1
            print(f"{w['name']:<40} NOT IN THE REFERENCE RECORD: nothing to compare its trace with")
            continue
        r, b = runner(lb, w), base[w["name"]]
        if r == b:
            same += 1
            continue
        diff += 1
        what = [k for k in ("trace", "console", "stop") if r[k] != b[k]]
        print(f"{w['name']:<40} DIFFERS in {', '.join(what)}: insns {b['insns']} -> {r['insns']}; "
              f"stop {b['stop']!r} -> {r['stop']!r}")
        if "trace" in what and ref_lb:
            fd = first_divergence(ref_lb, lb, w)
            if fd:
                print(f"    first diverging instruction #{fd[0]}:\n      base {fd[1]}\n      now  {fd[2]}")
            else:
                print("    traces agree on their common prefix; one is longer")
    print(f"{same} identical, {diff} differ" + (f", {missing} not in the reference record" if missing else "")
          + f" (of {same + diff + missing})")
    return 1 if diff or missing else 0


def self_test() -> int:
    """compare() on made-up runs: a record with every run passes, one
    that differs fails, and so does one with a run removed from it."""
    ws = [dict(name=n) for n in ("a", "b", "c")]
    got = {n: dict(trace=n * 4, insns=1, console="", stop="stop: halt") for n in "abc"}

    def runner(lb, w):
        return dict(got[w["name"]])
    cases = []

    def case(name, ok):
        cases.append(ok)
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    import contextlib
    import io
    for name, base, want in (("every run recorded and the same: passes", dict(got), 0),
                             ("a run that differs: fails", {**got, "b": {**got["b"], "trace": "x"}}, 1),
                             ("a run removed from the record: fails", {k: got[k] for k in "ac"}, 1)):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = compare("lb", ws, base, runner=runner)
        case(f"{name} ({out.getvalue().strip().splitlines()[-1]})", rc == want)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        compare("lb", ws, {k: got[k] for k in "ac"}, runner=runner)
    case("the removed run is named", "b " in out.getvalue() and "NOT IN THE REFERENCE RECORD" in out.getvalue())
    bad = cases.count(False)
    print(f"tracecheck self-test: {len(cases) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
