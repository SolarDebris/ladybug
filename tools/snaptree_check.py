#!/usr/bin/env python3
"""tools/snaptree_check.py LADYBUG [--only S] [--k K]: the in-memory
snapshot tree (M12.SI S4) through the emu debugger.

For every tracecheck run: step K, `snap a`, step K, `snap b`, step K, and
record the registers and all of SRAM (R1, M1); `restore a`, step 2K
(R2, M2); `restore b`, step K (R3, M3). Requires R1 == R2 == R3 and
M1 == M2 == M3 -- the machine after going back is the machine it was --
and that R1 equals a plain run's registers at 3K instructions.
"""
import argparse, os, re, subprocess, sys, concurrent.futures as cf
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "firmware"))
import tracecheck

ap = argparse.ArgumentParser()
ap.add_argument("ladybug")
ap.add_argument("--only")
ap.add_argument("--k", type=int, default=0, help="steps per leg (default: a sixth of the run)")
args = ap.parse_args()
lb = os.path.abspath(args.ladybug)


def ram(machine):
    import json
    d = json.load(open(machine))
    # The debugger reads virtual addresses: MIPS reaches RAM through KSEG0.
    kseg0 = 0x8000_0000 if d.get("arch", "").startswith("mips") else 0
    for r in d.get("memory", []):
        if r.get("kind") == "ram":
            return kseg0 | int(str(r["base"]), 0), min(int(str(r["size"]).rstrip("KkMm"), 0) * (1024 if str(r["size"])[-1] in "Kk" else 1048576 if str(r["size"])[-1] in "Mm" else 1), 1 << 18)
    return None


def debug(w, script):
    cmd = [lb, "emu", "--machine", w["machine"], "--debug"] + w.get("extra", []) + [w["image"]]
    p = subprocess.run(cmd, input=script.encode(), capture_output=True)
    return p.stderr.decode("latin-1")


def blocks(text):
    """The register lines and hexdumps after each marker."""
    out = {}
    for part in text.split("(ladybug) ")[1:]:
        if part.startswith("pc=") or part.startswith("0000"):
            out.setdefault("seq", []).append(part)
    return out.get("seq", [])


def check(w):
    ref = subprocess.run([lb, "emu", "--machine", w["machine"], "--state-hash"] + w.get("extra", []) +
                         (["--max-insns", str(w["max_insns"])] if w["max_insns"] else []) + [w["image"]],
                         capture_output=True, text=True, errors="replace")
    m = re.search(r"retired=(\d+)", ref.stderr)
    if not m:
        return w["name"], "no reference run"
    total = int(m.group(1))
    k = args.k or total // 6
    if k < 1:
        return w["name"], None
    rr = ram(w["machine"])
    x = f"x {rr[0]:#x} {rr[1]}\n" if rr else ""
    script = (f"s {k}\nsnap a\ns {k}\nsnap b\ns {k}\nr\n{x}"
              f"restore a\ns {2 * k}\nr\n{x}"
              f"restore b\ns {k}\nr\n{x}q\n")
    seq = blocks(debug(w, script))
    per = 2 if x else 1
    if len(seq) < 3 * per:
        return w["name"], f"debugger output incomplete ({len(seq)} blocks)"
    legs = [seq[i * per:(i + 1) * per] for i in range(3)]
    bad = []
    if legs[1] != legs[0]:
        bad.append("restore a + 2K != 3K")
    if legs[2] != legs[0]:
        bad.append("restore b + K != 3K")
    plain = debug(w, f"s {3 * k}\nr\nq\n")
    pr = blocks(plain)
    if not pr or pr[0] != legs[0][0]:
        bad.append("3K under the debugger != 3K in one step")
    return w["name"], "; ".join(bad) or None


ws = [w for w in tracecheck.runs() if os.path.exists(w["image"]) and (not args.only or args.only in w["name"])]
nbad = 0
with cf.ThreadPoolExecutor(6) as ex:
    for name, bad in ex.map(check, ws):
        if bad:
            nbad += 1
            print(f"{name}: {bad}")
print(f"{len(ws)} runs: {nbad} differ")
sys.exit(1 if nbad else 0)
