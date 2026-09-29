#!/usr/bin/env python3
"""tools/tracefmt_check.py LADYBUG [--only S] [--keep]: the binary trace
against the text trace.

For every tracecheck run: `emu --trace` (stderr A), `emu --trace-out F`
(stderr B), `ladybug trace render F` (C), and both flags at once (stderr
D, file G). Requires A == C (the renderer reproduces the text trace and
everything else on stderr, byte for byte), D == A (recording changes
nothing on stderr), render(G) == A, and the same console output and exit
code throughout.
"""
import argparse, hashlib, os, subprocess, sys, tempfile, concurrent.futures as cf
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "firmware"))
import tracecheck

ap = argparse.ArgumentParser()
ap.add_argument("ladybug")
ap.add_argument("--only")
ap.add_argument("--flags", default="")
args = ap.parse_args()
lb = os.path.abspath(args.ladybug)
tmp = tempfile.mkdtemp(prefix="tracefmt-")


def digest(f):
    h = hashlib.sha256()
    f.seek(0)
    while chunk := f.read(1 << 20):
        h.update(chunk)
    return h.hexdigest()


# Traces run to gigabytes of text: hash them from temporary files rather
# than hold them in memory.
def emu(w, extra):
    cmd = [lb, "emu", "--machine", w["machine"]] + args.flags.split() + w.get("extra", []) + extra
    if w["max_insns"]:
        cmd += ["--max-insns", str(w["max_insns"])]
    cmd.append(w["image"])
    with tempfile.TemporaryFile(dir=tmp) as o, tempfile.TemporaryFile(dir=tmp) as e:
        p = subprocess.run(cmd, stdout=o, stderr=e)
        return digest(o), digest(e), p.returncode, e.tell()


def render(path):
    with tempfile.TemporaryFile(dir=tmp) as o:
        p = subprocess.run([lb, "trace", "render", path], stdout=o, stderr=subprocess.DEVNULL)
        return digest(o) if p.returncode == 0 else "RENDER FAILED"


def check(w):
    tag = w["name"].replace("/", "_")
    f1, f2 = os.path.join(tmp, tag + ".1"), os.path.join(tmp, tag + ".2")
    a = emu(w, ["--trace"])
    b = emu(w, ["--trace-out", f1])
    c = render(f1)
    d = emu(w, ["--trace", "--trace-out", f2])
    g = render(f2)
    bad = []
    if c != a[1]:
        bad.append("render != --trace stderr")
    if d[1] != a[1]:
        bad.append("--trace --trace-out stderr != --trace stderr")
    if g != a[1]:
        bad.append("render (with --trace too) != --trace stderr")
    if not (a[0] == b[0] == d[0]) or not (a[2] == b[2] == d[2]):
        bad.append("console or exit code differs")
    size = os.path.getsize(f1)
    for f in (f1, f2):
        os.unlink(f)
    return w["name"], bad, a[3], size


ws = [w for w in tracecheck.runs() if os.path.exists(w["image"]) and (not args.only or args.only in w["name"])]
nbad = 0
with cf.ThreadPoolExecutor(4) as ex:
    for name, bad, lines, size in ex.map(check, ws):
        if bad:
            nbad += 1
            print(f"{name}: " + "; ".join(bad))
        else:
            print(f"{name}: ok (text {lines} bytes, binary {size} bytes, {lines / max(size, 1):.1f}x smaller)")
os.rmdir(tmp)
print(f"{len(ws)} runs: {nbad} differ")
sys.exit(1 if nbad else 0)
