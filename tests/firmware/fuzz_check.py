#!/usr/bin/env python3
"""`ladybug fuzz` on every family (PLAN.md M23 FZ-1): each finds the bug
planted in tests/firmware/fuzz/arch/target.c within a fixed budget, the
same way every time.

  fuzz_check.py --ladybug L [--only a64,esp32c3] [--keep DIR]

For each family -- AArch64 (virt), RV32 (virt), MIPS32 (Malta), Xtensa
dc233c (lx60) and the ESP32-C3 -- a standalone campaign from one seed
packet ("FZ", length 8) with a fixed --seed, --iters budget and
--stop-on-crash, run twice: both runs must report the same first-crash
exec and save the same crash input, and those must be the ones recorded
below (EXPECT; a change to the fuzzer, the mutator, a frontend's coverage
or the target moves them, and they are then re-recorded deliberately).
The crash must replay: `ladybug emu --input CRASH` (with the campaign's
--start) stops with the fault the fuzzer saw.

The bare-metal targets read their input from an unmodelled device under
"unmapped": "fuzz" (tests/firmware/fuzz/machines/fz-*.json). Each is also
fuzzed with MMIO models (--mmio-models-out), whose file must then hold a
model inferred from that frontend's IR for the status poll's site. The
ESP32-C3's is an ESP image its mask ROM boots (as ESP-IDF's bootloader),
fed through UART0's receive FIFO ("rx": "fuzz", plugins/esp32c3.lua) on
machines/esp32c3.json, from `main` after the ROM's boot.

And the Cortex-M ground truth (tests/firmware/fuzz/parser.elf, from
fuzz/build.sh): 10000 execs from fuzz/seeds with the default seed, whose
stats line and queue are the ones FZ-1's parent commit gives.

Skipped (exit 2) without a family's toolchain or images: Xtensa without
firmware/build_xtensa.sh's gcc, the ESP32-C3 without its ROM
(firmware/build_esp32c3.sh).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
FZ = os.path.join(HERE, "fuzz")
ARCH = os.path.join(FZ, "arch")
BUILD = os.path.join(ARCH, "build")

PACKET = (b"FZ\x08" + b"A" * 8).ljust(48, b"\0")
BUDGET = 20000          # --iters
MAX_INSNS = 20000       # per input

# family: machine (None: generated from machines/esp32c3.json), image,
# start symbol (None: entry), seed packet, mutator seed.
FAMILIES = {
    "a64": ("fz-a64.json", "fz-a64.elf", None, b"\x01\0\0\0" + PACKET, 1),
    "rv32": ("fz-rv32.json", "fz-rv32.elf", None, b"\x01\0\0\0" + PACKET, 2),
    "mips": ("fz-mips.json", "fz-mips.elf", None, b"\x01\0\0\0" + PACKET, 3),
    "xtensa": ("fz-xtensa.json", "fz-xtensa.elf", None, b"\x01\0\0\0" + PACKET, 4),
    "esp32c3": (None, "fz-esp32c3.bin", "main", PACKET, 5),
}
# The MMIO-model campaigns: a short discovery run, whose models file must
# have the status poll (`while (!(STATUS & 1))`, a load, a mask and a
# branch in one block) as a one-bit bitextract, inferred from the
# frontend's IR. The data register's site is inferred too, as M10f's
# heuristic has it: passthrough, because the byte is stored (to the packet
# buffer) in the block that loads it -- which then reads back 0 and starves
# the parser, so these runs find no crash (PLAN.md FZ-1's findings).
MODEL_SEED = b"\x01" + PACKET
MODEL_ITERS = 50

# (first-crash exec, crash input's SHA-1 prefix), as recorded.
EXPECT = {
    "a64": (1269, "7a8785dc2e8a"),
    "rv32": (2060, "979222c21d4e"),
    "mips": (1995, "49c655a1fe47"),
    "xtensa": (2573, "11c480566a9c"),
    "esp32c3": (1485, "41ee00bf1d87"),
}
# The Cortex-M parser campaign, from FZ-1's parent (415beef).
PARSER_DONE = "done: 10000 execs, 25 edges, 6 queue finds, 0 crash input(s) saved from 0 crashing exec(s)"
PARSER_QUEUE = "58abbcc45aea13002acfd4eee08b938cec62c00d"


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def build():
    """make the targets; Xtensa only with its toolchain."""
    xt = os.path.exists(os.path.join(ROOT, "firmware/images/_build/xtensa/host/bin/xtensa-buildroot-linux-uclibc-gcc"))
    r = sh(["make", "-s", "-C", ARCH] + ([] if xt else ["XT=0"]))
    if r.returncode:
        sys.exit(f"fuzz_check: make in {ARCH} failed:\n{r.stdout}{r.stderr}")
    if not os.path.exists(os.path.join(FZ, "parser.elf")):
        r = sh([os.path.join(FZ, "build.sh")])
        if r.returncode:
            sys.exit(f"fuzz_check: fuzz/build.sh failed:\n{r.stdout}{r.stderr}")
    return xt


def c3_machine(path):
    """machines/esp32c3.json with UART0 fed from the fuzz input; None
    without the ROM."""
    src = os.path.join(ROOT, "machines", "esp32c3.json")
    m = json.load(open(src))
    m["bios"] = os.path.normpath(os.path.join(ROOT, "machines", m["bios"]))
    if not os.path.exists(m["bios"]):
        return None
    for p in m["peripherals"]:
        if p.get("plugin", "").startswith("../"):
            p["plugin"] = os.path.normpath(os.path.join(ROOT, "machines", p["plugin"]))
        if p["name"] == "uart0":
            p["args"]["rx"] = "fuzz"
    m["name"] = "fz-esp32c3"
    with open(path, "w") as f:
        json.dump(m, f, indent=1)
    return path


def symbol(elf, name):
    from elftools.elf.elffile import ELFFile
    with open(elf, "rb") as f:
        s = ELFFile(f).get_section_by_name(".symtab")
        return next(x["st_value"] for x in s.iter_symbols() if x.name == name)


def campaign(lb, machine, image, start, seed, rng, out, models=None):
    """One --stop-on-crash campaign (with `models`, a short discovery run
    instead): (first-crash exec or None, crash bytes, the stats line, the
    run's text)."""
    shutil.rmtree(out, ignore_errors=True)
    corpus = out + ".seeds"
    os.makedirs(corpus, exist_ok=True)
    open(os.path.join(corpus, "packet.bin"), "wb").write(seed)
    cmd = [lb, "fuzz", "--machine", machine, "--corpus", corpus, "--out", out,
           "--iters", str(MODEL_ITERS if models else BUDGET),
           "--max-insns", str(MAX_INSNS), "--seed", str(rng)] + ([] if models else ["--stop-on-crash"])
    if start is not None:
        cmd += ["--start", f"pc={start:#x}"]
    if models:
        cmd += ["--mmio-models-out", models]
    r = sh(["timeout", "-s", "KILL", "900"] + cmd + [image])
    text = r.stdout + r.stderr
    m = re.search(r"first crash: exec (\d+)", text)
    crash = os.path.join(out, "crashes", "id-000001")
    data = open(crash, "rb").read() if os.path.exists(crash) else None
    done = next((l for l in text.splitlines() if l.startswith("done:")), "")
    return (int(m.group(1)) if m else None), data, done, text


def replay(lb, machine, image, start, crash, out):
    path = out + ".crash"
    open(path, "wb").write(crash)
    cmd = [lb, "emu", "--machine", machine, "--input", path, "--stop-on-fault", "--max-insns", "20000000"]
    if start is not None:
        cmd += ["--start", f"pc={start:#x}"]
    r = sh(["timeout", "-s", "KILL", "300"] + cmd + [image])
    m = re.search(r"^stop: (.*)$", r.stdout + r.stderr, re.M)
    return m.group(1) if m else "(no stop line)"


def family(lb, name, tmp, xt):
    """One family's checks: a list of (ok, line)."""
    mach, img, start_sym, seed, rng = FAMILIES[name]
    image = os.path.join(BUILD, img)
    if name == "xtensa" and not xt:
        return [(None, f"{name}: skipped (no firmware/build_xtensa.sh toolchain)")]
    if mach is None:
        machine = c3_machine(os.path.join(tmp, "fz-esp32c3.json"))
        if machine is None:
            return [(None, f"{name}: skipped (no ROM: firmware/build_esp32c3.sh)")]
    else:
        machine = os.path.join(FZ, "machines", mach)
    start = symbol(image.replace(".bin", ".elf"), start_sym) if start_sym else None
    res = []
    runs = [campaign(lb, machine, image, start, seed, rng, os.path.join(tmp, f"{name}-{i}")) for i in (1, 2)]
    (n1, c1, d1, t1), (n2, c2, d2, _) = runs
    if n1 is None or c1 is None:
        tail = " | ".join(t1.strip().splitlines()[-2:])
        return [(False, f"{name}: no crash in {BUDGET} execs (seed {rng}): {tail}")]
    sha = hashlib.sha1(c1).hexdigest()[:12]
    same = (n1, c1, d1) == (n2, c2, d2)
    want = EXPECT.get(name)
    line = f"{name}: crash at exec {n1} of {BUDGET} (seed {rng}), input {sha}"
    if not same:
        res.append((False, f"{line}; the second run differs: exec {n2}, "
                           f"{hashlib.sha1(c2 or b'').hexdigest()[:12]}"))
    elif want and want != (n1, sha):
        res.append((False, f"{line}; recorded: exec {want[0]}, input {want[1]}"))
    else:
        res.append((True, line + ", twice" + ("" if want else " (not recorded)")))
    stop = replay(lb, machine, image, start, c1, os.path.join(tmp, name))
    fault = re.match(r"(unmapped-fetch|mem-fault|undefined-instruction)", stop)
    res.append((bool(fault), f"{name}: emu --input replays it: {stop}"))

    if mach is not None:
        models = os.path.join(tmp, f"{name}-models.json")
        _, _, done, _ = campaign(lb, machine, image, start, MODEL_SEED, rng, os.path.join(tmp, f"{name}-m"), models)
        status = int(re.search(r"FZ_MMIO=(0x[0-9a-f]+)", open(os.path.join(ARCH, "Makefile")).read().split(
            f"$(OUT)/{name}/target.o")[1]).group(1), 16) + 4
        inferred = []
        if os.path.exists(models):
            # MIPS's site may name KSEG1's address or the physical one.
            inferred = [s for s in json.load(open(models)).get("sites", [])
                        if int(str(s.get("addr")), 0) in (status, status & 0x1fffffff)
                        and s.get("model") == "bitextract" and s.get("bits") == 1 and s.get("shift") == 0]
        ok = done.startswith(f"done: {MODEL_ITERS} execs") and bool(inferred)
        res.append((ok, f"{name}: MMIO models: the status poll at pc {inferred[0]['pc']} inferred as a "
                        "1-bit bitextract" if inferred else f"{name}: MMIO models: the status poll not inferred ({done})"))
    return res


def parser(lb, tmp):
    out = os.path.join(tmp, "parser")
    r = sh(["timeout", "-s", "KILL", "900", lb, "fuzz", "--machine", os.path.join(FZ, "machines", "parser.json"),
            "--corpus", os.path.join(FZ, "seeds"), "--out", out, "--iters", "10000", "--max-insns", "20000",
            os.path.join(FZ, "parser.elf")])
    done = next((l for l in (r.stdout + r.stderr).splitlines() if l.startswith("done:")), "(no done line)")
    h = hashlib.sha1()
    for d, _, files in sorted(os.walk(out)):
        for f in sorted(files):
            p = os.path.join(d, f)
            h.update(f"{hashlib.sha1(open(p, 'rb').read()).hexdigest()}  ./{os.path.relpath(p, out)}\n".encode())
    q = h.hexdigest()
    ok = done == PARSER_DONE and q == PARSER_QUEUE
    return [(ok, f"cortex-m parser: {done[6:]}" + ("" if ok else f" [want: {PARSER_DONE[6:]}; queue {q[:12]}, want {PARSER_QUEUE[:12]}]"))]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", default="", help="families, comma-separated (and 'parser')")
    ap.add_argument("--keep", help="keep the campaigns' output here")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = sh([lb, "fuzz", "--help"])
    if "--stop-on-crash" not in r.stdout:
        print("fuzz_check: this ladybug has no --stop-on-crash (before FZ-1): skipped")
        return 2
    xt = build()
    names = [n for n in list(FAMILIES) + ["parser"] if not a.only or n in a.only.split(",")]
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-fz-")
    os.makedirs(tmp, exist_ok=True)
    try:
        with concurrent.futures.ThreadPoolExecutor(len(names)) as ex:
            futs = {n: ex.submit(parser if n == "parser" else family, lb, *((tmp,) if n == "parser" else (n, tmp, xt)))
                    for n in names}
            results = [x for n in names for x in futs[n].result()]
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "SKIP  " if ok is None else "FAIL  ") + line)
    bad = sum(ok is False for ok, _ in results)
    good = sum(ok is True for ok, _ in results)
    skipped = sum(ok is None for ok, _ in results)
    print(f"fuzz: {good} passed, {bad} failed, {skipped} skipped")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
