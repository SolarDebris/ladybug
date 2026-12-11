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
stats line and queue are the ones FZ-1's parent commit gives. And two
Cortex-M campaigns with inferred MMIO models (the P2IM PLC and CNC,
PLAN.md M27 AG-3): their stats and the models inferred, as recorded
(CM_MODELS says what M10f's passthrough fix changed in them); and
Zephyr's CVE-2021-3329 sample for M24's value sets, each set's site and
values recorded (PLAN.md M33 FT-13).

And CmpLog (PLAN.md M28 FZ-3): each family from an all-zero seed with
--cmplog, the same budget, twice, the crash exec and input as recorded
(CMPLOG_EXPECT), the crash replayed. And the sanitizers and crash triage
(FZ-4, FZ-5): tests/firmware/fuzz/arch/heap.c on a Cortex-M3 and on RV32,
whose planted heap overflow and use-after-free do not crash, fuzzed with
--sanitize --cmplog --json twice: the same buckets both times and as
recorded (HEAP_EXPECT), the overflow and the use-after-free among them,
and every bucket's minimised input replaying under emu --sanitize to
the same kind, and clean without it.

Skipped (exit 77) without a family's toolchain or images: Xtensa without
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
import sys
import tempfile
import proc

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
# frontend's IR, and the data register's site as full-width `fuzz`: its
# byte is stored into the packet buffer, which is data. Before PLAN.md M27
# AG-3, M10f inferred passthrough for any value stored in the block that
# loads it, so the data register read back 0 and starved the parser
# (FZ-1's finding); now only a value stored back to its own register, or
# kept whole (a word: a register value), is passthrough.
MODEL_SEED = b"\x01" + PACKET
MODEL_ITERS = 50

# Cortex-M campaigns with inferred models (PLAN.md M27 AG-3): the P2IM PLC
# and CNC from the Fuzzware set on "unmapped": "fuzz" machines, from one
# 64-byte zero seed, 10000 execs, --mmio-models-out. The stats line and the
# count of each inferred model kind are recorded. Before AG-3 (M10f's rule,
# any store of the value: passthrough):
#   plc: 601 edges, 78 queue finds; bitextract 20, fuzz 8, passthrough 82
#   cnc: 366 edges, 94 queue finds; bitextract 18, fuzz 7, passthrough 199
# What changed, site by site:
#   - plc 0x0800258a, 0x080025d0 (HAL_RCC_GetPCLK1/2Freq: `ubfx` of
#     RCC_CFGR, then a table lookup into the same register): an 8-bit
#     bitextract at bit 0, from a stale taint (the analysis kept r3 tainted
#     after the table load overwrote it); now full-width fuzz.
#   - cnc 0x08006516, 0x08006550 (HAL_RCC_GetSysClockFreq, -O0, RCC_PLLCFGR):
#     passthrough only because a register overwritten since (`movw r1, ...;
#     str r1, [r7, #36]`) still counted as the value; now the 1-bit
#     bitextract the masks give.
#   - cnc 0x080065e6 (RCC_CFGR, the same shape): passthrough -> fuzz.
#   - every FZ-1 family's data register (above): passthrough -> fuzz.
# The parser ground truth (below) has one site, full-width fuzz, either way.
CM_MODELS = {
    "plc-models": ("p2im-plc.json", "fuzzware/02-comparison-with-state-of-the-art/P2IM/PLC/PLC.elf",
                   "done: 10000 execs, 616 edges, 75 queue finds, 0 crash input(s) saved from 0 crashing exec(s)",
                   {"bitextract": 18, "fuzz": 10, "passthrough": 82}),
    "cnc-models": ("p2im-cnc.json", "fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf",
                   "done: 10000 execs, 426 edges, 108 queue finds, 0 crash input(s) saved from 0 crashing exec(s)",
                   {"bitextract": 20, "fuzz": 8, "passthrough": 196}),
    # M24's value sets (`inferSet`), which neither P2IM unit infers: Zephyr's
    # CVE-2021-3329 sample on its M10f machine, 1500 execs. Every set here
    # is a compare of the loaded value itself with 0 (M33 FT-13's fix left
    # them; the `set [0x0]` it removed were flag tests of a shifted value,
    # on other samples). Recorded: the sites' pcs and values.
    "zephyr-3329-models": ("m10f-cve-2021-3329.json",
                           "fuzzware/03-fuzzing-new-targets/zephyr-os/prebuilt_samples/CVE-2021-3329/"
                           "zephyr-CVE-2021-3329.elf",
                           "done: 1500 execs, 531 edges, 10 queue finds, 0 crash input(s) saved from 0 crashing exec(s)",
                           {"bitextract": 4, "fuzz": 5, "passthrough": 59, "set": 13},
                           {"iters": "1500", "max_insns": "200000",
                            "sets": [("0x5d24", ["0x0"])] + [("0x5d5e", ["0x0"])] * 8
                            + [("0x5dd6", ["0x0"]), ("0x607a", ["0x0"]), ("0xd00", ["0x0"]), ("0xd28", ["0x0"])]}),
}

# (first-crash exec, crash input's SHA-1 prefix), as recorded.
EXPECT = {
    "a64": (1269, "7a8785dc2e8a"),
    "rv32": (2060, "979222c21d4e"),
    "mips": (1995, "49c655a1fe47"),
    "xtensa": (2573, "11c480566a9c"),
    "esp32c3": (1485, "41ee00bf1d87"),
}
# FZ-3 (PLAN.md M28): each family again from an all-zero seed of the seed
# packet's length (status word included), with --cmplog, the same mutator
# seed and budget: (first-crash exec, crash input's SHA-1 prefix). Without
# --cmplog none of them crashes in the budget (the magic bytes alone take
# ~20k execs each).
CMPLOG_EXPECT = {
    "a64": (859, "20f81e862011"),
    "rv32": (657, "20f81e862011"),
    "mips": (989, "20f81e862011"),
    "xtensa": (1387, "20f81e862011"),
    "esp32c3": (57, "f940e559152c"),
}
# FZ-4/FZ-5 (PLAN.md M28): tests/firmware/fuzz/arch/heap.c, whose planted
# heap overflow, use-after-free and double free do not crash, fuzzed with
# --sanitize --cmplog --json from one well-formed packet: (machine, image,
# mutator seed) and the buckets found, as (class, first exec), in order.
HEAP_SEED = b"\x01\0\0\0" + b"N\x04abcdO\x07V".ljust(48, b"\0")
HEAP = {
    "heap-cm": ("fz-heap-cm.json", "fz-heap-cm.elf", 1),
    "heap-rv32": ("fz-rv32.json", "fz-heap-rv32.elf", 2),
}
HEAP_EXPECT = {
    "heap-cm": [("heap-buffer-overflow", 105), ("use-after-free", 1815), ("double-free", 1819),
                ("use-after-free", 1823)],
    "heap-rv32": [("heap-buffer-overflow", 69), ("use-after-free", 1259), ("double-free", 1263),
                  ("use-after-free", 1267)],
}
# The Cortex-M parser campaign, from FZ-1's parent (415beef).
PARSER_DONE = "done: 10000 execs, 25 edges, 6 queue finds, 0 crash input(s) saved from 0 crashing exec(s)"
PARSER_QUEUE = "58abbcc45aea13002acfd4eee08b938cec62c00d"


def sh(cmd, timeout=1800, **kw):
    return proc.run(cmd, timeout, text=True, **kw)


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


def campaign(lb, machine, image, start, seed, rng, out, models=None, extra=()):
    """One --stop-on-crash campaign (with `models`, a short discovery run
    instead): (first-crash exec or None, crash bytes, the stats line, the
    run's text)."""
    shutil.rmtree(out, ignore_errors=True)
    corpus = out + ".seeds"
    os.makedirs(corpus, exist_ok=True)
    open(os.path.join(corpus, "packet.bin"), "wb").write(seed)
    cmd = [lb, "fuzz", "--machine", machine, "--corpus", corpus, "--out", out,
           "--iters", str(MODEL_ITERS if models else BUDGET),
           "--max-insns", str(MAX_INSNS), "--seed", str(rng)] + ([] if models else ["--stop-on-crash"]) + list(extra)
    if start is not None:
        cmd += ["--start", f"pc={start:#x}"]
    if models:
        cmd += ["--mmio-models-out", models]
    r = sh(cmd + [image], 900)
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
    r = sh(cmd + [image], 300)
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
        data = []
        if os.path.exists(models):
            sites = json.load(open(models)).get("sites", [])
            # MIPS's site may name KSEG1's address or the physical one.
            inferred = [s for s in sites
                        if int(str(s.get("addr")), 0) in (status, status & 0x1fffffff)
                        and s.get("model") == "bitextract" and s.get("bits") == 1 and s.get("shift") == 0]
            data = [s for s in sites if int(str(s.get("addr")), 0) in (status - 4, (status - 4) & 0x1fffffff)
                    and s.get("reads", 0) > 0]
        data_fuzz = bool(data) and all(s.get("model") == "fuzz" for s in data)
        ok = done.startswith(f"done: {MODEL_ITERS} execs") and bool(inferred) and data_fuzz
        line = (f"{name}: MMIO models: the status poll at pc {inferred[0]['pc']} inferred as a 1-bit bitextract"
                if inferred else f"{name}: MMIO models: the status poll not inferred ({done})")
        line += ", the data register full-width fuzz" if data_fuzz else \
            f"; the data register's site is {[s.get('model') for s in data]}, not fuzz"
        res.append((ok, line))
    return res


def cmplog_family(lb, name, tmp, xt):
    """FZ-3: the family's campaign from zeros with --cmplog, twice, as
    recorded, and its crash replayed."""
    fam = name[:-len("-cmplog")]
    mach, img, start_sym, seed, rng = FAMILIES[fam]
    image = os.path.join(BUILD, img)
    if fam == "xtensa" and not xt:
        return [(None, f"{name}: skipped (no firmware/build_xtensa.sh toolchain)")]
    if mach is None:
        machine = c3_machine(os.path.join(tmp, "fz-esp32c3-cmplog.json"))
        if machine is None:
            return [(None, f"{name}: skipped (no ROM: firmware/build_esp32c3.sh)")]
    else:
        machine = os.path.join(FZ, "machines", mach)
    start = symbol(image.replace(".bin", ".elf"), start_sym) if start_sym else None
    zero = bytes(len(seed))
    runs = [campaign(lb, machine, image, start, zero, rng, os.path.join(tmp, f"{name}-{i}"), extra=["--cmplog"])
            for i in (1, 2)]
    (n1, c1, d1, t1), (n2, c2, d2, _) = runs
    if n1 is None or c1 is None:
        tail = " | ".join(t1.strip().splitlines()[-3:])
        return [(False, f"{name}: no crash from zeros in {BUDGET} execs (seed {rng}): {tail}")]
    sha = hashlib.sha1(c1).hexdigest()[:12]
    stage = re.search(r"cmplog: (\d+) input-to-state execs, (\d+) of them finds", t1)
    line = (f"{name}: from {len(zero)} zero bytes, crash at exec {n1} of {BUDGET} (seed {rng}), input {sha}"
            + (f"; {stage.group(1)} input-to-state execs" if stage else ""))
    want = CMPLOG_EXPECT.get(fam)
    res = []
    if (n1, c1, d1) != (n2, c2, d2):
        res.append((False, f"{line}; the second run differs: exec {n2}"))
    elif want and (want[0] != n1 or (want[1] and want[1] != sha)):
        res.append((False, f"{line}; recorded: exec {want[0]}, input {want[1]}"))
    else:
        res.append((True, line + ", twice" + ("" if want and want[1] else " (not recorded)")))
    stop = replay(lb, machine, image, start, c1, os.path.join(tmp, name))
    fault = re.match(r"(unmapped-fetch|mem-fault|undefined-instruction)", stop)
    res.append((bool(fault), f"{name}: emu --input replays it: {stop}"))
    return res


def heap_family(lb, name, tmp):
    """FZ-4/FZ-5: the heap target sanitized, twice; the overflow and the
    use-after-free among the buckets as recorded; each bucket's minimised
    input runs clean without the sanitizer (the bugs do not crash)."""
    mach, img, rng = HEAP[name]
    machine = os.path.join(FZ, "machines", mach)
    image = os.path.join(BUILD, img)
    runs = []
    for i in (1, 2):
        out = os.path.join(tmp, f"{name}-{i}")
        shutil.rmtree(out, ignore_errors=True)
        corpus = out + ".seeds"
        os.makedirs(corpus, exist_ok=True)
        open(os.path.join(corpus, "packet.bin"), "wb").write(HEAP_SEED)
        r = sh([lb, "fuzz", "--json", "--sanitize", "--cmplog", "--machine", machine,
                "--corpus", corpus, "--out", out, "--iters", str(BUDGET), "--max-insns", str(MAX_INSNS),
                "--seed", str(rng), image], 900)
        try:
            runs.append(json.loads(r.stdout))
        except ValueError:
            return [(False, f"{name}: no JSON (exit {r.returncode}): {r.stderr.strip()[-300:]}")]
    a, b = runs

    def buckets(o):
        return [(c["class"], c["first_exec"], c["count"], c["signature"]) for c in o.get("crashes", [])]

    got = [(c, n) for c, n, _, _ in buckets(a)]
    kinds = {c for c, _ in got}
    line = f"{name}: {a['execs']} execs, {len(got)} bucket(s): " + ", ".join(f"{c} at exec {n}" for c, n in got)
    res = []
    want = HEAP_EXPECT.get(name)
    if buckets(a) != buckets(b):
        res.append((False, f"{line}; the second run differs: {buckets(b)}"))
    elif not {"heap-buffer-overflow", "use-after-free"} <= kinds:
        res.append((False, f"{line}; the overflow and the use-after-free not both found"))
    elif want is not None and want != got:
        res.append((False, f"{line}; recorded: {want}"))
    else:
        res.append((True, line + ", twice" + ("" if want is not None else " (not recorded)")))
    # Each minimised input replays under emu --sanitize to the same kind
    # (exit 1), and without the sanitizer is no crash.
    clean, again = [], []
    for c in a.get("crashes", []):
        for san, into in ((["--sanitize"], again), ([], clean)):
            rr = sh([lb, "emu", "--machine", machine, "--input", c["minimized"],
                     "--stop-on-fault", "--max-insns", str(MAX_INSNS)] + san + [image], 300)
            m = re.search(r"^stop: (.*)$", rr.stdout + rr.stderr, re.M)
            into.append((c["class"], rr.returncode, m.group(1) if m else "?"))
    ok = bool(again) and all(code == 1 and s.startswith(f"sanitizer {k} ") for k, code, s in again)
    res.append((ok, f"{name}: emu --sanitize replays each minimised input: "
                    + "; ".join(f"exit {code}, {s.split(';')[0]}" for _, code, s in again)))
    ok = bool(clean) and all(code == 0 for _, code, _ in clean)
    res.append((ok, f"{name}: unsanitized, each minimised input runs clean: "
                    + "; ".join(f"{c}: exit {code}, {s}" for c, code, s in clean)))
    return res


def cm_models(lb, name, tmp):
    """A Cortex-M campaign with inferred models: its stats line and the
    count of each model kind, as recorded."""
    mach, img, want_done, want_kinds, *more = CM_MODELS[name]
    opt = more[0] if more else {}
    image = os.path.join(ROOT, "firmware", "images", img)
    if not os.path.exists(image):
        return [(None, f"{name}: skipped (no {os.path.relpath(image, ROOT)}: firmware/fetch.sh)")]
    out = os.path.join(tmp, name)
    seeds = out + ".seeds"
    os.makedirs(seeds, exist_ok=True)
    open(os.path.join(seeds, "z"), "wb").write(bytes(64))
    models = out + ".models.json"
    r = sh([lb, "fuzz", "--machine", os.path.join(FZ, "machines", mach),
            "--corpus", seeds, "--out", out, "--iters", opt.get("iters", "10000"),
            "--max-insns", opt.get("max_insns", "20000"),
            "--mmio-models-out", models, image], 900)
    done = next((l for l in (r.stdout + r.stderr).splitlines() if l.startswith("done:")), "(no done line)")
    kinds = {}
    sets = []
    if os.path.exists(models):
        for s in json.load(open(models)).get("sites", []):
            kinds[s.get("model")] = kinds.get(s.get("model"), 0) + 1
            if s.get("model") == "set":
                sets.append((s["pc"], s["values"]))
    sets.sort()
    ok = done == want_done and kinds == want_kinds and ("sets" not in opt or sets == opt["sets"])
    line = f"{name}: {done[6:]}; models {dict(sorted(kinds.items()))}"
    if "sets" in opt:
        line += f"; the {len(sets)} sets' sites and values as recorded" if sets == opt["sets"] else f"; sets {sets}"
    if not ok:
        line += f" [want: {want_done[6:]}; {want_kinds}{'; sets ' + str(opt['sets']) if 'sets' in opt else ''}]"
    return [(ok, line)]


def parser(lb, tmp):
    out = os.path.join(tmp, "parser")
    r = sh([lb, "fuzz", "--machine", os.path.join(FZ, "machines", "parser.json"),
            "--corpus", os.path.join(FZ, "seeds"), "--out", out, "--iters", "10000", "--max-insns", "20000",
            os.path.join(FZ, "parser.elf")], 900)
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
    ap.add_argument("--m28", action="store_true",
                    help="PLAN.md M28's campaigns (CmpLog, the sanitizers, triage) instead of FZ-1's")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = sh([lb, "fuzz", "--help"], 60)
    if "--stop-on-crash" not in r.stdout:
        return proc.skip("fuzz_check: this ladybug has no --stop-on-crash (before FZ-1): skipped")
    xt = build()
    fz_help = sh([lb, "fuzz", "--help"], 60).stdout
    cmplog = [f"{n}-cmplog" for n in FAMILIES] if "--cmplog" in fz_help else []
    heap = list(HEAP) if "--sanitize" in fz_help else []
    if a.m28 and not (cmplog and heap):
        return proc.skip("fuzz_check: this ladybug has no --cmplog/--sanitize (before PLAN.md M28): skipped")
    every = list(FAMILIES) + ["parser"] + list(CM_MODELS) + cmplog + heap
    default = cmplog + heap if a.m28 else list(FAMILIES) + ["parser"] + list(CM_MODELS)
    names = [n for n in every if n in a.only.split(",")] if a.only else default
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-fz-")
    os.makedirs(tmp, exist_ok=True)

    def job(n):
        if n == "parser":
            return parser(lb, tmp)
        if n in CM_MODELS:
            return cm_models(lb, n, tmp)
        if n.endswith("-cmplog"):
            return cmplog_family(lb, n, tmp, xt)
        if n in HEAP:
            return heap_family(lb, n, tmp)
        return family(lb, n, tmp, xt)

    try:
        with concurrent.futures.ThreadPoolExecutor(len(names)) as ex:
            futs = {n: ex.submit(job, n) for n in names}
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
