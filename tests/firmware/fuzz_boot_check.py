#!/usr/bin/env python3
"""Snapshot fuzzing of a booted system (PLAN.md M23 FZ-2): a planted bug in
a Linux user program and one in an ESP-IDF app, each found from a boot
snapshot, the same way every time.

  fuzz_boot_check.py --ladybug L [--only linux,esp32c3] [--keep DIR] [--record]

Both targets are FZ-1's parser (tests/firmware/fuzz/arch/target.c; the
ESP-IDF app's firmware/esp32c3/fuzz is the same code), which prints
"fuzz: ready", reads a 48-byte packet from the console and parses it; a
length byte over 16 overflows a buffer into the function pointer the
parser then calls.

  linux    RV32 Linux (firmware/build_riscv32.sh) with an initrd that puts
           the target, as a static user program, and an inittab running
           it on the console over the kernel's initramfs
           (fuzz/machines/fz-linux-rv32.json, fuzz/arch/mkcpio.py). Faults
           are delivered (page faults are the kernel's business); a crash
           is the kernel's "unhandled signal" on the console.
  esp32c3  the ESP-IDF app (firmware/build_esp32c3.sh fuzz) on
           machines/esp32c3.json, reading UART0 through ESP-IDF's driver;
           a crash is the first fault (the wild call's fetch).

For each: boot once to the first prompt and snapshot there (`emu
--snapshot-at output=...`: the boot's instruction count recorded below);
then a standalone campaign from that snapfile with the input on the
console (`fuzz --console-input`, each exec ending at the next prompt,
`--end-output`), one seed packet, a fixed --seed and budget,
--stop-on-crash -- run twice: both runs must report the same first-crash
exec, instruction count and stop, and save the same crash input, and those
must be the ones recorded (EXPECT). The find must replay in a fresh
process: `emu --start snapshot:F --console-in CRASH` stops the same way
after the same number of instructions, which an exec that inherited state
from the execs before it would not. The seed packet replays to the next
prompt. Each campaign's executions per second are printed.

esp32c3-cmplog (PLAN.md M28 FZ-3) is the ESP-IDF campaign again from an
all-zero packet with --cmplog, checked the same way.

Skipped (exit 77) when neither target's images are present; a target
without its images is skipped by itself.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
ARCH = os.path.join(HERE, "fuzz", "arch")
IMG = os.path.join(ROOT, "firmware", "images")

PACKET = (b"FZ\x08" + b"A" * 8).ljust(48, b"\0")
PROMPT = "fuzz: ready"

TARGETS = {
    "linux": {
        "machine": os.path.join(HERE, "fuzz", "machines", "fz-linux-rv32.json"),
        "image": os.path.join(IMG, "linux", "riscv32", "Image"),
        "needs": [os.path.join(IMG, "linux", "riscv32", "fw_dynamic.bin")],
        "boot_max": 2_000_000_000,
        "flags": ["--deliver-faults", "--crash-output", "unhandled signal"],
        "seed": 1,
        "iters": 3000,
        "max_insns": 20_000_000,
    },
    "esp32c3": {
        "machine": os.path.join(ROOT, "machines", "esp32c3.json"),
        "image": os.path.join(IMG, "esp32c3", "fuzz", "flash.bin"),
        "needs": [os.path.join(IMG, "esp32c3", "esp32c3-rom.bin")],
        "boot_max": 100_000_000,
        "flags": [],
        "seed": 2,
        "iters": 20000,
        "max_insns": 5_000_000,
    },
}
# PLAN.md M28 FZ-3: the ESP-IDF app from an all-zero packet with --cmplog
# (without it, nothing in 20,000 execs). The Linux target is not: an exec
# there is ~190k instructions of kernel, whose compares fill the log
# before the program's (a filter to the target's pages would be needed).
TARGETS["esp32c3-cmplog"] = dict(TARGETS["esp32c3"], packet=bytes(48), extra=["--cmplog"])

# The boot snapshot's instruction count; the first crash's exec, its
# instructions, its stop, and the crash input's SHA-1 prefix -- as
# recorded. A change to the fuzzer, the mutator, the frontend, the plugins
# or the target moves them, and they are then re-recorded deliberately
# (--record prints them).
EXPECT = {
    # linux's crash run re-recorded for PLAN.md M29 EX-2: the PLIC pends a
    # source on each raise and not at a claim, as QEMU's (t_plic2), so the
    # console's receive interrupts come as on QEMU (189519 before).
    "linux": (530533350, 215, 184355, 'crash-output "unhandled signal", requested at pc=0xc055e1a0', "15cfbf4d6e0d"),
    "esp32c3": (2592807, 440, 4034, "unmapped-fetch 0x00000000", "4a2c46681202"),
    "esp32c3-cmplog": (2592807, 1369, 4105, "unmapped-fetch 0x5f1ce198", "f940e559152c"),
}


def sh(cmd, timeout=1800, **kw):
    return subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)


def snapshot(lb, t, out):
    r = sh([lb, "emu", "--machine", t["machine"], t["image"], "--max-insns", str(t["boot_max"]),
            "--snapshot-at", "output=" + PROMPT, "--snapshot-out", out])
    err = r.stderr.decode(errors="replace")
    m = re.search(r"^snapshot: .* at (\d+) instructions", err, re.M)
    if r.returncode != 0 or not m:
        raise RuntimeError(f"the boot snapshot failed (exit {r.returncode}): {err.strip()[-300:]}")
    return int(m.group(1))


def campaign(lb, t, snap, out):
    corpus = os.path.join(out, "seeds")
    os.makedirs(corpus)
    with open(os.path.join(corpus, "packet"), "wb") as f:
        f.write(t.get("packet", PACKET))
    r = sh([lb, "fuzz", "--machine", t["machine"], t["image"], "--start", "snapshot:" + snap,
            "--console-input", "--end-output", PROMPT] + t["flags"] +
           ["--corpus", corpus, "--out", os.path.join(out, "out"), "--seed", str(t["seed"]),
            "--iters", str(t["iters"]), "--max-insns", str(t["max_insns"]), "--stop-on-crash"] + t.get("extra", []))
    text = r.stdout.decode(errors="replace")
    err = r.stderr.decode(errors="replace")
    m = re.search(r"first crash: exec (\d+), (\d+) instructions, stop: (.*)", text)
    rate = re.findall(r"(\d+) execs, (\d+)/s", err)
    if not m:
        raise RuntimeError(f"no crash within {t['iters']} execs (exit {r.returncode}): {text.strip()} {err.strip()[-300:]}")
    crash = os.path.join(out, "out", "crashes", "id-000001")
    with open(crash, "rb") as f:
        sha = hashlib.sha1(f.read()).hexdigest()
    return (int(m.group(1)), int(m.group(2)), m.group(3).strip(), sha[:12]), crash, (int(rate[-1][1]) if rate else 0)


def replay(lb, t, snap, data):
    r = sh([lb, "emu", "--machine", t["machine"], t["image"], "--start", "snapshot:" + snap,
            "--console-in", data, "--end-output", PROMPT] + t["flags"] +
           ["--max-insns", str(t["boot_max"]), "--state-hash"])
    err = r.stderr.decode(errors="replace")
    stop = re.search(r"^stop: (.*)$", err, re.M)
    ret = re.search(r"retired=(\d+)", err)
    return r.returncode, (stop.group(1).strip() if stop else "?"), (int(ret.group(1)) if ret else -1)


def check(lb, name, tmp, record):
    t = TARGETS[name]
    w = os.path.join(tmp, name)
    os.makedirs(w)
    snap = os.path.join(w, "boot.snap")
    boot = snapshot(lb, t, snap)
    got = []
    for run in ("a", "b"):
        res, crash, rate = campaign(lb, t, snap, os.path.join(w, run))
        got.append(res)
        print(f"  {name} run {run}: boot {boot} insns; first crash exec {res[0]}, {res[1]} insns, "
              f"stop {res[2]!r}, input {res[3]}; {rate} execs/s", flush=True)
    problems = []
    if got[0] != got[1]:
        problems.append(f"the two campaigns differ: {got[0]} vs {got[1]}")
    exec_n, insns, stop, sha = got[0]
    rc, rstop, rret = replay(lb, t, snap, crash)
    if rc != 1 or rstop != stop or rret != boot + insns:
        problems.append(f"the find replays as exit {rc}, stop {rstop!r} at {rret} "
                        f"(the exec: stop {stop!r} at {boot} + {insns} = {boot + insns})")
    seed = os.path.join(w, "a", "seeds", "packet")
    rc, rstop, _ = replay(lb, t, snap, seed)
    if rc != 0 or not rstop.startswith("end-output"):
        problems.append(f"the seed packet replays as exit {rc}, stop {rstop!r}, not the next prompt")
    want = EXPECT[name]
    have = (boot, exec_n, insns, stop, sha)
    if record:
        print(f"  {name}: EXPECT {have!r}")
    elif want is None:
        problems.append(f"nothing recorded; have {have!r}")
    elif have != want:
        problems.append(f"recorded {want!r}, have {have!r}")
    return problems


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", help="comma-separated targets (linux, esp32c3, esp32c3-cmplog)")
    ap.add_argument("--keep", help="keep the work here")
    ap.add_argument("--record", action="store_true", help="print the numbers to record in EXPECT")
    a = ap.parse_args()
    names = a.only.split(",") if a.only else list(TARGETS)
    if "--cmplog" not in sh([a.ladybug, "fuzz", "--help"]).stdout.decode():
        names = [n for n in names if not n.endswith("-cmplog")]
    present = [n for n in names if all(os.path.exists(p) for p in [TARGETS[n]["image"]] + TARGETS[n]["needs"])]
    for n in names:
        if n not in present:
            print(f"fuzz_boot_check: {n}: skipped (no images: firmware/build_riscv32.sh, build_esp32c3.sh fuzz)")
    if not present:
        return 77
    if "linux" in present:
        r = sh(["make", "-s", "-C", ARCH, "build/fz-linux-rv32.cpio"])
        if r.returncode != 0:
            sys.exit(f"fuzz_boot_check: make in {ARCH} failed:\n{r.stdout.decode()}{r.stderr.decode()}")
    tmp = a.keep or tempfile.mkdtemp(prefix="fuzz_boot_")
    if a.keep:
        shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
    failed = 0
    try:
        for n in present:
            try:
                problems = check(a.ladybug, n, tmp, a.record)
            except (RuntimeError, subprocess.TimeoutExpired) as e:
                problems = [str(e)]
            for p in problems:
                print(f"FAIL {n}: {p}")
            if not problems:
                print(f"ok   {n}")
            failed += bool(problems)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"fuzz_boot_check: {len(present) - failed} of {len(present)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
