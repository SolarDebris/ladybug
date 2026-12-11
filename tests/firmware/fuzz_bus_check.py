#!/usr/bin/env python3
"""Fuzzing through the bus devices, typed (PLAN.md M33 FT-5).

  fuzz_bus_check.py --ladybug L [--only config,sample,sensor,int-nrf,int-esp32c3]
                    [--keep DIR] [--record]

firmware/io/stm32g474-busfuzz has three bugs planted where a bus device's
reply reaches the code, a task each (firmware/build_io.sh g474busfuzz):

  config   SPI1's W25Q32: a config header's length trusted (a 64-byte
           stack buffer)
  sample   the sensor's data-ready pin on EXTI0: an ISR appending to an
           8-entry array with no bound, into a function pointer
  sensor   I2C1's sensor at 0x48: its FIFO count trusted (a 16-byte stack
           buffer)

On tests/firmware/io/g474-busfuzz.json -- the devices with "fuzz": true,
the sensor's "int" pin -- each task is fuzzed from a typed seed holding
only its device's stream (the config header as a patch, the FIFO count as
a reply, the modelled pin's period as gaps), `--start pc=<task>_task
--end-output "<task> done"`, a fixed seed and budget, --stop-on-crash, run
twice: both must crash at the same exec with the same input, the exec
recorded (TYPED); the crash input must be typed with the planted value in
its stream; and it must replay alone -- `emu --input CRASH --start
pc=<task>_task --stop-on-fault --json` in a fresh directory holding only
the machine, the read-only flash file and the crash -- to the fuzzer's
stop and instruction count.

With the sample task, a console-input campaign (`fuzz --console-input`,
the default record to the console, the named ones to the devices) from
the same seed must crash at the recorded exec (CONSOLE) and its crash
replay alone with `emu --console-in CRASH` to the same stop and count.

The comparison, recorded as measured (PLAIN): the same tasks, budget and
seed with the task's bus controller taken out of the machine and
"unmapped": "fuzz" in its place -- plain MMIO fuzzing, what there was
before -- from the default seed (one zero byte). Its first crash, if any,
and where it stops. --record prints both tables' values in place of the
recorded ones.

The pin on the other families' controllers (`int-nrf`, `int-esp32c3`):
tests/firmware/fuzz/arch/busint.c, the sample task alone, on a Cortex-M4
with nrf.lua's TWIM (tests/firmware/io/nrf52-busint.json: a pulse into the
NVIC) and on machines/esp32c3.json with esp_bus.lua's I2C0 added (a level
held 40 instructions on interrupt-matrix source 16, which latches no
edge). Each from a typed seed of the pin's gaps at the model's rate: the
planted bug at the recorded exec (INT), twice the same, its stream holding
nine gaps shorter than the loop's re-arm, replaying alone; and with the
sensor's "fuzz" taken out of the machine -- the pin at the model's rate
whatever the input -- no crash in the budget.

Exit 0 all passed, 1 a check failed, 77 skipped (an image, or the
ESP32-C3's ROM, is missing).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import proc  # noqa: E402

APP = os.path.join(ROOT, "firmware", "images", "io", "stm32g474-busfuzz", "app.elf")
MACHINE = os.path.join(HERE, "io", "g474-busfuzz.json")

BUDGET = 4000        # --iters
MAX_INSNS = 400000   # per input
SEED = 1             # --seed

# The flash's config: "CFG1", a u16 length, two bytes, then the body.
CONFIG = b"CFG1" + struct.pack("<HH", 32, 0) + bytes(range(0x40, 0x60))


def record(name: str, kind: int, data: bytes) -> bytes:
    """One record of a typed input (src/fuzz/streams.zig)."""
    return bytes([len(name)]) + name.encode() + bytes([kind]) + struct.pack("<H", len(data)) + data


def records(data: bytes) -> dict[str, tuple[int, bytes]]:
    """A typed input's records by name, as streams.zig reads them."""
    out = {}
    if not data.startswith(b"LBS1"):
        return out
    at = 4
    while at < len(data):
        nl = data[at]
        if at + 1 + nl + 3 > len(data):
            break
        name = data[at + 1:at + 1 + nl].decode(errors="replace")
        kind = data[at + 1 + nl]
        n = struct.unpack("<H", data[at + 2 + nl:at + 4 + nl])[0]
        start = at + 4 + nl
        body = data[start:start + n]
        out.setdefault(name, (kind, body))
        at = start + len(body)
    return out


# task: (the controller its plain machine takes out, the typed seed).
TASKS = {
    "config": ("spi1", b"LBS1" + record("spi1.spinor", 3, struct.pack("<IH", 0, 8) + CONFIG[:8])),
    "sample": ("i2c1", b"LBS1" + record("i2c1.sensor.int", 2, struct.pack("<8I", *[4000] * 8))),
    "sensor": ("i2c1", b"LBS1" + record("i2c1.sensor", 1, bytes([0x3a, 1, 4]))),
}

# Typed: (first-crash exec, the crash input's SHA-1 prefix), as recorded.
TYPED = {
    "config": (240, "29c53ea929ba"),
    "sample": (5, "167db926eb23"),
    "sensor": (32, "17e2b3132226"),
}
# Plain "unmapped": "fuzz" on the same budget: the first-crash exec, or
# None for no crash in BUDGET execs, as measured.
# Measured (2026-12-10): none of the three in the budget. config: the
# SPI's status flags and data register from the input, the magic's four
# exact bytes behind them (77 edges); sample: nothing in the machine
# raises the pin, so no input reaches the ISR (198 edges); sensor: the
# I2C's flags from the input, the count past 16 behind a whole HAL
# transaction (50 edges, against the typed run's 282).
PLAIN = {
    "config": None,
    "sample": None,
    "sensor": None,
}
# A console-input campaign of this task: (first-crash exec, SHA-1 prefix).
CONSOLE_TASK = "sample"
CONSOLE = (5, "167db926eb23")

# The pin on the nRF TWIM and the ESP I2C: (first-crash exec, SHA-1 prefix).
INT_BUDGET = 1500
INT = {
    "int-nrf": (5, "e4d34256d18f"),
    "int-esp32c3": (5, "3458b2fa80f2"),
}
BUSINT = os.path.join(HERE, "fuzz", "arch", "build")

results: list[tuple[bool, str]] = []


def check(ok, line):
    results.append((bool(ok), line))
    print(("PASS " if ok else "FAIL ") + line, flush=True)
    return ok


def machine(d: str, plain_without: str | None = None) -> str:
    """The test machine in `d` with its plugin paths absolute; for plain
    fuzzing, without the controller `plain_without` and "unmapped": "fuzz"."""
    m = json.load(open(MACHINE))
    for p in m["peripherals"]:
        if p["plugin"].endswith(".lua") and not os.path.isabs(p["plugin"]):
            p["plugin"] = os.path.normpath(os.path.join(os.path.dirname(MACHINE), p["plugin"]))
    if plain_without:
        m["peripherals"] = [p for p in m["peripherals"] if p["name"] != plain_without]
        m["unmapped"] = "fuzz"
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "flash.img"), "wb").write(CONFIG)
    os.chmod(os.path.join(d, "flash.img"), 0o444)
    path = os.path.join(d, "machine.json")
    json.dump(m, open(path, "w"), indent=1)
    return path


def campaign(lb, d, task, seed: bytes | None, plain_without=None, console=False):
    """One campaign: (first-crash exec or None, instructions, stop text,
    crash input or None, the output's tail). `console`: --console-input,
    the default record to the console, the named ones to their devices."""
    m = machine(d, plain_without)
    seeds = os.path.join(d, "seeds")
    os.makedirs(seeds, exist_ok=True)
    if seed is not None:
        open(os.path.join(seeds, "seed"), "wb").write(seed)
    out = os.path.join(d, "out")
    r = proc.run([lb, "fuzz", "--machine", m, "--corpus", seeds, "--out", out, "--start", f"pc={task}_task",
                  "--end-output", f"{task} done", "--iters", str(BUDGET), "--max-insns", str(MAX_INSNS),
                  "--seed", str(SEED), "--stop-on-crash"] + (["--console-input"] if console else []) + [APP], 900, text=True, errors="replace")
    text = r.stdout + r.stderr
    mm = re.search(r"first crash: exec (\d+), (\d+) instructions, stop: (.*)", text)
    crash = os.path.join(out, "crashes", "id-000001")
    data = open(crash, "rb").read() if os.path.exists(crash) else None
    tail = " | ".join(text.strip().splitlines()[-2:])
    if not mm:
        return None, None, None, data, tail
    return int(mm.group(1)), int(mm.group(2)), mm.group(3).strip(), data, tail


def replay_alone(lb, d, task, crash: bytes, console=False):
    """The crash in a fresh directory with only the machine and its flash
    file: (stop text, instructions from the start point -- the run's less
    the boot's to it, from `--snapshot-at pc=`). `console`: a console-input
    campaign's crash, replayed with --console-in."""
    m = machine(d)
    path = os.path.join(d, "crash")
    open(path, "wb").write(crash)
    r = proc.run([lb, "emu", "--machine", m, "--console-in" if console else "--input", path, "--start", f"pc={task}_task", "--stop-on-fault",
                  "--max-insns", "20000000", "--json", APP], 300, text=True, errors="replace")
    try:
        j = json.loads(r.stdout)
    except ValueError:
        return f"(no JSON: {r.stderr.strip()[-200:]})", None
    st = (j.get("stop") or {}).get("text", "?")
    b = proc.run([lb, "emu", "--machine", m, "--snapshot-at", f"pc={task}_task", "--snapshot-out",
                  os.path.join(d, "start.snap"), "--max-insns", "20000000", APP], 300, text=True, errors="replace")
    boot = re.search(r"^snapshot: .* at (\d+) instructions", b.stderr, re.M)
    if not boot or not isinstance(j.get("retired"), int):
        return st, None
    return st, j["retired"] - int(boot.group(1))


def planted(task, crash: bytes) -> tuple[bool, str]:
    """Is the crash input's own stream the planted bug's trigger?"""
    rs = records(crash)
    if task == "config":
        kind, body = rs.get("spi1.spinor", (None, b""))
        at, n = 0, 0
        while at + 6 <= len(body):
            off, n = struct.unpack("<IH", body[at:at + 6])
            p = body[at + 6:at + 6 + n]
            if off <= 4 and off + len(p) >= 6:
                ln = struct.unpack("<H", p[4 - off:6 - off])[0]
                return kind == 3 and ln > 64, f"the header's length {ln} (patch at {off})"
            at += 6 + n
        return False, "no patch over the header's length"
    if task == "sensor":
        kind, body = rs.get("i2c1.sensor", (None, b""))
        at = 0
        while at + 2 <= len(body):
            if body[at] == 0x3a and body[at + 1] >= 1 and at + 2 < len(body):
                return kind == 1 and body[at + 2] > 16, f"FIFO count {body[at + 2]}"
            at += 2 + body[at + 1]
        return False, "no reply for 0x3a"
    kind, body = rs.get("i2c1.sensor.int", (None, b""))
    gaps = [struct.unpack("<I", body[i:i + 4])[0] for i in range(0, len(body) - 3, 4)]
    small = sum(1 for x in gaps if x < 600)
    return kind == 2 and small >= 8, f"{len(gaps)} gaps, {small} under 600 instructions"


def task_check(lb, tmp, task, record_mode, rec):
    ctl, seed = TASKS[task]
    runs = [campaign(lb, os.path.join(tmp, f"{task}-typed-{i}"), task, seed) for i in (1, 2)]
    (n1, i1, s1, c1, t1), (n2, i2, s2, c2, _) = runs
    if n1 is None or c1 is None:
        check(False, f"{task}: typed: no crash in {BUDGET} execs (seed {SEED}): {t1}")
        rec["typed"][task] = None
    else:
        sha = hashlib.sha1(c1).hexdigest()[:12]
        rec["typed"][task] = (n1, sha)
        want = TYPED[task]
        same = n1 == n2 and c1 == c2 and i1 == i2 and s1 == s2
        check(same and (record_mode or want == (n1, sha)),
              f"{task}: typed streams find the planted bug at exec {n1} ({sha}), twice "
              f"{'the same' if same else f'-- the second at {n2}'}"
              + ("" if record_mode or want == (n1, sha) else f"; recorded {want}"))
        ok, why = planted(task, c1)
        check(ok, f"{task}: the crash input is typed and its stream holds the trigger: {why}")
        stop, insns = replay_alone(lb, os.path.join(tmp, f"{task}-replay"), task, c1)
        check(stop == s1 and insns == i1,
              f"{task}: the crash replays alone: {stop} ({insns} instructions; the fuzzer's {s1}, {i1})")
    # The comparison: plain unmapped fuzzing on the same budget.
    n, _, s, _, t = campaign(lb, os.path.join(tmp, f"{task}-plain"), task, None, plain_without=ctl)
    rec["plain"][task] = n
    want = PLAIN[task]
    check(record_mode or want == n,
          f"{task}: plain \"unmapped\": \"fuzz\" ({ctl} taken out), {BUDGET} execs, seed {SEED}: "
          + (f"first crash at exec {n}, {s}" if n is not None else f"no crash ({t})")
          + ("" if record_mode or want == n else f"; recorded {want}"))


def console_check(lb, tmp, record_mode, rec):
    """A console-input campaign (`fuzz --console-input`) of the sample task:
    its typed crash replays alone with `emu --console-in CRASH`, which
    hands the console the default record and the devices their streams,
    as the fuzzer did."""
    task = CONSOLE_TASK
    n, i, s, c, t = campaign(lb, os.path.join(tmp, f"{task}-console"), task, TASKS[task][1], console=True)
    if n is None or c is None:
        rec["console"] = None
        check(False, f"{task}, --console-input: no crash in {BUDGET} execs (seed {SEED}): {t}")
        return
    sha = hashlib.sha1(c).hexdigest()[:12]
    rec["console"] = (n, sha)
    check(record_mode or CONSOLE == (n, sha),
          f"{task}, --console-input: the planted bug at exec {n} ({sha})"
          + ("" if record_mode or CONSOLE == (n, sha) else f"; recorded {CONSOLE}"))
    stop, insns = replay_alone(lb, os.path.join(tmp, f"{task}-console-replay"), task, c, console=True)
    check(stop == s and insns == i,
          f"{task}, --console-input: the crash replays alone with --console-in: {stop} ({insns} instructions; "
          f"the fuzzer's {s}, {i})")


def int_machine(family: str, d: str, fuzzed: bool) -> tuple[str | None, str, str, str]:
    """The family's machine in `d` (None without the ESP32-C3's ROM), the
    image, sample_task's address and the pin's stream."""
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "machine.json")
    if family == "int-nrf":
        src = os.path.join(HERE, "io", "nrf52-busint.json")
        m = json.load(open(src))
        for p in m["peripherals"]:
            p["plugin"] = os.path.normpath(os.path.join(os.path.dirname(src), p["plugin"]))
        ctl, image, elf = "twim0", os.path.join(BUSINT, "fz-busint-nrf.elf"), os.path.join(BUSINT, "fz-busint-nrf.elf")
    else:
        import bus_check
        src = os.path.join(ROOT, "machines", "esp32c3.json")
        m = json.load(open(src))
        m["bios"] = os.path.normpath(os.path.join(ROOT, "machines", m["bios"]))
        if not os.path.exists(m["bios"]):
            return None, "", "", ""
        for p in m["peripherals"]:
            if p.get("plugin", "").startswith("../"):
                p["plugin"] = os.path.normpath(os.path.join(ROOT, "machines", p["plugin"]))
        m["peripherals"] = bus_check.split_io(m["peripherals"], 0x60013000, 0x1000)
        # I2C0 (source 29) with the sensor's pin on the GPIO's source, 16.
        m["peripherals"].append({
            "name": "i2c0", "plugin": os.path.join(ROOT, "plugins", "lib", "esp_bus.lua"), "model": "i2c",
            "base": "0x60013000", "size": "0x1000", "irqs": [29, 16],
            "args": {"devices": [{"type": "sensor", "addr": "0x48", "fuzz": True,
                                  "int": {"line": 1, "every": 6000, "hold": 40}}]}})
        m["name"] = "esp32c3-busint"
        ctl, image, elf = "i2c0", os.path.join(BUSINT, "fz-busint-esp32c3.bin"), os.path.join(BUSINT, "fz-busint-esp32c3.elf")
    if not fuzzed:
        for p in m["peripherals"]:
            if p["name"] == ctl:
                del p["args"]["devices"][0]["fuzz"]
    json.dump(m, open(path, "w"), indent=1)
    nm = proc.run(["llvm-nm", elf], 60, text=True).stdout
    addr = next(ln.split()[0] for ln in nm.splitlines() if ln.split()[-1:] == ["sample_task"])
    return path, image, "0x" + addr, f"{ctl}.sensor.int"


def int_campaign(lb, d, family, fuzzed=True, budget=INT_BUDGET):
    m, image, task, stream = int_machine(family, d, fuzzed)
    seeds = os.path.join(d, "seeds")
    os.makedirs(seeds, exist_ok=True)
    open(os.path.join(seeds, "seed"), "wb").write(b"LBS1" + record(stream, 2, struct.pack("<8I", *[6000] * 8)))
    out = os.path.join(d, "out")
    r = proc.run([lb, "fuzz", "--machine", m, "--corpus", seeds, "--out", out, "--start", f"pc={task}",
                  "--end-output", "sample done", "--iters", str(budget), "--max-insns", str(MAX_INSNS),
                  "--seed", str(SEED), "--stop-on-crash", image], 900, text=True, errors="replace")
    text = r.stdout + r.stderr
    mm = re.search(r"first crash: exec (\d+), (\d+) instructions, stop: (.*)", text)
    crash = os.path.join(out, "crashes", "id-000001")
    data = open(crash, "rb").read() if os.path.exists(crash) else None
    tail = " | ".join(text.strip().splitlines()[-2:])
    if not mm:
        return None, None, None, data, tail
    return int(mm.group(1)), int(mm.group(2)), mm.group(3).strip(), data, tail


def int_check(lb, tmp, family, record_mode, rec):
    """busdev's "int" on the nRF TWIM or the ESP I2C: see the docstring."""
    m, image, task, stream = int_machine(family, os.path.join(tmp, f"{family}-probe"), True)
    if m is None:
        check(False, f"{family}: firmware/images/esp32c3/esp32c3-rom.bin missing (firmware/build_esp32c3.sh)")
        return
    (n1, i1, s1, c1, t1), (n2, i2, s2, c2, _) = [int_campaign(lb, os.path.join(tmp, f"{family}-{i}"), family) for i in (1, 2)]
    if n1 is None or c1 is None:
        rec["int"][family] = None
        check(False, f"{family}: no crash in {INT_BUDGET} execs (seed {SEED}): {t1}")
        return
    sha = hashlib.sha1(c1).hexdigest()[:12]
    rec["int"][family] = (n1, sha)
    want = INT[family]
    same = n1 == n2 and c1 == c2 and i1 == i2 and s1 == s2
    check(same and (record_mode or want == (n1, sha)),
          f"{family}: the pin's typed gaps find the planted bug at exec {n1} ({sha}), twice "
          f"{'the same' if same else f'-- the second at {n2}'}"
          + ("" if record_mode or want == (n1, sha) else f"; recorded {want}"))
    kind, body = records(c1).get(stream, (None, b""))
    gaps = [struct.unpack("<I", body[i:i + 4])[0] for i in range(0, len(body) - 3, 4)]
    small = sum(1 for x in gaps if x < 1000)
    check(kind == 2 and small >= 8, f"{family}: the crash input's {stream} holds the trigger: {len(gaps)} gaps, "
          f"{small} under 1000 instructions")
    # Alone: a fresh directory with the machine and the crash.
    d = os.path.join(tmp, f"{family}-replay")
    m, image, task, _ = int_machine(family, d, True)
    open(os.path.join(d, "crash"), "wb").write(c1)
    r = proc.run([lb, "emu", "--machine", m, "--input", os.path.join(d, "crash"), "--start", f"pc={task}",
                  "--stop-on-fault", "--max-insns", "20000000", "--json", image], 300, text=True, errors="replace")
    b = proc.run([lb, "emu", "--machine", m, "--snapshot-at", f"pc={task}", "--snapshot-out",
                  os.path.join(d, "start.snap"), "--max-insns", "20000000", image], 300, text=True, errors="replace")
    boot = re.search(r"^snapshot: .* at (\d+) instructions", b.stderr, re.M)
    try:
        j = json.loads(r.stdout)
        stop, insns = (j.get("stop") or {}).get("text", "?"), j["retired"] - int(boot.group(1))
    except (ValueError, KeyError, AttributeError, TypeError):
        stop, insns = f"(no JSON: {r.stderr.strip()[-200:]})", None
    check(stop == s1 and insns == i1,
          f"{family}: the crash replays alone: {stop} ({insns} instructions; the fuzzer's {s1}, {i1})")
    # Without "fuzz" the pin keeps the model's rate: nothing to find.
    n, _, s, _, t = int_campaign(lb, os.path.join(tmp, f"{family}-model"), family, fuzzed=False, budget=300)
    check(n is None, f"{family}: with the sensor's \"fuzz\" taken out, 300 execs: "
          + (f"a crash at exec {n}, {s}" if n is not None else f"no crash ({t})"))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--keep")
    ap.add_argument("--record", action="store_true")
    a = ap.parse_args()
    if not os.path.exists(APP):
        return proc.skip(f"{os.path.relpath(APP, ROOT)} missing (firmware/build_io.sh g474busfuzz)")
    lb = os.path.abspath(a.ladybug)
    # The recorded execs are this build's: the pinned one.
    pin = re.search(r"^G474BUSFUZZ_SHA=(\w+)", open(os.path.join(ROOT, "firmware", "build_io.sh")).read(), re.M)
    have = hashlib.sha256(open(APP, "rb").read()).hexdigest()
    if not check(pin and pin.group(1) == have, f"{os.path.relpath(APP, ROOT)} is the pinned build ({have[:12]})"):
        return 1
    tasks = [t for t in TASKS if not a.only or t in a.only.split(",")]
    ints = [f for f in INT if not a.only or f in a.only.split(",")]
    for f in ints:
        img = os.path.join(BUSINT, "fz-busint-nrf.elf" if f == "int-nrf" else "fz-busint-esp32c3.bin")
        if not os.path.exists(img):
            return proc.skip(f"{os.path.relpath(img, ROOT)} missing (make in tests/firmware/fuzz/arch)")
    if "int-esp32c3" in ints and not os.path.exists(os.path.join(ROOT, "firmware", "images", "esp32c3", "esp32c3-rom.bin")):
        return proc.skip("firmware/images/esp32c3/esp32c3-rom.bin missing (firmware/build_esp32c3.sh)")
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-fuzzbus-")
    os.makedirs(tmp, exist_ok=True)
    rec = {"typed": {}, "plain": {}, "int": {}}
    try:
        for t in tasks:
            task_check(lb, tmp, t, a.record, rec)
        if CONSOLE_TASK in tasks:
            console_check(lb, tmp, a.record, rec)
        for f in ints:
            int_check(lb, tmp, f, a.record, rec)
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    if a.record:
        print(json.dumps(rec))
    failed = sum(1 for ok, _ in results if not ok)
    print(f"fuzz-bus: {len(results) - failed} of {len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
