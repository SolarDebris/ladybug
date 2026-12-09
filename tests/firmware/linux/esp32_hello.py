#!/usr/bin/env python3
"""ESP-IDF's hello_world on the ESP32 (two cores): ESP-2's acceptance run
(PLAN.md M23). Its console on ladybug against Espressif's QEMU fork's.

    esp32_hello.py --record OUT              the fork's console
    esp32_hello.py --ladybug BIN [--record OUT] [--mask-times]
                                               ladybug's, checked against
                                               expected/esp32-hello.qemu.console

The image is firmware/build_esp32.sh's: ESP-IDF v5.5.6's hello_world for
the esp32, merged into a 4 MiB flash image, with the eFuse image idf.py
qemu would give the fork (chip revision 0.3). The fork runs as
../oracle_esp32.py runs it (-icount shift=3,sleep=off, the watchdogs off,
-seed 1) and ladybug with machines/esp32.json. hello_world
prints its banner, counts down ten seconds and restarts, forever: the
transcript is everything up to the third boot's ROM banner -- two whole
boots, the second after the software reset -- which ladybug reaches within
--max-insns instructions.

--mask-times compares the lines with ESP-IDF's log timestamps ("I (453)")
masked, and says how many differ only there: ESP-2's interim gate (PLAN.md
M23), while ladybug's two-core schedule drifts from the fork's after the
APP_CPU starts.

Exit 0 if the consoles are the same, 1 if not, 2 without the images.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
IMAGES = os.path.join(REPO, "firmware", "images", "esp32")
FLASH = os.path.join(IMAGES, "hello_world", "flash.bin")
ROM = os.path.join(IMAGES, "esp32-v3-rom.bin")
MACHINE = os.path.join(REPO, "machines", "esp32.json")
EXPECTED = os.path.join(HERE, "expected", "esp32-hello.qemu.console")
ORACLE = os.path.join(HERE, "..", "oracle_esp32.py")

# The end of the transcript: the second software reset's ROM banner line.
MARK = b"rst:0xc (SW_CPU_RESET),boot:0x12 (SPI_FAST_FLASH_BOOT)\r\n"


def cut(console):
    """`console` up to and including the second MARK, or None."""
    at = console.find(MARK)
    if at < 0:
        return None
    at = console.find(MARK, at + len(MARK))
    return None if at < 0 else console[:at + len(MARK)]


TIME = re.compile(rb"^([IWE]) \(\d+\)")


def mask(line):
    """`line` with an ESP-IDF log line's timestamp masked."""
    return TIME.sub(rb"\1 (*)", line)


def record_qemu(timeout):
    p = subprocess.run([sys.executable, ORACLE, "--timeout", str(timeout), FLASH],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    return p.stdout


def run_ladybug(lb, max_insns):
    p = subprocess.run([lb, "emu", "--machine", MACHINE, "--max-insns", str(max_insns), FLASH],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.stdout, p.stderr


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", help="run ladybug (else the fork) and check it")
    ap.add_argument("--record", help="write the console transcript here")
    ap.add_argument("--max-insns", type=int, default=200_000_000)
    ap.add_argument("--mask-times", action="store_true",
                    help="pass with only ESP-IDF's log timestamps differing")
    ap.add_argument("--timeout", type=float, default=40.0, help="the fork's run, in seconds")
    a = ap.parse_args(argv)
    if not (os.path.exists(FLASH) and os.path.exists(ROM)):
        print("esp32_hello: no images (firmware/build_esp32.sh)")
        return 77
    if a.ladybug:
        out, err = run_ladybug(a.ladybug, a.max_insns)
    else:
        out, err = record_qemu(a.timeout), b""
    console = cut(out)
    if a.record:
        with open(a.record, "wb") as f:
            f.write(console if console is not None else out)
        if err:
            with open(a.record + ".stderr", "wb") as f:
                f.write(err)
    if console is None:
        print(f"esp32_hello: the console never reached the second reset ({len(out)} bytes)")
        return 1
    if not a.ladybug:
        print(f"esp32_hello: {len(console)} bytes recorded")
        return 0
    with open(EXPECTED, "rb") as f:
        want = f.read()
    if console == want:
        print(f"esp32_hello: the console is the fork's, {len(want)} bytes, two boots")
        return 0
    if a.mask_times:
        got_l, want_l = console.split(b"\n"), want.split(b"\n")
        if len(got_l) == len(want_l) and all(mask(x) == mask(y) for x, y in zip(got_l, want_l)):
            d = sum(x != y for x, y in zip(got_l, want_l))
            print(f"esp32_hello: the console is the fork's but for {d} lines' timestamps, two boots")
            return 0
    n = next((i for i, (x, y) in enumerate(zip(console, want)) if x != y), min(len(console), len(want)))
    line = want[:n].count(b"\n") + 1
    print(f"esp32_hello: the consoles differ at byte {n} (line {line})")
    print("  fork:    " + repr(want[n - 40 if n > 40 else 0:n + 40]))
    print("  ladybug: " + repr(console[n - 40 if n > 40 else 0:n + 40]))
    return 1


if __name__ == "__main__":
    sys.exit(main())
