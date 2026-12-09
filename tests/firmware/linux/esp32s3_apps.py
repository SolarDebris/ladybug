#!/usr/bin/env python3
"""The ESP32-S3 apps of PLAN.md M29 CV-2: their consoles on ladybug against
Espressif's QEMU fork's, byte for byte.

    esp32s3_apps.py APP --record OUT             the fork's console
    esp32s3_apps.py APP --ladybug BIN [--record OUT]
                                                 ladybug's, checked against
                                                 expected/esp32s3-APP.qemu.console

APP is one of:

  crypto  firmware/esp32s3/crypto: mbedTLS's self-tests on the AES, SHA and
          RSA blocks and GDMA, the SHA-512 modes, GDMA's memory-to-memory
          channel (esp_async_memcpy), HMAC and DS (4096 bits) on ESP-IDF's
          test vectors. About 455M instructions to "crypto: done".
  psram   firmware/esp32s3/psram: ESP-IDF with 2 MiB of quad PSRAM on the
          cache: heap_caps in it, a pattern written through the data cache
          window and read back, GDMA copies into and out of it. The fork runs
          with -m 2M (its SPI1 PSRAM on CS1); ladybug with
          machines/esp32s3-psram.json.

The images are firmware/build_esp32s3.sh apps'; the fork runs as
../oracle_esp32.py --machine esp32s3 runs it (-icount shift=3,sleep=off, the
watchdogs off, -seed 1), ladybug until the app's last line (--end-output).

Exit 0 if the consoles are the same, 1 if not, 2 without the images.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
IMAGES = os.path.join(REPO, "firmware", "images", "esp32s3")
ROM = os.path.join(IMAGES, "esp32s3_rev0_rom.bin")
ORACLE = os.path.join(HERE, "..", "oracle_esp32.py")

APPS = {
    # mark: the last line's start; end: its end, where ladybug stops.
    "crypto": dict(mark=b"crypto: done", end="failed\r\n", machine="esp32s3.json", qemu="",
                   max_insns=600_000_000),
    "psram": dict(mark=b"psram: done", end="failed\r\n", machine="esp32s3-psram.json", qemu="-m 2M",
                  max_insns=600_000_000),
    # M30 CV-3: the psram app built for octal PSRAM, on the fork's octal chip.
    # Its log timestamps from the memory test's end on differ (a ROM CCOUNT
    # delay loop leaves at another iteration, 59.4M lines in: the two-core
    # schedule, EX's), so they are compared with the stamps masked and
    # the stamps that differ counted.
    "psram-oct": dict(mark=b"psram: done", end="failed\r\n", machine="esp32s3-psram-oct.json",
                      qemu="-m 4M -global driver=ssi_psram,property=is_octal,value=true",
                      max_insns=600_000_000, mask_stamps=True),
}


def cut(console, mark):
    """`console` to the end of the line with `mark`, or None."""
    at = console.find(mark)
    if at < 0:
        return None
    end = console.find(b"\n", at)
    return None if end < 0 else console[:end + 1]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("app", choices=sorted(APPS))
    ap.add_argument("--ladybug", help="run ladybug (else the fork) and check it")
    ap.add_argument("--record", help="write the console transcript here")
    ap.add_argument("--max-insns", type=int)
    ap.add_argument("--timeout", type=float, default=120.0, help="the fork's run, in seconds")
    a = ap.parse_args(argv)
    app = APPS[a.app]
    flash = os.path.join(IMAGES, a.app, "flash.bin")
    mark = app["mark"]
    if not (os.path.exists(flash) and os.path.exists(ROM)):
        print(f"esp32s3_apps {a.app}: no images (firmware/build_esp32s3.sh apps)")
        return 77
    if a.ladybug:
        machine = os.path.join(REPO, "machines", app["machine"])
        p = subprocess.run([a.ladybug, "emu", "--machine", machine, "--max-insns",
                            str(a.max_insns or app["max_insns"]), "--end-output", app["end"], flash],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        out = p.stdout
    else:
        cmd = [sys.executable, ORACLE, "--machine", "esp32s3", "--timeout", str(a.timeout),
               "--done-regex", mark.decode(), flash]
        if app["qemu"]:
            cmd[2:2] = ["--qemu-args", app["qemu"]]
        out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    console = cut(out, mark)
    if a.record:
        with open(a.record, "wb") as f:
            f.write(console if console is not None else out)
    name = f"esp32s3_apps {a.app}"
    if console is None:
        print(f"{name}: the console never reached \"{mark.decode()}\" ({len(out)} bytes)")
        return 1
    if not a.ladybug:
        print(f"{name}: {len(console)} bytes recorded")
        return 0
    with open(os.path.join(HERE, "expected", f"esp32s3-{a.app}.qemu.console"), "rb") as f:
        want = f.read()
    if app.get("mask_stamps") and console != want:
        import re
        stamp = re.compile(rb"^([IWE]) \(\d+\)", re.M)
        n = sum(1 for x, y in zip(console.split(b"\n"), want.split(b"\n")) if x != y)
        if stamp.sub(rb"\1 (-)", console) == stamp.sub(rb"\1 (-)", want):
            print(f"{name}: the console is the fork's but for {n} log timestamps, {len(want)} bytes")
            return 0
    if console == want:
        print(f"{name}: the console is the fork's, {len(want)} bytes")
        return 0
    n = next((i for i, (x, y) in enumerate(zip(console, want)) if x != y), min(len(console), len(want)))
    line = want[:n].count(b"\n") + 1
    print(f"{name}: the consoles differ at byte {n} (line {line})")
    print("  fork:    " + repr(want[max(0, n - 40):n + 40]))
    print("  ladybug: " + repr(console[max(0, n - 40):n + 40]))
    return 1


if __name__ == "__main__":
    sys.exit(main())
