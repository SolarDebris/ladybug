#!/usr/bin/env python3
"""The ESP32-C3 crypto app (PLAN.md M23, E1-4): mbedTLS's self-tests on the
AES, SHA and RSA blocks and GDMA, then HMAC and the Digital Signature block
on ESP-IDF's test vectors -- its console on ladybug against Espressif's
QEMU fork's.

    esp32c3_crypto.py --record OUT             the fork's console
    esp32c3_crypto.py --ladybug BIN [--record OUT]
                                               ladybug's, checked against
                                               expected/esp32c3-crypto.qemu.console

The image is firmware/build_esp32c3.sh apps' crypto (firmware/esp32c3/
crypto), the fork run as ../oracle_esp32c3.py runs it. The transcript is
everything up to "crypto: done, N failed", about 400M instructions in.

Exit 0 if the consoles are the same, 1 if not, 2 without the images.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
IMAGES = os.path.join(REPO, "firmware", "images", "esp32c3")
FLASH = os.path.join(IMAGES, "crypto", "flash.bin")
ROM = os.path.join(IMAGES, "esp32c3-rom.bin")
MACHINE = os.path.join(REPO, "machines", "esp32c3.json")
EXPECTED = os.path.join(HERE, "expected", "esp32c3-crypto.qemu.console")
ORACLE = os.path.join(HERE, "..", "oracle_esp32c3.py")

MARK = b"crypto: done"


def cut(console):
    """`console` to the end of the line with MARK, or None."""
    at = console.find(MARK)
    if at < 0:
        return None
    end = console.find(b"\n", at)
    return None if end < 0 else console[:end + 1]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", help="run ladybug (else the fork) and check it")
    ap.add_argument("--record", help="write the console transcript here")
    ap.add_argument("--max-insns", type=int, default=450_000_000)
    ap.add_argument("--timeout", type=float, default=60.0, help="the fork's run, in seconds")
    a = ap.parse_args(argv)
    if not (os.path.exists(FLASH) and os.path.exists(ROM)):
        print("esp32c3_crypto: no images (firmware/build_esp32c3.sh apps)")
        return 77
    if a.ladybug:
        p = subprocess.run([a.ladybug, "emu", "--machine", MACHINE, "--max-insns", str(a.max_insns), FLASH],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        out = p.stdout
    else:
        out = subprocess.run([sys.executable, ORACLE, "--timeout", str(a.timeout), "--done-regex", "crypto: done",
                              FLASH], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    console = cut(out)
    if a.record:
        with open(a.record, "wb") as f:
            f.write(console if console is not None else out)
    if console is None:
        print(f"esp32c3_crypto: the console never reached \"{MARK.decode()}\" ({len(out)} bytes)")
        return 1
    if not a.ladybug:
        print(f"esp32c3_crypto: {len(console)} bytes recorded")
        return 0
    with open(EXPECTED, "rb") as f:
        want = f.read()
    if console == want:
        print(f"esp32c3_crypto: the console is the fork's, {len(want)} bytes")
        return 0
    n = next((i for i, (x, y) in enumerate(zip(console, want)) if x != y), min(len(console), len(want)))
    line = want[:n].count(b"\n") + 1
    print(f"esp32c3_crypto: the consoles differ at byte {n} (line {line})")
    print("  fork:    " + repr(want[max(0, n - 40):n + 40]))
    print("  ladybug: " + repr(console[max(0, n - 40):n + 40]))
    return 1


if __name__ == "__main__":
    sys.exit(main())
