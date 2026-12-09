#!/usr/bin/env python3
"""ESP-IDF's uart_echo on the ESP32-C3 (PLAN.md M23, E1-2): UART receive,
on ladybug against Espressif's QEMU fork.

    esp32c3_echo.py --ladybug BIN [--fork] [--record OUT]
    esp32c3_echo.py --record-fork      the fork's console, to expected/

The image is firmware/build_esp32c3.sh apps' uart_echo: the example's echo
task on UART0 (the console's UART), which echoes what it reads and logs it
("Recv str: ..."). Each side boots it, and once the app has started
(main_task's "Returned from app_main()") is sent LINE; the run ends when
the log line comes back.

  - The fork runs as ../oracle_esp32c3.py runs it, with its serial on
    stdio, LINE written to it. Its console is kept in
    expected/esp32c3-echo.qemu.console (--record-fork writes it); --fork
    runs the fork again instead.
  - ladybug runs with --console-in - --record-input LOG (M18): LINE is
    written to its stdin, which is closed once the echo is back, which ends
    the recording. Then ladybug runs again from LOG
    (--replay-input), which must give the recording run's console exactly.

The consoles must be the same but for the log lines' timestamps: when the
line arrives depends on the host's timing on the fork (QEMU's chardev hands
input over from its main loop), so "I (31)" and the like are masked.

Exit 0 if both checks pass, 1 if not, 2 without the images.
"""
from __future__ import annotations

import argparse
import os
import re
import select
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))
import oracle_esp32c3 as O  # noqa: E402
import qemu_oracle as Q  # noqa: E402

IMAGES = os.path.join(REPO, "firmware", "images", "esp32c3")
FLASH = os.path.join(IMAGES, "uart_echo", "flash.bin")
ROM = os.path.join(IMAGES, "esp32c3-rom.bin")
MACHINE = os.path.join(REPO, "machines", "esp32c3.json")
EXPECTED = os.path.join(HERE, "expected", "esp32c3-echo.qemu.console")

LINE = b"hello ladybug, echo this line\r"
READY = b"Returned from app_main()"
DONE = re.compile(rb"Recv str: [^\n]*\n")
STAMP = re.compile(rb"^([IWE]) \(\d+\)", re.M)


def converse(p, timeout, close):
    """Read `p`'s stdout; write LINE once READY shows, stop when DONE does
    (closing `p`'s stdin then if `close`). The console, and whether DONE
    came."""
    out, sent, end = b"", False, time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([p.stdout], [], [], 0.2)
        if r:
            chunk = os.read(p.stdout.fileno(), 65536)
            if not chunk:
                break
            out += chunk
        if not sent and READY in out:
            p.stdin.write(LINE)
            p.stdin.flush()
            sent = True
        if sent and DONE.search(out[out.find(READY):]):
            if close:
                p.stdin.close()
            return out, True
    return out, False


def cut(console):
    """Up to the end of the echo's log line."""
    at = console.find(READY)
    m = DONE.search(console, at if at >= 0 else 0)
    return console[:m.end()] if m else console


def run_fork(timeout):
    wd = tempfile.mkdtemp(prefix="lb-echo-")
    efuse = os.path.join(wd, "efuse.bin")
    with open(os.path.join(os.path.dirname(FLASH), "efuse.bin"), "rb") as f, open(efuse, "wb") as g:
        g.write(f.read())
    cmd = O.command(FLASH, efuse, "/dev/null", O.ICOUNT)
    cmd[cmd.index("-serial") + 1] = "stdio"
    env = dict(os.environ, LD_PRELOAD=O.rand_shim(wd))
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         env=env, start_new_session=True)
    try:
        out, ok = converse(p, timeout, False)
    finally:
        Q.kill(p)
        Q.unlink(efuse, os.path.join(wd, "esp32c3_rand.so"))
        os.rmdir(wd)
    return out, ok


def run_ladybug(lb, log, max_insns, timeout):
    p = subprocess.Popen([lb, "emu", "--machine", MACHINE, "--max-insns", str(max_insns),
                          "--console-in", "-", "--record-input", log, FLASH],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        out, ok = converse(p, timeout, True)
        # Its stdin closed, the recording ends; the rest of the console.
        rest = p.stdout.read() if ok else b""
        p.wait(timeout=timeout)
        out += rest
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    return out, ok


def replay_ladybug(lb, log, max_insns):
    p = subprocess.run([lb, "emu", "--machine", MACHINE, "--max-insns", str(max_insns),
                        "--replay-input", log, FLASH],
                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return p.stdout


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug")
    ap.add_argument("--fork", action="store_true", help="run the fork, not its recorded console")
    ap.add_argument("--record-fork", action="store_true", help="record the fork's console to expected/")
    ap.add_argument("--record", help="write the consoles here (OUT.fork, OUT.ladybug, OUT.replay)")
    ap.add_argument("--max-insns", type=int, default=60_000_000)
    ap.add_argument("--timeout", type=float, default=120.0)
    a = ap.parse_args(argv)
    if not (os.path.exists(FLASH) and os.path.exists(ROM)):
        print("esp32c3_echo: no images (firmware/build_esp32c3.sh apps)")
        return 77
    if a.record_fork:
        fork, fok = run_fork(a.timeout)
        if not fok:
            print("esp32c3_echo: the fork never echoed the line")
            return 1
        with open(EXPECTED, "wb") as f:
            f.write(cut(fork))
        print(f"esp32c3_echo: {len(cut(fork))} bytes recorded")
        return 0
    if not a.ladybug:
        ap.error("give --ladybug or --record-fork")
    if a.fork:
        fork, fok = run_fork(a.timeout)
    else:
        with open(EXPECTED, "rb") as f:
            fork, fok = f.read(), True
    wd = tempfile.mkdtemp(prefix="lb-echo-")
    log = os.path.join(wd, "input.log")
    try:
        ours, lok = run_ladybug(a.ladybug, log, a.max_insns, a.timeout)
        replay = replay_ladybug(a.ladybug, log, a.max_insns)
    finally:
        Q.unlink(log)
        os.rmdir(wd)
    if a.record:
        for name, data in (("fork", fork), ("ladybug", ours), ("replay", replay)):
            with open(f"{a.record}.{name}", "wb") as f:
                f.write(data)
    if not fok:
        print("esp32c3_echo: the fork never echoed the line")
        return 1
    if not lok:
        print("esp32c3_echo: ladybug never echoed the line")
        return 1
    status = 0
    if cut(replay) != cut(ours):
        print("esp32c3_echo: the replay's console is not the recording run's")
        status = 1
    want, got = STAMP.sub(rb"\1 (t)", cut(fork)), STAMP.sub(rb"\1 (t)", cut(ours))
    if want != got:
        n = next((i for i, (x, y) in enumerate(zip(got, want)) if x != y), min(len(got), len(want)))
        print(f"esp32c3_echo: the consoles differ at byte {n} (timestamps masked)")
        print("  fork:    " + repr(want[max(0, n - 40):n + 40]))
        print("  ladybug: " + repr(got[max(0, n - 40):n + 40]))
        return 1
    if status == 0:
        print(f"esp32c3_echo: the echo is the fork's ({len(want)} bytes, timestamps masked), "
              "and the replay is the recording")
    return status


if __name__ == "__main__":
    sys.exit(main())
