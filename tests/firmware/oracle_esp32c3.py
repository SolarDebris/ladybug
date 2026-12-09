#!/usr/bin/env python3
"""ESP32-C3 oracle (PLAN.md M20, C3-1): run a flash image on Espressif's
QEMU fork (`qemu-system-riscv32 -M esp32c3`, firmware/build_esp32c3.sh),
capture UART0, and convert QEMU's per-instruction CPU log into a
ladybug-style trace from reset.

    oracle_esp32c3.py [--trace-file F] [--max-insns N] [--timeout S]
                      [--efuse F] flash.bin

The fork runs as ESP-IDF's `idf.py qemu` runs it (tools/idf_py_actions/
qemu_ext.py): the flash image on the SPI flash, an eFuse image (a copy of
--efuse, default efuse.bin beside the image, since the fork writes to it),
the timer groups' watchdogs off; and -nic none, and -icount (--icount,
default shift=3,sleep=off) so its time is the instruction count's.

The trace line is oracle_riscv.py's (`pc=XXXXXXXX x1=... x31=...`, the
state after the instruction), and the first line is the ROM's first
instruction at the reset vector, 0x40000000: no comment line.

The fork's SYSCON_RND_DATA_REG returns the host's rand(), seeded with the
time of day, so no two runs would agree past the bootloader's first random
number: QEMU runs with esp32c3_rand.c preloaded (built into the work
directory with cc), a rand() of a fixed sequence -- the one
plugins/esp32c3.lua's model of that register gives.

Without --trace-file only the console is captured (--timeout seconds of
the host's time, or until --done-regex matches a line).
"""
from __future__ import annotations

import argparse
import os
import shlex
import re
import shutil
import sys

import qemu_oracle as Q
import oracle_riscv as R
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU = os.path.join(HERE, "..", "..", "firmware", "images", "_tools", "qemu-esp", "bin",
                    "qemu-system-riscv32")
RESET = 0x40000000
ICOUNT = "shift=3,sleep=off"

# The fork's QEMU 9.2 dumps no `priv` line (the hart is always in M-mode).
_X = r"\s+x\d+/\w+\s+([0-9a-f]+)"
STATE_RE = re.compile(
    r"^ pc\s+([0-9a-f]+)\s*\n(?:.*\n)*?"
    r" x0/zero\s+[0-9a-f]+" + _X * 3 + r"\s*\n" + (r"" + _X * 4 + r"\s*\n") * 7,
    re.M)


def parse_states(text):
    def state(m):
        return (int(m.group(1), 16), [0] + [int(x, 16) for x in m.groups()[1:]], "M")
    return Q.states_of(text, STATE_RE, state, mask=0xffffffff)


def rand_shim(wd):
    """esp32c3_rand.c built as a shared object in `wd`, for LD_PRELOAD."""
    so = os.path.join(wd, "esp32c3_rand.so")
    src = os.path.join(HERE, "esp32c3_rand.c")
    if not os.path.exists(so) or os.path.getmtime(so) < os.path.getmtime(src):
        proc.run(["cc", "-shared", "-fPIC", "-O2", "-o", so, src], 300, check=True, stdout=None, stderr=None)
    return so


def command(flash, efuse, serial, icount, extra=()):
    return [QEMU, "-M", "esp32c3", "-display", "none", "-monitor", "none",
            "-serial", f"file:{serial}", "-nic", "none",
            "-drive", f"file={flash},if=mtd,format=raw,snapshot=on",
            "-drive", f"file={efuse},if=none,format=raw,id=efuse",
            "-global", "driver=nvram.esp32c3.efuse,property=drive,value=efuse",
            "-global", "driver=timer.esp32c3.timg,property=wdt_disable,value=true",
            "-icount", icount] + list(extra)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--trace-file")
    ap.add_argument("--max-insns", type=int, default=1_000_000)
    ap.add_argument("--stop-pc", type=lambda v: int(v, 16))
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=None)
    ap.add_argument("--efuse")
    ap.add_argument("--icount", default=ICOUNT)
    ap.add_argument("--qemu-args", default="")
    ap.add_argument("--print-cmd", action="store_true")
    ap.add_argument("--workdir")
    ap.add_argument("flash")
    a = ap.parse_args(argv)
    wd = Q.workdir(a.workdir, "lb-esp32c3-")
    flash = os.path.abspath(a.flash)
    efuse = os.path.join(wd, "efuse.bin")
    shutil.copyfile(a.efuse or os.path.join(os.path.dirname(flash), "efuse.bin"), efuse)
    serial = os.path.join(wd, "serial.txt")
    extra = shlex.split(a.qemu_args)
    os.environ["LD_PRELOAD"] = rand_shim(wd)
    if a.print_cmd:
        print("LD_PRELOAD=" + shlex.quote(os.environ["LD_PRELOAD"]) + " " +
              shlex.join(command(flash, efuse, serial, a.icount, extra)))
        return 0
    if a.trace_file:
        with Q.Stream(wd, serial, a.timeout, a.done_regex) as s, open(a.trace_file, "w") as o:
            s.start(command(flash, efuse, serial, a.icount, extra + Q.trace_args("cpu,exec,nochain,int", s.fifo)))
            t = Q.Tracer(lambda l: o.write(l + "\n"), R._line, None, RESET, a.max_insns, a.stop_pc)
            n = Q.stream_regex_trace(s, STATE_RE, parse_states, t, 0xffffffff)
        sys.stdout.write(s.uart)
        print(f"oracle: {n} instructions traced", file=sys.stderr)
        return 0
    Q.unlink(serial)
    uart, reason = Q.run_until_done(command(flash, efuse, serial, a.icount, extra), serial, a.timeout,
                                    a.done_regex, stop="kill")
    sys.stdout.write(uart)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
