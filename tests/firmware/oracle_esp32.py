#!/usr/bin/env python3
"""ESP32 oracle (PLAN.md M23, E2-1): run a flash image on Espressif's QEMU
fork (`qemu-system-xtensa -M esp32`, firmware/build_esp32.sh), capture
UART0, and convert QEMU's per-instruction CPU log of both cores into a
ladybug-style trace from reset.

    oracle_esp32.py [--trace-file F] [--max-insns N] [--timeout S]
                    [--efuse F] flash.bin

The fork runs as ESP-IDF's `idf.py qemu` runs it (tools/idf_py_actions/
qemu_ext.py) but for its `-m 4M` (PSRAM, which hello_world does not use):
the flash image on the SPI flash, an eFuse image (a copy of --efuse,
default efuse.bin beside the image, since the fork writes to it), the
timer groups' watchdogs off; and -nic none and -icount (--icount, default
shift=3,sleep=off). The ESP32's RNG register is QEMU's guest random source,
the host's entropy unless -seed makes it deterministic: the fork runs with
-seed 1, which plugins/esp32.lua's `rng` reproduces. (esp32c3_rand.c, the
ESP32-C3's rand(), is preloaded as well, for anything else reading it.)

The trace line is oracle_xtensa.py's dc233c line (`pc=XXXXXXXX a0=...
a15=... sar=... ps=... lbeg=... lend=... lcount=... wb=... ws=...
acclo=... acchi=... m0=... m3=...`), then `br=` and the core,
` cpu=N` (PRO_CPU 0, APP_CPU 1), the state after the instruction retires.
QEMU (-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain) dumps each core's
state before each of its instructions, the cores in turn: an instruction's
line is its pc and its core's next dump, written when that dump comes -- so
a core's last instruction of a turn comes out at its next turn's first
dump, with the state then (an interrupt taken at the start of the turn,
after WAITI, shows in the WAITI's line), after the lines of the other
core's turn. ladybug's trace of several Xtensa cores pairs its lines the
same way (Engine.hold_trace).

Without --trace-file only the console is captured (--timeout seconds of
the host's time, or until --done-regex matches a line).
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import shutil
import subprocess
import sys

import qemu_oracle as Q
import oracle_esp32c3 as C3

HERE = os.path.dirname(os.path.abspath(__file__))
QEMU = os.path.join(HERE, "..", "..", "firmware", "images", "_tools", "qemu-esp", "bin",
                    "qemu-system-xtensa")
RESET = 0x40000400
ICOUNT = "shift=3,sleep=off"

SRS = [("sar", "SAR"), ("ps", "PS"), ("lbeg", "LBEG"), ("lend", "LEND"), ("lcount", "LCOUNT"),
       ("wb", "WINDOWBASE"), ("ws", "WINDOWSTART"), ("acclo", "ACCLO"), ("acchi", "ACCHI"),
       ("m0", "M0"), ("m1", "M1"), ("m2", "M2"), ("m3", "M3"), ("br", "BR")]

# A TB's log: its header (the core, then the flags in the third field), the dump.
STATE_RE = re.compile(
    r"^Trace (\d+): \S+ \[[0-9a-f]+/[0-9a-f]+/([0-9a-f]+)/[0-9a-f]+\][^\n]*\n"
    r"PC=([0-9a-f]{8})\n\n((?:.*\n)*?)\n" + r"((?: A\d\d=[0-9a-f]{8}\s+){16})", re.M)
TBFLAG_YIELD = 0x20000
SR_RE = re.compile(r"(\w+)=([0-9a-f]{8})")


def state_of(m):
    """(cpu, pc, a0-a15, srs) of a dump, or None for a TB that does not run
    its instruction (oracle_xtensa.py's yield)."""
    if int(m.group(2), 16) & TBFLAG_YIELD:
        return None
    sr = dict(SR_RE.findall(m.group(4)))
    a = [int(x, 16) for x in re.findall(r"A\d\d=([0-9a-f]{8})", m.group(5))]
    return (int(m.group(1)), int(m.group(3), 16), a, tuple(int(sr.get(q, "0"), 16) for _, q in SRS))


def fmt(cpu, pc, a, srs):
    return ("pc=%08x " % pc + " ".join("a%d=%08x" % (i, a[i]) for i in range(16)) + " " +
            " ".join("%s=%08x" % (n, v) for (n, _), v in zip(SRS, srs)) + " cpu=%d" % cpu)


class Interleave:
    """Lines as their cores' next dumps come: instruction k (a dump) is
    complete, and written, at its core's next dump."""

    def __init__(self, emit, max_insns):
        self.emit, self.max = emit, max_insns
        self.pending = {}          # cpu -> pc of its last dump
        self.last = None
        self.n = 0

    @property
    def done(self):
        return self.n >= self.max

    def drop(self, pc):
        """A TB that stopped before its instruction ran (the yield): QEMU
        logs that right after the dump, so it is the last core's."""
        if self.pending.get(self.last) == pc:
            del self.pending[self.last]

    def feed(self, st):
        cpu, pc, a, srs = st
        if cpu in self.pending and not self.done:
            self.emit(fmt(cpu, self.pending[cpu], a, srs))
            self.n += 1
        self.pending[cpu] = pc
        self.last = cpu
        return self.done


def command(flash, efuse, serial, icount, extra=(), machine="esp32"):
    """The fork's command line; `machine` esp32 or esp32s3 (ESP-3: the same
    options, its own device names)."""
    return [QEMU, "-M", machine, "-display", "none", "-monitor", "none",
            "-serial", f"file:{serial}", "-nic", "none",
            "-drive", f"file={flash},if=mtd,format=raw,snapshot=on",
            "-drive", f"file={efuse},if=none,format=raw,id=efuse",
            "-global", f"driver=nvram.{machine}.efuse,property=drive,value=efuse",
            "-global", f"driver=timer.{machine}.timg,property=wdt_disable,value=true",
            "-icount", icount, "-seed", "1"] + list(extra)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--trace-file")
    ap.add_argument("--max-insns", type=int, default=1_000_000)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--done-regex", default=None)
    ap.add_argument("--efuse")
    ap.add_argument("--icount", default=ICOUNT)
    ap.add_argument("--qemu-args", default="")
    ap.add_argument("--print-cmd", action="store_true")
    ap.add_argument("--workdir")
    ap.add_argument("--machine", default="esp32", choices=["esp32", "esp32s3"],
                    help="the fork's machine (ESP-3: esp32s3, its two LX7 cores)")
    ap.add_argument("flash")
    a = ap.parse_args(argv)
    wd = Q.workdir(a.workdir, "lb-esp32-")
    flash = os.path.abspath(a.flash)
    efuse = os.path.join(wd, "efuse.bin")
    shutil.copyfile(a.efuse or os.path.join(os.path.dirname(flash), "efuse.bin"), efuse)
    serial = os.path.join(wd, "serial.txt")
    extra = shlex.split(a.qemu_args)
    os.environ["LD_PRELOAD"] = C3.rand_shim(wd)
    if a.print_cmd:
        print("LD_PRELOAD=" + shlex.quote(os.environ["LD_PRELOAD"]) + " " +
              shlex.join(command(flash, efuse, serial, a.icount, extra, a.machine)))
        return 0
    if a.trace_file:
        with Q.Stream(wd, serial, a.timeout, a.done_regex) as s, open(a.trace_file, "w") as o:
            s.start(command(flash, efuse, serial, a.icount,
                            extra + ["-accel", "tcg,one-insn-per-tb=on"] + Q.trace_args("cpu,exec,nochain,int", s.fifo),
                            a.machine))
            t = Interleave(lambda l: o.write(l + "\n"), a.max_insns)
            buf = ""
            for chunk in s.chunks(lambda: t.done):
                buf += chunk
                ev, buf = Q.regex_events(buf, STATE_RE)
                for kind, m in ev:
                    if kind == "x":
                        t.drop(int(m.group(1), 16))
                        continue
                    st = state_of(m)
                    if st and t.feed(st):
                        break
                if t.done:
                    break
        sys.stdout.write(s.uart)
        print(f"oracle: {t.n} instructions traced", file=sys.stderr)
        return 0
    Q.unlink(serial)
    uart, reason = Q.run_until_done(command(flash, efuse, serial, a.icount, extra, a.machine), serial, a.timeout,
                                    a.done_regex, stop="kill")
    sys.stdout.write(uart)
    print(f"stop: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
