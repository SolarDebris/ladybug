#!/usr/bin/env python3
"""SeaBIOS on QEMU's pc from reset to its boot prompt and on: the X86-7
acceptance (PLAN.md M14).

    seabios_check.py [--ladybug BIN] [--bios FILE] [--console-only | --trace-only]
    seabios_check.py --record-qemu OUT [--bios FILE]

The firmware is QEMU's own bios-256k.bin, SeaBIOS, as QEMU 11.1.1 ships it
on the machine the reference was made on (Arch Linux's seabios 1.17.0-2,
"SeaBIOS (version Arch Linux 1.17.0-2-2)"): the file in QEMU's data
directory, or --bios, pinned by SHA-256 (BIOS_SHA256). Another build boots
differently, so without the pinned file the check is skipped (exit 77).

The board is machines/x86-pc-seabios.json, QEMU's

  qemu-system-x86_64 -M pc-i440fx-11.1,acpi=off,hpet=off,smbus=off,smm=off,\\
      vmport=off,graphics=off -global apic-common.vapic=off -cpu qemu64,-svm \\
      -m 128M -smp 1 -nodefaults -no-user-config -bios bios-256k.bin \\
      -icount shift=3,sleep=off -rtc clock=vm,base=2026-10-01T00:00:00 \\
      -boot menu=on -display none -monitor none -serial ... -no-reboot

(oracle_x86.py's PC_MACHINE, PC_ICOUNT, PC_ARGS): no NIC, no VGA, no
option ROM, no ACPI tables to build; with no graphics SeaBIOS's console is
COM1 (sercon). This build has its debug output (port 0x402) compiled out,
so the serial port is its only log. It prints its banner, "Press ESC for
boot menu." (the prompt, 1.58M instructions from reset), waits 2.5 s of
virtual time on the PIT's interrupt, tries the floppy and the disk (there
are none) and says "No bootable device." (5.84M), then idles.

Two checks, both by default:
  - the console: ladybug's, 6M instructions from reset, is QEMU's byte for
    byte (expected/x86-pc-seabios.console, from --record-qemu);
  - the trace: the first 10M instructions from reset match QEMU's
    (oracle_x86.py --pc --from-reset --stream), by the fingerprint
    expected/x86-pc-seabios.sha1 (../mips/kernel_check.py --fingerprint).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "tests", "firmware"))
from oracle_x86 import CPU, PC_ARGS, PC_ICOUNT, PC_MACHINE  # noqa: E402

BIOS_SHA256 = "b7dea28b1ab93d43f427232f5f6ab07c828fd97765d9b1daaf1b1712b39946e2"
MACHINE = os.path.join(REPO, "machines", "x86-pc-seabios.json")
CONSOLE = os.path.join(HERE, "expected", "x86-pc-seabios.console")
FINGERPRINT = os.path.join(HERE, "expected", "x86-pc-seabios.sha1")
KERNEL_CHECK = os.path.join(REPO, "tests", "firmware", "mips", "kernel_check.py")
CONSOLE_INSNS = 6_000_000
TRACE_INSNS = 10_000_000
LAST_LINE = b"No bootable device.\r\n"


def find_bios(given):
    if given:
        return given if os.path.exists(given) else None
    dirs = ["/usr/share/qemu", "/usr/local/share/qemu", "/usr/share/seabios"]
    try:
        out = subprocess.run(["qemu-system-x86_64", "-L", "help"], capture_output=True, text=True,
                             timeout=30).stdout
        dirs = [l.strip() for l in out.splitlines() if l.strip()] + dirs
    except (OSError, subprocess.SubprocessError):
        pass
    for d in dirs:
        p = os.path.join(d, "bios-256k.bin")
        if os.path.exists(p):
            return p
    return None


def record_qemu(bios, out):
    """QEMU's serial output, until SeaBIOS gives up on booting."""
    with tempfile.TemporaryDirectory(prefix="lb-seabios-") as wd:
        serial = os.path.join(wd, "serial.txt")
        cmd = ["qemu-system-x86_64", "-M", PC_MACHINE, "-cpu", CPU, "-m", "128M", "-smp", "1",
               "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none", "-monitor", "none",
               "-serial", f"file:{serial}", "-bios", bios, "-icount", PC_ICOUNT] + PC_ARGS
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t0 = time.time()
        data = b""
        while time.time() - t0 < 60:
            if os.path.exists(serial):
                data = open(serial, "rb").read()
                if data.endswith(LAST_LINE):
                    break
            time.sleep(0.1)
        p.kill()
        p.wait()
    if not data.endswith(LAST_LINE):
        print("seabios_check: QEMU never said 'No bootable device.'", file=sys.stderr)
        return 1
    open(out, "wb").write(data)
    print(f"seabios_check: {len(data)} bytes of QEMU's console in {out}")
    return 0


def check_console(lb, bios):
    p = subprocess.run([lb, "emu", "--machine", MACHINE, "--max-insns", str(CONSOLE_INSNS), bios],
                       capture_output=True, timeout=600)
    want = open(CONSOLE, "rb").read()
    if p.stdout != want:
        n = next((i for i, (a, b) in enumerate(zip(p.stdout, want)) if a != b), min(len(p.stdout), len(want)))
        print(f"seabios_check: the console differs from QEMU's at byte {n}:\n"
              f"  qemu    {want[max(0, n - 40):n + 40]!r}\n  ladybug {p.stdout[max(0, n - 40):n + 40]!r}")
        return 1
    print(f"seabios_check: the console ({len(want)} bytes, to 'No bootable device.') is QEMU's")
    return 0


def check_trace(lb, bios):
    return subprocess.run([sys.executable, KERNEL_CHECK, "--ladybug", lb, "--max-insns", str(TRACE_INSNS),
                           "--fingerprint", FINGERPRINT,
                           "--machine", MACHINE, bios]).returncode


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", default=os.path.join(REPO, "zig-out", "bin", "ladybug"))
    ap.add_argument("--bios", help="SeaBIOS's bios-256k.bin (default: QEMU's)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--console-only", action="store_true")
    g.add_argument("--trace-only", action="store_true")
    g.add_argument("--record-qemu", metavar="OUT", help="save QEMU's console to OUT")
    a = ap.parse_args(argv)
    bios = find_bios(a.bios)
    if bios is None:
        print("seabios_check: no bios-256k.bin (QEMU's SeaBIOS): skipped")
        return 77
    sha = hashlib.sha256(open(bios, "rb").read()).hexdigest()
    if sha != BIOS_SHA256:
        print(f"seabios_check: {bios} is not the SeaBIOS build the reference is of "
              f"(SHA-256 {sha[:16]}..., want {BIOS_SHA256[:16]}...): skipped")
        return 77
    if a.record_qemu:
        return record_qemu(bios, a.record_qemu)
    status = 0
    if not a.trace_only:
        status |= check_console(a.ladybug, bios)
    if not a.console_only and status == 0:
        status |= check_trace(a.ladybug, bios)
    return status


if __name__ == "__main__":
    sys.exit(main())
