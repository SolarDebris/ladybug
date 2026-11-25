#!/usr/bin/env python3
"""The secure boot chain to a shell and OP-TEE's xtest (PLAN.md M20, EL3-4/5).

firmware/build_tfa.sh builds the images into firmware/images/linux/tfa/:
flash.bin (TF-A's BL1, and the FIP: BL2, BL31 and OP-TEE) and Image (Linux
6.12 with a Buildroot userland that has optee-client and optee-test).

The reference (QEMU 11.1.1):

  qemu-system-aarch64 -M virt,secure=on,virtualization=on -cpu cortex-a57 \\
      -m 1024 -nodefaults -display none -monitor none -no-reboot \\
      -serial stdio -serial file:<secure> -seed 1 -icount shift=4,sleep=off \\
      -rtc base=2026-10-01T00:00:00,clock=vm \\
      -bios flash.bin -device loader,file=Image,addr=0x60000000

QEMU makes its own device tree, its random seeds fixed by -seed 1;
ladybug's, machines/virt-a57-secure-linux.dtb, is that tree as it is in
QEMU's RAM at reset (`pmemsave 0x40000000 1048576` with -S): the same 1 MiB,
the same seeds. (`-dtb` with `-bios` would not do: under QEMU 11.1.1 the
chain then stops after BL31, even given QEMU's own dumped tree.)

UART0 is the normal world's console (TF-A's boot banners, Linux, the
shell); UART1 the secure world's (BL31's runtime and OP-TEE's log). Under
`-icount shift=4` QEMU's counter is one tick an instruction at virt's
62.5 MHz, which is ladybug's clock. ladybug runs
machines/virt-a57-secure-linux.json, whose UART1 goes to its log (stderr)
as `[uart1] ...` lines.

The script boots to the login, logs in as root, runs a few commands and
xtest's smoke level, and saves both consoles:

  --record OUT [--ladybug BIN]   OUT (normal world) and OUT.secure
  --check OUT                    the milestones, in order, and xtest's verdict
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
IMG = os.path.join(REPO, "firmware/images/linux/tfa")
MACHINE = os.path.join(REPO, "machines/virt-a57-secure-linux.json")
DTB = os.path.join(REPO, "machines/virt-a57-secure-linux.dtb")


def qemu_cmd(secure_out: str) -> list[str]:
    return ["qemu-system-aarch64", "-M", "virt,secure=on,virtualization=on", "-cpu", "cortex-a57",
            "-m", "1024", "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
            "-serial", "stdio", "-serial", "file:" + secure_out,
            "-seed", "1", "-icount", "shift=4,sleep=off", "-rtc", "base=2026-10-01T00:00:00,clock=vm",
            "-bios", os.path.join(IMG, "flash.bin"),
            "-device", "loader,file=%s,addr=0x60000000" % os.path.join(IMG, "Image")]


MILESTONES = [
    r"NOTICE:  Booting Trusted Firmware",
    r"NOTICE:  BL1: Booting BL2",
    r"NOTICE:  BL1: Booting BL31",
    r"NOTICE:  BL31: v2\.12\.0",
    r"Booting Linux on physical CPU 0x0000000000 \[0x411fd070\]",
    r"psci: PSCIv1\.1 detected in firmware",
    r"CPU: All CPU\(s\) started at EL2",
    r"optee: revision 4\.6",
    r"optee: initialized driver",
    r"Run /init as init process",
    r"Starting tee-supplicant: ",
    r"ladybug login:",
    r"Linux ladybug 6\.12\.47 .* aarch64 GNU/Linux",
    r"SHELL-OK 6",
]
SECURE_MILESTONES = [
    r"OP-TEE version: ",
    r"Primary CPU switching to normal world boot",
]

PROMPT = rb"\n# $"
XTEST = "xtest -l 0"


def xtest_verdict(text: str) -> str | None:
    """xtest's closing summary: "N subtests of which M failed" and the like."""
    m = re.search(r"(\d+) subtests? of which (\d+) failed", text)
    t = re.search(r"(\d+) test cases? of which (\d+) failed", text)
    if not (m and t):
        return None
    return f"{t.group(1)} cases ({t.group(2)} failed), {m.group(1)} subtests ({m.group(2)} failed)"


def check(text: str, secure: str = "") -> list[str]:
    missing = []
    for want, have in ((MILESTONES, text), (SECURE_MILESTONES, secure)):
        lines = have.replace("\r", "").split("\n")
        i = 0
        for m in want:
            rx = re.compile(m)
            j = i
            while j < len(lines) and not rx.search(lines[j]):
                j += 1
            if j == len(lines):
                missing.append(m)
            else:
                i = j + 1
    if XTEST and not re.search(r"\b0 failed", text or ""):
        missing.append("xtest: every case passed")
    return missing


def record(out: str, timeout: float, ladybug: str | None, commands: list[str], step: float = 7200,
           qemu_extra: list[str] = ()) -> int:
    if ladybug:
        err = open(out + ".stderr", "wb")
        p = subprocess.Popen([ladybug, "emu", "-M", MACHINE, "--console-in", "-",
                              os.path.join(IMG, "Image")],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
    else:
        p = subprocess.Popen(qemu_cmd(out + ".secure") + list(qemu_extra), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL)
    buf = b""
    t0 = time.time()

    def pump(until_rx: bytes, limit: float, start: int = 0) -> bool:
        nonlocal buf
        end = time.time() + limit
        while time.time() < end:
            r, _, _ = select.select([p.stdout], [], [], 0.2)
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    return False
                buf += chunk
                if re.search(until_rx, buf[start:]):
                    return True
        return False

    def send(s: bytes):
        p.stdin.write(s)
        p.stdin.flush()

    ok = pump(rb"ladybug login: $", timeout)
    if ok:
        send(b"root\n")
        ok = pump(PROMPT, step)
    for cmd in commands:
        if not ok:
            break
        mark = len(buf)
        send(cmd.encode() + b"\n")
        ok = pump(PROMPT, step, mark + len(cmd))
    p.kill()
    p.wait()
    text = buf.decode("latin-1").replace("\r", "")
    with open(out, "w") as f:
        f.write(text)
    if ladybug:
        err.close()
        sec = [l[len("[uart1] "):] for l in open(out + ".stderr", encoding="latin-1").read().split("\n")
               if l.startswith("[uart1] ")]
        with open(out + ".secure", "w") as f:
            f.write("\n".join(sec) + ("\n" if sec else ""))
    secure = open(out + ".secure", encoding="latin-1").read().replace("\r", "") if os.path.exists(out + ".secure") else ""
    if not ladybug:
        with open(out + ".secure", "w") as f:
            f.write(secure)
    missing = check(text, secure)
    print(f"recorded {len(text)} bytes in {time.time() - t0:.1f}s; xtest: {xtest_verdict(text)}; "
          f"missing milestones: {missing or 'none'}")
    return 0 if not missing else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--record")
    ap.add_argument("--check")
    ap.add_argument("--timeout", type=float, default=1200)
    ap.add_argument("--ladybug", help="with --record: boot under this ladybug instead of QEMU")
    ap.add_argument("--step", type=float, default=7200,
                    help="seconds each command may take (xtest: ~10 min under QEMU, over an hour under ladybug)")
    ap.add_argument("--no-xtest", action="store_true", help="only boot and log in")
    ap.add_argument("--qemu-extra", default="",
                    help="more QEMU options (\"-accel tcg,one-insn-per-tb=on\": as the traced runs)")
    a = ap.parse_args(argv)
    global XTEST
    cmds = ["uname -a", "echo SHELL-OK $((2*3))"]
    if a.no_xtest:
        XTEST = ""
    else:
        cmds.append(XTEST)
    if a.record:
        return record(a.record, a.timeout, a.ladybug, cmds, a.step, a.qemu_extra.split())
    if a.check:
        sec = a.check + ".secure"
        missing = check(open(a.check, encoding="latin-1").read(),
                        open(sec, encoding="latin-1").read() if os.path.exists(sec) else "")
        for m in missing:
            print("missing:", m)
        print("PASS" if not missing else f"FAIL ({len(missing)} missing)")
        return 0 if not missing else 1
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
