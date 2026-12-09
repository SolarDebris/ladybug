#!/usr/bin/env python3
"""PLAN.md M25 EL-2: a 32-bit process under an arm64 Linux, QEMU's and ladybug's.

The kernel is firmware/build_arm64.sh's (Linux 6.12.47 with CONFIG_COMPAT:
the armsr armv8 OpenWrt Image has none, and refuses a 32-bit program with
ENOEXEC), booted as linux/armsr_armv8.py boots OpenWrt's: QEMU's `virt`
with one Cortex-A57 at EL1, and machines/virt-a57-linux.json on ladybug.

linux/compat32/hello32.S, a static ARM EABI program (A32 and Thumb, SVCs
from both, uname, set_tls and TPIDRURO, VFP, Advanced SIMD, LDREX/STREX),
is built here (clang, ld.lld), typed into the shell as printf escapes once
the boot reaches it, and run with address-space randomisation off. On QEMU
and on ladybug:

  - the console: what the program prints and its exit status;
  - the instruction trace of the process -- every AArch32 instruction it
    runs (the PCs of its text), with the registers before it: on QEMU the
    AArch32 dumps of `-d cpu,exec,nochain -dfilter TEXT` with
    one-insn-per-tb (both turned on from the monitor once the binary is in,
    so the boot runs at full speed); on ladybug an `on_pc` analysis script
    on every halfword of the text, which keeps its lines until the run
    ends (`--end-output`) and prints them after the console.

Both must be the same, line for line (an instruction an interrupt cut in
front of may be dumped twice by either: consecutive repeats are one).

  arm64_aa32.py --ladybug BIN [--work DIR]

Exit 0 when both agree, 1 when they differ, 2 when the image (or clang,
ld.lld, QEMU) is absent.
"""
from __future__ import annotations

import argparse
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import armsr_armv8 as A  # noqa: E402
import oracle_a64  # noqa: E402

REPO = A.REPO
IMAGE = os.path.join(REPO, "firmware/images/linux/arm64/Image")
MACHINE = os.path.join(REPO, "machines/virt-a57-linux.json")
SRC = os.path.join(HERE, "compat32", "hello32.S")
BASE = 0x3e000000
PROMPT = rb"\n# $"
DONE = "AA32-DONE"


def build(work):
    """hello32 (stripped, typed into the shell) and its text's range."""
    obj = os.path.join(work, "hello32.o")
    out = os.path.join(work, "hello32")
    subprocess.run(["clang", "--target=armv7a-linux-gnueabihf", "-c", "-o", obj, SRC], check=True)
    subprocess.run(["ld.lld", "-static", "-s", "-z", "max-page-size=4096", "-z", "noseparate-code",
                    "--build-id=none", f"--image-base={BASE:#x}", "-e", "_start", "-o", out, obj], check=True)
    ph = subprocess.run(["llvm-readelf", "-l", "-W", out], check=True, capture_output=True, text=True).stdout
    for line in ph.splitlines():
        f = line.split()
        if f and f[0] == "LOAD" and "E" in f[6:-1]:
            lo = int(f[2], 16)
            return out, lo, lo + int(f[4], 16)
    raise SystemExit("hello32: no executable segment")


def type_commands(data):
    """The shell commands that write `data` to /tmp/h: printf with every
    byte an octal escape, 96 bytes a line."""
    cmds = []
    for i in range(0, len(data), 96):
        esc = "".join("\\%03o" % b for b in data[i:i + 96])
        cmds.append(f"printf '{esc}' {'>' if i == 0 else '>>'} /tmp/h")
    return cmds


class Console:
    """A booting guest on a pipe: wait for text, type lines."""

    def __init__(self, p):
        self.p = p
        self.buf = b""

    def pump(self, until_rx, limit, start=0):
        end = time.time() + limit
        while time.time() < end:
            r, _, _ = select.select([self.p.stdout], [], [], 0.2)
            if r:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    return False
                self.buf += chunk
                if re.search(until_rx, self.buf[start:]):
                    return True
        return False

    def type(self, line, limit):
        mark = len(self.buf)
        self.p.stdin.write(line.encode() + b"\n")
        self.p.stdin.flush()
        return self.pump(PROMPT, limit, mark + len(line))

    def boot(self, limit, step):
        """To Buildroot's login, then root's shell."""
        if not self.pump(rb"ladybug login: $", limit):
            return False
        self.p.stdin.write(b"root\n")
        self.p.stdin.flush()
        return self.pump(PROMPT, step)


def prepare(con, binary, step):
    ok = con.type("echo 0 > /proc/sys/kernel/randomize_va_space", step)
    for c in type_commands(open(binary, "rb").read()):
        ok = ok and con.type(c, step)
    return ok and con.type("chmod +x /tmp/h", step)


RUN = "x=AA32; /tmp/h; echo ${x}-DONE $? ${x}-END"


def program_output(text):
    """What the program printed, from the run's command line to its end."""
    text = text.replace("\r", "")
    i = text.find(RUN)
    j = text.find(DONE + " ", i)
    if i < 0 or j < 0:
        return None
    k = text.find("\n", j)
    return text[i + len(RUN):k if k >= 0 else len(text)].strip("\n")


def dedup(lines):
    out = []
    for l in lines:
        if not out or out[-1] != l:
            out.append(l)
    return out


def qemu_run(binary, lo, hi, work, timeout):
    log = os.path.join(work, "qemu.log")
    # An abstract socket: a path under a deep TMPDIR is past AF_UNIX's 108.
    mon = f"ladybug-aa32-{os.getpid()}"
    # armsr_armv8.py's QEMU, its monitor on a socket.
    cmd = list(A.QEMU)
    cmd[cmd.index("-monitor") + 1] = f"unix:{mon},server=on,wait=off,abstract=on"
    cmd += ["-kernel", IMAGE, "-append", A.APPEND, "-D", log, "-dfilter", f"{lo:#x}..{hi - 1:#x}"]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    con = Console(p)
    try:
        if not con.boot(timeout, 60) or not prepare(con, binary, 60):
            return None, None, "QEMU: no shell"
        s = socket.socket(socket.AF_UNIX)
        s.connect("\0" + mon)
        for c in (b"one-insn-per-tb on\n", b"log cpu,exec,nochain\n"):
            s.sendall(c)
            time.sleep(0.5)
        con.type(RUN, 120)
        s.sendall(b"log none\n")
        time.sleep(0.5)
        s.close()
    finally:
        p.kill()
        p.wait()
        open(os.path.join(work, "qemu.console"), "wb").write(con.buf)
    text = con.buf.decode("latin-1")
    st = oracle_a64.parse_states(open(log, errors="replace").read())
    lines = [oracle_a64.fmt(x[0], x[1]) for x in st if isinstance(x[1], tuple)]
    return text, dedup(lines), None


SCRIPT = """
local lines = {}
local function hex(v) return string.format("%08x", v & 0xffffffff) end
local function insn(cpu, pc)
  local t = {string.format("pc=%016x", pc)}
  for i = 0, 12 do t[#t + 1] = "r" .. i .. "=" .. hex(cpu["x" .. i]) end
  local psr = (cpu.nf << 31) | (cpu.zf << 30) | (cpu.cf << 29) | (cpu.vf << 28) | (cpu.qf << 27) |
    ((cpu.itstate & 3) << 25) | (cpu.ge << 16) | ((cpu.itstate & 0xfc) << 8) | ((cpu.daif & 7) << 6) | cpu.cpsr_ctl
  t[#t + 1] = "sp=" .. hex(cpu.x13) .. " lr=" .. hex(cpu.x14) .. " cpsr=" .. hex(psr)
  lines[#lines + 1] = table.concat(t, " ")
end
-- The hook's own address, not cpu.pc: in a block of AArch32 code the
-- state's PC is the block's until it ends (the A32/T32 lifter writes r15
-- only at exits), and that is what a hook reads.
for a = LO, HI - 2, 2 do on_pc(a, function(cpu) insn(cpu, a) end) end
on_stop(function()
  print("")
  print("== aa32 trace")
  for _, l in ipairs(lines) do print(l) end
end)
"""


def ladybug_run(lb, binary, lo, hi, work, timeout):
    script = os.path.join(work, "aa32.lua")
    with open(script, "w") as f:
        f.write(SCRIPT.replace("LO", str(lo)).replace("HI", str(hi)))
    err = open(os.path.join(work, "ladybug.stderr"), "wb")
    p = subprocess.Popen([lb, "emu", "-M", MACHINE, "--console-in", "-", "--script", script,
                          "--end-output", "AA32-END", IMAGE],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
    con = Console(p)
    try:
        if not con.boot(timeout, 300) or not prepare(con, binary, 300):
            return None, None, "ladybug: no shell"
        mark = len(con.buf)
        p.stdin.write(RUN.encode() + b"\n")
        p.stdin.flush()
        con.pump(rb"== aa32 trace", 600, mark)
        # The rest of the script's lines, to the end of the run.
        while True:
            r, _, _ = select.select([p.stdout], [], [], 30)
            if not r:
                break
            chunk = os.read(p.stdout.fileno(), 1 << 20)
            if not chunk:
                break
            con.buf += chunk
    finally:
        p.kill()
        p.wait()
        open(os.path.join(work, "ladybug.console"), "wb").write(con.buf)
    text = con.buf.decode("latin-1")
    head, _, tail = text.partition("\n== aa32 trace\n")
    lines = [l for l in tail.splitlines() if l.startswith("pc=")]
    return head, dedup(lines), None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--work", help="keep the consoles and traces here")
    ap.add_argument("--timeout", type=float, default=1800, help="seconds for a boot to reach the shell")
    a = ap.parse_args(argv)
    if not os.path.exists(IMAGE):
        print(f"skipped: no {IMAGE} (firmware/build_arm64.sh)")
        return 77
    for tool in ("clang", "ld.lld", "llvm-readelf", A.QEMU[0]):
        if not shutil.which(tool):
            print(f"skipped: no {tool}")
            return 77
    work = a.work or tempfile.mkdtemp(prefix="lb-aa32-")
    os.makedirs(work, exist_ok=True)
    binary, lo, hi = build(work)
    print(f"hello32: {os.path.getsize(binary)} bytes, text {lo:#x}..{hi:#x}")
    t0 = time.time()
    qtext, qtrace, why = qemu_run(binary, lo, hi, work, a.timeout)
    if why:
        print(why)
        return 1
    print(f"QEMU: {len(qtrace)} AArch32 instructions in {time.time() - t0:.0f}s")
    t0 = time.time()
    ltext, ltrace, why = ladybug_run(a.ladybug, binary, lo, hi, work, a.timeout)
    if why:
        print(why)
        return 1
    print(f"ladybug: {len(ltrace)} AArch32 instructions in {time.time() - t0:.0f}s")
    for name, tr in (("qemu", qtrace), ("ladybug", ltrace)):
        open(os.path.join(work, f"{name}.trace"), "w").write("\n".join(tr) + "\n")
    qout, lout = program_output(qtext), program_output(ltext)
    ok = True
    print("program output (QEMU):")
    print("  " + (qout or "(none)").replace("\n", "\n  "))
    if qout is None or qout != lout:
        print("FAIL: the program's output differs on ladybug:")
        print("  " + (lout or "(none)").replace("\n", "\n  "))
        ok = False
    if not qtrace:
        print("FAIL: QEMU's trace is empty")
        ok = False
    elif qtrace != ltrace:
        n = next((i for i, (x, y) in enumerate(zip(qtrace, ltrace)) if x != y), min(len(qtrace), len(ltrace)))
        print(f"FAIL: traces differ at instruction {n + 1} (QEMU {len(qtrace)}, ladybug {len(ltrace)})")
        print("  qemu:    " + (qtrace[n] if n < len(qtrace) else "(end)"))
        print("  ladybug: " + (ltrace[n] if n < len(ltrace) else "(end)"))
        ok = False
    else:
        print(f"traces agree: {len(qtrace)} instructions")
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
