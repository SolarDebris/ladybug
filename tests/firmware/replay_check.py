#!/usr/bin/env python3
"""M18 acceptance: console input recorded, then replayed, gives the same run.

For each target, a session is typed into ladybug through a pty while it
records (`emu --record-input LOG`), and the pty is closed at the end, which
ends the recording and the run. The log is then replayed twice
(`--replay-input LOG`, stdin /dev/null). All three runs must give the same
console output, the same binary trace (`--trace-out`, streamed through a
FIFO and hashed, so nothing large lands on disk) and the same final state
(`--state-hash`). Then a replay stops at a snapshot halfway through the
session (`--snapshot-at`), and a restore of it under the replay must finish
the same: the two consoles together are the recording's, and the state is
the same.

Targets:

  echo     the fast check (percommit's gate): riscv/src/echo.c on
           riscv-virt-bare (its 16550 given "rx": "console"), which sleeps
           in WFI until the UART's receive interrupt and echoes each line
           with a hash of what it read and when (the time CSR). Recorded
           from power-on, traced whole. Also checks that a replay is
           refused, saying why, for a log that is truncated, that has a
           corrupt byte, or that was recorded on another machine file.
  riscv    Linux on riscv-virt-linux (riscv_virt.py's boot): booted once to
  armv8    the login prompt / OpenWrt's "press Enter" (a snapshot at a fixed
           instruction count, the window's start), then from that snapshot:
           log in, `ls /`, `cat /proc/cpuinfo`, `echo`. Each run traces
           only the window: the session from the snapshot to the end of
           the recording. Also checks that the log is refused by a run
           that does not start from the snapshot it was recorded from.

  replay_check.py --ladybug L                  (echo: the fast check)
  replay_check.py --ladybug L --only riscv,armv8
  replay_check.py --ladybug L --only all --keep DIR
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tty
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
STATE = re.compile(r"^state: ([0-9a-f]{16}) retired=(\d+)$", re.M)
STOP = re.compile(r"^stop: .*$", re.M)
END = "input: the console input log ends here"

COMMANDS = ["ls /", "cat /proc/cpuinfo", "echo REPLAY-OK $((6*7))"]

TARGETS = {
    "echo": dict(
        machine=None,  # written by echo_setup
        image=None,
        boot=None,
        ready=rb"echo ready\n",
        login=[],
        commands=["hello", "ls -l /proc", "replay me, twice"],
        reply=rb"\]\n",
        # Typing pauses: the guest sleeps through them, one long enough to
        # wake it from WFI more than a million times (the idle limit a
        # guest waiting for input is exempt from).
        pauses=[0.05, 2.0, 0.3],
        timeout=60,
    ),
    "riscv": dict(
        machine=os.path.join(REPO, "machines", "riscv-virt-linux.json"),
        image=os.path.join(REPO, "firmware", "images", "linux", "riscv32", "Image"),
        # "ladybug login: " is out by 700M instructions.
        boot=750_000_000,
        ready=rb"ladybug login: ",
        login=[(b"root", rb"# $")],
        commands=COMMANDS,
        reply=rb"\n[^\n]*# $",
        timeout=600,
    ),
    "armv8": dict(
        machine=os.path.join(REPO, "machines", "virt-a57-linux.json"),
        image=os.path.join(REPO, "firmware", "images", "linux",
                           "openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"),
        # "Please press Enter to activate this console." is out by 1G.
        boot=1_200_000_000,
        ready=rb"Please press Enter to activate this console\.",
        login=[(b"", rb"root@[^\n#]*# $")],
        commands=COMMANDS,
        reply=rb"\n[^\n]*root@[^\n#]*# $",
        timeout=900,
    ),
}


class Fail(Exception):
    pass


def echo_setup(tmp):
    """Build echo.elf and the machine file it runs on, into tmp."""
    src = os.path.join(HERE, "riscv", "src")
    flags = ["--target=riscv32-unknown-elf", "-march=rv32imac", "-mabi=ilp32", "-mno-relax",
             "-ffreestanding", "-fno-builtin", "-nostdlib", "-O1", "-g", "-Wall", "-Wextra"]
    objs = []
    for f in ("start.S", "echo.c", "common.c"):
        o = os.path.join(tmp, f + ".o")
        proc.run(["clang"] + flags + ["-c", "-o", o, os.path.join(src, f)], 300, check=True, stdout=None, stderr=None)
        objs.append(o)
    elf = os.path.join(tmp, "echo.elf")
    proc.run(["ld.lld", "--no-relax", "-T", os.path.join(src, "link.ld"), "-o", elf] + objs, 300,
             check=True, stdout=None, stderr=None)
    base = os.path.join(REPO, "machines", "riscv-virt-bare.json")
    m = json.load(open(base))
    for p in m["peripherals"]:
        p["plugin"] = os.path.normpath(os.path.join(os.path.dirname(base), p["plugin"]))
        if p["name"] == "uart0":
            p["args"]["rx"] = "console"
    path = os.path.join(tmp, "echo.json")
    json.dump(m, open(path, "w"), indent=2)
    m["description"] += " (another)"
    json.dump(m, open(os.path.join(tmp, "echo-other.json"), "w"), indent=2)
    return path, elf


class TraceHash:
    """A FIFO that ladybug writes its binary trace into, read and hashed by
    a thread."""

    def __init__(self, path):
        self.path = path
        os.mkfifo(path)
        self.h = hashlib.sha256()
        self.n = 0
        self.t = threading.Thread(target=self.read, daemon=True)
        self.t.start()

    def read(self):
        with open(self.path, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                self.h.update(b)
                self.n += len(b)

    def result(self, timeout=60):
        self.t.join(timeout)
        os.unlink(self.path)
        if self.t.is_alive():
            return None
        return f"{self.h.hexdigest()[:16]} ({self.n} bytes)"


def run(lb, t, flags, tmp, trace=True, stdin=subprocess.DEVNULL, drive=None):
    """One `emu` run: console, stderr's stop/state/input-end lines, trace hash."""
    cmd = [lb, "emu", "-M", t["machine"], "--state-hash"] + flags
    th = None
    if trace:
        th = TraceHash(os.path.join(tmp, f"trace.{time.monotonic_ns()}.fifo"))
        cmd += ["--trace-out", th.path]
    cmd.append(t["image"])
    errp = os.path.join(tmp, "stderr.txt")
    with open(errp, "wb") as err:
        p = proc.popen(cmd, t["timeout"] + 60, stdin=stdin, stdout=subprocess.PIPE, stderr=err)
        try:
            if drive:
                out = drive(p)
            else:
                out = p.stdout.read()
            p.wait(timeout=t["timeout"])
        except Exception:
            p.kill()
            p.wait()
            raise
    e = open(errp, "rb").read().decode("latin-1")
    st = STATE.search(e)
    stop = STOP.search(e)
    if th is None and trace:
        th = None
    r = dict(console=out, rc=p.returncode, err=e, stop=stop.group(0) if stop else "",
             state=st.group(1) if st else None, retired=int(st.group(2)) if st else None,
             ended=END in e, trace=th.result() if th else None, cmd=" ".join(cmd))
    if r["state"] is None:
        raise Fail(f"no state line from: {r['cmd']}\n{e[-1500:]}")
    return r


def session(t):
    """A driver for `run`: type the login and the commands into the pty, each
    when the previous answer is out; then close the pty."""
    master, slave = os.openpty()
    tty.setraw(slave)

    def drive(p):
        os.close(slave)
        buf = b""

        def pump(rx, start, limit):
            nonlocal buf
            end = time.time() + limit
            while time.time() < end:
                r, _, _ = select.select([p.stdout], [], [], 0.2)
                if r:
                    chunk = os.read(p.stdout.fileno(), 65536)
                    if not chunk:
                        return False
                    buf += chunk
                    if re.search(rx, buf[start:]):
                        return True
                elif p.poll() is not None:
                    return False
            return False

        # A run from the boot snapshot starts at the prompt the boot printed.
        if not t["boot"] and not pump(t["ready"], 0, t["timeout"]):
            raise Fail(f"never ready ({t['ready']!r}); console tail: {buf[-300:]!r}")
        steps = list(t["login"]) + [(c.encode(), t["reply"]) for c in t["commands"]]
        pauses = t.get("pauses", [])
        for i, (line, rx) in enumerate(steps):
            time.sleep(pauses[i] if i < len(pauses) else 0.5)
            mark = len(buf)
            os.write(master, line + b"\n")
            if not pump(rx, mark + len(line), t["timeout"]):
                raise Fail(f"no answer to {line!r}; console tail: {buf[-300:]!r}")
        # The end of the session: the guest has read everything, and the
        # pty closes, which ends the recording.
        os.close(master)
        while True:
            chunk = p.stdout.read(65536)
            if not chunk:
                break
            buf += chunk
        return buf

    return slave, drive


def check_target(lb, name, t, tmp, notes):
    bad = []
    flags0 = []
    if t["boot"]:
        boot = os.path.join(tmp, f"{name}.boot.snap")
        r = run(lb, t, ["--snapshot-at", f"insn={t['boot']}", "--snapshot-out", boot], tmp, trace=False)
        if not re.search(t["ready"], r["console"]):
            raise Fail(f"{name}: the boot to {t['boot']} instructions never printed {t['ready']!r}")
        flags0 = ["--restore", boot]
    log = os.path.join(tmp, f"{name}.input")

    t0 = time.time()
    slave, drive = session(t)
    rec = run(lb, t, flags0 + ["--record-input", log], tmp, stdin=slave, drive=drive)
    notes.append(f"{name}: recorded {os.path.getsize(log)} log bytes, {rec['retired'] - (t['boot'] or 0)} "
                 f"instructions in {time.time() - t0:.1f}s; trace {rec['trace']}")
    if not rec["ended"]:
        bad.append(f"record: the run did not end with the input ({rec['stop']}): {rec['cmd']}")
    runs = [("record", rec)]
    for i in (1, 2):
        runs.append((f"replay{i}", run(lb, t, flags0 + ["--replay-input", log], tmp)))
    for label, r in runs[1:]:
        for k in ("console", "trace", "state", "retired", "stop", "ended"):
            if r[k] != rec[k]:
                show = (lambda v: v[-200:]) if k == "console" else (lambda v: v)
                bad.append(f"{label}: {k} differs from the recording's: {show(r[k])!r} vs {show(rec[k])!r}")

    # A snapshot halfway through the session, under the replay, restored
    # under the replay.
    start = t["boot"] or 0
    mid = start + (rec["retired"] - start) // 2
    snap = os.path.join(tmp, f"{name}.mid.snap")
    a = run(lb, t, flags0 + ["--replay-input", log, "--snapshot-at", f"insn={mid}", "--snapshot-out", snap], tmp, trace=False)
    b = run(lb, t, ["--restore", snap, "--replay-input", log], tmp, trace=False)
    if a["console"] + b["console"] != rec["console"]:
        bad.append(f"mid-session snapshot at {mid}: the consoles before and after are not the recording's")
    for k in ("state", "retired", "stop", "ended"):
        if b[k] != rec[k]:
            bad.append(f"mid-session snapshot at {mid}: the restored run's {k} is {b[k]!r}, the recording's {rec[k]!r}")
    notes.append(f"{name}: snapshot at {mid}, restored: {'same' if not bad else 'DIFFERENT'} end ({b['stop']})")

    # Refusals, with the reason.
    def refused(flags, want, label, machine=None):
        tt = dict(t, machine=machine or t["machine"])
        cmd = [lb, "emu", "-M", tt["machine"]] + flags + [tt["image"]]
        p = proc.run(cmd, 120, stdin=subprocess.DEVNULL, raises=True)
        e = p.stderr.decode("latin-1")
        if p.returncode == 0 or want not in e:
            bad.append(f"refuse {label}: want exit != 0 and {want!r}; got {p.returncode}: {e.strip()[-300:]}")

    data = open(log, "rb").read()
    if t["boot"]:
        refused(["--replay-input", log, "--max-insns", "1"], "recorded from a snapshot at", "a run from power-on")
    else:
        cut = os.path.join(tmp, "cut.input")
        open(cut, "wb").write(data[:-3])
        refused(["--replay-input", cut], "truncated", "a truncated log")
        bent = bytearray(data)
        bent[-6] ^= 0x20
        open(cut, "wb").write(bytes(bent))
        refused(["--replay-input", cut], "checksum", "a corrupt log")
        refused(["--replay-input", log], "another machine file", "another machine", machine=t["other"])
    return bad


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--only", default="echo", help="comma-separated targets, or `all` (default: echo)")
    ap.add_argument("--keep", help="keep the logs and snapshots in this directory")
    a = ap.parse_args(argv)
    names = list(TARGETS) if a.only == "all" else [n for n in a.only.split(",") if n]
    for n in names:
        if n not in TARGETS:
            print(f"replay_check: no target {n!r} (have {', '.join(TARGETS)})")
            return 1
    lb = os.path.abspath(a.ladybug)
    tmp = tempfile.mkdtemp(prefix="replay_check.")
    bad = []
    notes = []
    try:
        for n in names:
            t = dict(TARGETS[n])
            if n == "echo":
                t["machine"], t["image"] = echo_setup(tmp)
                t["other"] = os.path.join(tmp, "echo-other.json")
            elif not os.path.exists(t["image"]):
                print(f"replay_check: {n}: no {t['image']}; skipped")
                continue
            try:
                bad += [f"{n}: {b}" for b in check_target(lb, n, t, tmp, notes)]
            except (Fail, subprocess.TimeoutExpired, subprocess.CalledProcessError) as e:
                bad.append(f"{n}: {e}")
    finally:
        if a.keep:
            os.makedirs(a.keep, exist_ok=True)
            for f in os.listdir(tmp):
                if f.endswith((".input", ".snap", ".elf", ".json")):
                    shutil.copy(os.path.join(tmp, f), a.keep)
        shutil.rmtree(tmp, ignore_errors=True)
    for line in notes:
        print(line)
    for b in bad:
        print("FAIL", b)
    print(f"replay: {'PASS' if not bad else 'FAIL'} ({len(names)} target(s), {len(bad)} problem(s))")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
