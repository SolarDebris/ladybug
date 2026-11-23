"""The QEMU side of the oracles (PLAN.md M15, R2): run QEMU, watch its UART,
stream its `-d cpu` log through a FIFO, and turn the states it logs into
ladybug's trace lines. oracle_qemu.py (M profile), oracle_a32.py,
oracle_a64.py, oracle_mips.py, oracle_riscv.py and oracle_x86.py keep what
is theirs: the board, the CPU pin, the state regex and the line format.

The trace: QEMU under `-accel tcg,one-insn-per-tb=on -d cpu,exec,nochain`
dumps the CPU state before every instruction. Line i of a trace is
instruction i's pc and the state logged before instruction i+1 -- the
state after i retired (Tracer). A TB QEMU logged and then did not run
("Stopped execution of TB chain before ...") is dropped: the instruction
is logged again when it runs.

Cleanup: QEMU runs in a process group of its own, dies with the oracle
(PR_SET_PDEATHSIG: even an oracle killed outright takes its QEMU along),
and is SIGKILLed on every way out of run_until_done and Stream --
exceptions, KeyboardInterrupt, and SIGTERM/SIGHUP, which an oracle's
main turns into SystemExit. A QEMU blocked opening its -D FIFO, or
writing to one nobody reads, is never left behind. The FIFO goes with
it, and a scratch directory of the oracle's own (workdir()) on exit.
"""
from __future__ import annotations

import atexit
import ctypes
import os
import re
import select
import shutil
import signal
import subprocess
import tempfile
import threading
import time

STOPPED_RE = re.compile(r"Stopped execution of TB chain before \S+ \[([0-9a-f]+)\]")

# The -accel/-d options of a traced run, given the -d flags and the log.
ONE_INSN = ["-accel", "tcg,one-insn-per-tb=on"]


def trace_args(dflags, log):
    return ONE_INSN + ["-d", dflags, "-D", log]


# --- processes ---------------------------------------------------------------

_PR_SET_PDEATHSIG = 1
try:
    _libc = ctypes.CDLL(None, use_errno=True)
except OSError:          # not Linux: no parent-death signal
    _libc = None
_live: set[subprocess.Popen] = set()


def _child(parent):
    # In the child, before exec: die with the oracle. The parent may have
    # died before prctl took effect: then the child is already orphaned.
    if _libc is not None:
        _libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getppid() != parent:
        os._exit(1)


def _on_signal(sig, _frame):
    raise SystemExit(128 + sig)


def exit_on_signals():
    """Make SIGTERM and SIGHUP raise SystemExit, so `finally` blocks and
    atexit run (they kill QEMU, remove the FIFO and the scratch directory).
    Only where the default handler is in place, and only in the main thread."""
    if threading.current_thread() is not threading.main_thread():
        return
    for s in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(s) is signal.SIG_DFL:
            signal.signal(s, _on_signal)


def spawn(cmd, cwd=None):
    """Start QEMU in its own process group, tied to this process's life."""
    exit_on_signals()
    parent = os.getpid()
    p = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True,
                         preexec_fn=lambda: _child(parent))
    _live.add(p)
    return p


def kill(p):
    """SIGKILL QEMU's process group and reap it. Idempotent."""
    if p.returncode is None:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        p.wait()
    _live.discard(p)


def terminate(p, grace=5.0):
    """SIGTERM, then SIGKILL after `grace` seconds: QEMU flushes its log on
    SIGTERM, so the end of a trace in a log file survives."""
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(grace)
        except subprocess.TimeoutExpired:
            pass
    kill(p)


@atexit.register
def _kill_all():
    for p in list(_live):
        kill(p)


# --- files -------------------------------------------------------------------

def workdir(path, prefix):
    """The oracle's working directory: `path`, or a scratch directory of its
    own, removed on exit (a QEMU log in it can be gigabytes)."""
    if not path:
        exit_on_signals()
        path = tempfile.mkdtemp(prefix=prefix)
        atexit.register(shutil.rmtree, path, True)
    os.makedirs(path, exist_ok=True)
    return path


def unlink(*paths):
    for f in paths:
        if os.path.lexists(f):
            os.unlink(f)


def read_uart(serial):
    if not os.path.exists(serial):
        return ""
    with open(serial, "rb") as f:
        return f.read().decode("latin-1")


# --- running -----------------------------------------------------------------

def run_until_done(cmd, serial, timeout, done_regex, *, settle=0.2, stop="term", grace=5.0, cwd=None):
    """Run QEMU until it exits, its UART (the file `serial`) matches
    done_regex (then `settle` more seconds, for the log to catch up), or
    `timeout`; return (uart, reason). stop: "term" (SIGTERM, which flushes
    the log, then SIGKILL after `grace`) or "kill" (QEMU may ignore SIGTERM
    while the CPU spins)."""
    done = re.compile(done_regex, re.M) if done_regex else None
    p = spawn(cmd, cwd)
    try:
        t0 = time.time()
        reason = "timeout"
        while time.time() - t0 < timeout:
            if p.poll() is not None:
                reason = f"qemu-exited {p.returncode}"
                break
            if done and done.search(read_uart(serial)):
                reason = "done-marker"
                time.sleep(settle)
                break
            time.sleep(0.05)
        if stop == "term":
            terminate(p, grace)
    finally:
        kill(p)
    return read_uart(serial), reason


class Stream:
    """QEMU writing its log into a FIFO, read as it comes:

        with Stream(workdir, serial, timeout, done_regex) as s:
            s.start(cmd_using(s.fifo), cwd)
            for chunk in s.chunks(lambda: finished):
                ...
        uart = s.uart

    chunks() ends when `until()` is true (checked before each read), at the
    timeout, when QEMU exits, or when the log goes quiet with done_regex
    matching the UART. Leaving the `with` kills QEMU and removes the FIFO."""

    def __init__(self, workdir, serial, timeout, done_regex=None, name="trace.fifo"):
        self.fifo = os.path.join(workdir, name)
        self.serial = serial
        self.timeout = timeout
        self.done = re.compile(done_regex, re.M) if done_regex else None
        self.p = None
        self.fd = None
        self.uart = ""

    def __enter__(self):
        unlink(self.fifo, *([self.serial] if self.serial else []))
        os.mkfifo(self.fifo)
        return self

    def start(self, cmd, cwd=None):
        self.t0 = time.time()
        self.p = spawn(cmd, cwd)
        self.fd = os.open(self.fifo, os.O_RDONLY | os.O_NONBLOCK)

    def chunks(self, until=lambda: False):
        while not until() and time.time() - self.t0 < self.timeout:
            if not select.select([self.fd], [], [], 0.5)[0]:
                # Quiet: a program idle after its last line is done.
                if self.done and self.serial and self.done.search(read_uart(self.serial)):
                    return
                if self.p.poll() is not None:
                    return
                continue
            try:
                chunk = os.read(self.fd, 1 << 20)
            except BlockingIOError:
                continue
            if not chunk:
                if self.p.poll() is not None:
                    return
                time.sleep(0.05)
                continue
            yield chunk.decode("latin-1")

    def __exit__(self, *exc):
        try:
            if self.p is not None:
                kill(self.p)
        finally:
            if self.fd is not None:
                os.close(self.fd)
            unlink(self.fifo)
            if self.serial:
                self.uart = read_uart(self.serial)
        return False


def regex_events(buf, state_re, stopped_re=STOPPED_RE):
    """The whole dumps in a streamed buffer: ([(kind, match)], rest), kind
    "s" a state (state_re) or "x" a TB that did not run (stopped_re). The
    last event may be cut short at the chunk's end, so it stays in `rest`."""
    ev = [(m.start(), "s", m) for m in state_re.finditer(buf)]
    ev += [(m.start(), "x", m) for m in stopped_re.finditer(buf)]
    ev.sort(key=lambda e: e[0])
    if not ev:
        return [], buf
    return [(k, m) for _, k, m in ev[:-1]], buf[ev[-1][0]:]


def states_of(text, state_re, convert, mask=None, stopped_re=STOPPED_RE):
    """The states in a whole log, in order: convert(match) for each dump
    state_re matches (None: not an instruction that retires), less each
    one a TB that stopped before running logged (a "Stopped" event naming
    the pc, st[0], of the state before it; masked with `mask`)."""
    ev = [(m.start(), "s", m) for m in state_re.finditer(text)]
    ev += [(m.start(), "x", m) for m in stopped_re.finditer(text)]
    ev.sort(key=lambda e: e[0])
    out = []
    for _, k, m in ev:
        if k == "x":
            pc = int(m.group(1), 16)
            if out and out[-1][0] == (pc & mask if mask is not None else pc):
                out.pop()
            continue
        st = convert(m)
        if st is not None:
            out.append(st)
    return out


# --- trace lines -------------------------------------------------------------

class Tracer:
    """States logged before each instruction, in; trace lines out.

    feed(st) takes the next state. The first state at start_pc (or the
    first of all, start_pc None) starts the trace -- head(st), if given, is
    its comment line -- and each state after gives the line of the one
    before: line(prev_pc, st). drop(pc) forgets the last state if it is
    pc's (a TB that did not run). feed returns True once max_insns lines
    are out, or the line of stop_pc."""

    def __init__(self, emit, line, head=None, start_pc=None, max_insns=None, stop_pc=None,
                 pc=lambda st: st[0]):
        self.emit, self.line, self.head, self.pc = emit, line, head, pc
        self.start_pc, self.max_insns, self.stop_pc = start_pc, max_insns, stop_pc
        self.started = False
        self.prev = None
        self.n = 0
        self.done = False

    def drop(self, pc):
        if self.prev is not None and self.pc(self.prev) == pc:
            self.prev = None

    def feed(self, st):
        if not self.started:
            if self.start_pc is not None and self.pc(st) != self.start_pc:
                return False
            self.started = True
            if self.head:
                self.emit(self.head(st))
            self.prev = st
            return False
        if self.prev is not None:
            ppc = self.pc(self.prev)
            self.emit(self.line(ppc, st))
            self.n += 1
            if (self.max_insns is not None and self.n >= self.max_insns
                    or self.stop_pc is not None and ppc == self.stop_pc):
                self.done = True
                return True
        self.prev = st
        return False

    def feed_all(self, states):
        for st in states:
            if self.feed(st):
                break
        return self


def entry_of(image, mask=None):
    from elftools.elf.elffile import ELFFile
    with open(image, "rb") as f:
        e = ELFFile(f)["e_entry"]
    return e & mask if mask is not None else e


def write_trace(path, states, line, max_insns, pc=lambda st: st[0]):
    """A whole-log trace with no comment line (the Arm oracles'): a line per
    instruction, each ending in a newline. Returns the lines written."""
    out = []
    Tracer(out.append, line, max_insns=max_insns, pc=pc).feed_all(states)
    with open(path, "w") as f:
        f.write("\n".join(out) + ("\n" if out else ""))
    return len(out)


def write_entry_trace(path, states, line, head, start_pc, max_insns, pc=lambda st: st[0]):
    """The MIPS/RISC-V form of a whole-log trace: the head comment, then a
    line per instruction, then a newline -- one more when there are no
    lines. Returns the lines written, or None (the file left alone) when
    start_pc never ran."""
    out = []
    t = Tracer(out.append, line, head, start_pc, max_insns, pc=pc).feed_all(states)
    if start_pc is not None and not t.started:
        return None
    with open(path, "w") as f:
        f.write("".join(x + "\n" for x in out) + ("" if t.n else "\n"))
    return t.n


def stream_regex_trace(s, state_re, parse, tracer, mask):
    """Read a Stream whose dumps state_re matches into tracer: parse(text)
    gives the states in one dump's text ([] for one that does not retire)."""
    buf = ""
    for chunk in s.chunks(lambda: tracer.done or tracer.n >= tracer.max_insns):
        buf += chunk
        ev, buf = regex_events(buf, state_re)
        for k, m in ev:
            if k == "x":
                tracer.drop(int(m.group(1), 16) & mask)
                continue
            st = parse(m.group(0))
            if st and tracer.feed(st[0]):
                break
        if tracer.done:
            break
    return tracer.n
