#!/usr/bin/env python3
"""The gate's process runner (PLAN.md M32 ST-11): every process a check
starts goes through here, so every one has a timeout and is killed
(SIGKILL) when it runs out -- a guest that spins forever is an ordinary
outcome, and a check that waits for it forever hangs the gate.

  run(cmd, timeout)         subprocess.run under `timeout -s KILL`; output
                            captured (bytes, or text with encoding=) or sent
                            to the files/handles given as stdout=/stderr=
  call(cmd, timeout)        run, as (rc, stdout, stderr) decoded
  jcall(cmd, timeout)       call with stdout parsed as JSON ({"_bad": ...}
                            when it is not)
  ladybug(lb, args), ladybug_json(lb, args)
                            call/jcall of a ladybug command (the latter
                            with --json last)
  popen(cmd, timeout)       subprocess.Popen with a watchdog that kills it
                            (p.kill() still kills the process itself)
  split_trace(cmd, timeout) run an `emu --trace`: stderr's pc= lines to a
                            callback, the rest kept, stdout read beside it
  SKIP, skip(why)           BUG-1's convention: a check that cannot run
                            says why and exits 77; any other nonzero exit is
                            a failure (percommit.py's verdict())

A timed-out run() reads -9 (`timeout -s KILL` signals its own process
group, itself included, as the checks' own copies had it; 137 where it
outlives the kill), or raises TimeoutExpired with raises=True; a popen()
or split_trace() one reads -9. `python3 proc.py --self-test` checks this
module (the gate's `proc` check).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

SKIP = 77
# Every process has a timeout: this one unless the caller says otherwise.
TIMEOUT = 600

PIPE = subprocess.PIPE
DEVNULL = subprocess.DEVNULL
STDOUT = subprocess.STDOUT


def skip(why: str, file=None) -> int:
    """Say why a check cannot run and return SKIP for its exit code."""
    print(why, file=file or sys.stdout, flush=True)
    return SKIP


def timed(cmd, timeout=TIMEOUT) -> list:
    """`cmd` under `timeout -s KILL`."""
    return ["timeout", "-s", "KILL", str(int(timeout) if float(timeout).is_integer() else timeout),
            *[str(c) for c in cmd]]


def run(cmd, timeout=TIMEOUT, *, stdout=PIPE, stderr=PIPE, raises=False, **kw) -> subprocess.CompletedProcess:
    """subprocess.run of `cmd` killed after `timeout` seconds. Output is
    captured unless stdout=/stderr= say where it goes (a file object, a
    path opened for writing, DEVNULL, STDOUT, or None for this process's
    own). With `raises`, subprocess.run's own timeout instead of
    `timeout`'s: the process killed and TimeoutExpired raised, for a check
    that reports a timeout as one. The rest (input, stdin, env, cwd, text,
    ...) as subprocess.run's."""
    opened = []

    def dest(d):
        if isinstance(d, (str, os.PathLike)):
            f = open(d, "wb")
            opened.append(f)
            return f
        return d

    try:
        if raises:
            return subprocess.run([str(c) for c in cmd], stdout=dest(stdout), stderr=dest(stderr), timeout=timeout,
                                  **kw)
        return subprocess.run(timed(cmd, timeout), stdout=dest(stdout), stderr=dest(stderr), **kw)
    finally:
        for f in opened:
            f.close()


def call(cmd, timeout=TIMEOUT, *, encoding="utf-8", errors="strict", **kw) -> tuple:
    """(rc, stdout, stderr) of run(), decoded with `encoding`/`errors`."""
    r = run(cmd, timeout, **kw)
    dec = (lambda b: b.decode(encoding, errors) if isinstance(b, bytes) else (b or ""))
    return r.returncode, dec(r.stdout), dec(r.stderr)


def jcall(cmd, timeout=TIMEOUT, **kw) -> tuple:
    """(rc, stdout as JSON, stderr); {"_bad": the first 300 characters}
    when stdout does not parse."""
    rc, out, err = call(cmd, timeout, **kw)
    try:
        return rc, json.loads(out), err
    except ValueError:
        return rc, {"_bad": out[:300]}, err


def ladybug(lb, args, timeout=TIMEOUT, **kw) -> tuple:
    """call() of `lb args...`: (rc, stdout, stderr)."""
    return call([lb, *args], timeout, **kw)


def ladybug_json(lb, args, timeout=TIMEOUT, **kw) -> tuple:
    """jcall() of `lb args... --json`: (rc, the object, stderr)."""
    return jcall([lb, *args, "--json"], timeout, **kw)


class _Watched(subprocess.Popen):
    """A Popen whose watchdog kills it at its deadline; wait() cancels it."""

    def __init__(self, cmd, timeout, **kw):
        super().__init__([str(c) for c in cmd], **kw)
        self.timed_out = False
        self._dog = threading.Timer(timeout, self._expire)
        self._dog.daemon = True
        self._dog.start()

    def _expire(self):
        if self.poll() is None:
            self.timed_out = True
            try:
                self.kill()
            except OSError:
                pass

    def wait(self, timeout=None):
        rc = super().wait(timeout)
        self._dog.cancel()
        return rc


def popen(cmd, timeout=TIMEOUT, **kw) -> subprocess.Popen:
    """subprocess.Popen of `cmd`, killed (SIGKILL) after `timeout` seconds
    unless it has been waited for by then; .timed_out says whether it was."""
    return _Watched(cmd, timeout, **kw)


def split_trace(cmd, timeout=TIMEOUT, on_trace=None, *, stdin=None, prefix=b"pc=", raw=False) -> tuple:
    """Run `cmd` (an `emu --trace`): each stderr line starting with `prefix`
    goes to on_trace(line) as bytes, every other one is kept -- decoded
    (latin-1) and rstrip()ped, or with `raw` as it came; stdout is read
    beside it, so neither pipe can fill. Returns (rc, stdout bytes, the
    other lines)."""
    p = popen(cmd, timeout, stdin=stdin, stdout=PIPE, stderr=PIPE)
    out = []
    t = threading.Thread(target=lambda: out.append(p.stdout.read()))
    t.start()
    other = []
    for line in p.stderr:
        if line.startswith(prefix):
            if on_trace:
                on_trace(line)
        else:
            other.append(line if raw else line.decode("latin-1").rstrip())
    t.join()
    rc = p.wait()
    return rc, out[0] if out else b"", other


def last(lines, prefix, default=""):
    """The last of `lines` that starts with `prefix` (a stop: line, say)."""
    return next((l for l in reversed(lines) if l.startswith(prefix)), default)


# -- self-test --------------------------------------------------------------

def _selftest() -> int:
    py = sys.executable
    cases = []

    def case(name, ok):
        cases.append(ok)
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")

    r = run([py, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"], 30)
    case("run captures both streams and the exit code", (r.returncode, r.stdout, r.stderr) == (3, b"out\n", b"err\n"))
    r = run([py, "-c", "import time; time.sleep(30)"], 1)
    case("run kills at the timeout", r.returncode in (-9, 137))
    rc, out, err = call([py, "-c", "import sys; sys.stdout.buffer.write(b'\\xff')"], 30, encoding="latin-1")
    case("call decodes", (rc, out) == (0, "\xff"))
    rc, j, _ = jcall([py, "-c", "print('{\"a\": 1}')"], 30)
    case("jcall parses", (rc, j) == (0, {"a": 1}))
    rc, j, _ = jcall([py, "-c", "print('nope')"], 30)
    case("jcall's bad JSON", j == {"_bad": "nope\n"})
    p = popen([py, "-c", "import time; time.sleep(30)"], 1)
    case("popen kills at the timeout", p.wait() == -9 and p.timed_out)
    p = popen([py, "-c", "pass"], 30)
    case("popen in time", p.wait() == 0 and not p.timed_out)
    seen = []
    src = ("import sys\nfor i in range(20000): sys.stderr.write('pc=%d\\n' % i)\n"
           "sys.stderr.write('stop: halt\\n')\nsys.stdout.write('x' * 200000)\n")
    rc, out, other = split_trace([py, "-c", src], 60, seen.append)
    case("split_trace splits, both pipes drained", rc == 0 and len(seen) == 20000 and other == ["stop: halt"]
         and len(out) == 200000)
    try:
        run([py, "-c", "import time; time.sleep(30)"], 1, raises=True)
        case("run(raises=True) raises at the timeout", False)
    except subprocess.TimeoutExpired:
        case("run(raises=True) raises at the timeout", True)
    rc, _, _ = split_trace([py, "-c", "import time; time.sleep(30)"], 1)
    case("split_trace kills at the timeout", rc == -9)
    with open(os.devnull, "w") as dn:
        case("skip returns 77", skip("skipped: nothing", file=dn) == SKIP == 77)
    n = sum(cases)
    print(f"proc: {n}/{len(cases)} cases pass")
    return 0 if n == len(cases) else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(_selftest())
    print(__doc__)
    sys.exit(2)
