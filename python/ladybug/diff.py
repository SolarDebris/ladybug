"""`ladybug diff`: the first instruction where ladybug and a reference part
ways (PLAN.md M27 AG-5), as one JSON object (`ladybug.diff/1`,
docs/json.md).

    ladybug diff -M board.json fw.elf --ref qemu:riscv
    ladybug diff -M board.json fw.elf --ref trace:good.lbt
    ladybug diff fw.elf --ref qemu:riscv          (the preset's machine)

Both sides are traces in ladybug's text format (docs/trace-format.md),
one line per instruction with the state it left: ladybug's from `emu
--trace` (and its binary trace, `--trace-out`, for the device accesses
around the divergence), the reference's from

  qemu:PRESET      QEMU through the arch suites' oracles, configured as
                   tests/firmware/arch/run_arch.py configures them (PRESET
                   is one of its arches: v6m, dspvfp, v8m, v8m23, v81m,
                   a32, v7a, a64, mips, mipsel, riscv, riscv64, xtensa,
                   xtensa-lx106, x86); without -M, the preset's machine
  qemu-m:BOARD     any Cortex-M board QEMU has (oracle_qemu.py --machine
                   BOARD): what tools/qemu_trace_diff.py compares
  esp32c3, esp32   Espressif's QEMU fork (oracle_esp32c3.py, oracle_esp32.py)
  oracle:SCRIPT    any tests/firmware/oracle_*.py, with --oracle-args
  trace:FILE       a recorded trace: a text trace (`emu --trace`'s stderr,
                   an oracle's --trace-file) or a binary one (`emu
                   --trace-out`), for a target only hardware runs
  hw:FILE          device accesses recorded on real hardware
                   (`ladybug.hw-trace/1`, docs/hw-trace.md; `ladybug
                   hwtrace import` makes one): not instructions but the
                   register accesses and bus transactions, aligned per
                   register (`ladybug.hw-diff/1`, python/ladybug/hwtrace.py)

The oracles are found in `$LADYBUG_SRC/tests/firmware` (`ladybug diff`
sets it to the tree it was built from).

Exit status: 0 the traces agree as far as both go, 1 they diverge, 2 a
bad command line, 3 a side produced no trace (the object's `error` says
why).

This is the generalisation of tools/qemu_trace_diff.py (now a wrapper
round it) and of the arch suites' first-difference check.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Callable

SCHEMA = "ladybug.diff/1"
EXIT_SAME, EXIT_DIVERGED, EXIT_USAGE, EXIT_SETUP = 0, 1, 2, 3

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(os.path.dirname(_HERE))


class DiffError(Exception):
    """A side could not be run: no trace to compare."""


# -- finding things ------------------------------------------------------------


def ladybug_binary(given: str | None = None) -> str:
    """The `ladybug` to run: `given`, `$LADYBUG_BIN`, the one a wheel
    bundles (`ladybug/_prefix/bin`, PLAN.md M28 PK-1), the checkout's
    `zig-out/bin/ladybug`, or the PATH's."""
    for c in (given, os.environ.get("LADYBUG_BIN"), os.path.join(_HERE, "_prefix", "bin", "ladybug"),
              os.path.join(_REPO, "zig-out", "bin", "ladybug")):
        if c and os.path.exists(c):
            return c
    found = shutil.which("ladybug")
    if found:
        return found
    raise DiffError("no ladybug binary: give --ladybug, or set LADYBUG_BIN")


def oracle_dir() -> str:
    """tests/firmware of the source tree: `$LADYBUG_SRC`'s, or the one
    this package is checked out in."""
    for root in (os.environ.get("LADYBUG_SRC"), _REPO):
        if root and os.path.exists(os.path.join(root, "tests", "firmware", "qemu_oracle.py")):
            return os.path.join(root, "tests", "firmware")
    raise DiffError("the QEMU oracles (tests/firmware) are not here: set LADYBUG_SRC to a ladybug source tree")


_oracle_python: str | None = None


def oracle_python() -> str:
    """The interpreter the oracles run under: they need pyelftools, which
    the one running this may lack (`LADYBUG_PYTHON` can be a venv made for
    pytest). `$LADYBUG_ORACLE_PYTHON`, else this one, else `python3`, the
    first that imports elftools."""
    global _oracle_python
    if _oracle_python:
        return _oracle_python
    cands = [os.environ.get("LADYBUG_ORACLE_PYTHON"), sys.executable, shutil.which("python3")]
    for c in cands:
        if c and subprocess.run([c, "-c", "import elftools"], capture_output=True).returncode == 0:
            _oracle_python = c
            return c
    raise DiffError("no Python with pyelftools for the QEMU oracles: set LADYBUG_ORACLE_PYTHON")


def _run_arch():
    d = oracle_dir()
    for p in (d, os.path.join(d, "arch")):
        if p not in sys.path:
            sys.path.insert(0, p)
    import run_arch  # noqa: E402  (tests/firmware/arch/run_arch.py)

    return run_arch


# -- the binary trace (docs/trace-format.md), as far as the diff needs it -----

TAG_INSN, TAG_FAULT_INSN, TAG_MEM, TAG_CORE = 0x02, 0x04, 0x07, 0x0B
MEM_WRITE, MEM_MMIO, MEM_UNMAPPED, MEM_HOST = 0x01, 0x02, 0x04, 0x20


def device_accesses(path: str) -> list[dict]:
    """Every device access (MMIO, or unmapped space that completed) in a
    binary trace, with the index of the instruction that made it: the
    count of instructions retired before it (the text trace's line)."""
    return read_trace(path)["mmio"]


def read_trace(path: str, pcs: bool = False) -> dict:
    """A binary trace in one pass: {"mmio": device_accesses(path)'s list,
    "pcs": every instruction's pc in order (with pcs=True, else None)}.
    `ladybug bdiff` (bdiff.py) reads both."""
    out: list[dict] = []
    pcl: list[int] | None = [] if pcs else None
    with open(path, "rb") as f:
        data = f.read()
    if data[:8] != b"LBTRACE\0":
        raise DiffError(f"{path} is not a binary trace")
    pos, index = 12, 0
    unpack = struct.unpack_from
    while pos + 5 <= len(data):
        tag = data[pos]
        (n,) = unpack("<I", data, pos + 1)
        if tag in (TAG_INSN, TAG_FAULT_INSN):
            if pcl is not None and n >= 8:
                pcl.append(unpack("<Q", data, pos + 5)[0])
            index += 1
            pos += 5 + n
            continue
        body = data[pos + 5 : pos + 5 + n]
        pos += 5 + n
        if tag == TAG_MEM and len(body) >= 26:
            flags, size = body[0], body[1]
            pc, addr, value = struct.unpack_from("<QQQ", body, 2)
            if flags & (MEM_MMIO | MEM_UNMAPPED) and not flags & MEM_HOST:
                out.append(
                    {
                        "index": index,
                        "pc": f"0x{pc:08x}",
                        "access": "write" if flags & MEM_WRITE else "read",
                        "address": f"0x{addr:08x}",
                        "size": size,
                        "value": f"0x{value:0{size * 2}x}",
                        "unmapped": bool(flags & MEM_UNMAPPED),
                    }
                )
    return {"mmio": out, "pcs": pcl}


# -- the two sides -------------------------------------------------------------


def trace_lines(text: str) -> list[str]:
    return [l for l in text.splitlines() if l.startswith("pc=")]


def run_ladybug(lb: str, machine: str, image: str, max_insns: int, workdir: str, *, plugins=(),
                emu_args=(), timeout: float = 900) -> dict:
    """ladybug's side: its trace lines, its device accesses, and how the run
    ended."""
    lbt = os.path.join(workdir, "ladybug.lbt")
    cmd = [lb, "emu", "--machine", machine, "--trace", "--trace-out", lbt, "--max-insns", str(max_insns)]
    for p in plugins:
        cmd += ["--plugin", p]
    cmd += list(emu_args) + [image]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        raise DiffError(f"ladybug did not finish {max_insns} instructions within {timeout:g} s") from None
    err = r.stderr.decode("latin-1")
    lines = trace_lines(err)
    stop = next((l[6:] for l in reversed(err.splitlines()) if l.startswith("stop: ")), None)
    if not lines:
        last = [l for l in err.splitlines() if l.strip()][-2:]
        raise DiffError(f"ladybug traced nothing (exit {r.returncode}): " + " / ".join(last))
    mmio = device_accesses(lbt) if os.path.exists(lbt) else []
    return {"lines": lines, "mmio": mmio, "stop": stop, "command": cmd, "exit": r.returncode}


def render_binary(lb: str, path: str, timeout: float = 900) -> list[str]:
    r = subprocess.run([lb, "trace", "render", path], stdin=subprocess.DEVNULL, capture_output=True,
                       timeout=timeout)
    if r.returncode != 0:
        raise DiffError(f"cannot render {path}: {r.stderr.decode('latin-1').strip()[-300:]}")
    return trace_lines(r.stdout.decode("latin-1"))


PRESET_ORACLES = {"esp32c3": "oracle_esp32c3.py", "esp32": "oracle_esp32.py"}


def run_reference(ref: str, image: str, max_insns: int, workdir: str, *, lb: str, oracle_args: str = "",
                  timeout: float = 900) -> dict:
    """The reference's side: {"kind", "lines", "command"?, "mmio"?}."""
    kind, _, arg = ref.partition(":")
    if kind == "trace":
        if not arg or not os.path.exists(arg):
            raise DiffError(f"no trace file {arg!r}")
        with open(arg, "rb") as f:
            binary = f.read(8) == b"LBTRACE\0"
        if binary:
            return {"kind": "trace", "path": arg, "lines": render_binary(lb, arg, timeout),
                    "mmio": device_accesses(arg)}
        with open(arg, encoding="latin-1") as f:
            return {"kind": "trace", "path": arg, "lines": trace_lines(f.read())}
    out = os.path.join(workdir, "reference.trace")
    if kind == "qemu":
        ra = _run_arch()
        if arg not in ra.ARCHES:
            raise DiffError(f"no QEMU preset {arg!r}: one of {', '.join(ra.ARCHES)}")
        a = dict(ra.ARCHES[arg])
        if oracle_args:
            a["oflags"] = list(a.get("oflags", [])) + shlex.split(oracle_args)
        # run_arch.oracle_trace runs the oracle under sys.executable.
        py, saved = oracle_python(), sys.executable
        sys.executable = py
        try:
            lines = [l for l in ra.oracle_trace(a, image, "qemu", max_insns, out) if l.startswith("pc=")]
        finally:
            sys.executable = saved
        cmd = [a["oracle"]] + a.get("oflags", [])
        return {"kind": "qemu", "preset": arg, "lines": lines, "command": cmd}
    if kind in ("qemu-m", "oracle") or kind in PRESET_ORACLES:
        if kind == "qemu-m":
            script, extra = "oracle_qemu.py", ["--machine", arg or "mps2-an385", "--timeout", str(int(timeout))]
        elif kind == "oracle":
            script, extra = arg, []
        else:
            script, extra = PRESET_ORACLES[kind], []
        path = os.path.join(oracle_dir(), os.path.basename(script))
        if not os.path.exists(path):
            raise DiffError(f"no oracle {script!r} in {oracle_dir()}")
        cmd = [oracle_python(), path, "--trace-file", out, "--max-insns", str(max_insns)] + extra + \
            shlex.split(oracle_args) + [image]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout + 60)
        except subprocess.TimeoutExpired:
            raise DiffError(f"the oracle did not finish within {timeout:g} s") from None
        if not os.path.exists(out):
            raise DiffError(f"the oracle wrote no trace (exit {r.returncode}): "
                            + r.stderr.decode("latin-1").strip()[-300:])
        with open(out, encoding="latin-1") as f:
            lines = trace_lines(f.read())
        return {"kind": "oracle", "oracle": os.path.basename(script), "lines": lines, "command": cmd[1:]}
    raise DiffError(f"unknown reference {ref!r}: qemu:PRESET, qemu-m:BOARD, esp32c3, esp32, oracle:SCRIPT or trace:FILE")


def preset_machine(ref: str, image: str) -> str | None:
    """The machine file the arch suite runs `image` on, for a qemu: preset."""
    kind, _, arg = ref.partition(":")
    if kind != "qemu":
        return None
    ra = _run_arch()
    a = ra.ARCHES.get(arg)
    if a is None:
        return None
    test = os.path.splitext(os.path.basename(image))[0]
    return ra.ladybug_machine(a, test)


# -- comparing -----------------------------------------------------------------

_KV = re.compile(r"(\w+)=([0-9a-fA-F]+)")


def registers(line: str) -> dict:
    return {k: "0x" + v.lower() for k, v in _KV.findall(line)}


def fold_fetch_faults(ref: list[str], got: list[str]) -> tuple[list[str], list[int]]:
    """ladybug's lines in the oracle's convention for a prefetch abort
    (tests/firmware/arch/run_arch.py's fold_fetch_faults), and for each
    folded line the index of the ladybug line it came from."""
    ra = _run_arch()
    folded = ra.fold_fetch_faults(ref, got)
    origin, k = [], 0
    for line in folded:
        origin.append(min(k, max(len(got) - 1, 0)))
        k += 1 if k < len(got) and got[k] == line else 2
    return folded, origin


def compare(ref: list[str], got: list[str], got_mmio: list[dict], *, window: int = 64, last: int = 16,
            origin: list[int] | None = None, ref_mmio: list[dict] | None = None,
            symbolize: Callable[[int], str | None] | None = None) -> dict:
    """The first line where the traces differ, as the `divergence` object,
    or None."""
    n = min(len(ref), len(got))
    for i in range(n):
        if ref[i] == got[i]:
            continue
        a, b = registers(got[i]), registers(ref[i])
        differing = [k for k in list(a) + [k for k in b if k not in a] if a.get(k) != b.get(k)]
        oi = origin[i] if origin else i

        def sym(pc):
            if symbolize is None or pc is None:
                return None
            try:
                return symbolize(int(pc, 16))
            except Exception:  # noqa: BLE001 - a name is a nicety
                return None

        def near(accesses):
            return [x for x in accesses if oi - window <= x["index"] <= oi]

        d = {
            "index": i,
            "pc": a.get("pc") or b.get("pc"),
            "symbol": sym(a.get("pc") or b.get("pc")),
            "differing": differing,
            "ladybug": {"line": got[i], "registers": a},
            "reference": {"line": ref[i], "registers": b},
            "mmio": near(got_mmio),
            "previous": [
                {"index": k, "pc": registers(got[k]).get("pc"), "symbol": sym(registers(got[k]).get("pc")),
                 "line": got[k]}
                for k in range(max(0, i - last), i)
            ],
        }
        if ref_mmio is not None:
            d["reference_mmio"] = near(ref_mmio)
        return d
    return None


def diff(image: str, ref: str, *, machine: str | None = None, plugins=(), max_insns: int = 100_000,
         window: int = 64, last: int = 16, oracle_args: str = "", emu_args=(), ladybug: str | None = None,
         timeout: float = 900, workdir: str | None = None, fold: bool | None = None,
         symbolize: Callable[[int], str | None] | None = None) -> dict:
    """Run both sides and compare: the `ladybug.diff/1` object."""
    obj = {"schema": SCHEMA, "image": image, "machine": machine, "plugins": list(plugins),
           "reference": {"spec": ref}, "ladybug": None, "compared": 0, "diverged": False,
           "divergence": None, "ended": None, "exit_code": EXIT_SETUP, "error": None}
    own_dir = workdir is None
    wd = tempfile.mkdtemp(prefix="ladybug-diff-") if own_dir else workdir
    try:
        lb = ladybug_binary(ladybug)
        if machine is None:
            machine = preset_machine(ref, image)
            obj["machine"] = machine
            if machine is None:
                raise DiffError("no machine file: give -M (only a qemu: preset implies one)")
        r = run_reference(ref, image, max_insns, wd, lb=lb, oracle_args=oracle_args, timeout=timeout)
        obj["reference"].update({k: v for k, v in r.items() if k not in ("lines", "mmio")})
        obj["reference"]["insns"] = len(r["lines"])
        if not r["lines"]:
            raise DiffError("the reference traced nothing")
        want = min(max_insns, len(r["lines"]))
        g = run_ladybug(lb, machine, image, want, wd, plugins=plugins, emu_args=emu_args, timeout=timeout)
        obj["ladybug"] = {"insns": len(g["lines"]), "stop": g["stop"], "command": g["command"]}
        ref_lines, got = r["lines"][:want], g["lines"]
        origin = None
        preset = obj["reference"].get("preset")
        if fold or (fold is None and preset in ("a32", "v7a", "a64")):
            got, origin = fold_fetch_faults(ref_lines, got)
        n = min(len(ref_lines), len(got))
        obj["compared"] = n
        d = compare(ref_lines, got, g["mmio"], window=window, last=last, origin=origin,
                    ref_mmio=r.get("mmio"), symbolize=symbolize)
        if d is not None:
            obj["diverged"] = True
            obj["divergence"] = d
            obj["compared"] = d["index"] + 1
            obj["exit_code"] = EXIT_DIVERGED
        else:
            if len(got) < len(ref_lines):
                obj["ended"] = "ladybug"
            elif len(ref_lines) < want:
                obj["ended"] = "reference"
            obj["exit_code"] = EXIT_SAME
    except DiffError as e:
        obj["error"] = str(e)
    finally:
        if own_dir:
            shutil.rmtree(wd, ignore_errors=True)
    return obj


def summary(obj: dict) -> str:
    """The object in a line or two, for people (`--text`)."""
    if obj.get("error"):
        return f"diff: {obj['error']}"
    if not obj["diverged"]:
        tail = f"; {obj['ended']}'s trace ended first" if obj.get("ended") else ""
        return f"compared {obj['compared']} instructions: no differences{tail}"
    d = obj["divergence"]
    where = f"{d['pc']}" + (f" ({d['symbol']})" if d.get("symbol") else "")
    regs = ", ".join(
        f"{k} ladybug={d['ladybug']['registers'].get(k)} reference={d['reference']['registers'].get(k)}"
        for k in d["differing"])
    out = [f"instruction {d['index']} at pc={where}: {regs}"]
    for x in d["mmio"][-4:]:
        out.append(f"  #{x['index']} pc={x['pc']} {x['access']} {x['address']} = {x['value']}")
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ladybug diff", description=__doc__.split("\n\n")[0],
                                 epilog="REF: qemu:PRESET, qemu-m:BOARD, esp32c3, esp32, oracle:SCRIPT, trace:FILE, hw:FILE "
                                        "(docs/mcp.md, docs/json.md ladybug.diff/1)")
    ap.add_argument("image")
    ap.add_argument("--ref", required=True, help="the reference (above)")
    ap.add_argument("-M", "--machine", help="the ladybug machine file (a qemu: preset implies its own)")
    ap.add_argument("--plugin", action="append", default=[], help="a plugin for ladybug's side, as emu --plugin")
    ap.add_argument("--max-insns", type=int, default=100_000)
    ap.add_argument("--window", type=int, default=64, help="device accesses this many instructions back")
    ap.add_argument("--last", type=int, default=16, help="instructions before the divergence to list")
    ap.add_argument("--oracle-args", default="", help="more arguments for the oracle")
    ap.add_argument("--emu-args", default="", help="more arguments for `ladybug emu`")
    ap.add_argument("--ladybug", help="the ladybug binary (default: $LADYBUG_BIN)")
    ap.add_argument("--timeout", type=float, default=900)
    ap.add_argument("--fold-fetch-faults", action="store_true", default=None,
                    help="fold a fetch fault's two ladybug lines into the oracle's one (default: for a32/v7a/a64)")
    ap.add_argument("--text", action="store_true", help="a summary for people instead of JSON")
    ap.add_argument("--strict", action="store_true",
                    help="hw: count a poll that saw a different number of values as a divergence")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return EXIT_USAGE if e.code else 0
    if a.ref.startswith("hw:"):
        from . import hwtrace
        try:
            obj = hwtrace.diff_reference(a.image, a.ref[3:], machine=a.machine, lb=ladybug_binary(a.ladybug),
                                         max_insns=a.max_insns, emu_args=shlex.split(a.emu_args),
                                         plugins=a.plugin, timeout=a.timeout, strict=a.strict)
        except (hwtrace.TraceError, DiffError, OSError) as e:
            obj = {"schema": hwtrace.DIFF_SCHEMA, "reference": a.ref[3:], "error": str(e), "exit_code": EXIT_SETUP}
        print(hwtrace.summary(obj) if a.text else json.dumps(obj, indent=1))
        return obj["exit_code"]
    machine = a.machine
    if machine is None:
        try:
            machine = preset_machine(a.ref, a.image)
        except DiffError:
            machine = None
    sym = _symbolizer(machine, a.image, a.plugin)
    obj = diff(a.image, a.ref, machine=machine, plugins=a.plugin, max_insns=a.max_insns, window=a.window,
               last=a.last, oracle_args=a.oracle_args, emu_args=shlex.split(a.emu_args), ladybug=a.ladybug,
               timeout=a.timeout, fold=a.fold_fetch_faults, symbolize=sym)
    print(summary(obj) if a.text else json.dumps(obj, indent=1))
    return obj["exit_code"]


def _symbolizer(machine, image, plugins):
    """Names for pcs, from the image's symbols through the bindings (None
    where the library cannot be loaded)."""
    if not machine:
        return None
    try:
        from . import Machine

        m = Machine(machine, image, plugins=plugins)
    except Exception:  # noqa: BLE001 - names are optional
        return None
    return m.symbol_at


if __name__ == "__main__":
    sys.exit(main())
