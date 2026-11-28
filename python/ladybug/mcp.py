"""`ladybug mcp`: an MCP server on stdio (PLAN.md M27 AG-4, docs/mcp.md).

One machine per server process, driven through the bindings (the C API):
open it, run it (by count, to a pc or symbol, to console text, to the
next access no model owns), step, read and write registers and memory,
disassemble, look up symbols, set breakpoints and watchpoints, snapshot
and restore (in memory and to files), read the peripheral report, talk to
the console, reload the machine's plugins after editing one and carry on
(or go back to a snapshot), scaffold models from the report, and diff
against a reference (`ladybug diff`). Tool results are the JSON objects
of docs/json.md: a run is a `ladybug.emu/1` object, the report a
`ladybug.mmio-report/1` one, a diff `ladybug.diff/1`.

The protocol: JSON-RPC 2.0, one message per line. Both eras of the MCP
specification are served: the current revision, 2026-07-28 (every request
carries its version in `_meta`; `server/discover`), and the
initialize-handshake revisions 2025-11-25, 2025-06-18, 2025-03-26 and
2024-11-05, which is what most clients speak today. A tool that fails
returns an MCP tool error (`isError: true`) with the reason; the server
itself keeps going.

Standard library only. stdout carries nothing but protocol messages: the
process's own fd 1 is pointed at stderr while the server runs, so nothing
the emulator or a plugin prints can corrupt the stream.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback

MODERN_VERSIONS = ["2026-07-28"]
LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
SUPPORTED = MODERN_VERSIONS + LEGACY_VERSIONS
META_VERSION = "io.modelcontextprotocol/protocolVersion"

SESSION_SCHEMA = "ladybug.session/1"
DEFAULT_BUDGET = 5_000_000
CONSOLE_CAP = 4 << 20
RUN_CONSOLE_CAP = 64 << 10
RUN_LOG_CAP = 4 << 10

INSTRUCTIONS = """\
ladybug emulates firmware (ARM, MIPS, RISC-V, Xtensa, x86) and executes what
QEMU executes. One machine per session. The rehosting loop
(.claude/skills/rehost/SKILL.md in the ladybug repository): `open` an image
(with a machine file, or let it scaffold one), `snapshot` the start, `run`
with until_unmodelled to find the next device the firmware needs, read
`mmio_report` (stuck polls first), write or edit a Lua model (`scaffold`
writes starting models from the report), `reload`, `snapshot` restore,
`run` again. `diff` against QEMU or a recorded trace finds the first
instruction where ladybug and the reference disagree. Addresses are strings:
"0x8000100", a decimal number, or a symbol ("main", "uart_putc+0x4").
Values in results are "0x..." strings."""


class ToolError(Exception):
    """A tool failed in a way the caller can act on: the result is an MCP
    tool error carrying this text."""


# -- arguments -----------------------------------------------------------------

_SYM_OFF = re.compile(r"^(.*?)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$")


def parse_int(v, what: str) -> int:
    if isinstance(v, bool):
        raise ToolError(f"{what}: expected a number, got {v!r}")
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        s = v.strip().replace("_", "")
        try:
            return int(s, 0)
        except ValueError:
            pass
    raise ToolError(f"{what}: expected a number (decimal or 0x...), got {v!r}")


def parse_hex_bytes(s: str) -> bytes:
    t = re.sub(r"[\s:,]", "", s or "")
    if t.lower().startswith("0x"):
        t = t[2:]
    try:
        return bytes.fromhex(t)
    except ValueError:
        raise ToolError(f"not hex bytes: {s[:60]!r}") from None


# -- the tools' descriptions ---------------------------------------------------

ADDR = {"type": "string", "description": 'An address: "0x8000100", decimal, or a symbol ("main", "uart_putc+0x4").'}


def _tool(name, title, description, props=None, required=(), read_only=False, destructive=False):
    schema = {"type": "object", "properties": props or {}, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": schema,
        "annotations": {"title": title, "readOnlyHint": read_only, "destructiveHint": destructive,
                        "idempotentHint": read_only, "openWorldHint": False},
    }


TOOLS = [
    _tool("open", "Open a machine",
          "Open a machine: a machine file (or a scaffold directory holding machine.json) and a firmware image. "
          "Without `machine`, `ladybug scaffold` writes a starting machine for the image first (into `scaffold_out`) "
          "and that is opened. Replaces any machine already open. The peripheral report is on unless report=false. "
          "Returns a ladybug.session/1 object (the memory map, arch, pc).",
          {"image": {"type": "string", "description": "The firmware: ELF, raw .bin, HEX, ..."},
           "machine": {"type": "string", "description": "A machine file (docs/machine-file.md), or a directory with machine.json."},
           "machine_json": {"type": "object", "description": "The machine description itself, instead of a file."},
           "plugins": {"type": "array", "items": {"type": "string"}, "description": "More plugins to load (.lua or .so), as emu --plugin."},
           "plugin_dirs": {"type": "array", "items": {"type": "string"}},
           "svd": {"type": "string", "description": "A CMSIS-SVD file: names the report's registers (and scaffold's devices)."},
           "report": {"type": "boolean", "description": "Keep the peripheral report (default true)."},
           "console_in": {"type": "string", "description": "Bytes the UART receives from the start."},
           "scaffold_out": {"type": "string", "description": "Without `machine`: where scaffold writes (default: a session directory)."}},
          required=["image"]),
    _tool("status", "Session status",
          "The open machine: image, machine file, plugins, arch, pc, instructions retired, memory map, "
          "breakpoints, watchpoints and snapshots (ladybug.session/1).", read_only=True),
    _tool("run", "Run",
          "Run the machine until something stops it: max_insns (default 5,000,000) runs out, the pc reaches until_pc "
          "(a breakpoint), the console prints until_output, the firmware touches an address no model owns "
          "(until_unmodelled: only addresses not stopped at before, unless new_only=false), a fault, wfi, halt, "
          "a breakpoint or watchpoint. Returns the ladybug.emu/1 object: stop (kind, pc, symbol, the access), "
          "registers, disassembly at the stop, backtrace, recent blocks, the console output of this run and the "
          "report's top patterns.",
          {"max_insns": {"type": "integer", "minimum": 1},
           "until_pc": ADDR,
           "until_output": {"type": "string", "description": "Stop once the console has printed this text."},
           "until_unmodelled": {"type": "boolean"},
           "new_only": {"type": "boolean", "description": "With until_unmodelled: only at addresses not stopped at before (default true)."},
           "console_in": {"type": "string", "description": "Bytes to give the UART before running."}}),
    _tool("step", "Step",
          "Run `count` instructions (default 1); returns the ladybug.emu/1 object as `run` does.",
          {"count": {"type": "integer", "minimum": 1}}),
    _tool("registers", "Registers",
          "Read the registers (all, or `names`), and write some first with `set` ({\"r0\": \"0x10\", \"pc\": \"main\"}). "
          "Composed registers (xpsr, cpsr) read but do not write: set the flags (nf, zf, ...) instead.",
          {"names": {"type": "array", "items": {"type": "string"}},
           "set": {"type": "object", "additionalProperties": {"type": "string"}}}),
    _tool("read_memory", "Read memory",
          "Read guest memory (RAM or ROM; a device address is refused, as reading it would change it). "
          "Returns hex bytes and, for 4-byte multiples, little-endian words.",
          {"address": ADDR, "size": {"type": "integer", "minimum": 1, "maximum": 65536}},
          required=["address", "size"], read_only=True),
    _tool("write_memory", "Write memory",
          "Write bytes (hex) or little-endian 32-bit words into guest RAM or ROM.",
          {"address": ADDR, "hex": {"type": "string", "description": "Bytes: \"de ad be ef\"."},
           "words": {"type": "array", "items": {"type": "string"}, "description": "32-bit words, little-endian."}},
          required=["address"]),
    _tool("disassemble", "Disassemble",
          "Disassemble `count` instructions (default 8) from `address` (default: the pc): ladybug.disas/1 objects.",
          {"address": ADDR, "count": {"type": "integer", "minimum": 1, "maximum": 512}}, read_only=True),
    _tool("symbols", "Symbols",
          "Look up the image's symbols: `name` gives its address, `address` the symbol it is in, `filter` lists "
          "the symbols whose names contain it (at most `limit`, default 100).",
          {"name": {"type": "string"}, "address": ADDR, "filter": {"type": "string"},
           "limit": {"type": "integer", "minimum": 0}}, read_only=True),
    _tool("breakpoint", "Breakpoints",
          "add / remove a breakpoint at an address (a run stops before that instruction), list them, or clear all.",
          {"action": {"type": "string", "enum": ["add", "remove", "list", "clear"]}, "address": ADDR},
          required=["action"]),
    _tool("watchpoint", "Watchpoints",
          "add a watchpoint (a run stops after the instruction that accesses [address, address+size)), remove one "
          "by id, list them, or clear all. access: read, write (default) or rw.",
          {"action": {"type": "string", "enum": ["add", "remove", "list", "clear"]}, "address": ADDR,
           "size": {"type": "integer", "minimum": 1}, "access": {"type": "string", "enum": ["read", "write", "rw"]},
           "id": {"type": "integer"}},
          required=["action"]),
    _tool("snapshot", "Snapshots",
          "save the whole machine under `name` (in memory, cheap; or to `file`, docs/snapshot-format.md), restore "
          "one by `name` (or a `file`), list them, or delete one. A snapshot taken before a `reload` restores onto "
          "the reloaded machine (forced: the plugins differ).",
          {"action": {"type": "string", "enum": ["save", "restore", "list", "delete"]},
           "name": {"type": "string"}, "file": {"type": "string"},
           "force": {"type": "boolean", "description": "Restore a file taken on another machine file, image or plugin set."}},
          required=["action"]),
    _tool("mmio_report", "Peripheral report",
          "The peripheral report so far (ladybug.mmio-report/1): every access outside RAM and ROM, by device "
          "window and register, with the patterns that say what to model -- a poll stuck waiting for a bit, "
          "read-backs, read-once registers -- and a suggested model per register. patterns_only=true returns "
          "just the patterns.",
          {"patterns_only": {"type": "boolean"}}, read_only=True),
    _tool("console", "Console",
          "The guest's console output (since the last `console` call, or since byte offset `since`), and bytes to "
          "send its UART (`input`, or `input_hex`).",
          {"input": {"type": "string"}, "input_hex": {"type": "string"}, "since": {"type": "integer", "minimum": 0}}),
    _tool("reload", "Reload plugins",
          "Rebuild the machine from its files after editing a Lua model (or the machine file): every plugin is "
          "read again. With keep_state (default true) the CPU, memory and devices carry on from where they were "
          "(a device's Lua `self` comes back as it was saved); with keep_state=false the machine starts from reset. "
          "Breakpoints, watchpoints and snapshots carry over. `plugins` replaces the extra plugins. Then usually: "
          "snapshot restore, run.",
          {"keep_state": {"type": "boolean"}, "plugins": {"type": "array", "items": {"type": "string"}}}),
    _tool("scaffold", "Scaffold models",
          "Write models for the devices the report saw unmodelled (`ladybug scaffold --report`), extending the "
          "open machine file, into `out` (a new directory): a model from the peripheral library (plugins/lib) "
          "where one matches the part's family (`plugins[].library`, with what it covers and leaves out), a "
          "starting Lua stub with the report's guesses for the rest. Returns ladybug.scaffold/1; edit the "
          "stubs, then `open` out/machine.json (or `reload` if you wrote into the machine's own plugins). "
          "library=false: stubs only. family: stm32f4, stm32g4, nrf51, esp32c3, fe310, ... (default: the "
          "SVD's device, else the image's strings).",
          {"out": {"type": "string"}, "svd": {"type": "string"}, "force": {"type": "boolean"},
           "library": {"type": "boolean"}, "family": {"type": "string"}},
          required=["out"]),
    _tool("hle", "Replace functions with handlers",
          "High-level emulation (docs/hle.md): replace firmware functions with Lua handlers that read the "
          "arguments and set the result by the calling convention, so the call returns without its body -- "
          "and the devices it drives need no model. `library`: a shipped handler library (stm32_hal, nrf_sdk, "
          "esp_idf, libc) or a .lua file; `functions`: symbols, SYMBOL=HANDLER or 0xADDR=HANDLER (default: "
          "every handler whose symbol the image has); `args`: the library's args; `symbols`: an ELF to take "
          "the addresses from (a raw image's app ELF). Adds the entry to the session's machine (a copy in the "
          "session directory) and reloads it, keeping the state unless keep_state=false. A run's result then "
          "has `hle`: each function's calls.",
          {"library": {"type": "string"}, "functions": {"type": "array", "items": {"type": "string"}},
           "args": {"type": "object"}, "symbols": {"type": "string"}, "keep_state": {"type": "boolean"}},
          required=["library"]),
    _tool("diff", "Diff against a reference",
          "Run the open machine's image from reset on ladybug and on a reference and report the first divergence "
          "(ladybug.diff/1): the instruction index, pc, both register states, the device accesses before it, the "
          "instructions leading up to it. reference: qemu:PRESET (riscv, mips, a32, v7a, a64, v6m, x86, xtensa, "
          "...), qemu-m:BOARD (a Cortex-M QEMU board), esp32c3, esp32, oracle:SCRIPT, or trace:FILE (a recorded "
          "text or binary trace).",
          {"reference": {"type": "string"}, "max_insns": {"type": "integer", "minimum": 1},
           "window": {"type": "integer", "minimum": 0}, "last": {"type": "integer", "minimum": 0},
           "oracle_args": {"type": "string"}, "timeout": {"type": "number"}},
          required=["reference"], read_only=True),
    # PLAN.md M28 FZ-3..5: a fuzzing campaign on the open machine's image.
    _tool("fuzz", "Fuzz the firmware",
          "Run a `ladybug fuzz` campaign on the open machine's image and machine file (a separate process; the "
          "session's machine is not touched) and triage its crashes: deduplicated by stop kind and backtrace, each "
          "minimised and classified (bad-pc, write-what-where, read-out-of-bounds, the sanitizer's "
          "heap-buffer-overflow, use-after-free, double-free, ...). Returns the ladybug.fuzz/1 object: execs, "
          "edges, first_crash, and `crashes` (one per bucket: class, count, stop, backtrace, sanitizer report, "
          "the input and minimised input files). The input is the fuzz stream (unmapped reads under "
          "\"unmapped\": \"fuzz\", UARTs with \"rx\": \"fuzz\").",
          {"seeds": {"type": "array", "items": {"type": "string"},
                     "description": "Seed inputs as hex strings (default: one zero byte)."},
           "corpus": {"type": "string", "description": "A directory of seed files, instead of `seeds`."},
           "iters": {"type": "integer", "minimum": 1, "description": "Execs (default 10000)."},
           "seed": {"type": "integer", "description": "The mutator's seed: the same seed, corpus and budget find the same crashes."},
           "max_insns": {"type": "integer", "minimum": 1, "description": "Instructions per input before a hang (default 100000)."},
           "start": {"type": "string", "description": "entry (default), pc=ADDR or pc=SYMBOL, mmio=REGION, snapshot:FILE."},
           "cmplog": {"type": "boolean", "description": "Input-to-state mutation from logged compares (gets past magic values)."},
           "sanitize": {"type": "boolean", "description": "Heap redzones and quarantine (allocators by symbol), stack guards, null-page and code-write checks."},
           "stop_on_crash": {"type": "boolean"},
           "out": {"type": "string", "description": "The campaign's directory (default: a fresh one in the session's)."},
           "timeout": {"type": "number", "description": "Seconds before the campaign is killed (default 900)."}},
          read_only=True),
    # PLAN.md M28 RH-3/RH-4: static analysis, no machine needed.
    _tool("identify", "Identify library functions",
          "Name the library functions of a (stripped) image by signature: newlib, libgcc, STM32 HAL, ESP-IDF and its "
          "FreeRTOS (`ladybug identify --json`, ladybug.identify/1): address, name, library, how each was found, "
          "with precision about 0.99 on this repository's images. `image` defaults to the open machine's. "
          "No machine needs to be open.",
          {"image": {"type": "string"}, "arch": {"type": "string", "description": "thumb, arm, riscv32, ... (default: from the image)"},
           "base": {"type": "string", "description": "A raw image's base (default: the base finder)."},
           "sigs": {"type": "array", "items": {"type": "string"}, "description": "More signature files (tools/sigs/gen_sigs.py)."}},
          read_only=True),
    _tool("triage", "Triage an image",
          "What a firmware image is, without running it (`ladybug triage --json`, ladybug.triage/1): architecture, "
          "base, entry, vector table, RTOS/SDK and their versions, compiler, interesting strings, identify's names, and "
          "the static device map -- which functions read or write which device registers (Cortex-M, RISC-V). The "
          "rehosting loop's first step: it says which devices the firmware will need before the first run. "
          "`image` defaults to the open machine's; `svd` names registers. No machine needs to be open. "
          "functions_limit (default 60) trims the device map's per-function list (the totals stay).",
          {"image": {"type": "string"}, "svd": {"type": "string"}, "arch": {"type": "string"},
           "base": {"type": "string"}, "functions_limit": {"type": "integer", "minimum": 0}},
          read_only=True),
    # PLAN.md M28 PK-3: two versions of a firmware on the same input.
    _tool("bdiff", "Diff two firmware versions' behaviour",
          "Patch analysis (`ladybug bdiff`, ladybug.bdiff/1): run two versions of a firmware under ladybug on the same "
          "input and report where their behaviour parts -- aligned by function name (the images' symbols, else "
          "`identify`'s for stripped images), never by address. control_flow.divergences: each place the runs part "
          "(kind call: a different function next, with `in` the caller; path: a different branch inside one function, "
          "with `branch` the instruction where; ended), then where they resynced; per-function call and instruction "
          "counts that differ, and functions only one ran. device: the device accesses only one made, by function, "
          "and the first that differs. output: the console's first differing byte and a line diff. "
          "`old` defaults to the open machine's image and `machine` to its machine file. No machine needs to be open "
          "if both are given.",
          {"old": {"type": "string", "description": "The first version (default: the open machine's image)."},
           "new": {"type": "string", "description": "The second version."},
           "machine": {"type": "string", "description": "The machine file for both (default: the open machine's)."},
           "machine_b": {"type": "string", "description": "A different machine file for the second version."},
           "console_in": {"type": "string", "description": "The console input both runs receive (text)."},
           "console_in_file": {"type": "string", "description": "... or a file of it."},
           "input_hex": {"type": "string", "description": "The fuzz-stream input both read (hex), as emu --input."},
           "input_file": {"type": "string", "description": "... or a file of it."},
           "max_insns": {"type": "integer", "minimum": 1, "description": "Per run (default 1000000)."},
           "align": {"type": "string", "enum": ["auto", "symbols", "identify"]},
           "limit": {"type": "integer", "minimum": 1, "description": "Most rows per list (default 30)."},
           "timeout": {"type": "number"}},
          required=["new"], read_only=True),
    _tool("close", "Close the machine", "Close the open machine.", destructive=True),
]
TOOL_NAMES = {t["name"] for t in TOOLS}


# -- the session ---------------------------------------------------------------


class Session:
    """One machine and everything an agent has set on it."""

    def __init__(self, workdir: str | None = None):
        import ladybug

        self.lb = ladybug
        self.m = None
        self.args: dict = {}
        self.console = bytearray()
        self.console_base = 0          # bytes dropped from the front of `console`
        self.console_read = 0          # where `console` reads from next
        self.log = bytearray()
        self.log_total = 0
        self.snaps: dict[str, dict] = {}
        self.snap_seq = 0
        self.breaks: dict[int, str | None] = {}
        self.watches: dict[int, dict] = {}
        self.generation = 0
        self.scaffold: dict | None = None
        self.own_dir = workdir is None
        self.dir = workdir or tempfile.mkdtemp(prefix="ladybug-mcp-")

    def cleanup(self):
        if self.m is not None:
            try:
                self.m.close()
            except Exception:  # noqa: BLE001
                pass
            self.m = None
        if self.own_dir:
            shutil.rmtree(self.dir, ignore_errors=True)

    # -- helpers --

    def live(self):
        if self.m is None:
            raise ToolError("no machine is open: call `open` first")
        return self.m

    def _on_console(self, data: bytes):
        self.console += data
        if len(self.console) > CONSOLE_CAP:
            cut = len(self.console) - CONSOLE_CAP
            del self.console[:cut]
            self.console_base += cut

    def _on_log(self, data: bytes):
        self.log_total += len(data)
        self.log += data
        if len(self.log) > 2 * RUN_LOG_CAP:
            del self.log[: len(self.log) - RUN_LOG_CAP]

    def console_total(self) -> int:
        return self.console_base + len(self.console)

    def console_since(self, off: int) -> bytes:
        return bytes(self.console[max(0, off - self.console_base):])

    def addr(self, v, what="address") -> int:
        if isinstance(v, (int, bool)):
            return parse_int(v, what)
        s = str(v).strip()
        try:
            return parse_int(s, what)
        except ToolError:
            pass
        name, off = s, 0
        mo = _SYM_OFF.match(s)
        if mo:
            name, off = mo.group(1), int(mo.group(2), 0)
        try:
            return self.live().symbol(name) + off
        except KeyError:
            raise ToolError(f"{what}: {s!r} is not a number and the image has no symbol {name!r}") from None

    def where(self, pc: int) -> dict:
        try:
            sym = self.live().symbol_at(pc)
        except Exception:  # noqa: BLE001
            sym = None
        return {"pc": f"0x{pc:08x}", "symbol": sym}

    # -- building the machine --

    def _build(self):
        a = self.args
        kw = dict(plugins=a.get("plugins") or (), plugin_dirs=a.get("plugin_dirs") or (),
                  console=self._on_console, log=self._on_log)
        if a.get("console_in"):
            kw["console_in"] = a["console_in"].encode("latin-1")
        try:
            if a.get("machine_json") is not None:
                m = self.lb.Machine(machine_json=a["machine_json"], image=a["image"], **kw)
            else:
                m = self.lb.Machine(a["machine"], a["image"], **kw)
        except self.lb.LadybugError as e:
            raise ToolError(f"cannot open the machine: {e}") from None
        try:
            m.history()
            if a.get("report", True):
                m.report_enable(a.get("svd"))
            for pc in self.breaks:
                m.add_breakpoint(pc)
            old = self.watches
            self.watches = {}
            for w in old.values():
                wid = m.add_watchpoint(w["addr"], w["size"], reads=w["reads"], writes=w["writes"])
                self.watches[wid] = dict(w, id=wid)
        except Exception:
            m.close()
            raise
        self.m = m

    def info(self) -> dict:
        m = self.live()
        j = m.stop_json()
        return {
            "schema": SESSION_SCHEMA,
            "image": self.args.get("image"),
            "machine": self.args.get("machine") or "(machine_json)",
            "plugins": list(self.args.get("plugins") or []),
            "svd": self.args.get("svd"),
            "arch": j.get("arch"),
            "cpu": j.get("cpu"),
            "retired": m.retired,
            **self.where(m.pc),
            "report": bool(self.args.get("report", True)),
            "regions": [{"name": r.name, "base": f"0x{r.base:08x}", "size": f"0x{r.size:x}",
                         "kind": r.kind.name.lower() if hasattr(r.kind, "name") else r.kind} for r in m.regions],
            "breakpoints": self._breaks(),
            "watchpoints": self._watches(),
            "snapshots": self._snaps(),
            "reloads": self.generation,
        }

    def _breaks(self):
        return [{"address": f"0x{pc:08x}", "symbol": self.where(pc)["symbol"]} for pc in sorted(self.breaks)]

    def _watches(self):
        return [{"id": w["id"], "address": f"0x{w['addr']:08x}", "size": w["size"],
                 "access": "rw" if w["reads"] and w["writes"] else "read" if w["reads"] else "write"}
                for w in self.watches.values()]

    def _snaps(self):
        return [{"name": n, "kind": s["kind"], "file": s.get("path") if s["kind"] == "file" else None,
                 "retired": s["retired"], "pc": s["pc"], "symbol": s.get("symbol"),
                 "before_reload": s["generation"] != self.generation}
                for n, s in self.snaps.items()]

    # -- runs --

    def _run_result(self, stop, c0: int, l0: int) -> dict:
        m = self.m
        j = m.stop_json()
        out = self.console_since(c0)
        if len(out) > RUN_CONSOLE_CAP:
            j["console_dropped"] = len(out) - RUN_CONSOLE_CAP
            out = out[-RUN_CONSOLE_CAP:]
        j["console"] = out.decode("utf-8", "replace")
        new_log = self.log_total - l0
        if new_log:
            tail = bytes(self.log[-min(new_log, RUN_LOG_CAP):]).decode("utf-8", "replace")
            j["log"] = tail
            if new_log > RUN_LOG_CAP:
                j["log_dropped"] = new_log - RUN_LOG_CAP
        if self.args.get("report", True):
            try:
                pats = m.report().get("patterns", [])
                j["report_patterns"] = [p.get("summary") for p in pats[:5]]
            except self.lb.LadybugError:
                pass
        return j

    def _go(self, fn) -> dict:
        m = self.live()
        c0, l0 = self.console_total(), self.log_total
        try:
            stop = fn(m)
        except self.lb.LadybugError as e:
            raise ToolError(f"the run failed: {e}") from None
        return self._run_result(stop, c0, l0)

    # -- the tools --

    def t_open(self, a):
        image = a.get("image")
        if not image:
            raise ToolError("open needs `image`")
        if not os.path.exists(image):
            raise ToolError(f"no image {image!r}")
        machine, mjson = a.get("machine"), a.get("machine_json")
        scaffold = None
        if machine and os.path.isdir(machine):
            machine = os.path.join(machine, "machine.json")
        if mjson is not None and not isinstance(mjson, str):
            mjson = json.dumps(mjson)
        if not machine and mjson is None:
            out = a.get("scaffold_out") or os.path.join(self.dir, f"scaffold-{len(os.listdir(self.dir))}")
            scaffold = run_scaffold(image, out, svd=a.get("svd"))
            machine = os.path.join(out, "machine.json")
        if machine and not os.path.exists(machine):
            raise ToolError(f"no machine file {machine!r}")
        if self.m is not None:
            self.m.close()
            self.m = None
        self.args = {"image": image, "machine": machine, "machine_json": mjson,
                     "plugins": list(a.get("plugins") or []), "plugin_dirs": list(a.get("plugin_dirs") or []),
                     "svd": a.get("svd"), "report": a.get("report", True), "console_in": a.get("console_in")}
        self.console.clear()
        self.console_base = self.console_read = 0
        self.log.clear()
        self.log_total = 0
        self.snaps.clear()
        self.breaks.clear()
        self.watches.clear()
        self.generation = 0
        self._build()
        r = self.info()
        if scaffold is not None:
            r["scaffold"] = scaffold
        return r

    def t_status(self, a):
        if self.m is None:
            return {"schema": SESSION_SCHEMA, "image": None, "machine": None, "note": "no machine is open: call `open`"}
        return self.info()

    def t_close(self, a):
        if self.m is not None:
            self.m.close()
            self.m = None
        return {"closed": True}

    def t_run(self, a):
        m = self.live()
        budget = parse_int(a.get("max_insns", DEFAULT_BUDGET), "max_insns")
        if budget < 1:
            raise ToolError("max_insns must be at least 1")
        if a.get("console_in"):
            m.console_input(a["console_in"].encode("latin-1"))
        temp_break = None
        if a.get("until_pc") is not None:
            pc = self.addr(a["until_pc"], "until_pc")
            if pc not in self.breaks:
                temp_break = pc
                m.add_breakpoint(pc)
        until_out = a.get("until_output")
        unmod = bool(a.get("until_unmodelled"))
        if unmod and not self.args.get("report", True):
            raise ToolError("until_unmodelled needs the report: open with report=true")
        try:
            if until_out:
                m.stop_on_output(until_out)
            if unmod:
                m.stop_on_unmodelled(True, new_only=a.get("new_only", True))
            return self._go(lambda mm: mm.run(budget))
        finally:
            if temp_break is not None:
                m.remove_breakpoint(temp_break)
            if until_out:
                m.stop_on_output(None)
            if unmod:
                m.stop_on_unmodelled(False)

    def t_step(self, a):
        n = parse_int(a.get("count", 1), "count")
        if n < 1:
            raise ToolError("count must be at least 1")
        return self._go(lambda mm: mm.step(n))

    def t_registers(self, a):
        m = self.live()
        for name, v in (a.get("set") or {}).items():
            value = self.addr(v, f"value for {name}")
            try:
                m.regs[name] = value
            except KeyError as e:
                raise ToolError(str(e).strip('"')) from None
        names = a.get("names") or m.regs.names()
        out = {}
        for n in names:
            try:
                out[n] = f"0x{m.regs[n]:08x}"
            except KeyError as e:
                if a.get("names"):
                    raise ToolError(str(e).strip('"')) from None
        return {"registers": out, **self.where(m.pc), "retired": m.retired}

    def t_read_memory(self, a):
        m = self.live()
        addr = self.addr(a.get("address"))
        size = parse_int(a.get("size", 4), "size")
        if not 1 <= size <= 65536:
            raise ToolError("size: 1 to 65536 bytes")
        try:
            data = m.read(addr, size)
        except self.lb.LadybugError as e:
            raise ToolError(f"{e} (only RAM and ROM read: a device register would change if read)") from None
        r = {"address": f"0x{addr:08x}", "size": size, "hex": data.hex()}
        if size % 4 == 0 and size <= 1024:
            r["words"] = [f"0x{int.from_bytes(data[i:i + 4], 'little'):08x}" for i in range(0, size, 4)]
        return r

    def t_write_memory(self, a):
        m = self.live()
        addr = self.addr(a.get("address"))
        if a.get("hex") is not None:
            data = parse_hex_bytes(a["hex"])
        elif a.get("words") is not None:
            data = b"".join((parse_int(w, "word") & 0xFFFFFFFF).to_bytes(4, "little") for w in a["words"])
        else:
            raise ToolError("write_memory needs `hex` or `words`")
        if not data:
            raise ToolError("nothing to write")
        try:
            m.write(addr, data)
        except self.lb.LadybugError as e:
            raise ToolError(str(e)) from None
        return {"address": f"0x{addr:08x}", "size": len(data), "hex": m.read(addr, len(data)).hex()}

    def t_disassemble(self, a):
        m = self.live()
        addr = self.addr(a["address"]) if a.get("address") is not None else m.pc
        n = parse_int(a.get("count", 8), "count")
        try:
            insns = m.disassemble(addr, max(1, min(n, 512)))
        except self.lb.LadybugError as e:
            raise ToolError(str(e)) from None
        for x in insns:
            x["symbol"] = self.where(int(x["addr"], 16))["symbol"]
        return {"address": f"0x{addr:08x}", "instructions": insns}

    def t_symbols(self, a):
        m = self.live()
        if a.get("name"):
            try:
                v = m.symbol(a["name"])
            except KeyError:
                close = [s["name"] for s in m.symbols(a["name"], 10)]
                raise ToolError(f"no symbol {a['name']!r}" + (f"; similar: {', '.join(close)}" if close else "")) from None
            return {"name": a["name"], "address": f"0x{v:08x}"}
        if a.get("address") is not None:
            addr = self.addr(a["address"])
            return {"address": f"0x{addr:08x}", "symbol": m.symbol_at(addr)}
        limit = parse_int(a.get("limit", 100), "limit")
        syms = m.symbols(a.get("filter") or "", limit)
        return {"symbols": syms, "count": len(syms)}

    def t_breakpoint(self, a):
        m = self.live()
        act = a.get("action")
        if act in ("add", "remove"):
            if a.get("address") is None:
                raise ToolError(f"breakpoint {act} needs `address`")
            pc = self.addr(a["address"])
            if act == "add":
                if pc not in self.breaks:
                    m.add_breakpoint(pc)
                    self.breaks[pc] = None
            else:
                if pc not in self.breaks:
                    raise ToolError(f"no breakpoint at 0x{pc:08x}")
                m.remove_breakpoint(pc)
                del self.breaks[pc]
        elif act == "clear":
            for pc in list(self.breaks):
                m.remove_breakpoint(pc)
            self.breaks.clear()
        elif act != "list":
            raise ToolError("action: add, remove, list or clear")
        return {"breakpoints": self._breaks()}

    def t_watchpoint(self, a):
        m = self.live()
        act = a.get("action")
        if act == "add":
            if a.get("address") is None:
                raise ToolError("watchpoint add needs `address`")
            addr = self.addr(a["address"])
            size = parse_int(a.get("size", 4), "size")
            acc = a.get("access", "write")
            if acc not in ("read", "write", "rw"):
                raise ToolError("access: read, write or rw")
            reads, writes = acc in ("read", "rw"), acc in ("write", "rw")
            try:
                wid = m.add_watchpoint(addr, size, reads=reads, writes=writes)
            except self.lb.LadybugError as e:
                raise ToolError(str(e)) from None
            self.watches[wid] = {"id": wid, "addr": addr, "size": size, "reads": reads, "writes": writes}
        elif act == "remove":
            wid = parse_int(a.get("id"), "id") if a.get("id") is not None else None
            if wid is None and a.get("address") is not None:
                addr = self.addr(a["address"])
                wid = next((w["id"] for w in self.watches.values() if w["addr"] == addr), None)
            if wid not in self.watches:
                raise ToolError("no such watchpoint: give its `id` (watchpoint list)")
            m.remove_watchpoint(wid)
            del self.watches[wid]
        elif act == "clear":
            for wid in list(self.watches):
                m.remove_watchpoint(wid)
            self.watches.clear()
        elif act != "list":
            raise ToolError("action: add, remove, list or clear")
        return {"watchpoints": self._watches()}

    # -- snapshots --

    def _persist_memory(self):
        """Every in-memory snapshot to a file: a file restore (or a reload)
        ends the in-memory tree. Leaves the machine wherever the last one
        was."""
        m = self.m
        for name, s in self.snaps.items():
            if s["kind"] != "memory":
                continue
            m.goto(s["tree"])
            self.snap_seq += 1
            path = os.path.join(self.dir, f"snap-{self.snap_seq}.lbs")
            m.save(path)
            s.update(kind="file", path=path, owned=True)

    def _restore_file(self, path: str, force: bool):
        m = self.m
        here = None
        if any(s["kind"] == "memory" for s in self.snaps.values()):
            self.snap_seq += 1
            here = os.path.join(self.dir, f"here-{self.snap_seq}.lbs")
            m.save(here)
            self._persist_memory()
        try:
            m.load(path, force=force)
        except self.lb.LadybugError as e:
            if here:
                m.load(here, force=True)
            raise ToolError(f"cannot restore {path}: {e}") from None
        finally:
            if here and os.path.exists(here):
                os.unlink(here)

    def t_snapshot(self, a):
        m = self.live()
        act = a.get("action")
        name, file = a.get("name"), a.get("file")
        if act == "save":
            if not name and not file:
                raise ToolError("snapshot save needs `name` (in memory) or `file`")
            name = name or os.path.basename(file)
            entry = {"retired": m.retired, "pc": f"0x{m.pc:08x}", "symbol": self.where(m.pc)["symbol"],
                     "generation": self.generation}
            if file:
                try:
                    m.save(file)
                except self.lb.LadybugError as e:
                    raise ToolError(str(e)) from None
                entry.update(kind="file", path=os.path.abspath(file))
            else:
                self.snap_seq += 1
                tree = f"{name}#{self.snap_seq}"
                try:
                    m.snapshot(tree)
                except self.lb.LadybugError as e:
                    raise ToolError(str(e)) from None
                entry.update(kind="memory", tree=tree)
            old = self.snaps.pop(name, None)
            if old and old.get("owned") and os.path.exists(old["path"]):
                os.unlink(old["path"])
            self.snaps[name] = entry
        elif act == "restore":
            force = bool(a.get("force"))
            if name:
                s = self.snaps.get(name)
                if s is None:
                    raise ToolError(f"no snapshot {name!r}; have: {', '.join(self.snaps) or 'none'}")
                if s["kind"] == "memory":
                    try:
                        m.goto(s["tree"])
                    except self.lb.LadybugError as e:
                        raise ToolError(str(e)) from None
                else:
                    self._restore_file(s["path"], force or s["generation"] != self.generation)
            elif file:
                if not os.path.exists(file):
                    raise ToolError(f"no snapshot file {file!r}")
                self._restore_file(file, force)
            else:
                raise ToolError("snapshot restore needs `name` or `file`")
        elif act == "delete":
            s = self.snaps.pop(name or "", None)
            if s is None:
                raise ToolError(f"no snapshot {name!r}")
            if s.get("owned") and os.path.exists(s["path"]):
                os.unlink(s["path"])
        elif act != "list":
            raise ToolError("action: save, restore, list or delete")
        return {"snapshots": self._snaps(), **self.where(m.pc), "retired": m.retired}

    def t_mmio_report(self, a):
        m = self.live()
        if not self.args.get("report", True):
            raise ToolError("the report is off: open with report=true")
        r = m.report()
        if a.get("patterns_only"):
            return {"schema": r["schema"], "retired": r.get("retired"), "patterns": r.get("patterns", [])}
        return r

    def t_console(self, a):
        m = self.live()
        data = b""
        if a.get("input") is not None:
            data += a["input"].encode("latin-1")
        if a.get("input_hex") is not None:
            data += parse_hex_bytes(a["input_hex"])
        if data:
            m.console_input(data)
        since = parse_int(a["since"], "since") if a.get("since") is not None else self.console_read
        out = self.console_since(since)
        self.console_read = self.console_total()
        return {"output": out.decode("utf-8", "replace"), "from": since, "offset": self.console_total(),
                "sent": len(data)}

    def t_reload(self, a):
        if self.m is None and not self.args:
            raise ToolError("no machine is open: call `open` first")
        m = self.m
        # After a reload that failed the machine is closed: build it again
        # from reset (there is no state to carry over).
        keep = a.get("keep_state", True) and m is not None
        here = None
        if keep:
            self.snap_seq += 1
            here = os.path.join(self.dir, f"reload-{self.snap_seq}.lbs")
            m.save(here)
        if m is not None:
            self._persist_memory()
        reloaded = [p for p in [self.args.get("machine")] + list(self.args.get("plugins") or []) if p]
        if a.get("plugins") is not None:
            self.args["plugins"] = list(a["plugins"])
        old_breaks = dict(self.breaks)
        if m is not None:
            m.close()
        self.m = None
        self.generation += 1
        try:
            self._build()
        except ToolError as e:
            self.breaks = old_breaks
            raise ToolError(f"{e}. The machine is closed: fix the file and `reload` again, or `open`") from None
        note = None
        if keep:
            try:
                self.m.load(here, force=True)
            except self.lb.LadybugError as e:
                note = f"the state from before could not be put back ({e}): the machine is at reset"
            finally:
                os.unlink(here)
        r = self.info()
        r["reloaded"] = reloaded
        r["state"] = "kept" if keep and note is None else "reset"
        if note:
            r["note"] = note
        return r

    def t_scaffold(self, a):
        m = self.live()
        out = a["out"]
        rep = os.path.join(self.dir, "report.json")
        if self.args.get("report", True):
            with open(rep, "w") as f:
                json.dump(m.report(), f)
        else:
            rep = None
        machine = self.args.get("machine")
        if machine is None:
            machine = os.path.join(self.dir, "machine_json.json")
            with open(machine, "w") as f:
                f.write(self.args["machine_json"])
        return run_scaffold(self.args["image"], out, svd=a.get("svd") or self.args.get("svd"), report=rep,
                            machine=machine, force=bool(a.get("force")), library=a.get("library", True),
                            family=a.get("family"))

    def t_hle(self, a):
        self.live()
        lib = a["library"]
        if "/" in lib or lib.endswith(".lua"):
            lib = os.path.abspath(lib)
            if not os.path.exists(lib):
                raise ToolError(f"no handler library {lib!r}")
        entry = {"library": lib}
        if a.get("functions"):
            entry["functions"] = [str(f) for f in a["functions"]]
        if a.get("args"):
            entry["args"] = a["args"]
        if a.get("symbols"):
            entry["symbols"] = os.path.abspath(a["symbols"])
        old = dict(self.args)
        if self.args.get("machine_json") is not None:
            mach, base = json.loads(self.args["machine_json"]), os.getcwd()
        else:
            with open(self.args["machine"]) as f:
                mach = json.load(f)
            base = os.path.dirname(os.path.abspath(self.args["machine"]))
        absolutise_machine(mach, base)
        mach.setdefault("hle", []).append(entry)
        self.snap_seq += 1
        path = os.path.join(self.dir, f"machine-hle-{self.snap_seq}.json")
        with open(path, "w") as f:
            json.dump(mach, f, indent=1)
        self.args["machine"], self.args["machine_json"] = path, None
        try:
            r = self.t_reload({"keep_state": a.get("keep_state", True)})
        except ToolError as e:
            # Put the machine back as it was, and say why.
            self.args = old
            try:
                self.t_reload({"keep_state": False})
            except ToolError:
                pass
            raise ToolError(f"hle: {e}") from None
        r["hle"] = mach["hle"]
        r["machine_file"] = path
        return r

    def t_diff(self, a):
        self.live()
        from . import diff as D

        machine = self.args.get("machine")
        if machine is None:
            machine = os.path.join(self.dir, "machine_json.json")
            with open(machine, "w") as f:
                f.write(self.args["machine_json"])
        obj = D.diff(self.args["image"], a["reference"], machine=machine, plugins=self.args.get("plugins") or (),
                     max_insns=parse_int(a.get("max_insns", 100_000), "max_insns"),
                     window=parse_int(a.get("window", 64), "window"), last=parse_int(a.get("last", 16), "last"),
                     oracle_args=a.get("oracle_args") or "", timeout=float(a.get("timeout", 900)),
                     symbolize=self.m.symbol_at)
        if obj.get("error"):
            raise ToolError(f"diff: {obj['error']}")
        return obj

    def t_fuzz(self, a):
        """PLAN.md M28 FZ-5: `ladybug fuzz --json` (triage on) on the open
        machine's image and machine file."""
        self.live()
        from .diff import DiffError, ladybug_binary

        try:
            lb = ladybug_binary()
        except DiffError as e:
            raise ToolError(str(e)) from None
        machine = self.args.get("machine")
        if machine is None:
            machine = os.path.join(self.dir, "machine_json.json")
            with open(machine, "w") as f:
                f.write(self.args["machine_json"])
        self.fuzz_seq = getattr(self, "fuzz_seq", 0) + 1
        out = a.get("out") or os.path.join(self.dir, f"fuzz-{self.fuzz_seq}")
        corpus = a.get("corpus")
        if corpus is None:
            corpus = out + ".seeds"
            os.makedirs(corpus, exist_ok=True)
            for i, s in enumerate(a.get("seeds") or ["00"]):
                with open(os.path.join(corpus, f"seed-{i:04d}"), "wb") as f:
                    f.write(parse_hex_bytes(s))
        cmd = [lb, "fuzz", "--json", "--machine", machine, "--corpus", corpus, "--out", out,
               "--iters", str(parse_int(a.get("iters", 10_000), "iters")),
               "--max-insns", str(parse_int(a.get("max_insns", 100_000), "max_insns"))]
        for p in self.args.get("plugins") or ():
            cmd += ["--plugin", p]
        if "seed" in a:
            cmd += ["--seed", str(parse_int(a["seed"], "seed"))]
        if a.get("start"):
            cmd += ["--start", str(a["start"])]
        for flag in ("cmplog", "sanitize", "stop_on_crash"):
            if a.get(flag):
                cmd.append("--" + flag.replace("_", "-"))
        cmd.append(self.args["image"])
        limit = float(a.get("timeout", 900))
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=limit)
        except subprocess.TimeoutExpired:
            raise ToolError(f"the campaign took more than {limit:g} s (give fewer iters, or a longer timeout)") from None
        try:
            obj = json.loads(r.stdout.decode("utf-8", "replace"))
        except ValueError:
            obj = None
        if r.returncode not in (0, 1) or obj is None:
            raise ToolError(f"fuzz failed (exit {r.returncode}): {r.stderr.decode('utf-8', 'replace').strip()[-500:]}")
        return obj

    def _static_image(self, a):
        image = a.get("image") or self.args.get("image")
        if not image:
            raise ToolError("no image: give `image`, or `open` a machine first")
        return image

    def t_identify(self, a):
        cmd = ["identify", self._static_image(a), "--json"]
        for flag, v in (("--arch", a.get("arch")), ("--base", a.get("base"))):
            if v:
                cmd += [flag, str(v)]
        for s in a.get("sigs") or ():
            cmd += ["--sigs", s]
        return run_cli(cmd)

    def t_triage(self, a):
        cmd = ["triage", self._static_image(a), "--json"]
        for flag, v in (("--svd", a.get("svd") or self.args.get("svd")), ("--arch", a.get("arch")), ("--base", a.get("base"))):
            if v:
                cmd += [flag, str(v)]
        obj = run_cli(cmd)
        # An agent's context: the per-function list trimmed, the device
        # table and the totals kept; peripherals (the importers' input) out.
        lim = parse_int(a.get("functions_limit", 60), "functions_limit")
        dm = obj.get("device_map") or {}
        if isinstance(dm.get("functions"), list) and len(dm["functions"]) > lim:
            dm["functions_omitted"] = len(dm["functions"]) - lim
            dm["functions"] = dm["functions"][:lim]
        ident = obj.get("identify") or {}
        if isinstance(ident.get("functions"), list) and len(ident["functions"]) > 4 * lim:
            ident["functions_omitted"] = len(ident["functions"]) - 4 * lim
            ident["functions"] = ident["functions"][:4 * lim]
        if "peripherals" in obj:
            obj["peripherals"] = len(obj["peripherals"])
        return obj

    def t_bdiff(self, a):
        """PLAN.md M28 PK-3: `ladybug bdiff` between two versions; the
        open machine supplies the first version and the machine file by
        default."""
        from . import bdiff as BD

        old = a.get("old") or self.args.get("image")
        if not old:
            raise ToolError("no first version: give `old`, or `open` a machine first")
        machine = a.get("machine") or self.args.get("machine")
        if machine is None and self.args.get("machine_json"):
            machine = os.path.join(self.dir, "machine_json.json")
            with open(machine, "w") as f:
                f.write(self.args["machine_json"])
        if not machine:
            raise ToolError("no machine file: give `machine`, or `open` a machine first")
        if os.path.isdir(machine):
            machine = os.path.join(machine, "machine.json")
        self.bdiff_seq = getattr(self, "bdiff_seq", 0) + 1
        stem = os.path.join(self.dir, f"bdiff-{self.bdiff_seq}")
        console_in = a.get("console_in_file")
        if console_in is None and a.get("console_in") is not None:
            console_in = stem + ".console"
            with open(console_in, "wb") as f:
                f.write(str(a["console_in"]).encode("utf-8"))
        input_file = a.get("input_file")
        if input_file is None and a.get("input_hex") is not None:
            input_file = stem + ".input"
            with open(input_file, "wb") as f:
                f.write(parse_hex_bytes(a["input_hex"]))
        obj = BD.bdiff(old, a["new"], machine=machine, machine_b=a.get("machine_b"),
                       plugins=self.args.get("plugins") or (), console_in=console_in, input_file=input_file,
                       max_insns=parse_int(a.get("max_insns", 1_000_000), "max_insns"),
                       align=a.get("align") or "auto", limit=parse_int(a.get("limit", 30), "limit"),
                       timeout=float(a.get("timeout", 900)))
        if obj.get("error"):
            raise ToolError(f"bdiff: {obj['error']}")
        return obj

    def call(self, name: str, args: dict) -> dict:
        return getattr(self, "t_" + name)(args)


def absolutise_machine(m: dict, base: str):
    """A machine file's relative paths (plugins named by a path, bios,
    initrd, dtb, hle libraries and symbols) made absolute against `base`,
    so a copy works from anywhere (as `ladybug scaffold --machine` does)."""
    def fix(p):
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(base, p))
    for k in ("bios", "initrd", "dtb"):
        if isinstance(m.get(k), str):
            m[k] = fix(m[k])
    for p in m.get("peripherals", []):
        pl = p.get("plugin")
        # A bare "uart.lua" is searched for (beside the binary, then the
        # machine file): absolute only when it is the machine file's.
        if isinstance(pl, str) and ("/" in pl or (pl.endswith((".lua", ".so")) and os.path.exists(fix(pl)))):
            p["plugin"] = fix(pl)
    for h in m.get("hle", []):
        lib = h.get("library")
        if isinstance(lib, str) and ("/" in lib or lib.endswith(".lua")):
            h["library"] = fix(lib)
        if isinstance(h.get("symbols"), str):
            h["symbols"] = fix(h["symbols"])


def run_cli(args, timeout=600) -> dict:
    """`ladybug ARGS` whose stdout is one JSON object; its error as a tool error."""
    from .diff import DiffError, ladybug_binary

    try:
        lb = ladybug_binary()
    except DiffError as e:
        raise ToolError(str(e)) from None
    try:
        r = subprocess.run([lb, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ToolError(f"{args[0]} took more than {timeout} s") from None
    try:
        obj = json.loads(r.stdout.decode("utf-8", "replace"))
    except ValueError:
        obj = None
    if r.returncode != 0 or obj is None:
        why = (obj or {}).get("error") or r.stderr.decode("utf-8", "replace").strip()[-500:]
        raise ToolError(f"{args[0]} failed (exit {r.returncode}): {why}")
    return obj


def run_scaffold(image, out, *, svd=None, report=None, machine=None, force=False, library=True,
                 family=None) -> dict:
    from .diff import DiffError, ladybug_binary

    try:
        lb = ladybug_binary()
    except DiffError as e:
        raise ToolError(str(e)) from None
    cmd = [lb, "scaffold", image, "--out", out, "--json"]
    for flag, v in (("--svd", svd), ("--report", report), ("--machine", machine)):
        if v:
            cmd += [flag, v]
    if force:
        cmd.append("--force")
    if not library:
        cmd.append("--no-library")
    if family:
        cmd += ["--family", family]
    try:
        r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
    except subprocess.TimeoutExpired:
        raise ToolError("scaffold took more than 600 s") from None
    try:
        obj = json.loads(r.stdout.decode("utf-8", "replace"))
    except ValueError:
        obj = None
    if r.returncode != 0 or obj is None:
        why = (obj or {}).get("error") or r.stderr.decode("utf-8", "replace").strip()[-500:]
        raise ToolError(f"scaffold failed (exit {r.returncode}): {why}")
    return obj


# -- the protocol --------------------------------------------------------------


class Server:
    """JSON-RPC 2.0 over newline-delimited messages."""

    def __init__(self, session: Session, out):
        self.s = session
        self.out = out
        self.legacy_version: str | None = None

    def send(self, msg: dict):
        self.out.write((json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8"))
        self.out.flush()

    @staticmethod
    def error(id_, code, message, data=None):
        e = {"code": code, "message": message}
        if data is not None:
            e["data"] = data
        return {"jsonrpc": "2.0", "id": id_, "error": e}

    def server_info(self):
        try:
            v = self.s.lb.version()
        except Exception:  # noqa: BLE001
            v = "unknown"
        return {"name": "ladybug", "title": "ladybug firmware emulator", "version": v}

    def handle(self, msg) -> dict | None:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            if isinstance(msg, dict) and "method" not in msg and ("result" in msg or "error" in msg):
                return None  # a response to nothing we sent
            return self.error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
        method, id_ = msg["method"], msg.get("id")
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            return self.error(id_, -32602, "params must be an object")
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        modern = META_VERSION in meta
        if modern and meta[META_VERSION] not in SUPPORTED:
            return None if id_ is None else self.error(id_, -32022, "Unsupported protocol version",
                                                       {"supported": SUPPORTED, "requested": meta[META_VERSION]})
        if id_ is None:
            return None  # notifications: initialized, cancelled, ...
        try:
            result = self.dispatch(method, params, modern)
        except _RpcError as e:
            return self.error(id_, e.code, e.message, e.data)
        if modern:
            result = {"resultType": "complete", **result}
        return {"jsonrpc": "2.0", "id": id_, "result": result}

    def dispatch(self, method, params, modern):
        if method == "initialize":
            want = params.get("protocolVersion")
            self.legacy_version = want if want in LEGACY_VERSIONS else LEGACY_VERSIONS[0]
            return {"protocolVersion": self.legacy_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": self.server_info(), "instructions": INSTRUCTIONS}
        if method == "server/discover":
            return {"supportedVersions": SUPPORTED, "capabilities": {"tools": {}},
                    "_meta": {"io.modelcontextprotocol/serverInfo": self.server_info()},
                    "instructions": INSTRUCTIONS}
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            name = params.get("name")
            if name not in TOOL_NAMES:
                raise _RpcError(-32602, f"Unknown tool: {name}")
            args = params.get("arguments") or {}
            if not isinstance(args, dict):
                raise _RpcError(-32602, "arguments must be an object")
            return self.call_tool(name, args)
        if method in ("resources/list", "prompts/list"):
            return {method.split("/")[0]: []}
        raise _RpcError(-32601, f"Method not found: {method}")

    def call_tool(self, name, args) -> dict:
        try:
            obj = self.s.call(name, args)
        except ToolError as e:
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        except Exception as e:  # noqa: BLE001 - never take the server down
            tb = traceback.format_exc(limit=3)
            print(tb, file=sys.stderr)
            return {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True}
        return {"content": [{"type": "text", "text": json.dumps(obj)}], "structuredContent": obj, "isError": False}

    def serve(self, inp):
        for raw in inp:
            line = raw.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError as e:
                self.send(self.error(None, -32700, f"Parse error: {e}"))
                continue
            if isinstance(msg, list):  # a batch (2025-03-26)
                replies = [r for r in (self.handle(x) for x in msg) if r is not None]
                if replies:
                    self.out.write((json.dumps(replies, separators=(",", ":")) + "\n").encode())
                    self.out.flush()
                continue
            reply = self.handle(msg)
            if reply is not None:
                self.send(reply)


class _RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="ladybug mcp", description="An MCP server on stdio for one ladybug machine "
                                 "(docs/mcp.md). Speaks MCP 2026-07-28 and the 2025-11-25..2024-11-05 revisions.")
    ap.add_argument("--machine", "-M", help="open this machine file at start (with --image)")
    ap.add_argument("--image", help="the image for --machine")
    ap.add_argument("--plugin", action="append", default=[])
    ap.add_argument("--svd")
    ap.add_argument("--workdir", help="where the session keeps its files (default: a temporary directory)")
    a = ap.parse_args(argv)
    # The protocol's own stdout; fd 1 goes to stderr, so a stray write by
    # the emulator or a plugin cannot corrupt the stream.
    proto = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    session = Session(a.workdir)
    try:
        if a.machine and a.image:
            try:
                session.t_open({"machine": a.machine, "image": a.image, "plugins": a.plugin, "svd": a.svd})
            except ToolError as e:
                print(f"ladybug mcp: {e}", file=sys.stderr)
        Server(session, proto).serve(sys.stdin.buffer)
    except KeyboardInterrupt:
        pass
    finally:
        session.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())
