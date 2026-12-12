"""`ladybug mcp`: an MCP server on stdio (PLAN.md M27 AG-4, docs/mcp.md).

Machines driven through the bindings (the C API) -- one opened by `open`,
others by `machines`, and forks of either (M28 AG-8: `fork`, `compare`,
`keep`; a fork is a child process, a copy-on-write image of the machine):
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
QEMU executes. One machine per session, plus forks: `fork` copies a machine
N ways (copy-on-write, in parallel processes) to try candidate models,
`compare` runs them to a goal and ranks them, `keep` keeps the best; every
tool takes `target` to pick one. `dataflow` says where an input reaches and
what decides a branch; `reverse` goes back in time (who last wrote a byte,
a register N instructions ago). The rehosting loop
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


def _json_type(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "boolean"
    if isinstance(v, int):
        return "integer"
    if isinstance(v, float):
        return "number"
    if isinstance(v, str):
        return "string"
    if isinstance(v, list):
        return "array"
    if isinstance(v, dict):
        return "object"
    return type(v).__name__


def _type_ok(want, v) -> bool:
    got = _json_type(v)
    if want == "number":
        return got in ("integer", "number")
    return got == want


def check_args(schema: dict, v, where: str = "") -> str | None:
    """`v` against the part of JSON Schema the tools' inputSchemas use
    (type, enum, properties, required, additionalProperties, items): the
    first problem, or None. Bounds (minimum, ...) are left to the tools,
    whose messages say more (PLAN.md M32 BUG-4)."""
    what = where or "arguments"
    want = schema.get("type")
    if want and not _type_ok(want, v):
        return f"{what}: expected {want}, got {_json_type(v)}"
    if "enum" in schema and v not in schema["enum"]:
        return f"{what}: {v!r} is not one of {', '.join(map(str, schema['enum']))}"
    if isinstance(v, dict):
        props = schema.get("properties") or {}
        for k in schema.get("required") or ():
            if k not in v:
                return f"{(where + '.') if where else ''}{k} is required"
        extra = schema.get("additionalProperties", True)
        for k, x in v.items():
            sub = f"{where}.{k}" if where else k
            if k in props:
                p = check_args(props[k], x, sub)
            elif extra is False:
                p = f"{sub}: no such argument (have: {', '.join(props)})"
            elif isinstance(extra, dict):
                p = check_args(extra, x, sub)
            else:
                p = None
            if p:
                return p
    if isinstance(v, list) and isinstance(schema.get("items"), dict):
        for i, x in enumerate(v):
            p = check_args(schema["items"], x, f"{what}[{i}]")
            if p:
                return p
    return None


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
           "input_hex": {"type": "string", "description": 'The fuzz input stream (what unmapped reads return under "unmapped": "fuzz"; `solve`\'s seed), hex.'},
           "input_file": {"type": "string", "description": "... or a file of it."},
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
          "text or binary trace); or hw:FILE, device accesses recorded on real hardware (docs/hw-trace.md: "
          "`hwtrace` imports one), compared per register and per bus transaction (ladybug.hw-diff/1: the first "
          "read-value, write-value or path divergence; strict=true also counts a poll that saw other values).",
          {"reference": {"type": "string"}, "max_insns": {"type": "integer", "minimum": 1},
           "window": {"type": "integer", "minimum": 0}, "last": {"type": "integer", "minimum": 0},
           "oracle_args": {"type": "string"}, "timeout": {"type": "number"}, "strict": {"type": "boolean"}},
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
    # PLAN.md M28 IO-4: recorded hardware.
    _tool("hwtrace", "Import or summarise a hardware recording",
          "Device accesses the user recorded on real hardware (docs/hw-trace.md; ladybug never drives "
          "hardware). action=import converts `input` (format: csv, openocd, gdb, itm, saleae-i2c, saleae-spi) "
          "to a ladybug.hw-trace/1 file at `output` (itm: `dwt` maps comparator numbers to the addresses they "
          "watched, {\"0\": \"0x40011004\"}); action=info summarises `input` (ladybug.hw-trace-info/1: the "
          "registers, windows, the busiest, I2C addresses). Then `diff` with reference hw:FILE, or the replay "
          "model (plugins/lib/replay.lua) answers a device from it.",
          {"action": {"type": "string", "enum": ["import", "info"]}, "input": {"type": "string"},
           "format": {"type": "string"}, "output": {"type": "string"}, "device": {"type": "string"},
           "dwt": {"type": "object"}},
          required=["action", "input"]),
    # PLAN.md M31 RE-2: a draft model from a recording.
    _tool("model_from_log", "Draft a device model from a recording",
          "`ladybug model --from-log` (ladybug.model-draft/1, docs/hw-trace.md): from a ladybug.hw-trace/1 "
          "recording (`emu --mmio-log`, or hwtrace import of a debugger log or ITM capture), draft a Lua model "
          "of each device window -- per register the bits a read echoes from the last write, fixed bits, a "
          "counter, status bits that follow an event (v0 for K reads after it, then v1), a console register, "
          "and the recording replayed only for the bits no rule explains; the interrupt from the recording's "
          "exception records (raised after a trigger access, periodically, or at the recorded instants). "
          "`machine` (default: the open machine's) names the windows and registers; `window` "
          "([NAME=]LO+LEN, repeatable) picks devices. load=true puts the draft in place of the window's "
          "peripheral in the open machine and reloads it (fresh state); check=true runs the open machine's "
          "image on the drafted machine against the recording (the first divergence, and the polls the draft "
          "leaves stuck: what to edit). Each register's `rule` says what it does in words; edit the Lua's "
          "REGS table to change it.",
          {"recording": {"type": "string"}, "output": {"type": "string", "description": "The draft's Lua file."},
           "machine": {"type": "string"}, "window": {"type": "array", "items": {"type": "string"}},
           "name": {"type": "string"}, "load": {"type": "boolean"}, "check": {"type": "boolean"},
           "max_insns": {"type": "integer", "minimum": 1}},
          required=["recording"]),
    # PLAN.md M28 IO-3: a USB device controller over USB/IP.
    _tool("usb", "Enumerate the firmware's USB device",
          "Run the open machine's image with its USB device controller (a peripheral with a \"usb\" port, or "
          "the library's stm32_otg.lua) exported over USB/IP, and enumerate it as a host does (docs/devices.md): "
          "devlist (what OP_REQ_DEVLIST says), enumeration (each control transfer and its status, the device "
          "descriptor, the configuration's interfaces and endpoints, the strings, SET_CONFIGURATION, a request "
          "the device should STALL), with cdc=true a CDC-ACM session (line coding, echoes of `messages` through "
          "the bulk endpoints, an unlinked IN), then the run's emu --json usb, stop and console. `record` writes "
          "the session's URBs as a fuzz seed for \"usb\": {\"fuzz\": true}.",
          {"peripheral": {"type": "string", "description": "The controller's peripheral name (default: found)."},
           "cdc": {"type": "boolean"},
           "messages": {"type": "array", "items": {"type": "string"}, "description": "Texts to echo (cdc)."},
           "record": {"type": "string", "description": "Write the session as a fuzz seed here."},
           "timeout": {"type": "number", "description": "Seconds per USB/IP request (default 60)."}}),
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
    # M28 AN-1: data-flow queries over the taint tracker's labels.
    _tool("dataflow", "Data-flow query",
          "Where does an input reach, and what decides a branch: run (as `run`, with its arguments) while "
          "tracking taint from `sources` -- console (the bytes the UART hands the firmware, a label per byte), "
          "fuzz (the fuzz input), devices (every device register read), mmio:ADDR[+LEN] (those registers), "
          "mem:ADDR+LEN[:bytes] (memory as it is now; :bytes for a label per byte); default console, fuzz, "
          "devices. Returns the run's stop and a ladybug.dataflow/1 report: `decisions` (every condition a source "
          "reached: pc, symbol, executions, which sources, the last compared values), `branches` (for each address "
          "in `branches`: what decides it, or that no source does), `pointers` (loads/stores through "
          "input-derived addresses), `jumps` (input-steered pc), `device_writes` (input reaching a device), "
          "`memory` (where the input landed), `registers` (tainted at the end). Snapshot first to ask again from "
          "the same place: the run moves the machine on. Runs about 5-10x slower while tracking.",
          {"sources": {"type": "array", "items": {"type": "string"}},
           "branches": {"type": "array", "items": ADDR},
           "max_insns": {"type": "integer", "minimum": 1},
           "until_pc": ADDR,
           "until_output": {"type": "string"},
           "console_in": {"type": "string", "description": "Bytes to give the UART before running."},
           "limit": {"type": "integer", "minimum": 1, "description": "At most this many decisions, pointers, ... (default 50 each)."}}),
    # M33 FT-13: concolic queries over the symbolic tracker.
    _tool("solve", "Solve for an input",
          "Which input takes a branch the other way, or reaches an address -- where comparing the input with a "
          "constant does not (a checksum, arithmetic on the input). From where the machine is, run with "
          "`sources` symbolic (fuzz: the fuzz input the machine was opened with; fuzz:STREAM: a typed input's "
          "named stream; console; mem:ADDR+LEN; default fuzz), then either `flip` (\"ADDR\" or \"ADDR#N\": the N-th run of the conditional branch at ADDR "
          "taken the other way) or `reach` (an address: a generational search, every branch of each run "
          "flipped and each answer run, until one reaches it). Every answer is checked by ladybug's own "
          "evaluator and replayed from the same start. Returns a ladybug.solve/1 report: `queries` (each "
          "branch flipped: sat/unsat/no-solver/..., the input bytes changed, the replay's verdict, the answer's "
          "input file) and for `reach` a `search` (reached, by which query, the reaching input file, runs and "
          "flips by outcome). `sound` is false (and a `warning` names the queries) when an answer cannot be "
          "trusted -- the solver's answer failed ladybug's own check, or an answer's replay did not take its "
          "branch the other way: a bug, whatever else was found. The machine moves on: it is left where the "
          "last run stopped -- at the target "
          "when reached, with the reaching input as its fuzz input. Snapshot first to ask again from the same "
          "place. With `mmio` the unmodelled peripheral reads (status polls, replies compared with constants) "
          "are modelled first from what the code after each read tests (`solve.mmio`: the models, which are "
          "waits); the models are the query's and are gone after it. Runs in the exact interpreter, several "
          "times slower than `run`.",
          {"sources": {"type": "array", "items": {"type": "string"}},
           "mmio": {"type": "boolean", "description": "Model the unmodelled peripheral reads first (needs "
                                                      '"unmapped": "fuzz").'},
           "flip": {"type": "string", "description": 'A branch: "0x8000400", "check+0x1c#3" (its 3rd run).'},
           "reach": ADDR,
           "max_insns": {"type": "integer", "minimum": 1, "description": "Per run (default 1000000)."},
           "timeout_ms": {"type": "integer", "minimum": 1, "description": "Per query (default 10000)."},
           "max_queries": {"type": "integer", "minimum": 1, "description": "A target search's queries (default 1000)."},
           "loop_bound": {"type": "integer", "minimum": 1, "description": "A branch's runs past this are not flipped (default 8)."},
           "solver": {"type": "string", "description": 'An SMT-LIB2 solver command, or "none" for the in-tree '
                                                      'enumeration (up to 16 bits); default z3 on the PATH.'}}),
    # M28 AN-2: reverse execution over the C API's timeline.
    _tool("reverse", "Reverse execution",
          "Go back in time (M12.SI's reverse execution, docs/mcp.md). `start` keeps a timeline from now on "
          "(keyframes every `keyframe_every` instructions, default 1,000,000, and a log of every store; runs get "
          "slower). Then: `last_write` -- when was [address, address+size) last written, by which instruction "
          "(`count` writes, newest first; goto=true puts the machine just after the newest); `registers` -- the "
          "registers (all, or `names`) `ago` instructions ago or `at` instruction N, the machine left where it "
          "is; `memory` -- `size` bytes at `address` `ago`/`at` the same way; `last_change` -- the last "
          "instruction that changed `register` (at most `max_back` instructions back, default 10,000,000); "
          "`goto` -- put the machine at instruction `at` (or `ago` back) and leave it there; `status`; `stop`. "
          "Instruction N is the state after N instructions retired (`retired` in every result). Editing "
          "registers, memory or console input drops the timeline's future; a snapshot restore, reset or reload "
          "starts it again from there.",
          {"action": {"type": "string", "enum": ["start", "status", "stop", "last_write", "registers", "memory",
                                                 "last_change", "goto"]},
           "keyframe_every": {"type": "integer", "minimum": 1},
           "address": ADDR, "size": {"type": "integer", "minimum": 1, "maximum": 65536},
           "count": {"type": "integer", "minimum": 1, "maximum": 4096},
           "names": {"type": "array", "items": {"type": "string"}},
           "register": {"type": "string"},
           "ago": {"type": "integer", "minimum": 0}, "at": {"type": "integer", "minimum": 0},
           "max_back": {"type": "integer", "minimum": 1},
           "goto": {"type": "boolean"}},
          required=["action"]),
    # M33 FT-12 stage 2: linked sets, `ladybug link` driven through LBLINK snapshots.
    _tool("link", "Linked machines",
          "Several machines on one clock, joined by UART, Ethernet and CAN links (docs/link.md) -- and scripted "
          "peers, Lua in place of a machine. A set is apart from the machine `open` made. action: `open` -- "
          "`file` (a link file) or `members` ({name: {machine, image, hz} | {script, model, args}}) and `links` "
          "([{kind: uart|ethernet|can, ends: [\"a:uart1\", \"b:uart1\"], baud|rate|bitrate, pcap}]) with `stop` "
          "(any, all, a member) and `quantum`; builds the set at power-on, named `set` (default \"set\"). `run` -- "
          "`for_ns` more set time, or to `until_ns`, or (neither) until the stop rule; returns set time, why it "
          "ended, and per member its stop, clock and the console since the last run (a peer's log). `log` -- the "
          "ends and their link logs, or with `end` (\"b:uart1\") that end's arrivals decoded (`from`, `limit`), "
          "and the links' pcap paths. `snapshot` -- `snapshot`: save (as `name`; `file` copies the LBLINK out), "
          "restore, list, delete: the whole set, every member and what is in flight. `status`, `list`, `close`. "
          "Deterministic: the same calls give the same bytes, and a set restored runs on as it would have.",
          {"action": {"type": "string", "enum": ["open", "run", "log", "snapshot", "status", "list", "close"]},
           "set": {"type": "string", "description": "Which set (default: the only one open; \"set\" on open)."},
           "file": {"type": "string"}, "members": {"type": "object"},
           "links": {"type": "array", "items": {"type": "object"}},
           "stop": {"type": "string"}, "quantum": {"description": "The slice in ns, or \"auto\" (the least latency of the links)."},
           "for_ns": {"type": "integer", "minimum": 0}, "until_ns": {"type": "integer", "minimum": 0},
           "timeout": {"type": "number", "description": "Host seconds a call may take (default 120)."},
           "end": {"type": "string"}, "from": {"type": "integer", "minimum": 0},
           "limit": {"type": "integer", "minimum": 1, "maximum": 10000},
           "snapshot": {"type": "string", "enum": ["save", "restore", "list", "delete"]},
           "name": {"type": "string"}},
          required=["action"]),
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
        self.timeline_every: int | None = None
        self.own_dir = workdir is None
        self.dir = workdir or tempfile.mkdtemp(prefix="ladybug-mcp-")
        self.linksets: LinkSets | None = None

    def cleanup(self):
        if self.m is not None:
            try:
                self.m.close()
            except Exception:  # noqa: BLE001
                pass
            self.m = None
        if self.linksets is not None:
            self.linksets.cleanup()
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
            if a.get("input_hex") is not None:
                kw["input"] = bytes.fromhex(a["input_hex"])
            elif a.get("input_file"):
                kw["input"] = open(a["input_file"], "rb").read()
        except (ValueError, OSError) as e:
            raise ToolError(f"input: {e}") from None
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
            if self.timeline_every:
                m.timeline_enable(self.timeline_every)
            old = self.watches
            self.watches = {}
            for w in old.values():
                wid = m.add_watchpoint(w["addr"], w["size"], reads=w["reads"], writes=w["writes"])
                self.watches[wid] = dict(w, id=wid)
        except Exception:
            m.close()
            raise
        self.m = m

    @staticmethod
    def _names_native_plugin(args) -> bool:
        """Whether `args` load a shared-object plugin, from the plugin list
        or the machine's peripherals."""
        native = (".so", ".dylib", ".dll")
        if any(str(p).endswith(native) for p in args.get("plugins") or ()):
            return True
        mach = Session._machine_of(args)
        try:
            return any(isinstance(p, dict) and str(p.get("plugin", "")).endswith(native)
                       for p in mach.get("peripherals") or ())
        except (AttributeError, TypeError):
            return False

    @staticmethod
    def _machine_of(args):
        """The machine file `args` name, parsed, or None."""
        try:
            if args.get("machine_json") is not None:
                return json.loads(args["machine_json"])
            if args.get("machine"):
                with open(args["machine"]) as f:
                    return json.load(f)
        except (OSError, ValueError, TypeError):
            pass
        return None

    @staticmethod
    def _holds_host_port(args) -> bool:
        """Whether the machine `args` build binds or connects something on
        the host that a second machine of the same file cannot share while
        the first is open: a USB/IP server (`"usbip"`: a TCP port, an
        abstract name, or a socket path the first would unlink on close),
        a packet port's `"socket"` or `"tap"`."""
        def walk(v):
            if isinstance(v, dict):
                net = v.get("net")
                if "usbip" in v or isinstance(net, dict) and ("socket" in net or "tap" in net):
                    return True
                return any(walk(x) for x in v.values())
            if isinstance(v, list):
                return any(walk(x) for x in v)
            return False
        return walk(Session._machine_of(args))

    def _replace(self, args: dict, *, fresh: bool):
        """Build a machine from `args` and put it in place of the open one,
        which is closed only once the new one stands: a file that does not
        load leaves the session as it was (PLAN.md M32 BUG-4). `fresh`
        drops the breakpoints, watchpoints and timeline (open); otherwise
        they carry over (reload). A shared-object plugin is the exception:
        dlopen hands back the copy already loaded, so an edited .so is read
        anew only once the old machine has let it go -- with one in play
        the old machine is closed first, and a failure leaves none open
        (`self.m` None). So is a machine holding a host port (a USB/IP
        server, a packet socket or TAP): two cannot bind one address, and
        the old one's close would unlink the new one's socket path."""
        old_m = self.m
        saved = (self.args, self.breaks, self.watches, self.timeline_every)
        self.args = args
        if fresh:
            self.breaks, self.watches, self.timeline_every = {}, {}, None
        if old_m is not None and (self._names_native_plugin(args) or self._holds_host_port(saved[0] or {})
                                  or self._holds_host_port(args)):
            self.m = None
            old_m.close()
            old_m = None
        try:
            self._build()
        except BaseException:
            # _build rebinds self.watches; the saved dict is the old one's.
            self.args, self.breaks, self.watches, self.timeline_every = saved
            self.m = old_m
            raise
        if old_m is not None:
            old_m.close()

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
        args = {"image": image, "machine": machine, "machine_json": mjson,
                "plugins": list(a.get("plugins") or []), "plugin_dirs": list(a.get("plugin_dirs") or []),
                "svd": a.get("svd"), "report": a.get("report", True), "console_in": a.get("console_in"),
                "input_hex": a.get("input_hex"), "input_file": a.get("input_file")}
        # The new machine is built before the open one is closed: one that
        # does not load leaves the session as it was (PLAN.md M32 BUG-4).
        self._replace(args, fresh=True)
        self.console.clear()
        self.console_base = self.console_read = 0
        self.log.clear()
        self.log_total = 0
        self.snaps.clear()
        self.generation = 0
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
        if m is not None:
            # Saved before anything moves the machine (_persist_memory goes
            # to each in-memory snapshot): for the new machine, and to put
            # the old one back if the new one does not load.
            self.snap_seq += 1
            here = os.path.join(self.dir, f"reload-{self.snap_seq}.lbs")
            m.save(here)
            self._persist_memory()
        reloaded = [p for p in [self.args.get("machine")] + list(self.args.get("plugins") or []) if p]
        args = dict(self.args)
        if a.get("plugins") is not None:
            args["plugins"] = list(a["plugins"])
        try:
            try:
                self._replace(args, fresh=False)
            except ToolError as e:
                if self.m is None:
                    raise ToolError(f"{e}. The machine is closed: fix the file and `reload` again, "
                                    "or `open`") from None
                try:
                    self.m.load(here, force=True)
                except self.lb.LadybugError:
                    pass
                raise ToolError(f"{e}. The machine is as it was: fix the file and `reload` again") from None
            self.generation += 1
            note = None
            if keep:
                try:
                    self.m.load(here, force=True)
                except self.lb.LadybugError as e:
                    note = f"the state from before could not be put back ({e}): the machine is at reset"
        finally:
            if here and os.path.exists(here):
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
            # The reload built before it closed, so the machine is as it
            # was; only with a shared-object plugin (closed first) is there
            # none, and then it is built again from the files before.
            self.args = old
            if self.m is None:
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
        if a["reference"].startswith("hw:"):
            from . import hwtrace
            try:
                obj = hwtrace.diff_reference(self.args["image"], a["reference"][3:], machine=machine,
                                             lb=D.ladybug_binary(), plugins=self.args.get("plugins") or (),
                                             max_insns=parse_int(a.get("max_insns", 100_000), "max_insns"),
                                             timeout=float(a.get("timeout", 900)), strict=bool(a.get("strict")))
            except (hwtrace.TraceError, D.DiffError, OSError) as e:
                raise ToolError(f"diff: {e}") from None
            if obj.get("error"):
                raise ToolError(f"diff: {obj['error']}")
            return obj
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

    # -- data-flow queries (M28 AN-1) --

    def t_dataflow(self, a):
        m = self.live()
        branches = [self._code_addr(b) for b in (a.get("branches") or [])]
        try:
            m.dataflow_begin(a.get("sources") or (), branches)
        except self.lb.LadybugError as e:
            raise ToolError(str(e)) from None
        try:
            run_args = {k: a[k] for k in ("max_insns", "until_pc", "until_output", "console_in") if k in a}
            r = self.t_run(run_args)
            flow = m.dataflow()
        finally:
            m.dataflow_end()
        limit = parse_int(a.get("limit", 50), "limit")
        for k in ("decisions", "pointers", "jumps", "device_writes", "memory", "labels"):
            if len(flow.get(k, [])) > limit:
                flow[k + "_dropped"] = len(flow[k]) - limit
                flow[k] = flow[k][:limit]
        return {"stop": r.get("stop"), "retired": m.retired, "console": r.get("console", ""), "dataflow": flow}

    # -- concolic queries (M33 FT-13) --

    def t_solve(self, a):
        m = self.live()
        if (a.get("flip") is None) == (a.get("reach") is None):
            raise ToolError("one of flip (\"ADDR\" or \"ADDR#N\") and reach (an address)")
        kw = {}
        if a.get("flip") is not None:
            text = str(a["flip"]).strip()
            where, _, occ = text.rpartition("#") if "#" in text else (text, "", "")
            pc = self._code_addr(where)
            kw["flip"] = f"0x{pc:x}" + (f"#{parse_int(occ, 'flip occurrence')}" if occ else "")
        else:
            kw["target"] = self._code_addr(a["reach"])
        for k in ("timeout_ms", "max_queries", "loop_bound"):
            if a.get(k) is not None:
                kw[k] = parse_int(a[k], k)
        if a.get("solver"):
            kw["solver"] = str(a["solver"])
        if a.get("mmio") is not None:
            if not isinstance(a["mmio"], bool):
                raise ToolError("mmio: true or false")
            kw["mmio"] = a["mmio"]
        self.solves = getattr(self, "solves", 0) + 1
        d = os.path.join(self.dir, f"solve-{self.solves}")
        try:
            rep = m.solve(d, sources=a.get("sources") or (), max_insns=parse_int(a.get("max_insns", 1_000_000),
                                                                                  "max_insns"), **kw)
        except self.lb.LadybugError as e:
            raise ToolError(str(e)) from None
        rep["path"]["listed"] = rep["path"]["listed"][:50]
        out = {"retired": m.retired, **self.where(m.pc), "sound": rep["sound"], "solve": rep}
        if not rep["sound"]:
            qs = rep["queries"]
            out["warning"] = ("answers that cannot be trusted (a bug, the solver's or ladybug's): " + "; ".join(
                f"query {i} at {qs[i]['pc']}#{qs[i]['occurrence']}: "
                + (f"failed ({qs[i]['message']})" if qs[i]["result"] == "failed"
                   else "its answer's replay did not take the branch the other way") for i in rep["unsound"]))
        return out

    def _code_addr(self, v) -> int:
        """An address of code: on the M profile a Thumb symbol's bit 0 dropped."""
        addr = self.addr(v)
        if not isinstance(v, int) and not str(v).strip().lower().startswith("0x") and not str(v).strip().isdigit():
            try:
                if self.m.stop_json().get("arch") == "arm-m":
                    addr &= ~1
            except Exception:  # noqa: BLE001
                pass
        return addr

    # -- reverse execution (M28 AN-2) --

    def _when(self, a, m) -> int:
        now = m.retired
        if a.get("at") is not None:
            return parse_int(a["at"], "at")
        if a.get("ago") is not None:
            ago = parse_int(a["ago"], "ago")
            if ago > now:
                raise ToolError(f"ago: only {now} instructions have run")
            return now - ago
        raise ToolError("give `at` (an instruction count) or `ago` (instructions back)")

    def _seek(self, m, n: int):
        try:
            m.seek(n)
        except self.lb.LadybugError as e:
            raise ToolError(str(e)) from None

    def _regs(self, m, names) -> dict:
        out = {}
        for n in names or m.regs.names():
            try:
                out[n] = f"0x{m.regs[n]:08x}"
            except KeyError as e:
                if names:
                    raise ToolError(str(e).strip('"')) from None
        return out

    def t_reverse(self, a):
        m = self.live()
        act = a.get("action")
        if act == "start":
            every = parse_int(a.get("keyframe_every", 1_000_000), "keyframe_every")
            m.timeline_enable(every)
            self.timeline_every = every
            return m.timeline()
        if act == "stop":
            m.timeline_disable()
            self.timeline_every = None
            return {"stopped": True, "retired": m.retired}
        if not self.timeline_every:
            raise ToolError("no timeline: `reverse {action: \"start\"}` first, then run (it answers about what "
                            "ran since)")
        if act == "status":
            return m.timeline()
        if act == "last_write":
            if a.get("address") is None:
                raise ToolError("last_write needs `address` (and `size`, default 1)")
            addr = self.addr(a["address"])
            size = parse_int(a.get("size", 1), "size")
            r = m.last_write(addr, size, parse_int(a.get("count", 1), "count"))
            if a.get("goto") and r["writes"]:
                self._seek(m, r["writes"][0]["at"])
                r["moved_to"] = {"retired": m.retired, **self.where(m.pc)}
            if not r["writes"]:
                r["note"] = (f"not written since the timeline started (instruction {r['timeline_start']})"
                             + ("" if r["complete"] else "; the store log is full, so older writes were dropped"))
            return r
        if act in ("registers", "memory"):
            now = m.retired
            n = self._when(a, m)
            self._seek(m, n)
            try:
                r = {"at": m.retired, "now": now, **self.where(m.pc)}
                if act == "registers":
                    r["registers"] = self._regs(m, a.get("names"))
                else:
                    if a.get("address") is None:
                        raise ToolError("memory needs `address` and `size`")
                    addr = self.addr(a["address"])
                    size = parse_int(a.get("size", 4), "size")
                    try:
                        data = m.read(addr, size)
                    except self.lb.LadybugError as e:
                        raise ToolError(str(e)) from None
                    r.update(address=f"0x{addr:08x}", size=size, hex=data.hex())
                    if size % 4 == 0 and size <= 1024:
                        r["words"] = [f"0x{int.from_bytes(data[i:i + 4], 'little'):08x}" for i in range(0, size, 4)]
            finally:
                self._seek(m, now)
            return r
        if act == "last_change":
            reg = a.get("register")
            if not reg:
                raise ToolError("last_change needs `register`")
            try:
                return m.last_change(reg, parse_int(a.get("max_back", 0), "max_back"))
            except self.lb.LadybugError as e:
                raise ToolError(str(e)) from None
        if act == "goto":
            self._seek(m, self._when(a, m))
            return {"retired": m.retired, **self.where(m.pc), "timeline": m.timeline()}
        raise ToolError("action: start, status, stop, last_write, registers, memory, last_change or goto")

    def t_hwtrace(self, a):
        from . import hwtrace
        try:
            if a["action"] == "import":
                if not a.get("format") or not a.get("output"):
                    raise ToolError("hwtrace import: give format and output")
                kw = {}
                if a["format"] == "itm":
                    kw["dwt"] = {int(k): hwtrace.num(v) for k, v in (a.get("dwt") or {}).items()}
                recs = hwtrace.import_file(a["format"], a["input"], **kw)
                header = {"source": a["format"], "input": os.path.basename(a["input"])}
                if a["format"] == "itm":
                    header["scope"] = "addresses"
                if a.get("device"):
                    header["device"] = a["device"]
                with open(a["output"], "w") as f:
                    hwtrace.dump(header, recs, f)
                return {"schema": "ladybug.hw-trace-import/1", "output": a["output"], "records": len(recs)}
            header, recs = hwtrace.load(a["input"], exc=True)
            return hwtrace.info(header, recs)
        except (hwtrace.TraceError, OSError, KeyError, ValueError) as e:
            raise ToolError(f"hwtrace: {e}") from None

    def t_model_from_log(self, a):
        """PLAN.md M31 RE-2: draft a model from a recording; optionally
        load it into the open machine, or check it against the recording."""
        from . import hwtrace, modelgen
        machine = a.get("machine") or self.args.get("machine")
        if machine is None and self.args.get("machine_json"):
            machine = os.path.join(self.dir, "machine_json.json")
            with open(machine, "w") as f:
                f.write(self.args["machine_json"])
        if (a.get("load") or a.get("check")) and not machine:
            raise ToolError("model_from_log: load and check need a machine: `open` one or give `machine`")
        self.draft_seq = getattr(self, "draft_seq", 0) + 1
        out = a.get("output") or os.path.join(self.dir, f"draft-{self.draft_seq}.lua")
        mout = os.path.join(self.dir, f"machine-draft-{self.draft_seq}.json") if (a.get("load") or a.get("check")) \
            else None
        image = self.args.get("image")
        if a.get("check") and not image:
            raise ToolError("model_from_log: check runs the open machine's image: `open` one first")
        try:
            obj = modelgen.draft(a["recording"], output=out, machine=machine, window=a.get("window") or (),
                                 name=a.get("name"), machine_out=mout,
                                 check_image=image if a.get("check") else None,
                                 max_insns=int(a.get("max_insns") or 30_000_000))
        except (modelgen.DraftError, hwtrace.TraceError, OSError, ValueError, KeyError) as e:
            raise ToolError(f"model_from_log: {e}") from None
        if a.get("load"):
            self.live()
            old = dict(self.args)
            self.args["machine"], self.args["machine_json"] = mout, None
            try:
                obj["reload"] = self.t_reload({"keep_state": False})
            except ToolError as e:
                self.args = old
                try:
                    self.t_reload({"keep_state": False})
                except ToolError:
                    pass
                raise ToolError(f"model_from_log: the drafted machine did not load: {e}") from None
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

    def t_usb(self, a):
        """PLAN.md M28 IO-3: the open machine's USB device over USB/IP."""
        from . import usbip as U
        from .diff import DiffError, ladybug_binary

        image = self.args.get("image")
        machine = self.args.get("machine")
        if machine is None and self.args.get("machine_json"):
            machine = os.path.join(self.dir, "machine_json.json")
            with open(machine, "w") as f:
                f.write(self.args["machine_json"])
        if not image or not machine:
            raise ToolError("`open` a machine (an image and a machine file) first")
        if os.path.isdir(machine):
            machine = os.path.join(machine, "machine.json")
        try:
            lb = ladybug_binary()
        except DiffError as e:
            raise ToolError(str(e)) from None
        msgs = [m.encode("utf-8") for m in a.get("messages") or []] or None
        obj = U.session(lb, image, machine, peripheral=a.get("peripheral"), cdc=bool(a.get("cdc")),
                        messages=msgs, record=a.get("record"), timeout=float(a.get("timeout", 60)),
                        workdir=self.dir, plugins=self.args.get("plugins") or ())
        if obj.get("error") and not obj.get("devlist"):
            raise ToolError(f"usb: {obj['error']}")
        obj["schema"] = "ladybug.usb-session/1"
        return obj

    def t_link(self, a):
        """PLAN.md M33 FT-12: linked sets (`LinkSets`); no machine of
        this session's is touched."""
        if self.linksets is None:
            self.linksets = LinkSets(self.dir)
        return self.linksets.call(a)

    def call(self, name: str, args: dict) -> dict:
        return getattr(self, "t_" + name)(args)


# -- linked sets ---------------------------------------------------------------

LINK_SET_SCHEMA = "ladybug.link-set/1"


class LinkSets:
    """The `link` tool (PLAN.md M33 FT-12 stage 2, docs/mcp.md): linked
    sets of machines (docs/link.md), each `ladybug link`'s process driven
    through snapshots -- a run restores the set's last state (an LBLINK
    file), runs, and saves where it ends. A run resumed from a snapshot is
    the uncut run (the `link-snap` gate check), so the pieces are one run."""

    def __init__(self, root: str):
        self.root = root
        self.sets: dict[str, dict] = {}
        self.seq = 0

    def cleanup(self):
        for s in self.sets.values():
            shutil.rmtree(s["dir"], ignore_errors=True)
        self.sets.clear()

    def call(self, a: dict) -> dict:
        action = a.get("action") or "status"
        if action == "open":
            return self.open(a)
        if action == "list":
            return {"sets": [self.info(s) for s in self.sets.values()]}
        name = a.get("set") or (next(iter(self.sets)) if len(self.sets) == 1 else None)
        if name is None:
            raise ToolError("no linked set is open: `link` with action open first" if not self.sets else
                            f"which set? give `set`: {', '.join(self.sets)}")
        s = self.sets.get(name)
        if s is None:
            raise ToolError(f"no linked set {name!r}; have: {', '.join(self.sets) or 'none'}")
        if action == "close":
            shutil.rmtree(s["dir"], ignore_errors=True)
            del self.sets[name]
            return {"closed": name}
        return getattr(self, "a_" + action)(s, a)

    # -- the process --

    @staticmethod
    def pcaps(s: dict) -> list:
        """The pcap files the set's link file names."""
        try:
            with open(s["file"]) as f:
                base = os.path.dirname(s["file"])
                # A radio link's capture is under "pcap" or "pcap_154" (one of them).
                return [os.path.join(base, l.get("pcap") or l["pcap_154"]) for l in json.load(f).get("links", [])
                        if l.get("pcap") or l.get("pcap_154")]
        except (OSError, ValueError, AttributeError, TypeError):
            return []

    def keep_files(self, s: dict, to: str):
        """The set's link logs and pcaps as they are now, copied under `to`."""
        shutil.rmtree(to, ignore_errors=True)
        os.makedirs(to)
        if os.path.isdir(s["logs"]):
            shutil.copytree(s["logs"], os.path.join(to, "logs"))
        for i, pc in enumerate(self.pcaps(s)):
            if os.path.exists(pc):
                shutil.copyfile(pc, os.path.join(to, f"pcap{i}"))

    def put_files(self, s: dict, frm: str):
        """... and put back: what `log` reads is the set's state's."""
        shutil.rmtree(s["logs"], ignore_errors=True)
        if os.path.isdir(os.path.join(frm, "logs")):
            shutil.copytree(os.path.join(frm, "logs"), s["logs"])
        for i, pc in enumerate(self.pcaps(s)):
            kept = os.path.join(frm, f"pcap{i}")
            if os.path.exists(kept):
                shutil.copyfile(kept, pc)
            elif os.path.exists(pc):
                os.unlink(pc)

    def link(self, s: dict, extra: list, timeout: float) -> dict:
        """`ladybug link FILE --json EXTRA`: its object. A member's stop
        is the process's exit status, so only a run with no object failed."""
        from .diff import DiffError, ladybug_binary

        try:
            lb = ladybug_binary()
        except DiffError as e:
            raise ToolError(str(e)) from None
        cmd = [lb, "link", s["file"], "--json", "--link-log", s["logs"], *extra]
        try:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise ToolError(f"the set ran for more than {timeout:g} s of host time without reaching the end asked for; "
                            "its state is as before the call (give `for_ns`/`until_ns`, or a longer `timeout`)") from None
        try:
            obj = json.loads(r.stdout.decode("utf-8", "replace"))
        except ValueError:
            obj = None
        if not isinstance(obj, dict) or obj.get("schema") != "ladybug.link/1":
            why = r.stderr.decode("utf-8", "replace").strip()[-600:]
            raise ToolError(f"ladybug link failed (exit {r.returncode}): {why}")
        return obj

    def info(self, s: dict) -> dict:
        return {"schema": LINK_SET_SCHEMA, "set": s["name"], "file": s["file"], "time_ns": s["time_ns"],
                "quantum_ns": s["quantum_ns"], "ended": s["ended"], "members": s["members"], "links": s["links"],
                "snapshots": [{"name": k, "time_ns": v["time_ns"]} for k, v in s["snaps"].items()]}

    def took(self, s: dict, obj: dict, console_from: dict | None = None) -> dict:
        """The set's state after a run whose object is `obj`; the result
        with each member's console since `console_from` (its lengths)."""
        base = console_from if console_from is not None else s["console"]
        members, lens = [], {}
        for m in obj["members"]:
            emu = m.get("emu")
            con = emu["console"] if emu else m.get("console", "")
            lens[m["name"]] = len(con)
            row = {"name": m["name"], "kind": "machine" if emu else "peer", "stopped": m["stopped"],
                   "console": con[base.get(m["name"], 0):], "console_total": len(con)}
            if emu:
                row.update(stop=emu["stop"] if m["stopped"] else None, clock=m["clock"], member_time_ns=m["member_time_ns"],
                           retired=emu.get("retired"), pc=(emu.get("stop") or {}).get("pc"))
            else:
                row.update(events=m["events"])
                if m.get("error"):
                    row["error"] = m["error"]
            if "stop_ns" in m:
                row["stop_ns"] = m["stop_ns"]
            members.append(row)
        s.update(time_ns=obj["time_ns"], quantum_ns=obj["quantum_ns"], ended=obj["ended"], console=lens,
                 members=[{k: m[k] for k in ("name", "kind", "stopped")} for m in members], links=obj["links"])
        return {"schema": LINK_SET_SCHEMA, "set": s["name"], "time_ns": obj["time_ns"], "quantum_ns": obj["quantum_ns"],
                "ended": obj["ended"], "exit_code": obj["exit_code"], "members": members, "links": obj["links"]}

    # -- the actions --

    def open(self, a: dict) -> dict:
        name = a.get("set") or "set"
        if name in self.sets:
            raise ToolError(f"a linked set {name!r} is open: close it, or give another `set`")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
            raise ToolError("`set` is a name of letters, digits, '_', '.' and '-'")
        self.seq += 1
        d = os.path.join(self.root, f"link-{self.seq}-{name}")
        os.makedirs(os.path.join(d, "snaps"))
        try:
            if a.get("file"):
                if a.get("members") or a.get("links"):
                    raise ToolError("give `file` (a link file) or `members` and `links`, not both")
                path = os.path.abspath(a["file"])
                if not os.path.exists(path):
                    raise ToolError(f"no link file {path}")
            else:
                if not isinstance(a.get("members"), dict) or not a["members"]:
                    raise ToolError("give `file` (a link file's path) or `members` ({name: {machine, image, hz} | {script, args}})")
                spec = {"link": 1, "members": {}, "links": []}
                for k, m in a["members"].items():
                    if not isinstance(m, dict):
                        raise ToolError(f"member {k!r} is not an object")
                    m = dict(m)
                    for key in ("machine", "image", "script"):
                        if isinstance(m.get(key), str):
                            m[key] = os.path.abspath(m[key])
                    spec["members"][k] = m
                for l in a.get("links") or []:
                    if not isinstance(l, dict):
                        raise ToolError("a link is an object ({kind, ends, ...})")
                    l = dict(l)
                    for k in ("pcap", "pcap_154"):
                        if isinstance(l.get(k), str):
                            l[k] = os.path.abspath(l[k])
                    spec["links"].append(l)
                for key in ("stop", "quantum"):
                    if a.get(key) is not None:
                        spec[key] = a[key]
                path = os.path.join(d, "link.json")
                with open(path, "w") as f:
                    json.dump(spec, f, indent=1)
            s = {"name": name, "dir": d, "file": path, "logs": os.path.join(d, "logs"), "state": os.path.join(d, "state.lblink"),
                 "time_ns": 0, "quantum_ns": None, "ended": None, "console": {}, "members": [], "links": [], "snaps": {}}
            # The set at power-on: built, its ends checked, saved.
            obj = self.link(s, ["--max-time", "0", "--snapshot-out", s["state"]], float(a.get("timeout", 120)))
            out = self.took(s, obj)
        except BaseException:
            shutil.rmtree(d, ignore_errors=True)
            raise
        s["ended"] = None
        out["ended"] = None
        out["file"] = path
        self.sets[name] = s
        return out

    def a_status(self, s, a):
        return self.info(s)

    def a_run(self, s, a):
        if a.get("for_ns") is not None and a.get("until_ns") is not None:
            raise ToolError("give `for_ns` or `until_ns`, not both")
        extra = ["--restore", s["state"], "--snapshot-out", s["state"] + ".new"]
        until = None
        if a.get("for_ns") is not None:
            if parse_int(a["for_ns"], "for_ns") < 0:
                raise ToolError("for_ns is negative: a set does not run backwards (restore a snapshot to go back)")
            until = s["time_ns"] + parse_int(a["for_ns"], "for_ns")
        elif a.get("until_ns") is not None:
            until = parse_int(a["until_ns"], "until_ns")
            if until < s["time_ns"]:
                raise ToolError(f"the set is at {s['time_ns']} ns, past until_ns {until}: restore a snapshot to go back")
        if until is not None:
            extra += ["--max-time", str(until)]
        # A run that fails or is killed has written part of its logs and
        # pcaps: they go back to what they were, with the state.
        before = os.path.join(s["dir"], "before")
        self.keep_files(s, before)
        try:
            obj = self.link(s, extra, float(a.get("timeout", 120)))
            if not os.path.exists(s["state"] + ".new"):
                raise ToolError("the run did not save the set")
        except BaseException:
            if os.path.exists(s["state"] + ".new"):
                os.unlink(s["state"] + ".new")
            self.put_files(s, before)
            shutil.rmtree(before, ignore_errors=True)
            raise
        shutil.rmtree(before, ignore_errors=True)
        os.replace(s["state"] + ".new", s["state"])
        return self.took(s, obj)

    def a_snapshot(self, s, a):
        op = a.get("snapshot") or "save"
        if op == "list":
            return self.info(s)
        name = a.get("name")
        if op == "save":
            if name is None:
                name = f"snap{len(s['snaps']) + 1}"
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
                raise ToolError("a snapshot's `name` is letters, digits, '_', '.' and '-'")
            path = os.path.join(s["dir"], "snaps", name + ".lblink")
            # The copy asked for first: a snapshot that could not be
            # written where it was wanted is not taken.
            if a.get("file"):
                try:
                    shutil.copyfile(s["state"], os.path.abspath(a["file"]))
                except OSError as e:
                    raise ToolError(f"cannot write the snapshot to {os.path.abspath(a['file'])}: {e.strerror or e}; "
                                    "no snapshot was saved") from None
            shutil.copyfile(s["state"], path)
            self.keep_files(s, path + ".files")
            s["snaps"][name] = {"path": path, "time_ns": s["time_ns"], "ended": s["ended"], "console": dict(s["console"]),
                                "members": list(s["members"]), "links": list(s["links"])}
            return {"saved": name, "snapshot_file": os.path.abspath(a["file"]) if a.get("file") else path, **self.info(s)}
        snap = s["snaps"].get(name)
        if snap is None:
            raise ToolError(f"no snapshot {name!r} of this set; have: {', '.join(s['snaps']) or 'none'}")
        if op == "delete":
            os.unlink(snap["path"])
            shutil.rmtree(snap["path"] + ".files", ignore_errors=True)
            del s["snaps"][name]
            return self.info(s)
        if op != "restore":
            raise ToolError("`snapshot` is save, restore, list or delete")
        shutil.copyfile(snap["path"], s["state"])
        # The link logs and pcaps as they were then: `log` is of this state.
        self.put_files(s, snap["path"] + ".files")
        s.update(time_ns=snap["time_ns"], ended=snap["ended"], console=dict(snap["console"]),
                 members=list(snap["members"]), links=list(snap["links"]))
        return {"restored": name, **self.info(s)}

    def a_log(self, s, a):
        """An end's link log decoded (src/emu/io/input_log.zig's format:
        an 84-byte header, then records)."""
        ends = []
        for l in s["links"]:
            for e in l["ends"]:
                ends.append((e, l["kind"]))
        if a.get("end") is None:
            rows = []
            for e, kind in ends:
                p = os.path.join(s["logs"], e.replace(":", ".", 1) + ".lbinput")
                rows.append({"end": e, "kind": kind, "file": p if os.path.exists(p) else None,
                             "arrivals": len(self.records(p)[0]) if os.path.exists(p) else 0})
            return {"set": s["name"], "time_ns": s["time_ns"], "ends": rows, "pcaps": self.pcaps(s)}
        kind = dict(ends).get(a["end"])
        if kind is None:
            raise ToolError(f"no end {a['end']!r}; the set's ends: {', '.join(e for e, _ in ends) or 'none'}")
        path = os.path.join(s["logs"], a["end"].replace(":", ".", 1) + ".lbinput")
        if not os.path.exists(path):
            raise ToolError(f"{a['end']} has no link log yet (a member that is not built has none)")
        recs, end = self.records(path)
        start = parse_int(a.get("from", 0), "from")
        limit = parse_int(a.get("limit", 200), "limit")
        rows = []
        for clock, order, data in recs[start:start + limit]:
            row = {"clock": clock, "ord": order, "hex": data.hex()}
            if kind == "uart":
                row["text"] = data.decode("latin-1")
            rows.append(row)
        return {"set": s["name"], "end": a["end"], "kind": kind, "file": path, "total": len(recs), "from": start,
                "arrivals": rows, "set_end": end,
                "note": "clock is the receiving member's machine clock (a peer's: set time in ns) at the arrival"}

    @staticmethod
    def records(path: str):
        with open(path, "rb") as f:
            b = f.read()
        if len(b) < 84 or b[:7] != b"LBINPUT":
            raise ToolError(f"{path} is not a link log")
        at, out, end = 84, [], None
        while at + 17 <= len(b):
            tag = b[at]
            clock = int.from_bytes(b[at + 1:at + 9], "little")
            order = int.from_bytes(b[at + 9:at + 13], "little")
            if tag == ord("S"):
                end = {"time_ns": clock, "why": "max_time" if order == 1 else "stopped"}
                break
            if tag != ord("A"):
                break
            n = int.from_bytes(b[at + 13:at + 17], "little")
            out.append((clock, order, b[at + 17:at + 17 + n]))
            at += 17 + n + 4
        return out, end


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
        # Host files and a network port's files (PLAN.md M28 IO-1/IO-2).
        for k, v in list((p.get("files") or {}).items()):
            if isinstance(v, str):
                p["files"][k] = fix(v)
            elif isinstance(v, dict) and isinstance(v.get("path"), str):
                v["path"] = fix(v["path"])
        net = p.get("net")
        if isinstance(net, dict):
            for k in ("pcap_in", "pcap", "socket"):
                if isinstance(net.get(k), str):
                    net[k] = fix(net[k])
        # A USB port's recording and Unix socket (not "@NAME", not TCP).
        usb = p.get("usb")
        if isinstance(usb, dict):
            if isinstance(usb.get("record"), str):
                usb["record"] = fix(usb["record"])
            ad = usb.get("usbip")
            if isinstance(ad, str) and ad[:1] not in ("@", "") and (ad.startswith((".", "/")) or ":" not in ad) \
                    and not ad.isdigit():
                usb["usbip"] = fix(ad)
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


# -- several machines, and forks (M28 AG-8) ------------------------------------

TARGET_ARG = {"type": "string", "description": "Which machine (`machines` lists them; default: the current one)."}
HUB_TOOL_NAMES = ("machines", "fork", "compare", "keep")
MAX_FORKS = 16

HUB_TOOLS = [
    _tool("machines", "Machines",
          "The machines this server holds: the one `open` made (\"main\"), others opened here, and forks. "
          "action: list (default; each machine's image, pc, retired, whether it is a fork, its process and "
          "private memory), select (make `target` current: tools without `target` act on it), open (a new "
          "machine named `name`, with `open`'s arguments in `open`), close (`target`).",
          {"action": {"type": "string", "enum": ["list", "select", "open", "close"]},
           "target": TARGET_ARG, "name": {"type": "string"}, "open": {"type": "object"}}),
    _tool("fork", "Fork the machine",
          "Fork a machine N ways from a snapshot (`from`: a snapshot name; default the state now). Each fork is a "
          "copy-on-write copy of the whole machine in its own process -- memory, devices, every snapshot -- and "
          "pays only for the pages it changes; forks run in parallel. `count` identical forks (default 2), or "
          "`candidates`: one fork each, with its own models -- {name, plugins (replace the extra plugins), "
          "machine (another machine file), hle ({library, functions, ...} as the hle tool)} applied in the fork "
          "with the state kept. Every tool then takes `target` to act on a fork; `compare` runs them all to a "
          "goal; `keep` keeps the best.",
          {"target": TARGET_ARG, "from": {"type": "string"}, "count": {"type": "integer", "minimum": 1, "maximum": MAX_FORKS},
           "names": {"type": "array", "items": {"type": "string"}},
           "candidates": {"type": "array", "items": {"type": "object"}}}),
    _tool("compare", "Compare machines",
          "Run every machine in `targets` (default: all) the same way -- `run`'s arguments in `run` -- to a "
          "`goal` ({output: console text, pc: an address or symbol}), in parallel, and rank them: the goal "
          "reached first, then fewer stuck polls, then more device-access sites (the report's measure of how "
          "far a boot got), then more console output. Returns ladybug.compare/1: each machine's stop, "
          "instructions, console, report summary, and `best`.",
          {"targets": {"type": "array", "items": {"type": "string"}}, "run": {"type": "object"},
           "goal": {"type": "object"}}),
    _tool("keep", "Keep one machine",
          "Keep `target` (a fork or any other) as the current machine, its state, snapshots, breakpoints and "
          "files carried over; with close_others (default true) every other machine is closed.",
          {"target": TARGET_ARG, "close_others": {"type": "boolean"}}, required=["target"]),
]


def _with_machine_arg(tools):
    for t in tools:
        props = t["inputSchema"]["properties"]
        if "target" not in props:
            props["target"] = TARGET_ARG
    return tools


def _memory_of(pid: int) -> dict | None:
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            text = f.read()
    except OSError:
        return None
    out = {}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        if k in ("Rss", "Pss", "Private_Dirty", "Shared_Dirty", "Shared_Clean"):
            out[k.lower() + "_kib"] = int(v.split()[0])
    return out


class Remote:
    """A fork: a child process serving one Session over a pipe pair."""

    def __init__(self, name, pid, rfd, wfd, parent):
        self.name, self.pid, self.parent = name, pid, parent
        self.rf = os.fdopen(rfd, "rb")
        self.wf = os.fdopen(wfd, "wb", buffering=0)
        self.alive = True
        self.seq = 0

    def _gone(self):
        """The child died (its pipe closed or broke): wait for it, so it
        is not left a zombie, and let its pipes go."""
        self.alive = False
        for f in (self.wf, self.rf):
            try:
                f.close()
            except OSError:
                pass
        try:
            done, _ = os.waitpid(self.pid, os.WNOHANG)
            if done == 0:
                os.kill(self.pid, 9)
                os.waitpid(self.pid, 0)
        except (ChildProcessError, ProcessLookupError):
            pass
        return ToolError(f"fork {self.name!r} (pid {self.pid}) is gone")

    def send(self, tool, args) -> int:
        """Send a call; its id, which `recv` matches the reply against."""
        if not self.alive:
            raise ToolError(f"fork {self.name!r} is closed")
        self.seq += 1
        try:
            self.wf.write((json.dumps({"id": self.seq, "tool": tool, "args": args}) + "\n").encode())
        except OSError:
            raise self._gone() from None
        return self.seq

    def recv(self, id_: int | None = None):
        """The reply to call `id_` (default: the last sent). A reply to an
        earlier call nobody read (a compare cut short) is skipped, so it
        can never be taken for this one's (PLAN.md M32 BUG-4)."""
        if not self.alive:
            raise ToolError(f"fork {self.name!r} is closed")
        want = self.seq if id_ is None else id_
        while True:
            try:
                line = self.rf.readline()
            except (OSError, ValueError):
                line = b""
            if not line:
                raise self._gone()
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("id") != want:
                continue
            if "error" in r:
                raise ToolError(r["error"])
            return r["ok"]

    def call(self, tool, args):
        return self.recv(self.send(tool, args))

    def close(self):
        if not self.alive:
            return
        try:
            self.wf.write(b'{"exit": true}\n')
        except OSError:
            pass
        try:
            self.wf.close()
            self.rf.close()
        except OSError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass
        self.alive = False

    def cleanup(self):
        self.close()


def _child_serve(sess, rfd, wfd):
    """A fork's loop: tools in, results out, until told to exit."""
    inp = os.fdopen(rfd, "rb")
    out = os.fdopen(wfd, "wb", buffering=0)
    for line in inp:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("exit"):
            break
        try:
            if msg["tool"] == "__export":
                obj = _export(sess)
            elif msg["tool"] == "__setup":
                obj = _setup(sess, msg["args"])
            else:
                obj = sess.call(msg["tool"], msg["args"])
            resp = {"ok": obj}
        except ToolError as e:
            resp = {"error": str(e)}
        except Exception as e:  # noqa: BLE001
            resp = {"error": f"{type(e).__name__}: {e}"}
        resp["id"] = msg.get("id")
        try:
            text = json.dumps(resp)
        except Exception as e:  # noqa: BLE001 - a result json refuses
            text = json.dumps({"id": msg.get("id"), "error": f"{type(e).__name__}: {e}"})
        out.write((text + "\n").encode())
    try:
        if sess.m is not None:
            sess.m.close()
    finally:
        os._exit(0)


def _setup(sess, cand: dict) -> dict:
    """A candidate's models, applied in its fork with the state kept."""
    applied = []
    if cand.get("machine") or cand.get("plugins") is not None:
        if cand.get("machine"):
            mf = cand["machine"]
            if os.path.isdir(mf):
                mf = os.path.join(mf, "machine.json")
            if not os.path.exists(mf):
                raise ToolError(f"candidate: no machine file {mf!r}")
            sess.args["machine"], sess.args["machine_json"] = os.path.abspath(mf), None
            applied.append("machine")
        r = sess.t_reload({"keep_state": True, **({"plugins": cand["plugins"]} if cand.get("plugins") is not None else {})})
        if cand.get("plugins") is not None:
            applied.append("plugins")
        if r.get("state") != "kept":
            raise ToolError(f"candidate: the state could not be carried over: {r.get('note')}")
    if cand.get("hle"):
        sess.t_hle(dict(cand["hle"]))
        applied.append("hle")
    info = sess.info()
    info["applied"] = applied
    return info


def _export(sess) -> dict:
    """Everything a parent needs to take the fork over in-process."""
    m = sess.live()
    # The state first: _persist_memory moves the machine (a goto to each
    # in-memory snapshot), and the fork is to be kept where it is.
    sess.snap_seq += 1
    state = os.path.join(sess.dir, f"export-{sess.snap_seq}.lbs")
    m.save(state)
    sess._persist_memory()
    return {"args": sess.args, "snaps": sess.snaps, "snap_seq": sess.snap_seq,
            "breaks": [int(pc) for pc in sess.breaks], "watches": list(sess.watches.values()),
            "generation": sess.generation, "timeline_every": sess.timeline_every, "state": state,
            "console": sess.console.decode("latin-1"), "console_base": sess.console_base,
            "console_read": sess.console_read, "dir": sess.dir}


class Hub:
    """The machines one server holds, and which one tools act on."""

    def __init__(self, first: Session):
        self.lb = first.lb
        self.machines: dict[str, object] = {"main": first}
        self.current = "main"
        self.root = first.dir
        self.forks = 0
        self.linksets: LinkSets | None = None

    # The Server talks to this as it did to one Session.
    def call(self, name, args):
        args = dict(args)
        if name in HUB_TOOL_NAMES:
            return getattr(self, "h_" + name)(args)
        if name == "link":
            # The server's sets, whichever machine is current (a fork's
            # process has none of its own).
            args.pop("target", None)
            if self.linksets is None:
                self.linksets = LinkSets(self.root)
            return self.linksets.call(args)
        target = args.pop("target", None)
        return self.get(target).call(name, args)

    def get(self, name):
        name = name or self.current
        m = self.machines.get(name)
        if m is None:
            raise ToolError(f"no machine {name!r}; have: {', '.join(self.machines)}")
        return m

    def cleanup(self):
        if self.linksets is not None:
            self.linksets.cleanup()
        for k, m in list(self.machines.items()):
            if k != "main" and isinstance(m, Remote):
                m.cleanup()
        for k, m in list(self.machines.items()):
            if isinstance(m, Session):
                m.cleanup()

    # -- tools --

    def _describe(self, name, m) -> dict:
        d = {"machine": name, "current": name == self.current, "fork": isinstance(m, Remote)}
        try:
            st = m.call("status", {})
            d.update(image=st.get("image"), arch=st.get("arch"), pc=st.get("pc"), symbol=st.get("symbol"),
                     retired=st.get("retired"))
        except ToolError as e:
            d["error"] = str(e)
        if isinstance(m, Remote):
            d["pid"] = m.pid
            d["memory"] = _memory_of(m.pid)
        return d

    def h_machines(self, a):
        act = a.get("action") or "list"
        if act == "select":
            self.get(a.get("target"))
            self.current = a["target"]
        elif act == "open":
            name = a.get("name")
            if not name or name in self.machines:
                raise ToolError("open needs a new `name`" + (f" ({name!r} is taken)" if name else ""))
            sess = Session(os.path.join(self.root, f"machine-{name}"))
            os.makedirs(sess.dir, exist_ok=True)
            r = sess.t_open(a.get("open") or {})
            self.machines[name] = sess
            self.current = name
            return {"opened": name, **r}
        elif act == "close":
            name = a.get("target")
            if not name:
                raise ToolError("close needs `target`")
            self._close(name)
        elif act != "list":
            raise ToolError("action: list, select, open or close")
        return {"current": self.current,
                "machines": [self._describe(k, m) for k, m in self.machines.items()]}

    def _close(self, name):
        m = self.get(name)
        if isinstance(m, Remote):
            m.close()
        elif m.m is not None:
            m.m.close()
            m.m = None
        del self.machines[name]
        if self.current == name:
            self.current = next(iter(self.machines), None)

    def h_fork(self, a):
        if not hasattr(os, "fork"):
            raise ToolError("fork needs a POSIX system (os.fork)")
        src_name = a.get("target") or self.current
        src = self.get(src_name)
        if not isinstance(src, Session):
            raise ToolError(f"{src_name!r} is a fork: `keep` it first (forks fork from an in-process machine)")
        m = src.live()
        cands = a.get("candidates")
        if cands is not None and not isinstance(cands, list):
            raise ToolError("candidates: a list of {name, plugins, machine, hle}")
        n = len(cands) if cands else parse_int(a.get("count", 2), "count")
        if not 1 <= n <= MAX_FORKS:
            raise ToolError(f"between 1 and {MAX_FORKS} forks")
        names = list(a.get("names") or [])
        cands = cands or [{} for _ in range(n)]
        here = None
        if a.get("from"):
            if a["from"] not in src.snaps:
                raise ToolError(f"no snapshot {a['from']!r}; have: {', '.join(src.snaps) or 'none'}")
            src.snap_seq += 1
            here = f"__fork_here_{src.snap_seq}"
            src.t_snapshot({"action": "save", "name": here})
            src.t_snapshot({"action": "restore", "name": a["from"]})
        base = {"retired": m.retired, **src.where(m.pc)}
        made = []
        try:
            for k, cand in enumerate(cands):
                self.forks += 1
                name = cand.get("name") or (names[k] if k < len(names) else f"{src_name}.{self.forks}")
                if name in self.machines:
                    raise ToolError(f"there is already a machine {name!r}")
                made.append(self._spawn(src, name, cand))
        finally:
            if here:
                src.t_snapshot({"action": "restore", "name": here})
                src.t_snapshot({"action": "delete", "name": here})
        return {"schema": "ladybug.fork/1", "from": a.get("from") or "now", "base": base, "forks": made}

    def _spawn(self, src: Session, name: str, cand: dict) -> dict:
        p2c_r, p2c_w = os.pipe()
        c2p_r, c2p_w = os.pipe()
        sys.stdout.flush()
        sys.stderr.flush()
        # The only other thread is the Lua watchdog's (src/emu/plugins/lua_plugin.zig),
        # which marks a forked child with pthread_atfork and stays off there:
        # nothing holds a lock across the fork.
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
        if pid == 0:
            try:
                os.close(p2c_w)
                os.close(c2p_r)
                # Nothing of the parent's protocol, or of its other forks.
                devnull = os.open(os.devnull, os.O_RDONLY)
                os.dup2(devnull, 0)
                for other in self.machines.values():
                    if isinstance(other, Remote):
                        for f in (other.rf, other.wf):
                            try:
                                os.close(f.fileno())
                            except OSError:
                                pass
                if _PROTO_FD[0] is not None:
                    try:
                        os.close(_PROTO_FD[0])
                    except OSError:
                        pass
                src.own_dir = False
                src.dir = os.path.join(self.root, f"fork-{name}")
                os.makedirs(src.dir, exist_ok=True)
                for s in src.snaps.values():
                    s["owned"] = False
            except Exception:  # noqa: BLE001
                os._exit(1)
            _child_serve(src, p2c_r, c2p_w)
            os._exit(0)
        os.close(p2c_r)
        os.close(c2p_w)
        r = Remote(name, pid, c2p_r, p2c_w, src)
        self.machines[name] = r
        out = {"machine": name, "pid": pid}
        try:
            info = r.call("__setup", cand)
            out.update(applied=info.get("applied"), pc=info.get("pc"), symbol=info.get("symbol"),
                       retired=info.get("retired"))
        except ToolError as e:
            out["error"] = str(e)
        return out

    def h_compare(self, a):
        names = a.get("targets") or list(self.machines)
        for n in names:
            self.get(n)
        run = dict(a.get("run") or {})
        goal = a.get("goal") or {}
        if goal.get("output"):
            run["until_output"] = goal["output"]
        if goal.get("pc"):
            run["until_pc"] = goal["pc"]
        results = {}
        # Every fork's run first, so they go in parallel; the in-process
        # machines meanwhile.
        # Every reply is read whatever happens in between (and each carries
        # its call's id besides): an unread one would answer a later call.
        sent = {}
        try:
            for n in names:
                m = self.machines[n]
                if isinstance(m, Remote):
                    try:
                        sent[n] = m.send("run", run)
                    except ToolError as e:
                        results[n] = {"__error": str(e)}
            for n in names:
                m = self.machines[n]
                if isinstance(m, Session):
                    try:
                        results[n] = m.call("run", run)
                    except Exception as e:  # noqa: BLE001 - this machine's row, not the compare
                        results[n] = {"__error": str(e) if isinstance(e, ToolError) else f"{type(e).__name__}: {e}"}
        finally:
            for n, id_ in sent.items():
                try:
                    results[n] = self.machines[n].recv(id_)
                except ToolError as e:
                    results[n] = {"__error": str(e)}
        rows = []
        for n in names:
            r = results[n]
            row = {"machine": n}
            if "__error" in r:
                row.update(error=r["__error"], reached=False)
                rows.append(row)
                continue
            stop = r.get("stop") or {}
            kind = stop.get("kind")
            reached = bool(goal) and ((goal.get("output") and kind in ("output", "end_output")) or
                                      (goal.get("pc") and kind == "breakpoint"))
            con = r.get("console") or ""
            row.update(reached=bool(reached), stop=kind, pc=stop.get("pc"), symbol=stop.get("symbol"),
                       retired=r.get("retired"), console_bytes=len(con), console_tail=con[-200:])
            try:
                rep = self.machines[n].call("mmio_report", {})
                summ = rep.get("summary") or {}
                row.update(sites=summ.get("sites"), stuck_polls=summ.get("stuck_polls"),
                           first_stuck=summ.get("first_stuck"), unmodelled_windows=summ.get("unmodelled_windows"))
            except ToolError:
                pass
            m = self.machines[n]
            if isinstance(m, Remote):
                row["memory"] = _memory_of(m.pid)
            rows.append(row)

        def key(row):
            return (1 if row.get("reached") else 0, -(row.get("stuck_polls") or 0), row.get("sites") or 0,
                    row.get("console_bytes") or 0, 0 if row.get("error") else 1)

        rows.sort(key=key, reverse=True)
        return {"schema": "ladybug.compare/1", "goal": goal, "run": run, "results": rows,
                "best": rows[0]["machine"] if rows and not rows[0].get("error") else None}

    def h_keep(self, a):
        name = a["target"]
        m = self.get(name)
        if isinstance(m, Remote):
            ex = m.call("__export", {})
            sess = Session(ex["dir"])
            sess.args = ex["args"]
            sess.snaps = ex["snaps"]
            sess.snap_seq = ex["snap_seq"]
            sess.breaks = {int(pc): None for pc in ex["breaks"]}
            sess.watches = {w["id"]: w for w in ex["watches"]}
            sess.generation = ex["generation"]
            sess.timeline_every = ex["timeline_every"]
            sess.console = bytearray(ex["console"].encode("latin-1"))
            sess.console_base = ex["console_base"]
            sess.console_read = ex["console_read"]
            sess._build()
            try:
                sess.m.load(ex["state"], force=True)
            except self.lb.LadybugError as e:
                raise ToolError(f"keep: the fork's state did not load here: {e}") from None
            m.close()
            self.machines[name] = sess
        self.current = name
        closed = []
        if a.get("close_others", True):
            for other in [k for k in self.machines if k != name]:
                self._close(other)
                closed.append(other)
        return {"kept": name, "closed": closed, **self.machines[name].info()}


_PROTO_FD = [None]


# Every tool takes `machine`; the hub's own tools join the list.
TOOLS = _with_machine_arg(TOOLS + HUB_TOOLS)
TOOL_NAMES = {t["name"] for t in TOOLS}
TOOL_SCHEMAS = {t["name"]: t["inputSchema"] for t in TOOLS}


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
            if modern:
                result = {"resultType": "complete", **result}
            reply = {"jsonrpc": "2.0", "id": id_, "result": result}
            # Encoded here, so a result json.dumps refuses (or one nested
            # past the recursion limit) is this request's error, not the
            # end of the stream.
            json.dumps(reply, separators=(",", ":"))
            return reply
        except _RpcError as e:
            return self.error(id_, e.code, e.message, e.data)
        except Exception as e:  # noqa: BLE001 - one request, never the server
            return self.internal_error(id_, method, e)

    def internal_error(self, id_, method, e):
        """-32603 for the request, and one JSON line on stderr saying what
        broke (PLAN.md M32 BUG-4): the server goes on."""
        try:
            log = {"event": "internal_error", "method": method, "id": id_, "error": type(e).__name__,
                   "message": str(e)[:500], "traceback": traceback.format_exc(limit=6)}
            print(json.dumps(log, default=repr), file=sys.stderr, flush=True)
        except Exception:  # noqa: BLE001
            pass
        return self.error(id_, -32603, f"Internal error: {type(e).__name__}: {str(e)[:200]}")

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
            if not isinstance(name, str):
                raise _RpcError(-32602, f"name must be a string, not {_json_type(name)}")
            if name not in TOOL_NAMES:
                raise _RpcError(-32602, f"Unknown tool: {name}")
            args = params.get("arguments")
            if args is None:
                args = {}
            if not isinstance(args, dict):
                raise _RpcError(-32602, "arguments must be an object")
            problem = check_args(TOOL_SCHEMAS[name], args)
            if problem:
                raise _RpcError(-32602, f"Invalid arguments for {name}: {problem}")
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
            except (ValueError, RecursionError) as e:
                # RecursionError: a line nested deeper than json follows.
                self.send(self.error(None, -32700, f"Parse error: {type(e).__name__}: {str(e)[:200]}"))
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
    _PROTO_FD[0] = proto.fileno()
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    session = Session(a.workdir)
    hub = Hub(session)
    try:
        if a.machine and a.image:
            try:
                session.t_open({"machine": a.machine, "image": a.image, "plugins": a.plugin, "svd": a.svd})
            except ToolError as e:
                print(f"ladybug mcp: {e}", file=sys.stderr)
        Server(hub, proto).serve(sys.stdin.buffer)
    except KeyboardInterrupt:
        pass
    finally:
        hub.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())
