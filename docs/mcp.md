# ladybug as an agent's tools: `ladybug mcp` and `ladybug diff`

`ladybug mcp` is an [MCP](https://modelcontextprotocol.io) server on
stdio: an agent (Claude Code, or any MCP client) opens one machine and
drives it -- runs it to where it stops, reads the peripheral report,
edits a Lua model, reloads, goes back to a snapshot and runs again.
`ladybug diff` runs an image on ladybug and on a reference (QEMU, an
oracle, a recorded trace) and reports the first instruction where they
part ways. The rehosting loop that uses both is
`.claude/skills/rehost/SKILL.md`.

Both are Python (`python/ladybug/mcp.py`, `python/ladybug/diff.py`, the
standard library only) over the C API's bindings ([python.md](python.md)),
started by the `ladybug` binary, which points them at the library, the
binary and the source tree of its own build. They need a Python 3.10 or
newer (`$LADYBUG_PYTHON`, else `python3`); the diff against QEMU also
needs the QEMU the oracles use and pyelftools, as the gate does.

## Setting it up in Claude Code

Build first (`zig build`, or a `--prefix` of your own); then, from the
directory you will work in:

```sh
claude mcp add ladybug -- /path/to/ladybug/zig-out/bin/ladybug mcp
```

or check this into the project as `.mcp.json`:

```json
{
  "mcpServers": {
    "ladybug": {
      "command": "/path/to/ladybug/zig-out/bin/ladybug",
      "args": ["mcp"],
      "env": { "LADYBUG_PYTHON": "python3" }
    }
  }
}
```

`ladybug mcp --machine board.json --image fw.elf` opens a machine when the
server starts (the agent can still `open` another). Any other MCP client
takes the same command line. One server process holds the machine `open`
made (`main`) and any others: `machines {action: open}` opens another in
the same process, and `fork` copies one N ways into child processes (see
"Several machines and forks" below). Every tool takes `target` to say
which; without it a tool acts on the current machine.

## The tools

Addresses are strings: `"0x08000100"`, a decimal number, or a symbol
(`"main"`, `"uart_putc+0x4"`). Values in results are `"0x..."` strings,
as everywhere in [json.md](json.md). Results are JSON objects, returned as
`structuredContent` and as the same JSON in a text block.

| Tool | What it does | Returns |
|---|---|---|
| `open` | a machine file (or a directory with `machine.json`, or `machine_json`) and an image; without a machine, `ladybug scaffold` writes one first. `svd`, `plugins`, `report` (default on), `console_in`, `input_hex`/`input_file` (the fuzz input stream) | `ladybug.session/1` |
| `status` | the open machine | `ladybug.session/1` |
| `run` | until something stops it: `max_insns` (default 5,000,000), `until_pc`, `until_output`, `until_unmodelled` (with `new_only`, default true: only addresses not stopped at before), `console_in` | `ladybug.emu/1`, with this run's `console`, ladybug's `log`, the report's top `report_patterns` |
| `step` | `count` instructions | `ladybug.emu/1` |
| `registers` | read all (or `names`), after writing `set` | `{registers, pc, symbol, retired}` |
| `read_memory`, `write_memory` | RAM and ROM (a device is refused: reading it would change it); `hex` or `words` | `{address, size, hex, words}` |
| `disassemble` | `count` instructions from `address` (default the pc) | `ladybug.disas/1` objects |
| `symbols` | `name` -> address, `address` -> symbol, `filter` -> list | |
| `breakpoint` | `add`/`remove`/`list`/`clear`: a run stops before the instruction | the list |
| `watchpoint` | `add` (`address`, `size`, `access` read/write/rw), `remove` (`id`), `list`, `clear`: a run stops after the access | the list |
| `snapshot` | `save` (in memory, or to `file`), `restore` (by `name` or `file`), `list`, `delete` | the list |
| `mmio_report` | the report so far (`patterns_only` for just the patterns) | `ladybug.mmio-report/1` |
| `console` | output since the last call (or byte offset `since`); `input` / `input_hex` to the UART | `{output, offset, sent}` |
| `reload` | rebuild the machine from its files after editing a model or the machine file; `keep_state` (default true) carries the CPU, memory and devices over | `ladybug.session/1` + `reloaded`, `state` |
| `scaffold` | models for what the report saw unmodelled, extending the open machine, into `out`: the model library's where one matches the part's `family` (docs/model-library.md), Lua stubs for the rest; `library: false` for stubs only | `ladybug.scaffold/1` |
| `hle` | replace functions with high-level handlers (docs/hle.md): `library`, `functions`, `args`, `symbols`; adds the entry to a copy of the session's machine and reloads it (`keep_state`, default true). A run's result then has `hle` | `ladybug.session/1` + `hle`, `machine_file` |
| `diff` | the open machine's image against `reference` (below); `hw:FILE` a recording made on real hardware ([hw-trace.md](hw-trace.md)), `strict` | `ladybug.diff/1`, `ladybug.hw-diff/1` |
| `fuzz` | a `ladybug fuzz` campaign on the open machine's image and machine file, in its own process (the session's machine is untouched): `seeds` (hex strings) or `corpus`, `iters` (default 10,000), `seed`, `max_insns` (default 100,000), `start`, `cmplog`, `sanitize`, `stop_on_crash`, `out`, `timeout` (default 900 s); the crashes deduplicated, minimised and classified (PLAN.md M28 FZ-3..5) | `ladybug.fuzz/1` with `crashes` |
| `identify` | name a stripped image's library functions by signature (`ladybug identify`); `image` (default the open one's), `arch`, `base`, `sigs`. No machine needed | `ladybug.identify/1` |
| `bdiff` | two versions of a firmware on the same input, aligned by function name (`ladybug bdiff`, [bdiff.md](bdiff.md)): `new` (and `old`, default the open image), `machine` (default the open one's), `machine_b`, `console_in` (text) or `console_in_file`, `input_hex` or `input_file` (the fuzz stream), `max_insns` (default 1,000,000), `align` (`auto`, `symbols`, `identify`), `limit` (default 30), `timeout`. Where control flow parts (each divergence, resynchronised), the device accesses only one made, the output diff (PLAN.md M28 PK-3) | `ladybug.bdiff/1` |
| `triage` | what an image is and which functions touch which device registers, statically (`ladybug triage`); `image`, `svd`, `arch`, `base`, `functions_limit` (default 60: the device map's per-function list trimmed, `functions_omitted` says how many; `peripherals` is a count). No machine needed | `ladybug.triage/1` |
| `usb` | the open machine's USB device controller (a peripheral with a `"usb"` port, or the library's `stm32_otg.lua`/`nrf_usbd.lua`) exported over USB/IP and enumerated as a host does ([devices.md](devices.md)): `peripheral` (default: found), `cdc` (then CDC-ACM class traffic: line coding, echoes of `messages`, an unlinked IN), `record` (the session as a fuzz seed for `"usb": {"fuzz": true}`), `timeout` (per request, default 60 s). The device list, each control transfer's status, the descriptors and strings, and the run's emu --json `usb`, stop and console (PLAN.md M28 IO-3) | `ladybug.usb-session/1` |
| `hwtrace` | `action` `import` (`input`, `format`: csv, openocd, gdb, itm, saleae-i2c, saleae-spi; `output`; `dwt` for itm) or `info` (`input`): recorded hardware ([hw-trace.md](hw-trace.md)) | `ladybug.hw-trace-import/1`, `ladybug.hw-trace-info/1` |
| `model_from_log` | a draft Lua model of each device in a recording (`ladybug model --from-log`, [hw-trace.md](hw-trace.md)): `recording`, `output` (the Lua; default in the session's directory), `machine` (default the open one's), `window` (`[NAME=]LO+LEN`, repeatable), `name`; `load` puts the draft in place of the window's peripheral and reloads the machine (fresh state), `check` runs the open image on the drafted machine against the recording (`max_insns`, default 30M) (PLAN.md M31 RE-2) | `ladybug.model-draft/1` |
| `close` | close the machine | |
| `dataflow` | a run (as `run`, with its arguments) tracking taint from `sources` -- `console`, `fuzz`, `devices`, `mmio:ADDR[+LEN]`, `mem:ADDR+LEN[:bytes]` -- and what decides the `branches` | the run's `stop`, `console`, and `dataflow`: `ladybug.dataflow/1` |
| `solve` | a concolic query from where the machine is: `sources` (`fuzz`, `console`, `mem:ADDR+LEN`; default `fuzz`) symbolic, then `flip` (`"ADDR[#N]"`: the N-th run of that branch the other way) or `reach` (an address: the generational search for an input that gets there); `max_insns` per run, `timeout_ms` per query, `max_queries`, `loop_bound`, `solver` (a command, or `none` for the in-tree enumeration), `mmio` (true: the unmodelled peripheral reads modelled first, `emu --sym-mmio`; `sources` also `fuzz:STREAM`, a typed input's stream) (PLAN.md M33 FT-13) | the machine's `pc`, `symbol`, `retired`, `sound` (false, with a `warning`, when an answer cannot be trusted), and `solve`: `ladybug.solve/1` |
| `reverse` | `start` a timeline (`keyframe_every`), then `last_write` (`address`, `size`, `count`, `goto`), `registers` / `memory` `ago` N or `at` N, `last_change` (`register`, `max_back`), `goto`, `status`, `stop` | `ladybug.timeline/1`, `ladybug.last-write/1`, `ladybug.last-change/1` |
| `link` | linked machines on one clock ([link.md](link.md)), apart from the open machine: `open` (`file`, or `members` and `links`, with `stop`, `quantum`; `set` names it), `run` (`for_ns`, `until_ns`, or to the stop rule; `timeout`), `log` (the ends, or `end` with `from`, `limit`), `snapshot` (`snapshot`: save / restore / list / delete, `name`, `file`), `status`, `list`, `close` -- see below | `ladybug.link-set/1` |
| `machines` | `list` (each machine, its process and private memory), `select` (`target`), `open` (`name`, `open`'s arguments in `open`), `close` (`target`) | `{current, machines}` |
| `fork` | copy `target` (default the current machine) from snapshot `from` into `count` forks or one per `candidates` entry (`{name, machine, plugins, hle}`) | `ladybug.fork/1` |
| `compare` | run every machine in `targets` (default all) with `run`'s arguments to `goal` (`{output}` or `{pc}`), in parallel, and rank them | `ladybug.compare/1` |
| `keep` | make `target` the current machine (a fork comes into the server's process) and, unless `close_others: false`, close the rest | `ladybug.session/1` + `kept`, `closed` |

A machine file with `"schedule": "threads"` (each core on its own host
thread, not exact: docs/machine-file.md) opens only with `report: false`
and runs with `run`'s `max_insns`, `until_output` and `console_in`;
the report, breakpoints, watchpoints, `until_pc`, snapshots (and so
`fork`), `reverse` and `dataflow` are refused with `... is not available
with "schedule": "threads" (not exact)`.

A typical round:

```
open {machine: "board/r1", image: "fw.elf", svd: "part.svd"}
snapshot {action: "save", name: "reset"}
run {until_unmodelled: true}            -> stop.kind "unmodelled", the access
run {max_insns: 2000000}
mmio_report {patterns_only: true}       -> "waits ... for bit 17 of RCC.CR [HSERDY] to be set"
scaffold {out: "board/r2"}              -> periph_rcc.lua, ...
open {machine: "board/r2", image: "fw.elf", svd: "part.svd"}
  ... edit board/r2/periph_rcc.lua ...
reload {}
snapshot {action: "restore", name: "reset"}
run {until_output: "> "}
```

### Behaviour worth knowing

- **Errors** are MCP tool errors (`isError: true`) with the reason:
  an unknown symbol, a device address, a Lua model that does not load.
  The server never exits on one. A run that ends in a fault is not an
  error: it is a result, with `stop.kind` saying which.
- **Runs are bounded** by `max_insns`, never by wall time: a guest that
  spins forever returns `budget` when the instructions run out.
- **`reload`** builds the machine again from its files (the machine file
  and every plugin are read anew), then puts back the state it had (a
  forced snapshot restore: the plugins changed). A Lua device's `self`
  comes back as it was saved, so a field a new `create` adds is not there
  after the restore; module-level tables (`HOLD_SET`, `REGS`) are code,
  and take the new values. `keep_state: false` starts from reset instead.
  Breakpoints, watchpoints and snapshots carry over; snapshots taken
  before the reload restore onto the new machine (forced). The report
  starts again. The new machine is built before the old one is closed:
  if the new files do not load, the error says why and the machine is as
  it was (state, snapshots, breakpoints): fix the file and `reload`
  again. `open` and `hle` work the same way. The exception is a machine
  with a shared-object (`.so`) plugin: dlopen would hand back the copy
  already loaded, so the old machine is closed first, and a reload that
  fails leaves none open.
- **Protocol errors.** A `tools/call` whose arguments do not match the
  tool's `inputSchema` (a missing required property, a wrong type, an
  unknown property, a value outside an `enum`) is refused with JSON-RPC
  error -32602 before the tool runs; bounds (`minimum`, ...) are the
  tool's to check, as a tool error. A line that is not JSON, or is
  nested deeper than the parser follows, is -32700. Anything else that
  goes wrong outside a tool -- a result that cannot be encoded, a bug --
  is -32603 for that request, with a JSON line (`"event":
  "internal_error"`) on stderr; the server carries on.
- **Snapshots** in memory are cheap (the pages written since the one
  before). A file restore ends the in-memory tree, so the server first
  writes the in-memory snapshots out to files in its session directory;
  they stay listed and restorable.
- **The report** is on unless `open` says `report: false`. It counts
  every access outside RAM and ROM from `open` (or the last `reload`)
  on, across runs and restores.
- **`until_unmodelled`** stops after an access no model owns (exit code
  4 in the object). With `new_only` (the default) a run does not stop
  again at an address an earlier run stopped at, so a firmware polling an
  unmodelled register can be run past it.
- **stdout** carries only protocol messages: the server points the
  process's fd 1 at stderr, so nothing the emulator or a plugin prints can
  corrupt the stream. ladybug's own notes (`unmapped read ...`, a Lua
  `print`) come back in a run's `log`.

### Where an input goes: `dataflow`

```
snapshot {action: "save", name: "before"}
dataflow {sources: ["console"], branches: ["protocol_execute_line+0xe"], max_insns: 6000000, console_in: "$$\n"}
  -> labels: console[0..2] read by usart_getc from USART2.DR;
     decisions: serial_rx_hook, protocol_process, protocol_execute_line;
     branches[0].decided_by: ["console[0]"]; memory: 0x20000d10 <- console[0]
snapshot {action: "restore", name: "before"}
```

The run moves the machine on, as `run` does: snapshot first to ask again
from the same place. While it runs the tracker is attached (the
interpreter's exact form: several times slower); it is detached when the
run returns. With no `sources`: console, fuzz and every device read. A
branch's `decided_by` names the sources its condition depends on; empty,
no source reaches it. docs/json.md has the whole object.

### Which input gets there: `solve`

```
open {machine: "fz-heap-cm.json", image: "fz-sym-cm.elf", input_hex: "00000000000000000000000000000000"}
run {until_pc: "main"}
snapshot {action: "save", name: "main"}
solve {reach: "win_lin", solver: "none", max_insns: 200000}
  -> search: reached by query 0 (generation 1), input DIR/target-input.bin;
     queries[0]: check_lin+0xc flipped, fuzz[0] 0 -> 170, replay reached;
     the machine at win_lin, its fuzz input the answer
snapshot {action: "restore", name: "main"}
solve {flip: "check_lin+0xc#1", solver: "none"}
```

Where `dataflow` says which input bytes decide a branch, `solve` says
what they must be -- including where the input is not compared as it
came in (a checksum, `a*3 + b == K`), which a fuzzer's comparison
logging cannot pass. The run goes in the exact interpreter with an
expression beside every value the sources reached; `flip` negates one
branch under the path before it, `reach` searches (SAGE's generational
search: every branch of a run flipped, each answer run at once and
scored by the branches it covers anew, the best expanded next; a
branch's runs past `loop_bound` in one visit of its loop are not
flipped). Every answer is checked by ladybug's own evaluator and
replayed from the same start: a replay that does not take the branch
the other way is counted (`search.flips.sat_missed`) and is a bug, as is
a solver's answer that fails the check (`failed`): either makes the
result's `sound` false, with a `warning` naming the queries. The
queries and answers are files in the session's directory (`solve-N/`).
The machine moves on -- it is left where the last run stopped, at the
target when one is reached, the reaching input as its fuzz input:
snapshot first to ask again; a machine already on the target (`run
until_pc`) is reached at 0 instructions and stays. `fuzz` needs a machine
with `"unmapped": "fuzz"` (refused otherwise). `reach`, not `target`: `target` picks the
machine (`machines`). z3 on the PATH answers in one process for the
whole query (`push`/`pop`); without a solver the enumeration answers up
to 16 bits and the rest are `no-solver`, their SMT-LIB2 kept.
docs/json.md has the whole object.

### Going back: `reverse`

```
reverse {action: "start"}                         # keyframes every 1M, a log of every store
run {max_insns: 6000000}
reverse {action: "last_write", address: "0x20000d10"}   -> protocol_process+0xcc at instruction 71717
reverse {action: "registers", ago: 1000}          # the machine stays where it is
reverse {action: "last_change", register: "r4"}   -> debounce_isr+0x86 at 5550985
reverse {action: "goto", at: 71717}               # and stay there; `run` goes on from it
```

Instruction N is the state after N instructions retired (`retired`). A
replay (to answer a question, or a `goto`) is quiet: nothing reaches the
console or the log, the report does not count, breakpoints, watchpoints
and unmodelled stops are off; it sees the console input it saw the first
time (input given later is not seen early). Running from a point in the
past re-executes and prints again, as the firmware would. Editing
registers, memory or the console input drops the timeline's future; a
snapshot restore, a reset or a reload starts it again from there. The
store-logging hook takes the fast memory path away: runs on a timeline
are slower (GRBL's 6M instructions: 2.7 s against about 1 s). The pc has
no `last_change` (the state holds it only at block ends): ask
`last_write` of the stack, or a trace.

### Linked machines: `link`

```
link {action: "open", members: {a: {machine: "lm3s-link.json", image: "ping.elf", hz: 50000000},
                                p: {script: "pong.lua", args: {think_ns: 50000}}},
      links: [{kind: "uart", ends: ["a:uart1", "p:tty"], baud: 115200}], stop: "a"}
link {action: "run", for_ns: 3000000}        -> time_ns, ended, each member's stop, clock and new console
link {action: "log", end: "p:tty"}           -> the bytes that reached the peer, each with its clock
link {action: "snapshot", snapshot: "save", name: "mid"}
link {action: "run"}                         -> to the stop rule
link {action: "snapshot", snapshot: "restore", name: "mid"}
```

A set is the members of a link file -- machines, and scripted peers (a
Lua script in place of a machine) -- run on one clock in slices no longer
than the shortest link's latency ([link.md](link.md)). `open` takes a
link file (`file`) or its parts (`members`, `links`, `stop`, `quantum`:
relative paths are the server's, and the file is written in the
session's directory), builds every member at power-on and checks every
end; what cannot be set up is a tool error saying which member or link.
Several sets can be open (`set` names one; with one open it is the
default); none of them is the machine `open` made, and the one-machine
tools do not see them.

`run` advances set time: `for_ns` more, to `until_ns`, or with neither
until the link file's stop rule holds (a `timeout` of host seconds,
default 120, bounds it: a set that never stops leaves the state where it
was). The result is `ladybug.link-set/1`: `time_ns`, `ended` (`max_time`
or `stopped`), `exit_code`, each link's counts as `ladybug.link/1` has
them, and per member `kind` (`machine` or `peer`), `stopped`, its
`stop`, `clock`, `retired` and `pc` (a peer: `events`, and `error` when
its script failed), and `console`: what it printed since the last call
(`console_total` the whole length). A set whose rule has held stays
stopped; further runs return at once.

Each call is one `ladybug link` process: it restores the set's last
state (an `LBLINK` snapshot), runs, and saves where it ends. A set
restored runs on as the set that was saved would have -- the `link-snap`
gate check holds traces, link logs and pcaps to that -- so the pieces
are one run, and the same calls give the same bytes every time.
`snapshot` keeps named copies of that state (`save`, with `file` to
copy the `LBLINK` out as well -- if that cannot be written nothing is
saved; `restore`; `list`; `delete`): every member, what the links hold
in flight, and the link logs and pcaps as they were, so `log` after a
`restore` is of the restored state. A `run` that fails or is killed at
its `timeout` leaves the state, the logs and the pcaps as they were. `log` lists the ends with
the number of arrivals each has had and the links' pcap files; with
`end` (`"b:uart1"`) it decodes that end's link log, `limit` arrivals
from index `from`: the receiving member's `clock` at the arrival, `hex`,
and for a UART `text`. The link logs are whole after every run
(`set_end` is where the last one ended).

To look inside one member, replay it alone: `ladybug link FILE
--replay-member b --link-log DIR` (the `file` and the logs' directory
are in `log`'s result) reaches the state it had in the set, and for a
member whose only console receiver is its UART end `ladybug emu
--replay-input DIR/b.uart1.lbinput` runs it under the debugger. Not
yet: a set's members as `target`s of the one-machine tools (`open` here
takes no recorded input), and `fork`/`compare` of sets -- both need the
set behind the C API. A set stopped by a plugin's or a script's error
cannot be saved, so `run` reports the error and leaves the state before
it.

### Several machines and forks

```
open {image: "app.elf", svd: "part.svd"}            # main
run {until_pc: "HAL_RCC_OscConfig"}
snapshot {action: "save", name: "clocks"}
fork {from: "clocks", candidates: [{name: "a", machine: "r2/machine.json"},
                                   {name: "b", plugins: ["my_rcc.lua"]},
                                   {name: "c", hle: {library: "stm32_hal"}}]}
compare {goal: {output: "tick 2"}, run: {max_insns: 120000000}}   -> results ranked, best: "a"
keep {target: "a"}
```

A fork is a child process of the server: `os.fork` after restoring the
snapshot, so it starts as a copy-on-write image of the whole machine --
guest memory, devices, every in-memory snapshot -- and pays only for what
it changes (about 2 MiB for an STM32 firmware; a candidate with its own
machine file or plugins rebuilds the machine with the state kept, about
14 MiB). Forks run on separate cores: `compare` sends every fork its run
before reading any result. The ranking is the goal reached, then fewer
stuck polls, then more device-access sites (each machine's report
`summary`), then more console output. `keep` of a fork brings it into the
server's process (its state where it stopped, snapshots, breakpoints and
files), so it can be forked again; forks fork only from an in-process
machine. Every call on a fork's pipe carries an id its reply echoes, so a
reply left unread (a `compare` cut short) is never taken for a later
call's; a fork that died is waited for and its calls say it is gone.
POSIX only.
A fork's Lua timeout watchdog is off (the watchdog thread is not copied).

## The protocol

JSON-RPC 2.0, one message per line on stdin and stdout. Both eras of the
MCP specification are served:

- **2026-07-28** (the current revision): every request carries
  `_meta["io.modelcontextprotocol/protocolVersion"]`; `server/discover`
  answers with the supported versions; a request at a version not
  supported gets error -32022 with `data.supported`. Results carry
  `resultType: "complete"`.
- **2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05**: the `initialize`
  handshake (the server answers with the client's version if it is one of
  these, else 2025-11-25), `notifications/initialized`, batches (an array
  of requests) for 2025-03-26.

Methods: `initialize`, `server/discover`, `ping`, `tools/list`,
`tools/call`; `resources/list` and `prompts/list` answer with empty
lists. The server declares the `tools` capability only.

## `ladybug diff`

```sh
ladybug diff -M board.json fw.elf --ref qemu:riscv [--max-insns N] [--text]
ladybug diff fw.elf --ref qemu:riscv            # the preset's machine
ladybug diff -M board.json fw.elf --ref trace:good.lbt
```

One `ladybug.diff/1` object on stdout ([json.md](json.md)): the first
instruction (`index`, `pc`, `symbol`) where the two traces differ, both
register states and which registers differ, the device accesses ladybug
made in the `--window` instructions before it (from its binary trace;
and the reference's, when the reference is a binary trace), and the
`--last` instructions leading up to it. Exit 0 when the traces agree as
far as both go, 1 at a divergence, 2 on a bad command line, 3 when a side
produced no trace (`error` says why).

| `--ref` | The reference |
|---|---|
| `qemu:PRESET` | QEMU through the arch suites' oracles, configured as `tests/firmware/arch/run_arch.py` does: `v6m`, `dspvfp`, `v8m`, `v8m23`, `v81m`, `a32`, `v7a`, `a64`, `mips`, `mipsel`, `riscv`, `riscv64`, `xtensa`, `xtensa-lx106`, `x86`. Without `-M`, the preset's machine file. For `a32`, `v7a` and `a64` ladybug's two lines for a prefetch abort are folded into the oracle's one |
| `qemu-m:BOARD` | any Cortex-M board QEMU has (`oracle_qemu.py`'s log and format, `tools/qemu_trace_diff.py` is this), read as QEMU writes it: QEMU stops at `--max-insns`, at the done marker, after 10 s of quiet log (asleep in a WFI nothing wakes) or at `--timeout`, and `reference.stop` says which |
| `esp32c3`, `esp32` | Espressif's QEMU fork (`oracle_esp32c3.py`, `oracle_esp32.py`) |
| `oracle:SCRIPT` | any `tests/firmware/oracle_*.py`, with `--oracle-args` |
| `trace:FILE` | a recorded trace: text (`emu --trace`'s stderr, an oracle's `--trace-file`) or binary (`emu --trace-out`). The reference for a target only hardware runs |
| `hw:FILE` | device accesses recorded on real hardware (`ladybug.hw-trace/1`; `ladybug hwtrace import` converts a debugger log, an ITM capture or a logic analyser's export): compared per register and per bus transaction, not per instruction (`ladybug.hw-diff/1`, [hw-trace.md](hw-trace.md)) |

The traces are compared line by line in ladybug's text format
([trace-format.md](trace-format.md)): line *i* is instruction *i* with
the state it left. QEMU is run first, for `--max-insns`; ladybug then for
as many instructions as QEMU traced. The oracles come from
`$LADYBUG_SRC/tests/firmware` (`ladybug diff` sets it to the tree it was
built from).

`--console-in FILE` gives both sides' UART the file's bytes from the
start (`emu --console-in`; a `qemu-m:` board's serial input), for a
program that waits for input. The MCP `diff` tool does not take it yet.
QEMU would read that input on its main loop, beside the CPU, so how far
the guest had run when a byte arrived depended on the host's load; the
diff starts QEMU stopped, waits until it holds the input -- the first
byte in the UART, the next 32 in a mux chardev that hands the UART the
next byte inside the guest's read of the data register -- and only then
lets it run. Both sides then see the input in guest time, as ladybug's
UART has it: every byte waiting from reset. Input longer than 33 bytes
is exact only that far (QEMU refills the mux from the file on its main
loop); `reference.console_held` says how many bytes were held.

The MCP `diff` tool runs the open machine's files from reset; it is the
same function.
