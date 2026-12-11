# ladybug from Python

Drive the emulator from a script: run firmware, read and write its
registers and memory, hook what it does, snapshot it and put it back.

```python
from ladybug import Machine

with Machine("machines/cortex-m-generic.json", "zig-out/bin/hello") as m:
    stop = m.run(1_000_000)
    print(stop, hex(m.pc), m.regs.r0, m.retired)
    print(bytes(m.console_output))      # b'hello\n'
```

The bindings are ctypes over the C API (`include/ladybug.h`), so there is
nothing to compile: they need `libladybug.so`, which `zig build` puts in
`zig-out/lib`. They are found there automatically from a checkout;
otherwise point `LADYBUG_LIB` at the library, or install it where the
loader looks.

    zig build                       # the library, the CLI and the examples
    PYTHONPATH=python python3 -c "import ladybug; print(ladybug.version())"

Everything here is the same machinery `ladybug emu` drives: the snapshots
of [docs/snapshot-format.md](snapshot-format.md), the hooks of
[docs/instrumentation.md](instrumentation.md), the traces of
[docs/trace-format.md](trace-format.md). Anything the CLI can do that is
not here is an omission, not a design decision.

## Opening a machine

```python
m = Machine("board.json", "firmware.elf")
```

A machine description (a path, or `machine_json=` with the JSON itself)
and an image. The rest is optional:

| | |
|---|---|
| `plugins=[...]` | peripheral plugins to load (`.lua` or `.so`), as `--plugin` |
| `plugin_dirs=[...]` | more places to look for plugins named without a path |
| `semihosting=True` | treat `BKPT 0xAB` as semihosting (default: the machine file's setting) |
| `stop_on_fault=True` | stop at the first fault instead of delivering it |
| `console=fn` | called with each chunk of the guest's output |
| `log=fn` | called with ladybug's own notes (and a script's `print`) |
| `input=b"..."` | the fuzz input stream (`--input`) |
| `console_in=b"..."` | bytes a UART receives (`--console-in`) |

Without `console=`, everything the guest prints is collected in
`m.console_output`, a `bytearray`. `m.close()` releases the machine
(writing any pending coverage file); `with` does it for you.

A machine file's peripherals usually name their plugins without a path
(`"plugin": "uart.lua"`). Those are looked for beside the machine file
first, then beside ladybug's own library -- `zig-out/lib`, where
`zig build` installs the plugins it ships -- so a machine file that works
with the `ladybug` binary works here with no extra arguments.
`plugin_dirs=[...]` adds directories to that list, and `plugins=[...]`
loads a plugin by path up front whatever a machine file says.

`m.reset()` is a power-on reset: the CPU and every peripheral, with the
instruction count back to zero. Memory keeps what the guest wrote --
hardware does not clear RAM either -- so a snapshot is how an exact
starting point is kept.

## Running

```python
stop = m.run(1_000_000)     # until something stops the guest (0: no bound)
stop = m.step(5)            # five instructions
stop = m.run_to(m.symbol("main"), 1_000_000)
```

Each returns a `Stop`: `kind` (a `StopKind`), `pc`, `addr`, `is_fault`,
and `text`, the line `ladybug emu` prints after `stop:`. A fault is not
an exception here -- it is a result, like any other stop. `m.retired` is
the instruction count and `m.request_stop()` ends the run in progress at
the next block boundary (it is safe from inside a hook).

## Registers and memory

```python
m.regs.r0 = 0
m.regs["pc"] = m.regs.lr & ~1
print(m.regs.names())        # r0..r15, the flags, sp, lr, pc, xpsr...
```

The names are the architecture's own, with `sp`, `lr` and `pc` for
`r13`..`r15`. `xpsr` (`cpsr` on the A profile) is composed from the flags
and the mode bits, so it reads but does not write: set the pieces
(`m.regs.zf = 1`). An unknown name raises `AttributeError` (or `KeyError`
through `m.regs[...]`).

```python
m.write(0x20000000, b"\x01\x02\x03\x04")
data = m.read(0x20000000, 4)
m.write_u32(addr, 0xdeadbeef)
value = m.read_u32(addr)
```

These are host accesses: no hooks fire, nothing counts as a guest access,
and a device address is refused (`BadAddress`) because reading a device
would change it. `m.regions` is the address map -- `name`, `base`,
`size`, `kind`, and `addr in region` -- and `m.symbol("name")` is an ELF
symbol's address, with the Thumb bit already off.

## Hooks

Each one takes a function and returns it, so it works as a decorator or a
plain call. The function is handed an `Event`.

```python
@m.on_block
def block(ev):              # before every basic block
    seen.add(ev.pc)

@m.on_pc(m.symbol("uart_putc"))
def putc(ev):               # before that instruction, every time
    print(f"putc({chr(m.regs.r0)!r}) from {m.regs.lr:#x}")

@m.on_write(0x20000100, 0x20000140)
def wrote(ev):              # after a guest write to those bytes
    print(f"{ev.addr:#x} <- {ev.value:#x} by {ev.pc:#x}")

@m.on_exception
def exc(ev):                # 1 entry, 2 return, 3 reset
    print(ev.exc_kind, ev.exc_number, hex(ev.from_pc), hex(ev.to))

@m.on_stop
def done(ev):
    print("ended:", ev.stop)
```

| | |
|---|---|
| `on_block(fn)` | before each basic block; `ev.pc` |
| `on_translate(fn)` | once per block lifted; `ev.pc`, `ev.pc_end`, `ev.insns` |
| `on_pc(addrs)` / `on_insn(addrs)` | before the instruction at one address or a list of them |
| `on_mem(lo, hi)` | after each guest access to `[lo, hi)` |
| `on_read(lo, hi)`, `on_write(lo, hi)` | the same, one direction |
| `on_exception(fn)` | an exception taken or returned from, or a reset |
| `on_stop(fn)` | once, when the run ends; `ev.stop` |

A memory event carries `addr` (where the access landed, after an alias or
a bit-band window), `size` (the bytes that changed there, so
`m.read(ev.addr, ev.size)` reads exactly what the access touched),
`value`, `pc` (the instruction that made it, 0 for one ladybug made for
the guest), and `is_write`, `is_mmio` and `is_host`.

Setting `m.pc` from an `on_pc` hook skips that instruction and the guest
goes on from wherever you put it: that is function hooking.

```python
@m.on_pc(m.symbol("delay_ms"))
def skip_delay(ev):
    m.pc = m.regs.lr & ~1       # return immediately
```

From inside a hook you may read and write registers and memory, set the
pc and ask for a stop. You may not start another run, reset the machine,
add or remove hooks, or save or restore a snapshot: those raise
`Reentrant`. The exception is `m.snapshot(...)` and `m.save(...)` from an
`on_block` hook, where the machine is at an instruction boundary -- there
they work, and from any other hook they are refused, because a snapshot
taken in the middle of an instruction would not resume the same way.
A hook that raises anything else stops the run, and the exception comes
out of the `run()` call that was in progress -- it is not swallowed.

Each registrar returns a `Hook`, decorator or not: it is callable, so a
decorated function still works as a function, and `hook.remove()` takes
it off (`fn.hook.remove()` reads the same way). `m.hooks` lists the ones
in place. Hooks cannot be added or removed from inside a hook -- that
rewires the engine while one of its hooks is running -- so change them
between runs; `Reentrant` says so, and the refused hook stays in place
(listed, called) until removed from outside. The machine keeps every
hook's C callback alive until it is closed, whatever happens to the
`Hook` object.

## Snapshots

```python
m.snapshot("before")         # kept in memory, cheap
...
m.goto("before")             # back, exactly

m.save("run.lbs")            # the whole machine, to a file
m.load("run.lbs")
```

An in-memory snapshot holds the pages written since the one it was taken
from, so taking one costs very little. A file is the format in
[docs/snapshot-format.md](snapshot-format.md), and a restore across
processes is exact; one taken on a different machine file, image or
plugin set is refused unless `force=True`.

## Traces, coverage and scripts

```python
m.trace_text("run.trace")    # one line per instruction (None: off)
m.trace_binary("run.lbt")    # the binary trace
m.coverage("run.drcov")      # block coverage, for Lighthouse or Ghidra
m.script("count.lua")        # a Lua analysis script, alongside your hooks
```

Coverage is written when the machine is closed, or by
`m.write_coverage()`. A Lua script's `print` goes to `log=`, with
ladybug's other notes.

## An agent's session

What `ladybug mcp` ([mcp.md](mcp.md)) is built from, C API version 2
(`lb_api_version() >= 2`; against an older library these raise
`Unsupported`):

```python
m.add_breakpoint(m.symbol("main"))      # stop before it: StopKind.BREAKPOINT
wid = m.add_watchpoint(0x40011004, 4, writes=True)   # after: WATCHPOINT
m.stop_on_output("login: ")             # OUTPUT, at the block boundary after
m.console_input(b"root\n")              # more bytes for the UART

m.report_enable("part.svd")             # the peripheral report from now on
m.stop_on_unmodelled(True)              # UNMODELLED: an access no model owns
stop = m.run(5_000_000)
obj = m.stop_json()                     # the run as ladybug.emu/1 (docs/json.md)
rep = m.report()                        # ladybug.mmio-report/1

m.history()                             # keep recent_blocks for stop_json()
m.disassemble(m.pc, 8)                  # ladybug.disas/1 objects
m.symbol_at(0x08000412)                 # "main+0x12", or None
m.symbols("uart", limit=20)             # [{"name", "addr", "size"}, ...]
```

| | |
|---|---|
| `add_breakpoint(pc)`, `remove_breakpoint(pc)` | a run stops before the instruction at `pc` (not the first of a run, so a run resumed there gets past it) |
| `add_watchpoint(addr, size, reads=, writes=)` -> id, `remove_watchpoint(id)` | a run stops after the instruction whose access touched the range, where it was issued or where it landed; `stop.addr` is the address |
| `stop_on_output(text)` | runs end once the console has printed `text` (None: off) |
| `console_input(data)` | appended to what the UART has still to deliver |
| `report_enable(svd=None)`, `report()` | `emu --mmio-report` for a live machine: every access outside RAM and ROM from now on |
| `stop_on_unmodelled(on, new_only=True)` | `--stop-on unmodelled` per run; with `new_only`, not again at an address a run already stopped at |
| `stop_json()` | the last run as the `ladybug.emu/1` object `emu --json` writes, `console` empty |
| `history()` | from now on keep the last blocks entered, for `recent_blocks` |
| `disassemble(addr, n)`, `symbol_at(addr)`, `symbols(filter, limit)` | the disassembler and the image's symbols |

The stop kinds these add are `StopKind.BREAKPOINT`, `WATCHPOINT`,
`UNMODELLED` and `OUTPUT`; in `stop_json()` they are `pc_breakpoint`,
`watchpoint`, `unmodelled` and `end_output`.

## Going back, and where data goes

C API version 3 (PLAN.md M28 AN-1, AN-2; MCP's `reverse` and `dataflow`):

```python
m.timeline_enable(1_000_000)            # keyframes, and a log of every store
m.run(6_000_000)
m.last_write(0x20000d10, 1)             # ladybug.last-write/1: who wrote it, when
now = m.retired
m.seek(now - 1000); r0 = m.regs.r0      # the machine 1000 instructions back
m.seek(now)                             # and here again (a restore)
m.last_change("r4")                     # ladybug.last-change/1
m.timeline()                            # ladybug.timeline/1

m.dataflow_begin(["console"], branches=[0x08003c36])
m.run(6_000_000)
flow = m.dataflow()                     # ladybug.dataflow/1
m.dataflow_end()
```

| | |
|---|---|
| `timeline_enable(every=0)`, `timeline_disable()`, `timeline()` | a timeline from now on: a keyframe every `every` instructions (0: 1,000,000) and the store log; runs are slower while it is on |
| `seek(n)` | the machine at instruction count `n`, between the timeline's start and the furthest instruction run (quiet: nothing printed, reported or stopped at on the way) |
| `last_write(addr, size=1, count=1)` | the newest stores to the range |
| `last_change(reg, max_back=0)` | the last instruction that changed `reg` (not the pc) |
| `dataflow_begin(sources, branches)`, `dataflow()`, `dataflow_end()` | a data-flow query: sources `console`, `fuzz`, `devices`, `mmio:ADDR[+LEN]`, `mem:ADDR+LEN[:bytes]` |

Registers, memory or console input written by hand drop the timeline's
future; `goto`, `load` and `reset` start it again.

C API version 4 (PLAN.md M33 FT-13; MCP's `solve`): which input takes a
branch the other way, or reaches an address.

```python
m = Machine("fz-heap-cm.json", "fz-sym-cm.elf", input=bytes(16))
m.run_to(m.symbol("main") & ~1, 100_000)
r = m.solve("/tmp/q", target=m.symbol("win_lin") & ~1, solver="none")   # ladybug.solve/1
r["search"]["reached"], r["search"]["input"]
```

| | |
|---|---|
| `solve(dir, flip=None, target=None, sources=(), max_insns=1_000_000, timeout_ms=None, max_queries=None, loop_bound=None, solver=None, mmio=False)` | a concolic query from here: `flip` (`"ADDR[#N]"`) or `target` (an address: the generational search), the `sources` (`fuzz`, `fuzz:STREAM` for a typed input's named stream, `console`, `mem:ADDR+LEN`; none: fuzz) symbolic; the queries and answers go to `dir`. `mmio=True` is `emu --sym-mmio`: the unmodelled peripheral reads are modelled first (`r["mmio"]`), the models are the query's and go with it (later runs read as before); `goto` a snapshot brings back the fuzz input it was taken with. The runs are quiet; the machine is left where the last one stopped (at the target, if reached, the answer its fuzz input; one already on the target is reached at 0 instructions). `r["sound"]` is false when an answer cannot be trusted (`r["unsound"]` names the queries). Refused while a timeline or a data-flow query is on, and for `fuzz` on a machine without `"unmapped": "fuzz"` (`SetupError`); `max_insns` from 1 |

## Errors

Every failure raises a subclass of `LadybugError`, which carries the C
status in `.status`: `SetupError` (the machine or image), `ArgumentError`,
`NoMemory`, `FileError`, `BadAddress` (not memory, or not writable),
`Refused` (a snapshot of something else), `Reentrant`, `RunEnded`,
`PluginError`, `Unsupported`. `LibraryNotFound` means the shared library
itself was not found, and says where it looked.

A machine whose file says `"schedule": "threads"` (each core on its own
host thread, not exact: docs/machine-file.md) runs, reads and writes
registers and memory, takes console input, `stop_on_output` and the
history, and answers the symbols and the stop; everything else --
`step`, `run_to`, `reset`, the hooks, traces, coverage, scripts,
snapshots, breakpoints, watchpoints, the report, the timeline, data
flow -- raises `Unsupported` saying `... is not available with
"schedule": "threads" (not exact)`. A machine file whose `"hle"` or
`"injections"` a threads run cannot honour fails to open
(`SetupError`).

## Tests

`python/tests` is a pytest suite over all of the above, against the
example firmware in the checkout:

    zig build && python3 -m pytest python/tests

Without a build it skips rather than fails. It is also one check in the
per-commit gate (`tests/firmware/percommit.py --only python`), which
runs it through `tools/pycheck.py` against the build it made. Where the
system Python has no pytest, point `LADYBUG_PYTHON` at an interpreter
that does, or make a venv in the repository:

    python3 -m venv .venv && .venv/bin/pip install pytest

`pip install ./python` installs the package itself; it still finds the
library through `LADYBUG_LIB` or a checkout's `zig-out/lib`.
