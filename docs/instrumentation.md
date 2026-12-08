# Instrumentation: Lua analysis scripts, coverage and profiling

A run can be watched and steered from outside the guest:

    ladybug emu -M board.json --script count.lua fw.elf
    ladybug emu -M board.json --coverage run.drcov fw.elf
    ladybug emu -M board.json --profile fw.elf

`--script` may be repeated; each script gets its own sandbox and they run
in the order given. All three are built on one set of hooks
(`src/analysis/instrument.zig`), the same ones the C API exposes, so what a script
sees is what any other observer would.

## A script

A script says what to watch and what to do about it. It is ordinary Lua
5.4, run once at the start to register its callbacks:

```lua
-- How often is this function called, and with what?
local calls = 0
on_pc(0x08003b04, function(cpu)
  calls = calls + 1
  if calls <= 3 then
    print(string.format("call %d: r0=%#x r1=%#x from lr=%#x", calls, cpu.r0, cpu.r1, cpu.lr))
  end
end)

-- What writes this buffer, and what does it hold afterwards?
on_write(0x20000ebc, 0x20000efc, function(cpu, addr, value, size)
  print(string.format("%#x <- %#x (%d bytes) at pc=%#x", addr, value, size, cpu.pc))
  print("  buffer now:", (mem:read(0x20000ebc, 16):gsub(".", function(ch)
    return string.format("%02x", ch:byte())
  end)))
end)

-- Make a function return at once (stub out a delay, skip a flash write).
on_pc(0x08001234, function(cpu) cpu.pc = cpu.lr & ~1 end)

on_stop(function() print("calls:", calls, "after", retired(), "instructions") end)
```

### What you can hook

| | |
|---|---|
| `on_pc(addr, fn)` | before the instruction at `addr`; `fn(cpu)` |
| `on_write(lo, hi, fn)` | after a write that touches `[lo, hi)`; `fn(cpu, addr, value, size)` |
| | where `addr` is where the write landed -- through a RAM alias or a bit-band window, and including writes ladybug makes for the guest (a peripheral's DMA, a flash erase, data injection) |
| `on_read(lo, hi, fn)` | the same for reads; `value` is what was read |
| `on_block(fn)` | before each basic block; `fn(cpu, pc)` |
| `on_exception(fn)` | `fn(cpu, kind, number, from, to)`: kind 1 entry, 2 return, 3 reset |
| `on_stop(fn)` | once, when the run ends |

A hook may be registered more than once for the same address, and several
scripts may watch the same thing.

A registration that can never fire is a warning on stderr, not a silent
no-op: an empty or backwards range (`on_write(0x100, 0x80, ...)`), or an
`on_pc` address with nothing mapped there. The run continues, since a
plausible address may simply belong to code that this run does not
reach.

### What a hook can do

`cpu` reads and writes the guest's registers by name, as the architecture
calls them -- `r0`..`r15`, and `sp`, `lr`, `pc` for `r13`..`r15`, plus
everything else in the CPU state (`nf`, `zf`, `cf`, `vf`, `control`,
`s0`..`s31` on an FPU core). The conventional names are each
architecture's own: `sp`/`lr` are `x2`/`x1` on RISC-V (also `ra`),
`r29`/`r31` on MIPS, `a1`/`a0` on Xtensa, `x30` (`lr`) on AArch64, and on
x86 `sp` is `r4` and `pc` is `rip`; `pc` is the state's own on RISC-V, MIPS,
Xtensa and AArch64. (Before PLAN.md M28 they were ARM's everywhere, so
`cpu.pc = x` on RISC-V set nothing.)

To replace a function wholesale -- its arguments read and its result set by
the calling convention, on every frontend -- use a high-level handler
(docs/hle.md) rather than an `on_pc` that sets the pc by hand.

Two names are composed rather than stored, and so are readable but not
writable: `cpu.xpsr` on Cortex-M (and `cpu.cpsr` on the A profile), which
are assembled from the flags and the mode bits. Write the parts instead
(`cpu.zf = 1`). `cpu.retired` is the instruction count, and is read-only
too. Writing any of the three says so and stops the run rather than
silently doing nothing.

```lua
cpu.r0 = 0            -- the function returns 0
cpu.pc = cpu.lr & ~1  -- ...and returns now (from an on_pc hook)
```

Setting `cpu.pc` from an `on_pc` hook skips that instruction and the guest
goes on from wherever you put it: that is function hooking. Setting it
anywhere else just sets a register.

`mem:read(addr, n)` returns `n` bytes as a string; `mem:write(addr, s)`
writes a string. Both are host accesses: they do not fire hooks, do not
count as guest accesses, and refuse device addresses (reading a device
would change it). With an MMU on, `addr` is virtual, mapped as the core
would map a read at that moment; a page the core cannot read is refused.

`stop()` ends the run, as `--max-insns` does. `retired()` is the
instruction count. `print(...)` writes to ladybug's standard output,
beside the guest's own console.

In a memory hook, `cpu.addr`, `cpu.value` and `cpu.size` are the access
as well, so a shared handler can be written once. `cpu.addr` is where
the access landed -- through a RAM alias, through a bit-band window --
and `cpu.size` is how many bytes changed there, so the three always
describe each other (`mem:read(cpu.addr, cpu.size)` reads exactly what
the access touched). `cpu.width` is the instruction's own access width,
which differs only for a bit-band write: a 4-byte store to the window
that moves one byte of the target.

### What a script cannot do

The sandbox is the one peripheral plugins run in (docs/plugins.md): base,
`string`, `table`, `math` and `utf8`, and nothing else -- no `io`, `os`,
`debug`, `package` or `coroutine`, no `load` or `require` of anything but
a sibling `.lua` file. Every callback runs under a budget of VM
instructions and of wall time and cannot exhaust memory, so a script
cannot hang the run; one that fails prints where it failed and ends the
run as `stop: plugin-error <script>: ...`, with exit code 3, so a script
that breaks cannot be mistaken for a run that finished. `math.random` is seeded the same way every time and
`pairs` visits string keys in a fixed order, so a script is as
deterministic as the run it watches.

### What it costs

Nothing when nothing is attached: an access with no hook on the address
space takes the same path it took before instrumentation existed, which
is measured on the MMIO-heavy `mmio-poll` bench (`tests/firmware/bench.py`),
where a 1% regression would show. With hooks:

- An `on_pc` hook forces the exact (unoptimised-state) form **only in the
  blocks that contain one of its addresses**; the rest of the program
  keeps running optimised.
- A memory hook takes the pages its range covers off the fast memory
  path, and leaves every other page on it.
- Measured on GRBL (`tests/firmware/instr_check.py`): a script with a pc
  hook on a function called 95587 times and a write hook on a 64-byte
  buffer costs about 1.5x on a 6M-instruction run.

An observe-only script does not change what the guest does: the
instruction trace of a run with one is byte-identical to a run without.

## Coverage

`--coverage FILE` writes every basic block the guest ran, in DynamoRIO's
`drcov` format, which Lighthouse (IDA, Binary Ninja) and Ghidra's
coverage plugins read directly:

    ladybug emu -M board.json --coverage run.drcov fw.elf
    coverage: run.drcov, 1843 block(s) in 2 module(s)

The modules are the image's executable segments -- one entry per segment,
not one spanning them all, so a block's address in the file is an offset
into the binary you opened in the disassembler and not an offset into the
gap between two segments. (Touching segments are merged into one module.)
The summary goes to stderr, with ladybug's other reports; the guest's
console keeps stdout to itself.
Blocks the guest ran elsewhere -- a ROM routine, code copied to RAM --
are counted and reported but cannot be named in a drcov file:

    coverage: run.drcov, 1843 block(s) (and 12 outside the image, which drcov cannot name)

One entry per block, not per execution: it is coverage, not counts. For
counts, use `--profile` or a script.

## Profiling

`--profile` reports where the instructions went, by ELF symbol:

```
profile: 6000000 instructions in 412 block(s)
     insns     share  blocks     entries   block runs  function
   3104511   51.74%      14       155120      1551200  protocol_execute_runtime (0x08003b04)
    872300   14.54%       9        43615       436150  serial_read (0x08004c10)
    ...
the hottest blocks (runs, not calls):
   1551200   25.85%      1551200  0x08003b1c  protocol_execute_runtime+0x18  (1 insns/run)
```

`entries` is how often the block at the symbol's own address ran, which
is the closest thing to a call count: it counts entries through the front
door, and misses a tail-call or a jump into the middle. `block runs` is
every execution of every block in the function, so a loop inside it makes
that column much larger. Neither is a call count, and the columns are
named for what they measure.

The share is of instructions offered to each block, which is within a few
instructions of the truth (a block cut short by an exception is counted
whole). An image with no symbols still gets the block listing, by
address.

## The same hooks from Zig and C

`src/analysis/instrument.zig` is the core: a `Hook` is a set of callbacks plus a
filter (which pcs, which address ranges), and a `Ctx` is what a callback
is handed -- registers by name, memory, the pc, `stopRun`, the log. The
engine settles any deferred writes before calling a hook, so the state a
hook sees is the state the guest has, and notices a hook that wrote the
code about to run. Part 5's C API and Python bindings expose this same
core.
