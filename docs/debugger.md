# The debugger

`ladybug emu --debug` (`-i`) stops before the first instruction and gives
you a prompt; `--break ADDR` (`-b`, repeatable) runs until that address
instead. Both take the same commands, and so does `ladybug run -i` on a
KVM guest, which shares the REPL (`src/frontend/debugger.zig`) over a smaller set
of them.

    ladybug emu -M board.json -b main fw.elf
    ladybug emu -M board.json --debug --keyframe-every 10000 fw.elf

An address may be hex (`0x8000`), decimal, `pc` or `.` for the current
instruction, or the name of a symbol in the image (`b handle_packet`).
A blank line repeats the last movement command. The commands:

| | |
|---|---|
| `c` | continue: to a breakpoint, a watchpoint, or a stop |
| `s [n]` | step one instruction, or `n` |
| `r` | the registers (the trace's line, then the rest of the CPU state that is not zero) |
| `reg NAME VALUE` | set one register (`reg r0 0x10`, `reg pc 0x8000`) |
| `x [addr] [len]` | hexdump memory, default 64 bytes at the pc |
| `disas [addr] [n]` | disassemble, default 8 instructions at the pc |
| `set addr hex...` | write bytes (`set 0x20000000 de ad be ef`) |
| `b addr` / `db addr` / `bl` | set, delete and list breakpoints |
| `w addr [len]` | stop after a write to `[addr, addr+len)`, default 4 bytes |
| `rw addr [len]` | ...or a read; `dw addr` deletes, `wl` lists |
| `t [on\|off]` | the instruction trace, on stderr |
| `snap NAME` | take a snapshot, in memory |
| `restore NAME` | go back to one; `restore FILE` loads a snapshot file |
| `snaps` | list the snapshots, with their parents |
| `save FILE` | write the state now as a snapshot file |
| `rs [n]` | step *back* one instruction, or `n` |
| `rc` | continue *backwards* to the last breakpoint or watchpoint hit |
| `goto N` | go to instruction count N, forwards or back |
| `lw addr [len]` | what last wrote `[addr, addr+len)`, and when |
| | |
| `q` | quit (the guest does not finish) |

The guest's instruction count is the unit of time: `r` and every stop
report it, `goto` takes it, and `lw` answers in it.

## Breakpoints and watchpoints

A breakpoint stops the guest *before* the instruction at that address,
checked at every instruction boundary; the address need not be a block
start. `c` from a breakpoint gets past it.

A watchpoint stops it *after* the instruction that made the access, and
says which pc did it and what the value was:

    (ladybug) w 0x20000000
    watching writes of 0x20000000..0x20000004
    (ladybug) c
    ladybug: watchpoint: write of 4 byte(s) at 0x20000000, value 0xb3f34476
      (by pc=0x000002a6; now at pc=0x000002a8, 607 retired)

Watchpoints cover memory and devices alike, and a run with any of them
set runs every block in the exact form, so the state at the stop is
precise. They cost speed while they are set, and nothing when they are
not.

## Going backwards

Going forward, the debugger takes a snapshot every `--keyframe-every`
instructions (100000 by default) and logs every guest store. `goto N`
restores the nearest snapshot at or before N and replays to N; `rs n` is
`goto` n instructions back. The replay is exact -- the same instructions
with the same device timing -- and quiet: the guest's console output is
not printed again and the trace stays off.

    (ladybug) c
    ladybug: stop: wfi at pc=0x000002a8
    (ladybug) lw 0x20000000
    0x20000000..0x20000004: last written by instruction 607, pc=0x000002a6
      (4 byte(s) at 0x20000000, value 0xb3f34476); `goto 607` to be just after it
    (ladybug) goto 606
    ladybug: stepped to pc=0x000002a6 (606 retired)

A watchpoint fires wherever the bytes change, not only where an
instruction aimed: through a RAM alias or a Cortex-M bit-band window (it
reports the target byte), and when ladybug writes them on the guest's
behalf -- a peripheral plugin's DMA or flash page erase, or data
injection. Such a hit names the instruction underneath which it
happened, "through a peripheral", or says there was none.

`rc` goes back to the last breakpoint or watchpoint hit before where you
are: it replays the stretches between keyframes, newest first, and stops
at the last hit it finds. With a watchpoint set, that answers "what
changed this, and what did the machine look like then?" from the fault
that made you ask.

The REPL stays at a stop the guest cannot continue from -- a fault, the
end of `--max-insns` -- so you can step back out of it. `c` and `s` then
say so rather than doing nothing.

Changing the state by hand (`reg`, `set`, `restore`) makes the recorded
future wrong, so the debugger drops it: the timeline starts again from
where you are, and `goto` past that point is no longer offered.

A smaller `--keyframe-every` makes going back faster and uses more
memory: each keyframe holds the pages written since the one before it.
The store log is bounded (about four million stores) and keeps the
newest: past that the oldest are dropped, and `lw` says so rather than
reporting an ancient write as the latest.

## Snapshots

`snap NAME` and `restore NAME` work on an in-memory tree: each snapshot
holds the pages written since the one it was taken from, so they are
cheap to take and to go back to. `snaps` shows the tree:

    (ladybug)   #1@0             at 0 instructions, 0 page(s)
                * a              at 38 instructions, 2 page(s), from '#1@0'

`save FILE` writes a snapshot file (docs/snapshot-format.md) that
`emu --restore FILE`, `fuzz --start snapshot:FILE` and the debugger's
`restore FILE` all read. Restoring a file resets the timeline, since the
machine is no longer the run the keyframes describe.

## Scripting it

The REPL reads commands from standard input, so a session can be a
script; at the end of input the guest runs to its stop.

    printf 'b scribble\nc\nr\nx 0x20000120 64\nq\n' |
        ladybug emu -M board.json --debug fw.elf

## gdb, IDA, Ghidra

`ladybug emu --gdb [HOST:]PORT` serves GDB's remote serial protocol, with
the guest stopped before its first instruction (HOST defaults to
127.0.0.1; port 0 lets the system choose, and ladybug prints which).
`gdb PORT` in the REPL does the same from wherever the guest is, and comes
back to the REPL when gdb detaches.

    ladybug emu -M machines/virt-a53.json --gdb 1234 t_hello.elf &
    gdb -ex 'target remote :1234' t_hello.elf

The stub is this debugger under another front end: gdb's breakpoints are
its pc breakpoints (guest memory is never written), its hardware
watchpoints are watchpoints here, and `reverse-stepi`, `reverse-next`
and `reverse-continue` are `rs` and `rc` over the keyframes. The
registers are GDB's standard features for each core (`org.gnu.gdb.arm.m-profile`
with `.m-system` and `.secext`, `.arm.core` with `.vfp`/`.neon`,
`.aarch64.core`/`.fpu`, `.mips.cpu`/`.cp0`, `.riscv.cpu`/`.csr`,
`.i386.core`/`.sse`), so gdb's own names apply. Memory is read through
the MMU as the core would read it now; `monitor phys on` makes addresses
physical. Any other `monitor` line is a command for this REPL (`monitor
goto 1234`, `monitor snap here`, `monitor lw 0x20000100`), and `monitor
icount` says how many instructions have retired. A `monitor` command
that moves the guest moves it under gdb's register cache: `maint flush
register-cache` after it. Ctrl-C stops a `continue`.
