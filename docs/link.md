# Linked machines

`ladybug link FILE` runs several machines in one process on one clock,
joined by links (PLAN.md M33 FT-12; src/core/linkset.zig). Each member is a
machine file and an image, booted as `ladybug emu` boots them; the machine
files do not change. Stage 1 has UART links; Ethernet, CAN, a 2.4 GHz
radio, scripted peers and snapshots of a set come later (PLAN.md FT-12).

```sh
ladybug link pair.json --max-time 50ms
ladybug link pair.json --json --trace-dir T --link-log L > run.json
ladybug link pair.json --replay-member b --link-log L --trace-dir T2
```

## The link file

```json
{"link": 1,
 "quantum": "auto",
 "members": {
   "a": {"machine": "lm3s6965evb-link.json", "image": "ping.elf", "hz": 50000000},
   "b": {"machine": "lm3s6965evb-link.json", "image": "pong.elf", "hz": 50000000}},
 "links": [{"kind": "uart", "ends": ["a:uart1", "b:uart1"], "baud": 115200, "delay_ns": 0}],
 "stop": "all"}
```

Paths are relative to the link file. Members run in the file's order,
which changes nothing but the order of the work.

- `hz`: how many machine ticks (instructions, and the time skipped asleep)
  a second a member without a timebase runs. Required without one,
  refused with one (the machine's `timebase` is its time).
- `quantum`: the slice, in ns, or `"auto"` -- the least latency of the
  links (1 ms with none). Never longer than a link's latency: a byte sent
  in a slice cannot arrive before it ends. `--quantum` overrides it.
- `links`: a `uart` link joins two devices, `member:device` (the machine
  file's peripheral names), never a device to itself. A device is the end
  of one link at most. Any peripheral with a plugin model can be an end
  (a `"builtin"` one cannot: it has no console): the link takes what it
  writes to its console and answers its console input. Stage 1 checks
  UARTs only -- uart.lua's PL011 -- and that is what an end is for; a
  device that never uses its console carries nothing.
  `baud` (default 115200) sets the character time (10 bits); `delay_ns`
  adds to it. The latency is the two.
- `stop`: `any` (default: at the boundary after any member stops), `all`
  (after every member has), or a member's name. `--max-time T` stops at
  set time T (ns, or `us`, `ms`, `s` after the number) whatever the rule.

## Time

Set time is ns. A member's time is its machine clock times its timebase's
`tick_ns`, or its clock at `hz` (floored to the ns). Each slice, every
member that has not stopped runs until its time reaches the slice's end
(`Session.runUntil`): a core awake runs the instructions to it, one
asleep skips ahead to it at most -- the rest of the sleep is the next
slice's -- and with several cores the turn under way is cut there, as an
instruction budget cuts it. None of this can be seen by the guest: over a
link that delivers nothing, a member's trace is its solo `emu` trace (the
`link-uart` gate check runs corpus programs so). Then the links carry
what was sent.

**What sent and received does not depend on the slice.** Two rules make
it so:

1. A byte leaves at the time of the instruction that wrote it -- the
   member's clock to that instruction, even in the middle of a block --
   not the block's start a device reads its clock at (on a machine
   without exact time). A run cut inside a block resumes it in the next
   slice, so its start can lie in the slice before.
2. A slice ends before anything at its last tick: a member whose clock
   reaches the boundary stops there before the device deadlines due on
   that tick fire or an interrupt is taken (a sleep skips to the
   boundary and stops), so they come after the boundary's arrivals.

So a byte written at time t in the slice [B, B + Q) -- t >= B -- arrives
at t + L or later, and Q <= L puts that at or after B + Q, the boundary
it is put in at, where the receiver has answered no query at or after
its first tick. Each arrival is at the receiver's first tick at or after
its time, never pushed behind an answered query, whatever Q is: a
one-core member's run is the same for every slice length. (The
`link-uart` check's `slices` part: a store in a block a boundary cuts,
and one on a boundary's first tick arriving on a UART poll's tick, at
four slice lengths.) One exception remains: an instruction whose extra
ticks carry a member's clock past a boundary (a RISC-V WFI's TB tail)
leaves it there, and an arrival before its new clock waits for its next
query.

With several cores, QEMU's round-robin turns go on through the cuts. A
link's arrival arms no deadline in stage 1 (a UART model looks at its
input when it polls or when DR is read), so even a several-core member's
turns do not depend on the slice yet; a link kind that arms a device's
deadline at an arrival kicks the running core as any new deadline does,
and then the turns depend on the slice -- deterministic for a given link
file and slice, not the member's solo schedule. `"schedule": "threads"`
is refused.

## A UART link

What the end device writes to its console (`dev:console_write`, a native
plugin's `console_write`) goes on the wire, not to the console. Each byte
leaves when the line is free and no sooner than the sender's time, and
arrives a character time (plus the delay) after it leaves. What arrives
is the device's console input (`dev:console_read`, `console_pending`): at
each boundary the bytes on the wire are put into the receiving end's
timeline (src/emu/io/input_log.zig) at the first tick of the receiver's
clock at or after their arrival -- never before a query it has already
answered -- so the device sees a byte from its time on, whatever the
slice. A UART receives this way when its model takes console input:
uart.lua's PL011 with `"args": {"rx": "console"}`, which raises its
receive interrupt at its next poll (tests/firmware/link/lm3s6965evb-link.json
is machines/lm3s6965evb.json with that on UART1).

## Logs and replay

`--link-log D` writes each end's arrivals to `D/<member>.<device>.lbinput`,
an input log (docs: src/emu/io/input_log.zig's format) of the member's
machine file and image: a record per arrival at the key it was put in
at, and a last record of the set time the set ended at and why (its
stop rule, or `--max-time`). `--replay-member M --link-log D` builds
member M alone and feeds its ends from those logs; what it sends goes
nowhere. It runs until it stops on its own or reaches the set's end --
whatever the stop rule, which names members not there -- and so reaches
the state it had in the set, trace for trace; `ended` is the set's
reason. A member that is the end of no link has no log, and is refused
(it ran as `emu` runs it). The log of a member's only console
receiver is also `emu --replay-input`'s: `ladybug emu -M M IMG
--replay-input D/b.uart1.lbinput --trace` replays it with the debugger,
reverse execution and `diff` on one side without the other.

## Output

Text: each member's console, its stop and clock, the bytes each link
carried, and where the set ended. `--json`: one `ladybug.link/1` object
(docs/json.md). `--trace-dir D`: each member's trace (emu `--trace`'s
lines) in `D/<member>.trace` and its log lines in `D/<member>.log`.
`--state-hash`: emu's state hash per member. The exit status is the first
stopped member's (in the file's order), as emu's, or 0; 2 for a usage
error, 3 for a link file or member that cannot be set up.
