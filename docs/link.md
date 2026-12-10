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
  file's peripheral names). A device is the end of one link at most.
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
at. `--replay-member M --link-log D` builds member M alone and feeds its
ends from those logs; what it sends goes nowhere. It reaches the state
it had in the set, trace for trace. The log of a member's only console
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
