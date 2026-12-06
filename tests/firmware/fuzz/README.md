# Fuzzing ladybug: validation from a user's seat

This directory validates ladybug's fuzzing half (`ladybug fuzz`, standalone and
the AFL++ forkserver) against real firmware, following only the README's
fuzzing section. Everything here was built and driven the way the docs describe;
where the docs were insufficient, that is recorded as friction below.

## Layout

```
machines/           machine files (memory map + "unmapped": "fuzz")
  p2im-*.json          four P2IM targets from the Fuzzware set
  parser.json          ground-truth target, UART-driven
  parser-inject.json   ground-truth target, driven by an injection
src/                ground-truth firmware sources
  parser.c             length-checked packet parser with a planted overflow
  parser_inject.c      same overflow, reached directly for the injection demo
  hangtest.c           spins forever on one byte, to test hang recording
seeds/              fuzzing seeds
crashes/            tiny committed reproducers (parser-overflow.in)
build.sh            build the ground-truth ELFs (clang + ld.lld)
baseline_unicorn.py a plain-Unicorn snapshot-restore loop, for a speed baseline
```

Findings ELFs and `findings/` / `out/` directories are git-ignored.

## Start points

`ladybug fuzz --start SPEC` chooses where the snapshot is taken: `entry`
(the default), `pc=ADDR` or an ELF symbol name, `mmio=NAME` (the first
read of a machine-file region), or `snapshot:FILE` -- a snapshot written
by `ladybug emu --snapshot-at ... --snapshot-out FILE` or by the
debugger's `save`, so a campaign can start from a state reached by hand.
A `pc=` or `mmio=` start the boot never reaches is an error, not a silent
start from entry.

## Targets

Four documented Fuzzware/P2IM crash targets (their bugs are catalogued in
`firmware/images/fuzzware/04-crash-analysis/README.md`), plus a ground-truth
target I wrote with a planted, controllable bug so the fuzz loop can be
validated end to end.

| Target | Bug (per the paper) | Machine |
|---|---|---|
| p2im-cnc | crash #11/#18: stack OOB write / CNC input validation | `machines/p2im-cnc.json` |
| p2im-heat_press | crash #13: buffer overflow | `machines/p2im-heat_press.json` |
| p2im-plc | crashes #14-17: missing bounds checks | `machines/p2im-plc.json` |
| p2im-soldering_iron | crash #19: expired pointer use | `machines/p2im-soldering_iron.json` |
| parser (ground truth) | planted stack overflow gated by a magic byte | `machines/parser.json` |

The machine files use the README's `"unmapped": "fuzz"` model: every read of an
unmodelled peripheral returns the next bytes of the input. The memory maps come
from each target's Fuzzware `config.yml`.

## Beyond Cortex-M (PLAN.md M23 FZ-1)

`ladybug fuzz` drives any frontend's core. `arch/` has one target,
`arch/target.c` (a packet parser whose length check is the packet's, not
the 16-byte buffer's, so a long packet overwrites the function pointer it
then calls), built by `make -C arch` for AArch64, RV32, MIPS (big-endian)
and Xtensa dc233c with each arch suite's toolchain and runtime, and for
the ESP32-C3 as an ESP image the mask ROM boots from flash
(`arch/esp_image.py`). The bare targets read their input from an
unmodelled device (`machines/fz-*.json`, `"unmapped": "fuzz"`); the C3's
comes through UART0's receive FIFO (`"rx": "fuzz"` on its uart in
machines/esp32c3.json). `--seed N` and `--stop-on-crash` make a campaign
reproducible: the same seed, corpus, image and budget find the same input
at the same exec.

```
make -C arch
ladybug fuzz --machine machines/fz-rv32.json --corpus SEEDS --out out \
    --seed 2 --iters 20000 --max-insns 20000 --stop-on-crash arch/build/fz-rv32.elf
ladybug emu --machine machines/fz-rv32.json --input out/crashes/id-000001 \
    --stop-on-fault arch/build/fz-rv32.elf
```

tests/firmware/fuzz_check.py runs each family's campaign (twice), its
replay, a short MMIO-model discovery run and the Cortex-M parser campaign
against recorded results; it is the gate's `fuzz` check.

## A booted system (PLAN.md M23 FZ-2)

Boot once, snapshot where the program under test asks for input, and fuzz
from there: each exec restores the snapshot (dirty pages, every device's
state, the core, the clock) and feeds the input to the console UART.
Under an OS a crash is not a stop -- page faults are normal, so faults are
delivered -- and a program that has handled its input asks for more
instead of stopping; what the guest prints decides both. Three options do
it, on `emu` and `fuzz` alike:

- `emu --snapshot-at output=TEXT --snapshot-out F`: snapshot where the
  console first prints TEXT (the target's prompt).
- `--console-input` (fuzz): the input is the console's receive data (a UART
  with `"rx": "console"`), all of it there when the exec starts; `emu
  --console-in FILE` replays it.
- `--crash-output TEXT` / `--end-output TEXT`: an exec whose console prints
  TEXT is a crash (Linux's "unhandled signal") / ends there, ok (the
  prompt again).

The Linux target is `arch/target.c` built as a static RV32 user program
(`-DFZ_LINUX`, no libc) and packed with an inittab that runs it on the
console into an initrd (`arch/mkcpio.py`) that `machines/fz-linux-rv32.json`
hands the kernel (`"initrd"`, as QEMU's -initrd); the ESP-IDF one is
firmware/esp32c3/fuzz (`firmware/build_esp32c3.sh fuzz`), the same parser
reading UART0 through ESP-IDF's driver.

```
make -C arch build/fz-linux-rv32.cpio
ladybug emu -M machines/fz-linux-rv32.json IMAGE --snapshot-at "output=fuzz: ready" \
    --snapshot-out boot.snap
ladybug fuzz -M machines/fz-linux-rv32.json IMAGE --start snapshot:boot.snap \
    --console-input --deliver-faults --crash-output "unhandled signal" \
    --end-output "fuzz: ready" --corpus SEEDS --out out --seed 1 --stop-on-crash
ladybug emu -M machines/fz-linux-rv32.json IMAGE --start snapshot:boot.snap \
    --console-in out/crashes/id-000001 --deliver-faults \
    --crash-output "unhandled signal" --end-output "fuzz: ready"
```

(IMAGE is firmware/images/linux/riscv32/Image.) The ESP-IDF app's campaign
is the same on machines/esp32c3.json with its flash.bin, without
`--deliver-faults`: the wild call's fetch is the crash.
tests/firmware/fuzz_boot_check.py (the gate's `fuzz-boot`) runs both,
twice, against recorded results, and replays each find from the snapfile
in a fresh process to the same stop and instruction count;
`bench.py --fuzz` reports their executions per second.

## How to run

```
# standalone (needs nothing installed)
ladybug fuzz --machine machines/p2im-cnc.json --corpus seeds --out findings \
    --max-insns 200000 <CNC.elf>

# AFL++ forkserver (afl-fuzz 4.10a here needs an isolated libpython on the path)
LD_LIBRARY_PATH=<dir with libpython3.11.so.1.0> AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
  afl-fuzz -i seeds -o out -- ladybug fuzz --afl --machine machines/p2im-cnc.json \
    --max-insns 200000 <CNC.elf> @@
```

## Results

### Standalone, ~10 min each (ladybug @ bcec960, 4 targets concurrent on 24 cores)

| Target | execs | execs/s | edges | queue | crashes | hangs |
|---|---|---|---|---|---|---|
| p2im-cnc | 562k | 937 | 223 | 66 | 0 | 9912 |
| p2im-heat_press | 926k | 1545 | 195 | 41 | 0 | 0 |
| p2im-plc | 1648k | 2748 | 425 | 85 | 0 | 15331 |
| p2im-soldering_iron | 392k | 656 | 94 | 3 | 0 | 0 |
| parser (ground truth) | 1126k | 18805 | 36 | 6 | **1** | 0 |

### AFL++ forkserver, 10 min each (concurrent)

| Target | execs | execs/s | edges | corpus | stability | crashes | hangs |
|---|---|---|---|---|---|---|---|
| p2im-cnc | 82k | 136 | 259 | 94 | 100% | 0 | 0* |
| p2im-heat_press | 199k | 331 | 508 | 136 | 100% | 0 | 0 |
| p2im-plc | 72k | 119 | 826 | 175 | 100% | 0 | 0* |
| p2im-soldering_iron | 68k | 114 | 1268 | 291 | 100% | 0 | 0 |
| parser (ground truth) | 79k | 1316 | 25 | -- | 100% | **3** | 0 |

`*` the CNC/PLC hangs standalone found were not recorded by AFL at bcec960
(a known ladybug bug; fixed at 46d1b0f -- see below).

### Baselines

- **Unicorn snapshot-restore loop** (`baseline_unicorn.py`, same CNC map, full-RAM
  restore, under the same contention): **554 execs/s**. ladybug's dirty-page
  restore gives **937 execs/s** on the same target -- faster, as designed.
- **AFL forkserver is ~7-20x slower than standalone** (136-331/s vs 656-2748/s):
  it forks a fresh child per exec instead of restoring a snapshot in-process.
  The parser shows the gap on a tiny target: 1316/s (AFL) vs 18805/s (standalone).
- **AFL vs standalone coverage**: AFL's mutation/scheduling found far more edges
  despite the lower rate (soldering_iron 1268 vs 94, plc 826 vs 425), because
  standalone burned most execs re-hitting hangs.
- No paper-number comparison is meaningful here: Fuzzware reaches these bugs with
  per-pc MMIO models and periodic interrupt injection that ladybug does not have
  (see below), so the campaigns are not measuring the same thing.

### Determinism

- **20 runs, same input, `emu --trace`**: byte-identical (1 distinct trace).
- **AFL stability 100%** on every target: the forkserver is fully deterministic.
- **Crash reproducibility**: the planted crash reproduces `stop: lockup` 5/5 runs.

### Ground-truth crash and injection

- The standalone fuzzer and AFL both **find the planted overflow** in `parser`
  from seeds that do not contain the magic byte, and the crash
  (`crashes/parser-overflow.in`, 224 bytes) reproduces deterministically:
  `ladybug emu --machine machines/parser.json --input crashes/parser-overflow.in parser.elf`
  -> `stop: lockup at pc=0x0000015c`.
- **Injection** (`machines/parser-inject.json`, `parser_inject.elf`): with
  `fuzz --start pc=<parse>` the fuzzer snapshots at the parser entry, writes each
  input into the packet buffer, and fuzzes only the parser -- 17.6k execs/s, 303
  crashes. This is the "fuzz only the parser" path from the README.

## Why the P2IM targets found no crashes (triage)

Neither the standalone nor the AFL campaign reproduced the documented P2IM
crashes. This is **not** because the firmware is bug-free -- the bugs are real
and catalogued -- but because reaching them needs two things ladybug's
`"unmapped": "fuzz"` model does not provide, both feature gaps rather than
per-input artefacts:

1. **No periodic interrupt trigger.** The Fuzzware configs fire an interrupt
   every 1000 ticks (`interrupt_triggers`), which is how these interrupt-driven
   firmwares receive their attacker-controlled input. ladybug raises interrupts
   only when a modelled peripheral does; with everything unmapped, no interrupt
   ever fires, so CNC and PLC spin in their main loops waiting for an ISR that
   never runs -- which is exactly the flood of hangs above. The polled-input
   paths are reachable and get fuzzed, but the deep bugs sit behind the ISR.

2. **No structured MMIO models.** Fuzzware feeds fuzz bytes only where they
   matter and models the rest (a status register as a constant, a bit-extract,
   a passthrough), so its input maps compactly onto firmware state. ladybug
   feeds *every* unmapped read from the stream, so the same input byte lands on
   a different register depending on execution order, and the search space is
   far larger and less structured. The README's `constant`/`set`/`passthrough`
   builtin models help, but doing per-pc modelling by hand for a whole SoC is
   the work Fuzzware automates.

Feeding Fuzzware's own crashing inputs through ladybug does not reproduce the
crashes either, for the same reason: their byte order is defined against the
per-pc models, not ladybug's next-N-bytes stream.

## ladybug bugs / gaps this round found

Verified fixed at 46d1b0f (built and re-checked):
- **AFL never recorded hangs** at bcec960 (budget-hit exited 0). At 46d1b0f AFL
  records them: `hangtest.elf` yields `saved_hangs: 2`. A side effect worth
  knowing: on CNC/PLC, where *every* seed hangs, AFL now aborts with "We need at
  least one valid input seed that does not crash" -- a direct consequence of gap
  (1) above.
- **`--vector-table`** now lets uTasker (vector table at 0x0800c080) boot; it
  runs 5M instructions instead of the round-2 busfault at 0xfffffffe, then stops
  on a missing DSP/VFP instruction (already-known gap).
- **Older-ABI plugins load** on the newer host.

New at 46d1b0f, worth a triage caveat:
- **Unmodelled-peripheral faults now surface as `lockup`.** At 46d1b0f, CNC with
  no input reaches `HardFault_Handler` and stops `lockup` (at bcec960 it ended
  `input-exhausted`). Good for catching real faults, but here the fault comes
  from reading unmodelled peripherals returning junk, not a firmware bug -- so a
  fuzzer at HEAD will report **false-positive crashes** from missing device
  models. Triage on these targets must separate "crashed in the firmware's own
  logic" from "faulted because a peripheral was unmodelled"; the crash pc
  (a HAL/driver read vs a real overflow) is the tell.

Still open:
- **`emu` ignores `injections` and rejects `--start`.** Injections apply only in
  `fuzz`, so a crash found by injection cannot be replayed with
  `emu --input`; the only way to reproduce is to re-run `fuzz`.
- **Memory-safety crashes can look like hangs.** A corrupted return address is
  delivered as a BusFault -> HardFault; if the handler spins (or the vector is
  unpopulated) the run ends in `max-insns` (a hang), not a crash, unless a
  handler faults again into `lockup`. There is no `--stop-on-fault` in `fuzz`
  mode, only in `emu`, so the fuzzer cannot be told to treat the first fault as
  the crash.
- **A 32-bit MMIO read consumes 4 input bytes**, so a driver that reads a byte
  register as a word eats 4x the input and only the low byte is used. Undocumented,
  and it makes seed sizing non-obvious (a target needing N reads needs 4N input
  bytes before it even reaches the interesting code).

## Docs / UX friction

- The README's fuzz section documents `--corpus/--out`, `--afl` and injections,
  but not `--start`, `--iters`, `--max-insns` or `--map-size`; I had to read
  `src/frontend/cli.zig`. `ladybug fuzz --help` prints "unknown option" instead of usage.
- Injection is shown as a machine-file `"injections"` block, but making it work
  also needs `fuzz --start pc=<addr>` so the snapshot is taken there, and the
  firmware must be able to *reach* that pc during the boot-to-snapshot phase --
  which a fuzz-input-driven read loop cannot, since no input is fed during boot.
  A driver that blocks in `recv()` works; a bare read loop does not. This
  constraint is not documented.
- The AFL example does not mention that budget-hit inputs become AFL timeouts,
  so an all-hanging seed set aborts the campaign. A note (and a suggested
  `-t` timeout) would save confusion.
