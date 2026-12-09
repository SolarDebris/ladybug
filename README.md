# LADYBUG
## Documentation
- [The IR](/docs/ir.md)
- [The debugger](/docs/debugger.md) (both halves: `emu --debug`, `run -i`)
- [Instrumentation: Lua scripts, coverage, profiling](/docs/instrumentation.md)
- [Driving ladybug from Python](/docs/python.md) (and the C API in [`include/ladybug.h`](/include/ladybug.h))
- [The snapshot format](/docs/snapshot-format.md)
- [The trace format](/docs/trace-format.md)
- [Machine files](/docs/machine-file.md) and [peripheral plugins](/docs/plugins.md)
- [Machine-readable output (`--json`), the MMIO report, exit codes](/docs/json.md); rehosting a new image: [AGENTS.md](/AGENTS.md) and [the rehost skill](/.claude/skills/rehost/SKILL.md)
- [Behavioural diff of two firmware versions](/docs/bdiff.md) (`ladybug bdiff`)
- [Packaging: release builds, the wheel, the Docker image, one-command setup](/docs/packaging.md)

A hypervisor for reverse engineering and security research, in Zig. Point it at
a blob of x86 code and watch what it does: trace every instruction, break on
addresses, watch memory, log every device access, and snapshot the whole
machine so you can rewind and try again.

Built directly on KVM, so the guest runs on the real CPU at native speed rather
than being interpreted. No BIOS, no firmware, no device tree — ladybug puts the
vCPU straight into the mode you asked for, drops your image in memory, and
starts executing at the first byte.

## Status: an emulator for embedded firmware, and a KVM hypervisor

ladybug emulates embedded-device firmware and kernels for reverse
engineering -- ARM (Cortex-M, A32 and AArch64 to EL3), MIPS32, RISC-V
(32- and 64-bit, and the ESP32-C3), Xtensa and x86 -- and, on an x86 host,
also runs x86 guests on the real CPU through KVM. The two share an IR and a
snapshot format.

**The emulator** lifts guest code to an IR and interprets it against a machine
you describe in JSON, with peripherals from runtime plugins. It is built
for fuzzing (see below), and every architecture is checked against QEMU
instruction for instruction by a gate every commit passes. What boots:

| Architecture | Furthest it boots, against QEMU |
|---|---|
| ARM Cortex-M (v6-M to v8.1-M) | firmware test suites, MicroPython, a CNC controller |
| A32 / ARMv7-A | OpenWrt armsr armv7 to a shell |
| AArch64 | OpenWrt armsr armv8 (GICv2 or GICv3, 1 or 2 CPUs); TF-A, OP-TEE and Linux at EL2 |
| MIPS32r2 | OpenWrt on the Malta, both byte orders |
| RISC-V | Buildroot RV32 and RV64 Linux (1 or 2 harts), console QEMU's line for line |
| ESP32-C3 | ESP-IDF hello_world, console Espressif's QEMU fork's byte for byte |
| Xtensa | Linux on the lx60 (dc233c); the lx106 core |
| x86 | Linux on QEMU's microvm; SeaBIOS on the pc |

Several cores take turns as QEMU's round-robin TCG does, so runs stay
deterministic. See [The emulator](#the-emulator-embedded-firmware).

**The hypervisor** runs an x86 guest on the real CPU through KVM. Fast, and
everything you need to get a program *to* an interesting state:

```
ladybug run blob.bin                        # 64-bit, loaded at 1 MiB
ladybug run --mode real boot.bin            # 16-bit, loaded at 0x7c00
ladybug run kernel.elf                      # ELF, at its physical addresses
ladybug run fw.bin --mmio 0xfebf0000:0x1000:ram:nic --mmio-trace
ladybug run blob.bin --trace-regs --max-steps 200
ladybug run blob.bin -b 0x100007            # stops and drops into the debugger
ladybug run blob.bin --snapshot after.snap  # ...and save the machine
```

All three CPU modes, flat and ELF images, a 16550A serial port, a debug
console, MMIO regions with per-region policies, port I/O and MMIO tracing,
instruction tracing, software breakpoints, hardware watchpoints,
single-stepping, whole-machine snapshots, and an interactive debugger.

**The IR** is where a program gets taken apart. KVM shows you the exits and
nothing between them; you cannot ask what value an instruction computed, taint
a byte and watch it spread, or rewrite a block before it runs. Lifting to an IR
costs native speed and buys all of that.

Modelled on QEMU's TCG, closely enough that its `-d op` output and ladybug's
read the same way:

```
---- block 0000000000100000..0000000000100014  (10 insts, 9 temps)
 movi_i64 rax,$0x1
$L0:
 extract_i64 t4,rax,$0x0,$0x20
 extract_i64 t5,rbx,$0x0,$0x20
 add_i32 t4,t4,t5
 ext32u_i64 rax,t4
 guest_ld8u_i64 t6,rsi
 setcond_i32 zf,t4,$0xa,eq
 brcond_i64 zf,$0x0,eq,$L0
 exit_tb $0x0
```

Every frontend lifts to it; an optimiser and an x86-64 JIT with block
chaining run it. Machines are described in JSON and peripherals are
plugins -- Lua scripts or C-ABI shared objects -- loaded at runtime. On
top: instruction traces, snapshots and a snapshot tree, reverse
execution, a debugger and a GDB stub, coverage, taint, input record and
replay, and fuzzing. See §4 of [`PLAN.md`](PLAN.md) for the milestones
and what comes next.

[`PLAN.md`](PLAN.md) has the staged plan and the KVM gotchas worth knowing
before touching this code.

The tests that boot a real guest live in `tests/guest.zig` and skip themselves
where `/dev/kvm` is missing. They have been run on a KVM host and pass; they
are the only tests that prove the KVM layer works, so on a new machine:

```
zig build test --summary all          # look for "skip" in the output
```

## The emulator: embedded firmware

For firmware KVM cannot run -- ARM Cortex-M (ARMv6-M: M0/M0+/M1; ARMv7-M:
M3; ARMv7E-M with the DSP extension and FPv4-SP/FPv5 floating point: M4/M7;
ARMv8-M and v8.1-M), A32/T32 to ARMv7-A, AArch64 (EL0-EL3, stage 2),
MIPS32r2 in either byte order, RV32IMAC and RV64IMAC with M/S/U, Sv32 and
Sv39, the ESP32-C3, Xtensa (dc233c, lx106), and x86 in all three modes
with x87 and SSE (qemu64) --
ladybug lifts each block to its IR and interprets it, against a machine you
describe in JSON with peripherals loaded from plugins at run time:

```
make -C examples/cortex-m
ladybug emu --machine machines/lm3s6965evb.json examples/cortex-m/hello.elf
hello
stop: halt at pc=0x00000140
```

```
ladybug emu --machine M.json [--plugin P.lua|P.so]... [--trace] [--max-insns N] [--input FILE] FIRMWARE
```

- An ELF loads at its physical addresses; a flat `.bin` at the machine's
  flash. Boot is the Cortex-M way: SP and PC from the vector table. x86
  starts from the register state the machine file's `"entry_state"` gives
  (the reset vector without one), and a peripheral with `"io": PORT` sits
  on that port.
- `--trace` prints one line per retired instruction on stderr, registers as
  they are after it:
  `pc=00000084 r0=00000004 ... r12=00000000 sp=20010000 lr=ffffffff xpsr=01000000`.
  Guest output goes to stdout, so the two separate cleanly.
- The run ends with a `stop:` line. The reasons: `halt` (a semihosting exit,
  or a branch to itself nothing can interrupt), `wfi` (sleeping with nothing
  to wake it), `max-insns`, `bkpt`, `undefined-instruction`, `unmapped-fetch`,
  `mem-fault`, `invalid-state`, `lockup`, `fault-loop` (a fault handler
  spinning with nothing to preempt it), `reset-loop` (the guest reset itself
  too many times), `input-exhausted`, `lifter-error`, and `plugin-error` (a
  peripheral script raised an error; its traceback is on stderr). The faults among
  these count as a crash (exit 1). A SYSRESETREQ warm-resets the machine by
  default (RAM kept); `--stop-on-reset` stops instead (`reset-request`).
- Exit status: **0** a clean stop, **1** a guest fault (what a fuzzer counts
  as a crash), **2** bad usage, **3** ladybug could not set up or run the
  machine -- a bad machine file, a plugin that will not load, firmware that
  does not fit, a peripheral script that fails. A harness never mistakes a broken setup for a crashing input.
- Semihosting (`BKPT 0xAB`) is off unless the machine file says
  `"semihosting": true` or you pass `--semihosting`, as in QEMU: production
  firmware can contain that encoding for its own reasons.
- `--input FILE` is the fuzz input stream: what unmapped reads return under
  `"unmapped": "fuzz"`, and what a UART with `"rx": "fuzz"` receives.

**Machines** are JSON (`machines/`): memory regions (RAM, ROM, aliases), the
vector table, the NVIC's shape, peripherals, and what an unmapped access does
(`log`, `fault` or `fuzz`). `lm3s6965evb.json` follows the board QEMU models,
so the two can be compared -- `tools/qemu_trace_diff.py` does that, instruction
by instruction, and the example firmware matches it exactly.

**Peripherals are plugins**, usually Lua scripts: a model is a table of
`create`/`read`/`write`/`reset`/`tick` functions, with the instance's state
in a `self` table that ladybug snapshots on its own (see
[`docs/plugins.md`](docs/plugins.md) and
[`docs/machine-file.md`](docs/machine-file.md)). A plugin can raise
interrupts, print to the console, schedule timers, do DMA, act as a flash
controller and pull bytes from the fuzz input. `plugins/uart.lua` is a PL011
in about 100 lines; `"plugin": "uart.lua"` in a machine file finds it where
`zig build` installs it (`zig-out/lib`). Lua 5.4 is built in -- no system
Lua needed -- and scripts run sandboxed and deterministically. For speed or
existing C code, a plugin can instead be a shared object speaking the C ABI
in `include/ladybug_plugin.h` (`plugins/uart.c` is the same UART natively).

`ladybug disas --arch armv7m [--base ADDR] FILE` disassembles Thumb-2;
`--arch armv7em` adds the DSP and FP instructions, `--arch armv6m` shows what
a Cortex-M0 would decode (the rest as undefined); `--arch armv8a` is A64 and
`--arch mips32r2` (or `mips32r2el`) MIPS32, `--arch rv32imac` RISC-V32 and
`--arch x86-16`, `x86-32` or `x86-64` x86 in each mode, each printing what
capstone prints. The `--trace` line format
for every architecture is in [`docs/trace-format.md`](docs/trace-format.md).

Firmware need not be ELF: `ladybug emu` reads Intel HEX, S-records, U-Boot
uImages (gzip or not) and FIT images, and Android boot images, by their
contents. A raw dump goes to the machine's flash, or to `--base ADDR`, or to
`--base auto`, which finds the base from the image's own pointers (to strings
and function prologues), a Cortex-M vector table, or a Linux kernel header;
`--entry ADDR` says where a raw image starts. `ladybug inspect FILE
[--machine M]` shows the format, its header, the segments and the entry, and
for a raw image the base finder's candidates and scores.

## Fuzzing firmware

Fuzzing is built in, not bolted on: every guest access goes through one hook,
the engine keeps an AFL-style edge-coverage map, and a snapshot of the machine
(memory, device state and the CPU) restores in time proportional to the pages
an input dirtied -- a few page copies after a long boot. `ladybug fuzz` boots
once to a start point, snapshots there, and then per input restores, feeds the
input in, runs, and classifies the result (crash / hang / ok).

**Where the input goes.** Firmware reads its attacker-controlled bytes in one
of two ways, and ladybug feeds both from the same stream:

- *Through a peripheral it does not model.* Set `"unmapped": "fuzz"` in the
  machine file (or point a register at a `fuzz` model): every read of an
  unmodelled device returns the next bytes of the input. This is the
  Fuzzware/P2IM approach.
- *Through a buffer a driver fills.* Add an injection: at the pc where, say,
  `recv()` returns, write the input into the packet buffer and set `r0` to its
  length.

```json
"injections": [
  { "pc": "0x08001a20",
    "set":   [ { "reg": 0, "value": "input32" } ],
    "write": [ { "addr": "0x20004000", "len": 256, "from": "input" } ] }
]
```

**A standalone run**, needing nothing installed:

```
ladybug fuzz --machine machines/board.json --corpus seeds/ --out findings/ firmware.elf
  2000 execs, 27310/s, 41 edges, 0 crashes, 0 hangs
  ...
done: 50000 execs, 63 edges, 3 queue finds, 1 crash input(s) saved from 7 crashing exec(s)
```

New-coverage inputs land in `findings/queue/`, crashes in `findings/crashes/`.
Only an input that reached new code is written, so the directories hold
distinct paths rather than thousands of near-identical mutations: the
progress line counts crashing *executions*, the summary counts the inputs
kept.

**Where the campaign starts** is `--start`:

| | |
|---|---|
| `entry` | after reset, before the first instruction (the default) |
| `pc=ADDR` | the first time execution reaches that address; `ADDR` may be an ELF symbol (`--start pc=handle_packet`) |
| `mmio=NAME` | the first read of that machine-file region, so the driver's setup is inside the snapshot |
| `snapshot:FILE` | a snapshot file from `emu --snapshot-out` or the debugger's `save`: fuzz on from a state you got to by hand |

The boot must reach the start point the same way every time: it runs once,
before the first input.

**A booted system** (a Linux user program, an ESP-IDF app) is fuzzed from a
snapshot taken where it asks for input -- `emu --snapshot-at
"output=fuzz: ready" --snapshot-out boot.snap` stops where the console first
prints that -- with `--start snapshot:boot.snap --console-input` (each input
is the console UART's receive data), `--end-output TEXT` (the program
printing its prompt again ends the exec) and `--crash-output TEXT` (a
kernel's "unhandled signal" makes it a crash; with `--deliver-faults`,
since page faults are normal there). tests/firmware/fuzz/README.md has the
worked Linux and ESP-IDF campaigns (PLAN.md M23 FZ-2).

**A fault is a crash, and fuzzing stops at the first one** it hits on an input
(a mem fault, an escalated hard fault, a fault loop): the run classifies that
input as a crash rather than continuing into the fault handler. For firmware
whose fault handlers are part of normal flow, `--deliver-faults` runs them
instead, so only a lockup or hang ends the run. Replay a saved crash with
`ladybug emu --input CRASH` (add `--deliver-faults` to match a campaign that
used it); the emulator stops in fault-delivery mode so the crash reproduces at
the faulting instruction.

**Getting past checks: `--cmplog`.** A magic value or a length the input
must match takes havoc a long time to guess. With `--cmplog` each queue
entry is run once more with its compares logged -- the operands of every
compare-and-branch and flag-setting compare in the IR, so every frontend
has it, and the buffers of memcmp/strcmp-family calls, by symbol -- and
then as inputs that put one operand's bytes where the input held the
other's (input-to-state, after REDQUEEN, with its colorization: bytes that
do not decide the path are made unlike anything else first, so a compared
byte is found in one place). Every exec counts against `--iters` and the
stage takes no random numbers, so a campaign stays deterministic by seed.
FZ-1's five targets, from an all-zero seed, crash in 81 to 1,625 execs
with it and not in 20,000 without.

**Bugs that do not crash: `--sanitize`.** The allocator is hooked by
symbol (malloc/free/calloc/realloc, newlib's `_r` forms, FreeRTOS's
pvPortMalloc/vPortFree, Zephyr's k_malloc/k_free, ESP-IDF's heap_caps_*)
through the target's calling convention: each allocation gets 16-byte
redzones either side, and a free is held in a quarantine (the free that
releases it is a later one's, its argument swapped). An access to a
redzone is a heap-buffer-overflow, to a held chunk a use-after-free, a
second free a double-free; besides, a write to the image's code, an access
to an unmapped null page, and a write into the bottom of the running
FreeRTOS task's stack (from `pxCurrentTCB`). A finding ends the exec as a
crash, reported with the access and where the chunk was allocated and
freed; `ladybug emu --input CRASH --sanitize` replays it (`stop: sanitizer
...`, exit 1).

**Triage: `--triage`** (always under `--json`). After the campaign, its
crashes are bucketed by stop kind and a backtrace (a shadow call stack kept
in a replay), each bucket's input is minimised and the bug classified
(`bad-pc`, `write-what-where`, `read-out-of-bounds`, the sanitizer's kind,
...), into `findings/triage/<signature>/`; the MCP server's `fuzz` tool
returns the same. tests/firmware/fuzz/arch/heap.c is a target with a
planted overflow, use-after-free and double free none of which crashes:

```
ladybug fuzz --machine tests/firmware/fuzz/machines/fz-heap-cm.json --corpus seeds/ --out f/ \
    --iters 20000 --sanitize --cmplog --triage tests/firmware/fuzz/arch/build/fz-heap-cm.elf
...
crash 2: use-after-free, 13 exec(s) (first 3383), signature 026c78ec1c5df192, minimized 52 -> 52 bytes: f/triage/026c78ec1c5df192/minimized
  stop: sanitizer use-after-free write of 4 at 0x2000006c, pc=0x00000380; chunk 0x20000068 of 8 bytes allocated from 0x00000346, freed from 0x000003aa
  backtrace: 0x00000380 parse+0x118 <- 0x0000042a main+0x36 <- 0x0000044a Reset_Handler+0x6
```

**Per-site MMIO models** (`--mmio-models FILE`) make each `(pc, addr)` access
site draw only the bits the firmware uses; ladybug infers a model for each new
site from the lifted IR. The file passed to `--mmio-models` is read-only input;
discovered and inferred models are written to `--mmio-models-out` (which
defaults back to the same file). See [docs/machine-file.md](docs/machine-file.md).

**Under AFL++**, for real campaigns -- ladybug is the forkserver, AFL does the
scheduling, mutation and triage, with coverage shared through its own memory:

```
afl-fuzz -i seeds/ -o out/ -- ladybug fuzz --afl --machine machines/board.json firmware.elf @@
```

A crash becomes a signal AFL saves; a run that exceeds `--max-insns`
(default 1,000,000) blocks so AFL's `-t` timeout records it as a hang -- so
set `--max-insns` above a normal run but well under a runaway one. The
coverage map size follows `AFL_MAP_SIZE`. The forkserver currently forks per
input; a snapshot restore still makes each child cheap, but persistent mode
(reusing one process) is future work.

**When it gets stuck**, `--mmio-stats` shows which register the firmware is
polling and what it reads back, so you can model the one that gates progress
-- often with a built-in `constant`, `set` or `passthrough` model in the
machine file, no plugin needed:

```
ladybug emu --machine machines/board.json --mmio-stats firmware.elf
mmio-stats: address     w   reads  writes  first-pc   values
  0x40004018  4    9210       0  0x08000c22  0x90
  0x4000c000  4       0       6  0x08000118
```

## Building

Needs **Zig 0.16.0**. Earlier versions will not compile this — the `main()`
signature alone changed in 0.16.

```
zig build              # build
zig build test         # run the tests
zig build run -- --help
```

If your package manager does not have 0.16 yet, the official toolchain is also
on PyPI:

```
pip install ziglang && python -m ziglang version
```

For another machine -- an agent's sandbox, CI -- `tools/release.py build`
makes release tarballs and wheels for Linux x86-64/aarch64 and macOS,
`tools/docker/build.sh` a Docker image with QEMU and the oracles, and
`tools/setup.sh` installs any of them and registers the MCP server in one
command ([docs/packaging.md](/docs/packaging.md)).

To run anything, once there is something to run, you will need `/dev/kvm`:

```
$ ls -l /dev/kvm
crw-rw---- 1 root kvm 10, 232 ... /dev/kvm
$ sudo usermod -aG kvm "$USER"    # then log back in
```

Inside a VM that means nested virtualisation enabled on the host.

The example guests need `gcc`, `ld` and `objcopy`:

```
make -C examples
```

## How the KVM layer works

`src/kvm/abi.zig` is hand-written `extern struct`s rather than a `@cImport` of
`linux/kvm.h`, so ladybug builds and cross-compiles with no libc and no kernel
headers installed.

The usual risk with that — a struct quietly drifting from what the kernel
expects — is covered by `src/kvm/abi_verify.zig`, which `@cImport`s the real
headers and asserts every size, field offset, ioctl number, exit reason and
capability constant agrees. `build.zig` enables it automatically wherever
`/usr/include/linux/kvm.h` exists, and libc is linked for that test and nothing
else. Force it either way:

```
zig build test -Dabi-check=true
```

Request numbers come from `std.os.linux.IOCTL.IOR`/`IOW`/`IOWR`, which fold
`@sizeOf` of the payload type in at comptime — so an ioctl number cannot drift
from its struct the way a hand-encoded size can.

## Talking to ladybug from inside a guest

A freestanding guest needs no driver to be useful here:

| Port | Effect |
|---|---|
| `0x3f8` | 16550A serial. Guest output goes to ladybug's stdout. |
| `0xe9` | Debug console: one byte in, one byte out. The cheapest `printf` there is. |
| `0xf4` | Write a byte to stop the machine with that status. |
| `0xf0` | Control port: 1 trace on, 2 off, 3 dump registers, 4 break in. Reads back `LBUG`. |

Writing 1 to the control port is how you skip past setup you do not care
about: run at full speed until the guest reaches the interesting part, then
trace only from there.

Anything else reads as `0xff`, the way an unpopulated ISA bus does, and is
counted and reported. MMIO is declared with `--mmio`; undeclared MMIO reads as
zero and is still logged, because all-ones at a device address tends to be
taken for a pointer and sends the guest somewhere confusing.

## The debugger

A `--break`, a `--watch` or `-i` brings it up:

```
  c                     continue
  s [n]                 step one (or n) instructions
  r                     registers
  x [addr] [len]        hexdump memory (default: at rip, 64 bytes)
  b <addr>              set a breakpoint
  db <addr>             delete a breakpoint
  bl                    list breakpoints
  set <addr> <hex>      write bytes into guest memory
  t [on|off]            toggle instruction tracing
  snap <file>           write a snapshot
  restore <file>        load a snapshot
  q                     quit
```

Addresses are linear; `rip` or `.` means the current instruction, and a blank
line repeats the last movement command.

## Snapshots

`snap` and `restore`, or `--snapshot` and `--restore`, capture registers and
all of guest RAM. Park a guest just after a packer has unwrapped itself and
come back to that point as often as you like — which is also the shape a
snapshot-and-restore fuzzing harness wants:

```zig
var snap = try vm.snapshot(gpa);
defer snap.deinit();

for (inputs) |input| {
    try vm.restore(snap);
    try vm.memory.write(0x200000, input);
    switch (try vm.run()) {
        .triple_fault => std.debug.print("crash on {x}\n", .{input}),
        else => |other| std.debug.print("{any}\n", .{other}),
    }
}
```

Breakpoints are lifted for the capture and re-planted afterwards, so a snapshot
file holds the guest's own code rather than ladybug's `int3` bytes.

A KVM snapshot also keeps the MSRs the interpreter models, the debug
registers and the x87, MXCSR and XMM state (format version 3), and the
interpreter can carry on from one: `ladybug emu -M
machines/x86-bare-reset.json --from-kvm after.snap` puts its memory and
registers into the machine file's x86 machine (the image is optional). `ladybug
kvmcheck -M MACHINE IMAGE --tenths` checks the two agree: KVM runs the image
from the reset vector, single-stepping, and the interpreter, started from a KVM
snapshot at every tenth of the run, is compared with it register for register
after every step (tests/firmware/kvm_check.py runs it on tests/firmware/x86).

## Examples

`examples/` holds three freestanding guests, kept from the Rust tree because
they are plain x86 assembly with no host-language ties:

| File | What it is |
|---|---|
| `hello64.S` | 64-bit guest: writes to the serial port, then exits |
| `boot16.S` | a 16-bit boot sector, loaded at `0x7c00` |
| `mmio64.S` | touches a device address, to exercise MMIO tracing |

They assemble with `make -C examples` and are what the M2 acceptance criteria
in `PLAN.md` are written against.

## Layout

```
build.zig                build, test and run steps
include/ladybug_plugin.h the native (C ABI) plugin header
plugins/uart.lua         example PL011 UART plugin (Lua); uart.c natively
plugins/timer.lua        example timer plugin (Lua); timer.c natively
deps/lua/                Lua 5.4.9, vendored (MIT)
machines/                JSON machine descriptions
src/emu.zig              the emulator
src/emu/space.zig        address space: RAM, ROM, MMIO, aliases, one hook
src/emu/engine.zig       run loop, the frontend interface
src/emu/tbcache.zig      block cache: lookup, invalidation, code-write counts
src/emu/chain.zig        superblock traces, direct chaining
src/emu/coverage.zig     AFL-style edge coverage
src/emu/plugins/device.zig a peripheral instance: timers, IRQs, snapshots, ...
src/emu/plugins/lua_plugin.zig Lua plugins: the script API and sandbox
src/emu/plugins/plugin.zig native plugins: the C ABI loader
src/core/machine_file.zig machine descriptions
src/emu/system.zig       a machine file, assembled
src/arch/arm/common/     ARM T32: decode, disas, lift (shared by the profiles)
src/arch/arm/m/          Cortex-M: cpu, nvic (M-profile system model)
src/ir/interp.zig        the IR interpreter
tools/                   decoder/lifter differential tests, QEMU trace diff
tests/emu.zig            the emulator end to end
examples/cortex-m/       example firmware
src/main.zig             CLI front end
src/frontend/cli.zig     argument parsing
src/root.zig             library root -- the binary is a thin shell over this
src/kvm/machine.zig      memory + vCPU + the exit loop
src/kvm/mem.zig          guest physical memory
src/kvm/x86_64.zig       CPU modes, GDT, page tables
src/core/loader.zig      flat and ELF images
src/kvm/devices.zig      port I/O and MMIO buses
src/kvm/devices/serial.zig 16550A UART
src/kvm/devices/debug.zig exit port, debug console, control port
src/kvm/snapshot.zig     whole-machine save and restore
src/frontend/debugger.zig the interactive REPL
src/kvm/debugger.zig     the KVM machine under it
src/frontend/kvm_cli.zig run, info, snapshot FILE, kvmcheck
src/core/dump.zig        hexdumps
src/ir.zig               the intermediate representation
src/ir/op.zig            opcodes, operands, validation
src/ir/block.zig         temporaries, labels, translation blocks
src/ir/print.zig         TCG-shaped dumps
src/kvm.zig              the KVM layer
src/kvm/abi.zig          ABI: structs, ioctl numbers, exit reasons
src/kvm/abi_verify.zig   cross-check against linux/kvm.h
src/kvm/ioctl.zig        errno -> typed errors
src/kvm/system.zig       /dev/kvm
src/kvm/vm.zig           a VM: memory slots, vCPUs
src/kvm/vcpu.zig         a vCPU and its shared kvm_run page
tests/guest.zig          tests that boot a real guest
examples/                freestanding guest images
PLAN.md                  what gets built, in what order
```

Inspired by gamozolabs' work on snapshot fuzzing, and by how little of qemu you
actually need when the goal is to watch code rather than boot an OS.
