# Frontends: the contract an architecture meets

A frontend is one instruction set architecture as ladybug runs it: a
decoder and lifter that turn guest code into the IR (docs/ir.md), a CPU
that holds the state the IR works on and does what the IR cannot
(exceptions, interrupts, the MMU, timers), a disassembler, and the glue
that lets a session build it from a machine file. The engine
(`src/emu/engine.zig`) is generic over the CPU type, and the session
(`src/core/session.zig`) over the frontend: everything they need of an
architecture is in this contract, and nothing else about it is known
outside `src/arch/`.

The contract is checked at compile time. `src/emu/contract.zig` lists every
required declaration and every optional hook, with what each is for;
`Engine(Arch)` calls `contract.checkCpu(Arch)` and the session's `Slot(F)`
calls `contract.checkFrontend(F)`, so a missing or mistyped declaration is
a compile error that names it:

```
error: frontend contract_fail.Half does not meet the engine's contract (docs/frontends.md):
  missing pub fn pc -- the guest pc: half of the block cache key (used by engine.zig)
  fn mode: is fn (*contract_fail.Half) u32, expected fn (*Half) u64 -- everything that changes ...
```

Those lists are the authority; this page explains them. Two unit tests keep
them honest: every `@hasDecl` the engine, the session, the GDB stub and the
fuzzer make must name an entry in a list, and no shipped frontend may
declare a name within two edits of a hook's (`quietBoundry`, `nextdue`): a
hook spelt wrong is otherwise silently absent, and the engine quietly runs
without it.

## The shape of a frontend

`src/arch/mips/` is the smallest complete one (about 3,500 lines):

| File | What |
|---|---|
| `mips.zig` | the namespace: `cpu`, `lift`, `disas`, `Cpu`, `State`, `Frontend` |
| `cpu.zig` | `State` (an `extern struct` the IR's globals address) and `Cpu` (the engine's side of the contract) |
| `lift.zig` | `translate`: decode and lift a block into an `ir.Block` |
| `disas.zig` | the disassembler `ladybug disas` and the frontend's `listing` use |
| `frontend.zig` | the session's side of the contract: claims a machine file, creates the CPU, loads the image |
| `tlb.zig` | the MMU, installed as a `space.Mmu` |

Two types meet the contract: the **CPU** (`Engine(Cpu)`'s `Arch`), and the
**frontend namespace** (`Frontend`, one entry in `session.frontends`).

## How the lifter, the IR and the JIT fit

The engine looks a block up by `(pc(), mode())`. On a miss it calls
`translate(space, pc, mode, max_insns, block)`, which fetches through the
address space (so a fetch fault surfaces as `error.FetchFault`) and emits:

- an `insn_start pc, extra` before each guest instruction -- `extra` is what
  `restoreState` needs to resume mid-block (ARM's IT state, a MIPS delay
  slot);
- ordinary IR ops on globals (registers, flags) declared with
  `block.addGlobal(name, type, offset)` at offsets into `State`;
- `guest_ld` / `guest_st` for every guest access, so devices, the MMU,
  watchpoints and taint all see it;
- a `call` to a helper (an index into `helpers()`) for what the CPU must
  decide: a system register, an exception, WFI. A helper that delivers an
  exception sets the pc itself and reports it through `redirected()`; one
  that stops the guest leaves a `Stop` for `takeStop()`;
- an exit: `goto_tb` (a direct branch, which the engine may chain),
  `exit_tb`, or `lookup_and_goto_ptr`.

From there nothing is the frontend's: the engine verifies the block, runs
it in the exact interpreter while it is new or traced, then optimised
(`ir/opt.zig`) in the compact form (`ir/fast.zig`), then as x86-64 machine
code (`ir/jit.zig`), and joins hot chains into superblock traces
(`emu/chain.zig`). Each of those only reads the IR, so a frontend that
lifts correctly gets every backend for nothing. The optional hooks below
are what lets them go further safely: chaining past a block boundary
(`quietBoundary`), keeping the clock exact inside a trace
(`clockSyncHelper`, `nextDue`), dropping or rechecking blocks when the
translation changes (`takeTbFlush`, `takeRemap`, `codeEpochs`).

An architecture with an MMU installs a `space.Mmu` and folds everything
that changes what a VA means or how bytes decode (translation regime, ASID,
ISA state, endianness) into `mode()`, so the cache key stays correct.

## The CPU: required by the engine

| Declaration | For |
|---|---|
| `const engine_state: []const [2]u32` | the (offset, length) ranges of `State` that `pc()` and `mode()` read: what a chained jump must see written back |
| `fn stateBytes(*Cpu) []u8` | the CPU state the IR's globals address |
| `fn pc(*Cpu) u64` | the guest pc: half of the block cache key |
| `fn mode(*Cpu) u64` | everything that changes decoding or what a VA means: the other half |
| `fn restoreState(*Cpu, pc: u64, extra: u64) void` | put the CPU back at the start of an instruction after a mid-block stop, from its `insn_start` |
| `fn translate(*Cpu, *AddressSpace, pc: u64, mode: u64, max_insns: u32, *ir.Block) TranslateError!void` | lift a block |
| `fn helpers(*Cpu) []const interp.Helper` | the table the IR's `call` indexes |
| `fn takeStop(*Cpu) ?Stop` | why a helper stopped the guest (and clear it) |
| `fn redirected(*Cpu) bool` | did the last helper deliver an exception (set the pc itself)? |
| `fn trapUnalignedPtr(*Cpu) *const bool` | a live flag: do single unaligned accesses fault now? |
| `fn onMemFault(*Cpu, MemFault) ?Stop` | deliver a fetch, load or store fault as the architecture's exception (Data Abort, BusFault, TLB refill, #PF), or stop |
| `fn beforeBlock(*Cpu, *AddressSpace, now: u64, Settle) ?Stop` | between blocks: advance timers, take a pending interrupt |
| `fn isSleeping(*Cpu) bool` | is the core in WFI or idle? |
| `fn wakeDeadline(*Cpu, now: u64) ?u64` | the clock of the core's next self-wake, or null |
| `fn sleepStop(*Cpu) Stop` | the stop when the core sleeps and nothing can wake it |
| `fn writeTrace(*Cpu, *Io.Writer, pc: u64) !void` | one trace line, in the format the QEMU oracle's trace is compared in |

`self` may be `*Cpu` or `*const Cpu` throughout.

## The CPU: required by the session and the fuzzer

| Declaration | For |
|---|---|
| `const Core: type` | the core's part of a snapshot (its layout hash is in the snapshot file) |
| `fn saveCore(*const Cpu) Core`, `fn restoreCore(*Cpu, Core) void` | take and put it back |
| `fn destroy(*Cpu, Allocator) void` | free the CPU |
| `fn regSink(*Cpu) inject.RegSink` | register writes by name (`--set-reg`, the fault injector) |
| field `trace_events: ?trace.EventSink` | where the core reports exceptions and interrupts for a binary trace |

## The frontend namespace: required by the session

| Declaration | For |
|---|---|
| `name` | the architecture's name in traces and snapshots, and its core's tag (`"mips32"`) |
| `arch_names` | the machine file `"arch"` values it takes, for the message that refuses any other |
| `Cpu`, `State` | the CPU, and the state whose schema (`trace.schemaOf(State)`) names the registers in a trace |
| `status_reg`, `status(cpu)` | the register the core composes rather than stores (CPSR, SR), and reading it |
| `claims(desc)` | is this machine file this frontend's? |
| `create(setup)` | the CPU for the machine file, with the image loaded |
| `elfArch(cpu)` | the ELF machine its images are |
| `loadAddr(a)` | where an image segment linked at `a` is written |
| `reset(cpu, entry)` | the core's reset |
| `traceFlags(cpu)` | the trace formatter's flags |
| `saveCore(cpu)` | the core's part of a snapshot |
| `listing(cpu, w, bytes, addr)` | disassemble, in the core's current instruction set |

## Optional hooks

Each is asked for with `@hasDecl`; without it the engine or session does
the default named. "Who" is the frontends that have it today.

### Code and translation

| Hook | Enables | Who |
|---|---|---|
| `takeTbFlush(*Cpu) bool` | drop every translated block (polled per block); when what code means changes without an MMU's remap (an ARMv8-M SAU write, which changes the Security state a block is lifted in) | arm-m, arm-a, arm-a64 |
| `takeRemap(*Cpu) u2` | which halves of the address space may now translate differently (TLB maintenance, a TTBR or SATP write): their blocks are rechecked before they run, the rest stay | arm-a, mips32, riscv, xtensa, x86 |
| `codeEpochs(*Cpu) [2]u32` | instead of `takeRemap` (never both: a compile error): the arch's own epoch per half, which can change *back* to a context whose blocks are still good | arm-a64 |
| `codeHalf(va: u64) u1` | which half a VA is in, for the two above (default: all low) | arm-a64, mips32, riscv, xtensa |

### Time, chaining and traces

| Hook | Enables | Who |
|---|---|---|
| `quietBoundary(*Cpu, now) bool` | would `beforeBlock` at `now` only note the time? If so, JIT code may jump straight into the next block (without it, it never does) | arm-a, arm-a64, mips32, riscv, x86 |
| `quietUntil(*const Cpu, now) u64` | the clock from which `quietBoundary` could first answer otherwise with only time passing (a timer's rise), or a deadline of `nextDue`'s still to come could bind a boundary: a patched jump between blocks runs to it without asking (PLAN.md M31 SP-5) | arm-a, arm-a64, mips32, riscv |
| `lastRetiredPtr(*Cpu) *u64` | the time `quietBoundary` notes, which a patched jump notes as it does | arm-a, arm-a64, mips32, riscv |
| `direct_exit_mode_fixed` (marker) | the mode at a direct exit is fixed by its block, as its pc is (what changes the mode is a helper call or ends the block otherwise, or changes it alike on every path: IT, a delay slot): with the two above, machine code's direct exit is patched straight into its target (QEMU's goto_tb); without, every boundary asks `quietBoundary` | arm-a, arm-a64, mips32, riscv |
| `nextDue(*const Cpu) u64` | when the core's own timer is next due: a trace or chained jump does not run past it, and the SMP scheduler counts it | all |
| `clockSyncHelper() u64` | the helper a joined superblock trace calls where a block boundary was. It must call the clock hook's `boundary` (which brings the engine's clock to the boundary and may ask the trace to end there, through `exitRequestPtr`: code written, a stop asked for, a device deadline due), and on a core without exact time bring the core's own note of the clock (what its counters and timers read) to the hook's `now`, as its `beforeBlock` does. `cpumixin.hClockSync` does both; a frontend with its own helper does them too (arm-m: its SysTick is brought to the clock at an access to the SCS instead, `ageToClock`) | all |
| `setClockHook(*Cpu, ClockHook) void` | the engine's clock, for a helper that reads time mid-block | all |
| `exactTime(*const Cpu) bool` | QEMU's `-icount`: a deadline inside a block stops it on that instruction | all but arm-m |
| `exceptionTimed(*Cpu) bool` | with exact time: the exception just raised counts as an instruction (QEMU raised it without rewinding) | all but arm-m |
| `fetch_fault_uncounted` (marker) | a fetch fault retires no instruction (QEMU's icount leaves it out) | arm-a64, riscv, xtensa, x86 |
| `fetchFaultCounted` | instead, per fault: one QEMU's tlb_fill raises retires none, one it translates into an exception (a misaligned pc) one (PLAN.md M32 EX-7) | mips |
| `lookup_probes_fetch` (marker) | a block leaving through a lookup of its successor (a computed exit, or a direct one to another page) takes a fetch fault there at its end -- before the interrupts and the end of a turn -- as QEMU's helper_lookup_tb_ptr does (PLAN.md M31 EX-6); the lifter leaves by exit_tb where QEMU's does (a trap return, x86's shadow), which nothing probes. Not Xtensa: its translator never looks up (gen_jump_slot's exit_tb; M32 EX-7) | arm-a, arm-a64, mips, riscv, x86 |
| `takeExtraTicks(*Cpu) u64` | instructions QEMU counts without running them (a RISC-V WFI's TB tail) | riscv |
| `monitorPtr(*Cpu) *interp.Monitor` | the exclusive monitor for the IR's exclusive ops (LDREX, LL/SC, LR/SC) | all but x86 |
| `exitRequestPtr(*Cpu) *bool` | a flag a device or another core sets to end the block before the next instruction (an interrupt became pending) | all |

### Several cores

| Hook | Enables | Who |
|---|---|---|
| `createSecondary(setup, primary, index)` (namespace) | `"cpus" > 1` in the machine file (without it, refused) | arm-m (the RP2040's two cores), arm-a, arm-a64, riscv, xtensa esp32/esp32s3 |
| `takeYield(*Cpu) bool` | WFE or YIELD ends the core's turn | arm-m, arm-a, arm-a64, riscv |
| `takeYieldTick(*Cpu) bool` | an instruction's time with no instruction run (Xtensa's yield under `-icount`) | xtensa |
| `bindSpace(*Cpu) void` | install this core's MMU in the shared address space when it runs | arm-a, arm-a64, riscv, xtensa |
| `hasWork(*Cpu, now) bool` | QEMU's `cpu_has_work` (default `!isSleeping()`) | arm-m, arm-a, arm-a64, riscv, xtensa |
| `hasQueuedWork`, `runQueuedWork` | work queued for a core (a PSCI CPU_ON), run at a round's top | arm-a, arm-a64 |
| `fireTimers(*Cpu, now) void` | fire the core's timers due, whether or not it runs next | arm-m, arm-a, arm-a64, riscv |
| `noteClock(*Cpu, now) void` | a run bounded by time (a linked set's slice) ended at this block boundary: the core's own clock brought up to it, as `beforeBlock` does first when the next run begins there, so a snapshot there does not depend on which boundary was last noted | arm-m |
| `nextDueNs(*const Cpu) ?u64` | `nextDue` in ns, for deadlines not on a tick (mtimecmp) | riscv |
| `onWarp(*Cpu, now, by) void` | the clock jumped while every core slept | riscv |
| `releaseReset(*Cpu) bool` | a reset asked for while every core sleeps | xtensa |
| `nextIsIo(*Cpu) bool` | the ESP fork's fresh-turn rule | xtensa |
| `smp_boot_ticks` (namespace marker) | the clock starts at the timebase's `boot_ticks` | arm-a64 |

How several cores take turns -- the ESP fork's round robin, whether a kick
ends one core's turn, the trace order, whether a broadcast TLBI or a WFI
ends a turn -- is not a frontend's: the machine file's `"schedule"` picks
it (src/emu/schedule.zig, docs/machine-file.md, PLAN.md M31 ST-3), and a
core asks `space.schedule`.

### Tools

| Hook | Enables | Who |
|---|---|---|
| `gdb` (namespace) | `emu --gdb`: the register table and target description (`src/frontend/gdbstub/regs.zig`); without it `--gdb` says so | arm-m, arm-a, arm-a64, mips32, riscv, x86 |

## Adding an architecture: the checklist

1. **The CPU and lifter** in `src/arch/<name>/`, beside a namespace file
   `src/arch/<name>.zig`. Start from the required lists above; `zig build`
   names what is still missing. Unit tests beside the code (`test "..."`),
   with a small `Engine(Cpu)` run as `src/arch/x86/tests.zig` does.
2. **The frontend namespace** (`frontend.zig`) and one entry in
   `session.frontends` (`src/core/session.zig`): the machine file `"arch"`
   it claims (`src/core/machine_file.zig`, docs/machine-file.md), the ELF
   machine (`loader.ElfArch`), the boot it does.
3. **A machine file** in `machines/` for a real board, and one in
   `tests/firmware/machines/` for the test board the suite runs on.
4. **The disassembler**: `ladybug disas --arch` (`src/frontend/cli.zig`'s
   `DisasArch`) and `listing`, checked against a reference (capstone,
   objdump) as `tests/firmware/disas_check.py` does for the others.
5. **The suite against QEMU**: test programs in `tests/firmware/<name>/`
   (a `Makefile` building them), an oracle (`tests/firmware/oracle_*.py`)
   that runs them under QEMU with `-d exec,cpu` or `-icount`, and an entry
   in `tests/firmware/arch/run_arch.py` so the gate's `arch` check compares
   every trace, instruction for instruction. Any difference from QEMU is a
   bug, even when the guest "works".
6. **The gate**: the suite's runs in the `trace` corpus (traces against a
   reference build), a random differential fuzzer where an oracle allows it
   (`tools/*_fuzz_diff.py`), `jit` and `tracejoin` covering its runs, and
   for a Linux-capable core a boot to a shell with its console fingerprint.
   `percommit.py --list` says what each check needs.
7. **The tools around it**, as its users need them: the GDB stub (`gdb`
   in the namespace), `scaffold`'s, `identify`'s and `triage`'s
   architecture tables (`src/rehost/`, `src/analysis/`).
8. **Documentation**: docs/machine-file.md for the `"arch"` value,
   the trace format's register names (docs/trace-format.md), and a PLAN.md
   milestone saying what it does and what it does not.
