# Porting ladybug to Zig

The Rust implementation is gone as of `b0cd7c7`; it stays readable in git
history at `2bfc2ef` if you want to compare an approach. This is the plan for
rebuilding it in Zig, what lands in what order, and what each stage has to
prove before the next one starts.

**The target, as of the M6 re-plan: an emulator for reverse engineering
embedded-device firmware, meant to replace QEMU for that job.** Three things
define it:

1. **Many architectures.** Embedded firmware is ARM (Cortex-M first), MIPS and
   RISC-V -- none of which KVM can run on an x86 host.
2. **Its own TCG-like IR**, designed from the start for fuzzing and data
   injection rather than for speed.
3. **Machines described at runtime.** A machine and its peripherals come from
   a JSON file and plugins loaded with `dlopen`, instead of being compiled into
   the binary the way QEMU requires.

So the **IR interpreter becomes the primary execution engine**. KVM stays as
the fast path for x86 guests, which is what M1-M4 built and what still works.

---

## 1. Where things stand

*Rewritten 2026-11-24 for M14-M21; the milestone sections in §4 have
the detail and the history.*

**M1-M21 are done but for what §4 marks deferred or not done.** `ladybug
emu` runs firmware and kernels from JSON machine files with C and Lua
peripheral plugins, on its own IR, for eight architecture families, each
checked against QEMU instruction by instruction:

- **ARM**: ARMv6-M to v8.1-M; A32/T32 to ARMv7-A (VFP, NEON, both MMU
  formats, GICv2, BE8); AArch64 at EL0-EL3 (stage 2, SCR_EL3/HCR_EL2
  routing, FP/AdvSIMD, crypto, GICv2 with Security Extensions and
  GICv3, PSCI). OpenWrt's armsr armv7 and armv8 kernels boot to a shell
  (armv8 also with two CPUs); TF-A, OP-TEE (xtest passes) and Linux at
  EL2 agree with QEMU's trace for the whole 121.5M-instruction boot.
- **MIPS32r2** (24Kc, Malta, both byte orders): OpenWrt to a shell,
  console QEMU's to the prompt.
- **RISC-V**: RV32IMAC and RV64IMAC (M/S/U, PMP, Sv32/Sv39, ACLINT,
  PLIC): Buildroot Linux under OpenSBI to a shell with one or two harts,
  consoles QEMU's line for line; the **ESP32-C3** (ESP-IDF hello_world,
  console Espressif's QEMU fork's byte for byte, two boots).
- **Xtensa**: dc233c (Linux on the lx60 to a shell, console identical)
  and lx106.
- **x86**: real, protected and long mode, paging, x87/SSE; Linux on
  microvm to a shell, SeaBIOS on the pc to its boot prompt; a KVM
  lockstep check (kvmcheck).
- **Multiple cores** (M19): one thread, cores in turn as QEMU's
  round-robin TCG under -icount.
- **The engine**: IR 3 with an optimiser, a threaded form and an x86-64
  JIT with direct chaining (split into engine, tbcache and chain);
  physically keyed blocks; a soft TLB fast path.
- **For reverse engineering**: traces (text and binary), snapshots and a
  snapshot tree, reverse execution, a debugger and a GDB stub (a thread
  per core), Lua/C instrumentation, drcov coverage, taint, MMIO model
  inference, input record and replay, firmware image formats and a base
  finder, Fuzzware-style fuzzing (Cortex-M), a C API and Python bindings;
  disassemblers for every frontend held to capstone's or objdump's
  output by the gate.
- **The KVM half** (M1-M4) still boots x86 guests as before.

`zig build test` runs the unit tests; `tests/firmware/percommit.py` is
the gate every merge passes on a Debug build against a ReleaseFast
reference, in parallel; checks that need large images skip without them
(firmware/build_*.sh build them, pinned).

**Next** (§4): M22 (correctness debts: an ARM snapshot difference, the
MIPS t_except flake, a proofreading pass, these documents), M23 (the
ESP32 and ESP32-S3, the ESP32-C3's missing peripherals, fuzzing on every
frontend and from a booted snapshot), M24 (RISC-V F/D/B and an RV64GC
Linux), M25 (GICv3 and ARMv7-A with several CPUs, GICv2m, KVM in the
guest, AArch32 EL0), M26 (speed, measured against QEMU).

## 2. Why Zig, concretely

Not a matter of taste — there are specific things this project gets:

**Comptime ioctl numbers.** `std.os.linux.IOCTL.IOR(KVMIO, 0x81, kvm_regs)`
folds `@sizeOf(kvm_regs)` into the request number at compile time. In Rust the
size was hand-encoded, so a struct and its ioctl number could drift apart
independently. Here they cannot.

**The ABI is checked against the kernel, not against my arithmetic.**
`@cImport`ing `linux/kvm.h` in a test costs nothing at runtime and turns "I
transcribed this correctly" into something the compiler proves. The Rust
version asserted sizes against literals I worked out by hand — fine until the
hand is wrong. Both now agree, which is a real cross-validation.

**No dependency tree, no build.rs.** The Rust build pulled in capstone, clap,
libc and ~20 transitive crates, and compiled C via `cc`. Zig builds C itself
when we need it and needs nothing when we don't.

**extern structs and raw pointers are ordinary.** Most of a VMM is shared
memory with the kernel. Rust made that correct but ceremonious — every
`kvm_run` field access sat behind an `unsafe` block and a safety comment.

What it costs, stated plainly:

- **No borrow checker.** Guest memory is an `mmap` the kernel also writes to.
  Rust's ownership rules documented that for free; here it is discipline and
  comments. This is the main thing to be careful about.
- **A moving language.** Three APIs used in the foundation changed in 0.16
  alone: the `main()` signature, `std.fs` → `std.Io.Dir`, and
  `refAllDeclsRecursive`. Expect a fix-up pass on each Zig release.
- **No capstone crate, no clap.** Argument parsing is ours now (already
  started). Disassembly is an open question — see §6.

---

## 3. Ground rules

These hold for every stage.

1. **libc is linked for `dlopen`.** Peripheral plugins are shared objects
   loaded at runtime, and loading one needs the system dynamic linker, which
   means libc. ladybug calls no libc function itself apart from `dl*`. Be
   aware that with libc linked, the standard library's `std.posix` layer
   routes through libc on its own; the KVM ioctls deliberately use
   `std.os.linux` directly, and must decode errors with `linux.errno` (see
   §5).
   (Until M6 this rule read "no libc in the shipped binary"; plugins are the
   one thing worth that trade.)
2. **Nothing hand-encoded that the compiler can derive.** Sizes, offsets and
   ioctl numbers come from the types.
3. **Explicit allocators.** Every function that allocates takes an
   `std.mem.Allocator`. The CLI uses the process arena; the library never
   assumes one, because a fuzzing harness will call it in a loop.
4. **Errors are error sets, not strings.** A typed error plus a `diagnostic`
   for context, rather than Rust's `io::Error::other(format!(...))`. The
   caller should be able to branch on "no KVM" vs "guest state rejected".
5. **Every stage ends with something runnable.** No stage is "plumbing only".
6. **KVM-dependent tests skip loudly.** Zig has `error.SkipZigTest`; a skipped
   test must say so, because a green run in a container without `/dev/kvm`
   proves nothing.

---

## 4. Stages

Each stage lists what gets built and what it has to demonstrate. The
acceptance criteria are the point — they are what "done" means.

### M1 — Boot a guest and stop it ✅

The smallest thing that is really a hypervisor. Built; acceptance criteria
below are covered by `tests/guest.zig`, which passes on a KVM host.

| Module | What it does |
|---|---|
| `kvm/system.zig` | open `/dev/kvm`, version check, `CHECK_EXTENSION`, create VM |
| `kvm/vm.zig` | memory slots, TSS/identity-map addresses, create vCPU |
| `kvm/vcpu.zig` | `KVM_RUN`, regs/sregs, the mmap'd `kvm_run` page |
| `mem.zig` | guest RAM as anonymous mappings, split around the MMIO hole |
| `arch/x86_64.zig` | CR/EFER bits, GDT, long mode, 2 MiB identity map |
| `loader.zig` | flat binaries |
| `machine.zig` | exit loop handling `HLT`, `SHUTDOWN`, `FAIL_ENTRY` |

**Acceptance**

- `ladybug run blob.bin` where the blob is `mov rax, 42; hlt` stops with
  `Halted` and `rax == 42`.
- `ud2` with no IDT reports a triple fault, with registers, rather than hanging.
- Page-table construction and GDT encoding are unit-tested without `/dev/kvm`.
- `tests/guest.zig` boots a guest for real, and *says* when it skips.

### M2 — Make it observable ✅

The stage that makes it a reverse-engineering tool rather than a minimal VMM.
Built; the acceptance criteria below are covered by `tests/guest.zig`, which
passes on a KVM host.

- `devices/bus.zig` — port I/O and MMIO dispatch; unclaimed ports read `0xff`
  and are counted, undeclared MMIO reads zero and is logged.
- `devices/serial.zig` — 16550A at `0x3f8`.
- `devices/debug.zig` — `isa-debug-exit` at `0xf4`, debugcon at `0xe9`, and the
  ladybug control port at `0xf0` that lets a guest turn tracing on from inside.
- Real and protected mode in `arch/x86_64.zig`.
- ELF32/ELF64 in `loader.zig`, placed at physical addresses.
- `--mmio BASE:LEN[:zero|ram|fixed=V[:NAME]]`.
- `--max-exits`, which becomes meaningful once the loop continues across
  device exits. The `Config` field is already wired.

**Acceptance**

- All three `examples/*.bin` run and produce their output.
- `examples/mmio64.bin` with `--mmio-trace` logs four accesses with the right
  addresses, widths and direction.
- `--mode real` runs `boot16.bin` from `0x7c00`.

### M3 — Debugging ✅

Built; the acceptance criteria below are covered by `tests/guest.zig`,
which passes on a KVM host.

- Single-step and instruction tracing, with the disassembler width re-derived
  from CR0/EFER/CS each step so a mode switch stays readable.
- Software breakpoints: `int3`, save the original byte, step off and re-arm.
- Hardware watchpoints via DR0–DR3/DR7.
- Guest memory read/write through `KVM_TRANSLATE`.

**Acceptance**

- A breakpoint inside a loop fires on every iteration and the guest still
  completes.
- A write watchpoint stops *after* the store lands (it is a trap, not a fault).
- Single-stepping three instructions leaves `rip` and registers exactly where
  stepping each one individually would.

### M4 — Snapshots and the REPL ✅

Built; the acceptance criteria below are covered by `tests/guest.zig`,
which passes on a KVM host. The REPL ships without `disas`, which needs
the disassembler and so waits for M5.

- `snapshot.zig` — registers plus all of RAM, written field by field so a file
  survives kernels whose `kvm_sregs` differs.
- `debugger.zig` — the gdb-flavoured REPL (`c`, `s`, `r`, `x`, `d`, `b`, `bl`,
  `set`, `t`, `snap`, `restore`, `q`).

**Acceptance**

- Snapshot mid-run, run to completion, restore, run again — same result.
- A snapshot round-trips through a file and through `ladybug snapshot`.
- Breakpoints survive a restore (the snapshot's memory has no `int3` in it).

### M5 — The IR core ✅

Built, and fully exercised by tests -- none of it needs KVM.

A TCG-style intermediate representation: guest code gets *lifted* into it
rather than only being watched.

This is a change of direction, and worth being explicit about why. KVM runs the
guest on the real CPU, which is fast but nearly opaque: you see the exits and
nothing between them. You cannot ask what value an instruction computed, taint
a byte and watch it spread, or rewrite a basic block before it runs. An IR
gives you all of that, at the cost of executing in software.

The two are complementary, not a replacement. KVM stays the way to get a guest
*to* an interesting state quickly; the IR is how you study what happens there.
A snapshot is the natural handover point between them.

Modelled on QEMU's TCG, closely enough that anyone who knows `-d op` output can
read ladybug's:

- `ir/op.zig` — the opcode set, operand model and a per-opcode validator.
  RISC-like and typed `i32`/`i64`, with narrower widths handled by explicit
  extension and bitfield ops the way TCG does it.
- `ir/block.zig` — temporaries (globals bound to guest CPU state, block-scoped
  temps, constants), labels, translation blocks, and the builder that emits
  into them.
- `ir/print.zig` — a textual dump in TCG's shape. Not a nicety: being able to
  read the IR is how every bug in the lifter gets found.

**Acceptance**

- A block built by hand round-trips to text that reads like TCG output.
- The validator rejects every malformed operand shape it is shown.
- Guest memory access is a distinct op from CPU-state access, so that every
  guest load and store is a single place to hook.

### The re-plan after M5

M1-M5 built an x86 hypervisor and the start of an IR. From M6 on, the goal is
embedded firmware, and the milestones below replace the old M6-M9 (interpreter,
x86 frontend, optimisation, "past parity"). The x86 frontend and the optimiser
are not dropped; they move to the end, behind the work embedded targets need.

The decisions this rests on:

- **Engine: an IR interpreter, TCI-style.** A translation-block cache keyed by
  `(pc, mode bits)` -- for Cortex-M the mode bits are the Thumb bit and the IT
  state, for MIPS the ISA mode. No host JIT: the value is in instrumentation,
  and a code generator is a project of its own.
- **Frontends are directories, not changes to the core.** Each architecture
  lives in `src/arch/<name>/` and provides a decoder, a lifter to the IR, its
  CPU-state layout exposed as IR globals, and its exception model. The engine
  talks to it through one `Frontend` interface; adding MIPS must not touch
  `src/emu/`.
- **Address space: regions, with one hook point.** A non-KVM physical address
  space of RAM, ROM/flash, MMIO (dispatched to peripherals) and aliases. Every
  guest load, store and fetch goes through a single function, which is where
  tracing, fuzzing and data injection attach.
- **Plugins: shared objects with a versioned C ABI.** `include/ladybug_plugin.h`
  is the contract. A plugin registers peripherals (MMIO read/write, reset) and
  may raise or lower IRQs through a host-provided API, and optionally register
  hooks. Loaded with `dlopen`, which is why ground rule 1 changed.
- **Machine description: JSON.** Arch and CPU, memory regions, peripherals
  (plugin, base, size, arguments passed through to the plugin), vector table,
  and an `unmapped` policy: `log` (read zero, log it), `fault`, or `fuzz`.
- **Fuzzing from day one.** An AFL-style edge coverage bitmap in the engine,
  an input stream that can satisfy MMIO reads (Fuzzware/P2IM style), and cheap
  snapshot/restore of the emulated machine.
- **Snapshots: dirty-page tracking, not copy-on-write.** Every guest store
  already passes through the address space's one hook point, so marking a page
  dirty there costs a bit-set. Restore copies back only the dirty pages from a
  saved image. Copy-on-write would need `mmap` tricks or a page-table layer for
  the same result, and would make a store's cost depend on whether it was the
  first to that page. Dirty tracking keeps every store the same price and makes
  restore proportional to what the input touched -- which, for a fuzzer running
  one short input after another, is almost nothing.

### M6 — The IR interpreter ✅

Execute the IR directly, against the new address space. Built: `ir/interp.zig`,
`emu/space.zig` (the region list and its access hook -- M7 adds snapshots and
the machine file on top), `emu/coverage.zig`, and `emu/engine.zig`, whose
frontend interface is proven by a toy architecture in its tests. The IR gained
`insn_start` (instruction boundaries, for exact budgets, traces and fault
addresses), `clz`, per-access endianness, and `call` with operands and a result.

- `src/ir/interp.zig` runs one block: temps in a flat array, globals read and
  written through the CPU state, guest memory through the address space.
- Hook points: block entry (for coverage and tracing) and every guest access.
- An edge-coverage bitmap, AFL-style: `bitmap[(prev >> 1) ^ cur]++`.
- IR additions embedded guests need, each with validator and printer support:
  byte-swapped guest access for big-endian targets, and a helper-call op that
  passes operands, for semantics too awkward to lift (exception entry, MSR,
  CPS).

**Acceptance**

- A hand-built block computing arithmetic leaves the right values in its
  globals.
- Branches, labels and conditional moves do what the IR says.
- Guest loads and stores go through the address space and respect its bounds;
  an access nothing maps comes back as a typed stop, not a crash.
- Two blocks run in sequence mark the edge between them in the bitmap.

**IR rules the lifters follow** (settled in review, enforced by `verify` where
it can be):

- Every guest instruction starts with `insn_start pc, extra`. `extra` is the
  state needed to restart the instruction (ARM's IT state); every mid-block
  stop hands `(pc, extra)` to the architecture's `restoreState`.
- A forward branch never jumps over an `insn_start`, or the retired count and
  the budget go wrong. `verify` rejects it.
- **Precise exceptions:** an instruction computes into temps and commits to
  globals only after its last guest access that can fault. A fault then
  leaves the architectural state exactly as it was before the instruction,
  apart from memory an earlier store in the same instruction already wrote --
  which is what the hardware does too (STM is restartable, not atomic).
- A `temp` dies at a branch or label; a value that must cross one is a
  `local`. Every temp is written before it is read. Both are checked.
- Types are checked: an op's operands are of its type, and widths meet only
  through `extu_i32_i64` / `ext_i32_i64` / `extrl_i64_i32` / `extrh_i64_i32`.
- A block ends in `br` or `exit_tb`, never a `brcond`.

### M7 — Address space, machine files and plugins ✅

Built. Every acceptance criterion below has a test that loads the real,
`zig build`-compiled plugin. The ABI is at version 2 after review: device
state save/restore for snapshots, device-local interrupt lines mapped by the
machine file (`"irq"` / `"irqs"`), DMA and an instruction-count clock in the
host API, a peripheral array strided by `struct_size` so appending a field is
compatible within a version, and a visibility macro for the init symbol. ABI 3
adds `schedule`/`tick` so a plugin can drive a timer interrupt that fires even
while the CPU sleeps in WFI (the engine jumps the clock to the soonest plugin
deadline); the pending deadline is part of the device snapshot. `plugins/timer.c`
is the worked example.

- `src/emu/space.zig`: regions (RAM, ROM, MMIO, alias), the single access hook,
  dirty-page tracking, snapshot and restore.
- `src/emu/machine_file.zig`: the JSON machine description.
- `include/ladybug_plugin.h` and `src/emu/plugin.zig`: the C ABI and its
  loader, with an ABI-version check.
- `plugins/uart.c`: an example peripheral, built by `zig build`, that prints
  the bytes written to its TX register.
- `machines/cortex-m-generic.json` and `machines/lm3s6965evb.json`, the second
  laid out like the board QEMU models, so a run can be compared with
  `qemu-system-arm`.

**Acceptance**

- A write to the UART's MMIO range, made through the address space, reaches
  the plugin and comes out on stdout.
- A plugin built against a different ABI version is refused with a message
  naming both versions.
- An unmapped read obeys the machine's policy: zero and a log line, a fault,
  or the next bytes of the fuzz input.
- Restoring a snapshot puts back exactly the pages written since it was taken.

### M8 — The Cortex-M frontend ✅

Built: `arch/armv7m/{decode,disas,lift,cpu,nvic}.zig` (since M12: `arch/arm/common/` and `arch/arm/m/`). Tested three ways:
`tools/thumb_diff.py` checks the decoder against capstone over every 16-bit
and 200k random 32-bit encodings; `arch/armv7m/tests.zig` is generated by
`tools/gen_thumb_tests.py`, which runs each snippet on unicorn and checks
every register and the xPSR; `tools/thumb_fuzz_diff.py` runs random programs
of computational instructions (including IT blocks) through both and compares
the state after every one -- tens of thousands of instructions per run, clean;
and `system_tests.zig` covers what unicorn does not model (exceptions, NVIC,
SysTick, sleep, semihosting) against the architecture manual. Not built: the FPU, the DSP/SIMD instructions, the MPU,
the configurable faults (a bus fault stops the run rather than taking
BusFault), and privilege checks.

`src/arch/armv7m/`: a Thumb/Thumb-2 decoder and lifter covering what compiled C
firmware uses -- data processing with flags, loads and stores in every
addressing mode, LDM/STM/PUSH/POP, branches including IT blocks, CBZ/CBNZ,
TBB/TBH, BL/BLX/BX, the multiply and divide family, extends and bitfields,
CLZ/REV, MRS/MSR/CPSID/CPSIE, SVC, WFI/WFE, BKPT. Exception entry and return
(stacking, EXC_RETURN), and a minimal NVIC and SysTick -- core, not plugins.

**Acceptance**

- Every instruction class has lifter unit tests, with expectations checked
  against `unicorn` where the answer is not obvious by hand.
- An exception taken and returned from leaves every register where it was.

### M9 — `ladybug emu`, end to end ✅

Built and run: `examples/cortex-m/hello` prints `hello` through the UART
plugin on both machine files, and its trace matches `qemu-system-arm -M
lm3s6965evb` for every one of its 63 instructions (`tools/qemu_trace_diff.py`).
`tests/emu.zig` keeps it that way. Exit status: 0 for a clean stop, 1 for a
guest fault (a fuzzer's crash), 2 for bad usage, 3 for a setup or internal
error -- so a broken harness is never mistaken for a crashing input. The setup
lives in the library as `session.zig`, which the CLI and the fuzzer share.
Semihosting is opt-in (`"semihosting": true`, or `--semihosting`), as in
QEMU. ladybug resets the flags with
Z set, as QEMU and unicorn do (they are UNKNOWN architecturally), so traces
agree from the first line.

```
ladybug emu --machine <machine.json> [--plugin <file.so>]... [--trace] [--max-insns N] <firmware.elf|.bin>
```

ELF segments at their physical addresses, or a flat image at the machine's
flash base. Cortex-M boot takes SP from the vector table's first word and PC
from its second. `--trace` writes one line per retired instruction to stderr:

```
pc=XXXXXXXX r0=XXXXXXXX ... r12=XXXXXXXX sp=XXXXXXXX lr=XXXXXXXX xpsr=XXXXXXXX
```

with the registers as they are *after* the instruction at `pc` retires. Pinned
precisely, because a harness diffs against it:

- `pc` is the address of the retired instruction, Thumb bit clear.
- Every value is lowercase, zero-padded `%08x`.
- `sp` is the current stack pointer (MSP or PSP, whichever is active).
- `xpsr` is the full architectural xPSR -- N Z C V Q, the IT/ICI bits
  (26:25 and 15:10), the T bit (24, always set) and the exception number --
  i.e. what unicorn reports for `UC_ARM_REG_XPSR`.

When an instruction takes a synchronous exception, its trace line shows the
state *after* exception entry: `pc` is the instruction's own address, and the
registers, `sp`, `lr` (EXC_RETURN) and `xpsr` are the post-stacking values, as
QEMU's `-d cpu` shows them. SVC is taken synchronously for this reason; a fault
redirects without the faulting instruction retiring, so it produces no trace
line of its own.

A run ends with one `stop: <reason>` line on stderr. Also `ladybug disas --arch
armv7m`.

(Since M12 the format is pinned per architecture in
[`docs/trace-format.md`](docs/trace-format.md): the M profile's line gains
`s0..s31 fpscr` when the machine file names an FPU; A32 is `pc r0-r12 sp lr
cpsr` with an optional `--trace-sys` for the MMU registers; A64 is `pc x0-x30
sp nzcv el daif spsel` in `%016x`; the A-profile boot state is the machine
file's `"boot": "bare" | "linux"`.)

**Acceptance**

- `examples/cortex-m/hello`, built with clang and ld.lld, prints `hello`
  through the UART plugin.
- The trace of a small firmware matches `qemu-system-arm` on the same machine,
  instruction for instruction.

### M10 — Fuzzing ✅

Built. `emu/fuzz.zig` is the snapshot loop (boot to a start point, snapshot
memory + device state + CPU, then restore/run/classify per input); `ladybug
fuzz` drives it standalone (its own mutator) or as an AFL++ forkserver
(coverage through `__AFL_SHM_ID`, testcases from `@@`). Data injection
(`emu/inject.zig`), per-register MMIO stats (`--mmio-stats`) and built-in
register models (`emu/native_mmio.zig`) round it out.

**Acceptance** — met: afl-fuzz finds a byte-triggered crash in ~20 execs; the
standalone loop finds it too; hello runs at ~26k execs/s (ReleaseFast); a
restore copies only the pages an input dirtied (regression-tested); and the
same input runs identically every time.

### M10f — Fuzzware-grade MMIO modelling

Firmware polls a peripheral register at one place and does one thing with the
value — tests a status bit, compares a command byte, reads back what it wrote.
Feeding a fresh fuzz word to every such read spends almost all of the input on
bits the firmware ignores. Ladybug models each access site `(pc, addr)` and
draws only what the firmware uses (`emu/mmio_model.zig`): `constant`,
`passthrough`, `set`, `bitextract` (a contiguous bit run), `masked` (arbitrary,
possibly scattered bits, scattered on read like x86 PDEP), or full-width
`fuzz`. Models live in a JSON file (`--mmio-models` in, `--mmio-models-out`
out) that a user can read and edit. Also here: a periodic interrupt trigger
(`interrupts` in the machine file) to keep interrupt-driven firmware moving,
and `emu --input` replay parity so a fuzz crash reproduces under the emulator.

**IR-based inference (iv).** Where Fuzzware uses angr and symbolic execution to
learn a site's model, ladybug reads it off the lifted IR
(`emu/mmio_infer.zig`): it taints the loaded value forward *within one
translation block* and, when the evidence is unambiguous, records a model —
value stored straight back → `passthrough`; a masked value feeding a branch →
`bitextract`/`masked` of that mask; equality compares against constants →
`set`. On a real Zephyr/P2IM boot (PLC) this infers a model for every read site
it discovers (bitextract for RCC ready-flag polls, passthrough for config
read-back) with no hand-written config.

*Sound vs. heuristic.* The analysis is deliberately conservative and one-sided:
it returns null (keep full-width fuzzing) unless the pattern is unambiguous, so
a wrong guess degrades only to *more* fuzzing, never to a narrower model that
would reject a value the firmware accepts. It is nonetheless a heuristic, not a
proof: it sees only within one block, so a value whose use crosses a block
boundary is simply not modelled (it stays `fuzz`), and it does not track the
value through memory or across calls. This is the right trade for a fuzzer —
precision when it is certain, full coverage when it is not — but it is not a
substitute for symbolic execution when a site's semantics span blocks.

### M11 — Cortex-M breadth and plugin ABI

Finish the M-profile foundation before widening to other ARM profiles.

- **Reset/boot correctness.** SP[1:0] are RES0: every write to r13 word-aligns
  it (done -- P2IM CNC's unaligned `_estack` literal no longer locks up).
- **Plugin ABI friction.** #8 `create` gets base/size/instance name plus host
  arg-parsing helpers; #10 a peripheral read/write can signal a bus error; #11
  a flash-controller model and a host region-fill helper; #16 a `regfile`
  built-in (done); #9 aligned-access delivery to peripherals; #14 keyed timers
  (more than one deadline per device). Each is append-only to the C ABI (a
  version bump, older plugins still load). **Done** (ABI 4, and ABI 5 for
  cold/warm `reset2`).

### M11b — Peripheral plugins in Lua

**Done.** A peripheral model can be a Lua script as well as a C-ABI shared
object, and Lua is now the default way to write one (`plugins/uart.lua`,
`plugins/timer.lua`; the C versions stay as ABI tests and native examples).

*Why.* The C ABI is the right boundary for speed and for wrapping existing
code, but most peripheral models a reverse engineer writes are a page of
register logic written once for one board. For those a compiler, a build, a
struct-size guard and hand-written snapshot code are all friction, and a
crash in a C plugin takes the emulator down with it. A small embedded
language removes all of that, and Lua 5.4 is the obvious one: tiny (it is
vendored whole in `deps/lua`, ~1 MB of C, statically linked), 64-bit integers
and native bitwise operators for register work, a well-understood sandbox,
and a C API built for exactly this.

*Design.*

- One internal interface. `device.Instance` owns everything that must behave
  identically for any implementation -- host services (IRQ lines through the
  wired-OR, console, DMA, clock, fuzz input), plain and keyed timers with WFI
  skip-ahead and snapshotting, cold/warm reset, aligned-only delivery, bus
  errors, flash-controller routing, save/restore. A `device.Backend` is a
  small vtable (read, write, reset, tick, rom_write, save, restore) with two
  implementations: `plugin.NativeBackend` (the C ABI) and `lua_plugin.LuaDev`.
  None of that logic exists twice.
- One `lua_State` per script file; each instance is a table (`self`) in it,
  and the host holds registry references to it and to the model's functions,
  looked up once (so an access is a registry fetch and a `pcall`, not a
  global lookup).
- Snapshots are automatic: `self` is deep-copied -- numbers (integer vs float
  kept), strings, booleans, nested tables with sharing and cycles -- and
  restored in place. Anything else in `self` makes saving fail with the field
  named, unless the model supplies `save`/`restore`. `math.random` is per
  instance and in the snapshot.
- Sandbox and determinism: base (no `load`/`dofile`/`loadfile`, and only
  `collectgarbage("count")`), string, table, math, utf8, and a `require` for
  sibling files; no io, os, debug, package; text chunks only. Lua is built
  with a fixed string-hash seed (`luai_makeseed`), so `pairs` order over
  string/number keys is stable across runs. A count hook stops a runaway
  callback.
- Errors: a load/create error is a setup error (exit 3); an error in a
  callback stops the run as `plugin-error <plugin>: <message>` with a
  traceback on stderr (exit 3); `error("bus")` is a guest bus error instead.

*Cost* (ReleaseFast): about 115 ns more per MMIO access than a native plugin
(125 vs 11 ns over a RAM load, a tight polling loop); on the tester's
LM3S6965 test programs, 6.7% end to end, with identical output.

### M12 — ARM roadmap (all ARM before MIPS)

**Frontend structure (decided before VFP, M12.2).** Changing this later is
expensive, so it is fixed now:

- *Shared vs per-profile.* `src/arch/arm/common/` holds what the ARM profiles
  share: the T32 decoder (M and A use the same encodings; they differ in the
  system instructions -- MRS/MSR forms, CPS, SRS/RFE, IT deprecation -- which
  the decoder gates by `Profile`), its disassembler, the T32 lifter, and (from
  M12.2) the VFP/NEON decoder, lifter and softfloat. `src/arch/arm/m/` is the
  M profile's register state, SCS/NVIC and exception model. The A32 decoder
  and the A-profile system model (banked modes, CP15, MMU, GIC) will be
  siblings of `m/`.
- *The lifter's contract.* The T32 lifter does not import any CPU. A profile
  hands it a `Target`: its decode `Profile` and a `Layout` (byte offsets of
  r0-r15 and the flags in that profile's state struct). Everything
  system-level is a call to a `HelperId` -- one table every profile
  implements in the same order (BX-write-PC, SVC, MRS/MSR, CPS, WFI, BKPT,
  the exclusive monitor...), each with that profile's semantics.
- *Banked registers (A profile).* r0-r15 stay at fixed state offsets; a mode
  change swaps the banked copies in and out, as QEMU does. Lifted code never
  indexes by mode, and the block key stays (pc, mode word).
- *The memory path.* `space.Mmu` is the translation hook: VA + access kind +
  `unpriv` (LDRT/STRT, carried as `MemOp.unpriv` through the interpreter's
  `AccessInfo`) -> PA, or `AccessError.Translation` with the architectural
  detail (FSR/FAR, ESR/FAR) kept by the MMU, which belongs to the
  architecture and owns the soft TLB. Hooks see the VA; regions, devices and
  code-page tracking see the PA (code pages stay physical). The block cache
  is keyed by (pc, mode): an MMU architecture folds regime, ASID and CPSR.E
  (block endianness is static per block, so SETEND/E must be in the key) into
  `mode()`, and asks for a flush through the optional `takeTbFlush` hook on
  TLB maintenance and TTBR/SCTLR writes. M-profile cores install no MMU.
- *Faults.* The engine hands the architecture an arch-neutral
  `engine.MemFault` -- kind (fetch/read/write), VA, PA (null for a
  translation fault), pc, raw `AccessError` -- through one `onMemFault`. The
  M profile maps it to BusFault/UsageFault/HardFault; an A-profile core will
  map it to a Prefetch or Data Abort with its FSR/FAR (ESR on AArch64).

Each numbered item is committed per step and reported before the next. New
decoders are differentially fuzzed against unicorn (ARM and ARM64), as Thumb
was, and stay panic-free on guest-controlled input. The trace format
generalises per architecture and is documented as it does.

1. **ARMv6-M** (Cortex-M0/M0+/M1). Gate the v7-M decoder by CPU: v6-M is the
   16-bit Thumb subset plus BL/MRS/MSR/DMB/DSB/ISB, no IT/CBZ/divide/etc., and
   those UNDEF escalate straight to HardFault (v6-M has no UsageFault). Every
   unaligned access faults. SysTick/NVIC differ: no BASEPRI/FAULTMASK, 2-bit
   priorities, 32 IRQs, VTOR optional. Machine files for nRF51 (micro:bit v1 is
   an M0 -- fix its file to `cpu: cortex-m0`) and an M0 board (QEMU `microbit`).
   **Done.** `decode.decodeFor(.v6m, ...)` gates the shared decoder; the CPU
   model (`cpu.Model.named`) carries profile, CPUID and VTOR presence; faults
   all deliver as HardFault with no fault status registers; unaligned
   accesses always trap; the SCB shrinks; `"systick": false` for the nRF51.
   `machines/microbit.json`. Verified: `examples/cortex-m0/v6m_test.S`
   matches QEMU `-M microbit` instruction for instruction (including three
   HardFault entries and returns); `tools/thumb_v6m_decode_diff.py` agrees
   with LLVM's thumbv6m decoder on all 59,392 16-bit and 37,424 sampled
   32-bit encodings except documented UNPREDICTABLE choices;
   `tools/thumb_fuzz_diff.py --profile v6m` shows no difference from
   unicorn's Cortex-M0 over 6,000 random instructions. QEMU's Cortex-M0
   executes CBZ/IT instead of faulting; ladybug follows the architecture.
2. **v7E-M completion.** DSP extension, then the FPv4-SP/FPv5 VFP. Design the
   VFP decoder, lifter and softfloat so the A-profile VFP/NEON work reuses them
   (a shared `src/arch/arm/common` or similar).
   **Done.** `common/dsp.zig` (the DSP arithmetic), `common/softfloat.zig`
   (binary16/32/64 with ARM's rounding, flags, FZ, DN and NaN rules, written
   from the pseudocode, pure functions) and `common/vfp.zig` (VFP decoding
   and execution over a word register file, D16 or D32) are shared. The M
   profile adds S0-S31/FPSCR, CPACR (NOCP), FPCCR/FPCAR/FPDSCR/MVFR, CONTROL.
   FPCA and lazy stacking of the extended frame. Verified: the tester's
   t_dsp and t_vfp are identical to QEMU netduinoplus2; thumb_fuzz_diff
   against unicorn Cortex-M4 (DSP: 8000 instructions; FP: 6000, operands
   and FPSCR modes random) and Cortex-M7 (FPv5: 4600) with no difference;
   the lazy-stacking and double-precision examples trace identically to
   QEMU (netduinoplus2, mps2-an500); 300k random operand pairs match the
   host FPU bit for bit in round-to-nearest.
   *Known limit:* the FP-ready bit of the block key is sampled when a block
   is translated, so a CPACR or FPCCR store reaches FP instructions only
   after the next block boundary. The architecture requires an ISB after
   such a write (ladybug's ISB ends the block), as it does after modifying
   code. *Later, once there is an MPU or a debug monitor:* lazy-stacking
   entry should set FPCCR.MMRDY/BFRDY/MONRDY, and a fault during lazy
   preservation should be MLSPERR (MemManage) or LSPERR (BusFault), escalated
   per the architecture, instead of always BusFault LSPERR.

   *Before M12.4 (A32)*, from the proofreader's architecture review:
   - Move the lifter's `addc`, shifter, `condTemp` and `setNZ` out of the
     private `L` struct into a shared helpers module the A32 lifter uses.
   - `engine.fault()` re-translates the faulting VA with `unpriv = false`,
     so an LDRT/STRT permission fault would be misreported as a bus error,
     and it walks the tables twice: carry the failing access's own
     translation result or error instead.
   - An access that crosses a page boundary is translated once: split it at
     the boundary and translate each part.
3. **ARMv8-M** baseline (M23) and mainline (M33/M55 minus MVE). New encodings
   (MOVW/MOVT/CBZ/SDIV on baseline, LDA/STL acquire-release, TT), MSPLIM/PSPLIM
   stack limits, and the Security Extension (TrustZone-M): secure/non-secure
   banking, SAU/IDAU, SG/BXNS/BLXNS, secure exception stacking. Oracles: QEMU
   `mps2-an505`/`an521`, `mps3-an547` for M55.
   **Done.** Profiles `v8m_base`, `v8m_main`, `v81m_main` gate the shared
   decoder; cores cortex-m23/m33/m55 (the M55 without MVE), all with the
   Security Extension. The CPU keeps the running Security state's banked
   registers in `State` and swaps the other bank on a switch; the NVIC has
   both banks of the SCB, a SysTick per state, Non-secure instances of the
   banked exceptions (ids from `NS_BASE`), ITNS, AIRCR.BFHFNMINS/PRIS, the
   SAU and SFSR/SFAR, and the SCS's Non-secure alias. Data accesses from
   Non-secure state go through an Mmu hook (SAU+IDAU: AUVIOL); fetches are
   checked by the lifter per instruction (INVEP/INVTRAN, the SG gate), with
   the block cache flushed when the SAU changes. Exception entry and return
   follow QEMU's v7m_push_stack/exception_taken/exception_exit (r4-r11
   under the integrity signature for a Non-secure handler, cleared
   registers, ES/S/DCRS checks, derived SecureFault/BusFault for stacking
   faults), without tail-chaining. MSPLIM/PSPLIM: lifted SP writes compare
   against `State.splim`. v8.1-M: CSEL family, WLS/DLS/LE, BF (a NOP),
   CLRM, VSCCLRM, VLSTM/VLLDM. Also: a device that makes an interrupt
   pending mid-block ends the block at the next instruction (the IR's
   `exit_request`), and the trace line of an instruction an interrupt
   follows shows the post-entry state, both as QEMU does.
   Verified: the tester's v8m suite (M33 on mps2-an505, M23 on the AN519
   map) matches QEMU in UART and trace; `examples/cortex-m33/tz.c` (BLXNS,
   an SG veneer, a Non-secure SVC, FNC_RETURN, a Non-secure IRQ over
   Secure code, AUVIOL) matches QEMU's trace up to QEMU's AUVIOL, which
   leaves SFARVALID/SFAR clear where the architecture sets them;
   `examples/cortex-m55/v81m.c` (clang -O2 LOB and CSEL code) is identical
   to QEMU mps3-an547 over its whole trace; thumb_fuzz_diff --profile v8m
   (14,000 instructions vs unicorn's Cortex-M33) and the Baseline decode
   diff vs LLVM show no unexpected difference.
   *Not modelled:* an MPU (TT reports none), FPCCR.TS/CLRONRET/CLRONRETS
   (the Secure FP context is not cleared entering Non-secure code), MVE and
   v8.1-M's FPCXT registers and FP16 arithmetic, the SSE security
   controller (NSCCFG is the machine file's `idau_nsc`) and MPC/PPC gating;
   a malformed EXC_RETURN faults on a new frame from the handler rather
   than tail-chaining on the existing one.
4. **A-profile 32-bit.** A32 + T32 on one shared decoder, reusing the M-profile
   T32 where encodings match.
   - (a) ARMv4T/v5TE (ARM7TDMI, ARM926EJ-S): banked modes
     (usr/fiq/irq/svc/abt/und/sys), CPSR/SPSR, exception vectors at
     0/0xffff0000, and each version's ARM/Thumb interworking rules. Oracle:
     QEMU `versatilepb`.
     **Done** (b3bbb4e, fcee298, 6495c90). `common/decode_a32.zig` decodes
     A32 into the same `Insn` the Thumb decoder produces, so one lifter
     (`common/lift.zig`, `translateA32`) serves both and the M-profile T32
     decoder is reused through `decode.Profile`'s `a_v4t`/`a_v5te`;
     `Arch{v4t, v5te, v7a}` with `atLeast` gates the encodings, and the
     disassembler follows. CPU models `arm7tdmi` (v4T) and
     `arm926`/`arm946` (v5TE), each with its MIDR and CTR.
     State: r0-r15, NZCVQ, GE, ITSTATE and a `ctl` word (mode, T, F, I, A,
     E) reassembled into CPSR on demand, plus SPSR; SP/LR/SPSR banked per
     mode and r8-r12 banked for FIQ, swapped by `setMode`; `writeCpsr`
     applies the per-byte masks and the privilege rule (a write from User
     changes only the flags).
     Exceptions: reset, undefined, SVC, prefetch and data abort, IRQ and
     FIQ, each with its own LR offset and I/F masking, through the vector
     table at 0 or 0xffff0000 (SCTLR.V, or the machine file's
     `high_vectors`); the binary trace carries entry and return events.
     Returns are the architectural shapes -- `SUBS pc, lr, #N`, `MOVS pc`
     and `LDM ^` restoring CPSR from SPSR. Interworking is per version: BX
     and BLX, a load to pc interworking from v5T, and ALUWritePC
     interworking only on v7.
     CP15 is the ARM926 minimum: MIDR and CTR, SCTLR (masked), the cache
     and TLB operations as no-ops, and WFI through c7,c0,4. SCTLR.A gives
     the unaligned-access trap.
     Devices: the PL190 VIC as a core device (`a/vic.zig`: 32 lines plus
     software interrupts, 16 vectored slots with the priority stack, FIQ
     select, protect, the PrimeCell IDs), wired peripheral -> `irqSink` ->
     `exit_request` -> the engine's block boundary -> `beforeBlock`; the
     SP804 dual timer (`plugins/sp804.lua`, periodic, one-shot and
     free-running, prescale, on the machine clock); a PL011 UART.
     `machines/versatilepb.json` is QEMU's `-M versatilepb` map: 128 MiB
     at 0, the VIC at 0x10140000, both SP804s (0x101e2000 line 4,
     0x101e3000 line 5) and UART0 at 0x101f1000 line 12.
     Verified: the six tests of `tests/firmware/arch/a32`, built for both
     v5TE and v4T, are identical to QEMU `versatilepb` in UART output, and
     identical to QEMU instruction by instruction (`run_arch.py --trace`)
     for the five that are not timer-driven; `tools/a32_fuzz_diff.py`
     single-steps random data-processing, multiply and DSP encodings
     against unicorn's ARM926 -- 5,960 A32 and 3,000 Thumb instructions,
     no difference -- and the decoder follows QEMU's decodetree on
     should-be-zero fields (TST/TEQ/CMP/CMN with Rd != 0, MOV/MVN with
     Rn != 0, MUL with Ra != 0 are UNDEFINED). `t_irq` is the interrupt
     path end to end: nothing pending at reset; a masked timer interrupt
     raw at the VIC and set at the timer but not at the CPU; the handler
     entered in IRQ mode with interrupts masked and SPSR naming the
     interrupted mode; a periodic timer re-arming after INTCLR; a one-shot
     firing once and disabling itself; and the VIC's own software
     interrupt. Its wait loops depend on when the timer expires, which
     QEMU counts in real time and ladybug on its machine clock, so its
     output is written to be independent of that and only the UART is
     compared (`run_arch.py`'s `TIMING_DEPENDENT`).
     *Not modelled, and item (b)'s work:* every v6/v7 encoding (SETEND,
     RBIT, BFI/BFC/SBFX/UBFX, LDREXB/H/D, PLI, DBG, A32 SDIV/UDIV,
     NEON/VFP); CP15 beyond the ARM926 minimum (no TTBR/TTBCR, DACR,
     DFSR/DFAR, VBAR, CONTEXTIDR, the feature registers); no MMU, TLB,
     domains or ASIDs; no Monitor or Hyp mode, SMC, HVC or PSCI; VFP on
     the A profile stops the engine (`translateA32` sets
     `fp_ready = false` and the FP helpers route to `hNotA`); CPSR.E is
     stored but nothing sets it and it is not in the block key; and
     `thumbProfile` maps v7a to the M profile's `v7em` until Thumb-2 on
     the A profile is gated properly.
   - (b) ARMv7-A: CP15 system registers, short-descriptor (and LPAE) MMU with a
     TLB, caches as no-ops, domains, ASIDs; GICv2 and the generic timer as core
     devices (like the NVIC, not plugins); VFPv3/NEON (reusing item 2); Security
     Extensions/TrustZone as a stretch; big-endian (BE8) data. Acceptance: boot
     the OpenWrt armsr ARMv7 zImage and vexpress-a9/virt Linux to a shell vs
     QEMU. This needs an MMU-aware fetch/load path -- key the TB cache on
     physical and virtual addresses correctly, designed once so AArch64 reuses
     it.
     *Where it stands (dd8a7d9).* Done: the `cortex-a9`/`cortex-a15` models,
     so `"arch": "armv7a"` opens a machine, and `machines/virt-a15.json`;
     `decode.Profile.a_v7a` for Thumb-2 on the A profile; CP15 as snapshotted
     core state with the invalidation rules (any write that changes
     translation or the vector base drops the block cache and both TLBs);
     vectors from VBAR; the ARMv7 A32 barriers and hints; MCRR/MRRC through
     `cp_read64`/`cp_write64`; and the short-descriptor MMU
     (`a/mmu.zig`: sections, supersections, second-level tables, large and
     small pages, domains, AP[2:0] and AFE's AP[2:1], XN/PXN, TTBCR.N, an
     ASID-keyed TLB with per-access permission checks) with DFSR/IFSR and
     DFAR/IFAR. Six of the eight v7-A tests are trace-identical to QEMU
     (t_hello, t_alu, t_mul, t_modes, t_mmu, t_asid). (t_gic_timer's UART
     was recorded as matching, but only QEMU's had been run; see below.)
     *Done after M12.P:* the ARMv6/v7 media instructions in A32 state,
     which the tester had found missing (uxtb, rev, ubfx, bfi, uadd8,
     sel, pkhbt, udiv, ldrex and the rest took an undefined exception
     where QEMU runs them). `decode_a32.media` decodes the whole media
     space -- the SIMD adds and subtracts, packing, the extends,
     saturation, reversal, the dual and most-significant-word multiplies,
     the divides, USAD8 and the bitfields -- into the `Insn` the T32
     decoder makes, so they share its lowerings; plus UMAAL, the
     exclusives with LDREXD/STREXD (one doubleword exclusive access), and
     the hints (WFI, WFE, YIELD, SEV) in MSR's space. Divide follows the
     model: Cortex-A15 has it in both instruction sets (ID_ISAR0 2),
     Cortex-A9 in neither (0); before, both said Thumb only. New test
     t_media is trace-identical to QEMU. t_dpage is now too: it had
     failed on a media instruction clang emitted, and behind that on the
     oracle, which ran virt with 128 MiB where virt-a15.json has 256 (its
     pages at 0x48000000 were an external abort in QEMU only;
     `oracle_a32.py --mem`).
     *Done next:* GICv2 and the generic timer as core devices
     (`a/gic.zig`, `a/timer.zig`; `"interrupt_controller": { "kind":
     "gicv2", "base", "cpu_base" }`, a peripheral's irq n being SPI n).
     The GIC is QEMU's virt one: 288 INTIDs, eight priority bits, no
     Security Extensions, one CPU, with the priority mask, binary point,
     running priority and preemption, EOImode and GICC_DIR, SGIs through
     GICD_SGIR. The timer's counter is the machine clock (one tick an
     instruction, CNTFRQ 62.5 MHz as QEMU's), the physical and virtual
     timers drive PPIs 30 and 27, a sleeping core wakes at the next one
     (`wakeDeadline`), a trace is not run past it (`nextDue`), and CNTKCTL
     opens them to User mode. t_gic_timer passes on ladybug for the first
     time -- the earlier note that its UART matched was QEMU's alone, as
     run_arch.py never ran ladybug's UART; it does now -- and new t_gic2
     (identification, SGIs, priority order and preemption, the
     pending/active/config registers, EOImode, the virtual timer)
     matches QEMU line for line. MRRC's helper call had an i32 result in
     an i64 temp, a TypeMismatch no test had reached. *Then, for the Linux boot:* LPAE (`mmu.translateLong`: TTBCR.EAE,
     the T0SZ/T1SZ split, 1 GiB/2 MiB/4 KiB levels, XNTable/PXNTable/
     APTable, the access flag, the ASID from the TTBR TTBCR.A1 names,
     long-format DFSR/IFSR) -- the armsr kernel *is* an LPAE build, the
     earlier note here that it was not was wrong; t_lpae passes and v7a
     is in the gate's arch list, 11/11. A Linux loader (`"boot":
     "linux"`, `"dtb"`: the zImage at RAM + 0x10000, the device tree at
     RAM + min(RAM/2, 128 MiB), r0 = 0, r1 = ~0, r2 = the tree), PSCI over
     HVC (`"psci": true`, QEMU's function set, anything else UNDEFINED),
     ThumbEE's TEECR/TEEHBR (ID_PFR0 promises them and __v7_setup writes
     them), and the PL011's Arm peripheral ID (`"id": "arm"`; the
     Luminary one the plugin reported kept amba-pl011 from binding).
     `machines/virt-a15-linux.json` boots the OpenWrt armsr kernel through
     its whole init, console on ttyAMA0, to `Run /init`. VFPv4-D32 on the
     A profile: D0-D31, FPSCR and FPEXC in the state; A32's coprocessor
     10/11 encodings through the shared VFP decoder; the A profile's FP
     check (FPEXC.EN and CPACR's grant at this level, else UNDEFINED --
     Linux's lazy switching) folded into the block key as MODE_FP_READY;
     VMRS/VMSR of FPSID, MVFR0/1 and FPEXC with the FPU off; QEMU's ID
     values. New t_vfp matches QEMU. The kernel now reports "VFP support
     v0.3: implementor 41 architecture 4 part 30 variant f rev 0" as QEMU
     does; init then dies of SIGILL on `vdup.32 d0, r1` (musl's memset):
     the user space is built for NEON, which is next. Known differences
     from QEMU's transcript so far: no GICv2m frame (0x08020000), PL061
     (0x09030000) or PL031 (0x09010000), so those probes fail. NEON
     (`common/neon.zig`, one `exec` per encoding the decoder also asks
     whether an encoding is defined; VLDn/VSTn lifted to guest accesses).
     New t_neon, run as A32 and as T32 (t_neon_t), hashes some 340
     instructions over a pool of edge vectors and matches QEMU line for
     line; it found VTBL/VTBX reading every index but the top one as out of
     range, VCVT.F16.F32 converting two lanes of four, the half conversions
     ignoring FZ on single inputs and FPSCR.AHP, and the alignment
     qualifiers never checked (new `MemOp.align_to`; the JIT leaves such an
     access to the step). In T32 on the A profile: MRC/MCR and MRRC/MCRR of
     CP14/CP15, VLDM/VSTM of D16-D31 (plain `decode`'s feature set lacked
     D32, so they came back undefined before the core's features were
     asked) and NEON's 8/16-bit scalar transfers. *Memory*: `main` handed
     every command a process-lifetime arena, so nothing the engine freed
     was ever freed; a Linux user space (every exec drops code pages)
     reached 86 GB and was OOM-killed. Now `init.gpa`; the boot holds at
     ~270 MB. The arena had also hidden a use-after-free: extending a
     superblock trace freed it while `noteChain` still wrote to it (Debug
     builds crashed on 30 irqfz seeds; 0 now). Preinit's segfaults (jshn,
     "Failed to parse message data") were A32 VLDR from a literal reading
     Align(PC, 4) with T32's PC (+4, not +8): json-c's
     `json_object_new_object` loads its {type, refcount} pair that way, and
     got the branch before it; found with `lw` on the object's type word.
     t_neon now has literal loads too. Console receive for an OS: `--console-in
     -` reads the terminal live (not reproducible), `dev:console_pending()` /
     host `console_pending` (ABI 6) says whether a byte waits, and the PL011
     (uart.lua and uart.c alike) with "rx": "console" raises RX/RT while one
     does, polled every 100k clock ticks (a reset clears a device's timers:
     the poll is armed in reset). `armsr_armv7.py --record OUT --ladybug BIN`
     drives the same boot as QEMU's: **the kernel boots to a root shell and
     runs commands**; 17 of 19 milestones. Missing: the PL031 (no model), and
     `uname` reporting the hostname -- /etc/init.d/system has not run yet
     when QEMU's transcript would have it, because the guest gets there at
     ~50 MIPS and spends some 15 s of guest time between `kmodloader: done`
     and urngd, where QEMU spends 0.5 s (being looked at).
     Waiting for the hostname (the recorder presses Enter until the prompt
     has it, up to 20 min) passes that milestone too: the 15 s were
     Dropbear generating its host keys (found with `x`/`disas` at virtual
     addresses, new in the debugger and scripts), real work at ladybug's
     speed. A PL031 (plugins/pl031.lua, QEMU's register for register,
     counting the machine clock from a machine-file epoch) is the last
     milestone. **M12.4's acceptance is met: 19 of 19 milestones**
     (`armsr_armv7.py --record OUT --ladybug BIN`, about 6.5 min wall; the
     transcript is linux/expected/armsr-armv7.ladybug.console).
     BE8: CPSR.E is MODE_BE in the block key, and under it every data
     access is big-endian (a pass after lifting); a VFP double's and
     LDREXD/STREXD's words swap; SETEND in A32 and T32 (a helper, ending
     the block); MSR writes E at any privilege; exceptions take E from
     SCTLR.EE. New t_be/t_be_t match QEMU, after one more difference they
     found: with the MMU off every access is Strongly-ordered, so an
     unaligned one faults whatever SCTLR.A says (as QEMU). In T32 on the A
     profile: MRS/MSR of CPSR/SPSR, CPS with A and a mode, LDREXD/STREXD.
     SRS and RFE in both instruction sets (every addressing mode each
     has): SRS reads the other mode's SP through `banked_sp` and stores
     with ordinary guest accesses; RFE loads both words before writing
     anything, then `rfe` restores CPSR (T too). New t_srs/t_srs_t match
     QEMU. SMC is UNDEFINED, as on QEMU's virt without EL3. Not done:
     banked MRS/MSR (the Virtualization Extensions: Hyp code only), and
     BE page-table walks (SCTLR.EE), which only a big-endian kernel needs.
     *The Linux acceptance needs a machine file before it needs more CPU*:
     the DTB at 0x48000000 with r0=0, r1=0xffffffff, r2=DTB and SVC entry at
     0x40010000 (CPSR 0x400001d3), GICv2, the generic timer, a PL031 RTC and
     PSCI over HVC. The DTB QEMU hands the kernel is recorded in
     `tests/firmware/linux/expected/armsr-armv7-virt.dts`; plan the machine
     file and a `"boot": "linux"` loader path alongside the GIC and timer
     work so the boot is runnable when the CPU is ready.
5. **AArch64** (ARMv8-A). A64 decoder and lifter (the IR is already 64-bit),
   EL0-EL3 with PSTATE/SPSR/ELR, VMSAv8-64 translation (4K/16K/64K granules),
   GICv3, generic timer, PSCI via HVC/SMC, AdvSIMD/FP. Acceptance: boot an
   AArch64 Linux on `virt` to a shell vs QEMU.

   *Design (2026-11-15), for approval before any of it is built.*

   The target is what the acceptance needs, then what QEMU's `virt` with a
   Cortex-A53/A57 gives a guest by default: EL1 and EL0 only (no EL2/EL3,
   as `-M virt` without `virtualization=on,secure=on`; HVC is PSCI, SMC
   UNDEFINED), AArch64 at both (no AArch32 EL0 at first), GICv2 first
   (QEMU's `virt` default, what the armsr armv8 kernel probes; GICv3 after),
   the 4K granule first (Linux's default; 16K/64K after). What exists and
   is reused: the engine and IR (64-bit addresses, v128 lanes, FP ops,
   exclusives, the JIT for scalar ops), `gic.zig` and `timer.zig` (the
   timer's registers become system registers), the PL011/PL031 plugins,
   PSCI, softfloat, and the tester's `tests/firmware/arch/a64` suite with
   `oracle_a64.py` (QEMU and unicorn) and its pinned trace format.

   New: `src/arch/arm/a64/` -- `decode.zig` (A64 into an `Insn` of its
   own: the encoding is regular enough that the decoder is tables of
   classes, not the T32 shape), `lift.zig` (onto the IR, no helpers for
   data processing, loads/stores or FP; helpers for system registers,
   exceptions, ERET, WFI, DC/IC/TLBI, and AdvSIMD's rare ops as for NEON),
   `cpu.zig` (state, exceptions, system registers), `mmu.zig` (VMSAv8-64:
   TCR_EL1.T0SZ/T1SZ/TG0/TG1, 4-level walks, the access flag faulting
   rather than hardware-updated, ASIDs from TTBRn_EL1, MAIR only for the
   Device-vs-Normal alignment rule), `disas.zig`. Machine files say
   `"arch": "armv8a"`, `"cpu": "cortex-a53" | "cortex-a57"`.

   Steps, each committed and checked against QEMU before the next (the
   a64 suite's UART, and `oracle_a64.py` traces where a test has them),
   decoders differentially fuzzed against unicorn as Thumb's was:

   - **A64-1. Skeleton and integer core.** State (X0-X30, SP_EL0/SP_EL1,
     PC, NZCV, DAIF, CurrentEL, SPSel), bare boot at EL1, the whole
     integer ISA: data processing (immediate, register, shifted/extended,
     bitfield, conditional select/compare, multiply/divide, CLZ/REV/RBIT),
     branches, loads/stores in every addressing mode (pairs, unscaled,
     register offset, literal, acquire/release, exclusives). Acceptance:
     t_hello, t_alu, t_ldst match QEMU; unicorn diff fuzz clean.
     *Status: done.* `src/arch/arm/a64/` (lift.zig decodes as it lifts;
     cpu.zig the state and engine interface), `machines/virt-a53.json`,
     the session's third core. t_hello, t_alu and t_ldst match QEMU's
     UART and its trace instruction for instruction (13717 for t_alu);
     new tools/a64_fuzz_diff.py (random data processing, and with --mem
     loads/stores through a re-pointed base) is clean over ~80k
     instructions against unicorn, after it found that a writeback to a
     base the load also writes must come last (QEMU's order), computed
     from the base before the load replaced it. Binary traces, render and
     snapshots work; the SIMD registers are 64-bit halves in the state so
     trace schemas stay 8 bytes wide. Not yet: the 128-bit exclusive pair
     (LDXP/STXP of X registers), CRC32, an A64 disassembler (the debugger
     shows words). *All three since done*: LDXP/STXP with A64-6, CRC32
     with the Cryptographic Extension (after A64-6). The disassembler
     (a64/disas.zig, after A64-6) prints capstone's syntax -- LLVM's
     aliases, capstone's immediates and its quirks (post-index offsets
     unsigned, ANDS's X immediates signed, BFC from the zero register,
     what it rejects as UNPREDICTABLE) -- with system-register, SYS,
     hint, barrier and PSTATE names generated from capstone
     (tools/gen_a64_sysnames.py -> a64/sysnames.zig); what it does not
     know it leaves as `.inst`, never a guess. `ladybug disas --arch
     armv8a` and the debugger's listings use it. tools/a64_disas_diff.py
     holds every line it prints to capstone's, and is now in the gate
     (`a64-disas`, 60k words): 0 differences in 450k random words over
     every class, 95.7% of what capstone decodes covered -- all of
     ARMv8.0: the base ISA, loads and stores, system, scalar FP, Advanced
     SIMD (vector and scalar, every group), the Cryptographic Extension and
     the structure loads and stores. What it leaves as `.inst` is later
     than the A53/A57 (MTE, PAC, SHA3/SM3/SHA512, the dot products, FCMLA,
     BF16, SQRDMLAH, RCpc, MOPS, BC.cond) or half precision.
   - **A64-2. Exceptions and system registers.** SVC/HVC, synchronous
     aborts with ESR/FAR, IRQ/FIQ/SError routing by DAIF, VBAR_EL1 and the
     four vector groups, ELR/SPSR, ERET, EL0, MRS/MSR of the EL1 system
     registers QEMU's `virt` exposes (ID registers with QEMU's values),
     WFI/WFE, PSCI over HVC. Acceptance: t_exc, t_sys match QEMU.
     *Status: done but for what needs the MMU.* Exception entry and ERET
     (SPSR/ELR/ESR/FAR, the vector group by origin, SP_EL0/SP_EL1 banked
     and swapped, NZCV cleared on entry as QEMU does), SVC, BRK (a stop
     with --stop-on-fault, which the fuzzer uses), UNDEFINED as an
     exception, aborts as EC 0x20/0x21/0x24/0x25, PSCI over HVC (every
     HVC a PSCI call, unknown functions NOT_SUPPORTED -- the A32 core
     changed to match), SMC UNDEFINED, MSR to SPSel/DAIFSet/DAIFClr, the
     EL1/EL0 system registers with QEMU's A53/A57 ID values, DC ZVA as
     stores, TLBI dropping the soft TLB. t_exc and new t_el0 (EL0, SPSel,
     five kinds of exception) match QEMU's trace instruction for
     instruction; t_sys matches but for its data abort, which needs the
     MMU. Not yet: EC 0x18 traps (EL0 DAIF access with UMA clear is
     UNDEFINED here), PC/SP alignment faults, CPACR's FP trap (with
     A64-5), SError.
   - **A64-3. MMU.** VMSAv8-64 with the 4K granule, TLBI, the fast memory
     path's probe; then 16K/64K. Acceptance: a new t_mmu (two ASIDs, a
     demand pager as t_dpage) matches QEMU.
     *Status: done.* `a64/mmu.zig`: TTBR0/TTBR1 by TxSZ, TBI, EPD; 4K and
     64K granules (16K too, but the A53/A57 have none, so it falls back
     to 4K as QEMU's does); tables with APTable/UXNTable/PXNTable; blocks
     and pages with AP, PXN/UXN (EL0-writable never EL1-executable), WXN,
     the access flag faulting; faults with their level; an ASID-tagged
     TLB; AT into PAR_EL1 in QEMU's format. New t_mmu (48-bit, 4 levels,
     MAIR, permission/AF/translation faults at each level, TTBR1, TBI, two
     ASIDs with no TLBI between, a demand pager, EL0 faults, AT) and
     t_gran (64K, and 4K/64K halves at once) match QEMU's traces, as now
     does t_sys. run_arch.py folds ladybug's line for a fetch that faults
     into the branch before it, which is how the QEMU oracle records a
     prefetch abort.
   - **A64-4. Timer and interrupt controller.** CNT* as system registers on
     `timer.zig`, GICv2 as on v7-A; then GICv3 with its system-register CPU
     interface. Acceptance: a t_gic2 port, then t_gicv3, match QEMU.
     *Status: GICv2 done; GICv3 deferred.* The GICv2 is v7-A's device; the
     timer (v7-A's too) lives in the core's system registers with CNTP_*
     and CNTV_* gated for EL0 by CNTKCTL_EL1; IRQ and FIQ are taken in
     beforeBlock when DAIF allows, wake WFI when it does not, and show in
     ISR_EL1; the next timer deadline wakes a sleeping core and bounds
     superblock traces. virt-a53.json has QEMU's default GICv2. New
     t_timer matches QEMU (its output is what does not depend on the
     clock's speed; run_arch.py runs it, and gets per-test QEMU boards, on
     plain `virt`). GICv3 (the redistributor, the ICC_* system-register
     CPU interface) waits until after the Linux boot, which QEMU's `virt`
     does with a GICv2.
     *GICv3 done (after A64-6).* The GIC model takes a version: a GICv3
     (`Gic.createV3`) as QEMU's `virt,gic-version=3` has it for one core
     without EL3 -- one Security state (DS reads as one; group 0 is
     signalled as FIQ, group 1 as IRQ), affinity routing always on (ARE
     reads as one, as QEMU has no legacy mode), no LPIs, five priority
     bits in the CPU interface (the A53/A57's; PMR reads back masked, BPR
     minimums 2 and 3). The distributor keeps the SPIs, with IROUTER kept
     but not acted on; the redistributor's RD frame has CTLR, IIDR, TYPER
     (the last one) and WAKER, its SGI frame the SGIs' and PPIs' groups,
     enables, pending, active, priorities and configuration; the CPU
     interface is the ICC_*_EL1 system registers (PMR, IAR/EOIR/HPPIR/BPR
     0 and 1, AP0R/AP1R, DIR, RPR, SGI0R/SGI1R/ASGI1R, CTLR, SRE reading 7,
     IGRPEN0/1). Machine files: `"kind": "gicv3"` with `"redist_base"`
     (AArch64 only), machines/virt-a53-gicv3.json, and
     machines/virt-a57-gicv3-linux.json with QEMU's gic-version=3 device
     tree (seeds fixed; linux/expected/armsr-armv8-virt-gicv3.dts).
     Checked: t_gicv3 matches QEMU (run_arch.py now picks a machine per
     test), so the a64 suite is 11 of 11; new unit tests of the
     redistributor, the ICC interface by group, SGIs, IROUTER and the
     IDs; and **OpenWrt armsr armv8 boots to a shell on the GICv3, 18 of
     18 milestones** (`armsr_armv8.py --machine
     machines/virt-a57-gicv3-linux.json`; the ITS QEMU's tree lists goes
     unused, as no LPIs are advertised). v7a's 18 and both GICv2 Linux
     boots unchanged.
   - **A64-5. FP and AdvSIMD.** Scalar FP on the FP ops, AdvSIMD on the
     v128 lane ops (rare ones as helpers, the line documented as NEON's),
     FPCR/FPSR. Acceptance: new t_fp/t_simd as t_vfp/t_neon, matching QEMU.
     *Status: done.* a64/fp.zig lifts the SIMD&FP loads and stores (every
     addressing mode, pairs, literal, LD1-4/ST1-4 by structure, lane and
     replicate) and scalar FP onto the IR's FP ops (FPCR the control word,
     flags into FPSR); a64/advsimd.zig runs Advanced SIMD data processing
     on the register file through one helper, as neon.zig does for A32,
     with FPCR (not A32's standard mode) for its FP lanes; the copies to
     and from the general registers are lifted. CPACR_EL1.FPEN is
     MODE_FP, EC 0x07 when it traps. Checked: tools/a64_fuzz_diff.py --fp
     and --simd against unicorn's Cortex-A53 (~80k instructions, Q0-Q31
     and FPSR after each; it found FMULX/FRECPS/FRSQRTS needing FZ's
     flush before their special cases, and SLI #0 panicking), random-
     encoding tests that the executor and the lifter never panic and
     always emit IR that verifies, and new t_simd (the FP trap, ~140
     instructions over edge vectors under a non-default FPCR, the moves
     and the structure loads and stores) matching QEMU line for line. Not
     done: half-precision arithmetic (ARMv8.2).
     *The Cryptographic Extension and CRC32, done after A64-6*, so
     ID_AA64ISAR0 (QEMU's 0x11120: AES with 64-bit PMULL, SHA1, SHA256,
     CRC32) is no longer a promise ladybug does not keep. a64/crypto.zig
     has AESE/AESD/AESMC/AESIMC, SHA1C/P/M/H/SU0/SU1, SHA256H/H2/SU0/SU1
     and the 64x64 PMULL as pure functions after the Arm ARM's pseudocode,
     decoded ahead of everything else in advsimd.exec (PMULL .1Q in three
     different); CRC32{B,H,W,X} and CRC32C* are a pure helper (`crc32`)
     the integer lifter calls. Checked: unit tests run FIPS-197's AES-128
     through AESE/AESMC (and back through AESD/AESIMC), SHA-1 and SHA-256
     of "abc" through the hash and schedule instructions, and the CRC-32
     and CRC-32C check values; tools/a64_fuzz_diff.py --crypto (27k
     instructions, three seeds) matches unicorn's A53; new t_crypto (the
     known answers, every instruction over a pool of vectors, every CRC
     width) matches QEMU, trace and all, so the a64 suite is 12.
   - **A64-6. Linux.** The arm64 `Image` loader (its header: text_offset,
     image size; x0 = the DTB), `machines/virt-a57-linux.json`, and the
     OpenWrt armsr armv8 image (already in firmware/images) through
     `tests/firmware/linux/` like armv7's. Acceptance: boot to a shell,
     every milestone QEMU's transcript has.
     *Status: done.* The session loads an arm64 Image as QEMU's -kernel
     does (RAM + text_offset, moved past QEMU's 2 MiB boot stub; the DTB
     at RAM + min(RAM/2, 128 MiB); x0 = the DTB), machines/virt-a57-
     linux.json with QEMU's DTB (seeds fixed) beside it, and the LDXP/
     STXP of X registers the kernel's atomics need (the monitor on the
     first doubleword, 16-byte aligned). tests/firmware/linux/
     armsr_armv8.py drives it as armsr_armv7.py does (now waiting for the
     hostname under QEMU too): **OpenWrt armsr armv8 boots to a root shell,
     18 of 18 milestones** (about 9 min wall; the transcript is
     linux/expected/armsr-armv8.ladybug.console).

   Not in scope until asked: EL2/EL3 and the Security/Virtualization
   Extensions, AArch32 at EL0, SVE, pointer authentication, MTE (the
   Cortex-A53/A57 have none of the last three).

### M12.IR — IR 2 (between M12.4 part 2 and the rest of M12.4)

The user's decision, taking priority over the rest of M12.4 (A32 parts 1
and 2 -- ARMv4T/v5TE on versatilepb, identical to QEMU, fuzzed against
unicorn -- are committed; v7-A resumes after this, lifting onto the new
ops).

*Why.* Three things the IR as it stands cannot carry into the A profile and
AArch64:

- **Semantics hidden in helpers.** DSP, SSAT/USAT, RBIT, every VFP
  operation and the exclusive monitor are `call`s. Taint, MMIO model
  inference, the printer and any optimiser see an opaque call where the
  instruction computes something well defined; taint in particular
  over-approximates through them. NEON and AdvSIMD would multiply this.
- **No vector or wide values, no block linking.** NEON/AdvSIMD (and MVE)
  need 128-bit values and lane operations; AArch64 needs 128-bit loads and
  stores; and a Linux boot needs the engine to chain blocks instead of
  returning to the dispatcher after every one.
- **Speed.** 15.3 MIPS on a tight Thumb loop (ReleaseFast); booting Linux
  needs several times that. The interpreter reloads every global byte by
  byte from the CPU state, recomputes flags nobody reads, and dispatches
  through the block cache between blocks.

*Plan*, each step committed with byte-identical traces over the whole
regression set (the tester's corpus and arch suites, the system tests, the
proofreader's repros), the fuzz determinism tests, taint through every new
op (v128 too), and thumb_fuzz_diff clean on every profile:

- **A. First-class ops for the hidden semantics.** Saturating add/sub
  (signed and unsigned) and `sat` to N bits, each with a "saturated"
  second result the lifter ORs into Q; `rbit`; floating point over
  bit-typed values -- fadd, fsub, fmul, fdiv, fsqrt, fma, fcmp (NZCV),
  fcvt (f16/f32/f64, integers, fixed point), fmin/fmax/fminnm/fmaxnm,
  frint -- each with an explicit FP-control operand (rounding mode, FZ,
  DN, AHP, in FPSCR's bit positions) and the cumulative exception flags as
  a second result, executed on the existing softfloat; exclusives
  (`guest_ld_excl`, `guest_st_cond`), `cmpxchg` and `mb` (full, acquire,
  release), with the monitor in the environment and its clearing left to
  the architecture. The ARM lifter moves off the dsp, ssat/usat, rbit,
  vfp and exclusive-monitor helpers; helpers remain only for system-level
  work (exception entry and return, MRS/MSR, CPS, CP15, SG/BXNS, TT, WFI,
  SVC, BKPT).
  *Status: done.* A1 added the ops; A2 moved the lifter onto them:
  `dsp_lift.zig` lowers every DSP instruction to ordinary ops plus
  `addsat_*`/`sat_*` (GE and Q are globals), `vfp_lift.zig` every VFP
  data-processing instruction to the FP ops with FPSCR as the control word
  and the flags ORed back, and the exclusives are `guest_ld_excl`/
  `guest_st_cond`/`excl_clear` on an `interp.Monitor` the CPU owns. The
  rbit, ssat, usat, dsp, vfp, excl_set, excl_check and clrex helpers are
  gone. `dsp.compute` and `vfp.exec` stay as the reference semantics the
  lowerings were checked against.
- **B. What the A profile and AArch64 need.** A `v128` type with a small
  lane-op set (8/16/32/64-bit elements: add, sub, mul, logic, shifts,
  compare to mask, dup, lane extract/insert, zip/unzip/permute, widen and
  narrow, saturating forms, FP lanes on the same softfloat), designed so
  NEON, AdvSIMD and MVE lift onto it (rare operations may stay helpers;
  the line is documented); 64- and 128-bit guest loads and stores; v128 to
  and from i64 halves; `goto_tb` and `lookup_and_goto_ptr` for chaining.
  *Status: done.* `v128` temps take two scratch slots (the second a pad
  that is never an operand), so the interpreter's `u64` scratch and every
  scalar path are untouched. 48 `_vec` ops with a `vece` element size
  (semantics in `src/ir/vec.zig`, shared with any future folder), the FP
  ops lane-wise at v128 plus `fcmp_vec` masks, 128-bit `ld`/`st` and
  `guest_ld`/`guest_st` (two 64-bit halves in address order, either byte
  order), and `cat_vec`/`extract_vec` for i64 halves. Helpers stay for
  crypto, polynomial multiply, the estimates and size-changing FP
  conversions (docs/ir.md). The ARM lifter now ends a block with
  `goto_tb 0/1` where the next PC is a constant and `lookup_and_goto_ptr`
  after a computed branch (BX and exception-return paths, which go
  through a helper, keep `exit_tb`); the engine treats all three alike
  until C3.
- **C. Speed**, measured after each step on the spin loop, the tester's
  t_alu (lm3s6965evb) and MicroPython on the nRF (Lua and C machines):
  (1) a block optimiser -- constant folding, copy propagation, dead code
  and above all dead-flag elimination -- that never removes a guest access
  or a side-effecting helper and keeps globals exact wherever a stop can
  happen, with `ladybug emu -d op,op_opt` dumps; (2) globals cached in
  scratch within a block, written back before exits, stop points and
  helpers that touch them; (3) block chaining through goto_tb and
  lookup_and_goto_ptr, invalidated on code writes, flushes and mode
  changes; (4) a compact pre-decoded execution form if dispatch still
  dominates.

  *Status: done.* Measured with tests/firmware/bench.py (ReleaseFast,
  median of 5), MIPS against fcee298:

  | workload | fcee298 | after C | |
  |---|---|---|---|
  | loop | 14.6 | 72.5 | 4.97x |
  | t_alu | 10.7 | 25.3 | 2.36x |
  | t_vfp | 3.6 | 4.2 | 1.18x (start-up bound: 10k insns) |
  | upy-c | 9.1 | 25.2 | 2.78x |
  | upy-lua | 6.3 | 11.5 | 1.82x |
  | cnc | 6.0 | 8.2 | 1.37x |
  | cnc-long | 11.1 | 37.4 | 3.37x |
  | a32-alu | 6.8 | 32.4 | 4.75x |

  In order: C0 interpreter hot-path fixes (no scratch zeroing for a
  verified block, shape table, direct state reads); C1 the optimiser and
  `-d op,op_opt`; C1b merged instruction boundaries, hot-block
  optimisation, cheaper carries; C2 globals in locals, measured slower in
  this interpreter and left off (`--opt-promote`); C3 chaining; C4 the
  compact form, where operands are direct pointers, so a global costs
  what a local does (which is why C2 is not needed); C5 start-up (lazily
  filled flash) and translation (verify, constant interning) costs. The
  device timer scan and the proofreader's round 11 fixes went in
  between. Timings on this machine move 10-15% with where the binary's
  pages land; compare copies side by side.

### M12.IR2 — IR 3 (before the rest of M12.4)

The user's decision, after IR 2: three more things the emulator needs
before the A profile is worth finishing, each independent of the ARM
work and each cheaper now than after it.

*Why.*

- **Cross-block optimisation and a fast memory path.** IR 2 optimises
  one block at a time. A block cannot know which flags its successor
  reads, so every exit writes every flag it computed ("all globals live"
  at the exit), and a loop body of three blocks recomputes what the
  optimiser could drop if it saw the loop as one unit. And every guest
  access still goes through the address space's region walk: on the loop
  workload, memory is now the largest remaining cost. Exit liveness (1a)
  is cheap and measurable on its own; traces (1b) are the general answer
  if 1a leaves a gap; a soft-TLB (1c) makes a RAM access a pointer
  dereference where nothing needs to watch it -- and everything that
  needs to watch it (hooks, taint, injection, watchpoints, MMIO stats,
  the fuzz policy, bit-band, dirty tracking for snapshots, code pages)
  has a switch that turns it off, so the observable behaviour is the
  same either way, which optcheck can test.
- **A binary trace and reverse execution.** The text trace is what every
  check in this project rests on, but it is a rendering: no tool can
  read it back without parsing, and it does not carry memory accesses
  or device traffic. A versioned record stream carries everything the
  guest did; the text trace becomes one renderer over it (byte for
  byte, so tracecheck keeps its meaning), Tenet another. With every run
  deterministic (plugins included), reverse execution is keyframe
  snapshots plus re-execution from the nearest one; the store log finds
  where a watched address last changed. `-d op_opt` annotated with guest
  pcs is what makes an optimised block readable next to its trace.
- **A C API and Python bindings.** The library is only reachable from
  Zig and the CLI. A stable C API over the session, driven by the state
  schema so it is not per-architecture, and a ctypes package over it,
  are how scripts, notebooks and other tools use the emulator -- and how
  the tester's harness stops shelling out.

*Plan*, one green commit per logical step, each gated on tracecheck
(71 identical), optcheck, --determinism and the unicorn fuzz, with
bench.py numbers against fcee298 and against 1098a2e (the end of IR 2):

- **Part 1.** 1a exit liveness: for a `goto_tb` to a successor already
  translated, the successor's live-in globals at the exit instead of all;
  re-optimise or fall back to all-live when the successor changes. 1b
  traces from hot chains, if 1a leaves a gap: the lifted IR of a loop
  body or a straight line of direct exits, concatenated with internal
  exits as side exits, optimised as one unit; side exits and stops
  restore exact state through insn_start; never used when tracing, taint
  or a breakpoint in range needs the exact form; invalidated as chains
  are; `--no-trace-opt`. *1a status: done, and it yields nothing
  measurable.* Sound exit liveness on ARM needs (1) the pc and the mode
  key live at every exit (the engine reads them), (2) exact state
  wherever an exception may be taken between blocks -- the entry stacks
  the flags -- which is every block boundary, so an exit's unwritten
  globals live in an "epilogue" the engine runs (`Engine.settle`) before
  anything but the assumed successor sees the state: an exception
  delivery (the architecture's `beforeBlock` gets a `Settle` callback),
  a hook, a stop, a flush, a different successor, or the successor in
  the exact form; and (3) the successor's live-in must count a stop point
  (a guest access, a helper call) as reading everything, since a fault
  there is reported with exact state. (3) is what defeats it: nearly
  every ARM block loads or stores before its first flag-setting
  instruction, so its live-in is everything. Epilogues occur on 14% of
  MicroPython's blocks and none of the loop, CNC, t_alu or A32 hot
  blocks; timings are within noise of 1098a2e. The machinery stays (it
  is what any deferral needs), and the next step is deferral at stop
  points themselves. *1a' status: done* (`src/ir/defer.zig`). A global
  write that nothing reads before it is overwritten, but that a fault at
  a guest access in between would expose, runs in the access's epilogue
  instead of in place: the engine runs it only when the block actually
  stops there (a fault, a helper stop, an interrupt request at a
  boundary), and applies the predecessor's exit epilogue masked by what
  the block has written by then. What may be deferred: groups of
  instructions (joined by the temps and globals they pass) that run on
  every path to the stop, whose outputs nothing outside the group has
  overwritten and whose temp inputs are unchanged by then; their global
  inputs are copied into temps where the group starts. An exit leaves to
  its epilogue exactly what the successor certainly overwrites before
  reading (anything else would be applied at the successor's exit anyway,
  at a cost); the engine reads pc and the mode key, so those are always
  written. The M-profile loop block drops from 60 ops to 51. Measured
  (min of 6, ASLR off) against 1098a2e: loop -5%, MicroPython (C) -1%,
  CNC +1% (within noise); the machinery's own per-block cost was found
  and removed (Loc and the compact op back to 16 and 80 bytes, exit
  bookkeeping behind a null check). Final numbers (min of 4-6, ASLR off,
  against 1098a2e): loop -3%, MicroPython (C) +1%, CNC +2% -- within
  noise -- and the planning (a second optimisation of every hot block,
  about 30 us each) costs the short runs 5-14% (t_alu 0.86x). So it is
  *off by default* (`emu --defer` turns it on; tools/optcheck.py tests it
  on), and the machinery stays: it is what a trace's side exits need. The
  lesson: in the compact form a flag op costs 2-3 ns; what remains is the
  memory path (1c) and dispatch, not the flags. *1c status: done*
  (`interp.Tlb`, filled by `AddressSpace.tlbFill`): a 256-entry
  direct-mapped table of guest pages that are RAM or ROM from end to end,
  with no memory hook and no MMU, which the compact form's loads and
  stores read and write directly; a miss goes through the address space
  and installs the page. A store goes the slow way the first time through
  an entry (dirty and code tracking stay exact), then direct. Flushed on
  a hook, a region mapped, a page that comes to hold code, a block-cache
  flush, a snapshot and a restore; pages holding code are read-only.
  Measured (min of 4, ASLR off) against 1098a2e: loop 1.30 s -> 0.61 s,
  MicroPython (C) 3.98 -> 3.15 s, CNC 1.33 -> 1.03 s. `--no-fast-mem`
  turns it off. Two per-block costs the profile then showed went too:
  the device timer check is one compare for the whole system
  (`System.next_due`), and the plugin block-hook loop runs only when a
  plugin has one; together CNC 1.03 -> 0.77 s, MicroPython (C) 3.15 ->
  2.79 s. *1b (traces): not done.* After 1a' the flags were shown not to
  be the cost; after 1c and the two fixes above, what a trace would
  remove -- the engine loop between blocks -- is about a quarter of the
  CNC run (short blocks) and less elsewhere. It is real, but Parts 2 and
  5 are what users touch; traces are recorded here as the next
  performance step, to be done on the epilogue machinery 1a' left in
  place (side exits need exactly that). Part 1 against 1098a2e (bench.py):
  loop 2.2x, MicroPython C 1.4x, Lua 1.1x, CNC (long) 1.7x, MMIO poll
  1.2x, the short runs at parity; against fcee298: loop 11x, MicroPython C 3.8x,
  CNC 5x, A32 4.5x, t_alu 2.5x. 1c a soft-TLB (page, kind) -> host pointer for
  RAM and ROM, consulted in the compact form's guest_ld/guest_st, a miss
  going to the address space; off whenever anything needs to see the
  access; dirty pages exact; invalidated on region changes, MMU
  maintenance, mode and security changes, restore; `--no-fast-mem`.
- **Part 2.** 2a `emu --trace-out FILE`: a versioned little-endian record
  stream (retired instruction with pc and extra, register deltas, every
  memory access with old value on stores, MMIO device accesses,
  exception entry and return, reset, the stop); `ladybug trace render
  FILE --format text` reproduces today's text byte for byte, `--format
  tenet` if cheap; docs/trace-format.md. 2b the debugger's `rs`, `rc`,
  `goto N`: keyframe dirty-page snapshots every K instructions plus
  deterministic re-execution from the nearest, the store log for where a
  watched address last changed; works with Lua plugins and the
  optimised/compact paths (the last block in the exact form, as budgets
  do). 2c a guest-pc map through the optimiser, so `-d op_opt` annotates
  each op with its guest instruction. *2c status: done*: `Block.insn_pcs`
  (the pcs lifted into the block, in order) and `Inst.src` (an index into
  it, stamped by `Block.emit` from the last `insn_start`, fitted in
  `Inst`'s padding, so it is still 64 bytes). The optimiser carries it
  through every rewrite, and `promote` and the deferral copies inherit
  the instruction they serve; `-d op,op_opt` prints the pc in the margin,
  `.` where it is the same as the line before. So an op that has moved
  past the boundary it followed -- the usual case after merging -- still
  says which guest instruction it is for. *2b status: done.* The debugger
  keeps a keyframe (a snapshot-tree node) every `--keyframe-every`
  instructions (default 100000) and a log of every guest store; `goto N`
  restores the nearest keyframe at or before N and replays to N with the
  console muted and the trace off, `rs n` is `goto` n back, `rc` replays
  the timeline's segments newest first for the last breakpoint or
  watchpoint hit strictly before now, and `lw ADDR [LEN]` answers from
  the store log (what wrote it last, and the `goto` to be just after it).
  Changing state by hand (`reg`, `set`, `restore`) starts a new timeline
  from there. What this needed: the engine keeps the clock a block began
  with when a run resumes inside one (`snapfile.Engine.clock`) --
  otherwise a device read in the rest of that block saw time the
  uninterrupted run did not, and a replay diverged (MicroPython, after
  about 1.5M instructions). tools/revcheck.py: for all 71 tracecheck
  runs, every `goto`/`rs` stop has the pc and the whole register line the
  forward trace has at that instruction count, and `lw` and `rc` agree
  with the binary trace's stores. *2a status: done*
  (`src/emu/trace.zig`, docs/trace-format.md). The recorder mirrors the
  text trace's line discipline event for event (retire, re-render after
  an exception between instructions, a fault's immediate line, a run's
  end), and a tee records everything else written to stderr, so `trace
  render` equals `emu --trace`'s stderr byte for byte on all 71
  tracecheck runs, also with both flags at once (tools/tracefmt_check.py).
  The state is recorded as word deltas against a schema derived from the
  core's `State` (`trace.schemaOf`, for S1 too); memory accesses come from
  an address-space hook (old value on stores to RAM/ROM, region index,
  MMIO flag); the cores emit exception entry/return events, the session
  resets. 5-20x smaller than the text, and faster to write (MicroPython
  3M instructions: text 1.34 s, binary 0.78 s). `--format tenet` too.
- **Part 5.** 5a include/ladybug.h, a stable versioned C API over
  root.zig and session.zig: a machine from a file or an in-memory
  description, image load, memory map, memory and registers by name
  (from the Layout/state schema), run until stop / N instructions / to a
  pc, hooks (block, instruction, memory read/write, MMIO, exception)
  with callbacks on the calling thread and documented re-entrancy,
  snapshot and restore, trace control, plugin loading, errors as codes
  plus a message; libladybug.so and a static library from zig build. 5b
  python/ladybug over it with ctypes: Machine, register attributes,
  hooks as decorators, memory as bytes, exceptions; pytest against
  examples/; docs/python.md.

  *Done.* `include/ladybug.h` with `src/capi.zig`: struct_size-versioned
  options, status codes with a message, a machine from a file or from
  JSON, console and log callbacks, run / step / run-to-pc, registers by
  name (the schema plus `sp`/`lr`/`pc` and the composed `xpsr`/`cpsr`),
  host memory access, the region map, ELF symbols, six hook kinds
  (translate, block, instruction, memory, exception, stop) with a
  re-entrancy guard, snapshots to a file and in memory, the text and
  binary traces, drcov coverage per executable segment, Lua scripts.
  `tests/capi/test_capi.c` drives the whole surface in the `test` step,
  including skipping an instruction from a hook. `python/ladybug` is
  ctypes over it -- `Machine`, `m.regs.r0`, hooks as decorators, memory
  as bytes, `LadybugError` subclasses per status, an exception from a
  hook re-raised out of `run()` -- with 46 pytest cases
  (`python/tests`, in the gate as `python` through `tools/pycheck.py`)
  and docs/python.md. `examples/cortex-m/hello.c` keeps its symbols and
  has out-of-line functions, so the example image has something to hook.

*Order, revised when M12.SI was added:* Part 2a (the binary trace), then
M12.SI's snapshots (S1-S4), then Part 2b (reverse execution, built on
S3's debugger and S4's snapshot tree), then M12.SI's instrumentation
(I1-I4), then Part 5 (whose C API and Python bindings expose S and I
rather than defining their own), then 1b (traces). Then M12.4 resumes:
the A32 part (a) report, VIC/SP804, ARMv7-A.

*1b was deferred at 60b23a4, and is now M12.P's S1.* The reasoning then:
the standing priority is every ARM architecture before MIPS, IR 3 had
already met its goal (loop 11x, cnc-long 5.8x against fcee298), and
tracing the deferred writes would buy about a quarter of the CNC run --
worth having, but not ahead of finishing the architectures. The machinery
it needs is in place and staying: 1a's epilogues, `settle`, `resume_at`
and the exit-liveness sets. It resumes from the 1b notes above as the
first item of the speed milestone.

### M12.P — Speed (between ARMv7-A's MMU and the rest of M12.4)

The user's four speed items, taken after the ARMv7-A short-descriptor
MMU and before the rest of v7-A (LPAE, GICv2, the generic timer,
NEON, BE8). Why here: S2 needs the MMU to exist, because the fast memory
path is refused the moment any MMU is installed -- which today means
every Cortex-M33/M55 machine and every ARMv7-A machine runs every access
the slow way -- and S1's traces and S4's JIT are both easier to judge
against a profile that is not dominated by that.

The order is fixed, and each item is one green commit per logical step,
gated on `tests/firmware/percommit.py` (tracecheck, optcheck, xfz,
determinism, revcheck and snapshot all identical), with bench.py numbers
against 7f64897 reported after each.

- **S1. Superblock traces** -- the deferred IR 3 part 1b, on the epilogue
  machinery 1a' left in `src/ir/defer.zig`. Form a trace from a hot chain
  (a loop body, or a straight line of direct exits), concatenate the
  lifted IR with the internal exits as side exits, and optimise the whole
  as one unit. Every side exit and every stop inside a trace restores
  exact state through `insn_start` and the epilogues; a trace is never
  used where the exact form is needed (tracing, taint, a breakpoint, a
  watchpoint, or an `on_pc` hook in its range); traces invalidate as
  chains do. Flag: `--no-trace-opt`. *If traces do not pay for themselves
  on CNC and MicroPython, say so with numbers and delete `defer.zig`
  rather than keep 1,157 lines that are off by default.*
- **S2. The fast memory path under an MMU.** `tlbFill` refuses whenever
  an `Mmu` is installed, so TrustZone and ARMv7-A machines never get the
  direct page access. Cache the translation result with its permissions
  in the soft TLB, keyed by ASID, privilege, security state and access
  kind, so a hit stays a pointer dereference. TrustZone first (the
  SAU/IDAU answer is static between SAU writes), then the A-profile
  short-descriptor MMU. Invalidate on SAU/IDAU writes, TLB maintenance,
  TTBR/TTBCR/DACR/SCTLR/CONTEXTIDR writes, mode and security changes, and
  snapshot restore. Permission and domain faults stay exact (DFSR/DFAR),
  so a permission miss takes the slow path. `--no-fast-mem` stays the
  control.
- **S3. Lua plugin overhead.** MicroPython runs 1.8x slower with Lua
  peripherals than with C ones. Profile where the per-access cost goes,
  then close it: cheaper call setup, batching, or a declarative register
  model for the common shapes (a status register with a ready bit, a
  counter, a FIFO) that the host runs natively. Measured on upy-lua
  against upy-c.
  *Done (a579dbc), and what it was worth, as the tester separated it.*
  The profile showed the cost was the model's own work, not the call:
  the nRF TIMER model ran about a thousand Lua instructions per access,
  where the host's share of a call is 0.1-0.2 us. Two changes followed --
  in the host, a per-instance `dev` metatable whose `__index` is a plain
  table (one C call per method instead of two, and no registry lookup by
  name) and a positional `dev:counter`; in the script
  (`tests/firmware/plugins/nrf.lua`), no allocations on the access path
  and a scan of only the enabled interrupts. bench.py loads the working
  tree's plugin scripts, so a measurement of the binary alone silently
  ran the new script on the baseline too; the tester's 2x2 (each binary
  with each script, 9 interleaved runs, identical state in every cell)
  gives the true split: **S3 in full 1.54x** on upy-lua against 3f82240
  (12.7 to 19.6 MIPS), of which **the nrf.lua rewrite alone is 1.32x and
  the engine change 1.09-1.14x**. So a user's own Lua model gets about
  1.1x from S3 unless it is written the same way, which is why the
  pattern is in docs/plugins.md. mmio-lua (cmsdk_uart.lua, untouched)
  shows no detectable change. The figures in a579dbc's commit message --
  1.59 s to 1.03 s, the gap to C from 2.95x to 1.91x -- are the full
  change, both halves together, and are superseded by these.
  *Measurement rule from this:* bench.py controls the binary, not the
  scripts, so a commit that changes a plugin script alongside the engine
  silently upgrades the baseline. Engine and script changes go in
  separate commits where possible, and a commit that changes a script
  says so.
- **S4. A JIT backend**, last, because it is the largest commitment and
  benefits from S1-S3. The design goes in this document and to the
  coordinator before any of it is written: host target (x86-64 first),
  technique (copy-and-patch stencils, or a direct emitter), W^X, the code
  cache's size and eviction, invalidation (`code_written`, flushes,
  chain breaks), and how the exact interpreted form stays authoritative
  for anything hooked, traced, tainted or stepped. Built incrementally --
  the hottest ops first, the interpreter for the rest -- so every commit
  is green and measured. Flag: `--no-jit`. The bar: tracecheck, optcheck,
  xfz and revcheck identical with the JIT on.

  *S4 design (proposed after S3, for the coordinator's approval before
  any of it is built).*

  - **What it compiles.** Only the compact form (`ir.fast.Code`) of an
    optimised block -- the form the engine already chooses exactly when
    nothing needs the exact one. Everything that forces the exact form
    today (tracing, taint, breakpoints, watchpoints, the debugger, an
    instruction hook in the block, a budget that ends inside it) still
    gets the interpreted lifted block, so the JIT never has to be exact
    at every instruction: it has to be exactly what the compact form is,
    op for op, at its stop points. The compact form is already the right
    input: every operand is a direct pointer (a frame slot or a CPU-state
    field), constants are folded into the frame, and nothing is looked up
    at run time.
  - **Host and technique.** x86-64 first (System V), a direct emitter of
    machine code in Zig -- not copy-and-patch, which needs stencil
    extraction from LLVM objects in the build and relocation patching, a
    large up-front cost for an emitter whose first versions cover a dozen
    op shapes. Two base registers, the CPU state and the block's frame,
    so every operand is `[base + disp32]`; no register allocation in the
    first versions (memory to memory through two scratch registers),
    which already removes what the threaded form pays per op -- an
    indirect tail call, an operand-pointer load per operand. AArch64 is a
    second emitter behind the same interface, later.
  - **Incremental, and always green.** An op the emitter knows becomes
    inline code; any other op becomes a call to a *single-step* variant of
    its existing compact handler (the same handler body, generated at
    compile time with "return to the caller" instead of "tail-call the
    next op"), followed by a check of `Run.exit`. So the first commit can
    JIT nothing but `insn_start` and moves and still be correct, and each
    later commit moves a family of ops inline and is measured. Guest
    loads and stores inline the soft-TLB hit path (tag compare,
    permission bit, page-crossing and alignment checks) and call the
    handler for the miss, so faults are raised by exactly the code that
    raises them now.
  - **Stops are the compact form's stops.** A JIT block returns the same
    `interp.Exit` the compact form does, with the same `Loc` (the
    instruction's `insn_start` and the op index), so the engine's
    epilogue machinery (`stopped`, `settle`, the deferred writes), the
    clock and `resume_at` see nothing new. `insn_start` stays an op: it
    updates `Run.cur`, decrements the budget and checks the interrupt
    request, as the compact form's does.
  - **W^X.** `mprotect` flips, not a dual mapping. The cache is one
    reserved region carved into 64 KiB chunks; a chunk being filled is
    read-write, and is flipped to read-execute before any code in it runs.
    Compiles are batched: a block that becomes JIT-worthy is queued, and
    the queue is compiled and its chunk flipped at the next block
    boundary, so the cost is one `mprotect` (two syscalls with the flip
    back for the next fill) per batch, not per block -- about 1-2 us, on
    top of a compile we expect to cost tens of microseconds per block, the
    same order as the optimiser and compact compile that already run once
    per hot block. A dual mapping (a memfd mapped RW and RX) saves the
    syscalls but needs a file descriptor and doubles the address-space
    footprint; it is the fallback if the flips show in a profile. Never
    writable and executable at once, and nothing is ever written to disk.
  - **Size, eviction and memory.** A bounded cache, `--jit-cache` (default
    32 MiB of address space reserved, committed only as chunks are used),
    anonymous memory, never on disk -- so it costs RAM, not the disk
    that is the constraint here, and nothing about it grows the build
    tree or `.zig-cache`. When it fills, the whole cache is dropped and
    every block falls back to its compact form, to be JITted again if it
    stays hot: QEMU's policy, with no per-block bookkeeping. A block is
    JITted only after it has run `--jit-after N` times (default 64) *in
    its optimised form*, so the cache holds what is hot; measured
    workloads translate 60 to 1,000 blocks in total, which is well under
    a megabyte of code at the sizes we expect. `--engine-stats` reports
    the code cache's bytes, blocks and resets, so its footprint can be
    watched.
  - **Invalidation.** JIT code belongs to its `Tb`, like `Tb.fast`, and
    is freed wherever the compact form is, so it inherits every existing
    rule: `code_written` (a guest or host write to a page holding code),
    a block-cache flush, `takeTbFlush` (ARMv7-A TLB maintenance and
    TTBR/TTBCR/DACR/SCTLR/CONTEXTIDR writes, the v8-M SAU), and a
    snapshot restore that brings back a code page. A freed block's code is
    not reused piecemeal: its bytes stay in the cache until the cache is
    reset, which keeps freeing O(1) and means nothing can jump into a
    reused hole. A JIT block returns to the engine loop at every exit in
    the first versions, so there are no direct jumps between JIT blocks
    to patch on a chain break; chaining inside the JIT is a later,
    separately measured step, and when it comes, a freed block's
    incoming jumps are unlinked as `Tb.next` already is. The soft TLB is
    read, not compiled in: the inline load and store paths look the entry
    up at run time, so S2's flushes need nothing new.
  - **Self-modifying code** (the tester's point: `smc` runs at 3.2 MIPS
    because every iteration's code write retranslates, and a JIT would
    make each retranslation dearer). Two parts. (1) Today any write to
    *any* code page drops the *whole* block cache; that is the cliff, and
    it is a cliff with or without a JIT. Make invalidation page-granular:
    drop the blocks that overlap the written page (and the chains and
    traces into them), keep the rest. (2) Count invalidations per guest
    page; a page invalidated more than a few times (`--jit-smc-limit`,
    default 4) is marked hot-written, and its blocks are never JITted or
    trace-joined again (they keep the interpreted and compact forms,
    which are cheap to rebuild). So SMC-heavy firmware pays what it pays
    today, on its own pages only, and the rest of the program is JITted
    as normal.
  - **The exact form stays authoritative.** The JIT replaces only the
    compact form, and the engine chooses the compact form only where it
    already chooses the optimised block: so anything that needs every
    instruction boundary -- `--trace`, `--trace-out`, taint, a
    breakpoint, a watchpoint, the debugger and its single-step, an
    `on_pc` hook inside the block, a budget that ends inside it -- still
    runs the lifted block in the interpreter, exactly as today, and never
    reaches JIT code. A superblock trace is subject to the same test over
    its whole range. Coverage, block hooks and `--profile` see block
    boundaries, which a JIT block keeps (it returns to the loop at every
    exit). Memory hooks take a page off the fast path, so the JIT's
    inline access sees a TLB miss and calls the handler, which goes
    through the address space and fires the hook.
  - **Proving it.** Everything in the gate runs with the JIT on, the
    default, and must stay identical: tracecheck (against the reference
    traces, which run the exact form, and with `--opt-after 1` so every
    block is optimised at once), optcheck, xfz, irqfz, hazard, revcheck,
    snapshot, snapfile, fastmem, tracejoin and the arch suites. The
    tester's soak_check runs every long workload to 300M with
    `--flags-off=--no-jit` and compares state, stop and console. And a
    new `jitcheck`, the JIT's own optcheck: every hot block of the corpus
    run once in the compact form and once JITted from the same state and
    memory, comparing state bytes, frame, exit and memory effects; plus
    xfz's random straight-line blocks through both. The first slice is
    (1) above: a JIT that only calls the single-step handlers, which is
    correct by construction and measures the call overhead; then the
    integer ALU, moves, compares and branches inline; then loads and
    stores through the soft TLB.
  - **Expected gain**, to be checked against these numbers. The compact
    form spends most of its time per op on what a JIT removes: the
    indirect tail call to the next handler and the operand-pointer loads.
    On CPU-bound workloads we expect **2-3x over S3** after step (3) --
    `loop` (now 160 MIPS), `branchy`, `cnc-long`, `t_alu`-shaped code,
    `a-mmu` and `tz-ram` (whose accesses now hit the soft TLB) -- and
    perhaps 4x with register caching (step 4) on tight loops.
    MicroPython with C plugins (`upy-c`) should gain less, perhaps 1.5x,
    because a share of it is device accesses and helper calls the JIT
    still makes. Workloads dominated by Lua (`upy-lua`, `mmio-lua`) or by
    MMIO through plugins (`mmio-poll`) will gain little, and `smc` gains
    nothing from the JIT itself -- its improvement, if any, comes from
    page-granular invalidation in step (0). If step (2) does not show at
    least 1.5x on `loop` and `branchy`, the plan stops there and says so,
    as S1's did for traces.
  - **Order of commits.** (0) page-granular invalidation and the
    hot-written mark, which pay off without a JIT; (1) the code cache,
    W^X, the single-step handlers and a JIT that only calls them -- correct,
    and a measure of the call overhead; (2) inline `insn_start`, moves,
    the integer ALU ops and compares/branches; (3) inline guest loads and
    stores through the soft TLB; (4) register caching of the most used
    globals within a block; (5) direct chaining between JIT blocks. Each
    with bench.py against the M12.P baseline.

  *S4 status.* (0) done in 0f68ced: smc 3.87x, nothing else moved.
  (1) done: `src/ir/jit.zig`. Every compact handler is now a C-callable
  step (`fast.Step`, returning next/stop/jump) inlined into its threaded
  wrapper, so the two cannot differ; the threaded form measured 0.96-1.01x
  of a59f0ac after the split (noise). The JIT emits, per op, a call to its
  step and only the control that op can need (a test after a step that can
  stop, a jump after a branch, `br` as a jump alone); rbx holds the `Run`.
  The cache is reserved PROT_NONE, pages flipped RW for a copy and RX
  before anything runs, reset whole by generation when full (`--jit-cache`,
  MiB). A block on a hot-written page is never compiled. Proven by the
  random-block test (now with branches, several instructions and budget
  stops) run through the threaded form and the JIT, including a one-page
  cache that resets, and by `tools/jitcheck.py` in the gate: every corpus
  run with `--jit` and `--no-jit`, as shipped and with `--opt-after 1
  --jit-after 1`, state, stop and console identical (146/146).
  **The measure of the call overhead: 0.71-0.84x** of the threaded form
  on every CPU-bound workload (loop 0.71x, upy-c 0.75x, branchy 0.76x,
  tz-ram 0.74x, a-mmu 0.79x, cnc-long 0.81x; smc 0.98x, since its hot
  pages are never compiled). A C-ABI call and return per op, plus the
  result test, costs more than a threaded tail jump. So the JIT is **off by
  default** (`--jit` turns it on), and is turned on by default only by the
  first step that beats the threaded form. Code is about 33 bytes per op
  (two 64-bit immediates); step 2's inline ops are what shrink it.
  (2) done: inline `insn_start` (its common path: no budget, no retire
  hook, no interrupt request pending, else the step), moves, the integer
  ALU ops, shifts and rotates (the hardware's count mask is the compact
  form's `b % bits`), `setcond`, `movcond`, `brcond`, the width changes,
  extract/sextract/deposit and state loads and stores, with rbx the `Run`,
  r12 the state, r13 the frame and r14 the `Env`. clz, rbit, guest
  accesses, exits, helpers and the fallback still call their steps. The
  JIT is now **on by default**. Against step 1's commit (threaded), 5 runs:
  loop 1.32x, tz-ram 1.27x, mmio-poll 1.21x, branchy 1.20x, a-mmu 1.17x,
  irq-loop 1.12x, cnc-long 1.09x, upy-lua 1.04x, upy-c 1.01x, smc 1.00x.
  Runs of a few milliseconds are 0.89-0.97x (t_alu, t_vfp, cnc, a32-alu),
  where compiling costs more than it saves. Gate with it on: 0 failed.
  **The 1.5x bar for step 2 on loop and branchy is not met** (1.32x,
  1.20x). What is left in loop's hot block is not ALU work: by `-d op_opt`,
  every ALU op, compare and branch in it is now inline, and what remains as
  calls is 14 guest loads and stores per pass, the `goto_tb` exits, and the
  engine's per-block work around them. Guest accesses are step 3's, so
  whether to continue to step 3 despite the bar is for the coordinator to
  decide.
  (3) done, on the coordinator's go-ahead: a guest load or store whose
  address is naturally aligned, little-endian and not unprivileged reads
  `Env.tlb`, hashes the page as `Tlb.slot` does, checks the tag and the
  permission (and for a store, that it is not the page's first) and goes
  straight to the host bytes; anything else -- no TLB, a miss, a
  misaligned address -- calls the step, which does the whole access from
  the start. `fast.checkAgainst` now gives its blocks RAM behind a TLB
  (a read-only page, unmapped pages, big-endian, unaligned, `unpriv` and
  page-crossing accesses, and guest stores), and breaking the inline load
  or store makes it fail. Against step 1's commit (threaded), 5 runs, with
  step 2 for comparison: loop 1.45x (1.29x), tz-ram 1.39x (1.25x),
  mmio-poll 1.24x, branchy 1.18x (1.21x), a-mmu 1.18x (1.21x), upy-lua
  1.09x, upy-c 1.08x, cnc-long 1.08x, irq-loop 1.07x, mmio-lua 1.07x,
  smc 1.04x; runs of a few ms 0.92-1.00x. So step 3 moved what is
  RAM-heavy (loop, tz-ram) and nothing else; branchy, a-mmu and the
  MicroPython runs most likely spend their time between blocks rather
  than in the ops (not yet profiled). The
  expected 2-3x over S3 after step 3 is **not reached** (loop 1.45x).
  Step 4 (register caching) shrinks the ops further, which is no longer
  where the time is; step 5 (direct chaining between JIT blocks, so a
  `goto_tb` to a compiled block is a jump rather than a return to the
  engine) is the one that addresses what remains.
  *Profile before step 5* (no perf on the host: rdtsc around each stage of
  the engine loop, and gdb sampling the running process). branchy's time
  was not between blocks: the loop's own stages came to about 30 cycles a
  block, the block itself to about 250. Inside it, two things that were
  not ops: every helper call -- the clock sync a trace makes at each block
  boundary it swallowed, BX's PC write -- ran through `sFallback` and
  `interp.exec` (about 15%), and `beforeBlock` copied the whole `Nvic` by
  value on every block, for `bestPending` (about 6%). Fixed: a `call`
  step of its own (`sCall`; `checkAgainst` now makes calls, with mixed
  argument widths and a helper that stops), and the NVIC's read-only
  methods take `*const Nvic`. Against b2a99cd (step 2), 5 runs: upy-c
  1.21x, tz-ram 1.20x, cnc-long 1.19x, loop 1.18x, branchy 1.15x,
  irq-loop 1.15x, mmio-poll 1.13x, upy-lua 1.08x, the rest 0.97-1.09x.
  Chained with step 2's own numbers, that is roughly 1.5x on loop and
  1.4x on branchy over the threaded form. JIT code itself is now about
  55% of branchy's samples, so step 5 (which removes the engine's ~30
  cycles a block) is no longer the larger lever; step 4 (fewer loads and
  stores per op) is.
  (4) done, as a write-through value cache rather than register
  allocation: every result is still stored (so the state, the frame and
  an exit epilogue reading the frame see exactly what they did), and a
  copy stays in one of rsi, r8-r11 for later ops to read -- what it
  removes is each op's store-to-load round trip on the dependency chain.
  Copies are dropped where a branch lands and after a step call, reloaded
  from memory after the slow paths inside `insn_start` and guest accesses
  (so they survive across instructions), and killed by a state store or
  a guest load to the same place. `checkAgainst` now starts with most
  pages in the TLB, so fast paths run from a block's first access; six
  mutations of the cache's rules (each reload, each drop, each kill) all
  fail it. Against a59f0ac (S3, before any of S4), 5 runs: loop 2.27x,
  tz-ram 2.09x, branchy 1.88x, a-mmu 1.49x, mmio-poll 1.47x, cnc-long
  1.41x, irq-loop 1.32x, upy-c 1.28x, upy-lua 1.21x, mmio-lua 1.12x, smc
  1.04x; runs of a few ms 0.94-1.05x. So the 2-3x expected over S3 is
  reached on loop and tz-ram, and branchy is close.
  After step 4, a quarter of branchy's samples were the trace's clock
  sync (`sCall` -> `hClockSync` -> `syncClockCb`) at every boundary it
  swallowed. `trace.concat` now emits it only where something could
  notice: a guest access or a helper in the head since its last sync
  (which could have written code or asked for a stop) or in the tail
  (which could read the clock). Joins of pure arithmetic and branches
  get none. Against a59f0ac, 5 runs: branchy 2.33x (step 4: 1.83x), the
  rest unchanged within noise (loop 2.26x, tz-ram 2.10x).
  *M12.P closes here.* The 2-3x over S3 is reached on the CPU-bound
  workloads (branchy 2.33x, loop 2.26x, tz-ram 2.10x; a-mmu, mmio-poll
  and cnc-long 1.4-1.5x). Step (5), direct chaining between JIT blocks,
  is not done: the engine's work between blocks is about 30 cycles of a
  block's ~250, so it would be a modest gain, and the rest of v7-A comes
  first. Runs of a few milliseconds still break even, compile against
  run.

  *Reopened for Linux (2026-11-15), before step 5.* Profiling the arm64
  OpenWrt boot (A64-6) for step 5 found something far larger: **4.9M
  whole-cache flushes in 3B instructions**, a translated block thrown
  away every ~600 instructions, because every TLBI and every TTBR write
  dropped the block cache -- and arm64 Linux writes TTBR0 on each kernel
  entry and exit (software PAN) and the ASID in TTBR1 with it. 37% of
  block runs were fresh translations. Fixed as QEMU does it: a block is
  keyed by its VA, mode *and* the PA of its pc, and records which VA page
  went to which PA page when it was fetched (`AddressSpace.fetchMap`).
  A translation change is no longer a flush but a remap of one or both
  halves of the address space (`takeRemap`; on A64, `codeHalf` is VA bit
  55): the half's epoch moves on, chained exits and the jump cache only
  follow blocks stamped with the current epochs, and the hash-table
  lookup rechecks a stale block's pages (dropping it if one now goes
  elsewhere) instead of translating it again. Two processes' code at one
  VA are two blocks, both kept across switches. A64: TTBR writes remap
  only the half whose base moved, plus, for an ASID change, the lower half
  and the upper only once a non-global upper mapping has been seen (none
  without KPTI); TLBI by VA or ASID now forgets that page or the
  non-global entries rather than the whole MMU TLB. v7-A: its TLBI and
  TTBR/TTBCR/DACR/PRRR/NMRR/CONTEXTIDR writes remap both halves; SCTLR's
  M/V/TE/EE still flush. A restored snapshot remaps everything (a v7-A
  restore under other page tables could before run stale blocks). The
  cache, no longer emptied by flushes, is capped at 65536 blocks (about
  650 MB; a larger cap measured no faster). **The armv8 boot to a shell:
  555 s -> 66 s** (300M instructions: 90.2 s -> 10.3 s, same state hash);
  armv7's, 91 s. New engine tests: two physical pages at one VA kept
  across remaps with no chain into the stale one, and a block whose
  second page remapped translated again (each fails when its check is
  removed). What remains between blocks is now ~40% of the boot's
  samples -- Linux blocks average 5.5 instructions -- so step 5 matters
  here as it did not on the M-profile workloads.
  Then per-context epochs: an arch may own its epochs (`codeEpochs`,
  instead of `takeRemap`). A64 gives the lower half's epoch to its
  context, TTBR0's table and the ASID, and remembers eight; switching back
  to one that no TLBI, TCR or SCTLR write has touched since gets its old
  epoch back, so the user blocks a kernel entry and exit swapped out need
  no recheck (a valid translation cannot change without a TLBI). Rechecks
  per 300M instructions 1.7M -> 453k, the boot 66 s -> 62 s.
  (5) done: direct chaining between machine-code blocks. A `goto_tb` in
  machine code, after its step, calls the engine's `chainStep` (through
  `Env.chain`, null when chaining is off for the run), which returns the
  next block's code to jump to -- entered at `jit.chain_entry`, past the
  pushes, so every chained block shares the first one's frame and
  epilogue -- or 0 to return to the loop. Each direct exit holds a link
  (`Tb.links`) to the block it last led to, made by the loop once that
  block is in its last optimised form and compiled, and only from an exit
  that owes no deferred writes; any freed block or dropped optimised form
  moves `link_gen` on, which kills every link. The step makes, at the
  boundary, the test a superblock trace makes for those it swallows: the
  target still current (epochs), at the guest's pc and mode, its code
  still in the cache; no code written, no stop asked, no device deadline
  due, no budget that would end inside it; and the arch's new optional
  `quietBoundary(now)` -- would `beforeBlock` do anything but note the
  time? For A64 and v7-A: no `exit_request` (a GIC or VIC change), no
  flush or remap pending, and the timer outputs still what the GIC holds;
  a write to PSTATE.DAIF or the CPSR mask bits ends its block with a
  non-direct exit, so no interrupt can have become deliverable otherwise.
  The M profile, whose `beforeBlock` ages SysTick and works the NVIC every
  block, does not chain yet. Chaining is off when anything watches every
  boundary or instruction (tracing, taint, breakpoints, hooks, coverage,
  `stop_at`, MMIO model inference) and for a run that starts owing a
  predecessor's epilogue; `--no-jit-chain` turns it off. The loop then
  handles the exit, or the stop, of the block that ran last. A lookup
  that frees blocks now also forgets the exit it came from (it could
  have been freed). Checked: state hashes with chaining, `--no-jit-chain`
  and `--no-jit` identical on the armv8 kernel at 20M/123M/700M and the
  armv7 kernel at 20M/300M, and on every a64 and v7a test program; 71% of
  the armv8 boot's block runs are chained. **The armv8 boot 62 s -> 47.5
  s, armv7's 91 s -> 79 s.**

### M12.SI — Snapshots and instrumentation (interleaved with IR 3)

The user's request, after IR 3 part 1: snapshots and instrumentation as
features a user drives, not machinery inside the fuzzer.

*Where it stands.* The KVM machine has file snapshots and a debugger
(M4). The emulator has every piece of snapshot machinery -- dirty-page
address-space snapshots, the CPU `Core`, device save/restore including
Lua `self`, the fuzz loop's boot-snapshot-restore -- but only in memory,
used by the fuzzer and by replay: no file format, no CLI, no debugger
for `emu`. Instrumentation is the same: the address space's access hook,
the engine's `on_block`, the interpreter's `on_retire`, a C plugin's
`on_block` and the taint tracker all exist, but only Zig code can use
them.

*Why now.* Reverse execution (Part 2b) is keyframe snapshots plus a
debugger to drive it, and the C API and Python bindings (Part 5) are
mostly snapshot and hook calls. Building both here once means those
parts expose them instead of each growing its own.

*Part S -- snapshots.*

- **S1, a file format.** Versioned and made of self-describing sections:
  a header (ladybug version, arch, cpu, hashes of the machine file, each
  plugin and the image); the CPU core described by the state schema
  (register names, offsets, widths), so a layout change is detected
  rather than misread; memory as only the pages that differ from the
  image or the region's fill, compressed; each peripheral's state by
  instance name (a native plugin's blob, a Lua plugin's serialised
  `self`, a built-in model's state); and the engine's state (the clock,
  `retired` and `sleep_offset`, trigger phase, exclusive monitor, reset
  budget, input and console stream positions, per-instance RNG). A
  restore refuses a different machine file, plugin or image, saying
  which, unless forced.
- **S2, the CLI.** `emu --snapshot-at pc=ADDR|insn=N|stop --snapshot-out
  FILE`; `emu --restore FILE` to continue from a snapshot on the same
  machine; `ladybug snapshot info FILE`; `ladybug snapshot diff A B`
  (registers, changed pages as hex, device-state differences) -- the RE
  question "what did this function change?"; and `fuzz --start
  snapshot:FILE`, so a campaign starts from a saved state.
- **S3, a debugger for `emu`.** M4's REPL generalised over an
  architecture-neutral interface: registers from the state schema,
  memory, disassembly, breakpoints by pc, watchpoints through the
  address-space hook, step, continue, and named snapshots. The KVM
  debugger shares the REPL. Part 2b's `rs`, `rc` and `goto N` are
  commands in it.
- **S4, a snapshot tree in memory.** Many named snapshots, each stored as
  dirty pages relative to its parent; restore any of them cheaply. This
  is what reverse execution's keyframes are.

*Hardening (proofreader round 15).* What changes memory is what a
watchpoint, the debugger's store log and the binary trace report, not
what an instruction aimed at: an access is matched and logged at the
address it *lands* on (through a RAM alias or a Cortex-M bit-band
window, where a write records the one byte it modifies), and a write
ladybug makes on the guest's behalf -- a peripheral plugin's
`mem_write`/`mem_fill` (a DMA engine, a flash page erase) or data
injection -- is reported too (`space.Access.host`, with the pc of the
instruction underneath it where there is one). Trace format v3 carries
both. The store log is a ring that keeps the newest stores and says when
it has dropped any, and a warm reset is reheld in the trace as an
exception entry is, so the line at a reset shows the state a stop there
sees.

*Hardening (proofreader round 14).* A snapshot file is data from
anywhere: the reader bounds every count by the section that holds it,
every page by its region, and the schema by the state; a restore makes
the NVIC self-consistent (`Nvic.sanitize`: the bit sets' reserved bits,
the IRQ and SAU counts) and a device's timers legal, since the id
lookups rely on invariants `initEmpty` gives and raw bytes do not. The
layout hash is of the layout, not of `@typeName` (which carries a
declaration index that moves when unrelated code does). `apply` puts
every page written since the snapshot back to what the image left
there, so a restore onto a machine that has run on gives the snapshot's
state rather than a mixture -- what the debugger's `restore FILE` needs.

*Acceptance for S.* For every tracecheck run, including Lua plugins and
TrustZone: snapshot at instruction N, restore (in the same process and
in a fresh one, through a file), run to the end, and the state hash and
trace equal the uninterrupted run. A different machine file or plugin
is refused with the reason. `snapshot diff` around a function call shows
exactly the pages and registers it wrote.

*S status: done* (1013713, a2879ad and the S3-S4 commit).
S1 `src/emu/snapfile.zig` (HEAD, CPUS with `trace.schemaOf`'s schema,
CORE behind a layout hash, MEM as the pages touched since the image was
loaded, deflated, DEVS, ENGN); docs/snapshot-format.md. S2 `emu
--snapshot-at insn=N|pc=ADDR|stop --snapshot-out F` (writes and ends
the run), `emu --restore F [--force]` (image optional; `--max-insns`
stays a total), `snapshot info|diff`, `fuzz --start snapshot:F` (and
`emu --start snapshot:F` replays as the fuzzer runs). What made a run
in pieces equal the run in one: the engine resumes a stopped run where
it stopped (`Engine.resume_at`: the between-blocks work for the next
instruction is not done twice). S3 `emu --debug` / `--break ADDR`: the
M4 REPL generalised over a `debugger.Target` (the KVM machine is one),
registers from the schema, `reg`, `disas`, breakpoints checked by the
interpreter before each instruction, watchpoints (`w`, `rw`) through an
address-space hook, `snap`/`restore`/`snaps`/`save`; `rs`, `rc`, `goto`
parse and wait for 2b. S4 `src/snaptree.zig`: named nodes, each the
pages dirty since its parent, the root a copy of all memory.
Acceptance: tests/firmware/snapshot_check.py (the tester's) -- 71/71
runs restore exactly in a fresh process, refusal names the machine or
plugin, the diff around `scribble()` is exactly target[32..96) and the
stack; tools/snaptree_check.py -- 71/71 runs, in-process restores of a
two-node tree then re-running equal the straight run, registers and
all of SRAM.

*Part I -- instrumentation.*

- **I1, one instrumentation core** in the engine. Events: block
  translated, block executed, instruction at a pc (with an address
  filter), memory read and write (range-filtered, before and after,
  with the value), MMIO access, exception entry and return, interrupt,
  reset and stop. Cost: with nothing attached, zero (every current fast
  path stays). A hook forces the exact form only where it must: a pc
  hook only in blocks containing that pc, a memory hook bypasses the
  fast memory path only for the pages it covers.
- **I2, what a hook can do.** Read and write registers and memory; skip
  an instruction or redirect the pc (function hooking -- make
  `HAL_Delay` return at once, stub a flash driver); inject data; take
  and restore snapshots; stop the run; log. Changes a hook makes are
  exact: any pending epilogue is settled first.
- **I3, Lua analysis scripts**, `emu --script FILE.lua`, on the same
  sandboxed runtime as the peripheral plugins and deterministic like
  them: `on_pc(0x08001234, function(cpu) ... end)`, `on_write(lo, hi,
  fn)`, `cpu.r0`, `mem:read(addr, n)`, `snapshot()`/`restore(s)`. A
  script error stops the run as `plugin-error`.
- **I4, coverage and profiling on top of I1.** `--coverage FILE` exports
  block coverage in drcov format, which Lighthouse (IDA, Binary Ninja)
  and Ghidra's coverage plugins read; `--profile` lists hot pcs and
  functions, with ELF symbols.
- **I5.** Part 5's C API and Python bindings expose I1-I2 and S1-S4.

*I status: I1-I4 done.* I1 `src/instrument.zig`: one `Core` with the
hooks (block translated, block, instruction at a filtered pc, memory
read/write with ranges and both phases, exception entry/return/reset,
stop) wired into the engine, the address space and the cores; with
nothing attached nothing is installed. I2 a hook is handed a `Ctx`:
registers by schema name, memory, `setPc` (an `insn` hook that sets it
skips the instruction and the engine dispatches again -- function
hooking), `stopRun`, the log; the engine settles deferred writes before
a hook and rechecks `code_written` after one (round-13 item 4). The cost
is contained: an `on_insn` hook forces the exact form only in blocks
whose own guest pcs it watches (`Tb.has_hook`, from 2c's `insn_pcs`), and
a ranged memory hook leaves the pages it does not cover on the fast
memory path. I3 `src/lua_instr.zig`: `emu --script FILE.lua` in the
peripheral plugins' sandbox and budgets (`on_pc`, `on_write`, `on_read`,
`on_block`, `on_exception`, `on_stop`, `cpu.<reg>` read and write,
`mem:read`/`mem:write`, `stop`, `retired`, `print` to stdout);
docs/instrumentation.md. I4 `--coverage FILE` in drcov format (one
module, the image's executable segments) and `--profile` by ELF symbol.

*Acceptance for I.* One Lua script, on MicroPython or CNC, that counts
calls to a function, dumps a buffer when it is written and makes a
function return early, with the effect of each visible. With no hook
attached, bench.py is unchanged; with hooks that only observe, the
trace equals a run with none. A drcov file loads in Lighthouse's format.

### M13 — MIPS and RISC-V

MIPS32 (big- and little-endian), then RISC-V32. Only after every ARM profile
above. Each is a new directory under `src/arch/`; an engine change needed by one
is a frontend-interface design bug, fixed there first.

**MIPS design (proposed 2026-11-15, for approval).** The target is what
router firmware runs: MIPS32r2, big-endian first (ath79, ramips and
QEMU's Malta are big-endian; little-endian is the same lifter with the
other byte order), as a 24Kc -- the core QEMU's Malta reports to this
kernel (PRId 0x00019300), no FPU, no DSP. The material is ready:
tests/firmware/mips/ (seven ground-truth programs, expected UART for both
endiannesses), tests/firmware/oracle_mips.py (QEMU Malta traces in a
pinned line format, `pc r1-r31 hi lo`, the branch and its delay slot two
lines), the census of the OpenWrt Malta kernel's first 5M instructions
(76 mnemonics, all MIPS32r2 integer: loads/stores including LWL/LWR,
branches and jumps, MUL/MULT/DIV, EXT/INS/WSBH/SEB/SEH, LL/SC, CLZ, ROTR,
MOVZ/MOVN, traps, CACHE/PREF/SYNC/EHB, MFC0/MTC0, DI, TLBWI), and the
OpenWrt malta-be kernel itself (firmware/MANIFEST.md), which QEMU boots
to a shell.

The one engine question is the **branch delay slot**. Lifted as QEMU
does: the branch's condition and target go into temps, the delay slot
is lifted after it, then the branch is taken; a block never ends between
the two (a block that would is cut before the branch). Each keeps its own
`insn_start`, so the trace has both lines and budgets stay exact; the
delay slot's `insn_start` carries "a branch is pending, to here" in its
extra word, and `restoreState` puts that back into the CPU (as QEMU's
btarget/hflags) so a stop between them resumes correctly. An exception
in the delay slot sets EPC to the branch and Cause.BD, as the
architecture says. Branch-likely skips the slot when not taken (no line,
as the oracle has it).

- **MIPS-1. The ISA.** Decoder, lifter and CPU state for the MIPS32r2
  user ISA in both byte orders; HI/LO; LWL/LWR/SWL/SWR; LL/SC on the
  exclusive monitor; `tests/firmware/mips` on a bare Malta machine
  (RAM, the CBUS UART QEMU's Malta has); the trace in oracle_mips.py's
  format; a tools/mips_fuzz_diff.py against unicorn's MIPS32 as for
  A64. Acceptance: t_hello, t_alu, t_branch, t_ldst, t_muldiv,
  t_bitfield match QEMU's UART and trace, both endiannesses.
  **Done (2026-11-15).** src/arch/mips/ (lift.zig, cpu.zig); machines
  malta-bare(-el).json with a 16550 (plugins/ns16550.lua); the loader
  takes big-endian ELF and places KSEG0/KSEG1 segments physically. The
  six match QEMU's UART and trace in both byte orders (run_arch.py
  `mips`, `mipsel`); t_except stops at its SYSCALL for MIPS-2. The
  delay slot went as designed, with one change: the pending target is
  not in the slot's `insn_start` extra (a JR's is not a constant) but in
  a `btarget` global the branch writes, with a `ds` flag `restoreState`
  sets and the block key carries; a block at a pending slot runs it and
  jumps to `btarget`. A value the jump reads after the slot is an IR
  local, since a slot may have labels of its own (ADD's overflow
  check). tools/mips_fuzz_diff.py: ~96k instructions straight-line (ALU,
  HI/LO, traps; `--mem` every load and store) and 1500 programs of
  forward branches with random delay slots (`--branch`), both byte
  orders, identical to unicorn. Snapshots taken right after 30 branches
  resume exactly; optcheck and jitcheck clean on the 14 runs, which are
  in the tracecheck corpus now. Found on the way: oracle_mips.py gave an
  annulled branch-likely slot a line (QEMU's one-insn-per-TB visits it to
  skip it), now dropped by its hflags, as the oracle's contract said.
- **MIPS-2. CP0 and exceptions.** Status/Cause/EPC/ErrorEPC/BadVAddr,
  EXL/ERL, the exception vectors (BEV, EBase), SYSCALL/BREAK/the traps,
  address errors, ERET, WAIT, DI/EI, Count/Compare with IP7, the six
  hardware interrupt lines; KSEG0/KSEG1 unmapped. Acceptance: t_except
  and new t_cp0/t_timer match QEMU.
  **Done (2026-11-15).** Exceptions are taken (EPC and Cause.BD only
  while EXL is clear; BEV and EBase vectors; Cause.IV's 0x200), with
  AdEL/AdES for misaligned accesses and fetches (BadVAddr), IBE/DBE for
  bus errors, CE for Coprocessor Unusable; interrupts from IP0-IP7 in
  beforeBlock, waking WAIT only when they would be taken (QEMU's pre-R6
  rule); Count at one tick per two instructions of the machine clock,
  TI and IP7 at Compare, cleared by writing it. CP0 reads and writes as
  t_cp0 recorded it on QEMU: PRId, Config0-3, IntCtl, and the writable
  bits of Status (0x1278ff17), Cause (0x08c00300) and EBase. New t_cp0
  (ID and config registers, writable bits, a software interrupt, DI/EI,
  a trap in a delay slot, EXL already set, ERET via ErrorEPC, AdES, a
  fetch AdEL) and t_timer (Count runs; IP7 out of WAIT and polled):
  t_except, t_cp0 and t_timer match QEMU in both byte orders, the first
  two with full traces (t_timer by its output: QEMU's Count is real
  time); mips and mipsel join the gate's arch check. Two corrections on
  the way: QEMU's Malta defaults to a 24Kf, so oracle_mips.py now runs a
  24Kc as the design says (only Config1.FP differs), and the tests that
  read Cause mask the Malta's 8259s first, whose PIT interrupt QEMU
  shows on IP2 at a real-time moment (a board device: MIPS-4).
- **MIPS-3. The TLB.** The 24Kc's 16-entry JTLB (EntryHi/Lo0/Lo1,
  PageMask, Index, Random, Wired, Context), TLBWI/TLBWR/TLBP/TLBR, the
  refill vector, ASIDs; KUSEG/KSEG2 mapped. Blocks are already
  physically keyed and remap per half (M12.P); MIPS supplies its epochs.
  Acceptance: a t_tlb matching QEMU.
  **Done (2026-11-15).** src/arch/mips/tlb.zig: 16 entries as QEMU's
  r4k TLB keeps them (VPN2 not reduced by PageMask; G as G0 & G1), its
  Random LCG exactly (t_tlb reads the sequence), TLBR/TLBWI/TLBWR/TLBP
  (a miss sets P, keeping the index). The CPU maps by privilege --
  kernel, supervisor (KUSEG and SSEG), user (KUSEG) -- with KUSEG
  unmapped while ERL is set; a miss is a refill (offset 0 while EXL is
  clear), V clear invalid, a store to a clean page TLB Modified, a
  segment the mode may not use an address error, each leaving BadVAddr,
  Context and EntryHi as QEMU does (a misaligned access sets only
  BadVAddr). Translation changes flush the fast path and remap the
  halves they touch (KUSEG below 0x80000000, the rest above; an ASID
  change remaps the upper half only once a non-global entry maps it);
  the block key gains user mode and "CP0 unusable", which the lifter
  turns into Coprocessor Unusable for CP0 instructions and CACHE. RDHWR
  follows HWREna (no UserLocal: Config3.ULRI is clear on this core).
  New t_tlb (CP0's TLB registers and writable bits, Random, the TLB
  instructions, ASIDs and global entries, 4K and 16K pages, KSEG2,
  refill, invalid and modified, ERL, user mode, and a user page remapped
  to other code) matches QEMU's UART and full trace in both byte orders;
  the suites are 10/10.
- **MIPS-4. Malta.** The board the kernel expects: the GT-64120 system
  controller with PCI config space enough for the kernel to find the
  PIIX4, the PIIX4's i8259 pair (to IP2) and 16550 UART, its MC146818
  RTC, the Malta FPGA registers (the display and reset), as plugins
  where they are devices; `"boot": "linux"` with QEMU's boot-stub
  register state (a0-a3, sp; oracle_mips.py lists it). Acceptance: the
  kernel's first 5M instructions match QEMU's trace.
  **Done (2026-11-16).** QEMU's own Malta runs Count and the RTC on
  real time, so its trace of a kernel is not reproducible past the RTC
  calibration loop. Under `-icount shift=9,sleep=off -rtc clock=vm`
  it is, and ladybug now keeps the same time: a machine `"timebase"`
  (512 ns an instruction, Count at 160 MHz, the boot stub's 61
  instructions) gives the core QEMU's arithmetic -- Count is a base
  plus ticks of virtual time, read and written at the instruction
  itself; the timer's deadline is QEMU's, in ns; a wake from WAIT lands
  on the deadline, off the tick grid (sleep=off); a faulting
  instruction takes no time (icount counts only instructions that
  complete). The engine stops a block where a deadline falls inside it
  (an arch's `exactTime`), and devices read the clock at the access.
  `machines/malta.json` is `-M malta -cpu 24Kc -m 256 -nodefaults`
  with `-seed 1` (the PROM environment's rngseed, which the kernel
  parses): `"boot": "linux"` writes QEMU's PROM environment and the
  board ID. plugins/malta.lua is the board as QEMU builds it: the
  GT-64120 (registers as the boot stub leaves them, PCI bus 0's
  configuration space read from QEMU), the PIIX4's 8259 pair, 8254,
  MC146818, 8237, empty IDE channels, bus-master DMA and USB
  controller, the Super I/O's 16550s, and the FPGA registers and CBUS
  UART -- one model for 0x18000000-0x1bffffff because the GT answers
  interrupt acknowledge cycles from the 8259s. The core gained QEMU's
  watch registers, Debug, ErrCtl, the cache tag/data registers,
  Performance0 and Framemask, and QEMU's shadow TLB entries (an entry
  TLBWR replaces still translates until TLBWI, TLBR or TLBP drops it --
  the kernel's own stores can tell). tests/firmware/mips/kernel_check.py
  compares a run with oracle_mips.py --stream's trace of QEMU, line by
  line, or with a fingerprint (SHA-1 per million lines,
  tests/firmware/mips/expected/malta-be.kernel.sha1); the gate checks
  the first 20M instructions. The OpenWrt malta-be kernel agrees with
  QEMU for all 120M instructions of the reference -- through the RTC calibration,
  the timer and PIT interrupts, PCI enumeration and the ATA probe -- and
  boots to `Run /init`, where its MIPS16e userland stops it (MIPS-5).
- **MIPS-5. Linux.** OpenWrt malta-be to a shell through
  tests/firmware/linux/ like armsr's, milestones from QEMU's transcript.
  The userland is MIPS16e (busybox, procd and libc carry the mips16
  ELF flag; QEMU's 24Kc has the ASE, Config1.CA): the 16-bit encodings,
  EXTEND, JALX and the ISA bit in jump targets and EPC.
  *Design (2026-11-19).* **The ISA mode is bit 0 of the PC**, as the
  architecture already writes it into EPC, ErrorEPC, a link register and
  a JR target: `state.pc`, `btarget` and every `insn_start` hold the
  address with the bit, so a MIPS16 block is keyed apart from MIPS32
  code at the same address with no mode bit, an exception's EPC is the
  faulting pc as it stands, ERET and JR/JALR switch mode by assigning
  it, and a pending delay slot resumes in the right mode. QEMU keeps
  the bit in hflags instead and its trace prints the PC without it, so
  the trace line masks it off. Fetches are of `pc & ~1`; a MIPS32 pc
  with bit 1 set is still AdEL. Following QEMU's decode_ase_mips16e
  (target/mips/tcg/mips16e_translate.c.inc) form for form: the eight
  registers xlat maps (s0 s1 v0-v3... a3), RRR/RR/RRI-A/I8 groups,
  SAVE/RESTORE in QEMU's store order, the extended forms' 16-bit (15 for
  RRI-A, 5-bit sa for shifts) immediates, ADDIUPC/LWPC from the
  word-aligned pc (of the jump, in a delay slot), MOV32R's split field.
  B/BEQZ/BNEZ/BTEQZ/BTNEZ are compact (no delay slot); JR/JALR have a
  16-bit delay slot and JRC/JALRC none; JAL/JALX are 32-bit with a
  16-bit slot (JALX switches to MIPS32 after it; MIPS32's JALX, opcode
  29, to MIPS16). Link values carry the bit (pc + size + 1). A branch in
  a delay slot is RI. The delay-slot marker learns the branch's size:
  EPC of an instruction in a 16-bit jump's slot is pc - 2 (QEMU's
  MIPS_HFLAG_B16), so `ds` and the extra word say 16 or 32. Tests: a
  t_mips16 (every form, the mode switches, an exception and ERET in each
  mode, SAVE/RESTORE, a fault in a JR's slot), hand-encoded with
  assembler macros because clang cannot emit MIPS16, matching QEMU's
  trace in both byte orders; tools/mips_fuzz_diff.py --mips16 against
  unicorn, which runs MIPS16 from an odd pc. Then the boot: a
  tests/firmware/linux/malta_be.py on armsr's pattern, the console
  milestones from QEMU's transcript (-icount keeps it reproducible),
  and the shell answering commands.
  **Done (2026-11-19).** As designed: the ISA bit in the PC,
  `ds`/the slot's extra word saying 16 or 32 bits (`EXTRA_DS16`,
  `MODE_DS16`), MIPS32's JALX, and the MIPS16e decode in lift.zig.
  t_mips16 (src/mips16.h is the hand encoder: every form, both JAL kinds
  and JALR/JRC/JALRC with mode switches, SAVE/RESTORE with xsregs and
  aregs, BREAK, AdEL, faults in a JR's, a JAL's and a JALX's slot, a
  branch in a slot, SAVE's reserved aregs) matches QEMU's UART and all
  21677 trace lines in both byte orders; the suites are 11/11.
  tools/mips_fuzz_diff.py --mips16 (straight-line, --mem with SAVE and
  RESTORE, --branch) agrees with unicorn. plugins/malta.lua's COM1 takes
  console input (`"rx": "console"`: polled, QEMU's FIFO trigger levels
  and character timeout). tests/firmware/linux/malta_be.py records and
  checks the boot: ladybug's transcript
  (linux/expected/malta-be.ladybug.console) has every milestone through
  `uname -a` and the shell's arithmetic, and is QEMU's line for line,
  timestamps included, to `procd: - ubus -` (371 s of guest time);
  `procd: - init -` is 30 us late. Found by diffing exception and
  interrupt sequences with QEMU's (tools/qemu_plugins/discon.c, a TCG
  plugin logging them with instruction counts, a register-free PC
  window, TLB instructions and stores), three fixes on the way: SWL and
  SWR are QEMU's byte stores, so their faults are TLBS/TLB Modified at
  the first byte; the exceptions QEMU raises without rewinding icount
  (SYSCALL, BREAK, the traps, decode-time RI and CpU -- RDHWR 29 among
  them) take their instruction's time (the arch's `exceptionTimed`); and
  MIPS16 blocks end at a page, and an EXTEND or JAL whose second halfword
  faults takes the fault at the block's start, as QEMU's translator does.
  Open: the 30 us -- around instruction 627.5M a timer interrupt lands
  one instruction earlier than QEMU's, with the PC stream, exceptions and
  stores between the last agreeing tick and it identical. *Closed in
  M21:* a fetch fault at a jump's target goes first, as QEMU's
  lookup_and_goto_ptr has it.
- **MIPS-6. Little-endian and a disassembler.** mipsel through the same
  tests; a MIPS disassembler held to capstone's output as A64's is.
  *Design (2026-11-19).* (1) OpenWrt 23.05.5's malta-le initramfs ELF
  in firmware/fetch.sh and MANIFEST.md; machines/malta-el.json, malta.json
  with the other byte order (the board model already takes `endian`);
  tests/firmware/linux/malta_be.py becomes malta.py with `--endian
  be|le` (malta_be.py kept as a name for the big-endian run), each with
  QEMU's transcript (`qemu-system-mipsel`, same options) in
  linux/expected/; a kernel_check fingerprint of the le kernel's first
  20M instructions in the gate beside be's. (2) src/arch/mips/disas.zig:
  MIPS32r2 as capstone 5 prints it -- its aliases (nop, ssnop, move, b,
  bal, beqz/bnez, negu, not), register names, CP0 registers as GPR names
  with the select, `div $zero, ...`, a zero offset as `($r)`, immediates
  decimal to 9 and hex beyond, branch targets absolute -- `ladybug disas
  --arch mips32r2|mips32r2el`; tools/mips_disas_diff.py feeds random
  words by major opcode to both and requires every line ladybug prints
  to be capstone's (a word ladybug leaves as `.word` is a coverage gap),
  and joins the gate. Capstone has no MIPS16, so MIPS16 stays out of the
  disassembler until something can check it.
  **Done (2026-11-19).** OpenWrt 23.05.5 has no little-endian Malta, so
  the le image is 24.10.4's (Linux 6.6.110). It reaches the shell with
  every milestone of malta.py --endian le, its console QEMU's line for
  line, timestamps included, to `preinit` (procd's `early` at 369 s is the
  first line apart, as be's 30 us), and its kernel agrees with QEMU's
  trace for the 20M instructions the gate fingerprints -- after one fix:
  QEMU's boot stub writes the PIIX4 PIRQ routing as one big-endian word,
  which the GT swaps twice for a big-endian CPU and once for a
  little-endian one, so little-endian Malta has the four bytes reversed
  (IRQ 11, 11, 10, 10), and so does plugins/malta.lua's. The disassembler
  matches capstone on 1M random words a seed and on every word of both
  kernels (10M lines); what it leaves as `.word` is what capstone decodes
  and a 24Kc does not run (FPU, COP2, MSA, DSP, Release 6), encodings
  whose spare fields the lifter ignores but capstone refuses, and RDHWR
  of anything but 29, which capstone does not know.

Not in scope until asked: MIPS16e/microMIPS, the DSP ASE, the FPU
(OpenWrt's MIPS userland is soft-float, and the kernel emulates an
absent FPU), MIPS64, multi-core.

**RISC-V32 design (proposed 2026-11-21).** The target is what RISC-V
firmware runs on: RV32IMAC with Zicsr and Zifencei, the base of every
32-bit part in the field (ESP32-C3/C6, GD32VF103, CH32V2/V3, the
OpenTitan and SiFive E cores), with M, S and U modes and Sv32 so that
Linux runs too. No F/D, no bit-manipulation extensions, no hypervisor;
the oracle is QEMU 11's `virt` with the CPU pinned to exactly that --
`-cpu rv32,f=off,d=off,h=off,zfa=off,zba=off,zbb=off,zbc=off,zbs=off,
zicbom=off,zicbop=off,zicboz=off,zawrs=off,sdtrig=off,sstc=off,svadu=off`
-- whose `riscv,isa` the test checks so a QEMU upgrade that adds a
default extension is noticed instead of diverging. The engine needs
nothing new: no delay slot, no ISA mode bit (compressed instructions
are 2-byte fetches at any even pc, like Thumb), one byte order.

What carries over from MIPS: the oracle pattern (oracle_riscv.py on
`qemu-system-riscv32 -accel tcg,one-insn-per-tb=on -d cpu,exec,nochain`,
`pc x1-x31` lines, `--stream` and kernel fingerprints; -icount for
anything with a timer), the fuzz differ against unicorn (which has
RISCV32), a disassembler held to capstone's RISC-V, the machine file
with plugins/ns16550.lua (virt's UART is a 16550 at 0x10000000), and
tests/firmware/linux/ for the boot.

- **RV-1. The ISA.** src/arch/riscv/ (lift.zig, cpu.zig): RV32I, M, A
  (LR/SC on the exclusive monitor; AMOs as one block-atomic
  read-modify-write), C, Zicsr, Zifencei (a FENCE.I ends the block and
  flushes the code it may have changed, as the ARM IC invalidates do);
  the trace in oracle_riscv.py's format. machines/riscv-virt-bare.json:
  RAM at 0x80000000, the 16550, and virt's "test" device at 0x100000
  (the exit QEMU's semihosting-free tests use). tests/firmware/riscv/
  built with clang (`--target=riscv32-unknown-elf -march=rv32imac`, no
  libc), entered in M-mode at 0x80000000 as QEMU's `-bios none -kernel`
  does: t_hello, t_alu, t_branch, t_ldst (misaligned loads and stores --
  QEMU's virt does them in hardware for M-mode, which the test records),
  t_muldiv (the division-by-zero and overflow results), t_atomic, t_rvc
  (every compressed form, a 4-byte instruction straddling a page).
  tools/riscv_fuzz_diff.py against unicorn: straight-line random words
  through the same filters as MIPS's, `--mem`, `--branch`, `--rvc`.
  Acceptance: the seven match QEMU's UART and full trace.
  **Done (2026-11-21).** src/arch/riscv/ (lift.zig, cpu.zig): a
  compressed instruction is expanded to the 32-bit one it stands for and
  lifted as that; the trap model (M, S and U, medeleg/mideleg, MRET/SRET,
  WFI, the CSRs as far as RV-2 will check them) is in from the start,
  since the A extension's misaligned faults need it. Plain loads and
  stores may be misaligned (QEMU's virt performs them); LR/SC and the
  AMOs fault, an AMO's fault a store's whichever half faulted (the CPU
  knows one by its opcode). machines/riscv-virt-bare.json (the test
  device waits for RV-4, which powers off with it). The seven tests
  match QEMU's UART and full trace (run_arch.py `riscv`, in the gate;
  the corpus has them). tools/riscv_fuzz_diff.py agrees with unicorn on
  2800 programs over every mode, less one thing: unicorn's older QEMU
  runs RV32's compressed shifts by 32-63, which QEMU 11 makes illegal
  (mtval the halfword) -- as ladybug does, so the generator leaves them
  out.
- **RV-2. M-mode, traps and the CLINT.** The machine CSRs (mstatus,
  misa, mie/mip, mtvec direct and vectored, mepc, mcause, mtval,
  mscratch, mcycle/minstret and their h halves, the read-only IDs, the
  counter CSRs and mcountinhibit), every synchronous exception with
  QEMU's mtval, ECALL/EBREAK/MRET/WFI, illegal-instruction for anything
  outside the pinned ISA (with mtval the instruction bits, as QEMU sets
  them), and the CLINT (msip, mtimecmp, mtime at virt's 10 MHz off the
  machine timebase) as a plugin. PMP as QEMU's virt has it (16 entries,
  checked on M-mode only when locked) since OpenSBI programs it.
  Acceptance: t_csr (writable bits, as recorded on QEMU), t_trap (every
  cause, in a compressed and a full instruction, mtval), t_timer
  (mtimecmp and WFI, under -icount) and t_pmp match QEMU.
  **Done (2026-11-21).** The bare tests now all run under `-icount
  shift=3,sleep=off` (run_arch.py, oracle_riscv.py --qemu-args), and
  riscv-virt-bare.json keeps that time ("timebase": 8 ns an instruction,
  mtime at 10 MHz, the reset ROM's 6 instructions), so t_timer is traced
  like the rest. plugins/clint.lua is virt's ACLINT (QEMU's
  riscv_aclint.c arithmetic; MTIP high out of reset, since mtimecmp
  resets to 0 -- the CPU's reset now keeps the device lines); the `time`
  CSR is the same mtime, computed by the core. What QEMU showed: t_csr
  probes all 4096 CSR numbers through code it writes and runs after
  FENCE.I -- 64 pmpaddr CSRs for 16 entries, mhpmcounter3-18 and
  mhpmevent3-31 that hold values, envcfg's 0xf1, medeleg 0x00f4b7ff,
  mideleg and mip 0x2666, mie 0xffff0aaa; mcountinhibit freezes mcycle
  and minstret, an RV32 counter's halves are separate registers. No
  instruction that raises an exception is counted (minstret and the
  clock both leave out ECALL, EBREAK and every illegal instruction).
  PMP as pmp.c: S and U may touch nothing until an entry matches, M only
  through locked entries or MPRV, the whole access must be inside the
  entry (a new optional `Mmu.check` sees its size), bits 5-6 of a cfg
  byte read zero, a lock also keeps the entry's address and a TOR
  entry's lower bound. Unmapped accesses are access faults
  (`"unmapped": "fault"`), the fetch's line folded as run_arch.py
  already does for ARM. SC.W is QEMU's: a compare-and-swap against the
  value LR read (found by the fuzz differ). Two QEMU 11.1 facts shaped
  the oracle: it segfaults on a privilege change under -icount without
  Sdtrig, so the pinned hart keeps Sdtrig (its two triggers' CSRs are
  modelled, not acted on); and its read-back of a written mcycleh or
  minstreth is the carry of value plus elapsed time, which t_csr leaves
  unprobed (nothing writes them). t_csr, t_trap (42 traps: every cause,
  ECALL from M/S/U, the privilege checks, delegation to the S vector,
  MSIP direct and vectored, SSIP), t_timer and t_pmp match QEMU's UART
  and full trace; the suite is 11/11.
- **RV-3. S-mode, U-mode and Sv32.** medeleg/mideleg, the supervisor
  CSRs and their views of mstatus/mie/mip, SRET, satp and the Sv32 walk
  (4K and 4M pages, A/D as QEMU has them -- see Done), SUM and MXR, MPRV, SFENCE.VMA (ASID
  and address forms, through the same epoch and remap machinery as
  MIPS's TLB). Blocks key on privilege as MIPS's do. Acceptance: a
  t_sv32 (mappings, the faults with stval, SUM/MXR, MPRV, ASIDs, a user
  page remapped to other code) matching QEMU's full trace.
  **Done (2026-11-21).** One correction to the design: QEMU's hart with
  neither Svade nor Svadu sets A, and D for a store, in the PTE during
  the walk instead of faulting -- so does ladybug's (the fast path's
  side-effect-free probe declines such a page, so the slow path does the
  write). The walk is QEMU's get_physical_address for Sv32: PTE reads
  are S-mode accesses to PMP (a refusal is an access fault of the
  original kind), then the page faults (V clear, W without R, a pointer
  at level 0, a misaligned superpage, U pages from S without SUM or
  fetched, supervisor pages from U, MXR), then PMP on the final address.
  satp writes and SFENCE.VMA remap both halves (codeHalf splits at
  0x80000000, as MIPS's). t_sv32 (4M and 4K pages, every fault with
  mtval, the A/D updates, a PTE PMP hides, SFENCE.VMA after a data and a
  code page are retargeted, two ASIDs and roots, U-mode, MPRV through
  MPP = S, a 32-bit instruction straddling into an unmapped page) matches
  QEMU's UART and full trace; the suite is 12/12.
- **RV-4. Linux on virt.** OpenSBI (QEMU's own
  opensbi-riscv32-generic-fw_dynamic.bin, pinned by sha256) then a
  kernel with an initramfs, the device tree QEMU's virt generates
  (`-machine dumpdtb`, checked in beside the machine file), and the
  devices the kernel uses: the PLIC (as a plugin), the CLINT, the
  16550 with console input, goldfish RTC, the syscon test device for
  reboot and poweroff; virtio-mmio slots present and empty. There is no
  OpenWrt rv32 target and no distribution ships an rv32 kernel, so the
  image is Buildroot's qemu_riscv32_virt_defconfig, changed to an
  RV32IMAC ilp32 soft-float userland (no F/D, matching the core) with
  an initramfs, built by a pinned script (firmware/build_riscv32.sh: a
  Buildroot release tarball and Bootlin's prebuilt toolchain, both by
  sha256) -- the first image the project builds rather than downloads,
  which needs network once. Acceptance as Malta's: OpenSBI's banner, the
  kernel's console QEMU's line for line under -icount, the shell
  answering commands (tests/firmware/linux/riscv_virt.py), and a
  kernel_check fingerprint of the first 20M instructions in the gate.
  **Done (2026-11-21).** Built, not downloaded: firmware/build_riscv32.sh
  is Buildroot 2025.11.3 (by the SHA-256 its signed release statement
  gives) building its own GCC 15.2 toolchain -- Bootlin ships rv32 only
  for ilp32d -- for an RV32IMAC ilp32 musl/BusyBox userland, the
  initramfs of Linux 6.12.47's rv32_defconfig, and OpenSBI 1.6's
  fw_dynamic; two clean builds give the same bytes (pinned in the
  script), once `git describe` is fenced out of this repository (it
  stamped our commit into GCC's identification, so into every build ID)
  and the host g++ is held to C++17 (GCC's libcody). Changes from the
  design: the ACLINT and the PLIC are in the core (`"interrupt_controller":
  {"kind": "plic"}`; a peripheral's `"irq"` is its PLIC source), as the
  GIC is for ARM -- the `time` CSR is the ACLINT's mtime, and the PLIC's
  lines were too easily confused with the hart's; QEMU 11's PLIC latches
  a source's pending bit and re-pends a claimed one whose line is still
  high (t_plic, a new bare test of it through the UART's THRE). QEMU
  gets the same device tree (`-dtb machines/riscv-virt-linux.dtb`: its
  own, less PCIe, the flash, fw_cfg, the platform bus, the empty virtio
  slots and the rng-seed it would randomise), so neither has devices the
  other lacks. plugins/ns16550.lua is now QEMU's serial.c (interrupts,
  FIFO, console input), plugins/goldfish_rtc.lua the RTC; the sifive_test
  power-off is a core device (`"test_device"`). The boot (riscv_virt.py)
  reaches the shell in about 11 s with every milestone, and its console
  -- OpenSBI's banner, the kernel's log with its timestamps, the login,
  `uname -a`, the shell's arithmetic -- is QEMU's word for word. Found on
  the way, by watching QEMU's own mcycle and minstret over the boot: its
  clock counts ECALL, EBREAK and a decoded illegal instruction (raised
  without rewinding icount) but not what a CSR helper refuses, while
  minstret counts none of them and nothing asleep; a wake from WFI lands
  on the deadline, off the tick grid (MIPS's skew); a fetch that faults
  is no instruction at all, in QEMU's count and its trace (so not in
  ladybug's on RISC-V: `fetch_fault_uncounted`); a host write's trace
  record says it is physical, so Sv32's A/D updates reach a binary
  trace; and interrupt sources keep their identity across a snapshot
  restore (the wired-OR named them by address).
- **RV-5. A disassembler.** src/arch/riscv/disas.zig as capstone 5
  prints RV32IMAC and the privileged instructions (its aliases: nop, li,
  mv, not, neg, j, jr, ret, beqz/bnez, csrr/csrw...), `ladybug disas
  --arch rv32imac`, tools/riscv_disas_diff.py in the gate on random
  words and on every word of the RV-4 kernel.
  **Done (2026-11-21, ahead of RV-4).** src/arch/riscv/disas.zig,
  `ladybug disas --arch rv32imac` (and the debugger's listing). It
  matches capstone on 800k random instructions (32-bit over the major
  opcodes, with real CSR numbers, and compressed halfwords) and on every
  instruction of the twelve test programs; tools/riscv_disas_diff.py is
  in the gate. Capstone's own quirks are kept: its CSR table names
  0x3bd pmpaddr14 and 0x3be pmpaddr13, BLT x0, x0 is bltz but BGE x0, x0
  blez, a fence with an empty set says `unknown`, C.ADDI to x0 is c.nop
  unless the immediate is negative, the hints that write x0 are not
  instructions. What it decodes and the hart does not run -- F/D's
  compressed forms, RV32 shifts by 32-63, uret, c.unimp -- stays data.
  With RV-4: every instruction of its kernel's vmlinux, 3.4M lines,
  matches too (the gaps are the FPU save code's F/D instructions).

Not in scope until asked: F/D (and the soft-float choice they imply),
B, V, the hypervisor extension, RV32E, RV64, vendor extensions
(ESP32's or WCH's interrupt controllers -- a machine file and plugin
each, once the core is in), multi-hart.

### M14 — x86 frontend and IR optimisation

The old M7 and M8: an x86 decoder and lifter, differentially tested against
capstone, so that a KVM snapshot can be handed to the interpreter; and constant
folding, dead code elimination and liveness, which matter less for speed than
for making a dump readable.

The second half is done already: IR 3's optimiser (src/ir/opt.zig) has
constant folding, copy propagation, dead code and dead global writes,
and ir/defer.zig carries the liveness across blocks. What is left is
the frontend.

**x86 design (proposed 2026-11-22).** The target is everything the KVM
half can snapshot -- real mode, 32-bit protected mode and 64-bit long
mode (arch/x86_64.zig's `CpuMode`) -- and, as for the other
architectures, Linux on QEMU's board to a shell. The CPU is QEMU's
`qemu64` less SVM: x86-64 with SSE, SSE2, SSE3, CX16, LAHF_LM, NX,
SYSCALL; no SSSE3/SSE4, AVX, XSAVE, SMEP/SMAP, PCID. That is the
x86-64 baseline a compiler targets by default, and a kernel on it saves
FP state with FXSAVE. The board is QEMU's **microvm**: no PCI, no ACPI
needed, an ISA 16550, the i8259 pair, the PIT, the RTC, a LAPIC and an
IOAPIC, and fw_cfg. Its firmware with ACPI off, qboot (`qboot.rom`, in
QEMU's share directory; `bios-microvm.bin` is SeaBIOS, microvm's with
ACPI on), is small: it starts at the reset vector in real mode,
reads the kernel from fw_cfg and enters it at its 32-bit entry. So the boot covers every
mode from reset, as RISC-V's covered OpenSBI. QEMU 11.1.1 is the
oracle as before: `-icount`, one instruction per TB, and `-d cpu`. Its
undefined flags (MUL's ZF, BSF's on zero, a shift's OF beyond 1) are
taken as QEMU's, which unicorn shares, so the fuzz diff holds them too.

The engine questions:

- **Flags.** One global for each of CF, ZF, SF and OF, holding 0 or 1.
  AF is a global too. PF is kept lazily as the result's low byte, and
  `parity` reads it. The optimiser already drops a flag write that the
  next instruction overwrites, and defer.zig drops one the successor
  block overwrites. So the exact interpreter pays for eager flags but
  the fast path mostly doesn't. QEMU's lazy `cc_op` would save the exact
  interpreter work; it would cost every flag reader a helper or a
  switch, and the optimiser could no longer see through it. If the
  speed numbers say otherwise, revisit.
- **The pc.** The trace's and the block key's pc is the linear address,
  CS.base + RIP; RIP is a register like the others. The block key
  carries what QEMU's hflags do: the mode (real, virtual-8086,
  protected, long, compatibility); CS.D and SS.B; CPL; whether DS, ES
  and SS are flat (when they are, an access adds no base); TF; and the
  interrupt shadow after STI or MOV SS. Segment limits are not checked
  on data accesses, as QEMU doesn't check them.
- **Variable length.** An instruction is 1 to 15 bytes. The decoder
  reads through `mmuProbe` as Thumb-2's second halfword does. A block
  may span pages (it is keyed on every page it touches). The 16th
  byte is #GP, as is a fetch beyond 15 bytes.
- **Self-modifying code.** x86 has no flush instruction, so code
  written is code run: a store that hits a page of the running block
  stops it after that instruction. This is the stop point the optimiser
  already keeps for a device's interrupt request. The block is dropped
  and the next instruction is lifted afresh. QEMU does the same.
- **Port I/O.** Ports are a 64 KiB window of the physical space above
  anything the CPU addresses (`io_base`, 2^52). A machine file maps a
  device there with `"io": 0x3f8` in place of `"base"`. IN/OUT and the
  string forms become accesses at `io_base + port`, unprivileged-checked
  by IOPL in the lifter. Plugins, MMIO models, tracing and taint then
  need nothing new. The ns16550 plugin works as it is.
- **Segments and descriptors** are CPU state: selector, base, limit and
  attributes for each, plus GDTR, IDTR, LDTR and TR. They are loaded by
  helpers that read the tables through the MMU (a fault there is the
  instruction's). Exceptions and interrupts are delivered by a helper,
  as in QEMU's `do_interrupt`: real-mode IVT, protected-mode gates and
  task-state stacks, long-mode IST. A task switch through a gate is
  #GP (Linux doesn't use one).
- **The trace line**: `pc=` (linear), then rax-r15, rflags (with the
  lazy PF and the flags folded in), and in protected or long mode the
  six selectors. 32-bit and real mode print the low halves (`eax`).
  The oracle's line is QEMU's `-d cpu` dump converted, as for the
  others.

Phases:

- **X86-1. Decoder and disassembler.** One table-driven decoder for all
  three modes: legacy prefixes, REX, ModRM/SIB/displacements, the
  one-byte, 0F, 0F38 and 0F3A maps, x87 escapes, and SSE's mandatory
  prefixes. It is shared by the lifter and a disassembler in capstone
  5's Intel syntax, both `ladybug disas --arch x86-16/x86-32/x86-64` and
  in traces. tools/x86_disas_diff.py and a gate check hold it to
  capstone on random words and on real code (the kernel, once built).
  Acceptance: no difference from capstone, coverage over 85% of what
  capstone decodes in 64-bit mode.
  **Done (2026-11-22).** src/arch/x86/decode.zig is the decoder: a
  slice in, an `Insn` out (length, prefixes, operand and address size,
  an `Op` -- jcc/setcc/cmovcc with a condition, the string operations
  sized by their operands -- and up to four operands: register, memory
  with segment, base, index, scale and displacement, RIP-relative as a
  base of `rip`, immediate already extended to the operation, branch
  displacement, far pointer), or #UD, #GP for a 16th byte, or
  "truncated", which tells the lifter that the next byte's fetch is the
  fault. The one-byte, 0F, 0F38 and 0F3A maps are comptime tables by
  mandatory prefix; it knows MMX, SSE to SSE4.1, x87 and the system
  instructions, and follows QEMU where the vendors differ: 66 on a near
  branch in long mode is ignored, the last F2/F3 beats 66 whatever the
  order, LOCK only on a lockable memory destination, MOV to CS and the
  missing CRs are #UD. src/arch/x86/disas.zig prints it in capstone 5's
  Intel syntax, `ladybug disas --arch x86-16|x86-32|x86-64 [--stride
  N]`. tools/x86_disas_diff.py feeds each random candidate alone in a
  16-byte slot (`--stride 16`), so a length disagreement is a
  difference rather than a desync, and compares length and text: 0
  differ on 300k instructions in each mode, coverage 91.8% (16-bit),
  97.4% (32) and 95.4% (64) of what capstone decodes; the gate's
  x86-disas runs 60k a mode in 2s. With `--elf`, real code: bash, gdb,
  z3, QEMU, the 32-bit libc and SeaBIOS and qboot in 16- and 32-bit
  sweeps, 1.9M instructions, all match (the gaps are AVX and PKU).
  Capstone's quirks are matched where they are regular -- `riz` but no
  `eiz`, `xword ptr` for 80 bits but `tbyte ptr` for BCD, FNSAVE's
  `dword ptr`, x87's dropped ST(0)s, `fucompi`, `call ptr [m]` at 32
  bits and `lcall [m]` otherwise, notrack/bnd/xacquire by prefix
  position, `repne` dropped from MOVSD, CMPccPS names, MOVABS for
  moffs, 16-bit `cwde` -- and left undecoded where they are not (gaps,
  not differences): what it does with 66 next to F2/F3, SSE's 66 in
  16-bit code (which it ignores), the targets of rel16/rel32 branches
  whose operand or address size is not the mode's, a LOCK a later F2/F3
  hides, MOVBE/BSF and others with both 66 and REX.W, 0F 1A-1C. Not
  decoded at all: VEX/EVEX/XOP, 3DNow!, VMX/SVM, XSAVE, SHA, AES,
  SSE4a, CET, MPX. UD0 and UD1 take no ModRM, as in
  capstone; they fault either way.
- **X86-2. The 64-bit integer ISA.** src/arch/x86/ (lift.zig, cpu.zig);
  flat long mode at CPL 0, as the KVM half starts one: the ALU and
  flags, shifts and rotates, MUL/IMUL/DIV/IDIV (#DE), BT*, BSF/BSR,
  CMOVcc/SETcc/Jcc, the string instructions with REP, XCHG, CMPXCHG
  (and 8B/16B), XADD, LOCK, BSWAP, MOVSX/MOVZX, LEA, PUSH/POP,
  CALL/RET, ENTER/LEAVE, CPUID (qemu64's leaves), RDTSC, and 16/32-bit
  operand and address sizes. tests/firmware/x86/ is built with gcc
  -m64 -ffreestanding. A start.S runs from the reset vector to long
  mode under qboot's role, and ladybug's machine file can enter at the
  64-bit entry directly with the register state oracle_x86.py records.
  The oracle's trace starts there (`--start-pc`), as RISC-V's started
  past OpenSBI. tools/x86_fuzz_diff.py runs straight-line programs and
  memory forms against unicorn. Acceptance: t_hello, t_alu, t_branch,
  t_ldst, t_muldiv, t_string and t_atomic match QEMU's UART and trace.
  **Done (2026-11-22).** src/arch/x86/lift.zig lifts the integer ISA
  for every mode's code size (only 64-bit code has run): flags as i64
  globals holding 0 or 1, PF the last result, the rest of RFLAGS one
  `eflags` global; every guest access before any register or flag write,
  so a fault leaves the `insn_start` state; REP one pass a line (RF set,
  the pass that finds RCX zero going on); IN/OUT at `space.io_base`
  (2^52) + port; the key carries code and stack size, CPL, PE, VM, LMA,
  flat DS/ES/SS, TF, the shadow, RF, IOPL and CS.base. A store to any
  code page sets the CPU's exit request (`AddressSpace.smc_exit`), so
  the block ends after it -- conservative: any code page, not only the
  running block's. cpu.zig: CPUID (leaves 5 and 0xb as QEMU answers),
  RDTSC to the instruction, the MSRs (unknown ones read 0, writes
  ignored, as QEMU's TCG), MOV CR, segment loads from the GDT/LDT,
  LGDT/LIDT/SGDT/SIDT/LTR/STR, DIV/IDIV with #DE. Machine files: `"io":
  PORT` for a peripheral, `"entry_state"` (oracle_x86.py's entry comment
  verbatim); machines/x86-bare.json enters at _start64, `boot_ticks` 24
  (RDTSC there is 24 + the line number, not 23). QEMU 11 under
  one-insn-per-tb, where it is not the SDM or QEMU 5: every instruction
  starts from CC_OP_DYNAMIC, so BT* leave all flags but CF; ROL/ROR set
  OF to the sign bit's change for any count; CMPXCHG to a register
  writes nothing when the compare fails; BSF/BSR set the logic flags of
  the source and keep (zero-extended) a zero source's destination;
  TZCNT/LZCNT are BSF/BSR (no BMI1/ABM); a 66 BSWAP swaps 32 bits; F6/F7
  /1 is TEST; C6/C7 ignore REX.R; unassigned memory reads 0. The seven
  tests match QEMU's UART and trace through `ladybug emu`;
  tools/x86_fuzz_diff.py is clean against unicorn (registers, arithmetic
  flags, DF; --mem through [rbx+disp8]) with the forms where QEMU 5 is
  not QEMU 11 left out (each checked against QEMU 11 with a probe
  image); the gate has x86 in tracecheck's corpus, run_arch and two fuzz
  checks, and passes on a Debug build against a ReleaseFast reference
  (snapfile_reader_check and formats_check learned ELF64, mkimage
  x86_64, and the base finder places an x86 ROM by its reset vector). X86-3 inherits: exceptions stop the run (`Cpu.raise`: #UD
  `undefined-instruction`, INT3 `bkpt`, the rest `lockup`); not lifted
  (a `not_implemented` stop) far JMP/CALL/RET, IRET, SYSCALL/SYSRET,
  SYSENTER/SYSEXIT, SWAPGS, INTO, MOV DR, PUSHA/POPA, the BCD
  instructions, LMSW; no MMU and no canonical check (IN/OUT at io_base
  must bypass translation once there is one); IN/OUT's IOPL check, the
  MOV SS/STI shadow and TF single-step; unassigned ports should read all
  ones, as QEMU's do; HLT with IF set sleeps with nothing to wake it.
- **X86-3. The system.** Real mode, protected mode and long mode, with
  the transitions between them (CR0.PE, EFER.LME, CR0.PG, far jumps);
  descriptor loads; CPL 0 and 3; interrupts and exceptions with error
  codes through the IVT/IDT; IRET, SYSCALL/SYSRET, SYSENTER/SYSEXIT,
  SWAPGS, INT n/INT3/INTO, HLT, CLI/STI, IOPL; the CRs, DRs (read and
  write, no breakpoints), MSRs (EFER, STAR/LSTAR/FMASK, FS/GS bases, PAT,
  TSC, APIC base, the SYSENTER three); paging (32-bit, PAE, 4-level;
  4K, 2M/4M and 1G pages; A/D, NX, WP, U/S, global pages, INVLPG, CR3
  flushes) with #PF's error code and CR2. The ports window. Acceptance:
  t_hello's boot from the reset vector, then t_mode (real -> protected
  -> long and back), t_trap, t_pf and t_user match QEMU's trace from
  reset.
  **Done (2026-11-22).** src/arch/x86/paging.zig is QEMU's walk for
  qemu64: 32-bit paging (4 MiB pages under CR4.PSE, PSE-36), PAE and
  4-level, 2 MiB pages (a PDPTE's PS is a reserved bit: qemu64 has no
  PDPE1GB, `Regs.pdpe1gb` turns 1 GiB pages on), U/S, R/W with CR0.WP,
  NX under EFER.NXE, the A bits set level by level on the way down and
  the leaf's A/D only once the access is allowed, #PF's error code (I/D
  only with NXE and PAE; a reserved bit is RSVD without P, as QEMU 11),
  and the canonical check first in long mode (#GP, the stack's too). The
  CPU installs it as the address space's MMU (the port window at
  `io_base` is physical: only IN/OUT reach it, as a linear address it is
  non-canonical) with a probe that never caches a page whose walk would
  set A or D; CR0/CR3/CR4/EFER writes, INVLPG and CPL changes flush the
  fast path and remap the blocks. cpu.zig delivers exceptions and
  interrupts as QEMU's do_interrupt_all: the real-mode IVT, 32-bit
  (and 16-bit) interrupt and trap gates with the stack from a 32- or
  16-bit TSS, 64-bit gates with RSP0-2 and IST, every push translated
  before any state changes, QEMU's check_exception for #DF and the
  triple fault (a `lockup` stop, as -no-reboot exits); far JMP/CALL/RET
  and IRET in every mode (QEMU's helper_ret_protected, validate_seg
  nulling DS/ES on a return to CPL 3; as first done, far JMP/CALL did not
  check the new RIP against CS's limit, a 64-bit IRET at the same CPL did
  not validate the data segments, INT1 set DR6.BS and MOV to DR6/DR7
  took bits 63:32 -- all fixed during X86-4, with RDMSR's qemu64
  constants), SYSCALL/SYSRET, SYSENTER/SYSEXIT
  (run in long mode too, as QEMU does), SWAPGS, INT n/INT3/INTO/INT1,
  descriptor loads with their #GP/#NP/#SS/#TS, LTR/LLDT, MOV CR with
  the mode transitions (LMA with CR0.PG; #GP for PG without PE, PAE off
  in long mode, paging off in 64-bit code), MOV DR (read and write;
  DR4/5 alias, #UD under CR4.DE), LMSW, CR4.TSD, IOPL on IN/OUT/INS/OUTS
  and CLI/STI, the BCD instructions as QEMU's helpers, PUSHA/POPA, LDS
  and friends, SALC; TF single-steps (one instruction a block, #DB with
  DR6.BS at the RIP it left). Unclaimed ports read all ones. A fault
  pushes RFLAGS with RF set; INT n and INT3 push RF clear at any CPL
  (QEMU 11 pushed 0x202 for INT3 at CPL 3, not the RF = 1 oracle_x86.py
  describes). #GP for a gate is vector * 8 + 2 in long mode too (QEMU 5
  had * 16). machines/x86-bare-reset.json enters at the reset vector,
  `boot_ticks` 0 (QEMU's TSC at _start64 is 25: 24 instructions before
  it, so x86-bare.json's 24 holds). All eleven tests match QEMU's UART
  and full trace from reset (t_mode 16k lines, t_trap 11k, t_pf 50k,
  t_user 5k, t_alu 402k), and the X86-2 seven still match from
  _start64 on x86-bare.json; tracecheck has the four new runs;
  tools/x86_fuzz_diff.py --mode 32/16 runs protected and real mode
  against unicorn's UC_MODE_32/16 (clean; a 16-bit BSWAP is QEMU 5's
  difference) and the gate runs both with memory operands, 64-bit
  programs now running on page tables. Engine and loader changes: a
  fetch fault the arch does not count re-holds the line before (the CALL
  into an NX page shows the #PF taken, QEMU's line); a page-crossing
  access to contiguous pages has a physical address for the trace
  record; a PT_LOAD of zero-fill alone whose p_paddr is not its p_vaddr
  is not loaded (t_mode's .bss would have zeroed its .low in ROM;
  docs/snapshot-format.md's image hash says so). Not modelled: task
  switches, call and task gates and IRET with NT (#GP), virtual-8086
  entry and exit, the I/O bitmap, the STI/MOV SS shadow (nothing
  interrupts yet; QEMU's trace showed no effect of it), debug
  breakpoints, ARPL/BOUND/LAR/LSL/VERR/VERW (`not_implemented`), AC,
  segment limits on data, and stale TLB entries (the slow path always
  walks: a PTE changed without INVLPG is seen at once, where QEMU may
  keep the old one); the SMC stop stays conservative and HLT with IF
  set still has nothing to wake it (X86-6). The GDB register description
  stays 64-bit in every mode. X86-5 inherits: an `Entry` (State + Sys)
  that holds every kvm_sregs field in QEMU's attribute format, CPL in
  `Sys.cpl` (KVM's is SS.DPL), the MSRs above, and paging that refuses
  1 GiB pages unless `pdpe1gb` is set -- KVM's CPUID will offer them;
  hardware's A bits and RF differ from QEMU's (t_pf.c, t_trap.c). X86-4
  inherits: CR0.TS is kept but #NM is not raised, CR4.OSFXSR is not
  checked, and the x87/SSE state is not in `State` yet.
- **X86-4. SSE, SSE2 and SSE3, and x87.** Integer and floating-point
  SSE on the v128 IR and softfloat (MXCSR's rounding and exception
  flags; DAZ/FTZ), FXSAVE/FXRSTOR, LDMXCSR/STMXCSR, and #NM via CR0.TS.
  x87 is done to the extent the kernel census and Buildroot's userland
  need. The 80-bit format is softfloat work; it is scoped at the census,
  not before. Acceptance: t_sse, t_sse_int and t_fp match QEMU; the fuzz
  diff covers SSE.
  **Done (2026-11-22).** Floating point is src/arch/x86/xfloat.zig, not
  the IR's ARM-semantics softfloat: binary32/64 and the 80-bit format as
  QEMU 11's softfloat runs them for target/i386 -- the x87 NaN rule for
  SSE too (QEMU's float_2nan_prop_x87, not the SDM's first-operand rule),
  the negative default NaN, tininess and FTZ after rounding, DAZ, DE for a
  used denormal operand (not for conversions to integers), x87 precision
  control with the 80-bit exponent range, invalid 80-bit encodings
  (unnormals, pseudo-NaNs/infinities) as IE. The state is in `State`:
  XMM0-15, MXCSR, the eight x87 registers by physical number (MMX's
  aliases), FCW, FSW less TOP, TOP, QEMU's tags (1 empty), FIP/FDP/FCS/
  FDS, and `xtmp`, a memory operand's 16 bytes on their way to a helper.
  CR0.EM/TS/MP and CR4.OSFXSR are in the block key. src/arch/x86/
  vec_lift.zig lifts MMX, SSE to SSE3 and the x87: moves (MOVAPS & co.,
  MOVSS/SD, MOVL/HPS, MOVD/Q, MASKMOV*) are IR v128/i64 state and guest
  accesses, the rest goes through three helpers -- `sse` (simd.zig, the
  register file, MXCSR's flags ORed in), `x87` (x87.zig; x87_trans.zig
  ports QEMU's F2XM1, FYL2X, FYL2XP1, FPATAN with its polynomials and
  128-bit arithmetic, FPREM/FPREM1, FSCALE, FXTRACT, FSIN/FCOS/FPTAN/
  FSINCOS through the host C library as QEMU does) and `fpu` (FXSAVE,
  FXRSTOR, FNSTENV, FLDENV, FNSAVE, FRSTOR, FWAIT, translating the whole
  area before touching it). Checks by QEMU's vex classes: SSE #UD without
  OSFXSR, then #NM with TS, then #UD with EM; MMX skips OSFXSR; CVTPI2PS
  and its kin, EMMS, MOVNTI have none; x87/FXSAVE #NM with EM or TS; WAIT
  #NM with MP and TS; a 16-byte operand #GP(0) unless aligned (not
  MOVUPS/MOVUPD/MOVDQU/LDDQU/CVT(T)PD2PI). QEMU's quirks, matched (the
  tester's list is oracle_x86.py's docstring): no #XM ever, LDMXCSR and
  FXRSTOR keep MXCSR's reserved bits, FXSAVE's MXCSR_MASK 0000ffff and
  FIP/FDP zeros with FOP and the slots' padding unwritten, OSFXSR clear
  skips MXCSR and XMM in FXSAVE/FXRSTOR, exact RCP/RSQRT without flags,
  MIN/MAX by a signalling compare, no x87 stack faults, C1 never set for
  a rounded-up result, FLDCW keeping 16 bits, only FWAIT/FNOP raising #MF
  (and only helpers that merge flags setting ES again: FLDCW unmasking a
  set flag does not), FSQRT of -0 setting C2, FPREM1's quotient bits
  never set, FRNDINT rounding twice under PC 24/53, FSCALE's count
  saturating, FLDENV preparing its access as a store, MMX writing only
  the significand, MMX's entry (TOP 0, all tags valid) before its loads
  but CVTPI2PS's after. The text trace gains the FPU (docs/trace-format
  .md, flag bit 0: `fcw fsw ftw mxcsr fpr0-7 xmm0-15`) for a machine
  file with `"fpu": "sse"` (machines/x86-bare-fpu.json), oracle_x86.py
  --fpu converts QEMU's -d cpu,fpu, and the trace reader check composes
  the same names from the state; run_arch traces t_sse, t_sse_int and
  t_fp so and tracecheck has them. All 14 x86 tests match QEMU's UART and
  trace (300k lines each with the FPU state; t_sse whole), the 11 others
  still match KVM (kvm_check.py), and tools/x86_fuzz_diff.py --sse
  (with and without --mem; in the gate as x86-fuzz-sse/-sse-mem) is clean
  against unicorn on SSE to SSE3 with edge-value registers and random RC
  (two of 66/F2/F3 left out: QEMU 5 takes them differently; MXCSR's flags
  are not comparable, unicorn never shows them). KVM snapshots keep the
  FPU (format version 3; read through KVM_GET_XSAVE, KVM_GET_FPU's MXCSR
  being stale under XSAVES), --from-kvm loads it and kvmcheck compares
  the x87/MXCSR/XMM state after an FPU instruction, taking KVM's after
  RCP/RSQRT and the transcendentals. t_sse, t_sse_int and t_fp are not
  in kvm_check.py: they exercise QEMU's differences from hardware on
  purpose (LDMXCSR's #GP for reserved bits, the NaN rule, FLDCW's 16
  bits, C1 and C2, FXSAVE's contents), so the first difference ends each
  session -- kvmcheck reports exactly those. GDB sees XMM0-15, MXCSR,
  FCTRL, FSTAT and FTAG (ST0-7 still zeros). Not done: MMX's exponent
  bits (QEMU leaves them too), the undocumented 66 0F 12/16 register
  forms QEMU 11 runs as MOVLPD/MOVHPD (#UD here, as capstone), FBLD/FBSTP
  checked only by a unit test, AVX/XSAVE (qemu64 has neither). X86-6
  inherits: musl's long double and the kernel's FXSAVE paths run here
  but only the tests have checked them; FSIN & co. depend on the host's
  libm as QEMU's do; kvmcheck needs an adoption list for QEMU's SSE/x87
  quirks before the FP tests (or Linux userland) can be checked under
  KVM.
- **X86-5. KVM to the interpreter.** `ladybug emu --from-kvm snap` builds
  an x86 machine from a KVM snapshot (`kvm_regs`, `kvm_sregs`, the RAM,
  and the MSRs the snapshot gains) and runs it on the IR. The check
  runs a test image under KVM to an instruction count, snapshots it,
  then continues under both KVM single-stepping and the interpreter,
  and compares every step's registers. Flags that are architecturally
  undefined are masked there, since hardware's are not QEMU's.
  Acceptance: the x86 suite agrees with KVM from a snapshot at every
  tenth of its run.
  **Design (2026-11-22).** The KVM half's `Machine` builds its own boot
  state and devices; the check needs a machine file's memory map, the
  qemu64 CPUID and control over every step, so it has its own small
  harness over the same `kvm.zig` handles and snapshot format (src/
  x86_kvm.zig). The image runs under KVM from the reset vector; KVM is
  the reference throughout, the sessions are compared with it. The
  interpreter leads each step (it says where an exception goes, which KVM
  is then run to with an instruction breakpoint, since TF would show in
  the frame) and its devices answer KVM's port reads. What the SDM leaves
  undefined, and the QEMU-vs-hardware differences oracle_x86.py lists,
  are taken from KVM into the session (counted), so the run goes on. The
  snapshot format gains the MSRs the CPU models and DR0-3/6/7 (version 2;
  version 1 still reads).
  **Done (2026-11-22).** `ladybug kvmcheck -M MACHINE IMAGE --tenths`
  (src/x86_kvm.zig) and `ladybug emu --from-kvm SNAP` (image optional).
  The harness maps the machine file's RAM and ROM into a VM, sets
  `kvm_state.qemu64Cpuid()` and the reset state (`Entry.reset` through
  `kvm_state.kvmFromEntry`), loads the image and single-steps from the
  reset vector. At a start point it captures `kvm_regs`, `kvm_sregs`,
  the twelve MSRs of `x86_64.SNAPSHOT_MSRS`, the debug registers and the
  memory (src/snapshot.zig, version 2; `ladybug run --snapshot`/restore
  keep them too), and builds an emu session from it (`applyKvmSnapshot`:
  memory page by page, `kvm_state.loadCpu`, the TSC continuing from
  KVM's, paging with the host's 1 GiB pages). Each step: every session
  runs one instruction (run(1); a REP to its end), KVM one step, and the
  GPRs, RIP, RFLAGS less TF and RF, the six segments, LDTR, TR, GDTR,
  IDTR, CR0/2/3/4, EFER and CPL are compared (attributes without the
  limit's bits 19:16, which QEMU keeps for a loaded descriptor and not
  for SYSCALL's; a null segment by selector, and FS/GS base). Taken from
  KVM and counted: undefined flags (`kvm_state.undefinedFlags`: the
  logic ops' AF, MUL's SZAP, DIV's all, BT's OSAP, BSF/BSR's all but ZF,
  a shift's AF and OF past 1, a double shift past the size, the BCD
  ones), RDTSC/RDTSCP/RDMSR TSC, CPUID (KVM answers leaf 0xd's EBX, the
  XSAVE size, itself), BSF/BSR of zero (QEMU zero-extends a 32-bit
  destination), SYSCALL's arithmetic flags, SYSRET's SS, and the SS of an
  interrupt through an IST at the same CPL (QEMU nulls it; hardware
  only on a CPL change -- a difference oracle_x86.py did not list). The
  check: the interpreter alone counts the steps (a REP one, as KVM steps
  it; KVM alone would not do, its TF lands in exception frames and the
  guest takes another path), then one lockstep run from the reset vector
  with a session from a snapshot at 0 and each tenth, each to the next
  (`--to-end`: each to the halt), so every step is compared once, from
  a snapshot at most a tenth back. All eleven tests agree, both ways (on
  a Debug build, 32 s two at a time and 0.67 GB; `--to-end` 122 s one at
  a time and 2.5 GB); tests/firmware/kvm_check.py runs them, `x86-kvm`
  in the gate (skipped without /dev/kvm). The sessions allocate from
  `smp_allocator`: stepped an instruction at a time a session frees and
  retranslates blocks all the time, which a Debug build's allocator never
  reuses (t_alu's ten to the end held 4.2 GB that way). What single-stepping a Zen 3 under
  KVM 6.18 needed: REP strings are one step; MOV SS/POP SS hold a step
  back by one instruction at that step or the next (the session catches
  up); KVM moves past an OUT before its exit and finishes an emulated
  MMIO access without a step (exits are completed with immediate_exit,
  and a finished instruction is the step); a read-only memslot turns the
  walk's locked write of a PTE in ROM into an emulated instruction (ROM
  is writable under KVM); KVM re-arms its TF only at the pc it last saw
  (KVM_SET_GUEST_DEBUG every step) and drops the guest's TF with its own
  (put back from the session's); PUSHF, INT n/INT3/INTO/INT1, SYSCALL,
  SYSENTER, SYSRET and SYSEXIT run to a breakpoint; a guest #DB (t_trap's
  TF) is intercepted and injected with KVM_GUESTDBG_INJECT_DB, DR6 as
  hardware reported it. Not covered: memory is not compared (registers
  only; a store's difference shows when it is read), MSRs are compared
  only through RDMSR, a snapshot taken while the guest's TF is set
  loses it (KVM hides it), and the sessions drive one vCPU with no
  interrupts. X86-4 inherits: the snapshot has no x87/SSE/XSAVE state
  (KVM_GET_FPU/XSAVE then), and the qemu64 CPUID given to KVM must grow
  with the features X86-4 models; SSE's undefined results (none in SSE2
  integer ops) need no mask, but x87's do. X86-6 inherits: the harness
  has no interrupt delivery (a LAPIC timer under KVM needs the in-kernel
  irqchip, which changes HLT's exit) and answers MMIO with zeros, so a
  device check needs the interpreter's device answers routed to KVM as
  the ports are.
- **X86-6. microvm and Linux.** The board as plugins (i8259, PIT, RTC,
  16550 on the ports, fw_cfg) and in the core (the LAPIC and its timer,
  the IOAPIC, as RISC-V's ACLINT and PLIC went); qboot from reset;
  machines/x86-microvm-linux.json; firmware/build_x86_64.sh (Buildroot,
  as for riscv32: Linux 6.12, musl, an initramfs). The TSC and the
  LAPIC timer run on QEMU's icount clock. Acceptance: the kernel's first
  20M instructions match QEMU's fingerprint, and it boots to a shell
  whose console is QEMU's word for word.
  **Design change (2026-11-22).** The i8259 pair, the PIT and fw_cfg go
  in the core with the LAPIC and IOAPIC (src/arch/x86/board.zig,
  fw_cfg.zig; `"interrupt_controller": {"kind": "microvm"}`); only the
  RTC (plugins/mc146818.lua) and the 16550 stay plugins. The PIC's
  vector comes from an interrupt-acknowledge the CPU makes at delivery,
  ISA lines feed the PIC and the IOAPIC both, the PIT drives line 0 on
  every update as qemu_set_irq does (QEMU re-raises a high line, and an
  edge-triggered IOAPIC pin takes each raise as an interrupt), and fw_cfg
  is x86_load_linux's work on the -kernel file -- none of which the
  plugin ABI says. The firmware is `qboot.rom` (microvm's with ACPI
  off), not `bios-microvm.bin`.
  **Done (2026-11-22).** firmware/build_x86_64.sh is Buildroot 2025.11.3
  as for riscv32 (its own GCC 15.2, x86-64 baseline, musl, BusyBox) and
  Linux 6.12.47 from a defconfig of its own for microvm: one CPU, no PCI,
  ACPI, KASLR or CPU-bug mitigations, an LZ4 bzImage holding an
  uncompressed initramfs, the command line built in (console=ttyS0); it
  pins the bzImage (one build) and QEMU's qboot.rom by SHA-256 and drops
  its 8 GB build tree when done. machines/x86-microvm-linux.json is
  `qemu-system-x86_64 -M microvm,acpi=off,x-option-roms=off,pic=on,pit=on,
  rtc=on,auto-kernel-cmdline=off -m 128M -icount shift=3,sleep=off -rtc
  clock=vm,base=...`: qboot in 64 KiB of RAM at the top of 4 GiB, aliased
  at 0xf0000 (x86_bios_rom_init's writable isa-bios), from the reset
  vector; fw_cfg on ports 0x510/0x514 with DMA (QEMU's items, the setup
  sectors with x86_load_linux's header patches, the files in QEMU's
  sorted order); qboot builds the e820 map and MP table and enters the
  kernel's 32-bit entry. board.zig ports QEMU 11's i8259.c (ELCR, poll,
  rotation, the cascade), i8254.c (its transition arithmetic, truncation
  and the +1 ns included: a mode-2 rising edge is often seen only a tick
  late, as in QEMU), ioapic.c (version 0x20, remote IRR, EOI broadcast,
  an MSI to the LAPIC) and apic.c (TPR/PPR, ISR/IRR/TMR, LINT0 ExtINT,
  the timer from initial_count_load_time, spurious, a disabled APIC);
  the CPU takes CPU_INTERRUPT_HARD between instructions with IF set and
  no STI/MOV SS/POP SS shadow (now modelled: one instruction, the block
  under it is one instruction long), through cpu_get_pic_interrupt,
  pushing RFLAGS with RF set (QEMU's exception_is_fault calls an external
  interrupt a fault). Time is the icount clock in ns: the TSC, the PIT and
  the APIC timer read it at the instruction (counting itself); their
  deadlines become clocks, fired earliest first; HLT sleeps until one, a
  wake landing on the deadline itself (the skew, as RISC-V's), and a
  wake stops at the event that woke it. What the lifter raises (INT n,
  INT3, a decoded #UD, a translate-time #GP) takes its instruction's
  time (`exceptionTimed`), as QEMU raises it without rewinding icount --
  qboot's real-mode INT 10h/15h calls had put the kernel's first RDTSC
  22 instructions behind. tests/firmware/linux/x86_microvm.py boots it
  (75 s on a Debug build) and the console -- timestamps, the login,
  `uname -a`, the arithmetic -- is QEMU's word for word
  (linux/expected/x86-microvm.{qemu,ladybug}.console); the first 20M
  instructions from reset match QEMU's trace (50M checked once; tests/firmware/x86/
  expected/x86-microvm.kernel.sha1, `x86-kernel` in the gate, 2 min);
  oracle_x86.py --linux traces it. Elsewhere: the engine no longer writes
  a chain link into a block its lookup freed (a flush or a dropped stale
  block: alternatives patching hit it); kernel_check.py takes x86's
  lines of varying width; the System can forward a raise of a line
  already high (`repeat_raises`, x86 only). Not done: the snapshot of a
  microvm session keeps the board's state in the core but fw_cfg's
  contents come from the image again; plugins' time ignores the core's
  wake skew (the RTC and the 16550 read time a few ns off after a wake --
  nothing at boot looks); the PIC's special mask and poll mode are
  ported but unexercised; NMI, SMI, INIT/SIPI are dropped; kvmcheck
  still delivers no interrupts. X86-7 inherits: the board's devices
  (PIC, PIT, IOAPIC, LAPIC) for the pc machine as they are; fw_cfg for
  SeaBIOS needs pc's items (etc/e820 with the BIOS ranges, the ACPI
  tables QEMU builds, bootorder, etc/smbios); the mc146818 plugin with
  pc's CMOS bytes; no port 0x61 (pc has the speaker and its PIT gate,
  microvm does not), no i8042, no PCI config space yet.

- **X86-7. SeaBIOS on the PC.** QEMU's `pc` board as far as SeaBIOS
  (`bios-256k.bin`, QEMU's own) needs to reach its boot prompt: the
  i440FX and PIIX3 PCI config space, the i8042, the CMOS, the DMA and
  ISA bridges as plugins, and the VGA text buffer as RAM. x86 firmware
  is mostly BIOS and UEFI; this is the one that can be checked against
  QEMU instruction for instruction. Acceptance: SeaBIOS's serial log
  and trace match QEMU's from reset to the boot prompt. OVMF (UEFI on
  q35) comes later, if this one goes well.
  **Design change (2026-11-23).** The board is pinned minimal:
  `-M pc-i440fx-11.1,acpi=off,hpet=off,smbus=off,smm=off,vmport=off,
  graphics=off -global apic-common.vapic=off -nodefaults -boot menu=on`
  -- no PIIX4 PM (so no ACPI tables to build: fw_cfg's are the e820,
  SMBIOS, boot-fail-wait, bootorder, bios-geometry and the fixed items),
  no kvmvapic option ROM, no VGA (with no graphics SeaBIOS's console is
  COM1, its sercon; the debug port is compiled out of the bios-256k.bin
  QEMU ships here, Arch's seabios 1.17.0-2, so the serial port is the
  log). Without a VGA, 0xa0000-0xbffff is QEMU's unassigned PCI space,
  not a text buffer. The chipset goes in the core (src/arch/x86/pc.zig,
  `"interrupt_controller": {"kind": "pc"}`) with the PIC/PIT/APICs: PCI
  configuration and PAM remap memory, port 0x61 reads the PIT's channel
  2, and the i8042 owns ports 0x60 and 0x64 around the speaker's 0x61 --
  none of which a plugin can (a peripheral is one port range). The DMA
  controllers are a plugin (plugins/i8257.lua); the CMOS is
  plugins/mc146818.lua with the pc's bytes.
  **Done (2026-11-23).** machines/x86-pc-seabios.json runs QEMU's
  bios-256k.bin (the image, a 256 KiB ROM at the top of 4 GiB) from the
  reset vector; oracle_x86.py --pc traces QEMU's board. pc.zig ports
  QEMU 11's pci_host.c (0xcf8/0xcfc, PIIX3's RCR at 0xcf9), pci.c's
  write and write-1-to-clear masks and BAR sizing for 00.0 i440FX, 01.0
  PIIX3 and 01.1 its IDE (reset values as QEMU's config space holds
  them, subsystem 1af4:1100), pam.c (thirteen segments plus SMRAM's
  D_OPEN window: each a RAM region whose bytes swap with a shadow
  region at 2^44 when a mode shows the PCI side -- the isa-bios, the
  ROM's top 128 KiB -- or RAM, read-only with writes dropped for mode 1
  and the PCI side), pcspk.c (port 0x61: channel 2's gate, which
  board.zig's PIT now takes, its output, the refresh toggle), port92.c,
  pckbd.c with extended state and ps2.c's keyboard and mouse, and IDE
  with no drives (every register 0). fw_cfg gains the pc's items (the
  e820 with AMD's HyperTransport hole for 40 physical bits, SMBIOS's
  anchor and tables as a dump of QEMU's fw_cfg shows them -- for 128
  MiB, the only size the pc takes --, numa, hpet, nographic and
  boot_menu). CPUID answers QEMU's TCG hypervisor leaves
  (0x40000000: "TCGTCGTCGTCG", max 0x40000001), which SeaBIOS reads 63
  instructions in; nothing else needed changing in the CPU. SeaBIOS
  prints its banner and "Press ESC for boot menu." (1.58M instructions),
  waits out the menu on the PIT's interrupt with HLT, tries the floppy
  and the disk (none) and prints "No bootable device." (5.84M): the
  console is QEMU's byte for byte (tests/firmware/x86/expected/
  x86-pc-seabios.console) and the first 10M instructions from reset
  match QEMU's trace (x86-pc-seabios.sha1; tests/firmware/x86/
  seabios_check.py, `x86-seabios` in the gate, about 70 s; skipped
  without QEMU's bios-256k.bin of the pinned SHA-256). A snapshot taken
  in the menu wait and restored runs on as the straight run does. Not
  done: the IDE's bus-master DMA (BAR4 is sized and programmed but maps
  nothing), PCI INTx routing (PIIX3's PIRQ registers are kept, nothing
  raises an INTx), the floppy controller (QEMU's is there but SeaBIOS
  leaves it alone with no drive in the CMOS; its ports read as nothing
  here), A20 off and a guest reset through ports 0x92/0xcf9 or the i8042
  (logged, not done), keyboard input from the host (ESC reaches SeaBIOS
  through the serial console), and option ROMs. OVMF on q35 next, if
  wanted.

**Order (revised 2026-11-22):** X86-1, X86-2, X86-3, then X86-5, then
X86-4, X86-6, X86-7. Handing a KVM snapshot to the interpreter was
the reason x86 is on the roadmap, and it needs only the integer ISA
and the system.

Not in scope: SSSE3 and later, AVX, XSAVE, AES-NI, SMM, VMX/SVM,
task switches, the I/O permission bitmap (IOPL alone decides),
segment-limit checks on data, and multiple CPUs. The KVM half stays as
it is.

### M15 — Structure (proposed 2026-11-22)

Refactors that the next architectures would otherwise pay for, one at
a time, between the milestones' phases. None of them changes behaviour:
the gate is the acceptance for each.

- **R1. One frontend interface.** src/session.zig switches over the
  core 69 times, and 31 of those name architectures one by one. Each
  arch module (src/arch/{arm/m,arm/a,arm/a64,mips,riscv}.zig) exports
  one `Frontend` declaration: its name, ELF machine and trace schema;
  `create(session, machine, image)`; its disassembler; its named status
  register; the snapfile layout; and its reset. `Core` becomes a union
  generated at comptime from a list of frontends. Every switch that
  only forwarded to the engine becomes `inline else`, and the rest call
  the frontend's declaration. Adding x86 is then one entry in the list
  and one module. Acceptance: no `.riscv =>`-style arm left in
  session.zig outside the frontend list, and the gate.

  **Done (2026-11-22).** Each frontend is a frontend.zig beside its
  cpu.zig, exported as the module's `Frontend`: `name`, `arch_names`,
  `Cpu`, `State`, `status_reg`/`status`, `claims(desc)`,
  `create(*Setup)`, `elfArch`, `loadAddr` (MIPS's KSEG mapping),
  `reset`, `traceFlags`, `saveCore` (the M profile's drops a
  plugin-error stop) and `listing`. `session.frontends` lists them,
  `Core` is a union generated from it with `@Union`, and all 38
  switches on it are `inline else`; the snapshot layout hash and schema
  come from `F.Cpu.Core` and `F.State`. `Setup` gives a frontend's
  create the image and device-tree loading (`loadImage`, `loadDtb`,
  `readBeside`, `dtbSize`) and `adopt`; the Malta PROM environment, the
  RISC-V reset ROM and the arm64 Image header moved into their
  frontends. `mCpu`/`aCpu` became `cpuOf(F)`; the fuzzer stays the M
  profile's (`emu.fuzz.Cpu`, compared at comptime). Left alone:
  `ladybug disas` in main.zig/cli.zig, whose `--arch` names are its own
  and which the x86 disassembler is changing, could later map to a
  frontend's listing. The gate on a Debug build against the previous
  commit's ReleaseFast reference: every check identical; arch's MIPS
  t_except differed from QEMU once and matched on the rerun with both
  builds (a QEMU-side flake under load); python (55 passed) ran on
  the rerun with LADYBUG_PYTHON set.
- **R2. One QEMU oracle.** The seven tests/firmware/oracle_*.py
  scripts each launch QEMU, stream its log through a FIFO, parse `-d
  cpu`, and handle --start-pc, --stream and --max-insns.
  tests/firmware/qemu_oracle.py takes all of that; each arch keeps a
  short module with its machine, CPU pin, state regex and line format.
  Acceptance: every oracle's output on the suites is unchanged, byte
  for byte.

  **Done (2026-11-23).** tests/firmware/qemu_oracle.py has the QEMU
  side: `run_until_done` (the UART poll, the done marker and its
  settle time, SIGTERM-then-SIGKILL or straight SIGKILL), `Stream`
  (QEMU's -D log through a FIFO, read as it comes, ending at the
  caller's limit, the timeout, QEMU's exit or a quiet log with the done
  marker seen), `states_of` (a whole log's dumps less the TBs that
  stopped before running), `regex_events`/`stream_regex_trace` (the
  same, streamed, for MIPS and RISC-V), `Tracer` (states before each
  instruction in, lines out: the start pc and its comment line,
  --max-insns, --stop-pc) and `write_trace`/`write_entry_trace` (the
  two file forms the oracles had). oracle_qemu.py (M profile),
  oracle_a32.py, oracle_a64.py, oracle_mips.py, oracle_riscv.py and
  oracle_x86.py keep their board, CPU pin, state regex, line format
  and CLI, and every name others import; run_arch.py's UART run uses
  `run_until_done` too. 1,900 lines of oracle became 1,497 plus 372
  shared. Cleanup: QEMU runs in its own process group with
  PR_SET_PDEATHSIG = SIGKILL (an oracle killed outright takes its QEMU
  along), and is SIGKILLed on every way out of `run_until_done` and
  `Stream` -- exceptions, KeyboardInterrupt, and SIGTERM/SIGHUP, which
  become SystemExit -- and the FIFO and the oracle's scratch directory
  go with it. Before, an oracle that died between starting QEMU and
  opening the FIFO's read end (oracle_riscv.py --stream on a raw Image
  without --start-pc: entry_of raised) left QEMU blocked in its open
  forever. Non-stream runs still log to a file in the scratch
  directory: QEMU running ahead of the reader is what their traces'
  ends (the instructions after the done marker) are made of.
  Verified: each oracle's output -- the trace's SHA-256, the UART's,
  stderr and the exit status -- for every test of every run_arch.py
  arch (QEMU, and Unicorn where run_arch uses it), the other modes
  (--from-reset, --start-pc, --stream, --census, --pc-mode next,
  UART-only, --print-cmd) and the kernels and BIOS 400k instructions
  in (Malta BE and LE, RISC-V 32 and 64 under OpenSBI, x86 microvm
  --linux, x86 --pc SeaBIOS), old scripts against new, 163 runs each,
  twice before and twice after (the second after merging
  emu/multiarch). 131-133 are identical byte for byte, every kernel
  and BIOS trace among them. The other 30-34 are the ones two runs of
  the old scripts disagree on too: A32/v7-A runs without -icount, whose
  traces end where QEMU was stopped after the done marker; the timer
  tests (t_irq, t_gic2, t_timer, Malta's t_timer); RISC-V t_csr and
  v7-A t_neon, whose UART is how far they got before the timeout; the
  MIPS census from reset; and Malta t_except's PIT (the same trace in
  5 of 6 runs old and new, one odd one each). For those, the traces
  were compared a thousand lines at a time over the length both runs
  have: old against new agrees exactly where old against old does
  (everywhere, or diverging at the same early point for the timer
  tests). run_arch.py --trace --ladybug (ReleaseFast) on all 13 arches:
  every test passes.
- **R3. A faster gate.** percommit.py runs about 25 checks one after
  another, for about an hour, with `reader` and `instr` taking ~500 s
  each. The checks become jobs on a pool (`-j`, default nproc/2), each
  writing to its own scratch directory, and the report keeps the
  current order. A `--quick` tier (trace, determinism, snapshot, the
  arch suites, the disassemblers, the unit tests) covers each commit,
  and the full run covers each milestone. Acceptance: the same verdicts
  as the serial run, with the full gate under 15 minutes on this
  machine.

  **Done (2026-11-22).** percommit.py runs its checks as jobs on a
  pool: `-j` (default nproc/2, capped at one per GB of MemAvailable),
  each job in its own scratch directory as cwd and `$TMPDIR`, a CPU
  weight for the checks that run their own threads, and a memory
  budget (`--mem`) that the few big ones (revcheck, arch-v7a,
  arch-riscv) count against. arch is one job per architecture, instr
  four, reader checks its runs three at a time; each still reports one
  line, in the old order. Before the pool, the arch suites are built
  and then the reference traces recorded. `--quick` is the per-commit
  tier (unit -- a new `zig build test` check -- trace, determinism,
  snapshot, the disassemblers, arch): 4 minutes. Verdicts: the full
  gate at `-j 1` (77 min) and three runs at `-j 12` agree line for
  line, all passing. The full run took 16-18 min at `-j 12` with
  other agents' builds holding the load at 18-24 on the 24 CPUs; its
  jobs add up to 4,630 s serially, so an idle machine is under 10.
  Races the pool exposed, fixed: tracecheck.py's v4t machine file at a
  fixed temp path (every check that lists the runs rewrote it);
  bench.py's workload builds, a_fastmem's demand pager and the hazard
  programs built in place with a shared common.o; run.py's work
  directory shared by run-c and run-lua, and its oracle cache and
  generated machine files written in place; pytest's cache in the
  tree; the capi test looking in /tmp, not `$TMPDIR`. And two QEMU
  oracles that a loaded host changes: a32/v7a's UART runs now use
  `-icount` (t_irq differed), and Malta's PIT, which runs from reset
  on host time whatever `-icount` says, can raise IP2 before
  t_except reads Cause -- run_arch.py reruns QEMU twice before a
  trace difference from ladybug counts. instr_check.py's observe
  step held two 6M-line traces in memory (9.6 GB); it streams them.
- **R4. engine.zig, split.** It is 2,641 lines. The block cache with
  its invalidation and SMC accounting (emu/tbcache.zig), and trace
  forming and chaining (emu/chain.zig), move out. The run loop stays.

  **Done (2026-11-23).** engine.zig is 2,042 lines (the toy-arch tests,
  ~520 of them, stay with it), tbcache.zig 501, chain.zig 317. The
  block types -- `Key`, `Tb`, `Opt`, `Epi`, `Deferred` -- never
  depended on the arch and are now plain types in tbcache.zig, with the
  jump cache's size and `jumpSlot`; `Link` is chain.zig's. The
  functions stay `Engine`'s methods, unchanged: each file has an
  `Ops(Self, Arch)` whose functions engine.zig aliases (`pub const
  flush = cache_ops.flush`), so every call site, `self.find(...)` and
  `self.freeTb(...)` alike, and the API other modules use are as they
  were; pub, so the three files can call one another's (`optimizeTb`
  and `needsExact`, which stay with the run loop, became pub for
  chain.zig). tbcache.zig: lookup and find (the direct-exit chain, the
  jump cache, the hash table), flush, eviction, the invalidation of
  written code with its per-page counts, remaps, rechecks and stale
  blocks, freeing. chain.zig: traceUsable, noteChain, joinTrace,
  chainStep, linkTo, and linkExit -- the run loop's linking of the exit
  it came through, moved as an inline fn. The epilogues (`settle`,
  `discharge`, `stopped`) and the optimisation tiers stay in engine.zig
  with the loop that drives them. The gate on a Debug build against
  a89366f's ReleaseFast reference: `--quick` and trace, trace-opt1,
  trace-defer, optcheck, jit, tracejoin, hazard, irqfz, snapshot,
  revcheck, fastmem, a-fastmem, riscv-kernel and x86-kernel all agree,
  but for MIPS t_except, which differed from QEMU at a different
  instruction on each loaded run (Cause.IP2, the Malta PIT on host time,
  as in R1) and matched four times out of four for both builds when the
  machine was idle. bench.py, base against split (ReleaseFast, 5-15
  interleaved runs; MIPS): loop 342/335 and 342/340 swapped, branchy
  198/200, irq-loop 86/90, smc 9.6/9.7, a-mmu 307/306, a64-loop
  273/282, a32-loop 309/310, a64-branchy 151/151, a32-branchy 134/132;
  400M instructions of the riscv32 Linux boot 6.13-6.38 s against
  6.13-6.22, of the x86 microvm one 17.9-18.3 s against 17.7-18.5.

Order: R1 now, before X86-2 wires x86 in; R3 next; R2 and R4 between
later phases.

### M16 — A GDB stub (proposed 2026-11-22)

`ladybug emu --gdb [HOST:]PORT` (and `gdb PORT` in the emu debugger)
serves GDB's remote serial protocol over TCP. With it, gdb, IDA,
Ghidra and Binary Ninja can attach to any architecture ladybug runs.
It is a front end to src/emu_debug.zig and has no execution model of
its own: breakpoints, watchpoints, stepping, snapshots and reverse
execution are the debugger's.

- Packets: `qSupported` (PacketSize, `qXfer:features:read+`,
  `ReverseStep+`, `ReverseContinue+`, `swbreak+`, `hwbreak+`,
  `vContSupported+`), `?`, `g/G/p/P`, `m/M/X`, `c/s`, `vCont` (`c`,
  `s`, `r` ranges), `Z0-Z4/z0-z4`, `bc/bs`, `qRcmd` (passed through to
  the emu REPL, so `monitor goto 1234` and `monitor snap save` work),
  `D`, `k`, and Ctrl-C (0x03) to stop a run. One thread, `qfThreadInfo`
  answers `m1`.
- **target.xml** for each frontend, using GDB's standard features so
  gdb's own register names and pretty-printers apply:
  `org.gnu.gdb.arm.m-profile` (and `.m-system`/`.secext` where the core
  has them), `org.gnu.gdb.arm.core` + `.vfp`/`.neon`,
  `org.gnu.gdb.aarch64.core` + `.fpu`, `org.gnu.gdb.mips.cpu` + `.cp0`,
  `org.gnu.gdb.riscv.cpu` + `.csr`, and `org.gnu.gdb.i386.core` and
  `.sse` (with `.64bit`). The register numbering maps to the state
  schema (emu/trace.zig's `schemaOf`) through one table per frontend,
  so it does not depend on the state's layout. That table is R1's
  frontend's.
- A software breakpoint never writes guest memory; it is the debugger's
  pc breakpoint, so code hashes, traces and snapshots don't see it.
  Hardware watchpoints are its watchpoints. A memory read goes through
  the MMU as the CPU's current privilege would (`m` on a virtual
  address), with a `monitor phys` switch.
- Acceptance: tests/firmware/gdbstub_check.py drives `gdb -nx -batch`
  against each arch's t_hello (Cortex-M, A32, A64, MIPS both endians,
  RISC-V, x86 once it runs): break at `main`, `info registers`, `x/4x`,
  `stepi`, `finish`, a watchpoint hit, `reverse-stepi` and
  `reverse-continue`, a `monitor` command. Every value is checked
  against the trace at the same instruction. It is a gate check.

**Done (2026-11-22).** src/gdbstub.zig is the server, over
src/gdbstub/packet.zig (framing, checksums, `}` escapes, run-length
decoding, hex; unit-tested) and src/gdbstub/regs.zig (the table types and
target.xml). Each frontend declares `gdb`: `arch`, `features` (registers
in GDB's names, each a state-schema register by name, resolved at compile
time, or a `special` the frontend reads and writes), optional `has`,
`bigEndian` and `watch_before`. The tables: M profile (m-profile, vfp on
an FPU, m-system, secext with the Security Extension), A32 (core, vfp
D16 or D32, neon), A64 (core, fpu), MIPS (cpu, cp0, and an FPU of zeros,
since GDB refuses a MIPS description without one), RISC-V (cpu, 20
M/S-mode CSRs at 65 + n, virtual `priv`), and x86-64 (core with the x87
registers as zeros, sse as zeros, segments), merged from emu/multiarch.
Packets: `qSupported` (PacketSize, qXfer:features:read+, swbreak+,
hwbreak+, ReverseStep+, ReverseContinue+, vContSupported+,
QStartNoAckMode+), `QStartNoAckMode`, `?`, `g/G/p/P`, `m/M/X`, `c/C/s/S`,
`vCont?`, `vCont` (c, C, s, S, `r` ranges), `vKill`, `Z0-Z4/z0-z4`,
`bc/bs`, `qRcmd`, `qXfer:features:read:target.xml`, `qfThreadInfo` (m1),
`qsThreadInfo`, `qC`, `qAttached`, `qSymbol`, `H`, `T`, `D`, `k`, Ctrl-C;
anything else gets the empty reply. Stop replies carry `swbreak`,
`watch`/`rwatch`/`awatch`, `replaylog:begin` at the start of the
timeline, T02 for Ctrl-C, W00 for a guest that halted. GDB's ARM,
AArch64, MIPS and RISC-V take a watchpoint as stopping before the access
and single-step over it themselves (`have_nonsteppable_watchpoint`: seen
in the packet log, gdb steps again after the report), so for those the
stub goes back the one instruction (the debugger's `seek`); going
backwards it stops after the access, which gdb steps back over. `c` runs
in 200,000-instruction slices with the socket polled between them; a
slice that ends on a breakpoint is that breakpoint. `monitor` lines go
through `debugger.execute`, which `replOn` now calls too; `monitor phys
on|off` and `monitor icount` are the stub's. `emu --gdb` waits for one
connection before the first instruction (127.0.0.1 without a host; port
0 is printed), and when gdb detaches the guest runs to its stop; `gdb
[HOST:]PORT` in the REPL serves from where the guest is and returns to
the REPL. tests/firmware/gdbstub_check.py (in percommit.py as `gdbstub`,
~10 s): gdb -nx -batch on M3, M4F (D registers checked), M33, A32 v5TE,
v7-A, A64, MIPS both endians, RISC-V and x86, each passing every step,
with every register gdb shows equal to the trace at `monitor icount`
(the next line's pc), and a raw-protocol client for Ctrl-C, X/m,
`monitor phys`, P/p and qXfer in pieces. Gaps: no `qXfer:memory-map`
(gdb's `load` to flash and IDA's segment list), `vFile`, non-stop mode,
`qXfer:threads`, conditional breakpoints evaluated in the stub, or
`qOffsets`; MMIO is not readable (`m` errs); x86 in 16/32-bit modes is
still described as 64-bit; A32/A64 CPSR writes change only the flags,
MIPS CP0 is read-only; a `monitor` command that moves the guest needs
`maint flush register-cache`; gdb's breakpoints outlive a dropped
connection in the REPL's debugger.

### M17 — Firmware images (proposed 2026-11-22)

Real dumps rarely arrive as ELF.

- **Formats**, detected by content (`--format` overrides): Intel HEX
  (with extended segment and linear addresses), Motorola S-records
  (S1/S2/S3, the S7-S9 entry), U-Boot legacy uImage (header CRCs
  checked, load and entry addresses taken, gzip and none compressions;
  lzma/lzo named and refused), FIT images (the FDT parser that
  RISC-V's device tree needed, extended to read `/images` and the
  default `/configurations` entry: kernel, fdt, ramdisk and their load
  addresses), and Android boot images (v0-v2 headers: kernel, ramdisk
  and second stage at their addresses). A raw binary keeps `--base`.
- **`--base auto`** for raw images: a base finder.
  - For Cortex-M, the vector table: the initial SP lands in a RAM
    region of the machine, and the reset and fault handlers are odd
    addresses in the image at a common base.
  - For everything else, pointers: every aligned word that, taken as
    an address under a candidate base, lands on a string start or on a
    function prologue the frontend's disassembler recognises. Bases are
    tried on 4 KiB steps across the machine's ROM and RAM, and the
    highest-scoring one wins, if it clearly beats the runner-up.
  - `ladybug inspect FILE [--machine M]` prints the detected format,
    the segments, the entry, and the base finder's top candidates with
    their scores.
- Acceptance: every test ELF in tests/firmware, converted by `objcopy -O
  ihex/srec/binary` (and a uImage/FIT written by a test helper, since
  mkimage is not installed), runs to the same trace as its ELF. The
  base finder recovers the base of every stripped raw test image and
  of the four Linux kernels, and it says "no clear base" on random data.

**Done (2026-11-22).** src/image_formats.zig reads the five containers
and `loader.parseOwnedWith` detects them by content, so `emu`, `fuzz`,
`disas` and the C API all take them. Intel HEX: records 00-05 (03 is
CS:IP, which GNU objcopy writes for an entry under 1 MiB). S-records:
S0-S3, S5-S9, the end record required. uImage: header and data CRC32s,
none or gzip, a multi-file image loads its first file, kernel_noload goes
to `--base`; lzma, lzo, bzip2, lz4 and zstd are named and refused, and an
`ih_arch` for another frontend is WrongMachine. FIT, through a new
src/fdt.zig (the device tree work had none to extend): the default (or
first) configuration's kernel, firmware, loadables, fdt and ramdisk at
their `load`s, an image without one left in place, inline or external
data (`data-offset`, `data-position`), and crc32/md5/sha1/sha256 hash nodes
checked. Android boot v0-v2: kernel (gunzipped when it is gzip), ramdisk,
second stage and v2's dtb, entry the kernel's; v3+ refused. std's flate
reads the gzip trailer but does not check it, so ladybug checks its CRC32
and size. Errors carry a line (hex, S-records) or a detail (the image,
the compression), and a fuzz test over all five parsers finds no panic or
leak. `emu --base ADDR|auto --entry ADDR --format F` (session.zig gained
three options and nothing else); `ladybug inspect FILE [--machine M]`.
The base finder (src/basefind.zig) is as designed, with three findings
from the test images: ARM `movw`/`movt` pairs had to count as pointers
(v7-M code builds addresses that way, not in literal pools), "the
instruction after a return and its padding" as a function start (a leaf
function has no prologue), and in the vector-table case the table's
constraint alone decides when it leaves one base. A winner needs a score
of 3, twice the runner-up's and 3 more. The arm64, RISC-V and ARM zImage
kernels are placed by their headers (as QEMU's `-kernel` does): they are
position-independent or hold no physical pointers, so pointers cannot
place them; the Malta vmlinux images stripped to raw are found by pointers
(0x80100000, score 31117 vs 2329 big-endian, 33174 vs 2716 little).
tests/firmware/formats_check.py (in percommit as `formats`, ~50 s): all
105 tracecheck runs (the real firmware at 300k instructions) as HEX,
S-records, raw at `--base`, raw at `--base auto`, uImage, gzip uImage, FIT
(gzip, external data, two hashes) and Android image, written by objcopy and
tests/firmware/mkimage.py: every one matches its ELF's trace, console and
stop, and `--base auto` finds every raw image's base (Cortex-M scores 5-83,
A32 4-22, MIPS 8-53, RISC-V 9-47; runner-ups 0-4); the five kernels; random
data on six machines; and a bad data CRC, a bad hex checksum and a truncated
S-record file refused with exit 3. A 504-image sweep of random, text-like
and sparse data on eight machines had no false base. Gaps: MicroPython's
ELF has no sections (firmware/tools/mkelf.py wrapped it from the release
.hex), so objcopy cannot convert it and the release .hex is checked against
it instead; FIT signatures are not verified (hashes are); the pointer
scorer reads 32-bit words except on A64.

### M18 — Input record and replay (proposed 2026-11-22)

A run is deterministic except for what comes from outside: console
input (the UART's receive side) and nothing else today. Fuzz input is
already its own file, and plugins have no host clock. Record and replay
make an interactive session reproducible: a shell session typed into
Linux can be replayed, traced, reverse-executed and diffed later.

- `--record-input FILE` logs each byte the guest consumes, and each
  `pending` answer that changed, with the instruction count at which
  it happened. `--replay-input FILE` answers the same questions from the
  log at the same counts, and the live console is not read. The log is a
  small binary file with a header naming the image and machine hashes,
  so a replay against the wrong run is refused.
- Snapshots (snapfile, the snap tree) record the log position, so a
  restore mid-replay resumes the input there. The debugger's reverse
  execution, which already replays from keyframes, uses the log instead
  of muting the console.
- Acceptance: a scripted session (`ls`, `cat /proc/cpuinfo`, `echo`)
  typed into the RISC-V and armv8 Linux boots through a pty, recorded,
  and replayed twice, gives identical console output and binary trace
  hashes all three times, and a snapshot taken mid-session and restored
  under replay finishes the same.

**Done (2026-11-22).** src/emu/input_log.zig. Console input that is
live, recorded or replayed gets a timeline: each query (`console_read`,
`console_pending`) is keyed by the clock the device sees (`icount`) and
its place among the queries at that clock, and the guest sees only the
bytes that had arrived by then. The log holds the arrivals rather than
every read and pending answer -- both follow from the arrivals and the
guest's own reads: header (magic `LBINPUT\0`, version, SHA-256 of the
machine file and image, the retired count the recording started at),
then `'A'` (clock, ord, bytes) and `'E'` (clock, ord) records, each with
a CRC-32. A truncated, corrupt or foreign log is refused saying why.
`--record-input` records the terminal by default. When the input closes
and the guest has read it all, it writes `'E'` and stops the run; a
replay stops at the same query, so both end on the same instruction.
Snapshots (snapfile ENGN, and so snap-tree nodes) record the log
position (bytes seen, their hash, the last query key). A restore under
replay is refused if the log does not match. A recording may start from
a snapshot taken before any input. Only a query at the latest key reads
the terminal, so the debugger's reverse execution replays input from
the timeline at the times it first came. The engine now takes a stop
that arrives while the core sleeps. A guest in WFI waiting for input
that may still come is exempt from the idle-wake limit. Before, a
firmware idling on a UART poll timer stopped with `wfi` after 2^20
wakes. tests/firmware/replay_check.py: `echo` (riscv/src/echo.c, WFI on
the 16550's receive interrupt, ~5 s, in percommit as `replay`), and
`riscv`/`armv8` Linux from a boot snapshot at the login prompt with
`ls /`, `cat /proc/cpuinfo` and `echo`, traced through a FIFO (0.55 GB
and 2 GB). Console, trace hash and state are identical over the
recording and two replays, and a mid-session snapshot finishes the
same. Nondeterminism the log does not cover: native plugins can read
host time themselves, and a Lua script can see table addresses
(`tostring`, `pairs` over table keys). The Lua stall watchdog's wall
clock only ends a runaway callback.

### M19 — Multiple cores (proposed 2026-11-22)

The threading decision (§6): **one thread, cores in turn**, because
determinism and every gate check depend on it. Each core is its own CPU
and engine over the shared address space. They take turns as QEMU's
round-robin TCG does under -icount: a core runs until its quantum of
instructions is spent or it sleeps (WFI/WFE/WAIT/HLT), then the next
one runs. The quantum is the machine file's, and it defaults to QEMU's
so that the oracle's interleaving can be matched.

- The address space notes which core made an access. A store
  invalidates the other cores' exclusive monitors and LR reservations
  on that granule, and code invalidation reaches every engine's cache.
- Per-core state goes into traces (a `cpu=` field when there are
  several) and into snapfiles and snapshot trees. The debugger and the
  GDB stub (M16) get threads, one per core.
- Interrupt controllers grow their per-core parts: GICv2/v3
  redistributors and SGIs, the CLINT's per-hart MSIP and mtimecmp, the
  PLIC's per-hart contexts, the MIPS GIC is out of scope. PSCI CPU_ON
  (ARM) and SBI HSM (RISC-V, through OpenSBI) start cores.
- Acceptance: the armsr armv8 kernel and the RISC-V Buildroot kernel
  boot to a shell with two CPUs, and `/proc/cpuinfo` lists both. Runs
  are deterministic, and snapshot, revcheck and the trace checks pass
  across cores. The console matches QEMU's (with `-smp 2` and the same
  quantum) as far as the interleaving allows. Where it doesn't, the
  first difference is explained in this section.

Phases (written 2026-11-23, when the work started):

- **SMP-1. Cores in turn.** A machine file's `"cpus": N` (default 1)
  gives the session N cores of its frontend -- each its own CPU and
  engine over the one address space -- and `run` schedules them as
  QEMU 11's round-robin TCG does under -icount
  (accel/tcg/tcg-accel-ops-rr.c, -icount.c): a round computes the
  instructions to the soonest virtual-clock deadline (the devices',
  the cores' timers, and rr's own 100 ms kick timer) and gives each
  core that divided by N (`icount_percpu_budget`); a core's turn ends
  when its budget, or the deadline, is reached or when it sleeps (WFI)
  or yields (WFE, YIELD: EXCP_YIELD in a non-parallel TB); a deadline
  ends the round; with every core asleep the clock warps to the next
  deadline (sleep=off). One machine clock: every core's instructions
  plus the warps, which is QEMU's icount. Switching cores switches the
  space's MMU and fast-path TLB to the running core, hands the code
  writes one engine took to every other engine, and clears an
  exclusive monitor whose granule another core changed (QEMU's
  store-exclusive compares the value, so a store of a different value
  is what fails it). With one core nothing of this runs: single-core
  behaviour and traces stay byte-identical.
- **SMP-2. RISC-V harts.** mhartid; the ACLINT's per-hart MSIP and
  mtimecmp; the PLIC's per-hart M and S contexts; every hart runs
  QEMU's reset ROM from 0x1000 (OpenSBI's lottery picks the boot hart
  and HSM starts the other with an IPI). machines/riscv-virt-linux-smp2
  .json and .dts/.dtb (riscv-virt-linux's with a second hart);
  tests/firmware/linux/riscv_virt.py --smp 2. Acceptance: the Buildroot
  kernel boots to a shell, /proc/cpuinfo lists both, the console as
  QEMU's -smp 2 under the same -icount.
- **SMP-3. ARM cores.** The GICv2's banked parts per CPU (SGIs and
  PPIs, their enables/priorities/pending, the CPU interface,
  GICD_SGIR, ITARGETSR routing of SPIs), MPIDR's affinity, PSCI
  CPU_ON/CPU_OFF/AFFINITY_INFO as QEMU's built-in PSCI answers them
  (secondaries start powered off), WFE and YIELD ending the turn.
  machines/virt-a57-linux-smp2.json with QEMU's -smp 2 tree; the armsr
  armv8 kernel to a shell with two CPUs.
- **SMP-4. Seeing several cores.** Text and binary traces get a
  `cpu=` field (only with several cores), snapfiles and snapshot trees
  carry every core and the scheduler's position, the debugger and the
  GDB stub have one thread per core; revcheck and the trace checks
  across cores.
- **SMP-5. RV64 and the gate.** The RISC-V work on RV64; gate entries
  fingerprinting the first instructions of each SMP boot across both
  cores (skipped without the images).

  **Done (2026-11-23).** SMP-1 to SMP-5, GICv3 redistributors aside.
  *The scheduler* (src/session.zig `Smp`, `runSmp`): QEMU 11.1.1's
  rr_cpu_thread_fn and icount_percpu_budget as read from its source --
  a round's budget is the instructions to the soonest deadline (device
  timers, the cores' own, rr's 100 ms kick timer; never host polls,
  which plugins now mark with `dev:host_poll(key)`) divided by the
  cores; a core with no time left fires the timers due, and the kick
  timer firing then is an exit request that skips the core's next turn;
  every core idle warps the clock to the next deadline and restarts the
  kick timer from there; a PSCI CPU_ON is queued work that ends the
  round as QEMU's cpu_work_list does. Two QEMU behaviours found by
  comparing per-core turn lists against `-d exec` traces: a timer armed
  that becomes the soonest deadline kicks the running core
  (qemu_timer_notify_cb: its turn ends after that instruction, via
  `AddressSpace.deadlineArmed`), and a turn starts afresh (interrupts
  first) even in the middle of a block. One clock: each engine's
  `sleep_offset` is set so its clock is the machine's for its turn.
  The address space switches its MMU and flushes the fast path per turn
  (`switchCore`); code writes one engine took reach the others
  (`peer_written`); an exclusive monitor whose 16-byte granule changed
  while its core was out is cleared (QEMU compares the value). With one
  core none of this runs. *RISC-V*: mhartid, the ACLINT's MSIP and
  mtimecmp per hart, the PLIC's sources on hart 0 and two contexts per
  hart (plic.zig `readHarts`), shared minstret/skew bookkeeping across
  harts (`onWarp`), every hart through QEMU's reset ROM. A bug found on
  the way, single-core too: a CSRRS/CSRRC of mip copied the PLIC's
  SEIP into the software bit, leaving SEIP stuck (an interrupt storm
  once the line dropped); SEIP's software bit now changes only when
  written. *ARM*: a GICv2 per CPU (`Gic.createBanked`) with the banked
  SGI/PPI state and CPU interface its own and the SPIs and GICD_CTLR
  shared (`share`), ITARGETSR routing, GICD_SGIR with the source CPU in
  GICC_IAR, SPENDSGIR/CPENDSGIR per source, TYPER's CPU count; MPIDR's
  Aff0; PSCI CPU_ON/AFFINITY_INFO/CPU_OFF as arm-powerctl.c (secondaries
  start powered off); WFE and YIELD end the turn (EXCP_YIELD, lifted
  only on a machine with several cores); TLBI's Inner Shareable forms
  reach every core's TLB (without that, module loading oopsed).
  *Seeing several cores*: ` cpu=N` on text trace lines and a `core`
  record in binary traces (`trace render` reproduces the text with
  them), an SMP section in snapfiles (every core and the scheduler; a
  snapshot at 40M restored to 60M equals the straight run's, byte for
  byte, on RV32), the debugger's `cpu [n]`, the GDB stub's threads
  (qfThreadInfo `m1,2`, Hg, the stopping core in T replies).
  *Boots*: machines/riscv-virt-linux-smp2.json, riscv64-virt-linux-smp2
  .json and virt-a57-linux-smp2.json (QEMU's -smp 2 tree; -icount
  shift=4); riscv_virt.py and armsr_armv8.py take `--smp 2`. All three
  reach a shell with `grep -c ^processor /proc/cpuinfo` = 2. RV32 and
  RV64: every console line QEMU's (tests/firmware/linux/expected/
  riscv*-smp2.*.console), timestamps aside. *First differences*:
  (1) RV32/RV64 timestamps move by 1 us from "ASID allocator" (RV32
  line 120; RV64 line 133) -- the start of the run interleaves
  differently: QEMU ends hart 0's first turn right after OpenSBI's
  first UART RBR read (instruction 905532) for no virtual-clock
  deadline ladybug can see, so hart 1 runs its reset ROM and its 416
  instructions of OpenSBI before Linux starts its clock; ladybug's hart
  0 runs on to its budget. Core 0's own pc stream is QEMU's over the
  first 5M instructions. QEMU's own start is not repeatable under
  `-d exec` (one traced run had hart 1 first). (2) From the per-CPU
  "Ratio of byte access time" probes on (RV32 0.082 s) the timestamps
  drift by milliseconds: those probes time each CPU against the other,
  and the interleaving decides them. (3) ARM: the same machine
  differences the single-core armsr boot has (no GICv2m frame: "Invalid
  MSI base SPI"; 28K of reserved memory from the tree's size), so its
  timestamps differ from the first; the console otherwise follows
  QEMU's to the shell. *Gate*: rv32-smp-kernel, rv64-smp-kernel and
  a64-smp-kernel fingerprint the first 20M lines of both cores' trace
  (ladybug's own, see above; skipped without the images).
  *Not done*: GICv3 redistributors for several CPUs (a GICv3 machine
  with "cpus" > 1 is refused), the A32 (ARMv7-A) and MIPS cores (one
  core each), the GICv2m MSI frame.

### M20 — More architectures (proposed 2026-11-22)

In this order, each a phase list of its own when it starts:

- **RV64.** RV64IMAC with Sv39/Sv48, on the same lifter made
  generic over XLEN (the `W` instructions, 64-bit CSRs; RV32's halves
  stay RV32's). The material is ready as RISC-V's was: QEMU's virt with
  an rv64 CPU pinned the same way, OpenSBI, and a Buildroot rv64 Linux
  from firmware/build_riscv64.sh. Acceptance: the RISC-V suite in
  RV64, then a boot to a shell whose console is QEMU's word for word.

  **RV64 phases (2026-11-22).** The hart is RV32's pin made 64-bit:
  `rv64,` and the same `...=off` list, plus `sv57=off`, so QEMU 11's
  virt has RV64IMAC, Zicsr, Zifencei, M/S/U, Sdtrig, and Sv39/Sv48
  (`mmu-type = "riscv,sv48"`); no F/D, so the Linux userland is
  soft-float lp64, as RV32's is ilp32. RV32 stays what it is: the core
  and the lifter become generic over XLEN at compile time (two
  instantiations, two frontends: `rv32imac` and `rv64imac`), so an RV32
  block, trace, state layout and snapshot are the bytes they were.
  - **RV64-1. The ISA in 64 bits.** lift.zig and cpu.zig generic over
    XLEN: i64 GPRs and pc; LD, SD, LWU; ADDIW/SLLIW/SRLIW/SRAIW and
    the OP-32 group (ADDW ... SRAW, MULW, DIVW, DIVUW, REMW, REMUW);
    six-bit shift amounts; 64-bit MULH/MULHSU/MULHU and division's
    special cases; LR.D, SC.D and the AMO .D forms; RV64's compressed
    set (C.LD, C.SD, C.LDSP, C.SDSP, C.ADDIW in place of C.JAL,
    C.ADDW/C.SUBW, six-bit C.SLLI/SRLI/SRAI). oracle_riscv.py `--xlen
    64` (qemu-system-riscv64, %016x lines); machines/riscv64-virt-bare.json;
    tests/firmware/riscv built a second time for rv64 (`make XLEN=64`,
    build/rv64/, expected/rv64/) with what is XLEN-wide in the sources
    made so, and a t_rv64 of the 64-bit-only instructions; run_arch.py
    `riscv64`; tools/riscv_fuzz_diff.py `--xlen 64` against unicorn's
    RISCV64. Acceptance: t_hello, t_alu, t_branch, t_ldst, t_muldiv,
    t_atomic, t_rvc and t_rv64 match QEMU's UART and full trace; RV32's
    suite unchanged; the fuzz differ agrees in every mode.
  - **RV64-2. The privileged architecture in 64 bits.** The CSRs at
    XLEN: misa's MXL 2, mstatus's UXL/SXL (and SD), sstatus's view, no
    `h` CSRs (mstatush, medelegh, menvcfgh, cycleh..., the counters'
    halves: illegal), pmpcfg0/2 only, mcause's interrupt bit 63, the
    64-bit tdata registers; the reset ROM's RV64 form (LD, and a 64-bit
    fw_dynamic_info). Acceptance: t_csr, t_trap, t_timer, t_pmp and
    t_plic in RV64 match QEMU's UART and full trace.
  - **RV64-3. Sv39 and Sv48.** satp's MODE 8 and 9 (others WARL-ignored
    as QEMU has them), the 3- and 4-level walk with 8-byte PTEs,
    gigapages and terapages, the canonical-address check, the reserved
    PTE bits (no Svnapot/Svpbmt: a fault), A/D as Sv32's, 16-bit ASIDs.
    Acceptance: t_sv39 (t_sv32's cases at Sv39, plus a gigapage, a
    non-canonical address and the reserved bits) and t_sv48 match QEMU.
  - **RV64-4. The disassembler.** disas.zig at XLEN 64 as capstone 5's
    riscv64 prints it, `ladybug disas --arch rv64imac`,
    tools/riscv_disas_diff.py `--xlen 64` on random words (and the
    RV64 kernel's vmlinux once RV64-5 has one). Acceptance: no line
    ladybug prints differs from capstone's.
  - **RV64-5. Linux.** firmware/build_riscv64.sh: Buildroot 2025.11.3
    (the RV32 build's release and download cache), its own GCC for an
    RV64IMAC lp64 musl/BusyBox userland, Linux 6.12.47 defconfig with
    the initramfs, OpenSBI 1.6 fw_dynamic, reproducible and pinned by
    SHA-256; machines/riscv64-virt-linux.json (+ .dts/.dtb: QEMU's own,
    less what RV32's drops), the kernel at the 2 MiB after OpenSBI as
    QEMU loads an RV64 one; tests/firmware/linux/riscv_virt.py `--xlen
    64`; a kernel_check fingerprint (riscv64-kernel in the gate,
    skipped without the image). Acceptance: the boot reaches the shell
    with its console QEMU's word for word under -icount, and the
    fingerprint of the first 20M instructions matches QEMU's trace.

  **Done (2026-11-22).**
  cpu.zig is `Hart(xlen)`, lift.zig `Lifter(xlen)`, frontend.zig
  `For(xlen)`: RV32 is the 32-bit instantiation, its suite still 13/13
  on QEMU's traces and its test binaries byte-for-byte what they were
  (the sources now build at either width: `ureg`, `reportr`, `INTR`,
  start.S's SR/LR). The RV64 suite -- the twelve shared tests, t_rv64,
  t_sv39, t_sv48 -- matches QEMU's UART and full trace (run_arch.py
  `riscv64`, in the gate as arch-riscv64); riscv_fuzz_diff.py `--xlen
  64` agrees with unicorn's RISCV64 in every mode; the disassembler
  matches capstone's RISCV64 on 400k random words (riscv64-disas in the
  gate). What QEMU showed: an RV64 hart's UXL takes 1 or 2 from a
  write to mstatus or sstatus and keeps its value for 0 or 3 (Linux's
  compat_mode_detect writes 1 -- "ELF compat mode supported" -- and
  ladybug keeps it, though its U-mode still runs RV64); every odd pmpcfg number is RV32's, not
  just 1 and 3; mhpmevent lacks VSINH/VUINH (bits 59-58), tdata3 keeps
  bits 63-50 and mcontext 13 bits; satp ignores a write whose MODE is
  not 0, 8 or 9 and keeps all 16 ASID bits; A, D or U in a pointer PTE
  is a page fault (checked for RV64 only -- RV32's t_sv32 has no such
  case, so whether QEMU's Sv32 does the same is open); a PPN past the
  physical address space is an access fault, not a page fault. capstone
  keeps RV32's rdcycleh/rdtimeh/rdinstreth names at XLEN 64. Linux:
  firmware/build_riscv64.sh (Buildroot 2025.11.3, its own GCC 15.2,
  musl/BusyBox lp64, Linux 6.12.47 defconfig without modules -- by
  BR2_LINUX_KERNEL_USE_ARCH_DEFAULT_CONFIG -- OpenSBI 1.6), its two
  outputs pinned (one build: the disk had no room for a second); the
  btrfs root's metadata filled with small files on the first try, so
  the script prunes the toolchain's trees once it is built and removes
  build/ at the end. machines/riscv64-virt-linux.json (+ .dts/.dtb: QEMU's
  rv64 tree less what RV32's drops), the kernel at the 2 MiB after
  OpenSBI, the RV64 reset ROM (LD, a 64-bit fw_dynamic_info), 64-bit
  ACLINT accesses. The boot (riscv_virt.py --xlen 64) reaches the shell
  in about 12 s, and its console -- OpenSBI's banner, the kernel's log
  with timestamps, the login, `uname -a`, the shell's arithmetic -- is
  QEMU's byte for byte (linux/expected/riscv64-virt.{qemu,ladybug}.console),
  once UXL took 1 as above. The kernel agrees with QEMU's trace for the
  20M instructions riscv64-kernel fingerprints; kernel_check now skips
  (2) when the fingerprint file is missing.
- **AArch64 EL2 and EL3.** SCR_EL3, SMC, the EL3 and EL2 system
  registers, HCR_EL2 with stage-2 translation, the EL2 timers and
  virtual GIC interface as far as Linux at EL2 (KVM off) needs. The
  target is the secure boot chain QEMU's `virt,secure=on` runs:
  TF-A BL1, BL2 and BL31, OP-TEE at S-EL1, and Linux, all built by
  Buildroot (firmware/build_tfa.sh). That is firmware people actually
  reverse-engineer. Acceptance: the chain boots to a shell, with
  OP-TEE's `xtest` smoke group passing; the A64 suites gain EL2/EL3
  tests that match QEMU.

  **EL2/EL3 phases (2026-11-22).** QEMU's oracle is `virt,secure=on,
  virtualization=on` with a Cortex-A57 (A53 for the suite, as the rest of
  it): a bare -kernel ELF there starts at EL3, secure; with only
  `virtualization=on` at EL2. ID_AA64PFR0 then says EL2 and EL3 (0x2222
  and 0x222). One physical address space: QEMU's secure-only regions
  (the secure flash, SRAM and UART) are ordinary memory here, which the
  normal world never touches in this chain. A machine without EL2/EL3
  is the core it was, byte for byte (PSCI over HVC, SMC UNDEFINED).
  - **EL3-1. EL3 and EL2 in the core.** PSTATE.EL 0-3 with SP_EL2 and
    SP_EL3; SCR_EL3.NS as the Security state; the EL2 and EL3 system
    registers (SCTLR, ACTLR, VBAR, ESR, FAR, ELR, SPSR, AFSR0/1, MAIR,
    AMAIR, TCR, TTBR0, TPIDR of each; SCR_EL3, CPTR_EL2/EL3, MDCR_EL2/
    EL3, HCR_EL2, HSTR_EL2, VPIDR/VMPIDR_EL2, RVBAR_EL3, the SPSR/ELR
    access rules at each EL); exceptions routed as the architecture
    says (the target EL from SCR_EL3.IRQ/FIQ/EA and RW, HCR_EL2.TGE/
    IMO/FMO/AMO, never below the current EL), SMC to EL3 (SCR.SMD), HVC
    to EL2 (SCR.HCE), ERET from any EL to any lower one with the illegal
    returns QEMU makes (PSTATE.IL); the MMU's EL2 and EL3 regimes
    (TTBR0_ELx, TCR_ELx's one range, no ASID) with the TLB and blocks
    flushed when the regime changes. Machine files: `"el3": true`,
    `"el2": true` (reset at the highest). Acceptance: new t_el3 (from
    reset at EL3: SMC and ERET round trips through S-EL1, NS EL1, EL2
    and EL0; routing of SVC/HVC/SMC/aborts; ESR/ELR/SPSR/FAR at each EL;
    the EL3 and EL2 MMUs) matches QEMU's trace; the a64 suite unchanged.
  - **EL3-2. HCR_EL2 and stage 2.** VTTBR_EL2/VTCR_EL2, the two-stage
    walk of the EL1&0 regime under HCR_EL2.VM (stage-2 faults to EL2 with
    HPFAR_EL2, IPA in the TLB key), the HCR_EL2 traps a hypervisor sets
    (TSC, TWI/TWE, TVM/TRVM, TID*, TACR...) with their EC 0x01/0x17/0x18
    syndromes, AT S12E1R/W and S1E2, TLBI ALLE2/VAE2/IPAS2E1/VMALLS12E1,
    virtual IRQ/FIQ/SError (HCR_EL2.VI/VF/VSE with IMO/FMO/AMO), VPIDR/
    VMPIDR as EL1 sees MIDR/MPIDR. Acceptance: new t_el2 (from reset at
    EL2 on `virt,virtualization=on`: stage-2 identity and remapped, its
    faults, the traps, virtual interrupts) matches QEMU's trace.
  - **EL3-3. Timers and the GIC for EL2/EL3.** CNTHCTL_EL2 (EL1's
    access to the physical counter and timer), CNTVOFF_EL2, the EL2
    physical timer (CNTHP_*, PPI 26) and the secure physical timer
    (CNTPS_*, PPI 29, EL3 or S-EL1 with SCR_EL3.ST); the GICv2's Security
    Extensions as QEMU has them for `secure=on` (IGROUPR secure-only,
    group 0 secure and signalled as FIQ by FIQEn, banked GICD_CTLR/
    GICC_CTLR, the non-secure view of priorities, AckCtl), and the
    virtualization extension's GICH/GICV frames as far as Linux at EL2
    with KVM off reads them. Acceptance: a t_el3 timer and GIC part (the
    secure timer as FIQ to EL3, the hyp timer at EL2, a non-secure IRQ
    at NS EL1 while group 0 stays secure) matches QEMU's UART, and its
    trace where the timer does not decide it.
  - **EL3-4. The chain's machine.** firmware/build_tfa.sh (Buildroot
    2025.11.3: TF-A v2.12 for `qemu`, OP-TEE 4.6.0 `vexpress-qemu_armv8a`,
    Linux 6.12.47 with optee-client and optee-test in its initramfs, the
    Bootlin aarch64 glibc toolchain); flash.bin (BL1 + the FIP at 0x40000)
    and the Image, preloaded at 0x60000000 (TF-A's PRELOADED_BL33_BASE,
    ARM_LINUX_KERNEL_AS_BL33: no U-Boot, no semihosting).
    machines/virt-a57-secure-linux.json: the secure flash, the secure
    SRAM, 1 GiB of DRAM, QEMU's device tree for that command line (seeds
    fixed) at 0x40000000, the Image as a preloaded blob, UART0 (normal
    world) and UART1 (the secure world's), the GICv2 with both
    extensions. Acceptance: BL1, BL2, BL31, OP-TEE and Linux boot to a
    shell, with both UARTs' output QEMU's.
  - **EL3-5. xtest and the gate.** tests/firmware/linux/tfa_virt.py
    drives the boot to the shell, starts tee-supplicant and runs xtest's
    smoke level, and compares the consoles with QEMU's (`-icount`); a
    kernel_check fingerprint of the chain's first instructions
    (`a64-secure` in the gate, skipped without the image). Acceptance:
    xtest's smoke group passes; the consoles match QEMU's where
    deterministic; the fingerprint matches QEMU's trace.

  **Done (2026-11-23).** EL3-1..EL3-5 as planned, every acceptance met.
  *Core* (a64/cpu.zig, mmu.zig; machine files' `"exception_levels"`):
  EL0-EL3 with SP_EL0..SP_EL3, SCR_EL3.NS, the EL2/EL3 system registers,
  routing by SCR_EL3/HCR_EL2 (QEMU's target table and its unmaskable
  "higher EL" rule), SMC/HVC/SVC targets and their UNDEFINED cases in
  QEMU's order (PSCI's SMC conduit for an EL2 machine), ERET's illegal
  returns with PSTATE.IL and the Illegal State exception (MODE_IL), CPTR
  FP traps, WFI traps, VPIDR/VMPIDR, the EL2 and EL3 stage 1 regimes (one
  range, one privilege) with translation flushed on a regime change,
  stage 2 (VTCR/VTTBR, concatenated start tables, S1PTW, HPFAR_EL2 and
  QEMU's data abort instruction syndrome), AT S1E2/S1E3/S12E1x, HCR_EL2
  VI/VF, CNTHP_* and CNTPS_* (PPIs 26, 29), the A53/A57 IMPLEMENTATION
  DEFINED and AArch32 ID registers QEMU has, SCTLR's MTE bits RES0,
  PAR_EL1's NS/SH as QEMU reports them, the A57's PMCR. The GICv2 has
  the Security Extensions on a core with EL3 (a/gic.zig: the GIC asks the
  core whether an access is Secure; IIDRs now QEMU 11.1.1's). A64 has
  exact time with a machine "timebase" (deadlines on their instruction,
  memory faults untimed), a counter read counts its own instruction as
  QEMU's icount does, and a faulting fetch has no trace line (as RISC-V
  and x86). *Tests*: new t_el3 (from reset at EL3 on
  virt,secure=on,virtualization=on: 55,662 instructions) and t_el2 (from
  EL2 on virt,virtualization=on, stage 2, traps, virtual interrupts:
  35,199) match QEMU's traces (run_arch.py, oracle_a64.py `--board`); the
  a64 suite is 15/15, the fuzz differs clean, both OpenWrt armv8 boots
  unchanged. *The chain*: firmware/build_tfa.sh (Buildroot 2025.11.3,
  Bootlin's aarch64 glibc toolchain -- five minutes, no GCC built -- TF-A
  v2.12 qemu, OP-TEE 4.6.0 vexpress-qemu_armv8a, Linux 6.12.47 small
  config without modules or KVM, optee-client/optee-test; the host's
  python3 signs the TAs and the host's CMake builds the client)
  gives flash.bin (BL1 + FIP at 0x40000) and the Image, preloaded at
  0x60000000 (PRELOADED_BL33_BASE, ARM_LINUX_KERNEL_AS_BL33: no U-Boot,
  no semihosting). machines/virt-a57-secure-linux.json (the a64
  frontend's `"bios"` boot: firmware at 0, Image at RAM + 512 MiB, the tree
  at RAM) with QEMU's device tree as it is in RAM at reset under -seed 1
  (`-dtb` with `-bios` stops QEMU 11.1.1 after BL31), uart.lua `"out":
  "log"` for the secure UART. tests/firmware/linux/tfa_virt.py boots
  QEMU or ladybug to the login and runs `xtest -l 0`: **142 cases, 39,195
  subtests, 0 failed on ladybug** (59 min; QEMU 9 min), BL1 -> BL2 -> BL31
  -> OP-TEE at S-EL1 -> Linux entered at EL2 ("CPU: All CPU(s) started at
  EL2"). The normal world's console, timestamps included, is QEMU's
  (-icount shift=4) byte for byte but for xtest's "read concurrency"
  statistics (linux/expected/tfa-virt.{qemu,ladybug}.console); the
  secure world's matches until xtest's timing-dependent lines. The whole
  boot to the login prompt, 121.5M instructions, agrees with QEMU's trace
  instruction for instruction (oracle_a64.py `--stream`, on
  qemu_oracle.Stream/Tracer after R2), and the gate's
  `a64-secure-kernel` checks the first 20M by fingerprint. What the trace
  found, beyond the above: QEMU's PMCR IDCODE, ID_DFR0, GICC_IIDR, the
  counter's +1, an IRQ three instructions late (exact time), the user
  page fault on ERET (the fetch-fault line), and an engine bug -- a
  machine-code direct link ran past a deadline inside the next block
  (chain.zig now refuses the link with exact time). Not done: Secure
  EL2, AArch32 at any EL, GICv3 with two Security states, the GICv2's
  virtual interface (GICH/GICV: Linux without KVM does not touch it),
  HCR_EL2's TVM/TRVM/TID traps (EC 0x18 needs the register number the
  helpers are not given), separate Secure/Non-secure physical spaces.
- **Xtensa.** A core lifter parameterised by an Xtensa core
  configuration, as QEMU's are: windowed registers (ENTRY, RETW, the
  window overflow and underflow exceptions), loops (LBEG/LEND), the
  special registers, interrupts by level, the MMU of dc233c. The
  configurations are dc233c (MMU; QEMU's lx60 board runs Linux on it,
  and Buildroot's qemu_xtensa_lx60_defconfig builds that Linux and
  the toolchain, since clang has no Xtensa backend) and lx106 (the
  ESP8266's core: no windows, no MMU), both in QEMU as the oracle.
  Acceptance: an Xtensa suite in both configurations matching QEMU,
  then lx60 Linux to a shell. The ESP32's LX6 and its SoC need
  Espressif's QEMU fork as the oracle. That is a decision for then,
  not now.

  **Xtensa phases (2026-11-23).** What is here: QEMU 11.1's
  qemu-system-xtensa (little-endian) with `-cpu dc233c` and `lx106`
  among eight cores, and the lx60, lx60-nommu, ... and `sim` boards; no
  Xtensa toolchain (Buildroot builds one); capstone 5.0.7, which has no
  Xtensa (it arrived in capstone 6), so the disassembler's reference is
  the Buildroot toolchain's objdump; no unicorn Xtensa, so no fuzz
  differ against unicorn -- QEMU's trace is the only oracle. The core
  configuration is a comptime value (`Config`, from QEMU's
  core-<name>/core-isa.h: the options, NAREG, the interrupts with their
  levels and types, the timers, the vectors, the MMU kind) and the CPU
  and lifter are generic over it, as RISC-V's are over XLEN: dc233c and
  lx106 are two instantiations and two frontends. The register window is
  QEMU's: a0-a15 are IR globals, the physical file is copied in and out
  when WINDOWBASE moves; a block key carries what QEMU's TB flags do
  (ring, EXCM, the free window frames, CALLINC, the loop end in this
  block's page, ...), so ENTRY's and an access past the window's
  overflow checks are QEMU's.
  - **XT-1. Toolchain and oracle.** firmware/build_xtensa.sh
    (Buildroot 2025.11.3's qemu_xtensa_lx60_defconfig made reproducible:
    the dc233c overlay's GCC and binutils, uClibc-ng BusyBox, Linux
    6.12.47 with the board's config); tests/firmware/xtensa/ built with
    it (`make CORE=dc233c|lx106`, assembler and C, no libc) on the
    output contract of the other suites; dc233c's on `-M lx60` (the
    16550 at 0xfd050020, entered after the board's -kernel boot stub),
    lx106's on `-M sim -semihosting` (SYS_write and SYS_exit by
    SIMCALL, the ESP8266's IRAM/DRAM); tests/firmware/oracle_xtensa.py
    on qemu_oracle.py (`pc a0-a15 sar lbeg lend lcount windowbase
    windowstart ps`, %08x); run_arch.py `xtensa` and `xtensa-lx106`.
    Acceptance: t_hello's UART and a trace from QEMU in both.
  - **XT-2. The core ISA.** src/arch/xtensa/ (config.zig, cpu.zig,
    lift.zig, frontend.zig): the 24-bit and density 16-bit formats,
    ALU, shifts through SAR, branches (the B4CONST/B4CONSTU tables),
    loads and stores with the unaligned exception, L32R with LITBASE,
    MUL16/MULL/MULUH/MULSH, DIV32 (QUOS ... with the divide-by-zero
    exception), NSA/NSAU, MIN/MAX, SEXT, CLAMPS, ABS, ADDX/SUBX, MAC16
    (dc233c), S32C1I with ATOMCTL/SCOMPARE1, L32AI/S32RI, MEMW/EXTW,
    the special registers by RSR/WSR/XSR as each config has them, SIMCALL
    semihosting. machines/xtensa-lx60-bare.json, xtensa-sim-lx106.json.
    Acceptance: t_hello, t_alu, t_branch, t_ldst, t_muldiv (and t_mac16
    on dc233c) match QEMU's UART and full trace in both configurations.
  - **XT-3. Windows and loops.** CALL4/8/12, CALLX4/8/12, ENTRY,
    RETW(.N), MOVSP, ROTW, L32E/S32E, RFWO/RFWU, WINDOWBASE/WINDOWSTART,
    the overflow and underflow exceptions (QEMU's window_check, ENTRY's
    and RETW's own), alloca; LOOP/LOOPNEZ/LOOPGTZ with LBEG/LEND/LCOUNT,
    a loop back-edge at LEND as QEMU's translator makes it. Acceptance:
    t_window (recursion deep enough to spill and fill through the
    handlers, MOVSP's alloca exception, ROTW) and t_loop match QEMU's
    trace on dc233c; t_loop's illegal-instruction case on lx106.
  - **XT-4. Exceptions, interrupts, timers.** XEA2: EXCCAUSE, EPC1,
    DEPC and the double exception, EXCSAVEn, EXCVADDR, VECBASE, the user
    and kernel vectors by PS.UM, PS.EXCM/INTLEVEL/RING, RSIL, RFE/RFDE/
    RFI n, WAITI, SYSCALL, ILL, BREAK (debug: a stop, as QEMU without a
    debugger), privileged-instruction and coprocessor-disabled
    exceptions; INTERRUPT/INTSET/INTCLEAR/INTENABLE, interrupts by level
    with EPCn/EPSn and EXCM_LEVEL, edge and level external lines, the
    software interrupts; CCOUNT and CCOMPAREn under -icount as QEMU
    counts them. Acceptance: t_except, t_irq and t_timer match QEMU's
    trace in both configurations.
  - **XT-5. The dc233c MMU.** The ITLB and DTLB as QEMU's mmu_helper.c
    keeps them (autorefill ways 0-3, ways 4-6 with ITLBCFG/DTLBCFG, the
    spanning way 6 out of reset), RASID and rings, PTEVADDR and the
    autorefill walk, IxTLB/PxTLB/RxTLB/WxTLB and their faults
    (miss, multi-hit, privilege, prohibited), the cache instructions as
    nops; lx106's region protection is its own (8 regions). Acceptance:
    t_mmu (both TLBs, a refill from a page table, the faults with
    EXCVADDR, a user ring page, an ASID change, a remapped code page)
    matches QEMU's trace on dc233c.
  - **XT-6. A disassembler.** src/arch/xtensa/disas.zig as binutils'
    objdump prints the instructions each config has, `ladybug disas
    --arch xtensa-dc233c|xtensa-lx106`, tools/xtensa_disas_diff.py on
    random words and on the kernel's vmlinux. Acceptance: no line
    ladybug prints differs from objdump's.
  - **XT-7. lx60 Linux.** machines/xtensa-lx60-linux.json (64 MiB at
    0, the 16550 with console input, the FPGA registers, no ethernet:
    QEMU runs with `-nic none`), the board's boot stub and boot
    parameter tags in a2; tests/firmware/linux/xtensa_lx60.py on
    riscv_virt.py's pattern under -icount; a kernel_check fingerprint
    (xtensa-kernel in the gate, skipped without the image). Acceptance:
    the boot reaches the shell with its console QEMU's word for word,
    and the fingerprint of the first 20M instructions matches QEMU's
    trace.

  **Done (2026-11-23).** XT-1 to XT-7 as listed. src/arch/xtensa/:
  config.zig (dc233c and lx106 from QEMU's core-isa.h), decode.zig (the
  decoder the lifter and the disassembler share), lift.zig, cpu.zig,
  mmu.zig, disas.zig, frontend.zig -- `Core(cfg)`/`Lifter(cfg)`, two
  frontends (`xtensa_dc233c`, `xtensa_lx106`; machines say `"arch":
  "xtensa"` and `"cpu"`). The suite (tests/firmware/xtensa: t_hello,
  t_alu, t_branch, t_ldst, t_muldiv, t_except, t_irq, t_timer in both
  configurations; t_window, t_loop, t_mmu on dc233c; MAC16 in t_muldiv)
  matches QEMU's UART and full trace: 11/11 (run_arch.py `xtensa`) and
  8/8 (`xtensa-lx106`), under -icount shift=7. The disassembler agrees
  with the toolchain's objdump on random words for both cores and on all
  880,859 instructions of the kernel's vmlinux. The lx60 Linux
  (firmware/build_xtensa.sh) boots to the shell in about 150 s, its
  console QEMU's byte for byte (linux/expected/xtensa-lx60.*.console),
  and its first 20M instructions agree with QEMU's trace (xtensa-kernel,
  by fingerprint, in the gate).
  What QEMU showed, and ladybug now does: QEMU 11's lx60 writes its
  -kernel boot stub at physical 0 (the core's pc before reset), not at
  the reset vector, so the tests' and the kernel's entry is their own
  reset vector, and the stub sits in low RAM in sight of the guest; the
  board writes its tags (first, memory, an empty command line, last)
  and starts the core with a2 at them. Every exception a helper raises
  (window overflow/underflow, ILL, SYSCALL, alloca, divide by zero, the
  debug exception) takes its instruction's time -- QEMU's cpu_loop_exit
  rewinds icount only for memory faults; a CCOMPARE or CCOUNT write sets
  QEMU's yield flag, and under -icount the next TB raises EXCP_YIELD
  having counted its instruction, so one instruction's time passes with
  none run (oracle_xtensa.py drops that TB's log by the flag); RET, RETW
  and their .N forms ignore the s field; MAC16's unused fields must be
  zero; the read-only and write-only special registers exist only in the
  forms the ISA lists (wsr.176, no xsr.interrupt). Engine-facing: what
  changes the block key (the window, PS, the loop registers, LITBASE,
  RASID, CPENABLE: QEMU's EXIT_TB_M1) leaves its block unchained, else a
  joined trace ran on into a block keyed for the old window; any TLB
  entry change flushes the fast path and rechecks blocks (QEMU flushes
  the pages). Shared code touched: loader.zig (ElfArch.xtensa, EM 94),
  image_formats.zig (its switch), session.zig and root.zig (the
  frontends), cli.zig/main.zig (`ladybug disas --arch xtensa-dc233c|
  xtensa-lx106`), plugins/ns16550.lua (`regshift`), new
  plugins/xtfpga_io.lua. Not done: capstone 6 as a second disassembler
  reference; no unicorn Xtensa for a fuzz differ; lx106's BREAK/debug
  and the NMI are exercised only through QEMU-equal traces of the
  tests, not by an external source; the ICOUNT single-step registers
  are stored, not acted on.
- **ESP32-C3.** RV32IMC with Espressif's interrupt matrix, SYSTIMER,
  UART and the boot ROM's calls, enough for ESP-IDF's `hello_world`,
  with Espressif's QEMU fork as the oracle (the same decision as the
  ESP32's).

  **ESP32-C3 phases (2026-11-23).** The oracle is Espressif's QEMU fork
  (github.com/espressif/qemu, release esp-develop-9.2.2-20261109, built
  from its source tarball for riscv32-softmmu only) running `-M esp32c3`
  as ESP-IDF's `idf.py qemu` does -- the 4 MiB flash image on the SPI
  flash, the eFuse image with chip revision 0.3, the timer groups'
  watchdogs off -- with `-nic none` and `-icount shift=3,sleep=off`. The
  fork boots its own image of the chip's mask ROM (pc-bios/esp32c3-rom.bin,
  which is the code of esp32c3_rev3_rom.elf from Espressif's esp-rom-elfs,
  Apache-2.0, so redistributable; the script takes it from the fork's
  install and the ELF from ESP-IDF's tool download, for symbols). The
  image is ESP-IDF v5.5.6's hello_world for the esp32c3, built with its
  riscv32-esp-elf GCC 14.2 (esp-14.2.0_20260121). The core is the RV32
  hart with a third model, `esp32c3`, as the fork's `EspRISCVCPU` makes
  QEMU's rv32: RV32IMC (no A, no S or U), M-mode only, the mstatus WARL
  mask, Espressif's CSRs, mcycle as its cycle counter, and 31 interrupt
  lines fed by the interrupt matrix in place of MEIP. The SoC around it
  follows the fork's hw/riscv/esp32c3.c: the matrix in the core (as the
  PLIC is), the rest as Lua plugins (plugins/esp32c3_*.lua), each the
  fork's model of that block reduced to what its read and write callbacks
  do.
  - **C3-1. Material and oracle.** firmware/build_esp32c3.sh (QEMU fork,
    ESP-IDF v5.5.6 with only the submodules hello_world needs, its
    toolchain and ROM ELFs from tools.json, hello_world's flash image
    and the eFuse image; pinned by tag, commit and SHA-256);
    tests/firmware/oracle_esp32c3.py on qemu_oracle.py (the fork's
    command line, `pc x1-x31` lines from reset, streamed). Acceptance:
    two runs of the fork give the same console and the same trace.
  - **C3-2. The core.** cpu.zig's `esp32c3` model: misa I M C, no A
    (an AMO is illegal), no S or U (their CSRs illegal, MRET to M), the
    fork's mstatus WARL mask (MIE, MPIE, MPP, TW), the CSRs esp_cpu.c
    adds (user trap CSRs reading 0, 0x7a0-0x7a5, mtvt, the performance
    counters 0x7e0-0x7e2 and 0x800-0x802, the GPIO CSRs 0x803-0x805, ...),
    mcycle/cycle as esp_cpu_get_cycles counts virtual time at the CPU
    clock, and interrupts as esp_cpu_exec_interrupt takes them (the
    lowest asserted of lines 1-31 while MEIE and MIE allow; mcause the
    line; vectored by it). Acceptance: the RV32 and RV64 suites unchanged;
    the ROM's first instructions match the fork's trace.
  - **C3-3. The SoC.** machines/esp32c3.json: IROM and its DROM alias,
    SRAM1 as IRAM with DRAM aliasing it, RTC fast memory, the cache
    windows (dcache at 0x3c000000, icache aliasing it, read-only), the
    flash image itself in a region of its own the flash and the cache
    models read; the interrupt matrix in the core
    (`"interrupt_controller": {"kind": "esp32c3"}`); the I/O space's
    catch-all reading 0 but for SYSCON's "QEMU" word; the ROM loaded from
    the machine's `"bios"` and entered at 0x40000000. Acceptance: the ROM
    prints its banner as the fork's does.
  - **C3-4. The boot's peripherals.** As Lua plugins: UART0/1, the eFuse
    controller (the image's blocks), RTC_CNTL (reset reasons, software
    reset), SYSTEM and the clock (the CPU frequency the cycle counter
    follows), GPIO (the strap), SPI1 and the flash chip (the fork's
    m25p80 gd25q32: JEDEC ID, reads, status), EXTMEM (the cache MMU:
    a page mapped is copied in, an invalid one is 0xdeadbeef), SHA (the
    bootloader's image hash), the timer groups (watchdogs off), SYSTIMER
    (counters, alarms: FreeRTOS's tick), USB-serial-JTAG, and the other
    blocks hello_world touches as far as the fork answers them.
    Acceptance: hello_world's console is the fork's byte for byte, from
    the ROM banner through the countdown, "Restarting now." and the
    second boot's ROM banner.
  - **C3-5. Trace and gate.** tests/firmware/linux/esp32c3_hello.py (the
    console check, skipped without the images) and a kernel_check
    fingerprint of the trace from reset (esp32c3-hello in the gate,
    skipped without the images); docs/machine-file.md's ESP32-C3
    section. Acceptance: the fingerprinted prefix matches the fork's
    trace; where the fork cannot be followed exactly under -icount, the
    first difference documented and what was matched instead.

  **Done (2026-11-23).** C3-1 to C3-5 as listed. firmware/build_esp32c3.sh
  builds the fork (esp-develop-9.2.2-20261109, its source tarball less
  roms/, riscv32-softmmu only; the build tree deleted once installed),
  clones ESP-IDF v5.5.6 (880a203a) shallow with five submodules (tlsf,
  esp-mqtt, CMock, mbedtls, micro-ecc: what a minimal hello_world's CMake
  reads), installs only riscv32-esp-elf and esp-rom-elfs from its
  tools.json and its Python environment, and builds hello_world into a
  4 MiB flash image (CONFIG_APP_REPRODUCIBLE_BUILD: two builds give the same
  bytes, pinned by SHA-256; its build tree deleted)
  with idf.py qemu's eFuse image beside it. ladybug: src/arch/riscv/
  esp32c3.zig (the interrupt matrix, RTC_CNTL, the CSRs and the cycle
  counter) under cpu.zig's `esp32c3` model, machines/esp32c3.json, and
  plugins/esp32c3.lua (UART, SYSTEM, GPIO, SPI1 with m25p80's gd25q32,
  EXTMEM's MMU, SHA, eFuse, SYSTIMER, TIMG, and the I/O catch-all).
  hello_world's console is the fork's byte for byte for two whole boots --
  ROM banner, bootloader, app log with its timestamps, the countdown, the
  software reset and the second boot (linux/esp32c3_hello.py,
  esp32c3-hello in the gate, 4 s) -- and the trace from the reset vector
  agrees with the fork's for 60M instructions, about seventeen boots
  (esp32c3-kernel: the fingerprint's first 20M in the gate, 3 min on a
  Debug build). Two runs of the fork give the same trace (20M compared by
  fingerprint) once its random number is fixed (below).
  What the fork showed, and ladybug now does: its EspRISCVCPU sets misa to
  I M C, but QEMU 9.2's property defaults win -- misa reads 0x401411ad
  (A C D F H I M S U), so the hart has S and U (MRET leaves MPP U), A, and
  the H CSRs, while the mstatus WARL mask (MIE, MPIE, MPP, TW) keeps FS
  off; mie takes 0xfffffeee and the matrix's reset writes it 0xeee; `time`
  is illegal (no ACLINT); MRET out of M-mode with PMP on and no entry set
  is an instruction access fault (helper_mret). The cycle counter
  (0x7e2, mcycle, cycle; 0x802 its own) converts virtual time at 6.25 ns a
  cycle between reads, carrying the remainder, and its first read only notes
  the time -- so a CSRRW to x0, which QEMU does not read, must not read it
  here either. A system reset keeps the GPRs, mtvec, mepc and the rest (QEMU's
  riscv_cpu_reset_hold clears little), unlocks and turns off PMP's first n
  entries, n the number that were on, and RTC_CNTL keeps its reason and
  scratch registers. Under -icount with sleep=off the reset stops the CPU,
  and a stopped CPU's clock jumps to the next timer's deadline; the reset
  then deletes that timer before it fires. The core sleeps to the soonest
  device deadline before resetting, and SYSTIMER undoes the comparator tick
  that sleep ran (it matters: a disabled counter's base moves only on such
  updates, and the app's first reprogramming adds the time since). Device
  quirks kept: SPI's txrx stores a received byte by the value of the byte
  sent, not its index; the UART reads MEM_CONF at the ESP32's offset (the
  C3's reads RX status); the systimer brings a counter up to date even when
  it is disabled; an eFuse command takes 100 us of virtual time.
  The first difference that needed the oracle changed: SYSCON_RND_DATA_REG
  is the host's rand() seeded with the time of day (621k instructions in,
  the bootloader's bootloader_fill_random), so no two runs agree; the
  oracle preloads tests/firmware/esp32c3_rand.c, a rand() of a fixed
  sequence, which the `io` model computes too -- the console is the same
  either way. Shared code touched: cpu.zig (the model flag and its branches:
  CSRs, mstatus mask, mie, MRET's PMP rule, the reset, the matrix and
  RTC_CNTL as core MMIO, the reset-waits-for-a-deadline in beforeBlock; the
  Core snapshot gains the ESP state, so RV32/RV64 snapshot layouts change),
  frontend.zig (the ROM as "bios" at the reset vector), riscv.zig; the RV32
  and RV64 suites are unchanged (13/13, 15/15 on QEMU's traces). Not
  modelled: the watchdogs' timers (the fork's wdt_disable leaves them
  firing to no effect, so a reset's clock jump in QEMU could land on one
  first), UART receive, GDMA and the AES/RSA/HMAC/DS/XTS-AES/TWAI/USB-JTAG
  blocks (they read 0, as the catch-all does -- right for USB-JTAG,
  whose model is empty, not for the rest), SHA's DMA and SHA-512 family,
  BLOCK0's per-bit eFuse write protection, and the cycle counter's
  run-the-timers yield (it changes nothing under -icount).

### M21 — Leftovers (proposed 2026-11-22)

- The MIPS Malta timer interrupt taken one instruction early around the
  600Mth instruction (MIPS-5).
- arm64 runs at about a third of A32's speed per instruction. Profile
  bench.py's A64 runs, look at the flags lifting and the system
  register helpers first, then the JIT's coverage of what A64 lifts to.
- ARMv8.2 half-precision arithmetic.

**Done (2026-11-22).** All three, verified against QEMU:
1. *The Malta timer interrupt.* The cause was not time: Count, read by
   the kernel ~290k times to that point, agreed with QEMU's at every read
   (a TCG plugin noting each MFC0 Count's instruction count, and QEMU's
   `-d cpu -dfilter` of the block after each one for the value -- MIPS
   plugins get no registers). It was order. At instruction 627.5M the
   timer falls due exactly at the boundary after a JALR whose target page
   is not in the TLB. QEMU looks the next block up from inside the one
   that jumps there (`lookup_and_goto_ptr`, for a jump to a register or
   to another page), before its loop looks at interrupts or an expired
   icount budget, so the fetch's TLB refill is taken first and the
   interrupt waits for the handler's ERET; ladybug took the interrupt
   first. Now `beforeBlock` leaves a pending interrupt for later when the
   pc's fetch would fault, except right after an ERET (which returns to
   QEMU's loop) or in a delay slot. With it the exception and interrupt
   sequence (tools/qemu_plugins/discon.c) agrees with QEMU's through
   6.7G instructions, the console with no input through 2095 s of guest
   time (the first difference used to be at 374 s), and malta.py's
   transcripts, both byte orders, are QEMU's line for line, timestamps
   included, up to the shell prompt -- after which they depend on when
   the Enter was typed (re-recorded in linux/expected/).
2. *arm64 speed.* There was no perf here (and no ptrace), so
   `LADYBUG_HOSTPROF=FILE` samples the RIP on SIGPROF (src/hostprof.zig;
   tools/hostprof.py symbolizes it). Measured first, the premise did not
   hold: bench.py's new a64-loop/a32-loop and a64-branchy/a32-branchy (the
   same C, built for each, the data a page away from the code: on the
   tests' own link script every store retranslated the loop's page) run
   A64 at A32's speed or better (294 against 327 MIPS on loop, 159
   against 143 on branchy). The boots differ by workload, not
   instruction set (armv8 to the prompt in 9.6 s, armv7 in 24 s). What
   the armv8 boot spends its time on is the engine: block boundaries
   (5.5 A64 instructions a block), the full cache flushes, the
   translations after them. Done: `lookup_and_goto_ptr` chains in machine
   code through the jump cache as `goto_tb` does (61% of the loop's
   block exits were computed: returns and indirect calls); a direct
   link carries what `chainStep` checks of its target; a full block
   cache drops the blocks not current before it drops everything
   (translations 1.15M -> 0.89M in 3G instructions); and the ops A64
   lifts to that fell back to the interpreter -- ext32s/ext32u, bswap64,
   the divisions, LDXR/STXR's exclusive pair -- have compact steps,
   ext32s/ext32u/bswap64 inline machine code. armsr armv8 to "Please
   press Enter": 9.62 s -> 8.75 s (three alternating runs each); to
   `Run /init` 2.31 -> 2.13 s. The tight loops are within 2-3% either
   way. A run with --max-insns takes `insn_start`'s slow step in machine
   code (the budget), which skews any bench with a fixed count.
3. *Half precision.* Not implemented: the modelled cores, and the
   oracle's, are the Cortex-A53/A57, ARMv8.0, whose ID_AA64PFR0.FP and
   AdvSIMD (0) say no FEAT_FP16; a core that has it (an A55, an A76)
   advertises LSE, RDM, dot product and more besides, which would have to
   come first. arch/a64's new t_fp16 holds the absence to QEMU's
   cortex-a53 -- every FP16 encoding UNDEFINED, ARMv8.0's FCVT to and
   from half working -- and found a difference: with CPACR_EL1.FPEN
   trapping, ladybug trapped (EC 7) encodings the architecture leaves
   unallocated, which QEMU decodes first and makes UNDEFINED (EC 0). The
   lifter now asks, by lifting the instruction alone into a scratch
   block. (unicorn's A53 has no FP16 for the fuzz diff to compare.)

**Order of all of the above (2026-11-22):** M15 R1 while X86-1 runs;
then X86-2, X86-3 and X86-5 with M15 R3 between them; M16 (the GDB
stub, with x86 targets once X86-3 is in); M17; M18; the rest of M14;
M15 R2 and R4; M21; M20's RV64; M19; M20's EL2/EL3, Xtensa and ESP32-C3.

### M22 — Correctness debts (proposed 2026-11-24)

What M15-M21 left behind that is wrong, flaky or stale, before anything
new is built on it.

- **D1. ARM snapshot state.** A snapshot of an armsr armv8 run taken
  mid-boot, restored and run on, ends with UART and RTC state that
  differs from a straight run's; registers and memory match, single
  core and SMP alike (M19's Done paragraph). Two straight two-CPU ARM
  runs also differed by a few snapfile bytes (padding in the non-extern
  `Core`?). Find both; the fix makes `snapshot`-style restore-and-run
  byte-identical on armsr armv8 (GICv2 and GICv3, 1 and 2 CPUs) and on
  the secure machine, and two straight runs' snapfiles identical. Add a
  gate check that does exactly that, skipping without the images.
- **D2. The MIPS `t_except` flake.** Under load QEMU's Malta PIT, running
  on host time, lands its (masked) interrupt early and `t_except` differs
  until run_arch's retry. Make the oracle deterministic instead
  (-icount on the oracle's Malta, or the PIT held off until the test
  arms it) so the retry can go, or prove it can't and say why here.

  **D1, D2 done (2026-11-24).** *D1*, two causes, neither in the
  registers or memory. (1) A Lua plugin's host fast path -- the `fast`
  shadows, `live`, `captures`, `wshadow` hash maps -- was written in
  iteration order, which is the map's insert/remove history (tombstones);
  a restore inserts in the saved order, so the restored run saved the
  same entries in another order: the "UART and RTC state" difference (the
  pl011 and pl031 plugins shadow registers). lua_plugin.zig now writes
  them in key order, and the counters field by field (asBytes copied
  their padding). (2) A core's `Core` (non-extern) was written as its raw
  bytes, and the A-profile GIC's copy likewise: padding and a null
  optional's payload are whatever the stack held where saveCore built the
  struct, so two straight two-CPU runs differed in the last two bytes of
  CORE (Release; a Debug build fills them with 0xaa). snapfile
  `canonicalBytes` writes a value in its own layout with every byte that
  is not a value zero (structs by field, optionals and tagged unions by
  Zig's layout, checked by tests); CORE, both GIC copies (A32's no longer
  leaves `notify` undefined, and keeps peers/space over a restore as
  A64's does) and DEVS' timers use it. The proofreader's `Smp.kicked`
  finding: the SMP section now carries it (the spare byte after `bound`)
  and a restore sets the running core's `engine.kicked` from it. Not the
  D1 cause, and not reached in the armsr or RV32 boots (a 7-instruction
  run-slice probe over 150M instructions never stopped with a kick
  pending: the kicking instruction ends its block and the engine takes
  the kick before the budget), but a restore must not drop it. Gate:
  `snapboot` (tests/firmware/linux/snapshot_boot_check.py): armsr armv8
  on GICv2, GICv3 and two CPUs, the secure chain, armsr armv7, RV32 with
  two harts -- snapshot at 31234567, restore, run to 60M; the snapfile
  and console the straight run's byte for byte, and two straight runs'
  identical; skipped without the images. Before the fix it failed on all
  but RV32. *D2*: the Malta oracle's PIT is QEMU's i8254, whose channel 0
  is armed at reset (65536 ticks, 55 ms) on QEMU_CLOCK_VIRTUAL -- host
  time without -icount; when QEMU (slowed by `-d exec,cpu` and a loaded
  host) took longer than that to reach t_except's handlers, IP2 was set
  in the Cause they read. oracle_mips.py's trace run takes --qemu-args,
  run_arch gives mips and mipsel `-icount shift=3,sleep=off` (the PIT is
  then 55M instructions away, every run) and `oracle_retries=0` (the
  other arches keep ORACLE_RETRIES). t_except passed 20 of 20 on each
  byte order with no retry while a full gate ran; the whole mips/mipsel
  suites match QEMU's traces on the new clock. (The host-time oracle also
  matched 20 of 20 at that load, ~6 on 24 cores: the flake needs a
  slower start than this machine gave.)
- **D3. A proofreader pass** over M19 and M20 (RV64, EL2/EL3, Xtensa,
  ESP32-C3): read-only, against the architecture manuals and QEMU's
  source; each finding confirmed by a test that fails before the fix.
  *Fixed 2026-11-24*, each checked on QEMU 11.1.1 first (the test in
  brackets): AArch64 -- CNTHCTL_EL2 resets to 3 and its EL1PCTEN/EL1PCEN
  trap to EL2, CNTKCTL_EL1's EL0 traps are EC 0x18 to EL1 (t_cnthctl);
  CNTPS_* at Secure EL1 without SCR_EL3.ST trap to EL3 (t_el3b);
  HCR_EL2.DC; AT S1E1x/S1E0x walk stage 1's tables through stage 2, a
  stage 2 fault there from EL1 goes to EL2, PAR_EL1.S/PTW; a VTCR_EL2
  start level or concatenation it cannot have faults, 16K's SL0 counts
  from level 3 (unreachable: no 16K on the A53/A57) (t_el2b); a bare ELF
  on secure=on has no PSCI and every core starts at EL3, a secondary's
  GIC accesses carry its security state, CPU_ON with EL3 starts at
  Non-secure EL2 (t_el3b, t_smp3 on virt-a53-secure-smp2); a
  store-exclusive compares the bytes the exclusive load read, on one core
  and across cores, LDXP/STXP all 128 bits (t_excl, t_smp3); a GICv2
  SPI's active state per CPU (t_smp3). RISC-V -- traps, MRET and SRET
  drop the LR reservation (t_lrtrap); mip.SEIP's software bit by the
  write mask (t_seip). Xtensa -- XSR WINDOWBASE writes aT in the old
  window, XSR PTEVADDR reads raw, IBREAKENABLE masked, WSR PS that moves
  the ring flushes the fast path, S32C1I's ATOMCTL field by cache
  attribute (dc233c has a data cache), IHI/IHU/IPFL are the ITLB hit
  test (t_mmu2). *Not bugs:* HCR_EL2.TSC stays writable on QEMU 11 with
  or without EL3 (HCD is masked with EL3), as ladybug has it; RFI 0/1/
  above nlevel -- QEMU 11.1.1 segfaults on RFI 1, so ladybug's
  IllegalInstruction stays. *Not done:* TLBI IPAS2E1IS/IPAS2LE1IS
  broadcast (untested: QEMU's flushes only its stage-2 walk TLB on every
  CPU, which ladybug's combined TLB has no counterpart of). *Found on the
  way, open:* QEMU's GICv2 keeps an SPI's pending bit per CPU (taken
  again on the CPU that already took it), ladybug's is shared; QEMU's
  PLIC leaves a source claimed while its line is high un-pending until
  the completion, ladybug re-pends it at the claim (visible in the
  pending register between the two).
- **D4. Documents.** §1 still says M14 is under way: rewrite it for
  M14-M21 (eight architecture families, SMP, the secure chain, the
  ESP32-C3) and bring README.md's status and architecture list to the
  same point. *Done 2026-11-24:* §1 rewritten for M14-M21; README's
  status, its table of what boots and the emulator's architecture list.

Acceptance: D1's new gate check passes; D2's test passes without a
retry 20 times running under a full gate's load; D3's findings fixed or
listed here as not bugs; §1 and the README true.

### M23 — More SoCs, and fuzzing on them (proposed 2026-11-24)

The target is firmware reverse engineering (the M6 re-plan). The chips
people actually pull firmware from are Espressif's, and fuzzing today is
Cortex-M only.

- **ESP-1. The ESP32-C3's gaps** (M20's not-modelled list): the
  watchdogs' timers (and QEMU's reset landing on one), UART receive
  (so `--input`/M18's replay can drive a console app), GDMA, AES, SHA's
  DMA mode and SHA-512, RSA, HMAC and DS as the fork models them (TLS
  firmware uses them). Acceptance: an ESP-IDF example that uses mbedTLS
  hardware acceleration (e.g. `security/` or a self-test) prints the
  fork's console and agrees with its trace by fingerprint; a UART-echo
  example answers input recorded with M18 the same on both.
- **ESP-2. ESP32 (Xtensa LX6, two cores)** on Espressif's QEMU fork
  (`-M esp32`): the LX6 core configuration (windowed ABI, FPU, MAC16,
  the ESP32's options) on src/arch/xtensa's configurable core; the
  APP_CPU started as the fork does (DPORT), on M19's scheduler; the
  peripherals the C3 plugin already has, at the ESP32's addresses, where
  they are the same IP. Acceptance: ESP-IDF hello_world on the ESP32,
  console byte-identical to the fork's for two boots, trace by
  fingerprint across both cores.

  **ESP phases (2026-11-24).** The oracle is M20's: Espressif's QEMU fork
  esp-develop-9.2.2-20261109, now also built for xtensa-softmmu
  (build_esp32c3.sh's `build_qemu_target`, one target per build so the
  installed riscv32 binary stays as it was; the build may run on a tmpfs,
  WORK=), which has `-M esp32` and `-M esp32s3`; ESP-IDF v5.5.6 with its
  xtensa-esp-elf toolchain (esp-14.2.0_20260121, from tools.json) added
  for the ESP32. Each block is the fork's model reduced to its read and
  write callbacks, as M20's were.
  - **E1-1. Material.** Two ESP-IDF apps for the esp32c3 built by
    build_esp32c3.sh (reproducible, pinned by SHA-256): `crypto`, an
    app_main running mbedTLS's own self-tests (AES, SHA-1/256/512, MPI,
    RSA, GCM) with CONFIG_MBEDTLS_HARDWARE_{AES,SHA,MPI} (their defaults)
    so they run on the AES, SHA and RSA blocks and GDMA, then the HMAC
    peripheral (esp_hmac_calculate on an eFuse key the eFuse image burns,
    upstream's test vector) and DS (esp_ds_sign on that key's encrypted
    parameters); and ESP-IDF's `peripherals/uart/uart_echo` on UART0 at
    the console's pins. Acceptance: the fork runs both, twice the same.
  - **E1-2. UART receive.** The UART's RX FIFO, its status and
    interrupt bits (RXFIFO_FULL, RXFIFO_TOUT as the fork raises them)
    fed by `--input` and M18's recorded console input; the oracle feeds
    the same bytes to the fork's serial at the same virtual time.
    Acceptance: uart_echo answers recorded input the same on both.
  - **E1-3. The watchdogs' timers.** TIMG's MWDT and RTC_CNTL's RWDT
    counting as the fork's do (wdt_disable: they fire, to no effect), so
    every deadline the fork's clock can jump to exists here too.
    Acceptance: hello_world's two-boot console and trace unchanged.
  - **E1-4. GDMA and the hash/crypto blocks.** GDMA's channels and
    descriptor walk (esp_gdma.c: the AHB peripherals SHA and AES as
    peers), SHA's DMA mode (the C3 has no SHA-384/512: mbedTLS does
    those in software), AES (typical and DMA modes, the block modes the
    fork has), RSA (modular exponentiation, multiplication, modular
    multiplication on the fork's big-number code), HMAC (eFuse keys,
    upstream and downstream), DS. Acceptance: `crypto`'s console is the
    fork's byte for byte and its trace agrees by fingerprint.
  - **E1-5. Gate.** linux/esp32c3_crypto.py and esp32c3_echo.py
    (consoles; skipped without the images), kernel_check fingerprints.
  - **E2-1. Material and oracle.** firmware/build_esp32.sh (the
    xtensa-softmmu fork, its ROMs -- esp32-v3-rom.bin for the PRO_CPU and
    esp32-v3-rom-app.bin, the same ROM with its data pointers moved, for
    the APP_CPU; the toolchain; hello_world for the esp32, the eFuse image
    idf.py qemu writes) and tests/firmware/oracle_esp32.py (the fork as
    idf.py qemu runs it but without `-m 4M`'s PSRAM, which hello_world
    does not use; -icount shift=3,sleep=off; trace lines with the core).
    Acceptance: two runs of the fork give the same console and trace.
  - **E2-2. The LX6 core.** config.zig's `esp32` from the fork's
    core-esp32/core-isa.h: 64 physical registers, windows, loops, MAC16,
    booleans (BR and the boolean ops, branches on them), the FPU
    (coprocessor 0: f0-f15, FCR/FSR, the .S ops QEMU's fpu_helper.c
    computes, on the IR's softfloat), region protection, 32 interrupts in
    6 levels, PRID per core, CPENABLE 0xff out of reset, the static
    vector select between the two reset vectors.
  - **E2-3. The SoC.** machines/esp32.json; per-core memory (each core
    sees its own ROM at 0x40000000 and its DROM alias, RTC fast memory
    only on the PRO_CPU); DPORT (the APP_CPU's reset, stall and clock
    gate; the two flash caches' MMUs; the interrupt matrix for both cores;
    the cross-core interrupts), RTC_CNTL, UART, eFuse, SPI0/1 with the
    flash chip, TIMG, FRC timers, GPIO, RNG and SHA (the bootloader's
    image hash), the I/O catch-all with APB_CTRL's "QEMU" and date words.
  - **E2-4. Two cores.** The APP_CPU on M19's scheduler (`"cpus": 2`),
    started by DPORT as the fork does; per-core memory views switched with
    the running core.
  - **E2-5. Trace and gate.** linux/esp32_hello.py (two boots' console)
    and esp32-kernel (fingerprint of both cores' trace from reset), each
    exiting 2 without the images. Acceptance: ESP-2's.

  **ESP-1 done (2026-11-24).** E1-1 to E1-5. firmware/build_esp32c3.sh
  `apps` builds firmware/esp32c3/crypto (mbedTLS's md5, sha1, sha256,
  sha512, aes, gcm, mpi and rsa self-tests; HMAC on ESP-IDF's
  crypto_drivers vectors with the key burned into KEY5 by the app; DS
  encryption and signing on two of its 3072-bit cases, keys in KEY1-3) and
  ESP-IDF's uart_echo on UART0, both pinned by SHA-256 (two builds, the same
  bytes). plugins/esp32c3.lua gains gdma (the fork's descriptor walks:
  peripheral reads and writes, memory-to-memory; DRAM the only address
  space, as the fork's dma_as is), SHA's DMA mode, aes (the CPU block mode
  and the DMA block modes on a T-table AES, CTR's and IV_MEM's updates as
  the fork's), rsa, hmac and ds, the UART's receive side (the FIFO, its
  pointers in MEM_RX_STATUS, RXFIFO_FULL/TOUT with the fork's timeout and
  throttle timers) and the timer group's watchdog counter. The crypto
  app's console is the fork's byte for byte (linux/esp32c3_crypto.py,
  esp32c3-crypto in the gate, on the reference build: 400M instructions,
  20 s Release), and its trace from reset agrees with the fork's for all
  400M instructions, past "crypto: done" (compared line by line: 3.5 h for
  the fork's trace; the fingerprint is riscv/expected/
  esp32c3-crypto.kernel.sha1, its first 100M checked in the gate as
  esp32c3-crypto-kernel on the reference build); uart_echo answers a line sent once the app is up, its
  console the fork's but for the log timestamps (masked: on the fork the
  line arrives when QEMU's main loop hands it over), and a replay of the
  input recorded with --record-input gives the recording run's console
  exactly (linux/esp32c3_echo.py, esp32c3-echo). hello_world's two boots
  are unchanged. What the fork showed, and ladybug now does:
  esp_cpu_exec_interrupt takes nothing while no matrix line is asserted
  (ladybug took a plain `mip & mie` interrupt, e.g. a software-set SSIP),
  and whatever the RISC-V dispatcher picks becomes the lowest asserted
  line's cause and vector; an asserted line wakes WFI whatever mie
  (esp_cpu_has_work). The interrupt registers of GDMA take their channel
  as offset / 0x60, so only channel 0's are reachable (another channel's
  hits an assertion in the fork); a channel is found for a peripheral by
  PERI_SEL or by bit 21 of its LINK (OUT's START, on IN too); a channel's
  IN and OUT interrupts drive one matrix source, the last to change
  winning. HMAC does no padding of its own (the software's blocks go
  through as they are) and its result is QEMU's hmac_sha256_final's. DS
  resets HMAC, AES, SHA and RSA after using them. SHA-1's H_MEM words 5-6
  are its (zero) bit count after a START. The UART's receive timeout timer
  survives a reset. ladybug's console poll runs only while that interrupt
  is enabled (a receiving driver; the ROM enables RXFIFO_FULL alone): a
  host poll's timer, though no deadline of the machine's, still moved
  hello_world's clock (its systimer reads, 5.7M instructions in) -- not
  investigated further; it looks like the single-core idle warp stopping
  at it. Not modelled: SHA-384/512 (the C3 has none; mbedTLS does
  them in software), XTS-AES, the RTC watchdog (the fork has none on the
  C3), the watchdogs' non-disabled behaviour (interrupt and reset stages;
  the oracle runs with wdt_disable as idf.py qemu does), RX overflow
  (the fork's rx-overflow property is off), BLOCK0's per-bit write
  protection. Shared code: cpu.zig's esp32c3 branches (above); the Lua
  sandbox's `bignum` (src/emu/lua_bignum.zig: mul, mulm, powm on
  little-endian byte strings, for RSA and DS, which libgcrypt does in the
  fork and Lua could not within a callback's budget).

  **ESP-2 status (2026-11-28): E2-1..E2-5 in, acceptance not yet.**
  firmware/build_esp32.sh builds the fork's xtensa-softmmu and hello_world
  for the esp32 (pinned). The core is `config.esp32` (src/arch/xtensa:
  64 physical registers, booleans, the single-precision FPU with the
  DIV/SQRT/RECIP/RSQRT sequence ops and FCR/FSR, MUL32_HIGH, S32NB, the
  fork's reset values and PRIDs, ER operands); the address space has
  per-core regions (`"cores"` in the machine file: each CPU's ROM, RTC fast
  memory and flash-cache windows); the SoC blocks the cores need are in
  src/arch/xtensa/esp32.zig (DPORT with the cache MMU, RunStall and the
  APP_CPU's reset, the interrupt matrix for two CPUs, cross-core
  interrupts, RTC_CNTL with the CPU clock following it at run time,
  CCOUNT rebased); the devices are plugins/esp32.lua (SPI0-3 and the
  gd25q32, FRC, TIMG, eFuse, SHA, RNG, flash encryption, the unimplemented
  devices) with the UARTs and GPIO strap from plugins/esp32c3.lua; the two
  cores run on M19's round-robin scheduler, traced in the fork's arrival
  order. tests/firmware/oracle_esp32.py runs the fork with -seed 1 (its
  RNG is otherwise host entropy) and the fork's console is deterministic.

  What passes: xtensa/esp32_isa.py's t_fpu, t_core, t_clk and t_smp agree
  with the fork's -M esp32 -kernel trace for trace (200,000 instructions
  each); tools/xtensa_disas_diff.py --core esp32 agrees with ESP-IDF's
  objdump; hello_world boots twice on ladybug (through SW_CPU_RESET, both
  cores, 200M instructions, ~15 s ReleaseFast) and the console is the
  fork's 6313 bytes but for ten lines' timestamps (five per boot,
  spi_flash's three and main_task's two: ladybug ~100 ms ahead, e.g.
  "I (453) spi_flash" against the fork's "I (551)"); both cores' trace
  agrees with the fork's through line 55,068,609 (the APP_CPU's DPORT
  reset by the PRO_CPU and the turns after it included). The gate:
  esp32-hello (console, timestamps masked: --mask-times), esp32-kernel
  (fingerprint, 55M of the 100M recorded), esp32-isa, xtensa-esp32-disas.

  Not done: the byte-identical console and the trace through both boots.
  The first difference, at line 55,068,610, is one tick: the PRO_CPU's
  `wsr.ccount` at 0x400d1558 (the first instruction of its block) yields,
  and in the fork that yield costs no instruction's time there, where
  every other yield so far (t_clk, t_smp: CCOMPARE writes mid-block) costs
  one. The likely cause, from the fork's source: the yield is a TB of its
  own that runs after the write (XTENSA_TBFLAG_YIELD, counted by -icount),
  and something ends the turn before it runs, so its time lands in the
  core's next turn -- a kick from timer_mod finding a new head of the
  virtual clock is the candidate, but the CCOUNT write's new CCOMPARE
  deadlines are seconds away, so that is unconfirmed. Treating "first in
  its block" as the rule breaks t_smp; next is the fork's trace with
  timer events (-d or a gdb breakpoint on qemu_timer_notify_cb) at that
  point. Past it, the ~100 ms console drift is the schedule's, likely the
  same family (one rr kick period is 100 ms). Fork quirks found and kept:
  DPORT's CPU_PER_CONF is stored without reaching the clock; ATOMCTL 0x28
  out of reset makes S32C1I to DRAM a load/store error; FTOUI of a negative
  replaces the flags with invalid; SCALBN overflow raises OFC|IXC; the
  eFuse op timer is 100 ms (its comment says 10 ms); cache ops are illegal
  on the ESP32; a reset request lets the running core do two more
  instructions; a core let run starts a round whose first turn is one
  instruction short of the budget.

  ESP-3: the fork has -M esp32s3 (hw/xtensa/esp32s3.c, core-esp32s3, LX7)
  but the core needs the S3's TIE (translate_tie_esp32s3.c, ~6200 lines
  of vector ops) and its devices are closer to the C3's (GDMA, SYSTIMER,
  EXTMEM-style cache) than the ESP32's: not cheap, though config.esp32,
  the per-core regions and the scheduler carry over. Not started.
- **ESP-3. ESP32-S3** (LX7, two cores) if the fork's model exists in the
  pinned version and ESP-2 carried over cheaply; otherwise listed here.

  **ESP-3 design (2026-11-28).** The oracle is ESP-2's: the pinned fork's
  xtensa-softmmu build already has `-M esp32s3` (hw/xtensa/esp32s3.c,
  target/xtensa/core-esp32s3, its ROM pc-bios/esp32s3_rev0_rom.bin), so
  nothing is rebuilt; oracle_esp32.py gains `--machine esp32s3` (the same
  options, the S3's eFuse and timer-group device names). Phases:
  - **S3-1. The LX7 core.** config.zig's `esp32s3` from core-esp32s3's
    core-isa.h: the ESP32's options (the diff of the two headers) but no
    DFP accelerator (its F64 user registers and ops) and no EXPSTATE, plus
    LX7's SALT/SALTU and ERACCESS, its CONFIGIDs; 4-byte instructions
    (format_32, op0 14/15).
  - **S3-2. The TIE.** The decoder is generated, not written:
    tools/gen_xtensa_tie.py reads the fork's libisa tables
    (core-esp32s3/xtensa-modules.inc.c, Tensilica's generated decoder) and
    writes src/arch/xtensa/tie_esp32s3.zig -- the format decoder, the x24
    and format_32 slots' opcode decoders translated test for test from the
    C (so the first opcode libisa finds is the one found), every opcode's
    name, and for the 258 opcodes translate_tie_esp32s3.c gives semantics
    their visible operands (field, register file, in/out, an immediate's
    decoded value for each field value -- the operand decode functions
    compiled with the host's cc and tabulated) and their translator and
    parameters (tie_ops[]'s .translate and .par). On the S3 the decoder asks
    libisa first: what it does not decode is illegal, a TIE opcode is the
    TIE's, the rest goes to the hand-written core decoder. The semantics,
    src/arch/xtensa/tie.zig, are the fork's 66 helpers ported (their C
    integer arithmetic kept: truncations, signedness, the host's shift
    counts modulo the width) on a state laid out as CPUXtensaEsp32s3State,
    and lift.zig's `tieOp` follows the fork's 65 translators: the address
    arithmetic and the loads and stores as IR in the fork's order, the
    helpers as calls. Checked by tests/firmware/xtensa/esp32s3 (gen_tie_tests.py:
    every TIE opcode, three random cases each, the vector unit's state read
    back into a4 after each, against the fork's -M esp32s3 -kernel trace
    for trace) and the disassembler against ESP-IDF's xtensa-esp32s3-elf
    objdump.
  - **S3-3. The SoC.** src/arch/xtensa/esp32s3.zig (the interrupt matrix,
    RTC_CNTL, the resets and the fork's 20 ms hold of a core reset by the
    other), machines/esp32s3.json (per-core ROM copies, the fork's SRAM
    split, the cache windows), plugins/esp32s3.lua for what differs from
    the C3's IP (the cache's MMU, SYSTEM's offsets, the catch-all I/O) and
    plugins/esp32c3.lua's models where the S3's are the same.
  - **S3-4. hello_world.** firmware/build_esp32s3.sh (pinned), its console
    on both cores against the fork's, and both cores' trace by fingerprint
    (linux/esp32s3_hello.py, esp32s3-hello, esp32s3-kernel).

  **ESP-3 status (2026-11-28).**
  - *S3-1, S3-2 done.* config.esp32s3 and the TIE as designed. The
    generator's output is 4.6k lines (753 opcodes, 258 of them the TIE's,
    12 immediate tables); tie.zig is ~1.4k lines of helpers, lift.zig's
    tieOp ~450. tests/firmware/xtensa/esp32s3: t_smoke and t_tie0-4
    (774 cases, every TIE opcode three times, random Q registers with
    aliasing, immediates from each operand's own encodings, SAR 0-63,
    SAR_BYTE 0-15) agree with the fork's -M esp32s3 -kernel trace for all
    of them (5 x 200k instructions; each case reads Q0-Q7, both QACCs,
    ACCX, UA_STATE, SAR_BYTE, FFT_BIT_WIDTH, GPIO_OUT, the FR registers and
    the buffer words it may have stored back into a4). The disassembler
    agrees with xtensa-esp32s3-elf-objdump on 94k random instructions
    (182 TIE opcodes among them; the one line objdump decodes and ladybug
    does not is lddr32.p, which QEMU has no translator for either). Gate:
    esp32s3-isa, xtensa-esp32s3-disas (quick tier).
  - *S3-3.* machines/esp32s3.json, plugins/esp32s3.lua (io, regs,
    system, extmem, spi) and the C3's uart/gpio/efuse/timg/systimer/sha,
    esp32.lua's rng; esp32s3.zig (matrix, RTC_CNTL, resets, hold).
    hello_world boots on both cores, prints the fork's lines, counts down
    and restarts.
  - *S3-4.* What the fork's schedule turned out to be, found with gdb on
    its rr loop (icount_prepare_for_run, cpu_exit, qemu_cpu_kick: the
    budget of each turn, and what ended it): every qemu_cpu_kick on
    round-robin TCG is rr_kick_vcpu_thread, cpu_exit on all the vCPUs --
    for a bottom half scheduled under -icount (icount_notify_exit: the
    UARTs' qemu_chr_fe_accept_input on an RX FIFO reset, the cache MMU's
    blk_pread completing through the block layer's thread pool), for a timer
    armed as the new head (qemu_timer_notify_cb) and for a deadline due at
    the top of rr's loop (icount_handle_deadline's qemu_clock_notify). The
    running core takes its own exit request; every other core's stays set,
    so the round ends when it reaches the next, which starts a new round
    with a budget worked out afresh. That is `Smp.kick_all` (the S3
    frontend's `rr_kick_all`), Instance.notifyEventAll and Lua's
    `dev:notify_event("all")`. With it the two schedules (the fork's turns
    logged under gdb, ladybug's from a build printing them) are the same
    for the first 77 turns, 76.6M instructions. Then two more: a timer
    moved by timer_mod_ns kicks only when it becomes the list's head, and
    one armed for a time another already holds goes behind it (the
    systimer reprograms both comparators to one deadline on an INT_ENA
    write: Timers.dueBy, for kick_all machines); and the S3's timer groups
    have T1 (m_has_t1: the interrupt bits WDT | T1 | T0, `t1` on the C3's
    timg model). And esp32s3.zig's systemReset assumed core 0 was reset
    first: the session resets the secondaries first, so core 0's software
    reset was lost and the second boot never came.
  - *Result.* Both cores' trace is the fork's line for line for the whole
    first boot, 79.75M lines to the restart (esp32s3-kernel: 79M by
    fingerprint, tests/firmware/xtensa/expected/esp32s3-hello.kernel.sha1);
    the two-boot console is the fork's byte for byte, 6442 bytes with every
    timestamp (esp32s3-hello, no masking). The schedule after the restart
    is the fork's too (gdb: the same turns and budgets, and CCOUNT on core 0
    484930544 at 11623258608 ns on both), but the fork's recorded trace is
    not: it was recorded while the gate ran, and in that run QEMU's main
    loop carried the reset out before the vCPU thread went idle, so the
    9.89 ms warp to the next timer (icount sleep=off) never happened and
    core 0's first CCOUNT read differs by exactly that. So the fingerprint
    ends at the restart: past it the fork has two outcomes, and ladybug
    takes the usual one (the console's five of six).
  - *The fork's own repeatability.* Five of six recordings of the console
    are the same; the sixth, made while the host was loaded, has the second
    boot's first timestamp 5 ms earlier (6062 against 6067): QEMU's
    handling of the reset request on its main loop races the vCPU thread.
    tests/firmware/linux/expected/esp32s3-hello.qemu.console is the five's.
  - *Not done.* GDMA, AES, RSA, HMAC, DS and XTS-AES are not modelled
    (hello_world does not use them; their windows are the io model's
    registers), nor the S3's SHA modes beyond the C3's, PSRAM, or writes
    through the cache window. The TIE generator reads the fork's GPL-2.0+
    sources (core-esp32s3/xtensa-modules.inc.c, translate_tie_esp32s3.c)
    at build time of tie_esp32s3.zig, which is generated from them and
    carries their licence note; nothing of QEMU's is otherwise copied.
  - *Findings, outside ESP-3.* The ESP32's machine (ESP-2) has neither the
    UART kick nor kick-all scheduling, and its open trace difference at
    55M is a turn ending in the wrong place: plausibly the same family. Its
    traces are left as they are (the brief: the ESP32's and the C3's must
    not change); M25 MC-3's RISC-V and Arm SMP machines model
    qemu_cpu_kick as the running core's exit request alone, which the
    fork's rr loop contradicts -- worth rechecking against their timestamp
    drift (MC-3's "not found: what QEMU does differently next").
- **FZ-1. Fuzzing beyond Cortex-M.** `ladybug fuzz` (M10/M10f) runs on
  any frontend: the harness, coverage and MMIO models are made
  frontend-generic, with a target per family (A64 bare-metal, RV32,
  MIPS, Xtensa, the ESP32-C3). Acceptance: each finds a planted bug in a
  small test firmware within a fixed budget, deterministically by seed.

  **FZ-1 design (2026-11-24).** What is Cortex-M-only today is small:
  emu/fuzz.zig's `Cpu` is the M profile's, `prime` resets through
  `cpu.reset()` (the vector table), and `Session.fuzzer` refuses any
  other core. Everything else is already generic: coverage is the
  engine's per-block `visit` (emu/coverage.zig hashes the guest pc, any
  width), the snapshot is the address space's dirty pages, the devices'
  saved state and the core's `saveCore`/`restoreCore` (every frontend
  has them, for snapfiles), the `fuzz` unmapped policy and the per-site
  MMIO models live in the address space, their IR inference
  (emu/mmio_infer.zig) runs on the lifted IR every frontend emits, and
  injections write registers through each core's `regSink`. So:
  - **P1. A generic fuzzer.** `Fuzzer` keeps everything that is not the
    core (the map, the virgin map, the memory/device/model snapshot, the
    stats) and drives the core through `fuzz.Core`: a type-erased
    `(cpu, engine)` pair with a comptime-built vtable (`Core.of(Cpu,
    cpu, engine, boot)`: save/restore the core as bytes of its
    `Cpu.Core`, run, the clock, the coverage pointer, stop-at, request
    stop, flush). The reset before an `entry`/`pc`/`mmio` start point is
    a `boot` callback: the session passes its own `boot()` (the
    peripherals' cold reset, then every core's frontend `reset` at the
    image's entry) -- exactly what `ladybug emu --input` does before
    `reachStart`, so a find replays on every arch as it does on the M
    profile. `Session.fuzzer` builds the `Core` for whichever frontend
    the machine has (`inline else`, no per-arch arm); a machine with
    several cores is refused (FZ-2 or later: the SMP scheduler's state
    is not in the fuzz snapshot). `Outcome.of` is unchanged: the
    frontends' `stop_on_fault` stops are the same `Stop`s
    (unmapped_fetch, mem_fault, undefined_instruction) on every arch.
  - **P2. Determinism by seed.** `ladybug fuzz --seed N` (default the
    old fixed 0xfaceb00c, so a campaign without it is unchanged),
    `--stop-on-crash` (end at the first crashing exec, reporting its
    exec number), and the corpus read in name order (a directory's
    order is the filesystem's). Same seed, image and budget: the same
    crash input at the same exec, which the check asserts by running
    each campaign twice and comparing with the numbers it records.
  - **P3. Input delivery.** Three ways in, all already generic or made
    so, and the ones FZ-2 builds on: the `fuzz` unmapped policy (an
    unmodelled register reads the input: the bare-metal targets), the
    MMIO models (per-site; the targets' status poll infers a
    `bitextract` on each frontend's IR), injections (a declared buffer
    at a pc), and a UART fed from the input: the ESP32-C3 plugin's
    `"rx": "fuzz"` makes its UART0 receive FIFO take the next input
    byte whenever the firmware finds it empty (a STATUS or FIFO read),
    the input running out ending the run as it does elsewhere.
  - **P4. Targets.** tests/firmware/fuzz/arch/: one C source
    (target.c: a 48-byte packet read a byte at a time after a status
    poll, a two-byte magic, then a length checked against the packet
    and not the 16-byte buffer it is copied into, so a long one
    overwrites the function pointer after the buffer, which is then
    called) built for each family by its arch suite's toolchain
    (clang for A64, RV32, MIPS; Buildroot's gcc for Xtensa dc233c)
    and linked with that suite's start.S and runtime, and machine
    files beside it (the bare boards with `"unmapped": "fuzz"`). The
    ESP32-C3's is the same source as a second-stage bootloader image
    (esp_image.py: the ROM loads it from flash as it loads ESP-IDF's)
    on machines/esp32c3.json with UART0 fed from the input, the
    campaign starting at `main` after the mask ROM's boot.
  - **P5. The check.** tests/firmware/fuzz_check.py (percommit
    `fuzz`): each family's campaign with its seed and budget, twice,
    the crash input and exec count the same both times and the same as
    recorded; the MMIO-model campaign, whose models file must hold the
    inferred status model; the find replayed with `ladybug emu --input`
    to the same crash; and the Cortex-M parser campaign, whose numbers
    are recorded from before FZ-1.

  **Done (2026-11-24).** As designed, with these specifics. The seed
  corpus is one well-formed packet ("FZ", length 8; the bare targets'
  with the status word 1 before it): from a zero packet the two magic
  bytes take ~20k execs each at the Debug build's ~450 execs/s, too slow
  for the gate, and a valid packet whose length the fuzzer has to push
  past the buffer is the usual harness anyway. Budget 20,000 execs, 20,000
  instructions an input, `--stop-on-crash`:

  | family | machine | seed | crash at exec | replay (`emu --input`) |
  |---|---|---|---|---|
  | A64 | fz-a64 (virt, A53) | 1 | 1269 | unmapped-fetch 0xff00 |
  | RV32 | fz-rv32 (virt) | 2 | 2060 | unmapped-fetch 0x0 |
  | MIPS BE | fz-mips (Malta, 24Kc) | 3 | 1995 | unmapped-fetch 0x0 |
  | Xtensa dc233c | fz-xtensa (lx60) | 4 | 2573 | undefined-instruction at 0xfb00 (the pointer landed in RAM) |
  | ESP32-C3 | esp32c3.json, UART0 rx fuzz, from `main` | 5 | 1485 | unmapped-fetch 0xff01ff00 |

  Each twice, the same exec and crash input (SHA-1 recorded in
  fuzz_check.py), and the same on the Debug and the ReleaseFast build. The
  whole check takes ~1 s on ReleaseFast, ~1 min on Debug. Cortex-M,
  415beef's ReleaseFast against FZ-1's: parser 60k execs, P2IM PLC 20k with
  `--mmio-models` discovery (727 edges, 1 crash from 11 crashing execs),
  CNC 5k -- stats lines, queue and crash files identical (one tree hash),
  the PLC's discovered models file byte for byte. Under MMIO models the
  status poll (load, `& 1`, branch: one block) is inferred as a one-bit
  `bitextract` on A64's, RV32's, MIPS's and Xtensa's IR alike.
  `dev:fuzz_active()` is the Lua call the C3 UART needed: the mask ROM
  reads UART0's STATUS during the boot to `main`, where the input is still
  empty, and taking from it there ended the boot as input-exhausted.

  The gate (Debug against this commit's ReleaseFast): every check passes,
  `fuzz` 15 of 15 in 19 s. In a fresh worktree the first run's trace,
  trace-opt1, trace-defer, snapshot and instr differed on 8 runs because
  the reference traces were recorded before tests/firmware/plugins/build's
  .so files existed (the reference runs could not load them); with the
  cached reference deleted and rerun, 118 of 118 identical each, snapshot
  118 restore exactly, instr ok, python 55 passed (LADYBUG_PYTHON).

  Findings, not fixed (outside FZ-1):
  - M10f's inference calls a site `passthrough` when the loaded value is
    stored anywhere in the same block (its unit test stores it to another
    address on purpose). A receive-data register whose byte goes straight
    into a RAM buffer -- every UART receive loop, and target.c's data
    register on every arch -- is then modelled as returning the last write
    (0): the parser sees zeros and the models campaigns find nothing.
    Requiring the store to go back to the load's own address would fix it,
    but changes what Cortex-M campaigns discover; it is a decision for
    M10f's owner, with a Cortex-M rerun. *(Fixed in M27 AG-3: passthrough
    is a value stored back to its own register or kept whole; a byte or
    halfword stored elsewhere is data. Cortex-M reruns in
    tests/firmware/fuzz_check.py's CM_MODELS.)*
  - Multi-core machines are refused (`fuzz drives one core`): the fuzz
    snapshot holds one core, not M19's scheduler. FZ-2's ESP32 and SMP
    Linux need it.
  - The C3's machine file for fuzzing is made by fuzz_check.py from
    machines/esp32c3.json (UART0's `"rx": "fuzz"`, absolute paths), not
    committed, so it cannot drift from the real one; FZ-2 might want a
    machine-file override (`--set uart0.rx=fuzz`) instead.
- **FZ-2. Snapshot fuzzing of a booted system.** Fuzz from a snapshot:
  boot once (Linux to a shell, an ESP-IDF app to its main loop), take a
  snapshot at a chosen point, then run each input from the restored
  state with dirty-page reset (M7's snapshots). Inputs reach the guest
  through a declared buffer, a UART or an MMIO model. Acceptance: a
  planted bug in a Linux user-space program (RV32 or armv8) and one in
  an ESP-IDF app are found; executions per second reported by
  tests/firmware/bench.py.

  **FZ-2 design (2026-11-24).** Most of it exists: `emu --snapshot-at
  ... --snapshot-out F` writes a snapfile of the whole machine (memory,
  every device's state with the Lua plugins' `self`, their timers, the
  core), `fuzz --start snapshot:F` primes the fuzzer from it, and each
  exec restores dirty pages, devices, core and clock. What a booted
  system lacks is a way in, a way to tell a crash, and an end:
  under an OS a user program's fault is a signal, not a stop (page
  faults are normal, so the campaign runs with `--deliver-faults`), the
  input arrives on the console UART at the times the driver polls, and
  a program that has handled one packet blocks for the next rather than
  stopping. So:
  - **P1. The console as the input** (`fuzz --console-input`): each
    exec's input becomes the console receive stream (`console_in`, what
    a UART with `"rx": "console"` -- ns16550, PL011, the C3's -- takes
    in) instead of the fuzz stream; all of it there from the start, as
    `emu --console-in FILE` gives it, so `emu --start snapshot:F
    --console-in CRASH` replays a find.
  - **P2. Console markers** (src/emu/output_watch.zig): the guest's
    console output scanned for strings as it is written. `--crash-output
    S` (repeatable) makes an exec that prints S a crash (Linux's
    "unhandled signal" from show_unhandled_signals; ESP-IDF's "Guru
    Meditation"), `--end-output S` ends one that prints S as ok (the
    harness's prompt for the next input), and `emu --snapshot-at
    output=S` snapshots where S is first printed (block-granular: the
    next block boundary). The same `--crash-output`/`--end-output` on
    `emu`, so a replay ends where the exec did (exit 1 on a crash).
  - **P3. The snapshot, whole.** What an exec restores is what the
    snapfile holds for one core: the fuzz restore gains the engine's
    fault-loop fields and clears a stop request left by an exec that
    ended otherwise; the console stream and the marker state start over.
    Checked by running the find again from the snapfile in a fresh
    process: the same stop at the same instruction count as the exec in
    the campaign that found it (`fuzz` prints both), which a restore
    leaking state from earlier execs would break. Single core only, as
    FZ-1 (M19's scheduler is not in the fuzz snapshot).
  - **P4. An initrd for RISC-V Linux** (machine file `"initrd"`): the
    file at QEMU's address (riscv_load_initrd: the kernel plus half of
    RAM, at most 128 MiB) and /chosen's linux,initrd-start/-end added to
    the device tree as QEMU's -initrd does. The kernel unpacks it over
    its built-in initramfs, so a target program and an inittab that runs
    it go in without rebuilding Buildroot's image.
  - **P5. Targets.** Linux: tests/firmware/fuzz/linux/fztarget.c, FZ-1's
    parser as a static RV32 user program (no libc: raw syscalls, the
    console in raw mode), printing a prompt, reading a 48-byte packet,
    parsing it; mkcpio.py packs it with an inittab that runs it on the
    console after mounting /proc (newc, fixed owners and times: the same
    bytes every build). ESP-IDF: firmware/esp32c3/fuzz, an app_main
    that installs the UART0 driver and loops prompt, uart_read_bytes,
    parse (the same parser), built by build_esp32c3.sh apps and pinned
    by SHA-256. Both campaigns boot once to the first prompt, snapshot
    there, and end each exec at the next prompt.
  - **P6. Check and bench.** tests/firmware/fuzz_boot_check.py (percommit
    `fuzz-boot`, on the reference build -- a Linux boot is minutes on
    Debug): per target, the boot snapshot, the campaign twice with its
    seed (same crash exec and input as recorded), and the find replayed
    from the snapfile under `emu` to the same stop and instruction
    count; exit 2 without the images. bench.py `--fuzz` reports each
    campaign's execs per second.

  **Done (2026-11-24).** As designed. The Linux image is
  build_riscv32.sh's, unchanged: the initrd (2.5 KiB: target.c built with
  clang `-DFZ_LINUX`, 398 bytes of code, and the inittab) is unpacked over
  its initramfs, and the boot reaches the target's prompt in 530,533,350
  instructions (11 s ReleaseFast, 58 s Debug; the snapfile, 10,094 pages,
  the same bytes from both builds). An exec is then ~190k instructions:
  the 16550's console poll hands the packet in, the 8250 driver and the
  tty pass it to the program, which parses it and prompts again -- or
  jumps through the overwritten pointer, and the kernel's
  "fztarget[47]: unhandled signal 11" ends it as a crash. The ESP-IDF app
  (77f9790a..., two builds the same) reaches its prompt in 2,592,807
  instructions; an exec is ~4-5k (UART0's poll, the driver's ISR and ring
  buffer, the task woken), and the wild call's fetch stops it under
  `stop_on_fault` as FZ-1's C3 target does. Seed packet FZ-1's ("FZ",
  length 8, 48 bytes), `--stop-on-crash`:

  | target | seed | boot (insns) | crash at exec | exec (insns) | stop | execs/s Release (Debug) |
  |---|---|---|---|---|---|---|
  | RV32 Linux user program | 1 | 530,533,350 | 215 | 189,519 | crash-output "unhandled signal" | 128 (23) |
  | ESP-IDF app, ESP32-C3 | 2 | 2,592,807 | 440 | 4,034 | unmapped-fetch 0x0 | 2,054 (460) |

  (execs/s: bench.py --fuzz, 1,000 and 20,000 execs from the boot
  snapshot, median of 3 on ReleaseFast; Debug from the check.) Each
  campaign twice gives the same exec, instructions, stop and input, on
  Debug and ReleaseFast alike; the find replayed in a fresh process from
  the snapfile stops the same way after exactly the same instructions
  (530,722,869 = the boot's 530,533,350 + the exec's 189,519), so the
  214 (439) execs before it left nothing behind
  in the restored state: memory, the Lua 16550's FIFO and timers, the
  C3 UART's and the driver's state, the PLIC and the engine's clock and
  fault-loop detector. fuzz_boot_check.py (percommit `fuzz-boot`) runs
  both in 88 s on Debug.

  The gate (Debug against this commit's ReleaseFast, a fresh worktree):
  0 failed, 0 skipped in 28 min -- `fuzz` 15 of 15 (FZ-1's numbers and
  the Cortex-M parser campaign unchanged by the fuzz restore's new
  fields), `fuzz-boot` 2 of 2 in 101 s, trace 117 identical, snapshot
  117 restore exactly, snapboot 6 identical, python 55 passed.

  Findings, not fixed:
  - Snapfile provenance hashes the machine file, image and plugins, not
    the files a machine file names besides them (`bios`, `dtb`, now
    `initrd`): a snapfile restored after one of those changed is not
    refused. The check takes its snapshot fresh each run.
  - Linux execs cost ~190k instructions, most of it the kernel's console
    and tty path; at RV32 Linux's ~25-45 MIPS that is the rate. A
    coverage filter (the target's pages only) would keep the kernel's
    interrupt-timing edges out of the map; the queue stayed small here
    (5 finds) without one.
  - Still single-core (FZ-1's limit), and M10f's `passthrough` inference
    is untouched: neither was needed.

### M24 — RISC-V for real-world binaries (proposed 2026-11-24)

§4's M13 "not in scope" list, now that RV64 exists: what compilers emit
and distributions ship.

- **RVF-1. F and D**, on QEMU's softfloat semantics (NaN boxing, the
  fflags, rounding modes, fcvt's saturation), with mstatus.FS dirty
  tracking; lifted through the IR's float ops as A64's and x86's are.
  The disassembler and the fuzz differ grow them.
- **RVF-2. Zba, Zbb, Zbs** (and Zicond, Zicntr) as QEMU's rv64 enables
  them by default.
- **RVF-3. An RV64GC Linux**: build_riscv64.sh with a hard-float
  userland, booting to a shell with its console QEMU's, fingerprinted;
  the arch suites gain t_fp and t_bitmanip tests.
- **RVF-4. H (hypervisor)**, if the above lands cleanly: two-stage
  translation, VS/VU modes, the h* CSRs; acceptance a KVM-in-guest boot
  of a nested kernel. V (vector) stays out of scope, unless asked.

Acceptance: RVF-1..3 -- the RV64 suite and fuzz differ cover F/D/B with
0 differing; the RV64GC Linux console identical to QEMU's.

**Design (2026-11-24).** The oracle is QEMU 11.1.1's target/riscv
(trans_rvf/rvd/rvb.c.inc, fpu_helper.c, csr.c) and fpu/softfloat on the
float_status RISC-V sets up; read from its source, confirmed by tests.

- **New harts, the old ones untouched.** The pinned `rv32`/`rv64` harts
  (oracle_riscv.py's CPU strings with F, D and B off) stay as they are,
  so every existing trace, console and fingerprint stays. New models
  `rv32gc` and `rv64gc` are QEMU's default rv32/rv64 less what ladybug
  does not model (H, Zfa, Zicbo*, Zawrs, Sstc, Svadu, Sv57) plus
  Zicond (not a QEMU default; turned on): misa ACDFIMSU, F, D, Zba,
  Zbb, Zbc, Zbs, Zicond, Zicntr, Zihpm. oracle_riscv.py gets `GC_CPU`
  and `GC_CPU64` for them. A machine file names one with `"cpu"`; its
  `"arch"` may say `rv32gc`/`rv64gc`. The ESP32-C3 stays RV32IMC: F/D
  encodings illegal, as the fork's FS-off mstatus makes them.
- **State.** f0-f31 are 64-bit IR globals (FLEN 64 on both XLENs, as
  QEMU's virt harts have D); fflags is an i32 global in RISC-V's bit
  layout; frm lives with the CSRs. mstatus.FS is writable on an F hart;
  SD reads as FS == Dirty (QEMU's add_status_sd); sstatus shows both.
- **The block key.** As QEMU's TB flags carry FS and its translator
  caches frm: the mode word gains FS (bits 3:2) and frm (6:4). FS Off
  makes every F/D instruction (and fflags/frm/fcsr) illegal at decode;
  frm is known at translation, so a dynamic rounding mode is a constant
  -- an invalid one (5-7), or a static rm of 5 or 6, raises the illegal
  instruction QEMU's set_rounding_mode helper raises, at run time (so
  the clock does not count it, as a CSR's refusal). frm and FS change
  only through CSR writes, which end the block, and through FP
  instructions marking FS dirty, which the next block's key sees.
- **Dirty tracking** as QEMU's: an instruction that writes an FP
  register marks FS dirty after it (once per block while the key says
  not dirty, `HelperId.fs_dirty`); FEQ/FLT/FLE and FCVT to an integer
  mark it only when they raise a flag fflags did not have
  (riscv_cpu_check_fflags); writes to fflags/frm/fcsr mark it.
- **The arithmetic** through the IR's FP ops, as A64 lifts them, with
  `FpAttr.rv` asking for the RISC-V flavour of the softfloat (additive:
  ARM's paths unchanged): the default-NaN mode (QEMU's
  set_default_nan_mode(1): every NaN result is canonical), tininess
  after rounding, the rounding mode from `FpAttr.round` (RMM = ties
  away, for arithmetic too), FCVT to an integer giving the largest value
  for a NaN (QEMU's parts_float_to_sint/uint), and FMIN/FMAX as IEEE
  754-2019 minimumNumber/maximumNumber (priv 1.11+). The flags come back
  in FPSCR's layout and are turned around into fflags' (rbit, shift).
  FMSUB/FNMSUB/FNMADD negate operands before the fused op, as QEMU's
  negate_c/negate_product flags do. NaN boxing: a single operand that
  is not boxed reads as the canonical NaN (check_nanbox_s); results are
  boxed; FSGNJ* keep the box of rs1/rs2 as QEMU's deposit does; FMV.X.W
  and FSW take the low word as it is. FCLASS is a pure helper.
- **B and Zicond** as IR integer ops (clz/ctz/ctpop, rotl/rotr, bswap,
  andc/orc, movcond); ORC.B and CLMUL/CLMULH/CLMULR as pure helpers.
- **Trace.** A machine file's `"fpu"` adds the F state to each trace
  line (`fflags frm fcsr f0-f31`, QEMU's `-d cpu,fpu` dump);
  oracle_riscv.py --fpu converts QEMU's. Without it the line is as
  before.
- **Checks.** tools/riscv_disas_diff.py: F/D against capstone; what
  capstone 5 does not decode (B, Zicond, some rm forms) against LLVM's
  llvm-objdump. tools/riscv_fuzz_diff.py can only use unicorn (QEMU
  5.0) for the integer ISA; it gains `--oracle qemu` (QEMU 11 with the
  gc hart, `-d cpu,fpu`), and `--fp` and `--bitmanip` program kinds
  (random F/D/B words over edge-value registers, FS on, every rounding
  mode), compared after every instruction, FP state included.
- **Tests.** tests/firmware/riscv's t_fp (F and D at both XLENs: every
  op, flags, rounding modes, NaN boxing, FS Off and dirty, invalid rm)
  and t_bitmanip (Zba/Zbb/Zbc/Zbs/Zicond), built -march=..gc_zb.., run
  on riscv(64)-virt-bare-gc.json against QEMU with the gc CPU, the trace
  with the F state.
- **RVF-3.** firmware/build_riscv64gc.sh: build_riscv64.sh's Buildroot
  for rv64gc/lp64d (the tree on a tmpfs), an overlay init script doing
  double arithmetic in busybox awk; machines/riscv64gc-virt-linux.json
  with QEMU's DTB for the gc hart (riscv,isa lists F, D, Zb*: the
  kernel patches in its Zbb string functions); the kernel check's
  fingerprint of the first 20M instructions and the console to the
  shell prompt, against QEMU.

**Results (2026-11-27).** RVF-1, RVF-2 and RVF-3 done (RVF-4 since: see
its results below); RVF-4 (H) not done then -- left for a milestone of its own (two-stage translation, VS/VU,
the h* CSRs and a nested kernel are bigger than what remained), and V
stays out.

- **RVF-1/2.** t_fp and t_bitmanip at both XLENs: UART QEMU's, and the
  trace with the F state identical for 300000 instructions (t_bitmanip on
  RV32 runs 138467 to its end) -- arch-riscv and arch-riscv64 run them.
  riscv_disas_diff.py --gc, 60000 words: RV32 39902 match, 0 differ (831
  capstone-only words: RV32's shifts by 32-63, the x0 hints, as before);
  RV64 39916 match, 0 differ; ~5200 a run judged by llvm-objdump. The
  plain RV32/RV64 checks unchanged (0 differ). riscv_fuzz_diff.py
  --oracle qemu --fp --bitmanip: 0 programs differing (first runs: 20 x
  60 instructions at each XLEN; the gate's 30 per XLEN).
- **RVF-3.** firmware/build_riscv64gc.sh builds in ~35 min on tmpfs;
  OpenSBI comes out byte for byte build_riscv64.sh's (the ABI does not
  reach it). The console to the shell -- the awk lines, every timestamp
  -- is QEMU's byte for byte on the first boot (riscv64gc-virt.*.console);
  the first 20M instructions agree with QEMU's streamed trace line for
  line (percommit riscv64gc-kernel by fingerprint).
- **QEMU's ways, confirmed by tests:** FS goes Dirty after FEQ/FLT/FLE or
  FCVT-to-int only when a flag new to fflags is raised, so an inexact
  FCVT with NX already set leaves Clean; FSFLAGS/FSRM/CSRW to the F CSRs
  dirty; FSW, FMV.X.W, FCLASS do not. A refused rounding mode is raised
  by a run-time helper (the clock does not count it). Exact conversions
  (FCVT.D.S/W/WU) still check rm. Capstone 5 decodes FCVT.D.S/W/WU only
  with rm 000 and none of B or Zicond; LLVM 23 prints the others with
  `, dyn` etc. Buildroot's busybox awk has no libm (the init script's
  roots and series are by hand).
- **Gate** (Debug vs a ReleaseFast reference, fc85e14+): 0 failed, 0
  skipped; arch riscv 17/17, riscv64 19/19; riscv(64)-gc-fuzz 30
  programs each, 0 differing; riscv64gc-kernel 20M agree; every existing
  trace, fingerprint and console unchanged.
- **Not done:** H (RVF-4); Zfa, Zfh, Zicbo*, Zawrs, Sstc, Svadu stay off
  on the gc harts; the GDB stub has no F registers; no 32-bit (rv32gc)
  Linux image -- the RV32 gc hart is covered by the arch suite, the disas
  check and the fuzz differ only.

**RVF-4 design (2026-11-28).** The oracle is QEMU 11.1.1's target/riscv
with `-cpu rv64,h=on` (oracle_riscv.py's `H_CPU64`: GC_CPU64 with h=on;
the device tree's ISA string gains only `h`, no Smstateen, no AIA).

- **A new hart, the others untouched.** Model `rv64gch` (misa A C D F H I
  M S U, 0x80000000001411ad): `lift.Options.h` decodes HLV/HLVX/HSV and
  HFENCE (illegal without it, as before); every H path in cpu.zig is behind
  `hasH()`, comptime false on RV32 (H is RV64-only here: no mstatush/
  htimedeltah/hedelegh), so the rv32/rv64/gc/ESP32-C3 harts run the code
  they ran. machines/riscv64-virt-bare-h.json names it.
- **State as QEMU keeps it** (`Csr.h`, `Hyp`): the h*/vs* CSRs, mtval2,
  mtinst, V, and riscv_cpu_swap_hypervisor_regs' model -- while V=1 the
  S-level registers (sstatus's bits of mstatus, stvec, sscratch, sepc,
  scause, stval, satp) hold the guest's and `*_hs` the hypervisor's;
  swapped on every change of V (traps, MRET with MPV, SRET with SPV).
  QEMU's guest_phys_fault_addr is a field too: cleared by each slow-path
  translation (its tlb_fill), set by a G-stage fault, and written to
  htval/mtval2 by *every* trap to HS/M, as QEMU does.
- **The block key** gains V (bit 7), and FS in it is min(mstatus.FS,
  mstatus_hs.FS) in V (QEMU's TB flags); fs_dirty marks both in V.
- **Translation** (walkH/translateH, a port of get_physical_address and
  riscv_cpu_tlb_fill): the VS stage (vsatp, or satp while V=1) with each
  table address through the G stage (Sv39x4/Sv48x4 from hgatp, every
  access a U-mode one, the root index two bits wider); MXR from the
  stage's status, vsstatus for MPRV+MPV, mstatus_hs over both in V; SUM
  from vsstatus for MPRV+MPV and HLV; A/D set by the walk except in a
  guest's VS stage, where henvcfg.ADUE (read-only 0 without Svadu) makes a
  clear A/D a page fault. Faults as raise_mmu_exception: guest-page faults
  20/21/23 (an instruction one only with V=1 -- HLVX's G-stage fault is a
  12), htval/mtval2 the GPA >> 2, a G-stage fault on a VS PTE `indirect`
  (htinst 0x3000), htinst/mtinst otherwise riscv_transformed_insn (its
  double shift of HLV's size included). The fast path's probe uses the same
  walk without writing.
- **Traps** (trapH: riscv_cpu_do_interrupt): M, HS or VS by medeleg/
  mideleg and hedeleg/hideleg; hstatus.SPV/SPVP/GVA; mstatus.MPV, and GVA
  set (never cleared) when V and tval != 0 -- illegal and virtual
  instruction traps included; VS interrupts as S ones. Interrupts without
  AIA (pendingInterruptH): M, then HS, then VS, each the lowest-numbered
  pending (riscv_cpu_pending_to_irq's ctz).
- **CSRs** (csrCheckH: riscv_csrrw_check): predicate then privilege; HS
  one above S; from V, S/H-level CSRs a virtual instruction (22), M's
  illegal; counters through hcounteren, satp through VTVM. QEMU's rmw CSRs
  (mie, mip, mideleg, sie, sip, hideleg, hie, hip, hvip, vsie, vsip) take
  (value, mask) as its `op`s do; the rest read-modify-write with the mask,
  none when it is zero. MPV/GVA are not writable through mstatus (QEMU 11's
  write_mstatus mask): V is entered by SRET with hstatus.SPV.
- **Instructions** (systemH, hHlv/hHsv): MRET/SRET/WFI/SFENCE.VMA/HFENCE
  with VTSR/VTW/VTVM; HLV/HLVX/HSV at SPVP through both stages (HLVX a
  fetch), misaligned ones as two translations.
- **Checks.** tests/firmware/riscv's t_hyp (CSRs, swap, VS/VU, virtual
  instructions, delegation, VS interrupts), t_hyp2 (the two stages) and
  t_hyp3 (F in V, WFI in VS, delegation chains, a guest's SSIP, Sv48x4)
  in the riscv64 suite against QEMU; tools/riscv_fuzz_diff.py `--hyp`;
  the KVM boot (linux/riscv_virt.py --h).

**RVF-4 results (2026-11-28).** Done: the H extension on the rv64gch hart,
phase 1 and phase 2.

- **The arch suite.** t_hyp, t_hyp2 and t_hyp3: UART QEMU's and every
  traced instruction QEMU's to the end -- 79974, 185258 and 57097 -- on
  riscv64-virt-bare-h.json against `-cpu H_CPU64`; the riscv64 suite
  22/22 (the other 19 unchanged).
- **The fuzz differ.** riscv_fuzz_diff.py --oracle qemu --hyp: programs
  of 80 random instructions/gadgets starting in M, HS, U, VS or VU, with
  delegation to HS and VS, both of the guest's stages, pages that fault
  in either; 0 programs differing in the gate's 30 (seed 1, 10570
  instructions compared) and seed 5's 30 once the findings below were in. A
  program whose vector the mode cannot fetch ends in a trap loop no
  instruction retires in: QEMU's log stops, ladybug says lockup, and the
  trace is compared to there.
- **KVM in the guest (phase 2).** firmware/build_riscv64h.sh (~15 min on
  tmpfs; pinned: OpenSBI is build_riscv64.sh's byte for byte, Image
  a9209091...) -- Linux 6.12.47 with KVM built in, kvmtool, and the
  kernel itself as the guest. The host finds H ("kvm [1]: hypervisor
  extension available", Sv48x4, 14 VMID bits), init boots the guest under
  lkvm (1 vCPU, 64 MiB, kvmtool's 8250), the guest prints its banner
  through earlycon and boots to its panic (no root file system), lkvm
  exits, the shell answers. The whole session -- 26049 bytes, every
  timestamp of host and guest -- is QEMU's byte for byte
  (linux/expected/riscv64h-virt.{qemu,ladybug}.console): 39 s on the
  ReleaseFast build, 5 s on QEMU.
- **QEMU's ways, confirmed by tests:** MPV and GVA are not writable
  through mstatus (QEMU 11's write_mstatus mask), so V is entered only by
  SRET with hstatus.SPV or a return from a trap that left V; GVA is set,
  never cleared, by any trap from V to M with a nonzero tval -- illegal and
  virtual-instruction traps included; hstatus keeps every bit written but
  HUKTE and HUPMM (VSXL reads 2), vsstatus every bit (OR-ed into mstatus
  on the swap), htinst ignores writes; hvip reads all of mip (QEMU's
  alias mask with hvien 0); htval/htinst are written by every trap to HS,
  a VS one too (htval 0); a guest's VS stage cannot set A or D (henvcfg.
  ADUE reads 0 without Svadu) -- a page fault -- while HS's HLV walk sets
  them; HLVX's G-stage fault outside V is an instruction page fault (12);
  riscv_transformed_insn shifts HLV's size twice. The interrupts of an H
  hart are taken lowest-numbered first (QEMU without AIA: ctz).
- **Found by the fuzz differ:** (1) the counters only agree on -icount
  time (the oracle runs QEMU with it); (2) htval and mtval2 report
  QEMU's guest_phys_fault_addr, which only tlb_fill clears -- so whether a
  trap reports a stale G-stage fault address depends on QEMU's softmmu TLB
  missing. The H hart models that TLB (`QTlb`: per mmu_idx, 256 entries
  direct-mapped, an 8-entry victim TLB, each page's prot with QEMU's
  write-after-D rule and PMP's; flushed where QEMU flushes: V changes,
  satp/vsatp/hgatp, the fences, PMP, MXR) and clears the field only on
  what would be a miss -- and a satp/vsatp/hgatp write that changes
  nothing flushes nothing (QEMU's legalize_xatp); (3) a random HLV address landing where QEMU's virt
  has a device (flash, PCIe, virtio) and the bare machine nothing: the
  differ now draws HLV/HSV bases from its own pages.
- **Gate:** arch-riscv64 22/22; riscv64-h-fuzz (30 programs, 0
  differing); riscv64h-kvm (the console, ReleaseFast); riscv64h-kernel
  (the first 20M instructions by fingerprint, recorded from QEMU's stream:
  ladybug agreed line for line). Full gate (Debug vs a ReleaseFast
  reference, 89 checks): 0 failed, 0 skipped after the last fix -- the
  first full run's two failures were riscv64-h-fuzz (the unchanged-satp
  flush, fixed) and esp32-isa's t_smp (an ESP32 two-core timing flake,
  untouched code; 4/4 alone), its skip riscv64h-kernel before its
  fingerprint; those and the RISC-V checks rerun: all pass.
- **Findings, other harts (not changed: their traces must stay):**
  without AIA QEMU 11 takes the lowest-numbered pending interrupt of a
  level (riscv_cpu_pending_to_irq's ctz), where the rv32/rv64/gc harts'
  IP.order takes MEIP before MSIP/MTIP and SEIP before SSIP/STIP -- the
  same only while one is pending at a time; QEMU's write_mstatus takes
  SXL and UXL from any value with the field nonzero (3 as 2), the other
  harts keep UXL for 3 and never write SXL; check_ret_from_m_mode's
  instruction access fault for an MRET below M with no PMP rule is every
  QEMU 11 hart's, not only the ESP32-C3's; a CSRRS/CSRRC whose rs1 holds 0
  writes nothing in QEMU (its write mask is the value), so e.g. `csrrs x0,
  fcsr, t0` with t0 = 0 leaves FS as it is, where the other harts write
  (and dirty); sie/sip of a non-H hart with VS bits in mideleg show them,
  QEMU's mask them with S|LOCAL.
- **Not done:** RV32 H (mstatush's MPV/GVA, htimedeltah, hedelegh; the
  hart is RV64's only); AIA (hvien, hvictl, hviprio, IMSIC guest files:
  GEILEN is 0, hgeie/hgeip read 0), Sstc's vstimecmp, Svadu's ADUE,
  Ssdbltrp, Smstateen -- all off in QEMU's rv64 with h=on as pinned; the
  model of QEMU's TLB is its default size (QEMU resizes it on real time,
  which no emulator can follow -- a long guest whose trap reads htval or
  mtval2 after a TLB-size-dependent miss may differ); HLV goes through the
  tables every time where QEMU's softmmu TLB may hold a stale entry until
  HFENCE (a guest that skips the fence sees different data); the GDB stub
  has no H CSRs; the guest Image in the initramfs is Buildroot's first
  kernel build (with the placeholder initramfs it boots far enough to
  panic on).

### M25 — Multiple cores and ARM, finished (proposed 2026-11-24)

M19's and M20's EL2/EL3 not-done lists.

- **MC-1. GICv3 redistributors for several CPUs**, so armsr armv8 on the
  GICv3 machine boots with two CPUs (today a GICv3 machine with
  `"cpus"` > 1 is refused).
- **MC-2. SMP on ARMv7-A** (armsr armv7, two CPUs) and **Xtensa** (if a
  QEMU board with two dc233c/lx-family cores exists to compare with).
  MIPS stays out: the Malta's CPS/CM and GIC are out of scope (M19).
- **MC-3. The turn end QEMU takes at OpenSBI's first UART RBR read**
  (M19's first difference): find what ends it in QEMU's rr loop and
  model it, so the two-hart RISC-V consoles are QEMU's to the timestamp.
- **MC-4. GICv2m** (virt's MSI frame): armsr's "Invalid MSI base SPI"
  goes away; with it the ARM consoles should come closer to QEMU's
  timestamps -- the remaining differences listed here.
- **EL-1. The GICv2 virtual interface (GICH/GICV)** and HCR_EL2's
  TVM/TRVM/TID traps: KVM inside the guest. Acceptance: the armsr armv8
  kernel with KVM enabled runs a nested guest kernel to its first
  console line, in step with QEMU.
- **EL-2. AArch32 at EL0** under an A64 kernel (32-bit user processes).
  Secure EL2 and separate Secure/Non-secure physical address spaces
  stay out unless asked.

**Design (2026-11-27).** Read from QEMU 11.1.1's source (hw/intc/
arm_gicv3*.c, arm_gicv2m.c, accel/tcg/tcg-accel-ops-rr.c, util/async.c,
chardev/char-fe.c, hw/char/serial.c and pl011.c). The phases in the
order they are done:

- **MC-1.** The GICv3 grows the GICv2's per-CPU shape (M19): one `Gic`
  per core with the redistributor (SGI/PPI state, ICC_* interface) its
  own and the distributor's SPI state kept the same in all (`share`,
  which on a GICv3 carries the SPIs' active bits and GICD_IROUTER as
  well -- QEMU's GICv3 keeps one active bit per SPI, unlike its GICv2).
  The redistributor region is one frame pair per core (0x20000 each, as
  `virt` lays them out), an access going to the frame's core, not the
  accessing one. GICR_TYPER is QEMU's: affinity in [63:32], CommonLPIAff
  1, Processor_Number the core's index, Last on the last frame (no PLPIS:
  ladybug has no ITS/LPIs, as on one core). An SPI goes to the core whose
  affinity GICD_IROUTER names (Interrupt_Routing_Mode ignored, as QEMU's
  gicv3_cache_target_cpustate does; no such core: to none); ICC_SGI1R/
  SGI0R/ASGI1R reach the cores the affinity and target list name, or all
  but the writer with IRM, and only when the SGI's group is the one the
  register generates (QEMU's gicv3_redist_send_sgi under DS=1: SGI1R
  group 1, SGI0R and ASGI1R group 0). machines/virt-a57-gicv3-linux-smp2
  .json with QEMU's `-M virt,gic-version=3 -smp 2` tree;
  armsr_armv8.py `--gic 3`; gate `a64-smp-gicv3-kernel` (20M lines'
  fingerprint, as a64-smp-kernel).
- **MC-4.** The GICv2m frame (`interrupt_controller.msi_base`, virt's
  0x08020000): MSI_TYPER (base SPI 80 = 32 + virt's 48, 64 SPIs),
  MSI_IIDR ('Q' << 20), the ID words zero, MSI_SETSPI_NS pulsing the SPI
  it names (qemu_irq_pulse). Every armsr armv8/armv7 virt machine file
  with a GICv2 gets it (QEMU's virt always has the frame with a GICv2).
- **MC-3.** QEMU ends the running vCPU's turn whenever a bottom half is
  scheduled under -icount: aio_bh_enqueue calls icount_notify_exit, which
  is qemu_cpu_kick(current_cpu) -- rr's cpu_exit, the TB ends after the
  instruction and rr moves to the next CPU with the exit request left set.
  qemu_notify_event schedules such a bottom half, and
  qemu_chr_fe_accept_input calls qemu_notify_event: every 16550 RBR read
  (FIFO on or off, outside loopback, DLAB clear) and every PL011 DR read
  does it. So OpenSBI's first RBR read ends hart 0's turn. Modelled as a
  device's `dev:notify_event()` (Lua; plugins' Instance.notifyEvent):
  the kick deadlineArmed already gives (M19), unconditional. Nothing in
  session.zig's scheduler changes.
- **MC-2.** SMP on the A32 (ARMv7-A) core as on A64: MPIDR, the banked
  GICv2, PSCI CPU_ON over HVC, WFE/YIELD ending the turn, TLBI's IS
  forms; machines/virt-a15-linux-smp2.json, armsr_armv7.py `--smp 2`.
  Xtensa: QEMU 11.1.1's xtfpga boards (lx60, lx200, ml605, kc705) take
  `-smp N` (max 32) with the MX interrupt distributor (hw/xtensa/
  mx_pic.c, on each core's ERI) and RunStall for the secondaries; sim
  and virt too, without the MX. Linux cannot use it on dc233c (Xtensa
  SMP needs XTENSA_VARIANT_CUSTOM with MX), so the comparison would be
  a bare-metal suite on lx60 -smp 2: the MX model, PRID per core, the
  static vector select. It waits for ESP-2, which brings the Xtensa
  cores to M19's scheduler (src/arch/xtensa, session.zig).
- **EL-2.** AArch32 at EL0 under an A64 EL1: PSTATE.nRW, SPSR.M[4],
  exceptions from AArch32 EL0 to AArch64 EL1 (ESR's AArch32 classes, the
  register mapping x0-x14 = r0-r14 for EL0's view), ERET to AArch32,
  the A32/T32 decoders driven from the A64 core. Checked with a 32-bit
  static binary on armsr armv8 against QEMU.
- **EL-1.** GICH/GICV (the GICv2 virtualization extensions: list
  registers, maintenance interrupt PPI 25, the virtual CPU interface),
  HCR_EL2.TVM/TRVM/TID* traps with EC 0x18's ISS; acceptance a nested
  kernel's first console line under KVM in the guest, in step with
  QEMU. Last; if time runs out, left here as not done.

**Done (2026-11-28): MC-1, MC-4, MC-3, MC-2.** EL-2 and EL-1 not done
(below). Consoles are compared with tests/firmware/linux/expected's QEMU
transcripts, timestamps stripped for the text and then line by line for
the timestamps of the lines both have.

- *MC-1* as designed (a/gic.zig `createV3(.., cpus)`, `redistOf`,
  `redistTyper`, `iccSgi(v, g1)`). Found on the way: QEMU's
  id_aa64pfr0_read sets ID_AA64PFR0.GIC (and ID_PFR1.GIC) with a GICv3,
  which ladybug did not: Linux's "CPU features: detected: GIC system
  register CPU interface" now prints, single core too; GICD_TYPER gains
  A3V and No1N (QEMU's). machines/virt-a57-gicv3-linux-smp2.json (QEMU's
  `virt,gic-version=3 -smp 2` tree, expected/
  armsr-armv8-virt-gicv3-smp2.dts) boots to a shell: "GICv3: CPU1: found
  redistributor 1 region 0:0x00000000080c0000", /proc/cpuinfo 2. Against
  QEMU's -icount shift=4 console (expected/armsr-armv8-gicv3-smp2.*):
  timestamps equal on 56 of 160 common lines, the first different at
  QEMU's line 63 (Mount-cache, 2 us). What remains is the ITS: QEMU's
  virt,gic-version=3 has one (GICD_TYPER.LPIS, its own MMIO frame and
  command queue, the LPI property and pending tables in guest memory),
  and Linux allocates its tables and creates the MSI domains; ladybug has
  no ITS, so Linux says "its@8080000: unable to locate ITS domain" three
  times instead, and the 28K Memory-line difference all armsr boots have.
  Gate: a64-smp-gicv3-kernel (20M lines, ladybug's own as M19's), snapboot
  armv8-gicv3-smp2.
- *MC-4* as designed (a/gic.zig `addV2m`, `"msi_base"` on all nine virt
  GICv2 machine files). "GICv2m: range[mem 0x08020000-0x08020fff],
  SPI[80:143]" is QEMU's line now, on armv8 and armv7, one core or two.
  armsr armv8 with two CPUs (the -icount shift=4 machine): timestamps
  equal on 53 of 154 common lines (50 before), the first different moves
  from QEMU's line 53 (Mount-cache) to 55 ("/cpus/cpu-map: empty cluster",
  1 us early). The remaining differences, all the same on one core: the
  Memory line (28K more reserved on QEMU), the PL061 GPIO at 0x09030000,
  the PCIe host (gpex: ECAM, "pci 0000:00:00.0: [1b36:0008]"), the 32
  empty virtio-mmio slots (QEMU's answer magic "virt", version 2, device
  0; ladybug's read 0: "Wrong magic value"), none of which ladybug models;
  past the shell prompt the consoles part on kmodloader timing.
- *MC-3* as designed: `dev:notify_event()` (device.zig
  `Instance.notifyEvent`), called by ns16550.lua's RBR read and uart.lua's
  PL011 DR read. No scheduler change: a notify is `deadlineArmed` at
  clock 0, the kick M19 already had. ladybug's hart 0 now ends its first
  turn after instruction 905532 (OpenSBI's first RBR read), and hart 1
  runs its reset ROM and 416 instructions of OpenSBI before hart 0 goes on
  at 905948 (pc 80012838) -- what M19's -d exec trace showed QEMU doing.
  The consoles' first timestamp difference does not move: RV32 still at
  QEMU's line 120 (ASID allocator, 1 us; 59 of 151 timestamps equal, 61
  before), RV64 at line 133 (72 of 189, unchanged). Not found: what QEMU
  does differently next. QEMU's own -smp 2 boot is not repeatable either:
  of three runs of riscv_virt.py --smp 2 on QEMU 11.1.1 two reproduced the
  reference console exactly and one differed from line 129. A turn-list
  TCG plugin (an insn callback logging vCPU changes) was tried and given
  up: under rr its vCPU index flips inside one core's code (OpenSBI's
  function at 80004684, which ladybug shows hart 0 calling), and its own
  slowness changes QEMU's start-up race (resume_all_vcpus's qemu_cpu_kick
  from the main thread landing after 3 of hart 0's instructions in half
  the runs).
- *MC-2*: the A32 core (a/cpu.zig) on M19's scheduler: `Config.index/
  cpus`, `Peers`, `createSecondary` with a banked GICv2, MPIDR
  0x80000000 | index (QEMU's Cortex-A15: the MP format bit, U clear --
  single core too, where ladybug read 0 and Linux's SMP_ON_UP patched the
  kernel to uniprocessor; QEMU's does not), PSCI CPU_ON (queued, carried
  out at the round's top: SVC mode, Thumb by bit 0, r0 the context),
  CPU_OFF, AFFINITY_INFO, a powered-off state no interrupt wakes,
  `hasWork`, `bindSpace`, the TLB maintenance's Inner Shareable forms
  (c8, CRm 3) on every core, WFE and YIELD ending the turn (the shared
  lifter's `Target.smp` and `HelperId.yield`). Found on the way: PLDW (the
  Multiprocessing Extensions' A32 preload for write), which Linux's SMP
  alternatives use once MPIDR says MP, was UNDEFINED in the A32 decoder;
  it is a PLD now. machines/virt-a15-linux-smp2.json (QEMU's -smp 2 tree,
  expected/armsr-armv7-virt-smp2.dts); armsr_armv7.py `--smp 2`.
  It boots to a shell: "CPU1: thread -1, cpu 1, socket 0, mpidr
  80000001", "SMP: Total of 2 processors activated (250.00 BogoMIPS)",
  /proc/cpuinfo 2. Its text against QEMU's -smp 2 boot (expected/
  armsr-armv7-smp2.*) differs only where the one-core boot's does (the
  Memory line, PL061, PCIe, virtio-mmio, kmodloader); the timestamps are
  not comparable (no exact time on A32, and QEMU's armv7 runs on host
  time). The one-core armv7 console with QEMU's MPIDR: 11 of QEMU's lines
  missing from ladybug's (14 before). The v7a, a32, v6m and v8m suites
  still match QEMU's traces (18/18, 6/6, 4/4, 4/4). Gate: a32-smp-kernel
  (20M lines, ladybug's own), snapboot armv7-smp2.
  Xtensa: see the design above; not done here.

*Not done.* **EL-2** (AArch32 at EL0 under an A64 kernel) and **EL-1**
(GICH/GICV, HCR_EL2.TVM/TRVM/TID traps, KVM in the guest): not started,
each larger than the four phases above together. What EL-2 needs, as
read: the A64 core running the shared A32/T32 lifter with a `Layout` over
its own state (r0-r14 as x0-x14, NZCV, D0-D31 over V0-V15's halves),
PSTATE.nRW in the block key, the helpers an A32 EL0 calls (SVC as EC
0x11, the CP15 user registers TPIDRURW/TPIDRURO and their EC 0x03/0x04
traps, UNDEFINED as EC 0), exceptions from AArch32 EL0 to AArch64 EL1
(ELR the A32 pc, SPSR with M[4], T and IT) and ERET back, aborts with the
AArch32 ISS, the AArch64 EL1&0 regime translating 32-bit VAs; acceptance
needs a 32-bit static binary typed into the armsr armv8 shell (the
initramfs is in the Image). EL-1 needs, beyond M20's EL2: the GICv2
virtualization extension (GICH list registers, the maintenance interrupt,
GICV as a CPU interface over them, the virtual timer's EL2 view), the
TVM/TRVM/TID* traps with EC 0x18's ISS (the lifter's helpers are not
given the register number), and a kernel built with KVM plus a nested
guest image. Also not done: the GICv3 ITS (MC-1's remaining difference),
QEMU's virt devices ladybug lacks (PL061, gpex, virtio-mmio's empty
slots), exact time on the A32 core (so armsr armv7 two-CPU timestamps
are not comparable with QEMU's -icount), Xtensa SMP (after ESP-2), and
D3's two findings: QEMU's GICv2 keeps an SPI's pending bit per target
CPU and ladybug's is shared, and QEMU's PLIC leaves a claimed source with
its line high un-pended until completion while ladybug re-pends it at
the claim. Neither was needed by these phases (Linux's GIC driver
targets each SPI at one CPU, so the per-CPU pending bit should not show
in its boots; the PLIC one was not chased with the RV32 difference
unexplained), so both stay open.

**EL-2, design (2026-11-28).** Read from QEMU 11.1.1 (target/arm/
helper.c's arm_cpu_do_interrupt_aarch64, aarch64_sync_32_to_64/64_to_32,
cpsr_read/cpsr_write; tcg/helper-a64.c's exception_return; tcg/
translate.c's do_coproc_insn and the User-mode UNDEFs; syndrome.h).

- *State.* The A64 core's `State` grows, at its end (A64's offsets stay
  put): `aa32` (PSTATE.nRW), `cpsr_ctl` (M, T, E, IL), `itstate`, `qf`,
  `ge` and `fpscr`. The shared A32/T32 lifter runs on it through a
  `Layout` with two new fields: `stride` 8 (r0-r14 are the low words of
  x0-x14) and `pc` (r15 is the low word of the PC). D0-D31 are V0-V15's
  halves already (S<n> at v + 4n). No copy on the way in: QEMU's
  sync_64_to_32 is what the layout is; on the way out (any exception from
  AArch32) x0-x30 are truncated to 32 bits -- QEMU's sync_32_to_64 gives
  x15-x30 from the banked registers, which are what sync_64_to_32 left,
  truncated, and EL0 cannot change -- and FPSCR goes back into FPSR/FPCR.
- *Key.* `lift.MODE_AA32` (bit 16) over the A32/T32 lifter's own mode
  word (ITSTATE, Thumb, FP-ready, BE); `MODE_AA32_IL` for PSTATE.IL. The
  engine's live state at every exit gains the three words `mode` reads.
- *Helpers.* The A32 lifter's calls are moved past A64's table (one
  combined table), and the core's AArch32 helpers implement them: SVC (EC
  0x11, imm16, IL clear for 16-bit), BKPT (EC 0x38), UNDEFINED (EC 0,
  syn_uncategorized: IL always set) for what User mode may not do (SPSR,
  exception returns, LDM/STM ^, SRS/RFE, HVC, CP15 registers EL0 has no
  access to), WFI trapped by nTWI/HCR/SCR (EC 0x01, AArch32 syndrome),
  CP15 at EL0 mapped onto the AArch64 registers (TPIDRURW/URO, the timer's,
  the CP15 barriers) with the timer traps as EC 0x03/0x04, VFP/NEON with
  the EC 0x07 trap, FPSCR only at EL0 (VMRS/VMSR of anything else
  UNDEFINED, as QEMU). An exception at the instruction must have the
  instruction's own ITSTATE in SPSR, which the state no longer holds (the
  lifter writes the next one right after `insn_start`): a post-pass
  appends it (and the pc, where the call has none) to the calls that can
  raise one. SVC's and a trapped WFI's SPSR take ITSTATE after the
  instruction, as QEMU's do.
- *Exceptions.* From AArch32 EL0 to EL1 at VBAR + 0x600 (EL2: HCR_EL2.RW
  picks 0x400/0x600; EL3 SCR_EL3.RW); SPSR is the CPSR (QEMU's
  cpsr_read_for_spsr_elx). ERET with SPSR.M = 0x10: legal on a core whose
  ID_AA64PFR0.EL0 is 2; the CPSR from SPSR (A/I/F into DAIF, D kept), PC
  from ELR with bit 0 (T) or bits 1:0 cleared, SP_EL0 current. Aborts:
  taken to EL1 they carry no ISV (QEMU's merge_syn_data_abort), so the
  AArch32 abort syndrome is A64's.
- *Trace.* After an instruction that leaves the core in AArch32 the line
  is QEMU's AArch32 dump: `pc r0..r12 sp lr cpsr` (oracle_a64.py parses
  QEMU's R00=..PSR= dumps into the same).
- *Checks.* arch/a64 t_aa32: an AArch64 EL1 harness ERETs to an A32/T32
  program (aa32_user.S, assembled for ARMv7-A and included as a blob)
  that runs ALU, multiply/divide, MSR/MRS APSR, SVC from both states, the
  thread ID registers, a Data Abort, UNDEFINEDs (one in an IT block),
  VFP, NEON, SETEND, the exclusives, an SVC in an IT block, BKPT, a
  trapped WFI and Thumb-2; run_arch compares it with QEMU, trace and UART.
  Linux: the armsr armv8 OpenWrt Image has no CONFIG_COMPAT (no [vectors],
  [sigpage] or armv8l; a 32-bit program gets ENOEXEC), so
  firmware/build_arm64.sh builds one -- Buildroot 2025.11.3 (pinned),
  Linux 6.12.47, build_tfa.sh's small virt configuration less OP-TEE,
  with COMPAT (and KVM, for EL-1) -- booted on virt-a57-linux.json as
  armsr_armv8.py boots OpenWrt's; linux/arm64_aa32.py types a 32-bit
  static program (linux/compat32/hello32.S) into its shell and compares
  console and the process's AArch32 instructions with QEMU's (gate
  `a64-aa32-linux`).

**Done (2026-11-28): EL-2**, as designed. t_aa32 matches QEMU, UART and
trace (19038 instructions, 105 of them AArch32 lines; nine exceptions
from AArch32 with ESR/ELR/SPSR/FAR as QEMU's, x15-x30 truncated). Under
Linux (firmware/build_arm64.sh's Image, sha256 dcd049e8...): hello32
prints the same (its uname machine is `aarch64`, QEMU's too: this
configuration has no COMPAT_UTS_MACHINE_OVERRIDE) and exits 42; its 1837
AArch32 instructions -- A32, Thumb, nine SVCs, set_tls, VFP, NEON, the
exclusives -- agree with QEMU's line for line. The A64 suite (fingerprints
of its traces unchanged: no A64 line changes) and the v7a, a32, v6m,
dspvfp, v8m, v8m23 and v81m suites still match QEMU. The shared lifter's
SVC call now passes the immediate (the A and M profiles ignore it).

Not done in EL-2: ARMv8's AArch32 additions (LDA/STL and the acquire
exclusives, CRC32, the crypto instructions, VSEL/VRINT/VCVTA and VMAXNM
in A32) are UNDEFINED -- the A32/T32 decoders know ARMv7-A, which is what
the tests and an armv7 userland use; an AArch32 EL1 or EL2 (HCR_EL2.RW or
SCR_EL3.RW clear) is still an illegal return; the data-abort ISS to EL2
for an AArch32 instruction (stage 2 under KVM) is A64's decoder's, so an
AArch32 guest's MMIO abort has none; MSR SPSR at EL0 (UNDEFINED) reports
ITSTATE after the instruction (its call has no argument slot free).
Finding (instrumentation): in an `on_pc` hook `cpu.pc` is the block's
start when the block is AArch32 code on the A64 core (the A32/T32 lifter
writes r15 only at exits; the hook does not restore it per instruction) --
arm64_aa32.py uses the hook's address; whether the A-profile core's hooks
read the same stale pc was not checked.

**EL-1, design and done (2026-11-28).** From QEMU 11.1.1 (hw/intc/
arm_gic.c's virtualization extension, hw/arm/virt.c, target/arm/helper.c's
access functions, cpu.c's VIRQ/VFIQ inputs). Phases, each checked against
QEMU before the next:

- *HCR_EL2's traps* (cpu.zig `hcrSysregTrap`, `hcrSysTrap`): TID1
  (REVIDR, AIDR), TID2 (CTR_EL0 -- at EL0 too, once SCTLR_EL1.UCT lets
  EL0 read it -- CCSIDR, CLIDR, CSSELR), TID3 (all of op0 3, op1 0, CRn 0,
  CRm 1-7), TVM/TRVM (SCTLR, TTBR0/1, TCR, ESR, FAR, AFSR0/1, MAIR, AMAIR,
  CONTEXTIDR; not PAR), TACR (ACTLR), TIDCP (CRn 11 or 15, existing or
  not, before the UNDEFINED), TSW, TPCP and TPU (DC/IC; at EL0 where UCI
  allows) -- EC 0x18 to EL2, QEMU's syn_aa64_sysregtrap ISS. REVIDR_EL1 is
  the model's (QEMU's A53: 0x100). TTLB (TLBI) and TID0 (AArch32 only)
  are not done. Check: arch/a64 t_el2c.
- *GICH/GICV* (gic.zig `Virt`, `addVirt`; machine-file `hyp_base`,
  `vcpu_base`): four list registers (and QEMU's spare fifth cell), VTR
  0x90000003, VMCR, MISR, EISR, ELRSR, APR; GICV's CTLR, PMR, BPR, IAR
  (the pending LR of the lowest priority value, its group priority into
  APR), EOIR (drop; with EOImode 0 deactivate, or EOICount), RPR, HPPIR,
  ABPR, APR, IIDR, DIR; HW list registers deactivating the physical
  interrupt (without a physical update, as QEMU). The virtual IRQ/FIQ
  feed the A64 core beside HCR_EL2.VI/VF; MISR drives PPI 25. As in QEMU,
  only GICH/GICV accesses recompute them. Check: arch/a64 t_vgic (list
  registers, priorities, SGI source, EOImode 1 with DIR, EOICount, the
  maintenance interrupt taken at EL2).
- *KVM in the guest.* firmware/build_arm64.sh builds, beside EL-2's Image,
  kvm/Image: the same kernel (now with an 8250 for kvmtool's console) with
  Buildroot's kvmtool and Image as /root/guest.Image. machines/
  virt-a57-el2-linux.json is QEMU's virt,virtualization=on -m 512 (its
  tree dumped: machines/virt-a57-el2-linux.dtb, source tests/firmware/
  linux/expected/arm64-virt-el2.dts), entered at EL2, PSCI over SMC.
  linux/arm64_kvm.py boots it on QEMU and ladybug, logs in, runs `lkvm run
  -k /root/guest.Image -m 128 -c 1 --console serial`, and compares the
  console up to the guest's first line ("Booting Linux on physical CPU
  0x0000000000 ...") with timestamps taken out: 115 lines, the same
  (KVM: "Hyp nVHE mode initialized successfully", "vgic interrupt IRQ9").
  ladybug gets there in 22 s (ReleaseFast), QEMU in 2 s. Gate
  `a64-kvm-linux`. Nothing beyond the traps and the GIC was needed: M20's
  EL2, stage 2 and its abort syndromes carried KVM's world switch and
  kvmtool's MMIO.

Not done in EL-1: "in step" is the console's text, not its timestamps or
a trace (QEMU runs this on host time; under -icount the nested boot was
not tried); the guest past its first line (how far it gets on either was
not followed); QEMU given the dumped tree back with -dtb prints nothing
(not chased; it makes its own, differing only in its random seeds); a
GIC reset does not keep GICH_APR as QEMU's does; ISR_EL1 does not show
the GIC's virtual IRQ; the GICv3's virtualization (ICH_* registers) is
not modelled; HCR_EL2.TTLB.

Gate (2026-11-28, after EL-1): 0 failed, 0 skipped; the arch line a64
23/23 (t_aa32, t_el2c, t_vgic new), every other suite and every kernel
fingerprint as before; a64-aa32-linux and a64-kvm-linux PASS.

### M26 — Speed (proposed 2026-11-24)

M12.P made ladybug fast enough; M14-M25 added architectures without
measuring them. OP-TEE's xtest took 59 min on ladybug against 9 on QEMU.

- **SP-1. Measure.** tests/firmware/bench.py across every Linux boot
  (armsr v7/v8, Malta, RV32/RV64, x86 microvm, Xtensa, the secure
  chain) and the ESP32 firmwares, against QEMU's time for the same
  boot, Release builds, alternating runs. The table goes here.
- **SP-2. The worst ratios first.** Profile (src/hostprof.zig) the
  slowest relative to QEMU and fix what dominates: likely candidates are
  the JIT's coverage of each frontend's common ops, the soft TLB fast
  path for frontends without one, and chaining across exception levels.
- Acceptance: SP-1's table recorded; the three worst ratios improved,
  each with its before and after; the gate's traces unchanged. *(Done
  2026-11-29: the table and SP-2's fixes are in "M26 results" below; the
  worst four, all SMP or nested KVM, from 12-32x to 3-6x.)*

**Order (2026-11-24):** M22; M23 (ESP-1, ESP-2, FZ-1, FZ-2, ESP-3);
M24; M25; M26. **(2026-11-27):** M27 alongside ESP-2 and M24, ahead of
ESP-3, M25 and M26.

**M26 design (2026-11-29).** *SP-1's harness* is `bench.py --boots`
(`--list-boots` names them): each boot is built from the gate's own
linux/*.py module or ESP oracle -- its machine file, image and QEMU
command line, `-icount` and all, so the reference is the run the gate
compares against -- and timed from launch to console text both reach
without help (OpenWrt's "Please press Enter", Buildroot's login, the
ESP-IDF app's second software reset), the arm64 KVM boot typing its
login and `lkvm run` as arm64_kvm.py does. A boot with several end
points (RV64H's host, its nested guest, the login) is timed to each in
one run. Release (ReleaseFast) builds, runs alternating ladybug and
QEMU, each ladybug run a fresh copy of the binary, 3 runs, medians.
The secure chain is timed to its login, not through xtest (59 min).
*SP-2's order:* profile (src/hostprof.zig; no perf on this host) the
worst ratios, fix what dominates, re-time those boots with the same
harness, and run the gate (traces, snapshots, fingerprints) for each.

**M26 results (2026-11-29).** *SP-1's table*, `bench.py --boots --runs
3` on this 24-core host with nothing else running, ReleaseFast: seconds
from launch to the end point, medians, ladybug/QEMU. *Before* is 66bda2d
(the start of M26), *after* is SP-2's last commit; QEMU timed in both
runs (the medians agree to 0.1 s).

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.27 | 18.45 | 3.50x | 18.44 | 3.50x |
| armv7-smp2 | 5.52 | 37.34 | 6.76x | 26.50 | 4.85x |
| armv8 | 6.24 | 9.34 | 1.50x | 9.07 | 1.46x |
| armv8-smp2 | 4.11 | 49.44 | 12.02x | 12.88 | 3.10x |
| armv8-gicv3 | 6.23 | 9.32 | 1.50x | 9.17 | 1.46x |
| armv8-gicv3-smp2 | 4.10 | 49.48 | 12.06x | 12.97 | 3.16x |
| arm64-compat (login) | 0.68 | 3.38 | 4.96x | 3.47 | 4.97x |
| arm64-kvm (host login) | 0.75 | 3.70 | 4.95x | 3.76 | 5.14x |
| arm64-kvm (nested guest's first line) | 1.35 | 19.78 | 14.67x | 5.93 | 4.45x |
| malta-be (press Enter) | 3.62 | 16.66 | 4.60x | 16.41 | 4.69x |
| malta-le | 3.81 | 17.06 | 4.48x | 17.12 | 4.33x |
| rv32 (login) | 1.71 | 9.36 | 5.46x | 7.10 | 4.13x |
| rv32-smp2 | 2.04 | 42.83 | 20.96x | 10.59 | 5.17x |
| rv64 | 1.21 | 7.34 | 6.08x | 5.97 | 5.07x |
| rv64-smp2 | 1.55 | 49.80 | 32.12x | 9.84 | 6.35x |
| rv64gc | 1.31 | 8.08 | 6.19x | 6.52 | 5.11x |
| rv64h (host to lkvm) | 1.94 | 13.67 | 7.05x | 9.26 | 4.84x |
| rv64h (nested guest's end) | 4.76 | 29.52 | 6.20x | 20.05 | 4.21x |
| rv64h (login) | 4.82 | 30.09 | 6.25x | 20.42 | 4.24x |
| x86 microvm (login) | 1.53 | 6.12 | 4.00x | 5.96 | 3.95x |
| xtensa lx60 (login) | 3.64 | 14.46 | 3.97x | 12.22 | 3.35x |
| secure chain (login) | 0.81 | 5.36 | 6.64x | 4.54 | 5.66x |
| esp32 (second reset) | 9.53 | 10.83 | 1.14x | 8.94 | 0.93x |
| esp32c3 | 0.24 | 0.55 | 2.32x | 0.57 | 2.24x |
| esp32s3 | 3.95 | 4.68 | 1.19x | 3.20 | 0.81x |

QEMU here is the gate's reference command, mostly `-icount
shift=N,sleep=off` (plain TCG would be faster still); the ESP fork's
times include its 10-second countdowns at icount speed, which is why
ladybug is level with it there. The secure chain is to its login (xtest
not run).

*SP-2, what each fix was and what it bought* (each its own commit, timed
against its parent on the boots it could move, 3 runs, medians; the
rest within noise):

- *Two cores' code writes bounced forever* (89ce282). The worst four
  ratios were all SMP: a code write on one core was passed to the
  other's engine, which passed it back at its next turn, and so on --
  every turn of both cores dropped and retranslated those pages' blocks,
  each drop a scan of the whole block cache (99,484 invalidations in
  300M instructions of rv64-smp2, against 14 on one hart; half the time
  in `invalidateWritten`/`unlinkFrom`). Only a core's own writes are
  passed on now. rv64-smp2 49.1 to 11.7 s, armv8-smp2 49.5 to 13.3 s.
- *KVM's world switch flushed every block* (b54435c): CPACR_EL1,
  CPTR_EL2 and CPTR_EL3 writes set `tb_flush`, and nVHE KVM writes
  CPTR_EL2 on every guest entry and exit. SIMD&FP's availability is
  already in the block key and an MSR ends its block, so nothing needed
  dropping. The nested guest's first line 19.4 to 5.95 s.
- *RISC-V never chained* (55412e0): no `quietBoundary`, so every block
  went back to the loop. rv32 1.19x, rv64gc 1.15x, rv64 1.06x.
- *RISC-V's PMP check* (fc6638f) decoded all 16 entries on every PTE
  read and slow access (12-15% of rv64); it walks the entries that are
  on, gathered where the PMP changes, Debug builds checking each answer
  against the CSRs. rv64 1.15x, rv32 1.10x, rv64gc 1.09x.
- *Per-privilege soft-TLB sets* (7e2d923), QEMU's mmu_idx: a trap and
  its return switch sets instead of emptying the one. Xtensa (which
  flushed at every exception entry and return) 1.04x; nothing else
  measurable -- the refills were not where the time went. Kept, because
  it is also a fix: A64's EL0 and EL1 share a regime, nothing emptied
  the fast path between them, and an entry an EL1 access filled for a
  kernel-only page would have let EL0 through.
- *Dropping blocks by a flag* (e01c5bb), not a hash set of the dead:
  Xtensa 1.13x.

Acceptance: the three (four) worst ratios -- rv64-smp2 32.1x, rv32-smp2
21.0x, the KVM guest 14.7x, armv8-smp2 12.0x -- are now 6.4x, 5.2x,
4.5x and 3.1x. The gate (Debug build, ReleaseFast reference) is 0
failed, 0 skipped, and its trace, trace-opt1, trace-defer and
determinism checks against 66bda2d's ReleaseFast build as the reference
are 120 identical of 120: traces, snapshots, fingerprints and fuzz
numbers unchanged.

*Tried and dropped:* refilling a TLB entry the MMU kept read-only (a PTE
not yet dirty) after a store the slow way succeeds -- no measurable
change on any boot, so not committed.

*Not done, what is left.* After SP-2 the ratios are 3-6x everywhere
but armv8/armv8-gicv3 (1.5x) and the ESP boards (level). The profiles
(hostprof) of what remains: on RISC-V, `chainStep`'s per-block tests
(10%, two indirect calls each: the device timer's `dueBy` and the
health check), block lookups that walk the page table for the fetch
(`lookup` translates the pc every time; the walk sets A bits, so a cache
in front of it would change what the guest sees unless it is QEMU's
cputlb, as `QTlb` models it for the H hart -- an exception to "speed
never changes what executes", so not done), and the JIT's own code;
armv7 is 3.5x with neither flushes nor translation in its profile, and
the remaining SMP gap (armv7-smp2 4.9x against 3.5x on one core) is the
round-robin's turn changes, each of which still flushes the fast TLB.

*Findings outside SP-2:* `clearCodePages` (every full
flush) unset the code bit of every page for every core, so after one
core flushed, the other cores' blocks on those pages no longer saw
writes to them -- and `takeWrittenCode` did the same for one page, when
another core had translated it again since. *(Fixed 2026-11-29: each
region keeps a code-page bitset per core, `code` is their union, and a
flush or a drop clears only the running core's; single-core spaces are
unchanged. Unit test "one core's flush or drop leaves marked the pages
another core runs code from". Keeping those pages marked made
armv8-smp2 13.2 -> 22.2 s at first: the other core's data writes to them
each scanned the whole block cache (39% of host samples in
`invalidateWritten`); `takeWrittenCode` now says whether the running
core had blocks on any page it returns (`written_mine`, from its own
bits) and the engine skips the scan when not. armv8-smp2 13.35 s,
rv32-smp2 10.69, rv64-smp2 9.59, arm64-kvm's guest 6.03 -- within 3% of
before the fix.)* Not fixed: `invalidateWritten`/`dropStale` still scan the whole
block cache per call (cheap now with the flag, but O(cache)) -- a
page-to-blocks index would make them O(blocks on the page).

### M27 — Agent-driven rehosting (proposed 2026-11-27)

The user wants to hand an agent a firmware image and have it build the
emulation: the machine file, the peripheral models, the checks. Today
every piece exists (the base finder, mmio_infer, Lua plugins, snapshots,
the Python bindings, the QEMU trace diff), but they are driven by a human
reading text output. M27 makes them an agent's tools: structured output,
a session it can poke, a loop that is cheap to iterate, and instructions.

- **AG-1. Machine-readable output.** `--json` on `emu`, `info`,
  `inspect`, `disas` and `fuzz`: one JSON object per run (or JSON lines
  for streams) with a documented, versioned schema (docs/json.md). A stop
  says why in fields, not prose: kind (unmapped read/write/fetch,
  undefined instruction, fault loop, breakpoint, budget, guest exit),
  pc, symbol, address, size, value, the last N instructions and a
  backtrace where the frontend can give one. Exit codes documented and
  stable. The text output stays the default and unchanged.
- **AG-2. The peripheral report.** `emu --mmio-report FILE`: every
  access outside RAM/ROM grouped by device window (or by 0x1000 page
  when unmodelled) and register: reads/writes, values seen, PCs and
  symbols, and the patterns that tell an agent what to model -- a poll
  loop (one PC reading one register until a bit changes: "waits for
  bit 5 of 0x40011000"), write-then-read-back, a register read once at
  init. `--svd FILE` names peripherals and registers/fields from a CMSIS
  SVD. `--stop-on unmodelled` stops at the first access no model owns.
- **AG-3. Stubs from the report.** `ladybug scaffold`: from an image
  (and optional SVD) write a starting machine file (architecture and
  base from M17's detection and base finder, memory map from the ELF or
  the SVD, the vector table's reset/stack) and, from a report, a Lua
  plugin per peripheral with a register table and the inferred models
  (M10f's bitextract/constant/set) filled in, every guess commented as
  one. Fix M10f's passthrough misinference of receive-data registers
  (FZ-1's finding) here, with the Cortex-M fuzz numbers re-recorded.
- **AG-4. A session an agent can drive.** `ladybug mcp`: an MCP server
  (stdio) over the Python bindings' machinery, one machine per session:
  open, run (count / until pc / until output / until unmodelled), step,
  registers, memory, disas, symbols, breakpoints and watchpoints,
  snapshot save/restore/list, the MMIO report so far, console in/out,
  reload a Lua plugin in place and rerun from a snapshot, and diff
  against an oracle (AG-5). The same operations as a Python API where
  they are missing there. Tests drive it with a scripted MCP client.
- **AG-5. Divergence as a tool.** `ladybug diff`: run ladybug and a
  reference (QEMU, Espressif's fork, or a recorded trace) on the same
  image and report the first divergence as JSON -- the instruction,
  both register states, the MMIO accesses in the preceding window --
  generalising tests/firmware/qemu_trace_diff.py and the oracles of M15
  R2. For hardware-only targets the reference is a recorded trace.
- **AG-6. Instructions.** AGENTS.md (how the repo is laid out, how to
  build, test and gate) and a rehosting skill
  (`.claude/skills/rehost/SKILL.md`, plain Markdown any agent can read):
  the loop -- identify, scaffold, run, read the report, model, verify
  against a reference or the firmware's own output, snapshot past
  solved boot stages -- with worked examples from this repo's
  plugins.
- **AG-7. Acceptance trial.** Fresh agents, given only the skill, the
  tools and an image ladybug has no machine file for, each reach the
  firmware's console output / main loop: at least one Cortex-M HAL
  firmware (STM32 or nRF, an SVD available), and one non-ARM bare-metal
  image. Record iterations, wall time and what the agent got stuck on;
  fix the tools for each recurring stall and rerun. *(Done 2026-11-28:
  an STM32G474 HAL app and an FE310 hello, 3 and 4 rounds, then 2 and 2
  after the fixes; AG-7 results below.)*

Order: AG-1, AG-2, AG-6 (a first cut), AG-3, AG-4, AG-5, AG-7; AG-6
revised after AG-7. Acceptance: AG-7's trials succeed; the JSON schemas,
the MCP tools and scaffold covered by unit tests and a gate check; text
output and all existing gate results unchanged.

**M27 design (2026-11-27), AG-1/2/3/6.** Where things live, and what is
reused rather than rebuilt:

- *JSON.* `src/agent_json.zig`: the schema versions, the exit codes, and
  the writers every command shares (a stop, a symbolised address, the
  registers from the trace schema `Session.traceArch()` already gives the
  debugger). Written with `std.json.Stringify`; addresses are `"0x..."`
  strings (a 64-bit address does not survive a JSON double), counts are
  integers. `--json` is parsed in src/cli.zig (additive fields) and acted
  on in src/main.zig's `cmdEmu`, `cmdDisas`, `cmdInfo`, src/inspect.zig and
  src/fuzz_cli.zig. With `emu --json` stdout is one JSON object and the
  guest's console goes into it (`console`), so the two cannot interleave;
  stderr keeps its lines. The stop's history is the last blocks entered (a
  block hook, only under `--json`), the instruction at the stop
  disassembled with `Session.disassemble`, and a backtrace of the link
  register (and on the M profile the exception frame). docs/json.md is
  the schema.
- *The report.* `src/emu/mmio_report.zig`, an address-space hook like
  `mmio_stats` (which it does not replace): per register and per access
  site, grouped by the machine's device windows (the space's MMIO regions)
  or by 4 KiB page when nothing models the address. Which bits a poll loop
  tests comes from M10f's own IR inference (`mmio_infer` via the
  engine's `inferPending`): the report queues each new read site on an
  `mmio_model.Registry` of its own (or the session's under `"unmapped":
  "fuzz"` with models) and reads back the inferred model. `--stop-on
  unmodelled` is the same hook stopping the run (`Session.stopSoon`) at
  the first access no region claims. `--svd FILE` is `src/svd.zig`, a
  small purpose-built XML reader (no dependency) for CMSIS-SVD's
  peripherals, registers (with `dim` arrays and `derivedFrom`), fields and
  interrupts.
- *Scaffold.* `src/scaffold.zig`, `ladybug scaffold`: the image through
  M17's `image_formats.detect`, the loader and `basefind` (src/inspect.zig's
  `autoBase` helpers), the ELF's segments or the Cortex-M vector table for
  the memory map, the SVD's CPU and peripherals, and a report's registers
  and inferred models into one Lua plugin per peripheral (the layer of
  docs/plugins.md), every guess a comment. The `passthrough` fix is in
  `mmio_infer.infer`: a value stored back to the address it was loaded
  from is passthrough; stored anywhere else it is data, and the site keeps
  full-width fuzzing.
- *Instructions.* AGENTS.md at the root and `.claude/skills/rehost/SKILL.md`:
  the build, the tests and gate, and the rehosting loop with the commands
  as they exist after AG-1..3.
- Checks: unit tests beside each module; tests/firmware/agent_check.py
  (percommit `agent`) runs `--json`, the report and scaffold on the P2IM
  PLC, MicroPython and the ESP32-C3 hello_world (exit 2 without them).

**AG-1, AG-2, AG-3, AG-6 results (2026-11-27).** Done as designed, with
these decisions an agent-user should know:

- `emu --json`: stdout is the object, the console inside it (first MiB);
  a run that fails at setup or on its command line still prints one
  object (`exit_code`, `error`). The stop's `kind` is a fixed vocabulary
  (docs/json.md); `--stop-on unmodelled` is a new kind and exit status 4.
  The history is the last 16 blocks entered, not instructions (a block
  hook, only under `--json`); the backtrace is one level (the link
  register, or the M profile's exception frame) -- there is no unwinder.
- The report keys registers by where the access lands (a bit-band write
  counts against its word, its value not kept); with an SVD an unmodelled
  window is the SVD's peripheral, else its 4 KiB page. Under `"unmapped":
  "fault"` an unmodelled access is recorded as issued (it never
  completes). A poll's bits come from M10f's inference where it runs (not
  under `"fuzz"` without models); Thumb's `cmp reg, #0; beq` loop is not
  inferred (the flag arithmetic hides the compare from `inferSet`), and
  the report then guesses "anything but what it reads", marked
  `guess: true`. A site that read more than two values with nothing
  inferred is not a poll (counters, an RNG).
- On real firmware: the PLC stuck on PWR.CSR ODRDY (bit 16, from the IR)
  after an HSERDY timeout; scaffold's models from that report move it to
  ODSWRDY (bit 17). MicroPython with no models spins on
  CLOCK.EVENTS_LFCLKSTARTED, then (models from the report) on
  EVENTS_HFCLKSTARTED. The ESP32-C3 without its timers stops (exit 4) at
  the 2nd-stage bootloader's TIMG0 write-protect key; the scaffolded stub
  lets it load the app.
- Scaffold: Cortex-M from an ELF (segments, the vector table's SP,
  segments 16 MiB or more from flash as small ROMs -- the nRF51's UICR) or
  a raw image (M17's base finder over the usual flash bases); other
  architectures get one RAM region over the segments (a raw one needs
  `--machine`). The default core for `armv7m` is the Cortex-M4. Models are
  `periph_<name>.lua` (never a shipped plugin's name), with `aligned32`,
  and a device modelled in an earlier round is not regenerated: the next
  poll on it is a line the agent adds.
- M10f's passthrough (FZ-1's finding): passthrough is now a value stored
  back to the address it came from (also through a literal-pool address
  loaded twice) or a whole word kept elsewhere (HAL's `tmpreg`, -O0
  frame slots); a byte or halfword stored elsewhere is data (full-width
  fuzz). Also a register overwritten after the read no longer carries it
  (a stale taint gave bogus masks and passthroughs). A rule by store
  address alone (only a store back) made the P2IM CNC lose half its
  coverage (366 -> 174 edges) to HAL's dummy reads costing input; the
  width rule keeps them free. Recorded in fuzz_check.py's CM_MODELS: PLC
  601 -> 616 edges, CNC 366 -> 426, every FZ-1 family's data register
  fuzz, every FZ-1 crash exec and input unchanged.
- SVD: tested on cmsis-svd-data's STM32F429 and nRF51 files (field
  names: `PWR.CSR [ODRDY]`); a trimmed nRF51 file (Nordic's BSD-3) is
  committed for the check; ST's are not (their license).

The gate (Debug against this commit's ReleaseFast, a fresh worktree with
the prerequisites AGENTS.md lists): 0 failed, 0 skipped -- trace 78 of
78 identical (and -opt1, -defer), snapshot 78 restore exactly, `fuzz` 17
of 17 (FZ-1's crash execs and inputs unchanged, the new Cortex-M model
campaigns as recorded), `agent` 14 of 14 in 5 s, run-c/run-lua pass=60,
every kernel fingerprint, arch all.

Not done (left for AG-4/5/7 and later): the MCP server and `ladybug diff`;
`--json` on `snapshot info`/`trace info`; `derivedFrom` on a register or
cluster, and enumerated values, in the SVD reader; regenerating a model
scaffold wrote before (it extends, never edits). AG-6 is a first cut, to
be revised after AG-7's trials.

**AG-4, AG-5 design and results (2026-11-27).**

- *Python over the bindings, not Zig in the binary -- decided.* What the
  server needs splits three ways: the session (run, registers, memory,
  hooks, snapshots), which the C API already wraps; the JSON objects of
  AG-1/AG-2, which are Zig writers; and the references for `diff`, which
  are all Python (qemu_oracle.py, the oracle_*.py, run_arch.py's presets).
  Python reuses the first and third whole and reaches the second through
  six new C API calls; Zig would reuse the second and have to drive the
  oracles through subprocesses anyway, plus write JSON-RPC by hand. MCP's
  framing is a few dozen lines of `json`, so no SDK (none is in .venv
  either): standard library only. `ladybug mcp` and `ladybug diff` are the
  binary replacing itself with `python3 -m ladybug.{mcp,diff}`
  (src/pylaunch.zig), with `LADYBUG_LIB`/`LADYBUG_BIN` pointing at its own
  build and `LADYBUG_SRC` at the tree it was built from (the oracles);
  `zig build` also installs the package under `share/ladybug/python` for a
  ladybug moved away from its source.
- *C API version 2* (include/ladybug.h, "an agent's session"): host
  breakpoints (`setDebug`, as the debugger's: before the instruction, not
  the first of a run) and watchpoints (one ranged address-space hook over
  their hull, `stopSoon` after the access, as the debugger's), console text
  to stop at (an `OutputWatch` now always in front of the console sink:
  passthrough when empty), console input appended live, the report per
  machine with `--stop-on unmodelled` per run and `new_only` (do not stop
  again at an address a run already stopped at -- else a firmware polling
  an unmodelled register can never be run past it), and the JSON:
  `lb_stop_json` is `ladybug.emu/1` through `agent_json.writeEmu`, which
  `emu --json`'s writer moved into (its output unchanged: the agent check
  compares it), `lb_report_json`, `lb_disas_json`, `lb_symbol_at`,
  `lb_symbols_json`. Stop kinds 11-14 (breakpoint, watchpoint, unmodelled,
  output); the JSON stop gains `pc_breakpoint` and `watchpoint`.
- *Protocol.* MCP 2026-07-28 (per-request `_meta` version, `server/discover`,
  -32022 for an unknown version, `resultType`) and the initialize-era
  2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05, which Claude Code speaks
  today. One machine per server process: 2026-07-28 suggests handles for
  state across calls, but over stdio a process is its client's session, and
  a handle would be one more argument on every call for nothing.
- *Reload is a rebuild.* Swapping one Lua instance inside a live session
  would mean new plumbing in the system's device list; instead `reload`
  saves the state to a snapfile, writes the in-memory snapshots out to
  files, builds the machine again from its files (every plugin and the
  machine file re-read) and restores the state forced. Every plugin kind
  and machine-file edits come for free. The cost, documented: a Lua
  device's `self` comes back as saved, so a field a new `create` adds is
  not there after the restore (module-level tables like scaffold's
  `HOLD_SET` are code and take the edit).
- *Diff.* Both sides as text trace lines; ladybug's device accesses from
  its own binary trace (each `mem` record's instruction index is the count
  of `insn`/`fault_insn` records before it), and the reference's too when
  it is a binary trace. QEMU presets are run_arch.ARCHES with its
  `oracle_trace`, `ladybug_machine` and `fold_fetch_faults` (imported, not
  copied); tools/qemu_trace_diff.py is now the `qemu-m:BOARD` reference
  with its old command line.
- Symbols skip assembler-local `.L` labels (RISC-V's `.L0 ` named every
  pc of the riscv suites).
- Checks: tests/capi/test_capi.c (each v2 call on hello, with and without
  its UART); python/tests/test_agent.py and test_mcp.py (protocol, tools,
  edit-reload-restore, a planted divergence against a recorded trace);
  tests/firmware/mcp_check.py (percommit `mcp`, 17 checks, a real `ladybug
  mcp` over stdio): the PLC's loop from the RCC stop at SystemInit through
  the PWR.CSR bit 16 poll, scaffold from the session's report, bit 17,
  edit, reload, restore, rerun to `main`; MicroPython's
  CLOCK.EVENTS_LFCLKSTARTED by SVD name; a 16550 whose LSR reads bit 7 set
  found at riscv t_alu's instruction 4158 (x15 0xe0 against QEMU's 0x60,
  the read of 0x10000005 the last access) against QEMU, a recorded trace
  and `ladybug diff`. A headless Claude Code (`claude -p --mcp-config`)
  connected and drove open/run/registers.

The gate (Debug against this commit's ReleaseFast, a fresh worktree):
0 failed, 0 skipped -- trace 79 of 79 identical (and -opt1, -defer),
snapshot 79 restore exactly, fuzz 17 of 17, agent 14 of 14, `mcp` 17 of
17 in 15 s, python 69 passed, run-c/run-lua pass=60, every kernel
fingerprint, arch all. The first full run failed `mcp`'s four QEMU-diff
checks: the gate's `LADYBUG_PYTHON` is the pytest venv, without the
pyelftools the oracles need, and the diff ran them under its own
interpreter; diff.py now picks one that imports elftools
(`$LADYBUG_ORACLE_PYTHON`, its own, `python3`), and unit, agent, mcp and
python were rerun against the rebuilt Debug binary (the change is Python
only).

Not done: wall-clock bounds on a run (runs are bounded by instructions
only; the bindings are single-threaded); reloading one plugin without
restoring every device's `self` as saved (a per-device fresh restore needs
the system's restore to skip chosen devices); `diff` from a snapshot (both
sides from reset); a second machine per server.

**AG-7 results (2026-11-28): both trials succeed, twice.**

*The images* (`firmware/build_agent_trial.sh`, pinned, two clean builds the
same bytes, firmware/MANIFEST.md): (a) a NUCLEO-G474RE application on ST's
STM32G4 HAL (v1.2.7) -- CubeMX's 170 MHz HSI/PLL tree with voltage scale 1
boost, LPUART1 at 115200, printf, a `HAL_Delay(100)` main loop printing
`tick N` -- with cmsis-svd-data's STM32G474xx.svd; QEMU has no G4 board, so
the reference is its fixed output (`expected.txt`). The first pick, an
STM32L475, was dropped: tests/firmware/machines has one. (b) SiFive's legacy
freedom-e-sdk `hello` for the FE310 (RV32IMAC), its BSP's `_init` measuring
the core clock with `mcycle` against the 32 kHz `mtime` before `main`;
QEMU's `sifive_e` is the reference (`core freq at N Hz`, `hello world!`,
`Progam has exited ...`; N is each emulator's own). Espressif's newlib
(the RISC-V toolchain at hand) needed two lines the SDK's stock newlib
does not: `__getreent` and `_init` from `__libc_init_array`
(`firmware/agent-trial/fe310/newlib_esp.c`) -- without the second QEMU sat
on a TX FIFO no one enabled.

*The trials.* Each a fresh general-purpose agent given only the image (and
SVD), "use the rehost skill and the ladybug tools", an output directory, a
90-minute budget and the environment rules. Every result checked here by
running the agent's machine file (G474: byte for byte `expected.txt`;
FE310: QEMU's console). Wall time is the agent's run as the harness timed
it.

| Trial | Tools | Rounds | Wall | Tool calls | Outcome |
|---|---|---|---|---|---|
| 1a G474 | cf90baa | 3 | 3.2 min | 30 | banner, clocks at 170 MHz, ticks |
| 2a FE310 | cf90baa | 4 | 4.8 min | 39 | QEMU's console |
| 1b G474 | after the fixes | 2 | 2.8 min | 26 | the same |
| 2b FE310 | after the fixes | 2 | 3.3 min | 31 | the same |

No agent used the MCP server: a subagent cannot register one with itself,
and for boots this short the CLI was enough (the MCP loop is covered by
`mcp`). None used `diff` (no preset for either board).

*The stalls, and what fixed them* (one commit each):

- *A poll's bit through a shift or a sign test* -- both agents. HAL's
  `while (!(RCC->CR & RCC_CR_HSIRDY))` is `ldr; lsls r3, r3, #21; bpl` (bit
  10 into N) and the FE310 BSP's PRCI wait a `bgez` (bit 31); M10f's
  inference follows neither, the report said "other than 0x0" and scaffold
  held bit 0 -- a model that never ends the loop. Both agents found the bit
  in the disassembly. Fix: `mmio_infer.inferTested`, the loaded value
  followed through shifts, `extract`, constant and/xor/or and 0/1 compares
  to the branches, kept in the Registry apart from the models (`tested`),
  so fuzzing is unchanged; the report's poll and the JSON use it. Round b:
  both reports named the bit (`bit 10 of RCC.RCC_CR [HSIRDY]`).
- *A non-Cortex-M ELF's RAM* -- 2a's first round locked up at pc 0: scaffold
  covered the load image (0x20400000) and missed the RAM at 0x80000000
  where `.data` (a PT_LOAD whose virtual address is not its physical one)
  and `.bss`/stack (a PT_NULL) run. Fix: `runtimeRam` from the program and
  section headers; the load image becomes a flash ROM. 2b's first round
  went straight to the PRCI poll.
- *Read once, so read-only* -- 1a: CFGR and PLLCFGR, read once before the run
  stopped, were suggested `ro`; HAL_RCC_ClockConfig writes both. Fix: a
  register read and not yet written is `rw` at its reset value.
- *An output-file option* -- both a-agents (and 1b) tried `-o`/`--output`;
  the JSON error said "unknown option" without naming it. Fix: it names it;
  the skill and AGENTS.md say stdout is the object.
- *The CLINT* -- 2a read src/arch/riscv/frontend.zig to give the FE310 an
  `mtime`. Fix: docs/machine-file.md's RISC-V section (and scaffold's note).
- *The skill* (revised): reuse a model family (stm32.lua's rcc/usart --
  1a's quickest step, and both 1a and 1b took it); SVD reset values can be
  another part's (cmsis-svd-data's G474 RCC_CR is the L4's 0x63, RM0440
  says 0x500); time is instructions (1a saw one tick in 5M: a 100 ms delay
  at 170 MHz is 17M) -- a large budget and `--end-output`; the `halt` stop
  (HAL's Error_Handler after a timeout, 1a's first stop) and that a
  self-loop with a timer interrupt runs to the budget instead (2b's
  `_exit`); a guessed bit is a guess; scaffold models only what one run
  reached; compare consoles with QEMU where `diff` has no preset.
- *AIRCR* -- 1b: VECTKEY's inverted read-back ranked second in the report.
  Fix: not a pattern.

Kept as a regression: `tests/firmware/agent-trial/` (round b's machine
files and models: stm32.lua with a g4 RCC family, an fe310.lua with PRCI
and UART) and `agent_trial_check.py` (percommit `agent_trial`, 6 checks):
both consoles, and scaffold's first round on both images -- the named
bits, the FE310's map, no AIRCR.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 0 failed, 0 skipped, 69 checks -- unit, trace
120 of 120 identical (tracejoin 120), snapshot 120 restore exactly, fuzz 17
of 17 (inferTested leaves fuzzing's models alone), agent 15 of 15 (a usage
error names its option), mcp 17 of 17, `agent_trial` 6 of 6, python 69
passed, run-c/run-lua pass=60, every kernel fingerprint, arch all. The
first run lost its `--out` directory under it near the end (percommit could
not write its last result files; every check had passed); the rerun into a
fresh directory is the one recorded.

Not done: a shipped FE310/`sifive_e` machine and models, and a g4 family in
tests/firmware/plugins/stm32.lua/.c (both are in agent-trial/ as the
agents wrote them; promoting them means a QEMU-checked machine, M15
style); a `diff` reference for QEMU boards without a run_arch preset
(sifive_e: oracle_riscv.py pins virt); scaffold's flash size from the part
(an SVD has none; it rounds the image up); emu's text usage error still
prints the whole help; the sandbox's own refusals (compound commands, a
`!` in an argument) cost the agents more retries than any ladybug tool.

### M28 — Rehosting, bug finding and reach (proposed 2026-11-28)

What M27's tools make possible next: agents that rehost faster than by
modelling every register, a fuzzer that gets past checks and finds bugs
that don't crash, the target's outside world, and ladybug usable outside
this repo. Eighteen features in six workstreams; each lands with its own
gate check, docs and (where it is an agent's tool) an MCP tool and a
line in the rehost skill.

**W1. Models without modelling every register.**
- **RH-1. A peripheral model library.** plugins/lib/: reusable Lua models
  of the common IP blocks -- STM32 RCC/PWR/FLASH/GPIO/USART/TIM/SysTick
  (by IP version, F1/F4/L4/H7 families), nRF CLOCK/POWER/UARTE/RTC/GPIOTE,
  Espressif UART/TIMG/SYSTIMER, 16550, PL011, SP804 -- each with a
  manifest (SVD peripheral names and versions it matches, the registers
  and behaviours it covers, what it leaves out). `scaffold` matches the
  report's/SVD's peripherals against the manifests and wires the library
  model in instead of a stub. Acceptance: the PLC/CNC/MicroPython images
  and AG-7's trial firmware boot further on library models alone than on
  scaffold's stubs, by the report's measure.
- **RH-2. High-level emulation of functions (HALucinator-style).** A
  machine file or MCP call replaces a function (by symbol or address) with
  a Lua handler that reads arguments and sets the return value by the
  target's calling convention (AAPCS, RISC-V, Xtensa windowed, MIPS o32,
  SysV x86-64): HAL_UART_Transmit/Receive, HAL_Delay/HAL_GetTick,
  esp_flash_read, printf-family to the console. A library of handlers for
  STM32 HAL, nRF SDK/Zephyr and ESP-IDF. Traces mark replaced calls.
- **RH-3. Library function recognition in stripped images.** Signatures
  (FLIRT-like: masked byte patterns plus call-graph context) built from
  the HAL/RTOS/libc objects the repo's toolchains compile; `ladybug
  identify` names functions in a stripped image, feeding RH-2, the report
  and scaffold. Acceptance: the repo's own images, stripped, get their HAL
  and RTOS functions named with measured precision/recall.
- **RH-4. Triage.** `ladybug triage --json`: architecture, base, entry,
  vector table, RTOS (FreeRTOS/Zephyr/ThreadX/NuttX) and SDK with
  version, compiler, interesting strings, and the static device map --
  which functions touch which MMIO addresses, from constant propagation
  over the lifted IR. The rehost skill's first step.

**W2. Agents exploring in parallel, and measuring themselves.**
- **AG-8. Forked sessions in MCP.** `fork` a session from a snapshot N
  ways (copy-on-write over the dirty-page snapshots), run candidate models
  in each, compare progress, keep the best; several machines per server.
- **AG-9. A rehosting benchmark.** tests/agent-bench/: a fixed set of
  firmware (from AG-7 and RH-1's targets) with goals (console text, main
  loop, a function reached), a runner that gives fresh agents the skill
  and tools and scores success, iterations and time. Regression for the
  tooling and the skill.

**W3. The fuzzer past checks, finding what doesn't crash.**
- **FZ-3. Comparison logging (CmpLog / input-to-state).** Log the
  operands of compares and of memcmp/strcmp-family calls (recognised by
  RH-3 or symbols) per exec; mutate by replacing input bytes that match
  one operand with the other. Acceptance: FZ-1's targets found from an
  all-zero seed within the Debug gate's budget.

  **FZ-3 design (2026-11-28).** At the IR, so every frontend has it:
  - **P1. The log** (src/ir/cmplog.zig): `interp.Env.cmplog`, null on
    every ordinary run. When set, the interpreter records the operand
    values of every `brcond`, `setcond` and `movcond` on i32/i64, with
    the instruction's pc: compare-and-branch (RISC-V, MIPS, Xtensa
    `beq`/`bne`/`blt`...), and the M profile's and A32's flag-setting
    compares, whose carry is `setcond geu a, x` on the operands
    themselves. A compare whose operands are a result and zero (a Z
    flag) or a result and an operand (A64's carry: SUBS is
    `a + ~x + 1`) is followed back one step: the interpreter remembers,
    for the temps the block's `sub`, `add` and `bit_not` wrote, the
    operands they were computed from, and logs those (`a - x`'s a and
    x, `a + ~x (+1)`'s a and x). Entries are deduplicated by (operands,
    width) in a fixed table (512 entries, the rest counted as dropped).
    The engine runs every block in the exact form while a log is
    attached (`needsExact`), so the optimised and machine-code forms are
    untouched and a run without one is the run it was.
  - **P2. Function compares.** memcmp, strcmp, strncmp, strcasecmp,
    strncasecmp, bcmp, memcmp's newlib `_r`-less names and the
    ESP-IDF ROM's: recognised by ELF symbol (RH-3's recognised names
    when that lands), logged at the function's entry from its arguments
    by the target's calling convention (`fuzz.Abi`, from the session:
    AAPCS r0-r2, A64 x0-x2, RISC-V a0-a2, MIPS o32 a0-a2, Xtensa a2-a4
    shifted by PS.CALLINC): both buffers, up to 32 bytes (a string's up
    to its NUL).
  - **P3. Input-to-state** (`fuzz --cmplog`, off by default): each queue
    entry (the seeds, and every find) is run once with the log, then
    each logged pair (x, y) becomes candidates: wherever x's bytes are
    in the input -- at the widths both values fit (1, 2, 4, 8 bytes,
    zero- or sign-extended) and in both byte orders -- an input with y's
    bytes there (and x where y is, for the other operand); a function
    compare's buffers likewise. Candidates are deduplicated and capped
    (4096 per entry), run one per exec before havoc resumes, and kept
    like any other input when they reach new coverage. Every exec --
    the logged run and each candidate -- counts against `--iters`, and
    the stage takes no random numbers, so a campaign stays
    deterministic by seed; without `--cmplog` the loop is the one it was
    (the recorded numbers unchanged).
  - **P4. Check.** fuzz_check.py: FZ-1's five targets from an all-zero
    seed of the seed packet's length, the same budget, `--cmplog`, twice
    each, crash exec and input recorded; FZ-2's if the cost allows.

  **Done (2026-11-28).** As designed, with these changes found on the
  way. The zero seed matches every zero operand, so the stage (in
  src/emu/i2s.zig) is REDQUEEN's: per entry a baseline run (its path: a
  hash of the coverage map by count class), colorization (ranges of
  bytes replaced by a position hash and kept when the path is the same,
  split when not; at most 64 execs), the logged run of the colored
  input, then its candidates; the stage runs every other exec while it
  has work, so a check it cannot see (a bit test: A64's `tbz` on the
  status bit, whose operands are equal) is still havoc's. A compare that
  tests a subtraction's result logs only the origin pair, not the
  result. Each compare site logs at most 16 pairs: the RV32 start code's
  bss clear filled the 512-entry table before the parser ran. From an
  all-zero seed of the packet's length, --cmplog, seed and budget as
  FZ-1's (20,000 execs, Debug and ReleaseFast the same, twice each):

  | family | crash at exec | stage execs | replay |
  |---|---|---|---|
  | A64 | 859 | 430 | unmapped-fetch 0x23c5c1df2f5e992b |
  | RV32 | 657 | 329 | unmapped-fetch 0x2f5e992a |
  | MIPS BE | 989 | 495 | unmapped-fetch 0x2b995e2e |
  | Xtensa | 1387 | 694 | unmapped-fetch 0x2f5e992b |
  | ESP32-C3 | 57 | 29 | unmapped-fetch 0x5f1ce198 |
  | ESP-IDF app (FZ-2, ReleaseFast) | 1369 | | unmapped-fetch 0x5f1ce198 |

  Without --cmplog none of them crashes in the budget (RV32: 18 edges
  in 20,000; the ESP-IDF app: 672 edges, nothing). The crash pointers are
  the colorization's bytes. FZ-1's campaigns (without --cmplog) and the
  Cortex-M ones are unchanged, byte for byte. Checks: percommit
  `fuzz-bugs` (fuzz_check.py --m28) and fuzz_boot_check's
  `esp32c3-cmplog`.

  Not done / findings:
  - FZ-2's Linux target from zeros: no find in 3,000 execs. An exec is
    ~190k instructions of kernel, whose compares fill the log before the
    program's; a compare (and coverage) filter to the target's pages is
    what it needs (FZ-2's finding again).
  - A switch compiled to a binary search (clang -O1 makes heap.c's
    if-chain one) hides most of its constants: a byte below one is never
    compared with the rest, so plain input-to-state cannot walk it.
    REDQUEEN's +-1 variants and logging equal compares would; not done
    (the heap target is built -O0, as the parser ground truth is).
  - Function compares by ELF symbol only; Image.eachSymbol reads
    little-endian ELF only, so a big-endian MIPS image has none (nor
    allocator hooks). RH-3's recognised names are the way in for
    stripped images.
  - A target whose data shares a page with its code is retranslated on
    every write (code-write detection is per page): heap.c on RV32 virt
    ran at 7 execs/s until its link script put the data a page away
    (heap-rv32.ld); 923/s after.
- **FZ-4. Sanitizers.** Heap: hook the allocator (malloc/free, newlib,
  pvPortMalloc/vPortFree, k_malloc, heap_caps_malloc) with redzones and
  quarantine: overflow, use-after-free, double free. Stack: guard below
  each task's stack (from the RTOS's TCBs) and a canary check. Null page
  and code writes. Reported as crashes with the access and the
  allocation's backtrace.

  **FZ-4 design (2026-11-28).** src/emu/sanitizer.zig, under `fuzz
  --sanitize` (and `emu --sanitize` for a replay), driven through
  `fuzz.Abi` (arguments, return value, return address and stack pointer
  by the calling convention) and two hooks: the engine's `on_pc` (before
  each block: function entries and returns) and the address space's
  memory hook (every guest access):
  - **P1. Allocator hooks.** By symbol: malloc/free/calloc/realloc,
    newlib's _malloc_r/_free_r/_calloc_r/_realloc_r, FreeRTOS's
    pvPortMalloc/vPortFree, Zephyr's k_malloc/k_free/k_calloc, ESP-IDF's
    heap_caps_malloc/heap_caps_free/heap_caps_calloc/heap_caps_realloc.
    At an allocation's entry the size argument grows by two 16-byte
    redzones and the call is remembered (return address, stack pointer,
    the caller's pc); at the return (the block at the return address
    with the same stack pointer) the result moves past the leading
    redzone and the allocation is recorded with its size and call site.
    A free's pointer goes back to the chunk's start, and the chunk is
    quarantined: the free actually releases the oldest quarantined chunk
    (its argument swapped), so the heap stays bounded (16 chunks or
    4 KiB held) and a freed chunk stays poisoned until it leaves the
    quarantine. Calls made inside an allocator (newlib's malloc calling
    _malloc_r, pvPortMalloc's own helpers) are the allocator's: neither
    hooked nor checked.
  - **P2. Checks**, on every access outside an allocator: a redzone
    (heap-buffer-overflow), a quarantined chunk (use-after-free), a free
    of a pointer that is not a live allocation's start (double-free,
    invalid-free); a write to the image's executable sections
    (code-write), any access in the null page (0-0xfff) where the image
    has nothing (null-deref); a write into the lowest 32 bytes of the
    running task's stack (stack-overflow), from FreeRTOS's pxCurrentTCB
    (its pxStack, at offset 48 on a 32-bit target, re-read whenever
    pxCurrentTCB is written), and FreeRTOS's 0xa5 fill there checked
    when the task is switched out (a canary for writes the hook
    missed). A finding requests a stop: the exec ends at the next block
    boundary as a crash, with the kind, the access (pc, address, size,
    read or write) and, for heap findings, the allocation (its address,
    size and the pc that called the allocator, and where it was freed).
  - **P3. State.** The allocation table and quarantine are part of the
    fuzz snapshot (saved at the start point, restored per exec), so
    allocations the boot made stay known.
  - **P4. Targets.** tests/firmware/fuzz/heap/: a Cortex-M (newlib-
    free: its own heap_4-style pvPortMalloc/vPortFree, FreeRTOS's API)
    and an RV32 bare build of one parser with a planted heap overflow
    (a length checked against the packet, not the allocation) and a
    use-after-free (a freed session read back), neither of which
    crashes without the sanitizer.

  **Done (2026-11-28).** As designed; the targets are
  tests/firmware/fuzz/arch/heap.c (not a directory of their own): a
  command parser over FreeRTOS's API (pvPortMalloc/vPortFree on a small
  first-fit heap with block headers, written for the test, not FreeRTOS's
  code) on a Cortex-M3 (fz-heap-cm.json) and RV32 virt, built -O0. Its 'N'
  copies a length checked against the packet into 12 bytes (the overflow:
  up to 4 bytes land in the allocator's slack), 'C' frees the session and
  keeps the pointer (the use-after-free with 'V' reading it, 'O' writing
  it; 'C' twice a double free). From one packet ("N" 4 "abcd" "O" 7 "V"),
  --sanitize --cmplog, 20,000 execs, twice each, the buckets:

  | target | heap-buffer-overflow | use-after-free (write) | double-free | use-after-free (read) |
  |---|---|---|---|---|
  | Cortex-M3 | exec 105 | 1815 | 1819 | 1823 |
  | RV32 | exec 69 | 1259 | 1263 | 1267 |

  Each minimised input replays under `emu --sanitize` (added: the same
  checks on an emu run, armed from the start point) to the same finding,
  exit 1, and without it runs clean (input-exhausted, exit 0). Reported,
  e.g. "sanitizer heap-buffer-overflow write of 1 at 0x2000003c,
  pc=0x000002ee; chunk 0x20000030 of 12 bytes allocated from
  0x000002c8", with the allocation's backtrace in triage. Cortex-M ~2,600
  execs/s Debug with the sanitizer (every access through the hook).
  On real RTOS firmware, for false findings: FZ-2's ESP-IDF app (FreeRTOS,
  newlib's malloc/_malloc_r, heap_caps_*, all hooked) from its boot
  snapshot, --sanitize, 3,000 execs (Debug, 320/s): one bucket, the
  planted bad-pc, first at exec 440 -- the exec FZ-2 records without the
  sanitizer, so the redzones and the quarantine changed nothing else.

  Findings / not done:
  - The stack guard and the switch-out canary are tested on a synthetic
    TCB (unit tests), not a running FreeRTOS scheduler: no FreeRTOS
    Cortex-M image with tasks is in the repo. pxStack's offset is
    FreeRTOS's default layout (48, or 96 on 64-bit); an MPU build's TCB
    differs. ESP-IDF's `pxCurrentTCBs[]` is taken as core 0's.
  - A campaign from `--start snapshot:` attaches after the restore: the
    boot's allocations are unknown, so their frees pass through
    unchecked (no false finding, a missed one possible).
  - Accesses from an interrupt taken inside an allocator call count as
    the allocator's.
  - The sanitizer's memory hook is unranged: every access leaves the
    fast path while it is on.
- **FZ-5. Crash triage.**
- **FZ-5. Crash triage.** Deduplicate by stop kind and backtrace hash;
  minimise each crash input; classify (bad PC, write-what-where, read
  out of bounds, sanitizer kind); `fuzz --json` and an MCP tool list them.

  **FZ-5 design (2026-11-28).** In the standalone loop, under
  `--triage` (and always under `--json`):
  - **P1. Signature.** Every crashing exec gets a cheap key (stop kind,
    pc, sanitizer kind); the first of each key is replayed once with a
    shadow call stack (at each block, a link register that changed to
    just past a block entered recently is a call's return address,
    pushed; reaching a stacked address pops to it), giving a backtrace.
    The crash's signature is (stop kind or sanitizer kind, hash of the
    pc and the backtrace's frames); crashes with the same signature are
    one bucket, counted.
  - **P2. Minimisation.** Each bucket's first input is minimised:
    chunks removed (halves down to single bytes) while the exec still
    gives the same signature's cheap key, then each remaining byte set
    to 0 where that holds too. Written to `<out>/triage/<sig>/`
    (`input`, `minimized`).
  - **P3. Classification.** bad-pc (a fetch from where nothing is, or
    an undefined instruction outside the image's code), write-what-where
    and read-out-of-bounds (a data fault on a write/read), the
    sanitizer's kind, crash-output (a console marker), other.
  - **P4. Output.** `crashes` in `ladybug.fuzz/1`: one object per
    bucket (signature, class, stop, backtrace, count, first exec, the
    input and minimised files, the sanitizer's report); text lines under
    `--triage`. Triage runs after the campaign, so its execs are not in
    the stats. The MCP tool `fuzz` runs a campaign on the open machine's
    image and machine and returns that object.

  **Done (2026-11-28).** src/emu/crashes.zig (keys, signatures, classes,
  minimisation: unit-tested) and src/fuzz_triage.zig. Changes from the
  design: the key of a fetch from nowhere is the link register at the
  stop, not the wild pc (the pc is the input's bytes: every crashing
  input of FZ-1's overflow has its own), and up to four inputs per key
  are replayed, so two paths to one place are two buckets. The class
  `write-what-where` comes from a taint replay (emu --triage's tracker,
  the fuzz stream as the source; `input_controlled`). Backtraces on the
  heap targets: parse <- main <- Reset_Handler (Cortex-M), parse <- main
  <- _start (RV32). Minimisation shrinks nothing on these targets (a
  packet is read whole before it is parsed: a shorter input never
  parses) but zeroes every byte the bug does not need, e.g. the
  overflow's to "01000000 4e2e 00...". The MCP `fuzz` tool is in
  mcp_check (4 buckets on the Cortex-M heap target, the overflow's chunk
  allocated by parse+0x60).

  Not done: AFL mode has no triage (AFL owns its crashes); the shadow
  stack is a heuristic (a function reusing the link register as a
  scratch register can add a frame).

  **FZ-3..5 gate (2026-11-28)**, Debug against this branch's ReleaseFast,
  a fresh worktree: 0 failed, 0 skipped. `fuzz` 17 of 17 (FZ-1's numbers
  and the Cortex-M campaigns unchanged), `fuzz-bugs` 16 of 16 in 116 s,
  `fuzz-boot` 3 of 3 (with esp32c3-cmplog), `mcp` 19 passed (the `fuzz`
  tool), trace/trace-opt1/trace-defer 120 identical each, snapshot 120
  restore exactly, python 69 passed.
- **AN-1. Data-flow queries.** src/ir/taint.zig exposed: "where does the
  input (UART, fuzz buffer, a memory range) reach", "what decides this
  branch", as CLI and MCP tools.
- **AN-2. Reverse watchpoints as a tool.** "When was this byte last
  written, by which instruction", "what was this register N instructions
  ago", over M12.SI's reverse execution, in MCP.

**W4. The target's world.**
- **IO-1. Networking.** An Ethernet MAC model (STM32 ETH, the ESP32's
  EMAC, virtio-net/ smc91x where QEMU has one to compare) and the ESP
  Wi-Fi as a packet interface, bridged to a host TAP device, a pcap file,
  or a fuzz input. Acceptance: an lwIP/ESP-IDF example answers a ping and
  a TCP echo; packet fuzzing finds a planted parser bug.
- **IO-2. Bus devices.** I2C and SPI bus models with attachable device
  models -- 24Cxx EEPROM, SPI NOR flash, a scriptable sensor, an SSD1306
  display (framebuffer dumped as an image) -- plus flash/NVS/FAT/LittleFS
  images mounted from host files.
- **IO-3. USB.** A USB device controller model (STM32 OTG_FS, nRF USBD)
  exposed to the host over usbip, and USB descriptor/setup fuzzing.
- **IO-4. Recorded hardware as a reference.** A trace format for device
  accesses recorded on real hardware (from a logic analyser, a debugger
  log or an ETM/ITM trace the user records -- ladybug never drives the
  hardware); `ladybug diff --reference hw:FILE` and replay of recorded
  register values as a model (ladybug's M18 replay, per device).

**W5. Outside the repo.**
- **PK-1. Packaging.** Release builds for Linux x86-64/aarch64 and macOS,
  a Docker image with the toolchains, QEMU and the oracles, and the
  Python bindings as a wheel (pyproject already exists) bundling
  libladybug. A one-command setup for an agent on another machine.
- **PK-2. Ghidra and IDA.** Coverage (drcov exists; Lighthouse format),
  plus a Ghidra script / IDA plugin importing RH-3's names, RH-4's device
  map and SVD peripherals as memory blocks and labels.
- **PK-3. Behavioural diff of two firmware versions.** Run the same input
  on both, align by function (RH-3 names or symbols), and report where
  control flow, device accesses or output diverge -- for patch analysis.

Order: W1 and W3 first (RH-1+RH-2, RH-3+RH-4, FZ-3..5), then W2 and AN-1/2,
then W4 and W5. Acceptance per item as above; all existing gate results
unchanged.

**RH-1, RH-2 design (2026-11-28).** Where things live, and what is
reused rather than rebuilt:

- *The library is files, the matching is Zig.* `plugins/lib/` holds the
  Lua models (`stm32.lua`: RCC by family F1/F4/L4-G4, PWR F4/L4-G4,
  FLASH, GPIO v1/v2, USART v1/v2, TIM; `nrf.lua`: CLOCK, POWER, UART,
  UARTE, RTC, TIMER, GPIOTE; `sifive.lua`: UART, PRCI, GPIO for the
  FE310) and `plugins/lib/manifest.json` (`ladybug.model-library/1`): one
  entry per model with the SVD peripheral names and device globs it
  matches, its base address per family (for a run without an SVD), its
  size, `args`, what it covers and what it leaves out. Entries may name a
  model in an existing shipped plugin (`plugins/ns16550.lua`,
  `plugins/uart.lua`'s PL011, `plugins/sp804.lua`, `plugins/esp32c3.lua`'s
  UART/TIMG/SYSTIMER) instead of copying it. The library is found in the
  source tree the binary was built from (`build_options.src_root`), else
  installed under `share/ladybug/plugins/lib`; `--library DIR` overrides.
- *Matching* (`src/modellib.zig`): per unmodelled report window, a model
  matches by (a) the SVD peripheral name (`USART2` against `USART*`) and
  device name (`STM32F429*` against the model's globs), or (b) with no
  SVD, its base address inside the window for the image's family. The
  family is `--family`, else the SVD's device name, else a fingerprint of
  the image's bytes (`stm32f4xx`, `nrf51`, `esp32c3`, `fe310`/`freedom-e`
  strings, HAL symbol names), else unknown -- and then an address match
  is taken only when one family's model claims the address, and says so
  in a note. A 4 KiB page window (no SVD) may hold several matched models
  (an F4's RCC at 0x40023800 and FLASH at 0x40023c00 share a page): each
  is wired at its own base, and the page's registers no model covers get
  a scaffold stub over the gap, as before. `--no-library` is the old
  behaviour. The scaffold JSON's `plugins[]` gain `library` (the manifest
  id) and `covers`/`leaves_out`; the notes say why each matched.
- *The measure* is the report's: `ladybug.mmio-report/1` gains `summary`
  (`windows`, `unmodelled_windows`, `registers`, `sites` -- distinct
  device-access pcs, which only grows as a boot gets further --
  `stuck_polls`, `first_stuck`), and tests/firmware/library_check.py
  (percommit `library`) runs the same N-round loop (run, report, scaffold
  the next round) with stubs and with the library on each target, and
  compares the last rounds' summaries and consoles.
- *HLE is a session's, over the instrumentation core.* `src/hle.zig`: a
  set of replaced functions, each an `on_pc` hook at its entry (the Thumb
  bit dropped) calling a Lua handler in the analysis sandbox
  (`lua.Script.loadAnalysis`, as `--script`). A handler library is a Lua
  file returning `{ name, handlers = { HAL_Delay = function(call) ... } }`;
  the handler gets a `call` object -- `call:arg(i)`, `call:ret(v)`,
  `call.ra`, `call:cstring(a)`, `call:read/write`, `call:console(s)`
  (the machine's console sink, so `--end-output` and `console` in the JSON
  see it), `call:icount()`, `call:log(s)`, `call:stop()` -- and returns
  nothing to replace the call, or `false` to let the body run. ladybug
  then returns to the caller by the frontend's convention (below) without
  executing the body. Libraries ship in `plugins/hle/` (`stm32_hal.lua`,
  `nrf_sdk.lua` -- nRF SDK and Zephyr, `esp_idf.lua`, `libc.lua` for the
  printf family and `puts`/`putchar`); a bare name resolves there.
- *Conventions* (`hle.Abi`), at the entry before the first instruction:
  AAPCS (r0-r3 then the stack; r0; return to lr, on the A profile the
  T bit from lr bit 0 -- interworking -- and on the M profile an
  EXC_RETURN lr refused), AArch64 (x0-x7; x0; x30), RISC-V (a0-a7 then
  the stack; a0; ra), Xtensa windowed (before `entry`: the caller's
  `callN` left PS.CALLINC = N, the arguments in a(4N+2)..a(4N+7), the
  return address in a(4N) with the window increment in its top two bits;
  the result goes to a(4N+2) and the pc to a(4N)'s low 30 bits with the
  pc's top two -- the window never rotates) and call0 (a2-a7; a2; a0;
  chosen when the function does not start with `entry`), MIPS o32 (a0-a3
  then sp+16; v0; ra), SysV x86-64 (rdi, rsi, rdx, rcx, r8, r9 then
  rsp+8; rax; pop the return address) and i386 cdecl (esp+4; eax; pop).
- *Configured by* the machine file's `"hle": [{ "library": "stm32_hal",
  "functions": ["HAL_Delay", "HAL_GetTick", "HAL_UART_Transmit"] }]` (a
  function is a symbol, `SYMBOL=HANDLER`, or `0xADDR=HANDLER`; no
  `functions`: every handler whose symbol the image has), `emu --hle
  LIB[:FN,...]` (repeatable, added to the machine's), and MCP's `hle` tool
  (adds entries to the session's machine and reloads it). The C API
  builds a machine file's `"hle"` at open, so the MCP session has it.
- *Marked in traces*: a replaced call is a binary-trace `event` of a new
  kind 4 (`hle`: number = the entry's index, from = the function, to =
  the return address) and a `log` record `hle: NAME(args) -> value`;
  `trace info` counts them; `emu --json` gains `hle` (each function, its
  address, its calls). An instruction trace shows the call going to the
  entry and the next instruction at the return address, with the event
  between.
- Checks: unit tests in modellib.zig, hle.zig (each convention on a
  synthetic state) and scaffold.zig; tests/firmware/hle_check.py
  (percommit `hle`): the G474 HAL trial firmware with no UART or timer
  model gets to `tick 2` with HAL_UART_Transmit/HAL_Delay/HAL_GetTick
  replaced, the trace's events, and one function per frontend (built
  test programs) through each convention.

**RH-1, RH-2 results (2026-11-28).** Done as designed, with these
decisions and changes:

- *No family, no address match* (changed from the design's "one family's
  claim"): 0x4000c000 is an nRF's TEMP and the example hello's UART, so
  an address alone is no evidence. Scaffold says when some family has a
  model at an unmatched window ("give --family"). The family came from the
  image's strings on every target without an SVD (`stm32f4xx` 318 times
  in the PLC, `freedom-e300-hifive1` in the FE310's) and from the SVD's
  device name otherwise.
- A page window (no SVD) takes every instance of the family it overlaps,
  each at its own base; what they leave gets stubs per run of 1 KiB
  blocks. A large model (the FE310's CLINT, 64 KiB) matches the page its
  mtime read fell in. Two manifest features came from the targets: a
  family's `memory` map (the FE310's DTIM is not in its segments: the data
  segment's load address is in flash), and `rom_writes` (MicroPython
  faulted until the flash region sent its stores to the NVMC model, as the
  curated nrf51-microbit machine does). L4 and G4 share the PWR and FLASH
  models; the G4's RCC is AG-7's.
- The measure is the report's new `summary`. tests/firmware/library_check.py
  (8 rounds at most of 3M instructions, until scaffold adds nothing; both
  arms from the same first machine, so the stub arm gets the FE310's
  memory map too), Debug build:

  | Target | stubs: rounds, sites, stuck, console | library: rounds, sites, stuck, console |
  |---|---|---|
  | P2IM PLC (F429, no SVD) | 2, 46, 1 (PWR.CSR ODSWRDY), 0 B | 3, 114, 0, 0 B: in `Modbus::poll` |
  | P2IM CNC (F407, no SVD) | 2, 32, 1 (RCC.CR HSERDY), 0 B | 3, 184, 1 (USART2 RXNE: waiting for G-code), 891 B: GRBL's `$0=`... |
  | MicroPython (nRF51, SVD) | 3, 11, 1 (CLOCK HFCLKSTARTED), 0 B | 6, 210, 0, 122 B: the banner and `>>> ` |
  | AG-7 STM32G474 (SVD) | 2, 37, 1 (RCC.CR PLLRDY), 0 B | 4, 134, 0, 104 B: banner, `SYSCLK 170000000 Hz`, `tick 0` |
  | AG-7 FE310 (no SVD) | 2, 4, 1 (PRCI hfrosccfg), 0 B | 4, 35, 0, 84 B: `core freq at ... Hz`, `hello world!`, exit code 0 |

  The stubs stall at the first poll they cannot answer because scaffold
  never regenerates a device it modelled (by design: the next bit is a
  line the agent adds); the library models answer the whole family of
  polls. All five in about 25 s, run in parallel.
- *HLE*: handlers register with `handler(name, fn)` (an analysis load
  drops a chunk's return value). On the STM32G474 trial firmware with no
  peripheral at all, `stm32_hal` gets to `tick 2` in 10007 instructions
  (the banner and clock line exact); on the library's machine with its
  UART and timer models removed, HAL_UART_Transmit/HAL_Delay/HAL_GetTick
  alone get there; ESP-IDF's hello_world on the C3 (names from the app
  ELF, `"symbols"`) runs to esp_restart in 2,478,596 instructions,
  vTaskDelay x11; every arch suite's t_hello with puts_/report replaced
  -- v6m, v7a, a64, mips, mipsel, riscv, riscv64, xtensa (windowed),
  xtensa-lx106 (CALL0), x86-64 -- and v7a's t_be_t (Thumb main, ARM
  report) prints the unreplaced run's reports. A 400k-instruction trace of
  the G474 has 882 replaced calls. Checks: hle_check.py (percommit `hle`,
  19 checks), library_check.py (`library`, 16), test_mcp's `hle` tool.
- MCP `hle` writes a copy of the session's machine (relative paths made
  absolute; a bare "uart.lua" stays a search name unless it is the
  machine file's) with the entry added, and reloads with the state kept;
  a bad entry puts the machine back. A handler library's own state is not
  in a snapshot (documented): a restored run's HAL_GetTick restarts from
  the instruction count.

Found and fixed on the way: the loader read no symbols from a big-endian
ELF (MIPS BE had none for the debugger, `--profile`, `--start pc=`), and
cleared bit 0 of every symbol on every machine (an x86 hook landed a byte
early); a script's `sp`/`lr`/`pc` were ARM's names on every architecture,
so `cpu.pc = x` on RISC-V wrote nothing and `cpu.sp` on MIPS read r13;
scaffold refused a vector table whose SP has its low bits set (the CNC's
0x2001ffff -- it took the CNC for armv7a) and, extending a machine, made a
bare plugin name absolute against the machine's directory.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 0 failed, 0 skipped -- trace 79 of 79
identical (and -opt1, -defer), snapshot 79 restore exactly, tracejoin 120,
jit 160, fuzz 17 of 17 (numbers unchanged), agent 14, mcp 17 (19 tools),
`library` 16 of 16 in 27 s, `hle` 19 of 19 in 21 s, python 70 passed,
run-c/run-lua pass=60, every kernel fingerprint, arch all. agent_check's
PLC case and mcp_check's stub-editing story now ask for `--no-library`
(their subject is the stubs); agent_check's ESP32-C3 case gets the
library's TIMG0 (esp32c3.lua's) instead of a stub and still loads the app.

Not done: STM32H7 (RCC/PWR by D-domain differ; no target here), the F0/F3/
L0/G0 families, an ESP32 (Xtensa) UART/timer set; UARTE receive DMA, GPIOTE
pin events, TIM compare/capture; nrf_sdk's handlers tested only through the
convention check, not on an nRF5 SDK or Zephyr image with symbols (none
here); esp_flash_read not exercised; HAL_UART_*_IT/_DMA do not call their
completion callbacks; floats in fmt.lua print `<float>`; the i386 cdecl
convention is unit-tested only (the x86 suite runs in long mode); handler
state in snapshots.
**RH-3, RH-4, PK-2 design (2026-11-28).** docs/static-analysis.md is the
user's view.

- *RH-3 signatures.* FLIRT's shape, in a text format of our own
  (tools/sigs/gen_sigs.py's docstring): per function the size, a CRC-32
  with every relocated byte zeroed, a 32-byte prefix with the masked bytes
  `..`, the masked runs, and the call references (offset, encoding,
  callee). Masks come from the objects' relocations, not from decoding
  instructions; the matcher turns a reference back into a target with the
  relocation's own arithmetic (Thumb BL/B.W, ARM BL, JAL, AUIPC+JALR, C.J,
  a word). Scan: every aligned offset is looked up by four unmasked bytes
  within a signature's first 20 (an index on (anchor offset, word)); the
  prefix, then the CRC, decide. Short functions (fewer than 12 unmasked
  bytes, swept: 8 gives 0.983/0.811, 12 0.990/0.802, 16 0.993/0.775, 24
  0.996/0.748 over all images) are named only through the call graph;
  equal bodies are told apart by what they call; ties and the call graph
  iterate together. Database: compiled in (`@embedFile` of gzip, decoded by
  M17's `gunzip`), `--sigs` for more. Sources pinned in
  tools/sigs/build_sigs.sh: newlib/nano/libm/libgcc of GNU Arm Embedded
  6-2017-q2-update (the P2IM firmware's: the PLC's newlib-nano matched 48
  of 48 functions exactly, the CNC's newlib, libm and libgcc 110 of 110)
  and Arm GNU 14.2.Rel1, four multilibs each; STM32F4 HAL v1.7.6 (the
  oldest on ST's GitHub; P2IM used a 2017 one: at -Og, the PLC's flags, 52
  of its 68 HAL functions match exactly anyway) and STM32G4 HAL v1.2.7,
  each at -O0/-Og/-Os/-O2; ESP-IDF v5.5.6 linked into hello_world and
  uart_echo with `-Wl,--emit-relocs` -- RISC-V signatures must be the
  *linked* bytes, since relaxation rewrote 486 of hello_world's 846 library
  functions (a JAL for AUIPC+JALR, GP-relative addressing). HAL's
  stm32_hal_legacy.h and CMSIS's core_cm4.h `#define OLD NEW` lines become
  aliases. 25k Thumb signatures in 1.0 MB, 1k RISC-V in 62 KB.
- *RH-4 triage.* Image facts through `identify.open` (M17's detection and
  base finder; scaffold's Cortex-M flash regions). The device map lifts
  with the frontends' own lifters: `Session.liftAt` (new, additive) on a
  session built from a machine made in memory (`Options.machine_text`,
  additive: one RAM region per 1 MiB span of the segments, an alias region
  for an image linked to run from its STM32 boot alias). Constant
  propagation is an abstract interpreter over the lifted IR: constants,
  `interp.evalScalar` for every `isFoldable` op, loads from constant bytes
  (code -- a linker often makes the text segment RWX, so "not writable" is
  no test -- read-only segments, a raw image), a forward dataflow over
  each function's blocks (exits' register states, a meet where paths join;
  inside a block, writes after a forward branch are forgotten at its
  label, a helper call forgets the globals but the link register). A call
  is an exit writing its own end to the link register: the target becomes a
  function, the walk continues at the return with the callee-saved
  registers. Interprocedural in passes: a callee is walked once per
  distinct argument state its direct calls pass (up to 4, then their meet)
  -- context-insensitive lost ESP-IDF's `systimer_hal_init`, called with
  two contexts -- and a RAM word every constant-address store writes with
  one value reads as it. Code pointers handed to a helper (Thumb's BLX/BX
  through a register, CMSIS startup's `ldr r0, =SystemInit; blx r0`)
  become functions. The M profile's FPU is switched on first (CPACR,
  FPCCR.ASPEN through the address space) or FP code lifts as faults
  (Espruino walked 24 functions before, 504 after). Device space: the
  Cortex-M peripheral and system regions, the ESP32-C3's window, else
  outside the image.
- *`emu --names FILE`* (additive) feeds identify's/triage's names to the
  `--json` stop and the report's symbols, so a stripped image's polls and
  backtraces name HAL functions (and scaffold's models, through the
  report). RH-2 resolves by the image's symbols; giving it these names is
  an integration left to RH-2.
- *PK-2.* A Java GhidraScript (no Python in Ghidra 12 without PyGhidra;
  Gson ships with Ghidra) and an IDAPython script over the same JSON;
  triage `--svd` emits `peripherals` for them. Coverage: M12.SI's drcov is
  already Lighthouse's v2 format (module per segment, named by the file);
  the Ghidra script bookmarks and colours the covered blocks, the IDA one
  colours them.
- MCP tools `identify` and `triage` (no machine needed; triage's lists
  trimmed for an agent's context), a rehost skill step 1 line, docs/json.md
  `ladybug.identify/1` and `ladybug.triage/1`, checks `identify`, `triage`,
  `ghidra` in percommit.

**RH-3, RH-4, PK-2 results (2026-11-28).**

- identify, as if stripped (identify_check; truth: the images' own
  symbols, any FUNC at the address; an alias counts): precision 0.990,
  recall 0.802 over 15 images. PLC 0.97/0.70, CNC 0.99/0.53, Reflow Oven
  0.96/0.51, Gateway 0.96/0.54, Console 1.00/0.85, Soldering Iron (LTO)
  0.87/0.13, Drone 1.00/0.22, Robot (gcc 7) 0.97/0.21, Heat Press and
  Steering (Arduino, gcc 4.8) 0.93/0.16 and 0.90/0.13, AG-7's G474 app
  1.00/1.00 (78 of 78), ESP32-C3 hello_world and uart_echo (the RISC-V
  signatures' sources) 1.00/0.96, crypto and fuzz (not) 0.98/0.92 and
  1.00/0.96; MicroPython (no symbols) 78 named, all newlib. The PLC with
  its symbol table zeroed and as a raw .bin (base found) gives the same
  101 names. A run of identify takes 20-60 ms.
- What is wrong is mostly version drift: v1.7.6's `SMBUS_Slave_ADDR` has
  the bytes of the 2017 `I2C_Slave_ADDR`, `ETH_Delay` and `RCC_Delay` are
  the same static helper, an app function at -O0 can look like a weak
  callback. Recall is bounded by the compiler and flags: the P2IM images
  built by other gccs, or with LTO, match only newlib's assembler routines.
- triage: the facts on every image tried (P2IM, MicroPython v1.9.2-34,
  Espruino 2v25, Zephyr's CVE build with GCC 9.2.0, ESP-IDF v5.5.6 from
  the app descriptor with FreeRTOS, the FE310 trial's esp newlib, the
  Xtensa ESP32 without a device map) in 0.05-0.3 s. The device map against
  real runs' device access sites (triage_check): the PLC 29 of 29 (3M
  instructions), MicroPython 7 of 7 (2M; before code pointers and the
  system region it was 2), the ESP32-C3 hello_world's app 353 of 888 (0.40;
  338 before argument contexts and RAM words) -- ESP-IDF's drivers reach
  most register blocks through heap or context pointers the propagation
  does not follow. The PLC's map has HAL_RCC_OscConfig on ten RCC
  registers and HAL_PWREx_EnableOverDrive reading PWR.CSR (AG-2's stall)
  before any run.
- Ghidra 12.1.2 headless (ghidra_check): 101 of identify's 101 names are
  Ghidra functions, 199 imported references for the 171 device accesses
  (comments "reads RCC.CR"), 67 of 67 drcov blocks bookmarked, the nRF51
  SVD's peripherals volatile blocks with register labels; 16 s for both
  images. The IDA script is not run: no IDA here.

The gate (Debug against this branch's ReleaseFast, a fresh worktree):
0 failed, 0 skipped -- trace 79 of 79 identical (and -opt1, -defer),
snapshot 79 restore exactly, fuzz 17 of 17 (numbers unchanged), agent 14,
mcp 17, identify 34 (18 s), triage 17 (115 s), ghidra 10 (21 s), python
69, run-lua pass=60, every kernel fingerprint, arch all. Two reruns:
run-c alone (pass=60; in the full run it raced run-lua's make of the
same stm32vldiscovery tests, pass=49 and a missing t_unaligned.elf), and
ghidra after a fix -- Ghidra refuses a project path with a `.`-element
(percommit's scratch is tests/firmware/.cache), and the check had exited
0 silently on that; it now prints the failure and puts the throwaway
project in /tmp (or $LADYBUG_GHIDRA_PROJECTS) when its own path has one.

Not done: device maps for MIPS, Xtensa, AArch64/A32 and x86 (their pc,
link and delay-slot conventions; MIPS's `btarget`); a sound treatment of
stores through unknown pointers (they are ignored, so a RAM word can be
wrong where one aliases it); FreeRTOS and Zephyr signatures for ARM (no
pinned build of either here: FreeRTOS is found by names and strings);
signatures from a FreeRTOS/Zephyr/nRF SDK the repository does not build;
Xtensa signatures (the ESP32 hello_world gets none); feeding identify's
names into RH-2's handler resolution.

**AG-8, AG-9, AN-1, AN-2 design (2026-11-28).** Where things live, and
what is reused rather than rebuilt:

- *AN-2 first: a timeline in the C API.* The debugger's reverse execution
  (src/emu_debug.zig: keyframes in a snapshot tree, a store log, `goto`)
  lives inside the REPL; the MCP session is the C API's. So the C API's
  machine gets a timeline of its own (src/timeline.zig, reusing
  `emu_debug.StoreLog` and the machine's `snaptree.Tree`): `lb_timeline_enable`
  (keyframe interval, default 1M instructions) takes a keyframe now and
  hooks stores; every `lb_run` past the frontier runs keyframe to
  keyframe; `lb_timeline_seek(n)` restores the last keyframe at or before
  `n` and runs forward quietly (a keyframe is taken at the frontier first,
  so coming back is a restore); `lb_last_write_json(addr, len, count)`
  answers from the store log; `lb_reg_last_change_json(name)` replays
  the segments newest first with a retire hook watching the register.
  While replaying: console and log sinks muted, the report, output watch,
  unmodelled stops, watchpoints and breakpoints off, the recent-blocks
  ring put back after. Determinism needs the console input the original
  run had: `lb_console_input` while the timeline is on takes a keyframe
  that records the input buffer, and a replay from it uses that buffer, so
  bytes that arrived later are not seen early. State changed by hand
  (registers, memory, console input) drops the future and keyframes here,
  as `EmuDebug.diverged`; a snapshot restore or a reset starts the
  timeline again (its past is not this run's). MCP's `reverse` tool:
  `start`, `status`, `last_write` (with `goto`), `registers` `ago` N / `at`
  N, `memory` at N, `last_change` of a register, `goto` N, `stop`.
- *AN-1: label taint.* src/ir/taint.zig's tracker is a bool per byte; a
  data-flow query needs which source. Additive: an optional label plane
  (`u64` masks, one bit per source, bit 63 the overflow "other sources")
  beside the bools, a label memory shadow, and an observer told about
  conditions (`brcond`, `movcond`), loads and stores through input-derived
  addresses, and stores of input-derived values to the pc; the
  interpreter calls `tk.condition` at `brcond` and sets `tk.pc` at each
  instruction boundary (two lines; the triage path is unchanged).
  src/dataflow.zig owns the sources and the report: `console` (an MMIO
  read during which console input was consumed: label per byte), `fuzz`
  (an unmapped `fuzz` read or a device read consuming fuzz input),
  `mmio:ADDR[+LEN]` (reads of those registers, one label per register),
  `mem:ADDR+LEN[:bytes]` (tainted at start; one label, or one per byte).
  With no source: console, fuzz and every device read. The report
  (`ladybug.dataflow/1`): the labels, the decisions (each condition the
  sources reach: pc, symbol, executions, tainted executions, sources, the
  last compared values and outcome), input-indexed loads/stores, tainted
  indirect jumps, device writes of tainted values (input reaching a
  device), the RAM it landed in (coalesced ranges), registers tainted at
  the end; with `--taint-branch ADDR` (or `branches`), what decides each
  named branch even when nothing tainted it ("not reached by any source").
  CLI: `emu --taint SPEC ... [--taint-branch ADDR] --dataflow FILE`; C
  API `lb_dataflow_begin(spec_json)`, `lb_dataflow_json`,
  `lb_dataflow_end`; MCP `dataflow` (sources, branches, run arguments: a
  run with tracking, its stop and the report).
- *AG-8: forks are processes.* "Copy-on-write over the dirty-page
  snapshots": the server forks itself (os.fork) once per candidate, after
  restoring the base snapshot; each child owns a copy-on-write image of the
  whole machine (guest RAM, devices, the snapshot tree, so every in-memory
  snapshot is restorable in every fork) and pays only for the pages it
  dirties. A child serves the same tools over a pipe; the parent proxies.
  Forks run in parallel on separate cores (a `compare` sends every run
  before reading any result). A candidate is the base's files, or its own
  `plugins`/`machine`/`hle` entry (applied in the child by the existing
  reload, state kept). Several machines per server: every tool takes an
  optional `machine` (default the current one); `machines` lists (with
  each fork's private dirty memory from /proc), selects, opens another
  in-process machine, closes; `compare` runs the same goal (`until_output`,
  `until_pc`, budget) on each and ranks by goal reached, then stuck polls,
  then the report's `sites`, then console bytes; `keep` makes one current
  and closes the rest. POSIX only (os.fork); a server without fork says so.
- *AG-9: the benchmark is files plus two scripts.* tests/agent-bench/:
  `tasks.json` (`ladybug.agent-bench-tasks/1`: image, SVD, goal -- console
  text, a function reached -- budget, time limit), `prompt.md` (the task
  as a fresh agent sees it: the skill's path, the tools, the output
  contract: `OUT/machine.json`), `score.py` (runs the agent's machine on
  the image with the bindings and scores the goal: success, instructions
  to the goal, console), `run.py` (the runner: per task a fresh directory
  and a headless `claude -p --output-format stream-json` with
  `--mcp-config` naming `ladybug mcp` and `--strict-mcp-config`, or
  `--mode cli` without it; parses the stream for tool calls, rounds
  (`emu`/`run` invocations), wall time, cost; scores; writes
  `ladybug.agent-bench/1` results). `reference/` holds a known-good
  machine per task. The gate check (`agent_bench`) validates the task
  file, scores every reference (success) and a stub machine (failure),
  and parses a recorded transcript fixture: never an agent.

**AG-8, AG-9, AN-1, AN-2 results (2026-11-28).** Done as designed, with
these decisions and findings:

- *AN-2, reverse execution in MCP.* src/timeline.zig over the C API's
  machine (C API version 3: `lb_timeline_enable/disable/seek/json`,
  `lb_last_write_json`, `lb_reg_last_change_json`); MCP `reverse`. A run on
  the timeline goes keyframe to keyframe and stops where the uncut run would
  have (a stop, a watchpoint or unmodelled access reported between chunks, a
  breakpoint at a chunk's end). `last_change` replays the segments newest
  first with a new, additive engine hook (`retire_observer`, an
  `on_retire` that is not the trace's), and refuses the pc (the state holds
  it only at block ends). On GRBL given `$$\n`: 6M instructions on a
  timeline (500k keyframes) in 2.7 s Debug, 13 keyframes, 873,420 stores;
  the line buffer's `$` was last written by `protocol_process+0xcc` at
  instruction 71717; registers 1000 back and r4's last change
  (`debounce_isr+0x86`, 0.7 s) with the machine left where it was; `goto`
  the write prints nothing. A replay mutes the console and log, pauses the
  report (a new `paused` flag in mmio_report.zig), turns the output watch,
  unmodelled stops, watchpoints and breakpoints off and puts the
  recent-blocks ring back; C hooks and Lua scripts do see it (documented),
  and an HLE handler's call counts grow. A run from the past re-executes
  and prints again, as the firmware would.
- *AN-1, data-flow queries.* The label plane is additive in
  src/ir/taint.zig (`labels: ?LabelPlane`, `Observer`; bool-only triage
  unchanged) and two lines in the interpreter (`tk.condition` at `brcond`,
  `tk.pc` at each boundary). src/dataflow.zig: sources, the label shadow,
  `ladybug.dataflow/1`. `emu --taint SPEC --taint-branch ADDR --dataflow
  FILE`, `lb_dataflow_begin/json/end`, MCP `dataflow` (a run with tracking,
  detached after). Console bytes needed a change from the design: GRBL's
  USART takes a byte from the input on a status read and returns it on the
  data register's later read, so "the read during which input was
  consumed" labelled the wrong access. A consumed byte now waits, and labels
  the next device read whose value it is (an address-space hook sees the
  value). On GRBL: three labels, each delivered by `usart_getc` reading
  USART2.DR; 17 decisions in serial_rx_hook, protocol_process and
  protocol_execute_line; `$$` in the line buffer at 0x20000d10;
  `protocol_execute_line+0xe` decided by `console[0]`; 9 s for 6M
  instructions in Debug (the exact form). The MCP tool gives the same 17
  decisions. 63 labels, then a shared "other". Control dependences are
  not followed; on ARM a branch's compared values are the flag and 0.
- *AG-8, forks.* The server holds machines (python/ladybug/mcp.py `Hub`):
  `main`, others from `machines {action: open}`, forks. A fork is
  `os.fork` of the server after restoring the snapshot: a copy-on-write
  image of the whole machine, snapshot tree included, serving the tools
  over a pipe. Every tool takes `target` (`open` already has `machine`).
  `compare` sends every fork its run before reading any result. `keep` of a
  fork exports its state, snapshots and breakpoints into an in-process
  machine, so it can be forked again. On AG-7's G474, forked four ways at
  HAL_RCC_OscConfig (the agents' machine twice, scaffold's as is, plus an
  empty plugin): an identical fork costs about 1.8 MiB private dirty; a
  candidate with its own machine file costs about 14 MiB (the machine is
  rebuilt). Comparing all five to `tick 2` took 14.6 s against 14.1 s for
  one alone; the agents' two rank first (120 sites, no stuck poll), the
  scaffolded ones stall on a poll (26 sites). The only other thread at a
  fork is the Lua watchdog, which marks a forked child (pthread_atfork):
  in a fork, Lua timeouts are off.
- *AG-9, the benchmark.* tests/agent-bench/: five tasks, the prompt,
  score.py (the bindings, the task's budget), run.py (a headless `claude
  -p --output-format stream-json --strict-mcp-config`, with `--mcp-config`
  naming `ladybug mcp` in mcp mode; tools limited to file tools, the
  ladybug binary, `timeout` and a few shell commands). The PLC's reference
  is the model library's machine (library_check's last round). First run,
  MCP mode, this branch's Debug build, the default model:

  | Task | Success | Rounds | Tool calls | Wall | Cost |
  |---|---|---|---|---|---|
  | fe310-hello | yes | 3 | 7 | 2.3 min | $0.39 |
  | g474-hal | yes | 4 | 12 | 6.0 min | $0.43 |
  | cnc-grbl | yes | 3 | 8 | 1.2 min | $0.41 |
  | plc-modbus | yes | 5 | 8 | 1.2 min | $0.39 |
  | upy-microbit | yes | 3 | 9 | 2.1 min | $0.44 |

  None read an answer. *Every agent used the CLI only*: the MCP server was
  connected in each (`mcp_servers: ladybug:connected`), and no agent
  called an MCP tool. With the model library a boot takes one or two
  rounds of `emu` and `scaffold`, and the CLI loop is enough, as AG-7
  found. A benchmark that rewards the MCP tools needs tasks where a round
  is expensive: long boots past a snapshot, or a choice between models.
  Not run: cli mode, repeats.

Found and fixed on the way:
- A forced snapshot restore onto a machine with a different device set
  (MCP `reload` after adding a peripheral to the machine file, a fork's
  candidate machine) panicked in `restoreDevices` (a for loop over
  slices of different lengths). Devices now match by name; a device the
  snapshot lacks stays at reset (`Session.applyDevicesByName`).
- The test plugin's USART (tests/firmware/plugins/stm32.c) left
  `rx_drained`/`rx_next` out of its saved state. After a run drained the
  console input, restoring to before the input was read never read it
  again (seen on 7b5facf). Both are saved now; a blob of the registers
  alone still restores.
- Restoring a snapshot rewinds the console input (its position is in the
  snapshot), so input given again after the restore is read twice. This
  is by design, and docs/mcp.md now says so.

- RH-1 had left agent_trial_check's scaffold expectation stale: since
  the model library's FE310 map, scaffold gives QSPI flash at 0x20000000
  and a `dtim` at 0x80000000, not `flash` at 0x20400000 and `ram`. The
  check now asks for a ROM over the load address and a RAM at 0x80000000,
  under any name.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 0 failed, 0 skipped once agent_trial's
expectation was fixed (that check failed in the full run and passes 6 of
6 alone). trace 79 of 79 identical (and -opt1, -defer), snapshot 80
restore exactly, tracejoin 120, jit 240, fuzz 17 of 17 (numbers
unchanged), agent 15, mcp 17, library 16, hle 19, `analysis` 23 of 23 in
73 s, `fork` 15 of 15 in 64 s, `agent_bench` 12 of 12 in 83 s, python 73
passed, run-c/run-lua pass=60, every kernel fingerprint, arch all. The
first full run filled the user's /tmp quota (the scratch builds, other
agents' files) and wrote no results; it was run again after clearing the
caches.

Not done: a register's last change on a machine with several cores
(the observer counts every core's retires and reads the focus core's
state); taint across a timeline replay (a query is one run); labels by
fuzz-input offset through a model that buffers input (only direct reads);
the benchmark in cli mode and repeated (variance); forks on a non-POSIX
host; a fork of a fork without `keep` first.

**IO-1..IO-4 design (2026-11-28).** The target's world goes through two
new host services a model reaches from `dev`, so every device model stays
a sandboxed Lua script and every byte that crosses into the host is one a
machine file named:

- *Host files* (`src/emu/hostio.zig`). A peripheral entry's `"files":
  {"image": "flash.bin", "fb": {"path": "fb.png", "write": true, "size":
  "4M"}}` names files relative to the machine file. The host reads each
  into a buffer at setup (`size` pads or creates it, with `fill`), the
  model sees it as `dev:file_read(name, off, len)`, `dev:file_size(name)`,
  `dev:file_write(name, off, bytes)` and `dev:file_set(name, bytes)`
  (writes only to a `"write": true` file), and the host writes a changed
  writable file back when the machine is torn down (`dev:file_flush`
  sooner). The buffers are part of the device's snapshot when writable, so
  a fuzzer's restore puts an EEPROM back. A script still cannot name a
  path: the sandbox is unchanged.
- *A packet port* (`src/emu/netdev.zig`). A peripheral entry's `"net":
  {...}` gives the model one Ethernet port: `dev:net_send(frame)`,
  `dev:net_recv()` (a frame or nil), `dev:net_pending()`. Backends, any
  of which may be combined with `pcap` (every frame both ways written to a
  pcap file): `"pcap_in": FILE` (frames from a pcap file, one per
  `net_recv`, each no sooner than `gap` instructions after the last),
  `"socket": PATH` (a Unix stream socket, QEMU's `-netdev stream` framing:
  a 4-byte big-endian length then the frame -- the test's scripted peer,
  or QEMU itself), `"tap": IFNAME` (Linux TAP; needs CAP_NET_ADMIN or a
  persistent tap the user owns, refused with the reason otherwise) and
  `"fuzz": true` (frames from the fuzz input, a 2-byte little-endian
  length then that many bytes, once the input is active). A MAC model
  polls with a host-poll timer (`dev:host_poll`), as a UART polls the
  console. `emu --json` gains `net` (per port: frames and bytes each way).
- *IO-2 bus devices*: the controllers are models in the library's family
  files (STM32 I2C v1 -- F1/F2/F4 -- and v2 -- F0/F3/F7/L4/G4 --, STM32
  SPI with a GPIO chip select named in args, read from the library's GPIO
  model through the script's shared registry of instances) and the
  devices are one shared module, `plugins/lib/busdev.lua`
  (`require("busdev")`): a 24Cxx EEPROM (1 to 2 address bytes, page
  writes, backed by a host file), a SPI NOR flash (JEDEC ID, READ/FAST
  READ, page program, sector/block/chip erase, WEL/WIP status, SFDP-less;
  backed by a host file: a FAT or LittleFS image built on the host is
  "mounted" by being the flash), a scriptable sensor (a register map, per
  register a sequence of values or a ramp over the clock) and an SSD1306
  (I2C control bytes, horizontal/vertical/page addressing, the
  framebuffer written as a PNG -- stored deflate, no dependency -- or PBM
  to a host file at each display update). Attached in args:
  `"devices": [{"type": "at24c", "addr": "0x50", "size": 4096, "file":
  "eeprom"}]`. Every bus transaction is also an `emu --json` -visible
  count and, with `"log": true`, a `dev:log` line (`i2c1: w 0x50 [00 10
  ...]`), which is what IO-4's bus-level recordings compare against.
- *IO-4 recorded hardware*: `ladybug.hw-trace/1`, JSON lines -- a header
  `{"schema": "ladybug.hw-trace/1", "source": ..., "device": ...}`, then
  `{"op": "r"|"w", "addr", "size", "value", "t"?, "pc"?}` per register
  access, or `{"bus": "i2c", "op": "w"|"r", "addr7", "data": [...]}` per
  bus transaction (docs/hw-trace.md). `ladybug hwtrace import --from
  csv|openocd|gdb|itm|saleae-i2c|saleae-spi IN -o OUT` converts what a
  user records (a generic CSV, an OpenOCD `mdw`/`mww` or GDB `x/` session
  log, an ITM/DWT SWO capture's data-trace packets, Saleae Logic 2's I2C
  and SPI analyser exports); `hwtrace info` summarises one. ladybug never
  drives hardware. `ladybug diff --reference hw:FILE` runs ladybug with a
  device-access log of the recording's windows (a new `--mmio-log FILE`,
  JSON lines in the same schema) and aligns the two per register: the
  first read whose value differs (the model answered differently), the
  first write that differs (the firmware took a different path), and the
  accesses one side has and the other does not. The replay model
  (`plugins/lib/replay.lua`, `model = "replay"`) answers a device's reads
  from a recording -- per register, the recorded values in order, then the
  last one -- and checks its writes against it (a mismatch is a log line
  and a count), M18's record/replay applied to one device.
- *IO-1 networking*: MACs in the library -- the LAN9118 of QEMU's MPS2
  boards (`hw/net/lan9118.c`: the PIO FIFOs, the MAC CSRs through
  MAC_CSR_CMD, the PHY through MII_ACC, the EEPROM-less MAC address,
  interrupts) so a firmware runs on ladybug and on QEMU alike, and the
  STM32 ETH (F4/F7 Synopsys MAC with its DMA descriptor rings, normal and
  enhanced descriptors, the MDIO with a LAN8742A PHY). Acceptance
  firmware: lwIP 2.2.0 (BSD) in NO_SYS raw-API mode, an ICMP-answering
  stack with a TCP echo on port 7 and a UDP command parser on port 7777
  carrying a planted bug (a length byte trusted into a stack buffer),
  built for the MPS2-AN385's LAN9118 (clang, as the arch suites) and for
  an STM32F407 on ST's F4 HAL ETH driver (`firmware/build_io.sh`). The
  check's peer is a Python script on the Unix socket answering ARP and
  sending pings and a TCP echo session; the same firmware on QEMU (`-nic
  socket` is not stream framing, so `-netdev stream,server=off,addr.type=
  unix`) answers the same; packet fuzzing (`"fuzz": true`) finds the
  planted bug from a valid UDP seed. The ESP32's EMAC and Wi-Fi are left
  for later unless time allows (ESP-IDF's ethernet example needs a PHY
  driver and the ESP32's EMAC DMA, a block QEMU's fork does not model).
- *IO-3 USB* (design, 2026-11-28, second coder): three layers, as IO-1's
  packet port. (1) A **USB port** on the host side, `src/emu/usbdev.zig`
  (a peripheral's `"usb"` in the machine file, beside `"net"`): it moves
  URBs, nothing more -- events for the model (a bus reset, an URB: an
  endpoint, a direction, a setup packet on EP0, OUT data or the IN length
  wanted, transfer flags; the cancellation of one) and the model's result
  per URB (a status -- 0 or a negative errno, -EPIPE for a STALL -- and IN
  data or the OUT count). Lua gets `dev:usb_next()`, `dev:usb_done(id,
  status, data|actual)` and `dev:usb_pending()`. Sources: `"usbip": ADDR`,
  a USB/IP server (`src/emu/usbip.zig`, the wire format of the kernel's
  usbip_protocol.rst) on a Unix socket (`@NAME` abstract, or a path) or
  TCP (`HOST:PORT`/`PORT`, 127.0.0.1 by default) answering OP_REQ_DEVLIST
  and OP_REQ_IMPORT from the device's own descriptors -- the port probes
  the device once it connects (a reset, GET_DESCRIPTOR device and
  configuration, as a hub driver does) -- then USBIP_CMD_SUBMIT/RET_SUBMIT
  and CMD_UNLINK/RET_UNLINK; vhci's SET_FEATURE(PORT_RESET) to the port is
  a bus reset, as usbip-host takes it; `"exit_on_detach"` ends the run when
  the importing client disconnects. `"fuzz": true`: the fuzz input, one URB
  at a time -- a record is a byte (0x40: a bus reset; else the endpoint in
  bits 3:0 and IN in bit 7), then for EP0 an 8-byte setup packet and an
  OUT request's wLength bytes of data, for another endpoint a 2-byte length
  and the OUT bytes -- with a bus reset first, an URB timeout (default
  50000 instructions: an IN the firmware never answers does not hang an
  exec) and, once the input is used up, a grace period before the run ends
  so the firmware handles the last URB. `"record": FILE` writes a USB/IP
  session's URBs in that format: a session is a seed. `emu --json`'s `usb`
  per port: URBs, setups, bytes each way, stalls, errors, resets, unlinks,
  timeouts, imports, the VID:PID and configuration the firmware gave. (2)
  The **controller model** `plugins/lib/stm32_otg.lua` (`otg`): the DWC2
  core in device mode, slave (FIFO) mode, as ST's LL_USB and TinyUSB's
  dwc2 drive it -- the shared RX FIFO's status entries (SETUP/"setup done",
  OUT data/"transfer complete", STUP and XFRC when the "done" entry is
  popped), a TX FIFO per IN endpoint with DTXFSTS and TXFE, DxEPCTL/
  DxEPTSIZ/DxEPINT counted down a packet at a time, DAINT and the
  interrupt, the core reset and FIFO flushes, GSNPSID 0x4F54281A (the F4's
  2.81a). It runs URBs as a host controller: SETUP (always ACKed), data
  packets of the endpoint's MPS, the status stage; IN tokens until a short
  packet or the URB is full; NAK while the endpoint is disabled, NAKing or
  its data is not in the FIFO; STALL ends the URB with -EPIPE. Host events
  are taken once the device has been soft-connected (PWRDWN, !SDIS) for a
  debounce, and control transfers leave a gap between them, as a host's
  go in later frames. (3) **Tests**: `python/ladybug/usbip.py`, a
  user-mode USB/IP client doing what vhci-hcd and the usb core do (port
  resets, GET_DESCRIPTOR 64 at address 0, SET_ADDRESS, the descriptors and
  strings, SET_CONFIGURATION) then CDC-ACM class traffic -- no vhci, no
  root, no module. Acceptance firmware: ST's STM32 USB Device library
  (stm32-mw-usb-device v2.11.7) CDC-ACM on the F4 HAL PCD (v1.8.6) on an
  STM32F407's OTG_FS (firmware/build_io.sh f407usb), echoing what the host
  writes; a planted stack overflow in SEND_ENCAPSULATED_COMMAND's handler
  (a class request with data: a length byte trusted into a 16-byte stack
  buffer) found by `fuzz --start pc=usb_idle` with `"usb": {"fuzz":
  true}` from a recorded enumeration seed. QEMU has no USB device
  controller to compare with (its hw/usb/hcd-dwc2.c is the DWC2 in host
  mode, for the Raspberry Pi; no STM32 OTG, no nRF USBD), so the cross-
  check is a second driver stack on the same model if time allows
  (TinyUSB's dwc2), then the nRF52840's USBD.
- Each lands with `--json` fields and schemas, MCP tools (`hwtrace`,
  `net`-status in `run`'s output, `framebuffer`), a rehost-skill line,
  docs (docs/devices.md for IO-1/2/3, docs/hw-trace.md), unit tests and a
  gate check (`io-bus`, `io-hw`, `io-net`, `io-usb`; exit 2 without the
  images firmware/build_io.sh makes).

**IO-1, IO-2, IO-4 results (2026-11-28).** Done as designed but for what
is listed as not done; IO-3 not started. Every image is built by
firmware/build_io.sh (pinned sources, pinned image hashes) and checked by
tests/firmware/io_check.py, the gate's `io` line (jobs io, io-hw, io-net).

- *IO-2, buses.* The STM32G474 HAL application (I2C v2, SPI v2) gives its
  console line for line on tests/firmware/io/g474-bus.json: the 24C32's
  boot counter (1, then 2 on a second run: eeprom.bin written back), a
  32-byte page write read back, HAL_I2C_IsDeviceReady's NACK for an absent
  0x51, the sensor's three-value sequence (25.00, 25.06, 26.25 C), the
  SSD1306 frame (the PNG decodes to the drawn frame, 0 pixels differ), the
  W25Q32's JEDEC ID, HELLO.TXT read through the FAT12 volume mkfs.fat made,
  and LittleFS (v2.11.3) formatted on the first boot and mounted on the
  second (boot_count 2: flash.img written back). 29 I2C and 53 SPI
  transactions logged as hwtrace lines. Scaffold's library rounds wire
  stm32.i2c_v2 and stm32.spi_v2 for the image's I2C1/SPI1. I2C v1 runs
  under the F4 HAL in IO-1's F407 firmware (its MAC from a 24C02 at 0xfa).
- *IO-4, recorded hardware.* `emu --mmio-log` (2593 accesses for I2C1 in
  the bus run); `hwtrace import` from OpenOCD, GDB and CSV logs (each the
  run's 2592 accesses back in order), Saleae I2C (29 transactions) and SPI
  (53) exports and an ITM/SWO capture (445 DWT data-value packets on
  LPUART1's TDR: the console, with PCs); `diff --ref hw:` agrees on the
  same recording (2584 events after polls collapse), and classifies a
  sensor byte the hardware read differently (read-value at i2c1+0x24,
  0x1a against 0x19), an extra poll (skipped; read-value with --strict), a
  missing write (path, after 39 events), a changed console byte (write-
  value at lpuart1+0x28, event 5), an I2C sensor byte at the bus level
  (transaction 12), and agrees on SPI at the bus level (53 of 53).
  replay.lua answers I2C1 from a recording with the console unchanged, and
  a recording with another temperature makes the firmware print 27.25 C.
  No recording here comes from real hardware -- ladybug never drives any
  and none was given: the check builds each importer's format from a run,
  as the recorder would have seen it.
- *IO-1, networking.* lwIP 2.2.1 (NO_SYS, raw API) with a TCP echo on 7
  and a UDP command port with a planted stack overflow, on two MACs:
  lan9118.lua (QEMU's hw/net/lan9118.c, register for register) on the
  MPS2-AN385, and stm32_eth.lua (the Synopsys MAC and DMA) under ST's HAL
  ETH on an STM32F407. The scripted peer (tests/firmware/io/netpeer.py,
  user mode, a socket in QEMU's stream framing: no TAP, no host network
  change) gets the ARP reply, three echo replies with their payloads, the
  TCP echo of 36 bytes with a clean close, and a UDP pong from both
  boards on ladybug and from `qemu-system-arm -M mps2-an385 -netdev
  stream` (QEMU 11.1.1) -- the same exchanges and console; a pcap
  replayed twice gives byte-identical output pcaps; packet fuzzing
  (`"net": {"fuzz": true}`, `fuzz --start pc=net_idle`) from one valid UDP
  frame finds the overflow at exec 1223 on the LAN9118 (2563 instructions,
  a branch to 0 returning from set_name's tail call) and exec 3609 through
  the F407's DMA descriptors; the crash replays under `emu --input`; a TAP
  the user cannot open is exit 3 naming CAP_NET_ADMIN. `emu --json` (and
  an MCP run's result) has `net`.

Decisions: a script named by a path is loaded once per file (it was once
per peripheral, so two instances of a library file never shared a
script's globals despite docs/plugins.md -- found because the SPI could
not see its GPIO's chip select; behaviour for machines whose instances
share nothing is unchanged); a writable host file is in the device's
snapshot; a MAC takes one frame at a time, when the firmware is ready, so
a fuzz-fed port ends the run right after the firmware handled the last
frame (reading ahead ended runs before the frame was processed); sockets
may be in Linux's abstract namespace (`@NAME`; the check's scratch paths
are past AF_UNIX's 108 bytes); the SSD1306 renders as a mounted module
shows it after the usual 0xa1/0xc8 init (upright); lwIP's IP/UDP/ICMP
checksums are not checked on receive (as a port to a checksum-offloading
MAC does) so mutated frames reach the parser.

Findings: QEMU's lan9118 computes the TX end padding from bits 25:24 of a
word count (always 0) and its RX_DP_CTRL fast-forward leaves the packet's
size behind -- copied, and noted in the model. `ladybug diff --ref
qemu-m:mps2-an385` on the never-halting network firmware ran QEMU's
oracle past --max-insns (8.9 GB of trace for 40k instructions before it
was killed): the oracle has no stop for a firmware that never halts, so
IO-1's QEMU comparison is behavioural (consoles and the peer's exchanges),
not per instruction. The shared tmpfs quota is tight with several agents:
hw diffs now remove their temporary directories.

Not done: IO-3 (USB) entirely -- the OTG_FS/USBD model, the USB/IP
server and the descriptor/setup fuzzing (the design above stands; the
DWC2 core's FIFOs and endpoint-0 state machine are the bulk). The ESP32's
EMAC and Wi-Fi as a packet interface, virtio-net and smc91x (the LAN9118
is QEMU's MAC for the Cortex-M boards and was compared instead); checksum
offload in stm32_eth (CIC ignored); nRF TWIM/SPIM and Espressif I2C/SPI
controllers for busdev; NVS images (an ESP-IDF partition is a file-backed
SPI flash the C3/ESP32 models would need to route through "files"); the
SSD1306's scrolling; the native C plugin ABI's equivalents of
dev:file_*/dev:net_* (Lua only); instruction-level QEMU comparison of
the network firmware (above); a recording from real hardware.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 1 failed, 0 skipped -- unit, trace 79 of 79
(and -opt1, -defer), snapshot 79, tracejoin 120, jit 160, fuzz 17 of 17,
fuzz-boot 2, agent 15, mcp 17, library 16, hle 19, python 82 passed, run-c
and run-lua pass=60, every kernel fingerprint, arch all; `io` 31 of 31
(io 7, io-hw 16, io-net 8). The failure is agent_trial's FE310 scaffold
expectation (flash at 0x20400000 from the ELF; scaffold now gives the
FE310 family's memory map of RH-1, flash at 0x20000000 and the DTIM): W4
touches neither scaffold, modellib, the FE310 family nor that check, so it
is the RH-1/RH-2 merge's, left to its owner.

**IO-3 results (2026-11-28, second coder).** Done as designed (the IO-3
design bullet above), and the nRF USBD too. Every image is built by
firmware/build_io.sh from pinned sources with pinned image hashes
(reproducible wherever the toolchain is unpacked: its path is mapped out
of the debug info as WORK's is) and checked by io_check.py's `usb` part,
the gate's `io-usb` job (13 checks, ~30 s on ReleaseFast, ~2 min Debug).

- *Enumeration over USB/IP.* ST's STM32 USB Device library v2.11.7
  CDC-ACM on the F4 HAL PCD v1.8.6 (firmware/io/usb/, an STM32F407 board,
  tests/firmware/io/f407-usb.json) exported with `"usb": {"usbip":
  "@NAME"}`: OP_REQ_DEVLIST from the device's own descriptors (0483:5740,
  class 2, interfaces 2/2/1 and 10/0/0, read by the port's probe when the
  device connects), OP_REQ_IMPORT, then python/ladybug/usbip.py -- a user-
  mode client doing what vhci-hcd and the usb core do -- runs 15 control
  transfers (vhci's two SET_FEATURE(PORT_RESET)s, GET_DESCRIPTOR(64) at
  address 0, SET_ADDRESS, the device descriptor, the 9- and 67-byte
  configuration, the language IDs and three strings, SET_CONFIGURATION,
  GET_CONFIGURATION 1, GET_STATUS self-powered, a BOS request STALLed),
  then CDC-ACM: SET/GET_LINE_CODING round trip, SET_CONTROL_LINE_STATE,
  SEND_ENCAPSULATED_COMMAND, three echoes through the bulk endpoints (10,
  66 -- two packets -- and 7 bytes, byte for byte), an IN with nothing to
  send unlinked (RET_UNLINK -ECONNRESET) and the device answering after
  it. `emu --json`'s usb: 30 URBs, 21 setups, 385 bytes in, 95 out, 1
  stall, 3 resets, 1 unlink, 1 import, 0483:5740, configuration 1; the
  run ends when the client leaves (`exit_on_detach`). Scaffold's library
  rounds wire stm32.otg_fs by address (no SVD), and the machine they make,
  given a USB port, enumerates the same way. MCP `usb` does the session
  for an agent (open, then usb cdc=true) and records it as a seed.
- *The cross-check.* QEMU has no USB device controller to compare with --
  hw/usb/hcd-dwc2.c is the DWC2 in host mode (the Raspberry Pi's), and
  there is neither an STM32 OTG nor an nRF USBD -- so the cross-check is a
  second, independent driver on the same model: TinyUSB 0.19.0's dcd_dwc2
  and CDC class on the same board (firmware/io/usb/tinyusb_f407.c)
  enumerates through the same session with the same 15 statuses, echoes
  the same three messages and STALLs SEND_ENCAPSULATED_COMMAND (TinyUSB's
  CDC has none). It found two host-timing assumptions in the model, both
  fixed: the first SETUP after a bus reset must wait out the reset
  recovery time (TinyUSB flushes the RX FIFO in its reset handler; ST's
  does not), and a SETUP flushed before the driver took it is sent again.
- *nRF USBD.* plugins/lib/nrf_usbd.lua (EasyDMA endpoints, EP0's tasks
  and events, SET_ADDRESS done by the hardware as the USBD does it) under
  TinyUSB's dcd_nrf5x on an nRF52840 (firmware/io/usb/nrf52840/, nrfx
  3.4.0's MDK; tests/firmware/io/nrf52840-usb.json): the same enumeration,
  line coding, echoes and unlink; scaffold wires nrf52.usbd by address.
- *Fuzzing.* `"record": FILE` wrote the client's session as a 286-byte
  seed in the fuzz input's format (18 control, 3 OUT, 6 IN records, 2
  resets); through `"usb": {"fuzz": true}` it replays to the same console
  twice (27 URBs, the unlinked IN timing out after 50000 instructions as
  designed). `fuzz --start pc=usb_idle --seed 1`, 2000 execs with
  --triage (128 execs/s ReleaseFast, 0 hangs), finds the planted overflow
  (run_command: SEND_ENCAPSULATED_COMMAND's length byte into a 16-byte
  stack buffer; the return goes to 0) at exec 501 by two routes -- the OUT
  class request through USBD_CDC_EP0_RxReady, and an IN class request
  through USBD_CDC_Setup, which passes the unclamped wLength -- the same
  exec on a second campaign, on Debug and ReleaseFast alike; the crash
  replays under `emu --input` to `invalid-state branch to 0x00000000 in
  run_command`.

Findings: (1) ST's USB Device library arms EP0 OUT with a NULL buffer
twice around a multi-packet IN data stage ("prepare endpoint for premature
end of transfer", then USBD_CtlReceiveStatus); when the host's status OUT
lands on the first arming, the second is left outstanding, and a later
standard OUT request carrying an unexpected data stage (SET_CONFIGURATION
with wLength 256) has its data written to address 0 by USB_ReadPacket --
a host-driven write through a NULL pointer, the fuzzer's first crash (exec
31). On hardware it depends on the ISR's latency against the host's status
stage; on an F4 the write hits the flash alias and is ignored, with SRAM
remapped at 0 it would land in the vector table. ladybug reports it as a
write to read-only memory. Not planted: kept as a found bug, the check
asserts it. (2) The same stack STALLs EP0 IN on the last data packet's
XFRC; a host that starts the next SETUP before the driver handled that
interrupt sees its next IN data stage STALLed -- which is why the model's
host leaves a gap between control transfers, as a real host's (later
frames) does. (3) Scaffold left `nvic_irqs` at ARMv7-M's default 64 while
wiring the F4's OTG_FS at interrupt 67 (never delivered): it now raises
nvic_irqs to the highest interrupt it wires.

Decisions: the port moves URBs and the controller model runs them (the
packet-level work -- FIFOs, NAKs, toggles of state per stage -- is the
controller's, so a second controller model reuses the port and the host);
the probe enumerates nothing beyond the descriptors (vhci's enumeration
starts from the default state); fuzz mode takes one URB at a time with a
timeout and a grace period, so an exec's length is the input's; the fuzz
record format puts the setup packet first for EP0, so mutations hit
bmRequestType/bRequest/wLength directly; GHWCFG1-4 are an F407's as
TinyUSB's dwc2_info.md lists them (read from hardware); the client lives
in the Python package (python -m ladybug.usbip, MCP usb) rather than
tests/.

Not done: the kernel's vhci-hcd (needs root and a module: never loaded
here; `usbip attach` against a TCP `"usbip": "3240"` should work and is
documented, not tested); isochronous endpoints, DMA mode and the OTG_HS
core; SOF timing, suspend/resume and remote wakeup; the nRF USBD's SHORTS
and the POWER block's USB events (the firmware calls TinyUSB's power-event
hook itself, as its BSP does from USBREGSTATUS); a fuzz campaign on the
nRF and TinyUSB images (they enumerate and echo; the planted bug is in the
ST image); the native C plugin ABI's dev:usb_* (Lua only, as dev:net_*).

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites, at 900b406): 1 failed, 0 skipped -- run-c, whose
test-program build raced run-lua's in tests/firmware (t_bitfield.elf
missing mid-make); rerun alone: pass=60, 0 failed. Everything else as
before W4's: unit, trace/-opt1/-defer 79 of 79, snapshot 79, tracejoin
120, jit 160, fuzz 17, fuzz-bugs 16, fuzz-boot 3, agent 15, mcp 19,
agent_trial 7, library 16, hle 19, python 102 passed, run-lua pass=60,
every kernel fingerprint, arch all; io 7, io-hw 16, io-net 8, io-usb 12
of 12 (the planted bug at exec 501 on Debug as on ReleaseFast). After it,
the nRF check made io-usb 13 of 13 (ReleaseFast) and library 16 of 16 with
the nrf52.usbd manifest entry.

**PK-1, PK-3 design (2026-11-28).** docs/packaging.md and docs/bdiff.md
are the user's view.

- *PK-1 release builds.* `tools/release.py build` runs `zig build
  -Doptimize=ReleaseFast -Dstrip=true` (new, additive: no debug info in
  the binary and libladybug) once per target -- x86_64-linux-gnu.2.28,
  aarch64-linux-gnu.2.28 (glibc 2.28: RHEL 8, Debian 10 and later),
  x86_64-macos.13.0, aarch64-macos.13.0 -- each into its own prefix and
  cache under `--out`, and packs each prefix as it is installed (bin/,
  lib/, include/, share/ladybug/{python,plugins}) into
  `ladybug-VERSION-OS-ARCH.tar.gz`, plus SHA256SUMS. build.zig.zon has no
  dependencies, so nothing is fetched at build time. What is not Linux:
  the KVM commands (`run`, `info`, `kvmcheck`, a KVM snapshot) refuse
  with exit 3 on another host; the handful of raw Linux calls outside the
  KVM layer (the Lua watchdog's sleep and clock, the forkserver's pipe
  I/O and clock, the C API's pid) go through src/host.zig, which is
  `std.os.linux` on Linux (unchanged) and libc elsewhere -- a Linux
  syscall compiles for macOS and does something else at run time. The
  x86-64 JIT is off where it is not x86-64 Linux (it already was); its
  one cast needed `@alignCast` to compile for aarch64.
- *PK-1 wheel.* `tools/release.py` writes the wheel itself (a zip with
  METADATA, WHEEL, RECORD and an entry point: the format is small, and
  setuptools under pip's build isolation would fetch from the network).
  One per target, tagged py3-none-manylinux_2_28_{x86_64,aarch64} /
  macosx_13_0_{x86_64,arm64}: the package, libladybug beside it (where
  _capi already looks first), and the whole install prefix under
  `ladybug/_prefix` so the binary finds its plugins, model library and
  handlers as an installed ladybug does. A `ladybug` console script
  (ladybug/_cli.py) execs the bundled binary with LADYBUG_PYTHON set to
  the wheel's interpreter and LADYBUG_PYTHONPATH (new in pylaunch,
  additive: the package directory for `ladybug mcp`/`diff`/`bdiff`,
  before the source tree's and the prefix's) to its site-packages, so
  `pip install ladybug-*.whl` alone gives the CLI, the bindings and the
  MCP server. diff.ladybug_binary also looks for the bundled binary.
- *PK-1 Docker.* tools/docker/Dockerfile: Arch Linux (the distribution
  this repository is developed on: QEMU 11.1.1, Zig 0.16.0, clang/lld 23
  -- the oracles' QEMU version matters for exactness) pinned to an Arch
  Linux Archive date, the QEMU system emulators the oracles run, clang,
  lld, llvm, gcc, make, Python with pyelftools and pytest, and the
  source tree built and installed at /opt/ladybug; LADYBUG_SRC points at
  the tree, so `ladybug diff --ref qemu:...` works in it. Espressif's QEMU
  fork (esp32/esp32c3 references) is a build argument (WITH_ESP=1), built
  by firmware/build_esp32c3.sh's pinned steps. x86-64 only: Arch Linux has
  no arm64 image. tools/docker/build.sh builds and smoke-tests it.
- *PK-1 one command.* tools/setup.sh: from a checkout or a release
  directory, installs (a wheel into a venv, else a tarball into a prefix,
  else `zig build` from source), checks the install (`ladybug version`,
  an emu run of the bundled hello, the MCP handshake) and registers the
  MCP server with the agent's client (`claude mcp add`, or prints the
  JSON to paste). `--docker` does the same with the image.
- *PK-3 behavioural diff.* `ladybug bdiff A B` (python/ladybug/bdiff.py,
  `ladybug.bdiff/1`, MCP `bdiff`): both versions run under ladybug on
  their machine files (one -M for both, or -M/--machine-b) with the same
  input (`--console-in`, `--input`, more `--emu-args`), recorded with
  `--trace-out` and read with diff.py's binary-trace reader (extended to
  return every instruction's pc in the same pass as the device
  accesses); stdout is the console. Each version gets a function table:
  its ELF symbols through the bindings, else `ladybug identify`'s names
  (`--names` takes identify/triage JSON as `emu --names` does); code no
  function covers is keyed by the named function before it (`after:NAME`)
  so a byte-patched stripped image still aligns. A run becomes a sequence
  of segments (a maximal run of instructions in one function: name,
  instruction offsets from its start); difflib's SequenceMatcher (as
  diff.py would, on lines) aligns the two by function name. Reported:
  the first control-flow divergence (the first segment that is not
  matched, or a matched one whose in-function path differs: the
  offset and both pcs, the segments leading up to it), per-function
  totals (calls, instructions) where they differ and the functions only
  one side ran; the device accesses as (function, kind, address, size,
  value) aligned the same way, with the first difference and the
  added/removed ones by function; the console output's first differing
  byte, both excerpts and a line diff; for functions both tables size,
  whether their bytes changed. Exit 0 the same, 1 diverged, 2 usage, 3
  setup, as diff. Acceptance: tests/firmware/bdiff/app.c built twice with
  Zig's clang (v2 fixes an off-by-one in a range check and inserts a
  function, so every address moves) on a planted input; and the P2IM
  PLC with one conditional branch inverted, both stripped, aligned by
  identify's names -- gate check `bdiff`.

**PK-1, PK-3 results (2026-11-28).**

- *Release builds.* `tools/release.py build` made all four targets in 591
  s on this host: stripped binaries of 5.7-6.6 MB, libladybug 3.5-4.1 MB,
  tarballs 6.8-7.3 MB, wheels 5.1-5.6 MB; packing twice gives the same
  bytes. In a clean `python:3.9-slim-buster` container (Debian 10, glibc
  2.28 -- the oldest the manylinux_2_28 tag allows, no source tree, so no
  src_root fallback) the x86-64 wheel installs with `pip --no-index` and
  its CLI runs hello, the bindings run a machine, `ladybug mcp` lists 23
  tools under Python 3.9; the tarball runs hello; `run` says KVM is
  absent. The aarch64 and macOS builds are checked to compile and be
  aarch64 ELF / Mach-O (the `package` check, ~1 min each in Debug) but
  were not run: no aarch64 sysroot or binfmt here, no macOS.
- *Docker.* Built here without root (the user is in the docker group;
  the daemon has no buildx, so the legacy builder): 331 s, 3.1 GB, btrfs
  metadata peak 7.93 GiB (7.81 before; the image and its layers removed
  afterwards). Inside: QEMU 11.1.1, Zig 0.16.0, clang 23.1.1, as the gate
  host; its smoke tests pass (version, hello, the MCP handshake, `ladybug
  diff --ref qemu:riscv` on t_hello with no differences, the Python
  suite). WITH_ESP=1 (the Espressif fork) is written but was not built.
- *Setup.* `tools/setup.sh --from DIST` installs the wheel into a venv,
  passes its three checks and registers or prints the MCP config; the
  `package` gate check runs it end to end.
- *bdiff, the app.* v1 against v2 on `S 1 5 / S 8 1 / G 1 / Q`: three
  divergences -- v2's one-word-longer .bss clear in reset_handler, then
  the fix (`cmd_set` calls pwm_write in v1, log_reject in v2; cmd_set is
  at 0x10e/0x108, every function moved), then uart_puts printing a
  different string; the CTRL write (0x40020020 = 1, by pwm_write) only v1
  makes; output parting at byte 13 ("OK" against "ERR range 8");
  cmd_set and print_uint in `code_changed`. On an input that misses the
  bug, the same accesses and output, control flow parting only in
  reset_handler. Each version against itself: no difference.
- *bdiff, the PLC.* `ble` -> `bgt` at 0x08000b48 (Modbus::poll+0x14), on
  a 4096-byte fuzz-stream input, 200k instructions: with symbols the first
  divergence is `path` in `_ZN6Modbus4pollEPth` with `branch` at the
  patched pc; both copies stripped (101 identify names), the same
  divergence at the same pc, keyed `after:__udivmoddi4+0x56c`. ~1 min for
  the whole check on a Debug build.
- *Decisions.* Every divergence, not only the first, with
  resynchronisation (the test app's first is a side effect of the fix's
  extra variable); offsets compared only where instruction boundaries
  agree; device and output compared as multisets plus a first difference
  rather than by an O(n^2) alignment; the release wheel written by hand
  (pip's isolation would fetch setuptools); the Docker base the gate's
  own distribution pinned by the Arch Linux Archive, since the oracles'
  QEMU version is part of what the gate proves.

The gate (Debug against this branch's ReleaseFast, a fresh worktree, 2652
s): 0 failed, 0 skipped -- trace 79 of 79 identical (and -opt1, -defer),
snapshot 79 restore exactly, fuzz 17 and fuzz-bugs 16 (numbers
unchanged), agent 15, mcp 19, identify 34, triage 17, ghidra 10, package
(144 s), bdiff (124 s), python 85, run-c/run-lua pass=60, every kernel
fingerprint, arch all.

Not done: running the aarch64 and macOS builds (no hardware or emulated
userland here); the JIT on aarch64 (it is x86-64 code: those builds run
the compact interpreter); Windows; the Docker image for arm64 (Arch has
none) and WITH_ESP=1 not built; signing or notarising the macOS
binaries; bdiff on images without symbols *and* with different layouts
(identify's library names align, the application code between them
does not); bdiff across interrupts that land at different instruction
counts (reported as divergences, then resynchronised).

### M29 — Exactness debts, speed second pass, coverage real firmware hits (proposed 2026-12-02)

Every gate check is green, but the milestones before this one left known
differences from QEMU recorded and unfixed (each to keep a trace or a
fingerprint fixed), a 3-6x speed gap on the multi-core boots, and
instructions and devices real firmware reaches that hello-world images
did not. M29 pays these down. Re-recording a fingerprint or reference is
allowed here, and only with the cause written beside it.

- **EX-1. Kick-all scheduling everywhere.** ESP-3 found by gdb on the
  fork's round-robin loop that every `qemu_cpu_kick` stops every vCPU
  (and that a timer kicks only when it becomes the list's head). The
  S3 has it (`rr_kick_all`); the ESP32, the RISC-V and the ARM
  multi-core machines stop only the running core. Read QEMU 11.1.1's
  tcg-accel-ops-rr.c for the non-fork machines, apply what it does, and
  check the open differences it should close: the ESP32's 10 console
  timestamps (ESP-2), the two-hart RISC-V timestamps (MC-3), armsr's
  two-CPU timestamps.
- **EX-2. The interrupt controllers' recorded differences.** QEMU's
  GICv2 keeps an SPI's pending bit per target CPU (ladybug's is
  shared); QEMU's PLIC leaves a claimed source with its line high
  un-pended until completion (ladybug re-pends at the claim). Each
  gets a bare-metal suite test that tells the two apart, against QEMU.
- **EX-3. RVF-4's findings in the older harts.** Interrupt order
  (QEMU without AIA takes the lowest-numbered pending: ladybug's
  `IP.order` puts MEIP before MSIP/MTIP), mstatus SXL/UXL writes, MRET
  with no PMP rule on every hart, CSRRS/CSRRC with rs1 holding 0
  writing nothing, sie/sip masking VS bits. Each a suite test against
  QEMU, then the fix; the fuzz differ extended to reach each.
- **SP-3. Speed, second pass** (after EX-1..3, which change the
  multi-core schedule it measures). The block-cache invalidation by a
  page-to-blocks index (M26: O(cache) per call); the per-block cost in
  `chainStep`; the TLB flush on every core switch (a TLB per core);
  armv7's 3.5x and the secure chain's 5.7x by profile. Target: every
  Linux boot at 3x QEMU or better, traces unchanged. *(Done 2026-12-02, but
  for the target: SP-3 results below -- armv7-smp2 from 108x (an EX-1
  regression) to 5.4x, xtensa 3.8x to 2.1x, malta-be 5.1x to 4.1x; the
  rest 3.5-7x.)*
- **CV-1. ARM coverage.** ARMv8's AArch32 additions (LDA/STL and the
  exclusives' acquire/release forms, CRC32, AES/SHA, VSEL, VMAXNM,
  VRINT, VCVTA...) on the A64 core's AArch32 EL0 and on the v8 A32
  cores; the GICv3 virtual interface (ICH_* system registers, the
  maintenance interrupt) and its ITS, so KVM runs nested on the GICv3
  machine as EL-1 does on GICv2. Checked against QEMU per suite and by
  a nested boot on virt-a57-gicv3.
- **CV-2. ESP and nRF devices real applications use.** The S3's GDMA,
  AES, RSA, SHA modes and HMAC/DS, PSRAM (and writes through the cache
  window); I2C and SPI controllers for the nRF52 (TWIM/SPIM) and the
  ESP32-C3/S3 into IO-2's bus devices; the ESP32 EMAC into IO-1's
  packet port. Each checked by an ESP-IDF / nRF SDK example against the
  fork (ESP) or by its own echo/register check (nRF), with pinned
  builds.

**CV-2 design (2026-12-02).** The oracle for the ESP devices is ESP-2's
fork (esp-develop-9.2.2-20261109, xtensa-softmmu, `-M esp32s3`), which
models the S3's crypto blocks as thin subclasses of the C3's shared ones
(hw/misc/esp_{aes,sha,rsa,hmac,ds}.c: only the SHA message length, the RSA
and DS block sizes -- 512 bytes, 4096 bits -- and the date registers
differ) and its GDMA as esp_gdma.c behind another register map
(esp32s3_gdma.c). So the S3's blocks are plugins/esp32c3.lua's models with
args, not new code; PEERS (the blocks finding each other) works because
the S3 machine names them all from the same script file. Where the fork has
no model -- the nRF52's TWIM/SPIM (no nRF at all), the C3's and S3's I2C and
general-purpose SPI controllers (the fork models only the ESP32's I2C), and
the ESP32's EMAC (the fork's ESP32 has no Ethernet; its C3 and S3 have
OpenCores' ethoc instead, which ESP-IDF drives only under CONFIG_ETH_USE_OPENETH)
-- the check is the device's own: a firmware that reads back what it wrote
through busdev.lua's devices, or answers netpeer.py, with no QEMU oracle.
Phases, in the brief's order:
- *CV2-1. S3 GDMA, AES, SHA, RSA.* esp32c3.lua's `gdma` with `"s3": true`
  (five channels, each direction's registers at channel * 0xc0 + dir *
  0x60 with its own INT_RAW/ST/ENA/CLR in the generic bits and its own
  matrix source, MISC_CONF at 0x3c8, the DMA view DRAM plus the data cache
  window); `sha` gains the SHA-512 family (384, 512, 512/224, 512/256,
  512/t: the fork's for every chip, 128-byte blocks, the state as 16 H_MEM
  words); `rsa` and `ds` take `blk`, `rsa`/`hmac`/`ds` `date`. Material:
  firmware/esp32s3/crypto (build_esp32s3.sh apps, pinned): the C3 crypto
  app's mbedTLS self-tests, plus the SHA-512 modes over one and several
  blocks, esp_async_memcpy on GDMA's memory-to-memory channel, HMAC and DS
  on the 4096-bit vectors. Checked: the console against the fork's byte for
  byte (linux/esp32s3_apps.py crypto), both cores' trace by fingerprint.
- *CV2-2. HMAC/DS (in CV2-1's app) and PSRAM.* The fork's PSRAM is
  hw/misc/ssi_psram.c on SPI1's CS1 (octal or quad, `-m` sizes it) and the
  cache's MMU mapping 64 KiB pages of it into the data window with
  read/write permission. ladybug: the PSRAM chip on the S3's spi model's
  CS1, its storage in the extmem model, the window's PSRAM pages kept as
  RAM that is saved back to the chip's storage when its MMU entry changes
  (a separate machine file, esp32s3-psram.json, so the PSRAM-less
  machine's window is unchanged). Material: firmware/esp32s3/psram (heap in
  PSRAM, a pattern through the window, GDMA into and out of it) against the
  fork with -m.
- *CV2-3. Buses.* nRF52 TWIM and SPIM (EasyDMA, the shortcuts the nrfx
  drivers use) in plugins/lib/nrf.lua over busdev.lua's devices; the
  ESP32-C3/S3 I2C controller (the command list, the FIFO, the interrupt
  bits ESP-IDF's i2c_master polls) and GP-SPI2 (user-defined transactions,
  CPU-driven) in a new plugins/lib/esp_bus.lua; manifest entries for
  scaffold. Material: an nrfx app (build_io.sh, pinned) and ESP-IDF apps
  (the C3's and S3's i2c/spi masters on a 24C32, a sensor and a W25Q32),
  each printing what it read back; checked by its console.
- *CV2-4. The ESP32 EMAC* (the Synopsys GMAC, the IP of stm32_eth.lua at
  the ESP32's offsets, with EMAC_EXT's clock registers) on IO-1's packet
  port; ESP-IDF's ethernet example with an IP101 PHY against netpeer.py.

**CV-2 results (2026-12-02).** All four items in, as designed but for
what is listed as not done. Every image is pinned by SHA-256 (two builds,
the same bytes) and every check exits 2 without its image.

- *CV2-1, the S3's GDMA, AES, SHA and RSA.* firmware/esp32s3/crypto
  (build_esp32s3.sh apps, d1db2092...) on machines/esp32s3.json: mbedTLS's
  md5/sha1/sha256/sha512/aes/gcm/mpi/rsa self-tests on the blocks, SHA-384,
  512/224, 512/256, 512/200 and 512/8 over 3 bytes (the CPU's M_MEM) and
  600 bytes (GDMA), esp_async_memcpy of 4, 64, 1000 and 4096 bytes, HMAC
  on ESP-IDF's vectors and DS signing two 4096-bit cases: 455,063,030
  instructions to "crypto: done" (~20 s Release), and the console is the
  fork's byte for byte, 9581 bytes with every timestamp, the same in two
  fork runs (linux/esp32s3_apps.py crypto; gate esp32s3-crypto). Both
  cores' trace from reset agrees with the fork's for 90,400,751 lines (of
  the 100M recorded: the SHA, AES and GCM self-tests, on the S3's blocks
  and GDMA); at the next, ladybug's PRO_CPU turn ends one instruction
  before the fork's, as in the PSRAM run below. Fingerprint
  xtensa/expected/esp32s3-crypto.kernel.sha1 (100M); the gate checks the
  first 90M (esp32s3-crypto-kernel, the reference build). The full 455M
  was not recorded: the fork's traced run is ~1M lines a minute.
- *CV2-2, HMAC/DS and PSRAM.* HMAC and DS are in CV2-1's app and console.
  PSRAM: machines/esp32s3-psram.json (esp32s3.json with -m 2M's quad PSRAM;
  the cache window RAM there, esp32s3.json's window unchanged), the S3's
  SPI1 reaching the flash and hw/misc/ssi_psram.c's chip as MISC's
  CS0_DIS/CS1_DIS select them, each chip's select edge as QEMU's
  ssi_cs_default calls it (the m25p80 resets on the rising one, the PSRAM
  on the falling), EXTMEM's PSRAM entries (bit 15; read/write whether valid
  or not, as the fork's IOMMU translates them) mapping chip pages into the
  window, kept in step with the chip's storage when an entry changes or
  SPI1 reads the chip. firmware/esp32s3/psram (02e56e0e...): ESP-IDF's
  PSRAM start-up (the chip ID over SPI1, the memory test through the
  window, 2048 KiB added to the heap), a 192 KiB pattern written by word and
  byte and read back, GDMA to and from PSRAM: 81.8M instructions (3.6 s),
  the console the fork's byte for byte, 3330 bytes (gate esp32s3-psram).
  Both cores' trace from reset agrees with
  the fork's (-m 2M, recorded while the gate ran) for 77,897,413 lines; at
  the next ladybug's PRO_CPU turn ends one instruction (pc 4200f44e) before
  the fork's -- a schedule difference, the multi-core scheduler's (EX's,
  not touched here), the consoles still equal. The fork's fingerprint of
  all 81.8M lines is xtensa/expected/esp32s3-psram.kernel.sha1; the gate
  checks the first 77M (esp32s3-psram-kernel, the reference build).
- *CV2-3, buses.* nrf.lua gains `twim`, `spim` and `gpio` (a SPIM chip
  select on a pin), plugins/lib/esp_bus.lua the C3/S3 I2C master (the
  command list) and GP-SPI2 (CPU mode), all over busdev.lua's devices,
  with manifest entries (nrf52.twim/spim ahead of nrf.twi for the nRF52
  family; esp.i2c, esp.spi2). firmware/io/nrf52-bus (nrfx 3.4's TWIM with
  its event handler and SPIM blocking, aa08c8ac...) on
  tests/firmware/io/nrf52840-bus.json, and firmware/esp-bus (ESP-IDF's
  i2c_master and spi_master, C3 e1d8a503..., S3 bc70052b...) on
  esp32c3.json/esp32s3.json with I2C0 and SPI2 added by the check: each
  writes and reads back a 24C32 page and the boot counter, reads the
  sensor's sequence (25.00, 25.06, 26.25 C), gets an absent address NACKed
  (nrfx's ADDRESS_NACK event, ESP-IDF's probe ESP_ERR_NOT_FOUND), reads the
  W25Q32's JEDEC ID and programs, reads back a page -- 13-14 I2C and 7 SPI
  transactions as hwtrace lines (bus_check.py, gate cv2-bus).
- *CV2-4, the ESP32 EMAC.* plugins/lib/esp32_emac.lua: stm32_eth.lua at
  the ESP32's offsets. firmware/esp32/eth (ffffb40b...): esp_eth on the
  internal EMAC with ESP-IDF's LAN87xx driver (stm32_eth.lua's LAN8742A at
  address 1), lwIP at 192.168.7.2 with a TCP echo and a UDP pong, on
  machines/esp32.json with the EMAC added: io/netpeer.py gets the ARP reply,
  3/3 pings with their payloads, the 36-byte echo with a clean close and
  the pong; the console says link up, the echo and the pong (emac_check.py,
  gate esp32-emac).

Why no QEMU oracle where there is none: the pinned fork's ESP32 machine
has no EMAC at all (hw/xtensa/esp32.c creates no network device; its C3
and S3 have OpenCores' ethoc at DR_REG_EMAC_BASE, which ESP-IDF drives
only under CONFIG_ETH_USE_OPENETH -- another MAC, not the S3's or the
C3's own, which have none); the fork models the ESP32's I2C
(hw/i2c/esp32_i2c.c) and SPI2/3 (esp32_spi.c) but on the C3 and S3 only
SPI1, the flash controller; QEMU has no nRF52 machine. So those four are checked by what the
devices give back on real driver stacks.

Fork findings (kept, as the fork does them): esp_gdma.c's memory-to-memory
transfer copies MIN(IN descriptor size, OUT descriptor length) at a time
without what it has already moved (hw/dma/esp_gdma.c:658), so an IN list
split unlike the OUT one reads past its OUT buffer and ends with
IN_DSCR_ERR: the crypto app's 4096-byte esp_async_memcpy (two descriptors
a side) and both of the PSRAM app's copies fail on the fork, and on
ladybug, the same way. The fork's SHA reset clears only H_MEM's first 8
words (the SHA-512 family's other 8 keep theirs); its 512/t START replaces
the message registers with the t-string block even in DMA mode; its cache
IOMMU translates an invalid entry too.

Decisions: the S3's blocks are plugins/esp32c3.lua's models with args
(gdma `s3`, rsa/ds `blk`, the dates), named in the machine from that one
file so PEERS finds them; the C3's SHA gains the SHA-512 family and the
8-word reset too -- the fork's for every chip; nothing on the C3 asks for
them, and its crypto console is unchanged. The C3 SPI1's transaction takes
a hook (HOOKS.bus_perform, set by esp32s3.lua: a function cannot be in a
snapshot's `self`), used only when PSRAM is configured, so the PSRAM-less
S3's flash path is the one it was. The PSRAM storage is looked up through
the extmem instance's `self` (a restore rebuilds nested tables). The bus
machines for the ESP chips are written by bus_check.py/emac_check.py from
machines/*.json (as fuzz_check.py's C3 machine is), so the fork-matched
machine files carry no device the fork lacks. The manifest's new `esp32`
family has no match strings ("esp32" is in every newer chip's image).

The two turn-boundary differences (a core's turn ending one instruction
early, at 77.9M and 90.4M, ladybug switching to the APP_CPU where the fork
runs the PRO_CPU on; the cause not looked for) are left to EX-1 (kick-all scheduling): the scheduler is outside CV-2.

Re-recorded references: none. The existing ESP consoles and fingerprints
are unchanged (esp32c3-crypto, esp32s3-hello and esp32s3-kernel rerun
after each change; the gate below).

Not done: GDMA for SPI2 (the ESP bus app runs spi_master without DMA: the
fork's GDMA is in plugins/esp32c3.lua and busdev.lua in plugins/lib, and a
script may require only its siblings); octal PSRAM is modelled (the fork's
octal commands and mode registers) but not run against the fork; the
C3/S3 I2C's slave mode and the nRF SPIM3's hardware chip select.

The gate (Debug against ReleaseFast, a fresh worktree with AGENTS.md's
prerequisites, before the two kernel entries were added): 0 failed, 0
skipped -- esp32s3-crypto 9581 bytes, esp32s3-psram 3330 bytes, cv2-bus
all agree, esp32-emac passes, io 7 of 7, esp32s3-kernel 79M, esp32c3-
crypto-kernel 100M and esp32-kernel 55M agree with their fingerprints,
python 102 passed. esp32s3-crypto-kernel (90M) and esp32s3-psram-kernel
(77M) were run alone on the reference build: both agree.

Order: EX (one coder: EX-1..3 all re-record multi-core fingerprints),
CV-1 and CV-2 alongside it; SP-3 after EX merges, alone on the machine.
Acceptance: each item's checks in the gate, 0 failed 0 skipped; every
re-recorded reference explained in this entry.

**EX design (2026-12-02).** Read from QEMU 11.1.1 (accel/tcg/
tcg-accel-ops-rr.c, -icount.c, cpu-exec.c, hw/core/cpu-common.c,
system/cpus.c and cpu-timers.c, util/qemu-timer.c, cpu-common.c's
async_run_on_cpu, target/arm/arm-powerctl.c and helper.c's
gt_recalc_timer, hw/intc/arm_gic.c and sifive_plic.c, target/riscv) and
the fork's 9.2 sources beside them.

- **EX-1.** QEMU 11.1.1's round-robin kicks as the fork's does -- every
  qemu_cpu_kick is rr_kick_vcpu_thread, an exit request on every vCPU
  -- but differs from the fork (QEMU 9.2) in three places that change
  the schedule: (1) cpu_handle_interrupt no longer clears the exit
  request it takes, so the kicked core keeps its own and skips its next
  turn as well (the top of rr's loop clears only the one it stopped at);
  (2) cpu_exit is now qemu_cpu_kick, so rr's kick timer
  (rr_kick_next_cpu's cpu_exit) and qemu_timer_notify_cb's kick every
  vCPU; (3) queue_work_on_cpu's cpu_exit (PSCI CPU_ON and CPU_OFF through
  async_run_on_cpu) kicks every vCPU. A turn prepared with no budget
  (icount_prepare_for_run) fires the timers through
  icount_notify_aio_contexts, whose qemu_clock_notify kicks all of them.
  So `Smp.kick_all` becomes every machine's, and a frontend's `rr_fork`
  (the ESP32 and ESP32-S3) keeps the fork's three differences; the ARM
  cores' PSCI CPU_ON/CPU_OFF kick (`kickRunning`, which on QEMU 11 is
  `kickAll`); the A64 core's timer write tells the scheduler of the one
  channel gt_recalc_timer re-arms, compared with its other channels
  (timer_mod's head test; IMASK does not disarm QEMU's timer), not its
  soonest deadline. Judged by the consoles' timestamps against QEMU's
  (the ESP32's ten, the two-hart RISC-V ones, armsr armv8's on GICv2
  and GICv3: before, RV32 59 of 151 equal, RV64 72 of 189, armv8 53 of
  155, GICv3 56 of 160, the ESP32 10 lines different).
- **EX-2.** The GICv2's SPI pending state per CPU (arm_gic.c's
  irq_state.pending is a CPU mask): a rising edge or GICD_ISPENDR sets it
  for the targets of the time, an acknowledge clears the acknowledging
  CPU's, GICD_ICPENDR every CPU's, GICD_ISPENDR/ICPENDR read the OR; a
  CPU sees as pending only its own (and a level-sensitive line high); a
  GICD_ITARGETSR write moves a pending SPI to its new targets. The
  PLIC's claim clears the pending bit without the line setting it again
  (sifive_plic.c: a source is pended only by sifive_plic_irq_request, a
  device's qemu_set_irq with level 1, which ladybug's devices call where
  QEMU's would). A bare-metal suite test each, against QEMU: t_smp-style
  on virt -smp 2 for the GIC (an SPI targeted at both CPUs taken by
  both), riscv t_plic2 for the PLIC (the pending register between claim
  and completion).
- **EX-3.** The rv32/rv64/gc harts: interrupts taken lowest-numbered
  first within a level (riscv_cpu_pending_to_irq's ctz without AIA:
  M, then S), mstatus SXL/UXL as QEMU's write_mstatus writes them,
  MRET below M with no PMP rule an instruction access fault
  (check_ret_from_m_mode), CSRRS/CSRRC with rs1 = x0... holding 0 writing
  nothing, sie/sip masked with S|LOCAL. A suite test for each against
  QEMU first, then the fix; riscv_fuzz_diff.py extended to reach them.

**EX results (2026-12-02).**

- *EX-1, how it was judged.* QEMU 11.1.1 built from its release tarball
  (sha256 079ffbff...12482) for riscv32/riscv64/aarch64 with a turn log
  added to accel/tcg's rr loop (each turn's vCPU, icount, budget,
  instructions run, exit reason; every kick with its caller; the
  aclint's mtimecmp writes and timer callbacks) -- a scratch build, not
  in the tree -- and ladybug's schedule printed the same way from a debug
  build. The two lists are compared turn by turn. QEMU itself is not
  repeatable: the main thread's resume_all_vcpus kick (and a queued work
  item's cpu_exit) races the vCPU thread's first turn, so a boot starts
  with hart 0 run to its first kick or kicked after 0, 1 or 3
  instructions; of four rv32 boots three were the reference console
  byte for byte, and the rv64 reference is one where hart 0 was kicked
  at icount 0 (hart 1 runs first). ladybug models the outcome where the
  start-up kick lands before the vCPU thread runs.
- *EX-1, what QEMU 11 does that ladybug did not* (each found as the
  first difference of the turn lists, fixed, and the lists compared
  again):
  1. kick-all as designed (above);
  2. a RISC-V WFI does not end its TB and halts by cpu_loop_exit, so the
     instructions after it to the TB's end are counted though they do
     not run (`wfiTail`, the engine's `takeExtraTicks`): OpenSBI's
     sbi_hsm_init wait (wfi; mv; jal) is two -- MC-3's "hart 1 runs 416
     instructions" was 418 on icount, and every timestamp after drifted;
  3. a turn whose budget ran out after a block ends there: cpu_exec has
     returned, and the timers and interrupts due are looked at as the
     next core is prepared (the engine no longer services them first,
     which made the next core's budget miss the deadline);
  4. the timers QEMU fires at the top of the loop and as a core with no
     budget is prepared are every virtual-clock timer due, a core's own
     included (`fireTimers` on the RISC-V harts and the ARM cores);
  5. QEMU's timer list is ordered in ns: two harts' mtimecmp deadlines in
     the same 8 ns tick are not a tie (`nextDueNs`, `deadlineArmed`);
  6. ARM: a TLB maintenance broadcast (the IS forms:
     tlb_flush_*_all_cpus_synced, async_run_on_cpu) kicks every vCPU --
     31,000 of the armsr boot's kicks; PSCI CPU_ON/CPU_OFF too;
  7. ARM: QEMU 11's WFE is not a yield: an event pending (SEV, SEVL, the
     event stream) is taken and WFE goes on, with the exclusive monitor
     set it goes on, else the core halts (EXCP_HLT) until an event or an
     interrupt; the event stream's timer is armed at a deadline QEMU
     computes as counter ticks plus CNTVOFF taken as ns (in the past:
     due at once);
  8. ARM: QEMU's `-kernel` boot stub (six instructions at the bottom of
     RAM) runs on icount before the Image: the two-CPU armsr machines'
     `timebase.boot_ticks` 6 starts the scheduler's clock there
     (`smp_boot_ticks`; the single-core machines' traces are QEMU's from
     the Image's entry and keep 0).
- *EX-1, what it closes.* The RV32 two-hart boot's schedule is QEMU's
  turn for turn for 13,662 turns, 319.5M instructions (before: the first
  turn's end, 0.9M; with kick-all alone, 34M); its console's timestamps
  equal QEMU's on 149 of 151 lines (59 before), the first different at
  QEMU's line 213 (Freeing unused kernel image, 4.17 s, 75 us). Where
  the lists part next: hart 0's turn at 319,517,851 halts in WFI after
  342 instructions on QEMU and does not on ladybug (not found yet). RV64:
  81 of 189 (72 before), the first different moving from line 133 to
  145 -- but its reference console is the run where QEMU's start-up race
  kicked hart 0 at icount 0 (hart 1 ran its first 6.25M instructions
  first), which ladybug does not model. armsr armv8 on two CPUs: 54 of 154
  (53), first different line 56 (55); its turn list is QEMU's through the
  boot stub, then parts at cpu 0's instruction 38,136, a branch in the
  kernel's FDT walk (fdt_next_tag) going the other way -- the tree QEMU
  hands the kernel is not the bytes of machines/virt-a57-linux-smp2.dtb
  (QEMU rewrites /chosen; not chased). GICv3: 56 of 160, unchanged (its
  first difference is the ITS's, MC-1). The ESP32 keeps its old schedule
  (`rr_kick_one`): with the S3's kick-all its console had 27 lines'
  timestamps unlike the fork's instead of 10 -- the fork's turn list
  (gdb, as ESP-3 did) is the next step there; its 55M fingerprint and the
  S3's 79M one and console are unchanged either way.
- *EX-1, re-recorded and changed.* The ladybug-own fingerprints of the
  two-core boots whose first 20M instructions changed: riscv-virt-smp2
  (chunk 2 only: hart 1's first WFI's two uncounted instructions move
  the clock the Linux boot reads -- the turn list shows the new schedule
  is QEMU's), armsr-armv8-smp2 and -gicv3-smp2 (from chunk 0: the boot
  stub's six instructions move every counter read, and the TLB-broadcast
  kicks and WFE end turns where QEMU's end them; the turn lists agree
  through instruction 38,136, as above); riscv64-virt-smp2 and
  armsr-armv7-smp2 are unchanged in their first 20M. machines/
  virt-a53-secure-smp2.json (t_smp3, t_smp4) gets a timebase (tick 16,
  QEMU -icount shift=4's): with WFE no longer a yield, t_smp3's core 1
  waits in an LDXR/WFE loop (the monitor set, so WFE goes on, as QEMU's)
  until rr's kick timer ends its turn -- 100M instructions away at 1 ns
  an instruction, 6.25M at 16 ns. fuzz_boot_check's Linux crash run
  (RV32, one hart) takes 184,355 instructions instead of 189,519 from EX-2
  on (bisected: the EX-2 commit's build gives it, EX-1's changes are all
  behind several cores): the PLIC pends the console's source on each of
  the 16550's raises and not at a claim, as QEMU's does (t_plic2).
- *EX-2.* GICv2 (a/gic.zig `pendSpi`, `pendingWordAll`, `retarget`): an
  SPI's pending latch per CPU as designed, and -- found by the test, as
  QEMU's arm_gic.c has it -- a GICD_ITARGETSR write moves a pending SPI to
  the new targets. tests/firmware/arch/a64 t_smp4 (virt,secure=on -smp 2,
  both cores at EL3): an SPI set pending for both is taken by both (IAR 33
  on core 1 after core 0's EOI; before, 1023), ISPENDR reads the OR, a
  retarget moves it, ICPENDR clears all -- QEMU's UART line for line. The
  PLIC (riscv/plic.zig): a claim leaves the pending bit clear whatever the
  line, a device's raise pends it again (the RISC-V machines forward a
  raise of a line already high, `System.repeat_raises`, as QEMU's
  qemu_set_irq calls sifive_plic_irq_request each time). tests/firmware/
  riscv t_plic2 (RV32 and RV64): pending 0 between claim and completion,
  the source idle after completion until the UART raises THRE again --
  QEMU's; before, pending stayed 0x400 and the source was claimable again.
- *EX-3.* Each finding a suite test against QEMU first, then the fix
  (riscv/cpu.zig): t_qemu11 (RV32 and RV64: MRET to S with no PMP entry an
  instruction access fault at the MRET, MPP M; MSIP, MTIP, MEIP taken in
  that order and SSIP, STIP, SEIP in theirs; sip shows none of the VS bits
  or LCOFIP mip holds; RV64's SXL and UXL take 1 and 2 as written, 3 as
  2, 0 leaving them), t_fszero (gc hart: CSRRS/CSRRC of fcsr, fflags, frm
  from a register holding 0 leave FS Clean). One more the fuzz differ
  found: with SXL written 1, QEMU's sstatus puts SD at bit 31
  (add_status_sd with riscv_cpu_sxl). riscv_fuzz_diff.py `--csr` (with
  --oracle qemu --fp): CSRRS/CSRRC/CSRRSI/CSRRCI on the F, S and M
  interrupt CSRs from random registers, mstatus written with random
  SXL/UXL, MPRV, MXR, SUM, TW and FS Initial/Clean/Dirty, mstatus read back
  after each; before the fixes 10 of 10 RV32 and 8 of 10 RV64 programs
  differed, after 0 of 30 each (gate: riscv-csr-fuzz, riscv64-csr-fuzz).
  The interrupt order and MRET are the suite's (a random program with no
  trap handler cannot take them); CSRRS/CSRRC of a read-only CSR from a
  zero register is illegal on QEMU 11 too (riscv_csrrw_check looks at the
  instruction, not the value), as ladybug had it.

The gate (Debug against ReleaseFast, a fresh worktree, the three
commits and the re-recordings and machine timebase above): 1 failed, 0
skipped -- fuzz-boot, its Linux crash run moved by
EX-2 (re-recorded above; then 3 of 3 alone). Every kernel fingerprint
(the QEMU-recorded RISC-V ones -- rv32, rv64, gc, h -- unchanged and
agreeing after EX-2's PLIC and EX-3's interrupt order), the two-core ones
as re-recorded, snapboot 8 identical, arch all (a64 24/24 with t_smp4,
riscv 20/20 and riscv64 25/25 with t_plic2, t_qemu11, t_fszero),
riscv-csr-fuzz and riscv64-csr-fuzz 0 of 30, the ESP32/S3/C3 checks
unchanged, trace/snapshot 122 of 122.

Not done: the RV32 schedule's next difference (hart 0 halting in WFI
after 342 instructions of its turn at 319,517,851 on QEMU; ladybug's runs
on); armsr armv8's FDT walk taking another branch at cpu 0's instruction
38,136 (the tree QEMU passes is not the machine's .dtb byte for byte:
QEMU rewrites /chosen -- dumpdtb of QEMU's to compare); the RV64
reference console being a run of QEMU's start-up race ladybug does not
model; the ESP32 on kick-all (the fork's own turn list first); the
A32 core's generic timer telling the scheduler when it is armed and its
WFE as QEMU 11's (armv7 two-CPU timestamps are not comparable with
QEMU's anyway); a single core's WFE (still a no-op there, where QEMU 11's
halts: single-core traces unchanged); QEMU's -kernel boot stub on the
single-core ARM machines (their fingerprints are QEMU's from the Image's
entry); the interrupt order and MRET in riscv_fuzz_diff.py (its programs
have no trap handler: the suite has them).
**CV-1, design (2026-12-02).** Read from QEMU 11.1.1 (target/arm/tcg/
a32.decode, t32.decode, neon-dp.decode, vfp-uncond.decode, translate.c,
translate-neon.c, vec_helper.c; target/arm/cpu-max.c; hw/intc/
arm_gicv3_cpuif.c, arm_gicv3_redist.c, arm_gicv3_its.c). Two halves, in
this order:

- *ARMv8's AArch32 additions.* `decode_a32.Arch.v8a` and the T32
  decoder's `Profile.a_v8a` (ARMv7-A's, plus): LDA/STL{,B,H}, LDAEX/STLEX
  {,B,H,D} (A32's exclusive space by bits 9:8; T32's LDAEXD/STLEXD new
  ops `ldaexd`/`stlexd`, LDREXD/STREXD's lowering), CRC32{,C}{B,H,W} (a new
  op and a pure helper `crc32`, every core's table, a64/crypto.zig's
  function), and with the FPU's `v8` the unconditional VFP space (VSEL,
  VMAXNM/VMINNM, VRINTA/N/P/M, VCVTA/N/P/M -- vfp.zig had them for FPv5,
  A32 now reaches them through 1111 1110) and VRINTR/Z/X, VCVTB/T with
  doubles; Advanced SIMD's ARMv8 forms (`neon.isV8`, executed by
  `v8Ops`, UNDEFINED on ARMv7 through `validFor`): AESE/AESD/AESMC/
  AESIMC, SHA1C/P/M/SU0/H/SU1, SHA256H/H2/SU0/SU1, VMULL.P64 (a64/
  crypto.zig's functions), VMAXNM/VMINNM, VRINT{N,X,A,Z,M,P} and VCVT
  {A,N,P,M} on single precision (FP16 is not modelled: UNDEFINED). The
  A64 core's AArch32 EL0 lifts for `a_v8a`/`v8a`; the A32 frontend gets a
  v8 core, `max` (QEMU's qemu-system-arm `-cpu max`: an AArch32-only
  Cortex-A57 -- MIDR 0x411fd070, MVFR2, ID_ISAR5 the A57's; QEMU's max
  adds FP16, RDM, DotProd... on top, not modelled), on
  machines/virt-max.json. Checks: a disassembler table against capstone
  (tools/gen_a32v8_disas_tests.py, 463 random encodings of the additions
  in A32 and T32, a unit test that ARMv8 decodes and prints each as
  capstone and ARMv7 leaves it UNDEFINED); arch suite `v8a32` (t_v8,
  t_v8_t: every addition, results hashed, on `-cpu max` against QEMU,
  trace and UART); a64's t_aa32v8 (the additions at AArch32 EL0 under the
  AArch64 EL1 of t_aa32's harness).
- *The GICv3 virtual interface.* QEMU's arm_gicv3_cpuif.c for a
  Cortex-A53/A57 with EL2: four list registers, five bits of virtual
  priority and preemption (ICH_AP0R0/AP1R0 only), no NMI, no vLPIs. The
  hypervisor's ICH_HCR/VTR/VMCR/MISR/EISR/ELRSR/LRn/AP0R0/AP1R0_EL2
  (EL2 and up, on a core with EL2); EL1 reaches ICV_* through the ICC_*
  encodings while HCR_EL2.FMO (group 0's) or IMO (group 1's) routes to
  EL2 (QEMU's icv_access). The virtual IRQ/FIQ (group 0 always FIQ) and
  the maintenance interrupt on PPI 25 recomputed on each ICH/ICV access
  as QEMU's gicv3_cpuif_virt_update -- whose MISR.VGRP0D looks at VENG1,
  copied as it is. A HW list register's deactivation clears the physical
  interrupt's active bit. Traps of EL1 to EL2 (EC 0x18): the SGI registers
  under IMO/FMO, ICH_HCR_EL2.TC/TALL0/TALL1/TDIR. ICC_SRE_EL2 (RAO 0xf),
  which an EL2 Linux needs and was missing.
- *LPIs and the ITS.* QEMU's arm_gicv3_redist.c and arm_gicv3_its.c, on a
  machine-file `"its_base"`: GICD_TYPER.LPIS, GICR_TYPER.PLPIS, GICR_CTLR
  (EnableLPIs, CES), PROPBASER/PENDBASER; the LPI tables in guest memory
  and the redistributor caching only the highest-priority pending LPI,
  rescanning where QEMU does; an acknowledged LPI unpended, its priority
  kept for the drop (the `stack`'s priority, by slot). The ITS's registers
  (BASER0 devices, BASER1 collections, 64K pages, 8-byte entries; TYPER
  QEMU's), and its queue processed to the end on each CWRITER write and
  at enable: MAPD, MAPC, MAPTI, MAPI, INT, CLEAR, DISCARD, INV, INVALL,
  MOVI, MOVALL, SYNC, with QEMU's table layouts (DTE, CTE, 12-byte ITE;
  flat or two-level) and its stall on a table it cannot write;
  GITS_TRANSLATER as device 0's (a CPU's store has no requester ID).
  Every virt GICv3 machine file gets it (QEMU's virt,gic-version=3 always
  has an ITS).
- *KVM on the GICv3.* machines/virt-a57-gicv3-el2-linux.json, QEMU's
  virt,gic-version=3,virtualization=on -m 512 (its tree dumped with
  virt-a57-el2-linux.dtb's seeds and bootargs: tests/firmware/linux/
  expected/arm64-virt-gicv3-el2.dts); linux/arm64_kvm.py `--gic 3`; gate
  `a64-kvm-gicv3-linux`.

**Done (2026-12-02): CV-1**, as designed. Results:

- *Disassembler*: 463 random encodings of the additions (A32 and T32)
  print as capstone 5.0.7 prints them (r9 for its `sb`, `cs`/`cc` for
  `hs`/`lo`; A32's conditional VFP forms drawn at AL, as ladybug lists
  A32 VFP without its condition), and every one is UNDEFINED to the
  ARMv7-A decoders. Advanced SIMD outside the v8 forms still lists as its
  word.
- *v8a32* (new arch suite, `-cpu max`): t_v8 and t_v8_t match QEMU, UART
  and trace (108433 and 110204 instructions). One difference found and
  left: QEMU's max sets ID_ISAR5.RDM and VCMA (0x11011121), features
  ladybug does not run; its ID_ISAR5 is the A57's (0x00011121) and the
  test does not read it.
- *a64*: t_aa32v8 (the additions at AArch32 EL0: 8735 instructions),
  t_vgic3 (27351) and t_its match QEMU's virt,gic-version=3
  [,virtualization=on], UART and trace. t_its's first draft found two
  register values (GITS_IIDR QEMU's 0x43b; GICR_CTLR.CES with LPIs) and
  a QEMU fact worth knowing: an ITT in QEMU's PCIe MMIO window (0x20000000)
  takes the writes and does not stall -- the stall test uses 0x70000000,
  past RAM on ladybug (128M) and on the trace oracle (512M).
- *KVM nested on the GICv3*: arm64_kvm.py --gic 3 -- QEMU reaches the
  guest's first line in 2 s, ladybug (ReleaseFast) in 9 s; the consoles
  agree, 129 lines, the host's ITS lines among them. Before the ITS (the
  virtual interface alone) the guest already ran; the only differences
  were the five ITS/LPI lines and the Memory line (320K the ITS's
  tables).
- *MC-1's remaining difference*: with the ITS, armsr armv8 on two CPUs
  on the GICv3 prints QEMU's ITS lines ("ITS@0x...: allocated 8192
  Devices", "Platform MSI: its@8080000 domain created", CPU1's LPI
  pending table) instead of "unable to locate ITS domain" three times;
  against QEMU's -icount console (expected/armsr-armv8-gicv3-smp2.qemu
  .console) 169 lines in common (160 before), timestamps equal on 61 (56
  before), the first different still at QEMU's line 63 (Mount-cache, 1
  us). What remains is what the GICv2 boots have too: the Memory line's
  28K, PL061, the PCIe host, virtio-mmio's empty slots.
- *Re-recorded*: a64-smp-gicv3-kernel's fingerprint (expected/
  armsr-armv8-gicv3-smp2.kernel.sha1): the boot now finds an ITS and
  LPIs (QEMU's); expected/armsr-armv8-gicv3[-smp2].ladybug.console, the
  transcripts, likewise. The first gate run caught `addIts` writing to
  the not-yet-created CPUs' GICs (a Debug abort on the two-CPU GICv3
  machine; ReleaseFast wrote through garbage): it now sets CPU 0's and
  `createBanked` copies `lpis` -- the fingerprint, re-recorded after the
  fix, is the same.
- *Finding (engine, fixed)*: the two-CPU GICv3 boot restored from a
  snapshot crashed the Debug build in `linkExit` -- a use-after-free of
  the exit the dispatcher came from: `noteChain` joining a new trace
  frees the block's old trace (chain.zig's `joinTrace`, whose comment
  says nothing can hold a pointer to it), and when the previous block
  run was that trace, looping back to its head, `came_from` still named
  it. The dispatcher now forgets `came_from` when `link_gen` moved under
  `noteChain`, as it already did after `find`. Not ITS-specific: the ITS
  boot's block layout happened to hit it; traces unchanged (a link not
  made).

Gate (2026-12-02, after CV-1): 0 failed, 0 skipped; the arch line v8a32
2/2 (new) and a64 26/26 (t_aa32v8, t_vgic3, t_its new), every other
suite as before; trace 120/120; a64-kvm-gicv3-linux PASS (new);
a64-smp-gicv3-kernel against its re-recorded fingerprint; every other
kernel fingerprint unchanged.

Not done in CV-1: FP16 (QEMU's `max` has it; ladybug's ARMv8 AArch32
leaves the half-precision VMAXNM/VRINT/VCVT forms and VMOVX/VINS
UNDEFINED) and the other v8.x AArch32 additions QEMU's max carries (RDM,
DotProd, FHM, BF16, I8MM, FCMA, JSCVT, SB, the Debug v8.x registers);
the Advanced SIMD disassembly outside the v8 forms; an AArch32 EL1 on
the A64 core; GICv4 (virtual LPIs, VMAPP...) -- QEMU's virt GIC is v3 by
default; the ICC_*_EL3 registers on a GICv3 with EL3 (no such machine);
the physical ICC_AP0R1-3/AP1R1-3 still read as zero where QEMU (five
priority bits) has no such registers.

**SP-3 design (2026-12-02).** M26's harness and method (`bench.py
--boots`, ReleaseFast, alternating runs, medians), with one change: the
builds compared run interleaved in one session (`--ladybug A B`), every
commit timed against its parent, because this host's background load
(a browser's tabs, 2-3 cores busy) moved a build's time by up to 15%
between sessions. Profiles by src/hostprof.zig (tools/hostprof.py, and
per-instruction sample counts inside a function where the flat profile
was not enough). The reference for "what runs" is afa6d1f: every change
is one that cannot change a trace, and the gate runs against afa6d1f's
ReleaseFast build. The items as the spec has them, each kept only if it
measured.

**SP-3 results (2026-12-02).** The table: `bench.py --boots --runs 3`,
afa6d1f (*before*) and 430e2e4 (*after*: SP-3's code but for 47c7dae,
which moves the computed exits' links to the heap) interleaved with QEMU
in one session, seconds to the end point, medians (armv7-smp2's *before*
from the baseline session, 3 runs: 596-600 s).

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.37 | 19.79 | 3.69x | 19.31 | 3.60x |
| armv7-smp2 | 5.53 | 599.17 | 108.4x | 29.78 | 5.38x |
| armv8 | 6.34 | 10.34 | 1.63x | 9.97 | 1.57x |
| armv8-smp2 | 4.28 | 15.45 | 3.61x | 14.80 | 3.45x |
| armv8-gicv3 | 6.35 | 10.58 | 1.66x | 10.40 | 1.64x |
| armv8-gicv3-smp2 | 4.42 | 14.68 | 3.32x | 15.40 | 3.48x |
| arm64-compat (login) | 0.72 | 3.93 | 5.44x | 3.92 | 5.42x |
| arm64-kvm (host login) | 0.77 | 4.17 | 5.42x | 4.25 | 5.54x |
| arm64-kvm (nested guest's first line) | 1.40 | 6.72 | 4.80x | 6.83 | 4.88x |
| malta-be (press Enter) | 3.61 | 18.31 | 5.07x | 14.82 | 4.10x |
| malta-le | 4.05 | 18.42 | 4.54x | 16.39 | 4.04x |
| rv32 (login) | 1.80 | 7.81 | 4.34x | 7.20 | 4.00x |
| rv32-smp2 | 2.20 | 12.03 | 5.48x | 11.71 | 5.33x |
| rv64 | 1.24 | 6.32 | 5.10x | 6.34 | 5.11x |
| rv64-smp2 | 1.64 | 10.87 | 6.63x | 10.60 | 6.47x |
| rv64gc | 1.37 | 7.04 | 5.15x | 6.83 | 4.99x |
| rv64h (host to lkvm) | 2.00 | 10.16 | 5.08x | 9.75 | 4.87x |
| rv64h (nested guest's end) | 4.94 | 21.45 | 4.34x | 21.32 | 4.31x |
| rv64h (login) | 5.01 | 21.84 | 4.36x | 21.70 | 4.34x |
| x86 microvm (login) | 1.55 | 6.30 | 4.06x | 6.18 | 3.99x |
| xtensa lx60 (login) | 3.79 | 14.35 | 3.78x | 7.85 | 2.07x |
| secure chain (login) | 0.83 | 5.03 | 6.04x | 5.95 | 7.14x |
| esp32 (second reset) | 9.71 | 9.12 | 0.94x | 9.13 | 0.94x |
| esp32c3 | 0.25 | 0.55 | 2.16x | 0.53 | 2.09x |
| esp32s3 | 3.99 | 3.38 | 0.85x | 3.23 | 0.81x |

The secure chain's 5.95 is that session's: 5 runs of afa6d1f, the first
commit, the index's and the last, interleaved, gave 5.13, 5.28, 5.36 and
5.38 s -- within this host's noise, though the index's upkeep (a hash
insert per translated page, a list search per freed block) is a plausible
few percent in a boot that is mostly translation. Every commit's own
before/after is in its message; what each was:

- *armv7-smp2 was 600 s, a regression of EX-1's* (1d15289). The boot
  stalled RCU twice (400 and 270 guest seconds) around free_initmem: its
  stop_machine runs flush_tlb_kernel_range over 10 MiB of initmem, a
  TLBIMVAAIS per page, and EX-1 had every Inner Shareable TLBI on the A32
  core kick every core (QEMU 11's async_safe_run_on_cpu cpu_exit): each
  page ended core 0's turn and gave core 1, spinning in multi_cpu_stop, a
  whole budget of up to 50M instructions. Found by a scheduler turn log (a
  scratch patch printing each turn) and bisected to 60489c4 (ddc07f1:
  28.8 s). QEMU's own two-CPU run takes 0.06 s between those two console
  lines: it runs without -icount, and its turns are bounded by host time,
  which ladybug's A32 core does not model (no exact time, no turn list to
  match). The A32 core's broadcast now reaches the other cores' TLBs
  without a kick; the A64 core keeps it (its turn lists are QEMU's -icount
  ones, and arm64's flush_tlb_kernel_range caps its per-page loop). The
  gate's a32-smp-kernel fingerprint is the first 20M instructions, the
  decompressor on core 0 alone, which this cannot move.
- *The page-to-blocks index* (2a04b0d): a code write takes the blocks
  and traces of the written pages from a per-page index; chains and
  optimised exits hold a `TbRef` (block and serial) and dropped blocks go
  on a free list, so dropping needs no scan of the survivors. Xtensa's
  boot had 54% of its host samples in invalidateWritten/dropDead: 15.7 ->
  8.1 s.
- *MIPS and x86 blocks chain* (04c7815, 430e2e4): neither core had a
  quietBoundary, so every block went back to the loop (35% of malta-be's
  samples in runLoop). Both now have one, the same tests as their
  beforeBlock's: malta 21.0 -> 19.1 s, x86 6.6 -> 5.9.
- *Big-endian guest accesses inline in machine code* (d1a5cd3): the JIT's
  TLB fast path took only little-endian ones; malta-be's loads and stores
  all went to their steps (17% of samples): 19.1 -> 17.9 s.
- *chainStep's per-block cost* (c56d4a7): the device timer's deadline and
  the health flag read through pointers instead of three indirect calls,
  and a computed exit's link kept per jump-cache slot instead of built from
  the target block each time: rv64 7.17 -> 6.60 s, arm64-kvm 4.48 -> 4.05,
  2-8% elsewhere. The links (80 KiB) first lived in the engine, which a
  Debug build copies by value onto the stack in places (`inline else =>
  |c|` over a session's cores): the bindings' pytest suite segfaulted in
  lb_snapshot_take; they are on the heap since 47c7dae.

The gate (Debug build of 47c7dae against afa6d1f's ReleaseFast build as
the reference, a fresh worktree with AGENTS.md's prerequisites): 0
failed, 0 skipped -- trace, trace-opt1 and trace-defer 123 identical of
123, snapshot 123 restore exactly, fastmem 250, tracejoin 123, jit 246
identical, snapboot 8, fuzz 17/17, fuzz-boot 3/3, every kernel
fingerprint agreeing (the two-core ones included), every console check
the fork's or QEMU's as before, python 102 passed, arch all. (The run
before 47c7dae failed python, python-harness and esp32s3-psram: the
links' 80 KiB in the engine, above.)

*Tried and dropped* (each measured interleaved against its parent, no
gain, not committed):

- *The TLB flush on every core switch.* The two-core boots switch cores
  every 42 instructions at the median (208k turns in armv8-smp2's first
  2G instructions, many of them a sleeping core's empty turn), so a TLB
  per core looked worth having -- but the bound, a build that did not
  flush at all on a switch (wrong, and armv7-smp2 did not boot), was no
  faster than flushing: armv8-smp2 17.1/17.3 s, rv64-smp2 10.5/10.8. The
  refills are not where the turn changes cost.
- *The JIT counting a budget down inline.* Every run of a multi-core
  machine has a budget, which sent every `insn_start` of machine code to
  its step (fast.sInsnStart: a fifth of the two-core boots' samples).
  Counting it inline moved those samples into the machine code and saved
  nothing measurable (armv8-smp2 15.6/16.2 s, rv64-smp2 10.5/10.5), and
  the first form of it (an extra test on the path without a budget) cost
  the single-core boots 5-15%.
- *Emptying only a dropped block's jump-cache slot* rather than the whole
  jump cache on every drop and code write: no change on any boot.

*Not done -- the 3x target.* Reached by xtensa (2.1x), armv8 and
armv8-gicv3 (1.6x) and the ESP boards; the rest are 3.5-5.5x, the secure
chain 6x. What their profiles show now: the JIT's own code is the
largest single line (15-35%), then the engine's loop (10-15%: computed
exits that miss the jump cache, boundaries that are not quiet -- an
interrupt, a timer, a remap), chainStep (6-10%), lookup with its fetch
translation (4-7%; RISC-V's page walk under it, mapVa, another 5%), and
on the translation-bound boots (the secure chain, arm64-kvm) the
translation pipeline itself -- lifting, verifying, optimising, compiling,
libc's malloc under all of them (10-12% of the secure chain's samples).
None is one fix: the next pass is the JIT's code quality (it calls a
step for every op it does not inline) and the cost of a translation.
The two-core boots are 1.5-2x their one-core boot's time, mostly from
the turn count itself (above); armv7-smp2's timestamps still run ahead
of QEMU's (15 guest seconds to the prompt against QEMU's 0.4), since its
schedule is not QEMU's (EX-1's "not done").

---

### M30 — The schedule's last differences, the coverage QEMU's `max` has, the JIT's code (proposed 2026-12-03)

M29 closed the recorded interrupt-controller and RISC-V differences and put
every multi-core machine on QEMU's round-robin, but each item left a
not-done list, and SP-3 missed its 3x target with a profile that points at
the JIT's own code and the cost of a translation. M30 is those lists. As
in M29, a fingerprint or reference may be re-recorded only with its cause
written beside it.

- **EX-4. The schedule and boot differences left.**
  - *RV32 two harts:* the next difference, hart 0 halting in WFI 342
    instructions into its turn at 319,517,851 on QEMU while ladybug's runs
    on. Find why (the timer's deadline, the turn length, WFI's wake
    condition) and extend the fingerprint past it.
  - *armsr armv8's FDT walk* (another branch at cpu 0's instruction
    38,136): QEMU rewrites /chosen in the tree it passes. Compare with
    QEMU's `dumpdtb`, and pass the tree QEMU passes (or make the same
    rewrite).
  - *WFE and the A32 generic timer as QEMU 11's:* the A32 core's timer
    telling the scheduler when it is armed, WFE halting on a single core
    as QEMU 11's does. Then armv7's two-CPU timestamps become comparable
    with QEMU's (now 15 guest seconds to the prompt against 0.4); judge
    them against QEMU's -icount turn lists as EX-1 did on A64.
  - *The ESP32 on kick-all:* record the fork's turn list first (the S3's
    method in ESP-3), then switch the ESP32 over if it closes the 10
    console timestamps (ESP-2).
  - *QEMU's -kernel boot stub* on the single-core ARM machines, so their
    fingerprints start at reset as QEMU's do and not at the Image's entry.
  - *riscv_fuzz_diff.py with a trap handler,* so the fuzz differ reaches
    the interrupt order and MRET (M29 EX-3's suite tests have them; the
    fuzzer does not).
- **CV-3. The rest of QEMU's `max` on AArch32, and the device leftovers.**
  - FP16 on the ARMv8 AArch32 cores (the half-precision VMAXNM, VRINT,
    VCVT forms, VMOVX, VINS), then RDM, DotProd, FHM, BF16, I8MM, FCMA,
    JSCVT and SB, each as QEMU's `max` decodes it. Suite tests against
    QEMU, the disassembler against its reference, and the A32 fuzz
    differ extended to each.
  - GDMA for the ESP's GP-SPI2 (spi_master with DMA): a plugin may today
    `require` only its siblings, so the lib's busdev.lua cannot reach
    esp32c3.lua's GDMA. Choose the lookup path in the design.
  - Octal PSRAM run against the fork (modelled in CV-2, never run).
  - The C3/S3 I2C's slave mode, the nRF SPIM3's hardware chip select.
- **SP-4. The JIT's code and the cost of a translation** (after EX-4,
  which changes the schedules it measures).
  - The JIT calls a step for every op it does not inline: count the
    called ops per boot (by dynamic frequency) and inline the top ones.
  - The translation pipeline allocates through libc's malloc (10-12% of
    the secure chain's samples): an arena per translation.
  - Computed exits that miss the jump cache, and the boundaries that are
    not quiet, on the profile's two-core boots.
  - Target unchanged: every Linux boot at 3x QEMU or better, traces
    unchanged (the gate against a ReleaseFast build of the code before).
  *(Done 2026-12-03, but for the target: SP-4 results below -- every boot
  faster, 7-48%; armv7 at 2.99x and the armv8 boots at 1.4-2.8x, the rest
  3.4-4.6x, the secure chain 5.5x.)*

Order: EX-4 and CV-3 in parallel (CV-3 touches the A32 lifter and the ESP
plugins; EX-4 the scheduler, the timers and the boot path), then SP-4
alone on a quiet machine.

**EX-4 design (2026-12-03).** Each sub-item in the brief's order, one
commit each, judged as EX-1 was: QEMU 11.1.1 with the turn log (M29's
scratch build) against ladybug's schedule printed the same way, turn by
turn, and the consoles' timestamps against QEMU's. A fingerprint is
re-recorded only for a change the turn lists, a suite test or QEMU's own
bytes show brings ladybug closer; the cause goes beside it here.

**EX-4 results (2026-12-03).**

- *RV32 two harts: WFI halts whatever is pending.* The turn at
  319,517,851: hart 0 runs from c00a8d74, takes the timer, and reaches the
  idle loop's WFI (c0959c88) 332 instructions in with STIP pending and
  enabled (mip 0xa0, mie 0x22a). ladybug's WFI went on (nothing to wait
  for); QEMU's helper_wfi sets `halted` and leaves by cpu_loop_exit
  (EXCP_HLT) whatever is pending -- cpu_has_work only lets the hart go on
  at its next cpu_exec -- so the turn ends there, 332 + the TB's 10-
  instruction tail = QEMU's 342. Now a WFI on one of several harts with an
  interrupt pending ends the turn (riscv/cpu.zig `yielded`, the engine's
  `takeYield`); one hart unchanged (no turn to end; the single-hart
  fingerprints are QEMU's traces). The turn lists then agree for 39,472
  turns, 650.7M instructions -- to the first console input, which QEMU's
  main loop takes at a wall-clock moment (its `bh`). The console is QEMU's
  byte for byte, 151 of 151 timestamps (149 before); a new gate check,
  rv32-smp-console, boots it to the shell and compares the whole console
  (the extension past 319.5M: a 650M-instruction trace fingerprint would
  cost the gate minutes; the console's timestamps are the schedule's
  clock). expected/riscv-virt-smp2.ladybug.console re-recorded (now QEMU's
  bytes). The rv32 and rv64 two-hart fingerprints (first 20M) unchanged;
  RV64's console 81 of 189 as before (its reference is QEMU's start-up race,
  M29).
- *armsr armv8's FDT walk: the tree QEMU passes.* QEMU's dumpdtb of
  `-dtb machines/virt-a57-linux-smp2.dtb` (and the GICv3 one) decompiles to
  the same source, but the bytes differ: arm_load_dtb opens the tree at
  twice its size (8,112 to 36,224 bytes) and NOPs the /memory node out to
  add it again (54 FDT_NOP tags, 216 bytes, after it) -- what the kernel's
  fdt_next_tag walked into at cpu 0's instruction 38,136. machines/
  virt-a57-linux-smp2.qemu.dtb and virt-a57-gicv3-linux-smp2.qemu.dtb are
  those bytes, and the two machines pass them (QEMU's command line keeps
  `-dtb` of the originals: the rewrite is not idempotent). The turn lists
  then agree to 13.75M instructions, where two timer differences showed,
  both fixed (a64/cpu.zig):
  1. a timer register access in the middle of a block read the block's
     start as the counter (the timer registers are ARM_CP_IO on QEMU: the
     access ends its TB, so its count is exact); now the clock is brought
     up to the instruction first (`syncClock`, as the RISC-V harts do). The
     kernel's set_next_event (mrs ctl; orr; and; msr tval) wrote CVAL 4
     short;
  2. QEMU's timer list: gt_ctl_write re-arms (timer_mod, the kick when it
     heads the list) only when ENABLE toggles, not for IMASK; and a masked
     timer stays on the list, so the round's budget runs to it -- the
     scheduler's deadline (`nextDue`, several cores) now counts every
     channel enabled and not met. Unit test in a64/cpu.zig.
  Now the lists agree for 9,101 turns, 18.8M instructions (before: 38,136),
  where cpu 1's BPF JIT (bpf_int_jit_compile's cache flush) gets 2,656
  bytes of code on ladybug and 2,500 on QEMU (execlog of QEMU's cpu 1 at
  the flush: x1 0x...19c4 against 0x...1a60): the program JITted, or its
  constants, differ -- not chased further. Consoles: armv8 67 of 155
  timestamps equal (54), first different line 57 (56) by 1 us; GICv3 86 of
  170 (56), first different line 68. Re-recorded (ladybug-own, both cores):
  armsr-armv8-smp2 and armsr-armv8-gicv3-smp2.kernel.sha1 from chunk 0 (the
  tree's bytes, then the timer), and their .ladybug.console. Unchanged: the
  secure chain's QEMU fingerprint (one core with exact time: its 20M agree),
  arch a64 27/27 (t_smp3, t_smp4 on the timebase machine), the armv7 two-CPU
  fingerprint (its tree is left for the A32 timer item, below).
- *riscv_fuzz_diff.py `--trap`.* Programs with an M and an S trap handler
  (each keeps cause and tval in s2-s5, returns past an exception, clears
  an interrupt's enable bit so it is taken once; an access fault from an
  MRET goes on at the target in M; an ECALL with s1 = 0x5a comes back in
  M), and gadgets for what needs them: SSIP/STIP/SEIP set and cleared in
  mip, mie (often all six), mideleg and medeleg, MSIP through the ACLINT
  and MTIP by mtimecmp 0, MIE/SIE/MPIE, ECALL, EBREAK, illegal words, MRET
  to M/S/U and SRET to S/U, the PMP open or, in 3 programs of 10, with no
  rule. Every trace line compared, handlers' included, on the gc hart
  under -icount shift=3. Over 30 RV32 programs the M handler takes ~1,100
  traps, 63 of them interrupts (MSIP, MTIP, SSIP, STIP, SEIP), the S one
  ~30. Found: an MRET's instruction access fault (check_ret_from_m_mode)
  reports QEMU's `env->badaddr` as tval, stale -- the last memory fault's
  address or EBREAK's pc -- where ladybug gave 0; the plain harts now keep
  it as the H hart did (`csr.h.badaddr`: every memory fault, EBREAK).
  Before 4 of 30 programs differed per XLEN, after 0 of 30 (gate:
  riscv-trap-fuzz, riscv64-trap-fuzz). Unit test in riscv/cpu.zig.
- *QEMU's -kernel boot stub on one core.* The AArch64 and A32 frontends
  write hw/arm/boot.c's stub at the bottom of RAM for a one-core Linux boot
  (no `bios`) and reset the core there with QEMU's reset registers: on
  AArch64 bootloader_aarch64's six instructions (ldr x0 the tree; x1-x3
  zero; ldr x4 the entry; br x4), on A32 the four virt runs (no board
  setup: mov r0, #0; ldr r1 -1; ldr r2 the tree; ldr pc). A trace now
  starts at 0x40000000 as QEMU's does. Judged by a new check,
  a64-boot-stub (linux/boot_stub_check.py): QEMU 11 on one A57 under
  -icount with -dtb machines/virt-a57-linux.dtb, ladybug with the tree QEMU
  passes for that -- 250,000 instructions from reset agree (by hand: the
  first 268,377, where a register read back differs -- not chased; the
  machine's own tree is QEMU's generated one recompiled, whose /chosen
  seeds QEMU makes random, so the machines keep it). The A32 stub's four
  lines checked by hand against qemu-system-arm's -d cpu (r1 0xffffffff,
  r2 0x48000000, then 0x40010000). Two-core machines keep
  `boot_ticks` (their stub is time; executing it would move core 0's
  first turn, which QEMU's turn list ends at the stub's six instructions
  only through its start-up race). No fingerprint changes: no gate check
  traced the one-core ARM boots; snapboot, a64-aa32-linux, the KVM boots,
  formats and replay unchanged.
- *The ESP32 on kick-all: the fork's turn list, and not switched.* The
  fork's turns recorded under gdb (breakpoints on icount_prepare_for_run
  and icount_process_data: each turn's vCPU, qemu_icount, budget and
  instructions run; the binary has its debug info) for 130M instructions,
  9,949 turns, and ladybug's printed the same way. With `rr_kick_one` the
  lists part at 12.5M (39 turns): the fork's PRO_CPU turn after the rr
  kick timer ends 69 instructions in, at an eFuse read command. The fork's
  kicks, found by breaking on qemu_cpu_kick and icount_notify_exit with
  their backtraces, are four more than ladybug has: (1) the eFuse READ/PGM
  command's blk_pread/blk_pwrite, whose thread-pool bottom half is
  icount_notify_exit; (2) the cache's esp32_cache_data_sync reading a page
  from the flash, the same way; (3) memory_region_set_enabled on a cache
  window (esp32_cache_state_update), whose transaction commit queues
  tcg_commit on each vCPU -- and the windows' regions start *enabled*
  (memory_region_init's default) whatever the cache, so the first state
  update turns them off and kicks, and turning one on that is on brings no
  page in; (4) the UARTs' qemu_chr_fe_accept_input (an RX FIFO reset), as
  on the S3. With the S3's kick-all and the four, the lists agree for 493
  turns, 39.5M instructions, to the APP_CPU's first turn: the fork runs its
  whole budget (5,234,253), where ladybug's "fresh turn" rule (one short,
  its time added back unless the next instruction is I/O) runs one less
  and here adds nothing back, so the clock is one behind from there and the
  next round differs. The esp32-kernel fingerprint (the fork's trace, 55M)
  still agreed, but the console had 17 lines' timestamps unlike the fork's
  (10 with `rr_kick_one`) and esp32-emac failed, so the ESP32 stays on
  `rr_kick_one` (the brief: switch only if it closes the ten). The
  experiment is kept as a patch in the coder's notes, not in the tree; the
  next step is the fresh turn's time against the fork's icount (gdb: the
  APP_CPU's first turn ran its budget, the trace shows one line less).
- *Not done: WFE and the A32 generic timer as QEMU 11's.* Left for its
  size, after the others were gated. What it needs, from the A64 core's
  versions (M29 EX-1, and this item's timer fixes): the A32 core's exact
  time (`timebase` on machines/virt-a15-linux-smp2.json: tick 16, 62.5 MHz,
  boot_ticks 4 -- the A32 stub's four instructions); CNTPCT/CNTVCT and
  the CP15 timer registers read and written at the instruction's own count
  (the clock brought up mid-block, `+1` as on A64; today `last_retired`,
  the block's start); the scheduler told of a channel's timer_mod (CVAL or
  TVAL written, CTL only when ENABLE toggles) and a masked timer still a
  deadline; WFE as helper_wfe (an event pending taken; the exclusive
  monitor set: go on; else halt until an event or an interrupt, the event
  stream armed), SEV setting every core's event register -- which needs the
  common A32 lifter to hand the hint to the helper (today WFE and YIELD are
  one `yield`, SEV a no-op); the tree QEMU passes (a .qemu.dtb, as for
  armv8); and armsr_armv7.py --smp 2 under -icount shift=4 with its QEMU
  console re-recorded. What QEMU 11 does there, from its turn list (the
  scratch build, qemu-system-aarch64 -M virt,highmem=off -cpu cortex-a15
  -smp 2 -icount shift=4,sleep=off): 3.1M turns in the first 120 s of host
  time, its console at 71 guest seconds still loading modules -- the
  -icount boot is long in guest time on QEMU too, so the 15 s against 0.4
  in M29's note compares an -icount run with a real-time one; the two-CPU
  timestamps can only be judged against an -icount reference.

**EX-4, WFE and the A32 generic timer: design (2026-12-03, the second
coder).** From the not-done paragraph above, with QEMU 11.1.1's sources
(target/arm/tcg/op_helper.c helper_wfe/helper_sev/gt_recalc_one_evt,
translate.c's trans_WFE/SEV/SEVL, helper.c's gt_* and ACTLR, cpu32.c's
cortex_a15_initfn, hw/arm/boot.c, system/vl.c's -seed) and M29's scratch
QEMU with the turn log, judged by armv7's two-CPU turn list against QEMU's
(-icount shift=4) and by its console:
- *Exact time on the A32 core* (a `timebase` on the machine, `exact_time`):
  the timer registers (CNTPCT, CNTVCT by MRRC, CNTP/CNTV_TVAL/CTL/CVAL) read
  and written at the instruction's own count (the clock brought up
  mid-block, `+1`, as the A64 core's `syncClock`); a faulting instruction's
  time as QEMU's icount (a helper's UNDEFINED takes its time, a memory abort
  none: `exceptionTimed`); a TLBI*IS kicks every core (QEMU's
  async_safe_run_on_cpu -- M29 SP-3 took the kick out because without exact
  time it cost 600 s; with QEMU's turns it is QEMU's 31 guest seconds).
- *The timer list:* a TVAL/CVAL write re-arms (the scheduler hears of it
  when it heads this core's two timers), a CTL write only when ENABLE
  toggles, and a masked timer is still a deadline (`nextDue`): the A64
  core's three fixes.
- *WFE, SEV, SEVL:* the common lifter hands the hint to the `yield` helper
  (pc, hint): WFE on ARMv7-A/ARMv8-A (QEMU's V6K) ends its block and is
  helper_wfe on one core or several (an event taken; PL0's nTWE trap on
  ARMv8; the exclusive monitor set goes on; else halt, `sleeping = .wfe`,
  with the event stream's timer armed); SEV sets every core's event
  register and goes on; SEVL (ARMv8 only: `Op.sevl`, a NOP before) this
  core's. YIELD as before (several cores only).
- *The boot:* the tree QEMU passes (`.qemu.dtb`, dumpdtb as for armv8) and
  QEMU's A32 -kernel stub executed on core 0 from reset (not boot_ticks:
  QEMU's turn list has core 0's first turn start at 0x40000000 and run
  through it).
- *Checks:* v7a t_smp (two A15s, PSCI CPU_ON: SEV/WFE across the cores, a
  pending SGI waking a masked WFE, the event stream, the monitor, and how
  many times each WFE loop goes round -- 2/2/2/1 on QEMU, 1/1/1/0 with
  M29's WFE-as-yield), v8a32 t_wfe/t_wfe_t (SEVL, one core), the
  armsr_armv7.py --smp 2 console against QEMU's -icount console in a new
  gate check, and the two-CPU fingerprint re-recorded for its cause.

**EX-4, WFE and the A32 generic timer: results (2026-12-03).**
- *Turn lists.* QEMU's (`-icount shift=4,sleep=off`, the scratch build with
  its start-up kick absorbed, as M29's reference runs) and ladybug's agree
  turn for turn for **16,454 turns, 2,065,535,231 instructions** -- the
  zImage's decompressor (2.045G on core 0 alone), the kernel's early boot,
  core 1's bring-up by PSCI at 2.0598G and both cores to the device probes.
  Before (M29's A32 core: no exact time, WFE a yield, the machine's own
  tree) the lists were not comparable at all. Found on the way, each by the
  first state that differed between QEMU's `-d exec,nochain,cpu` log and
  ladybug's trace (scratch qcmp.py: each QEMU TB's entry state against the
  ladybug line before its pc):
  1. the Cortex-A15's ID registers were ladybug's own: ID_MMFR3's
     maintenance-broadcast field 1 made Linux's tlb_ops_need_broadcast()
     send TLB maintenance by IPI; CCSIDR answered one geometry for every
     level; ID_MMFR0/1/2, ID_ISAR0-4, ID_PFR1, ID_DFR0, REVIDR differed.
     Now QEMU's (cortex_a15_initfn, less EL2/EL3's fields as virt clears
     them; `Model.ids`), read back by a new v7a test, t_idregs, traced;
  2. ACTLR: QEMU's is a constant (reset_auxcr, 0) that ignores writes;
     Linux's secondary_startup read back the SMP bit it set (the A15 only,
     with its `ids`);
  3. the tree's /chosen rng-seed: QEMU writes 32 random bytes into the tree
     at every reset (qemu_fdt_randomize_seeds), after dumpdtb, so two QEMU
     runs differ from the kernel's of_fdt_crc32 on -- and with them every
     random value the kernel draws. `-seed 1` makes them QEMU's every run:
     machines/virt-a15-linux-smp2.qemu.dtb is the tree in guest memory after
     reset (the monitor's pmemsave), and armsr_armv7.py --smp 2 runs QEMU
     with `-seed 1`. (A finding for armv8 too: its turn lists parted at
     18.8M where cpu 1's BPF JIT got another size -- bpf_jit_binary_alloc
     places a program at a random offset; its QEMU runs have no -seed. Not
     followed here.)
  4. QEMU's EVNTI 0 never wakes WFE: gt_recalc_one_evt's
     MAKE_64BIT_MASK(0, bit - 1) shifts by 65, which x86-64 takes as 1, so
     the next event is ~2^63 ticks away (t_smp's first form hung on QEMU);
     both cores now arm no wake for it.
  Where the lists part: QEMU's turn at 2,065,535,231 runs 1,321 instructions
  on cpu 0, ladybug's 2,274; the states parted earlier, at 2.0644G, where
  the kernel probes the PL061 GPIO at 0x09030000 (its peripheral ID reads
  0x61 on QEMU, 0 here: the machine has no PL061). The kernel goes on to the
  PCIe host bridge (ECAM at 0x3f000000, QEMU's 1b36:0008 at 00:00.0) and 32
  empty virtio-mmio transports (magic "virt", device ID 0), neither of which
  the machine has either -- the next item for armv7 and armv8 alike (see
  Not done).
- *Console.* armsr_armv7.py --smp 2 now runs QEMU with -icount shift=4,
  sleep=off, -rtc base=2026-10-01T00:00:00,clock=vm and -seed 1; two stock
  qemu-system-arm runs and the turn-log build's give the same console to the
  first input (133 lines, 130 timestamped), which is
  expected/armsr-armv7-smp2.qemu.console now (it was a real-time run).
  ladybug's console: the first **68 lines** QEMU's, 68 of 130 timestamps
  equal (M29's console against the same: the first 26 lines, 53 timestamps,
  most of them 0.000000), the first different QEMU's PL011 line, where
  ladybug's kernel reports the missing PL061. The boot takes 139 s
  (ReleaseFast) to the shell. Gate: a32-smp-console (`--agree 68`: the
  first 68 lines must be QEMU's; the expected/...ladybug.console record is
  this run's).
- *Suite.* v7a 20/20 (t_idregs traced, t_smp UART only, as a64's t_smp3),
  v8a32 6/6 (t_wfe, t_wfe_t traced: SEVL, SEV, the monitor, the event stream
  on one core). Unit tests in a/cpu.zig: WFE/SEV/SEVL, the timer list, the
  IS TLBI's kick, the A15's IDs and ACTLR.
- *Re-recorded.* expected/armsr-armv7-smp2.kernel.sha1 (ladybug-own, both
  cores, 20 chunks, all changed from chunk 0): QEMU's -kernel boot stub now
  runs on core 0 from reset, four lines before the zImage's -- the turn list
  above shows the new schedule is QEMU's for 2.06G instructions, these 20M
  among them (core 0's decompressor). expected/armsr-armv7-smp2.qemu.console
  (QEMU's -icount run, above) and .ladybug.console (a record).
- *Single core.* WFE now halts on one core as QEMU's does (it was a NOP),
  and ends its block. No single-core A32 trace the gate holds executes a
  WFE that halts: v7a/v8a32's traces are unchanged (t_wfe's are new), the
  one-core Linux boots have no gated trace.
- *Then the devices the probes read* (second commit): plugins/virt.lua's
  `pl061` (virt's: pullups 0, pulldowns 0xff; ID 0x61; the level interrupt
  as pl061_update), `virtio_mmio` (32 transports with no backend: magic,
  version 1 -- force-legacy --, vendor "QEMU", device ID 0) and `gpex` (the
  ECAM, 00:00.0 QEMU's gpex-root 1b36:0008 with QEMU's wmask, all ones
  elsewhere), each from QEMU 11's source, on virt-a15-linux-smp2.json. The
  turn lists then agree for **325,893 turns, 7,098,945,740 instructions**
  (both cores, 113 guest seconds, into init's scripts after the console's
  prompt) by cpu, budget, instructions run and pc. Their start column parts
  first, at 5,438,673,031, where both cores are idle for the first time
  with a deadline ahead: QEMU's log prints the raw icount, which
  icount_start_warp_timer's warp (sleep=off: the bias, not the count) does
  not move, and ladybug's clock has the time slept -- 151M ticks of it by
  7.1G (scratch tcmp4.py leaves the column out). Where they part: a turn
  of cpu 1 in user space, after one of 3 instructions that spent its
  budget: QEMU's starts at the Prefetch Abort vector (ffff000c, its pc read
  before tcg_cpu_exec) and runs 18,601 instructions, ladybug's at b6ee4114
  and runs 18,568 -- not followed (where each takes that abort, and its
  IFSR/IFAR, are the first things to look at). The console to the
  first input is QEMU's -icount one **byte for byte, 133 of 133 lines,
  130 of 130 timestamps**; a32-smp-console now wants all of it (`--agree`
  0); its boot to the shell takes 185 s. Re-recorded:
  expected/armsr-armv7-smp2.ladybug.console (a record); the fingerprint
  (its first 20M instructions, the decompressor) is unchanged by the
  devices, which the kernel probes from 2.0644G on. The armv8 machines
  have none of these devices either (their turn lists part earlier, at the
  BPF JIT's random offset, PLAN above); not added there -- that wants
  their own turn lists with -seed first.
- *QEMU's own repeatability there.* Two more runs of the turn-log build
  with -seed 1: one agreed with the reference for 2,137,802 turns (to
  15.9G instructions, well past ladybug's 5.44G), the other had the
  start-up race M29 described (core 0 kicked after 4 instructions) despite
  the build's absorbing of it -- so QEMU's list at 5.44G is not noise.
- *Not done (this sub-item):* the armv7 turn lists' next difference at
  7,098,945,740 instructions (the Prefetch Abort at a turn boundary,
  above). The armv8 machines: -seed 1 and virt.lua's devices (above). One-core WFE on
  the AArch64 core is still a NOP (the A32 cores' halts now). The Cortex-A9's
  and max's identification registers and ACTLR are still ladybug's own
  (only the A15's are QEMU's: v7a's machine; v8a32's t_v82 reads max's
  ID_ISAR5/6, which were QEMU's already).
- *Gate* (2026-12-03, Debug against ReleaseFast, both commits): 0 failed,
  0 skipped. a32-smp-console PASS (the whole console to the first input,
  230 s under the gate's load), a32-smp-kernel as re-recorded, every other
  fingerprint unchanged (the QEMU-recorded ones and the armv8 two-CPU
  ones among them), trace 122 of 122, arch all (v7a 20/20, v8a32 6/6, a64
  28/28, a32 6/6), snapboot 8 identical, unit and python pass.

**EX-4 gate (2026-12-03, Debug against ReleaseFast, a fresh worktree, all
five commits).** 1 failed, 0 skipped: esp32-isa's t_smp, whose reference is
the fork run live, differed at its line 723 (a CCOUNT read) while the gate
loaded the machine -- 4/4 alone, on the same builds. New checks:
rv32-smp-console (identical to QEMU's), riscv-trap-fuzz and
riscv64-trap-fuzz (0 of 30), a64-boot-stub (250,000 instructions from
reset). Fingerprints: armsr-armv8-smp2 and armsr-armv8-gicv3-smp2
re-recorded (above); every other kernel fingerprint unchanged and agreeing,
the QEMU-recorded ones among them (rv32, rv64, gc, h, the secure chain,
Malta, x86, Xtensa, the ESP32/S3/C3); trace 122 of 122, arch all (a64 27/27,
riscv 20/20, riscv64 25/25), snapboot 8 identical, unit 999 of 999.

**CV-3 design, the devices (2026-12-03).** The device items first (the
FP16/v8.x item is the larger), each with the check CV-2 gave its kind:
the fork's console where the fork has the device, the device's own
read-back where nothing does.

- *GP-SPI2 by GDMA: how a lib plugin reaches esp32c3.lua's GDMA.* Every
  script has its own Lua state, so esp_bus.lua (plugins/lib) cannot see the
  GDMA instance in esp32c3.lua's state (CV-2's PEERS works only inside one
  state). Considered: a host-level call between states (a new dev API,
  values copied across -- general, but Zig and a cross-state protocol for
  one user); moving GP-SPI2 into esp32c3.lua (a second copy of esp_bus's
  SPI). Chosen: `require` looks in the script's own directory and then in
  its `lib/` subdirectory, so esp32c3.lua takes the library's model into
  its own state -- `M.spi2` forwards to `require("esp_bus").models.spi`
  (loaded at the first call: a machine without spi2 never loads it) and
  sets the library's HOOKS.dma to GDMA's channel functions (the fork's
  esp_gdma_get_channel_periph / read_channel / write_channel, as the AES
  and SHA blocks use them). esp_bus.lua's SPI: with DMA_CONF.DMA_TX_ENA
  the MOSI bytes come from GDMA's OUT channel for the SPI2 peripheral (0 on
  both chips), with DMA_RX_ENA the MISO bytes go to its IN channel, and
  MS_DLEN is no longer capped at W0-W15's 64 bytes. The machine names
  `spi2` from esp32c3.lua (the S3's GDMA is that script's model too).
  The fork has no GP-SPI2 on these chips: the check is the flash's
  read-back, by an ESP-IDF app (firmware/esp-bus2) moving a 256-byte page
  out and back with SPI_DMA_CH_AUTO.
- *Octal PSRAM against the fork.* The fork's octal chip is
  `-global driver=ssi_psram,property=is_octal,value=true` with an octal
  size (-m 4M: its density table has 4, 8, 16, 32, 64 MiB);
  machines/esp32s3-psram-oct.json is the PSRAM machine with spi1's
  `"octal": true` and 4 MiB; the material is CV-2's psram app built with
  CONFIG_SPIRAM_MODE_OCT (firmware/build_esp32s3.sh psram-oct); the check
  its console against the fork's, byte for byte (esp32s3_apps.py
  psram-oct).
- *C3/S3 I2C slave mode.* The fork has no C3/S3 I2C: a scripted master
  on the bus (esp_bus.lua's `args.peer`: an address and write/read steps)
  that waits for the slave -- a write `delay` after the slave enables
  TRANS_COMPLETE (i2c_slave_receive armed), a read once the TX FIFO holds
  its bytes (i2c_slave_transmit's ISR filled it) -- with the FIFO
  watermark interrupts as levels (slave mode with a peer only, so a
  master-only machine's interrupt bits stay what they were). Check: ESP-IDF's
  i2c_slave (v1) receives "hello, i2c slave" and answers it upper-cased;
  the master's read (a hwtrace line) must be "HELLO, I2C SLAVE".
- *nRF SPIM3's hardware chip select.* nrf.lua's spim with `"spim3": true`:
  PSEL.CSN, CSNPOL, IFTIMING, PSELDCX/DCXCNT with their reset values, and
  the pin PSEL.CSN names driven by the SPIM (active from START to END,
  inactive otherwise) over the gpio's OUT, so a busdev device whose cs is
  that pin follows it. Check: nrfx's SPIM3 with use_hw_ss on a W25Q32 at
  P0.20 (firmware/io/nrf52-spim3): the CSN registers read back, the ID and
  a 256-byte page through it, and with CSNPOL active-high the flash not
  selected for the transfer (ff ff ff) -- which fails if the pin is not
  driven by the SPIM.

**CV-3 design, QEMU max's AArch32 (2026-12-03).** Read from QEMU 11.1.1
(target/arm/cpu-max.c aa32_max_features; tcg/vfp.decode, vfp-uncond.decode,
neon-dp.decode, neon-shared.decode; translate-vfp.c, translate-neon.c,
vfp_helper.c, vec_helper.c; fpu/softfloat.c's float64_to_int32_modulo).
QEMU's max adds, to AArch32: FEAT_FP16 (MVFR1 FPHP 3, SIMDHP 2), RDM and
FCMA (ID_ISAR5), JSCVT, DotProd, FHM, SB, SPECRES, BF16 and I8MM
(ID_ISAR6), and system-level features EL0 does not see (PAN2, HPDS2, CSV2,
DIT, RAS, SSBS, Debug v8.8...). The plan:

- *Where the feature lives.* One FPU feature, `vfp.Features.max` -- both
  decoders take the FPU's features, so this needs no new `Arch` or T32
  `Profile` (whose `v8a` the machine files and frontends switch on); SB,
  the one core instruction, is decoded under it too. The A32 core's `max`
  sets it, with QEMU max's ID_ISAR5 (0x11011121), ID_ISAR6 (0x01111111) and
  MVFR1 (0x13211111). The A64 core gets a `max` model: the Cortex-A57 in
  AArch64 (none of max's later AArch64 features; the A57's ID registers)
  with `aa32_max`, which the AArch32 EL0 lifter passes on.
- *FP16 VFP* (coprocessor 9): vfp.zig decodes QEMU's _hp patterns (no
  register VMOV, VCVTB/T or size-changing VCVT of halves; VCVTB/T.BF16.F32
  in their place), VMOV.F16 to and from a core register (Rt 15 UNDEFINED),
  VLDR/VSTR.16 (imm8 in halfwords, MO_ALIGN), VMOVX/VINS (in the
  single-precision unconditional encoding), VJCVT. vfp_lift.zig lifts them
  on the IR's f16: operands are an S register's bottom half
  (vfp_load_reg16), results written zero-extended (vfp_store_reg32 of a
  half). The IR's half-precision ops and half/integer conversions flush by
  FPSCR.FZ16 and raise no IDC (QEMU's FPST_A32_F16/STD_F16), conversions
  between float formats stay FPConvert's; FZ16 becomes writable with `max`
  (both cores). VJCVT is an `fcvt` with `js` (sf.jsConvert: the modulo
  conversion, overflow only invalid), FPSCR.NZCV = 0Z00 from its flags;
  BFCVT an `fcvt` to a new FpKind `bf16`.
- *Advanced SIMD*: neon.zig's float paths take a lane size (half lanes on
  QEMU's FPST_STD_F16: nearest, default NaN, FZ16, no IDC), for the 3-same,
  by-scalar, 2-misc (compares with zero, VABS/VNEG, VRINT, VCVTA/N/P/M,
  VRECPE/VRSQRTE -- ported from recpe_f16/rsqrte_f16 -- and VCVT to and
  from 16-bit integers) and shift (VCVT with fixed point) groups; RDM's
  VQRDMLAH/VQRDMLSH (do_sqrdmlah_h/_s), vector and by scalar; QEMU's
  neon-shared space (1111 110x and 1111 1110 with coprocessor field 8, 12,
  13, the same word in T32) as its own decoder: VCMLA/VCADD (fcmla/fcadd,
  vector and by element), VSDOT/VUDOT/VUSDOT/VSUDOT, VFMAL/VFMSL
  (do_fmlal: halves widened exactly, FZ16 on the widening, fused into
  singles under FPST_STD), VSMMLA/VUMMLA/VUSMMLA, and BF16's VDOT/VMMLA
  (bfdotadd with is_ebf's AArch32 status: round to odd overflowing to
  infinity -- a new softfloat mode --, FZ, default NaN, flags discarded),
  VFMAB/VFMAT (bfmlal, FPST_STD) and VCVT.BF16.F32. `isMax` classes every
  such encoding and `validFor(x, v8, max)` keeps them UNDEFINED elsewhere.
- *Disassembler*: capstone 5's text where it decodes an encoding (FP16,
  RDM, FCMA, DotProd, JSCVT), LLVM 23's (`llvm-mc --disassemble`, armv8.6a
  with the features) where it does not (FHM, BF16, I8MM, SB) or where the
  two disagree on the mnemonic (capstone reads some T32 neon-shared words as
  SHA256H): tools/gen_a32max_disas_tests.py, 565 encodings A32 and T32.
- *Checks*: v8a32 t_v82 (A32) and t_v82_t (T32) on `-cpu max`, every
  instruction on D0-D15 tables of special values under seven FPSCR
  settings, hashed; a64 t_aa32v82 at AArch32 EL0 under qemu-system-aarch64
  `-cpu max` (oracle_a64.py gains --cpu); tools/a32_fuzz_diff.py --max
  against QEMU 11 itself (unicorn has none of this).

**CV-3 results (2026-12-03).**

- *QEMU max's AArch32.* As designed. v8a32 t_v82 and t_v82_t agree with
  QEMU 11.1.1's `-M virt -cpu max`, UART (15 hashed groups) and trace:
  1,249,846 and 1,281,288 instructions; a64 t_aa32v82 (all of it at
  AArch32 EL0, A32 then T32) agrees with qemu-system-aarch64 `-cpu max`,
  8940 instructions. The first trace run found FPSCR.FZ16 not writable
  (VMSR's mask; on the A64 core the FPSCR/FPCR sync and MSR FPCR too).
  Disassembler: 565 encodings, 146 of them with LLVM's text; every one
  UNDEFINED without `max` (A32's VMOV.F16 is then a coprocessor-9 MCR/MRC,
  which the core UNDEFs when it runs). tools/a32_fuzz_diff.py --max: 150
  programs of 20 instructions each way (A32 seed 7, T32 seed 8), 150,770
  and 150,955 trace lines, all agreeing; gate a32-max-fuzz(-t), 40 each.
  Existing v8a32 (t_v8, t_v8_t) and a64 (t_aa32, t_aa32v8, t_fp16,
  t_simd) traces unchanged.
- *Two older differences found and fixed* (both QEMU's way now): A32's
  VCVT from fixed point rounded with FPSCR's mode where QEMU always rounds
  to nearest (the IR's fcvt from an integer now honours `round`); an
  UNDEFINED 32-bit T32 instruction (and the FPU-disabled, VMRS/VMSR, HVC
  and SRS UNDEFs, which used + 4 in both states) left LR_und at + 4 where
  QEMU has + 2 in Thumb -- found by the T32 fuzz run's first 150 programs
  (123 differing).
- *GP-SPI2 by GDMA, the I2C slave, SPIM3's chip select.* As designed.
  firmware/esp-bus2 (pinned, C3 6de6d551..., S3 e3e5546e...): the 256-byte
  page out and back by GDMA (two SPI transactions past 64 bytes, the page
  in their MOSI and MISO), the slave receiving "hello, i2c slave" and the
  master reading back "HELLO, I2C SLAVE"; firmware/io/nrf52-spim3
  (dc369611...): PSEL.CSN 0x14, CSNPOL 0, CSNDUR 16 read back, JEDEC ef 40
  16 and the page through the hardware chip select, ff ff ff active-high.
  Gate cv3-bus; cv2-bus's consoles unchanged.
- *Octal PSRAM against the fork.* firmware/esp32s3/psram built with
  CONFIG_SPIRAM_MODE_OCT (build_esp32s3.sh psram-oct, 7708b4f8..., two
  builds the same) on machines/esp32s3-psram-oct.json against the fork's
  `-m 4M -global driver=ssi_psram,property=is_octal,value=true`: ESP-IDF's
  octal start-up reads the chip's mode registers (vendor AP, generation 3,
  32 Mbit, the latencies) as the fork's, the 4 MiB memory test passes, the
  app's pattern and GDMA results are the fork's, 3907 bytes of console --
  equal but for 26 log timestamps from the memory test's end on (fork 264
  ms, ladybug 258). Both cores' trace from reset agrees with the fork's
  for 59,374,996 lines; at the next, a CCOUNT delay loop in the ROM
  (0x40041a76) leaves one iteration apart: the timing of the two cores'
  schedule (as CV-2's two turn-boundary differences), the scheduler's
  area -- EX's, not looked into here. Gate esp32s3-psram-oct (console,
  stamps masked, the number of differing ones printed) and
  esp32s3-psram-oct-kernel (the fork's fingerprint of 74M lines, the first
  59M checked).

The gate (Debug against ReleaseFast, a fresh worktree with AGENTS.md's
prerequisites, at 074089c plus the octal checks run after): 0 failed, 0
skipped -- trace 122/122, arch with v8a32 4/4 (t_v82, t_v82_t new) and
a64 28/28 (t_aa32v82 new), a32-max-fuzz 40 programs (40,210 lines) and
a32-max-fuzz-t 40 (40,260), cv2-bus and cv3-bus all agree, every kernel
fingerprint unchanged, unit, python 102. (formats failed once on a full
/tmp quota -- an uncompressed trace of mine -- and passed rerun.)
Re-recorded references: none.

Not done in CV-3: SPECRES (CFPRCTX/DVPRCTX/CPPRCTX), which QEMU's max has
in ID_ISAR6 -- UNDEFINED here; the AArch32 system-level features max
reports (PAN2, HPDS2, AC2, CNP, XNX, EVT, ETS2, CSV2/3, DIT, RAS, SSBS,
the Debug v8.8 and PMUv3p5 registers, HPMN0) -- the A32 core's other ID
registers stay its own; the A64 `max` model has none of QEMU max's
AArch64 features (its ID_AA64 registers are the A57's); QEMU decodes
VLDR/VSTR.16 even on cores without FP16 (its vfp.decode checks only
fpsp_v2), which ladybug's ARMv7/v8.0 cores leave UNDEFINED; the octal
PSRAM run's timestamp difference (above); the Advanced SIMD disassembly
outside the v8 and max forms (still the word).

**SP-4 design (2026-12-03).** SP-3's method: ReleaseFast builds compared
only interleaved in one `bench.py --boots --ladybug A B` session, every
commit against its parent; profiles by LADYBUG_HOSTPROF (tools/hostprof.py,
and per-instruction sample counts inside a function); the gate against the
ReleaseFast build of 9a6f457 (the code before) as the reference, so every
trace, snapshot and fingerprint must be its. First, measured (scratch
patches, not in the tree):
- *The ops the JIT calls a step for, by dynamic count per boot* (a counter
  per op kind in the machine code before each call). On the one-core boots
  they are few: 4-93M calls per boot of 2-8G instructions (armv7's 93M the
  most: 54M of them the trace's `clock_sync` helper, 16M `exit_tb`, 14M
  `bx_write_pc`), then guest accesses' slow paths, the exclusive pair and
  the arch's commonest helpers (A64's MRS, RISC-V's CSR helper). On the
  two-core boots one op is 93-95% of them: `insn_start`'s step, called for
  every instruction because those runs have a budget (315M calls in
  armv8-smp2's boot), and `sInsnStart` is 20-23% of those boots' samples.
  Inlining what is called is worth little on one core; `insn_start` with a
  budget is the one.
- *Where the machine code's own time goes* (its bytes dumped at exit, the
  samples placed on its instructions): spread thin over hundreds of
  thousands of blocks (no address with more than a few samples), on the
  reads of the block's frame -- its constants and temps, `[r13+disp]`,
  a third of the samples -- and the state, i.e. on memory, not on the
  instructions' number. Between blocks: `chainStep`'s reads of the block's
  `Tb` (its link, 1.4 KiB into the struct) and `sGotoTb`'s call.
- *libc's malloc* (the libc samples placed on its symbols): 8% of the
  secure chain's samples in malloc's internals, 4% in its memcpy/memset,
  under the translation pipeline.

So, in order, each its own commit, timed against its parent:
1. `insn_start` inline with a budget too: the retired count and the budget
   in registers (r15, rbp) for the whole run, written back around each call
   and at the exit (a step, the engine and every exit see them exact), the
   per-instruction count a register add instead of a read-modify-write of
   `Env.retired` the next instruction's must wait on; `Run.cur` and
   `in_insn` written only before a call, where no branch crosses an
   `insn_start` (else at each, as before); `goto_tb`, `lookup_and_goto_ptr`
   and `exit_tb` without their step (the exit set only on the way out).
2. Constants as immediates in the machine code instead of frame reads.
3. An arena per translation for the pipeline's scratch.
4. The two-core boots' boundaries: what makes a chained exit go back to
   the loop (computed exits missing the jump cache, boundaries not quiet).

**SP-4 results (2026-12-03).** Six commits, each timed interleaved
against its parent (its message has the numbers); every one cannot change
what runs, and state hashes at 300M instructions (5G on armv7 for the
BX one) agreed with 9a6f457's on ten boots before each was kept.

- *The counts in registers, the exits without their step* (9a0b02d): the
  machine code keeps `Env.retired` in r15 and the budget in rbp for the
  whole run, written back around each call and at the exit; the inline
  `insn_start` now takes a budget too (the step only for an exit request
  or less budget than the instruction), `Run.cur` and `in_insn` are
  written only before a call where no branch crosses an `insn_start`
  (the verifier forbids it forward; `lazyInsns` checks, else they are
  written at each, as before -- a unit test runs a block with a branch
  back over one), and `goto_tb`, `lookup_and_goto_ptr` and `exit_tb` set
  their exit only on the way out, a chained block keeping the counts in
  their registers. The two-core boots: armv8-smp2 15.58 -> 13.75 s,
  rv64-smp2 10.30 -> 8.80; `sInsnStart` is gone from their profiles.
- *Constants as immediates* (b00bf42): a frame slot that is a constant
  temp goes into the code (group-1 ALU forms and CMP take it where it
  fits, shifts by a constant count the immediate form). 2-5% on armv8,
  armv7, malta.
- *An arena per translation* (f403e85): lifting and `optimizeExits` run
  on an arena the engine keeps, what is kept copied out at its size
  (`Optimized.dupe`). Malloc calls to 400M instructions of the secure
  chain 6.59M -> 3.07M, bytes asked for 3.75 GB -> 2.19 GB -- but the
  times moved within the noise: the calls were not what cost.
- *What the libc samples were* (a5f0d6b): glibc's heap top moving by brk
  128 KiB at a time, up and back down through the run, each time a
  syscall and the pages faulted in again (75 of the secure chain's 190
  libc samples on one store in `_int_malloc`, into a chunk carved from a
  top just grown). M_TOP_PAD 64 MiB at the start of main: minor faults to
  1G instructions 199,266 -> 19,812, max RSS 852 -> 855 MiB, and 8-19% off
  every boot measured (secure 5.51 -> 4.48 s, x86 6.36 -> 5.25, arm64-kvm
  6.95 -> 5.91 to its guest). Found with GLIBC_TUNABLES on one binary
  first: top_pad alone gave it all.
- *An A-profile BX chains* (4bc1102): counting why chained code went back
  to the loop (a counter per `chainStep` answer, scratch) showed the quiet
  boundaries are not the cause on any boot, one-core or two (`not quiet`
  under 0.1% of the answers), nor computed exits missing the jump cache
  (under 0.2%); 86-95% chain, the rest mostly direct exits not yet (or no
  longer, `link_gen`) linked, targets not yet hot enough to link (2-3%),
  and targets whose translation a remap made uncurrent (1-6%, malta the
  most). But armv7 left its machine code 25.9M times, 15.5M of them by
  the `exit_tb` after every interworking branch (BX LR, POP {..PC}),
  which the A32 lifter ends that way for M-profile's exception return.
  On an A-profile core the helper only writes PC and T, and QEMU's gen_bx
  ends with DISAS_JUMP: now `lookup_and_goto_ptr` there. armv7 17.65 ->
  16.58 s.
- *A block's constant table made by its first constant* (fca3f17): the
  1 KiB interning table was inline in every `ir.Block`, zeroed and copied
  some ten times per translation (memset and memcpy 2.4% and 3.3% of the
  secure chain). Secure 4.82 -> 4.44 s, arm64-kvm 3.72 -> 3.40 to login.

*Measured and dropped:* a prefetch of the block's exit links at its entry
(`chainStep`'s hottest instruction is its read of `from.links[n]`, 1.4
KiB into the `Tb`; 35-45% of its samples): no gain on armv7, armv8,
armv8-smp2, malta or rv64 (blocks run a few dozen nanoseconds, less than
the miss).

The table: `bench.py --boots --runs 3`, 9a6f457 (*before*, the gate's
reference build) and fca3f17 (*after*) interleaved with QEMU in one
session, seconds to the end point, medians.

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.42 | 19.62 | 3.62x | 16.22 | 2.99x |
| armv7-smp2 (QEMU -icount, below) | 10.45 | 76.16 | 7.29x | 39.44 | 3.77x |
| armv8 | 6.42 | 10.11 | 1.57x | 8.84 | 1.38x |
| armv8-smp2 | 4.38 | 15.02 | 3.43x | 11.55 | 2.63x |
| armv8-gicv3 | 6.36 | 9.98 | 1.57x | 8.81 | 1.38x |
| armv8-gicv3-smp2 | 4.25 | 16.20 | 3.81x | 11.87 | 2.79x |
| arm64-compat (login) | 0.72 | 3.82 | 5.28x | 3.36 | 4.64x |
| arm64-kvm (host login) | 0.81 | 4.41 | 5.47x | 3.37 | 4.19x |
| arm64-kvm (nested guest's first line) | 1.45 | 7.12 | 4.90x | 5.80 | 3.99x |
| malta-be (press Enter) | 3.67 | 14.77 | 4.03x | 12.69 | 3.46x |
| malta-le | 4.18 | 17.27 | 4.13x | 15.54 | 3.72x |
| rv32 (login) | 1.85 | 7.92 | 4.28x | 6.46 | 3.49x |
| rv32-smp2 | 2.24 | 12.01 | 5.36x | 8.08 | 3.60x |
| rv64 | 1.27 | 6.79 | 5.34x | 5.82 | 4.57x |
| rv64-smp2 | 1.71 | 10.85 | 6.36x | 7.67 | 4.50x |
| rv64gc | 1.36 | 7.17 | 5.26x | 5.97 | 4.38x |
| rv64h (host to lkvm) | 2.08 | 10.07 | 4.85x | 8.52 | 4.10x |
| rv64h (nested guest's end) | 5.06 | 21.84 | 4.31x | 19.22 | 3.80x |
| rv64h (login) | 5.12 | 22.29 | 4.35x | 19.59 | 3.83x |
| x86 microvm (login) | 1.57 | 6.14 | 3.92x | 5.34 | 3.41x |
| xtensa lx60 (login) | 3.87 | 7.97 | 2.06x | 7.23 | 1.87x |
| secure chain (login) | 0.87 | 5.07 | 5.86x | 4.75 | 5.49x |
| esp32 (second reset) | 10.45 | 9.11 | 0.87x | 8.51 | 0.81x |
| esp32c3 | 0.27 | 0.56 | 2.07x | 0.54 | 1.98x |
| esp32s3 | 4.19 | 3.24 | 0.77x | 3.04 | 0.72x |

*armv7-smp2 since EX-4.* Its QEMU column is now
`armsr_armv7.py --smp 2`'s own command -- `-icount shift=4,sleep=off`,
`-seed 1`, the tree EX-4 recorded -- the run whose turn list and console
ladybug follows, so both execute the same instructions in the same turns
and the ratio is like for like. It is not comparable with M29's 5.4x,
which was against QEMU's default multi-threaded run (0.4 guest seconds to
the prompt against ladybug's 15, two different schedules); the -icount
QEMU itself takes 10.45 s here, twice its one-core boot. Before this item
ladybug took 76 s on it (EX-4's exact time, WFE and the kicking TLBIs:
QEMU's schedule, far longer than M29's 30 s on its own), now 39 s.

The gate (Debug build of fca3f17 against 9a6f457's ReleaseFast build as
the reference, a fresh worktree with AGENTS.md's prerequisites): 0
failed, 0 skipped -- trace, trace-opt1 and trace-defer 122 identical of
122, snapshot 122 restore exactly, fastmem 248, tracejoin 123, jit 246
identical, snapboot 8, fuzz 17/17, fuzz-boot 3/3, every kernel
fingerprint agreeing (the two-core ones and the secure chain's among
them), a32-smp-console and rv32-smp-console QEMU's, every ESP console as
before, python 102 passed, arch all, unit.

*Not done -- the 3x target.* Reached now by armv7 (2.99x), the four
armv8 boots (1.4-2.8x), xtensa and the ESP boards; malta-be, x86, rv32,
rv32-smp2, armv7-smp2 and rv64h's later marks are 3.4-3.8x; arm64-compat,
arm64-kvm, rv64, rv64-smp2 and rv64gc 4-4.6x; the secure chain 5.5x.
What is left, from the profiles after these commits: the machine code
(20-37%) is spread over hundreds of thousands of cold blocks and spends
its time on the frame's temps and the state in memory -- a register
allocator for a block's temps is the next step for it; `chainStep`
(10-14%), a third of it its read of the exit's link in the `Tb`, which a
prefetch did not hide -- patching direct jumps into the code (QEMU's
goto_tb, which wants a writable view of the code cache and the
boundary's checks folded into one deadline) is the change that removes
it; the loop and `lookup` (15-20%) on the block runs that do not chain
(5-14% of them: exits not yet linked or unlinked by `link_gen`, which
every freed or reoptimised block bumps for all; targets not yet hot);
and on the translation-bound boots (the secure chain, arm64-kvm, the
RISC-V H guest) translation itself -- verify, the optimiser, the compact
compile and the JIT -- with the secure chain's 67M block rechecks per 1G
instructions (`recheck`'s translate per page, after 735k remaps) the
first thing to look at there.

### M31 — Structure, then the next speed and reach (proposed 2026-12-06)

M14-M30 grew the tree one milestone at a time: the core (a generic engine
over a comptime frontend contract, one IR, one JIT, data-driven machine
files) held up, but the edges did not. src/ has 42 files at its root,
src/emu/ 35 that mix the engine with I/O, modelling and plugins, machine
policies sit inside the CPU cores as conditionals, and the gate is one
script. M31 restructures first (ST-1..7, no behaviour change: the gate
against a ReleaseFast build of the code before must agree in every trace,
snapshot and fingerprint), then takes up the speed and reach the profiles
and not-done lists point at.

**Structure.**
- **ST-1. src/ by role.** Rename only, one commit: `src/core/` (session,
  machine, loader, image_formats, fdt, snapshot, snaptree, timeline, mem,
  devices), `src/analysis/` (identify, triage, basefind, dataflow, svd,
  inspect, sigs), `src/rehost/` (scaffold, modellib, hle,
  plugin_abi_verify), `src/fuzz/` (fuzz_cli, fuzz_abi, fuzz_triage, and
  from emu/ fuzz, crashes, sanitizer), `src/frontend/` (main's dispatch,
  cli, agent_json, capi, gdbstub, debugger, emu_debug, pylaunch). main.zig
  and root.zig stay at the top as the two entry points. build.zig, docs
  and AGENTS.md's layout table follow.
- **ST-2. src/emu/ to the engine.** Keep engine, tbcache, chain, space,
  system, trace, snapfile, snapdiff, profile, coverage, drcov there; move
  `emu/modelling/` (mmio_infer, mmio_log, mmio_model, mmio_report,
  mmio_stats, inject), `emu/plugins/` (lua_plugin, lua_bignum,
  lua_pattern, plugin, native_mmio, device), `emu/io/` (usbdev, usbip,
  netdev, hostio, i2s, input_log, output_watch). Rename only, as ST-1.

  *Done (ST-1 and ST-2, one commit `M31 ST-1, ST-2`).* 67 files moved
  with `git mv` (each shows as a rename, R097-R100; the only content
  edits are relative `@import`/`@embedFile` paths and path mentions in
  comments, docs and scripts). The public names do not change:
  `ladybug.session`, `ladybug.emu.fuzz`, `ladybug.emu.lua_plugin`, ...
  are what they were, root.zig and emu.zig only pointing at the new
  paths. Files the spec did not name, placed by role:
  - `emu/machine_file.zig` -> `core/` (a machine is data: the board
    description beside machine.zig and session.zig; it is not engine).
  - `emu/triage.zig` (crash triage by taint replay) -> `fuzz/triage.zig`,
    beside crashes and fuzz_triage that use it.
  - `dump.zig` (hexdumps), `host.zig` (the host calls outside KVM),
    `x86_kvm.zig` (KVM to the interpreter, `kvmcheck`) -> `core/`.
  - `instrument.zig` (the hooks every observer attaches to) and
    `lua_instr.zig` (Lua analysis scripts) -> `analysis/`.
  - `capi_lib.zig` (the C library's root, beside capi.zig) and
    `hostprof.zig` (the host profiler main starts) -> `frontend/`.
  - `devices.zig` + `devices/` -> `core/`, `gdbstub.zig` + `gdbstub/` ->
    `frontend/`, `sigs/` -> `analysis/sigs/` (tools/sigs/build_sigs.sh
    and identify_check.py follow).
  - Stay at the top: main.zig and root.zig (the entry points); emu.zig,
    ir.zig, kvm.zig (each its directory's namespace root, Zig's
    convention); and `plugin_abi_verify.zig`, which the spec put in
    `rehost/`: it is a test root of its own module (build.zig) and
    imports `emu/plugins/plugin.zig`, and Zig refuses an import outside a
    module's root directory, so from `rehost/` it cannot reach `emu/`.
    Moving it needs plugin.zig (and its `space.zig`, `device.zig`) as a
    named module: a build change, not a rename.
  - "main's dispatch" to `frontend/`: not split out. main.zig is the
    dispatch; moving its body is an edit, not a rename (ST-1 is renames
    only), left for whoever next changes it.

  `zig build test`: 1010 tests before (f6ff3f3) and after, per step
  793/2/36/7/156/16. Not reformatted: `zig fmt --check` already lists
  main.zig, session.zig, svd.zig and others at f6ff3f3. The full gate,
  Debug against a ReleaseFast build of f6ff3f3: 0 failed, 0 skipped
  (every trace, snapshot and fingerprint agrees). ReleaseFast and
  `tools/release.py build --targets macos-arm64,linux-x86_64` build
  (release.py walks directories, it lists no sources).
- **ST-3. Scheduling policy out of the cores.** M29-M30 put machine
  behaviour into the frontends: the A32 Inner Shareable TLBI kicks every
  core only with a timebase, a RISC-V WFI ends its turn only with several
  harts, the ESP fork's kick rules, the fresh-turn budget. Name these as a
  policy the machine file chooses (`"schedule": "qemu-rr-icount" |
  "qemu-rr" | "esp-fork" | "single"`), held by system.zig and asked by the
  cores (`policy.kickOnBroadcastTlbi()`, ...) instead of each core testing
  its own flags. Traces unchanged; a unit test per policy decision; the
  next machine of either kind then needs a policy, not a core edit.

  *ST-3 design (2026-12-06).* Every place M19-M30 made the schedule a
  condition on a flag, found by grepping the cores, the lifters,
  session.zig's `Smp` and the frontends for `exact_time`, `timebase`,
  `cpus > 1`, `peers != null`, `space.cores`, `rr_fork`, `rr_kick_one`,
  `fresh`, `kick`:

  | # | Where | Condition today | What it decides (QEMU) |
  |---|---|---|---|
  | 1 | a/cpu.zig TLB c8 | `peers` and `cfg.exact_time` | an Inner Shareable TLBI kicks every core (async_safe_run_on_cpu's cpu_exit; M30 EX-4; left out without a timebase for M29 SP-3's 600 s) |
  | 2 | a64/cpu.zig `tlbi` | `peers` alone | the same, on every two-core A64 machine (M29 EX-1) |
  | 3 | riscv/cpu.zig WFI (twice: H and not) | `peers != null` | a WFI ends the hart's turn, its TB's tail counted, even when an interrupt wakes it at once (helper_wfi's EXCP_HLT; M30 EX-4) |
  | 4 | a/cpu.zig, a64/cpu.zig lifter `smp` | `cfg.cpus > 1` | YIELD ends the turn (EXCP_YIELD); on A64 WFE halts and SEV/SEVL reach the helper only with several cores (one A64 core's WFE is EX-6's debt) |
  | 5 | xtensa/cpu.zig `updateCcompare` | `soc != null and space.cores > 1` | a CCOMPARE write tells the scheduler of a new timer head |
  | 6 | xtensa/cpu.zig `smp_trace_by_arrival` | the frontend's decl, with several cores | the trace pairs a line with the core's next instruction start, as the fork's oracle dumps |
  | 7 | session.zig `Smp.fork` | the frontend's `rr_fork` (ESP32, S3) | QEMU 9.2's rr: the running core takes its own exit request (`kickAll` leaves no `kicked`), a qemu_cpu_kick exits the running core alone (`kickRunning`), the cores' own timers are not fired at the top (`serviceAt`), a turn with no budget does not kick every core |
  | 8 | session.zig `Smp.kick_one` | the frontend's `rr_kick_one` (ESP32) | M19-M25's kicks: a timer armed kicks the running core alone (`deadlineArmedOne`), and nothing kicks at the top of the loop |
  | 9 | session.zig `resetSchedule` | `fork and !kick_one` | a machine reset keeps the virtual clock (the S3) |
  | 10 | session.zig `kickRunning`, `endTurn` | the fork's branch, a reset cut | the fresh turn: a core just released starts a round, its first turn one instruction short of the budget (the fork's traces) |
  | 11 | session.zig `finish` | `extra.len > 0` | the engine ends a turn at a sleep or a yield (`Engine.smp`) |

  Not policy, left where they are: `smp_boot_ticks` (A64: QEMU's boot
  stub is time, not instructions -- a fact of the frontend's boot, not
  of the schedule); PSCI CPU_ON/OFF's and RunStall's kicks, SEV's events
  and the WFE event stream's `deadlineArmed` (each an event QEMU kicks
  for on every schedule; what a kick then does is the policy's, rows 7-8);
  `exact_time` itself (time to the instruction: a timebase, which also
  times one-core machines).

  The policy, `emu/schedule.zig`'s `Schedule`, an enum the machine file
  picks with `"schedule"`:
  - `single`: one core, no turns (every decision false).
  - `qemu-rr-icount`: QEMU 11.1.1's round-robin TCG under `-icount`
    (needs a `timebase`): kick-all (M29 EX-1), a broadcast TLBI kicks,
    WFI ends a hart's turn. Every two-core ARM and RISC-V machine.
  - `qemu-rr`: the same without `-icount`, whose reference turns are
    bounded by host time and cannot be matched: no kick on a broadcast
    TLBI (M29 SP-3's 600 s). The default for several cores with no
    timebase (no machine in the tree).
  - `esp-fork`: Espressif's QEMU 9.2 fork (rows 6, 7, 9, 10): the S3.
  - `esp-fork-kick-one`: the fork with M19-M25's kick-one (row 8): the
    ESP32, which stays there until its fresh-turn time is found (M30
    EX-4).
  The names say whose schedule is reproduced, as the rest of the machine
  file names QEMU's boards. Each row is one method (`kickOnBroadcastTlbi`,
  `wfiEndsTurn`, `takesTurns`, `kickWakesAll`, `kickedKeepsExitRequest`,
  `serviceFiresCoreTimers`, `emptyTurnKicksAll`, `deadlineKicksAll`,
  `dueAtTopKicksAll`, `resetKeepsClock`, `freshTurnShort`,
  `traceByArrival`), a switch on the enum: a field read and a compare,
  asked on a TLBI, a WFI, a kick, a turn's start, a translation -- never
  per instruction. `System.create` puts the machine's policy on the address
  space (`space.schedule`, as `space.policy` holds the unmapped policy):
  the space is the one handle every core has, and a unit test's bare
  space can be given one. The session's `Smp` keeps its copy for the
  scheduler. `rr_fork` and `rr_kick_one` go from the xtensa frontends.

  Defaults reproduce today: one core `single`; `"cpu": "esp32"` with
  several `esp-fork-kick-one`, `"esp32s3"` `esp-fork`; any other with a
  timebase `qemu-rr-icount`, without `qemu-rr`. Checked: `single` only
  with one core, the others only with several; `qemu-rr-icount` only
  with a timebase. The one behaviour that moves is on no machine in the tree: a two-core
  A64 machine without a timebase no longer kicks on a broadcast TLBI
  (row 2), as the A32 one did not -- the same reason holds.

  *ST-3 results (2026-12-06).* As designed: `emu/schedule.zig`'s
  `Schedule` (five members, twelve decisions), `"schedule"` in the
  machine file (parsed, defaulted, refused when it does not fit),
  `AddressSpace.schedule` set by `System.create`, session.zig's `Smp`
  holding a `schedule` in place of `fork` and `kick_one`, and the cores
  asking it at rows 1-6 and 11. The xtensa frontends lost `rr_fork`,
  `rr_kick_one` and the core `smp_trace_by_arrival`. docs/machine-file.md
  has the key, a "Schedule" section with every decision per policy, and
  how a new machine picks one.
  - *The machine files name their schedule* since the merge of ST-3..6
    (bb82e9b): naming it before made the gate's reference build (f6ff3f3,
    before the key) refuse those files as an unknown key, so it came after,
    gated against a ReleaseFast build of bb82e9b. `"qemu-rr-icount"` on the
    seven ARM and RISC-V `-smp2` files, `"esp-fork"` on the three S3s,
    `"esp-fork-kick-one"` on esp32.json -- each what the default gave.
  - *Tests.* `zig build test`: 1010 before, 1042 after (810/2/36/7/171/16):
    17 new declarations -- the policy's 15 (names, default, refusal, one
    per decision), the machine file's schedule test, an A64 broadcast-TLBI
    kick per schedule -- of which schedule.zig's 15 run twice, also under
    plugin_abi_verify's root (it reaches schedule.zig through space.zig,
    as it runs space.zig's own tests). The existing two-core unit tests on
    a bare address space now set its schedule (the A32 TLBI pair is named
    by schedule, `qemu-rr` and `qemu-rr-icount`, in place of exact time).
  - *Speed.* armv8-smp2 to 'press Enter', `bench.py --boots --no-qemu
    --runs 3`, ReleaseFast of 78a40e6 and of ST-3 interleaved: 25.76 s
    (25.8, 25.9, 24.4) before, 23.92 s (23.9, 24.1, 22.9) after -- no cost
    (the difference is noise: other coders' gates ran meanwhile, load
    average 33-34 on 24 threads before and after; none of mine).
  - *Gate* (Debug against the ReleaseFast f6ff3f3 reference, a fresh
    worktree with AGENTS.md's prerequisites): **0 failed, 0 skipped**.
    trace/trace-opt1/trace-defer 122 of 122 identical, tracejoin 123,
    snapboot 8 identical, every kernel fingerprint agrees (esp32 55M,
    esp32s3 79M, the A64 smp ones), the arch suites all pass, esp32-hello
    the fork's console but for the same 10 lines' timestamps as before,
    the S3 consoles the fork's.
- **ST-4. Generated tables apart.** tie_esp32s3.zig, a64/sysnames.zig and
  any other generated source under `gen/` beside their frontend, each
  with a "generated by tools/..." header; a gate check regenerates each
  and compares.

  *Done (one commit `M31 ST-4`).* Six generated sources, each a
  `tools/gen_*.py`'s output, moved with `git mv` into a `gen/` beside the
  code that imports it:

  | file | generator | input |
  |---|---|---|
  | `xtensa/gen/tie_esp32s3.zig` | gen_xtensa_tie.py | the ESP QEMU fork's source (2 files of its tarball), cc, zig fmt |
  | `arm/a64/gen/sysnames.zig` | gen_a64_sysnames.py | capstone 5.0.7 |
  | `arm/common/gen/v8_disas_tests.zig` | gen_a32v8_disas_tests.py | capstone (seed 29) |
  | `arm/common/gen/max_disas_tests.zig` | gen_a32max_disas_tests.py | capstone, llvm-mc (seed 30) |
  | `arm/m/gen/tests.zig` | gen_thumb_tests.py | clang, llvm-objcopy/objdump, unicorn |
  | `x86/gen/tests.zig` | gen_x86_tests.py | GNU as, objcopy, unicorn |

  Each starts `//! Generated by tools/X.py from Y: do not edit.` (the
  A32 cases and the two lifter-test files gained the "from"; the TIE's
  "GENERATED" became "Generated"). Each generator now writes the new path
  by default from anywhere (it was relative to the cwd for four of them)
  and takes `--out FILE` (sysnames writes stdout). Found on the way: the
  Thumb generator no longer reproduced its file -- ST-1 had edited the
  committed file's `../../emu.zig` import to `../../../emu.zig` but not
  the generator, and the file had been run through zig fmt (one blank
  line where the generator wrote two). Both fixed in the generator; every
  file now regenerates byte for byte, the only content changes the
  headers and the gen/ files' relative imports (`../cpu.zig`, one more
  `../` to emu.zig).

  The gate check `gen-tables` (tests/firmware/gen_tables_check.py, full
  tier) runs each generator into a temporary directory and compares byte
  for byte; it also fails a file under any `src/**/gen/` it has no entry
  for, or one whose first line is not the header. The fork's two files
  come out of firmware/images/dl/esp32c3/'s source tarball, which
  build_esp32c3.sh downloads (and kept; its unpacked tree is not), so the
  check runs here with nothing new to fetch. Exit 2 (skip) only when an
  input is missing -- a python module, a program, the tarball -- naming
  it, after comparing every table that could run. About 15 s.

  Not moved: `src/analysis/sigs/*.sig.gz` (tools/sigs/build_sigs.sh). They
  are data already in a directory of their own (identify embeds them),
  and regenerating them takes several GB of toolchain and SDK downloads
  and builds, far outside a gate check; build_sigs.sh pins every input by
  SHA-256 and `gzip -n`s, so it is reproducible by hand. Not generated
  sources either: tests/firmware/xtensa/esp32s3's t_tie*.S, which the
  Makefile writes at build time (gen_tie_tests.py, from the TIE table) and
  git does not hold.
- **ST-5. The frontend contract checked.** engine.zig's doc comment is the
  contract today, and the optional hooks have grown (`@hasDecl(Arch,
  "nextDue")`, "exactTime", "quietBoundary", "clockSyncHelper", ...).
  A comptime `checkFrontend(T)` that names each missing required
  function and lists the optional ones a frontend provides, called from
  Engine(Arch), and docs/frontends.md as the contract's reference -- for a
  person or an agent adding an ISA.

  *Design.* The contract has two sides, and both are checked: the CPU
  (`Engine(Arch)`'s `Arch`, the engine's side, also asked things by the
  session and the fuzzer) and the frontend namespace (the session's
  `frontends` entry, whose contract was only a comment in session.zig).
  `src/emu/contract.zig` holds six lists of entries -- engine required and
  optional, session-required and optional on the CPU, frontend required
  and optional -- each entry a name, its kind (fn, value, type, marker
  `= {}`, field), what it is for, who asks, and where cheap its signature
  (the engine's: exact parameter and return types, `self` as `*Cpu` or
  `*const Cpu`, `!void` matched on its payload; the session's: arity).
  `checkCpu(Arch)` is called at the top of `Engine(Arch)` and
  `checkFrontend(F)` (namespace, then its CPU for the session and the
  engine) at the top of session's `Slot(F)`; each gathers every problem
  into one `@compileError` naming each missing or mistyped declaration and
  what it is for. Optional hooks present with a wrong signature are
  errors too (a hook whose signature drifted is otherwise a compile error
  deep in engine.zig, or for a marker, silently a different meaning).
  `takeRemap` with `codeEpochs` is refused here as well as in the engine.
  The engine's, chain's, tbcache's and session's `@hasDecl` calls are left
  as they were (the brief: engine.zig's change is the check and its
  call; ST-3 edits the same lines). Instead of routing them through the
  list, a unit test reads those files (`@embedFile`) and fails on any
  `@hasDecl(Arch|F|@TypeOf(c.cpu.*)|@TypeOf(c).Frontend, "x")` whose name
  is in no list: a new hook cannot be added without listing it. The other
  direction -- a frontend's typo'd hook, silently absent -- is a test over
  every shipped frontend's and CPU's pub declarations: none may be within
  two edits (or a case change) of a hook name without being one. Not a
  compile error, as the spec asked: a real declaration may come close one
  day, and a test is where that is judged.

  The contract today (`all` = arm-m, arm-a, arm-a64, mips32, riscv32/64,
  the four Xtensa frontends, x86; riscv32 and riscv64 have the same hooks,
  as do xtensa dc233c and lx106):

  | | Declaration | Who |
  |---|---|---|
  | engine, required | engine_state, stateBytes, pc, mode, restoreState, translate, helpers, takeStop, redirected, trapUnalignedPtr, onMemFault, beforeBlock, isSleeping, wakeDeadline, sleepStop, writeTrace | all |
  | session, required (CPU) | Core, saveCore, restoreCore, destroy, regSink, field trace_events | all |
  | session, required (namespace) | name, arch_names, Cpu, State, status_reg, status, claims, create, elfArch, loadAddr, reset, traceFlags, saveCore, listing | all |
  | engine, optional | nextDue, clockSyncHelper, setClockHook, exitRequestPtr | all |
  | | monitorPtr | all but x86 |
  | | exactTime, exceptionTimed | all but arm-m |
  | | takeTbFlush | arm-m, arm-a, arm-a64 |
  | | takeRemap | arm-a, mips32, riscv, xtensa, x86 |
  | | codeEpochs | arm-a64 |
  | | codeHalf | arm-a64, mips32, riscv, xtensa |
  | | quietBoundary | arm-a, arm-a64, mips32, riscv, x86 |
  | | fetch_fault_uncounted | arm-a64, riscv, xtensa, x86 |
  | | takeYield | arm-a, arm-a64, riscv |
  | | takeYieldTick | xtensa |
  | | takeExtraTicks | riscv |
  | session, optional (CPU) | bindSpace, hasWork | arm-a, arm-a64, riscv, xtensa |
  | | hasQueuedWork, runQueuedWork | arm-a, arm-a64 |
  | | fireTimers | arm-a, arm-a64, riscv |
  | | nextDueNs, onWarp | riscv |
  | | releaseReset, nextIsIo, smp_trace_by_arrival | xtensa |
  | session, optional (namespace) | createSecondary | arm-a, arm-a64, riscv, xtensa esp32, esp32s3 |
  | | gdb | arm-m, arm-a, arm-a64, mips32, riscv, x86 |
  | | rr_fork | xtensa esp32, esp32s3 |
  | | rr_kick_one | xtensa esp32 |
  | | smp_boot_ticks | arm-a64 |

  Beside these, the GDB stub asks its `gdb` namespace for `has`,
  `bigEndian` and `watch_before`: that sub-contract stays the stub's
  (src/frontend/gdbstub.zig), not listed.

  *Done.* `src/emu/contract.zig` (the lists, the checks, eight unit tests:
  every shipped frontend meets the contract; the problems text for an
  empty type names every required declaration; a wrong signature, a
  non-marker marker and takeRemap with codeEpochs are named; near misses
  caught, real names and strangers not; no shipped frontend has a near
  miss; every `@hasDecl` in engine, chain, tbcache, session, gdbstub and
  fuzz is listed; the hooks a frontend provides, by `providedBy(F)`).
  A negative compile test is practical in Zig 0.16 through the build
  system: `zig build test` runs `zig build-obj -fno-emit-bin
  src/contract_fail.zig` (a CPU missing `pc`, with `mode` returning u32),
  expects exit 1 and both lines in the error (`Run.expectStdErrMatch`).
  The fixture sits at the top of src/ for the reason plugin_abi_verify.zig
  does: its imports must stay inside its module's directory. The engine
  changes by one import and one line (and a pointer in its doc comment),
  session.zig by one line, emu.zig names the module. docs/frontends.md:
  the contract (each required declaration, each optional hook with what it
  enables and who has it), how the lifter, the IR and the backends fit,
  and an eight-step checklist for a new ISA (CPU and lifter, namespace and
  session entry, machine files, disassembler checked against a reference,
  the suite against QEMU through run_arch.py, the gate's checks, the tools,
  docs); linked from AGENTS.md's layout table and docs/ir.md.

  Merging with ST-3: if ST-3 renames or removes the scheduling hooks
  (rr_fork, rr_kick_one, smp_boot_ticks, smp_trace_by_arrival, takeYield,
  ...), the source-scan test fails on any new `@hasDecl` name until it is
  listed, and stale entries are harmless but should go with them (and
  docs/frontends.md's "Several cores" table).
- **ST-6. The gate in modules.** percommit.py's checks split by area
  (arch, linux, esp, io, tooling, fuzz) behind the same CLI, `--quick` and
  full tiers kept; each check's duration written to the output, and a
  summary of the slowest, so what slows the gate shows.

  *Done (one commit `M31 ST-6`).* tests/firmware/gate/ is a package of
  seven area modules -- `engine` (unit, gen-tables, the trace family,
  optcheck, fastmem, snapshots and readers, instr, replay, memwatch,
  gdbstub, formats, tracejoin, jit, a-fastmem, irqfz, hazard, run-c/-lua),
  `fuzz` (fuzz, fuzz-boot, fuzz-bugs), `tooling` (agent, mcp, agent_trial,
  library, hle, identify, triage, ghidra, analysis, fork, agent_bench,
  package, bdiff, python, python-harness), `io` (io's four jobs, cv2/cv3-bus,
  esp32-emac), `arch` (the disassemblers, the differential fuzzers,
  x86-kvm, the arch-* jobs), `linux` (the kernels, consoles, KVM, AArch32
  under arm64, snapboot, SeaBIOS) and `esp` (the ESP32/C3/S3 apps, kernels
  and ISA tests). Each holds its `CHECKS`, its share of the quick tier
  (`QUICK_TIER`) and of --quick's narrowing (`QUICK`), any check-specific
  verdict reading (`SUMMARY`: run.py's whitelist and pass floor,
  determinism, snapshot, unit), and its --list entries as its docstring.
  gate/__init__.py has `Check`, `C`, `TRACE`, `KERNEL` and the area order;
  percommit.py keeps the CLI, the pool, the reference traces and the
  report, and builds `percommit.CHECKS` (and `QUICK_TIER`, `QUICK`,
  `ARCHES`, `Check`, `C`) from the modules, so `import percommit;
  percommit.CHECKS` works as before. Nothing in percommit.py names a
  check any more: a new one goes into its area's module.

  The move was done by a script from the source text (each `C(...)` with
  the comments above it, verbatim), then checked against the old
  percommit.py loaded beside the new: the same 138 jobs with the same
  command, cpu, mem, est, script and group; the same QUICK_TIER and QUICK;
  the same verdicts from the summary functions on sample outputs; and the
  same 71 --list entries, word for word. What changes: the report is by
  area (engine, fuzz, tooling, io, arch, linux, esp; it was the historical
  order, areas interleaved), so --list prints each area's entries under a
  `-- area (gate/area.py)` heading; every line of a check that ran ends
  in `[Ns]` (the arch line its jobs' total, exit-2 skips too; it was only
  the ordinary lines); and the run ends, before its `N failed, M skipped`
  line, with `percommit: slowest of N jobs (wall Ws): ...`, the ten
  slowest jobs. jobs.txt is unchanged.

  Full gate (Debug against the ReleaseFast f6ff3f3 reference, -j 12 on a
  machine other agents were loading): 0 failed, 0 skipped, wall 1799 s;
  every check name and line as the gate before the split (run on the ST-4
  commit) but for the run counts below. The slowest ten jobs:

  | job | s |
  |---|---|
  | arch-a64 | 1130 |
  | instr-observe | 442 |
  | render | 398 |
  | fastmem | 355 |
  | irqfz | 354 |
  | snapfile | 348 |
  | arch-v7a | 327 |
  | arch-riscv64 | 323 |
  | instr-bench | 314 |
  | snapshot | 293 |

  arch-a64 is the pole by itself, nearly 3x the next: under load its QEMU
  oracle runs dominate, and the ST-4 gate's run of it hit the oracle's
  timeout (2136 s, then 965 s alone). Splitting it into jobs (as arch is
  by architecture) is the obvious next step; then the per-run sweeps
  (render, fastmem, snapfile, snapshot, reader: each re-runs the 123-run
  corpus) are the next ten minutes.

  Found on the way (not fixed, not ST-6's): the trace corpus is 122 runs
  in a fresh worktree's first gate and 123 after: `fuzz/parser-overflow`'s
  image (tests/firmware/fuzz/parser.elf) is built by the fuzz checks
  during the run, not by prebuild(), so the reference traces and the
  trace/snapshot/reader family see it only from the second gate on
  (fastmem 248 -> 250, the others 122 -> 123). prebuild() should make it.
  The ST-4 gate's three failures were the load: esp32-isa's t_smp at its
  line 723 (the CCOUNT read EX-4 recorded; 4/4 alone on the same build,
  and on 78a40e6's Debug build), a64-kvm-gicv3-linux's PL031 clock a
  second apart from QEMU's live run (PASS alone), arch-a64's oracle
  timeout (28/28 alone).
- **ST-7. The largest files split when next touched:** lua_plugin.zig
  (bindings, sandbox, scheduling), arm/a/gic.zig (distributor, CPU
  interface, virtual interface, ITS), a64/cpu.zig and riscv/cpu.zig
  (system registers and the MMU each in their own file). Not a commit of
  its own: a rule for the coders of SP-5 and RE-1.

Order: ST-1 and ST-2 together, gated alone (renames only, so the diff is
reviewable); then ST-3, ST-5, ST-4, ST-6 in parallel; ST-7 as it comes.

**Speed (SP-5), from SP-4's profiles.**
- A register allocator for a block's temps: the machine code is 20-37% of
  host time, on reads of the frame and the CPU state.
- Patched direct jumps between blocks as QEMU's, with the boundary checks
  folded into one deadline: removes chainStep's link read (35-45% of its
  samples, chainStep 10-14% of the total).
- Per-target link validity instead of the global `link_gen` (exits
  unlinked by it 2-4%, made stale by a remap 1-6%).
- A non-exact fast mode: each core on its own host thread, as QEMU's
  MTTCG, behind an option, exact the default. Fuzzing and rehosting do not
  need QEMU's schedule, and it is the only large gain for the two-core
  boots (1.5-2x their one-core time). The gate keeps running exact.
- Translations cached across runs (on disk, keyed by the code page's
  hash) for the translation-bound boots (the secure chain 5.5x, arm64-kvm
  4x) and fuzzing restarts.
Target unchanged: every Linux boot at 3x QEMU or better.
*(2026-12-06: link validity per target and patched jumps done, every
chaining boot 2-16% faster, armv7 2.66x; the register allocator, the disk
cache and the threads not done, the target not reached -- SP-5 results
below.)*

**Exactness (EX-6), M30's not-done.** armv8 two CPUs with `-seed` and
virt.lua's devices (the likely cause of the BPF JIT difference; moves its
ladybug-own fingerprints, with the cause written down); armv7's next
difference at 7.10G (a cpu1 Prefetch Abort turn); WFE on a single A64
core; the ESP32's APP_CPU fresh-turn rule, then kick-all again.

*EX-6 design (2026-12-06).* In the brief's order, each its own commit,
judged as EX-4 was: a suite test against QEMU for WFE; for the two-core
boots QEMU 11.1.1's turn list (M29's scratch build with its turn log,
`QEMU_TURNLOG`) against ladybug's printed the same way (a scratch patch to
session.zig, not in the tree), turn by turn, and the consoles against
QEMU's -icount ones; for the ESP32 the fork's turn list (EX-4's gdb
recording) and its console's timestamps.
1. *WFE on one A64 core.* QEMU 11's trans_WFE is DISAS_WFE whatever the
   core count, helper_wfe halts on one core as on several, SEV and SEVL
   reach their helpers: the A64 lifter hands WFE, SEV and SEVL to the
   `yield` helper on one core too (YIELD stays a turn's end of several),
   and the core's `wakeDeadline` counts the event stream's wake (as the A32
   core's). Not a schedule decision (ST-3): no schedule makes WFE a NOP.
   Checked by a64 t_wfe on one A53 against QEMU, UART and trace.
2. *armv8 two CPUs with -seed and virt.lua's devices*, as EX-4 did for
   armv7: armsr_armv8.py --smp 2 runs QEMU with `-seed 1`; the
   .qemu.dtb files are the tree in guest memory after QEMU's reset (the
   seeded rng-seed); the machines get virt.lua's pl061, virtio_mmio and gpex
   (the highmem ECAM, at 0x4010000000 on aarch64's virt); then the turn
   lists, and the fingerprints re-recorded with the cause.
3. *armv7's next difference at 7.10G*: the turn where cpu 1 starts at the
   Prefetch Abort vector on QEMU: where each takes that abort, its IFSR and
   IFAR, from QEMU's -d exec,cpu,int around it.
4. *The ESP32's fresh turn, then kick-all*: the APP_CPU's first turn
   against the fork's icount (gdb), then EX-4's kick-all patch again,
   judged by the console's last 10 differing timestamps.

*EX-6 results (2026-12-06).*
- *WFE on one A64 core* (316e991). As designed: WFE, SEV and SEVL reach
  the `yield` helper on one core too (YIELD still ends a turn only with
  several), `wakeDeadline` counts the event stream's wake. a64 t_wfe (one
  A53 on virt's GICv2): SEVL, SEV, two SEVs, SEVL twice, the exclusive
  monitor, the event stream, and a timer interrupt waking WFE though
  PSTATE.I masks it -- UART and trace QEMU's (3,009 instructions); the
  reference build parts at instruction 1,722 (WFE a NOP). Found writing it:
  on QEMU without -icount whether an event stream wake leaves the event
  register set is a race (arm_wfxt_timer_cb sets it only if the core has
  halted by then; the first form of the test hung QEMU one run in three),
  so the test clears it with SEVL; WFE before a known register. The
  secure chain's 20M-instruction QEMU fingerprint, a64-boot-stub's 250,000
  and the one-core armv8 console are unchanged. Not changed: AArch32 EL0
  under the A64 core already took WFE to the helper (the common lifter
  hands it on for ARMv7/v8 since M30), with the A64 helper's pc arithmetic
  (`pc - 4` of the *next* pc, where the A32 lifter passes the WFE's own):
  a trapped WFE at AArch32 EL0 (SCTLR_EL1.nTWE clear; Linux sets it)
  would report the instruction before -- not reached by any boot, left.
- *armv8 two CPUs, -seed and virt.lua's devices* (b84e33e). QEMU's -seed 1
  tree is the one in guest memory after its reset (pmemsave at 0x48000000:
  only the 32 rng-seed bytes differ from the dumpdtb bytes M30 recorded);
  pl061, virtio_mmio and gpex from virt.lua, the ECAM at aarch64 virt's
  high 0x4010000000 (256 buses). **The BPF JIT difference was the seed**:
  with it alone the turn lists went past 18.8M to 25.4M, where the kernel
  reads the PL061's peripheral ID (0x61 on QEMU); with the devices to
  379.8M. Then, each found by QEMU's turn log interleaved with its
  `-d exec,nochain,cpu,int` (scratch qtrig.py: the monitor's `log` turned
  on at a turn) against ladybug's trace from a snapshot (scratch
  qcmp64.py):
  1. *379.8M: an idle top kicks every core* (c43c29c). QEMU 11's rr loop
     calls qemu_notify_event when all_cpu_threads_idle(); its bottom half
     (icount_notify_exit) kicks every core and notifies the clock, so the
     next round breaks at its first core and the one after at every core
     that has not run since (`break 1`, then a fresh round: cpu 1's
     budget 3,125,000, ladybug's 312,500). A schedule decision,
     `idleTopKicksAll` (QEMU 11's rr, with and without -icount; not the
     fork's). To 2.91G.
  2. *2.91G: a page-crossing access's fault address* (b37db67). The
     kernel's copy_to_user (`sttr x10, [x6, #8]` at ...6fff) faulted on
     the next user page: QEMU's FAR_EL1 0xffff87287000 (mmu_lookup fills
     the second page at its start), ladybug's the access's 0xffff87286fff.
     The engine now names the second page when the address space's record
     does. Generic: every frontend's fault address register (DFAR, stval,
     BadVAddr, CR2) gets it. To 5.14G.
  3. *5.14G: the lookup's fetch fault* (item 3's fix, below): QEMU's turn
     starts at the EL0 synchronous vector, ladybug's at the user pc.
  Now: GICv2 the same for **856,000 turns, 8.34G instructions** (where
  ladybug's run stopped on its 50-minute limit -- past the boot the guest
  idles, which ladybug runs far slower than QEMU; QEMU's log goes to
  11.4G), two budgets not binding that differ (below); GICv3 the same for
  **391,710 turns, 6.00G** (the end of that run).
  Consoles to the first input: **160 of 160 lines, 157 of 157 timestamps**
  QEMU's (GICv2; EX-4: 67 of 155) and **175 of 175, 172 of 172** (GICv3;
  86 of 170); armsr_armv8.py gains armsr_armv7.py's --compare/--agree.
  Not a gate check yet: a32-smp-console and rv32-smp-console run the
  gate's reference build (`{ref}`), which judges the code under test only
  when the reference is a ReleaseFast build of it; against an older
  reference an a64-smp-console check would fail on the new machine files
  alone. (Those {ref} checks were run by hand with this item's ReleaseFast
  build: a32-smp-console 133 of 133 lines, rv32-smp-console identical,
  a64-aa32-linux, both a64-kvm boots, esp32-hello and esp32-kernel as
  before.)
  Re-recorded: armsr-armv8-smp2 and armsr-armv8-gicv3-smp2.kernel.sha1,
  10 of 20 chunks each from chunk 0 -- the tree's seeded rng-seed (the
  reference build of aea4471 with the new machine files gives the same 20
  hashes: no code change of this item reaches the first 20M); the
  .qemu.console files (QEMU with -seed 1; two runs agree to the first
  input) and the .ladybug.console records.
  *The budgets that differ*, at turns 358,208 (4.82G) and 830,408: QEMU's
  round after an idle stretch has a budget of 2,812,500, ladybug's
  3,125,000; both run what they ran (2,374, 1,669), and the lists go on
  alike. QEMU's main loop warped
  the clock and ran the timer (icount_start_warp_timer, in host time)
  before its vCPU thread reached the top, so the top did not find every
  core idle and the kick timer was not restarted (its deadline 90 ms on);
  elsewhere the vCPU thread wins and the timer restarts (100 ms, as
  ladybug). A host race, not reproducible turn for turn; the scratch
  comparer counts a difference of budget where neither binds as soft.
- *armv7's difference at 7.10G* (item 3). The QEMU log of that turn: the
  block before the turn's end (budget spent) branched to a user page not
  yet mapped; QEMU took the Prefetch Abort *in that turn* -- the TB's exit
  is lookup_and_goto_ptr, whose helper_lookup_tb_ptr translates the next
  pc for a fetch with a fault (get_page_addr_code: probe_access_internal,
  nonfault false) -- so its next turn starts at the vector. ladybug took
  the abort at the next turn's start, after the interrupts were looked
  at: here a timer IRQ, which QEMU took at the vector with the abort's
  PSTATE.I set and ladybug at the user pc, so the paths parted (18,601
  instructions against 18,568). Now the engine does QEMU's lookup: after
  a block that left by `lookup_and_goto_ptr`, or by a direct exit to a
  page other than the block's (QEMU's translator_use_goto_tb refuses those
  goto_tb), the next pc is translated for a fetch, and a fault there is
  taken before the interrupts, a kick or the budget end the turn
  (`probeLookup`). For the frontends with the marker `lookup_probes_fetch`
  (arm-a, arm-a64: checked against QEMU's turn lists); the others keep
  taking it at the next block (left for whoever checks them). Unit test
  in engine.zig (the Toy arch has the marker). armv7: the turn lists the
  same for **3,025,077 turns, 19.40G instructions** (EX-4: 325,893 turns,
  7.10G); armv8 past its 5.14G. Where armv7's part at 19.40G is the host
  race above, this time binding: both cores idle, QEMU's cpu 1 gets a
  fresh round's 2,812,500 (its main loop won the warp: no idle top, the
  kick timer not restarted) and runs 1,473 instructions; ladybug's top
  finds every core idle and cpu 1's turn is the rest of the round, where
  it runs none. Not reproducible without QEMU's host timing; not followed.
- *gdbstub_check's raw Ctrl-C run* (9d4960f): it ran a64 t_hello free and
  relied on its end -- rt.c's finish, a WFE loop -- to spin; with WFE
  halting one core the run stops by itself (T05 where Ctrl-C's T02 was
  wanted). The check now runs a `b .` of its own (M, then P of pc): the
  same protocol, both builds pass.
- *Not done: the ESP32's fresh turn, and kick-all* (item 4). EX-4's patch
  (the S3's kick-all and the fork's four more kicks: the eFuse command's
  and the cache's flash reads through the block layer's bottom half, the
  cache windows' memory_region_set_enabled starting enabled, the UARTs'
  accept_input) applies to this tree as it was; with `"schedule":
  "esp-fork"` on esp32.json it is the kick-all run (scratch
  ex6/esp_kickall.patch). Found:
  1. *The fresh turn.* Under gdb (scratch espgdb.py: each turn's end pc and
     icount state) the fork's APP_CPU first turn (39,531,493) runs its whole
     budget, 5,234,253, and ends at 0x400076e2: the `l32i.n a2, a3, 0` at
     0x400076e0 (a DPORT read in the ROM's wait for the PRO_CPU) ran in it --
     where ladybug's rule runs one less and, that next instruction being
     I/O, adds no time. But adding it (the rule without the I/O exception)
     breaks the esp32-kernel fingerprint at chunk 44 (the fork's *traced*
     run, the 55M reference, agrees with the exception). And the APP_CPU's
     reset by the PRO_CPU at 44,765,746 (DPORT, qemu_system_reset_request)
     gives the APP_CPU two more instructions in the traced run (ladybug's
     `reset_cut`, M23) and none in the gdb run (pause_all_vcpus first):
     both are the fork's vCPU thread racing its main loop, and differ
     between a plain, a traced and a gdb run. The rule is left as it is.
  2. *Kick-all's console.* With the patch the ten timestamps that differ
     today (each boot's spi_flash and main_task lines, 46-50 and 111-115)
     are the fork's -- with or without the fresh turn's time -- but the
     second boot's first 17 lines (94-110, cpu_start to heap_init) come 4
     ms early (453 against the fork's 457): 17 lines unlike the fork's
     against 10 today, so the ESP32 stays on `esp-fork-kick-one`, as EX-4
     found. Neither keeping the clock at the SW reset nor keeping rr's
     kick timer across it changes the 17. What the fork's second boot has
     that ladybug's has not: its post-reset rounds' budgets are 2,173,476,
     halving (a deadline 34.8 ms on), ladybug's 6,249,988 (the kick timer's
     100 ms); the fork's timer list at the reset (gdb, main_loop_tlg) holds
     both cores' CCOMPARE timers (+0 and +4.8 ms) and rr's kick at +65.2 ms,
     none 34.8 ms on -- which is the length of the warp just before the
     reset, so the next thing to read is icount_percpu_budget's deadline at
     that top (QEMU_TIMER_ATTR filters, the warp's accounting order). gdb's
     timer walk at the reset's own turn stopped the run (a call into the
     fork mid-reset); the next attempt should break after it.
- *Gate* (2026-12-06, Debug against the ReleaseFast reference of bb82e9b
  -- aea4471's behaviour --, a fresh worktree with AGENTS.md's
  prerequisites): **0 failed, 0 skipped**. arch all (a64 29/29 with
  t_wfe), trace 123 of 123, snapboot 8 identical, unit and python pass,
  every kernel fingerprint agrees -- the QEMU-recorded ones (Malta, RV32,
  RV64, gc, H, x86, Xtensa, the secure chain, the ESP32/S3/C3) unchanged
  by the fault address and the lookup's fetch fault, the two armv8
  two-CPU ones as re-recorded (b84e33e). The first run had one failure,
  gdbstub's raw Ctrl-C (above). Re-recorded, each for the cause written
  above: armsr-armv8-smp2 and armsr-armv8-gicv3-smp2 .kernel.sha1,
  .qemu.console and .ladybug.console; new: a64 t_wfe.uart (QEMU's).
  Not re-recorded and unchanged: armsr-armv7-smp2.kernel.sha1 and every
  other fingerprint.
- *Scratch.* QEMU 11's turn lists with -seed 1 (armv8 GICv2 to 11.4G,
  GICv3 to 27.4G) are ex6/q2.turns.gz and g1.turns.gz; armv7's remains
  ex5/qs1.turns; the fork's ESP32 turns to 230M ex6/f3; the tools
  (qtrig.py: QEMU's log turned on at a turn through the monitor;
  qcmp64.py: QEMU's TB entries against a ladybug trace; tcmp4.py --soft;
  espgdb.py) beside them.


*SP-5 design (2026-12-06).* SP-3's and SP-4's method: ReleaseFast builds
compared only interleaved in one `bench.py --boots --ladybug A B` session,
every commit against its parent; profiles by LADYBUG_HOSTPROF; before each
commit is kept, `--state-hash` at 300M instructions on all 19 Linux boots
the same as ca4ed74's (the gate's reference build); the gate against that
build. Measured first (a scratch counter per `chainStep` answer, 0.5-1G
instructions of armv7, armv8, armv8-smp2, malta-be, rv64, rv64-smp2, x86
and the secure chain):
- *Why a direct exit does not chain.* Not yet linked 0.6-3%; unlinked by
  `link_gen` (any block freed or reoptimised cuts every link) 0.1-3.8%,
  armv7 the most; the target's epochs moved since it was linked 0-31% --
  the secure chain's 52M of 168M (its 735k remaps per 1G), malta 8% --
  and of those 78-91% are targets on the source's own pages, which a
  remap cannot have changed while the source is current.
- *Cross-page direct links* (the target's pages not all among the
  source's): 4-19% of the direct chains.
- *The pc and the mode at a direct exit.* The pc never differed from the
  link's (the IR's contract: `goto_tb`'s pc is a constant of the exit).
  The mode differed on x86 alone (1.5M times), never where the boundary
  was otherwise quiet: the interrupt shadow (STI, MOV SS) is in x86's mode
  and makes the boundary not quiet; but x86's mode also holds the flat
  segments bit, which an inline segment load can change by data, so x86
  keeps the full check (below).

So, in order, each its own commit, timed against its parent:
1. *Per-target link validity.* Every link into a block (its predecessors'
   direct exits, the jump cache's) is on that block's list (QEMU's
   jmp_list, an intrusive doubly linked list through the `Link`s), and
   freeing the block or dropping its optimised form cuts those and its own
   exits' links; `link_gen` goes (a `free_gen` stays for the loop's test of
   whether the block it just left still exists).
2. *Patched direct jumps, one deadline.* The code cache mapped twice from
   a memfd -- read-execute where it runs, read-write where it is written
   -- so a jump can be patched without an mprotect (the writes of a
   compile need none either; W^X holds per mapping). A machine-code
   `goto_tb n` whose slot appears once in its block ends in a patch site:
   `r15 + I <= Env.chain_until` (I the target's instruction count), `rbp
   >= I` (the budget), the engine's epochs masked equal to the target's
   when linked, then the clock noted (the engine's clock and the arch's
   `last_retired`, as `chainStep` and `quietBoundary` do), the chain
   counted, and `jmp` into the target -- or, unpatched, on to the call of
   `chainStep` as before. The block's own entry stores what `chainStep`
   stored for it (`Run.block`, `code`, `cur`, `in_insn`, the block that
   runs). `Env.chain_until` is the one deadline: `chainStep`, when it
   chains, sets it to the earliest of the budget-free deadlines it
   checked -- the device timer, with exact time the core's `nextDue`, and
   the arch's new `quietUntil` (the clock at which `quietBoundary` could
   first answer otherwise without anything being called: the timer
   outputs' rises on ARM, `timer_due` on MIPS and RISC-V, the LAPIC and
   PIT deadlines on x86) -- less the sleep offset; every call out of the
   machine code zeroes it (a helper, a TLB miss, a device may change any
   flag `quietBoundary` reads), as do `requestStop` and the start of a
   run. A target on the source's own pages is patched with no epoch test
   (the source is current, so its pages map as they did); one elsewhere
   with its halves' epochs. Patched only on arches that say a direct
   exit's mode is fixed by its block (`direct_exit_mode_fixed`: arm-a,
   arm-a64, MIPS, RISC-V); x86 keeps `chainStep`'s check.
3. *A register allocator for a block's temps*, 4. *translations cached on
   disk*, 5. *one host thread per core*: designed after 1 and 2 measure,
   below.

*SP-5 results (2026-12-06).* Items 1 and 2 done; 3, 4 and 5 not (below).
Each commit timed interleaved against its parent (its message has the
numbers) and kept only with `--state-hash` the same as ca4ed74's at 300M
instructions on all 19 Linux boots (2G on ten for the second).
- *Per-target link validity* (7095559). As designed. Alone it measured
  within the noise on eight boots (armv7 16.32 -> 16.28 s, secure 4.59 ->
  4.59): the links it keeps were a few percent of the exits, and the
  boundary they save is chainStep's own. It is what patched jumps need.
- *Patched direct jumps, one deadline* (16e9fb3, and 0ea0da0: the cache's
  reset through std.os.linux.madvise, which the package check's macOS
  cross build wanted). As designed, with one finding: the deadline is in
  retired instructions, the clock the retired count plus the sleep
  offset, which a fault not counted under exact time takes below zero
  (`retireFault` wraps it); computed as a plain difference it came out 0
  on rv64 and Malta and hardly a jump was taken (rv64 0.3M of 22M chained
  block runs); saturated both ways, 18.4M of 22M, Malta 23.7M of 30M,
  armv8 33.4M of 46M to 300M instructions. Every call out of the machine
  code zeroes the deadline (16e9fb3's message says "every side-effecting
  call": restricting it to `Inst.hasSideEffects` was measured afterwards,
  with chaining-free arches' blocks left without the entry stores, and
  gave nothing measurable -- armv8 8.56/9.40 s, Malta 13.76/12.76 --, so
  it is not in the tree). The code grows ~20% (a site is 119 bytes, an
  entry's stores ~50), a JIT cache reset or two more per boot.

The table: `bench.py --boots --runs 3`, ca4ed74 (*before*, the gate's
reference build) and 0ea0da0 (*after*) interleaved with QEMU in one
session, seconds to the end point, medians.

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.34 | 16.58 | 3.10x | 14.21 | 2.66x |
| armv7-smp2 (QEMU -icount) | 10.54 | 39.75 | 3.77x | 33.42 | 3.17x |
| armv8 | 6.38 | 8.74 | 1.37x | 8.04 | 1.26x |
| armv8-smp2 | 4.30 | 11.40 | 2.65x | 10.67 | 2.48x |
| armv8-gicv3 | 6.44 | 8.87 | 1.38x | 8.46 | 1.31x |
| armv8-gicv3-smp2 | 4.33 | 11.86 | 2.74x | 10.79 | 2.49x |
| arm64-compat (login) | 0.75 | 3.29 | 4.39x | 3.09 | 4.12x |
| arm64-kvm (host login) | 0.81 | 3.77 | 4.65x | 3.48 | 4.30x |
| arm64-kvm (nested guest's first line) | 1.46 | 5.94 | 4.07x | 5.89 | 4.03x |
| malta-be (press Enter) | 3.69 | 12.61 | 3.42x | 12.14 | 3.29x |
| malta-le | 4.18 | 14.47 | 3.46x | 14.34 | 3.43x |
| rv32 (login) | 1.79 | 6.28 | 3.51x | 5.76 | 3.22x |
| rv32-smp2 | 2.16 | 8.39 | 3.88x | 7.18 | 3.32x |
| rv64 | 1.23 | 5.63 | 4.58x | 5.22 | 4.24x |
| rv64-smp2 | 1.69 | 7.59 | 4.49x | 7.50 | 4.44x |
| rv64gc | 1.36 | 6.12 | 4.50x | 5.68 | 4.18x |
| rv64h (host to lkvm) | 2.03 | 8.38 | 4.13x | 7.18 | 3.54x |
| rv64h (nested guest's end) | 5.00 | 18.90 | 3.78x | 17.23 | 3.45x |
| rv64h (login) | 5.05 | 19.27 | 3.82x | 17.57 | 3.48x |
| x86 microvm (login) | 1.57 | 5.33 | 3.39x | 5.13 | 3.27x |
| xtensa lx60 (login) | 3.83 | 7.39 | 1.93x | 8.00 | 2.09x |
| secure chain (login) | 0.87 | 4.43 | 5.09x | 4.33 | 4.98x |
| esp32 (second reset) | 9.89 | 8.89 | 0.90x | 8.54 | 0.86x |
| esp32c3 | 0.27 | 0.54 | 2.00x | 0.54 | 2.00x |
| esp32s3 | 4.09 | 3.05 | 0.75x | 2.92 | 0.71x |

Xtensa does not chain (no `quietBoundary`), so nothing of this reaches
it; its 7.39/8.00 here (runs 7.4 7.3 7.7 / 7.6 8.0 8.4) was 7.48/7.51 in
a session of its own afterwards: the host's noise.

The gate (Debug build of 16e9fb3 against ca4ed74's ReleaseFast build as
the reference, the worktree with AGENTS.md's prerequisites): 1 failed, 0
skipped -- package, the aarch64-macos cross build (0ea0da0); with it,
package and every check that runs `{ref}` again with 0ea0da0's
ReleaseFast build as the reference (a32-smp-console, rv32-smp-console,
riscv64h-kvm, a64-aa32-linux, both a64-kvm boots, esp32-emac, the
ESP32/S3/C3 consoles and kernels): 0 failed, 0 skipped. In the full run
trace, trace-opt1 and trace-defer 122 identical of 122, snapshot 122
restore exactly, fastmem 248, tracejoin 123, jit 246 identical,
snapboot 8, fuzz 17/17, fuzz-bugs 16/16, fuzz-boot 3/3, every kernel
fingerprint agreeing, python 136 passed, arch all, unit. No fingerprint
or fuzz number moved.

*Measured and dropped:*
- *Skipping the re-patch of a link already patched into the same
  target* (the loop relinks a direct exit at every dispatch through it;
  the secure chain re-patches 8.9M times per 300M instructions): the
  skip did not fire -- those relinks are of cross-page links whose
  epochs moved (codeEpochs changes on every kernel entry and exit), which
  need the new `seen`.
- *Keeping loaded state in the machine code's register copies*
  (`Vals.ld` putting what it loaded, not only what was stored): armv8
  7.95/8.40 against 7.90/7.76 s, Malta 4.83/5.39 against 5.56/5.30 to
  400M -- no gain measurable.

*Not done -- the 3x target, and items 3-5.* At or under 3x now: armv7
(2.66x), the four armv8 boots (1.3-2.5x), xtensa and the ESP boards;
3.2-3.5x: armv7-smp2, Malta, rv32, rv32-smp2, rv64h, x86; 4.0-4.4x:
arm64-compat, arm64-kvm, rv64, rv64-smp2, rv64gc; the secure chain 5x.
Profiles after 16e9fb3 (600M instructions): the machine code 24% of
rv64's samples, 38% of Malta's, 15% of the secure chain's; the loop
9-14%, lookup 4-7%, chainStep 4-6% (the computed exits and each run's
first boundary), RISC-V's page walk (mapVa) 10%, the secure chain's Lua
device models ~12%.
- *3. A register allocator for a block's temps.* It has to keep a temp
  in a register across the ops that use it and store it only where
  something reads the frame: an op's step (every call: the steps read
  their operands through `Op`'s pointers), an exit epilogue (which runs
  after the successor, on the block's temps), a stop's deferred writes.
  So it needs per temp its last use and whether a step, an epilogue or a
  stop mask reads it, over the six caller-saved registers the inline
  forms do not take as scratch. The read-caching experiment above says
  the gain is not in reloading globals; what is left is the frame temps'
  stores and reloads between the inline ALU ops. Not started.
- *4. Translations cached on disk.* A block's machine code holds absolute
  addresses (the state and frame bases, each op's `Op`, the steps), so
  what can be kept across runs is the lifted IR, keyed by the code bytes'
  hash, the mode and the frontend's version; verifying, optimising, the
  compact form and the JIT run again. How much of the secure chain's and
  arm64-kvm's translation time is the lift alone was not measured. Not
  started.
- *5. One host thread per core (non-exact).* Needs everything the cores
  share -- the address space's code-page tracking and `peer_written`,
  the devices and the plugin host (Lua is single-threaded), the
  interrupt controllers, the exclusive monitor (as a host cmpxchg), the
  scheduler's kicks -- made thread-safe or owned by one thread. Not
  started.

*SP-5 merge gate (68f1e9a, gate 67, Debug against a ReleaseFast build of
ca4ed74).* 1 failed, 0 skipped: snapshot's netduinoplus2 t_it, whose
restored run came back empty (no state, no lines) under the full gate's
load. The check alone, then twice more side by side, gave 123 of 123
restoring exactly. Read as a run timing out under load, not as a
patched-jump fault; if it recurs, run that restore alone in a loop.

**Reach (RE-1..3).**
- **RE-1. ladybug in CI.** A GitHub Action (and the release Docker image)
  that runs a firmware's checks and `ladybug diff` / `bdiff` on a pull
  request and posts the result.

  *Design.* An Action for users' firmware repositories, not CI for this
  one (this repository's `.github/` is not touched). The logic is
  Python in the package, `python/ladybug/ci.py`, started as `ladybug ci`
  (pylaunch, as `diff`/`bdiff`), so the same command runs on a laptop, in
  a runner, from a release tarball or wheel, and in the Docker image
  (whose entry point is `ladybug`). The Action is a composite
  (`tools/action/action.yml`, used as `OWNER/ladybug/tools/action@REF`):
  it gets a ladybug (an input path, a release's tarball/wheel through
  setup.sh, `docker` to run inside an image, else `zig build` of the
  Action's own checkout) and calls `ladybug ci` with its inputs.
  - The checks file (`ladybug-ci.json`, `ladybug.ci-config/1`): no
    format existed -- agent-trial and the rehost skill leave a machine
    file, models and "the command that shows it working", i.e. an `emu`
    line with `--end-output`/`--console-in` and an expected console. The
    minimum that holds that: `machine`, `image`, `build` (a shell
    command), and `checks`, each an `emu` run (`console_in`, `max_insns`,
    `end_output`, `crash_output`, `emu_args`; passes on its exit code
    (default 0) and `expect_console` (a file, exact), `contains`,
    `not_contains`) or a `diff` (`ref`, as `ladybug diff --ref`; passes
    when it does not diverge); `bdiff` settings for the PR's base
    (`console_in`, `input`, `max_insns`, `fail`).
  - The PR's base: `--base IMAGE` (built by the user's steps), or
    `--base-ref REF` -- ci.py adds a git worktree at REF, runs `build`
    there and takes the config's `image` from it. bdiff runs base against
    head; the checks run on head, and with `--base-checks` on the base too,
    so a check that newly fails is marked a regression.
  - Results: `result.json` (`ladybug.ci/1`: each check's verdict, its
    command and the JSON it gave; the bdiff object), `summary.md`,
    appended to `$GITHUB_STEP_SUMMARY` when set, and a PR comment through
    the REST API (urllib, `GITHUB_TOKEN`; no `gh`), one per PR, found by a
    marker and edited on the next push. `--dry-run` writes the request to
    `comment.json` instead of sending it. Exit 0 all passed, 1 a check
    failed (or bdiff diverged with `fail`), 2 a bad config or command
    line, 3 a build or a tool could not run.
  - Gate: `ci` (tooling): the bdiff app built twice by a throwaway git
    repository's `build` (v1 the base commit, v2 the head), `ladybug ci
    --base-ref` with a passing check, a check v2 breaks and a QEMU diff;
    the summary and JSON checked, and the comment posted to a local HTTP
    server standing in for api.github.com (created, then edited).

  *Done.* `ladybug ci` (python/ladybug/ci.py; `ci` in cli.zig, main.zig,
  pylaunch), `tools/action/action.yml`, docs/ci.md (linked from AGENTS.md
  and packaging.md), `ladybug.ci/1` in docs/json.md, python/tests/test_ci.py
  (14 tests: the checks file and its errors, verdicts, the Markdown, the comment cap), and
  the gate's `ci` check (13 checks, ~75 s on Debug):
  - The bdiff app, base v1 against head v2 by `--base-ref HEAD~1`: exit 1,
    2 of 4 checks passed; `set-ctrl` and `trace-v1` marked regressions
    (both pass on the base); `qemu-riscv` the same as QEMU for 557
    instructions; bdiff's three divergences, the second "in `cmd_set`,
    base goes to `pwm_write`, this build to `log_reject`", the CTRL write
    only the base makes, the output diff. The comment created on the
    stand-in API and edited by the second run, which goes through
    action.yml's own `run:` scripts (read out of the file by indentation:
    no YAML library) with `fail-on-check: false` (step exit 0).
  - By hand, AG-7's STM32G474 HAL application against a modified build
    (its `tick %lu` patched to `tock %lu`), committed in a throwaway
    repository with the agents' machine file and model, `ladybug ci
    --build --base-ref HEAD~1 --base-checks`: the `boot` check
    (expected.txt to `tick 2`) a regression at console byte 97, `banner`
    passing, bdiff over 200,000 instructions: the same control flow, the
    one UART data-register write that differs (0x69 against 0x6f in
    HAL_UART_Transmit), the output diff `-tick 0 / +tock 0`; 87 s on
    Debug (the failed boot runs its 400M budget, never seeing `tick 2`).
  - The Docker image: `safe.directory '*'` (a mounted checkout belongs to
    the runner's user) and a build.sh smoke check (`ladybug ci` on a
    checks file holding the QEMU diff of t_hello; run here outside the
    image with the paths substituted -- the image itself was not rebuilt).
  Gate (Debug against r63's ReleaseFast reference, 139 jobs, wall 50
  min): 0 skipped, 1 failed -- snapboot's armv8 case, `[uart.lua] time
  limit exceeded` (the Lua plugin's wall-clock limit, under the load of
  three gates at once; nothing here touches the engine or plugins), 8 of 8
  identical rerun alone. `ci` took 318 s under that load (75 s alone).
  Decisions: the device rows in the summary are grouped by register (a
  console's bytes are one row); a bdiff divergence does not fail the run
  unless `bdiff.fail` (a pull request is meant to change behaviour); the
  config and machine file are the head's for the base too; tools run in
  the checks file's directory, so relative paths in `emu_args` mean what
  they say there.
  Not done: the Action has not run on GitHub (no `act` here): its `run:`
  scripts are exercised by the gate, its `uses:` wiring (inputs'
  defaults from `github.event`, outputs) only by reading. The QEMU
  Cortex-M diff (`qemu-m:lm3s6965evb`) of the bdiff app hung past 100 s
  for 5000 instructions (the app polls the UART for input QEMU never
  gives; not investigated), so the gate's QEMU check is the RISC-V
  suite's t_hello. A comment is cut at 65,000 characters (GitHub's
  limit is 65,536); the step summary and summary.md keep it whole.
- **RE-2. Models from recordings.** IO-4 records a board's MMIO; turn a
  recording into a draft Lua model (register map, read values, the
  interrupt it raises), checked by replaying the recording.
- **RE-3. A wider agent benchmark.** tests/agent-bench/ covers STM32G4 and
  FE310: add other SoC families and an RTOS (Zephyr, FreeRTOS) to find
  where agents still stall. *(Done 2026-12-07: Zephyr on the nRF52840,
  FreeRTOS on the RP2040, two rounds of agents, RE-3 results below.)*

**RE-2 design (2026-12-06).** A recording is the device's behaviour
observed once; the draft says it as rules a person can read and edit,
and falls back to replaying the recording only for the bits no rule
explains. What exists and is reused: IO-4's `ladybug.hw-trace/1` and its
loader and importers (python/ladybug/hwtrace.py), `emu --mmio-log` (the
recorder), replay.lua's per-register queues (the fallback's semantics,
unchanged), `diff --ref hw:` (the check), the machine file's names
(`machine_names`) and the peripheral report (M27 AG-2, `mmio_report`:
M10f's IR inference of the bits a poll tests, the stuck polls) read back
from the check's run. New:

- *Interrupts in recordings.* hw-trace/1 gains an exception record,
  `{"exc": N, "event": "enter"|"return", "t": T, "pc": P}` (N in the
  architecture's numbering, as the trace's events). `emu --mmio-log`
  writes one per exception entry and return (the session's event sink,
  chained to any sink already there: a binary trace keeps its events);
  `hwtrace import --from itm` reads the DWT's exception trace packets
  (discriminator 1: enter, exit, return), the one recorder of real
  hardware that sees them. `hwtrace.load` leaves them out unless asked
  (`exc=True`), so diff, info and replay.lua see what they saw before.
- *The inference* (python/ladybug/modelgen.py), per device window (the
  machine file's peripheral covering the records, else the 1 KiB windows
  touched, adjacent ones merged), per register (exact offset, as
  replay.lua), over the window's accesses in order. Each read's bits are
  split four ways, in this order:
  1. *echo* bits: after a write to the register, the read gives the
     written bit back, every time (`rw`; bits that varied before the
     first write are not echo). A register never read is `wo` (storage).
  2. *fixed* bits: the same value in every read (`const` when that is
     all of them).
  3. a *counter*: three or more reads, increasing (modulo the width), the
     value linear in the recording's clock to within one tick -- the
     period becomes `dev:counter`'s (`(icount - base) // period`); with no
     clock, a constant step per read.
  4. *event rules* for each bit left: the device events are every access
     to the window except reads of the register itself (a write to it is
     one); each read is a sample (the last event, the reads of this
     register since it, the bit). A bit is explained when, for every event
     that a read of it follows, its samples fit "v0 for K reads, then v1"
     (K = 0: v1 at once) -- BUSY then READY after a start, RXNE cleared by
     reading the data register and set again two status reads later; an
     event whose samples do not fit is split by the value written (CR2
     with START and RD_WRN apart from CR2 with START alone). Bits with
     the same rules are one mask.
  5. what is left is *replayed*: those bits from the register's recorded
     reads in order, then the last (replay.lua's rule) -- a data register
     or FIFO (`seq`), or a status bit no rule fits.
  A register written only, with byte values mostly printable, is a
  console (`dev:console_write`).
- *The interrupt*: an exception whose handler (enter to return) touches
  the window is the device's. Its trigger is the window's last access
  before each entry: one event (or one per written value) for every entry
  gives "raise D instructions after it" (D the smallest delay seen);
  entries at a steady interval give a periodic raise from the first; else
  the recorded instants. The line is lowered at the access the handler
  begins with (any access when the handlers do not agree). On the M
  profile the machine file's `irq` is N - 16; elsewhere the number is in
  the JSON for the user to wire (a PLIC or an interrupt matrix is between).
- *The draft* is one self-contained Lua file in plugins/lib/'s shape
  (`return { name =, models = { <name> = ... } }`): a register table, one
  commented entry per register saying its kind and rule in words, and a
  fixed runtime under it (~120 lines) that applies the table, so editing
  the draft is editing data. `--library DIR` also writes or updates
  DIR/manifest.json (the model's entry: svd name, instance base, irq,
  covers = the kinds, leaves_out = the replayed bits) so `scaffold
  --library DIR` wires it in.
- *The check.* modelgen.py carries a simulator of the runtime; replaying
  the recording through it gives each register's agreement (100% by
  construction except counters -- a test of the inference, not of the
  device). The real check is the firmware: `--check IMAGE` (with `-M`)
  writes the machine with the draft in place of the window's peripheral,
  runs `diff --ref hw:REC` on it with an `--mmio-report`, and reports the
  first divergence and the draft's stuck polls (which bit of which
  register a poll still waits for: what to edit). The gate check also
  replays the draft run's own `--mmio-log` through the simulator: every
  value the Lua answered must be the simulator's (the Lua runtime and the
  Python agree).
- *Commands*: `ladybug model --from-log REC [-o draft.lua] [-M machine]
  [--window LO+LEN] [--name N] [--machine-out M2] [--library DIR]
  [--check IMAGE] [--json]` (python, through pylaunch as diff/hwtrace),
  `ladybug.model-draft/1` (docs/json.md); MCP `model_from_log` (draft,
  optionally load it into the session's machine); docs/hw-trace.md's
  "A model from a recording"; a rehost-skill line.
- *Measure*: per recording (IO-4's I2C1/SPI1/LPUART1 of the G474 bus
  application, and recordings made here with `--mmio-log` of library
  models on the PLAN's rehosting targets: RCC/USART of the G474 trial,
  PRCI/UART of the FE310, CLOCK/UART of MicroPython on the nRF51), three
  arms -- the hand-written model, replay.lua, the draft -- each run alone
  in place of that device: instructions to the hand-written run's console
  (or its end marker), and `diff --ref hw:` against the recording (events
  matched, the first divergence). Gate: `model-draft` in gate/io.py
  (model_check.py), exit 2 without the images.

**RE-2 results (2026-12-06).** Done as designed, with three changes the
measurements forced:

- *Replay keyed by events, not by order.* A register's unexplained bits
  were first one sequence in recorded order (replay.lua's rule). Keyed
  instead by the events that change them -- the last event before a read
  that differs from the read before it; a read of a register the firmware
  polls (read twice in a row anywhere) is never such an event -- each
  occurrence starting a trajectory (run-length coded, the last value held,
  identical consecutive trajectories packed as `{occurrences, {...}}`):
  the I2C RXDR's bytes follow each CR2 write, not the ISR polls between
  them, and a status register polled more or less than in the recording
  stays in step with the writes.
- *An exception is the device's whose register its handler reads first*
  (`irq_owners`, over the whole recording). MicroPython's TIMER0 handler
  drives the display's GPIO, and the GPIO draft raised TIMER0's
  interrupt as well: the whole-board draft parted at event 924.
- *Interrupt delays per occurrence.* The trigger is the window's last
  access before the entry, polled reads skipped. One delay after every
  occurrence of every trigger is a rule (`{n, d}`); else entries at a
  steady interval are periodic; else the delays are replayed per
  occurrence of the trigger (-1: that occurrence raised nothing). A
  compare timer's delay depends on the value written (nRF TIMER CC): with
  the smallest delay as the rule TIMER0 fired early and the whole-board
  draft parted; per occurrence it runs MicroPython's 3M instructions with
  all 105,491 accesses as recorded.

Also: a console register is one whose writes are mostly text and are not
read back (`console`: `dev:console_write`), read or not -- the FE310's
txdata is read for its FULL bit; the M profile's private peripheral bus
and a machine's CLINT are not drafted.

The measure (model_check.py --table, Debug build): each device run alone
in place of its hand-written model; instructions to the hand run's end
marker (`end`) or the budget, console bytes in common with the hand run,
and the device's accesses aligned with the recording (`hwtrace.compare`,
as `diff --ref hw:`):

| Target, device | hand | replay.lua | draft (registers by kind; interrupt) |
|---|---|---|---|
| G474 bus app (IO-4), I2C1 | 402,184 end | 402,184 end, 430/430, 2584/2584 | 402,184 end, 430/430, 2584/2584 (const 2, rw 1, wo 3, replay 1, rw+replay 1, status+replay 1) |
| G474 bus app, SPI1 | 402,184 end | the same, 11239/11239 | the same, 11239/11239 (const 1, rw 2, replay 2) |
| G474 bus app, LPUART1 | 402,184 end | 30M budget, console 0/430, 914/914 | 402,184 end, 430/430, 914/914 (console 1, const 4, rw 1, wo 1) |
| G474 bus app, RCC / PWR / FLASH | 402,184 end | the same, 69/69, 5/5, 3/3 | the same (RCC: rw 5, const 2, rw+status 1 -- the ready bits after the enables --, rw+replay 1) |
| AG-7 G474 trial, RCC / PWR / FLASH | 14,290 end | the same, 55/55, 5/5, 3/3 | the same |
| AG-7 G474 trial, LPUART1 | 14,290 end | 3M budget, console 0/99 | 14,290 end, 99/99, 238/238 |
| AG-7 FE310, PRCI | 522,110 end | the same, 11/11 | the same (const 1, rw 1, wo 1) |
| AG-7 FE310, UART0 | 522,110 end | 3M budget, console 0/39 | 522,110 end, 39/39, 83/83 (console 1) |
| MicroPython nRF51 to `>>> `, UART0 | 139,007 end | 3M budget, console 0/120 | 139,007 end, 120/120, 376/376 |
| ... TIMER0 / TIMER1 / CLOCK / RNG | 139,007 end | the same | the same |
| MicroPython 3M past the prompt, TIMER0 | 3M | 120/120, 22/31175: ladybug-short (no interrupt) | 3M, 120/120, 31175/31175 (status 1, replay 1, ...; exception 24 after, delays per occurrence) |
| ... TIMER1 | 3M | 120/120, 28/59343: ladybug-short | 3M, 120/120, 59343/59343 (exception 25 after) |
| G474 bus app, every device drafted (8) | 402,184 end | - | 402,184 end, 430/430, 15015/15015 |
| G474 trial, every device drafted (5) | 14,290 end | - | 14,290 end, 99/99, 337/337 |
| FE310, every device drafted (5) | 522,110 end | - | 522,110 end, 39/39, 101/101 |
| MicroPython 3M, every device drafted (12) | 3M | - | 3M, 120/120, 105491/105491 |
| G474 trial on the bus app's recording: RCC | 14,290 end | 14,290 end, 50/55: read-value at 50 | 14,290 end, 55/55 |
| ... LPUART1 | 14,290 end | 3M budget, console 0/99 | 14,290 end, 99/99, 238/238 |
| G474 bus app on the trial's recording: RCC | 402,184 end | 402,184 end, 44/69: read-value at 44 | 402,184 end, 44/69: read-value at 44 |
| ... LPUART1 | 402,184 end | 30M budget, console 0/430 | 402,184 end, 430/430, 914/914 |

On its own recording a draft reproduces the hand run exactly: the same
instruction count, console and accesses, every device and every board
drafted whole. Where it beats replay.lua is what a rule says and a replay
cannot: the console (every UART), the interrupt (replay.lua raises none,
so MicroPython's ticker stops at the first timer wait), and another
firmware on the same part (the bus app's RCC answers the trial's polls
to the end; replayed, the trial's 50th access reads a value the bus app
saw). The trial's recording on the bus app parts at the same access for
both: the bus app enables GPIOB too (AHB2ENR, +0x4c, bit 1), a bit the
trial never wrote, so the draft's echo mask (bit 0, what the trial
wrote) reads it back as 0 -- a draft knows what its recording showed;
the firmware does not check it and reaches its end anyway. A drafted
library works with scaffold: `--library DIR --family stm32g4` from the
trial's LPUART1, and scaffold on the machine without it wires
`stm32g4.lpuart1` back, the console the same in 14,290 instructions.
The Lua and the simulator agreed on every read of every draft run
(model_check replays each run's own `--mmio-log` through `Sim`).

Reused vs new: hw-trace/1, its loader and importers, `--mmio-log`,
replay.lua's per-register queues (the fallback, then keyed by events),
`diff --ref hw:`'s alignment (`hwtrace.compare`, the check and the
measure), the machine file's names, MCP's machine copy
(`absolutise_machine`), and the peripheral report (M27 AG-2) -- its stuck
polls, from M10f's IR inference of the tested bits, are what `--check`
reports as left waiting. New: the exception records (mmio_log's event
sink, chained; the ITM exception trace importer), the inference (echo,
fixed, counter, event rules, replay by event, console, the interrupt and
its owner), the Lua runtime and its Python simulator, `ladybug model`,
MCP `model_from_log`, model_check.py. mmio_infer itself is not called:
it reads a site's model off lifted IR, and a recording from hardware has
no image to lift -- the draft's per-bit rules are the recording's
counterpart of its bitextract (which bits, and when they flip).

Not done: state a value depends on beyond the last event (the I2C
controller's NBYTES countdown: its ISR's TXIS/TC/STOPF are replayed keyed
by the writes, not derived); a captured counter (the nRF TIMER's
CAPTURE into CC is read 15,984 times and replayed, not recognised as
the counter it samples); a compare timer's delay from the value written
(replayed per occurrence); delays in a recorder's own time unit (no
`--t-scale`: only `--mmio-log`'s clock is the draft's); the machine
file's interrupt number off the M profile (the JSON gives the exception
number); DMA; a device another model reads through the script registry
(the bus app's SPI reads its GPIO model's chip select: a drafted GPIOA
leaves the flash deselected, so the bus app's GPIOA is not in the table);
a recording from real hardware (none here, as for IO-4).

The gate (Debug against the ReleaseFast reference, a fresh worktree with
AGENTS.md's prerequisites): every check passed, 0 skipped, but one of
model-draft's own: under the full gate's load replay.lua's run of
MicroPython's TIMER1 exited 3 (not reproduced alone, three times) and
model_check then read the draft run's stale `--mmio-log` as the replay's.
Fixed (each arm's log removed first; a failed arm's error in the line);
model-draft, python, mcp and io rerun through percommit: 0 failed, 0
skipped (model-draft 21 of 21 in 42 s).

**RE-3 design (2026-12-07).** Two tasks, each an RTOS on a family the
bench lacks, so one task covers both of the brief's asks and an agent's
stall is either the family's or the RTOS's:

- *zephyr-nrf52840*: Zephyr 3.7.1 (LTS) for the nRF52840 DK, a small
  application (firmware/agent-bench/zephyr-nrf52840/): a k_timer every
  100 ms into a k_msgq, a thread printing `tick N at T ms`, main in
  k_msleep. The model library has the nRF52's CLOCK, RTC, UART(E), NVMC:
  a part it "partly covers". Zephyr's own system timer is RTC1, its idle
  is WFI.
- *freertos-rp2040*: FreeRTOS V11.1.0's RP2040 port on one core with the
  pico-sdk 1.5.1 (firmware/agent-bench/freertos-rp2040/): a software
  timer every 100 ms into a queue, a task printing `tick N at T ms`, a
  vTaskDelay task. A Cortex-M0+, no library models, every peripheral with
  the RP2040's atomic SET/CLR/XOR aliases, the SIO's divider under every
  `/`, and a mask ROM the SDK calls into: the agent is given it
  (tasks.json `inputs`, a line in the prompt), as a person rehosting it
  would have it.

Goal `tick 3 at 300 ms` for both: the timer interrupt, the scheduler and
the queue all work, and the uptime is the RTOS's own count, so a machine's
clock rate does not change the text. QEMU has neither board: the
reference is each application's console (expected.txt) and a hand-written
machine (tests/agent-bench/reference/: the library's nRF models plus a
UARTE; an rp2040.lua), scored by the gate's agent_bench (which also has
scaffold's stubs alone fail both). Images from pinned sources by
firmware/build_agent_bench.sh (the Arm GNU 14.2.rel1 toolchain; Zephyr's
CMake scripts need PyYAML, pyelftools and pykwalify -- a build-time
virtualenv, pinned, like ESP-IDF's python_env; nothing ladybug runs).

Runs: the bench's runner, MCP mode, ReleaseFast, round a with the tools as
they are, then the fixes for what stalled, then round b -- at most two
agent runs per task. Recorded per run: solved, rounds, tool calls, wall,
where it stalled and on what.

**RE-3 results (2026-12-07).** Both tasks in, both solved in both
rounds; the stalls were the family's and the RTOS's, as hoped, and each
recurring one is now a library entry, a tool fix or a skill line.

*Found before any agent ran (writing the references).* Zephyr slept to
the end of every run after its first k_msleep: its ARMv7-M idle is
`cpsid i; wfi; cpsie i`, and an M-profile WFI woke only on an exception
it could take. WFI now ends on any pending enabled exception above the
running priority, PRIMASK/BASEPRI/FAULTMASK aside (B1.5.19; QEMU's
nvic_irq_update raises the NVIC's output on the running priority alone),
the exception taken once cpsie allows; SysTick's wake deadline likewise
(52e025d, a unit test of the sequence). No agent could have modelled
around it.

*The runs* (tests/agent-bench/run.py, MCP mode, the default model, a
ReleaseFast build of the commit named; wall is the agent's own run;
"rounds" are firmware runs). Round a had the tools of 77be8d0 (the two
tasks and the WFI fix, nothing else of RE-3); round b those of b9c9c93
(the follow-ups below).

| Task | Round | Commit | Success | Rounds | Tool calls | Errors | Wall | Cost | Stalled on |
|---|---|---|---|---|---|---|---|---|---|
| zephyr-nrf52840 | a | 77be8d0 | yes | 8 | 19 | 0 | 1.9 min | $0.77 | UICR reset loop; UARTE TXSTOPPED (the PPI); a local copy of nrf.lua ignored; busdev.lua not beside the copy |
| freertos-rp2040 | a | 77be8d0 | yes | 3 | 11 | 0 | 2.4 min | $0.82 | no RP2040 in the library (wrote all of rp2040.lua at once, the ROM loaded by a Lua model); CLK_SYS_SELECTED's exact value |
| zephyr-nrf52840 | b | b9c9c93 | yes | 4 | 6 | 1 | 0.6 min | $0.38 | `"cpu": "cortex-m4f"` refused (one retry) |
| freertos-rp2040 | b | b9c9c93 | yes | 3 | 9 | 0 | 0.9 min | $0.46 | none: scaffold's family map, vector table and note, then the library's models wired by hand all at once |

No agent read an answer (`looked_at_answers` empty), none used an MCP
tool (the CLI loop again, as AG-9 found), every machine scored by
score.py: Zephyr's goal at 29,174 instructions (the uptime is RTC1's
count, so the agents' 488 instructions a tick and the reference's 1953
print the same), the RP2040's at 37,565,088-132.

*Where they stalled, round a, and what each became:*
- *Zephyr's UICR reset loop* (one round). The MDK's SystemInit sees
  PSELRESET unprogrammed (scaffold's stub: the SVD's 0xffffffff),
  programs it through the NVMC and resets; the stub's reset puts it back:
  a loop at SystemInit+0x172 (`reset_loop`). The agent set both to 0x12.
  Now: the library's `nrf52.uicr` (PSELRESET connected to P0.18, the DK's
  pin).
- *TXSTOPPED* (two rounds and a disassembly). Zephyr's UARTE poll_out
  connects ENDTX to STOPTX through a PPI channel ("enhanced poll out")
  and waits for TXSTOPPED; the library's PPI was storage. The agent
  copied nrf.lua and fired TXSTOPPED after ENDTX. Now: the library's
  `nrf.ppi` -- CHEN/CHENSET/CHENCLR, CH[0-19].EEP/TEP, FORK, the groups --
  with an nrf.lua model's event running the tasks of the enabled channels
  that name it (instances found by base address; a chain stops at 8
  deep); the RTC's EVTENSET/EVTENCLR reach EVTEN too. Measured: the
  reference with the library's UART and PPI reaches the goal at the same
  instruction as with the agent's TXSTOPPED-after-ENDTX.
- *A local copy of a library script ignored* (one round). The agent named
  its copy `"nrf.lua"` for UARTE0 while the other devices named the
  library's by its path: resolve() matched a bare `X.lua` against any
  loaded script's file name, so UARTE0 got the library's, silently. A
  script file beside the machine file is now that file (bfd37d3, a Lua
  test with a copy of args.lua). And the copy needed busdev.lua beside it
  (one error): a skill line.
- *No RP2040 in the library* (the run's one big step, no stall): the agent
  read docs/plugins.md and docs/machine-file.md and wrote a 200-line
  rp2040.lua -- the aliases, RESETS, XOSC, the PLLs, a TIMER, a PL011, the
  SIO's divider -- and a Lua model that dev:mem_write's the boot ROM
  file at create, the core started at the image's vector table
  (0x10000100) by reading the ELF. Now: the library's `rp2040` family
  (plugins/lib/rp2040.lua, nine manifest entries, the memory map with the
  boot ROM's region); a memory region's `"file"` (bbbd155); scaffold
  finds a Cortex-M vector table past a boot2 (VTOR-aligned, reset/NMI/
  HardFault in the segment), uses a Cortex-M family's map, prints a
  family's `note` (the ROM's file), takes an instance's `"irqs"` (the
  TIMER's four alarms) and no longer stubs the alias windows of a model
  that spans them (db2d00a).
- *CLK_SYS_SELECTED* (one round): the agent held every bit set; clocks_init
  waits `while (selected != 0x1)`. Now the library's clocks model, and a
  skill line on polls that compare the whole register.
- *Tools at hand*: `arm-none-eabi-*` is not on this host (both agents
  tried it; they used host nm/readelf/objdump and `ladybug disas`, whose
  ELF output has no symbol labels, so `grep poll_out` found nothing).
  run.py's allowed tools now include llvm-objdump/llvm-nm.

Round b, after the follow-ups: Zephyr went scaffold, run, scaffold, run to
the goal (the PPI and UICR from the library) and its one error was a
`cortex-m4f` of its own; the RP2040 agent read scaffold's note, gave the
boot ROM its file, and wired the library's models for every block at
once rather than one stuck poll a round. Scaffold alone does the same:
agent_bench now runs scaffold's rounds with the library to both goals --
Zephyr on round 2, the RP2040 on round 6 with the ROM's file added (one
device a round: RESETS, then XOSC, then each PLL, ...).

*The gate's agent_bench* (no tokens): 7 tasks; both references (now on
the library: the hand-written UARTE and rp2040.lua of the first
references are gone) reach their goals; scaffold's stubs alone do not;
the two library runs above; every prompt names the RP2040's ROM
(`inputs`). 18 checks.

Not done, listed:
- Scaffold wires only the devices a run reached, so a part whose boot
  touches its devices one stuck poll at a time takes a round each (the
  RP2040: six). It could wire every library model of the family, or the
  ones triage's static device map names (`--triage`), on the first
  round.
- `ladybug disas` of an ELF prints no symbol labels; both round-a agents
  wanted to find a function in it.
- `"cpu": "cortex-m4f"` (and `cortex-m7f`, the vendor names) could be
  accepted as the cores they are; the refusal names the right ones and
  costs one retry.
- No MCP tool was used, again: these boots take seconds, so a round is
  cheap. A task where a round is expensive (a long boot past a snapshot)
  is still what would measure the MCP loop.
- The PPI reaches nrf.lua's own models only (not twim/spim/usbd, not a
  stub); channels 20-31 are not modelled. The RP2040's core 1, PIO, DMA,
  USB, XIP/SSI (the flash is executed in place, boot2 never runs) are not
  in the library.

The gate (Debug of b5a7b7e against the ReleaseFast reference of 68f1e9a,
a fresh worktree with AGENTS.md's prerequisites): 0 failed, 0 skipped --
unit, trace 122 of 122 identical (opt1, defer the same; tracejoin 123),
snapshot 122 restore exactly, fuzz 17 of 17, agent_bench 18 of 18,
library 16 of 16 (the micro:bit's run now wires nrf.ppi, the console the
same), agent_trial 7 of 7, mcp 19 of 19, every kernel fingerprint and
QEMU console. The WFI change moved no trace or fingerprint.

### M32 — Rehosting in fewer rounds, what was never run, speed where it is used (proposed 2026-12-08)

M27-M31 made rehosting something an agent does in a few rounds and put
ladybug into a firmware project's CI, and each left a list: what RE-3's
agents stumbled on, what was built and only read or documented, a speed
target missed three times, the schedule's last differences. M32 is those
lists, ordered by what a person rehosting firmware meets first, and
before them what an audit of the tree found (2026-12-08): errors
(BUG-1..7) and the structure that let them in (ST-8..15). ST-7's splits
still happen when a file is next touched. The features the same audit
proposed are M33: six planned, the rest listed there as ideas only.
As before, a fingerprint or reference is re-recorded only with its cause
written beside it, and every merge passes the gate 0 failed, 0 skipped.

**Errors (BUG-1..7), the audit of 2026-12-08.** Six read-only passes over
the tree (engine and IR; core and frontend; plugins, I/O, fuzzing and
analysis; Python, tools and the gate; structure; features) looking where
the QEMU comparison does not reach: error paths, files and peers that
lie, the tooling. Each line says how far it was taken: *run* (reproduced
with the Debug binary), *read* (every step traced in the source), *not
verified*. The reproductions were scratch files outside the tree: each
fix writes its own, as a unit test or a gate case, first.
Fixed before anything else in M32 -- BUG-1 first of all, since every
later "0 failed, 0 skipped" rests on it.

- **BUG-1. The gate can pass on nothing** (tests/firmware/percommit.py;
  read).
  - An arch suite whose `make` failed or built nothing prints "0/0 arch
    tests match" and passes: run_arch.py (435, 515) and prebuild (153,
    166) ignore make's status, and percommit (366) asks only that the
    two numbers agree. A partly failed make shrinks the total silently.
  - A check split into jobs (`io`, `instr`; 372-382): the line's exit
    code is the first job's. `io` passing with io-usb exiting 2 (no
    images) is a pass, not a skip; a first job that skips hides a later
    job's failure.
  - `--only` names are not checked: a misspelt name runs nothing and
    prints "0 failed, 0 skipped", exit 0. The exit code is 0 however
    many checks skipped.
  - Exit 2 is "skipped" before the output is read: `zig build test`
    failing under ZIG_BUILD_ERROR_STYLE=minimal exits 2 (run, on a
    scratch build.zig), and so does any check script's argparse error.
  - About 18 checks run `{ref}` as their subject (RW-1's last line):
    without --ref-ladybug that is the oldest cached build.
  - Four of tools/*_fuzz_diff.py (a64, thumb, mips, x86) run their
    subprocesses with no timeout.
  *Fix:* a verdict per job (pass, fail, skip, and a case count) instead
  of exit 2 and regexes; a group is fail over skip over pass; zero cases
  is a failure, with a floor per arch suite; unknown `--only` names are
  an error; a nonzero exit on any skip (`--allow-skips` for a partial
  checkout); the subject binary named per check. Then the full gate
  again, and whatever it now reports goes here.

  *Done (2026-12-08).* Not the structured verdict file per job -- that
  needs every script changed, and is ST-11's -- but its rules, in
  percommit.py:
  - A skip is declared: exit 77 (`SKIP`) after saying why. The 70
    skips in tests/firmware and tools were moved to it; any other
    nonzero exit, exit 2 included, is a failure. Three exits 2 that were
    not skips are now failures: run.py's `zig build` failing,
    replay_check's and io_check's unknown names.
  - `verdict()` per job: a pass whose verdict line counts nothing ("0/0",
    "0 of 0") fails; determinism with no runs and snapshot with no
    restores fail. A check split into jobs reports its worst job, failed
    over skipped over passed, and names it; arch the same per suite.
  - run_arch.py checks `make`'s status and that every test with an
    expected UART was built (`expected_tests`), and fails on zero tests.
  - `--only` names are checked (exit 2 on one no check or group has);
    the gate exits 1 on a skip unless `--allow-skips`.
  - `{fast}`: the 18 checks that ran the reference build as their
    subject run a ReleaseFast build of the code under test,
    `--fast-ladybug` (the build itself with `--commit`); without one
    they skip. AGENTS.md's command gives it. With it, EX-6's armv8
    two-CPU consoles are gate checks: a64-smp-console and
    a64-smp-gicv3-console (armsr_armv8.py exits 77 without the image).
  - The five emulator runs in tools/{a64,thumb,mips,x86}_fuzz_diff.py
    have a 120 s timeout.
  Not done: partial skips inside a passing check (fuzz_boot_check with
  one target's images missing, snapshot's "not built in this ladybug,
  skipped" parts) still pass; ST-11's verdict file is where they get
  counted. Nor a floor on the corpus checks: BUG-3's coder ran trace,
  snapfile, reader, render, revcheck and snapshot in a worktree whose
  test programs were only partly built and got "69 ... 0 differ (of
  69)" -- a pass, where the main tree runs 123. They should fail below
  the corpus size (tracecheck.runs() counts what exists; a run whose
  image is missing should count as missing, not be dropped). *Done:*
  tests/firmware/trace_corpus.txt lists the 123 runs; the `corpus` check
  (`tracecheck.py --corpus`, in --quick too) fails when one is not built
  or a run exists unlisted, so a new run is added to the list with its
  change. Gate (Debug of this tree, its ReleaseFast as both the fast
  build and the reference: no emulator code changed): **0 failed, 0
  skipped**, 142 jobs, 1850 s wall -- after one correction found by that
  run: the first `verdict()` also demanded exit 0 where an area's
  SUMMARY reads the exit code itself (run-c, run-lua: run.py exits 1 on
  its known-permanent statuses), rerun with the fix. Both new armv8
  console checks pass on their first run.
- **BUG-2. A trace swallows `on_pc`** (src/emu/chain.zig:67
  `traceUsable`; run). `chain_quiet` (engine.zig:1349) lists `on_pc`,
  `traceUsable` does not, so once a caller is joined with a callee's
  entry the hook there no longer runs. `on_pc` is the machine file's
  `injections` (session.zig:636) and what the sanitizer and the shadow
  stack chain onto. A Thumb loop calling a function 300,000 times with
  an injection `r0=1` at its entry stops at `bkpt 0x01 pc=0x56`; with
  `--no-trace-opt` at `bkpt 0x00 pc=0x58`, which is right. tracejoin_check
  did not see it: no corpus image has an injection on a hot callee.
  Fix: the one line, a tracejoin case with an injection, and ST-10's
  single predicate. Beside it (read; impact not verified):
  `ir.trace.touches` (src/ir/trace.zig:144) does not count `.cmpxchg`
  (RISC-V's SC, x86, Xtensa), so a head whose only access is one that
  writes the tail's code or stops the run goes on into the tail.
  *Done (2026-12-08).* `traceUsable` refuses a trace while `on_pc` is
  set; `touches` counts `.cmpxchg`. Tests: tracejoin_check's new case
  `inject/hot-callee` (the Thumb loop above, built at run time on
  microbit.json with an injection at the callee, which must stop at
  `bkpt 0x00` with traces as without -- it read `bkpt 0x01` before);
  engine.zig "a pc hook inside a trace still runs at every entry of its
  block" (2 hook calls of 10 before); trace.zig "a compare-and-swap is an
  access a join tells the engine about". ST-10's predicate below.
- **BUG-3. Input that panics** where docs/json.md promises exit 1 or 3
  and an object, and image_formats.zig's header "never a panic". On a
  ReleaseFast build the same lines wrap or read out of bounds.
  - fdt.zig:54: `total - s_off` before the check of line 55. A 48-byte
    file with the FDT magic, version 16, off_dt_struct past the end:
    `inspect`, `emu`, `triage` (detect() tries every image). *Run.*
  - loader.zig:205 (and 170, 196, 201, 216, 221): the ELF symbol walk's
    unchecked `sh_offset + sh_size`. `emu --json`, `inspect --json`,
    `triage`. *Run.*
  - image_formats.zig:320 `gunzip` and emu/snapfile.zig:393: a truncated
    deflate stream panics inside Zig 0.16's std.compress.flate
    (Decompress.zig:540, 548), before the `catch`. A uImage with good
    CRCs and a cut payload (5 of 10 truncations), the FIT and Android
    gzip paths, a snapshot's MEM section: `inspect`, `snapshot info`,
    `emu --restore`. *Run.* Ours to work around (a wrapper that checks
    the stream's framing, or a pinned copy) and to report upstream.
  - image_formats.zig:547: a FIT `data-offset` of ff x 8. *Run.*
  - emu/snapdiff.zig:54: `snapshot info` on a region whose base + size
    wraps (snapfile.read saturates the same sum). *Run.*
  - emu/trace.zig:699-741: a second `arch` record resizes `state` but
    not the parked per-core buffers; `trace render --format tenet`
    indexes 4096 into 4. *Run.* Same function, on OOM only: `regions`
    and `state` freed, then freed again by deinit (read).
  - analysis/svd.zig: `@intCast` of `<size>` (347, 394, 434) and of an
    interrupt's `<value>` (404), `off + size` (402), `msb - lsb + 1`
    (511, 518); nested `<cluster>` with dim=1024 multiplies per level
    (a 582-byte file to 1.5 GB). `triage --svd`, `scaffold --svd`. *Run.*
  - analysis/identify.zig:278: `s.strong -= len` per mask run;
    overlapping runs in a `--sigs` file underflow. *Run.*
  - frontend/emu_debug.zig:499 (and 776-812), gdbstub.zig:738:
    `wt.addr + wt.len` unchecked. A GDB peer's `Z2,1,ffffffffffffffff`
    then `c` ends the emulator at the guest's next access; the
    debugger's `w` and `lw` likewise, and through gdb's `monitor`. *Run.*
  *Fix:* one bounds-checked cursor (core/snapshot.zig's `Reader` with a
  checked `take(off, len)`) for the ELF section walk, the FDT reader and
  FIT; one `overlaps(a, alen, b, blen)` with an inclusive end, lengths
  clamped where a watchpoint is made; checked arithmetic and a total
  expansion budget in the SVD reader; one `inflate()`. And a mutation
  test per parser in `zig build test` (the audit's 40-line snapshot
  mutator found the deflate panic in about 200 inputs; 1,560 mutated
  snapshots otherwise held, as did 24 hostile machine files and some 30
  malformed GDB packets).
  *Done (2026-12-08).* Every bullet, each first as a unit test with a
  crafted input that panicked in a Debug test binary, then the fix:
  - **One cursor**, src/core/cursor.zig: `Bytes(err)` with a checked
    `at(off, len)`, `int`, `structAt`, `cstr` and the sequential
    `take` (core/snapshot.zig's Reader is now a wrapper over it), and
    `entry(base, i, stride)` for table offsets. The FDT reader (header,
    tokens, properties, `withChosen`'s reservation block), the ELF symbol
    walk (section headers, string and symbol tables, the program headers'
    segment bytes) and FIT's `data-offset`/`data-position` read through
    it; svd.zig uses `entry` for `dim` offsets.
  - **One inflate()**, src/core/inflate.zig, used by image_formats'
    `gunzip` and snapfile's MEM section. The Zig 0.16 bug: Decompress's
    `tossBitsShort` (Decompress.zig:581) tests `bufferedLen()*8 +
    consumed_bits < n` where it means `-`, so near the end of a cut input
    it takes a symbol longer than what is left: `Reader.toss`'s assertion
    (from :548) or, a call later, `0*8 - consumed_bits` (:540). It is
    reached only when the input says EndOfStream with under four bytes
    buffered. The workaround: the inflater reads through a reader that
    serves the stream, then 4 zero bytes, then ReadFailed -- never
    EndOfStream -- and a stream that consumed any padding was cut short
    (`error.Corrupt`). A valid stream never reads past its end, so its
    output is unchanged. Chosen over validating the framing first (a
    second inflater) and a pinned copy of Decompress.zig (1,200 lines).
    For the upstream report: the one-character fix and the reproduction
    (a few KiB of gzip cut at every length) are in inflate.zig's header
    and tests.
  - snapdiff's region and page ends are printed in u65 (a region may end
    at 2^64; text unchanged otherwise). trace.zig's Reader frees the
    parked per-core states on a second `arch` record (a core switched to
    later starts from zeros, as the first switch does) and empties each
    buffer before allocating its replacement (no double free on OOM).
  - svd.zig: sizes and interrupt numbers that do not fit are the default
    (an interrupt past u32 is skipped); `off + size`, `msb - lsb + 1`,
    register ends, `dimIndex` ranges saturate; a `dim` address past 2^64
    drops that instance; a budget of 2^18 registers and cluster
    instances per device (`error.TooManyRegisters`).
  - identify.zig: a signature's strong bytes are its size minus the
    *union* of its mask runs (equal for the non-overlapping runs
    tools/sigs writes).
  - emu_debug.zig: `Watch.make` clamps a watchpoint's length to [1,
    2^64 - addr] where it is made (the `w`/`rw` command, gdb's Z2/Z3/Z4,
    and z looks up the clamped one); `overlaps(a, alen, b, blen)` with
    inclusive ends is the one range test (the watch hook, `lw`, the gdb
    stop reply's watchpoint); range ends print in u65.
  Mutation tests in `zig build test`, deterministic seeds, a few hundred
  mutants each, asserting no panic: fdt (v16 and v17 headers), the ELF
  symbol and program-header walks (32 and 64), gzip streams and FIT
  data offsets, inflate (gzip, zlib, raw), snapfile files, traces
  (render text/tenet, summarize; and every OOM point), SVD, `--sigs`
  files; `overlaps` against u128 arithmetic. With the fixes undone and
  the tests kept, every new crash test aborts (checked for snapfile,
  snapdiff, trace, identify, emu_debug; the rest by `zig test` of the
  file). Valid input unchanged: `--only formats,snapfile,reader,render,
  snapshot,gdbstub,memwatch,revcheck,identify,triage` (Debug against
  bddc64a's ReleaseFast) 0 failed, 0 skipped (gdbstub's own line says
  "9 passed, 0 failed, 2 skipped": two cases whose test ELF or machine
  this worktree's build did not have, which the gate does not count).
  Not done: src/frontend/capi.zig's `watchHook` (capi.zig:1412) has the
  same `wt.addr + wt.len` for `lb_watchpoint_add` -- not this item's
  files; it should take `emu_debug.overlaps` and clamp in
  `lb_watchpoint_add`. *Done after the merge:* it does both;
  tests/capi/test_capi.c `top_watchpoint` adds gdb's shape (from 1 for
  2^64 - 1 bytes) on a fresh machine and wants the first write -- an
  integer-overflow panic before, a watchpoint stop after.
- **BUG-4. The MCP server and the bindings** (python/ladybug).
  - `Hook.remove` (__init__.py:305) forgets the hook before the C call,
    which refuses from inside a hook (LB_ERR_REENTRANT, capi.zig:1083)
    and keeps the pointer: a hook that removes itself goes on firing,
    then calls a freed trampoline. *Run:* SIGSEGV.
  - mcp.py:2037 `handle` catches only `_RpcError`: a `tools/call` whose
    `name` is a list (TypeError at 2062), deeply nested JSON, a result
    json.dumps refuses -- no reply, exit 1, every machine and fork
    lost. *Run.*
  - `_export` (1692), which `keep` uses, persists the in-memory
    snapshots (a `goto` each) and then saves: a fork run to 35 is kept
    at its parent's snapshot, 10. *Run.* t_reload has the order right.
  - `h_compare` (1896): an exception other than ToolError after "run"
    went to every fork leaves their replies unread; each later call to
    a fork gets the previous one's answer. *Run* (`console_in: "€"`).
    A dead fork is never waited for (1615).
  - `t_open` (621) closes the open machine, its snapshots and
    breakpoints before building the new one: a machine file that does
    not parse costs the session. *Read.*
  - usbip.py:371: the emulator's stdout and stderr are pipes nobody
    reads during a session; past 64 KiB (`"unmapped": "log"`) it blocks.
    *Not verified.*
  *Fix:* Python-side state changes after the C call succeeds, and
  trampolines live as long as the machine; one `except Exception` at the
  top of handle (-32603), arguments checked against the declared
  inputSchema; ids on the fork pipe; build before close in open, reload
  and hle; save before any helper that moves the machine. The mcp check
  gains a case each.
  *Done (2026-12-08).* `Hook.remove` calls lb_hook_remove first and
  changes Python state only after it succeeds; the machine keeps every
  hook trampoline in `_trampolines` until lb_close (a refused remove from
  inside the hook raises `Reentrant` and the hook stays listed and
  called). mcp.py: `Server.handle` turns any exception into -32603 with
  the request's id and a JSON `internal_error` line on stderr, and
  encodes the reply there, so a result json.dumps refuses is that
  request's error; `tools/call` checks `name` is a string and the
  arguments against the tool's inputSchema (`check_args`: type, enum,
  required, additionalProperties, items; bounds stay the tools' own
  messages) with -32602; a line nested past the parser's depth
  (RecursionError) is -32700. `_export` saves before `_persist_memory`.
  Fork pipe calls carry an id the child echoes and `recv` skips replies
  to other ids; `h_compare` reads every fork's reply in a `finally` and
  records a non-ToolError from an in-process run as that row's error; a
  fork found dead is reaped (waitpid, SIGKILL if it lingers). open,
  reload and hle go through `Session._replace`, which builds the new
  machine before closing the old; a failed reload puts the old one back
  where it was (`hle` no longer reloads at reset after a failure). Not
  done: with a shared-object plugin the old machine is still closed
  first -- dlopen hands back the loaded copy, so an edited .so would not
  be read anew (docs/mcp.md says so). usbip.session writes the
  emulator's stdout/stderr to files in its work directory. Tests: python
  tests `test_a_hook_that_removes_itself_keeps_firing_safely`, six in
  test_mcp.py (malformed calls, open/reload/hle that fail, keep after a
  run, a compare cut short, a dead fork), `test_a_chatty_emulator_does_
  not_block_the_session` (a stand-in emulator writing 1 MiB to stderr);
  mcp_check's `robust` section runs each audit scenario on the server
  process. Found on the way: `run`'s and `console`'s `console_in`/`input`
  encode as latin-1 and a character outside it is a Python error, not a
  tool error saying so (now reported, not fatal).
  *Proofreading after the merge (2026-12-08).* `_replace` building the
  new machine before closing the old broke `open` and `reload` of any
  machine with a USB/IP server: a TCP or `@abstract` address cannot be
  bound twice (ListenFailed), and on a socket path the old machine's
  close unlinked the new one's socket (reload "ok", no client could
  connect). Fixed: a machine holding a host port (`"usbip"`, a packet
  port's `"socket"` or `"tap"`), old or new, is closed first, as with a
  `.so`; test_mcp.py `test_a_machine_holding_a_host_port_is_closed_before_its_successor`
  (failed before), and the proofreader's three-address reproduction now
  reloads and re-opens.
- **BUG-5. The Lua sandbox, the models, the sanitizer.**
  - lua_plugin.zig:631 opens the stock table library: `table.move({},
    1, 1<<40, 2)` loops in C with no VM instruction and no allocation,
    past the count hook, the memory cap and the stall watchdog. *Run:*
    still running at 15 s against a 2 s limit.
  - The `setmetatable` guard (833) looks at `__gc/__close/__mode` when
    called; set on the metatable afterwards they work. A weak table
    makes a model's state depend on the collector: snapshots and fuzz
    replays stop being exact. *Run.*
  - plugins/cmsdk_uart.lua:41, 64: with `"rx": "console"` STATE shows
    RX full whenever RXEN is on and DATA reads 0 from an empty console
    -- endless NULs; INTSTATUS's RX bit is never set. *Run.* (QEMU's
    cmsdk-apb-uart is the reference; the corpus runs it with rx off.)
  - plugins/lib/stm32.lua:790: USART `poll_rx` runs only from `read`, so
    firmware waiting for RXNE in WFI never wakes. *Not run.*
  - plugins/sp804.lua:54, 123, 31: one-shot expiry clears CONTROL.EN,
    writes are masked with 0xef, prescale 3 is /256. *From memory of
    QEMU's arm_timer.c: diff against it before changing anything.*
  - fuzz/sanitizer.zig:429: a realloc's old chunk is forgotten before
    `r == 0` is tested; after a failed realloc `free(old)` passes
    `base + redzone` to the guest's free. 356 with fuzz_abi.zig:107:
    `size + 2*redzone` truncated to the register -- `malloc(0xFFFFFFF0)`
    becomes `malloc(0x10)`, recorded as 4 GiB; calloc's `n *% sz`. Both
    give crashes that are the sanitizer's own. *Read.*
  - emu/io/netdev.zig:287: `restoreFrom` resets `next` and `last_at`
    only; with `"loopback": true` a frame queued late in one fuzz exec
    is pending in the next. *Read.* usbdev clears its queues.
  - Smaller, read: plugin.zig:403 returns a `save` slice shorter than
    its allocation; usbdev.zig:645 accepts an import for any bus ID
    (the comment says refused) and 581's `rbuf` has no bound;
    scaffold.zig:384 writes SVD names into Lua strings unescaped, and
    625's machine name is not made unique.
  *Fix:* the sandbox by allowlist (`_G`, `table`, `string` built from
  vetted functions, C-side loops bounded, metatable rules enforced where
  used); a shared console-RX helper in the model library (pending, and a
  host_poll tick, as ns16550 has) for cmsdk, stm32 and nrf; the
  sanitizer's table changed in `returned()` once the result is known;
  one `resetTransient()` every host port's restore calls; one quoting
  function in scaffold.

  *Done (2026-12-08).*
  - Sandbox (lua_plugin.zig `openSandbox`): each library is pruned to an
    explicit `keep` list (string loses `dump`; base keeps no
    load/dofile/loadfile/warn); the reasoning per function is in the doc
    comment. `charge()` bills C-side loop steps to the instruction budget
    (a remainder below one hook period carried): table.move/concat by
    their bounds (concat and unpack are handed explicit bounds so the
    original does not re-read `#t`), insert/remove ported from ltablib so
    `#t` is read once, sort per comparison through a wrapped comparator.
    `string.rep` of an empty result no longer makes 2^40 empty memcpys.
    Metatables: every table given to setmetatable gets a locked guard
    metatable whose `__newindex` refuses `__gc/__close/__mode`, `rawset`
    refuses them, and a metatable with a metatable of its own is refused
    (Lua reads `__gc` only at setmetatable; `__mode` every collection,
    `__close` at each `<close>`). Not done: inheritance through a chain of
    metatables is refused (no shipped plugin uses metatables at all), and
    a `self` table used as a metatable is no longer snapshot-copyable (it
    has the guard). Tests: "containment: C-side table loops are charged",
    "... cannot gain __gc, __close or __mode", "sandbox: the globals and
    libraries are exactly the allowlist", "sandbox: ordinary ... still
    works" (tests/plugins/lua/evil.lua 0x44-0x6c).
  - Found doing it: a restore of `self` (Deserializer.intoTable) cleared
    then refilled the table with the collector running; a collection
    between the two turned cleared keys dead, so the refill placed keys
    differently and `pairs` order and the next save's bytes depended on GC
    timing ("snapshots restore exactly" failed once the sandbox allocated
    more). The restore now runs with the GC stopped. `pairs` order after a
    key is deleted and re-added in ordinary model code still depends on GC
    timing (Lua's own behaviour, not ours to fix); and Lua's table.sort
    picks a random pivot (`l_randomizePivot`: clock() and time()) above
    100 elements, so a stateful comparator sees a different call order
    per run.
  - Console RX: plugins/lib/console_rx.lua (`keep`, `tick`), a host-poll
    timer that hands a byte to the model's own receive while its receiver
    can take one, running only while the new `dev:console_live()` holds
    (input waiting, or more can come), so a run without console input has
    no timer and its trace is unchanged. cmsdk_uart "console" is now
    QEMU's hw/char/cmsdk-apb-uart.c (11.1.1 fetched, and the 5.2 copy
    under ~/build/AFLplusplus/qemu_mode/qemuafl): one-byte rxbuf,
    STATE.RXFULL, INTSTATUS.RX with RXINTEN, an empty DATA read returns
    the last byte; "fuzz" is unchanged. stm32 USART keeps its read-time
    pull and gains the poll (RXNE wakes WFI); nrf UART gains it on timer
    key 1 and no longer stops RX for good at an empty console. Tests:
    lua_plugin.zig "cmsdk_uart rx console: ...", "... no console input has
    no poll timer", "stm32 USART: console input wakes ... WFI", "nrf UART:
    ...". Left as found (QEMU differs, corpus runs rx "none"): the model
    sets INTSTATUS.TX on every transmit and gates the IRQ lines by CTRL,
    where QEMU sets INTSTATUS.TX only with TXINTEN and drives the lines
    from INTSTATUS alone.
  - sp804 against QEMU 11.1.1's hw/timer/arm_timer.c (fetched) and the
    5.2 copy on this machine: all three audited points are real. A
    one-shot expiry no longer clears CONTROL.EN (a `stopped` flag instead,
    every other path as before), CONTROL is stored whole (no 0xef mask),
    prescale 3 divides by 1. No corpus trace runs sp804 (machines/
    versatilepb.json only, whose gate firmware does not program it).
    Further differences left as found: QEMU reloads the count from LOAD
    on every CONTROL write with EN set (the model continues from the
    current value unless it was stopped at zero); a LOAD write in
    free-running mode reloads 0xffff/0xffffffff, not the value; VALUE is
    not masked to 16 bits; ptimer's period is LOAD ticks, the model's
    LOAD + 1. Test: "sp804 as QEMU's arm_timer.c ...".
  - Sanitizer: a failed call changes no chunk (a failed realloc keeps the
    old one); a request whose `size + 2*redzone` passes the guest word, or
    a calloc whose n*sz overflows, asks the allocator for all-ones, which
    fails as the original would. Tests: "a failed realloc keeps the old
    chunk ...", "a size the redzones would wrap ...".
  - netdev and usbdev: `resetTransient()` from each restoreFrom. netdev
    drops its queue and `last`, not `sbuf` (a socket's partial frame is
    the stream's framing: dropping half a frame would read its rest as a
    length); usbdev's is its fuzz-only clear (a USB/IP client's URBs are
    the host's). usbdev refuses an import of another bus ID (status 1) and
    stops reading past MAX_RBUF. plugin.zig's save reallocates to what was
    written. scaffold: one `LuaText` formatter (string literals escaped,
    comment text kept on its line), and a stub's machine name made
    unique. Tests beside each.
  *Proofreading after the merge (2026-12-08), not acted on:* sp804's
  CONTROL write with EN set does not reload the count as QEMU's
  arm_timer_write does (ptimer_set_limit with reload) -- the coder listed
  it among the differences left; no gate run programs sp804, so it waits
  for a firmware that does, with a trace against QEMU. And restoring a
  Lua model with the collector stopped keeps the restore's garbage until
  it ends: a state close to `memory_limit` could be refused
  (RestoreRefused) where it restored before. Not run.
- **BUG-6. `--json` when the guest stops during boot** (main.zig:1109;
  run). `emuRun` returns before the JSON writer; cmdEmu's fallback
  prints the setup-failure form (`exit_code` 1, `error` "stop: ...", no
  `stop`, `retired` or `registers`), which docs/json.md keeps for exits
  2 and 3. By reading, `--mmio-report`, `--coverage` and `--trace-out`
  are not finalised on that path either. Fix: one way out of emuRun
  (ST-12).
  *Done (2026-12-08).* A stop in `s.boot()` is the run's stop: the start
  point, the round trip and the run are skipped, and everything after
  the run happens as for any other stop -- the stop line, `--json`'s
  run object (`retired` 0, `error` null), `--mmio-report`, `--coverage`
  and the binary trace's stop record (all three were never written;
  the trace ended without its stop). The text run's output is as it was
  (one `stop:` line, exit 1) unless one of those options asks for more.
  Test: agent_check.py `json` (a Cortex-M reset vector without the Thumb
  bit: the object, the three files, the text run's stop line; failed
  on cbd19c7). docs/json.md says it.
  *Proofreading (2026-12-09):* "as it was" holds for a plain run only.
  After a stop in the reset the setup that follows the boot still runs,
  so an option that fails there (a missing `--hle`/`--script`/`--svd`
  file, `--snapshot-at pc=` an unknown symbol, `--taint` without
  `--dataflow`) or a point never reached (`--snapshot-at insn=10
  --snapshot-out`) now ends the run with that error (exit 2 or 3, no
  `stop:` line; under `--json` the setup-failure form) where the old code
  printed the stop and exited 1; `--snapshot-at stop` writes a snapshot
  at 0 instructions. This is what any early stop does, so kept; docs/json.md
  says so. Not covered by BUG-6: `fuzz` (text or `--json`) on such an
  image still says "could not reach the fuzzing start point: BootFailed"
  and exits 3 with nothing on stdout, as before (the C API reports it
  through `lb_open`/`lb_reset`'s stop).
- **BUG-7. Smaller.**
  - Ownership handed over before the last fallible step, on OOM only
    (read): tbcache.zig:549 (`cache.put`, then a resize fails: the
    cache keeps a freed Tb), engine.zig:1064 (`tb.opt = ob`, then
    buildStops fails; `--defer` only) and 1022, tbcache.zig:291, 306
    (written pages forgotten). Build, then commit, each under
    `std.testing.checkAllAllocationFailures`.
  - ir/jit.zig:149: a patched jump is rel32 and `--jit-cache` accepts
    4096 MiB (cli.zig:600). Cap it at 2047.
  *Done (2026-12-08), these two bullets.* tbcache `lookup` reserves the
  scratch, the hash table's room and the page index before the cache
  takes the block (and tells `on_translate` after); `optimizeTb` builds
  the optimised form, its compact form and its epilogues aside and gives
  them to the Tb last (the 1064 and 1022 cases; an epilogue's writes and
  word masks are freed on failure too, which leaked); `buildStops` fills
  its table only whole, so `ensureStops` can retry; `joinTrace` frees the
  trace Tb whole when optimising or indexing it fails;
  `invalidateWritten` reserves the SMC counts and the dead lists before
  marking anything, and flushes the whole cache if that fails (the
  written pages are already taken from the address space). Test:
  engine.zig "a failed allocation leaves the block cache sound" under
  `checkAllAllocationFailures` (translate, optimise plain and deferred,
  join, invalidate two pages; it panicked on the old `lookup`).
  `--jit-cache` above 2047 is refused with its own message
  (`JitCacheTooLarge`), and `ir.jit.Cache.init` refuses more than
  `max_size` (a guard for any other caller); tests in cli.zig
  and jit.zig. The usage line in main.zig does not state the bound.
  - ci.py's finish: a pull request from a fork has a read-only token,
    the comment's POST is refused, exit 3 with every check passing; the
    comment it edits is any that holds the marker, whoever wrote it.
    *Not verified* -- RW-1's run of the Action on GitHub settles it.
    *Done (2026-12-08).* `ci.comment` (out of `finish`): an HTTP 403 on
    the comment is a warning on stderr, a line in the step summary and
    `comment.refused: 403` in result.json, and the exit code stays the
    checks'; any other failure is still exit 3. The comment edited must
    carry the marker and be the token's user's (`GET /user`) or, when
    the API will not say (an Actions token), a Bot's. docs/ci.md says how
    fork pull requests behave (and `pull_request_target`'s catch).
    Tests: test_ci.py (author choice, 403 against a network error) and
    ci_check's `post` (a person's comment quoting the marker left alone,
    the fake API refusing GET /user as GitHub does) and new `fork` case
    (writes refused: exit 0). Still unverified against GitHub itself:
    that is RW-1.
  - tools/setup.sh:90, 102: under `set -e` the "no wheel or tarball for
    this host" messages never print.
    *Done (2026-12-08).* `pick_wheel` and `pick_tarball` return 0 when
    they find nothing (their last `[[ -f ]] && ...` made the `$(...)`
    assignment fail and `set -e` exit first). Test:
    python/tests/test_setup_sh.py (an empty directory, a missing wheel, a
    missing tarball: exit 1 with the message).
  - `--console-input`, `--state-dump`, `--no-defer` and `--teleport`
    are parsed (cli.zig) and appear in no usage text or doc; main.zig:16
    still calls ladybug "a hypervisor".
    *Done (2026-12-08), with ST-13.* `--state-dump` and `--no-defer` have
    usage lines; `--console-input` (fuzz's) was in `fuzz --help` already
    and is now in docs/cli.md with every other option; `--teleport` is
    not an option -- cli.zig's tests use it as the unknown one, and it is
    refused. The first line says "a firmware emulator (and an x86 KVM
    hypervisor)", and `--jit-cache`'s line says "at most 2047". ST-13's
    tests keep the class closed: an option parsed and missing from the
    help or docs/*.md fails `zig build test`.

Looked at and found sound, so the next audit starts elsewhere: snapfile
parsing; the optimiser's folds against `evalScalar`; the JIT's inline ops
against the threaded form, link cutting and `TbRef` serials; the ctypes
signatures against ladybug.h; the Action's `run:` steps (inputs through
env, none through `${{ }}`); `require`'s siblings rule, bytecode loading,
hostio paths; restore then run giving an uninterrupted run's
`--state-hash`. Not looked at: the frontends' instruction semantics (the
gate's own ground), session.zig's reset between runs, timeline, snaptree,
most of capi.zig.

*BUG-2..5 merge gate (2026-12-08, Debug of 1848912's tree against the
ReleaseFast reference of bddc64a, its own ReleaseFast as {fast}):* 1
failed, 0 skipped -- snapshot's netduinoplus2 t_except restore came back
empty (RW-1's recurring empty restore, above; not reproducible alone or
under load). Everything else passes, 143 jobs: trace, trace-opt1,
trace-defer 123 of 123, corpus 123 of 123, tracejoin 124 (with
inject/hot-callee), jit 246, arch every suite full, mcp 28, fork 15,
every kernel fingerprint and QEMU console, the two new armv8 console
checks.

*ST-8, ST-9, BUG-6, ST-12, ST-13 merge gate (2026-12-09, Debug of
3c568de's tree against the ReleaseFast reference of cbd19c7, its own
ReleaseFast as {fast}):* 0 failed, 0 skipped. unit, gen-tables 7/7
(with capi-py), corpus 123 of 123, trace 123, snapshot 123 restore
exactly, tracejoin 124, jit 246, agent 17 (with the boot-stop case),
arch every suite full, every kernel fingerprint and QEMU console.

*ST-11, ST-14, ST-15 merge gate (2026-12-09, Debug of 6a93470's tree
against the ReleaseFast reference of cdfde4e's behaviour, its own
ReleaseFast as {fast}):* 0 failed, 0 skipped -- with the new `fmt` and
`proc` checks; corpus 123 of 123, trace 123, snapshot 123, tracejoin
124, jit 246, every fuzz and disas diff, every kernel fingerprint.

**Structure (ST-8..15), what the audit found repeated.** As M31's: no
behaviour change, every trace, snapshot and fingerprint the same against
a ReleaseFast build of the code before. The first five are small and
each closes a class of the bugs above; the rest when their files are
next changed.
- **ST-8. The C API in one place.** 55 `lb_*` functions and 5 structs
  are written by hand in capi.zig, include/ladybug.h and
  python/ladybug/_capi.py. The plugin header and the KVM ABI each have
  a `@cImport` verifier; ladybug.h has none (tests/capi links by name
  and cannot see a wrong type). Add capi_abi_verify, and generate or
  check _capi.py from the header in the gate's gen-tables check.

  *Done (2026-12-08).* `src/capi_abi_verify.zig`, in `zig build test`
  beside the plugin verifier: `@cImport`s ladybug.h and, at compile
  time, holds the set of `export fn`s equal to the header's `lb_*`
  functions, each one's parameter count, parameter and return types,
  the five structs (size, align, each field's name, offset and type,
  through the console and hook callbacks), the four enums' values
  against their `LB_*` constants, and `LB_API_VERSION`. Every mismatch
  is listed in one compile error. The exports are not `pub`, so no other
  file can name them: their signatures are read from capi.zig's source
  (`export fn` at a line's start; `sources` lists the files, so an
  export moved to another file needs adding there -- the check then
  says "declared in ladybug.h, not exported") and each type in them is
  resolved by the compiler as a builtin or a `pub` decl of capi.zig.
  Making the exports `pub` would let it take them by name; left to after
  the runs restructuring that owns capi.zig. Proved able to fail: with
  ladybug.h edited (lb_run_to's max_insns `uint32_t`, lb_stop's
  `is_fault` `long`, lb_hook_options' `reads` `long`, lb_dataflow_end
  replaced by a new `lb_new_thing`, LB_HOOK_STOP 6) and capi.zig's
  lb_breakpoint_add taking a `u32`, the build failed listing all six
  (and the structs reached through them); restored after.
  `_capi.py` is checked rather than generated (its library search, the
  version-2/3 optional declarations and the Python names read better by
  hand): `tests/firmware/capi_py_check.py`, run by gen-tables as
  `capi-py`, parses the header (the C it uses; anything else is a
  failure), runs `_declare` against a recorder and compares every
  function's restype/argtypes, every Structure's fields (`from` is
  `from_pc`) and every `LB_*` constant; on LP64 `c_size_t` and
  `c_uint64` are one class, so those two cannot be told apart. Proved on
  scratch copies: a wrong argtype, a wrong field type, a callback's
  wrong argument, a missing declaration, a wrong constant, a header
  function _capi.py lacks -- each reported, exit 1. Mismatches found:
  none between capi.zig and the header; one in _capi.py,
  `LB_API_VERSION = 2` against the header's 3 (unused by the bindings;
  its docstring said everything was declared against version 2 though
  version 3's functions are) -- now 3. No behaviour change.
  *Proofreading (2026-12-09), two leniencies, neither hiding a mismatch
  today:* capi_abi_verify.zig:177 lets any 32-bit Zig integer match a C
  `unsigned` whatever its sign (the header has no plain `unsigned`;
  enums are checked value by value), and `usize` matches `uint64_t` on a
  64-bit host; capi_py_check.py cannot see a `size_t`/`uint64_t` swap
  (shown: lb_mem_read's two swapped in a copy of the header, still
  "agree") and checks only the `LB_*` constants _capi.py defines.
- **ST-9. Core snapshot code derived.** The seven cores each list their
  state three times (the struct, save, restore: a/cpu.zig:340-432,
  riscv/cpu.zig:447-492, mips/cpu.zig:230-267, ...). A comptime field
  copy with a per-core `afterRestore`, and a comptime test that every
  `Cpu` field is in `Core` or in a named not-state list. `Core`'s layout
  unchanged, so the snapshots are.
  *Done (2026-12-08).* src/emu/snapcopy.zig: `Copy(Cpu, Core, spec)`
  copies each `Core` field to and from the `Cpu` field of its name and
  type; `spec.custom` names the `Core` fields the core's `saveCustom`
  and `afterRestore` handle (A's VIC and GIC bytes, A64's GIC, x86's
  fw_cfg and chipset state, Xtensa's SoC), and `afterRestore` runs after
  the copy for what is derived (caches flushed, `stop`/`redirect`
  cleared, flags re-derived) -- each core's former restore tail,
  unchanged. `check` fails the build, naming every offender, unless
  each `Cpu` field is in `Core` or in `spec.not_state` (each entry
  commented with why: configuration, a cache, an engine poll, a flag
  raised and consumed inside one block), no name is stale, and each
  plain `Core` field has a `Cpu` field of its type. It runs wherever
  `saveCore`/`restoreCore` is compiled and in a test per core ("Core:
  every Cpu field is in the snapshot or named as not state"); the
  helper's own test is in snapcopy.zig. No `Core` declaration changed:
  layout hashes and snapshot bytes are the reference build's: against a
  ReleaseFast build of cbd19c7, unit, corpus (123), trace, determinism,
  snapshot, snapfile, snaptree, revcheck, mcp, fork and arch pass on
  Debug; snapboot (8 identical) and eight kernel fingerprints (Malta
  both orders, RV32, RV64, x86, Xtensa, A64 secure chain, A32 SMP) on
  ReleaseFast. Classifying found:
  - **A64 `excl_hi` is guest state not in `Core`** (a real bug, not
    fixed: it changes `Core`'s layout and hash). LDXP keeps its second
    doubleword there for STXP's compare (`hExclHiCheck`); a snapshot
    between the two restores the monitor armed but `excl_hi` as the
    restoring core had it, so the STXP fails where the uninterrupted run
    succeeds. Test: a64/cpu.zig "snapshot: excl_hi ... fails the STXP"
    (uninterrupted w4 = 0; restored w4 = 1; restored plus `excl_hi` w4 =
    0) -- it pins today's behaviour and flips when `Core` gains the
    field. The fix is one `excl_hi: u64` in A64's `Core` and dropping it
    from the not-state list; it moves `core_layout`, so old A64
    snapshots are refused: a decision for the format's owner.
    *Fixed (2026-12-08, by the orchestrator):* `excl_hi: u64` is in A64's
    `Core` and off the not-state list; the test now wants w4 = 0 after
    the restore. A64's `Core` layout hash changes with it, so A64
    snapshots written before are refused as written by another layout
    (no file in the tree is one; nothing re-recorded).
  - MIPS `eret_clock` (the clock after an ERET, read by the next
    `beforeBlock`) looked like one, but a budget stop comes after that
    boundary's `beforeBlock` (`resume_at = after_before`), which forgets
    it: no snapshot holds one (test: mips/cpu.zig "snapshot: eret_clock
    is forgotten ..."). A run that ends at the block's end before the
    next `beforeBlock` (input exhausted) could still lose it; not shown.
  - RISC-V `qtlb` (the model of QEMU's softmmu TLB that decides when
    `gpa_fault` is cleared) is flushed by a restore, as before, as QEMU's
    loadvm flushes its TLB; an uninterrupted run keeps it. A difference
    in htval/mtval2 after a restore would need a TLB hit on an access
    that still faults; not shown, left as it was.
  - Xtensa `Cpu.yielded` is never read or written (the yield is
    `regs.yield_due`): dead, listed as not state; remove when the file is
    next changed.
- **ST-10. One predicate for who must see a boundary.** `chain_quiet`,
  `traceUsable`, `needsExact` and `ir.trace.touches` are four lists kept
  by hand (BUG-2 is one of them missing an entry); and five cores mirror
  `beforeBlock` in `quietBoundary` under a comment asking for "the same
  tests, in the same order" (mips/cpu.zig:582 and 612, riscv/cpu.zig:1115
  and 1156) -- one `pendingWork(now)` per core that both come from.
  Trace-critical: alone, behind the full gate.
  *Done (2026-12-08).* Engine: `watchers(any_insn_hook)` is the one list
  of what wants every instruction boundary (tracing and the retire
  observer, taint, cmplog, breakpoints, the debugger; an `on_insn` hook
  at all when asked) and every block boundary (coverage, the block hook,
  the pc hook, `stop_at`); `needsExact` (with the per-block hook test,
  the budget and the exact-time deadline), `traceUsable` (with the
  device and core deadlines) and `chain_quiet` (with the MMIO models,
  which only the loop's per-block inference needs) read it. Cores:
  mips, riscv and x86 have one `pendingWork(now)`; `quietBoundary` is
  its negation (noting the time), and `beforeBlock` returns at once,
  having noted the time, when it is false -- so a test missing from it
  is missed on every run, where the gate sees it, rather than only where
  machine code chains. (Each was checked to be a no-op path in the old
  `beforeBlock` under the same conditions.) Not done, and why: the
  ARM A and A64 `quietBoundary` answer a narrower question, valid only
  at a direct exit (an interrupt cannot have become deliverable there,
  since MSR, CPS and exception returns end their block otherwise), and
  do not test the IRQ/FIQ lines or `wfe_due` at all, so `beforeBlock`
  cannot return early on them without changing what it does after an
  `exit_tb`; they keep their own test. The ARM M, Xtensa cores have no
  `quietBoundary` (they do not chain). `ir.trace.touches` is not the
  same question (which IR ops could reach a device or code tracking, not
  what is attached to the run) and stays its own list, with BUG-2's
  `.cmpxchg`. Finding, not fixed: ARM A's and A64's `beforeBlock` clear
  a passed `wfe_due` even while awake, which a chained boundary does not
  (`quietBoundary` does not test it, and `quietUntil` drops a passed
  one), so a core woken early from WFE that then runs chained past the
  deadline still holds it; a later WFE with no event stream (which does
  not set `wfe_due` anew) would then see it at its next boundary and
  wake at once, where the loop alone would have cleared it. By reading,
  not run. No trace, snapshot or fingerprint moved (checks in the
  commit).
- **ST-11. The gate's process runner.** 43 scripts in tests/firmware
  make 141 direct subprocess calls, about 20 with their own `run`;
  agent_check, hle_check, library_check and agent_trial_check carry
  the same `run` and `jrun`; qemu_oracle.py is used by the oracle
  scripts only. One helper (the timeout, the kill, BUG-1's verdict),
  the six tools/*_fuzz_diff.py (3.6k lines, each its own image writer,
  runner and compare loop) and the disas diffs on a shared harness so a
  new ISA's fuzzer is its generator.
  *Done (2026-12-09).* `tests/firmware/proc.py`: `run` (subprocess.run
  under `timeout -s KILL`, captured, or to files/handles; `raises=True`
  for the callers that reported subprocess's TimeoutExpired as a
  timeout), `call`/`jcall` and `ladybug`/`ladybug_json` (the old
  `run`/`jrun`), `popen` (a watchdog that SIGKILLs the process itself,
  so `p.kill()` still reaches it), `split_trace` (an `emu --trace`'s
  pc= lines to a callback, the rest kept, stdout read beside it), and
  `SKIP`/`skip(why)` (BUG-1's exit 77). Every subprocess in
  tests/firmware/*.py goes through it -- the ~20 private runners are
  gone (agent, hle, library, agent_trial, ghidra, io, package,
  fuzz_boot, fuzz's) and the ~45 calls with no timeout have one
  (snapshot_check's `emu`, tracecheck's `run_one`, fastmem, instr,
  replay, the readers, render, drcov, memwatch, soak, bench.py's builds
  and runs, the builds and `--help` probes); qemu_oracle.py keeps its
  own deadline loop, percommit.py's `run_job` is unchanged. 39
  `print(...); return 77` became `return proc.skip(...)` and 8 bare
  ones `proc.SKIP`, output identical. Its test is the gate's new `proc` check (`proc.py
  --self-test`: capture, the kill at the timeout for run/popen/
  split_trace, raises, decoding, JSON, both pipes drained, 77).
  `tools/fuzzdiff.py` (machine file, image writer, `emu_trace`, the
  compare-by-address loop, `Tally`, `unicorn_campaign`) carries
  a32/a64/thumb_fuzz_diff.py, now an instruction generator, a unicorn
  stepper and an `Isa` table each; `tools/disasdiff.py` (`listing`,
  `parse`, the five-way `Tally`) carries the a64, mips, riscv and x86
  disas diffs. Same output and exit status before and after, byte for
  byte, at fixed seeds: thumb (seed 1 v7m, 7 v6m, 3 --fp, 5 v8m), a64
  (1; 2 --mem; 3 --fp; 4 --simd; 5 --crypto), a32 (1; 2 --thumb; 1
  --max), x86 fuzz (1; 3 --mem --mode 16; 2 --sse), mips fuzz (1; 2
  --mips16; 4 --mem --branch), riscv fuzz (1; --oracle qemu --fp,
  --trap, --hyp), every disas diff at the gate's arguments.
  Not done: mips, riscv and x86_fuzz_diff.py keep their own compare
  loops (lockstep against unicorn, QEMU trace files, MIPS16 layouts --
  not the address-matched loop the ARM three share) and only their
  runner moved to proc (with a timeout where riscv's unicorn path had
  none); xtensa_disas_diff.py (objdump, line-by-line) likewise. The
  scripts under tests/firmware/{linux,mips,arch,x86,io}/ are not
  converted (not this item's files). Nor BUG-1's structured verdict
  file: proc gives the skip, not a per-case count.
  Found: thumb_fuzz_diff.py --fp --seed 3 --programs 30 has one program
  differing, `vcvt.f32.u32 s14, s14, #9` one ulp from unicorn's
  (4aa2ff96 against 4aa2ff97; the same before this change; no gate
  check runs --fp; not investigated -- unicorn's QEMU or ours).
  *Proofreading (2026-12-09):* clean; two low notes, not acted on.
  tracecheck's split_trace, trace_render_check and trace_reader_check
  ignore the exit code as before, so a run the new watchdog kills shows
  as a trace mismatch, not "timed out" (still a failure; before it hung).
  instr_check's drcov run now has 600 s against a 150 s estimate on
  Debug: about 4x headroom under a loaded gate.
- **ST-12. One run composition.** main.zig's `emuRun` (803-1504) wires
  the trace tee, coverage, profile, snapshots, HLE, scripts and gdb
  around Session.create; capi.zig:527 builds a parallel stack, and
  fuzz_cli.zig:83 and triage.zig (953, 1519) again. One composition in
  src/frontend/ with one exit path (BUG-6), which is also ST-1's "main's
  dispatch" left undone.
  *Done (2026-12-08).* `src/frontend/emu_run.zig` (`ladybug.emu_run`):
  `command` (parse, `--json`'s wrapper), `run`, and `Run` -- every part
  emuRun built is a field (set up in `setup`, in the old order), the
  run's three ways (plain, debugger, GDB stub) are `go`, and `finish` is
  the one way out of a stop; `deinit` takes down what `setup` got to,
  in the old defers' order. The `hle_live` global is gone (the run holds
  it). main.zig keeps the dispatch and the KVM commands (`run`, `info`,
  `snapshot`, `kvmcheck`) and calls `emu_run.command`; 820 lines left it.
  Shared with the other runs: `readSnapshot` and `startPcKnown` (fuzz_cli,
  the same messages), `addMarkers` (fuzz_cli), `coverageModules` and
  `coverageHook` (capi's `lb_coverage`: it had its own copy of both), and
  `loadSvd` (capi's `lb_report_enable`, the same messages). capi.zig
  regions changed: `lb_coverage`, `lb_report_enable`, its two coverage
  callbacks removed, one import. Not shared, and why: triage.zig's
  session (953) is a static lift with every output discarded and no run
  (the 1519 one is a test); fuzz_cli's sanitizer setup keeps its own
  `Extras` (it shares the calling convention with `--cmplog`); the C
  API's run (`lb_run` and its hooks) is a driven session, not a
  composition to share. The rest of "main's dispatch" (disas, trace,
  snapshot, info, kvmcheck, run) stays in main.zig: each is one function
  over the library and moving them is renames only, left for ST-14 (the
  KVM ones go to src/kvm/ there). No behaviour change: text and JSON
  byte for byte, every trace against cbd19c7's reference. Gate (Debug
  against cbd19c7's ReleaseFast, -j 4): corpus 123/123; trace,
  trace-opt1, trace-defer, snapshot, snapfile, reader, render, revcheck
  122 of 122; tracejoin 124, jit 246; determinism, instr, replay,
  memwatch, gdbstub 11, formats, hazard, run-c, run-lua, fuzz 17,
  fuzz-boot 3, fuzz-bugs 16, agent 17, mcp 28, hle 19, identify 34,
  triage 17, analysis 23, fork 15, python 148, arch every suite: 0
  failed, 0 skipped.
- **ST-13. Options from a table.** cli.zig's parseEmu, parseFuzz,
  parseDisas and parseRun are if-chains (94 string compares), the usage
  a 250-line literal in main.zig; nothing ties them or the docs
  together (BUG-7's four options). A table per subcommand that gives
  the parser, the help (text unchanged) and a docs check.
  *Done (2026-12-08).* cli.zig: `emu_table`, `fuzz_table`,
  `disas_table`, `run_table`, each row an option's spellings, whether it
  takes a value, its setter (most from `Set`: a switch, a string, a
  number, a list) and its usage lines; `take` is the parser's one loop,
  `helpText` the help. `parseEmu`/`parseFuzz`/`parseDisas`/`parseRun`
  keep their positional and cross-option rules (and `run`'s `-` as an
  image), so every error and diagnostic is the one it was. `disas
  --arch`'s words are a table too. main.zig's usage is its command list
  plus `cli.options_usage`; `fuzz --help` is `cli.fuzz_usage`. Both
  texts are byte for byte the old ones (diffed against cbd19c7's
  binary) but for BUG-7's lines (below) and `disas --json`, which the
  help never listed. Tests in cli.zig: every name a table parses is in
  its help, and in docs/*.md (read at test time; the new docs/cli.md is
  the page that lists them all, with where each is said in full); the
  tables parse as the chains did (`-d`, `--jit`/`--no-jit`, `--no-defer`,
  the disas words, `run`'s `-`). The other commands' few options
  (`trace`, `kvmcheck`, `info`, scaffold's, triage's, ...) are not in
  tables: their parsers are small and in their own files. Gate (Debug
  against cbd19c7's ReleaseFast, -j 4): corpus 123/123; trace,
  trace-defer, snapshot, render, revcheck 123 of 123; tracejoin 124, jit
  246; instr, replay, gdbstub 11, formats, fuzz 17, fuzz-boot 3,
  fuzz-bugs 16, agent 17, mcp 28, hle 19, analysis 23, fork 15, python
  148, a64-disas, x86-disas: 0 failed, 0 skipped.
- **ST-14. The KVM half under its own name.** core/{machine, snapshot,
  devices, mem}.zig, core/devices/, arch/x86_64.zig and
  frontend/debugger.zig (about 4k lines) are M1-M4's hypervisor behind
  the emulator's general names (the emulator's machine is
  machine_file.zig and emu/system.zig, its snapshot emu/snapfile.zig).
  To src/kvm/, renames only; main.zig, core/x86_kvm.zig and
  x86/kvm_state.zig are all that touch it.
  *Done (2026-12-09).* `git mv` to src/kvm/: machine.zig, snapshot.zig,
  devices.zig, devices/{serial,debug,signal}.zig, mem.zig and
  x86_64.zig; only their imports changed. Three users outside the list
  above: core/loader.zig (`Image.loadInto(*GuestMemory)`, called only by
  kvm/machine.zig; the type now comes from kvm/mem.zig), frontend/cli.zig
  (`run`'s options are kvm/x86_64.zig's `CpuMode`, `BootLayout`,
  watchpoints) and tests/guest.zig (through root.zig's names, which are
  unchanged: `ladybug.machine`, `.snapshot`, `.devices`, `.mem`,
  `.arch`). frontend/debugger.zig is not the KVM's alone: emu_debug and
  the GDB stub use its parser, `Target`, `replOn`, `execute` and
  `EMU_HELP`, so it stays; its KVM part (`MachineTarget`, `repl`, the
  snap/restore helpers, ~170 lines) moved verbatim to
  src/kvm/debugger.zig (`ladybug.kvm_debugger`). `HELP` (the KVM REPL's
  list) stays beside the parser and its test. main.zig's KVM commands
  moved verbatim to src/frontend/kvm_cli.zig (`ladybug.kvm_cli`):
  `cmdRun` (now given the usage text, as `emu_run.command` is),
  `cmdInfo`, `cmdKvmcheck`, `kvmOnly`, `reportDevices`,
  `explainMachineError`, and the KVM half of `snapshot FILE`
  (`cmdSnapshotKvm`; `snapshot info/diff` of an emulator snapshot stay in
  main.zig's `cmdSnapshot`). frontend/ rather than kvm/: they parse
  options and write `--json`, and src/kvm/ stays the library.
  core/x86_kvm.zig (KVM to the interpreter) stays in core/. Help, usage,
  `run`/`info`/`kvmcheck`/`snapshot` diagnostics and `run -i` byte for
  byte cdfde4e's (diffed). AGENTS.md's layout and README.md's file list
  updated. Gate (Debug against cdfde4e's ReleaseFast, -j 4): unit;
  corpus 123/123; trace 123 of 123; x86-kvm 11/11; arch x86 14/14;
  x86-seabios; x86-disas; x86-fuzz, -mem, -32, -16, -sse, -sse-mem;
  gdbstub 11; package; python 148: 0 failed, 0 skipped.
- **ST-15. Smaller.** A comptime mixin for what every cpu.zig repeats
  (`stop`, `redirect`, `sleeping`, `takeStop`, `resyncClock`, ...: 69
  trivial contract functions over seven files, the timebase mapping in
  each frontend.zig), with ST-7's splits. `zig fmt --check` clean (21
  files fail today, not the three M31 named) in one formatting-only
  commit, then a gate check. `-Dfrontends=` for developer builds
  (session.zig instantiates the engine for 11 frontends), if a
  measurement says the edit-compile loop gains.
  *Done, the mixin (2026-12-09).* src/emu/cpumixin.zig: `Mixin(Cpu)`
  holds the functions every core wrote the same way, and a core names
  each it takes (`const mix = emu.cpumixin.Mixin(Cpu); pub const
  takeStop = mix.takeStop;` -- Zig 0.16 has no `usingnamespace`), so
  the declarations, their names and signatures are the contract's as
  before and contract.zig is unchanged. 149 definitions over the seven
  cores became aliases: `takeStop`, `redirected`, `takeTbFlush`,
  `takeRemap`, `takeYield`, `exceptionTimed`, `stateBytes`,
  `trapUnalignedPtr`, `exitRequestPtr`, `monitorPtr`, `lastRetiredPtr`,
  `helpers` (each core's `helper_table` is now `pub` for it),
  `setClockHook`, `exactTime`, `resyncClock`, `isSleeping` (a bool
  `sleeping` or an enum's `!= .awake`, chosen at compile time),
  `sleepStop`, `hasQueuedWork`, `traceFlags`, `writeTrace` (the core's
  `formatTrace` with its `traceFlags`, 0 without), `saveCore`,
  `restoreCore`, and the helpers' private `from`, `stopWith`,
  `syncClock`, `hClockSync`. A script checked each removed body against
  the mixin's before folding it; a core-specific doc comment (what QEMU
  counts in `exceptionTimed`, what flushes in `takeTbFlush`) stays on
  the alias. Kept, because they differ: M's `resyncClock` (also
  re-anchors the trigger) and `sleepStop` (fault loop, halt or WFI), A's
  `sleepStop` (halt vs WFI/WFE); MIPS's and Xtensa's `traceFlags` (always
  0); Xtensa's `exactTime` and `syncClock` (its configuration is
  `opts`); RISC-V's, Xtensa's and x86's `hClockSync` (never calls the
  hook). Not folded though alike: `regSink`/`irqSink` and
  `clockSyncHelper` (they name file-private `regSet`, `irqLine`,
  `HelperId`, as many lines to pass in as to keep; RISC-V's and Xtensa's
  `irqSink` differ anyway), MIPS's and x86's `quietBoundary` (calls a
  private `pendingWork`), M's and A's `hWfi` (an instruction's helper).
  The timebase: `emu.cpumixin.timed(Config, desc.timebase, .{...})` in
  each frontend sets whichever of `tick_ns`, `count_hz`, `boot_ticks`,
  `exact_time` the configuration has; without a timebase the
  configuration's defaults, which are the values the frontends wrote
  (RISC-V's `time_hz` renamed `count_hz` for it; x86's `tsc_boot` stays
  explicit -- x86/kvm_state.zig reads it -- and its `exact_time` defaults
  true as before). Net -537 lines in src/arch (cpu.zig -517, frontends
  -20) for 220 of mixin plus 170 of its tests. Tests: cpumixin.zig
  "Mixin: ..." (each function on a stand-in core, and its signatures
  through `contract.cpuProblems`) and "timed: ..."; contract.zig's
  "every shipped frontend meets the contract" unchanged. No behaviour
  change, against a ReleaseFast build of cdfde4e: unit, corpus (123),
  trace, trace-opt1, trace-defer, determinism, snapshot, snapfile,
  revcheck, tracejoin, jit, fork and arch pass on Debug; on ReleaseFast
  the kernel fingerprints malta, riscv (RV32), x86, xtensa, a64-secure
  and a32-smp agree. Not done: `-Dfrontends=` (no measurement taken) and
  the `zig fmt` commit (the orchestrator's).
  *`zig fmt` done (2026-12-09, by the orchestrator, after ST-11/14/15
  merged):* 28 files (none generated) in one formatting-only commit; a
  gate check `fmt` (`zig fmt --check src build.zig`, in the quick tier)
  keeps it, shown failing on an unformatted line. `-Dfrontends=` not
  measured, not done.
- *Not now:* one contract for the built-in SoC and interrupt-controller
  devices (Xtensa has a `Soc` object, RISC-V keeps ACLINT, PLIC and the
  ESP32-C3's matrix in `Cpu`, x86 registers 20 port devices from
  cpu.zig, ARM stores the GIC as bytes in `Core`). Moving state out of
  `Core` changes the layout hashes: a snapshot version of its own, with
  ST-7's riscv/cpu.zig split.

**Reach (RE-4..7), RE-3's not-done.**
- **RE-4. Scaffold's first round, and the two refusals.**
  - Scaffold wires every library model of the part's family on the first
    round, or with `--triage` the ones the static device map names,
    instead of only the devices the run reached (the RP2040 took six
    rounds, one stuck poll each). A model no access reaches costs
    nothing at run time; the machine file says which were wired by
    reach and which by family, so a reader can prune.
  - `ladybug disas` of an ELF prints its symbols as labels (and
    `--json` carries them); both round-a agents wanted to find a
    function.
  - `"cpu": "cortex-m4f"`, `"cortex-m7f"` and the vendor names are
    accepted as the cores they are, the canonical name in `--json`.
  Judged by the agent bench: the RP2040 and nRF52840 tasks again, rounds
  to the console against RE-3's (six; scaffold, run, scaffold, run).

  *Done (2026-12-09).* Three commits, each with its tests; the agent
  bench itself (tokens) not run -- the effect shown without agents below.
  - *Scaffold's first round.* A new machine (no `--machine`) of a known
    family gets every instance of every library model of the family, at
    its base with the manifest's interrupt and args (the manifest's
    first where two claim an address: an nRF52's TWIM before TWI);
    `--triage` runs triage's static device map in-process and wires only
    the instances a touched register falls in; `--reached-only` is the
    old first round (memory only). Each peripheral in machine.json has
    `"wired": "reach" | "family" | "triage"` (ignored by loading, like
    `comment`; docs/machine-file.md), and scaffold's JSON a per-plugin
    `wired` (still `ladybug.scaffold/1`). Found on the way: "costs
    nothing" was false for the USB and Ethernet controllers -- nrf_usbd,
    stm32_otg, stm32_eth, lan9118 poll their host port every 2000-20000
    instructions from create, touched or not: the nRF52's USBD made the
    bench's Zephyr run 3.5 times slower (7.1 s against 2.0 s for 20M
    instructions). The manifest marks them `idle_cost` and the first
    round leaves them out unless triage says the code touches them (a
    report that sees them wires them). Measured (ReleaseFast, the bench
    images' first-round machines against the same machine with only the
    devices the run touched, --mmio-stats; the binary trace's records
    hashed with each mem record's region index read as the region's
    name, since the arch record's map lists the extra devices by design):
    Zephyr, 21 wired / 8 touched: 3M-instruction trace identical, 20M
    instructions in 2.036 s against 2.035 s (median of 7); RP2040, 22 /
    12: 40M-instruction trace identical, 100M in 0.417 s against 0.418
    s. Rounds to the goal (agent_bench_check's scaffold loop, the
    RP2040's ROM file given as its note says): Zephyr 2 -> 1 (the first
    round now has CLOCK, UARTE0, RTC1, GPIOTE, NVMC, PPI, UICR, GPIO --
    RE-3's round 2 -- plus 13 never touched), RP2040 6 -> 1 (RESETS, SIO,
    CLOCKS, XOSC, WATCHDOG, TBMAN, both PLLs, IO/PADS_BANK0, UART0, TIMER,
    which RE-3's reach loop added over rounds 2-6); each reaches `tick 3
    at 300 ms` at the same instruction as before (29,174; 37,565,132).
    library_check's five targets from the family's first round: PLC, CNC,
    G474, FE310 in 1 round (the reach loop: 3, 3, 4, 4), MicroPython in
    2 (6). Tests: scaffold.zig "a new machine gets every library model
    of its family, or with --triage the ones its code touches";
    agent_bench (both RE-3 goals on round 1), library (a family row per
    target). The checks that test the reach loop itself (agent's PLC,
    agent_trial's first poll, hle, library's stub/library loops, fork's
    stalling machine) now scaffold `--reached-only`.
  - *disas labels.* An ELF's symbols as objdump-style `ADDR <name>:`
    lines before the first instruction at or past each (Thumb bit aside,
    `$t`/`$d`/`.L` left out); `--json` objects get `label` (still
    `ladybug.disas/1`); `--no-labels`. Instruction lines unchanged, a
    label line never has their `ADDR:` form, so the *-disas diffs (flat
    files) and readers of instruction lines are unaffected. Tests:
    disas_labels.zig's two, agent_json's, cli's. The C API's
    `lb_disas_json` gives `label: null` (not done: symbols there).
  - *CPU names.* machine_file.zig's `cpu_aliases`: `cortex-m4f/m7f/
    m33f/m55f`, an SVD's `CM4`..., and parts by prefix (STM32 families,
    nRF51/52/53/91, RP2040/RP2350, SAMD21/51, LM3S, LPC11/17/55, GD32,
    i.MX RT10xx) become the core's own name at parse (M profile only),
    so `--json`, traces and snapshots name the core; an FPU-less part
    (nRF52805/810/811, STM32WL) also gets `"fpu": "none"`. An unknown
    name is still refused, the message listing these too. Test:
    machine_file.zig "a core named with its FPU, by an SVD or by the
    part is the core".
- **RE-5. A bench task that measures the MCP loop.** No agent has used
  an MCP tool in a bench run: the boots take seconds, so a round is
  cheap. Add a task where a round is expensive -- a long boot (a Linux
  or Zephyr image, minutes to the stall) with the fault past a
  snapshot, so `snapshot`, `fork`, `reload` and `reverse` are the short
  way -- and score rounds and wall time with and without the server.
  If agents still do not reach for it, that is the finding: write down
  what they did instead and what the tools would have to offer.
- **RE-6. The library's gaps on the two bench parts.** RP2040: core 1
  (the SIO FIFO and the launch protocol), XIP/SSI with boot2 actually
  running, DMA, then PIO (the state machines as programs, not a stub)
  and USB device. nRF: the PPI to twim/spim/usbd and to a stub,
  channels 20-31 (the fixed ones). Each checked as the library's models
  are: a pinned SDK example to its console, QEMU's or the vendor
  fork's where one models the part, the recorded board's otherwise.
- **RE-7. `ladybug model` beyond replay.** RE-2's draft replays what it
  cannot explain. Recognise, from a recording alone: a countdown a
  write loads (the I2C NBYTES, its TXIS/TC/STOPF then derived, not
  keyed by the writes); a free-running counter sampled on a write (the
  nRF TIMER's CAPTURE into CC, read 15,984 times in the reference
  recording); a compare timer's delay as a function of the value
  written; `--t-scale` for a recorder's own time unit; the interrupt
  number off the M profile. Judged by model_check.py on the existing
  recordings: lines of replay left in each draft, before and after.

**Run for real (RW-1), what was built and only read.** One item, each
line a finding or a pass:
- The GitHub Action on GitHub: a scratch firmware repository with a
  push and a pull request (bdiff against the base, the comment, the
  step summary). Its `uses:` wiring has only been read. Needs the
  user's go-ahead: it creates a repository and runs on their account.
- The aarch64-linux and macOS release builds executed (qemu-user or an
  arm64 container for Linux; macOS needs hardware or a hosted runner
  -- the Action's run can carry it), the Docker image for arm64 and
  with `WITH_ESP=1` built.
- `usbip attach` through the kernel's vhci-hcd (needs root and the
  module: the user's call; documented, never run).
- The `qemu-m:lm3s6965evb` diff of the bdiff app, which hung past 100 s
  for 5000 instructions: why (the app polls a UART QEMU never feeds),
  and `diff` given input or a limit so it reports instead of hanging.
- snapshot's netduinoplus2 t_it restore that came back empty once
  under gate 67's load: the restore alone in a loop under the same
  load (`-j` as the gate's), to make it a timeout with a number or a
  fault with a cause.
  *Again (2026-12-08, the gate after BUG-2..5 merged): t_except this
  time*, "restored trace (0 lines) ... state None retired=None ...
  stop ''" -- the restored run ended before printing anything. Alone
  10 of 10 exact; three whole snapshot checks side by side 369 of 369.
  No timeout in snapshot_check's runs, so not a kill. The check now
  appends the restored run's exit code and last log lines when it has no
  state, so the next one names its cause.
- a64-smp-console as a gate check (EX-6 left it by hand: the `{ref}`
  checks judge the code under test only against a ReleaseFast build of
  the same commit). Settle `{ref}` for all of them -- the gate builds or
  is given a same-commit ReleaseFast for those checks -- and add it.

**Speed (SP-6), retargeted.** "Every Linux boot at 3x QEMU" was missed by
SP-3, SP-4 and SP-5, and SP-5's last experiments measured no gain; at or
under 3x are armv7, the armv8 boots, xtensa and the ESP boards, the rest
3.2-5x. The target is dropped as a milestone's exit condition; the bench
table stays and a regression is still a failure. What is taken up is
speed where ladybug is used:
1. *Measure first.* The lift's share of translation time on the secure
   chain and arm64-kvm (SP-5 item 4 was designed without it), and what
   an arm64 host runs today: the compact interpreter against QEMU on
   the same boots.
2. *An AArch64 JIT backend.* The JIT is x86-64 code, so every arm64
   build (the macOS release, the arm64 Docker image) interprets. The
   same compact form and step calls, a second emitter behind the one
   interface, direct chaining and patched jumps as SP-4/SP-5 made them;
   W^X as macOS requires (MAP_JIT, pthread_jit_write_protect). Exact by
   the same rule: a trace under the JIT is the interpreter's. Checked
   on Linux/arm64 under emulation by the whole gate, on hardware when
   RW-1 has a runner.
3. *One host thread per core, non-exact* (SP-5 item 5), behind an
   option (`"schedule": "threads"`, ST-3's policy), exact the default
   and the gate's. For fuzzing and rehosting on multi-core guests. What
   the cores share made thread-safe or owned by one thread: code-page
   tracking and `peer_written`, the devices and the plugin host (Lua on
   one thread, behind a lock), the interrupt controllers, the exclusive
   monitor as a host cmpxchg, the kicks. Judged by the two-core boots
   to a shell (console content, not timestamps) and their wall time
   against one core's.
4. *Translations cached on disk* (SP-5 item 4) only if 1 says the lift
   is the larger part: the lifted IR keyed by the code bytes' hash, the
   mode and the frontend's version.
Not taken up: the register allocator for a block's temps (SP-5 item 3;
the read-caching experiment found nothing to gain in reloads, and no
profile since argues for the stores).

**Exactness (EX-7), what EX-6 left.**
- *The ESP32's second boot.* The fork's post-reset rounds have budgets
  of 2,173,476, halving (a deadline 34.8 ms on, the length of the warp
  before the reset); ladybug's 6,249,988. Read icount_percpu_budget's
  deadline at that top (break after the reset's own turn, not in it),
  make the rule, then judge kick-all again by the console: today 10
  timestamps differ on `esp-fork-kick-one`, 17 with EX-4's patch. The
  fresh-turn rule stays (EX-6: the fork's traced and gdb runs disagree
  with each other there).
- *`lookup_probes_fetch` on the other frontends.* arm-a and arm-a64
  take a fetch fault in the turn that branched to it, as QEMU's
  lookup_and_goto_ptr; MIPS, RISC-V, Xtensa and x86 still take it at
  the next block, unchecked. A two-hart test per frontend against
  QEMU's turn list, the marker set where QEMU's does the same.
- *Identification registers.* The Cortex-A9's and `max`'s ID registers
  and ACTLR are ladybug's own (only the A15's are QEMU's): take QEMU's,
  t_idregs traced on each.
- Not followed, as EX-6 found: the armv7 turn lists at 19.40G and the
  armv8 budgets at 4.82G are QEMU's main loop racing its vCPU thread
  in host time.

**Coverage (CV-4), on demand only.** Listed so they are not rediscovered,
taken up when an image in hand needs one, each then checked against
QEMU as CV-1..3 were: AArch32 FP16 and the other v8.x additions of
QEMU's `max` (RDM, DotProd, FHM, BF16, I8MM, FCMA, JSCVT, SB), SPECRES
and the system-level ID features; GDMA for SPI2 and I2C slave mode on
the ESP parts, the nRF SPIM3's hardware chip select, octal PSRAM against
the fork; isochronous endpoints, DMA mode and the OTG_HS core, suspend
and remote wakeup on USB; Windows; bdiff across different layouts
without symbols.

**This document (DOC-1).** PLAN.md is over 10,000 lines and its frame is
the port's: the title is "Porting ladybug to Zig", §1 was last rewritten
for M14-M21 and names M22-M26 as next, §6 and §7 still weigh the Zig
version and a container without /dev/kvm. Rewrite §1 for the state
after M31 (the README's claims and the bench table agree with it), §6
and §7 for the decisions and risks that are live (the speed target, the
non-exact mode, what has never run on hardware, the host races
exactness cannot follow); move M1-M21's sections, unchanged, to
`docs/history/plan-m1-m21.md` with a line here per milestone; retitle.
AGENTS.md's "read the milestone you are working in" then means a file
a reader can hold.

**Order.** BUG-1 first and alone, then the full gate; BUG-2..7 in
parallel by area (engine; the parsers; python/; plugins and fuzz), each
with the ST item that closes its class (ST-10 with BUG-2, ST-12 with
BUG-6, ST-11 with BUG-1); ST-8, ST-9 after them, ST-13..15 as their
files come up. Then DOC-1 and RE-4 (small, and RE-4 changes what the
bench measures); RE-5, RE-6, RE-7 and RW-1 in parallel (tests/agent-bench,
plugins/lib, python/ladybug/modelgen.py and the gate's `{ref}` do not
meet); EX-7 alone on the cores, before SP-6; SP-6's item 1, then 2 and
3 one at a time, each benched old against new interleaved in one
bench.py session.

### M33 — Features (proposed 2026-12-08)

What the audit of 2026-12-08 proposed as new, checked against the tree
and against M32 so nothing here is already planned or already there (a
bare-metal heap sanitizer, fuzzing a booted Linux program from a
snapshot, the AFL++ forkserver, I2C/SPI bus devices, USB/IP and the
hardware-recording diff all exist). The user chose six of them
(2026-12-08): those are M33's items, below, each still needing its
design written here before its first commit. The rest follow under
"Ideas only" and are not planned. Each item names what it builds on
and the reference that would prove it, since nothing is done here
without one. S, M, L are rough sizes; the FT numbers are the audit's
and are kept, so they have gaps.

**Planned (FT-1, 2, 5, 7, 12, 13).**
- **FT-1. `ladybug unpack`: update files and filesystems** (M). The
  vendor's update file is where most reversing starts; `inspect` reads
  ELF, HEX, S-records, uImage, FIT, Android boot and raw images with
  the base finder. Missing: TRX and the Broadcom, TP-Link and D-Link
  headers, SquashFS, JFFS2, UBI, CPIO, ESP partition tables and OTA
  images, nRF DFU zips, UF2, MCUboot. Reference: extracted files'
  hashes against binwalk, unsquashfs and esptool on pinned images.
  Every parser under BUG-3's cursor and mutation test from its first
  commit.
- **FT-2. The Cortex-M MPU, then Cortex-R and ARMv8-R (PMSA)** (M).
  No MPU is modelled on any M core (arm/m/cpu.zig:2060; TT reports no
  region), so MPU-enabled FreeRTOS and Zephyr builds and TF-M's
  isolation do not fault as hardware does; there is no R5 or R52.
  Automotive, baseband and storage-controller firmware. Reference:
  QEMU's M-profile MPU and its cortex-r5f and r52, instruction for
  instruction.
- **FT-5. Fuzzing through the peripherals, typed** (M). What the user
  put off in September ("eventually fuzz peripherals"). There is
  `"unmapped": "fuzz"`, `"net"` and `"usb"` with `"fuzz": true`, console
  input and injections. Missing: a stream per modelled bus device (an
  I2C sensor's replies, a SPI flash's contents, an interrupt's timing)
  through plugins/lib/busdev.lua, and structure-aware mutation of each.
  Reference: planted bugs in the firmware/io apps found within a fixed
  budget and seed, as the lwIP overflow is. After BUG-5's sanitizer and
  netdev fixes: a crash has to replay alone.
- **FT-7. The model library wider** (M a family). 69 models over
  STM32F1/F2/F4/F7/L4/G4, nRF51/52, the RP2040, ESP32-C3/S3 and the
  FE310. Next by what devices in the field carry: STM32H7 (the I2C and
  SPI v2 models already claim its layout; RCC, PWR and FLASH are
  missing), F0/L0/U5/WB, GD32, NXP Kinetis, LPC and i.MX RT, SAM D/E;
  and CAN, ADC, DMA and watchdog models. Reference, the library's
  rule: a pinned SDK example to its console, QEMU or the vendor's fork
  where one models the part, a recording otherwise. Beside it (S-M):
  triage's static device map on Xtensa, MIPS and the A profile (today
  "the facts and a note"), which is what RE-4's `scaffold --triage`
  reads; triage_check.py's measure as it stands.
- **FT-12. Linked machines and a radio** (L). Two machines, or one and
  a scripted peer, over UART, CAN, Ethernet, BLE or 802.15.4. There is
  the packet port (a Unix socket, TAP, pcap) and MCP's several
  machines. Missing: one instruction clock over both (deterministic,
  or it cannot be replayed), UART and CAN links, the nRF RADIO, an ESP
  Wi-Fi stub. Reference: Zephyr's BLE and 802.15.4 samples to their
  consoles, the pcaps against Zephyr's own simulated boards.
- **FT-13. Symbolic execution on the IR** (L). "Which input passes this
  check", and the multi-block MMIO waits inference cannot explain.
  M10f chose IR inference over it on purpose, so this is new: values
  that carry expressions, path constraints, an SMT export; taint,
  `--cmplog` and triage's constant evaluator are the start. Reference:
  every solved input replayed concretely reaches its target; angr on
  the P2IM and Fuzzware corpus for coverage.

**Order.** After M32's BUG items (FT-1's parsers start on BUG-3's cursor
and mutation test, FT-5 needs BUG-5's sanitizer and netdev fixes). FT-1
and FT-2 first, in parallel (src/analysis and src/arch/arm/m do not
meet): they widen what can be rehosted at all. FT-7 a family at a time
beside them, the STM32H7 first. FT-5 next. FT-12 and FT-13 are the two
large ones and each gets its design reviewed before any code: FT-12's
shared clock touches the schedule (ST-3's policies, EX-7), FT-13 the IR.

**Ideas only -- not planned.** Nothing below is committed to, ordered or
designed: they are suggestions the audit made, kept so they are not
thought of twice. None is to be started, by a person or an agent, until
the user picks it and it moves up into a milestone with a design.
- **FT-3. RTOS tasks in the debugger, the GDB stub and MCP** (M). The
  stub's threads are cores (gdbstub.zig:497); a FreeRTOS, Zephyr or
  ThreadX task is not one. Task lists, a backtrace per task, "which
  task wrote this" for the last-writer query, a `tasks` MCP tool.
  Builds on triage's RTOS and version findings, identify's signatures
  and the sanitizer's allocator hooks. Reference: the agent bench's
  pinned Zephyr 3.7.1 and FreeRTOS V11.1.0 images against GDB on QEMU
  with the projects' own thread-awareness scripts.
- **FT-4. Debug output channels** (S). Much field firmware logs only
  over SEGGER RTT or ITM: find the RTT control block and serve its up
  and down buffers as a console, ITM stimulus ports as console output
  (ITM/SWO is an import format for recordings today, docs/hw-trace.md),
  semihosting on RISC-V. Reference: QEMU's semihosting consoles; RTT
  against a board's recording (`diff --ref hw:`).
- **FT-6. Fault injection (`ladybug glitch`)** (M). Secure boot and
  readout checks under an instruction skip or a bit flip in a fetched
  opcode, a register or a load, over a window, from a snapshot per
  attempt, the outcomes classified, `--json`. Builds on forks, `on_pc`
  (which can skip an instruction) and `inject.RegSink`. Reference: a
  pinned bootloader with a compare known to fall to a skip, the
  campaign deterministic, and a published glitch simulator's results
  on the same image.
- **FT-8. MCP resources, prompts, progress** (S). `resources/list` and
  `prompts/list` answer empty (mcp.py:2068). The console, the MMIO
  report, the machine file and the snapshot tree as resources, the
  rehost skill as a prompt, progress and cancellation on a long `run`,
  `fuzz` or `compare`. After RE-5, which says whether agents use the
  server at all. Reference: protocol conformance cases in the mcp
  check, and the bench's rounds before and after.
- **FT-9. Components and known-vulnerable versions** (S). triage finds
  the RTOS, SDK, libraries and compiler with versions. Missing:
  CycloneDX or SPDX output, an advisory table shipped with the release
  (no network), a `ladybug ci` check kind. Reference: pinned builds of
  known versions give exactly the expected component list.
- **FT-10. A harness proposed** (M). Rank entry points from `dataflow`'s
  taint sources and identify's receive and parse functions, and write
  the injection block and the seeds for `fuzz --start pc=SYMBOL`; done
  by hand today. Reference: on the io apps and the P2IM images the
  proposed harness finds the planted crash within the hand-written
  one's budget.
- **FT-11. A Debug Adapter Protocol server** (M). Reverse debugging
  from an editor: step back, reverse continue, the last writer as a
  data breakpoint, a peripheral register view from the SVD
  (analysis/svd.zig). Builds on the debugger's reverse execution and
  the timeline. Reference: a scripted DAP client against the GDB
  stub's answers on the same run.
- **FT-14. Frontends by what the field runs** (L each). MIPS64 and
  big-endian ARM kernels (routers), then AVR; PowerPC e200/VLE and
  TriCore (automotive); MSP430. docs/frontends.md has the contract and
  the checklist. Only those QEMU runs can be held to the standard: it
  has MIPS64, AVR, PowerPC and TriCore, no MSP430 upstream.

## 5. Lessons carried over

These cost real time to find the first time. They are not obvious from the KVM
documentation, and they should not have to be rediscovered.

- **`kvm_segment.limit` is the scaled byte limit, not the raw descriptor
  field.** KVM does `if (var.g) var.limit >>= 12` when it builds a descriptor,
  so a flat segment is `limit = 0xffff_ffff, g = 1`. Firecracker passes
  `0xfffff` and gets away with it only because 64-bit mode ignores segment
  limits; that shortcut breaks in 32-bit protected mode.
- **Do not create the in-kernel irqchip by default.** With it, `hlt` blocks the
  vCPU in the kernel; without it, `hlt` comes back as `KVM_EXIT_HLT`, which is
  what an RE tool wants. Keep it behind `--irqchip`.
- **Identity-map past the end of RAM, on purpose.** A mapped page over a hole
  produces an MMIO exit that can be answered and logged; an unmapped one
  produces a page fault the guest cannot survive with no IDT. Clamping the map
  to RAM size silently breaks every MMIO feature.
- **A `#BP` exit reports `debug.pc` at the `int3`, not after it.** So RIP needs
  no adjustment when reporting a breakpoint — but the original byte does need
  restoring before resuming.
- **Re-arm a stepped-off breakpoint before any early return** in the `#DB`
  handler. A watchpoint firing on the same instruction otherwise leaves the
  breakpoint permanently disarmed.
- **`KVM_RUN` returning `EINTR` is a normal exit**, with `exit_reason` already
  set to `KVM_EXIT_INTR`. Treat it as success.
- **`KVM_GET_SUPPORTED_CPUID` returns `E2BIG`** on hosts with more leaves than
  the buffer holds, writing the count it needs into `nent`. Grow and retry, or
  the guest gets no CPUID at all.
- **Set the TSS and identity-map addresses before creating any vCPU**, and put
  them outside guest RAM. Intel hosts without unrestricted guest mode need
  them, and they cannot be set later.
- **An empty IDT is a feature.** Unhandled exceptions become triple faults,
  which surface as a clean stop with registers instead of vanishing into a
  handler.
- **An exit budget does not bound time.** `max_exits` is checked between exits,
  and a guest spinning in `jmp $` produces none. What stops one is a signal:
  `KVM_RUN` returns `EINTR` and the loop notices. Do not let `run()` clear the
  interrupt flag on entry, or a Ctrl-C that lands a moment early is swallowed.
- **Zig will not let a local shadow a method name**, which is a real nuisance
  for `regs`/`sregs`. Naming the accessors `getRegs`/`getSregs` to match the
  vCPU wrappers reads better than renaming every local anyway.
- **Flush device output before printing a stop summary.** The guest writes to
  a buffered stdout and ladybug to stderr; without a flush the guest's last
  line lands *after* "guest halted", which reads as though it never ran.
- **`objcopy -O binary` bases the output at the lowest allocated section**, not
  at the lowest program header. For the examples that is `.text` at 1 MiB, so
  the flat images and ladybug's default load addresses agree -- but it is worth
  checking rather than assuming when a link script grows a section.
- **A closed tagged union beats an interface for devices.** The set is ours and
  small; dispatch becomes a switch, and no one has to answer who owns the
  device object or keeps the vtable alive.
- **A device exit does not retire an instruction.** KVM has already stepped RIP
  past the `out` and comes back only for the data, so a tracer that prints a
  line per loop iteration prints the *next* instruction twice around every port
  access. Gate trace output on an instruction actually having retired -- a #DB
  -- not on going round the loop.
- **Check the hardware's watchpoint rules where the argument can be named.**
  Alignment and length are enforced in `encodeDebugRegs` because that is the
  real invariant, but doing it *only* there means the user sees a bare error
  long after the argument that caused it scrolled away.
- **Leave RIP out of a register delta.** It changes on every instruction, so
  including it makes every trace line look like a change and buries the ones
  that matter.
- **A snapshot must not capture the debugger's own `int3` bytes.** Lift the
  breakpoints before the capture and re-plant them after, and re-plant again
  after a restore -- the file holds the guest's code, so a restore leaves every
  breakpoint lifted whatever the bookkeeping believes.
- **Do not hand out slices into a scratch buffer** from a command parser. The
  repeat-on-blank-line feature holds a command long past the line it was parsed
  from, so arguments have to be owned by value.
- **`Io.Reader.takeDelimiter` peeks rather than consumes.** On `StreamTooLong`
  the oversized line is still in the buffer, so a REPL that just reports the
  error and loops will spin on it forever. Discard through the delimiter.
- **Sign-extend from the operand width before a signed IR comparison.** Values
  are carried as `u64` whatever their type, so a signed compare on an `i32` that
  skips the extension treats every negative number as a large positive one.
  That is precisely how a lifted comparison silently inverts, and it is
  invisible in a dump.
- **Lift a stepped-off breakpoint at entry, not at the stop.** Anything
  between a breakpoint stop and the next `KVM_RUN` -- a snapshot, a restore --
  may re-plant every `int3`, including the one under RIP. Lifting it lazily,
  just before entry, makes that harmless. And a restore that lands on a
  breakpoint address has to step over it on continue, as gdb does, or the guest
  can never get past it.
- **Linking libc changes what `std.posix.errno` means.** With libc linked it
  reads libc's `errno` global when the return value is -1; without, it
  decodes a raw syscall return. `linux.ioctl` is a raw syscall and never sets
  the global, so the moment libc arrived (for `dlopen`), every failed KVM ioctl
  started coming back as success -- -ENOTTY read as a huge positive count. Use
  `linux.errno` on anything that came from `std.os.linux`.
- **A random differential test finds what hand-picked ones do not.** Every
  hand-written and unicorn-generated lifter test passed while 32-bit
  `CMP`/`CMN` never set the flags: their encodings are the flag-setting forms
  with Rd == PC, and a guard for "Rd == PC with S is a branch" caught them.
  `tools/thumb_fuzz_diff.py` found it in the first hundred programs. Run it
  after any lifter change. Match unicorn's states by address, not by step
  count: it single-steps an IT instruction together with the next one.
- **Print IR constants with an `0x` prefix.** A bare `$20` reads as twenty. It
  cost nothing to fix and would have cost an hour to diagnose.

---

## 6. Open decisions

**Disassembly — settled.** A native Zig decoder is the default so that a build
needs nothing installed and cross-compiles, with capstone linkable behind
`-Dcapstone` for full fidelity. The native decoder is differentially tested
against capstone, the same pattern `abi_verify.zig` uses against the kernel
headers. Vendoring capstone as a Zig package was the original preference and is
not viable here: the egress policy blocks the tarball.

**How far the IR goes — settled by M12.P.** The interpreter was to be the
only backend; Linux boots made emulation speed the thing standing in the
way, and M12.P S4 added an x86-64 JIT under the compact form. The exact
interpreter stays authoritative: everything that needs every instruction
boundary (tracing, taint, breakpoints, hooks) still runs there.

**Where KVM and the IR meet.** Assumed: a snapshot. Run under KVM to reach an
interesting state, snapshot, then lift and interpret from there. That keeps the
two halves independent, but it does mean the IR needs to read guest state from
a snapshot as well as from a live machine.

**Zig version.** Everything targets 0.16.0 and will not compile on 0.15 or
earlier. If your local Zig is older, that needs settling, since it changes
essentially every file. The toolchain is installable with `pip install ziglang`
if that is easier than a system package.

**Multi-vCPU threading model.** Not needed yet, but it shapes whether
device state goes behind a mutex now or later. Current assumption: single vCPU,
single thread, no locking. M19 settles it that way for multiple cores
too: one thread, cores in turn, as QEMU's round-robin TCG.

## 7. Risks

- **KVM was not exercised until after M5.** The first four milestones were
  written in a container without `/dev/kvm`, and the first real run found two
  failures: a test still expecting M1's "MMIO exit ends the run" behaviour, and
  a real bug where a snapshot or restore taken while parked on a breakpoint
  re-planted the `int3` under RIP, so continuing trapped on the same
  instruction forever. Both are fixed. The lesson stands: a skip is not a pass,
  and `zig build test --summary all` on a KVM host is what counts.
- **Zig release churn** will break the build periodically. Pinning
  `minimum_zig_version` makes the failure legible rather than mysterious.
