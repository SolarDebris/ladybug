# Porting ladybug to Zig

The Rust implementation is gone as of `b0cd7c7`; it stays readable in git
history at `2bfc2ef` if you want to compare an approach. This is the plan for
rebuilding it in Zig, what lands in what order, and what each stage has to
prove before the next one starts.

The target is unchanged: **a KVM-backed hypervisor for reverse engineering** —
drop a blob of x86 code in memory, run it on the real CPU, and watch everything
it does. Quick to set up, like `qemu`, but built to observe rather than to boot
an OS.

---

## 1. Where things stand

**M1 through M5 are done.** ladybug boots a guest, shows you what it touches,
lets you stop it where you want, rewinds it, and now has an IR to lift it into.

| Module | State |
|---|---|
| `kvm/abi.zig` | KVM ABI, verified against `linux/kvm.h` |
| `kvm/ioctl.zig` | errno mapped to a typed error set |
| `kvm/system.zig`, `vm.zig`, `vcpu.zig` | the three file descriptors |
| `mem.zig` | guest RAM, split around the MMIO hole |
| `arch/x86_64.zig` | real/protected/long mode, GDT, identity map, DR7 |
| `loader.zig` | flat images, ELF32/ELF64 at physical addresses |
| `devices.zig` | port I/O and MMIO buses |
| `devices/serial.zig` | 16550A at 0x3f8 |
| `devices/debug.zig` | exit port, debug console, control port |
| `machine.zig` | exit loop, breakpoints, watchpoints, stepping, tracing |
| `snapshot.zig` | whole-machine save and restore |
| `debugger.zig` | the interactive REPL |
| `ir/op.zig` | the IR instruction set and its validator |
| `ir/block.zig` | temporaries, labels, translation blocks, the builder |
| `ir/print.zig` | TCG-shaped textual dumps |
| `cli.zig`, `main.zig` | `run`, `info`, `snapshot` |
| `examples/` | three freestanding guests |

`zig build test` runs 238 tests, and all of them pass -- including the 36 in
`tests/guest.zig` that boot a real guest. The KVM half was first exercised on a
KVM host after M5; that run found two genuine failures, both now fixed (see §7
and the lessons in §5).

Nothing is lifted into the IR yet; that is M7, and it needs the decoder.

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

1. **No libc in the shipped binary.** Syscalls go through `std.os.linux` /
   `std.posix`. libc is linked only by the ABI verification test.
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

### M6 — The IR interpreter

Execute the IR directly, TCI-style. No host JIT: the reverse-engineering value
is in instrumentation, not in speed, and a code generator is a project of its
own that would not make ladybug better at its job.

**Acceptance**

- A hand-built block computing arithmetic leaves the right values in its
  globals.
- Branches, labels and conditional moves do what the IR says.
- Guest loads and stores go through `GuestMemory` and respect its bounds.

### M7 — The x86 frontend

Decode x86 and lift it to the IR. The decoder settles the question §6 used to
ask: a native Zig decoder for the dependency-free default, with capstone
linkable behind `-Dcapstone` for full fidelity on awkward binaries, and the
native decoder differentially tested against capstone in the test suite the way
`abi_verify.zig` is tested against `linux/kvm.h`.

This is also what finally fills in `ladybug disas`, and lets a trace line show
one instruction rather than the bytes at RIP.

**Acceptance**

- The three `examples/` guests lift to IR that reads correctly.
- The native decoder agrees with capstone on instruction length and mnemonic
  across a corpus, or says it cannot decode rather than guessing.
- Interpreting the lifted IR of a small guest gives the same registers as
  running it under KVM.

### M8 — IR optimisation

Constant folding, dead code elimination and liveness, as TCG does. Worth having
less for speed than because a folded, pruned block is dramatically easier to
read when you are trying to understand what code does.

**Acceptance**

- Folding turns a chain of constant arithmetic into one `movi`.
- Dead code elimination removes temps nothing reads, and never removes a store
  or a guest access.
- An optimised block computes what the unoptimised one computed, checked by
  running both under the interpreter.

### M9 — Past parity

Multiple vCPUs; a usable interrupt path on the in-kernel irqchip; ELF symbols
in traces; a gdb remote stub so IDA/Ghidra/Binary Ninja can drive the guest;
scripting. Plus what the IR unlocks that KVM alone cannot: taint tracking,
coverage for a fuzzer, and block-level rewriting.

---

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

**How far the IR goes.** The interpreter is the only backend planned. A host
code generator would make ladybug faster at emulation and no better at
reverse engineering, and it is a large, ongoing commitment. Revisit only if
emulation speed becomes the thing standing in the way.

**Where KVM and the IR meet.** Assumed: a snapshot. Run under KVM to reach an
interesting state, snapshot, then lift and interpret from there. That keeps the
two halves independent, but it does mean the IR needs to read guest state from
a snapshot as well as from a live machine.

**Zig version.** Everything targets 0.16.0 and will not compile on 0.15 or
earlier. If your local Zig is older, that needs settling, since it changes
essentially every file. The toolchain is installable with `pip install ziglang`
if that is easier than a system package.

**Multi-vCPU threading model.** Not needed before M9, but it shapes whether
device state goes behind a mutex now or later. Current assumption: single vCPU,
single thread, no locking.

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
