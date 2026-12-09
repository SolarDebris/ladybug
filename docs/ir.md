# Ladybug IR

Ladybug IR is a compact, typed, three-address language for describing guest
instruction semantics. Architecture frontends translate guest instructions
into IR; the interpreter executes that IR against CPU state and a guest address
space. The same explicit operations provide the points needed for tracing,
taint tracking, coverage, memory-mapped devices, and replay.

The IR aims to be small and architecture-neutral. A frontend should normally
express an instruction as a sequence of existing IR operations. Add an opcode
when it captures a recurring operation precisely and clearly, not just because
one architecture has an instruction with that name. Architecture-specific
behavior belongs in the frontend's lowering and CPU-state layout wherever it
can be expressed without losing observable semantics.

## Design principles

- Guest computations use typed values and explicit operations.
- CPU state, guest memory, and control flow have distinct representations.
- Every guest memory access is an explicit operation and passes through the
  address-space access path. Devices are reached through that path, so device
  behavior does not require architecture-specific IR operations.
- Guest instruction boundaries are explicit, allowing accurate tracing,
  instruction budgets, and fault attribution.
- Operations that can affect machine state or execution are visible to the
  interpreter and analysis passes. They must not be silently removed or
  reordered.
- A new architecture should primarily require a decoder, a lifter, a CPU-state
  layout, and its exception handling. It should not require changes to the
  common IR for ordinary arithmetic, branches, or memory accesses.
  What the engine and the session need of it beside the IR -- the frontend
  contract, its optional hooks and a checklist -- is
  [frontends.md](frontends.md).

## Values and storage

The implemented types are the scalars `i32` and `i64` and the vector `v128`.
Scalar values are held in unsigned host storage, with operations interpreting
the low 32 or 64 bits according to the IR type. A `v128` temporary occupies
two consecutive temporary slots (its second, the pad, is never an operand)
and holds 128 bits, viewed as lanes of 8, 16, 32 or 64 bits by the vector
operation that reads it (the `vece` attribute); lanes are numbered from the
least significant. Signedness belongs to an operation, such as signed comparison,
signed division, or sign extension; it is not a separate integer type. Narrow
guest values are represented in a wider temporary and manipulated with
extension, extraction, and deposit operations.

Each block owns its temporary declarations:

| Kind | Purpose |
|------|---------|
| `global` | A named, typed field in the guest CPU state, identified by byte offset. It persists across blocks. |
| `local` | A block value that may live across labels and branches. |
| `temp` | A short-lived block value. It cannot be read after a branch or label until written again. |
| `constant` | An interned, read-only immediate value. |

Globals are the architectural register file and other CPU state; there are no
separate `rN` and `gN` register classes. A frontend defines the layout and
names for its architecture. A global is an ordinary operand: any operation
reads or writes it directly, and the interpreter maps it to its byte offset
in the CPU state. `ld` and `st` are separate: they address the CPU-state
storage by a raw byte offset carried in the instruction, for state a
frontend does not declare as a global (the FP register file, a derived
limit). Neither is a guest-memory operation.

## Operations

An instruction is a validated `Inst`: an opcode plus typed operands and
opcode-specific attributes. Its operand shape is defined centrally. The block
builder checks each instruction as it is emitted -- operand shape, types,
temporary references in range, and that no constant is written; temporary
lifetimes and definition before use are checked only by `Block.verify`. The supported
operations are grouped here by purpose; `src/ir/op.zig` is the authoritative
opcode and validation list.

| Group | Operations |
|-------|------------|
| Move and constants | `mov`, `movi` |
| Arithmetic | `add`, `sub`, `mul`, `divs`, `divu`, `rems`, `remu`, `neg` |
| Bitwise | `bit_and`, `bit_or`, `bit_xor`, `bit_not`, `bit_andc`, `bit_orc` |
| Shifts and rotates | `shl`, `shr`, `sar`, `rotl`, `rotr` |
| Bitfields and width conversion | `deposit`, `extract`, `sextract`, `extu_i32_i64`, `ext_i32_i64`, `extrl_i64_i32`, `extrh_i64_i32`, `ext8s/u`, `ext16s/u`, `ext32s/u` |
| Double-width arithmetic | `add2`, `sub2`, `mulu2`, `muls2` |
| Other integer operations | `bswap16/32/64`, `rbit`, `clz`, `ctz`, `ctpop` |
| Saturation | `addsat_s/u`, `subsat_s/u`, `sat_s/u` (to `imm` bits); each yields the saturated flag in `dst2` |
| Floating point | `fadd`, `fsub`, `fmul`, `fdiv`, `fmin`, `fmax`, `fminnm`, `fmaxnm`, `fsqrt`, `fmuladd`, `fcmp`, `frint`, `fcvt` |
| Vectors | `mov_vec`, `dup_vec`, `extract_vec`, `insert_vec`, `cat_vec`, `and/or/xor/andc/orc/not_vec`, `bitsel_vec`, `add/sub/mul/neg/abs_vec`, `ssadd/usadd/sssub/ussub_vec`, `smin/umin/smax/umax_vec`, `shli/shri/sari_vec`, `sshl/ushl_vec`, `cmp_vec`, `fcmp_vec`, `cnt_vec`, `clz_vec`, `zip1/zip2/uzp1/uzp2/trn1/trn2_vec`, `ext_vec`, `tbl_vec`, `rev_vec`, `widenu/widens_vec`, `narrow_vec`, `qnarrows/qnarrowu/qnarrowsu_vec` |
| Conditions | `setcond`, `movcond` |
| Control flow | `set_label`, `br`, `brcond`, `exit_tb`, `goto_tb`, `lookup_and_goto_ptr` |
| Instruction identity | `insn_start` |
| CPU state | `ld`, `st` |
| Guest address space | `guest_ld`, `guest_st`, `guest_ld_excl`, `guest_st_cond`, `excl_clear`, `cmpxchg`, `mb` |
| Exceptional escape hatch | `call` |

Arithmetic edge cases are defined, never undefined behaviour: division by
zero gives 0 and a remainder by zero gives the dividend; a signed division by
-1 negates (so INT_MIN / -1 is INT_MIN, the dividend) and its remainder is 0;
shift counts are taken modulo the operand width, and rotates likewise.

Floating-point operands are bit patterns in integer temporaries (f16 and
f32 in an `i32`, f64 in an `i64`), with the format in the `fp` attribute.
The last operand is the FP control word in FPSCR's layout (rounding mode,
flush-to-zero, default NaN, alternative half precision) and `dst2` receives
the exception flags raised, in FPSCR's cumulative-bit layout, for the
frontend to accumulate. ARM's NaN, flush-to-zero and rounding rules are the
IR's; they run on `softfloat.zig`, so results are identical on every host.
At type `v128` the same operations work lane-wise on lanes of the format's
width (a lane-wise `fcvt` keeps the lane size), their flags ORed together.

A vector shift by immediate takes a count below the lane width: an
architecture's shift right by the whole width (USHR, SSHR `#esize`) is
lowered by the lifter to a zero (logical) or to `sari_vec` by `esize - 1`
(arithmetic), which is the same result.

The vector set is what NEON, AdvSIMD and MVE share (`src/ir/vec.zig` holds
its semantics). What stays a helper, working on register numbers rather than
`v128` values: the cryptographic extensions, polynomial multiplies,
reciprocal and square-root estimates, and FP conversions that change the
element size, which a lifter builds from `extract_vec`, scalar `fcvt` and
`insert_vec`. A multi-register table lookup is a chain of `tbl_vec`, each
falling back to the previous result.

The printer uses TCG-like names and type suffixes, for example
`add_i32 t0,t1,t2` or `guest_ld32u_be_i32 t0,t1`. This textual form is for
inspection and debugging; it is not currently a versioned serialization
format.

### Memory operations

`guest_ld` and `guest_st` are the only ordinary IR operations that access guest
memory. Their `MemOp` attribute carries:

- access size (8, 16, 32, 64, or 128 bits; 128 only for a `v128` value,
  made as two 64-bit accesses in address order, each single-copy atomic:
  memory hooks see the two, a taint tracker the 16 bytes; a fault reports
  the half that faulted, and a store whose second half faults leaves the
  first written);
- whether a load sign-extends;
- guest byte order;
- whether natural alignment is required or conditionally traps; and
- whether the access is unprivileged.

The address-space implementation decides what a guest address refers to. It
may be RAM, ROM, an alias, a memory-mapped device, or unmapped space. This
keeps the IR independent of a board's device map: a peripheral sees the same
explicit guest access regardless of which architecture produced it. Device
accesses must retain their ordering and observable effects.

The exclusive pair implements a local monitor owned by the environment:
`guest_ld_excl` loads and tags the address, `guest_st_cond` stores and
yields 1 only if the tag is still the same address, and either way clears
it; `excl_clear` clears it, and the architecture clears it on its own events
(exception entry and return). `cmpxchg` is a single atomic compare and swap,
and `mb` a barrier an optimiser must not move guest accesses across.

`ld` and `st` access Ladybug's CPU-state storage, not guest memory, and do not
go through the guest address-space hooks.

### Conditions and control flow

`Cond` supports always/never, equality, signed comparisons, and unsigned
comparisons. `setcond` produces a typed zero or one; `movcond` selects one of
two values; `brcond` branches to a label when the comparison is true.
`set_label` marks a position in the block and `br` jumps to it. `exit_tb`
ends execution of the block and returns its immediate to the caller.
`goto_tb n` ends it through direct exit `n` (0 or 1): the frontend has
already written a constant next PC, so the engine may link that exit to the
block there without a lookup. `lookup_and_goto_ptr` ends it after a computed
branch: the engine may find the next block by the PC in the state without
going round its dispatch loop. Both are hints about the next block only;
the engine still observes interrupts, budgets and sleep between blocks.

A block can contain multiple internal control-flow paths. It is not necessarily
a straight-line sequence. The verifier requires every branched-to label to be
placed, the last instruction to be `br`, `exit_tb`, `goto_tb` or
`lookup_and_goto_ptr` (a trailing `brcond` is
rejected: its not-taken path would run off the end), and that a forward
branch does not skip an `insn_start` marker.

## Blocks and execution

A `Block` owns its instructions, labels, temporaries, and guest address range
(`pc` through `pc_end`). It is built and verified in memory; the Zig struct is
an implementation detail, not a serialized ABI. The interpreter executes one
verified block using block temporaries, the CPU-state globals, and an
`interp.Env` that supplies the state, memory, the helper table and hooks: an
`on_retire` callback per retired instruction, an instruction `budget`, the
live `trap_unaligned` flag, an `exit_request` flag a device sets to end the
block before the next instruction, and an optional taint tracker. Block
dispatch and translation caching belong to the execution engine.

A run of a block ends in one of these exits: `exit_tb` (the block finished,
with its immediate), `goto_tb` (through that direct exit),
`lookup_and_goto_ptr`, `helper_stop` (a helper stopped the guest during an
instruction), `mem_fault` (a guest access failed: address, kind, error),
`budget` (the instruction budget ran out before an instruction), or
`interrupted` (`exit_request` was set; the next instruction has not
started). The mid-instruction exits carry that instruction's `insn_start`
pc and extra word.

Each guest instruction lowered into a block begins with `insn_start pc, extra`.
The marker identifies the guest PC and carries architecture state needed to
restore or report the instruction (for example, ARM IT state). If execution
stops during that instruction, the interpreter can report the correct guest
instruction and state. A frontend should arrange potentially faulting
instructions so CPU-state writes are committed only after their faulting
accesses, preserving precise architectural state as far as the guest
instruction's own semantics allow.

### Optimised and compact forms

The engine keeps each block as lifted and, once it has run a few times
(`--opt-after`, default 8), as optimised by `src/ir/opt.zig`: constant
folding and identities, copy propagation, constant branches, dead code and
dead global writes, a single-use temp's copy folded into its op, and
dropped instruction boundaries. The optimised block keeps the CPU state
exact only where the guest can stop: before a guest access or helper call,
at the boundary after an instruction that made one (where a device's
interrupt is taken), and at exits. An `insn_start` the optimiser keeps
counts the boundaries it dropped before it in `field.len`, so the retired
count is exact wherever it is seen. The engine runs the lifted block
whenever every boundary must be exact: tracing, taint, or an instruction
budget that ends inside the block.

The optimised block runs in the compact form (`src/ir/fast.zig`): an
array of records naming a handler and its operands as direct pointers
(into a per-block frame for temps and constants, into the CPU state for
globals), threaded by tail calls. Ops without a handler of their own run
the interpreter's `exec` on the same frame.

The compact form's loads and stores go through a small TLB (`interp.Tlb`)
of guest pages that are plain RAM or ROM, filled and flushed by the
address space: a page is mapped only while nothing needs to see the
accesses to it (no memory hook, no MMU), a store goes the slow way the
first time through an entry so the page's dirty and code bits are exact,
and any change in what a page is -- a region mapped, a page that comes to
hold code, a snapshot or restore -- flushes the table.

Each handler is built from a *step* (`fast.Step`): the op's work alone,
returning whether to go on, stop, or jump. On an x86-64 Linux host, and on
an AArch64 Linux or macOS host (`ir/jit_a64.zig`, the same design in A64
instructions), a block that has run `--jit-after N` times in the compact
form (default 64) is compiled to machine code (`ir/jit.zig`; `--no-jit`
turns this off). Moves,
the integer ALU ops, compares, branches, field ops, state loads and stores
the common path of `insn_start` and a guest access that hits the soft TLB
(aligned, little-endian) are inline, with the CPU state in r12 and the
block's frame in r13 (x20 and x21 on AArch64). Every result is still written to memory, and a copy
stays in one of five registers for the ops after it to read; copies are
dropped where a branch lands and after any call. Every other op (a TLB miss, exits, helpers, the
fallback) is a call to its step. The code goes into a W^X
code cache (`--jit-cache MIB`) that is dropped whole when full: on Linux
one memory file mapped twice, executable and writable; on macOS one
MAP_JIT mapping the writing thread switches with
`pthread_jit_write_protect_np` (a hardened-runtime build needs the
`com.apple.security.cs.allow-jit` entitlement). A direct exit's jump
patched into its successor is rewritten in place on x86-64; on AArch64 it
is data (a gate word and a target the site loads), so only a compile
needs the instruction cache synchronised. `tools/jitcheck.py` checks that
every run is the same with and without it; `tools/jit_a64_check.py` runs
the corpus on an aarch64-linux build under qemu-user against the x86-64
builds (`firmware/build_a64_sysroot.sh` makes the arm64 glibc it needs).

`ladybug emu -d op,op_opt` prints each block as lifted and as optimised;
`--no-opt`, `--no-chain`, `--no-compact`, `--no-fast-mem` and
`--opt-promote` / `--defer` switch the parts off (or on) for comparison, and `--state-hash`
prints a hash of the CPU state and the retired count at the stop, which
`tools/optcheck.py` compares across them.

## Effects and optimization rules

Pure integer operations depend only on their operands and write only their
destination. Guest loads can fault and observe memory or device state; guest
stores can fault and change memory or device state. CPU-state stores change
machine state. Branches, instruction markers, and calls affect execution or
observation. These effects are exposed by opcode metadata such as
`hasSideEffects`, and any optimizer must preserve them and preserve the order
of guest accesses.

The current IR is not SSA. Temporary lifetime and definition checks are
verified within each block. An SSA form or other optimization representation
may be introduced as a separate pass, provided it preserves guest-visible
state, memory access order, fault behavior, and instruction attribution.

`call` is an existing escape hatch for semantics that have not yet been
lowered into ordinary operations. It is not the normal way to model an
architecture instruction or a peripheral. Its identifier resolves through the
interpreter's registered helper table, and its flags describe effects for
analysis. A call whose index is outside the helper table fails the run with
`NoSuchHelper`. Prefer explicit IR operations so the semantics remain inspectable
and portable across execution backends.

## Growth points

Keep the core small while adding explicit operations only when they express
semantics shared across targets or needed to preserve behavior. A candidate
gap to evaluate as architecture frontends are added is a distinct
address-space/access-class attribute if ordinary `guest_ld`/`guest_st` cannot adequately distinguish
memory from port I/O. Define their ordering, faults, and observation semantics
before adding them. Do not encode these effects as opaque helper calls.

The IR should not assume that every architecture has the same register set,
flags, privilege modes, or exception model. Frontends map architectural state
to globals and lower architecture-specific rules into common operations,
while the execution environment owns address-space and device routing.

## Source of truth

The implementation lives in [`src/ir`](../src/ir):

- [`op.zig`](../src/ir/op.zig) defines types, conditions, memory attributes,
  opcodes, operand shapes, and instruction validation.
- [`block.zig`](../src/ir/block.zig) defines blocks, temporary kinds, labels,
  builders, and verification.
- [`interp.zig`](../src/ir/interp.zig) executes blocks and reports exits.
- [`print.zig`](../src/ir/print.zig) formats readable IR dumps.
- [`taint.zig`](../src/ir/taint.zig) tracks data flow through supported ops.
- [`vec.zig`](../src/ir/vec.zig) defines the vector operations' semantics.
- [`opt.zig`](../src/ir/opt.zig) is the block optimiser.
- [`fast.zig`](../src/ir/fast.zig) is the compact execution form.
- [`softfloat.zig`](../src/ir/softfloat.zig) is the floating-point
  arithmetic the FP operations run on.
