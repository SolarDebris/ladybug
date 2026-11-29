# The binary trace format

`ladybug emu --trace-out FILE` records a run as a stream of records: every
retired instruction with the CPU state it left, every guest memory access,
exception entry and return, resets, everything else the run wrote to
stderr, and the stop. The text trace (`--trace`) is one rendering of it:

    ladybug emu -M board.json --trace-out run.lbt fw.elf
    ladybug trace render run.lbt                  # == emu --trace's stderr
    ladybug trace render run.lbt --format tenet   # for Tenet (IDA, Binary Ninja)
    ladybug trace info run.lbt                    # what it holds

`trace render` reproduces the stderr of the same run with `--trace` byte
for byte: the instruction lines, the fault notes, the diagnostics and the
stop line, in the same order (tools/tracefmt_check.py checks this on
every tracecheck run). A binary trace is 5 to 20 times smaller than the
text and cheaper to write. The reference implementation is
`src/emu/trace.zig`.

## Layout

All integers are little-endian. A *str8* is a u8 length and that many
bytes (UTF-8). A trace is a 12-byte header and then records.

    header   "LBTRACE\0"   8 bytes
             version       u16    currently 3
             reserved      u16    0

Each record is a u8 tag, a u32 payload length and the payload. A reader
skips a record whose tag it does not know, and ignores bytes after the
fields it knows at the end of a record it does (a later version may
append fields).

| tag  | record      | payload |
|------|-------------|---------|
| 0x01 | arch        | see below; once, before any instruction |
| 0x02 | insn        | pc u64, extra u32, delta |
| 0x03 | rehold      | delta |
| 0x04 | fault_insn  | pc u64, delta |
| 0x05 | release     | (none) |
| 0x06 | log         | length u32, bytes |
| 0x07 | mem         | see below |
| 0x08 | event       | kind u8, number u32, from u64, to u64 |
| 0x09 | stop        | retired u64, length u32, description |
| 0x0a | state       | delta |
| 0x0b | core        | core u8: several cores (PLAN.md M19) -- what follows is that core's, and its deltas are against its own state (all zeros before its first) |
| 0xff | end         | (none) |

### arch

    arch     str8    "arm-m", "arm-a", "arm-a64", "mips32" or "riscv32": which text formatter renders lines
    cpu      str8    the machine file's "cpu" (may be empty: the default)
    flags    u32     formatter flags; bit 0: FP registers in each line; bit 1: several cores, each line ends in ` cpu=N`
    size     u32     bytes of CPU state
    nregs    u16     the state schema:
      name   str8      r0..r15, nf, zf, ... s0..s31 (arrays are expanded)
      offset u32       byte offset in the state
      width  u8        1 to 8, and offset + width <= the state size
    nregions u16     the memory map at the start:
      kind   u8        0 RAM, 1 ROM, 2 MMIO, 3 alias, 4 other
      base   u64
      size   u64
      name   str8
    state    size bytes: the whole CPU state

The state is the architecture's `State` struct (src/arch/arm/*/cpu.zig);
the schema describes it, so a reader can find a register by name, and a
layout change is visible rather than misread. Every entry is 1 to 8 bytes
wide and lies inside the state; a reader refuses a trace where one does
not.

The flags (`nf`, `zf`, `cf`, `vf`, `qf`) are separate fields holding 0 or
1, not bits in place. The text trace composes the PSR from them:

- M profile, `xpsr`: N<<31 | Z<<30 | C<<29 | V<<28 | Q<<27 |
  (itstate & 3)<<25 | 1<<24 (T) | (ge & 0xf)<<16 | ((itstate & 0xff)>>2)<<10
  | (ipsr & 0x1ff).
- A profile, `cpsr`: N<<31 | Z<<30 | C<<29 | V<<28 | Q<<27 |
  (itstate & 3)<<25 | (ge & 0xf)<<16 | ((itstate & 0xff)>>2)<<10 |
  (ctl & 0x3ff), where `ctl` holds the mode (4:0), T (5), F (6), I (7),
  A (8) and E (9).
- AArch64 (`arm-a64`), `pstate`: N<<31 | Z<<30 | C<<29 | V<<28 |
  (daif & 0xf)<<6 | el<<2 | spsel. Its text line is the one
  tests/firmware/oracle_a64.py pins: `pc x0..x30 sp` in %016x, then
  `nzcv` (N<<3 | Z<<2 | C<<1 | V), `el`, `daif` and `spsel` in %x. The
  SIMD&FP registers are `v0..v63`: Q<n> is v<2n> (low half) and v<2n+1>.
  With `aa32` set the core is in AArch32 at EL0 (PLAN.md M25 EL-2): r0-r14
  are the low words of `x0..x14` and r15 of `pc`, D<n> is v<n>, and the
  CPSR is N<<31 | Z<<30 | C<<29 | V<<28 | Q<<27 | (itstate & 3)<<25 |
  (ge & 0xf)<<16 | ((itstate & 0xff)>>2)<<10 | (daif & 7)<<6 | cpsr_ctl
  (M, T, E and IL); the line after an instruction that leaves the core
  there is QEMU's AArch32 dump instead: `pc` in %016x, then `r0..r12 sp lr
  cpsr` in %08x (with FLAG_FP, `d0..d31` and `fpscr`).
- MIPS32 (`mips32`), `status`: CP0 Status (not in the state words). Its
  text line is the one tests/firmware/oracle_mips.py pins: `pc r1..r31 hi
  lo` in %08x. A branch and its delay slot are two lines, the branch's
  with its link register written; a branch-likely's annulled delay slot
  has none. `btarget` and `ds` are the state of a delay slot pending
  across a stop.
- RISC-V32 (`riscv32`), `mstatus` (not in the state words). Its text
  line is the one tests/firmware/oracle_riscv.py pins: `pc x1..x31` in
  %08x. An instruction that traps has its line, with the state the trap
  leaves; a fetch that faults has none (QEMU's trace has none, and the
  trap changes no register the line shows). `res_addr` and `res_val` are LR's reservation (the address, all
  ones for none, and the value read).
- x86 (PLAN.md M14). Its text line is the one
  tests/firmware/oracle_x86.py pins. In 64-bit mode: `pc` (the linear
  address, CS.base + RIP) and `rax rcx rdx rbx rsp rbp rsi rdi r8..r15`
  (encoding order) in %016x, `rflags` in %08x, then the selectors `es cs
  ss ds fs gs` in %04x. In every other mode (real, 16/32-bit protected,
  compatibility): `pc` and `eax ecx edx ebx esp ebp esi edi` in %08x,
  `eflags` %08x, the same six selectors. The mode after the instruction
  picks the form. RFLAGS is QEMU's, RF included: a fault's handler IRETs
  with RF set and the next line clears it. An instruction that raises an
  exception or executes INT n/INT3/SYSCALL has its line, with the state
  the delivery leaves; a fetch that faults has none; a HLT that never
  wakes (the tests' `cli; hlt`) has none. A REP string instruction is one line per
  iteration at the same pc with RF set, plus a last line at RCX = 0 that
  only moves RIP on and clears RF (QEMU under -icount); a REPE/REPNE that
  stops on its condition leaves on that iteration's line. With flag bit 0
  (a machine file's `"fpu": "sse"`; oracle_x86.py --fpu, from QEMU's `-d
  cpu,fpu`) the FPU state follows the selectors: `fcw` and `fsw` (FSW with
  TOP in place) in %04x, `ftw` in %02x (a bit per physical register, 1 if
  in use), `mxcsr` in %08x, `fpr0..fpr7` (the physical registers, sign and
  exponent then significand, %04x%016x) and `xmm0..xmm15` (%016x%016x,
  high half first; xmm0-7 outside 64-bit code). The state's schema names
  them `fpuc`, `fpus` (less TOP), `fpstt` (TOP), `fptags` (1: empty),
  `mxcsr`, `fpr<n>` with `fpr_se<n>`, and `xmm<2n>`/`xmm<2n+1>` for XMM<n>.

### delta

The CPU state words (4 bytes each; the state is zero-padded to a whole
word) that changed since the previous delta or the arch record:

    runs     u16
      word   u16     index of the first changed word
      count  u8      consecutive words (1-255)
      data   count*4 bytes, the new contents

A reader keeps a copy of the state and applies each delta in order; after
a record, the copy is the state that record describes.

### Instructions and the text trace's line discipline

`insn` is written when an instruction retires, with the state it left.
The text trace renders an instruction's line at that moment but writes it
only when the next instruction retires (or the run ends), because an
exception taken between two instructions belongs to the line before it --
QEMU's `-d cpu` convention. So:

- `insn`: write the held line, if any; render this instruction's line from
  the state now, and hold it.
- `rehold`: an exception was taken between instructions; render the held
  line again from the state now.
- `fault_insn`: an instruction retired by taking a synchronous exception;
  write the held line, then this one at once.
- `release`: a run ended; write the held line.
- `log`: write these bytes at once (fault notes, diagnostics, the stop
  line -- everything the run wrote to stderr besides the text trace).

`extra` is the lifter's per-instruction word (the IT state on ARM).

### mem

    flags    u8      bit 0 write, 1 MMIO device, 2 unmapped, 3 has old,
                     4 sign-extending load, 5 host write, 6 aliased,
                     7 big-endian (`value`'s most significant byte is
                     at `addr`; else its least)
    size     u8      bytes changed (or read) at `addr`: 1, 2, 4 or 8
    pc       u64     the instruction that made the access, or 0
    addr     u64     where the access landed: after an MMU, an alias or
                     a bit-band window, the bytes that changed
    value    u64     the value read or written; for a bit-band write, the
                     target byte as it now stands
    old      u64     only with "has old": what a store to RAM or ROM
                     replaced
    region   u16     index into the arch record's regions, or 0xffff
                     (unmapped, or an access an MMU split across pages)
    len      u64     only with "host write": how many bytes it covered
    issued   u64     only with "aliased": the address the guest used,
                     which `addr` is the resolution of

A **host write** (flag 5) is one ladybug made on the guest's behalf
rather than one the guest's instruction made: a peripheral plugin's
`mem_write` or `mem_fill` (a DMA engine, a flash page erase), or data
injection. `len` is the whole range; `value` is its first few bytes and
`size` how many of them. `pc` names the instruction underneath which it
happened, where there was one (a flash controller programming what the
guest stored), and is 0 for a write with no instruction behind it (a
timer-driven DMA).

An **aliased** access (flag 6) reached its bytes through a RAM alias, a
Cortex-M bit-band window or an MMU's translation (a virtual address).
`addr` is where the bytes are, so a reader
following writes to a byte sees every write to it; `issued` is the
address the guest named. A bit-band write records the one byte it
modifies (`size` 1, `value` that byte as it now stands), not the four
the guest's store named: `size` is always how many bytes at `addr` this
access changed, so writing `value` over `size` bytes at `addr` is
correct for every record. The instruction's own access width is the
width of the window access, which `issued` identifies. A memory hook
reports the same pair (`cpu.addr` and `cpu.size` in a Lua script,
`addr` and `len` in the C API), with the instruction's width as
`cpu.width` for anyone who wants it; so the trace, the hooks and the
debugger's `lw` all say one byte for a bit-band write.

Every data access is recorded after it completes, in the order they
happened -- including an exception entry's stacking and a vector
fetch -- and before the `insn` of the instruction that made it. An access
to unmapped space that completes (the `log` and `fuzz` policies) is
recorded with the unmapped flag; one that faults is not. The region is
looked up by the guest address when the machine has no MMU or only one
that checks without translating (the ARMv8-M Security Extension); behind
a translating MMU it is 0xffff and there is no old value.
Instruction fetches are not: they happen when a block is translated, not
when it runs. A failed access has no record; the fault that follows does.

### event

| kind | meaning | number | from | to |
|------|---------|--------|------|----|
| 1 | exception entry | the exception number (M: 2 NMI, 3 HardFault, 16+ IRQ; A: the vector index) | the return address | the handler |
| 2 | exception return | M: the exception returned from; A: the mode left | where the return was made | where execution continues |
| 3 | reset | 0 | 0 | the reset pc |
| 4 | a call replaced by a high-level handler (docs/hle.md) | the replacement's index | the function | the return address |

### stop

The retired-instruction count and the stop's description (as after
`stop: ` on stderr). The line itself is also in a `log` record.

## Versioning

The version is bumped for any change an older reader would misread. New
record tags, and new fields at the end of a record, are not such a change:
readers skip what they do not know. Version 1 (135d39a) had no record
lengths; it is not read.
