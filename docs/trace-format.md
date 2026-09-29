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
             version       u16    currently 1
             reserved      u16    0

Each record is a u8 tag and a payload. A reader that meets a tag it does
not know must stop: payloads are not length-prefixed.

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
| 0xff | end         | (none) |

### arch

    arch     str8    "arm-m" or "arm-a": which text formatter renders lines
    cpu      str8    the machine file's "cpu" (may be empty: the default)
    flags    u32     formatter flags; bit 0: FP registers in each line
    size     u32     bytes of CPU state
    nregs    u16     the state schema:
      name   str8      r0..r15, nf, zf, ... s0..s31 (arrays are expanded)
      offset u32       byte offset in the state
      width  u8        bytes
    nregions u16     the memory map at the start:
      kind   u8        0 RAM, 1 ROM, 2 MMIO, 3 alias, 4 other
      base   u64
      size   u64
      name   str8
    state    size bytes: the whole CPU state

The state is the architecture's `State` struct (src/arch/arm/*/cpu.zig);
the schema describes it, so a reader can find a register by name, and a
layout change is visible rather than misread.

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
                     4 sign-extending load
    size     u8      bytes (1, 2, 4, 8)
    pc       u64     the instruction that made the access
    addr     u64     the guest address
    value    u64     the value read or written
    old      u64     only with "has old": what a store to RAM or ROM
                     replaced
    region   u16     index into the arch record's regions, or 0xffff
                     (unmapped, or not looked up behind an MMU)

Every guest data access is recorded after it completes, in the order the
guest made them -- including an exception entry's stacking and a vector
fetch -- and before the `insn` of the instruction that made it.
Instruction fetches are not: they happen when a block is translated, not
when it runs. A failed access has no record; the fault that follows does.

### event

| kind | meaning | number | from | to |
|------|---------|--------|------|----|
| 1 | exception entry | the exception number (M: 2 NMI, 3 HardFault, 16+ IRQ; A: the vector index) | the return address | the handler |
| 2 | exception return | M: the exception returned from; A: the mode left | where the return was made | where execution continues |
| 3 | reset | 0 | 0 | the reset pc |

### stop

The retired-instruction count and the stop's description (as after
`stop: ` on stderr). The line itself is also in a `log` record.

## Versioning

The version is bumped for any change a version-1 reader would misread.
New record tags may be added in a new version only.
