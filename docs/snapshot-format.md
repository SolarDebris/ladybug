# The emulator snapshot format

`ladybug emu --snapshot-out FILE` writes, and `ladybug emu --restore
FILE`, `ladybug fuzz --start snapshot:FILE` and the debugger's `restore
FILE` read, a snapshot of a whole emulated machine. `ladybug snapshot
info FILE` describes one; `ladybug snapshot diff A B` compares two. The
reference implementation is `src/emu/snapfile.zig`; a snapshot is taken
and applied by `Session.capture` and `Session.apply` (src/session.zig).

A snapshot is of one machine: the machine file, the image and every
plugin are recorded as SHA-256 hashes of their contents, and a restore on
a machine where any differs is refused, naming which (`--force` restores
anyway, as long as the memory map, peripherals and CPU layout match).
The same files at another path are the same machine.

## Layout

Little-endian throughout. A *str16* is a u16 length and that many bytes.

    header   "LBSNAP\0\0"  8 bytes
             version       u16   currently 2
             reserved      u16   0

Then sections, each `tag[4] u32-length payload`, in any order. A reader
skips a tag it does not know; all six below are required.

### HEAD -- what the snapshot was taken on

    ladybug    str16   the version that wrote it
    arch       str16   "arm-m" or "arm-a"
    cpu        str16   the machine file's "cpu" (may be empty)
    machine    [32]u8  sha256 of the machine file's bytes
    image      [32]u8  sha256 of the loaded image (see below)
    image_path str16   the image's path, for --restore without one
    nplugins   u32
      name     str16   the file's base name
      hash     [32]u8  sha256 of the file
    retired    u64     instructions retired (also in ENGN)

The image hash covers, per loaded segment in order, its address (u64),
length (u64), bytes and zero-fill length (u64), then the entry point.

### CPUS -- the CPU state, described

    nregs     u32
      name    str16  r0..r15, nf, zf, ... (arrays expanded, as in a trace)
      offset  u32
      width   u8     1-8
    size      u32
    state     size bytes

The same schema as the binary trace's (`docs/trace-format.md`): the
core's `State` struct. A restore refuses a snapshot whose schema differs
from the running build's.

### CORE -- the rest of the core

    layout    u64    a hash of the `Core` type's layout
    size      u32
    core      size bytes: the core's `Core` struct as the building
              ladybug lays it out (M profile: the state, the NVIC,
              sleep state, the exclusive monitor, the interrupt
              trigger, the v8-M banked registers; A profile: the state,
              banked registers, SCTLR, sleep state, the monitor, the
              VIC's registers)

This section is only meaningful to a ladybug with the same `Core` layout
(the hash checks it); the CPUS section is the portable description of
the registers.

### MEM -- memory

    nregions  u32
      name    str16
      base    u64
      size    u64
      kind    u8    0 RAM, 1 ROM, 2 MMIO, 3 alias, 4 other
    npages    u32
      region  u32   index into the regions above
      index   u32   page number in the region (4 KiB pages from its base)
      length  u32   4096, or less for a region's short last page
    raw_len   u64   the sum of the lengths
    zlen      u64
    data      zlen bytes: the pages' bytes, in order, as one raw deflate
              stream

Only pages written since the image was loaded are stored (a superset of
those that differ from it): a restore starts from a freshly built
machine with the image loaded and writes these over it.

### DEVS -- peripherals

    timers_layout u64   a hash of `device.Timers`'s layout
    ndevices u32
      name     str16    the instance name from the machine file
      has_blob u8
      [len u32, blob]   the plugin's saved state (a Lua plugin's
                        serialised `self`); without one, the device is
                        reset on restore
      timers   the device's `Timers` struct (pending deadlines)
    nnatives u32         built-in MMIO models, in machine-file order
      len u32, blob
    nirqs    u32         interrupt lines held high
      source u64, irq u32

### ENGN -- the run

    retired        u64  instructions retired
    sleep_offset   u64  clock time skipped while asleep
    clock          u64  the machine clock of the block being run: the sum
                        of the two above, except where the run stopped
                        inside a block (resume_at 2), which keeps the
                        clock that block began with -- a device read in
                        the rest of that block must see what the
                        uninterrupted run showed it
    resume_at      u8   where a stopped run picks up: 0 fresh, 1 after
                        the timers and pending exceptions, 2 after the
                        pc hooks too (Engine.Resume)
    resets         u32  warm resets so far (the boot-loop budget)
    input_pos      u64  bytes of the fuzz input consumed
    input_exhausted u8
    console_pos    u64  bytes of --console-in consumed
    nmodels        u32  the MMIO models' passthrough values, as pairs
      u64 ...

## Versioning

The version is bumped for a change an older reader would misread. New
sections are not such a change. Version 1 (1013713) had no `clock` in
ENGN; it is not read.
