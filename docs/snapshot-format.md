# The emulator snapshot format

`ladybug emu --snapshot-out FILE` writes, and `ladybug emu --restore
FILE`, `ladybug fuzz --start snapshot:FILE` and the debugger's `restore
FILE` read, a snapshot of a whole emulated machine. `ladybug snapshot
info FILE` describes one; `ladybug snapshot diff A B` compares two. The
reference implementation is `src/emu/snapfile.zig`; a snapshot is taken
and applied by `Session.capture` and `Session.apply` (src/core/session.zig).

A snapshot is of one machine: the machine file, the image and every
plugin are recorded as SHA-256 hashes of their contents, and a restore on
a machine where any differs is refused, naming which (`--force` restores
anyway, as long as the memory map, peripherals and CPU layout match).
The same files at another path are the same machine.

A machine running `"schedule": "threads"` (each core on its own host
thread, docs/machine-file.md) neither takes nor restores a snapshot. Its
cores do not stop at one instant, and no run from a restore could be
the run that followed the capture. The refusal says so wherever it is
met: `a snapshot is not available with "schedule": "threads" (not
exact)` from `emu` (exit 3), and from the C API (`LB_ERR_UNSUPPORTED`),
Python (`Unsupported`) and `ladybug mcp` as `lb_snapshot_save: a
snapshot is not available ...`; `Session.capture` returns
`error.NotExact`, not the `Unsavable` of a peripheral that cannot save
its state.

The image's *path*, on the other hand, is recorded exactly as it was
typed, and `emu --restore FILE` without an image argument resolves it
against the current directory. From elsewhere, give the image as the
argument: `emu -M board.json --restore run.lbs fw.elf`.

A reader must not trust a snapshot file. Every count is bounded by the
section that holds it, every page by its region's size, and the CPU and
core sections by the schema and layout hashes; a restore makes what it
reads self-consistent (the NVIC's reserved bits, a device's timers)
before anything uses it. The sections of `ladybug`'s own reader are in
`src/emu/snapfile.zig`, and `Session.apply` is what puts a machine in
the state one describes.

## Layout

Little-endian throughout. A *str16* is a u16 length and that many bytes.

    header   "LBSNAP\0\0"  8 bytes
             version       u16   currently 2
             reserved      u16   0

Then sections, each `tag[4] u32-length payload`, in any order. A reader
skips a tag it does not know, and ignores bytes after the fields it knows
at the end of a section it does (a later version may append fields); all
six below are required. The tags are four bytes, space-padded: `"MEM "`.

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
length (u64), bytes and zero-fill length (u64), then the entry point. The
address is the one the segment was loaded at -- an ELF's `p_paddr`, which
is where flash is for firmware linked to run from it. A segment of
zero-fill alone whose `p_paddr` is not its `p_vaddr` (a `.bss` with a load
address of its own) is not loaded, and not in the hash.

### CPUS -- the CPU state, described

    nregs     u32
      name    str16  r0..r15, nf, zf, ... (arrays expanded, as in a trace)
      offset  u32
      width   u8     1 to 8, and offset + width <= size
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
              VIC's registers), with every byte that is not part of a
              value (padding, a null optional's payload) zero, so the
              same state is the same bytes (`snapfile.canonicalBytes`)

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
those that differ from it). A restore writes them over the machine it
finds, and puts every *other* page that has been written back to what
the image left there -- so restoring onto a machine that has run on past
the snapshot gives the state the snapshot holds, not a mixture.

A page index is relative to its region's base, and a reader refuses one
outside it, or a length other than the 4096 (or short last page) the
region implies, or more pages in total than the regions could hold.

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

A Lua model's blob ends in its `self`, copied value by value (unless the
model has its own `save`):

    nil 0 | false 'f' | true 't' | integer 'i' i64 | float 'd' f64 |
    string 's' u32 len, bytes |
    table 'T' u32 id, (key value)*, 0 | a table already written 'R' u32 id

A table's fields are written in the order of their keys, so that one
state is one sequence of bytes whatever the table's history -- a model
restored and saved again, or the same run cut and restored, writes the
bytes the uncut run writes: `false`, `true`; then the integers,
ascending; then the floats, ascending; then the strings, by their bytes
(a prefix before what it begins). A table's id is its place in that
order of writing. Keys that are themselves tables have no order by
value: they come last, in the table's own order, and a `self` that has
such keys is not written canonically (it restores all the same).

The order is only the writer's: a reader takes the fields as they come.
So this is not a version bump -- a blob written before the keys were
ordered (PLAN.md M33 FT-12; `lua_next`'s order, the table's history)
restores as it always did, and saved again comes out in the order above;
only a byte-for-byte comparison of a new snapshot with one from before
tells the two apart.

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
    nmodels        u32  the MMIO models' passthrough bytes, as pairs
      u64 ...           (address, byte); a value past a byte, from a file
                        written before they were bytes, is its bytes from
                        the address on, little-endian
    fault_pc       u64  the lockup detector: the pc of the last fault
                        delivered as an exception (all ones: none)
    faults_here    u32  how many times in a row it has faulted there
    fault_retired  u64  `retired` just after that fault -- "in a row"
                        means nothing retired in between
    console_seen   u64  console input with a timeline (live, recorded or
                        replayed: src/emu/io/input_log.zig): bytes arrived
                        as of the last query -- the input log position
    console_hash   u64  Wyhash (seed 0) of those bytes
    console_q_at   u64  the last console query's clock
    console_q_ord  u32  queries so far at that clock

The fault fields were appended to ENGN after version 2 was set; a file
without them reads them as none, so a reader should take ENGN's length
from its header and not assume the section ends after the models. The
console fields came after them (M18), and read as zeros when absent.

### SMP -- cores 1.. (several cores only)

A machine with several cores (`"cpus"`, PLAN.md M19) writes this after
ENGN; CPUS, CORE and ENGN hold core 0. Absent with one core.

    len      u32, bytes  the scheduler's state (src/core/session.zig `Smp.encode`:
                         the machine clock, the time warped, the core
                         whose turn is next, the round's budget, what is
                         left of the turn under way, rr's kick timer, a
                         kick pending on the running core (a byte, after
                         the bound core's; zero in files before M22), the
                         exit requests, each core's exclusive-monitor
                         granule as it left it)
    ncores   u32         cores 1..
      len u32, state     the core's CPU state (CPUS's schema)
      len u32, core      its `Core` (CORE's layout hash)
      retired u64, sleep_offset u64, clock u64, resume_at u8,
      fault_pc u64, faults_here u32, fault_retired u64
                         its engine, as ENGN's fields of those names

## Versioning

The version is bumped for a change an older reader would misread. New
sections are not such a change. Version 1 (1013713) had no `clock` in
ENGN; it is not read.

A change to a frontend's `Core` (or the `State` schema) is not a version
bump: the CORE section's layout hash and the CPUS schema already tell
another build's snapshot apart, and a restore refuses one whose either
differs -- `cannot restore 'FILE': the CPU state layout differs (a
snapshot from another ladybug build: VERSION)`, exit 3 (`--json`: that
`error`), nothing run; `--force` does not override it. The A-profile
frontend's cores share one `Core`, so a change for one moves them all:
PLAN.md M33 FT-2 stage 3 (the Cortex-R52's Hyp mode, MPUs and PMU) did,
and snapshots of ARMv4T, ARMv5TE, ARMv7-A and Cortex-R5 machines taken
before it are refused. Its stage C (the R52's Hyp timer, and the GIC's
interrupt count, which the A-profile and AArch64 `Core`s both hold as
the GIC's bytes) did again, for those and for every AArch64 machine. So
did its leftovers on the R52 (2026-12-11): the GIC's running priority is
now its active priority registers (`apr`, QEMU's state) where it was a
list of the acknowledged interrupts.
