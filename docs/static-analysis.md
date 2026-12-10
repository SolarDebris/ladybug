# Static analysis: identify, triage, and the importers

Three tools look at a firmware image without running it (PLAN.md M28
RH-3, RH-4, PK-2): `ladybug identify` names its library functions,
`ladybug triage` says what it is and which functions touch which device
registers, and the importers put both into Ghidra or IDA. All three work on
a stripped image; none reads the image's symbol table to name anything
(triage reports the symbols it has, beside identify's names).

    ladybug identify fw.elf --json                  # ladybug.identify/1
    ladybug triage fw.elf --svd PART.svd --json     # ladybug.triage/1
    ladybug emu -M m.json --names triage.json --mmio-report r.json fw.elf

The JSON schemas are in docs/json.md; the MCP server has both as tools
(docs/mcp.md).

## identify

A FLIRT-like signature per library function: its bytes as the library's
object holds them, every byte a relocation rewrites masked, its size, a
CRC-32 over the whole of it with the masked bytes zeroed, and the names it
calls at which offsets. The image's code is scanned at every aligned offset
for four unmasked bytes near a signature's start; the prefix and the CRC
decide. Then:

- functions with fewer than `--min-bytes` (12) unmasked bytes -- a `bx lr`,
  a getter -- are not scanned for: a named function's call to one names it
  (`how: callgraph_bytes` when its bytes then match that name's signature,
  `callgraph` when nothing confirms it);
- signatures with the same bytes and different names are told apart by
  what they call (`bytes_calls`), or reported as `ambiguous`;
- overlapping matches go to the one with more unmasked bytes;
- a HAL's or CMSIS's older name for the same code is an `alias`
  (`HAL_EnableDBGSleepMode` for `HAL_DBGMCU_EnableDBGSleepMode`,
  `NVIC_SetPriority` for `__NVIC_SetPriority`).

### The signatures

Compiled into the binary from `src/analysis/sigs/*.sig.gz`, which
`tools/sigs/build_sigs.sh [WORK]` regenerates from pinned sources (each
input's SHA-256 is in the script):

| File | Library | Built by |
|---|---|---|
| `thumb.sig.gz` | newlib 2.5.0 and newlib-nano, libm, libgcc 6.3.1 | GNU Arm Embedded 6-2017-q2-update's multilibs v6-m, v7-m, v7e-m, v7e-m/fpv4-sp/hard (the toolchain of the P2IM firmware) |
| | newlib 4.4.0 and newlib-nano, libm, libgcc 14.2.1 | Arm GNU Toolchain 14.2.Rel1's v6-m, v7-m, v7e-m (nofp), v7e-m+fp/hard |
| | STM32F4 HAL 1.7.6 (STM32F429xx) | gcc 6.3.1 at -O0, -Og, -Os, -O2, soft float |
| | STM32G4 HAL 1.2.7 (STM32G474xx) | gcc 14.2.1 at -O0, -Og, -Os, -O2, fpv4-sp hard float |
| `riscv32.sig.gz` | ESP-IDF v5.5.6's libraries (FreeRTOS, esp_system, hal, heap, spi_flash, ...), newlib 4.3.0, libgcc 14.2.0 | ESP-IDF's hello_world and uart_echo for the ESP32-C3, linked with `--emit-relocs` |

RISC-V signatures come from linked images, not objects: the linker's
relaxation turns a call's AUIPC+JALR into a JAL and an address's LUI+ADDI
into a GP-relative ADDI, so an object's bytes are not the image's (486 of
the 846 functions of hello_world differ in size from their object's). With
`--emit-relocs` the image keeps its relocations, relaxed, and those are the
masks. ARM's linker changes no code, so its signatures come straight from
the objects.

`tools/sigs/gen_sigs.py` writes the format (`objs` for relocatable objects
and archives, `linked` for an `--emit-relocs` image, `merge`); its
docstring is the format's definition. `identify --sigs FILE` adds a file of
your own -- a vendor SDK you built, another HAL version -- and
`--no-builtin` leaves the compiled-in ones out.

### How well

tests/firmware/identify_check.py scores identify on the repository's images
against their own symbols (precision: named correctly / named; recall:
named correctly / the image's functions some signature carries), at the
default `--min-bytes 12`:

| Image | Precision | Recall | Note |
|---|---|---|---|
| P2IM PLC (STM32F4 HAL, -Og) | 0.97 | 0.70 | the HAL is a 2017 version; signatures are 1.7.6 |
| P2IM CNC (HAL at -O0, full newlib) | 0.99 | 0.53 | |
| P2IM Reflow Oven, Gateway (F1/F4 HAL) | 0.96 | 0.51-0.54 | |
| P2IM Console (K64F, newlib) | 1.00 | 0.85 | |
| P2IM Soldering Iron (LTO), Drone, Robot (gcc 7) | 0.87-1.00 | 0.13-0.22 | LTO renames and merges; another gcc |
| P2IM Heat Press, Steering (Arduino, gcc 4.8) | 0.90-0.93 | 0.13-0.16 | only newlib's assembler routines match |
| AG-7's STM32G474 app (G4 HAL 1.2.7, gcc 14.2) | 1.00 | 1.00 | |
| ESP32-C3 hello_world, uart_echo (the signatures' sources) | 1.00 | 0.96 | |
| ESP32-C3 crypto, fuzz (not) | 0.98-1.00 | 0.92-0.96 | |
| All 15 | 0.99 | 0.80 | |

MicroPython for the micro:bit has no symbols to score against: 78
functions named, all newlib. What decides recall is whether the library
was built by the compiler, version and flags the signatures were: exact
matches across versions are luck (the 2017 HAL against 1.7.6), and LTO
defeats byte signatures.

## triage

`ladybug triage IMAGE [--svd F] [--json]`:

- the image (as `identify` opens it: an ELF or container at its own
  addresses, a raw image at `--base` or the base finder's), the entry, a
  Cortex-M vector table and its handlers by name;
- `findings`: RTOS, SDK, libraries and compiler, with versions and where
  each came from -- a function the symbols or identify name (`xTaskCreate`,
  `HAL_Init`, `z_cstart`), identify's library labels, strings ("Booting
  Zephyr OS", "MicroPython v1.9.2"), the ELF's `.comment`, ESP-IDF's
  `esp_app_desc_t`, what `HAL_GetHalVersion` returns;
- interesting strings;
- the static device map.

### The device map

For every function -- the image's symbols, identify's names, the vector
table, the entry, and every call target and code pointer found on the way
-- triage lifts each block with the frontend's own lifter
(`Session.liftAt`, on a machine it makes in memory for the image) and
evaluates the IR over known-or-unknown values: constants, every pure op
folded the way the interpreter computes it, loads from the image's constant
bytes (code, literal pools, read-only data) as the values there. Registers
known at a block's end flow to its successors; where paths meet, what they
agree on stays known. A guest load or store whose address is then a
constant in device space is an access. A call goes on at its return with
the callee-saved registers kept; the callee is walked once per distinct
set of argument values its direct calls pass (up to four, then what they
agree on), and a RAM word that every constant-address store writes with
one value reads as that value -- each a pass, until nothing changes. So
the ESP32-C3's SYSTIMER, stored by `systimer_hal_init(&hal)` as
`hal->dev = &SYSTIMER` and read back by its caller as `hal->dev`, is
found.

Device space is the Cortex-M peripheral and system regions, the ESP32-C3's
peripheral window, MIPS32's KSEG1 (0xa0000000-0xbfffffff) less the
image's own memory seen uncached, or (other images) anything outside the
image's own segments. Cortex-M, RISC-V, MIPS32 and the A profile (A32 and
AArch64) are walked; Xtensa and x86 get the facts and a `note`. On the A
profile a store outside the image counts as a device access: a boot that
copies its vectors to 0 shows them as one (PLAN.md M33 FT-7). On MIPS32
the same holds for KSEG1: RAM the image does not carry but uses
uncached (a PIC32-style link's data and stack at 0xa000xxxx, a boot ROM's
stack) shows as device registers beside the real ones.

What it cannot see: an address from what is not a constant there -- a
pointer read from the heap, a context a caller built at run time, a table
indexed by a run-time value -- and code reached only through tables.
tests/firmware/triage_check.py measures it against real runs: every device
access site a run of the P2IM PLC (3M instructions: 29 sites) and of
MicroPython (2M: 7) makes is in the static map; of the ESP32-C3
hello_world's app (888 sites to its restart countdown) 353, 0.40 -- ESP-IDF's
drivers reach most register blocks through context structs. A run of each
takes 0.05-0.3 s.

## Ghidra and IDA

`tools/ghidra/LadybugImport.java` (a GhidraScript; Script Manager, or
headless) and `tools/ida/ladybug_import.py` (IDAPython) read an identify or
triage JSON and, optionally, a drcov file from `ladybug emu --coverage`:

    analyzeHeadless PROJ_DIR PROJ -import fw.elf -processor ARM:LE:32:Cortex \
        -scriptPath tools/ghidra -postScript LadybugImport.java triage.json run.drcov
    idat -A -S"tools/ida/ladybug_import.py triage.json run.drcov" fw.elf

- identify's names: a function at each address (Thumb context on ARM),
  named as imported (a name you gave stays), the library and how it was
  found in a plate comment, aliases as extra labels;
- with `triage --svd`: a volatile, uninitialised memory block per
  peripheral not already mapped, a label and a data item per register;
- the device map: a read or write reference from each access's instruction
  to the register, "writes RCC.CR = 0x00000001" as a comment there, the
  registers in the function's plate comment;
- drcov: a "ladybug coverage" bookmark per block that ran (and in the GUI,
  the blocks coloured). Lighthouse (IDA, Binary Ninja) reads the same drcov
  directly: a module per loaded code segment, named by the image's file
  name (docs/instrumentation.md).

tests/firmware/ghidra_check.py checks what both read and runs the Ghidra
script headless when Ghidra is installed (tested with 12.1.2): every
identify name becomes a Ghidra function of that name, every device access a
reference, every covered block a bookmark. The IDA script is not run in
this repository (no IDA here); it reads the same data.
