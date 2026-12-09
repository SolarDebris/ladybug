---
name: rehost
description: Rehost a firmware image in ladybug -- build the machine file, peripheral models and checks that make it boot. Use when given a firmware image (ELF, raw .bin, HEX) with no machine file, when a firmware stalls in ladybug on a peripheral it does not model, or when asked to write a peripheral model for one.
---

# Rehosting a firmware image

The goal: the firmware reaches its **console output or its main loop** in
`ladybug emu`, with every device it needs on the way modelled well enough.
The loop is *identify, scaffold, run, read the report, model, verify*,
round after round, each round moving the stop further into the boot.
Every command below has `--json`; read that, not the text. The schemas,
stop kinds and exit codes are docs/json.md.

Run every ladybug command under `timeout -s KILL N`. Keep each round's
files in its own directory (`board/r1`, `board/r2`, ...) so a wrong guess
can be undone.

## With the `ladybug` MCP tools

When the `ladybug` MCP server is connected (docs/mcp.md; `claude mcp add
ladybug -- <build>/bin/ladybug mcp`), drive the loop through it: one
session keeps the machine, its snapshots and the report between steps, so
a round costs a reload and a restore instead of a boot. The steps below
map onto tools:

| Step | Tool |
|---|---|
| 2 scaffold | `open {image, svd}` with no `machine` scaffolds one; later rounds: `scaffold {out}` from the session's report |
| 3 run | `snapshot {action: save, name: reset}` once, then `run {until_unmodelled: true}` or `run {max_insns}` |
| 4 read the report | `mmio_report {patterns_only: true}`; a run's `report_patterns` has the top five |
| 5 model | edit the `.lua`, `reload {}`, `snapshot {action: restore, name: reset}`, `run`; or `hle {library, functions}` to replace a driver call instead |
| 6 verify | `diff {reference}`, `run {until_output}`, `console` |
| 7 snapshot | `snapshot {action: save, name, file}` |
| then fuzz | `fuzz {seeds, cmplog, sanitize}`: triaged crashes |
| try models side by side | `fork {from: SNAPSHOT, candidates: [{name, machine or plugins or hle}, ...]}`, then `compare {goal: {output: "TEXT"}}` ranks them by goal, stuck polls and sites; `keep {target}` the best |
| why does it branch there | `dataflow {sources: ["console"], branches: ["func+0x1c"]}`: which input byte (or device register: `devices`, `mmio:ADDR`) decides the branch, where the input lands |
| who wrote this | `reverse {action: start}` before the run; then `reverse {action: last_write, address}`, `registers {ago: N}`, `last_change {register}`, `goto {at}` |

Each result is the JSON the CLI's `--json` gives (docs/json.md). A tool
that fails says why in its error text: fix the argument or the model and
call it again. The CLI commands below stay the reference for what each
step means.

## 1. Identify

```sh
ladybug triage IMAGE --svd PART.svd --json     # MCP: triage {image, svd}
```

Start here: it reads the image without running it. `isa`, `base`,
`entry`, `vector_table`; `findings` -- the RTOS, the SDK (STM32Cube HAL,
ESP-IDF, nRF5, ...), the libraries and the compiler, each with a version
and `version_from` (a `signatures` version is the closest one ladybug
knows, not proof); `identify` -- the library functions it named in a
stripped image (`ladybug identify IMAGE --json` alone; MCP `identify`);
and `device_map.devices` -- every device register some function reads or
writes, found statically: the devices the boot will need, before the
first run. Pass the triage (or identify) JSON to `emu --names FILE` so a
stripped image's report and stops name HAL functions. docs/static-analysis.md.

```sh
ladybug inspect IMAGE --json
```

`format`, `elf_arch`, `segments`, `entry`, and for a raw image the base
finder's `candidates`. Then find the part: strings in the image (`strings
IMAGE | grep -i -E 'stm32|nrf|esp|sam|lpc|version'`), the symbols
(`symbols` > 0 means `nm` names the HAL), the vector table's size. For a
Cortex-M part, get its CMSIS-SVD (the cmsis-svd-data repository has most
vendors'): it names every register in what follows.

If `machines/` holds the same board or a close one (`grep -l` its name or
its UART's base address there), start from it with `--machine` below
instead of from nothing: its CPU, memory map and devices are verified
against QEMU.

Look for a model family too, before writing one: the models in
`plugins/` and `tests/firmware/plugins/` take arguments that cover a
vendor's parts. `tests/firmware/plugins/stm32.lua` has the STM32 RCC
(`"family"`: `f1`, `f4`, `l4` -- ready bits that follow their enable
bits), the USART (`"layout"`: `v1` F1/F4, `v2` L4/G4/F7 and later) and a
`regfile` with set/clear/mirror rules; `nrf.lua` the nRF5x CLOCK, RTC,
TIMER and UART. A part they do not list is usually one more family: copy
the file into your directory and add it (a new STM32's RCC is its reset
values and ready bits), rather than starting from scaffold's register
tables.

Done when you know the architecture, the core, and where flash and RAM
are -- or which of them scaffold will have to guess.

## 2. Scaffold

```sh
ladybug scaffold IMAGE --svd PART.svd --out board/r1 --json
```

Writes `board/r1/machine.json`. Read every entry of `notes`: each is a
guess (the core, the sizes, an STM32's flash alias at 0) to confirm against
the datasheet. `family` (in the JSON) is the part's family as the model
library sees it (from the SVD, else the image's strings): if it is wrong or
`null`, pass `--family stm32f4` (or `stm32g4`, `nrf51`, `esp32c3`, `fe310`,
...; docs/model-library.md) to every scaffold call. With a family, this
first machine already has every library model of the family wired
(`"wired": "family"` on each peripheral; `--triage` for only the ones the
code touches): run it before writing any model. `"unmapped": "log"` makes every access to a device nobody
models read 0 and print an `unmapped ...` line, which is what the next
step needs. `"cpu"` may name the part or `cortex-m4f`; it is the core.
`ladybug disas IMAGE.elf` labels functions (`<main>:`), so grep it.

- An SVD's reset values are its author's: cmsis-svd-data's are
  generated, and now and then another part's (its STM32G474 gives RCC_CR
  the L4's 0x63; the G4's reference manual says 0x500). For clock and
  status registers take the reference manual's.
- A non-Cortex-M ELF gets flash from its load addresses and RAM from
  where `.data`, `.bss` and the stack run; no devices. A RISC-V part's
  `mtime` and timer interrupt are its CLINT, which the machine file
  declares (`interrupt_controller`, `timebase`: docs/machine-file.md,
  "RISC-V") -- without it a delay or a clock measurement against the RTC
  spins.
- A mask ROM the firmware calls into -- the RP2040's boot ROM, where the
  pico-sdk's memcpy and float library live (`rom_func_lookup`) -- needs
  its bytes in its region: `"file": "bootrom.bin"` on that memory region.
  A Cortex-M image whose vector table is not at its start (an RP2040's
  boot2 before it) starts from that table, as the boot ROM would leave it:
  scaffold finds it and says so (`vector_table`).

## 3. Run

```sh
ladybug emu -M board/r1/machine.json --max-insns 5000000 --json \
    --mmio-report board/r1/report.json --svd PART.svd IMAGE \
    > board/r1/run.json 2> board/r1/run.err
```

With `--json`, stdout is the one object (there is no output-file option:
redirect it). stderr has a line per unmapped access -- millions, on a
poll -- so send it to a file and read the report instead.

Time is instructions: one instruction is one cycle of the core's clock
(a Cortex-M SysTick counts them), so `HAL_Delay(100)` at 170 MHz is 17
million. 5M instructions reaches a banner; a main loop that prints after
a delay needs tens of millions or more. A ReleaseFast build runs a
billion in seconds to a minute: give a generous `--max-insns` and end
the run on the output you expect with `--end-output TEXT`.

Read `stop` first:

| `stop.kind` | What it usually means | Next |
|---|---|---|
| `budget` | still running: check `console`, and the report's stuck polls | step 4 |
| `unmodelled` (`--stop-on unmodelled`) | the first access nothing claims | model that device |
| `unmapped_fetch`, `mem_fault`, `unmapped_read`/`_write` | a wrong memory map (flash too small, RAM missing, a base off), or a device read returned garbage that became a pointer | `backtrace`, `recent_blocks`, `disassembly`; fix the map or the model |
| `undefined_instruction` | the wrong core (FPU or DSP instructions on a core without them), or executing data | `--cpu`, or the map |
| `fault_loop`, `lockup` | stuck in a fault handler: the `backtrace`'s exception frame says where it faulted; a `lockup` at pc 0 early on is usually a missing RAM region (the stack) -- the `unmapped write` lines in stderr give its address | as for the fault |
| `halt` | a branch to itself with nothing to leave it: the program's end (`_exit`), or an error handler with interrupts off -- HAL's `Error_Handler` after a timeout. With a timer interrupt that could still leave it (a CLINT, an enabled SysTick) the same loop runs to the `budget` instead: end such a run with `--end-output` | `backtrace` says who called it; the report's polls with `stuck: false` that "went on with the value unchanged" are the waits that timed out |
| `wfi` | waiting for an interrupt nothing raises: a timer or a UART interrupt to model | model it, or `interrupts` in the machine file |
| `plugin_error` (exit 3) | your Lua model raised an error: `stop.message` | fix the model |

`--stop-on unmodelled` (exit 4) ends the run at the first unclaimed
access: the quickest way to see the next device the boot needs.

## 4. Read the report

`board/r1/report.json` (`ladybug.mmio-report/1`): `patterns` first, most
useful first.

- **poll, `stuck: true`**: the firmware is spinning on a register right
  now; `summary` says which bit it waits for (`waits ... for bit 17 of
  RCC.CR [HSERDY] to be set`). This is the stall to fix first. When it
  says `guess: true` ("what it tests was not inferred"), the bit is a
  guess: disassemble the poll's `pc` (the MCP `disassemble` tool, or objdump
  `--start-address`) and read the test before you trust it. A poll that
  compares the whole register (`while (selected != 1)`: `cmp r3, #1;
  bne`) wants that exact value, and holding bits set never ends it (the
  RP2040's CLK_SYS_SELECTED, one-hot of the source just chosen).
- **poll, `stuck: false`**: a wait it left (or timed out of: `then went on
  with the value unchanged`). A timeout usually still matters: HAL code
  returns an error and takes a different path.
- **read_back**: a register read after it was written. Echoing what was
  written means storage is enough; on a modelled device, a mismatch means
  a status or read-only register.
- **read_once**: an ID, calibration or reset-cause register: give it the
  value the datasheet says.

`windows[].registers[].suggest` is the per-register guess scaffold uses:
`rw` (storage) or `ro`, the value to read, the bits to hold.

## 5. Model

Generate a model for every device the report saw unmodelled, into the
next round's directory:

```sh
ladybug scaffold IMAGE --svd PART.svd --machine board/r1/machine.json \
    --report board/r1/report.json --out board/r2
```

Where the model library (plugins/lib, docs/model-library.md) has the
part's block -- STM32 RCC/PWR/FLASH/GPIO/USART/TIM, nRF CLOCK/UART/RTC/
TIMER/NVMC/PPI..., the FE310's, the RP2040's, the ESP32-C3's UART/timers -- scaffold wires
the library model in (`plugins[].library` in the JSON, with `covers` and
`leaves_out`): a real model, not a guess, so prefer it and read what it
leaves out. Everything else gets a stub: each `board/r2/periph_<name>.lua`
holds a register table, the bits a poll waits for held set or clear
(`HOLD_SET`, `HOLD_CLEAR`), and every guess as a comment. It covers only
the devices this run reached: a HAL's clock setup goes on to the flash
controller (wait states written and read back) and the GPIO ports, so
adding the devices you can see the code will need (`nm` the image, the
SVD's peripherals) as storage -- `"plugin": "builtin"`, model `regfile` --
saves a round each. Edit them: a device already modelled by an earlier round is not
regenerated, so a new stuck poll on it (`ODSWRDY` after `ODRDY`) is a
line you add to its `HOLD_SET`. Write a real model where behaviour
matters -- a UART that prints, a timer that interrupts. docs/plugins.md is
the API; worked examples:

- `tests/firmware/plugins/stm32.lua`: STM32 RCC (ready bits following
  enable bits), a register file with set/read-only bits, a USART that
  prints (`dev:console_write`) and receives (`dev:console_read`) with its
  interrupt;
- `tests/firmware/plugins/nrf.lua`: nRF CLOCK events and tasks, RTC,
  TIMER and UART with `dev:schedule` timers;
- `plugins/uart.lua` (PL011), `plugins/ns16550.lua`,
  `plugins/esp32c3.lua` (a whole SoC).

To change a library model, copy its file into your directory and name
the copy by its file name (`"plugin": "nrf.lua"`) in every peripheral
that should use it, with the files it `require`s (nrf.lua needs
busdev.lua): a script beside the machine file is the one loaded. Devices
can drive each other: an nRF driver connects one device's event to
another's task through the PPI (Zephyr's UARTE connects ENDTX to STOPTX
and then waits for TXSTOPPED), so keep the PPI the library's `ppi`
model, not storage.

An RTOS idles in WFI (Zephyr, FreeRTOS's tickless idle): the clock skips
to the next timer deadline, so a 500 ms sleep costs no instructions. A
`wfi` stop with a timer modelled means nothing is armed: its interrupt
enable (INTEN, EVTEN), its NVIC enable or its compare value.

**Or skip the device: replace the driver call.** When the firmware has
symbols (or you know a function's address) and a device only matters
through one driver call -- `HAL_UART_Transmit`, `HAL_Delay`/`HAL_GetTick`,
`printf`, `esp_rom_printf`, `vTaskDelay`, `nrfx_uarte_tx`, `printk` -- a
high-level handler replaces the call and the device needs no model at all:
`emu --hle stm32_hal:HAL_UART_Transmit,HAL_Delay,HAL_GetTick` (libraries
`stm32_hal`, `nrf_sdk` (also Zephyr), `esp_idf`, `libc`; or your own
`.lua`), the machine file's `"hle"`, MCP `hle`. docs/hle.md lists what each
handler does; `emu --json`'s `hle` counts the calls. A HAL firmware gets to
its console this way with no peripheral modelled: then model the devices
whose behaviour you need, one at a time.

**Off-chip devices** (docs/devices.md): the library's STM32 I2C and SPI
controllers take an EEPROM, a SPI NOR flash, a register-map sensor or an
SSD1306 in `args.devices`, backed by host files the machine file names in
`"files"` (a FAT or LittleFS image is mounted by being the flash; the
display is a PNG). A MAC gets frames through `"net"` (a socket peer, a
pcap, TAP or the fuzz input). A USB device controller (the STM32 OTG_FS:
`stm32_otg.lua`; the nRF52 USBD: `nrf_usbd.lua`; scaffold wires both)
gets URBs through `"usb"`: `"usbip":
"@NAME"` exports the device over USB/IP -- enumerate it with
`python3 -m ladybug.usbip @NAME --cdc` or MCP `usb` (descriptors, strings,
class traffic), `"record"` the session -- or `"fuzz": true` fuzzes setup
packets and OUT data from that recording (`fuzz --start pc=<main loop>`).
A device you have a hardware recording of can be `replay.lua` instead of a
model (docs/hw-trace.md), or better a draft model of it: `ladybug model
--from-log REC -M machine.json -o dev.lua --machine-out m2.json` (MCP
`model_from_log`, `load: true`) writes each register's rule -- read-back,
fixed bits, status bits that follow a write, a console, the interrupt --
and replays only what no rule explains; each register's comment says
which. `--check IMAGE` runs the firmware on it against the recording and
names the polls it leaves waiting: edit those entries of REGS.

A built-in model needs no Lua for a register you only need to stub:
`"plugin": "builtin"`, model `constant`, `set`, `passthrough` or
`regfile` (docs/machine-file.md, "Built-in models").

Then run again (step 3) with `board/r2/machine.json`. Done with a round
when the stop has moved past the stall the round addressed.

## 6. Verify

The boot is right when it does what the firmware does on hardware, not
just when it stops stalling:

- the firmware's own output: `console` in the run's JSON, or end the run
  on it with `--end-output "TEXT"` (exit 0) and catch failures with
  `--crash-output "TEXT"` (exit 1);
- a reference: `ladybug diff -M MACHINE IMAGE --ref REF` (MCP `diff`)
  runs both and reports the first divergent instruction with both register
  states and the device accesses just before it -- usually the read your
  model answered differently. REF is `qemu-m:BOARD` for a Cortex-M board
  QEMU models, `qemu:PRESET` for the arch suites' boards, `esp32c3`/`esp32`
  for Espressif's QEMU, or `trace:FILE` -- a trace recorded on hardware, or
  ladybug's own `--trace-out` from a model you trust, to catch a
  regression while you change it (docs/mcp.md, "ladybug diff"), or
  `hw:FILE` -- register accesses the user recorded on the board (an
  OpenOCD or GDB log, an ITM capture, a logic analyser's I2C/SPI export,
  converted by `ladybug hwtrace import` / MCP `hwtrace`): the first
  register read your model answers differently from the hardware
  (`read-value`), and where the firmware's path left the recording;
- QEMU on a board `diff` has no preset for (`qemu-system-riscv32 -M
  sifive_e -kernel IMAGE`, `-M b-l475e-iot01a`, ...): compare the
  consoles. A number the firmware measures from time (a CPU frequency
  against its RTC) differs between the two by design;
- two firmware versions (a vendor's patch, a rebuild): `ladybug bdiff -M
  MACHINE OLD NEW --console-in F` (MCP `bdiff {new, console_in}`) runs
  both on the same input and lists where control flow parts, by function
  name even when every address moved (identify's names for stripped
  images), the device accesses only one made, and the output diff
  (docs/bdiff.md);
- the report again: no stuck poll, no unmodelled device at the stop.
  Its `summary` (`sites`: distinct instructions that touched a device;
  `stuck_polls`) is the number to compare two rounds or two machines by:
  a boot that got further has more sites.

## 7. Snapshot past solved stages

Once a boot stage is right, stop re-running it:

```sh
ladybug emu -M board/r3/machine.json --snapshot-at pc=main --snapshot-out board/main.snap IMAGE
ladybug emu -M board/r3/machine.json --restore board/main.snap --json ...
```

`--snapshot-at` also takes `insn=N` and `output=TEXT`. A restored run's
`--max-insns` counts the instructions the snapshot already holds
(`retired`): add the budget to it. A snapshot names
its machine file, image and plugins by hash: one taken before a model
changed is refused on restore (`--force` overrides, for a change that does
not touch the saved state). A snapshot is also where `ladybug fuzz --start
snapshot:FILE` begins.

Once it runs, fuzz it: `fuzz {seeds, cmplog: true, sanitize: true}` (or
`ladybug fuzz --json --cmplog --sanitize`) gets past magic values and
reports heap bugs that do not crash; its `crashes` are already
deduplicated, minimised and classified -- replay one with `emu --input
MINIMIZED` (add `--sanitize` for a sanitizer's; PLAN.md M28 FZ-3..5).

## Done

The firmware prints its banner or reaches its main loop; the final report
has no stuck poll and no unmodelled access on the path; the machine file
and each model carry the datasheet's values where they were guesses. Leave
behind the machine file, the models, and the command that shows it
working.
