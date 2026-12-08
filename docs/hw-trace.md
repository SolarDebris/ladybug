# Recorded hardware

Device accesses recorded on real hardware are a reference ladybug can be
compared against, and a model it can replay (PLAN.md M28 IO-4). ladybug
never drives the hardware: the recordings are files you make with a
debugger, a trace probe or a logic analyser, and convert.

```sh
ladybug hwtrace import --from openocd session.log -o usart.jsonl --device STM32F407
ladybug hwtrace info usart.jsonl
ladybug diff -M board.json fw.elf --ref hw:usart.jsonl          # ladybug.hw-diff/1
```

## The format: `ladybug.hw-trace/1`

JSON lines. The first line is a header:

```json
{"schema": "ladybug.hw-trace/1", "source": "openocd", "device": "STM32F407", "scope": "windows"}
```

then one record per line -- a register access:

```json
{"op": "r", "addr": 1073811460, "size": 4, "value": 192, "t": 1200, "pc": 134218000}
```

| Field | |
|---|---|
| `op` | `r` or `w` |
| `addr`, `size`, `value` | the access: an address, 1/2/4/8 bytes, the value read or written |
| `t` | optional: a time in the recorder's unit (only the order matters) |
| `pc` | optional: the instruction that made it, when the recorder knows (ITM's PC packets) |

or a bus transaction:

```json
{"bus": "i2c", "op": "w", "addr7": 80, "data": [0, 16, 1, 0, 0, 0], "nack": true}
{"bus": "spi", "mosi": [159, 0, 0, 0], "miso": [255, 239, 64, 22]}
```

or an exception entry or return (what a draft model learns its interrupt
from):

```json
{"exc": 53, "event": "enter", "t": 1300, "pc": 134218200}
```

(`exc` in the architecture's numbering -- on the M profile 16 + the IRQ --
and `pc` where execution continues). Tools that compare accesses skip
these records.

`scope` in the header says what the recorder saw: `windows` (the default:
every access in the 1 KiB windows the recording touches -- a debugger
session stepping through a driver) or `addresses` (only the addresses it
has -- a DWT comparator watching one register).

`ladybug emu --mmio-log FILE` writes ladybug's own accesses in this format
(`--mmio-log-range LO-HI` or `LO+LEN`, repeatable, keeps a window; every
exception entry and return is a line too), and a
bus controller model with `"log": true` (the library's STM32 I2C and SPI)
writes each transaction as a `hwtrace {...}` line on stderr.

## Importers

`ladybug hwtrace import --from FORMAT IN -o OUT` (and MCP's `hwtrace`):

| Format | What it reads |
|---|---|
| `csv` | a header row naming `op` (or `rw`, `dir`), `addr` (`address`), `value` (`data`), optionally `size`, `t`, `pc`; `r`/`w`, `read`/`write`; decimal or `0x` numbers |
| `openocd` | an OpenOCD telnet session or log: `mdw`/`mdh`/`mdb ADDR [N]` and the lines they print, `mww`/`mwh`/`mwb ADDR VALUE` |
| `gdb` | a GDB session log: `x/Nx[bhwg] ADDR` and its output, `set {TYPE}ADDR = V`, `set *(TYPE*)ADDR = V`, `p/x *(TYPE*)ADDR` and its `$N = V` |
| `itm` | a raw SWO capture (ITM/DWT protocol, ARMv7-M ARM D4): DWT data value packets, with `--dwt N=ADDR` naming what comparator N watched; address-offset packets refine the address, PC value packets give `pc`, local timestamps `t`; exception trace packets (DWT_CTRL.EXCTRCENA) are exception records; sync, overflow, instrumentation and extension packets are skipped. Sets `scope: addresses` |
| `saleae-i2c` | Saleae Logic 2's I2C analyser exported as CSV (start, address, data, stop rows): one transaction per start; `--address-8bit` if the analyser shows 8-bit addresses |
| `saleae-spi` | Saleae Logic 2's SPI analyser exported as CSV (enable, result, disable rows): one transaction per enable |
| `ladybug` | ladybug's stderr: the `hwtrace` lines of a controller's log, and `--mmio-log` lines |

`hwtrace info FILE [--json]` (`ladybug.hw-trace-info/1`) lists the
registers, the windows, the busiest registers with the values read, and
the I2C addresses.

## `diff --ref hw:FILE`

ladybug runs the image with `--mmio-log` over the recording's windows and
lines the two up:

- **Polls collapse.** Consecutive reads of one register returning one
  value are one event on both sides. Unless `--strict`, a poll where one
  side saw an extra value (the hardware read BUSY then READY, ladybug
  READY at once) is skipped and counted (`polls_skipped`).
- **The first difference** is classified: `read-value` (the same register
  read, another value: the model answers what the hardware did not),
  `write-value` (the same register written differently: the firmware
  computed it from something else), `path` (another register or
  direction: the firmware took another path), `ladybug-short` (ladybug's
  run ended inside the recording). ladybug running past the recording's
  end is not a divergence.
- **Per register**, where the two sides' write counts or sets of read
  values differ (`registers`).
- **Bus transactions** (`bus`), in order, when the recording has them: the
  address, direction and bytes (I2C), MOSI and MISO (SPI).

Register names come from the machine file's peripherals (`i2c1+0x24`).
The object (`ladybug.hw-diff/1`, docs/json.md) has `exit_code`: 0 agree,
1 diverged, 3 ladybug could not run.

## Replaying a device

`plugins/lib/replay.lua`'s `replay` model answers a device from a
recording, the way M18's replay feeds console input -- per device:

```json
{ "name": "i2c1", "plugin": "replay.lua", "model": "replay", "base": "0x40005400", "size": "0x400",
  "files": { "trace": "i2c1-hw.jsonl" }, "args": { "base": "0x40005400" } }
```

Each register's recorded reads are answered in order, then its last value
again; a register never read in the recording answers its last write (or
`args.default`). Writes are checked against the recording's writes to the
same register: a mismatch is a log line (the first `max_log`, 8) and, with
`"strict": true`, stops the run. `args.base` is the device's address in the
recording, if it differs from where the machine maps it.

## A model from a recording

`ladybug model --from-log REC` drafts a Lua model of each device in a
recording (PLAN.md M31 RE-2): what the recording showed, said as rules
where it can be, replayed where it cannot.

```sh
ladybug emu -M board.json fw.elf --mmio-log rec.jsonl          # or hwtrace import
ladybug model --from-log rec.jsonl -M board.json --window i2c1=0x40005400+0x400 \
    -o i2c1_draft.lua --machine-out board-draft.json --check fw.elf
```

```
i2c1 at 0x40005400: 9 registers (const 2, replay 1, rw 1, rw+replay 1, status+replay 1, wo 3), 3 with bits replayed; the recording's 1377 reads, 1377 answered as recorded -> i2c1_draft.lua
  +0x0 i2c1+0x0: rw
  +0x18 i2c1+0x18: status+replay
  +0x24 i2c1+0x24: replay
  ...
machine with the draft: board-draft.json
check: 2584 events matched; no divergence
```

The windows are the machine file's peripherals the records fall in (`-M`),
else the 1 KiB windows touched, adjacent ones merged; `--window
[NAME=]LO+LEN` picks them. On the M profile the private peripheral bus
(0xe0000000 up) and a machine's CLINT are left out: they are the machine's.

Per register (by offset, as `replay.lua`), the bits of every read are
explained in this order:

| Rule | What it says |
|---|---|
| echo (`rw`) | after a write, the read gives the written bit back, every time; the bits that varied before the first write are not echo. A register never read is storage (`wo`) |
| fixed (`const`) | the same value in every read |
| `counter` | three or more reads, increasing modulo the width, linear in the recording's clock to a tick: one tick every `period` clock units (with no clock: a constant step a read) |
| `status` | for each bit left, per *event* -- an access to the window that is not a read of this register: `w:OFF` a write, `r:OFF` a read of another register -- "v0 for K reads after it, then v1" fits every read that follows it (BUSY then READY; RXNE cleared by reading the data register). An event that does not fit is split by the value written (`w:OFF=VAL`) |
| `replay` | what is left, as recorded: each event that changes these bits starts a trajectory (the reads until the next), the last value held. A read of a register the firmware polls is no such event, so a data register's bytes and a status register's states stay in step with the firmware's writes when it polls longer or shorter than the recording |
| `console` | written bytes that are text and not read back: printed (`dev:console_write`) |

The interrupt: each exception (the recording's `exc` records) whose
handler touches the window. Raised a delay after the window's access that
preceded each entry (`after`: the smallest delay seen, per event), at a
steady interval (`periodic`), or at the recorded instants (`times`);
lowered by the access the handler starts with. On the M profile the
peripheral entry gets `irq` = exception - 16. Delays are in the
recording's clock: `emu --mmio-log`'s is the machine clock the draft runs
on; a recorder's own unit needs converting.

The draft (`-o FILE`) is one Lua file in `plugins/lib/`'s shape: `REGS` (a
commented entry per register: its rule in words, then the data) and
`IRQS`, then a fixed runtime that applies them. To change what the device
does, edit the table. `--library DIR` writes it into DIR with an entry in
DIR/manifest.json (`--family F`; docs/model-library.md) so `scaffold
--library DIR` wires it; `--machine-out M2` writes a copy of `-M` with the
draft in place of the window's peripheral. `--json` prints
`ladybug.model-draft/1` (docs/json.md): each register's kind and rule,
the interrupts, and `agreement` -- the recording replayed through a
simulator of the runtime, every read answered as recorded unless a
counter is a tick off.

`--check IMAGE` (with `--machine-out`) runs the image on the drafted
machine against the recording's drafted windows, as `diff --ref hw:`
does, with a peripheral report: the first divergence and the polls left
waiting (which bit of which register: the entry to edit). `--emu-args`
passes options to the run (`--end-output`).

What a draft does not know: anything the recording did not exercise (a
register never read answers its last write; an event never seen changes
nothing), state a value depends on beyond the last event (an I2C
controller's byte count: its ISR is replayed, keyed by the writes), DMA,
and a device another model reads through the script registry (an SPI
model's GPIO chip select).
