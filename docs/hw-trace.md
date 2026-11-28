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

`scope` in the header says what the recorder saw: `windows` (the default:
every access in the 1 KiB windows the recording touches -- a debugger
session stepping through a driver) or `addresses` (only the addresses it
has -- a DWT comparator watching one register).

`ladybug emu --mmio-log FILE` writes ladybug's own accesses in this format
(`--mmio-log-range LO-HI` or `LO+LEN`, repeatable, keeps a window), and a
bus controller model with `"log": true` (the library's STM32 I2C and SPI)
writes each transaction as a `hwtrace {...}` line on stderr.

## Importers

`ladybug hwtrace import --from FORMAT IN -o OUT` (and MCP's `hwtrace`):

| Format | What it reads |
|---|---|
| `csv` | a header row naming `op` (or `rw`, `dir`), `addr` (`address`), `value` (`data`), optionally `size`, `t`, `pc`; `r`/`w`, `read`/`write`; decimal or `0x` numbers |
| `openocd` | an OpenOCD telnet session or log: `mdw`/`mdh`/`mdb ADDR [N]` and the lines they print, `mww`/`mwh`/`mwb ADDR VALUE` |
| `gdb` | a GDB session log: `x/Nx[bhwg] ADDR` and its output, `set {TYPE}ADDR = V`, `set *(TYPE*)ADDR = V`, `p/x *(TYPE*)ADDR` and its `$N = V` |
| `itm` | a raw SWO capture (ITM/DWT protocol, ARMv7-M ARM D4): DWT data value packets, with `--dwt N=ADDR` naming what comparator N watched; address-offset packets refine the address, PC value packets give `pc`, local timestamps `t`; sync, overflow, instrumentation and extension packets are skipped. Sets `scope: addresses` |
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
