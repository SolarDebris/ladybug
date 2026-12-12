# Writing a ladybug peripheral plugin

A plugin models one or more peripherals that a machine file maps into the
address space. ladybug loads plugins at run time, so you can model a device
without recompiling ladybug -- the thing QEMU cannot do.

There are two kinds, with the same behaviour as far as the machine is
concerned:

- **Lua scripts** (`uart.lua`): the default, and what this document covers
  first. No compiler, no build, no ABI to get wrong; ladybug has Lua 5.4
  built in (`deps/lua`, statically linked).
- **Native plugins** (`liblb_uart.so`), C against
  [`include/ladybug_plugin.h`](../include/ladybug_plugin.h): for a model that
  must be fast or wraps existing C code. See [Native plugins](#native-plugins-c-abi).

Both go through the same host layer (`src/emu/plugins/device.zig`): interrupt wiring,
timers, reset kinds, aligned delivery, bus errors, flash-controller routing
and snapshots behave identically whichever you write.

## A complete example

[`plugins/uart.lua`](../plugins/uart.lua) is a PL011 UART; the core of it:

```lua
-- uart.lua
local DR, FR, IMSC, RIS, ICR = 0x000, 0x018, 0x038, 0x03c, 0x044
local INT_TX = 1 << 5

local pl011 = {}

-- Make an instance. `args` is the machine file's "args" as a Lua table.
-- The table returned is this instance's `self`: all of its state.
function pl011.create(dev, args)
  return { imsc = 0, ris = INT_TX, rx = args.rx or "none" }
end

function pl011.read(self, dev, offset, size)
  if offset == FR then return 0x90 end          -- TX empty, RX empty
  if offset == DR and self.rx == "console" then
    return dev:console_read() or 0
  end
  if offset == RIS then return self.ris end
  return 0
end

function pl011.write(self, dev, offset, size, value)
  if offset == DR then
    dev:console_write(string.char(value & 0xff))
  elseif offset == IMSC then
    self.imsc = value & 0x7ff
    dev:irq(0, (self.ris & self.imsc) ~= 0)
  end
end

function pl011.reset(self, dev, kind)     -- kind: "cold" or "warm"
  self.imsc, self.ris = 0, INT_TX
end

return { name = "uart", models = { pl011 = pl011 } }
```

and the machine file that uses it:

```json
"peripherals": [
  { "name": "uart0", "plugin": "uart.lua", "model": "pl011",
    "base": "0x4000c000", "size": "0x1000", "irq": 5,
    "args": { "rx": "console" } }
]
```

[`plugins/timer.lua`](../plugins/timer.lua) is a periodic timer using
`dev:schedule` and `tick`.

## Finding the script

`"plugin"` in a machine file is resolved in this order:

1. A plugin already loaded (by `--plugin`, or by an earlier peripheral) whose
   returned `name` -- or, for a script, whose file name -- matches.
2. A name ending in `.lua`: that path relative to the machine file, then the
   same name in each plugin search directory.
3. A path (contains `/` or ends in `.so`): a native plugin.
4. A bare name: `liblb_<name>.so` and `lib<name>.so` (native), then
   `<name>.lua`, in the search directories.

The search directories, unless the caller gives its own, are the machine
file's own directory first, then the directory ladybug's own code lives in
-- `zig-out/lib` for the library, where `zig build` installs `uart.lua` and
`timer.lua`, or the `ladybug` binary's directory and its sibling `lib`.

**The machine file's directory wins.** A machine description that names
`uart.lua` loads the `uart.lua` sitting beside it, in preference to the one
ladybug ships, which is what makes a self-contained bundle (a board
description and its models in one directory) work without arguments. It
also means a bundle from someone else can replace a peripheral model: a
script runs in the sandbox of this document, so it cannot touch your files
or network, but it does see all of the guest's memory and can drive
interrupts. Read a machine file you did not write before running it, as you
would any other code, or pass the models you trust with `--plugin` (step 1
matches them first) and keep them out of the machine file's directory.

`ladybug emu --plugin path/to/model.lua` loads a script up front, like a
native `--plugin`.

## The script

### `args`

`create` gets the peripheral's machine-file `"args"` as a Lua table:

- JSON objects become tables with **string keys** (`args.map["0x10"]`, not
  `args.map[16]`); arrays become sequences, 1-based (`args.list[1]`).
- Numbers become integers when whole, floats otherwise; `true`/`false`
  booleans; `null` is `nil`.
- A string that is a machine-file number -- decimal, `0x` hex, with an optional
  `K`/`M`/`G` suffix, as addresses and sizes are written everywhere else in a
  machine file -- arrives as that **integer**: `"size": "0x34000"` and
  `"size": "64K"` both give a number. Any other string (`"rx": "console"`)
  stays a string.

### Where state lives

**Everything that changes belongs in `self`.** `self` is what ladybug
snapshots and restores (below) and what makes two instances of one model
independent. Module-level variables (a `local` at the top of the script, or a
global) and upvalues captured by your functions are *shared by every instance
of every model in the script* and are *not snapshotted*: a fuzzer restoring a
snapshot will not put them back. Use them only for constants and helper
functions.

### The script

A script runs once, when it is loaded, and returns its plugin table:

```lua
return { name = "uart", models = { pl011 = pl011, ... } }
```

`name` is how machine files and `--plugin` refer to it; `models` maps each
model name (the machine file's `"model"`) to a table of functions. Each
instance of a model is a table, `self`, that `create` returns.

| Function | When | Returns |
|---|---|---|
| `create(dev, args)` | once per instance, at setup | the new `self` table (required to be a table). Optional: without it `self` starts as `{}`. |
| `read(self, dev, offset, size)` | every guest read of the region | the value (an integer; `nil` reads as 0). **Required.** |
| `write(self, dev, offset, size, value)` | every guest write | nothing. **Required.** |
| `reset(self, dev, kind)` | power-on (`"cold"`) and a guest system reset, SYSRESETREQ (`"warm"`) | nothing. Optional: without it, `create` runs again and its result replaces `self`. |
| `tick(self, dev, key, now)` | a timer scheduled with `dev:schedule(key, ...)` fell due; `now` is the clock | nothing |
| `rom_write(self, dev, addr, size, value)` | a guest store to a ROM region this device controls (flash controller, below) | nothing |
| `save(self)` / `restore(self, str)` | snapshots, only if `self` holds something that cannot be copied (below) | a string / nothing |

Model fields: `aligned32 = true` asks for aligned delivery (below);
`static = { [offset] = value, ... }` declares constant registers the host
answers without calling `read` (ID registers, fixed status bits).

`offset` is relative to the region base; `size` is 1, 2, 4 or 8 bytes; values
are the logical value of the access, whatever the guest's byte order. Lua 5.4
integers are 64-bit and its bitwise operators (`& | ~ << >>`, and `~` as
unary not) are all a register model needs. Mask what you store:
`value & 0xffffffff` for a 32-bit register.

### `dev`: the host

`dev` is the same object in every call for an instance.

| | |
|---|---|
| `dev.base`, `dev.size`, `dev.name` | where the instance is mapped, and its machine-file name |
| `dev:irq(line, level)` | drive one of the device's interrupt lines. `line` is the device's own numbering (0, 1, ...); the machine file maps it (`"irq": 5`, `"irqs": [5, 6]`). `level` is `true`/`false` (or a number, nonzero = high). Level-sensitive: keep it high while the condition holds. Two devices on one machine interrupt are wired-OR. |
| `dev:console_write(str)` | guest output for a human: ladybug's stdout |
| `dev:console_read()` | one byte of console input (`--console-in`), or `nil` when there is none -- which does not end the run |
| `dev:console_pending()` | is console input waiting? Consumes nothing: for a UART that raises its receive interrupt itself. With `--console-in -` input comes live from the terminal: a device then sees only what had arrived by the clock it asks at, and `--record-input FILE` logs those instants so `--replay-input FILE` gives the same answers to the same questions (src/emu/io/input_log.zig) |
| `dev:console_live()` | is console input waiting, or can more still come (`--console-in -` open, a replayed log with input ahead)? False for a run with no console input: a model that polls for input (plugins/lib/console_rx.lua) polls only while it is true |
| `dev:log(str)` | a diagnostic line on stderr, prefixed with the instance name |
| `dev:icount()` | the machine clock: instructions retired plus time skipped while asleep |
| `dev:core()` | the core making the access: 0, or on a machine with several (`"cpus"`) the one whose turn it is. A register each core sees its own of (the RP2040's SIO CPUID, FIFOs and dividers, `plugins/lib/rp2040.lua`) answers by it |
| `dev:schedule(key, deadline)` | call `tick(self, dev, key, now)` when the clock reaches `deadline`. `key` 0 to 15: one pending deadline per key, a new call replaces it. The deadline also wakes a CPU sleeping in WFI (ladybug jumps the clock to it). |
| `dev:cancel(key)` | drop a pending deadline |
| `dev:host_poll(key)` | timer `key` polls the host (console input): with several cores it bounds no core's turn, as QEMU has no such timer |
| `dev:notify_event()` | QEMU's qemu_notify_event (a UART's receive register read): with several cores the running core's turn ends after this instruction, as an -icount QEMU kicks the vCPU when a bottom half is scheduled |
| `dev:notify_event("all")` | The same as round-robin TCG's kick of every vCPU leaves it (rr_kick_vcpu_thread): every other core's exit request set too, so the round ends with the running core's turn and the next core starts a new one, its budget worked out afresh (the ESP32-S3's UARTs) |
| `dev:mem_read(addr, len)` | DMA: `len` (up to 1 MiB) bytes of guest RAM/ROM as a byte string, or `nil` if any of the range is not memory. `string.unpack("<I4", s)` decodes it. |
| `dev:mem_write(addr, bytes)` | DMA write of a **byte string** (build one with `string.pack` or `string.char`; a number is an error, not converted) to RAM or ROM; returns `true`, or `false` if the range is not memory |
| `dev:mem_fill(addr, byte, len)` | fill guest memory with one byte value 0-255 (a flash erase); `true`, or `false` if the range is not memory |
| `dev:shadow(offset, value)` | have the host answer guest reads of `offset` with `value` itself, without calling `read`, until you change it (`dev:shadow(offset, nil)` removes it). For registers with no read side effects that are polled hot; see [Performance](#performance) and [Fast-path rules](#fast-path-rules): shadows are snapshotted, and survive reset. |
| `dev:shadowed(offset)` | the value the host currently answers for a shadowed (or static) register, or nil -- how the model sees what a write shadow or a capture put there. |
| `dev:write_shadow(offset, op, target)` | have the host apply guest writes to the word at `offset` to the shadowed register `target` (default: the same word) itself, without calling `write`: `op` `"store"` (the default; a narrow write merges its bytes), `"set"` (OR the bits in), `"clear"` or `"w1c"` (clear them). `dev:write_shadow(offset, nil)` removes it. |
| `dev:counter(k, spec)` | define host counter `k` (0-3): `spec` is `{ running =, base =, period =, mask =, value = }`; while running its value is `((icount - base) // period) & mask`, stopped it is `value`. Update it wherever the hardware's counter starts, stops, clears or changes rate; nil removes it. `dev:counter(k, running, base, period, mask, value)` is the same without the table, for a model that re-states its counter on every access. |
| `dev:counter_value(k)` | host counter `k` now. |
| `dev:counter_read(offset, k)` | have the host answer reads of `offset` with counter `k` (nil for `k` removes it). |
| `dev:capture(task, cc, k)` | a guest write to `task` with bit 0 set copies counter `k` into the shadowed register `cc`, on the host; no write to `task` calls `write`. For a capture task with no other effect (no interrupt, no reschedule). |
| `dev:fuzz_input(n)` | the next `n` (1-8) bytes of the fuzz input as a little-endian integer, or `nil` once it is exhausted -- which ends the run |
| `dev:file_read(name [, off [, len]])`, `dev:file_size(name)`, `dev:file_write(name, off, bytes)`, `dev:file_set(name, bytes)`, `dev:file_flush([name])` | the host files the machine file's `"files"` gives this peripheral, by name -- a script still names no path (docs/devices.md) |
| `dev:net_send(frame)`, `dev:net_recv()`, `dev:net_pending()` | the Ethernet port the machine file's `"net"` gives it: a frame out, the next frame in (or nil), is one waiting (false with no port) (docs/devices.md) |
| `dev:net_next()` | a linked set's port (docs/link.md): the tick the next queued frame arrives at, which may be in the future, or nil; there `dev:net_recv()` returns the frame and its tick. A radio model times itself by them, and a MAC on an Ethernet end whose port has `"wake": true` re-arms timer 15 from it (opencores_eth.lua) |
| `dev:can_send(frame)`, `dev:can_recv()`, `dev:can_pending()`, `dev:can_online(mode)`, `dev:can_abort(tag)` | the CAN port the machine file's `"can": {}` gives it: a 16-byte frame (SocketCAN's `can_frame`, src/emu/io/candev.zig) offered to the bus, the next frame or confirmation in (or nil), is one waiting, where the controller is (0 off the bus, 1 on it, 2 listening only: only 1 transmits), take back the frame tagged `tag` (true when a link will confirm it, withdrawn or sent; false with none); with no port it is alone on its bus -- nothing goes out, nothing comes in (docs/link.md) |
| `dev:usb_next()`, `dev:usb_done(id, status, data \| actual)`, `dev:usb_pending()` | the USB port the machine file's `"usb"` gives a device controller: the host's next event (`"reset"`; `"urb", id, ep, is_in, setup, data, length, flags`; `"unlink", id`; or nil), an URB's result (status 0 or a negative errno, IN data or the OUT count), is an event waiting (false with no port) (docs/devices.md) |
| `dev:fuzz_active()` | has this run been given a fuzz input (a fuzzer's exec, `emu --input`)? False during the boot to a fuzzing start point, where the input is still empty: a device that feeds the guest from the input (the ESP32-C3 UART's `"rx": "fuzz"`) stays quiet until then. Consumes nothing |
| `dev:fuzz_took(name, offset [, n])` | tells a concolic run (`emu --sym fuzz:NAME`, `fuzz --solve-stalled`; PLAN.md M33 FT-13 S5) that the device is handing the guest `n` (default 1) bytes at `offset` (from 0) of the stream `name`: the next device reads that return those values carry them as variables, so a solver can ask for other bytes there. Call it as the byte leaves the device (busdev.lua's sensor does, per reply byte). No effect on any other run; a device that never calls it keeps its stream concrete |
| `dev:fuzz_stream(name)` | a typed fuzz input's record `name` (PLAN.md M33 FT-5; docs/devices.md's "Fuzzing through the bus devices") as a string -- `""` when the input has none or is plain, `nil` while no input is given at all (so a device does not settle on "none" during the boot to the start point). The device keeps its own position in it, in its state. `fuzz_input` and `fuzz_active` read the typed input's default record |

## Timers

```lua
function tmr.write(self, dev, offset, size, value)
  if offset == CTRL and value & 1 == 1 then
    dev:schedule(0, dev:icount() + self.period)
  end
end

function tmr.tick(self, dev, key, now)
  dev:irq(0, true)
  dev:schedule(0, now + self.period)   -- re-arm
end
```

Up to 16 independent channels (keys 0-15) per instance: an RTC's compare
registers or a TIMER's CC[n] each get a key, with no need to track the
minimum yourself. Pending deadlines are part of the snapshot.

## Bus errors, aligned delivery, flash controllers

- **Bus errors.** `error("bus")` from `read`, `write` or `rom_write` is a
  bus error: the guest takes a precise BusFault (CFSR.PRECISERR, BFAR = the
  address), exactly as for an unmapped address. Use it for reserved
  registers. Any *other* error is a script bug (below).
- **Aligned delivery.** With `aligned32 = true` in the model table, `read` and
  `write` only ever see naturally aligned 4-byte accesses: a narrower or
  unaligned read reads the containing word(s) and picks out the bytes; a
  narrower or straddling write becomes a read-modify-write of each containing
  word. Do not use it where a read has side effects a byte write must not
  trigger (a FIFO data register).
- **Flash controllers.** Name the controller in a ROM region's `"writes"`:
  ```json
  "memory": [ { "name": "flash", "kind": "rom", "base": 0, "size": "256K", "writes": "nvmc" } ],
  "peripherals": [ { "name": "nvmc", "plugin": "nrf.lua", "model": "nvmc", "base": "0x4001e000", "size": "0x1000" } ]
  ```
  Every guest store to the region calls `rom_write(self, dev, addr, size,
  value)` (absolute address). The store changes nothing by itself: program
  flash with `dev:mem_write`, erase with `dev:mem_fill(addr, 0xff, len)`, or
  `error("bus")` if writing is not enabled. Regions also take a `"fill"`
  byte (RAM defaults to 0x00, ROM to 0xff). A minimal NOR-flash controller:

  ```lua
  local nvmc = {}
  function nvmc.create(dev, args) return { config = 0 } end
  function nvmc.read(self, dev, off, size) return off == 0x504 and self.config or 0 end
  function nvmc.write(self, dev, off, size, value)
    if off == 0x504 then self.config = value & 3                   -- CONFIG: 1 write, 2 erase
    elseif off == 0x508 and self.config == 2 then                  -- ERASEPAGE
      dev:mem_fill(value & ~0x3ff, 0xff, 0x400)
    end
  end
  function nvmc.rom_write(self, dev, addr, size, value)
    if self.config ~= 1 then error("bus") end                    -- not write-enabled
    local old = string.unpack("<I4", dev:mem_read(addr & ~3, 4))
    dev:mem_write(addr & ~3, string.pack("<I4", old & value))    -- bits only 1 -> 0
  end
  ```

## Snapshots

ladybug snapshots a machine to fuzz it (restore before every input) and must
put every device back *exactly*. For a script this is automatic: the host
deep-copies each instance's `self` -- integers, floats, strings, booleans and
nested tables, including tables shared between two places and cycles -- and
restores it in place (the `self` table keeps its identity; everything under it
is rebuilt). Integers stay integers and floats floats. The per-instance
`math.random` state and the pending timers are saved too. Restoring the same
snapshot always gives the same state: run input X, then Y, then X again, and X
behaves the same both times.

The copy is canonical: a table's fields are written in the order of their
keys (booleans, integers, floats, strings; docs/snapshot-format.md), not in
`pairs` order, so two instances holding the same values save the same bytes
however their tables came to hold them -- a snapshot of a restored machine is
the snapshot of the machine that was never cut. (A table used as a *key* has
no such order; keep keys to numbers, strings and booleans.) A restore fills
each table in that order, so `pairs` over a restored table may visit its
fields in another order than before the save: as everywhere, do not let a
model's behaviour depend on `pairs` order.

Keep only those types in `self`. A function, a coroutine, userdata or a table
with a metatable in `self` cannot be copied: saving then fails with an error
naming the field (`cannot snapshot self.callbacks[2]: a function ...`). Such a
model provides `save(self)` returning a string and `restore(self, str)`, which
then replace the automatic copy. State outside `self` (a local or global in
the script) is *not* snapshotted -- keep per-instance state in `self`.

## The sandbox

One Lua state per script file; every instance of every model in it is a table
inside that state. Globals are shared between the instances of one script
(and not between scripts); per-instance state belongs in `self`.

Available: the base library (without `load`, `dofile`, `loadfile`; and
`collectgarbage` only as `collectgarbage("count")`), `string`, `table`,
`math`, `utf8`, and `require`. Not available: `io`, `os`, `debug`, `package`,
`coroutine`, or loading precompiled bytecode. `require("name")` loads
`name.lua` from the script's own directory, or failing that from its `lib/`
subdirectory (a plain name: letters, digits, underscore), once, and caches
it. The second place is how a shipped model takes one of the model library's
(plugins/lib) into its own Lua state, where it can reach the script's other
instances: `esp32c3.lua`'s `spi2` is `lib/esp_bus.lua`'s GP-SPI2 with the
script's GDMA behind it. A module in `lib/` that requires another finds it
the same way, from the script's directory. `print` writes to stderr,
prefixed with the instance (or script) name.

Determinism, which fuzzing and replay depend on:

- `math.random` / `math.randomseed` are a per-instance generator, seeded from
  the instance name and saved with the snapshot. Code at load time uses a
  per-script generator.
- The string-hash seed is fixed, so `pairs` over string and number keys visits
  them in the same order on every run. (Tables and other objects used as keys
  hash by address; avoid depending on their `pairs` order.)
- There is no clock, file or OS access to leak nondeterminism in.

### Limits

A plugin cannot hang, crash or exhaust ladybug; each of these ends in a
`plugin-error` stop (or a setup error at load time) instead:

- **Time.** Each callback may run about 20 million Lua VM instructions and 2
  seconds. Past either, the callback is stopped -- and stays stopped: `pcall`
  and `xpcall` cannot catch it, and an `xpcall` handler does not run.
- **Memory.** Each script's Lua state may use 64 MiB. A peripheral can raise
  its script's limit with `"memory_limit": "256M"` in its machine-file entry.
  Running out is an ordinary Lua error ("not enough memory") in the callback
  that asked.
- **Work inside one C function**, where the instruction count cannot see it:
  `string.rep` builds at most 16 MiB; `string.find`/`match`/`gmatch`/`gsub`
  take subjects up to 16 MiB and patterns up to 4 KiB, and refuse a pattern
  that would backtrack for too long ("pattern too expensive") -- ordinary
  patterns are unaffected.
- **Metatables.** `setmetatable` refuses `__gc` (finalizers run outside the
  limits), `__close` and `__mode` (weak tables would make snapshots depend on
  the garbage collector). The string metatable and `dev`'s metatable are
  locked.
- **Snapshots** refuse `self` nested more than 200 tables deep.

A replay of a fuzz input (`ladybug emu --input`, `--start`) snapshots and
restores the devices once before feeding the input, exactly as the fuzzer
does before every input, so the replay's plugin state -- down to `pairs`
order -- is the one the fuzz run had.

## Errors

- **Load or create errors** (a syntax error, an error while the script runs,
  a missing `name`/`models`, a model without `read`/`write`, `create` raising
  or not returning a table) are setup errors: `ladybug` prints the message and
  exits with status 3, like a missing file.
- **An error in a callback** stops the run:

  ```
  [bad_uart.lua] bad_uart.lua:6: DR write rejected
  stack traceback:
  	[C]: in function 'error'
  	bad_uart.lua:6: in function <bad_uart.lua:5>
  stop: plugin-error baduart: pl011.write: bad_uart.lua:6: DR write rejected
  ```

  The traceback goes to stderr; the exit status is 3 (ladybug's side failed,
  not the guest). `ladybug fuzz` stops the campaign the same way instead of
  recording a false crash. So does a `read` returning something that is not an
  integer.
- `error("bus")` is not an error: it is a bus error for the guest (above).

## Performance

Entering Lua costs about 55 ns per access (a `pcall` of a cached function
reference, the `self`/`dev` pushes and the budget bookkeeping), plus whatever
the function does; a PL011-style `read` with a chain of `if`s is about 120 ns
in all, against about 7 ns for a native plugin. Most firmware is not bound by
that, but a firmware that polls a status register millions of times is.

For those, answer hot registers without entering Lua:

- `static = { [0x18] = 0x90 }` in the model table, for a register that never
  changes;
- `dev:shadow(offset, value)`, for one that changes only when the model says
  so: set it in `create` and again wherever the model changes the value
  (a write, a tick, a reset). A shadowed read costs about the same as a
  native one.

Writes have the same kind of fast path, for registers whose writes change
only the register itself:

- `dev:write_shadow(offset, "store"|"set"|"clear"|"w1c", target)`: a plain
  register, or a SET/CLR register pair acting on a shadowed target (the nRF
  GPIO OUTSET/OUTCLR, a register file);
- `dev:counter` plus `dev:counter_read` / `dev:capture`: a timer whose count
  is a function of the machine clock, read directly or through a capture
  task (the nRF TIMER's TASKS_CAPTURE[n] -> CC[n]). The model keeps the
  counter's description current and reads captured values back with
  `dev:shadowed`.

Measured on MicroPython for the micro:bit (nrf51-microbit-lua.json, 100M
instructions, ReleaseFast): the tester's nRF models run in 19.3 s against
11.4 s for the C plugins; with the TIMER captures (557k writes) and the GPIO
register file (400k writes) on these fast paths, 16.0 s with identical
output. What remains is TIMER0's compare and event handling, whose Lua
runs on every access.

What a Lua access costs, measured (M12.P S3) on the same workload: the
host's own part -- pushing the callback and its arguments, the protected
call, the budget -- is about 0.1-0.2 us, which is what a model like the
CMSDK UART (a few dozen Lua instructions per access) pays. The nRF TIMER
model's accesses cost 5-10 us each, because each runs about a thousand
Lua instructions: re-reading its capture registers, stepping the counter,
scanning every EVENTS register for the interrupt line, recomputing the
next deadline, and re-stating its host counter. That is the model's work,
not the call's, and it is where a model's speed is won:

- No table constructors, closures or string building in code that runs on
  every access: each is an allocation and, later, a collection. (A
  `({...})[i]` lookup table belongs at the top of the file.)
- Stop a scan as soon as the answer is known, and look only at what can
  matter (the enabled interrupts, not all 32 events).
- `dev:counter`'s positional form instead of a fresh table.
- Every `dev:` call is a C call; one per access is cheap, a dozen is not.

How much each part was worth, separated (each binary with the old and
the new nrf.lua, nine interleaved runs, identical output in every case):
rewriting the model as described above was **1.32x** on its own; the host
changes -- each `dev`'s `__index` a plain table rather than a C function,
so a method call is one C call instead of two, and the positional
`dev:counter` -- were **1.09-1.14x**; together **1.54x** (12.7 to 19.6
MIPS on MicroPython). Most of the win was in the script. A model that
runs a lot of Lua per access gets about 1.1x from the host changes alone
and has to be written this way for the rest.

The nRF rewrite, as a pattern to copy (`tests/firmware/plugins/nrf.lua`):

```lua
-- Before: a table built on every call, a closure per call, and a scan of
-- every event through a function call each.
local function timer_mask(self) return ({[0]=0xffff,0xff,0xffffff,0xffffffff})[R(self,0x508)&3] end
local function reschedule(self, dev)
  local best = 0
  local function take(d) if d ~= 0 and (best == 0 or d < best) then best = d end end
  ...
local function irq(self, dev)
  local pend = false
  for i = 0, 31 do
    if R(self, 0x100 + 4*i) ~= 0 and (self.inten >> i & 1) ~= 0 then pend = true end
  end
  dev:irq(0, pend)
end
dev:counter(0, { running = r, base = b, period = p, mask = m, value = v })

-- After: the table once, at load; the closure inlined; locals for the
-- fields the loop reads; only enabled events, stopping at the first; the
-- counter without a table.
local MASKS = {[0]=0xffff,0xff,0xffffff,0xffffffff}
local function timer_mask(self) return MASKS[R(self,0x508)&3] end
...
local function irq(self, dev)
  local pend = false
  local regs, inten = self.regs, self.inten
  for i = 0, 31 do
    if (inten >> i & 1) ~= 0 and regs[64 + i] ~= 0 then pend = true; break end
  end
  dev:irq(0, pend)
end
dev:counter(0, r, b, p, m, v)
```

(The positional `dev:counter` is newer than some hosts; nrf.lua detects it
once in `create` with `pcall` and keeps the table form where it is
missing, so the same script runs on both.)

### Fast-path rules

The shadows, write shadows, counters, counter reads and captures are host
tables beside the model, and follow these rules:

- **Reset.** None of them is cleared by a reset. A model with a `reset`
  function must set again (or remove) every one whose value the reset
  changes: shadow the reset values, redefine or remove the counters. A
  model with no `reset` function has `create` run again for a fresh `self`
  on every reset, with the tables left as they were; `create` then has to
  do the same, which it does if it is where the shadows are first set.
- **Snapshots.** All of them are part of the device's snapshot: shadows
  (including values a capture or a write shadow put there), write shadows,
  counters with their running state, counter reads and captures. A restore
  replaces them exactly.
- **Narrow reads.** A byte or halfword read that falls inside a shadowed or
  counter-read word is answered from that word, shifted to the bytes it
  covers, without calling `read`. A shadow at the exact offset of the read
  answers it whatever the size; the address space keeps only the bytes the
  access asked for.
- **Table size.** Each table holds at most one entry per word of the
  device's window (at least 64), plus the model's `static` entries; the
  call that would add one past that raises a Lua error, "too many
  fast-path registers for this device". Replacing an existing entry never
  counts against it.
- **`dev:write_shadow`.** The offset and the target must be word-aligned.
  Defining one creates the target's shadow at 0 if it has none. A narrow
  write is merged by byte lanes for every op: `store` replaces the bytes it
  writes; `set`, `clear` and `w1c` apply only the bits within the written
  bytes. The result is kept to 32 bits.
- **`dev:counter`.** `base` is a machine-clock value (`dev:icount()` units:
  instructions retired plus time skipped while asleep), so a counter
  started now has `base = dev:icount()`; `period` is clock ticks per count.
  A stopped counter reads `value & mask`. Before a clock reaches `base` a
  running counter reads 0. An undefined (or removed) counter reads 0, from
  `dev:counter_value` and from any register or capture that uses it.
- **`dev:capture`.** Only a write to exactly the task offset triggers it
  (a narrow write there counts, with bit 0 of the value written); any
  write to that offset, triggering or not, is consumed without calling
  `write`, and takes precedence over a write shadow of the same word. The
  first trigger creates the `cc` shadow if there was none; until then a
  read of `cc` still goes to `read`. A capture of an undefined counter
  stores 0.

Only shadow a register whose read has no side effect (not a FIFO data
register, not a read-to-clear status). `plugins/uart.lua` shadows its flag,
control and interrupt registers. Measured (ReleaseFast, 2 million polls of
the PL011 flag register): native 6 ns per access, Lua with the shadow 11 ns,
Lua without 120 ns; the tester's LM3S6965 test programs run within 7% of
the native plugin end to end (Lua state setup included), with identical
output.

## Built-in models (no plugin)

For a register you only need to stub, the machine file can use
`"plugin": "builtin"` with a model instead of a plugin — see
[`docs/machine-file.md`](machine-file.md): `constant`, `set`,
`passthrough` and `regfile` (per-register reset values and read-only words).

# Native plugins (C ABI)

A native plugin is a shared object (`.so`) built against the C header
[`include/ladybug_plugin.h`](../include/ladybug_plugin.h), loaded with
`dlopen`. The examples are [`plugins/uart.c`](../plugins/uart.c) and
[`plugins/timer.c`](../plugins/timer.c) -- the same models as the Lua ones --
built by `zig build` (Zig compiles C) into `zig-out/lib/liblb_*.so`, or with
any C compiler:

```
cc -shared -fPIC -I include -o liblb_myuart.so myuart.c
```

A machine file names a native plugin like a script (`"plugin": "uart"` finds
`liblb_uart.so`; see [Finding the script](#finding-the-script)).

## The one entry point

Export exactly one symbol:

```c
LB_EXPORT const lb_plugin *ladybug_plugin_init(void);
```

`LB_EXPORT` marks it visible even under `-fvisibility=hidden`. Return a
pointer to a `lb_plugin` that stays valid until the plugin is unloaded — a
`static const` is the usual answer. It names the plugin and lists the
peripheral models it provides.

## Lifecycle of one peripheral instance

For each peripheral a machine file asks for, ladybug calls, in order:

1. `create(host, args_json)` — make an instance. `host` is the services
   ladybug offers (below); `args_json` is this peripheral's `"args"` object
   from the machine file, serialised (or `"{}"`). Return `NULL` to refuse.
2. `reset(dev)` — at power-on and warm reset. May be `NULL`. From ABI 5,
   `reset2(dev, kind)` is called instead when present (below).
3. `read` / `write` — every guest access to the device's region, at an
   offset relative to the region base. From ABI 4, `read2` / `write2` are
   used instead when present, and can signal a bus error (below).
4. `save` / `restore` — snapshot and restore the device's state (for
   fuzzing). May be `NULL`.
5. `tick(dev, now)` / `tick_keyed(dev, key, now)` — scheduled timer
   callbacks (below). May be `NULL`.
6. `rom_write(dev, addr, size, value)` — a guest store to a ROM region this
   device controls as a flash controller (ABI 4, below). May be `NULL`.
7. `destroy(dev)` — free the instance.

All callbacks run on ladybug's thread, one at a time. No locking is needed
unless your plugin starts threads of its own.

### Access delivery — exactly what read/write receive

`offset` is relative to the region base, `size` is the access width in bytes
(1, 2, 4 or 8), and the value is the **logical** value of the access,
whatever the guest's endianness — a 4-byte read returns the register's value,
not byte-swapped.

ladybug passes the guest's access through **unmerged and unaligned**:

- A byte read at region offset 5 arrives as `read(dev, 5, 1)`.
- An unaligned word read at offset 0x31 arrives as `read(dev, 0x31, 4)`.
- `STRD`/`STM` are split into separate word accesses.

If your model wants clean, register-width accesses, set
`flags = LB_PERIPH_ALIGNED32` in its `lb_peripheral` (ABI 4). ladybug then
delivers **only naturally aligned 4-byte accesses**:

- A narrower or unaligned read reads the containing word(s) and extracts the
  bytes the guest asked for.
- A narrower or straddling write becomes a **read-modify-write** of each
  containing word: the plugin sees a read, then a whole-word write.

So a model that only decodes whole registers is correct with no merge code.
Do not set it for a device whose reads have side effects that a guest byte
write must not trigger (a FIFO data register), since the RMW reads first.

### Bus errors (ABI 4)

`read2(dev, offset, size, &out)` and `write2(dev, offset, size, value)` return
0 on success or nonzero for a bus error -- a reserved register, an access
width the device does not support. The guest sees a precise BusFault
(`CFSR.PRECISERR`, `BFAR` = the address), exactly as for an unmapped address.
When present they replace `read`/`write`; keep providing `read`/`write` too so
the plugin still works on an ABI 3 host.

## Host services (`lb_host_api`)

Passed to `create`, valid until `destroy` returns. Every call takes `host`
(the `host` field) as its first argument.

| Service | What it does |
|---|---|
| `irq_set(host, line, level)` | Raise (`level != 0`) or lower one of this device's interrupt lines. `line` is the device's own numbering; the machine file maps it to a machine interrupt (see IRQs). |
| `console_write(host, data, len)` | Guest output for a human (a UART's TX). Goes to ladybug's stdout. |
| `console_read(host, out)` | One byte of console receive data (`--console-in`). Returns nonzero when none is available — which does **not** end the run. |
| `console_pending(host)` | (ABI 6) Nonzero while console receive data is waiting; consumes nothing. |
| `log(host, msg)` | A diagnostic line on ladybug's stderr. |
| `fuzz_input(host, size, out)` | The next `size` bytes of the fuzz input. Returns nonzero once exhausted, which **does** end the run. |
| `mem_read` / `mem_write` | Read or write guest RAM/ROM directly (DMA). Returns nonzero if the range is not memory. |
| `icount(host)` | The machine's virtual clock (instructions retired plus sleep). A timer computes elapsed time from differences in this. |
| `schedule(host, deadline)` | Ask to be `tick`ed when the clock reaches `deadline`. See timers. |
| `schedule_keyed(host, key, deadline)` | ABI 4. One of up to `LB_MAX_TIMER_KEYS` independent deadlines, delivered to `tick_keyed`. |
| `mem_fill(host, addr, value, len)` | ABI 4. Fill guest RAM/ROM with one byte (a flash erase). |
| `dev_base`, `dev_size`, `instance_name` | ABI 4 data fields: where this instance is mapped and its machine-file name (for log lines). |
| `arg_u64(host, key, dflt)` | ABI 4. A number from the machine-file `"args"` (JSON integer, or a string like `"0x40"`, `"64K"`; booleans read 1/0), or `dflt`. |
| `arg_str(host, key, buf, cap)` | ABI 4. Copy a string arg (NUL-terminated, truncated); returns its full length, or -1 if absent. |
| `arg_map(host, key, fn, ctx)` | ABI 4. For an object arg `{ "0x04": "0x34000", ... }` call `fn(ctx, key, value)` per entry; for an array, `fn(ctx, index, value)`. Returns the count, 0 if absent, -1 if malformed. |

The `arg_*` helpers work during `create` and afterwards (ladybug keeps its own
parsed copy until `destroy`), so a C plugin needs no JSON parser.
`plugins/uart.c` is the reference: it reads `"rx"` with `arg_str` and logs
its own name and base address.

Guard any field added in a later ABI (`schedule`, `console_read`, everything
from ABI 4) with `host->struct_size` before calling it, so your plugin also
runs on an older host:

```c
#define HOST_HAS(h, field) \
    ((h)->struct_size >= offsetof(lb_host_api, field) + sizeof((h)->field))

if (HOST_HAS(host, schedule))
    host->schedule(host->host, host->icount(host->host) + period);
```

## Interrupts

A peripheral raises its **own** line numbers (0, 1, ...). The machine file
maps each line to an interrupt on the machine's controller:

```json
{ "name": "uart0", "plugin": "uart", "model": "pl011",
  "base": "0x4000c000", "size": "0x1000", "irq": 5 }
```

`"irq": 5` wires the device's line 0 to IRQ 5; `"irqs": [5, 6]` wires lines 0
and 1. A line the machine file did not map is ignored, so a model never needs
to know which IRQ it is wired to. Interrupts are level-sensitive: a line held
high stays pending; drive it low when the condition clears (for a PL011, when
the guest reads the acknowledging register).

Two peripherals mapped to the same machine interrupt are wired-OR: the line is
high while any source holds it high.

## Timers

To fire an interrupt after N instructions — even while the CPU is asleep in
`WFI` — call `schedule(host, icount() + N)` and raise the interrupt from
`tick`:

```c
static void tick(void *dev, uint64_t now) {
    my *t = dev;
    t->host->irq_set(t->host->host, 0, 1);   // raise
    t->host->schedule(t->host->host, now + t->period);  // re-arm
}
```

ladybug jumps the clock forward to the soonest pending deadline when the CPU
sleeps, so a firmware that `WFI`s waiting for a timer still makes progress.
`schedule` holds one pending deadline per device (a new call replaces it).

A device with several channels (an RTC's compare registers, a TIMER's
CC[n]) uses **keyed timers** instead (ABI 4): `schedule_keyed(host, key,
deadline)` keeps one deadline per `key` (0 to `LB_MAX_TIMER_KEYS - 1`, i.e.
16 channels), independent of each other and of `schedule`, and each fires
through `tick_keyed(dev, key, now)`. Deadline 0 cancels that key. There is no
need to recompute the minimum over channels yourself.

All pending deadlines, plain and keyed, are part of the device snapshot.

## Snapshots and reset

For fuzzing, a restored machine must be exactly the machine that was saved,
device state included. Implement `save` (write your state into the buffer,
returning the size it needs — called with `cap == 0` to ask) and `restore`
(put a saved blob back). If you leave them `NULL`, ladybug resets the device
on restore instead. Keep your `host` pointer across a restore (copy it back
after `memcpy`ing your state).

`reset` returns the device to power-on state, for both kinds of reset. A
plugin that holds non-volatile state -- flash or UICR contents, retention
registers -- provides `reset2(dev, kind)` (ABI 5) instead: `LB_RESET_COLD` at
power-on (everything back to initial state), `LB_RESET_WARM` when the guest
requests a system reset (SYSRESETREQ), where volatile registers reset but the
non-volatile state survives. Restoring a snapshot for a device with no
`save`/`restore` is a cold reset.

## Flash controllers (ABI 4)

ROM is read-only to the guest: a store is a BusFault. To model flash
programming (nRF NVMC, STM32 FLASH_CR), name the controller peripheral in the
ROM region's `"writes"`:

```json
"memory": [ { "name": "flash", "kind": "rom", "base": 0, "size": "256K", "writes": "nvmc" },
            { "name": "uicr",  "kind": "rom", "base": "0x10001000", "size": "0x1000", "writes": "nvmc" } ],
"peripherals": [ { "name": "nvmc", "plugin": "nrf", "model": "nvmc", "base": "0x4001e000", "size": "0x1000" } ]
```

Every guest store to those regions then calls the controller's
`rom_write(dev, addr, size, value)` with the absolute address. The store
changes nothing by itself: the model decides (is write enable set?) and
programs flash with `mem_write`, erases a page with `mem_fill(addr, 0xff,
len)`, and returns 0 -- or nonzero for a bus error. Because UICR can be a ROM
region, an ELF segment for it loads normally. Regions also take a `"fill"`
byte (RAM defaults to 0x00, ROM to 0xff, erased flash).

## Versioning and resolution

`abi_version` is a single number that only grows by appending struct fields.
The host accepts any plugin from `LB_PLUGIN_ABI_MIN_COMPAT` up to
`LB_PLUGIN_ABI_VERSION`, reading only the plugin's `struct_size` bytes, so a
plugin built against an older header still loads and behaves identically
(the test suite loads frozen ABI 2 and ABI 3 plugins to prove it). Always set
`struct_size = sizeof(...)` on the structs you return.

| ABI | Added |
|---|---|
| 1 | the core: `create`/`destroy`/`reset`/`read`/`write`; host `irq_set`, `console_write`, `log`, `fuzz_input`, `mem_read`/`mem_write`, `icount` |
| 2 | `save`/`restore` |
| 3 | `tick`, host `schedule`, `console_read` |
| 4 | `read2`/`write2` (bus errors), `tick_keyed` + host `schedule_keyed`, `rom_write` + host `mem_fill` (flash controllers), `flags` (`LB_PERIPH_ALIGNED32`), host `dev_base`/`dev_size`/`instance_name` and `arg_u64`/`arg_str`/`arg_map` |
| 5 | `reset2(dev, kind)`: cold vs warm reset |
| 6 | host `console_pending` |

A machine file's `"plugin"` field is resolved in this order:

1. A plugin already loaded (by `--plugin` or earlier) whose `lb_plugin.name`
   equals the string.
2. A path (contains `/` or ends in `.so`): loaded relative to the machine
   file, or absolute.
3. A bare name: searched for as `liblb_<name>.so` and `lib<name>.so` in the
   plugin search directories (next to the ladybug binary, then the machine
   file's directory).

Note that the name matched in step 1 is the plugin's own `name`, not its file
name: a plugin in `libmine.so` whose `lb_plugin.name` is `"myuart"` is asked
for as `"plugin": "myuart"`.

## Whole-machine hooks

Besides peripherals, a plugin may return an `lb_hooks` (in `lb_plugin.hooks`)
with an `on_block(ctx, pc)` callback that ladybug calls on entry to every
translated block -- for coverage, tracing or a custom analysis across the
whole machine, independent of any one device's MMIO region.
