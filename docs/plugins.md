# Writing a ladybug peripheral plugin

A plugin is a shared object (`.so`) that models one or more peripherals.
ladybug loads it at run time with `dlopen`, so you can model a device without
recompiling ladybug — the thing QEMU cannot do. The contract is the C header
[`include/ladybug_plugin.h`](../include/ladybug_plugin.h); this document
explains how to use it.

A worked example is [`plugins/uart.c`](../plugins/uart.c) (a PL011 UART) and
[`plugins/timer.c`](../plugins/timer.c) (a periodic timer). Build them, and
your own, with `zig build` (Zig compiles C), or with any C compiler:

```
cc -shared -fPIC -I include -o liblb_myuart.so myuart.c
```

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
2. `reset(dev)` — at power-on and warm reset. May be `NULL`.
3. `read` / `write` — every guest access to the device's region, at an
   offset relative to the region base.
4. `save` / `restore` — snapshot and restore the device's state (for
   fuzzing). May be `NULL`.
5. `tick(dev, now)` — a scheduled timer callback (below). May be `NULL`.
6. `destroy(dev)` — free the instance.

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

If your model wants clean, register-width, aligned accesses, set the
peripheral's machine-file option `"access": "aligned"` (planned) or handle the
split yourself. Most register models only need to switch on `offset` and treat
sub-word accesses as touching the containing register.

## Host services (`lb_host_api`)

Passed to `create`, valid until `destroy` returns. Every call takes `host`
(the `host` field) as its first argument.

| Service | What it does |
|---|---|
| `irq_set(host, line, level)` | Raise (`level != 0`) or lower one of this device's interrupt lines. `line` is the device's own numbering; the machine file maps it to a machine interrupt (see IRQs). |
| `console_write(host, data, len)` | Guest output for a human (a UART's TX). Goes to ladybug's stdout. |
| `console_read(host, out)` | One byte of console receive data (`--console-in`). Returns nonzero when none is available — which does **not** end the run. |
| `log(host, msg)` | A diagnostic line on ladybug's stderr. |
| `fuzz_input(host, size, out)` | The next `size` bytes of the fuzz input. Returns nonzero once exhausted, which **does** end the run. |
| `mem_read` / `mem_write` | Read or write guest RAM/ROM directly (DMA). Returns nonzero if the range is not memory. |
| `icount(host)` | The machine's virtual clock (instructions retired plus sleep). A timer computes elapsed time from differences in this. |
| `schedule(host, deadline)` | Ask to be `tick`ed when the clock reaches `deadline`. See timers. |

Guard any field added in a later ABI (`schedule`, `console_read`) with
`host->struct_size` before calling it, so your plugin also runs on an older
host:

```c
if (host->struct_size >= offsetof(lb_host_api, schedule) + sizeof(void *))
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
There is one pending deadline per device; the pending deadline is part of the
device snapshot.

## Snapshots and reset

For fuzzing, a restored machine must be exactly the machine that was saved,
device state included. Implement `save` (write your state into the buffer,
returning the size it needs — called with `cap == 0` to ask) and `restore`
(put a saved blob back). If you leave them `NULL`, ladybug resets the device
on restore instead. Keep your `host` pointer across a restore (copy it back
after `memcpy`ing your state).

`reset` returns the device to power-on state. (A warm/cold distinction is
planned.)

## Versioning and resolution

`abi_version` is a single number that only grows by appending struct fields.
The host accepts any plugin from `LB_PLUGIN_ABI_MIN_COMPAT` up to
`LB_PLUGIN_ABI_VERSION`, reading only the plugin's `struct_size` bytes, so a
plugin built against an older header still loads. Always set `struct_size =
sizeof(...)` on the structs you return.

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

## Built-in models (no plugin)

For a register you only need to stub, the machine file can use
`"plugin": "builtin"` with a model instead of a plugin — see
[`docs/machine-file.md`](machine-file.md): `constant`, `set` and
`passthrough`.
