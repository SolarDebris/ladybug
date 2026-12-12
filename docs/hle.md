# High-level emulation of functions

A firmware function can be **replaced** by a Lua handler: the handler reads
the call's arguments and sets its result by the target's calling convention,
and the call returns to its caller without the body running. The devices the
body would have driven need no model. This is HALucinator's idea (Clements
et al., USENIX Security 2020): replace `HAL_UART_Transmit`, and the UART
needs no model; replace `HAL_Delay`, and the timer does not either.

```sh
ladybug emu -M board.json --hle stm32_hal fw.elf
ladybug emu -M board.json --hle stm32_hal:HAL_UART_Transmit,HAL_Delay,HAL_GetTick fw.elf
ladybug emu -M board.json --hle my_handlers.lua:0x08001234=putc fw.elf
```

`--hle LIB[:FN,...]` may be repeated. `LIB` is a library's name (one of
`plugins/hle/`, below) or a path to a `.lua` file; each `FN` is a symbol, or
`SYMBOL=HANDLER` to give a function a handler of another name, or
`0xADDR=HANDLER` for a stripped image. With no functions, every handler the
library has replaces the function of its name, where the image has one.

In a machine file, the same as `"hle"` (docs/machine-file.md):

```json
"hle": [
  { "library": "stm32_hal",
    "functions": ["HAL_UART_Transmit", "HAL_Delay", "HAL_GetTick"],
    "args": { "insns_per_ms": 16000 } },
  { "library": "esp_idf", "symbols": "hello_world.elf" }
]
```

`"args"` is the library's global `args` table (converted as a plugin's
args are, docs/plugins.md). `"symbols"` is an ELF to take the functions'
addresses from, for an image that has none of its own (an ESP-IDF flash
image beside its app ELF). Paths are relative to the machine file; a bare
name is looked for beside the machine file, then in `plugins/hle/` of the
source tree ladybug was built from, then in `share/ladybug/plugins/hle/`
of its install prefix.

MCP: the `hle` tool adds entries to the session's machine and reloads it
(docs/mcp.md).

## The shipped libraries

| Library | Functions |
|---|---|
| `stm32_hal` | `HAL_GetTick`, `HAL_Delay`, `HAL_InitTick`; the clock and power set-up (`HAL_RCC_OscConfig`, `HAL_RCC_ClockConfig` -- which sets `SystemCoreClock` to `args.sysclk` --, `HAL_RCCEx_PeriphCLKConfig`, `HAL_PWREx_*`) as `HAL_OK`; `HAL_RCC_Get*Freq`; `HAL_UART_Init`/`DeInit` and the FIFO calls; `HAL_UART_Transmit` (and `_IT`, `_DMA`) to the console; `HAL_UART_Receive` from console input; `HAL_GPIO_ReadPin` from `args.gpio_in` |
| `nrf_sdk` | nRF5 SDK / nrfx: `nrf_delay_ms`/`_us`, `app_uart_put`/`get`, `nrfx_uarte_tx`, `nrfx_uart_tx`, `nrf_drv_uart_tx`, the clock driver, `app_timer_cnt_get`. Zephyr: `printk`, `z_impl_k_sleep`, `k_msleep`, `k_busy_wait`, `z_impl_k_uptime_ticks`, `k_uptime_get`, `uart_poll_out`/`z_impl_uart_poll_out`, `z_impl_uart_poll_in`, `arch_printk_char_out`, `console_out` |
| `esp_idf` | `esp_rom_printf`, `ets_printf`, `printf`, `puts`, `putchar`, `esp_log_write`, `esp_log_timestamp`, `esp_timer_get_time`, `vTaskDelay`, `uart_write_bytes`, `uart_tx_chars`, `esp_rom_uart_tx_one_char`, `esp_flash_read` (from `args.flash_base`), `esp_restart` (ends the run) |
| `libc` | `printf`, `iprintf`, `puts`, `putchar`, `__io_putchar`, `fputc`, `fputs`, `_write`/`write` (fd 1 and 2), `sprintf`, `snprintf` |
| `esp_wifi` | the ESP Wi-Fi stub (below): `esp_wifi_init`/`deinit`, `set_mode`/`get_mode`, `set_config`/`get_config`, `get_mac`/`set_mac`, `start`/`stop`, `connect`/`disconnect`, `sta_get_ap_info`, `sta_get_rssi`, `set_ps`/`get_ps`, `esp_wifi_internal_tx` (and `_tx_by_ref`), `_reg_rxcb`, `_free_rx_buffer`, `_set_sta_ip`, `_reg_netstack_buf_cb`, the libraries' `ppTask` and `wDev_ProcessFiq` as the stub's task and interrupt handler; and, refused aloud, the soft-AP, scans, promiscuous mode, ESP-NOW, modem sleep, CSI, FTM, WPS, SmartConfig, mesh |

Each library's header comment says exactly what each handler does and what it
leaves out. Time in them is derived from the instructions retired, plus every
delay a handler skipped (`args.insns_per_ms`, `args.insns_per_us`).
`fmt.lua` is the printf formatter they share (`require("fmt")`): integers,
strings, characters, pointers, widths and flags; a float prints `<float>`.

## Writing a handler library

A library is a Lua script, run in the sandbox analysis scripts use
(docs/instrumentation.md: no `io` or `os`, budgets on every call,
`require` of a sibling `.lua` file only). It registers its handlers:

```lua
local ms = 0
handler("HAL_Delay", function(call)
  ms = ms + call:arg(1)       -- the first argument
end)
handler("HAL_GetTick", function(call)
  call:ret(call:icount() // 16000 + ms)
end)
handler("my_log", function(call)
  call:console(call:cstring(call:arg(2)))
  return false                -- and let the real function run too
end)
```

A handler returns nothing to replace the call (or a number: the result, as
`call:ret`), or `false` to let the function's body run after all. An error in
a handler ends the run as a plugin error (`stop: plugin-error hle NAME ...`,
exit 3).

`call` gives:

| | |
|---|---|
| `call.name`, `call.pc`, `call.ra` | the function (as it was named), its address, where it returns to |
| `call.abi`, `call.word` | the convention (`aapcs`, `aapcs64`, `riscv`, `xtensa-windowed`, `xtensa-call0`, `mips-o32`, `sysv-x86-64`, `cdecl`) and the word size in bytes |
| `call:arg(i)` | argument `i` (from 1) as a machine word: from its register, or the stack beyond them |
| `call:ret(v)`, `call:ret64(v)` | the result; `ret64` puts a 64-bit result's high word in the second result register on a 32-bit target |
| `call:read(addr, n)`, `call:write(addr, s)` | guest memory as a byte string (RAM and ROM only, as a script's `mem`) |
| `call:u8(a)`, `call:u16(a)`, `call:u32(a)`, `call:set_u32(a, v)` | one value, in the target's byte order |
| `call:cstring(addr [, max])` | a NUL-terminated string (at most 4096 bytes) |
| `call:console(s)` | the machine's console: stdout, `emu --json`'s `console`, `--end-output` |
| `call:console_read()` | one byte of console input (`--console-in`), or nil |
| `call:icount()` | instructions retired |
| `call:symbol(name)` | a symbol's address, or nil |
| `call:reg(name)`, `call:set_reg(name, v)` | any register by its trace name |
| `call:io_read(addr, size)`, `call:io_write(addr, size, v)` | a load or store as the guest's own would be at this instruction, devices included: a device's `read` or `write` runs, with its side effects (`call:read` and `call:write` never reach one), and the MMIO log and report, access hooks and watchpoints see it from the replaced function's entry (`call.pc`). `size` 1, 2, 4 or 8 |
| `call:jump(addr)` | when the handler returns, go on at `addr` and not at the caller, with the registers as the handler left them: the pc is set and nothing else ("Calling the guest", below) |
| `call:handled(addr)` | whether a handler (any library's) is installed at `addr`: for a library that hands a replaced function's address to the guest -- a task's body -- and must not find the original there |
| `call:log(s)` | a line on stderr |
| `call:stop()` | end the run after this call (`stop: requested`) |

A library's state is its own (module-level locals): it is not in a snapshot,
so after a restore it carries on from where the library was, not from where
the snapshot was. A library that must survive a snapshot keeps none: what it
knows goes into guest memory (`call:write`) or into a device's registers
(`call:io_write`), both of which a snapshot holds. `esp_wifi` is written so.

## Calling the guest

A handler cannot call a guest function and wait for it: it runs between two
instructions. What it can do is leave to one. `call:jump(addr)` makes the
guest go on at `addr` when the handler returns, with every register as the
handler set it:

- the arguments set and the link register left alone: a **tail call**. The
  callee returns to the replaced function's caller.
  `esp_wifi_internal_free_rx_buffer(eb)` is `call:jump(free)`.
- the arguments set and the link register set to the replaced function's
  own entry (`call.pc`): a **call that comes back**. The callee's return
  lands on the entry, the hook fires, and the handler runs a second time --
  now with `call.ra == call.pc`, which no compiled call produces (a call
  leaves the link register after the call instruction, never at the
  callee's entry), and with the callee's result in `call:arg(1)`. The
  handler then makes its next call or returns for good:
  `call:jump(saved_ra)` with the result register set.

Between the two runs the handler's own variables must not be trusted (a
snapshot may be taken and restored there, another task may enter the same
function): what it needs later -- the caller's return address first of all
-- it pushes on the guest's stack, moving the stack pointer down at its
first run and back at its last, as a compiled function's frame.
plugins/hle/esp_wifi.lua's `stepped` does this for RISC-V; its header says
how. A stepped handler's `calls` in `emu --json` counts every entry, the
returns of its callees included (`esp_wifi_init`: 3 for one call).

`call:jump` sets the pc and nothing else: it does no interworking, and it
refuses nothing. **RISC-V is where this is used and tested** (the ESP
Wi-Fi stub, RV32). Elsewhere the handler has to do what a compiled call
would, and only the Cortex-M case below has a test (hle.zig's):

| | |
|---|---|
| RISC-V, AArch64 | as above: the link register is `call.pc` |
| ARM, M profile | `call.pc` and `call.ra` have bit 0 cleared; a link register must carry it: `call:set_reg("lr", call.pc | 1)`, or the callee's `bx lr` leaves Thumb state and faults. `call:jump` takes the address with bit 0 cleared |
| ARM, A and R profiles | `call:jump` does not change the T bit (a normal return does, from lr's bit 0): the callee must be in the instruction set the replaced function was entered in, and lr must have bit 0 set for a Thumb one. Not tested |
| MIPS | position-independent callees read their own address from `t9`: set it to the callee as well; a MIPS16 or microMIPS callee is not reachable (the ISA bit is not set). Not tested |
| Xtensa CALL0 | `a0` as the link register. Not tested |
| Xtensa, windowed | no form: a callee's `retw` rotates the window by the size in its return address's top bits and the caller's registers are not the handler's to set up. A tail call with nothing changed does work |
| x86 | the return address is on the stack, not in a register: a tail call is `call:jump` with the stack as it is; a call that comes back pushes `call.pc`. Not tested |

## The calling conventions

At the function's entry, before its first instruction:

| Frontend | Arguments | Result | Return |
|---|---|---|---|
| Cortex-M (AAPCS) | r0-r3, then the stack from sp | r0 (r1 high) | to lr; an EXC_RETURN lr (a function an exception entered) is refused |
| ARM A/R (AAPCS) | as above | r0 (r1) | to lr, the T bit from lr bit 0 (interworking: Thumb code calling ARM and back) |
| AArch64 | x0-x7, then the stack | x0 | to x30 |
| RISC-V | a0-a7, then the stack | a0 (a1) | to ra |
| Xtensa, windowed callee (starts with ENTRY) | the caller's CALLn left PS.CALLINC = n: the callee's a2-a7 are the caller's a(4n+2)..a(4n+7); then the stack | a(4n+2) | to a(4n)'s low 30 bits with the pc's top two; the window never rotates, as ENTRY never ran |
| Xtensa, CALL0 | a2-a7 | a2 (a3) | to a0 |
| MIPS o32 | a0-a3, then sp+16 | v0 (v1) | to ra |
| x86-64 (SysV) | rdi, rsi, rdx, rcx, r8, r9, then rsp+8 | rax | pop the return address |
| x86, 32-bit (cdecl) | esp+4 | eax (edx) | pop the return address |

Only integer and pointer arguments: a float in an FPU register is not read.
A 64-bit argument on a 32-bit target is two `call:arg`s (on AAPCS, o32 and
RISC-V at an even index).

## What a replaced call looks like

- `emu --json` (and the C API's `lb_stop_json`) gain `"hle"`: each replaced
  function, its address, library, handler and `calls` (and `passed`, the
  calls its handler let through).
- A binary trace (`--trace-out`) has, for each replaced call, an `event` of
  kind 4 (`number` the replacement's index, `from` the function, `to` the
  return address) and a `log` record `hle: NAME(a1, a2, a3, a4) -> result`;
  `ladybug trace info` counts them. In the instruction trace the call goes to
  the function's entry and the next instruction is at the return address.

## Examples

The STM32G474 HAL firmware of PLAN.md M27 AG-7, with no peripheral modelled
at all -- not the RCC, the UART or the timers:

```sh
ladybug scaffold app.elf --out g474     # flash, RAM, "unmapped": "log"
ladybug emu -M g474/machine.json --hle stm32_hal --end-output "tick 2" app.elf
```

prints its banner, `SYSCLK 170000000 Hz` (with `"args": { "sysclk":
170000000 }`) and its ticks. ESP-IDF's hello_world on the ESP32-C3, with
the ten one-second `vTaskDelay`s skipped and the run ended at `esp_restart`:

```json
"hle": [{ "library": "esp_idf", "symbols": "hello_world.elf",
          "functions": ["puts", "printf", "vTaskDelay", "esp_restart"] }]
```

tests/firmware/hle_check.py runs these and one function per frontend.

## The ESP Wi-Fi stub

An ESP-IDF application that uses Wi-Fi links Espressif's Wi-Fi, PHY and
coexistence libraries: binary, driving a MAC and a radio that are not
documented. ladybug does not model that hardware. It replaces the libraries
at their API, so an **unmodified** station application starts, connects,
gets its address and exchanges frames -- on the ESP32-C3:

```json
"peripherals": [ ...,
  { "name": "wifi", "plugin": "../plugins/lib/esp_wifi_port.lua", "model": "wifi_port",
    "base": "0x60033000", "size": "0x1000", "irq": 0,
    "net": { "wake": true }, "args": { "mac": "52:54:00:12:34:56", "poll": 0 } } ],
"hle": [ { "library": "esp_wifi", "symbols": "my_app.elf" } ]
```

`machines/esp32c3-wifi.json` is `machines/esp32c3.json` with these (and an
eFuse that says the chip is calibrated, as a production chip's: with the
fork's blank one ESP-IDF's start-up calibrates the ADC itself as soon as
esp_wifi is linked, on a SAR ADC nobody models). Give it your application's
ELF as `"symbols"`. The station's address is the port's `args.mac`, by
default 52:54:00:12:34:56 -- the same as `machines/esp32c3-openeth.json`'s
MAC and the fork's: two such machines on one link need a different
`"mac"` each.

The gate's application (firmware/esp32c3/wifi, `build_esp32c3.sh wifi`) is
ESP-IDF's examples/wifi/getting_started/station with a static address in
place of DHCP, firmware/esp32c3/openeth's TCP echo and UDP pong servers,
and after the first connection a list of calls that the stub refuses or
that only read state back, each result printed. It is built with
`CONFIG_ESP_TASK_WDT_INIT=n`, as the other ESP32-C3 images are: the task
watchdog's timer group is not what this is about.

**There is no reference for this.** Espressif's QEMU fork has no Wi-Fi
device, so nothing here is compared with QEMU, instruction for instruction
or otherwise; what happens below the API on a real chip (802.11, WPA, the
radio) does not happen at all. What the gate's `link-wifi` check holds it
to is the application's own console, the same exchange over `open_eth`
(which the fork does model) frame for frame, two runs being one, and a
snapshot restored.

Two halves:

- **`plugins/lib/esp_wifi_port.lua`** (`wifi_port`), a device -- a
  paravirtual port, not hardware: the station's state (initialised,
  started, connected, the mode, the address, the configuration's bytes,
  the receive callback), the queue of events to post and of frames
  received, the packet port (`"net"`: a linked set's Ethernet end, a
  socket, a TAP or a pcap, docs/devices.md) and the interrupt. Its
  registers are in its header; only the handlers use them. It sits on the
  first page of the libraries' MAC registers, on ETS_WIFI_MAC_INTR_SOURCE.
  That page is the real MAC's: a function of the libraries that is not
  replaced and that the application reaches would write there too. The
  port's commands therefore carry a key -- a write to its command
  register without it is refused with a line on stderr ("wifi_port:
  0x... written to CMD is not a command") -- but its other registers are
  not guarded: such a write can change a word the handlers keep there
  (the task's handle, the receive callback). No function the gate's
  application reaches does.
- **`plugins/hle/esp_wifi.lua`**, the handlers. They keep no state: it is
  in the port or on the guest's stack, so a snapshot holds the station.

What an application sees:

| | |
|---|---|
| `esp_wifi_init` | ESP_OK. The stub's task is created (the guest's `xTaskCreatePinnedToCore`: "wifi", priority 23, its body the libraries' `ppTask`, replaced) and its interrupt allocated (`esp_intr_alloc` on source 0, its handler the libraries' `wDev_ProcessFiq`, replaced). Nothing the open wrapper does for the libraries runs: no PHY power-up or RF calibration, no supplicant, no coexistence, no NVS key read or written, no esp_timer of theirs. The application's own `nvs_flash_init` runs as it is, on the flash model |
| `esp_wifi_start`, `esp_wifi_connect`, `esp_wifi_disconnect`, `esp_wifi_stop` | ESP_OK (or the state's error: `ESP_ERR_WIFI_NOT_INIT`, `_NOT_STARTED`, `ESP_ERR_WIFI_SSID` with no SSID configured, `ESP_ERR_WIFI_MODE` from a start in `WIFI_MODE_NULL` -- the stub's choice, the libraries' was not looked up), and `WIFI_EVENT_STA_START`, `STA_CONNECTED` (the configured SSID, the port's BSSID and channel, WPA2-PSK if a password is configured and open if not, aid 1), `STA_DISCONNECTED` (reason 8, ASSOC_LEAVE; also from a stop while connected), `STA_STOP`: queued in the port by the call and posted by the stub's task with the guest's `esp_event_post`, a few hundred instructions later. Any SSID is there and any password is right; association takes no time of its own |
| after `STA_CONNECTED` | ESP-IDF's own code, unreplaced: wifi_default.c registers the receive callback, esp_netif brings the interface up and posts `IP_EVENT_STA_GOT_IP` -- at once with a static address, after its DHCP client's exchange over the port otherwise |
| frames | Ethernet II, as they are at this API (the libraries make 802.11 of them below it). `esp_wifi_internal_tx` sends the buffer as it is (14 to 1514 bytes), at that instruction; `ESP_ERR_WIFI_NOT_STARTED` unless started and `ESP_ERR_WIFI_NOT_ASSOC` unless connected, esp_private/wifi.h's. A frame that arrives while connected, for the station's address or a group's, wakes the task, which allocates a buffer with the guest's `malloc`, has the port copy the frame in and calls the registered callback; lwIP gives the buffer back through `esp_wifi_internal_free_rx_buffer`, which is the guest's `free`. A frame that arrives when the station is not connected is not heard; 32 are queued, then the newest is lost. A frame that is queued and then cannot be handed over -- no callback registered, the guest's `malloc` returning NULL -- is dropped with a line on stderr (`hle: esp_wifi: a received frame of N bytes is dropped: ...`) |
| `set_mode`/`get_mode`, `set_config`/`get_config`, `get_mac`/`set_mac`, `sta_get_ap_info`, `sta_get_rssi`, `set_ps(WIFI_PS_NONE)`/`get_ps` | the station's (`WIFI_MODE_STA`, `WIFI_IF_STA`; `WIFI_MODE_NULL` is accepted while not started, and nothing starts in it); the access point is the port's `args` (`bssid`, `channel`, `rssi`) |
| `esp_wifi_deinit` | the interrupt freed (`esp_intr_free`), the task deleted (`vTaskDelete`), the port's state forgotten but for the address; `ESP_ERR_WIFI_NOT_STOPPED` while started |
| `set_storage`, `restore`, `set_protocol`, `set_bandwidth`, `set_max_tx_power`, `set_country`, `set_country_code`, `set_inactive_time` | ESP_OK and nothing else |

**Refused.** The soft-AP (`WIFI_MODE_AP`, `WIFI_MODE_APSTA`, NAN,
`WIFI_IF_AP` in any call), scans and their results, promiscuous mode and
`esp_wifi_80211_tx`, ESP-NOW, power save other than `WIFI_PS_NONE`, CSI,
FTM, WPS, SmartConfig, mesh, vendor IEs, and the getters of the radio
settings that were accepted and not kept. Each returns
`ESP_ERR_NOT_SUPPORTED` (`ESP_ERR_WIFI_IF` for the soft-AP's interface)
after a line on stderr:

```
hle: esp_wifi: esp_wifi_scan_start: not modelled by the Wi-Fi stub (scans and their results); it returns ESP_ERR_NOT_SUPPORTED
```

so an application that checks stops there, and one that does not is not
left waiting for an event that never comes. A function of the libraries
with no handler in `esp_wifi.lua` (its `refused` table lists the ones that
have) is not caught: it runs as it is, against registers that answer as
the catch-all does.

**Symbols.** The handlers' functions, and the guest functions the stub
calls -- `xTaskCreatePinnedToCore`, `vTaskDelete`,
`ulTaskGenericNotifyTake`, `vTaskGenericNotifyGiveFromISR`,
`vPortYieldFromISR`, `esp_intr_alloc`, `esp_intr_free`, `esp_event_post`,
`malloc`, `free` and the variable `WIFI_EVENT` -- are found in the
`"symbols"` ELF. A stripped image has to name each replaced function as
`0xADDR=HANDLER` in `"functions"` and each of those callees in
`"args": { "symbols": { "malloc": "0x4038e052", ... } }`; a callee that is
missing ends the run at the first call that needs it, by name.
`esp_wifi_init` also checks that the stub is whole and ends the run if it
is not: `ppTask` and `wDev_ProcessFiq` -- which it gives the guest by
address -- must have their handlers installed (`"0xADDR=ppTask"` in
`"functions"`; naming them in `args.symbols` alone would run the
libraries' own), and so must each of `esp_wifi_start`, `_stop`,
`_connect`, `_disconnect`, `_deinit`, `_set_mode`, `_set_config`,
`_get_mac` and the four `esp_wifi_internal_` frame functions whose address
it can find. A function the application does not link has no symbol and
needs none. The
structures the stub reads and writes (`wifi_config_t`'s 184 bytes,
`wifi_ap_record_t`, the events' data) are ESP-IDF v5.5's; `args.config_size`
is the first of them (33 to 1024; anything else is refused when the
library loads).

**Not done:** the ESP32 and the ESP32-S3 (their windowed calls cannot be
called into as above), and everything refused.
