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
| `call:log(s)` | a line on stderr |
| `call:stop()` | end the run after this call (`stop: requested`) |

A library's state is its own (module-level locals): it is not in a snapshot,
so after a restore it carries on from where the library was, not from where
the snapshot was.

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
