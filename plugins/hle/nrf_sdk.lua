-- nrf_sdk.lua: high-level handlers for Nordic's nRF5 SDK (nrfx, the legacy
-- drivers, app_uart) and Zephyr's kernel and console calls (docs/hle.md).
--
-- nRF5 SDK / nrfx:
--   nrf_delay_ms(ms), nrf_delay_us(us)    the clock moves on; no busy wait
--                                         (a static inline in most SDK
--                                         versions: replaceable only where
--                                         the compiler kept it out of line)
--   app_uart_put(byte)                    the byte to the console; NRF_SUCCESS
--   app_uart_get(p_byte)                  console input, NRF_ERROR_NOT_FOUND
--                                         (5) when there is none
--   nrfx_uarte_tx(p_inst, data, len), nrfx_uart_tx(...), nrf_drv_uart_tx(...)
--                                         the bytes to the console; NRFX_SUCCESS
--                                         (0x0bad0000) or NRF_SUCCESS (0), as
--                                         args.nrfx_success says (default nrfx's)
--   nrfx_clock_init, nrfx_clock_enable, nrf_drv_clock_init
--                                         success, the clock "running"
--   nrfx_clock_hfclk_is_running, nrfx_clock_lfclk_is_running, nrf_drv_clock_lfclk_is_running
--                                         true
--   app_timer_cnt_get()                   a 24-bit RTC count at 32768 Hz from
--                                         the instructions retired
--                                         (args.insns_per_ms, default 16000)
--
-- Zephyr:
--   printk(fmt, ...)                      formatted to the console (fmt.lua)
--   z_impl_k_sleep(timeout), k_msleep(ms), k_busy_wait(us), z_impl_k_busy_wait(us)
--                                         the clock moves on; 0 (no time left)
--   z_impl_k_uptime_ticks(), k_uptime_get()
--                                         from the instructions retired, plus
--                                         every sleep (args.ticks_per_sec,
--                                         default 10000, Zephyr's usual
--                                         CONFIG_SYS_CLOCK_TICKS_PER_SEC)
--   uart_poll_out / z_impl_uart_poll_out(dev, c)
--                                         the character to the console
--   z_impl_uart_poll_in(dev, p_char)      console input; -1 when none
--   arch_printk_char_out(c), console_out(c)
--                                         the character to the console

local fmt = require("fmt")
local insns_per_ms = args.insns_per_ms or 16000
local ticks_per_sec = args.ticks_per_sec or 10000
local slept_us = 0

local function now_us(call)
  return call:icount() * 1000 // insns_per_ms + slept_us
end

handler("nrf_delay_ms", function(call) slept_us = slept_us + call:arg(1) * 1000 end)
handler("nrf_delay_us", function(call) slept_us = slept_us + call:arg(1) end)

handler("app_uart_put", function(call)
  call:console(string.char(call:arg(1) & 0xff))
  call:ret(0)
end)
handler("app_uart_get", function(call)
  local b = call:console_read()
  if not b then call:ret(5) return end
  call:write(call:arg(1), string.char(b))
  call:ret(0)
end)

local NRFX_SUCCESS = args.nrfx_success or 0x0bad0000
local function tx(call)
  local data, len = call:arg(2), call:arg(3)
  if len > 0 then call:console(call:read(data, len)) end
  call:ret(NRFX_SUCCESS)
end
handler("nrfx_uarte_tx", tx)
handler("nrfx_uart_tx", tx)
handler("nrf_drv_uart_tx", function(call)
  local data, len = call:arg(2), call:arg(3) & 0xff
  if len > 0 then call:console(call:read(data, len)) end
  call:ret(0)
end)

handler("nrfx_clock_init", function(call) call:ret(NRFX_SUCCESS) end)
handler("nrfx_clock_enable", function(call) end)
handler("nrf_drv_clock_init", function(call) call:ret(0) end)
for _, n in ipairs({ "nrfx_clock_hfclk_is_running", "nrfx_clock_lfclk_is_running", "nrf_drv_clock_lfclk_is_running" }) do
  handler(n, function(call) call:ret(1) end)
end
handler("app_timer_cnt_get", function(call)
  call:ret((now_us(call) * 32768 // 1000000) & 0xffffff)
end)

-- Zephyr --------------------------------------------------------------------

handler("printk", function(call)
  call:console((fmt.format(call, call:cstring(call:arg(1)), 2)))
end)

local function sleep_ticks(call, ticks)
  slept_us = slept_us + ticks * 1000000 // ticks_per_sec
  call:ret(0)
end
-- k_timeout_t is one 64-bit tick count: on a 32-bit target, a register pair.
handler("z_impl_k_sleep", function(call)
  local t = call:arg(1)
  if call.word == 4 then t = t | (call:arg(2) << 32) end
  if t == -1 or t == 0xffffffffffffffff then call:stop() return end -- K_FOREVER: nothing would wake it
  sleep_ticks(call, t)
end)
handler("k_msleep", function(call)
  slept_us = slept_us + call:arg(1) * 1000
  call:ret(0)
end)
handler("k_busy_wait", function(call) slept_us = slept_us + call:arg(1) end)
handler("z_impl_k_busy_wait", function(call) slept_us = slept_us + call:arg(1) end)

local function uptime_ticks(call) return now_us(call) * ticks_per_sec // 1000000 end
handler("z_impl_k_uptime_ticks", function(call)
  call:ret64(uptime_ticks(call))
end)
handler("k_uptime_get", function(call)
  call:ret64(now_us(call) // 1000)
end)

local function putc(call, c) call:console(string.char(c & 0xff)) end
handler("uart_poll_out", function(call) putc(call, call:arg(2)) end)
handler("z_impl_uart_poll_out", function(call) putc(call, call:arg(2)) end)
handler("z_impl_uart_poll_in", function(call)
  local b = call:console_read()
  if not b then call:ret(-1) return end
  call:write(call:arg(2), string.char(b))
  call:ret(0)
end)
handler("arch_printk_char_out", function(call) putc(call, call:arg(1)); call:ret(call:arg(1)) end)
handler("console_out", function(call) putc(call, call:arg(1)); call:ret(call:arg(1)) end)
