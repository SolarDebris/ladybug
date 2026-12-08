-- esp_idf.lua: high-level handlers for Espressif's ESP-IDF and its ROM
-- (docs/hle.md), on the ESP32-C3 (RISC-V) and the Xtensa ESP32s (windowed
-- calls, CALL4/8/12 into ENTRY).
--
-- An ESP-IDF image is usually a raw flash image, with the app's ELF beside
-- it: give the ELF as the entry's "symbols". The ROM's functions
-- (esp_rom_printf, ets_printf) are absolute symbols in that ELF.
--
--   esp_rom_printf(fmt, ...), ets_printf(fmt, ...)
--                               formatted to the console (fmt.lua); the count
--   printf, puts, putchar        as libc.lua's
--   esp_log_write(level, tag, fmt, ...), esp_log_writev is not handled (a
--                               va_list): "W (tag) " and the text
--   esp_log_timestamp()          milliseconds from the instructions retired
--   esp_timer_get_time()         microseconds, as an int64
--   vTaskDelay(ticks)            the clock moves on by ticks at
--                               args.tick_rate_hz (default 100, IDF's default
--                               CONFIG_FREERTOS_HZ); the task does not yield
--   uart_write_bytes(port, src, size), uart_tx_chars(port, src, len)
--                               the bytes to the console; the count
--   esp_rom_uart_tx_one_char(c), uart_tx_one_char(c)
--                               the character to the console
--   esp_flash_read(chip, buffer, address, length)
--                               from the flash image ladybug maps
--                               (args.flash_base, the machine's SPI flash
--                               backing region: machines/esp32c3.json's
--                               0x70000000); ESP_OK
--   esp_restart()               ends the run (stop)
--
-- Time is args.insns_per_us instructions per microsecond (default 160: an
-- ESP32-C3 at 160 MHz, one instruction a cycle).

local fmt = require("fmt")
local per_us = args.insns_per_us or 160
local tick_hz = args.tick_rate_hz or 100
local slept_us = 0
local ESP_OK = 0

local function now_us(call) return call:icount() // per_us + slept_us end

local function rom_printf(call)
  local s = fmt.format(call, call:cstring(call:arg(1)), 2)
  call:console(s)
  call:ret(#s)
end
handler("esp_rom_printf", rom_printf)
handler("ets_printf", rom_printf)
handler("printf", rom_printf)
handler("puts", function(call) call:console(call:cstring(call:arg(1)) .. "\n"); call:ret(1) end)
handler("putchar", function(call) call:console(string.char(call:arg(1) & 0xff)); call:ret(call:arg(1) & 0xff) end)

local LEVEL = { [1] = "E", [2] = "W", [3] = "I", [4] = "D", [5] = "V" }
handler("esp_log_write", function(call)
  local tag = call:cstring(call:arg(2))
  local s = fmt.format(call, call:cstring(call:arg(3)), 4)
  -- IDF's format already carries "I (123) tag: " when it came through
  -- ESP_LOGI; a direct call does not.
  if not s:find(tag, 1, true) then s = string.format("%s (%s) ", LEVEL[call:arg(1)] or "?", tag) .. s end
  call:console(s)
end)
handler("esp_log_timestamp", function(call) call:ret((now_us(call) // 1000) & 0xffffffff) end)
handler("esp_timer_get_time", function(call) call:ret64(now_us(call)) end)
handler("vTaskDelay", function(call) slept_us = slept_us + call:arg(1) * 1000000 // tick_hz end)

handler("uart_write_bytes", function(call)
  local src, n = call:arg(2), call:arg(3)
  if n > 0 then call:console(call:read(src, n)) end
  call:ret(n)
end)
handler("uart_tx_chars", function(call)
  local src, n = call:arg(2), call:arg(3)
  if n > 0 then call:console(call:read(src, n)) end
  call:ret(n)
end)
local function one_char(call) call:console(string.char(call:arg(1) & 0xff)); call:ret(0) end
handler("esp_rom_uart_tx_one_char", one_char)
handler("uart_tx_one_char", one_char)

handler("esp_flash_read", function(call)
  local base = args.flash_base
  if not base then return false end -- no backing region named: the driver runs
  local buf, addr, len = call:arg(2), call:arg(3), call:arg(4)
  if len > 0 then call:write(buf, call:read(base + addr, len)) end
  call:ret(ESP_OK)
end)

handler("esp_restart", function(call)
  call:log("esp_restart: the run ends here")
  call:stop()
end)
