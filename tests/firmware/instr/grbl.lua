-- GRBL (CNC.elf on stm32f4) under the microscope, observe-only: it counts
-- calls and dumps a buffer, and changes nothing the guest does.
--
--   ladybug emu -M machines/stm32f4.json --max-insns 6000000 \
--       --script instr/grbl.lua CNC.elf
--
-- Addresses are from `llvm-nm CNC.elf`; tests/firmware/instr_check.py checks
-- that they still match the ELF it runs.
local RUNTIME  = 0x08003b04    -- protocol_execute_runtime, the main loop
local SETTINGS = 0x08004210    -- report_grbl_settings, called once at boot
local BUF, BUF_LEN = 0x20000ebc, 0x40   -- the `settings` struct

local calls = { runtime = 0, settings = 0, exec_line = 0 }
local dumps, line_writes = 0, 0

on_pc(RUNTIME, function(cpu) calls.runtime = calls.runtime + 1 end)

on_pc(SETTINGS, function(cpu)
  calls.settings = calls.settings + 1
  print(string.format("lb: settings dump %d begins at retired=%d, from lr=%#x",
                      calls.settings, retired(), cpu.lr))
end)

local function hex(s)
  return (s:gsub(".", function(ch) return string.format("%02x", ch:byte()) end))
end

on_write(BUF, BUF + BUF_LEN, function(cpu, addr, value, size)
  dumps = dumps + 1
  if dumps <= 4 then
    print(string.format("lb: dump %d at pc=%#x addr=%#x: %s",
                        dumps, cpu.pc, addr, hex(mem:read(BUF, BUF_LEN))))
  end
end)


-- Console-driven targets (--console-in '$$\n'), reachable since 6495c90 gave
-- stm32f4.json's usart2 `"rx": "console"`.
local EXEC_LINE = 0x08003c28    -- protocol_execute_line, once per input line
local LINE, LINE_LEN = 0x20000d10, 0x100   -- the serial line buffer

on_pc(EXEC_LINE, function(cpu)
  calls.exec_line = calls.exec_line + 1
  -- The buffer holds the line that is about to be executed: dump it.
  local s = mem:read(LINE, 16)
  print(string.format("lb: line %d %q", calls.exec_line, (s:gsub("%z.*", ""))))
end)

on_write(LINE, LINE + LINE_LEN, function(cpu, addr, value, size)
  line_writes = line_writes + 1
end)

on_stop(function()
  print(string.format("lb: count protocol_execute_line %d", calls.exec_line))
  print(string.format("lb: line-writes %d", line_writes))
  print(string.format("lb: count protocol_execute_runtime %d", calls.runtime))
  print(string.format("lb: count report_grbl_settings %d", calls.settings))
  print(string.format("lb: writes %d", dumps))
  print(string.format("lb: retired %d", retired()))
end)
