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

local calls = { runtime = 0, settings = 0 }
local dumps = 0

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

on_stop(function()
  print(string.format("lb: count protocol_execute_runtime %d", calls.runtime))
  print(string.format("lb: count report_grbl_settings %d", calls.settings))
  print(string.format("lb: writes %d", dumps))
  print(string.format("lb: retired %d", retired()))
end)
