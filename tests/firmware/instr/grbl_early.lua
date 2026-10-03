-- GRBL (CNC.elf on stm32f4), observe-only counts and dumps plus one change:
-- report_grbl_settings is made to return at once, so the settings dump never
-- reaches the console. Everything else is as instr/grbl.lua.
--
--   ladybug emu -M machines/stm32f4.json --max-insns 6000000 \
--       --script instr/grbl_early.lua CNC.elf
--
-- The guest then spends the saved time in its main loop, so
-- protocol_execute_runtime is called *more* often than in a plain run: an
-- observe-only script's counts match a plain trace, this one's do not.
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
  print(string.format("lb: settings call %d at retired=%d, from lr=%#x (returning early)",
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


local early = 0
on_pc(SETTINGS, function(cpu)
  early = early + 1
  cpu.pc = cpu.lr & ~1          -- return now: the dump never happens
end)

on_stop(function()
  print(string.format("lb: early %d", early))
  print(string.format("lb: count protocol_execute_runtime %d", calls.runtime))
  print(string.format("lb: count report_grbl_settings %d", calls.settings))
  print(string.format("lb: writes %d", dumps))
  print(string.format("lb: retired %d", retired()))
end)
