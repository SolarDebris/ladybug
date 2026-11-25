-- tools/xfz/hazard/hook_stop.lua: stop on the 200000th iteration's store
-- (the loop counts r2 down from 300000; this store writes 100000).
on_write(0x20008000, 0x20008004, function(cpu, addr, value)
  if value == 100000 then stop() end
end)
