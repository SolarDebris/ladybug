-- timer.lua -- a periodic timer: the example of a plugin's timers.
--
--   offset 0x0  CTRL    write 1 to start, 0 to stop
--   offset 0x4  PERIOD  instructions between ticks
--   offset 0x8  COUNT   read: ticks so far (reading also lowers the IRQ)
--
-- On start it schedules timer 0 `period` instructions ahead; each tick raises
-- interrupt line 0, counts, and schedules the next -- so it fires even while
-- the CPU sleeps in WFI (ladybug jumps the clock to the deadline).
--
-- The same model as plugins/timer.c.

local systimer = {}

function systimer.create(dev, args)
  return { period = 0, count = 0, running = false }
end

function systimer.reset(self, dev, kind)
  self.period, self.count, self.running = 0, 0, false
end

local function arm(self, dev)
  if self.running and self.period ~= 0 then
    dev:schedule(0, dev:icount() + self.period)
  end
end

function systimer.read(self, dev, offset, size)
  if offset == 0x0 then return self.running and 1 or 0
  elseif offset == 0x4 then return self.period
  elseif offset == 0x8 then
    dev:irq(0, false) -- reading acknowledges
    return self.count
  end
  return 0
end

function systimer.write(self, dev, offset, size, value)
  if offset == 0x0 then
    self.running = (value & 1) == 1
    arm(self, dev)
  elseif offset == 0x4 then
    self.period = value & 0xffffffff
  end
end

function systimer.tick(self, dev, key, now)
  self.count = self.count + 1
  dev:irq(0, true)
  arm(self, dev)
end

return { name = "timer", models = { systimer = systimer } }
