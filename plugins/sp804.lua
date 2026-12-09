-- sp804.lua -- the ARM SP804 dual-input timer (the Versatile/PB and
-- RealView timers), counted on ladybug's machine clock.
--
-- Two timers per instance, at 0x00 and 0x20:
--   +0x00 LOAD  +0x04 VALUE  +0x08 CONTROL  +0x0c INTCLR  +0x10 RIS
--   +0x14 MIS   +0x18 BGLOAD
-- CONTROL: bit 0 one-shot, 1 32-bit, 3:2 prescale (1, 16, 256, and 3 is
-- 1 as in QEMU's arm_timer.c), 5 interrupt enable, 6 periodic, 7 enable;
-- stored whole, as QEMU does. 0xfe0.. the PrimeCell IDs. A one-shot
-- expiry stops the count at zero with CONTROL.EN still set (QEMU's ptimer
-- stops; the register is not touched); a CONTROL write restarts it.
--
-- The count decrements once per `ipt` instructions (args.ipt, default 1:
-- one tick per instruction). The two timers share interrupt line 0, as the
-- SP804's combined TIMINTC output does on the Versatile.
--
-- Machine file:
--   { "name": "timer01", "plugin": "sp804.lua", "model": "sp804",
--     "base": "0x101e2000", "size": "0x1000", "irq": 4, "args": { "ipt": 1 } }

local sp804 = {}

sp804.static = {}
local ids = { 0x04, 0x18, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1 }
for i, v in ipairs(ids) do sp804.static[0xfe0 + (i - 1) * 4] = v end

local function new_timer()
  -- `base`: the icount the count was `from` at; `from` the value then.
  -- `stopped`: a one-shot that expired (EN stays set, the count does not).
  return { load = 0, ctrl = 0x20, from = 0xffffffff, base = 0, ris = 0, stopped = false }
end

local PRESCALE = { [0] = 1, 16, 256, 1 }
local function mask(t) return (t.ctrl & 2) ~= 0 and 0xffffffff or 0xffff end
local function period(self, t)
  local pre = PRESCALE[(t.ctrl >> 2) & 3]
  return self.ipt * pre
end
-- Counting: enabled, and not a one-shot that has expired.
local function enabled(t) return (t.ctrl & 0x80) ~= 0 and not t.stopped end

-- The counter now, and whether it wrapped (expired) since `base`.
local function value(self, t, dev)
  if not enabled(t) then return t.from end
  local ticks = (dev:icount() - t.base) // period(self, t)
  if ticks <= t.from then return t.from - ticks end
  if (t.ctrl & 1) ~= 0 then return 0 end -- one-shot: stops at zero
  local reload = (t.ctrl & 0x40) ~= 0 and t.load or mask(t)
  local span = reload + 1
  return reload - ((ticks - t.from - 1) % span)
end

-- Bring `t` up to date: raise RIS for each expiry, restart the count.
local function update(self, t, dev)
  if not enabled(t) then return end
  local ticks = (dev:icount() - t.base) // period(self, t)
  if ticks <= t.from then return end
  t.ris = 1
  if (t.ctrl & 1) ~= 0 then
    t.from = 0; t.stopped = true
    return
  end
  local reload = (t.ctrl & 0x40) ~= 0 and t.load or mask(t)
  local span = reload + 1
  local over = (ticks - t.from - 1) % span
  t.base = t.base + (ticks - over) * period(self, t)
  t.from = reload
end

local function irq(self, dev)
  local pend = false
  for _, t in ipairs(self.t) do
    if t.ris ~= 0 and (t.ctrl & 0x20) ~= 0 then pend = true end
  end
  dev:irq(0, pend)
end

local function reschedule(self, dev)
  local best = nil
  for i, t in ipairs(self.t) do
    if enabled(t) and (t.ctrl & 0x20) ~= 0 and t.ris == 0 then
      local at = dev:icount() + (value(self, t, dev) + 1) * period(self, t)
      if not best or at < best then best = at end
    end
  end
  dev:schedule(0, best or 0)
end

function sp804.create(dev, args)
  return { ipt = math.max(1, math.tointeger(args.ipt) or 1), t = { new_timer(), new_timer() } }
end

function sp804.reset(self, dev, kind)
  self.t = { new_timer(), new_timer() }
  irq(self, dev)
  dev:schedule(0, 0)
end

local function which(self, offset)
  if offset < 0x40 then return self.t[(offset // 0x20) + 1], offset % 0x20 end
end

function sp804.read(self, dev, offset, size)
  local t, r = which(self, offset & ~3)
  if not t then return 0 end
  update(self, t, dev)
  if r == 0x00 or r == 0x18 then return t.load
  elseif r == 0x04 then return value(self, t, dev) & mask(t)
  elseif r == 0x08 then return t.ctrl
  elseif r == 0x10 then return t.ris
  elseif r == 0x14 then return t.ris & ((t.ctrl >> 5) & 1)
  end
  return 0
end

function sp804.write(self, dev, offset, size, v)
  local t, r = which(self, offset & ~3)
  if not t then return end
  update(self, t, dev)
  local now = dev:icount()
  if r == 0x00 then
    -- LOAD: the counter restarts from it.
    t.load = v; t.from = v & mask(t); t.base = now
  elseif r == 0x18 then
    t.load = v
  elseif r == 0x08 then
    local cur = value(self, t, dev)
    local was = enabled(t)
    t.ctrl = v & 0xffffffff
    t.stopped = false
    t.from = cur & mask(t); t.base = now
    if not was and enabled(t) and t.from == 0 then t.from = t.load & mask(t) end
  elseif r == 0x0c then
    t.ris = 0
  end
  irq(self, dev)
  reschedule(self, dev)
end

function sp804.tick(self, dev, key, now)
  for _, t in ipairs(self.t) do update(self, t, dev) end
  irq(self, dev)
  reschedule(self, dev)
end

return { name = "sp804", models = { sp804 = sp804 } }
