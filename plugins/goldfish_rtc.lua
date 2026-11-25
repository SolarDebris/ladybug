-- goldfish_rtc.lua -- the Goldfish RTC of QEMU's RISC-V virt
-- (hw/rtc/goldfish_rtc.c): a nanosecond counter and an alarm.
--
-- The time is `epoch` (QEMU's -rtc base=..., in seconds) plus the virtual
-- time under -rtc clock=vm: the machine clock counts instructions,
-- `tick_ns` ns each, after `boot_ticks` of QEMU's reset ROM, and an access
-- sees the time of the instruction making it. Reading TIME_LOW latches
-- TIME_HIGH; writing TIME_LOW/TIME_HIGH moves the counter. The alarm
-- (ALARM_LOW arms it, with ALARM_HIGH) raises line 0 when the counter
-- reaches it, if IRQ_ENABLED; CLEAR_INTERRUPT lowers it.
--
-- Machine file:
--   { "name": "rtc", "plugin": "goldfish_rtc.lua", "model": "goldfish_rtc",
--     "base": "0x101000", "size": "0x1000", "irq": 11,
--     "args": { "epoch": 1790812800, "tick_ns": 8, "boot_ticks": 6 } }

local NS = 1000000000
local MASK32 = 0xffffffff
local K_ALARM = 0

local rtc = {}

local function ns_at(s, clock) return (clock + s.boot) * s.tick end
local function ns_access(s, dev) return ns_at(s, dev:icount() + 1) end
local function clock_for(s, ns)
  local c = (ns + s.tick - 1) // s.tick - s.boot
  if c < 0 then c = 0 end
  return c
end

-- The counter: tick_offset plus the virtual time.
local function count(s, dev) return s.offset + ns_access(s, dev) end

local function update(s, dev)
  dev:irq(0, s.irq_pending ~= 0 and s.irq_enabled ~= 0)
end

local function arm(s, dev)
  if s.alarm_running == 0 then
    dev:schedule(K_ALARM, 0)
    return
  end
  local now_v = ns_access(s, dev)
  local target = s.alarm_next - s.offset   -- in virtual time
  if target <= now_v then
    -- QEMU's goldfish_rtc_set_alarm: an alarm in the past fires at once.
    s.alarm_running, s.irq_pending = 0, 1
    dev:schedule(K_ALARM, 0)
    update(s, dev)
    return
  end
  dev:schedule(K_ALARM, clock_for(s, target))
end

function rtc.create(dev, args)
  local s = {
    epoch = math.tointeger(args.epoch) or 0,
    tick = math.tointeger(args.tick_ns) or 1,
    boot = math.tointeger(args.boot_ticks) or 0,
  }
  s.offset, s.time_high, s.alarm_next, s.alarm_running, s.irq_pending, s.irq_enabled = 0, 0, 0, 0, 0, 0
  return s
end

function rtc.reset(self, dev, kind)
  -- realize: the counter starts at the epoch.
  self.offset = self.epoch * NS
  self.time_high, self.alarm_next, self.alarm_running, self.irq_pending, self.irq_enabled = 0, 0, 0, 0, 0
  dev:irq(0, false)
end

function rtc.tick(self, dev, key, now)
  self.alarm_running, self.irq_pending = 0, 1
  update(self, dev)
end

function rtc.read(self, dev, offset, size)
  if offset == 0x00 then
    local t = count(self, dev)
    self.time_high = (t >> 32) & MASK32
    return t & MASK32
  elseif offset == 0x04 then return self.time_high
  elseif offset == 0x08 then return self.alarm_next & MASK32
  elseif offset == 0x0c then return (self.alarm_next >> 32) & MASK32
  elseif offset == 0x10 then return self.irq_enabled
  elseif offset == 0x18 then return self.alarm_running
  end
  return 0
end

function rtc.write(self, dev, offset, size, v)
  v = v & MASK32
  if offset == 0x00 then
    local t = count(self, dev)
    self.offset = self.offset + (((t & ~MASK32) | v) - t)
  elseif offset == 0x04 then
    local t = count(self, dev)
    self.offset = self.offset + (((t & MASK32) | (v << 32)) - t)
  elseif offset == 0x08 then
    self.alarm_next = (self.alarm_next & ~MASK32) | v
    self.alarm_running = 1
    arm(self, dev)
  elseif offset == 0x0c then
    self.alarm_next = (self.alarm_next & MASK32) | (v << 32)
  elseif offset == 0x10 then
    self.irq_enabled = v & 1
    update(self, dev)
  elseif offset == 0x14 then
    self.alarm_running = 0
    dev:schedule(K_ALARM, 0)
  elseif offset == 0x1c then
    self.irq_pending = 0
    update(self, dev)
  end
end

return { name = "goldfish_rtc", models = { goldfish_rtc = rtc } }
