-- pl031.lua -- the ARM PL031 real-time clock, as QEMU's virt board has it.
--
-- A seconds counter (DR) that software sets by writing LR, a match
-- register (MR) that raises the interrupt when the count reaches it, and
-- the usual IMSC/RIS/MIS/ICR. The count follows the machine clock -- one
-- tick an instruction, plus time skipped while asleep -- at "hz" ticks a
-- second, so a run is as deterministic with the RTC as without it, and in
-- step with the generic timer (whose CNTFRQ is the same 62.5 MHz). At
-- reset it reads "epoch", a Unix time: what the board's battery-backed
-- clock would say.
--
-- Machine file:
--   { "name": "rtc", "plugin": "pl031.lua", "model": "pl031",
--     "base": "0x09010000", "size": "0x1000", "irq": 2,
--     "args": { "epoch": 1790535667, "hz": 62500000 } }
--
-- Interrupt line 0 is the PL031's: raised while the match interrupt is
-- both pending (RIS) and enabled (IMSC). Registers as QEMU's pl031.c: CR
-- reads 1 (the counter always runs) and ignores writes.

local DR, MR, LR, CR = 0x000, 0x004, 0x008, 0x00c
local IMSC, RIS, MIS, ICR = 0x010, 0x014, 0x018, 0x01c
local ID = 0xfe0 -- 0xfe0..0xffc: peripheral and cell IDs

local ids = { 0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1 }

local MASK32 = 0xffffffff

local pl031 = {}

-- The count now: `offset` seconds at clock tick `t0`, one more every `hz`.
local function seconds(self, now)
  return (self.offset + (now - self.t0) // self.hz) & MASK32
end

local function update_irq(self, dev)
  dev:irq(0, (self.ris & self.imsc) ~= 0)
end

-- When the count will next equal MR, the match is due: schedule it.
local function arm_match(self, dev)
  local now = dev:icount()
  local left = (self.mr - seconds(self, now)) & MASK32
  if left == 0 then left = MASK32 + 1 end -- equal now: the next match is a wrap away
  -- The tick at which the count reaches MR: the start of that second.
  local into = (now - self.t0) % self.hz
  dev:schedule(0, now - into + left * self.hz)
end

-- Registers only: `self` is what a snapshot copies.
local function power_on(self, now)
  self.offset, self.t0 = self.epoch & MASK32, now
  self.mr, self.lr, self.imsc, self.ris = 0, 0, 0, 0
end

local function shadow(self, dev)
  dev:shadow(MR, self.mr)
  dev:shadow(LR, self.lr)
  dev:shadow(CR, 1)
  dev:shadow(IMSC, self.imsc)
  dev:shadow(RIS, self.ris)
  dev:shadow(MIS, self.ris & self.imsc)
  for i, v in ipairs(ids) do dev:shadow(ID + (i - 1) * 4, v) end
end

function pl031.create(dev, args)
  local self = {
    epoch = math.tointeger(args.epoch) or 0,
    hz = math.tointeger(args.hz) or 62500000,
  }
  if self.hz <= 0 then error("pl031: hz must be positive") end
  power_on(self, dev:icount())
  shadow(self, dev)
  return self
end

function pl031.reset(self, dev, kind)
  power_on(self, dev:icount())
  update_irq(self, dev)
  shadow(self, dev)
  arm_match(self, dev)
end

function pl031.tick(self, dev, key, now)
  self.ris = 1
  update_irq(self, dev)
  shadow(self, dev)
  arm_match(self, dev)
end

function pl031.read(self, dev, offset, size)
  if offset == DR then return seconds(self, dev:icount()) end
  if offset == MR then return self.mr
  elseif offset == LR then return self.lr
  elseif offset == CR then return 1
  elseif offset == IMSC then return self.imsc
  elseif offset == RIS then return self.ris
  elseif offset == MIS then return self.ris & self.imsc
  elseif offset >= ID and offset < ID + 0x20 then return ids[(offset - ID) // 4 + 1]
  end
  return 0
end

function pl031.write(self, dev, offset, size, value)
  value = value & MASK32
  if offset == MR then
    self.mr = value
    arm_match(self, dev)
  elseif offset == LR then
    -- Load: the count is `value` from this tick on.
    self.lr, self.offset, self.t0 = value, value, dev:icount()
    arm_match(self, dev)
  elseif offset == IMSC then
    self.imsc = value & 1
    update_irq(self, dev)
  elseif offset == ICR then
    self.ris = self.ris & ~value & 1
    update_irq(self, dev)
  end
  shadow(self, dev)
end

return { name = "pl031", models = { pl031 = pl031 } }
