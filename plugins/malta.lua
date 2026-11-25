-- malta.lua -- a MIPS Malta's system controller and south bridge, as QEMU's
-- `-M malta` has them, cycle for cycle under `-icount` (PLAN.md M13,
-- MIPS-4). Two models:
--
--   malta_io   physical 0x18000000-0x1bffffff: the PCI I/O window (the
--              PIIX4's ISA ports from 0x18000000), the PCI memory window
--              (nothing on it), and the GT-64120's registers at 0x1be00000
--              with PCI bus 0's configuration space. One model because the
--              GT answers interrupt acknowledge cycles from the PIIX4's
--              8259s.
--   malta_fpga physical 0x1f000000-0x1f0fffff: the board's FPGA registers
--              (switches, LEDs, the ASCII display, soft reset) and its CBUS
--              UART at +0x900.
--
-- The ISA side: the 8259 pair (master 0x20, slave 0xa0, ELCR 0x4d0) whose
-- INT is the core's IP2; the 8254 (0x40); the 8237 DMA controllers; the
-- MC146818 RTC (0x70); the SMSC Super I/O's two 16550s (COM1 0x3f8, the
-- console, IRQ 4; COM2 0x2f8, IRQ 3); the PIIX's reset control (0xcf9).
-- A port nothing answers reads all ones, as QEMU's unassigned I/O does.
--
-- Time is QEMU's virtual time under `-icount shift=9,sleep=off`: the
-- machine clock (dev:icount()) counts instructions, `tick_ns` ns each,
-- after `boot_ticks` of QEMU's boot stub; a device access sees the time
-- of the instruction making it, which QEMU counts. The RTC starts at
-- `epoch` (QEMU's -rtc base=...,clock=vm) at time 0.
--
-- The GT-64120 starts as QEMU's boot stub leaves it for a -kernel boot:
-- its registers moved to 0x1be00000, the PCI windows set, and the PIIX4's
-- PIRQ routing at IRQ 10, 10, 11, 11 -- or, little-endian, 11, 11, 10, 10:
-- the stub writes the four bytes as one big-endian word, which the GT
-- swaps twice for a big-endian CPU but once for a little-endian one (its
-- MByteSwap already set at reset).
--
-- Machine file:
--   { "name": "io", "plugin": "malta.lua", "model": "malta_io",
--     "base": "0x18000000", "size": "0x4000000", "irq": 0,
--     "args": { "endian": "big", "tick_ns": 512, "boot_ticks": 61,
--               "epoch": 1790812800 } }
--   { "name": "fpga", "plugin": "malta.lua", "model": "malta_fpga",
--     "base": "0x1f000000", "size": "0x100000", "irq": 2,
--     "args": { "endian": "big" } }

local MASK32 = 0xffffffff
local NS = 1000000000

local function bswap32(v)
  return ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >> 8) & 0xff00) | ((v >> 24) & 0xff)
end

-- floor(a * b / c) for a, b, c >= 0 without overflowing 64 bits where
-- a * b would (QEMU's muldiv64, for c up to 2^31).
local function muldiv(a, b, c)
  return (a // c) * b + ((a % c) * b) // c
end

-- Time. `now` is a machine clock (instructions retired, plus sleep).
local function ns_at(t, clock) return (clock + t.boot) * t.tick end
-- An access is made by the instruction after `clock` retired ones.
local function ns_access(t, dev) return ns_at(t, dev:icount() + 1) end
-- The first clock at or past `ns`.
local function clock_for(t, ns)
  local c = (ns + t.tick - 1) // t.tick - t.boot
  if c < 0 then c = 0 end
  return c
end

-- Timer keys.
local K_PIT, K_RTC_UPDATE, K_RTC_PERIODIC = 0, 1, 2
-- COM1's console input ("rx": "console"; the chunk is near Lua's limit of
-- 200 locals, so this is one table): its timer keys, how often
-- (instructions) it polls, and the helpers below.
local rx = { K_POLL = 3, K_TIMEOUT = 4, POLL = 100000 }

-------------------------------------------------------------------------------
-- 8259 pair (hw/intc/i8259.c)

local function pic_new(master, elcr_mask)
  return { master = master, elcr_mask = elcr_mask, elcr = 0, ltim = 0,
           last_irr = 0, irr = 0, imr = 0, isr = 0, priority_add = 0, irq_base = 0,
           read_reg_select = 0, poll = 0, special_mask = 0, init_state = 0, auto_eoi = 0,
           rotate_on_auto_eoi = 0, special_fully_nested_mode = 0, init4 = 0, single_mode = 0 }
end

local function pic_reset_common(p)
  p.last_irr = 0
  p.irr = p.irr & p.elcr
  p.imr, p.isr, p.priority_add, p.irq_base = 0, 0, 0, 0
  p.read_reg_select, p.poll, p.special_mask, p.init_state = 0, 0, 0, 0
  p.auto_eoi, p.rotate_on_auto_eoi, p.special_fully_nested_mode = 0, 0, 0
  p.init4, p.single_mode = 0, 0
end

local function get_priority(p, mask)
  if mask == 0 then return 8 end
  local priority = 0
  while mask & (1 << ((priority + p.priority_add) & 7)) == 0 do priority = priority + 1 end
  return priority
end

local function pic_get_irq(p)
  local mask = p.irr & ~p.imr & 0xff
  local priority = get_priority(p, mask)
  if priority == 8 then return -1 end
  mask = p.isr
  if p.special_mask ~= 0 then mask = mask & ~p.imr end
  if p.special_fully_nested_mode ~= 0 and p.master then mask = mask & ~(1 << 2) end
  local cur = get_priority(p, mask)
  if priority < cur then return (priority + p.priority_add) & 7 end
  return -1
end

local pic_set_irq -- forward

-- The INT outputs: the slave's into master pin 2, the master's to the core.
local function pic_update(self, dev)
  local s, m = self.pic[2], self.pic[1]
  local slave_int = pic_get_irq(s) >= 0
  if slave_int ~= self.slave_int then
    self.slave_int = slave_int
    pic_set_irq(self, dev, m, 2, slave_int)
    return
  end
  local out = pic_get_irq(m) >= 0
  if out ~= self.int_out then
    self.int_out = out
    dev:irq(0, out)
  end
end

function pic_set_irq(self, dev, p, irq, level)
  local mask = 1 << irq
  if p.ltim ~= 0 or (p.elcr & mask) ~= 0 then
    if level then
      p.irr = p.irr | mask
      p.last_irr = p.last_irr | mask
    else
      p.irr = p.irr & ~mask
      p.last_irr = p.last_irr & ~mask
    end
  else
    if level then
      if p.last_irr & mask == 0 then p.irr = p.irr | mask end
      p.last_irr = p.last_irr | mask
    else
      p.last_irr = p.last_irr & ~mask
    end
  end
  pic_update(self, dev)
end

-- An ISA interrupt line (0-15) changed level.
local function isa_irq(self, dev, n, level)
  level = level and true or false
  if self.isa_level[n] == level then return end
  self.isa_level[n] = level
  if self.debug then dev:log(string.format("clock %d: ISA IRQ %d %s", dev:icount(), n, level and "high" or "low")) end
  if n < 8 then pic_set_irq(self, dev, self.pic[1], n, level)
  else pic_set_irq(self, dev, self.pic[2], n - 8, level) end
end

local function pic_intack(self, dev, p, irq)
  if p.auto_eoi ~= 0 then
    if p.rotate_on_auto_eoi ~= 0 then p.priority_add = (irq + 1) & 7 end
  else
    p.isr = p.isr | (1 << irq)
  end
  if p.ltim == 0 and (p.elcr & (1 << irq)) == 0 then p.irr = p.irr & ~(1 << irq) end
  pic_update(self, dev)
end

-- The interrupt acknowledge cycle (the GT's PCI0_IACK): the vector.
local function pic_read_irq(self, dev)
  local m, s = self.pic[1], self.pic[2]
  local irq = pic_get_irq(m)
  local intno
  if irq >= 0 then
    if irq == 2 then
      local irq2 = pic_get_irq(s)
      if irq2 >= 0 then pic_intack(self, dev, s, irq2) else irq2 = 7 end
      intno = s.irq_base + irq2
      pic_intack(self, dev, m, irq)
    else
      intno = m.irq_base + irq
      pic_intack(self, dev, m, irq)
    end
  else
    intno = m.irq_base + 7
  end
  return intno
end

local function pic_write(self, dev, p, addr, val)
  if addr == 0 then
    if val & 0x10 ~= 0 then
      pic_reset_common(p)
      pic_update(self, dev)
      p.init_state = 1
      p.init4 = val & 1
      p.single_mode = val & 2
      p.ltim = val & 8
    elseif val & 0x08 ~= 0 then
      if val & 0x04 ~= 0 then p.poll = 1 end
      if val & 0x02 ~= 0 then p.read_reg_select = val & 1 end
      if val & 0x40 ~= 0 then p.special_mask = (val >> 5) & 1 end
    else
      local cmd = val >> 5
      if cmd == 0 or cmd == 4 then
        p.rotate_on_auto_eoi = cmd >> 2
      elseif cmd == 1 or cmd == 5 then
        local priority = get_priority(p, p.isr)
        if priority ~= 8 then
          local irq = (priority + p.priority_add) & 7
          p.isr = p.isr & ~(1 << irq)
          if cmd == 5 then p.priority_add = (irq + 1) & 7 end
          pic_update(self, dev)
        end
      elseif cmd == 3 then
        p.isr = p.isr & ~(1 << (val & 7))
        pic_update(self, dev)
      elseif cmd == 6 then
        p.priority_add = (val + 1) & 7
        pic_update(self, dev)
      elseif cmd == 7 then
        local irq = val & 7
        p.isr = p.isr & ~(1 << irq)
        p.priority_add = (irq + 1) & 7
        pic_update(self, dev)
      end
    end
  else
    local st = p.init_state
    if st == 0 then
      p.imr = val
      pic_update(self, dev)
    elseif st == 1 then
      p.irq_base = val & 0xf8
      if p.single_mode ~= 0 then p.init_state = (p.init4 ~= 0) and 3 or 0 else p.init_state = 2 end
    elseif st == 2 then
      p.init_state = (p.init4 ~= 0) and 3 or 0
    elseif st == 3 then
      p.special_fully_nested_mode = (val >> 4) & 1
      p.auto_eoi = (val >> 1) & 1
      p.init_state = 0
    end
  end
end

local function pic_read(self, dev, p, addr)
  if p.poll ~= 0 then
    local ret = pic_get_irq(p)
    if ret >= 0 then
      pic_intack(self, dev, p, ret)
      ret = ret | 0x80
    else
      ret = 0
    end
    p.poll = 0
    return ret
  end
  if addr == 0 then
    return (p.read_reg_select ~= 0) and p.isr or p.irr
  end
  return p.imr
end

-------------------------------------------------------------------------------
-- 8254 (hw/timer/i8254.c, i8254_common.c)

local PIT_FREQ = 1193182
local RW_LSB, RW_MSB, RW_WORD0, RW_WORD1 = 1, 2, 3, 4

local function pit_d(c, now)
  return muldiv(now - c.count_load_time, PIT_FREQ, NS)
end

local function pit_get_out(c, now)
  local d = pit_d(c, now)
  local m = c.mode
  if m == 2 then
    return (d % c.count == 0 and d ~= 0) and 1 or 0
  elseif m == 3 then
    return (d % c.count < ((c.count + 1) >> 1)) and 1 or 0
  elseif m == 4 or m == 5 then
    return (d == c.count) and 1 or 0
  end
  return (d >= c.count) and 1 or 0
end

local function pit_next_transition(c, now)
  local d = pit_d(c, now)
  local m = c.mode
  local next_time
  if m == 2 then
    local base = d - d % c.count
    if d - base == 0 and d ~= 0 then next_time = base + c.count else next_time = base + c.count + 1 end
  elseif m == 3 then
    local base = d - d % c.count
    local period2 = (c.count + 1) >> 1
    if d - base < period2 then next_time = base + period2 else next_time = base + c.count end
  elseif m == 4 or m == 5 then
    if d < c.count then next_time = c.count
    elseif d == c.count then next_time = c.count + 1
    else return -1 end
  else
    if d < c.count then next_time = c.count else return -1 end
  end
  next_time = c.count_load_time + muldiv(next_time, NS, PIT_FREQ)
  if next_time <= now then next_time = now + 1 end
  return next_time
end

local function pit_get_count(c, now)
  local d = pit_d(c, now)
  local m = c.mode
  if m == 0 or m == 1 or m == 4 or m == 5 then
    return (c.count - d) & 0xffff
  elseif m == 3 then
    return c.count - ((2 * d) % c.count)
  end
  return c.count - (d % c.count)
end

-- Channel 0 drives ISA IRQ 0.
local function pit_irq_timer_update(self, dev, c, now)
  if not c.irq then return end
  local expire = pit_next_transition(c, now)
  isa_irq(self, dev, 0, pit_get_out(c, now) ~= 0)
  c.next_transition_time = expire
  if expire ~= -1 then
    dev:schedule(K_PIT, clock_for(self.t, expire))
  else
    dev:cancel(K_PIT)
  end
end

local function pit_load_count(self, dev, c, val, now)
  if val == 0 then val = 0x10000 end
  if self.debug then dev:log(string.format("clock %d: PIT load %d mode %d at %d ns", dev:icount(), val, c.mode, now)) end
  c.count_load_time = now
  c.count = val
  pit_irq_timer_update(self, dev, c, now)
end

local function pit_latch_count(c, now)
  if c.count_latched == 0 then
    c.latched_count = pit_get_count(c, now)
    c.count_latched = c.rw_mode
  end
end

local function pit_write(self, dev, addr, val)
  local now = ns_access(self.t, dev)
  if addr == 3 then
    local channel = val >> 6
    if channel == 3 then
      for ch = 0, 2 do
        local c = self.pit[ch]
        if val & (2 << ch) ~= 0 then
          if val & 0x20 == 0 then pit_latch_count(c, now) end
          if val & 0x10 == 0 and c.status_latched == 0 then
            c.status = (pit_get_out(c, now) << 7) | (c.rw_mode << 4) | (c.mode << 1) | c.bcd
            c.status_latched = 1
          end
        end
      end
    else
      local c = self.pit[channel]
      local access = (val >> 4) & 3
      if access == 0 then
        pit_latch_count(c, now)
      else
        c.rw_mode, c.read_state, c.write_state = access, access, access
        c.mode = (val >> 1) & 7
        c.bcd = val & 1
      end
    end
  else
    local c = self.pit[addr]
    local ws = c.write_state
    if ws == RW_MSB then
      pit_load_count(self, dev, c, val << 8, now)
    elseif ws == RW_WORD0 then
      c.write_latch = val
      c.write_state = RW_WORD1
    elseif ws == RW_WORD1 then
      pit_load_count(self, dev, c, c.write_latch | (val << 8), now)
      c.write_state = RW_WORD0
    else
      pit_load_count(self, dev, c, val, now)
    end
  end
end

local function pit_read(self, dev, addr)
  if addr == 3 then return 0 end
  local now = ns_access(self.t, dev)
  local c = self.pit[addr]
  if c.status_latched ~= 0 then
    c.status_latched = 0
    return c.status
  elseif c.count_latched ~= 0 then
    local cl = c.count_latched
    if cl == RW_MSB then
      c.count_latched = 0
      return c.latched_count >> 8
    elseif cl == RW_WORD0 then
      c.count_latched = RW_MSB
      return c.latched_count & 0xff
    end
    c.count_latched = 0
    return c.latched_count & 0xff
  end
  local rs = c.read_state
  if rs == RW_MSB then
    return (pit_get_count(c, now) >> 8) & 0xff
  elseif rs == RW_WORD0 then
    c.read_state = RW_WORD1
    return pit_get_count(c, now) & 0xff
  elseif rs == RW_WORD1 then
    c.read_state = RW_WORD0
    return (pit_get_count(c, now) >> 8) & 0xff
  end
  return pit_get_count(c, now) & 0xff
end

local function pit_reset(self, dev, now)
  self.pit = {}
  for i = 0, 2 do
    self.pit[i] = { mode = 3, gate = (i ~= 2) and 1 or 0, count_load_time = now, count = 0x10000,
                    rw_mode = 0, read_state = 0, write_state = 0, write_latch = 0, bcd = 0,
                    status = 0, status_latched = 0, count_latched = 0, latched_count = 0,
                    irq = (i == 0), next_transition_time = -1 }
  end
  local c = self.pit[0]
  c.next_transition_time = pit_next_transition(c, now)
  -- QEMU arms the channel 0 timer at reset; its first expiry raises IRQ0
  -- (the output is high from the start in mode 3).
  dev:schedule(K_PIT, clock_for(self.t, c.next_transition_time))
end

-------------------------------------------------------------------------------
-- MC146818 RTC (hw/rtc/mc146818rtc.c), as the PIIX4 has it: base year 2000,
-- so the century byte holds the century.

local RTC_SECONDS, RTC_SECONDS_ALARM, RTC_MINUTES, RTC_MINUTES_ALARM = 0, 1, 2, 3
local RTC_HOURS, RTC_HOURS_ALARM, RTC_DAY_OF_WEEK, RTC_DAY_OF_MONTH = 4, 5, 6, 7
local RTC_MONTH, RTC_YEAR, REG_A, REG_B, REG_C, REG_D = 8, 9, 10, 11, 12, 13
local RTC_CENTURY, RTC_IBM_PS2_CENTURY_BYTE = 0x32, 0x37
local REG_A_UIP = 0x80
local REG_B_SET, REG_B_PIE, REG_B_AIE, REG_B_UIE, REG_B_SQWE, REG_B_DM, REG_B_24H = 0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02
local REG_C_IRQF, REG_C_PF, REG_C_AF, REG_C_UF, REG_C_MASK = 0x80, 0x40, 0x20, 0x10, 0x70
local UIP_HOLD_LENGTH = 8 * NS // 32768
local RTC_CLOCK_RATE = 32768
local RTC_IRQ = 8

-- Days since 1970-01-01 of a proleptic Gregorian date, and back.
local function days_from_civil(y, m, d)
  if m <= 2 then y = y - 1 end
  local era = (y >= 0 and y or y - 399) // 400
  local yoe = y - era * 400
  local mp = (m + 9) % 12
  local doy = (153 * mp + 2) // 5 + d - 1
  local doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
  return era * 146097 + doe - 719468
end

local function gmtime(t)
  local days, secs = t // 86400, t % 86400
  local z = days + 719468
  local era = (z >= 0 and z or z - 146096) // 146097
  local doe = z - era * 146097
  local yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
  local y = yoe + era * 400
  local doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
  local mp = (5 * doy + 2) // 153
  local d = doy - (153 * mp + 2) // 5 + 1
  local m = mp < 10 and mp + 3 or mp - 9
  if m <= 2 then y = y + 1 end
  return { year = y, mon = m, mday = d, hour = secs // 3600, min = (secs // 60) % 60,
           sec = secs % 60, wday = (days + 4) % 7 }
end

local function rtc_to_bcd(r, a)
  if r.cmos[REG_B] & REG_B_DM ~= 0 then return a end
  return ((a // 10) << 4) | (a % 10)
end

local function rtc_from_bcd(r, a)
  if a & 0xc0 == 0xc0 then return -1 end
  if r.cmos[REG_B] & REG_B_DM ~= 0 then return a end
  return ((a >> 4) * 10) + (a & 0x0f)
end

local function rtc_running(r)
  return r.cmos[REG_B] & REG_B_SET == 0 and (r.cmos[REG_A] & 0x70) <= 0x20
end

local function rtc_ns_since_update(r, now)
  return now - r.last_update + r.offset
end

local function rtc_set_cmos(r, tm)
  local c = r.cmos
  c[RTC_SECONDS] = rtc_to_bcd(r, tm.sec)
  c[RTC_MINUTES] = rtc_to_bcd(r, tm.min)
  if c[REG_B] & REG_B_24H ~= 0 then
    c[RTC_HOURS] = rtc_to_bcd(r, tm.hour)
  else
    local h = (tm.hour % 12 ~= 0) and tm.hour % 12 or 12
    c[RTC_HOURS] = rtc_to_bcd(r, h)
    if tm.hour >= 12 then c[RTC_HOURS] = c[RTC_HOURS] | 0x80 end
  end
  c[RTC_DAY_OF_WEEK] = rtc_to_bcd(r, tm.wday + 1)
  c[RTC_DAY_OF_MONTH] = rtc_to_bcd(r, tm.mday)
  c[RTC_MONTH] = rtc_to_bcd(r, tm.mon)
  local year = tm.year - r.base_year
  c[RTC_YEAR] = rtc_to_bcd(r, year % 100)
  c[RTC_CENTURY] = rtc_to_bcd(r, year // 100)
end

local function rtc_get_time(r)
  local c = r.cmos
  local hour = rtc_from_bcd(r, c[RTC_HOURS] & 0x7f)
  if c[REG_B] & REG_B_24H == 0 then
    hour = hour % 12
    if c[RTC_HOURS] & 0x80 ~= 0 then hour = hour + 12 end
  end
  return {
    sec = rtc_from_bcd(r, c[RTC_SECONDS]), min = rtc_from_bcd(r, c[RTC_MINUTES]), hour = hour,
    mday = rtc_from_bcd(r, c[RTC_DAY_OF_MONTH]), mon = rtc_from_bcd(r, c[RTC_MONTH]),
    year = rtc_from_bcd(r, c[RTC_YEAR]) + r.base_year + rtc_from_bcd(r, c[RTC_CENTURY]) * 100,
  }
end

local function mktimegm(tm)
  return days_from_civil(tm.year, tm.mon, tm.mday) * 86400 + tm.hour * 3600 + tm.min * 60 + tm.sec
end

local function rtc_set_time(r, now)
  r.base_rtc = mktimegm(rtc_get_time(r))
  r.last_update = now
end

local function rtc_update_time(r, now)
  local guest_sec = r.base_rtc + rtc_ns_since_update(r, now) // NS
  if r.cmos[REG_B] & REG_B_SET == 0 then rtc_set_cmos(r, gmtime(guest_sec)) end
end

local function convert_hour(r, hour)
  if r.cmos[REG_B] & REG_B_24H == 0 then
    hour = hour % 12
    if r.cmos[RTC_HOURS] & 0x80 ~= 0 then hour = hour + 12 end
  end
  return hour
end

-- Seconds to the next alarm (QEMU's get_next_alarm).
local function get_next_alarm(r, now)
  rtc_update_time(r, now)
  local c = r.cmos
  local alarm_sec = rtc_from_bcd(r, c[RTC_SECONDS_ALARM])
  local alarm_min = rtc_from_bcd(r, c[RTC_MINUTES_ALARM])
  local alarm_hour = rtc_from_bcd(r, c[RTC_HOURS_ALARM])
  if alarm_hour ~= -1 then alarm_hour = convert_hour(r, alarm_hour) end
  local cur_sec = rtc_from_bcd(r, c[RTC_SECONDS])
  local cur_min = rtc_from_bcd(r, c[RTC_MINUTES])
  local cur_hour = convert_hour(r, rtc_from_bcd(r, c[RTC_HOURS]))
  if alarm_hour == -1 then
    alarm_hour = cur_hour
    if alarm_min == -1 then
      alarm_min = cur_min
      if alarm_sec == -1 then alarm_sec = cur_sec + 1
      elseif cur_sec > alarm_sec then alarm_min = alarm_min + 1 end
    elseif cur_min == alarm_min then
      if alarm_sec == -1 then alarm_sec = cur_sec + 1
      elseif cur_sec > alarm_sec then alarm_hour = alarm_hour + 1 end
      if alarm_sec == 60 then
        alarm_sec = 0
        alarm_hour = alarm_hour + 1
      end
    elseif cur_min > alarm_min then
      alarm_hour = alarm_hour + 1
    end
  elseif cur_hour == alarm_hour then
    if alarm_min == -1 then
      alarm_min = cur_min
      if alarm_sec == -1 then alarm_sec = cur_sec + 1
      elseif cur_sec > alarm_sec then alarm_min = alarm_min + 1 end
      if alarm_sec == 60 then
        alarm_sec = 0
        alarm_min = alarm_min + 1
      end
      alarm_min = alarm_min % 60
    elseif cur_min == alarm_min then
      if alarm_sec == -1 then alarm_sec = cur_sec + 1 end
      alarm_sec = alarm_sec % 60
    end
  end
  if alarm_min == -1 then alarm_min = 0 end
  if alarm_sec == -1 then alarm_sec = 0 end
  if alarm_sec == 60 then
    alarm_sec = 0
    alarm_min = alarm_min + 1
  end
  if alarm_min == 60 then
    alarm_min = 0
    alarm_hour = alarm_hour + 1
  end
  alarm_hour = alarm_hour % 24
  local hour = alarm_hour - cur_hour
  local min = hour * 60 + alarm_min - cur_min
  local sec = min * 60 + alarm_sec - cur_sec
  if sec <= 0 then return sec + 86400 end
  return sec
end

local function rtc_timer_mod(self, dev, ns)
  self.rtc.update_expire = ns
  dev:schedule(K_RTC_UPDATE, clock_for(self.t, ns))
end

local function rtc_timer_del(self, dev)
  self.rtc.update_expire = nil
  dev:cancel(K_RTC_UPDATE)
end

local function check_update_timer(self, dev, now)
  local r = self.rtc
  if r.cmos[REG_A] & 0x60 == 0x60 then
    rtc_timer_del(self, dev)
    return
  end
  local guest_nsec = rtc_ns_since_update(r, now) % NS
  local next_update_time = now + NS - guest_nsec
  local next_alarm_sec = get_next_alarm(r, now)
  r.next_alarm_time = next_update_time + (next_alarm_sec - 1) * NS
  if r.cmos[REG_A] & REG_A_UIP == 0 and r.cmos[REG_C] & REG_C_UF ~= 0 then
    if r.cmos[REG_B] & REG_B_SET ~= 0 or r.cmos[REG_C] & REG_C_AF ~= 0 then
      rtc_timer_del(self, dev)
      return
    end
    next_update_time = r.next_alarm_time
  end
  if next_update_time ~= r.update_expire then rtc_timer_mod(self, dev, next_update_time) end
end

local function update_in_progress(r, now)
  if not rtc_running(r) then return false end
  if r.update_expire then
    if now >= r.update_expire - UIP_HOLD_LENGTH then
      r.cmos[REG_A] = r.cmos[REG_A] | REG_A_UIP
      return true
    end
  end
  local guest_nsec = rtc_ns_since_update(r, now)
  return guest_nsec % NS >= NS - UIP_HOLD_LENGTH
end

local function rtc_irq(self, dev, level)
  isa_irq(self, dev, RTC_IRQ, level)
end

local function rtc_update_timer(self, dev, now)
  local r = self.rtc
  r.update_expire = nil
  local irqs = REG_C_UF
  rtc_update_time(r, now)
  r.cmos[REG_A] = r.cmos[REG_A] & ~REG_A_UIP
  if now >= r.next_alarm_time then irqs = irqs | REG_C_AF end
  local new_irqs = irqs & ~r.cmos[REG_C]
  r.cmos[REG_C] = r.cmos[REG_C] | irqs
  if new_irqs & r.cmos[REG_B] ~= 0 then
    r.cmos[REG_C] = r.cmos[REG_C] | REG_C_IRQF
    rtc_irq(self, dev, true)
  end
  check_update_timer(self, dev, now)
end

-- The periodic interrupt (lost ticks discarded, QEMU's default policy).
local function periodic_ticks(r)
  if r.cmos[REG_B] & REG_B_PIE == 0 then return 0 end
  local code = r.cmos[REG_A] & 0x0f
  if code == 0 then return 0 end
  if code <= 2 then code = code + 7 end
  return 1 << (code - 1)
end

local function periodic_timer_update(self, dev, now, old_period, period_change)
  local r = self.rtc
  local period = periodic_ticks(r)
  r.period = period
  if period == 0 then
    r.next_periodic_time = nil
    dev:cancel(K_RTC_PERIODIC)
    return
  end
  local cur_clock = muldiv(now, RTC_CLOCK_RATE, NS)
  local lost_clock = 0
  if old_period ~= 0 and period_change and r.next_periodic_time then
    local next_periodic_clock = muldiv(r.next_periodic_time, RTC_CLOCK_RATE, NS)
    lost_clock = cur_clock - (next_periodic_clock - old_period)
  end
  if lost_clock > period then lost_clock = period end
  local next_irq_clock = cur_clock + period - lost_clock
  r.next_periodic_time = muldiv(next_irq_clock, NS, RTC_CLOCK_RATE) + 1
  dev:schedule(K_RTC_PERIODIC, clock_for(self.t, r.next_periodic_time))
end

local function rtc_periodic_timer(self, dev)
  local r = self.rtc
  periodic_timer_update(self, dev, r.next_periodic_time, r.period, false)
  r.cmos[REG_C] = r.cmos[REG_C] | REG_C_PF
  if r.cmos[REG_B] & REG_B_PIE ~= 0 then
    r.cmos[REG_C] = r.cmos[REG_C] | REG_C_IRQF
    rtc_irq(self, dev, true)
  end
end

local function rtc_write(self, dev, addr, data)
  local r = self.rtc
  if addr & 1 == 0 then
    r.index = data & 0x7f
    return
  end
  local now = ns_access(self.t, dev)
  local c = r.cmos
  local idx = r.index
  if idx == RTC_SECONDS_ALARM or idx == RTC_MINUTES_ALARM or idx == RTC_HOURS_ALARM then
    c[idx] = data
    check_update_timer(self, dev, now)
  elseif idx == RTC_IBM_PS2_CENTURY_BYTE or idx == RTC_CENTURY or idx <= RTC_YEAR and
         idx ~= RTC_SECONDS_ALARM and idx ~= RTC_MINUTES_ALARM and idx ~= RTC_HOURS_ALARM then
    if idx == RTC_IBM_PS2_CENTURY_BYTE then
      r.index = RTC_CENTURY
      idx = RTC_CENTURY
    end
    c[idx] = data
    if rtc_running(r) then
      rtc_set_time(r, now)
      check_update_timer(self, dev, now)
    end
  elseif idx == REG_A then
    local update_periodic = (c[REG_A] ~ data) & 0x0f ~= 0
    local old_period = periodic_ticks(r)
    if data & 0x60 == 0x60 then
      if rtc_running(r) then rtc_update_time(r, now) end
      c[REG_A] = c[REG_A] & ~REG_A_UIP
    elseif c[REG_A] & 0x60 == 0x60 and (data & 0x70) <= 0x20 then
      if c[REG_B] & REG_B_SET == 0 then
        r.offset = 500000000
        rtc_set_time(r, now)
      end
      c[REG_A] = c[REG_A] & ~REG_A_UIP
    end
    c[REG_A] = (data & ~REG_A_UIP) | (c[REG_A] & REG_A_UIP)
    if update_periodic then periodic_timer_update(self, dev, now, old_period, true) end
    check_update_timer(self, dev, now)
  elseif idx == REG_B then
    local update_periodic = (c[REG_B] ~ data) & REG_B_PIE ~= 0
    local old_period = periodic_ticks(r)
    if data & REG_B_SET ~= 0 then
      if rtc_running(r) then rtc_update_time(r, now) end
      c[REG_A] = c[REG_A] & ~REG_A_UIP
      data = data & ~REG_B_UIE
    else
      if c[REG_B] & REG_B_SET ~= 0 and (c[REG_A] & 0x70) <= 0x20 then
        r.offset = rtc_ns_since_update(r, now) % NS
        rtc_set_time(r, now)
      end
    end
    if data & c[REG_C] & REG_C_MASK ~= 0 then
      c[REG_C] = c[REG_C] | REG_C_IRQF
      rtc_irq(self, dev, true)
    else
      c[REG_C] = c[REG_C] & ~REG_C_IRQF
      rtc_irq(self, dev, false)
    end
    c[REG_B] = data
    if update_periodic then periodic_timer_update(self, dev, now, old_period, true) end
    check_update_timer(self, dev, now)
  elseif idx == REG_C or idx == REG_D then
    -- read-only
  else
    c[idx] = data
  end
end

local function rtc_read(self, dev, addr)
  local r = self.rtc
  if addr & 1 == 0 then return 0xff end
  local now = ns_access(self.t, dev)
  local c = r.cmos
  local idx = r.index
  if idx == RTC_IBM_PS2_CENTURY_BYTE then
    r.index = RTC_CENTURY
    idx = RTC_CENTURY
  end
  if idx == RTC_CENTURY or (idx <= RTC_YEAR and idx ~= RTC_SECONDS_ALARM and
                            idx ~= RTC_MINUTES_ALARM and idx ~= RTC_HOURS_ALARM) then
    if rtc_running(r) then rtc_update_time(r, now) end
    return c[idx]
  elseif idx == REG_A then
    local ret = c[idx]
    if update_in_progress(r, now) then ret = ret | REG_A_UIP end
    return ret
  elseif idx == REG_C then
    local ret = c[idx]
    rtc_irq(self, dev, false)
    c[REG_C] = 0
    if ret & (REG_C_UF | REG_C_AF) ~= 0 then check_update_timer(self, dev, now) end
    return ret
  end
  return c[idx]
end

local function rtc_init(self, dev, epoch)
  local r = { cmos = {}, index = 0, base_year = 0, offset = 0, period = 0 }
  for i = 0, 127 do r.cmos[i] = 0 end
  r.cmos[REG_A], r.cmos[REG_B], r.cmos[REG_C], r.cmos[REG_D] = 0x26, 0x02, 0x00, 0x80
  self.rtc = r
  -- rtc_set_date_from_host at time 0.
  r.base_rtc = epoch
  r.last_update = 0
  rtc_set_cmos(r, gmtime(epoch))
  check_update_timer(self, dev, 0)
end

-------------------------------------------------------------------------------
-- 16550 (hw/char/serial.c). No modem-control backend (QEMU's file and null
-- chardevs answer TIOCM with ENOTSUP), so MSR stays DCD|DSR|CTS.

local LSR_DR, LSR_OE, LSR_BI, LSR_THRE, LSR_TEMT, LSR_INT_ANY = 0x01, 0x02, 0x10, 0x20, 0x40, 0x1e
local IER_RDI, IER_THRI, IER_RLSI, IER_MSI = 0x01, 0x02, 0x04, 0x08
local IIR_NO_INT, IIR_MSI, IIR_THRI, IIR_RDI, IIR_RLSI, IIR_CTI, IIR_FE = 0x01, 0x00, 0x02, 0x04, 0x06, 0x0c, 0xc0
local FCR_FE, FCR_RFR, FCR_XFR = 0x01, 0x02, 0x04
local MCR_LOOP = 0x10
local LCR_DLAB = 0x80

local function uart_new(console, irq)
  return { console = console, irq = irq, rbr = 0, ier = 0, iir = IIR_NO_INT, lcr = 0,
           -- (The receive side's timeouts need the board's clock.)
           t = nil,
           lsr = LSR_TEMT | LSR_THRE, msr = 0xb0, divider = 0x0c, mcr = 0x08, scr = 0,
           fcr = 0, thr = 0, thr_ipending = 0, timeout_ipending = 0, recv = {}, xmit_n = 0,
           recv_itl = 1 }
end

local function uart_update_irq(raise, u)
  local tmp = IIR_NO_INT
  if u.ier & IER_RLSI ~= 0 and u.lsr & LSR_INT_ANY ~= 0 then
    tmp = IIR_RLSI
  elseif u.ier & IER_RDI ~= 0 and u.timeout_ipending ~= 0 then
    tmp = IIR_CTI
  elseif u.ier & IER_RDI ~= 0 and u.lsr & LSR_DR ~= 0 and
         (u.fcr & FCR_FE == 0 or #u.recv >= u.recv_itl) then
    tmp = IIR_RDI
  elseif u.ier & IER_THRI ~= 0 and u.thr_ipending ~= 0 then
    tmp = IIR_THRI
  elseif u.ier & IER_MSI ~= 0 and u.msr & 0x0f ~= 0 then
    tmp = IIR_MSI
  end
  u.iir = tmp | (u.iir & 0xf0)
  raise(u.irq, tmp ~= IIR_NO_INT)
end

-- QEMU's char_transmit_time: one frame at the divisor's speed, in ns.
function rx.char_ns(u)
  if u.divider == 0 then return 0 end
  local frame = 1 + (u.lcr & 3) + 5 + ((u.lcr & 4 ~= 0) and 2 or 1) + ((u.lcr & 8 ~= 0) and 1 or 0)
  return math.floor(NS / (115200 / u.divider)) * frame
end

-- With the FIFO on, a character timeout interrupt four frames after the
-- last byte in, unless the FIFO is read (QEMU's fifo_timeout_timer).
function rx.timeout_arm(dev, u)
  if not u.t then return end
  dev:schedule(rx.K_TIMEOUT, clock_for(u.t, ns_access(u.t, dev) + rx.char_ns(u) * 4))
end

-- How many bytes the receiver takes now (QEMU's serial_can_receive).
function rx.can_receive(u)
  if u.fcr & FCR_FE ~= 0 then
    local n = #u.recv
    if n >= 16 then return 0 end
    if n <= u.recv_itl then return u.recv_itl - n end
    return 1
  end
  return (u.lsr & LSR_DR == 0) and 1 or 0
end

local function uart_receive1(raise, u, ch, dev)
  if u.fcr & FCR_FE ~= 0 then
    if #u.recv < 16 then u.recv[#u.recv + 1] = ch else u.lsr = u.lsr | LSR_OE end
    u.lsr = u.lsr | LSR_DR
    u.timeout_ipending = 0
    if dev then rx.timeout_arm(dev, u) end
  else
    if u.lsr & LSR_DR ~= 0 then u.lsr = u.lsr | LSR_OE end
    u.rbr = ch
    u.lsr = u.lsr | LSR_DR
  end
  uart_update_irq(raise, u)
end

-- The transmit FIFO only ever holds the byte just written: the host
-- side always takes it at once, as a QEMU file chardev does.
local function uart_xmit(raise, dev, u)
  local tsr = u.thr
  if u.fcr & FCR_FE ~= 0 then u.xmit_n = 0 end
  u.lsr = u.lsr | LSR_THRE
  if u.thr_ipending == 0 then
    u.thr_ipending = 1
    uart_update_irq(raise, u)
  end
  if u.mcr & MCR_LOOP ~= 0 then
    uart_receive1(raise, u, tsr)
  elseif u.console then
    dev:console_write(string.char(tsr))
  end
  u.lsr = u.lsr | LSR_TEMT
end

local function uart_write(raise, dev, u, addr, val)
  if addr == 0 or (addr == 1 and u.lcr & LCR_DLAB ~= 0) then
    if u.lcr & LCR_DLAB ~= 0 then
      local shift = 8 * addr
      u.divider = (u.divider & ~(0xff << shift)) | (val << shift)
      return
    end
    u.thr = val
    if u.fcr & FCR_FE ~= 0 then u.xmit_n = u.xmit_n + 1 end
    u.thr_ipending = 0
    u.lsr = u.lsr & ~LSR_THRE & ~LSR_TEMT
    uart_update_irq(raise, u)
    uart_xmit(raise, dev, u)
  elseif addr == 1 then
    local changed = (u.ier ~ val) & 0x0f
    u.ier = val & 0x0f
    if changed & IER_THRI ~= 0 then
      if u.ier & IER_THRI ~= 0 and u.lsr & LSR_THRE ~= 0 then u.thr_ipending = 1 else u.thr_ipending = 0 end
    end
    if changed ~= 0 then uart_update_irq(raise, u) end
  elseif addr == 2 then
    if (val ~ u.fcr) & FCR_FE ~= 0 then val = val | FCR_XFR | FCR_RFR end
    if val & FCR_RFR ~= 0 then
      u.lsr = u.lsr & ~(LSR_DR | LSR_BI)
      u.timeout_ipending = 0
      u.recv = {}
    end
    if val & FCR_XFR ~= 0 then
      u.lsr = u.lsr | LSR_THRE
      u.thr_ipending = 1
      u.xmit_n = 0
    end
    val = val & 0xc9
    u.fcr = val
    if val & FCR_FE ~= 0 then
      u.iir = u.iir | IIR_FE
      local itl = val & 0xc0
      u.recv_itl = (itl == 0x00 and 1) or (itl == 0x40 and 4) or (itl == 0x80 and 8) or 14
    else
      u.iir = u.iir & ~IIR_FE
    end
    uart_update_irq(raise, u)
  elseif addr == 3 then
    u.lcr = val
  elseif addr == 4 then
    u.mcr = val & 0x1f
  elseif addr == 7 then
    u.scr = val
  end
end

local function uart_read(raise, dev, u, addr)
  if addr == 0 then
    if u.lcr & LCR_DLAB ~= 0 then return u.divider & 0xff end
    local ret
    if u.fcr & FCR_FE ~= 0 then
      ret = 0
      if #u.recv > 0 then ret = table.remove(u.recv, 1) end
      if #u.recv == 0 then u.lsr = u.lsr & ~(LSR_DR | LSR_BI) else rx.timeout_arm(dev, u) end
      u.timeout_ipending = 0
    else
      ret = u.rbr
      u.lsr = u.lsr & ~(LSR_DR | LSR_BI)
    end
    uart_update_irq(raise, u)
    return ret
  elseif addr == 1 then
    if u.lcr & LCR_DLAB ~= 0 then return (u.divider >> 8) & 0xff end
    return u.ier
  elseif addr == 2 then
    local ret = u.iir
    if ret & 0x0f == IIR_THRI then
      u.thr_ipending = 0
      uart_update_irq(raise, u)
    end
    return ret
  elseif addr == 3 then return u.lcr
  elseif addr == 4 then return u.mcr
  elseif addr == 5 then
    local ret = u.lsr
    if u.lsr & (LSR_BI | LSR_OE) ~= 0 then
      u.lsr = u.lsr & ~(LSR_BI | LSR_OE)
      uart_update_irq(raise, u)
    end
    return ret
  elseif addr == 6 then
    if u.mcr & MCR_LOOP ~= 0 then
      return ((u.mcr & 0x0c) << 4) | ((u.mcr & 0x02) << 3) | ((u.mcr & 0x01) << 5)
    end
    local ret = u.msr
    if u.msr & 0x0f ~= 0 then
      u.msr = u.msr & 0xf0
      uart_update_irq(raise, u)
    end
    return ret
  end
  return u.scr
end

-------------------------------------------------------------------------------
-- 8237 DMA controllers (hw/dma/i8257.c): nothing on the Malta uses DMA, so
-- the registers only keep what is written; reads follow QEMU's.

local function dma_new()
  local function ctl() return { regs = {}, flip_flop = 0, status = 0, command = 0, mask = 0, mask_all = 0 } end
  return { ctl = { ctl(), ctl() }, page = {} }
end

local function dma_write(d, port, val)
  local c, dshift, base
  if port < 0x10 then c, dshift, base = d.ctl[1], 0, 0 else c, dshift, base = d.ctl[2], 1, 0xc0 end
  local reg = (port - base) >> dshift
  if reg < 8 then
    local key = reg | (c.flip_flop << 3)
    c.regs[key] = val
    c.flip_flop = c.flip_flop ~ 1
  elseif reg == 8 then c.command = val
  elseif reg == 0x0a then
    local ch = val & 3
    if val & 4 ~= 0 then c.mask = c.mask | (1 << ch) else c.mask = c.mask & ~(1 << ch) end
  elseif reg == 0x0c then c.flip_flop = 0
  elseif reg == 0x0d then
    c.flip_flop, c.mask, c.status, c.command = 0, 0x0f, 0, 0
  elseif reg == 0x0e then c.mask = 0
  elseif reg == 0x0f then c.mask = val & 0x0f
  end
end

local function dma_read(d, port)
  local c, dshift, base
  if port < 0x10 then c, dshift, base = d.ctl[1], 0, 0 else c, dshift, base = d.ctl[2], 1, 0xc0 end
  local reg = (port - base) >> dshift
  if reg < 8 then
    local key = reg | (c.flip_flop << 3)
    c.flip_flop = c.flip_flop ~ 1
    return c.regs[key] or 0
  elseif reg == 8 then
    local v = c.status
    c.status = c.status & 0xf0
    return v
  elseif reg == 0x0f then return c.mask end
  return 0
end

-------------------------------------------------------------------------------
-- The PIIX4's USB controller (hw/usb/hcd-uhci.c), no devices on its two
-- ports: the registers a driver resets and checks. Accessed 16 bits wide.

local UHCI_CMD_RS, UHCI_CMD_HCRESET, UHCI_CMD_GRESET = 0x01, 0x02, 0x04
local UHCI_STS_HCHALTED, UHCI_STS_USBINT = 0x20, 0x01
local UHCI_PORT_READ_ONLY, UHCI_PORT_WRITE_CLEAR, UHCI_PORT_CCS, UHCI_PORT_EN = 0x1bb, 0x0a, 0x01, 0x04

local function uhci_reset(u)
  u.cmd, u.status, u.status2, u.intr, u.fl_base_addr, u.sof_timing, u.frnum = 0, UHCI_STS_HCHALTED, 0, 0, 0, 64, u.frnum or 0
  u.port = { 0x0080, 0x0080 }
end

local function uhci_read16(u, addr)
  if addr == 0 then return u.cmd
  elseif addr == 2 then return u.status
  elseif addr == 4 then return u.intr
  elseif addr == 6 then return u.frnum
  elseif addr == 8 then return u.fl_base_addr & 0xffff
  elseif addr == 10 then return (u.fl_base_addr >> 16) & 0xffff
  elseif addr == 12 then return u.sof_timing
  elseif addr == 0x10 or addr == 0x12 then return u.port[(addr - 0x10) // 2 + 1]
  end
  return 0xff7f
end

local function uhci_write16(u, addr, val)
  if addr == 0 then
    if val & UHCI_CMD_RS ~= 0 and u.cmd & UHCI_CMD_RS == 0 then
      u.status = u.status & ~UHCI_STS_HCHALTED -- (frame processing: no devices, nothing to do)
    elseif val & UHCI_CMD_RS == 0 then
      u.status = u.status | UHCI_STS_HCHALTED
    end
    if val & (UHCI_CMD_GRESET | UHCI_CMD_HCRESET) ~= 0 then
      uhci_reset(u)
      return
    end
    u.cmd = val
  elseif addr == 2 then
    u.status = u.status & ~val
    if val & UHCI_STS_USBINT ~= 0 then u.status2 = 0 end
  elseif addr == 4 then u.intr = val
  elseif addr == 6 then
    if u.status & UHCI_STS_HCHALTED ~= 0 then u.frnum = val & 0x7ff end
  elseif addr == 8 then u.fl_base_addr = (u.fl_base_addr & 0xffff0000) | (val & ~0xfff & 0xffff)
  elseif addr == 10 then u.fl_base_addr = (u.fl_base_addr & 0xffff) | (val << 16)
  elseif addr == 12 then u.sof_timing = val & 0xff
  elseif addr == 0x10 or addr == 0x12 then
    local n = (addr - 0x10) // 2 + 1
    local ctrl = u.port[n] & UHCI_PORT_READ_ONLY
    if ctrl & UHCI_PORT_CCS == 0 then val = val & ~UHCI_PORT_EN end
    ctrl = ctrl | (val & ~UHCI_PORT_READ_ONLY)
    u.port[n] = ctrl & ~(val & UHCI_PORT_WRITE_CLEAR) & 0xffff
  end
end

-------------------------------------------------------------------------------
-- The PIIX4's IDE function (hw/ide/core.c, pci.c, piix.c) with nothing on
-- either channel (QEMU -nodefaults): every register of the legacy ports
-- reads 0 and writes do nothing visible; the bus-master DMA registers
-- (BAR4: the primary channel at +0, the secondary at +8) keep their bits.

local function bmdma_new() return { { cmd = 0, status = 0, addr = 0 }, { cmd = 0, status = 0, addr = 0 } } end

local function bmdma_read(b, off, size)
  local bm = b[(off >> 3) + 1]
  local reg = off & 7
  if reg >= 4 then
    return (bm.addr >> ((reg - 4) * 8)) & ((1 << (size * 8)) - 1)
  end
  if size ~= 1 then return (1 << (size * 8)) - 1 end
  if reg == 0 then return bm.cmd elseif reg == 2 then return bm.status end
  return 0xff
end

local function bmdma_write(b, off, size, val)
  local bm = b[(off >> 3) + 1]
  local reg = off & 7
  if reg >= 4 then
    local shift = (reg - 4) * 8
    local mask = (1 << (size * 8)) - 1
    bm.addr = ((bm.addr & ~(mask << shift)) | (((val & mask) << shift) & ~3)) & MASK32
    return
  end
  if size ~= 1 then return end
  if reg == 0 then
    if (val & 1) ~= (bm.cmd & 1) then
      if val & 1 == 0 then bm.status = bm.status & ~1 elseif bm.status & 1 == 0 then bm.status = bm.status | 1 end
    end
    bm.cmd = val & 0x09
  elseif reg == 2 then
    bm.status = (val & 0x60) | (bm.status & 1) | (bm.status & ~val & 0x06)
  end
end

-------------------------------------------------------------------------------
-- GT-64120 (hw/pci-host/gt64120.c)

local GT_CPU, GT_MULTI, GT_ISD = 0x000, 0x120, 0x068
local GT_PCI0IOLD, GT_PCI0IOHD, GT_PCI0M0LD, GT_PCI0M0HD = 0x048, 0x050, 0x058, 0x060
local GT_PCI0M1LD, GT_PCI0M1HD = 0x080, 0x088
local GT_PCI1IOLD, GT_PCI1IOHD, GT_PCI1M0LD, GT_PCI1M0HD, GT_PCI1M1LD, GT_PCI1M1HD = 0x090, 0x098, 0x0a0, 0x0a8, 0x0b0, 0x0b8
local GT_PCI0IOREMAP, GT_PCI0M0REMAP, GT_PCI0M1REMAP = 0x0f0, 0x0f8, 0x100
local GT_PCI1IOREMAP, GT_PCI1M0REMAP, GT_PCI1M1REMAP = 0x108, 0x110, 0x118
local GT_PCI0SYNC, GT_PCI1SYNC = 0x0c0, 0x0c8
local GT_PCI0_CMD, GT_PCI1_CMD, GT_PCI0_IACK = 0xc00, 0xc80, 0xc34
local GT_CFGADDR, GT_CFGDATA = 0xcf8, 0xcfc
local GT_INTRCAUSE, GT_INTRMASK, GT_PCI0_ICMASK, GT_PCI0_SERR0MASK = 0xc18, 0xc1c, 0xc24, 0xc28

local gt_reset_values = {
  [0x120] = 0x3, [0x008] = 0x0, [0x010] = 0x7, [0x018] = 0x8, [0x020] = 0xf,
  [0x028] = 0xe0, [0x030] = 0x70, [0x038] = 0xf8, [0x040] = 0x7f,
  [0x048] = 0x80, [0x050] = 0xf, [0x058] = 0x90, [0x060] = 0x1f,
  [0x068] = 0xa0, [0x080] = 0x790, [0x088] = 0x1f,
  [0x090] = 0x100, [0x098] = 0xf, [0x0a0] = 0x110, [0x0a8] = 0x1f,
  [0x0b0] = 0x120, [0x0b8] = 0x2f,
  [0x0d0] = 0x0, [0x0d8] = 0x8, [0x0e0] = 0xe0, [0x0e8] = 0xf8,
  [0x0f0] = 0x80, [0x0f8] = 0x90, [0x100] = 0x790, [0x108] = 0x100, [0x110] = 0x110, [0x118] = 0x120,
  [0x070] = 0x0, [0x078] = 0x0, [0x128] = MASK32, [0x130] = MASK32, [0x138] = 0xff,
  [0x400] = 0x0, [0x404] = 0x7, [0x408] = 0x8, [0x40c] = 0xf, [0x410] = 0x10, [0x414] = 0x17,
  [0x418] = 0x18, [0x41c] = 0x1f, [0x420] = 0xc0, [0x424] = 0xc7, [0x428] = 0xc8, [0x42c] = 0xcf,
  [0x430] = 0xd0, [0x434] = 0xdf, [0x438] = 0xf0, [0x43c] = 0xfb, [0x440] = 0xfc, [0x444] = 0xff,
  [0x470] = MASK32, [0x448] = 0x200, [0x474] = 0x0, [0x478] = 0x7, [0x47c] = 0x2,
  [0x44c] = 0x5, [0x450] = 0x5, [0x454] = 0x5, [0x458] = 0x5,
  [0x45c] = 0x386fffff, [0x460] = 0x386fffff, [0x464] = 0x386fffff, [0x468] = 0x386fffff, [0x46c] = 0x146fffff,
  [0x850] = MASK32, [0x854] = 0xffffff, [0x858] = 0xffffff, [0x85c] = 0xffffff, [0x864] = 0x0,
  [0xc04] = 0x70f, [0xc08] = 0xfff000, [0xc0c] = 0xfff000, [0xc10] = 0x1fff000, [0xc14] = 0xfff000,
  [0xc3c] = 0xf, [0xc40] = 0x40, [0xc48] = 0x0, [0xc4c] = 0x1000000, [0xc50] = 0x1c000000,
  [0xc54] = 0x1f000000, [0xc58] = 0x0, [0xc5c] = 0x1000000, [0xc64] = 0x1f000000,
  [0xc84] = 0x70f, [0xc88] = 0xfff000, [0xc8c] = 0xfff000, [0xc90] = 0x1fff000, [0xc94] = 0xfff000,
  [0xcbc] = 0xf, [0xcc0] = 0x40, [0xcc8] = 0x0, [0xccc] = 0x1000000, [0xcd0] = 0x1c000000,
  [0xcd4] = 0x1f000000, [0xcd8] = 0x0, [0xcdc] = 0x1000000, [0xce4] = 0x1f000000,
}

-- What QEMU's boot stub writes to the GT, as the GT sees it.
local gt_stub_writes = {
  { GT_ISD, 0xdf },
  { GT_PCI0IOLD, 0xc0 }, { GT_PCI0IOHD, 0x40 },
  { GT_PCI0M0LD, 0x80 }, { GT_PCI0M0HD, 0x3f },
  { GT_PCI0M1LD, 0xc1 }, { GT_PCI0M1HD, 0x5e },
}

local gt_remap_of = { [GT_PCI0IOLD] = GT_PCI0IOREMAP, [GT_PCI0M0LD] = GT_PCI0M0REMAP, [GT_PCI0M1LD] = GT_PCI0M1REMAP,
                      [GT_PCI1IOLD] = GT_PCI1IOREMAP, [GT_PCI1M0LD] = GT_PCI1M0REMAP, [GT_PCI1M1LD] = GT_PCI1M1REMAP }

-- A register write as gt64120_writel takes it, after the byte swap.
local function gt_store(self, dev, reg, value)
  local r = self.gt
  if reg == GT_CPU then r[reg] = value
  elseif gt_remap_of[reg] then
    r[reg] = value & 0x7fff
    r[gt_remap_of[reg]] = value & 0x7ff
    if dev and (reg == GT_PCI0IOLD or reg == GT_PCI0M0LD or reg == GT_PCI0M1LD) then
      dev:log(string.format("GT: PCI window 0x%03x moved (0x%x): not modelled", reg, value))
    end
  elseif reg == GT_PCI0IOHD or reg == GT_PCI0M0HD or reg == GT_PCI0M1HD or
         reg == GT_PCI1IOHD or reg == GT_PCI1M0HD or reg == GT_PCI1M1HD then
    r[reg] = value & 0x7f
  elseif reg == GT_ISD then
    r[reg] = value & 0x7fff
    if dev then dev:log(string.format("GT: registers moved (ISD 0x%x): not modelled", value)) end
  elseif reg == GT_PCI0IOREMAP or reg == GT_PCI0M0REMAP or reg == GT_PCI0M1REMAP or
         reg == GT_PCI1IOREMAP or reg == GT_PCI1M0REMAP or reg == GT_PCI1M1REMAP then
    r[reg] = value & 0x7ff
  elseif (reg >= 0x400 and reg <= 0x458) or (reg >= 0x470 and reg <= 0x47c) then
    r[reg] = value -- SDRAM and device decode, SDRAM configuration and parameters
  elseif reg == GT_PCI0_CMD or reg == GT_PCI1_CMD then
    r[reg] = value & 0x0401fc0f
  elseif reg == GT_INTRCAUSE then
    local v = r[reg] or 0
    v = ~(~v | ~(value & 0xfffffffe)) & MASK32
    if v & 0xfffffffe ~= 0 then v = v | 1 end
    r[reg] = v
  elseif reg == GT_INTRMASK then r[reg] = value & 0x3c3ffffe
  elseif reg == GT_PCI0_ICMASK then r[reg] = value & 0x03fffffe
  elseif reg == GT_PCI0_SERR0MASK then r[reg] = value & 0x3f
  elseif (reg >= 0xc04 and reg <= 0xc14) or (reg >= 0xc30 and reg <= 0xc64) or
         (reg >= 0xc84 and reg <= 0xc94) or reg == 0xcbc or reg == 0xcc0 or reg == 0xcc8 or reg == 0xccc then
    r[reg] = value -- PCI internal registers QEMU keeps as written
  end
  -- The rest -- read-only, or not implemented -- QEMU drops.
end

local function gt_swapped(self)
  return self.gt[GT_CPU] & 0x1000 == 0
end

-- PCI configuration space: bus 0 as QEMU has it with -nodefaults -- the
-- GT (00.0) and the PIIX4's ISA bridge, IDE, USB and power management
-- (0a.0-3, the ISA bridge's PIRQ routing as the boot stub left it). Read from a running QEMU: each function's 64 words, and the
-- bits a write changes (found by writing ones, then zeros). Status' error
-- bits are write-one-to-clear (QEMU's pci_init_w1cmask).
local pci_dump = {
  [0x00] = {
    cfg = {
      0x462011ab, 0x02800000, 0x06000010, 0x00000000, 0x00000008, 0x01000008, 0x1c000000, 0x1f000000,
      0x14000000, 0x14000001, 0x00000000, 0x11001af4, 0x00000000, 0x00000000, 0x00000000, 0x00000100,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    },
    wmask = {
      0x00000000, 0x00000507, 0x00000000, 0x000000ff, 0xfffff008, 0xfffff008, 0xfffff008, 0xfffff008,
      0xfffff000, 0xfffff001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x000000ff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    },
  },
  [0x50] = {
    cfg = {
      0x71108086, 0x02000000, 0x06010000, 0x00800000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x11001af4, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x0003004d, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x0b0b0a0a, 0x00000000, 0x00000200, 0x00000000, 0x00000080, 0x0c0c0000, 0x00000002, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000008, 0x00000000, 0x0000000f, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    },
    wmask = {
      0x00000000, 0x00000507, 0x00000000, 0x000000ff, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x000000ff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    },
  },
  [0x51] = {
    cfg = {
      0x71118086, 0x02800000, 0x01018000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000001, 0x00000000, 0x00000000, 0x11001af4, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    },
    wmask = {
      0x00000000, 0x00000507, 0x00000000, 0x000000ff, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0xfffffff0, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x000000ff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    },
  },
  [0x52] = {
    cfg = {
      0x71128086, 0x00000000, 0x0c030001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000001, 0x00000000, 0x00000000, 0x11001af4, 0x00000000, 0x00000000, 0x00000000, 0x00000400,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000010, 0x00000000, 0x00010000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    },
    wmask = {
      0x00000000, 0x00000507, 0x00000000, 0x000000ff, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0xffffffe0, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x000000ff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    },
  },
  [0x53] = {
    cfg = {
      0x71138086, 0x02800000, 0x06800003, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x11001af4, 0x00000000, 0x00000000, 0x00000000, 0x00000100,
      0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x02000000, 0x90000000,
      0x60000000, 0x98000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00001101, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00090000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    },
    wmask = {
      0x00000000, 0x00000507, 0x00000000, 0x000000ff, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
      0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x000000ff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
      0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff,
    },
  },
}

local function pci_functions(little)
  local fns = {}
  for devfn, d in pairs(pci_dump) do
    local f = { cfg = {}, wmask = {}, w1c = {} }
    for i = 0, 63 do
      for b = 0, 3 do
        f.cfg[i * 4 + b] = (d.cfg[i + 1] >> (8 * b)) & 0xff
        f.wmask[i * 4 + b] = (d.wmask[i + 1] >> (8 * b)) & 0xff
        f.w1c[i * 4 + b] = 0
      end
    end
    f.w1c[0x07] = 0xf9
    fns[devfn] = f
  end
  if little then
    local isa = fns[0x50].cfg
    isa[0x60], isa[0x61], isa[0x62], isa[0x63] = isa[0x63], isa[0x62], isa[0x61], isa[0x60]
  end
  return fns
end

local function gt_selected(self)
  local a = self.cfgaddr
  if a & 0x80000000 == 0 or (a >> 16) & 0xff ~= 0 then return nil end
  return self.pci[(a >> 8) & 0xff]
end

local function gt_cfg_read(self)
  local f = gt_selected(self)
  if not f then return MASK32 end
  local off = self.cfgaddr & 0xfc
  return f.cfg[off] | (f.cfg[off + 1] << 8) | (f.cfg[off + 2] << 16) | (f.cfg[off + 3] << 24)
end

local function gt_cfg_write(self, value)
  local f = gt_selected(self)
  if not f then return end
  local off = self.cfgaddr & 0xfc
  for i = 0, 3 do
    local b = (value >> (8 * i)) & 0xff
    local wm, w1c = f.wmask[off + i], f.w1c[off + i]
    f.cfg[off + i] = (f.cfg[off + i] & ~wm & ~(b & w1c)) | (b & wm)
  end
end

-- Configuration data: swapped once for the bus on a big-endian CPU and
-- again for any device but the GT, unless PCI0_CMD.MByteSwap.
local function gt_data_swapped(self)
  local n = gt_swapped(self) and 1 or 0
  if self.gt[GT_PCI0_CMD] & 1 == 0 and (self.cfgaddr >> 11) & 0x1fff ~= 0 then n = n + 1 end
  return n == 1
end

local function gt_read(self, dev, reg)
  if reg == GT_CFGADDR then
    return gt_swapped(self) and bswap32(self.cfgaddr) or self.cfgaddr
  elseif reg == GT_CFGDATA then
    local v = gt_cfg_read(self)
    return gt_data_swapped(self) and bswap32(v) or v
  end
  local v
  if reg == GT_PCI0SYNC or reg == GT_PCI1SYNC then v = 0xc000ffee
  elseif reg == GT_PCI0_IACK then v = pic_read_irq(self, dev)
  else v = self.gt[reg] or 0 end
  return gt_swapped(self) and bswap32(v) or v
end

local function gt_write(self, dev, reg, value)
  if reg == GT_CFGADDR then
    self.cfgaddr = gt_swapped(self) and bswap32(value) or value
    return
  elseif reg == GT_CFGDATA then
    gt_cfg_write(self, gt_data_swapped(self) and bswap32(value) or value)
    return
  end
  gt_store(self, dev, reg, gt_swapped(self) and bswap32(value) or value)
end

-------------------------------------------------------------------------------
-- malta_io

local IO_SIZE = 0x10000
local GT_BASE = 0x3e00000 -- 0x1be00000

local malta_io = {}

local function power_on(self, dev)
  self.gt = {}
  for off, v in pairs(gt_reset_values) do self.gt[off] = v end
  self.gt[GT_CPU] = self.little and 0x1000 or 0
  self.gt[GT_PCI0_CMD] = self.little and 1 or 0
  self.gt[GT_PCI1_CMD] = self.little and 1 or 0
  for _, w in ipairs(gt_stub_writes) do gt_store(self, nil, w[1], w[2]) end
  self.cfgaddr = 0
  self.pci = pci_functions(self.little)

  self.pic = { pic_new(true, 0xf8), pic_new(false, 0xde) }
  self.int_out, self.slave_int = false, false
  self.isa_level = {}
  for i = 0, 15 do self.isa_level[i] = false end
  self.dma = dma_new()
  self.uart = { [0x3f8] = uart_new(true, 4), [0x2f8] = uart_new(false, 3) }
  self.uart[0x3f8].t = self.t
  if self.rx_console then dev:schedule(rx.K_POLL, dev:icount() + rx.POLL) end
  self.rcr = 0
  self.uhci = {}
  uhci_reset(self.uhci)
  self.bmdma = bmdma_new()
  pit_reset(self, dev, 0)
  rtc_init(self, dev, self.epoch)
end

function malta_io.create(dev, args)
  local self = {
    little = (args.endian == "little"),
    t = { tick = args.tick_ns or 512, boot = args.boot_ticks or 0 },
    epoch = args.epoch or 0,
    -- COM1 receives what --console-in gives.
    rx_console = (args.rx == "console"),
    -- Log interrupt lines and timer loads on stderr.
    debug = args.debug,
  }
  power_on(self, dev)
  return self
end

function malta_io.reset(self, dev, kind)
  power_on(self, dev)
end

-- A timer that rearms itself for a time already past runs again at once,
-- as QEMU's timer list does: the PIT's transition times round down, and
-- the output it computes there is often still the old one, a nanosecond
-- early.
function malta_io.tick(self, dev, key, now)
  local ns = ns_at(self.t, now)
  if key == K_PIT then
    local c = self.pit[0]
    repeat
      pit_irq_timer_update(self, dev, c, c.next_transition_time)
    until c.next_transition_time == -1 or c.next_transition_time > ns
  elseif key == K_RTC_UPDATE then
    repeat
      rtc_update_timer(self, dev, ns)
    until not self.rtc.update_expire or self.rtc.update_expire > ns
  elseif key == K_RTC_PERIODIC then
    repeat
      rtc_periodic_timer(self, dev)
    until not self.rtc.next_periodic_time or self.rtc.next_periodic_time > ns
  elseif key == rx.K_POLL then
    local u = self.uart[0x3f8]
    while rx.can_receive(u) > 0 and dev:console_pending() do
      local ch = dev:console_read()
      if not ch then break end
      uart_receive1(function(irq, level) isa_irq(self, dev, irq, level) end, u, ch, dev)
    end
    dev:schedule(rx.K_POLL, now + rx.POLL)
  elseif key == rx.K_TIMEOUT then
    local u = self.uart[0x3f8]
    if #u.recv > 0 then
      u.timeout_ipending = 1
      uart_update_irq(function(irq, level) isa_irq(self, dev, irq, level) end, u)
    end
  end
end

local function raiser(self, dev)
  return function(irq, level) isa_irq(self, dev, irq, level) end
end

-- An I/O BAR of one of the PIIX4's functions, if its decoding is on.
local function io_bar(self, devfn, reg)
  local f = self.pci[devfn]
  if f.cfg[0x04] & 1 == 0 then return nil end
  local v = f.cfg[reg] | (f.cfg[reg + 1] << 8) | (f.cfg[reg + 2] << 16) | (f.cfg[reg + 3] << 24)
  return v & 0xfffc
end

local function io_read8(self, dev, port)
  if port == 0x20 or port == 0x21 then return pic_read(self, dev, self.pic[1], port & 1)
  elseif port == 0xa0 or port == 0xa1 then return pic_read(self, dev, self.pic[2], port & 1)
  elseif port == 0x4d0 then return self.pic[1].elcr
  elseif port == 0x4d1 then return self.pic[2].elcr
  elseif port >= 0x40 and port <= 0x43 then return pit_read(self, dev, port - 0x40)
  elseif port == 0x70 or port == 0x71 then return rtc_read(self, dev, port)
  elseif port >= 0x3f8 and port <= 0x3ff then return uart_read(raiser(self, dev), dev, self.uart[0x3f8], port - 0x3f8)
  elseif port >= 0x2f8 and port <= 0x2ff then return uart_read(raiser(self, dev), dev, self.uart[0x2f8], port - 0x2f8)
  elseif port < 0x10 or (port >= 0xc0 and port < 0xe0) then return dma_read(self.dma, port)
  elseif port >= 0x80 and port < 0x90 then return self.dma.page[port] or 0
  elseif port == 0xcf9 then return self.rcr
  elseif (port >= 0x1f0 and port <= 0x1f7) or (port >= 0x170 and port <= 0x177) or port == 0x3f6 or port == 0x376 then
    return 0 -- IDE, both channels empty
  end
  return 0xff
end

local function io_write8(self, dev, port, val)
  if port == 0x20 or port == 0x21 then pic_write(self, dev, self.pic[1], port & 1, val)
  elseif port == 0xa0 or port == 0xa1 then pic_write(self, dev, self.pic[2], port & 1, val)
  elseif port == 0x4d0 then self.pic[1].elcr = val & self.pic[1].elcr_mask
  elseif port == 0x4d1 then self.pic[2].elcr = val & self.pic[2].elcr_mask
  elseif port >= 0x40 and port <= 0x43 then pit_write(self, dev, port - 0x40, val)
  elseif port == 0x70 or port == 0x71 then rtc_write(self, dev, port, val)
  elseif port >= 0x3f8 and port <= 0x3ff then uart_write(raiser(self, dev), dev, self.uart[0x3f8], port - 0x3f8, val)
  elseif port >= 0x2f8 and port <= 0x2ff then uart_write(raiser(self, dev), dev, self.uart[0x2f8], port - 0x2f8, val)
  elseif port < 0x10 or (port >= 0xc0 and port < 0xe0) then dma_write(self.dma, port, val)
  elseif port >= 0x80 and port < 0x90 then self.dma.page[port] = val
  elseif port == 0xcf9 then
    self.rcr = val & 0x02
    if val & 0x04 ~= 0 then dev:log("PIIX reset control: reset asked for (not modelled)") end
  end
end

-- A port access as the device sees it: little-endian, `size` bytes. A
-- device that only takes bytes gets the access a byte at a time, as
-- QEMU's memory core splits it.
local function io_read_le(self, dev, port, size)
  local uhci = io_bar(self, 0x52, 0x20)
  if uhci and port >= uhci and port < uhci + 0x20 then
    local off = port - uhci
    if size == 4 then return uhci_read16(self.uhci, off) | (uhci_read16(self.uhci, off + 2) << 16) end
    local v = uhci_read16(self.uhci, off & ~1)
    if size == 1 then return (v >> ((off & 1) * 8)) & 0xff end
    return v
  end
  local bm = io_bar(self, 0x51, 0x20)
  if bm and port >= bm and port < bm + 0x10 then return bmdma_read(self.bmdma, port - bm, size) end
  if size > 1 and (port == 0x1f0 or port == 0x170) then return 0 end -- IDE data: no drive
  local v = 0
  for i = size - 1, 0, -1 do v = (v << 8) | io_read8(self, dev, port + i) end
  return v
end

local function io_write_le(self, dev, port, size, val)
  local uhci = io_bar(self, 0x52, 0x20)
  if uhci and port >= uhci and port < uhci + 0x20 then
    local off = port - uhci
    if size == 4 then
      uhci_write16(self.uhci, off, val & 0xffff)
      uhci_write16(self.uhci, off + 2, val >> 16)
    elseif size == 2 then
      uhci_write16(self.uhci, off, val)
    else
      dev:log(string.format("UHCI: byte write at +0x%x: not modelled", off))
    end
    return
  end
  local bm = io_bar(self, 0x51, 0x20)
  if bm and port >= bm and port < bm + 0x10 then return bmdma_write(self.bmdma, port - bm, size, val) end
  if size > 1 and (port == 0x1f0 or port == 0x170) then return end
  for i = 0, size - 1 do io_write8(self, dev, port + i, (val >> (8 * i)) & 0xff) end
end

local function swap(v, size)
  if size == 2 then return ((v & 0xff) << 8) | ((v >> 8) & 0xff) end
  if size == 4 then return bswap32(v) end
  return v
end

function malta_io.read(self, dev, offset, size)
  if offset < IO_SIZE then
    local v = io_read_le(self, dev, offset, size)
    if not self.little then v = swap(v, size) end
    return v
  elseif offset >= GT_BASE and offset < GT_BASE + 0x1000 then
    local reg = (offset - GT_BASE) & ~3
    local v = gt_read(self, dev, reg)
    if size == 4 then return v end
    -- A narrow read of the (big-endian) word.
    local shift = (4 - size - ((offset - GT_BASE) & 3)) * 8
    return (v >> shift) & ((1 << (size * 8)) - 1)
  end
  return 0
end

function malta_io.write(self, dev, offset, size, value)
  if offset < IO_SIZE then
    if not self.little then value = swap(value, size) end
    io_write_le(self, dev, offset, size, value)
  elseif offset >= GT_BASE and offset < GT_BASE + 0x1000 then
    if size ~= 4 then
      dev:log(string.format("%d-byte GT write at 0x%x: not modelled", size, offset - GT_BASE))
      return
    end
    gt_write(self, dev, offset - GT_BASE, value)
  end
end

-------------------------------------------------------------------------------
-- malta_fpga (hw/mips/malta.c): the registers, and the CBUS UART at +0x900
-- (a 16550 with its registers 8 bytes apart, no chardev behind it).

local malta_fpga = {}

local function fpga_power_on(self)
  self.leds, self.brk, self.gpout = 0, 0x0a, 0
  self.i2cin, self.i2coe, self.i2cout, self.i2csel = 3, 0, 3, 1
  self.display = "        "
  self.uart = uart_new(false, 0)
end

function malta_fpga.create(dev, args)
  local self = { big = (args.endian ~= "little") }
  fpga_power_on(self)
  return self
end

function malta_fpga.reset(self, dev, kind)
  fpga_power_on(self)
end

local function fpga_raise(dev)
  return function(_, level) dev:irq(0, level) end
end

function malta_fpga.read(self, dev, offset, size)
  if offset >= 0x900 and offset < 0x940 then
    if offset & 7 ~= 0 then return 0 end
    return uart_read(fpga_raise(dev), dev, self.uart, (offset - 0x900) >> 3)
  end
  if offset == 0x200 then return 0
  elseif offset == 0x208 then return self.big and 0x12 or 0x10
  elseif offset == 0x210 then return 0
  elseif offset == 0x408 then return self.leds
  elseif offset == 0x508 then return self.brk
  elseif offset == 0xa00 then return self.gpout
  elseif offset == 0xa08 then return (self.i2csel ~= 0) and self.i2cout or 0
  elseif offset == 0xb00 then return self.i2cin & ~1 -- no SPD EEPROM model: its bit reads 0
  elseif offset == 0xb08 then return self.i2coe
  elseif offset == 0xb10 then return self.i2cout
  elseif offset == 0xb18 then return self.i2csel
  end
  return 0
end

function malta_fpga.write(self, dev, offset, size, value)
  if offset >= 0x900 and offset < 0x940 then
    if offset & 7 == 0 then uart_write(fpga_raise(dev), dev, self.uart, (offset - 0x900) >> 3, value & 0xff) end
    return
  end
  if offset == 0x408 then self.leds = value & 0xff
  elseif offset == 0x500 then
    if value == 0x42 then dev:log("soft reset asked for (not modelled)") end
  elseif offset == 0x508 then self.brk = value & 0xff
  elseif offset == 0xa00 then self.gpout = value & 0xff
  elseif offset == 0xb08 then self.i2coe = value & 3
  elseif offset == 0xb10 then self.i2cout = value
  elseif offset == 0xb18 then self.i2csel = value & 1
  end
end

return { name = "malta", models = { malta_io = malta_io, malta_fpga = malta_fpga } }
