-- mc146818.lua -- the PC's CMOS RTC as QEMU 11's hw/rtc/mc146818rtc.c is
-- one: the clock (BCD or binary, 12 or 24 hours), registers A-D with UIP,
-- the update-ended and alarm interrupts, the periodic interrupt, and the
-- CMOS bytes around them, on ports `io` (index) and `io` + 1 (data).
--
-- The time is `epoch` (QEMU's -rtc base=..., in seconds) plus the virtual
-- time under -rtc clock=vm: the machine clock counts instructions, `tick_ns`
-- ns each, after `boot_ticks`, and an access sees the time of the
-- instruction making it. `base_year` is QEMU's property (microvm's 2000,
-- which QEMU turns into 0: the century byte is real). `cmos` presets CMOS
-- bytes, as the board does (microvm_set_rtc's memory sizes): an object of
-- "index": value. The interrupt is line 0 (ISA IRQ 8).
--
-- Machine file:
--   { "name": "rtc", "plugin": "mc146818.lua", "model": "mc146818",
--     "io": "0x70", "size": "2", "irq": 8,
--     "args": { "epoch": 1790812800, "tick_ns": 8, "base_year": 2000,
--               "cmos": { "21": 128, "22": 2 } } }

local NS = 1000000000
local K_UPDATE, K_PERIODIC = 0, 1
local RTC_CLOCK_RATE = 32768
local UIP_HOLD = 8 * NS // 32768

local SEC, SEC_ALARM, MIN, MIN_ALARM, HOUR, HOUR_ALARM = 0, 1, 2, 3, 4, 5
local WDAY, MDAY, MONTH, YEAR = 6, 7, 8, 9
local REG_A, REG_B, REG_C, REG_D = 10, 11, 12, 13
local CENTURY, PS2_CENTURY = 0x32, 0x37

local A_UIP = 0x80
local B_SET, B_PIE, B_AIE, B_UIE, B_SQWE, B_DM, B_24H = 0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02
local C_IRQF, C_PF, C_AF, C_UF, C_MASK = 0x80, 0x40, 0x20, 0x10, 0x70

local rtc = {}

-- Virtual time (ns) of the access being made.
local function now(s, dev) return (dev:icount() + 1 + s.boot) * s.tick end
local function clock_for(s, ns)
  local c = (ns + s.tick - 1) // s.tick - s.boot
  if c < 0 then c = 0 end
  return c
end

-- Days since 1970-01-01 of a civil date, and back (Howard Hinnant's).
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
  local days = t // 86400
  local rem = t - days * 86400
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
  return {
    sec = rem % 60, min = (rem // 60) % 60, hour = rem // 3600,
    mday = d, mon = m - 1, year = y - 1900, wday = (days + 4) % 7,
  }
end

local function to_bcd(s, a)
  if s.cmos[REG_B] & B_DM ~= 0 then return a end
  return ((a // 10) << 4) | (a % 10)
end

local function from_bcd(s, a)
  if a & 0xc0 == 0xc0 then return -1 end
  if s.cmos[REG_B] & B_DM ~= 0 then return a end
  return ((a >> 4) * 10) + (a & 0x0f)
end

local function running(s)
  return s.cmos[REG_B] & B_SET == 0 and s.cmos[REG_A] & 0x70 <= 0x20
end

local function ns_since_update(s, t) return t - s.last_update + s.offset end

local function set_cmos(s, tm)
  local c = s.cmos
  c[SEC] = to_bcd(s, tm.sec)
  c[MIN] = to_bcd(s, tm.min)
  if c[REG_B] & B_24H ~= 0 then
    c[HOUR] = to_bcd(s, tm.hour)
  else
    local h = tm.hour % 12
    if h == 0 then h = 12 end
    c[HOUR] = to_bcd(s, h)
    if tm.hour >= 12 then c[HOUR] = c[HOUR] | 0x80 end
  end
  c[WDAY] = to_bcd(s, tm.wday + 1)
  c[MDAY] = to_bcd(s, tm.mday)
  c[MONTH] = to_bcd(s, tm.mon + 1)
  local year = tm.year + 1900 - s.base_year
  c[YEAR] = to_bcd(s, year % 100)
  c[CENTURY] = to_bcd(s, year // 100)
end

-- rtc_get_time then mktimegm, as rtc_set_time does.
local function set_time(s, t)
  local c = s.cmos
  local sec, min = from_bcd(s, c[SEC]), from_bcd(s, c[MIN])
  local hour = from_bcd(s, c[HOUR] & 0x7f)
  if c[REG_B] & B_24H == 0 then
    hour = hour % 12
    if c[HOUR] & 0x80 ~= 0 then hour = hour + 12 end
  end
  local mday, mon = from_bcd(s, c[MDAY]), from_bcd(s, c[MONTH]) - 1
  local year = from_bcd(s, c[YEAR]) + s.base_year + from_bcd(s, c[CENTURY]) * 100
  -- mktimegm (QEMU's: months normalised into the year).
  local m = mon + 1
  local y = year
  if m < 1 or m > 12 then
    y = y + (m - 1) // 12
    m = (m - 1) % 12 + 1
  end
  s.base_rtc = days_from_civil(y, m, 1) * 86400 + (mday - 1) * 86400 + hour * 3600 + min * 60 + sec
  s.last_update = t
end

local function update_time(s, t)
  local guest = s.base_rtc + ns_since_update(s, t) // NS
  if s.cmos[REG_B] & B_SET == 0 then set_cmos(s, gmtime(guest)) end
end

local function convert_hour(s, hour)
  if s.cmos[REG_B] & B_24H == 0 then
    hour = hour % 12
    if s.cmos[HOUR] & 0x80 ~= 0 then hour = hour + 12 end
  end
  return hour
end

local function next_alarm(s, t)
  update_time(s, t)
  local c = s.cmos
  local asec, amin, ahour = from_bcd(s, c[SEC_ALARM]), from_bcd(s, c[MIN_ALARM]), from_bcd(s, c[HOUR_ALARM])
  if ahour ~= -1 then ahour = convert_hour(s, ahour) end
  local csec, cmin = from_bcd(s, c[SEC]), from_bcd(s, c[MIN])
  local chour = convert_hour(s, from_bcd(s, c[HOUR]))
  if ahour == -1 then
    ahour = chour
    if amin == -1 then
      amin = cmin
      if asec == -1 then asec = csec + 1 elseif csec > asec then amin = amin + 1 end
    elseif cmin == amin then
      if asec == -1 then asec = csec + 1 elseif csec > asec then ahour = ahour + 1 end
      if asec == 60 then asec = 0; ahour = ahour + 1 end
    elseif cmin > amin then
      ahour = ahour + 1
    end
  elseif chour == ahour then
    if amin == -1 then
      amin = cmin
      if asec == -1 then asec = csec + 1 elseif csec > asec then amin = amin + 1 end
      if asec == 60 then asec = 0; amin = amin + 1 end
      amin = amin % 60
    elseif cmin == amin then
      if asec == -1 then asec = csec + 1 end
      asec = asec % 60
    end
  end
  if amin == -1 then amin = 0 end
  if asec == -1 then asec = 0 end
  if asec == 60 then asec = 0; amin = amin + 1 end
  if amin == 60 then amin = 0; ahour = ahour + 1 end
  ahour = ahour % 24
  local sec = ((ahour - chour) * 60 + amin - cmin) * 60 + asec - csec
  if sec <= 0 then sec = sec + 86400 end
  return sec
end

local function arm_update(s, dev, at)
  if at == s.update_at then return end
  s.update_at = at
  dev:schedule(K_UPDATE, at and clock_for(s, at) or 0)
end

local function check_update_timer(s, dev, t)
  local c = s.cmos
  if c[REG_A] & 0x60 == 0x60 then
    arm_update(s, dev, nil)
    return
  end
  local guest_nsec = ns_since_update(s, t) % NS
  local next_update = t + NS - guest_nsec
  s.next_alarm_time = next_update + (next_alarm(s, t) - 1) * NS
  if c[REG_A] & A_UIP == 0 and c[REG_C] & C_UF ~= 0 then
    if c[REG_B] & B_SET ~= 0 or c[REG_C] & C_AF ~= 0 then
      arm_update(s, dev, nil)
      return
    end
    next_update = s.next_alarm_time
  end
  arm_update(s, dev, next_update)
end

local function update_in_progress(s, t)
  if not running(s) then return false end
  if s.update_at and t >= s.update_at - UIP_HOLD then
    s.cmos[REG_A] = s.cmos[REG_A] | A_UIP
    return true
  end
  return ns_since_update(s, t) % NS >= NS - UIP_HOLD
end

-- The periodic interrupt.
local function periodic_ticks(s)
  if s.cmos[REG_B] & B_PIE == 0 then return 0 end
  local code = s.cmos[REG_A] & 0x0f
  if code == 0 then return 0 end
  if code <= 2 then code = code + 7 end
  return 1 << (code - 1)
end

local function periodic_update(s, dev, t, old_period, change)
  local period = periodic_ticks(s)
  s.period = period
  if period == 0 then
    s.periodic_at = nil
    dev:schedule(K_PERIODIC, 0)
    return
  end
  local cur = t * RTC_CLOCK_RATE // NS
  local lost = 0
  if old_period ~= 0 and change and s.periodic_at then
    local nxt = s.periodic_at * RTC_CLOCK_RATE // NS
    lost = cur - (nxt - old_period)
  end
  if lost > period then lost = period end
  local next_clock = cur + period - lost
  s.periodic_at = next_clock * NS // RTC_CLOCK_RATE + 1
  dev:schedule(K_PERIODIC, clock_for(s, s.periodic_at))
end

local function raise(s, dev) dev:irq(0, true) end
local function lower(s, dev) dev:irq(0, false) end

function rtc.create(dev, args)
  local s = {
    epoch = math.tointeger(args.epoch) or 0,
    tick = math.tointeger(args.tick_ns) or 1,
    boot = math.tointeger(args.boot_ticks) or 0,
    base_year = math.tointeger(args.base_year) or 1980,
    preset = {},
  }
  if s.base_year == 2000 then s.base_year = 0 end
  if type(args.cmos) == "table" then
    for k, v in pairs(args.cmos) do s.preset[math.tointeger(tonumber(k))] = math.tointeger(v) end
  end
  return s
end

-- realize at virtual time 0 (the board's CMOS bytes after), then reset.
function rtc.reset(self, dev, kind)
  if kind == "cold" or not self.cmos then
    self.cmos = {}
    for i = 0, 127 do self.cmos[i] = 0 end
    self.cmos[REG_A], self.cmos[REG_B], self.cmos[REG_C], self.cmos[REG_D] = 0x26, 0x02, 0x00, 0x80
    self.base_rtc, self.last_update, self.offset = self.epoch, 0, 0
    set_cmos(self, gmtime(self.epoch))
    for k, v in pairs(self.preset) do self.cmos[k] = v end
    self.index, self.period, self.periodic_at, self.update_at = 0, 0, nil, nil
    self.next_alarm_time = 0
    check_update_timer(self, dev, 0)
  end
  local c = self.cmos
  if c[0x0f] ~= 0xfe then c[0x0f] = 0 end
  c[REG_B] = c[REG_B] & ~(B_PIE | B_AIE | B_SQWE)
  c[REG_C] = c[REG_C] & ~(C_UF | C_IRQF | C_PF | C_AF)
  check_update_timer(self, dev, 0)
  lower(self, dev)
end

function rtc.tick(self, dev, key, at)
  local c = self.cmos
  if key == K_UPDATE then
    local t = self.update_at
    self.update_at = nil
    update_time(self, t)
    c[REG_A] = c[REG_A] & ~A_UIP
    local irqs = C_UF
    if t >= self.next_alarm_time then irqs = irqs | C_AF end
    local new = irqs & ~c[REG_C]
    c[REG_C] = c[REG_C] | irqs
    if new & c[REG_B] ~= 0 then
      c[REG_C] = c[REG_C] | C_IRQF
      raise(self, dev)
    end
    check_update_timer(self, dev, t)
  elseif key == K_PERIODIC then
    local t = self.periodic_at
    periodic_update(self, dev, t, self.period, false)
    c[REG_C] = c[REG_C] | C_PF
    if c[REG_B] & B_PIE ~= 0 then
      c[REG_C] = c[REG_C] | C_IRQF
      raise(self, dev)
    end
  end
end

function rtc.read(self, dev, offset, size)
  if offset & 1 == 0 then return 0xff end
  local c, i = self.cmos, self.index
  local t = now(self, dev)
  if i == PS2_CENTURY then
    self.index = CENTURY
    i = CENTURY
  end
  if i == CENTURY or i == SEC or i == MIN or i == HOUR or i == WDAY or i == MDAY or i == MONTH or i == YEAR then
    if running(self) then update_time(self, t) end
    return c[i]
  elseif i == REG_A then
    local r = c[i]
    if update_in_progress(self, t) then r = r | A_UIP end
    return r
  elseif i == REG_C then
    local r = c[i]
    lower(self, dev)
    c[REG_C] = 0
    if r & (C_UF | C_AF) ~= 0 then check_update_timer(self, dev, t) end
    return r
  end
  return c[i]
end

function rtc.write(self, dev, offset, size, v)
  v = v & 0xff
  if offset & 1 == 0 then
    self.index = v & 0x7f
    return
  end
  local c, i = self.cmos, self.index
  local t = now(self, dev)
  if i == SEC_ALARM or i == MIN_ALARM or i == HOUR_ALARM then
    c[i] = v
    check_update_timer(self, dev, t)
  elseif i == PS2_CENTURY or i == CENTURY or i == SEC or i == MIN or i == HOUR or i == WDAY or i == MDAY or i == MONTH or i == YEAR then
    if i == PS2_CENTURY then
      self.index = CENTURY
      i = CENTURY
    end
    c[i] = v
    if running(self) then
      set_time(self, t)
      check_update_timer(self, dev, t)
    end
  elseif i == REG_A then
    local update_periodic = (c[REG_A] ~ v) & 0x0f ~= 0
    local old_period = periodic_ticks(self)
    if v & 0x60 == 0x60 then
      if running(self) then update_time(self, t) end
      c[REG_A] = c[REG_A] & ~A_UIP
    elseif c[REG_A] & 0x60 == 0x60 and v & 0x70 <= 0x20 then
      if c[REG_B] & B_SET == 0 then
        self.offset = 500000000
        set_time(self, t)
      end
      c[REG_A] = c[REG_A] & ~A_UIP
    end
    c[REG_A] = (v & ~A_UIP) | (c[REG_A] & A_UIP)
    if update_periodic then periodic_update(self, dev, t, old_period, true) end
    check_update_timer(self, dev, t)
  elseif i == REG_B then
    local update_periodic = (c[REG_B] ~ v) & B_PIE ~= 0
    local old_period = periodic_ticks(self)
    if v & B_SET ~= 0 then
      if running(self) then update_time(self, t) end
      c[REG_A] = c[REG_A] & ~A_UIP
      v = v & ~B_UIE
    elseif c[REG_B] & B_SET ~= 0 and c[REG_A] & 0x70 <= 0x20 then
      self.offset = ns_since_update(self, t) % NS
      set_time(self, t)
    end
    if v & c[REG_C] & C_MASK ~= 0 then
      c[REG_C] = c[REG_C] | C_IRQF
      raise(self, dev)
    else
      c[REG_C] = c[REG_C] & ~C_IRQF
      lower(self, dev)
    end
    c[REG_B] = v
    if update_periodic then periodic_update(self, dev, t, old_period, true) end
    check_update_timer(self, dev, t)
  elseif i == REG_C or i == REG_D then
    -- read-only
  else
    c[i] = v
  end
end

return { name = "mc146818", models = { mc146818 = rtc } }
