-- rp2040.lua: the RP2040 blocks the pico-sdk's runtime and a FreeRTOS
-- application need (RP2040 datasheet, 2.1.2 for the atomic aliases).
--
-- Every APB/AHB peripheral (not the SIO) is a 4 KiB register block seen
-- four times: +0x0000 normal, +0x1000 XOR, +0x2000 SET, +0x3000 CLEAR on
-- write; map each model 0x4000 long. Models:
--   regs     storage (args.init: offset -> value)
--   resets   RESET/WDSEL/RESET_DONE: a block is done when not held in reset
--   clocks   the ten clock slices: SELECTED one-hot of CTRL.SRC for ref
--            and sys (the glitchless muxes), 1 for the rest; FC0 done at once
--   xosc     STATUS.STABLE once CTRL.ENABLE is 0xfab
--   pll      CS.LOCK at once
--   timer    the 1 MHz microsecond counter (args.insns_per_us), TIMEHR/
--            TIMELR latching, four alarms with INTR/INTE/INTF/INTS, one irq
--            line per alarm
--   uart     a PL011: DR to the console, FR always TX-empty, RX from the
--            console, UARTRIS/MIS/IMSC/ICR and the interrupt
--   sio      (not aliased) CPUID 0, the FIFO empty and ready, 32 spinlocks,
--            the integer divider, GPIO registers as storage
--   rom      loads the file "rom" (the machine file's "files") at args.at
--            when created: the mask ROM, at 0
local function w32(v) return v & 0xffffffff end

-- The atomic aliases: the model's own write(self, dev, off, value) gets
-- the value to store.
local function aliased(m)
  local t = {}
  for k, v in pairs(m) do t[k] = v end
  t.read = function(self, dev, off, size)
    return m.read(self, dev, off & 0xfff, size)
  end
  t.write = function(self, dev, off, size, v)
    local kind, o = off >> 12, off & 0xfff
    if kind == 0 then return m.write(self, dev, o, v) end
    local cur = m.peek and m.peek(self, dev, o) or (self.r[o] or 0)
    if kind == 1 then v = cur ~ v elseif kind == 2 then v = cur | v else v = cur & ~v end
    return m.write(self, dev, o, w32(v))
  end
  return t
end

local function base(init)
  return function(dev, args)
    local self = { r = {} }
    for k, v in pairs(args.init or {}) do self.r[math.tointeger(tonumber(k))] = math.tointeger(tonumber(v)) end
    if init then init(self, dev, args) end
    return self
  end
end

-- storage
local regs = { create = base(), aligned32 = true }
function regs.read(self, dev, o) return self.r[o] or 0 end
function regs.write(self, dev, o, v) self.r[o] = v end

-- RESETS: RESET 0x0 (reset 0x01ffffff), WDSEL 0x4, RESET_DONE 0x8
local resets = { aligned32 = true, create = base(function(self) self.r[0] = 0x01ffffff end) }
function resets.read(self, dev, o)
  if o == 0x8 then return (~(self.r[0] or 0)) & 0x01ffffff end
  return self.r[o] or 0
end
function resets.write(self, dev, o, v) self.r[o] = v end

-- CLOCKS: slice i at 12*i: CTRL, DIV, SELECTED; ref is 4, sys 5
local clocks = { aligned32 = true, create = base(function(self)
  for i = 0, 9 do self.r[12 * i + 4] = 0x100 end
end) }
function clocks.read(self, dev, o)
  if o < 120 and o % 12 == 8 then
    local i = o // 12
    local ctrl = self.r[12 * i] or 0
    if i == 4 then return 1 << (ctrl & 3) end
    if i == 5 then return 1 << (ctrl & 1) end
    return 1
  end
  if o == 0x9c then return 0x10 end            -- FC0_STATUS: DONE
  if o == 0xa0 then return (self.r[0x80] or 0) << 5 end   -- FC0_RESULT: the reference frequency
  return self.r[o] or 0
end
function clocks.write(self, dev, o, v) self.r[o] = v end

-- XOSC: CTRL 0x0, STATUS 0x4 (bit 31 STABLE, bit 12 ENABLED)
local xosc = { aligned32 = true, create = base() }
function xosc.read(self, dev, o)
  if o == 0x4 then
    if ((self.r[0] or 0) >> 12) & 0xfff == 0xfab then return 0x80001000 end
    return 0
  end
  return self.r[o] or 0
end
function xosc.write(self, dev, o, v) self.r[o] = v end

-- PLL: CS 0x0 (bit 31 LOCK), PWR 0x4 (reset 0x2d), FBDIV_INT 0x8, PRIM 0xc
local pll = { aligned32 = true, create = base(function(self) self.r[0] = 1; self.r[4] = 0x2d; self.r[0xc] = 0x77000 end) }
function pll.read(self, dev, o)
  if o == 0 then return (self.r[0] or 0) | 0x80000000 end
  return self.r[o] or 0
end
function pll.write(self, dev, o, v) self.r[o] = v end

-- TIMER
local timer = { aligned32 = true, create = base(function(self, dev, args)
  self.ipu = math.tointeger(args.insns_per_us) or 125
  self.armed = 0; self.intr = 0; self.inte = 0; self.intf = 0; self.hi_latch = 0
  self.alarm = { 0, 0, 0, 0 }
end) }
local function now_us(self, dev) return dev:icount() // self.ipu end
local function timer_irq(self, dev)
  local s = (self.intr | self.intf) & self.inte
  for i = 0, 3 do dev:irq(i, (s >> i) & 1 ~= 0) end
end
local function timer_check(self, dev)
  local lo = now_us(self, dev) & 0xffffffff
  local soonest
  for i = 0, 3 do
    if (self.armed >> i) & 1 ~= 0 then
      local d = (self.alarm[i + 1] - lo) & 0xffffffff
      if d == 0 or d >= 0x80000000 then
        self.armed = self.armed & ~(1 << i); self.intr = self.intr | (1 << i)
      elseif not soonest or d < soonest then soonest = d end
    end
  end
  if soonest then dev:schedule(0, (now_us(self, dev) + soonest) * self.ipu) else dev:cancel(0) end
  timer_irq(self, dev)
end
function timer.peek(self, dev, o)
  if o == 0x34 then return self.inte elseif o == 0x38 then return self.intf end
  return self.r[o] or 0
end
function timer.read(self, dev, o)
  local t = now_us(self, dev)
  if o == 0x0c then self.hi_latch = (t >> 32) & 0xffffffff; return t & 0xffffffff end  -- TIMELR
  if o == 0x08 then return self.hi_latch end                                            -- TIMEHR
  if o == 0x28 then return t & 0xffffffff end                                           -- TIMERAWL
  if o == 0x24 then return (t >> 32) & 0xffffffff end                                   -- TIMERAWH
  if o >= 0x10 and o < 0x20 then return self.alarm[(o - 0x10) // 4 + 1] end
  if o == 0x20 then timer_check(self, dev); return self.armed end
  if o == 0x30 then timer_check(self, dev); return self.intr end
  if o == 0x34 then return self.inte end
  if o == 0x38 then return self.intf end
  if o == 0x3c then timer_check(self, dev); return (self.intr | self.intf) & self.inte end
  return self.r[o] or 0
end
function timer.write(self, dev, o, v)
  if o >= 0x10 and o < 0x20 then
    local i = (o - 0x10) // 4
    self.alarm[i + 1] = v; self.armed = self.armed | (1 << i)
  elseif o == 0x20 then self.armed = self.armed & ~v                 -- ARMED: write 1 to disarm
  elseif o == 0x30 then self.intr = self.intr & ~v                   -- INTR: write 1 to clear
  elseif o == 0x34 then self.inte = v & 0xf
  elseif o == 0x38 then self.intf = v & 0xf
  else self.r[o] = v end
  timer_check(self, dev)
end
function timer.tick(self, dev, key, now) timer_check(self, dev) end

-- UART (PL011)
local uart = { aligned32 = true, create = base(function(self) self.imsc = 0; self.ris = 0; self.rx = nil end) }
local function uart_irq(self, dev) dev:irq(0, (self.ris & self.imsc) ~= 0) end
local function uart_fill(self, dev)
  if not self.rx and dev:console_pending() then self.rx = dev:console_read() end
  if self.rx then self.ris = self.ris | 0x10 else self.ris = self.ris & ~0x50 end
  self.ris = self.ris | 0x20                                -- TX: the FIFO is never full
end
function uart.peek(self, dev, o)
  if o == 0x38 then return self.imsc end
  return self.r[o] or 0
end
function uart.read(self, dev, o)
  uart_fill(self, dev)
  if o == 0x00 then
    local b = self.rx or 0; self.rx = nil; uart_fill(self, dev); uart_irq(self, dev); return b
  end
  if o == 0x18 then return 0x90 | (self.rx and 0 or 0x10) end   -- FR: TXFE, RXFE unless a byte waits
  if o == 0x38 then return self.imsc end
  if o == 0x3c then return self.ris end
  if o == 0x40 then return self.ris & self.imsc end
  if o == 0x30 and self.r[0x30] == nil then return 0x300 end
  if o >= 0xfe0 then
    local id = { [0xfe0] = 0x11, [0xfe4] = 0x10, [0xfe8] = 0x34, [0xfec] = 0x00,
                 [0xff0] = 0x0d, [0xff4] = 0xf0, [0xff8] = 0x05, [0xffc] = 0xb1 }
    return id[o] or 0
  end
  return self.r[o] or 0
end
function uart.write(self, dev, o, v)
  if o == 0x00 then dev:console_write(string.char(v & 0xff))
  elseif o == 0x38 then self.imsc = v & 0x7ff
  elseif o == 0x44 then self.ris = self.ris & ~v
  else self.r[o] = v end
  uart_fill(self, dev); uart_irq(self, dev)
end

-- SIO (no aliases)
local sio = { aligned32 = true, create = base(function(self) self.locks = 0; self.div = { 0, 1, 0, 0, 0 } end) }
function sio.read(self, dev, o)
  if o == 0x000 then return 0 end                             -- CPUID: core 0
  if o == 0x050 then return 0x2 end                           -- FIFO_ST: RDY, nothing valid
  if o == 0x058 then return 0 end                             -- FIFO_RD
  if o >= 0x100 and o < 0x180 then                            -- SPINLOCKn: a read claims
    local b = 1 << ((o - 0x100) // 4)
    if self.locks & b ~= 0 then return 0 end
    self.locks = self.locks | b; return b
  end
  if o == 0x05c then return self.locks end                     -- SPINLOCK_ST
  if o == 0x070 then self.dirty = false; return self.q or 0 end  -- DIV_QUOTIENT
  if o == 0x074 then return self.rem or 0 end                  -- DIV_REMAINDER
  if o == 0x078 then return 1 | (self.dirty and 2 or 0) end    -- DIV_CSR: READY
  if o == 0x060 or o == 0x068 then return self.dvd or 0 end
  if o == 0x064 or o == 0x06c then return self.dvs or 0 end
  return self.r[o] or 0
end
local function sdiv(a, b)
  if a >= 0x80000000 then a = a - 0x100000000 end
  if b >= 0x80000000 then b = b - 0x100000000 end
  if b == 0 then return (a < 0) and 1 or 0xffffffff, w32(a) end
  local q = a // b
  if (a % b ~= 0) and ((a < 0) ~= (b < 0)) then q = q + 1 end   -- truncate toward zero
  return w32(q), w32(a - q * b)
end
local function udiv(a, b)
  if b == 0 then return 0xffffffff, a end
  return a // b, a % b
end
function sio.write(self, dev, o, size, v)
  if o >= 0x100 and o < 0x180 then self.locks = self.locks & ~(1 << ((o - 0x100) // 4)); return end
  if o == 0x060 or o == 0x068 then self.dvd = v; self.signed = (o == 0x068)
  elseif o == 0x064 or o == 0x06c then self.dvs = v; self.signed = (o == 0x06c)
  elseif o == 0x070 then self.q = v; self.dirty = true; return
  elseif o == 0x074 then self.rem = v; self.dirty = true; return
  else self.r[o] = v; return end
  if self.signed then self.q, self.rem = sdiv(self.dvd or 0, self.dvs or 0)
  else self.q, self.rem = udiv(self.dvd or 0, self.dvs or 0) end
  self.dirty = true
end

-- the mask ROM loader
local rom = { create = function(dev, args)
  local s = dev:file_read("rom")
  assert(s and dev:mem_write(math.tointeger(tonumber(args.at or 0)), s), "rom: cannot load the file \"rom\"")
  return {}
end }
function rom.read() return 0 end
function rom.write() end

return { name = "rp2040", models = {
  regs = aliased(regs), resets = aliased(resets), clocks = aliased(clocks), xosc = aliased(xosc),
  pll = aliased(pll), timer = aliased(timer), uart = aliased(uart), sio = sio, rom = rom } }
