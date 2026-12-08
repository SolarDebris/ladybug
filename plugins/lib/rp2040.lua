-- rp2040.lua: the model library's Raspberry Pi RP2040 blocks (PLAN.md M31
-- RE-3; plugins/lib/manifest.json says which part each matches), what the
-- pico-sdk's runtime and an RTOS on it touch (RP2040 datasheet).
--
-- Every APB/AHB peripheral but the SIO is one 4 KiB register block seen
-- four times (2.1.2): +0x0000 normal, +0x1000 XOR, +0x2000 SET, +0x3000
-- CLEAR on write, the SDK's hw_set_bits/hw_clear_bits/hw_xor_bits. Map
-- each 0x4000 long. Models:
--   regs     storage; args.init (offset -> value) the reset values,
--            args.hold (offset -> bits) bits that always read as set
--   resets   RESET (reset 0x01ffffff), WDSEL, RESET_DONE: a block is done
--            when it is not held in reset
--   clocks   the ten clock slices (CTRL, DIV, SELECTED): SELECTED one-hot
--            of CTRL.SRC for clk_ref and clk_sys, the glitchless muxes the
--            SDK waits on (`while (selected != 1)`), 1 for the rest; the
--            frequency counter FC0 done at once
--   xosc     STATUS.STABLE and ENABLED once CTRL.ENABLE is 0xfab
--   pll      CS.LOCK at once; PWR and PRIM at their reset values
--   timer    the microsecond counter (args.insns_per_us, default 125: a
--            125 MHz clk_sys), TIMELR/TIMEHR latching, TIMERAWL/H, four
--            alarms with ARMED, INTR/INTE/INTF/INTS; irq line n is alarm n
--   uart     a PL011: DR to the console, RX from the console, FR, the
--            interrupt status/mask/clear and the PrimeCell IDs
--   sio      (no aliases: map it 0x1000 long) CPUID 0, the inter-core FIFO
--            empty and ready, the 32 spinlocks (a read claims), the integer
--            divider (signed and unsigned, quotient and remainder ready at
--            once, CSR DIRTY until the quotient is read), the rest storage
-- The mask ROM is memory, not a model: a "rom" region at 0 with
-- "file": the B2 boot ROM (docs/machine-file.md).
local function w32(v) return v & 0xffffffff end
local function num(v) return math.tointeger(tonumber(v)) end

-- The atomic aliases around a model whose own read(self, dev, off) and
-- write(self, dev, off, value) see the block's offsets; peek(self, dev,
-- off) is what an alias read-modify-write starts from (storage by default).
local function aliased(m)
  local t = { aligned32 = true, create = m.create, reset = m.reset, tick = m.tick }
  t.read = function(self, dev, off, size) return m.read(self, dev, off & 0xfff) end
  t.write = function(self, dev, off, size, v)
    local kind, o = (off >> 12) & 3, off & 0xfff
    if kind ~= 0 then
      local cur = m.peek and m.peek(self, dev, o) or (self.r[o] or 0)
      if kind == 1 then v = cur ~ v elseif kind == 2 then v = cur | v else v = cur & ~v end
    end
    return m.write(self, dev, o, w32(v))
  end
  return t
end

local function base(init)
  return function(dev, args)
    local self = { r = {}, hold = {} }
    for k, v in pairs(args.init or {}) do self.r[num(k)] = num(v) end
    for k, v in pairs(args.hold or {}) do self.hold[num(k)] = num(v) end
    if init then init(self, dev, args) end
    return self
  end
end

local regs = { create = base() }
function regs.read(self, dev, o) return (self.r[o] or 0) | (self.hold[o] or 0) end
function regs.write(self, dev, o, v) self.r[o] = v end

local resets = { create = base(function(self) self.r[0] = 0x01ffffff end) }
function resets.read(self, dev, o)
  if o == 0x8 then return (~(self.r[0] or 0)) & 0x01ffffff end
  return self.r[o] or 0
end
function resets.write(self, dev, o, v) self.r[o] = v end

local clocks = { create = base(function(self) for i = 0, 9 do self.r[12 * i + 4] = 0x100 end end) }
function clocks.read(self, dev, o)
  if o < 120 and o % 12 == 8 then
    local i = o // 12
    local ctrl = self.r[12 * i] or 0
    if i == 4 then return 1 << (ctrl & 3) end      -- clk_ref
    if i == 5 then return 1 << (ctrl & 1) end      -- clk_sys
    return 1
  end
  if o == 0x9c then return 0x10 end                -- FC0_STATUS: DONE
  if o == 0xa0 then return (self.r[0x80] or 0) << 5 end   -- FC0_RESULT: the reference it was given, in kHz
  return self.r[o] or 0
end
function clocks.write(self, dev, o, v) self.r[o] = v end

local xosc = { create = base(function(self) self.r[0] = 0xaa0 end) }
function xosc.read(self, dev, o)
  if o == 0x4 then return (((self.r[0] or 0) >> 12) & 0xfff) == 0xfab and 0x80001000 or 0 end
  return self.r[o] or 0
end
function xosc.write(self, dev, o, v) self.r[o] = v end

local pll = { create = base(function(self) self.r[0] = 1; self.r[4] = 0x2d; self.r[0xc] = 0x77000 end) }
function pll.read(self, dev, o)
  if o == 0 then return (self.r[0] or 0) | 0x80000000 end
  return self.r[o] or 0
end
function pll.write(self, dev, o, v) self.r[o] = v end

-- TIMER
local timer = { create = base(function(self, dev, args)
  self.ipu = num(args.insns_per_us) or 125
  if self.ipu < 1 then self.ipu = 1 end
  self.armed, self.intr, self.inte, self.intf, self.hi = 0, 0, 0, 0, 0
  self.alarm = { 0, 0, 0, 0 }
end) }
local function now_us(self, dev) return dev:icount() // self.ipu end
local function timer_check(self, dev)
  local t = now_us(self, dev)
  local lo = t & 0xffffffff
  local soonest
  for i = 0, 3 do
    if (self.armed >> i) & 1 ~= 0 then
      local d = (self.alarm[i + 1] - lo) & 0xffffffff
      if d == 0 or d >= 0x80000000 then
        self.armed = self.armed & ~(1 << i); self.intr = self.intr | (1 << i)
      elseif not soonest or d < soonest then soonest = d end
    end
  end
  if soonest then dev:schedule(0, (t + soonest) * self.ipu) else dev:cancel(0) end
  local s = (self.intr | self.intf) & self.inte
  for i = 0, 3 do dev:irq(i, (s >> i) & 1 ~= 0) end
end
function timer.peek(self, dev, o)
  if o == 0x34 then return self.inte elseif o == 0x38 then return self.intf end
  return self.r[o] or 0
end
function timer.read(self, dev, o)
  local t = now_us(self, dev)
  if o == 0x0c then self.hi = (t >> 32) & 0xffffffff; return t & 0xffffffff end   -- TIMELR latches TIMEHR
  if o == 0x08 then return self.hi end
  if o == 0x28 then return t & 0xffffffff end                                      -- TIMERAWL
  if o == 0x24 then return (t >> 32) & 0xffffffff end                              -- TIMERAWH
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
  elseif o == 0x20 then self.armed = self.armed & ~v       -- ARMED: a 1 disarms
  elseif o == 0x30 then self.intr = self.intr & ~v         -- INTR: a 1 clears
  elseif o == 0x34 then self.inte = v & 0xf
  elseif o == 0x38 then self.intf = v & 0xf
  else self.r[o] = v end
  timer_check(self, dev)
end
function timer.tick(self, dev, key, now) timer_check(self, dev) end

-- UART (PL011)
local IDS = { [0xfe0] = 0x11, [0xfe4] = 0x10, [0xfe8] = 0x34, [0xfec] = 0x00,
              [0xff0] = 0x0d, [0xff4] = 0xf0, [0xff8] = 0x05, [0xffc] = 0xb1 }
local uart = { create = base(function(self) self.imsc, self.ris = 0, 0 end) }
local function uart_sync(self, dev)
  if not self.rx and dev:console_pending() then self.rx = dev:console_read() end
  if self.rx then self.ris = self.ris | 0x10 else self.ris = self.ris & ~0x50 end
  self.ris = self.ris | 0x20                       -- TX: the FIFO is never full
  dev:irq(0, (self.ris & self.imsc) ~= 0)
end
function uart.peek(self, dev, o)
  if o == 0x38 then return self.imsc end
  return self.r[o] or 0
end
function uart.read(self, dev, o)
  uart_sync(self, dev)
  if o == 0x00 then
    local b = self.rx or 0
    self.rx = nil; uart_sync(self, dev); return b
  end
  if o == 0x18 then return 0x90 | (self.rx and 0 or 0x10) end   -- FR: TXFE, RXFE unless a byte waits
  if o == 0x38 then return self.imsc end
  if o == 0x3c then return self.ris end
  if o == 0x40 then return self.ris & self.imsc end
  if o == 0x30 and self.r[0x30] == nil then return 0x300 end     -- CR: TXE, RXE at reset
  if IDS[o] then return IDS[o] end
  return self.r[o] or 0
end
function uart.write(self, dev, o, v)
  if o == 0x00 then dev:console_write(string.char(v & 0xff))
  elseif o == 0x38 then self.imsc = v & 0x7ff
  elseif o == 0x44 then self.ris = self.ris & ~v
  else self.r[o] = v end
  uart_sync(self, dev)
end

-- SIO
local sio = { aligned32 = true, create = function(dev, args) return { r = {}, locks = 0 } end }
local function sdiv(a, b)
  if a >= 0x80000000 then a = a - 0x100000000 end
  if b >= 0x80000000 then b = b - 0x100000000 end
  if b == 0 then return (a < 0) and 1 or 0xffffffff, w32(a) end
  local q = a // b
  if a % b ~= 0 and (a < 0) ~= (b < 0) then q = q + 1 end       -- toward zero
  return w32(q), w32(a - q * b)
end
function sio.read(self, dev, o, size)
  if o == 0x000 then return 0 end                               -- CPUID: core 0
  if o == 0x050 then return 0x2 end                             -- FIFO_ST: RDY, nothing valid
  if o == 0x05c then return self.locks end                      -- SPINLOCK_ST
  if o >= 0x100 and o < 0x180 then                              -- SPINLOCKn: a read claims
    local b = 1 << ((o - 0x100) // 4)
    if self.locks & b ~= 0 then return 0 end
    self.locks = self.locks | b
    return b
  end
  if o == 0x060 or o == 0x068 then return self.dvd or 0 end
  if o == 0x064 or o == 0x06c then return self.dvs or 0 end
  if o == 0x070 then self.dirty = false; return self.q or 0 end -- DIV_QUOTIENT
  if o == 0x074 then return self.rem or 0 end                   -- DIV_REMAINDER
  if o == 0x078 then return 1 | (self.dirty and 2 or 0) end     -- DIV_CSR: READY, DIRTY
  return self.r[o] or 0
end
function sio.write(self, dev, o, size, v)
  if o >= 0x100 and o < 0x180 then self.locks = self.locks & ~(1 << ((o - 0x100) // 4)); return end
  if o == 0x070 then self.q = v; self.dirty = true; return end  -- a context restore
  if o == 0x074 then self.rem = v; self.dirty = true; return end
  if o == 0x060 or o == 0x068 then self.dvd = v; self.signed = (o == 0x068)
  elseif o == 0x064 or o == 0x06c then self.dvs = v; self.signed = (o == 0x06c)
  else self.r[o] = v; return end
  local a, b = self.dvd or 0, self.dvs or 0
  if self.signed then self.q, self.rem = sdiv(a, b)
  elseif b == 0 then self.q, self.rem = 0xffffffff, a
  else self.q, self.rem = a // b, a % b end
  self.dirty = true
end

return { name = "lib-rp2040", models = {
  regs = aliased(regs), resets = aliased(resets), clocks = aliased(clocks), xosc = aliased(xosc),
  pll = aliased(pll), timer = aliased(timer), uart = aliased(uart), sio = sio } }
