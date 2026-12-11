-- nrf.lua: the model library's Nordic nRF51/nRF52 blocks (PLAN.md M28
-- RH-1; plugins/lib/manifest.json says which part each matches). The
-- models of tests/firmware/plugins/nrf.lua, with the UART receiving from
-- the console by default (args.rx = "console" | "fuzz" | "none").
--
-- Nordic nRF51/nRF52 peripherals, a Lua port of nrf.c. Every nRF
-- peripheral shares one register convention: TASKS 0x000-0x0fc (write 1 to
-- trigger), EVENTS 0x100-0x1fc (set by hw, cleared by writing 0), SHORTS 0x200,
-- INTEN/INTENSET/INTENCLR 0x300/304/308, else a plain register file.
-- Models: clock, uart (nRF51 UART + nRF52 UARTE by ENABLE), rng, rtc, timer,
-- twi, instant, nvmc (ABI-style flash controller via rom_write), and (M29
-- CV-2, at the end) twim and spim with busdev.lua's devices, gpio. irq line 0.
local NREGS = 0x400   -- words
-- TIMER BITMODE -> counter mask. One table for the module: a table
-- constructor in a function that runs on every access is an allocation
-- (and later a collection) on every access.
local MASKS = {[0]=0xffff,0xff,0xffffff,0xffffffff}

local function newdev(kind, args)
  local self = { kind = kind, regs = {}, inten = 0, rng = 0x2545f491,
                 running = false, last = 0, base_ic = 0, prev = 0,
                 rx = args.rx or (kind == "uart" and "console" or "none"),
                 ipt = math.tointeger(args.insns_per_tick) or 488,
                 rx_gap = math.tointeger(args.rx_gap) or 2000,
                 page_size = math.tointeger(args.page_size) or 1024,
                 flash_size = math.tointeger(args.flash_size) or (256*1024),
                 rx_started = false, rx_taken = false, rx_next = 0,
                 twi_tab = args.regs or {{0x1d,0x0d,0x5a},{0x0e,0x07,0xc4}} }
  for i = 0, NREGS - 1 do self.regs[i] = 0 end
  if self.ipt == 0 then self.ipt = 1 end
  return self
end
local function R(self, off) return self.regs[off // 4] or 0 end
local SHADOW = { timer = true }        -- models whose EVENTS/CC are shadowed
local function shadowed(self, off)
  return SHADOW[self.kind] and ((off >= 0x140 and off < 0x150) or (off >= 0x540 and off < 0x550))
end
local function setR(self, off, v, dev)
  self.regs[off // 4] = v & 0xffffffff
  if dev and shadowed(self, off) then dev:shadow(off, v & 0xffffffff) end
end

-- The interrupt line: any EVENTS register set whose INTEN bit is set. Runs
-- after every write and tick, so it looks only at enabled events and stops
-- at the first one pending.
local function irq(self, dev)
  local pend = false
  local regs, inten = self.regs, self.inten
  for i = 0, 31 do
    if (inten >> i & 1) ~= 0 and regs[64 + i] ~= 0 then pend = true; break end  -- 64 = 0x100 // 4
  end
  dev:irq(0, pend)
end
-- The PPI (PLAN.md M31 RE-3): an event of one of this script's instances
-- triggers the tasks the enabled channels connect it to. DEVS finds an
-- instance by its base address; PPIS holds the ppi instances. Both are
-- wiring, set at create: the channels themselves are in the ppi's self.
local DEVS = {}
local PPIS = {}
local ppi_event
local function fire(self, ev, dev)
  setR(self, ev, 1, dev)
  -- TWI SHORTS BB_STOP (bit 1): a byte-boundary event also stops the bus.
  if self.kind == "twi" and (R(self, 0x200) & 2) ~= 0 and (ev == 0x108 or ev == 0x11c) then
    setR(self, 0x104, 1)
  end
  if dev and PPIS[1] then ppi_event(dev.base + ev) end
end

-- clock of the machine
local function clk(dev) return dev:icount() end

-- RTC/TIMER helpers (reuse `running/last/base_ic`)
local function rtc_counter(self, dev)
  if not self.running then return R(self, 0x504) end
  local presc = (R(self, 0x508) & 0xfff) + 1
  local el = clk(dev) - self.base_ic
  return (el // self.ipt // presc) & 0xffffff
end

local function reschedule(self, dev)
  -- The soonest of the candidate deadlines (0: none). Inlined rather than
  -- a local closure, which would be allocated on every call.
  local best = 0
  if self.kind == "timer" and self.running then
    -- handled in tick via keyed schedule below; approximate next compare
    local per = self.ipt << (R(self, 0x510) & 0xf)
    local mask = MASKS[R(self,0x508)&3]
    local span = mask + 1
    local t = (clk(dev) - self.base_ic) // per
    local c = t % span
    for i = 0, 3 do
      local cc = R(self, 0x540 + 4*i) & mask
      local d = (cc + span - c) % span; if d == 0 then d = span end
      local x = self.base_ic + (t + d) * per; if x ~= 0 and (best == 0 or x < best) then best = x end
    end
  elseif self.kind == "rtc" and self.running then
    local per = self.ipt * ((R(self,0x508)&0xfff)+1)
    local t = (clk(dev) - self.base_ic) // per
    local evten = R(self,0x340) | self.inten
    if (evten & 1) ~= 0 then local x = self.base_ic + (t+1)*per; if x ~= 0 and (best == 0 or x < best) then best = x end end
    local cc0 = t & 0xffffff
    for i = 0, 3 do
      if (evten >> (16+i) & 1) ~= 0 then
        local cc = R(self,0x540+4*i) & 0xffffff
        local d = (cc + 0x1000000 - cc0) & 0xffffff; if d == 0 then d = 0x1000000 end
        local x = self.base_ic + (t+d)*per; if x ~= 0 and (best == 0 or x < best) then best = x end
      end
    end
  elseif self.kind == "uart" and self.rx == "fuzz" and self.rx_started and self.rx_taken then
    local x = self.rx_next; if x ~= 0 and (best == 0 or x < best) then best = x end
  end
  local now = clk(dev)
  if best ~= 0 and best <= now then best = now + 1 end
  dev:schedule(0, best)
end

local function rtc_update(self, dev)
  if not self.running then return end
  local now = rtc_counter(self, dev); local last = self.last
  if now == last then return end
  local evten = R(self,0x340) | self.inten
  if (evten & 1) ~= 0 then fire(self, 0x100, dev) end
  if now < last and (evten & 2) ~= 0 then fire(self, 0x104, dev) end
  for i = 0, 3 do
    local cc = R(self,0x540+4*i) & 0xffffff
    local crossed = (last < now) and (cc > last and cc <= now) or (last >= now and (cc > last or cc <= now))
    if crossed and (evten >> (16+i) & 1) ~= 0 then fire(self, 0x140+4*i, dev) end
  end
  self.last = now; setR(self, 0x504, now)
  irq(self, dev)
end

local function timer_mask(self) return MASKS[R(self,0x508)&3] end
local function timer_counter(self, dev)
  if not self.running then return self.last end
  local per = self.ipt << (R(self,0x510)&0xf)
  return ((clk(dev) - self.base_ic) // per) & timer_mask(self)
end
local function timer_restart_at(self, dev, value)
  local per = self.ipt << (R(self,0x510)&0xf)
  self.base_ic = clk(dev) - value * per; self.last = value
end
local function timer_update(self, dev)
  if not self.running then return end
  local per = self.ipt << (R(self,0x510)&0xf)
  local ticks = (clk(dev) - self.base_ic) // per
  local prev = self.prev
  if ticks == prev then return end
  local mask = timer_mask(self); local span = mask + 1
  for i = 0, 3 do
    local cc = R(self,0x540+4*i) & mask
    local base = prev - (prev % span)
    local t = base + cc
    while t <= ticks do
      if t > prev then
        fire(self, 0x140+4*i, dev)
        local sh = R(self, 0x200)
        if (sh >> i & 1) ~= 0 then timer_restart_at(self, dev, 0); ticks = 0
        elseif (sh >> (8+i) & 1) ~= 0 then self.last = cc; self.running = false end
        break
      end
      t = t + span
    end
  end
  self.prev = self.running and ((clk(dev) - self.base_ic)//per) or 0
  irq(self, dev)
end

local function uart_rx_ready(self)
  return self.kind == "uart" and self.rx ~= "none" and self.rx_started and self.rx_taken and R(self, 0x108) == 0
end
local function uart_rx_take(self, dev, b)
  setR(self, 0x518, b & 0xff); setR(self, 0x108, 1); self.rx_taken = false
end
local function uart_rx_refill(self, dev)
  if not uart_rx_ready(self) then return end
  local now = clk(dev)
  if now < self.rx_next then return end
  self.rx_next = now + self.rx_gap
  local b
  if self.rx == "console" then b = dev:console_read() else b = dev:fuzz_input(1) end
  -- An empty console leaves the receiver running: live input may come
  -- later, by the poll below (it used to stop RX until the next STARTRX).
  if not b then return end
  uart_rx_take(self, dev, b)
end
-- Console input also arrives by a poll every rx_gap instructions
-- (console_rx.lua; timer key 1), not only when the guest reads a
-- register: RXDRDY then wakes a core waiting in WFI.
local crx = require("console_rx")
local K_RXPOLL = 1
local function uart_rx_keep(self, dev)
  if self.kind == "uart" and self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.rx_gap) end
end

local function task(self, dev, off)
  local k = self.kind
  if k == "clock" then
    if off == 0x000 then fire(self, 0x100, dev); setR(self,0x408,1); setR(self,0x40c,0x10001) end
    if off == 0x004 then setR(self,0x408,0); setR(self,0x40c,0) end
    if off == 0x008 then fire(self, 0x104, dev); setR(self,0x414,1); setR(self,0x418,0x10000|(R(self,0x518)&3)) end
    if off == 0x00c then setR(self,0x414,0); setR(self,0x418,0) end
    if off == 0x010 then fire(self, 0x10c, dev) end
    if off == 0x014 then fire(self, 0x110, dev) end
  elseif k == "uart" then
    if R(self,0x500) == 8 and off == 0x008 then       -- UARTE STARTTX (EasyDMA)
      local ptr, cnt = R(self,0x544), R(self,0x548) & 0xffff
      fire(self, 0x150, dev)
      local done = 0
      while done < cnt do
        local chunk = math.min(cnt - done, 256)
        local s = dev:mem_read(ptr + done, chunk)
        if not s then fire(self, 0x124, dev); break end
        dev:console_write(s); done = done + chunk
      end
      setR(self, 0x54c, done); fire(self, 0x120, dev)
    elseif off == 0x000 then self.rx_started = true; self.rx_taken = true; self.rx_next = clk(dev) + self.rx_gap
    elseif off == 0x004 then self.rx_started = false; fire(self, 0x144, dev)
    elseif off == 0x00c then fire(self, 0x158, dev) end
  elseif k == "rng" then
    if off == 0x000 then self.running = true; fire(self, 0x100, dev) end
    if off == 0x004 then self.running = false end
  elseif k == "rtc" then
    if off == 0x000 and not self.running then
      local presc = (R(self,0x508)&0xfff)+1
      self.base_ic = clk(dev) - R(self,0x504)*self.ipt*presc; self.running = true; self.last = R(self,0x504)
    elseif off == 0x004 and self.running then setR(self,0x504,rtc_counter(self,dev)); self.running=false
    elseif off == 0x008 then setR(self,0x504,0); self.last=0; self.base_ic=clk(dev) end
  elseif k == "timer" then
    if off == 0x000 and not self.running then timer_restart_at(self,dev,self.last); self.running=true; self.prev=(clk(dev)-self.base_ic)//(self.ipt<<(R(self,0x510)&0xf))
    elseif off == 0x004 or off == 0x010 then self.last=timer_counter(self,dev); self.running=false
    elseif off == 0x00c then if self.running then timer_restart_at(self,dev,0); self.prev=0 else self.last=0 end
    elseif off >= 0x040 and off < 0x050 then setR(self, 0x540+(off-0x040), timer_counter(self,dev), dev) end
  elseif k == "twi" then
    if off == 0x000 then fire(self, 0x108, dev) end
    if off == 0x014 then fire(self, 0x104, dev) end
  elseif k == "instant" then
    fire(self, 0x100 + off, dev)
  end
end

local function timer_sync(self, dev)
  local period = self.ipt << (R(self,0x510)&0xf)
  if self.positional then
    -- Runs on every access, and the table form builds a table each time.
    dev:counter(0, self.running, self.base_ic, period, timer_mask(self), self.last)
  else
    dev:counter(0, { running = self.running, base = self.base_ic,
                     period = period, mask = timer_mask(self), value = self.last })
  end
end
local function timer_pull_cc(self, dev)
  for i = 0, 3 do
    local v = dev:shadowed(0x540 + 4*i)
    if v then self.regs[(0x540 + 4*i) // 4] = v end
  end
end

local common = {}
function common.reset(self, dev, kind)
  for i = 0, NREGS - 1 do self.regs[i] = 0 end
  self.running=false; self.last=0; self.prev=0; self.rx_started=false
  if self.kind == "uart" then setR(self,0x524,0x04000000); self.crx_armed = false; uart_rx_keep(self, dev) end
  -- The host keeps shadows across a reset: zero the shadowed EVENTS/CC too,
  -- or timer_pull_cc would read the old CC values back.
  if SHADOW[self.kind] then
    for i = 0, 3 do setR(self, 0x140 + 4*i, 0, dev); setR(self, 0x540 + 4*i, 0, dev) end
  end
  if self.kind == "timer" then timer_sync(self, dev) end
end
function common.read(self, dev, offset, size)
  local w = offset & ~3
  if w >= NREGS*4 then return 0 end
  if self.kind == "rtc" then rtc_update(self,dev) end
  -- timer_update can clear or stop the timer (COMPARE shortcuts): resync
  -- the host counter the capture tasks read.
  if self.kind == "timer" then timer_pull_cc(self, dev); timer_update(self,dev); timer_sync(self, dev) end
  if self.kind == "uart" then uart_rx_refill(self,dev); uart_rx_keep(self, dev) end
  if self.kind == "rng" and w == 0x100 and self.running then fire(self, 0x100, dev) end
  local v = R(self, w)
  if w == 0x304 or w == 0x308 then v = self.inten end
  if self.kind == "rng" and w == 0x508 then
    self.rng = self.rng ~ (self.rng << 13) & 0xffffffff
    self.rng = self.rng ~ (self.rng >> 17)
    self.rng = self.rng ~ (self.rng << 5) & 0xffffffff
    v = self.rng & 0xff; fire(self, 0x100, dev)
  end
  if self.kind == "rtc" and w == 0x504 then v = rtc_counter(self, dev) end
  if self.kind == "timer" and w == 0x504 then v = timer_counter(self, dev) end
  if self.kind == "uart" and w == 0x518 then self.rx_taken = true end
  if self.kind == "twi" and w == 0x518 then
    local addr, reg = R(self, 0x588) & 0x7f, R(self, 0x51c) & 0xff
    v = 0
    for _, e in ipairs(self.twi_tab) do if e[1] == addr and e[2] == reg then v = e[3] end end
    setR(self, 0x51c, reg + 1); fire(self, 0x108, dev)
  end
  if self.kind == "nvmc" and w == 0x400 then v = 1 end
  if size < 4 then v = (v >> ((offset&3)*8)) & ((1 << (size*8)) - 1) end
  return v
end
function common.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w >= NREGS*4 then return end
  if self.kind == "timer" then timer_pull_cc(self, dev) end
  local old = R(self, w)
  local v = value & 0xffffffff
  if size < 4 then local sh=(offset&3)*8; local mask=((size==1)and 0xff or 0xffff)<<sh; v=(old&~mask)|((value<<sh)&mask) end
  if w < 0x100 then if (v & 1) ~= 0 then task(self, dev, w) end
  elseif w == 0x304 then self.inten = self.inten | v
  elseif w == 0x308 then self.inten = self.inten & ~v
  elseif self.kind == "rtc" and w == 0x344 then setR(self, 0x340, R(self, 0x340) | v)
  elseif self.kind == "rtc" and w == 0x348 then setR(self, 0x340, R(self, 0x340) & ~v)
  else
    setR(self, w, v, dev)
    if self.kind == "uart" and w == 0x51c and R(self,0x500) ~= 0 and R(self,0x500) ~= 8 then
      dev:console_write(string.char(v & 0xff)); fire(self, 0x11c, dev)
    end
    if self.kind == "twi" and w == 0x51c then fire(self, 0x11c, dev) end   -- TXDSENT
    if self.kind == "nvmc" and (w == 0x508 or w == 0x514) then dev:mem_fill(v & ~(self.page_size-1), 0xff, self.page_size) end
    if self.kind == "nvmc" and w == 0x50c and (v & 1) ~= 0 then dev:mem_fill(0, 0xff, self.flash_size) end
  end
  if self.kind == "rtc" then rtc_update(self,dev) end
  if self.kind == "timer" then timer_update(self,dev) end
  irq(self, dev)
  if self.kind == "rtc" or self.kind == "timer" or (self.kind == "uart" and self.rx == "fuzz") then
    reschedule(self, dev)
  end
  if self.kind == "timer" then timer_sync(self, dev) end
  uart_rx_keep(self, dev)
end
function common.tick(self, dev, key, now)
  if key == K_RXPOLL and self.kind == "uart" and self.rx == "console" then
    crx.tick(self, dev, K_RXPOLL, self.rx_gap, uart_rx_ready, uart_rx_take)
    irq(self, dev)
    return
  end
  if self.kind == "timer" then timer_pull_cc(self, dev); timer_update(self, dev); timer_sync(self, dev)
  elseif self.kind == "rtc" then rtc_update(self, dev)
  elseif self.kind == "uart" then uart_rx_refill(self, dev) end
  irq(self, dev); reschedule(self, dev)
end
-- nvmc flash controller: guest store to a rom region naming this nvmc
function common.rom_write(self, dev, addr, size, value)
  if (R(self, 0x504) & 3) ~= 1 then return 1 end   -- CONFIG.WEN must select write
  local cur = dev:mem_read(addr, size)
  if not cur then return 1 end
  -- flash programs by clearing bits (AND); build the byte string to write back
  local bytes = {}
  for i = 0, size-1 do bytes[i+1] = string.char(string.byte(cur, i+1) & ((value >> (i*8)) & 0xff)) end
  return dev:mem_write(addr, table.concat(bytes)) and 0 or 1
end

-- An event at `addr`: every enabled channel whose EEP it is triggers its
-- TEP and FORK.TEP (a task of an instance of this script; another
-- script's task is not reached). A chain of events and tasks stops at 8
-- deep, against a channel loop.
local ppi_depth = 0
local function ppi_task(addr)
  local d = DEVS[addr & ~0xfff]
  if not d or (addr & 0xfff) >= 0x100 then return end
  common.write(d.s, d.dev, addr & 0xfff, 4, 1)
end
ppi_event = function(addr)
  if ppi_depth >= 8 then return end
  ppi_depth = ppi_depth + 1
  for _, p in ipairs(PPIS) do
    local en = p.chen
    if en ~= 0 then
      for ch = 0, 19 do
        if (en >> ch) & 1 ~= 0 and p.eep[ch] == addr then
          ppi_task(p.tep[ch])
          if p.fork[ch] ~= 0 then ppi_task(p.fork[ch]) end
        end
      end
    end
  end
  ppi_depth = ppi_depth - 1
end

local function model(kind)
  local t = { create = function(dev, args)
    local self = newdev(kind, args)
    DEVS[dev.base] = { s = self, dev = dev }
    -- dev:counter's positional form is newer than this model: use it where
    -- the host has it, so the same file still runs on older builds (which
    -- is how bench.py compares commits).
    self.positional = pcall(dev.counter, dev, 0, false, 0, 1, 0xffff, 0)
    if kind == "timer" then
      for i = 0, 3 do dev:capture(0x040 + 4*i, 0x540 + 4*i, 0) end
      timer_sync(self, dev)
    end
    return self
  end }
  for k, v in pairs(common) do t[k] = v end
  return t
end

-- ---------------- twim, spim: EasyDMA bus masters (PLAN.md M29, CV-2) ----
-- The nRF52's TWIM and SPIM over busdev.lua's devices (args.devices, as
-- stm32.lua's i2c and spi take them), a transfer done at once when its task
-- is triggered: TWIM's STARTTX/STARTRX move TXD.MAXCNT/RXD.MAXCNT bytes
-- between RAM and the addressed device (a repeated start between them),
-- LASTTX/LASTRX and the shortcuts nrfx uses (LASTTX_STARTRX,
-- LASTTX_SUSPEND, LASTTX_STOP, LASTRX_STARTTX, LASTRX_SUSPEND, LASTRX_STOP),
-- STOP ending the bus transaction with STOPPED, an address or data NACK an
-- ERROR with ERRORSRC (ANACK, DNACK) and the transfer cut there; SPIM's
-- START clocks max(TXD.MAXCNT, RXD.MAXCNT) bytes full-duplex (ORC past the
-- TX buffer), ENDTX/ENDRX/END. A SPIM device's chip select is its "cs" pin
-- ("P0.13") on nrf.lua's gpio model in the same machine (low: selected), or
-- with none the transfer (START to END). args.log: a hwtrace line per
-- transaction (docs/hw-trace.md). irq line 0.
--
-- `"spim3": true` (PLAN.md M30 CV-3) is the nRF52840's SPIM3 with its
-- hardware chip select: PSEL.CSN (0x514), CSNPOL (0x568), IFTIMING.RXDELAY
-- and CSNDUR (0x560, 0x564), PSELDCX and DCXCNT (0x56c, 0x570) with their
-- reset values (PSEL.CSN and PSELDCX disconnected, RXDELAY and CSNDUR 2).
-- While the SPIM is enabled and PSEL.CSN connected, it drives that pin --
-- active (CSNPOL's level) from START to END, inactive otherwise -- over
-- the gpio's OUT, so a device whose "cs" is that pin (low: selected) sees
-- it. Leaves out: CSNDUR and RXDELAY's timing, the D/C pin.
local busdev = require("busdev")

-- gpio instances by port number, for SPIM chip selects; SPIMs watching them.
local GPIO = {}
local CS_WATCH = {}
-- SPIM3s, whose hardware chip select drives a pin over the gpio's OUT.
local HW_CS = {}

local function pin_ref(s)
  if type(s) ~= "string" then return nil end
  local port, pin = s:upper():match("^P(%d)%.(%d+)$")
  if not port then return nil end
  return tonumber(port), tonumber(pin)
end
-- A SPIM3's driven pin: port, pin and level, or nil.
local function hw_cs_drive(s)
  if s.regs[0x500 // 4] ~= 7 then return nil end
  local psel = s.regs[0x514 // 4]
  if psel >> 31 ~= 0 then return nil end
  local active = s.regs[0x568 // 4] & 1
  return (psel >> 5) & 1, psel & 0x1f, s.cs_active and active or (1 - active)
end
local function pin_level(port, pin)
  for _, h in ipairs(HW_CS) do
    local hp, hn, level = hw_cs_drive(h.s)
    if hp == port and hn == pin then return level end
  end
  local g = GPIO[port]
  if not g then return 1 end
  return (g.out >> pin) & 1
end

local function bus_new(dev, args, kind)
  local s = { kind = kind, regs = {}, inten = 0, devices = {}, log = args.log and true or false,
              transactions = 0, nacks = 0 }
  s.devices = busdev.devices(args.devices, dev, { ticks = true })
  for i = 0, NREGS - 1 do s.regs[i] = 0 end
  return s
end

local function bus_fire(self, ev) setR(self, ev, 1) end

-- TWIM ------------------------------------------------------------------
local TW_STOPPED, TW_ERROR, TW_SUSPENDED, TW_RXSTARTED, TW_TXSTARTED = 0x104, 0x124, 0x148, 0x14c, 0x150
local TW_LASTRX, TW_LASTTX = 0x15c, 0x160

local function tw_txn_flush(self, dev)
  local t = self.txn
  if not t then return end
  self.txn = nil
  if self.log then dev:log(busdev.trace_line("i2c", t.op, t.addr, t.data, dev:icount())) end
end
local function tw_find(self, a)
  for i, d in ipairs(self.devices) do if busdev.i2c_match(d, a) then return i end end
  return nil
end
-- A START (or repeated START) to ADDRESS: true if the device answered.
local function tw_begin(self, dev, read)
  tw_txn_flush(self, dev)
  local a = R(self, 0x588) & 0x7f
  self.transactions = self.transactions + 1
  self.txn = { addr = a, op = read and "r" or "w", data = {} }
  local idx = tw_find(self, a)
  if self.cur and self.cur ~= idx then busdev.i2c_stop(self.devices[self.cur], dev) end
  self.cur = nil
  if idx and busdev.i2c_start(self.devices[idx], dev, read, a) then
    self.cur = idx
    return true
  end
  self.nacks = self.nacks + 1
  self.txn.nack = true
  return false
end
local function tw_error(self, src)
  setR(self, 0x4c4, R(self, 0x4c4) | src)
  bus_fire(self, TW_ERROR)
end

local tw_task
local function tw_shorts(self, dev, last)
  local sh = R(self, 0x200)
  if last == "tx" then
    if sh & (1 << 7) ~= 0 then tw_task(self, dev, 0x000) end
    if sh & (1 << 8) ~= 0 then tw_task(self, dev, 0x01c) end
    if sh & (1 << 9) ~= 0 then tw_task(self, dev, 0x014) end
  else
    if sh & (1 << 10) ~= 0 then tw_task(self, dev, 0x008) end
    if sh & (1 << 11) ~= 0 then tw_task(self, dev, 0x01c) end
    if sh & (1 << 12) ~= 0 then tw_task(self, dev, 0x014) end
  end
end

tw_task = function(self, dev, off)
  if R(self, 0x500) ~= 6 then return end
  if off == 0x008 then                                 -- STARTTX
    bus_fire(self, TW_TXSTARTED)
    local ptr, n = R(self, 0x544), R(self, 0x548) & 0xffff
    local done = 0
    if not tw_begin(self, dev, false) then
      setR(self, 0x54c, 0)
      return tw_error(self, 2)                         -- ANACK
    end
    local data = n > 0 and (dev:mem_read(ptr, n) or "") or ""
    for i = 1, #data do
      local b = data:byte(i)
      self.txn.data[#self.txn.data + 1] = b
      done = done + 1
      if not busdev.i2c_write(self.devices[self.cur], dev, b) then
        setR(self, 0x54c, done)
        return tw_error(self, 4)                       -- DNACK
      end
    end
    setR(self, 0x54c, done)
    bus_fire(self, TW_LASTTX)
    tw_shorts(self, dev, "tx")
  elseif off == 0x000 then                             -- STARTRX
    bus_fire(self, TW_RXSTARTED)
    local ptr, n = R(self, 0x534), R(self, 0x538) & 0xffff
    if not tw_begin(self, dev, true) then
      setR(self, 0x53c, 0)
      return tw_error(self, 2)
    end
    local t = {}
    for i = 1, n do
      local v = busdev.i2c_read(self.devices[self.cur], dev)
      t[i] = string.char(v & 0xff)
      self.txn.data[#self.txn.data + 1] = v
    end
    if n > 0 then dev:mem_write(ptr, table.concat(t)) end
    setR(self, 0x53c, n)
    bus_fire(self, TW_LASTRX)
    tw_shorts(self, dev, "rx")
  elseif off == 0x014 then                             -- STOP
    if self.cur then busdev.i2c_stop(self.devices[self.cur], dev) end
    self.cur = nil
    tw_txn_flush(self, dev)
    bus_fire(self, TW_STOPPED)
  elseif off == 0x01c then                             -- SUSPEND
    bus_fire(self, TW_SUSPENDED)
  end
end

-- SPIM ------------------------------------------------------------------
local SP_STOPPED, SP_ENDRX, SP_END, SP_ENDTX, SP_STARTED = 0x104, 0x110, 0x118, 0x120, 0x14c

local function sp_txn_flush(self, dev)
  local t = self.txn
  if not t then return end
  self.txn = nil
  if not self.log then return end
  local m, s = {}, {}
  for i, v in ipairs(t.mosi) do m[i] = tostring(v) end
  for i, v in ipairs(t.miso) do s[i] = tostring(v) end
  dev:log(string.format('hwtrace {"bus": "spi", "mosi": [%s], "miso": [%s], "t": %d}',
    table.concat(m, ", "), table.concat(s, ", "), dev:icount()))
end
-- Each device's select: its cs pin's level, or `during` (a transfer).
local function sp_cs(self, dev, during)
  for _, d in ipairs(self.devices) do
    local on
    local port, pin = pin_ref(d.cs)
    if port then on = pin_level(port, pin) == 0 else on = during end
    if on ~= (d.selected or false) then
      if not on then sp_txn_flush(self, dev) end
      busdev.spi_select(d, dev, on)
    end
  end
end

local sp_hw_cs_changed

local function sp_task(self, dev, off)
  if R(self, 0x500) ~= 7 then return end
  if off == 0x010 then                                 -- START
    bus_fire(self, SP_STARTED)
    if self.spim3 then self.cs_active = true; sp_hw_cs_changed() end
    sp_cs(self, dev, true)
    local txp, txn = R(self, 0x544), R(self, 0x548) & 0xffff
    local rxp, rxn = R(self, 0x534), R(self, 0x538) & 0xffff
    local tx = txn > 0 and (dev:mem_read(txp, txn) or "") or ""
    local orc = R(self, 0x5c0) & 0xff
    local rx = {}
    for i = 1, math.max(txn, rxn) do
      local b = (i <= #tx) and tx:byte(i) or orc
      local r = 0xff
      for _, d in ipairs(self.devices) do
        if d.selected then r = r & busdev.spi_xfer(d, dev, b, nil) end
      end
      if i <= rxn then rx[i] = string.char(r) end
      if self.log then
        local t = self.txn
        if not t then t = { mosi = {}, miso = {} }; self.txn = t end
        t.mosi[#t.mosi + 1] = b
        t.miso[#t.miso + 1] = r
      end
    end
    if rxn > 0 then dev:mem_write(rxp, table.concat(rx)) end
    self.transactions = self.transactions + 1
    setR(self, 0x54c, txn)
    setR(self, 0x53c, rxn)
    if self.spim3 then self.cs_active = false; sp_hw_cs_changed() end
    sp_cs(self, dev, false)
    bus_fire(self, SP_ENDTX)
    bus_fire(self, SP_ENDRX)
    bus_fire(self, SP_END)
  elseif off == 0x014 then
    bus_fire(self, SP_STOPPED)
  end
end

local function bus_irq(self, dev)
  local pend = false
  for i = 0, 31 do
    if (self.inten >> i & 1) ~= 0 and self.regs[64 + i] ~= 0 then pend = true; break end
  end
  dev:irq(0, pend)
end

-- Every SPIM watching a pin a SPIM3 now drives differently re-checks it.
sp_hw_cs_changed = function()
  for _, list in pairs(CS_WATCH) do
    for _, c in ipairs(list) do sp_cs(c.s, c.dev, false) end
  end
end

local function spim3_reset(self)
  self.regs[0x514 // 4] = 0xffffffff                  -- PSEL.CSN
  self.regs[0x560 // 4] = 2                           -- IFTIMING.RXDELAY
  self.regs[0x564 // 4] = 2                           -- IFTIMING.CSNDUR
  self.regs[0x56c // 4] = 0xffffffff                  -- PSELDCX
  self.cs_active = false
end

local function bus_model(kind)
  local t = {}
  function t.create(dev, args)
    local s = bus_new(dev, args, kind)
    if kind == "spim" then
      for _, d in ipairs(s.devices) do
        local port = pin_ref(d.cs)
        if port then CS_WATCH[port] = CS_WATCH[port] or {}; table.insert(CS_WATCH[port], { s = s, dev = dev }) end
      end
      if args.spim3 == true then
        s.spim3 = true
        spim3_reset(s)
        table.insert(HW_CS, { s = s })
      end
    end
    busdev.start(s.devices, dev)
    return s
  end
  -- A device's interrupt pin (busdev's "int", PLAN.md M33 FT-5): the
  -- controller has no timers of its own, so every tick is a device's.
  function t.tick(self, dev, key, now) busdev.tick(self.devices, dev, key, now) end
  function t.reset(self, dev, k)
    if k then busdev.start(self.devices, dev) end -- a machine reset cleared the timers
    for i = 0, NREGS - 1 do self.regs[i] = 0 end
    if self.spim3 then spim3_reset(self) end
    self.inten = 0
    if kind == "twim" and self.cur then busdev.i2c_stop(self.devices[self.cur], dev) end
    self.cur = nil
    self.txn = nil
    for _, d in ipairs(self.devices) do if d.selected then busdev.spi_select(d, dev, false) end end
    dev:irq(0, false)
  end
  function t.read(self, dev, offset, size)
    local w = offset & ~3
    if w >= NREGS * 4 then return 0 end
    local v = R(self, w)
    if w == 0x304 or w == 0x308 then v = self.inten end
    if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
    return v
  end
  function t.write(self, dev, offset, size, value)
    local w = offset & ~3
    if w >= NREGS * 4 then return end
    local v = value & 0xffffffff
    if w < 0x100 then
      if (v & 1) ~= 0 then
        if kind == "twim" then tw_task(self, dev, w) else sp_task(self, dev, w) end
      end
    elseif w == 0x300 then self.inten = v
    elseif w == 0x304 then self.inten = self.inten | v
    elseif w == 0x308 then self.inten = self.inten & ~v
    elseif kind == "twim" and w == 0x4c4 then setR(self, w, R(self, w) & ~v)  -- ERRORSRC: write 1 to clear
    else
      setR(self, w, v)
      if self.spim3 and (w == 0x500 or w == 0x514 or w == 0x568) then sp_hw_cs_changed() end
    end
    bus_irq(self, dev)
  end
  return t
end

-- gpio: an nRF GPIO port (args.port: 0 for P0 at 0x50000000; P1's block is
-- at 0x50000300) -- OUT with OUTSET/OUTCLR, IN (an output pin reads OUT, an
-- input args.inputs' level, default 0), DIR with DIRSET/DIRCLR, PIN_CNF[n]
-- (its DIR bit is DIR's), LATCH and DETECTMODE. A SPIM device's "cs" pin
-- follows OUT.
local gpio = {}
function gpio.create(dev, args)
  local s = { port = math.tointeger(args.port) or 0, out = 0, dir = 0, inputs = busdev.num(args.inputs) or 0,
              cnf = {}, latch = 0, detect = 0 }
  for i = 0, 31 do s.cnf[i] = 2 end                    -- input, buffer disconnected
  GPIO[s.port] = s
  return s
end
function gpio.reset(self, dev, kind)
  self.out, self.dir, self.latch, self.detect = 0, 0, 0, 0
  for i = 0, 31 do self.cnf[i] = 2 end
end
function gpio.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x504 or w == 0x508 or w == 0x50c then v = self.out
  elseif w == 0x510 then v = (self.out & self.dir) | (self.inputs & ~self.dir)
  elseif w == 0x514 or w == 0x518 or w == 0x51c then v = self.dir
  elseif w == 0x520 then v = self.latch
  elseif w == 0x524 then v = self.detect
  elseif w >= 0x700 and w < 0x780 then v = self.cnf[(w - 0x700) // 4] end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v & 0xffffffff
end
function gpio.write(self, dev, offset, size, value)
  local w = offset & ~3
  local v = value & 0xffffffff
  local before = self.out
  if w == 0x504 then self.out = v
  elseif w == 0x508 then self.out = self.out | v
  elseif w == 0x50c then self.out = self.out & ~v
  elseif w == 0x514 then self.dir = v
  elseif w == 0x518 then self.dir = self.dir | v
  elseif w == 0x51c then self.dir = self.dir & ~v
  elseif w == 0x520 then self.latch = self.latch & ~v
  elseif w == 0x524 then self.detect = v
  elseif w >= 0x700 and w < 0x780 then
    local i = (w - 0x700) // 4
    self.cnf[i] = v
    if v & 1 ~= 0 then self.dir = self.dir | (1 << i) else self.dir = self.dir & ~(1 << i) end
  end
  if self.out ~= before then
    for _, c in ipairs(CS_WATCH[self.port] or {}) do sp_cs(c.s, c.dev, false) end
  end
end

-- ---------------- ppi: the nRF51/nRF52 PPI (PLAN.md M31 RE-3) ------------
-- CHEN/CHENSET/CHENCLR, CH[n].EEP/TEP (channels 0-19), FORK[n].TEP, the
-- channel groups CHG[n] with TASKS_CHG[n].EN/DIS. An event of another
-- instance of this script (fire) runs the tasks of the enabled channels
-- whose EEP is its address -- Zephyr's UARTE driver connects ENDTX to
-- STOPTX so, and waits for TXSTOPPED. Channels 20-31 (the radio's fixed
-- ones) are not modelled.
local ppi = {}
local function ppi_new()
  local s = { chen = 0, eep = {}, tep = {}, fork = {}, chg = {} }
  for i = 0, 31 do s.eep[i], s.tep[i], s.fork[i] = 0, 0, 0 end
  for i = 0, 5 do s.chg[i] = 0 end
  return s
end
function ppi.create(dev, args)
  local s = ppi_new()
  PPIS[#PPIS + 1] = s
  return s
end
function ppi.reset(self, dev, kind)
  local n = ppi_new()
  for k, v in pairs(n) do self[k] = v end
end
function ppi.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x500 or w == 0x504 or w == 0x508 then v = self.chen
  elseif w >= 0x510 and w < 0x5b0 then
    local n = (w - 0x510) // 8
    v = (w % 8 == 0) and self.eep[n] or self.tep[n]
  elseif w >= 0x800 and w < 0x818 then v = self.chg[(w - 0x800) // 4]
  elseif w >= 0x910 and w < 0x990 then v = self.fork[(w - 0x910) // 4] end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v & 0xffffffff
end
function ppi.write(self, dev, offset, size, value)
  local w = offset & ~3
  local v = value & 0xffffffff
  if w < 0x030 then                                   -- TASKS_CHG[n].EN/DIS
    if v & 1 ~= 0 then
      local g = self.chg[w // 8]
      if w % 8 == 0 then self.chen = self.chen | g else self.chen = self.chen & ~g end
    end
  elseif w == 0x500 then self.chen = v
  elseif w == 0x504 then self.chen = self.chen | v
  elseif w == 0x508 then self.chen = self.chen & ~v
  elseif w >= 0x510 and w < 0x5b0 then
    local n = (w - 0x510) // 8
    if w % 8 == 0 then self.eep[n] = v else self.tep[n] = v end
  elseif w >= 0x800 and w < 0x818 then self.chg[(w - 0x800) // 4] = v
  elseif w >= 0x910 and w < 0x990 then self.fork[(w - 0x910) // 4] = v end
end

return { name = "lib-nrf", models = {
  clock = model("clock"), uart = model("uart"), rng = model("rng"),
  rtc = model("rtc"), timer = model("timer"), twi = model("twi"),
  instant = model("instant"), nvmc = model("nvmc"),
  twim = bus_model("twim"), spim = bus_model("spim"), gpio = gpio, ppi = ppi } }
