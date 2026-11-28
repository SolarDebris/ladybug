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
-- twi, instant, nvmc (ABI-style flash controller via rom_write). irq line 0.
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
local function fire(self, ev, dev)
  setR(self, ev, 1, dev)
  -- TWI SHORTS BB_STOP (bit 1): a byte-boundary event also stops the bus.
  if self.kind == "twi" and (R(self, 0x200) & 2) ~= 0 and (ev == 0x108 or ev == 0x11c) then
    setR(self, 0x104, 1)
  end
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

local function uart_rx_refill(self, dev)
  if self.kind ~= "uart" or self.rx == "none" or not self.rx_started then return end
  if not self.rx_taken or R(self, 0x108) ~= 0 then return end
  local now = clk(dev)
  if now < self.rx_next then return end
  self.rx_next = now + self.rx_gap
  local b
  if self.rx == "console" then b = dev:console_read() else b = dev:fuzz_input(1) end
  if not b then if self.rx == "console" then self.rx_started = false end return end
  setR(self, 0x518, b & 0xff); setR(self, 0x108, 1); self.rx_taken = false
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
  if self.kind == "uart" then setR(self,0x524,0x04000000) end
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
  if self.kind == "uart" then uart_rx_refill(self,dev) end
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
end
function common.tick(self, dev, key, now)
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

local function model(kind)
  local t = { create = function(dev, args)
    local self = newdev(kind, args)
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

return { name = "lib-nrf", models = {
  clock = model("clock"), uart = model("uart"), rng = model("rng"),
  rtc = model("rtc"), timer = model("timer"), twi = model("twi"),
  instant = model("instant"), nvmc = model("nvmc") } }
