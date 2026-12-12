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
-- CV-2, at the end) twim and spim with busdev.lua's devices, gpio; and (M33
-- FT-12, last) timer_exact, rtc_exact, radio, egu and ecb. irq line 0.
--
-- clock: HFCLKSTART and LFCLKSTART give their STARTED event at once --
-- or, with args.hfclk_delay (instructions; PLAN.md M33 FT-12 stage 5),
-- HFCLKSTARTED that long after HFCLKSTART, as a crystal does (the
-- nRF52840's starts in 0.36 ms, typically: 23040 instructions at 64
-- MHz). A driver that asks for the clock inside a critical section and
-- takes the answer in the clock's interrupt (nrf_802154's request for
-- its preconditions) is written for the answer coming later: at once,
-- the interrupt nests where the hardware's never does.
local NREGS = 0x400   -- words
-- TIMER BITMODE -> counter mask. One table for the module: a table
-- constructor in a function that runs on every access is an allocation
-- (and later a collection) on every access.
local MASKS = {[0]=0xffff,0xff,0xffffff,0xffffffff}

local function newdev(kind, args)
  -- rng (the Product Specification's RNG chapter as nrf_hw_models'
  -- NHW_RNG.c models it, with NHW_config.h's times for the nRF52: 30 us
  -- a byte, tRNG,RAW; 120 with bias correction; 128 to start): while
  -- started the generator makes a byte every args.period instructions
  -- from START (default insns_per_tick: a 32768 Hz tick, 30.5 us; the
  -- start-up time and the bias correction's are not modelled), and VALRDY
  -- with each;
  -- SHORTS' VALRDY_STOP stops it at the first. The event is worked out
  -- when it is looked at and a timer runs only while it is clear, so a
  -- generator left started costs nothing. VALUE is the next byte of
  -- xorshift32 from args.seed at every read (the stream a seed gives does
  -- not depend on when it is read; hardware would give the same byte
  -- again until the next is ready).
  local self = { kind = kind, regs = {}, inten = 0, rng = math.tointeger(args.seed) or 0x2545f491,
                 period = math.tointeger(args.period),
                 running = false, last = 0, base_ic = 0, prev = 0, rng_t0 = 0, rng_due = 0,
                 rx = args.rx or (kind == "uart" and "console" or "none"),
                 ipt = math.tointeger(args.insns_per_tick) or 488,
                 rx_gap = math.tointeger(args.rx_gap) or 2000,
                 page_size = math.tointeger(args.page_size) or 1024,
                 flash_size = math.tointeger(args.flash_size) or (256*1024),
                 rx_started = false, rx_taken = false, rx_next = 0,
                 twi_tab = args.regs or {{0x1d,0x0d,0x5a},{0x0e,0x07,0xc4}} }
  for i = 0, NREGS - 1 do self.regs[i] = 0 end
  if self.ipt == 0 then self.ipt = 1 end
  if not self.period or self.period < 1 then self.period = self.ipt end
  -- (Only where it is asked for: a model's fields are its snapshot.)
  local hf = math.tointeger(args.hfclk_delay)
  if kind == "clock" and hf and hf > 0 then self.hf_delay = hf; self.hf_due = 0 end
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

-- rng: VALRDY if a byte has come since the event was cleared.
local function rng_sync(self, dev)
  if self.kind ~= "rng" or not self.running or R(self, 0x100) ~= 0 then return end
  if clk(dev) >= self.rng_due then
    fire(self, 0x100, dev)
    if R(self, 0x200) & 1 ~= 0 then self.running = false end
  end
end
local function rng_arm(self, dev)
  if self.running and R(self, 0x100) == 0 then dev:schedule(0, self.rng_due) else dev:schedule(0, 0) end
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
local K_HFCLK = 2
local function uart_rx_keep(self, dev)
  if self.kind == "uart" and self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.rx_gap) end
end

local function task(self, dev, off)
  local k = self.kind
  if k == "clock" then
    if off == 0x000 and self.hf_delay and dev and R(self,0x40c) & 0x10000 == 0 then
      -- The crystal starts: HFCLKRUN at once, the state and the event later.
      setR(self,0x408,1)
      if self.hf_due == 0 then self.hf_due = clk(dev) + self.hf_delay; dev:schedule(K_HFCLK, self.hf_due) end
    elseif off == 0x000 then fire(self, 0x100, dev); setR(self,0x408,1); setR(self,0x40c,0x10001) end
    if off == 0x004 then
      setR(self,0x408,0); setR(self,0x40c,0)
      if self.hf_delay and self.hf_due ~= 0 then self.hf_due = 0; dev:schedule(K_HFCLK, 0) end
    end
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
    if off == 0x000 and not self.running then
      self.running = true; self.rng_t0 = clk(dev); self.rng_due = self.rng_t0 + self.period
    end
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
  -- (A reset clears the device's timers: a crystal that was starting is
  -- not, and the next HFCLKSTART begins its delay again.)
  if self.hf_delay then self.hf_due = 0 end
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
  if self.kind == "rng" then rng_sync(self, dev); irq(self, dev); rng_arm(self, dev) end
  local v = R(self, w)
  if w == 0x304 or w == 0x308 then v = self.inten end
  if self.kind == "rng" and w == 0x508 then
    self.rng = self.rng ~ (self.rng << 13) & 0xffffffff
    self.rng = self.rng ~ (self.rng >> 17)
    self.rng = self.rng ~ (self.rng << 5) & 0xffffffff
    v = self.rng & 0xff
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
  if self.kind == "rng" then rng_sync(self, dev) end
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
  if self.kind == "rng" then
    -- Cleared: the next byte is the generator's next, on its own period.
    if w == 0x100 and v == 0 and self.running then
      local now = clk(dev)
      self.rng_due = self.rng_t0 + ((now - self.rng_t0) // self.period + 1) * self.period
    end
    rng_arm(self, dev)
  end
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
  if self.kind == "rng" then
    rng_sync(self, dev)
    irq(self, dev)
    rng_arm(self, dev)
    return
  end
  if self.kind == "clock" and key == K_HFCLK then
    if self.hf_due ~= 0 then
      self.hf_due = 0
      fire(self, 0x100, dev); setR(self,0x40c,0x10001)
    end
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
  if d.task then d.task(d.s, d.dev, addr & 0xfff) return end
  common.write(d.s, d.dev, addr & 0xfff, 4, 1)
end
-- The nRF52's fixed channels 20-31 (PLAN.md M33 FT-12): the radio's
-- timing, between TIMER0, RTC0, the RADIO and the CCM/AAR.
local FIXED_EEP = { [20] = 0x40008140, [21] = 0x40008140, [22] = 0x40008144, [23] = 0x40001128,
                    [24] = 0x40001100, [25] = 0x40001104, [26] = 0x40001104, [27] = 0x4000110c,
                    [28] = 0x4000b140, [29] = 0x4000b140, [30] = 0x4000b140, [31] = 0x4000b140 }
local FIXED_TEP = { [20] = 0x40001000, [21] = 0x40001004, [22] = 0x40001010, [23] = 0x4000f000,
                    [24] = 0x4000f000, [25] = 0x4000f004, [26] = 0x40008044, [27] = 0x40008048,
                    [28] = 0x40001000, [29] = 0x40001004, [30] = 0x4000800c, [31] = 0x40008000 }
local function ppi_run(addr)
  for _, p in ipairs(PPIS) do
    local en = p.chen
    if en ~= 0 then
      for ch = 0, 31 do
        if (en >> ch) & 1 ~= 0 and (FIXED_EEP[ch] or p.eep[ch]) == addr then
          ppi_task(FIXED_TEP[ch] or p.tep[ch])
          if p.fork[ch] ~= 0 then ppi_task(p.fork[ch]) end
        end
      end
    end
  end
end
-- The depth is the script's, not a run's: a task that fails (a model's
-- error()) must leave it as it found it, or eight failures later no
-- channel would run again.
ppi_event = function(addr)
  if ppi_depth >= 8 then return end
  ppi_depth = ppi_depth + 1
  local ok, err = pcall(ppi_run, addr)
  ppi_depth = ppi_depth - 1
  if not ok then error(err, 0) end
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
-- STOPTX so, and waits for TXSTOPPED. Channels 20-31 are the nRF52's
-- fixed ones (FIXED_EEP/FIXED_TEP above), with their FORK.TEP; a task of
-- the PPI itself (a group's EN or DIS) can be a channel's too.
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
  DEVS[dev.base] = { s = s, dev = dev, task = function(self, d, off) ppi.write(self, d, off, 4, 1) end }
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

-- ======== timer_exact, rtc_exact, radio: models on event time =============
-- (PLAN.md M33 FT-12 stage 4; docs/link.md "A radio link".) The models
-- above hear of a deadline at the first block boundary at or after it and
-- act at the clock they are told there. A radio's timing is finer than a
-- block: Zephyr's controller arms TXEN from a TIMER compare through PPI
-- and expects the first bit 150 us after the last packet's end, give or
-- take 2 us. So these models work on the time an event is due at: each
-- says when its next event is (`next`), and `x_drain` -- run from any of
-- their ticks -- handles every one due, of all of them, in time order,
-- with EVT set to the event's own time; a task the event triggers through
-- PPI (the TIMER's CAPTURE or CLEAR, the RADIO's TXEN) then happens at
-- that time, not at the block boundary. A machine without these models is
-- untouched: the models above never see EVT.
--
-- Why `timer` and `rtc` above stay (the model library wires them for the
-- nRF51, these for the nRF52): they count in instructions, not in time --
-- an RTC tick is args.insns_per_tick instructions whole (488: 32786.9 Hz
-- on a 16 MHz machine, where the tick is 488.28) -- so they need no clock
-- rate, the TIMER's COUNTER, CC and captures are answered by the host
-- without a call here, and the traces of the machines that have them are
-- what they are. What they get wrong, and these do not: a tick's time is
-- rounded to an instruction count; the TIMER counts once in
-- insns_per_tick << PRESCALER instructions, the RTC's tick and not 16
-- MHz / 2^PRESCALER (a firmware that only waits for a compare sees a
-- timer that is slow, one that measures with it reads wrong); an event
-- acts at the block boundary after it, up to 64 instructions late, and
-- so does the task PPI gives it to. A Bluetooth controller, which starts
-- a TIMER from an RTC compare and the RADIO from a TIMER compare and
-- reads a captured END in microseconds, holds none of its times on them.
--
-- args.hz: the machine's instructions a second (its clock; default
-- 64000000, the nRF52's HCLK), as the link file's "hz" for the member.
local EVT = nil
local XS = {}                       -- {s=, dev=, m=model}, in creation order
local function tnow(dev) return EVT or dev:icount() end
local function cdiv(a, b) return (a + b - 1) // b end
-- floor(a * b / c) and its ceiling for a >= 0 of any size, where a * b
-- would overflow: only b * c must fit (the callers' is under 2^63 for a
-- machine clock up to 1 GHz).
local function mulfloor(a, b, c) return (a // c) * b + (a % c) * b // c end
local function mulceil(a, b, c) return (a // c) * b + cdiv((a % c) * b, c) end

local function x_arm(e)
  local t = e.m.next(e.s)
  if e.m.wake then
    local w = e.m.wake(e.s, e.dev)
    if w and (not t or w < t) then t = w end
  end
  if t then e.dev:schedule(0, t < 1 and 1 or t) else e.dev:schedule(0, 0) end
end
local function x_drain(now)
  for _, e in ipairs(XS) do if e.m.pull then e.m.pull(e.s, e.dev, now) end end
  local guard, failed = 0, nil
  while guard < 100000 do
    guard = guard + 1
    local best, bt
    for _, e in ipairs(XS) do
      local t = e.m.next(e.s)
      if t and t <= now and (not bt or t < bt) then best, bt = e, t end
    end
    if not best then break end
    -- EVT is the script's too: an event that fails must not leave the
    -- next access at its time, nor the timers unarmed.
    EVT = bt
    local ok, err = pcall(best.m.run, best.s, best.dev, bt)
    EVT = nil
    if not ok then failed = err; break end
  end
  for _, e in ipairs(XS) do x_arm(e) end
  if failed then error(failed, 0) end
end
-- An event register set, its PPI channels run.
local function x_event(self, dev, off)
  self.ev[off] = 1
  if PPIS[1] then ppi_event(dev.base + off) end
end
local function x_irq(self, dev)
  local pend = false
  for off, v in pairs(self.ev) do
    if v ~= 0 and (self.inten >> ((off - 0x100) // 4) & 1) ~= 0 then pend = true; break end
  end
  dev:irq(0, pend)
end
local function x_sub(offset, size, v)
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v & 0xffffffff
end
-- A model from its parts: task(self, dev, off, t), reg_read(self, dev, w),
-- reg_write(self, dev, w, v, t), next(self), run(self, dev, t).
local function x_model(m)
  local t = {}
  function t.create(dev, args)
    local self = m.new(dev, args)
    self.hz = math.tointeger(args.hz) or 64000000
    local e = { s = self, dev = dev, m = m }
    XS[#XS + 1] = e
    DEVS[dev.base] = { s = self, dev = dev, task = function(s, d, off)
      m.task(s, d, off, tnow(d)); x_irq(s, d); x_arm(e) end }
    self.xi = #XS
    m.reset(self, dev)
    return self
  end
  function t.reset(self, dev, kind)
    m.reset(self, dev)
    dev:irq(0, false)
    x_arm(XS[self.xi])
  end
  function t.read(self, dev, offset, size)
    local w = offset & ~3
    local v
    if w >= 0x100 and w < 0x200 then v = self.ev[w] or 0
    elseif w == 0x304 or w == 0x308 then v = self.inten
    else v = m.reg_read(self, dev, w) or 0 end
    return x_sub(offset, size, v)
  end
  function t.write(self, dev, offset, size, value)
    local w = offset & ~3
    local v = value & 0xffffffff
    if size < 4 then
      local old = t.read(self, dev, w, 4)
      local sh = (offset & 3) * 8
      local mask = ((1 << (size * 8)) - 1) << sh
      v = (old & ~mask) | ((value << sh) & mask)
    end
    local now = tnow(dev)
    if w < 0x100 then
      if v & 1 ~= 0 then m.task(self, dev, w, now) end
    elseif w < 0x200 then
      -- An event register is a register: a write sets or clears it (and
      -- the interrupt with it), but generates no event -- no shortcut and
      -- no PPI channel runs (nrf_hw_models' regw_sideeffects_EVENTS).
      self.ev[w] = (v ~= 0) and 1 or 0
    elseif w == 0x304 then self.inten = self.inten | v
    elseif w == 0x308 then self.inten = self.inten & ~v
    else m.reg_write(self, dev, w, v, now) end
    if m.touch then m.touch(self, now) end
    x_irq(self, dev)
    x_arm(XS[self.xi])
  end
  function t.tick(self, dev, key, now)
    x_drain(now)
    for _, e in ipairs(XS) do x_irq(e.s, e.dev) end
  end
  return t
end

-- ---- timer_exact: TIMER in timer mode, 16 MHz / 2^PRESCALER --------------
-- START, STOP, CLEAR, SHUTDOWN (a STOP and a CLEAR), CAPTURE[0-5];
-- COMPARE[0-5] when the counter
-- comes to CC (not when CC is written to what it is, nor at START);
-- SHORTS' COMPAREn_CLEAR and COMPAREn_STOP; BITMODE, PRESCALER, INTEN.
-- A compare is at the first tick where the counter has come to CC or gone
-- past it: with hz << PRESCALER under 16000000 (a machine clock slower
-- than the timer's) a tick is more than a count, and the counter is
-- never seen at some values.
-- Counter mode (COUNT) is not modelled. Counts and times are worked out
-- by quotient and remainder (mulfloor, mulceil): 32 bits at PRESCALER 9 is
-- 2^41 counts of 2^9 * hz / 16000000 ticks, and a free-running timer's
-- count since its base has no bound.
local xt = {}
local XT_MASK = { [0] = 0xffff, 0xff, 0xffffff, 0xffffffff }
function xt.new(dev, args) return { ev = {} } end
local function xt_num(self) return self.hz << self.presc end      -- ticks per 16000000 counts
local function xt_count(self, t)                                 -- counts since base, unmasked
  return mulfloor(t - self.base, 16000000, xt_num(self))
end
local function xt_time(self, n) return self.base + mulceil(n, xt_num(self), 16000000) end
local function xt_value(self, t)
  if not self.run then return self.held end
  return xt_count(self, t) & XT_MASK[self.bitmode]
end
local function xt_plan(self)
  self.nx = nil
  if not self.run then return end
  local span = XT_MASK[self.bitmode] + 1
  local n0 = xt_count(self, self.done)
  for i = 0, 5 do
    local n = n0 - n0 % span + (self.cc[i] & (span - 1))
    if n <= n0 then n = n + span end
    local t = xt_time(self, n)
    if not self.nx or t < self.nx then self.nx = t end
  end
end
function xt.reset(self, dev)
  self.ev = {}; self.inten = 0; self.shorts = 0
  self.run = false; self.base = 0; self.held = 0; self.done = 0
  self.presc = 4; self.bitmode = 0; self.mode = 0
  self.cc = { [0] = 0, 0, 0, 0, 0, 0 }
  self.nx = nil
end
function xt.next(self) return self.nx end
function xt.run(self, dev, t)
  local span = XT_MASK[self.bitmode] + 1
  local n0 = xt_count(self, self.done)
  local n = xt_count(self, t)
  self.done = t
  local v = n & (span - 1)
  local clear, stop = false, false
  for i = 0, 5 do
    -- The first count after `done`'s that is CC: reached, or passed, by t.
    local ni = n0 - n0 % span + (self.cc[i] & (span - 1))
    if ni <= n0 then ni = ni + span end
    if ni <= n then
      x_event(self, dev, 0x140 + 4 * i)
      if (self.shorts >> i & 1) ~= 0 then clear = true end
      if (self.shorts >> (8 + i) & 1) ~= 0 then stop = true end
    end
  end
  if clear then self.base = t; v = 0 end
  if stop then self.held = v; self.run = false end
  xt_plan(self)
end
function xt.task(self, dev, off, t)
  if off == 0x000 then
    if not self.run then
      self.run = true
      self.base = t - mulceil(self.held, xt_num(self), 16000000)
      if t > self.done then self.done = t end
    end
  elseif off == 0x004 then
    if self.run then self.held = xt_value(self, t); self.run = false end
  elseif off == 0x010 then
    -- SHUTDOWN: stopped, and the count lost (NHW_TIMER.c: "logically
    -- equivalent to a STOP + CLEAR"). nrf_802154 counts on it: its
    -- TIMER0 is shut down after every operation and must count from 0
    -- at the next START, to stop at CC[0] = 1.
    self.run = false; self.held = 0
  elseif off == 0x00c then
    if self.run then self.base = t; if t > self.done then self.done = t end else self.held = 0 end
  elseif off >= 0x040 and off < 0x058 then
    self.cc[(off - 0x040) // 4] = xt_value(self, t)
    if t > self.done then self.done = t end
  end
  xt_plan(self)
end
function xt.reg_read(self, dev, w)
  if w == 0x200 then return self.shorts
  elseif w == 0x504 then return self.mode
  elseif w == 0x508 then return self.bitmode
  elseif w == 0x510 then return self.presc
  elseif w >= 0x540 and w < 0x558 then return self.cc[(w - 0x540) // 4] end
end
function xt.reg_write(self, dev, w, v, t)
  if w == 0x200 then self.shorts = v
  elseif w == 0x504 then self.mode = v & 3
  elseif w == 0x508 or w == 0x510 then
    -- The count so far is kept across a change of width or rate.
    local held = xt_value(self, t)
    if w == 0x508 then self.bitmode = v & 3 else self.presc = math.min(v & 0xf, 9) end
    if self.run then self.base = t - mulceil(held, xt_num(self), 16000000) else self.held = held & XT_MASK[self.bitmode] end
  elseif w >= 0x540 and w < 0x558 then
    self.cc[(w - 0x540) // 4] = v & XT_MASK[self.bitmode]
  else return end
  if t > self.done then self.done = t end
  xt_plan(self)
end

-- ---- rtc_exact: RTC at 32768 Hz / (PRESCALER + 1), 24 bits ---------------
-- (The Product Specification's RTC chapter as nrf_hw_models' NHW_RTC.c
-- models and quotes it.)
-- START, STOP, CLEAR, TRIGOVRFLW; TICK, OVRFLW, COMPARE[0-3], each only
-- while EVTEN or INTEN enables it; COUNTER, PRESCALER, CC.
local xr = {}
function xr.new(dev, args) return { ev = {} } end
-- The LFCLK's ticks are one grid for the machine, from its time 0 (the
-- clock is taken as running from reset): tick k is at ceil(k * hz /
-- 32768). START, STOP, CLEAR and TRIGOVRFLW take effect at the last tick
-- (NHW_RTC.c acts at once on that grid too; hardware, it says, takes
-- half a tick to a tick and a half), the prescaler restarting there: the counter is
-- `held` at grid tick g0 and one more every PRESCALER + 1 ticks.
-- PRESCALER is taken only while the RTC is stopped; a write while it runs
-- is dropped and reads back the old value (NHW_RTC.c keeps the written
-- value in the register and takes it up at the next START, CLEAR or
-- TRIGOVRFLW: not modelled).
local function xr_grid(self, t) return mulfloor(t, 32768, self.hz) end
local function xr_count(self, t) return self.held + (xr_grid(self, t) - self.g0) // (self.presc + 1) end  -- unmasked
local function xr_time(self, n) return mulceil(self.g0 + (n - self.held) * (self.presc + 1), self.hz, 32768) end
local function xr_value(self, t)
  if not self.run then return self.held end
  return xr_count(self, t) & 0xffffff
end
local function xr_plan(self)
  self.nx = nil
  if not self.run then return end
  local en = self.evten | self.inten
  local n0 = xr_count(self, self.done)
  local best
  if en & 1 ~= 0 then best = n0 + 1 end
  if en & 2 ~= 0 then
    local n = n0 - n0 % 0x1000000 + 0x1000000
    if not best or n < best then best = n end
  end
  for i = 0, 3 do
    if (en >> (16 + i) & 1) ~= 0 then
      local n = n0 - n0 % 0x1000000 + self.cc[i]
      if n <= n0 then n = n + 0x1000000 end
      if not best or n < best then best = n end
    end
  end
  if best then self.nx = xr_time(self, best) end
end
function xr.reset(self, dev)
  self.ev = {}; self.inten = 0; self.evten = 0
  self.run = false; self.g0 = 0; self.held = 0; self.done = 0
  self.presc = 0
  self.cc = { [0] = 0, 0, 0, 0 }
  self.nx = nil
end
function xr.next(self) return self.nx end
function xr.run(self, dev, t)
  local en = self.evten | self.inten
  local n = xr_count(self, t)
  local v = n & 0xffffff
  self.done = t
  -- Keep `held` small: the count so far becomes the base.
  self.g0 = self.g0 + (n - self.held) * (self.presc + 1); self.held = v
  if en & 1 ~= 0 then x_event(self, dev, 0x100) end
  if en & 2 ~= 0 and v == 0 then x_event(self, dev, 0x104) end
  for i = 0, 3 do
    if (en >> (16 + i) & 1) ~= 0 and self.cc[i] == v then x_event(self, dev, 0x140 + 4 * i) end
  end
  xr_plan(self)
end
function xr.task(self, dev, off, t)
  if off == 0x000 then
    if not self.run then self.run = true; self.g0 = xr_grid(self, t) end
  elseif off == 0x004 then
    if self.run then self.held = xr_value(self, t); self.run = false end
  elseif off == 0x008 or off == 0x00c then
    self.held = (off == 0x008) and 0 or 0xfffff0
    self.g0 = xr_grid(self, t)
  end
  if t > self.done then self.done = t end
  xr_plan(self)
end
function xr.reg_read(self, dev, w)
  if w == 0x340 or w == 0x344 or w == 0x348 then return self.evten
  elseif w == 0x504 then return xr_value(self, tnow(dev))
  elseif w == 0x508 then return self.presc
  elseif w >= 0x540 and w < 0x550 then return self.cc[(w - 0x540) // 4] end
end
function xr.reg_write(self, dev, w, v, t)
  if w == 0x340 then self.evten = v
  elseif w == 0x344 then self.evten = self.evten | v
  elseif w == 0x348 then self.evten = self.evten & ~v
  elseif w == 0x508 then if not self.run then self.presc = v & 0xfff; self.g0 = xr_grid(self, t) end
  elseif w >= 0x540 and w < 0x550 then self.cc[(w - 0x540) // 4] = v & 0xffffff
  else return end
  if t > self.done then self.done = t end
  xr_plan(self)
end
-- INTENSET/INTENCLR change what is generated too, from now on: an event
-- enabled after its time is not made up for.
function xr.touch(self, t)
  if t > self.done then self.done = t end
  xr_plan(self)
end

-- ---- radio: the nRF52 RADIO, BLE and Nordic 1 Mb/s and 2 Mb/s, IEEE 802.15.4 --
-- Its machine-file entry needs a packet port ("net": {}), the end of a
-- linked set's radio link; alone it transmits to nobody and hears nothing.
-- References: the nRF52840 Product Specification's RADIO chapter (the
-- states, the packet, the device address match, the bit counter);
-- Nordic's register-level model of it, nrf_hw_models' NHW_RADIO.c and
-- NHW_RADIO_timings.c (the revision firmware/build_radio_bsim.sh pins),
-- where the specification does not say when; the MDK's nrf52840.svd for
-- the reset values; Zephyr 3.7.1's radio_nrf52840.h for the times, which
-- are measured on the part.
-- Times at 1 Mb/s (at 2 in brackets). TXEN to the first bit on air: 40.9
-- us (40.0) with MODECNF0.RU fast, 130.3 (129.4) without, and 140.9
-- (144.9) without while the hardware's TIFS is in use (below); the last
-- 0.6 us of each is the transmit chain (READY and a transmitter's END
-- come that much before the air does). RXEN to READY: 40.3, 129.7,
-- 140.3 (40.3, 129.7, 144.8). A receiver's events 9.4 us (5.0) after the
-- air's. TXDISABLE 6 us (4), RXDISABLE none. The Nordic modes take the
-- BLE times of their rate.
-- TIFS is in use (NHW_RADIO_utils.c's nhwra_is_HW_TIFS_enabled) when the
-- ramp-up is not fast and SHORTS has END_DISABLE and DISABLED_TXEN or
-- DISABLED_RXEN. Then a DISABLED shortcut's ramp-up ends so that the
-- first bit is TIFS after the last bit on air of the packet before, as
-- the Bluetooth specification defines T_IFS and as NHW_RADIO.c's
-- maybe_prepare_TIFS times it -- from the air's end, not from a
-- receiver's END event a receive chain later (and never sooner than the
-- ramp-up takes); a receiver so enabled is ready 3 us before that. With
-- the fast ramp-up the shortcut enables at once and TIFS is not looked at.
-- The packet: preamble (PCNF0.PLEN: 8 or 16 bits), address (BALEN
-- base bytes and the prefix), S0 (0 or 8 bits), LENGTH (LFLEN bits), S1
-- (S1LEN bits), the payload, the CRC -- a stream of bits, S0 to the
-- payload least significant bit first or (PCNF1.ENDIAN) most significant
-- first, the CRC always most significant first; whitened from S0 on. In
-- RAM S0, LENGTH and S1 are a byte each.
-- PACKETPTR is read at START (NHW_RADIO.c's note 9: "PACKETPTR @ START");
-- a received packet's bytes are in RAM as they come, so that a handler of
-- ADDRESS, BCMATCH, DEVMATCH or PAYLOAD reads what has been received by
-- then. Events of a reception: ADDRESS a receive chain after the
-- address's last bit; DEVMATCH or DEVMISS when the 48 bits after S0,
-- LENGTH and S1 are in; PAYLOAD at the payload's last bit; END,
-- with CRCOK or CRCERROR, at the CRC's. RXCRC is the CRC received.
-- A frame on the link (docs/link.md): frequency (u16 MHz), mode (0: BLE 1
-- Mb/s, 1: BLE 2 Mb/s, 2: Nrf 1 Mb/s, 3: Nrf 2 Mb/s), flags (bit 0:
-- whitened; bits 1-3: address bytes; bits 4-7: preamble bytes), the tick
-- of the first preamble bit (u64); then the bits from the address on, as
-- sent, in bytes (the last padded). A receiver takes it when it has been
-- in RX on that frequency and mode since before the address began and one
-- of its enabled addresses is the frame's. The frequency is FREQUENCY as
-- START read it (NHW_RADIO_utils.c fills the request to the medium in
-- from the register when the reception, or the transmission, starts): a
-- write while receiving retunes the next START's. Two frames that overlap
-- on one frequency corrupt each other for a receiver on it, whichever came
-- first and whether or not the other was one it would take (CRCERROR):
-- every frame is remembered with its frequency while it is on air,
-- whatever the radio was tuned to when it came -- but for a frame whose
-- address ends after the other's END event: the link gives a frame at its
-- address, and the reception is over by then.
-- IEEE 802.15.4 (MODE 15, Ieee802154_250Kbit; M33 FT-12 stage 5), as
-- NHW_RADIO.c and NHW_RADIO_timings.c have it and Zephyr's nrf_802154
-- driver uses it. A byte is 32 us on air (two symbols of 16). TXEN to
-- the first bit 41 us with the fast ramp-up (40 and a transmit chain of
-- 1), RXEN to READY 40, a receiver's events 22 us after the air's,
-- TXDISABLE 21, RXDISABLE none. The frame: four bytes of preamble, the
-- SFD (the register, 0xa7 at reset) where a BLE frame has its address,
-- the PHR (LENGTH, PCNF0.LFLEN 8: the PSDU's bytes, with the FCS when
-- PCNF0.CRCINC), the PSDU, of which the last two bytes are the CRC as
-- CRCCNF says (the ITU-T polynomial, from 0, over the PSDU: CRCCNF.
-- SKIPADDR 2); not whitened. Events: FRAMESTART with ADDRESS -- a
-- transmitter's when the SFD is out, a receiver's a chain after the SFD's
-- last bit, where its SYNC is too (which only this mode's receptions
-- raise): NHW_RADIO.c's, whose note 22 says the hardware seems to give a
-- receiver's FRAMESTART at the PHR's end, 32 us later (see "Leaves out");
-- BCMATCH counted from
-- there, and again where a handler moves BCC on while the counter runs
-- (the driver reads the frame control field, then the addresses); a
-- received PSDU is followed in RAM by its LQI, as the hardware puts it in
-- the place of the FCS' second byte + 1: args.rssi as EDSAMPLE has it.
-- A receiver takes a frame when it was in RX on its frequency by 104 us
-- into the preamble (NHW_RADIO_timings.c: two symbols of preamble and the
-- SFD are enough to synchronise) and its SFD is the register's. A frame
-- is given to the other radios 24 us after its first bit, not at its
-- ADDRESS (rd_hear): its energy is on the channel from then, for CCASTART
-- and EDSTART. CCASTART, in RXIDLE only: 128 us (eight symbols), four
-- samples 32 us apart of what is on air on the frequency at args.rssi --
-- CCACTRL.CCAMODE Ed (energy, of any mode, over CCAEDTHRES - 92 dBm),
-- Carrier (an 802.15.4 frame), And, Or (which end at the first carrier
-- found) and EdModeTest1 (ends at the first energy) -- then CCAIDLE or
-- CCABUSY with their shortcuts (CCAIDLE_TXEN: the frame's first bit 41 us
-- after the assessment's end); CCASTOP ends one with CCASTOPPED. EDSTART:
-- 128 us times EDCNT + 1, EDSAMPLE the highest level found (92 - the dBm
-- below zero, 0 for none), EDEND; EDSTOP with EDSTOPPED. While either
-- runs the radio receives nothing and TXEN, RXEN and START wait for
-- nothing: they are ignored, as NHW_RADIO.c does not model them there.
-- Frames of different modes on one frequency corrupt each other like any
-- two (a BLE frame under an 802.15.4 one is CRCERROR for both
-- receivers), and are energy for each other's CCA but never a carrier.
-- Leaves out: the Coded PHY and Nrf_250Kbit (TXEN or RXEN in one of them
-- is a plugin error naming the mode: the machine stops there instead of
-- waiting for an END that would never come -- but under a fuzz input,
-- where the enable is ignored and logged once, see rd_enable), CTE, RSSI
-- other than args.rssi (RSSISAMPLE, default 50: -50 dBm), a transmission
-- cut short by DISABLE (it is on the link whole from START), a LENGTH
-- field wider than 8 bits (one byte of it in RAM); of 802.15.4 the MAC
-- header match (MHRMATCHCONF, MHRMATCHMAS: storage, logged once, no
-- MHRMATCH event), CCACTRL.CCACORRTHRES and CCACORRCNT (a carrier is a
-- frame of the mode on the frequency, however strong), the slow ramp-up's
-- times (taken as the fast one's plus 90 us; nothing run against them),
-- a frame's LQI by its quality (all are args.rssi's); a receiver's
-- FRAMESTART at the PHR's end (it is at the SFD's, with ADDRESS, as the
-- reference model's: what FRAMESTART_BCSTART counts from on the part was
-- not established, and nrf_802154 starts the counter from ADDRESS);
-- CCASTART and EDSTART outside RxIdle (ignored, logged once); the energy
-- of a frame that is not 802.15.4 before the link gives it, which is at
-- its ADDRESS and a receive chain later (49.4 us after the first bit at
-- 1 Mb/s, 29 at 2): a CCA or ED whose last sample is in such a frame's
-- first 17.4 us (none at 2 Mb/s) ends before the frame is known and
-- does not find it. An 802.15.4 frame is given 24 us after its first
-- bit, before any sample's assessment can end.
-- Where this is not nrf_hw_models (M33 FT-12, the second proofreading):
-- the ramp-up at 2 Mb/s while the hardware's TIFS is in use is Zephyr's
-- measured 144.9 and 144.8 us (radio_nrf52840.h), NHW_RADIO_timings.c
-- has 140; PCNF1.ENDIAN Big has no reference run behind it (NHW_RADIO
-- supports only Little; the test's packet is packed by the test);
-- TASKS_TXEN in TXDISABLE or RXDISABLE is ignored there as here, but
-- there with a warning.
local xd = {}
local RD = { DISABLED = 0, RXRU = 1, RXIDLE = 2, RX = 3, RXDISABLE = 4,
             TXRU = 9, TXIDLE = 10, TX = 11, TXDISABLE = 12 }
-- MODE to the link's mode; the link's mode to its rate (0: 1 Mb/s, 1: 2).
local RD_LINKMODE = { [0] = 2, [1] = 3, [3] = 0, [4] = 1, [15] = 4 }
local RD_RATE = { [0] = 0, 1, 0, 1, 2 }
local RD_MODENAME = { [2] = "Nrf_250Kbit", [5] = "Ble_LR125Kbit", [6] = "Ble_LR500Kbit" }
-- ns: [rate] = { fast, with the hardware's TIFS, without }: TXEN to air,
-- RXEN to READY; the chains; TX disable; a bit. Rate 2 is IEEE 802.15.4.
local RD_TXRU = { [0] = { 40900, 140900, 130300 }, { 40000, 144900, 129400 }, { 41000, 131000, 130000 } }
local RD_RXRU = { [0] = { 40300, 140300, 129700 }, { 40300, 144800, 129700 }, { 40000, 130000, 129000 } }
local RD_TXCHAIN = { [0] = 600, 600, 1000 }
local RD_RXCHAIN = { [0] = 9400, 5000, 22000 }
local RD_TXDIS = { [0] = 6000, 4000, 21000 }
local RD_BIT = { [0] = 1000, 500, 4000 }
local RD_PRE = { [0] = 1, 2, 4, 1 }         -- PCNF0.PLEN to preamble bytes
local RD_154 = 4                            -- the link's mode of IEEE 802.15.4
-- A 15.4 frame is given to the other radios this long after its first bit
-- (the link's `min_sync_ns`), not at its ADDRESS: energy for CCA and ED.
local RD_NOTICE = 24000
-- No frame's ADDRESS is longer after its first bit than this (a Nordic
-- frame's five address bytes at 1 Mb/s: 48 us), so one heard later did
-- not begin more than this before one heard earlier.
local RD_SYNCMAX = 64000
local RD_SYMBOL = 16000                     -- an 802.15.4 symbol
-- ED, the LQI and CCACTRL.CCAEDTHRES are dBm + this (the Product
-- Specification's ED_RSSIOFFS, negated): 92 on the nRF52840 and 52820,
-- 93 on the nRF52833 and 5340 -- hal_nordic's
-- nrf_802154_nrfx_addons.h, which is what the firmware converts with;
-- nrf_hw_models' nrf52_bsim is a 52833. args.ed_rssioffs says another.
local RD_EDOFFS = 92

function xd.new(dev, args)
  -- Without a packet port the calls are errors: ask once.
  local self = { ev = {}, rssi = math.tointeger(args.rssi) or 50, has_port = pcall(dev.net_recv, dev) }
  -- Only when asked for: a default machine's state has neither field.
  local offs = math.tointeger(args.ed_rssioffs)
  if offs and offs ~= RD_EDOFFS then self.edoffs = offs end
  -- args.log (a name): a line on the log for each clear channel
  -- assessment and energy detection (its first and last tick and what it
  -- found), each TXEN, and each IEEE 802.15.4 frame on the frequency at
  -- its SFD (taken or not): what the air does not show
  -- (tests/firmware/link_154_check.py reads them).
  if type(args.log) == "string" and args.log ~= "" then self.logtag = args.log end
  return self
end
function xd.reset(self, dev)
  self.ev = {}; self.inten = 0
  self.regs = {}
  self.regs[0x508] = 2                      -- FREQUENCY
  self.regs[0x518] = 0                      -- PCNF1
  self.regs[0x524] = 0; self.regs[0x528] = 0
  self.regs[0x534] = 0; self.regs[0x538] = 0; self.regs[0x53c] = 0
  self.regs[0x554] = 0x40                   -- DATAWHITEIV
  self.regs[0x650] = 0x200                  -- MODECNF0
  self.regs[0x660] = 0xa7                   -- SFD
  self.regs[0x66c] = 0x052d0000             -- CCACTRL
  self.regs[0xffc] = 1                      -- POWER
  self.regs[0x510] = 0
  self.st = RD.DISABLED
  self.mode = 2                             -- the link's mode, read at TXEN and RXEN
  self.ptr = 0                              -- PACKETPTR as START read it
  self.q = {}                               -- {t, kind, frame?} by time
  self.rxp = nil                            -- the frame being received
  self.heard = {}                           -- {first tick, last tick, MHz, mode} of the frames on air lately
  self.cca = nil                            -- a CCA or ED under way (rd_measure)
  self.bc = nil                             -- the bit counter runs: the tick it counts from
  self.rx_since = 0
  self.rxmhz = nil                          -- the frequency listened on, as START read it
  self.tifs_arm = false                     -- END came under the hardware's TIFS: DISABLED turns the radio
  self.refused = false
  self.air_end = nil                        -- the last packet's last bit on air (TIFS counts from it)
  self.addr_t = nil                         -- the last ADDRESS (the bit counter's start)
end
local function rd_reg(self, w) return self.regs[w] or 0 end
local function rd_ticks(self, ns) return ns * self.hz // 1000000000 end
local function rd_mode(self) return RD_LINKMODE[rd_reg(self, 0x510) & 0xf] end
local function rd_mhz(self)
  local f = rd_reg(self, 0x508)
  return ((f >> 8) & 1 ~= 0 and 2360 or 2400) + (f & 0x7f)
end
local function rd_push(self, t, kind, frame)
  local q = self.q
  local i = #q + 1
  while i > 1 and q[i - 1][1] > t do i = i - 1 end
  local e = { t, kind, frame }
  table.insert(q, i, e)
  return e
end
local function rd_drop(self, kinds)
  local q, out = self.q, {}
  for _, e in ipairs(q) do if not kinds[e[2]] then out[#out + 1] = e end end
  self.q = out
end
local RD_OWN = { ready = true, txaddr = true, txpayload = true, txend = true, rxdev = true, rxpayload = true, rxend = true,
                 bcmatch = true, disabled = true, ccaend = true }
local RD_RXEV = { rxdev = true, rxpayload = true, rxend = true, bcmatch = true }

-- Bits, in air order.
local function bits_put(b, v, n, msb)
  if msb then for i = n - 1, 0, -1 do b[#b + 1] = (v >> i) & 1 end
  else for i = 0, n - 1 do b[#b + 1] = (v >> i) & 1 end end
end
local function bits_of(s)
  local b = {}
  for i = 1, #s do
    local c = s:byte(i)
    for k = 0, 7 do b[#b + 1] = (c >> k) & 1 end
  end
  return b
end
local function bits_pack(b)
  local out = {}
  for i = 1, #b, 8 do
    local c = 0
    for k = 0, 7 do c = c | ((b[i + k] or 0) << k) end
    out[#out + 1] = string.char(c)
  end
  return table.concat(out)
end
-- n bits from position pos (missing ones read 0); whether all were there.
local function bits_get(b, pos, n, msb)
  local v = 0
  if msb then for i = 0, n - 1 do v = (v << 1) | (b[pos + i] or 0) end
  else for i = 0, n - 1 do v = v | ((b[pos + i] or 0) << i) end end
  return v, pos + n - 1 <= #b
end
-- The 7-bit whitening register (x^7 + x^4 + 1), started from DATAWHITEIV
-- with bit 6 set; one sequence from S0 to the CRC's last bit.
local function rd_whiten(iv, b, from)
  local lfsr = (iv & 0x3f) | 0x40
  for i = from, #b do
    local o = lfsr & 1
    b[i] = b[i] ~ o
    lfsr = lfsr >> 1
    if o ~= 0 then lfsr = lfsr ~ 0x44 end
  end
end
-- The CRC over bits from..to of b: CRCCNF.LEN bytes wide, CRCPOLY, CRCINIT.
local function rd_crc(self, b, from, to)
  local len = rd_reg(self, 0x534) & 3
  if len == 0 then return 0, 0 end
  local width = 8 * len
  local mask = (1 << width) - 1
  local poly = rd_reg(self, 0x538) & mask
  local crc = rd_reg(self, 0x53c) & mask
  for i = from, to do
    local top = (crc >> (width - 1)) & 1
    crc = (crc << 1) & mask
    if top ~= (b[i] or 0) then crc = crc ~ poly end
  end
  return crc, len
end
-- Logical address n (0-7) as it is on air: BALEN base bytes, then the prefix.
local function rd_address(self, n)
  local balen = (rd_reg(self, 0x518) >> 16) & 7
  if balen > 4 then balen = 4 end
  local base = rd_reg(self, (n == 0) and 0x51c or 0x520)
  local prefix = (rd_reg(self, (n < 4) and 0x524 or 0x528) >> (8 * (n & 3))) & 0xff
  local t = {}
  for i = 1, balen do t[i] = string.char((base >> (8 * (4 - balen + i - 1))) & 0xff) end
  t[#t + 1] = string.char(prefix)
  return table.concat(t)
end
-- PCNF0, PCNF1 and CRCCNF as a packet needs them.
local function rd_cfg(self)
  local p0, p1, cc = rd_reg(self, 0x514), rd_reg(self, 0x518), rd_reg(self, 0x534)
  local c = { lflen = p0 & 0xf, s0len = (p0 >> 8) & 1, s1len = (p0 >> 16) & 0xf,
              pre = RD_PRE[(p0 >> 24) & 3],
              maxlen = p1 & 0xff, statlen = (p1 >> 8) & 0xff,
              msb = (p1 >> 24) & 1 ~= 0, white = (p1 >> 25) & 1 ~= 0,
              crclen = cc & 3, skip = (cc >> 8) & 3 ~= 0,
              -- CRCINC: LENGTH counts the CRC; SKIPADDR Ieee802154: the
              -- CRC begins after the length field.
              crcinc = (p0 >> 26) & 1 ~= 0, skiphdr = (cc >> 8) & 3 == 2 }
  c.s1ram = (p0 >> 20) & 1 ~= 0 or c.s1len > 0
  c.hbits = 8 * c.s0len + c.lflen + c.s1len
  c.hram = c.s0len + ((c.lflen > 0) and 1 or 0) + (c.s1ram and 1 or 0)
  return c
end
-- The payload's bytes for a LENGTH field (MAXLEN is compared with the
-- length less the CRC: NHW_RADIO.c's note 10).
local function rd_plen(c, length)
  local n = length + c.statlen
  if c.crcinc then n = n - c.crclen; if n < 0 then n = 0 end end
  return math.min(n, c.maxlen)
end
-- The address on air: the SFD in 802.15.4, else logical address n.
local function rd_sfd(self) return string.char(rd_reg(self, 0x660) & 0xff) end
-- The level every frame is heard at, in ED and LQI units.
local function rd_edlevel(self)
  local v = (self.edoffs or RD_EDOFFS) - self.rssi
  return v < 0 and 0 or v > 255 and 255 or v
end

local rd_task
local function rd_event(self, dev, off) x_event(self, dev, off) end

-- START in TXIDLE: the packet from RAM onto the link.
local function rd_start_tx(self, dev, t)
  local mode = self.mode
  local rate = RD_RATE[mode]
  self.st = RD.TX
  local c = rd_cfg(self)
  local ptr = self.ptr
  local hdr = dev:mem_read(ptr, c.hram) or string.rep("\0", c.hram)
  local pos = 1
  local s0, length, s1 = 0, 0, 0
  if c.s0len == 1 then s0 = hdr:byte(1); pos = 2 end
  if c.lflen > 0 then length = hdr:byte(pos) & ((1 << c.lflen) - 1); pos = pos + 1 end
  if c.s1ram then s1 = hdr:byte(pos) & ((1 << c.s1len) - 1) end
  local plen = rd_plen(c, length)
  local payload = ""
  if plen > 0 then payload = dev:mem_read(ptr + c.hram, plen) or string.rep("\0", plen) end
  local addr = mode == RD_154 and rd_sfd(self) or rd_address(self, rd_reg(self, 0x52c) & 7)
  local b = bits_of(addr)
  local na = #b
  if c.s0len == 1 then bits_put(b, s0, 8, c.msb) end
  bits_put(b, length, c.lflen, c.msb)
  bits_put(b, s1, c.s1len, c.msb)
  for i = 1, plen do bits_put(b, payload:byte(i), 8, c.msb) end
  local crc = rd_crc(self, b, c.skiphdr and na + c.hbits + 1 or c.skip and na + 1 or 1, #b)
  bits_put(b, crc, 8 * c.crclen, true)
  if c.white then rd_whiten(rd_reg(self, 0x554), b, na + 1) end
  local bit = RD_BIT[rate]
  local sync = rd_ticks(self, (8 * c.pre + na) * bit)
  local total = rd_ticks(self, (8 * c.pre + #b) * bit)
  if self.has_port then
    local flags = (c.white and 1 or 0) | (#addr << 1) | (c.pre << 4)
    dev:net_send(string.pack("<I2BBI8", rd_mhz(self), mode, flags, t + rd_ticks(self, RD_TXCHAIN[rate])) .. bits_pack(b))
  end
  rd_push(self, t + sync, "txaddr")
  rd_push(self, rd_ticks(self, (8 * c.pre + #b - 8 * c.crclen) * bit) + t, "txpayload")
  rd_push(self, t + total, "txend")
end

-- The bytes of the packet being received that are in by `t`, into RAM.
local function rd_rx_flush(self, dev, t, all)
  local p = self.rxp
  if not p then return end
  local n = #p.ram
  if not all then
    -- The bits whose last tick (rd_ticks of their end) is t or before.
    local bits = cdiv((t - p.t0 + 1) * 1000000000, self.hz * p.bit) - 1
    if bits >= p.hbits then n = math.min(n, p.hram + (bits - p.hbits) // 8)
    else
      -- S0, LENGTH and S1 each when its own bits are in.
      n = 0
      if p.s0bits > 0 and bits >= p.s0bits then n = 1 end
      if p.lflen > 0 and bits >= p.s0bits + p.lflen then n = n + 1 end
    end
  end
  if n > p.wrote then
    dev:mem_write(p.ptr + p.wrote, p.ram:sub(p.wrote + 1, n))
    p.wrote = n
  end
end

-- A frame on air from a0 to a1 against the samples of the CCA or ED c,
-- known at `now`. A CCA that ends at what it finds (CCAMODE with a
-- carrier at an 802.15.4 frame, EdModeTest1 at energy over the threshold:
-- the phy's stop_when_found) ends at that sample -- or at `now`, when the
-- link gave the frame after it (up to RD_NOTICE after its first bit, a
-- BLE frame at its address).
local function rd_sample(self, c, a0, a1, mode, now)
  local step = rd_ticks(self, 2 * RD_SYMBOL)
  for k = 0, c.n - 1 do
    local x = c.t0 + k * step
    if x >= c.t1 then break end
    if a0 <= x and x < a1 then
      c.energy = true
      if mode == RD_154 then c.carrier = true end
      if (c.early == 1 and mode == RD_154) or c.early == 2 then
        local at = x < now and now or x
        if at < c.t1 then
          c.t1 = at
          rd_drop(self, { ccaend = true })
          rd_push(self, at, "ccaend")
        end
      end
      break
    end
  end
end

-- A frame is on its frequency from a0 to a1, whoever it is for: remembered
-- with its frequency (whatever this radio is tuned to now: it may be on
-- that one, receiving, before the frame is over), and counted against
-- the reception under way, the 802.15.4 frames still waiting for their
-- SFD, and the samples of a CCA or ED under way. Whether a frame heard
-- before it overlaps it there.
local function rd_hear(self, a0, a1, mhz, mode, now)
  local keep, hit = {}, false
  local floor = a0 - rd_ticks(self, RD_SYNCMAX)
  if self.rxp and self.rxp.a0 < floor then floor = self.rxp.a0 end
  for _, h in ipairs(self.heard) do
    if h[2] > floor then keep[#keep + 1] = h end
    if h[3] == mhz and h[2] > a0 and h[1] < a1 then hit = true end
  end
  keep[#keep + 1] = { a0, a1, mhz, mode }
  self.heard = keep
  local p = self.rxp
  if p and p.mhz == mhz and p.a1 > a0 and a1 > p.a0 then p.bad = true end
  for _, e in ipairs(self.q) do
    if e[2] == "air" and e[4] and e[6] == mhz and e[5] > a0 and a1 > e[4] then e[7] = true end
  end
  local c = self.cca
  if c and c.mhz == mhz then rd_sample(self, c, a0, a1, mode, now) end
  return hit
end

-- A frame's ADDRESS at this receiver, at t (the air's plus the chain).
-- An 802.15.4 frame was heard when the link gave it (xd.pull), `bad` by
-- then or since; any other is heard here.
local function rd_say(self, dev, fmt, ...)
  dev:log("radio " .. self.logtag .. " " .. string.format(fmt, ...))
end
local function rd_air(self, dev, t, frame, bad)
  local mhz, fmode, flags = string.unpack("<I2BB", frame)
  local rate = RD_RATE[fmode] or 0
  local bit = RD_BIT[rate]
  local alen, pre = (flags >> 1) & 7, flags >> 4
  -- 0: the mode's own -- BLE's four address bytes and one or two of
  -- preamble; IEEE 802.15.4's SFD and four (linkset.zig's syncNs).
  if alen == 0 then alen = fmode == RD_154 and 1 or 4 end
  if pre == 0 then pre = fmode == RD_154 and 4 or rate + 1 end
  local at = t - rd_ticks(self, RD_RXCHAIN[rate])
  local a0 = at - rd_ticks(self, 8 * (pre + alen) * bit)
  local a1 = at + rd_ticks(self, 8 * (#frame - 12 - alen) * bit)
  local hit = bad
  if fmode ~= RD_154 then hit = rd_hear(self, a0, a1, mhz, fmode, t) end
  local say = self.logtag and fmode == RD_154 and mhz == rd_mhz(self)
  if self.rxp or self.st ~= RD.RX or fmode ~= self.mode or mhz ~= self.rxmhz then
    if say then rd_say(self, dev, "sfd %d missed", a0) end
    return
  end
  local c = rd_cfg(self)
  local addr = frame:sub(13, 12 + alen)
  local match
  if fmode == RD_154 then
    -- In RX no later than 104 us after the first bit: the modem syncs on
    -- the last three preamble symbols (NHW_RADIO_utils.c's pre_trunc).
    if self.rx_since > a0 + rd_ticks(self, 104000) or addr ~= rd_sfd(self) then
      if say then rd_say(self, dev, "sfd %d missed", a0) end
      return
    end
    if say then rd_say(self, dev, "sfd %d taken", a0) end
    match = 0
  else
    -- In RX before the address began (the preamble may be half heard).
    if self.rx_since > at - rd_ticks(self, 8 * alen * bit) then return end
    local en = rd_reg(self, 0x530)
    for n = 0, 7 do
      if (en >> n) & 1 ~= 0 and rd_address(self, n) == addr then match = n; break end
    end
    if not match then return end
  end
  local b = bits_of(frame:sub(13 + alen))
  if c.white then rd_whiten(rd_reg(self, 0x554), b, 1) end
  local pos = 1
  local s0, length, s1 = 0, 0, 0
  if c.s0len == 1 then s0 = bits_get(b, 1, 8, c.msb); pos = 9 end
  length = bits_get(b, pos, c.lflen, c.msb)
  s1 = bits_get(b, pos + c.lflen, c.s1len, c.msb)
  local plen = rd_plen(c, length)
  local pay = {}
  for i = 1, plen do pay[i] = string.char((bits_get(b, c.hbits + 8 * i - 7, 8, c.msb))) end
  local payload = table.concat(pay)
  local nb = c.hbits + 8 * plen
  local got, whole = bits_get(b, nb + 1, 8 * c.crclen, true)
  local crc
  if c.skiphdr then crc = rd_crc(self, b, c.hbits + 1, nb)
  elseif c.skip then crc = rd_crc(self, b, 1, nb)
  else
    local ab = bits_of(addr)
    for i = 1, nb do ab[#ab + 1] = b[i] or 0 end
    crc = rd_crc(self, ab, 1, #ab)
  end
  -- What goes to RAM: S0, LENGTH, S1 (a byte each, as PCNF0 has them), the
  -- payload; in 802.15.4 one byte more, the LQI.
  local ram = (c.s0len == 1) and string.char(s0) or ""
  if c.lflen > 0 then ram = ram .. string.char(length & 0xff) end
  if c.s1ram then ram = ram .. string.char(s1) end
  ram = ram .. payload
  if fmode == RD_154 then ram = ram .. string.char(rd_edlevel(self)) end
  self.rxp = { ram = ram, ok = whole and got == crc, crc = got, match = match, bad = hit,
               s0 = s0, payload = payload, ptr = self.ptr, wrote = 0, t0 = t, bit = bit,
               hbits = c.hbits, hram = c.hram, a0 = a0, a1 = a1, mhz = mhz,
               s0bits = 8 * c.s0len, lflen = c.lflen }
  self.regs[0x408] = match
  self.addr_t = t
  if fmode ~= RD_154 and rd_reg(self, 0x640) & 0xff ~= 0 and plen >= 6 then
    rd_push(self, t + rd_ticks(self, (c.hbits + 48) * bit), "rxdev")
  end
  rd_push(self, t + rd_ticks(self, nb * bit), "rxpayload")
  rd_push(self, t + rd_ticks(self, (nb + 8 * c.crclen) * bit), "rxend")
  local sh = rd_reg(self, 0x200)
  -- SYNC and FRAMESTART with ADDRESS, in every mode (NHW_RADIO.c's notes
  -- 18 and 22: the part gives SYNC during the preamble and, receiving,
  -- FRAMESTART after the PHR).
  rd_event(self, dev, 0x168)                                    -- SYNC
  rd_event(self, dev, 0x104)                                    -- ADDRESS
  if sh & 0x10 ~= 0 then rd_task(self, dev, 0x014, t) end        -- ADDRESS_RSSISTART
  if sh & 0x40 ~= 0 then rd_task(self, dev, 0x01c, t) end        -- ADDRESS_BCSTART
  rd_event(self, dev, 0x138)                                    -- FRAMESTART
  if sh & 0x4000 ~= 0 then rd_task(self, dev, 0x01c, t) end      -- FRAMESTART_BCSTART
end

-- DACNF's device address match on a received advertising PDU.
local function rd_devmatch(self, dev, p)
  local dacnf = rd_reg(self, 0x640)
  local lo = string.unpack("<I4", p.payload)
  local hi = string.unpack("<I2", p.payload, 5)
  local txadd = (p.s0 >> 6) & 1
  for i = 0, 7 do
    if (dacnf >> i) & 1 ~= 0 and rd_reg(self, 0x600 + 4 * i) == lo and (rd_reg(self, 0x620 + 4 * i) & 0xffff) == hi
       and ((dacnf >> (8 + i)) & 1) == txadd then
      self.regs[0x410] = i
      rd_event(self, dev, 0x114)
      return
    end
  end
  rd_event(self, dev, 0x118)
end

-- The hardware's TIFS is in use: no fast ramp-up, END_DISABLE and a
-- DISABLED shortcut (nhwra_is_HW_TIFS_enabled).
local function rd_hwtifs(self)
  local sh = rd_reg(self, 0x200)
  return rd_reg(self, 0x650) & 1 == 0 and sh & 2 ~= 0 and sh & 0xc ~= 0
end
-- What the model cannot do. Under a fuzz input the write may be the
-- input's doing, and an error would end the campaign (a plugin error is
-- the model's fault, not a finding): the task is refused, said once, and
-- the radio stays as it is -- a guest that waits for the event runs to
-- its budget, a hang like any other. In any other run the machine stops
-- here, saying why.
local function rd_refuse(self, dev, msg, what)
  if dev:fuzz_active() then
    if not self.refused then self.refused = true; dev:log(msg .. ": " .. what .. " is ignored (a fuzz input is given)") end
    return
  end
  error(msg, 0)
end
local function rd_enable(self, dev, t, tx, short)
  local m = rd_mode(self)
  if not m then
    local n = rd_reg(self, 0x510) & 0xf
    rd_refuse(self, dev, string.format(
      "radio: MODE %d (%s) is not modelled: BLE and Nordic 1 Mb/s and 2 Mb/s and IEEE 802.15.4 are", n, RD_MODENAME[n] or "reserved"),
      "the enable")
    return
  end
  self.mode = m
  if tx and self.logtag then rd_say(self, dev, "txen %d", t) end
  local rate = RD_RATE[m]
  local fast = rd_reg(self, 0x650) & 1 ~= 0
  local tifs = rd_hwtifs(self)
  -- The turn itself takes the bare ramp-up at least; any other enable
  -- while TIFS is in use takes the longer one.
  local k = fast and 1 or (tifs and not short) and 2 or 3
  local ru
  if tx then ru = rd_ticks(self, RD_TXRU[rate][k] - RD_TXCHAIN[rate]) else ru = rd_ticks(self, RD_RXRU[rate][k]) end
  local ready = t + ru
  if short and tifs and self.air_end then
    local at = self.air_end + rd_ticks(self, (rd_reg(self, 0x544) & 0x3ff) * 1000)
    if tx then at = at - rd_ticks(self, RD_TXCHAIN[rate]) else at = at - rd_ticks(self, 3000) end
    if at > ready then ready = at end
  end
  self.st = tx and RD.TXRU or RD.RXRU
  rd_push(self, ready, "ready")
end

-- A frame's level against CCACTRL.CCAEDTHRES.
local function rd_over(self, ctl) return -self.rssi >= ((ctl >> 8) & 0xff) - (self.edoffs or RD_EDOFFS) end
-- CCASTART (ed false) or EDSTART in RXIDLE: the medium sampled now and
-- every two symbols, four times in the eight symbols of a CCA or of one
-- ED round (NHW_RADIO_utils.c's nhwra_prep_cca_request and the phy's
-- f_cca_meas); the answer at the end. STATE stays RxIdle (NHW's does).
local function rd_measure(self, dev, t, ed)
  if self.st ~= RD.RXIDLE or self.cca then
    -- Ignored (NHW_RADIO.c warns: "It will be ignored. Expect problems").
    if not self.cca_said then
      self.cca_said = true
      dev:log(string.format("radio: %s in state %d%s: ignored (it measures in RxIdle only); said once",
        ed and "EDSTART" or "CCASTART", self.st, self.cca and ", a measurement under way" or ""))
    end
    return
  end
  if rd_mode(self) ~= RD_154 then
    rd_refuse(self, dev, string.format("radio: %s in MODE %d: clear channel assessment and energy detection are modelled in IEEE 802.15.4 only",
      ed and "EDSTART" or "CCASTART", rd_reg(self, 0x510) & 0xf), "the task")
    return
  end
  local rounds = ed and (rd_reg(self, 0x664) & 0x1fffff) + 1 or 1
  local ctl = rd_reg(self, 0x66c)
  local m = ctl & 7
  if not ed and m > 4 then
    rd_refuse(self, dev, string.format("radio: CCASTART with CCACTRL.CCAMODE %d: not a mode of the nRF52840's", m), "the task")
    return
  end
  local early = 0
  if not ed and m >= 1 and m <= 3 then early = 1
  elseif not ed and m == 4 and rd_over(self, ctl) then early = 2 end
  local c = { t0 = t, t1 = t + rounds * rd_ticks(self, 8 * RD_SYMBOL), n = 4 * rounds, mhz = rd_mhz(self),
              ed = ed, early = early, energy = false, carrier = false, ctl = ctl }
  self.cca = c
  rd_push(self, c.t1, "ccaend")
  for _, h in ipairs(self.heard) do
    if h[3] == c.mhz then rd_sample(self, c, h[1], h[2], h[4], t) end
  end
end
-- A CCA's answer (NHW_RADIO.c's CCA_handle_end_response): the threshold
-- is CCACTRL's as CCASTART read it (it is in the request to the medium
-- there, and a write while the assessment runs changes the next one);
-- CCAMODE is read again here, at the end, as NHW reads it -- but for
-- where the assessment ends early, which the request decided.
local function rd_busy(self, c)
  local over = c.energy and rd_over(self, c.ctl)
  local m = rd_reg(self, 0x66c) & 7
  if m == 1 then return c.carrier end
  if m == 2 then return c.carrier and over end
  if m == 3 then return c.carrier or over end
  return over
end

rd_task = function(self, dev, off, t)
  local st = self.st
  if off == 0x000 or off == 0x004 then                           -- TXEN, RXEN
    -- From DISABLED, and from TXIDLE and RXIDLE (NHW_RADIO.c takes the
    -- three; in any other state the task is ignored, and so it is while
    -- a CCA or ED runs).
    if self.cca then return end
    if st == RD.DISABLED or st == RD.TXIDLE or st == RD.RXIDLE then
      if off == 0x004 then self.tifs_arm = false end
      rd_enable(self, dev, t, off == 0x000, false)
    end
  elseif off == 0x008 then                                       -- START
    if st == RD.TXIDLE then
      self.ptr = rd_reg(self, 0x504)
      rd_start_tx(self, dev, t)
    elseif st == RD.RXIDLE and not self.cca then
      self.ptr = rd_reg(self, 0x504)
      self.rxmhz = rd_mhz(self)
      self.st = RD.RX; self.rx_since = t; self.rxp = nil
    end
  elseif off == 0x00c then                                       -- STOP
    if st == RD.TX then self.st = RD.TXIDLE; rd_drop(self, { txaddr = true, txpayload = true, txend = true })
    elseif st == RD.RX then self.st = RD.RXIDLE; self.rxp = nil; self.bc = nil; rd_drop(self, RD_RXEV)
    elseif self.cca then self.cca = nil; rd_drop(self, { ccaend = true }) end   -- no CCASTOPPED, no EDSTOPPED (NHW)
  elseif off == 0x010 then                                       -- DISABLE
    -- Already on its way down: the ramp-down under way goes on.
    if st == RD.TXDISABLE or st == RD.RXDISABLE then return end
    rd_drop(self, RD_OWN)
    self.rxp = nil
    self.cca = nil
    self.bc = nil
    self.tifs_arm = false
    if st == RD.DISABLED then
      rd_event(self, dev, 0x110)
    elseif st >= RD.TXRU then
      self.st = RD.TXDISABLE
      rd_push(self, t + rd_ticks(self, RD_TXDIS[RD_RATE[self.mode]]), "disabled")
    else
      self.st = RD.RXDISABLE
      rd_push(self, t, "disabled")
    end
  elseif off == 0x014 then                                       -- RSSISTART
    self.regs[0x548] = self.rssi
    rd_event(self, dev, 0x11c)
  elseif off == 0x01c then                                       -- BCSTART
    rd_drop(self, { bcmatch = true })
    if self.addr_t and (self.st == RD.RX or self.st == RD.TX) then
      self.bc = self.addr_t
      local bt = self.addr_t + rd_ticks(self, rd_reg(self, 0x560) * RD_BIT[RD_RATE[self.mode]])
      if bt >= t then rd_push(self, bt, "bcmatch") end
    end
  elseif off == 0x020 then                                       -- BCSTOP
    self.bc = nil
    rd_drop(self, { bcmatch = true })
  elseif off == 0x024 then                                       -- EDSTART
    rd_measure(self, dev, t, true)
  elseif off == 0x02c then                                       -- CCASTART
    rd_measure(self, dev, t, false)
  elseif off == 0x028 or off == 0x030 then                       -- EDSTOP, CCASTOP
    local c = self.cca
    if c and c.ed == (off == 0x028) then
      self.cca = nil
      rd_drop(self, { ccaend = true })
      rd_event(self, dev, c.ed and 0x140 or 0x14c)               -- EDSTOPPED, CCASTOPPED
    end
  end
end
xd.task = function(self, dev, off, t) rd_task(self, dev, off, t) end

function xd.next(self)
  local e = self.q[1]
  return e and e[1] or nil
end
-- The port's arrivals wake the model by timer 15 (the link arms it); the
-- model keeps timer 0 at the next frame's tick too, so one already queued
-- behind the one just taken is not missed.
function xd.wake(self, dev) return self.has_port and dev:net_next() or nil end
function xd.pull(self, dev, now)
  while self.has_port and dev:net_pending() do
    local frame, at = dev:net_recv()
    if not frame then break end
    if #frame >= 13 and frame:byte(3) == RD_154 then
      -- Given RD_NOTICE after its first bit: on air from then, for CCA,
      -- ED and collisions; its SFD, where it may be taken, a preamble
      -- and a receive chain later.
      local mhz, _, flags = string.unpack("<I2BB", frame)
      local bit = RD_BIT[2]
      local alen, pre = (flags >> 1) & 7, flags >> 4
      if alen == 0 then alen = 1 end
      if pre == 0 then pre = 4 end
      local a0 = (at or now) - rd_ticks(self, RD_NOTICE)
      local sfd = a0 + rd_ticks(self, 8 * (pre + alen) * bit)
      local a1 = sfd + rd_ticks(self, 8 * (#frame - 12 - alen) * bit)
      local hit = rd_hear(self, a0, a1, mhz, RD_154, at or now)
      local e = rd_push(self, sfd + rd_ticks(self, RD_RXCHAIN[2]), "air", frame)
      e[4], e[5], e[6], e[7] = a0, a1, mhz, hit
    elseif #frame >= 13 then
      rd_push(self, (at or now) + rd_ticks(self, RD_RXCHAIN[RD_RATE[frame:byte(3)] or 0]), "air", frame)
    end
  end
end
function xd.run(self, dev, t)
  local e = table.remove(self.q, 1)
  local kind = e[2]
  local sh = rd_reg(self, 0x200)
  if kind == "air" then
    rd_air(self, dev, t, e[3], e[7] or false)
  elseif kind == "ready" then
    local tx = self.st == RD.TXRU
    self.st = tx and RD.TXIDLE or RD.RXIDLE
    rd_event(self, dev, 0x100)
    rd_event(self, dev, tx and 0x154 or 0x158)
    if sh & 1 ~= 0 or (tx and sh & (1 << 18) ~= 0) or (not tx and sh & (1 << 19) ~= 0) then
      rd_task(self, dev, 0x008, t)
    end
    -- READY_EDSTART, RXREADY_CCASTART: in RXIDLE only (after a START
    -- shortcut the radio is in RX and the task is ignored).
    if not tx and sh & (1 << 15) ~= 0 then rd_task(self, dev, 0x024, t) end
    if not tx and sh & (1 << 11) ~= 0 then rd_task(self, dev, 0x02c, t) end
  elseif kind == "ccaend" then
    local c = self.cca
    self.cca = nil
    if c and self.logtag then
      rd_say(self, dev, "%s %d %d %s", c.ed and "ed" or "cca", c.t0, t, c.ed and "end" or rd_busy(self, c) and "busy" or "idle")
    end
    if c and c.ed then
      self.regs[0x668] = c.energy and rd_edlevel(self) or 0      -- EDSAMPLE
      rd_event(self, dev, 0x13c)                                 -- EDEND
      if sh & (1 << 16) ~= 0 then rd_task(self, dev, 0x010, t) end
    elseif c and rd_busy(self, c) then
      rd_event(self, dev, 0x148)                                 -- CCABUSY
      if sh & (1 << 13) ~= 0 then rd_task(self, dev, 0x010, t) end
    elseif c then
      rd_event(self, dev, 0x144)                                 -- CCAIDLE
      if sh & (1 << 17) ~= 0 then rd_task(self, dev, 0x00c, t) end
      if sh & (1 << 12) ~= 0 then rd_task(self, dev, 0x000, t) end
    end
  elseif kind == "txaddr" then
    self.addr_t = t
    rd_event(self, dev, 0x104)
    if sh & 0x40 ~= 0 then rd_task(self, dev, 0x01c, t) end
    rd_event(self, dev, 0x138)                                   -- FRAMESTART (NHW's note 22: in every mode)
    if sh & 0x4000 ~= 0 then rd_task(self, dev, 0x01c, t) end
  elseif kind == "txpayload" then
    rd_event(self, dev, 0x108)
  elseif kind == "rxdev" then
    rd_rx_flush(self, dev, t)
    if self.rxp then rd_devmatch(self, dev, self.rxp) end
  elseif kind == "rxpayload" then
    rd_rx_flush(self, dev, t, true)
    rd_event(self, dev, 0x108)
  elseif kind == "txend" or kind == "rxend" then
    local rate = RD_RATE[self.mode]
    if kind == "rxend" then
      local p = self.rxp
      rd_rx_flush(self, dev, t, true)
      self.rxp = nil
      if p then
        local ok = p.ok and not p.bad
        self.regs[0x400] = ok and 1 or 0
        self.regs[0x40c] = p.crc
        rd_event(self, dev, ok and 0x130 or 0x134)
      end
      self.st = RD.RXIDLE
      self.air_end = t - rd_ticks(self, RD_RXCHAIN[rate])
    else
      self.st = RD.TXIDLE
      self.air_end = t + rd_ticks(self, RD_TXCHAIN[rate])
    end
    rd_drop(self, { bcmatch = true })
    self.bc = nil
    rd_event(self, dev, 0x10c)                                   -- END
    rd_event(self, dev, 0x16c)                                   -- PHYEND
    if sh & 2 ~= 0 or sh & (1 << 20) ~= 0 then rd_task(self, dev, 0x010, t)
    elseif sh & 0x20 ~= 0 or sh & (1 << 21) ~= 0 then rd_task(self, dev, 0x008, t) end
    self.tifs_arm = rd_hwtifs(self)
  elseif kind == "bcmatch" then
    rd_rx_flush(self, dev, t)
    rd_event(self, dev, 0x128)
  elseif kind == "disabled" then
    self.st = RD.DISABLED
    rd_event(self, dev, 0x110)
    -- With the hardware's TIFS the DISABLED shortcuts are the turn, and
    -- there is one only after an END (NHW_RADIO.c's TIFS_state: armed by
    -- maybe_prepare_TIFS at END, undone by a DISABLE task after it): a
    -- radio disabled from an idle state stays disabled.
    local armed = self.tifs_arm
    self.tifs_arm = false
    if not rd_hwtifs(self) or armed then
      if sh & 4 ~= 0 then rd_enable(self, dev, t, true, true)
      elseif sh & 8 ~= 0 then rd_enable(self, dev, t, false, true) end
    end
  end
end
function xd.reg_read(self, dev, w)
  if w == 0x550 then return self.st end
  if w == 0x554 then return rd_reg(self, w) | 0x40 end
  return rd_reg(self, w)
end
function xd.reg_write(self, dev, w, v, t)
  if w == 0x400 or w == 0x408 or w == 0x40c or w == 0x410 or w == 0x548 or w == 0x550 or w == 0x668 then return end
  if w == 0xffc and v & 1 == 0 then                              -- POWER off: the reset values
    -- What is on air stays on air: nrf_802154 turns the radio off and on
    -- when it enables and disables its transceiver (nrf_802154_trx_enable
    -- and _disable), and a CCA after that must find the frame that began
    -- before it -- and a frame the link has given but whose SFD is still
    -- to come can be taken by a receiver that is ready in time.
    local heard, air = self.heard, {}
    for _, e in ipairs(self.q) do
      if e[2] == "air" then air[#air + 1] = e end
    end
    xd.reset(self, dev)
    self.heard = heard
    self.q = air
    self.regs[0xffc] = 0
    return
  end
  self.regs[w] = v
  if w == 0x560 and self.bc then
    -- BCC while the counter runs: the match moves; a count already
    -- passed gives none (NHW_RADIO_bitcounter.c).
    rd_drop(self, { bcmatch = true })
    local bt = self.bc + rd_ticks(self, v * RD_BIT[RD_RATE[self.mode]])
    if bt >= t then rd_push(self, bt, "bcmatch") end
  elseif (w == 0x644 or w == 0x648) and v ~= 0 and not self.mhr_said then
    self.mhr_said = true
    dev:log("radio: MHRMATCHCONF/MHRMATCHMAS written: the MAC header match is not modelled, EVENTS_MHRMATCH never comes")
  end
end

-- ---- egu: the event generator unit (SWIn/EGUn) --------------------------
-- TASKS_TRIGGER[n] gives EVENTS_TRIGGERED[n], n 0..15, at the task's own
-- time: through PPI a hop in a chain (nrf_802154 starts every ramp-up as
-- RADIO DISABLED -> TRIGGER15 -> TRIGGERED15 -> RXEN or TXEN and TIMER0
-- START), and the interrupt INTEN enables (nrf_hw_models' NHW_EGU.c).
local xe = {}
function xe.new(dev, args) return { ev = {} } end
function xe.reset(self, dev) self.ev = {}; self.inten = 0 end
function xe.next(self) return nil end
function xe.run(self, dev, t) end
function xe.task(self, dev, off, t)
  if off < 0x040 then x_event(self, dev, 0x100 + off) end
end
function xe.reg_read(self, dev, w)
  if w == 0x300 then return self.inten end
end
function xe.reg_write(self, dev, w, v, t)
  if w == 0x300 then self.inten = v & 0xffff end
end

-- ---- ecb: AES-128 ECB (STARTECB on ECBDATAPTR's key, clear text, cipher) ---
local AES_S
local function aes_tables()
  -- The S-box from the field: inverse, then the affine map.
  local s = {}
  local p, q = 1, 1
  repeat
    p = p ~ ((p << 1) & 0xff) ~ ((p & 0x80 ~= 0) and 0x1b or 0)
    q = q ~ (q << 1); q = q ~ (q << 2); q = q ~ (q << 4); q = q & 0xff
    if q & 0x80 ~= 0 then q = q ~ 0x09 end
    local x = q ~ ((q << 1 | q >> 7) & 0xff) ~ ((q << 2 | q >> 6) & 0xff) ~ ((q << 3 | q >> 5) & 0xff) ~ ((q << 4 | q >> 4) & 0xff)
    s[p] = (x ~ 0x63) & 0xff
  until p == 1
  s[0] = 0x63
  AES_S = s
end
local function xtime(a) a = a << 1; if a & 0x100 ~= 0 then a = a ~ 0x11b end; return a end
local function aes128(key, pt)
  if not AES_S then aes_tables() end
  local S = AES_S
  local w = {}
  for i = 0, 15 do w[i] = key:byte(i + 1) end
  local rcon = 1
  for i = 16, 175, 4 do
    local a, b, c, d = w[i - 4], w[i - 3], w[i - 2], w[i - 1]
    if i % 16 == 0 then a, b, c, d = S[b] ~ rcon, S[c], S[d], S[a]; rcon = xtime(rcon) end
    w[i], w[i + 1], w[i + 2], w[i + 3] = w[i - 16] ~ a, w[i - 15] ~ b, w[i - 14] ~ c, w[i - 13] ~ d
  end
  local st = {}
  for i = 0, 15 do st[i] = pt:byte(i + 1) ~ w[i] end
  for round = 1, 10 do
    local t = {}
    for c = 0, 3 do for r = 0, 3 do t[4 * c + r] = S[st[4 * ((c + r) & 3) + r]] end end
    if round < 10 then
      for c = 0, 3 do
        local a0, a1, a2, a3 = t[4 * c], t[4 * c + 1], t[4 * c + 2], t[4 * c + 3]
        local all = a0 ~ a1 ~ a2 ~ a3
        t[4 * c] = a0 ~ all ~ xtime(a0 ~ a1)
        t[4 * c + 1] = a1 ~ all ~ xtime(a1 ~ a2)
        t[4 * c + 2] = a2 ~ all ~ xtime(a2 ~ a3)
        t[4 * c + 3] = a3 ~ all ~ xtime(a3 ~ a0)
      end
    end
    for i = 0, 15 do st[i] = (t[i] ~ w[16 * round + i]) & 0xff end
  end
  local out = {}
  for i = 0, 15 do out[i + 1] = string.char(st[i]) end
  return table.concat(out)
end
local ecb = {}
function ecb.create(dev, args)
  local self = { ev = {}, inten = 0, ptr = 0 }
  DEVS[dev.base] = { s = self, dev = dev, task = function(s, d, off) ecb.write(s, d, off, 4, 1) end }
  return self
end
function ecb.reset(self, dev, kind) self.ev = {}; self.inten = 0; self.ptr = 0; dev:irq(0, false) end
function ecb.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w >= 0x100 and w < 0x200 then v = self.ev[w] or 0
  elseif w == 0x304 or w == 0x308 then v = self.inten
  elseif w == 0x504 then v = self.ptr end
  return x_sub(offset, size, v)
end
function ecb.write(self, dev, offset, size, value)
  local w = offset & ~3
  local v = value & 0xffffffff
  if w == 0x000 and v & 1 ~= 0 then                              -- STARTECB
    local blk = dev:mem_read(self.ptr, 32)
    if blk and dev:mem_write(self.ptr + 32, aes128(blk:sub(1, 16), blk:sub(17, 32))) then
      x_event(self, dev, 0x100)                                  -- ENDECB
    else
      x_event(self, dev, 0x104)                                  -- ERRORECB
    end
  elseif w == 0x004 and v & 1 ~= 0 then                          -- STOPECB: nothing runs
  elseif w >= 0x100 and w < 0x200 then self.ev[w] = (v ~= 0) and 1 or 0   -- a register: no PPI channel runs
  elseif w == 0x304 then self.inten = self.inten | v
  elseif w == 0x308 then self.inten = self.inten & ~v
  elseif w == 0x504 then self.ptr = v end
  x_irq(self, dev)
end

return { name = "lib-nrf", models = {
  clock = model("clock"), uart = model("uart"), rng = model("rng"),
  rtc = model("rtc"), timer = model("timer"), twi = model("twi"),
  instant = model("instant"), nvmc = model("nvmc"),
  twim = bus_model("twim"), spim = bus_model("spim"), gpio = gpio, ppi = ppi,
  timer_exact = x_model(xt), rtc_exact = x_model(xr), radio = x_model(xd), egu = x_model(xe), ecb = ecb } }
