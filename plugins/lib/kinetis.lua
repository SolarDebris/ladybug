-- kinetis.lua: the model library's NXP Kinetis K64F blocks (PLAN.md M33
-- FT-7; plugins/lib/manifest.json). Offsets, reset values and interrupt
-- numbers from NXP's MK64F12.svd (cmsis-svd-data), behaviour from the K64
-- reference manual (K64P144M120SF5RM); QEMU has no Kinetis K board. Most
-- Kinetis registers are one byte wide: every model here takes an access of
-- any size at any offset.
--
--   regfile  storage with reset values: args.size, args.init { "0x1034":
--            "0xf0100030" } by 32-bit word (little-endian: the byte at
--            offset 1 is bits 8-15 of word 0), args.zero [ "0xa0" ] words
--            that read 0 whatever was written. SIM (the clock gates and
--            dividers as written), WDOG (the unlock sequence and the
--            disable are writes nothing answers), OSC, SMC, RCM, PMC.
--   mcg      the clock generator (ch. 25): C1..C8 as written, S computed --
--            CLKST (2-3) from C1.CLKS (6-7: 0 the FLL, or the PLL with
--            C6.PLLS; 1 internal; 2 external), IREFST (4) = C1.IREFS (2),
--            PLLST (5) = C6.PLLS (6), LOCK0 (6) with PLLS or C5.PLLCLKEN0
--            (6), OSCINIT0 (1) = C2.EREFS0 (2), IRCST (0) = C2.IRCS (0):
--            every clock is ready and every switch done at once.
--   port     the pin control registers (ch. 11) as storage; a PCR's ISF
--            (24) and ISFR (0xa0) read 0: no pin interrupt is pending.
--   gpio     the five ports of 0x400ff000, 0x40 apart (ch. 55): PDOR 0x00
--            with PSOR 0x04 (set), PCOR 0x08 (clear), PTOR 0x0c (toggle),
--            PDIR 0x10 (an output pin reads its PDOR bit, an input pin
--            args.input's, default 0), PDDR 0x14.
--   uart     the K-series UART (ch. 52; not the LPUART): BDH 0, BDL 1, C1
--            2, C2 3 (TIE 7, TCIE 6, RIE 5, TE 3, RE 2), S1 4 (TDRE 7 and
--            TC 6 always set, RDRF 5), D 7 (a write with TE set goes to the
--            console; a read takes the received byte and clears RDRF),
--            SFIFO 0x12 (TXEMPT 7, RXEMPT 6), RCFIFO 0x16; the rest as
--            written. Console input (args.rx = "console", the default, or
--            "none") arrives while RE is set, by read and by
--            console_rx.lua's poll every args.poll instructions (10000).
--            Interrupt line 0 (RX_TX): TIE, TCIE, or RIE with RDRF.
--   pit      the periodic interrupt timer (ch. 41): MCR 0x00 (MDIS 1), and
--            per channel n at 0x100 + 0x10 n: LDVAL, CVAL 0x04, TCTRL 0x08
--            (TEN 0, TIE 1, CHN 2), TFLG 0x0c (TIF 0, write 1 to clear). A
--            channel loads LDVAL when TEN is set and at each expiry (a
--            write to LDVAL while it runs waits for the next one, as on
--            the part), counts down once per bus clock -- one instruction,
--            times args.insns_per_tick -- and expires LDVAL + 1 clocks
--            later: TIF, interrupt line n with TIE. A chained channel (CHN)
--            counts the periods of the channel before, from its own start
--            (its phase against that channel is not kept).

local function merge(old, offset, size, value)
  if size >= 4 then return value & 0xffffffff end
  local sh = (offset & 3) * 8
  local mask = ((size == 1) and 0xff or 0xffff) << sh
  return (old & ~mask) | ((value << sh) & mask)
end
local function extract(word, offset, size)
  if size >= 4 then return word end
  return (word >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1)
end
local function num(v) return math.tointeger(v) or tonumber(v) end

-- ---------------- regfile ----------------
local regfile = {}
function regfile.create(dev, args)
  local s = { init = {}, zero = {}, regs = {} }
  for k, v in pairs(args.init or {}) do
    local o, x = num(k), num(v)
    if not o or not x or (o & 3) ~= 0 then dev:log("regfile: args.init is { \"0xOFFSET\": \"0xVALUE\" } by 32-bit word"); return nil end
    s.init[o] = x
  end
  for _, k in ipairs(args.zero or {}) do
    local o = num(k)
    if not o then dev:log("regfile: args.zero is a list of offsets"); return nil end
    s.zero[o & ~3] = true
  end
  regfile.reset(s, dev)
  return s
end
function regfile.reset(self, dev, kind)
  self.regs = {}
  for o, v in pairs(self.init) do self.regs[o] = v end
end
function regfile.read(self, dev, offset, size)
  local w = offset & ~3
  if self.zero[w] then return 0 end
  return extract(self.regs[w] or 0, offset, size)
end
function regfile.write(self, dev, offset, size, value)
  local w = offset & ~3
  self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
end

-- ---------------- mcg ----------------
local mcg = {}
function mcg.create(dev, args) local s = {}; mcg.reset(s, dev); return s end
function mcg.reset(self, dev, kind)
  -- C1 0x04 (IREFS), C2 0x80 (LOCRE0), SC 0x02, C8 0x80: the bytes of
  -- words 0, 4, 8 and 12. S (byte 6) is computed.
  self.regs = { [0] = 0x00008004, [4] = 0, [8] = 0x02, [12] = 0x8000 }
end
local function mcg_s(self)
  local c1, c2 = self.regs[0] & 0xff, (self.regs[0] >> 8) & 0xff
  local c5, c6 = self.regs[4] & 0xff, (self.regs[4] >> 8) & 0xff
  local clks, plls = c1 >> 6, (c6 >> 6) & 1
  local clkst = clks
  if clks == 0 then clkst = plls == 1 and 3 or 0 elseif clks == 3 then clkst = 0 end
  local s = (clkst << 2) | (((c1 >> 2) & 1) << 4) | (plls << 5) | (((c2 >> 2) & 1) << 1) | (c2 & 1)
  if plls == 1 or (c5 & 0x40) ~= 0 then s = s | 0x40 end
  return s
end
function mcg.read(self, dev, offset, size)
  local w = offset & ~3
  local v = self.regs[w] or 0
  if w == 4 then v = (v & ~0x00ff0000) | (mcg_s(self) << 16) end
  return extract(v, offset, size)
end
function mcg.write(self, dev, offset, size, value)
  local w = offset & ~3
  self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
end

-- ---------------- port ----------------
local port = {}
function port.create(dev, args) local s = { init = {} }
  for k, v in pairs(args.init or {}) do s.init[num(k)] = num(v) end
  port.reset(s, dev); return s
end
function port.reset(self, dev, kind)
  self.regs = {}
  for o, v in pairs(self.init) do self.regs[o] = v end
end
function port.read(self, dev, offset, size)
  local w = offset & ~3
  if w == 0xa0 or w == 0x80 or w == 0x84 then return 0 end
  local v = self.regs[w] or 0
  if w < 0x80 then v = v & ~(1 << 24) end
  return extract(v, offset, size)
end
function port.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x80 or w == 0x84 then
    -- GPCLR/GPCHR: the low half of the PCRs the mask (the high half) names.
    if size < 4 then return end
    local first = (w == 0x80) and 0 or 16
    for i = 0, 15 do
      if (value >> (16 + i)) & 1 ~= 0 then
        local o = (first + i) * 4
        self.regs[o] = ((self.regs[o] or 0) & ~0xffff) | (value & 0xffff)
      end
    end
    return
  end
  self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
end

-- ---------------- gpio ----------------
local gpio = {}
function gpio.create(dev, args)
  local s = { input = num(args.input) or 0 }
  gpio.reset(s, dev); return s
end
function gpio.reset(self, dev, kind)
  self.pdor, self.pddr = {}, {}
  for p = 0, 4 do self.pdor[p], self.pddr[p] = 0, 0 end
end
function gpio.read(self, dev, offset, size)
  local p, w = offset >> 6, offset & 0x3c
  if p > 4 then return 0 end
  local v = 0
  if w == 0x00 then v = self.pdor[p]
  elseif w == 0x10 then v = (self.pdor[p] & self.pddr[p]) | (self.input & ~self.pddr[p] & 0xffffffff)
  elseif w == 0x14 then v = self.pddr[p] end
  return extract(v, offset, size)
end
function gpio.write(self, dev, offset, size, value)
  local p, w = offset >> 6, offset & 0x3c
  if p > 4 then return end
  local m = merge(0, offset, size, value)
  if w == 0x00 then self.pdor[p] = merge(self.pdor[p], offset, size, value)
  elseif w == 0x04 then self.pdor[p] = self.pdor[p] | m
  elseif w == 0x08 then self.pdor[p] = self.pdor[p] & ~m & 0xffffffff
  elseif w == 0x0c then self.pdor[p] = self.pdor[p] ~ m
  elseif w == 0x14 then self.pddr[p] = merge(self.pddr[p], offset, size, value) end
end

-- ---------------- uart ----------------
local crx = require("console_rx")
local K_RXPOLL = 0
local TDRE, TC, RDRF = 0x80, 0x40, 0x20
local uart = {}
function uart.create(dev, args)
  local poll = math.tointeger(args.poll) or 10000
  local rx = args.rx or "console"
  if rx ~= "console" and rx ~= "none" then dev:log("uart: args.rx must be console or none"); return nil end
  local s = { rx = rx, poll = poll >= 1 and poll or 1, crx_armed = false }
  uart.reset(s, dev)
  return s
end
function uart.reset(self, dev, kind)
  -- BDL 0x04; S1 and SFIFO are computed; RWFIFO 1; WP7816 0x0a, WF7816 1.
  self.regs = { [0] = 0x00000400, [0x14] = 0x00000100, [0x18] = 0x0a000000, [0x1c] = 0x00000100 }
  self.rxdata, self.rdrf = 0, false
  self.crx_armed = false
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
end
local function u_c2(self) return (self.regs[0] >> 24) & 0xff end
local function u_ready(self) return not self.rdrf and (u_c2(self) & 0x04) ~= 0 end
local function u_irq(self, dev)
  local c2 = u_c2(self)
  dev:irq(0, (c2 & 0xc0) ~= 0 or ((c2 & 0x20) ~= 0 and self.rdrf))
end
local function u_take(self, dev, b)
  self.rxdata, self.rdrf = b & 0xff, true
  u_irq(self, dev)
end
local function u_poll(self, dev)
  if self.rx ~= "console" or not u_ready(self) then return end
  local b = dev:console_read()
  if b then self.rxdata, self.rdrf = b & 0xff, true end
end
function uart.tick(self, dev, key, now)
  if key == K_RXPOLL and self.rx == "console" then crx.tick(self, dev, K_RXPOLL, self.poll, u_ready, u_take) end
end
function uart.read(self, dev, offset, size)
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
  u_poll(self, dev)
  local w = offset & ~3
  local v = self.regs[w] or 0
  if w == 0x04 then
    -- S1 (byte 4), S2, C3, D (byte 7).
    v = (v & 0x00ffff00) | TDRE | TC | (self.rdrf and RDRF or 0) | (self.rxdata << 24)
    if offset + size > 7 then self.rdrf = false end
  elseif w == 0x10 then
    -- SFIFO (byte 0x12): TXEMPT, and RXEMPT unless a byte waits.
    v = (v & ~0x00ff0000) | ((self.rdrf and 0x80 or 0xc0) << 16)
  elseif w == 0x14 then
    -- RCFIFO (byte 0x16): the bytes waiting.
    v = (v & ~0x00ff0000) | ((self.rdrf and 1 or 0) << 16)
  end
  u_irq(self, dev)
  return extract(v, offset, size)
end
function uart.write(self, dev, offset, size, value)
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
  local w = offset & ~3
  if w == 0x04 and offset + size > 7 then
    if (u_c2(self) & 0x08) ~= 0 then dev:console_write(string.char((value >> ((7 - offset) * 8)) & 0xff)) end
  end
  self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
  -- S2 (byte 5): RXEDGIF (6) and LBKDIF (7) are write-1-to-clear flags the
  -- model never sets, RAF (0) is read-only: the three read 0.
  if w == 0x04 then self.regs[w] = self.regs[w] & ~0xc100 end
  u_irq(self, dev)
end

-- ---------------- pit ----------------
local pit = {}
function pit.create(dev, args)
  local s = { ipt = num(args.insns_per_tick) or 1 }
  if s.ipt < 1 then s.ipt = 1 end
  pit.reset(s, dev)
  return s
end
function pit.reset(self, dev, kind)
  self.mcr = 0x06
  self.ch = {}
  for n = 0, 3 do
    self.ch[n] = { ldval = 0, cur = 0, tctrl = 0, tflg = 0, frozen = 0, base = 0, tick = self.ipt, run = false, en = false }
    dev:cancel(n)
  end
end
local function p_count(self, dev, n)
  local c = self.ch[n]
  if not c.run then return c.frozen end
  -- From the time alone: a new LDVAL whose expiry has passed counts from
  -- that expiry, whether or not the tick that loads it was delivered yet
  -- (the tick's own arithmetic, below).
  local t = dev:icount()
  local cur, base = c.cur, c.base
  local old = (cur + 1) * c.tick
  if c.ldval ~= cur and t >= base + old then
    local k = ((c.ld_at or base) - base) // old + 1
    local load = base + (k < 1 and 1 or k) * old
    if load <= t then
      local per = (c.ldval + 1) * c.tick
      cur, base = c.ldval, load + ((t - load) // per) * per
    end
  end
  return cur - ((t - base) // c.tick) % (cur + 1)
end
-- Before a change: every channel's count as a number, and what it ran at.
local function p_sync(self, dev)
  for n = 0, 3 do
    local c = self.ch[n]
    c.frozen = p_count(self, dev, n)
    c.o_run, c.o_tick, c.o_cur = c.run, c.tick, c.cur
  end
end
-- After it: who runs, at what rate, when each expires, the interrupts. A
-- channel the change did not touch keeps its base (the start of a period
-- of its), so its expiries stay LDVAL + 1 clocks apart whenever the
-- registers are written and however late a tick is delivered.
local function p_start(self, dev)
  local now = dev:icount()
  for n = 0, 3 do
    local c = self.ch[n]
    local en = (self.mcr & 2) == 0 and (c.tctrl & 1) ~= 0
    local chained = n > 0 and (c.tctrl & 4) ~= 0
    if en and not c.en then c.cur = c.ldval; c.frozen = c.cur end
    c.en = en
    c.run = en and (not chained or self.ch[n - 1].run)
    c.tick = chained and (self.ch[n - 1].cur + 1) * self.ch[n - 1].tick or self.ipt
    if c.run then
      local per = (c.cur + 1) * c.tick
      if not (c.o_run and c.o_tick == c.tick and c.o_cur == c.cur) then
        c.base = now - (c.cur - c.frozen) * c.tick
        dev:schedule(n, c.base + per)
      elseif c.fired then
        -- Its own tick: the next expiry. (Any other channel's timer stands:
        -- it may be due at this very instruction, not yet delivered.)
        dev:schedule(n, c.base + ((now - c.base) // per + 1) * per)
      end
      c.fired = false
    else
      dev:cancel(n)
    end
    dev:irq(n, (c.tflg & 1) ~= 0 and (c.tctrl & 2) ~= 0)
  end
end
function pit.tick(self, dev, key, now)
  local c = self.ch[key]
  if not c or not c.run then return end
  local t = dev:icount()
  local old = (c.cur + 1) * c.tick
  p_sync(self, dev)
  c.fired = true
  if t >= c.base + old then
    c.tflg = 1
    -- The start of the period under way, at the old length.
    local last = c.base + ((t - c.base) // old) * old
    if c.ldval ~= c.cur then
      -- A new LDVAL loads at the first expiry after it was written (the
      -- period then under way ends as it began), and whole periods of the
      -- new length follow from there -- wherever in them a late tick
      -- finds the counter.
      local k = ((c.ld_at or c.base) - c.base) // old + 1
      local load = c.base + (k < 1 and 1 or k) * old
      if load <= t then
        local per = (c.ldval + 1) * c.tick
        c.cur = c.ldval
        c.base = load + ((t - load) // per) * per
        c.o_cur = c.cur
      else
        c.base = last
      end
    else
      c.base = last
    end
  end
  p_start(self, dev)
end
function pit.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0 then v = self.mcr
  elseif w >= 0x100 and w < 0x140 then
    local n, r = (w - 0x100) >> 4, w & 0xc
    local c = self.ch[n]
    if r == 0 then v = c.ldval elseif r == 4 then v = p_count(self, dev, n) elseif r == 8 then v = c.tctrl else v = c.tflg end
  end
  return extract(v, offset, size)
end
function pit.write(self, dev, offset, size, value)
  local w = offset & ~3
  p_sync(self, dev)
  -- MCR: MDIS and FRZ; bit 2 has no field in the SVD and is set in its
  -- reset value (0x6): it reads 1 whatever is written.
  if w == 0 then self.mcr = (merge(self.mcr, offset, size, value) & 0x3) | 0x4
  elseif w >= 0x100 and w < 0x140 then
    local n, r = (w - 0x100) >> 4, w & 0xc
    local c = self.ch[n]
    if r == 0 then c.ldval = merge(c.ldval, offset, size, value); c.ld_at = dev:icount()
    elseif r == 8 then c.tctrl = merge(c.tctrl, offset, size, value) & 0x7
    elseif r == 0xc then c.tflg = c.tflg & ~merge(0, offset, size, value) & 1 end
  end
  p_start(self, dev)
end

return { name = "lib-kinetis", models = { regfile = regfile, mcg = mcg, port = port, gpio = gpio, uart = uart, pit = pit } }
