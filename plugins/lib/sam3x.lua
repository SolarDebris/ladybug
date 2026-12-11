-- sam3x.lua: the model library's Atmel/Microchip SAM3X (Arduino Due) blocks
-- (PLAN.md M33 FT-7; plugins/lib/manifest.json). Offsets, reset values and
-- interrupt numbers from Atmel's ATSAM3X8E.svd (cmsis-svd-data), behaviour
-- from the SAM3X/SAM3A datasheet (Atmel-11057); QEMU has no SAM3 board.
-- The SAM style: a status register with a write-1 enable and a write-1
-- disable register beside it, and no read-modify-write.
--
--   regfile  storage with reset values: args.init { "0x8": "0x1" } by
--            word. WDT (MR's disable is stored; it never counts), EFC0/1
--            (FMR's wait states; FSR reads ready), CHIPID, the ADC's and
--            the other blocks' registers where a manifest says so.
--   pmc      the clock generator and power management controller (ch. 27,
--            28): SCSR 0x08 (set by SCER 0x00, cleared by SCDR 0x04), PCSR0
--            0x18 (PCER0 0x10, PCDR0 0x14), PCSR1 0x108 (PCER1 0x100, PCDR1
--            0x104), IMR 0x6c (IER 0x60, IDR 0x64); CKGR_UCKR 0x1c, CKGR_MOR
--            0x20 (written only with its key 0x37 in bits 16-23, which
--            reads 0), CKGR_PLLAR 0x28, PMC_MCKR 0x30, PMC_USB, PMC_PCK0-2,
--            PMC_WPMR as written; CKGR_MCFR 0x24 reads a finished
--            measurement (MAINFRDY and 12 MHz against the slow clock); SR
--            0x68 computed -- MOSCXTS (0) = MOR.MOSCXTEN (0), LOCKA (1) =
--            PLLAR.MULA (16-26) not 0, MCKRDY (3) set, LOCKU (6) =
--            UCKR.UPLLEN (16), PCKRDY0-2 (8-10) = SCSR's PCK0-2 (8-10),
--            MOSCSELS (16) set, MOSCRCS (17) = MOR.MOSCRCEN (3): every
--            oscillator and PLL is stable, every switch done, at once.
--            The interrupt (line 0) is SR & IMR.
--   uart     the UART and the USARTs' asynchronous mode, which share these
--            offsets (ch. 34, 35): CR 0x00 (RSTRX 2, RSTTX 3, RXEN 4, RXDIS
--            5, TXEN 6, TXDIS 7), MR 0x04, IMR 0x10 (IER 0x08, IDR 0x0c),
--            SR 0x14 (RXRDY 0; TXRDY 1 and TXEMPTY 9 while the transmitter
--            is enabled; with the PDC idle ENDRX 3, ENDTX 4, TXBUFE 11 and
--            RXBUFF 12 read set), RHR 0x18 (a read takes the byte and
--            clears RXRDY), THR 0x1c (to the console while the transmitter
--            is enabled), BRGR 0x20; the rest as written. Console input
--            (args.rx = "console", the default, or "none") arrives while
--            the receiver is enabled, by read and by console_rx.lua's poll
--            every args.poll instructions (10000). The interrupt (line 0)
--            is SR & IMR.
--   pio      a parallel I/O controller (ch. 31): the status registers PSR
--            0x08, OSR 0x18, IFSR 0x28, ODSR 0x38, IMR 0x48, MDSR 0x58,
--            PUSR 0x68, OWSR 0xa8 and the two write-1 registers before each
--            (the first sets the status bits, the second clears them:
--            PER/PDR, OER/ODR, ..., SODR/CODR, ..., PUDR/PUER, OWER/OWDR);
--            ODSR also written directly, for the pins OWSR names; PDSR 0x3c
--            reads an output pin's ODSR bit and args.input (default 0) on
--            the others; ISR 0x4c reads 0; ABSR 0x70 and the rest as
--            written. args.psr is PSR's reset value.
--   tc       a timer counter block of three channels (ch. 36), per channel
--            CCR (CLKEN, CLKDIS, SWTRG: the counter runs once enabled and
--            triggered), CMR, CV, RA, RB, RC, SR (COVFS 0, CPAS 2, CPBS 3,
--            CPCS 4, cleared by the read; CLKSTA 16), IER/IDR/IMR and an
--            interrupt line each; BCR's SYNC, BMR. The clock: MCK/2, /8,
--            /32, /128 (TCCLKS 0-3; one MCK cycle is one instruction, times
--            args.insns_per_tick), or XC0-2 where BMR routes another
--            channel's TIOA to it and that channel is a waveform toggling
--            TIOA on its RC compare (WAVSEL UP_RC, ACPC toggle) -- one
--            count per two of its periods, the way RIOT prescales its
--            timer; the half period of phase before the first edge is not
--            kept. The counter runs up to 2^32, or to RC and from 0 again
--            (WAVSEL UP_RC; CPCTRG in capture mode). In waveform mode
--            CPCSTOP (CMR 6) stops the clock at the RC compare and CPCDIS
--            (7) disables it: a one-shot, until the next trigger (and
--            CLKEN). Compare flags in
--            waveform mode when CV reaches RA, RB, RC (a compare register
--            at 0 matches at every wrap to 0); the overflow flag.

local function num(v) return math.tointeger(v) or tonumber(v) end

-- ---------------- regfile ----------------
local regfile = {}
function regfile.create(dev, args)
  local s = { init = {}, regs = {} }
  for k, v in pairs(args.init or {}) do
    local o, x = num(k), num(v)
    if not o or not x or (o & 3) ~= 0 then dev:log("regfile: args.init is { \"0xOFFSET\": \"0xVALUE\" } by 32-bit word"); return nil end
    s.init[o] = x
  end
  regfile.reset(s, dev)
  return s
end
function regfile.reset(self, dev, kind)
  self.regs = {}
  for o, v in pairs(self.init) do self.regs[o] = v end
end
function regfile.read(self, dev, offset, size)
  return self.regs[offset & ~3] or 0
end
function regfile.write(self, dev, offset, size, value)
  self.regs[offset & ~3] = value & 0xffffffff
end

-- ---------------- pmc ----------------
local pmc = {}
function pmc.create(dev, args) local s = {}; pmc.reset(s, dev); return s end
function pmc.reset(self, dev, kind)
  self.regs = { [0x08] = 0x1, [0x1c] = 0x10200800, [0x20] = 0x8, [0x28] = 0x3f00, [0x30] = 0x1 }
end
-- set register, clear register -> status register
local PMC_SC = { [0x00] = { 0x08, true }, [0x04] = { 0x08, false }, [0x10] = { 0x18, true }, [0x14] = { 0x18, false },
                 [0x60] = { 0x6c, true }, [0x64] = { 0x6c, false }, [0x100] = { 0x108, true }, [0x104] = { 0x108, false } }
local function pmc_sr(self)
  local r = self.regs
  local mor, pllar, uckr, scsr = r[0x20] or 0, r[0x28] or 0, r[0x1c] or 0, r[0x08] or 0
  local s = (1 << 3) | (1 << 16) | (mor & 1) | (((mor >> 3) & 1) << 17) | (scsr & 0x700)
  if (pllar >> 16) & 0x7ff ~= 0 then s = s | (1 << 1) end
  if (uckr >> 16) & 1 ~= 0 then s = s | (1 << 6) end
  return s
end
local function pmc_irq(self, dev) dev:irq(0, (pmc_sr(self) & (self.regs[0x6c] or 0)) ~= 0) end
function pmc.read(self, dev, offset, size)
  local w = offset & ~3
  if PMC_SC[w] then return 0 end
  if w == 0x68 then return pmc_sr(self) end
  -- MAINFRDY, and 12 MHz counted over 16 slow clock periods.
  if w == 0x24 then return (1 << 16) | ((12000000 * 16) // 32768) end
  return self.regs[w] or 0
end
function pmc.write(self, dev, offset, size, value)
  local w = offset & ~3
  value = value & 0xffffffff
  local sc = PMC_SC[w]
  if sc then
    local cur = self.regs[sc[1]] or 0
    self.regs[sc[1]] = sc[2] and (cur | value) or (cur & ~value & 0xffffffff)
  elseif w == 0x20 then
    if (value >> 16) & 0xff == 0x37 then self.regs[w] = value & 0xff00ffff end
  elseif w ~= 0x68 and w ~= 0x24 then
    self.regs[w] = value
  end
  pmc_irq(self, dev)
end

-- ---------------- uart ----------------
local crx = require("console_rx")
local K_RXPOLL = 0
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
  self.regs = {}
  self.imr, self.rxen, self.txen, self.rxdata, self.rxrdy = 0, false, false, 0, false
  self.crx_armed = false
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
end
local function u_sr(self)
  local s = (1 << 3) | (1 << 4) | (1 << 11) | (1 << 12)
  if self.rxrdy then s = s | 1 end
  if self.txen then s = s | (1 << 1) | (1 << 9) end
  return s
end
local function u_irq(self, dev) dev:irq(0, (u_sr(self) & self.imr) ~= 0) end
local function u_ready(self) return self.rxen and not self.rxrdy end
local function u_take(self, dev, b)
  self.rxdata, self.rxrdy = b & 0xff, true
  u_irq(self, dev)
end
local function u_poll(self, dev)
  if self.rx ~= "console" or not u_ready(self) then return end
  local b = dev:console_read()
  if b then self.rxdata, self.rxrdy = b & 0xff, true end
end
function uart.tick(self, dev, key, now)
  if key == K_RXPOLL and self.rx == "console" then crx.tick(self, dev, K_RXPOLL, self.poll, u_ready, u_take) end
end
function uart.read(self, dev, offset, size)
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
  u_poll(self, dev)
  local w = offset & ~3
  local v = 0
  if w == 0x10 then v = self.imr
  elseif w == 0x14 then v = u_sr(self)
  elseif w == 0x18 then v = self.rxdata; self.rxrdy = false
  elseif w ~= 0x00 and w ~= 0x08 and w ~= 0x0c and w ~= 0x1c then v = self.regs[w] or 0 end
  u_irq(self, dev)
  return v
end
function uart.write(self, dev, offset, size, value)
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
  local w = offset & ~3
  value = value & 0xffffffff
  if w == 0x00 then
    -- A disable in the same write as an enable wins, as on the part.
    if value & (1 << 4) ~= 0 then self.rxen = true end
    if value & ((1 << 5) | (1 << 2)) ~= 0 then self.rxen = false; self.rxrdy = false end
    if value & (1 << 6) ~= 0 then self.txen = true end
    if value & ((1 << 7) | (1 << 3)) ~= 0 then self.txen = false end
  elseif w == 0x08 then self.imr = self.imr | value
  elseif w == 0x0c then self.imr = self.imr & ~value & 0xffffffff
  elseif w == 0x1c then
    if self.txen then dev:console_write(string.char(value & 0xff)) end
  elseif w ~= 0x10 and w ~= 0x14 and w ~= 0x18 then self.regs[w] = value end
  u_irq(self, dev)
end

-- ---------------- pio ----------------
local pio = {}
-- The status registers, each with its set register 8 and its clear
-- register 4 below it.
local PIO_ST = { 0x08, 0x18, 0x28, 0x38, 0x48, 0x58, 0x68, 0xa8 }
local PIO_SET, PIO_CLR = {}, {}
for _, st in ipairs(PIO_ST) do PIO_SET[st - 8] = st; PIO_CLR[st - 4] = st end
function pio.create(dev, args)
  local s = { input = num(args.input) or 0, psr = num(args.psr) or 0 }
  pio.reset(s, dev)
  return s
end
function pio.reset(self, dev, kind)
  self.regs = { [0x08] = self.psr }
end
function pio.read(self, dev, offset, size)
  local w = offset & ~3
  if PIO_SET[w] or PIO_CLR[w] or w == 0x4c then return 0 end
  if w == 0x3c then
    local osr, odsr = self.regs[0x18] or 0, self.regs[0x38] or 0
    return (odsr & osr) | (self.input & ~osr & 0xffffffff)
  end
  return self.regs[w] or 0
end
function pio.write(self, dev, offset, size, value)
  local w = offset & ~3
  value = value & 0xffffffff
  if PIO_SET[w] then
    local st = PIO_SET[w]
    self.regs[st] = (self.regs[st] or 0) | value
  elseif PIO_CLR[w] then
    local st = PIO_CLR[w]
    self.regs[st] = (self.regs[st] or 0) & ~value & 0xffffffff
  elseif w == 0x38 then
    local ow = self.regs[0xa8] or 0
    self.regs[0x38] = ((self.regs[0x38] or 0) & ~ow & 0xffffffff) | (value & ow)
  elseif w ~= 0x3c and w ~= 0x4c and not (w == 0x08 or w == 0x18 or w == 0x28 or w == 0x48 or w == 0x58 or w == 0x68 or w == 0xa8) then
    self.regs[w] = value
  end
end

-- ---------------- tc ----------------
-- A timer counter block of three channels, 0x40 apart: CCR 0x00 (CLKEN 0,
-- CLKDIS 1, SWTRG 2), CMR 0x04, CV 0x10, RA 0x14, RB 0x18, RC 0x1c, SR 0x20,
-- IMR 0x2c (IER 0x24, IDR 0x28); BCR 0xc0 (SYNC), BMR 0xc4.
local tc = {}
local TC_DIV = { [0] = 2, 8, 32, 128 }
local TC_XC
function tc.create(dev, args)
  local s = { ipt = num(args.insns_per_tick) or 1 }
  if s.ipt < 1 then s.ipt = 1 end
  tc.reset(s, dev)
  return s
end
function tc.reset(self, dev, kind)
  self.bmr, self.regs = 0, {}
  self.ch = {}
  for n = 0, 2 do
    self.ch[n] = { cmr = 0, ra = 0, rb = 0, rc = 0, sr = 0, imr = 0, en = false, started = false,
                   run = false, tick = 1, per = 1 << 32, base = 0, last = 0, frozen = 0 }
    dev:cancel(n)
  end
end
local function t_uprc(c)
  if (c.cmr >> 15) & 1 == 1 then return (c.cmr >> 13) & 3 == 2 end
  return (c.cmr >> 14) & 1 == 1
end
local function t_period(c)
  if t_uprc(c) and c.rc > 0 then return c.rc end
  return 1 << 32
end
-- Instructions per count of channel n, or nil when its clock does not run.
local function t_tick(self, n, depth)
  local c = self.ch[n]
  local sel = c.cmr & 7
  if sel <= 3 then return TC_DIV[sel] * self.ipt end
  if sel == 4 or depth > 2 then return nil end
  local x = sel - 5
  local src = (self.bmr >> (2 * x)) & 3
  if src < 2 then return nil end
  local m = TC_XC[x][src]
  if m == x then return nil end
  local s = self.ch[m]
  -- TIOAm toggling on its RC compare: one rising edge per two periods.
  if not (s.en and s.started) or (s.cmr >> 15) & 1 == 0 or (s.cmr >> 13) & 3 ~= 2 or (s.cmr >> 18) & 3 ~= 3 or s.rc == 0 then
    return nil
  end
  local st = t_tick(self, m, depth + 1)
  return st and 2 * s.rc * st or nil
end
-- BMR's TCnXCnS: values 2 and 3 are the other two channels' TIOA (XC0:
-- TIOA1, TIOA2; XC1: TIOA0, TIOA2; XC2: TIOA0, TIOA1).
-- TC2XC2S is UNRESOLVED: the sources disagree and no SAM3X was at hand.
-- The SAM3X's own header and SVD (sam3xa component_tc.h; so do the sam3n,
-- sam3s, sam3u and first sam4s headers of ArduinoCore-sam) name 2 TIOA1
-- and 3 TIOA2. The datasheet's block diagram draws TIOA0 and TIOA1, and
-- Atmel's later headers for the same timer block say so too (ASF's sam4e,
-- samg55, same70, samv71 component/tc.h: TC_BMR_TC2XC2S_TIOA0 2, _TIOA1
-- 3). The model follows the diagram and the later headers, because the
-- other reading has value 3 clock channel 2 from its own output and
-- breaks the pattern of the other two fields -- it reads as an error
-- Atmel corrected. Firmware written to the SAM3X header's names
-- (TC_BMR_TC2XC2S_TIOA1 = 2) gets TIOA0 here.
TC_XC = { [0] = { [2] = 1, [3] = 2 }, [1] = { [2] = 0, [3] = 2 }, [2] = { [2] = 0, [3] = 1 } }
local function t_n(c, dev) return (dev:icount() - c.base) // c.tick end
local function t_count(c, dev)
  if not c.run then return c.frozen end
  return t_n(c, dev) % c.per
end
-- The first count after `last` whose value is v, or nil.
local function t_next(c, v)
  if v >= c.per then return nil end
  return c.last + 1 + ((v - (c.last + 1)) % c.per)
end
local function t_watch(c)
  -- { flag, the counter value that sets it }
  local w = {}
  if (c.cmr >> 15) & 1 == 1 then w[#w + 1] = { 0x04, c.ra }; w[#w + 1] = { 0x08, c.rb } end
  if t_uprc(c) and c.rc > 0 then
    w[#w + 1] = { 0x10, 0 }
  else
    w[#w + 1] = { 0x10, c.rc }; w[#w + 1] = { 0x01, 0 }
  end
  return w
end
-- The flags of the counts passed since the channel was last looked at.
-- `at`: the time to account up to (now, or the moment the channel's clock
-- source stopped).
local function t_events(c, dev, at)
  if not c.run then return end
  local n1 = at and (at - c.base) // c.tick or t_n(c, dev)
  if n1 <= c.last then return end
  -- A waveform with CPCSTOP (6) or CPCDIS (7): the first RC compare stops
  -- the clock, and nothing after it happens.
  local stop
  if (c.cmr >> 15) & 1 == 1 and c.cmr & 0xc0 ~= 0 then
    local v = (t_uprc(c) and c.rc > 0) and 0 or c.rc
    local k = t_next(c, v)
    if k and k <= n1 then stop, n1 = v, k end
  end
  for _, e in ipairs(t_watch(c)) do
    local k = t_next(c, e[2])
    if k and k <= n1 then c.sr = c.sr | e[1] end
  end
  c.last = n1
  if stop then
    c.stop_at = c.base + n1 * c.tick
    c.frozen, c.run, c.started = stop, false, false
    if c.cmr & 0x80 ~= 0 then c.en = false end
  end
end
-- The channel whose TIOA clocks channel n through BMR, or nil.
local function t_src(self, n)
  local sel = self.ch[n].cmr & 7
  if sel < 5 then return nil end
  local x = sel - 5
  local m = TC_XC[x][(self.bmr >> (2 * x)) & 3]
  if m ~= n then return m end
end
-- A clock source first, then what it clocks: a source that a CPCSTOP or
-- CPCDIS stopped since the last look gave no edge after its stop, so the
-- channel it clocks is accounted (its flags, its count) up to that moment
-- and no further, however late the stop is noticed.
local function t_sync(self, dev)
  local now = dev:icount()
  local done = {}
  for n = 0, 2 do self.ch[n].stop_at = nil end
  for pass = 1, 4 do
    for n = 0, 2 do
      local m = t_src(self, n)
      if not done[n] and (m == nil or done[m] or pass == 4) then
        local c = self.ch[n]
        local at = now
        if m and self.ch[m].stop_at and self.ch[m].stop_at < at then at = self.ch[m].stop_at end
        t_events(c, dev, at)
        if c.run then
          c.frozen = ((at - c.base) // c.tick) % c.per
          -- Its own stop time, for a channel it clocks in turn: when its
          -- source stopped.
          if at < now then c.stop_at = at end
        end
        c.o_run, c.o_tick, c.o_per = c.run, c.tick, c.per
        done[n] = true
      end
    end
  end
end
-- `touched`: the channel a write changed (its timer is set again); any
-- other keeps its base and its timer unless its clock or period changed.
local function t_start(self, dev, touched)
  local now = dev:icount()
  for n = 0, 2 do
    local c = self.ch[n]
    local tick = (c.en and c.started) and t_tick(self, n, 0) or nil
    c.run = tick ~= nil
    c.tick = tick or 1
    c.per = t_period(c)
    local changed = not (c.o_run and c.run and c.o_tick == c.tick and c.o_per == c.per) or c.rebase
    c.rebase = false
    if c.run then
      if changed then
        c.frozen = c.frozen % c.per
        c.base = now - c.frozen * c.tick
        c.last = c.frozen
      end
      if changed or n == touched then
        local best
        for _, e in ipairs(t_watch(c)) do
          if c.imr & e[1] ~= 0 then
            local k = t_next(c, e[2])
            if k and (not best or k < best) then best = k end
          end
        end
        if best then dev:schedule(n, c.base + best * c.tick) else dev:cancel(n) end
      end
    else
      dev:cancel(n)
    end
    dev:irq(n, (c.sr & c.imr) ~= 0)
  end
end
function tc.tick(self, dev, key, now)
  if not self.ch[key] then return end
  t_sync(self, dev)
  t_start(self, dev, key)
end
function tc.read(self, dev, offset, size)
  local w = offset & ~3
  if w < 0xc0 then
    local n, r = w >> 6, w & 0x3c
    local c = self.ch[n]
    if r == 0x10 or r == 0x20 then
      -- A stop at an RC compare found now: the timers and any channel this
      -- one clocks follow.
      t_sync(self, dev)
      t_start(self, dev, nil)
    end
    if r == 0x04 then return c.cmr
    elseif r == 0x10 then return t_count(c, dev)
    elseif r == 0x14 then return c.ra elseif r == 0x18 then return c.rb elseif r == 0x1c then return c.rc
    elseif r == 0x20 then
      t_events(c, dev)
      local v = c.sr | (c.en and (1 << 16) or 0)
      c.sr = 0
      dev:irq(n, false)
      return v
    elseif r == 0x2c then return c.imr end
    return 0
  end
  if w == 0xc4 then return self.bmr end
  if w == 0xc0 then return 0 end
  return self.regs[w] or 0
end
function tc.write(self, dev, offset, size, value)
  local w = offset & ~3
  value = value & 0xffffffff
  t_sync(self, dev)
  local touched
  if w < 0xc0 then
    local n, r = w >> 6, w & 0x3c
    local c = self.ch[n]
    touched = n
    if r == 0x00 then
      if value & 1 ~= 0 then c.en = true end
      if value & 2 ~= 0 then c.en = false; c.started = false end
      if value & 4 ~= 0 and c.en then c.started = true; c.frozen = 0; c.rebase = true end
    elseif r == 0x04 then c.cmr = value
    elseif r == 0x14 then c.ra = value elseif r == 0x18 then c.rb = value elseif r == 0x1c then c.rc = value
    elseif r == 0x24 then c.imr = c.imr | (value & 0xff)
    elseif r == 0x28 then c.imr = c.imr & ~value & 0xff end
    -- A compare register moved: the counts so far are accounted for
    -- (t_sync); from here the new value is watched.
  elseif w == 0xc0 then
    if value & 1 ~= 0 then
      for n = 0, 2 do
        local c = self.ch[n]
        if c.en then c.started = true; c.frozen = 0; c.rebase = true end
      end
    end
  elseif w == 0xc4 then self.bmr = value
  else self.regs[w] = value end
  t_start(self, dev, touched)
end

return { name = "lib-sam3x", models = { regfile = regfile, pmc = pmc, uart = uart, pio = pio, tc = tc } }
