-- stm32.lua: the model library's STM32 blocks (PLAN.md M28 RH-1;
-- plugins/lib/manifest.json says which part each matches and what it leaves
-- out). Grown from tests/firmware/plugins/stm32.lua (RCC, USART, the
-- register file) and AG-7's STM32G4 trial model (the G4 RCC); PWR, FLASH,
-- GPIO and TIM are new.
--
--   rcc    args.family f1 | f4 (F2/F4/F7) | l4 (L4/L4+/WB) | g4: reset values
--          from the reference manuals, every ready bit following its enable
--          bit (HSI, HSE, PLL, PLLI2S/SAI1, PLLSAI/SAI2, LSE, LSI, HSI48,
--          MSI), CFGR.SWS following SW
--   pwr    args.family f4: CSR ODRDY/ODSWRDY follow CR ODEN/ODSWEN, VOSRDY
--          and BRR set; l4 (L4/G4/WB): SR2.VOSF clear, REGLPF following
--          CR1.LPR; f1: storage
--   flash  args.family f1 | f4 | l4 (L4/G4): ACR kept (HAL reads LATENCY
--          back), SR never busy, CR.LOCK cleared by the key sequence
--   gpio   args.layout v1 (F1: CRL/CRH) | v2 (everything else: MODER...):
--          BSRR/BRR into ODR; IDR reads ODR for output pins, else
--          args.idr's bit, else the pull-up
--   usart  args.layout v1 (F1/F2/F4: SR/DR) | v2 (F0/F3/F7/L4/G4/H7:
--          ISR/RDR/TDR): transmit to the console at once (TXE, TC always
--          set; TEACK/REACK follow TE/RE), receive from args.rx = "console"
--          (default) | "fuzz" | "none"; the interrupt for TXE/TC/RXNE
--   tim    a general-purpose timer: CNT counts at the CPU clock divided by
--          PSC+1 (args.insns_per_tick, default 1) up to ARR; UIF and the
--          update interrupt when it wraps; compare channels, capture and
--          the down/centre modes are storage
--   regfile the register file of tests/firmware/plugins/stm32.lua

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
local function rf_new(args)
  local self = { size = (num(args.size) or 0x400) & ~3,
                 fill = num(args.fill) or 0,
                 regs = {}, init = {},
                 set = args.set or {}, clear = args.clear or {}, w1c = args.w1c or {},
                 mirror = args.mirror or {}, mirror_field = args.mirror_field or {} }
  for off = 0, self.size - 4, 4 do self.init[off] = self.fill end
  for k, v in pairs(args.init or {}) do self.init[num(k)] = num(v) end
  return self
end
local numkey
local function rf_plain(self, w)
  return not (numkey(self.set, w) or numkey(self.clear, w) or numkey(self.w1c, w))
end
function regfile.create(dev, args) local s = rf_new(args); regfile.reset(s, dev); return s end
function regfile.reset(self, dev, kind)
  self.regs = {}
  for off = 0, self.size - 4, 4 do self.regs[off] = self.init[off] or self.fill end
  -- The write fast path: rule-free words are plain storage on the host
  -- (unless a model reads one register to answer another: no_fast).
  self.fast = not self.no_fast and #self.mirror == 0 and #self.mirror_field == 0
  if self.fast then
    for off = 0, self.size - 4, 4 do
      if rf_plain(self, off) then dev:shadow(off, self.regs[off]); dev:write_shadow(off) end
    end
  end
end
numkey = function(t, w)
  return t[w] or t[string.format("0x%x", w)] or t[tostring(w)]
end
local function rf_value(self, w)
  local v = self.regs[w] or 0
  for _, m in ipairs(self.mirror) do if m[1] == w then local bit = (v >> m[2]) & 1; v = (v & ~(1 << m[3])) | (bit << m[3]) end end
  for _, m in ipairs(self.mirror_field) do if m[1] == w then local f = (v >> m[2]) & 3; v = (v & ~(3 << m[3])) | (f << m[3]) end end
  local sv = numkey(self.set, w); if sv then v = v | sv end
  local cv = numkey(self.clear, w); if cv then v = v & ~cv end
  return v & 0xffffffff
end
function regfile.read(self, dev, offset, size)
  local w = offset & ~3
  if w + 4 > self.size then return 0 end
  local fv = self.fast and dev:shadowed(w)
  if fv then return extract(fv, offset, size) end
  return extract(rf_value(self, w), offset, size)
end
function regfile.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w + 4 > self.size then return end
  local nv = merge(self.regs[w] or 0, offset, size, value)
  local wc = numkey(self.w1c, w)
  if wc then local written = merge(0, offset, size, value); nv = (nv & ~wc) | ((self.regs[w] or 0) & wc & ~written) end
  self.regs[w] = nv & 0xffffffff
end

-- A regfile-based model: `setup(self, args)` adds its rules.
local function rule_model(setup)
  local m = {}
  function m.create(dev, args)
    local s = rf_new(args)
    local why = setup(s, args)
    if why then dev:log(why); return nil end
    regfile.reset(s, dev)
    return s
  end
  m.read, m.write, m.reset = regfile.read, regfile.write, regfile.reset
  return m
end
local function ini(s, o, v) s.init[o] = v end
local function mir(s, o, a, b) s.mirror[#s.mirror + 1] = { o, a, b } end
local function fld(s, o, a, b) s.mirror_field[#s.mirror_field + 1] = { o, a, b } end

-- ---------------- rcc ----------------
local rcc = rule_model(function(s, args)
  local fam = args.family or "f4"
  local cfgr, bdcr, csr
  if fam == "f1" then
    cfgr, bdcr, csr = 0x04, 0x20, 0x24
    ini(s, 0x00, 0x83); ini(s, 0x24, 0x0c000000); mir(s, 0x00, 0, 1)
  elseif fam == "f4" then
    cfgr, bdcr, csr = 0x08, 0x70, 0x74
    ini(s, 0x00, 0x83); ini(s, 0x04, 0x24003010); ini(s, 0x74, 0x0e000000); ini(s, 0x84, 0x24003000); mir(s, 0x00, 0, 1)
  elseif fam == "l4" then
    cfgr, bdcr, csr = 0x08, 0x90, 0x94
    ini(s, 0x00, 0x63); ini(s, 0x0c, 0x1000); ini(s, 0x94, 0x0c000600); mir(s, 0x00, 0, 1); mir(s, 0x00, 8, 10); mir(s, 0x98, 0, 1)
  elseif fam == "g4" then
    -- RM0440 7.4: CR 0x500 (HSION, HSIRDY), ICSCR HSITRIM 64, CFGR SW=SWS=HSI16,
    -- PLLCFGR 0x1000, CSR 0x0c000000; CRRCR (0x98) HSI48ON -> HSI48RDY.
    cfgr, bdcr, csr = 0x08, 0x90, 0x94
    ini(s, 0x00, 0x500); ini(s, 0x04, 0x40000000); ini(s, 0x08, 0x5); ini(s, 0x0c, 0x1000); ini(s, 0x94, 0x0c000000)
    mir(s, 0x00, 8, 10); mir(s, 0x98, 0, 1)
  else
    return "rcc: args.family must be f1, f4, l4 or g4, not " .. tostring(fam)
  end
  mir(s, 0x00, 16, 17); mir(s, 0x00, 24, 25); mir(s, 0x00, 26, 27); mir(s, 0x00, 28, 29)
  fld(s, cfgr, 0, 2); mir(s, bdcr, 0, 1); mir(s, csr, 0, 1)
end)

-- ---------------- pwr ----------------
local pwr = rule_model(function(s, args)
  local fam = args.family or "f4"
  if fam == "f4" then
    -- RM0090 5.4: CR VOS (reset 0xc000), ODEN 16, ODSWEN 17; CSR ODRDY 16,
    -- ODSWRDY 17, VOSRDY 14, BRR 3 following BRE 9.
    ini(s, 0x00, 0xc000)
    s.set[0x4] = 1 << 14
    s.mirror_cr = true
  elseif fam == "l4" or fam == "g4" then
    -- RM0351/RM0440: CR1 VOS range 1 (0x200); SR2 (0x14) VOSF clear,
    -- REGLPF following CR1.LPR (14); G4 CR5 (0x80) R1MODE (0x100).
    ini(s, 0x00, 0x200); ini(s, 0x80, 0x100)
    s.clear[0x14] = 1 << 10
  elseif fam ~= "f1" then
    return "pwr: args.family must be f1, f4, l4 or g4, not " .. tostring(fam)
  end
  s.family = fam
  s.no_fast = true
end)
-- The cross-register rules (a bit of one register following another's) are
-- more than the register file's same-word mirrors.
local pwr_read = pwr.read
function pwr.read(self, dev, offset, size)
  local w = offset & ~3
  if self.family == "f4" and w == 0x4 then
    local cr, csr = self.regs[0] or 0, self.regs[4] or 0
    local v = (csr & ~0x00034008) | (1 << 14) | (cr & 0x30000) | (((csr >> 9) & 1) << 3)
    return extract(v, offset, size)
  end
  if (self.family == "l4" or self.family == "g4") and w == 0x14 then
    local v = ((self.regs[0] or 0) >> 14 & 1) << 9
    return extract(v, offset, size)
  end
  return pwr_read(self, dev, offset, size)
end

-- ---------------- flash ----------------
local FLASH = {
  -- keyr, sr, cr, the LOCK bit, cr's reset value
  f1 = { keyr = 0x04, sr = 0x0c, cr = 0x10, lock = 1 << 7, cr_reset = 0x80 },
  f4 = { keyr = 0x04, sr = 0x0c, cr = 0x10, lock = 1 << 31, cr_reset = 0x80000000 },
  l4 = { keyr = 0x08, sr = 0x10, cr = 0x14, lock = 1 << 31, cr_reset = 0xc0000000 },
}
FLASH.g4 = FLASH.l4
local flash = {}
function flash.create(dev, args)
  local lay = FLASH[args.family or "f4"]
  if not lay then dev:log("flash: args.family must be f1, f4, l4 or g4"); return nil end
  local s = { lay = lay, regs = {}, keys = 0, acr_reset = num(args.acr) or (args.family == "g4" and 0x600 or 0) }
  flash.reset(s, dev)
  return s
end
function flash.reset(self, dev, kind)
  self.regs = { [0] = self.acr_reset, [self.lay.cr] = self.lay.cr_reset }
  self.keys = 0
end
function flash.read(self, dev, offset, size)
  local w = offset & ~3
  if w == self.lay.sr then return 0 end -- never busy, no errors
  return extract(self.regs[w] or 0, offset, size)
end
function flash.write(self, dev, offset, size, value)
  local w = offset & ~3
  local lay = self.lay
  if w == lay.keyr then
    if value == 0x45670123 then self.keys = 1
    elseif value == 0xcdef89ab and self.keys == 1 then
      self.regs[lay.cr] = (self.regs[lay.cr] or 0) & ~lay.lock; self.keys = 0
    else self.keys = 0 end
    return
  end
  if w == lay.sr then return end -- write-1-to-clear flags: none are ever set
  self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
end

-- ---------------- gpio ----------------
local gpio = {}
function gpio.create(dev, args)
  local v1 = (args.layout or "v2") == "v1"
  local s = { v1 = v1, idr_in = num(args.idr), regs = {},
              moder_reset = num(args.moder) or 0, pupdr_reset = num(args.pupdr) or 0 }
  gpio.reset(s, dev)
  return s
end
function gpio.reset(self, dev, kind)
  if self.v1 then
    self.regs = { [0x0] = 0x44444444, [0x4] = 0x44444444 }
  else
    self.regs = { [0x0] = self.moder_reset, [0xc] = self.pupdr_reset }
  end
end
local function gpio_odr(self) return self.v1 and 0xc or 0x14 end
local function gpio_idr(self)
  local odr = self.regs[gpio_odr(self)] or 0
  local out, pull = 0, 0
  if self.v1 then
    for pin = 0, 15 do
      local cfg = ((self.regs[pin < 8 and 0 or 4] or 0) >> ((pin % 8) * 4)) & 0xf
      if cfg & 3 ~= 0 then out = out | (1 << pin)
      elseif cfg == 8 then pull = pull | (((odr >> pin) & 1) << pin) end -- input pull-up/down: ODR picks
    end
  else
    local moder, pupdr = self.regs[0] or 0, self.regs[0xc] or 0
    for pin = 0, 15 do
      local mode = (moder >> (pin * 2)) & 3
      if mode == 1 or mode == 2 then out = out | (1 << pin) end
      if ((pupdr >> (pin * 2)) & 3) == 1 then pull = pull | (1 << pin) end
    end
  end
  local inputs = self.idr_in or pull
  return ((odr & out) | (inputs & ~out)) & 0xffff
end
function gpio.read(self, dev, offset, size)
  local w = offset & ~3
  local v
  if (self.v1 and w == 0x8) or (not self.v1 and w == 0x10) then v = gpio_idr(self)
  elseif (self.v1 and (w == 0x10 or w == 0x14)) or (not self.v1 and (w == 0x18 or w == 0x28)) then v = 0 -- write-only
  else v = self.regs[w] or 0 end
  return extract(v, offset, size)
end
function gpio.write(self, dev, offset, size, value)
  local w = offset & ~3
  local odr = gpio_odr(self)
  local bsrr, brr = self.v1 and 0x10 or 0x18, self.v1 and 0x14 or 0x28
  if w == bsrr then
    local v = merge(0, offset, size, value)
    self.regs[odr] = ((self.regs[odr] or 0) | (v & 0xffff)) & ~(v >> 16)
  elseif w == brr then
    self.regs[odr] = (self.regs[odr] or 0) & ~(value & 0xffff)
  elseif (self.v1 and w == 0x8) or (not self.v1 and w == 0x10) then
    -- IDR is read-only
  else
    self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
  end
end

-- ---------------- usart ----------------
local TXE, TC, RXNE = 1 << 7, 1 << 6, 1 << 5
local usart = {}
function usart.create(dev, args)
  local lay = args.layout or "v1"
  if lay ~= "v1" and lay ~= "v2" then dev:log("usart: args.layout must be v1 or v2"); return nil end
  return { v2 = (lay == "v2"), rx = args.rx or "console",
           cr1 = 0, cr2 = 0, cr3 = 0, brr = 0, gtpr = 0, rtor = 0, presc = 0, rxdata = 0, rxne = false }
end
function usart.reset(self, dev, kind)
  self.cr1, self.cr2, self.cr3, self.brr, self.gtpr, self.rtor, self.presc, self.rxdata, self.rxne = 0, 0, 0, 0, 0, 0, 0, 0, false
end
local function ue(self) if self.v2 then return (self.cr1 & 1) ~= 0 else return (self.cr1 >> 13 & 1) ~= 0 end end
local function te(self) return (self.cr1 >> 3 & 1) ~= 0 end
local function re(self) return (self.cr1 >> 2 & 1) ~= 0 end
local function poll_rx(self, dev)
  if self.rxne or not ue(self) or not re(self) then return end
  local b
  if self.rx == "fuzz" then b = dev:fuzz_input(1)
  elseif self.rx == "console" then b = dev:console_read() end
  if b then self.rxdata = b & 0x1ff; self.rxne = true end
end
local function status(self)
  local s = TXE | TC | (self.rxne and RXNE or 0)
  if self.v2 then if te(self) then s = s | (1 << 21) end; if re(self) then s = s | (1 << 22) end end
  return s
end
local function usart_irq(self, dev)
  local s, c = status(self), self.cr1
  local lvl = ((s & TXE) ~= 0 and (c & (1 << 7)) ~= 0) or ((s & TC) ~= 0 and (c & (1 << 6)) ~= 0) or ((s & RXNE) ~= 0 and (c & (1 << 5)) ~= 0)
  dev:irq(0, lvl and ue(self))
end
local function tx(self, dev, value) if ue(self) and te(self) then dev:console_write(string.char(value & 0xff)) end end
function usart.read(self, dev, offset, size)
  local w = offset & ~3; local v = 0; poll_rx(self, dev)
  if not self.v2 then
    if w == 0x00 then v = status(self) elseif w == 0x04 then v = self.rxdata; self.rxne = false
    elseif w == 0x08 then v = self.brr elseif w == 0x0c then v = self.cr1 elseif w == 0x10 then v = self.cr2
    elseif w == 0x14 then v = self.cr3 elseif w == 0x18 then v = self.gtpr end
  else
    if w == 0x00 then v = self.cr1 elseif w == 0x04 then v = self.cr2 elseif w == 0x08 then v = self.cr3
    elseif w == 0x0c then v = self.brr elseif w == 0x10 then v = self.gtpr elseif w == 0x14 then v = self.rtor
    elseif w == 0x1c then v = status(self) elseif w == 0x24 then v = self.rxdata; self.rxne = false
    elseif w == 0x2c then v = self.presc end
  end
  usart_irq(self, dev)
  return extract(v, offset, size)
end
function usart.write(self, dev, offset, size, value)
  local w = offset & ~3
  if not self.v2 then
    if w == 0x04 then tx(self, dev, value) elseif w == 0x08 then self.brr = merge(self.brr, offset, size, value)
    elseif w == 0x0c then self.cr1 = merge(self.cr1, offset, size, value) elseif w == 0x10 then self.cr2 = merge(self.cr2, offset, size, value)
    elseif w == 0x14 then self.cr3 = merge(self.cr3, offset, size, value) elseif w == 0x18 then self.gtpr = merge(self.gtpr, offset, size, value) end
  else
    if w == 0x00 then self.cr1 = merge(self.cr1, offset, size, value) elseif w == 0x04 then self.cr2 = merge(self.cr2, offset, size, value)
    elseif w == 0x08 then self.cr3 = merge(self.cr3, offset, size, value) elseif w == 0x0c then self.brr = merge(self.brr, offset, size, value)
    elseif w == 0x10 then self.gtpr = merge(self.gtpr, offset, size, value) elseif w == 0x14 then self.rtor = merge(self.rtor, offset, size, value)
    elseif w == 0x18 then if (value & 8) ~= 0 then self.rxne = false end
    elseif w == 0x28 then tx(self, dev, value) elseif w == 0x2c then self.presc = value & 0xf end
  end
  usart_irq(self, dev)
end

-- ---------------- tim ----------------
-- CR1 0x00 (CEN 0), DIER 0x0c (UIE 0), SR 0x10 (UIF 0, rc_w0), EGR 0x14
-- (UG 0), CNT 0x24, PSC 0x28, ARR 0x2c; the rest storage.
local tim = {}
function tim.create(dev, args)
  local s = { ipt = num(args.insns_per_tick) or 1, regs = {}, base = 0, frozen = 0 }
  if s.ipt < 1 then s.ipt = 1 end
  tim.reset(s, dev)
  return s
end
function tim.reset(self, dev, kind)
  self.regs = { [0x2c] = num(self.arr_reset) or 0xffff }
  self.base, self.frozen = 0, 0
  dev:cancel(0)
end
local function tim_period(self) return ((self.regs[0x28] or 0) + 1) * self.ipt end
local function tim_running(self) return ((self.regs[0] or 0) & 1) ~= 0 end
local function tim_span(self) return (self.regs[0x2c] or 0xffff) + 1 end
local function tim_count(self, dev)
  if not tim_running(self) then return self.frozen end
  return ((dev:icount() - self.base) // tim_period(self)) % tim_span(self)
end
local function tim_irq(self, dev)
  dev:irq(0, ((self.regs[0x10] or 0) & (self.regs[0x0c] or 0) & 1) ~= 0)
end
local function tim_schedule(self, dev)
  if not tim_running(self) then dev:cancel(0) return end
  local per, span = tim_period(self), tim_span(self)
  local n = (dev:icount() - self.base) // (per * span)
  dev:schedule(0, self.base + (n + 1) * per * span)
end
local function tim_restart(self, dev, cnt)
  self.base = dev:icount() - cnt * tim_period(self)
end
function tim.tick(self, dev, key, now)
  self.regs[0x10] = (self.regs[0x10] or 0) | 1
  tim_irq(self, dev)
  tim_schedule(self, dev)
end
function tim.read(self, dev, offset, size)
  local w = offset & ~3
  if w == 0x24 then return extract(tim_count(self, dev), offset, size) end
  if w == 0x14 then return 0 end
  return extract(self.regs[w] or 0, offset, size)
end
function tim.write(self, dev, offset, size, value)
  local w = offset & ~3
  local cnt = tim_count(self, dev)
  if w == 0x10 then
    self.regs[0x10] = (self.regs[0x10] or 0) & merge(0xffffffff, offset, size, value) -- rc_w0
  elseif w == 0x14 then
    if (value & 1) ~= 0 then cnt = 0; tim_restart(self, dev, 0); self.frozen = 0 end
  elseif w == 0x24 then
    cnt = value & 0xffffffff; self.frozen = cnt; tim_restart(self, dev, cnt)
  else
    local was = tim_running(self)
    self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
    if w == 0 then
      if tim_running(self) and not was then tim_restart(self, dev, self.frozen)
      elseif was and not tim_running(self) then self.frozen = cnt end
    elseif w == 0x28 or w == 0x2c then
      tim_restart(self, dev, cnt % tim_span(self))
    end
  end
  tim_irq(self, dev)
  tim_schedule(self, dev)
end

return { name = "lib-stm32", models = { rcc = rcc, pwr = pwr, flash = flash, gpio = gpio, usart = usart, tim = tim, regfile = regfile } }
