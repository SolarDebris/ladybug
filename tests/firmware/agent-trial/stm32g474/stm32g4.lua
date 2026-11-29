-- stm32.lua -- STM32 peripherals, a Lua port of stm32.c.
-- Models: usart (v1 F1/F4, v2 L4/F7), rcc (f1/f4/l4 clock, ready-on-enable),
-- regfile (generic register file with init/set/clear/mirror/w1c rules).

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

-- ---------------- regfile ----------------
local regfile = {}
local function rf_new(args)
  local self = { size = (math.tointeger(args.size) or 0x400) & ~3,
                 fill = math.tointeger(args.fill) or 0,
                 regs = {}, init = {},
                 set = args.set or {}, clear = args.clear or {}, w1c = args.w1c or {},
                 mirror = args.mirror or {}, mirror_field = args.mirror_field or {} }
  for off = 0, self.size - 4, 4 do self.init[off] = self.fill end
  for k, v in pairs(args.init or {}) do self.init[math.tointeger(k) or tonumber(k)] = math.tointeger(v) or tonumber(v) end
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
  -- The write fast path: rule-free words are plain storage on the host.
  self.fast = #self.mirror == 0 and #self.mirror_field == 0
  if self.fast then
    for off = 0, self.size - 4, 4 do
      if rf_plain(self, off) then dev:shadow(off, self.regs[off]); dev:write_shadow(off) end
    end
  end
end
numkey = function(t, w)
  -- machine-file JSON keys arrive as strings ("0x04"); accept both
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
  -- A fast-path word lives on the host: the host answers reads of the word
  -- offset itself, but a narrow read at +1..+3 still lands here.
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

-- ---------------- rcc ----------------
local function rcc_setup(self, family)
  local function ini(o,v) self.init[o]=v end
  local function mir(o,a,b) self.mirror[#self.mirror+1]={o,a,b} end
  local function fld(o,a,b) self.mirror_field[#self.mirror_field+1]={o,a,b} end
  local cfgr, bdcr, csr
  if family == "f1" then cfgr,bdcr,csr=0x04,0x20,0x24; ini(0x00,0x83); ini(0x24,0x0c000000); mir(0x00,0,1)
  elseif family == "f4" then cfgr,bdcr,csr=0x08,0x70,0x74; ini(0x00,0x83); ini(0x04,0x24003010); ini(0x74,0x0e000000); ini(0x84,0x24003000); mir(0x00,0,1)
  elseif family == "l4" then cfgr,bdcr,csr=0x08,0x90,0x94; ini(0x00,0x63); ini(0x0c,0x1000); ini(0x94,0x0c000600); mir(0x00,0,1); mir(0x00,8,10); mir(0x98,0,1)
  -- G4 (RM0440 7.4): CR 0x500 (HSION, HSIRDY), ICSCR 0x40000000 (HSITRIM 64),
  -- CFGR 0x5 (SW=SWS=HSI16), PLLCFGR 0x1000, CSR 0x0c000000; CRRCR 0x98 HSI48ON->RDY.
  elseif family == "g4" then cfgr,bdcr,csr=0x08,0x90,0x94; ini(0x00,0x500); ini(0x04,0x40000000); ini(0x08,0x5); ini(0x0c,0x1000); ini(0x94,0x0c000000); mir(0x00,8,10); mir(0x98,0,1)
  else return false end
  mir(0x00,16,17); mir(0x00,24,25); mir(0x00,26,27); mir(0x00,28,29)
  fld(cfgr,0,2); mir(bdcr,0,1); mir(csr,0,1)
  return true
end
local rcc = {}
function rcc.create(dev, args)
  local s = rf_new(args); local fam = args.family or "f1"
  if not rcc_setup(s, fam) then dev:log("rcc: unknown family "..fam); return nil end
  regfile.reset(s, dev); return s
end
rcc.read, rcc.write, rcc.reset = regfile.read, regfile.write, regfile.reset

-- ---------------- usart ----------------
local TXE, TC, RXNE = 1<<7, 1<<6, 1<<5
local usart = {}
function usart.create(dev, args)
  local lay = args.layout or "v1"
  if lay ~= "v1" and lay ~= "v2" then dev:log("usart: layout must be v1 or v2"); return nil end
  return { v2 = (lay == "v2"), rx = args.rx or "none",
           cr1=0,cr2=0,cr3=0,brr=0,gtpr=0,rtor=0,rxdata=0,rxne=false }
end
function usart.reset(self, dev, kind) self.cr1,self.cr2,self.cr3,self.brr,self.gtpr,self.rtor,self.rxdata,self.rxne=0,0,0,0,0,0,0,false end
local function ue(self) if self.v2 then return (self.cr1 & 1) ~= 0 else return (self.cr1 >> 13 & 1) ~= 0 end end
local function te(self) return (self.cr1 >> 3 & 1) ~= 0 end
local function re(self) return (self.cr1 >> 2 & 1) ~= 0 end
local function poll_rx(self, dev)
  if self.rx ~= "fuzz" or self.rxne or not ue(self) or not re(self) then return end
  local b = dev:fuzz_input(1); if b then self.rxdata = b & 0x1ff; self.rxne = true end
end
local function status(self)
  local s = TXE | TC | (self.rxne and RXNE or 0)
  if self.v2 then if te(self) then s = s | (1<<21) end; if re(self) then s = s | (1<<22) end end
  return s
end
local function usart_irq(self, dev)
  local s, c = status(self), self.cr1
  local lvl = ((s&TXE)~=0 and (c&(1<<7))~=0) or ((s&TC)~=0 and (c&(1<<6))~=0) or ((s&RXNE)~=0 and (c&(1<<5))~=0)
  dev:irq(0, lvl and ue(self))
end
local function tx(self, dev, value) if ue(self) and te(self) then dev:console_write(string.char(value & 0xff)) end end
function usart.read(self, dev, offset, size)
  local w = offset & ~3; local v = 0; poll_rx(self, dev)
  if not self.v2 then
    if w==0x00 then v=status(self) elseif w==0x04 then v=self.rxdata; self.rxne=false
    elseif w==0x08 then v=self.brr elseif w==0x0c then v=self.cr1 elseif w==0x10 then v=self.cr2
    elseif w==0x14 then v=self.cr3 elseif w==0x18 then v=self.gtpr end
  else
    if w==0x00 then v=self.cr1 elseif w==0x04 then v=self.cr2 elseif w==0x08 then v=self.cr3
    elseif w==0x0c then v=self.brr elseif w==0x10 then v=self.gtpr elseif w==0x14 then v=self.rtor
    elseif w==0x1c then v=status(self) elseif w==0x24 then v=self.rxdata; self.rxne=false end
  end
  usart_irq(self, dev)
  return extract(v, offset, size)
end
function usart.write(self, dev, offset, size, value)
  local w = offset & ~3
  if not self.v2 then
    if w==0x04 then tx(self,dev,value) elseif w==0x08 then self.brr=merge(self.brr,offset,size,value)
    elseif w==0x0c then self.cr1=merge(self.cr1,offset,size,value) elseif w==0x10 then self.cr2=merge(self.cr2,offset,size,value)
    elseif w==0x14 then self.cr3=merge(self.cr3,offset,size,value) elseif w==0x18 then self.gtpr=merge(self.gtpr,offset,size,value) end
  else
    if w==0x00 then self.cr1=merge(self.cr1,offset,size,value) elseif w==0x04 then self.cr2=merge(self.cr2,offset,size,value)
    elseif w==0x08 then self.cr3=merge(self.cr3,offset,size,value) elseif w==0x0c then self.brr=merge(self.brr,offset,size,value)
    elseif w==0x10 then self.gtpr=merge(self.gtpr,offset,size,value) elseif w==0x14 then self.rtor=merge(self.rtor,offset,size,value)
    elseif w==0x18 then if (value & 8) ~= 0 then self.rxne=false end elseif w==0x28 then tx(self,dev,value) end
  end
  usart_irq(self, dev)
end

return { name = "lbt-stm32", models = { usart = usart, rcc = rcc, regfile = regfile } }
