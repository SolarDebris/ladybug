-- stm32_eth.lua: the STM32F4/F7 Ethernet MAC (Synopsys DWC GMAC 3.50a,
-- RM0090 section 33) with its DMA, on ladybug's packet port (PLAN.md M28
-- IO-1; docs/devices.md):
--
--   { "name": "eth", "plugin": "stm32_eth.lua", "model": "eth", "base": "0x40028000",
--     "size": "0x1400", "irq": 61, "net": { "socket": "peer.sock" },
--     "args": { "phy_addr": 0 } }
--
-- Covers: the MAC registers as storage with MACCR's TE/RE and CSTF/APCS
-- (the CRC stripped from a received frame's length, or counted in it),
-- MACFFR (promiscuous, receive-all, broadcast block, the perfect filter on
-- MACA0 with pass-all-multicast and the hash table), MACMIIAR/MACMIIDR to
-- a LAN8742A PHY at args.phy_addr (default 0: BCR with reset, BSR with the
-- link up and autonegotiation done, ID 0x0007/0xc131, ANAR/ANLPAR, the
-- special status register's 100BASE-TX full duplex, the interrupt source
-- and mask registers); the DMA as ST's HAL drives it: DMABMR (software
-- reset, enhanced descriptors: 8 words, or 4), DMAOMR's ST/SR starting the
-- transmit and receive processes and FTF, the descriptor list addresses,
-- DMATPDR/DMARPDR poll demands, chained (TCH/RCH: DESC3 the next) and ring
-- (TER/RER) descriptors, a frame over several receive buffers (FS/LS), the
-- current-descriptor and current-buffer registers, DMASR (TS, TBUS, RS,
-- RBUS, NIS/AIS, the process states) write-1-to-clear, DMAIER and the
-- interrupt. Received frames are taken from the port at a receive poll
-- demand, at a DMASR read and on a host poll every args.poll instructions.
--
-- Leaves out: checksum offload (CIC is ignored: firmware computing its own
-- checksums is unaffected; one relying on insertion sends zeros), the MMC
-- counters (storage), PTP timestamps (DESC6/7 left as they are), VLAN
-- tags, flow control, wake-up frames, transmit and receive timing (a frame
-- goes at once).

local eth = {}

local MACCR, MACFFR, MACHTHR, MACHTLR, MACMIIAR, MACMIIDR = 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14
local MACA0HR, MACA0LR = 0x40, 0x44
local DMABMR, DMATPDR, DMARPDR, DMARDLAR, DMATDLAR, DMASR, DMAOMR, DMAIER =
  0x1000, 0x1004, 0x1008, 0x100c, 0x1010, 0x1014, 0x1018, 0x101c
local DMACHTDR, DMACHRDR, DMACHTBAR, DMACHRBAR = 0x1048, 0x104c, 0x1050, 0x1054
local TS, TBUS, RS, RBUS, AIS, NIS = 1, 4, 0x40, 0x80, 0x8000, 0x10000
local OWN = 0x80000000

local CRC = {}
for i = 0, 255 do
  local c = i
  for _ = 1, 8 do c = (c & 1 ~= 0) and (0xedb88320 ~ (c >> 1)) or (c >> 1) end
  CRC[i] = c
end
local function crc32(s, n)
  local c = 0xffffffff
  for i = 1, n do c = CRC[(c ~ s:byte(i)) & 0xff] ~ (c >> 8) end
  return c ~ 0xffffffff
end

local function rd32(dev, a)
  local s = dev:mem_read(a, 4)
  return s and string.unpack("<I4", s) or 0
end
local function wr32(dev, a, v) dev:mem_write(a, string.pack("<I4", v & 0xffffffff)) end

local function phy_reset(self)
  self.phy = { [0] = 0x3100, [1] = 0x782d, [2] = 0x0007, [3] = 0xc131, [4] = 0x01e1, [5] = 0x45e1,
               [6] = 0x0001, [17] = 0x0002, [18] = 0x00e0, [29] = 0, [30] = 0, [31] = 0x1058 }
end

local function reset(self, dev)
  self.r = { [MACCR] = 0x8000, [MACA0HR] = 0x8000ffff, [MACA0LR] = 0xffffffff, [0x48] = 0x0000ffff,
             [0x4c] = 0xffffffff, [DMABMR] = 0x00020100, [DMASR] = 0, [DMAOMR] = 0 }
  self.tx_cur, self.rx_cur = 0, 0
  self.tx_on, self.rx_on, self.rx_suspended, self.tx_suspended = false, false, false, false
  phy_reset(self)
end

function eth.create(dev, args)
  local s = { phy_addr = math.tointeger(args.phy_addr) or 0, poll = math.tointeger(args.poll) or 20000,
              rx_frames = 0, tx_frames = 0, dropped = 0 }
  reset(s, dev)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + s.poll)
  return s
end

function eth.reset(self, dev, kind)
  reset(self, dev)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + self.poll)
end

local function R(self, o) return self.r[o] or 0 end

local function update_irq(self, dev)
  local sr, ier = R(self, DMASR), R(self, DMAIER)
  local normal = sr & ier & 0x4045      -- TS TBUS RS ERS
  local abnormal = sr & ier & 0x27ba    -- the error and unavailable events
  sr = sr & ~(NIS | AIS)
  if sr & 0x4045 ~= 0 then sr = sr | NIS end
  if sr & 0x27ba ~= 0 then sr = sr | AIS end
  self.r[DMASR] = sr
  local level = (normal ~= 0 and ier & NIS ~= 0) or (abnormal ~= 0 and ier & AIS ~= 0)
  dev:irq(0, level)
end

local function desc_words(self)
  -- Enhanced descriptors (DMABMR.EDE) are 8 words, else 4; DSL words skip
  -- between ring descriptors.
  local bmr = R(self, DMABMR)
  return ((bmr & 0x80) ~= 0 and 8 or 4) + ((bmr >> 2) & 0x1f)
end

local function next_desc(self, dev, a, d0_or_d1, chained_bit, end_bit, base)
  if d0_or_d1 & chained_bit ~= 0 then return rd32(dev, a + 12) end
  if d0_or_d1 & end_bit ~= 0 then return base end
  return a + desc_words(self) * 4
end

-- The receive filter (MACFFR, MACA0, the hash table).
local function accept(self, f)
  local ffr = R(self, MACFFR)
  if ffr & 0x80000001 ~= 0 then return true end -- RA, PM
  local b = { f:byte(1, 6) }
  if b[1] == 0xff and b[2] == 0xff and b[3] == 0xff and b[4] == 0xff and b[5] == 0xff and b[6] == 0xff then
    return ffr & 0x20 == 0 -- BFD
  end
  if b[1] & 1 ~= 0 then
    if ffr & 0x10 ~= 0 then return true end -- PAM
    if ffr & 0x4 ~= 0 then                  -- HM
      local h = (~crc32(f, 6) & 0xffffffff) >> 26
      local t = h >= 32 and R(self, MACHTHR) or R(self, MACHTLR)
      return (t >> (h & 31)) & 1 == 1
    end
    return false
  end
  local hi, lo = R(self, MACA0HR), R(self, MACA0LR)
  local m = { lo & 0xff, (lo >> 8) & 0xff, (lo >> 16) & 0xff, lo >> 24, hi & 0xff, (hi >> 8) & 0xff }
  local same = true
  for i = 1, 6 do same = same and b[i] == m[i] end
  if ffr & 0x8 ~= 0 then return not same end -- DAIF
  return same
end

-- One frame into the receive descriptors. False: none was free (RBUS).
local function receive(self, dev, f)
  -- A runt (no header) or a frame past the largest is dropped by the MAC.
  if #f < 14 or #f > 2000 then self.dropped = self.dropped + 1; return true end
  if not accept(self, f) then return true end
  local cr = R(self, MACCR)
  local etype = (f:byte(13) << 8) | f:byte(14)
  local strip = (cr & 0x80 ~= 0 and etype < 0x600) or (cr & 0x02000000 ~= 0 and etype >= 0x600)
  local data = f
  if not strip then
    local c = crc32(f, #f)
    data = f .. string.pack("<I4", c)
  end
  local base = R(self, DMARDLAR)
  local a = self.rx_cur
  local d0 = rd32(dev, a)
  if d0 & OWN == 0 then
    self.r[DMASR] = R(self, DMASR) | RBUS
    self.rx_suspended = true
    update_irq(self, dev)
    return false
  end
  local off, first = 0, true
  while true do
    local d1 = rd32(dev, a + 4)
    local size = d1 & 0x1fff
    local buf = rd32(dev, a + 8)
    local n = math.min(size, #data - off)
    if n > 0 then dev:mem_write(buf, data:sub(off + 1, off + n)) end
    off = off + n
    self.r[DMACHRDR], self.r[DMACHRBAR] = a, buf
    local last = off >= #data
    local st = (first and 0x200 or 0) | (last and 0x100 or 0)
    if last then
      st = st | (#data << 16)
      if etype >= 0x600 then st = st | 0x20 end -- FT: an Ethernet-type frame
    end
    wr32(dev, a, st)
    a = next_desc(self, dev, a, d1, 0x4000, 0x8000, base)
    first = false
    if last then break end
    if rd32(dev, a) & OWN == 0 then
      -- No room for the rest: the frame is cut short (no LS), as the
      -- hardware's overflow.
      self.r[DMASR] = R(self, DMASR) | RBUS
      self.rx_suspended = true
      break
    end
  end
  self.rx_cur = a
  self.rx_frames = self.rx_frames + 1
  self.r[DMASR] = R(self, DMASR) | RS
  update_irq(self, dev)
  return true
end

local function pull(self, dev)
  if not self.rx_on or self.rx_suspended or R(self, MACCR) & 4 == 0 then return end
  -- One frame per call (a poll demand, a DMASR read, the host poll): a
  -- fuzz-fed port ends the run when the model asks after the input's last
  -- frame, so it must not ask again before the firmware has seen this one.
  if not dev:net_pending() then return end
  if rd32(dev, self.rx_cur) & OWN == 0 then
    self.r[DMASR] = R(self, DMASR) | RBUS
    self.rx_suspended = true
    update_irq(self, dev)
    return
  end
  local f = dev:net_recv()
  if f then receive(self, dev, f) end
end

-- The transmit process: every descriptor the DMA owns, a frame per FS..LS.
local function transmit(self, dev)
  if not self.tx_on then return end
  local base = R(self, DMATDLAR)
  local a = self.tx_cur
  local parts = {}
  for _ = 1, 64 do
    local d0 = rd32(dev, a)
    if d0 & OWN == 0 then
      self.r[DMASR] = R(self, DMASR) | TBUS
      self.tx_suspended = true
      break
    end
    local d1 = rd32(dev, a + 4)
    local buf1 = rd32(dev, a + 8)
    local n1 = d1 & 0x1fff
    if d0 & 0x10000000 ~= 0 then parts = {} end -- FS
    if n1 > 0 then parts[#parts + 1] = dev:mem_read(buf1, n1) or "" end
    if d0 & 0x00100000 == 0 then -- not chained: buffer 2 too
      local n2 = (d1 >> 16) & 0x1fff
      if n2 > 0 then parts[#parts + 1] = dev:mem_read(rd32(dev, a + 12), n2) or "" end
    end
    self.r[DMACHTDR], self.r[DMACHTBAR] = a, buf1
    wr32(dev, a, d0 & ~OWN)
    local nxt = next_desc(self, dev, a, d0, 0x00100000, 0x00200000, base)
    if d0 & 0x20000000 ~= 0 then -- LS: the frame goes
      local frame = table.concat(parts)
      parts = {}
      if R(self, MACCR) & 8 ~= 0 then
        -- Pad to 60 bytes unless DP (DESC0 bit 26) says not to.
        if #frame < 60 and d0 & 0x04000000 == 0 then frame = frame .. string.rep("\0", 60 - #frame) end
        if R(self, MACCR) & 0x1000 ~= 0 then receive(self, dev, frame) else dev:net_send(frame) end
        self.tx_frames = self.tx_frames + 1
      end
      self.r[DMASR] = R(self, DMASR) | TS
    end
    a = nxt
  end
  self.tx_cur = a
  update_irq(self, dev)
end

function eth.tick(self, dev, key, now)
  pull(self, dev)
  dev:schedule(0, now + self.poll)
end

local function mii(self, dev, v)
  -- MB set: the access happens now; MB clears.
  local pa, mr = (v >> 11) & 0x1f, (v >> 6) & 0x1f
  if pa == self.phy_addr then
    if v & 2 ~= 0 then
      local d = R(self, MACMIIDR) & 0xffff
      if mr == 0 then
        if d & 0x8000 ~= 0 then phy_reset(self) else self.phy[0] = d & 0x7fff end
      elseif mr == 4 or mr == 17 or mr == 18 or mr == 30 then self.phy[mr] = d end
    else
      local val = self.phy[mr] or 0
      if mr == 29 then self.phy[29] = 0 end -- interrupt source: read to clear
      self.r[MACMIIDR] = val
    end
  elseif v & 2 == 0 then
    self.r[MACMIIDR] = 0xffff -- no PHY there
  end
  self.r[MACMIIAR] = v & ~1
end

function eth.read(self, dev, offset, size)
  local o = offset & ~3
  if o == DMASR then pull(self, dev) end
  local v = R(self, o)
  if o == DMASR then
    -- The process states: RPS 3 (running, waiting) or 4 (suspended), TPS 6
    -- (suspended) or 0 (stopped).
    local rps = self.rx_on and (self.rx_suspended and 4 or 3) or 0
    local tps = self.tx_on and 6 or 0
    v = (v & ~0x00fe0000) | (rps << 17) | (tps << 20)
  end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

local function merge(old, offset, size, value)
  if size >= 4 then return value & 0xffffffff end
  local sh = (offset & 3) * 8
  local mask = ((1 << (size * 8)) - 1) << sh
  return (old & ~mask) | ((value << sh) & mask)
end

function eth.write(self, dev, offset, size, value)
  local o = offset & ~3
  local v = merge(R(self, o), offset, size, value)
  if o == DMASR then
    -- Write 1 to clear the event bits (16:0).
    self.r[DMASR] = R(self, DMASR) & ~(v & 0x1ffff)
    update_irq(self, dev)
    return
  elseif o == DMABMR then
    if v & 1 ~= 0 then reset(self, dev); return end -- SR: self-clearing at once
    self.r[o] = v
    return
  elseif o == MACMIIAR then
    if v & 1 ~= 0 then mii(self, dev, v) else self.r[o] = v end
    return
  elseif o == DMARDLAR then
    self.r[o] = v; self.rx_cur = v
    return
  elseif o == DMATDLAR then
    self.r[o] = v; self.tx_cur = v
    return
  elseif o == DMAOMR then
    local was_st, was_sr = self.tx_on, self.rx_on
    self.r[o] = v & ~0x00100000 -- FTF clears at once: the FIFO is always empty
    self.tx_on = (v & 0x2000) ~= 0
    self.rx_on = (v & 0x2) ~= 0
    if self.rx_on and not was_sr then self.rx_cur = R(self, DMARDLAR); self.rx_suspended = false end
    if self.tx_on and not was_st then self.tx_cur = R(self, DMATDLAR); transmit(self, dev) end
    pull(self, dev)
    return
  elseif o == DMATPDR then
    self.tx_suspended = false
    transmit(self, dev)
    return
  elseif o == DMARPDR then
    self.rx_suspended = false
    pull(self, dev)
    return
  elseif o == DMAIER then
    self.r[o] = v
    update_irq(self, dev)
    return
  end
  self.r[o] = v
  if o == MACCR then pull(self, dev) end
end

return { name = "lib-stm32-eth", models = { eth = eth } }
