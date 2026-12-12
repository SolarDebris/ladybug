-- opencores_eth.lua: the OpenCores Ethernet MAC ("ethoc") as Espressif's
-- QEMU fork models it (hw/net/opencores_eth.c, esp-develop-9.2.2-20261109;
-- PLAN.md M33 FT-12 stage 6), on ladybug's packet port (docs/devices.md).
-- The fork gives it to the ESP32-C3 and ESP32-S3 at 0x600cd000 (interrupt
-- source 0) and to the ESP32 at 0x3ff69000 (source 38) when it runs with a
-- NIC (`-nic ...,model=open_eth`), and ESP-IDF drives it as
-- CONFIG_ETH_USE_OPENETH (esp_eth_mac_openeth.c) with its DP83848 PHY driver.
--
--   { "name": "eth", "plugin": "opencores_eth.lua", "model": "open_eth",
--     "base": "0x600cd000", "size": "0x1000", "irq": 0,
--     "net": { "wake": true }, "args": { "mac": "52:54:00:12:34:56", "poll": 0 } }
--
-- One window: the registers at 0x00-0x50, the 128 buffer descriptors at
-- 0x400-0x7ff; the rest of it (the fork's catch-all I/O region shows
-- through there) reads 0 and ignores writes.
--
-- Covers the fork's device, function for function: MODER (RST resets the
-- MAC and the PHY; RXEN's and TXEN's rising edges restart the rings; PRO,
-- IAM, BRO, PAD, HUGEN), INT_SOURCE (write one to clear) and INT_MASK, the
-- interrupt line their AND; PACKETLEN's MINFL and MAXFL; TX_BD_NUM (below
-- 0x80); the MII management registers (MIICOMMAND's WCTRLDATA and RSTAT
-- act at once and the register reads 0; a write to MIITX_DATA already
-- writes the PHY register, as the fork's does; MIISTATUS is read-only);
-- MAC_ADDR0/1 (args.mac at reset) and HASH0/1; every other register kept
-- as written. A register access is the fork's whatever its size: the whole
-- register at offset / 4. The descriptors are memory, two little-endian
-- words each (length and flags; the buffer's address); every write to one
-- tries a transmit: with TXEN, the current TX descriptor RD and its length
-- over 4, the frame is read from guest memory, padded to MINFL (the
-- descriptor's PAD) and cut at MAXFL (unless HUGEN), sent whole, RD and
-- the status bits cleared, the ring advanced (WR or TX_BD_NUM wraps it)
-- and TXB raised if the descriptor's IRQ is set. Receive: the address
-- filter (broadcast unless BRO; multicast, and with IAM any address, by
-- HASH's bit for the top six bits of the address's CRC; else MAC_ADDR; a
-- miss is taken only with PRO, and marked M), BUSY and the frame dropped
-- when the current RX descriptor is not E, the frame copied to guest
-- memory cut at MAXFL (64 KiB and TL with HUGEN), zero padding to MINFL
-- with MODER's PAD, four zero bytes where the FCS would be unless the
-- frame was cut or padded past them, the length written, E cleared, the
-- ring advanced (WRAP or descriptor 0x7f returns to TX_BD_NUM), RXB raised
-- if the descriptor's IRQ is set. The PHY is the fork's DP83848C at MII
-- address 1: BMCR (reset), BMSR, PHYID 0x2000/0x5c90, ANAR, ANLPAR, PHYSTS
-- (0x10) with the link up at 100 Mb/s full duplex, negotiation complete;
-- any other address reads 0xffff.
--
-- Received frames. The fork hands the MAC a frame when its main loop has
-- one, and keeps it while RXEN is off. Here:
--   * a linked set's Ethernet end whose port has `"wake": true`
--     (docs/link.md): the link arms timer 15 at each arrival's tick, and
--     the model takes every frame due then -- a frame that finds no empty
--     descriptor is dropped with BUSY, as the fork's;
--   * a port with a source of its own (socket, TAP, pcap_in, fuzz):
--     args.poll (instructions; default 20000, 0 for none) polls the host,
--     and a frame is taken only while the current RX descriptor is empty
--     (the port holds the rest: the host's time is not the guest's).
-- With RXEN off frames wait (a link's in the model, up to 256; the
-- others on the port) and are taken when it is set.
-- Alone with `"poll": 0` the model arms no timer at all, so the machine's
-- time is the fork's with nothing on its wire.
--
-- Leaves out, as the fork does: collisions and the TX status they would
-- set, MII timing and MIIMODER's divider, CTRLMODER's flow control,
-- TXCTRL, IPGT/IPGR/COLLCONF (all storage), a link that goes down
-- (MIISTATUS's LINKFAIL stays 0). A transmit longer than the port's 16 KiB
-- (HUGEN) is not sent.

local oe = {}

local MODER, INT_SOURCE, INT_MASK, IPGT, IPGR1, IPGR2, PACKETLEN, COLLCONF, TX_BD_NUM = 0, 1, 2, 3, 4, 5, 6, 7, 8
local MIIMODER, MIICOMMAND, MIIADDRESS, MIITX_DATA, MIIRX_DATA, MIISTATUS = 10, 11, 12, 13, 14, 15
local MAC_ADDR0, MAC_ADDR1, HASH0 = 16, 17, 18
local REG_MAX = 21
local REGS_END, DESC_LO, DESC_HI = REG_MAX * 4, 0x400, 0x800

local MODER_PAD, MODER_HUGEN, MODER_RST = 0x8000, 0x4000, 0x800
local MODER_PRO, MODER_IAM, MODER_BRO, MODER_TXEN, MODER_RXEN = 0x20, 0x10, 0x8, 0x2, 0x1
local INT_BUSY, INT_RXB, INT_TXB = 0x10, 0x4, 0x1
local TXD_RD, TXD_IRQ, TXD_WR, TXD_PAD = 0x8000, 0x4000, 0x2000, 0x1000
local TXD_STATUS = 0x8000 | 0x100 | 0xf0 | 0x8 | 0x4 | 0x2 | 0x1 -- RD, UR, RTRY, RL, LC, DF, CS
local RXD_E, RXD_IRQ, RXD_WRAP, RXD_M, RXD_TL = 0x8000, 0x4000, 0x2000, 0x80, 0x8
local RXD_STATUS = 0x100 | 0x80 | 0x40 | 0x20 | 0x10 | 0x8 | 0x4 | 0x2 | 0x1 -- CF, M, OR, IS, DN, TL, SF, CRC, LC

local MII_BMCR, MII_BMSR, MII_PHYID1, MII_PHYID2, MII_ANAR, MII_ANLPAR, MII_PHYSTS = 0, 1, 2, 3, 4, 5, 0x10
local MII_REG_MAX, DEFAULT_PHY = 0x1e, 1
local K_POLL, K_WAKE = 0, 15
local PORT_MAX, HELD_MAX = 16384, 256

local function parse_mac(s)
  local m = {}
  for h in (s or "52:54:00:12:34:56"):gmatch("%x%x") do m[#m + 1] = tonumber(h, 16) end
  assert(#m == 6, "open_eth: args.mac must be six hex bytes")
  return m
end

-- QEMU's net_crc32: the CRC-32 register shifted left, each byte's bits
-- taken low bit first, not reflected and not inverted at the end.
local function net_crc32(s, n)
  local crc = 0xffffffff
  for i = 1, n do
    local b = s:byte(i)
    for _ = 1, 8 do
      local carry = ((crc >> 31) & 1) ~ (b & 1)
      crc = (crc << 1) & 0xffffffff
      b = b >> 1
      if carry ~= 0 then crc = (crc ~ 0x04c11db6) | carry end
    end
  end
  return crc
end

-- mii_set_link(true) after mii_reset: the link is always up.
local function mii_reset(self)
  local m = {}
  for i = 0, MII_REG_MAX - 1 do m[i] = 0 end
  m[MII_BMCR] = 0x1000                                  -- AUTOEN
  m[MII_BMSR] = 0x4000 | 0x2000 | 0x1000 | 0x800 | 0x40 | 0x20 | 0x8 | 0x4
  m[MII_PHYID1], m[MII_PHYID2] = 0x2000, 0x5c90
  m[MII_ANAR] = 0x100 | 0x80 | 0x40 | 0x20 | 0x1
  m[MII_ANLPAR] = 0x100 | 0x80 | 0x40 | 0x20 | 0x1
  m[MII_PHYSTS] = 0x1 | 0x2 | 0x4 | 0x10                -- link, speed, duplex, negotiation complete
  self.mii = m
end

local function mii_write(self, idx, v)
  if idx >= MII_REG_MAX then return end
  if idx == MII_BMCR then
    if v & 0x8000 ~= 0 then mii_reset(self) else self.mii[idx] = v end
  elseif idx == MII_BMSR or idx == MII_PHYID1 or idx == MII_PHYID2 or idx == MII_PHYSTS then
    return
  else
    self.mii[idx] = v
  end
end

local function mii_read(self, idx)
  if idx < MII_REG_MAX then return self.mii[idx] end
  return 0
end

-- open_eth_reset: the descriptors are not part of it.
local function mac_reset(self)
  local r = {}
  for i = 0, REG_MAX - 1 do r[i] = 0 end
  r[MODER] = 0xa000
  r[IPGT], r[IPGR1], r[IPGR2] = 0x12, 0xc, 0x12
  r[PACKETLEN] = 0x400600
  r[COLLCONF] = 0xf003f
  r[TX_BD_NUM] = 0x40
  r[MIIMODER] = 0x64
  local m = self.mac
  r[MAC_ADDR1] = (m[1] << 8) | m[2]
  r[MAC_ADDR0] = (m[3] << 24) | (m[4] << 16) | (m[5] << 8) | m[6]
  self.regs = r
  self.tx_desc, self.rx_desc = 0, 0x40
  mii_reset(self)
end

-- open_eth_update_irq: the line moves only when the masked sources go
-- between none and some.
local function update_irq(dev, old, new)
  if (old == 0) ~= (new == 0) then dev:irq(0, new ~= 0) end
end

local function int_source_set(self, dev, val)
  local r = self.regs
  local old = r[INT_SOURCE]
  r[INT_SOURCE] = val
  update_irq(dev, old & r[INT_MASK], val & r[INT_MASK])
end

local function can_receive(self)
  return self.regs[MODER] & MODER_RXEN ~= 0 and self.regs[TX_BD_NUM] < 0x80
end

local function mem_write(dev, addr, s)
  if #s ~= 0 then dev:mem_write(addr & 0xffffffff, s) end
end

-- open_eth_receive
local function receive(self, dev, f)
  local r, d = self.regs, self.desc
  local size = #f
  local maxfl, minfl = r[PACKETLEN] & 0xffff, r[PACKETLEN] >> 16
  local fcsl = 4
  local miss = true
  if size >= 6 then
    local b1, b2, b3, b4, b5, b6 = f:byte(1, 6)
    if b1 == 0xff and b2 == 0xff and b3 == 0xff and b4 == 0xff and b5 == 0xff and b6 == 0xff then
      miss = r[MODER] & MODER_BRO ~= 0
    elseif b1 & 1 ~= 0 or r[MODER] & MODER_IAM ~= 0 then
      local idx = net_crc32(f, 6) >> 26
      miss = r[HASH0 + idx // 32] & (1 << (idx % 32)) == 0
    else
      miss = (r[MAC_ADDR1] >> 8) & 0xff ~= b1 or r[MAC_ADDR1] & 0xff ~= b2 or
        (r[MAC_ADDR0] >> 24) & 0xff ~= b3 or (r[MAC_ADDR0] >> 16) & 0xff ~= b4 or
        (r[MAC_ADDR0] >> 8) & 0xff ~= b5 or r[MAC_ADDR0] & 0xff ~= b6
    end
  end
  if miss and r[MODER] & MODER_PRO == 0 then
    self.filtered = self.filtered + 1
    return
  end
  local at = self.rx_desc * 2
  local flags, buf = d[at], d[at + 1]
  if flags & RXD_E == 0 then
    self.dropped = self.dropped + 1
    int_source_set(self, dev, r[INT_SOURCE] | INT_BUSY)
    return
  end
  local hugen = r[MODER] & MODER_HUGEN ~= 0
  local copy = hugen and 65536 or maxfl
  flags = flags & ~RXD_STATUS
  if copy > size then copy = size else fcsl = 0 end
  if miss then flags = flags | RXD_M end
  if hugen and size > maxfl then flags = flags | RXD_TL end
  mem_write(dev, buf, f:sub(1, copy))
  if r[MODER] & MODER_PAD ~= 0 and copy < minfl then
    if minfl - copy > fcsl then fcsl = 0 else fcsl = fcsl - (minfl - copy) end
    mem_write(dev, buf + copy, string.rep("\0", minfl - copy))
    copy = minfl
  end
  -- The frame comes without its FCS: zeros in its place.
  mem_write(dev, buf + copy, string.rep("\0", fcsl))
  copy = copy + fcsl
  flags = (flags & 0xffff) | ((copy & 0xffff) << 16)
  if flags & RXD_WRAP ~= 0 or self.rx_desc == 0x7f then
    self.rx_desc = r[TX_BD_NUM]
  else
    self.rx_desc = self.rx_desc + 1
  end
  flags = flags & ~RXD_E
  d[at] = flags
  self.rx_frames = self.rx_frames + 1
  if flags & RXD_IRQ ~= 0 then int_source_set(self, dev, r[INT_SOURCE] | INT_RXB) end
end

-- A polled port: take frames only while the receiver is on and the
-- current RX descriptor is empty.
local function pull(self, dev)
  while can_receive(self) and self.desc[self.rx_desc * 2] & RXD_E ~= 0 and dev:net_pending() do
    local f = dev:net_recv()
    if not f then return end
    receive(self, dev, f)
  end
end

-- A link's arrivals (timer 15): every frame due leaves the port now, to
-- the MAC -- a full ring drops it with BUSY -- or, with the receiver off,
-- to `held` until RXEN (the fork's queue; HELD_MAX frames, then the
-- newest is lost).
local function arrivals(self, dev)
  while dev:net_pending() do
    local f = dev:net_recv()
    if not f then return end
    if can_receive(self) then
      receive(self, dev, f)
    elseif #self.held < HELD_MAX then
      self.held[#self.held + 1] = f
    else
      self.overrun = self.overrun + 1
    end
  end
end

-- open_eth_notify_can_receive: what waited while the receiver was off.
local function flush_held(self, dev)
  if #self.held == 0 or not can_receive(self) then return end
  local held = self.held
  self.held = {}
  for i = 1, #held do receive(self, dev, held[i]) end
end

-- A linked port's next arrival, if it is still to come: timer 15 there.
local function rearm(self, dev, now)
  local n = dev:net_next()
  if n and n > now then dev:schedule(K_WAKE, n) end
end

-- open_eth_start_xmit
local function start_xmit(self, dev, at)
  local r, d = self.regs, self.desc
  local flags, buf = d[at], d[at + 1]
  local len = flags >> 16
  local tx_len = len
  local minfl, maxfl = r[PACKETLEN] >> 16, r[PACKETLEN] & 0xffff
  if flags & TXD_PAD ~= 0 and tx_len < minfl then tx_len = minfl end
  if r[MODER] & MODER_HUGEN == 0 and tx_len > maxfl then tx_len = maxfl end
  if len > tx_len then len = tx_len end
  -- A buffer that is not memory reads as zeros: the frame's length is the
  -- descriptor's whatever its address (the fork always sends tx_len bytes).
  local data = len > 0 and dev:mem_read(buf & 0xffffffff, len) or nil
  if not data then data = string.rep("\0", len) end
  if tx_len > len then data = data .. string.rep("\0", tx_len - len) end
  if tx_len <= PORT_MAX then
    dev:net_send(data)
    self.tx_frames = self.tx_frames + 1
  else
    self.oversize = self.oversize + 1
  end
  if flags & TXD_WR ~= 0 then
    self.tx_desc = 0
  else
    self.tx_desc = self.tx_desc + 1
    if self.tx_desc >= r[TX_BD_NUM] then self.tx_desc = 0 end
  end
  flags = flags & ~TXD_STATUS
  d[at] = flags
  if flags & TXD_IRQ ~= 0 then int_source_set(self, dev, r[INT_SOURCE] | INT_TXB) end
end

-- open_eth_check_start_xmit: one frame at most.
local function check_start_xmit(self, dev)
  local r = self.regs
  local at = self.tx_desc * 2
  local flags = self.desc[at]
  if r[MODER] & MODER_TXEN ~= 0 and r[TX_BD_NUM] > 0 and flags & TXD_RD ~= 0 and (flags >> 16) > 4 then
    start_xmit(self, dev, at)
  end
end

function oe.create(dev, args)
  local s = { mac = parse_mac(args.mac), poll = math.tointeger(args.poll) or 20000, desc = {},
              held = {}, rx_frames = 0, tx_frames = 0, dropped = 0, filtered = 0, oversize = 0, overrun = 0 }
  for i = 0, 255 do s.desc[i] = 0 end
  mac_reset(s)
  if s.poll > 0 then
    dev:host_poll(K_POLL)
    dev:schedule(K_POLL, dev:icount() + s.poll)
  end
  return s
end

function oe.reset(self, dev, kind)
  mac_reset(self)
  self.held = {}
  dev:irq(0, false)
  if self.poll > 0 then
    dev:host_poll(K_POLL)
    dev:schedule(K_POLL, dev:icount() + self.poll)
  end
end

function oe.tick(self, dev, key, now)
  if key == K_WAKE then
    arrivals(self, dev)
    rearm(self, dev, now)
  else
    pull(self, dev)
    if self.poll > 0 then dev:schedule(K_POLL, now + self.poll) end
  end
end

local function desc_read(self, o, size)
  local d = self.desc
  if size == 4 and o & 3 == 0 then return d[o >> 2] end
  local v = 0
  for i = 0, size - 1 do
    local a = o + i
    if a < 0x400 then v = v | (((d[a >> 2] >> ((a & 3) * 8)) & 0xff) << (i * 8)) end
  end
  return v
end

local function desc_write(self, o, size, value)
  local d = self.desc
  if size == 4 and o & 3 == 0 then d[o >> 2] = value & 0xffffffff; return end
  for i = 0, size - 1 do
    local a = o + i
    if a < 0x400 then
      local sh = (a & 3) * 8
      d[a >> 2] = (d[a >> 2] & ~(0xff << sh)) | (((value >> (i * 8)) & 0xff) << sh)
    end
  end
end

function oe.read(self, dev, offset, size)
  if offset < REGS_END then
    local v = self.regs[offset >> 2]
    if size < 4 then v = v & ((1 << (size * 8)) - 1) end
    return v
  end
  if offset >= DESC_LO and offset < DESC_HI then return desc_read(self, offset - DESC_LO, size) end
  return 0
end

function oe.write(self, dev, offset, size, value)
  if offset >= DESC_LO and offset < DESC_HI then
    desc_write(self, offset - DESC_LO, size, value)
    check_start_xmit(self, dev)
    -- A descriptor handed back: a polled port may have a frame for it.
    if self.poll > 0 then pull(self, dev) end
    return
  end
  if offset >= REGS_END then return end
  local r = self.regs
  local idx = offset >> 2
  local val = value & 0xffffffff
  if idx == MODER then
    local set = val & ~r[MODER]
    if set & MODER_RST ~= 0 then mac_reset(self); r = self.regs end
    r[MODER] = val
    if set & MODER_RXEN ~= 0 then
      self.rx_desc = r[TX_BD_NUM]
      flush_held(self, dev)
      if self.poll > 0 then pull(self, dev) end
    end
    if set & MODER_TXEN ~= 0 then
      self.tx_desc = 0
      check_start_xmit(self, dev)
    end
  elseif idx == INT_SOURCE then
    local old = r[INT_SOURCE]
    r[INT_SOURCE] = old & ~val
    update_irq(dev, old & r[INT_MASK], r[INT_SOURCE] & r[INT_MASK])
  elseif idx == INT_MASK then
    local old = r[INT_MASK]
    r[INT_MASK] = val
    update_irq(dev, r[INT_SOURCE] & old, r[INT_SOURCE] & val)
  elseif idx == TX_BD_NUM then
    if val < 0x80 then r[TX_BD_NUM] = val end
  elseif idx == MIICOMMAND then
    local fiad, rgad = r[MIIADDRESS] & 0x1f, (r[MIIADDRESS] >> 8) & 0x1f
    if val & 0x4 ~= 0 and fiad == DEFAULT_PHY then mii_write(self, rgad, r[MIITX_DATA] & 0xffff) end
    if val & 0x2 ~= 0 then
      if fiad == DEFAULT_PHY then
        r[MIIRX_DATA] = (r[MIIRX_DATA] & ~0xffff) | mii_read(self, rgad)
      else
        r[MIIRX_DATA] = 0xffff
      end
      r[MIISTATUS] = r[MIISTATUS] & ~1 -- LINKFAIL: the link is up
    end
  elseif idx == MIITX_DATA then
    r[MIITX_DATA] = (r[MIITX_DATA] & ~0xffff) | (val & 0xffff)
    if r[MIIADDRESS] & 0x1f == DEFAULT_PHY then mii_write(self, (r[MIIADDRESS] >> 8) & 0x1f, val & 0xffff) end
  elseif idx == MIISTATUS then
    return
  else
    r[idx] = val
  end
end

return { name = "lib-opencores-eth", models = { open_eth = oe } }
