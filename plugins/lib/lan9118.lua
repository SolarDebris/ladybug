-- lan9118.lua: the SMSC LAN9118 Ethernet controller as QEMU models it
-- (hw/net/lan9118.c; the MPS2 boards' Ethernet at 0x40200000, IRQ 13), on
-- ladybug's packet port (PLAN.md M28 IO-1; docs/devices.md):
--
--   { "name": "eth", "plugin": "lan9118.lua", "model": "lan9118",
--     "base": "0x40200000", "size": "0x100", "irq": 13,
--     "net": { "socket": "peer.sock", "pcap": "eth.pcap" },
--     "args": { "mac": "52:54:00:12:34:56" } }
--
-- Covers what QEMU's does, register for register: the PIO data FIFOs (TX
-- command A/B, segments, data offset and end padding; RX with RX_CFG's
-- offset and end alignment, the 4-byte CRC, RX_DP_CTRL fast-forward), the
-- RX and TX status FIFOs and their peeks, RX_FIFO_INF/TX_FIFO_INF, the MAC
-- CSRs through MAC_CSR_CMD/DATA (MAC_CR, ADDRH/L, HASHH/L, MII_ACC/DATA,
-- FLOW), the PHY through MII (BCR, BSR with the link up and
-- autonegotiation done, ID 0x0007/0xc0d1, ANAR/ANLPAR, the interrupt
-- source and mask), the address filter (promiscuous at reset, broadcast,
-- multicast hash, exact, inverse), the MAC address from the EEPROM (args.mac),
-- the EEPROM commands, INT_STS/INT_EN/IRQ_CFG with the pin's polarity and
-- type, PHY loopback (BCR bit 14) and soft reset. Received frames come from
-- the port whenever the firmware looks at the receive side (a register
-- read) and on a host poll every args.poll instructions (default 20000),
-- so a CPU asleep in WFI still gets its interrupt.
--
-- Leaves out, as QEMU does: the FIFO level interrupts (only RSFL, TSFF),
-- the GP timer's ticks (GPT_CNT reads its load value), 16-bit bus mode,
-- flow control, wake-up frames. FREE_RUN counts args.ns_per_insn (default
-- 1) nanoseconds per instruction at QEMU's 25 MHz.

local lan = {}

local INT_STS, INT_EN, IRQ_CFG = 0x58, 0x5c, 0x54
local IRQ_INT, IRQ_EN, IRQ_POL, IRQ_TYPE = 0x1000, 0x100, 0x10, 0x1
local SW_INT, RXSTOP_INT, TX_IOC_INT, PHY_INT = 0x80000000, 0x01000000, 0x00200000, 0x00040000
local RXE_INT, TDFO_INT, TSFF_INT, RSFL_INT = 0x4000, 0x400, 0x100, 0x8
local RESERVED_INT = 0x7c001000
local MAC_CR_PRMS, MAC_CR_RXALL, MAC_CR_MCPAS = 0x00040000, 0x80000000, 0x00080000
local MAC_CR_INVFILT, MAC_CR_HO, MAC_CR_HPFILT, MAC_CR_BCAST = 0x00020000, 0x8000, 0x2000, 0x800
local MAC_CR_RXEN, MAC_CR_RESERVED = 0x4, 0x7f404213
local RX_FIFO_WORDS, RX_STATUS_SIZE, TX_FIFO_SIZE = 2640, 176, 4608

local function parse_mac(s)
  local m = {}
  for h in (s or "52:54:00:12:34:56"):gmatch("%x%x") do m[#m + 1] = tonumber(h, 16) end
  assert(#m == 6, "lan9118: args.mac must be six hex bytes")
  return m
end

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
local function bswap32(v)
  return ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >> 8) & 0xff00) | ((v >> 24) & 0xff)
end

local function update(self, dev)
  local level = (self.int_sts & self.int_en) ~= 0
  if level then self.irq_cfg = self.irq_cfg | IRQ_INT else self.irq_cfg = self.irq_cfg & ~IRQ_INT end
  if self.irq_cfg & IRQ_EN == 0 then level = false end
  -- Active low unless push-pull active-high: the line is the pin's level.
  if self.irq_cfg & (IRQ_TYPE | IRQ_POL) ~= (IRQ_TYPE | IRQ_POL) then level = not level end
  dev:irq(0, level)
end

local function phy_update_irq(self, dev)
  if self.phy_int & self.phy_int_mask ~= 0 then self.int_sts = self.int_sts | PHY_INT
  else self.int_sts = self.int_sts & ~PHY_INT end
  update(self, dev)
end

local function phy_reset(self, dev)
  self.phy_status, self.phy_control, self.phy_advertise = 0x7809, 0x3000, 0x01e1
  self.phy_int_mask, self.phy_int = 0, 0
  -- The link is up: autonegotiation mirrors it.
  self.phy_status = self.phy_status | 0x0024
  self.phy_int = self.phy_int | 0x80 | 0x40
  phy_update_irq(self, dev)
end

local function reload_eeprom(self)
  if self.eeprom[0] ~= 0xa5 then self.e2p_cmd = self.e2p_cmd & ~0x100; return end
  for i = 1, 6 do self.mac[i] = self.eeprom[i] end
  self.e2p_cmd = self.e2p_cmd | 0x100
end

local function reset(self, dev)
  self.irq_cfg = self.irq_cfg & (IRQ_TYPE | IRQ_POL)
  self.int_sts, self.int_en = 0, 0
  self.fifo_int = 0x48000000
  self.rx_cfg, self.tx_cfg = 0, 0
  self.hw_cfg = 0x00050004
  self.pmt_ctrl = self.pmt_ctrl & 0x45
  self.gpio_cfg = 0
  self.tx = { state = 0, cmd_a = 0xffffffff, cmd_b = 0xffffffff, buffer_size = 0, offset = 0, pad = 0,
              fifo_used = 0, data = {} }
  self.tx_status = {}
  self.rx_fifo = {}          -- words
  self.rx_status = {}        -- entries
  self.rx_sizes = {}         -- per queued packet, its words
  self.rx_status_last = 0    -- what an empty status FIFO reads (QEMU's stale slot)
  self.tx_status_last = 0
  self.rxp_offset, self.rxp_size, self.rxp_pad = 0, 0, 0
  self.mac_cmd, self.mac_data, self.afc_cfg = 0, 0, 0
  self.e2p_cmd, self.e2p_data = 0, 0
  self.free_start = dev:icount()
  self.gpt_cfg = 0xffff
  self.mac_cr = MAC_CR_PRMS
  self.mac_hashh, self.mac_hashl, self.mac_mii_acc, self.mac_mii_data, self.mac_flow = 0, 0, 0, 0, 0
  self.word_swap = self.word_swap or 0
  phy_reset(self, dev)
  self.eeprom_writable = false
  reload_eeprom(self)
end

function lan.create(dev, args)
  local mac = parse_mac(args.mac)
  local s = { mac = { table.unpack(mac) }, eeprom = {}, irq_cfg = 0, pmt_ctrl = 1,
              poll = math.tointeger(args.poll) or 20000, ns_per_insn = math.tointeger(args.ns_per_insn) or 1,
              rx_frames = 0, tx_frames = 0, dropped = 0 }
  for i = 0, 127 do s.eeprom[i] = 0xff end
  s.eeprom[0] = 0xa5
  for i = 1, 6 do s.eeprom[i] = mac[i] end
  reset(s, dev)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + s.poll)
  return s
end

function lan.reset(self, dev, kind)
  self.irq_cfg, self.pmt_ctrl = 0, 1
  reset(self, dev)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + self.poll)
end

local function filter(self, f)
  local cr = self.mac_cr
  if cr & MAC_CR_PRMS ~= 0 then return true end
  local b1, b2, b3, b4, b5, b6 = f:byte(1, 6)
  if b1 == 0xff and b2 == 0xff and b3 == 0xff and b4 == 0xff and b5 == 0xff and b6 == 0xff then
    return cr & MAC_CR_BCAST == 0
  end
  local multicast = (b1 & 1) ~= 0
  if multicast and cr & MAC_CR_MCPAS ~= 0 then return true end
  if (multicast and cr & MAC_CR_HPFILT == 0) or (not multicast and cr & MAC_CR_HO == 0) then
    local m = self.mac
    local same = b1 == m[1] and b2 == m[2] and b3 == m[3] and b4 == m[4] and b5 == m[5] and b6 == m[6]
    if cr & MAC_CR_INVFILT ~= 0 then return not same end
    return same
  end
  local h = crc32(f, 6) >> 26
  if h & 0x20 ~= 0 then return (self.mac_hashh >> (h & 0x1f)) & 1 == 1 end
  return (self.mac_hashl >> (h & 0x1f)) & 1 == 1
end

-- lan9118_receive: one frame into the data and status FIFOs. False: no
-- room (the frame waits on the port).
local function receive(self, dev, f)
  local size = #f
  if size >= 2048 or size < 14 then self.dropped = self.dropped + 1; return true end
  if #self.rx_status == RX_STATUS_SIZE then return false end
  local pass = filter(self, f)
  if not pass and self.mac_cr & MAC_CR_RXALL == 0 then return true end
  local n = ((self.rx_cfg >> 8) & 0x1f) & 3
  local words = ((size + n + 3) >> 2) + 1
  if RX_FIFO_WORDS - #self.rx_fifo < words then return false end
  local crc = bswap32(crc32(f, size))
  local val = 0
  local fifo = self.rx_fifo
  for i = 1, size do
    val = (val >> 8) | (f:byte(i) << 24)
    n = n + 1
    if n == 4 then n = 0; fifo[#fifo + 1] = val; val = 0 end
  end
  if n ~= 0 then
    val = (val >> ((4 - n) * 8)) | ((crc << (n * 8)) & 0xffffffff)
    fifo[#fifo + 1] = val
    fifo[#fifo + 1] = crc >> ((4 - n) * 8)
  else
    fifo[#fifo + 1] = crc
  end
  self.rx_sizes[#self.rx_sizes + 1] = words
  local status = (size + 4) << 16
  local b1, b2, b3, b4, b5, b6 = f:byte(1, 6)
  if b1 == 0xff and b2 == 0xff and b3 == 0xff and b4 == 0xff and b5 == 0xff and b6 == 0xff then
    status = status | 0x2000
  elseif b1 & 1 ~= 0 then
    status = status | 0x400
  end
  if not pass then status = status | 0x40000000 end
  self.rx_status[#self.rx_status + 1] = status
  if #self.rx_status > (self.fifo_int & 0xff) then self.int_sts = self.int_sts | RSFL_INT end
  self.rx_frames = self.rx_frames + 1
  update(self, dev)
  return true
end

-- Take a frame from the port when the receiver is on and the firmware has
-- taken the last one (its status FIFO is empty). One at a time: a
-- fuzz-fed port ends the run when the firmware looks for a frame after the
-- input's last, not when the model reads ahead of it.
local function pull(self, dev)
  if self.mac_cr & MAC_CR_RXEN == 0 or #self.rx_status ~= 0 then return end
  if not dev:net_pending() then return end
  local f = dev:net_recv()
  if f then receive(self, dev, f) end
end

function lan.tick(self, dev, key, now)
  pull(self, dev)
  dev:schedule(0, now + self.poll)
end

local function rx_fifo_pop(self, dev)
  if self.rxp_size == 0 and self.rxp_pad == 0 then
    local sz = table.remove(self.rx_sizes, 1) or 0
    self.rxp_size = sz
    if sz ~= 0 then
      self.rxp_offset = (self.rx_cfg >> 10) & 7
      local n = self.rxp_offset + sz
      local mode = self.rx_cfg >> 30
      if mode == 1 then n = (-n) & 3 elseif mode == 2 then n = (-n) & 7 else n = 0 end
      self.rxp_pad = n
    end
  end
  local val
  if self.rxp_offset > 0 then
    self.rxp_offset = self.rxp_offset - 1
    val = 0
  elseif self.rxp_size > 0 then
    self.rxp_size = self.rxp_size - 1
    val = table.remove(self.rx_fifo, 1) or 0
  elseif self.rxp_pad > 0 then
    self.rxp_pad = self.rxp_pad - 1
    val = 0
  else
    self.int_sts = self.int_sts | RXE_INT
    val = 0
  end
  update(self, dev)
  return val
end

local function do_tx_packet(self, dev)
  local t = self.tx
  local frame = string.char(table.unpack(t.data, 1, math.min(#t.data, 2048)))
  if #t.data > 0 then
    -- table.unpack is limited in how much it can return at once.
    local parts = {}
    for i = 1, #t.data, 200 do parts[#parts + 1] = string.char(table.unpack(t.data, i, math.min(i + 199, #t.data))) end
    frame = table.concat(parts)
  end
  if self.phy_control & 0x4000 ~= 0 then
    receive(self, dev, frame)
  else
    dev:net_send(frame)
  end
  self.tx_frames = self.tx_frames + 1
  t.fifo_used = 0
  if #self.tx_status == 512 then return end
  self.tx_status[#self.tx_status + 1] = t.cmd_b & 0xffff0000
  if #self.tx_status == 512 then self.int_sts = self.int_sts | TSFF_INT end
end

local function tx_fifo_push(self, dev, val)
  local t = self.tx
  if t.fifo_used == TX_FIFO_SIZE then self.int_sts = self.int_sts | TDFO_INT; return end
  if t.state == 0 then
    t.cmd_a = val & 0x831f37ff
    t.fifo_used = t.fifo_used + 1
    t.state = 1
    t.buffer_size = t.cmd_a & 0x7ff
    t.offset = (t.cmd_a >> 16) & 0x1f
  elseif t.state == 1 then
    if t.cmd_a & 0x2000 ~= 0 then
      t.cmd_b = val
      t.fifo_used = t.fifo_used + 1
      -- (QEMU computes the end padding from the word count's bits 25:24,
      -- which a word count never has: always 0.)
      local n = (t.buffer_size + t.offset + 3) >> 2
      local m = (n >> 24) & 3
      if m == 1 then n = (-n) & 3 elseif m == 2 then n = (-n) & 7 else n = 0 end
      t.pad = n
      t.data = {}
    end
    t.state = 2
  else
    if t.offset >= 4 then t.offset = t.offset - 4; return end
    if t.buffer_size <= 0 and t.pad ~= 0 then
      t.pad = t.pad - 1
    else
      local n = math.min(4, t.buffer_size + t.offset)
      while t.offset > 0 do val = val >> 8; n = n - 1; t.offset = t.offset - 1 end
      local d = t.data
      while n > 0 do
        if #d < 2048 then d[#d + 1] = val & 0xff end
        val = val >> 8
        t.buffer_size = t.buffer_size - 1
        n = n - 1
      end
      t.fifo_used = t.fifo_used + 1
    end
    if t.buffer_size <= 0 and t.pad == 0 then
      if t.cmd_a & 0x1000 ~= 0 then do_tx_packet(self, dev) end
      if t.cmd_a & 0x80000000 ~= 0 then self.int_sts = self.int_sts | TX_IOC_INT end
      t.state = 0
    end
  end
end

local function phy_read(self, dev, reg)
  if reg == 0 then return self.phy_control
  elseif reg == 1 then return self.phy_status
  elseif reg == 2 then return 0x0007
  elseif reg == 3 then return 0xc0d1
  elseif reg == 4 then return self.phy_advertise
  elseif reg == 5 then return 0x0f71
  elseif reg == 6 then return 1
  elseif reg == 29 then
    local v = self.phy_int
    self.phy_int = 0
    phy_update_irq(self, dev)
    return v
  elseif reg == 30 then return self.phy_int_mask end
  return 0
end

local function phy_write(self, dev, reg, val)
  if reg == 0 then
    if val & 0x8000 ~= 0 then phy_reset(self, dev); return end
    self.phy_control = val & 0x7980
    if val & 0x1000 ~= 0 then self.phy_status = self.phy_status | 0x0020 end
  elseif reg == 4 then self.phy_advertise = (val & 0x2d7f) | 0x80
  elseif reg == 30 then self.phy_int_mask = val & 0xff; phy_update_irq(self, dev) end
end

local function mac_write(self, dev, reg, val)
  if reg == 1 then
    if self.mac_cr & MAC_CR_RXEN ~= 0 and val & MAC_CR_RXEN == 0 then self.int_sts = self.int_sts | RXSTOP_INT end
    self.mac_cr = val & ~MAC_CR_RESERVED & 0xffffffff
  elseif reg == 2 then self.mac[5] = val & 0xff; self.mac[6] = (val >> 8) & 0xff
  elseif reg == 3 then
    self.mac[1] = val & 0xff; self.mac[2] = (val >> 8) & 0xff
    self.mac[3] = (val >> 16) & 0xff; self.mac[4] = (val >> 24) & 0xff
  elseif reg == 4 then self.mac_hashh = val
  elseif reg == 5 then self.mac_hashl = val
  elseif reg == 6 then
    self.mac_mii_acc = val & 0xffc2
    if val & 2 ~= 0 then phy_write(self, dev, (val >> 6) & 0x1f, self.mac_mii_data)
    else self.mac_mii_data = phy_read(self, dev, (val >> 6) & 0x1f) end
  elseif reg == 7 then self.mac_mii_data = val & 0xffff
  elseif reg == 8 then self.mac_flow = val & 0xffff0000 end
end

local function mac_read(self, reg)
  local m = self.mac
  if reg == 1 then return self.mac_cr
  elseif reg == 2 then return m[5] | (m[6] << 8)
  elseif reg == 3 then return m[1] | (m[2] << 8) | (m[3] << 16) | (m[4] << 24)
  elseif reg == 4 then return self.mac_hashh
  elseif reg == 5 then return self.mac_hashl
  elseif reg == 6 then return self.mac_mii_acc
  elseif reg == 7 then return self.mac_mii_data
  elseif reg == 8 then return self.mac_flow end
  return 0
end

local function eeprom_cmd(self, cmd, addr)
  self.e2p_cmd = (self.e2p_cmd & 0x100) | (cmd << 28) | addr
  if cmd == 0 then self.e2p_data = self.eeprom[addr]
  elseif cmd == 1 then self.eeprom_writable = false
  elseif cmd == 2 then self.eeprom_writable = true
  elseif cmd == 3 then if self.eeprom_writable then self.eeprom[addr] = self.eeprom[addr] & self.e2p_data end
  elseif cmd == 4 then
    if self.eeprom_writable then for a = 0, 127 do self.eeprom[a] = self.eeprom[a] & self.e2p_data end end
  elseif cmd == 5 then if self.eeprom_writable then self.eeprom[addr] = 0xff end
  elseif cmd == 6 then if self.eeprom_writable then for a = 0, 127 do self.eeprom[a] = 0xff end end
  elseif cmd == 7 then reload_eeprom(self) end
end

function lan.read(self, dev, offset, size)
  local o = offset & 0xfc
  local v
  if o <= 0x1f then
    v = rx_fifo_pop(self, dev)
  elseif o == 0x40 then
    pull(self, dev)
    if #self.rx_status > 0 then
      v = table.remove(self.rx_status, 1)
      self.rx_status_last = v
    else v = self.rx_status_last end
  elseif o == 0x44 then pull(self, dev); v = self.rx_status[1] or self.rx_status_last
  elseif o == 0x48 then
    if #self.tx_status > 0 then v = table.remove(self.tx_status, 1); self.tx_status_last = v
    else v = self.tx_status_last end
  elseif o == 0x4c then v = self.tx_status[1] or self.tx_status_last
  elseif o == 0x50 then v = 0x01180001
  elseif o == IRQ_CFG then v = self.irq_cfg
  elseif o == INT_STS then pull(self, dev); v = self.int_sts
  elseif o == INT_EN then v = self.int_en
  elseif o == 0x64 then v = 0x87654321
  elseif o == 0x68 then v = self.fifo_int
  elseif o == 0x6c then v = self.rx_cfg
  elseif o == 0x70 then v = self.tx_cfg
  elseif o == 0x74 then v = self.hw_cfg
  elseif o == 0x78 then v = 0
  elseif o == 0x7c then pull(self, dev); v = (#self.rx_status << 16) | (#self.rx_fifo << 2)
  elseif o == 0x80 then v = (#self.tx_status << 16) | (TX_FIFO_SIZE - self.tx.fifo_used)
  elseif o == 0x84 then v = self.pmt_ctrl
  elseif o == 0x88 then v = self.gpio_cfg
  elseif o == 0x8c then v = self.gpt_cfg
  elseif o == 0x90 then v = self.gpt_cfg & 0xffff
  elseif o == 0x98 then v = self.word_swap
  elseif o == 0x9c then v = ((dev:icount() - self.free_start) * self.ns_per_insn // 40) & 0xffffffff
  elseif o == 0xa0 then v = 0
  elseif o == 0xa4 then v = self.mac_cmd
  elseif o == 0xa8 then v = self.mac_data
  elseif o == 0xac then v = self.afc_cfg
  elseif o == 0xb0 then v = self.e2p_cmd
  elseif o == 0xb4 then v = self.e2p_data
  else v = 0 end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

function lan.write(self, dev, offset, size, val)
  local o = offset & 0xfc
  val = val & 0xffffffff
  if o >= 0x20 and o <= 0x3c then tx_fifo_push(self, dev, val); update(self, dev); return end
  if o == IRQ_CFG then self.irq_cfg = (self.irq_cfg & IRQ_INT) | (val & (IRQ_EN | IRQ_POL | IRQ_TYPE))
  elseif o == INT_STS then self.int_sts = self.int_sts & ~val
  elseif o == INT_EN then self.int_en = val & ~RESERVED_INT; self.int_sts = self.int_sts | (val & SW_INT)
  elseif o == 0x68 then self.fifo_int = val
  elseif o == 0x6c then
    if val & 0x8000 ~= 0 then self.rx_fifo, self.rx_status, self.rx_sizes = {}, {}, {} end
    self.rx_cfg = val & 0xcfff1ff0
  elseif o == 0x70 then
    if val & 0x8000 ~= 0 then self.tx_status = {} end
    if val & 0x4000 ~= 0 then self.tx.state = 0; self.tx.fifo_used = 0; self.tx.cmd_a = 0xffffffff end
    self.tx_cfg = val & 6
  elseif o == 0x74 then
    if val & 1 ~= 0 then reset(self, dev) else self.hw_cfg = (val & 0x003f300) | (self.hw_cfg & 4) end
  elseif o == 0x78 then
    if val & 0x80000000 ~= 0 then
      self.rxp_pad, self.rxp_offset = 0, 0
      if self.rxp_size == 0 then rx_fifo_pop(self, dev); self.rxp_pad, self.rxp_offset = 0, 0 end
      for _ = 1, self.rxp_size do table.remove(self.rx_fifo, 1) end
      -- (QEMU advances the head without clearing the packet's size: the
      -- next pop starts at the next packet.)
      self.rxp_size = 0
    end
  elseif o == 0x84 then
    if val & 0x400 ~= 0 then phy_reset(self, dev) end
    self.pmt_ctrl = (self.pmt_ctrl & ~0x34e) | (val & 0x34e)
  elseif o == 0x88 then self.gpio_cfg = val & 0x7777071f
  elseif o == 0x8c then self.gpt_cfg = val & (0x20000000 | 0xffff)
  elseif o == 0x98 then self.word_swap = val
  elseif o == 0xa4 then
    self.mac_cmd = val & 0x4000000f
    if val & 0x80000000 ~= 0 then
      if val & 0x40000000 ~= 0 then self.mac_data = mac_read(self, val & 0xf)
      else mac_write(self, dev, val & 0xf, self.mac_data) end
    end
  elseif o == 0xa8 then self.mac_data = val
  elseif o == 0xac then self.afc_cfg = val & 0x00ffffff
  elseif o == 0xb0 then eeprom_cmd(self, (val >> 28) & 7, val & 0x7f)
  elseif o == 0xb4 then self.e2p_data = val & 0xff end
  update(self, dev)
  if o == 0xa4 then pull(self, dev) end -- the receiver may just have been enabled
end

return { name = "lib-lan9118", models = { lan9118 = lan } }
