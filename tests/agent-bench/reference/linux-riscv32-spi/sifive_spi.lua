-- sifive_spi.lua -- the bench's reference for linux-riscv32-spi (PLAN.md
-- M32 RE-5): the SiFive SPI controller (FU540-C000 manual, chapter 19;
-- Linux's drivers/spi/spi-sifive.c) with a Winbond W25Q128 SPI NOR flash
-- on chip select 0. Never shown to an agent.
--
-- The controller: a frame is a byte; a TXDATA write shifts it through the
-- flash at once, and the byte the flash returns goes into the receive FIFO
-- unless FMT.DIR (transmit only) is set. TXDATA reads 0 (never full),
-- RXDATA has bit 31 set when empty. IP: TXWM while the transmit FIFO holds
-- fewer than TXMARK (always: it drains at once), RXWM while the receive
-- FIFO holds more than RXMARK; the interrupt is IP & IE. Chip select:
-- CSMODE HOLD keeps it asserted (Linux's set_cs), AUTO releases it -- and
-- in AUTO a frame selects the flash for that frame only. CSDEF has one
-- implemented bit (one chip select), which is how Linux counts them.
--
-- The flash: JEDEC ID ef 40 18 (16 MiB), status registers 1-3 as written
-- (Linux reads them back after writing: the quad enable, the unlock),
-- WEL, READ (03), FAST READ (0b), the dual and quad reads (3b, 6b: a byte
-- is a byte here), SFDP (5a) answers 0xff (no table: Linux uses its own
-- entry for the part). Erased (0xff) contents; programs and erases are not
-- kept.

local spi = {}

local FIFO = 8

local function flash_select(s, on)
  if not on and s.sel then
    if s.cmd == 0x01 or s.cmd == 0x31 or s.cmd == 0x11 or s.cmd == 0x02 or s.cmd == 0x20
       or s.cmd == 0xd8 or s.cmd == 0xc7 or s.cmd == 0x60 then
      s.wel = false
    end
  end
  if on ~= s.sel then s.cmd, s.n = nil, 0 end
  s.sel = on
end

local function flash_xfer(s, b)
  if s.cmd == nil then
    s.cmd, s.n = b, 0
    if b == 0x06 then s.wel = true elseif b == 0x04 then s.wel = false end
    return 0xff
  end
  local c = s.cmd
  s.n = s.n + 1
  local i = s.n
  if c == 0x9f then
    return ({ 0xef, 0x40, 0x18 })[i] or 0x00
  elseif c == 0x05 then return (s.sr1 & 0xfc) | (s.wel and 2 or 0)
  elseif c == 0x35 then return s.sr2
  elseif c == 0x15 then return s.sr3
  elseif c == 0x01 then
    if s.wel then
      if i == 1 then s.sr1 = b & 0xfc elseif i == 2 then s.sr2 = b end
    end
    return 0xff
  elseif c == 0x31 then
    if s.wel and i == 1 then s.sr2 = b end
    return 0xff
  elseif c == 0x11 then
    if s.wel and i == 1 then s.sr3 = b end
    return 0xff
  elseif c == 0x03 or c == 0x0b or c == 0x3b or c == 0x6b then
    return 0xff -- three address bytes, a dummy, then erased data
  end
  return 0xff
end

local function update(s, dev)
  local ip = 0
  if 0 < s.txmark then ip = ip | 1 end
  if #s.rx > s.rxmark then ip = ip | 2 end
  s.ip = ip
  dev:irq(0, (ip & s.ie) ~= 0)
end

function spi.create(dev, args)
  return {}
end

function spi.reset(self, dev, kind)
  self.sckdiv, self.sckmode, self.csid, self.csdef, self.csmode = 3, 0, 0, 1, 0
  self.delay0, self.delay1, self.fmt = 0x00010001, 0x00000001, 0x00080000
  self.txmark, self.rxmark, self.fctrl, self.ffmt, self.ie, self.ip = 0, 0, 1, 0x00030007, 0, 0
  self.rx = {}
  self.sel, self.cmd, self.n, self.wel = false, nil, 0, false
  self.sr1, self.sr2, self.sr3 = 0, 0, 0
  update(self, dev)
end

local REGS = { [0x00] = "sckdiv", [0x04] = "sckmode", [0x10] = "csid", [0x14] = "csdef",
               [0x18] = "csmode", [0x28] = "delay0", [0x2c] = "delay1", [0x40] = "fmt",
               [0x50] = "txmark", [0x54] = "rxmark", [0x60] = "fctrl", [0x64] = "ffmt",
               [0x70] = "ie" }

function spi.read(self, dev, offset, size)
  if offset == 0x48 then return 0 end
  if offset == 0x4c then
    local v = table.remove(self.rx, 1)
    update(self, dev)
    return v or 0x80000000
  end
  if offset == 0x74 then return self.ip end
  local r = REGS[offset]
  return r and self[r] or 0
end

function spi.write(self, dev, offset, size, v)
  v = v & 0xffffffff
  if offset == 0x48 then
    local hold = self.csmode == 2 and self.csid == 0
    if self.csmode == 0 and self.csid == 0 then flash_select(self, true) end
    local out = (hold or self.csmode == 0) and self.csid == 0 and flash_xfer(self, v & 0xff) or 0xff
    if self.csmode == 0 then flash_select(self, false) end
    if (self.fmt & 8) == 0 and #self.rx < FIFO then self.rx[#self.rx + 1] = out end
    update(self, dev)
    return
  end
  local r = REGS[offset]
  if not r then return end
  if r == "csdef" then v = v & 1 end
  if r == "txmark" or r == "rxmark" then v = v & 7 end
  self[r] = v
  if r == "csmode" or r == "csid" then
    flash_select(self, self.csmode == 2 and self.csid == 0)
  end
  update(self, dev)
end

return { name = "sifive_spi", models = { sifive_spi = spi } }
