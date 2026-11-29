-- fe310.lua -- SiFive FE310-G000 (HiFive1) devices a freedom-e-sdk boot uses.
--
-- prci: the clock generator at 0x10008000 (FE310-G000 manual, ch. 13):
--   0x00 hfrosccfg  bit 30 hfroscen, bit 31 hfroscrdy (read-only)
--   0x04 hfxosccfg  bit 30 hfxoscen, bit 31 hfxoscrdy (read-only)
--   0x08 pllcfg     bit 31 plllock (read-only)
--   0x0c plloutdiv
--   The oscillators are ready and the PLL locked at once (as QEMU's
--   hw/misc/sifive_e_prci.c: it ORs RDY/LOCK into every write).
--
-- uart: the SiFive UART at 0x10013000 (manual ch. 18):
--   0x00 txdata  bit 31 full; a write sends the low byte
--   0x04 rxdata  bit 31 empty
--   0x08 txctrl  0x0c rxctrl  0x10 ie  0x14 ip  0x18 div
--   Transmit is instant: the FIFO is never full, txwm always pending.

local prci = {}

function prci.create(dev, args)
  return {}
end

function prci.reset(self, dev, kind)
  -- QEMU's reset values: hfrosc div 4 trim 16 enabled+ready; hfxosc
  -- enabled+ready; pll refsel=1 bypass=1 locked; outdiv by 1.
  self.r = {
    [0x0] = 0x00000004 | (16 << 16) | (1 << 30) | (1 << 31),
    [0x4] = (1 << 30) | (1 << 31),
    [0x8] = 0x1 | (0x1f << 4) | (3 << 10) | (1 << 17) | (1 << 18) | (1 << 31),
    [0xc] = 0x100,
  }
end

function prci.read(self, dev, offset, size)
  return self.r[offset & ~3] or 0
end

function prci.write(self, dev, offset, size, val)
  offset = offset & ~3
  if offset == 0x0 or offset == 0x4 or offset == 0x8 then
    val = val | (1 << 31)
  end
  self.r[offset] = val & 0xffffffff
end

local uart = {}

function uart.create(dev, args)
  return {}
end

function uart.reset(self, dev, kind)
  self.txctrl, self.rxctrl, self.ie, self.div = 0, 0, 0, 0
end

function uart.read(self, dev, offset, size)
  if offset == 0x00 then return 0 end              -- txdata: never full
  if offset == 0x04 then return 0x80000000 end     -- rxdata: empty
  if offset == 0x08 then return self.txctrl end
  if offset == 0x0c then return self.rxctrl end
  if offset == 0x10 then return self.ie end
  if offset == 0x14 then return 0x1 end            -- ip: txwm
  if offset == 0x18 then return self.div end
  return 0
end

function uart.write(self, dev, offset, size, val)
  if offset == 0x00 then
    dev:console_write(string.char(val & 0xff))
  elseif offset == 0x08 then self.txctrl = val
  elseif offset == 0x0c then self.rxctrl = val
  elseif offset == 0x10 then self.ie = val
  elseif offset == 0x18 then self.div = val & 0xffff
  end
end

return { name = "fe310", models = { prci = prci, uart = uart } }
