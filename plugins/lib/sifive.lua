-- sifive.lua: the model library's SiFive FE310 blocks (PLAN.md M28 RH-1;
-- plugins/lib/manifest.json). From AG-7's FE310 trial model (PRCI, UART),
-- with the UART's receive side added.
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
--   0x04 rxdata  bit 31 empty; else the next console byte (args.rx =
--                "console", the default, or "none")
--   0x08 txctrl  0x0c rxctrl  0x10 ie  0x14 ip  0x18 div
--   Transmit is instant: the FIFO is never full, txwm always pending; rxwm
--   is pending while console input waits. The interrupt (line 0) is
--   ie & ip.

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
  return { rx = args.rx or "console" }
end

function uart.reset(self, dev, kind)
  self.txctrl, self.rxctrl, self.ie, self.div = 0, 0, 0, 0
end

local function rx_waiting(self, dev)
  return self.rx == "console" and (self.rxctrl & 1) ~= 0 and dev:console_pending()
end

local function ip(self, dev)
  return 0x1 | (rx_waiting(self, dev) and 0x2 or 0)
end

local function update_irq(self, dev)
  dev:irq(0, (self.ie & ip(self, dev)) ~= 0)
end

function uart.read(self, dev, offset, size)
  local v = 0
  if offset == 0x00 then v = 0                      -- txdata: never full
  elseif offset == 0x04 then
    local b = (self.rx == "console" and (self.rxctrl & 1) ~= 0) and dev:console_read() or nil
    v = b and (b & 0xff) or 0x80000000              -- rxdata: a byte, or empty
  elseif offset == 0x08 then v = self.txctrl
  elseif offset == 0x0c then v = self.rxctrl
  elseif offset == 0x10 then v = self.ie
  elseif offset == 0x14 then v = ip(self, dev)
  elseif offset == 0x18 then v = self.div
  end
  update_irq(self, dev)
  return v
end

function uart.write(self, dev, offset, size, val)
  if offset == 0x00 then
    dev:console_write(string.char(val & 0xff))
  elseif offset == 0x08 then self.txctrl = val
  elseif offset == 0x0c then self.rxctrl = val
  elseif offset == 0x10 then self.ie = val
  elseif offset == 0x18 then self.div = val & 0xffff
  end
  update_irq(self, dev)
end

return { name = "lib-sifive", models = { prci = prci, uart = uart } }
