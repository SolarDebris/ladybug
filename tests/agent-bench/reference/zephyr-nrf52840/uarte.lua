-- uarte.lua: the nRF52840's UARTE0 as Zephyr's uart_nrfx_uarte driver
-- uses it for the console: STARTTX's EasyDMA buffer to the console at
-- once (TXSTARTED, ENDTX), and TXSTOPPED both on STOPTX and right after
-- ENDTX -- the driver's "enhanced poll out" connects ENDTX to STOPTX
-- through a PPI channel, which this machine does not model. STARTRX/STOPRX
-- give RXSTARTED/RXTO; no receive data. INTEN/INTENSET/INTENCLR and the
-- interrupt (line 0).
local m = { aligned32 = true }

local TXSTARTED, ENDTX, TXSTOPPED, RXSTARTED, RXTO, ENDRX = 0x150, 0x120, 0x158, 0x14c, 0x144, 0x110

function m.create(dev, args) return { regs = {}, inten = 0 } end
function m.reset(self, dev, kind) self.regs = {}; self.inten = 0; dev:irq(0, false) end

local function irq(self, dev)
  local pend = false
  for i = 0, 31 do
    if (self.inten >> i & 1) ~= 0 and (self.regs[0x100 + 4 * i] or 0) ~= 0 then pend = true; break end
  end
  dev:irq(0, pend)
end

function m.read(self, dev, off, size)
  if off == 0x304 or off == 0x308 or off == 0x300 then return self.inten end
  if off == 0x524 and self.regs[off] == nil then return 0x04000000 end
  return self.regs[off] or 0
end

function m.write(self, dev, off, size, v)
  if off < 0x100 then
    if (v & 1) ~= 0 then
      if off == 0x008 then          -- STARTTX
        self.regs[TXSTARTED] = 1
        local ptr, n = self.regs[0x544] or 0, (self.regs[0x548] or 0) & 0xffff
        local s = n > 0 and dev:mem_read(ptr, n) or ""
        if s then dev:console_write(s) end
        self.regs[0x54c] = n
        self.regs[ENDTX] = 1
        self.regs[TXSTOPPED] = 1
      elseif off == 0x00c then self.regs[TXSTOPPED] = 1   -- STOPTX
      elseif off == 0x000 then self.regs[RXSTARTED] = 1   -- STARTRX
      elseif off == 0x004 then self.regs[RXTO] = 1; self.regs[ENDRX] = 1 end   -- STOPRX
    end
  elseif off == 0x300 then self.inten = v
  elseif off == 0x304 then self.inten = self.inten | v
  elseif off == 0x308 then self.inten = self.inten & ~v
  else self.regs[off] = v end
  irq(self, dev)
end

return { name = "uarte", models = { uarte = m } }
