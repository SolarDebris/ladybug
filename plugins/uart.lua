-- uart.lua -- a PL011-style UART, the example ladybug peripheral plugin.
--
-- Enough of an ARM PL011 (the UART in the Stellaris LM3S6965 and many other
-- Cortex-M parts) for firmware that polls the flag register and writes the
-- data register: every byte written to DR comes out on ladybug's stdout.
-- Receive is empty unless the machine file says "rx": "fuzz" (the fuzz input
-- stream is the other end of the wire) or "rx": "console" (--console-in).
--
-- Machine file:
--   { "name": "uart0", "plugin": "uart.lua", "model": "pl011",
--     "base": "0x4000c000", "size": "0x1000", "irq": 5,
--     "args": { "rx": "none" | "fuzz" | "console", "id": "luminary" | "arm",
--               "verbose": true } }
--
-- "id" picks the peripheral ID the part reports: the Luminary variant's
-- (the default, as on QEMU's lm3s boards) or Arm's own PL011 (QEMU's virt
-- and Versatile boards), which is what Linux's amba-pl011 driver binds to.
--
-- Interrupt line 0 is the PL011's combined interrupt: raised while any
-- enabled (IMSC) raw interrupt (RIS) is pending. Transmit is instant, so the
-- TX interrupt is pending whenever it is enabled -- which is what makes
-- interrupt-driven transmit loops in firmware make progress.
--
-- The same model as plugins/uart.c, register for register.

local DR, FR, IBRD, FBRD, LCRH, CR = 0x000, 0x018, 0x024, 0x028, 0x02c, 0x030
local IFLS, IMSC, RIS, MIS, ICR = 0x034, 0x038, 0x03c, 0x040, 0x044
local ID = 0xfe0 -- 0xfe0..0xffc: peripheral and cell IDs

local INT_TX = 1 << 5
local FR_RXFE, FR_TXFE = 1 << 4, 1 << 7

-- The IDs QEMU's pl011_luminary and pl011 return, so firmware that checks
-- them is satisfied.
local ids = {
  luminary = { 0x11, 0x00, 0x18, 0x01, 0x0d, 0xf0, 0x05, 0xb1 },
  arm = { 0x11, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1 },
}

local pl011 = {}

-- Registers only: `self` is what a snapshot copies.
local function power_on(self)
  self.ibrd, self.fbrd, self.lcrh, self.ifls, self.imsc = 0, 0, 0, 0, 0
  self.cr = 0x300      -- TXE | RXE, as the PL011 resets
  self.ris = INT_TX    -- the transmit FIFO is empty
end

local function update_irq(self, dev)
  dev:irq(0, (self.ris & self.imsc) ~= 0)
end

-- Registers with no read side effects are "shadowed": the host answers
-- guest reads from these values without entering Lua, so a firmware that
-- polls FR in a tight loop runs at native speed. Keep them in step with
-- `self` whenever the register changes.
local function shadow(self, dev)
  local fr = FR_TXFE
  if self.rx ~= "fuzz" and self.rx ~= "console" then fr = fr | FR_RXFE end
  dev:shadow(FR, fr)
  dev:shadow(IBRD, self.ibrd)
  dev:shadow(FBRD, self.fbrd)
  dev:shadow(LCRH, self.lcrh)
  dev:shadow(CR, self.cr)
  dev:shadow(IFLS, self.ifls)
  dev:shadow(IMSC, self.imsc)
  dev:shadow(RIS, self.ris)
  dev:shadow(MIS, self.ris & self.imsc)
  -- The ID registers never change.
  for i, v in ipairs(ids[self.id]) do dev:shadow(ID + (i - 1) * 4, v) end
end

function pl011.create(dev, args)
  local self = { rx = args.rx or "none", id = args.id or "luminary" }
  if not ids[self.id] then error("uart: id must be \"luminary\" or \"arm\", not " .. tostring(self.id)) end
  power_on(self)
  shadow(self, dev)
  if args.verbose then
    dev:log(string.format("pl011 '%s' at 0x%08x, %d bytes, rx=%s", dev.name, dev.base, dev.size, self.rx))
  end
  return self
end

function pl011.reset(self, dev, kind)
  power_on(self)
  shadow(self, dev)
end

function pl011.read(self, dev, offset, size)
  if offset >= ID and offset < ID + 0x20 then
    return ids[self.id][(offset - ID) // 4 + 1]
  end
  if offset == DR then
    if self.rx == "fuzz" then
      local v = dev:fuzz_input(1)
      return v and (v & 0xff) or 0
    elseif self.rx == "console" then
      return dev:console_read() or 0
    end
    return 0
  elseif offset == FR then
    -- Transmit is instant: the FIFO is always empty and never full. Receive
    -- is empty unless a source is feeding it.
    local fr = FR_TXFE
    if self.rx ~= "fuzz" and self.rx ~= "console" then fr = fr | FR_RXFE end
    return fr
  elseif offset == IBRD then return self.ibrd
  elseif offset == FBRD then return self.fbrd
  elseif offset == LCRH then return self.lcrh
  elseif offset == CR then return self.cr
  elseif offset == IFLS then return self.ifls
  elseif offset == IMSC then return self.imsc
  elseif offset == RIS then return self.ris
  elseif offset == MIS then return self.ris & self.imsc
  end
  return 0
end

function pl011.write(self, dev, offset, size, value)
  if offset == DR then
    dev:console_write(string.char(value & 0xff))
    return -- no register changed
  end
  if offset == IBRD then self.ibrd = value & 0xffffffff
  elseif offset == FBRD then self.fbrd = value & 0xffffffff
  elseif offset == LCRH then self.lcrh = value & 0xffffffff
  elseif offset == CR then self.cr = value & 0xffffffff
  elseif offset == IFLS then self.ifls = value & 0xffffffff
  elseif offset == IMSC then
    self.imsc = value & 0x7ff
    update_irq(self, dev)
  elseif offset == ICR then
    -- TX is re-asserted at once: the FIFO is still empty.
    self.ris = (self.ris & ~value) | INT_TX
    update_irq(self, dev)
  end
  shadow(self, dev)
end

return { name = "uart", models = { pl011 = pl011 } }
