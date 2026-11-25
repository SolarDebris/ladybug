-- cmsdk_uart.lua -- ARM CMSDK APB UART (the MPS2 FPGA UARTs), a Lua port of
-- cmsdk_uart.c. Register for register identical.
--   0x000 DATA, 0x004 STATE, 0x008 CTRL, 0x00c INTSTATUS/INTCLEAR,
--   0x010 BAUDDIV, 0xfd0.. PID/CID.
-- irq lines: 0 = RX, 1 = TX, 2 = overrun (combined). args: { rx = "fuzz" }.
local ids = { 0x04,0x00,0x00,0x00, 0x21,0xb8,0x1b,0x00, 0x0d,0xf0,0x05,0xb1 }

local m = {}

local function update_irq(self, dev)
  local en, is = self.ctrl, self.intstatus
  dev:irq(0, (is & 2) ~= 0 and (en & 8) ~= 0)
  dev:irq(1, (is & 1) ~= 0 and (en & 4) ~= 0)
  dev:irq(2, ((is & 4) ~= 0 and (en & 16) ~= 0) or ((is & 8) ~= 0 and (en & 32) ~= 0))
end

function m.create(dev, args)
  return { ctrl = 0, intstatus = 0, bauddiv = 0, state = 0, rxdata = 0,
           rx = args.rx or "none" }
end
function m.reset(self, dev, kind)
  self.ctrl, self.intstatus, self.bauddiv, self.state, self.rxdata = 0,0,0,0,0
end

function m.read(self, dev, offset, size)
  local w = offset & ~3
  if w >= 0xfd0 then return ids[(w - 0xfd0) // 4 + 1] or 0 end
  local v = 0
  if w == 0x00 then
    if self.rx == "fuzz" and (self.ctrl & 2) ~= 0 then
      local b = dev:fuzz_input(1); if b then self.rxdata = b & 0xff end
    elseif self.rx == "console" and (self.ctrl & 2) ~= 0 then
      local b = dev:console_read(); if b then self.rxdata = b & 0xff end
    end
    v = self.rxdata; self.state = self.state & ~2
  elseif w == 0x04 then
    local rxfull = ((self.rx == "fuzz" or self.rx == "console") and (self.ctrl & 2) ~= 0) and 2 or 0
    v = (self.state & 0xc) | rxfull
  elseif w == 0x08 then v = self.ctrl
  elseif w == 0x0c then v = self.intstatus
  elseif w == 0x10 then v = self.bauddiv
  end
  -- sub-word read: extract the requested bytes
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

local function merge(old, offset, size, value)
  if size >= 4 then return value & 0xffffffff end
  local sh = (offset & 3) * 8
  local mask = ((size == 1) and 0xff or 0xffff) << sh
  return (old & ~mask) | ((value << sh) & mask)
end

function m.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x00 then
    if (self.ctrl & 1) ~= 0 then
      dev:console_write(string.char(value & 0xff))
      self.intstatus = self.intstatus | 1        -- TX interrupt
    end
  elseif w == 0x04 then self.state = self.state & ~(value & 0xc)
  elseif w == 0x08 then self.ctrl = merge(self.ctrl, offset, size, value) & 0x7f
  elseif w == 0x0c then self.intstatus = self.intstatus & ~(value & 0xf)
  elseif w == 0x10 then self.bauddiv = merge(self.bauddiv, offset, size, value) & 0xfffff
  end
  update_irq(self, dev)
end

return { name = "lbt-cmsdk", models = { ["cmsdk-uart"] = m } }
