-- cmsdk_uart.lua -- the ARM CMSDK APB UART, the console of Arm's MPS2/MPS3
-- FPGA images (and QEMU's mps2-* and mps3-* boards).
--
-- Transmit is instant: a byte written to DATA with CTRL.TXEN set comes out
-- on ladybug's stdout, and the TX interrupt status is set. Receive is empty
-- unless "rx" says where bytes come from: "fuzz" (the fuzz input stream) or
-- "console" (--console-in).
--
--   0x000 DATA   0x004 STATE (bit 0 TX full, 1 RX full, 2/3 overruns, w1c)
--   0x008 CTRL   (bit 0 TXEN, 1 RXEN, 2 TX int, 3 RX int, 4/5 overrun ints)
--   0x00c INTSTATUS / INTCLEAR (bit 0 TX, 1 RX, 2/3 overruns)
--   0x010 BAUDDIV   0xfd0..0xffc the peripheral and component IDs
--
-- Interrupt lines: 0 RX, 1 TX, 2 the combined overrun interrupt -- the order
-- QEMU wires them, so "irqs": [rx, tx, overrun] in the machine file.
--
-- Machine file:
--   { "name": "uart0", "plugin": "cmsdk_uart.lua", "model": "cmsdk-uart",
--     "base": "0x40200000", "size": "0x1000", "irqs": [32, 33, 42],
--     "args": { "rx": "none" | "fuzz" | "console" } }

local DATA, STATE, CTRL, INTSTATUS, BAUDDIV = 0x000, 0x004, 0x008, 0x00c, 0x010

local uart = {}

-- The identification registers (as QEMU's cmsdk-apb-uart reports them).
uart.static = {}
local ids = { 0x04, 0x00, 0x00, 0x00, 0x21, 0xb8, 0x1b, 0x00, 0x0d, 0xf0, 0x05, 0xb1 }
for i, v in ipairs(ids) do uart.static[0xfd0 + (i - 1) * 4] = v end

local function receives(self)
  return (self.rx == "fuzz" or self.rx == "console") and (self.ctrl & 2) ~= 0
end

local function update(self, dev)
  local en, is = self.ctrl, self.intstatus
  dev:irq(0, (is & 2) ~= 0 and (en & 8) ~= 0)
  dev:irq(1, (is & 1) ~= 0 and (en & 4) ~= 0)
  dev:irq(2, ((is & 4) ~= 0 and (en & 16) ~= 0) or ((is & 8) ~= 0 and (en & 32) ~= 0))
  -- Registers with no read side effects are answered by the host.
  dev:shadow(STATE, (self.state & 0xc) | (receives(self) and 2 or 0))
  dev:shadow(CTRL, self.ctrl)
  dev:shadow(INTSTATUS, self.intstatus)
  dev:shadow(BAUDDIV, self.bauddiv)
end

local function power_on(self)
  self.ctrl, self.state, self.intstatus, self.bauddiv = 0, 0, 0, 0
end

function uart.create(dev, args)
  local self = { rx = args.rx or "none" }
  power_on(self)
  update(self, dev)
  return self
end

function uart.reset(self, dev, kind)
  power_on(self)
  update(self, dev)
end

-- Only DATA gets here (everything else is shadowed or static).
function uart.read(self, dev, offset, size)
  if offset & ~3 ~= DATA or not receives(self) then return 0 end
  local b
  if self.rx == "fuzz" then b = dev:fuzz_input(1) else b = dev:console_read() end
  return b and (b & 0xff) or 0
end

-- A sub-word write merges into the register.
local function merge(old, offset, size, value)
  if size >= 4 then return value & 0xffffffff end
  local sh = (offset & 3) * 8
  local mask = ((1 << (size * 8)) - 1) << sh
  return (old & ~mask) | ((value << sh) & mask)
end

function uart.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == DATA then
    if (self.ctrl & 1) ~= 0 and (offset & 3) == 0 then
      dev:console_write(string.char(value & 0xff))
      self.intstatus = self.intstatus | 1
    end
  elseif w == STATE then
    self.state = self.state & ~(merge(0, offset, size, value) & 0xc)
  elseif w == CTRL then
    self.ctrl = merge(self.ctrl, offset, size, value) & 0x7f
  elseif w == INTSTATUS then
    self.intstatus = self.intstatus & ~(merge(0, offset, size, value) & 0xf)
  elseif w == BAUDDIV then
    self.bauddiv = merge(self.bauddiv, offset, size, value) & 0xfffff
  end
  update(self, dev)
end

return { name = "cmsdk_uart", models = { ["cmsdk-uart"] = uart } }
