-- cadence_uart.lua -- the Cadence UART of Xilinx's Zynq and ZynqMP, as
-- QEMU's cadence_uart has it (hw/char/cadence_uart.c), transmit side: the
-- console of the zcu102's RPU in tests/firmware/arch/r5 (PLAN.md M33 FT-2).
--
-- A byte written to the FIFO (0x30) comes out on ladybug's stdout while
-- CR.TXEN is set and CR.TXDIS clear, in normal channel mode -- QEMU's
-- file chardev takes it at once, so the transmit FIFO is always empty.
-- Nothing is received: SR reads RX and TX empty, a FIFO read zero. The
-- other registers keep what is written (BRGR from 1 up, BDIV from 4 up, as
-- QEMU's), IER/IDR set and clear IMR, CISR is write-one-to-clear, and CR's
-- self-clearing resets read back clear. No interrupt is raised.
--
--   0x00 CR (reset 0x128)  0x04 MR  0x08 IER  0x0c IDR  0x10 IMR
--   0x14 CISR  0x18 BRGR (0x28b)  0x1c RTOR  0x20 RTRIG (0x20)  0x24 MCR
--   0x28 MSR  0x2c SR  0x30 FIFO  0x34 BDIV (0xf)  0x38 FDEL  0x3c PMIN
--   0x40 PWID  0x44 TTRIG (0x20)
--
-- Machine file:
--   { "name": "uart0", "plugin": "cadence_uart.lua", "model": "cadence-uart",
--     "base": "0xff000000", "size": "0x1000" }

local CR, MR, IER, IDR, IMR, CISR, BRGR, SR, FIFO, BDIV = 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x2c, 0x30, 0x34
local TXEN, TXDIS = 0x10, 0x20
local SR_REMPTY, SR_TEMPTY = 0x02, 0x08
-- CISR's bits SR sets as QEMU's uart_update_status does (RX and TX empty).
local SR_TO_CISR = 0x1f

local uart = {}

local function power_on(self)
  self.r = {}
  for off = 0, 0x44, 4 do self.r[off] = 0 end
  self.r[CR], self.r[0x20], self.r[BRGR], self.r[BDIV], self.r[0x44] = 0x128, 0x20, 0x28b, 0xf, 0x20
  self.r[SR] = SR_REMPTY | SR_TEMPTY
  self.r[CISR] = self.r[SR] & SR_TO_CISR
end

local function update(self, dev)
  -- uart_update_status: SR into CISR.
  self.r[CISR] = self.r[CISR] | (self.r[SR] & SR_TO_CISR)
  for off = 0, 0x44, 4 do
    if off ~= FIFO then dev:shadow(off, self.r[off]) end
  end
end

function uart.create(dev, args)
  local self = {}
  power_on(self)
  update(self, dev)
  return self
end

function uart.reset(self, dev, kind)
  power_on(self)
  update(self, dev)
end

-- Only the FIFO gets here (everything else is shadowed): nothing received.
function uart.read(self, dev, offset, size)
  return 0
end

function uart.write(self, dev, offset, size, value)
  local w = offset & ~3
  value = value & 0xffffffff
  if w == FIFO then
    local normal = (self.r[MR] & 0x300) == 0
    if (self.r[CR] & TXEN) ~= 0 and (self.r[CR] & TXDIS) == 0 and normal then
      dev:console_write(string.char(value & 0xff))
    end
  elseif w == IER then
    self.r[IMR] = self.r[IMR] | value
  elseif w == IDR then
    self.r[IMR] = self.r[IMR] & ~value
  elseif w == IMR or w == SR then
    -- read only
  elseif w == CISR then
    self.r[CISR] = self.r[CISR] & ~value
  elseif w == BRGR then
    value = value & 0xffff
    if value >= 1 then self.r[BRGR] = value end
  elseif w == BDIV then
    value = value & 0xff
    if value >= 4 then self.r[BDIV] = value end
  elseif self.r[w] ~= nil then
    self.r[w] = value
    -- uart_ctrl_update: the TX and RX resets clear themselves.
    if w == CR then self.r[CR] = self.r[CR] & ~3 end
  end
  update(self, dev)
end

return { name = "cadence_uart", models = { ["cadence-uart"] = uart } }
