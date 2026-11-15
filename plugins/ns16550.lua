-- ns16550.lua -- a 16550A UART with byte-wide registers, as a PC's or a
-- MIPS Malta's (the PIIX4's COM1, at ISA I/O 0x3f8).
--
-- Enough for firmware that polls LSR and writes THR: every byte written
-- to THR comes out on ladybug's stdout. Transmit is instant, so LSR always
-- says the transmitter is empty (THRE | TEMT); receive is empty. The
-- divisor latch (LCR.DLAB), IER, FCR, MCR and the scratch register hold
-- what is written. Interrupts and receive come with MIPS-4 (PLAN.md M13).
--
-- Machine file:
--   { "name": "uart0", "plugin": "ns16550.lua", "model": "ns16550",
--     "base": "0x180003f8", "size": "8", "irq": 4 }

local RBR_THR, IER, IIR_FCR, LCR, MCR, LSR, MSR, SCR = 0, 1, 2, 3, 4, 5, 6, 7
local LSR_THRE, LSR_TEMT = 0x20, 0x40

local ns16550 = {}

local function power_on(self)
  self.ier, self.lcr, self.mcr, self.scr, self.fcr = 0, 0, 0, 0, 0
  self.dll, self.dlm = 0, 0
end

local function dlab(self)
  return self.lcr & 0x80 ~= 0
end

function ns16550.create(dev, args)
  local self = {}
  power_on(self)
  return self
end

function ns16550.reset(self, dev, kind)
  power_on(self)
end

function ns16550.read(self, dev, offset, size)
  if offset == RBR_THR then return dlab(self) and self.dll or 0
  elseif offset == IER then return dlab(self) and self.dlm or self.ier
  elseif offset == IIR_FCR then return 0x01 | ((self.fcr & 1) ~= 0 and 0xc0 or 0) -- no interrupt pending
  elseif offset == LCR then return self.lcr
  elseif offset == MCR then return self.mcr
  elseif offset == LSR then return LSR_THRE | LSR_TEMT
  elseif offset == MSR then return 0xb0 -- DCD, DSR, CTS
  elseif offset == SCR then return self.scr
  end
  return 0
end

function ns16550.write(self, dev, offset, size, value)
  value = value & 0xff
  if offset == RBR_THR then
    if dlab(self) then self.dll = value else dev:console_write(string.char(value)) end
  elseif offset == IER then
    if dlab(self) then self.dlm = value else self.ier = value & 0x0f end
  elseif offset == IIR_FCR then self.fcr = value
  elseif offset == LCR then self.lcr = value
  elseif offset == MCR then self.mcr = value & 0x1f
  elseif offset == SCR then self.scr = value
  end
end

return { name = "ns16550", models = { ns16550 = ns16550 } }
