-- uart.lua -- a PL011-style UART, the example ladybug peripheral plugin.
--
-- Enough of an ARM PL011 (the UART in the Stellaris LM3S6965 and many other
-- Cortex-M parts) for firmware that polls the flag register and writes the
-- data register: every byte written to DR comes out on ladybug's stdout.
-- Receive is empty unless the machine file says "rx": "fuzz" (the fuzz input
-- stream is the other end of the wire) or "rx": "console" (--console-in).
-- With "console" the receive side is interrupt-driven, as an OS's driver
-- wants: RXFE is clear and the receive and receive-timeout interrupts are
-- raised exactly while console input is waiting, checked when DR is read
-- and every RX_POLL clock ticks (which also wakes a core idle in WFI).
--
-- Machine file:
--   { "name": "uart0", "plugin": "uart.lua", "model": "pl011",
--     "base": "0x4000c000", "size": "0x1000", "irq": 5,
--     "args": { "rx": "none" | "fuzz" | "console", "id": "luminary" | "arm",
--               "out": "console" | "log", "verbose": true } }
--
-- "out": "log" sends what is written to the log (stderr), a line at a time
-- after the instance's name, instead of the console: a second UART whose
-- output must not mix with the first's (virt's secure UART).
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

local INT_RX, INT_TX, INT_RT = 1 << 4, 1 << 5, 1 << 6
local FR_RXFE, FR_RXFF, FR_TXFE = 1 << 4, 1 << 6, 1 << 7
local LCRH_FEN = 1 << 4

-- FR as QEMU's pl011 computes it. Transmit is instant: the FIFO is always
-- empty and never full. Receive is empty unless a source is feeding it;
-- with the FIFO off QEMU's receive FIFO is one deep, so a held byte also
-- makes it full (RXFF; M32 RW-1: the bdiff app parted from QEMU at its
-- first FR read). With the FIFO on, RXFF needs 16 held bytes: the host
-- says only whether input waits, so it stays clear (not exact past 16).
local function flags(self)
  local fr = FR_TXFE
  if self.rx == "console" then
    if not self.rx_ready then fr = fr | FR_RXFE
    elseif self.lcrh & LCRH_FEN == 0 then fr = fr | FR_RXFF end
  elseif self.rx ~= "fuzz" then
    fr = fr | FR_RXFE
  end
  return fr
end
-- How often a console receiver looks for input, in clock ticks.
local RX_POLL = 100000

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

-- A reset clears a device's timers, so the poll is armed here and in tick.
local function rx_arm(self, dev)
  if self.rx == "console" then
    -- The receive poll looks at the host, not at a timer of QEMU's.
    dev:host_poll(0)
    dev:schedule(0, dev:icount() + RX_POLL)
  end
end

-- Console receive: the receive interrupts follow whether input is waiting.
local function rx_update(self, dev)
  if self.rx ~= "console" then return end
  self.rx_ready = dev:console_pending()
  if self.rx_ready then self.ris = self.ris | INT_RX | INT_RT
  else self.ris = self.ris & ~(INT_RX | INT_RT) end
  update_irq(self, dev)
end

-- Registers with no read side effects are "shadowed": the host answers
-- guest reads from these values without entering Lua, so a firmware that
-- polls FR in a tight loop runs at native speed. Keep them in step with
-- `self` whenever the register changes.
local function shadow(self, dev)
  dev:shadow(FR, flags(self))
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
  local self = { rx = args.rx or "none", id = args.id or "luminary", out = args.out or "console" }
  if self.out ~= "console" and self.out ~= "log" then error("uart: out must be \"console\" or \"log\"") end
  if self.out == "log" then self.line = "" end
  if not ids[self.id] then error("uart: id must be \"luminary\" or \"arm\", not " .. tostring(self.id)) end
  power_on(self)
  rx_update(self, dev)
  shadow(self, dev)
  rx_arm(self, dev)
  if args.verbose then
    dev:log(string.format("pl011 '%s' at 0x%08x, %d bytes, rx=%s", dev.name, dev.base, dev.size, self.rx))
  end
  return self
end

function pl011.reset(self, dev, kind)
  power_on(self)
  rx_update(self, dev)
  shadow(self, dev)
  rx_arm(self, dev)
end

function pl011.tick(self, dev, key, now)
  rx_update(self, dev)
  shadow(self, dev)
  dev:schedule(0, now + RX_POLL)
end

function pl011.read(self, dev, offset, size)
  if offset >= ID and offset < ID + 0x20 then
    return ids[self.id][(offset - ID) // 4 + 1]
  end
  if offset == DR then
    -- pl011_read_rxdata's qemu_chr_fe_accept_input: qemu_notify_event,
    -- which under -icount ends the running vCPU's turn (PLAN.md M25 MC-3).
    dev:notify_event()
    if self.rx == "fuzz" then
      local v = dev:fuzz_input(1)
      return v and (v & 0xff) or 0
    elseif self.rx == "console" then
      local b = dev:console_read() or 0
      rx_update(self, dev)
      shadow(self, dev)
      return b
    end
    return 0
  elseif offset == FR then
    return flags(self)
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
    local ch = value & 0xff
    if self.out == "log" then
      if ch == 10 then
        dev:log(self.line)
        self.line = ""
      elseif ch ~= 13 then
        self.line = self.line .. string.char(ch)
      end
    else
      dev:console_write(string.char(ch))
    end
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
    -- TX is re-asserted at once: the FIFO is still empty; so is receive
    -- while input is waiting.
    self.ris = (self.ris & ~value) | INT_TX
    update_irq(self, dev)
    rx_update(self, dev)
  end
  shadow(self, dev)
end

return { name = "uart", models = { pl011 = pl011 } }
