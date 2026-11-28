-- ns16550.lua -- a 16550A UART with byte-wide registers, as QEMU's
-- hw/char/serial.c is one: a PC's or a MIPS Malta's COM port, RISC-V virt's
-- console UART.
--
-- Transmit is instant (as a QEMU file chardev takes each byte at once), so
-- THRE comes straight back, with its interrupt. Interrupts follow serial.c:
-- line status, character timeout, received data (the FIFO's trigger level),
-- THRE, modem status, in that order, on the device's line 0. No
-- modem-control backend (QEMU's file and null chardevs answer TIOCM with
-- ENOTSUP), so MSR stays DCD|DSR|CTS.
--
-- Console input (`"rx": "console"`): what ladybug's stdin has is taken a
-- byte at a time as the receiver can (QEMU's serial_can_receive: the FIFO's
-- trigger level), polled every `poll` instructions; with the FIFO on, a
-- character timeout interrupt comes four frames after the last byte in,
-- unless the FIFO is read -- a frame at baudbase / divisor, in the machine's
-- time (`tick_ns` ns an instruction, after `boot_ticks`).
--
-- Machine file:
--   { "name": "uart0", "plugin": "ns16550.lua", "model": "ns16550",
--     "base": "0x10000000", "size": "0x100", "irq": 10,
--     "args": { "rx": "console", "baudbase": 399193, "tick_ns": 8, "boot_ticks": 6 } }
-- ("regshift": 2 spaces the registers 4 bytes apart.)

local NS = 1000000000
local K_POLL, K_TIMEOUT = 0, 1

local LSR_DR, LSR_OE, LSR_BI, LSR_THRE, LSR_TEMT, LSR_INT_ANY = 0x01, 0x02, 0x10, 0x20, 0x40, 0x1e
local IER_RDI, IER_THRI, IER_RLSI, IER_MSI = 0x01, 0x02, 0x04, 0x08
local IIR_NO_INT, IIR_MSI, IIR_THRI, IIR_RDI, IIR_RLSI, IIR_CTI, IIR_FE = 0x01, 0x00, 0x02, 0x04, 0x06, 0x0c, 0xc0
local FCR_FE, FCR_RFR, FCR_XFR = 0x01, 0x02, 0x04
local MCR_LOOP = 0x10
local LCR_DLAB = 0x80

local ns16550 = {}

local function ns_at(u, clock) return (clock + u.boot) * u.tick end
local function ns_access(u, dev) return ns_at(u, dev:icount() + 1) end
local function clock_for(u, ns)
  local c = (ns + u.tick - 1) // u.tick - u.boot
  if c < 0 then c = 0 end
  return c
end

local function power_on(u)
  u.rbr, u.ier, u.iir, u.lcr = 0, 0, IIR_NO_INT, 0
  u.lsr, u.msr, u.divider, u.mcr, u.scr = LSR_TEMT | LSR_THRE, 0xb0, 0x0c, 0x08, 0
  u.fcr, u.thr, u.thr_ipending, u.timeout_ipending = 0, 0, 0, 0
  u.recv, u.recv_itl = {}, 1
end

local function update_irq(dev, u)
  local tmp = IIR_NO_INT
  if u.ier & IER_RLSI ~= 0 and u.lsr & LSR_INT_ANY ~= 0 then
    tmp = IIR_RLSI
  elseif u.ier & IER_RDI ~= 0 and u.timeout_ipending ~= 0 then
    tmp = IIR_CTI
  elseif u.ier & IER_RDI ~= 0 and u.lsr & LSR_DR ~= 0 and
         (u.fcr & FCR_FE == 0 or #u.recv >= u.recv_itl) then
    tmp = IIR_RDI
  elseif u.ier & IER_THRI ~= 0 and u.thr_ipending ~= 0 then
    tmp = IIR_THRI
  elseif u.ier & IER_MSI ~= 0 and u.msr & 0x0f ~= 0 then
    tmp = IIR_MSI
  end
  u.iir = tmp | (u.iir & 0xf0)
  dev:irq(0, tmp ~= IIR_NO_INT)
end

-- QEMU's char_transmit_time: one frame at the divisor's speed, in ns.
local function char_ns(u)
  if u.divider == 0 then return 0 end
  local frame = 1 + (u.lcr & 3) + 5 + ((u.lcr & 4 ~= 0) and 2 or 1) + ((u.lcr & 8 ~= 0) and 1 or 0)
  return math.floor(NS / (u.baudbase / u.divider)) * frame
end

local function timeout_arm(dev, u)
  dev:schedule(K_TIMEOUT, clock_for(u, ns_access(u, dev) + char_ns(u) * 4))
end

-- How many bytes the receiver takes now (QEMU's serial_can_receive).
local function can_receive(u)
  if u.fcr & FCR_FE ~= 0 then
    local n = #u.recv
    if n >= 16 then return 0 end
    if n <= u.recv_itl then return u.recv_itl - n end
    return 1
  end
  return (u.lsr & LSR_DR == 0) and 1 or 0
end

local function receive1(dev, u, ch, timed)
  if u.fcr & FCR_FE ~= 0 then
    if #u.recv < 16 then u.recv[#u.recv + 1] = ch else u.lsr = u.lsr | LSR_OE end
    u.lsr = u.lsr | LSR_DR
    u.timeout_ipending = 0
    if timed then timeout_arm(dev, u) end
  else
    if u.lsr & LSR_DR ~= 0 then u.lsr = u.lsr | LSR_OE end
    u.rbr = ch
    u.lsr = u.lsr | LSR_DR
  end
  update_irq(dev, u)
end

-- The transmit FIFO only ever holds the byte just written: the host side
-- always takes it at once.
local function xmit(dev, u)
  local tsr = u.thr
  u.lsr = u.lsr | LSR_THRE
  if u.thr_ipending == 0 then
    u.thr_ipending = 1
    update_irq(dev, u)
  end
  if u.mcr & MCR_LOOP ~= 0 then
    receive1(dev, u, tsr, false)
  else
    dev:console_write(string.char(tsr))
  end
  u.lsr = u.lsr | LSR_TEMT
end

function ns16550.create(dev, args)
  local u = {
    rx_console = args.rx == "console",
    baudbase = math.tointeger(args.baudbase) or 115200,
    tick = math.tointeger(args.tick_ns) or 1,
    boot = math.tointeger(args.boot_ticks) or 0,
    poll = math.tointeger(args.poll) or 100000,
    -- Registers 1 << regshift bytes apart (QEMU's serial_mm: the xtfpga
    -- boards' is 2).
    regshift = math.tointeger(args.regshift) or 0,
  }
  power_on(u)
  return u
end

function ns16550.reset(self, dev, kind)
  -- The receive poll looks at the host, not at a timer of QEMU's.
  if self.rx_console then dev:host_poll(K_POLL) end
  power_on(self)
  dev:irq(0, false)
  if self.rx_console then dev:schedule(K_POLL, dev:icount() + self.poll) end
end

function ns16550.tick(self, dev, key, now)
  if key == K_POLL then
    while can_receive(self) > 0 and dev:console_pending() do
      local ch = dev:console_read()
      if not ch then break end
      receive1(dev, self, ch, true)
    end
    dev:schedule(K_POLL, now + self.poll)
  elseif key == K_TIMEOUT then
    if #self.recv > 0 then
      self.timeout_ipending = 1
      update_irq(dev, self)
    end
  end
end

function ns16550.read(self, dev, offset, size)
  local u = self
  offset = offset >> u.regshift
  if offset == 0 then
    if u.lcr & LCR_DLAB ~= 0 then return u.divider & 0xff end
    local ret
    if u.fcr & FCR_FE ~= 0 then
      ret = 0
      if #u.recv > 0 then ret = table.remove(u.recv, 1) end
      if #u.recv == 0 then u.lsr = u.lsr & ~(LSR_DR | LSR_BI) else timeout_arm(dev, u) end
      u.timeout_ipending = 0
    else
      ret = u.rbr
      u.lsr = u.lsr & ~(LSR_DR | LSR_BI)
    end
    update_irq(dev, u)
    -- qemu_chr_fe_accept_input, outside loopback: qemu_notify_event, which
    -- under -icount ends the running vCPU's turn (PLAN.md M25 MC-3).
    if u.mcr & MCR_LOOP == 0 then dev:notify_event() end
    return ret
  elseif offset == 1 then
    if u.lcr & LCR_DLAB ~= 0 then return (u.divider >> 8) & 0xff end
    return u.ier
  elseif offset == 2 then
    local ret = u.iir
    if ret & 0x0f == IIR_THRI then
      u.thr_ipending = 0
      update_irq(dev, u)
    end
    return ret
  elseif offset == 3 then return u.lcr
  elseif offset == 4 then return u.mcr
  elseif offset == 5 then
    local ret = u.lsr
    if u.lsr & (LSR_BI | LSR_OE) ~= 0 then
      u.lsr = u.lsr & ~(LSR_BI | LSR_OE)
      update_irq(dev, u)
    end
    return ret
  elseif offset == 6 then
    if u.mcr & MCR_LOOP ~= 0 then
      return ((u.mcr & 0x0c) << 4) | ((u.mcr & 0x02) << 3) | ((u.mcr & 0x01) << 5)
    end
    local ret = u.msr
    if u.msr & 0x0f ~= 0 then
      u.msr = u.msr & 0xf0
      update_irq(dev, u)
    end
    return ret
  elseif offset == 7 then return u.scr
  end
  return 0
end

function ns16550.write(self, dev, offset, size, val)
  local u = self
  offset = offset >> u.regshift
  val = val & 0xff
  if offset == 0 or (offset == 1 and u.lcr & LCR_DLAB ~= 0) then
    if u.lcr & LCR_DLAB ~= 0 then
      local shift = 8 * offset
      u.divider = (u.divider & ~(0xff << shift)) | (val << shift)
      return
    end
    u.thr = val
    u.thr_ipending = 0
    u.lsr = u.lsr & ~LSR_THRE & ~LSR_TEMT
    update_irq(dev, u)
    xmit(dev, u)
  elseif offset == 1 then
    local changed = (u.ier ~ val) & 0x0f
    u.ier = val & 0x0f
    if changed & IER_THRI ~= 0 then
      if u.ier & IER_THRI ~= 0 and u.lsr & LSR_THRE ~= 0 then u.thr_ipending = 1 else u.thr_ipending = 0 end
    end
    if changed ~= 0 then update_irq(dev, u) end
  elseif offset == 2 then
    if (val ~ u.fcr) & FCR_FE ~= 0 then val = val | FCR_XFR | FCR_RFR end
    if val & FCR_RFR ~= 0 then
      u.lsr = u.lsr & ~(LSR_DR | LSR_BI)
      u.timeout_ipending = 0
      u.recv = {}
    end
    if val & FCR_XFR ~= 0 then
      u.lsr = u.lsr | LSR_THRE
      u.thr_ipending = 1
    end
    val = val & 0xc9
    u.fcr = val
    if val & FCR_FE ~= 0 then
      u.iir = u.iir | IIR_FE
      local itl = val & 0xc0
      u.recv_itl = (itl == 0x00 and 1) or (itl == 0x40 and 4) or (itl == 0x80 and 8) or 14
    else
      u.iir = u.iir & ~IIR_FE
    end
    update_irq(dev, u)
  elseif offset == 3 then
    u.lcr = val
  elseif offset == 4 then
    u.mcr = val & 0x1f
  elseif offset == 7 then
    u.scr = val
  end
end

return { name = "ns16550", models = { ns16550 = ns16550 } }
