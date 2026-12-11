-- esp_bus.lua: the ESP32-C3's and ESP32-S3's I2C controller and general-
-- purpose SPI master (GP-SPI2) as bus masters for busdev.lua's devices
-- (PLAN.md M29, CV-2). Espressif's QEMU fork models neither on these chips
-- (it has the ESP32's I2C only), so they are written from the TRM and the
-- way ESP-IDF v5.5's drivers (esp_driver_i2c's i2c_master, esp_driver_spi's
-- spi_master in CPU mode) drive them; the two chips' register maps are the
-- same. args.devices: busdev specs, as stm32.lua's controllers take them;
-- args.log: a hwtrace line per transaction (docs/hw-trace.md). irq line 0.
--
--   i2c  the command list (COMD0-7: RSTART, WRITE, READ, STOP, END), run at
--        once on CTR.TRANS_START: WRITE takes its bytes from the TX FIFO
--        (DATA writes; the first after a start is the address byte), READ
--        puts the device's bytes in the RX FIFO (DATA reads), each command's
--        done bit; TRANS_COMPLETE on STOP, END_DETECT on END (the list goes
--        on from COMD0 at the next TRANS_START, the bus held), NACK -- an
--        address or data byte the device did not acknowledge while ACK_EN --
--        ending the list with the bus released; INT_RAW/ENA/CLR/STATUS and
--        the line; SR's FIFO counts and BUS_BUSY; FIFO resets; the bus-clear
--        pulses done at once (SCL_SP_CONF's enable reads back clear).
--        Slave mode (CTR.MS_MODE clear; PLAN.md M30 CV-3) against a master
--        on the bus, args.peer = { addr = 0x28, steps = { {write = bytes
--        or "text"}, {read = n}, ... }, delay = clock ticks (2000) }: a
--        patient master with no clock of its own. A write step happens
--        `delay` after the slave arms its receive (TRANS_COMPLETE enabled):
--        the address byte against SLAVE_ADDR (no ACK, nothing received, if
--        it differs), the bytes into the RX FIFO, TRANS_COMPLETE at its
--        stop; a read step `delay` after the TX FIFO holds n bytes, taking
--        them out, TRANS_COMPLETE again. RXFIFO_WM (count >= RXFIFO_WM_
--        THRHD) and TXFIFO_WM (count < TXFIFO_WM_THRHD) are levels, set
--        again after a clear while they hold -- only in slave mode with a
--        peer, so a master-only machine's interrupt bits are what they were.
--        Each step is a hwtrace line (op "w" or "r", the master's view).
--        Leaves out: the non-FIFO RAM view (TXFIFO/RXFIFO_START read and
--        written as storage), clock stretching and its interrupt, timing,
--        timeouts, arbitration, 10-bit addresses, general calls.
--   spi  a user transaction on CMD.USR, done at once: the command
--        (USER2's value, low byte first), address (ADDR's top bits), dummy
--        and data phases, full duplex (USER.DOUTDIN: MS_DLEN's bytes out of
--        W0-W15 and back into them) or half (MOSI from W0, then MISO into
--        W0); the device on chip select n (args.devices[].cs = 0..5)
--        selected while MISC's CSn_DIS is clear, for the transaction (or on
--        while CS_KEEP_ACTIVE); DMA_INT_RAW.TRANS_DONE and its interrupt;
--        CMD.UPDATE reads back clear. DMA (PLAN.md M30 CV-3): with
--        DMA_CONF's DMA_TX_ENA the MOSI bytes come from GDMA's OUT channel
--        for the SPI2 peripheral (args.dma_periph, 0 on both chips), with
--        DMA_RX_ENA the MISO bytes go to its IN channel, MS_DLEN then not
--        capped at W0-W15's 64 bytes -- through HOOKS.dma, which only
--        plugins/esp32c3.lua's `spi2` sets (this model, required into that
--        script's state, where the GDMA is): loaded on its own, a DMA
--        transaction sends 0xff and drops what it reads. Leaves out:
--        dual/quad/octal lines (sent as single), LSB-first, slave mode,
--        segmented transfers, timing.

local busdev = require("busdev")
local M = {}
-- Set by a script that requires this one (plugins/esp32c3.lua): `dma.read(
-- periph, n)` gives n bytes from GDMA's OUT channel or nil, `dma.write(periph,
-- data)` puts them in its IN channel.
local HOOKS = {}

local function u32(v) return v & 0xffffffff end

---------------------------------------------------------------------------
-- i2c

local i2c = {}
local I_CTR, I_SR, I_FIFO_CONF, I_DATA = 0x04, 0x08, 0x18, 0x1c
local I_RAW, I_CLR, I_ENA, I_STATUS = 0x20, 0x24, 0x28, 0x2c
local I_COMD0, I_SP_CONF, I_DATE = 0x58, 0x80, 0xf8
local I_SLAVE_ADDR = 0x10
local INT_END_DETECT, INT_TRANS_COMPLETE, INT_NACK = 1 << 3, 1 << 7, 1 << 10
local INT_RXFIFO_WM, INT_TXFIFO_WM, INT_RXFIFO_OVF = 1 << 0, 1 << 1, 1 << 2
local OP_RSTART, OP_WRITE, OP_STOP, OP_READ, OP_END = 6, 1, 2, 3, 4

function i2c.create(dev, args)
  local s = { devices = {}, log = args.log and true or false, transactions = 0, nacks = 0,
              date = busdev.num(args.date) or 0x20070201 }
  s.devices = busdev.devices(args.devices, dev, { ticks = true })
  if args.peer then
    local p = { addr = busdev.num(args.peer.addr) or 0, delay = busdev.num(args.peer.delay) or 2000, steps = {} }
    for i, st in ipairs(args.peer.steps or {}) do
      if st.write ~= nil then
        local b = {}
        if type(st.write) == "string" then
          for k = 1, #st.write do b[k] = st.write:byte(k) end
        else
          for k, v in ipairs(st.write) do b[k] = busdev.num(v) & 0xff end
        end
        p.steps[i] = { write = b }
      else
        p.steps[i] = { read = busdev.num(st.read) or 0 }
      end
    end
    s.peer = p
  end
  i2c.reset(s, dev)
  busdev.start(s.devices, dev)
  return s
end

function i2c.reset(self, dev, kind)
  if kind then busdev.start(self.devices, dev) end -- a machine reset cleared the timers
  self.r = {}
  self.cmd = {}
  for i = 0, 7 do self.cmd[i] = 0 end
  self.tx, self.rx = {}, {}
  self.raw, self.ena = 0, 0
  self.cur, self.addressing, self.busy = nil, false, false
  self.txn = nil
  self.step, self.step_due = 1, false
  dev:irq(0, false)
end

-- Slave mode with a peer: the FIFO watermarks, levels.
local function i_slave(self) return self.peer ~= nil and ((self.r[I_CTR] or 0) >> 4) & 1 == 0 end
local function i_levels(self)
  if not i_slave(self) then return end
  local conf = self.r[I_FIFO_CONF] or 0
  local rx_thr, tx_thr = conf & 0x1f, (conf >> 5) & 0x1f
  if #self.rx > 0 and #self.rx >= rx_thr then self.raw = self.raw | INT_RXFIFO_WM end
  if #self.tx < tx_thr then self.raw = self.raw | INT_TXFIFO_WM end
end

local function i_irq(self, dev)
  i_levels(self)
  dev:irq(0, (self.raw & self.ena) ~= 0)
end

-- The peer's next step, scheduled when its condition holds.
local function i_peer_poll(self, dev)
  local p = self.peer
  if not p or self.step_due or not i_slave(self) then return end
  local st = p.steps[self.step]
  if not st then return end
  local ready
  if st.write then ready = self.ena & INT_TRANS_COMPLETE ~= 0
  else ready = #self.tx >= st.read end
  if ready then
    self.step_due = true
    dev:schedule(0, dev:icount() + p.delay)
  end
end

function i2c.tick(self, dev, key, now)
  -- Key 0 is the peer's; 8 up a device's interrupt pin (busdev's "int").
  if key >= 8 then return busdev.tick(self.devices, dev, key, now) end
  local p = self.peer
  self.step_due = false
  local st = p and p.steps[self.step]
  if not st then return end
  self.step = self.step + 1
  local mine = ((self.r[I_SLAVE_ADDR] or 0) & 0x7f) == p.addr
  if st.write then
    if mine then
      for _, b in ipairs(st.write) do
        if #self.rx < 32 then self.rx[#self.rx + 1] = b else self.raw = self.raw | INT_RXFIFO_OVF end
      end
      self.raw = self.raw | INT_TRANS_COMPLETE
    end
    if self.log then
      local line = busdev.trace_line("i2c", "w", p.addr, mine and st.write or {}, dev:icount())
      dev:log(mine and line or line:sub(1, -2) .. ', "nack": true}')
    end
  else
    local got = {}
    if mine then
      for k = 1, st.read do got[k] = table.remove(self.tx, 1) or 0xff end
      self.raw = self.raw | INT_TRANS_COMPLETE
    end
    if self.log then
      local line = busdev.trace_line("i2c", "r", p.addr, got, dev:icount())
      dev:log(mine and line or line:sub(1, -2) .. ', "nack": true}')
    end
  end
  i_irq(self, dev)
  i_peer_poll(self, dev)
end

local function txn_flush(self, dev)
  local t = self.txn
  if not t then return end
  self.txn = nil
  if self.log then dev:log(busdev.trace_line("i2c", t.op, t.addr, t.data, dev:icount())) end
end

local function i_stop(self, dev)
  if self.cur then busdev.i2c_stop(self.devices[self.cur], dev) end
  self.cur = nil
  self.busy = false
  txn_flush(self, dev)
end

-- The address byte after a (repeated) start: true if a device answered.
local function i_address(self, dev, b)
  txn_flush(self, dev)
  local a, read = b >> 1, (b & 1) == 1
  self.transactions = self.transactions + 1
  self.txn = { addr = a, op = read and "r" or "w", data = {} }
  if self.cur then busdev.i2c_stop(self.devices[self.cur], dev) end
  self.cur = nil
  for i, d in ipairs(self.devices) do
    if busdev.i2c_match(d, a) then
      if busdev.i2c_start(d, dev, read, a) then self.cur = i; return true end
      break
    end
  end
  self.nacks = self.nacks + 1
  return false
end

-- Run the command list from COMD0 (i2c_master's trans_start).
local function i_run(self, dev)
  for i = 0, 7 do
    local c = self.cmd[i]
    local op, n = (c >> 11) & 7, c & 0xff
    local ack_en, ack_exp = (c >> 8) & 1, (c >> 9) & 1
    if op == OP_RSTART then
      self.addressing = true
      self.busy = true
    elseif op == OP_WRITE then
      for _ = 1, n do
        local b = table.remove(self.tx, 1) or 0
        local ack
        if self.addressing then
          self.addressing = false
          ack = i_address(self, dev, b)
        else
          if self.txn then self.txn.data[#self.txn.data + 1] = b end
          ack = self.cur ~= nil and busdev.i2c_write(self.devices[self.cur], dev, b)
        end
        -- The ACK bit seen is 0 for an acknowledge.
        if ack_en == 1 and (ack and 0 or 1) ~= ack_exp then
          self.cmd[i] = c | (1 << 31)
          if self.txn then self.txn.nack = true end
          i_stop(self, dev)
          self.raw = self.raw | INT_NACK
          return
        end
      end
    elseif op == OP_READ then
      for _ = 1, n do
        local v = self.cur and busdev.i2c_read(self.devices[self.cur], dev) or 0xff
        if self.txn then self.txn.data[#self.txn.data + 1] = v end
        if #self.rx < 32 then self.rx[#self.rx + 1] = v end
      end
    elseif op == OP_STOP then
      self.cmd[i] = c | (1 << 31)
      i_stop(self, dev)
      self.raw = self.raw | INT_TRANS_COMPLETE
      return
    elseif op == OP_END then
      self.cmd[i] = c | (1 << 31)
      self.raw = self.raw | INT_END_DETECT
      return
    else
      return
    end
    self.cmd[i] = c | (1 << 31)
  end
end

local i2c_write

function i2c.read(self, dev, offset, size)
  if offset == I_SR then
    return (self.busy and (1 << 4) or 0) | ((#self.rx & 0x3f) << 8) | ((#self.tx & 0x3f) << 18)
  elseif offset == I_DATA then
    local v = table.remove(self.rx, 1) or 0
    if self.peer then i_irq(self, dev) end
    return v
  elseif offset == I_RAW then return self.raw
  elseif offset == I_ENA then return self.ena
  elseif offset == I_STATUS then return self.raw & self.ena
  elseif offset >= I_COMD0 and offset < I_COMD0 + 32 then return self.cmd[(offset - I_COMD0) // 4]
  elseif offset == I_SP_CONF then return (self.r[offset] or 0) & ~1
  elseif offset == I_DATE then return self.date
  elseif offset == I_CTR then return (self.r[offset] or 0) & ~((1 << 5) | (1 << 11))
  end
  return self.r[offset & ~3] or 0
end

function i2c.write(self, dev, offset, size, value)
  i2c_write(self, dev, offset, size, value)
  if self.peer then
    i_irq(self, dev)
    i_peer_poll(self, dev)
  end
end

i2c_write = function(self, dev, offset, size, value)
  value = u32(value)
  if offset == I_DATA then
    if #self.tx < 32 then self.tx[#self.tx + 1] = value & 0xff end
  elseif offset == I_CLR then
    self.raw = self.raw & ~value
    i_irq(self, dev)
  elseif offset == I_RAW then
    self.raw = self.raw & ~value
    i_irq(self, dev)
  elseif offset == I_ENA then
    self.ena = value
    i_irq(self, dev)
  elseif offset >= I_COMD0 and offset < I_COMD0 + 32 then
    self.cmd[(offset - I_COMD0) // 4] = value
  elseif offset == I_FIFO_CONF then
    if value & (1 << 13) ~= 0 then self.tx = {} end
    if value & (1 << 12) ~= 0 then self.rx = {} end
    self.r[offset] = value
  elseif offset == I_CTR then
    self.r[offset] = value & ~((1 << 5) | (1 << 11))
    if value & (1 << 10) ~= 0 then                    -- FSM_RST
      self.addressing = false
      i_stop(self, dev)
    end
    if value & (1 << 5) ~= 0 then                     -- TRANS_START
      i_run(self, dev)
      i_irq(self, dev)
    end
  else
    self.r[offset & ~3] = value
  end
end

M.i2c = i2c

---------------------------------------------------------------------------
-- spi

local spi = {}
local S_CMD, S_ADDR, S_USER, S_USER1, S_USER2, S_DLEN, S_MISC = 0x00, 0x04, 0x10, 0x14, 0x18, 0x1c, 0x20
local S_INT_ENA, S_INT_CLR, S_INT_RAW, S_INT_ST, S_W0, S_DATE = 0x34, 0x38, 0x3c, 0x40, 0x98, 0xf0
local S_DMA_CONF = 0x30
local DMA_RX_ENA, DMA_TX_ENA = 1 << 27, 1 << 28
local TRANS_DONE = 1 << 12

function spi.create(dev, args)
  local s = { devices = {}, log = args.log and true or false, transactions = 0,
              date = busdev.num(args.date) or 0x2007220, dma_periph = busdev.num(args.dma_periph) or 0 }
  s.devices = busdev.devices(args.devices, dev, { ticks = true })
  for i, spec in ipairs(args.devices or {}) do s.devices[i].csn = busdev.num(spec.cs) or 0 end
  spi.reset(s, dev)
  busdev.start(s.devices, dev)
  return s
end

-- A device's interrupt pin (busdev's "int"): the controller has no timers
-- of its own.
function spi.tick(self, dev, key, now) busdev.tick(self.devices, dev, key, now) end

function spi.reset(self, dev, kind)
  if kind then busdev.start(self.devices, dev) end -- a machine reset cleared the timers
  self.r = {}
  self.w = {}
  for i = 0, 15 do self.w[i] = 0 end
  self.raw, self.ena = 0, 0
  self.r[S_MISC] = 0x3e                              -- CS1-5 disabled
  for _, d in ipairs(self.devices) do if d.selected then busdev.spi_select(d, dev, false) end end
  self.txn = nil
  dev:irq(0, false)
end

local function s_irq(self, dev) dev:irq(0, (self.raw & self.ena) ~= 0) end

local function s_flush(self, dev)
  local t = self.txn
  if not t then return end
  self.txn = nil
  if not self.log then return end
  local m, s = {}, {}
  for i, v in ipairs(t.mosi) do m[i] = tostring(v) end
  for i, v in ipairs(t.miso) do s[i] = tostring(v) end
  dev:log(string.format('hwtrace {"bus": "spi", "mosi": [%s], "miso": [%s], "t": %d}',
    table.concat(m, ", "), table.concat(s, ", "), dev:icount()))
end

local function s_select(self, dev, on)
  local misc = self.r[S_MISC] or 0
  for _, d in ipairs(self.devices) do
    local want = on and ((misc >> d.csn) & 1) == 0
    if want ~= (d.selected or false) then
      if not want then s_flush(self, dev) end
      busdev.spi_select(d, dev, want)
    end
  end
end

local function s_xfer(self, dev, b)
  local r = 0xff
  for _, d in ipairs(self.devices) do
    if d.selected then r = r & busdev.spi_xfer(d, dev, b, nil) end
  end
  if self.log then
    local t = self.txn
    if not t then t = { mosi = {}, miso = {} }; self.txn = t end
    t.mosi[#t.mosi + 1] = b
    t.miso[#t.miso + 1] = r
  end
  return r
end

local function w_byte(self, i) return (self.w[i // 4] >> ((i % 4) * 8)) & 0xff end
local function w_set(self, i, v)
  local k, sh = i // 4, (i % 4) * 8
  self.w[k] = (self.w[k] & ~(0xff << sh)) | ((v & 0xff) << sh)
end

local function s_run(self, dev)
  local user, user1, user2 = self.r[S_USER] or 0, self.r[S_USER1] or 0, self.r[S_USER2] or 0
  s_select(self, dev, true)
  if (user >> 31) & 1 == 1 then                      -- command: USER2's value, low byte first
    local n = ((user2 >> 28) + 1 + 7) // 8
    for k = 0, n - 1 do s_xfer(self, dev, ((user2 & 0xffff) >> (8 * k)) & 0xff) end
  end
  if (user >> 30) & 1 == 1 then                      -- address: from ADDR's top byte down
    local n = (((user1 >> 27) & 0x1f) + 1 + 7) // 8
    local a = self.r[S_ADDR] or 0
    for k = 0, n - 1 do s_xfer(self, dev, (a >> (24 - 8 * k)) & 0xff) end
  end
  if (user >> 29) & 1 == 1 then                      -- dummy cycles, a byte per 8
    for _ = 1, ((user1 & 0xff) + 1) // 8 do s_xfer(self, dev, 0xff) end
  end
  local n = (((self.r[S_DLEN] or 0) & 0x3ffff) + 1 + 7) // 8
  local dconf = self.r[S_DMA_CONF] or 0
  local mosi, miso = (user >> 27) & 1 == 1, (user >> 28) & 1 == 1
  local dtx, drx = mosi and dconf & DMA_TX_ENA ~= 0, miso and dconf & DMA_RX_ENA ~= 0
  if not (dtx or drx) and n > 64 then n = 64 end
  -- The MOSI bytes: W0-W15's, or GDMA's.
  local out
  if dtx then
    out = HOOKS.dma and HOOKS.dma.read(self.dma_periph, n)
    if not out then out = string.rep("\xff", n) end
  end
  local function tx(i) if dtx then return out:byte(i + 1) end return w_byte(self, i) end
  local got = drx and {} or nil
  local function rx(i, r) if drx then got[i + 1] = string.char(r) else w_set(self, i, r) end end
  if user & 1 == 1 then                              -- full duplex
    if mosi or miso then
      for i = 0, n - 1 do
        local r = s_xfer(self, dev, mosi and tx(i) or 0xff)
        if miso then rx(i, r) end
      end
    end
  else
    if mosi then for i = 0, n - 1 do s_xfer(self, dev, tx(i)) end end
    if miso then for i = 0, n - 1 do rx(i, s_xfer(self, dev, 0xff)) end end
  end
  if drx and HOOKS.dma then HOOKS.dma.write(self.dma_periph, table.concat(got)) end
  self.transactions = self.transactions + 1
  if ((self.r[S_MISC] or 0) >> 30) & 1 == 0 then s_select(self, dev, false) end
  self.raw = self.raw | TRANS_DONE
  s_irq(self, dev)
end

function spi.read(self, dev, offset, size)
  if offset == S_CMD then return (self.r[S_CMD] or 0) & ~((1 << 23) | (1 << 24)) end
  if offset == S_INT_RAW then return self.raw end
  if offset == S_INT_ENA then return self.ena end
  if offset == S_INT_ST then return self.raw & self.ena end
  if offset >= S_W0 and offset < S_W0 + 64 then return self.w[(offset - S_W0) // 4] end
  if offset == S_DATE then return self.date end
  return self.r[offset & ~3] or 0
end

function spi.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == S_CMD then
    self.r[S_CMD] = value & ~((1 << 23) | (1 << 24))
    if value & (1 << 24) ~= 0 then s_run(self, dev) end
  elseif offset == S_INT_CLR then
    self.raw = self.raw & ~value
    s_irq(self, dev)
  elseif offset == S_INT_ENA then
    self.ena = value
    s_irq(self, dev)
  elseif offset >= S_W0 and offset < S_W0 + 64 then
    self.w[(offset - S_W0) // 4] = value
  else
    self.r[offset & ~3] = value
    if offset == S_MISC and (value >> 30) & 1 == 0 then
      -- CS_KEEP_ACTIVE cleared: a held chip select goes up.
      for _, d in ipairs(self.devices) do
        if d.selected then s_flush(self, dev); busdev.spi_select(d, dev, false) end
      end
    end
  end
end

M.spi = spi

return { name = "lib-esp-bus", models = M, hooks = HOOKS }
