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
--        Leaves out: slave mode, the non-FIFO RAM view (TXFIFO/RXFIFO_START
--        read and written as storage), timing, timeouts, arbitration, 10-bit
--        addresses.
--   spi  a user transaction on CMD.USR, done at once: the command
--        (USER2's value, low byte first), address (ADDR's top bits), dummy
--        and data phases, full duplex (USER.DOUTDIN: MS_DLEN's bytes out of
--        W0-W15 and back into them) or half (MOSI from W0, then MISO into
--        W0); the device on chip select n (args.devices[].cs = 0..5)
--        selected while MISC's CSn_DIS is clear, for the transaction (or on
--        while CS_KEEP_ACTIVE); DMA_INT_RAW.TRANS_DONE and its interrupt;
--        CMD.UPDATE reads back clear. Leaves out: DMA (GDMA's SPI2 channel),
--        dual/quad/octal lines (sent as single), LSB-first, slave mode,
--        segmented transfers, timing.

local busdev = require("busdev")
local M = {}

local function u32(v) return v & 0xffffffff end

---------------------------------------------------------------------------
-- i2c

local i2c = {}
local I_CTR, I_SR, I_FIFO_CONF, I_DATA = 0x04, 0x08, 0x18, 0x1c
local I_RAW, I_CLR, I_ENA, I_STATUS = 0x20, 0x24, 0x28, 0x2c
local I_COMD0, I_SP_CONF, I_DATE = 0x58, 0x80, 0xf8
local INT_END_DETECT, INT_TRANS_COMPLETE, INT_NACK = 1 << 3, 1 << 7, 1 << 10
local OP_RSTART, OP_WRITE, OP_STOP, OP_READ, OP_END = 6, 1, 2, 3, 4

function i2c.create(dev, args)
  local s = { devices = {}, log = args.log and true or false, transactions = 0, nacks = 0,
              date = busdev.num(args.date) or 0x20070201 }
  for i, spec in ipairs(args.devices or {}) do s.devices[i] = busdev.new(spec, dev) end
  i2c.reset(s, dev)
  return s
end

function i2c.reset(self, dev, kind)
  self.r = {}
  self.cmd = {}
  for i = 0, 7 do self.cmd[i] = 0 end
  self.tx, self.rx = {}, {}
  self.raw, self.ena = 0, 0
  self.cur, self.addressing, self.busy = nil, false, false
  self.txn = nil
  dev:irq(0, false)
end

local function i_irq(self, dev) dev:irq(0, (self.raw & self.ena) ~= 0) end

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

function i2c.read(self, dev, offset, size)
  if offset == I_SR then
    return (self.busy and (1 << 4) or 0) | ((#self.rx & 0x3f) << 8) | ((#self.tx & 0x3f) << 18)
  elseif offset == I_DATA then
    local v = table.remove(self.rx, 1) or 0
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
local TRANS_DONE = 1 << 12

function spi.create(dev, args)
  local s = { devices = {}, log = args.log and true or false, transactions = 0,
              date = busdev.num(args.date) or 0x2007220 }
  for i, spec in ipairs(args.devices or {}) do
    local d = busdev.new(spec, dev)
    d.csn = busdev.num(spec.cs) or 0
    s.devices[i] = d
  end
  spi.reset(s, dev)
  return s
end

function spi.reset(self, dev, kind)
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
  if n > 64 then n = 64 end
  local mosi, miso = (user >> 27) & 1 == 1, (user >> 28) & 1 == 1
  if user & 1 == 1 then                              -- full duplex
    if mosi or miso then
      for i = 0, n - 1 do
        local r = s_xfer(self, dev, mosi and w_byte(self, i) or 0xff)
        if miso then w_set(self, i, r) end
      end
    end
  else
    if mosi then for i = 0, n - 1 do s_xfer(self, dev, w_byte(self, i)) end end
    if miso then for i = 0, n - 1 do w_set(self, i, s_xfer(self, dev, 0xff)) end end
  end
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

return { name = "lib-esp-bus", models = M }
