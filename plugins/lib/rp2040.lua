-- rp2040.lua: the model library's Raspberry Pi RP2040 blocks (PLAN.md M31
-- RE-3; plugins/lib/manifest.json says which part each matches), what the
-- pico-sdk's runtime and an RTOS on it touch (RP2040 datasheet).
--
-- Every APB/AHB peripheral but the SIO is one 4 KiB register block seen
-- four times (2.1.2): +0x0000 normal, +0x1000 XOR, +0x2000 SET, +0x3000
-- CLEAR on write, the SDK's hw_set_bits/hw_clear_bits/hw_xor_bits. Map
-- each 0x4000 long. Models:
--   regs     storage; args.init (offset -> value) the reset values,
--            args.hold (offset -> bits) bits that always read as set
--   resets   RESET (reset 0x01ffffff), WDSEL, RESET_DONE: a block is done
--            when it is not held in reset
--   clocks   the ten clock slices (CTRL, DIV, SELECTED): SELECTED one-hot
--            of CTRL.SRC for clk_ref and clk_sys, the glitchless muxes the
--            SDK waits on (`while (selected != 1)`), 1 for the rest; the
--            frequency counter FC0 done at once
--   xosc     STATUS.STABLE and ENABLED once CTRL.ENABLE is 0xfab
--   pll      CS.LOCK at once; PWR and PRIM at their reset values
--   timer    the microsecond counter (args.insns_per_us, default 125: a
--            125 MHz clk_sys), TIMELR/TIMEHR latching, TIMERAWL/H, four
--            alarms with ARMED, INTR/INTE/INTF/INTS; irq line n is alarm n
--   uart     a PL011: DR to the console, RX from the console, FR, the
--            interrupt status/mask/clear and the PrimeCell IDs
--   sio      (no aliases: map it 0x1000 long) CPUID (dev:core(): 0, or 1
--            on a machine with "cpus": 2), the inter-core FIFOs (eight
--            deep each way, FIFO_ST's VLD/RDY/WOF/ROE, SIO_IRQ_PROC0/1 on
--            lines 0 and 1), the 32 spinlocks (a read claims), each core's
--            integer divider (signed and unsigned, quotient and remainder
--            ready at once, CSR DIRTY until the quotient is read), the rest
--            storage. Core 1's launch is the boot ROM's own protocol over
--            the FIFOs (SEV/WFE are the cores')
-- The mask ROM is memory, not a model: a "rom" region at 0 with
-- "file": the B2 boot ROM (docs/machine-file.md).
local function w32(v) return v & 0xffffffff end
local function num(v) return math.tointeger(tonumber(v)) end

-- The atomic aliases around a model whose own read(self, dev, off) and
-- write(self, dev, off, value) see the block's offsets; peek(self, dev,
-- off) is what an alias read-modify-write starts from (storage by default).
local function aliased(m)
  local t = { aligned32 = true, create = m.create, reset = m.reset, tick = m.tick }
  t.read = function(self, dev, off, size) return m.read(self, dev, off & 0xfff) end
  t.write = function(self, dev, off, size, v)
    local kind, o = (off >> 12) & 3, off & 0xfff
    if kind ~= 0 then
      local cur = m.peek and m.peek(self, dev, o) or (self.r[o] or 0)
      if kind == 1 then v = cur ~ v elseif kind == 2 then v = cur | v else v = cur & ~v end
    end
    return m.write(self, dev, o, w32(v))
  end
  return t
end

local function base(init)
  return function(dev, args)
    local self = { r = {}, hold = {} }
    for k, v in pairs(args.init or {}) do self.r[num(k)] = num(v) end
    for k, v in pairs(args.hold or {}) do self.hold[num(k)] = num(v) end
    if init then init(self, dev, args) end
    return self
  end
end

local regs = { create = base() }
function regs.read(self, dev, o) return (self.r[o] or 0) | (self.hold[o] or 0) end
function regs.write(self, dev, o, v) self.r[o] = v end

local resets = { create = base(function(self) self.r[0] = 0x01ffffff end) }
function resets.read(self, dev, o)
  if o == 0x8 then return (~(self.r[0] or 0)) & 0x01ffffff end
  return self.r[o] or 0
end
function resets.write(self, dev, o, v) self.r[o] = v end

local clocks = { create = base(function(self) for i = 0, 9 do self.r[12 * i + 4] = 0x100 end end) }
function clocks.read(self, dev, o)
  if o < 120 and o % 12 == 8 then
    local i = o // 12
    local ctrl = self.r[12 * i] or 0
    if i == 4 then return 1 << (ctrl & 3) end      -- clk_ref
    if i == 5 then return 1 << (ctrl & 1) end      -- clk_sys
    return 1
  end
  if o == 0x9c then return 0x10 end                -- FC0_STATUS: DONE
  if o == 0xa0 then return (self.r[0x80] or 0) << 5 end   -- FC0_RESULT: the reference it was given, in kHz
  return self.r[o] or 0
end
function clocks.write(self, dev, o, v) self.r[o] = v end

local xosc = { create = base(function(self) self.r[0] = 0xaa0 end) }
function xosc.read(self, dev, o)
  if o == 0x4 then return (((self.r[0] or 0) >> 12) & 0xfff) == 0xfab and 0x80001000 or 0 end
  return self.r[o] or 0
end
function xosc.write(self, dev, o, v) self.r[o] = v end

local pll = { create = base(function(self) self.r[0] = 1; self.r[4] = 0x2d; self.r[0xc] = 0x77000 end) }
function pll.read(self, dev, o)
  if o == 0 then return (self.r[0] or 0) | 0x80000000 end
  return self.r[o] or 0
end
function pll.write(self, dev, o, v) self.r[o] = v end

-- TIMER
local timer = { create = base(function(self, dev, args)
  self.ipu = num(args.insns_per_us) or 125
  if self.ipu < 1 then self.ipu = 1 end
  self.armed, self.intr, self.inte, self.intf, self.hi = 0, 0, 0, 0, 0
  self.alarm = { 0, 0, 0, 0 }
end) }
local function now_us(self, dev) return dev:icount() // self.ipu end
local function timer_check(self, dev)
  local t = now_us(self, dev)
  local lo = t & 0xffffffff
  local soonest
  for i = 0, 3 do
    if (self.armed >> i) & 1 ~= 0 then
      local d = (self.alarm[i + 1] - lo) & 0xffffffff
      if d == 0 or d >= 0x80000000 then
        self.armed = self.armed & ~(1 << i); self.intr = self.intr | (1 << i)
      elseif not soonest or d < soonest then soonest = d end
    end
  end
  if soonest then dev:schedule(0, (t + soonest) * self.ipu) else dev:cancel(0) end
  local s = (self.intr | self.intf) & self.inte
  for i = 0, 3 do dev:irq(i, (s >> i) & 1 ~= 0) end
end
-- INTR 0x34, INTE 0x38, INTF 0x3c, INTS 0x40 (after DBGPAUSE 0x2c and
-- PAUSE 0x30; RE-3's model had them 4 bytes early, PLAN.md M32 RE-6).
function timer.peek(self, dev, o)
  if o == 0x38 then return self.inte elseif o == 0x3c then return self.intf end
  return self.r[o] or 0
end
function timer.read(self, dev, o)
  local t = now_us(self, dev)
  if o == 0x0c then self.hi = (t >> 32) & 0xffffffff; return t & 0xffffffff end   -- TIMELR latches TIMEHR
  if o == 0x08 then return self.hi end
  if o == 0x28 then return t & 0xffffffff end                                      -- TIMERAWL
  if o == 0x24 then return (t >> 32) & 0xffffffff end                              -- TIMERAWH
  if o >= 0x10 and o < 0x20 then return self.alarm[(o - 0x10) // 4 + 1] end
  if o == 0x20 then timer_check(self, dev); return self.armed end
  if o == 0x34 then timer_check(self, dev); return self.intr end
  if o == 0x38 then return self.inte end
  if o == 0x3c then return self.intf end
  if o == 0x40 then timer_check(self, dev); return (self.intr | self.intf) & self.inte end
  return self.r[o] or 0
end
function timer.write(self, dev, o, v)
  if o >= 0x10 and o < 0x20 then
    local i = (o - 0x10) // 4
    self.alarm[i + 1] = v; self.armed = self.armed | (1 << i)
  elseif o == 0x20 then self.armed = self.armed & ~v       -- ARMED: a 1 disarms
  elseif o == 0x34 then self.intr = self.intr & ~v         -- INTR: a 1 clears
  elseif o == 0x38 then self.inte = v & 0xf
  elseif o == 0x3c then self.intf = v & 0xf
  else self.r[o] = v end
  timer_check(self, dev)
end
function timer.tick(self, dev, key, now) timer_check(self, dev) end

-- UART (PL011)
local IDS = { [0xfe0] = 0x11, [0xfe4] = 0x10, [0xfe8] = 0x34, [0xfec] = 0x00,
              [0xff0] = 0x0d, [0xff4] = 0xf0, [0xff8] = 0x05, [0xffc] = 0xb1 }
local uart = { create = base(function(self) self.imsc, self.ris = 0, 0 end) }
local function uart_sync(self, dev)
  if not self.rx and dev:console_pending() then self.rx = dev:console_read() end
  if self.rx then self.ris = self.ris | 0x10 else self.ris = self.ris & ~0x50 end
  self.ris = self.ris | 0x20                       -- TX: the FIFO is never full
  dev:irq(0, (self.ris & self.imsc) ~= 0)
end
function uart.peek(self, dev, o)
  if o == 0x38 then return self.imsc end
  return self.r[o] or 0
end
function uart.read(self, dev, o)
  uart_sync(self, dev)
  if o == 0x00 then
    local b = self.rx or 0
    self.rx = nil; uart_sync(self, dev); return b
  end
  if o == 0x18 then return 0x90 | (self.rx and 0 or 0x10) end   -- FR: TXFE, RXFE unless a byte waits
  if o == 0x38 then return self.imsc end
  if o == 0x3c then return self.ris end
  if o == 0x40 then return self.ris & self.imsc end
  if o == 0x30 and self.r[0x30] == nil then return 0x300 end     -- CR: TXE, RXE at reset
  if IDS[o] then return IDS[o] end
  return self.r[o] or 0
end
function uart.write(self, dev, o, v)
  if o == 0x00 then dev:console_write(string.char(v & 0xff))
  elseif o == 0x38 then self.imsc = v & 0x7ff
  elseif o == 0x44 then self.ris = self.ris & ~v
  else self.r[o] = v end
  uart_sync(self, dev)
end

-- IO_QSPI: storage, whose GPIO_QSPI_SS_CTRL's OUTOVER the SSI sees (the
-- boot ROM forces the flash's chip select around a command).
local PEERS = {}
local io_qspi = { create = base(function(self, dev) PEERS.io_qspi = self end) }
io_qspi.read, io_qspi.write = regs.read, regs.write
local function qspi_cs_forced()
  local q = PEERS.io_qspi
  local over = q and ((q.r[0x0c] or 0) >> 8) & 3 or 0
  if over == 2 then return "low" elseif over == 3 then return "high" end
  return nil
end

-- XIP_SSI: the DW_apb_ssi in front of the QSPI flash, and the flash (a
-- W25Q16JV, the Pico's: 2 MiB) behind it, its bytes the machine's flash
-- region (args.flash, default 0x10000000; args.flash_size, 2 MiB) -- so
-- the boot ROM's flash boot runs: it reads boot2 (256 bytes, with 03h)
-- into SRAM, checks its CRC, and runs it; boot2 sets the QE bit and puts
-- the SSI in XIP mode (EBh, continuous read). XIP fetches themselves are
-- the flash region's (memory, not this model). A transaction is the chip
-- select low: forced by IO_QSPI's OUTOVER, or else the SSI's own, which
-- ends when the transmit FIFO drains -- here, at the next SR read or a
-- disable, the FIFO draining at once. In the standard frame format (and
-- TMOD 0) each frame sent clocks one back; with TMOD 3 (EEPROM read) the
-- NDF+1 frames come back as the transaction ends. Dual/quad frames clock
-- the same flash commands (EBh reads). Commands: 03h/0Bh/EBh read, 05h/35h/
-- 15h status, 01h/31h write status, 06h/04h write enable, 9Fh JEDEC ID,
-- 4Bh unique ID, ABh, FFh (continuous-read reset), 02h page program, 20h/
-- 52h/D8h/C7h erase (the flash region written: hardware_flash works).
local SR_TFNF, SR_TFE, SR_RFNE = 0x2, 0x4, 0x8
local ssi = { aligned32 = true, create = function(dev, args)
  return { r = {}, rx = {}, tx = {}, cs = false, f = {}, sr1 = 0, sr2 = 0, sr3 = 0x60,
           flash = num(args.flash) or 0x10000000, size = num(args.flash_size) or 0x200000,
           uid = num(args.unique_id) or 0xe660583883444a2f, xip_mode = false }
end }
local function flash_end(self, dev)
  local f = self.f
  if f.cmd == 0xeb and f.n >= 4 then self.xip_mode = ((f.mode or 0) & 0xf0) == 0xa0 end
  self.f = {}
end
-- One byte into the flash; the byte it clocks out.
local function flash_byte(self, dev, b)
  local f = self.f
  if not f.cmd then
    if self.xip_mode then
      -- continuous read: the first byte is the address, no command
      self.f = { cmd = 0xeb, n = 1, addr = b }
      return 0
    end
    f.cmd, f.n = b, 0
    local c = b
    if c == 0x06 then self.sr1 = self.sr1 | 2
    elseif c == 0x04 then self.sr1 = self.sr1 & ~2
    elseif c == 0xff then self.xip_mode = false
    elseif c == 0xc7 or c == 0x60 then
      if self.sr1 & 2 ~= 0 then dev:mem_fill(self.flash, 0xff, self.size); self.sr1 = self.sr1 & ~2 end
    end
    return 0
  end
  f.n = f.n + 1
  local c, n = f.cmd, f.n
  if c == 0x05 then return self.sr1 end
  if c == 0x35 then return self.sr2 end
  if c == 0x15 then return self.sr3 end
  if c == 0x01 then
    if self.sr1 & 2 ~= 0 then
      if n == 1 then self.sr1 = b & 0xfc elseif n == 2 then self.sr2 = b end
    end
    return 0
  end
  if c == 0x31 then if self.sr1 & 2 ~= 0 and n == 1 then self.sr2 = b end return 0 end
  if c == 0x9f then return ({ 0xef, 0x40, 0x15 })[n] or 0 end
  if c == 0x4b then
    if n <= 4 then return 0 end
    return (self.uid >> (8 * (12 - n))) & 0xff
  end
  local dummy = (c == 0x0b) and 1 or (c == 0xeb) and 3 or 0
  if c == 0x03 or c == 0x0b or c == 0xeb or c == 0x02 or c == 0x20 or c == 0x52 or c == 0xd8 then
    if n <= 3 then
      f.addr = ((f.addr or 0) << 8) | b
      if n == 3 then
        f.addr = f.addr % self.size
        if self.sr1 & 2 ~= 0 then
          local len = (c == 0x20) and 0x1000 or (c == 0x52) and 0x8000 or (c == 0xd8) and 0x10000 or nil
          if len then
            dev:mem_fill(self.flash + (f.addr & ~(len - 1)), 0xff, len); self.sr1 = self.sr1 & ~2
          end
        end
      end
      return 0
    end
    if c == 0xeb and n == 4 then f.mode = b end
    if n <= 3 + dummy then return 0 end
    if c == 0x02 then
      if self.sr1 & 2 ~= 0 then
        local a = self.flash + ((f.addr & ~0xff) | ((f.addr + n - 4) & 0xff))
        local old = string.byte(dev:mem_read(a, 1) or "\255")
        dev:mem_write(a, string.char(old & b))      -- programming clears bits
      end
      return 0
    end
    local a = (f.addr + n - 4 - dummy) % self.size
    local d = dev:mem_read(self.flash + a, 1)
    return d and string.byte(d) or 0xff
  end
  return 0
end
local function ssi_cs(self, dev, active)
  if self.cs and not active then
    if (self.r[0] or 0) >> 8 & 3 == 3 then
      -- TMOD 3: the frames to receive, as the transaction ends
      for _ = 0, (self.r[0x04] or 0) & 0xffff do
        local nb = ((((self.r[0] or 0) >> 16) & 0x1f) + 8) // 8
        local v = 0
        for _ = 1, nb do v = (v << 8) | flash_byte(self, dev, 0) end
        self.rx[#self.rx + 1] = v
      end
    end
    flash_end(self, dev)
    self.phase = 0
  end
  self.cs = active
end
local function ssi_sync(self, dev, idle)
  local forced = qspi_cs_forced()
  if forced then ssi_cs(self, dev, forced == "low")
  elseif idle then ssi_cs(self, dev, false) end
end
function ssi.read(self, dev, o)
  if o == 0x28 then                                 -- SR: the FIFO has drained
    ssi_sync(self, dev, true)
    return SR_TFNF | SR_TFE | (#self.rx > 0 and SR_RFNE or 0)
  end
  if o == 0x60 then                                 -- DR0
    ssi_sync(self, dev, false)
    if #self.rx == 0 then return 0 end
    return table.remove(self.rx, 1)
  end
  if o == 0x20 then return 0 end                    -- TXFLR
  if o == 0x24 then return #self.rx end             -- RXFLR
  if o == 0x58 then return 0x51535049 end           -- IDR
  if o == 0x5c then return 0x3430312a end           -- SSI_VERSION_ID
  return self.r[o] or 0
end
function ssi.write(self, dev, o, size, v)
  if o == 0x60 then                                 -- DR0: a frame out
    ssi_sync(self, dev, false)
    local ctrl0 = self.r[0] or 0
    if not self.cs then
      if qspi_cs_forced() then                      -- forced high: no flash listens
        if (ctrl0 >> 8) & 3 == 0 then self.rx[#self.rx + 1] = 0 end
        return
      end
      ssi_cs(self, dev, true)
    end
    local ctrl = self.r[0] or 0
    local nb = (((ctrl >> 16) & 0x1f) + 8) // 8
    local tmod = (ctrl >> 8) & 3
    if (ctrl >> 21) & 3 ~= 0 then
      -- dual/quad: the transaction's first frame is the instruction
      -- (SPI_CTRLR0.INST_L), the next the address (ADDR_L, in nibbles,
      -- the mode bits with it)
      local sc = self.r[0xf4] or 0
      self.phase = (self.phase or 0) + 1
      if self.phase == 1 and (sc >> 8) & 3 ~= 0 then nb = 1
      elseif self.phase <= 2 then nb = (((sc >> 2) & 0xf) * 4 + 7) // 8 end
    end
    local got = 0
    for k = nb - 1, 0, -1 do got = (got << 8) | flash_byte(self, dev, (v >> (8 * k)) & 0xff) end
    if tmod == 0 then self.rx[#self.rx + 1] = got end
    return
  end
  if o == 0x08 and v & 1 == 0 then                  -- SSIENR off: FIFOs cleared
    ssi_cs(self, dev, false); self.rx = {}
  end
  self.r[o] = v
end

-- SIO: one per core where the hardware has one per core (CPUID, the
-- divider), dev:core() saying whose access it is; the FIFOs between them.
local FIFO_DEPTH = 8
local sio = { aligned32 = true, create = function(dev, args)
  return { r = {}, locks = 0, div = { {}, {} }, fifo = { {}, {} }, err = { 0, 0 } }
end }
local function sdiv(a, b)
  if a >= 0x80000000 then a = a - 0x100000000 end
  if b >= 0x80000000 then b = b - 0x100000000 end
  if b == 0 then return (a < 0) and 1 or 0xffffffff, w32(a) end
  local q = a // b
  if a % b ~= 0 and (a < 0) ~= (b < 0) then q = q + 1 end       -- toward zero
  return w32(q), w32(a - q * b)
end
-- fifo[c + 1] is what core c writes and the other core reads; err[c + 1]
-- core c's WOF (bit 2) and ROE (bit 3). SIO_IRQ_PROCn (line n: 15 and 16
-- on the NVICs) is high while core n has something to read or an error.
local function fifo_st(self, c)
  local rx, tx = self.fifo[2 - c], self.fifo[c + 1]
  return (#rx > 0 and 1 or 0) | (#tx < FIFO_DEPTH and 2 or 0) | self.err[c + 1]
end
local function fifo_irq(self, dev)
  for c = 0, 1 do dev:irq(c, (fifo_st(self, c) & 0xd) ~= 0) end
end
function sio.read(self, dev, o, size)
  local c = dev:core() & 1
  if o == 0x000 then return c end                               -- CPUID
  if o == 0x008 then return 0x02 end                            -- GPIO_HI_IN: QSPI CSn pulled up (BOOTSEL not pressed)
  if o == 0x050 then return fifo_st(self, c) end                -- FIFO_ST
  if o == 0x058 then                                            -- FIFO_RD
    local rx = self.fifo[2 - c]
    if #rx == 0 then self.err[c + 1] = self.err[c + 1] | 0x8; fifo_irq(self, dev); return 0 end
    local v = table.remove(rx, 1)
    fifo_irq(self, dev)
    return v
  end
  if o == 0x05c then return self.locks end                      -- SPINLOCK_ST
  if o >= 0x100 and o < 0x180 then                              -- SPINLOCKn: a read claims
    local b = 1 << ((o - 0x100) // 4)
    if self.locks & b ~= 0 then return 0 end
    self.locks = self.locks | b
    return b
  end
  local d = self.div[c + 1]
  if o == 0x060 or o == 0x068 then return d.dvd or 0 end
  if o == 0x064 or o == 0x06c then return d.dvs or 0 end
  if o == 0x070 then d.dirty = false; return d.q or 0 end       -- DIV_QUOTIENT
  if o == 0x074 then return d.rem or 0 end                      -- DIV_REMAINDER
  if o == 0x078 then return 1 | (d.dirty and 2 or 0) end        -- DIV_CSR: READY, DIRTY
  return self.r[o] or 0
end
function sio.write(self, dev, o, size, v)
  local c = dev:core() & 1
  if o == 0x050 then self.err[c + 1] = 0; fifo_irq(self, dev); return end  -- FIFO_ST: a write clears WOF, ROE
  if o == 0x054 then                                            -- FIFO_WR
    local tx = self.fifo[c + 1]
    if #tx >= FIFO_DEPTH then self.err[c + 1] = self.err[c + 1] | 0x4
    else tx[#tx + 1] = v end
    fifo_irq(self, dev)
    return
  end
  if o >= 0x100 and o < 0x180 then self.locks = self.locks & ~(1 << ((o - 0x100) // 4)); return end
  local d = self.div[c + 1]
  if o == 0x070 then d.q = v; d.dirty = true; return end        -- a context restore
  if o == 0x074 then d.rem = v; d.dirty = true; return end
  if o == 0x060 or o == 0x068 then d.dvd = v; d.signed = (o == 0x068)
  elseif o == 0x064 or o == 0x06c then d.dvs = v; d.signed = (o == 0x06c)
  else self.r[o] = v; return end
  local a, b = d.dvd or 0, d.dvs or 0
  if d.signed then d.q, d.rem = sdiv(a, b)
  elseif b == 0 then d.q, d.rem = 0xffffffff, a
  else d.q, d.rem = a // b, a % b end
  d.dirty = true
end

-- The bus as the DMA sees it: memory through dev:mem_read/mem_write, and
-- this script's other instances (the UART's DR, the PIOs' FIFOs, the DMA's
-- own registers -- a control block chain) through their own read and
-- write, alias decoding and all. A device of another script is not
-- reachable from here: its accesses read 0 and drop the write.
PEERS.bus = PEERS.bus or {}
local function bus_find(addr)
  for _, e in pairs(PEERS.bus) do
    if addr >= e.dev.base and addr < e.dev.base + e.dev.size then return e end
  end
end
local function bus_read(dev, addr, size)
  local e = bus_find(addr)
  if e then
    local o = addr - e.dev.base
    local v = e.m.read(e.self, e.dev, o & ~3, 4) or 0
    return (v >> (8 * (o & 3))) & ((1 << (8 * size)) - 1)
  end
  local s = dev:mem_read(addr, size)
  if not s then return 0 end
  return string.unpack(size == 4 and "<I4" or size == 2 and "<I2" or "<I1", s)
end
local function bus_write(dev, addr, size, v)
  local e = bus_find(addr)
  if e then
    -- A narrow write to a device register is replicated across the word,
    -- as the RP2040's APB bridge does.
    if size == 1 then v = (v & 0xff) * 0x01010101 elseif size == 2 then v = (v & 0xffff) * 0x00010001 end
    e.m.write(e.self, e.dev, (addr - e.dev.base) & ~3, 4, v)
    return
  end
  dev:mem_write(addr, string.pack(size == 4 and "<I4" or size == 2 and "<I2" or "<I1", v))
end

-- DMA: twelve channels, each READ_ADDR, WRITE_ADDR, TRANS_COUNT (written:
-- the reload value; read: the live count) and CTRL_TRIG, and the three
-- aliases (AL1-AL3) whose last register triggers; INTR/INTE0-1/INTF0-1/
-- INTS0-1 (lines 0 and 1: DMA_IRQ_0/1), MULTI_CHAN_TRIGGER, the sniffer
-- (CRC-32, CRC-32 bit-reversed, CRC-16-CCITT and its reverse, XOR, sum;
-- BSWAP, OUT_REV, OUT_INV), CHAN_ABORT, N_CHANNELS, DBG_TCR. A triggered
-- channel runs its transfers at once (no bus timing), in channel order,
-- a trigger from a transfer (a control block) waiting for the transfer
-- that made it; CHAIN_TO, IRQ_QUIET's null trigger, RING_SIZE/RING_SEL,
-- the data sizes and BSWAP as the datasheet has them (2.5). A DREQ that is
-- not ready (a PIO FIFO full or empty) leaves the channel busy until its
-- peer calls PEERS.dma_kick(); the others (UART TX, the timers, a
-- permanent request) are always ready.
local N_DMA = 12
local dma = { create = base(function(self, dev)
  self.ch = {}
  for i = 1, N_DMA do self.ch[i] = { rd = 0, wr = 0, count = 0, reload = 0, ctrl = 0, busy = false } end
  self.intr, self.inte, self.intf = 0, { 0, 0 }, { 0, 0 }
  self.sniff_ctrl, self.sniff = 0, 0
  PEERS.dma = { self = self, dev = dev }
end) }
local function dma_irq(self, dev)
  for k = 1, 2 do dev:irq(k - 1, ((self.intr | self.intf[k]) & self.inte[k]) ~= 0) end
end
local function rev32(v)
  local r = 0
  for _ = 1, 32 do r = (r << 1) | (v & 1); v = v >> 1 end
  return r
end
local function sniff_byte(self, b)
  local calc = (self.sniff_ctrl >> 5) & 0xf
  local acc = self.sniff
  if calc == 0 or calc == 1 then                      -- CRC-32 (0x04c11db7), data MSB or LSB first
    for k = 0, 7 do
      local bit = calc == 0 and (b >> (7 - k)) & 1 or (b >> k) & 1
      local top = (acc >> 31) & 1
      acc = (acc << 1) & 0xffffffff
      if top ~= bit then acc = acc ~ 0x04c11db7 end
    end
  elseif calc == 2 or calc == 3 then                  -- CRC-16-CCITT (0x1021)
    for k = 0, 7 do
      local bit = calc == 2 and (b >> (7 - k)) & 1 or (b >> k) & 1
      local top = (acc >> 15) & 1
      acc = (acc << 1) & 0xffff
      if top ~= bit then acc = acc ~ 0x1021 end
    end
  end
  self.sniff = acc
end
local function sniff_data(self, v, size)
  local calc = (self.sniff_ctrl >> 5) & 0xf
  if self.sniff_ctrl & 0x200 ~= 0 then                -- BSWAP
    if size == 4 then v = ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >> 8) & 0xff00) | (v >> 24)
    elseif size == 2 then v = ((v & 0xff) << 8) | (v >> 8) end
  end
  if calc == 0xe then self.sniff = self.sniff ~ v
  elseif calc == 0xf then self.sniff = (self.sniff + v) & 0xffffffff
  else for k = 0, size - 1 do sniff_byte(self, (v >> (8 * k)) & 0xff) end end
end
-- Is the DREQ a channel waits on ready? 0x3f permanent, 0x3b-0x3e the
-- pacing timers; the PIOs' TX (0-3, 8-11) while not full, RX (4-7, 12-15)
-- while not empty, through PEERS.pio_dreq.
local function dreq_ready(sel)
  if sel <= 15 and PEERS.pio_dreq then return PEERS.pio_dreq(sel) end
  return true
end
local function dma_trigger(self, i)
  local c = self.ch[i + 1]
  if c.ctrl & 1 == 0 then return end                  -- not EN
  c.count, c.busy = c.reload, true
  self.queue = true
end
local function dma_complete(self, dev, i)
  local c = self.ch[i + 1]
  c.busy = false
  if c.ctrl & (1 << 21) == 0 then self.intr = self.intr | (1 << i) end
  local to = (c.ctrl >> 11) & 0xf
  if to ~= i then dma_trigger(self, to) end
end
local function dma_run(self, dev)
  if self.running then return end                     -- a trigger from a transfer: the loop picks it up
  self.running = true
  local budget = 1 << 20
  local again = true
  while again and budget > 0 do
    again = false
    for i = 0, N_DMA - 1 do
      local c = self.ch[i + 1]
      while c.busy and budget > 0 do
        if c.count == 0 then dma_complete(self, dev, i); again = true; break end
        if not dreq_ready((c.ctrl >> 15) & 0x3f) then break end
        local size = 1 << ((c.ctrl >> 2) & 3)
        local v = bus_read(dev, c.rd, size)
        if c.ctrl & (1 << 22) ~= 0 and size > 1 then     -- BSWAP
          if size == 4 then v = ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >> 8) & 0xff00) | (v >> 24)
          else v = ((v & 0xff) << 8) | (v >> 8) end
        end
        if c.ctrl & (1 << 23) ~= 0 and self.sniff_ctrl & 1 ~= 0 and ((self.sniff_ctrl >> 1) & 0xf) == i then
          sniff_data(self, v, size)
        end
        local ring, sel = (c.ctrl >> 6) & 0xf, (c.ctrl >> 10) & 1
        local function step(a, incr, wraps)
          if not incr then return a end
          if ring ~= 0 and wraps then
            local mask = (1 << ring) - 1
            return (a & ~mask) | ((a + size) & mask)
          end
          return w32(a + size)
        end
        local wr = c.wr
        c.rd = step(c.rd, c.ctrl & 0x10 ~= 0, sel == 0)
        c.wr = step(c.wr, c.ctrl & 0x20 ~= 0, sel == 1)
        c.count = c.count - 1
        budget = budget - 1
        bus_write(dev, wr, size, v)
        if c.count == 0 then dma_complete(self, dev, i); again = true; break end
      end
    end
  end
  self.running = false
  dma_irq(self, dev)
end
PEERS.dma_kick = function()
  local d = PEERS.dma
  if d then dma_run(d.self, d.dev) end
end
-- The channel register at `o` (0x00-0x3f): which (rd, wr, count, ctrl) and
-- whether a write to it triggers.
local CHREG = {
  [0x00] = "rd", [0x04] = "wr", [0x08] = "count", [0x0c] = "ctrl+",
  [0x10] = "ctrl", [0x14] = "rd", [0x18] = "wr", [0x1c] = "count+",
  [0x20] = "ctrl", [0x24] = "count", [0x28] = "rd", [0x2c] = "wr+",
  [0x30] = "ctrl", [0x34] = "wr", [0x38] = "count", [0x3c] = "rd+",
}
function dma.read(self, dev, o)
  if o < 0x300 then
    local c = self.ch[o // 0x40 + 1]
    local r = CHREG[o % 0x40]
    if not c or not r then return 0 end
    r = r:gsub("%+", "")
    if r == "ctrl" then return (c.ctrl & ~(1 << 24)) | (c.busy and (1 << 24) or 0) end
    return c[r]
  end
  if o == 0x400 then return self.intr end
  if o == 0x404 then return self.inte[1] elseif o == 0x408 then return self.intf[1] end
  if o == 0x40c then return (self.intr | self.intf[1]) & self.inte[1] end
  if o == 0x414 then return self.inte[2] elseif o == 0x418 then return self.intf[2] end
  if o == 0x41c then return (self.intr | self.intf[2]) & self.inte[2] end
  if o == 0x434 then return self.sniff_ctrl end
  if o == 0x438 then
    local v = self.sniff
    if self.sniff_ctrl & 0x400 ~= 0 then v = rev32(v) end
    if self.sniff_ctrl & 0x800 ~= 0 then v = (~v) & 0xffffffff end
    return v
  end
  if o == 0x448 then return N_DMA end
  if o >= 0x800 and o < 0x800 + 0x40 * N_DMA and o % 0x40 == 4 then   -- CHn_DBG_TCR
    return self.ch[(o - 0x800) // 0x40 + 1].reload
  end
  return self.r[o] or 0
end
function dma.write(self, dev, o, v)
  if o < 0x300 then
    local i = o // 0x40
    local c = self.ch[i + 1]
    local r = CHREG[o % 0x40]
    if not c or not r then return end
    local trig = r:sub(-1) == "+"
    r = r:gsub("%+", "")
    if r == "count" then c.reload = v elseif r == "ctrl" then c.ctrl = v & ~(1 << 24) else c[r] = v end
    if trig then
      if v == 0 and r ~= "ctrl" then
        -- a null trigger: no start; with IRQ_QUIET, the channel's interrupt
        if c.ctrl & (1 << 21) ~= 0 then self.intr = self.intr | (1 << i) end
      else
        dma_trigger(self, i)
      end
    end
    dma_run(self, dev)
    return
  end
  if o == 0x400 or o == 0x40c or o == 0x41c then self.intr = self.intr & ~v   -- INTR/INTS: a 1 clears
  elseif o == 0x404 then self.inte[1] = v & 0xfff elseif o == 0x408 then self.intf[1] = v & 0xfff
  elseif o == 0x414 then self.inte[2] = v & 0xfff elseif o == 0x418 then self.intf[2] = v & 0xfff
  elseif o == 0x430 then                              -- MULTI_CHAN_TRIGGER
    for i = 0, N_DMA - 1 do if (v >> i) & 1 ~= 0 then dma_trigger(self, i) end end
    dma_run(self, dev)
  elseif o == 0x434 then self.sniff_ctrl = v
  elseif o == 0x438 then self.sniff = v
  elseif o == 0x444 then                              -- CHAN_ABORT: done at once
    for i = 0, N_DMA - 1 do if (v >> i) & 1 ~= 0 then self.ch[i + 1].busy = false end end
  else self.r[o] = v end
  dma_irq(self, dev)
end
-- What a SET/CLR/XOR alias starts from: the stored value (CTRL without
-- BUSY, TRANS_COUNT's reload), not a read's.
function dma.peek(self, dev, o)
  if o < 0x300 then
    local c, r = self.ch[o // 0x40 + 1], CHREG[o % 0x40]
    if not c or not r then return 0 end
    r = r:gsub("%+", "")
    if r == "ctrl" then return c.ctrl elseif r == "count" then return c.reload end
    return c[r]
  end
  if o == 0x400 or o == 0x40c or o == 0x41c then return 0 end   -- W1C: an alias clears only what it names
  return dma.read(self, dev, o)
end

-- Every model registers its instance on the bus (by base), as its create
-- runs: the DMA reaches it there.
local function on_bus(t)
  local create = t.create
  t.create = function(dev, args)
    local self = create(dev, args)
    PEERS.bus[dev.base] = { m = t, self = self, dev = dev }
    return self
  end
  return t
end

return { name = "lib-rp2040", models = {
  regs = on_bus(aliased(regs)), io_qspi = on_bus(aliased(io_qspi)), ssi = on_bus(ssi), resets = on_bus(aliased(resets)),
  clocks = on_bus(aliased(clocks)), xosc = on_bus(aliased(xosc)), pll = on_bus(aliased(pll)), timer = on_bus(aliased(timer)),
  uart = on_bus(aliased(uart)), sio = on_bus(sio), dma = on_bus(aliased(dma)) } }
