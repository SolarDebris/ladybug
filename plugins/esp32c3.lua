-- esp32c3.lua -- the ESP32-C3's peripherals as Espressif's QEMU fork models
-- them (github.com/espressif/qemu, esp-develop-9.2.2-20261109:
-- hw/riscv/esp32c3.c and the devices it creates), for machines/esp32c3.json
-- (PLAN.md M20, ESP32-C3). Each model is the fork's device reduced to what
-- its read and write callbacks do; the interrupt matrix is in the core
-- (src/arch/riscv/esp32c3.zig), and a model's interrupt line 0 is mapped to
-- its matrix source by the machine file's "irq".
--
-- Models:
--   io        the fork's catch-all I/O region (0x60000000-0x600d0fff where
--             no device is): reads 0, but SYSCON's "QEMU" word and the RTC
--             I2C block's 0xffffff, and SYSCON's random number; writes
--             ignored. `offset` is the piece's
--             distance from 0x60000000.
--   uart      hw/char/esp32_uart.c with esp32c3_uart.c's changes: the TX
--             FIFO drains at once to the console (UART0; UART1 has no
--             backend and drops what it is sent), no receive.
--   system    SYSTEM's clock registers and the CPU-to-CPU interrupts.
--   gpio      the boot strap.
--   spi       SPI1, the flash controller and the gd25q32 flash chip on it.
--   extmem    the cache's MMU: flash pages copied into the cache window.
--   sha       SHA-1/224/256 by the CPU.
--   efuse     the eFuse controller and its blocks.
--   systimer  the system timer: two counters, three comparators.
--   timg      a timer group: T0, the (disabled) watchdog, RTC calibration.
--
-- Time is the fork's under -icount: each model's `tick_ns` is the machine's
-- (8 ns an instruction for shift=3).

local M = {}

local function u32(v) return v & 0xffffffff end

---------------------------------------------------------------------------
-- io: esp32c3_io_read/write

local io = {}

function io.create(dev, args)
  return { offset = math.tointeger(args.offset) or 0, rnd = 1 }
end

-- The generator outlives a reset, as the fork's (a static) does.
function io.reset(self, dev, kind) end

function io.read(self, dev, offset, size)
  local a = 0x60000000 + self.offset + offset
  if a >= 0x6000e000 and a < 0x6000e100 then return 0xffffff end -- RTC I2C
  if a == 0x60026000 + 0x3f8 then return 0x51454d55 end           -- "QEMU"
  if a == 0x60026000 + 0x0b0 then
    -- SYSCON_RND_DATA_REG: the fork returns the host's rand(), seeded by
    -- the time of day. tests/firmware/oracle_esp32c3.py gives it this
    -- rand() instead (esp32c3_rand.c), so that the two agree.
    self.rnd = self.rnd * 6364136223846793005 + 1442695040888963407
    return (self.rnd >> 33) & 0x7fffffff
  end
  return 0
end

function io.write(self, dev, offset, size, value) end

M.io = io

---------------------------------------------------------------------------
-- uart: esp32_uart.c + esp32c3_uart.c

local UART_REG_CNT = 0x78 // 4 + 1
local FIFO, INT_RAW, INT_ST, INT_ENA, INT_CLR = 0x0, 0x4, 0x8, 0xc, 0x10
local CLKDIV, AUTOBAUD, STATUS, CONF0, CONF1 = 0x14, 0x18, 0x1c, 0x20, 0x24
local LOWPULSE, HIGHPULSE, RXD_CNT = 0x28, 0x2c, 0x30
local MEM_CONF_ESP32, MEM_RX_STATUS, C3_MEM_CONF, DATE = 0x58, 0x60, 0x60, 0x78

local uart = {}

local function uart_reset(self)
  self.reg = {}
  for i = 0, UART_REG_CNT - 1 do self.reg[i] = 0 end
  self.reg[CLKDIV // 4] = 0x2b6
  self.conf1 = 0
  self.tx_empty_threshold = 0
  self.rx_full_threshold = 0
end

function uart.create(dev, args)
  local self = { console = args.console == true }
  uart_reset(self)
  return self
end

function uart.reset(self, dev, kind) uart_reset(self) end

-- esp32_uart_update_irq: nothing is ever received and the TX FIFO is always
-- empty, so TXFIFO_EMPTY (0 <= threshold) and TX_DONE are raised.
local function uart_irq(self, dev)
  local raw = self.reg[INT_RAW // 4]
  raw = raw & ~((1 << 0) | (1 << 1) | (1 << 14) | (1 << 8) | (1 << 4))
  raw = raw | (1 << 1) | (1 << 14)
  if 0 >= self.rx_full_threshold then raw = raw | 1 end
  self.reg[INT_RAW // 4] = raw
  local st = raw & self.reg[INT_ENA // 4]
  self.reg[INT_ST // 4] = st
  dev:irq(0, st ~= 0)
end

function uart.read(self, dev, offset, size)
  if offset >= UART_REG_CNT * 4 then return 0 end
  if offset == CONF1 then return self.conf1 end
  if offset == FIFO then return 0xee end -- empty
  if offset == STATUS then return 0 end
  if offset == LOWPULSE or offset == HIGHPULSE then return 337 end
  if offset == MEM_CONF_ESP32 then return (1 << 3) | (1 << 7) end
  if offset == MEM_RX_STATUS then return 0 end
  if offset == DATE then return 0x15122500 end
  return self.reg[offset // 4] or 0
end

function uart.write(self, dev, offset, size, value)
  value = u32(value)
  if offset >= UART_REG_CNT * 4 then return end
  if offset == CONF0 then
    -- AUTOBAUD_EN (bit 27) into the ESP32 layout's AUTOBAUD register.
    local ab = (value >> 27) & 1
    self.reg[RXD_CNT // 4] = (ab ~= 0) and 0x3ff or 0
    self.reg[AUTOBAUD // 4] = ab
    uart_irq(self, dev)
    self.reg[CONF0 // 4] = value
  elseif offset == C3_MEM_CONF then
    return -- only the RX timeout threshold, unused here
  elseif offset == CONF1 then
    self.conf1 = value
    self.tx_empty_threshold = (value >> 9) & 0x1ff
    self.rx_full_threshold = value & 0x1ff
  elseif offset == FIFO then
    if self.console then dev:console_write(string.char(value & 0xff)) end
  elseif offset == INT_CLR then
    self.reg[INT_ST // 4] = self.reg[INT_ST // 4] & ~value
    self.reg[INT_CLR // 4] = value
  elseif offset == AUTOBAUD then
    self.reg[RXD_CNT // 4] = (value & 1 ~= 0) and 0x3ff or 0
    self.reg[AUTOBAUD // 4] = value
  elseif offset == INT_RAW or offset == INT_ST or offset == STATUS then
    -- read-only
  else
    self.reg[offset // 4] = value
  end
  uart_irq(self, dev)
end

M.uart = uart

---------------------------------------------------------------------------
-- system: hw/riscv/esp32c3_clk.c, SYSTEM's clock registers and the four
-- CPU-to-CPU interrupts (lines 0-3: sources 50-53, FreeRTOS's yield).

local system = {}

local function system_reset(self)
  -- PRE_DIV_CNT 1, SOC_CLK_SEL PLL, CLK_XTAL_FREQ 40, CLK_DIV_EN.
  self.sysclk = 1 | (1 << 10) | (40 << 12) | (1 << 19)
  self.cpuperconf = 0
  self.bt_lpck_div_int = 0xff
  self.bt_lpck_div_frac = 0x02001001
  self.levels = 0
  self.enc_dec = 0
end

function system.create(dev, args)
  local self = {}
  system_reset(self)
  return self
end

function system.reset(self, dev, kind)
  system_reset(self)
  for i = 0, 3 do dev:irq(i, false) end
end

function system.read(self, dev, offset, size)
  if offset == 0x008 then return self.cpuperconf end
  if offset == 0x058 then return self.sysclk end
  if offset == 0x020 then return self.bt_lpck_div_int end
  if offset == 0x024 then return self.bt_lpck_div_frac end
  if offset >= 0x028 and offset <= 0x034 and offset % 4 == 0 then
    return (self.levels >> ((offset - 0x028) // 4)) & 1
  end
  if offset == 0x044 then return self.enc_dec end
  return 0
end

function system.write(self, dev, offset, size, value)
  value = u32(value)
  if offset >= 0x028 and offset <= 0x034 and offset % 4 == 0 then
    local i = (offset - 0x028) // 4
    if value & 1 ~= 0 then
      self.levels = self.levels | (1 << i)
      dev:irq(i, true)
    else
      self.levels = self.levels & ~(1 << i)
      dev:irq(i, false)
    end
  elseif offset == 0x044 then
    self.enc_dec = value
  elseif offset == 0x020 then
    self.bt_lpck_div_int = value & 0xfff
  elseif offset == 0x024 then
    self.bt_lpck_div_frac = value & 0x1fffffff
  end
end

M.system = system

---------------------------------------------------------------------------
-- gpio: hw/gpio/esp32_gpio.c as esp32c3_gpio.c sets it up -- only the
-- strap register (0x38), the boot mode: `strap` (default 0x08, SPI flash
-- boot; idf.py qemu's download mode is 0x02).

local gpio = {}

function gpio.create(dev, args)
  return { strap = math.tointeger(args.strap) or 0x08 }
end

function gpio.read(self, dev, offset, size)
  if offset == 0x38 then return self.strap end
  return 0
end

function gpio.write(self, dev, offset, size, value) end

M.gpio = gpio

---------------------------------------------------------------------------
-- spi1: hw/ssi/esp32c3_spi.c, the flash controller, with the flash chip on
-- its bus: hw/block/m25p80.c's gd25q32 (GigaDevice, JEDEC c8 40 16, 4 MiB,
-- 4K erase) for a 4 MiB image (`flash_size`), its storage the region at
-- `flash` (the machine's "spiflash", the image). Each transaction is the
-- controller's: chip select low, command, address, mode, dummy and data
-- bytes through the chip's transfer8, chip select high -- with
-- esp32c3_spi_txrx_buffer's quirk kept (whether a received byte is stored
-- depends on the byte sent, not its index).

local spi = {}

local NOP, WRSR, WRDI, RDSR, WREN = 0x00, 0x01, 0x04, 0x05, 0x06
local JEDEC_READ, READ, FAST_READ, DOR, QOR, DIOR, QIOR = 0x9f, 0x03, 0x0b, 0x3b, 0x6b, 0xbb, 0xeb
local PP, ERASE_4K, ERASE_32K, ERASE_SECTOR = 0x02, 0x20, 0x52, 0xd8
local BULK_ERASE_60, BULK_ERASE = 0x60, 0xc7
local RDCR_EQIO, WRSR2, RSTQIO, RESET_ENABLE, RESET_MEMORY = 0x35, 0x31, 0xf5, 0x66, 0x99
local EN_4BYTE, EX_4BYTE = 0xb7, 0xe9
local S_IDLE, S_PP, S_READ, S_COLLECT, S_COLLECT_VAR, S_READING = 0, 1, 2, 3, 4, 5

-- m25p80's reset_memory (GigaDevice: nothing vendor-specific).
local function flash_reset(f)
  f.cmd = NOP
  f.cur_addr = 0
  f.ear = 0
  f.four = false
  f.len = 0
  f.needed = 0
  f.pos = 0
  f.state = S_IDLE
  f.wel = false
  f.reset_enable = false
  f.quad_enable = false
  f.loop = false
end

local function addr_len(f) return f.four and 4 or 3 end

local function flash_read_bytes(self, dev, addr, n)
  local s = dev:mem_read(self.flash_base + addr, n)
  return s or string.rep("\255", n)
end

local function flash_erase(self, dev, f, offset, cmd)
  local len
  if cmd == ERASE_4K then len = 4096
  elseif cmd == ERASE_32K then len = 32768
  elseif cmd == ERASE_SECTOR then len = 65536
  elseif cmd == BULK_ERASE then len = self.flash_size; offset = 0
  else return end
  offset = offset & ~(len - 1)
  if not f.wel then return end
  dev:mem_fill(self.flash_base + offset, 0xff, len)
  f.wel = false
end

local function complete_collecting(self, dev, f)
  local n = addr_len(f)
  local a = (n == 3) and f.ear or 0
  for i = 0, n - 1 do a = (a << 8) | (f.data[i] or 0) end
  f.cur_addr = a & (self.flash_size - 1)
  f.state = S_IDLE
  local c = f.cmd
  if c == PP then
    f.state = S_PP
  elseif c == READ or c == FAST_READ or c == DOR or c == QOR or c == DIOR or c == QIOR then
    f.state = S_READ
  elseif c == ERASE_4K or c == ERASE_32K or c == ERASE_SECTOR then
    flash_erase(self, dev, f, f.cur_addr, c)
  elseif c == WRSR then
    f.srwd = (f.data[0] >> 7) & 1
    f.bp0 = (f.data[0] >> 2) & 1
    f.bp1 = (f.data[0] >> 3) & 1
    f.bp2 = (f.data[0] >> 4) & 1
    if f.len > 1 then f.quad_enable = (f.data[1] & 2) ~= 0 end
    f.wel = false
  elseif c == WRSR2 then
    f.quad_enable = (f.data[0] & 2) ~= 0
  end
end

local function start(f, needed)
  f.needed = needed
  f.pos = 0
  f.len = 0
  f.state = S_COLLECT
end

local function decode_new_cmd(self, dev, f, v)
  f.cmd = v
  if v ~= RESET_MEMORY then f.reset_enable = false end
  if v == ERASE_4K or v == ERASE_32K or v == ERASE_SECTOR or v == PP or v == 0x90 or v == 0xab then
    start(f, addr_len(f))
  elseif v == READ then
    start(f, addr_len(f))
  elseif v == FAST_READ or v == DOR or v == QOR then
    start(f, addr_len(f) + 1)       -- GigaDevice: one dummy byte
  elseif v == DIOR then
    start(f, addr_len(f) + 1)       -- the continuous read mode byte
  elseif v == QIOR then
    start(f, addr_len(f) + 1 + 2)   -- ... and 4 dummy cycles on 4 lines
  elseif v == WRSR then
    if (f.wp_level == 0 and f.srwd == 1) or not f.wel then return end
    f.needed = 2
    f.state = S_COLLECT_VAR
    f.pos = 0
  elseif v == WRSR2 then
    if (f.wp_level == 0 and f.srwd == 1) or not f.wel then return end
    f.needed = 1
    f.state = S_COLLECT
    f.pos = 0
  elseif v == WRDI then
    f.wel = false
  elseif v == WREN then
    f.wel = true
  elseif v == RDSR then
    f.data[0] = ((f.wel and 1 or 0) << 1) | (f.srwd << 7) | (f.bp0 << 2) | (f.bp1 << 3) | (f.bp2 << 4)
    f.pos = 0
    f.len = 1
    f.loop = true
    f.state = S_READING
  elseif v == JEDEC_READ then
    f.data[0], f.data[1], f.data[2] = 0xc8, 0x40, 0x16
    f.data[3], f.data[4], f.data[5] = 0, 0, 0
    f.len = 6
    f.pos = 0
    f.state = S_READING
  elseif v == BULK_ERASE_60 or v == BULK_ERASE then
    if f.wel then flash_erase(self, dev, f, 0, BULK_ERASE) end
  elseif v == NOP then
  elseif v == EN_4BYTE then f.four = true
  elseif v == EX_4BYTE then f.four = false
  elseif v == RESET_ENABLE then f.reset_enable = true
  elseif v == RESET_MEMORY then
    if f.reset_enable then flash_reset(f) end
  elseif v == RDCR_EQIO then
    f.data[0] = (f.quad_enable and 1 or 0) << 1
    f.pos = 0
    f.len = 1
    f.state = S_READING
  elseif v == RSTQIO then
    f.quad_enable = false
  else
    -- Unknown: reads 0 for as long as it is clocked.
    f.pos = 0
    f.len = 1
    f.state = S_READING
    f.loop = true
    f.data[0] = 0
  end
end

local function transfer8(self, dev, f, tx)
  local st = f.state
  if st == S_PP then
    if f.wel then
      local old = flash_read_bytes(self, dev, f.cur_addr, 1):byte()
      dev:mem_write(self.flash_base + f.cur_addr, string.char(old & tx))
    end
    f.cur_addr = (f.cur_addr + 1) & (self.flash_size - 1)
    return 0
  elseif st == S_READ then
    local r = flash_read_bytes(self, dev, f.cur_addr, 1):byte()
    f.cur_addr = (f.cur_addr + 1) & (self.flash_size - 1)
    return r
  elseif st == S_COLLECT or st == S_COLLECT_VAR then
    if f.len >= 16 then
      f.len, f.pos, f.state = 0, 0, S_IDLE
      return 0
    end
    f.data[f.len] = tx
    f.len = f.len + 1
    if f.len == f.needed then complete_collecting(self, dev, f) end
    return 0
  elseif st == S_READING then
    if f.pos >= 16 then
      f.len, f.pos, f.state = 0, 0, S_IDLE
      return 0
    end
    local r = f.data[f.pos] or 0
    f.pos = f.pos + 1
    if f.pos == f.len then
      f.pos = 0
      if not f.loop then f.state = S_IDLE end
    end
    return r
  end
  decode_new_cmd(self, dev, f, tx & 0xff)
  return 0
end

-- Chip select high: the end of a transaction (m25p80_cs).
local function deselect(self, dev, f)
  if f.state == S_COLLECT_VAR then complete_collecting(self, dev, f) end
  f.len, f.pos, f.state, f.loop = 0, 0, S_IDLE, false
end

-- esp32c3_spi_txrx_buffer over `buf` (a 0-based table of bytes).
local function txrx(self, dev, f, buf, tx_bytes, rx_bytes)
  local n = math.max(tx_bytes, rx_bytes)
  if tx_bytes == 0 and f.state == S_READ and n > 0 then
    -- A run of reads: the storage in one piece.
    local first = f.cur_addr
    local s
    if first + n <= self.flash_size then
      s = flash_read_bytes(self, dev, first, n)
    else
      s = flash_read_bytes(self, dev, first, self.flash_size - first) ..
          flash_read_bytes(self, dev, 0, n - (self.flash_size - first))
    end
    for i = 0, n - 1 do buf[i] = s:byte(i + 1) end
    f.cur_addr = (first + n) & (self.flash_size - 1)
    return
  end
  for i = 0, n - 1 do
    local byte = 0
    if 0 < tx_bytes then byte = buf[i] or 0 end
    local r = transfer8(self, dev, f, byte)
    if byte < rx_bytes then buf[i] = r & 0xff end
  end
end

local function bytes_of(v, n)
  local t = {}
  for i = 0, n - 1 do t[i] = (v >> (8 * i)) & 0xff end
  return t
end

-- One transaction; `data` is "regs" (W0-W15) or "rd_st" (RD_STATUS).
local function perform(self, dev, t)
  local f = self.flash
  -- chip select low: no effect on the chip
  txrx(self, dev, f, bytes_of(t.cmd, 4), t.cmd_bytes, 0)
  txrx(self, dev, f, bytes_of(t.addr, 4), t.addr_bytes, 0)
  txrx(self, dev, f, bytes_of(t.mode or 0, 4), t.mode_bytes or 0, 0)
  for _ = 1, t.dummy_bytes or 0 do transfer8(self, dev, f, 0) end
  local buf
  if t.data == "rd_st" then
    buf = bytes_of(self.rd_st, 4)
  else
    buf = {}
    for i = 0, 15 do
      local w = self.w[i]
      buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3] =
        w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff
    end
  end
  txrx(self, dev, f, buf, t.tx_bytes or 0, t.rx_bytes or 0)
  if t.data == "rd_st" then
    self.rd_st = buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)
  else
    for i = 0, 15 do
      self.w[i] = buf[4 * i] | (buf[4 * i + 1] << 8) | (buf[4 * i + 2] << 16) | (buf[4 * i + 3] << 24)
    end
  end
  deselect(self, dev, f)
end

local function bswap32(v)
  return ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >> 8) & 0xff00) | ((v >> 24) & 0xff)
end

local function get_addr(self)
  local len = (((self.user1 >> 26) & 0x3f) + 1) // 8
  return bswap32(self.addr), len
end

local function shift_addr(a, len)
  if len > 0 and len <= 4 then return a >> (32 - len * 8) end
  return a
end

local function begin_transaction(self, dev)
  local t = { data = "regs", cmd = self.user2 & 0xffff, cmd_bytes = ((self.user2 >> 28) + 1) // 8 }
  if self.user & (1 << 28) ~= 0 then t.rx_bytes = ((self.miso_len & 0x3ff) + 1) // 8 end
  if self.user & (1 << 27) ~= 0 then t.tx_bytes = ((self.mosi_len & 0x3ff) + 1) // 8 end
  t.addr, t.addr_bytes = 0, 0
  if self.user & (1 << 30) ~= 0 then
    local a, len = get_addr(self)
    t.addr, t.addr_bytes = shift_addr(a, len), len
    if (self.rd_st >> 27) & 1 ~= 0 then
      t.mode = (self.rd_st >> 16) & 0xff
      t.mode_bytes = (((self.rd_st >> 24) & 7) + 1) // 8
    end
    if self.user & (1 << 29) ~= 0 then
      local field = self.user1 & 0x3f
      if (self.ctrl >> 24) & 1 ~= 0 then t.dummy_bytes = (field + 1) * 4 // 8
      elseif (self.ctrl >> 23) & 1 ~= 0 then t.dummy_bytes = (field + 1) * 2 // 8
      else t.dummy_bytes = (field + 7) // 8 end
    end
  end
  perform(self, dev, t)
end

local function special(self, dev, command)
  local t = { cmd_bytes = 1, addr = 0, addr_bytes = 0 }
  local c = (command >> 19) << 19
  if c == (1 << 31) then
    t.cmd = READ
    local a, len = get_addr(self)
    t.addr, t.addr_bytes = a >> ((32 - len * 8) & 31), len
    t.data = "regs"
    t.rx_bytes = ((self.miso_len & 0x3ff) + 1) // 8
  elseif c == (1 << 30) then t.cmd = WREN
  elseif c == (1 << 29) then t.cmd = WRDI
  elseif c == (1 << 28) then t.cmd = JEDEC_READ; t.data = "regs"; t.rx_bytes = 3
  elseif c == (1 << 27) then t.cmd = RDSR; t.data = "rd_st"; t.rx_bytes = 1
  elseif c == (1 << 26) then t.cmd = WRSR; t.data = "rd_st"; t.tx_bytes = 1
  elseif c == (1 << 25) then
    t.cmd = PP
    t.data = "regs"
    local a, len = get_addr(self)
    t.tx_bytes = (self.addr >> 24) & 0xff
    t.addr, t.addr_bytes = a >> 8, len
  elseif c == (1 << 24) then
    t.cmd = ERASE_4K
    local a, len = get_addr(self)
    t.addr, t.addr_bytes = a >> ((32 - len * 8) & 31), len
  elseif c == (1 << 23) then
    t.cmd = ERASE_SECTOR
    local a, len = get_addr(self)
    t.addr, t.addr_bytes = a >> ((32 - len * 8) & 31), len
  elseif c == (1 << 22) then t.cmd = BULK_ERASE_60
  elseif c == (1 << 21) then t.cmd = 0xb9
  elseif c == (1 << 20) then t.cmd = 0xab; t.data = "regs"; t.rx_bytes = 3
  elseif c == (1 << 19) then t.cmd = 0xa3; t.data = "regs"; t.rx_bytes = 3
  else return end
  t.data = t.data or "regs"
  perform(self, dev, t)
end

local function spi_reset(self)
  self.w = {}
  for i = 0, 15 do self.w[i] = 0 end
  -- Only these fields are set; the rest of each register keeps its value.
  self.ctrl1 = (self.ctrl1 & ~(0x3ff << 2)) | (0x3ff << 2)
  self.clock = (self.clock & ~0xffffff) | (3 << 16) | (1 << 8) | 3
  self.user = self.user | (1 << 31)
  self.user1 = (self.user1 & ~((0x3f << 26) | 0x3f)) | (23 << 26) | 7
  self.user2 = (self.user2 & ~(0xf << 28)) | (7 << 28)
end

function spi.create(dev, args)
  local self = {
    flash_base = math.tointeger(args.flash) or 0x70000000,
    flash_size = math.tointeger(args.flash_size) or (4 << 20),
    addr = 0, ctrl = 0, ctrl1 = 0, ctrl2 = 0, clock = 0, user = 0, user1 = 0, user2 = 0,
    miso_len = 0, mosi_len = 0, rd_st = 0, sus_st = 0,
    flash = { data = {}, srwd = 0, bp0 = 0, bp1 = 0, bp2 = 0, wp_level = 1 },
  }
  spi_reset(self)
  flash_reset(self.flash)
  return self
end

function spi.reset(self, dev, kind)
  spi_reset(self)
  flash_reset(self.flash)
end

local SPI_REGS = { [0x004] = "addr", [0x008] = "ctrl", [0x00c] = "ctrl1", [0x010] = "ctrl2",
  [0x014] = "clock", [0x018] = "user", [0x01c] = "user1", [0x020] = "user2",
  [0x024] = "mosi_len", [0x028] = "miso_len", [0x02c] = "rd_st", [0x0a4] = "sus_st" }

function spi.read(self, dev, offset, size)
  if offset == 0 then return 0 end
  local r = SPI_REGS[offset]
  if r then return self[r] end
  if offset >= 0x58 and offset <= 0x94 and offset % 4 == 0 then return self.w[(offset - 0x58) // 4] end
  return 0
end

function spi.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == 0 then
    if value & (1 << 18) ~= 0 then begin_transaction(self, dev) else special(self, dev, value) end
    return
  end
  local r = SPI_REGS[offset]
  if r then self[r] = value; return end
  if offset >= 0x58 and offset <= 0x94 and offset % 4 == 0 then self.w[(offset - 0x58) // 4] = value end
end

M.spi = spi

---------------------------------------------------------------------------
-- extmem: hw/misc/esp32c3_cache.c, the cache's registers and its MMU (128
-- entries at +0x1000, each a 64 KiB flash page for the next 64 KiB of the
-- 8 MiB window at `window`, the machine's "dcache", which "icache"
-- aliases). As the fork does it, an entry that changes copies its page in
-- -- from the flash (`flash`), or 0xdeadbeef words for an invalid one --
-- and an entry the reset invalidates keeps what was there. The registers
-- the fork answers are its done bits; the rest read 0.

local extmem = {}

local EX_CTRL, EX_SYNC, EX_PRELOAD, EX_AUTOLOAD = 0x000, 0x028, 0x034, 0x040
local EX_STATE, EX_FREEZE, EX_MMU = 0x0b0, 0x0cc, 0x1000

local function extmem_reset(self)
  self.regs = {}
  for i = 0, 63 do self.regs[i] = 0 end
  for i = 0, 127 do self.mmu[i] = (self.mmu[i] or 0) | 0x100 end
  self.regs[EX_AUTOLOAD // 4] = 1 << 3
  self.regs[EX_PRELOAD // 4] = 1 << 1
end

function extmem.create(dev, args)
  local self = {
    flash_base = math.tointeger(args.flash) or 0x70000000,
    window = math.tointeger(args.window) or 0x3c000000,
    icache_enable = 0,
    mmu = {},
  }
  extmem_reset(self)
  return self
end

function extmem.reset(self, dev, kind) extmem_reset(self) end

local function check_and_reset(self, off, ena, done)
  local i = off // 4
  local v = self.regs[i]
  if v & ena ~= 0 then
    v = (v & ~ena) | done
    self.regs[i] = v
  end
  return v
end

function extmem.read(self, dev, offset, size)
  if offset == EX_CTRL then return self.icache_enable end
  if offset == EX_SYNC then return check_and_reset(self, offset, 1, 2) end
  if offset == EX_AUTOLOAD then return check_and_reset(self, offset, 1 << 2, 1 << 3) end
  if offset == EX_PRELOAD then return check_and_reset(self, offset, 1, 2) end
  if offset == EX_FREEZE then return self.regs[offset // 4] end
  if offset == EX_STATE then return 1 end
  if offset >= EX_MMU and offset <= EX_MMU + 0x200 then
    return self.mmu[(offset - EX_MMU) // 4] or 0
  end
  return 0
end

local DEADBEEF = string.rep(string.pack("<I4", 0xdeadbeef), 0x4000)

function extmem.write(self, dev, offset, size, value)
  value = u32(value)
  if offset < 0x100 then
    if offset == EX_CTRL then
      self.icache_enable = value & 1
    elseif offset == EX_FREEZE then
      local i = offset // 4
      if value & 1 ~= 0 then self.regs[i] = self.regs[i] | 4 else self.regs[i] = self.regs[i] & ~4 end
    else
      self.regs[offset // 4] = value
    end
  elseif offset >= EX_MMU then
    local i = (offset - EX_MMU) // 4
    local e = value & 0x1ff
    if self.mmu[i] ~= e then
      local va = self.window + i * 0x10000
      if e & 0x100 ~= 0 then
        dev:mem_write(va, DEADBEEF)
      else
        local s = dev:mem_read(self.flash_base + (e & 0xff) * 0x10000, 0x10000)
        if s then dev:mem_write(va, s) end
      end
      self.mmu[i] = e
    end
  end
end

M.extmem = extmem

---------------------------------------------------------------------------
-- sha: hw/misc/esp_sha.c as esp32c3_sha.c configures it -- SHA-1, SHA-224
-- and SHA-256 by the CPU (START/CONTINUE on the 64-byte message in M_MEM,
-- the state read and written in H_MEM, byte-swapped as the fork keeps it);
-- no DMA, no SHA-512 family (nothing on this machine asks for them).

local sha = {}

local K256 = {
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}
local IV = {
  [0] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 },
  [1] = { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 },
  [2] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 },
}

local function rotr(x, n) return ((x >> n) | (x << (32 - n))) & 0xffffffff end
local function rotl(x, n) return ((x << n) | (x >> (32 - n))) & 0xffffffff end

-- One block: `st` the state words (1-based), `w` the 16 message words big-endian.
local function sha256_compress(st, w)
  for i = 17, 64 do
    local a, b = w[i - 15], w[i - 2]
    local s0 = rotr(a, 7) ~ rotr(a, 18) ~ (a >> 3)
    local s1 = rotr(b, 17) ~ rotr(b, 19) ~ (b >> 10)
    w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
  end
  local a, b, c, d, e, f, g, h = st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8]
  for i = 1, 64 do
    local S1 = rotr(e, 6) ~ rotr(e, 11) ~ rotr(e, 25)
    local ch = (e & f) ~ ((~e) & g)
    local t1 = (h + S1 + ch + K256[i] + w[i]) & 0xffffffff
    local S0 = rotr(a, 2) ~ rotr(a, 13) ~ rotr(a, 22)
    local maj = (a & b) ~ (a & c) ~ (b & c)
    local t2 = (S0 + maj) & 0xffffffff
    h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xffffffff, c, b, a, (t1 + t2) & 0xffffffff
  end
  st[1] = (st[1] + a) & 0xffffffff; st[2] = (st[2] + b) & 0xffffffff
  st[3] = (st[3] + c) & 0xffffffff; st[4] = (st[4] + d) & 0xffffffff
  st[5] = (st[5] + e) & 0xffffffff; st[6] = (st[6] + f) & 0xffffffff
  st[7] = (st[7] + g) & 0xffffffff; st[8] = (st[8] + h) & 0xffffffff
end

local function sha1_compress(st, w)
  for i = 17, 80 do w[i] = rotl(w[i - 3] ~ w[i - 8] ~ w[i - 14] ~ w[i - 16], 1) end
  local a, b, c, d, e = st[1], st[2], st[3], st[4], st[5]
  for i = 1, 80 do
    local f, k
    if i <= 20 then f, k = (b & c) | ((~b) & d), 0x5a827999
    elseif i <= 40 then f, k = b ~ c ~ d, 0x6ed9eba1
    elseif i <= 60 then f, k = (b & c) | (b & d) | (c & d), 0x8f1bbcdc
    else f, k = b ~ c ~ d, 0xca62c1d6 end
    local t = (rotl(a, 5) + (f & 0xffffffff) + e + k + w[i]) & 0xffffffff
    e, d, c, b, a = d, c, rotl(b, 30), a, t
  end
  st[1] = (st[1] + a) & 0xffffffff; st[2] = (st[2] + b) & 0xffffffff
  st[3] = (st[3] + c) & 0xffffffff; st[4] = (st[4] + d) & 0xffffffff
  st[5] = (st[5] + e) & 0xffffffff
end

local function sha_reset(self)
  self.hash = {}
  for i = 0, 15 do self.hash[i] = 0 end
  self.message = {}
  for i = 0, 31 do self.message[i] = 0 end
  self.block = 0
  self.int_ena = 0
end

function sha.create(dev, args)
  local self = { mode = 0, t = 0, t_len = 0 }
  sha_reset(self)
  return self
end

function sha.reset(self, dev, kind)
  sha_reset(self)
  dev:irq(0, false)
end

-- esp_sha_start without DMA: START from the IV, CONTINUE from H_MEM; the
-- state then replaces H_MEM's first 5 (SHA-1) or 8 words.
local function sha_start(self, cont)
  local mode = self.mode
  if mode > 2 then return end -- the SHA-512 family: not modelled
  local n = (mode == 0) and 5 or 8
  local st = {}
  for i = 1, n do st[i] = cont and self.hash[i - 1] or IV[mode][i] end
  local w = {}
  for i = 1, 16 do w[i] = bswap32(self.message[i - 1]) end
  if mode == 0 then sha1_compress(st, w) else sha256_compress(st, w) end
  for i = 1, n do self.hash[i - 1] = st[i] end
end

function sha.read(self, dev, offset, size)
  if offset == 0x000 then return self.mode end
  if offset == 0x018 then return 0 end
  if offset == 0x02c then return 0x20190402 end
  if offset >= 0x040 and offset < 0x080 then return bswap32(self.hash[(offset - 0x40) // 4]) end
  if offset >= 0x080 and offset < 0x100 then return self.message[(offset - 0x80) // 4] end
  if offset == 0x00c then return self.block end
  if offset == 0x028 then return self.int_ena end
  return 0
end

function sha.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == 0x000 then self.mode = value & 7
  elseif offset == 0x004 then self.t = bswap32(value)
  elseif offset == 0x008 then self.t_len = bswap32(value & 0x7f)
  elseif offset == 0x010 then if value & 1 ~= 0 then sha_start(self, false) end
  elseif offset == 0x014 then if value & 1 ~= 0 then sha_start(self, true) end
  elseif offset >= 0x040 and offset < 0x080 then self.hash[(offset - 0x40) // 4] = bswap32(value)
  elseif offset >= 0x080 and offset < 0x100 then self.message[(offset - 0x80) // 4] = value
  elseif offset == 0x00c then self.block = value & 0x3f
  elseif offset == 0x024 then dev:irq(0, false)
  elseif offset == 0x028 then self.int_ena = (value & 1 ~= 0) and 1 or 0
  end
end

M.sha = sha

---------------------------------------------------------------------------
-- Time, as the fork's QEMU keeps it under -icount: `tick` ns an
-- instruction (args.tick_ns); an access sees the instruction making it.

local function ns_now(self, dev) return (dev:icount() + 1) * self.tick end
local function clock_for(self, ns)
  local c = (ns + self.tick - 1) // self.tick
  if c < 0 then c = 0 end
  return c
end

---------------------------------------------------------------------------
-- efuse: hw/nvram/esp_efuse.c with esp32c3_efuse.c. The eFuse "file" is
-- `blocks` (byte offset in the blocks -- RD_WR_DIS onwards, the file's
-- layout -- to a word; ESP-IDF's qemu_efuse.bin for the esp32c3 has only
-- chip revision 0.3: { "0x24": "0x000c0000" }). A read or program command
-- completes 100 us later (QEMU's timer), then CMD reads 0.

local efuse = {}
local EF_BLOCKS = 0x2c            -- RD_WR_DIS: the blocks start here
local EF_NWORDS = (0x17c - 0x2c) // 4
local EF_CLK, EF_CONF, EF_STATUS, EF_CMD = 0x1c8, 0x1cc, 0x1d0, 0x1d4
local EF_INT_RAW, EF_INT_ST, EF_INT_ENA, EF_INT_CLR = 0x1d8, 0x1dc, 0x1e0, 0x1e4
local EF_DAC, EF_RD_TIM, EF_WR_TIM1, EF_WR_TIM2, EF_ERASE = 0x1e8, 0x1ec, 0x1f4, 0x1f8, 0x200

local function ef_reload(self)
  for i = 0, EF_NWORDS - 1 do self.blk[i] = self.file[i] end
  -- RD_DIS (rd_repeat_data0 bits 0-6) hides BLOCK4 and up.
  local rd = self.blk[1] & 0x7f
  local b = 4
  while rd ~= 0 do
    if rd & 1 ~= 0 then
      -- BLOCK0 6 words, BLOCK1 6 words, then 8 a block.
      local off = 6 + 6 + (b - 2) * 8
      for i = off, off + 7 do self.blk[i] = 0 end
    end
    rd = rd >> 1
    b = b + 1
  end
end

local function ef_reset(self)
  self.pgm = {}
  for i = 0, 10 do self.pgm[i] = 0 end
  ef_reload(self)
end

function efuse.create(dev, args)
  local self = {
    tick = math.tointeger(args.tick_ns) or 8,
    file = {}, blk = {},
    cmd = 0, op_cmd = 0, int_raw = 0, int_st = 0, int_ena = 0,
    clk = 0, conf = 0, dac = 0, rd_tim = 0, wr_tim1 = 0, wr_tim2 = 0, status = 0,
  }
  for i = 0, EF_NWORDS - 1 do self.file[i] = 0 end
  for k, v in pairs(args.blocks or {}) do
    local off = math.tointeger(k) or tonumber(k)
    if off then self.file[off // 4] = u32(math.tointeger(v) or 0) end
  end
  ef_reset(self)
  return self
end

function efuse.reset(self, dev, kind)
  dev:cancel(0)
  dev:irq(0, false)
  ef_reset(self)
end

-- A byte-addressed view of the PGM registers (0-0x2b) and the blocks.
local function ef_word(self, i)
  if i < 11 then return self.pgm[i] end
  return self.blk[i - 11] or 0
end

function efuse.read(self, dev, offset, size)
  if offset <= 0x178 then
    local v = ef_word(self, offset // 4)
    if offset % 4 ~= 0 or size < 4 then
      local b = offset % 4
      v = (v >> (8 * b)) | ((b > 0) and (ef_word(self, offset // 4 + 1) << (32 - 8 * b)) or 0)
      if size == 1 then v = v & 0xff elseif size == 2 then v = v & 0xffff end
    end
    return v & 0xffffffff
  end
  if offset == EF_CMD then return self.cmd end
  if offset == EF_INT_ST then return self.int_st end
  if offset == EF_INT_RAW then return self.int_raw end
  if offset == EF_INT_ENA then return self.int_ena end
  if offset == EF_CLK then return self.clk end
  if offset == EF_CONF then return self.conf end
  if offset == EF_DAC then return self.dac end
  if offset == EF_RD_TIM then return self.rd_tim end
  if offset == EF_WR_TIM1 then return self.wr_tim1 end
  if offset == EF_WR_TIM2 then return self.wr_tim2 end
  if offset == EF_STATUS then return self.status end
  return 0
end

-- esp_efuse_write_to_blk, but for BLOCK0's per-bit write protection (all
-- of RD_WR_DIS's bits are 0 in the image ladybug is given).
local function ef_program(self, block)
  local base = (block == 0) and 0 or ((block == 1) and 6 or (12 + (block - 2) * 8))
  if block ~= 0 and (self.file[0] >> (19 + block)) & 1 ~= 0 then return false end
  local n = (block <= 1) and 6 or 8
  for i = 0, n - 1 do
    self.file[base + i] = self.file[base + i] | self.pgm[i]
  end
  return true
end

local function ef_start(self, dev, value)
  self.op_cmd = value
  dev:schedule(0, clock_for(self, ns_now(self, dev) + 100000))
end

function efuse.tick(self, dev, key, now)
  self.cmd = self.op_cmd
  if self.cmd & 1 ~= 0 then
    ef_reload(self)
    self.int_raw = self.int_raw | 1
  else
    self.int_raw = self.int_raw | 2
  end
  self.cmd = 0
  self.int_st = self.int_ena & self.int_raw
  if self.int_st ~= 0 then dev:irq(0, true) end
end

function efuse.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == EF_CMD then
    self.cmd = value
    local op = self.conf & 0xffff
    if op == 0x5aa5 and value & 1 ~= 0 then
      ef_start(self, dev, value)
    elseif op == 0x5a5a and value & 2 ~= 0 then
      if ef_program(self, (value >> 2) & 0xf) then
        ef_start(self, dev, value)
      else
        self.cmd, self.op_cmd = 0, 0
      end
    else
      self.cmd = 0
    end
    return
  elseif offset <= 0x28 then
    local i, b = offset // 4, offset % 4
    if size >= 4 then self.pgm[i] = value
    else
      local m = ((size == 1) and 0xff or 0xffff) << (8 * b)
      self.pgm[i] = (self.pgm[i] & ~m) | ((value << (8 * b)) & m)
    end
    return
  end
  if offset == EF_INT_CLR then self.int_raw = self.int_raw & ((~value) & 3)
  elseif offset == EF_INT_RAW then self.int_raw = 0
  elseif offset == EF_INT_ENA then self.int_ena = value & 3
  elseif offset == EF_ERASE then
    for i = 0, EF_NWORDS - 1 do self.file[i] = 0; self.blk[i] = 0 end
    return
  elseif offset == EF_CLK then self.clk = value; return
  elseif offset == EF_CONF then self.conf = value; return
  elseif offset == EF_DAC then self.dac = value; return
  elseif offset == EF_RD_TIM then self.rd_tim = value; return
  elseif offset == EF_WR_TIM1 then self.wr_tim1 = value; return
  elseif offset == EF_WR_TIM2 then self.wr_tim2 = value; return
  else return end
  self.int_st = (self.int_ena & self.int_raw) & 3
  dev:irq(0, self.int_st ~= 0)
end

M.efuse = efuse

---------------------------------------------------------------------------
-- systimer: hw/timer/esp_systimer.c with esp32c3_systimer.c. Two 52-bit
-- counters at 16 MHz, brought up to date (and their fraction of a tick
-- dropped) whenever the fork does it; three comparators, each a QEMU timer
-- (keys 0-2 here) raising its interrupt line (sources 37-39). The counters
-- outlive a reset; the comparators do not.

local systimer = {}
local MASK52 = (1 << 52) - 1

local function st_ticks_to_ns(t) return (t * 1000 + 15) // 16 end

local function st_update(self, dev, c, now)
  local ticks = ((now - c.base) * 16) // 1000
  c.value = (c.value + ticks) & MASK52
  c.base = now
end

local function st_set_irqs(self, dev)
  for i = 0, 2 do
    local cmp = self.cmp[i]
    local lvl = (cmp.raw_st == 1 and cmp.int_enabled == 1) and 1 or 0
    if lvl ~= cmp.cur then
      cmp.cur = lvl
      dev:irq(i, lvl == 1)
    end
  end
end

local function st_timer(self, dev, i, ns)
  self.cmp[i].expire = ns
  dev:schedule(i, clock_for(self, ns))
end

local function st_reprogram(self, dev, i, now)
  local cmp = self.cmp[i]
  local c = self.counter[cmp.counter]
  st_update(self, dev, c, now)
  if not c.enabled then
    dev:cancel(i)
    return
  end
  local count, alarm = c.value, cmp.value
  local overflow = alarm < count and count - alarm >= (1 << 51) - 1
  if cmp.period_mode == 0 and not overflow and alarm <= count then
    st_timer(self, dev, i, now + 10000)
    return
  end
  local diff
  if cmp.period_mode == 1 then diff = cmp.period
  elseif overflow then diff = (MASK52 + 1 - count) + alarm
  else diff = alarm - count end
  st_timer(self, dev, i, now + st_ticks_to_ns(diff))
end

local function st_default_conf(self)
  self.counter[1].core0_stall, self.counter[1].core1_stall = true, true
  self.counter[0].enabled = true
  self.conf = (1 << 30) | (1 << 26) | (1 << 25)
end

local function st_new_cmp()
  return { enabled = false, counter = 0, period_mode = 0, period = 0, period_toload = 0,
           value = 0, value_toload = 0, raw_st = 0, int_enabled = 0, cur = 0, expire = 0 }
end

function systimer.create(dev, args)
  local self = { tick = math.tointeger(args.tick_ns) or 8, counter = {}, cmp = {} }
  for i = 0, 1 do
    self.counter[i] = { value = 0, base = 0, flushed = 0, toload = 0, enabled = false,
                        core0_stall = false, core1_stall = false }
  end
  for i = 0, 2 do self.cmp[i] = st_new_cmp() end
  st_default_conf(self)
  return self
end

function systimer.reset(self, dev, kind)
  -- QEMU resets the machine with the CPU stopped, which under -icount with
  -- sleep=off moves the clock to the next timer's deadline -- but the reset
  -- deletes that timer before it can fire. Here the core sleeps to that
  -- deadline (cpu.zig's rtcWrite), so the comparator that fell due then has
  -- just run: what it did to its counter is undone.
  local p = self.pre_tick
  if p and p.clock == dev:icount() then
    for i = 0, 1 do
      self.counter[i].value, self.counter[i].base = p.value[i], p.base[i]
    end
  end
  self.pre_tick = nil
  for i = 0, 2 do
    dev:cancel(i)
    dev:irq(i, false)
    self.cmp[i] = st_new_cmp()
  end
  st_default_conf(self)
end

-- esp_systimer_notify: a comparator's timer fired at `now` (ns).
function systimer.tick(self, dev, key, clock)
  local now = clock * self.tick
  self.pre_tick = { clock = clock,
    value = { [0] = self.counter[0].value, self.counter[1].value },
    base = { [0] = self.counter[0].base, self.counter[1].base } }
  local cmp = self.cmp[key]
  local c = self.counter[cmp.counter]
  if c.enabled then st_update(self, dev, c, now) end
  cmp.raw_st = 1
  st_set_irqs(self, dev)
  if c.enabled and cmp.period_mode == 1 then
    local diff = now - cmp.expire
    local target = now + st_ticks_to_ns(cmp.period)
    local adjusted = target
    if diff < target then adjusted = target - diff end
    st_timer(self, dev, key, adjusted)
  end
end

local function lo32(v) return v & 0xffffffff end
local function hi20(v) return (v >> 32) & 0xfffff end

function systimer.read(self, dev, offset, size)
  local c0, c1, k = self.counter[0], self.counter[1], self.cmp
  if offset == 0x00 then return (self.conf & ~(1 << 27)) | (1 << 25)
  elseif offset == 0x04 or offset == 0x08 then return 1 << 29
  elseif offset == 0x40 then return hi20(c0.flushed)
  elseif offset == 0x44 then return lo32(c0.flushed)
  elseif offset == 0x0c then return hi20(c0.toload)
  elseif offset == 0x10 then return lo32(c0.toload)
  elseif offset == 0x48 then return hi20(c1.flushed)
  elseif offset == 0x4c then return lo32(c1.flushed)
  elseif offset == 0x14 then return hi20(c1.toload)
  elseif offset == 0x18 then return lo32(c1.toload)
  elseif offset == 0x1c then return hi20(k[0].value_toload)
  elseif offset == 0x20 then return lo32(k[0].value_toload)
  elseif offset == 0x24 then return hi20(k[1].value_toload)
  elseif offset == 0x28 then return lo32(k[1].value_toload)
  elseif offset == 0x2c then return hi20(k[2].value_toload)
  elseif offset == 0x30 then return lo32(k[2].value_toload)
  elseif offset == 0x34 or offset == 0x38 or offset == 0x3c then
    local m = k[(offset - 0x34) // 4]
    return (m.period & 0x3ffffff) | (m.period_mode << 30) | (m.counter << 31)
  elseif offset == 0x68 then return k[0].raw_st | (k[1].raw_st << 1) | (k[2].raw_st << 2)
  elseif offset == 0x64 then return k[0].int_enabled | (k[1].int_enabled << 1) | (k[2].int_enabled << 2)
  elseif offset == 0x70 then
    return (k[0].raw_st & k[0].int_enabled) | ((k[1].raw_st & k[1].int_enabled) << 1) |
           ((k[2].raw_st & k[2].int_enabled) << 2)
  end
  return 0 -- the REAL_TARGET registers too: the C3 has none
end

local function set_lo(v, x) return (v & ~0xffffffff) | (x & 0xffffffff) end
local function set_hi(v, x) return (v & ~(0xfffff << 32)) | ((x & 0xfffff) << 32) end

function systimer.write(self, dev, offset, size, value)
  value = u32(value)
  local now = ns_now(self, dev)
  local c0, c1, k = self.counter[0], self.counter[1], self.cmp
  if offset == 0x00 then
    local was = { c0.enabled, c1.enabled }
    c0.enabled = value & (1 << 30) ~= 0
    c1.enabled = value & (1 << 29) ~= 0
    c0.core0_stall = value & (1 << 28) ~= 0
    c1.core0_stall = value & (1 << 26) ~= 0
    c0.core1_stall = value & (1 << 27) ~= 0
    c1.core1_stall = value & (1 << 25) ~= 0
    for i = 0, 2 do
      local ci = k[i].counter
      if k[i].enabled and was[ci + 1] ~= self.counter[ci].enabled then st_reprogram(self, dev, i, now) end
    end
    local st = { k[0].enabled, k[1].enabled, k[2].enabled }
    k[0].enabled = value & (1 << 24) ~= 0
    k[1].enabled = value & (1 << 23) ~= 0
    k[2].enabled = value & (1 << 22) ~= 0
    for i = 0, 2 do
      if st[i + 1] ~= k[i].enabled then
        if k[i].enabled then st_reprogram(self, dev, i, now) else dev:cancel(i) end
      end
    end
    self.conf = value
  elseif offset == 0x04 or offset == 0x08 then
    if value & (1 << 30) ~= 0 then
      local c = self.counter[offset // 8]
      if c.enabled then st_update(self, dev, c, now) end
      c.flushed = c.value
    end
  elseif offset == 0x0c then c0.toload = set_hi(c0.toload, value)
  elseif offset == 0x10 then c0.toload = set_lo(c0.toload, value)
  elseif offset == 0x14 then c1.toload = set_hi(c1.toload, value)
  elseif offset == 0x18 then c1.toload = set_lo(c1.toload, value)
  elseif offset == 0x5c or offset == 0x60 then
    local idx = (offset == 0x5c) and 0 or 1
    local c = self.counter[idx]
    if c.enabled then st_update(self, dev, c, now) end
    c.value = c.toload
    for i = 0, 2 do
      if k[i].enabled and k[i].counter == idx then st_reprogram(self, dev, i, now) end
    end
  elseif offset >= 0x1c and offset <= 0x30 then
    local i = (offset - 0x1c) // 8
    if (offset - 0x1c) % 8 == 0 then k[i].value_toload = set_hi(k[i].value_toload, value)
    else k[i].value_toload = set_lo(k[i].value_toload, value) end
  elseif offset == 0x34 or offset == 0x38 or offset == 0x3c then
    local m = k[(offset - 0x34) // 4]
    local old_counter, old_pm = m.counter, m.period_mode
    m.period_mode = (value & (1 << 30) ~= 0) and 1 or 0
    m.counter = (value & (1 << 31) ~= 0) and 1 or 0
    m.period_toload = value & 0x3ffffff
    if m.enabled and (old_counter ~= m.counter or (old_pm == 0 and m.period_mode == 1)) then
      st_reprogram(self, dev, (offset - 0x34) // 4, now)
    end
  elseif offset == 0x50 or offset == 0x54 or offset == 0x58 then
    if value & 1 ~= 0 then
      local i = (offset - 0x50) // 4
      k[i].period = k[i].period_toload
      k[i].value = k[i].value_toload
      if k[i].enabled then st_reprogram(self, dev, i, now) end
    end
  elseif offset == 0x64 then
    for i = 0, 2 do k[i].int_enabled = (value >> i) & 1 end
    st_set_irqs(self, dev)
  elseif offset == 0x6c then
    for i = 0, 2 do
      if (value >> i) & 1 ~= 0 then k[i].raw_st = 0 end
    end
    st_set_irqs(self, dev)
  end
end

M.systimer = systimer

---------------------------------------------------------------------------
-- timg: hw/timer/esp_timg.c as the ESP32-C3's (one general timer, T0, and
-- the watchdog; lines 0 and 1: T0 and WDT, sources 32/33 and 34/35). The
-- RTC calibration answers at once, from the oscillator's nominal
-- frequency. The watchdog runs with the fork's wdt_disable (idf.py qemu
-- sets it, and so does the oracle): its timer fires to no effect, so only
-- its registers are kept. T0 is the fork's virtual counter (key 0).

local timg = {}
local APB, XTAL = 80000000, 40000000
local T0_MAX, T0_LIMIT = (1 << 54) - 1, 1 << 53
local WKEY = 0x50d83aa1

local function muldiv(a, b, c)
  -- muldiv64 for the magnitudes here (a < 2^40, b <= 2^30): exact in 64 bits.
  return (a * b) // c
end

local function vc_update(self, c, now)
  local ticks = muldiv(now - c.base, c.freq, 1000000000)
  c.value = c.value + ticks
  c.base = c.base + muldiv(ticks, 1000000000, c.freq)
  return c.value
end

local function vc_alarm_in(self, dev, c, ticks, now)
  if ticks < 0 then ticks = 0 end
  local delay = muldiv(ticks, 1000000000, c.freq)
  c.base = now
  c.value = 0
  dev:schedule(0, clock_for(self, now + delay))
end

local function t0_freq(config)
  local div = (config >> 13) & 0xffff
  if div == 0 then div = 65536 elseif div == 1 then div = 2 end
  local clk = ((config >> 9) & 1 ~= 0) and XTAL or APB
  return clk // div
end

local function t0_update_counter(self, t, now)
  local prev = t.counter.value
  local cur = vc_update(self, t.counter, now)
  local delta = cur - prev
  if (t.config >> 30) & 1 ~= 0 then
    t.value_rel = (t.value_rel + delta) & T0_MAX
  else
    t.value_rel = (t.value_rel - delta) & T0_MAX
  end
end

local function t0_fire(self, dev, t, now)
  dev:cancel(0)
  t.counter.base = now
  t.value_rel = t.alarm
  if (t.config >> 29) & 1 ~= 0 then t.value_rel = t.value_toload end
  t.config = t.config & ~(1 << 10)
  t.raw_st = 1
  if t.int_enabled then dev:irq(0, true) end
end

local function t0_alarm_update(self, dev, t, now)
  if (t.config >> 31) & 1 == 0 or (t.config >> 10) & 1 == 0 then return end
  local increase = (t.config >> 30) & 1 ~= 0
  local alarm = t.alarm
  t0_update_counter(self, t, now)
  local value = t.value_rel
  local diff = (alarm > value) and (alarm - value) or (value - alarm)
  local s1 = alarm > value and diff > T0_LIMIT
  local s2 = alarm > value and diff <= T0_LIMIT
  local s3 = value >= alarm and diff < T0_LIMIT
  local s5 = alarm < value and diff > T0_LIMIT
  local s6 = alarm < value and diff <= T0_LIMIT
  local s7 = value <= alarm and diff < T0_LIMIT
  if (increase and (s1 or s3)) or (not increase and (s5 or s7)) then
    t0_fire(self, dev, t, now)
  elseif (increase and s2) or (not increase and s6) then
    vc_alarm_in(self, dev, t.counter, diff, now)
  else
    local high, low = math.max(alarm, value), math.min(alarm, value)
    vc_alarm_in(self, dev, t.counter, (T0_MAX + 1 - high) + low, now)
  end
end

local function timg_reset(self)
  local w = self.wdt
  w.config0, w.wkey, w.current_stage = 0, WKEY, 0
  w.raw_st, w.int_enabled = 0, false
  local t = self.t0
  t.counter = { base = 0, value = 0, freq = APB }
  t.raw_st, t.int_enabled, t.value_rel = 0, false, 0
  t.config = (1 << 30) | (1 << 29) | (1 << 13)
  t.counter.freq = t0_freq(t.config)
end

function timg.create(dev, args)
  local self = {
    tick = math.tointeger(args.tick_ns) or 8,
    cali_cfg = (1 << 16) | (1 << 13) | (1 << 12), cali_result = 0, cali_timeout = 0,
    wdt = { prescaler_mirror = 0, stage_mirror = { [0] = 0, 0, 0, 0 } },
    t0 = { alarm = 0, value_toload = 0, value_flushed = 0 },
  }
  timg_reset(self)
  return self
end

function timg.reset(self, dev, kind)
  dev:cancel(0)
  timg_reset(self)
end

function timg.tick(self, dev, key, clock)
  t0_fire(self, dev, self.t0, clock * self.tick)
end

local CALI_FREQ = { [0] = 136000, [1] = 17500000 // 256, [2] = 32768 }

function timg.read(self, dev, offset, size)
  local t, w = self.t0, self.wdt
  if offset == 0x68 then return self.cali_cfg
  elseif offset == 0x6c then return self.cali_result
  elseif offset == 0x80 then return self.cali_timeout
  elseif offset == 0x00 then return t.config
  elseif offset == 0x04 then return t.value_flushed & 0xffffffff
  elseif offset == 0x08 then return t.value_flushed >> 32
  elseif offset == 0x10 then return t.alarm & 0xffffffff
  elseif offset == 0x14 then return t.alarm >> 32
  elseif offset == 0x18 then return t.value_toload & 0xffffffff
  elseif offset == 0x1c then return t.value_toload >> 32
  elseif offset == 0x48 then return w.config0
  elseif offset == 0x4c then return w.prescaler_mirror & ~1
  elseif offset >= 0x50 and offset <= 0x5c and offset % 4 == 0 then return w.stage_mirror[(offset - 0x50) // 4]
  elseif offset == 0x64 then return w.wkey
  elseif offset == 0x70 then
    return ((w.int_enabled and 1 or 0) << 1) | (t.int_enabled and 1 or 0)
  elseif offset == 0x74 then return (w.raw_st << 1) | t.raw_st
  elseif offset == 0x78 then
    return (((w.int_enabled and w.raw_st == 1) and 1 or 0) << 1) | ((t.int_enabled and t.raw_st == 1) and 1 or 0)
  end
  return 0
end

local function load_low(reg, v) return (reg & ~0xffffffff) | (v & 0xffffffff) end
local function load_high(reg, v) return (reg & 0xffffffff) | ((v & 0x3fffff) << 32) end

function timg.write(self, dev, offset, size, value)
  value = u32(value)
  local now = ns_now(self, dev)
  local t, w = self.t0, self.wdt
  if offset == 0x68 then
    value = value & ~(1 << 15)
    if value & ((1 << 31) | (1 << 12)) ~= 0 then
      local clk = (value >> 13) & 3
      local freq = CALI_FREQ[clk] or 0
      local max = (value >> 16) & 0x7fff
      local count = (XTAL * max) // freq
      self.cali_result = (count << 7) & 0xffffffff
      value = value | (1 << 15)
      self.cali_timeout = self.cali_timeout & ~1
    end
    self.cali_cfg = value
  elseif offset == 0x80 then
    local count = (self.cali_cfg >> 16) & 0x7fff
    local rst = (value >> 3) & 0xf
    self.cali_timeout = value & ~1
    if rst == 0 or rst < count // 10 then self.cali_timeout = self.cali_timeout | 1 end
  elseif offset == 0x00 then
    local former = t.config
    t.config = value & ~(1 << 12)
    if former & (1 << 31) ~= 0 then t0_update_counter(self, t, now) end
    t.counter.freq = t0_freq(value)
    if value & (1 << 12) ~= 0 then
      t.counter.base = now
      t0_alarm_update(self, dev, t, now)
    end
    local changed = former ~ value
    if changed & (1 << 10) ~= 0 then
      if value & (1 << 10) ~= 0 then t0_alarm_update(self, dev, t, now) else dev:cancel(0) end
    end
    if changed & (1 << 30) ~= 0 then t0_alarm_update(self, dev, t, now) end
    if changed & (1 << 31) ~= 0 then
      if value & (1 << 31) ~= 0 then
        t.counter.base = now
        t0_alarm_update(self, dev, t, now)
      else
        dev:cancel(0)
      end
    end
  elseif offset == 0x0c then
    if t.config & (1 << 31) ~= 0 then t0_update_counter(self, t, now) end
    t.value_flushed = t.value_rel
  elseif offset == 0x10 then t.alarm = load_low(t.alarm, value); t0_alarm_update(self, dev, t, now)
  elseif offset == 0x14 then t.alarm = load_high(t.alarm, value); t0_alarm_update(self, dev, t, now)
  elseif offset == 0x18 then t.value_toload = load_low(t.value_toload, value)
  elseif offset == 0x1c then t.value_toload = load_high(t.value_toload, value)
  elseif offset == 0x20 then
    t0_update_counter(self, t, now)
    t.value_rel = t.value_toload
    t0_alarm_update(self, dev, t, now)
  elseif offset == 0x48 then
    -- esp_wdt_update_config: only what the registers show.
    if w.wkey == WKEY then
      local former = w.config0
      w.config0 = value & ~((1 << 22) | 0x7ff)
      local en = (value >> 31) & 1
      if ((former >> 31) & 1) ~= en then
        if en == 1 then w.config0 = w.config0 | (1 << 31) else w.config0 = w.config0 & ~(1 << 31) end
      end
    end
  elseif offset == 0x4c then w.prescaler_mirror = value
  elseif offset >= 0x50 and offset <= 0x5c and offset % 4 == 0 then w.stage_mirror[(offset - 0x50) // 4] = value
  elseif offset == 0x64 then w.wkey = value
  elseif offset == 0x70 then
    local former = t.int_enabled
    t.int_enabled = value & 1 ~= 0
    if t.int_enabled ~= former then dev:irq(0, t.raw_st == 1 and t.int_enabled) end
    former = w.int_enabled
    w.int_enabled = value & 2 ~= 0
    if w.int_enabled ~= former then dev:irq(1, w.raw_st == 1 and w.int_enabled) end
  elseif offset == 0x7c then
    if value & 1 ~= 0 then t.raw_st = 0; dev:irq(0, false) end
    if value & 2 ~= 0 then w.raw_st = 0; dev:irq(1, false) end
  end
end

M.timg = timg

return { name = "esp32c3", models = M }
