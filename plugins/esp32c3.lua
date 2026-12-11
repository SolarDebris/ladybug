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
--             backend and drops what it is sent). Receive from the console
--             (`"rx": "console"`) or from the fuzz input (`"rx": "fuzz"`).
--             `"esp32": true` is the plain esp32_uart.c, as the ESP32
--             (plugins/esp32.lua's machine) has it: CONF1 held as written
--             (its thresholds 7 bits, TOUT_THRD in units of 8 bit times),
--             AUTOBAUD a register of its own, 0x60 written as any register.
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
local UART_FIFO_LEN = 128
local NS_PER_S = 1000000000
-- Timer keys: the console poll (the host's, not the machine's), the
-- receive timeout and the receive throttle (QEMU timers).
local U_POLL, U_TOUT, U_THROTTLE = 0, 1, 2
-- The console is polled while RXFIFO_TOUT's interrupt is enabled: a driver
-- receiving (ESP-IDF's enables it; the ROM's RXFIFO_FULL alone does not
-- start the poll). The poll is the host's, but its timer still perturbs the
-- machine's clock where it idles (hello_world's systimer reads move 5.7M
-- instructions in), so it runs only when something may be received.
local U_RX_INTS = 1 << 8

local uart = {}

local function u_ns(self, dev) return (dev:icount() + 1) * self.tick end
local function u_clock(self, ns)
  local c = (ns + self.tick - 1) // self.tick
  if c < 0 then c = 0 end
  return c
end

local function rx_fifo_reset(self)
  self.rx_cnt, self.rx_rd, self.rx_wr = 0, 0, 0
end

local function uart_reset(self, dev)
  self.reg = {}
  for i = 0, UART_REG_CNT - 1 do self.reg[i] = 0 end
  self.reg[CLKDIV // 4] = 0x2b6
  self.baud = 115200
  self.conf1 = 0
  self.tx_empty_threshold = 0
  self.rx_full_threshold = 0
  self.rx_tout_thres = 0
  self.rx_tout_ena = false
  self.rxfifo_tout = false
  self.rxfifo_ovf = false
  self.rx_mem = self.rx_mem or {}
  rx_fifo_reset(self)
  -- esp32_uart_reset_hold stops the throttle timer, not the receive
  -- timeout's.
  self.throttle_rx = false
  self.throttle_expire = -1
  if dev then
    dev:cancel(U_THROTTLE)
    if self.rx_console then dev:cancel(U_POLL); self.polling = false end
  end
end

function uart.create(dev, args)
  local self = {
    esp32 = args.esp32 == true,
    console = args.console == true,
    -- `"kick": true` (the ESP32-S3's machine, PLAN.md M23 ESP-3): where the
    -- fork calls qemu_chr_fe_accept_input (an RX FIFO reset, a byte read
    -- from the FIFO, the throttle's end) its qemu_notify_event kicks every
    -- vCPU (icount_notify_exit's qemu_cpu_kick is rr's kick of them all):
    -- the running core's turn ends, and so does the round.
    kick = args.kick == true,
    -- `"scope": ADDR` (the ESP32-S3's): a UART on the SoC's own bus, which
    -- a machine reset leaves alone unless the word at ADDR is 1
    -- (src/arch/xtensa/esp32s3.zig's RESET_SCOPE).
    scope = math.tointeger(args.scope),
    -- Console input (`"rx": "console"`): taken in, as much as the FIFO
    -- has room for, every `poll` instructions while the receive timeout
    -- interrupt is enabled (QEMU's chardev hands what has come in whenever its
    -- main loop runs; the poll is the host's, not a timer of the machine).
    rx_console = args.rx == "console",
    -- Fuzz input (`"rx": "fuzz"`, PLAN.md M23 FZ-1): whenever the firmware
    -- finds the receive FIFO empty (a STATUS or FIFO read), the next input
    -- byte arrives in it; the input running out ends the run. Nothing
    -- arrives before there is an input (the ROM's boot to the start point
    -- reads STATUS). Not QEMU's: a fuzzing harness, as the `fuzz` unmapped
    -- policy is.
    rx_fuzz = args.rx == "fuzz",
    poll = math.tointeger(args.poll) or 10000,
    tick = math.tointeger(args.tick_ns) or 8,
    polling = false,
    tout_expire = -1,
  }
  uart_reset(self, nil)
  return self
end

function uart.reset(self, dev, kind)
  if self.scope and kind == "warm" then
    local w = dev:mem_read(self.scope, 4)
    if w and string.unpack("<I4", w) == 0 then return end
  end
  uart_reset(self, dev)
end

-- esp32_uart_update_irq: the TX FIFO is always empty (it drains at once),
-- so TXFIFO_EMPTY (0 <= threshold) and TX_DONE are raised.
local function uart_irq(self, dev)
  local raw = self.reg[INT_RAW // 4]
  raw = raw & ~((1 << 0) | (1 << 1) | (1 << 14) | (1 << 8) | (1 << 4))
  raw = raw | (1 << 1) | (1 << 14)
  if self.rx_cnt >= self.rx_full_threshold then raw = raw | 1 end
  if self.rxfifo_tout then raw = raw | (1 << 8) end
  if self.rxfifo_ovf then raw = raw | (1 << 4) end
  self.reg[INT_RAW // 4] = raw
  local st = raw & self.reg[INT_ENA // 4]
  self.reg[INT_ST // 4] = st
  dev:irq(0, st ~= 0)
end

-- esp32_uart_set_rx_timeout
local function set_rx_timeout(self, dev)
  if self.rx_tout_ena then
    local now = u_ns(self, dev)
    local tout_ns = self.rx_tout_thres * NS_PER_S // self.baud
    local at = now + tout_ns
    if at <= self.throttle_expire then at = self.throttle_expire + 10000000 end
    self.tout_expire = at
    dev:schedule(U_TOUT, u_clock(self, at))
  else
    dev:cancel(U_TOUT)
    self.tout_expire = -1
    self.rxfifo_tout = false
  end
end

-- The console poll runs while a receive interrupt is enabled.
local function poll_update(self, dev)
  if not self.rx_console then return end
  local want = self.reg[INT_ENA // 4] & U_RX_INTS ~= 0
  if want and not self.polling then
    dev:host_poll(U_POLL)
    dev:schedule(U_POLL, dev:icount() + self.poll)
  elseif not want and self.polling then
    dev:cancel(U_POLL)
  end
  self.polling = want
end

-- uart_receive (rx-overflow off: what does not fit is not taken).
local function uart_receive(self, dev, bytes)
  if #bytes == 0 then return end
  if self.rx_cnt < UART_FIFO_LEN then
    dev:cancel(U_TOUT)
    self.tout_expire = -1
    self.rxfifo_tout = false
  end
  for i = 1, #bytes do
    if self.rx_cnt >= UART_FIFO_LEN then break end
    self.rx_cnt = self.rx_cnt + 1
    self.rx_mem[self.rx_wr] = bytes[i]
    self.rx_wr = (self.rx_wr + 1) % UART_FIFO_LEN
  end
  if self.rx_cnt == UART_FIFO_LEN then
    self.throttle_rx = true
    self.throttle_expire = u_ns(self, dev) + UART_FIFO_LEN * 10 * NS_PER_S // self.baud
    dev:schedule(U_THROTTLE, u_clock(self, self.throttle_expire))
  end
  set_rx_timeout(self, dev)
  uart_irq(self, dev)
end

function uart.tick(self, dev, key, now)
  if key == U_POLL then
    if self.polling then
      local room = self.throttle_rx and 0 or UART_FIFO_LEN - self.rx_cnt
      local got = {}
      while #got < room and dev:console_pending() do
        local ch = dev:console_read()
        if not ch then break end
        got[#got + 1] = ch
      end
      uart_receive(self, dev, got)
      dev:schedule(U_POLL, now + self.poll)
    end
  elseif key == U_TOUT then
    self.tout_expire = -1
    self.rxfifo_tout = true
    uart_irq(self, dev)
  elseif key == U_THROTTLE then
    self.throttle_rx = false
    self.throttle_expire = -1
    if self.kick then dev:notify_event("all") end
  end
end

function uart.read(self, dev, offset, size)
  if offset >= UART_REG_CNT * 4 then return 0 end
  if self.rx_fuzz and self.rx_cnt == 0 and (offset == STATUS or offset == FIFO)
      and dev:fuzz_active() then
    local b = dev:fuzz_input(1)
    if b then uart_receive(self, dev, {b}) end
  end
  if offset == CONF1 and not self.esp32 then return self.conf1 end
  if offset == FIFO then
    if self.rx_cnt == 0 and self.rx_rd == self.rx_wr then return 0xee end
    local r = self.rx_mem[self.rx_rd] or 0
    self.rx_rd = (self.rx_rd + 1) % UART_FIFO_LEN
    if self.rx_cnt > 0 then self.rx_cnt = self.rx_cnt - 1 end
    uart_irq(self, dev)
    if self.kick then dev:notify_event("all") end
    return r
  end
  if offset == STATUS then return self.rx_cnt end
  if offset == LOWPULSE or offset == HIGHPULSE then return 337 end
  if offset == MEM_CONF_ESP32 then return (1 << 3) | (1 << 7) end
  if offset == MEM_RX_STATUS then return (self.rx_wr << 13) | (self.rx_rd << 2) end
  if offset == DATE then return 0x15122500 end
  return self.reg[offset // 4] or 0
end

function uart.write(self, dev, offset, size, value)
  value = u32(value)
  if offset >= UART_REG_CNT * 4 then return end
  if self.esp32 and (offset == CONF0 or offset == CONF1) then
    -- esp32_uart.c's own CONF0 and CONF1.
    self.reg[offset // 4] = value
    if offset == CONF0 then
      if value & (1 << 17) ~= 0 then
        rx_fifo_reset(self)
        dev:cancel(U_TOUT)
        self.tout_expire = -1
        if self.kick then dev:notify_event("all") end
      end
    else
      self.tx_empty_threshold = (value >> 8) & 0x7f
      self.rx_full_threshold = value & 0x7f
      self.rx_tout_thres = 8 * ((value >> 24) & 0x7f)
      self.rx_tout_ena = (value >> 31) & 1 ~= 0
      set_rx_timeout(self, dev)
      uart_irq(self, dev)
    end
  elseif offset == CONF0 then
    -- AUTOBAUD_EN (bit 27) into the ESP32 layout's AUTOBAUD register.
    local ab = (value >> 27) & 1
    self.reg[RXD_CNT // 4] = (ab ~= 0) and 0x3ff or 0
    self.reg[AUTOBAUD // 4] = ab
    uart_irq(self, dev)
    self.reg[CONF0 // 4] = value
    if value & (1 << 17) ~= 0 then
      rx_fifo_reset(self)
      dev:cancel(U_TOUT)
      self.tout_expire = -1
      if self.kick then dev:notify_event("all") end
    end
  elseif offset == C3_MEM_CONF and not self.esp32 then
    self.rx_tout_thres = (value >> 16) & 0x3ff
    return
  elseif offset == CONF1 then
    self.conf1 = value
    self.rx_tout_ena = (value >> 21) & 1 ~= 0
    self.tx_empty_threshold = (value >> 9) & 0x1ff
    self.rx_full_threshold = value & 0x1ff
    set_rx_timeout(self, dev)
    uart_irq(self, dev)
  elseif offset == FIFO then
    if self.console then dev:console_write(string.char(value & 0xff)) end
  elseif offset == INT_CLR then
    self.reg[INT_ST // 4] = self.reg[INT_ST // 4] & ~value
    self.reg[INT_CLR // 4] = value
    if value & (1 << 8) ~= 0 then self.rxfifo_tout = false end
    if value & (1 << 4) ~= 0 then self.rxfifo_ovf = false end
  elseif offset == INT_ENA then
    self.reg[INT_ENA // 4] = value
    poll_update(self, dev)
  elseif offset == CLKDIV then
    self.reg[CLKDIV // 4] = value
    local div = ((value & 0xfffff) << 4) + ((value >> 20) & 0xf)
    self.baud = (div ~= 0) and ((40000000 << 4) // div) or 115200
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

-- One transaction; `data` is "regs" (W0-W15) or "rd_st" (RD_STATUS). A
-- controller with more than the flash on its bus (plugins/esp32s3.lua's
-- SPI1 with PSRAM on CS1, `self.bus`) does it its own way: HOOKS.bus_perform,
-- which that script sets (a function cannot be in a snapshot's `self`).
local HOOKS = {}
local function perform(self, dev, t)
  if self.bus and HOOKS.bus_perform then return HOOKS.bus_perform(self, dev, t) end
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

-- The flash chip alone, for plugins/esp32.lua's SPI controller (its
-- require("esp32c3").m25p80): `f` a chip's state as spi.create makes it, the
-- functions' `self` a table with the storage's flash_base and flash_size.
local M25P80 = { reset = flash_reset, transfer8 = transfer8, deselect = deselect, txrx = txrx }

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
-- The crypto blocks and GDMA (PLAN.md M23, E1-4). The fork's devices call
-- each other (SHA and AES through GDMA, HMAC reads eFuse keys, DS drives
-- HMAC, AES, SHA and RSA): each instance registers itself in PEERS by its
-- model, with its dev, when it is created.

-- gdma: hw/dma/esp_gdma.c as esp32c3_gdma.c maps it -- three channels, each
-- an IN and an OUT direction, the AES and SHA blocks its peripherals, the
-- data in DRAM (`dram`, `dram_size`: the fork's DMA address space is DRAM
-- alone). A transfer happens at once, when the peripheral asks for it, or
-- when a memory-to-memory channel is started. A channel's IN and OUT
-- interrupts drive one matrix source each, the last to change winning (two
-- qemu_irqs on one input).
--
-- `"s3": true` is esp32s3_gdma.c's map of the same core (PLAN.md M29,
-- CV-2): five channels, each direction 0x60 bytes of registers at
-- channel * 0xc0 (IN) and + 0x60 (OUT) with its own interrupt registers
-- (INT_RAW/ST/ENA/CLR at +0x08..0x14, the generic bits) and its own line
-- (IN channel n on line n, OUT on line 5 + n), MISC_CONF at 0x3c8; the data
-- in DRAM or in the data cache's window (the fork's DMA view: `ram`, a list
-- of [base, size], default the S3's DRAM and DCACHE). The interrupt bits
-- are kept as the C3's inside and translated at the registers.

local PEERS = {}
local GD = {}
local GD_IN, GD_OUT = 0, 1
do
local gdma = {}
local GD_CHANNELS = 3
local GD_S3_CHANNELS = 5
-- The C3's interrupt bits, by direction.
local GI_IN_DONE, GI_IN_SUC_EOF, GI_IN_DSCR_ERR, GI_IN_DSCR_EMPTY = 0x1, 0x2, 0x20, 0x80
local GI_OUT_DONE, GI_OUT_EOF, GI_OUT_DSCR_ERR, GI_OUT_TOTAL_EOF = 0x8, 0x10, 0x40, 0x100
local GI_IN_MASK = 0x1 | 0x2 | 0x4 | 0x20 | 0x80
local GI_OUT_MASK = 0x8 | 0x10 | 0x40 | 0x100
local GD_LINK_ADDR = 0xfffff
local GD_RAM_HIGH = 0x3fc00000            -- (ESP_GDMA_RAM_ADDR >> 20) << 20
local GD_RAM_LOW18 = 0x3fc80000 & ~0x3ffff
local GD_FIFO_EMPTY = 0x2

local function gd_conf_reset(c)
  c.conf0, c.conf1, c.link, c.state = 0, 0, 0, 0
  c.desc_addr, c.bfr_desc_addr, c.bfr_bfr_desc_addr = 0, 0, 0
  c.suc_eof_desc_addr, c.err_eof_desc_addr = 0, 0
  c.push_pop, c.priority, c.peripheral = 0, 0, 0
  c.raw, c.ena, c.st = 0, 0, 0
  c.status = GD_FIFO_EMPTY
end

local function gdma_reset(self)
  self.ch = {}
  for dir = 0, 1 do
    self.ch[dir] = {}
    for i = 0, self.nch - 1 do
      local c = {}
      gd_conf_reset(c)
      -- The interrupt line: the channel's on the C3, its direction's on the S3.
      c.line = (self.s3 and dir == GD_OUT) and (self.nch + i) or i
      c.ena_reg = 0
      self.ch[dir][i] = c
    end
  end
  self.misc = 0
end

function gdma.create(dev, args)
  local self = {
    dram = math.tointeger(args.dram) or 0x3fc80000,
    dram_size = math.tointeger(args.dram_size) or 0x60000,
    s3 = args.s3 == true,
  }
  self.nch = self.s3 and GD_S3_CHANNELS or GD_CHANNELS
  if self.s3 then
    self.ram = {}
    for _, r in ipairs(args.ram or { { 0x3fc80000, 0x170000 }, { 0x3c000000, 0x2000000 } }) do
      self.ram[#self.ram + 1] = { math.tointeger(r[1]), math.tointeger(r[2]) }
    end
  end
  gdma_reset(self)
  PEERS.gdma = { self = self, dev = dev }
  return self
end

function gdma.reset(self, dev, kind)
  gdma_reset(self)
  for i = 0, (self.s3 and 2 * self.nch or self.nch) - 1 do dev:irq(i, false) end
end

-- esp_gdma_check_interrupt_status
local function gd_check(dev, c, chan)
  local former = c.st
  c.st = c.raw & c.ena
  if former ~= c.st then dev:irq(c.line, c.st ~= 0) end
end
local function gd_set(dev, c, chan, mask) c.raw = c.raw | mask; gd_check(dev, c, chan) end
local function gd_clear(dev, c, chan, mask) c.raw = c.raw & ~mask; gd_check(dev, c, chan) end

local function gd_in_ram(self, addr, len)
  if self.ram then
    for _, r in ipairs(self.ram) do
      if addr >= r[1] and addr + len <= r[1] + r[2] then return true end
    end
    return false
  end
  return addr >= self.dram and addr + len <= self.dram + self.dram_size
end

-- A descriptor (size, length, suc_eof, owner; buffer; next), or nil and
-- an all-zero one if it is not in DRAM.
local function gd_read_descr(self, dev, addr)
  if gd_in_ram(self, addr, 12) then
    local s = dev:mem_read(addr, 12)
    if s then
      local w0, buf, nxt = string.unpack("<I4I4I4", s)
      return true, { w0 = w0, buf = buf, next = nxt }
    end
  end
  return false, { w0 = 0, buf = 0, next = 0 }
end
local function d_size(d) return d.w0 & 0xfff end
local function d_length(d) return (d.w0 >> 12) & 0xfff end
local function d_set_length(d, v) d.w0 = (d.w0 & ~(0xfff << 12)) | ((v & 0xfff) << 12) end
local function d_suc_eof(d) return (d.w0 >> 30) & 1 end
local function d_owner(d) return (d.w0 >> 31) & 1 end

local function gd_write_descr(self, dev, addr, d)
  if not gd_in_ram(self, addr, 12) then return false end
  return dev:mem_write(addr, string.pack("<I4I4I4", d.w0, d.buf, d.next))
end

local function gd_read_guest(self, dev, addr, len)
  if len == 0 then return "" end
  if not gd_in_ram(self, addr, len) then return nil end
  return dev:mem_read(addr, len)
end
local function gd_write_guest(self, dev, addr, data)
  if #data == 0 then return true end
  if not gd_in_ram(self, addr, #data) then return false end
  return dev:mem_write(addr, data)
end

-- esp_gdma_push_descriptor
local function gd_push(self, dev, c, current)
  c.state = current & 0x3ffff
  c.bfr_bfr_desc_addr = c.bfr_desc_addr
  c.bfr_desc_addr = c.desc_addr
  local ok, d = gd_read_descr(self, dev, current)
  c.desc_addr = ok and d.next or 0
end

local function gd_next(self, dev, c, d)
  local current = d.next
  gd_push(self, dev, c, current)
  return gd_read_descr(self, dev, current)
end

-- esp_gdma_get_channel_periph: the channel whose PERI_SEL is the
-- peripheral's, or whose LINK has bit 21 (OUT_LINK's START) set.
local function gdma_channel(self, periph, dir)
  for i = 0, self.nch - 1 do
    local c = self.ch[dir][i]
    if (c.peripheral & 0x3f) == periph or (c.link >> 21) & 1 ~= 0 then return i end
  end
  return nil
end

-- esp_gdma_read_channel: `size` bytes from the OUT channel's list, or nil.
local function gdma_read_channel(self, dev, chan, size)
  local c = self.ch[GD_OUT][chan]
  c.link = c.link & GD_LINK_ADDR
  gd_clear(dev, c, chan, GI_OUT_DONE | GI_OUT_EOF)
  local out_addr = GD_RAM_HIGH | (c.link & GD_LINK_ADDR)
  local owner_check = (c.conf1 >> 12) & 1 ~= 0
  local clear_out = (c.conf0 >> 2) & 1 ~= 0
  local valid, d = gd_read_descr(self, dev, out_addr)
  gd_push(self, dev, c, out_addr)
  if not valid or (owner_check and d_owner(d) == 0) then
    gd_set(dev, c, chan, GI_OUT_DSCR_ERR)
    return nil
  end
  local parts, consumed = {}, 0
  local exit_loop, err = false, false
  while not exit_loop and not err do
    local n = math.min(d_length(d), size - consumed)
    local s = gd_read_guest(self, dev, d.buf, n)
    if not s then
      gd_set(dev, c, chan, GI_OUT_DSCR_ERR)
      err = true
      break
    end
    parts[#parts + 1] = s
    consumed = consumed + n
    if consumed == size then exit_loop = true end
    if n == d_length(d) then
      if clear_out then
        d.w0 = d.w0 & 0x7fffffff
        gd_write_descr(self, dev, out_addr, d)
      end
      local eof = d_suc_eof(d) ~= 0
      local eof_desc = out_addr
      out_addr = d.next
      valid, d = gd_next(self, dev, c, d)
      if not exit_loop and (not valid or (owner_check and d_owner(d) == 0)) then
        gd_set(dev, c, chan, GI_OUT_DSCR_ERR)
        err = true
      end
      if eof then
        c.suc_eof_desc_addr = eof_desc
        gd_set(dev, c, chan, GI_OUT_EOF | GI_OUT_TOTAL_EOF)
      end
    end
  end
  if exit_loop and consumed ~= size then
    gd_set(dev, c, chan, GI_OUT_DSCR_ERR)
    err = true
  end
  if not err then gd_set(dev, c, chan, GI_OUT_DONE) end
  if err then return nil end
  return table.concat(parts)
end

-- esp_gdma_write_channel: `data` into the IN channel's list; true if done.
local function gdma_write_channel(self, dev, chan, data)
  local size = #data
  local c = self.ch[GD_IN][chan]
  c.link = c.link & GD_LINK_ADDR
  gd_clear(dev, c, chan, GI_IN_DONE | GI_IN_SUC_EOF)
  local in_addr = GD_RAM_HIGH | (c.link & GD_LINK_ADDR)
  local owner_check = (c.conf1 >> 12) & 1 ~= 0
  local valid, d = gd_read_descr(self, dev, in_addr)
  gd_push(self, dev, c, in_addr)
  if not valid or (owner_check and d_owner(d) == 0) then
    gd_set(dev, c, chan, GI_IN_DSCR_ERR)
    return false
  end
  d_set_length(d, 0)
  local consumed = 0
  local exit_loop, err = false, false
  while not exit_loop and not err do
    local n = math.min(d_size(d), size - consumed)
    if not gd_write_guest(self, dev, d.buf, data:sub(consumed + 1, consumed + n)) then
      gd_set(dev, c, chan, GI_IN_DSCR_ERR)
      err = true
    end
    d_set_length(d, d_length(d) + n)
    consumed = consumed + n
    if size == consumed then exit_loop = true end
    if d_size(d) == d_length(d) then
      d.w0 = d.w0 & 0x7fffffff
      if d_suc_eof(d) ~= 0 then
        d.w0 = d.w0 & ~(1 << 30)
        gd_set(dev, c, chan, GI_IN_SUC_EOF)
      end
      gd_write_descr(self, dev, in_addr, d)
      local next_addr = d.next
      if exit_loop then
        gd_push(self, dev, c, next_addr)
        break
      end
      valid, d = gd_next(self, dev, c, d)
      if not valid or (owner_check and d_owner(d) == 0) then
        gd_set(dev, c, chan, GI_IN_DSCR_ERR)
        err = true
      else
        d_set_length(d, 0)
        in_addr = next_addr
      end
    end
  end
  if not err then
    d.w0 = (d.w0 | (1 << 30)) & 0x7fffffff
    gd_write_descr(self, dev, in_addr, d)
    c.suc_eof_desc_addr = in_addr
    gd_set(dev, c, chan, GI_IN_DONE)
  end
  return not err
end

-- esp_gdma_check_and_start_mem_transfer
local function gd_mem_transfer(self, dev, chan)
  local ci, co = self.ch[GD_IN][chan], self.ch[GD_OUT][chan]
  local in_start, in_restart = (ci.link >> 22) & 1 ~= 0, (ci.link >> 23) & 1 ~= 0
  local out_start, out_restart = (co.link >> 21) & 1 ~= 0, (co.link >> 22) & 1 ~= 0
  if not ((ci.conf0 >> 4) & 1 ~= 0 and (in_start or in_restart) and (out_start or out_restart)) then return end
  co.link = co.link & GD_LINK_ADDR
  ci.link = ci.link & GD_LINK_ADDR
  gd_clear(dev, ci, chan, GI_IN_DONE | GI_IN_SUC_EOF)
  gd_clear(dev, co, chan, GI_OUT_DONE | GI_OUT_EOF)
  local out_addr = out_start and (GD_RAM_HIGH | (co.link & GD_LINK_ADDR)) or (GD_RAM_LOW18 | (co.state & 0x3ffff))
  local in_addr = in_start and (GD_RAM_HIGH | (ci.link & GD_LINK_ADDR)) or (GD_RAM_LOW18 | (ci.state & 0x3ffff))
  local oc_out = (co.conf1 >> 12) & 1 ~= 0
  local oc_in = (ci.conf1 >> 12) & 1 ~= 0
  local clear_out = (co.conf0 >> 2) & 1 ~= 0
  local err = false
  local valid, od = gd_read_descr(self, dev, out_addr)
  gd_push(self, dev, co, out_addr)
  if not valid or (oc_out and d_owner(od) == 0) then
    gd_set(dev, co, chan, GI_OUT_DSCR_ERR)
    err = true
  end
  local id
  valid, id = gd_read_descr(self, dev, in_addr)
  gd_push(self, dev, ci, in_addr)
  if not valid or (oc_in and d_owner(id) == 0) then
    gd_set(dev, ci, chan, GI_IN_DSCR_ERR)
    err = true
  end
  if err then return end
  d_set_length(id, 0)
  local remaining = d_length(od)
  local consumed = 0
  local exit_loop = false
  while not exit_loop and not err do
    local n = math.min(d_size(id), d_length(od))
    local s = gd_read_guest(self, dev, od.buf + consumed, n)
    if not s then
      gd_set(dev, co, chan, GI_OUT_DSCR_ERR)
      err = true
      break
    end
    if not gd_write_guest(self, dev, id.buf + d_length(id), s) then
      gd_set(dev, ci, chan, GI_IN_DSCR_ERR)
      err = true
      break
    end
    d_set_length(id, d_length(id) + n)
    consumed = consumed + n
    if remaining == consumed then
      if clear_out then
        od.w0 = od.w0 & 0x7fffffff
        gd_write_descr(self, dev, out_addr, od)
      end
      exit_loop = d_suc_eof(od) ~= 0
      if exit_loop then co.suc_eof_desc_addr = out_addr end
      local next_addr = od.next
      valid, od = gd_next(self, dev, co, od)
      if not exit_loop and (not valid or (oc_out and d_owner(od) == 0)) then
        gd_set(dev, co, chan, GI_OUT_DSCR_ERR)
        err = true
      else
        out_addr = next_addr
        remaining = d_length(od)
        consumed = 0
      end
    end
    if d_size(id) == d_length(id) then
      id.w0 = id.w0 & 0x7fffffff
      gd_write_descr(self, dev, in_addr, id)
      if not exit_loop and d_suc_eof(id) ~= 0 then
        gd_set(dev, ci, chan, GI_IN_DSCR_EMPTY)
        err = true
        break
      end
      local next_addr = id.next
      if exit_loop then
        gd_push(self, dev, ci, next_addr)
        break
      end
      valid, id = gd_next(self, dev, ci, id)
      if not valid or (oc_in and d_owner(id) == 0) then
        gd_set(dev, ci, chan, GI_IN_DSCR_ERR)
        err = true
      else
        d_set_length(id, 0)
        in_addr = next_addr
      end
    end
  end
  if not err then
    id.w0 = (id.w0 | (1 << 30)) & 0x7fffffff
    gd_write_descr(self, dev, in_addr, id)
    ci.suc_eof_desc_addr = in_addr
    gd_set(dev, ci, chan, GI_IN_DONE | GI_IN_SUC_EOF)
    gd_set(dev, co, chan, GI_OUT_DONE | GI_OUT_EOF | GI_OUT_TOTAL_EOF)
  end
end

-- The channel registers, by word: CONF0 CONF1 FIFO_ST POP LINK STATE
-- SUC_EOF_DESC ERR_EOF_DESC DESC_ADDR BF0 BF1 PRIORITY PERI_SEL.
local GD_FIELDS = { [0] = "conf0", "conf1", "status", "push_pop", "link", "state",
  "suc_eof_desc_addr", "err_eof_desc_addr", "desc_addr", "bfr_desc_addr",
  "bfr_bfr_desc_addr", "priority", "peripheral" }

local function gd_chan_of(addr)
  local cwd = (addr - 0x70) // 0x60
  return cwd >> 1, (cwd & 1 ~= 0) and GD_OUT or GD_IN, (addr - 0x70) % 0x60
end

-- The S3's registers (esp32s3_generic_reg): each direction's, by word.
local GD_S3_FIELDS = { [0] = "conf0", "conf1", "int_raw", "int_st", "int_ena", "int_clr",
  "status", "push_pop", "link", "state", "suc_eof_desc_addr", "err_eof_desc_addr",
  "desc_addr", "bfr_desc_addr", "bfr_bfr_desc_addr", false, false, "priority", "peripheral" }
-- The generic interrupt bits (the S3's registers) and the C3's they are kept as.
local GD_S3_BITS = {
  [GD_IN] = { { 0x1, 0x1 }, { 0x2, 0x2 }, { 0x4, 0x4 }, { 0x8, 0x20 }, { 0x10, 0x80 } },
  [GD_OUT] = { { 0x1, 0x8 }, { 0x2, 0x10 }, { 0x4, 0x40 }, { 0x8, 0x100 } },
}
local function gd_to_c3(dir, v)
  local r = 0
  for _, m in ipairs(GD_S3_BITS[dir]) do if v & m[1] ~= 0 then r = r | m[2] end end
  return r
end
local function gd_from_c3(dir, v)
  local r = 0
  for _, m in ipairs(GD_S3_BITS[dir]) do if v & m[2] ~= 0 then r = r | m[1] end end
  return r
end

-- esp_gdma_write_chan_conf
local function gd_write_conf(self, dev, c, chan, dir, f, value)
  if f == "conf0" then
    if value & 1 == 0 and c.conf0 & 1 ~= 0 then
      c.status = GD_FIFO_EMPTY
      c.link = c.link & GD_LINK_ADDR
    end
    c.conf0 = value
    if dir == GD_IN and (value >> 4) & 1 ~= 0 then gd_mem_transfer(self, dev, chan) end
  elseif f == "link" then
    c.link = value
    local start = (dir == GD_IN) and (1 << 22) or (1 << 21)
    local restart = (dir == GD_IN) and (1 << 23) or (1 << 22)
    if value & (start | restart) ~= 0 then gd_mem_transfer(self, dev, chan) end
  elseif f == "conf1" or f == "push_pop" or f == "priority" or f == "peripheral" then
    c[f] = value
  end
end

local function gd_s3_read(self, offset)
  local cwd = offset // 0x60
  local chan, dir, reg = cwd >> 1, (cwd & 1 ~= 0) and GD_OUT or GD_IN, offset % 0x60
  if chan < self.nch then
    local f = GD_S3_FIELDS[reg // 4]
    if not f then return 0 end
    local c = self.ch[dir][chan]
    if f == "int_raw" then return gd_from_c3(dir, c.raw) end
    if f == "int_st" then return gd_from_c3(dir, c.st) end
    if f == "int_ena" then return c.ena_reg end
    if f == "int_clr" then return 0 end
    return c[f]
  elseif offset == 0x3c8 then
    return self.misc
  end
  return 0
end

local function gd_s3_write(self, dev, offset, value)
  local cwd = offset // 0x60
  local chan, dir, reg = cwd >> 1, (cwd & 1 ~= 0) and GD_OUT or GD_IN, offset % 0x60
  if chan < self.nch then
    local f = GD_S3_FIELDS[reg // 4]
    if not f then return end
    local c = self.ch[dir][chan]
    if f == "int_ena" then
      c.ena_reg = value
      c.ena = gd_to_c3(dir, value)
      gd_check(dev, c, chan)
    elseif f == "int_raw" or f == "int_clr" then
      c.raw = c.raw & ~gd_to_c3(dir, value)
      gd_check(dev, c, chan)
    else
      gd_write_conf(self, dev, c, chan, dir, f, value)
    end
  elseif offset == 0x3c8 then
    self.misc = value
  end
end

function gdma.read(self, dev, offset, size)
  if self.s3 then return gd_s3_read(self, offset) end
  if offset < 0x10 then
    -- The fork's interrupt registers take their channel as offset / 0x60:
    -- only channel 0's are reachable (the others hit an assertion).
    local ci, co = self.ch[GD_IN][0], self.ch[GD_OUT][0]
    local w = offset // 4
    if w == 0 then return ci.raw | co.raw end
    if w == 1 then return ci.st | co.st end
    if w == 2 then return ci.ena | co.ena end
    return 0
  elseif offset == 0x44 then
    return self.misc
  elseif offset >= 0x70 and offset <= 0x280 then
    local chan, dir, reg = gd_chan_of(offset)
    if chan >= GD_CHANNELS then return 0 end
    local f = GD_FIELDS[reg // 4]
    if not f then return 0 end
    return self.ch[dir][chan][f]
  end
  return 0
end

local function gd_write_int(self, dev, c, chan, w, value)
  if w == 2 then c.ena = value
  elseif w == 0 or w == 3 then c.raw = c.raw & ~value
  else return end
  gd_check(dev, c, chan)
end

function gdma.write(self, dev, offset, size, value)
  value = u32(value)
  if self.s3 then return gd_s3_write(self, dev, offset, value) end
  if offset < 0x10 then
    local w = offset // 4
    gd_write_int(self, dev, self.ch[GD_IN][0], 0, w, value & GI_IN_MASK)
    gd_write_int(self, dev, self.ch[GD_OUT][0], 0, w, value & GI_OUT_MASK)
  elseif offset == 0x44 then
    self.misc = value
  elseif offset >= 0x70 and offset <= 0x280 then
    local chan, dir, reg = gd_chan_of(offset)
    if chan >= GD_CHANNELS then return end
    local c = self.ch[dir][chan]
    local w = reg // 4
    if w == 0 then
      if value & 1 == 0 and c.conf0 & 1 ~= 0 then
        c.status = GD_FIFO_EMPTY
        c.link = c.link & GD_LINK_ADDR
      end
      c.conf0 = value
      if dir == GD_IN and (value >> 4) & 1 ~= 0 then gd_mem_transfer(self, dev, chan) end
    elseif w == 4 then
      c.link = value
      local start = (dir == GD_IN) and (1 << 22) or (1 << 21)
      local restart = (dir == GD_IN) and (1 << 23) or (1 << 22)
      if value & (start | restart) ~= 0 then gd_mem_transfer(self, dev, chan) end
    elseif w == 1 then c.conf1 = value
    elseif w == 3 then c.push_pop = value
    elseif w == 11 then c.priority = value
    elseif w == 12 then c.peripheral = value
    end
  end
end

M.gdma = gdma
GD.channel, GD.read, GD.write = gdma_channel, gdma_read_channel, gdma_write_channel
end

-- The GDMA peripheral numbers of the blocks below.
local GDMA_AES, GDMA_SHA = 6, 7

-- `n` bytes of a 0-based word array (little-endian), and back.
local function words_bytes(w, n)
  local t = {}
  for i = 0, (n + 3) // 4 - 1 do t[#t + 1] = string.pack("<I4", w[i] or 0) end
  return table.concat(t):sub(1, n)
end
local function bytes_words(s, w, nwords)
  s = s .. string.rep("\0", nwords * 4 - #s)
  for i = 0, nwords - 1 do w[i] = string.unpack("<I4", s, 4 * i + 1) end
end

---------------------------------------------------------------------------
-- sha: hw/misc/esp_sha.c as esp32c3_sha.c configures it -- SHA-1, SHA-224
-- and SHA-256 by the CPU (START/CONTINUE on the 64-byte message in M_MEM,
-- the state read and written in H_MEM, byte-swapped as the fork keeps it);
-- DMA_START/DMA_CONTINUE read BLOCK_NUM blocks through GDMA. The SHA-512
-- family (modes 3-7: 384, 512, 512/224, 512/256, 512/t; 128-byte blocks,
-- each 64-bit state word as two H_MEM words, high first) is the fork's
-- for every chip; only the S3's software uses it (PLAN.md M29, CV-2).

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

-- SHA-512's round constants and the family's initial states (the fork's
-- crypto/sha*-internal.c), as 64-bit integers.
local K512 = {
  0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
  0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
  0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
  0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
  0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
  0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
  0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
  0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
  0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
  0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
  0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
  0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
  0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
  0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
  0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
  0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
  0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
  0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
  0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
  0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}
local IV512 = {
  [3] = { 0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
          0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4 },
  [4] = { 0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
          0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179 },
  [5] = { 0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
          0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1 },
  [6] = { 0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
          0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2 },
}

local function rotr64(x, n) return (x >> n) | (x << (64 - n)) end

-- One block: `st` the 8 state words (1-based), `w` the 16 message words big-endian.
local function sha512_compress(st, w)
  for i = 17, 80 do
    local a, b = w[i - 15], w[i - 2]
    local s0 = rotr64(a, 1) ~ rotr64(a, 8) ~ (a >> 7)
    local s1 = rotr64(b, 19) ~ rotr64(b, 61) ~ (b >> 6)
    w[i] = w[i - 16] + s0 + w[i - 7] + s1
  end
  local a, b, c, d, e, f, g, h = st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8]
  for i = 1, 80 do
    local S1 = rotr64(e, 14) ~ rotr64(e, 18) ~ rotr64(e, 41)
    local ch = (e & f) ~ ((~e) & g)
    local t1 = h + S1 + ch + K512[i] + w[i]
    local S0 = rotr64(a, 28) ~ rotr64(a, 34) ~ rotr64(a, 39)
    local maj = (a & b) ~ (a & c) ~ (b & c)
    h, g, f, e, d, c, b, a = g, f, e, d + t1, c, b, a, t1 + S0 + maj
  end
  st[1] = st[1] + a; st[2] = st[2] + b; st[3] = st[3] + c; st[4] = st[4] + d
  st[5] = st[5] + e; st[6] = st[6] + f; st[7] = st[7] + g; st[8] = st[8] + h
end

local function sha512_words(s, off)
  local w = { string.unpack(">i8i8i8i8i8i8i8i8i8i8i8i8i8i8i8i8", s, off) }
  w[17] = nil
  return w
end

local function sha_reset(self)
  self.hash = self.hash or {}
  -- esp_sha_reset_hold clears the first 8 words; the other 8 (only the
  -- SHA-512 family's) keep what they had.
  for i = 0, 7 do self.hash[i] = 0 end
  for i = 8, 15 do self.hash[i] = self.hash[i] or 0 end
  self.message = {}
  for i = 0, 31 do self.message[i] = 0 end
  self.block = 0
  self.int_ena = 0
end

function sha.create(dev, args)
  local self = { mode = 0, t = 0, t_len = 0 }
  sha_reset(self)
  PEERS.sha = { self = self, dev = dev }
  return self
end

function sha.reset(self, dev, kind)
  sha_reset(self)
  dev:irq(0, false)
end

-- esp_sha_start: START from the IV, CONTINUE from H_MEM; the message by the
-- CPU (M_MEM's 64 bytes) or, DMA_START/DMA_CONTINUE, BLOCK_NUM blocks read
-- through GDMA. The state then replaces H_MEM's first 5 (SHA-1, and its
-- zero count after a START, words 5-6) or 8 words.
local sha512_start
local function sha_start(self, dev, cont, dma)
  local mode = self.mode
  if mode > 2 then return sha512_start(self, dev, cont, dma) end
  local n = (mode == 0) and 5 or 8
  local st = {}
  for i = 1, n do st[i] = cont and self.hash[i - 1] or IV[mode][i] end
  if mode == 0 and not cont then self.hash[5], self.hash[6] = 0, 0 end
  local compress = (mode == 0) and sha1_compress or sha256_compress
  if dma then
    local g = PEERS.gdma
    if not g then return end
    local chan = GD.channel(g.self, GDMA_SHA, GD_OUT)
    if not chan then return end
    local buf = GD.read(g.self, g.dev, chan, self.block * 64)
    if not buf then return end
    for b = 0, self.block - 1 do
      local w = { string.unpack(">I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", buf, 64 * b + 1) }
      w[17] = nil
      compress(st, w)
    end
  else
    local w = {}
    for i = 1, 16 do w[i] = bswap32(self.message[i - 1]) end
    compress(st, w)
  end
  for i = 1, n do self.hash[i - 1] = st[i] end
  if dma and self.int_ena ~= 0 then dev:irq(0, true) end
end

-- The SHA-512 family: the state is 8 64-bit words, H_MEM's 16 the high and
-- low halves of each. 512/t's START hashes its IV block first: the state
-- SHA-512's xor 0xa5.., the message replaced by "SHA-512/" T and T_LENGTH
-- (sha512_t_init_message), all of it before a DMA run as well.
sha512_start = function(self, dev, cont, dma)
  local mode = self.mode
  local st = {}
  if cont then
    for i = 1, 8 do st[i] = (self.hash[2 * i - 2] << 32) | self.hash[2 * i - 1] end
  elseif mode == 7 then
    for i = 1, 8 do st[i] = IV512[4][i] ~ 0xa5a5a5a5a5a5a5a5 end
    local m = self.message
    m[0], m[1], m[2] = 0x2d414853, 0x2f323135, self.t
    for i = 3, 31 do m[i] = 0 end
    m[31] = self.t_len
  else
    for i = 1, 8 do st[i] = IV512[mode][i] end
  end
  if dma then
    local g = PEERS.gdma
    if not g then return end
    local chan = GD.channel(g.self, GDMA_SHA, GD_OUT)
    if not chan then return end
    local buf = GD.read(g.self, g.dev, chan, self.block * 128)
    if not buf then return end
    for b = 0, self.block - 1 do sha512_compress(st, sha512_words(buf, 128 * b + 1)) end
  else
    local t = {}
    for i = 0, 31 do t[#t + 1] = string.pack("<I4", self.message[i]) end
    sha512_compress(st, sha512_words(table.concat(t), 1))
  end
  for i = 1, 8 do
    self.hash[2 * i - 2] = (st[i] >> 32) & 0xffffffff
    self.hash[2 * i - 1] = st[i] & 0xffffffff
  end
  if dma and self.int_ena ~= 0 then dev:irq(0, true) end
end

-- SHA-256 of a byte string (the DS block's digest check).
local function sha256_bytes(s)
  local st = {}
  for i = 1, 8 do st[i] = IV[2][i] end
  local len = #s
  s = s .. "\x80" .. string.rep("\0", (55 - len) % 64) .. string.pack(">I8", len * 8)
  for b = 0, #s // 64 - 1 do
    local w = { string.unpack(">I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", s, 64 * b + 1) }
    w[17] = nil
    sha256_compress(st, w)
  end
  return string.pack(">I4I4I4I4I4I4I4I4", st[1], st[2], st[3], st[4], st[5], st[6], st[7], st[8])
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
  elseif offset == 0x010 then if value & 1 ~= 0 then sha_start(self, dev, false, false) end
  elseif offset == 0x014 then if value & 1 ~= 0 then sha_start(self, dev, true, false) end
  elseif offset == 0x01c then if value & 1 ~= 0 then sha_start(self, dev, false, true) end
  elseif offset == 0x020 then if value & 1 ~= 0 then sha_start(self, dev, true, true) end
  elseif offset >= 0x040 and offset < 0x080 then self.hash[(offset - 0x40) // 4] = bswap32(value)
  elseif offset >= 0x080 and offset < 0x100 then self.message[(offset - 0x80) // 4] = value
  elseif offset == 0x00c then self.block = value & 0x3f
  elseif offset == 0x024 then dev:irq(0, false)
  elseif offset == 0x028 then self.int_ena = (value & 1 ~= 0) and 1 or 0
  end
end

M.sha = sha

---------------------------------------------------------------------------
-- aes: hw/misc/esp_aes.c (the ESP32-C3 has no GCM): a block at a time by
-- the CPU (TEXT_IN to TEXT_OUT), or the block modes over GDMA, as libgcrypt
-- computes them, IV_MEM then updated as the fork does it.

local CRYPTO = {}
do
local aes = {}

local SBOX, INV_SBOX = {}, {}
local TE, TD = { {}, {}, {}, {} }, { {}, {}, {}, {} }
do
  -- The S-box from GF(2^8) inverses and the affine map.
  local exp, log = {}, {}
  local x = 1
  for i = 0, 254 do
    exp[i] = x
    log[x] = i
    x = x ~ ((x << 1) & 0xff) ~ (((x & 0x80) ~= 0) and 0x1b or 0)
  end
  local function mul(a, b)
    if a == 0 or b == 0 then return 0 end
    return exp[(log[a] + log[b]) % 255]
  end
  for i = 0, 255 do
    local inv = (i == 0) and 0 or exp[(255 - log[i]) % 255]
    local s = inv
    for k = 1, 4 do s = s ~ (((inv << k) | (inv >> (8 - k))) & 0xff) end
    s = s ~ 0x63
    SBOX[i] = s
    INV_SBOX[s] = i
  end
  for i = 0, 255 do
    local s = SBOX[i]
    local t = (mul(s, 2) << 24) | (s << 16) | (s << 8) | mul(s, 3)
    local v = INV_SBOX[i]
    local d = (mul(v, 14) << 24) | (mul(v, 9) << 16) | (mul(v, 13) << 8) | mul(v, 11)
    for k = 1, 4 do
      TE[k][i] = t
      TD[k][i] = d
      t = ((t >> 8) | (t << 24)) & 0xffffffff
      d = ((d >> 8) | (d << 24)) & 0xffffffff
    end
  end
end

-- The expanded key (big-endian round-key words, 1-based) for `key` bytes.
local function aes_expand(key)
  local nk = #key // 4
  local nr = nk + 6
  local w = {}
  for i = 1, nk do w[i] = string.unpack(">I4", key, 4 * i - 3) end
  local rcon = 1
  for i = nk + 1, 4 * (nr + 1) do
    local t = w[i - 1]
    if (i - 1) % nk == 0 then
      t = ((t << 8) | (t >> 24)) & 0xffffffff
      t = (SBOX[t >> 24] << 24) | (SBOX[(t >> 16) & 0xff] << 16) | (SBOX[(t >> 8) & 0xff] << 8) | SBOX[t & 0xff]
      t = t ~ (rcon << 24)
      rcon = ((rcon << 1) ~ (((rcon & 0x80) ~= 0) and 0x11b or 0)) & 0xff
    elseif nk > 6 and (i - 1) % nk == 4 then
      t = (SBOX[t >> 24] << 24) | (SBOX[(t >> 16) & 0xff] << 16) | (SBOX[(t >> 8) & 0xff] << 8) | SBOX[t & 0xff]
    end
    w[i] = w[i - nk] ~ t
  end
  return { w = w, nr = nr }
end

-- The decryption schedule: the rounds reversed, InvMixColumns on the inner ones.
local function aes_expand_dec(key)
  local e = aes_expand(key)
  local nr = e.nr
  local d = {}
  for r = 0, nr do
    for c = 1, 4 do
      local k = e.w[4 * (nr - r) + c]
      if r > 0 and r < nr then
        k = TD[1][SBOX[k >> 24]] ~ TD[2][SBOX[(k >> 16) & 0xff]] ~ TD[3][SBOX[(k >> 8) & 0xff]] ~ TD[4][SBOX[k & 0xff]]
      end
      d[4 * r + c] = k
    end
  end
  return { w = d, nr = nr }
end

local T1, T2, T3, T4 = TE[1], TE[2], TE[3], TE[4]
local D1, D2, D3, D4 = TD[1], TD[2], TD[3], TD[4]

local function aes_encrypt(ks, blk)
  local w = ks.w
  local s0, s1, s2, s3 = string.unpack(">I4I4I4I4", blk)
  s0, s1, s2, s3 = s0 ~ w[1], s1 ~ w[2], s2 ~ w[3], s3 ~ w[4]
  local k = 5
  for _ = 1, ks.nr - 1 do
    local t0 = T1[s0 >> 24] ~ T2[(s1 >> 16) & 0xff] ~ T3[(s2 >> 8) & 0xff] ~ T4[s3 & 0xff] ~ w[k]
    local t1 = T1[s1 >> 24] ~ T2[(s2 >> 16) & 0xff] ~ T3[(s3 >> 8) & 0xff] ~ T4[s0 & 0xff] ~ w[k + 1]
    local t2 = T1[s2 >> 24] ~ T2[(s3 >> 16) & 0xff] ~ T3[(s0 >> 8) & 0xff] ~ T4[s1 & 0xff] ~ w[k + 2]
    local t3 = T1[s3 >> 24] ~ T2[(s0 >> 16) & 0xff] ~ T3[(s1 >> 8) & 0xff] ~ T4[s2 & 0xff] ~ w[k + 3]
    s0, s1, s2, s3 = t0, t1, t2, t3
    k = k + 4
  end
  local S = SBOX
  local o0 = ((S[s0 >> 24] << 24) | (S[(s1 >> 16) & 0xff] << 16) | (S[(s2 >> 8) & 0xff] << 8) | S[s3 & 0xff]) ~ w[k]
  local o1 = ((S[s1 >> 24] << 24) | (S[(s2 >> 16) & 0xff] << 16) | (S[(s3 >> 8) & 0xff] << 8) | S[s0 & 0xff]) ~ w[k + 1]
  local o2 = ((S[s2 >> 24] << 24) | (S[(s3 >> 16) & 0xff] << 16) | (S[(s0 >> 8) & 0xff] << 8) | S[s1 & 0xff]) ~ w[k + 2]
  local o3 = ((S[s3 >> 24] << 24) | (S[(s0 >> 16) & 0xff] << 16) | (S[(s1 >> 8) & 0xff] << 8) | S[s2 & 0xff]) ~ w[k + 3]
  return string.pack(">I4I4I4I4", o0, o1, o2, o3)
end

local function aes_decrypt(ks, blk)
  local w = ks.w
  local s0, s1, s2, s3 = string.unpack(">I4I4I4I4", blk)
  s0, s1, s2, s3 = s0 ~ w[1], s1 ~ w[2], s2 ~ w[3], s3 ~ w[4]
  local k = 5
  for _ = 1, ks.nr - 1 do
    local t0 = D1[s0 >> 24] ~ D2[(s3 >> 16) & 0xff] ~ D3[(s2 >> 8) & 0xff] ~ D4[s1 & 0xff] ~ w[k]
    local t1 = D1[s1 >> 24] ~ D2[(s0 >> 16) & 0xff] ~ D3[(s3 >> 8) & 0xff] ~ D4[s2 & 0xff] ~ w[k + 1]
    local t2 = D1[s2 >> 24] ~ D2[(s1 >> 16) & 0xff] ~ D3[(s0 >> 8) & 0xff] ~ D4[s3 & 0xff] ~ w[k + 2]
    local t3 = D1[s3 >> 24] ~ D2[(s2 >> 16) & 0xff] ~ D3[(s1 >> 8) & 0xff] ~ D4[s0 & 0xff] ~ w[k + 3]
    s0, s1, s2, s3 = t0, t1, t2, t3
    k = k + 4
  end
  local S = INV_SBOX
  local o0 = ((S[s0 >> 24] << 24) | (S[(s3 >> 16) & 0xff] << 16) | (S[(s2 >> 8) & 0xff] << 8) | S[s1 & 0xff]) ~ w[k]
  local o1 = ((S[s1 >> 24] << 24) | (S[(s0 >> 16) & 0xff] << 16) | (S[(s3 >> 8) & 0xff] << 8) | S[s2 & 0xff]) ~ w[k + 1]
  local o2 = ((S[s2 >> 24] << 24) | (S[(s1 >> 16) & 0xff] << 16) | (S[(s0 >> 8) & 0xff] << 8) | S[s3 & 0xff]) ~ w[k + 2]
  local o3 = ((S[s3 >> 24] << 24) | (S[(s2 >> 16) & 0xff] << 16) | (S[(s1 >> 8) & 0xff] << 8) | S[s0 & 0xff]) ~ w[k + 3]
  return string.pack(">I4I4I4I4", o0, o1, o2, o3)
end

local function xor16(a, b)
  local a0, a1, a2, a3 = string.unpack("<I4I4I4I4", a)
  local b0, b1, b2, b3 = string.unpack("<I4I4I4I4", b)
  return string.pack("<I4I4I4I4", a0 ~ b0, a1 ~ b1, a2 ~ b2, a3 ~ b3)
end

-- A 16-byte big-endian counter plus one (libgcrypt's CTR).
local function ctr_inc(ctr)
  local hi, lo = string.unpack(">I8I8", ctr)
  lo = lo + 1
  if lo == 0 then hi = hi + 1 end
  return string.pack(">I8I8", hi, lo)
end

local AES_ECB, AES_CBC, AES_OFB, AES_CTR, AES_CFB8, AES_CFB128 = 0, 1, 2, 3, 4, 5

-- libgcrypt's cipher over `data` (whole blocks) in `mode`.
local function aes_cipher(key, mode, encrypt, iv, data)
  local out = {}
  local n = #data
  if mode == AES_ECB or mode == AES_CBC then
    local ks = (encrypt and aes_expand or aes_expand_dec)(key)
    local prev = iv
    for i = 1, n, 16 do
      local b = data:sub(i, i + 15)
      if mode == AES_ECB then
        out[#out + 1] = encrypt and aes_encrypt(ks, b) or aes_decrypt(ks, b)
      elseif encrypt then
        prev = aes_encrypt(ks, xor16(b, prev))
        out[#out + 1] = prev
      else
        out[#out + 1] = xor16(aes_decrypt(ks, b), prev)
        prev = b
      end
    end
  else
    local ks = aes_expand(key)
    local r = iv
    if mode == AES_CFB8 then
      for i = 1, n do
        local k = aes_encrypt(ks, r):byte(1)
        local c = data:byte(i)
        local o = c ~ k
        out[#out + 1] = string.char(o)
        r = r:sub(2) .. string.char(encrypt and o or c)
      end
    else
      for i = 1, n, 16 do
        local b = data:sub(i, i + 15)
        local k = aes_encrypt(ks, r)
        local o = xor16(b, k)
        out[#out + 1] = o
        if mode == AES_OFB then r = k
        elseif mode == AES_CTR then r = ctr_inc(r)
        else r = encrypt and o or b end
      end
    end
  end
  return table.concat(out)
end

local function aes_reset(self)
  self.key, self.text_in, self.text_out = {}, {}, {}
  for i = 0, 7 do self.key[i] = 0 end
  for i = 0, 3 do self.text_in[i] = 0; self.text_out[i] = 0 end
  self.iv = string.rep("\0", 16)
  self.state, self.mode, self.dma_ena, self.blk_mode, self.blk_num = 0, 0, 0, 0, 0
  self.inc_sel, self.int_ena = 0, 0
end

function aes.create(dev, args)
  local self = {}
  aes_reset(self)
  PEERS.aes = { self = self, dev = dev }
  return self
end

function aes.reset(self, dev, kind) aes_reset(self) end

-- The key bytes for `mode` (128 or 256 bits), or nil.
local function aes_mode(mode)
  local enc = mode == 0 or mode == 2
  local dec = mode == 4 or mode == 6
  local bits = (mode == 0 or mode == 4) and 128 or 256
  return enc, dec, bits
end

-- aes_block_start: TEXT_IN through the key in `mode_reg`'s direction.
local function aes_block(key_words, text_in, mode_reg)
  local enc, dec, bits = aes_mode(mode_reg & 7)
  local key = words_bytes(key_words, bits // 8)
  local blk = words_bytes(text_in, 16)
  if enc then return aes_encrypt(aes_expand(key), blk) end
  if dec then return aes_decrypt(aes_expand_dec(key), blk) end
  return nil
end

local function aes_add_counter(self, blocks)
  if self.inc_sel & 1 == 1 then
    local hi, lo = string.unpack(">I8I8", self.iv)
    local v = lo + blocks
    if math.ult(v, lo) then hi = hi + 1 end
    self.iv = string.pack(">I8I8", hi, v)
  else
    local v = (string.unpack(">I4", self.iv, 13) + blocks) & 0xffffffff
    self.iv = self.iv:sub(1, 12) .. string.pack(">I4", v)
  end
end

local function aes_dma_start(self, dev)
  local cmode = self.blk_mode & 7
  local enc, dec, bits = aes_mode(self.mode & 7)
  if cmode > AES_CFB128 or not (enc or dec) then return end
  local g = PEERS.gdma
  if not g then return end
  local cout = GD.channel(g.self, GDMA_AES, GD_OUT)
  local cin = GD.channel(g.self, GDMA_AES, GD_IN)
  if not cout or not cin then return end
  local size = self.blk_num * 16
  local buf = GD.read(g.self, g.dev, cout, size)
  if not buf then return end
  local key = words_bytes(self.key, bits // 8)
  local out
  if enc then
    out = aes_cipher(key, cmode, true, self.iv, buf)
    if cmode ~= AES_CTR and size >= 16 then self.iv = out:sub(size - 15, size) end
  else
    local last = buf:sub(size - 15, size)
    out = aes_cipher(key, cmode, false, self.iv, buf)
    if cmode ~= AES_OFB and cmode ~= AES_CTR and size >= 16 then self.iv = last end
    if cmode == AES_OFB and size >= 16 then self.iv = xor16(last, out:sub(size - 15, size)) end
  end
  if cmode == AES_CTR then aes_add_counter(self, self.blk_num) end
  if not GD.write(g.self, g.dev, cin, out) then return end
  self.state = 2
  if self.int_ena ~= 0 then dev:irq(0, true) end
end

function aes.read(self, dev, offset, size)
  if offset < 0x20 then return self.key[offset // 4] end
  if offset < 0x30 then return self.text_in[(offset - 0x20) // 4] end
  if offset < 0x40 then return self.text_out[(offset - 0x30) // 4] end
  if offset >= 0x50 and offset < 0x60 then
    local o = offset - 0x50
    if size == 4 then
      local s = self.iv .. "\0\0\0"
      return string.unpack("<I4", s, o + 1)
    elseif size == 1 then
      return self.iv:byte(o + 1)
    end
    return o
  end
  if offset == 0x4c then return self.state end
  if offset == 0x40 then return self.mode end
  if offset == 0x90 then return self.dma_ena end
  if offset == 0x94 then return self.blk_mode end
  if offset == 0x98 then return self.blk_num end
  if offset == 0x9c then return self.inc_sel end
  if offset == 0xb0 then return self.int_ena end
  return 0
end

function aes.write(self, dev, offset, size, value)
  value = u32(value)
  if offset < 0x20 then self.key[offset // 4] = value
  elseif offset >= 0x20 and offset < 0x30 then self.text_in[(offset - 0x20) // 4] = value
  elseif offset >= 0x50 and offset < 0x60 then
    local o = offset - 0x50
    if size == 4 then
      -- A word store past IV_MEM's 16 bytes writes on into the fork's state.
      local b = string.pack("<I4", value)
      local n = math.min(4, 16 - o)
      self.iv = self.iv:sub(1, o) .. b:sub(1, n) .. self.iv:sub(o + n + 1)
    elseif size == 1 then
      self.iv = self.iv:sub(1, o) .. string.char(value & 0xff) .. self.iv:sub(o + 2)
    end
  elseif offset == 0x40 then self.mode = value
  elseif offset == 0x48 then
    if value & 1 ~= 0 then
      if self.dma_ena & 1 ~= 0 then
        aes_dma_start(self, dev)
      else
        local out = aes_block(self.key, self.text_in, self.mode)
        if out then bytes_words(out, self.text_out, 4) end
        self.state = 0
      end
    end
  elseif offset == 0x90 then self.dma_ena = value
  elseif offset == 0x94 then self.blk_mode = value
  elseif offset == 0x98 then self.blk_num = value
  elseif offset == 0x9c then self.inc_sel = value
  elseif offset == 0xac then if value & 1 ~= 0 then dev:irq(0, false) end
  elseif offset == 0xb0 then self.int_ena = value & 1
  elseif offset == 0xb8 then self.state = 0
  end
end

M.aes = aes
CRYPTO.aes_cipher = aes_cipher
CRYPTO.AES_CBC = AES_CBC
end

---------------------------------------------------------------------------
-- rsa: hw/misc/esp_rsa.c as esp32c3_rsa.c sizes it (384-byte operands):
-- the operations on libgcrypt's numbers, here the sandbox's `bignum`.
-- `blk` and `date` are esp32s3_rsa.c's (512, 0x20190425) on the S3.

do
local rsa = {}
local RSA_BLK = 384

local function rsa_clean(self)
  self.m, self.z, self.y, self.x = {}, {}, {}, {}
  for i = 0, 127 do self.m[i] = 0; self.z[i] = 0; self.y[i] = 0; self.x[i] = 0 end
end

function rsa.create(dev, args)
  local self = { mprime = 0, mode = 0, const_time = 0, search_ena = 0, search_pos = 0, int_ena = 0,
    blk = math.tointeger(args.blk) or RSA_BLK, date = math.tointeger(args.date) or 0x20200618 }
  rsa_clean(self)
  PEERS.rsa = { self = self, dev = dev }
  return self
end

local function rsa_reset(self, dev)
  rsa_clean(self)
  self.int_ena = 0
  dev:irq(0, false)
end

function rsa.reset(self, dev, kind) rsa_reset(self, dev) end

-- mpi_gcrypt_to_block: the result zero-filled to the block size; one that
-- does not fit is not written (gcry_mpi_print fails).
local function rsa_put(z, r, blk)
  blk = blk or RSA_BLK
  if #r > blk then return end
  bytes_words(r, z, blk // 4)
end

-- esp_rsa_exp_mod: Z = X ^ Y mod M over (mode + 1) words.
local function rsa_exp_mod(dev, mode, x, y, m, z, int_ena, blk)
  local n = (mode + 1) * 4
  rsa_put(z, bignum.powm(words_bytes(x, n), words_bytes(y, n), words_bytes(m, n)), blk)
  if int_ena ~= 0 then dev:irq(0, true) end
end

local RSA_REG = { [0] = "m", "z", "y", "x" }

function rsa.read(self, dev, offset, size)
  if offset < 0x800 then return self[RSA_REG[offset // 0x200]][(offset % 0x200) // 4] end
  if offset == 0x800 then return self.mprime end
  if offset == 0x804 then return self.mode end
  if offset == 0x820 then return self.const_time end
  if offset == 0x824 then return self.search_ena end
  if offset == 0x828 then return self.search_pos end
  if offset == 0x808 then rsa_clean(self); return 1 end
  if offset == 0x818 then return 1 end
  if offset == 0x82c then return self.int_ena end
  if offset == 0x830 then return self.date end
  return 0
end

function rsa.write(self, dev, offset, size, value)
  value = u32(value)
  if offset < 0x800 then
    self[RSA_REG[offset // 0x200]][(offset % 0x200) // 4] = value
  elseif offset == 0x800 then self.mprime = value
  elseif offset == 0x804 then self.mode = value & 0x7f
  elseif offset == 0x820 then self.const_time = value & 1
  elseif offset == 0x824 then self.search_ena = value & 1
  elseif offset == 0x828 then self.search_pos = value & 0xfff
  elseif offset == 0x80c then
    if value & 1 ~= 0 then rsa_exp_mod(dev, self.mode, self.x, self.y, self.m, self.z, self.int_ena, self.blk) end
  elseif offset == 0x810 then
    if value & 1 ~= 0 then
      local n = (self.mode + 1) * 4
      rsa_put(self.z, bignum.mulm(words_bytes(self.x, n), words_bytes(self.y, n), words_bytes(self.m, n)), self.blk)
      if self.int_ena ~= 0 then dev:irq(0, true) end
    end
  elseif offset == 0x814 then
    if value & 1 ~= 0 then
      -- Z's upper half (the operand) moves down, then X * Z.
      local n = (self.mode + 1) * 4
      local half = n // 2
      local zb = words_bytes(self.z, self.blk)
      local moved = zb:sub(half + 1, 2 * half) .. string.rep("\0", half) .. zb:sub(2 * half + 1)
      bytes_words(moved, self.z, self.blk // 4)
      rsa_put(self.z, bignum.mul(words_bytes(self.x, n), words_bytes(self.z, n)), self.blk)
      if self.int_ena ~= 0 then dev:irq(0, true) end
    end
  elseif offset == 0x81c then
    if value & 1 ~= 0 then dev:irq(0, false) end
  elseif offset == 0x82c then
    self.int_ena = value & 1
  end
end

M.rsa = rsa
CRYPTO.rsa_exp_mod = rsa_exp_mod
end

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
  self.internal = {}
  for i = 0, EF_NWORDS - 1 do self.blk[i] = self.file[i]; self.internal[i] = self.file[i] end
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
  PEERS.efuse = { self = self, dev = dev }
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
-- hmac: hw/misc/esp_hmac.c -- HMAC-SHA-256 with an eFuse key, the
-- message's 64-byte blocks given whole by the software (the fork does no
-- padding of its own), the result QEMU's hmac_sha256_final gives.

do
local hmac = {}

-- The eFuse model's key block `b` (4.., KEY0..) as the fork's
-- get_key reads it: from the blocks as last loaded, read protection aside.
local function efuse_key(b)
  local e = PEERS.efuse
  local t = {}
  for i = 0, 7 do
    local w = (b >= 4 and b <= 10 and e) and (e.self.internal[28 + (b - 4) * 8 + i] or 0) or 0
    t[#t + 1] = string.pack("<I4", w)
  end
  return table.concat(t)
end

-- get_key_purpose: KEY_PURPOSE_n from the visible blocks; -1 out of range.
local function efuse_purpose(b)
  local e = PEERS.efuse
  if not e then return 0 end
  local d1, d2 = e.self.blk[2], e.self.blk[3]
  if b == 4 then return (d1 >> 24) & 0xf end
  if b == 5 then return (d1 >> 28) & 0xf end
  if b >= 6 and b <= 9 then return (d2 >> (4 * (b - 6))) & 0xf end
  return -1
end

local function sha256_block(st, s)
  local w = { string.unpack(">I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4I4", s) }
  w[17] = nil
  sha256_compress(st, w)
end

local function hmac_reset(self)
  self.message, self.result = {}, {}
  for i = 0, 15 do self.message[i] = 0 end
  for i = 0, 7 do self.result[i] = 0 end
  self.block, self.purpose, self.complete = 0, 0, 0
end

function hmac.create(dev, args)
  local self = { inner = {}, outer = {}, date = math.tointeger(args.date) or 0x20200618 }
  for i = 1, 8 do self.inner[i] = 0; self.outer[i] = 0 end
  hmac_reset(self)
  PEERS.hmac = { self = self, dev = dev }
  return self
end

function hmac.reset(self, dev, kind) hmac_reset(self) end

-- hmac_sha256_init
local function hmac_start(self)
  local key = efuse_key(self.block)
  local ipad, opad = {}, {}
  for i = 1, 64 do
    local k = (i <= 32) and key:byte(i) or 0
    ipad[i] = string.char(k ~ 0x36)
    opad[i] = string.char(k ~ 0x5c)
  end
  for i = 1, 8 do self.inner[i] = IV[2][i]; self.outer[i] = IV[2][i] end
  sha256_block(self.inner, table.concat(ipad))
  sha256_block(self.outer, table.concat(opad))
  self.complete = 0
end

-- hmac_sha256_update on a 64-byte block (a byte string).
local function hmac_update(self, block) sha256_block(self.inner, block) end

-- hmac_sha256_final: the inner state, padded as a 96-byte message, through
-- the outer hash; the result is the outer state's words.
local function hmac_finish(self)
  local blk = string.pack(">I4I4I4I4I4I4I4I4", table.unpack(self.inner, 1, 8))
    .. "\x80" .. string.rep("\0", 23) .. string.pack(">I8", 32 * 8 + 512)
  sha256_block(self.outer, blk)
  for i = 0, 7 do self.result[i] = self.outer[i + 1] end
end

function hmac.read(self, dev, offset, size)
  if offset == 0x1fc then return self.date end
  if offset == 0x068 then return (efuse_purpose(self.block) == self.purpose) and 0 or 1 end
  if offset == 0x06c then return 0 end
  if offset >= 0x0c0 and offset < 0x0e0 then return bswap32(self.result[(offset - 0xc0) // 4]) end
  return 0
end

function hmac.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == 0x04c then hmac_start(self)
  elseif offset == 0x050 then
    hmac_update(self, words_bytes(self.message, 64))
    if self.complete ~= 0 then hmac_finish(self) end
  elseif offset == 0x05c then
    for i = 0, 7 do self.result[i] = 0 end
  elseif offset == 0x044 then self.purpose = value & 0xf
  elseif offset == 0x048 then self.block = 4 + (value & 7)
  elseif offset >= 0x080 and offset < 0x0c0 then self.message[(offset - 0x80) // 4] = value
  elseif offset == 0x0f0 then self.complete = 1
  elseif offset == 0x0f4 then
    self.complete = 1
    hmac_finish(self)
  end
end

M.hmac = hmac

---------------------------------------------------------------------------
-- ds: hw/misc/esp_ds.c as esp32c3_ds.c sizes it (3072 bits): the key from
-- HMAC (downstream), the parameters decrypted with AES-256-CBC, checked
-- (padding, SHA-256 digest), the signature by RSA's exponentiation; each
-- block it borrows is reset after, as the fork does. `blk` and `date` are
-- esp32s3_ds.c's (512: 4096 bits, 0x20191217) on the S3.

local ds = {}
local DS_BLK = 384
local DS_BOX = 48

local function ds_clear(self)
  self.y, self.m, self.rb, self.x, self.z = {}, {}, {}, {}, {}
  for i = 0, 127 do self.y[i] = 0; self.m[i] = 0; self.rb[i] = 0; self.x[i] = 0; self.z[i] = 0 end
  self.box = {}
  for i = 0, 11 do self.box[i] = 0 end
  self.iv = { [0] = 0, 0, 0, 0 }
  self.key = string.rep("\0", 32)
end

function ds.create(dev, args)
  local self = { check = 3, blk = math.tointeger(args.blk) or DS_BLK, date = math.tointeger(args.date) or 0x20200618 }
  ds_clear(self)
  return self
end

function ds.reset(self, dev, kind)
  ds_clear(self)
  self.check = 3
end

local function peer_reset(name)
  local p = PEERS[name]
  if p then M[name].reset(p.self, p.dev, "soft") end
end

-- esp_ds_generate_ds_key
local function ds_key(self)
  local h = PEERS.hmac
  if not h then return end
  local blk = string.rep("\xff", 32) .. "\x80" .. string.rep("\0", 23) .. string.pack(">I8", 32 * 8 + 512)
  hmac_update(h.self, blk)
  hmac_finish(h.self)
  local r = h.self.result
  self.key = string.pack(">I4I4I4I4I4I4I4I4", r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7])
  peer_reset("hmac")
end

local function ds_calculate(self)
  local DS_BLK = self.blk
  -- Decrypt Y, M, Rb and the box (AES-256-CBC with the DS key and IV).
  local ct = words_bytes(self.y, DS_BLK) .. words_bytes(self.m, DS_BLK) .. words_bytes(self.rb, DS_BLK)
    .. words_bytes(self.box, DS_BOX)
  local pt = CRYPTO.aes_cipher(self.key, CRYPTO.AES_CBC, false, words_bytes(self.iv, 16), ct)
  peer_reset("aes")
  bytes_words(pt:sub(1, DS_BLK), self.y, DS_BLK // 4)
  bytes_words(pt:sub(DS_BLK + 1, 2 * DS_BLK), self.m, DS_BLK // 4)
  bytes_words(pt:sub(2 * DS_BLK + 1, 3 * DS_BLK), self.rb, DS_BLK // 4)
  bytes_words(pt:sub(3 * DS_BLK + 1), self.box, DS_BOX // 4)
  -- md_and_pad_check
  local box = words_bytes(self.box, DS_BOX)
  local md, mprime, l, beta = box:sub(1, 32), box:sub(33, 36), box:sub(37, 40), box:sub(41, 48)
  self.check = 3
  if beta == string.rep("\8", 8) then self.check = self.check ~ 2 end
  local digest = sha256_bytes(words_bytes(self.y, DS_BLK) .. words_bytes(self.m, DS_BLK)
    .. words_bytes(self.rb, DS_BLK) .. mprime .. l .. words_bytes(self.iv, 16))
  peer_reset("sha")
  if digest ~= md then return end
  self.check = self.check ~ 1
  -- esp_ds_generate_signature: Z = X ^ Y mod M on the RSA block.
  local r = PEERS.rsa
  CRYPTO.rsa_exp_mod(r and r.dev, DS_BLK // 4 - 1, self.x, self.y, self.m, self.z, 0, DS_BLK)
  peer_reset("rsa")
end

function ds.read(self, dev, offset, size)
  if offset == 0xe0c then return 0 end
  if offset == 0xe14 then return self.check end
  if offset == 0xe20 then return self.date end
  if offset >= 0xa00 and offset < 0xc00 then return self.z[(offset - 0xa00) // 4] or 0 end
  return 0
end

function ds.write(self, dev, offset, size, value)
  value = u32(value)
  if offset < 0x200 then self.y[offset // 4] = value
  elseif offset < 0x400 then self.m[(offset - 0x200) // 4] = value
  elseif offset < 0x600 then self.rb[(offset - 0x400) // 4] = value
  elseif offset >= 0x630 and offset < 0x640 then self.iv[(offset - 0x630) // 4] = value
  elseif offset < 0x630 then self.box[(offset - 0x600) // 4] = value
  elseif offset >= 0x800 and offset < 0xa00 then self.x[(offset - 0x800) // 4] = value
  elseif offset == 0xe00 then ds_key(self)
  elseif offset == 0xe04 then ds_calculate(self)
  elseif offset == 0xe08 then ds_clear(self)
  end
end

M.ds = ds
end

---------------------------------------------------------------------------
-- systimer: hw/timer/esp_systimer.c with esp32c3_systimer.c. Two 52-bit
-- counters at 16 MHz, brought up to date (and their fraction of a tick
-- dropped) whenever the fork does it; three comparators, each a QEMU timer
-- (keys 0-2 here) raising its interrupt line (sources 37-39). The counters
-- outlive a reset; the comparators do not. `"s3": true` is esp32s3_systimer.c
-- instead (PLAN.md M23, ESP-3): CONF read as written, the REAL_TARGET
-- registers there, and an INT_ENA write reprogramming every enabled
-- comparator.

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
  local self = { tick = math.tointeger(args.tick_ns) or 8, counter = {}, cmp = {}, s3 = args.s3 == true }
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
  if offset == 0x00 then
    if self.s3 then return self.conf end
    return (self.conf & ~(1 << 27)) | (1 << 25)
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
  elseif self.s3 and offset >= 0x74 and offset <= 0x88 then
    local m = k[(offset - 0x74) // 8]
    if (offset - 0x74) % 8 == 0 then return lo32(m.value) end
    return hi20(m.value)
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
    if self.s3 then
      for i = 0, 2 do
        if k[i].enabled then st_reprogram(self, dev, i, now) end
      end
    end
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
-- the watchdog; lines 0 and 1: T0 and WDT, sources 32/33 and 34/35), or
-- with `t1` as the ESP32-S3's (m_has_t1: T1's registers at 0x24-0x44, key 2
-- and line 2, and the interrupt registers' bits WDT | T1 | T0). The
-- RTC calibration answers at once, from the oscillator's nominal
-- frequency. T0 is the fork's virtual counter (key 0). The watchdog's
-- (key 1) counts as the fork's does, with its wdt_disable (idf.py qemu sets
-- it, and so does the oracle): its alarm fires to no effect and is not
-- re-armed -- but until it fires it is a deadline the clock can jump to.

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

local function vc_alarm_in(self, dev, c, ticks, now, key)
  if ticks < 0 then ticks = 0 end
  local delay = muldiv(ticks, 1000000000, c.freq)
  c.base = now
  c.value = 0
  dev:schedule(key or 0, clock_for(self, now + delay))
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
  dev:cancel(t.key)
  t.counter.base = now
  t.value_rel = t.alarm
  if (t.config >> 29) & 1 ~= 0 then t.value_rel = t.value_toload end
  t.config = t.config & ~(1 << 10)
  t.raw_st = 1
  if t.int_enabled then dev:irq(t.line, true) end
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
    vc_alarm_in(self, dev, t.counter, diff, now, t.key)
  else
    local high, low = math.max(alarm, value), math.min(alarm, value)
    vc_alarm_in(self, dev, t.counter, (T0_MAX + 1 - high) + low, now, t.key)
  end
end

-- The watchdog (esp_wdt_*).
local function wdt_ext_freq(w) return ((w.config0 >> 21) & 1 ~= 0) and XTAL or APB end
local function wdt_enabled(w) return (w.config0 >> 31) & 1 ~= 0 end

local function wdt_update_prescaler(w, value)
  if value & 1 ~= 0 or value == 0 then w.prescaler = 1 else w.prescaler = (value >> 16) & 0xffff end
  if w.prescaler ~= 0 then w.counter.freq = wdt_ext_freq(w) // w.prescaler end
end

local function wdt_update_stage(self, dev, w, i, value, verify, now)
  w.stage[i] = value
  if wdt_enabled(w) and w.current_stage == i and verify then
    local diff = value - vc_update(self, w.counter, now)
    if diff <= 0 then dev:cancel(1) else vc_alarm_in(self, dev, w.counter, diff, now, 1) end
  end
end

local function wdt_update_config(self, dev, w, value, now)
  if w.wkey ~= WKEY then return end
  local former = w.config0
  w.config0 = value & ~((1 << 22) | 0x7ff)
  local en = (value >> 31) & 1 ~= 0
  local changed = ((former >> 31) & 1 ~= 0) ~= en
  if (value >> 22) & 1 ~= 0 then
    if ((w.prescaler_mirror >> 16) & 0xffff) ~= w.prescaler or ((former >> 21) & 1) ~= ((value >> 21) & 1) then
      wdt_update_prescaler(w, w.prescaler_mirror)
    end
    for i = 0, 3 do w.stage_conf[i] = (value >> (29 - 2 * i)) & 3 end
    for i = 0, 3 do wdt_update_stage(self, dev, w, i, w.stage_mirror[i], en and not changed, now) end
  end
  if changed then
    if en then
      w.config0 = w.config0 | (1 << 31)
      vc_alarm_in(self, dev, w.counter, w.stage[0], now, 1)
    else
      w.config0 = w.config0 & ~(1 << 31)
      dev:cancel(1)
    end
  end
end

local function timg_reset(self)
  local w = self.wdt
  w.config0, w.wkey, w.current_stage = 0, WKEY, 0
  w.raw_st, w.int_enabled = 0, false
  w.stage_conf = { [0] = 0, 0, 0, 0 }
  w.stage = { [0] = 26000000, 0x7fffffff, 0x0fffffff, 0x0fffffff }
  w.prescaler = 1
  w.counter = { base = 0, value = 0, freq = APB }
  w.counter.freq = wdt_ext_freq(w)
  for _, t in ipairs({ self.t0, self.t1 }) do
    t.counter = { base = 0, value = 0, freq = APB }
    t.raw_st, t.int_enabled, t.value_rel = 0, false, 0
    t.config = (1 << 30) | (1 << 29) | (1 << 13)
    t.counter.freq = t0_freq(t.config)
  end
end

function timg.create(dev, args)
  local self = {
    tick = math.tointeger(args.tick_ns) or 8,
    cali_cfg = (1 << 16) | (1 << 13) | (1 << 12), cali_result = 0, cali_timeout = 0,
    wdt = { prescaler_mirror = 0, stage_mirror = { [0] = 0, 0, 0, 0 } },
    t0 = { alarm = 0, value_toload = 0, value_flushed = 0, key = 0, line = 0 },
  }
  -- The interrupt registers' bit for each of T0, T1 and the watchdog.
  if args.t1 then
    self.t1 = { alarm = 0, value_toload = 0, value_flushed = 0, key = 2, line = 2 }
    self.bit = { t0 = 0, t1 = 1, wdt = 2 }
  else
    self.bit = { t0 = 0, wdt = 1 }
  end
  timg_reset(self)
  return self
end

function timg.reset(self, dev, kind)
  dev:cancel(0)
  dev:cancel(1)
  if self.t1 then dev:cancel(2) end
  timg_reset(self)
end

function timg.tick(self, dev, key, clock)
  -- The watchdog's alarm: wdt_disable, nothing happens and nothing is re-armed.
  if key == 1 then return end
  t0_fire(self, dev, key == 2 and self.t1 or self.t0, clock * self.tick)
end

local CALI_FREQ = { [0] = 136000, [1] = 17500000 // 256, [2] = 32768 }

-- The interrupt registers' value from each source's flag.
local function int_bits(self, f)
  local b = self.bit
  local v = (f(self.t0) and 1 or 0) << b.t0 | (f(self.wdt) and 1 or 0) << b.wdt
  if self.t1 then v = v | (f(self.t1) and 1 or 0) << b.t1 end
  return v
end

function timg.read(self, dev, offset, size)
  local t, w = self.t0, self.wdt
  if self.t1 and offset >= 0x24 and offset <= 0x44 then
    offset, t = offset - 0x24, self.t1
  end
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
  elseif offset == 0x70 then return int_bits(self, function(x) return x.int_enabled end)
  elseif offset == 0x74 then return int_bits(self, function(x) return x.raw_st == 1 end)
  elseif offset == 0x78 then return int_bits(self, function(x) return x.int_enabled and x.raw_st == 1 end)
  end
  return 0
end

local function load_low(reg, v) return (reg & ~0xffffffff) | (v & 0xffffffff) end
local function load_high(reg, v) return (reg & 0xffffffff) | ((v & 0x3fffff) << 32) end

function timg.write(self, dev, offset, size, value)
  value = u32(value)
  local now = ns_now(self, dev)
  local t, w = self.t0, self.wdt
  if self.t1 and offset >= 0x24 and offset <= 0x44 then
    offset, t = offset - 0x24, self.t1
  end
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
      if value & (1 << 10) ~= 0 then t0_alarm_update(self, dev, t, now) else dev:cancel(t.key) end
    end
    if changed & (1 << 30) ~= 0 then t0_alarm_update(self, dev, t, now) end
    if changed & (1 << 31) ~= 0 then
      if value & (1 << 31) ~= 0 then
        t.counter.base = now
        t0_alarm_update(self, dev, t, now)
      else
        dev:cancel(t.key)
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
    wdt_update_config(self, dev, w, value, now)
  elseif offset == 0x60 then
    -- esp_wdt_feed
    if wdt_enabled(w) then
      w.current_stage = 0
      vc_alarm_in(self, dev, w.counter, w.stage[0], now, 1)
    end
  elseif offset == 0x4c then w.prescaler_mirror = value
  elseif offset >= 0x50 and offset <= 0x5c and offset % 4 == 0 then w.stage_mirror[(offset - 0x50) // 4] = value
  elseif offset == 0x64 then w.wkey = value
  elseif offset == 0x70 then
    -- T0, T1, the watchdog, in that order (esp_timg_write).
    for _, x in ipairs({ { self.t0, self.bit.t0, 0 }, { self.t1, self.bit.t1, 2 }, { w, self.bit.wdt, 1 } }) do
      local src, bit, line = x[1], x[2], x[3]
      if src then
        local former = src.int_enabled
        src.int_enabled = (value >> bit) & 1 ~= 0
        if src.int_enabled ~= former then dev:irq(line, src.raw_st == 1 and src.int_enabled) end
      end
    end
  elseif offset == 0x7c then
    for _, x in ipairs({ { self.t0, self.bit.t0, 0 }, { self.t1, self.bit.t1, 2 }, { w, self.bit.wdt, 1 } }) do
      local src, bit, line = x[1], x[2], x[3]
      if src and (value >> bit) & 1 ~= 0 then src.raw_st = 0; dev:irq(line, false) end
    end
  end
end

M.timg = timg

---------------------------------------------------------------------------
-- spi2: GP-SPI2 as plugins/lib/esp_bus.lua models it, with its DMA on this
-- script's GDMA (PLAN.md M30 CV-3). Scripts do not share a Lua state, so the
-- library model is required into this one (require's lib/ fallback) and
-- given HOOKS.dma: GDMA's channel for the SPI2 peripheral (esp_gdma_get_
-- channel_periph, as the AES and SHA blocks find theirs), read for MOSI and
-- written with MISO -- the fork's esp_gdma_read_channel/write_channel. Loaded
-- at the first call, so a machine without spi2 never loads the library.
-- args: esp_bus.lua's spi's (devices, log, date, dma_periph).

local BUS
local function bus_spi()
  if not BUS then
    BUS = require("esp_bus")
    BUS.hooks.dma = {
      read = function(periph, n)
        local g = PEERS.gdma
        if not g then return nil end
        local chan = GD.channel(g.self, periph, GD_OUT)
        if not chan then return nil end
        return GD.read(g.self, g.dev, chan, n)
      end,
      write = function(periph, data)
        local g = PEERS.gdma
        if not g then return end
        local chan = GD.channel(g.self, periph, GD_IN)
        if chan then GD.write(g.self, g.dev, chan, data) end
      end,
    }
  end
  return BUS.models.spi
end

M.spi2 = {
  create = function(dev, args) return bus_spi().create(dev, args) end,
  reset = function(self, dev, kind) return bus_spi().reset(self, dev, kind) end,
  read = function(self, dev, offset, size) return bus_spi().read(self, dev, offset, size) end,
  write = function(self, dev, offset, size, value) return bus_spi().write(self, dev, offset, size, value) end,
  tick = function(self, dev, key, now) return bus_spi().tick(self, dev, key, now) end,
}

return { name = "esp32c3", models = M, m25p80 = M25P80, hooks = HOOKS }
