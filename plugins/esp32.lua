-- esp32.lua -- the ESP32's peripherals as Espressif's QEMU fork models them
-- (github.com/espressif/qemu, esp-develop-9.2.2-20261109: hw/xtensa/esp32.c
-- and the devices it creates), for machines/esp32.json (PLAN.md M23, ESP-2).
-- Each model is the fork's device reduced to what its read and write
-- callbacks and its timers do; DPORT (with the cache MMU), the interrupt
-- matrix, the cross-core interrupts and RTC_CNTL are in the core
-- (src/arch/xtensa/esp32.zig), and a model's interrupt line n is mapped to
-- its matrix source by the machine file's "irq"/"irqs".
--
-- Models here:
--   io      the fork's unimplemented devices (create_unimplemented_device:
--           reads 0, writes ignored), and APB_CTRL's two words of RAM at
--           +0x78 ("QEMU") and +0x7c (the ECO3 date) where `ram` says.
--   spi     hw/ssi/esp32_spi.c, SPI0-3; with `flash`, SPI1 with the flash
--           chip on CS0 (hw/block/m25p80.c's gd25q32 for a 4 MiB image, as
--           esp32.c picks it).
--   frc     hw/timer/esp32_frc_timer.c, one of the two legacy timers.
--   timg    hw/timer/esp32_timg.c: T0, T1, the LACT timer, the watchdog
--           (wdt_disable, as the oracle runs it) and the RTC calibration.
--   efuse   hw/nvram/esp32_efuse.c, the eFuse "file" from `blocks`.
--   sha     hw/misc/esp32_sha.c: SHA-1/256/384/512 by the CPU.
--   rng     hw/misc/esp32_rng.c.
--   flash_enc  hw/misc/esp32_flash_enc.c's registers.
--
-- From plugins/esp32c3.lua (the same IP): the machine file uses its `uart`
-- with `"esp32": true` (esp32_uart.c without esp32c3_uart.c's changes) and
-- its `gpio` with `"strap": "0x12"` (esp32_gpio.c as the ESP32 has it: the
-- strap register alone); this script `require`s it for the m25p80 flash
-- chip (its `m25p80` table), which esp32_spi.c drives as esp32c3_spi.c does.
--
-- Time is the fork's under -icount shift=3: `tick_ns` (8) an instruction,
-- an access at the end of the instruction making it. The APB clock is the
-- core's: a u32 at 0x72300000, 0 until RTC_CNTL first changes the clocks
-- (each device's own default then: FRC 80 MHz, TIMG 40 MHz); the fork sets
-- its timers' "apb_freq" property at each change and they compute with
-- whatever it is when they compute, without rebasing anything.

local M = {}
local C3 = require("esp32c3")
local CHIP = C3.m25p80

local function u32(v) return v & 0xffffffff end
local function bswap32(v)
  return ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >> 8) & 0xff00) | ((v >> 24) & 0xff)
end

-- muldiv64(a, b, c): (a * b) / c on 128 bits, the result's low 64 bits; a
-- and b unsigned 64-bit, c < 2^47 (here: at most 2^38).
local function muldiv(a, b, c)
  local p = { 0, 0, 0, 0, 0, 0, 0, 0 }
  for i = 0, 3 do
    local ai = (a >> (16 * i)) & 0xffff
    if ai ~= 0 then
      for j = 0, 3 do
        local k = i + j + 1
        p[k] = p[k] + ai * ((b >> (16 * j)) & 0xffff)
      end
    end
  end
  local carry = 0
  for k = 1, 8 do
    local v = p[k] + carry
    p[k], carry = v & 0xffff, v >> 16
  end
  local r, q = 0, 0
  for k = 8, 1, -1 do
    r = (r << 16) | p[k]
    local d = r // c
    r = r - d * c
    if k <= 4 then q = q | (d << (16 * (k - 1))) end
  end
  return q
end

-- QEMU's virtual clock: `tick` ns an instruction.
local function ns_now(self, dev) return (dev:icount() + 1) * self.tick end
-- ...and between instructions (a reset).
local function ns_between(self, dev) return dev:icount() * self.tick end
local function clock_for(self, ns)
  local c = (ns + self.tick - 1) // self.tick
  if c < 0 then c = 0 end
  return c
end

-- QEMU timers, one per key: self.pend[key] is its expire time (ns) while
-- pending. timer_mod_anticipate_ns moves a pending timer only earlier.
local function t_del(self, dev, key)
  self.pend[key] = nil
  dev:cancel(key)
end
local function t_mod(self, dev, key, ns)
  if ns < 0 then ns = 0 end
  self.pend[key] = ns
  dev:schedule(key, clock_for(self, ns))
end
local function t_anticipate(self, dev, key, ns)
  if ns < 0 then ns = 0 end
  local p = self.pend[key]
  if p == nil or p > ns then t_mod(self, dev, key, ns) end
end

-- The APB clock (Hz) as the core keeps it, or `default` before any update.
local function apb_hz(dev, default)
  local s = dev:mem_read(0x72300000, 4)
  local v = s and string.unpack("<I4", s) or 0
  if v == 0 then return default end
  return v
end

---------------------------------------------------------------------------
-- io: create_unimplemented_device's regions (analog, rtcio, sens, iomux,
-- hinf, slc, slchost, apbctrl, i2s0, i2s1, rmt, pcnt): reads 0, writes
-- ignored. `ram` (offset -> word) is RAM over them: esp32.c's
-- "esp32.apbctrl_date_reg", 8 bytes at APB_CTRL+0x78 filled once at realize
-- ("QEMU", and the date with bit 31 for ECO3) and writable like any RAM,
-- a reset leaving it as it is.

local io = {}

function io.create(dev, args)
  local self = { ram = {} }
  for k, v in pairs(args.ram or {}) do
    local off = math.tointeger(k) or tonumber(k)
    v = math.tointeger(v) or 0
    for i = 0, 3 do self.ram[off + i] = (v >> (8 * i)) & 0xff end
  end
  return self
end

function io.reset(self, dev, kind) end

function io.read(self, dev, offset, size)
  local r = 0
  for i = size - 1, 0, -1 do
    r = (r << 8) | (self.ram[offset + i] or 0)
  end
  return r
end

function io.write(self, dev, offset, size, value)
  for i = 0, size - 1 do
    if self.ram[offset + i] then self.ram[offset + i] = (value >> (8 * i)) & 0xff end
  end
end

M.io = io

---------------------------------------------------------------------------
-- spi: hw/ssi/esp32_spi.c. A command (CMD's one bit, exactly) is a
-- transaction: chip select low, the command, address and dummy bytes, the
-- data, chip select high. Only CS0 of SPI1 has a device (the flash chip,
-- `flash`); a chip select whose PIN bit is set stays high, and an
-- unselected or absent device answers 0. The chip sees a chip select's
-- edges only (QEMU's ssi_cs_default), the first from low: its line starts
-- low (selected) and is not reset. Quirks kept:
--   - esp32_spi_txrx_buffer stores a received byte when the byte *sent*
--     (not its index) is below the receive count (esp32c3.lua's txrx);
--   - READ, SE and BE shift the address by their length, PP by 8 whatever
--     the length, a user command sends ADDR byte-swapped as it is (the
--     DIO/QIO mode bits are the last address byte);
--   - the dummy phase is (address bits + cycles * lines) / 8 less the
--     address bytes;
--   - CMD reads 0 (every command completes at once); SLAVE reads TRANS_DONE
--     and TRANS_INTEN; a register is kept whole as written.
-- Flash encryption of PP and user data (maybe_encrypt_data) needs DPORT's
-- encryption enable, which the core does not give out: never on here, as
-- in a boot that does not encrypt.

local spi = {}

local CMD_RES, CMD_DP, CMD_CE, CMD_BE, CMD_SE, CMD_PP = 0xab, 0xb9, 0x60, 0xd8, 0x20, 0x02
local CMD_WRSR, CMD_RDSR, CMD_RDID, CMD_WRDI, CMD_WREN, CMD_READ = 0x01, 0x05, 0x9f, 0x04, 0x06, 0x03

local SPI_REGS = { [0x04] = "addr", [0x08] = "ctrl", [0x10] = "status", [0x0c] = "ctrl1",
  [0x14] = "ctrl2", [0x1c] = "user", [0x20] = "user1", [0x24] = "user2",
  [0x28] = "mosi_dlen", [0x2c] = "miso_dlen", [0x34] = "pin" }

local function spi_reset(self)
  self.pin = 0x6
  self.user1 = (23 << 26) | 7
  self.user2 = 4 << 28
  self.status = 0
end

function spi.create(dev, args)
  local self = {
    addr = 0, ctrl = 0, status = 0, ctrl1 = 0, ctrl2 = 0, user = 0, user1 = 0, user2 = 0,
    mosi_dlen = 0, miso_dlen = 0, pin = 0, w = {},
  }
  for i = 0, 15 do self.w[i] = 0 end
  if args.flash then
    self.flash_base = math.tointeger(args.flash)
    self.flash_size = math.tointeger(args.flash_size) or (4 << 20)
    self.chip = { data = {}, srwd = 0, bp0 = 0, bp1 = 0, bp2 = 0, wp_level = 1 }
    self.cs = 0
    CHIP.reset(self.chip)
  end
  spi_reset(self)
  return self
end

-- The flash chip is on SPI1's bus: a reset of SPI1 resets it too.
function spi.reset(self, dev, kind)
  spi_reset(self)
  if self.chip then CHIP.reset(self.chip) end
end

function spi.read(self, dev, offset, size)
  local r = SPI_REGS[offset]
  if r then return self[r] end
  if offset >= 0x80 and offset <= 0xbc then return self.w[(offset - 0x80) // 4] end
  if offset == 0x38 then return (1 << 4) | (1 << 9) end
  return 0
end

local function cs_set(self, dev, level)
  if not self.chip then return end
  if self.pin & 1 ~= 0 then level = 1 end
  if level ~= self.cs then
    if level == 1 then CHIP.deselect(self, dev, self.chip) end
    self.cs = level
  end
end

-- esp32_spi_txrx_buffer over `buf` (a 0-based table of bytes).
local function txrx(self, dev, buf, tx, rx)
  if tx <= 0 and rx <= 0 then return end
  if self.chip and self.cs == 0 then
    CHIP.txrx(self, dev, self.chip, buf, math.max(tx, 0), math.max(rx, 0))
    return
  end
  for i = 0, math.max(tx, rx) - 1 do
    local byte = 0
    if 0 < tx then byte = buf[i] or 0 end
    if byte < rx then buf[i] = 0 end
  end
end

local function bytes_of(v, n)
  local t = {}
  for i = 0, n - 1 do t[i] = (v >> (8 * i)) & 0xff end
  return t
end

local function transaction(self, dev, t)
  cs_set(self, dev, 0)
  txrx(self, dev, bytes_of(t.cmd or 0, 4), t.cmd_bytes, 0)
  txrx(self, dev, bytes_of(t.addr or 0, 4), t.addr_bytes or 0, 0)
  for _ = 1, t.dummy_bytes or 0 do
    if self.chip and self.cs == 0 then CHIP.transfer8(self, dev, self.chip, 0) end
  end
  local tx, rx = t.tx or 0, t.rx or 0
  if t.data == "status" then
    local buf = bytes_of(self.status, 4)
    txrx(self, dev, buf, tx, rx)
    self.status = buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)
  elseif t.data == "w" then
    local buf = {}
    for i = 0, 15 do
      local w = self.w[i]
      buf[4 * i], buf[4 * i + 1], buf[4 * i + 2], buf[4 * i + 3] =
        w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff
    end
    txrx(self, dev, buf, tx, rx)
    for i = 0, 15 do
      self.w[i] = buf[4 * i] | (buf[4 * i + 1] << 8) | (buf[4 * i + 2] << 16) | (buf[4 * i + 3] << 24)
    end
  end
  cs_set(self, dev, 1)
end

-- Bit lengths (less one) to bytes, on 32 bits.
local function btb(v) return u32(v + 1 + 7) // 8 end

local function addr_shifted(self, n)
  return bswap32(self.addr) >> ((32 - n * 8) & 31)
end

local function do_command(self, dev, c)
  local t = { cmd_bytes = 1 }
  local alen = btb((self.user1 >> 26) & 0x3f)
  if c == 1 << 31 then
    t.cmd, t.addr_bytes = CMD_READ, alen
    t.addr = addr_shifted(self, alen)
    t.data, t.rx = "w", btb(self.miso_dlen)
  elseif c == 1 << 30 then t.cmd = CMD_WREN
  elseif c == 1 << 29 then t.cmd = CMD_WRDI
  elseif c == 1 << 28 then t.cmd, t.data, t.rx = CMD_RDID, "w", 3
  elseif c == 1 << 27 then t.cmd, t.data, t.rx = CMD_RDSR, "status", 1
  elseif c == 1 << 26 then t.cmd, t.data, t.tx = CMD_WRSR, "status", 1
  elseif c == 1 << 25 then
    t.cmd, t.data, t.addr_bytes = CMD_PP, "w", alen
    t.addr = bswap32(self.addr) >> 8
    t.tx = self.addr >> 24
  elseif c == 1 << 24 then
    t.cmd, t.addr_bytes = CMD_SE, alen
    t.addr = addr_shifted(self, alen)
  elseif c == 1 << 23 then
    t.cmd, t.addr_bytes = CMD_BE, alen
    t.addr = addr_shifted(self, alen)
  elseif c == 1 << 22 then t.cmd = CMD_CE
  elseif c == 1 << 21 then t.cmd = CMD_DP
  elseif c == 1 << 20 then t.cmd, t.data, t.rx = CMD_RES, "w", 3
  elseif c == 1 << 18 then
    if self.user & (1 << 31) ~= 0 or (self.user2 >> 28) ~= 0 then
      t.cmd = self.user2 & 0xffff
      t.cmd_bytes = btb(self.user2 >> 28)
    else
      t.cmd_bytes = 0
    end
    t.addr_bytes = 0
    if self.user & (1 << 30) ~= 0 then
      t.addr_bytes = alen
      t.addr = bswap32(self.addr)
    end
    if self.user & (1 << 29) ~= 0 then
      local addr_bits = (t.addr_bytes ~= 0) and (((self.user1 >> 26) & 0x3f) + 1) or 0
      local cycles = (self.user1 & 0xff) + 1
      local lines = 1
      if (self.ctrl >> 24) & 1 ~= 0 then lines = 4 elseif (self.ctrl >> 23) & 1 ~= 0 then lines = 2 end
      t.dummy_bytes = math.max((addr_bits + cycles * lines) // 8 - t.addr_bytes, 0)
    end
    if self.user & (1 << 27) ~= 0 then t.data, t.tx = "w", btb(self.mosi_dlen) end
    if self.user & (1 << 28) ~= 0 then t.data, t.rx = "w", btb(self.miso_dlen) end
  else
    return
  end
  transaction(self, dev, t)
end

function spi.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == 0 then do_command(self, dev, value); return end
  local r = SPI_REGS[offset]
  if r then self[r] = value; return end
  if offset >= 0x80 and offset <= 0xbc then self.w[(offset - 0x80) // 4] = value end
end

M.spi = spi

---------------------------------------------------------------------------
-- frc: hw/timer/esp32_frc_timer.c, one timer (0x14 bytes; the two are 0x20
-- apart). Interrupt line 0 (ETS_TIMER1/2_INTR_SOURCE): level, or a pulse
-- when LEVEL_INT is clear. Quirks kept:
--   - esp32_clk_update sets "apb_freq" on `&s->frc_timer`, the first timer
--     only: `apb` (true for FRC0) follows the APB clock, the other stays at
--     80 MHz;
--   - muldiv64 takes 32-bit operands: 1e9 * prescaler is truncated to 32
--     bits (prescaler 16 and 256);
--   - an alarm at or behind the count is 2^32 ticks ahead; AUTOLOAD only
--     re-arms the alarm (2^32 ticks on), it reloads nothing; writing ALARM
--     arms the timer even while it is disabled (the count then stands
--     still); LOAD sets the count without re-arming;
--   - the alarm timer is moved only earlier (timer_mod_anticipate_ns);
--   - a reset sets the prescaler to 1 and nothing else (a running timer
--     keeps running, its alarm pending).

local frc = {}
local FRC_DEFAULT_APB = 80000000

local function frc_apb(self, dev)
  if self.apb then return apb_hz(dev, FRC_DEFAULT_APB) end
  return FRC_DEFAULT_APB
end

local function frc_count(self, dev, ns)
  if not self.enable then return self.count_base end
  local ticks = muldiv(ns - self.ns_base, frc_apb(self, dev), u32(1000000000 * self.prescaler))
  return (ticks + self.count_base) & 0xffffffff
end

local function frc_update_alarm(self, dev, alarm, now_ticks, ns)
  if alarm <= now_ticks then alarm = alarm + (1 << 32) end
  local delta = muldiv(alarm - now_ticks, u32(1000000000 * self.prescaler), frc_apb(self, dev))
  t_anticipate(self, dev, 0, ns + delta)
end

function frc.create(dev, args)
  return {
    tick = math.tointeger(args.tick_ns) or 8,
    apb = args.apb == true,
    pend = {},
    count_base = 0, ns_base = 0, level_int_status = false,
    load = 0, enable = false, autoload = false, prescaler = 1, level_int = false, alarm = 0,
  }
end

function frc.reset(self, dev, kind) self.prescaler = 1 end

function frc.tick(self, dev, key, clock)
  self.pend[0] = nil
  local ns = clock * self.tick
  local count = frc_count(self, dev, ns)
  if self.level_int then
    self.level_int_status = true
    dev:irq(0, true)
  else
    dev:irq(0, true)
    dev:irq(0, false)
  end
  if self.autoload then frc_update_alarm(self, dev, self.alarm, count, ns) end
end

function frc.read(self, dev, offset, size)
  if offset == 0x10 then return self.alarm
  elseif offset == 0x00 then return self.load
  elseif offset == 0x08 then
    local p = (self.prescaler == 1) and 0 or ((self.prescaler == 16) and 2 or 4)
    return (self.level_int and 1 or 0) | (p << 1) | ((self.autoload and 1 or 0) << 6) |
      ((self.enable and 1 or 0) << 7) | ((self.level_int_status and 1 or 0) << 8)
  elseif offset == 0x04 then
    return frc_count(self, dev, ns_now(self, dev)) & 0xffffffff
  end
  return 0
end

function frc.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == 0x0c then
    if value & 1 ~= 0 then
      if self.level_int_status then dev:irq(0, false) end
      self.level_int_status = false
    end
  elseif offset == 0x00 then
    self.load = value
    self.ns_base = ns_now(self, dev)
    self.count_base = value
  elseif offset == 0x08 then
    local p = (value >> 1) & 7
    if p == 2 then p = 16 elseif p == 4 then p = 256 else p = 1 end
    local ns = ns_now(self, dev)
    local count = frc_count(self, dev, ns)
    self.count_base, self.ns_base = count, ns
    local enable = (value >> 7) & 1 ~= 0
    if not enable then t_del(self, dev, 0) else frc_update_alarm(self, dev, self.alarm, count, ns) end
    self.enable = enable
    self.level_int = value & 1 ~= 0
    self.autoload = (value >> 6) & 1 ~= 0
    self.prescaler = p
  elseif offset == 0x10 then
    local ns = ns_now(self, dev)
    local count = frc_count(self, dev, ns)
    self.alarm = value
    frc_update_alarm(self, dev, value, count, ns)
  end
end

M.frc = frc

---------------------------------------------------------------------------
-- timg: hw/timer/esp32_timg.c. Timers T0, T1 and LACT (keys 0, 1, 2);
-- interrupt lines 0-3 the level interrupts of T0, T1, WDT and LACT
-- (ETS_TGn_*_LEVEL_INTR_SOURCE), 4-7 their edge pulses (*_EDGE_*). The
-- watchdog is the oracle's (wdt_disable): esp32_timg_wdt_arm returns before
-- arming anything, so it never fires and is no deadline at all (unlike the
-- ESP32-C3's esp_timg.c, whose disabled watchdog still counts to a timer):
-- what is left is its registers. `wdt_en_at_reset` (TIMG0) is kept as the
-- fork has it. Quirks kept:
--   - the count is muldiv64(ns, APB MHz, 1000 * divider), the APB rate
--     read whenever it is computed (40 MHz until the first clock update);
--     a divider of 0 is 65536, 1 and 2 are 2;
--   - a reset does not clear INT_ENA or INT_RAW, and a reset of a running
--     timer leaves its count as ticks since time 0 (update_config with the
--     old state after count_base and ns_base are zeroed);
--   - an alarm clears the timer's alarm flag but not CONFIG's ALARM bit,
--     which reads back set; an alarm at or behind the count is not armed;
--     the timer is moved only earlier (timer_mod_anticipate_ns);
--   - the level line rises at an alarm only if INT_ENA has it; INT_ENA and
--     INT_CLR set all four level lines from INT_ENA & INT_RAW;
--   - the calibration is done at once: XTAL * MAX / the clock's rate (RTC
--     slow 150 kHz, 32K XTAL 32768 Hz, 8MD256 31250 Hz).

local timg = {}
local TIMG_DEFAULT_APB, TIMG_XTAL = 40000000, 40000000
local WDT_KEY = 0x50d83aa1
local T_CONFIG = { [0x00] = 1, [0x24] = 2, [0x70] = 3 }

local function tg_new_timer(i, int_type)
  return { key = i, int_type = int_type, config = 0, divider = 0, en = false, autoreload = false,
    inc = false, edge_en = false, level_en = false, alarm = false, alarm_val = 0, load_val = 0,
    count_base = 0, last_val = 0, ns_base = 0 }
end

local function tg_apb_mhz(self, dev) return apb_hz(dev, TIMG_DEFAULT_APB) // 1000000 end

local function tg_dir(ts)
  if not ts.en then return 0 end
  return ts.inc and 1 or -1
end

local function tg_count(self, dev, ts, ns)
  if not ts.en then return ts.count_base end
  local ticks = muldiv(ns - ts.ns_base, tg_apb_mhz(self, dev), 1000 * ts.divider)
  return tg_dir(ts) * ticks + ts.count_base
end

local function tg_update_alarm(self, dev, ts, ns)
  if not ts.en or not ts.alarm then t_del(self, dev, ts.key); return end
  local to_alarm = (ts.alarm_val - ts.count_base) * tg_dir(ts)
  if to_alarm <= 0 then t_del(self, dev, ts.key); return end
  local delta = muldiv(to_alarm, 1000 * ts.divider, tg_apb_mhz(self, dev))
  t_anticipate(self, dev, ts.key, ns + delta)
end

local function tg_div(v)
  if v == 0 then return 65536 end
  if v == 1 or v == 2 then return 2 end
  return v
end

local function tg_update_config(self, dev, ts, ns)
  ts.count_base = tg_count(self, dev, ts, ns)
  ts.ns_base = ns
  local c = ts.config
  ts.en = (c >> 31) & 1 ~= 0
  ts.inc = (c >> 30) & 1 ~= 0
  ts.autoreload = (c >> 29) & 1 ~= 0
  ts.divider = tg_div((c >> 13) & 0xffff)
  ts.edge_en = (c >> 12) & 1 ~= 0
  ts.level_en = (c >> 11) & 1 ~= 0
  ts.alarm = (c >> 10) & 1 ~= 0
  tg_update_alarm(self, dev, ts, ns)
end

local function tg_reload(self, dev, ts, ns)
  t_del(self, dev, ts.key)
  ts.ns_base = ns
  ts.count_base = ts.load_val
  tg_update_alarm(self, dev, ts, ns)
end

local function tg_int_update(self, dev)
  local st = self.int_ena & self.int_raw
  for i = 0, 3 do dev:irq(i, (st >> i) & 1 ~= 0) end
end

local function tg_calibrate(self)
  local f
  if self.cal_clk_sel == 0 then f = 150000
  elseif self.cal_clk_sel == 2 then f = 32768
  else f = 8000000 // 256 end
  self.cal_value = muldiv(TIMG_XTAL, self.cal_max, f)
  self.cal_ready = true
end

-- esp32_timg_wdt_update_config, its arm a no-op (wdt_disable).
local function wdt_update_config(self, dev, w)
  local old_en = w.en
  w.en = (w.config0 >> 31) & 1 ~= 0
  for i = 0, 3 do w.mode[i] = (w.config0 >> (29 - 2 * i)) & 3 end
  w.prescale = (w.config1 >> 16) & 0xffff
  if w.en and not old_en then
    w.cur_stage = 0
  elseif not w.en and old_en then
    dev:irq(2, false)
  end
end

local function timg_reset(self, dev)
  self.cal_max, self.cal_clk_sel, self.cal_ready, self.cal_start = 1, 1, false, true
  tg_calibrate(self)
  local ns = ns_between(self, dev)
  for i = 0, 2 do
    local ts = self.t[i]
    t_del(self, dev, ts.key)
    ts.config = (1 << 30) | (1 << 29) | (1 << 13)
    ts.alarm_val, ts.load_val, ts.count_base, ts.ns_base = 0, 0, 0, 0
    tg_update_config(self, dev, ts, ns)
  end
  local w = self.wdt
  w.config0, w.config1 = 0x0004c000, 0x00010000
  w.timeout = { [0] = 0x018cba80, 0x07ffffff, 0x000fffff, 0x000fffff }
  w.protect = WDT_KEY
  if self.wdt_en_at_reset then w.config0 = w.config0 | (3 << 29) end
  wdt_update_config(self, dev, w)
  if self.wdt_en_at_reset then w.config0 = w.config0 & ~(3 << 29) end
end

function timg.create(dev, args)
  local self = {
    tick = math.tointeger(args.tick_ns) or 8,
    wdt_en_at_reset = args.wdt_en_at_reset == true,
    pend = {},
    t = { [0] = tg_new_timer(0, 0), tg_new_timer(1, 1), tg_new_timer(2, 3) },
    wdt = { config0 = 0, config1 = 0, en = false, prescale = 0, mode = { [0] = 0, 0, 0, 0 },
      timeout = { [0] = 0, 0, 0, 0 }, cur_stage = 0, protect = 0 },
    int_ena = 0, int_raw = 0,
    cal_start = false, cal_ready = false, cal_clk_sel = 0, cal_max = 0, cal_value = 0,
  }
  return self
end

function timg.reset(self, dev, kind) timg_reset(self, dev) end

function timg.tick(self, dev, key, clock)
  self.pend[key] = nil
  local ns = clock * self.tick
  local ts = self.t[key]
  local mask = 1 << ts.int_type
  if ts.level_en then
    self.int_raw = self.int_raw | mask
    if self.int_ena & mask ~= 0 then dev:irq(ts.int_type, true) end
  end
  if ts.edge_en and self.int_ena & mask ~= 0 then
    dev:irq(4 + ts.int_type, true)
    dev:irq(4 + ts.int_type, false)
  end
  ts.alarm = false
  if ts.autoreload then tg_reload(self, dev, ts, ns) else t_del(self, dev, key) end
end

-- The timer an offset belongs to, as the read (`w` false) or write sees it.
local function tg_timer(self, offset, w)
  if offset <= 0x20 then return self.t[0] end
  if offset <= 0x44 then return self.t[1] end
  if offset >= 0x70 and (offset < 0x94 or (w and offset == 0x94)) then return self.t[2] end
  return nil
end

local T_REG = {
  [0x00] = "config", [0x24] = "config", [0x70] = "config",
  [0x04] = "lo", [0x28] = "lo", [0x78] = "lo",
  [0x08] = "hi", [0x2c] = "hi", [0x7c] = "hi",
  [0x0c] = "update", [0x30] = "update", [0x80] = "update",
  [0x10] = "alarmlo", [0x34] = "alarmlo", [0x84] = "alarmlo",
  [0x14] = "alarmhi", [0x38] = "alarmhi", [0x88] = "alarmhi",
  [0x18] = "loadlo", [0x3c] = "loadlo", [0x8c] = "loadlo",
  [0x1c] = "loadhi", [0x40] = "loadhi", [0x90] = "loadhi",
  [0x20] = "load", [0x44] = "load", [0x94] = "load",
}

function timg.read(self, dev, offset, size)
  local reg = T_REG[offset]
  local ts = tg_timer(self, offset, false)
  if reg and ts then
    if reg == "config" then return ts.config
    elseif reg == "lo" then return ts.last_val & 0xffffffff
    elseif reg == "hi" then return ts.last_val >> 32
    elseif reg == "loadlo" then return ts.load_val & 0xffffffff
    elseif reg == "loadhi" then return ts.load_val >> 32
    elseif reg == "alarmlo" then return ts.alarm_val & 0xffffffff
    elseif reg == "alarmhi" then return ts.alarm_val >> 32
    end
    return 0
  end
  local w = self.wdt
  if offset == 0x48 then return w.config0
  elseif offset == 0x4c then return (w.prescale & 0xffff) << 16
  elseif offset >= 0x50 and offset <= 0x5c and offset % 4 == 0 then return u32(w.timeout[(offset - 0x50) // 4])
  elseif offset == 0x64 then return w.protect
  elseif offset == 0x68 then
    return ((self.cal_start and 1 or 0) << 31) | ((self.cal_max & 0x7fff) << 16) |
      ((self.cal_ready and 1 or 0) << 15) | ((self.cal_clk_sel & 3) << 13)
  elseif offset == 0x6c then return (self.cal_value & 0x1ffffff) << 7
  elseif offset == 0x98 then return self.int_ena
  elseif offset == 0x9c then return self.int_raw
  elseif offset == 0xa0 then return self.int_ena & self.int_raw
  end
  return 0
end

function timg.write(self, dev, offset, size, value)
  value = u32(value)
  local reg = T_REG[offset]
  local ts = tg_timer(self, offset, true)
  if reg and ts then
    if reg == "config" then
      ts.config = value
      tg_update_config(self, dev, ts, ns_now(self, dev))
    elseif reg == "update" then
      ts.last_val = tg_count(self, dev, ts, ns_now(self, dev))
    elseif reg == "loadlo" then ts.load_val = (ts.load_val & ~0xffffffff) | value
    elseif reg == "loadhi" then ts.load_val = (ts.load_val & 0xffffffff) | (value << 32)
    elseif reg == "load" then tg_reload(self, dev, ts, ns_now(self, dev))
    elseif reg == "alarmlo" then ts.alarm_val = (ts.alarm_val & ~0xffffffff) | value
    elseif reg == "alarmhi" then ts.alarm_val = (ts.alarm_val & 0xffffffff) | (value << 32)
    end
    return
  end
  local w = self.wdt
  local open = w.protect == WDT_KEY
  if offset == 0x48 then
    if open then w.config0 = value; wdt_update_config(self, dev, w) end
  elseif offset == 0x4c then
    if open then w.config1 = value; wdt_update_config(self, dev, w) end
  elseif offset >= 0x50 and offset <= 0x5c and offset % 4 == 0 then
    if open then w.timeout[(offset - 0x50) // 4] = value end
  elseif offset == 0x60 then
    if open then w.cur_stage = 0 end
  elseif offset == 0x64 then
    w.protect = value
  elseif offset == 0x68 then
    self.cal_start = (value >> 31) & 1 ~= 0
    self.cal_ready = (value >> 15) & 1 ~= 0
    self.cal_clk_sel = (value >> 13) & 3
    self.cal_max = (value >> 16) & 0x7fff
    tg_calibrate(self)
  elseif offset == 0x98 then
    self.int_ena = value
    tg_int_update(self, dev)
  elseif offset == 0xa4 then
    self.int_raw = self.int_raw & ~value
    tg_int_update(self, dev)
  end
end

M.timg = timg

---------------------------------------------------------------------------
-- efuse: hw/nvram/esp32_efuse.c. The eFuse "file" (idf.py qemu's 124-byte
-- image: BLK0's 7 words, BLK1-3's 8) is `blocks` (byte offset -> word);
-- programming writes it, and it outlives a reset as the file does. A
-- read operation (CMD 1 with CONF 0x5aa5, and every reset) loads the
-- registers from it; READ (CMD 2 with CONF 0x5a5a) writes it with
-- (WDATA & ~write-disabled) | the loaded registers. CMD reads the operation
-- until it completes, 100 ms later (the timer moved only earlier), when
-- INT_RAW gets its bit. Quirks kept: the write-disable bits come from
-- BLK0's *WDATA* word 0 (APPLY_DIS(wr, ...)), the read-disable bits from
-- the loaded word; INT_ST is updated only with the interrupt; STATUS and
-- DEC_STATUS read 0; a reset leaves the other registers as they were.
-- The flash encryption block's view of the eFuses (efuse_update) is not
-- needed: nothing here encrypts or decrypts.

local efuse = {}
local EF_N = 31

local function ef_read_op(self, dev, ns)
  self.cmd = 1
  for i = 0, EF_N - 1 do
    self.rd[i] = self.file[i]
    self.rd_dis[i] = 0
    self.wr_dis[i] = 0
  end
  local d0 = self.rd[0]
  for b = 1, 3 do
    if (d0 >> (15 + b)) & 1 ~= 0 then
      for i = 0, 7 do self.rd_dis[7 + (b - 1) * 8 + i] = 0xffffffff end
    end
  end
  if (d0 >> 19) & 1 ~= 0 then
    self.rd_dis[5] = self.rd_dis[5] | 0xf0000000   -- flash_crypt_config
    self.rd_dis[6] = self.rd_dis[6] | 0x3 | (1 << 10) -- coding_scheme, key_status
  end
  local w0 = self.wr[0]
  for b = 1, 3 do
    if (w0 >> (6 + b)) & 1 ~= 0 then
      for i = 0, 7 do self.wr_dis[7 + (b - 1) * 8 + i] = 0xffffffff end
    end
  end
  t_anticipate(self, dev, 0, ns + 100000000)
end

local function ef_program_op(self, dev, ns)
  self.cmd = 2
  for i = 0, EF_N - 1 do
    self.file[i] = (self.wr[i] & ~self.wr_dis[i] | self.rd[i]) & 0xffffffff
  end
  t_anticipate(self, dev, 0, ns + 100000000)
end

local function ef_irq(self, dev)
  self.int_st = self.int_ena & self.int_raw
  dev:irq(0, self.int_st ~= 0)
end

function efuse.create(dev, args)
  local self = {
    tick = math.tointeger(args.tick_ns) or 8,
    pend = {},
    file = {}, rd = {}, rd_dis = {}, wr = {}, wr_dis = {},
    clk = 0, conf = 0, cmd = 0, int_raw = 0, int_st = 0, int_ena = 0, dac = 0,
  }
  for i = 0, EF_N - 1 do
    self.file[i], self.rd[i], self.rd_dis[i], self.wr[i], self.wr_dis[i] = 0, 0, 0, 0, 0
  end
  for k, v in pairs(args.blocks or {}) do
    local off = math.tointeger(k) or tonumber(k)
    if off and off // 4 < EF_N then self.file[off // 4] = u32(math.tointeger(v) or 0) end
  end
  return self
end

function efuse.reset(self, dev, kind) ef_read_op(self, dev, ns_between(self, dev)) end

function efuse.tick(self, dev, key, clock)
  self.pend[0] = nil
  local cmd = self.cmd
  self.cmd = 0
  self.int_raw = self.int_raw | cmd
  ef_irq(self, dev)
end

-- The register file's word for an offset: (array, index), or nil.
local function ef_slot(self, offset)
  if offset < 0x1c then return "r", offset // 4 end
  if offset < 0x38 then return self.wr, (offset - 0x1c) // 4 end
  if offset < 0x98 then return "r", 7 + (offset - 0x38) // 4 end
  if offset < 0xf8 then return self.wr, 7 + (offset - 0x98) // 4 end
  return nil
end

function efuse.read(self, dev, offset, size)
  local a, i = ef_slot(self, offset)
  if a == "r" then return self.rd[i] & ~self.rd_dis[i] & 0xffffffff end
  if a then return a[i] end
  if offset == 0xf8 then return self.clk
  elseif offset == 0xfc then return self.conf
  elseif offset == 0x104 then return self.cmd
  elseif offset == 0x118 then return self.dac
  elseif offset == 0x108 then return self.int_raw
  elseif offset == 0x10c then return self.int_st
  elseif offset == 0x110 then return self.int_ena
  elseif offset == 0x1fc then return 0x16042600
  end
  return 0
end

function efuse.write(self, dev, offset, size, value)
  value = u32(value)
  local a, i = ef_slot(self, offset)
  if a == self.wr then self.wr[i] = value; return end
  if a then return end
  if offset == 0xf8 then self.clk = value
  elseif offset == 0xfc then self.conf = value
  elseif offset == 0x104 then
    if value & 1 ~= 0 and self.conf == 0x5aa5 then ef_read_op(self, dev, ns_now(self, dev)) end
    if value & 2 ~= 0 and self.conf == 0x5a5a then ef_program_op(self, dev, ns_now(self, dev)) end
  elseif offset == 0x118 then self.dac = value
  elseif offset == 0x110 then self.int_ena = value; ef_irq(self, dev)
  elseif offset == 0x114 then self.int_raw = self.int_raw & ~value; ef_irq(self, dev)
  end
end

M.efuse = efuse

---------------------------------------------------------------------------
-- sha: hw/misc/esp32_sha.c. TEXT (32 words at 0) is the message block and,
-- after LOAD, the state; START and CONTINUE for SHA-1 (+0x80), SHA-256
-- (+0x90), SHA-384 (+0xa0) and SHA-512 (+0xb0), then LOAD (+8); BUSY (+0xc)
-- reads 0. Quirks kept: START and CONTINUE byte-swap TEXT's first 16 (or
-- 32) words in place, so the message reads back swapped; SHA-384's LOAD
-- gives SHA-512's state (they share one); a CONTINUE without a START goes
-- on from the zero state (or the last).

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
local IV1 = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 }
local IV256 = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }
local IV384 = {
  0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
  0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
}
local IV512 = {
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

local function rotr(x, n) return ((x >> n) | (x << (32 - n))) & 0xffffffff end
local function rotl(x, n) return ((x << n) | (x >> (32 - n))) & 0xffffffff end
local function rotr64(x, n) return (x >> n) | (x << (64 - n)) end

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
  for i, v in ipairs({ a, b, c, d, e, f, g, h }) do st[i] = (st[i] + v) & 0xffffffff end
end

-- 64-bit words: Lua's integers wrap as uint64_t does.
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
  for i, v in ipairs({ a, b, c, d, e, f, g, h }) do st[i] = st[i] + v end
end

local function copy(t) local r = {}; for i, v in ipairs(t) do r[i] = v end; return r end

function sha.create(dev, args)
  local self = { text = {}, sha1 = { 0, 0, 0, 0, 0 }, sha256 = { 0, 0, 0, 0, 0, 0, 0, 0 },
    sha512 = { 0, 0, 0, 0, 0, 0, 0, 0 } }
  for i = 0, 31 do self.text[i] = 0 end
  return self
end

-- No reset: the fork's SHA has none.
function sha.reset(self, dev, kind) end

local function swap_text(self, n)
  local w = {}
  for i = 0, n - 1 do
    self.text[i] = bswap32(self.text[i])
    w[i + 1] = bswap32(self.text[i]) -- the message word, big-endian
  end
  return w
end

local function words64(w32)
  local w = {}
  for i = 1, 16 do w[i] = (w32[2 * i - 1] << 32) | w32[2 * i] end
  return w
end

function sha.read(self, dev, offset, size)
  if offset < 0x80 then return self.text[offset // 4] end
  return 0
end

function sha.write(self, dev, offset, size, value)
  value = u32(value)
  if offset < 0x80 then self.text[offset // 4] = value; return end
  if offset == 0x80 or offset == 0x84 then
    if offset == 0x80 then self.sha1 = copy(IV1) end
    sha1_compress(self.sha1, swap_text(self, 16))
  elseif offset == 0x90 or offset == 0x94 then
    if offset == 0x90 then self.sha256 = copy(IV256) end
    sha256_compress(self.sha256, swap_text(self, 16))
  elseif offset == 0xa0 or offset == 0xa4 or offset == 0xb0 or offset == 0xb4 then
    if offset == 0xa0 then self.sha512 = copy(IV384) elseif offset == 0xb0 then self.sha512 = copy(IV512) end
    sha512_compress(self.sha512, words64(swap_text(self, 32)))
  elseif offset == 0x88 then
    for i = 0, 4 do self.text[i] = self.sha1[i + 1] end
  elseif offset == 0x98 then
    for i = 0, 7 do self.text[i] = self.sha256[i + 1] end
  elseif offset == 0xa8 or offset == 0xb8 then
    for i = 0, 7 do
      self.text[2 * i] = (self.sha512[i + 1] >> 32) & 0xffffffff
      self.text[2 * i + 1] = self.sha512[i + 1] & 0xffffffff
    end
  end
end

M.sha = sha

---------------------------------------------------------------------------
-- rng: hw/misc/esp32_rng.c, one word: a random number at every read. The
-- fork's is qemu_guest_getrandom_nofail (the host's entropy, no two runs
-- alike); here it is esp32c3.lua's fixed sequence (the oracle's rand(): a
-- 64-bit LCG from 1, bits 33-63), carried across resets.

--
-- With `seed` (the fork run with -seed SEED: util/guest-random.c's
-- deterministic mode), it is that sequence instead: glib's GRand (MT19937,
-- g_rand_new_with_seed_array) seeded with SEED's two 32-bit halves gives,
-- by its first two g_rand_int, the 64-bit seed qemu_init_vcpu draws for the
-- PRO_CPU; the single TCG thread (-icount) seeds its own GRand with those
-- two words, and each read is its next g_rand_int (checked on the fork:
-- -seed 1 reads 0x0750f6eb, 0x87c66108, 0x18ef1602, ...).

local rng = {}

local function mt_new(key)
  local mt = { [0] = 19650218 }
  for i = 1, 623 do
    local p = mt[i - 1]
    mt[i] = (1812433253 * (p ~ (p >> 30)) + i) & 0xffffffff
  end
  local i, j, n = 1, 0, #key
  for _ = 1, math.max(624, n) do
    local p = mt[i - 1]
    mt[i] = ((mt[i] ~ ((p ~ (p >> 30)) * 1664525)) + key[j + 1] + j) & 0xffffffff
    i, j = i + 1, j + 1
    if i >= 624 then mt[0] = mt[623]; i = 1 end
    if j >= n then j = 0 end
  end
  for _ = 1, 623 do
    local p = mt[i - 1]
    mt[i] = ((mt[i] ~ ((p ~ (p >> 30)) * 1566083941)) - i) & 0xffffffff
    i = i + 1
    if i >= 624 then mt[0] = mt[623]; i = 1 end
  end
  mt[0] = 0x80000000
  return { mt = mt, i = 624 }
end

local function mt_next(g)
  local mt = g.mt
  if g.i >= 624 then
    for k = 0, 623 do
      local y = (mt[k] & 0x80000000) | (mt[(k + 1) % 624] & 0x7fffffff)
      mt[k] = mt[(k + 397) % 624] ~ (y >> 1) ~ ((y & 1 ~= 0) and 0x9908b0df or 0)
    end
    g.i = 0
  end
  local y = mt[g.i]
  g.i = g.i + 1
  y = y ~ (y >> 11)
  y = y ~ ((y << 7) & 0x9d2c5680)
  y = y ~ ((y << 15) & 0xefc60000)
  return (y ~ (y >> 18)) & 0xffffffff
end

function rng.create(dev, args)
  local seed = math.tointeger(args.seed)
  if seed then
    local main = mt_new({ seed & 0xffffffff, (seed >> 32) & 0xffffffff })
    local lo = mt_next(main)
    local hi = mt_next(main)
    return { grand = mt_new({ lo, hi }) }
  end
  return { rnd = 1 }
end

function rng.reset(self, dev, kind) end

function rng.read(self, dev, offset, size)
  if self.grand then return mt_next(self.grand) end
  self.rnd = self.rnd * 6364136223846793005 + 1442695040888963407
  return (self.rnd >> 33) & 0x7fffffff
end

function rng.write(self, dev, offset, size, value) end

M.rng = rng

---------------------------------------------------------------------------
-- flash_enc: hw/misc/esp32_flash_enc.c's registers: BUFFER_0-7, START
-- (sets DONE), ADDRESS, DONE (cleared by writing 0; a reset clears it).
-- The AES-256 with the address-tweaked BLK1 key that START computes is
-- used only by SPI program operations while DPORT enables encryption,
-- which the core does not report and this boot does not do: not computed.

local flash_enc = {}

function flash_enc.create(dev, args)
  local self = { buffer = {}, address = 0, done = false }
  for i = 0, 7 do self.buffer[i] = 0 end
  return self
end

function flash_enc.reset(self, dev, kind) self.done = false end

function flash_enc.read(self, dev, offset, size)
  if offset == 0x28 then return self.done and 1 or 0 end
  return 0
end

function flash_enc.write(self, dev, offset, size, value)
  value = u32(value)
  if offset <= 0x1c then self.buffer[offset // 4] = value
  elseif offset == 0x20 then self.done = true
  elseif offset == 0x24 then self.address = value
  elseif offset == 0x28 then
    if value & 1 == 0 then self.done = false end
  end
end

M.flash_enc = flash_enc

return { name = "esp32", models = M }
