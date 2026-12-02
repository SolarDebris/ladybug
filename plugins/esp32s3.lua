-- esp32s3.lua -- the ESP32-S3's peripherals as Espressif's QEMU fork models
-- them (github.com/espressif/qemu, esp-develop-9.2.2-20261109:
-- hw/xtensa/esp32s3.c and the devices it creates), for machines/esp32s3.json
-- (PLAN.md M23, ESP-3): what differs from the ESP32-C3's IP. Each model is
-- the fork's device reduced to what its read and write callbacks do; the
-- interrupt matrix and RTC_CNTL are in the core
-- (src/arch/xtensa/esp32s3.zig), and a model's interrupt line n is mapped
-- to its matrix source by the machine file's "irq"/"irqs".
--
-- Models here:
--   io      the fork's catch-all I/O region (esp32s3_io_read/write: reads 0
--           but I2C_MST_ANA_CONF0's BBPLL_CAL_DONE; writes ignored), the
--           unimplemented devices (create_unimplemented_device) and the USB
--           serial JTAG (esp32c3_jtag.c: reads 0); `offset` is the piece's
--           distance from 0x60000000. With `ram` (APB_CTRL's 0x400 bytes
--           the fork makes RAM): a word store, its initial words from it.
--   regs    a register file that keeps what is written and no reset
--           (esp32s3_pms.c, the permission controller).
--   system  hw/xtensa/esp32s3_clk.c: SYSTEM's clock registers, the APP_CPU's
--           boot address (CORE_1_CONTROL_1) and the CPU-to-CPU interrupts
--           (lines 0-3: sources 79-82).
--   extmem  hw/misc/esp32s3_cache.c: the cache's registers and its MMU (512
--           entries at +0x1000, each a 64 KiB page of the 32 MiB window at
--           `window`, which the ICACHE window aliases), a translation into a
--           RAM copy of the flash: a valid entry that changes reloads its
--           page there from the flash, an invalidated one fills the page it
--           pointed at with 0xdeadbeef, and every entry reads what its page
--           holds -- the window is kept as that view. A page loaded from
--           the flash (the fork's blk_pread) kicks every core, as the block
--           layer's completion does under -icount.
--   spi     hw/ssi/esp32s3_spi.c: plugins/esp32c3.lua's SPI1 and flash chip
--           with the S3's differences (no write-buffer mode byte; MISC,
--           CACHE_FCTRL, FSM, DDR_CTRL, CLOCK_GATE kept as written).
--
-- From plugins/esp32c3.lua (the same IP): uart (esp32s3_uart.c is
-- esp32c3_uart.c's changes to esp32_uart.c), gpio (the strap: SPI boot,
-- 0x4), efuse (esp_efuse.c), timg (esp_timg.c; the S3's T1 is not
-- modelled), systimer (`"s3": true`); and the crypto blocks (PLAN.md M29,
-- CV-2), the C3's with the S3's sizes: sha (the SHA-512 family too), aes,
-- rsa and ds (`"blk": 512`), hmac, gdma (`"s3": true`, esp32s3_gdma.c's
-- map) -- named from that one script file in the machine, so that they
-- find each other. From plugins/esp32.lua: rng (QEMU's guest random source
-- under -seed 1, at WDEV_RND_REG).

local M = {}
local C3 = require("esp32c3").models

local function u32(v) return v & 0xffffffff end

---------------------------------------------------------------------------
-- io

local io = {}

function io.create(dev, args)
  local self = { offset = math.tointeger(args.offset) or 0, ram = nil }
  if args.ram then
    self.ram = {}
    for k, v in pairs(args.ram) do self.ram[math.tointeger(k)] = math.tointeger(v) end
  end
  return self
end

function io.reset(self, dev, kind) end

function io.read(self, dev, offset, size)
  if self.ram then
    local w = self.ram[offset & ~3] or 0
    local v = w >> ((offset & 3) * 8)
    if size < 4 then v = v & ((1 << (size * 8)) - 1) end
    return v
  end
  -- I2C_MST_ANA_CONF0: BBPLL calibration done.
  if 0x60000000 + self.offset + offset == 0x6000e040 then return 1 << 24 end
  return 0
end

function io.write(self, dev, offset, size, value)
  if not self.ram then return end
  local a = offset & ~3
  local sh = (offset & 3) * 8
  local mask = (size >= 4) and 0xffffffff or (((1 << (size * 8)) - 1) << sh)
  self.ram[a] = ((self.ram[a] or 0) & ~mask & 0xffffffff) | ((value << sh) & mask)
end

M.io = io

---------------------------------------------------------------------------
-- regs

local regs = {}

function regs.create(dev, args) return { r = {} } end
function regs.reset(self, dev, kind) end
function regs.read(self, dev, offset, size) return self.r[offset & ~3] or 0 end
function regs.write(self, dev, offset, size, value) self.r[offset & ~3] = u32(value) end

M.regs = regs

---------------------------------------------------------------------------
-- system

local system = {}

local function system_reset(self)
  -- PRE_DIV_CNT 1, SOC_CLK_SEL PLL, CLK_XTAL_FREQ 40, CLK_DIV_EN.
  self.sysclk = 1 | (1 << 10) | (40 << 12) | (1 << 19)
  -- CPUPERIOD_SEL 80 MHz, PLL_FREQ_SEL 480 MHz: both 0.
  self.cpuperconf = 0
  self.bt_lpck_div_int = 0xff
  self.bt_lpck_div_frac = 0x02001001
  self.levels = 0
end

function system.create(dev, args)
  local self = { app_cpu_addr = 0, enc_dec = 0 }
  system_reset(self)
  return self
end

-- esp32s3_clock_reset_hold: the boot address and the encryption control
-- are not reset.
function system.reset(self, dev, kind)
  system_reset(self)
  for i = 0, 3 do dev:irq(i, false) end
end

function system.read(self, dev, offset, size)
  if offset == 0x004 then return self.app_cpu_addr end
  if offset == 0x010 then return self.cpuperconf end
  if offset == 0x060 then return self.sysclk end
  if offset == 0x028 then return self.bt_lpck_div_int end
  if offset == 0x02c then return self.bt_lpck_div_frac end
  if offset >= 0x030 and offset <= 0x03c and offset % 4 == 0 then
    return (self.levels >> ((offset - 0x030) // 4)) & 1
  end
  if offset == 0x04c then return self.enc_dec end
  return 0
end

function system.write(self, dev, offset, size, value)
  value = u32(value)
  if offset == 0x004 then
    self.app_cpu_addr = value
  elseif offset >= 0x030 and offset <= 0x03c and offset % 4 == 0 then
    local i = (offset - 0x030) // 4
    if value & 1 ~= 0 then
      self.levels = self.levels | (1 << i)
      dev:irq(i, true)
    else
      self.levels = self.levels & ~(1 << i)
      dev:irq(i, false)
    end
  elseif offset == 0x04c then
    self.enc_dec = value
  elseif offset == 0x028 then
    self.bt_lpck_div_int = value & 0xfff
  elseif offset == 0x02c then
    self.bt_lpck_div_frac = value & 0x1fffffff
  end
end

M.system = system

---------------------------------------------------------------------------
-- extmem

local extmem = {}

local X_DCTRL, X_DCTRL1, X_ICTRL, X_ICTRL1 = 0x000, 0x004, 0x060, 0x064
local X_DSYNC, X_ISYNC = 0x028, 0x088
local X_DPRELOAD, X_IPRELOAD = 0x040, 0x094
local X_DAUTOLOAD, X_IAUTOLOAD = 0x04c, 0x0a0
local X_STATE, X_DFREEZE, X_IFREEZE = 0x130, 0x150, 0x154
local X_MMU, X_NMMU, PAGE = 0x1000, 512, 0x10000
local PAGE_MASK, INVALID, PSRAM = 0x3fff, 1 << 14, 1 << 15

local DEADBEEF = string.rep(string.pack("<I4", 0xdeadbeef), PAGE // 4)
local ZERO = string.rep("\0", PAGE)

local function extmem_reset(self)
  self.regs = {}
  for i = 0, 127 do self.regs[i] = 0 end
  -- The entries become invalid; each keeps its page number, which the
  -- translation still uses.
  for i = 0, X_NMMU - 1 do self.mmu[i] = self.mmu[i] | INVALID end
  self.regs[X_IAUTOLOAD // 4] = 1 << 3
  self.regs[X_IPRELOAD // 4] = 1 << 1
  self.regs[X_DAUTOLOAD // 4] = 1 << 3
  self.regs[X_DPRELOAD // 4] = 1 << 1
  self.dcache_enable, self.icache_enable = 0, 0
end

function extmem.create(dev, args)
  local self = {
    flash_base = math.tointeger(args.flash) or 0x70000000,
    flash_size = math.tointeger(args.flash_size) or (4 << 20),
    window = math.tointeger(args.window) or 0x3c000000,
    mmu = {},
    -- What the RAM copy of the flash holds, by page: "flash" (loaded),
    -- "dead" (0xdeadbeef) or nil (zero, as it starts).
    phys = {},
  }
  for i = 0, X_NMMU - 1 do self.mmu[i] = 0 end
  extmem_reset(self)
  return self
end

function extmem.reset(self, dev, kind) extmem_reset(self) end

local function page_bytes(self, dev, p)
  local st = self.phys[p]
  if st == "dead" then return DEADBEEF end
  if st == "flash" and (p + 1) * PAGE <= self.flash_size then
    return dev:mem_read(self.flash_base + p * PAGE, PAGE) or ZERO
  end
  return ZERO
end

-- The window's pages that read physical page `p` (or any, `p` nil) again.
local function refresh(self, dev, p)
  for v = 0, X_NMMU - 1 do
    local e = self.mmu[v]
    if p == nil or (e & PAGE_MASK) == p then
      dev:mem_write(self.window + v * PAGE, page_bytes(self, dev, e & PAGE_MASK))
    end
  end
end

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
  if offset == X_DCTRL or offset == X_DCTRL1 then return self.dcache_enable end
  if offset == X_ICTRL or offset == X_ICTRL1 then return self.icache_enable end
  if offset == X_DSYNC then
    self.regs[X_DSYNC // 4] = self.regs[X_DSYNC // 4] | (1 << 3)
    return check_and_reset(self, offset, 1, 2)
  end
  if offset == X_ISYNC then return check_and_reset(self, offset, 1, 2) end
  if offset == X_DAUTOLOAD or offset == X_IAUTOLOAD then return check_and_reset(self, offset, 1 << 2, 1 << 3) end
  if offset == X_DPRELOAD or offset == X_IPRELOAD then return check_and_reset(self, offset, 1, 2) end
  if offset == X_DFREEZE or offset == X_IFREEZE then return self.regs[offset // 4] end
  if offset == X_STATE then return 1 | (1 << 12) end
  if offset >= X_MMU and offset <= X_MMU + 0x800 then
    return self.mmu[(offset - X_MMU) // 4] or 0
  end
  return 0
end

function extmem.write(self, dev, offset, size, value)
  value = u32(value)
  if offset < 0x200 then
    local i = offset // 4
    if offset == X_DCTRL or offset == X_DCTRL1 then
      self.dcache_enable = value & 1
    elseif offset == X_ICTRL or offset == X_ICTRL1 then
      self.icache_enable = value & 1
    elseif offset == X_DFREEZE or offset == X_IFREEZE then
      if value & 1 ~= 0 then self.regs[i] = self.regs[i] | 4 else self.regs[i] = self.regs[i] & ~4 end
    else
      self.regs[i] = value
    end
  elseif offset >= X_MMU and offset < X_MMU + 0x800 then
    local v = (offset - X_MMU) // 4
    local e = value & 0xffff
    local old = self.mmu[v]
    if e == old then return end
    -- The former page is cleared only by an invalidation; a valid flash
    -- entry reloads its page.
    local touched = {}
    if e & INVALID ~= 0 and old & PSRAM == 0 then
      self.phys[old & PAGE_MASK] = "dead"
      touched[old & PAGE_MASK] = true
    end
    if e & INVALID == 0 and e & PSRAM == 0 then
      self.phys[e & PAGE_MASK] = "flash"
      touched[e & PAGE_MASK] = true
    end
    self.mmu[v] = e
    for p in pairs(touched) do refresh(self, dev, p) end
    dev:mem_write(self.window + v * PAGE, page_bytes(self, dev, e & PAGE_MASK))
    -- The page's blk_pread completes through the block layer's thread pool,
    -- whose bottom half kicks every vCPU (icount_notify_exit): the running
    -- core's turn, and the round, end after this store.
    if e & INVALID == 0 and e & PSRAM == 0 then dev:notify_event("all") end
  end
end

M.extmem = extmem

---------------------------------------------------------------------------
-- spi: plugins/esp32c3.lua's, with the S3's registers

local spi = {}
local S3REGS = { [0x034] = "misc", [0x03c] = "cache_fctrl", [0x054] = "fsm", [0x0e0] = "ddr_ctrl", [0x0e8] = "clock_gate" }

function spi.create(dev, args)
  local self = C3.spi.create(dev, args)
  self.misc, self.cache_fctrl, self.fsm, self.ddr_ctrl, self.clock_gate = 0, 0, 0, 0, 0
  -- CS0 on, CS1 (PSRAM) off.
  self.misc = (self.misc & ~3) | 2
  return self
end

function spi.reset(self, dev, kind)
  C3.spi.reset(self, dev, kind)
  self.misc = (self.misc & ~3) | 2
end

function spi.read(self, dev, offset, size)
  local r = S3REGS[offset]
  if r then return self[r] end
  return C3.spi.read(self, dev, offset, size)
end

function spi.write(self, dev, offset, size, value)
  local r = S3REGS[offset]
  if r then self[r] = u32(value); return end
  if offset == 0 then
    -- No write-buffer mode byte on the S3: RD_STATUS's WB_MODE_EN does
    -- nothing here.
    local wb = self.rd_st & (1 << 27)
    self.rd_st = self.rd_st & ~(1 << 27)
    C3.spi.write(self, dev, offset, size, value)
    self.rd_st = self.rd_st | wb
    return
  end
  C3.spi.write(self, dev, offset, size, value)
end

M.spi = spi

return { name = "esp32s3", models = M }
