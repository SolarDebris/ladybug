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
--           With `psram` (a size: the fork's -m), hw/misc/ssi_psram.c on
--           CS1 too (`"octal": true` for its octal mode): MISC's CS0_DIS
--           and CS1_DIS choose the chips a transaction reaches, each chip's
--           select line changing as the fork's (PLAN.md M29, CV-2).
--
-- PSRAM (extmem and spi with `psram`): the chip's storage is shared by the
-- two, by 64 KiB page; a window page the MMU maps to PSRAM (entry bit 15,
-- read/write as the fork's IOMMU gives it, valid or not) is RAM in the
-- machine (esp32s3-psram.json's "dcache" is "ram"), loaded from the page
-- when the entry is written and stored back to it when the entry changes
-- again or SPI1 reads the chip there.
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
local C3MOD = require("esp32c3")
local C3 = C3MOD.models
local M25P80 = C3MOD.m25p80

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
-- PSRAM: the storage (by 64 KiB page, nil while zero) and the window pages
-- that map each page, shared by extmem and spi.

local PSRAM_PAGE = 0x10000
-- The extmem instance's `self` (ps_pages: page -> bytes; ps_mapped: page ->
-- {window page -> true}), its dev and its window: only `self`'s identity
-- survives a snapshot's restore, so the tables are looked up through it.
local PS_OWNER, PS_DEV, PS_WINDOW = nil, nil, 0

-- The store's page `p` up to date with the window pages that map it.
local function psram_pull(p)
  local w = PS_OWNER and PS_OWNER.ps_mapped[p]
  if w then
    for v in pairs(w) do
      PS_OWNER.ps_pages[p] = PS_DEV:mem_read(PS_WINDOW + v * PSRAM_PAGE, PSRAM_PAGE)
      return
    end
  end
end

-- The window pages that map page `p` loaded from the store.
local function psram_push(p)
  local w = PS_OWNER and PS_OWNER.ps_mapped[p]
  if w then
    local b = PS_OWNER.ps_pages[p] or string.rep("\0", PSRAM_PAGE)
    for v in pairs(w) do PS_DEV:mem_write(PS_WINDOW + v * PSRAM_PAGE, b) end
  end
end

local function psram_byte(p, off)
  local pg = PS_OWNER and PS_OWNER.ps_pages[p]
  return pg and pg:byte(off + 1) or 0
end

-- hw/misc/ssi_psram.c: the chip's transfer and select, quad or octal.
local PS_IDLE, PS_CMD_LSB, PS_CMD_READY, PS_ADDR0, PS_ADDR1, PS_ADDR2, PS_DUMMY, PS_PROC, PS_READ_ID =
  0, 1, 2, 3, 4, 5, 6, 7, 8
local PS_EID = { [2] = 0x00, [4] = 0x21, [8] = 0x40, [16] = 0x6a, [32] = 0x8e }

local function ps_is_write(c) return c == 0x02 or c == 0x38 or c == 0x8080 or c == 0xa0a0 end
local function ps_is_read(c)
  return c == 0x03 or c == 0x0b or c == 0xeb or c == 0x0000 or c == 0x2020
end

local function ps_new(size, octal)
  local c = { size = size, octal = octal, state = PS_IDLE, command = -1, addr = 0, count = 0, dummy = 0,
    touched = {} }
  if octal then
    local mb = size >> 20
    local density = ({ [4] = 1, [8] = 3, [16] = 5, [32] = 7, [64] = 6 })[mb] or 0
    c.mr0 = (0 << 5) | (2 << 2) | 1
    c.mr1 = 0x0d
    c.mr2 = 0x80 | (2 << 3) | (density & 7)
    c.mr3 = 0x20
    c.mr4 = 2 << 4
    c.mr8 = (1 << 2) | 1
  end
  return c
end

-- psram_wrap_addr, then a byte of the store; pulled from the window first.
local function ps_addr(c, off) return (c.addr + off) % c.size end
local function ps_read_data(c, off)
  local a = ps_addr(c, off)
  local p = a // PSRAM_PAGE
  if not c.touched[p] then psram_pull(p); c.touched[p] = true end
  return psram_byte(p, a % PSRAM_PAGE)
end
local function ps_write_data(c, off, v)
  local a = ps_addr(c, off)
  local p = a // PSRAM_PAGE
  if not c.touched[p] then psram_pull(p); c.touched[p] = true end
  if not PS_OWNER then return end
  local pg = PS_OWNER.ps_pages[p] or string.rep("\0", PSRAM_PAGE)
  local o = a % PSRAM_PAGE
  PS_OWNER.ps_pages[p] = pg:sub(1, o) .. string.char(v & 0xff) .. pg:sub(o + 2)
  c.dirty = c.dirty or {}
  c.dirty[p] = true
end

local function ps_quad_write(c, v)
  local st = c.state
  if st == PS_IDLE then
    if v == 0x9f then c.count = 0; return PS_READ_ID end
    if v == 0x02 or v == 0x38 or v == 0x03 or v == 0x0b or v == 0xeb then
      c.command = v; c.count = 0; return PS_CMD_READY
    end
    return st
  elseif st == PS_CMD_READY then c.addr = v; return PS_ADDR0
  elseif st == PS_ADDR0 then c.addr = (c.addr << 8) | v; return PS_ADDR1
  elseif st == PS_ADDR1 then c.addr = (c.addr << 8) | v; return PS_PROC
  elseif st == PS_PROC then
    if ps_is_write(c.command) then ps_write_data(c, c.count, v); c.count = c.count + 1 end
    return st
  end
  c.count = c.count + 1
  return st
end

local function ps_quad_read(c)
  if c.state == PS_READ_ID then
    local id = { 0, 0, 0, 0, 0xff, 0x5d, PS_EID[c.size >> 20] or 0xff, 0xaa, 0xbb, 0xcc, 0xdd, 0xee }
    return id[c.count + 1] or 0
  elseif c.state == PS_PROC and ps_is_read(c.command) then
    local r = ps_read_data(c, c.count)
    c.count = c.count + 1
    return r
  end
  return 0
end

local PS_OCT_CMDS = { [0x4040] = true, [0xc0c0] = true, [0x0000] = true, [0x8080] = true, [0x2020] = true,
  [0xa0a0] = true }
local PS_MR_PAIRS = { [0] = { "mr0", "mr1" }, [1] = { "mr1", "mr2" }, [2] = { "mr2", "mr3" },
  [3] = { "mr3", "mr4" }, [4] = { "mr4", "mr8" }, [8] = { "mr8", "mr0" } }

local function ps_octal_read(c)
  if c.state == PS_PROC and c.command == 0x4040 then
    local pair = PS_MR_PAIRS[c.addr & 0xff]
    local r = 0
    if pair then r = c[pair[(c.count % 2) + 1]] end
    c.count = c.count + 1
    return r
  elseif c.state == PS_PROC and ps_is_read(c.command) then
    local r = ps_read_data(c, c.count)
    c.count = c.count + 1
    return r
  end
  return 0
end

local function ps_octal_write(c, v)
  local st = c.state
  if st == PS_IDLE then c.command = v; return PS_CMD_LSB
  elseif st == PS_CMD_LSB then
    c.command = c.command | (v << 8)
    return PS_OCT_CMDS[c.command] and PS_CMD_READY or PS_IDLE
  elseif st == PS_CMD_READY then c.addr = v; return PS_ADDR0
  elseif st == PS_ADDR0 then c.addr = (c.addr << 8) | v; return PS_ADDR1
  elseif st == PS_ADDR1 then c.addr = (c.addr << 8) | v; return PS_ADDR2
  elseif st == PS_ADDR2 then
    c.addr = ((c.addr << 8) | v) & 0xffffffff
    if c.command == 0x4040 or ps_is_write(c.command) then c.dummy = 1; return PS_DUMMY
    elseif c.command == 0xc0c0 then return PS_PROC end
    c.dummy = 3
    return PS_DUMMY
  elseif st == PS_DUMMY then
    c.dummy = c.dummy - 1
    return (c.dummy == 0) and PS_PROC or st
  elseif st == PS_PROC then
    if c.command == 0xc0c0 and c.count == 0 then
      if c.addr == 0 then c.mr0 = v elseif c.addr == 4 then c.mr4 = v elseif c.addr == 8 then c.mr8 = v end
      c.count = c.count + 1
    elseif ps_is_write(c.command) then
      ps_write_data(c, c.count, v)
      c.count = c.count + 1
    end
  end
  return st
end

-- psram_transfer: the state set after the read side.
local function ps_transfer(c, v)
  local nxt, r
  if c.octal then
    nxt = ps_octal_write(c, v)
    r = ps_octal_read(c)
  else
    nxt = ps_quad_write(c, v)
    r = ps_quad_read(c)
  end
  c.state = nxt
  return r
end

-- psram_cs on the select line's level: low starts a transaction afresh;
-- the pages it wrote go out to the window when it ends.
local function ps_set_cs(c, level)
  if level == 0 then
    c.state, c.count, c.command, c.addr, c.dummy = PS_IDLE, 0, -1, 0xffffffff, 0
  else
    for p in pairs(c.dirty or {}) do psram_push(p) end
    c.dirty = nil
  end
  c.touched = {}
end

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
  if args.psram then
    -- The PSRAM chip's storage (PLAN.md M29, CV-2): see the header.
    self.psram = math.tointeger(args.psram)
    self.ps_pages, self.ps_mapped = {}, {}
    PS_OWNER, PS_DEV, PS_WINDOW = self, dev, self.window
  end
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

-- What entry `e`'s window page shows: a flash page, or with PSRAM a page of
-- the chip (zero past its end, where the fork's PSRAM space ends).
local function entry_bytes(self, dev, e)
  if self.psram and e & PSRAM ~= 0 then
    local p = e & PAGE_MASK
    if (p + 1) * PAGE > self.psram then return ZERO end
    psram_pull(p)
    return self.ps_pages[p] or ZERO
  end
  return page_bytes(self, dev, e & PAGE_MASK)
end

-- The window's pages that read physical page `p` (or any, `p` nil) again;
-- with PSRAM, the flash pages only.
local function refresh(self, dev, p)
  for v = 0, X_NMMU - 1 do
    local e = self.mmu[v]
    if (p == nil or (e & PAGE_MASK) == p) and not (self.psram and e & PSRAM ~= 0) then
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
    if self.psram and old & PSRAM ~= 0 then
      -- The window page goes back to the chip's storage.
      local op = old & PAGE_MASK
      local m = self.ps_mapped[op]
      if m and m[v] then
        self.ps_pages[op] = dev:mem_read(self.window + v * PAGE, PAGE)
        m[v] = nil
        if next(m) == nil then self.ps_mapped[op] = nil end
      end
    end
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
    dev:mem_write(self.window + v * PAGE, entry_bytes(self, dev, e))
    if self.psram and e & PSRAM ~= 0 and ((e & PAGE_MASK) + 1) * PAGE <= self.psram then
      local m = self.ps_mapped[e & PAGE_MASK] or {}
      m[v] = true
      self.ps_mapped[e & PAGE_MASK] = m
    end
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
  if args.psram then
    self.bus = true
    self.ps = ps_new(math.tointeger(args.psram), args.octal == true)
    -- Both chips' select lines, low (selected) until the first transaction.
    self.cs = { [0] = 0, [1] = 0 }
  end
  return self
end

-- A select line's level: the chip's set_cs when it changes (ssi_cs_default).
local function set_line(self, dev, i, level)
  if self.cs[i] == level then return end
  self.cs[i] = level
  if i == 0 then
    if level == 1 then M25P80.deselect(self, dev, self.flash) end
  else
    ps_set_cs(self.ps, level)
  end
end

-- esp32s3_spi_txrx_buffer over every selected chip, their answers or-ed
-- (ssi_transfer); the received byte is stored as the fork's quirk does.
local function bus_txrx(self, dev, buf, tx_bytes, rx_bytes)
  if self.cs[1] == 1 and self.cs[0] == 0 then
    return M25P80.txrx(self, dev, self.flash, buf, tx_bytes, rx_bytes)
  end
  local n = math.max(tx_bytes, rx_bytes)
  for i = 0, n - 1 do
    local byte = 0
    if 0 < tx_bytes then byte = buf[i] or 0 end
    local r = 0
    if self.cs[0] == 0 then r = r | M25P80.transfer8(self, dev, self.flash, byte) end
    if self.cs[1] == 0 then r = r | ps_transfer(self.ps, byte) end
    if byte < rx_bytes then buf[i] = r & 0xff end
  end
end

local function bytes_of(v, n)
  local t = {}
  for i = 0, n - 1 do t[i] = (v >> (8 * i)) & 0xff end
  return t
end

-- esp32s3_spi_perform_transaction with both chips.
C3MOD.hooks.bus_perform = function(self, dev, t)
  set_line(self, dev, 0, (self.misc & 1 == 0) and 0 or 1)
  set_line(self, dev, 1, (self.misc & 2 == 0) and 0 or 1)
  bus_txrx(self, dev, bytes_of(t.cmd, 4), t.cmd_bytes, 0)
  bus_txrx(self, dev, bytes_of(t.addr, 4), t.addr_bytes, 0)
  for _ = 1, t.dummy_bytes or 0 do bus_txrx(self, dev, { [0] = 0 }, 1, 0) end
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
  bus_txrx(self, dev, buf, t.tx_bytes or 0, t.rx_bytes or 0)
  if t.data == "rd_st" then
    self.rd_st = buf[0] | (buf[1] << 8) | (buf[2] << 16) | (buf[3] << 24)
  else
    for i = 0, 15 do
      self.w[i] = buf[4 * i] | (buf[4 * i + 1] << 8) | (buf[4 * i + 2] << 16) | (buf[4 * i + 3] << 24)
    end
  end
  set_line(self, dev, 0, 1)
  set_line(self, dev, 1, 1)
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
