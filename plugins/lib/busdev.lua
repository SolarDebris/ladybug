-- busdev.lua: devices on an I2C or SPI bus (PLAN.md M28 IO-2), for the
-- library's bus controllers (stm32.lua's i2c and spi, nrf.lua's twim and
-- spim) to attach. `require("busdev")` from a controller's script.
--
-- A device is a plain table -- its state, which the controller keeps in its
-- own `self.devices`, so it is snapshotted with the controller -- made by
-- busdev.devices(args.devices, dev, opts), busdev.new(spec, dev, opts) for
-- each entry of the controller's args.devices:
--
--   { "type": "at24c",   "addr": "0x50", "size": 4096, "file": "eeprom" }
--   { "type": "spinor",  "cs": "PA4", "size": "4M", "jedec": "0xef4016", "file": "flash" }
--   { "type": "sensor",  "addr": "0x48", "width": 2,
--     "regs": { "0x01": "0x60a0" },
--     "seq":  { "0x00": ["0x1900", "0x1910", "0x1920"] },
--     "ramp": { "0x02": { "from": 0, "step": 1, "every": 100000, "max": "0xffff" } } }
--   { "type": "ssd1306", "addr": "0x3c", "height": 64, "file": "fb" }
--
-- `file` names one of the controller's host files (the machine file's
-- "files"): the EEPROM's and flash's contents (write-back if the file is
-- writable, else the device's writes stay in the run), the display's image
-- (PNG, or PBM with "format": "pbm"; rewritten at every frame). Without
-- a file the EEPROM and flash are erased (0xff) memory of their own.
--
-- The controller calls, with its `dev` for the host files:
--   I2C: busdev.i2c_start(d, dev, read) -> ack;  busdev.i2c_write(d, dev, byte) -> ack
--        busdev.i2c_read(d, dev) -> byte;          busdev.i2c_stop(d, dev)
--        busdev.i2c_match(d, addr7) -> is this address the device's
--   SPI: busdev.spi_select(d, dev, on);  busdev.spi_xfer(d, dev, byte, dc) -> byte
--        (dc: the D/C pin's level, for a display on SPI)
--
-- Typed fuzzing (PLAN.md M33 FT-5, docs/devices.md): a spec's "fuzz": true
-- (or a name) gives the device a stream of the fuzz input's own, named
-- <controller>.<spec name or type> (fuzz/streams.zig: a typed input's
-- records). A sensor reads register-addressed replies from it, an at24c or
-- spinor patches over its contents; a sensor's "int": {"line": L, "every":
-- N} pulses the controller's irq line L every N instructions, the gaps
-- from the stream <name>.int while it lasts ("hold": H keeps the line high
-- for H instructions: a level, for an interrupt controller that latches no
-- edge -- the ESP32-C3's matrix). With no such record, or once
-- it is used up, the device answers as its model does. The controller calls
-- busdev.start(devices, dev) from its create and reset, and forwards its
-- timer ticks (keys 8 to 15) to busdev.tick(devices, dev, key, now).
--
-- What each covers and leaves out: docs/devices.md.

local M = {}

local function num(v)
  if type(v) == "number" then return math.tointeger(v) or v end
  if type(v) == "string" then
    local s = v:lower()
    local mul = 1
    local last = s:sub(-1)
    if last == "k" then mul = 1024; s = s:sub(1, -2)
    elseif last == "m" then mul = 1024 * 1024; s = s:sub(1, -2) end
    local n = s:match("^0x") and tonumber(s:sub(3), 16) or tonumber(s)
    return n and math.tointeger(n * mul) or nil
  end
  return nil
end
M.num = num

-- ---------------- typed fuzz streams ----------------
-- A stream's bytes for this exec: nil while no fuzz input is given (the
-- boot to the start point: nothing is settled then), "" for none. Kept in
-- the device's state, so restored with it before every exec.
local function fz_stream(d, dev, key, name)
  local s = d[key]
  if s ~= nil then return s end
  s = dev:fuzz_stream(name)
  if s ~= nil then d[key] = s end
  return s
end

local function u16le(s, i) return s:byte(i) | (s:byte(i + 1) << 8) end
local function u32le(s, i) return u16le(s, i) | (u16le(s, i + 2) << 16) end

-- A sensor's replies: entries (u8 register, u8 n, n bytes), queued per
-- register in order; d.fzq[reg] = { next = 1, {bytes...}, ... }.
local function fz_replies(d, dev)
  if not d.fz then return nil end
  if d.fzq then return d.fzq end
  local s = fz_stream(d, dev, "fzs", d.fz)
  if s == nil then return nil end
  local q, i = {}, 1
  while i + 1 <= #s do
    local reg, n = s:byte(i), s:byte(i + 1)
    -- at: where the reply's first byte is in the stream, from 0 (what
    -- i2c_read tells a concolic run, dev:fuzz_took).
    local bytes = { at = i + 1 }
    for k = 1, math.min(n, #s - i - 1) do bytes[k] = s:byte(i + 1 + k) end
    local l = q[reg]
    if not l then l = { next = 1 }; q[reg] = l end
    l[#l + 1] = bytes
    i = i + 2 + n
  end
  d.fzq = q
  return q
end

-- The next unused reply queued for register `reg`, or nil (the model).
local function fz_reply(d, dev, reg)
  local q = fz_replies(d, dev)
  local l = q and q[reg]
  if not l or l.next > #l then return nil end
  local r = l[l.next]
  l.next = l.next + 1
  return r
end

-- A storage's patches (u32le offset, u16le n, n bytes) as an overlay,
-- d.fzmem[offset] = byte, applied at the exec's first access.
local function fz_overlay(d, dev)
  if not d.fz then return nil end
  if d.fzmem then return d.fzmem end
  local s = fz_stream(d, dev, "fzs", d.fz)
  if s == nil then return nil end
  local m, i = {}, 1
  while i + 5 <= #s do
    local off, n = u32le(s, i), u16le(s, i + 4)
    for k = 0, math.min(n, #s - i - 5) - 1 do m[(off + k) % d.size] = s:byte(i + 6 + k) end
    i = i + 6 + n
  end
  d.fzmem = m
  return m
end

-- ---------------- storage: a host file, or a sparse table ----------------
local function st_read(d, dev, off)
  if d.file then
    local s = dev:file_read(d.file, off, 1)
    return #s == 1 and s:byte() or d.blank
  end
  return d.mem[off] or d.blank
end
-- A write or erase replaces patched bytes: the overlay is built first (a
-- write before the exec's first read would else be hidden by it later).
local function st_write(d, dev, off, byte)
  local fm = fz_overlay(d, dev)
  if fm then fm[off] = nil end -- written: the overlay's byte is gone
  if d.file then
    if d.file_rw then dev:file_write(d.file, off, string.char(byte))
    else d.mem[off] = byte end -- a read-only image: the run's own copy
    return
  end
  d.mem[off] = byte
end
-- A read-only file with run-local changes: the change wins.
local function st_get(d, dev, off)
  local fm = fz_overlay(d, dev)
  if fm then
    local v = fm[off]
    if v then return v end
  end
  if d.file and not d.file_rw then
    local v = d.mem[off]
    if v then return v end
  end
  return st_read(d, dev, off)
end
local function st_fill(d, dev, off, len, byte)
  local fm = fz_overlay(d, dev)
  if fm then
    for a in pairs(fm) do if a >= off and a < off + len then fm[a] = nil end end
  end
  if d.file and d.file_rw then
    dev:file_write(d.file, off, string.rep(string.char(byte), len))
  else
    for a = off, off + len - 1 do d.mem[a] = byte end
  end
end

local function file_writable(dev, name)
  -- A zero-length write is a no-op on a writable file and an error on a
  -- read-only one.
  return pcall(dev.file_write, dev, name, 0, "")
end

-- ---------------- 24Cxx EEPROM ----------------
local function at24c_page(size)
  if size <= 256 then return 8 elseif size <= 2048 then return 16
  elseif size <= 8192 then return 32 elseif size <= 32768 then return 64 else return 128 end
end

-- ---------------- SSD1306 ----------------
-- Commands and how many argument bytes follow each.
local SSD_ARGS = { [0x81] = 1, [0x20] = 1, [0x21] = 2, [0x22] = 2, [0xa8] = 1, [0xd3] = 1,
  [0xd5] = 1, [0xd9] = 1, [0xda] = 1, [0xdb] = 1, [0x8d] = 1, [0x26] = 6, [0x27] = 6,
  [0x29] = 5, [0x2a] = 5, [0xa3] = 2, [0xd6] = 1 }

-- opts.ticks: the controller forwards its timer ticks to busdev.tick (and
-- calls busdev.start), so a sensor's "int" can pulse; without it "int" is
-- refused rather than never pulsing.
function M.new(spec, dev, opts)
  local t = spec.type
  local d = { type = t, name = spec.name or t, file = spec.file, mem = {}, blank = 0xff,
              log = spec.log and true or false, count = 0 }
  if d.file then
    dev:file_size(d.file) -- an unknown name is an error now, not at the first access
    d.file_rw = file_writable(dev, d.file)
  end
  if t == "at24c" or t == "eeprom" then
    d.type = "at24c"
    d.size = num(spec.size) or 256
    d.addr = num(spec.addr) or 0x50
    d.abytes = num(spec.addr_bytes) or (d.size > 2048 and 2 or 1)
    d.page = num(spec.page) or at24c_page(d.size)
    -- 24C04..24C16: the top address bits are in the device address.
    d.span = (d.abytes == 1 and d.size > 256) and (d.size // 256) or 1
    d.ptr, d.phase = 0, "idle"
    d.wp = spec.wp and true or false
  elseif t == "spinor" or t == "flash" then
    d.type = "spinor"
    d.size = num(spec.size) or (4 << 20)
    d.cs = spec.cs
    local j = num(spec.jedec) or 0xef4016 -- Winbond W25Q32
    d.jedec = { (j >> 16) & 0xff, (j >> 8) & 0xff, j & 0xff }
    d.uid = num(spec.uid) or 0x1122334455667788
    d.abytes = d.size > (16 << 20) and 4 or 3
    d.sr1, d.sr2, d.wel = 0, 0, false
    d.cmd, d.n, d.a, d.out = nil, 0, 0, nil
    d.sleep = false
  elseif t == "sensor" then
    d.addr = num(spec.addr) or 0x48
    d.width = num(spec.width) or 1
    d.big = (spec.endian or "big") == "big"
    d.reg_bytes = num(spec.reg_bytes) or 1
    d.regs, d.seq, d.seqpos, d.ramp = {}, {}, {}, {}
    for k, v in pairs(spec.regs or {}) do d.regs[num(k)] = num(v) end
    for k, v in pairs(spec.seq or {}) do
      local list = {}
      for i, x in ipairs(v) do list[i] = num(x) end
      d.seq[num(k)] = list; d.seqpos[num(k)] = 0
    end
    for k, v in pairs(spec.ramp or {}) do
      d.ramp[num(k)] = { from = num(v.from) or 0, step = num(v.step) or 1, every = num(v.every) or 1000,
                         max = num(v.max) }
    end
    d.ptr, d.phase, d.byte_i = 0, "idle", 0
    d.cs = spec.cs -- a sensor may sit on SPI too (register address first byte, bit 7 = read)
  elseif t == "ssd1306" then
    d.addr = num(spec.addr) or 0x3c
    d.width, d.height = 128, num(spec.height) or 64
    d.pages = d.height // 8
    d.ram = {}
    for i = 0, 128 * 8 - 1 do d.ram[i] = 0 end
    d.on, d.invert, d.remap, d.comscan, d.mode = false, false, false, false, 2
    d.col, d.page_ = 0, 0
    d.c0, d.c1, d.p0, d.p1 = 0, 127, 0, 7
    d.cmdbuf, d.need = {}, 0
    d.phase = "idle"
    d.frames, d.dirty = 0, false
    d.format = spec.format or "png" -- or "pbm"
    d.cs, d.dc = spec.cs, spec.dc
  else
    error("busdev: unknown device type '" .. tostring(t) .. "' (at24c, spinor, sensor, ssd1306)")
  end
  if spec.fuzz then
    d.fz = type(spec.fuzz) == "string" and spec.fuzz or (dev.name .. "." .. (spec.name or d.type))
  end
  if spec.int then
    if d.type ~= "sensor" then error("busdev: \"int\" is a sensor's (its data-ready pin)") end
    if not (opts and opts.ticks) then
      error("busdev: " .. dev.name .. ": a sensor's \"int\" needs a controller that forwards its timer "
        .. "ticks to busdev.tick (the STM32 I2C, the nRF TWIM and SPIM, the ESP I2C and SPI); this one "
        .. "would never pulse it")
    end
    d.int = { line = num(spec.int.line) or 0, every = num(spec.int.every) or 100000,
              hold = num(spec.int.hold) or 0 }
    if d.int.every < 1 then error("busdev: a sensor's int.every must be at least 1") end
    if d.int.hold < 0 then error("busdev: a sensor's int.hold must not be negative") end
  end
  return d
end

-- A controller's devices from its args.devices (opts as for new). Two
-- devices on one fuzz stream (two unnamed sensors with "fuzz": true would
-- both read <controller>.sensor) are refused: give each a "name".
function M.devices(specs, dev, opts)
  local list, by = {}, {}
  for i, spec in ipairs(specs or {}) do
    local d = M.new(spec, dev, opts)
    if d.fz then
      if by[d.fz] then
        error("busdev: " .. dev.name .. ": devices " .. by[d.fz] .. " and " .. i .. " both read the fuzz stream '"
          .. d.fz .. "'; give each a \"name\"")
      end
      by[d.fz] = i
    end
    list[i] = d
  end
  return list
end

-- ---------------- interrupts ----------------
-- Timer key 8 + i - 1 is device i's (the controller keeps 0 to 7).
function M.start(devices, dev)
  for i, d in ipairs(devices) do
    if d.int then
      if i > 8 then error("busdev: a device with \"int\" must be among a controller's first 8") end
      if d.int.high then dev:irq(d.int.line, false); d.int.high = nil end
      dev:schedule(7 + i, dev:icount() + d.int.every)
    end
  end
end

function M.tick(devices, dev, key, now)
  local d = devices[key - 7]
  if not (d and d.int) then return end
  if d.int.high then
    -- The end of a held level; the next rise is where its gap put it.
    dev:irq(d.int.line, false)
    d.int.high = nil
    dev:schedule(key, math.max(d.int.next, now + 1))
    return
  end
  dev:irq(d.int.line, true)
  -- With no "hold" a pulse: the NVIC latches the edge as pending.
  if d.int.hold == 0 then dev:irq(d.int.line, false) end
  d.int.count = (d.int.count or 0) + 1
  local gap = d.int.every
  if d.fz then
    local s = fz_stream(d, dev, "fzi", d.fz .. ".int")
    local p = d.fzip or 1
    if s and p + 3 <= #s then
      gap = math.max(u32le(s, p), 1)
      d.fzip = p + 4
    end
  end
  if d.int.hold > 0 then
    d.int.high, d.int.next = true, now + gap
    dev:schedule(key, now + d.int.hold)
    return
  end
  dev:schedule(key, now + gap)
end

-- ---------------- I2C ----------------
function M.i2c_match(d, a)
  if d.type == "at24c" then return a >= d.addr and a < d.addr + d.span end
  if d.type == "sensor" or d.type == "ssd1306" then return a == d.addr end
  return false
end

function M.i2c_start(d, dev, read, a)
  d.count = d.count + 1
  if d.type == "at24c" then
    if d.span > 1 then d.block = (a - d.addr) end
    if read then d.phase = "read" else d.phase = "addr"; d.abuf = 0; d.an = 0; d.pagebuf = nil end
  elseif d.type == "sensor" then
    if read then
      d.phase = "read"; d.byte_i = 0
      d.reply, d.reply_i = fz_reply(d, dev, d.ptr), 0
    else d.phase = "reg"; d.rn = 0; d.rv = 0 end
  elseif d.type == "ssd1306" then
    if read then d.phase = "status" else d.phase = "control" end
  end
  return true
end

-- ssd1306: one command byte, gathering its arguments.
local function ssd_cmd(d, b)
  if d.need > 0 then
    d.cmdbuf[#d.cmdbuf + 1] = b
    d.need = d.need - 1
    if d.need > 0 then return end
  else
    d.cmdbuf = { b }
    d.need = SSD_ARGS[b] or 0
    if d.need > 0 then return end
  end
  local c, a1, a2 = d.cmdbuf[1], d.cmdbuf[2], d.cmdbuf[3]
  if c == 0xae then d.on = false; d.dirty = true
  elseif c == 0xaf then d.on = true; d.dirty = true
  elseif c == 0xa6 then d.invert = false; d.dirty = true
  elseif c == 0xa7 then d.invert = true; d.dirty = true
  elseif c == 0xa0 then d.remap = false
  elseif c == 0xa1 then d.remap = true
  elseif c == 0xc0 then d.comscan = false
  elseif c == 0xc8 then d.comscan = true
  elseif c == 0x20 then d.mode = a1 & 3
  elseif c == 0x21 then d.c0, d.c1 = a1 & 127, a2 & 127; d.col = d.c0
  elseif c == 0x22 then d.p0, d.p1 = a1 & 7, a2 & 7; d.page_ = d.p0
  elseif c >= 0xb0 and c <= 0xb7 then d.page_ = c & 7
  elseif c <= 0x0f then d.col = (d.col & 0xf0) | c
  elseif c >= 0x10 and c <= 0x1f then d.col = (d.col & 0x0f) | ((c & 0xf) << 4)
  end
  -- 0xa8 (multiplex), 0xd3 (offset), 0x40-0x7f (start line), contrast,
  -- clocks, charge pump, scrolling: accepted, not rendered.
end

local function ssd_data(d, b)
  d.ram[(d.page_ & 7) * 128 + (d.col & 127)] = b
  d.dirty = true
  if d.mode == 0 then -- horizontal
    d.col = d.col + 1
    if d.col > d.c1 then d.col = d.c0; d.page_ = d.page_ + 1; if d.page_ > d.p1 then d.page_ = d.p0 end end
  elseif d.mode == 1 then -- vertical
    d.page_ = d.page_ + 1
    if d.page_ > d.p1 then d.page_ = d.p0; d.col = d.col + 1; if d.col > d.c1 then d.col = d.c0 end end
  else -- page
    d.col = d.col + 1
    if d.col > 127 then d.col = 127 end
  end
end

function M.i2c_write(d, dev, b)
  if d.type == "at24c" then
    if d.phase == "addr" then
      d.abuf = ((d.abuf << 8) | b) & 0xffff
      d.an = d.an + 1
      if d.an == d.abytes then
        local hi = (d.block or 0) * 256
        d.ptr = (hi + d.abuf) % d.size
        d.phase = "data"
        d.pagebuf = {}
      end
    elseif d.phase == "data" then
      if not d.wp then
        local base = d.ptr - d.ptr % d.page
        local off = (d.ptr % d.page)
        d.pagebuf[#d.pagebuf + 1] = { base + off, b }
        d.ptr = base + ((off + 1) % d.page) -- rolls over within the page
      end
    end
    return true
  elseif d.type == "sensor" then
    if d.phase == "reg" then
      d.rv = ((d.rv << 8) | b)
      d.rn = d.rn + 1
      if d.rn == d.reg_bytes then d.ptr = d.rv; d.phase = "wdata"; d.wbytes = {} end
    elseif d.phase == "wdata" then
      d.wbytes[#d.wbytes + 1] = b
      if #d.wbytes == d.width then
        local v = 0
        for i = 1, d.width do
          local byte = d.wbytes[d.big and i or (d.width - i + 1)]
          v = (v << 8) | byte
        end
        d.regs[d.ptr] = v
        d.seq[d.ptr] = nil; d.ramp[d.ptr] = nil
        d.ptr = d.ptr + 1
        d.wbytes = {}
      end
    end
    return true
  elseif d.type == "ssd1306" then
    if d.phase == "control" then
      d.co = (b & 0x80) ~= 0
      d.phase = (b & 0x40) ~= 0 and "data" or "cmd"
    elseif d.phase == "cmd" then
      ssd_cmd(d, b)
      if d.co then d.phase = "control" end
    elseif d.phase == "data" then
      ssd_data(d, b)
      if d.co then d.phase = "control" end
    end
    return true
  end
  return false
end

-- A sensor register's value now: a sequence advances on each read of the
-- register's first byte; a ramp follows the machine clock.
local function sensor_value(d, dev, reg, advance)
  local s = d.seq[reg]
  if s and #s > 0 then
    local i = d.seqpos[reg]
    local v = s[(i % #s) + 1]
    if advance then
      if i + 1 < #s then d.seqpos[reg] = i + 1 else d.seqpos[reg] = #s - 1 end
    end
    return v
  end
  local r = d.ramp[reg]
  if r then
    local v = r.from + r.step * (dev:icount() // r.every)
    if r.max then v = math.min(v, r.max) end
    return v
  end
  return d.regs[reg] or 0
end

function M.i2c_read(d, dev)
  if d.type == "at24c" then
    local hi = (d.block or 0) * 256
    if d.span > 1 then d.ptr = (d.ptr % 256) + hi end
    local v = st_get(d, dev, d.ptr % d.size)
    d.ptr = (d.ptr + 1) % d.size -- sequential reads roll over the whole array
    return v
  elseif d.type == "sensor" then
    if d.byte_i == 0 then d.cur = sensor_value(d, dev, d.ptr, true) end
    local i = d.byte_i
    local sh = d.big and (d.width - 1 - i) * 8 or i * 8
    local v = (d.cur >> sh) & 0xff
    d.byte_i = i + 1
    if d.byte_i == d.width then d.byte_i = 0; d.ptr = d.ptr + 1 end
    -- A typed fuzz reply for this transaction, byte by byte, then the model.
    local r = d.reply
    if r and d.reply_i < #r then
      d.reply_i = d.reply_i + 1
      v = r[d.reply_i]
      if r.at and dev.fuzz_took then dev:fuzz_took(d.fz, r.at + d.reply_i - 1) end
    end
    return v
  elseif d.type == "ssd1306" then
    return d.on and 0x00 or 0x40 -- status: bit 6 display off
  end
  return 0xff
end

-- ---------------- images ----------------
local CRC = {}
for i = 0, 255 do
  local c = i
  for _ = 1, 8 do c = (c & 1 ~= 0) and (0xedb88320 ~ (c >> 1)) or (c >> 1) end
  CRC[i] = c
end
local function crc32(s, c)
  c = (c or 0) ~ 0xffffffff
  for i = 1, #s do c = CRC[(c ~ s:byte(i)) & 0xff] ~ (c >> 8) end
  return c ~ 0xffffffff
end
local function chunk(kind, data)
  return string.pack(">I4", #data) .. kind .. data .. string.pack(">I4", crc32(kind .. data))
end

-- Pixel (x, y) as a mounted module shows it: the common 0.96" modules put
-- the glass so that segment remap (0xa1) and the reversed COM scan (0xc8)
-- -- what every driver's init sends -- give an upright image with RAM
-- column 0 at the left and page 0 at the top; 0xa0/0xc0 mirror it. Inverse
-- display inverts; display off is dark.
local function pixel(d, x, y)
  if not d.on then return 0 end
  local col = d.remap and x or (127 - x)
  local row = d.comscan and y or (d.height - 1 - y)
  local b = d.ram[(row // 8) * 128 + col] or 0
  local on = (b >> (row % 8)) & 1
  if d.invert then on = 1 - on end
  return on
end

-- A 1-bit grayscale PNG (lit pixels white), deflate in stored blocks.
function M.ssd1306_png(d)
  local rows = {}
  for y = 0, d.height - 1 do
    local bytes = { 0 } -- filter type none
    for xb = 0, 15 do
      local v = 0
      for k = 0, 7 do v = (v << 1) | pixel(d, xb * 8 + k, y) end
      bytes[#bytes + 1] = v
    end
    rows[#rows + 1] = string.char(table.unpack(bytes))
  end
  local raw = table.concat(rows)
  local a, b = 1, 0
  for i = 1, #raw do a = (a + raw:byte(i)) % 65521; b = (b + a) % 65521 end
  local z = "\x78\x01" .. string.pack("<BI2I2", 1, #raw, (~#raw) & 0xffff) .. raw .. string.pack(">I4", (b << 16) | a)
  return "\x89PNG\r\n\x1a\n" .. chunk("IHDR", string.pack(">I4I4BBBBB", 128, d.height, 1, 0, 0, 0, 0))
    .. chunk("IDAT", z) .. chunk("IEND", "")
end

function M.ssd1306_pbm(d)
  local out = { "P1\n128 " .. d.height .. "\n" }
  for y = 0, d.height - 1 do
    local row = {}
    for x = 0, 127 do row[#row + 1] = pixel(d, x, y) == 1 and "1" or "0" end
    out[#out + 1] = table.concat(row, " ") .. "\n"
  end
  return table.concat(out)
end

local function ssd_frame(d, dev)
  if not d.dirty then return end
  d.dirty = false
  d.frames = d.frames + 1
  if d.file and d.file_rw then
    dev:file_set(d.file, d.format == "pbm" and M.ssd1306_pbm(d) or M.ssd1306_png(d))
    dev:file_flush(d.file) -- on disk now, for whoever is watching the display
  end
end

function M.i2c_stop(d, dev)
  if d.type == "at24c" then
    if d.phase == "data" and d.pagebuf then
      -- The write cycle: the page buffer goes in at STOP.
      for _, e in ipairs(d.pagebuf) do st_write(d, dev, e[1] % d.size, e[2]) end
      d.pagebuf = nil
    end
    d.phase = "idle"
  elseif d.type == "ssd1306" then
    if d.need == 0 then ssd_frame(d, dev) end
    d.phase = "idle"
  else
    d.phase = "idle"
  end
end

-- ---------------- SPI ----------------
local function nor_addr_done(d) return d.n == 1 + d.abytes end

function M.spi_select(d, dev, on)
  if d.type == "spinor" then
    if not on then
      -- Chip select high ends a command; a write-type command clears WEL.
      local c = d.cmd
      if c == 0x02 or c == 0x20 or c == 0x52 or c == 0xd8 or c == 0xc7 or c == 0x60 or c == 0x01 then
        d.wel = false
      end
      d.cmd, d.n = nil, 0
    end
  elseif d.type == "ssd1306" then
    if not on then ssd_frame(d, dev) end
  elseif d.type == "sensor" then
    d.phase = "idle"; d.spi_n = 0
  end
  d.selected = on
end

local function nor_erase(d, dev, size)
  if not d.wel then return end
  local base = d.a - d.a % size
  st_fill(d, dev, base % d.size, math.min(size, d.size), 0xff)
end

function M.spi_xfer(d, dev, b, dc)
  if d.type == "spinor" then
    if d.cmd == nil then
      d.cmd, d.n, d.a = b, 1, 0
      d.count = d.count + 1
      if d.sleep and b ~= 0xab then d.cmd = -1; return 0xff end
      if b == 0x06 then d.wel = true
      elseif b == 0x04 then d.wel = false
      elseif b == 0xc7 or b == 0x60 then
        if d.wel then st_fill(d, dev, 0, d.size, 0xff) end
      elseif b == 0xb9 then d.sleep = true
      elseif b == 0xab then d.sleep = false
      elseif b == 0xb7 then d.abytes = 4
      elseif b == 0xe9 then d.abytes = d.size > (16 << 20) and 4 or 3
      elseif b == 0x66 or b == 0x99 then d.wel = false
      end
      return 0xff
    end
    local c, i = d.cmd, d.n
    d.n = i + 1
    if c == 0x9f then return d.jedec[i] or 0xff
    elseif c == 0x05 then return (d.wel and 2 or 0) | (d.sr1 & 0xfc)
    elseif c == 0x35 then return d.sr2
    elseif c == 0x15 then return 0
    elseif c == 0x01 then
      if i == 1 and d.wel then d.sr1 = b & 0xfc elseif i == 2 and d.wel then d.sr2 = b end
      return 0xff
    elseif c == 0xab or c == 0x90 then
      -- Release power-down / device ID: three dummy (address) bytes, then the ID.
      if i <= 3 then return 0xff end
      if c == 0xab then return d.jedec[3] - 1 end
      return ((i - 4) % 2 == 0) and d.jedec[1] or (d.jedec[3] - 1)
    elseif c == 0x4b then
      if i <= 4 then return 0xff end
      local k = i - 5
      if k < 8 then return (d.uid >> ((7 - k) * 8)) & 0xff end
      return 0xff
    elseif c == 0x5a then return 0xff -- SFDP: none
    elseif c == 0x03 or c == 0x0b or c == 0x02 or c == 0x20 or c == 0x52 or c == 0xd8
        or c == 0x13 or c == 0x0c or c == 0x12 or c == 0x21 or c == 0xdc then
      local ab = d.abytes
      if c == 0x13 or c == 0x0c or c == 0x12 or c == 0x21 or c == 0xdc then ab = 4 end
      if i <= ab then
        d.a = ((d.a << 8) | b) & 0xffffffff
        if i == ab then
          if c == 0x20 or c == 0x21 then nor_erase(d, dev, 4096)
          elseif c == 0x52 then nor_erase(d, dev, 32768)
          elseif c == 0xd8 or c == 0xdc then nor_erase(d, dev, 65536) end
          d.dummy = (c == 0x0b or c == 0x0c) and 1 or 0
        end
        return 0xff
      end
      if c == 0x03 or c == 0x13 or c == 0x0b or c == 0x0c then
        if d.dummy > 0 then d.dummy = d.dummy - 1; return 0xff end
        local v = st_get(d, dev, d.a % d.size)
        d.a = (d.a + 1) % d.size
        return v
      elseif c == 0x02 or c == 0x12 then
        if d.wel then
          local a = d.a % d.size
          st_write(d, dev, a, st_get(d, dev, a) & b) -- programming only clears bits
          d.a = (d.a - d.a % 256) + ((d.a + 1) % 256) -- wraps within the page
        end
        return 0xff
      end
      return 0xff
    end
    return 0xff
  elseif d.type == "ssd1306" then
    if dc then ssd_data(d, b) else ssd_cmd(d, b) end
    return 0xff
  elseif d.type == "sensor" then
    -- SPI register access: the first byte is the register, bit 7 set for a
    -- read (the BMP280/LIS3DH convention); then data, auto-incrementing.
    d.spi_n = (d.spi_n or 0) + 1
    if d.spi_n == 1 then
      d.count = d.count + 1
      d.spi_read = (b & 0x80) ~= 0
      d.ptr = b & 0x7f; d.byte_i = 0
      d.reply, d.reply_i = nil, 0
      if d.spi_read then d.reply = fz_reply(d, dev, d.ptr) end
      return 0xff
    end
    if d.spi_read then return M.i2c_read(d, dev) end
    d.phase = "wdata"; d.wbytes = d.wbytes or {}
    M.i2c_write(d, dev, b)
    return 0xff
  end
  return 0xff
end

-- One line of IO-4's bus-level trace (docs/hw-trace.md), for a controller's
-- args.log: {"bus": "i2c", "op": "w", "addr7": 80, "data": [...]}.
function M.trace_line(bus, op, addr7, data, now)
  local parts = {}
  for i, v in ipairs(data) do parts[i] = tostring(v) end
  local a = addr7 and string.format(', "addr7": %d', addr7) or ""
  return string.format('hwtrace {"bus": "%s", "op": "%s"%s, "data": [%s], "t": %d}',
    bus, op, a, table.concat(parts, ", "), now)
end

return M
