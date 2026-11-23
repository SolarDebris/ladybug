-- i8257.lua -- one of the PC's two DMA controllers as QEMU 11's
-- hw/dma/i8257.c is one, for the registers only: the channels' base
-- address and count (through the flip-flop), mode, mask, request and
-- status, command, the master clear. No transfers: nothing on the board
-- asks for one (the pc as machines/x86-pc-seabios.json has no floppy
-- drive), so a channel never runs and its current address and count stay
-- where programming left them.
--
-- `dshift` is QEMU's: 0 for the first controller (8-bit channels 0-3,
-- ports 0x00-0x0f), 1 for the second (16-bit channels 4-7, ports
-- 0xc0-0xdf, every register on an even port and its odd neighbour). The
-- device spans both of a controller's banks: the channel registers, then
-- the controller's at 8 << dshift.
--
-- `i8257_page` is the page registers at 0x80-0x8f, both controllers': the
-- four of each (QEMU's page_port_list, 0x81-0x83 and 0x87, 0x89-0x8b and
-- 0x8f) hold a byte; the rest read all ones, as ports nothing claims do
-- (0x80 is QEMU's ioport80, which reads so too).
--
-- Machine file:
--   { "name": "dma1", "plugin": "i8257.lua", "model": "i8257",
--     "io": "0x0", "size": "16", "args": { "dshift": 0 } }
--   { "name": "dma2", "plugin": "i8257.lua", "model": "i8257",
--     "io": "0xc0", "size": "32", "args": { "dshift": 1 } }

local ADDR, COUNT = 1, 2

local i8257 = {}

local function power_on(d)
  d.regs = {}
  for i = 0, 3 do
    d.regs[i] = { now = { [ADDR] = 0, [COUNT] = 0 }, base = { [ADDR] = 0, [COUNT] = 0 }, mode = 0 }
  end
  -- i8257_reset: the master clear.
  d.flip_flop, d.mask, d.status, d.command = 0, 0xff, 0, 0
end

function i8257.create(dev, args)
  local d = { dshift = math.tointeger(args.dshift) or 0 }
  power_on(d)
  return d
end

function i8257.reset(self, dev, kind)
  power_on(self)
end

local function getff(d)
  local ff = d.flip_flop
  d.flip_flop = 1 - ff
  return ff
end

local function init_chan(d, ichan)
  local r = d.regs[ichan]
  r.now[ADDR] = r.base[ADDR] << d.dshift
  r.now[COUNT] = 0
end

function i8257.read(self, dev, offset, size)
  local d = self
  if offset < (8 << d.dshift) then
    local iport = (offset >> d.dshift) & 0x0f
    local r = d.regs[iport >> 1]
    local dir = ((r.mode >> 5) & 1 ~= 0) and -1 or 1
    local ff = getff(d)
    local val
    if iport & 1 ~= 0 then
      val = (r.base[COUNT] << d.dshift) - r.now[COUNT]
    else
      val = r.now[ADDR] + r.now[COUNT] * dir
    end
    return (val >> (d.dshift + (ff << 3))) & 0xff
  end
  local iport = ((offset - (8 << d.dshift)) >> d.dshift) & 0x0f
  if iport == 0 then
    local val = d.status
    d.status = d.status & 0xf0
    return val
  elseif iport == 1 then
    return d.mask
  end
  return 0
end

function i8257.write(self, dev, offset, size, data)
  local d = self
  data = data & 0xff
  if offset < (8 << d.dshift) then
    local iport = (offset >> d.dshift) & 0x0f
    local ichan, nreg = iport >> 1, (iport & 1) + 1
    local r = d.regs[ichan]
    if getff(d) ~= 0 then
      r.base[nreg] = (r.base[nreg] & 0xff) | ((data << 8) & 0xff00)
      init_chan(d, ichan)
    else
      r.base[nreg] = (r.base[nreg] & 0xff00) | data
    end
    return
  end
  local iport = ((offset - (8 << d.dshift)) >> d.dshift) & 0x0f
  if iport == 0 then
    -- memory-to-memory, fixed address, compressed time, cyclic priority,
    -- extended write, DREQ/DACK low: QEMU refuses the command.
    if data ~= 0 and data & 0xfb ~= 0 then return end
    d.command = data
  elseif iport == 1 then
    local ichan = data & 3
    if data & 4 ~= 0 then
      d.status = d.status | (1 << (ichan + 4))
    else
      d.status = d.status & ~(1 << (ichan + 4))
    end
    d.status = d.status & ~(1 << ichan)
  elseif iport == 2 then
    if data & 4 ~= 0 then
      d.mask = d.mask | (1 << (data & 3))
    else
      d.mask = d.mask & ~(1 << (data & 3))
    end
  elseif iport == 3 then
    d.regs[data & 3].mode = data
  elseif iport == 4 then
    d.flip_flop = 0
  elseif iport == 5 then
    d.flip_flop, d.mask, d.status, d.command = 0, 0xff, 0, 0
  elseif iport == 6 then
    d.mask = 0
  elseif iport == 7 then
    d.mask = data
  end
end

local page = {}

-- Port 0x80 + n: which controller's which channel (QEMU's `channels`,
-- indexed by the port's low three bits), or nil.
local CHANNELS = { [1] = 2, [2] = 3, [3] = 1, [7] = 0 }

function page.create(dev, args)
  local p = { pages = {} }
  for i = 0, 7 do p.pages[i] = 0 end
  return p
end

function page.reset(self, dev, kind)
  for i = 0, 7 do self.pages[i] = 0 end
end

local function slot(offset)
  local ichan = CHANNELS[offset & 7]
  if offset == 0 or offset == 8 or ichan == nil then return nil end
  return (offset >= 8 and 4 or 0) + ichan
end

function page.read(self, dev, offset, size)
  local s = slot(offset)
  if s == nil then return 0xff end
  return self.pages[s]
end

function page.write(self, dev, offset, size, data)
  local s = slot(offset)
  if s ~= nil then self.pages[s] = data & 0xff end
end

return { name = "i8257", models = { i8257 = i8257, i8257_page = page } }
