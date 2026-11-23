-- xtfpga_io.lua -- the system I/O region of QEMU's xtfpga boards (lx60,
-- lx200, ml605; hw/xtensa/xtfpga.c): 224 MiB where what no device claims
-- reads 0 and ignores writes (xtfpga_io_ops), with the FPGA registers at
-- +0x0d020000 -- the build date, the core's clock (Hz), the LEDs and DIP
-- switches, and a board reset (0xdead at +0x10, which QEMU turns into a
-- system reset; here a write that is noted and dropped).
--
-- The UART at +0x0d050020 is its own peripheral (ns16550.lua), so the
-- region is given as two pieces around it, each with `offset` its
-- distance from the region's start.
--
-- Machine file:
--   { "name": "io0", "plugin": "xtfpga_io.lua", "model": "xtfpga_io",
--     "base": "0xf0000000", "size": "0xd050020",
--     "args": { "offset": 0, "freq": 10000000 } }

local FPGA = 0x0d020000

local io = {}

function io.create(dev, args)
  return {
    offset = math.tointeger(args.offset) or 0,
    freq = math.tointeger(args.freq) or 10000000,
    leds = 0,
    switches = 0,
  }
end

function io.reset(self, dev, kind)
  self.leds = 0
  self.switches = 0
end

function io.read(self, dev, offset, size)
  local a = offset + self.offset - FPGA
  if a == 0x0 then return 0x09272011
  elseif a == 0x4 then return self.freq
  elseif a == 0x8 then return self.leds
  elseif a == 0xc then return self.switches
  end
  return 0
end

function io.write(self, dev, offset, size, val)
  local a = offset + self.offset - FPGA
  if a == 0x8 then self.leds = val end
end

return { name = "xtfpga_io", models = { xtfpga_io = io } }
