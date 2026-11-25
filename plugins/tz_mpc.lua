-- tz_mpc.lua -- the register interface of Arm's TrustZone Memory Protection
-- Controller (the SSE-200/SSE-300 MPCs in front of the MPS2/MPS3 SRAMs), as
-- QEMU's tz-mpc presents it: block size, the lookup table firmware programs
-- to make blocks Non-secure, and the interrupt registers.
--
-- Only the registers: ladybug does not gate memory accesses by the table
-- (the CPU's SAU/IDAU checks still apply). Firmware that configures its
-- MPCs, reads back what it wrote and computes with the block size runs as
-- it does on QEMU.
--
--   0x000 CTRL (bit 4 SEC_RESP, 8 AUTOINC, 31 LOCKDOWN; resets 0x100)
--   0x010 BLK_MAX (lookup table words - 1)   0x014 BLK_CFG (log2(block) - 5)
--   0x018 BLK_IDX   0x01c BLK_LUT (auto-increments BLK_IDX with AUTOINC)
--   0x020 INT_STAT  0x024 INT_CLEAR  0x028 INT_EN  0x02c/0x030 INT_INFO1/2
--   0x034 INT_SET   0xfd0..0xffc peripheral and component IDs
--
-- Machine file ("size" is the memory the MPC guards; QEMU's blocks are
-- 1 KiB, its target page size):
--   { "name": "mpc_ssram1", "plugin": "tz_mpc.lua", "model": "tz-mpc",
--     "base": "0x58007000", "size": "0x1000", "args": { "size": "4M" } }

local mpc = {}

mpc.static = {}
local ids = { 0x04, 0x00, 0x00, 0x00, 0x60, 0xb8, 0x1b, 0x00, 0x0d, 0xf0, 0x05, 0xb1 }
for i, v in ipairs(ids) do mpc.static[0xfd0 + (i - 1) * 4] = v end

local BLOCK_BITS = 10

local function parse_size(v)
  if type(v) == "number" then return v end
  local n, unit = string.match(v, "^(%w+)([KMG]?)$")
  local x = tonumber(n)
  if not x then return nil end
  if unit == "K" then x = x << 10 elseif unit == "M" then x = x << 20 elseif unit == "G" then x = x << 30 end
  return x
end

local function power_on(self)
  self.ctrl, self.idx, self.int_stat, self.int_en = 0x100, 0, 0, 1
  self.lut = {}
  for i = 1, self.words do self.lut[i] = 0 end
end

function mpc.create(dev, args)
  local size = parse_size(args.size or "4M")
  if not size or size < (32 << BLOCK_BITS) then error("tz-mpc: args.size must be at least 32 KiB") end
  local self = { words = (size >> BLOCK_BITS) // 32 }
  power_on(self)
  dev:shadow(0x010, self.words - 1)
  dev:shadow(0x014, BLOCK_BITS - 5)
  return self
end

function mpc.reset(self, dev, kind) power_on(self) end

local function autoinc(self, size)
  if size == 4 and (self.ctrl & 0x100) ~= 0 then self.idx = (self.idx + 1) % self.words end
end

function mpc.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x000 then v = self.ctrl
  elseif w == 0x018 then v = self.idx
  elseif w == 0x01c then v = self.lut[self.idx + 1]; autoinc(self, size)
  elseif w == 0x020 then v = self.int_stat
  elseif w == 0x028 then v = self.int_en
  end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

function mpc.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x000 then self.ctrl = value & 0x80000110
  elseif w == 0x018 then self.idx = value % self.words
  elseif w == 0x01c then self.lut[self.idx + 1] = value & 0xffffffff; autoinc(self, size)
  elseif w == 0x024 then if (value & 1) ~= 0 then self.int_stat = 0 end
  elseif w == 0x028 then self.int_en = value & 1
  end
end

return { name = "tz_mpc", models = { ["tz-mpc"] = mpc } }
