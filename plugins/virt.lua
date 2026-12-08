-- virt.lua -- the rest of QEMU's ARM `virt` board a Linux guest probes:
-- the PL061 GPIO, the 32 virtio-mmio transports with no backend, and the
-- PCIe host's ECAM with QEMU's host bridge on it. Each answers as QEMU
-- 11's model does (hw/gpio/pl061.c, hw/virtio/virtio-mmio.c, hw/pci-host/
-- gpex.c and hw/pci/pci.c), so a kernel's probes of them read what they
-- read on QEMU -- under -icount the instructions a probe runs are the
-- schedule's (PLAN.md M30 EX-4).
--
-- Machine file (QEMU's virt with highmem=off):
--   { "name": "gpio", "plugin": "../plugins/virt.lua", "model": "pl061",
--     "base": "0x09030000", "size": "0x1000", "irq": 7 }
--   { "name": "virtio", "plugin": "../plugins/virt.lua", "model": "virtio_mmio",
--     "base": "0x0a000000", "size": "0x4000" }
--   { "name": "pcie_ecam", "plugin": "../plugins/virt.lua", "model": "gpex",
--     "base": "0x3f000000", "size": "0x1000000" }
-- (qemu-system-aarch64's virt, highmem on: the ECAM is the high one, 256
-- buses at 0x4010000000, "size": "0x10000000"; PLAN.md M31 EX-6.)
--
-- pl061: virt's (pullups 0, pulldowns 0xff: an input reads 0); nothing is
-- connected to its lines but the power button QEMU's gpio-keys node names,
-- which nobody presses. Its interrupt (line 0) is QEMU's pl061_update's:
-- a level-sensitive input matching IEV is pending.
--
-- virtio_mmio: transports of 0x200 bytes with nothing plugged in -- magic
-- "virt", version 1 (QEMU's force-legacy), vendor "QEMU", device ID 0 (no
-- backend: Linux's probe ends there), everything else zero; writes go
-- nowhere.
--
-- gpex: the ECAM space, bus << 20 | device << 15 | function << 12 |
-- register. 00:00.0 is QEMU's generic PCIe host bridge (gpex-root: Red
-- Hat 1b36:0008, class 0x060000, subsystem 1af4:1100, no BARs, no
-- capabilities, 256 bytes of conventional configuration space), written
-- as pci_default_write_config does (QEMU's wmask: COMMAND's IO, MEMORY,
-- MASTER, SERR and INTX_DISABLE, the cache line size, the interrupt line,
-- and everything past the header). Every other function reads all ones.

local MASK32 = 0xffffffff

-- pl061 ---------------------------------------------------------------------

local pl061 = {}
local pl061_id = { 0x00, 0x00, 0x00, 0x00, 0x61, 0x10, 0x04, 0x00, 0x0d, 0xf0, 0x05, 0xb1 }

local function pl061_power_on(self)
  self.data, self.dir, self.isense, self.ibe, self.iev = 0, 0, 0, 0, 0
  self.im, self.istate, self.afsel = 0, 0, 0
end

-- pl061_update: the level interrupts (an input is 0: pulled down), then
-- the line. No input ever changes (nothing drives one), so the edge half
-- has nothing to do.
local function pl061_update(self, dev)
  self.istate = self.istate | (~(self.data ~ self.iev) & self.isense & 0xff)
  dev:irq(0, (self.istate & self.im) ~= 0)
end

function pl061.create(dev, args)
  local self = {}
  pl061_power_on(self)
  return self
end

function pl061.reset(self, dev, kind)
  pl061_power_on(self)
  dev:irq(0, false)
end

function pl061.read(self, dev, offset, size)
  if offset < 0x400 then return self.data & (offset >> 2) end
  if offset == 0x400 then return self.dir
  elseif offset == 0x404 then return self.isense
  elseif offset == 0x408 then return self.ibe
  elseif offset == 0x40c then return self.iev
  elseif offset == 0x410 then return self.im
  elseif offset == 0x414 then return self.istate
  elseif offset == 0x418 then return self.istate & self.im
  elseif offset == 0x420 then return self.afsel
  elseif offset >= 0xfd0 and offset < 0x1000 then return pl061_id[(offset - 0xfd0) // 4 + 1]
  end
  return 0
end

function pl061.write(self, dev, offset, size, value)
  value = value & MASK32
  if offset < 0x400 then
    local mask = (offset >> 2) & self.dir
    self.data = (self.data & ~mask) | (value & mask)
  elseif offset == 0x400 then self.dir = value & 0xff
  elseif offset == 0x404 then self.isense = value & 0xff
  elseif offset == 0x408 then self.ibe = value & 0xff
  elseif offset == 0x40c then self.iev = value & 0xff
  elseif offset == 0x410 then self.im = value & 0xff
  elseif offset == 0x41c then self.istate = self.istate & ~value & 0xff
  elseif offset == 0x420 then self.afsel = value & 0xff -- CR: 0xff
  else return end
  pl061_update(self, dev)
end

-- virtio_mmio ---------------------------------------------------------------

local virtio_mmio = {}

function virtio_mmio.create(dev, args)
  local self = {}
  -- Read-only and side-effect free: the host answers them.
  for t = 0, 31 do
    dev:shadow(t * 0x200 + 0x000, 0x74726976) -- MagicValue "virt"
    dev:shadow(t * 0x200 + 0x004, 1)          -- Version: legacy
    dev:shadow(t * 0x200 + 0x008, 0)          -- DeviceID: no backend
    dev:shadow(t * 0x200 + 0x00c, 0x554d4551) -- VendorID "QEMU"
  end
  return self
end

function virtio_mmio.read(self, dev, offset, size)
  local r = offset % 0x200
  if r == 0x000 then return 0x74726976 end
  if r == 0x004 then return 1 end
  if r == 0x00c then return 0x554d4551 end
  return 0
end

function virtio_mmio.write(self, dev, offset, size, value) end

-- gpex ----------------------------------------------------------------------

local gpex = {}

-- The host bridge's configuration space, a byte array (1-based), at reset.
local function bridge_config()
  local c = {}
  for i = 1, 256 do c[i] = 0 end
  local function w16(o, v) c[o + 1], c[o + 2] = v & 0xff, v >> 8 end
  w16(0x00, 0x1b36) -- PCI_VENDOR_ID_REDHAT
  w16(0x02, 0x0008) -- PCI_DEVICE_ID_REDHAT_PCIE_HOST
  c[0x0b + 1] = 0x06 -- PCI_CLASS_BRIDGE_HOST (0x0600), prog-if 0
  w16(0x2c, 0x1af4) -- the default subsystem: PCI_SUBVENDOR_ID_REDHAT_QUMRANET
  w16(0x2e, 0x1100) -- PCI_SUBDEVICE_ID_QEMU
  return c
end

-- pci_init_wmask for a conventional device with no BARs.
local function wmask(reg)
  if reg == 0x04 then return 0x07 end      -- COMMAND: IO, MEMORY, MASTER
  if reg == 0x05 then return 0x05 end      -- SERR (0x100), INTX_DISABLE (0x400)
  if reg == 0x0c or reg == 0x3c then return 0xff end -- cache line, interrupt line
  if reg >= 0x40 then return 0xff end
  return 0
end

function gpex.create(dev, args)
  return { cfg = bridge_config() }
end

function gpex.reset(self, dev, kind)
  self.cfg = bridge_config()
end

function gpex.read(self, dev, offset, size)
  local devfn = offset >> 12            -- bus, device, function
  local reg = offset & 0xfff
  if devfn ~= 0 or reg >= 256 then return (1 << (8 * size)) - 1 end
  local v = 0
  for i = size - 1, 0, -1 do v = (v << 8) | self.cfg[reg + i + 1] end
  return v
end

function gpex.write(self, dev, offset, size, value)
  local devfn = offset >> 12
  local reg = offset & 0xfff
  if devfn ~= 0 or reg >= 256 then return end
  for i = 0, size - 1 do
    local m = wmask(reg + i)
    local b = (value >> (8 * i)) & 0xff
    self.cfg[reg + i + 1] = (self.cfg[reg + i + 1] & ~m) | (b & m)
  end
end

return { name = "virt", models = { pl061 = pl061, virtio_mmio = virtio_mmio, gpex = gpex } }
