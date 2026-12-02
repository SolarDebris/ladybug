-- esp32_emac.lua: the ESP32's Ethernet MAC (PLAN.md M29, CV-2) on
-- ladybug's packet port (docs/devices.md). It is Synopsys' DWC GMAC, the
-- MAC and DMA of plugins/lib/stm32_eth.lua, at the ESP32's offsets: one
-- window from EMAC_DMA (0x3ff69000) holding the DMA registers (0x000),
-- EMAC_EXT (0x800: the clock and PHY-interface registers, kept as written)
-- and the MAC registers (0x1000).
--
--   { "name": "emac", "plugin": "esp32_emac.lua", "model": "emac", "base": "0x3ff69000",
--     "size": "0x2000", "irq": 38, "net": { "socket": "peer.sock" }, "args": { "phy_addr": 1 } }
--
-- ESP-IDF's esp_eth (its internal EMAC, enhanced 8-word descriptors, the
-- SMI through GMACMIIADDR/GMACMIIDATA) runs on it with its LAN87xx PHY
-- driver: the PHY is stm32_eth.lua's LAN8742A at args.phy_addr. Covers and
-- leaves out what stm32_eth.lua does; and EMAC_EXT's clock gating has no
-- effect. Espressif's QEMU fork has no EMAC on the ESP32 (its C3 and S3
-- have OpenCores' ethoc instead), so there is no QEMU to compare with:
-- tests/firmware/emac_check.py runs ESP-IDF on it against io/netpeer.py.

local base = require("stm32_eth").models.eth

local emac = {}
local EXT_LO, EXT_HI, MAC_LO = 0x800, 0x1000, 0x1000

-- The window's offset as stm32_eth.lua's (MAC at 0, DMA at 0x1000), or nil
-- for EMAC_EXT.
local function inner(offset)
  if offset >= MAC_LO then return offset - MAC_LO end
  if offset < EXT_LO then return offset + 0x1000 end
  return nil
end

function emac.create(dev, args)
  local self = base.create(dev, args)
  self.ext = {}
  return self
end

function emac.reset(self, dev, kind)
  base.reset(self, dev, kind)
  self.ext = {}
end

function emac.tick(self, dev, key, now) return base.tick(self, dev, key, now) end

function emac.read(self, dev, offset, size)
  local o = inner(offset & ~3)
  if o then return base.read(self, dev, o + (offset & 3), size) end
  local v = self.ext[offset & ~3] or 0
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

function emac.write(self, dev, offset, size, value)
  local o = inner(offset & ~3)
  if o then return base.write(self, dev, o + (offset & 3), size, value) end
  local a = offset & ~3
  local old = self.ext[a] or 0
  if size >= 4 then
    self.ext[a] = value & 0xffffffff
  else
    local sh = (offset & 3) * 8
    local mask = ((1 << (size * 8)) - 1) << sh
    self.ext[a] = (old & ~mask) | ((value << sh) & mask)
  end
end

return { name = "lib-esp32-emac", models = { emac = emac } }
