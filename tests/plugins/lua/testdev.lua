-- Exercises the Lua plugin API for the host's tests (src/emu/plugins/lua_plugin.zig).
local helper = require("helper")

local regs = {}
regs.static = { [0x80] = 0x1234 }

function regs.create(dev, args)
  return {
    words = {}, name = dev.name, base = dev.base, size = dev.size,
    mode = args.mode, n = args.n, list = args.list,
    nested = { a = { b = "deep" } }, f = 1.5, flag = true, bin = "a\0b",
  }
end

function regs.read(self, dev, off, size)
  if off == 0x3c then error("bus") end
  if off == 0x40 then error("boom") end
  if off == 0x44 then while true do end end
  if off == 0x48 then return math.random(1, 1000000) end
  if off == 0x4c then return helper.twice(21) end
  if off == 0x50 then
    return (io == nil and os == nil and debug == nil and load == nil and dofile == nil
      and loadfile == nil and package == nil and coroutine == nil) and 1 or 0
  end
  if off == 0x54 then return pcall(require, "../evil") and 1 or 0 end
  if off == 0x58 then return pcall(collectgarbage, "collect") and 1 or 0 end
  if off == 0x5c then return 1.5 end -- not an integer: a script bug
  if off == 0xe0 then return require("libmod").thrice(5) end -- lib/libmod.lua
  if off == 0xe4 then return dev:core() end -- the core making the access
  if off == 0x70 then return dev.base end
  if off == 0x74 then return dev.size end
  if off == 0x78 then return #dev.name end
  if off == 0x7c then return self.n + #self.list end
  if off == 0x9c then return (dev:shadowed(0x98) or 0xdead) + dev:counter_value(0) * 0x10000 end
  return self.words[off] or 0
end

function regs.write(self, dev, off, size, value)
  if off == 0x60 then self.cb = function() end return end
  if off == 0x64 then dev:schedule(3, dev:icount() + value) return end
  if off == 0x68 then self.cycle = self; self.nested.back = self.nested return end
  if off == 0x6c then dev:schedule(7, dev:icount() + value) return end
  if off == 0xf0 then
    -- One table's contents by two histories: the keys set in one order
    -- (0), or the other way round after fields that are gone again (1).
    -- `pairs` -- lua_next -- visits the two differently; a snapshot of
    -- either is the same bytes.
    local keys = { "q", "rx_since", "air_end", "has_port", "run", "done", 7, 3, 1, 2, 40000, -5, 2.5, -0.25, true, false,
                   "", "a", "ab", "b", string.rep("long", 20), string.rep("long", 20) .. "er" }
    local bag = {}
    if value == 0 then
      for i = 1, #keys do bag[keys[i]] = { i, k = keys[i] } end
    else
      for i = 1, 64 do bag["gone" .. i] = i end
      for i = #keys, 1, -1 do bag[keys[i]] = { i, k = keys[i] } end
      for i = 1, 64 do bag["gone" .. i] = nil end
    end
    self.bag = bag
    return
  end
  if off == 0x84 then dev:shadow(0x88, value ~= 0 and value or nil) return end
  if off == 0x8c then
    -- The write fast path: a counter at 0x90 (icount / 2, 8 bits), a
    -- capture task at 0x94 into 0x98, and bit set/clear/store writes.
    dev:counter(0, { running = true, base = 0, period = 2, mask = 0xff })
    dev:counter_read(0x90, 0)
    dev:capture(0x94, 0x98, 0)
    dev:shadow(0xa4, 0xf0)
    dev:write_shadow(0xa0, "set", 0xa4)
    dev:write_shadow(0xa8, "clear", 0xa4)
    dev:write_shadow(0xac)
    dev:shadow(0xb0, 0x44332211)
    return
  end
  self.words[off] = value
end

function regs.tick(self, dev, key, now)
  self.words[0x38] = (self.words[0x38] or 0) + key + 1
  dev:irq(0, true)
end

function regs.reset(self, dev, kind)
  local keep = self.words[4]
  self.words = {}
  if kind == "warm" then self.words[4] = keep end
end

-- A flash controller: CONFIG at 0 (1 = write enable, 2 = erase enable),
-- ERASEPAGE at 4 (1 KiB pages erased to 0xff).
local flash = {}
function flash.create(dev, args) return { config = 0 } end
function flash.read(self, dev, off, size) return off == 0 and self.config or 0 end
function flash.write(self, dev, off, size, value)
  if off == 0 then self.config = value
  elseif off == 4 and (self.config & 2) ~= 0 then dev:mem_fill(value & ~0x3ff, 0xff, 0x400) end
end
function flash.rom_write(self, dev, addr, size, value)
  if (self.config & 1) == 0 then error("bus") end
  local old = string.unpack("<I4", dev:mem_read(addr, 4))
  dev:mem_write(addr, string.pack("<I4", old & value)) -- NOR: 1 -> 0 only
end

-- Aligned-only delivery.
local words = { aligned32 = true }
function words.create() return { w = {} } end
function words.read(self, dev, off, size)
  assert(off % 4 == 0 and size == 4, "unaligned delivery")
  return self.w[off] or 0x11223344
end
function words.write(self, dev, off, size, value)
  assert(off % 4 == 0 and size == 4, "unaligned delivery")
  self.w[off] = value
end

-- State that is not copyable, with its own save/restore.
local custom = {}
function custom.create() return { n = 0, fn = print } end
function custom.read(self) return self.n end
function custom.write(self, dev, off, size, value) self.n = value end
function custom.save(self) return tostring(self.n) end
function custom.restore(self, s) self.n = tonumber(s) end

return { name = "testdev", models = { regs = regs, flash = flash, words = words, custom = custom } }
