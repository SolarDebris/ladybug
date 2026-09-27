-- Hostile plugin code, for the containment tests (src/emu/lua_plugin.zig).
-- Each register offset runs one attack; every one must end in a clean
-- plugin error (or bus error), never a hang, crash or abort.
local m = {}

function m.create(dev, args)
  if args.keep_dev then saved_dev = dev end -- a global: outlives the instance
  return { mode = args.mode }
end

function m.write(self, dev, off, size, v) end

local attacks = {
  -- 1: catch the budget error and keep going
  [0x00] = function() while true do pcall(function() while true do end end) end end,
  -- 2: exponential backtracking inside one C call
  [0x04] = function() return (string.find(string.rep("a", 40), string.rep("a*", 30) .. "b")) or 7 end,
  [0x08] = function() local s = string.rep("x", 1 << 34); return #s end,
  -- 3: a finalizer that never returns (hooks are off in finalizers)
  [0x0c] = function() setmetatable({}, { __gc = function() while true do end end }); return 2 end,
  -- 4: an error handler that never returns
  [0x10] = function() xpcall(function() while true do end end, function(e) while true do end end); return 3 end,
  -- 7: memory
  [0x14] = function() local t = {} for i = 1, 50000000 do t[i] = "yy" .. i end; return #t end,
  -- the string metatable is locked
  [0x18] = function() return getmetatable("") == "string" and 1 or 0 end,
  -- 8: use a dev whose instance is gone
  [0x1c] = function() return saved_dev:icount() end,
  -- mem_write needs a byte string
  [0x20] = function(dev) return dev:mem_write(0x20000000, 12345) and 1 or 0 end,
  -- a finalizer through a to-be-closed variable, and weak tables
  [0x24] = function() setmetatable({}, { __mode = "k" }); return 1 end,
  -- the matcher guard lets ordinary patterns through
  [0x28] = function()
    local k, v = string.match("key=value", "(%w+)=(%w+)")
    local n = select(2, string.gsub("a,b,c", ",", ";"))
    local parts = 0
    for _ in string.gmatch("x y z", "%S+") do parts = parts + 1 end
    return (k == "key" and v == "value" and n == 2 and parts == 3) and 1 or 0
  end,
  -- deep nesting in self (snapshotting must refuse, not overflow)
  [0x2c] = function(dev, self) local t = {} for i = 1, 1000 do t = { t } end; self.deep = t; return 1 end,
}

function m.read(self, dev, off, size)
  local f = attacks[off]
  if f then return f(dev, self) end
  return 0
end

return { name = "evil", models = { evil = m } }
