-- Hostile plugin code, for the containment tests (src/emu/plugins/lua_plugin.zig).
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
  -- a position capture as a back-reference: must fail cheaply, not
  -- reach Lua's matcher as an unchecked pattern
  [0x30] = function() return (string.find(string.rep("a", 40), "()" .. string.rep("a*", 25) .. "%1b")) or 7 end,
  -- a plain find whose subject x needle is too big
  [0x34] = function()
    local subj = string.rep("a", (16 << 20) - 1)
    return string.find(subj, string.rep("a", 4095) .. "b", 1, true) and 1 or 0
  end,
  -- plain finds just under the cap, in a loop too short for the count
  -- hook: only the stall watchdog ends it
  [0x38] = function()
    local subj = string.rep("a", (16 << 20) - 1)
    local needle = string.rep("a", 15) .. "b"
    local n = 0
    for i = 1, 200 do if string.find(subj, needle, 1, true) then n = n + 1 end end
    return n
  end,
  -- fast-path tables are host memory: capped per device
  [0x40] = function(dev) for i = 0, 1000000 do dev:shadow(i * 4, i) end return 1 end,
  -- a malformed pattern gets Lua's error text
  [0x3c] = function() return string.find("x", "(x)%2") end,
}

function m.read(self, dev, off, size)
  local f = attacks[off]
  if f then return f(dev, self) end
  return 0
end

return { name = "evil", models = { evil = m } }
