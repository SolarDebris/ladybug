-- A module in the lib/ directory beside testdev.lua, found by require's
-- second place to look (src/emu/plugins/lua_plugin.zig); it requires a module of
-- its own, found the same way (lib/libmod2.lua).
local two = require("libmod2")
local M = {}
function M.thrice(x) return two.add(x, 2 * x) end
return M
