-- A sibling module, loaded by testdev.lua through the sandboxed require.
local M = {}
function M.twice(x) return 2 * x end
return M
