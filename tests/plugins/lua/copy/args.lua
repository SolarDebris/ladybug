-- A local copy of ../args.lua, edited: the same file name and plugin name,
-- a different model. A machine file beside it that names "args.lua" gets
-- this one, even after ../args.lua was loaded by its path.
local m = {}
function m.write() end
function m.read(self, dev, off) return 0x77 end
return { name = "args", models = { m = m } }
