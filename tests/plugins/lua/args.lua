-- Reports how machine-file args arrive in Lua.
local m = {}
function m.create(dev, args) return { args = args } end
function m.write() end
function m.read(self, dev, off)
  local a = self.args
  if off == 0 then return math.type(a.hex) == "integer" and a.hex or -1 end
  if off == 4 then return math.type(a.size) == "integer" and a.size or -1 end
  if off == 8 then return type(a.name) == "string" and #a.name or -1 end
  if off == 12 then return #a.list end
  if off == 16 then return a.map["0x10"] end
  return 0
end
return { name = "args", models = { m = m } }
