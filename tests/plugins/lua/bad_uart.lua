-- A UART whose data register raises: the run must stop with plugin-error.
local u = {}
function u.create() return {} end
function u.read(self, dev, off) return off == 0x18 and 0x90 or 0 end
function u.write(self, dev, off, size, value)
  if off == 0 then error("DR write rejected") end
end
return { name = "baduart", models = { pl011 = u } }
