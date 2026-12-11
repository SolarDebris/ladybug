-- A scripted peer on a radio link (docs/link.md): a jammer. Whenever a
-- frame arrives (at its ADDRESS, as every end hears it) it transmits one
-- of its own at once, args.len bytes after an address nobody listens for,
-- on the frame's frequency plus args.shift MHz -- with args.shift 0 it is
-- on air while the frame it heard still is. args.stamp is what its
-- header says of its first bit, in ns after the moment it hands the frame
-- over (a peer's ticks are ns): 0 the truth; far before or after, a time
-- the link does not believe and counts (`late`, `early`).
-- tests/firmware/link_radio_check.py's jam part runs it.
local peer = {}

function peer.create(dev, args)
  return { shift = math.tointeger(args.shift) or 0, len = math.tointeger(args.len) or 20,
           stamp = math.tointeger(args.stamp) or 0, heard = 0 }
end

function peer.read() return 0 end
function peer.write() end

function peer.tick(self, dev, key, now)
  if key ~= 15 then return end
  while dev:net_pending() do
    local frame = dev:net_recv()
    if not frame then break end
    local mhz, mode = string.unpack("<I2B", frame)
    self.heard = self.heard + 1
    -- Flags 0: the mode's BLE preamble and a four-byte address, not whitened.
    local t = now + self.stamp
    if t < 0 then t = 0 end
    dev:net_send(string.pack("<I2BBI8", mhz + self.shift, mode, 0, t) .. "\x55\xaa\x55\xaa" .. string.rep("\xa5", self.len))
  end
  if self.heard == 1 then dev:log("jamming\n") end
end

return { name = "peer_radio_jam", models = { peer = peer } }
