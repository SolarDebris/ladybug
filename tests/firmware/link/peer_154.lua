-- A scripted peer on a radio link (docs/link.md) beside two IEEE 802.15.4
-- radios on channel 26 (2480 MHz): tests/firmware/link_154_check.py's
-- third end. A peer's ticks are ns; an 802.15.4 frame arrives 24 us
-- after its first bit, and a byte of it is 32 us on air.
--
-- args.jam = {from, to} (ns): in that time, whenever an 802.15.4 frame
-- longer than an acknowledgement arrives on args.on (MHz, default 2480),
-- transmit at once on that frequency plus args.shift -- a BLE 1 Mb/s
-- frame of args.len bytes after its address (args.mode 0, the default),
-- or an 802.15.4 frame of args.len bytes of PSDU (args.mode 4). With
-- shift 0 it is on air while the frame it heard still is: the two
-- corrupt each other at a receiver, whatever their modes.
--
-- args.hold (ns): hold the channel once. At the end of the first
-- acknowledgement heard at or after that time -- the medium is free
-- then: whoever sends next must assess the channel first, 128 us --
-- wait 10 us and transmit one 802.15.4 frame of args.hold_len bytes
-- (default 127: 4.256 ms on air) on args.on plus args.shift. A clear channel assessment in that time finds it.
local peer = {}

local BYTE = 32000          -- ns a byte at 250 kb/s
local NOTICE = 24000        -- ns from a frame's first bit to its arrival
local K_HOLD = 1

function peer.create(dev, args)
  local jam = type(args.jam) == "table" and args.jam or nil
  return { from = jam and math.tointeger(jam[1]) or -1, to = jam and math.tointeger(jam[2]) or -1,
           on = math.tointeger(args.on) or 2480, shift = math.tointeger(args.shift) or 0,
           mode = math.tointeger(args.mode) or 0, len = math.tointeger(args.len) or 60,
           hold = math.tointeger(args.hold) or -1, hold_len = math.tointeger(args.hold_len) or 127,
           held = false, jammed = 0 }
end

function peer.read() return 0 end
function peer.write() end

local function frame154(mhz, t, len)
  -- One address byte (the SFD), four of preamble, not whitened; the PHR
  -- and a PSDU nobody takes for a frame (its FCS is wrong).
  return string.pack("<I2BBI8", mhz, 4, (4 << 4) | (1 << 1), t) .. "\xa7" .. string.char(len) .. string.rep("\x5a", len)
end

function peer.tick(self, dev, key, now)
  if key == K_HOLD then
    dev:net_send(frame154(self.on + self.shift, now, self.hold_len))
    dev:log(string.format("held the channel from %d\n", now))
    return
  end
  if key ~= 15 then return end
  while dev:net_pending() do
    local frame, at = dev:net_recv()
    if not frame then break end
    local mhz, mode = string.unpack("<I2B", frame)
    if mode == 4 and mhz == self.on and #frame >= 14 then
      local phr = frame:byte(14)
      local first = (at or now) - NOTICE
      if phr > 5 and now >= self.from and now < self.to then
        if self.mode == 4 then
          dev:net_send(frame154(mhz + self.shift, now, self.len))
        else
          dev:net_send(string.pack("<I2BBI8", mhz + self.shift, 0, 0, now) .. "\x55\xaa\x55\xaa" .. string.rep("\xa5", self.len))
        end
        self.jammed = self.jammed + 1
        if self.jammed == 1 then dev:log("jamming\n") end
      end
      if phr == 5 and self.hold >= 0 and not self.held and now >= self.hold then
        self.held = true
        dev:schedule(K_HOLD, first + (6 + phr) * BYTE + 10000)
      end
    end
  end
end

return { name = "peer_154", models = { peer = peer } }
