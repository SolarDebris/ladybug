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
-- args.plan = { {at, kind}, ... } (at in ns, ascending): frames of its
-- own, each sent where the medium is free and stays so -- 10 us (rounded
-- up to a whole microsecond) after the end of the first acknowledgement
-- heard at or after `at`: whoever sends next must assess the channel
-- first, 128 us, and finds this frame. On args.on plus args.shift. Kinds:
--   "hold"    127 bytes nobody takes for a frame (the FCS is wrong),
--             4.256 ms on air: a clear channel assessment in that time
--             is busy
--   "member"  a data frame that asks for an acknowledgement, its FCS
--             right, to the radio that has just received the
--             acknowledgement (the source of the frame before it), in
--             its PAN: that radio acknowledges it
--   "foreign" the same to an extended address nobody has: nobody does
--   "pan"     the same to that radio in another PAN (0x1234): nobody does
-- (their sequence numbers 0x21, 0x22, 0x23 by kind, so that the check
-- finds their acknowledgements, or none). args.hold = at is the plan
-- { {at, "hold"} }.
local peer = {}

local BYTE = 32000          -- ns a byte at 250 kb/s
local NOTICE = 24000        -- ns from a frame's first bit to its arrival
local K_SEND = 1
local SEQ = { member = 0x21, foreign = 0x22, pan = 0x23 }

function peer.create(dev, args)
  local jam = type(args.jam) == "table" and args.jam or nil
  local plan = {}
  if type(args.plan) == "table" then
    for i, e in ipairs(args.plan) do plan[i] = { at = math.tointeger(e[1]), kind = e[2] } end
  elseif math.tointeger(args.hold) then
    plan[1] = { at = math.tointeger(args.hold), kind = "hold" }
  end
  return { from = jam and math.tointeger(jam[1]) or -1, to = jam and math.tointeger(jam[2]) or -1,
           on = math.tointeger(args.on) or 2480, shift = math.tointeger(args.shift) or 0,
           mode = math.tointeger(args.mode) or 0, len = math.tointeger(args.len) or 60,
           plan = plan, next = 1, armed = false, last_src = "", jammed = 0 }
end

function peer.read() return 0 end
function peer.write() end

-- IEEE 802.15.4's FCS: the ITU-T CRC-16 from 0, bits least significant
-- first, sent low byte first.
local function fcs(s)
  local crc = 0
  for i = 1, #s do
    crc = crc ~ s:byte(i)
    for _ = 1, 8 do
      if crc & 1 ~= 0 then crc = (crc >> 1) ~ 0x8408 else crc = crc >> 1 end
    end
  end
  return string.pack("<I2", crc)
end

-- One address byte (the SFD), four of preamble, not whitened; the PHR and
-- the PSDU.
local function frame154(mhz, t, psdu)
  return string.pack("<I2BBI8", mhz, 4, (4 << 4) | (1 << 1), t) .. "\xa7" .. string.char(#psdu) .. psdu
end

function peer.tick(self, dev, key, now)
  if key == K_SEND then
    local e = self.plan[self.next]
    self.next = self.next + 1
    self.armed = false
    local psdu
    if e.kind == "hold" then
      psdu = string.rep("\x5a", 127)
    else
      -- A data frame: acknowledgement asked for, the PAN compressed,
      -- extended addresses, version 2006 (as the members' own); the
      -- payload not 6LoWPAN (RFC 4944's NALP).
      local pan = e.kind == "pan" and "\x34\x12" or "\xcd\xab"
      local dst = e.kind == "foreign" and "\x11\x22\x33\x44\x55\x66\x77\x88" or self.last_src
      local body = "\x61\xdc" .. string.char(SEQ[e.kind]) .. pan .. dst .. "\x99\x88\x77\x66\x55\x44\x33\x22" .. "\x00peer"
      psdu = body .. fcs(body)
    end
    dev:net_send(frame154(self.on + self.shift, now, psdu))
    dev:log(string.format("sent %s at %d", e.kind, now))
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
          dev:net_send(frame154(mhz + self.shift, now, string.rep("\x5a", self.len)))
        else
          dev:net_send(string.pack("<I2BBI8", mhz + self.shift, 0, 0, now) .. "\x55\xaa\x55\xaa" .. string.rep("\xa5", self.len))
        end
        self.jammed = self.jammed + 1
        if self.jammed == 1 then dev:log("jamming") end
      end
      -- A data frame between extended addresses in one PAN: its source, after the
      -- frame control field, the sequence number, the PAN and the
      -- destination.
      if phr >= 23 and frame:byte(15) & 0x47 == 0x41 and frame:byte(16) & 0xcc == 0xcc then self.last_src = frame:sub(28, 35) end
      local e = self.plan[self.next]
      if phr == 5 and e and not self.armed and now >= e.at and (e.kind == "hold" or e.kind == "foreign" or #self.last_src == 8) then
        self.armed = true
        local t = first + (6 + phr) * BYTE + 10000
        dev:schedule(K_SEND, (t + 999) // 1000 * 1000)
      end
    end
  end
end

return { name = "peer_154", models = { peer = peer } }
