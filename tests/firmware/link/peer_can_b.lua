-- peer_can_b.lua -- a scripted peer (docs/link.md, "A scripted peer") that
-- plays node B of firmware/io/can/main_f407.c on a CAN bus, so node A --
-- the real firmware on an STM32F407 -- runs its whole dialogue against a
-- script:
--
--   1. at args.first_ns (default 5011900: inside the bit before the one
--      A's first frame is ready at) it offers 0x0F0, which wins the
--      arbitration against A's 0x123;
--   2. it answers each ping (0x101) with a pong (0x201, the bytes inverted);
--   3. once the fourth pong is confirmed it offers 0x300, 0x100 and 0x200
--      at once: the bus takes them by identifier;
--   4. once those are confirmed, an extended frame (0x18FF0001, eight
--      bytes); and it answers the remote frame for 0x150.
--
-- Link file:
--   "b": {"script": "peer_can_b.lua"}
--   {"kind": "can", "ends": ["a:can1", "b:can"], "bitrate": 500000}

local RX = 15 -- the link's key: a frame or a confirmation arrived
local FIRST = 0
local EFF, RTR = 0x80000000, 0x40000000
local CONFIRM = 0x80

-- A 16-byte frame (src/emu/io/candev.zig): the identifier word, the DLC,
-- flags, a tag of the sender's, a pad byte, eight data bytes.
local function frame(word, data, dlc, tag)
  return string.pack("<I4BBBB", word, dlc or #data, 0, tag or 0, 0) .. data .. string.rep("\0", 8 - #data)
end

local peer = {}

function peer.create(dev, args)
  dev:can_online(1)
  dev:schedule(FIRST, args.first_ns or 5011900)
  return { pongs = 0, confirmed = 0, rx = 0 }
end

function peer.tick(self, dev, key, now)
  if key == FIRST then
    dev:can_send(frame(0x0F0, "\xde\xad\xbe\xef", 4, 1))
    return
  end
  while dev:can_pending() do
    local f = dev:can_recv()
    local word, dlc, flags, tag = string.unpack("<I4BBB", f)
    if flags & CONFIRM ~= 0 then
      self.confirmed = self.confirmed + 1
      if tag == 2 then
        self.pongs = self.pongs + 1
        if self.pongs == 4 then
          dev:can_send(frame(0x300, "\0", 1, 3))
          dev:can_send(frame(0x100, "\1", 1, 3))
          dev:can_send(frame(0x200, "\2", 1, 3))
          self.boxes = 0
        end
      elseif tag == 3 then
        self.boxes = self.boxes + 1
        if self.boxes == 3 then
          dev:can_send(frame(EFF | 0x18FF0001, "\1\2\3\4\5\6\7\8", 8, 4))
        end
      end
    else
      self.rx = self.rx + 1
      dev:log(string.format("b: rx 0x%x [%d] at %d ns", word, dlc, now))
      if word == 0x101 then
        local d = {}
        for i = 1, 4 do d[i] = string.char(~f:byte(8 + i) & 0xff) end
        dev:can_send(frame(0x201, table.concat(d), 4, 2))
      elseif word == RTR | 0x150 then
        dev:can_send(frame(0x150, "\xca\xfe\x00\x01", 4, 5))
      end
    end
  end
end

-- A peer is a model with no registers: these are never called.
function peer.read() return 0 end
function peer.write() end

return { name = "peer_can_b", models = { peer = peer } }
