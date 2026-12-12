-- esp_wifi_port.lua: the device half of the ESP Wi-Fi stub (PLAN.md M33
-- FT-12 stage 6; docs/hle.md, "The ESP Wi-Fi stub"). Espressif's Wi-Fi
-- libraries drive a MAC and a radio nobody documents; ladybug replaces
-- them at their API with the handlers of plugins/hle/esp_wifi.lua, and
-- this is what those handlers talk to: a paravirtual port, not a model of
-- any hardware. It holds the station's state, so that a snapshot does
-- (the handlers keep none), the packet port the frames leave and arrive
-- by, and the interrupt that wakes the handlers' task. There is no QEMU
-- device to compare it with: Espressif's fork has no Wi-Fi.
--
--   { "name": "wifi", "plugin": "esp_wifi_port.lua", "model": "wifi_port",
--     "base": "0x60033000", "size": "0x1000", "irq": 0,
--     "net": { "wake": true },
--     "args": { "mac": "52:54:00:12:34:56", "poll": 0 } }
--
-- on the ESP32-C3: the first page of the libraries' MAC registers and
-- ETS_WIFI_MAC_INTR_SOURCE. The page is the real MAC's: a function of the
-- libraries that the handlers do not replace, if the application reaches
-- one, writes there too. A command therefore carries a key (CMD, below): a
-- write without it is refused with a line and counted. The other
-- registers have no such guard; they only hold words until a command or a
-- handler uses them.
--
-- args: mac (the station's address; default 52:54:00:12:34:56), bssid (the
-- access point's, default 02:00:00:00:00:01), channel (default 1), rssi
-- (dBm, default -40), poll (instructions between looks at a port with a
-- source of its own -- socket, TAP, pcap_in; default 20000, 0 for none: a
-- linked set's Ethernet end needs none, its port's `"wake": true` has the
-- link arm timer 15 at each arrival, docs/link.md).
--
-- Registers (32-bit, little-endian; only the handlers use them):
--   0x00 ID        r   0x69666957 ("WiFi")
--   0x04 STATE     r   bit 0 initialised, 1 started, 2 connected, 3 the
--                      interrupt line
--   0x08 CMD       w   0x57460000 ("WF", the key) plus 1 INIT, 2 DEINIT
--                      (everything forgotten), 3 START (queues
--                      WIFI_EVENT_STA_START), 4 STOP (queues
--                      STA_DISCONNECTED if connected, then STA_STOP),
--                      5 CONNECT (queues STA_CONNECTED), 6 DISCONNECT
--                      (queues STA_DISCONNECTED), 7 ACK (the line down
--                      until the next event or frame). Anything else is
--                      not a command: logged, counted, nothing done
--   0x0c EVENT     r   the oldest queued event's id plus one, taken from
--                      the queue; 0 when there is none
--   0x10 MODE, 0x14 TASK, 0x18 RXCB, 0x1c INTR, 0x38 CFG_SIZE
--                  rw  words the handlers keep here: the wifi_mode_t, the
--                      task's handle, the station's receive callback, the
--                      interrupt's handle, sizeof(wifi_config_t)
--   0x20 TX_ADDR   rw  a frame's address in guest memory
--   0x24 TX_LEN    w   send that many bytes from TX_ADDR, as they are
--                      (no padding to Ethernet's 60: an 802.11 frame has
--                      no minimum, and no end of a ladybug link pads);
--                      r: 0 sent, 1 not connected, 2 the buffer is not
--                      memory, 3 longer than 1514 or shorter than 14,
--                      4 not started
--   0x28 RX_LEN    r   the oldest received frame's length; 0: none
--   0x2c RX_ADDR   w   copy that frame to this address and drop it from
--                      the queue; r: the bytes copied. Address 0, a frame
--                      longer than RX_MAX or an address that is not
--                      memory: dropped without a copy and counted
--   0x58 RX_MAX    rw  the most RX_ADDR may copy: the buffer's size
--   0x30 CFG_PUT   w   keep CFG_SIZE bytes of guest memory from this
--                      address (the station's wifi_config_t)
--   0x34 CFG_GET   w   write them back to this address; r: 1 if the last
--                      CFG_PUT or CFG_GET found memory there
--   0x54 CFG_WORD  w   an offset into the kept configuration; r: the four
--                      bytes there, little-endian (zeros past its end or
--                      with none kept) -- the handlers read the SSID so,
--                      with no guest memory to borrow
--   0x3c MAC_LO, 0x40 MAC_HI
--                  rw  the station's address, bytes 0-3 and 4-5
--   0x44 BSSID_LO, 0x48 BSSID_HI, 0x4c CHANNEL, 0x50 RSSI
--                  r   the access point as args describe it
--
-- Events are WIFI_EVENT ids (esp_wifi_types_generic.h): STA_START 2,
-- STA_STOP 3, STA_CONNECTED 4, STA_DISCONNECTED 5. A command that changes
-- nothing (START when started, CONNECT when connected or not started,
-- DISCONNECT when not connected) queues nothing.
--
-- Frames are Ethernet II, as they are at esp_wifi_internal_tx and the
-- receive callback. One that arrives while connected, for the station's
-- address or a group address, of 14 to 1514 bytes, is queued (32; then it
-- is dropped and counted) and the interrupt raised; any other is dropped
-- and counted: a station that is not associated hears nothing. Leaving the
-- access point empties the queue.

local wp = {}

local ID = 0x69666957
local CMD_KEY = 0x57460000
local CMD_INIT, CMD_DEINIT, CMD_START, CMD_STOP, CMD_CONNECT, CMD_DISCONNECT, CMD_ACK = 1, 2, 3, 4, 5, 6, 7
local EV_STA_START, EV_STA_STOP, EV_STA_CONNECTED, EV_STA_DISCONNECTED = 2, 3, 4, 5
local K_POLL, K_WAKE = 0, 15
local RXQ_MAX, FRAME_MIN, FRAME_MAX = 32, 14, 1514
local CFG_MAX = 1024

local function parse_mac(s, what)
  local m = {}
  for h in s:gmatch("%x%x") do m[#m + 1] = tonumber(h, 16) end
  assert(#m == 6, "wifi_port: args." .. what .. " must be six hex bytes")
  return m
end

local function lo(m) return m[1] | (m[2] << 8) | (m[3] << 16) | (m[4] << 24) end
local function hi(m) return m[5] | (m[6] << 8) end

local function clear(self)
  self.inited, self.started, self.connected = false, false, false
  self.mode, self.task, self.rxcb, self.intr = 0, 0, 0, 0
  self.cfg, self.cfg_ok = "", 0
  self.events, self.rxq = {}, {}
  self.tx_addr, self.tx_status, self.rx_copied, self.rx_max, self.cfg_off = 0, 0, 0, 0, 0
  self.line = false
end

local function raise(self, dev)
  if not self.line then
    self.line = true
    dev:irq(0, true)
  end
end

local function event(self, dev, id)
  self.events[#self.events + 1] = id
  raise(self, dev)
end

local function leave(self, dev)
  self.connected = false
  self.rxq = {}
  event(self, dev, EV_STA_DISCONNECTED)
end

local function command(self, dev, v)
  local c = v - CMD_KEY
  if c < CMD_INIT or c > CMD_ACK then
    self.stray = self.stray + 1
    dev:log(string.format("wifi_port: 0x%08x written to CMD is not a command of the Wi-Fi stub's (an unreplaced " ..
                          "function of the Wi-Fi libraries writing its MAC's register?): ignored", v))
    return
  end
  if c == CMD_INIT then
    self.inited = true
  elseif c == CMD_DEINIT then
    local mac, size = self.mac, self.cfg_size
    clear(self)
    self.mac, self.cfg_size = mac, size
    dev:irq(0, false)
  elseif c == CMD_START then
    if self.inited and not self.started then
      self.started = true
      event(self, dev, EV_STA_START)
    end
  elseif c == CMD_STOP then
    if self.started then
      if self.connected then leave(self, dev) end
      self.started = false
      event(self, dev, EV_STA_STOP)
    end
  elseif c == CMD_CONNECT then
    if self.started and not self.connected then
      self.connected = true
      event(self, dev, EV_STA_CONNECTED)
    end
  elseif c == CMD_DISCONNECT then
    if self.connected then leave(self, dev) end
  elseif c == CMD_ACK then
    if self.line then
      self.line = false
      dev:irq(0, false)
    end
  end
end

-- A frame off the port: the station's, a group's, or nobody's.
local function receive(self, dev, f)
  if not self.connected then
    self.unheard = self.unheard + 1
    return
  end
  if #f < FRAME_MIN or #f > FRAME_MAX then
    self.filtered = self.filtered + 1
    return
  end
  local b1, b2, b3, b4, b5, b6 = f:byte(1, 6)
  local m = self.mac
  if b1 & 1 == 0 and (b1 ~= m[1] or b2 ~= m[2] or b3 ~= m[3] or b4 ~= m[4] or b5 ~= m[5] or b6 ~= m[6]) then
    self.filtered = self.filtered + 1
    return
  end
  if #self.rxq >= RXQ_MAX then
    self.overrun = self.overrun + 1
    return
  end
  self.rxq[#self.rxq + 1] = f
  self.rx_frames = self.rx_frames + 1
  raise(self, dev)
end

local function arrivals(self, dev)
  while dev:net_pending() do
    local f = dev:net_recv()
    if not f then return end
    receive(self, dev, f)
  end
end

local function transmit(self, dev, len)
  if not self.started then self.tx_status = 4; return end
  if not self.connected then self.tx_status = 1; return end
  if len < FRAME_MIN or len > FRAME_MAX then self.tx_status = 3; return end
  local data = dev:mem_read(self.tx_addr, len)
  if not data then self.tx_status = 2; return end
  dev:net_send(data)
  self.tx_frames = self.tx_frames + 1
  self.tx_status = 0
end

local function arm_poll(self, dev)
  if self.poll > 0 then
    dev:host_poll(K_POLL)
    dev:schedule(K_POLL, dev:icount() + self.poll)
  end
end

function wp.create(dev, args)
  local s = { mac = parse_mac(args.mac or "52:54:00:12:34:56", "mac"),
              bssid = parse_mac(args.bssid or "02:00:00:00:00:01", "bssid"),
              channel = math.tointeger(args.channel) or 1, rssi = math.tointeger(args.rssi) or -40,
              poll = math.tointeger(args.poll) or 20000, cfg_size = 0,
              rx_frames = 0, tx_frames = 0, unheard = 0, filtered = 0, overrun = 0, undelivered = 0, stray = 0 }
  s.mac0 = s.mac
  clear(s)
  arm_poll(s, dev)
  return s
end

function wp.reset(self, dev, kind)
  clear(self)
  self.mac, self.cfg_size = self.mac0, 0
  dev:irq(0, false)
  arm_poll(self, dev)
end

function wp.tick(self, dev, key, now)
  arrivals(self, dev)
  if key == K_WAKE then
    -- A linked port's next arrival, if it is still to come.
    local n = dev:net_next()
    if n and n > now then dev:schedule(K_WAKE, n) end
  elseif self.poll > 0 then
    dev:schedule(K_POLL, now + self.poll)
  end
end

function wp.read(self, dev, offset, size)
  if offset == 0x00 then return ID end
  if offset == 0x04 then
    return (self.inited and 1 or 0) | (self.started and 2 or 0) | (self.connected and 4 or 0) | (self.line and 8 or 0)
  end
  if offset == 0x0c then
    local id = table.remove(self.events, 1)
    return id and id + 1 or 0
  end
  if offset == 0x10 then return self.mode end
  if offset == 0x14 then return self.task end
  if offset == 0x18 then return self.rxcb end
  if offset == 0x1c then return self.intr end
  if offset == 0x20 then return self.tx_addr end
  if offset == 0x24 then return self.tx_status end
  if offset == 0x28 then return self.rxq[1] and #self.rxq[1] or 0 end
  if offset == 0x2c then return self.rx_copied end
  if offset == 0x34 then return self.cfg_ok end
  if offset == 0x38 then return self.cfg_size end
  if offset == 0x3c then return lo(self.mac) end
  if offset == 0x40 then return hi(self.mac) end
  if offset == 0x44 then return lo(self.bssid) end
  if offset == 0x48 then return hi(self.bssid) end
  if offset == 0x4c then return self.channel end
  if offset == 0x50 then return self.rssi & 0xffffffff end
  if offset == 0x54 then
    local w = self.cfg:sub(self.cfg_off + 1, self.cfg_off + 4)
    return (string.unpack("<I4", w .. string.rep("\0", 4 - #w)))
  end
  if offset == 0x58 then return self.rx_max end
  return 0
end

function wp.write(self, dev, offset, size, value)
  local v = value & 0xffffffff
  if offset == 0x08 then
    command(self, dev, v)
  elseif offset == 0x10 then self.mode = v
  elseif offset == 0x14 then self.task = v
  elseif offset == 0x18 then self.rxcb = v
  elseif offset == 0x1c then self.intr = v
  elseif offset == 0x20 then self.tx_addr = v
  elseif offset == 0x24 then
    transmit(self, dev, v)
  elseif offset == 0x2c then
    local f = table.remove(self.rxq, 1)
    self.rx_copied = 0
    if f and v ~= 0 and #f <= self.rx_max and dev:mem_write(v, f) then
      self.rx_copied = #f
    elseif f then
      self.undelivered = self.undelivered + 1
    end
  elseif offset == 0x30 then
    local data = self.cfg_size > 0 and dev:mem_read(v, self.cfg_size) or nil
    self.cfg_ok = data and 1 or 0
    if data then self.cfg = data end
  elseif offset == 0x34 then
    self.cfg_ok = (#self.cfg > 0 and dev:mem_write(v, self.cfg)) and 1 or 0
  elseif offset == 0x38 then
    if v <= CFG_MAX then self.cfg_size = v end
  elseif offset == 0x3c then
    local m = self.mac
    self.mac = { v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff, m[5], m[6] }
  elseif offset == 0x40 then
    local m = self.mac
    self.mac = { m[1], m[2], m[3], m[4], v & 0xff, (v >> 8) & 0xff }
  elseif offset == 0x54 then self.cfg_off = v
  elseif offset == 0x58 then self.rx_max = v
  end
end

return { name = "lib-esp-wifi-port", models = { wifi_port = wp } }
