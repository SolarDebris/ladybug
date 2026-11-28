-- nrf_usbd.lua: the nRF52840/nRF52833/nRF52820 USB device controller
-- (USBD, the nRF52840 product specification section 6.35) on ladybug's
-- USB port (PLAN.md M28 IO-3; docs/devices.md):
--
--   { "name": "usbd", "plugin": "nrf_usbd.lua", "model": "usbd", "base": "0x40027000",
--     "size": "0x1000", "irq": 39, "usb": { "usbip": "@ladybug-usb" } }
--
-- Covers: ENABLE (EVENTCAUSE.READY at once: no errata delays), USBPULLUP
-- (the connect), the events and INTEN/INTENSET/INTENCLR with the interrupt
-- (one line: any event whose INTEN bit is set); EasyDMA for the control,
-- bulk and interrupt endpoints -- TASKS_STARTEPIN[n] copies EPIN[n].MAXCNT
-- bytes from EPIN[n].PTR into the endpoint (EVENTS_STARTED, ENDEPIN[n],
-- AMOUNT) for the host's next IN token, which takes it (EP0DATADONE on
-- EP0, else EPDATA with the IN bit of EPDATASTATUS); an OUT packet the
-- host sends is ACKed into the endpoint's buffer when it is free (on EP0
-- only after TASKS_EP0RCVOUT; on another endpoint when EPOUTEN has it and
-- the last packet was taken) -- SIZE.EPOUT[n], EP0DATADONE or EPDATA with
-- the OUT bit -- and TASKS_STARTEPOUT[n] copies it to EPOUT[n].PTR (up to
-- MAXCNT, AMOUNT, ENDEPOUT[n]), freeing the buffer; SETUP (BMREQUESTTYPE
-- ... WLENGTHH, EVENTS_EP0SETUP); TASKS_EP0STATUS lets the status stage
-- complete, TASKS_EP0STALL stalls the control transfer; SET_ADDRESS is the
-- hardware's (USBADDR, the status stage done by itself, as the USBD does);
-- EPSTALL and HALTED.EPIN/EPOUT for the other endpoints (a halted endpoint
-- STALLs); a bus reset (EVENTS_USBRESET, USBADDR 0); FRAMECNTR from the
-- clock; EPINEN/EPOUTEN; DTOGGLE, ISOSPLIT, LOWPOWER and the errata
-- registers (0x800 on) as storage.
--
-- Leaves out: isochronous endpoints (their URBs are refused), SHORTS,
-- suspend/resume/wake-up (EVENTCAUSE SUSPEND/RESUME never set), SOF
-- events (unless INTEN.SOF: one per args.sof instructions), DPDM driving,
-- data toggles, the POWER block's USB events (USBDETECTED/USBPWRRDY: a
-- driver is told by its board code, as TinyUSB's is from USBREGSTATUS),
-- timing. The host side -- debounce, gaps between control transfers, the
-- reset recovery time -- is stm32_otg.lua's.

local usbd = {}

local EV_USBRESET, EV_STARTED, EV_EP0DATADONE, EV_SOF, EV_USBEVENT, EV_EP0SETUP, EV_EPDATA = 0, 1, 10, 21, 22, 23, 24
local function EV_ENDEPIN(n) return 2 + n end
local function EV_ENDEPOUT(n) return 12 + n end
local INTEN, INTENSET, INTENCLR = 0x300, 0x304, 0x308
local EVENTCAUSE, EPSTATUS, EPDATASTATUS, USBADDR = 0x400, 0x468, 0x46c, 0x470
local ENABLE, USBPULLUP, EPINEN, EPOUTEN, EPSTALL, FRAMECNTR = 0x500, 0x504, 0x510, 0x514, 0x518, 0x520
local EPIPE, ESHUTDOWN, EOVERFLOW, EPROTO = -32, -108, -75, -71
local MPS0 = 64

local function hex(s)
  return (s:gsub(".", function(ch) return string.format("%02x ", ch:byte()) end)):sub(1, -2)
end

local function reset(self)
  self.r = { [INTEN] = 0, [EVENTCAUSE] = 0, [EPDATASTATUS] = 0, [USBADDR] = 0, [ENABLE] = 0, [USBPULLUP] = 0,
             [EPINEN] = 1, [EPOUTEN] = 1 }
  self.ev = {}
  self.setup = string.rep("\0", 8)
  self.ep = {}
  for n = 0, 7 do
    self.ep[n] = { inbuf = nil, outbuf = nil, inptr = 0, inmax = 0, inamount = 0, outptr = 0, outmax = 0,
                   outamount = 0, halted_in = false, halted_out = false, inq = {}, outq = {} }
  end
  self.ctrl, self.ctrlq = nil, {}
  self.ep0rcvout, self.ep0status, self.ep0stall = false, false, false
  self.connected_at = nil
  self.ctrl_done_at = 0
end

function usbd.create(dev, args)
  local s = { poll = math.tointeger(args.poll) or 2000, debounce = math.tointeger(args.debounce) or 50000,
              gap = math.tointeger(args.gap) or 5000, recovery = math.tointeger(args.recovery) or 20000,
              sof = math.tointeger(args.sof) or 64000, log = args.log and true or false, next_sof = 0 }
  reset(s)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + s.poll)
  return s
end

function usbd.reset(self, dev, kind)
  reset(self)
  dev:irq(0, false)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + self.poll)
end

local function R(self, o) return self.r[o] or 0 end

local function update_irq(self, dev)
  local en = R(self, INTEN)
  local on = false
  for i, v in pairs(self.ev) do
    if v and en & (1 << i) ~= 0 then on = true; break end
  end
  dev:irq(0, on)
end

local function event(self, i) self.ev[i] = true end

-- -- the endpoints as the bus sees them ------------------------------------

-- The host's IN token: the packet waiting in endpoint n (taken), false (NAK)
-- or "stall".
local function in_token(self, n)
  local e = self.ep[n]
  if n ~= 0 and e.halted_in then return "stall" end
  if n == 0 and self.ep0stall then return "stall" end
  if not e.inbuf then return false end
  local p = e.inbuf
  e.inbuf = nil
  if n == 0 then event(self, EV_EP0DATADONE)
  else
    self.r[EPDATASTATUS] = R(self, EPDATASTATUS) | (1 << n)
    event(self, EV_EPDATA)
  end
  return p
end

-- An OUT packet for endpoint n: true (ACK), false (NAK) or "stall".
local function out_packet(self, n, data)
  local e = self.ep[n]
  if n == 0 then
    if self.ep0stall then return "stall" end
    if not self.ep0rcvout or e.outbuf then return false end
    self.ep0rcvout = false
    e.outbuf = data
    event(self, EV_EP0DATADONE)
    return true
  end
  if e.halted_out then return "stall" end
  if R(self, EPOUTEN) & (1 << n) == 0 or e.outbuf then return false end
  e.outbuf = data
  self.r[EPDATASTATUS] = R(self, EPDATASTATUS) | (1 << (16 + n))
  event(self, EV_EPDATA)
  return true
end

local function done(self, dev, u, status, data)
  if u.setup then self.ctrl_done_at = dev:icount() end
  if self.log and u.setup then
    dev:log(string.format("usb: setup %s -> %s", hex(u.setup),
      status == 0 and (u.inn and (#data .. " bytes" .. (#data > 0 and ": " .. hex(data:sub(1, 16)) .. (#data > 16 and " ..." or "") or ""))
                       or "ok") or (status == EPIPE and "STALL" or ("error " .. status))))
  end
  if u.inn then dev:usb_done(u.id, status, data or "") else dev:usb_done(u.id, status, u.off or 0) end
end

local function run_ctrl(self, dev)
  local c = self.ctrl
  if not c then
    if #self.ctrlq == 0 then return false end
    if dev:icount() - self.ctrl_done_at < self.gap then return false end
    c = table.remove(self.ctrlq, 1)
    c.acc, c.off, c.got = {}, 0, 0
    c.wlen = string.unpack("<I2", c.setup, 7)
    -- A SETUP ends whatever the last control transfer left: the stall,
    -- the status and receive permissions, a packet not taken.
    self.ep0stall, self.ep0status, self.ep0rcvout = false, false, false
    self.ep[0].inbuf, self.ep[0].outbuf = nil, nil
    self.setup = c.setup
    event(self, EV_EP0SETUP)
    self.ctrl = c
    if c.setup:byte(1) == 0x00 and c.setup:byte(2) == 5 then
      -- SET_ADDRESS: the USBD takes the address and does the status stage.
      self.r[USBADDR] = c.setup:byte(3) & 0x7f
      self.ctrl = nil
      done(self, dev, c, 0, "")
      return true
    end
    if c.inn and c.wlen > 0 then c.stage = "din"
    elseif not c.inn and #c.data > 0 then c.stage = "dout"
    else c.stage = "sin" end
    return true
  end
  local st = c.stage
  local function stall() self.ctrl = nil; done(self, dev, c, EPIPE, ""); return true end
  if st == "din" then
    local p = in_token(self, 0)
    if p == "stall" then return stall() end
    if not p then
      -- The device may end the data stage early with the status (a
      -- shorter answer than wLength that is a multiple of MPS).
      if self.ep0status then c.stage = "sout"; return true end
      return false
    end
    c.acc[#c.acc + 1] = p
    c.got = c.got + #p
    if #p < MPS0 or c.got >= c.wlen then c.stage = "sout" end
    return true
  elseif st == "sout" then
    if self.ep0stall then return stall() end
    if not self.ep0status then return false end
    self.ctrl = nil
    local d = table.concat(c.acc)
    if #d > c.len then done(self, dev, c, EOVERFLOW, d:sub(1, c.len)) else done(self, dev, c, 0, d) end
    return true
  elseif st == "dout" then
    local chunk = c.data:sub(c.off + 1, c.off + MPS0)
    local ok = out_packet(self, 0, chunk)
    if ok == "stall" then return stall() end
    if not ok then return false end
    c.off = c.off + #chunk
    if c.off >= #c.data then c.stage = "sin" end
    return true
  elseif st == "sin" then
    if self.ep0stall then return stall() end
    if not self.ep0status then return false end
    self.ctrl = nil
    done(self, dev, c, 0, "")
    return true
  end
  return false
end

local function run_in(self, dev, n, mps)
  local q = self.ep[n].inq
  local u = q[1]
  if not u then return false end
  local p = in_token(self, n)
  if p == "stall" then table.remove(q, 1); done(self, dev, u, EPIPE, ""); return true end
  if not p then return false end
  u.acc[#u.acc + 1] = p
  u.got = u.got + #p
  if #p < mps or u.got >= u.len then
    table.remove(q, 1)
    local d = table.concat(u.acc)
    if #d > u.len then done(self, dev, u, EOVERFLOW, d:sub(1, u.len)) else done(self, dev, u, 0, d) end
  end
  return true
end

local function run_out(self, dev, n, mps)
  local q = self.ep[n].outq
  local u = q[1]
  if not u then return false end
  local chunk = u.data:sub(u.off + 1, u.off + mps)
  local zlp_due = u.off >= #u.data
  local ok = out_packet(self, n, chunk)
  if ok == "stall" then table.remove(q, 1); done(self, dev, u, EPIPE); return true end
  if not ok then return false end
  u.off = u.off + #chunk
  if u.off >= #u.data then
    if #chunk == mps and u.flags & 0x40 ~= 0 and not zlp_due and #u.data > 0 then return true end
    table.remove(q, 1)
    done(self, dev, u, 0)
  end
  return true
end

-- The packet size of a bulk/interrupt endpoint: the host knows it from the
-- descriptor; the USBD has no MPS register, so it is a packet's worth of
-- what the firmware's DMA gives (64 at full speed).
local BULK_MPS = 64

local function run_bus(self, dev)
  for _ = 1, 256 do
    local moved = run_ctrl(self, dev)
    for n = 1, 7 do
      if run_in(self, dev, n, BULK_MPS) then moved = true end
      if run_out(self, dev, n, BULK_MPS) then moved = true end
    end
    if not moved then break end
  end
  update_irq(self, dev)
end

local function drop(self, id)
  if self.ctrl and self.ctrl.id == id then self.ctrl = nil; return end
  local function from(q)
    for i, u in ipairs(q) do if u.id == id then table.remove(q, i); return true end end
  end
  if from(self.ctrlq) then return end
  for n = 1, 7 do if from(self.ep[n].inq) or from(self.ep[n].outq) then return end end
end

local function bus_reset(self, dev)
  if self.ctrl then
    local c = self.ctrl
    self.ctrl = nil
    done(self, dev, c, ESHUTDOWN, "")
  end
  self.r[USBADDR] = 0
  for n = 0, 7 do
    local e = self.ep[n]
    e.inbuf, e.outbuf, e.halted_in, e.halted_out = nil, nil, false, false
  end
  self.ep0stall, self.ep0status, self.ep0rcvout = false, false, false
  event(self, EV_USBRESET)
  self.ctrl_done_at = dev:icount() + self.recovery - self.gap
  if self.log then dev:log("usb: bus reset") end
end

local function update_connect(self, dev)
  if R(self, ENABLE) ~= 0 and R(self, USBPULLUP) ~= 0 then
    if not self.connected_at then self.connected_at = dev:icount() end
  else
    self.connected_at = nil
  end
end

local function intake(self, dev, now)
  if not self.connected_at or now - self.connected_at < self.debounce then return end
  if not dev:usb_pending() then return end
  for _ = 1, 64 do
    local kind, id, ep, is_in, setup, data, len, flags = dev:usb_next()
    if not kind then break end
    if kind == "reset" then bus_reset(self, dev)
    elseif kind == "unlink" then drop(self, id)
    else
      local u = { id = id, ep = ep, inn = is_in, setup = setup, data = data, len = len, flags = flags,
                  acc = {}, got = 0, off = 0 }
      if ep == 0 then
        if setup then self.ctrlq[#self.ctrlq + 1] = u else dev:usb_done(id, EPROTO, is_in and "" or 0) end
      elseif ep > 7 then
        dev:usb_done(id, EPIPE, is_in and "" or 0)
      elseif is_in then
        local q = self.ep[ep].inq
        q[#q + 1] = u
      else
        local q = self.ep[ep].outq
        q[#q + 1] = u
      end
    end
  end
end

function usbd.tick(self, dev, key, now)
  update_connect(self, dev)
  intake(self, dev, now)
  if R(self, INTEN) & (1 << EV_SOF) ~= 0 and now >= self.next_sof then
    event(self, EV_SOF)
    self.next_sof = now + self.sof
  end
  run_bus(self, dev)
  dev:schedule(0, now + self.poll)
end

-- -- registers ----------------------------------------------------------------

local function task(self, dev, o)
  if o >= 0x004 and o <= 0x020 then
    -- STARTEPIN[n]: EasyDMA from RAM into the endpoint.
    local n = (o - 0x004) // 4
    local e = self.ep[n]
    local len = e.inmax
    e.inbuf = len > 0 and (dev:mem_read(e.inptr, len) or string.rep("\0", len)) or ""
    e.inamount = len
    event(self, EV_STARTED)
    event(self, EV_ENDEPIN(n))
  elseif o >= 0x028 and o <= 0x044 then
    -- STARTEPOUT[n]: the received packet to RAM; the buffer is free again.
    local n = (o - 0x028) // 4
    local e = self.ep[n]
    local d = e.outbuf or ""
    local k = math.min(#d, e.outmax)
    if k > 0 then dev:mem_write(e.outptr, d:sub(1, k)) end
    e.outamount = k
    e.outbuf = nil
    event(self, EV_STARTED)
    event(self, EV_ENDEPOUT(n))
  elseif o == 0x04c then self.ep0rcvout = true
  elseif o == 0x050 then self.ep0status = true
  elseif o == 0x054 then self.ep0stall = true
  end
end

function usbd.read(self, dev, offset, size)
  local o = offset & ~3
  local v
  if o >= 0x100 and o <= 0x160 then v = self.ev[(o - 0x100) // 4] and 1 or 0
  elseif o == INTENSET or o == INTENCLR then v = R(self, INTEN)
  elseif o >= 0x420 and o <= 0x43c then v = self.ep[(o - 0x420) // 4].halted_in and 1 or 0
  elseif o >= 0x444 and o <= 0x460 then v = self.ep[(o - 0x444) // 4].halted_out and 1 or 0
  elseif o >= 0x480 and o <= 0x49c then v = self.setup:byte((o - 0x480) // 4 + 1)
  elseif o >= 0x4a0 and o <= 0x4bc then
    local b = self.ep[(o - 0x4a0) // 4].outbuf
    v = b and #b or 0
  elseif o == FRAMECNTR then v = (dev:icount() // self.sof) & 0x7ff
  elseif o >= 0x600 and o < 0x6a0 then
    local n, r = (o - 0x600) // 0x14, (o - 0x600) % 0x14
    local e = self.ep[n]
    v = r == 0 and e.inptr or r == 4 and e.inmax or r == 8 and e.inamount or 0
  elseif o >= 0x700 and o < 0x7a0 then
    local n, r = (o - 0x700) // 0x14, (o - 0x700) % 0x14
    local e = self.ep[n]
    v = r == 0 and e.outptr or r == 4 and e.outmax or r == 8 and e.outamount or 0
  else v = R(self, o) end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

function usbd.write(self, dev, offset, size, value)
  local o = offset & ~3
  local v = value & 0xffffffff
  if o < 0x100 then
    if v ~= 0 then task(self, dev, o) end
  elseif o <= 0x160 then
    self.ev[(o - 0x100) // 4] = v ~= 0 or nil
  elseif o == INTEN then self.r[INTEN] = v
  elseif o == INTENSET then self.r[INTEN] = R(self, INTEN) | v
  elseif o == INTENCLR then self.r[INTEN] = R(self, INTEN) & ~v
  elseif o == EVENTCAUSE then self.r[o] = R(self, o) & ~v -- write 1 to clear
  elseif o == EPDATASTATUS then self.r[o] = R(self, o) & ~v
  elseif o == ENABLE then
    self.r[o] = v & 1
    -- The USBD is ready at once (EVENTCAUSE.READY, EVENTS_USBEVENT).
    if v & 1 ~= 0 then self.r[EVENTCAUSE] = R(self, EVENTCAUSE) | 0x800; event(self, EV_USBEVENT) end
    update_connect(self, dev)
  elseif o == USBPULLUP then
    self.r[o] = v & 1
    update_connect(self, dev)
  elseif o == EPSTALL then
    local ep, stall = v & 0xff, v & 0x100 ~= 0
    local n = ep & 7
    if ep & 0x80 ~= 0 then self.ep[n].halted_in = stall else self.ep[n].halted_out = stall end
  elseif o >= 0x4a0 and o <= 0x4bc then
    -- Writing SIZE.EPOUT[n] frees the endpoint's buffer (the next packet
    -- is ACKed).
    self.ep[(o - 0x4a0) // 4].outbuf = nil
  elseif o >= 0x600 and o < 0x6a0 then
    local n, r = (o - 0x600) // 0x14, (o - 0x600) % 0x14
    local e = self.ep[n]
    if r == 0 then e.inptr = v elseif r == 4 then e.inmax = v & 0x7f end
  elseif o >= 0x700 and o < 0x7a0 then
    local n, r = (o - 0x700) // 0x14, (o - 0x700) % 0x14
    local e = self.ep[n]
    if r == 0 then e.outptr = v elseif r == 4 then e.outmax = v & 0x7f end
  else
    self.r[o] = v
  end
  run_bus(self, dev)
end

return { name = "lib-nrf-usbd", models = { usbd = usbd } }
