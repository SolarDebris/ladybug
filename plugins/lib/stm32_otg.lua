-- stm32_otg.lua: the STM32 USB OTG controller in device mode -- the
-- Synopsys DesignWare DWC2 core of the F1 (connectivity line), F2, F4, F7,
-- L4 and H7 (RM0090 section 34, "USB on-the-go full-speed") -- on
-- ladybug's USB port (PLAN.md M28 IO-3; docs/devices.md):
--
--   { "name": "otg_fs", "plugin": "stm32_otg.lua", "model": "otg", "base": "0x50000000",
--     "size": "0x40000", "irq": 67, "usb": { "usbip": "@ladybug-usb" } }
--
-- Covers, in slave (FIFO, non-DMA) mode: the global registers (GOTGCTL
-- with the B-session valid, GAHBCFG's global interrupt mask and TXFELVL,
-- GUSBCFG's forced device mode, GRSTCTL's core soft reset and FIFO flushes
-- -- self-clearing, AHBIDL always set --, GINTSTS/GINTMSK with the w1c
-- events, RXFLVL, IEPINT/OEPINT and the NAK-effective bits, GCCFG, CID,
-- GSNPSID 0x4F54281A -- the F4's 2.81a, so a driver takes the pre-3.00a
-- paths -- and GHWCFG1-4); the shared receive FIFO as the core fills it:
-- status entries (GRXSTSR peeks, GRXSTSP pops) -- SETUP data (PKTSTS 6)
-- then "setup done" (4), OUT data (2) then "transfer complete" (3) -- with
-- their data words read from any FIFO window, STUP and XFRC raised when
-- the "done" entry is popped, GRXFSIZ's depth honoured (a full FIFO NAKs);
-- a transmit FIFO per IN endpoint (writes to its window, DIEPTXFx's
-- depth, DTXFSTSx's free words, TXFE at half-empty or empty by TXFELVL
-- through DIEPEMPMSK); per endpoint DxEPCTL (MPSIZ, the EP0 MPS code,
-- USBAEP, EPTYP, TXFNUM, STALL -- EP0's cleared by a SETUP --, CNAK/SNAK
-- and NAKSTS, EPENA cleared by the core when a transfer completes, EPDIS
-- with EPDISD), DxEPTSIZ (XFRSIZ and PKTCNT counted down a packet at a
-- time, EP0's STUPCNT), DxEPINT (w1c); DAINT/DAINTMSK and the interrupt;
-- DCFG, DCTL (SDIS: the soft connect; SGINAK/CGINAK, SGONAK/CGONAK), DSTS
-- (full speed, the frame number from the clock).
--
-- The host side: each poll (args.poll instructions, default 2000) takes
-- the host's events from the port -- a bus reset (USBRST, then ENUMDNE at
-- full speed), URBs, cancellations -- once the device has been connected
-- (PWRDWN set, SDIS clear) for args.debounce instructions (default 50000,
-- the host's attach debounce, shortened). URBs run as a host controller
-- runs them: on endpoint 0 a SETUP (always ACKed), then IN or OUT data
-- packets of the endpoint's MPS, then the status stage; on other endpoints
-- IN tokens until a short packet or the URB is full, OUT packets (and a
-- zero-length one for URB_ZERO_PACKET). A packet goes when the endpoint is
-- enabled and not NAKing and the data is in the FIFO (else NAK: tried
-- again at the next chance); a STALL ends the URB with -EPIPE. The bus is
-- run after each poll and after each register write that may let it move.
-- A control transfer starts args.gap instructions (default 5000) after
-- the last one ended, as a host's go in later frames, and args.recovery
-- (default 20000) after a bus reset (the reset recovery time); a SETUP the
-- driver flushes from the RX FIFO before taking it is sent again. `"log": true`
-- writes one line per control transfer.
--
-- Leaves out: DMA mode (GAHBCFG.DMAEN; the FS core has none), host mode,
-- isochronous endpoints (no frame timing: their URBs are refused), OTG
-- (SRP/HNP, GOTGINT events), LPM, suspend and resume (never signalled),
-- remote wakeup (RWUSIG accepted), SOF interrupts (unless SOFM is
-- unmasked: then one per args.sof instructions), data toggles (PIDs are
-- not checked: the host never retries), timing and babble.

local otg = {}

local GOTGCTL, GOTGINT, GAHBCFG, GUSBCFG, GRSTCTL, GINTSTS, GINTMSK, GRXSTSR, GRXSTSP, GRXFSIZ, DIEPTXF0 =
  0x000, 0x004, 0x008, 0x00c, 0x010, 0x014, 0x018, 0x01c, 0x020, 0x024, 0x028
local GCCFG, CID, GSNPSID, GHWCFG1, GHWCFG2, GHWCFG3, GHWCFG4 = 0x038, 0x03c, 0x040, 0x044, 0x048, 0x04c, 0x050
local DCFG, DCTL, DSTS, DIEPMSK, DOEPMSK, DAINT, DAINTMSK, DIEPEMPMSK = 0x800, 0x804, 0x808, 0x810, 0x814, 0x818, 0x81c, 0x834
local PCGCCTL = 0xe00

-- GINTSTS
local G_CMOD, G_RXFLVL, G_NPTXFE, G_GINAKEFF, G_BOUTNAKEFF = 0x1, 0x10, 0x20, 0x40, 0x80
local G_SOF, G_USBRST, G_ENUMDNE, G_IEPINT, G_OEPINT, G_PTXFE = 0x8, 0x1000, 0x2000, 0x40000, 0x80000, 0x4000000
local G_W1C = 0xF030FC0A
-- DxEPCTL
local EPENA, EPDIS, SODDFRM, SD0PID, SNAK, CNAK, STALL, NAKSTS, USBAEP = 0x80000000, 0x40000000, 0x20000000,
  0x10000000, 0x08000000, 0x04000000, 0x00200000, 0x00020000, 0x8000
local CTL_RW = 0x03ec87ff -- TXFNUM, STALL, EPTYP, USBAEP, MPSIZ (and SNPM)
-- DxEPINT
local XFRC, EPDISD, STUP, TXFE = 0x1, 0x2, 0x8, 0x80
-- receive status PKTSTS
local ST_OUT, ST_OUTDONE, ST_SETUPDONE, ST_SETUP = 2, 3, 4, 6
local EPIPE, ESHUTDOWN, EOVERFLOW, EPROTO = -32, -108, -75, -71

local function hex(s)
  return (s:gsub(".", function(ch) return string.format("%02x ", ch:byte()) end)):sub(1, -2)
end

local function words_of(s)
  local w = {}
  local pad = (4 - #s % 4) % 4
  s = s .. string.rep("\0", pad)
  for i = 1, #s, 4 do w[#w + 1] = string.unpack("<I4", s, i) end
  return w
end

local function new_eps(n)
  local t = {}
  for i = 0, n - 1 do
    t[i] = { ictl = 0, iint = 0, itsiz = 0, inak = false, octl = 0, oint = 0, otsiz = 0, onak = false,
             fifo = {}, inq = {}, outq = {} }
  end
  return t
end

local function core_reset(self)
  -- What a core soft reset clears; the registers the HAL rewrites anyway.
  self.gint = G_NPTXFE | G_PTXFE
  self.rxq, self.rxcur, self.rxwords = {}, nil, 0
  for i = 0, self.neps - 1 do
    local e = self.ep[i]
    e.fifo = {}
    e.iint, e.oint = 0, 0
  end
end

local function reset(self)
  self.r = { [GOTGCTL] = 0x00090000, [GAHBCFG] = 0, [GUSBCFG] = 0x00000a00, [GINTMSK] = 0,
             [GRXFSIZ] = 0x200, [DIEPTXF0] = 0x00200200, [GCCFG] = 0, [CID] = self.cid,
             [GSNPSID] = self.snpsid, [GHWCFG1] = 0, [GHWCFG2] = self.hwcfg2, [GHWCFG3] = self.hwcfg3,
             [GHWCFG4] = self.hwcfg4, [DCFG] = 0x02200000, [DCTL] = 0, [DIEPMSK] = 0, [DOEPMSK] = 0,
             [DAINTMSK] = 0, [DIEPEMPMSK] = 0, [PCGCCTL] = 0 }
  for i = 1, 15 do self.r[0x100 + 4 * i] = 0x02000400 end
  self.ep = new_eps(self.neps)
  self.ctrl = nil          -- the control transfer on the bus
  self.ctrlq = {}          -- URBs for endpoint 0 waiting
  self.connected_at = nil  -- the clock when the device last connected
  core_reset(self)
end

function otg.create(dev, args)
  local s = { neps = math.tointeger(args.eps) or 4, poll = math.tointeger(args.poll) or 2000,
              debounce = math.tointeger(args.debounce) or 50000, sof = math.tointeger(args.sof) or 168000,
              log = args.log and true or false,
              cid = math.tointeger(args.cid) or 0x00001200, snpsid = math.tointeger(args.snpsid) or 0x4F54281A,
              -- An F407's OTG_FS as it reads (TinyUSB's dwc2_info.md): GHWCFG2
              -- slave only, a dedicated FS PHY, 3+1 device endpoints; GHWCFG3
              -- the data FIFO's depth (512 words, as the register says);
              -- GHWCFG4 dedicated TX FIFOs.
              hwcfg2 = math.tointeger(args.ghwcfg2) or 0x229DCD20, hwcfg3 = math.tointeger(args.ghwcfg3) or 0x020001E8,
              hwcfg4 = math.tointeger(args.ghwcfg4) or 0x0FF08030,
              gap = math.tointeger(args.gap) or 5000, recovery = math.tointeger(args.recovery) or 20000,
              urbs = 0, setups = 0, stalls = 0, next_sof = 0, ctrl_done_at = 0 }
  reset(s)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + s.poll)
  return s
end

function otg.reset(self, dev, kind)
  reset(self)
  dev:irq(0, false)
  dev:host_poll(0)
  dev:schedule(0, dev:icount() + self.poll)
end

local function R(self, o) return self.r[o] or 0 end

-- -- interrupts -------------------------------------------------------------

local function txfe(self, n)
  local e = self.ep[n]
  local depth = n == 0 and (R(self, DIEPTXF0) >> 16) or (R(self, 0x100 + 4 * n) >> 16)
  if R(self, GAHBCFG) & 0x80 ~= 0 then return #e.fifo == 0 end
  return #e.fifo * 2 <= depth
end

local function diepint(self, n)
  local v = self.ep[n].iint
  if txfe(self, n) then v = v | TXFE end
  return v
end

local function daint(self)
  local v = 0
  local im, om, emp = R(self, DIEPMSK), R(self, DOEPMSK), R(self, DIEPEMPMSK)
  for n = 0, self.neps - 1 do
    local m = im | (((emp >> n) & 1) ~= 0 and TXFE or 0)
    if diepint(self, n) & m ~= 0 then v = v | (1 << n) end
    if self.ep[n].oint & om ~= 0 then v = v | (1 << (16 + n)) end
  end
  return v
end

local function gintsts(self)
  local v = self.gint
  if #self.rxq > 0 then v = v | G_RXFLVL end
  local d = daint(self) & R(self, DAINTMSK)
  if d & 0xffff ~= 0 then v = v | G_IEPINT end
  if d >> 16 ~= 0 then v = v | G_OEPINT end
  local dctl = R(self, DCTL)
  if dctl & 0x4 ~= 0 then v = v | G_GINAKEFF end
  if dctl & 0x8 ~= 0 then v = v | G_BOUTNAKEFF end
  if R(self, GUSBCFG) & 0x20000000 ~= 0 then v = v | G_CMOD end -- forced host mode
  return v
end

local function update_irq(self, dev)
  local on = R(self, GAHBCFG) & 1 ~= 0 and gintsts(self) & R(self, GINTMSK) ~= 0
  dev:irq(0, on)
end

-- -- the endpoints, as the bus sees them -------------------------------------

local MPS0 = { [0] = 64, 32, 16, 8 }

local function in_mps(self, n)
  local ctl = self.ep[n].ictl
  if n == 0 then return MPS0[ctl & 3] end
  return ctl & 0x7ff
end

local function out_mps(self, n)
  local ctl = self.ep[n].octl
  if n == 0 then return MPS0[self.ep[0].ictl & 3] end -- EP0 OUT follows the IN MPS
  return ctl & 0x7ff
end

local function rx_room(self, words)
  return self.rxwords + words + 2 <= (R(self, GRXFSIZ) & 0xffff)
end

local function rx_push(self, n, sts, data)
  local w = data and words_of(data) or {}
  self.rxq[#self.rxq + 1] = { sts = (n & 0xf) | ((data and #data or 0) << 4) | (sts << 17), w = w, ep = n, kind = sts }
  self.rxwords = self.rxwords + #w + 1
end

-- An IN token on endpoint n: the packet's bytes, false (NAK) or "stall".
local function in_packet(self, n)
  local e = self.ep[n]
  if e.ictl & STALL ~= 0 then return "stall" end
  if e.ictl & EPENA == 0 or e.inak then return false end
  local tsiz = e.itsiz
  local xmask, pshift, pmask = 0x7ffff, 19, 0x3ff
  if n == 0 then xmask, pmask = 0x7f, 3 end
  local xfr, pkt = tsiz & xmask, (tsiz >> pshift) & pmask
  if pkt == 0 then return false end
  local mps = in_mps(self, n)
  local len = math.min(mps, xfr)
  local f = self.ep[n == 0 and 0 or ((e.ictl >> 22) & 0xf)]
  f = f and f.fifo or e.fifo
  local nw = (len + 3) // 4
  if #f < nw then return false end -- not written yet: NAK
  local parts = {}
  for i = 1, nw do parts[i] = string.pack("<I4", table.remove(f, 1)) end
  local data = table.concat(parts):sub(1, len)
  xfr, pkt = xfr - len, pkt - 1
  e.itsiz = (tsiz & ~(xmask | (pmask << pshift))) | xfr | (pkt << pshift)
  if pkt == 0 then
    e.ictl = e.ictl & ~EPENA
    e.iint = e.iint | XFRC
  end
  return data
end

-- An OUT packet (or a ZLP) for endpoint n: true (ACK), false (NAK) or "stall".
local function out_packet(self, n, data)
  local e = self.ep[n]
  if e.octl & STALL ~= 0 then return "stall" end
  if e.octl & EPENA == 0 or e.onak then return false end
  if not rx_room(self, (#data + 3) // 4 + 1) then return false end
  local tsiz = e.otsiz
  local xmask, pmask = 0x7ffff, 0x3ff
  if n == 0 then xmask, pmask = 0x7f, 1 end
  local xfr, pkt = tsiz & xmask, (tsiz >> 19) & pmask
  if pkt == 0 then return false end
  rx_push(self, n, ST_OUT, data)
  xfr = math.max(0, xfr - #data)
  pkt = pkt - 1
  e.otsiz = (tsiz & ~(xmask | (pmask << 19))) | xfr | (pkt << 19)
  if pkt == 0 or #data < out_mps(self, n) then
    rx_push(self, n, ST_OUTDONE, nil)
    e.octl = e.octl & ~EPENA
  end
  return true
end

local function setup_packet(self, setup)
  if not rx_room(self, 4) then return false end
  local e = self.ep[0]
  -- A SETUP clears EP0's STALL both ways and is taken whatever the
  -- endpoint's state; STUPCNT counts down.
  e.ictl, e.octl = e.ictl & ~STALL, e.octl & ~STALL
  local sc = (e.otsiz >> 29) & 3
  if sc > 0 then e.otsiz = (e.otsiz & ~(3 << 29)) | ((sc - 1) << 29) end
  rx_push(self, 0, ST_SETUP, setup)
  rx_push(self, 0, ST_SETUPDONE, nil)
  return true
end

-- -- URBs ---------------------------------------------------------------------

local function done(self, dev, u, status, data)
  if status == EPIPE then self.stalls = self.stalls + 1 end
  if u.setup then self.ctrl_done_at = dev:icount() end
  if self.log and u.setup then
    dev:log(string.format("usb: setup %s -> %s", hex(u.setup),
      status == 0 and (u.inn and (#data .. " bytes" .. (#data > 0 and ": " .. hex(data:sub(1, 16)) .. (#data > 16 and " ..." or "") or ""))
                       or "ok") or (status == EPIPE and "STALL" or ("error " .. status))))
  end
  if u.inn then dev:usb_done(u.id, status, data or "") else dev:usb_done(u.id, status, u.off or 0) end
end

-- One step of the control transfer on the bus; true if it moved.
local function run_ctrl(self, dev)
  local c = self.ctrl
  if not c then
    if #self.ctrlq == 0 then return false end
    -- A host leaves time between control transfers (they go in later
    -- frames): the firmware finishes with the last one first -- ST's
    -- core, say, stalls EP0 IN on the last data packet's XFRC.
    if dev:icount() - self.ctrl_done_at < self.gap then return false end
    c = table.remove(self.ctrlq, 1)
    c.stage, c.acc, c.off = "setup", {}, 0
    c.wlen = string.unpack("<I2", c.setup, 7)
    self.ctrl = c
  end
  local st = c.stage
  if st == "setup" then
    if not setup_packet(self, c.setup) then return false end
    self.setups = self.setups + 1
    c.stage = "handover"
    return true
  elseif st == "handover" then
    -- The data stage once the firmware has taken the SETUP.
    if not c.taken then return false end
    if c.inn and c.wlen > 0 then c.stage = "din"
    elseif not c.inn and #c.data > 0 then c.stage = "dout"
    else c.stage = "sin" end
    return true
  elseif st == "din" then
    local p = in_packet(self, 0)
    if p == "stall" then self.ctrl = nil; done(self, dev, c, EPIPE, ""); return true end
    if not p then return false end
    c.acc[#c.acc + 1] = p
    c.got = (c.got or 0) + #p
    if #p < in_mps(self, 0) or c.got >= c.wlen then c.stage = "sout" end
    return true
  elseif st == "sout" then
    local ok = out_packet(self, 0, "")
    if ok == "stall" then self.ctrl = nil; done(self, dev, c, EPIPE, ""); return true end
    if not ok then return false end
    self.ctrl = nil
    local d = table.concat(c.acc)
    if #d > c.len then done(self, dev, c, EOVERFLOW, d:sub(1, c.len)) else done(self, dev, c, 0, d) end
    return true
  elseif st == "dout" then
    local mps = out_mps(self, 0)
    local chunk = c.data:sub(c.off + 1, c.off + mps)
    local ok = out_packet(self, 0, chunk)
    if ok == "stall" then self.ctrl = nil; done(self, dev, c, EPIPE, ""); return true end
    if not ok then return false end
    c.off = c.off + #chunk
    if c.off >= #c.data then c.stage = "sin" end
    return true
  elseif st == "sin" then
    local p = in_packet(self, 0)
    if p == "stall" then self.ctrl = nil; done(self, dev, c, EPIPE, ""); return true end
    if not p then return false end
    self.ctrl = nil
    done(self, dev, c, 0, "")
    return true
  end
  return false
end

local function run_in(self, dev, n)
  local q = self.ep[n].inq
  local u = q[1]
  if not u then return false end
  local p = in_packet(self, n)
  if p == "stall" then table.remove(q, 1); done(self, dev, u, EPIPE, ""); return true end
  if not p then return false end
  u.acc[#u.acc + 1] = p
  u.got = u.got + #p
  if #p < in_mps(self, n) or u.got >= u.len then
    table.remove(q, 1)
    local d = table.concat(u.acc)
    if #d > u.len then done(self, dev, u, EOVERFLOW, d:sub(1, u.len)) else done(self, dev, u, 0, d) end
  end
  return true
end

local function run_out(self, dev, n)
  local q = self.ep[n].outq
  local u = q[1]
  if not u then return false end
  local mps = out_mps(self, n)
  if mps == 0 then mps = 64 end
  local chunk = u.data:sub(u.off + 1, u.off + mps)
  local zlp_due = u.off >= #u.data
  local ok = out_packet(self, n, chunk)
  if ok == "stall" then table.remove(q, 1); done(self, dev, u, EPIPE); return true end
  if not ok then return false end
  u.off = u.off + #chunk
  if u.off >= #u.data then
    -- A packet that filled MPS ends the transfer only with a ZLP after it,
    -- if the URB asked for one.
    if #chunk == mps and u.flags & 0x40 ~= 0 and not zlp_due and #u.data > 0 then return true end
    table.remove(q, 1)
    done(self, dev, u, 0)
  end
  return true
end

local function run_bus(self, dev)
  for _ = 1, 256 do
    local moved = run_ctrl(self, dev)
    for n = 1, self.neps - 1 do
      if run_in(self, dev, n) then moved = true end
      if run_out(self, dev, n) then moved = true end
    end
    if not moved then break end
  end
  update_irq(self, dev)
end

local function drop(self, dev, id, status)
  if self.ctrl and self.ctrl.id == id then
    self.ctrl = nil
    return
  end
  local function from(q)
    for i, u in ipairs(q) do
      if u.id == id then table.remove(q, i); return true end
    end
  end
  if from(self.ctrlq) then return end
  for n = 1, self.neps - 1 do
    if from(self.ep[n].inq) or from(self.ep[n].outq) then return end
  end
end

local function bus_reset(self, dev)
  -- USBRST at the reset's start, ENUMDNE at its end (full speed): the
  -- driver handles both in order. A control transfer in flight is lost.
  if self.ctrl then
    local c = self.ctrl
    self.ctrl = nil
    done(self, dev, c, ESHUTDOWN, "")
  end
  self.gint = self.gint | G_USBRST | G_ENUMDNE
  -- The reset recovery time (USB 2.0 7.1.7.3: 10 ms) before the next
  -- SETUP: the driver resets its endpoints (TinyUSB flushes the RX FIFO).
  self.ctrl_done_at = dev:icount() + self.recovery - self.gap
  if self.log then dev:log("usb: bus reset") end
end

local function connected(self)
  return R(self, GCCFG) & 0x10000 ~= 0 and R(self, DCTL) & 0x2 == 0
end

local function update_connect(self, dev)
  if connected(self) then
    if not self.connected_at then self.connected_at = dev:icount() end
  else
    self.connected_at = nil
  end
end

local function intake(self, dev, now)
  if not self.connected_at or now - self.connected_at < self.debounce then return end
  if not dev:usb_pending() then return end -- (false too with no port)
  for _ = 1, 64 do
    local kind, id, ep, is_in, setup, data, len, flags = dev:usb_next()
    if not kind then break end
    if kind == "reset" then
      bus_reset(self, dev)
    elseif kind == "unlink" then
      drop(self, dev, id)
    else
      self.urbs = self.urbs + 1
      local u = { id = id, ep = ep, inn = is_in, setup = setup, data = data, len = len, flags = flags,
                  acc = {}, got = 0, off = 0 }
      if ep == 0 then
        if setup then self.ctrlq[#self.ctrlq + 1] = u else dev:usb_done(id, EPROTO, is_in and "" or 0) end
      elseif ep >= self.neps then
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

function otg.tick(self, dev, key, now)
  update_connect(self, dev)
  intake(self, dev, now)
  if R(self, GINTMSK) & G_SOF ~= 0 and now >= self.next_sof then
    self.gint = self.gint | G_SOF
    self.next_sof = now + self.sof
  end
  run_bus(self, dev)
  dev:schedule(0, now + self.poll)
end

-- -- registers ----------------------------------------------------------------

local function ep_of(o, base) return (o - base) // 0x20, (o - base) % 0x20 end

function otg.read(self, dev, offset, size)
  local o = offset & ~3
  local v
  if o >= 0x1000 and o < 0x11000 then
    -- Any FIFO window reads the receive FIFO: the popped entry's data.
    local c = self.rxcur
    if c and #c.w > 0 then
      v = table.remove(c.w, 1)
      self.rxwords = self.rxwords - 1
    else v = 0 end
  elseif o == GINTSTS then v = gintsts(self)
  elseif o == GRSTCTL then v = R(self, GRSTCTL) | 0x80000000 -- AHBIDL
  elseif o == GRXSTSR or o == GRXSTSP then
    local e = self.rxq[1]
    v = e and e.sts or 0
    if o == GRXSTSP and e then
      table.remove(self.rxq, 1)
      self.rxwords = self.rxwords - 1
      if self.rxcur then self.rxwords = self.rxwords - #self.rxcur.w end -- unread words dropped
      self.rxcur = e
      local ep = self.ep[e.ep]
      if e.kind == ST_SETUPDONE then
        ep.oint = ep.oint | STUP
        if self.ctrl and self.ctrl.stage == "handover" then self.ctrl.taken = true end
      elseif e.kind == ST_OUTDONE then
        ep.oint = ep.oint | XFRC
      end
      run_bus(self, dev)
    end
  elseif o == DSTS then
    -- ENUMSPD 3 (full speed, 48 MHz), the frame number at 1 ms per frame.
    v = (((dev:icount() // self.sof) & 0x3fff) << 8) | 0x6
  elseif o == DAINT then v = daint(self)
  elseif o >= 0x900 and o < 0xb00 then
    local n, r = ep_of(o, 0x900)
    local e = self.ep[n]
    if not e then v = 0
    elseif r == 0x00 then
      v = e.ictl | (e.inak and NAKSTS or 0)
      if n == 0 then v = (v & ~0x000c0000) | USBAEP end
    elseif r == 0x08 then v = diepint(self, n)
    elseif r == 0x10 then v = e.itsiz
    elseif r == 0x18 then
      local depth = n == 0 and (R(self, DIEPTXF0) >> 16) or (R(self, 0x100 + 4 * n) >> 16)
      v = math.max(0, depth - #e.fifo)
    else v = 0 end
  elseif o >= 0xb00 and o < 0xd00 then
    local n, r = ep_of(o, 0xb00)
    local e = self.ep[n]
    if not e then v = 0
    elseif r == 0x00 then
      v = e.octl | (e.onak and NAKSTS or 0)
      if n == 0 then v = (v & ~0x000c0000) | USBAEP end
    elseif r == 0x08 then v = e.oint
    elseif r == 0x10 then v = e.otsiz
    else v = 0 end
  else
    v = R(self, o)
  end
  if size < 4 then v = (v >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1) end
  return v
end

local function merge(old, offset, size, value)
  if size >= 4 then return value & 0xffffffff end
  local sh = (offset & 3) * 8
  local mask = ((1 << (size * 8)) - 1) << sh
  return (old & ~mask) | ((value << sh) & mask)
end

local function write_ctl(e, v, is_in)
  local key = is_in and "ictl" or "octl"
  local nak = is_in and "inak" or "onak"
  local old = e[key]
  local new = (old & ~CTL_RW) | (v & CTL_RW)
  if v & EPENA ~= 0 then new = new | EPENA end
  if v & SNAK ~= 0 then e[nak] = true end
  if v & CNAK ~= 0 then e[nak] = false end
  if v & EPDIS ~= 0 and old & EPENA ~= 0 then
    new = new & ~EPENA
    if is_in then e.iint = e.iint | EPDISD else e.oint = e.oint | EPDISD end
  end
  e[key] = new
end

function otg.write(self, dev, offset, size, value)
  local o = offset & ~3
  if o >= 0x1000 and o < 0x11000 then
    -- A transmit FIFO's window: endpoint (o >> 12) - 1.
    local n = (o >> 12) - 1
    local e = self.ep[n]
    if e then
      local depth = n == 0 and (R(self, DIEPTXF0) >> 16) or (R(self, 0x100 + 4 * n) >> 16)
      if #e.fifo < math.max(depth, 1) then e.fifo[#e.fifo + 1] = value & 0xffffffff end
      run_bus(self, dev)
    end
    return
  end
  -- A narrow write merges with the register as stored (0 for the w1c ones).
  local old = 0
  if o >= 0x900 and o < 0xd00 then
    local n, r = ep_of(o, o < 0xb00 and 0x900 or 0xb00)
    local e = self.ep[n]
    if e and r == 0x00 then old = o < 0xb00 and e.ictl or e.octl
    elseif e and r == 0x10 then old = o < 0xb00 and e.itsiz or e.otsiz end
  elseif o ~= GINTSTS and o ~= GOTGINT then
    old = R(self, o)
  end
  local v = merge(old, offset, size, value)
  if o == GINTSTS then
    self.gint = self.gint & ~(v & G_W1C)
  elseif o == GRSTCTL then
    if v & 1 ~= 0 then core_reset(self) end
    if v & 0x10 ~= 0 then
      self.rxq, self.rxcur, self.rxwords = {}, nil, 0
      -- A SETUP flushed before the driver took it: the host sends it again
      -- (it saw no data or status stage).
      if self.ctrl and self.ctrl.stage == "handover" and not self.ctrl.taken then self.ctrl.stage = "setup" end
    end
    if v & 0x20 ~= 0 then
      local num = (v >> 6) & 0x1f
      for n = 0, self.neps - 1 do
        if num == 0x10 or num == n then self.ep[n].fifo = {} end
      end
    end
    self.r[GRSTCTL] = 0 -- the reset and flushes are done at once
  elseif o == DCTL then
    local d = v & ~0xf80 -- the set/clear NAK commands are write-only
    if v & 0x080 ~= 0 then d = d | 0x4 elseif v & 0x100 ~= 0 then d = d & ~0x4 else d = (d & ~0x4) | (R(self, DCTL) & 0x4) end
    if v & 0x200 ~= 0 then d = d | 0x8 elseif v & 0x400 ~= 0 then d = d & ~0x8 else d = (d & ~0x8) | (R(self, DCTL) & 0x8) end
    self.r[DCTL] = d
    update_connect(self, dev)
  elseif o == GCCFG then
    self.r[o] = v
    update_connect(self, dev)
  elseif o == GOTGINT then
    self.r[o] = R(self, o) & ~v
  elseif o == DAINT or o == DSTS or o == CID or o == GSNPSID or (o >= GHWCFG1 and o <= GHWCFG4) or o == GRXSTSR or o == GRXSTSP then
    -- read-only
  elseif o >= 0x900 and o < 0xb00 then
    local n, r = ep_of(o, 0x900)
    local e = self.ep[n]
    if e then
      if r == 0x00 then write_ctl(e, v, true)
      elseif r == 0x08 then e.iint = e.iint & ~v
      elseif r == 0x10 then e.itsiz = v end
    end
  elseif o >= 0xb00 and o < 0xd00 then
    local n, r = ep_of(o, 0xb00)
    local e = self.ep[n]
    if e then
      if r == 0x00 then write_ctl(e, v, false)
      elseif r == 0x08 then e.oint = e.oint & ~v
      elseif r == 0x10 then e.otsiz = v end
    end
  else
    self.r[o] = v
  end
  run_bus(self, dev)
end

return { name = "lib-stm32-otg", models = { otg = otg } }
