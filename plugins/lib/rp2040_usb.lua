-- rp2040_usb.lua: the RP2040's USB controller in device mode (USBCTRL,
-- RP2040 datasheet 4.1) on ladybug's USB port (docs/devices.md; PLAN.md
-- M32 RE-6). One model over the DPRAM and the registers:
--
--   { "name": "USBCTRL", "plugin": "rp2040_usb.lua", "model": "usbctrl", "base": "0x50100000",
--     "size": "0x14000", "irq": 5, "usb": { "usbip": "@ladybug-usb" } }
--
-- 0x50100000 the 4 KiB DPRAM (the SETUP packet, EP_CTRL and
-- BUF_CTRL for endpoints 0-15, EP0's buffer at 0x100, the rest the
-- firmware's buffers); 0x50110000 the registers, with the SET/CLR/XOR
-- aliases at +0x1000/+0x2000/+0x3000.
--
-- Covers: MAIN_CTRL.CONTROLLER_EN and SIE_CTRL.PULLUP_EN (the connect);
-- a SETUP into the DPRAM with SIE_STATUS.SETUP_REC; buffer 0 of each
-- endpoint's BUF_CTRL as the bus takes it -- an IN token takes a buffer
-- the firmware made AVAILABLE and FULL (LEN bytes from EP0's buffer, or
-- EP_CTRL's address for endpoints 1-15), an OUT packet fills one made
-- AVAILABLE (FULL and LEN written back), AVAILABLE cleared and the
-- endpoint's BUFF_STATUS bit set either way, TRANS_COMPLETE for a LAST
-- buffer; STALL (on EP0 only with EP_STALL_ARM, which a SETUP clears);
-- a bus reset (SIE_STATUS.BUS_RESET); the interrupt (INTR from
-- SIE_STATUS, BUFF_STATUS and the frame; INTE/INTF/INTS; one line);
-- SOF_RD from the clock (DEV_SOF, cleared by reading SOF_RD, one per
-- args.sof instructions with INTE.DEV_SOF); the rest storage.
--
-- Leaves out: host mode, double buffering (buffer 1), isochronous
-- endpoints, data toggles (PID), NAK/STALL interrupts per endpoint,
-- EP_ABORT (done at once), suspend/resume, the PHY, timing. The host
-- side -- debounce, gaps between control transfers, reset recovery -- is
-- nrf_usbd.lua's (args poll, debounce, gap, recovery, as there).
--
-- Idle cost: none until the firmware connects (PULLUP_EN); from then on
-- it polls its port every args.poll instructions, and stops at a
-- disconnect -- so the manifest marks it with no idle_cost.

-- Not aligned32: a narrow write to a register is replicated across the
-- word, as the RP2040's APB bridge does, where aligned32's read-modify-
-- write would write every pending write-1-to-clear bit back as a 1 (M32
-- RE-6 proofreading); the DPRAM merges the bytes it is given.
local usb = {}

local R0 = 0x10000                       -- the registers, past the DPRAM
local MAIN_CTRL, SOF_RD, SIE_CTRL, SIE_STATUS = 0x40, 0x48, 0x4c, 0x50
local BUFF_STATUS, EP_ABORT, EP_ABORT_DONE, EP_STALL_ARM = 0x58, 0x60, 0x64, 0x68
local INTR, INTE, INTF, INTS = 0x8c, 0x90, 0x94, 0x98
local AVAIL, STALL, LAST, FULL = 1 << 10, 1 << 11, 1 << 14, 1 << 15
local EPIPE, ESHUTDOWN, EOVERFLOW, EPROTO = -32, -108, -75, -71
local MPS = 64
-- SIE_STATUS bits that are write-1-to-clear
local SIE_W1C = (1 << 4) | (1 << 10) | (1 << 11) | (1 << 17) | (1 << 18) | (1 << 19) | 0xff000000

local function hex(s)
  return (s:gsub(".", function(ch) return string.format("%02x ", ch:byte()) end)):sub(1, -2)
end

local function reset(self)
  self.m = {}                            -- DPRAM words by offset
  self.r = { [SIE_STATUS] = 1 }          -- VBUS_DETECTED
  self.buf_status, self.conn_int, self.sof_int = 0, false, false
  self.ctrl, self.ctrlq = nil, {}
  self.inq, self.outq = {}, {}
  for n = 1, 15 do self.inq[n], self.outq[n] = {}, {} end
  self.connected_at, self.ctrl_done_at, self.next_sof = nil, 0, 0
  self.polling = false
end

function usb.create(dev, args)
  local s = { poll = math.tointeger(args.poll) or 2000, debounce = math.tointeger(args.debounce) or 50000,
              gap = math.tointeger(args.gap) or 5000, recovery = math.tointeger(args.recovery) or 20000,
              sof = math.tointeger(args.sof) or 64000, turnaround = math.tointeger(args.turnaround) or 200,
              log = args.log and true or false }
  reset(s)
  dev:host_poll(0)
  return s
end

function usb.reset(self, dev, kind)
  reset(self)
  dev:irq(0, false)
end

local function R(self, o) return self.r[o] or 0 end
local function W(self, o) return self.m[o] or 0 end

-- DPRAM bytes
local function get_bytes(self, at, n)
  local t = {}
  for i = 0, n - 1 do
    local a = at + i
    t[#t + 1] = string.char((W(self, a & 0xffc) >> (8 * (a & 3))) & 0xff)
  end
  return table.concat(t)
end
local function put_bytes(self, at, s)
  for i = 1, #s do
    local a = at + i - 1
    local w, sh = a & 0xffc, 8 * (a & 3)
    self.m[w] = (W(self, w) & ~(0xff << sh)) | (s:byte(i) << sh)
  end
end

local function intr(self)
  local st = R(self, SIE_STATUS)
  local v = 0
  if st & (1 << 18) ~= 0 then v = v | (1 << 3) end        -- TRANS_COMPLETE
  if self.buf_status ~= 0 then v = v | (1 << 4) end        -- BUFF_STATUS
  if st & (1 << 29) ~= 0 then v = v | (1 << 10) end        -- STALL
  if st & (1 << 19) ~= 0 then v = v | (1 << 12) end        -- BUS_RESET
  if self.conn_int then v = v | (1 << 13) end              -- DEV_CONN_DIS
  if st & (1 << 4) ~= 0 then v = v | (1 << 14) end         -- DEV_SUSPEND
  if st & (1 << 11) ~= 0 then v = v | (1 << 15) end        -- DEV_RESUME_FROM_HOST
  if st & (1 << 17) ~= 0 then v = v | (1 << 16) end        -- SETUP_REQ
  if self.sof_int then v = v | (1 << 17) end               -- DEV_SOF
  return v
end
local function update_irq(self, dev)
  dev:irq(0, ((intr(self) | R(self, INTF)) & R(self, INTE)) ~= 0)
end

-- -- the endpoints as the bus sees them ------------------------------------

local function ep_buffer(self, n, is_in)
  if n == 0 then return 0x100, true end
  local ctrl = W(self, 8 * n + (is_in and 0 or 4))
  return ctrl & 0xffc0, ctrl & 0x80000000 ~= 0
end
local function stalled(self, n, is_in, bc)
  if bc & STALL == 0 then return false end
  if n ~= 0 then return true end
  return R(self, EP_STALL_ARM) & (is_in and 1 or 2) ~= 0
end
local function buffer_done(self, n, is_in, bc)
  self.buf_status = self.buf_status | (1 << (2 * n + (is_in and 0 or 1)))
  if bc & LAST ~= 0 then self.r[SIE_STATUS] = R(self, SIE_STATUS) | (1 << 18) end
end

-- The host's IN token on endpoint n: the packet (taken), false (NAK) or
-- "stall".
local function in_token(self, n)
  local at = 0x80 + 8 * n
  local bc = W(self, at)
  if stalled(self, n, true, bc) then return "stall" end
  local addr, en = ep_buffer(self, n, true)
  if not en or bc & AVAIL == 0 or bc & FULL == 0 then return false end
  local p = get_bytes(self, addr, bc & 0x3ff)
  self.m[at] = bc & ~(AVAIL | FULL)
  buffer_done(self, n, true, bc)
  return p
end

-- An OUT packet for endpoint n: true (ACK), false (NAK), "stall" or
-- "overflow" (longer than the buffer).
local function out_packet(self, n, data)
  local at = 0x84 + 8 * n
  local bc = W(self, at)
  if stalled(self, n, false, bc) then return "stall" end
  local addr, en = ep_buffer(self, n, false)
  if not en or bc & AVAIL == 0 or bc & FULL ~= 0 then return false end
  if #data > (bc & 0x3ff) then return "overflow" end
  put_bytes(self, addr, data)
  self.m[at] = (bc & ~(AVAIL | 0x3ff)) | FULL | #data
  buffer_done(self, n, false, bc)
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
    put_bytes(self, 0, c.setup)
    self.r[SIE_STATUS] = R(self, SIE_STATUS) | (1 << 17)
    self.r[EP_STALL_ARM] = 0
    self.ctrl = c
    if c.inn and c.wlen > 0 then c.stage = "din"
    elseif not c.inn and #c.data > 0 then c.stage = "dout"
    else c.stage = "sin" end
    return true
  end
  -- The firmware is still to see the SETUP.
  if R(self, SIE_STATUS) & (1 << 17) ~= 0 then return false end
  local st = c.stage
  local function stall() self.ctrl = nil; done(self, dev, c, EPIPE, ""); return true end
  if st == "din" then
    local p = in_token(self, 0)
    if p == "stall" then return stall() end
    if not p then
      -- The device may end the data stage early with the status (a
      -- shorter answer than wLength that is a multiple of the MPS).
      local ob = W(self, 0x84)
      if ob & AVAIL ~= 0 and ob & FULL == 0 then c.stage = "sout"; return true end
      return false
    end
    c.acc[#c.acc + 1] = p
    c.got = c.got + #p
    if #p < MPS or c.got >= c.wlen then c.stage = "sout" end
    return true
  elseif st == "sout" then
    local ok = out_packet(self, 0, "")
    if ok == "stall" then return stall() end
    if not ok then return false end
    self.ctrl = nil
    local d = table.concat(c.acc)
    if #d > c.len then done(self, dev, c, EOVERFLOW, d:sub(1, c.len)) else done(self, dev, c, 0, d) end
    return true
  elseif st == "dout" then
    local chunk = c.data:sub(c.off + 1, c.off + MPS)
    local ok = out_packet(self, 0, chunk)
    if ok == "stall" then return stall() end
    if ok == "overflow" then self.ctrl = nil; done(self, dev, c, EPROTO, ""); return true end
    if not ok then return false end
    c.off = c.off + #chunk
    if c.off >= #c.data then c.stage = "sin" end
    return true
  elseif st == "sin" then
    local p = in_token(self, 0)
    if p == "stall" then return stall() end
    if not p then return false end
    self.ctrl = nil
    done(self, dev, c, 0, "")
    return true
  end
  return false
end

local function run_in(self, dev, n)
  local q = self.inq[n]
  local u = q[1]
  if not u then return false end
  local p = in_token(self, n)
  if p == "stall" then table.remove(q, 1); done(self, dev, u, EPIPE, ""); return true end
  if not p then return false end
  u.acc[#u.acc + 1] = p
  u.got = u.got + #p
  if #p < MPS or u.got >= u.len then
    table.remove(q, 1)
    local d = table.concat(u.acc)
    if #d > u.len then done(self, dev, u, EOVERFLOW, d:sub(1, u.len)) else done(self, dev, u, 0, d) end
  end
  return true
end

local function run_out(self, dev, n)
  local q = self.outq[n]
  local u = q[1]
  if not u then return false end
  local chunk = u.data:sub(u.off + 1, u.off + MPS)
  local zlp_due = u.off >= #u.data
  local ok = out_packet(self, n, chunk)
  if ok == "stall" then table.remove(q, 1); done(self, dev, u, EPIPE); return true end
  if ok == "overflow" then table.remove(q, 1); done(self, dev, u, EOVERFLOW); return true end
  if not ok then return false end
  u.off = u.off + #chunk
  if u.off >= #u.data then
    if #chunk == MPS and u.flags & 0x40 ~= 0 and not zlp_due and #u.data > 0 then return true end
    table.remove(q, 1)
    done(self, dev, u, 0)
  end
  return true
end

local function run_bus(self, dev)
  for _ = 1, 256 do
    local moved = run_ctrl(self, dev)
    for n = 1, 15 do
      if run_in(self, dev, n) then moved = true end
      if run_out(self, dev, n) then moved = true end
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
  for n = 1, 15 do if from(self.inq[n]) or from(self.outq[n]) then return end end
end

local function bus_reset(self, dev)
  if self.ctrl then
    local c = self.ctrl
    self.ctrl = nil
    done(self, dev, c, ESHUTDOWN, "")
  end
  self.r[EP_STALL_ARM] = 0
  self.r[SIE_STATUS] = R(self, SIE_STATUS) | (1 << 19) | (1 << 16)   -- BUS_RESET, CONNECTED
  self.ctrl_done_at = dev:icount() + self.recovery - self.gap
  if self.log then dev:log("usb: bus reset") end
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
      elseif ep > 15 then
        dev:usb_done(id, EPIPE, is_in and "" or 0)
      elseif is_in then
        local q = self.inq[ep]
        q[#q + 1] = u
      else
        local q = self.outq[ep]
        q[#q + 1] = u
      end
    end
  end
end

-- Connected: the controller on and the pull-up on. Polling starts here
-- and stops at a disconnect: an RP2040 that never connects costs nothing.
local function update_connect(self, dev)
  local on = R(self, MAIN_CTRL) & 1 ~= 0 and R(self, SIE_CTRL) & (1 << 16) ~= 0
  if on and not self.connected_at then
    self.connected_at = dev:icount()
    if not self.polling then self.polling = true; dev:schedule(0, dev:icount() + self.poll) end
  elseif not on and self.connected_at then
    self.connected_at = nil
    self.r[SIE_STATUS] = R(self, SIE_STATUS) & ~(1 << 16)
    self.conn_int = true
  end
end

function usb.tick(self, dev, key, now)
  update_connect(self, dev)
  if key == 0 then
    if not self.connected_at then self.polling = false; update_irq(self, dev); return end
    intake(self, dev, now)
    if R(self, INTE) & (1 << 17) ~= 0 and now >= self.next_sof then
      self.sof_int = true
      self.next_sof = now + self.sof
    end
    dev:schedule(0, now + self.poll)
  end
  run_bus(self, dev)
end

-- -- registers ----------------------------------------------------------------

local function word_read(self, dev, offset)
  if offset < 0x1000 then return W(self, offset) end
  if offset < R0 then return 0 end
  local o = (offset - R0) & 0xfff
  if o == SOF_RD then
    self.sof_int = false
    update_irq(self, dev)
    return (dev:icount() // 125000) & 0x7ff
  end
  if o == BUFF_STATUS then return self.buf_status end
  if o == EP_ABORT_DONE then return R(self, EP_ABORT) end
  if o == INTR then return intr(self) end
  if o == INTS then return (intr(self) | R(self, INTF)) & R(self, INTE) end
  return R(self, o)
end

local function word_write(self, dev, offset, value)
  if offset < 0x1000 then
    self.m[offset] = value
    -- a buffer handed to the controller: the bus takes it a little later
    if offset >= 0x80 and offset < 0x100 and value & AVAIL ~= 0 then
      dev:schedule(1, dev:icount() + self.turnaround)
    end
    return
  end
  if offset < R0 then return end
  local kind, o = ((offset - R0) >> 12) & 3, (offset - R0) & 0xfff
  local v = value
  if o == SIE_STATUS or o == BUFF_STATUS then
    -- write-1-to-clear: what any alias names is cleared
    if o == BUFF_STATUS then self.buf_status = self.buf_status & ~v
    else
      self.r[SIE_STATUS] = R(self, SIE_STATUS) & ~(v & SIE_W1C)
      if v & (1 << 16) ~= 0 then self.conn_int = false end
    end
    update_irq(self, dev)
    dev:schedule(1, dev:icount() + self.turnaround)
    return
  end
  if kind ~= 0 then
    local cur = R(self, o)
    if kind == 1 then v = cur ~ v elseif kind == 2 then v = cur | v else v = cur & ~v end
  end
  v = v & 0xffffffff
  if o == INTR or o == INTS or o == SOF_RD or o == EP_ABORT_DONE then return end
  self.r[o] = v
  if o == MAIN_CTRL or o == SIE_CTRL then update_connect(self, dev) end
  update_irq(self, dev)
end

function usb.read(self, dev, offset, size)
  local v = word_read(self, dev, offset & ~3)
  if size >= 4 then return v end
  return (v >> (8 * (offset & 3))) & ((1 << (8 * size)) - 1)
end
function usb.write(self, dev, offset, size, value)
  local a = offset & ~3
  if size < 4 then
    if a < 0x1000 then
      local sh, mask = 8 * (offset & 3), (1 << (8 * size)) - 1
      value = (W(self, a) & ~(mask << sh)) | ((value & mask) << sh)
    elseif size == 1 then value = (value & 0xff) * 0x01010101
    else value = (value & 0xffff) * 0x00010001 end
  end
  return word_write(self, dev, a, value & 0xffffffff)
end

return { name = "lib-rp2040-usb", models = { usbctrl = usb } }
