-- console_rx.lua -- console input for a UART model, delivered by a poll
-- (PLAN.md M32 BUG-5). Not a model: a helper the UART models require.
--
-- A receiver that looks at the console only when the guest reads one of
-- its registers never sees a byte arrive while the guest sleeps in WFI or
-- waits for the receive interrupt. QEMU's chardev pushes input into the
-- device instead (can_receive/receive); this is that push, done by a
-- timer: every `period` instructions, if the model's receiver can take a
-- byte and one is waiting, the model's own receive function gets it --
-- which sets its RX-full flag and raises its interrupt as it would for a
-- byte off the wire. The timer is a host poll (dev:host_poll: with
-- several cores it bounds no core's turn, as QEMU has no such timer), and
-- it runs only while console input is there or may still come
-- (dev:console_live), so a run with no console input has no timer at all
-- and its trace is what it was.
--
-- The poll's state is `self.crx_armed`, beside the timer itself, so both
-- snapshot with the model. In the model:
--
--   local crx = require("console_rx")
--   reset:  self.crx_armed = false; crx.keep(self, dev, KEY, period)
--   read and write: crx.keep(self, dev, KEY, period)  -- the console is
--           set up after power-on, so the first access starts the poll
--   tick(KEY): crx.tick(self, dev, KEY, period, ready, take)
--
-- with ready(self) "can the receiver take a byte now" and
-- take(self, dev, byte) the receive.
local M = {}

-- Start the poll unless it is running or there is no console input.
function M.keep(self, dev, key, period)
  if self.crx_armed or not dev:console_live() then return end
  dev:host_poll(key)
  dev:schedule(key, dev:icount() + period)
  self.crx_armed = true
end

-- The poll fell due: deliver one byte if the receiver can take it, then
-- go on polling. True when a byte was delivered.
function M.tick(self, dev, key, period, ready, take)
  self.crx_armed = false
  local got = false
  if ready(self) and dev:console_pending() then
    local b = dev:console_read()
    if b then take(self, dev, b); got = true end
  end
  M.keep(self, dev, key, period)
  return got
end

return M
