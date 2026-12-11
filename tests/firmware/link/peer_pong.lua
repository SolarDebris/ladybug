-- peer_pong.lua -- a scripted peer (docs/link.md, "A scripted peer") that
-- plays link_uart.c's ponger over a UART link: it gathers a line, and
-- answers "ping N" with "pong N" a think time after the line's last byte
-- (args.think_ns, default 50 us), from a timer.
--
-- Link file:
--   "p": {"script": "peer_pong.lua", "args": {"think_ns": 50000}}
--   {"kind": "uart", "ends": ["a:uart1", "p:tty"], "baud": 115200}

local RX = 15 -- the link's key: something arrived
local ANSWER = 0

local peer = {}

function peer.create(dev, args)
  dev:log("pong peer: up")
  return { line = "", think = args.think_ns or 50000, answers = {}, got = 0 }
end

function peer.tick(self, dev, key, now)
  if key == RX then
    while true do
      local b = dev:console_read()
      if not b then break end
      if b == 10 then
        local n = self.line:match("^ping (%d+)$")
        self.got = self.got + 1
        dev:log("pong peer: got '" .. self.line .. "' at " .. now .. " ns")
        if n then
          self.answers[#self.answers + 1] = "pong " .. n .. "\n"
          dev:schedule(ANSWER, now + self.think)
        end
        self.line = ""
      else
        self.line = self.line .. string.char(b)
      end
    end
  elseif key == ANSWER then
    for _, a in ipairs(self.answers) do dev:console_write(a) end
    self.answers = {}
  end
end

-- A peer is a model with no registers: these are never called.
function peer.read() return 0 end
function peer.write() end

return { name = "peer_pong", models = { peer = peer } }
