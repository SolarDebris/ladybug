-- clint.lua -- the RISC-V ACLINT of QEMU's virt (hw/intc/riscv_aclint.c)
-- for one hart: the MSWI (msip at +0x0000) and the MTIMER (mtimecmp at
-- +0x4000, mtime at +0xbff8), 32-bit accesses.
--
-- Time is QEMU's virtual time under -icount: the machine clock
-- (dev:icount()) counts instructions, `tick_ns` ns each, after
-- `boot_ticks` of QEMU's reset ROM; an access sees the time of the
-- instruction making it. mtime = floor(ns * freq / 1e9) plus what writes
-- to it added; the hart's `time` CSR reads the same (src/arch/riscv/cpu.zig,
-- from the machine's "timebase" -- a write to mtime is not seen there).
--
-- Writing mtimecmp raises MTIP at once if it is not above mtime, else
-- lowers it and arms a timer for the first instruction at or past the
-- moment mtime reaches it (QEMU's arithmetic: the difference in ns,
-- rounded down); the timer raises MTIP. Reset clears mtime and writes
-- mtimecmp 0, so MTIP is pending until software moves mtimecmp.
--
-- Interrupt lines: 0 MSIP, 1 MTIP -- mip bits 3 and 7.
--
-- Machine file:
--   { "name": "clint", "plugin": "clint.lua", "model": "clint",
--     "base": "0x2000000", "size": "0x10000", "irqs": [3, 7],
--     "args": { "tick_ns": 8, "boot_ticks": 6, "freq": 10000000 } }

local clint = {}

local NS = 1000000000
local MASK32 = 0xffffffff
local K_TIMER = 0

-- floor(a * b / c) without overflowing where a * b would (QEMU's muldiv64).
local function muldiv(a, b, c)
  return (a // c) * b + ((a % c) * b) // c
end

local function ns_at(s, clock) return (clock + s.boot) * s.tick end
-- An access is made by the instruction after `clock` retired ones.
local function ns_access(s, dev) return ns_at(s, dev:icount() + 1) end
local function clock_for(s, ns)
  local c = (ns + s.tick - 1) // s.tick - s.boot
  if c < 0 then c = 0 end
  return c
end

local function rtc(s, ns) return muldiv(ns, s.freq, NS) + s.delta end

-- riscv_aclint_mtimer_write_timecmp.
local function write_timecmp(s, dev, value)
  local ns = ns_access(s, dev)
  local r = rtc(s, ns)
  s.cmp = value
  if math.ult(value, r) or value == r then
    dev:irq(1, true)
    dev:schedule(K_TIMER, 0)
    return
  end
  dev:irq(1, false)
  local diff = value - r
  -- Past what 63 bits of ns hold: never.
  if math.ult(0x7fffffffffffffff // NS * s.freq, diff) then
    dev:schedule(K_TIMER, 0)
    return
  end
  dev:schedule(K_TIMER, clock_for(s, ns + muldiv(diff, NS, s.freq)))
end

function clint.create(dev, args)
  return {
    tick = math.tointeger(args.tick_ns) or 1,
    boot = math.tointeger(args.boot_ticks) or 0,
    freq = math.tointeger(args.freq) or 10000000,
    msip = 0, cmp = 0, delta = 0,
  }
end

function clint.reset(self, dev, kind)
  self.msip = 0
  self.delta = 0
  dev:irq(0, false)
  -- mtime cleared, then mtimecmp 0: MTIP.
  self.delta = -rtc(self, ns_access(self, dev))
  write_timecmp(self, dev, 0)
end

function clint.read(self, dev, offset, size)
  if offset == 0 then return self.msip end
  if offset == 0x4000 then return self.cmp & MASK32 end
  if offset == 0x4004 then return (self.cmp >> 32) & MASK32 end
  if offset == 0xbff8 or offset == 0xbffc then
    local r = rtc(self, ns_access(self, dev))
    return offset == 0xbff8 and (r & MASK32) or ((r >> 32) & MASK32)
  end
  return 0
end

function clint.write(self, dev, offset, size, v)
  v = v & MASK32
  if offset == 0 then
    self.msip = v & 1
    dev:irq(0, self.msip ~= 0)
  elseif offset == 0x4000 then
    write_timecmp(self, dev, (self.cmp & ~MASK32) | v)
  elseif offset == 0x4004 then
    write_timecmp(self, dev, (self.cmp & MASK32) | (v << 32))
  elseif offset == 0xbff8 or offset == 0xbffc then
    local r = rtc(self, ns_access(self, dev))
    local new = offset == 0xbff8 and ((r & ~MASK32) | v) or ((r & MASK32) | (v << 32))
    self.delta = self.delta + (new - r)
    write_timecmp(self, dev, self.cmp)
  end
end

function clint.tick(self, dev, key, now)
  dev:irq(1, true)
end

return { name = "clint", models = { clint = clint } }
