-- replay.lua: a device answered from a recording (PLAN.md M28 IO-4;
-- docs/hw-trace.md). M18's record and replay, for one device: the
-- recording is a ladybug.hw-trace/1 file (`ladybug hwtrace import` makes
-- one from a debugger log, an ITM capture or a CSV; `emu --mmio-log` from
-- a ladybug run) named in the machine file's "files":
--
--   { "name": "i2c1", "plugin": "replay.lua", "model": "replay",
--     "base": "0x40005400", "size": "0x400",
--     "files": { "trace": "i2c1-hw.jsonl" },
--     "args": { "base": "0x40005400" } }
--
-- Each register's recorded reads are answered in order, then the last one
-- again (a status register the firmware polls longer than the hardware
-- did); a register the recording never read answers what was last written
-- to it, or args.default (0). A write is checked against the register's
-- next recorded write: a mismatch is logged (the first args.max_log, 8)
-- and counted -- the firmware has left the recorded path. args.base is
-- the device's address in the recording (default: where it is mapped
-- here). args.strict: a mismatched write stops the run (a plugin error).
--
-- Bus transactions in the recording are not replayed here: replay the
-- controller's registers, or attach busdev devices to a controller model.

local replay = {}

local function parse(text, lo, hi)
  local reads, writes, n = {}, {}, 0
  for line in text:gmatch("[^\n]+") do
    local op = line:match('"op"%s*:%s*"([rw])"')
    if op then
      local addr = tonumber(line:match('"addr"%s*:%s*(%d+)'))
      local value = tonumber(line:match('"value"%s*:%s*(%d+)'))
      if addr and value and addr >= lo and addr < hi then
        local off = addr - lo
        local t = op == "r" and reads or writes
        local q = t[off]
        if not q then q = {}; t[off] = q end
        q[#q + 1] = math.tointeger(value)
        n = n + 1
      end
    end
  end
  return reads, writes, n
end

function replay.create(dev, args)
  local base = math.tointeger(args.base) or dev.base
  local name = args.file or "trace"
  local reads, writes, n = parse(dev:file_read(name), base, base + dev.size)
  if n == 0 then
    dev:log(string.format("replay: the recording has no accesses in 0x%x..0x%x", base, base + dev.size - 1))
  end
  local self = { reads = reads, writes = writes, rpos = {}, wpos = {}, last = {}, regs = {},
                 default = math.tointeger(args.default) or 0, strict = args.strict and true or false,
                 max_log = math.tointeger(args.max_log) or 8, mismatches = 0, answered = 0, beyond = 0,
                 records = n }
  return self
end

function replay.reset(self, dev, kind)
  self.rpos, self.wpos, self.last, self.regs = {}, {}, {}, {}
  self.mismatches, self.answered, self.beyond = 0, 0, 0
end

local function word(offset) return offset & ~3 end

function replay.read(self, dev, offset, size)
  local q = self.reads[offset] or self.reads[word(offset)]
  local key = self.reads[offset] and offset or word(offset)
  if q then
    local i = (self.rpos[key] or 0) + 1
    if i <= #q then
      self.rpos[key] = i
      self.answered = self.answered + 1
      self.last[key] = q[i]
      return q[i]
    end
    self.beyond = self.beyond + 1
    return q[#q]
  end
  local v = self.regs[offset]
  if v == nil then v = self.default end
  return v
end

function replay.write(self, dev, offset, size, value)
  self.regs[offset] = value
  local q = self.writes[offset]
  if not q then return end
  local i = (self.wpos[offset] or 0) + 1
  self.wpos[offset] = i
  local want = q[i]
  if want ~= nil and want ~= value then
    self.mismatches = self.mismatches + 1
    if self.mismatches <= self.max_log then
      dev:log(string.format("replay: write %d to +0x%x is 0x%x, the recording has 0x%x", i, offset, value, want))
    end
    if self.strict then error(string.format("replay: write to +0x%x left the recording", offset)) end
  end
end

return { name = "lib-replay", models = { replay = replay } }
