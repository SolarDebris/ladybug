-- fmt.lua: printf-style formatting for high-level handlers (docs/hle.md).
--
--   local fmt = require("fmt")
--   local text = fmt.format(call, call:cstring(call:arg(1)), 2)
--
-- formats the string with the call's arguments from argument 2 on, read by
-- the calling convention as machine words. What it handles: %d %i %u %x %X
-- %o %c %s %p %% with flags (- + space # 0), a width and a precision (also
-- `*`), and the length modifiers h hh l ll z j t (ll and j take two words
-- on a 32-bit target, aligned to an even argument as AAPCS and o32 align
-- them in registers). Floating point (%f %e %g %a) is printed as `<float>`
-- and consumes a double's two words on a 32-bit target: a handler has no
-- FP registers to read it from on a hard-float ABI.

local M = {}

local function pad(s, width, left, zero)
  if width and #s < width then
    if left then return s .. string.rep(" ", width - #s) end
    if zero then
      local sign = s:match("^[-+ ]") or ""
      local pre = s:sub(#sign + 1):match("^0[xX]") or ""
      local body = s:sub(#sign + #pre + 1)
      return sign .. pre .. string.rep("0", width - #s) .. body
    end
    return string.rep(" ", width - #s) .. s
  end
  return s
end

-- Format `f` with the call's arguments from index `first` on. `word` is the
-- target's word size in bytes (4 or 8; default 4).
function M.format(call, f, first, word)
  word = word or call.word or 4
  local i = first
  local function next_word()
    local v = call:arg(i)
    i = i + 1
    return v
  end
  local function next_wide()
    if word == 8 then return next_word() end
    -- A 64-bit argument on a 32-bit target: two words, starting at an even
    -- one (an even register pair, an 8-aligned stack slot) but on i386.
    if (i - 1) % 2 == 1 and call.abi ~= "cdecl" then i = i + 1 end
    local lo, hi = next_word(), next_word()
    return lo | (hi << 32)
  end
  local out = {}
  local pos = 1
  while pos <= #f do
    local c = f:sub(pos, pos)
    if c ~= "%" then
      local j = f:find("%", pos, true) or (#f + 1)
      out[#out + 1] = f:sub(pos, j - 1)
      pos = j
    else
      local spec_start = pos
      pos = pos + 1
      local flags = f:match("^[-+ #0]*", pos)
      pos = pos + #flags
      local width
      if f:sub(pos, pos) == "*" then
        width = next_word(); pos = pos + 1
        if width >= 0x80000000 then width = width - 0x100000000 end
        if width < 0 then flags = flags .. "-"; width = -width end
      else
        local w = f:match("^%d+", pos)
        if w then width = tonumber(w); pos = pos + #w end
      end
      local prec
      if f:sub(pos, pos) == "." then
        pos = pos + 1
        if f:sub(pos, pos) == "*" then
          prec = next_word(); pos = pos + 1
        else
          local p = f:match("^%d*", pos)
          prec = tonumber(p) or 0; pos = pos + #p
        end
      end
      local len = f:match("^[hljztL]*", pos)
      pos = pos + #len
      local conv = f:sub(pos, pos)
      pos = pos + 1
      local left, zero = flags:find("-", 1, true) ~= nil, flags:find("0", 1, true) ~= nil
      local wide = len == "ll" or len == "j" or (word == 8 and (len == "l" or len == "z" or len == "t"))
      local bits = wide and 64 or 32
      if len == "h" then bits = 16 elseif len == "hh" then bits = 8 end
      local function arg_int()
        local v = wide and next_wide() or next_word()
        if bits < 64 then v = v & ((1 << bits) - 1) end
        return v
      end
      local s
      if conv == "%" then s = "%"
      elseif conv == "d" or conv == "i" then
        local v = arg_int()
        if bits < 64 and v >= (1 << (bits - 1)) then v = v - (1 << bits) end
        s = string.format("%d", v)
        if prec then
          local neg = v < 0
          local digits = neg and s:sub(2) or s
          if #digits < prec then digits = string.rep("0", prec - #digits) .. digits end
          s = (neg and "-" or "") .. digits
        end
        if v >= 0 then
          if flags:find("+", 1, true) then s = "+" .. s elseif flags:find(" ", 1, true) then s = " " .. s end
        end
      elseif conv == "u" or conv == "x" or conv == "X" or conv == "o" then
        local v = arg_int()
        if conv == "u" then
          if v >= 0 then s = string.format("%d", v)
          else
            -- Above 2^63: divide unsigned by 10 once, then it fits.
            local q = (v >> 1) // 5
            s = string.format("%d%d", q, v - q * 10)
          end
        else s = string.format("%" .. conv, v) end
        if prec and #s < prec then s = string.rep("0", prec - #s) .. s end
        if flags:find("#", 1, true) and v ~= 0 then
          if conv == "x" then s = "0x" .. s elseif conv == "X" then s = "0X" .. s elseif conv == "o" then s = "0" .. s end
        end
      elseif conv == "p" then
        s = string.format("0x%x", word == 8 and next_word() or next_word() & 0xffffffff)
      elseif conv == "c" then
        s = string.char(next_word() & 0xff)
      elseif conv == "s" then
        local a = next_word()
        if a == 0 then s = "(null)" else s = call:cstring(a, prec or 4096) end
        zero = false
      elseif conv == "f" or conv == "F" or conv == "e" or conv == "E" or conv == "g" or conv == "G" or conv == "a" or conv == "A" then
        if word == 4 then next_wide() end
        s = "<float>"
      else
        -- Not a conversion we know: print it as written.
        s = f:sub(spec_start, pos - 1)
      end
      out[#out + 1] = pad(s, width, left, zero and not prec)
    end
  end
  return table.concat(out), i
end

return M
