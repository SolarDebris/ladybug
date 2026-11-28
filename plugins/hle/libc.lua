-- libc.lua: the C library's console output as high-level handlers
-- (docs/hle.md): a firmware's printf reaches ladybug's console without
-- the UART driver under it, or a retargeting layer, running.
--
--   printf, iprintf (newlib's integer-only one), puts, putchar, _write
--   (newlib's syscall: fd 1 and 2 to the console), write, __io_putchar,
--   fputs/fputc to any stream (assumed stdout or stderr), and
--   sprintf/snprintf into the guest's buffer.
--
-- The formatting is fmt.lua's: integers, strings, characters and pointers;
-- a float prints as `<float>`. Each returns what the C function would (the
-- character count, the character, ...).

local fmt = require("fmt")

local function word(call)
  return args.word or call.word
end

local function out(call, s)
  call:console(s)
  return #s
end

handler("printf", function(call)
  call:ret(out(call, (fmt.format(call, call:cstring(call:arg(1)), 2, word(call)))))
end)
handler("iprintf", function(call)
  call:ret(out(call, (fmt.format(call, call:cstring(call:arg(1)), 2, word(call)))))
end)
handler("puts", function(call)
  out(call, call:cstring(call:arg(1)) .. "\n")
  call:ret(1)
end)
handler("putchar", function(call)
  local ch = call:arg(1) & 0xff
  out(call, string.char(ch))
  call:ret(ch)
end)
handler("__io_putchar", function(call)
  local ch = call:arg(1) & 0xff
  out(call, string.char(ch))
  call:ret(ch)
end)
handler("fputc", function(call)
  local ch = call:arg(1) & 0xff
  out(call, string.char(ch))
  call:ret(ch)
end)
handler("fputs", function(call)
  out(call, call:cstring(call:arg(1)))
  call:ret(1)
end)

local function write_fd(call, fd, buf, n)
  if fd == 1 or fd == 2 then
    if n > 0 then call:console(call:read(buf, n)) end
    call:ret(n)
  else
    return false -- another file: the firmware's own _write
  end
end
handler("_write", function(call) return write_fd(call, call:arg(1), call:arg(2), call:arg(3)) end)
handler("write", function(call) return write_fd(call, call:arg(1), call:arg(2), call:arg(3)) end)

handler("sprintf", function(call)
  local s = fmt.format(call, call:cstring(call:arg(2)), 3, word(call))
  call:write(call:arg(1), s .. "\0")
  call:ret(#s)
end)
handler("snprintf", function(call)
  local buf, n = call:arg(1), call:arg(2)
  local s = fmt.format(call, call:cstring(call:arg(3)), 4, word(call))
  if n > 0 then call:write(buf, s:sub(1, n - 1) .. "\0") end
  call:ret(#s)
end)
