-- conv.lua: handlers for the arch suites' common.c / rt.c, for
-- tests/firmware/hle_check.py: each frontend's calling convention through
-- a real compiler's calls.
--
--   puts_(s)                 one argument, a string: printed bracketed
--   report(name, label, v)   three: printed as "[report name label v]"
--   puthex(v)                one word, printed as "<v>" (void)
--
-- Each replaced call must come back to its caller with the program going
-- on, so the run's "DONE" (through puts_) is the proof the return worked.

handler("puts_", function(call)
  call:console("[" .. call:cstring(call:arg(1)) .. "]")
end)

handler("report", function(call)
  call:console(string.format("[report %s %s %08x]\n", call:cstring(call:arg(1)), call:cstring(call:arg(2)),
    call:arg(3) & 0xffffffff))
end)

handler("puthex", function(call)
  call:console(string.format("<%08x>", call:arg(1) & 0xffffffff))
end)
