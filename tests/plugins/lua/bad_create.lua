local m = {}
function m.create(dev, args) error("no such thing: " .. tostring(args.what)) end
function m.read() return 0 end
function m.write() end
return { name = "badcreate", models = { m = m } }
