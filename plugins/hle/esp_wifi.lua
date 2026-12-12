-- esp_wifi.lua: the ESP Wi-Fi stub's handlers (PLAN.md M33 FT-12 stage 6;
-- docs/hle.md, "The ESP Wi-Fi stub"). Espressif's Wi-Fi libraries (libpp,
-- libnet80211, libphy, libcoexist: binary, driving a MAC and a radio that
-- are not documented) are replaced at their API, on the ESP32-C3: an
-- unmodified ESP-IDF station application starts, "connects", gets its
-- address from esp_netif and exchanges Ethernet frames through
-- plugins/lib/esp_wifi_port.lua's packet port -- a linked set's Ethernet
-- end (docs/link.md), a socket, a TAP or a pcap.
--
--   "peripherals": [ ...
--     { "name": "wifi", "plugin": "../plugins/lib/esp_wifi_port.lua", "model": "wifi_port",
--       "base": "0x60033000", "size": "0x1000", "irq": 0, "net": { "wake": true },
--       "args": { "mac": "52:54:00:12:34:56", "poll": 0 } } ],
--   "hle": [ { "library": "esp_wifi", "symbols": "app.elf" } ]
--
-- (machines/esp32c3-wifi.json). There is no QEMU reference for any of this:
-- Espressif's fork has no Wi-Fi device.
--
-- The handlers keep no state: what they know is in the port's registers or
-- in a frame on the guest's stack, so a snapshot of the machine holds it.
--
-- args: port (the wifi_port's base, default 0x60033000), config_size
-- (sizeof(wifi_config_t), default 184: ESP-IDF v5.5; 33 to 1024, what the
-- port keeps), task_stack (the stub's task, default 6656 bytes), symbols (a
-- table of addresses by name, for the guest functions below when the ELF
-- does not have them).
--
-- What it does:
--   esp_wifi_init(config)       the stub's task (xTaskCreatePinnedToCore:
--                               "wifi", priority 23, its body the
--                               libraries' ppTask, replaced below) and its
--                               interrupt (esp_intr_alloc on source 0, its
--                               handler the libraries' wDev_ProcessFiq,
--                               replaced below); the mode is station.
--                               Nothing of the open wrapper's runs: no PHY
--                               power-up or calibration, no supplicant, no
--                               coexistence, no NVS key read or written
--   esp_wifi_deinit()           the interrupt freed, the task deleted
--   esp_wifi_set_mode(m), esp_wifi_get_mode(*m)
--                               WIFI_MODE_STA, and WIFI_MODE_NULL while
--                               not started (esp_wifi_start then refuses:
--                               ESP_ERR_WIFI_MODE, the stub's choice)
--   esp_wifi_set_config(WIFI_IF_STA, *c), esp_wifi_get_config(WIFI_IF_STA, *c)
--                               the structure's bytes, kept in the port
--   esp_wifi_get_mac(WIFI_IF_STA, mac), esp_wifi_set_mac(WIFI_IF_STA, mac)
--                               the port's address (its args.mac)
--   esp_wifi_start(), esp_wifi_stop(), esp_wifi_connect(),
--   esp_wifi_disconnect()       the port queues WIFI_EVENT_STA_START,
--                               STA_STOP, STA_CONNECTED (the configured
--                               SSID, the port's BSSID and channel,
--                               WPA2-PSK with a password and open without,
--                               aid 1), STA_DISCONNECTED (reason 8,
--                               ASSOC_LEAVE) and raises its interrupt; the
--                               stub's task posts each with esp_event_post.
--                               Association takes no time; any SSID is
--                               there and any password is right
--   esp_wifi_sta_get_ap_info(*r), esp_wifi_sta_get_rssi(*v)
--                               the access point the port describes
--   esp_wifi_set_ps(WIFI_PS_NONE), esp_wifi_get_ps(*t)
--   esp_wifi_internal_tx(ifx, buf, len), esp_wifi_internal_tx_by_ref(ifx,
--   buf, len, netstack_buf)     the Ethernet frame to the port, which
--                               sends it as it is at this instruction;
--                               ESP_ERR_WIFI_NOT_STARTED unless started,
--                               ESP_ERR_WIFI_NOT_ASSOC unless connected
--   esp_wifi_internal_reg_rxcb(WIFI_IF_STA, fn)
--                               kept in the port. A frame that arrives
--                               while connected (for the station's address
--                               or a group's) wakes the task, which calls
--                               the guest's malloc, has the port copy the
--                               frame there and calls fn(buffer, len, eb)
--                               with eb the buffer. A frame with no
--                               callback registered, or no memory for it,
--                               is dropped with a line on stderr
--   esp_wifi_internal_free_rx_buffer(eb)
--                               the guest's free
--   esp_wifi_internal_set_sta_ip(), esp_wifi_internal_reg_netstack_buf_cb()
--                               ESP_OK
--   esp_wifi_set_storage, esp_wifi_restore, esp_wifi_set_protocol,
--   esp_wifi_set_bandwidth, esp_wifi_set_max_tx_power, esp_wifi_set_country,
--   esp_wifi_set_country_code, esp_wifi_set_inactive_time
--                               ESP_OK, and nothing else: there is no
--                               radio for them to set
--
-- What it refuses, with a line on stderr and ESP_ERR_NOT_SUPPORTED
-- (ESP_ERR_WIFI_IF for the soft-AP's interface): the soft-AP (WIFI_MODE_AP,
-- APSTA and NAN, WIFI_IF_AP anywhere, the esp_wifi_ap_* calls), scans and
-- their results, promiscuous mode and esp_wifi_80211_tx, ESP-NOW, power
-- save other than WIFI_PS_NONE, CSI, FTM, WPS, SmartConfig, mesh, vendor
-- IEs, and the getters of what was accepted without effect. See `refused`
-- below for the list. A function of the libraries with no handler here
-- runs as it is, against no hardware.
--
-- Guest functions called (in the "symbols" ELF, or args.symbols):
-- xTaskCreatePinnedToCore, vTaskDelete, ulTaskGenericNotifyTake,
-- vTaskGenericNotifyGiveFromISR, vPortYieldFromISR, esp_intr_alloc,
-- esp_intr_free, esp_event_post, malloc, free, and the variable WIFI_EVENT.
--
-- esp_wifi_init checks that the stub is whole: ppTask and wDev_ProcessFiq,
-- which it hands to the guest as the task's body and the interrupt's
-- handler, must have their handlers installed (by address in a stripped
-- image: "0xADDR=ppTask" in "functions", not only in args.symbols), and so
-- must every function of `essential` below whose address is known. The
-- libraries' own code behind any of them would run against no hardware.
--
-- RISC-V only (the ESP32-C3): a handler calls the guest by jumping to the
-- callee with ra at its own entry, where it is run again when the callee
-- returns (docs/hle.md, "Calling the guest").

local PORT = args.port or 0x60033000
local CONFIG_SIZE = args.config_size or 184
if math.type(CONFIG_SIZE) ~= "integer" or CONFIG_SIZE < 33 or CONFIG_SIZE > 1024 then
  error("esp_wifi: args.config_size is sizeof(wifi_config_t), 33 to 1024 bytes (184 in ESP-IDF v5.5), not " ..
        tostring(CONFIG_SIZE), 0)
end
local TASK_STACK = args.task_stack or 6656
local SYMBOLS = args.symbols or {}

local ID = 0x69666957
local R_ID, R_STATE, R_CMD, R_EVENT, R_MODE, R_TASK, R_RXCB, R_INTR = 0x00, 0x04, 0x08, 0x0c, 0x10, 0x14, 0x18, 0x1c
local R_TX_ADDR, R_TX_LEN, R_RX_LEN, R_RX_ADDR, R_CFG_PUT, R_CFG_GET, R_CFG_SIZE = 0x20, 0x24, 0x28, 0x2c, 0x30, 0x34, 0x38
local R_MAC_LO, R_MAC_HI, R_BSSID_LO, R_BSSID_HI, R_CHANNEL, R_RSSI = 0x3c, 0x40, 0x44, 0x48, 0x4c, 0x50
local R_CFG_WORD, R_RX_MAX = 0x54, 0x58
local KEY = 0x57460000 -- every command carries it: the page is the real MAC's
local CMD_INIT, CMD_DEINIT, CMD_START, CMD_STOP, CMD_CONNECT, CMD_DISCONNECT, CMD_ACK =
  KEY + 1, KEY + 2, KEY + 3, KEY + 4, KEY + 5, KEY + 6, KEY + 7
local ST_INIT, ST_STARTED, ST_CONNECTED = 1, 2, 4

local ESP_OK, ESP_ERR_NO_MEM, ESP_ERR_INVALID_ARG, ESP_ERR_NOT_SUPPORTED = 0, 0x101, 0x102, 0x106
local ESP_ERR_WIFI_NOT_INIT, ESP_ERR_WIFI_NOT_STARTED, ESP_ERR_WIFI_NOT_STOPPED = 0x3001, 0x3002, 0x3003
local ESP_ERR_WIFI_IF, ESP_ERR_WIFI_MODE, ESP_ERR_WIFI_SSID = 0x3004, 0x3005, 0x300a
local ESP_ERR_WIFI_NOT_CONNECT, ESP_ERR_WIFI_NOT_ASSOC = 0x300f, 0x3015
local WIFI_MODE_NULL, WIFI_MODE_STA, WIFI_IF_STA = 0, 1, 0
local EV_STA_START, EV_STA_STOP, EV_STA_CONNECTED, EV_STA_DISCONNECTED = 2, 3, 4, 5
local WIFI_AUTH_OPEN, WIFI_AUTH_WPA2_PSK, WIFI_REASON_ASSOC_LEAVE = 0, 3, 8
local AP_RECORD_SIZE = 92 -- sizeof(wifi_ap_record_t), ESP-IDF v5.5
local WIFI_TASK_PRIO, ETS_WIFI_MAC_INTR_SOURCE, PORT_MAX_DELAY = 23, 0, 0xffffffff

local function rd(call, r) return call:io_read(PORT + r, 4) end
local function wr(call, r, v) call:io_write(PORT + r, 4, v & 0xffffffff) end

-- A guest function's (or variable's) address.
local function sym(call, name)
  local a = SYMBOLS[name] or call:symbol(name)
  if not a then
    error("the image has no symbol '" .. name .. "', which the Wi-Fi stub calls (a stripped image: give its address " ..
          "in the library's args.symbols)", 0)
  end
  return a
end

local function state(call)
  if rd(call, R_ID) ~= ID then
    error(string.format("no wifi_port at 0x%x: the machine file needs plugins/lib/esp_wifi_port.lua there " ..
                        "(or this library's args.port its base)", PORT), 0)
  end
  return rd(call, R_STATE)
end

-- A handler that calls guest functions, written as steps. Each step is
-- step(call, sp) and returns a result (the call returns it to its caller),
-- nothing, `again(n)` (go on at step n now) or `guest(fn, {args}, n)`: call
-- the guest's fn, then step n, where call:arg(1) is what fn returned.
-- `size` bytes of frame are pushed on the guest's stack for the call's
-- life: the step at sp, the caller's ra at sp + 4, the steps' own from
-- sp + 8. The callee returns to this function's entry -- the hook runs the
-- handler again, and ra == pc says it is a return: a compiler's call
-- leaves ra after the call instruction, never at the callee's entry.
local function guest(fn, a, next) return { fn = fn, args = a, next = next } end
local function again(n) return { again = n } end

local function stepped(name, size, steps)
  handler(name, function(call)
    if call.abi ~= "riscv" or call.word ~= 4 then
      error("the Wi-Fi stub's handlers call the guest by RISC-V's convention (the ESP32-C3), not " .. call.abi, 0)
    end
    local sp = call:reg("sp")
    local step
    if call.ra == call.pc then
      step = call:u32(sp)
    else
      sp = sp - size
      call:set_reg("sp", sp)
      call:set_u32(sp + 4, call.ra)
      step = 1
    end
    local r = steps[step](call, sp)
    while type(r) == "table" and r.again do r = steps[r.again](call, sp) end
    if type(r) == "table" then
      call:set_u32(sp, r.next)
      for i, v in ipairs(r.args) do call:set_reg("x" .. (9 + i), v & 0xffffffff) end
      call:set_reg("ra", call.pc)
      call:jump(r.fn)
    else
      local ra = call:u32(sp + 4)
      call:set_reg("sp", sp + size)
      call:set_reg("ra", ra)
      if r then call:set_reg("x10", r & 0xffffffff) end
      call:jump(ra)
    end
  end)
end

-- -- init and deinit ------------------------------------------------------------

-- What must be replaced if it is there at all.
local essential = { "esp_wifi_deinit", "esp_wifi_set_mode", "esp_wifi_set_config", "esp_wifi_start", "esp_wifi_stop",
                    "esp_wifi_connect", "esp_wifi_disconnect", "esp_wifi_get_mac", "esp_wifi_internal_tx",
                    "esp_wifi_internal_tx_by_ref", "esp_wifi_internal_reg_rxcb", "esp_wifi_internal_free_rx_buffer" }

local function whole(call)
  for _, name in ipairs({ "ppTask", "wDev_ProcessFiq" }) do
    if not call:handled(sym(call, name)) then
      error(string.format("%s (0x%x) has no handler installed: the stub's task and interrupt are this library's '%s' " ..
                          "(a stripped image: \"0x%x=%s\" in \"functions\")", name, sym(call, name), name,
                          sym(call, name), name), 0)
    end
  end
  for _, name in ipairs(essential) do
    local a = SYMBOLS[name] or call:symbol(name)
    if a and not call:handled(a) then
      error(string.format("%s (0x%x) has no handler installed: the Wi-Fi libraries' own would run, against no " ..
                          "hardware (\"0x%x=%s\" in \"functions\", or leave \"functions\" out for all of them)",
                          name, a, a, name), 0)
    end
  end
end

-- sp + 8: the task's handle, sp + 12: the interrupt's, sp + 16: "wifi".
stepped("esp_wifi_init", 32, {
  function(call, sp)
    if state(call) & ST_INIT ~= 0 then return ESP_OK end
    whole(call)
    call:write(sp + 16, "wifi\0")
    return guest(sym(call, "xTaskCreatePinnedToCore"),
                 { sym(call, "ppTask"), sp + 16, TASK_STACK, 0, WIFI_TASK_PRIO, sp + 8, 0 }, 2)
  end,
  function(call, sp)
    if call:arg(1) ~= 1 then return ESP_ERR_NO_MEM end -- pdPASS
    wr(call, R_TASK, call:u32(sp + 8))
    return guest(sym(call, "esp_intr_alloc"),
                 { ETS_WIFI_MAC_INTR_SOURCE, 0, sym(call, "wDev_ProcessFiq"), 0, sp + 12 }, 3)
  end,
  function(call, sp)
    if call:arg(1) ~= ESP_OK then return call:arg(1) end
    wr(call, R_INTR, call:u32(sp + 12))
    wr(call, R_CFG_SIZE, CONFIG_SIZE)
    wr(call, R_MODE, WIFI_MODE_STA)
    wr(call, R_CMD, CMD_INIT)
    return ESP_OK
  end,
})

local deinit = {
  function(call, sp)
    local st = state(call)
    if st & ST_INIT == 0 then return ESP_ERR_WIFI_NOT_INIT end
    if st & ST_STARTED ~= 0 then return ESP_ERR_WIFI_NOT_STOPPED end
    return guest(sym(call, "esp_intr_free"), { rd(call, R_INTR) }, 2)
  end,
  function(call, sp) return guest(sym(call, "vTaskDelete"), { rd(call, R_TASK) }, 3) end,
  function(call, sp)
    wr(call, R_CMD, CMD_DEINIT)
    return ESP_OK
  end,
}
stepped("esp_wifi_deinit", 16, deinit)
stepped("esp_wifi_deinit_internal", 16, deinit)

-- -- the task and the interrupt ---------------------------------------------------

local function cstr(s) return (s:match("^[^%z]*")) end

-- The configured SSID (at most 32 bytes) and whether there is a password:
-- wifi_sta_config_t's ssid[32] and password[64], read from the port a word
-- at a time (no guest memory is borrowed for it).
local function configured(call)
  local w = {}
  for i = 0, 8 do
    wr(call, R_CFG_WORD, i * 4)
    w[i + 1] = string.pack("<I4", rd(call, R_CFG_WORD))
  end
  return cstr(table.concat(w, "", 1, 8)), w[9]:byte(1) ~= 0
end

-- A received frame the application never gets.
local function dropped(call, len, why)
  call:log(string.format("a received frame of %d bytes is dropped: %s", len, why))
end

local function bssid(call)
  return string.pack("<I4I2", rd(call, R_BSSID_LO), rd(call, R_BSSID_HI))
end

-- The task: every queued event posted, every queued frame handed to the
-- receive callback, then asleep until the interrupt's notification.
-- sp + 8: the frame's length, sp + 16: an event's data (48 bytes).
local T_POLL, T_BUFFER = 1, 2
stepped("ppTask", 64, {
  function(call, sp)
    local ev = rd(call, R_EVENT)
    if ev ~= 0 then
      local id, data, size = ev - 1, 0, 0
      if id == EV_STA_CONNECTED then
        -- wifi_event_sta_connected_t: ssid[32], ssid_len, bssid[6],
        -- channel, authmode (at 40), aid (at 44).
        local ssid, secured = configured(call)
        data, size = sp + 16, 48
        call:write(data, string.pack("<c32Bc6BI4I2I2", ssid, #ssid, bssid(call), rd(call, R_CHANNEL),
                                     secured and WIFI_AUTH_WPA2_PSK or WIFI_AUTH_OPEN, 1, 0))
      elseif id == EV_STA_DISCONNECTED then
        -- wifi_event_sta_disconnected_t: ssid[32], ssid_len, bssid[6],
        -- reason, rssi.
        local ssid = configured(call)
        data, size = sp + 16, 41
        call:write(data, string.pack("<c32Bc6Bb", ssid, #ssid, bssid(call), WIFI_REASON_ASSOC_LEAVE,
                                     string.unpack("<i4", string.pack("<I4", rd(call, R_RSSI)))))
      end
      return guest(sym(call, "esp_event_post"), { call:u32(sym(call, "WIFI_EVENT")), id, data, size, PORT_MAX_DELAY }, T_POLL)
    end
    while true do
      local len = rd(call, R_RX_LEN)
      if len == 0 then break end
      if rd(call, R_RXCB) ~= 0 then
        call:set_u32(sp + 8, len)
        return guest(sym(call, "malloc"), { len }, T_BUFFER)
      end
      wr(call, R_RX_ADDR, 0)
      dropped(call, len, "no receive callback is registered (esp_wifi_internal_reg_rxcb)")
    end
    return guest(sym(call, "ulTaskGenericNotifyTake"), { 0, 1, PORT_MAX_DELAY }, T_POLL)
  end,
  function(call, sp)
    local buf, len = call:arg(1), call:u32(sp + 8)
    -- The frame leaves the queue, copied if there is a buffer and it is
    -- no longer than the one the buffer was allocated for.
    wr(call, R_RX_MAX, len)
    wr(call, R_RX_ADDR, buf)
    if buf == 0 then
      dropped(call, len, "the guest's malloc returned NULL")
      return again(T_POLL)
    end
    local n, cb = rd(call, R_RX_ADDR), rd(call, R_RXCB)
    -- The station left between the two steps (the queue was emptied, or
    -- its head is another frame now): nothing was copied.
    if n == 0 or cb == 0 then return guest(sym(call, "free"), { buf }, T_POLL) end
    -- The callback owns the buffer from here; esp_netif frees it through
    -- esp_wifi_internal_free_rx_buffer(eb), also when it fails.
    return guest(cb, { buf, n, buf }, T_POLL)
  end,
})

-- The interrupt: acknowledged at the port, the task notified.
-- sp + 8: pxHigherPriorityTaskWoken.
stepped("wDev_ProcessFiq", 16, {
  function(call, sp)
    wr(call, R_CMD, CMD_ACK)
    call:set_u32(sp + 8, 0)
    return guest(sym(call, "vTaskGenericNotifyGiveFromISR"), { rd(call, R_TASK), 0, sp + 8 }, 2)
  end,
  function(call, sp)
    if call:u32(sp + 8) ~= 0 then return guest(sym(call, "vPortYieldFromISR"), {}, 3) end
  end,
  function(call, sp) end,
})

-- -- refusals --------------------------------------------------------------------

local function refuse(call, what, err)
  call:log(string.format("%s: not modelled by the Wi-Fi stub (%s); it returns %s", call.name, what,
                         err == ESP_ERR_WIFI_IF and "ESP_ERR_WIFI_IF" or "ESP_ERR_NOT_SUPPORTED"))
  call:ret(err or ESP_ERR_NOT_SUPPORTED)
end

-- True (after refusing) for any interface but the station's.
local function not_sta(call, ifx)
  if ifx == WIFI_IF_STA then return false end
  refuse(call, "the soft-AP's interface: WIFI_IF_STA is the only one", ESP_ERR_WIFI_IF)
  return true
end

-- The state the call needs, or its error returned.
local function need(call, bits)
  local st = state(call)
  if st & ST_INIT == 0 then call:ret(ESP_ERR_WIFI_NOT_INIT); return nil end
  if bits & ST_STARTED ~= 0 and st & ST_STARTED == 0 then call:ret(ESP_ERR_WIFI_NOT_STARTED); return nil end
  return st
end

-- -- the station ---------------------------------------------------------------------

handler("esp_wifi_set_mode", function(call)
  if not need(call, 0) then return end
  local m = call:arg(1)
  if m ~= WIFI_MODE_NULL and m ~= WIFI_MODE_STA then
    return refuse(call, "the soft-AP and NAN: WIFI_MODE_STA is the only mode")
  end
  if m == WIFI_MODE_NULL and state(call) & ST_STARTED ~= 0 then
    return refuse(call, "WIFI_MODE_NULL while started: stop first")
  end
  wr(call, R_MODE, m)
  call:ret(ESP_OK)
end)

handler("esp_wifi_get_mode", function(call)
  if not need(call, 0) then return end
  if call:arg(1) == 0 then return call:ret(ESP_ERR_INVALID_ARG) end
  call:set_u32(call:arg(1), rd(call, R_MODE))
  call:ret(ESP_OK)
end)

handler("esp_wifi_set_config", function(call)
  if not need(call, 0) then return end
  if not_sta(call, call:arg(1)) then return end
  wr(call, R_CFG_PUT, call:arg(2))
  call:ret(rd(call, R_CFG_GET) ~= 0 and ESP_OK or ESP_ERR_INVALID_ARG)
end)

handler("esp_wifi_get_config", function(call)
  if not need(call, 0) then return end
  if not_sta(call, call:arg(1)) then return end
  wr(call, R_CFG_GET, call:arg(2))
  if rd(call, R_CFG_GET) == 0 then
    -- Never set: the libraries' default is an empty configuration.
    if call:arg(2) == 0 then return call:ret(ESP_ERR_INVALID_ARG) end
    call:write(call:arg(2), string.rep("\0", CONFIG_SIZE))
  end
  call:ret(ESP_OK)
end)

handler("esp_wifi_get_mac", function(call)
  if not need(call, 0) then return end
  if not_sta(call, call:arg(1)) then return end
  call:write(call:arg(2), string.pack("<I4I2", rd(call, R_MAC_LO), rd(call, R_MAC_HI)))
  call:ret(ESP_OK)
end)

handler("esp_wifi_set_mac", function(call)
  if not need(call, 0) then return end
  if not_sta(call, call:arg(1)) then return end
  local l, h = string.unpack("<I4I2", call:read(call:arg(2), 6))
  wr(call, R_MAC_LO, l)
  wr(call, R_MAC_HI, h)
  call:ret(ESP_OK)
end)

handler("esp_wifi_start", function(call)
  if not need(call, 0) then return end
  -- No interface to start. (What the libraries do here was not looked up.)
  if rd(call, R_MODE) == WIFI_MODE_NULL then return call:ret(ESP_ERR_WIFI_MODE) end
  wr(call, R_CMD, CMD_START)
  call:ret(ESP_OK)
end)

handler("esp_wifi_stop", function(call)
  if not need(call, 0) then return end
  wr(call, R_CMD, CMD_STOP)
  call:ret(ESP_OK)
end)

local function connect(call)
  if not need(call, ST_STARTED) then return end
  local ssid = configured(call)
  if #ssid == 0 then return call:ret(ESP_ERR_WIFI_SSID) end
  wr(call, R_CMD, CMD_CONNECT)
  call:ret(ESP_OK)
end
handler("esp_wifi_connect", connect)
handler("esp_wifi_connect_internal", connect)

local function disconnect(call)
  if not need(call, ST_STARTED) then return end
  wr(call, R_CMD, CMD_DISCONNECT)
  call:ret(ESP_OK)
end
handler("esp_wifi_disconnect", disconnect)
handler("esp_wifi_disconnect_internal", disconnect)

handler("esp_wifi_sta_get_ap_info", function(call)
  local st = need(call, ST_STARTED)
  if not st then return end
  if st & ST_CONNECTED == 0 then return call:ret(ESP_ERR_WIFI_NOT_CONNECT) end
  local ssid, secured = configured(call)
  -- wifi_ap_record_t: bssid[6], ssid[33], primary (39), second (40),
  -- rssi (44), authmode (48); the rest zero.
  local rec = string.pack("<c6c33BI4bxxxI4", bssid(call), ssid, rd(call, R_CHANNEL), 0,
                          string.unpack("<i4", string.pack("<I4", rd(call, R_RSSI))),
                          secured and WIFI_AUTH_WPA2_PSK or WIFI_AUTH_OPEN)
  call:write(call:arg(1), rec .. string.rep("\0", AP_RECORD_SIZE - #rec))
  call:ret(ESP_OK)
end)

handler("esp_wifi_sta_get_rssi", function(call)
  local st = need(call, ST_STARTED)
  if not st then return end
  if st & ST_CONNECTED == 0 then return call:ret(ESP_ERR_WIFI_NOT_CONNECT) end
  call:set_u32(call:arg(1), rd(call, R_RSSI))
  call:ret(ESP_OK)
end)

handler("esp_wifi_set_ps", function(call)
  if call:arg(1) ~= 0 then
    return refuse(call, "modem sleep: WIFI_PS_NONE is the only power save type")
  end
  call:ret(ESP_OK)
end)

handler("esp_wifi_get_ps", function(call)
  call:set_u32(call:arg(1), 0) -- WIFI_PS_NONE
  call:ret(ESP_OK)
end)

-- -- frames ------------------------------------------------------------------------------

-- esp_private/wifi.h's errors for esp_wifi_internal_tx.
local TX_STATUS = { [0] = ESP_OK, [1] = ESP_ERR_WIFI_NOT_ASSOC, [2] = ESP_ERR_INVALID_ARG, [3] = ESP_ERR_INVALID_ARG,
                    [4] = ESP_ERR_WIFI_NOT_STARTED }
local function tx(call)
  if not_sta(call, call:arg(1)) then return end
  wr(call, R_TX_ADDR, call:arg(2))
  wr(call, R_TX_LEN, call:arg(3))
  call:ret(TX_STATUS[rd(call, R_TX_LEN)] or ESP_ERR_INVALID_ARG)
end
handler("esp_wifi_internal_tx", tx)
-- The frame is copied at once: the network stack's buffer is not kept, so
-- it is neither referenced nor freed here.
handler("esp_wifi_internal_tx_by_ref", tx)

handler("esp_wifi_internal_reg_rxcb", function(call)
  local ifx, fn = call:arg(1), call:arg(2)
  if ifx ~= WIFI_IF_STA then
    -- esp_netif clears every interface's callback on its way out.
    if fn == 0 then return call:ret(ESP_OK) end
    return refuse(call, "the soft-AP's interface: WIFI_IF_STA is the only one", ESP_ERR_WIFI_IF)
  end
  wr(call, R_RXCB, fn)
  call:ret(ESP_OK)
end)

-- free(eb): a tail call, ra the caller's.
handler("esp_wifi_internal_free_rx_buffer", function(call)
  call:jump(sym(call, "free"))
end)

local function ok(call) call:ret(ESP_OK) end
handler("esp_wifi_internal_set_sta_ip", ok)
handler("esp_wifi_internal_reg_netstack_buf_cb", ok)
-- No radio and no flash of the libraries' for these to set.
for _, name in ipairs({ "esp_wifi_set_storage", "esp_wifi_restore", "esp_wifi_set_protocol", "esp_wifi_set_bandwidth",
                        "esp_wifi_set_max_tx_power", "esp_wifi_set_country", "esp_wifi_set_country_code",
                        "esp_wifi_set_inactive_time" }) do
  handler(name, ok)
end

local refused = {
  { "scans and their results", { "esp_wifi_scan_start", "esp_wifi_scan_stop", "esp_wifi_scan_get_ap_num",
    "esp_wifi_scan_get_ap_records", "esp_wifi_scan_get_ap_record", "esp_wifi_clear_ap_list", "esp_wifi_set_scan_parameters",
    "esp_wifi_get_scan_parameters" } },
  { "the soft-AP", { "esp_wifi_deauth_sta", "esp_wifi_ap_get_sta_list", "esp_wifi_ap_get_sta_aid" } },
  { "promiscuous mode", { "esp_wifi_set_promiscuous", "esp_wifi_get_promiscuous", "esp_wifi_set_promiscuous_rx_cb",
    "esp_wifi_set_promiscuous_filter", "esp_wifi_get_promiscuous_filter", "esp_wifi_set_promiscuous_ctrl_filter",
    "esp_wifi_get_promiscuous_ctrl_filter" } },
  { "raw 802.11 transmission: frames are Ethernet at this stub", { "esp_wifi_80211_tx" } },
  { "ESP-NOW", { "esp_now_init", "esp_now_deinit", "esp_now_send", "esp_now_add_peer", "esp_now_del_peer", "esp_now_mod_peer",
    "esp_now_register_recv_cb", "esp_now_register_send_cb", "esp_now_set_pmk" } },
  { "channel state information", { "esp_wifi_set_csi", "esp_wifi_set_csi_config", "esp_wifi_set_csi_rx_cb" } },
  { "fine timing measurement", { "esp_wifi_ftm_initiate_session", "esp_wifi_ftm_end_session", "esp_wifi_ftm_resp_set_offset" } },
  { "WPS", { "esp_wifi_wps_enable", "esp_wifi_wps_disable", "esp_wifi_wps_start" } },
  { "SmartConfig", { "esp_smartconfig_start", "esp_smartconfig_stop" } },
  { "mesh", { "esp_mesh_init", "esp_mesh_start" } },
  { "vendor information elements", { "esp_wifi_set_vendor_ie", "esp_wifi_set_vendor_ie_cb" } },
  { "the radio: its protocol, bandwidth, power and country are accepted and not kept",
    { "esp_wifi_set_channel", "esp_wifi_get_channel", "esp_wifi_get_protocol", "esp_wifi_get_bandwidth",
      "esp_wifi_get_max_tx_power", "esp_wifi_get_country", "esp_wifi_get_country_code", "esp_wifi_get_inactive_time",
      "esp_wifi_set_rssi_threshold", "esp_wifi_config_11b_rate", "esp_wifi_config_80211_tx_rate",
      "esp_wifi_set_ant", "esp_wifi_get_ant", "esp_wifi_set_ant_gpio", "esp_wifi_get_ant_gpio" } },
}
for _, group in ipairs(refused) do
  for _, name in ipairs(group[2]) do
    handler(name, function(call) refuse(call, group[1]) end)
  end
end
