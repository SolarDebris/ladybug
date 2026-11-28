-- stm32_hal.lua: high-level handlers for ST's STM32Cube HAL (docs/hle.md).
--
-- Replacing these gets a HAL firmware to its console and through its delays
-- with no model of the UART, the timers or the clock tree:
--
--   "hle": [{ "library": "stm32_hal",
--             "functions": ["HAL_UART_Transmit", "HAL_Delay", "HAL_GetTick"],
--             "args": { "insns_per_ms": 16000 } }]
--
-- or with no "functions", every handler below whose function the image has
-- (the clock and UART set-up included). What each does:
--
--   HAL_GetTick        milliseconds: the instructions retired divided by
--                      args.insns_per_ms (default 16000), plus every
--                      HAL_Delay's wait
--   HAL_Delay(ms)      the clock moves on by ms (+1, as the HAL's own wait
--                      does); nothing runs meanwhile
--   HAL_InitTick, HAL_RCC_OscConfig, HAL_RCC_ClockConfig,
--   HAL_RCCEx_PeriphCLKConfig, HAL_PWREx_ControlVoltageScaling,
--   HAL_PWREx_EnableOverDrive, HAL_PWR_EnableBkUpAccess, HAL_UART_Init,
--   HAL_UARTEx_SetTxFifoThreshold, HAL_UARTEx_SetRxFifoThreshold,
--   HAL_UARTEx_DisableFifoMode, HAL_UARTEx_EnableFifoMode, HAL_UART_DeInit
--                      HAL_OK (0) without touching a register.
--                      HAL_RCC_ClockConfig also sets SystemCoreClock to
--                      args.sysclk when given
--   HAL_RCC_GetSysClockFreq, HAL_RCC_GetHCLKFreq
--                      args.sysclk, else the SystemCoreClock variable
--   HAL_RCC_GetPCLK1Freq, HAL_RCC_GetPCLK2Freq
--                      args.pclk1 / args.pclk2, else as HCLK
--   HAL_UART_Transmit(huart, data, size, timeout), _IT, _DMA
--                      the bytes to the console; HAL_OK. (_IT and _DMA do
--                      not call HAL_UART_TxCpltCallback: a firmware that
--                      waits for it needs the UART modelled)
--   HAL_UART_Receive(huart, data, size, timeout)
--                      console input (--console-in) into data; HAL_OK, or
--                      HAL_TIMEOUT (3) with what there was
--   HAL_GPIO_ReadPin(port, pin)
--                      args.gpio_in["0x<port>:<pin>"] or 0
--
-- State (the milliseconds a delay added) is the library's own: it is not in
-- a snapshot, so a restored run's HAL_GetTick restarts from the instruction
-- count alone.

local insns_per_ms = args.insns_per_ms or 16000
local delayed = 0

local function now(call)
  return call:icount() // insns_per_ms + delayed
end

local OK, TIMEOUT = 0, 3

handler("HAL_GetTick", function(call) call:ret(now(call) & 0xffffffff) end)
handler("HAL_Delay", function(call)
  local ms = call:arg(1)
  if ms < 0xffffffff then ms = ms + 1 end
  delayed = delayed + ms
end)

local function ok(call) call:ret(OK) end
for _, n in ipairs({ "HAL_InitTick", "HAL_RCC_OscConfig", "HAL_RCCEx_PeriphCLKConfig",
                     "HAL_PWREx_ControlVoltageScaling", "HAL_PWREx_EnableOverDrive",
                     "HAL_PWR_EnableBkUpAccess", "HAL_UART_Init", "HAL_UART_DeInit",
                     "HAL_UARTEx_SetTxFifoThreshold", "HAL_UARTEx_SetRxFifoThreshold",
                     "HAL_UARTEx_DisableFifoMode", "HAL_UARTEx_EnableFifoMode" }) do
  handler(n, ok)
end

local function core_clock(call)
  if args.sysclk then return args.sysclk end
  local a = call:symbol("SystemCoreClock")
  if a then return call:u32(a) end
  return 16000000
end

handler("HAL_RCC_ClockConfig", function(call)
  if args.sysclk then
    local a = call:symbol("SystemCoreClock")
    if a then call:set_u32(a, args.sysclk) end
  end
  call:ret(OK)
end)
handler("HAL_RCC_GetSysClockFreq", function(call) call:ret(core_clock(call)) end)
handler("HAL_RCC_GetHCLKFreq", function(call) call:ret(core_clock(call)) end)
handler("HAL_RCC_GetPCLK1Freq", function(call) call:ret(args.pclk1 or core_clock(call)) end)
handler("HAL_RCC_GetPCLK2Freq", function(call) call:ret(args.pclk2 or core_clock(call)) end)

local function transmit(call)
  local data, size = call:arg(2), call:arg(3) & 0xffff
  if size > 0 then call:console(call:read(data, size)) end
  call:ret(OK)
end
handler("HAL_UART_Transmit", transmit)
handler("HAL_UART_Transmit_IT", transmit)
handler("HAL_UART_Transmit_DMA", transmit)

handler("HAL_UART_Receive", function(call)
  local data, size = call:arg(2), call:arg(3) & 0xffff
  local got = {}
  for _ = 1, size do
    local b = call:console_read()
    if not b then break end
    got[#got + 1] = string.char(b)
  end
  if #got > 0 then call:write(data, table.concat(got)) end
  call:ret(#got == size and OK or TIMEOUT)
end)

handler("HAL_GPIO_ReadPin", function(call)
  local key = string.format("0x%08x:%d", call:arg(1), call:arg(2) & 0xffff)
  local t = args.gpio_in or {}
  call:ret(t[key] or 0)
end)
