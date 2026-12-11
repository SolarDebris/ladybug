-- stm32.lua: the model library's STM32 blocks (PLAN.md M28 RH-1;
-- plugins/lib/manifest.json says which part each matches and what it leaves
-- out). Grown from tests/firmware/plugins/stm32.lua (RCC, USART, the
-- register file) and AG-7's STM32G4 trial model (the G4 RCC); PWR, FLASH,
-- GPIO and TIM are new.
--
--   rcc    args.family f1 | f4 (F2/F4/F7) | l4 (L4/L4+) | g4 | h7 | f0 | l0 | wb | u5:
--          reset values from the reference manuals, every ready bit
--          following its enable bit (HSI, HSE, PLL, PLLI2S/SAI1, PLLSAI/SAI2,
--          LSE, LSI, HSI48, MSI; the H7's CSI and PLL1-3; the F0's HSI14,
--          the L0's HSI16 and its divider, the U5's MSIS/MSIK/SHSI), CFGR.SWS
--          following SW
--   pwr    args.family f4: CSR ODRDY/ODSWRDY follow CR ODEN/ODSWEN, VOSRDY
--          and BRR set; l4 (L4/G4) and wb: SR2.VOSF clear, REGLPF following
--          CR1.LPR (wb: its own reset values, SR2.SMPSF); h7: CR3's supply configuration kept, D3CR.VOSRDY and
--          CSR1.ACTVOSRDY set, CSR1.ACTVOS following D3CR.VOS; l0:
--          CSR.VOSF clear, VREFINTRDYF set, REGLPF following CR.LPRUN; u5:
--          VOSR's VOSRDY set and BOOSTRDY following BOOSTEN, SVMSR's
--          ACTVOS following VOSR.VOS and REGS following CR3.REGSEL; f1 (and
--          the F0): storage
--   flash  args.family f1 | f4 | l4 (L4/G4/WB) | h7 | u5: ACR kept (HAL reads
--          LATENCY back), SR never busy, CR.LOCK cleared by the key
--          sequence; h7: two banks (KEYR2/CR2/SR2 at 0x100 on), ACR's
--          mirror at 0x100, OPTCR unlocked by OPTKEYR; l0: PECR's three
--          locks each cleared by its key register's pair, SR READY
--   gpio   args.layout v1 (F1: CRL/CRH) | v2 (everything else: MODER...):
--          BSRR/BRR into ODR; IDR reads ODR for output pins, else
--          args.idr's bit, else the pull-up
--   usart  args.layout v1 (F1/F2/F4: SR/DR) | v2 (F0/F3/F7/L4/G4/H7:
--          ISR/RDR/TDR): transmit to the console at once (TXE, TC always
--          set; TEACK/REACK follow TE/RE), receive from args.rx = "console"
--          (default) | "fuzz" | "none"; the interrupt for TXE/TC/RXNE
--   tim    a general-purpose timer: CNT counts at the CPU clock divided by
--          PSC+1 (args.insns_per_tick, default 1) up to ARR; UIF and the
--          update interrupt when it wraps; compare channels, capture and
--          the down/centre modes are storage
--   regfile the register file of tests/firmware/plugins/stm32.lua
--   i2c    args.layout v1 (F1/F2/F4) | v2 (F0/F3/F7/L4/G4/H7): a bus master
--          with busdev.lua's devices (args.devices) -- the SB/ADDR/TXE/
--          RXNE/BTF event flow HAL polls (v1), the NBYTES/RELOAD/AUTOEND
--          transfers (v2); NACK for an absent address; the interrupts
--   dma    the F2/F4/F7/H7 stream DMA, eight streams, its requests from
--          the H7's DMAMUX1 (dmamux) and this script's USARTs (args.dma_rx,
--          args.dma_tx: the request ids), served at once
--   dmamux the H7's DMAMUX1: each stream's request id
--   dma_ch the channel DMA (F0/L0/WB): seven channels, each serving a fixed
--          request (args.map) or the one CSELR selects (args.csel), by name,
--          or the one its DMAMUX1 channel selects (args.mux), by id
--   exti   IMR/EMR/RTSR/FTSR storage, SWIER setting PR, PR write-1-to-clear,
--          the interrupt lines over groups of lines (args.lines)
--   spi    args.layout v1 | v2 (the RX FIFO, FRXTH, DS): full-duplex master
--          transfers with busdev.lua's devices, chip select from a GPIO pin
--          of this script's gpio model (args.devices[].cs = "PA4")

local function merge(old, offset, size, value)
  if size >= 4 then return value & 0xffffffff end
  local sh = (offset & 3) * 8
  local mask = ((size == 1) and 0xff or 0xffff) << sh
  return (old & ~mask) | ((value << sh) & mask)
end
local function extract(word, offset, size)
  if size >= 4 then return word end
  return (word >> ((offset & 3) * 8)) & ((1 << (size * 8)) - 1)
end
local function num(v) return math.tointeger(v) or tonumber(v) end

-- ---------------- regfile ----------------
local regfile = {}
local function rf_new(args)
  local self = { size = (num(args.size) or 0x400) & ~3,
                 fill = num(args.fill) or 0,
                 regs = {}, init = {},
                 set = args.set or {}, clear = args.clear or {}, w1c = args.w1c or {},
                 mirror = args.mirror or {}, mirror_field = args.mirror_field or {} }
  for off = 0, self.size - 4, 4 do self.init[off] = self.fill end
  for k, v in pairs(args.init or {}) do self.init[num(k)] = num(v) end
  return self
end
local numkey
local function rf_plain(self, w)
  return not (numkey(self.set, w) or numkey(self.clear, w) or numkey(self.w1c, w))
end
function regfile.create(dev, args) local s = rf_new(args); regfile.reset(s, dev); return s end
function regfile.reset(self, dev, kind)
  self.regs = {}
  for off = 0, self.size - 4, 4 do self.regs[off] = self.init[off] or self.fill end
  -- The write fast path: rule-free words are plain storage on the host
  -- (unless a model reads one register to answer another: no_fast).
  self.fast = not self.no_fast and #self.mirror == 0 and #self.mirror_field == 0
  if self.fast then
    for off = 0, self.size - 4, 4 do
      if rf_plain(self, off) then dev:shadow(off, self.regs[off]); dev:write_shadow(off) end
    end
  end
end
numkey = function(t, w)
  return t[w] or t[string.format("0x%x", w)] or t[tostring(w)]
end
local function rf_value(self, w)
  local v = self.regs[w] or 0
  for _, m in ipairs(self.mirror) do if m[1] == w then local bit = (v >> m[2]) & 1; v = (v & ~(1 << m[3])) | (bit << m[3]) end end
  for _, m in ipairs(self.mirror_field) do
    if m[1] == w then local mask = (1 << (m[4] or 2)) - 1; local f = (v >> m[2]) & mask; v = (v & ~(mask << m[3])) | (f << m[3]) end
  end
  local sv = numkey(self.set, w); if sv then v = v | sv end
  local cv = numkey(self.clear, w); if cv then v = v & ~cv end
  return v & 0xffffffff
end
function regfile.read(self, dev, offset, size)
  local w = offset & ~3
  if w + 4 > self.size then return 0 end
  local fv = self.fast and dev:shadowed(w)
  if fv then return extract(fv, offset, size) end
  return extract(rf_value(self, w), offset, size)
end
function regfile.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w + 4 > self.size then return end
  local nv = merge(self.regs[w] or 0, offset, size, value)
  local wc = numkey(self.w1c, w)
  if wc then local written = merge(0, offset, size, value); nv = (nv & ~wc) | ((self.regs[w] or 0) & wc & ~written) end
  self.regs[w] = nv & 0xffffffff
end

-- A regfile-based model: `setup(self, args)` adds its rules.
local function rule_model(setup)
  local m = {}
  function m.create(dev, args)
    local s = rf_new(args)
    local why = setup(s, args)
    if why then dev:log(why); return nil end
    regfile.reset(s, dev)
    return s
  end
  m.read, m.write, m.reset = regfile.read, regfile.write, regfile.reset
  return m
end
local function ini(s, o, v) s.init[o] = v end
local function mir(s, o, a, b) s.mirror[#s.mirror + 1] = { o, a, b } end
-- A field of `width` bits (default 2) at bit `a` read back at bit `b`.
local function fld(s, o, a, b, width) s.mirror_field[#s.mirror_field + 1] = { o, a, b, width } end

-- ---------------- rcc ----------------
local rcc = rule_model(function(s, args)
  local fam = args.family or "f4"
  local cfgr, bdcr, csr
  if fam == "f1" then
    cfgr, bdcr, csr = 0x04, 0x20, 0x24
    ini(s, 0x00, 0x83); ini(s, 0x24, 0x0c000000); mir(s, 0x00, 0, 1)
  elseif fam == "f4" then
    cfgr, bdcr, csr = 0x08, 0x70, 0x74
    ini(s, 0x00, 0x83); ini(s, 0x04, 0x24003010); ini(s, 0x74, 0x0e000000); ini(s, 0x84, 0x24003000); mir(s, 0x00, 0, 1)
  elseif fam == "l4" then
    cfgr, bdcr, csr = 0x08, 0x90, 0x94
    ini(s, 0x00, 0x63); ini(s, 0x0c, 0x1000); ini(s, 0x94, 0x0c000600); mir(s, 0x00, 0, 1); mir(s, 0x00, 8, 10); mir(s, 0x98, 0, 1)
  elseif fam == "g4" then
    -- RM0440 7.4: CR 0x500 (HSION, HSIRDY), ICSCR HSITRIM 64, CFGR SW=SWS=HSI16,
    -- PLLCFGR 0x1000, CSR 0x0c000000; CRRCR (0x98) HSI48ON -> HSI48RDY.
    cfgr, bdcr, csr = 0x08, 0x90, 0x94
    ini(s, 0x00, 0x500); ini(s, 0x04, 0x40000000); ini(s, 0x08, 0x5); ini(s, 0x0c, 0x1000); ini(s, 0x94, 0x0c000000)
    mir(s, 0x00, 8, 10); mir(s, 0x98, 0, 1)
  elseif fam == "f0" then
    -- RM0091 6.4: the F1's offsets; CR 0x83 (HSION, HSIRDY, HSITRIM 16),
    -- AHBENR (0x14) 0x14 (SRAMEN, FLITFEN), CSR the power-on flags; CR2
    -- (0x34) HSI14TRIM 16, HSI14RDY (1) <- HSI14ON (0), HSI48RDY (17) <-
    -- HSI48ON (16); SWS follows SW's two bits (0b11 the HSI48 of the
    -- F04x/F07x/F09x).
    cfgr, bdcr, csr = 0x04, 0x20, 0x24
    ini(s, 0x00, 0x83); ini(s, 0x14, 0x14); ini(s, 0x24, 0x0c000000); ini(s, 0x34, 0x80)
    mir(s, 0x00, 0, 1); mir(s, 0x34, 0, 1); mir(s, 0x34, 16, 17)
  elseif fam == "l0" then
    -- RM0377 7.3: CR 0x300 (MSION, MSIRDY); HSI16RDYF (2) <- HSI16ON (0),
    -- HSI16DIVF (4) <- HSI16DIVEN (3), MSIRDY (9) <- MSION (8), HSERDY 17
    -- <- 16, PLLRDY 25 <- 24; ICSCR 0xb000 (MSIRANGE 5, 2.097 MHz -- what
    -- SystemCoreClockUpdate and HAL_RCC_GetSysClockFreq read --, HSI16TRIM
    -- 16); CRRCR (0x08) HSI48RDY (1) <- HSI48ON (0); CFGR at 0x0c, SWS
    -- (2-3) <- SW (0-1); AHBENR (0x30) 0x100 (MIFEN); CSR (0x50) LSIRDY 1
    -- <- LSION 0, LSERDY 9 <- LSEON 8, the power-on reset's flags.
    ini(s, 0x00, 0x300); ini(s, 0x04, 0xb000); ini(s, 0x30, 0x100); ini(s, 0x50, 0x0c000000)
    mir(s, 0x00, 0, 2); mir(s, 0x00, 3, 4); mir(s, 0x00, 8, 9); mir(s, 0x00, 16, 17); mir(s, 0x00, 24, 25)
    mir(s, 0x08, 0, 1); fld(s, 0x0c, 0, 2); mir(s, 0x50, 0, 1); mir(s, 0x50, 8, 9)
    return
  elseif fam == "h7" then
    -- RM0433 8.7: CR 0x25 (HSION, HSIRDY, HSIDIVF), D1CKRDY/D2CKRDY (14,
    -- 15) and HSIDIVF (5) always set; CSIRDY (8) <- CSION (7), HSI48RDY
    -- (13) <- HSI48ON (12), HSERDY 17 <- 16, PLL1RDY 25 <- 24, PLL2RDY
    -- 27 <- 26, PLL3RDY 29 <- 28; HSICFGR HSITRIM 0x40, CSICFGR CSITRIM
    -- 0x20; CFGR SWS (3-5) <- SW (0-2); PLLCKSELR DIVM1-3 32, PLLCFGR
    -- 0x01ff0000, PLLnDIVR 0x01010280; BDCR LSERDY <- LSEON, CSR LSIRDY
    -- <- LSION; RSR the power-on reset's flags. The rest -- the dividers,
    -- the kernel clock selections, the enables -- is storage the HAL's
    -- clock-tree reads get back as written.
    ini(s, 0x00, 0x25); ini(s, 0x04, 0x40000000); ini(s, 0x0c, 0x20000000)
    ini(s, 0x28, 0x02020200); ini(s, 0x2c, 0x01ff0000)
    ini(s, 0x30, 0x01010280); ini(s, 0x38, 0x01010280); ini(s, 0x40, 0x01010280)
    ini(s, 0xd0, 0x00fe0000)
    s.set[0x00] = 0xc020
    mir(s, 0x00, 0, 2); mir(s, 0x00, 7, 8); mir(s, 0x00, 12, 13); mir(s, 0x00, 16, 17)
    mir(s, 0x00, 24, 25); mir(s, 0x00, 26, 27); mir(s, 0x00, 28, 29)
    fld(s, 0x10, 0, 3, 3); mir(s, 0x70, 0, 1); mir(s, 0x74, 0, 1)
    return
  elseif fam == "wb" then
    -- The WB55 (stm32wb55xx.h's RCC_TypeDef and _Pos; RM0434 8.4; reset
    -- values from ST's STM32WB55_CM4.svd): the L4's offsets for CR, CFGR,
    -- PLLCFGR, BDCR, CSR and CRRCR, without a PLLSAI2. CR 0x61 (MSION,
    -- MSIRANGE 6: 4 MHz) with MSIRDY (1) <- MSION (0), HSIRDY 10 <- HSION
    -- 8, HSERDY 17 <- 16, PLLRDY 25 <- 24, PLLSAI1RDY 27 <- 26; CFGR
    -- (0x08) SWS <- SW, and its HPREF/PPRE1F/PPRE2F (16-18: "prescaler
    -- applied") always set, as EXTCFGR's (0x108) SHDHPREF/C2HPREF (16,
    -- 17): HAL_RCC_ClockConfig waits on each after writing the prescaler.
    -- BDCR (0x90) LSERDY 1 <- LSEON 0; CSR (0x94) LSI1RDY 1 <- LSI1ON 0,
    -- LSI2RDY 3 <- LSI2ON 2, the power-on reset's flags; CRRCR (0x98)
    -- HSI48RDY 1 <- HSI48ON 0. AHB3ENR (0x50) FLASHEN and HSEMEN, APB1ENR1
    -- (0x58) RTCAPBEN at reset. (The SVD's AHB1ENR reset 0x100 is the
    -- L4's FLASHEN: the WB's header has no such bit, so it is 0 here.)
    ini(s, 0x00, 0x61); ini(s, 0x04, 0x40000000); ini(s, 0x08, 0x00070000)
    ini(s, 0x0c, 0x22040100); ini(s, 0x10, 0x22040100); ini(s, 0x24, 0x301)
    ini(s, 0x50, 0x02080000); ini(s, 0x58, 0x400); ini(s, 0x94, 0x0c000000); ini(s, 0x9c, 0x30)
    ini(s, 0x108, 0x00030000)
    -- The sleep-mode clock enables (AHB1/2/3, APB1 1 and 2, APB2; the
    -- second core's at +0x100, with its APB3): ST's reset values.
    ini(s, 0x68, 0x00011207); ini(s, 0x6c, 0x0001209f); ini(s, 0x70, 0x03070100)
    ini(s, 0x78, 0x85a04e01); ini(s, 0x7c, 0x21); ini(s, 0x80, 0x00265800)
    ini(s, 0x168, 0x00011207); ini(s, 0x16c, 0x0001209f); ini(s, 0x170, 0x03070000)
    ini(s, 0x178, 0x85a04601); ini(s, 0x17c, 0x21); ini(s, 0x180, 0x00265800); ini(s, 0x184, 0x3)
    s.set[0x08] = 0x00070000; s.set[0x108] = 0x00030000
    mir(s, 0x00, 0, 1); mir(s, 0x00, 8, 10); mir(s, 0x00, 16, 17); mir(s, 0x00, 24, 25); mir(s, 0x00, 26, 27)
    fld(s, 0x08, 0, 2); mir(s, 0x90, 0, 1); mir(s, 0x94, 0, 1); mir(s, 0x94, 2, 3); mir(s, 0x98, 0, 1)
    return
  elseif fam == "u5" then
    -- The U575/U585 (stm32u575xx.h's RCC_TypeDef and _Pos; RM0456 11.8), a
    -- layout of its own. Reset values from cmsis-svd-data's STM32U575.svd,
    -- less the bits the U575's header does not define. CR 0x35 (MSISON,
    -- MSISRDY, MSIKON, MSIKRDY): MSISRDY 2 <- MSISON 0, MSIKRDY 5 <-
    -- MSIKON 4, HSIRDY 10 <- HSION 8, HSI48RDY 13 <- 12, SHSIRDY 15 <-
    -- 14, HSERDY 17 <- 16, PLL1RDY 25 <- 24, PLL2RDY 27 <- 26, PLL3RDY 29
    -- <- 28. ICSCR1 (0x08) 0x44000000: MSISRANGE and MSIKRANGE 4 (4 MHz),
    -- which HAL_RCC_GetSysClockFreq reads once MSIRGSEL is set -- before
    -- that CSR's (0xf4) MSISSRANGE/MSIKSRANGE 4, with the power-on reset's
    -- flags. CFGR1 (0x1c) SWS (2-3) <- SW (0-1). PLLnDIVR 0x01010280. BDCR
    -- (0xf0): LSERDY 1 <- LSEON 0, LSESYSRDY 11 <- LSESYSEN 7, LSIRDY 27
    -- <- LSION 26. AHB1ENR (0x88) FLASHEN, BKPSRAMEN, DCACHE1EN, SRAM1EN;
    -- AHB2ENR1 (0x8c) SRAM2EN, SRAM3EN; AHB3ENR (0x94) SRAM4EN; the sleep
    -- enables all set. The rest -- the prescalers, the PLLs' registers, the
    -- kernel clock selections -- is storage the HAL reads back.
    ini(s, 0x00, 0x35); ini(s, 0x08, 0x44000000); ini(s, 0x0c, 0x00084210); ini(s, 0x10, 0x00100000)
    ini(s, 0x34, 0x01010280); ini(s, 0x3c, 0x01010280); ini(s, 0x44, 0x01010280)
    ini(s, 0x88, 0xd0000100); ini(s, 0x8c, 0xc0000000); ini(s, 0x94, 0x80000000)
    for _, o in ipairs({ 0xb0, 0xb4, 0xb8, 0xbc, 0xc4, 0xc8, 0xcc, 0xd0 }) do ini(s, o, 0xffffffff) end
    ini(s, 0xf4, 0x0c004400)
    mir(s, 0x00, 0, 2); mir(s, 0x00, 4, 5); mir(s, 0x00, 8, 10); mir(s, 0x00, 12, 13); mir(s, 0x00, 14, 15)
    mir(s, 0x00, 16, 17); mir(s, 0x00, 24, 25); mir(s, 0x00, 26, 27); mir(s, 0x00, 28, 29)
    fld(s, 0x1c, 0, 2); mir(s, 0xf0, 0, 1); mir(s, 0xf0, 7, 11); mir(s, 0xf0, 26, 27)
    return
  else
    return "rcc: args.family must be f1, f4, l4, g4, h7, f0, l0, wb or u5, not " .. tostring(fam)
  end
  mir(s, 0x00, 16, 17); mir(s, 0x00, 24, 25); mir(s, 0x00, 26, 27); mir(s, 0x00, 28, 29)
  fld(s, cfgr, 0, 2); mir(s, bdcr, 0, 1); mir(s, csr, 0, 1)
end)

-- ---------------- pwr ----------------
local pwr = rule_model(function(s, args)
  local fam = args.family or "f4"
  if fam == "f4" then
    -- RM0090 5.4: CR VOS (reset 0xc000), ODEN 16, ODSWEN 17; CSR ODRDY 16,
    -- ODSWRDY 17, VOSRDY 14, BRR 3 following BRE 9.
    ini(s, 0x00, 0xc000)
    s.set[0x4] = 1 << 14
    s.mirror_cr = true
  elseif fam == "l4" or fam == "g4" then
    -- RM0351/RM0440: CR1 VOS range 1 (0x200); SR2 (0x14) VOSF clear,
    -- REGLPF following CR1.LPR (14); G4 CR5 (0x80) R1MODE (0x100).
    ini(s, 0x00, 0x200); ini(s, 0x80, 0x100)
    s.clear[0x14] = 1 << 10
  elseif fam == "wb" then
    -- The WB55 (stm32wb55xx.h; RM0434 6.6; resets from ST's SVD): CR1 VOS
    -- range 1 (0x200), CR3 EIWUL (0x8000), CR5 at 0x1c (0x4270: the SMPS
    -- step-down's settings), C2CR3 (0x84) 0x8000; SR2 (0x14) as the L4's:
    -- VOSF (10) clear, REGLPF (9) following CR1.LPR (14), and SMPSF (1:
    -- the step-down converter ready, the SVD's reset state) set.
    ini(s, 0x00, 0x200); ini(s, 0x08, 0x8000); ini(s, 0x1c, 0x4270); ini(s, 0x84, 0x8000)
  elseif fam == "u5" then
    -- The U575/U585 (stm32u575xx.h's PWR_TypeDef; RM0456 10.10; resets
    -- from the SVD): VOSR (0x0c) 0x8000 -- VOSRDY (15) always set, BOOSTRDY
    -- (14) following BOOSTEN (18), VOS (16-17) range 4 at reset; SVMSR
    -- (0x3c): ACTVOSRDY (15) set, ACTVOS (16-17) following VOSR.VOS, REGS
    -- (1: the SMPS selected) following CR3.REGSEL (0x08 bit 1). What
    -- HAL_PWREx_ControlVoltageScaling, HAL_PWREx_ConfigSupply and
    -- HAL_RCC_OscConfig's booster wait on. The rest is storage (DBPR's DBP,
    -- UCPDR).
    ini(s, 0x0c, 0x8000); ini(s, 0x3c, 0x8000)
  elseif fam == "h7" then
    -- RM0433 6.8: CR1 0xf000c000; CR3 0x6 (SCUEN, LDOEN: the LDO, the
    -- supply configuration not yet locked) kept as written -- what
    -- HAL_PWREx_ConfigSupply compares; D3CR VOS scale 3 (0x4000) with
    -- VOSRDY (13) set; CSR1 ACTVOSRDY (13) set, ACTVOS (14-15) following
    -- D3CR.VOS; CR2 BRRDY (16) <- BREN (0); CR3 USB33RDY (26) <- USB33DEN
    -- (24).
    ini(s, 0x00, 0xf000c000); ini(s, 0x0c, 0x6); ini(s, 0x18, 0x4000)
    s.set[0x18] = 1 << 13
    mir(s, 0x08, 0, 16); mir(s, 0x0c, 24, 26)
  elseif fam == "l0" then
    -- RM0377 6.4: CR VOS range 2 (0x1000); CSR (0x04): VOSF (4) never set
    -- (a range change is done at once: what __HAL_PWR_VOLTAGESCALING_CONFIG
    -- callers wait on), VREFINTRDYF (3) set, REGLPF (5) following CR.LPRUN
    -- (14); the rest of CSR (WUF, SBF, PVDO, EWUPn) as written.
    ini(s, 0x00, 0x1000)
  elseif fam ~= "f1" then
    return "pwr: args.family must be f1, f4, l4, g4, h7, l0, wb or u5, not " .. tostring(fam)
  end
  s.family = fam
  s.no_fast = true
end)
-- The cross-register rules (a bit of one register following another's) are
-- more than the register file's same-word mirrors.
local pwr_read = pwr.read
function pwr.read(self, dev, offset, size)
  local w = offset & ~3
  if self.family == "f4" and w == 0x4 then
    local cr, csr = self.regs[0] or 0, self.regs[4] or 0
    local v = (csr & ~0x00034008) | (1 << 14) | (cr & 0x30000) | (((csr >> 9) & 1) << 3)
    return extract(v, offset, size)
  end
  if (self.family == "l4" or self.family == "g4") and w == 0x14 then
    local v = ((self.regs[0] or 0) >> 14 & 1) << 9
    return extract(v, offset, size)
  end
  if self.family == "wb" and w == 0x14 then
    local v = 0x2 | (((self.regs[0] or 0) >> 14 & 1) << 9)
    return extract(v, offset, size)
  end
  if self.family == "u5" and w == 0x0c then
    local r = self.regs[0x0c] or 0
    local v = (r & ~0xc000) | (1 << 15) | (((r >> 18) & 1) << 14)
    return extract(v, offset, size)
  end
  if self.family == "u5" and w == 0x3c then
    local v = ((self.regs[0x3c] or 0) & ~0x00038002) | (1 << 15) | ((self.regs[0x0c] or 0) & 0x30000)
      | ((self.regs[0x08] or 0) & 0x2)
    return extract(v, offset, size)
  end
  if self.family == "h7" and w == 0x4 then
    local v = ((self.regs[4] or 0) & ~0xe000) | (1 << 13) | ((self.regs[0x18] or 0) & 0xc000)
    return extract(v, offset, size)
  end
  if self.family == "l0" and w == 0x4 then
    local v = ((self.regs[4] or 0) & ~0x38) | 0x8 | ((((self.regs[0] or 0) >> 14) & 1) << 5)
    return extract(v, offset, size)
  end
  return pwr_read(self, dev, offset, size)
end

-- ---------------- flash ----------------
local FLASH = {
  -- keyr, sr, cr, the LOCK bit, cr's reset value
  f1 = { keyr = 0x04, sr = 0x0c, cr = 0x10, lock = 1 << 7, cr_reset = 0x80 },
  f4 = { keyr = 0x04, sr = 0x0c, cr = 0x10, lock = 1 << 31, cr_reset = 0x80000000 },
  l4 = { keyr = 0x08, sr = 0x10, cr = 0x14, lock = 1 << 31, cr_reset = 0xc0000000 },
  -- RM0433 4.9: ACR 0x37 (LATENCY 7, WRHIGHFREQ 3), mirrored at 0x100;
  -- bank 1's KEYR1/CR1/SR1 at 0x04/0x0c/0x10, bank 2's at 0x104/0x10c/
  -- 0x110 (CRn 0x31: LOCK bit 0, PSIZE 64 bits); OPTKEYR 0x08 unlocks
  -- OPTCR (0x18, OPTLOCK bit 0); BOOT_CUR (0x40) boots from 0x08000000.
  h7 = { keyr = 0x04, sr = 0x10, cr = 0x0c, lock = 1, cr_reset = 0x31, banks = { 0, 0x100 }, acr_reset = 0x37,
         acr_mirror = 0x100, optkeyr = 0x08, optcr = 0x18, init = { [0x40] = 0x1ff00800 } },
  -- RM0377 3.7: ACR 0x00; PECR 0x04 (reset 0x7: PELOCK 0, PRGLOCK 1,
  -- OPTLOCK 2) -- the "cr"; PEKEYR 0x0c, PRGKEYR 0x10 and OPTKEYR 0x14
  -- each clear their lock after their two keys (`keys`: the register, the
  -- keys, the bit, the lock that must be clear first); SR 0x18 reads
  -- READY (3) and ENDHV (2), never BSY (`sr_read`). RM0377 3.3.4: PECR
  -- is not writable while PELOCK is set (`pelock`), its three locks are
  -- set by a write but cleared only by their keys (`rs`), and a wrong key
  -- keeps the lock until reset (`sticky`).
  l0 = { sr = 0x18, cr = 0x04, cr_reset = 0x7, sr_read = 0x0c, pelock = 1, rs = 0x7, sticky = true,
         keys = { { 0x0c, 0x89abcdef, 0x02030405, 1 }, { 0x10, 0x8c9daebf, 0x13141516, 2, 1 },
                  { 0x14, 0xfbead9c8, 0x24252627, 4, 1 } } },
}
-- The U575/U585 (stm32u575xx.h's FLASH_TypeDef; RM0456 7.9): ACR 0x00;
-- NSKEYR 0x08 unlocks NSCR (0x28: LOCK 31, OPTLOCK 30 at reset), NSSR 0x20
-- never busy; the secure side's SECCR (0x2c) at its reset, locked, and the
-- rest storage.
FLASH.u5 = { keyr = 0x08, sr = 0x20, cr = 0x28, lock = 1 << 31, cr_reset = 0xc0000000, init = { [0x2c] = 0x80000000 } }
FLASH.g4 = FLASH.l4
local flash = {}
function flash.create(dev, args)
  local lay = FLASH[args.family or "f4"]
  if not lay then dev:log("flash: args.family must be f1, f4, l4, g4, h7, l0 or u5"); return nil end
  local s = { lay = lay, banks = lay.banks or { 0 }, regs = {}, keys = {},
              acr_reset = num(args.acr) or lay.acr_reset or (args.family == "g4" and 0x600 or 0) }
  flash.reset(s, dev)
  return s
end
function flash.reset(self, dev, kind)
  self.regs = { [0] = self.acr_reset }
  for _, b in ipairs(self.banks) do self.regs[b + self.lay.cr] = self.lay.cr_reset end
  if self.lay.optcr then self.regs[self.lay.optcr] = 1 end
  for o, v in pairs(self.lay.init or {}) do self.regs[o] = v end
  self.keys = {}
end
-- The bank a register offset is in, and its offset within the bank.
local function flash_bank(self, w)
  for i = #self.banks, 1, -1 do
    local b = self.banks[i]
    if w >= b then return b, w - b end
  end
  return 0, w
end
function flash.read(self, dev, offset, size)
  local w = offset & ~3
  if w == self.lay.acr_mirror then w = 0 end
  local _, r = flash_bank(self, w)
  if r == self.lay.sr then return extract(self.lay.sr_read or 0, offset, size) end -- never busy, no errors
  return extract(self.regs[w] or 0, offset, size)
end
-- A key sequence: `first` then `second` clears `bit` of the register at
-- `reg`; anything else starts it over -- or, `sticky`, ends it until reset.
local function flash_key(self, slot, value, first, second, reg, bit, sticky)
  if sticky and self.keys[slot] == "locked" then return end
  if value == first and not (sticky and self.keys[slot] == 1) then self.keys[slot] = 1
  elseif value == second and self.keys[slot] == 1 then
    self.regs[reg] = (self.regs[reg] or 0) & ~bit; self.keys[slot] = nil
  else self.keys[slot] = sticky and "locked" or nil end
end
function flash.write(self, dev, offset, size, value)
  local w = offset & ~3
  local lay = self.lay
  if w == lay.acr_mirror then w = 0 end
  local b, r = flash_bank(self, w)
  for _, k in ipairs(lay.keys or {}) do
    if w == k[1] then
      if not k[5] or ((self.regs[lay.cr] or 0) & k[5]) == 0 then flash_key(self, w, value, k[2], k[3], lay.cr, k[4], lay.sticky) end
      return
    end
  end
  if lay.pelock and w == lay.cr then
    local old = self.regs[w] or 0
    if (old & lay.pelock) ~= 0 then return end
    self.regs[w] = merge(old, offset, size, value) | (old & lay.rs)
    return
  end
  if r == lay.keyr then flash_key(self, b, value, 0x45670123, 0xcdef89ab, b + lay.cr, lay.lock); return end
  if lay.optkeyr and w == lay.optkeyr then flash_key(self, "opt", value, 0x08192a3b, 0x4c5d6e7f, lay.optcr, 1); return end
  if r == lay.sr then return end -- write-1-to-clear flags: none are ever set
  self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
end

-- ---------------- gpio ----------------
local gpio_register, spi_pins_changed -- the bus section below
local gpio = {}
function gpio.create(dev, args)
  local v1 = (args.layout or "v2") == "v1"
  local s = { v1 = v1, idr_in = num(args.idr), regs = {},
              moder_reset = num(args.moder) or 0, pupdr_reset = num(args.pupdr) or 0 }
  gpio.reset(s, dev)
  gpio_register(dev, s)
  s.letter = dev.name:lower():match("^gpio(%a)$") or dev.name:lower():match("^port(%a)$")
  return s
end
function gpio.reset(self, dev, kind)
  if self.v1 then
    self.regs = { [0x0] = 0x44444444, [0x4] = 0x44444444 }
  else
    self.regs = { [0x0] = self.moder_reset, [0xc] = self.pupdr_reset }
  end
end
local function gpio_odr(self) return self.v1 and 0xc or 0x14 end
local function gpio_idr(self)
  local odr = self.regs[gpio_odr(self)] or 0
  local out, pull = 0, 0
  if self.v1 then
    for pin = 0, 15 do
      local cfg = ((self.regs[pin < 8 and 0 or 4] or 0) >> ((pin % 8) * 4)) & 0xf
      if cfg & 3 ~= 0 then out = out | (1 << pin)
      elseif cfg == 8 then pull = pull | (((odr >> pin) & 1) << pin) end -- input pull-up/down: ODR picks
    end
  else
    local moder, pupdr = self.regs[0] or 0, self.regs[0xc] or 0
    for pin = 0, 15 do
      local mode = (moder >> (pin * 2)) & 3
      if mode == 1 or mode == 2 then out = out | (1 << pin) end
      if ((pupdr >> (pin * 2)) & 3) == 1 then pull = pull | (1 << pin) end
    end
  end
  local inputs = self.idr_in or pull
  return ((odr & out) | (inputs & ~out)) & 0xffff
end
function gpio.read(self, dev, offset, size)
  local w = offset & ~3
  local v
  if (self.v1 and w == 0x8) or (not self.v1 and w == 0x10) then v = gpio_idr(self)
  elseif (self.v1 and (w == 0x10 or w == 0x14)) or (not self.v1 and (w == 0x18 or w == 0x28)) then v = 0 -- write-only
  else v = self.regs[w] or 0 end
  return extract(v, offset, size)
end
function gpio.write(self, dev, offset, size, value)
  local w = offset & ~3
  local odr = gpio_odr(self)
  local bsrr, brr = self.v1 and 0x10 or 0x18, self.v1 and 0x14 or 0x28
  if w == bsrr then
    local v = merge(0, offset, size, value)
    self.regs[odr] = ((self.regs[odr] or 0) | (v & 0xffff)) & ~(v >> 16)
  elseif w == brr then
    self.regs[odr] = (self.regs[odr] or 0) & ~(value & 0xffff)
  elseif (self.v1 and w == 0x8) or (not self.v1 and w == 0x10) then
    -- IDR is read-only
  else
    self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
  end
  if self.letter then spi_pins_changed(self.letter) end
end

-- ---------------- the GPIO registry (for chip selects) ----------------
-- Every GPIO instance of this script, by lower-case name ("gpioa") and by
-- port letter ("a"), so a SPI controller's args.devices[].cs = "PA4" finds
-- pin 4 of GPIOA. Module-level on purpose: the instances' `self` tables
-- keep their identity across a snapshot restore, so the registry stays
-- valid; it holds no state of its own.
local GPIOS = {}
-- SPI controllers watching a port's ODR: port name -> { [spi self] = dev }.
local CS_WATCH = {}
gpio_register = function(dev, s)
  local n = dev.name:lower()
  GPIOS[n] = s
  local letter = n:match("^gpio(%a)$") or n:match("^port(%a)$")
  if letter then GPIOS[letter] = s end
end
-- "PA4" -> the port's GPIO table and the pin, or nil.
local function pin_ref(spec)
  if type(spec) ~= "string" then return nil end
  local letter, pin = spec:lower():match("^p(%a)(%d+)$")
  if not letter then return nil end
  return letter, tonumber(pin)
end
-- A pin's level (gpio_idr: an output pin reads its ODR bit).
local function pin_level(letter, pin)
  local g = GPIOS[letter]
  if not g then return 1 end
  return (gpio_idr(g) >> pin) & 1
end

local busdev = require("busdev")

-- ---------------- i2c ----------------
-- args.layout v1 (F1/F2/F4/L1: CR1/CR2/SR1/SR2/DR) | v2 (F0/F3/F7/L4/G4/H7:
-- CR2 transfers, ISR/ICR, TXDR/RXDR); args.devices: busdev specs;
-- args.log: a hwtrace line per transaction. irq line 0 event, 1 error.
local i2c = {}
function i2c.create(dev, args)
  local s = { v2 = (args.layout or "v1") == "v2", devices = {}, log = args.log and true or false,
              transactions = 0, nacks = 0 }
  s.devices = busdev.devices(args.devices, dev, { ticks = true })
  i2c.reset(s, dev)
  busdev.start(s.devices, dev)
  return s
end
-- A device's interrupt pin (busdev's "int", PLAN.md M33 FT-5): its timer.
function i2c.tick(self, dev, key, now) busdev.tick(self.devices, dev, key, now) end
function i2c.reset(self, dev, kind)
  if kind then busdev.start(self.devices, dev) end -- a machine reset cleared the timers
  self.r = {}
  self.cur = nil       -- index of the addressed device
  self.read = false
  self.txn = nil       -- { addr7, op, data } for the trace
  if self.v2 then
    self.isr = 1       -- TXE
    self.rxdr = 0
    self.left = 0
  else
    self.sr1, self.sr2 = 0, 0
    self.dr = 0
    self.rx = {}       -- received bytes not yet read: DR, then the shift register
    self.sr1_read = false
    self.nacked, self.pos_used = false, false
    self.stop_req = false
  end
end

local function i2c_find(self, a)
  for i, d in ipairs(self.devices) do if busdev.i2c_match(d, a) then return i end end
  return nil
end
local function txn_flush(self, dev)
  local t = self.txn
  if not t then return end
  self.txn = nil
  if self.log then dev:log(busdev.trace_line("i2c", t.op, t.addr, t.data, dev:icount())) end
end
local function i2c_begin(self, dev, a, read)
  txn_flush(self, dev)
  self.transactions = self.transactions + 1
  self.txn = { addr = a, op = read and "r" or "w", data = {} }
  local idx = i2c_find(self, a)
  self.read = read
  if idx and busdev.i2c_start(self.devices[idx], dev, read, a) then
    self.cur = idx
    return true
  end
  self.cur = nil
  self.nacks = self.nacks + 1
  self.txn.nack = true
  return false
end
local function i2c_put(self, dev, b)
  if self.txn then local d = self.txn.data; d[#d + 1] = b end
  if not self.cur then return false end
  return busdev.i2c_write(self.devices[self.cur], dev, b)
end
local function i2c_get(self, dev)
  local v = self.cur and busdev.i2c_read(self.devices[self.cur], dev) or 0xff
  if self.txn then local d = self.txn.data; d[#d + 1] = v end
  return v
end
local function i2c_end(self, dev)
  if self.cur then busdev.i2c_stop(self.devices[self.cur], dev) end
  self.cur = nil
  txn_flush(self, dev)
end

-- v1 ------------------------------------------------------------------
local SB, ADDR, BTF, STOPF, RXNE1, TXE1, AF = 1, 2, 4, 16, 64, 128, 1024
local MSL, BUSY, TRA = 1, 2, 4
local function v1_irq(self, dev)
  local cr2 = self.r[0x04] or 0
  local ev = (cr2 & 0x200) ~= 0 and (self.sr1 & (SB | ADDR | BTF | STOPF)) ~= 0
  if (cr2 & 0x600) == 0x600 and (self.sr1 & (TXE1 | RXNE1)) ~= 0 then ev = true end
  dev:irq(0, ev)
  dev:irq(1, (cr2 & 0x100) ~= 0 and (self.sr1 & 0xdf00) ~= 0)
end
-- Receive one byte from the device into the data register or the shift
-- register (BTF), unless the last one was NACKed or a STOP is pending.
local function v1_fetch(self, dev)
  if self.nacked or self.stop_req or #self.rx >= 2 or not self.read then return end
  local cr1 = self.r[0] or 0
  self.rx[#self.rx + 1] = i2c_get(self, dev)
  if (cr1 & 0x400) == 0 then
    -- ACK clear: this byte is NACKed -- unless POS defers it to the next.
    if (cr1 & 0x800) ~= 0 and not self.pos_used then self.pos_used = true else self.nacked = true end
  end
end
local function v1_flags(self)
  local sr1 = self.sr1 & ~(RXNE1 | BTF)
  if self.read and self.sr1 & ADDR == 0 and self.sr2 & MSL ~= 0 then
    if #self.rx >= 1 then sr1 = sr1 | RXNE1 end
    if #self.rx >= 2 then sr1 = sr1 | BTF end
  elseif not self.read and self.sr2 & MSL ~= 0 and self.sr1 & (SB | ADDR) == 0 then
    sr1 = sr1 | TXE1 | BTF
  end
  self.sr1 = sr1
end
local function v1_read(self, dev, w)
  if w == 0x10 then
    local v = self.dr
    if self.read and #self.rx > 0 then
      v = table.remove(self.rx, 1)
      self.dr = v
      v1_fetch(self, dev)
    end
    v1_flags(self); v1_irq(self, dev)
    return v
  elseif w == 0x14 then
    if self.read and #self.rx == 1 and self.sr1 & ADDR == 0 and self.sr2 & MSL ~= 0 then v1_fetch(self, dev) end
    v1_flags(self)
    self.sr1_read = true
    return self.sr1
  elseif w == 0x18 then
    if self.sr1_read and self.sr1 & ADDR ~= 0 then
      -- SR1 then SR2 clears ADDR: the data phase starts.
      self.sr1 = self.sr1 & ~ADDR
      if self.read then v1_fetch(self, dev) end
      v1_flags(self); v1_irq(self, dev)
    end
    self.sr1_read = false
    return self.sr2
  end
  return self.r[w] or 0
end
local function v1_write(self, dev, w, value)
  if w == 0x00 then
    local cr1 = value & 0xffff
    if cr1 & 0x8000 ~= 0 then i2c.reset(self, dev); self.r[0] = cr1 & 0x8000; return end
    if cr1 & 1 == 0 then -- PE off: the peripheral resets its flags
      self.sr1, self.sr2, self.rx = 0, 0, {}
      self.r[0] = cr1
      return
    end
    if cr1 & 0x100 ~= 0 then -- START (or a repeated START)
      if self.cur and not self.read then busdev.i2c_stop(self.devices[self.cur], dev) end
      self.sr1 = (self.sr1 & ~(TXE1 | BTF | RXNE1 | AF)) | SB
      self.sr2 = MSL | BUSY
      self.rx, self.nacked, self.pos_used, self.stop_req = {}, false, false, false
      cr1 = cr1 & ~0x100
    end
    if cr1 & 0x200 ~= 0 then -- STOP
      if self.sr2 & MSL ~= 0 then
        if self.read and #self.rx > 0 then self.stop_req = true end
        i2c_end(self, dev)
        self.sr2 = 0
        self.sr1 = self.sr1 & ~(TXE1 | BTF | SB | ADDR | AF)
      end
      cr1 = cr1 & ~0x200
    end
    self.r[0] = cr1
    v1_flags(self); v1_irq(self, dev)
    return
  elseif w == 0x10 then
    self.dr = value & 0xff
    if self.sr1 & SB ~= 0 then
      self.sr1 = self.sr1 & ~SB
      local a, read = (value >> 1) & 0x7f, (value & 1) ~= 0
      if i2c_begin(self, dev, a, read) then
        self.sr1 = self.sr1 | ADDR
        self.sr2 = MSL | BUSY | (read and 0 or TRA)
      else
        self.sr1 = self.sr1 | AF
      end
      self.read = read
    elseif self.sr2 & MSL ~= 0 and not self.read then
      if not i2c_put(self, dev, value & 0xff) then self.sr1 = self.sr1 | AF end
    end
    v1_flags(self); v1_irq(self, dev)
    return
  elseif w == 0x14 then
    -- rc_w0 error flags
    self.sr1 = self.sr1 & (value | 0xff)
    v1_irq(self, dev)
    return
  end
  self.r[w] = value & 0xffff
  if w == 0x04 then v1_irq(self, dev) end
end

-- v2 ------------------------------------------------------------------
local TXE2, TXIS, RXNE2, NACKF, STOPF2, TC, TCR = 1, 2, 4, 16, 32, 64, 128
local BUSY2, DIR = 1 << 15, 1 << 16
local function v2_irq(self, dev)
  local cr1 = self.r[0] or 0
  local isr = self.isr
  local ev = ((cr1 & 2) ~= 0 and isr & TXIS ~= 0) or ((cr1 & 4) ~= 0 and isr & RXNE2 ~= 0)
    or ((cr1 & 16) ~= 0 and isr & NACKF ~= 0) or ((cr1 & 32) ~= 0 and isr & STOPF2 ~= 0)
    or ((cr1 & 64) ~= 0 and isr & (TC | TCR) ~= 0)
  dev:irq(0, ev)
  dev:irq(1, (cr1 & 128) ~= 0 and isr & 0x1f00 ~= 0)
end
local function v2_stop(self, dev)
  i2c_end(self, dev)
  self.isr = (self.isr & ~(BUSY2 | TXIS | TC | TCR | DIR)) | STOPF2 | TXE2
  self.left = 0
end
-- The current NBYTES chunk is done: reload, stop (AUTOEND) or wait (TC).
local function v2_chunk_done(self, dev)
  local cr2 = self.r[0x04] or 0
  if cr2 & (1 << 24) ~= 0 then self.isr = self.isr | TCR
  elseif cr2 & (1 << 25) ~= 0 then v2_stop(self, dev)
  else self.isr = self.isr | TC end
end
local function v2_next(self, dev)
  self.isr = self.isr & ~(TXIS | RXNE2)
  if self.left <= 0 then v2_chunk_done(self, dev); return end
  if self.read then
    self.rxdr = i2c_get(self, dev)
    self.isr = self.isr | RXNE2
  else
    self.isr = self.isr | TXIS
  end
end
local function v2_cr2(self, dev, value)
  self.r[0x04] = value & 0x07ff07ff -- START, STOP and NACK are not kept
  local nbytes = (value >> 16) & 0xff
  if value & (1 << 13) ~= 0 then -- START: a new address phase
    local a = (value >> 1) & 0x7f
    local read = (value & (1 << 10)) ~= 0
    self.isr = (self.isr & ~(TC | TCR | STOPF2 | NACKF)) | BUSY2 | (read and DIR or 0)
    if not read and self.cur then busdev.i2c_stop(self.devices[self.cur], dev) end
    if i2c_begin(self, dev, a, read) then
      self.left = nbytes
      v2_next(self, dev)
    else
      -- NACK on the address: the hardware sends a STOP.
      self.isr = self.isr | NACKF
      v2_stop(self, dev)
    end
  elseif self.isr & TCR ~= 0 then -- a reload with the new NBYTES
    self.isr = self.isr & ~TCR
    self.left = nbytes
    v2_next(self, dev)
  end
  if value & (1 << 14) ~= 0 and self.isr & BUSY2 ~= 0 then v2_stop(self, dev) end
  v2_irq(self, dev)
end
local function v2_read(self, dev, w)
  if w == 0x18 then return self.isr
  elseif w == 0x24 then
    local v = self.rxdr
    if self.isr & RXNE2 ~= 0 then
      self.left = self.left - 1
      v2_next(self, dev)
      v2_irq(self, dev)
    end
    return v
  end
  return self.r[w] or 0
end
local function v2_write(self, dev, w, value)
  if w == 0x00 then
    self.r[0] = value
    if value & 1 == 0 then i2c.reset(self, dev); self.r[0] = value end
    v2_irq(self, dev)
  elseif w == 0x04 then v2_cr2(self, dev, value)
  elseif w == 0x18 then
    if value & TXE2 ~= 0 then self.isr = self.isr | TXE2 end -- flush TXDR
  elseif w == 0x1c then
    self.isr = self.isr & ~(value & 0x3f38) -- ADDRCF NACKCF STOPCF BERRCF ARLOCF OVRCF ...
    v2_irq(self, dev)
  elseif w == 0x28 then
    if self.isr & TXIS ~= 0 and not self.read then
      if not i2c_put(self, dev, value & 0xff) then
        self.isr = self.isr | NACKF
        v2_stop(self, dev)
      else
        self.left = self.left - 1
        v2_next(self, dev)
      end
      v2_irq(self, dev)
    end
  else
    self.r[w] = value & 0xffffffff
  end
end

function i2c.read(self, dev, offset, size)
  local w = offset & ~3
  local v = self.v2 and v2_read(self, dev, w) or v1_read(self, dev, w)
  return extract(v, offset, size)
end
function i2c.write(self, dev, offset, size, value)
  local w = offset & ~3
  local old = self.r[w] or 0
  if self.v2 then
    if w == 0x18 then old = self.isr end
    v2_write(self, dev, w, merge(old, offset, size, value))
  else
    if w == 0x10 then v1_write(self, dev, w, value & 0xff); return end
    v1_write(self, dev, w, merge(old, offset, size, value))
  end
end

-- ---------------- spi ----------------
-- args.layout v1 (F1/F2/F4: 8/16-bit DFF, one data register) | v2
-- (F0/F3/F7/L4/G4: DS data size, the 32-bit RX FIFO, FRXTH; not the H7's,
-- a different block: CFG1/CFG2, TXDR/RXDR at 0x20/0x30 -- PLAN.md M33 FT-7);
-- args.devices: busdev specs with "cs" = "PA4" (a GPIO pin, active low:
-- the device is selected while the pin is low) and, for a display, "dc";
-- a device with no cs is selected while SPE is set. irq line 0.
local spi = {}
local SPI_DEV = {} -- spi self -> its dev, for the chip-select watcher
function spi.create(dev, args)
  local s = { v2 = (args.layout or "v1") == "v2", devices = {}, log = args.log and true or false,
              frames = 0 }
  s.devices = busdev.devices(args.devices, dev)
  for i, spec in ipairs(args.devices or {}) do
    local letter = pin_ref(spec.cs)
    if letter then
      CS_WATCH[letter] = CS_WATCH[letter] or {}
      local w = CS_WATCH[letter]
      w[#w + 1] = s
    end
  end
  SPI_DEV[s] = dev
  spi.reset(s, dev)
  return s
end
function spi.reset(self, dev, kind)
  self.r = { [0x04] = self.v2 and 0x0700 or 0, [0x10] = 7 }
  self.rx = {}
  self.ovr = false
  for _, d in ipairs(self.devices) do d.selected = false end
end
local function spi_enabled(self) return ((self.r[0] or 0) & 0x40) ~= 0 end
-- Re-evaluate every device's chip select; a change selects or deselects it.
local function spi_cs(self, dev)
  for _, d in ipairs(self.devices) do
    local on
    local letter, pin = pin_ref(d.cs)
    if letter then on = pin_level(letter, pin) == 0 else on = spi_enabled(self) end
    if on ~= (d.selected or false) then
      if not on and self.txn then
        -- One chip-select period is one transaction, for args.log.
        local t = self.txn
        self.txn = nil
        local m, s = {}, {}
        for i, v in ipairs(t.mosi) do m[i] = tostring(v) end
        for i, v in ipairs(t.miso) do s[i] = tostring(v) end
        dev:log(string.format('hwtrace {"bus": "spi", "mosi": [%s], "miso": [%s], "t": %d}',
          table.concat(m, ", "), table.concat(s, ", "), dev:icount()))
      end
      busdev.spi_select(d, dev, on)
    end
  end
end
local function spi_frame_bytes(self)
  if self.v2 then return (((self.r[0x04] or 0x700) >> 8) & 0xf) >= 8 and 2 or 1 end
  return ((self.r[0] or 0) & 0x800) ~= 0 and 2 or 1
end
local function spi_xfer(self, dev, value, nbytes)
  spi_cs(self, dev)
  local out = 0
  for k = nbytes - 1, 0, -1 do
    local b = (value >> (k * 8)) & 0xff
    local r = 0xff
    for _, d in ipairs(self.devices) do
      if d.selected then
        local dc
        if d.dc then local l, p = pin_ref(d.dc); dc = l and pin_level(l, p) == 1 end
        r = r & busdev.spi_xfer(d, dev, b, dc)
      end
    end
    out = (out << 8) | r
    if self.log then
      local sel = false
      for _, d in ipairs(self.devices) do sel = sel or d.selected end
      if sel then
        local t = self.txn
        if not t then t = { mosi = {}, miso = {} }; self.txn = t end
        t.mosi[#t.mosi + 1] = b
        t.miso[#t.miso + 1] = r
      end
    end
  end
  self.frames = self.frames + 1
  return out
end
local function spi_irq(self, dev)
  local cr2 = self.r[0x04] or 0
  local rxne = #self.rx > 0
  dev:irq(0, ((cr2 & 0x40) ~= 0 and rxne) or (cr2 & 0x80) ~= 0 or ((cr2 & 0x20) ~= 0 and self.ovr))
end
local function spi_sr(self)
  local n = 0
  for _, e in ipairs(self.rx) do n = n + e[2] end
  local sr = 2 -- TXE: the transmit side is always empty
  local frxth = ((self.r[0x04] or 0) & 0x1000) ~= 0
  if #self.rx > 0 and (not self.v2 or frxth or n >= 2) then sr = sr | 1 end
  if self.ovr then sr = sr | 0x40 end
  if self.v2 then
    local lvl = n == 0 and 0 or (n == 1 and 1 or (n <= 3 and 2 or 3))
    sr = sr | (lvl << 9)
  end
  return sr
end
function spi.read(self, dev, offset, size)
  local w = offset & ~3
  if w == 0x08 then
    local sr = spi_sr(self)
    if self.ovr and #self.rx == 0 then self.ovr = false end -- DR then SR clears OVR
    return extract(sr, offset, size)
  elseif w == 0x0c then
    if #self.rx == 0 then return 0 end
    -- A narrow read takes a byte from the FIFO; a 16-bit read two.
    local e = table.remove(self.rx, 1)
    local v = e[1]
    if self.v2 and size >= 2 and e[2] == 1 and #self.rx > 0 then
      v = v | (table.remove(self.rx, 1)[1] << 8)
    end
    spi_irq(self, dev)
    return v
  end
  return extract(self.r[w] or 0, offset, size)
end
function spi.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x0c then
    if not spi_enabled(self) then return end
    local n = spi_frame_bytes(self)
    if self.v2 and n == 1 and size >= 2 then
      -- A 16-bit write of 8-bit frames packs two frames.
      for k = 0, 1 do
        local r = spi_xfer(self, dev, (value >> (k * 8)) & 0xff, 1)
        if #self.rx >= 4 then self.ovr = true else self.rx[#self.rx + 1] = { r, 1 } end
      end
    else
      local r = spi_xfer(self, dev, value & ((1 << (n * 8)) - 1), n)
      local depth = self.v2 and 4 or 1
      if #self.rx >= depth then self.ovr = true else self.rx[#self.rx + 1] = { r, n } end
    end
    spi_irq(self, dev)
    return
  elseif w == 0x08 then
    -- CRCERR is rc_w0; OVR clears by reading DR then SR (approximated: a
    -- read of SR with the FIFO empty).
    return
  end
  self.r[w] = merge(self.r[w] or 0, offset, size, value)
  if w == 0x00 then spi_cs(self, dev) end
  spi_irq(self, dev)
end
-- Called by a GPIO write on a port some device's chip select is on.
spi_pins_changed = function(letter)
  local watch = CS_WATCH[letter]
  if not watch then return end
  for _, s in ipairs(watch) do spi_cs(s, SPI_DEV[s]) end
end

-- ---------------- the bus and the DMA requests ----------------
-- This script's devices a DMA reaches by address (a USART's TDR and RDR),
-- each registered by its create; and the DMA requests its peripherals
-- raise, by request id (the H7's DMAMUX1 numbers, RM0433 table 121): a
-- function saying whether the request is active. Module-level as GPIOS
-- is, for the same reason.
local BUS, REQ = {}, {}
local function bus_add(dev, m, self) BUS[#BUS + 1] = { dev = dev, m = m, self = self } end
local dma_kick -- the dma section: serve whatever requests are now active

-- ---------------- usart ----------------
local TXE, TC, RXNE = 1 << 7, 1 << 6, 1 << 5
local usart = {}
-- Console input also arrives by a poll (console_rx.lua, every args.poll
-- instructions, default 10000), not only when the guest reads a register:
-- RXNE (and its interrupt) then wakes a core waiting in WFI.
local crx = require("console_rx")
local K_RXPOLL = 0
local usart_dma -- below: the USART as a DMA peer
function usart.create(dev, args)
  local lay = args.layout or "v1"
  if lay ~= "v1" and lay ~= "v2" then dev:log("usart: args.layout must be v1 or v2"); return nil end
  local poll = math.tointeger(args.poll) or 10000
  local s = { v2 = (lay == "v2"), rx = args.rx or "console", poll = poll >= 1 and poll or 1,
              cr1 = 0, cr2 = 0, cr3 = 0, brr = 0, gtpr = 0, rtor = 0, presc = 0, rxdata = 0, rxne = false, crx_armed = false,
              dma_rx = num(args.dma_rx) or args.dma_rx, dma_tx = num(args.dma_tx) or args.dma_tx }
  if s.dma_rx or s.dma_tx then usart_dma(s, dev) end
  return s
end
function usart.reset(self, dev, kind)
  self.cr1, self.cr2, self.cr3, self.brr, self.gtpr, self.rtor, self.presc, self.rxdata, self.rxne = 0, 0, 0, 0, 0, 0, 0, 0, false
  self.crx_armed = false
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
end
local function ue(self) if self.v2 then return (self.cr1 & 1) ~= 0 else return (self.cr1 >> 13 & 1) ~= 0 end end
local function te(self) return (self.cr1 >> 3 & 1) ~= 0 end
local function re(self) return (self.cr1 >> 2 & 1) ~= 0 end
local function rx_ready(self) return not self.rxne and ue(self) and re(self) end
local function poll_rx(self, dev)
  if not rx_ready(self) then return end
  local b
  if self.rx == "fuzz" then b = dev:fuzz_input(1)
  elseif self.rx == "console" then b = dev:console_read() end
  if b then self.rxdata = b & 0x1ff; self.rxne = true end
end
local function status(self)
  local s = TXE | TC | (self.rxne and RXNE or 0)
  if self.v2 then if te(self) then s = s | (1 << 21) end; if re(self) then s = s | (1 << 22) end end
  return s
end
local function usart_irq(self, dev)
  local s, c = status(self), self.cr1
  local lvl = ((s & TXE) ~= 0 and (c & (1 << 7)) ~= 0) or ((s & TC) ~= 0 and (c & (1 << 6)) ~= 0) or ((s & RXNE) ~= 0 and (c & (1 << 5)) ~= 0)
  dev:irq(0, lvl and ue(self))
end
local function tx(self, dev, value) if ue(self) and te(self) then dev:console_write(string.char(value & 0xff)) end end
local function rx_take(self, dev, b)
  self.rxdata = b & 0x1ff; self.rxne = true
  if self.dma_rx then dma_kick() end
  usart_irq(self, dev)
end
-- args.dma_rx/dma_tx: the request ids (the H7's DMAMUX1 numbers) or
-- names (the channel DMA's: "usart2_tx"). TX is requested while DMAT (CR3
-- bit 7) is set and the transmitter on -- TXE is always set; RX while
-- DMAR (bit 6) is set and a received byte waits in RDR.
local DMAR, DMAT = 1 << 6, 1 << 7
usart_dma = function(s, dev)
  bus_add(dev, usart, s)
  if s.dma_tx then REQ[s.dma_tx] = function() return (s.cr3 & DMAT) ~= 0 and ue(s) and te(s) end end
  if s.dma_rx then
    REQ[s.dma_rx] = function()
      if (s.cr3 & DMAR) == 0 then return false end
      if not s.rxne then poll_rx(s, dev) end
      return s.rxne
    end
  end
end
function usart.tick(self, dev, key, now)
  if key == K_RXPOLL and self.rx == "console" then crx.tick(self, dev, K_RXPOLL, self.poll, rx_ready, rx_take) end
end
function usart.read(self, dev, offset, size)
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
  local w = offset & ~3; local v = 0; poll_rx(self, dev)
  if not self.v2 then
    if w == 0x00 then v = status(self) elseif w == 0x04 then v = self.rxdata; self.rxne = false
    elseif w == 0x08 then v = self.brr elseif w == 0x0c then v = self.cr1 elseif w == 0x10 then v = self.cr2
    elseif w == 0x14 then v = self.cr3 elseif w == 0x18 then v = self.gtpr end
  else
    if w == 0x00 then v = self.cr1 elseif w == 0x04 then v = self.cr2 elseif w == 0x08 then v = self.cr3
    elseif w == 0x0c then v = self.brr elseif w == 0x10 then v = self.gtpr elseif w == 0x14 then v = self.rtor
    elseif w == 0x1c then v = status(self) elseif w == 0x24 then v = self.rxdata; self.rxne = false
    elseif w == 0x2c then v = self.presc end
  end
  usart_irq(self, dev)
  return extract(v, offset, size)
end
function usart.write(self, dev, offset, size, value)
  if self.rx == "console" then crx.keep(self, dev, K_RXPOLL, self.poll) end
  local w = offset & ~3
  if not self.v2 then
    if w == 0x04 then tx(self, dev, value) elseif w == 0x08 then self.brr = merge(self.brr, offset, size, value)
    elseif w == 0x0c then self.cr1 = merge(self.cr1, offset, size, value) elseif w == 0x10 then self.cr2 = merge(self.cr2, offset, size, value)
    elseif w == 0x14 then self.cr3 = merge(self.cr3, offset, size, value) elseif w == 0x18 then self.gtpr = merge(self.gtpr, offset, size, value) end
  else
    if w == 0x00 then self.cr1 = merge(self.cr1, offset, size, value) elseif w == 0x04 then self.cr2 = merge(self.cr2, offset, size, value)
    elseif w == 0x08 then self.cr3 = merge(self.cr3, offset, size, value) elseif w == 0x0c then self.brr = merge(self.brr, offset, size, value)
    elseif w == 0x10 then self.gtpr = merge(self.gtpr, offset, size, value) elseif w == 0x14 then self.rtor = merge(self.rtor, offset, size, value)
    elseif w == 0x18 then if (value & 8) ~= 0 then self.rxne = false end
    elseif w == 0x28 then tx(self, dev, value) elseif w == 0x2c then self.presc = value & 0xf end
  end
  if (self.dma_rx or self.dma_tx) and w == (self.v2 and 0x08 or 0x14) then dma_kick() end
  usart_irq(self, dev)
end

-- ---------------- dma, dmamux ----------------
-- The F2/F4/F7/H7 stream DMA (RM0433 15.5): LISR/HISR (each stream's
-- FEIF, DMEIF, TEIF, HTIF, TCIF at bits 0/2/3/4/5, streams 0-3 at shifts
-- 0/6/16/22 of LISR, 4-7 of HISR), LIFCR/HIFCR, and per stream (0x10 +
-- 0x18 k) CR, NDTR, PAR, M0AR, M1AR, FCR. An enabled stream moves its
-- items at once while its request is active (memory-to-memory: always):
-- the request is the H7's DMAMUX1 channel's (args.mux: the stream's
-- first channel, 0 for DMA1, 8 for DMA2), answered by REQ; data through
-- this script's devices (BUS) or memory. Normal and circular mode, the
-- half and full transfer flags, PINC/MINC; a stream disabled mid-transfer
-- sets TCIF, as the reference manual has it. Interrupt line k is stream k.
local dma, dmamux = {}, {}
local DMAS, MUX = {}, nil
function dma.create(dev, args)
  local s = { mux = num(args.mux) or 0, st = {} }
  dma.reset(s, dev)
  DMAS[#DMAS + 1] = { self = s, dev = dev }
  return s
end
function dma.reset(self, dev, kind)
  for k = 0, 7 do self.st[k] = { cr = 0, ndtr = 0, par = 0, m0ar = 0, m1ar = 0, fcr = 0x21, flags = 0 } end
end
local function bus_find(addr)
  for _, e in ipairs(BUS) do
    if addr >= e.dev.base and addr < e.dev.base + e.dev.size then return e end
  end
end
local PACK = { [1] = "<I1", [2] = "<I2", [4] = "<I4" }
local function bus_read(dev, addr, size)
  local e = bus_find(addr)
  if e then
    local o = addr - e.dev.base
    return extract(e.m.read(e.self, e.dev, o, size) or 0, 0, size)
  end
  local s = dev:mem_read(addr, size)
  if not s then return 0 end
  return string.unpack(PACK[size], s)
end
local function bus_write(dev, addr, size, v)
  local e = bus_find(addr)
  if e then e.m.write(e.self, e.dev, addr - e.dev.base, size, v & ((1 << (size * 8)) - 1)); return end
  dev:mem_write(addr, string.pack(PACK[size], v & ((1 << (size * 8)) - 1)))
end
local TCIF, HTIF, TEIF, DMEIF, FEIF = 0x20, 0x10, 0x08, 0x04, 0x01
local function dma_irq(self, dev)
  for k = 0, 7 do
    local t = self.st[k]
    local en = ((t.cr & 0x10) ~= 0 and TCIF or 0) | ((t.cr & 0x08) ~= 0 and HTIF or 0) | ((t.cr & 0x04) ~= 0 and TEIF or 0)
      | ((t.cr & 0x02) ~= 0 and DMEIF or 0) | ((t.fcr & 0x80) ~= 0 and FEIF or 0)
    dev:irq(k, (t.flags & en) ~= 0)
  end
end
-- Stream k's request: active, or not (no DMAMUX, or no peer answers it).
local function stream_req(self, k)
  if not MUX then return false end
  local f = REQ[(MUX.self.ccr[self.mux + k] or 0) & 0x7f]
  return f ~= nil and f()
end
local function dma_stream(self, dev, k)
  local t = self.st[k]
  if (t.cr & 1) == 0 then return end
  local dir = (t.cr >> 6) & 3
  local size = 1 << ((t.cr >> 11) & 3)
  local cycles = 0
  while t.ndtr > 0 and (dir == 2 or stream_req(self, k)) do
    local v
    if dir == 1 then v = bus_read(dev, t.ma, size); bus_write(dev, t.pa, size, v)
    else v = bus_read(dev, t.pa, size); bus_write(dev, t.ma, size, v) end
    if (t.cr & 0x200) ~= 0 then t.pa = (t.pa + size) & 0xffffffff end
    if (t.cr & 0x400) ~= 0 then t.ma = (t.ma + size) & 0xffffffff end
    t.ndtr = t.ndtr - 1
    if t.ndtr <= t.n0 // 2 then t.flags = t.flags | HTIF end
    if t.ndtr == 0 then
      t.flags = t.flags | TCIF
      if (t.cr & 0x100) ~= 0 and cycles == 0 then
        -- Circular: reload, and go round once more at most per kick.
        cycles = 1
        t.ndtr, t.pa, t.ma = t.n0, t.par, ((t.cr & 0x80000) ~= 0) and t.m1ar or t.m0ar
      else
        if (t.cr & 0x100) ~= 0 then t.ndtr, t.pa, t.ma = t.n0, t.par, t.m0ar
        else t.cr = t.cr & ~1 end
        break
      end
    end
  end
end
local function dma_run(self, dev)
  if self.running then return end
  self.running = true
  for k = 0, 7 do dma_stream(self, dev, k) end
  self.running = false
  dma_irq(self, dev)
end
-- A channel DMA's entry carries its own run (dma_ch below).
dma_kick = function() for _, d in ipairs(DMAS) do (d.run or dma_run)(d.self, d.dev) end end
function dma.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x00 or w == 0x04 then
    local first = w == 0x00 and 0 or 4
    for i, sh in ipairs({ 0, 6, 16, 22 }) do v = v | (self.st[first + i - 1].flags << sh) end
  elseif w >= 0x10 and w < 0x10 + 8 * 0x18 then
    local t, r = self.st[(w - 0x10) // 0x18], (w - 0x10) % 0x18
    if r == 0x00 then v = t.cr elseif r == 0x04 then v = t.ndtr elseif r == 0x08 then v = t.par
    elseif r == 0x0c then v = t.m0ar elseif r == 0x10 then v = t.m1ar
    elseif r == 0x14 then v = (t.fcr & ~0x38) | 0x20 end -- the FIFO always empty
  end
  return extract(v, offset, size)
end
function dma.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x08 or w == 0x0c then
    local v = merge(0, offset, size, value)
    local first = w == 0x08 and 0 or 4
    for i, sh in ipairs({ 0, 6, 16, 22 }) do
      local t = self.st[first + i - 1]
      t.flags = t.flags & ~((v >> sh) & 0x3d)
    end
    -- Clearing flags moves no data (a circular stream would otherwise send
    -- its buffer again on its own ISR's clear: PLAN.md M33 FT-7).
    dma_irq(self, dev)
    return
  elseif w >= 0x10 and w < 0x10 + 8 * 0x18 then
    local t, r = self.st[(w - 0x10) // 0x18], (w - 0x10) % 0x18
    if r == 0x00 then
      local was = (t.cr & 1) ~= 0
      t.cr = merge(t.cr, offset, size, value)
      if (t.cr & 1) ~= 0 and not was then
        t.n0, t.pa, t.ma = t.ndtr, t.par, ((t.cr & 0x80000) ~= 0) and t.m1ar or t.m0ar
      elseif was and (t.cr & 1) == 0 and t.ndtr > 0 then
        t.flags = t.flags | TCIF
      end
    elseif r == 0x04 then t.ndtr = merge(t.ndtr, offset, size, value) & 0xffff
    elseif r == 0x08 then t.par = merge(t.par, offset, size, value)
    elseif r == 0x0c then t.m0ar = merge(t.m0ar, offset, size, value)
    elseif r == 0x10 then t.m1ar = merge(t.m1ar, offset, size, value)
    elseif r == 0x14 then t.fcr = merge(t.fcr, offset, size, value) & 0x87 end
  end
  dma_run(self, dev)
end

-- DMAMUX1 (RM0433 17.6): CxCR (0x00 + 4x, sixteen channels; DMAREQ_ID
-- bits 0-6) say which request each DMA stream serves; CSR/RGSR read 0
-- (no synchronisation overrun), CFR/RGCFR clear nothing; the request
-- generators' RGxCR (0x100) are storage.
function dmamux.create(dev, args)
  local s = { ccr = {}, rg = {} }
  MUX = { self = s, dev = dev }
  return s
end
function dmamux.reset(self, dev, kind) self.ccr, self.rg = {}, {} end
function dmamux.read(self, dev, offset, size)
  local w = offset & ~3
  if w < 0x40 then return extract(self.ccr[w // 4] or 0, offset, size) end
  if w >= 0x100 and w < 0x120 then return extract(self.rg[(w - 0x100) // 4] or 0, offset, size) end
  return 0
end
function dmamux.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w < 0x40 then
    self.ccr[w // 4] = merge(self.ccr[w // 4] or 0, offset, size, value)
    dma_kick()
  elseif w >= 0x100 and w < 0x120 then
    self.rg[(w - 0x100) // 4] = merge(self.rg[(w - 0x100) // 4] or 0, offset, size, value)
  end
end

-- ---------------- dma_ch ----------------
-- The channel DMA of the F0/F1/F3/L0/L1/L4/G4 (RM0091 10.6, RM0377 11.4):
-- ISR 0x00 (channel c's GIF, TCIF, HTIF, TEIF at bits 4(c-1) to 4(c-1)+3),
-- IFCR 0x04 (the same bits, write 1 to clear; CGIF clears all four), and
-- per channel (0x08 + 20(c-1)) CCR, CNDTR, CPAR, CMAR; CSELR at 0xa8 when
-- the part has it (args.csel). A channel serves a request by name: the
-- ones wired to it (args.map[c], a list: the F0's fixed mapping) or the one
-- CSELR's 4-bit field selects (args.csel[c][sel]); REQ answers them (this
-- script's USARTs' dma_tx/dma_rx) -- or, on a part with a DMAMUX (the
-- WB; args.mux: this DMA's first DMAMUX1 channel, 0 for DMA1, 7 for the
-- WB's DMA2), the request id in the channel's DMAMUX CxCR, as the stream
-- DMA's. An enabled channel moves its items at
-- once while its request is active, memory-to-memory (MEM2MEM) always;
-- source read at its size, destination written at its, PINC/MINC, normal
-- (EN stays set, CNDTR 0) and circular mode, TCIF/HTIF. Interrupt line
-- args.lines[c] (default c-1): the NVIC's shared ones (channel 1, 2-3,
-- 4-7) are one line here, the OR of their channels.
local dmac = {}
function dmac.reset(self, dev, kind)
  self.cselr = 0
  for c = 1, self.n do self.ch[c] = { ccr = 0, cndtr = 0, cpar = 0, cmar = 0, flags = 0, n0 = 0, pa = 0, ma = 0 } end
end
local function dmac_req(self, c)
  local names
  if self.mux then
    -- The channel's DMAMUX1 channel names the request (the WB, L4+, G4).
    if not MUX then return false end
    local f = REQ[(MUX.self.ccr[self.mux + c - 1] or 0) & 0x7f]
    return f ~= nil and f()
  elseif self.csel then
    local t = self.csel[c]
    local n = t and t[tostring((self.cselr >> (4 * (c - 1))) & 0xf)]
    names = n and { n } or {}
  else
    names = self.map[c] or {}
  end
  for _, n in ipairs(names) do
    local f = REQ[n]
    if f and f() then return true end
  end
  return false
end
local C_TC, C_HT, C_TE = 2, 4, 8 -- a channel's flags, GIF (1) their OR
local function dmac_irq(self, dev)
  local lv = {}
  for c = 1, self.n do
    local t = self.ch[c]
    local on = (t.flags & t.ccr & (C_TC | C_HT | C_TE)) ~= 0 -- TCIE/HTIE/TEIE are CCR bits 1-3
    local l = self.line[c]
    lv[l] = lv[l] or on
  end
  for l = 0, self.nlines - 1 do dev:irq(l, lv[l] or false) end
end
local function dmac_channel(self, dev, c)
  local t = self.ch[c]
  if (t.ccr & 1) == 0 then return end
  local m2m = (t.ccr & 0x4000) ~= 0
  local psize, msize = 1 << ((t.ccr >> 8) & 3), 1 << ((t.ccr >> 10) & 3)
  local from_mem = (t.ccr & 0x10) ~= 0
  local cycles = 0
  while t.cndtr > 0 and (m2m or dmac_req(self, c)) do
    if from_mem then bus_write(dev, t.pa, psize, bus_read(dev, t.ma, msize))
    else bus_write(dev, t.ma, msize, bus_read(dev, t.pa, psize)) end
    if (t.ccr & 0x40) ~= 0 then t.pa = (t.pa + psize) & 0xffffffff end
    if (t.ccr & 0x80) ~= 0 then t.ma = (t.ma + msize) & 0xffffffff end
    t.cndtr = t.cndtr - 1
    if t.cndtr <= t.n0 // 2 then t.flags = t.flags | C_HT end
    if t.cndtr == 0 then
      t.flags = t.flags | C_TC
      if (t.ccr & 0x20) == 0 then break end
      -- Circular: reload, and go round once more at most per kick.
      t.cndtr, t.pa, t.ma = t.n0, t.cpar, t.cmar
      if cycles == 1 then break end
      cycles = 1
    end
  end
end
local function dmac_run(self, dev)
  if self.running then return end
  self.running = true
  for c = 1, self.n do dmac_channel(self, dev, c) end
  self.running = false
  dmac_irq(self, dev)
end
function dmac.create(dev, args)
  local s = { n = num(args.channels) or 7, map = {}, line = {}, nlines = 0, ch = {}, mux = num(args.mux) }
  for c = 1, s.n do
    s.map[c] = args.map and args.map[c] or nil
    local l = (args.lines and num(args.lines[c])) or (c - 1)
    s.line[c] = l
    if l + 1 > s.nlines then s.nlines = l + 1 end
  end
  if args.csel then
    s.csel = {}
    for c = 1, s.n do s.csel[c] = args.csel[c] end
  end
  dmac.reset(s, dev)
  DMAS[#DMAS + 1] = { self = s, dev = dev, run = dmac_run }
  return s
end
function dmac.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x00 then
    for c = 1, self.n do
      local f = self.ch[c].flags
      if f ~= 0 then f = f | 1 end
      v = v | (f << (4 * (c - 1)))
    end
  elseif w == 0xa8 and self.csel then v = self.cselr
  elseif w >= 0x08 and w < 0x08 + 20 * self.n then
    local t, r = self.ch[(w - 0x08) // 20 + 1], (w - 0x08) % 20
    if r == 0 then v = t.ccr elseif r == 4 then v = t.cndtr elseif r == 8 then v = t.cpar elseif r == 12 then v = t.cmar end
  end
  return extract(v, offset, size)
end
function dmac.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x04 then
    local v = merge(0, offset, size, value)
    for c = 1, self.n do
      local b = (v >> (4 * (c - 1))) & 0xf
      if (b & 1) ~= 0 then b = 0xf end
      self.ch[c].flags = self.ch[c].flags & ~b
    end
    -- Clearing flags moves no data (as the stream DMA's LIFCR/HIFCR).
    dmac_irq(self, dev)
    return
  elseif w == 0xa8 and self.csel then
    self.cselr = merge(self.cselr, offset, size, value)
  elseif w >= 0x08 and w < 0x08 + 20 * self.n then
    local t, r = self.ch[(w - 0x08) // 20 + 1], (w - 0x08) % 20
    if r == 0 then
      local was = (t.ccr & 1) ~= 0
      t.ccr = merge(t.ccr, offset, size, value) & 0x7fff
      if (t.ccr & 1) ~= 0 and not was then t.n0, t.pa, t.ma = t.cndtr, t.cpar, t.cmar end
    elseif r == 4 then t.cndtr = merge(t.cndtr, offset, size, value) & 0xffff
    elseif r == 8 then t.cpar = merge(t.cpar, offset, size, value)
    elseif r == 12 then t.cmar = merge(t.cmar, offset, size, value) end
  end
  dmac_run(self, dev)
end

-- ---------------- exti ----------------
-- The F0/L0/F1/F4 EXTI (RM0091 11.3, RM0377 13.5): IMR 0x00 (reset
-- args.imr: the parts' internal lines unmasked), EMR 0x04, RTSR 0x08, FTSR
-- 0x0c as storage; SWIER 0x10: a bit written 1 sets PR's when the line is
-- unmasked; PR 0x14 write 1 to clear (and the SWIER bit). Interrupt line k
-- is pending-and-unmasked over the line range args.lines[k+1] = {first,
-- last} (the F0/L0's EXTI0_1, EXTI2_3, EXTI4_15). No GPIO edges: the GPIO
-- model's inputs do not change.
local exti = {}
function exti.create(dev, args)
  local s = { imr_reset = num(args.imr) or 0, groups = {} }
  for i, g in ipairs(args.lines or { { 0, 31 } }) do s.groups[i] = { num(g[1]), num(g[2]) } end
  exti.reset(s, dev)
  return s
end
function exti.reset(self, dev, kind)
  self.r = { [0] = self.imr_reset }
  self.pr = 0
end
local function exti_irq(self, dev)
  local p = self.pr & (self.r[0] or 0)
  for i, g in ipairs(self.groups) do
    local mask = ((1 << (g[2] - g[1] + 1)) - 1) << g[1]
    dev:irq(i - 1, (p & mask) ~= 0)
  end
end
function exti.read(self, dev, offset, size)
  local w = offset & ~3
  if w == 0x14 then return extract(self.pr, offset, size) end
  return extract(self.r[w] or 0, offset, size)
end
function exti.write(self, dev, offset, size, value)
  local w = offset & ~3
  local v = merge(0, offset, size, value)
  if w == 0x10 then
    local old = self.r[0x10] or 0
    self.r[0x10] = old | v
    self.pr = self.pr | (v & ~old & (self.r[0] or 0))
  elseif w == 0x14 then
    self.pr = self.pr & ~v
    self.r[0x10] = (self.r[0x10] or 0) & ~v
  else
    self.r[w] = merge(self.r[w] or 0, offset, size, value)
  end
  exti_irq(self, dev)
end

-- ---------------- can (bxCAN) ----------------
-- The F1/F2/F4's bxCAN (RM0090 32, RM0008 24): MCR/MSR's sleep,
-- initialisation and normal modes (SLAK and INAK follow SLEEP and INRQ at
-- once; normal when both are clear), three TX
-- mailboxes (TIxR, TDTxR, TDLxR, TDHxR; TXRQ offers the frame to the
-- peripheral's CAN port, "can": {} -- src/emu/io/candev.zig -- and the
-- port's confirmation completes it: TSR's RQCP, TXOK, ALST, TERR, TME,
-- CODE, LOW), two three-deep RX FIFOs (RFxR's FMP, FULL, FOVR, RFOM; RFLM
-- locks a full one), the filter banks (FMR.FINIT, FM1R, FS1R, FFA1R, FA1R
-- and FiR1/FiR2: 32- and 16-bit, mask and list, the FMI numbering and
-- match priority of RM0090 32.7.4), IER's four interrupt lines (TX, RX0,
-- RX1, SCE), NART (one-shot frames). Frames arrive on a poll every
-- args.poll instructions (default 1000) and when a status register is
-- read. args.banks: filter banks (28 on the F2/F4, 14 on the F1); CAN1's
-- are those below FMR.CAN2SB. Only normal mode, not silent, transmits
-- (RM0090 32.5: initialisation and sleep do not, silent mode cannot start
-- a transmission): a frame offered to the port and not yet on the bus is
-- taken back when the controller leaves normal mode (the port's mode
-- changes; the link confirms it withdrawn, and the mailbox, still
-- requested, is offered again in normal mode), when ABRQ aborts it (the
-- port is asked, dev:can_abort; withdrawn, the mailbox completes with
-- RQCP alone; already on the bus, with TXOK) and on MCR.RESET (dropped:
-- a mailbox's frames carry a generation in their tag beside its number,
-- so a late confirmation of a dropped frame is not taken for the next).
-- A frame carries only its DLC's data bytes (a remote frame none). Not
-- modelled: time-triggered mode and its time stamps, TXFP (the bus takes
-- a node's frames by identifier), loopback on the bus (LBKM loops a frame
-- back inside the model, at its next poll, the bus seeing nothing), error
-- frames, TEC/REC and bus-off (ESR is storage), wake-up on bus activity,
-- CAN2.
local can = {}
local K_CANPOLL = 0
local function can_regs_reset(s)
  -- Each mailbox's generation outlives a reset: one whose frame is still
  -- with the bus starts a new one.
  s.gen = s.gen or { [0] = 0, [1] = 0, [2] = 0 }
  if s.mb then
    for i = 0, 2 do if s.mb[i].offered then s.gen[i] = (s.gen[i] + 1) % 64 end end
  end
  s.mcr, s.ier, s.esr, s.btr = 0x00010002, 0, 0, 0x01230000
  s.msr_w1c = 0            -- ERRI, WKUI, SLAKI
  s.tsr = 0                -- RQCPx, TXOKx, ALSTx, TERRx
  s.mb = {}
  for i = 0, 2 do
    s.mb[i] = { tir = 0, tdtr = 0, tdlr = 0, tdhr = 0, pending = false, offered = false, aborting = false }
  end
  s.fifo = { [0] = {}, [1] = {} }
  s.fovr = { [0] = false, [1] = false }
  s.full = { [0] = false, [1] = false }   -- FULLx: latched, rc_w1
  s.lb = {}                -- frames looped back, for the next poll
  s.fmr, s.fm1r, s.fs1r, s.ffa1r, s.fa1r = 0x2A1C0E01, 0, 0, 0, 0
  s.fr = {}
  s.bus = 0                -- the port's mode: 0 off, 1 on, 2 listening
  s.polling = false        -- the poll's timer is set
end
function can.create(dev, args)
  local s = { poll = math.tointeger(args.poll) or 1000, banks = math.tointeger(args.banks) or 28 }
  if s.poll < 1 then s.poll = 1 end
  can_regs_reset(s)
  dev:host_poll(K_CANPOLL)
  return s
end
local function can_mode(s)
  if s.mcr & 2 ~= 0 then return "sleep" elseif s.mcr & 1 ~= 0 then return "init" end
  return "normal"
end
local function can_loopback(s) return s.btr & (1 << 30) ~= 0 end
local function can_irq(self, dev)
  local ier, t = self.ier, self.tsr
  dev:irq(0, ier & 1 ~= 0 and t & 0x10101 ~= 0)
  for f = 0, 1 do
    local n, sh = #self.fifo[f], 1 + 3 * f
    dev:irq(1 + f, (ier >> sh & 1 ~= 0 and n > 0) or (ier >> (sh + 1) & 1 ~= 0 and self.full[f])
                   or (ier >> (sh + 2) & 1 ~= 0 and self.fovr[f]))
  end
  local m = self.msr_w1c
  dev:irq(3, (ier & (1 << 15) ~= 0 and m & 4 ~= 0) or (ier & (1 << 16) ~= 0 and m & 8 ~= 0)
             or (ier & (1 << 17) ~= 0 and m & 16 ~= 0))
end
local function can_silent(s) return s.btr & (1 << 31) ~= 0 end
-- Mailbox i's tag: its number and its generation.
local function mb_tag(self, i) return i | (self.gen[i] << 2) end
-- The frame a mailbox holds, as candev.zig's 16 bytes: only the data
-- bytes its DLC gives (none for a remote frame), the rest 0.
local function mb_frame(self, i)
  local m = self.mb[i]
  local ext, rtr = m.tir & 4 ~= 0, m.tir & 2 ~= 0
  local id = ext and (m.tir >> 3 & 0x1fffffff) or (m.tir >> 21 & 0x7ff)
  local w = id | (ext and 0x80000000 or 0) | (rtr and 0x40000000 or 0)
  local dlc = m.tdtr & 0xf
  if dlc > 8 then dlc = 8 end
  local n = rtr and 0 or dlc
  local lo, hi = m.tdlr & 0xffffffff, m.tdhr & 0xffffffff
  if n < 4 then lo, hi = lo & ((1 << (8 * n)) - 1), 0
  elseif n < 8 then hi = hi & ((1 << (8 * (n - 4))) - 1) end
  local flags = (self.mcr & 0x10 ~= 0) and 1 or 0
  return string.pack("<I4BBBBI4I4", w, dlc, flags, mb_tag(self, i), 0, lo, hi)
end
-- Offer the mailboxes waiting for normal mode (or loop them back). Silent
-- mode cannot start a transmission on the bus (RM0090 32.5.1); with LBKM
-- too, it loops back.
local function can_offer(self, dev)
  if can_mode(self) ~= "normal" then return end
  if can_silent(self) and not can_loopback(self) then return end
  for i = 0, 2 do
    local m = self.mb[i]
    if m.pending and not m.offered then
      m.offered = true
      if can_loopback(self) then self.lb[#self.lb + 1] = mb_frame(self, i)
      else dev:can_send(mb_frame(self, i)) end
    end
  end
end
-- The port's mode follows the controller's.
local function can_bus(self, dev)
  local b = 0
  if can_mode(self) == "normal" and not can_loopback(self) then
    b = (self.btr & (1 << 31) ~= 0) and 2 or 1
  end
  if b ~= self.bus then self.bus = b; dev:can_online(b) end
  if can_mode(self) == "normal" and not self.polling then
    self.polling = true
    dev:schedule(K_CANPOLL, dev:icount() + self.poll)
  end
end
-- The filter bank `b`'s registers.
local function fr(self, b, k) return self.fr[2 * b + k] or 0 end
-- Which filter of which FIFO takes a frame whose RIxR word is `w` (bits
-- 31-1: STID, EXID, IDE, RTR): RM0090 32.7.4 -- a 32-bit filter before a
-- 16-bit one, a list before a mask, then the lower filter number; the
-- numbers run per FIFO over every bank assigned to it, active or not.
local function can_filter(self, w)
  local can1 = self.banks
  local sb = self.fmr >> 8 & 0x3f
  if self.banks > 14 and sb < can1 then can1 = sb end
  local w16 = ((w >> 21 & 0x7ff) << 5) | ((w >> 1 & 1) << 4) | ((w >> 2 & 1) << 3) | (w >> 18 & 7)
  local num = { [0] = 0, [1] = 0 }
  local best
  for b = 0, can1 - 1 do
    local f = self.ffa1r >> b & 1
    local s32, list = self.fs1r >> b & 1 == 1, self.fm1r >> b & 1 == 1
    local n = s32 and (list and 2 or 1) or (list and 4 or 2)
    if self.fa1r >> b & 1 == 1 then
      local r1, r2 = fr(self, b, 0), fr(self, b, 1)
      local hit
      if s32 then
        if list then
          if (w ~ r1) & 0xfffffffe == 0 then hit = 0 elseif (w ~ r2) & 0xfffffffe == 0 then hit = 1 end
        elseif (w ~ r1) & r2 & 0xfffffffe == 0 then hit = 0 end
      else
        local h = { r1 & 0xffff, r1 >> 16, r2 & 0xffff, r2 >> 16 }
        if list then
          for k = 1, 4 do if hit == nil and h[k] == w16 then hit = k - 1 end end
        else
          if (w16 ~ h[1]) & h[2] == 0 then hit = 0 elseif (w16 ~ h[3]) & h[4] == 0 then hit = 1 end
        end
      end
      if hit then
        local rank = (s32 and 0 or 2) + (list and 0 or 1)
        local fmi = num[f] + hit
        if best == nil or rank < best.rank or (rank == best.rank and fmi < best.fmi) then
          best = { rank = rank, fifo = f, fmi = fmi }
        end
      end
    end
    num[f] = num[f] + n
  end
  return best
end
local function can_take(self, dev, frame)
  local w, dlc, flags, tag, _, lo, hi = string.unpack("<I4BBBBI4I4", frame)
  if flags & 0x80 ~= 0 then
    -- The confirmation of a mailbox's frame (of this generation's: one
    -- dropped by a reset is no longer the mailbox's).
    local i = tag & 3
    local m = self.mb[i]
    if m == nil or not m.offered or tag >> 2 ~= self.gen[i] then return end
    m.offered = false
    -- Withdrawn as the controller left the bus: still requested, offered
    -- again in normal mode.
    if flags & 0x08 ~= 0 and not m.aborting then return end
    m.pending, m.aborting = false, false
    m.tir = m.tir & ~1
    local sh = 8 * i
    local ok = flags & 0x0e == 0
    self.tsr = self.tsr | (1 << sh) | (ok and (2 << sh) or 0) | ((flags & 4 ~= 0) and (4 << sh) or 0)
                        | ((flags & 2 ~= 0) and (8 << sh) or 0)
    return
  end
  if self.fmr & 1 ~= 0 then return end        -- filters being set up: no reception
  local ext, rtr = w & 0x80000000 ~= 0, w & 0x40000000 ~= 0
  local rir = ext and (((w & 0x1fffffff) << 3) | 4) or ((w & 0x7ff) << 21)
  if rtr then rir = rir | 2 end
  local hit = can_filter(self, rir)
  if hit == nil then return end
  local q = self.fifo[hit.fifo]
  local e = { rir = rir, rdtr = (dlc & 0xf) | (hit.fmi << 8), rdlr = lo, rdhr = hi }
  if #q == 3 then
    self.fovr[hit.fifo] = true
    if self.mcr & 8 == 0 then q[3] = e end    -- RFLM clear: the last one overwritten
  else q[#q + 1] = e end
  if #q == 3 then self.full[hit.fifo] = true end
end
local function can_poll(self, dev)
  if #self.lb > 0 then
    local lb = self.lb
    self.lb = {}
    for _, f in ipairs(lb) do
      local w, dlc, flags, tag = string.unpack("<I4BBB", f)
      can_take(self, dev, f)                                  -- received (loopback)
      can_take(self, dev, string.pack("<I4BBB", w, dlc, 0x80, tag) .. f:sub(8))  -- and sent
    end
  end
  while dev:can_pending() do can_take(self, dev, dev:can_recv()) end
  can_offer(self, dev)                    -- a withdrawn frame, offered again
  can_irq(self, dev)
end
function can.reset(self, dev, kind)
  can_regs_reset(self)
  dev:can_online(0)
  can_irq(self, dev)
end
function can.tick(self, dev, key, now)
  if key ~= K_CANPOLL then return end
  self.polling = false
  can_poll(self, dev)
  if can_mode(self) == "normal" then
    self.polling = true
    dev:schedule(K_CANPOLL, now + self.poll)
  end
end
local function can_tsr(self)
  local v = self.tsr
  local free, low, npend = nil, nil, 0
  -- A mailbox's priority (TXFP clear): its arbitration field, the least
  -- first -- the base identifier, RTR or SRR, IDE, the extension, RTR --
  -- and of equal ones the lower mailbox number.
  local key = function(t)
    local k = (t >> 21 & 0x7ff) << 21
    if t & 4 ~= 0 then return k | (3 << 19) | ((t >> 3 & 0x3ffff) << 1) | (t >> 1 & 1) end
    return k | ((t >> 1 & 1) << 20)
  end
  for i = 0, 2 do
    local m = self.mb[i]
    if not m.pending then
      v = v | (1 << (26 + i))
      if free == nil then free = i end
    else
      npend = npend + 1
      if low == nil or key(m.tir) >= key(self.mb[low].tir) then low = i end
    end
    if m.aborting then v = v | (1 << (8 * i + 7)) end   -- ABRQx until it empties
  end
  -- LOWx: more than one pending, x the lowest priority of them. CODE: the
  -- next free mailbox, or with none free the lowest priority one (RM0090
  -- 32.9.2).
  if npend > 1 then v = v | (1 << (29 + low)) end
  v = v | ((free or low) << 24)
  return v
end
function can.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x004 or w == 0x008 or w == 0x00c or w == 0x010 then can_poll(self, dev) end
  if w == 0x000 then v = self.mcr
  elseif w == 0x004 then
    -- INAK and SLAK follow INRQ and SLEEP at once (both set: initialisation
    -- requested from sleep, as HAL_CAN_Init does it).
    v = (self.mcr & 3) | self.msr_w1c | 0xC00
  elseif w == 0x008 then v = can_tsr(self)
  elseif w == 0x00c or w == 0x010 then
    local f = (w - 0x00c) >> 2
    v = #self.fifo[f] | (self.full[f] and 8 or 0) | (self.fovr[f] and 16 or 0)
  elseif w == 0x014 then v = self.ier
  elseif w == 0x018 then v = self.esr
  elseif w == 0x01c then v = self.btr
  elseif w >= 0x180 and w < 0x1b0 then
    local m = self.mb[(w - 0x180) >> 4]
    local r = w & 0xc
    v = (r == 0 and m.tir) or (r == 4 and m.tdtr) or (r == 8 and m.tdlr) or m.tdhr
  elseif w >= 0x1b0 and w < 0x1d0 then
    local e = self.fifo[(w - 0x1b0) >> 4][1]
    if e then
      local r = w & 0xc
      v = (r == 0 and e.rir) or (r == 4 and e.rdtr) or (r == 8 and e.rdlr) or e.rdhr
    end
  elseif w == 0x200 then v = self.fmr
  elseif w == 0x204 then v = self.fm1r
  elseif w == 0x20c then v = self.fs1r
  elseif w == 0x214 then v = self.ffa1r
  elseif w == 0x21c then v = self.fa1r
  elseif w >= 0x240 and w < 0x240 + 8 * self.banks then v = self.fr[(w - 0x240) >> 2] or 0 end
  return extract(v, offset, size)
end
function can.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x000 then
    local v = merge(self.mcr, offset, size, value)
    if v & (1 << 15) ~= 0 then
      can_regs_reset(self)                -- RESET: the master reset, to sleep
      self.bus = -1
    else
      local was = can_mode(self)
      self.mcr = v & 0x100ff
      if can_mode(self) == "sleep" and was ~= "sleep" then self.msr_w1c = self.msr_w1c | 16 end
    end
  elseif w == 0x004 then
    self.msr_w1c = self.msr_w1c & ~(merge(0, offset, size, value) & 0x1c)
  elseif w == 0x008 then
    local v = merge(0, offset, size, value)
    for i = 0, 2 do
      local sh = 8 * i
      -- RQCP, TXOK, ALST and TERR are each rc_w1; clearing RQCP clears
      -- the other three (RM0090 32.9.2).
      local c = v >> sh & 0xf
      if c & 1 ~= 0 then c = 0xf end
      self.tsr = self.tsr & ~(c << sh)
      local m = self.mb[i]
      -- ABRQ (no effect on a mailbox not pending): a frame not yet offered
      -- is taken back at once; one offered, by the port -- its
      -- confirmation completes the abort (withdrawn) or the transmission
      -- (on the bus already). No link: at once.
      if v >> (sh + 7) & 1 ~= 0 and m.pending and not m.aborting then
        local now = not m.offered
        if m.offered then
          m.aborting = true
          if not dev:can_abort(mb_tag(self, i)) then
            now = true
            m.offered, m.aborting = false, false
            self.gen[i] = (self.gen[i] + 1) % 64
          end
        end
        if now then
          m.pending = false
          m.tir = m.tir & ~1
          self.tsr = (self.tsr & ~(0xf << sh)) | (1 << sh)
        end
      end
    end
  elseif w == 0x00c or w == 0x010 then
    local f = (w - 0x00c) >> 2
    local v = merge(0, offset, size, value)
    if v & 8 ~= 0 then self.full[f] = false end
    if v & 16 ~= 0 then self.fovr[f] = false end
    if v & 32 ~= 0 and #self.fifo[f] > 0 then table.remove(self.fifo[f], 1) end
  elseif w == 0x014 then self.ier = merge(self.ier, offset, size, value) & 0x38f7f
  elseif w == 0x018 then self.esr = (self.esr & ~0x70) | (merge(self.esr, offset, size, value) & 0x70)
  elseif w == 0x01c then
    if self.mcr & 1 ~= 0 then self.btr = merge(self.btr, offset, size, value) & 0xc37f03ff end
  elseif w >= 0x180 and w < 0x1b0 then
    local i = (w - 0x180) >> 4
    local m = self.mb[i]
    local r = w & 0xc
    if not m.pending then
      if r == 0 then
        m.tir = merge(m.tir, offset, size, value)
        if m.tir & 1 ~= 0 then
          -- TXRQ clears the mailbox's RQCP and with it TXOK, ALST, TERR.
          m.pending, m.offered = true, false
          self.tsr = self.tsr & ~(0xf << (8 * i))
        end
      elseif r == 4 then m.tdtr = merge(m.tdtr, offset, size, value) & 0xffff810f
      elseif r == 8 then m.tdlr = merge(m.tdlr, offset, size, value)
      else m.tdhr = merge(m.tdhr, offset, size, value) end
    end
  elseif w == 0x200 then self.fmr = merge(self.fmr, offset, size, value) & 0x3f01 | 0x2A1C0000
  elseif w == 0x204 then self.fm1r = merge(self.fm1r, offset, size, value) & 0x0fffffff
  elseif w == 0x20c then self.fs1r = merge(self.fs1r, offset, size, value) & 0x0fffffff
  elseif w == 0x214 then self.ffa1r = merge(self.ffa1r, offset, size, value) & 0x0fffffff
  elseif w == 0x21c then self.fa1r = merge(self.fa1r, offset, size, value) & 0x0fffffff
  elseif w >= 0x240 and w < 0x240 + 8 * self.banks then
    local k = (w - 0x240) >> 2
    self.fr[k] = merge(self.fr[k] or 0, offset, size, value)
  end
  can_bus(self, dev)
  can_offer(self, dev)
  can_irq(self, dev)
end

-- ---------------- adc ----------------
-- The 12-bit ADC of the F1 (RM0008 ch. 11; the GD32F10x's has the same
-- registers and bits, gd32f10x_adc.h) and of the F2/F4 (RM0090 ch. 13).
-- args.layout f1: one ADC a page. f4: ADC1-3 at 0x000, 0x100 and 0x200 of
-- one page on one interrupt, the common CSR (0x300, read-only) and CCR
-- (0x304).
--   SR 0x00 (rc_w0): EOC 1, JEOC 2, JSTRT 3, STRT 4; CR1 0x04: EOCIE 5,
--   JEOCIE 7, SCAN 8, the F4's RES 24-25; CR2 0x08: ADON 0, CONT 1, ALIGN 11
--   and, F1: CAL 2 and RSTCAL 3 (commands, done at once: they read 0),
--   JEXTSEL 12-14, JEXTTRIG 15, EXTSEL 17-19, EXTTRIG 20, JSWSTART 21,
--   SWSTART 22, TSVREFE 23; F4: JSWSTART 22, SWSTART 30 (TSVREFE 23 and
--   VBATE 22 in CCR); SMPRx, JOFRx 0x14-0x20, HTR, LTR, SQR1-3 0x2c-0x34,
--   JSQR 0x38, JDR1-4 0x3c-0x48, DR 0x4c.
-- A regular conversion starts on SWSTART with ADON set -- on the F1 only
-- if EXTTRIG is set and EXTSEL is 7 (SWSTART), and also when 1 is written
-- to an ADON that is 1 with nothing else in CR2 changed -- and is done at
-- once: SQ1 alone, or with SCAN the L+1 channels of SQR1-3, DR keeping the
-- last; EOC and STRT set, EOC cleared by reading DR. With CONT the next is
-- done args.period instructions (default 1000) later, and so on.
-- The F4's EOCS (CR2 10): EOC after each channel of a scan, not after the
-- sequence -- the first at once, each next args.period instructions after
-- the one before -- and overrun detection: a conversion done while EOC is
-- still set sets OVR (SR 5; OVRIE CR1 26) instead of replacing DR, and the
-- conversions stop; SWSTART is ignored until OVR is cleared (RM0090
-- 13.8).
-- DMA (CR2 8): each conversion raises the request args.dma names, and a
-- channel DMA wired to it (the F1's DMA1 channel 1) reads DR at once, a
-- conversion of the scan at a time. On the F4, whose stream DMA has no
-- request from the ADC here, the second conversion finds the first
-- unread and sets OVR, as an unserved request does on the part. An
-- injected conversion (JSWSTART; F1: JEXTTRIG and JEXTSEL 7) fills JDR1..
-- with the JL+1 last channels of JSQR less their JOFRx, and sets JEOC and
-- JSTRT (the F1 EOC too: its EOC is for either group).
-- A channel reads args.channels["N"] (0-4095), or args.value (default
-- 2048); 16 and 17 (the temperature sensor and VREFINT; the F4's 18,
-- VBAT) read 0 unless TSVREFE (VBATE) is set, and default to the
-- datasheets' typical values at 3.3 V. The result is cut to RES bits and
-- left-aligned if ALIGN. The interrupt is EOC and EOCIE, JEOC and JEOCIE,
-- or the F4's OVR and OVRIE, of any of the page's ADCs.
-- args.source "fuzz": a sample is the next two bytes of the fuzz input
-- (little-endian, its low twelve bits) instead of args.channels' value --
-- the default stream, as the usart's rx "fuzz"; the run ends when the
-- input is used up. The internal channels while disabled still read 0
-- and take nothing.
local adc = {}
local ADC_LAY = {
  f1 = { units = 1, sw = 22, jsw = 21, internal = { [16] = 1775, [17] = 1489 } },
  f4 = { units = 3, sw = 30, jsw = 22, internal = { [16] = 943, [17] = 1502, [18] = 1024 } },
}
local function adc_irq(self, dev)
  local level = false
  for _, u in ipairs(self.u) do
    local cr1 = u.r[0x04] or 0
    if (u.sr & 0x2 ~= 0 and cr1 & 0x20 ~= 0) or (u.sr & 0x4 ~= 0 and cr1 & 0x80 ~= 0)
      or (u.sr & 0x20 ~= 0 and cr1 & 0x4000000 ~= 0) then level = true end
  end
  dev:irq(0, level)
end
local function adc_sample(self, dev, u, ch)
  local def = self.lay.internal[ch]
  if def then
    local on
    if self.f4 then on = (self.ccr >> (ch == 18 and 22 or 23)) & 1 else on = ((u.r[0x08] or 0) >> 23) & 1 end
    if on == 0 then return 0 end
  end
  local v = self.values[ch] or def or self.value
  if self.fuzz then
    local f = dev:fuzz_input(2)
    if f then v = f & 0xfff end
  end
  if self.f4 then v = v >> (2 * (((u.r[0x04] or 0) >> 24) & 3)) end
  return v
end
-- Conversion i of the regular sequence into DR; false on an overrun.
local function adc_one(self, dev, u, i, last)
  local cr1, cr2 = u.r[0x04] or 0, u.r[0x08] or 0
  if self.f4 and ((cr2 & 0x400 ~= 0 and u.sr & 0x2 ~= 0) or (cr2 & 0x100 ~= 0 and u.full)) then
    u.sr = u.sr | 0x20
    u.seq = nil
    return false
  end
  local reg = i <= 6 and 0x34 or (i <= 12 and 0x30 or 0x2c)
  local v = adc_sample(self, dev, u, ((u.r[reg] or 0) >> (5 * ((i - 1) % 6))) & 0x1f)
  if cr2 & 0x800 ~= 0 then
    local res = self.f4 and ((cr1 >> 24) & 3) or 0
    v = v << (res == 3 and 2 or 4 + 2 * res)
  end
  u.dr, u.full = v & 0xffff, true
  if last or (self.f4 and cr2 & 0x400 ~= 0) then u.sr = u.sr | 0x2 end
  if cr2 & 0x100 ~= 0 and self.dma then dma_kick() end
  return true
end
local function adc_regular(self, dev, u, idx)
  if u.sr & 0x20 ~= 0 then return end
  local cr2 = u.r[0x08] or 0
  local n = 1
  if (u.r[0x04] or 0) & 0x100 ~= 0 then n = (((u.r[0x2c] or 0) >> 20) & 0xf) + 1 end
  u.sr = u.sr | 0x10
  u.seq = nil
  if self.f4 and cr2 & 0x400 ~= 0 and cr2 & 0x100 == 0 and n > 1 then
    -- EOCS: a channel now, the rest one by one on the timer.
    if adc_one(self, dev, u, 1, false) then
      u.seq, u.n = 2, n
      dev:schedule(idx - 1, dev:icount() + self.period)
    end
    return
  end
  for i = 1, n do
    if not adc_one(self, dev, u, i, i == n) then return end
  end
  if cr2 & 0x2 ~= 0 then dev:schedule(idx - 1, dev:icount() + self.period) end
end
local function adc_injected(self, dev, u)
  local jsqr = u.r[0x38] or 0
  local n = ((jsqr >> 20) & 3) + 1
  for i = 1, n do
    local v = adc_sample(self, dev, u, (jsqr >> (5 * (4 - n + i - 1))) & 0x1f)
    u.jdr[i] = (v - ((u.r[0x10 + 4 * i] or 0) & 0xfff)) & 0xffff
  end
  u.sr = u.sr | 0xc | (self.f4 and 0 or 0x2)
end
function adc.create(dev, args)
  local lay = ADC_LAY[args.layout or "f1"]
  if not lay then dev:log("adc: args.layout must be f1 or f4, not " .. tostring(args.layout)); return nil end
  local self = { lay = lay, f4 = lay.units == 3, values = {}, value = (num(args.value) or 2048) & 0xfff,
                 period = num(args.period) or 1000, fuzz = args.source == "fuzz", dma = args.dma }
  if args.source ~= nil and args.source ~= "fuzz" and args.source ~= "args" then
    dev:log("adc: args.source must be \"args\" or \"fuzz\", not " .. tostring(args.source)); return nil
  end
  if self.period < 1 then self.period = 1 end
  for k, v in pairs(args.channels or {}) do
    local ch = num(k)
    if not ch or ch < 0 or ch > 18 or not num(v) then dev:log("adc: args.channels: \"" .. tostring(k) .. "\" must be a channel 0-18 and a value"); return nil end
    self.values[ch] = num(v) & 0xfff
  end
  adc.reset(self, dev)
  if self.dma then
    -- A DMA peer: the first ADC's request, active while a conversion is
    -- unread and CR2's DMA is set.
    bus_add(dev, adc, self)
    REQ[self.dma] = function()
      local u = self.u[1]
      return u.full and (u.r[0x08] or 0) & 0x100 ~= 0
    end
  end
  return self
end
function adc.reset(self, dev, kind)
  self.u, self.ccr = {}, 0
  for i = 1, self.lay.units do
    self.u[i] = { r = { [0x24] = 0xfff }, sr = 0, dr = 0, jdr = { 0, 0, 0, 0 }, full = false }
    dev:cancel(i - 1)
  end
end
function adc.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if self.f4 and w >= 0x300 then
    if w == 0x300 then for i, u in ipairs(self.u) do v = v | ((u.sr & 0x3f) << (8 * (i - 1))) end
    elseif w == 0x304 then v = self.ccr end
    return extract(v, offset, size)
  end
  local u = self.u[(w >> 8) + 1]
  if not u then return 0 end
  local r = w & 0xff
  if r == 0x00 then v = u.sr
  elseif r == 0x4c then
    v = u.dr
    u.full = false
    if u.sr & 0x2 ~= 0 then u.sr = u.sr & ~0x2; adc_irq(self, dev) end
  elseif r >= 0x3c and r <= 0x48 then v = u.jdr[(r - 0x3c) // 4 + 1]
  elseif r <= 0x38 then v = u.r[r] or 0 end
  return extract(v, offset, size)
end
function adc.write(self, dev, offset, size, value)
  local w = offset & ~3
  if self.f4 and w >= 0x300 then
    if w == 0x304 then self.ccr = merge(self.ccr, offset, size, value) & 0x00c3ef1f end
    return
  end
  local idx = (w >> 8) + 1
  local u = self.u[idx]
  if not u then return end
  local r = w & 0xff
  if r == 0x00 then
    u.sr = u.sr & merge(0xffffffff, offset, size, value)
  elseif r == 0x08 then
    local lay = self.lay
    local old = u.r[0x08] or 0
    local nv = merge(old, offset, size, value)
    local cmd = (1 << lay.sw) | (1 << lay.jsw) | (self.f4 and 0 or 0xc)
    local kept = nv & ~cmd
    local on = old & 1 ~= 0
    local reg = nv & (1 << lay.sw) ~= 0
    local inj = nv & (1 << lay.jsw) ~= 0
    if not self.f4 then
      reg = reg and nv & 0x100000 ~= 0 and (nv >> 17) & 7 == 7
      inj = inj and nv & 0x8000 ~= 0 and (nv >> 12) & 7 == 7
      -- 1 written to an ADON that is 1, nothing else changed: a conversion.
      if on and kept == old and merge(0, offset, size, value) & 1 ~= 0 and offset & 3 == 0 and nv & cmd == 0 then reg = true end
    end
    u.r[0x08] = kept
    if on and kept & 1 ~= 0 then
      if reg then adc_regular(self, dev, u, idx) end
      if inj then adc_injected(self, dev, u) end
    end
    -- ADON off stops everything; CONT off the repeats, not a scan under way.
    if kept & 0x1 == 0 then u.seq = nil; dev:cancel(idx - 1)
    elseif kept & 0x2 == 0 and not u.seq then dev:cancel(idx - 1) end
  elseif r >= 0x3c then
    return
  else
    u.r[r] = merge(u.r[r] or 0, offset, size, value)
  end
  adc_irq(self, dev)
end
function adc.tick(self, dev, key, now)
  local u = self.u[key + 1]
  local cr2 = u and u.r[0x08] or 0
  if cr2 & 0x1 == 0 then return end
  if u.seq then
    local i = u.seq
    if adc_one(self, dev, u, i, i == u.n) then
      if i < u.n then
        u.seq = i + 1
        dev:schedule(key, now + self.period)
      else
        u.seq = nil
        if cr2 & 0x2 ~= 0 then dev:schedule(key, now + self.period) end
      end
    end
  elseif cr2 & 0x2 ~= 0 then
    adc_regular(self, dev, u, key + 1)
  end
  adc_irq(self, dev)
end

-- ---------------- icache ----------------
-- The instruction cache's registers (U5/H5/L5; RM0456 ch. 8): CR 0x00 (EN 0
-- and WAYSEL 2 as written, the monitors' bits 16-19; CACHEINV 1 is a
-- command and reads 0), SR 0x04 read-only (BUSYF 0 never set; BSYENDF 1 set
-- by the reset's invalidation and by each CACHEINV, done at once; ERRF 2
-- never), IER 0x08, FCR 0x0c (CBSYENDF 1 and CERRF 2 clear SR's flags;
-- reads 0), the monitors 0x10/0x14 reading 0, the remap regions CRR0-3
-- 0x20-0x2c as written. Nothing is cached or remapped; no interrupt.
local icache = {}
function icache.create(dev, args) local s = {}; icache.reset(s, dev); return s end
function icache.reset(self, dev, kind)
  self.cr, self.sr, self.ier = 0x4, 0x2, 0
  self.regs = { [0x20] = 0x200, [0x24] = 0x200, [0x28] = 0x200, [0x2c] = 0x200 }
end
function icache.read(self, dev, offset, size)
  local w = offset & ~3
  local v = 0
  if w == 0x00 then v = self.cr elseif w == 0x04 then v = self.sr elseif w == 0x08 then v = self.ier
  elseif w >= 0x20 then v = self.regs[w] or 0 end
  return extract(v, offset, size)
end
function icache.write(self, dev, offset, size, value)
  local w = offset & ~3
  if w == 0x00 then
    local v = merge(self.cr, offset, size, value)
    if v & 0x2 ~= 0 then self.sr = self.sr | 0x2 end
    self.cr = v & 0x000f0005
  elseif w == 0x08 then self.ier = merge(self.ier, offset, size, value) & 0x6
  elseif w == 0x0c then self.sr = self.sr & ~(merge(0, offset, size, value) & 0x6)
  elseif w >= 0x20 then self.regs[w] = merge(self.regs[w] or 0, offset, size, value) end
end

-- ---------------- tim ----------------
-- CR1 0x00 (CEN 0), DIER 0x0c (UIE 0), SR 0x10 (UIF 0, rc_w0), EGR 0x14
-- (UG 0), CNT 0x24, PSC 0x28, ARR 0x2c; the rest storage.
local tim = {}
function tim.create(dev, args)
  local s = { ipt = num(args.insns_per_tick) or 1, regs = {}, base = 0, frozen = 0 }
  if s.ipt < 1 then s.ipt = 1 end
  tim.reset(s, dev)
  return s
end
function tim.reset(self, dev, kind)
  self.regs = { [0x2c] = num(self.arr_reset) or 0xffff }
  self.base, self.frozen = 0, 0
  dev:cancel(0)
end
local function tim_period(self) return ((self.regs[0x28] or 0) + 1) * self.ipt end
local function tim_running(self) return ((self.regs[0] or 0) & 1) ~= 0 end
local function tim_span(self) return (self.regs[0x2c] or 0xffff) + 1 end
local function tim_count(self, dev)
  if not tim_running(self) then return self.frozen end
  return ((dev:icount() - self.base) // tim_period(self)) % tim_span(self)
end
local function tim_irq(self, dev)
  dev:irq(0, ((self.regs[0x10] or 0) & (self.regs[0x0c] or 0) & 1) ~= 0)
end
local function tim_schedule(self, dev)
  if not tim_running(self) then dev:cancel(0) return end
  local per, span = tim_period(self), tim_span(self)
  local n = (dev:icount() - self.base) // (per * span)
  dev:schedule(0, self.base + (n + 1) * per * span)
end
local function tim_restart(self, dev, cnt)
  self.base = dev:icount() - cnt * tim_period(self)
end
function tim.tick(self, dev, key, now)
  self.regs[0x10] = (self.regs[0x10] or 0) | 1
  tim_irq(self, dev)
  tim_schedule(self, dev)
end
function tim.read(self, dev, offset, size)
  local w = offset & ~3
  if w == 0x24 then return extract(tim_count(self, dev), offset, size) end
  if w == 0x14 then return 0 end
  return extract(self.regs[w] or 0, offset, size)
end
function tim.write(self, dev, offset, size, value)
  local w = offset & ~3
  local cnt = tim_count(self, dev)
  if w == 0x10 then
    self.regs[0x10] = (self.regs[0x10] or 0) & merge(0xffffffff, offset, size, value) -- rc_w0
  elseif w == 0x14 then
    if (value & 1) ~= 0 then cnt = 0; tim_restart(self, dev, 0); self.frozen = 0 end
  elseif w == 0x24 then
    cnt = value & 0xffffffff; self.frozen = cnt; tim_restart(self, dev, cnt)
  else
    local was = tim_running(self)
    self.regs[w] = merge(self.regs[w] or 0, offset, size, value)
    if w == 0 then
      if tim_running(self) and not was then tim_restart(self, dev, self.frozen)
      elseif was and not tim_running(self) then self.frozen = cnt end
    elseif w == 0x28 or w == 0x2c then
      tim_restart(self, dev, cnt % tim_span(self))
    end
  end
  tim_irq(self, dev)
  tim_schedule(self, dev)
end

return { name = "lib-stm32", models = { rcc = rcc, pwr = pwr, flash = flash, gpio = gpio, usart = usart, tim = tim, regfile = regfile,
  i2c = i2c, spi = spi, dma = dma, dmamux = dmamux, dma_ch = dmac, exti = exti, can = can, icache = icache, adc = adc } }
