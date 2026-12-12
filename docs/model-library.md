# The peripheral model library

`plugins/lib/` holds ready-made models of the common peripheral blocks, and a
manifest saying which part each is for. `ladybug scaffold`'s first round
(a new machine) wires in every library model of the part's family, and
later rounds a library model for a device the report saw, instead of a
stub with a register table, whenever one matches:

```sh
ladybug scaffold fw.elf --out board/r1                       # the machine, the family's models
ladybug emu -M board/r1/machine.json --mmio-report board/r1/report.json fw.elf
ladybug scaffold fw.elf --machine board/r1/machine.json \
    --report board/r1/report.json --out board/r2 --json      # library models + stubs
```

With `--json`, each `plugins[]` entry with a `library` id is a library model
(`matched_by`, `covers`, `leaves_out`), the rest are stubs (docs/json.md).
`--no-library` gives stubs only (PLAN.md M27 AG-3's behaviour); `--family F`
names the part's family; `--library DIR` uses another library.

**The first round** (PLAN.md M32 RE-4). A part whose boot touches its
devices one stuck poll at a time took a round each (the RP2040: six,
RESETS, then XOSC, then each PLL, ...). So a new machine of a known family
gets every instance of every model of the family, at its base with the
manifest's interrupt and args (where two models claim an address, the
manifest's first), except a model with an `idle_cost` (below). `--triage` narrows that to the instances that `ladybug
triage`'s static device map (docs/static-analysis.md) says the code
touches; `--reached-only` wires none, as before RE-4. Each peripheral in
machine.json says how it got there -- `"wired": "family"`, `"triage"` or
`"reach"` (docs/machine-file.md) -- so a reader can delete what the
firmware never uses. A model nothing touches costs nothing at run time:
the run's instructions and trace are the same with or without it (PLAN.md
M32 RE-4 has the measurement). The RE-3 bench's two images reach their
consoles on scaffold's first round this way: the nRF52840's Zephyr and
the RP2040's FreeRTOS (with the boot ROM's file, as the family's note
says).

## What is in it

| Family | Models |
|---|---|
| STM32F1 | RCC, PWR, FLASH, GPIO (CRL/CRH), USART v1, TIM |
| STM32F2/F4/F7 | RCC, PWR (over-drive), FLASH, GPIO, USART v1 (F7: v2), TIM |
| STM32L4/G4 | RCC (L4 with MSI; G4), PWR, FLASH, GPIO, USART/LPUART v2, TIM |
| STM32H7 (M33 FT-7) | RCC (PLL1-3, CSI, HSI48; the clock tree as the HAL reads it back), PWR (the LDO supply, D3CR/CSR1 voltage-scaling ready), FLASH (two banks, ACR's mirror, OPTCR's key), GPIOA-K, USART/UART/LPUART v2, TIM2-7, I2C v2 (I2C1-4), the stream DMA (DMA1/DMA2: a USART's DMAT/DMAR requests through DMAMUX1, memory to memory) and DMAMUX1, EXTI/SYSCFG as storage, DBGMCU's IDCODE (an H743, revision V); the memory map (ITCM at 0, DTCM, AXI SRAM, SRAM1-4, backup SRAM, 2 MiB flash). machines/nucleo-h743zi.json is the family's first round. Not the H7's SPI: a block of its own (CFG1/CFG2, TXDR/RXDR), which spi_v2 is not |
| STM32F0 (M33 FT-7) | RCC (HSI/HSE/HSI14/HSI48, the PLL; the clock tree as the HAL reads it back), PWR and FLASH (the F1's: storage; the key sequence, ACR at RM0091's reset), GPIOA-F, USART1-4 (v2), TIM1/2/3/6/7/14-17, the channel DMA (`dma_ch`: seven channels, USART1/2's DMAT/DMAR requests on their fixed channels, memory to memory, the NVIC's three shared lines), EXTI (`exti`: SWIER/PR and the EXTI0_1/2_3/4_15 lines), SYSCFG as storage, I2C v2, SPI v2. machines/nucleo-f072rb.json is the family's first round; cmsis-svd-data's STM32F0 SVDs have no `<cpu>`, so scaffold takes the core from the device's name |
| STM32L0 (M33 FT-7) | RCC (MSI with its range, HSI16, HSE, the PLL, HSI48, LSI/LSE; the clock tree as the HAL reads it back), PWR (the voltage range: VOSF never busy), FLASH (ACR's latency, PECR's three key pairs, SR ready), GPIOA-E/H on the IOPORT bus, USART1/2/4/5 and LPUART1 (v2; cmsis-svd-data's `LPUSART1`), TIM2/3/6/7/21/22, the channel DMA with CSELR choosing each channel's request (USART1/2's and LPUART1's), EXTI, SYSCFG as storage, I2C v2, SPI v1. machines/nucleo-l073rz.json is the family's first round (its data EEPROM as RAM). cmsis-svd-data's STM32L0x3.svd has wrong interrupt numbers: the manifest's are used |
| STM32WB (M33 FT-7) | the WB55's application core: RCC (MSI/HSI16/HSE/HSI48, the PLL and PLLSAI1, LSI1/LSI2/LSE; the prescaler-applied flags of CFGR and EXTCFGR; the clock tree as the HAL reads it back), PWR (VOSF never busy, the SMPS ready), FLASH (the L4's layout at 0x58004000), GPIOA-E/H, USART1 and LPUART1 (v2), TIM1/2/16/17, the channel DMA (`dma_ch`: DMA1/DMA2, each channel's request chosen by DMAMUX1 -- the USARTs' DMAT/DMAR) and DMAMUX1, EXTI/SYSCFG as storage, I2C v2, SPI v2. machines/nucleo-wb55rg.json is the family's first round. The family is matched by `stm32wbxx`, `stm32wb5`/`3`/`1`, not by `stm32wb`: the STM32WB0x and STM32WBA are other parts. Not the radio's core (CPU2), IPCC or HSEM: a BLE or Thread application stops where it waits for CPU2. cmsis-svd-data has no WB SVD; ST's own names FLASH `Flash` and SYSCFG `SYSCFG_VREFBUF`, which the models' globs match |
| STM32U5 (M33 FT-7) | the U575/U585 without TrustZone, at the non-secure addresses: RCC (the U5's own layout: MSIS/MSIK with their ranges, HSI16, HSI48, SHSI, HSE, PLL1-3, LSE/LSI in BDCR; the clock tree as the HAL reads it back), PWR (VOSR's range ready and the booster, SVMSR's active range and regulator), FLASH (ACR's latency, NSCR's key, NSSR never busy), GPIOA-I at 0x42020000, USART1-3, UART4/5 and LPUART1 (v2), TIM1-8/15-17, ICACHE (enabled and disabled as the HAL asks; nothing is cached), EXTI/SYSCFG as storage, I2C v2; the memory map (2 MiB flash, SRAM1-3 as one region, SRAM4; no boot alias at 0). machines/nucleo-u575zi-q.json is the family's first round. With no SVD and no `--cpu` scaffold takes the Cortex-M33 from the family: the default M4 cannot map the U5's GPIO, which is inside an M4's bit-band alias. Not the secure aliases or GTZC, GPDMA/LPDMA, the U5's SPI (the H7's generation), its ADCs |
| Kinetis K64F (M33 FT-7) | MCG (S following the mode C1/C2/C5/C6 ask for at once: FEI to PEE and back), SIM (the clock gates and dividers as written), WDOG (the unlock and the disable stored; it never counts), OSC, SMC/RCM/PMC, PORTA-E (pin control as storage), GPIOA-E (PDOR with set/clear/toggle, PDIR, PDDR), UART0-5 (the K-series byte-register UART: D to the console, console input with RDRF and the RX_TX interrupt), the PIT (four channels, LDVAL latched at the enable and the reload, TIF, chaining, an interrupt each), the RTC and the DSPIs as registers only; the memory map (1 MiB flash at 0, SRAM either side of 0x20000000). machines/frdm-k64f.json is the family's first round. Not the LPTMR, FTM, ADC, I2C, SPI transfers, the flash controller, pin interrupts, USB, Ethernet |
| SAM3X (M33 FT-7) | the Arduino Due's SAM3X8E: PMC (SR following MOR, PLLAR, UCKR and the clock enables at once; MOR behind its key), the UART and USART0-3 in asynchronous mode (THR to the console while the transmitter is on, console input with RXRDY, SR & IMR), PIOA-D (the set/clear/status registers, PDSR, ODSR under OWSR), TC0-2 (nine channels on the divided master clock, the RA/RB/RC compare flags and interrupts, a channel counting another's TIOA through BMR -- RIOT's prescaler), and the system controller (WDT's disable), EFC0/1, CHIPID, the bus matrix and the ADC as registers only; the memory map (512 KiB flash at 0x00080000, 96 KiB SRAM at 0x20070000). machines/arduino-due.json is the family's first round. An Arduino-core image names no family: `--svd` or `--family sam3x`. Not SPI, TWI, PWM, the conversions, the PDC, pin interrupts, USB, Ethernet, CAN |
| GD32F10x (M33 FT-7) | GigaDevice's GD32F101/103/105/107 on the STM32F1's models under GigaDevice's names: RCU, PMU, FMC, GPIOA-E, USART0-2 and UART3-4, TIMER1-6 (TIMER4 at 0x40000c00 on the high-density parts), DMA0 (ADC0's request only), I2C0-1, SPI0-2, CAN0, ADC0 and ADC2 (instances numbered from 0, at the STM32F1's bases and interrupts). The registers and bits the models implement are the STM32F1's, place for place; what the GD32 has more is storage: RCU_CFG0's PLLMF[4] (bit 27, or 29 on a connectivity part: PLL x17-x32, the 108 MHz of its SystemInit), ADCPSC[2] and the two-bit USBD prescaler, RCU_DSV. Not there: FMC's WSEN and PID (read 0), the second flash bank's registers, ADC oversampling, and anything of the GD32's timing (its flash needs no wait states; nothing depends on it). How far each was compared with ST's header -- the register map only, or the bits too, or the firmware library running on it -- is in each `gd32f1.*` entry's `covers` |
| nRF51/nRF52 | CLOCK/POWER, UART/UARTE, RTC, TIMER, RNG, TWI, GPIOTE/TEMP/ECB/ADC (events at once), NVMC (with the flash's stores routed to it), the PPI (an `nrf.lua` model's event triggers the tasks its channels name: Zephyr's UARTE driver waits for TXSTOPPED through ENDTX -> STOPTX; M31 RE-3), GPIO/WDT as storage, nRF51 FICR, an nRF52 UICR with PSELRESET programmed (M31 RE-3) |
| ESP32-C3 | UART, TIMG, SYSTIMER, AES, SHA, RSA, HMAC, DS, GDMA (`plugins/esp32c3.lua`'s) |
| ESP32-S3 (M29 CV-2) | AES, SHA (with the SHA-512 family), RSA and DS (4096 bits), HMAC, GDMA (the S3's map): `plugins/esp32c3.lua`'s with the S3's args |
| SiFive FE310 | PRCI, UART, AON/GPIO/QSPI as storage, the CLINT (ladybug's own, at the 32768 Hz RTC rate); the memory map (XIP flash, DTIM) |
| Raspberry Pi RP2040 (M31 RE-3, M32 RE-6) | RESETS, CLOCKS, XOSC, PLL_SYS/PLL_USB, TIMER (four alarms, four interrupt lines), UART0/1 (a PL011), SIO (CPUID and a divider per core, the inter-core FIFOs and their interrupts, spinlocks), XIP_SSI with the QSPI flash behind it (the boot ROM's flash boot and boot2 run; flash program and erase), IO_QSPI, USBCTRL (device mode on the USB port, `plugins/lib/rp2040_usb.lua`; polled only once the firmware connects), PIO0/1 (the state machines run their programs, caught up to the clock on an access and by a timer while one is not stalled; the pins as the PIO drives them), DMA (twelve channels with their aliases, chaining, rings, IRQ_QUIET, the sniffer; to and from memory and this script's devices, at once), SYSINFO, the rest as storage -- every block with its SET/CLR/XOR aliases (`plugins/lib/rp2040.lua`); the memory map (XIP flash, SRAM, the boot ROM's region, which the B2 ROM's file fills: `"file"`, docs/machine-file.md) and the machine keys: two cores, both starting in the boot ROM (`"cpus": 2`, `"vector_table": "0x0"`), core 1 launched by the SDK over the FIFOs |
| QEMU boards (`--family` only) | 16550 (riscv virt), PL011 (versatilepb, arm virt), SP804 (versatilepb) |
| nRF52 and ESP32-C3/S3 buses (M29 CV-2) | the nRF52's TWIM and SPIM (`nrf.lua`'s `twim`, `spim`, and `gpio` for a SPIM chip select), the C3's and S3's I2C master and GP-SPI2 (`esp_bus.lua`): masters with `plugins/lib/busdev.lua`'s devices in `args.devices` (docs/devices.md). Scaffold wires the controller with no devices: add them |
| STM32 buses (M28 IO-2) | I2C v1 (F1/F2/F4) and v2 (F7/L4/G4), SPI v1 and v2: masters with `plugins/lib/busdev.lua`'s devices in `args.devices` -- 24Cxx EEPROM, SPI NOR flash, a scriptable sensor, an SSD1306 (docs/devices.md). Scaffold wires the controller with no devices: add them |
| Ethernet (M28 IO-1) | the STM32F2/F4/F7 MAC and DMA (`stm32_eth.lua`), the ESP32's EMAC (`esp32_emac.lua`, family `esp32`, `--family` only; M29 CV-2), the MPS2 boards' LAN9118 (`lan9118.lua`, family `mps2`, `--family` only), the OpenCores MAC Espressif's QEMU fork gives the ESP32-C3 and ESP32-S3 (`opencores_eth.lua`, `open_eth` at 0x600cd000 on interrupt source 0, with the fork's DP83848C; ESP-IDF's `CONFIG_ETH_USE_OPENETH`; M33 FT-12. It has an `idle_cost`, so a first-round scaffold for `esp32c3` or `esp32s3` notes "esp.open_eth left out of the family's models" and a run that reaches it wires it with `"net": {}` and the default poll of 20000 instructions -- a polled port, not a linked end: for a linked set add `"wake": true` to its `"net"` and `"poll": 0` to its args by hand, as machines/esp32c3-openeth.json, the whole C3 with it, has them; docs/link.md): frames through the machine file's `"net"` (docs/devices.md) |
| ADC (M33 FT-7) | `stm32.lua`'s `adc`: the STM32F1's ADC1 and ADC3 and the GD32F10x's ADC0 and ADC2 (layout `f1`), the STM32F2/F4's ADC1-3 with their common registers as one page (layout `f4`). A conversion is done at once on SWSTART (the F1: with EXTTRIG and EXTSEL 7, or on 1 written to a set ADON), in continuous mode every `args.period` instructions; SQ1 or with SCAN the sequence (the F4 with EOCS: an EOC per channel, a channel every `args.period` instructions, and OVR when one is done with the last unread), the injected group, alignment, the F4's resolution, the internal channels behind TSVREFE/VBATE, calibration, the EOC/JEOC interrupt. A channel reads `"args": { "channels": { "0": 1000 } }` (0-4095), any other `args.value` (2048); with `"source": "fuzz"` every sample is instead the next two bytes of the fuzz input (little-endian, twelve bits; the default stream, as a USART's `"rx": "fuzz"`), so `ladybug fuzz` and `emu --input` drive the readings and the run ends with the input. DMA: the F1's ADC1 (GD32: ADC0) raises DMA1 channel 1's request, a conversion at a time (`stm32f1.dma`); the F2/F4's has no DMA here (the stream DMA model takes requests through a DMAMUX only), so a scan with CR2's DMA set overruns. No analog watchdog, timer triggers or dual mode. The other families (F0/L0/L4/G4/H7/WB/U5: a different ADC, with ADRDY and ADSTART) have none yet |
| CAN (M33 FT-12) | the STM32F1/F2/F4 bxCAN's CAN1 (and, wired by M33 FT-7 on the same registers, the F7's and L4's CAN1 and the GD32F10x's CAN0; the F0's CAN is not wired: its four interrupts are one vector, and the G4, H7 and U5 have FDCAN) (`stm32.lua`'s `can`): frames through the machine file's `"can": {}` on a linked set's CAN link (docs/link.md); scaffold wires it with no port -- alone on its bus |
| nRF52 RADIO (M33 FT-12) | `nrf.lua`'s `radio`: BLE and Nordic's own modes at 1 and 2 Mb/s and IEEE 802.15.4 at 250 kb/s -- states and their times, tasks, events at their own times, SHORTS, TIFS, the packet bit by bit from PCNF0 and PCNF1, CRC, whitening, address match -- and, through its packet port (`"net": {}`, which scaffold gives it), the end of a linked set's radio link (docs/link.md). The nRF52 family's TIMER and RTC are `timer_exact` and `rtc_exact` (every event at its own tick of the machine's clock, for the PPI chains that time the radio), its ECB is `ecb` (AES-128) and its RNG makes a byte every 30 us: `ladybug scaffold` on Zephyr's Bluetooth beacon gives a machine that advertises with no hand edit (the gate's `link-radio` check does it). In IEEE 802.15.4 (MODE 15) the RADIO has the SFD, FRAMESTART, BCMATCH on a BCC the driver moves, the LQI after the PSDU, CCASTART by CCACTRL's modes (128 us, four samples of what is on the frequency; a CCAMODE the part has not is a plugin error) and EDSTART with EDCNT and EDSAMPLE, with their shortcuts -- every frame heard at `args.rssi` (50: -50 dBm), a level in the nRF52840's unit, dBm + 92 (`args.ed_rssioffs`: 93 for an nRF52833 or nRF5340); `args.log` (a name) puts each assessment (its start, its end, busy or idle), each TXEN and each 802.15.4 frame that came (its first bit, its SFD taken or missed) on the log, in the machine's ticks, for a check to read what the air does not show; the family's `egu` (EGU0-5, which is the nRF52832's, 52833's and 52840's count: the nRF52805, 52810 and 52811 have two, and the manifest's entry is the family's; a task raises its event, through the PPI too) is what Zephyr's nrf_802154 driver chains its hardware-timed acknowledgement through. `ladybug scaffold` on Zephyr's echo_server built for 802.15.4 gives a machine that answers the echo client with no hand edit (the gate's `link-154` check does it); the `clock`'s `args.hfclk_delay` (instructions from HFCLKSTART to HFCLKSTARTED; 23040 is a crystal's 0.36 ms at 64 MHz) is not set by scaffold, and the driver's transmit path wants it: with HFCLKSTARTED inside the instruction that asks, nrf_802154 initialises its receiver twice and the echo client asserts (tests/firmware/link/nrf52840-154-a.json sets it). The nRF51 keeps `timer` and `rtc`, whose tick is `insns_per_tick` instructions (PLAN.md M33 FT-12, *Proofreading, stage 4*, says why both). Not the Coded PHY or Nrf_250Kbit (a plugin error naming the mode), 802.15.4's MAC header match (MHRMATCH), a receiver's FRAMESTART at the PHR's end (it comes with ADDRESS, as in Nordic's own simulation model), CCASTART or EDSTART outside RxIdle (ignored, logged once), CCM or AAR (storage: no encrypted link, no address resolution in the radio) |
| USB (M28 IO-3) | the STM32F2/F4/F7/L4 OTG_FS (`stm32_otg.lua`: the DWC2 core in device mode) and the nRF52840/52833/52820 USBD (`nrf_usbd.lua`): URBs through the machine file's `"usb"` -- a USB/IP server or the fuzz input (docs/devices.md) |
| Any (M28 IO-4) | `replay.lua`: a device answered from a hardware recording (docs/hw-trace.md); not matched by scaffold |

`plugins/lib/manifest.json` has each model's `covers` and `leaves_out`; the
Lua files' headers say the same per register. The STM32 models are in
`plugins/lib/stm32.lua` (from tests/firmware/plugins/stm32.lua and AG-7's
G4 trial model), the nRF ones in `plugins/lib/nrf.lua` (the test models,
receiving from the console), the FE310's in `plugins/lib/sifive.lua`
(AG-7's trial model), the Kinetis K64F's in `plugins/lib/kinetis.lua`
(written from NXP's SVD and reference manual), the SAM3X's in
`plugins/lib/sam3x.lua` (from Atmel's SVD and datasheet); the rest are
the shipped plugins themselves.

## How a model is matched

1. **The family.** `--family`, else the SVD's device name (`STM32G474xx`:
   `stm32g4`), else the family the image's bytes name most often (a HAL
   build carries `stm32f4xx_hal_rcc.c` in its asserts; freedom-e-sdk names
   `freedom-e300-hifive1`). Scaffold's notes say which and why. With
   neither `--cpu` nor an SVD, a Cortex-M image's core is the family's
   (an `stm32u5` is a Cortex-M33, an `stm32l0` a Cortex-M0+) where the
   family's name is a part `"cpu"` knows (docs/machine-file.md), else the
   architecture's default.
2. **The device.** With an SVD, a report window is one peripheral: the
   first model of the family whose `svd` globs match its name (`USART*`),
   at the peripheral's base, with the SVD's interrupt. Without one, a window
   is a 4 KiB page: every instance of the family's models that the page
   overlaps, each at its own base with the manifest's interrupt (an F4's
   RCC at 0x40023800 and FLASH at 0x40023c00 share a page). With no family
   nothing matches by address: an address alone is no evidence.
3. **What is left.** Registers in the window that no matched model covers
   get a stub over their 1 KiB block(s), as before.

A model whose window the machine already maps is not added again; a model
of machine-file keys (the FE310's CLINT: `interrupt_controller`,
`timebase`) sets them only if the machine has none. A family with a
`memory` map (the FE310's, the RP2040's) gives a new machine its memory,
for an image whose segments do not say where its RAM is, or (a Cortex-M
part) do not say where its boot ROM is; the family's `note` is one of
scaffold's notes. A model placed for one window covers the windows it
spans: the RP2040's aliases 0x1000 apart are one model 0x4000 long, not
four.

## The manifest

```json
{ "schema": "ladybug.model-library/1",
  "families": { "stm32f4": { "match": ["stm32f4"], "description": "..." }, "...": {} },
  "models": [
    { "id": "stm32f4.rcc", "families": ["stm32f2", "stm32f4", "stm32f7"], "svd": ["RCC"],
      "plugin": "stm32.lua", "model": "rcc", "args": { "family": "f4" }, "size": "0x400",
      "instances": [{ "name": "RCC", "base": "0x40023800" }],
      "covers": "...", "leaves_out": "..." } ] }
```

| Field | |
|---|---|
| `families.<id>.match` | lower-case strings naming the family: a prefix of an SVD device name, or a string in the image |
| `families.<id>.memory` | optional: a machine file's `memory` for a new machine |
| `families.<id>.note` | optional: what scaffold says about the family's machine (a ROM file it cannot supply) |
| `families.<id>.machine` | optional: machine-file keys a new machine gets with the family's memory, over what the image says (the RP2040's `"cpus": 2` and its boot ROM's `"vector_table": "0x0"`; PLAN.md M32 RE-6) |
| `models[].plugin`, `model`, `args` | what the machine file's peripheral entry gets (`plugin` relative to the manifest, or `builtin`) |
| `models[].machine` | instead of a plugin: machine-file keys to set |
| `models[].svd` | SVD peripheral-name globs |
| `models[].instances` | `name`, `base`, optional `irq` (or `irqs`, a list, for a device with several lines: the RP2040's TIMER), `families` (a subset of the model's) and `args` (merged over the model's) |
| `models[].size` | the window the model takes |
| `models[].rom_writes` | a flash controller: the machine's flash region sends its stores here (`"writes"`) |
| `models[].net` | `true`: the model needs a packet port, and its entry gets `"net": {}` (the nRF52's RADIO: the end of a radio link, or of nothing) |
| `models[].idle_cost` | optional: why the model costs run time even when nothing touches it (the USB and Ethernet controllers poll their host port every few thousand instructions: the nRF52's USBD made the bench's Zephyr run 3.5 times slower). Scaffold's first round leaves it out of the family's models, unless `--triage` says the code touches it; a report that sees it wires it |
| `covers`, `leaves_out` | for the reader, and the scaffold JSON |

To add a model: write it (docs/plugins.md), add its entry, and run
`zig build test` (a unit test loads the shipped manifest and checks every
plugin it names exists) and tests/firmware/library_check.py.

## What it gets you

tests/firmware/library_check.py runs the rehosting loop -- run, report,
scaffold the next round -- from the same first machine with stubs and with
the library (8 rounds at most, 3M instructions each). On the five targets
(PLAN.md M28 RH-1 has the numbers): the stubs stall at the first poll they
cannot answer on every one (scaffold does not regenerate a device it
modelled before); the library's boots reach the P2IM PLC's Modbus loop,
GRBL's settings on the P2IM CNC, MicroPython's REPL prompt, the STM32G474
trial firmware's clock line and the FE310's `hello world!`.

The same check runs pinned SDK examples for the models the two bench parts'
firmware uses beyond those (PLAN.md M32 RE-6; `firmware/build_library.sh`
builds them): each on scaffold's first round of its family, the boot ROM's
file given as the note says, to the console its source prints -- neither
part has a QEMU board. The RP2040's `multicore_runner` (both cores from
the boot ROM, boot2 through XIP_SSI, core 1 launched and fed functions
over the FIFOs) and `multicore_fifo_irqs` (each core's FIFO interrupt,
`sleep_ms` on the TIMER).

The STM32H7's are STM32CubeH7 v1.13.1's (PLAN.md M33 FT-7), built as
their STM32CubeIDE projects list them; QEMU has no H7 board, nor does ST's
fork. STM32H743I-EVAL's `UART_Printf` (PWR's voltage scaling, PLL1 from
HSE to 400 MHz, FLASH latency, USART1's baud rate from the clock tree,
printf) and `UART_HyperTerminal_DMA` (USART1 through DMA1 and DMAMUX1, ten
characters of console input received by DMA and sent back, also on
machines/nucleo-h743zi.json); NUCLEO-H743ZI's `HAL_TimeBase_TIM`, which
prints nothing: the check reads TIM6 from `--mmio-log` -- the prescaler
and period the HAL computes from the clock tree it reads back, its update
interrupt every 200000 instructions (1 ms at 200 MHz).

The STM32F0's are STM32CubeF0 v1.12.0's, built as their SW4STM32 projects
list them (the Cube has no STM32CubeIDE ones); QEMU has no F0 board.
STM32072B_EVAL's `UART_HyperTerminal_DMA` (HSE and the PLL to 48 MHz,
USART2 through DMA1 channels 4 and 5, its banner and ten characters of
console input sent back; its LEDs, read from `--mmio-log`, say the
transfers completed without an error; also on machines/nucleo-f072rb.json)
and STM32F070RB-Nucleo's `HAL_TimeBase_TIM` (the same board and register
map as the F072RB's; TIM6's prescaler 47 and period 999 from the 48 MHz
the HAL reads back, its interrupt every 48000 instructions).

The STM32L0's are STM32CubeL0 v1.12.4's, built the same way; QEMU has no L0
board. STM32L073Z-EVAL's `UART_Printf` (MSI at 2.097 MHz, the voltage
range, USART2's baud rate, printf) and `UART_LowPower_HyperTerminal_DMA`
(LPUART1 through DMA1 channels 2 and 3 as CSELR selects them, ten
characters echoed back, its LEDs on two ports; also on
machines/nucleo-l073rz.json), and NUCLEO-L053R8's `HAL_TimeBase_TIM`
(TIM6 at PSC 1, the HAL's 2097152 / 1000000 - 1, a tick every 2000
instructions).

The STM32WB's are STM32CubeWB v1.25.0's P-NUCLEO-WB55.Nucleo examples,
built as their STM32CubeIDE projects list them, run with ST's own SVD;
QEMU has no WB board. `UART_Printf` (MSI and the PLL to 64 MHz, the
prescaler flags `HAL_RCC_ClockConfig` waits on, USART1, printf),
`UART_HyperTerminal_DMA` (USART1 through DMA1's channels as DMAMUX1
selects them, ten characters echoed back, "Example Finished", its LEDs;
also on machines/nucleo-wb55rg.json) and `HAL_TimeBase_TIM` (TIM17's
prescaler 63 from the 64 MHz the HAL reads back, a tick every 64000
instructions).

The STM32U5's are STM32CubeU5 v1.9.0's, built as their STM32CubeIDE
projects list them (TrustZone disabled); QEMU has no U5 board.
STM32U575I-EV's `UART_Printf` (the SMPS supply and voltage range 1 with
its booster, MSI and PLL1 to 160 MHz, ICACHE, USART1, printf; also on
machines/nucleo-u575zi-q.json, and once from the image alone, where the
family gives the Cortex-M33) and NUCLEO-U575ZI-Q's `HAL_TimeBase_TIM`
(TIM7's prescaler 159 from the 160 MHz the HAL reads back, a tick every
160000 instructions).

The Kinetis K64F's are not SDK examples but the P2IM unit tests' RIOT
images for the FRDM-K64F (firmware/images/fuzzware, `fetch.sh`), run
with NXP's MK64F12.svd; QEMU has no Kinetis K board. Each runs to what
the tests' ground truth names as its pass, where a model can get there
with no fuzzer: `K64F-RIOT-USART` (RIOT's banner and hello on UART0 at
115200 baud of 60 MHz, to main's end; also on machines/frdm-k64f.json,
and from the raw `.bin` alone, the family by RIOT's board string),
`K64F-RIOT-USART-Read` (ten console bytes, each through the RX_TX
interrupt), `K64F-RIOT-GPIO` (PTB22 set and cleared in turn, PTC6 read)
and `K64F-RIOT-TIMER` (the PIT as RIOT programs it: a 1 kHz prescaler
channel and a chained counter; the test's own timer_set fails, so its
callback cannot fire). The other tests of the set need a device on a
bus or a pin driven from outside.

The SAM3X's are the same set's images for the Arduino Due, with Atmel's
ATSAM3X8E.svd; QEMU has no SAM3 board. RIOT's: `SAM3-RIOT-USART` (the
banner and hello on the UART at 115200 baud of 84 MHz; also on
machines/arduino-due.json and from the raw `.bin` alone),
`SAM3-RIOT-USART-Read` (ten console bytes by the UART's interrupt),
`SAM3-RIOT-GPIO` (PC28 set and cleared in turn, PB25 read) and
`SAM3-RIOT-TIMER` (TC0's channel 1 the 1 kHz prescaler, channel 0
counting its edges; the RB compare timer_set asks for fires its
interrupt, and with it the test's callback, 100 * 84000 instructions
after the timer starts). The Arduino core's: `ARDUINO-SAM3-Serial`
("123\n" through the receive interrupt's ring buffer and
`Stream::parseInt`, 255 - 123 printed in hex at 9600 baud) and
`ARDUINO-SAM3-GPIO` (pin 13 driven from pin 2 every loop).

The GD32F10x's are ladybug's own two applications
(`firmware/library/gd32f1/`) under GigaDevice's startup file, SystemInit
and standard peripheral library, built by `firmware/build_library.sh
gd32f1`: no pinned source of GigaDevice's examples was at hand, and QEMU
has no GD32F1 board. When scaffold recognises a GD32F10x image by
itself: when the image contains the string "gd32f10" in any case --
which an unstripped ELF built from GigaDevice's library does (the
symbol table's file names, gd32f10x_rcu.c), and these two images also
do in their own banner. A stripped ELF or a raw binary normally does
not, gets no family and no library model, and needs `--family gd32f1`:
`gd32-stripped` is that case (the same program without the banner,
stripped: alone no family, with the option the same console). Then,
from the image alone: `gd32-usart-timer` (108 MHz through PLLMF's fifth bit as the
library reads the clock tree back, USART0's divisor, TIMER1's 1 kHz
update interrupt against SysTick, a console line echoed) and `gd32-adc`
(the library's calibration and software-triggered conversions of two
pins, the internal channels, the end-of-conversion interrupt on a
left-aligned conversion and on a scanned group of two; the case's
comment says which of its console is the model's values echoed and which
is the firmware's or the model's doing). The STM32F1's ADC also runs
P2IM's two STM32F103 ADC tests: `ARDUINO-F103-ADC` (analogRead polling
EOC) and `NUTTX-F103-ADC` (the driver starts each conversion by writing
1 to a set ADON and reads the sample in the interrupt), each also with
its samples from a fuzz input (`-fuzz`: the printed readings are the
input's, in order). The F2/F4's runs STM32CubeF4's
`ADC_RegularConversion_Polling` and `_Interrupt` for the STM324xG-EVAL
(`firmware/build_library.sh stm32f4`; `f4-adc-polling`,
`f4-adc-interrupt`): ADC3, the page's third, read once after
HAL_ADC_PollForConversion, or in every interrupt of a continuous
conversion. Unit and manifest tests only, no image in the gate: the
F4's EOCS scan and overrun, the F1's DMA, the F7's and L4's bxCAN.
