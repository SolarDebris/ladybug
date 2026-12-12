# Firmware corpus

Real firmware for testing ladybug's emulator, plus provenance and the facts
the test harness relies on. Nothing in `images/` is committed; recreate it:

```
firmware/fetch.sh            # Cortex-M corpus (git clone pinned by commit, downloads pinned by SHA-256)
firmware/fetch.sh --linux    # + MIPS32 / ARM A32 Linux images for later rounds
firmware/fetch.sh --verify   # re-check what is on disk
```

`corpus.json` is the machine-readable list the harness
(`tests/firmware/run.py --suite corpus`) consumes. The per-image facts below
were **measured, not guessed**: `tools/collect_facts.py` reads the ELF
(`readelf`/pyelftools), the vector table, and runs each image under the Unicorn
oracle with every peripheral reading as zero, writing `facts.json`. Raw
`.hex`/`.bin` releases are wrapped in ELF by `tools/mkelf.py` so every tool
loads them at the right addresses.

## Summary

| Image | Vendor / SoC | Core | Source | Licence | Behaviour oracle | Harness result (ladybug @ 15ad5f5, 200k insns) |
|---|---|---|---|---|---|---|
| micropython-microbit | Nordic nRF51822 | ARMv6-M (M0) | MicroPython for micro:bit v1.1.1 release | MIT | QEMU `microbit` UART banner; Unicorn trace | pass |
| espruino-stm32vldiscovery | ST STM32F100RB | ARMv7-M (M3) | Espruino 2v25 release | MPL-2.0 | QEMU `stm32vldiscovery` UART banner; Unicorn trace | systick-unverified @ insn 38390 |
| espruino-stm32f4discovery | ST STM32F407VG | ARMv7E-M (M4F) | Espruino 2v25 release | MPL-2.0 | Unicorn trace | pass |
| espruino-microbit2 | Nordic nRF52833 | ARMv7E-M (M4F) | Espruino 2v25 release | MPL-2.0 (+ Nordic MBR/SoftDevice) | Unicorn trace | pass |
| p2im-cnc | ST STM32F429ZI | ARMv7E-M | P2IM real firmware (GRBL) via Fuzzware | see below | Unicorn trace | exception-unverified @ 22103 (SysTick) |
| p2im-console | NXP MK64FN1M0 | ARMv7E-M | P2IM (RIOT shell) via Fuzzware | see below | Unicorn trace | pass |
| p2im-drone | ST STM32F103 | ARMv7-M | P2IM via Fuzzware | see below | Unicorn trace | exception-unverified @ 79902 (SysTick) |
| p2im-heat-press | Atmel ATSAM3X8E | ARMv7-M | P2IM (Arduino) via Fuzzware | see below | Unicorn trace | pass |
| p2im-plc | ST STM32F429ZI | ARMv7E-M | P2IM via Fuzzware | see below | Unicorn trace | exception-unverified (SysTick) |
| p2im-soldering-iron | ST STM32F103 | ARMv7-M | P2IM (TS100, FreeRTOS) via Fuzzware | see below | Unicorn trace | pass |
| uemu-6lowpan-rx | Atmel ATSAMR21G18A | ARMv6-M (M0+) | uEmu / HALucinator via Fuzzware | see below | Unicorn trace | pass |
| uemu-rf-door-lock | Maxim MAX32600 | ARMv7-M | uEmu (Pretender, Mbed) via Fuzzware | see below | Unicorn trace | pass |
| uemu-utasker-modbus | ST STM32F429ZI | ARMv7E-M | uEmu (uTasker) via Fuzzware | see below | Unicorn trace | pass |
| contiki-cc2538-hello | TI CC2538 | ARMv7-M | Contiki-NG CVE-2020-12140 build via Fuzzware | BSD-3-Clause | Unicorn trace | pass |
| zephyr-l475-cve-2020-10065 | ST STM32L475VG | ARMv7E-M | Zephyr 2.2 CVE build via Fuzzware | Apache-2.0 | Unicorn trace | pass |
| mbed-lpc1768 | NXP LPC1768 | ARMv7-M | Mbed OS basic_exercises via Fuzzware | Apache-2.0 | Unicorn trace | pass |
| mbed-efm32gg | Silicon Labs EFM32GG990 | ARMv7-M | Mbed OS basic_exercises via Fuzzware | Apache-2.0 | Unicorn trace | pass |
| riot-f103-usart | ST STM32F103 | ARMv7-M | P2IM unit test (RIOT) via Fuzzware | LGPL-2.1 | Unicorn trace | pass |
| riot-k64f-usart | NXP MK64FN1M0 | ARMv7E-M | P2IM unit test (RIOT) via Fuzzware | LGPL-2.1 | Unicorn trace | pass |
| riot-sam3x-usart | Atmel ATSAM3X8E | ARMv7-M | P2IM unit test (RIOT) via Fuzzware | LGPL-2.1 | Unicorn trace | pass |

"pass" for a corpus image means ladybug's instruction trace matches the
Unicorn oracle line for line for the first 200 000 instructions with every
peripheral reading as zero (ladybug's `"unmapped": "log"` policy). It is a
CPU-correctness check, not a claim that the firmware "works": with RAZ
peripherals almost every image ends up polling a clock-ready bit (see
"Expected with RAZ peripherals" per image). `*-unverified` means the traces
agreed up to a point the Unicorn oracle cannot model (exception entry, a live
SysTick counter); nothing after it is checked.

Also fetched but not in `corpus.json`: `espruino-microbit1.elf` (nRF51822),
`espruino-original-1r3.elf` (STM32F103RCT6, the original Espruino board), and
the whole Fuzzware set under `images/fuzzware/` (P2IM unit tests for
F103/K64F/SAM3X in Arduino, RIOT and NuttX flavours — 47 ELFs — plus the other
Zephyr/Contiki-NG CVE builds), each with a `config.yml` memory map, ready to
add to `corpus.json`.

## Provenance and licences

| Source | Where | Pin | Licence |
|---|---|---|---|
| Fuzzware experiments (Scharnowski et al., USENIX Security '22) | https://github.com/fuzzware-fuzzer/fuzzware-experiments | commit `1b03b728ea660b777571bf2a6c1ecfa9072f0bf5` | Repository Apache-2.0. The binaries are research artefacts redistributed for rehosting research; each keeps its upstream licence: P2IM real firmware (RiS3-Lab/p2im-real_firmware — collected from public projects, e.g. GRBL GPL-3.0, TS100 GPL-3.0, Arduino core LGPL-2.1; the P2IM repo defers to the original repos), uEmu/HALucinator samples (Atmel ASF, Mbed OS Apache-2.0, uTasker, LiteOS BSD-3), Contiki-NG BSD-3-Clause, Zephyr Apache-2.0, RIOT LGPL-2.1, NuttX Apache-2.0, Mbed OS Apache-2.0 |
| MicroPython for BBC micro:bit v1.1.1 | https://github.com/bbcmicrobit/micropython/releases/download/v1.1.1/micropython-microbit-v1.1.1.hex | sha256 `d3686e669677d456ece9d206a44b8acbe73ddf73e1a3211ff89b93972b953152` | MIT |
| Espruino 2v25 release bundle | https://www.espruino.com/files/espruino_2v25.zip | sha256 `feb3b145cd03f2d2f56cdf74c3e235c0591e4a04ec1edcdf8de98005e4c423e1` | MPL-2.0; bundled third-party libraries listed in `images/dl/licences.txt`; nRF5x hex files also contain Nordic's MBR/SoftDevice (Nordic 5-clause licence, binary redistribution permitted) |
| OpenWrt 23.05.5 (Linux, later rounds) | https://downloads.openwrt.org/releases/23.05.5/targets/ | sha256 per file below (matches upstream `sha256sums`) | GPL-2.0 (kernel) + package licences |

## Per-image facts (Cortex-M)

Measured by `tools/collect_facts.py` (1 000 000 instructions under Unicorn,
peripherals read-as-zero). "Spins at" is the hottest PC over the last 10 % of
the run — where the firmware waits for hardware that never answers.

### `micropython-microbit`

- **SoC / board**: Nordic nRF51822 — BBC micro:bit v1; core armv6m (ELF attrs: - / -); e_flags 0x5000200
- **File**: `firmware/images/cortex-m/micropython-microbit.elf` (ELF, 231268 bytes, sha256 `ab3cc8032b8d6673…`, 0 function symbols)
- **Load segments**: 0x0+0x386d4, 0x100010c0+0x1c
- **Reset**: vector table at 0x0 → SP 0x20004000, PC 0x18c91
- **Memory map (board `microbit`)**: flash 0x0+0x40000, ficr_uicr 0x10000000+0x2000, sram 0x20000000+0x4000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40000100 40000500 f0000f00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00019acc (stripped, no symbols)
- **Expected with real peripherals** (QEMU `-M microbit`), UART:

  ```
  MicroPython v1.9.2-34-gd64154c73 on 2017-09-01; micro:bit v1.1.1 with nRF51822
  Type "help()" for more information.
  >>>
  ```

### `espruino-stm32vldiscovery`

- **SoC / board**: ST STM32F100RB — STM32VLDISCOVERY; core armv7m (ELF attrs: - / -); e_flags 0x5000200
- **File**: `firmware/images/cortex-m/espruino-stm32vldiscovery.elf` (ELF, 123484 bytes, sha256 `ece081f4cb75abff…`, 0 function symbols)
- **Load segments**: 0x8000000+0x1e208
- **Reset**: vector table at 0x8000000 → SP 0x20002000, PC 0xc49
- **Memory map (board `stm32vldiscovery`)**: flash 0x8000000+0x20000, flash_alias 0x0+0x20000, sram 0x20000000+0x2000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40010000 40010800 40010c00 40011000 40011400 40013800 40021000 e000e000
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x0000ae4c (stripped, no symbols)
- **Expected with real peripherals** (QEMU `-M stm32vldiscovery`), UART:

  ```
  ____                 _ 
  |  __|___ ___ ___ _ _|_|___ ___ 
  |  __|_ -| . |  _| | | |   | . |
  |____|___|  _|_| |___|_|_|_|___|
           |_| espruino.com
   2v25 (c) 2024 G.Williams
  
  Espruino is Open Source. Our work is supported
  only by sales of official boards and donations:
  http://espruino.com/Donate
  
  >
  ```

### `espruino-stm32f4discovery`

- **SoC / board**: ST STM32F407VG — STM32F4DISCOVERY; core armv7em (ELF attrs: - / -); e_flags 0x5000200
- **File**: `firmware/images/cortex-m/espruino-stm32f4discovery.elf` (ELF, 446712 bytes, sha256 `405af1f02188702c…`, 0 function symbols)
- **Load segments**: 0x8000000+0x6d0a4
- **Reset**: vector table at 0x8000000 → SP 0x20020000, PC 0xc01
- **Memory map (board `stm32f4`)**: flash 0x8000000+0x100000, flash_alias 0x0+0x100000, ccm 0x10000000+0x10000, sram 0x20000000+0x30000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40002800 40004400 40012000 40012300 40020000 40020400 40020800 40020c00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00059aa4 (stripped, no symbols)

### `espruino-microbit2`

- **SoC / board**: Nordic nRF52833 — BBC micro:bit v2; core armv7em (ELF attrs: - / -); e_flags 0x5000200
- **File**: `firmware/images/cortex-m/espruino-microbit2.elf` (ELF, 426516 bytes, sha256 `c06a4bbedec027fb…`, 0 function symbols)
- **Load segments**: 0x0+0x964, 0x1000+0x1dbf0, 0x1f000+0x49c2c
- **Reset**: vector table at 0x0 → SP 0x20000400, PC 0x8e5
- **Memory map (board `nrf52`)**: flash 0x0+0x80000, ficr_uicr 0x10000000+0x2000, sram 0x20000000+0x20000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: none
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x000008ec (stripped, no symbols)

### `p2im-cnc`

- **SoC / board**: ST STM32F429ZI — NUCLEO-F429ZI (GRBL); core armv7em (ELF attrs: 7E-M / v7E-M); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/CNC/CNC.elf` (ELF, 293656 bytes, sha256 `c9515b77382dd196…`, 433 function symbols, main 0x80074ec)
- **Load segments**: 0x8000000+0xc0a8, 0x800c0a8+0x44c, 0x2000044c+0x10d4
- **Reset**: vector table at 0x8000000 → SP 0x2001ffff, PC 0x8009261 (`Reset_Handler+0x0`)
- **Memory map (board `CNC/config.yml`)**: ram 0x20000000+0x40000, text 0x8000000+0xd000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40007000 40023800 40023c00 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x08005d52 (`HAL_RCC_OscConfig+0xb2`)

### `p2im-console`

- **SoC / board**: NXP MK64FN1M0 — FRDM-K64F; core armv7em (ELF attrs: Cortex-M4 / v7E-M); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/Console/Console.elf` (ELF, 1149976 bytes, sha256 `037fff45795956aa…`, 398 function symbols, main 0x2388)
- **Load segments**: 0x0+0x400, 0x400+0x10, 0x410+0x714c, 0x755c+0xd30, 0x1fff0000+0x200
- **Reset**: vector table at 0x0 → SP 0x1fff0200, PC 0x99d (`reset_handler_default+0x0`)
- **Memory map (board `Console/config.yml`)**: ram 0x1fff0000+0x10000, text 0x0+0x8000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40048000 40049000 40064000 4007e000 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00001c3a (`kinetis_mcg_set_safe_mode+0x96`)

### `p2im-drone`

- **SoC / board**: ST STM32F103 — STM32F103 (quadcopter); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/Drone/Drone.elf` (ELF, 432868 bytes, sha256 `23e6e73575d9492b…`, 285 function symbols, main 0x8004192)
- **Load segments**: 0x8000000+0x7428, 0x8007428+0x169c, 0x8007650+0x600
- **Reset**: vector table at 0x8000000 → SP 0x20005000, PC 0x8004f45 (`Reset_Handler+0x0`)
- **Memory map (board `Drone/config.yml`)**: flash 0x0+0x1000, ram 0x20000000+0x100000, text 0x8000000+0xd000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40021000 40022000 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x08001f8a (`HAL_RCC_OscConfig+0x432`)

### `p2im-heat-press`

- **SoC / board**: Atmel ATSAM3X8E — Arduino Due; core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000002
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/Heat_Press/Heat_Press.elf` (ELF, 261365 bytes, sha256 `73f667524ed0ff8f…`, 246 function symbols, main 0x816cc)
- **Load segments**: 0x80000+0x58a4, 0x858a4+0x11c4
- **Reset**: vector table at 0x80000 → SP 0x20088000, PC 0x80f35 (`Reset_Handler+0x0`)
- **Memory map (board `Heat_Press/config.yml`)**: ram 0x20070000+0x40000, text 0x80000+0x7000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 400e0600
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00080ece (`SystemInit+0x22`)

### `p2im-plc`

- **SoC / board**: ST STM32F429ZI — NUCLEO-F429ZI (Modbus PLC); core armv7em (ELF attrs: 7E-M / v7E-M); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/PLC/PLC.elf` (ELF, 779696 bytes, sha256 `2054ad421c70814d…`, 361 function symbols, main 0x8004634)
- **Load segments**: 0x8000000+0x6010, 0x8006010+0x104, 0x20000104+0x2974
- **Reset**: vector table at 0x8000000 → SP 0x20030000, PC 0x8000d19 (`Reset_Handler+0x0`)
- **Memory map (board `PLC/config.yml`)**: zero 0x0+0x1000, ram 0x20000000+0x40000, text 0x8000000+0x7000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40007000 40023800 40023c00 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x08002060 (`HAL_RCC_OscConfig+0x68`)

### `p2im-soldering-iron`

- **SoC / board**: ST STM32F103 — TS100 soldering iron (FreeRTOS); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/P2IM/Soldering_Iron/Soldering_Iron.elf` (ELF, 500996 bytes, sha256 `44a6f0e31a6187a6…`, 407 function symbols, main 0x8003140)
- **Load segments**: 0x8000000+0x100b4, 0x80100b4+0x6f4, 0x80107a8+0x2e54, 0x80107a8+0x604
- **Reset**: vector table at 0x8000000 → SP 0x20005000, PC 0x8000269 (`Reset_Handler+0x0`)
- **Memory map (board `Soldering_Iron/config.yml`)**: zero 0x0+0x1000, ram 0x20000000+0x40000, text 0x8000000+0x11000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40010000 40012c00 40021000 40022000 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x08008e68 (`HAL_RCC_OscConfig+0x224`)

### `uemu-6lowpan-rx`

- **SoC / board**: Atmel ATSAMR21G18A — SAM R21 Xplained Pro; core armv6m (ELF attrs: 6S-M / v6S-M); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/uEmu/6LoWPAN_Receiver/HAL.atmel_6lowpan_udp_rx.elf` (ELF, 2328704 bytes, sha256 `1dcbb90d74baf0a5…`, 547 function symbols, main 0xd51c)
- **Load segments**: 0x0+0x11200, 0x11200+0x5190
- **Reset**: vector table at 0x0 → SP 0x20005190, PC 0x283d (`Reset_Handler+0x0`)
- **Memory map (board `6LoWPAN_Receiver/config.yml`)**: mmio_MAC 0x805000+0xa000, ram 0x20000000+0x40000, text 0x0+0x12000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40000800 40000c00 41004000 41004800 41005000
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00001f14 (`system_clock_init+0x64`)

### `uemu-rf-door-lock`

- **SoC / board**: Maxim MAX32600 — MAX32600MBED (Mbed OS); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/uEmu/RF_Door_Lock/Pretender.max32_rf_door_lock.elf` (ELF, 410864 bytes, sha256 `3f11439e1c7982b2…`, 423 function symbols, main 0x45c)
- **Load segments**: 0x0+0x9154, 0x9154+0xaa8, 0x9e00+0x30c
- **Reset**: vector table at 0x0 → SP 0x20008000, PC 0x1175 (`Reset_Handler+0x0`)
- **Memory map (board `RF_Door_Lock/config.yml`)**: ram 0x20000000+0x10000, text 0x0+0x9000, rodata 0x9000+0x2000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40052000 40053000 40080100 40090500 400e0000
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x0000121a (`ICC_Enable+0x22`)

### `uemu-utasker-modbus`

- **SoC / board**: ST STM32F429ZI — NUCLEO-F429ZI (uTasker); core armv7em (ELF attrs: - / v7E-M); e_flags 0x5000000
- **File**: `firmware/images/fuzzware/02-comparison-with-state-of-the-art/uEmu/utasker_MODBUS/uEmu.uTasker_MODBUS.elf` (ELF, 491292 bytes, sha256 `1c42831f637ee474…`, 267 function symbols, main 0x800c088)
- **Load segments**: 0x800c080+0x8, 0x800c088+0x9fc1
- **Reset**: vector table at 0x800c080 → SP 0x2002fffc, PC 0x8015ecd (`__iar_program_start+0x0`)
- **Memory map (board `utasker_MODBUS/config.yml`)**: zero 0x0+0x1000, ram 0x20000000+0x30000, flash 0x8000000+0xc000, text 0x800c080+0xb000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40023800
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x0800c0cc (`main+0x44`)

### `contiki-cc2538-hello`

- **SoC / board**: TI CC2538 — CC2538DK (Contiki-NG); core armv7m (ELF attrs: Cortex-M3 / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/03-fuzzing-new-targets/contiki-ng/prebuilt_samples/CVE-2020-12140/hello-world.elf` (ELF, 547448 bytes, sha256 `d03e5a344e16d677…`, 461 function symbols, main 0x203844)
- **Load segments**: 0x200000+0xbd62, 0x20bd64+0x34e, 0x20c0b4+0x8, 0x27ffd4+0x2c, 0x20000000+0x3588
- **Reset**: vector table at 0x202000 → SP 0x20003588, PC 0x20228d (`reset_handler+0x0`)
- **Memory map (board `CVE-2020-12140/config.yml`)**: ram 0x20000000+0x100000, text 0x202000+0x8e000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 400d2000 400dc400
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x002029c2 (`sys_ctrl_init+0x56`)

### `zephyr-l475-cve-2020-10065`

- **SoC / board**: ST STM32L475VG — disco_l475_iot1 (Zephyr 2.2); core armv7em (ELF attrs: Cortex-M4 / v7E-M); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/03-fuzzing-new-targets/zephyr-os/prebuilt_samples/CVE-2020-10065/zephyr-CVE-2020-10065.elf` (ELF, 1256292 bytes, sha256 `b530fa58f07598fc…`, 598 function symbols, main 0x80004a4)
- **Load segments**: 0x8000000+0xc82c, 0x800c830+0x710, 0x20000000+0x2e84
- **Reset**: vector table at 0x8000000 → SP 0x20001b18, PC 0x8001cd9 (`z_arm_reset+0x0`)
- **Memory map (board `CVE-2020-10065/config.yml`)**: ram 0x20000000+0x100000, text 0x8000000+0x1cf40; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40007000 40021000 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x08001024 (`config_enable_default_clocks+0x24`)

### `mbed-lpc1768`

- **SoC / board**: NXP LPC1768 — mbed LPC1768 (Mbed OS); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/01-access-modeling-for-fuzzing/pw-discovery/LPC1768/basic_exercises.elf` (ELF, 111528 bytes, sha256 `4850c766b2b118cd…`, 297 function symbols, main 0x13ac)
- **Load segments**: 0x0+0x7d58, 0x7d58+0xd18
- **Reset**: vector table at 0x0 → SP 0x10007fe0, PC 0x11cd (`Reset_Handler+0x0`)
- **Memory map (board `LPC1768/config.yml`)**: ram 0x20000000+0x100000, sram 0x10000000+0x8000, text 0x0+0x800000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 400fc000 400fc100
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00001266 (`SystemInit+0x56`)

### `mbed-efm32gg`

- **SoC / board**: Silicon Labs EFM32GG990 — EFM32GG-STK3700 (Mbed OS); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/01-access-modeling-for-fuzzing/pw-discovery/EFM32GG_STK3700/basic_exercises.elf` (ELF, 151156 bytes, sha256 `053b7b67043021b3…`, 352 function symbols, main 0x20a0)
- **Load segments**: 0x0+0x8a34, 0x8a34+0xbac, 0x95e0+0x0, 0x20000bac+0x628c
- **Reset**: vector table at 0x0 → SP 0x20020000, PC 0x1e05 (`Reset_Handler+0x0`)
- **Memory map (board `EFM32GG_STK3700/config.yml`)**: ram 0x20000000+0x100000, mmio_information 0xfe00000+0x9000, text 0x0+0x800000; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 400c8000 43900500 e000ed00 e00fff00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00000848 (`CMU_OscillatorEnable+0x24`)

### `riot-f103-usart`

- **SoC / board**: ST STM32F103 — P2IM unit test (RIOT); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/01-access-modeling-for-fuzzing/p2im-unittests/F103/F103-RIOT-USART/F103-RIOT-USART.elf` (ELF, 736600 bytes, sha256 `593ed14effbe81d1…`, 168 function symbols, main 0x8000d48)
- **Load segments**: 0x8000000+0x219c, 0x800219c+0x8e0, 0x20000000+0x200
- **Reset**: vector table at 0x8000000 → SP 0x20000200, PC 0x800041d (`reset_handler_default+0x0`)
- **Memory map (board `F103-RIOT-USART/config.yml`)**: ram 0x20000000+0x100000, text 0x8000000+0x12228; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40021000 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x08000bdc (`stmclk_enable_hsi+0xc`)

### `riot-k64f-usart`

- **SoC / board**: NXP MK64FN1M0 — P2IM unit test (RIOT); core armv7em (ELF attrs: Cortex-M4 / v7E-M); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/01-access-modeling-for-fuzzing/p2im-unittests/K64F/K64F-RIOT-USART/K64F-RIOT-USART.elf` (ELF, 1068544 bytes, sha256 `ad1ee16ec8a81230…`, 251 function symbols, main 0x1150)
- **Load segments**: 0x0+0x400, 0x400+0x10, 0x410+0x2244, 0x2654+0x8c4, 0x1fff0000+0x200
- **Reset**: vector table at 0x0 → SP 0x1fff0200, PC 0x741 (`reset_handler_default+0x0`)
- **Memory map (board `K64F-RIOT-USART/config.yml`)**: .stack 0x1fff0000+0xac4, ram 0x20000000+0x100000, text 0x0+0x126dc; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 40048000 40049000 40064000 4007e000 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x00000fba (`kinetis_mcg_init+0x62`)

### `riot-sam3x-usart`

- **SoC / board**: Atmel ATSAM3X8E — P2IM unit test (RIOT); core armv7m (ELF attrs: 7-M / v7); e_flags 0x5000200
- **File**: `firmware/images/fuzzware/01-access-modeling-for-fuzzing/p2im-unittests/SAM3X/SAM3-RIOT-USART/SAM3-RIOT-USART.elf` (ELF, 898324 bytes, sha256 `9a3e99bcac98fd90…`, 148 function symbols, main 0x80b80)
- **Load segments**: 0x80000+0x1fd4, 0x81fd4+0x8d8, 0x20070000+0x200
- **Reset**: vector table at 0x80000 → SP 0x20070200, PC 0x80425 (`reset_handler_default+0x0`)
- **Memory map (board `SAM3-RIOT-USART/config.yml`)**: ram 0x20000000+0x100000, text 0x80000+0x1205c; peripherals 0x40000000+0x20000000 and SCS 0xe0000000 read-as-zero
- **Peripheral pages read (first 1M insns, RAZ)**: 400e0600 400e1a00 e000ed00
- **Expected with RAZ peripherals** (Unicorn, 1M insns): max-insns; spins at 0x000808a8 (`cpu_init+0x28`)


## Round 2: running the corpus on plugin machines

`tests/firmware/machines/*.json` describe real boards with peripherals from
`tests/firmware/plugins/` (CMSDK UART, STM32 USART/RCC/register-file, nRF
CLOCK/UART(E)/TIMER/RTC/RNG/TWI/NVMC), loaded by path at run time. Results
with ladybug @ 290b0e0 (`ladybug emu --machine tests/firmware/machines/<m>.json <image>`):

| Image | Machine | How far it gets | Checked against |
|---|---|---|---|
| micropython-microbit | nrf51-microbit | banner + `>>> ` prompt, then WFI; **byte-identical to QEMU** | QEMU `-M microbit` (`expected/micropython-microbit.qemu.uart`) |
| micropython-microbit | nrf51-microbit-rx + `--input` | REPL runs typed Python: `print(6*7)` -> `42`, a `for` loop prints 3 lines | by inspection |
| espruino-stm32vldiscovery | stm32vldiscovery | full Espruino banner + `>` prompt; **byte-identical to QEMU** | QEMU `-M stm32vldiscovery` (`expected/espruino-stm32vldiscovery.qemu.uart`) |
| riot-f103-usart | stm32f103 | `main(): This is RIOT! ...`, `Hello World!`, board/MCU lines, then halts | reviewed golden (`expected/riot-f103-usart.golden.uart`) |
| zephyr-l475-cve-2020-10065 | stm32l475 | `*** Booting Zephyr OS build zephyr-v2.2.0-2230-ge1dddf7befa7 ***` on UART4, then runs | reviewed golden |
| espruino-microbit1 | nrf51-microbit | erases a flash page and requests a reset (SYSRESETREQ) after 102 instructions; ladybug stops there | QEMU prints nothing either |
| espruino-microbit2 | nrf52833-microbit2 | past UICR/clock setup, runs 50M instructions, no UART output | no QEMU board |
| espruino-stm32f4discovery / espruino-original-1r3 | stm32f4 / stm32f103 | run, no output: console is USB CDC (0x50000000 / 0x40005c00) | QEMU netduinoplus2 prints nothing either |
| p2im-drone / soldering-iron / cnc / plc | stm32f103 / stm32f4 | no output; HAL enables the PLL through the **bit-band alias** (writes to 0x4242xxxx / 0x4247xxxx), which ladybug does not implement, so PLLRDY never sets | -- |
| uemu-utasker-modbus | stm32f4 | vector table is at 0x0800c080 (behind a bootloader); needs its own machine file | -- |

The `+plugins` entries in `corpus.json` compare UART output for the first four.

## M10f acceptance scoreboard

Documented Fuzzware/P2IM bugs in real firmware, to measure how many a ladybug fuzzing version reaches. Machine files (`tests/firmware/fuzz/machines/m10f-*.json`, from `tests/firmware/fuzz/gen_m10f.py`) carry only the memory map and `"unmapped": "fuzz"`; the periodic interrupt trigger and per-site MMIO models these interrupt-driven radio-parsing firmwares need are exactly what M10f adds. "Fuzzware s" is Fuzzware's example time-to-crash (seconds); a crashing input ships per CVE sample (POC dir) but is encoded against Fuzzware's MMIO models, not ladybug's stream.

| Target | Board / stack | Bug | Root cause | Fuzzware s | Crash input | ladybug reaches |
|---|---|---|---|---|---|---|
| m10f-cve-2020-10064 | SAM4E sam4e_xpro / Zephyr | 802.15.4 frame-size underflow | ieee802154_validate_frame / 6lo.c | 12,572 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2020-10065 | STM32L475 disco_l475_iot1 / Zephyr | BT HCI-over-SPI buffer overflow | bt_recv | 16,841 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2020-10066 | STM32L475 disco_l475_iot1 / Zephyr | BT HCI error-handling | hci_cmd_done | 6,691 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3319 | SAM (Zephyr 802.15.4) | 802.15.4 DATA-frame address validation | ieee802154_recv | 8,898 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3320 | SAM (Zephyr 802.15.4) | 802.15.4 ACK frame type confusion | ieee802154_reassemble | 110,718 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3321 | SAM (Zephyr 802.15.4) | 802.15.4 header-size integer underflow | next_timeout | 602,888 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3322 | SAM (Zephyr 802.15.4) | 802.15.4 single-fragment reassembly crash | ieee802154_reassemble | 174,680 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3323 | SAM (Zephyr 802.15.4) | 6LoWPAN IPHC header integer underflow | calc_chksum / uncompress_IPHC_header | 81,753 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3329 | nRF52840 / Zephyr BT | BT host HCI buflen handshake | add_to_waitq_locked | 16,207 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2021-3330 | SAM (Zephyr 802.15.4) | 802.15.4 fragment reassembly sorting | reassembly list iteration | 89,221 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2020-12140 | TI CC2538DK / Contiki-NG | L2CAP frame-size check | input epilogue | 7,031 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-cve-2020-12141 | TI CC2538DK / Contiki-NG | SNMP BER string decode | snmp_ber_decode_type | 16,881 | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-p2im-cnc | STM32F429 / GRBL | stack OOB write (crash #11) / input validation (#18) | GRBL gcode parser | - | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-p2im-heat_press | ATSAM3X8E / Arduino | buffer overflow (crash #13) | serial command handler | - | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-p2im-plc | STM32F429 / Modbus PLC | missing bounds check (crashes #14-17) | Modbus request handler | - | yes | not yet (needs IRQ trigger + MMIO models) |
| m10f-p2im-soldering_iron | STM32F103 / TS100 FreeRTOS | expired pointer use (crash #19) | input handling | - | yes | not yet (needs IRQ trigger + MMIO models) |

At c5e97ad, empty-input boots reach `input-exhausted` for every CVE sample and `lockup` for P2IM CNC (a HardFault from unmodelled peripherals); none reach the documented bug, for the reasons in `tests/firmware/fuzz/README.md`.

## Product firmware (real devices, beyond dev-board demos)

Publicly redistributed open-source product firmware, fetched by `fetch.sh --products`, run with `ladybug emu --mmio-stats`.

| Firmware | Device / SoC | Licence | Stop reason | Cause |
|---|---|---|---|---|
| crazyflie-cf2 | Bitcraze Crazyflie 2.x / STM32F405 | GPL-3.0 | busfault (precise data access) at 0x0801bb92 addr=0x2, then lockup | early startup reads an unmodelled peripheral -> null deref (missing peripheral) |
| infinitime-pinetime | PineTime InfiniTime 1.16.1 / nRF52832 | GPL-3.0 | halt at 0x3766c (spins) | reaches a wait loop; furthest of the three, nRF plugins drive CLOCK/RTC/TIMER |
| ubertooth-btrxtx | Ubertooth One 2020-12-R1 / LPC1759 | GPL-2.0 | max-insns (its main loop) | spins polling GPIO FIO port 0x2009c05c (missing GPIO/USB model) |

Catalogued for later frontends (not fetched): Flipper Zero (STM32WB, GPL-3.0 — release ships no flat firmware asset), Proxmark3 (AT91SAM7 / ARM7TDMI — A32/ARMv4T frontend), QMK keyboard builds (STM32F303/F103).

## Later rounds: MIPS32 and ARM A32 (catalogue only)

Fetched with `fetch.sh --linux` into `images/linux/`. Not in `corpus.json`
(no frontend yet). MIPS acceptance material is in `tests/firmware/mips/`
(ground-truth programs, expected UART) and `tests/firmware/oracle_mips.py`
(QEMU Malta trace oracle and instruction census); the census of the Malta
kernel's first 5M instructions is `tests/firmware/mips/census-malta-be-5M.txt`. Facts from `readelf`/`binwalk` and a QEMU boot on this
machine:

| Image | Arch | Format | Facts | Expected behaviour (QEMU) |
|---|---|---|---|---|
| `openwrt-23.05.5-malta-be-vmlinux-initramfs.elf` (sha256 `02743beed2db90750fcc85fd11d5a9b5d8602c948176bcef37a272c364db8c15`) | MIPS32r2, big-endian, o32 | ELF32, one LOAD at 0x80100000 (filesz 0x17a7b90, memsz 0x17ef99c), entry 0x80861b68 | Linux 5.15.167 + initramfs; board MIPS Malta (CoreLV) | `qemu-system-mips -M malta -m 256 -kernel <elf> -serial stdio`: prints `Linux version 5.15.167 (builder@buildhost) (mips-openwrt-linux-musl-gcc (OpenWrt GCC 12.3.0 r24106-10cc5fcd00) ...` and reaches `br-lan: port 1(eth0) entered forwarding state` ~30 s in |
| `openwrt-24.10.4-malta-le-vmlinux-initramfs.elf` (sha256 `3fe0135922c539dd2a54866fd26a536b29cf9eab5e7814b4beccb5f742fb463b`; from releases/24.10.4, OpenWrt builds no little-endian Malta before 24.10) | MIPS32r2, little-endian, o32 | ELF32, one LOAD at 0x80100000 (filesz 0x19791e0, memsz 0x19c05f4), entry 0x80914528 | Linux 6.6.110 + initramfs (OpenWrt GCC 13.3.0, r28959-29397011cc); board MIPS Malta (CoreLV); MIPS16e userland | `qemu-system-mipsel -M malta -cpu 24Kc -m 256 -nodefaults -serial stdio -kernel <elf>` (and tests/firmware/linux/malta.py's -icount options): procd asks `Please press Enter to activate this console.` and a newline gives the shell |
| `openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin` (sha256 `64b3bfc0224aadf3fe442732423ac46655a997eedd0ca4a5a8f4e744588b0cd2`) | ARMv7-A (A32/T32), little-endian | zImage (magic 0x016f2818 at 0x24, size 0x566200), XZ payload at 0xDA86 | Linux 5.15.167 generic armv7 (EFI stub) + initramfs | `qemu-system-arm -M virt -m 256 -kernel <bin> -serial stdio`: `Linux version 5.15.167 ... (arm-openwrt-linux-muslgnueabi-gcc ...)`, `CPU: ARMv7 Processor [414fc0f0]`, reaches `br-lan: port 1(eth0) entered forwarding state`. M12.4 acceptance recipe (boot to a root shell, `-nic none`, `console=ttyAMA0`, fixed DTB, milestone checker): `tests/firmware/linux/armsr_armv7.py`, transcript `tests/firmware/linux/expected/armsr-armv7.qemu.console` |
| `openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` (sha256 `4e22524a1a59090d8f316ad48b13a61ab46f748d9b6215ec0926f9747369fcd5`) | MIPS 74Kc (QCA9558 SoC), big-endian | TP-Link v1 firmware header (0x200 bytes, "OpenWrt r24106-10cc5fcd00"), LZMA kernel at 0x200 (2 338 109 bytes, 7 837 801 unpacked), SquashFS 4.0 xz at 0x23AF40 | real router image: a rehosting target, no QEMU board | none (needs a QCA9558 machine file) |

## RISC-V32 Linux (built, not downloaded)

No OpenWrt target or distribution ships an rv32 kernel, so
`firmware/build_riscv32.sh` builds one with Buildroot 2025.11.3 (pinned by
the SHA-256 of its signed release statement; every package by Buildroot's
own .hash files) into `images/linux/riscv32/`. GPL-2.0 kernel, BSD-2 OpenSBI,
Buildroot's userland licences (busybox GPL-2.0, musl MIT).

| Image | Arch | Format | Facts | Expected behaviour (QEMU) |
|---|---|---|---|---|
| `riscv32/fw_dynamic.bin` (sha256 `46ab8b9a00fe82e7c5c89c86ce2037ccef96e7140a1b4916287b2a0b079c618d`) | RV32IMAC | raw binary, loaded at 0x80000000 | OpenSBI v1.6, generic platform, fw_dynamic (reads QEMU's fw_dynamic_info through a2) | `-bios` for the kernel below |
| `riscv32/Image` (sha256 `2c34280e5804f183adfbefd1ec50656a41d8da3816fb7686b47e2ef57d336f98`) | RV32IMAC, ilp32 (soft-float) | raw Linux Image (34 MB with its initramfs), loaded at 0x80400000 | Linux 6.12.47 rv32_defconfig, built by GCC 15.2.0; musl 1.2.5 + BusyBox 1.37.0 initramfs; hostname `ladybug` | `qemu-system-riscv32 -M virt -cpu <oracle_riscv.CPU> -m 256 -bios fw_dynamic.bin -kernel Image -dtb machines/riscv-virt-linux.dtb -serial stdio` (and tests/firmware/linux/riscv_virt.py's -icount options): `ladybug login:`, and `root` gives the shell |

## RISC-V64 Linux (built, not downloaded)

`firmware/build_riscv64.sh` does the same for RV64 (PLAN.md M20, RV64-5):
the same Buildroot release and download cache, an RV64IMAC lp64 soft-float
userland (the hart has no F/D, so no distribution's lp64d one runs), into
`images/linux/riscv64/`. Licences as RISC-V32's.

| Image | Arch | Format | Facts | Expected behaviour (QEMU) |
|---|---|---|---|---|
| `riscv64/fw_dynamic.bin` (sha256 `214706904d648b3ef895ad9f17d894aed5d2a7baa4967eb656e8ae4c330bc02d`) | RV64IMAC | raw binary, loaded at 0x80000000 | OpenSBI v1.6, generic platform, fw_dynamic | `-bios` for the kernel below |
| `riscv64/Image` (sha256 `81c86c168dd23e951ab7192996dcbf34e9ff6fdefcbcd6e5b9f7e089882b5cb2`) | RV64IMAC, lp64 (soft-float) | raw Linux Image (31 MB with its initramfs), loaded at 0x80200000 | Linux 6.12.47 defconfig without modules, built by GCC 15.2.0; musl 1.2.5 + BusyBox 1.37.0 initramfs; hostname `ladybug` | `qemu-system-riscv64 -M virt -cpu <oracle_riscv.CPU64> -m 256 -bios fw_dynamic.bin -kernel Image -dtb machines/riscv64-virt-linux.dtb -serial stdio` (and tests/firmware/linux/riscv_virt.py --xlen 64's -icount options): `ladybug login:`, and `root` gives the shell |

## arm64 Linux with 32-bit user processes (built, not downloaded)

`firmware/build_arm64.sh` (PLAN.md M25 EL-2): the same Buildroot release
and download cache as build_tfa.sh's, Bootlin's aarch64 glibc toolchain,
Linux 6.12.47 with CONFIG_COMPAT and KVM, into `images/linux/arm64/`, and the
same kernel as KVM's host with kvmtool and that image as its guest
(PLAN.md M25 EL-1).
GPL-2.0 kernel and BusyBox, LGPL glibc, as the others.

| Image | Arch | Format | Facts | Expected behaviour (QEMU) |
|---|---|---|---|---|
| `arm64/Image` (sha256 `dcd049e8864a157bb49454d5e2af47d09c53609481f5080d9f69647a9b7819c4`) | AArch64, AArch32 EL0 | arm64 Linux Image (14 MB with its initramfs) | Linux 6.12.47, build_tfa.sh's small virt configuration less OP-TEE, plus COMPAT, VIRTUALIZATION, KVM and an 8250; glibc + BusyBox initramfs; hostname `ladybug` | `qemu-system-aarch64 -M virt -cpu cortex-a57 -m 256 -nographic -kernel Image -append console=ttyAMA0`: `ladybug login:`, `root` gives the shell; tests/firmware/linux/arm64_aa32.py runs a 32-bit program there |
| `arm64/kvm/Image` (sha256 `c99ccef869fa6315b08af487f6a781a7d7ce9528a8df71f058abd04b3a024ef3`) | AArch64 | arm64 Linux Image with its initramfs | the same kernel; the initramfs adds kvmtool (Buildroot's, GPL-2.0) and `arm64/Image` as /root/guest.Image | `qemu-system-aarch64 -M virt,virtualization=on -cpu cortex-a57 -m 512 -nographic -kernel kvm/Image -append console=ttyAMA0`: entered at EL2, "kvm [1]: Hyp nVHE mode initialized successfully"; at the shell, `lkvm run -k /root/guest.Image -m 128 -c 1 --console serial` boots the guest (tests/firmware/linux/arm64_kvm.py) |

## ESP32-C3 (built, not downloaded)

`firmware/build_esp32c3.sh` (PLAN.md M20, ESP32-C3) builds Espressif's QEMU
fork from its release source (esp-develop-9.2.2-20261109, GPL-2.0) into
`images/_tools/qemu-esp/`, installs ESP-IDF v5.5.6 (Apache-2.0; shallow,
with the five submodules hello_world needs) with its riscv32-esp-elf GCC
14.2 and the ROM ELFs from its tools.json, and builds the hello_world
example into `images/esp32c3/hello_world/`. The ROM image is the fork's
`pc-bios/esp32c3-rom.bin`, the code of `esp32c3_rev3_rom.elf` from
Espressif's esp-rom-elfs (Apache-2.0).

| Image | Arch | Format | Facts | Expected behaviour (the fork) |
|---|---|---|---|---|
| `esp32c3/esp32c3-rom.bin` (sha256 `0de1e65020e803bea0d7443dca149d61895e01fca3bb9c82d073234eebd73f99`) | RV32IMC | raw binary, 384 KiB at 0x40000000 (its last 128 KiB also at 0x3ff00000) | the ESP32-C3 rev 3 mask ROM, "esp32c3-api1-20210207" | the reset vector |
| `esp32c3/hello_world/flash.bin` (sha256 `1ea2a426ccbe3f9bb83ca939824abf075fcaf8be361ec333f4df09f33005de61`) | RV32IMC | 4 MiB SPI flash: the bootloader at 0, the partition table at 0x8000, the app at 0x10000 (esptool merge_bin) | ESP-IDF v5.5.6 hello_world, a reproducible build; `efuse.bin` beside it is idf.py qemu's eFuse image (chip revision 0.3) | `tests/firmware/oracle_esp32c3.py flash.bin`: the ROM banner, the bootloader, "Hello world!", a ten-second countdown and a software reset, forever |
| `esp32c3/openeth/flash.bin` (sha256 `6ee40901aa54f78b99bc23fb8c0753caaf04614bdc800edadbf49dda2006b4fb`; `build_esp32c3.sh openeth`, PLAN.md M33 FT-12) | RV32IMC | 4 MiB SPI flash, as hello_world's | firmware/esp32c3/openeth on ESP-IDF v5.5.6 with `CONFIG_ETH_USE_OPENETH`: esp_eth on the fork's OpenCores MAC and DP83848 PHY, lwIP at 192.168.7.2, a TCP echo on port 7, a UDP pong on 7777; a reproducible build (the same bytes from two directories) | with `-nic hubport,hubid=0,model=open_eth`: `eth: driver ESP_OK`, `eth: link up, mac 52:54:00:12:34:56` at 186 ms, gratuitous ARPs; it answers ARP, pings and the echo (the gate's `link-openeth`, `esp32c3-openeth-kernel`) |
| `esp32c3/wifi/flash.bin` (sha256 `befd0e0c068d5e98a3a9a1e09c21d61a41566f1b203c7b6a75f9040da9029e4f`; `build_esp32c3.sh wifi`, PLAN.md M33 FT-12) | RV32IMC | 4 MiB SPI flash, as hello_world's; `wifi.elf` beside it has the symbols the Wi-Fi stub replaces the libraries by | firmware/esp32c3/wifi on ESP-IDF v5.5.6: the station example (nvs_flash, the default event loop and station netif, esp_wifi_init/set_config/start/connect) on Espressif's Wi-Fi, PHY and coexistence libraries (the submodules esp_wifi/lib, esp_phy/lib, esp_coex/lib at the tag's commits), lwIP at 192.168.7.2 (static), a TCP echo on port 7, a UDP pong on 7777; a reproducible build (the same bytes from two directories) | on machines/esp32c3-wifi.json (no QEMU runs it: the fork has no Wi-Fi): `wifi: connected to ladybug, channel 1`, `wifi: got ip 192.168.7.2`, `wifi: ready`; it answers ARP, pings and the echo, then asks for what the stub refuses, reads its state back, disconnects, stops and deinitialises (the gate's `link-wifi`) |

## Per-architecture acceptance material (all-ARM roadmap)

Ground-truth test programs, QEMU + Unicorn oracles, and real images for each
ARM architecture the coder is adding before MIPS. Tests live in
`tests/firmware/arch/<arch>/`; `tests/firmware/arch/run_arch.py` builds each
and diffs its UART against the recorded `expected/`. Proposed per-arch trace
formats (for `ladybug emu --trace`) are in the test report; A32 = pc + r0-r12 +
sp + lr + cpsr; A64 = pc + x0-x30 + sp + nzcv/pstate.

| Arch | Tests | QEMU oracle | Unicorn | Real images |
|---|---|---|---|---|
| ARMv6-M (M0/M0+) | hello, alu, ldst, fault | `-M microbit` (Cortex-M0) | yes (M0) | micropython-microbit, uemu-6lowpan-rx (SAMR21 M0+) -- already in corpus |
| v7E-M DSP+VFP | dsp, vfp | `-M netduinoplus2` (M4F) | DSP yes; VFP no | espruino-stm32f4discovery, espruino-microbit2 (M4F) |
| ARMv8-M + TrustZone (M23/M33/M55) | (catalogued -- see below) | `-M mps2-an505/an521`, `-M mps3-an547` | partial | Zephyr/TF-M for an505/an521 (acceptance target) |
| A32 v4T/v5TE (ARM7TDMI/ARM926) | hello, alu, ldst, modes, mul | `-M versatilepb -cpu arm926` | yes (ARM A32) | Proxmark3 (AT91SAM7, catalogued); OpenWrt ath79 MIPS is separate |
| ARMv7-A (Cortex-A) | hello, alu, mul, modes (bare-metal on virt) | `-M virt -cpu cortex-a15`, `vexpress-a9` | yes | `openwrt-23.05.5-armsr-armv7-...-kernel.bin` (zImage, boots Linux) |
| AArch64 ARMv8-A | hello, alu, ldst, exc (EL1 SVC via VBAR) | `-M virt -cpu cortex-a53` | yes (ARM64) | `openwrt-23.05.5-armsr-armv8-...-kernel.bin` (boots Linux 5.15 to network-ready) |

Oracles: `tests/firmware/oracle_a32.py` (QEMU or Unicorn) emits the proposed
A32/v7-A trace; the A64 trace is produced the same way (Unicorn `arm64` or the
QEMU CPU log). `tests/firmware/oracle_qemu.py` covers M-profile.

Every test's `DONE <checksum>` is recorded in each arch's `expected/`. The
v6-M suite already runs on ladybug's new ARMv6-M frontend and matches QEMU and
Unicorn instruction-for-instruction (see the round-6 report). ARMv8-M
TrustZone (secure/non-secure transitions with SG/BXNS, SAU/IDAU) is the one
family not yet built as ground-truth here; the QEMU boards (an505/an521/an547)
and Zephyr/TF-M images are catalogued as its acceptance target.

Provenance of the new Linux image: OpenWrt 23.05.5 armsr/armv8 initramfs kernel
(GPL-2.0 kernel + package licences), sha256
`c9c6b55839da40d83d18bd30f58a58dfdbbb1377aa3a5247b5352d35c92d9c4f`, fetched by
`fetch.sh --linux`.

## Ground-truth test firmware

Built from source in `tests/firmware/` (no third-party code); see
`tests/firmware/src/common.h` for the output contract and
`tests/firmware/expected/<board>/` for the UART text QEMU produces.

## M27 AG-7's trial images (built, not downloaded)

`firmware/build_agent_trial.sh` builds the two firmwares of the agent
acceptance trial into `images/agent-trial/`, from sources pinned by SHA-256
(GitHub tarballs by commit) with pinned toolchains (Arm GNU 14.2.rel1;
Espressif's riscv32-esp-elf esp-14.2.0_20260121), on a tmpfs; two clean
builds give the same bytes. Ladybug has no machine file for either part.

| Image | Part | Source | Licence | Expected behaviour |
|---|---|---|---|---|
| `stm32g474/app.elf` (sha256 `5dd0b6f121944b2b49efb7819aefaf9b5e64cbd0abfd80af4d79d913136ec160`), `STM32G474xx.svd` | STM32G474RE (NUCLEO-G474RE), Cortex-M4F | `firmware/agent-trial/stm32g474/` on ST's stm32g4xx_hal_driver v1.2.7 and cmsis_device_g4 v1.2.6; SVD from cmsis-svd-data | BSD-3 (ST HAL), Apache-2.0 (CMSIS, the SVD) | LPUART1 at 115200: `expected.txt` -- the HAL version, `SYSCLK 170000000 Hz, ...`, then `tick N` every 100 ms. QEMU has no G4 board |
| `fe310/hello.elf` (sha256 `23fd6e98b27404844ce2e92d93d68ef0e01b422740323c9001e8bcf59220112a`) | SiFive FE310-G000 (HiFive1), RV32IMAC | freedom-e-sdk v20180402's `software/hello` and BSP, plus `firmware/agent-trial/fe310/newlib_esp.c` (Espressif's newlib) | Apache-2.0 / MIT (SiFive) | `qemu-system-riscv32 -M sifive_e -kernel hello.elf`: `core freq at N Hz`, `hello world!`, `Progam has exited with code:0x00000000` (`expected.txt`; N is measured against the RTC and differs between emulators) |

`firmware/build_agent_bench.sh` builds the two RTOS images PLAN.md M31 RE-3
added to the rehosting benchmark (tests/agent-bench/) into
`images/agent-bench/`, from sources pinned by SHA-256 (GitHub tarballs by
tag or commit) with the Arm GNU 14.2.rel1 toolchain (under
`images/_tools/`), downloads in `images/dl/agent-bench/`; Zephyr's CMake
scripts run in a virtualenv with PyYAML, pyelftools and pykwalify, pinned.
Two clean builds in different directories give the same bytes. Ladybug has
no machine file for either part; the benchmark's hand-written references
are in `tests/agent-bench/reference/`.

| Image | Part | Source | Licence | Expected behaviour |
|---|---|---|---|---|
| `zephyr-nrf52840/zephyr.elf` (sha256 `bdb0650806878179f3d2cb516d97520ddc1156ed16f4950ca553abce6e5004f9`), `nrf52840.svd` | nRF52840 (nRF52840 DK), Cortex-M4F | `firmware/agent-bench/zephyr-nrf52840/` on Zephyr v3.7.1 with the cmsis and hal_nordic modules at the revisions its west.yml names; the SVD is hal_nordic's `nrfx/mdk/nrf52840.svd` | Apache-2.0 (Zephyr, CMSIS), BSD-3 (hal_nordic, the SVD) | UARTE0: `expected.txt` -- Zephyr's banner, `zephyr demo on nrf52840dk`, `tick N at T ms` every 100 ms from a k_timer through a k_msgq, `main: T ms` every 250 ms. No QEMU board |
| `freertos-rp2040/app.elf` (sha256 `c0dc469df2d5b94690b5082569dea3adb04da9c16ee973bddc2435edadaf78dd`), `rp2040.svd`, `bootrom.bin` (sha256 `9c19b46f068c21f90d200c514faad4a0d5cecfc978f155b8c9d25cb6bc2efd81`) | RP2040 (Raspberry Pi Pico), Cortex-M0+ | `firmware/agent-bench/freertos-rp2040/` on FreeRTOS-Kernel V11.1.0 (its RP2040 port, one core) and the pico-sdk 1.5.1; the SVD is the SDK's; `bootrom.bin` the B2 mask ROM, objcopy of raspberrypi/pico-bootrom-rp2040's b2 release `b2.elf` | MIT (FreeRTOS), BSD-3 (pico-sdk, the SVD, the boot ROM) | UART0 at 115200: `expected.txt` -- `FreeRTOS V11.1.0 on RP2040, sys clock 125000000 Hz`, `tick N at T ms` every 100 ms from a software timer through a queue, `blink N at T ms` every 250 ms. No QEMU board |
