#!/usr/bin/env python3
"""The peripheral model library against scaffold's stubs (PLAN.md M28 RH-1).

  library_check.py --ladybug L [--keep DIR] [--rounds N] [--only T,...]

For each target the same rehosting loop runs twice from the same first
machine (`ladybug scaffold IMAGE`: the memory map, the family's when the
library has one): run with `--mmio-report`, `scaffold --machine --report`
the next round, until scaffold adds nothing -- once with `--no-library`
(a stub per device, the M27 AG-3 behaviour) and once with the library.
"Further" is the report's own measure (`summary`): more distinct device-
access sites reached, no more stuck polls, and the firmware's console.
The first machine is `--reached-only`'s; a third loop starts from
scaffold's own first round, every library model of the family wired
(PLAN.md M32 RE-4), and must get as far in no more rounds.

  plc     P2IM PLC (STM32F429, HAL, no SVD): the library's PWR answers
          HAL_PWREx_EnableOverDrive; it reaches its Modbus loop
  cnc     P2IM CNC (STM32F407, GRBL, no SVD): it prints GRBL's settings
  upy     MicroPython for the micro:bit (nRF51, the trimmed SVD): its REPL
          banner and prompt
  g474    AG-7's STM32G474 HAL trial firmware (its SVD): its banner and
          the clock line, on library models alone
  fe310   AG-7's FE310 trial firmware (freedom-e-sdk, no SVD): the family's
          memory map, the CLINT, "hello world!"

Then the SDK examples that check the models the bench parts' firmware
uses beyond the five (PLAN.md M32 RE-6; firmware/build_library.sh pins and
builds them): neither part has a QEMU board, so the reference is the
console each example's source prints. Each runs on scaffold's first round
of its family (with the SVD), the boot ROM's file given as the family's
note says, to its console:

  rp2040-multicore   pico-examples' multicore_runner: both cores start in
                     the boot ROM, core 0's flash boot runs boot2 through
                     XIP_SSI, the SDK launches core 1 over the SIO FIFOs and
                     hands it functions to run
  rp2040-fifo-irqs   multicore_fifo_irqs: each core takes its own SIO FIFO
                     interrupt, sleep_ms on the TIMER's alarms
  rp2040-dma         hello_dma: a memory-to-memory DMA copy
  rp2040-dma-chain   dma/control_blocks: a control channel reprograms a
                     data channel through its AL3 trigger (a ring on the
                     write address, CHAIN_TO, IRQ_QUIET's null trigger) and
                     the data channel writes the UART on its TX DREQ
  rp2040-dma-sniff   dma/sniff_crc: the sniffer's bit-reversed CRC-32 over
                     data and its CRC is 0
  rp2040-pio         pio/addition: a PIO state machine adds two numbers
                     by counting down (PULL, MOV with invert, JMP X--/Y--,
                     PUSH)
  rp2040-usb         usb/device/dev_lowlevel: the SDK's own driver for the
                     USB controller, enumerated by a USB/IP client (port
                     resets, SET_ADDRESS, the descriptors, SET_CONFIGURATION)
                     and two packets echoed through its bulk endpoints
  rp2040-pio-spi     pio/spi/spi_loopback: SPI in its four modes on PIO
                     programs, side-set clock, autopush/autopull at 8
                     bits, MOSI read back as MISO

And the STM32H7's (PLAN.md M33 FT-7), STM32CubeH7 v1.13.1's examples as
their STM32CubeIDE projects build them (build_library.sh); QEMU has no H7
board either, so again the reference is what the source prints:

  h7-printf          STM32H743I-EVAL UART_Printf: PWR's voltage scaling,
                     PLL1 from HSE to 400 MHz, FLASH latency, USART1's baud
                     rate from the clock tree, printf
  h7-uart-dma        UART_HyperTerminal_DMA: USART1 through DMA1 streams 7
                     and 5 chosen by DMAMUX1, ten characters of console
                     input received by DMA and sent back
  h7-timebase        NUCLEO-H743ZI HAL_TimeBase_TIM: no console; TIM6 as the
                     HAL tick, read from --mmio-log -- its PSC and ARR from
                     the clock tree the HAL reads back, its update interrupt
                     every 200000 instructions (1 ms)

Each H7 machine is the family's map (ITCM at 0, no boot alias of flash).

And the Cortex-M0/M0+ families' (PLAN.md M33 FT-7), STM32CubeF0 v1.12.0's
and STM32CubeL0 v1.12.4's examples as their SW4STM32 projects build them
(build_library.sh). QEMU has no F0 or L0 board either:

  f0-uart-dma        STM32072B_EVAL UART_HyperTerminal_DMA: HSE and the PLL
                     to 48 MHz, USART2 through DMA1 channels 4 and 5, its
                     banner and ten characters of console input echoed back;
                     the example's own verdict from --mmio-log: LED1 and
                     LED2 (PD8/PD9, active low) on, LED3 (the error) never
  f0-timebase        STM32F070RB-Nucleo HAL_TimeBase_TIM: TIM6 as the HAL
                     tick, PSC 47 and ARR 999 from the 48 MHz the HAL reads
                     back, its interrupt every 48000 instructions
  l0-printf          STM32L073Z-EVAL UART_Printf: printf on USART2 from MSI
                     at 2.097 MHz to its "Test finished successfully" line
  l0-lpuart-dma      STM32L073Z-EVAL UART_LowPower_HyperTerminal_DMA: LPUART1
                     through DMA1 channels 2 and 3 as CSELR selects them, its
                     banner and ten characters echoed back; LED1 and LED2
                     (PE4/PE5, active low) on, LED3 (PD1, the error) never;
                     also on machines/nucleo-l073rz.json
  l0-timebase        NUCLEO-L053R8 HAL_TimeBase_TIM: TIM6 as the HAL tick at
                     MSI range 5 (PSC 1: the HAL's 2097152 / 1000000 - 1),
                     its interrupt every 2000 instructions

And the STM32WB's (PLAN.md M33 FT-7), STM32CubeWB v1.25.0's P-NUCLEO-
WB55.Nucleo examples as their STM32CubeIDE projects build them, with ST's
own SVD. QEMU has no WB board:

  wb-printf          UART_Printf: MSI and the PLL to 64 MHz (the prescaler
                     flags HAL_RCC_ClockConfig waits on), USART1, printf to
                     its "Test finished successfully" line
  wb-uart-dma        UART_HyperTerminal_DMA: USART1 through DMA1's channels
                     as DMAMUX1 selects them, its banner, ten characters
                     echoed back and "Example Finished"; LED2 (PB0, active
                     high) on, LED3 (PB1, the error) never; also on
                     machines/nucleo-wb55rg.json
  wb-timebase        HAL_TimeBase_TIM: TIM17 as the HAL tick, PSC 63 and ARR
                     999 from the 64 MHz the HAL reads back, its interrupt
                     every 64000 instructions

And the STM32U5's (PLAN.md M33 FT-7), STM32CubeU5 v1.9.0's examples as
their STM32CubeIDE projects build them (no TrustZone: the non-secure
addresses), on the family's memory map. QEMU has no U5 board:

  u5-printf          STM32U575I-EV UART_Printf: the SMPS supply and voltage
                     range 1 with the booster (PWR's SVMSR and VOSR), MSI and
                     PLL1 to 160 MHz, ICACHE, USART1, printf to its "Test
                     finished successfully" line
  u5-printf-image    the same from the image alone (no SVD): the family
                     from its strings and the Cortex-M33 from the family --
                     the default M4 cannot map the U5's GPIO at 0x42020000,
                     inside its bit-band alias
  u5-timebase        NUCLEO-U575ZI-Q HAL_TimeBase_TIM: TIM7 as the HAL tick,
                     PSC 159 and ARR 999 from the 160 MHz the HAL reads
                     back, its interrupt every 160000 instructions

And the Kinetis K64F's (PLAN.md M33 FT-7; plugins/lib/kinetis.lua), the
P2IM unit tests' RIOT images for the FRDM-K64F (firmware/fetch.sh), each
run to what the tests' ground truth (groundtruth.csv) names as its pass,
with no fuzzer: only what a faithful model reaches by itself. QEMU has no
Kinetis K board; the SVD is NXP's MK64F12.svd:

  k64-usart          K64F-RIOT-USART: the watchdog disabled, the MCG walked
                     from FEI to PEE, UART0 at 115200 baud of the 60 MHz
                     module clock, RIOT's banner and hello, main's end
  k64-usart-image    the same from the raw .bin alone: the family from
                     RIOT's board string
  k64-usart-read     K64F-RIOT-USART-Read: ten console bytes, each by the
                     RX_TX interrupt into stdio's buffer (the test's _pop)
  k64-gpio           K64F-RIOT-GPIO: PTB22 set and cleared in turn through
                     PSOR and PCOR, PTC6 read through PDIR
  k64-timer          K64F-RIOT-TIMER: the PIT as RIOT's timer -- channel 0
                     the prescaler (59999: 1 kHz of the 60 MHz bus clock),
                     channel 1 chained to it; the test's timer_set names a
                     channel the timer does not have, so its callback
                     cannot fire and main ends

And the SAM3X's (PLAN.md M33 FT-7; plugins/lib/sam3x.lua), the P2IM unit
tests' images for the Arduino Due, RIOT's and the Arduino core's, the same
way; the SVD is Atmel's ATSAM3X8E.svd:

  sam3-usart         SAM3-RIOT-USART: the crystal, the PLL and the master
                     clock switch on PMC_SR, the UART at 115200 baud of 84
                     MHz, RIOT's banner and hello, main's end
  sam3-usart-image   the same from the raw .bin alone: the family from
                     RIOT's board string
  sam3-usart-read    SAM3-RIOT-USART-Read: ten console bytes, each by the
                     UART's interrupt (the test's _pop)
  sam3-gpio          SAM3-RIOT-GPIO: PC28 set and cleared in turn, PB25
                     read every round
  sam3-timer         SAM3-RIOT-TIMER: TC0's channel 1 the 1 kHz prescaler
                     (RC 21000 of MCK/2, toggling TIOA1), channel 0 counting
                     its edges through BMR; timer_set's RB compare 100
                     counts on, and its interrupt 100 * 84000 instructions
                     after the timer starts: the test's callback
  sam3-arduino-serial ARDUINO-SAM3-Serial (the Arduino core, 9600 baud):
                     "123\n" parsed by Stream::parseInt through the receive
                     interrupt's ring buffer, 255 - 123 printed in hex
  sam3-arduino-gpio  ARDUINO-SAM3-GPIO: pin 13 (PB27) driven from pin 2
                     (PB25) every loop

Exit 77 (skipped) without the images (firmware/fetch.sh; the AG-7 trial
images in firmware/images/agent-trial/; firmware/build_library.sh's).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import sys
import tempfile
import time
import proc

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
IMG = os.path.join(ROOT, "firmware", "images")
P2IM = os.path.join(IMG, "fuzzware/02-comparison-with-state-of-the-art/P2IM")
TRIAL = os.path.join(IMG, "agent-trial")

# name: (image, svd, budget, what the library run's console must hold,
#        a symbol the library run's last stop must be in, or None)
TARGETS = {
    "plc": (os.path.join(P2IM, "PLC/PLC.elf"), None, 3_000_000, None, "Modbus"),
    "cnc": (os.path.join(P2IM, "CNC/CNC.elf"), None, 3_000_000, "$0=", "grbl_main"),
    "upy": (os.path.join(IMG, "cortex-m/micropython-microbit.elf"), os.path.join(HERE, "svd", "nrf51-trimmed.svd"),
            3_000_000, "MicroPython v1.9.2", None),
    "g474": (os.path.join(TRIAL, "stm32g474/app.elf"), os.path.join(TRIAL, "stm32g474/STM32G474xx.svd"),
             3_000_000, "SYSCLK 170000000 Hz", None),
    "fe310": (os.path.join(TRIAL, "fe310/hello.elf"), None, 3_000_000, "hello world!", None),
}


LIB = os.path.join(IMG, "library")
# The P2IM unit tests (fuzzware's copy), and the K64F's SVD.
P2IM_UNIT = os.path.join(IMG, "fuzzware/01-access-modeling-for-fuzzing/p2im-unittests")
K64_SVD = os.path.join(LIB, "k64f/MK64F12.svd")
SAM3_SVD = os.path.join(LIB, "sam3x/ATSAM3X8E.svd")
SAM3_HELLO = ["main(): This is RIOT! (Version: 2020.01-devel-1516-g3a29d)\nHello World!\n"
              "You are running RIOT on a(n) arduino-due board.\nThis board features a(n) sam3 MCU.\n"]
K64_HELLO = ["main(): This is RIOT! (Version: 2020.01-devel-1516-g3a29d)\nHello World!\n"
             "You are running RIOT on a(n) frdm-k64f board.\nThis board features a(n) kinetis MCU.\n"]

# name: (family's image, svd, boot ROM file or None, budget, lines the
#        console must hold)
EXAMPLES = {
    "rp2040-multicore": (os.path.join(LIB, "rp2040/multicore_runner.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                         ["Hello, multicore_runner!", "Factorial 10 is 3628800", "Fibonacci 10 is 55"]),
    "rp2040-fifo-irqs": (os.path.join(LIB, "rp2040/multicore_fifo_irqs.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 20_000_000,
                         ["Hello, multicore_fifo_irqs!", "core 0 got 123, core 1 got 321!"]),
    "rp2040-dma": (os.path.join(LIB, "rp2040/hello_dma.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                   os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000, ["Hello, world! (from DMA)"]),
    "rp2040-dma-chain": (os.path.join(LIB, "rp2040/dma_control_blocks.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                         ["DMA control block example:", "Transferring one word at a time.\nDMA finished."]),
    "rp2040-dma-sniff": (os.path.join(LIB, "rp2040/sniff_crc.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                         os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                         ["DMA sniff accumulator value: 0x0\r\n", "CRC32 check is good"]),
    "rp2040-pio": (os.path.join(LIB, "rp2040/pio_addition.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                   os.path.join(LIB, "rp2040/bootrom.bin"), 10_000_000,
                   ["Doing some random additions:", "33 + 43 = 76", "52 + 56 = 108", "69 + 32 = 101"]),
    "rp2040-pio-spi": (os.path.join(LIB, "rp2040/pio_spi_loopback.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                       os.path.join(LIB, "rp2040/bootrom.bin"), 20_000_000,
                       ["CPHA = 0, CPOL = 0\r\nTX: 51 b1 b5 03 70 fd 8b 29 89 03 cd 77 a3 e4 83 e1 2d 1f 03 f7\r\n"
                        "RX: 51 b1 b5 03 70 fd 8b 29 89 03 cd 77 a3 e4 83 e1 2d 1f 03 f7\r\nOK",
                        "CPHA = 1, CPOL = 1\r\nTX: f3 48 eb 11 e5 41 70 b4 69 89 9a ba 6d e3 9e b9 27 83 1e 11\r\n"
                        "RX: f3 48 eb 11 e5 41 70 b4 69 89 9a ba 6d e3 9e b9 27 83 1e 11\r\nOK"]),
    "rp2040-usb": (os.path.join(LIB, "rp2040/dev_lowlevel.elf"), os.path.join(LIB, "rp2040/rp2040.svd"),
                   os.path.join(LIB, "rp2040/bootrom.bin"), 4_000_000_000,
                   ["BUS RESET", "Set address 2", "Device Enumerated", "RX 19 bytes from host",
                    "Sent 19 bytes to host", "RX 64 bytes from host"]),
    "h7-printf": (os.path.join(LIB, "stm32h7/uart_printf.elf"), os.path.join(LIB, "stm32h7/STM32H743x.svd"), None,
                  20_000_000, ["\n\r UART Printf Example: retarget the C library printf function to the UART\n\r",
                               "** Test finished successfully. **"]),
    "h7-uart-dma": (os.path.join(LIB, "stm32h7/uart_dma.elf"), os.path.join(LIB, "stm32h7/STM32H743x.svd"), None,
                    20_000_000, ["\n\r ****UART-Hyperterminal communication based on DMA****\n\r Enter 10 characters "
                                 "using keyboard :\n\r0123456789\n\r Example Finished\n\r"]),
    "h7-timebase": (os.path.join(LIB, "stm32h7/timebase_tim.elf"), os.path.join(LIB, "stm32h7/STM32H743x.svd"), None,
                    3_000_000, []),
    "f0-uart-dma": (os.path.join(LIB, "stm32f0/uart_dma.elf"), os.path.join(LIB, "stm32f0/STM32F072x.svd"), None,
                    3_000_000, ["\n\r ****UART-Hyperterminal communication based on DMA****\n\r Enter 10 characters "
                                "using keyboard :\n\r0123456789"]),
    "f0-timebase": (os.path.join(LIB, "stm32f0/timebase_tim.elf"), os.path.join(LIB, "stm32f0/STM32F072x.svd"), None,
                    3_000_000, []),
    "l0-printf": (os.path.join(LIB, "stm32l0/uart_printf.elf"), os.path.join(LIB, "stm32l0/STM32L0x3.svd"), None,
                  3_000_000, ["\n\r UART Printf Example: retarget the C library printf function to the UART\n\r",
                              "** Test finished successfully. **"]),
    "l0-lpuart-dma": (os.path.join(LIB, "stm32l0/lpuart_dma.elf"), os.path.join(LIB, "stm32l0/STM32L0x3.svd"), None,
                      3_000_000, ["\n\r ****UART-Hyperterminal communication based on DMA****\n\r Enter 10 characters "
                                  "using keyboard :\n\r0123456789"]),
    "l0-timebase": (os.path.join(LIB, "stm32l0/timebase_tim.elf"), os.path.join(LIB, "stm32l0/STM32L0x3.svd"), None,
                    3_000_000, []),
    "wb-printf": (os.path.join(LIB, "stm32wb/uart_printf.elf"), os.path.join(LIB, "stm32wb/STM32WB55_CM4.svd"), None,
                  3_000_000, ["\n\r UART Printf Example: retarget the C library printf function to the UART\n\r",
                              "** Test finished successfully. **"]),
    # The example idles in a loop the run skips through: a small budget
    # keeps the LEDs' --mmio-log (SysTick's entries are in it) short.
    "wb-uart-dma": (os.path.join(LIB, "stm32wb/uart_dma.elf"), os.path.join(LIB, "stm32wb/STM32WB55_CM4.svd"), None,
                    300_000, ["\n\r ****UART-Hyperterminal communication based on DMA****\n\r Enter 10 characters "
                              "using keyboard :\n\r0123456789\n\r Example Finished\n\r"]),
    "wb-timebase": (os.path.join(LIB, "stm32wb/timebase_tim.elf"), os.path.join(LIB, "stm32wb/STM32WB55_CM4.svd"), None,
                    3_000_000, []),
    "u5-printf": (os.path.join(LIB, "stm32u5/uart_printf.elf"), os.path.join(LIB, "stm32u5/STM32U575.svd"), None,
                  3_000_000, ["\n\r UART Printf Example: retarget the C library printf function to the UART\n\r",
                              "** Test finished successfully. **"]),
    "u5-printf-image": (os.path.join(LIB, "stm32u5/uart_printf.elf"), None, None,
                        3_000_000, ["\n\r UART Printf Example: retarget the C library printf function to the UART\n\r",
                                    "** Test finished successfully. **"]),
    "u5-timebase": (os.path.join(LIB, "stm32u5/timebase_tim.elf"), os.path.join(LIB, "stm32u5/STM32U575.svd"), None,
                    3_000_000, []),
    "k64-usart": (os.path.join(P2IM_UNIT, "K64F/K64F-RIOT-USART/K64F-RIOT-USART.elf"), K64_SVD, None, 300_000, K64_HELLO),
    "k64-usart-image": (os.path.join(P2IM_UNIT, "K64F/K64F-RIOT-USART/K64F-RIOT-USART.bin"), None, None, 300_000, K64_HELLO),
    "k64-usart-read": (os.path.join(P2IM_UNIT, "K64F/K64F-RIOT-USART-Read/K64F-RIOT-USART-Read.elf"), K64_SVD, None, 300_000,
                       ["main(): This is RIOT!"]),
    "k64-gpio": (os.path.join(P2IM_UNIT, "K64F/K64F-RIOT-GPIO/K64F-RIOT-GPIO.elf"), K64_SVD, None, 300_000,
                 ["main(): This is RIOT!"]),
    "k64-timer": (os.path.join(P2IM_UNIT, "K64F/K64F-RIOT-TIMER/K64F-RIOT-TIMER.elf"), K64_SVD, None, 300_000,
                  ["main(): This is RIOT!"]),
    # The GD32F10x (PLAN.md M33 FT-7): GigaDevice's firmware library under
    # ladybug's own two applications (firmware/build_library.sh gd32f1),
    # from the image alone -- the family by the banner's "GD32F10x". The
    # console is what the library computes from the registers: 108 MHz
    # through PLLMF's fifth bit, BAUD 0x3aa (108 MHz / 115200), TIMER1's
    # 1 kHz updates against SysTick's 100 ms.
    "gd32-usart-timer": (os.path.join(LIB, "gd32f1/usart_timer.elf"), None, None, 30_000_000,
                         ["GD32F10x USART0: CK_SYS 108000000 AHB 108000000 APB1 54000000 APB2 108000000\r\n"
                          "RCU_CFG0 082b040a BAUD 03aa\r\n100 ms of SysTick: TIMER1 99 updates\r\necho: hello\r\ntest finished\r\n"]),
    # Family detection is by a "gd32f10" in the image: here the banner's
    # own, and in any unstripped ELF of the library its file names in the
    # symbol table. This build has neither (-DPLAIN, stripped): alone it
    # must get no family and no library model; with --family gd32f1 the
    # same console and core.
    "gd32-stripped": (os.path.join(LIB, "gd32f1/usart_timer_stripped.elf"), None, None, 30_000_000,
                      ["USART0: CK_SYS 108000000 AHB 108000000 APB1 54000000 APB2 108000000\r\n"
                       "RCU_CFG0 082b040a BAUD 03aa\r\n100 ms of SysTick: TIMER1 99 updates\r\necho: hello\r\ntest finished\r\n"]),
    # The ADC. Two kinds of assertion, kept apart. What the model was
    # told, echoed (weak: it shows the value reaches the firmware through
    # DR, no more): PA0 1000, PA1 3000 (the case's args), 1775 and 1489
    # (the model's defaults for the internal channels). What the firmware
    # or the model's behaviour decides (independent of those values'
    # choice): the calibration's two waits end and CTL1 reads back 9e0001
    # (ADCON, the trigger selection, TSVREN; RSTCLB and CLB gone); STAT 0
    # before a conversion and 10 after a read (STRT left, EOC cleared);
    # exactly one interrupt for the left-aligned conversion, whose result
    # bb80 the firmware shifts back to 3000 and subtracts PA0 from (2000);
    # exactly one more interrupt for the scanned group of two, whose data
    # register holds the last rank (PA1, not PA0), with CTL0 120 (SCAN,
    # EOCIE), RSQ0 100000 (length 2) and RSQ2 20 (rank 1 = channel 1).
    "gd32-adc": (os.path.join(LIB, "gd32f1/adc.elf"), None, None, 3_000_000,
                 ["GD32F10x ADC0 calibrated: STAT 0 CTL1 9e0001\r\nPA0 1000 PA1 3000\r\ntemperature 1775 reference 1489\r\n"
                  "PA0 again 1000, STAT 10\r\ninterrupts 1, PA1 left-aligned bb80\r\nshifted back 3000, less PA0 2000\r\n"
                  "scan of two: interrupts 2, last 3000, CTL0 120 RSQ0 100000 RSQ2 20 STAT 10\r\nGD32 ADC test finished\r\n"]),
    # The STM32F1's ADC under real STM32F103 firmware (P2IM's unit tests):
    # Arduino's analogRead polls EOC after SWSTART, returns ten bits and the
    # sketch prints volts of 5 ((1000 >> 2) * 5 / 1023 = 1.22); NuttX's driver starts each conversion by writing 1
    # to a set ADON and takes the sample in the EOC interrupt.
    "f103-arduino-adc": (os.path.join(P2IM_UNIT, "F103/ARDUINO-F103-ADC/ARDUINO-F103-ADC.elf"), None, None, 3_000_000,
                         ["1.22\r\n1.22\r\n"]),
    "f103-nuttx-adc": (os.path.join(P2IM_UNIT, "F103/NUTTX-F103-ADC/NUTTX-F103-ADC.elf"), None, None, 20_000_000,
                       ["Opening the ADC device: /dev/adc0\r\nSample:\r\n1: channel: 0 value: 1000\r\n"]),
    # The same two with the ADC's samples from the fuzz input ("source":
    # "fuzz": two bytes a sample, little-endian, twelve bits): the samples
    # the firmware prints are the input's, in order, and the run ends when
    # the input does. Arduino: 1000, 3000, 4095, then 0x2710 & 0xfff = 1808,
    # as volts of ten bits (750 * 5 / 1023 = 3.67). NuttX, given 100, 200,
    # ... 1600: its driver's set-up writes ADON three times over (each a
    # conversion nobody reads, taking 100 to 300), and the samples its
    # interrupt hands to the test start at 400.
    "f103-arduino-adc-fuzz": (os.path.join(P2IM_UNIT, "F103/ARDUINO-F103-ADC/ARDUINO-F103-ADC.elf"), None, None, 3_000_000,
                              ["1.22\r\n3.67\r\n5.00\r\n2.21\r\n"]),
    "f103-nuttx-adc-fuzz": (os.path.join(P2IM_UNIT, "F103/NUTTX-F103-ADC/NUTTX-F103-ADC.elf"), None, None, 20_000_000,
                            ["channel: 0 value: 400\r\n", "channel: 0 value: 500\r\n", "channel: 0 value: 600\r\n"]),
    # The F2/F4's ADC under STM32CubeF4's own examples (build_library.sh
    # stm32f4), from the image alone.
    "f4-adc-polling": (os.path.join(LIB, "stm32f4/adc_polling.elf"), None, None, 300_000, []),
    "f4-adc-interrupt": (os.path.join(LIB, "stm32f4/adc_interrupt.elf"), None, None, 300_000, []),
    "sam3-usart": (os.path.join(P2IM_UNIT, "SAM3X/SAM3-RIOT-USART/SAM3-RIOT-USART.elf"), SAM3_SVD, None, 300_000, SAM3_HELLO),
    "sam3-usart-image": (os.path.join(P2IM_UNIT, "SAM3X/SAM3-RIOT-USART/SAM3-RIOT-USART.bin"), None, None, 300_000, SAM3_HELLO),
    "sam3-usart-read": (os.path.join(P2IM_UNIT, "SAM3X/SAM3-RIOT-USART-Read/SAM3-RIOT-USART-Read.elf"), SAM3_SVD, None, 300_000,
                        ["main(): This is RIOT!"]),
    "sam3-gpio": (os.path.join(P2IM_UNIT, "SAM3X/SAM3-RIOT-GPIO/SAM3-RIOT-GPIO.elf"), SAM3_SVD, None, 300_000,
                  ["main(): This is RIOT!"]),
    "sam3-timer": (os.path.join(P2IM_UNIT, "SAM3X/SAM3-RIOT-TIMER/SAM3-RIOT-TIMER.elf"), SAM3_SVD, None, 30_000_000,
                   ["main(): This is RIOT!"]),
    "sam3-arduino-serial": (os.path.join(P2IM_UNIT, "SAM3X/ARDUINO-SAM3-Serial/ARDUINO-SAM3-Serial.elf"), SAM3_SVD, None,
                            1_000_000, ["0840"]),
    "sam3-arduino-gpio": (os.path.join(P2IM_UNIT, "SAM3X/ARDUINO-SAM3-GPIO/ARDUINO-SAM3-GPIO.elf"), SAM3_SVD, None, 300_000, []),
}


def sam3_usart(brgr, mr):
    """The UART as the firmware sets it up: BRGR (the baud rate is MCK /
    (16 * BRGR): 45 is 116667 baud of 84 MHz, RIOT's 115200; 546 is 9615,
    the Arduino sketch's 9600), MR, and the transmitter and receiver on."""
    def check(log, stop):
        acc, _ = mmio(log, 0x400E0800)
        w = {}
        for op, off, v in acc:
            if op == "w":
                w[off] = v
        ok = w.get(0x20) == brgr and w.get(0x04) == mr and w.get(0, 0) & 0x50 == 0x50
        return ok, f"UART BRGR {w.get(0x20)} MR {w.get(0x04):#x} CR {w.get(0, 0):#x}"
    return check


def f4_adc(interrupt):
    """STM32CubeF4's ADC_RegularConversion_Polling / _Interrupt on the
    STM324xG-EVAL: ADC3 (the page's third ADC, at 0x200) converts channel 7
    (SQR3 = 7), started by HAL_ADC_Start's SWSTART (CR2 bit 30) with ADON.
    Polling: HAL_ADC_PollForConversion sees EOC and HAL_ADC_GetValue reads
    DR once. Interrupt: continuous (CONT) with EOCIE, and
    HAL_ADC_ConvCpltCallback reads DR in the ADC's handler (exception 16 +
    18) every time. The value read is the model's for channel 7; that it
    is ADC3's DR, read once per EOC and nowhere else, is the HAL's doing."""
    def check(log, stop):
        acc, exc = mmio(log, 0x40012000)
        dr = [v for op, off, v in acc if op == "r" and off == 0x24C]
        other = [off for op, off, v in acc if off < 0x200]
        sq = [v for op, off, v in acc if op == "w" and off == 0x234]
        cr2 = [v for op, off, v in acc if op == "w" and off == 0x208]
        start = (0x40000003 if interrupt else 0x40000001) in cr2
        n = exc.count(34)
        sym = str(stop.get("symbol"))
        ok = (bool(dr) and set(dr) == {2345} and not other and sq[-1:] == [7] and start and "Error_Handler" not in sym
              and ((n - len(dr) in (0, 1) and len(dr) >= 3) if interrupt else (len(dr) == 1 and n == 0 and sym.startswith("main"))))
        return ok, f"ADC3 DR read {len(dr)} time(s) {sorted(set(dr))}, {n} ADC interrupts, SWSTART {start}, stop at {sym}"
    return check


def sam3_usart_read(text):
    """Console input through the UART: each byte read from RHR, in order,
    each in the UART's handler (exception 16 + 8)."""
    def check(log, stop):
        acc, exc = mmio(log, 0x400E0800)
        got = bytes(v for op, off, v in acc if op == "r" and off == 0x18).decode("latin-1")
        n = exc.count(24)
        return got == text and n == len(text), f"UART RHR read {got!r} in {n} interrupts"
    return check


def sam3_gpio(log, stop):
    """RIOT's gpio test: PC28 an output, set (SODR) and cleared (CODR) in
    turn; PB25 read (PIOB's PDSR) every round."""
    acc, _ = mmio(log, 0x400E0E00)
    c28 = [off for op, off, v in acc if op == "w" and off in (0x430, 0x434) and v == 1 << 28]
    turns = all(a != b for a, b in zip(c28, c28[1:]))
    reads = sum(1 for op, off, v in acc if op == "r" and off == 0x23C)
    ok = len(c28) >= 1000 and turns and reads >= 500
    return ok, f"PC28 switched {len(c28)} times, set and clear in turn: {turns}; PIOB read {reads} times"


def sam3_arduino_gpio(log, stop):
    """The Arduino sketch: pin 13 (PB27) made an output and driven low
    (pin 2, PB25, reads 0) every loop."""
    acc, _ = mmio(log, 0x400E1000)
    oer = sum(1 for op, off, v in acc if op == "w" and off == 0x10 and v == 1 << 27)
    codr = sum(1 for op, off, v in acc if op == "w" and off == 0x34 and v == 1 << 27)
    sodr = sum(1 for op, off, v in acc if op == "w" and off == 0x30 and v == 1 << 27)
    pdsr = [v for op, off, v in acc if op == "r" and off == 0x3C]
    ok = oer >= 500 and codr >= 500 and sodr == 0 and len(pdsr) >= 500 and not any(v & (1 << 25) for v in pdsr)
    return ok, f"PB27 output enabled {oer} times, cleared {codr}, set {sodr}; PB25 read {len(pdsr)} times"


def sam3_timer(log, stop):
    """RIOT's timer on TC0: BMR routing TIOA1 to XC0, channel 1 on MCK/2
    up to RC 21000 toggling TIOA1 (a rising edge every 84000 instructions:
    1 kHz of 84 MHz), channel 0 counting XC0; RB0 = 100 with its interrupt
    (exception 16 + 27) once, 100 * 84000 instructions after the last
    start of channel 1, and SR read with CPBS in the handler."""
    lines = [json.loads(x) for x in open(log)][1:] if os.path.exists(log) else []
    w = {}
    for x in lines:
        if x.get("op") == "w":
            w.setdefault(x["addr"] - 0x40080000, []).append((x["value"], x["t"]))
    ent = [x["t"] for x in lines if x.get("exc") == 43 and x.get("event") != "return"]
    sr = [x["value"] for x in lines if x.get("op") == "r" and x["addr"] == 0x40080020]
    start = w.get(0x40, [(None, 0)])[-1]
    vals = {k: [a for a, _ in v] for k, v in w.items()}
    ok = (vals.get(0xC4) == [2] and vals.get(0x04) == [0x8405] and vals.get(0x44) == [0xCC000] and vals.get(0x5C) == [21000]
          and vals.get(0x18) == [100] and start[0] == 5 and len(ent) == 1 and 0 <= ent[0] - (start[1] + 100 * 84000) <= 64
          and sr == [0x10008] and stop.get("kind") == "halt")
    return ok, (f"TC0 RC1 {vals.get(0x5C)}, RB0 {vals.get(0x18)}, interrupt at "
                f"{ent[0] - start[1] if ent else None} instructions after the start, SR {[hex(v) for v in sr]}")


def mmio(log, base):
    """An --mmio-log's accesses of the device at `base` as (op, offset,
    value) in order, and the exceptions entered, in order."""
    lines = [json.loads(x) for x in open(log)][1:] if os.path.exists(log) else []
    acc = [(x["op"], x["addr"] - base, x["value"]) for x in lines if "op" in x]
    exc = [x["exc"] for x in lines if "exc" in x and x.get("event") != "return"]
    return acc, exc


def k64_usart(log, stop):
    """RIOT's uart_init on UART0: SBR 32 and BRFA 18, which is 115200 baud
    of a 60 MHz module clock (60e6 / (16 * (32 + 18/32)) = 115163); TE,
    RE and RIE; then main returns into its endless loop (the ground
    truth's "main end", which the engine reports as a halt)."""
    acc, _ = mmio(log, 0x4006A000)
    w = {}
    for op, off, v in acc:
        if op == "w":
            w[off] = v
    ok = (w.get(0) == 0 and w.get(1) == 0x20 and w.get(0xA) == 0x12 and w.get(3) == 0x2C
          and stop.get("kind") == "halt" and (stop.get("symbol") or "").startswith("main+"))
    return ok, f"UART0 BDH {w.get(0)} BDL {w.get(1)} C4 {w.get(0xA)} C2 {w.get(3)}, stop {stop.get('kind')}"


def k64_usart_read(text):
    """Console input through UART0: each byte read from D, in order, each
    in the RX_TX handler (exception 16 + 31)."""
    def check(log, stop):
        acc, exc = mmio(log, 0x4006A000)
        got = bytes(v for op, off, v in acc if op == "r" and off == 7).decode("latin-1")
        n = exc.count(47)
        return got == text and n == len(text), f"UART0 D read {got!r} in {n} RX_TX interrupts"
    return check


def k64_gpio(log, stop):
    """RIOT's gpio test: PTB22 (the red LED, which board_init switches off
    with a first set) an output, set (PSOR) and cleared (PCOR) in turn by
    main's loop; PTC6 read (PDIR) every round."""
    acc, _ = mmio(log, 0x400FF000)
    b22 = [off for op, off, v in acc if op == "w" and off in (0x44, 0x48) and v == 1 << 22][1:]
    turns = all(a != b for a, b in zip(b22, b22[1:]))
    pddr = [v for op, off, v in acc if op == "w" and off == 0x54]
    reads = sum(1 for op, off, v in acc if op == "r" and off == 0x90)
    ok = len(b22) >= 1000 and turns and pddr and pddr[-1] & (1 << 22) and reads >= 500
    return ok, f"PTB22 switched {len(b22)} times, set and clear in turn: {turns}; PTC read {reads} times"


def k64_timer(log, stop):
    """RIOT's timer on the PIT: enabled (MCR's MDIS clear), channel 0 the
    prescaler at 60 MHz / 1000 - 1, channel 1 loaded with all ones and
    chained (TEN | CHN), no interrupt taken, main's end."""
    acc, exc = mmio(log, 0x40037000)
    w = {}
    for op, off, v in acc:
        if op == "w":
            w.setdefault(off, []).append(v)
    cval = [v for op, off, v in acc if op == "r" and off == 0x114]
    ok = (w.get(0, [None])[-1] == 1 and w.get(0x100) == [59999] and w.get(0x110) == [0xFFFFFFFF]
          and w.get(0x118, [None])[-1] == 5 and cval == [0xFFFFFFFF] and not [e for e in exc if e >= 16]
          and stop.get("kind") == "halt" and (stop.get("symbol") or "").startswith("main+"))
    return ok, (f"PIT MCR {w.get(0)}, LDVAL0 {w.get(0x100)}, TCTRL1 {w.get(0x118)}, CVAL1 read "
                f"{[hex(v) for v in cval]}, stop {stop.get('kind')}")


def tim_tick(base, psc, arr, exc, period, handlers):
    """A HAL_TimeBase_TIM's timer from --mmio-log: the HAL's HAL_InitTick
    programs it for 1 MHz (PSC: the timer clock it reads back from the
    RCC's tree, less one) and a 1 ms period (ARR 999); its update
    interrupt (exception `exc`) then comes every `period` instructions (one
    a cycle) and HAL_Delay waits on the ticks. What the check reads: (ok,
    the line)."""
    def check(log, stop):
        lines = [json.loads(x) for x in open(log)][1:] if os.path.exists(log) else []
        w = {(x["addr"] - base): x["value"] for x in lines if x.get("op") == "w"}
        ent = [x["t"] for x in lines if x.get("exc") == exc and x.get("event") != "return"]
        gaps = sorted({b - a for a, b in zip(ent[1:], ent[2:])})
        ok = (w.get(0x28) == psc and w.get(0x2c) == arr and len(ent) >= 10 and gaps
              and gaps[0] >= period - 10 and gaps[-1] <= period + 10 and (stop.get("symbol") or "").split("+")[0] in
              ("HAL_GetTick", "HAL_Delay", "main", "HAL_IncTick", "HAL_TIM_IRQHandler",
               "HAL_TIM_PeriodElapsedCallback") + handlers)
        return ok, (f"TIM PSC {w.get(0x28)} ARR {w.get(0x2c)}, {len(ent)} update interrupts, "
                    f"{gaps[0] if gaps else None}-{gaps[-1] if gaps else None} instructions apart")
    return check


# STM32CubeH7's HAL_TimeBase_TIM: TIM6 at the 200 MHz timer clock (PCLK1
# 100 MHz, APB1 divided, so doubled), exception 70 (TIM6_DAC).
timebase_tim = tim_tick(0x40001000, 199, 999, 70, 200_000, ("TIM6_DAC_IRQHandler",))


def leds(base, on, never, active_high=False):
    """A board's verdict LEDs from --mmio-log of their GPIO port: the pins
    switched on (active low, an EVAL board's: a BRR write, or BSRR's reset
    half; active high, a Nucleo's: BSRR's set half) must include `on` and
    none of `never`."""
    def check(log, stop):
        lines = [json.loads(x) for x in open(log)][1:] if os.path.exists(log) else []
        lit = set()
        for x in lines:
            if x.get("op") != "w":
                continue
            r, v = x["addr"] - base, x["value"]
            if active_high:
                bits = (v & 0xffff) if r == 0x18 else 0
            else:
                bits = v if r == 0x28 else (v >> 16) if r == 0x18 else 0
            lit |= {p for p in range(16) if bits >> p & 1}
        ok = set(on) <= lit and not (set(never) & lit)
        return ok, f"LEDs on: pins {sorted(lit)} (want {sorted(on)}, never {sorted(never)})"
    return check


# The examples' runs beyond the console: an --end-output marker (the
# example then idles), console input, an --mmio-log window and its check.
EXAMPLE_RUNS = {
    "h7-printf": {"end": "Test finished successfully. **"},
    "h7-uart-dma": {"end": "Example Finished", "console_in": "0123456789",
                    "shipped": os.path.join(ROOT, "machines", "nucleo-h743zi.json")},
    "h7-timebase": {"mmio_log": "0x40001000+0x400", "check": timebase_tim},
    # The example ends in an idle loop after its LEDs say how it went.
    "f0-uart-dma": {"console_in": "0123456789", "mmio_log": "0x48000c00+0x400", "check": leds(0x48000c00, (8, 9), (10,)),
                    "shipped": os.path.join(ROOT, "machines", "nucleo-f072rb.json")},
    "f0-timebase": {"mmio_log": "0x40001000+0x400",
                    "check": tim_tick(0x40001000, 47, 999, 33, 48_000, ("TIM6_DAC_IRQHandler",))},
    "l0-printf": {"end": "Test finished successfully. **"},
    "l0-lpuart-dma": {"console_in": "0123456789", "mmio_log": "0x50000c00+0x800",
                      "check": lambda log, stop: leds_l0(log, stop),
                      "shipped": os.path.join(ROOT, "machines", "nucleo-l073rz.json")},
    "l0-timebase": {"mmio_log": "0x40001000+0x400",
                    "check": tim_tick(0x40001000, 1, 999, 33, 2_000, ("TIM6_DAC_IRQHandler",))},
    "wb-printf": {"end": "Test finished successfully. **"},
    "wb-uart-dma": {"console_in": "0123456789", "mmio_log": "0x48000400+0x400",
                    "check": leds(0x48000400, (0,), (1,), active_high=True),
                    "shipped": os.path.join(ROOT, "machines", "nucleo-wb55rg.json")},
    # TIM17 (exception 16 + 26, TIM1_TRG_COM_TIM17) at 64 MHz.
    "wb-timebase": {"mmio_log": "0x40014800+0x400",
                    "check": tim_tick(0x40014800, 63, 999, 42, 64_000, ("TIM1_TRG_COM_TIM17_IRQHandler",))},
    "u5-printf": {"end": "Test finished successfully. **",
                  "shipped": os.path.join(ROOT, "machines", "nucleo-u575zi-q.json")},
    "u5-printf-image": {"end": "Test finished successfully. **", "cpu": "cortex-m33"},
    # TIM7 (exception 16 + 50) at 160 MHz.
    "u5-timebase": {"mmio_log": "0x40001400+0x400",
                    "check": tim_tick(0x40001400, 159, 999, 66, 160_000, ("TIM7_IRQHandler",))},
    "k64-usart": {"mmio_log": "0x4006a000+0x1000", "check": k64_usart,
                  "shipped": os.path.join(ROOT, "machines", "frdm-k64f.json"), "shipped_stop": "halt"},
    # From the image alone the core is the family's too (machine_file's
    # cpu_aliases: k64f, sam3x).
    "k64-usart-image": {"cpu": "cortex-m4"},
    "gd32-usart-timer": {"cpu": "cortex-m3", "console_in": "hello\n", "end": "\ntest finished\r\n"},
    "gd32-stripped": {"family": "gd32f1", "undetected": True, "cpu": "cortex-m3", "console_in": "hello\n", "end": "\ntest finished\r\n"},
    "f103-arduino-adc-fuzz": {"family": "stm32f1", "args": {"adc1": {"source": "fuzz"}}, "input": bytes.fromhex("e803b80bff0f1027")},
    "f103-nuttx-adc-fuzz": {"family": "stm32f1", "args": {"adc1": {"source": "fuzz"}},
                            "input": b"".join((100 * i).to_bytes(2, "little") for i in range(1, 17))},
    "f4-adc-polling": {"cpu": "cortex-m4", "args": {"adc1": {"channels": {"7": 2345}}}, "mmio_log": "0x40012000+0x400", "check": f4_adc(False)},
    "f4-adc-interrupt": {"cpu": "cortex-m4", "args": {"adc1": {"channels": {"7": 2345}}}, "mmio_log": "0x40012000+0x400", "check": f4_adc(True)},
    "gd32-adc": {"cpu": "cortex-m3", "end": "GD32 ADC test finished\r\n", "args": {"adc0": {"channels": {"0": 1000, "1": 3000}}}},
    "f103-arduino-adc": {"family": "stm32f1", "args": {"adc1": {"value": 1000}}},
    "f103-nuttx-adc": {"family": "stm32f1", "args": {"adc1": {"channels": {"0": 1000}}}},
    "sam3-usart-image": {"cpu": "cortex-m3"},
    "k64-usart-read": {"console_in": "0123456789", "mmio_log": "0x4006a000+0x1000",
                       "check": k64_usart_read("0123456789")},
    "k64-gpio": {"mmio_log": "0x400ff000+0x1000", "check": k64_gpio},
    "k64-timer": {"mmio_log": "0x40037000+0x1000", "check": k64_timer},
    "sam3-usart": {"mmio_log": "0x400e0800+0x140", "check": sam3_usart(45, 0x8C0),
                   "shipped": os.path.join(ROOT, "machines", "arduino-due.json"), "shipped_stop": "halt"},
    "sam3-usart-read": {"console_in": "0123456789", "mmio_log": "0x400e0800+0x140", "check": sam3_usart_read("0123456789")},
    "sam3-gpio": {"mmio_log": "0x400e0e00+0x800", "check": sam3_gpio},
    "sam3-timer": {"mmio_log": "0x40080000+0x100", "check": sam3_timer},
    "sam3-arduino-serial": {"console_in": "123\n", "mmio_log": "0x400e0800+0x140", "check": sam3_usart(546, 0x800)},
    "sam3-arduino-gpio": {"mmio_log": "0x400e1000+0x200", "check": sam3_arduino_gpio},
}


def leds_l0(log, stop):
    """STM32L073Z-EVAL's LEDs are on two ports: LED1/LED2 on GPIOE (PE4,
    PE5), LED3 on GPIOD (PD1), both in the one --mmio-log window."""
    ok_e, e = leds(0x50001000, (4, 5), ())(log, stop)
    ok_d, d = leds(0x50000c00, (), (1,))(log, stop)
    return ok_e and ok_d, f"GPIOE {e}; GPIOD {d}"


def usb_lowlevel(c):
    """dev_lowlevel's host: what the Linux usb core does to enumerate it
    (it answers no GET_STATUS or GET_CONFIGURATION: neither is asked),
    then two packets through its bulk loopback (EP1 OUT to EP2 IN)."""
    from ladybug import usbip as U
    r = {"steps": []}
    dl = c.devlist()
    r["devlist"] = [(d["vid"], d["pid"], d["interfaces"]) for d in dl]
    c.imp(dl[0]["busid"])
    port_reset = lambda: c.control(0x23, 3, 4, 1, 0)  # noqa: E731 - as vhci-hcd sends it
    for name, fn in (("port reset", port_reset), ("device (64)", lambda: U.get_descriptor(c, 1, 0, 64)),
                     ("port reset", port_reset), ("set address 2", lambda: c.control(0, 5, 2, 0, 0)),
                     ("device", lambda: U.get_descriptor(c, 1, 0, 18)),
                     ("configuration (9)", lambda: U.get_descriptor(c, 2, 0, 9)),
                     ("configuration", lambda: U.get_descriptor(c, 2, 0, 255)),
                     ("string 0", lambda: U.get_descriptor(c, 3, 0, 255)),
                     ("string 1", lambda: U.get_descriptor(c, 3, 1, 255, 0x409)),
                     ("set configuration 1", lambda: c.control(0, 9, 1, 0, 0))):
        st, v = fn()
        r["steps"].append((name, st, v if isinstance(v, int) else len(v)))
        if name == "string 1":
            r["product"] = U.string_of(v)
    r["echo"] = []
    for msg in (b"hello from the host", b"x" * 64):
        so, n = c.bulk_out(1, msg)
        si, back = c.bulk_in(2, 64)
        r["echo"].append((so, n, si, back == msg))
    return r


# The examples whose check is a USB host's session as well as the console:
# the session (on a USB/IP client), what it must give.
USB_SESSIONS = {
    "rp2040-usb": (usb_lowlevel, lambda r: r.get("devlist") == [(0, 1, [[255, 0, 0]])]
                   and all(s[1] == 0 for s in r.get("steps", [])) and r.get("product") == "Raspberry Pi"
                   and r.get("echo") == [(0, 19, 0, True), (0, 64, 0, True)]),
}


def jrun(lb, args, timeout=900):
    rc, out, err = proc.ladybug(lb, args + ["--json"], timeout)
    try:
        return rc, json.loads(out), err
    except ValueError:
        return rc, {"_bad": out[:300], "_err": err[-300:]}, err


def loop(lb, name, image, svd, budget, first, out, library, rounds):
    """The rehosting loop from `first`: one dict per round."""
    sv = ["--svd", svd] if svd else []
    machine = first
    hist = []
    for k in range(1, rounds + 1):
        d = os.path.join(out, f"r{k}")
        os.makedirs(d, exist_ok=True)
        rep = os.path.join(d, "report.json")
        rc, j, _ = jrun(lb, ["emu", "-M", machine, "--max-insns", str(budget), "--mmio-report", rep] + sv + [image])
        r = json.load(open(rep)) if os.path.exists(rep) else {}
        st = j.get("stop", {})
        hist.append({"round": k, "rc": rc, "stop": st.get("kind"), "symbol": st.get("symbol"),
                     "console": j.get("console", ""), "summary": r.get("summary") or {}, "added": []})
        nd = os.path.join(out, f"r{k + 1}")
        rc, sj, err = jrun(lb, ["scaffold", image, "--machine", machine, "--report", rep, "--out", nd, "--force"]
                           + sv + ([] if library else ["--no-library"]))
        if rc != 0:
            hist[-1]["error"] = f"scaffold exit {rc}: {err.strip()[-300:]}"
            break
        added = [(p.get("library") or os.path.basename(p.get("file") or "")) for p in sj.get("plugins", [])]
        hist[-1]["added"] = added
        if not added:
            break
        machine = os.path.join(nd, "machine.json")
    return hist


def target(lb, name, tmp, rounds):
    image, svd, budget, want, want_sym = TARGETS[name]
    out = os.path.join(tmp, name)
    t0 = time.time()
    # The same first machine for both loops: the memory map only
    # (--reached-only: no family models up front, M32 RE-4).
    rc, j, err = jrun(lb, ["scaffold", image, "--out", os.path.join(out, "r0"), "--force", "--reached-only"]
                      + (["--svd", svd] if svd else []))
    if rc != 0:
        return name, [(False, f"{name}: the first scaffold failed: exit {rc} {err.strip()[-300:]}")], 0
    first = os.path.join(out, "r0", "machine.json")
    stub = loop(lb, name, image, svd, budget, first, os.path.join(out, "stubs"), False, rounds)
    lib = loop(lb, name, image, svd, budget, first, os.path.join(out, "library"), True, rounds)
    s, l = stub[-1], lib[-1]
    ss, ls = s["summary"], l["summary"]
    res = []
    line = (f"{name}: stubs {len(stub)} round(s), sites {ss.get('sites')}, stuck {ss.get('stuck_polls')}, "
            f"console {len(s['console'])} B, stop {s['stop']} at {s['symbol']}; library {len(lib)} round(s), "
            f"sites {ls.get('sites')}, stuck {ls.get('stuck_polls')}, console {len(l['console'])} B, "
            f"stop {l['stop']} at {l['symbol']} (family {j.get('family')})")
    further = (ls.get("sites", 0) > ss.get("sites", 0) and ls.get("stuck_polls", 9) <= ss.get("stuck_polls", 0)
               and len(l["console"]) >= len(s["console"]))
    res.append((further and not l.get("error") and not s.get("error"), line + (f" -- {l.get('error') or s.get('error')}" if l.get("error") or s.get("error") else "")))
    first_line = l["console"].strip().splitlines()[0] if l["console"].strip() else ""
    if want:
        res.append((want in l["console"] and want not in s["console"],
                    f"{name}: the library's run prints {want!r} (stubs: {'also' if want in s['console'] else 'no'}): {first_line!r}"))
    if want_sym:
        res.append((want_sym in (l["symbol"] or ""), f"{name}: the library's run is in {l['symbol']} (want {want_sym})"))
    libs = sorted({a for r in lib for a in r["added"] if "." in a and not a.endswith(".lua")})
    res.append((bool(libs), f"{name}: library models wired: {', '.join(libs)}"))
    # M32 RE-4: scaffold's first round without --reached-only wires every
    # library model of the family; the loop from there gets as far, in as
    # many rounds at most.
    rc, fj, err = jrun(lb, ["scaffold", image, "--out", os.path.join(out, "f0"), "--force"]
                       + (["--svd", svd] if svd else []))
    fam_n = sum(1 for p in fj.get("plugins", []) if p.get("wired") == "family")
    fam = loop(lb, name, image, svd, budget, os.path.join(out, "f0", "machine.json"), os.path.join(out, "family"), True, rounds)
    f = fam[-1]
    ok = (rc == 0 and fam_n > 0 and len(fam) <= len(lib) and not f.get("error")
          and (not want or want in f["console"]) and (not want_sym or want_sym in (f["symbol"] or "")))
    res.append((ok, f"{name}: the first round with the family's {fam_n} library models: {len(fam)} round(s) "
                    f"(library loop: {len(lib)}), console {len(f['console'])} B, stop {f['stop']} at {f['symbol']}"
                    f"{', ' + f['error'] if f.get('error') else ''}"))
    return name, res, time.time() - t0


def usb_run(lb, mpath, image, budget, sock, fn, timeout=300):
    """emu of `image` exporting its USB device on `sock`, `fn(client)`
    against it: fn's result, the run's exit code, --json and stderr."""
    import subprocess
    sys.path.insert(0, os.path.join(ROOT, "python"))
    from ladybug import usbip as U
    p = subprocess.Popen(proc.timed([lb, "emu", "-M", mpath, "--max-insns", str(budget), "--json", image], timeout),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    c = U.Client(sock, 60)
    try:
        r = fn(c)
    except Exception as e:  # noqa: BLE001 - reported as the check's failure
        r = {"error": f"{type(e).__name__}: {e}"}
    finally:
        c.close()
    try:
        o, e = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        o, e = p.communicate()
    try:
        j = json.loads(o)
    except ValueError:
        j = {}
    return r, p.returncode, j, e


def example(lb, name, tmp):
    """An SDK example on scaffold's first round of its family: its console."""
    image, svd, rom, budget, want = EXAMPLES[name]
    t0 = time.time()
    out = os.path.join(tmp, name)
    fam = EXAMPLE_RUNS.get(name, {}).get("family")
    if EXAMPLE_RUNS.get(name, {}).get("undetected"):
        # The image alone names no family: scaffold must say so, not guess.
        rc, sj, err = jrun(lb, ["scaffold", image, "--out", out + "-alone", "--force"])
        if rc != 0 or sj.get("family") is not None or sj.get("plugins"):
            return name, [(False, f"{name}: without --family scaffold found family {sj.get('family')!r}, "
                                  f"{len(sj.get('plugins', []))} library models (exit {rc}); expected none")], time.time() - t0
    rc, sj, err = jrun(lb, ["scaffold", image, "--out", out, "--force"] + (["--svd", svd] if svd else [])
                       + (["--family", fam] if fam else []))
    mpath = os.path.join(out, "machine.json")
    if rc != 0 or not os.path.exists(mpath):
        return name, [(False, f"{name}: scaffold failed: exit {rc} {err.strip()[-300:]}")], time.time() - t0
    m = json.load(open(mpath))
    if rom:
        # The family's note: the boot ROM's region takes its file.
        for reg in m.get("memory", []):
            if reg.get("name") == "bootrom":
                reg["file"] = rom
    m.pop("unmapped", None)
    # A model's arguments the case sets (an ADC's channel values).
    for pname, pargs in EXAMPLE_RUNS.get(name, {}).get("args", {}).items():
        hit = [p for p in m.get("peripherals", []) if p.get("name") == pname]
        if not hit:
            return name, [(False, f"{name}: scaffold wired no peripheral {pname!r}")], time.time() - t0
        hit[0].setdefault("args", {}).update(pargs)
    sess = USB_SESSIONS.get(name)
    sock = f"@lb-library-{os.getpid()}-{name}"
    if sess:
        for p in m.get("peripherals", []):
            if p.get("model") == "usbctrl":
                p["usb"] = {"usbip": sock, "exit_on_detach": True}
    json.dump(m, open(mpath, "w"), indent=1)
    extra = EXAMPLE_RUNS.get(name, {})
    args = []
    if extra.get("end"):
        args += ["--end-output", extra["end"]]
    if extra.get("console_in"):
        cin = os.path.join(out, "console-in.txt")
        open(cin, "w").write(extra["console_in"])
        args += ["--console-in", cin]
    if extra.get("input") is not None:
        fin = os.path.join(out, "fuzz-input.bin")
        open(fin, "wb").write(extra["input"])
        args += ["--input", fin]
    log = os.path.join(out, "mmio.jsonl")
    if extra.get("mmio_log"):
        args += ["--mmio-log", log, "--mmio-log-range", extra["mmio_log"]]
    if sess:
        r, rc, j, err = usb_run(lb, mpath, image, budget, sock, sess[0])
    else:
        rc, j, err = jrun(lb, ["emu", "-M", mpath, "--max-insns", str(budget)] + args + [image])
    con = j.get("console", "")
    st = j.get("stop", {})
    missing = [w for w in want if w not in con]
    ok = rc == 0 and not missing and not st.get("fault")
    if extra.get("end"):
        ok = ok and st.get("kind") == "end_output"
    line = (f"{name}: {sj.get('family')} first round ({len(sj.get('plugins', []))} library models, cpus "
            f"{m.get('cpus', 1)}): {len(con)} B of console, stop {st.get('kind')} at {st.get('symbol')}"
            + (f"; missing {missing!r}" if missing else "") + (f"; {err.strip()[-200:]}" if rc != 0 else ""))
    if extra.get("check"):
        cok, cline = extra["check"](log, st)
        ok = ok and cok
        line += "; " + cline
    if extra.get("cpu"):
        # From the image alone: the family's core (PLAN.md M33 FT-7).
        ok = ok and m.get("cpu") == extra["cpu"]
        line += f"; cpu {m.get('cpu')}"
    if sj.get("family") == "stm32u5":
        # The family's map: no boot alias of flash at 0, SRAM4.
        mem = {r.get("name"): r for r in m.get("memory", [])}
        mok = "flash_alias" not in mem and mem.get("sram4", {}).get("base") == "0x28000000"
        ok = ok and mok
        line += f"; memory {', '.join(sorted(mem))}"
    if sj.get("family") == "stm32h7":
        # The family's map: ITCM at 0, where scaffold would otherwise put
        # an STM32's boot alias of flash (PLAN.md M33 FT-7).
        mem = {r.get("name"): r for r in m.get("memory", [])}
        mok = "flash_alias" not in mem and mem.get("itcm", {}).get("base") in ("0x0", "0x00000000")
        ok = ok and mok
        line += f"; memory {', '.join(sorted(mem))}"
    res = [(ok, line)]
    if extra.get("shipped"):
        # The same run on the board's machine file in machines/ (its own
        # --mmio-log, the same check).
        log2 = os.path.join(out, "mmio-shipped.jsonl")
        args2 = [log2 if x == log else x for x in args]
        rc2, j2, err2 = jrun(lb, ["emu", "-M", extra["shipped"], "--max-insns", str(budget)] + args2 + [image])
        con2 = j2.get("console", "")
        miss2 = [w for w in want if w not in con2]
        st2 = j2.get("stop", {})
        ok2 = (rc2 == 0 and not miss2 and not st2.get("fault")
               and st2.get("kind") == ("end_output" if extra.get("end") else extra.get("shipped_stop", "budget")))
        line2 = (f"{name}: on {os.path.relpath(extra['shipped'], ROOT)}: {len(con2)} B of console, stop "
                 f"{st2.get('kind')}" + (f"; missing {miss2!r}" if miss2 else "")
                 + (f"; {err2.strip()[-200:]}" if rc2 != 0 else ""))
        if extra.get("check"):
            cok2, cline2 = extra["check"](log2, st2)
            ok2 = ok2 and cok2
            line2 += "; " + cline2
        res.append((ok2, line2))
    if sess:
        ok = ok and sess[1](r)
        line += (f"; USB/IP: {r.get('devlist')}, {len(r.get('steps', []))} control transfers "
                 f"{[s[1] for s in r.get('steps', [])]}, product {r.get('product')!r}, echoes {r.get('echo')}"
                 + (f" -- {r['error']}" if r.get("error") else ""))
        res = [(ok, line)]
    return name, res, time.time() - t0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ladybug", required=True)
    ap.add_argument("--keep", help="keep the rounds' files here")
    ap.add_argument("--rounds", type=int, default=8)
    ap.add_argument("--only", help="comma-separated targets")
    a = ap.parse_args()
    lb = os.path.abspath(a.ladybug)
    r = proc.run([lb, "scaffold", "--help"], 60, text=True)
    if "--no-library" not in r.stdout:
        return proc.skip("library: this ladybug has no model library (before PLAN.md M28 RH-1): skipped")
    names = a.only.split(",") if a.only else list(TARGETS) + list(EXAMPLES)
    unknown = [n for n in names if n not in TARGETS and n not in EXAMPLES]
    if unknown:
        print(f"library: no target {', '.join(unknown)} (targets: {', '.join(list(TARGETS) + list(EXAMPLES))})")
        return 2
    missing = sorted({p for n in names for p in (TARGETS[n][:2] if n in TARGETS else EXAMPLES[n][:3])
                      if p and not os.path.exists(p)})
    if missing:
        return proc.skip(f"library: skipped (no {', '.join(os.path.relpath(p, ROOT) for p in missing)})")
    tmp = a.keep or tempfile.mkdtemp(prefix="lb-library-")
    os.makedirs(tmp, exist_ok=True)
    results = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(names)) as ex:
            for name, res, secs in ex.map(lambda n: target(lb, n, tmp, a.rounds) if n in TARGETS else example(lb, n, tmp),
                                          names):
                results.extend(res)
                print(f"  ({name}: {secs:.0f} s)")
    finally:
        if not a.keep:
            shutil.rmtree(tmp, ignore_errors=True)
    for ok, line in results:
        print(("ok    " if ok else "FAIL  ") + line)
    bad = sum(not ok for ok, _ in results)
    print(f"library: {len(results) - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
