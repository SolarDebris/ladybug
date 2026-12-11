#!/usr/bin/env bash
# The SDK examples that check the model library's models on the two bench
# parts (PLAN.md M32 RE-6; tests/firmware/library_check.py's examples),
# built unchanged from pinned sources. Neither part has a QEMU board: the
# reference is the console each example's source says it prints.
#
#   rp2040/multicore_runner.elf  pico-examples sdk-1.5.1 (BSD-3-Clause)
#                                multicore/multicore_runner: core 1 launched
#                                through the boot ROM's FIFO protocol, then
#                                given functions to run over the FIFOs
#   rp2040/multicore_fifo_irqs.elf   multicore/multicore_fifo_irqs: each core
#                                takes its own SIO FIFO interrupt
#   rp2040/hello_dma.elf         dma/hello_dma: a memory-to-memory copy
#   rp2040/dma_control_blocks.elf    dma/control_blocks: a control channel
#                                reprograms a data channel (ring, chain,
#                                IRQ_QUIET's null trigger) that writes the
#                                UART on its TX DREQ
#   rp2040/sniff_crc.elf         dma/sniff_crc: the sniffer's CRC-32
#   rp2040/pio_addition.elf      pio/addition: a PIO program adds by counting
#   rp2040/pio_spi_loopback.elf  pio/spi/spi_loopback: SPI in the four modes
#                                on PIO programs (side-set clock, autopush/
#                                autopull, MOSI read back as MISO)
#   rp2040/dev_lowlevel.elf      usb/device/dev_lowlevel: the SDK's own USB
#                                device driver (no TinyUSB), enumerated over
#                                USB/IP, a bulk loopback
#   rp2040/bootrom.bin           the B2 mask ROM (build_agent_bench.sh's),
#                                where both cores start
#
# And the STM32H7's (PLAN.md M33 FT-7): STM32CubeH7 v1.13.1's examples
# built as their STM32CubeIDE projects list them (the Release
# configuration: -Os, the project's sources, defines, startup file and
# linker script), unchanged but for UART_HyperTerminal_DMA's RAM, relinked
# from SRAM4 (its script says 128K; the H743 has 64K) into the AXI SRAM. QEMU has no H7 board either:
#
#   stm32h7/uart_printf.elf      STM32H743I-EVAL UART/UART_Printf: printf
#                                on USART1 after the 400 MHz clock tree
#   stm32h7/uart_dma.elf         STM32H743I-EVAL UART/UART_HyperTerminal_DMA:
#                                USART1 through DMA1 and DMAMUX1, ten
#                                characters received and sent back
#   stm32h7/timebase_tim.elf     NUCLEO-H743ZI HAL/HAL_TimeBase_TIM: the HAL
#                                tick from TIM6's interrupt, an LED toggled
#                                by HAL_Delay
#   stm32h7/STM32H743x.svd       cmsis-svd-data's (ST, Apache-2.0)
#
# The example files come from STM32CubeH7 at its commit one by one
# (firmware/library/stm32h7/SHA256SUMS pins each), the HAL, CMSIS device
# and BSP submodules as the commit's tarballs.
#
# And the Cortex-M0/M0+ families' (PLAN.md M33 FT-7), each built unchanged
# as its SW4STM32 project lists it (STM32CubeF0/L0 have no STM32CubeIDE
# projects: -Os, the project's sources, defines, startup file and linker
# script), from the Cube's commit file by file (firmware/library/FAM/
# SHA256SUMS) and its submodules' tarballs, as the H7's:
#
#   stm32f0/uart_dma.elf         STM32CubeF0 v1.12.0 STM32072B_EVAL
#                                UART/UART_HyperTerminal_DMA: USART2 through
#                                DMA1 channels 4 and 5, ten characters
#                                received and sent back
#   stm32f0/timebase_tim.elf     STM32F070RB-Nucleo HAL/HAL_TimeBase_TIM: the
#                                HAL tick from TIM6's interrupt
#   stm32f0/STM32F072x.svd       cmsis-svd-data's
#   stm32l0/uart_printf.elf      STM32CubeL0 v1.12.4 STM32L073Z-EVAL
#                                UART/UART_Printf: printf on USART2 from MSI
#   stm32l0/lpuart_dma.elf       UART/UART_LowPower_HyperTerminal_DMA: LPUART1
#                                through DMA1 channels 2 and 3 (CSELR), ten
#                                characters received and sent back
#   stm32l0/timebase_tim.elf     NUCLEO-L053R8 HAL/HAL_TimeBase_TIM: the HAL
#                                tick from TIM6's interrupt
#   stm32l0/STM32L0x3.svd        cmsis-svd-data's
#
# And the STM32WB's (PLAN.md M33 FT-7): STM32CubeWB v1.25.0's
# P-NUCLEO-WB55.Nucleo examples built unchanged as their STM32CubeIDE
# projects list them (the Release configuration), from the Cube's commit
# file by file and its submodules' tarballs, as the others:
#
#   stm32wb/uart_printf.elf      UART/UART_Printf: printf on USART1 after
#                                the 64 MHz clock tree
#   stm32wb/uart_dma.elf         UART/UART_HyperTerminal_DMA: USART1 through
#                                DMA1 and DMAMUX1, ten characters received
#                                and sent back
#   stm32wb/timebase_tim.elf     HAL/HAL_TimeBase_TIM: the HAL tick from
#                                TIM17's interrupt
#   stm32wb/STM32WB55_CM4.svd    ST's own (modm-io/cmsis-svd-stm32's copy,
#                                Apache-2.0): cmsis-svd-data has no WB
#
# And the STM32U5's (PLAN.md M33 FT-7): STM32CubeU5 v1.9.0's examples the
# same way (no TrustZone: the projects' non-secure configuration):
#
#   stm32u5/uart_printf.elf      STM32U575I-EV UART/UART_Printf: printf on
#                                USART1 after the SMPS supply, range 1 and
#                                the 160 MHz clock tree, ICACHE on
#   stm32u5/timebase_tim.elf     NUCLEO-U575ZI-Q HAL/HAL_TimeBase_TIM: the
#                                HAL tick from TIM7's interrupt
#   stm32u5/STM32U575.svd        cmsis-svd-data's
#
# And the Kinetis K64F's (PLAN.md M33 FT-7), whose images are the P2IM
# unit tests' already in firmware/images/fuzzware (fetch.sh): only the SVD.
#
#   k64f/MK64F12.svd             cmsis-svd-data's (NXP's)
#   sam3x/ATSAM3X8E.svd          cmsis-svd-data's (Atmel's), for the SAM3X
#   stm32f4/adc_polling.elf      STM32CubeF4 v1.28.1 (BSD-3-Clause), STM324xG_EVAL
#                                ADC/ADC_RegularConversion_Polling: ADC3's
#                                channel 7 once, HAL_ADC_PollForConversion
#   stm32f4/adc_interrupt.elf    ADC/ADC_RegularConversion_Interrupt: the
#                                same continuously, HAL_ADC_ConvCpltCallback
#   gd32f1/usart_timer.elf       GigaDevice's GD32F10x standard peripheral
#                                library (BSD-3-Clause; the files of
#                                CommunityGD32Cores/gd32-pio-spl-package in
#                                library/gd32f1/SHA256SUMS), its startup
#                                file and SystemInit at 108 MHz, under
#                                ladybug's own library/gd32f1/usart_timer.c
#                                (the package has no examples): USART0,
#                                TIMER1 against SysTick, a pin
#   gd32f1/adc.elf               the same under library/gd32f1/adc.c: ADC0's
#                                calibration and software-triggered
#                                conversions, a scanned group of two
#   gd32f1/usart_timer_stripped.elf  usart_timer.c built -DPLAIN (no part
#                                name in its text) and stripped: an image
#                                scaffold cannot recognise by family
#                                (SHA256SUMS also pins the library's can,
#                                fmc, i2c, pmu and spi headers, which no
#                                image compiles: the manifest's register
#                                comparisons with ST's are against them)
#
#   firmware/build_library.sh           build them
#   firmware/build_library.sh --verify  only check what is present
#
# The SDK, its toolchain (the Arm GNU Toolchain 14.2.rel1) and the boot
# ROM are build_agent_bench.sh's, from the same pins; pico-examples is
# pinned here by SHA-256. Downloads go to DL (default
# firmware/images/dl/library; the bench's stay in dl/agent-bench), the
# builds to WORK (default $TMPDIR/ladybug-library); the images land in
# firmware/images/library/ (git-ignored). Paths are mapped out of the debug
# information, so two builds in different directories give the same bytes.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
DEST="$IMG/library"
SRCDIR="$HERE/library"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-library}"
DL="${DL:-$IMG/dl/library}"
BENCH_DL="${BENCH_DL:-$IMG/dl/agent-bench}"
TOOLS="${TOOLS:-$IMG/_tools}"

ARMGCC_VER=14.2.rel1
ARMGCC_SHA=62a63b981fe391a9cbad7ef51b17e49aeaa3e7b0d029b36ca1e9c3b2a9b78823
PICO_TAG=1.5.1
PICO_SHA=95f5e522be3919e36a47975ffd3b208c38880c14468bd489ac672cfe3cec803c
EXAMPLES_TAG=sdk-1.5.1
EXAMPLES_SHA=ddb7c1cab45e494e2f7cce767de7e972a3f1781f7e845882b6c5cdb203fd99f2
BOOTROM_SHA=3a3c4c617d83bc9b910a6fa7bfdffa11ce26ff89370271d861507be821cc49aa  # b2.elf

# What the builds give (two clean builds, the same bytes): the example's
# CMake target, its image's SHA-256.
RP2040_EXAMPLES=(
    "multicore_runner 3299522ac2cb9bf2ddbf36a87811e688a6f2f4827c806d84dc9552848d497cf4"
    "multicore_fifo_irqs 1ac0cf628a3ebeec7991220114dec5082a9c806007b3bfbc09ceb845494617ae"
    "hello_dma 9b5a6bf9d7d88a2ef67fe24b5855eddacc8b7538d3eee5e5098f565489f051a5"
    "dma_control_blocks b065a2a10a74860ff88966767604670ad84fda31cb5b1f615d53270a62d948d3"
    "sniff_crc 5bea4fac0467f7b185fd1e89eeab88c85c79016dc4efdcc66f2ea51f9981f8c3"
    "pio_addition 035e08499eb08b62415416cde715d8c8b36accd4723b17252f06d120c43f3e19"
    "pio_spi_loopback adf9535802ce5825edc5fb40c44c92d3315f1b0e64a12a380964a0fa35350141"
    "dev_lowlevel 0fd47e72f9a05ee19c70db9ecbcacfac4ef4c8502d06679c50f988977a50806d"
)
BOOTROM_BIN_SHA=9c19b46f068c21f90d200c514faad4a0d5cecfc978f155b8c9d25cb6bc2efd81

CUBEH7_COMMIT=4a358b8aad71369e1af744ad54e28235c578882f   # STM32CubeH7 v1.13.1
# The submodules at that commit: path, repository, commit, tarball SHA-256.
CUBEH7_SUBS=(
    "Drivers/STM32H7xx_HAL_Driver stm32h7xx_hal_driver 65e5c7e40456f4d76d79f972738a16cb3a17762c 7e7671284043532cbe6bc3deebad1e1bb48ff5bd487abc268abe622107c99230"
    "Drivers/CMSIS/Device/ST/STM32H7xx cmsis_device_h7 277b283ad9ab79ea85ee42920e371b019d7defb0 29a9e511f8173baf853127b01849a15231f7c2033da708dbf177f06bba5587ee"
    "Drivers/BSP/STM32H743I-EVAL stm32h743i-eval-bsp 28b6d55893e5565d68b33a5f9d6b7d7bc7c4ec87 f5f1d6cc89f92216bafa2bd060366656fca2c5e318e4d6ddbfc6d0c06bd08c04"
    "Drivers/BSP/STM32H7xx_Nucleo stm32h7xx-nucleo-bsp 5186a1cd73efcf92f78b098961ff098fb87e5eef c5f7762fd8ca491d66e3319be3970f950ba733653996beef6e3cc7aaceb901d3"
    "Drivers/BSP/Components/Common stm32-bsp-common 736c320f2b2b7367c852c152dc1f2a3c047b804c e744d4c2daabca9ab43bcd0d86577e26bb42aa342474e8084bbbfa103ae3704b"
    "Drivers/BSP/Components/mfxstm32l152 stm32-mfxstm32l152 38470b68f3610f39901c5f695065b0ab21569f79 8204bc128a8da4de1c37f9d371dbabaaee0dc10bcea9cc5a06c2d4bd539b60be"
)
SVD_COMMIT=c65f8551e57c770344d229dcaa0bf838fa29aff4      # cmsis-svd-data (build_agent_trial.sh's)
H743_SVD_SHA=0f1be8e6cce6ab944ff21c10beeb168ac4d50dc9fd11a67cf47eae7402d86503
# What the builds give: the example's name, its image's SHA-256.
STM32H7_EXAMPLES=(
    "uart_printf a75f6744bc875691e751e2885f051533d12c9cbcf74a135a1a3f005ea4fef770"
    "uart_dma 4f5f4ca7ce77f8985256d12712d5f605ffd3366fa8f5a6d25280e304a0629cf0"
    "timebase_tim 40a87754c343f762db547eeedbf4807a001832f4673eb9fc3bd4ee8fa73682e4"
)

CUBEF0_COMMIT=693b250128d3505fe0ecf00c6271e2fa1d38f74f   # STM32CubeF0 v1.12.0
CUBEF0_SUBS=(
    "Drivers/STM32F0xx_HAL_Driver stm32f0xx_hal_driver 524eba1a193e76e16d5a7c250468c5e0ee719df5 19d3b3ace8ea207299a7deeafb1745cf4f8e53ac0db8e12b5db8d16466e500f1"
    "Drivers/CMSIS/Device/ST/STM32F0xx cmsis_device_f0 f6fbbfcdc80797779a7a1eec87f1002516ef0483 cb8744632efce52c93b575af4dec46b135b47363c01be7ff325ae12e0b879dad"
    "Drivers/BSP/STM32072B_EVAL stm32072b-eval-bsp d3a849c73328e52f454432f1b99e263a2d7ff10b d55ea03df854c642b17886eb66e54ebe701fb732372ef1a0849ac2dbbe9f380b"
    "Drivers/BSP/STM32F0xx-Nucleo stm32f0xx-nucleo-bsp 9c947f2311227fab2c158350d541ad7ad29cce3d 55d1415047a436152308bd0f60ba79cdcb3cd151a5ed55c567aece2c37a09087"
    "Drivers/BSP/Components/Common stm32-bsp-common 1e18c5afdf1f5971a35c8e2f88b6a21e5568ed92 2e28df69d846bdd9382740cb5fc3a85419375d5c50a95b3f4f0921cf4cb97ad5"
)
F072_SVD_SHA=bb0cad0349ecec817277dadbfb45697041dd8d01cef06e546bbdc9ee0d70c148
STM32F0_EXAMPLES=(
    "uart_dma 3584e22fd195c5bd84a666252ba41576993d5170aa065e5dfee3ecb1da815686"
    "timebase_tim ca81fc8faba84eafc0f93afb6c55766e2b460b96c9927f934b9a6e46c09bb7ac"
)

CUBEL0_COMMIT=55f74a2b83d86dba63ca4da9a978b677a63a16a1   # STM32CubeL0 v1.12.4
CUBEL0_SUBS=(
    "Drivers/STM32L0xx_HAL_Driver stm32l0xx_hal_driver 9f614d91f5a4aa094a86c7ee3ca9292e8492f2c0 7e7845dd54466e02254aaad781612f5c024717b85a24d004368f902abb6ea86d"
    "Drivers/CMSIS/Device/ST/STM32L0xx cmsis_device_l0 7b7ae8cd71437331e1d7824f157d00c7bb4a5044 5f329930708f646549aa7f3b10c0dc0b6ebaee4addf427f10df4372c3779dee3"
    "Drivers/BSP/STM32L073Z_EVAL stm32l073z-eval-bsp ae7ff92a64b51c8927393bae1a00cee92797db3f cdd90bbf977282684a316315ea84c1248044df66de3860dbb8d703e22f043051"
    "Drivers/BSP/STM32L0xx_Nucleo stm32l0xx-nucleo-bsp f33840797523ff2fc9f3eeaf944f3cc96fe64500 7200816890d4fea03b05f4ca8ef83f3ffb76ffa84244813b51ac568347815c0f"
    "Drivers/BSP/Components/Common stm32-bsp-common defdf38cdc32c81daa9486d5b4b56358b6645c80 b68ae42e03f89a81a1e47852150fba4f24b1098a29eee229a341b80d9990cba3"
    "Drivers/BSP/Components/mfxstm32l152 stm32-mfxstm32l152 d597607ed4cfebbe2931f4422423f829b12b979d 9834f3161ed7956a9da77aa7cc7b5ae7d52b58c875320d4db3d570ff8f9ca487"
)
L0X3_SVD_SHA=e01ece3aabc8a3c5a99d69c76db4a3c41054a2345f98b8c2e910c0862b153be0
STM32L0_EXAMPLES=(
    "uart_printf 38abfe44352e1eb0385aa76e6b967de934169bc1c14bd7a3daab580074129cbb"
    "lpuart_dma 8bde2885a9dd94cef450e969f716eb93d6420dbfc3c1d49460a9a4964a4dd61d"
    "timebase_tim 4d7e38ec1004c24c9a1159aeef699c61c9c53c365887a364aa2bde53be1f90e3"
)

CUBEWB_COMMIT=30b9c8a589b231ea648c81d80fd0cf1ab92472b9   # STM32CubeWB v1.25.0
CUBEWB_SUBS=(
    "Drivers/STM32WBxx_HAL_Driver stm32wbxx_hal_driver 6d4bac1990af2325c2158cb87d3a639d3b7c4c07 fff64ce1e25ad5f6069dc714189f34d8cbcdc257f84ca27151a034e3b9e016ce"
    "Drivers/CMSIS/Device/ST/STM32WBxx cmsis_device_wb 05abd6a79e6529765bd10a08cc74553dae7f5da6 79895d54147a4a44d691fb9bb6cbbae61fd686dfc5ba70f5611e60a2d13b9c80"
    "Drivers/BSP/P-NUCLEO-WB55.Nucleo p-nucleo-wb55-nucleo-bsp ab57f80fa23df7c551953c43f30c3e48b0c606b4 2631673228cb24e271f10968a461cac2dca5c6fb779891b582b8807e2181a665"
)
# ST's own SVD (cmsis-svd-data has none for the WB): modm-io/cmsis-svd-stm32.
CUBEF4_COMMIT=83778d5c95cb01695c7facbf095db3ab445532ea   # STM32CubeF4 v1.28.1
CUBEF4_SUBS=(
    "Drivers/STM32F4xx_HAL_Driver stm32f4xx_hal_driver c2e1406d7ea4b73aa42b98ddeb75a8670b1a5a16 a78844548d362a8548935f877201b3deafad9aac93fc4815bc3c2fa20f99dc02"
    "Drivers/CMSIS/Device/ST/STM32F4xx cmsis_device_f4 5f41fb29d22773896c780052bf61e47fc924d524 7b70f5e3613eac5472426b206765620aa4192d96df1f21a3a5d84ea999f70c41"
    "Drivers/BSP/STM324xG_EVAL stm324xg-eval-bsp 12af24189f7dc85fd0338a797cb3c4b6c18d44b0 e6c8d09c4091733028a83d2d394355395993f8508c834e7530a2c036370e3526"
    "Drivers/BSP/Components/Common stm32-bsp-common 1e18c5afdf1f5971a35c8e2f88b6a21e5568ed92 2e28df69d846bdd9382740cb5fc3a85419375d5c50a95b3f4f0921cf4cb97ad5"
    "Drivers/BSP/Components/stmpe811 stm32-stmpe811 9ef6302330ad54468210bbb8e2e9b502c9558bb8 cd97bd7224ce6c93c1909b1238723f5f41b36853d5f8ad8bf64681ab6ff886f8"
)
STM32F4_EXAMPLES=(
    "adc_polling 76222b243e739f2592400351d4ef91d827a62f84da96b58ac980b7a94c54c790"
    "adc_interrupt bf54794dc2ccb2de9b7fb450fbc84a90d73cb27d8dc4ce91711bb53b92f3485c"
)
GD32SPL_COMMIT=431ebdea002f24af68b61d18c2111d451b4d4dc7  # CommunityGD32Cores/gd32-pio-spl-package
GD32F1_EXAMPLES=(
    "usart_timer 009f633f7e2978768ced2b57887923a209076661273fc04446d99756b36e5a5d"
    "adc d90be7e0d8ec563ff858610db587e47c5965a2ccd920d0ce2662950a3f6f2586"
    "usart_timer_stripped c74f87734576dd2026184e9a39d1991ef8a940b10338d3902a3be2308ef69e1a"
)
STSVD_COMMIT=e79021accd49bf19bd0b16065f5471fb073ff3ac
WB55_SVD_SHA=cc5d40a8f9fa55398078609561b92b51d405d219a67ff951c8f2c6b6803d7b5a
STM32WB_EXAMPLES=(
    "uart_printf 14a7ce6bdbf5519e9793f7843d79eeddb0e1cac2a1a527a473999cba332a2582"
    "uart_dma f41b7d1a6e9bcdec79a939649053bb7c29e3e693f730097fe7bbf9817a47f1d3"
    "timebase_tim 367ab7f662d405fb13d8fdbea41719fb7ac6422f44a87dfec6a7f12de47fabbd"
)

CUBEU5_COMMIT=d88042df24f16799957c24f00c2b234c9e306188   # STM32CubeU5 v1.9.0
CUBEU5_SUBS=(
    "Drivers/STM32U5xx_HAL_Driver stm32u5xx_hal_driver 2552682ee5a0d6f826a6435750fc9267be65868b bfec36e28f032d0c1742a94b1f1a3567b98f5a28750b2d37c19c749471322d21"
    "Drivers/CMSIS/Device/ST/STM32U5xx cmsis_device_u5 624374fa1e21ca195d6f2102ac0caaa50d0ea4c8 2acf79a2ae6a6773a2213ca61117febda7054c19682bf26b0b98ba5bd87b6354"
    "Drivers/BSP/STM32U575I-EV stm32u575i-ev-bsp 83d8fb77a80a4c6d458f37f6ec10471ba95ddc96 42b80e8deefbaab4dbbfb663b670a2804df3575d9c3a8f572d129ffcfc06c4a8"
    "Drivers/BSP/STM32U5xx_Nucleo stm32u5xx-nucleo-bsp ed50f1d2d4940e4efe23104027b8008ce79037f5 bc69b0ec838df2347f912363e086ecf293a99a551fab0cb894dbdedb1abb4997"
)
U575_SVD_SHA=2e45c70a3387a46a07092b145301e7bee3e95480377e67e252db6bf4ecfd701a
MK64F12_SVD_SHA=d5d9b9a41078bad4f3ccb60c01f2e97e86e29f7b4a8ba55336792eee00e63ca8
SAM3X8E_SVD_SHA=2728aba33ba97df5c250a4aaf31b77a478f8ad499bb0a36c0e74679168ad6db4
STM32U5_EXAMPLES=(
    "uart_printf 9aa4cf04faee364b8b6bcf2d0f369baa625d438fecf26bb6e1e3dcd64b52b8a3"
    "timebase_tim c843c629c995f0949d9cf7dffd7fb3f91a03f38302a44237c268d0cfd35927f0"
)

say() { printf '==> %s\n' "$*" >&2; }

fetch() {
    local url="$1" sum="$2" dest="$3"
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    say "download $(basename "$dest")"
    mkdir -p "$(dirname "$dest")"
    curl -fL --retry 3 -o "$dest.part" "$url"
    if ! echo "$sum  $dest.part" | sha256sum -c --status; then
        echo "SHA-256 mismatch for $url" >&2
        sha256sum "$dest.part" >&2
        rm -f "$dest.part"
        return 1
    fi
    mv "$dest.part" "$dest"
}

check() {
    local sum="$1" f="$2"
    [[ -f "$f" ]] || { echo "missing: $f" >&2; return 1; }
    [[ -n "$sum" ]] || { say "$(basename "$f"): $(sha256sum "$f" | cut -d' ' -f1) (no pinned hash yet)"; return 0; }
    echo "$sum  $f" | sha256sum -c --status || { echo "$(basename "$f") is not the pinned build:" >&2; sha256sum "$f" >&2; return 1; }
}

# A tarball into $WORK/src/NAME, its one top directory renamed to NAME.
unpack() {
    local tarball="$1" name="$2"
    local d="$WORK/src/$name"
    rm -rf "$d" "$d.tmp"; mkdir -p "$d.tmp"
    tar -xf "$tarball" -C "$d.tmp"
    mv "$d.tmp/$(ls "$d.tmp" | head -1)" "$d"
    rmdir "$d.tmp"
    echo "$d"
}

verify() {
    local e
    for e in "${RP2040_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/rp2040/$1.elf"
    done
    check "$BOOTROM_BIN_SHA" "$DEST/rp2040/bootrom.bin"
    for e in "${STM32H7_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/stm32h7/$1.elf"
    done
    check "$H743_SVD_SHA" "$DEST/stm32h7/STM32H743x.svd"
    for e in "${STM32F0_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/stm32f0/$1.elf"
    done
    check "$F072_SVD_SHA" "$DEST/stm32f0/STM32F072x.svd"
    for e in "${STM32L0_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/stm32l0/$1.elf"
    done
    check "$L0X3_SVD_SHA" "$DEST/stm32l0/STM32L0x3.svd"
    for e in "${STM32WB_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/stm32wb/$1.elf"
    done
    check "$WB55_SVD_SHA" "$DEST/stm32wb/STM32WB55_CM4.svd"
    for e in "${STM32U5_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/stm32u5/$1.elf"
    done
    check "$U575_SVD_SHA" "$DEST/stm32u5/STM32U575.svd"
    check "$MK64F12_SVD_SHA" "$DEST/k64f/MK64F12.svd"
    check "$SAM3X8E_SVD_SHA" "$DEST/sam3x/ATSAM3X8E.svd"
    for e in "${STM32F4_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/stm32f4/$1.elf"
    done
    for e in "${GD32F1_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/gd32f1/$1.elf"
    done
}

arm_toolchain() {
    local t="$TOOLS/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi"
    if [[ ! -x "$t/bin/arm-none-eabi-gcc" ]]; then
        fetch "https://developer.arm.com/-/media/Files/downloads/gnu/$ARMGCC_VER/binrel/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz" \
            "$ARMGCC_SHA" "$IMG/dl/armgcc/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz"
        mkdir -p "$TOOLS"
        say "unpack the Arm toolchain"
        tar -xf "$IMG/dl/armgcc/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz" -C "$TOOLS"
    fi
    echo "$t"
}

build_rp2040() {
    local tc; tc="$(arm_toolchain)" || exit 1
    fetch "https://github.com/raspberrypi/pico-sdk/archive/refs/tags/$PICO_TAG.tar.gz" "$PICO_SHA" "$BENCH_DL/pico-sdk-$PICO_TAG.tar.gz"
    fetch "https://github.com/raspberrypi/pico-examples/archive/refs/tags/$EXAMPLES_TAG.tar.gz" "$EXAMPLES_SHA" "$DL/pico-examples-$EXAMPLES_TAG.tar.gz"
    fetch "https://github.com/raspberrypi/pico-bootrom-rp2040/releases/download/b2/b2.elf" "$BOOTROM_SHA" "$BENCH_DL/rp2040-bootrom-b2.elf"
    local sdk ex
    sdk="$(unpack "$BENCH_DL/pico-sdk-$PICO_TAG.tar.gz" pico-sdk)"
    ex="$(unpack "$DL/pico-examples-$EXAMPLES_TAG.tar.gz" pico-examples)"
    local b="$WORK/build/rp2040"
    rm -rf "$b"; mkdir -p "$WORK/build"
    # CFLAGS/ASMFLAGS add to the SDK toolchain file's flags.
    local map="-ffile-prefix-map=$WORK=. -ffile-prefix-map=$SRCDIR=."
    PICO_SDK_PATH="$sdk" PICO_TOOLCHAIN_PATH="$tc" PATH="$tc/bin:$PATH" \
        CFLAGS="$map" CXXFLAGS="$map" ASMFLAGS="$map" \
        cmake -G Ninja -S "$SRCDIR/rp2040" -B "$b" -DPICO_BOARD=pico -DCMAKE_BUILD_TYPE=Release \
        -DPICO_EXAMPLES_PATH="$ex" >"$b.log" 2>&1 \
        || { tail -30 "$b.log" >&2; return 1; }
    # pioasm, a host tool the SDK builds, asks for a CMake older than 4 allows.
    CMAKE_POLICY_VERSION_MINIMUM=3.5 PATH="$tc/bin:$PATH" ninja -C "$b" >>"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
    mkdir -p "$DEST/rp2040"
    local e n s
    for e in "${RP2040_EXAMPLES[@]}"; do
        set -- $e
        n="$1"
        cp "$b/$n/$n.elf" "$DEST/rp2040/$n.elf"
        # boot2's checksummed assembly goes through a temporary file whose
        # random name (ccXXXXXX.o) is a FILE symbol: drop it.
        for s in $("$tc/bin/arm-none-eabi-readelf" -sW "$b/$n/$n.elf" | awk '$4 == "FILE" && $8 ~ /^cc[A-Za-z0-9]+\.o$/ {print $8}'); do
            "$tc/bin/arm-none-eabi-objcopy" --strip-symbol="$s" "$DEST/rp2040/$n.elf"
        done
    done
    "$tc/bin/arm-none-eabi-objcopy" -O binary "$BENCH_DL/rp2040-bootrom-b2.elf" "$DEST/rp2040/bootrom.bin"
    cp "$sdk/src/rp2040/hardware_regs/rp2040.svd" "$DEST/rp2040/rp2040.svd"
}

# STM32CubeH7's tree as the projects see it: the commit's files the
# examples use, each pinned in SHA256SUMS, and the submodules' tarballs.
cubeh7_tree() {
    local t="$WORK/src/cubeh7" e p sum
    rm -rf "$t"; mkdir -p "$t"
    while read -r sum p; do
        fetch "https://raw.githubusercontent.com/STMicroelectronics/STM32CubeH7/$CUBEH7_COMMIT/$p" "$sum" "$DL/stm32h7/cubeh7/$p"
        mkdir -p "$t/$(dirname "$p")"
        cp "$DL/stm32h7/cubeh7/$p" "$t/$p"
    done < "$SRCDIR/stm32h7/SHA256SUMS"
    for e in "${CUBEH7_SUBS[@]}"; do
        set -- $e
        fetch "https://codeload.github.com/STMicroelectronics/$2/tar.gz/$3" "$4" "$DL/stm32h7/$2-$3.tar.gz"
        mkdir -p "$t/$1"
        tar -xf "$DL/stm32h7/$2-$3.tar.gz" -C "$t/$1" --strip-components=1
    done
    echo "$t"
}

# One example as its STM32CubeIDE project's Release configuration builds
# it: the toolchain, the tree, the example's name, its project directory,
# the board's defines, the BSP's directory, then its sources (Src/ and
# STM32CubeIDE/ ones in the project, the rest in the tree).
build_h7_example() {
    local tc="$1" t="$2" name="$3" dir="$4" board="$5" bsp="$6"; shift 6
    local pj="$t/Projects/$dir" b="$WORK/build/stm32h7/$name"
    rm -rf "$b"; mkdir -p "$b"
    local mcu=(-mcpu=cortex-m7 -mfpu=fpv5-d16 -mfloat-abi=hard -mthumb)
    local cflags=("${mcu[@]}" -std=gnu11 -Os -ffunction-sections -fdata-sections -Wall --specs=nano.specs
        -DUSE_HAL_DRIVER -DSTM32H743xx -DUSE_PWR_LDO_SUPPLY $board
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$pj/Inc" -I"$t/Drivers/BSP/Components/Common" -I"$t/Drivers/BSP/$bsp"
        -I"$t/Drivers/CMSIS/Device/ST/STM32H7xx/Include" -I"$t/Drivers/CMSIS/Include"
        -I"$t/Drivers/STM32H7xx_HAL_Driver/Inc")
    local objs=() f src o
    for f in "$@" STM32CubeIDE/Example/User/syscalls.c STM32CubeIDE/Example/User/sysmem.c; do
        case "$f" in
            Src/*|STM32CubeIDE/*) src="$pj/$f" ;;
            *) src="$t/$f" ;;
        esac
        o="$b/$(basename "${f%.*}").o"
        "$tc/bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$src" -o "$o"
        objs+=("$o")
    done
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -x assembler-with-cpp -c \
        "$pj/STM32CubeIDE/Example/Startup/startup_stm32h743xihx.s" -o "$b/startup.o"
    # UART_HyperTerminal_DMA's linker script gives SRAM4 128 KiB (the H743
    # has 64, RM0433 2.3.2): its stack would start at 0x38020000, past
    # SRAM4's end. Its RAM goes to the AXI SRAM instead, which DMA1 also
    # reaches (PLAN.md M33 FT-7); the other projects' scripts are used as
    # they are.
    sed -e 's/ORIGIN = 0x38000000,   LENGTH = 128K/ORIGIN = 0x24000000,   LENGTH = 512K/' \
        "$pj/STM32CubeIDE/STM32H743XIHX_FLASH.ld" > "$b/link.ld"
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -T "$b/link.ld" \
        --specs=nosys.specs --specs=nano.specs -static -Wl,--gc-sections -Wl,--build-id=none \
        -Wl,--no-warn-rwx-segments -Wl,-Map="$b/$name.map" "$b/startup.o" "${objs[@]}" \
        -Wl,--start-group -lc -lm -Wl,--end-group -o "$b/$name.elf"
    cp "$b/$name.elf" "$DEST/stm32h7/$name.elf"
}

build_stm32h7() {
    # `|| exit`: bash drops -e inside $(...), so a failed sha256 check
    # there would not stop the build.
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(cubeh7_tree)" || exit 1
    mkdir -p "$DEST/stm32h7"
    local hal=Drivers/STM32H7xx_HAL_Driver/Src/stm32h7xx_hal
    local core=("$hal.c" "${hal}_adc.c" "${hal}_adc_ex.c" "${hal}_cortex.c" "${hal}_dma.c")
    local rest=("${hal}_exti.c" "${hal}_gpio.c" "${hal}_i2c.c" "${hal}_i2c_ex.c" "${hal}_pwr.c" "${hal}_pwr_ex.c"
        "${hal}_rcc.c" "${hal}_rcc_ex.c")
    local uart=("${hal}_uart.c" "${hal}_uart_ex.c")
    local eval=(Drivers/BSP/Components/mfxstm32l152/mfxstm32l152.c Drivers/BSP/Components/mfxstm32l152/mfxstm32l152_reg.c
        Drivers/BSP/STM32H743I-EVAL/stm32h743i_eval.c Drivers/BSP/STM32H743I-EVAL/stm32h743i_eval_bus.c
        Drivers/BSP/STM32H743I-EVAL/stm32h743i_eval_io.c)
    build_h7_example "$tc" "$t" uart_printf STM32H743I-EVAL/Examples/UART/UART_Printf -DUSE_STM32H743I_EVAL STM32H743I-EVAL \
        Src/system_stm32h7xx.c "${core[@]}" "${rest[@]}" "${uart[@]}" Src/main.c Src/stm32h7xx_hal_msp.c Src/stm32h7xx_it.c "${eval[@]}"
    build_h7_example "$tc" "$t" uart_dma STM32H743I-EVAL/Examples/UART/UART_HyperTerminal_DMA "-DUSE_STM32H743I_EVAL -DUSE_IOEXPANDER" STM32H743I-EVAL \
        Src/system_stm32h7xx.c "${core[@]}" "${rest[@]}" "${uart[@]}" Src/main.c Src/stm32h7xx_hal_msp.c Src/stm32h7xx_it.c "${eval[@]}"
    build_h7_example "$tc" "$t" timebase_tim NUCLEO-H743ZI/Examples/HAL/HAL_TimeBase_TIM -DUSE_STM32H7XX_NUCLEO_144_MB1364 STM32H7xx_Nucleo \
        Src/system_stm32h7xx.c "${core[@]}" "${hal}_dma_ex.c" "${rest[@]}" "${hal}_tim.c" "${hal}_tim_ex.c" "${uart[@]}" \
        Src/main.c Src/stm32h7xx_hal_timebase_tim.c Src/stm32h7xx_it.c Drivers/BSP/STM32H7xx_Nucleo/stm32h7xx_nucleo.c
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/STMicro/STM32H743x.svd" "$H743_SVD_SHA" "$DL/stm32h7/STM32H743x.svd"
    cp "$DL/stm32h7/STM32H743x.svd" "$DEST/stm32h7/STM32H743x.svd"
    "$tc/bin/arm-none-eabi-size" "$DEST"/stm32h7/*.elf >&2
}

# A Cube tree for the Cortex-M0/M0+ families (PLAN.md M33 FT-7, the F0 and
# L0): the repository, its commit, the family's directory (its
# SHA256SUMS in firmware/library/FAM/ pins each file), then the
# submodules ("path repository commit tarball-sha256").
cube_tree() {
    local repo="$1" commit="$2" fam="$3"; shift 3
    local t="$WORK/src/$fam" e p sum
    rm -rf "$t"; mkdir -p "$t"
    while read -r sum p; do
        fetch "https://raw.githubusercontent.com/STMicroelectronics/$repo/$commit/$p" "$sum" "$DL/$fam/cube/$p"
        mkdir -p "$t/$(dirname "$p")"
        cp "$DL/$fam/cube/$p" "$t/$p"
    done < "$SRCDIR/$fam/SHA256SUMS"
    for e in "$@"; do
        set -- $e
        fetch "https://codeload.github.com/STMicroelectronics/$2/tar.gz/$3" "$4" "$DL/$fam/$2-$3.tar.gz"
        mkdir -p "$t/$1"
        tar -xf "$DL/$fam/$2-$3.tar.gz" -C "$t/$1" --strip-components=1
    done
    echo "$t"
}

# One example as its SW4STM32 project builds it (the projects of
# STM32CubeF0/L0 have no STM32CubeIDE ones): the toolchain, the tree, the
# family's directory, the example's name, its project directory, the CPU,
# the defines, the BSP's directory, the linker script (in SW4STM32/), the
# startup file, then its sources (Src/ and SW4STM32/ ones in the project,
# the rest in the tree). -Os, as the projects' optimisation setting.
build_m0_example() {
    local tc="$1" t="$2" fam="$3" name="$4" dir="$5" cpu="$6" defs="$7" bsp="$8" ld="$9" start="${10}"; shift 10
    local pj="$t/Projects/$dir" b="$WORK/build/$fam/$name"
    rm -rf "$b"; mkdir -p "$b"
    local mcu=(-mcpu="$cpu" -mthumb -mfloat-abi=soft)
    local up; up="$(echo "${fam:5:2}" | tr a-z A-Z)"
    local cflags=("${mcu[@]}" -std=gnu11 -Os -ffunction-sections -fdata-sections -Wall --specs=nano.specs
        -DUSE_HAL_DRIVER $defs
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$pj/Inc" -I"$t/Drivers/BSP/Components/Common" -I"$t/Drivers/BSP/$bsp"
        -I"$t/Drivers/CMSIS/Device/ST/STM32${up}xx/Include" -I"$t/Drivers/CMSIS/Include"
        -I"$t/Drivers/STM32${up}xx_HAL_Driver/Inc")
    local objs=() f src o
    for f in "$@"; do
        case "$f" in
            Src/*|SW4STM32/*) src="$pj/$f" ;;
            *) src="$t/$f" ;;
        esac
        o="$b/$(basename "${f%.*}").o"
        "$tc/bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$src" -o "$o"
        objs+=("$o")
    done
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -x assembler-with-cpp -c "$pj/SW4STM32/$start" -o "$b/startup.o"
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -T "$pj/SW4STM32/$ld" \
        --specs=nosys.specs --specs=nano.specs -static -Wl,--gc-sections -Wl,--build-id=none \
        -Wl,--no-warn-rwx-segments -Wl,-Map="$b/$name.map" "$b/startup.o" "${objs[@]}" \
        -Wl,--start-group -lc -lm -Wl,--end-group -o "$b/$name.elf"
    mkdir -p "$DEST/$fam"
    cp "$b/$name.elf" "$DEST/$fam/$name.elf"
}

build_stm32f0() {
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(cube_tree STM32CubeF0 "$CUBEF0_COMMIT" stm32f0 "${CUBEF0_SUBS[@]}")" || exit 1
    local hal=Drivers/STM32F0xx_HAL_Driver/Src/stm32f0xx_hal
    local pj=STM32072B_EVAL/Examples/UART/UART_HyperTerminal_DMA
    build_m0_example "$tc" "$t" stm32f0 uart_dma "$pj" cortex-m0 "-DSTM32F072xB -DUSE_STM32072B_EVAL" STM32072B_EVAL \
        STM32072B_EVAL/STM32F072VBTx_FLASH.ld startup_stm32f072xb.s \
        Src/system_stm32f0xx.c "$hal.c" "${hal}_cortex.c" "${hal}_dma.c" "${hal}_gpio.c" "${hal}_rcc.c" "${hal}_rcc_ex.c" \
        "${hal}_uart.c" "${hal}_uart_ex.c" SW4STM32/syscalls.c Src/main.c Src/stm32f0xx_hal_msp.c Src/stm32f0xx_it.c \
        Drivers/BSP/STM32072B_EVAL/stm32072b_eval.c
    pj=STM32F070RB-Nucleo/Examples/HAL/HAL_TimeBase_TIM
    build_m0_example "$tc" "$t" stm32f0 timebase_tim "$pj" cortex-m0 "-DSTM32F070xB -DUSE_STM32F0XX_NUCLEO" STM32F0xx-Nucleo \
        STM32F070RB-Nucleo/STM32F070RBTx_FLASH.ld startup_stm32f070xb.s \
        Drivers/BSP/STM32F0xx-Nucleo/stm32f0xx_nucleo.c "${hal}_cortex.c" Src/stm32f0xx_hal_timebase_tim.c "${hal}_rcc.c" \
        Src/stm32f0xx_it.c "$hal.c" "${hal}_pwr.c" "${hal}_tim.c" Src/main.c "${hal}_pwr_ex.c" Src/system_stm32f0xx.c \
        "${hal}_tim_ex.c" "${hal}_gpio.c" "${hal}_dma.c"
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/STMicro/STM32F072x.svd" "$F072_SVD_SHA" "$DL/stm32f0/STM32F072x.svd"
    cp "$DL/stm32f0/STM32F072x.svd" "$DEST/stm32f0/STM32F072x.svd"
    "$tc/bin/arm-none-eabi-size" "$DEST"/stm32f0/*.elf >&2
}

build_stm32l0() {
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(cube_tree STM32CubeL0 "$CUBEL0_COMMIT" stm32l0 "${CUBEL0_SUBS[@]}")" || exit 1
    local hal=Drivers/STM32L0xx_HAL_Driver/Src/stm32l0xx_hal
    local uart=(Src/system_stm32l0xx.c "$hal.c" "${hal}_cortex.c" "${hal}_dma.c" "${hal}_gpio.c" "${hal}_rcc.c" "${hal}_rcc_ex.c"
        "${hal}_uart.c" "${hal}_uart_ex.c")
    local pj=STM32L073Z-EVAL/Examples/UART/UART_Printf
    build_m0_example "$tc" "$t" stm32l0 uart_printf "$pj" cortex-m0plus "-DSTM32L073xx -DUSE_STM32L073Z_EVAL" STM32L073Z_EVAL \
        STM32L073Z_EVAL/STM32L073VZ_FLASH.ld startup_stm32l073xx.s \
        "${uart[@]}" SW4STM32/syscalls.c Src/main.c Src/stm32l0xx_hal_msp.c Src/stm32l0xx_it.c Drivers/BSP/STM32L073Z_EVAL/stm32l073z_eval.c
    pj=STM32L073Z-EVAL/Examples/UART/UART_LowPower_HyperTerminal_DMA
    build_m0_example "$tc" "$t" stm32l0 lpuart_dma "$pj" cortex-m0plus "-DSTM32L073xx -DUSE_STM32L073Z_EVAL" STM32L073Z_EVAL \
        STM32L073Z_EVAL/STM32L073VZ_FLASH.ld startup_stm32l073xx.s \
        "${uart[@]}" Src/main.c Src/stm32l0xx_hal_msp.c Src/stm32l0xx_it.c Drivers/BSP/STM32L073Z_EVAL/stm32l073z_eval.c
    pj=NUCLEO-L053R8/Examples/HAL/HAL_TimeBase_TIM
    build_m0_example "$tc" "$t" stm32l0 timebase_tim "$pj" cortex-m0plus "-DSTM32L053xx -DUSE_STM32L0XX_NUCLEO" STM32L0xx_Nucleo \
        STM32L053R8_NUCLEO/STM32L053R8Tx_FLASH.ld startup_stm32l053xx.s \
        "${hal}_tim.c" "${hal}_rcc.c" "${hal}_flash_ex.c" Src/system_stm32l0xx.c "$hal.c" "${hal}_dma.c" "${hal}_pwr_ex.c" \
        "${hal}_rcc_ex.c" "${hal}_gpio.c" Drivers/BSP/STM32L0xx_Nucleo/stm32l0xx_nucleo.c "${hal}_tim_ex.c" "${hal}_spi.c" \
        "${hal}_adc_ex.c" Src/main.c Src/stm32l0xx_hal_timebase_tim.c Src/stm32l0xx_hal_msp.c "${hal}_adc.c" Src/stm32l0xx_it.c \
        "${hal}_cortex.c" "${hal}_flash.c" "${hal}_pwr.c"
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/STMicro/STM32L0x3.svd" "$L0X3_SVD_SHA" "$DL/stm32l0/STM32L0x3.svd"
    cp "$DL/stm32l0/STM32L0x3.svd" "$DEST/stm32l0/STM32L0x3.svd"
    "$tc/bin/arm-none-eabi-size" "$DEST"/stm32l0/*.elf >&2
}

# One example as its STM32CubeIDE project's Release configuration builds
# it, for the Cubes whose projects keep their files in STM32CubeIDE/
# Application/ (the WB's and the U5's; PLAN.md M33 FT-7): the toolchain,
# the tree, the family's directory, the example's name, its project
# directory, the CPU's flags, the defines, the BSP directories (under
# Drivers/BSP), the linker script (in STM32CubeIDE/), the startup file,
# then its sources (Src/ ones in the project, the rest in the tree; the
# project's syscalls.c and sysmem.c are added). -Os, as the projects'.
build_cubeide_example() {
    local tc="$1" t="$2" fam="$3" name="$4" dir="$5" cpu="$6" defs="$7" bsps="$8" ld="$9" start="${10}"; shift 10
    local pj="$t/Projects/$dir" b="$WORK/build/$fam/$name"
    rm -rf "$b"; mkdir -p "$b"
    local mcu=($cpu -mthumb)
    local up; up="$(echo "${fam:5:2}" | tr a-z A-Z)"
    local cflags=("${mcu[@]}" -std=gnu11 -Os -ffunction-sections -fdata-sections -Wall --specs=nano.specs
        -DUSE_HAL_DRIVER $defs
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$pj/Inc" -I"$t/Drivers/CMSIS/Device/ST/STM32${up}xx/Include" -I"$t/Drivers/CMSIS/Include"
        -I"$t/Drivers/STM32${up}xx_HAL_Driver/Inc" -I"$t/Drivers/STM32${up}xx_HAL_Driver/Inc/Legacy")
    local objs=() f src o
    for f in $bsps; do cflags+=(-I"$t/Drivers/BSP/$f"); done
    for f in "$@" STM32CubeIDE/${CUBEIDE_APP:-Application}/User/syscalls.c STM32CubeIDE/${CUBEIDE_APP:-Application}/User/sysmem.c; do
        case "$f" in
            Src/*|STM32CubeIDE/*) src="$pj/$f" ;;
            *) src="$t/$f" ;;
        esac
        o="$b/$(basename "${f%.*}").o"
        "$tc/bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$src" -o "$o"
        objs+=("$o")
    done
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -x assembler-with-cpp -c \
        "$pj/STM32CubeIDE/${CUBEIDE_APP:-Application}/Startup/$start" -o "$b/startup.o"
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -T "$pj/STM32CubeIDE/$ld" \
        --specs=nosys.specs --specs=nano.specs -static -Wl,--gc-sections -Wl,--build-id=none \
        -Wl,--no-warn-rwx-segments -Wl,-Map="$b/$name.map" "$b/startup.o" "${objs[@]}" \
        -Wl,--start-group -lc -lm -Wl,--end-group -o "$b/$name.elf"
    mkdir -p "$DEST/$fam"
    cp "$b/$name.elf" "$DEST/$fam/$name.elf"
}

build_stm32wb() {
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(cube_tree STM32CubeWB "$CUBEWB_COMMIT" stm32wb "${CUBEWB_SUBS[@]}")" || exit 1
    local hal=Drivers/STM32WBxx_HAL_Driver/Src/stm32wbxx_hal
    local cpu="-mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard"
    local core=(Drivers/BSP/P-NUCLEO-WB55.Nucleo/stm32wbxx_nucleo.c "$hal.c" "${hal}_cortex.c" "${hal}_dma.c" "${hal}_dma_ex.c"
        "${hal}_exti.c" "${hal}_flash.c" "${hal}_flash_ex.c" "${hal}_gpio.c" "${hal}_hsem.c" "${hal}_pwr.c" "${hal}_pwr_ex.c"
        "${hal}_rcc.c" "${hal}_rcc_ex.c" "${hal}_tim.c" "${hal}_tim_ex.c")
    local app=(Src/main.c Src/stm32wbxx_hal_msp.c Src/stm32wbxx_it.c Src/system_stm32wbxx.c)
    local d=P-NUCLEO-WB55.Nucleo/Examples
    build_cubeide_example "$tc" "$t" stm32wb uart_printf "$d/UART/UART_Printf" "$cpu" -DSTM32WB55xx P-NUCLEO-WB55.Nucleo \
        STM32WB55RGVX_FLASH.ld startup_stm32wb55rgvx.s "${core[@]}" "${hal}_uart.c" "${hal}_uart_ex.c" "${app[@]}"
    build_cubeide_example "$tc" "$t" stm32wb uart_dma "$d/UART/UART_HyperTerminal_DMA" "$cpu" -DSTM32WB55xx P-NUCLEO-WB55.Nucleo \
        STM32WB55RGVX_FLASH.ld startup_stm32wb55rgvx.s "${core[@]}" "${hal}_uart.c" "${hal}_uart_ex.c" "${app[@]}"
    build_cubeide_example "$tc" "$t" stm32wb timebase_tim "$d/HAL/HAL_TimeBase_TIM" "$cpu" -DSTM32WB55xx P-NUCLEO-WB55.Nucleo \
        STM32WB55RGVX_FLASH.ld startup_stm32wb55rgvx.s "${core[@]}" "${app[@]}" Src/stm32wbxx_hal_timebase_tim.c
    fetch "https://raw.githubusercontent.com/modm-io/cmsis-svd-stm32/$STSVD_COMMIT/stm32wb/STM32WB55_CM4.svd" "$WB55_SVD_SHA" "$DL/stm32wb/STM32WB55_CM4.svd"
    cp "$DL/stm32wb/STM32WB55_CM4.svd" "$DEST/stm32wb/STM32WB55_CM4.svd"
    "$tc/bin/arm-none-eabi-size" "$DEST"/stm32wb/*.elf >&2
}

build_stm32u5() {
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(cube_tree STM32CubeU5 "$CUBEU5_COMMIT" stm32u5 "${CUBEU5_SUBS[@]}")" || exit 1
    local hal=Drivers/STM32U5xx_HAL_Driver/Src/stm32u5xx_hal
    local cpu="-mcpu=cortex-m33 -mfpu=fpv5-sp-d16 -mfloat-abi=hard"
    local core=("$hal.c" "${hal}_cortex.c" "${hal}_dma.c" "${hal}_dma_ex.c" "${hal}_exti.c" "${hal}_flash.c" "${hal}_flash_ex.c"
        "${hal}_gpio.c" "${hal}_gtzc.c" "${hal}_i2c.c" "${hal}_i2c_ex.c" "${hal}_icache.c" "${hal}_pwr.c" "${hal}_pwr_ex.c"
        "${hal}_rcc.c" "${hal}_rcc_ex.c" "${hal}_tim.c" "${hal}_tim_ex.c")
    local app=(Src/main.c Src/stm32u5xx_hal_msp.c Src/stm32u5xx_it.c Src/system_stm32u5xx.c)
    build_cubeide_example "$tc" "$t" stm32u5 uart_printf STM32U575I-EV/Examples/UART/UART_Printf "$cpu" -DSTM32U575xx STM32U575I-EV \
        STM32U575AIIXQ_FLASH.ld startup_stm32u575aiixq.s Drivers/BSP/STM32U575I-EV/stm32u575i_eval.c "${core[@]}" \
        "${hal}_uart.c" "${hal}_uart_ex.c" "${app[@]}"
    build_cubeide_example "$tc" "$t" stm32u5 timebase_tim NUCLEO-U575ZI-Q/Examples/HAL/HAL_TimeBase_TIM "$cpu" -DSTM32U575xx STM32U5xx_Nucleo \
        STM32U575ZITXQ_FLASH.ld startup_stm32u575zitxq.s Drivers/BSP/STM32U5xx_Nucleo/stm32u5xx_nucleo.c "${core[@]}" \
        "${app[@]}" Src/stm32u5xx_hal_timebase_tim.c
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/STMicro/STM32U575.svd" "$U575_SVD_SHA" "$DL/stm32u5/STM32U575.svd"
    cp "$DL/stm32u5/STM32U575.svd" "$DEST/stm32u5/STM32U575.svd"
    "$tc/bin/arm-none-eabi-size" "$DEST"/stm32u5/*.elf >&2
}

build_k64f() {
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/Freescale/MK64F12.svd" "$MK64F12_SVD_SHA" "$DL/k64f/MK64F12.svd"
    mkdir -p "$DEST/k64f"
    cp "$DL/k64f/MK64F12.svd" "$DEST/k64f/MK64F12.svd"
}

build_sam3x() {
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/Atmel/ATSAM3X8E.svd" "$SAM3X8E_SVD_SHA" "$DL/sam3x/ATSAM3X8E.svd"
    mkdir -p "$DEST/sam3x"
    cp "$DL/sam3x/ATSAM3X8E.svd" "$DEST/sam3x/ATSAM3X8E.svd"
}

# STM32CubeF4's two ADC examples for the STM324xG-EVAL (an STM32F407IG),
# as their STM32CubeIDE projects (whose sources are under Example/, not
# Application/).
build_stm32f4() {
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(cube_tree STM32CubeF4 "$CUBEF4_COMMIT" stm32f4 "${CUBEF4_SUBS[@]}")" || exit 1
    local hal=Drivers/STM32F4xx_HAL_Driver/Src/stm32f4xx_hal
    local cpu="-mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard"
    local core=(Drivers/BSP/STM324xG_EVAL/stm324xg_eval.c "$hal.c" "${hal}_adc.c" "${hal}_adc_ex.c" "${hal}_cortex.c" "${hal}_dma.c"
        "${hal}_dma_ex.c" "${hal}_flash.c" "${hal}_flash_ex.c" "${hal}_gpio.c" "${hal}_i2c.c" "${hal}_i2c_ex.c" "${hal}_pwr.c"
        "${hal}_pwr_ex.c" "${hal}_rcc.c" "${hal}_rcc_ex.c" "${hal}_sram.c" "${hal}_uart.c" "${hal}_usart.c" "${hal}_spi.c"
        Drivers/STM32F4xx_HAL_Driver/Src/stm32f4xx_ll_fsmc.c)
    local app=(Src/main.c Src/stm32f4xx_hal_msp.c Src/stm32f4xx_it.c Src/system_stm32f4xx.c)
    local d=STM324xG_EVAL/Examples/ADC
    CUBEIDE_APP=Example build_cubeide_example "$tc" "$t" stm32f4 adc_polling "$d/ADC_RegularConversion_Polling" "$cpu" -DSTM32F407xx \
        STM324xG_EVAL STM32F407IGHX_FLASH.ld startup_stm32f407ighx.s "${core[@]}" "${app[@]}"
    CUBEIDE_APP=Example build_cubeide_example "$tc" "$t" stm32f4 adc_interrupt "$d/ADC_RegularConversion_Interrupt" "$cpu" -DSTM32F407xx \
        STM324xG_EVAL STM32F407IGHX_FLASH.ld startup_stm32f407ighx.s "${core[@]}" "${app[@]}"
    "$tc/bin/arm-none-eabi-size" "$DEST"/stm32f4/*.elf >&2
}

# GigaDevice's standard peripheral library for the GD32F10x as the
# PlatformIO package carries it (pinned files, firmware/library/gd32f1/
# SHA256SUMS), with ladybug's own applications from $SRCDIR/gd32f1: the
# package has no examples. A GD32F103xB (GD32F10X_MD).
gd32_tree() {
    local t="$WORK/src/gd32f1" sum p
    rm -rf "$t"; mkdir -p "$t"
    while read -r sum p; do
        fetch "https://raw.githubusercontent.com/CommunityGD32Cores/gd32-pio-spl-package/$GD32SPL_COMMIT/$p" "$sum" "$DL/gd32f1/spl/$p"
        cp "$DL/gd32f1/spl/$p" "$t/$(basename "$p")"
    done < "$SRCDIR/gd32f1/SHA256SUMS"
    echo "$t"
}

build_gd32f1() {
    local tc; tc="$(arm_toolchain)" || exit 1
    local t; t="$(gd32_tree)" || exit 1
    local mcu=(-mcpu=cortex-m3 -mthumb -mfloat-abi=soft) name f o
    local cflags=("${mcu[@]}" -std=gnu11 -Os -ffunction-sections -fdata-sections -Wall --specs=nano.specs
        -DGD32F10X_MD -DUSE_STDPERIPH_DRIVER -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. -I"$SRCDIR/gd32f1" -I"$t")
    for name in usart_timer adc; do
        local b="$WORK/build/gd32f1/$name" objs=()
        rm -rf "$b"; mkdir -p "$b"
        for f in "$SRCDIR/gd32f1/$name.c" "$t"/system_gd32f10x.c "$t"/gd32f10x_*.c; do
            o="$b/$(basename "${f%.*}").o"
            "$tc/bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
            objs+=("$o")
        done
        "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -x assembler-with-cpp -c "$t/startup_gd32f10x_md.S" -o "$b/startup.o"
        "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -T "$SRCDIR/gd32f1/gd32f103xb.ld" \
            --specs=nosys.specs --specs=nano.specs -static -Wl,--gc-sections -Wl,--build-id=none \
            -Wl,--no-warn-rwx-segments -Wl,-Map="$b/$name.map" "$b/startup.o" "${objs[@]}" \
            -Wl,--start-group -lc -lm -Wl,--end-group -o "$b/$name.elf"
        mkdir -p "$DEST/gd32f1"
        cp "$b/$name.elf" "$DEST/gd32f1/$name.elf"
    done
    # The same without the part's name in its text or a symbol table: what
    # scaffold cannot recognise by family.
    local b="$WORK/build/gd32f1/plain" objs=()
    rm -rf "$b"; mkdir -p "$b"
    for f in "$SRCDIR/gd32f1/usart_timer.c" "$t"/system_gd32f10x.c "$t"/gd32f10x_*.c; do
        o="$b/$(basename "${f%.*}").o"
        "$tc/bin/arm-none-eabi-gcc" "${cflags[@]}" -DPLAIN -c "$f" -o "$o"
        objs+=("$o")
    done
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -x assembler-with-cpp -c "$t/startup_gd32f10x_md.S" -o "$b/startup.o"
    "$tc/bin/arm-none-eabi-gcc" "${mcu[@]}" -T "$SRCDIR/gd32f1/gd32f103xb.ld" \
        --specs=nosys.specs --specs=nano.specs -static -Wl,--gc-sections -Wl,--build-id=none \
        -Wl,--no-warn-rwx-segments "$b/startup.o" "${objs[@]}" -Wl,--start-group -lc -lm -Wl,--end-group -o "$b/plain.elf"
    "$tc/bin/arm-none-eabi-strip" -o "$DEST/gd32f1/usart_timer_stripped.elf" "$b/plain.elf"
    "$tc/bin/arm-none-eabi-size" "$DEST"/gd32f1/*.elf >&2
}

case "${1:-}" in
    --verify) verify ;;
    "") build_rp2040; build_stm32h7; build_stm32f0; build_stm32l0; build_stm32wb; build_stm32u5; build_k64f; build_sam3x; build_gd32f1; build_stm32f4; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    rp2040) build_rp2040 ;;
    stm32h7) build_stm32h7 ;;
    stm32f0) build_stm32f0 ;;
    stm32l0) build_stm32l0 ;;
    stm32wb) build_stm32wb ;;
    stm32u5) build_stm32u5 ;;
    k64f) build_k64f ;;
    sam3x) build_sam3x ;;
    gd32f1) build_gd32f1 ;;
    stm32f4) build_stm32f4 ;;
    *) echo "usage: $0 [--verify|rp2040|stm32h7|stm32f0|stm32l0|stm32wb|stm32u5|k64f|sam3x|gd32f1|stm32f4]" >&2; exit 2 ;;
esac
