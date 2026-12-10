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

case "${1:-}" in
    --verify) verify ;;
    "") build_rp2040; build_stm32h7; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    rp2040) build_rp2040 ;;
    stm32h7) build_stm32h7 ;;
    *) echo "usage: $0 [--verify|rp2040|stm32h7]" >&2; exit 2 ;;
esac
