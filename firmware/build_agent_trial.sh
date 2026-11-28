#!/usr/bin/env bash
# The images of M27 AG-7's acceptance trial (PLAN.md): two firmwares ladybug
# has no machine file for, each with a reference to check a rehost against.
#
#   stm32g474/app.elf   a NUCLEO-G474RE application on ST's STM32G4 HAL
#                       (stm32g4xx_hal_driver v1.2.7, cmsis_device_g4
#                       v1.2.6): CubeMX's 170 MHz clock tree, LPUART1 at
#                       115200, printf, a SysTick-paced main loop. Sources in
#                       firmware/agent-trial/stm32g474/. Its SVD is
#                       cmsis-svd-data's STM32G474xx.svd (ST, Apache-2.0).
#                       QEMU has no G4 board: the reference is its output,
#                       expected.txt.
#   fe310/hello.elf     SiFive's legacy freedom-e-sdk (v20180402) `hello` for
#                       the HiFive1 (FE310-G000, RV32IMAC), built as its
#                       Makefile does. QEMU's `sifive_e` runs it:
#                       qemu-system-riscv32 -M sifive_e -nographic -kernel
#                       fe310/hello.elf. Its _init prints the core frequency it
#                       measures against the 32 kHz RTC, then main prints
#                       "hello world!". One file is ours: newlib_esp.c, for
#                       Espressif's newlib (built for ESP-IDF).
#
#   firmware/build_agent_trial.sh           build both (a few minutes)
#   firmware/build_agent_trial.sh --verify  only check what is present
#
# Inputs are pinned by SHA-256 (GitHub tarballs by commit). The toolchains:
# Arm GNU Toolchain 14.2.rel1 (arm-none-eabi, newlib-nano) and Espressif's
# crosstool-NG esp-14.2.0_20260121 riscv32-esp-elf (rv32imac/ilp32 newlib
# multilib) -- the one build_esp32c3.sh's ESP-IDF installs, reused when it is
# there. Everything is downloaded to and built on a tmpfs (WORK, default
# $TMPDIR; DL, default $WORK/dl, keeps the downloads); only the
# images land in firmware/images/agent-trial/ (git-ignored).

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
DEST="$IMG/agent-trial"
SRCDIR="$HERE/agent-trial"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-agent-trial}"
DL="${DL:-$WORK/dl}"

ARMGCC_VER=14.2.rel1
ARMGCC_SHA=62a63b981fe391a9cbad7ef51b17e49aeaa3e7b0d029b36ca1e9c3b2a9b78823
RVGCC_VER=esp-14.2.0_20260121
RVGCC_SHA=b3fce4b04dd15a9f0ed1c209b5a2f389c04eff92ed85e4cc0ebc275b7d95e95a

HAL_COMMIT=f5929f431f9effe45fbe18f5337e4753ced9ac92   # stm32g4xx_hal_driver v1.2.7
HAL_SHA=08616f4ce3dcb3089386409b3a204c0e93ca560f5d5c180df0c1d3af729095e3
DEV_COMMIT=25664ddc3a7624ae9627ae8c4c672073dc5b2539   # cmsis_device_g4 v1.2.6
DEV_SHA=29f1c6a51740012cb6fec5c75ec175b1aac1f1a98adc2989eff4f5f5dbb4c6b5
CORE_COMMIT=b7487de1303e2eb77c402432e368691e9dcfb5f0  # cmsis_core v5.9.0_20250520
CORE_SHA=ea3e2439d1f1c8ed54c4f7f86cb24af9d93ccceb2971d1e9eac12edf7e12f204
SVD_COMMIT=c65f8551e57c770344d229dcaa0bf838fa29aff4   # cmsis-svd-data
SVD_SHA=acdd6403c3dd30bbebe9067b79ef21a8d5568cd701881eee99be861a1661f078
FESDK_COMMIT=20541dcc0b415199bd87410aa05b8302f18edaf5 # freedom-e-sdk v20180402
FESDK_SHA=0164d9edd5df7901c740cb050b665e1626edc12cd724a0851ba1f57e2b778927

# What the builds give (two clean builds, the same bytes).
G474_SHA=5dd0b6f121944b2b49efb7819aefaf9b5e64cbd0abfd80af4d79d913136ec160
FE310_SHA=23fd6e98b27404844ce2e92d93d68ef0e01b422740323c9001e8bcf59220112a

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

# A tarball into its own directory under $WORK; prints the one top directory.
unpack() {
    local tarball="$1" name="$2"
    local d="$WORK/src/$name"
    rm -rf "$d"; mkdir -p "$d"
    tar -xf "$tarball" -C "$d"
    echo "$d/$(ls "$d" | head -1)"
}

verify() {
    check "$G474_SHA" "$DEST/stm32g474/app.elf"
    check "$SVD_SHA" "$DEST/stm32g474/STM32G474xx.svd"
    check "$FE310_SHA" "$DEST/fe310/hello.elf"
}

arm_toolchain() {
    fetch "https://developer.arm.com/-/media/Files/downloads/gnu/$ARMGCC_VER/binrel/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz" \
        "$ARMGCC_SHA" "$DL/armgcc/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz"
    local t="$WORK/tools/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi"
    if [[ ! -x "$t/bin/arm-none-eabi-gcc" ]]; then
        mkdir -p "$WORK/tools"
        say "unpack the Arm toolchain"
        tar -xf "$DL/armgcc/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz" -C "$WORK/tools"
    fi
    echo "$t/bin"
}

rv_toolchain() {
    local idf="$IMG/_tools/espressif/tools/riscv32-esp-elf/$RVGCC_VER/riscv32-esp-elf/bin"
    if [[ -x "$idf/riscv32-esp-elf-gcc" ]]; then echo "$idf"; return; fi
    fetch "https://github.com/espressif/crosstool-NG/releases/download/$RVGCC_VER/riscv32-esp-elf-${RVGCC_VER#esp-}-x86_64-linux-gnu.tar.xz" \
        "$RVGCC_SHA" "$DL/rvgcc/riscv32-esp-elf-${RVGCC_VER#esp-}-x86_64-linux-gnu.tar.xz"
    local t="$WORK/tools/rvgcc"
    if [[ ! -x "$t/riscv32-esp-elf/bin/riscv32-esp-elf-gcc" ]]; then
        mkdir -p "$t"
        say "unpack the RISC-V toolchain"
        tar -xf "$DL/rvgcc/riscv32-esp-elf-${RVGCC_VER#esp-}-x86_64-linux-gnu.tar.xz" -C "$t"
    fi
    echo "$t/riscv32-esp-elf/bin"
}

build_g474() {
    local bin; bin="$(arm_toolchain)"
    fetch "https://codeload.github.com/STMicroelectronics/stm32g4xx_hal_driver/tar.gz/$HAL_COMMIT" "$HAL_SHA" "$DL/hal/stm32g4xx_hal_driver-$HAL_COMMIT.tar.gz"
    fetch "https://codeload.github.com/STMicroelectronics/cmsis_device_g4/tar.gz/$DEV_COMMIT" "$DEV_SHA" "$DL/dev/cmsis_device_g4-$DEV_COMMIT.tar.gz"
    fetch "https://codeload.github.com/STMicroelectronics/cmsis_core/tar.gz/$CORE_COMMIT" "$CORE_SHA" "$DL/core/cmsis_core-$CORE_COMMIT.tar.gz"
    fetch "https://raw.githubusercontent.com/cmsis-svd/cmsis-svd-data/$SVD_COMMIT/data/STMicro/STM32G474xx.svd" "$SVD_SHA" "$DL/svd/STM32G474xx.svd"
    local hal dev core
    hal="$(unpack "$DL/hal/stm32g4xx_hal_driver-$HAL_COMMIT.tar.gz" hal)"
    dev="$(unpack "$DL/dev/cmsis_device_g4-$DEV_COMMIT.tar.gz" dev)"
    core="$(unpack "$DL/core/cmsis_core-$CORE_COMMIT.tar.gz" core)"
    local b="$WORK/build/stm32g474"
    rm -rf "$b"; mkdir -p "$b"
    # The HAL configuration CubeMX would write: the template with only the
    # modules this application uses.
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32g4xx_hal_conf_template.h" > "$b/stm32g4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32G474xx
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$b" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include")
    local objs=() f
    for f in hal hal_cortex hal_dma hal_dma_ex hal_exti hal_flash hal_flash_ex hal_flash_ramfunc \
             hal_gpio hal_pwr hal_pwr_ex hal_rcc hal_rcc_ex hal_uart hal_uart_ex; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32g4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/system_stm32g4xx.c" -o "$b/system.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32g474xx.s" -o "$b/startup.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$SRCDIR/stm32g474/main.c" -o "$b/main.o"
    objs+=("$b/system.o" "$b/startup.o" "$b/main.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$SRCDIR/stm32g474/stm32g474re.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32g474"
    cp "$b/app.elf" "$DEST/stm32g474/app.elf"
    cp "$DL/svd/STM32G474xx.svd" "$DEST/stm32g474/STM32G474xx.svd"
    cp "$SRCDIR/stm32g474/expected.txt" "$DEST/stm32g474/expected.txt"
    "$bin/arm-none-eabi-size" "$DEST/stm32g474/app.elf"
}

build_fe310() {
    local bin; bin="$(rv_toolchain)"
    fetch "https://codeload.github.com/sifive/freedom-e-sdk/tar.gz/$FESDK_COMMIT" "$FESDK_SHA" "$DL/fesdk/freedom-e-sdk-$FESDK_COMMIT.tar.gz"
    local sdk; sdk="$(unpack "$DL/fesdk/freedom-e-sdk-$FESDK_COMMIT.tar.gz" fesdk)"
    # The SDK's software/hello as `make software PROGRAM=hello BOARD=freedom-e300-hifive1`
    # builds it (bsp/env/common.mk, libwrap.mk), with this toolchain's
    # rv32imac_zicsr_zifencei multilib (the SDK predates the Zicsr split).
    local bsp="$sdk/bsp" b="$WORK/build/fe310"
    rm -rf "$b"; mkdir -p "$b"
    local cflags=(-O2 -fno-builtin-printf -g -march=rv32imac_zicsr_zifencei -mabi=ilp32 -mcmodel=medany
        -ffile-prefix-map="$WORK"=.
        -I"$bsp/include" -I"$bsp/drivers/" -I"$bsp/env" -I"$bsp/env/freedom-e300-hifive1")
    local syms=(malloc free open lseek read write fstat stat close link unlink execve fork getpid
        kill wait isatty times sbrk _exit puts)
    local wrap=() s lib=() f
    for s in "${syms[@]}"; do wrap+=("-Wl,--wrap=$s" "-Wl,--wrap=_$s"); done
    for f in stdlib/malloc sys/open sys/lseek sys/read sys/write sys/fstat sys/stat sys/close \
             sys/link sys/unlink sys/execve sys/fork sys/getpid sys/kill sys/wait sys/isatty \
             sys/times sys/sbrk sys/_exit sys/puts misc/write_hex; do
        "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" -c "$bsp/libwrap/$f.c" -o "$b/$(basename "$f").o"
        lib+=("$b/$(basename "$f").o")
    done
    rm -f "$b/libwrap.a"
    "$bin/riscv32-esp-elf-ar" rcsD "$b/libwrap.a" "${lib[@]}"
    "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" -c "$bsp/env/start.S" -o "$b/start.o"
    "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" -c "$bsp/env/entry.S" -o "$b/entry.o"
    "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" -include sys/cdefs.h -c "$sdk/software/hello/hello.c" -o "$b/hello.o"
    "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" -include sys/cdefs.h -c "$bsp/env/freedom-e300-hifive1/init.c" -o "$b/init.o"
    "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" -c "$SRCDIR/fe310/newlib_esp.c" -o "$b/newlib_esp.o"
    "$bin/riscv32-esp-elf-gcc" "${cflags[@]}" "$b/start.o" "$b/entry.o" "$b/hello.o" "$b/init.o" "$b/newlib_esp.o" -o "$b/hello.elf" \
        -T "$bsp/env/freedom-e300-hifive1/flash.lds" -nostartfiles -L"$bsp/env" -Wl,--build-id=none \
        "${wrap[@]}" -L"$b" -Wl,--start-group -lwrap -lc -Wl,--end-group
    mkdir -p "$DEST/fe310"
    cp "$b/hello.elf" "$DEST/fe310/hello.elf"
    cp "$SRCDIR/fe310/expected.txt" "$DEST/fe310/expected.txt"
    "$bin/riscv32-esp-elf-size" "$DEST/fe310/hello.elf"
}

case "${1:-}" in
    --verify) verify ;;
    "") build_g474; build_fe310; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    g474) build_g474 ;;
    fe310) build_fe310 ;;
    *) echo "usage: $0 [--verify|g474|fe310]" >&2; exit 2 ;;
esac
