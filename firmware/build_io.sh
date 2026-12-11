#!/usr/bin/env bash
# The images of PLAN.md M28 W4 (the target's world: buses, networking, USB).
#
#   io/stm32g474-bus/app.elf  IO-2: a NUCLEO-G474RE application on ST's
#                             STM32G4 HAL (the pins of build_agent_trial.sh)
#                             driving I2C1 (a 24C32, a TMP102-style sensor,
#                             an SSD1306) and SPI1 (a W25Q32 holding a FAT
#                             image and a LittleFS partition, littlefs
#                             v2.11.3, BSD-3-Clause). Sources in
#                             firmware/io/stm32g474-bus/.
#   io/stm32g474-bus/flash.img  the W25Q32's first contents: a FAT12 image
#                             (mkfs.fat, mcopy) holding HELLO.TXT, erased
#                             (0xff) after it to 4 MiB.
#   io/an385-net/app.elf      IO-1: lwIP 2.2.1 (BSD-3-Clause) on the MPS2-
#                             AN385's LAN9118, built with clang as the arch
#                             suites are -- QEMU's mps2-an385 runs it too.
#   io/an385-net-client/app.elf  M33 FT-12: an lwIP echo client of the
#                             image above (firmware/io/net/client.c in
#                             app.c's place): pings it, TCP-echoes four
#                             lines, exits by semihosting -- the other end
#                             of an Ethernet link (`ladybug link`).
#   io/stm32f407-net/app.elf  IO-1: the same lwIP application on ST's STM32F4
#                             HAL ETH driver (stm32f4xx_hal_driver v1.8.6,
#                             cmsis_device_f4 v2.6.12) and a LAN8742A PHY.
#   io/stm32f407-can/app.elf  M33 FT-12: two STM32F407s on one CAN bus under ST's
#                             HAL CAN (bxCAN's CAN1), one image whose node
#                             (A or B) is PA0's level: simultaneous frames
#                             arbitrated, a ping-pong, three mailboxes taken
#                             by identifier, an extended and a remote frame
#                             -- the two ends of a CAN link (`ladybug link`).
#                             Sources in firmware/io/can/.
#   io/stm32f407-usb/app.elf  IO-3: a CDC-ACM echo on the STM32F407's OTG_FS
#                             through ST's HAL PCD and the STM32 USB Device
#                             library (stm32-mw-usb-device v2.11.7, ST's
#                             SLA0044 licence: downloaded at build time, never
#                             committed), with a planted stack overflow in a
#                             class request's handler. Sources in
#                             firmware/io/usb/.
#   io/stm32f407-tinyusb/app.elf  IO-3's cross-check: the same board's OTG_FS
#                             under another driver, TinyUSB 0.19.0's dcd_dwc2
#                             and CDC class (MIT), echoing.
#   io/nrf52840-usb/app.elf   IO-3 on Nordic's USBD: a CDC-ACM echo on an
#                             nRF52840 through TinyUSB's dcd_nrf5x, on nrfx
#                             3.4.0's MDK (BSD-3-Clause).
#   io/stm32g474-busfuzz/app.elf  M33 FT-5: the IO-2 board's HAL with three bugs
#                             planted where a bus device's reply reaches the
#                             code (a SPI flash config header's length, a
#                             sensor's data-ready interrupt, its FIFO count),
#                             a task each for fuzz_bus_check.py. Sources in
#                             firmware/io/stm32g474-busfuzz/.
#   io/nrf52840-bus/app.elf   M29 CV-2: nrfx 3.4.0's TWIM and SPIM drivers on
#                             a 24C32, a sensor and a W25Q32 (sources in
#                             firmware/io/nrf52-bus/).
#
#   firmware/build_io.sh            build all (a few minutes)
#   firmware/build_io.sh --verify   only check what is present
#   firmware/build_io.sh g474bus | g474busfuzz | an385net | an385netc | f407net | f407can | f407usb | f407tusb | n52usb | n52bus
#                        | n52spim3
#
# Inputs are pinned by SHA-256 (GitHub tarballs by commit); the Arm GNU
# Toolchain is build_agent_trial.sh's. Downloads and builds go to a tmpfs
# (WORK, default $TMPDIR; DL, default $WORK/dl); only the images land in
# firmware/images/io/ (git-ignored).

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
DEST="$IMG/io"
SRCDIR="$HERE/io"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-io}"
DL="${DL:-$WORK/dl}"

ARMGCC_VER=14.2.rel1
ARMGCC_SHA=62a63b981fe391a9cbad7ef51b17e49aeaa3e7b0d029b36ca1e9c3b2a9b78823
G4HAL_COMMIT=f5929f431f9effe45fbe18f5337e4753ced9ac92   # stm32g4xx_hal_driver v1.2.7
G4HAL_SHA=08616f4ce3dcb3089386409b3a204c0e93ca560f5d5c180df0c1d3af729095e3
G4DEV_COMMIT=25664ddc3a7624ae9627ae8c4c672073dc5b2539   # cmsis_device_g4 v1.2.6
G4DEV_SHA=29f1c6a51740012cb6fec5c75ec175b1aac1f1a98adc2989eff4f5f5dbb4c6b5
CORE_COMMIT=b7487de1303e2eb77c402432e368691e9dcfb5f0    # cmsis_core v5.9.0_20250520
CORE_SHA=ea3e2439d1f1c8ed54c4f7f86cb24af9d93ccceb2971d1e9eac12edf7e12f204
F4HAL_COMMIT=6ef30cf0ef6cc29ad518f37b9e6de89b6b815f90   # stm32f4xx_hal_driver v1.8.6
F4HAL_SHA=a5259615ec1e2041e2eda26ca7063fe747aa1bddce0f56e257cfb18688ff60ec
F4DEV_COMMIT=8c79dcf2f1d866d139a5d66240083ae6194b6dd1   # cmsis_device_f4 v2.6.12
F4DEV_SHA=8ce38285fbfb7ec9c4936c0b23a0c8f9e4e67ae7729e0b7d10f2aef9f4f9ae25
LFS_COMMIT=6cb4e86540eca0d9ba62500a298385c9d863c8be     # littlefs v2.11.3
LFS_SHA=4803faf6db6c60093558a315a10c50926d2cfa5668a3f03fa2523fd09b10b747
LWIP_COMMIT=77dcd25a72509eb83f72b033d219b1d40cd8eb95    # lwip STABLE-2_2_1_RELEASE
LWIP_SHA=85a09ebe68c260d4876e800220588e5a0b624266c994cc25da978210c2813f14
USBDEV_COMMIT=49f3818f31f5f227e5956a21f42bd87ffc28698f  # stm32-mw-usb-device v2.11.7
USBDEV_SHA=74f071709e0bc4c69f07cd69cee5a15d1ac73680a0f0d6bb58db01c31908a01b
TUSB_COMMIT=331c263400dd5ccf77264cab1fa6bbd9f374b44e    # tinyusb 0.19.0
TUSB_SHA=20274cb32c665e67da96cb6b54341343450596a073706b463fd115d7e7227769
NRFX_COMMIT=7c47cc0a56ce44658e6da2458e86cd8783ccc4a2    # nrfx v3.4.0 (TinyUSB 0.19.0's)
NRFX_SHA=0f31fae4297f8307448f32ac19195df6a5e3b0c62ae5c123aa3895cc95dc8816

# What the builds give (two clean builds, the same bytes).
G474BUS_SHA=a33ae341d9b02121c8072ca4efabd7809a0d3a71c22d7a6d2a32e99fa5c4577a
AN385NET_SHA=5864159316a71e1247266cdf11d24836cccc5be2daa6d9425ca511094f374c73
AN385NETC_SHA=d9c6f681d8ce0bfa658e25e22bccf27f68c879b5aeb121a465942f38d9bf0307
F407NET_SHA=75e991035881c29c6e32588eb5481b5c210c1baa2543407f3c10cdc85adc0186
F407USB_SHA=758040d694e2379faed1206320ac974cdf66b47aa0496d4a3ceef4815bb1afa7
F407TUSB_SHA=40bfa82c6b97e2ade670f2a25d0928a03aa3425aad9cc94dc1071a0fef9fbfe2
N52USB_SHA=13635fd21c9fafd042b9ae08d07da14f04256ba0a633d3bd3a596befbddab419
N52BUS_SHA=aa08c8acbf45ed53364706d4efd21cb45a636d591ac27e56bd48f73544718294
G474BUSFUZZ_SHA=0d2796be785d4e5970bb668144d2280bd1b58f13b9183ea6350a489a9f0fe1c8
N52SPIM3_SHA=dc369611ceec7d7a84739214bb6c274dbd6563c95168f19d040fa46be3af10cf
F407CAN_SHA=10daff1e1fb6e0d107213f30e9f7898c2795ecf8979659fdccabc62950a98d56

say() { printf '==> %s\n' "$*" >&2; }

fetch() {
    local url="$1" sum="$2" dest="$3"
    if [[ -f "$dest" ]] && { [[ -z "$sum" ]] || echo "$sum  $dest" | sha256sum -c --status; }; then return 0; fi
    say "download $(basename "$dest")"
    mkdir -p "$(dirname "$dest")"
    curl -fL --retry 3 -o "$dest.part" "$url"
    if [[ -z "$sum" ]]; then
        say "$(basename "$dest"): $(sha256sum "$dest.part" | cut -d' ' -f1) (no pinned hash yet)"
    elif ! echo "$sum  $dest.part" | sha256sum -c --status; then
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
    [[ -n "$sum" ]] || { say "$(basename "$(dirname "$f")")/$(basename "$f"): $(sha256sum "$f" | cut -d' ' -f1) (no pinned hash yet)"; return 0; }
    echo "$sum  $f" | sha256sum -c --status || { echo "$f is not the pinned build:" >&2; sha256sum "$f" >&2; return 1; }
}

unpack() {
    local tarball="$1" name="$2"
    local d="$WORK/src/$name"
    rm -rf "$d"; mkdir -p "$d"
    tar -xf "$tarball" -C "$d"
    echo "$d/$(ls "$d" | head -1)"
}

gh() { # owner/repo commit sha name -> unpacked dir
    fetch "https://codeload.github.com/$1/tar.gz/$2" "$3" "$DL/$4/$4-$2.tar.gz"
    unpack "$DL/$4/$4-$2.tar.gz" "$4"
}

verify() {
    check "$G474BUS_SHA" "$DEST/stm32g474-bus/app.elf"
    [[ -f "$DEST/stm32g474-bus/flash.img" ]] || { echo "missing: $DEST/stm32g474-bus/flash.img" >&2; return 1; }
    if [[ -f "$DEST/an385-net/app.elf" || -n "$AN385NET_SHA" ]]; then check "$AN385NET_SHA" "$DEST/an385-net/app.elf"; fi
    if [[ -f "$DEST/an385-net-client/app.elf" || -n "$AN385NETC_SHA" ]]; then check "$AN385NETC_SHA" "$DEST/an385-net-client/app.elf"; fi
    if [[ -f "$DEST/stm32f407-net/app.elf" || -n "$F407NET_SHA" ]]; then check "$F407NET_SHA" "$DEST/stm32f407-net/app.elf"; fi
    if [[ -f "$DEST/stm32f407-usb/app.elf" || -n "$F407USB_SHA" ]]; then check "$F407USB_SHA" "$DEST/stm32f407-usb/app.elf"; fi
    if [[ -f "$DEST/stm32f407-tinyusb/app.elf" || -n "$F407TUSB_SHA" ]]; then check "$F407TUSB_SHA" "$DEST/stm32f407-tinyusb/app.elf"; fi
    if [[ -f "$DEST/nrf52840-usb/app.elf" || -n "$N52USB_SHA" ]]; then check "$N52USB_SHA" "$DEST/nrf52840-usb/app.elf"; fi
    if [[ -f "$DEST/nrf52840-bus/app.elf" || -n "$N52BUS_SHA" ]]; then check "$N52BUS_SHA" "$DEST/nrf52840-bus/app.elf"; fi
    if [[ -f "$DEST/stm32g474-busfuzz/app.elf" || -n "$G474BUSFUZZ_SHA" ]]; then check "$G474BUSFUZZ_SHA" "$DEST/stm32g474-busfuzz/app.elf"; fi
    if [[ -f "$DEST/nrf52840-spim3/app.elf" || -n "$N52SPIM3_SHA" ]]; then check "$N52SPIM3_SHA" "$DEST/nrf52840-spim3/app.elf"; fi
    if [[ -f "$DEST/stm32f407-can/app.elf" || -n "$F407CAN_SHA" ]]; then check "$F407CAN_SHA" "$DEST/stm32f407-can/app.elf"; fi
}

arm_toolchain() {
    local t="$WORK/tools/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi"
    # build_agent_trial.sh's, if it is unpacked on this tmpfs already.
    local other="${TMPDIR:-/tmp}/ladybug-agent-trial/tools/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi"
    if [[ ! -x "$t/bin/arm-none-eabi-gcc" && -x "$other/bin/arm-none-eabi-gcc" ]]; then echo "$other/bin"; return; fi
    fetch "https://developer.arm.com/-/media/Files/downloads/gnu/$ARMGCC_VER/binrel/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz" \
        "$ARMGCC_SHA" "$DL/armgcc/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz"
    if [[ ! -x "$t/bin/arm-none-eabi-gcc" ]]; then
        mkdir -p "$WORK/tools"
        say "unpack the Arm toolchain"
        tar -xf "$DL/armgcc/arm-gnu-toolchain-$ARMGCC_VER-x86_64-arm-none-eabi.tar.xz" -C "$WORK/tools"
    fi
    echo "$t/bin"
}

build_g474busfuzz() {
    local bin; bin="$(arm_toolchain)"
    local hal dev core
    hal="$(gh STMicroelectronics/stm32g4xx_hal_driver "$G4HAL_COMMIT" "$G4HAL_SHA" g4hal)"
    dev="$(gh STMicroelectronics/cmsis_device_g4 "$G4DEV_COMMIT" "$G4DEV_SHA" g4dev)"
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    local b="$WORK/build/stm32g474-busfuzz"
    rm -rf "$b"; mkdir -p "$b"
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART|I2C|SPI)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32g4xx_hal_conf_template.h" > "$b/stm32g4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32G474xx
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$b" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include")
    local objs=() f
    for f in hal hal_cortex hal_dma hal_dma_ex hal_exti hal_flash hal_flash_ex hal_flash_ramfunc \
             hal_gpio hal_pwr hal_pwr_ex hal_rcc hal_rcc_ex hal_uart hal_uart_ex hal_i2c hal_i2c_ex \
             hal_spi hal_spi_ex; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32g4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/system_stm32g4xx.c" -o "$b/system.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32g474xx.s" -o "$b/startup.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$SRCDIR/stm32g474-busfuzz/main.c" -o "$b/main.o"
    objs+=("$b/system.o" "$b/startup.o" "$b/main.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$HERE/agent-trial/stm32g474/stm32g474re.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32g474-busfuzz"
    cp "$b/app.elf" "$DEST/stm32g474-busfuzz/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/stm32g474-busfuzz/app.elf"
    check "$G474BUSFUZZ_SHA" "$DEST/stm32g474-busfuzz/app.elf"
}

build_g474bus() {
    local bin; bin="$(arm_toolchain)"
    local hal dev core lfs
    hal="$(gh STMicroelectronics/stm32g4xx_hal_driver "$G4HAL_COMMIT" "$G4HAL_SHA" g4hal)"
    dev="$(gh STMicroelectronics/cmsis_device_g4 "$G4DEV_COMMIT" "$G4DEV_SHA" g4dev)"
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    lfs="$(gh littlefs-project/littlefs "$LFS_COMMIT" "$LFS_SHA" littlefs)"
    local b="$WORK/build/stm32g474-bus"
    rm -rf "$b"; mkdir -p "$b"
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART|I2C|SPI)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32g4xx_hal_conf_template.h" > "$b/stm32g4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32G474xx
        -DLFS_NO_MALLOC -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR -DLFS_NO_ASSERT
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$b" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include" -I"$lfs")
    local objs=() f
    for f in hal hal_cortex hal_dma hal_dma_ex hal_exti hal_flash hal_flash_ex hal_flash_ramfunc \
             hal_gpio hal_pwr hal_pwr_ex hal_rcc hal_rcc_ex hal_uart hal_uart_ex hal_i2c hal_i2c_ex \
             hal_spi hal_spi_ex; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32g4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$lfs/lfs.c" -o "$b/lfs.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$lfs/lfs_util.c" -o "$b/lfs_util.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/system_stm32g4xx.c" -o "$b/system.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32g474xx.s" -o "$b/startup.o"
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$SRCDIR/stm32g474-bus/main.c" -o "$b/main.o"
    objs+=("$b/lfs.o" "$b/lfs_util.o" "$b/system.o" "$b/startup.o" "$b/main.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$HERE/agent-trial/stm32g474/stm32g474re.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32g474-bus"
    cp "$b/app.elf" "$DEST/stm32g474-bus/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/stm32g474-bus/app.elf"
    # The flash: a 1 MiB FAT12 volume (fixed serial, so the image is the
    # same each build but for mtools' timestamps), then erased to 4 MiB.
    local fat="$b/fat.img"
    rm -f "$fat"
    mkfs.fat -C -F 12 -n LADYBUG -i 1ad7b0c5 "$fat" 1024 >/dev/null
    printf 'hello from a FAT image on SPI flash\n' > "$b/HELLO.TXT"
    mcopy -i "$fat" "$b/HELLO.TXT" ::HELLO.TXT
    python3 -c "import sys; d=open(sys.argv[1],'rb').read(); open(sys.argv[2],'wb').write(d + b'\xff'*((4<<20)-len(d)))" "$fat" "$DEST/stm32g474-bus/flash.img"
}

# lwIP's core, IPv4 and Ethernet sources (what NO_SYS with the raw API needs).
lwip_sources() {
    local l="$1" f
    for f in init def inet_chksum ip mem memp netif pbuf raw stats sys tcp tcp_in tcp_out timeouts udp; do
        echo "$l/src/core/$f.c"
    done
    for f in etharp icmp ip4 ip4_addr ip4_frag; do echo "$l/src/core/ipv4/$f.c"; done
    echo "$l/src/netif/ethernet.c"
}

# An AN385 lwIP image: $1 its directory under io/, $2 the application in
# firmware/io/net (app.c, the server; client.c, FT-12's echo client), the
# rest extra C flags.
build_an385lwip() {
    local name="$1" app="$2"; shift 2
    local bin; bin="$(arm_toolchain)"
    local lwip; lwip="$(gh lwip-tcpip/lwip "$LWIP_COMMIT" "$LWIP_SHA" lwip)"
    local b="$WORK/build/$name" n="$SRCDIR/net"
    rm -rf "$b"; mkdir -p "$b"
    local cflags=(-mcpu=cortex-m3 -mthumb -Os -g -ffunction-sections -fdata-sections -Wall
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. "$@"
        -I"$n" -I"$lwip/src/include")
    local objs=() f o
    for f in $(lwip_sources "$lwip") "$n/$app" "$n/main_an385.c"; do
        o="$b/$(basename "$(dirname "$f")")_$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m3 -mthumb -nostartfiles -T "$n/an385.ld" \
        --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -Wl,--build-id=none \
        -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/$name"
    cp "$b/app.elf" "$DEST/$name/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/$name/app.elf"
}

build_an385net() { build_an385lwip an385-net app.c; }

# PLAN.md M33 FT-12: the echo client of an385-net's server (client.c in
# app.c's place; lwIP's raw API on, for its ping). The working directory
# and the toolchain's place are mapped out of its debug information too, so
# it is the same bytes wherever it is built (the images above hold both).
# GCC takes the last map that matches: the work and source maps again after
# the working directory's, the toolchain's last.
build_an385netc() {
    local bin; bin="$(arm_toolchain)"
    build_an385lwip an385-net-client client.c -DLWIP_RAW=1 -ffile-prefix-map="$PWD"=. \
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. \
        -ffile-prefix-map="$(realpath "$bin/..")"=/arm-gnu-toolchain
    check "$AN385NETC_SHA" "$DEST/an385-net-client/app.elf"
}

build_f407net() {
    local bin; bin="$(arm_toolchain)"
    local hal dev core lwip
    hal="$(gh STMicroelectronics/stm32f4xx_hal_driver "$F4HAL_COMMIT" "$F4HAL_SHA" f4hal)"
    dev="$(gh STMicroelectronics/cmsis_device_f4 "$F4DEV_COMMIT" "$F4DEV_SHA" f4dev)"
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    lwip="$(gh lwip-tcpip/lwip "$LWIP_COMMIT" "$LWIP_SHA" lwip)"
    local b="$WORK/build/stm32f407-net" n="$SRCDIR/net"
    rm -rf "$b"; mkdir -p "$b"
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART|I2C|ETH)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32f4xx_hal_conf_template.h" > "$b/stm32f4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32F407xx
        -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -I"$b" -I"$n" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include" -I"$lwip/src/include")
    local objs=() f o
    for f in hal hal_cortex hal_dma hal_exti hal_flash hal_flash_ex hal_gpio hal_pwr hal_pwr_ex \
             hal_rcc hal_rcc_ex hal_uart hal_i2c hal_eth; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32f4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    for f in $(lwip_sources "$lwip") "$n/app.c" "$n/main_f407.c" "$dev/Source/Templates/system_stm32f4xx.c"; do
        o="$b/$(basename "$(dirname "$f")")_$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32f407xx.s" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$n/f407.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32f407-net"
    cp "$b/app.elf" "$DEST/stm32f407-net/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/stm32f407-net/app.elf"
}

# PLAN.md M33 FT-12: two STM32F407s on a CAN bus, ST's HAL CAN
# (firmware/io/can/main_f407.c; one image, its node from PA0). As the echo
# client's, the working directory, the work and source trees and the
# toolchain are mapped out of its debug information (the last map that
# matches wins: the toolchain's last), so it is these bytes wherever it is
# built.
build_f407can() {
    local bin; bin="$(arm_toolchain)"
    local hal dev core
    hal="$(gh STMicroelectronics/stm32f4xx_hal_driver "$F4HAL_COMMIT" "$F4HAL_SHA" f4hal)"
    dev="$(gh STMicroelectronics/cmsis_device_f4 "$F4DEV_COMMIT" "$F4DEV_SHA" f4dev)"
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    local b="$WORK/build/stm32f407-can" c="$SRCDIR/can"
    rm -rf "$b"; mkdir -p "$b"
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART|CAN)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32f4xx_hal_conf_template.h" > "$b/stm32f4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32F407xx
        -ffile-prefix-map="$PWD"=. -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=.
        -ffile-prefix-map="$(realpath "$bin/..")"=/arm-gnu-toolchain
        -I"$b" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include")
    local objs=() f o
    for f in hal hal_cortex hal_dma hal_exti hal_flash hal_flash_ex hal_gpio hal_pwr hal_pwr_ex \
             hal_rcc hal_rcc_ex hal_uart hal_can; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32f4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    for f in "$c/main_f407.c" "$dev/Source/Templates/system_stm32f4xx.c"; do
        o="$b/$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32f407xx.s" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$SRCDIR/net/f407.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32f407-can"
    cp "$b/app.elf" "$DEST/stm32f407-can/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/stm32f407-can/app.elf"
    check "$F407CAN_SHA" "$DEST/stm32f407-can/app.elf"
}

build_f407usb() {
    local bin; bin="$(arm_toolchain)"
    local hal dev core usbd
    hal="$(gh STMicroelectronics/stm32f4xx_hal_driver "$F4HAL_COMMIT" "$F4HAL_SHA" f4hal)"
    dev="$(gh STMicroelectronics/cmsis_device_f4 "$F4DEV_COMMIT" "$F4DEV_SHA" f4dev)"
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    usbd="$(gh STMicroelectronics/stm32-mw-usb-device "$USBDEV_COMMIT" "$USBDEV_SHA" usbdev)"
    local b="$WORK/build/stm32f407-usb" u="$SRCDIR/usb"
    rm -rf "$b"; mkdir -p "$b"
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART|PCD)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32f4xx_hal_conf_template.h" > "$b/stm32f4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32F407xx
        -ffile-prefix-map="$PWD"=. -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. -ffile-prefix-map="${bin%/bin}"=toolchain
        -I"$b" -I"$u" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include"
        -I"$usbd/Core/Inc" -I"$usbd/Class/CDC/Inc")
    local objs=() f o
    for f in hal hal_cortex hal_dma hal_exti hal_flash hal_flash_ex hal_gpio hal_pwr hal_pwr_ex \
             hal_rcc hal_rcc_ex hal_uart hal_pcd hal_pcd_ex ll_usb; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32f4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    for f in "$usbd/Core/Src/usbd_core.c" "$usbd/Core/Src/usbd_ctlreq.c" "$usbd/Core/Src/usbd_ioreq.c" \
             "$usbd/Class/CDC/Src/usbd_cdc.c" "$u/usbd_conf.c" "$u/usbd_desc.c" "$u/main_f407.c" \
             "$dev/Source/Templates/system_stm32f4xx.c"; do
        o="$b/$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32f407xx.s" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$SRCDIR/net/f407.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32f407-usb"
    cp "$b/app.elf" "$DEST/stm32f407-usb/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/stm32f407-usb/app.elf"
}

build_f407tusb() {
    local bin; bin="$(arm_toolchain)"
    local hal dev core tusb
    hal="$(gh STMicroelectronics/stm32f4xx_hal_driver "$F4HAL_COMMIT" "$F4HAL_SHA" f4hal)"
    dev="$(gh STMicroelectronics/cmsis_device_f4 "$F4DEV_COMMIT" "$F4DEV_SHA" f4dev)"
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    tusb="$(gh hathach/tinyusb "$TUSB_COMMIT" "$TUSB_SHA" tinyusb)"
    local b="$WORK/build/stm32f407-tinyusb" u="$SRCDIR/usb"
    rm -rf "$b"; mkdir -p "$b"
    sed -E -e 's#^(\#define HAL_[A-Z0-9]+_MODULE_ENABLED)#// \1#' \
        -e 's#^// (\#define HAL_((CORTEX|DMA|EXTI|FLASH|GPIO|PWR|RCC|UART)_)?MODULE_ENABLED)#\1#' \
        "$hal/Inc/stm32f4xx_hal_conf_template.h" > "$b/stm32f4xx_hal_conf.h"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DUSE_HAL_DRIVER -DSTM32F407xx
        -ffile-prefix-map="$PWD"=. -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. -ffile-prefix-map="${bin%/bin}"=toolchain
        -I"$b" -I"$u" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include" -I"$tusb/src")
    local objs=() f o
    for f in hal hal_cortex hal_dma hal_exti hal_flash hal_flash_ex hal_gpio hal_pwr hal_pwr_ex \
             hal_rcc hal_rcc_ex hal_uart; do
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$hal/Src/stm32f4xx_$f.c" -o "$b/$f.o"
        objs+=("$b/$f.o")
    done
    for f in "$tusb/src/tusb.c" "$tusb/src/common/tusb_fifo.c" "$tusb/src/device/usbd.c" \
             "$tusb/src/device/usbd_control.c" "$tusb/src/class/cdc/cdc_device.c" \
             "$tusb/src/portable/synopsys/dwc2/dcd_dwc2.c" "$tusb/src/portable/synopsys/dwc2/dwc2_common.c" \
             "$u/tinyusb_f407.c" "$dev/Source/Templates/system_stm32f4xx.c"; do
        o="$b/$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$dev/Source/Templates/gcc/startup_stm32f407xx.s" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
        -T "$SRCDIR/net/f407.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/stm32f407-tinyusb"
    cp "$b/app.elf" "$DEST/stm32f407-tinyusb/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/stm32f407-tinyusb/app.elf"
}

build_n52usb() {
    local bin; bin="$(arm_toolchain)"
    local core tusb nrfx
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    tusb="$(gh hathach/tinyusb "$TUSB_COMMIT" "$TUSB_SHA" tinyusb)"
    nrfx="$(gh NordicSemiconductor/nrfx "$NRFX_COMMIT" "$NRFX_SHA" nrfx)"
    local b="$WORK/build/nrf52840-usb" u="$SRCDIR/usb/nrf52840"
    rm -rf "$b"; mkdir -p "$b"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DNRF52840_XXAA -D__STARTUP_CLEAR_BSS -D__HEAP_SIZE=0 -D__START=main
        -ffile-prefix-map="$PWD"=. -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. -ffile-prefix-map="${bin%/bin}"=toolchain
        -I"$u" -I"$tusb/src" -I"$tusb/hw/bsp/nrf/nrfx_config" -I"$nrfx" -I"$nrfx/mdk" -I"$nrfx/hal"
        -I"$nrfx/drivers/include" -I"$core/Include")
    local objs=() f o
    for f in "$tusb/src/tusb.c" "$tusb/src/common/tusb_fifo.c" "$tusb/src/device/usbd.c" \
             "$tusb/src/device/usbd_control.c" "$tusb/src/class/cdc/cdc_device.c" \
             "$tusb/src/portable/nordic/nrf5x/dcd_nrf5x.c" "$u/main.c" "$nrfx/mdk/system_nrf52840.c"; do
        o="$b/$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$nrfx/mdk/gcc_startup_nrf52840.S" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -nostartfiles \
        -L"$nrfx/mdk" -T "$nrfx/mdk/nrf52840_xxaa.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/nrf52840-usb"
    cp "$b/app.elf" "$DEST/nrf52840-usb/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/nrf52840-usb/app.elf"
}

# M29 CV-2: the nRF52840's TWIM and SPIM through nrfx 3.4's drivers.
build_n52bus() {
    local bin; bin="$(arm_toolchain)"
    local core nrfx
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    nrfx="$(gh NordicSemiconductor/nrfx "$NRFX_COMMIT" "$NRFX_SHA" nrfx)"
    local b="$WORK/build/nrf52840-bus" u="$SRCDIR/nrf52-bus"
    rm -rf "$b"; mkdir -p "$b"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DNRF52840_XXAA -D__STARTUP_CLEAR_BSS -D__HEAP_SIZE=0 -D__START=main
        -ffile-prefix-map="$PWD"=. -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. -ffile-prefix-map="${bin%/bin}"=toolchain
        -I"$u" -I"$nrfx" -I"$nrfx/templates" -I"$nrfx/mdk" -I"$nrfx/hal" -I"$nrfx/drivers/include" -I"$nrfx/drivers"
        -I"$core/Include")
    local objs=() f o
    for f in "$u/main.c" "$nrfx/drivers/src/nrfx_twim.c" "$nrfx/drivers/src/nrfx_spim.c" \
             "$nrfx/drivers/src/nrfx_twi_twim.c" "$nrfx/mdk/system_nrf52840.c"; do
        o="$b/$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$nrfx/mdk/gcc_startup_nrf52840.S" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -nostartfiles \
        -L"$nrfx/mdk" -T "$nrfx/mdk/nrf52840_xxaa.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/nrf52840-bus"
    cp "$b/app.elf" "$DEST/nrf52840-bus/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/nrf52840-bus/app.elf"
    check "$N52BUS_SHA" "$DEST/nrf52840-bus/app.elf"
}

# M30 CV-3: SPIM3's hardware chip select under nrfx (firmware/io/nrf52-spim3;
# nrfx_glue.h is the bus app's).
build_n52spim3() {
    local bin; bin="$(arm_toolchain)"
    local core nrfx
    core="$(gh STMicroelectronics/cmsis_core "$CORE_COMMIT" "$CORE_SHA" core)"
    nrfx="$(gh NordicSemiconductor/nrfx "$NRFX_COMMIT" "$NRFX_SHA" nrfx)"
    local b="$WORK/build/nrf52840-spim3" u="$SRCDIR/nrf52-spim3"
    rm -rf "$b"; mkdir -p "$b"
    local cflags=(-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -Os -g
        -ffunction-sections -fdata-sections -Wall -DNRF52840_XXAA -D__STARTUP_CLEAR_BSS -D__HEAP_SIZE=0 -D__START=main
        -ffile-prefix-map="$PWD"=. -ffile-prefix-map="$WORK"=. -ffile-prefix-map="$SRCDIR"=. -ffile-prefix-map="${bin%/bin}"=toolchain
        -I"$u" -I"$SRCDIR/nrf52-bus" -I"$nrfx" -I"$nrfx/templates" -I"$nrfx/mdk" -I"$nrfx/hal" -I"$nrfx/drivers/include"
        -I"$nrfx/drivers" -I"$core/Include")
    local objs=() f o
    for f in "$u/main.c" "$nrfx/drivers/src/nrfx_spim.c" "$nrfx/mdk/system_nrf52840.c"; do
        o="$b/$(basename "$f" .c).o"
        "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$f" -o "$o"
        objs+=("$o")
    done
    "$bin/arm-none-eabi-gcc" "${cflags[@]}" -c "$nrfx/mdk/gcc_startup_nrf52840.S" -o "$b/startup.o"
    objs+=("$b/startup.o")
    "$bin/arm-none-eabi-gcc" -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -nostartfiles \
        -L"$nrfx/mdk" -T "$nrfx/mdk/nrf52840_xxaa.ld" --specs=nano.specs --specs=nosys.specs \
        -Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments -Wl,-Map="$b/app.map" "${objs[@]}" -o "$b/app.elf"
    mkdir -p "$DEST/nrf52840-spim3"
    cp "$b/app.elf" "$DEST/nrf52840-spim3/app.elf"
    "$bin/arm-none-eabi-size" "$DEST/nrf52840-spim3/app.elf"
    check "$N52SPIM3_SHA" "$DEST/nrf52840-spim3/app.elf"
}

case "${1:-}" in
    --verify) verify ;;
    "") build_g474bus; build_g474busfuzz; build_an385net; build_an385netc; build_f407net; build_f407can; build_f407usb; build_f407tusb; build_n52usb; build_n52bus; build_n52spim3; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    f407net) build_f407net ;;
    f407can) build_f407can ;;
    f407usb) build_f407usb ;;
    f407tusb) build_f407tusb ;;
    n52usb) build_n52usb ;;
    n52bus) build_n52bus ;;
    n52spim3) build_n52spim3 ;;
    f407src)  # only fetch and unpack the F4 sources (for reading)
        gh STMicroelectronics/stm32f4xx_hal_driver "$F4HAL_COMMIT" "$F4HAL_SHA" f4hal
        gh STMicroelectronics/cmsis_device_f4 "$F4DEV_COMMIT" "$F4DEV_SHA" f4dev ;;
    g474bus) build_g474bus ;;
    g474busfuzz) build_g474busfuzz ;;
    an385net) build_an385net ;;
    an385netc) build_an385netc ;;
    *) echo "usage: $0 [--verify|g474bus|g474busfuzz|an385net|an385netc|f407net|f407can|f407usb|f407tusb|n52usb|n52bus|n52spim3]" >&2; exit 2 ;;
esac
