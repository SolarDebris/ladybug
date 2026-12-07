#!/usr/bin/env bash
# The images PLAN.md M31 RE-3 added to the rehosting benchmark
# (tests/agent-bench/): an RTOS on each of two SoC families the bench did
# not have, built from pinned sources. Neither has a QEMU board: the
# reference is the console each prints (expected.txt), checked against a
# machine written by hand (tests/agent-bench/reference/).
#
#   zephyr-nrf52840/zephyr.elf   Zephyr 3.7.1 (LTS) for the nRF52840 DK
#                                (nrf52840dk/nrf52840): the application in
#                                firmware/agent-bench/zephyr-nrf52840/ -- a
#                                k_timer every 100 ms into a k_msgq, a
#                                consumer thread printing each tick, main
#                                in k_msleep -- on the board's defaults
#                                (UARTE0 console, the RTC1 system timer).
#                                Apache-2.0; modules cmsis (Apache-2.0) and
#                                hal_nordic (BSD-3-Clause), the revisions
#                                Zephyr 3.7.1's west.yml names. The SVD is
#                                hal_nordic's nrfx/mdk/nrf52840.svd
#                                (BSD-3-Clause).
#   freertos-rp2040/app.elf      FreeRTOS-Kernel V11.1.0 (MIT), its RP2040
#                                port on one core, on the pico-sdk 1.5.1
#                                (BSD-3-Clause) for the Raspberry Pi Pico:
#                                firmware/agent-bench/freertos-rp2040/ -- a
#                                software timer every 100 ms into a queue, a
#                                consumer task, a vTaskDelay task; stdio on
#                                UART0. The SVD is the SDK's rp2040.svd; the
#                                RP2040's B2 mask ROM (bootrom.bin, 16 KiB,
#                                BSD-3-Clause) is objcopy of the b2 release's
#                                b2.elf (raspberrypi/pico-bootrom-rp2040):
#                                the SDK's runtime calls into it (memcpy,
#                                the float library).
#
#   firmware/build_agent_bench.sh           build both (a few minutes)
#   firmware/build_agent_bench.sh --verify  only check what is present
#   firmware/build_agent_bench.sh zephyr|rp2040
#
# Inputs are pinned by SHA-256 (GitHub tarballs by tag or commit). The
# toolchain is the Arm GNU Toolchain 14.2.rel1 (arm-none-eabi) of
# build_agent_trial.sh, unpacked under firmware/images/_tools (reused when
# it is there). Zephyr's CMake runs Python scripts that need PyYAML,
# pyelftools and pykwalify: a virtualenv under WORK with those, pinned.
# Downloads go to DL (default firmware/images/dl/agent-bench), the builds
# to WORK (default $TMPDIR/ladybug-agent-bench); only the images land in
# firmware/images/agent-bench/ (git-ignored). Paths are mapped out of the
# debug information, so two builds in different directories give the same
# bytes.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
DEST="$IMG/agent-bench"
SRCDIR="$HERE/agent-bench"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-agent-bench}"
DL="${DL:-$IMG/dl/agent-bench}"
TOOLS="${TOOLS:-$IMG/_tools}"

ARMGCC_VER=14.2.rel1
ARMGCC_SHA=62a63b981fe391a9cbad7ef51b17e49aeaa3e7b0d029b36ca1e9c3b2a9b78823

ZEPHYR_TAG=v3.7.1
ZEPHYR_SHA=b7963b6a8dee878e7184766dea7336b282041e0a450db30418d372eef83f98d0
CMSIS_COMMIT=4b96cbb174678dcd3ca86e11e1f24bc5f8726da0       # Zephyr 3.7.1's west.yml
CMSIS_SHA=2a65f1f77154f53f5ff17faf4cf7a66244e9179fa06d7b0404d8a38727352062
NORDIC_COMMIT=ab5cb2e2faeb1edfad7a25286dcb513929ae55da      # Zephyr 3.7.1's west.yml
NORDIC_SHA=dcb0fd7257f460f5acdc6060f87ae58386ecdc657dfdac6c57676e57cd0ae8b6
PY_PINS=(PyYAML==6.0.2 pyelftools==0.31 pykwalify==1.8.0 ruamel.yaml==0.19.1 python-dateutil==4.0.0 docopt==0.6.2
         packaging==26.4 tzdata==2026.6)

PICO_TAG=1.5.1
PICO_SHA=95f5e522be3919e36a47975ffd3b208c38880c14468bd489ac672cfe3cec803c
FREERTOS_TAG=V11.1.0
FREERTOS_SHA=0e21928b3bcc4f9bcaf7333fb1c8c0299d97e2ec9e13e3faa2c5a7ac8a3bc573
BOOTROM_SHA=3a3c4c617d83bc9b910a6fa7bfdffa11ce26ff89370271d861507be821cc49aa  # b2.elf

# What the builds give (two clean builds, the same bytes).
ZEPHYR_ELF_SHA=bdb0650806878179f3d2cb516d97520ddc1156ed16f4950ca553abce6e5004f9
RP2040_ELF_SHA=c0dc469df2d5b94690b5082569dea3adb04da9c16ee973bddc2435edadaf78dd
BOOTROM_BIN_SHA=9c19b46f068c21f90d200c514faad4a0d5cecfc978f155b8c9d25cb6bc2efd81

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
    check "$ZEPHYR_ELF_SHA" "$DEST/zephyr-nrf52840/zephyr.elf"
    check "$RP2040_ELF_SHA" "$DEST/freertos-rp2040/app.elf"
    check "$BOOTROM_BIN_SHA" "$DEST/freertos-rp2040/bootrom.bin"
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

build_zephyr() {
    local tc; tc="$(arm_toolchain)"
    fetch "https://github.com/zephyrproject-rtos/zephyr/archive/refs/tags/$ZEPHYR_TAG.tar.gz" "$ZEPHYR_SHA" "$DL/zephyr-${ZEPHYR_TAG#v}.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/cmsis/archive/$CMSIS_COMMIT.tar.gz" "$CMSIS_SHA" "$DL/cmsis-$CMSIS_COMMIT.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/hal_nordic/archive/$NORDIC_COMMIT.tar.gz" "$NORDIC_SHA" "$DL/hal_nordic-$NORDIC_COMMIT.tar.gz"
    local zephyr cmsis nordic
    zephyr="$(unpack "$DL/zephyr-${ZEPHYR_TAG#v}.tar.gz" zephyr)"
    # A module's name is its directory's when its module.yml has none.
    cmsis="$(unpack "$DL/cmsis-$CMSIS_COMMIT.tar.gz" cmsis)"
    nordic="$(unpack "$DL/hal_nordic-$NORDIC_COMMIT.tar.gz" hal_nordic)"
    if [[ ! -x "$WORK/venv/bin/python3" ]]; then
        say "a Python for Zephyr's build scripts"
        python3 -m venv "$WORK/venv"
        "$WORK/venv/bin/pip" install -q "${PY_PINS[@]}"
    fi
    local b="$WORK/build/zephyr"
    rm -rf "$b"; mkdir -p "$WORK/build"
    ZEPHYR_BASE="$zephyr" ZEPHYR_TOOLCHAIN_VARIANT=gnuarmemb GNUARMEMB_TOOLCHAIN_PATH="$tc" \
        cmake -G Ninja -S "$SRCDIR/zephyr-nrf52840" -B "$b" -DBOARD=nrf52840dk/nrf52840 \
        -DZEPHYR_MODULES="$cmsis;$nordic" -DPython3_EXECUTABLE="$WORK/venv/bin/python3" \
        -DUSER_CACHE_DIR="$WORK/zephyr-cache" \
        -DEXTRA_CFLAGS="-ffile-prefix-map=$WORK=. -ffile-prefix-map=$SRCDIR=." \
        -DEXTRA_AFLAGS="-ffile-prefix-map=$WORK=. -ffile-prefix-map=$SRCDIR=." >"$b.log" 2>&1 \
        || { tail -30 "$b.log" >&2; return 1; }
    ninja -C "$b" >>"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
    mkdir -p "$DEST/zephyr-nrf52840"
    cp "$b/zephyr/zephyr.elf" "$DEST/zephyr-nrf52840/zephyr.elf"
    cp "$nordic/nrfx/mdk/nrf52840.svd" "$DEST/zephyr-nrf52840/nrf52840.svd"
    cp "$SRCDIR/zephyr-nrf52840/expected.txt" "$DEST/zephyr-nrf52840/expected.txt"
    "$tc/bin/arm-none-eabi-size" "$DEST/zephyr-nrf52840/zephyr.elf"
}

build_rp2040() {
    local tc; tc="$(arm_toolchain)"
    fetch "https://github.com/raspberrypi/pico-sdk/archive/refs/tags/$PICO_TAG.tar.gz" "$PICO_SHA" "$DL/pico-sdk-$PICO_TAG.tar.gz"
    fetch "https://github.com/FreeRTOS/FreeRTOS-Kernel/archive/refs/tags/$FREERTOS_TAG.tar.gz" "$FREERTOS_SHA" "$DL/FreeRTOS-Kernel-${FREERTOS_TAG#V}.tar.gz"
    fetch "https://github.com/raspberrypi/pico-bootrom-rp2040/releases/download/b2/b2.elf" "$BOOTROM_SHA" "$DL/rp2040-bootrom-b2.elf"
    local sdk kernel
    sdk="$(unpack "$DL/pico-sdk-$PICO_TAG.tar.gz" pico-sdk)"
    kernel="$(unpack "$DL/FreeRTOS-Kernel-${FREERTOS_TAG#V}.tar.gz" FreeRTOS-Kernel)"
    local b="$WORK/build/rp2040"
    rm -rf "$b"; mkdir -p "$WORK/build"
    # CFLAGS/ASMFLAGS add to the SDK toolchain file's flags (-DCMAKE_C_FLAGS
    # would replace them).
    local map="-ffile-prefix-map=$WORK=. -ffile-prefix-map=$SRCDIR=."
    PICO_SDK_PATH="$sdk" FREERTOS_KERNEL_PATH="$kernel" PICO_TOOLCHAIN_PATH="$tc" PATH="$tc/bin:$PATH" \
        CFLAGS="$map" CXXFLAGS="$map" ASMFLAGS="$map" \
        cmake -G Ninja -S "$SRCDIR/freertos-rp2040" -B "$b" -DPICO_BOARD=pico -DCMAKE_BUILD_TYPE=Release >"$b.log" 2>&1 \
        || { tail -30 "$b.log" >&2; return 1; }
    PATH="$tc/bin:$PATH" ninja -C "$b" >>"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
    mkdir -p "$DEST/freertos-rp2040"
    cp "$b/app.elf" "$DEST/freertos-rp2040/app.elf"
    # boot2's checksummed assembly goes through a temporary file whose
    # random name (ccXXXXXX.o) is a FILE symbol: drop it.
    local s
    for s in $("$tc/bin/arm-none-eabi-readelf" -sW "$b/app.elf" | awk '$4 == "FILE" && $8 ~ /^cc[A-Za-z0-9]+\.o$/ {print $8}'); do
        "$tc/bin/arm-none-eabi-objcopy" --strip-symbol="$s" "$DEST/freertos-rp2040/app.elf"
    done
    cp "$sdk/src/rp2040/hardware_regs/rp2040.svd" "$DEST/freertos-rp2040/rp2040.svd"
    "$tc/bin/arm-none-eabi-objcopy" -O binary "$DL/rp2040-bootrom-b2.elf" "$DEST/freertos-rp2040/bootrom.bin"
    cp "$SRCDIR/freertos-rp2040/expected.txt" "$DEST/freertos-rp2040/expected.txt"
    "$tc/bin/arm-none-eabi-size" "$DEST/freertos-rp2040/app.elf"
}

case "${1:-}" in
    --verify) verify ;;
    "") build_zephyr; build_rp2040; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    zephyr) build_zephyr ;;
    rp2040) build_rp2040 ;;
    *) echo "usage: $0 [--verify|zephyr|rp2040]" >&2; exit 2 ;;
esac
