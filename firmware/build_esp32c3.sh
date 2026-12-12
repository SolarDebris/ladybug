#!/usr/bin/env bash
# The ESP32-C3 material (PLAN.md M20, ESP32-C3): Espressif's QEMU fork, the
# oracle, built from its release source; ESP-IDF and its RISC-V toolchain;
# and ESP-IDF's hello_world for the esp32c3, as the flash image both run.
#
#   firmware/build_esp32c3.sh            all three (the first time: ~30 min)
#   firmware/build_esp32c3.sh qemu       only the QEMU fork
#   firmware/build_esp32c3.sh idf        only ESP-IDF and its tools
#   firmware/build_esp32c3.sh app        only hello_world (needs idf)
#   firmware/build_esp32c3.sh apps       only M23's crypto, uart_echo and fuzz
#   firmware/build_esp32c3.sh fuzz       only M23 FZ-2's fuzz target app
#   firmware/build_esp32c3.sh openeth    only M33 FT-12's Ethernet app (firmware/esp32c3/openeth)
#   firmware/build_esp32c3.sh wifi       only M33 FT-12's Wi-Fi station app (firmware/esp32c3/wifi)
#   firmware/build_esp32c3.sh --verify   check what is present
#
# Results (git-ignored):
#   firmware/images/_tools/qemu-esp/bin/qemu-system-riscv32   the fork
#   firmware/images/_tools/qemu-esp/share/qemu/esp32c3-rom.bin its ROM image
#   firmware/images/esp32c3/hello_world/flash.bin   the 4 MiB flash image
#       (bootloader at 0, partition table at 0x8000, the app at 0x10000)
#   firmware/images/esp32c3/hello_world/{bootloader,hello_world}.elf  symbols
#   firmware/images/esp32c3/esp32c3-rom.bin         the ROM (a copy of QEMU's)
#   firmware/images/esp32c3/openeth/flash.bin       M33 FT-12's Ethernet app
#       (with openeth.elf and bootloader.elf; --verify asks for it)
#   firmware/images/esp32c3/wifi/flash.bin          M33 FT-12's Wi-Fi station app
#       (with wifi.elf, whose symbols plugins/hle/esp_wifi.lua replaces
#       Espressif's Wi-Fi libraries by; --verify asks for it)
#
# Needs: a C compiler, meson, ninja, glib, pixman, libgcrypt and libslirp for
# QEMU; git, cmake, ninja and python3 (with venv) for ESP-IDF. Everything is
# downloaded from Espressif's GitHub repositories and the tool mirror ESP-IDF's
# own idf_tools.py uses, pinned by SHA-256 (or by git tag and commit).
#
# The disk's btrfs metadata is the constraint (see build_riscv64.sh): only
# what hello_world on the esp32c3 needs is installed -- QEMU's source without
# its roms/ tree, its build tree deleted once installed; ESP-IDF shallow, with
# only the submodules the build asks for, and its build/ deleted once the
# images are copied out.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl/esp32c3"
SRC="$IMG/_src"
TOOLS="$IMG/_tools"
DEST="$IMG/esp32c3"
mkdir -p "$DL" "$SRC" "$TOOLS" "$DEST"

# Espressif's QEMU fork: the esp-develop branch's release of 2026-11-09.
QEMU_TAG=esp-develop-9.2.2-20261109
QEMU_VER=esp_develop_9.2.2_20261109
QEMU_SRC_SHA=8de22e32eccaccfdc4c3429abf9a3a546c76120fcf129ee8d66a75383e33bdc4
# Its ESP32-C3 ROM image (pc-bios/esp32c3-rom.bin in that release).
ROM_SHA=0de1e65020e803bea0d7443dca149d61895e01fca3bb9c82d073234eebd73f99
QEMU_PREFIX="$TOOLS/qemu-esp"

# ESP-IDF: a release tag, and the commit it names.
IDF_TAG=v5.5.6
IDF_COMMIT=880a203ae603d08a94d06aa01e0d6761958e5e9e
IDF_DIR="$TOOLS/esp-idf-$IDF_TAG"
export IDF_TOOLS_PATH="$TOOLS/espressif"

# What the app build gives (two builds, the same bytes).
FLASH_SHA=1ea2a426ccbe3f9bb83ca939824abf075fcaf8be361ec333f4df09f33005de61
# M23's apps (build_apps).
CRYPTO_SHA=f5fe3073989f68b24a6e608926f891bd0e29a22ff526750ace72b9ee088e1620
ECHO_SHA=b47b70b03b856f227c456ef1a13cdb1405c7be9bb4c625c4f1ffbd80a58ec00e
# M23 FZ-2's fuzz target (build_fuzz).
FUZZ_SHA=77f9790a0d41eaad2ef5321cda12cc554986bab465b0ce1d4655f9d63b93cc28
# M33 FT-12's Ethernet app (build_openeth).
OPENETH_SHA=6ee40901aa54f78b99bc23fb8c0753caaf04614bdc800edadbf49dda2006b4fb
# M33 FT-12's Wi-Fi station app (build_wifi).
WIFI_SHA=c262c113c9e12536428a2dc9ab0e2922e418907a2a0c8bbe56eaa67271d7b00e

say() { printf '==> %s\n' "$*"; }

fetch() {
    local url="$1" sum="$2" dest="$3"
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    say "download $(basename "$dest")"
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

# One softmmu target of the fork into $QEMU_PREFIX: riscv32-softmmu for the
# esp32c3, xtensa-softmmu for the esp32 (build_esp32.sh). Each is built on
# its own, so adding one leaves the other's binary as it was. WORK (default
# $IMG/_build) holds the source and the build tree while it builds; on a
# btrfs short of metadata, point it at a tmpfs.
build_qemu_target() {
    local target="$1"
    fetch "https://github.com/espressif/qemu/releases/download/$QEMU_TAG/qemu-$QEMU_VER-src.tar.xz" \
        "$QEMU_SRC_SHA" "$DL/qemu-$QEMU_VER-src.tar.xz"
    local work="${WORK:-$IMG/_build}"
    local src="$work/qemu-$QEMU_VER-src"
    mkdir -p "$work"
    # roms/ is 112k files of firmware sources QEMU's build does not need.
    [[ -d "$src" ]] || tar -xJf "$DL/qemu-$QEMU_VER-src.tar.xz" -C "$work" --exclude='*/roms/*'
    local build="$work/qemu-esp-$target"
    rm -rf "$build"; mkdir -p "$build"
    say "configure QEMU $target (log: $build/build.log)"
    (cd "$build" && "$src/configure" --prefix="$QEMU_PREFIX" --target-list="$target" \
        --enable-gcrypt --enable-slirp --disable-docs --disable-sdl --disable-gtk --disable-vnc \
        --disable-opengl --disable-virglrenderer --disable-spice --disable-curses --disable-tools \
        --disable-guest-agent --disable-werror --disable-capstone --disable-xen --disable-kvm \
        --disable-pa --disable-alsa --disable-jack --disable-oss --disable-pipewire --disable-sndio \
        --disable-libusb --disable-usb-redir --disable-smartcard --disable-rbd --disable-glusterfs \
        --disable-libiscsi --disable-libnfs --disable-libssh --disable-bpf --disable-vde \
        --disable-rust --disable-plugins) > "$build/build.log" 2>&1 \
        || { tail -40 "$build/build.log" >&2; exit 1; }
    say "build QEMU $target"
    make -C "$build" -j"$(nproc)" >> "$build/build.log" 2>&1 || { tail -40 "$build/build.log" >&2; exit 1; }
    make -C "$build" install >> "$build/build.log" 2>&1 || { tail -40 "$build/build.log" >&2; exit 1; }
    # The build tree and the source are ~25k files: not kept (the tarball is).
    rm -rf "$build" "$src"
}

build_qemu() {
    if [[ -x "$QEMU_PREFIX/bin/qemu-system-riscv32" ]] && check "$ROM_SHA" "$QEMU_PREFIX/share/qemu/esp32c3-rom.bin" 2>/dev/null; then
        say "QEMU fork (riscv32) already installed"
    else
        build_qemu_target riscv32-softmmu
    fi
    check "$ROM_SHA" "$QEMU_PREFIX/share/qemu/esp32c3-rom.bin"
    cp "$QEMU_PREFIX/share/qemu/esp32c3-rom.bin" "$DEST/esp32c3-rom.bin"
}

# The submodules a minimal hello_world build for the esp32c3 reads; ESP-IDF's
# own check would clone all 23 (Bluetooth and Wi-Fi blobs, OpenThread, ...).
IDF_SUBMODULES=(components/heap/tlsf components/mqtt/esp-mqtt components/cmock/CMock components/mbedtls/mbedtls components/bootloader/subproject/components/micro-ecc/micro-ecc)

build_idf() {
    if [[ ! -d "$IDF_DIR/.git" ]]; then
        say "clone ESP-IDF $IDF_TAG"
        git clone --quiet --depth 1 --branch "$IDF_TAG" --single-branch \
            https://github.com/espressif/esp-idf.git "$IDF_DIR"
    fi
    local head; head="$(git -C "$IDF_DIR" rev-parse HEAD)"
    [[ -z "$IDF_COMMIT" || "$head" == "$IDF_COMMIT" ]] || { echo "ESP-IDF $IDF_TAG is $head, not $IDF_COMMIT" >&2; exit 1; }
    git -C "$IDF_DIR" submodule update --quiet --init --depth 1 "${IDF_SUBMODULES[@]}"
    # The toolchain and the ROM ELFs only (no GDB, no OpenOCD), from the URLs
    # and SHA-256s of ESP-IDF's tools/tools.json; then its Python environment.
    python3 "$IDF_DIR/tools/idf_tools.py" --non-interactive install riscv32-esp-elf esp-rom-elfs
    python3 "$IDF_DIR/tools/idf_tools.py" --non-interactive install-python-env
    # pip's caches are thousands of small files.
    rm -rf "$IDF_TOOLS_PATH/dist"
}

# The eFuse block image `idf.py qemu` gives the fork: the esp32c3 entry's
# default_efuse in ESP-IDF's tools/idf_py_actions/qemu_ext.py (all zero but
# chip revision 0.3).
write_efuse() {
    python3 -I -c '
import re, sys
src = open(sys.argv[1]).read()
blk = src[src.index("\x27esp32c3\x27: QemuTarget("):]
blk = blk[:blk.index("strap_mode")]
hexs = "".join(re.findall(r"\x27([0-9a-f]{8,})\x27", blk))
open(sys.argv[2], "wb").write(bytes.fromhex(hexs))' "$IDF_DIR/tools/idf_py_actions/qemu_ext.py" "$1"
}

# An ESP-IDF project built into a flash image:
#   build_project CHIP TOOLCHAIN SRC NAME OUT [sdkconfig lines...]
# CHIP the IDF target, TOOLCHAIN its tools.json name, SRC the project (copied
# to a scratch tree), NAME its ELF's name, OUT where the images go.
build_project() {
    local chip="$1" toolchain="$2" src="$3" name="$4" out="$5"
    shift 5
    [[ -d "$IDF_DIR/.git" ]] || { echo "no ESP-IDF: run $0 idf first" >&2; exit 1; }
    # ESP-IDF's export.sh, for the tools installed (its own `export` wants
    # every tool of every target).
    local tc py
    tc="$(echo "$IDF_TOOLS_PATH"/tools/"$toolchain"/*/"$toolchain"/bin)"
    py="$(echo "$IDF_TOOLS_PATH"/python_env/idf5.5_py*_env)"
    (
    export PATH="$py/bin:$tc:$PATH" IDF_PYTHON_ENV_PATH="$py"
    export ESP_ROM_ELF_DIR="$(echo "$IDF_TOOLS_PATH"/tools/esp-rom-elfs/*)/"
    export IDF_PATH="$IDF_DIR" IDF_SKIP_CHECK_SUBMODULES=1
    # Reproducible: no build paths or git describe in the images.
    export GIT_CEILING_DIRECTORIES="$IMG"
    local proj="${WORK:-$IMG/_build}/$chip-$name"
    rm -rf "$proj"; mkdir -p "$(dirname "$proj")"
    cp -r "$src" "$proj"
    {
        echo "CONFIG_IDF_TARGET=\"$chip\""
        echo "CONFIG_APP_REPRODUCIBLE_BUILD=y"
        echo "CONFIG_APP_COMPILE_TIME_DATE=n"
        for l in "$@"; do echo "$l"; done
    } > "$proj/sdkconfig.defaults"
    say "build $name for the $chip (log: $proj/build.log)"
    (cd "$proj" && python3 "$IDF_PATH/tools/idf.py" -B build set-target "$chip" build) > "$proj/build.log" 2>&1 \
        || { tail -40 "$proj/build.log" >&2; exit 1; }
    mkdir -p "$out"
    # Written aside and moved in: a QEMU running the old image reads it as it goes.
    (cd "$proj/build" && python3 -m esptool --chip "$chip" merge_bin --output "$out/flash.bin.new" \
        --fill-flash-size 4MB @flash_args) >> "$proj/build.log" 2>&1
    mv "$out/flash.bin.new" "$out/flash.bin"
    cp "$proj/build/$name.elf" "$out/$name.elf"
    cp "$proj/build/bootloader/bootloader.elf" "$out/bootloader.elf"
    cp "$proj/build/partition_table/partition-table.bin" "$out/partition-table.bin"
    cp "$proj/sdkconfig" "$out/sdkconfig"
    # The build tree is thousands of objects: not kept.
    rm -rf "$proj"
    )
}

build_app() {
    build_project esp32c3 riscv32-esp-elf "$IDF_DIR/examples/get-started/hello_world" hello_world "$DEST/hello_world"
    write_efuse "$DEST/hello_world/efuse.bin"
    check "$FLASH_SHA" "$DEST/hello_world/flash.bin"
}

# M23's apps (PLAN.md E1-1): mbedTLS's self-tests, HMAC and DS on the crypto
# blocks (firmware/esp32c3/crypto); ESP-IDF's uart_echo on UART0, the
# console's UART, at its pins.
build_apps() {
    build_project esp32c3 riscv32-esp-elf "$HERE/esp32c3/crypto" crypto "$DEST/crypto" \
        CONFIG_ESP_TASK_WDT_INIT=n CONFIG_ESP_MAIN_TASK_STACK_SIZE=16384
    write_efuse "$DEST/crypto/efuse.bin"
    check "$CRYPTO_SHA" "$DEST/crypto/flash.bin"
    build_project esp32c3 riscv32-esp-elf "$IDF_DIR/examples/peripherals/uart/uart_echo" uart_echo "$DEST/uart_echo" \
        CONFIG_EXAMPLE_UART_PORT_NUM=0 CONFIG_EXAMPLE_UART_RXD=20 CONFIG_EXAMPLE_UART_TXD=21
    write_efuse "$DEST/uart_echo/efuse.bin"
    check "$ECHO_SHA" "$DEST/uart_echo/flash.bin"
    build_fuzz
}

# M23 FZ-2 (PLAN.md): FZ-1's packet parser with its planted overflow as an
# app reading UART0 through the driver (firmware/esp32c3/fuzz).
build_fuzz() {
    build_project esp32c3 riscv32-esp-elf "$HERE/esp32c3/fuzz" fuzz "$DEST/fuzz" \
        CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse "$DEST/fuzz/efuse.bin"
    check "$FUZZ_SHA" "$DEST/fuzz/flash.bin"
}

# M33 FT-12 stage 6 (PLAN.md): esp_eth on the OpenCores MAC the fork gives
# the chip (CONFIG_ETH_USE_OPENETH) and its DP83848 PHY, lwIP with a static
# address, a TCP echo and a UDP pong (firmware/esp32c3/openeth).
build_openeth() {
    # lwIP: a submodule hello_world's build does not read.
    git -C "$IDF_DIR" submodule update --quiet --init --depth 1 components/lwip/lwip
    build_project esp32c3 riscv32-esp-elf "$HERE/esp32c3/openeth" openeth "$DEST/openeth" \
        CONFIG_ETH_USE_OPENETH=y CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse "$DEST/openeth/efuse.bin"
    check "$OPENETH_SHA" "$DEST/openeth/flash.bin"
}

# M33 FT-12 stage 6, second half (PLAN.md): ESP-IDF's Wi-Fi station on
# Espressif's own Wi-Fi, PHY and coexistence libraries (binary, three
# submodules pinned by ESP-IDF's tag), lwIP with a static address, the TCP
# echo and UDP pong of openeth (firmware/esp32c3/wifi). The image is an
# ordinary one; ladybug replaces the libraries at their API
# (plugins/hle/esp_wifi.lua, machines/esp32c3-wifi.json).
build_wifi() {
    git -C "$IDF_DIR" submodule update --quiet --init --depth 1 components/lwip/lwip \
        components/esp_wifi/lib components/esp_phy/lib components/esp_coex/lib
    build_project esp32c3 riscv32-esp-elf "$HERE/esp32c3/wifi" wifi "$DEST/wifi" \
        CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse "$DEST/wifi/efuse.bin"
    check "$WIFI_SHA" "$DEST/wifi/flash.bin"
}

# Sourced by build_esp32.sh for its functions; run, it does its own.
[[ "${BASH_SOURCE[0]}" == "$0" ]] || return 0

case "${1:-all}" in
    --verify)
        check "$ROM_SHA" "$DEST/esp32c3-rom.bin"
        check "$FLASH_SHA" "$DEST/hello_world/flash.bin"
        check "$CRYPTO_SHA" "$DEST/crypto/flash.bin"
        check "$ECHO_SHA" "$DEST/uart_echo/flash.bin"
        check "$FUZZ_SHA" "$DEST/fuzz/flash.bin"
        check "$OPENETH_SHA" "$DEST/openeth/flash.bin"
        check "$WIFI_SHA" "$DEST/wifi/flash.bin"
        ;;
    qemu) build_qemu ;;
    idf) build_idf ;;
    app) build_app ;;
    apps) build_apps ;;
    fuzz) build_fuzz ;;
    openeth) build_openeth ;;
    wifi) build_wifi ;;
    all) build_qemu; build_idf; build_app; build_apps; build_openeth; build_wifi ;;
    *) echo "usage: $0 [qemu|idf|app|apps|fuzz|openeth|wifi|--verify]" >&2; exit 2 ;;
esac
say "done"
