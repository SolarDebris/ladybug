#!/usr/bin/env bash
# The ESP32 material (PLAN.md M23, ESP-2): Espressif's QEMU fork for Xtensa
# (-M esp32), the oracle, built from the same release source as the esp32c3's
# (build_esp32c3.sh); ESP-IDF's xtensa-esp32-elf toolchain; and ESP-IDF's
# hello_world for the esp32, as the flash image both run.
#
#   firmware/build_esp32.sh            all three
#   firmware/build_esp32.sh qemu       only the QEMU fork's xtensa-softmmu
#   firmware/build_esp32.sh idf        only the Xtensa toolchain (and ESP-IDF)
#   firmware/build_esp32.sh app        only hello_world (needs idf)
#   firmware/build_esp32.sh eth        only M29 CV-2's Ethernet app (firmware/esp32/eth)
#   firmware/build_esp32.sh --verify   check what is present
#
# Results (git-ignored):
#   firmware/images/_tools/qemu-esp/bin/qemu-system-xtensa    the fork
#   firmware/images/esp32/esp32-v3-rom.bin       the ROM (a copy of QEMU's)
#   firmware/images/esp32/hello_world/flash.bin  the 4 MiB flash image
#       (bootloader at 0x1000, partition table at 0x8000, the app at 0x10000)
#   firmware/images/esp32/hello_world/{bootloader,hello_world}.elf  symbols
#
# The pins (QEMU release, ESP-IDF tag) are build_esp32c3.sh's; WORK as there.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=build_esp32c3.sh
source "$HERE/build_esp32c3.sh"
DEST="$IMG/esp32"
mkdir -p "$DEST"

# pc-bios/esp32-v3-rom.bin in the QEMU release: the ESP32 (rev 3) mask ROM.
ROM32_SHA=9115bbcd03da9f54d3baca5ad94d588a43da54ed332347137ba3dc9010df258b
# pc-bios/esp32-v3-rom-app.bin: the APP_CPU's view of the same ROM (its data
# pointers moved), which the fork maps for cpu1 alone.
ROM32_APP_SHA=6d3240e7cdb1ec9c1d683515e0a8578e9fb8ece3e7736cb9a996512c656e8442
# What the app build gives (two builds, the same bytes).
FLASH32_SHA=1f1405e8feba74b1c21c923b926bc81f60fe2d67b861adede76cce5b0d3a2850
# M29 CV-2's Ethernet app (build_eth32).
ETH32_SHA=ffffb40b1ef6639f97f64f49383788db8194973c6dbf4f347961702626068a1f

build_qemu_xtensa() {
    if [[ -x "$QEMU_PREFIX/bin/qemu-system-xtensa" ]]; then
        say "QEMU fork (xtensa) already installed"
    else
        build_qemu_target xtensa-softmmu
    fi
    check "$ROM32_SHA" "$QEMU_PREFIX/share/qemu/esp32-v3-rom.bin"
    cp "$QEMU_PREFIX/share/qemu/esp32-v3-rom.bin" "$DEST/esp32-v3-rom.bin"
    check "$ROM32_APP_SHA" "$QEMU_PREFIX/share/qemu/esp32-v3-rom-app.bin"
    cp "$QEMU_PREFIX/share/qemu/esp32-v3-rom-app.bin" "$DEST/esp32-v3-rom-app.bin"
}

build_idf_xtensa() {
    build_idf
    python3 "$IDF_DIR/tools/idf_tools.py" --non-interactive install xtensa-esp-elf
    rm -rf "$IDF_TOOLS_PATH/dist"
}

# idf.py qemu's eFuse image for the esp32 (qemu_ext.py's default_efuse).
write_efuse32() {
    python3 -I -c '
import re, sys
src = open(sys.argv[1]).read()
blk = src[src.index("\x27esp32\x27: QemuTarget("):]
blk = blk[:blk.index("strap_mode")]
hexs = "".join(re.findall(r"\x27([0-9a-f]{8,})\x27", blk))
open(sys.argv[2], "wb").write(bytes.fromhex(hexs))' "$IDF_DIR/tools/idf_py_actions/qemu_ext.py" "$1"
}

build_app32() {
    build_project esp32 xtensa-esp-elf "$IDF_DIR/examples/get-started/hello_world" hello_world "$DEST/hello_world"
    write_efuse32 "$DEST/hello_world/efuse.bin"
    check "$FLASH32_SHA" "$DEST/hello_world/flash.bin"
}

# M29 CV-2 (PLAN.md): esp_eth on the internal EMAC and a LAN87xx PHY, lwIP
# with a static address, a TCP echo and a UDP pong (firmware/esp32/eth).
build_eth32() {
    # lwIP: a submodule hello_world's build does not read.
    git -C "$IDF_DIR" submodule update --quiet --init --depth 1 components/lwip/lwip
    build_project esp32 xtensa-esp-elf "$HERE/esp32/eth" eth "$DEST/eth" CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse32 "$DEST/eth/efuse.bin"
    check "$ETH32_SHA" "$DEST/eth/flash.bin"
}

case "${1:-all}" in
    --verify)
        check "$ROM32_SHA" "$DEST/esp32-v3-rom.bin"
        check "$ROM32_APP_SHA" "$DEST/esp32-v3-rom-app.bin"
        check "$FLASH32_SHA" "$DEST/hello_world/flash.bin"
        check "$ETH32_SHA" "$DEST/eth/flash.bin"
        ;;
    qemu) build_qemu_xtensa ;;
    idf) build_idf_xtensa ;;
    app) build_app32 ;;
    eth) build_eth32 ;;
    all) build_qemu_xtensa; build_idf_xtensa; build_app32; build_eth32 ;;
    *) echo "usage: $0 [qemu|idf|app|eth|--verify]" >&2; exit 2 ;;
esac
say "done"
