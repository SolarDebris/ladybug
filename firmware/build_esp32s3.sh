#!/usr/bin/env bash
# The ESP32-S3 material (PLAN.md M23, ESP-3): Espressif's QEMU fork for Xtensa
# (-M esp32s3, the same xtensa-softmmu build as the ESP32's: build_esp32.sh),
# the oracle; ESP-IDF's xtensa-esp-elf toolchain (its xtensa-esp32s3-elf
# compilers); and ESP-IDF's hello_world for the esp32s3, as the flash image
# both run.
#
#   firmware/build_esp32s3.sh            all three
#   firmware/build_esp32s3.sh qemu       only the QEMU fork's xtensa-softmmu
#   firmware/build_esp32s3.sh idf        only the Xtensa toolchain (and ESP-IDF)
#   firmware/build_esp32s3.sh app        only hello_world (needs idf)
#   firmware/build_esp32s3.sh apps       only M29 CV-2's crypto and psram apps
#   firmware/build_esp32s3.sh bus        only M29 CV-2's bus app, for the esp32c3
#                                        and the esp32s3 (firmware/esp-bus)
#   firmware/build_esp32s3.sh psram-oct  only M30 CV-3's psram app on octal PSRAM
#   firmware/build_esp32s3.sh bus2       only M30 CV-3's second bus app (esp-bus2)
#   firmware/build_esp32s3.sh --verify   check what is present
#
# Results (git-ignored):
#   firmware/images/_tools/qemu-esp/bin/qemu-system-xtensa    the fork
#   firmware/images/esp32s3/esp32s3_rev0_rom.bin  the ROM (a copy of QEMU's;
#       the fork loads the same image for both cores)
#   firmware/images/esp32s3/hello_world/flash.bin  the 4 MiB flash image
#       (bootloader at 0, partition table at 0x8000, the app at 0x10000)
#   firmware/images/esp32s3/hello_world/{bootloader,hello_world}.elf  symbols
#   firmware/images/esp32s3/hello_world/efuse.bin  idf.py qemu's eFuse image
#   firmware/images/esp32s3/{crypto,psram}/...  M29 CV-2's apps (firmware/
#       esp32s3/crypto, psram), the same files
#
# The pins (QEMU release, ESP-IDF tag) are build_esp32c3.sh's; WORK as there.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=build_esp32c3.sh
source "$HERE/build_esp32c3.sh"
DEST="$IMG/esp32s3"
mkdir -p "$DEST"

# pc-bios/esp32s3_rev0_rom.bin in the QEMU release: the ESP32-S3 mask ROM.
ROMS3_SHA=b5c7090cc22efce51c1323cef31ca96fcd673a5b1d1b1017e219d393f2659913
# What the app build gives (two builds, the same bytes).
FLASHS3_SHA=b30e2f630d994bdc620a531a45ffc534c6517748d34927310c0670debde28573
# M29 CV-2's apps (build_apps_s3).
CRYPTOS3_SHA=d1db2092175e1788a49cfb45cbb13e68f4b89ff1b36c3fee64dc83fb9b1441c8
PSRAMS3_SHA=02e56e0ee632df6dcccf38706f4f5470baf452b54fb362ec045bc7442b923147
BUSC3_SHA=e1d8a5038abf7c9b8496e81bfe8df3858b93e51b8f693e75c513368a25ac2133
BUSS3_SHA=bc70052b9ef313292116abcbf9f5bc674fede92a3d82644f0dc2939da908272a
# M30 CV-3's (build_psram_oct_s3, build_bus2).
PSRAMOCT_SHA=7708b4f873df34c2e7d9dd068562fd9a0b1779065d7aec8b9c8a25b03d9e888b
BUS2C3_SHA=6de6d5518d9316d6c0088861c9d36c458a5adaf599e604184dbfa59189ff209a
BUS2S3_SHA=e3e5546e2f8d3cbec2b8704ca164ca632da1e98d4fcb16acd15f7e69740e292c

build_qemu_s3() {
    if [[ -x "$QEMU_PREFIX/bin/qemu-system-xtensa" ]]; then
        say "QEMU fork (xtensa) already installed"
    else
        build_qemu_target xtensa-softmmu
    fi
    check "$ROMS3_SHA" "$QEMU_PREFIX/share/qemu/esp32s3_rev0_rom.bin"
    cp "$QEMU_PREFIX/share/qemu/esp32s3_rev0_rom.bin" "$DEST/esp32s3_rev0_rom.bin"
}

build_idf_s3() {
    build_idf
    python3 "$IDF_DIR/tools/idf_tools.py" --non-interactive install xtensa-esp-elf
    rm -rf "$IDF_TOOLS_PATH/dist"
}

# idf.py qemu's eFuse image for the esp32s3 (qemu_ext.py's default_efuse:
# all zero but chip revision 0.3).
write_efuse_s3() {
    python3 -I -c '
import re, sys
src = open(sys.argv[1]).read()
blk = src[src.index("\x27esp32s3\x27: QemuTarget("):]
blk = blk[:blk.index("strap_mode")]
hexs = "".join(re.findall(r"\x27([0-9a-f]{8,})\x27", blk))
open(sys.argv[2], "wb").write(bytes.fromhex(hexs))' "$IDF_DIR/tools/idf_py_actions/qemu_ext.py" "$1"
}

build_app_s3() {
    build_project esp32s3 xtensa-esp-elf "$IDF_DIR/examples/get-started/hello_world" hello_world "$DEST/hello_world"
    write_efuse_s3 "$DEST/hello_world/efuse.bin"
    check "$FLASHS3_SHA" "$DEST/hello_world/flash.bin"
}

# M29 CV-2 (PLAN.md): mbedTLS's self-tests, the SHA-512 modes, GDMA's
# memory-to-memory channel, HMAC and DS on the S3's blocks
# (firmware/esp32s3/crypto).
build_apps_s3() {
    build_project esp32s3 xtensa-esp-elf "$HERE/esp32s3/crypto" crypto "$DEST/crypto" \
        CONFIG_ESP_TASK_WDT_INIT=n CONFIG_ESP_MAIN_TASK_STACK_SIZE=16384
    write_efuse_s3 "$DEST/crypto/efuse.bin"
    check "$CRYPTOS3_SHA" "$DEST/crypto/flash.bin"
    build_psram_s3
}

# M29 CV-2: ESP-IDF on quad PSRAM (the fork's default; it runs with -m 2M):
# the heap in it, a pattern through the cache window, GDMA to and from it
# (firmware/esp32s3/psram).
build_psram_s3() {
    build_project esp32s3 xtensa-esp-elf "$HERE/esp32s3/psram" psram "$DEST/psram" \
        CONFIG_ESP_TASK_WDT_INIT=n CONFIG_SPIRAM=y CONFIG_SPIRAM_MODE_QUAD=y
    write_efuse_s3 "$DEST/psram/efuse.bin"
    check "$PSRAMS3_SHA" "$DEST/psram/flash.bin"
}

# M30 CV-3: the same app on octal PSRAM (CONFIG_SPIRAM_MODE_OCT; the fork
# runs it with -m 4M -global driver=ssi_psram,property=is_octal,value=true).
build_psram_oct_s3() {
    build_project esp32s3 xtensa-esp-elf "$HERE/esp32s3/psram" psram "$DEST/psram-oct" \
        CONFIG_ESP_TASK_WDT_INIT=n CONFIG_SPIRAM=y CONFIG_SPIRAM_MODE_OCT=y
    write_efuse_s3 "$DEST/psram-oct/efuse.bin"
    check "$PSRAMOCT_SHA" "$DEST/psram-oct/flash.bin"
}

# M29 CV-2: ESP-IDF's i2c_master and spi_master on I2C0 and SPI2, which the
# fork does not model on these chips (firmware/esp-bus), for both.
build_bus() {
    build_project esp32c3 riscv32-esp-elf "$HERE/esp-bus" bus "$IMG/esp32c3/bus" CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse "$IMG/esp32c3/bus/efuse.bin"
    check "$BUSC3_SHA" "$IMG/esp32c3/bus/flash.bin"
    build_project esp32s3 xtensa-esp-elf "$HERE/esp-bus" bus "$DEST/bus" CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse_s3 "$DEST/bus/efuse.bin"
    check "$BUSS3_SHA" "$DEST/bus/flash.bin"
}

# M30 CV-3: spi_master with DMA (GDMA's SPI2 channel) and the i2c_slave
# driver (firmware/esp-bus2), for both.
build_bus2() {
    build_project esp32c3 riscv32-esp-elf "$HERE/esp-bus2" bus2 "$IMG/esp32c3/bus2" CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse "$IMG/esp32c3/bus2/efuse.bin"
    check "$BUS2C3_SHA" "$IMG/esp32c3/bus2/flash.bin"
    build_project esp32s3 xtensa-esp-elf "$HERE/esp-bus2" bus2 "$DEST/bus2" CONFIG_ESP_TASK_WDT_INIT=n
    write_efuse_s3 "$DEST/bus2/efuse.bin"
    check "$BUS2S3_SHA" "$DEST/bus2/flash.bin"
}

case "${1:-all}" in
    --verify)
        check "$ROMS3_SHA" "$DEST/esp32s3_rev0_rom.bin"
        check "$FLASHS3_SHA" "$DEST/hello_world/flash.bin"
        check "$CRYPTOS3_SHA" "$DEST/crypto/flash.bin"
        check "$PSRAMS3_SHA" "$DEST/psram/flash.bin"
        check "$PSRAMOCT_SHA" "$DEST/psram-oct/flash.bin"
        check "$BUSC3_SHA" "$IMG/esp32c3/bus/flash.bin"
        check "$BUSS3_SHA" "$DEST/bus/flash.bin"
        check "$BUS2C3_SHA" "$IMG/esp32c3/bus2/flash.bin"
        check "$BUS2S3_SHA" "$DEST/bus2/flash.bin"
        ;;
    qemu) build_qemu_s3 ;;
    idf) build_idf_s3 ;;
    app) build_app_s3 ;;
    apps) build_apps_s3 ;;
    psram) build_psram_s3 ;;
    psram-oct) build_psram_oct_s3 ;;
    bus2) build_bus2 ;;
    bus) build_bus ;;
    all) build_qemu_s3; build_idf_s3; build_app_s3; build_apps_s3; build_bus ;;
    *) echo "usage: $0 [qemu|idf|app|apps|psram|psram-oct|bus|bus2|--verify]" >&2; exit 2 ;;
esac
say "done"
