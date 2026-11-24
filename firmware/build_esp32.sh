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
FLASH32_SHA=""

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
    [[ -d "$IDF_DIR/.git" ]] || { echo "no ESP-IDF: run $0 idf first" >&2; exit 1; }
    local tc py
    tc="$(echo "$IDF_TOOLS_PATH"/tools/xtensa-esp-elf/*/xtensa-esp-elf/bin)"
    py="$(echo "$IDF_TOOLS_PATH"/python_env/idf5.5_py*_env)"
    export PATH="$py/bin:$tc:$PATH" IDF_PYTHON_ENV_PATH="$py"
    export ESP_ROM_ELF_DIR="$(echo "$IDF_TOOLS_PATH"/tools/esp-rom-elfs/*)/"
    export IDF_PATH="$IDF_DIR" IDF_SKIP_CHECK_SUBMODULES=1
    export GIT_CEILING_DIRECTORIES="$IMG"
    local proj="${WORK:-$IMG/_build}/esp32-hello_world"
    rm -rf "$proj"; mkdir -p "$(dirname "$proj")"
    cp -r "$IDF_DIR/examples/get-started/hello_world" "$proj"
    cat > "$proj/sdkconfig.defaults" <<'EOF'
CONFIG_IDF_TARGET="esp32"
CONFIG_APP_REPRODUCIBLE_BUILD=y
CONFIG_APP_COMPILE_TIME_DATE=n
EOF
    say "build hello_world for the esp32 (log: $proj/build.log)"
    (cd "$proj" && python3 "$IDF_PATH/tools/idf.py" -B build set-target esp32 build) > "$proj/build.log" 2>&1 \
        || { tail -40 "$proj/build.log" >&2; exit 1; }
    local out="$DEST/hello_world"
    mkdir -p "$out"
    (cd "$proj/build" && python3 -m esptool --chip esp32 merge_bin --output "$out/flash.bin.new" \
        --fill-flash-size 4MB @flash_args) >> "$proj/build.log" 2>&1
    mv "$out/flash.bin.new" "$out/flash.bin"
    cp "$proj/build/hello_world.elf" "$out/hello_world.elf"
    cp "$proj/build/bootloader/bootloader.elf" "$out/bootloader.elf"
    cp "$proj/sdkconfig" "$out/sdkconfig"
    write_efuse32 "$out/efuse.bin"
    rm -rf "$proj"
    check "$FLASH32_SHA" "$out/flash.bin"
}

case "${1:-all}" in
    --verify)
        check "$ROM32_SHA" "$DEST/esp32-v3-rom.bin"
        check "$ROM32_APP_SHA" "$DEST/esp32-v3-rom-app.bin"
        check "$FLASH32_SHA" "$DEST/hello_world/flash.bin"
        ;;
    qemu) build_qemu_xtensa ;;
    idf) build_idf_xtensa ;;
    app) build_app32 ;;
    all) build_qemu_xtensa; build_idf_xtensa; build_app32 ;;
    *) echo "usage: $0 [qemu|idf|app|--verify]" >&2; exit 2 ;;
esac
say "done"
