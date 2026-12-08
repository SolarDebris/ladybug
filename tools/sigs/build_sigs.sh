#!/usr/bin/env bash
# The signatures `ladybug identify` compiles in (src/analysis/sigs/*.sig.gz), from
# pinned sources (PLAN.md M28 RH-3). Each input is pinned by SHA-256 (the
# toolchains' release tarballs, GitHub tarballs by commit) or, for ESP-IDF,
# by the tag firmware/build_esp32c3.sh installs.
#
#   tools/sigs/build_sigs.sh [WORK]     WORK: downloads and builds (default
#                                       $TMPDIR/ladybug-sigs); several GB free
#
# thumb.sig.gz:
#   newlib 2.5.0, newlib-nano, libm, libgcc 6.3.1 of GNU Arm Embedded
#     6-2017-q2-update (the P2IM firmware's toolchain), thumb v6-m, v7-m,
#     v7e-m soft and v7e-m/fpv4-sp/hard;
#   newlib 4.4.0, newlib-nano, libm, libgcc 14.2.1 of Arm GNU Toolchain
#     14.2.Rel1, thumb v6-m/nofp, v7-m/nofp, v7e-m/nofp, v7e-m+fp/hard;
#   STM32F4 HAL v1.7.6 (STM32F429xx; cmsis_device_f4 v2.6.4) by gcc 6.3.1
#     at -O0, -Og, -Os, -O2, soft float;
#   STM32G4 HAL v1.2.7 (STM32G474xx; cmsis_device_g4 v1.2.6) by gcc 14.2.1
#     at -O0, -Og, -Os, -O2, fpv4-sp hard float.
# riscv32.sig.gz:
#   ESP-IDF v5.5.6's libraries (FreeRTOS, esp_system, hal, newlib 4.3.0 of
#     esp-14.2.0_20260121, ...) as linked into its hello_world and
#     uart_echo for the ESP32-C3 -- with -Wl,--emit-relocs, so linker
#     relaxation's shortened calls are what the signatures hold.
#
# Licences of what the signatures are derived from: newlib (BSD-style, see
# its COPYING.NEWLIB), libgcc (GPL-3.0 with the GCC Runtime Library
# Exception), STM32 HAL and CMSIS device files (BSD-3-Clause), CMSIS core
# (Apache-2.0), ESP-IDF (Apache-2.0), FreeRTOS (MIT). A signature holds
# masked code bytes and names, not source.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
IMG="$REPO/firmware/images"
WORK="${1:-${TMPDIR:-/tmp}/ladybug-sigs}"
DL="$WORK/dl"
OUT="$REPO/src/analysis/sigs"
GEN=(python3 "$HERE/gen_sigs.py")
mkdir -p "$DL" "$WORK/src" "$WORK/obj" "$WORK/sig" "$OUT"

GCC6_URL=https://developer.arm.com/-/media/Files/downloads/gnu-rm/6-2017q2/gcc-arm-none-eabi-6-2017-q2-update-linux.tar.bz2
GCC6_SHA=e68e4b2fe348ecb567c27985355dff75b65319a0f6595d44a18a8c5e05887cc3
ARM14_VER=14.2.rel1
ARM14_URL=https://developer.arm.com/-/media/Files/downloads/gnu/$ARM14_VER/binrel/arm-gnu-toolchain-$ARM14_VER-x86_64-arm-none-eabi.tar.xz
ARM14_SHA=62a63b981fe391a9cbad7ef51b17e49aeaa3e7b0d029b36ca1e9c3b2a9b78823
F4HAL_COMMIT=f2aeb9ebc325f19912c1dd2c84fd36a8335c1bff   # stm32f4xx_hal_driver v1.7.6
F4HAL_SHA=60ce59803e8566115120befb8f55f68f66a51f2089fc8c1ae82fe7b3f99b5e12
F4DEV_COMMIT=4cf505380bf123941fd485b1ae01c0747dca3792   # cmsis_device_f4 v2.6.4
F4DEV_SHA=7269d00a3ae9dcc39c8e06c061ff249946688383e0eacf965d43170b41316474
CORE540_COMMIT=9f95ff5b6ba01db09552b84a0ab79607060a2666 # cmsis_core v5.4.0
CORE540_SHA=5d9ca7143822787fbe48d47c21e57f59b6528c4a3135dcc632f7803070017302
G4HAL_COMMIT=f5929f431f9effe45fbe18f5337e4753ced9ac92   # stm32g4xx_hal_driver v1.2.7
G4HAL_SHA=08616f4ce3dcb3089386409b3a204c0e93ca560f5d5c180df0c1d3af729095e3
G4DEV_COMMIT=25664ddc3a7624ae9627ae8c4c672073dc5b2539   # cmsis_device_g4 v1.2.6
G4DEV_SHA=29f1c6a51740012cb6fec5c75ec175b1aac1f1a98adc2989eff4f5f5dbb4c6b5
CORE59_COMMIT=b7487de1303e2eb77c402432e368691e9dcfb5f0  # cmsis_core v5.9.0_20250520
CORE59_SHA=ea3e2439d1f1c8ed54c4f7f86cb24af9d93ccceb2971d1e9eac12edf7e12f204
IDF_TAG=v5.5.6
OPTS=(-O0 -Og -Os -O2)

say() { printf '==> %s\n' "$*"; }

fetch() {
    local url="$1" sum="$2" dest="$3"
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then return 0; fi
    say "download $(basename "$dest")"
    curl -fL --retry 3 -o "$dest.part" "$url"
    echo "$sum  $dest.part" | sha256sum -c --status || { echo "SHA-256 mismatch for $url" >&2; sha256sum "$dest.part" >&2; rm -f "$dest.part"; exit 1; }
    mv "$dest.part" "$dest"
}

# A GitHub tarball by commit, unpacked once; prints where.
github() {
    local repo="$1" commit="$2" sum="$3" f="$DL/$(basename "$1")-$2.tar.gz"
    fetch "https://codeload.github.com/$repo/tar.gz/$commit" "$sum" "$f"
    local d="$WORK/src/$(basename "$repo")-$commit"
    [[ -d "$d" ]] || { mkdir -p "$d"; tar -xzf "$f" -C "$d" --strip-components=1; }
    echo "$d"
}

toolchains() {
    fetch "$GCC6_URL" "$GCC6_SHA" "$DL/gcc6.tar.bz2"
    GCC6="$WORK/gcc-arm-none-eabi-6-2017-q2-update"
    [[ -x "$GCC6/bin/arm-none-eabi-gcc" ]] || tar -xjf "$DL/gcc6.tar.bz2" -C "$WORK"
    fetch "$ARM14_URL" "$ARM14_SHA" "$DL/arm14.tar.xz"
    ARM14="$WORK/arm-gnu-toolchain-$ARM14_VER-x86_64-arm-none-eabi"
    [[ -x "$ARM14/bin/arm-none-eabi-gcc" ]] || tar -xJf "$DL/arm14.tar.xz" -C "$WORK"
}

# libc, libc_nano, libm, libgcc of a toolchain's multilibs: two @lib groups.
newlib() {
    local tc="$1" gccver="$2" nlver="$3" label="$4" out="$5"; shift 5
    local nano=() full=()
    for v in "$@"; do
        nano+=("$tc/arm-none-eabi/lib/$v/libc_nano.a")
        full+=("$tc/arm-none-eabi/lib/$v/libc.a" "$tc/arm-none-eabi/lib/$v/libm.a")
        full+=("$tc/lib/gcc/arm-none-eabi/$gccver/$v/libgcc.a")
    done
    "${GEN[@]}" objs --arch thumb --lib "newlib-nano $nlver $label" --out "$out.nano" "${nano[@]}"
    "${GEN[@]}" objs --arch thumb --lib "newlib $nlver + libgcc $gccver $label" --out "$out.full" "${full[@]}"
}

# An STM32 HAL's drivers at each of OPTS.
hal() {
    local gcc="$1" family="$2" part="$3" label="$4" out="$5" hal="$6" dev="$7" core="$8"; shift 8
    local b="$WORK/obj/$family"
    mkdir -p "$b"
    cp "$hal/Inc/${family}xx_hal_conf_template.h" "$b/${family}xx_hal_conf.h"
    local objs=()
    for o in "${OPTS[@]}"; do
        mkdir -p "$b/$o"
        for c in "$hal"/Src/"${family}"xx_*.c; do
            [[ "$c" == *template* ]] && continue
            local obj="$b/$o/$(basename "${c%.c}").o"
            "$gcc" -mcpu=cortex-m4 -mthumb "$@" "$o" -ffunction-sections -fdata-sections \
                -DUSE_HAL_DRIVER -D"$part" -DHSE_VALUE=8000000 -I"$b" -I"$hal/Inc" -I"$dev/Include" -I"$core/Include" \
                -c "$c" -o "$obj" 2>/dev/null && objs+=("$obj")
        done
    done
    "${GEN[@]}" objs --arch thumb --lib "$label" --out "$out" \
        --aliases "$hal"/Inc/Legacy/stm32_hal_legacy.h "$core"/Include/core_cm4.h -- "${objs[@]}"
}

thumb() {
    toolchains
    local s="$WORK/sig"
    newlib "$GCC6" 6.3.1 2.5.0 "GNU-Arm-Embedded-6-2017-q2-update" "$s/gcc6" \
        thumb/v6-m thumb/v7-m thumb/v7e-m thumb/v7e-m/fpv4-sp/hard
    newlib "$ARM14" 14.2.1 4.4.0 "Arm-GNU-Toolchain-14.2.Rel1" "$s/arm14" \
        thumb/v6-m/nofp thumb/v7-m/nofp thumb/v7e-m/nofp thumb/v7e-m+fp/hard
    local f4hal f4dev core540 g4hal g4dev core59
    f4hal="$(github STMicroelectronics/stm32f4xx_hal_driver "$F4HAL_COMMIT" "$F4HAL_SHA")"
    f4dev="$(github STMicroelectronics/cmsis_device_f4 "$F4DEV_COMMIT" "$F4DEV_SHA")"
    core540="$(github STMicroelectronics/cmsis_core "$CORE540_COMMIT" "$CORE540_SHA")"
    g4hal="$(github STMicroelectronics/stm32g4xx_hal_driver "$G4HAL_COMMIT" "$G4HAL_SHA")"
    g4dev="$(github STMicroelectronics/cmsis_device_g4 "$G4DEV_COMMIT" "$G4DEV_SHA")"
    core59="$(github STMicroelectronics/cmsis_core "$CORE59_COMMIT" "$CORE59_SHA")"
    say "STM32F4 HAL"
    hal "$GCC6/bin/arm-none-eabi-gcc" stm32f4 STM32F429xx "stm32f4-hal 1.7.6 gcc-6.3.1 -O0/-Og/-Os/-O2" "$s/f4hal" \
        "$f4hal" "$f4dev" "$core540" -mfloat-abi=soft
    say "STM32G4 HAL"
    hal "$ARM14/bin/arm-none-eabi-gcc" stm32g4 STM32G474xx "stm32g4-hal 1.2.7 gcc-14.2.1 -O0/-Og/-Os/-O2" "$s/g4hal" \
        "$g4hal" "$g4dev" "$core59" -mfpu=fpv4-sp-d16 -mfloat-abi=hard
    "${GEN[@]}" merge --out "$OUT/thumb.sig" "$s/f4hal" "$s/g4hal" "$s/gcc6.nano" "$s/gcc6.full" "$s/arm14.nano" "$s/arm14.full"
}

# ESP-IDF's examples linked with --emit-relocs.
idf_app() {
    local src="$1" name="$2"
    local idf="$IMG/_tools/esp-idf-$IDF_TAG"
    [[ -d "$idf/.git" ]] || { echo "no ESP-IDF $IDF_TAG: run firmware/build_esp32c3.sh idf first" >&2; exit 1; }
    export IDF_TOOLS_PATH="$IMG/_tools/espressif"
    local tc py
    tc="$(echo "$IDF_TOOLS_PATH"/tools/riscv32-esp-elf/*/riscv32-esp-elf/bin)"
    py="$(echo "$IDF_TOOLS_PATH"/python_env/idf5.5_py*_env)"
    local proj="$WORK/idf/$name"
    if [[ -f "$proj/build/$name.elf" && -z "${REBUILD:-}" ]]; then say "$name: built already (REBUILD=1 to redo)"; return; fi
    (
    export PATH="$py/bin:$tc:$PATH" IDF_PYTHON_ENV_PATH="$py" IDF_PATH="$idf" IDF_SKIP_CHECK_SUBMODULES=1
    export ESP_ROM_ELF_DIR="$(echo "$IDF_TOOLS_PATH"/tools/esp-rom-elfs/*)/"
    export GIT_CEILING_DIRECTORIES="$IMG"
    rm -rf "$proj"; mkdir -p "$(dirname "$proj")"
    cp -r "$src" "$proj"
    printf 'CONFIG_IDF_TARGET="esp32c3"\nCONFIG_APP_REPRODUCIBLE_BUILD=y\nCONFIG_APP_COMPILE_TIME_DATE=n\n' > "$proj/sdkconfig.defaults"
    # The relocations kept in the image: the masks.
    sed -i 's#^project(#idf_build_set_property(LINK_OPTIONS "-Wl,--emit-relocs" APPEND)\nproject(#' "$proj/CMakeLists.txt"
    say "build $name (log: $proj/build.log)"
    (cd "$proj" && python3 "$idf/tools/idf.py" -B build set-target esp32c3 build) > "$proj/build.log" 2>&1 \
        || { tail -30 "$proj/build.log" >&2; exit 1; }
    )
}

riscv32() {
    local idf="$IMG/_tools/esp-idf-$IDF_TAG"
    idf_app "$idf/examples/get-started/hello_world" hello_world
    idf_app "$idf/examples/peripherals/uart/uart_echo" uart_echo
    local lib tcl
    tcl="$(echo "$IMG"/_tools/espressif/tools/riscv32-esp-elf/*/riscv32-esp-elf/riscv32-esp-elf/lib/rv32imc_zicsr_zifencei/ilp32/no-rtti)"
    local archives=()
    for lib in "$WORK"/idf/hello_world/build/esp-idf/*/lib*.a "$WORK"/idf/uart_echo/build/esp-idf/*/lib*.a; do
        case "$lib" in */main/*) continue ;; esac
        archives+=("$lib")
    done
    archives+=("$tcl/libc.a" "$tcl/libm.a" "$(echo "$IMG"/_tools/espressif/tools/riscv32-esp-elf/*/riscv32-esp-elf/lib/gcc/riscv32-esp-elf/*/rv32imc_zicsr_zifencei/ilp32/no-rtti/libgcc.a)")
    local tcv; tcv="$(basename "$(echo "$IMG"/_tools/espressif/tools/riscv32-esp-elf/*)")"
    "${GEN[@]}" linked --arch riscv32 --lib "esp-idf $IDF_TAG esp32c3" --archives "${archives[@]}" \
        --label "libc.a=newlib 4.3.0 riscv32-esp-elf-$tcv rv32imc" --label "libm.a=newlib-libm 4.3.0 riscv32-esp-elf-$tcv rv32imc" \
        --label "libgcc.a=libgcc 14.2.0 riscv32-esp-elf-$tcv rv32imc" \
        --out "$WORK/sig/idf" "$WORK/idf/hello_world/build/hello_world.elf" "$WORK/idf/uart_echo/build/uart_echo.elf"
    "${GEN[@]}" merge --out "$OUT/riscv32.sig" "$WORK/sig/idf"
}

case "${2:-all}" in
    thumb) thumb ;;
    riscv32) riscv32 ;;
    all) thumb; riscv32 ;;
esac
for f in "$OUT"/*.sig; do
    [[ -f "$f" ]] || continue
    gzip -n -9 -f "$f"
done
ls -l "$OUT"
