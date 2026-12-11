#!/usr/bin/env bash
# Reproducibly download the firmware corpus into firmware/images/.
#
#   firmware/fetch.sh            Cortex-M corpus (default)
#   firmware/fetch.sh --linux    also the MIPS32 / ARM A32 Linux images
#   firmware/fetch.sh --products fetch the product-device firmware
#   firmware/fetch.sh --unpack   the update files `ladybug unpack` is checked
#                                on (with --linux and --products: M33 FT-1)
#   firmware/fetch.sh --verify   only re-check hashes of what is present
#
# Everything lands in firmware/images/, which is git-ignored: these are
# third-party binaries, see MANIFEST.md for provenance and licences. Every
# download is pinned by SHA-256 and every clone by commit, so a changed
# upstream fails loudly instead of silently changing the corpus.
#
# Needs: git, curl, sha256sum, python3 (for tools/mkelf.py).

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl"
SRC="$IMG/_src"
CM="$IMG/cortex-m"
LX="$IMG/linux"
mkdir -p "$DL" "$SRC" "$CM"

WANT_LINUX=0
WANT_PRODUCTS=0
WANT_UNPACK=0
VERIFY_ONLY=0
for a in "$@"; do
    case "$a" in
        --linux) WANT_LINUX=1 ;;
        --products) WANT_PRODUCTS=1 ;;
        --unpack) WANT_UNPACK=1 ;;
        --verify) VERIFY_ONLY=1 ;;
        -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
        *) echo "unknown option $a" >&2; exit 2 ;;
    esac
done

say() { printf '==> %s\n' "$*"; }

# fetch URL SHA256 DEST
fetch() {
    local url="$1" sum="$2" dest="$3"
    if [[ -f "$dest" ]] && echo "$sum  $dest" | sha256sum -c --status; then
        return 0
    fi
    [[ $VERIFY_ONLY == 1 ]] && { echo "MISSING/BAD: $dest" >&2; return 1; }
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

# clone URL COMMIT DIR  -- shallow fetch of exactly one commit
clone() {
    local url="$1" commit="$2" dir="$3"
    if [[ -d "$dir/.git" ]] && [[ "$(git -C "$dir" rev-parse HEAD)" == "$commit" ]]; then
        return 0
    fi
    [[ $VERIFY_ONLY == 1 ]] && { echo "MISSING/BAD: $dir" >&2; return 1; }
    say "clone $(basename "$dir") @ ${commit:0:12}"
    rm -rf "$dir"
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
    git -C "$dir" fetch -q --depth 1 origin "$commit"
    git -C "$dir" checkout -q FETCH_HEAD
}

mkelf() { python3 "$HERE/tools/mkelf.py" "$@" >/dev/null; }

# ---------------------------------------------------------------- Cortex-M

# Fuzzware evaluation set (Apache-2.0 repo; contains the P2IM and uEmu
# real-world firmware, P2IM unit tests, Zephyr/Contiki-NG CVE reproducers and
# Mbed OS targets, each with a config.yml memory map).
FW_COMMIT=1b03b728ea660b777571bf2a6c1ecfa9072f0bf5
clone https://github.com/fuzzware-fuzzer/fuzzware-experiments "$FW_COMMIT" "$SRC/fuzzware-experiments"

# BBC micro:bit MicroPython v1.1.1 (MIT). nRF51822, Cortex-M0.
fetch https://github.com/bbcmicrobit/micropython/releases/download/v1.1.1/micropython-microbit-v1.1.1.hex \
      d3686e669677d456ece9d206a44b8acbe73ddf73e1a3211ff89b93972b953152 \
      "$DL/micropython-microbit-v1.1.1.hex"

# Espruino 2v25 release bundle (MPL-2.0; bundled libs in licences.txt).
fetch https://www.espruino.com/files/espruino_2v25.zip \
      feb3b145cd03f2d2f56cdf74c3e235c0591e4a04ec1edcdf8de98005e4c423e1 \
      "$DL/espruino_2v25.zip"

if [[ $VERIFY_ONLY == 0 ]]; then
    say "unpack and normalise to ELF in images/cortex-m/"
    (cd "$DL" && unzip -o -q espruino_2v25.zip \
        espruino_2v25_stm32vldiscovery.bin espruino_2v25_stm32f4discovery.bin \
        espruino_2v25_espruino_1r3.bin espruino_2v25_microbit1.hex \
        espruino_2v25_microbit2.hex licences.txt readme.txt)
    mkelf "$DL/micropython-microbit-v1.1.1.hex" "$CM/micropython-microbit.elf"
    mkelf "$DL/espruino_2v25_microbit1.hex" "$CM/espruino-microbit1.elf"
    mkelf "$DL/espruino_2v25_microbit2.hex" "$CM/espruino-microbit2.elf"
    mkelf --base 0x08000000 "$DL/espruino_2v25_stm32vldiscovery.bin" "$CM/espruino-stm32vldiscovery.elf"
    mkelf --base 0x08000000 "$DL/espruino_2v25_stm32f4discovery.bin" "$CM/espruino-stm32f4discovery.elf"
    mkelf --base 0x08000000 "$DL/espruino_2v25_espruino_1r3.bin" "$CM/espruino-original-1r3.elf"
    # Stable names for the research images the corpus uses.
    FW="$SRC/fuzzware-experiments"
    ln -sfn "$FW" "$IMG/fuzzware"
fi

# ------------------------------------------------------------------- Linux

if [[ $WANT_LINUX == 1 ]]; then
    mkdir -p "$LX"
    OW=https://downloads.openwrt.org/releases/23.05.5/targets
    fetch "$OW/malta/be/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf" \
          02743beed2db90750fcc85fd11d5a9b5d8602c948176bcef37a272c364db8c15 \
          "$LX/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf"
    # Little-endian Malta: OpenWrt builds none before 24.10.
    fetch "https://downloads.openwrt.org/releases/24.10.4/targets/malta/le/openwrt-24.10.4-malta-le-vmlinux-initramfs.elf" \
          3fe0135922c539dd2a54866fd26a536b29cf9eab5e7814b4beccb5f742fb463b \
          "$LX/openwrt-24.10.4-malta-le-vmlinux-initramfs.elf"
    fetch "$OW/armsr/armv7/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin" \
          64b3bfc0224aadf3fe442732423ac46655a997eedd0ca4a5a8f4e744588b0cd2 \
          "$LX/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin"
    fetch "$OW/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin" \
          4e22524a1a59090d8f316ad48b13a61ab46f748d9b6215ec0926f9747369fcd5 \
          "$LX/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin"
    # AArch64 (ARMv8-A) kernel + initramfs: boots on qemu-system-aarch64 -M virt.
    fetch "$OW/armsr/armv8/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin" \
          c9c6b55839da40d83d18bd30f58a58dfdbbb1377aa3a5247b5352d35c92d9c4f \
          "$LX/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"
fi

# ---------------------------------------------------------------- products

if [[ $WANT_PRODUCTS == 1 ]]; then
    PD="$DL/products"
    mkdir -p "$PD" "$IMG/products"
    # Bitcraze Crazyflie 2.x (STM32F405), GPL-3.0.
    fetch https://github.com/bitcraze/crazyflie-firmware/releases/download/2026.08/cf2-2026.08.bin \
          9b745fe76da30e071ba8e04e6a8535d1dbd747d7ce6ca72d2d3ccf8c18978298 \
          "$PD/cf2-2026.08.bin"
    # PineTime InfiniTime 1.16.1 (nRF52832), GPL-3.0. mcuboot app image.
    fetch https://github.com/InfiniTimeOrg/InfiniTime/releases/download/1.16.1/pinetime-mcuboot-app-dfu-1.16.1.zip \
          dcc13be8b03fd8c77c34fc957b78e11d89e968c55e0dfb4de0b9f5d61da07bb7 \
          "$PD/pinetime-mcuboot-app-dfu-1.16.1.zip"
    # Ubertooth One 2020-12-R1 (LPC1759), GPL-2.0.
    fetch https://github.com/greatscottgadgets/ubertooth/releases/download/2020-12-R1/ubertooth-2020-12-R1.tar.xz \
          93a4ce7af8eddcc299d65aff8dd3a0455293022f7fea4738b286353f833bf986 \
          "$PD/ubertooth-2020-12-R1.tar.xz"
    if [[ $VERIFY_ONLY == 0 ]]; then
        say "normalise product firmware to ELF"
        unzip -o -q "$PD/pinetime-mcuboot-app-dfu-1.16.1.zip" -d "$PD/infinitime"
        tar -xJf "$PD/ubertooth-2020-12-R1.tar.xz" -C "$PD"
        # strip InfiniTime's 32-byte mcuboot header; app links at 0x8000
        tail -c +33 "$PD/infinitime/pinetime-mcuboot-app-image-1.16.1.bin" > "$PD/infinitime-app.bin"
        mkelf --base 0x08000000 "$PD/cf2-2026.08.bin" "$IMG/products/crazyflie-cf2.elf"
        mkelf --base 0x00008000 "$PD/infinitime-app.bin" "$IMG/products/infinitime-pinetime.elf"
        mkelf --base 0x00004000 "$PD/ubertooth-2020-12-R1/ubertooth-one-firmware-bin/bluetooth_rxtx.bin" \
              "$IMG/products/ubertooth-btrxtx.elf"
    fi
fi

# The unpack check's references (PLAN.md M33 FT-1): a public UF2, and
# Microsoft's uf2conv.py (MIT) at a commit to convert it.
if [[ $WANT_UNPACK == 1 ]]; then
    UP="$DL/unpack"
    mkdir -p "$UP"
    # MicroPython v1.24.1 for the Raspberry Pi Pico (MIT).
    fetch https://micropython.org/resources/firmware/RPI_PICO-20241129-v1.24.1.uf2 \
          a41b7dbadfe4f399a10bd344002b365427ad033de993cf372c29c884b33a4cdf \
          "$UP/RPI_PICO-20241129-v1.24.1.uf2"
    UF2_COMMIT=70fdee51cf15a487526e88ada2d52346596f80af
    fetch "https://raw.githubusercontent.com/microsoft/uf2/$UF2_COMMIT/utils/uf2conv.py" \
          ad36ba2d61fb2ea371832262392088281eee474c609df4142adbee4ea3c20f26 \
          "$UP/uf2conv.py"
    fetch "https://raw.githubusercontent.com/microsoft/uf2/$UF2_COMMIT/utils/uf2families.json" \
          fde2af2deed903f67efedd06c7658cf3af1b2feb3a39ad20b4dbd9efaec52903 \
          "$UP/uf2families.json"
    # OpenWrt Kamikaze 8.09's ar71xx root filesystem (GPL-2.0): SquashFS
    # 3.0, big-endian, LZMA -- what 2009's MIPS routers carry.
    fetch https://archive.openwrt.org/kamikaze/8.09/ar71xx/openwrt-ar71xx-root.squashfs \
          ac202e0676872deddaafc2ed5f26349ab51f3f34c12500cf896f615ad8ee00ca \
          "$UP/openwrt-kamikaze-8.09-ar71xx-root.squashfs"
    # OpenWrt 23.05.5's at91 sam9263ek root as UBIFS in a UBI image
    # (GPL-2.0): what mkfs.ubifs and ubinize write.
    fetch https://archive.openwrt.org/releases/23.05.5/targets/at91/sam9x/openwrt-23.05.5-at91-sam9x-atmel_at91sam9263ek-ubifs-root.ubi \
          13b32783e5867a0dedfc188ea2d8709139bc900127afcbaee8aa727a4f954b94 \
          "$UP/openwrt-23.05.5-at91-sam9x-atmel_at91sam9263ek-ubifs-root.ubi"
fi

say "done: $(find "$IMG" -maxdepth 2 -type f \( -name '*.elf' -o -name '*.bin' -o -name '*.hex' \) | wc -l) image files under $IMG"
