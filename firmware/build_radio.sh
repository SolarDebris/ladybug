#!/usr/bin/env bash
# The images of the gate's `link-radio` and `link-154` checks (PLAN.md M33
# FT-12 stages 4 and 5): Zephyr's own Bluetooth samples for the nRF52840
# DK (nrf52840dk/nrf52840), unchanged, on Zephyr's own BLE controller, and
# its echo samples over IEEE 802.15.4 on Nordic's nrf_802154 radio driver,
# built from pinned sources.
#
#   radio/beacon.elf         samples/bluetooth/beacon: scannable advertising
#                            (ADV_SCAN_IND) every 100 ms on channels 37-39
#   radio/observer.elf       samples/bluetooth/observer: a passive scanner
#                            printing each device it finds
#   radio/peripheral_hr.elf  samples/bluetooth/peripheral_hr: connectable
#                            advertising, the heart rate service notified
#                            once a second
#   radio/central_hr.elf     samples/bluetooth/central_hr: scans, connects,
#                            discovers the service and subscribes
#   radio/peripheral_hr_tifs.elf, radio/central_hr_tifs.elf
#                            the same two with
#                            CONFIG_BT_CTLR_ADVANCED_FEATURES=y and
#                            CONFIG_BT_CTLR_RADIO_ENABLE_FAST=n, which
#                            makes CONFIG_BT_CTLR_TIFS_HW=y: the controller
#                            turns the radio round by the RADIO's own TIFS
#                            and DISABLED_TXEN/DISABLED_RXEN shortcuts (the
#                            default build does it with a TIMER and the PPI)
#   radio/echo_server_154.elf, radio/echo_client_154.elf
#                            samples/net/sockets/echo_server and
#                            echo_client with the samples' own
#                            overlay-802154.conf: IPv6 and UDP over
#                            6LoWPAN on Zephyr's IEEE 802.15.4 L2
#                            (channel 26, PAN 0xabcd), the nRF5 driver
#                            over hal_nordic's nrf_802154 (its
#                            serialization off: the radio driver runs on
#                            this core); the client sends pieces of a
#                            text to 2001:db8::1, the server sends each
#                            back
#
# Zephyr 3.7.1 (LTS; Apache-2.0) with the modules cmsis (Apache-2.0),
# hal_nordic (BSD-3-Clause) and tinycrypt (BSD-3-Clause; the host's
# security manager in the HR pair) at the revisions its west.yml names --
# the inputs, toolchain and Python pins of build_agent_bench.sh, whose
# downloads are reused when they are there.
#
#   firmware/build_radio.sh            build all eight (a few minutes)
#   firmware/build_radio.sh --verify   only check what is present
#   firmware/build_radio.sh NAME...    build those (beacon, observer, ...)
#
# Downloads go to DL (default firmware/images/dl/agent-bench), the builds
# to WORK (default $TMPDIR/ladybug-radio); only the images land in
# firmware/images/radio/ (git-ignored). Paths are mapped out of the debug
# information and the banner's version is given (Zephyr would otherwise
# ask git, and find this repository's), so two builds in different
# directories give the same bytes.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
DEST="$IMG/radio"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-radio}"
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
TINYCRYPT_COMMIT=1012a3ebee18c15ede5efc8332ee2fc37817670f   # Zephyr 3.7.1's west.yml
TINYCRYPT_SHA=6d15ad83883302d094866d4a0122e2f247cc2adae0ad1bd74693acebe3a55c98
PY_PINS=(PyYAML==6.0.2 pyelftools==0.31 pykwalify==1.8.0 ruamel.yaml==0.19.1 python-dateutil==4.0.0 docopt==0.6.2
         packaging==26.4 tzdata==2026.6)

NAMES=(beacon observer peripheral_hr central_hr peripheral_hr_tifs central_hr_tifs echo_server_154 echo_client_154)
# What the builds give (two clean builds in different directories, the
# same bytes).
declare -A ELF_SHA=(
    [beacon]=fdf10cda9646574a4de4d57bd92ac02f2b05c4f82f891053d511b0176cf2dd71
    [observer]=c60c493a9cc47cff5be0fd3feab418f6496e73b68a961b8f14f7253ddddde49b
    [peripheral_hr]=bbf4bd0470650d58c2e4b9906c5d2b1b61bd54eea1822c1b8e782b5b409fcbe9
    [central_hr]=0989246dcb43f4db55e15b31381ce764e0da6e58d0b8ac2eec74ddd68a3f490d
    [peripheral_hr_tifs]=d53ee0656791453fc56dbda5f28e1c016d23a9a5bce6665bb09b0f159f000282
    [central_hr_tifs]=3a633532aa87a23066c8fc163e5b93382c51662a1956bd01afe6a96d6511d5d3
    [echo_server_154]=d2ee11b6eddfe54bc9563d495afd3cab6654d0690d17e555f44825395ab29354
    [echo_client_154]=0fde96e262ccac290b3d3359992cd77cdf306945e5df3e83c1d143593aae3a65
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
    if [[ -d "$d" ]]; then echo "$d"; return 0; fi
    rm -rf "$d.tmp"; mkdir -p "$d.tmp"
    tar -xf "$tarball" -C "$d.tmp"
    mv "$d.tmp/$(ls "$d.tmp" | head -1)" "$d"
    rmdir "$d.tmp"
    echo "$d"
}

verify() {
    local n rc=0
    for n in "${NAMES[@]}"; do check "${ELF_SHA[$n]}" "$DEST/$n.elf" || rc=1; done
    return $rc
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

build() {
    local tc; tc="$(arm_toolchain)"
    fetch "https://github.com/zephyrproject-rtos/zephyr/archive/refs/tags/$ZEPHYR_TAG.tar.gz" "$ZEPHYR_SHA" "$DL/zephyr-${ZEPHYR_TAG#v}.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/cmsis/archive/$CMSIS_COMMIT.tar.gz" "$CMSIS_SHA" "$DL/cmsis-$CMSIS_COMMIT.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/hal_nordic/archive/$NORDIC_COMMIT.tar.gz" "$NORDIC_SHA" "$DL/hal_nordic-$NORDIC_COMMIT.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/tinycrypt/archive/$TINYCRYPT_COMMIT.tar.gz" "$TINYCRYPT_SHA" "$DL/tinycrypt-$TINYCRYPT_COMMIT.tar.gz"
    rm -rf "$WORK/src"
    local zephyr cmsis nordic tinycrypt
    zephyr="$(unpack "$DL/zephyr-${ZEPHYR_TAG#v}.tar.gz" zephyr)"
    # A module's name is its directory's when its module.yml has none.
    cmsis="$(unpack "$DL/cmsis-$CMSIS_COMMIT.tar.gz" cmsis)"
    nordic="$(unpack "$DL/hal_nordic-$NORDIC_COMMIT.tar.gz" hal_nordic)"
    tinycrypt="$(unpack "$DL/tinycrypt-$TINYCRYPT_COMMIT.tar.gz" tinycrypt)"
    if [[ ! -x "$WORK/venv/bin/python3" ]]; then
        say "a Python for Zephyr's build scripts"
        python3 -m venv "$WORK/venv"
        "$WORK/venv/bin/pip" install -q "${PY_PINS[@]}"
    fi
    mkdir -p "$WORK/build" "$DEST"
    local n b conf src
    for n in "$@"; do
        say "build $n"
        b="$WORK/build/$n"
        rm -rf "$b"
        # NAME_tifs: the sample NAME with the hardware T_IFS switch.
        # NAME_154: samples/net/sockets/NAME with its own overlay-802154.conf.
        conf=()
        src="$zephyr/samples/bluetooth/${n%_tifs}"
        [[ "$n" == *_tifs ]] && conf=(-DCONFIG_BT_CTLR_ADVANCED_FEATURES=y -DCONFIG_BT_CTLR_RADIO_ENABLE_FAST=n)
        if [[ "$n" == *_154 ]]; then
            src="$zephyr/samples/net/sockets/${n%_154}"
            conf=(-DEXTRA_CONF_FILE=overlay-802154.conf)
        fi
        ZEPHYR_BASE="$zephyr" ZEPHYR_TOOLCHAIN_VARIANT=gnuarmemb GNUARMEMB_TOOLCHAIN_PATH="$tc" \
            cmake -G Ninja -S "$src" -B "$b" -DBOARD=nrf52840dk/nrf52840 "${conf[@]}" \
            -DZEPHYR_MODULES="$cmsis;$nordic;$tinycrypt" -DPython3_EXECUTABLE="$WORK/venv/bin/python3" \
            -DUSER_CACHE_DIR="$WORK/zephyr-cache" -DBUILD_VERSION="$ZEPHYR_TAG" \
            -DEXTRA_CFLAGS="-ffile-prefix-map=$WORK=." \
            -DEXTRA_AFLAGS="-ffile-prefix-map=$WORK=." >"$b.log" 2>&1 \
            || { tail -30 "$b.log" >&2; return 1; }
        ninja -C "$b" >>"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
        if [[ "$n" == *_tifs ]] && ! grep -q '^CONFIG_BT_CTLR_TIFS_HW=y' "$b/zephyr/.config"; then
            echo "$n: CONFIG_BT_CTLR_TIFS_HW is not set" >&2; return 1
        fi
        cp "$b/zephyr/zephyr.elf" "$DEST/$n.elf"
        "$tc/bin/arm-none-eabi-size" "$DEST/$n.elf"
    done
}

case "${1:-}" in
    --verify) verify ;;
    "") build "${NAMES[@]}"; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    -*) echo "usage: $0 [--verify|NAME...]" >&2; exit 2 ;;
    *) build "$@" ;;
esac
