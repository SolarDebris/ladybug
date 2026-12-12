#!/usr/bin/env bash
# The reference of the gate's `link-radio` and `link-154` checks (PLAN.md
# M33 FT-12 stages 4 and 5): what Zephyr's own simulated radio puts on air for the samples
# build_radio.sh builds. The same Zephyr 3.7.1 sources are built for the
# board nrf52_bsim (the host's gcc, 32-bit: the controller and host as on
# the nRF52840, Nordic's register-level models, nrf_hw_models, under
# them) and each pair is run in BabbleSim, whose physical layer dumps
# every packet each device transmits:
#
#   tests/firmware/link/radio-bsim/beacon.d0.Tx.csv   samples/bluetooth/beacon, 2 s
#   tests/firmware/link/radio-bsim/hr.d0.Tx.csv       peripheral_hr, 4 s
#   tests/firmware/link/radio-bsim/hr.d1.Tx.csv       central_hr, with it
#   tests/firmware/link/radio-bsim/hrtifs.d0.Tx.csv, hrtifs.d1.Tx.csv
#       the same pair with CONFIG_BT_CTLR_RADIO_ENABLE_FAST=n (and so
#       CONFIG_BT_CTLR_TIFS_HW=y: the RADIO's own TIFS turns it round), 3 s
#   tests/firmware/link/radio-bsim/echo154.d0.Tx.csv, echo154.d1.Tx.csv
#       samples/net/sockets/echo_server (d0) and echo_client (d1) with
#       overlay-802154.conf, on nrf_802154 over the simulated RADIO, 1 s
#       (ECHO154_US), 40 dB between the two (what Zephyr's own
#       tests/bsim/net/sockets/echo_test runs the pair at)
#   tests/firmware/link/radio-bsim/echo154.d0.CCA.csv, echo154.d1.CCA.csv
#       their clear channel assessments: the first and last microsecond,
#       the sampling period, the frequency, the thresholds and what was
#       found
#
# (the observer transmits nothing). A line is the packet's first and last
# microsecond on air, its frequency above 2400 MHz, the access address,
# the modulation (16: 1 Mb/s, 32: 2 Mb/s) and, last, the PDU and CRC
# before whitening (an 802.15.4 packet: modulation 256, the PHR and the
# PSDU). The files are committed; this script regenerates them
# byte for byte (the simulation is deterministic) and says so, or says
# what differs.
#
#   firmware/build_radio_bsim.sh           build, run, compare with the committed files
#   firmware/build_radio_bsim.sh --update  ... and replace them
#   firmware/build_radio_bsim.sh [--update] SET...   only those (beacon, hr, hrtifs, echo154)
#
# Needs gcc with 32-bit support (-m32 and a 32-bit libc), make, cmake and
# ninja; nothing as root. BabbleSim (Apache-2.0) and nrf_hw_models
# (BSD-3-Clause) at the revisions Zephyr 3.7.1's west.yml names, pinned by
# SHA-256; Zephyr and its modules as build_radio.sh pins them, from its
# downloads. Everything is built under WORK (default
# $TMPDIR/ladybug-radio-bsim) and removed afterwards.
#
# One change to BabbleSim: its devices and physical layer meet in FIFOs
# under /tmp/bs_$USER, a path compiled in; here the directory's parent is
# $BSIM_COM_ROOT (under WORK), so a run leaves nothing outside WORK.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-radio-bsim}"
DL="${DL:-$IMG/dl/agent-bench}"
OUT="$HERE/../tests/firmware/link/radio-bsim"

ZEPHYR_TAG=v3.7.1
ZEPHYR_SHA=b7963b6a8dee878e7184766dea7336b282041e0a450db30418d372eef83f98d0
CMSIS_COMMIT=4b96cbb174678dcd3ca86e11e1f24bc5f8726da0
CMSIS_SHA=2a65f1f77154f53f5ff17faf4cf7a66244e9179fa06d7b0404d8a38727352062
NORDIC_COMMIT=ab5cb2e2faeb1edfad7a25286dcb513929ae55da
NORDIC_SHA=dcb0fd7257f460f5acdc6060f87ae58386ecdc657dfdac6c57676e57cd0ae8b6
TINYCRYPT_COMMIT=1012a3ebee18c15ede5efc8332ee2fc37817670f
TINYCRYPT_SHA=6d15ad83883302d094866d4a0122e2f247cc2adae0ad1bd74693acebe3a55c98
NHW_COMMIT=6c389b9b5fa0a079cd4502e69d375da4c0c289b7
NHW_SHA=0814a07ce2ee69f7f12ad326e62da95f33c7766a7024abc38983f1f7b6bdb57c
# BabbleSim: repository, commit, SHA-256 of GitHub's tarball.
BSIM=(
    "base 4bd907be0b2abec3b31a23fd8ca98db2a07209d2 61d5dedc5fe81ed173484751a2f5490dad81d4ff79d2f5f5245ccc756bc4cc40"
    "ext_2G4_libPhyComv1 93f5eba512c438b0c9ebc1b1a947517c865b3643 e20c0cd96e788b424eeb8d86c00b21b3eb1a9e69e0fad0b8a7b641618c32ca56"
    "ext_2G4_phy_v1 04eeb3c3794444122fbeeb3715f4233b0b50cfbb 1de365657c0f500b125615de7f8fda6f2fcd1e3bd11a7a5892f7587b57717195"
    "ext_2G4_channel_NtNcable 20a38c997f507b0aa53817aab3d73a462fff7af1 fa2f489b32c48b5da529e9f746c878c88396f0481a0b0b662f2b7352aba8fa4e"
    "ext_2G4_modem_magic edfcda2d3937a74be0a59d6cd47e0f50183453da 1fe5d82b46ddf19ef68c5dece17edd7599a2e8bbcdca092c7d7921004c9f11ca"
)
# How long the 802.15.4 echo pair is simulated, in microseconds.
ECHO154_US="${ECHO154_US:-1e6}"
PY_PINS=(PyYAML==6.0.2 pyelftools==0.31 pykwalify==1.8.0 ruamel.yaml==0.19.1 python-dateutil==4.0.0 docopt==0.6.2
         packaging==26.4 tzdata==2026.6)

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

# A tarball's one top directory's contents into DIR.
unpack() {
    mkdir -p "$2"
    tar -xf "$1" -C "$2" --strip-components=1
}

sources() {
    fetch "https://github.com/zephyrproject-rtos/zephyr/archive/refs/tags/$ZEPHYR_TAG.tar.gz" "$ZEPHYR_SHA" "$DL/zephyr-${ZEPHYR_TAG#v}.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/cmsis/archive/$CMSIS_COMMIT.tar.gz" "$CMSIS_SHA" "$DL/cmsis-$CMSIS_COMMIT.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/hal_nordic/archive/$NORDIC_COMMIT.tar.gz" "$NORDIC_SHA" "$DL/hal_nordic-$NORDIC_COMMIT.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/tinycrypt/archive/$TINYCRYPT_COMMIT.tar.gz" "$TINYCRYPT_SHA" "$DL/tinycrypt-$TINYCRYPT_COMMIT.tar.gz"
    fetch "https://github.com/zephyrproject-rtos/nrf_hw_models/archive/$NHW_COMMIT.tar.gz" "$NHW_SHA" "$DL/nrf_hw_models-$NHW_COMMIT.tar.gz"
    local c name commit sum
    for c in "${BSIM[@]}"; do
        read -r name commit sum <<<"$c"
        fetch "https://github.com/BabbleSim/$name/archive/$commit.tar.gz" "$sum" "$DL/bsim-$name-$commit.tar.gz"
    done
    rm -rf "$WORK/src" "$WORK/bsim"
    unpack "$DL/zephyr-${ZEPHYR_TAG#v}.tar.gz" "$WORK/src/zephyr"
    unpack "$DL/cmsis-$CMSIS_COMMIT.tar.gz" "$WORK/src/cmsis"
    unpack "$DL/hal_nordic-$NORDIC_COMMIT.tar.gz" "$WORK/src/hal_nordic"
    unpack "$DL/tinycrypt-$TINYCRYPT_COMMIT.tar.gz" "$WORK/src/tinycrypt"
    unpack "$DL/nrf_hw_models-$NHW_COMMIT.tar.gz" "$WORK/src/nrf_hw_models"
    for c in "${BSIM[@]}"; do
        read -r name commit sum <<<"$c"
        if [[ "$name" == base ]]; then
            unpack "$DL/bsim-$name-$commit.tar.gz" "$WORK/bsim/components"
        else
            unpack "$DL/bsim-$name-$commit.tar.gz" "$WORK/bsim/components/$name"
        fi
    done
}

build_bsim() {
    say "build BabbleSim"
    local f="$WORK/bsim/components/libPhyComv1/src/bs_pc_base.c"
    sed -i \
        -e 's|  pb_com_path = (char\*)bs_calloc(10 + strlen(s) + UserNameLength, sizeof(char));|  const char *bs_root = getenv("BSIM_COM_ROOT") ? getenv("BSIM_COM_ROOT") : "/tmp";\n  pb_com_path = (char*)bs_calloc(strlen(bs_root) + 6 + strlen(s) + UserNameLength, sizeof(char));|' \
        -e 's|sprintf(pb_com_path, "/tmp/bs_%s", UserName);|sprintf(pb_com_path, "%s/bs_%s", bs_root, UserName);|' \
        -e 's|&pb_com_path\[8+UserNameLength\]|\&pb_com_path[strlen(bs_root)+4+UserNameLength]|' \
        -e 's|return 9 + UserNameLength + strlen(s);|return strlen(bs_root) + 5 + UserNameLength + strlen(s);|' "$f"
    [[ "$(grep -c bs_root "$f")" == 5 ]] || { echo "bs_pc_base.c is not the file this script changes" >&2; return 1; }
    cp "$WORK/bsim/components/common/Makefile" "$WORK/bsim/Makefile"
    make -C "$WORK/bsim" everything -j "$(nproc)" >"$WORK/bsim.log" 2>&1 || { tail -30 "$WORK/bsim.log" >&2; return 1; }
}

build_zephyr() {
    if [[ ! -x "$WORK/venv/bin/python3" ]]; then
        say "a Python for Zephyr's build scripts"
        python3 -m venv "$WORK/venv"
        "$WORK/venv/bin/pip" install -q "${PY_PINS[@]}"
    fi
    local n b s="$WORK/src"
    for n in "$@"; do
        say "build $n for nrf52_bsim"
        b="$WORK/build/$n"
        rm -rf "$b"; mkdir -p "$WORK/build"
        # NAME_tifs: the sample NAME with the hardware T_IFS switch.
        # NAME_154: samples/net/sockets/NAME with its own overlay-802154.conf.
        local conf=() src="$s/zephyr/samples/bluetooth/${n%_tifs}"
        [[ "$n" == *_tifs ]] && conf=(-DCONFIG_BT_CTLR_ADVANCED_FEATURES=y -DCONFIG_BT_CTLR_RADIO_ENABLE_FAST=n)
        if [[ "$n" == *_154 ]]; then
            src="$s/zephyr/samples/net/sockets/${n%_154}"
            conf=(-DEXTRA_CONF_FILE=overlay-802154.conf)
        fi
        ZEPHYR_BASE="$s/zephyr" ZEPHYR_TOOLCHAIN_VARIANT=host \
            cmake -G Ninja -S "$src" -B "$b" -DBOARD=nrf52_bsim "${conf[@]}" \
            -DZEPHYR_MODULES="$s/hal_nordic;$s/nrf_hw_models;$s/tinycrypt;$s/cmsis" \
            -DPython3_EXECUTABLE="$WORK/venv/bin/python3" -DUSER_CACHE_DIR="$WORK/zephyr-cache" \
            -DBUILD_VERSION="$ZEPHYR_TAG" >"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
        ninja -C "$b" >>"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
        if [[ "$n" == *_tifs ]] && ! grep -q '^CONFIG_BT_CTLR_TIFS_HW=y' "$b/zephyr/.config"; then
            echo "$n: CONFIG_BT_CTLR_TIFS_HW is not set" >&2; return 1
        fi
    done
}

# simulate NAME LENGTH_US SAMPLE...: device N runs the Nth sample.
# PHY_ARGS: more arguments for the physical layer (the channel's);
# DUMPS: what to keep of each device beside Tx (CCA: its clear channel
# assessments and energy detections).
simulate() {
    local name="$1" len="$2"; shift 2
    say "simulate $name"
    rm -rf "$WORK/bsim/results/$name"
    local d=0 n k pids=()
    for n in "$@"; do
        (cd "$WORK/bsim/bin" && exec timeout -s KILL 300 "$WORK/build/$n/zephyr/zephyr.exe" -s="$name" -d="$d") >"$WORK/$name.d$d.log" 2>&1 &
        pids+=($!)
        d=$((d + 1))
    done
    # shellcheck disable=SC2086
    (cd "$WORK/bsim/bin" && timeout -s KILL 300 ./bs_2G4_phy_v1 -s="$name" -D="$d" -sim_length="$len" -dump ${PHY_ARGS:-}) >"$WORK/$name.phy.log" 2>&1 \
        || { tail -20 "$WORK/$name.phy.log" >&2; return 1; }
    wait "${pids[@]}" || true
    mkdir -p "$WORK/out"
    d=0
    for n in "$@"; do
        for k in Tx ${DUMPS:-}; do
            # The header and nothing else: a device that sent nothing.
            if [[ "$(wc -l <"$WORK/bsim/results/$name/d_2G4_0$d.$k.csv")" -gt 1 ]]; then
                cp "$WORK/bsim/results/$name/d_2G4_0$d.$k.csv" "$WORK/out/$name.d$d.$k.csv"
            fi
        done
        d=$((d + 1))
    done
}

update=0
SETS=()
for arg in "$@"; do
    case "$arg" in
        --update) update=1 ;;
        beacon|hr|hrtifs|echo154) SETS+=("$arg") ;;
        *) echo "usage: $0 [--update] [beacon|hr|hrtifs|echo154]..." >&2; exit 2 ;;
    esac
done
[[ ${#SETS[@]} -gt 0 ]] || SETS=(beacon hr hrtifs echo154)

export BSIM_COMPONENTS_PATH="$WORK/bsim/components" BSIM_OUT_PATH="$WORK/bsim" BSIM_COM_ROOT="$WORK/com"
mkdir -p "$WORK/com"
sources
build_bsim
rm -rf "$WORK/out"
for set in "${SETS[@]}"; do
    case "$set" in
        beacon) build_zephyr beacon observer; simulate beacon 2e6 beacon observer ;;
        hr) build_zephyr peripheral_hr central_hr; simulate hr 4e6 peripheral_hr central_hr ;;
        hrtifs) build_zephyr peripheral_hr_tifs central_hr_tifs; simulate hrtifs 3e6 peripheral_hr_tifs central_hr_tifs ;;
        # The channel's attenuation is the one Zephyr's own
        # tests/bsim/net/sockets/echo_test runs this pair at (40 dB: a
        # frame is heard at -40 dBm, above the driver's CCA threshold).
        echo154) build_zephyr echo_server_154 echo_client_154
                 PHY_ARGS="-argschannel -at=40" DUMPS="CCA" simulate echo154 "$ECHO154_US" echo_server_154 echo_client_154 ;;
    esac
done
rc=0
for f in "$WORK"/out/*.csv; do
    if [[ $update == 1 ]]; then
        mkdir -p "$OUT"; cp "$f" "$OUT/"
        say "wrote tests/firmware/link/radio-bsim/$(basename "$f")"
    elif cmp -s "$f" "$OUT/$(basename "$f")"; then
        say "$(basename "$f"): as committed"
    else
        echo "$(basename "$f") differs from the committed file (kept in $WORK/out)" >&2
        rc=1
    fi
done
[[ $rc != 0 || -n "${KEEP:-}" ]] || rm -rf "$WORK/src" "$WORK/bsim" "$WORK/build" "$WORK/com" "$WORK/out"
exit $rc
