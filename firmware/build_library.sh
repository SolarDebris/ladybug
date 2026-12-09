#!/usr/bin/env bash
# The SDK examples that check the model library's models on the two bench
# parts (PLAN.md M32 RE-6; tests/firmware/library_check.py's examples),
# built unchanged from pinned sources. Neither part has a QEMU board: the
# reference is the console each example's source says it prints.
#
#   rp2040/multicore_runner.elf  pico-examples sdk-1.5.1 (BSD-3-Clause)
#                                multicore/multicore_runner: core 1 launched
#                                through the boot ROM's FIFO protocol, then
#                                given functions to run over the FIFOs
#   rp2040/multicore_fifo_irqs.elf   multicore/multicore_fifo_irqs: each core
#                                takes its own SIO FIFO interrupt
#   rp2040/hello_dma.elf         dma/hello_dma: a memory-to-memory copy
#   rp2040/dma_control_blocks.elf    dma/control_blocks: a control channel
#                                reprograms a data channel (ring, chain,
#                                IRQ_QUIET's null trigger) that writes the
#                                UART on its TX DREQ
#   rp2040/sniff_crc.elf         dma/sniff_crc: the sniffer's CRC-32
#   rp2040/pio_addition.elf      pio/addition: a PIO program adds by counting
#   rp2040/pio_spi_loopback.elf  pio/spi/spi_loopback: SPI in the four modes
#                                on PIO programs (side-set clock, autopush/
#                                autopull, MOSI read back as MISO)
#   rp2040/dev_lowlevel.elf      usb/device/dev_lowlevel: the SDK's own USB
#                                device driver (no TinyUSB), enumerated over
#                                USB/IP, a bulk loopback
#   rp2040/bootrom.bin           the B2 mask ROM (build_agent_bench.sh's),
#                                where both cores start
#
#   firmware/build_library.sh           build them
#   firmware/build_library.sh --verify  only check what is present
#
# The SDK, its toolchain (the Arm GNU Toolchain 14.2.rel1) and the boot
# ROM are build_agent_bench.sh's, from the same pins; pico-examples is
# pinned here by SHA-256. Downloads go to DL (default
# firmware/images/dl/library; the bench's stay in dl/agent-bench), the
# builds to WORK (default $TMPDIR/ladybug-library); the images land in
# firmware/images/library/ (git-ignored). Paths are mapped out of the debug
# information, so two builds in different directories give the same bytes.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="${IMG:-$HERE/images}"
DEST="$IMG/library"
SRCDIR="$HERE/library"
WORK="${WORK:-${TMPDIR:-/tmp}/ladybug-library}"
DL="${DL:-$IMG/dl/library}"
BENCH_DL="${BENCH_DL:-$IMG/dl/agent-bench}"
TOOLS="${TOOLS:-$IMG/_tools}"

ARMGCC_VER=14.2.rel1
ARMGCC_SHA=62a63b981fe391a9cbad7ef51b17e49aeaa3e7b0d029b36ca1e9c3b2a9b78823
PICO_TAG=1.5.1
PICO_SHA=95f5e522be3919e36a47975ffd3b208c38880c14468bd489ac672cfe3cec803c
EXAMPLES_TAG=sdk-1.5.1
EXAMPLES_SHA=ddb7c1cab45e494e2f7cce767de7e972a3f1781f7e845882b6c5cdb203fd99f2
BOOTROM_SHA=3a3c4c617d83bc9b910a6fa7bfdffa11ce26ff89370271d861507be821cc49aa  # b2.elf

# What the builds give (two clean builds, the same bytes): the example's
# CMake target, its image's SHA-256.
RP2040_EXAMPLES=(
    "multicore_runner 3299522ac2cb9bf2ddbf36a87811e688a6f2f4827c806d84dc9552848d497cf4"
    "multicore_fifo_irqs 1ac0cf628a3ebeec7991220114dec5082a9c806007b3bfbc09ceb845494617ae"
    "hello_dma 9b5a6bf9d7d88a2ef67fe24b5855eddacc8b7538d3eee5e5098f565489f051a5"
    "dma_control_blocks b065a2a10a74860ff88966767604670ad84fda31cb5b1f615d53270a62d948d3"
    "sniff_crc 5bea4fac0467f7b185fd1e89eeab88c85c79016dc4efdcc66f2ea51f9981f8c3"
    "pio_addition 035e08499eb08b62415416cde715d8c8b36accd4723b17252f06d120c43f3e19"
    "pio_spi_loopback adf9535802ce5825edc5fb40c44c92d3315f1b0e64a12a380964a0fa35350141"
    "dev_lowlevel 0fd47e72f9a05ee19c70db9ecbcacfac4ef4c8502d06679c50f988977a50806d"
)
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
    local e
    for e in "${RP2040_EXAMPLES[@]}"; do
        set -- $e
        check "${2:-}" "$DEST/rp2040/$1.elf"
    done
    check "$BOOTROM_BIN_SHA" "$DEST/rp2040/bootrom.bin"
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

build_rp2040() {
    local tc; tc="$(arm_toolchain)"
    fetch "https://github.com/raspberrypi/pico-sdk/archive/refs/tags/$PICO_TAG.tar.gz" "$PICO_SHA" "$BENCH_DL/pico-sdk-$PICO_TAG.tar.gz"
    fetch "https://github.com/raspberrypi/pico-examples/archive/refs/tags/$EXAMPLES_TAG.tar.gz" "$EXAMPLES_SHA" "$DL/pico-examples-$EXAMPLES_TAG.tar.gz"
    fetch "https://github.com/raspberrypi/pico-bootrom-rp2040/releases/download/b2/b2.elf" "$BOOTROM_SHA" "$BENCH_DL/rp2040-bootrom-b2.elf"
    local sdk ex
    sdk="$(unpack "$BENCH_DL/pico-sdk-$PICO_TAG.tar.gz" pico-sdk)"
    ex="$(unpack "$DL/pico-examples-$EXAMPLES_TAG.tar.gz" pico-examples)"
    local b="$WORK/build/rp2040"
    rm -rf "$b"; mkdir -p "$WORK/build"
    # CFLAGS/ASMFLAGS add to the SDK toolchain file's flags.
    local map="-ffile-prefix-map=$WORK=. -ffile-prefix-map=$SRCDIR=."
    PICO_SDK_PATH="$sdk" PICO_TOOLCHAIN_PATH="$tc" PATH="$tc/bin:$PATH" \
        CFLAGS="$map" CXXFLAGS="$map" ASMFLAGS="$map" \
        cmake -G Ninja -S "$SRCDIR/rp2040" -B "$b" -DPICO_BOARD=pico -DCMAKE_BUILD_TYPE=Release \
        -DPICO_EXAMPLES_PATH="$ex" >"$b.log" 2>&1 \
        || { tail -30 "$b.log" >&2; return 1; }
    # pioasm, a host tool the SDK builds, asks for a CMake older than 4 allows.
    CMAKE_POLICY_VERSION_MINIMUM=3.5 PATH="$tc/bin:$PATH" ninja -C "$b" >>"$b.log" 2>&1 || { tail -30 "$b.log" >&2; return 1; }
    mkdir -p "$DEST/rp2040"
    local e n s
    for e in "${RP2040_EXAMPLES[@]}"; do
        set -- $e
        n="$1"
        cp "$b/$n/$n.elf" "$DEST/rp2040/$n.elf"
        # boot2's checksummed assembly goes through a temporary file whose
        # random name (ccXXXXXX.o) is a FILE symbol: drop it.
        for s in $("$tc/bin/arm-none-eabi-readelf" -sW "$b/$n/$n.elf" | awk '$4 == "FILE" && $8 ~ /^cc[A-Za-z0-9]+\.o$/ {print $8}'); do
            "$tc/bin/arm-none-eabi-objcopy" --strip-symbol="$s" "$DEST/rp2040/$n.elf"
        done
    done
    "$tc/bin/arm-none-eabi-objcopy" -O binary "$BENCH_DL/rp2040-bootrom-b2.elf" "$DEST/rp2040/bootrom.bin"
    cp "$sdk/src/rp2040/hardware_regs/rp2040.svd" "$DEST/rp2040/rp2040.svd"
}

case "${1:-}" in
    --verify) verify ;;
    "") build_rp2040; rm -rf "$WORK/build" "$WORK/src"; verify ;;
    rp2040) build_rp2040 ;;
    *) echo "usage: $0 [--verify|rp2040]" >&2; exit 2 ;;
esac
