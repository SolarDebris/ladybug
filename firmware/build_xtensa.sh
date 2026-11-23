#!/usr/bin/env bash
# Build the Xtensa Linux image ladybug boots, and the toolchain its Xtensa
# tests are built with (PLAN.md M20, XT-1 and XT-6): Buildroot's
# qemu_xtensa_lx60_defconfig -- QEMU's lx60 board with the dc233c core, its
# GCC from the dc233c overlay (clang has no Xtensa backend), a uClibc-ng
# BusyBox userland as the kernel's initramfs, Linux 6.12.47 with the board's
# own config -- made reproducible, with no network setup and without the
# host QEMU and U-Boot tools the defconfig adds (a stand-in mkimage, below).
# The Buildroot release and its
# download cache are the RISC-V builds'.
#
#   firmware/build_xtensa.sh           build (an hour or so, the first time)
#   firmware/build_xtensa.sh --verify  only check what is present
#
# Results (git-ignored):
#   firmware/images/linux/xtensa/Image.elf   the kernel, QEMU's -kernel
#   firmware/images/linux/xtensa/vmlinux     its symbols, for the disassembler diff
#   firmware/images/_build/xtensa/host/      the toolchain:
#       bin/xtensa-buildroot-linux-uclibc-{as,ld,objdump,gcc}
#
# Needs what build_riscv64.sh needs.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl"
SRC="$IMG/_src"
OUT="$IMG/_build/xtensa"
DEST="$IMG/linux/xtensa"
mkdir -p "$DL" "$SRC" "$OUT" "$DEST"

BR_VER=2025.11.3
BR_SHA=de145eae6b7757504ce39f3e3d3626a2e7379a8acbf1077f1d5a911a56831860

# What the build gives (empty: not pinned yet).
IMAGE_SHA=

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
    [[ -n "$sum" ]] || { say "$(basename "$f"): $(sha256sum "$f" | cut -d' ' -f1) (no pinned hash yet)"; return 0; }
    echo "$sum  $f" | sha256sum -c --status || { echo "$(basename "$f") is not the pinned build:" >&2; sha256sum "$f" >&2; return 1; }
}

if [[ "${1:-}" == "--verify" ]]; then
    check "$IMAGE_SHA" "$DEST/Image.elf"
    exit 0
fi

fetch "https://buildroot.org/downloads/buildroot-$BR_VER.tar.xz" "$BR_SHA" "$DL/buildroot-$BR_VER.tar.xz"
BR="$SRC/buildroot-$BR_VER"
[[ -d "$BR" ]] || tar -xf "$DL/buildroot-$BR_VER.tar.xz" -C "$SRC"

# Keep `git describe` out of this repository (see build_riscv64.sh).
export GIT_CEILING_DIRECTORIES="$IMG"

# The host C++ at C++17, and a bc: build_riscv64.sh's, shared.
TOOLS="$IMG/_build/hosttools"
mkdir -p "$TOOLS/bin"
for cxx in g++ c++; do
    real="$(PATH="${PATH#"$TOOLS/bin:"}" command -v "$cxx")"
    cat > "$TOOLS/bin/$cxx" <<EOF2
#!/bin/sh
case " \$* " in *" -std="*) exec "$real" "\$@" ;; esac
exec "$real" -std=gnu++17 "\$@"
EOF2
    chmod +x "$TOOLS/bin/$cxx"
done
export PATH="$TOOLS/bin:$PATH"
command -v bc >/dev/null || { echo "no bc: run build_riscv64.sh first, or install one" >&2; exit 1; }

cat > "$OUT/ladybug_xtensa_defconfig" <<EOF
BR2_xtensa=y
BR2_XTENSA_CUSTOM=y
BR2_XTENSA_OVERLAY_FILE="https://github.com/jcmvbkbc/xtensa-toolchain-build/raw/95291b7c39e6f790d0b2f062c945a630290f2c81/overlays/xtensa_dc233c.tar.gz"
BR2_PACKAGE_HOST_LINUX_HEADERS_CUSTOM_6_12=y
BR2_GLOBAL_PATCH_DIR="board/qemu/patches"
BR2_DOWNLOAD_FORCE_CHECK_HASHES=y
BR2_REPRODUCIBLE=y
BR2_DL_DIR="$DL/buildroot"
BR2_TARGET_GENERIC_HOSTNAME="ladybug"
BR2_TARGET_GENERIC_ISSUE="ladybug xtensa"
BR2_TARGET_GENERIC_GETTY_PORT="ttyS0"
BR2_SYSTEM_DHCP=""
BR2_LINUX_KERNEL=y
BR2_LINUX_KERNEL_CUSTOM_VERSION=y
BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.12.47"
BR2_LINUX_KERNEL_USE_CUSTOM_CONFIG=y
BR2_LINUX_KERNEL_CUSTOM_CONFIG_FILE="board/qemu/xtensa-lx60/linux.config"
BR2_LINUX_KERNEL_IMAGE_TARGET_CUSTOM=y
BR2_LINUX_KERNEL_IMAGE_TARGET_NAME="Image"
BR2_LINUX_KERNEL_IMAGE_NAME="Image.elf"
BR2_TARGET_ROOTFS_CPIO=y
BR2_TARGET_ROOTFS_INITRAMFS=y
# BR2_TARGET_ROOTFS_TAR is not set
EOF

# The kernel's `all` makes a uImage too, which wants a mkimage; Buildroot's
# host-uboot-tools would bring GnuTLS, whose libunistring does not build
# against a current glibc. Nothing here uses the uImage: a stand-in.
if ! command -v mkimage >/dev/null; then
    cat > "$TOOLS/bin/mkimage" <<'EOF2'
#!/bin/sh
# A stand-in for U-Boot's mkimage (build_xtensa.sh): an empty image.
for out; do :; done
: > "$out"
EOF2
    chmod +x "$TOOLS/bin/mkimage"
fi

say "configure"
make -C "$BR" O="$OUT" BR2_DEFCONFIG="$OUT/ladybug_xtensa_defconfig" defconfig >/dev/null
say "build (log: $OUT/build.log)"
# The toolchain first, then its build trees go but for their stamps (see
# build_riscv64.sh: the disk's metadata cannot hold them all at once).
make -C "$BR" O="$OUT" -j"$(nproc)" toolchain > "$OUT/build.log" 2>&1 || { tail -40 "$OUT/build.log" >&2; exit 1; }
for d in "$OUT"/build/*/; do
    [[ -e "$d/.stamp_installed" || -e "$d/.stamp_host_installed" ]] || continue
    find "$d" -mindepth 1 -maxdepth 1 ! -name '.stamp_*' ! -name '.files-list*' -exec rm -rf {} +
done
make -C "$BR" O="$OUT" -j"$(nproc)" >> "$OUT/build.log" 2>&1 || { tail -40 "$OUT/build.log" >&2; exit 1; }
cp "$OUT/images/Image.elf" "$DEST/"
cp "$OUT/build/linux-6.12.47/vmlinux" "$DEST/vmlinux"
# What the build leaves besides the images and the toolchain: not kept.
rm -rf "$OUT/build"
check "$IMAGE_SHA" "$DEST/Image.elf"
say "done: $DEST"
