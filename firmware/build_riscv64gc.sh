#!/usr/bin/env bash
# Build the RV64GC Linux image ladybug boots (PLAN.md M24, RVF-3): as
# build_riscv64.sh does, but for the rv64gc hart -- F, D and Zicsr/Zifencei
# with C (and the kernel's Zbb alternatives, which the device tree's
# riscv,isa turns on): a hard-float (lp64d) musl userland, Linux 6.12
# (defconfig) with the userland as its initramfs, and OpenSBI 1.6's
# fw_dynamic. The userland's init runs firmware/riscv64gc/overlay's
# S50fp, busybox awk doing double arithmetic, before the shell.
#
#   firmware/build_riscv64gc.sh           build (an hour or so)
#   firmware/build_riscv64gc.sh --verify  only check what is present
#
# Inputs are pinned as build_riscv64.sh's are (the same Buildroot release
# and download cache); BR2_REPRODUCIBLE makes the outputs the same bytes on
# every build, and the hashes below say which.
#
# The build tree is $LADYBUG_BUILD_DIR/riscv64gc (default
# firmware/images/_build): some 700k files and 10 GB at its peak, which
# a btrfs short of metadata space does not want -- point it at a tmpfs.
# It is deleted when the images are out. The results land in
# firmware/images/linux/riscv64gc/ (git-ignored):
#   fw_dynamic.bin   OpenSBI, QEMU's -bios
#   Image            the kernel with its initramfs, QEMU's -kernel
#
# Needs what build_riscv64.sh needs.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl"
SRC="$IMG/_src"
OUT="${LADYBUG_BUILD_DIR:-$IMG/_build}/riscv64gc"
DEST="$IMG/linux/riscv64gc"
mkdir -p "$DL" "$SRC" "$OUT" "$DEST"

BR_VER=2025.11.3
BR_SHA=de145eae6b7757504ce39f3e3d3626a2e7379a8acbf1077f1d5a911a56831860
BC_VER=7.0.3
BC_SHA=91eb74caed0ee6655b669711a4f350c25579778694df248e28363318e03c7fc4

# What the build gives (2026-11-24, BR2_REPRODUCIBLE; OpenSBI is build_riscv64.sh's, byte for byte).
FW_SHA=214706904d648b3ef895ad9f17d894aed5d2a7baa4967eb656e8ae4c330bc02d
IMAGE_SHA=a7a274bf1a876fb2825a4c1eb603b9a3fe54b4d78d589c32402f08f688499f26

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
    check "$FW_SHA" "$DEST/fw_dynamic.bin"
    check "$IMAGE_SHA" "$DEST/Image"
    exit 0
fi

fetch "https://buildroot.org/downloads/buildroot-$BR_VER.tar.xz" "$BR_SHA" "$DL/buildroot-$BR_VER.tar.xz"
BR="$SRC/buildroot-$BR_VER"
[[ -d "$BR" ]] || tar -xf "$DL/buildroot-$BR_VER.tar.xz" -C "$SRC"

# Not above here (see build_riscv64.sh): no `git describe` of this repository.
export GIT_CEILING_DIRECTORIES="$IMG"

TOOLS="$IMG/_build/hosttools"
mkdir -p "$TOOLS/bin"

# The host C++ compiler at C++17 unless told otherwise (build_riscv64.sh).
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

# A bc for the kernel build (Gavin Howard's: plain C, no dependencies).
if ! command -v bc >/dev/null; then
    if [[ ! -x "$TOOLS/bin/bc" ]]; then
        fetch "https://github.com/gavinhoward/bc/releases/download/$BC_VER/bc-$BC_VER.tar.xz" "$BC_SHA" "$DL/bc-$BC_VER.tar.xz"
        rm -rf "$SRC/bc-$BC_VER"
        tar -xf "$DL/bc-$BC_VER.tar.xz" -C "$SRC"
        say "build bc $BC_VER"
        (cd "$SRC/bc-$BC_VER" && PREFIX="$TOOLS" ./configure -G -N -O2 >/dev/null && make -j"$(nproc)" >/dev/null && make install >/dev/null)
    fi
fi

# The kernel: defconfig, which has the FPU (lazy F/D context switching) and
# the Zbb string functions (alternatives, patched in when the hart has
# Zbb); the console on the 16550; no loadable modules (build_riscv64.sh).
cat > "$OUT/linux.fragment" <<'EOF'
CONFIG_CMDLINE=""
# CONFIG_MODULES is not set
EOF

cat > "$OUT/ladybug_riscv64gc_defconfig" <<EOF
BR2_riscv=y
BR2_RISCV_64=y
BR2_riscv_g=y
BR2_RISCV_ISA_RVC=y
BR2_RISCV_ABI_LP64D=y
BR2_TOOLCHAIN_BUILDROOT_MUSL=y
BR2_GCC_VERSION_15_X=y
BR2_PACKAGE_HOST_LINUX_HEADERS_CUSTOM_6_12=y
BR2_GLOBAL_PATCH_DIR="board/qemu/patches"
BR2_DOWNLOAD_FORCE_CHECK_HASHES=y
BR2_REPRODUCIBLE=y
BR2_DL_DIR="$DL/buildroot"
BR2_TARGET_GENERIC_HOSTNAME="ladybug"
BR2_TARGET_GENERIC_ISSUE="ladybug riscv64gc"
BR2_TARGET_GENERIC_GETTY_PORT="console"
BR2_SYSTEM_DHCP=""
BR2_ROOTFS_OVERLAY="$HERE/riscv64gc/overlay"
BR2_LINUX_KERNEL=y
BR2_LINUX_KERNEL_CUSTOM_VERSION=y
BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.12.47"
BR2_LINUX_KERNEL_USE_ARCH_DEFAULT_CONFIG=y
BR2_LINUX_KERNEL_CONFIG_FRAGMENT_FILES="$OUT/linux.fragment"
BR2_TARGET_ROOTFS_CPIO=y
BR2_TARGET_ROOTFS_INITRAMFS=y
# BR2_TARGET_ROOTFS_TAR is not set
BR2_TARGET_OPENSBI=y
BR2_TARGET_OPENSBI_CUSTOM_VERSION=y
BR2_TARGET_OPENSBI_CUSTOM_VERSION_VALUE="1.6"
BR2_TARGET_OPENSBI_PLAT="generic"
EOF

say "configure"
make -C "$BR" O="$OUT" BR2_DEFCONFIG="$OUT/ladybug_riscv64gc_defconfig" defconfig >/dev/null
say "build (log: $OUT/build.log)"
make -C "$BR" O="$OUT" -j"$(nproc)" > "$OUT/build.log" 2>&1 || { tail -40 "$OUT/build.log" >&2; exit 1; }
cp "$OUT/images/fw_dynamic.bin" "$OUT/images/Image" "$DEST/"
# What the build leaves besides the images: not kept (unless
# LADYBUG_KEEP_BUILD is set: vmlinux's symbols help find a difference).
[[ -n "${LADYBUG_KEEP_BUILD:-}" ]] || rm -rf "$OUT"
check "$FW_SHA" "$DEST/fw_dynamic.bin"
check "$IMAGE_SHA" "$DEST/Image"
say "done: $DEST"
