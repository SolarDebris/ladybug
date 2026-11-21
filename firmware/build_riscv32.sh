#!/usr/bin/env bash
# Build the RISC-V32 Linux image ladybug boots (PLAN.md M13, RV-4): no
# OpenWrt target and no distribution ships an rv32 kernel, so this builds
# one with Buildroot -- for the hart ladybug models: RV32IMAC, a soft-float
# (ilp32) musl userland, Linux 6.12 (rv32_defconfig) with the userland as
# its initramfs, and OpenSBI 1.6's fw_dynamic.
#
#   firmware/build_riscv32.sh           build (an hour or so, the first time)
#   firmware/build_riscv32.sh --verify  only check what is present
#
# Inputs are pinned: the Buildroot release by SHA-256 (as its signed release
# statement gives it), and through it every package by its .hash file
# (BR2_DOWNLOAD_FORCE_CHECK_HASHES). BR2_REPRODUCIBLE makes the outputs the
# same bytes on every build; the hashes below say which, and a build that
# does not reproduce them fails.
#
# The results land in firmware/images/linux/riscv32/ (git-ignored):
#   fw_dynamic.bin   OpenSBI, QEMU's -bios
#   Image            the kernel with its initramfs, QEMU's -kernel
#
# Needs: the usual Buildroot host tools (gcc, g++, make, perl, rsync, cpio,
# unzip, wget, file, patch); a `bc` is built here if the host lacks one.
# A host g++ that defaults to C++20 or later gets a wrapper (below) that
# asks for C++17: GCC's libcody does not build otherwise (char8_t).

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl"
SRC="$IMG/_src"
OUT="$IMG/_build/riscv32"
DEST="$IMG/linux/riscv32"
mkdir -p "$DL" "$SRC" "$OUT" "$DEST"

BR_VER=2025.11.3
BR_SHA=de145eae6b7757504ce39f3e3d3626a2e7379a8acbf1077f1d5a911a56831860
BC_VER=7.0.3
BC_SHA=91eb74caed0ee6655b669711a4f350c25579778694df248e28363318e03c7fc4

# What the build gives, every time (two clean builds, 2026-11-21).
FW_SHA=46ab8b9a00fe82e7c5c89c86ce2037ccef96e7140a1b4916287b2a0b079c618d
IMAGE_SHA=2c34280e5804f183adfbefd1ec50656a41d8da3816fb7686b47e2ef57d336f98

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

# Buildroot names its version with `git describe`, which would climb out of
# the unpacked tree into this repository and stamp its commit into GCC's
# identification -- into every object, and every build ID. Not above here.
export GIT_CEILING_DIRECTORIES="$IMG"

TOOLS="$IMG/_build/hosttools"
mkdir -p "$TOOLS/bin"

# The host C++ compiler at C++17 unless told otherwise: GCC's libcody does
# not build as C++20 (char8_t), which a current host g++ defaults to.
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

# The kernel: rv32_defconfig as is (the FPU code is there but finds no F;
# the C code is built without F/D either way), the console on the 16550.
cat > "$OUT/linux.fragment" <<'EOF'
CONFIG_CMDLINE=""
EOF

cat > "$OUT/ladybug_riscv32_defconfig" <<EOF
BR2_riscv=y
BR2_RISCV_32=y
BR2_riscv_custom=y
BR2_RISCV_ISA_RVM=y
BR2_RISCV_ISA_RVA=y
BR2_RISCV_ISA_RVC=y
BR2_RISCV_ABI_ILP32=y
BR2_TOOLCHAIN_BUILDROOT_MUSL=y
BR2_GCC_VERSION_15_X=y
BR2_PACKAGE_HOST_LINUX_HEADERS_CUSTOM_6_12=y
BR2_GLOBAL_PATCH_DIR="board/qemu/patches"
BR2_DOWNLOAD_FORCE_CHECK_HASHES=y
BR2_REPRODUCIBLE=y
BR2_DL_DIR="$DL/buildroot"
BR2_TARGET_GENERIC_HOSTNAME="ladybug"
BR2_TARGET_GENERIC_ISSUE="ladybug riscv32"
BR2_TARGET_GENERIC_GETTY_PORT="console"
BR2_SYSTEM_DHCP=""
BR2_LINUX_KERNEL=y
BR2_LINUX_KERNEL_CUSTOM_VERSION=y
BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.12.47"
BR2_LINUX_KERNEL_DEFCONFIG="rv32"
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
make -C "$BR" O="$OUT" BR2_DEFCONFIG="$OUT/ladybug_riscv32_defconfig" defconfig >/dev/null
say "build (log: $OUT/build.log)"
make -C "$BR" O="$OUT" -j"$(nproc)" > "$OUT/build.log" 2>&1 || { tail -40 "$OUT/build.log" >&2; exit 1; }
cp "$OUT/images/fw_dynamic.bin" "$OUT/images/Image" "$DEST/"
check "$FW_SHA" "$DEST/fw_dynamic.bin"
check "$IMAGE_SHA" "$DEST/Image"
say "done: $DEST"
