#!/usr/bin/env bash
# Build an arm64 Linux for QEMU's `virt` with 32-bit (AArch32) user
# processes: CONFIG_COMPAT, for PLAN.md M25 EL-2. The armsr armv8 OpenWrt
# Image firmware/fetch.sh brings has no COMPAT (no [vectors] or [sigpage],
# no "armv8l"), so a 32-bit program there fails with ENOEXEC; this is the
# same kind of kernel -- virt, the PL011 console, a BusyBox initramfs linked
# in -- with it, built by Buildroot as firmware/build_tfa.sh builds the
# secure chain's (the same Buildroot release, toolchain and Linux, so a
# machine that built that one downloads nothing). KVM is configured too
# (PLAN.md M25 EL-1's host): at EL1, as QEMU's plain `virt` enters it, it
# only says HYP mode is not available.
#
#   firmware/build_arm64.sh           build (a quarter of an hour, cached
#                                     downloads; more the first time)
#   firmware/build_arm64.sh --verify  only check what is present
#
# QEMU runs it as linux/armsr_armv8.py runs OpenWrt's:
#   qemu-system-aarch64 -M virt -cpu cortex-a57 -m 256 -smp 1 -nographic
#       -monitor none -serial stdio -no-reboot -nic none -kernel Image
#       -append console=ttyAMA0
# and ladybug as machines/virt-a57-linux.json (the same board).
#
# Inputs are pinned: the Buildroot release by SHA-256, and through it every
# package by its .hash file -- the toolchain (Bootlin's aarch64 glibc
# stable, prebuilt) and Linux 6.12.47 (its hash Buildroot's qemu boards'
# board/qemu/patches) among them. BR2_REPRODUCIBLE: the
# Image is the same each build, and its hash is checked below.
#
# The results land in firmware/images/linux/arm64/ (not in git):
#   Image       Linux with its initramfs
#   vmlinux     its ELF, for symbols
#   kvm/Image   the same kernel with kvmtool and Image in its initramfs:
#               KVM's host, booted at EL2 (virt,virtualization=on), runs
#               Image as its guest (PLAN.md M25 EL-1)

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl"
SRC="$IMG/_src"
# The build tree (some GB, gone at the end): $ARM64_BUILD_DIR, if set.
OUT="${ARM64_BUILD_DIR:-$IMG/_build/arm64}"
DEST="$IMG/linux/arm64"
mkdir -p "$DL" "$SRC" "$OUT" "$DEST"

BR_VER=2025.11.3
BR_SHA=de145eae6b7757504ce39f3e3d3626a2e7379a8acbf1077f1d5a911a56831860

# What the build gave (one build, 2026-11-28).
IMAGE_SHA=dcd049e8864a157bb49454d5e2af47d09c53609481f5080d9f69647a9b7819c4
KVM_IMAGE_SHA=c99ccef869fa6315b08af487f6a781a7d7ce9528a8df71f058abd04b3a024ef3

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
    check "$IMAGE_SHA" "$DEST/Image"
    check "$KVM_IMAGE_SHA" "$DEST/kvm/Image"
    exit 0
fi

fetch "https://buildroot.org/downloads/buildroot-$BR_VER.tar.xz" "$BR_SHA" "$DL/buildroot-$BR_VER.tar.xz"
BR="$SRC/buildroot-$BR_VER"
[[ -d "$BR" ]] || tar -xf "$DL/buildroot-$BR_VER.tar.xz" -C "$SRC"

# Not above here: Buildroot's `git describe` would find this repository.
export GIT_CEILING_DIRECTORIES="$IMG"
TOOLS="$IMG/_build/hosttools"
[[ -d "$TOOLS/bin" ]] && export PATH="$TOOLS/bin:$PATH"   # the RISC-V builds' bc

# The kernel: build_tfa.sh's small configuration (what it does not name
# takes Kconfig's default) less OP-TEE, plus COMPAT and KVM and an 8250
# (kvmtool's console, for this kernel as KVM's guest): no KASLR, no
# modules, no PCI, ACPI or virtio, the console on the command line.
cat > "$OUT/linux.config" <<'EOF'
# CONFIG_LOCALVERSION_AUTO is not set
CONFIG_SYSVIPC=y
CONFIG_NO_HZ_IDLE=y
CONFIG_HIGH_RES_TIMERS=y
CONFIG_PRINTK_TIME=y
CONFIG_BLK_DEV_INITRD=y
# CONFIG_RD_GZIP is not set
# CONFIG_RD_BZIP2 is not set
# CONFIG_RD_LZMA is not set
# CONFIG_RD_XZ is not set
# CONFIG_RD_LZO is not set
# CONFIG_RD_LZ4 is not set
# CONFIG_RD_ZSTD is not set
CONFIG_INITRAMFS_COMPRESSION_NONE=y
CONFIG_NR_CPUS=4
# CONFIG_RANDOMIZE_BASE is not set
# CONFIG_CPU_MITIGATIONS is not set
CONFIG_COMPAT=y
CONFIG_VIRTUALIZATION=y
CONFIG_KVM=y
# CONFIG_MODULES is not set
CONFIG_CMDLINE="console=ttyAMA0"
# CONFIG_ACPI is not set
# CONFIG_PCI is not set
# CONFIG_EFI is not set
CONFIG_NET=y
CONFIG_PACKET=y
CONFIG_UNIX=y
CONFIG_INET=y
# CONFIG_IPV6 is not set
# CONFIG_WIRELESS is not set
CONFIG_DEVTMPFS=y
CONFIG_DEVTMPFS_MOUNT=y
# CONFIG_BLK_DEV is not set
# CONFIG_INPUT is not set
# CONFIG_VT is not set
# CONFIG_LEGACY_PTYS is not set
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_SERIAL_OF_PLATFORM=y
# CONFIG_HW_RANDOM is not set
# CONFIG_HWMON is not set
# CONFIG_USB_SUPPORT is not set
# CONFIG_VIRTIO_MENU is not set
# CONFIG_FW_CFG_SYSFS is not set
CONFIG_RTC_CLASS=y
CONFIG_RTC_DRV_PL031=y
CONFIG_TMPFS=y
EOF

# One Buildroot tree per image: $1 the output directory, $2 more
# defconfig lines.
build_tree() {
    local out="$1" extra="$2"
    mkdir -p "$out"
    cp "$OUT/linux.config" "$out/linux.config"
    cat > "$out/ladybug_arm64_defconfig" <<EOF
BR2_aarch64=y
BR2_cortex_a57=y
BR2_TOOLCHAIN_EXTERNAL=y
BR2_TOOLCHAIN_EXTERNAL_BOOTLIN=y
BR2_TOOLCHAIN_EXTERNAL_BOOTLIN_AARCH64_GLIBC_STABLE=y
BR2_GLOBAL_PATCH_DIR="board/qemu/patches"
BR2_DOWNLOAD_FORCE_CHECK_HASHES=y
BR2_REPRODUCIBLE=y
BR2_DL_DIR="$DL/buildroot"
BR2_TARGET_GENERIC_HOSTNAME="ladybug"
BR2_TARGET_GENERIC_ISSUE="ladybug arm64"
BR2_TARGET_GENERIC_GETTY_PORT="console"
BR2_SYSTEM_DHCP=""
BR2_LINUX_KERNEL=y
BR2_LINUX_KERNEL_CUSTOM_VERSION=y
BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.12.47"
BR2_LINUX_KERNEL_USE_CUSTOM_CONFIG=y
BR2_LINUX_KERNEL_CUSTOM_CONFIG_FILE="$out/linux.config"
BR2_TARGET_ROOTFS_CPIO=y
BR2_TARGET_ROOTFS_INITRAMFS=y
# BR2_TARGET_ROOTFS_TAR is not set
$extra
EOF
    say "configure $(basename "$out")"
    make -C "$BR" O="$out" BR2_DEFCONFIG="$out/ladybug_arm64_defconfig" defconfig >/dev/null
    say "build (log: $out/build.log)"
    make -C "$BR" O="$out" -j"$(nproc)" > "$out/build.log" 2>&1 || { tail -40 "$out/build.log" >&2; exit 1; }
}

# The first image: the kernel and a BusyBox userland.
build_tree "$OUT/base" ""
cp "$OUT/base/images/Image" "$DEST/"
cp "$OUT"/base/build/linux-6.12.47/vmlinux "$DEST/"
check "$IMAGE_SHA" "$DEST/Image"

# The second (PLAN.md M25 EL-1): the same kernel as KVM's host, with
# kvmtool and the first image (as its guest, /root/guest.Image) in its
# userland.
mkdir -p "$OUT/overlay/root"
cp "$DEST/Image" "$OUT/overlay/root/guest.Image"
build_tree "$OUT/kvm" "BR2_PACKAGE_KVMTOOL=y
BR2_ROOTFS_OVERLAY=\"$OUT/overlay\""
mkdir -p "$DEST/kvm"
cp "$OUT/kvm/images/Image" "$DEST/kvm/"
check "$KVM_IMAGE_SHA" "$DEST/kvm/Image"
[[ -n "${KEEP_BUILD:-}" ]] || rm -rf "$OUT/base/build" "$OUT/kvm/build"
say "done: $DEST"
