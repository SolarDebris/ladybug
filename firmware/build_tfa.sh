#!/usr/bin/env bash
# Build the secure boot chain ladybug runs on QEMU's `virt,secure=on,
# virtualization=on` (PLAN.md M20, EL3-5): TF-A's BL1, BL2 and BL31 at EL3,
# OP-TEE at S-EL1 (BL32), and Linux, entered by BL31 at EL2 (BL33), with a
# glibc/BusyBox userland carrying OP-TEE's client, tee-supplicant and xtest
# as its initramfs -- all built by Buildroot, as firmware/build_riscv64.sh
# builds RISC-V's.
#
#   firmware/build_tfa.sh           build (most of an hour, the first time)
#   firmware/build_tfa.sh --verify  only check what is present
#
# The chain, as QEMU runs it:
#   qemu-system-aarch64 -M virt,secure=on,virtualization=on -cpu cortex-a57
#       -m 1024 -bios flash.bin -device loader,file=Image,addr=0x60000000
# flash.bin is BL1 at 0 and the FIP (BL2, BL31, OP-TEE's three images) at
# 0x40000 of the secure flash, where TF-A's qemu platform looks for them.
# BL33 is not in the FIP: Linux is preloaded at 0x60000000 (TF-A's
# PRELOADED_BL33_BASE, ARM_LINUX_KERNEL_AS_BL33: x0 = the device tree QEMU
# put at the bottom of RAM), so no U-Boot and no semihosting are needed.
#
# Inputs are pinned: the Buildroot release by SHA-256, and through it every
# package by its .hash file, the toolchain (Bootlin's aarch64 glibc stable,
# prebuilt: no GCC to build) among them. OP-TEE is 4.6.0 named as a custom
# version, which is the release Buildroot's "latest" names, but does not
# pull in a Rust toolchain to build python-cryptography for its signing
# scripts: they run on the host's python3 (which needs `cryptography` and
# `pyelftools`). The TAs are signed with RSA-PSS, whose salt is random, so
# a rebuild's TAs (and so the Image) differ in their signatures; the hashes
# below say which build the checks were made on.
#
# The results land in firmware/images/linux/tfa/ (ignored by version control):
#   flash.bin   BL1 + FIP, QEMU's -bios
#   Image       Linux with its initramfs, preloaded at 0x60000000
#   vmlinux     its ELF, for symbols
#   bl1.elf bl2.elf bl31.elf tee.elf   the firmware's ELFs, for symbols
#
# Needs: the usual Buildroot host tools; python3 with cryptography and
# pyelftools.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/images"
DL="$IMG/dl"
SRC="$IMG/_src"
OUT="$IMG/_build/tfa"
DEST="$IMG/linux/tfa"
mkdir -p "$DL" "$SRC" "$OUT" "$DEST"

BR_VER=2025.11.3
BR_SHA=de145eae6b7757504ce39f3e3d3626a2e7379a8acbf1077f1d5a911a56831860

# What the build gave (one build, 2026-11-22).
FLASH_SHA=a1d84322399ddf3bfffda4ecabf8f4a1f4483e6316eed8c689429edae6beeb3f
IMAGE_SHA=10cec6b6e1ef58952505119b3069edf593a2f5ccf303d6664f9da81ee904f227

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
    check "$FLASH_SHA" "$DEST/flash.bin"
    check "$IMAGE_SHA" "$DEST/Image"
    exit 0
fi

python3 -c 'import cryptography, elftools' || { echo "python3 needs cryptography and pyelftools (OP-TEE's signing scripts)" >&2; exit 1; }
PY="$(command -v python3)"

fetch "https://buildroot.org/downloads/buildroot-$BR_VER.tar.xz" "$BR_SHA" "$DL/buildroot-$BR_VER.tar.xz"
BR="$SRC/buildroot-$BR_VER"
[[ -d "$BR" ]] || tar -xf "$DL/buildroot-$BR_VER.tar.xz" -C "$SRC"

# Not above here: Buildroot's `git describe` would find this repository.
export GIT_CEILING_DIRECTORIES="$IMG"
# The optee-test TAs' signing (OP-TEE's ta_dev_kit: PYTHON3 ?= python3)
# on the host's python, as optee-os's below.
export PYTHON3="$PY"

# The host's CMake, whatever its version: Buildroot's own (3.31, built when
# the host's is 4.0 or later) does not bootstrap under the C++17 g++ wrapper
# the RISC-V builds left in hosttools/ -- and optee-client and optee-test,
# the only CMake packages here, build with 4.x given the policy floor.
CMAKE="$(command -v cmake)"
export CMAKE_POLICY_VERSION_MINIMUM=3.5

TOOLS="$IMG/_build/hosttools"
[[ -d "$TOOLS/bin" ]] && export PATH="$TOOLS/bin:$PATH"   # the RISC-V builds' bc

# The kernel: a small configuration of its own (what it does not name takes
# Kconfig's default) for virt as this chain uses it -- the PL011, the PL031,
# the GICv2 and the generic timer, PSCI (over SMC, to BL31) and OP-TEE's
# driver -- and for a boot that is cheap to run an instruction at a time: no
# KASLR, no modules, no KVM (Linux at EL2 installs its hyp stub and goes on
# at EL1), no PCI, ACPI or virtio (QEMU's empty transports and ladybug's
# unmapped space would answer differently), the console on the command line.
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
# CONFIG_VIRTUALIZATION is not set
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
# CONFIG_HW_RANDOM is not set
# CONFIG_HWMON is not set
# CONFIG_USB_SUPPORT is not set
# CONFIG_VIRTIO_MENU is not set
# CONFIG_FW_CFG_SYSFS is not set
CONFIG_RTC_CLASS=y
CONFIG_RTC_DRV_PL031=y
CONFIG_TEE=y
CONFIG_OPTEE=y
CONFIG_TMPFS=y
EOF

cat > "$OUT/ladybug_tfa_defconfig" <<EOF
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
BR2_TARGET_GENERIC_ISSUE="ladybug aarch64 secure"
BR2_TARGET_GENERIC_GETTY_PORT="console"
BR2_SYSTEM_DHCP=""
BR2_LINUX_KERNEL=y
BR2_LINUX_KERNEL_CUSTOM_VERSION=y
BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.12.47"
BR2_LINUX_KERNEL_USE_CUSTOM_CONFIG=y
BR2_LINUX_KERNEL_CUSTOM_CONFIG_FILE="$OUT/linux.config"
BR2_TARGET_ROOTFS_CPIO=y
BR2_TARGET_ROOTFS_INITRAMFS=y
# BR2_TARGET_ROOTFS_TAR is not set
BR2_TARGET_OPTEE_OS=y
BR2_TARGET_OPTEE_OS_CUSTOM_VERSION=y
BR2_TARGET_OPTEE_OS_CUSTOM_VERSION_VALUE="4.6.0"
BR2_TARGET_OPTEE_OS_PLATFORM="vexpress"
BR2_TARGET_OPTEE_OS_PLATFORM_FLAVOR="qemu_armv8a"
BR2_TARGET_OPTEE_OS_ADDITIONAL_VARIABLES="PYTHON3=$PY"
BR2_PACKAGE_OPTEE_CLIENT=y
BR2_PACKAGE_OPTEE_TEST=y
BR2_TARGET_ARM_TRUSTED_FIRMWARE=y
BR2_TARGET_ARM_TRUSTED_FIRMWARE_PLATFORM="qemu"
BR2_TARGET_ARM_TRUSTED_FIRMWARE_FIP=y
BR2_TARGET_ARM_TRUSTED_FIRMWARE_BL32_OPTEE=y
BR2_TARGET_ARM_TRUSTED_FIRMWARE_ADDITIONAL_VARIABLES="ARM_LINUX_KERNEL_AS_BL33=1 PRELOADED_BL33_BASE=0x60000000 ARM_PRELOADED_DTB_BASE=0x40000000"
EOF

say "configure"
make -C "$BR" O="$OUT" BR2_DEFCONFIG="$OUT/ladybug_tfa_defconfig" defconfig >/dev/null
say "build (log: $OUT/build.log)"
# No GCC to build (the toolchain is prebuilt), so the tree stays near 150k
# files: one pass, and build/ goes at the end.
make -C "$BR" O="$OUT" BR2_CMAKE="$CMAKE" -j"$(nproc)" > "$OUT/build.log" 2>&1 || { tail -40 "$OUT/build.log" >&2; exit 1; }

I="$OUT/images"
# The secure flash: BL1 at 0, the FIP at 0x40000 (PLAT_QEMU_FIP_BASE).
dd if="$I/bl1.bin" of="$OUT/flash.bin" bs=4096 conv=notrunc status=none
dd if="$I/fip.bin" of="$OUT/flash.bin" seek=64 bs=4096 conv=notrunc status=none
cp "$OUT/flash.bin" "$I/Image" "$DEST/"
cp "$OUT"/build/linux-6.12.47/vmlinux "$DEST/"
TFA_D="$(echo "$OUT"/build/arm-trusted-firmware-*/build/qemu/release)"
for b in bl1 bl2 bl31; do cp "$TFA_D/$b/$b.elf" "$DEST/"; done
cp "$(echo "$OUT"/build/optee-os-*/out/core/tee.elf)" "$DEST/"
check "$FLASH_SHA" "$DEST/flash.bin"
check "$IMAGE_SHA" "$DEST/Image"
[[ -n "${KEEP_BUILD:-}" ]] || rm -rf "$OUT/build"
say "done: $DEST"
