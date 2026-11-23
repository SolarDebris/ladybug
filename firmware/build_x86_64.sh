#!/usr/bin/env bash
# Build the x86-64 Linux image ladybug boots on QEMU's microvm (PLAN.md M14,
# X86-6), as firmware/build_riscv32.sh does for RISC-V: Buildroot, for the
# CPU ladybug models (qemu64: x86-64 with SSE to SSE3, nothing later), a musl
# userland, and Linux 6.12 configured for microvm (no PCI, no ACPI: the ISA
# 16550, the i8259s, the PIT, the CMOS RTC, the LAPIC and the IOAPIC, found
# through qboot's MP table) with the userland as its initramfs. The firmware
# is QEMU's own qboot (qboot.rom, what microvm runs with ACPI off), copied
# from QEMU's data directory and pinned by SHA-256.
#
#   firmware/build_x86_64.sh           build (an hour or so, the first time)
#   firmware/build_x86_64.sh --verify  only check what is present
#
# Inputs are pinned: the Buildroot release by SHA-256 (as its signed release
# statement gives it), and through it every package by its .hash file
# (BR2_DOWNLOAD_FORCE_CHECK_HASHES). BR2_REPRODUCIBLE makes the outputs the
# same bytes on every build; the hash below says which, and a build that
# does not reproduce it fails.
#
# The results land in firmware/images/linux/x86_64/ (ignored by version
# control):
#   bzImage   the kernel with its initramfs, QEMU's -kernel
#   vmlinux   its ELF, for symbols (and the disassembler check)
#   qboot.rom QEMU 11.1.1's, microvm's firmware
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
OUT="$IMG/_build/x86_64"
DEST="$IMG/linux/x86_64"
mkdir -p "$DL" "$SRC" "$OUT" "$DEST"

BR_VER=2025.11.3
BR_SHA=de145eae6b7757504ce39f3e3d3626a2e7379a8acbf1077f1d5a911a56831860
BC_VER=7.0.3
BC_SHA=91eb74caed0ee6655b669711a4f350c25579778694df248e28363318e03c7fc4

# What the build gives (one build, 2026-11-22: BR2_REPRODUCIBLE, as for riscv32).
IMAGE_SHA=e563450f025029a0ca56e1732343f46f2916586efccb075526f6f4b6c5b3dfbc
# QEMU 11.1.1's qboot.rom.
QBOOT_SHA=9b9dfc6c25740d6225625570d71cab6805cc9216e68c8932e343266daaeb8c4b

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
    check "$IMAGE_SHA" "$DEST/bzImage"
    check "$QBOOT_SHA" "$DEST/qboot.rom"
    exit 0
fi

# qboot from QEMU's data directory (`qemu-system-x86_64 -L help` lists it).
qboot=""
for d in $(qemu-system-x86_64 -L help 2>/dev/null) /usr/share/qemu /usr/local/share/qemu; do
    [[ -f "$d/qboot.rom" ]] && { qboot="$d/qboot.rom"; break; }
done
[[ -n "$qboot" ]] || { echo "no qboot.rom in QEMU's data directories" >&2; exit 1; }
cp "$qboot" "$DEST/qboot.rom"
check "$QBOOT_SHA" "$DEST/qboot.rom"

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

# The kernel: a defconfig of its own (what it does not name takes Kconfig's
# default) for microvm, and for a boot that is cheap to run an instruction
# at a time: one CPU, no KASLR (the same addresses every boot), no CPU-bug
# mitigations, LZ4 for the bzImage (BR2_LINUX_KERNEL_LZ4 below) and an
# uncompressed initramfs inside it. The console is the 16550; the command
# line is built in, so QEMU needs no -append.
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
# CONFIG_SMP is not set
# CONFIG_X86_EXTENDED_PLATFORM is not set
# CONFIG_HYPERVISOR_GUEST is not set
# CONFIG_X86_MCE is not set
# CONFIG_MICROCODE is not set
# CONFIG_X86_KERNEL_IBT is not set
# CONFIG_RANDOMIZE_BASE is not set
# CONFIG_CPU_MITIGATIONS is not set
CONFIG_CMDLINE_BOOL=y
CONFIG_CMDLINE="console=ttyS0"
# CONFIG_ACPI is not set
# CONFIG_PCI is not set
# CONFIG_IA32_EMULATION is not set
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
# CONFIG_SERIO is not set
# CONFIG_VT is not set
# CONFIG_LEGACY_PTYS is not set
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_SERIAL_8250_NR_UARTS=1
CONFIG_SERIAL_8250_RUNTIME_UARTS=1
# CONFIG_HW_RANDOM is not set
# CONFIG_HWMON is not set
# CONFIG_USB_SUPPORT is not set
CONFIG_RTC_CLASS=y
CONFIG_RTC_DRV_CMOS=y
CONFIG_TMPFS=y
CONFIG_UNWINDER_FRAME_POINTER=y
EOF

cat > "$OUT/ladybug_x86_64_defconfig" <<EOF
BR2_x86_64=y
BR2_x86_x86_64=y
BR2_TOOLCHAIN_BUILDROOT_MUSL=y
BR2_GCC_VERSION_15_X=y
BR2_PACKAGE_HOST_LINUX_HEADERS_CUSTOM_6_12=y
BR2_GLOBAL_PATCH_DIR="board/qemu/patches"
BR2_DOWNLOAD_FORCE_CHECK_HASHES=y
BR2_REPRODUCIBLE=y
BR2_DL_DIR="$DL/buildroot"
BR2_TARGET_GENERIC_HOSTNAME="ladybug"
BR2_TARGET_GENERIC_ISSUE="ladybug x86_64"
BR2_TARGET_GENERIC_GETTY_PORT="console"
BR2_SYSTEM_DHCP=""
BR2_LINUX_KERNEL=y
BR2_LINUX_KERNEL_CUSTOM_VERSION=y
BR2_LINUX_KERNEL_CUSTOM_VERSION_VALUE="6.12.47"
BR2_LINUX_KERNEL_USE_CUSTOM_CONFIG=y
BR2_LINUX_KERNEL_CUSTOM_CONFIG_FILE="$OUT/linux.config"
BR2_LINUX_KERNEL_BZIMAGE=y
BR2_LINUX_KERNEL_LZ4=y
BR2_LINUX_KERNEL_NEEDS_HOST_LIBELF=y
BR2_TARGET_ROOTFS_CPIO=y
BR2_TARGET_ROOTFS_INITRAMFS=y
# BR2_TARGET_ROOTFS_TAR is not set
EOF

say "configure"
make -C "$BR" O="$OUT" BR2_DEFCONFIG="$OUT/ladybug_x86_64_defconfig" defconfig >/dev/null
say "build (log: $OUT/build.log)"
make -C "$BR" O="$OUT" -j"$(nproc)" > "$OUT/build.log" 2>&1 || { tail -40 "$OUT/build.log" >&2; exit 1; }
cp "$OUT/images/bzImage" "$OUT/build/linux-6.12.47/vmlinux" "$DEST/"
check "$IMAGE_SHA" "$DEST/bzImage"
# The build tree is some 700k files (8 GB): gone once the image is out
# (KEEP_BUILD=1 keeps it, for rebuilding a package).
[[ -n "${KEEP_BUILD:-}" ]] || rm -rf "$OUT/build"
say "done: $DEST"
