#!/bin/sh
# An arm64 glibc for qemu-user (`qemu-aarch64 -L DIR`): what the jit-a64
# gate check (tools/jit_a64_check.py) runs the aarch64-linux build of
# ladybug against (PLAN.md M32 SP-6 item 2). Debian bookworm's libc6 and
# libgcc-s1 for arm64, checked against pinned hashes, unpacked into
# firmware/images/a64-sysroot (or $1). No root, no Docker, no binfmt_misc.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/images/a64-sysroot}
mirror=${DEBIAN_MIRROR:-http://deb.debian.org/debian}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() { # path sha256
    f=$work/$(basename "$1")
    curl -fsS -m 300 -o "$f" "$mirror/$1"
    echo "$2  $f" | sha256sum -c --quiet -
    mkdir -p "$work/x"
    (cd "$work/x" && ar x "$f" && tar -xf data.tar.* -C "$work/root" && rm -f ./*)
}
mkdir -p "$work/root"
fetch pool/main/g/glibc/libc6_2.36-9+deb12u14_arm64.deb 01f4330719fd4f65580e16ea5a0527f372fca750e8f588d26deaf09f2d3b1cf4
fetch pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_arm64.deb 576926b283613db80168ddf76380a3bd877602778cf0d226caa7bfbfa71eacf3
rm -rf "$out"
mkdir -p "$(dirname "$out")"
mv "$work/root" "$out"
test -e "$out/lib/ld-linux-aarch64.so.1"
echo "a64 sysroot in $out"
