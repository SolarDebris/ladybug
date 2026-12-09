# ladybug with everything its checks and its `diff` references use (PLAN.md
# M28 PK-1, docs/packaging.md): Zig, clang/lld/llvm and gcc for the test
# programs, the QEMU system emulators the oracles drive, Python with
# pyelftools and pytest, and this source tree built and installed.
#
#   tools/docker/build.sh                       build ladybug:latest and smoke-test it
#   docker run -i --rm ladybug mcp              the MCP server on stdio
#   docker run --rm -v "$PWD:/work" -w /work ladybug emu -M board.json fw.elf
#
# Arch Linux, because it is what this repository is developed and gated on:
# QEMU 11.1.1 (the oracles' version matters -- ladybug's standard is to
# execute what QEMU executes), Zig 0.16.0, clang/lld 23. Pinned to one day
# of the Arch Linux Archive, so a rebuild installs the same versions: the
# day the gate's host last upgraded (by 2026-11-27 Arch had a newer Zig,
# which this tree does not build with). x86-64 only: Arch Linux publishes
# no arm64 image.
#
# WITH_ESP=1 also builds Espressif's QEMU fork (the esp32c3 and esp32
# references) with firmware/build_esp32c3.sh's and build_esp32.sh's pinned
# steps: about 20 minutes more.

ARG BASE=archlinux:base
FROM ${BASE}

ARG ARCHIVE_DATE=2026/10/02
ARG WITH_ESP=0

# The archive's repositories for that day; the keyring first, so packages
# signed by keys newer than the base image's verify. -Suu moves the base
# image's packages to that day's versions (down, as it is newer), so the
# whole image is one consistent snapshot. The archive is one server and
# throttles: no download timeout, two downloads at a time.
RUN echo "Server = https://archive.archlinux.org/repos/${ARCHIVE_DATE}/\$repo/os/\$arch" > /etc/pacman.d/mirrorlist \
 && sed -i -e 's/^#\?ParallelDownloads.*/ParallelDownloads = 2/' -e '/^\[options\]/a DisableDownloadTimeout' /etc/pacman.conf \
 && pacman -Syy --noconfirm archlinux-keyring \
 && pacman -Suu --noconfirm \
 && pacman -S --noconfirm --needed \
        zig clang lld llvm gcc make git python python-pyelftools python-pytest \
        qemu-system-arm qemu-system-aarch64 qemu-system-mips qemu-system-riscv qemu-system-x86 \
        qemu-system-xtensa \
 && if [ "$WITH_ESP" = 1 ]; then pacman -S --noconfirm --needed meson ninja pkgconf diffutils glib2 pixman \
        libgcrypt libslirp curl xz cmake; fi \
 && pacman -Scc --noconfirm \
 && rm -rf /var/cache/pacman/pkg/* /usr/share/man /usr/share/doc /usr/share/info

COPY . /opt/ladybug/src
WORKDIR /opt/ladybug/src

# ladybug (ReleaseFast) into /opt/ladybug, and its test plugins and the
# arch suites' programs (Xtensa's need firmware/build_xtensa.sh's
# toolchain), so `ladybug diff --ref qemu:PRESET` works on them out of the
# box. The Zig caches go with the layer.
ENV ZIG_GLOBAL_CACHE_DIR=/tmp/zig-global
RUN test "$(zig version)" = 0.16.0 || { echo "Zig $(zig version), not 0.16.0: move ARCHIVE_DATE" >&2; exit 1; }
RUN zig build -Doptimize=ReleaseFast -p /opt/ladybug --cache-dir /tmp/zig-local \
 && python3 -c "import sys; sys.path.insert(0, 'tests/firmware'); import bench; bench.build_plugins('include')" \
 && for d in tests/firmware/arch/*/ tests/firmware/mips tests/firmware/riscv tests/firmware/x86 tests/firmware/fuzz/arch; do \
        make -s -C "$d" XT=0 -j"$(nproc)" >/dev/null || exit 1; done \
 && rm -rf /tmp/zig-global /tmp/zig-local

RUN if [ "$WITH_ESP" = 1 ]; then firmware/build_esp32c3.sh qemu && firmware/build_esp32.sh qemu \
        && rm -rf firmware/images/_build firmware/images/dl; fi

# `ladybug ci --base-ref` (docs/ci.md) runs git in a checkout mounted from
# the host, owned by another user than the container's.
RUN git config --system safe.directory '*'

ENV PATH=/opt/ladybug/bin:$PATH \
    LADYBUG_SRC=/opt/ladybug/src \
    LADYBUG_PYTHON=/usr/bin/python3
ENTRYPOINT ["ladybug"]
CMD ["--help"]
