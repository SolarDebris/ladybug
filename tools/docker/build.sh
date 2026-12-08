#!/usr/bin/env bash
# Build the ladybug Docker image (tools/docker/Dockerfile, PLAN.md M28
# PK-1) from this checkout and smoke-test it; nothing is pushed.
#
#   tools/docker/build.sh [--tag TAG] [--esp] [--no-check] [--lint]
#
#   --tag TAG    the image's tag (default ladybug:latest)
#   --esp        also build Espressif's QEMU fork (WITH_ESP=1)
#   --no-check   do not run the smoke tests
#   --lint       check the Dockerfile without building (hadolint if
#                installed, else `docker build --check`)
#
# The smoke tests, in the image: `ladybug version`; the example firmware
# prints hello; the MCP server answers initialize; `ladybug diff` against
# QEMU on the RISC-V suite's t_hello (the oracles, QEMU and the suite's
# build all present); `ladybug ci` on a checks file holding that diff;
# the Python bindings' tests (pytest).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
TAG=ladybug:latest ESP=0 CHECK=1 LINT=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        --esp) ESP=1; shift ;;
        --no-check) CHECK=0; shift ;;
        --lint) LINT=1; shift ;;
        -h|--help) sed -n '2,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "build.sh: unknown option $1" >&2; exit 2 ;;
    esac
done

if [[ $LINT -eq 1 ]]; then
    if command -v hadolint >/dev/null; then exec hadolint "$HERE/Dockerfile"; fi
    exec docker build --check -f "$HERE/Dockerfile" "$REPO"
fi

# The context is the checkout's files git does not ignore, as they are on
# disk (git ls-files, tracked and new): no firmware images, build output or
# caches, and no .dockerignore to keep in step -- which the legacy builder
# (no buildx) would need at the repository root.
(cd "$REPO" && git ls-files -z --cached --others --exclude-standard \
    | while IFS= read -r -d '' f; do
        [[ -e "$f" && "$f" != firmware/images* ]] && printf '%s\0' "$f"; done \
    | sort -zu | tar --null -T - -cf -) \
    | docker build -f tools/docker/Dockerfile --build-arg WITH_ESP="$ESP" -t "$TAG" -
[[ $CHECK -eq 1 ]] || exit 0

fail=0
check() { local what="$1"; shift; if "$@"; then echo "ok   $what"; else echo "FAIL $what"; fail=1; fi; }
run() { docker run --rm -i "$TAG" "$@"; }
sh_in() { docker run --rm -i --entrypoint /bin/sh "$TAG" -c "$1"; }
check "ladybug version: $(run version)" run version
check "the example firmware prints hello" \
    sh_in 'ladybug emu -M /opt/ladybug/src/machines/cortex-m-generic.json --max-insns 100000 /opt/ladybug/bin/hello 2>/dev/null | grep -qx hello'
check "the MCP server answers initialize" \
    sh_in "printf '%s\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"build.sh\",\"version\":\"1\"}}}' | ladybug mcp | grep -q '\"ladybug\"'"
check "ladybug diff against QEMU: the RISC-V suite's t_hello, no differences" \
    sh_in 'cd /opt/ladybug/src/tests/firmware/riscv && timeout -s KILL 300 ladybug diff build/t_hello.elf --ref qemu:riscv --max-insns 2000 > /tmp/d.json && grep -q "\"diverged\": false" /tmp/d.json'
check "ladybug ci: a checks file with a QEMU diff of t_hello passes" \
    sh_in 'mkdir -p /tmp/ci && cd /tmp/ci && printf "%s" "{\"image\": \"/opt/ladybug/src/tests/firmware/riscv/build/t_hello.elf\", \"checks\": [{\"name\": \"qemu\", \"kind\": \"diff\", \"ref\": \"qemu:riscv\", \"machine\": \"preset\", \"max_insns\": 2000}]}" > ladybug-ci.json && timeout -s KILL 300 ladybug ci --json > r.json && grep -q "\"passed\": true" r.json'
check "the Python bindings' tests" \
    sh_in 'cd /opt/ladybug/src && LADYBUG_LIB=/opt/ladybug/lib/libladybug.so LADYBUG_IMAGE=/opt/ladybug/bin/hello LADYBUG_BIN=/opt/ladybug/bin/ladybug python3 -m pytest -q -p no:cacheprovider python/tests > /tmp/py.log 2>&1 || { tail -20 /tmp/py.log; exit 1; }'
[[ $fail -eq 0 ]] && echo "image $TAG: all checks passed" || { echo "image $TAG: a check failed"; exit 1; }
