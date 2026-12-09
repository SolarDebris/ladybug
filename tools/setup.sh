#!/usr/bin/env bash
# One command to set ladybug up for an agent on this machine (PLAN.md M28
# PK-1, docs/packaging.md): install it, check it runs, and register its MCP
# server with the agent's client.
#
#   tools/setup.sh                         from a checkout: zig build (ReleaseFast) into zig-out
#   tools/setup.sh --from DIR|FILE.whl     a release's wheel, into a venv (offline: pip --no-index)
#   tools/setup.sh --from FILE.tar.gz      a release's tarball, unpacked into a prefix
#   tools/setup.sh --docker                the Docker image (tools/docker/build.sh), run per call
#
# Options:
#   --prefix DIR   where a tarball goes (default ~/.local/opt/ladybug), or a
#                  checkout's build (default zig-out)
#   --venv DIR     where a wheel goes (default ~/.local/share/ladybug/venv)
#   --image TAG    the Docker image (default ladybug:latest; built if missing)
#   --mcp MODE     claude: `claude mcp add` (the default when the claude CLI
#                  is on PATH); print: print the JSON to paste into a
#                  client's config; none
#   --scope S      claude mcp add's scope (default user)
#   --dry-run      say what would be done, do nothing
#
# Exit 0 when ladybug is installed and its checks passed; 1 when a check
# failed; 2 on a bad command line.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$HERE")"
FROM="" PREFIX="" VENV="" DOCKER=0 IMAGE="ladybug:latest" MCP="" SCOPE="user" DRY=0

usage() { sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-2}"; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --from) FROM="$2"; shift 2 ;;
        --prefix) PREFIX="$2"; shift 2 ;;
        --venv) VENV="$2"; shift 2 ;;
        --docker) DOCKER=1; shift ;;
        --image) IMAGE="$2"; shift 2 ;;
        --mcp) MCP="$2"; shift 2 ;;
        --scope) SCOPE="$2"; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "setup.sh: unknown option $1" >&2; usage 2 ;;
    esac
done
[[ -z "$MCP" ]] && { if command -v claude >/dev/null 2>&1; then MCP=claude; else MCP=print; fi; }
case "$MCP" in claude|print|none) ;; *) echo "setup.sh: --mcp is claude, print or none" >&2; exit 2 ;; esac

say() { printf 'setup: %s\n' "$*"; }
run() { if [[ $DRY -eq 1 ]]; then printf '+ %s\n' "$*"; else "$@"; fi; }

plat_tag() {  # the wheel platform tags this host can install
    local m; m="$(uname -m)"
    case "$(uname -s)" in
        Linux) [[ "$m" == "arm64" ]] && m=aarch64; echo "manylinux_2_28_$m linux_$m" ;;
        Darwin) [[ "$m" == "aarch64" ]] && m=arm64; echo "macosx_13_0_$m" ;;
        *) echo "" ;;
    esac
}

# Both print nothing when there is nothing, and succeed: their callers say
# so, which a failing $(...) assignment under set -e never let them do.
pick_wheel() {  # a wheel for this host in $1 (a file or a directory)
    if [[ -f "$1" ]]; then echo "$1"; return 0; fi
    local t f
    for t in $(plat_tag); do
        for f in "$1"/ladybug-*-py3-none-"$t".whl; do [[ -f "$f" ]] && { echo "$f"; return 0; }; done
    done
    return 0
}

pick_tarball() {
    local m os; m="$(uname -m)"; os="$(uname -s | tr A-Z a-z)"
    [[ "$os" == darwin ]] && os=macos && [[ "$m" == aarch64 ]] && m=arm64
    [[ "$os" == linux && "$m" == arm64 ]] && m=aarch64
    local f
    for f in "$1"/ladybug-*-"$os-$m".tar.gz; do [[ -f "$f" ]] && { echo "$f"; return 0; }; done
    return 0
}

LB=() MACHINES="" HELLO="" PY=python3
if [[ $DOCKER -eq 1 ]]; then
    command -v docker >/dev/null || { echo "setup.sh: --docker needs docker" >&2; exit 1; }
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
        say "building $IMAGE (tools/docker/build.sh)"
        run "$REPO/tools/docker/build.sh" --tag "$IMAGE"
    fi
    # The working directory is mounted, so paths an agent passes under it work.
    LB=(docker run -i --rm -v "$PWD:$PWD" -w "$PWD" "$IMAGE" ladybug)
    MACHINES=/opt/ladybug/src/machines HELLO=/opt/ladybug/bin/hello
    INNER=1
else
    INNER=0
    if [[ -n "$FROM" && ( "$FROM" == *.whl || ( -d "$FROM" && -n "$(pick_wheel "$FROM")" ) ) ]]; then
        WHL="$(pick_wheel "$FROM")"
        [[ -n "$WHL" ]] || { echo "setup.sh: no wheel for $(plat_tag) in $FROM" >&2; exit 1; }
        VENV="${VENV:-$HOME/.local/share/ladybug/venv}"
        say "installing $(basename "$WHL") into $VENV"
        run python3 -m venv "$VENV"
        run "$VENV/bin/python" -m pip install --quiet --no-index --force-reinstall "$WHL"
        LB=("$VENV/bin/ladybug") PY="$VENV/bin/python"
        if [[ $DRY -eq 0 ]]; then
            PKG="$("$PY" -c 'import os, ladybug; print(os.path.dirname(ladybug.__file__))')"
            MACHINES="$PKG/_prefix/share/ladybug/machines" HELLO="$PKG/_prefix/bin/hello"
        fi
    elif [[ -n "$FROM" ]]; then
        TGZ="$FROM"; [[ -d "$FROM" ]] && TGZ="$(pick_tarball "$FROM")"
        [[ -f "$TGZ" ]] || { echo "setup.sh: no wheel or tarball for this host in $FROM" >&2; exit 1; }
        PREFIX="${PREFIX:-$HOME/.local/opt/ladybug}"
        say "unpacking $(basename "$TGZ") into $PREFIX"
        run mkdir -p "$PREFIX"
        run tar -xzf "$TGZ" -C "$PREFIX" --strip-components=1
        LB=("$PREFIX/bin/ladybug") MACHINES="$PREFIX/share/ladybug/machines" HELLO="$PREFIX/bin/hello"
    else
        [[ -f "$REPO/build.zig" ]] || { echo "setup.sh: not in a checkout: give --from a release" >&2; exit 1; }
        command -v zig >/dev/null || { echo "setup.sh: building from source needs Zig 0.16 (pip install ziglang==0.16.0)" >&2; exit 1; }
        PREFIX="${PREFIX:-$REPO/zig-out}"
        say "building ladybug (ReleaseFast) into $PREFIX"
        (cd "$REPO" && run zig build -Doptimize=ReleaseFast -p "$PREFIX")
        LB=("$PREFIX/bin/ladybug") MACHINES="$REPO/machines" HELLO="$PREFIX/bin/hello"
    fi
fi

fail=0
check() {  # check WHAT CMD...: run it, say ok or FAIL
    local what="$1"; shift
    if [[ $DRY -eq 1 ]]; then printf '+ %s\n' "$*"; return; fi
    if "$@"; then say "ok   $what"; else say "FAIL $what"; fail=1; fi
}
hello_runs() { "${LB[@]}" emu -M "$MACHINES/cortex-m-generic.json" --max-insns 100000 "$HELLO" 2>/dev/null | grep -qx hello; }
mcp_answers() {
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"setup","version":"1"}}}' \
        | "${LB[@]}" mcp 2>/dev/null | head -1 | grep -q '"name": *"ladybug"'
}
version_runs() { "${LB[@]}" version >/dev/null 2>&1; }
check "ladybug runs: $( [[ $DRY -eq 1 ]] || "${LB[@]}" version 2>/dev/null || echo '?')" version_runs
check "the example firmware prints hello" hello_runs
check "the MCP server answers initialize" mcp_answers
[[ $fail -eq 0 ]] || { say "a check failed: not registering the MCP server"; exit 1; }

CMD_JSON="$(printf '"%s",' "${LB[@]:1}" "mcp")"; CMD_JSON="[${CMD_JSON%,}]"
case "$MCP" in
    claude)
        say "registering the MCP server with Claude Code (scope $SCOPE)"
        run claude mcp remove --scope "$SCOPE" ladybug >/dev/null 2>&1 || true
        run claude mcp add --scope "$SCOPE" ladybug -- "${LB[@]}" mcp ;;
    print)
        say "add this to your MCP client's configuration (.mcp.json, claude_desktop_config.json, ...):"
        printf '{ "mcpServers": { "ladybug": { "command": "%s", "args": %s } } }\n' "${LB[0]}" "$CMD_JSON" ;;
    none) ;;
esac
say "done: ${LB[*]}"
[[ $INNER -eq 1 ]] || say "the rehost guide for an agent: $(dirname "$MACHINES")/skills/rehost/SKILL.md (in a checkout: .claude/skills/rehost/SKILL.md)"
