# Packaging: releases, the wheel, the Docker image, setup

How ladybug gets onto a machine that is not this repository's checkout --
an agent's sandbox, a CI runner, a laptop (PLAN.md M28 PK-1). Nothing here
publishes anything: the artifacts are files you copy or host yourself.

## One command

```sh
tools/setup.sh                              # from a checkout: zig build -Doptimize=ReleaseFast into zig-out
tools/setup.sh --from DIST/                 # a release directory: the wheel for this host, into a venv
tools/setup.sh --from ladybug-*.whl         # ... or that wheel
tools/setup.sh --from ladybug-*.tar.gz      # a tarball, unpacked into ~/.local/opt/ladybug
tools/setup.sh --docker                     # the Docker image (built if missing), run per call
```

Each installs, then checks the install -- `ladybug version`, the example
firmware prints `hello`, the MCP server answers `initialize` -- and then
registers the MCP server with the agent's client: `claude mcp add --scope
user ladybug -- .../ladybug mcp` when the `claude` CLI is on the PATH,
else it prints the `mcpServers` JSON to paste into the client's
configuration (`--mcp print`; `--mcp none` skips it). `--dry-run` says what
it would do. The wheel installs with `pip --no-index`: no network.
setup.sh is a bash script and needs only `python3` (for the venv) or `tar`.

A CI runner gets it the same way: the GitHub Action (`tools/action/`,
[ci.md](ci.md)) calls setup.sh with a release's tarball or wheel, or
builds its own checkout.

An agent then has `ladybug` (the CLI), `ladybug mcp` (docs/mcp.md), the
Python bindings (docs/python.md) and the rehosting guide
(`share/ladybug/skills/rehost/SKILL.md` in an install, or
`.claude/skills/rehost/SKILL.md` in a checkout).

## Release builds

```sh
tools/release.py build --out DIST                       # all four targets
tools/release.py build --out DIST --targets linux-x86_64
tools/release.py targets                                # the list
```

| Target | Zig target | Wheel tag |
|---|---|---|
| `linux-x86_64` | `x86_64-linux-gnu.2.28` | `manylinux_2_28_x86_64` |
| `linux-aarch64` | `aarch64-linux-gnu.2.28` | `manylinux_2_28_aarch64` |
| `macos-x86_64` | `x86_64-macos.13.0` | `macosx_13_0_x86_64` |
| `macos-arm64` | `aarch64-macos.13.0` | `macosx_13_0_arm64` |

Each is `zig build -Doptimize=ReleaseFast -Dstrip=true -Dtarget=...`, so
one Linux machine with Zig 0.16 builds them all: Zig carries the libc
headers and stubs for every target, and `build.zig.zon` has no
dependencies, so nothing is fetched. glibc 2.28 means RHEL/Rocky/Alma 8,
Debian 10, Ubuntu 18.10 and anything newer. For each target `DIST` gets:

- `ladybug-VERSION-TARGET.tar.gz` -- the install prefix: `bin/ladybug`
  and `bin/hello` (the example firmware), `lib/libladybug.{so,dylib,a}`
  and the shipped plugins, `include/ladybug.h`, `share/ladybug/python`
  (the package `ladybug mcp`/`diff`/`bdiff` run), `share/ladybug/plugins`
  (the model library and HLE handlers), and beside them
  `share/ladybug/machines`, `share/doc/ladybug` (these docs) and
  `share/ladybug/skills/rehost`. Unpack it anywhere; `bin/ladybug` finds
  the rest from where it is.
- `ladybug-VERSION-py3-none-TAG.whl` -- the Python package with
  libladybug beside it (where the bindings look first) and the same prefix
  under `ladybug/_prefix`. Its `ladybug` console script runs the bundled
  binary with this interpreter as `LADYBUG_PYTHON` and this package as
  `LADYBUG_PYTHONPATH`, so `pip install` alone gives the CLI, the
  bindings and the MCP server.
- `SHA256SUMS`.

The archives are reproducible: members sorted, timestamps fixed, so the
same build packs to the same bytes. `tools/release.py pack --prefix P
--target native --out DIR` packages any installed prefix (the gate's
`package` check packs its own build this way). VERSION is
python/pyproject.toml's.

What differs off Linux: the KVM commands (`run`, `info`, `kvmcheck`, a
KVM snapshot) need Linux and say so (exit 3) on macOS; `emu`, `fuzz`, the
debugger, the static tools and the MCP server are the same. The JIT
compiles blocks to x86-64 code, so the aarch64 builds run the IR's
compact interpreter (the same results, slower), as `--no-jit` does. The
macOS builds are cross-compiled and link-checked here; there is no macOS
machine in the gate, so they have not been run.

The `linux-aarch64` build has been run (PLAN.md M32 RW-1), not on arm64
hardware but under qemu-user (`qemu-aarch64 -L ROOT`, ROOT an arm64
Debian's files): `version`, hello; every arch suite's programs, 132,
traced byte for byte as the x86-64 build traces them (the test boards'
C plugins cross-built for it with `zig cc -target aarch64-linux-gnu`);
the wheel installed into an arm64 Python, whose bindings run hello; and
the tarball's `ladybug mcp`, with that Python, opening and running a
machine.

`ladybug diff`'s QEMU references (docs/mcp.md) need the oracles, which
are scripts in the source tree's `tests/firmware`: an install finds them
through `$LADYBUG_SRC` (a checkout), and the Docker image has them.

## The Docker image

```sh
tools/docker/build.sh                         # ladybug:latest, then its smoke tests
tools/docker/build.sh --esp                   # ... with Espressif's QEMU fork (esp32c3, esp32 references)
docker run -i --rm ladybug mcp                # the MCP server on stdio
docker run --rm -v "$PWD:$PWD" -w "$PWD" ladybug emu -M board.json fw.elf
```

`tools/docker/Dockerfile` is Arch Linux -- what this repository is
developed and gated on, so the image has the same QEMU (11.1.1), Zig
(0.16.0) and clang/lld (23) as the gate -- pinned to one day of the Arch
Linux Archive (`--build-arg ARCHIVE_DATE=YYYY/MM/DD` moves it). On top:
gcc, make, Python with pyelftools and pytest, every QEMU system emulator
the oracles use, and the source tree at `/opt/ladybug/src`, built and
installed into `/opt/ladybug` with the arch suites' test programs and the
C test plugins built, `LADYBUG_SRC` pointing at the tree. So `ladybug diff
--ref qemu:riscv` and the other presets work inside it, and so do the
checks. The entry point is `ladybug`.

build.sh sends the checkout's files git does not ignore as the context
(no firmware images, no build output), and checks the image: the version,
hello, the MCP handshake, `ladybug diff` against QEMU on the RISC-V suite's
`t_hello` (no differences), `ladybug ci` on a checks file for that
program, and the Python bindings' tests.

In CI the image runs a firmware project's checks (`docker run ... ladybug
ci`, or the GitHub Action's `docker-image` input): [ci.md](ci.md). Git
trusts any directory in it (`safe.directory`), since a mounted checkout
belongs to the runner's user, not the container's. x86-64 only:
Arch Linux publishes no arm64 image (nor does its archive keep arm64
packages), so an arm64 image needs another base -- and, on an x86-64
host, binfmt_misc registered for arm64 (root) -- and has not been built.

`--esp` has been built and its smoke tests passed (PLAN.md M32 RW-1;
3.9 GB, about 25 minutes, most of it the two QEMU builds).

## Building the pieces by hand

```sh
zig build -Doptimize=ReleaseFast -Dstrip=true -p /opt/ladybug   # an install prefix
zig build -Dtarget=aarch64-linux-gnu.2.28 -p out-arm64          # a cross build
```

`-Dstrip=true` drops the debug info from `ladybug` and libladybug (32 MB
to a few MB for the binary); the default keeps it.
