"""The `ladybug` command a wheel installs (PLAN.md M28 PK-1,
docs/packaging.md): it runs the binary the wheel bundles in
`ladybug/_prefix/bin`, so `pip install ladybug-*.whl` gives the CLI, the
bindings and the MCP server together.

The binary finds its plugins, model library and handlers in the bundled
prefix as an installed ladybug does. What it is told here: the
interpreter for `ladybug mcp`/`diff`/`bdiff` is this one
(`LADYBUG_PYTHON`), the package is the one beside this file
(`LADYBUG_PYTHONPATH`), and the library is the bundled one
(`LADYBUG_LIB`) -- each unless already set.
"""

from __future__ import annotations

import os
import stat
import sys


def bundled() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, "_prefix", "bin", "ladybug")


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    exe = bundled()
    if not os.path.exists(exe):
        sys.stderr.write(f"ladybug: this install has no bundled binary ({exe}); it is the source package, "
                         "so run `zig build` and use zig-out/bin/ladybug\n")
        return 3
    if not os.access(exe, os.X_OK):
        # An installer that dropped the mode bits: put them back if we can.
        try:
            os.chmod(exe, os.stat(exe).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        except OSError:
            pass
    env = dict(os.environ)
    env.setdefault("LADYBUG_PYTHON", sys.executable)
    env.setdefault("LADYBUG_PYTHONPATH", os.path.dirname(here))
    for name in ("libladybug.so", "libladybug.dylib"):
        lib = os.path.join(here, name)
        if os.path.exists(lib):
            env.setdefault("LADYBUG_LIB", lib)
            break
    os.execve(exe, [exe] + sys.argv[1:], env)
    return 3  # not reached


if __name__ == "__main__":
    sys.exit(main())
