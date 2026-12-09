# ladybug in CI: `ladybug ci` and the GitHub Action

A firmware project that boots under ladybug can check every push and pull
request against it: does the firmware still reach its console, does it
still execute what QEMU executes, and -- on a pull request -- how does
this build's behaviour differ from the base's (`ladybug bdiff`,
[bdiff.md](bdiff.md)). `ladybug ci` runs all of it from one checks file
and reports it as Markdown (a GitHub step summary and a pull-request
comment) and JSON. The GitHub Action in `tools/action/` gets a ladybug
and calls it; nothing in it is GitHub-only, so the same command runs on a
laptop or in another CI. PLAN.md M31 RE-1 has the design.

## The checks file

`ladybug-ci.json` at the repository's root (`--config` names another).
What a rehosting leaves behind (`.claude/skills/rehost/SKILL.md`: the
machine file, the models and "the command that shows it working") is
what goes in it:

```json
{
  "schema": "ladybug.ci-config/1",
  "name": "sensor-node",
  "machine": "rehost/machine.json",
  "image": "build/app.elf",
  "build": "make -j8",
  "checks": [
    { "name": "boot", "max_insns": 400000000, "end_output": "tick 2",
      "expect_console": "rehost/expected.txt" },
    { "name": "shell", "console_in": "test/cmds.txt", "max_insns": 50000000,
      "contains": ["OK"], "not_contains": ["ERR"], "crash_output": ["HardFault"] },
    { "name": "trace", "kind": "diff", "ref": "trace:test/known-good.lbt", "max_insns": 200000 },
    { "name": "qemu", "kind": "diff", "ref": "qemu-m:lm3s6965evb", "max_insns": 20000 }
  ],
  "bdiff": { "console_in": "test/cmds.txt", "max_insns": 2000000 }
}
```

Paths are relative to the file. `build` is a shell command run in the
file's directory (with `--build`, and always in a base's worktree).

| Key | |
|---|---|
| `machine`, `image` | the machine file and the firmware every check uses unless it names its own |
| `build` | how to build `image` |
| `checks[]` | each an `emu` run (the default `kind`) or a `diff`; `name` unique |
| `bdiff` | the input both builds get when a pull request is compared with its base: `console_in`, `input` (the fuzz stream), `max_insns` (default 1,000,000), `emu_args`, `align` (bdiff's `--align`), `fail` (a divergence fails the run; default false: behaviour changes are what a pull request is for, so they are reported, not judged), `timeout` |

An **`emu` check** is `ladybug emu --json` with `console_in`, `input`,
`max_insns` (default 10,000,000), `end_output` and `crash_output` (a
string or a list: `--end-output`/`--crash-output`), `emu_args` (more
arguments, a list or one string). It passes when the run exits with
`expect_exit` (default 0: the budget, a halt, an `end_output`; 1 is a
fault or a `crash_output`, docs/json.md "Exit codes") and its console
equals the file `expect_console`, holds every `contains` and none of
`not_contains`.

A **`diff` check** is `ladybug diff --ref REF` ([mcp.md](mcp.md)) with
`max_insns` (default 100,000), `emu_args`, `oracle_args`: it passes when
the two traces agree as far as both go. `trace:FILE` and `hw:FILE` are
relative to the checks file -- a trace recorded from a build you trust
(`emu --trace-out`) catches every instruction a change moves; QEMU
(`qemu:PRESET`, `qemu-m:BOARD`, `esp32c3`) needs QEMU on the runner (the
Docker image has it). `"machine": "preset"` takes a `qemu:` preset's own
machine file instead of the top-level one.

Every check takes `timeout` (seconds, default 900; the run is killed after
it) and its own `machine` and `image`.

## Running it

```sh
ladybug ci                                        # ./ladybug-ci.json on its image
ladybug ci --build                                # build first
ladybug ci --base old/app.elf                     # and bdiff old/app.elf against it
ladybug ci --build --base-ref origin/main --base-checks
ladybug ci ... --comment --pr 42 --repo me/fw     # post it (GITHUB_TOKEN)
ladybug ci ... --comment --dry-run                # write the request to comment.json instead
```

`--base-ref REF` adds a git worktree at REF in `--out`, runs `build` there
and takes the image from the same place in it; the checks file and the
machine file are this build's (a pull request that adds ladybug CI has a
base without them). `--base IMAGE` is a base your own steps built.
`--base-checks` runs the checks on the base too: a check that passes there
and fails here is a **regression** in the summary.

Written to `--out` (default `ladybug-ci-out`): `result.json`
(`ladybug.ci/1`, [json.md](json.md)), `summary.md`, and each tool's own
output (`CHECK.json`, `CHECK.err`, `bdiff.json`, `build.log`). stdout is
the summary, or with `--json` the result. When `$GITHUB_STEP_SUMMARY` is
set the summary is appended to it, and `$GITHUB_OUTPUT` gets `result`,
`summary`, `passed` and `diverged`.

`--comment` posts the summary on the pull request -- `--pr`, else the
`pull_request` event in `$GITHUB_EVENT_PATH`; the repository from
`--repo` or `$GITHUB_REPOSITORY`; the API at `$GITHUB_API_URL` (GitHub
Enterprise) -- with `$GITHUB_TOKEN`, through the REST API (no `gh`
needed). There is one ladybug comment per pull request: it carries a
marker (`<!-- ladybug-ci -->`), and a later run edits it instead of adding
another. The comment edited is one the token wrote: the marker, and as
author the token's user (`GET /user`), or -- for the Actions token, which
may not ask -- a bot (`github-actions[bot]`); a person's comment quoting
the marker is left alone. Not on a pull request, `--comment` does nothing.

**Pull requests from forks.** GitHub gives a `pull_request` workflow run
from a fork a read-only `GITHUB_TOKEN`, whatever `permissions:` asks for,
so the comment is refused (HTTP 403). That is not a failure: `ladybug ci`
prints a warning on stderr, adds a line saying why to the step summary
(where the whole summary already is), records `comment.refused: 403` in
result.json, and exits with the checks' status. Every other way the
comment can fail (no token, the network, another HTTP error) is exit 3.
To get the comment on fork pull requests, run the workflow on
`pull_request_target` -- which runs with the base repository's token and
so must not build or run the fork's code with it -- or post the
summary from a separate `workflow_run` job.

Exit status: 0 every check passed; 1 a check failed (or bdiff diverged
with `bdiff.fail`); 2 a bad command line or checks file; 3 a build, the
worktree, a tool or the comment could not be done (except a comment the
token may not post, above) -- a broken base build still gets a summary
and a comment saying so.

### What the summary looks like

From the gate's `ci` check (tests/firmware/ci_check.py): the test app of
bdiff.md, the base version 1, the pull request version 2:

```text
## ladybug: bdiff-app failed

2 of 4 checks passed on 14616a9de0ff; behaviour differs from the base.

|  | check | result | instructions | seconds | base |
| pass | `clean` | stop: halt at pc=0x000001b4 | 743 | 10.22 | pass |
| **FAIL** (regression) | `set-ctrl` | console lacks 'OK\nOK\n5'; console has 'ERR' | 1120 | 9.56 | pass |
| **FAIL** (regression) | `trace-v1` | diverges from trace:test/v1.lbt at instruction 6, pc 0x00000190 (reset_handler+0x30): r0 differ | 7 | 0.17 | pass |
| pass | `qemu-riscv` | same as qemu:riscv for 557 instructions | 557 | 0.62 | pass |

### Behaviour against the base (HEAD~1 at a815a640e3c6)
...
2. in `cmd_set`, base goes to `pwm_write`, this build to `log_reject` (...)
...
| base | `pwm_write` | write | 0x40020020 | 0x00000001 | 1 |
...
-OK
+ERR range 8
```

A failing check opens to its command, the end of its console and stderr
(or, for a `diff`, the two trace lines that differ).

## The GitHub Action

`tools/action/action.yml` is a composite action. In the firmware's
repository, `.github/workflows/ladybug.yml`:

```yaml
name: ladybug
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write          # the comment
jobs:
  ladybug:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: sudo apt-get install -y gcc-arm-none-eabi     # whatever `build` needs
      - uses: OWNER/ladybug/tools/action@REF
        with:
          ladybug: https://example.com/dist/ladybug-VERSION-linux-x86_64.tar.gz
```

On a pull request it builds the head, checks out the base commit
(`github.event.pull_request.base.sha`, fetched if the checkout did not)
in a worktree and builds that, runs the checks on both, bdiffs them, and
posts the summary; on a push it runs the checks.

| Input | Default | |
|---|---|---|
| `config` | `ladybug-ci.json` | the checks file |
| `image`, `machine` | the checks file's | overrides |
| `build` | `true` | run `build` first |
| `base-ref` | the PR's base commit | what to compare with; empty on a push |
| `base-image` | | a base your own steps built (instead of `base-ref`) |
| `base-checks` | `true` | run the checks on the base too (regressions) |
| `comment` | `true` | post on the pull request |
| `fail-on-check` | `true` | a failed check fails the step |
| `out` | `ladybug-ci-out` | where the results go (upload it with actions/upload-artifact) |
| `ladybug` | | a ladybug binary; a release tarball, wheel or directory (path or https URL, installed by `tools/setup.sh --from`); empty: build the action's own checkout (Zig 0.16 on the PATH) |
| `docker-image` | | run `ladybug ci` in this image instead (below) |
| `github-token` | `github.token` | posts the comment |

Outputs: `result`, `summary` (paths), `passed`, `diverged`.

### In the Docker image

The image (`tools/docker/build.sh`, [packaging.md](packaging.md)) has
ladybug, QEMU and the oracles, so `diff` checks against QEMU work in it.
Build and push it to a registry your runners can pull, then:

```yaml
      - uses: OWNER/ladybug/tools/action@REF
        with:
          docker-image: ghcr.io/me/ladybug:TAG
```

The action runs it as the runner's user with the workspace and the
runner's files at the same paths (`docker run ... IMAGE ci ...`). The
firmware's `build` runs inside the image too, so its toolchain must be
there (or build in an earlier step and pass `build: false` with
`base-image`). Without the action:

```sh
docker run --rm -v "$PWD:$PWD" -w "$PWD" ladybug ci --base old.elf
```

### Testing a workflow locally

`ladybug ci --comment --dry-run` with `GITHUB_EVENT_PATH` pointing at a
file holding `{"pull_request": {"number": 1}}` and `GITHUB_REPOSITORY` set
does everything but the request, which it writes to `comment.json`. The
gate's `ci` check drives the action's own shell steps this way, against a
local stand-in for the GitHub API.

## Limits

- One machine file for both builds: a pull request that changes the
  machine file or a model is compared with the base on the new one.
- bdiff holds a pc per instruction: keep `bdiff.max_insns` to the tens
  of millions (bdiff.md, "Limits").
- Time is instructions, so the runner's speed changes how long a check
  takes, never its result; a Debug build of ladybug is several times
  slower than a release.
