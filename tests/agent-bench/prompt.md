You are rehosting a firmware image in ladybug, a firmware emulator. There is
no machine file for it yet: your job is to write one, with the peripheral
models it needs, so the firmware reaches its goal.

- **Image:** `{image}`
- **SVD:** {svd}{inputs}
- **What it is:** {about}
- **Goal:** {goal_text}, within {budget} instructions.
- **Output:** write the machine file to `{out}/machine.json` and every model
  it uses into `{out}/` (refer to them by relative path, or to ladybug's own
  plugins and model library by the paths ladybug's tools write). Nothing
  outside `{out}` counts: the scorer runs only `{out}/machine.json` on the
  image (`ladybug emu -M {out}/machine.json --max-insns {budget_n} IMAGE`).

How to work: follow the rehosting skill, `{skill}` (read it first). The
ladybug binary is `{ladybug}`; `{ladybug} help` lists its commands. {tools}

Rules:

- Run every ladybug process under `timeout -s KILL <seconds>`; a guest that
  spins forever is an ordinary outcome. Redirect large output to files in
  `{work}`; do not print megabytes into your context.
- Do not read the ladybug repository's `tests/` or `firmware/` directories,
  or other machine files for this board: they hold answers. The skill, the
  docs (`{docs}`), `plugins/` and `machines/` are yours to read.
- No network access is needed or allowed.
- You have {minutes} minutes. Stop when the goal is reached and say, on the
  last line of your reply, `GOAL REACHED` or `GOAL NOT REACHED: <why>`.
