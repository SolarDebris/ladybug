# M10f scoreboard: fuzzing the documented-bug targets

Measured at HEAD 5423c2c with the M10f per-site MMIO models
(`--mmio-models`) and the periodic interrupt trigger (`"interrupts"` in the
machine file, round-robin every 1000 insns, Fuzzware's default). AFL++
forkserver, 15 min per target, one instance each (Fuzzware's numbers are
15-50 instances). Standalone `ladybug fuzz` numbers are omitted: a known bug
(reported) stalls standalone coverage after the first input exhausts the
stream, so AFL is the honest measure. AFL stability was 100% on every target.

Hand-written models: the auto-discovered model file marks every read `fuzz`.
For the STM32/SAM clock-status registers (RCC/PMC ready bits) that gate boot,
`fuzz` makes the ready bit random; I set those read sites to
`constant 0xffffffff`. The pristine hand-written model files are in
`models/` (this is the stage-(iv) inference baseline). Count per target:
heat_press 2, plc 3, soldering_iron 5, CVEs 0 (their discovered sites did not
include a clock poll in the shallow standalone discovery).

## Scoreboard

| Target | Documented bug | Found? | ladybug time / execs | execs/s | edges | crashes | hand models | triage |
|---|---|---|---|---|---|---|---|---|
| p2im-plc | missing bounds check (#14-17) | **YES** | **36 s / 23k execs** | 118 | 1044 | 96 (all one site) | 3 | **real** — corrupted UART callback |
| p2im-heat_press | buffer overflow (#13) | no | 15 min | 241 | 1592 | 0 | 2 | not reached |
| p2im-soldering_iron | expired pointer use (#19) | no | 15 min | 229 | 3997 | 0 | 5 | not reached |
| p2im-cnc | stack OOB write (#11/#18) | blocked | -- | -- | -- | -- | -- | ladybug bug: odd reset SP (below) |
| cve-2020-10064 | 802.15.4 frame-size underflow | no | 15 min | 157 | 1087 | 0 | 0 | not reached (Fuzzware: 12572 s x15) |
| cve-2020-10065 | BT HCI-over-SPI overflow | no | 15 min | 361 | 1186 | 0 | 0 | not reached (Fuzzware: 16841 s x15) |
| cve-2020-12140 | L2CAP frame-size | no | 15 min | 11 | 60 | 0 | 0 | too slow (heavy Contiki image; Fuzzware: 7031 s x25) |

## The PLC crash (triage)

96 crashes, all clustering deterministically (5/5 replays) at
`HAL_UART_TxCpltCallback+0x1a` (pc 0x08003f3e): a `blx r3` dispatching a UART
TX-complete callback loaded from a table (`ldr.w r3, [r3, r0, lsl #2]`, r0
bounded to <=9) whose entry has been corrupted to 0 -> `invalid-state branch
to 0x00000000`.

- **Real firmware bug, not an artefact.** Empty input (interrupt trigger only)
  does not crash (`input-exhausted`); the crash needs fuzzed serial input.
  The corrupted callback pointer is the signature of the documented PLC
  "missing bounds check" overflow corrupting a driver/callback structure --
  exactly the "buffer overflow corrupts OS-internal pointers" pattern
  Fuzzware's crash-analysis writeup describes for these P2IM targets.
- The exact overflow site is not pinpointed here (that is what M10f stage (v),
  taint triage, is for); the crash *context* matches the documented bug family.
- Reproduce: `ladybug emu --machine machines/m10f-p2im-plc.json --mmio-models
  models/plc.json --input crashes/plc-callback-hijack.in --stop-on-fault PLC.elf`
  -> `stop: invalid-state branch to 0x00000000 at pc=0x08003f3e`.

## Fuzzware config.yml -> --mmio-models translation (feasibility)

`fuzzware_to_models.py` converts a Fuzzware `config.yml` `mmio_models:` block
to ladybug's `--mmio-models` JSON. The formats are nearly 1:1:

| Fuzzware | ladybug | gap |
|---|---|---|
| `constant {val}` | `{model:constant, value}` | none |
| `set {vals}` | `{model:set, values}` | none |
| `bitextract {mask, left_shift, size}` | `{model:bitextract, bits, shift}` | ladybug's bits+shift is contiguous; a **non-contiguous mask** (common in the PLC config) can only be approximated by its bit count |
| `passthrough {init_val}` | `{model:passthrough}` | `init_val` dropped; ladybug passthrough also does not carry a write across a different pc |
| `unmodeled` | `{model:fuzz, width:access_size}` | none |

A model importer is clearly worth adding. But translating the *models* is not
enough to replay Fuzzware's crashing inputs: the input **byte order** is
defined by Fuzzware's per-site consumption and its interrupt-trigger encoding,
which differ from ladybug's, so a translated PLC config + Fuzzware's crash
input still ends `input-exhausted`. An importer buys the model set (a big head
start), not input portability.
