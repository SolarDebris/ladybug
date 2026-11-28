# Behavioural diff of two firmware versions

`ladybug bdiff` runs two versions of a firmware under ladybug on the same
input and reports where their behaviour parts: control flow, device
accesses and console output, aligned by function name. It is for patch
analysis -- what does the vendor's fix change, does this rebuild behave
like the last one, which input reaches the changed code -- and its output
is JSON for an agent (`ladybug.bdiff/1`, [json.md](json.md)) or a summary
for people (`--text`). PLAN.md M28 PK-3 has the design.

```sh
ladybug bdiff -M board.json v1.elf v2.elf --console-in commands.txt --text
ladybug bdiff -M plc.json old.elf new.elf --input packet.bin       # fuzz-stream input
ladybug bdiff -M a.json --machine-b b.json old.bin new.bin --align identify
```

The MCP server has it as the `bdiff` tool ([mcp.md](mcp.md)): `new` is
the other version, and the open machine's image and machine file are the
defaults for `old` and `machine`.

## What it does

1. **Runs both** with `emu --trace-out` (the binary trace,
   [trace-format.md](trace-format.md)) on the same machine file (or
   `--machine-b`), the same `--console-in` (UART input) and `--input` (the
   fuzz stream that `"unmapped": "fuzz"` regions and `"rx": "fuzz"` UARTs
   read), the same plugins and `--emu-args`, up to `--max-insns` each
   (default 1,000,000). The console is the run's stdout.
2. **Names each version's functions.** `--align auto` (the default) takes
   the image's ELF symbols when it has any, else the library functions
   `ladybug identify` names in it ([static-analysis.md](static-analysis.md));
   `--align symbols` / `--align identify` force one, and `--names-a` /
   `--names-b` take an `identify` or `triage --json` file. Code no
   name covers -- application code in a stripped image -- is keyed by the
   named function before it: `after:HAL_UART_IRQHandler+0x1c4`. That still
   lines up when the two versions share their layout (a binary patch); when
   they do not, give the versions symbols or names.
3. **Cuts each run into segments**: maximal runs of instructions in one
   function, each instruction as its offset from the function's start.
   Functions are matched by name, never by address, so a rebuild where
   everything moved compares cleanly.
4. **Walks the two segment sequences together.** Where the next function
   differs, the runs part by a call or a return (`"kind": "call"`, with `in`
   the function both were in and `from` the instruction each left it at).
   Where the function is the same but the offsets differ, they took a
   different path inside it (`"kind": "path"`, with `branch` the last
   instruction both ran alike -- usually the branch that went the other
   way -- and `then` the different call it led to, if any). Offsets are only
   compared where both versions' copies of the function have the same
   instruction boundaries (from the disassembler); a function whose code
   changed is listed in `code_changed` and compared by what it calls.
   After each divergence the walk resynchronises at the nearest point where
   both runs are in the same functions for four segments, and goes on, so
   one difference early on (a longer `.bss` clear) does not hide the one
   that matters.
5. **Compares the device accesses** -- each MMIO or unmapped access as
   (function, read/write, address, size, value), in order -- for the first
   that differs and the ones only one version made, by function, and the
   **console output** for its first differing byte and a line diff.

## Reading the result

The test app in `tests/firmware/bdiff/app.c` has a planted fix: version 1's
range check lets `S 8 1` write the PWM block's control register, version 2
rejects it through a new function placed first in the file (so every
function moves):

```text
$ ladybug bdiff -M tests/firmware/bdiff/machine.json v1.elf v2.elf --console-in in.txt --text
a: 998 instructions, 13 functions (symbols), stop: halt at pc=0x000001b4
b: 1120 instructions, 15 functions (symbols), stop: halt at pc=0x000001b4
control flow parts inside reset_handler after reset_handler+0x4e: a at reset_handler+0x50 ...
control flow parts in cmd_set: a goes to pwm_write (0x00000230, instruction 647), b to log_reject (...)
control flow parts inside uart_puts after uart_puts+0x16: ...; then a goes to main, b to uart_putc
  pwm_write: a 2 entries/14 insns, b 1 entries/7 insns
  log_reject: a -, b 1 entries/22 insns
device accesses: a 83, b 100
  only a: pwm_write write 0x40020020 = 0x00000001
output parts at byte 13: a 'pwm ready\nOK\nOK\n5\nbye\n' / b 'pwm ready\nOK\nERR range 8\n5\nbye\n'
```

The first divergence is v2's one extra `.bss` word being cleared; the
second is the fix -- `cmd_set` calls `pwm_write` in v1 and `log_reject` in
v2 -- and the device list has the control-register write only v1 makes.
On the P2IM PLC with one branch inverted, both copies stripped, the first
divergence is `"kind": "path"` with `branch.pc` the inverted instruction
(`after:__udivmoddi4+0x56c`, the application code after the last library
function identify named). `tests/firmware/bdiff_check.py` checks both.

Exit status: 0 the versions behave the same on this input, 1 they diverge,
2 a bad command line, 3 a version could not be run (`error` says why).

## Limits

- Same input, same machine: anything the versions read from a device model
  that differs between them (a different machine file) is part of the
  difference.
- The alignment is by name. Two versions without symbols and with
  different layouts align only through identify's library names; the
  application code between them is compared only as far as its layout
  agrees.
- Interrupts arrive at instruction counts, so a version that runs more
  instructions before one sees it at a different point: the walk reports
  that as a divergence in whatever it interrupted and resynchronises.
- Each run is held in memory as one pc per instruction: a few tens of
  millions of instructions are fine, a Linux boot is not what this is for.
