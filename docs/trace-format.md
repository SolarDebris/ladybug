# The `--trace` format

`ladybug emu --trace` writes one line per retired instruction to stderr, and
ends the run with one `stop: <reason>` line. Test harnesses diff these lines
against QEMU (`-d cpu,exec` with one instruction per block) and unicorn, so the
format is pinned exactly, per architecture.

Rules common to every architecture:

- One line per **retired** instruction, holding the register values **after**
  it retired.
- `pc` is the address of the retired instruction itself (for Thumb, the
  Thumb bit clear).
- Every value is lowercase and zero-padded: `%08x` for 32-bit registers,
  `%016x` for 64-bit ones.
- Fields are `name=value`, separated by single spaces, in the order below.
- When an instruction takes a **synchronous exception** (SVC, a syscall), its
  line shows the state after exception entry, as QEMU's log does. A fault
  redirects without the faulting instruction retiring, so it has no line of
  its own; the handler's first instruction is next.
- When an **asynchronous exception** (an interrupt) is taken between two
  instructions, the line of the instruction before it shows the state after
  exception entry (the handler's registers, stacked frame and exception
  number), as QEMU's `-d cpu` log does. An interrupt made pending in the
  middle of a block -- by a store to the interrupt controller, or a
  peripheral raising its line -- is taken before the next instruction, so
  the same rule applies there.

## M profile (ARMv6-M, ARMv7-M, ARMv7E-M)

```
pc=08000124 r0=... r1=... ... r12=... sp=... lr=... xpsr=...
```

- `sp` is the active stack pointer (MSP or PSP).
- `xpsr` is the full xPSR: N Z C V Q, GE[3:0] (bits 19:16, DSP cores), the
  IT/ICI bits (26:25, 15:10), T (bit 24, always set) and the exception
  number -- what unicorn reports as `UC_ARM_REG_XPSR`.
- **With an FPU named in the machine file** (`"fpu": "fpv4-sp"` etc.), the
  line continues ` s0=... s1=... ... s31=... fpscr=...`. Machines that do not
  name one -- including Cortex-M4/M7 machines relying on the core's default
  FPU -- keep the line above unchanged.

## A32 / T32 on the A profile (ARMv4T-ARMv7-A)

```
pc=... r0=... ... r12=... sp=... lr=... cpsr=...
```

- `sp` and `lr` are the current mode's banked r13/r14; `cpsr` is the full
  CPSR (mode, T, E, A/I/F, GE, IT, Q, NZCV).
- `--trace-sys` (with the MMU milestone) appends the system registers that
  changed since the previous line, as `sctlr=... ttbr0=... ttbr1=...
  dacr=... contextidr=...` -- only those that changed.

## A64 (AArch64)

```
pc=%016x x0=... ... x30=... sp=... nzcv=... el=... daif=... spsel=...
```

- `sp` is the stack pointer selected by `spsel` at the current exception level.
- `nzcv` and `daif` are the PSTATE fields in their system-register positions
  (bits 31:28 and 9:6), `el` is 0-3 and `spsel` 0 or 1, all `%016x`.

## Boot state (A profile)

What the registers hold at the first instruction is the machine file's
`"boot"`:

- `"bare"` (the default for an ELF): every general-purpose register zero, the
  CPU in its reset mode -- what the tester's QEMU and unicorn oracles set up
  for bare-metal tests.
- `"linux"`: what QEMU's direct kernel boot sets up. A 32-bit zImage gets
  `r0 = 0`, `r1` = the machine type, `r2` = the DTB (or ATAGS) address; an
  AArch64 Image gets `x0` = the DTB address and `x1`-`x3` zero.
