# The machine-file schema

A ladybug machine is described in JSON: the CPU, the memory map, the
peripherals, and how the unmapped address space behaves. `ladybug emu
--machine board.json firmware.elf` reads it. Examples are in
[`machines/`](../machines/).

Numbers may be JSON integers or strings, and a string may be decimal, `0x`
hex, or carry a `K`/`M`/`G` suffix (`"0x20000000"`, `"64K"`, `1048576`).

## Top-level fields

| Field | Meaning |
|---|---|
| `name` | A label for the board. Optional. |
| `arch` | The architecture: `"armv6m"`, `"armv7m"` (also the ARMv7E-M cores), `"armv8m.base"`, `"armv8m.main"` or `"armv8.1m.main"`; `"armv4t"`, `"armv5te"`, `"armv7a"`, `"armv8a"`; `"mips32r2"`, `"mips32r2el"` ([MIPS](#mips)). Required. |
| `cpu` | The core (below). Selects the profile, CPUID and optional features. |
| `memory` | The memory regions (below). Required. |
| `flash` | Which region a flat `.bin` image loads into. Defaults to the first `rom`. |
| `vector_table` | The Cortex-M vector table base (VTOR at reset). Default 0. Override with `--vector-table`. |
| `peripherals` | The peripherals (below). Optional. |
| `injections` | Data-injection points for fuzzing (below). Optional. |
| `interrupts` | A periodic interrupt trigger (below). Optional. |
| `unmapped` | What an access to unmapped space does: `"log"` (read 0, log it — the default), `"fault"`, or `"fuzz"` (reads come from the fuzz input). |
| `semihosting` | `true` to treat `BKPT 0xAB` as ARM semihosting. Default false. Also `--semihosting`. |
| `bitband` | Map the Cortex-M bit-band alias windows. Default true for ARMv7-M, false for ARMv6-M and ARMv8-M (which have none). |
| `nvic_irqs` | Number of external interrupts the NVIC implements. Default 64 (ARMv7-M), 32 (ARMv6-M, also the maximum there). |
| `nvic_prio_bits` | Implemented priority bits (3 on Stellaris parts, 8 max). Default 8 (ARMv7-M), 2 (ARMv6-M). |
| `fpu` | The FPU, overriding the core's: `"none"`, `"fpv4-sp"` (Cortex-M4's default), `"fpv5-sp"`, `"fpv5-dp"` (Cortex-M7's default). Naming one also adds `s0..s31 fpscr` to `--trace` lines. On x86 (`"sse"`) the FPU is always there and naming it adds the x87, MXCSR and XMM state to `--trace` lines (docs/trace-format.md). |
| `systick` | Whether SysTick is implemented. Default true; false for parts that omit it (the nRF51). |
| `vector_table_ns` | ARMv8-M with the Security Extension: the Non-secure vector table base (VTOR_NS at reset). Default 0. The core resets Secure, through `vector_table`. |
| `idau` | The SoC's Implementation Defined Attribution Unit, under the SAU: `"none"` (the default: the SAU alone decides) or `"armsse"` (Arm's SSE-200/SSE-300, as on MPS2 AN505/AN521 and MPS3 AN547: address bit 28 set is Secure, the system space is exempt). |
| `cpus` | How many cores (1 to 8; default 1), all of the machine's `cpu`: AArch64 with a GICv2 and `psci` (core 0 starts, the rest power on through PSCI CPU_ON), the Cortex-R52 with its GICv3 and no `psci` (every core starts at the entry in Hyp mode, as QEMU's mps3-an536 `-smp 2` enters a bare ELF; PLAN.md M33 FT-2), RISC-V Linux boots (every hart from the reset ROM), and M-profile cores without the Security Extension (the RP2040's two Cortex-M0+: every core resets from the vector table, each has its own NVIC and SysTick behind the one SCS, a device's interrupt line reaches every core's NVIC, SEV/WFE/YIELD are the cores' (on one M-profile core they stay NOPs), and a model answers per core with `dev:core()`; PLAN.md M32 RE-6). They take turns as QEMU's round-robin TCG does under `-icount`: a round gives each core the instructions to the soonest timer deadline divided by the cores; a core's turn ends early when it sleeps (WFI; on AArch64 and the A32 cores a WFE with no event pending and the exclusive monitor clear, as QEMU 11's) or yields (YIELD), and a kick -- a timer armed that becomes the soonest, a TLB maintenance broadcast, PSCI CPU_ON/OFF, a UART's received byte read -- ends it with every other core's next turn (QEMU 11's rr_kick_vcpu_thread); the clock is all the cores' instructions together, from the AArch64 machine's `timebase.boot_ticks` (QEMU's six-instruction `-kernel` boot stub) (PLAN.md M29 EX-1). Traces get ` cpu=N`, snapshots carry every core, the debugger's `cpu` and GDB's threads pick one (PLAN.md M19). |
| `schedule` | With several `cpus`: whose round-robin the cores take turns by -- `"qemu-rr-icount"`, `"qemu-rr"`, `"esp-fork"`, `"esp-fork-kick-one"` -- or `"single"` with one core. Without it, the machine's default, which is what ladybug did before the key existed. See [Schedule](#schedule) (PLAN.md M31 ST-3). |
| `initrd` | RISC-V with `"boot": "linux"`: an initramfs (QEMU's `-initrd`), relative to the machine file, loaded where QEMU's riscv_load_initrd puts it (the kernel's address plus half of RAM, at most 128 MiB) and named in the device tree's `/chosen` (`linux,initrd-start`/`-end`, added to the `dtb`). The kernel unpacks it over its built-in initramfs: how tests/firmware/fuzz/machines/fz-linux-rv32.json adds a program and an inittab without rebuilding the kernel (PLAN.md M23 FZ-2). |
| `idau_nsc` | With `"armsse"`: the security controller's NSCCFG, 0-3 (bit 0 lets the Secure code region 0x1xxxxxxx be Non-secure callable, bit 1 the Secure RAM region 0x3xxxxxxx). Fixed for the run: ladybug does not model the NSCCFG register itself. |

## CPU models

| `cpu` | Profile | CPUID | Notes |
|---|---|---|---|
| `cortex-m0` | ARMv6-M | 0x410CC200 | no VTOR |
| `cortex-m0+` (`cortex-m0plus`) | ARMv6-M | 0x410CC601 | VTOR |
| `cortex-m1` | ARMv6-M | 0x411CC210 | no VTOR |
| `cortex-m3` (default) | ARMv7-M | 0x410FC231 | |
| `cortex-m4` | ARMv7E-M (DSP) | 0x410FC241 | FPv4-SP |
| `cortex-m7` | ARMv7E-M (DSP) | 0x411FC272 | FPv5-D16 (double precision) |
| `cortex-m23` | ARMv8-M Baseline | 0x411CD200 | Security Extension; no FPU |
| `cortex-m33` | ARMv8-M Mainline (DSP) | 0x410FD213 | Security Extension, FPv5-SP |
| `cortex-m55` | ARMv8.1-M Mainline (DSP) | 0x410FD221 | Security Extension, FPv5-D16; no MVE |

Other names for these cores are accepted (case aside) and become the
core's own name, which is what `--json`, traces and snapshots say
(PLAN.md M32 RE-4): the core with its FPU spelled out (`cortex-m4f`,
`cortex-m7f`, `cortex-m33f`, `cortex-m55f`), an SVD's `<cpu>` (`CM0`,
`CM0+`, `CM3`, `CM4`, `CM7`, `CM23`, `CM33`, `CM55`), and a part, by the
start of its part number: `STM32F0` (M0), `STM32F1`/`F2`/`L1` (M3),
`STM32F3`/`F4`/`G4`/`L4`/`WB`/`WL` (M4), `STM32F7`/`H7` (M7),
`STM32G0`/`L0`/`C0` (M0+), `STM32L5`/`U5`/`H5` (M33), `nRF51` (M0),
`nRF52` (M4), `nRF53`/`nRF91` (M33), `RP2040` (M0+), `RP2350` (M33),
`ATSAMD21`/`SAMD21` (M0+), `ATSAMD51`/`SAMD51` (M4), `ATSAM3`/`SAM3`
(M3), `MK64F`/`K64F` (M4), `LM3S` (M3),
`LPC11` (M0), `LPC17` (M3), `LPC55` (M33), `GD32F1` (M3), `GD32F3`/`F4`
(M4), `MIMXRT10` (M7) -- so `"cpu": "STM32F407VG"` is a Cortex-M4 and
`"nRF52840"` one too. A part whose core has no FPU (`STM32WL`, `nRF52805`,
`nRF52810`, `nRF52811`) also gets `"fpu": "none"` unless the file names an
FPU. Any other name is refused, with the accepted ones in the message:
an unknown core never runs as another. The table is
`src/core/machine_file.zig`'s `cpu_aliases`.

ARMv8-M cores (`machines/mps2-an505.json`, `mps2-an519.json`,
`mps3-an547.json`, `cortex-m33-generic.json`) boot in Secure state and model
the Security Extension: the SAU and the `idau`, the banked registers and
the Non-secure alias of the SCS at 0xe002e000, SG/BXNS/BLXNS and
FNC_RETURN, secure exception stacking, SecureFault, TT, and MSPLIM/PSPLIM
stack limits (a STKOF UsageFault; a HardFault on Baseline). Not modelled:
an MPU (TT reports no MPU region), FPCCR.TS/CLRONRET/CLRONRETS (the Secure
FP context is not cleared on entry to Non-secure code), MVE, the v8.1-M
FPCXT system registers and half-precision arithmetic, and the SSE security
controller and MPC/PPC gating of Non-secure accesses (the MPC registers are
modelled by `plugins/tz_mpc.lua` so firmware that programs them runs).

`"arch": "armv6m"` with no `cpu` means a Cortex-M0; an `armv6m` machine with a
v7-M `cpu` (or the reverse) is refused. On ARMv6-M ladybug decodes only the
v6-M instruction set -- the 16-bit Thumb subset plus BL, MRS, MSR, DMB, DSB
and ISB -- so a Thumb-2 instruction (CBZ, IT, SDIV, any other 32-bit form)
is UNDEFINED; every fault is a HardFault (there is no UsageFault, BusFault or
MemManage); every unaligned halfword or word access faults; BASEPRI and
FAULTMASK read as zero and ignore writes; and the SCB has no SHCSR, CFSR,
HFSR, MMFAR, BFAR, STIR or PRIGROUP, with a read-only CCR (STKALIGN and
UNALIGN_TRP set). `machines/microbit.json` is an nRF51822 (micro:bit v1).
ARMv8-M Baseline (Cortex-M23) is the same small system, plus CBZ/CBNZ,
MOVW/MOVT, SDIV/UDIV, B.W, the exclusives, load-acquire/store-release and
the Security Extension's instructions.

The A-profile 32-bit cores (`"arch"` `"armv4t"`, `"armv5te"` or
`"armv7a"`) are `arm7tdmi`, `arm926`, `arm946`, `cortex-a9`, `cortex-a15`
and `max`. `max` is QEMU's `qemu-system-arm -cpu max`: ARMv8-A running
AArch32 only (`"arch": "armv7a"`, MIDR 0x411FD070, `machines/virt-max.json`),
which adds to ARMv7-A load-acquire/store-release and the acquire/release
exclusives, CRC32, VSEL, VMAXNM/VMINNM, VRINT, VCVTA/N/P/M, VCVTB/T with
doubles, and the Advanced SIMD crypto (AES, SHA-1, SHA-256, VMULL.P64),
VMAXNM, VRINT and VCVT forms -- and what QEMU's max adds on top
(aa32_max_features): FEAT_FP16 (half-precision VFP arithmetic, VMOV/VLDR/
VSTR of a half, VMOVX, VINS, and the Advanced SIMD .f16 forms; FPSCR.FZ16),
RDM, DotProd, FHM, FCMA, BF16, I8MM, JSCVT and SB, with QEMU's ID_ISAR5,
ID_ISAR6 and MVFR1. The AArch32 EL0 of the `"armv8a"` cores runs the same
ARMv8 instruction sets; their `"cpu"` `max` (the Cortex-A57 in AArch64,
none of QEMU max's later AArch64 features and the A57's ID registers) runs
max's AArch32 additions at EL0 too (`machines/virt-max64.json`).

`cortex-r5` and `cortex-r5f` (`"arch": "armv7a"`) are the R profile
(ARMv7-R) as QEMU has them: no MMU but a 16-region PMSAv7 MPU in CP15 c6
(DRBAR/DRSR/DRACR, RGNR; subregions, the background region with SCTLR.BR,
permission and background faults in DFSR/IFSR), looked up on every access
with the MPU off too (the default map: execute-never from 0x80000000,
0xf0000000 up executable only with SCTLR.V); SDIV/UDIV; the R5F's
VFPv3-D16, without fused multiply-add or the half-precision conversions.
`"cpu_index"` (default 0) is added to MPIDR's affinity: QEMU's CPU index
of the first core where the board has others before it. It is the AArch32
A and R profiles' alone (`armv4t`, `armv5te`, `armv7a`): a machine file of
any other architecture that has it is refused.
`tests/firmware/machines/zcu102-rpu.json` is QEMU's xlnx-zcu102 booted on
its first RPU core (`cpu_index` 4) with a Cadence UART
(`plugins/cadence_uart.lua`).

An `"armv8a"` machine's `interrupt_controller` of kind `"gicv3"` (`base`
the distributor, `redist_base` the first redistributor) may name an ITS
with `"its_base"` (QEMU's virt: `0x08080000`): every redistributor then has
LPIs (GICR_PROPBASER/PENDBASER tables in guest memory) and the ITS its
command queue and device, collection and translation tables, as QEMU's
does. On a core with EL2 the GICv3 has its virtual CPU interface (the
ICH_*_EL2 registers, ICV_* for EL1 under HCR_EL2.IMO/FMO, the maintenance
interrupt on PPI 25) -- `machines/virt-a57-gicv3-el2-linux.json` runs KVM
on it. A GICv3's `"irqs"` is its interrupt count, SGIs and PPIs included
(QEMU's `num-irq`: a multiple of 32, 64 to 288; 288 without): the
distributor's ITLinesNumber, and its registers past the count RAZ/WI.

`cortex-r52` (`"arch": "armv7a"`) is ARMv8-R AArch32 as QEMU has it:
reset in Hyp mode, PMSAv8-32 MPUs at EL1 and EL2 (EL2's the second stage
under HCR.VM), and with a `"gicv3"` (the one A-profile core that takes
one) the AArch32 ICC registers in CP15 (the ICH ones in Hyp mode, ICV for
EL1 under HCR.IMO/FMO), IRQ and FIQ routed to Hyp mode by HCR.IMO/FMO,
and the generic timer with Hyp mode's timer (PPI 26), CNTHCTL and
CNTVOFF. `tests/firmware/machines/mps3-an536.json` is QEMU's mps3-an536
on its first core (the GICv3 with 128 interrupts, a `timebase` for
`-icount shift=4`).

An `"armv8a"` or `"armv7a"` machine with `"boot": "linux"`, one core and
no `bios` starts from reset as QEMU's `-kernel` does: QEMU's boot stub at
the bottom of RAM (hw/arm/boot.c's -- on AArch64 six instructions loading
x0 with the tree, clearing x1-x3 and branching to the Image; on AArch32
four, r0 0, r1 -1, r2 the tree, then the kernel), so a trace's first lines
are the stub's, as QEMU's are. With several cores the AArch64 stub is
time, not instructions (`timebase.boot_ticks`); the AArch32 one with a
`timebase` runs on core 0 from reset, as QEMU's -icount turn list has it
(PLAN.md M30 EX-4).

An `"armv7a"` machine with a `timebase` (`{ "tick_ns": 16, "count_hz":
62500000 }` is QEMU's `-icount shift=4`) has exact time, as the AArch64
core with one: CNTPCT, CNTVCT and the CP15 timer registers are read and
written at the instruction's own count (QEMU's ARM_CP_IO), the timers are
deadlines of the scheduler as QEMU's timer list holds them, a faulting
instruction's time is QEMU's icount's, and an Inner Shareable TLB
maintenance operation kicks every core (the `qemu-rr-icount` schedule's
`kickOnBroadcastTlbi`, below). On the ARMv7-A, ARMv8-A AArch32
and AArch64 cores WFE is QEMU 11's helper_wfe on one core or several -- an event
pending (SEV, SEVL on ARMv8, the event stream) is taken, the exclusive
monitor set goes on, else the core halts until an event or an interrupt --
and the Cortex-A15's identification registers and ACTLR are QEMU's
(PLAN.md M30 EX-4; the AArch64 core's one-core WFE M31 EX-6).

## Schedule

A machine with several cores names whose scheduler it reproduces, as the
rest of the file names QEMU's board: `"schedule"`. The cores and the
scheduler ask this policy (src/emu/schedule.zig) for each decision
below instead of testing flags of their own, so a new board of a kind
ladybug knows needs a policy here, not a change to a core.

| Decision | `single` | `qemu-rr-icount` | `qemu-rr` | `esp-fork` | `esp-fork-kick-one` |
|---|---|---|---|---|---|
| The cores take turns; YIELD ends one (EXCP_YIELD), as does a WFE that halts | no | yes | yes | yes | yes |
| An Inner Shareable TLBI kicks every core (async_safe_run_on_cpu) | no | yes | no | no | no |
| A RISC-V WFI ends the hart's turn, even when woken at once (helper_wfi's EXCP_HLT) | no | yes | yes | yes | yes |
| A qemu_cpu_kick (PSCI CPU_ON/OFF, RunStall released) kicks every core | no | yes | yes | no: the running one | no: the running one |
| The kicked core keeps its exit request, skipping its next turn too | no | yes | yes | no | no |
| The top of the loop fires the cores' own timers, not only the devices' | no | yes | yes | no | no |
| A turn with no budget kicks every core (icount_notify_aio_contexts) | no | yes | yes | no | no |
| A timer armed that heads the list kicks every core (qemu_timer_notify_cb) | no | yes | yes | yes | no: the running one |
| A deadline due at the top of the loop kicks every core | no | yes | yes | yes | no |
| A top that finds every core idle kicks every core (qemu_notify_event's bottom half, icount_notify_exit) | no | yes | yes | no | no |
| A machine reset keeps the virtual clock | no | no | no | yes | no |
| A core just released starts a round one instruction short | no | no | no | yes | yes |
| The trace pairs a line with the core's next instruction start (the fork's dumps) | no | no | no | yes | yes |

- `qemu-rr-icount`: QEMU 11.1.1's round-robin TCG under `-icount`, judged
  by its turn lists (PLAN.md M29 EX-1, M30 EX-4). Needs a `timebase`.
- `qemu-rr`: the same without `-icount`. QEMU's turns are then bounded by
  host time and cannot be matched, and a kick per broadcast TLBI costs
  more than it buys (PLAN.md M29 SP-3: armv7-smp2 600 s to its prompt).
- `esp-fork`: Espressif's QEMU 9.2 fork, as `-M esp32s3`'s traces show it
  (PLAN.md M23 ESP-3).
- `esp-fork-kick-one`: the fork with the kicks M19-M25 had, which keep
  the ESP32's console nearest the fork's (PLAN.md M30 EX-4).

- `threads`: not a reference's schedule. Each core runs on its own host
  thread, as QEMU's MTTCG does, for fuzzing or rehosting where speed
  matters more than repeating QEMU (PLAN.md M32 SP-6 item 3). The
  table's decisions are all "no": no turns, no kicks. ARM A, AArch64
  and RISC-V machines only, and never a default. Everything the cores
  share sits behind one machine lock: the address space's devices, the
  plugins (Lua runs on one thread at a time), the interrupt
  controllers, and the helpers. A block runs without the lock. Exclusive
  stores and AMOs become host compare-and-swaps. Each core has its own
  view of the address space, with its own TLB. A broadcast TLB
  invalidation is queued to the other cores, which apply it at their
  next block boundary. The machine clock is the furthest core's, and
  when every core sleeps it warps to the next deadline. A threads run
  is **not exact**: which core reaches a lock first is the host's, so
  two runs differ. It says so: `ladybug: schedule threads: ... not
  exact` on stderr, and `"exact": false, "schedule": "threads"` in the
  `--json` object. **Snapshots are refused** (capture and restore):
  the cores' states are not of one instant, so a restore could not
  continue the run it was taken from. `--max-insns` counts every core's
  instructions together. The cores claim the budget 65,536 instructions
  at a time, and the run stops once all of it is claimed, so it may end
  short by up to one claim per other core. `--schedule threads` asks for
  it without editing the file.

  **What it takes is an allowlist**; everything else is refused, and
  whatever ladybug gains later is refused with it until it is shown to
  work with a host thread per core. `emu` takes the image and machine,
  `--max-insns`, `--plugin`, `--console-in`, `--crash-output` and
  `--end-output`, `--semihosting`, `--stop-on-fault`, `--deliver-faults`,
  `--stop-on-reset`, `--vector-table`, `--base`, `--entry`, `--format`,
  `--json`, `--names`, `--schedule` and the engine's tuning (`--no-opt`,
  `--jit`, `--no-jit`, `--jit-after`, `--jit-cache`, `--no-chain`, ...:
  the list is `threads_options` in src/frontend/cli.zig). Any other
  option -- a trace, `--debug`, `--gdb`, `--break`, snapshots,
  `--record-input` and `--replay-input`, `--state-hash`,
  `--state-dump`, `--coverage`, `--profile`, `--script`, `--hle`,
  `--mmio-stats`, `--mmio-log`, `--mmio-report`, `--stop-on
  unmodelled`, `--mmio-models`, `--sanitize`, `--triage`, `--taint`,
  `--dataflow`, `--input`, `--start` -- ends the run before it starts
  with `ladybug: OPTION is not available with "schedule": "threads" (not
  exact)` and exit status 3. So does a machine file's `"hle"` or
  `"injections"` (an instruction hook, or a stop at a pc). The C API
  (and so Python and `ladybug mcp`) takes opening, `lb_run`,
  registers and memory between runs, the console, `lb_stop_on_output`,
  the symbols and the stop's JSON (`threads_allowed` in
  src/frontend/capi.zig); every other call returns
  `LB_ERR_UNSUPPORTED` (Python's `Unsupported`) with the same words. Why:
  a trace, a snapshot, the input log, a breakpoint, a step, the state
  hash and coverage promise one order of events the cores on their own
  threads do not have; a script's or `--hle`'s instruction hooks run
  inside blocks, without the lock, on every core at once (one Lua state
  entered by two threads); the MMIO tools, the sanitizer and taint hook
  the address space or the engine in ways built for one core at a time.
  The run itself refuses to start, as a setup error, if anything else
  is attached (`Session.threadsRefusal`).

Without the key: one core `single`; `"cpu": "esp32"` `esp-fork-kick-one`;
`"esp32s3"` `esp-fork`; any other `qemu-rr-icount` with a `timebase`,
`qemu-rr` without. A schedule that does not fit the machine is refused
(`single` with several cores, the others with one, `qemu-rr-icount`
without a timebase).

**A new machine.** Pick the schedule of the emulator whose traces it is
checked against: QEMU proper under `-icount` (the gate's reference runs)
is `qemu-rr-icount`; Espressif's fork is `esp-fork`. Only when the
reference schedules in a way no policy has does `schedule.zig` get a
new member -- one row of each method's switch and a unit test per
decision -- and the cores stay as they are.

## MIPS

`"arch": "mips32r2"` (big-endian) or `"mips32r2el"`, `"cpu": "24kc"`: a
MIPS32r2 24Kc as QEMU models it (`machines/malta-bare.json` for bare-metal
test firmware, `machines/malta.json` for Linux). An ELF is entered as
QEMU's Malta boot stub leaves a `-kernel`: kernel mode with BEV set, a0-a3,
sp, t9, k0, k1 and ra as the stub sets them. The core has the MIPS16e ASE:
code at an odd address is MIPS16, as a jump or EPC with bit 0 set says (the
trace prints the PC without the bit, as QEMU's does). plugins/malta.lua's
`malta_io` takes `"rx": "console"` to feed `--console-in` to COM1.

| Field | Meaning |
|---|---|
| `timebase` | Time to the instruction, as QEMU's `-icount` keeps it: `{ "tick_ns": 512, "count_hz": 160000000, "boot_ticks": 61 }` is `-icount shift=9` on QEMU's Malta (each instruction 512 ns, Count at half the 320 MHz CPU clock, 61 instructions of boot stub before the entry). Count reads and writes see the instruction doing them, the timer fires on the instruction it falls on, a wake from WAIT lands on the timer's deadline (`sleep=off`), a faulting instruction takes no time, and devices see the time of the access. Without it Count runs at half the instruction rate and time moves per block. |
| `boot` | `"linux"`: also write the PROM environment QEMU's Malta leaves at physical 0x2000 (argv[0] the image's file name, argv[1] `cmdline`, then memsize, ememsize, modetty0 and `rngseed`) and the board ID (0x420, a CoreLV) in the boot ROM's revision word at 0x1fc00010. |
| `cmdline` | The kernel command line (QEMU's `-append`). Default empty. |
| `rngseed` | The PROM environment's `rngseed`: 64 hex digits, what QEMU's `-seed` makes. The kernel parses it, so a fixed one keeps a run reproducible. |

## x86

`"arch": "x86_64"`, `"cpu": "qemu64"`: QEMU's qemu64 less SVM (PLAN.md M14;
X86-2 so far runs its integer ISA in long mode at CPL 0, with
`machines/x86-bare.json` the board tests/firmware/x86 runs on). The CPU
starts in the state the machine file gives, the reset vector's in real
mode without one. Ports are a window at 2^52 in the physical space: a
peripheral with `"io": PORT` in place of `"base"` sits on that port, and
IN and OUT reach it.

| Field | Meaning |
|---|---|
| `entry_state` | The register state to start from, as `tests/firmware/oracle_x86.py`'s `# entry state:` comment writes it: `key=value` words in hex -- the GPRs by name, `rip`, `rflags`, `cpl`, each segment (and `ldtr`, `tr`) as `selector:base:limit:attributes` (QEMU's descriptor flags), `gdtr` and `idtr` as `base:limit`, `cr0` `cr2` `cr3` `cr4`, `dr6`, `dr7`, `efer`. Other words are ignored. |
| `timebase` | `{ "tick_ns": 1, "count_hz": 1000000000, "boot_ticks": N }`: the TSC is QEMU's `-icount shift=0` clock, one tick an instruction, with `N` instructions before the entry. |
| `interrupt_controller` | `{ "kind": "microvm", "base": "0xfee00000" }`: QEMU's i8259 pair, PIT, IOAPIC and local APIC in the core, a peripheral's `"irq": n` its ISA line n (`machines/x86-microvm-linux.json`). `"kind": "pc"`: the same, plus QEMU's pc chipset in the core -- the PCI configuration of the i440FX, the PIIX3 and its IDE (no drives), PAM over 0xc0000-0xfffff with the `flash` ROM's top 128 KiB behind it, the i8042 with a PS/2 keyboard and mouse, ports 0x61 and 0x92 -- and fw_cfg with the pc's items; the image is the BIOS, in a `flash` ROM ending at 4 GiB, and RAM must be 128 MiB (`machines/x86-pc-seabios.json`, SeaBIOS). |

## RISC-V

`"arch": "rv32imac"` / `"rv64imac"` (or the `gc` harts, `rv32gc` /
`rv64gc`), `"cpu": "rv32"` / `"rv64"`: a hart as QEMU's TCG runs it
(`machines/riscv-virt-bare.json` is QEMU's virt for bare-metal firmware).
An ELF is entered at its entry in M-mode with the registers QEMU's reset ROM
leaves; a part whose flash is executed in place (a SiFive FE310's QSPI at
0x20000000) is a `rom` memory region named by `"flash"`.

`"cpu": "rv64gch"` (with `"arch": "rv64gc"`) is the RV64 gc hart with the
hypervisor extension, QEMU's `-cpu rv64,h=on` as
`tests/firmware/oracle_riscv.py`'s `H_CPU64` pins it (PLAN.md M24 RVF-4):
VS and VU modes, the h*/vs* CSRs, two-stage translation (Sv39x4/Sv48x4),
HLV/HLVX/HSV and HFENCE, the guest-page and virtual-instruction
exceptions. `machines/riscv64-virt-bare-h.json` is the bare-metal board
with it, `machines/riscv64h-virt-linux.json` the Linux one (KVM boots a
nested guest on it). Without `rv64gch` the H instructions are illegal and
the H CSRs do not exist, as on QEMU's harts with h=off.

| Field | Meaning |
|---|---|
| `interrupt_controller` | `{ "kind": "clint", "base": "0x2000000" }`: a CLINT (ACLINT) in the core at `base` -- `msip` at +0, `mtimecmp` at +0x4000, `mtime` at +0xbff8 -- the machine timer interrupt from it. `{ "kind": "plic", "base": "0xc000000", "clint_base": "0x2000000" }`: also a PLIC (QEMU virt's layout), a peripheral's `"irq": n` its source n; `clint_base` defaults to 0x2000000. Without one there is no `mtime` and no timer interrupt: a firmware that waits for `mtime` to move (a delay, a clock measured against the RTC) spins. |
| `timebase` | `{ "tick_ns": 8, "count_hz": 10000000, "boot_ticks": 6 }`: time to the instruction (QEMU's `-icount shift=3` on virt: 8 ns an instruction), `mtime` at `count_hz` (a SiFive part's 32768 Hz RTC: `"count_hz": 32768`), `boot_ticks` instructions of reset ROM before the entry. `mcycle` counts the virtual nanoseconds and `minstret` the instructions, as QEMU's under `-icount`: firmware that measures its clock with `mcycle` against `mtime` finds 1 GHz (a nanosecond a cycle), whatever `tick_ns` is. Without `timebase`, 1 ns an instruction and `mtime` at 10 MHz. |

## ESP32-C3

`"arch": "rv32imac"`, `"cpu": "esp32c3"`: Espressif's ESP32-C3 as its QEMU
fork models it (PLAN.md M20; `machines/esp32c3.json`). The core is the
RV32 hart with what the fork's CPU adds -- Espressif's CSRs, the cycle
counter at 0x7e2 (and mcycle) counting virtual time at 160 MHz, the mstatus
mask, and 31 interrupt lines fed by the interrupt matrix, which the core
maps at 0x600c2000 (a peripheral's `"irq": n` is matrix source n) together
with RTC_CNTL at 0x60008000 (reset reasons, software reset). The image is
the SPI flash, held in a region of its own that the flash controller and
the cache models of `plugins/esp32c3.lua` read; the mask ROM is `"bios"`,
loaded at 0x40000000, where the core starts.

The crypto blocks call each other as the fork's do (SHA and AES through
GDMA, HMAC reading eFuse keys, DS driving HMAC, AES, SHA and RSA), so those
peripherals (`efuse`, `sha`, `aes`, `rsa`, `ds`, `hmac`, `gdma`) name the
plugin by its name, `"plugin": "esp32c3"`: a script named by a path is
loaded afresh, with a Lua state of its own, while one named by its name is
the instance already loaded (the first peripheral's), whose state they
share. UART0's `"rx": "console"` takes console input (`--console-in`,
`--replay-input`) while a receive interrupt is enabled; `"rx": "fuzz"`
takes the fuzz input instead (`ladybug fuzz`, `emu --input`): a byte
arrives whenever the firmware finds the receive FIFO empty, once the run
has an input, and the input running out ends the run (PLAN.md M23 FZ-1).

`machines/esp32c3-openeth.json` is the same machine with the OpenCores
Ethernet MAC the fork gives it under `-nic ...,model=open_eth` (PLAN.md
M33 FT-12): `plugins/lib/opencores_eth.lua` at 0x600cd000 on interrupt
source 0, the catch-all `io` piece split round it. ESP-IDF's
`CONFIG_ETH_USE_OPENETH` driver finds it there. Its packet port has no
source and `"wake": true`, so it is a linked set's Ethernet end as it
stands (docs/link.md) and alone it sends to nobody, as the fork's on an
empty hub (`-nic hubport,hubid=0,model=open_eth`), whose console and
trace it gives; for a socket, a TAP or a pcap add the source to `"net"`
and take `"poll": 0` out of its args (docs/devices.md).

`machines/esp32c3-wifi.json` is the same machine for an ESP-IDF
application that uses Wi-Fi (PLAN.md M33 FT-12; docs/hle.md, "The ESP
Wi-Fi stub"): an `"hle"` entry replaces Espressif's Wi-Fi libraries at
their API (`plugins/hle/esp_wifi.lua`, its `"symbols"` the application's
ELF -- the gate's as shipped; give your own), `plugins/lib/esp_wifi_port.lua`
at 0x60033000 on interrupt source 0 holds the station and its packet port
(no source and `"wake": true`: a linked set's Ethernet end as it stands),
the catch-all `io` piece is split round it, and the eFuse's block 2 says
"with calibration" (`"0x40": "0x00000001"`, BLK_VERSION_MAJOR 1, as a
production chip's), without which ESP-IDF's start-up calibrates the ADC
on hardware no model has. No fork runs this machine: there is nothing to
compare its trace with, and no check does.

| Field | Meaning |
|---|---|
| `bios` | The ROM image (the fork's `esp32c3-rom.bin`, the code of Espressif's `esp32c3_rev3_rom.elf`), relative to the machine file. Required. |
| `timebase` | `{ "tick_ns": 8, "count_hz": 10000000 }`: the fork's `-icount shift=3`. The plugins' `tick_ns` must agree. |

## ESP32

`"arch": "xtensa"`, `"cpu": "esp32"`, `"cpus": 2`: Espressif's ESP32 as its
QEMU fork's `-M esp32` models it (PLAN.md M23, ESP-2; `machines/esp32.json`).
Both cores are the fork's `esp32` LX6 (64 physical registers, booleans, the
single-precision FPU as coprocessor 0, region protection; PRID 0xcdcd for the
PRO_CPU and 0xabab for the APP_CPU), taking turns as M19's scheduler runs
them. The core maps what is wired to the CPUs themselves
(`src/arch/xtensa/esp32.zig`): DPORT at 0x3ff00000 (the APP_CPU's reset,
clock gate, stall and boot address, the CPU period select, each CPU's flash
cache MMU), the interrupt matrix for both CPUs and the cross-core interrupts
inside it (a peripheral's `"irq": n` is matrix source n), and RTC_CNTL at
0x3ff48000 (the CPUs' software resets and stalls, reset causes, scratch
registers, the clock selects, from which the CPUs' clock and the APB clock
follow at run time). The other peripherals are `plugins/esp32.lua`'s.

Each CPU sees its own memory where the fork has `cpu_specific_mem`: its own
mask ROM at 0x40000000 and its DROM alias at 0x3ff90000, RTC fast memory
(the PRO_CPU only), and its flash cache windows (DROM0 at 0x3f400000, IRAM0
under 0x40400000) -- memory regions with `"cores"`. The machine file places
what the core reads and writes at fixed addresses: the flash image at
0x70000000, each window's pages at 0x71000000 + 8 MiB per CPU + 4 MiB for
IRAM0, the trap a disabled window reads at 0x74000000 (the core maps it), the
ROMs at 0x72000000 and 0x72100000, and the clock word the timers' plugins
read at 0x72300000 (the APB rate, then the CPU's).

| Field | Meaning |
|---|---|
| `bios` | The PRO_CPU's ROM (the fork's `esp32-v3-rom.bin`); the APP_CPU's is the same name with `-app` before `.bin`. Required. |
| `timebase` | `{ "tick_ns": 8, ... }`: the fork's `-icount shift=3`. |

## ESP32-S3

`"arch": "xtensa"`, `"cpu": "esp32s3"`, `"cpus": 2`: Espressif's ESP32-S3 as
its QEMU fork's `-M esp32s3` models it (PLAN.md M23, ESP-3;
`machines/esp32s3.json`). Both cores are the fork's `esp32s3` LX7: the ESP32's
options less the DFP accelerator, plus SALT/SALTU, ERACCESS and the TIE (the
vector unit's Q0-Q7, accumulators and GPIO_OUT; its instructions decoded from
the fork's libisa tables, `src/arch/xtensa/gen/tie_esp32s3.zig`). Both run from
power-on (the APP_CPU's ROM polls SYSTEM_CORE_1_CONTROL_1 for its entry). The
core maps the interrupt matrix at 0x600c2000 and RTC_CNTL at 0x60008000
(`src/arch/xtensa/esp32s3.zig`: the software resets and stalls, a core reset
by the other held 20 ms as the fork holds it); the peripherals are
`plugins/esp32s3.lua`'s and, where they are the same IP, `plugins/esp32c3.lua`'s.
Each CPU has its own copy of the ROM at 0x40000000 (the image at 0x72000000
and 0x72100000, `"cores"` aliases) and its DROM alias at 0x3ff00000; the
flash cache's window is a ROM region at 0x3c000000 that EXTMEM's model keeps
(ICACHE at 0x42000000 an alias of it), the flash image at 0x70000000. The word
at 0x72300000 is the reset scope a machine reset leaves for the UARTs'
plugins (`"scope"`): 1 when the SoC's peripheral bus is reset too (the
digital system's reset), 0 when only a core is (a core resetting itself).

`machines/esp32s3-psram.json` is the same machine with the fork's `-m 2M`
of quad PSRAM (PLAN.md M29, CV-2): `"psram"` (a size) on the `spi` model
puts hw/misc/ssi_psram.c's chip on SPI1's CS1 (`"octal": true` for its octal
mode), and on the `extmem` model maps the chip's 64 KiB pages into the cache
window, which is RAM there (a PSRAM page is read and written; a flash page
written by the CPU keeps the write, where the fork ignores it).

| Field | Meaning |
|---|---|
| `bios` | The ROM (the fork's `esp32s3_rev0_rom.bin`), copied for both CPUs. Required. |
| `timebase` | `{ "tick_ns": 8, ... }`: the fork's `-icount shift=3`. |

## Memory regions

Each entry in `memory`:

```json
{ "name": "flash", "kind": "rom",   "base": "0x00000000", "size": "256K" }
{ "name": "sram",  "kind": "ram",   "base": "0x20000000", "size": "64K" }
{ "name": "boot",  "kind": "alias", "base": "0x0",        "size": "0x1000", "target": "0x08000000" }
```

- `kind` is `ram` (zeroed, writable), `rom` (erased to 0xff, guest writes
  fault), or `alias` (another view of the region at `target`).
- `base`, `size` and (for an alias) `target` are addresses.
- `fill` (ram/rom, optional): the byte the region starts filled with. Default
  0x00 for RAM, 0xff for ROM.
- `cores` (optional): the cores that see the region, as a list of core
  numbers (all by default). Regions seen by different cores may share
  addresses: per-CPU memory, such as the ESP32's ROMs and cache windows.
- `file` (ram/rom, optional): a host file, relative to the machine file,
  loaded at the region's base before the image -- a mask ROM the firmware
  calls into, such as the RP2040's boot ROM (`"file": "bootrom.bin"`). It
  may be shorter than the region, not longer.
- `writes` (rom only, optional): the name of a plugin peripheral acting as the
  flash controller. Guest stores to the region are then passed to its
  `rom_write` callback instead of faulting -- see
  [plugins.md, Flash controllers](plugins.md#flash-controllers-abi-4).

A flat `.bin` loads at the `flash` region's base; an ELF loads each segment at
its physical address, which must land in a mapped region.

## Peripherals

Each entry in `peripherals` maps a device into the address space:

```json
{ "name": "uart0", "plugin": "uart", "model": "pl011",
  "base": "0x4000c000", "size": "0x1000", "irq": 5, "args": { "rx": "console" } }
```

| Field | Meaning |
|---|---|
| `name` | A label (used in logs and `--mmio-stats`). |
| `plugin` | The plugin to load (a name, a path, or `"builtin"`). See resolution rules in [`docs/plugins.md`](plugins.md). |
| `model` | Which peripheral model within that plugin. |
| `base`, `size` | Where the device is mapped. On x86, `"io": PORT` in place of `base` maps it on the port. |
| `irq` / `irqs` | The machine interrupt(s) the device's lines 0, 1, ... map to. |
| `args` | An object passed to the plugin's `create`. |
| `cores` | The cores that see the device, as a list of core numbers (all by default), as a memory region's: a per-CPU peripheral, which another at the same address may give the other cores (QEMU's mps3-an536 gives each Cortex-R52 its own UART at 0xe7c00000: `tests/firmware/machines/mps3-an536-smp2.json`). |
| `files` | Host files the model may read and write by name: `{ "eeprom": "ee.bin", "fb": { "path": "fb.png", "write": true, "size": "4K", "fill": "0xff" } }`, relative to the machine file (PLAN.md M28 IO-2, [`docs/devices.md`](devices.md)). |
| `net` | An Ethernet port for the model: `{ "socket": PATH \| "pcap_in": FILE \| "tap": IFNAME \| "fuzz": true \| "fuzz": "STREAM", "pcap": FILE }` (`"fuzz": "STREAM"`: a typed fuzz input's record of that name) ([`docs/devices.md`](devices.md)). |
| `comment`, `wired` | For the reader; loading ignores them. `ladybug scaffold` writes them: `comment` says which model library entry a device is and what it leaves out, `wired` how it got into the machine -- `"reach"` (a run's MMIO report saw the firmware touch it), `"family"` (every library model of the part's family, wired on scaffold's first round whether reached or not) or `"triage"` (the ones `ladybug triage`'s static device map says the code touches; `scaffold --triage`). A device nothing touches costs nothing at run time; delete the `"family"` ones you do not want (PLAN.md M32 RE-4). |
| `usb` | A USB port for a device controller model: `{ "usbip": "@NAME" \| PATH \| "HOST:PORT" \| "fuzz": true \| "fuzz": "STREAM", "record": FILE, "timeout": N, "grace": N, "exit_on_detach": true }` -- a USB/IP server, or URBs from the fuzz input (PLAN.md M28 IO-3, [`docs/devices.md`](devices.md)). |

### Built-in models

With `"plugin": "builtin"`, `model` names a model ladybug implements itself,
so a register you only need to stub needs no plugin:

- `constant` — every read returns `args.value`; writes ignored.
- `set` — reads cycle through `args.values` (round-robin); writes ignored.
- `passthrough` — reads return what was written (byte-granular); like RAM but
  as MMIO, so `--mmio-stats` and access hooks see it.
- `regfile` — passthrough seeded with reset register values and optional
  read-only registers. `args.reset` maps a word register's offset to its reset
  value (`{ "0x0": "0x400" }`); `args.readonly` lists offsets whose writes are
  dropped (`["0x0"]`). Firmware that polls a status/ID word before writing it
  reads the right default, and writes to a read-only word are ignored -- what a
  real peripheral does, without a plugin.

```json
{ "name": "status", "plugin": "builtin", "model": "constant",
  "base": "0x40000000", "size": "0x100", "args": { "value": "0xffffffff" } }

{ "name": "rcc", "plugin": "builtin", "model": "regfile",
  "base": "0x40021000", "size": "0x400",
  "args": { "reset": { "0x0": "0x83", "0x4": "0x0f" }, "readonly": ["0x0"] } }
```

## High-level emulation of functions

`"hle"` replaces firmware functions with Lua handlers that read the call's
arguments and set its result by the calling convention, returning to the
caller without the body running (docs/hle.md):

```json
"hle": [ { "library": "stm32_hal", "functions": ["HAL_UART_Transmit", "HAL_Delay", "HAL_GetTick"],
           "args": { "sysclk": 170000000 } },
         { "library": "esp_idf", "symbols": "hello_world.elf" } ]
```

`library` is a handler library's name (`plugins/hle/`) or a `.lua` path
relative to the machine file; `functions` are symbols, `SYMBOL=HANDLER` or
`0xADDR=HANDLER` (none: every handler whose symbol the image has); `args`
is the library's `args`; `symbols` an ELF to take addresses from.
`emu --hle` adds entries on the command line.

## Fuzzing the unmapped space

With `"unmapped": "fuzz"`, a read of an address nothing maps returns bytes from
the fuzz input (`--input`, or AFL's testcase). Without a model file each read
consumes its access width, little-endian (a 4-byte read takes 4 bytes). With
`--mmio-models FILE`, each access site `(pc, addr)` draws through its own
model and consumes the *model's* width, not the access width -- so a status
register modelled as one tested bit consumes one byte, keeping a mutation
local to one register. Newly seen sites are appended to the file, and ladybug
infers a model for each from the lifted IR (a masked bit-test; a value stored
back to its own register, or kept whole elsewhere -- passthrough -- while a
byte or halfword of it stored into memory is data, fuzzed in full; a compare
against constants). The model kinds are:

- `constant` — always returns `value`; consumes nothing.
- `passthrough` — returns the bytes last written at that address, as
  memory would hold them (a read narrower than the write, or at an offset
  into it, gets its own bytes in its byte order); consumes nothing.
- `set` — one input byte picks from `values` (the byte modulo their count).
- `bitextract` — `bits` contiguous bits at `shift` are fuzzed (ceil(bits/8)
  input bytes).
- `masked` — the bits set in `mask` (possibly non-contiguous, e.g. `TXE|RXNE`)
  are fuzzed; ceil(popcount/8) input bytes are scattered onto them.
- `fuzz` — full-width: `width` input bytes.

A site's `"by": "sym"` says `emu --sym-mmio` made its model from what the
code after its reads tests (docs/json.md's `ladybug.solve/1`, `mmio`); a
file read back keeps it.

See the Fuzzing section of the README.

## Periodic interrupt trigger

Interrupt-driven firmware often waits in a main loop for a peripheral ladybug
does not model. `interrupts` fires an IRQ periodically to keep it moving, as
Fuzzware does:

```json
"interrupts": { "mode": "round-robin", "every": 1000, "irqs": [5, 6] }
```

- `mode`: `round-robin` cycles the IRQs in turn; `fuzzed` draws which one from
  the fuzz input.
- `every`: instructions between firings.
- `irqs`: the IRQ numbers (0-based, as `"irq"` uses) to fire; omit for every
  enabled IRQ. The trigger pends the interrupt; the NVIC takes it when its
  priority allows.

## Data injection

`injections` write attacker-controlled data at a chosen pc, for harnessing
firmware whose input does not arrive through a modelled peripheral (a
`recv()` that fills a buffer). Each entry:

```json
{ "pc": "0x08001a20",
  "set":   [ { "reg": 0, "value": "input32" }, { "reg": 1, "value": "0x40" } ],
  "write": [ { "addr": "0x20004000", "len": 256, "from": "input" } ] }
```

- `pc` is where the injection fires (the Thumb bit is ignored). It should be a
  block boundary — a function entry or a return address.
- `set` writes registers: `reg` 0–15, `value` a number, `input8`/`input16`/
  `input32`/`input64` (that many bytes from the fuzz input), `written` (the
  bytes this injection's writes consumed — the real length for `r0 = len`), or
  `input_remaining`.
- `write` fills memory: `addr`, `len`, and `from` = `"input"` (that many
  bytes, or fewer if the input is short — which does not end the run) or a
  fill byte like `"0xff"`.

Writes run before register sets, so a `written` register reflects them.
