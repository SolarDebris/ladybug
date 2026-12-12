# ladybug: the plan

ladybug is an emulator for reverse engineering embedded-device firmware,
held to one standard: it executes what QEMU executes, instruction for
instruction, and the gate (tests/firmware/percommit.py) proves it on
every merge. It runs firmware and kernels on its own IR, against
machines described in JSON with peripherals from Lua or C plugins, and
on an x86 host it is also a KVM hypervisor for x86 guests (M1-M4). This
file is the roadmap: each milestone's design, what it showed and what it
found, in order. M1-M21 are in
[docs/history/plan-m1-m21.md](docs/history/plan-m1-m21.md); §4 keeps a
line for each.

(It began as the plan for porting a Rust implementation to Zig; that
implementation is readable in git history at `2bfc2ef`. §2 is why.)

---

## 1. Where things stand

*Rewritten 2026-12-09 (M32 DOC-1) for the state after M31; the milestone
sections in §4 have the detail and the history.*

**M1-M31 are done but for what each marks not done; M32 is under way,
M33 planned.** `ladybug emu` runs, each checked against QEMU (or
Espressif's QEMU fork) instruction by instruction:

- **ARM**: ARMv6-M to v8.1-M; A32/T32 to ARMv7-A; AArch64 at EL0-EL3
  with stage 2, GICv2 and GICv3, PSCI. OpenWrt armsr armv7 and armv8
  (GICv2 or GICv3, one or two CPUs) to a shell; TF-A, OP-TEE and Linux at
  EL2 (the secure chain); Linux under KVM in the guest (arm64-kvm).
- **MIPS32r2**: OpenWrt on the Malta, both byte orders.
- **RISC-V**: RV32 and RV64 Linux with one or two harts, RV64GC, the
  hypervisor extension (a nested guest under lkvm); the ESP32-C3.
- **Xtensa**: Linux on the lx60 (dc233c), the lx106, the ESP32 and
  ESP32-S3 (ESP-IDF to their consoles, Espressif's QEMU's byte for byte).
- **x86**: Linux on microvm, SeaBIOS on the pc; a KVM lockstep check.
- **Several cores** take turns as QEMU's round-robin TCG under -icount,
  so every run is deterministic.

Around the engine (IR 3, its optimiser, an x86-64 JIT with chaining and
superblock traces): traces, snapshots and a snapshot tree, reverse
execution, a debugger and a GDB stub, Lua/C instrumentation, coverage,
taint and data flow, MMIO model inference, record and replay, fuzzing on
every frontend (with a sanitizer, from a booted snapshot, AFL++'s
forkserver), static analysis (library functions by signature, triage,
Ghidra and IDA importers), a C API and Python bindings.

**Rehosting** (M27-M31): `.claude/skills/rehost/SKILL.md`, scaffold and
the model library, the MCP server (`ladybug mcp`), `ladybug diff`
against QEMU, `bdiff` between two builds, `ladybug ci` and a GitHub
Action for a firmware project's CI, recorded hardware and `ladybug
model` drafting peripheral models from a recording, release tarballs, a
Docker image and one-command setup. Fresh agents with the skill take an
STM32 HAL application or a FE310 bare-metal program to its console in a
couple of rounds (M27 AG-7).

**Speed**, against QEMU on the same boots (M31 SP-5, ReleaseFast): the
armv8 boots 1.3-2.5x, armv7 2.7x, xtensa 2.1x, the ESP32 and ESP32-S3
faster than Espressif's QEMU, the rest 3.2-5x (the secure chain the
slowest). The 3x target was missed three times and is dropped as an exit
condition (M32 SP-6); a regression is still a failure.

`zig build test` runs the unit tests; the gate runs every check on a
Debug build against a ReleaseFast reference of the commit before, and
done means 0 failed **and 0 skipped** (M32 BUG-1).

**Next** (§4): M32 -- the audit's errors and the structure behind them
(done: BUG-1..7, ST-8..15), then rehosting in fewer rounds (RE-4..7),
what was built and never run (RW-1), the schedule (EX-7) and speed where
it is used (SP-6). M33 -- six features the user chose, and ideas only.

## 2. Why Zig, concretely

Not a matter of taste — there are specific things this project gets:

**Comptime ioctl numbers.** `std.os.linux.IOCTL.IOR(KVMIO, 0x81, kvm_regs)`
folds `@sizeOf(kvm_regs)` into the request number at compile time. In Rust the
size was hand-encoded, so a struct and its ioctl number could drift apart
independently. Here they cannot.

**The ABI is checked against the kernel, not against my arithmetic.**
`@cImport`ing `linux/kvm.h` in a test costs nothing at runtime and turns "I
transcribed this correctly" into something the compiler proves. The Rust
version asserted sizes against literals I worked out by hand — fine until the
hand is wrong. Both now agree, which is a real cross-validation.

**No dependency tree, no build.rs.** The Rust build pulled in capstone, clap,
libc and ~20 transitive crates, and compiled C via `cc`. Zig builds C itself
when we need it and needs nothing when we don't.

**extern structs and raw pointers are ordinary.** Most of a VMM is shared
memory with the kernel. Rust made that correct but ceremonious — every
`kvm_run` field access sat behind an `unsafe` block and a safety comment.

What it costs, stated plainly:

- **No borrow checker.** Guest memory is an `mmap` the kernel also writes to.
  Rust's ownership rules documented that for free; here it is discipline and
  comments. This is the main thing to be careful about.
- **A moving language.** Three APIs used in the foundation changed in 0.16
  alone: the `main()` signature, `std.fs` → `std.Io.Dir`, and
  `refAllDeclsRecursive`. Expect a fix-up pass on each Zig release.
- **No capstone crate, no clap.** Argument parsing is ours (src/frontend/
  cli.zig's option tables); disassembly is ours too (settled, §6).

---

## 3. Ground rules

These hold for every stage.

1. **libc is linked for `dlopen`.** Peripheral plugins are shared objects
   loaded at runtime, and loading one needs the system dynamic linker, which
   means libc. ladybug calls no libc function itself apart from `dl*`. Be
   aware that with libc linked, the standard library's `std.posix` layer
   routes through libc on its own; the KVM ioctls deliberately use
   `std.os.linux` directly, and must decode errors with `linux.errno` (see
   §5).
   (Until M6 this rule read "no libc in the shipped binary"; plugins are the
   one thing worth that trade.)
2. **Nothing hand-encoded that the compiler can derive.** Sizes, offsets and
   ioctl numbers come from the types.
3. **Explicit allocators.** Every function that allocates takes an
   `std.mem.Allocator`. The CLI uses the process arena; the library never
   assumes one, because a fuzzing harness will call it in a loop.
4. **Errors are error sets, not strings.** A typed error plus a `diagnostic`
   for context, rather than Rust's `io::Error::other(format!(...))`. The
   caller should be able to branch on "no KVM" vs "guest state rejected".
5. **Every stage ends with something runnable.** No stage is "plumbing only".
6. **KVM-dependent tests skip loudly.** Zig has `error.SkipZigTest`; a skipped
   test must say so, because a green run in a container without `/dev/kvm`
   proves nothing.

---

## 4. Stages

Each stage lists what gets built and what it has to demonstrate. The
acceptance criteria are the point — they are what "done" means.

### M1-M21, in docs/history/plan-m1-m21.md

Their sections, unchanged, are in
[docs/history/plan-m1-m21.md](docs/history/plan-m1-m21.md); a reference
in the code to "PLAN.md M12.4" or the like is to that file. One line each:

- **M1-M4** -- the KVM hypervisor: boot an x86 guest and stop it, traces
  and MMIO, the debugger, snapshots and the REPL (now src/kvm/).
- **M5-M6** -- the IR and its interpreter; *the re-plan after M5* made
  ladybug a multi-architecture firmware emulator, KVM the x86 fast path.
- **M7** -- the address space, JSON machine files and C plugins.
- **M8-M9** -- the Cortex-M frontend and `ladybug emu` end to end.
- **M10, M10f** -- fuzzing, and Fuzzware-grade MMIO modelling.
- **M11, M11b** -- Cortex-M breadth, the plugin ABI, Lua plugins.
- **M12** -- ARM to AArch64 EL3, with IR 2 and IR 3 (M12.IR, M12.IR2),
  the first speed work and the JIT (M12.P), snapshots and
  instrumentation (M12.SI).
- **M13** -- MIPS32 and RISC-V.
- **M14** -- the x86 frontend and the IR optimiser.
- **M15** -- structure (one frontend interface, refactors with the gate as acceptance).
- **M16** -- the GDB stub.
- **M17** -- firmware image formats and the base finder.
- **M18** -- input record and replay.
- **M19** -- several cores, in turn as QEMU's round-robin TCG.
- **M20** -- RV64, AArch64 at EL3, Xtensa (dc233c, lx106) and the ESP32-C3.
- **M21** -- leftovers (the Malta timer, A64's speed, ARMv8.2 half precision).

### M22 — Correctness debts (proposed 2026-11-24)

What M15-M21 left behind that is wrong, flaky or stale, before anything
new is built on it.

- **D1. ARM snapshot state.** A snapshot of an armsr armv8 run taken
  mid-boot, restored and run on, ends with UART and RTC state that
  differs from a straight run's; registers and memory match, single
  core and SMP alike (M19's Done paragraph). Two straight two-CPU ARM
  runs also differed by a few snapfile bytes (padding in the non-extern
  `Core`?). Find both; the fix makes `snapshot`-style restore-and-run
  byte-identical on armsr armv8 (GICv2 and GICv3, 1 and 2 CPUs) and on
  the secure machine, and two straight runs' snapfiles identical. Add a
  gate check that does exactly that, skipping without the images.
- **D2. The MIPS `t_except` flake.** Under load QEMU's Malta PIT, running
  on host time, lands its (masked) interrupt early and `t_except` differs
  until run_arch's retry. Make the oracle deterministic instead
  (-icount on the oracle's Malta, or the PIT held off until the test
  arms it) so the retry can go, or prove it can't and say why here.

  **D1, D2 done (2026-11-24).** *D1*, two causes, neither in the
  registers or memory. (1) A Lua plugin's host fast path -- the `fast`
  shadows, `live`, `captures`, `wshadow` hash maps -- was written in
  iteration order, which is the map's insert/remove history (tombstones);
  a restore inserts in the saved order, so the restored run saved the
  same entries in another order: the "UART and RTC state" difference (the
  pl011 and pl031 plugins shadow registers). lua_plugin.zig now writes
  them in key order, and the counters field by field (asBytes copied
  their padding). (2) A core's `Core` (non-extern) was written as its raw
  bytes, and the A-profile GIC's copy likewise: padding and a null
  optional's payload are whatever the stack held where saveCore built the
  struct, so two straight two-CPU runs differed in the last two bytes of
  CORE (Release; a Debug build fills them with 0xaa). snapfile
  `canonicalBytes` writes a value in its own layout with every byte that
  is not a value zero (structs by field, optionals and tagged unions by
  Zig's layout, checked by tests); CORE, both GIC copies (A32's no longer
  leaves `notify` undefined, and keeps peers/space over a restore as
  A64's does) and DEVS' timers use it. The proofreader's `Smp.kicked`
  finding: the SMP section now carries it (the spare byte after `bound`)
  and a restore sets the running core's `engine.kicked` from it. Not the
  D1 cause, and not reached in the armsr or RV32 boots (a 7-instruction
  run-slice probe over 150M instructions never stopped with a kick
  pending: the kicking instruction ends its block and the engine takes
  the kick before the budget), but a restore must not drop it. Gate:
  `snapboot` (tests/firmware/linux/snapshot_boot_check.py): armsr armv8
  on GICv2, GICv3 and two CPUs, the secure chain, armsr armv7, RV32 with
  two harts -- snapshot at 31234567, restore, run to 60M; the snapfile
  and console the straight run's byte for byte, and two straight runs'
  identical; skipped without the images. Before the fix it failed on all
  but RV32. *D2*: the Malta oracle's PIT is QEMU's i8254, whose channel 0
  is armed at reset (65536 ticks, 55 ms) on QEMU_CLOCK_VIRTUAL -- host
  time without -icount; when QEMU (slowed by `-d exec,cpu` and a loaded
  host) took longer than that to reach t_except's handlers, IP2 was set
  in the Cause they read. oracle_mips.py's trace run takes --qemu-args,
  run_arch gives mips and mipsel `-icount shift=3,sleep=off` (the PIT is
  then 55M instructions away, every run) and `oracle_retries=0` (the
  other arches keep ORACLE_RETRIES). t_except passed 20 of 20 on each
  byte order with no retry while a full gate ran; the whole mips/mipsel
  suites match QEMU's traces on the new clock. (The host-time oracle also
  matched 20 of 20 at that load, ~6 on 24 cores: the flake needs a
  slower start than this machine gave.)
- **D3. A proofreader pass** over M19 and M20 (RV64, EL2/EL3, Xtensa,
  ESP32-C3): read-only, against the architecture manuals and QEMU's
  source; each finding confirmed by a test that fails before the fix.
  *Fixed 2026-11-24*, each checked on QEMU 11.1.1 first (the test in
  brackets): AArch64 -- CNTHCTL_EL2 resets to 3 and its EL1PCTEN/EL1PCEN
  trap to EL2, CNTKCTL_EL1's EL0 traps are EC 0x18 to EL1 (t_cnthctl);
  CNTPS_* at Secure EL1 without SCR_EL3.ST trap to EL3 (t_el3b);
  HCR_EL2.DC; AT S1E1x/S1E0x walk stage 1's tables through stage 2, a
  stage 2 fault there from EL1 goes to EL2, PAR_EL1.S/PTW; a VTCR_EL2
  start level or concatenation it cannot have faults, 16K's SL0 counts
  from level 3 (unreachable: no 16K on the A53/A57) (t_el2b); a bare ELF
  on secure=on has no PSCI and every core starts at EL3, a secondary's
  GIC accesses carry its security state, CPU_ON with EL3 starts at
  Non-secure EL2 (t_el3b, t_smp3 on virt-a53-secure-smp2); a
  store-exclusive compares the bytes the exclusive load read, on one core
  and across cores, LDXP/STXP all 128 bits (t_excl, t_smp3); a GICv2
  SPI's active state per CPU (t_smp3). RISC-V -- traps, MRET and SRET
  drop the LR reservation (t_lrtrap); mip.SEIP's software bit by the
  write mask (t_seip). Xtensa -- XSR WINDOWBASE writes aT in the old
  window, XSR PTEVADDR reads raw, IBREAKENABLE masked, WSR PS that moves
  the ring flushes the fast path, S32C1I's ATOMCTL field by cache
  attribute (dc233c has a data cache), IHI/IHU/IPFL are the ITLB hit
  test (t_mmu2). *Not bugs:* HCR_EL2.TSC stays writable on QEMU 11 with
  or without EL3 (HCD is masked with EL3), as ladybug has it; RFI 0/1/
  above nlevel -- QEMU 11.1.1 segfaults on RFI 1, so ladybug's
  IllegalInstruction stays. *Not done:* TLBI IPAS2E1IS/IPAS2LE1IS
  broadcast (untested: QEMU's flushes only its stage-2 walk TLB on every
  CPU, which ladybug's combined TLB has no counterpart of). *Found on the
  way, open:* QEMU's GICv2 keeps an SPI's pending bit per CPU (taken
  again on the CPU that already took it), ladybug's is shared; QEMU's
  PLIC leaves a source claimed while its line is high un-pending until
  the completion, ladybug re-pends it at the claim (visible in the
  pending register between the two).
- **D4. Documents.** §1 still says M14 is under way: rewrite it for
  M14-M21 (eight architecture families, SMP, the secure chain, the
  ESP32-C3) and bring README.md's status and architecture list to the
  same point. *Done 2026-11-24:* §1 rewritten for M14-M21; README's
  status, its table of what boots and the emulator's architecture list.

Acceptance: D1's new gate check passes; D2's test passes without a
retry 20 times running under a full gate's load; D3's findings fixed or
listed here as not bugs; §1 and the README true.

### M23 — More SoCs, and fuzzing on them (proposed 2026-11-24)

The target is firmware reverse engineering (the M6 re-plan). The chips
people actually pull firmware from are Espressif's, and fuzzing today is
Cortex-M only.

- **ESP-1. The ESP32-C3's gaps** (M20's not-modelled list): the
  watchdogs' timers (and QEMU's reset landing on one), UART receive
  (so `--input`/M18's replay can drive a console app), GDMA, AES, SHA's
  DMA mode and SHA-512, RSA, HMAC and DS as the fork models them (TLS
  firmware uses them). Acceptance: an ESP-IDF example that uses mbedTLS
  hardware acceleration (e.g. `security/` or a self-test) prints the
  fork's console and agrees with its trace by fingerprint; a UART-echo
  example answers input recorded with M18 the same on both.
- **ESP-2. ESP32 (Xtensa LX6, two cores)** on Espressif's QEMU fork
  (`-M esp32`): the LX6 core configuration (windowed ABI, FPU, MAC16,
  the ESP32's options) on src/arch/xtensa's configurable core; the
  APP_CPU started as the fork does (DPORT), on M19's scheduler; the
  peripherals the C3 plugin already has, at the ESP32's addresses, where
  they are the same IP. Acceptance: ESP-IDF hello_world on the ESP32,
  console byte-identical to the fork's for two boots, trace by
  fingerprint across both cores.

  **ESP phases (2026-11-24).** The oracle is M20's: Espressif's QEMU fork
  esp-develop-9.2.2-20261109, now also built for xtensa-softmmu
  (build_esp32c3.sh's `build_qemu_target`, one target per build so the
  installed riscv32 binary stays as it was; the build may run on a tmpfs,
  WORK=), which has `-M esp32` and `-M esp32s3`; ESP-IDF v5.5.6 with its
  xtensa-esp-elf toolchain (esp-14.2.0_20260121, from tools.json) added
  for the ESP32. Each block is the fork's model reduced to its read and
  write callbacks, as M20's were.
  - **E1-1. Material.** Two ESP-IDF apps for the esp32c3 built by
    build_esp32c3.sh (reproducible, pinned by SHA-256): `crypto`, an
    app_main running mbedTLS's own self-tests (AES, SHA-1/256/512, MPI,
    RSA, GCM) with CONFIG_MBEDTLS_HARDWARE_{AES,SHA,MPI} (their defaults)
    so they run on the AES, SHA and RSA blocks and GDMA, then the HMAC
    peripheral (esp_hmac_calculate on an eFuse key the eFuse image burns,
    upstream's test vector) and DS (esp_ds_sign on that key's encrypted
    parameters); and ESP-IDF's `peripherals/uart/uart_echo` on UART0 at
    the console's pins. Acceptance: the fork runs both, twice the same.
  - **E1-2. UART receive.** The UART's RX FIFO, its status and
    interrupt bits (RXFIFO_FULL, RXFIFO_TOUT as the fork raises them)
    fed by `--input` and M18's recorded console input; the oracle feeds
    the same bytes to the fork's serial at the same virtual time.
    Acceptance: uart_echo answers recorded input the same on both.
  - **E1-3. The watchdogs' timers.** TIMG's MWDT and RTC_CNTL's RWDT
    counting as the fork's do (wdt_disable: they fire, to no effect), so
    every deadline the fork's clock can jump to exists here too.
    Acceptance: hello_world's two-boot console and trace unchanged.
  - **E1-4. GDMA and the hash/crypto blocks.** GDMA's channels and
    descriptor walk (esp_gdma.c: the AHB peripherals SHA and AES as
    peers), SHA's DMA mode (the C3 has no SHA-384/512: mbedTLS does
    those in software), AES (typical and DMA modes, the block modes the
    fork has), RSA (modular exponentiation, multiplication, modular
    multiplication on the fork's big-number code), HMAC (eFuse keys,
    upstream and downstream), DS. Acceptance: `crypto`'s console is the
    fork's byte for byte and its trace agrees by fingerprint.
  - **E1-5. Gate.** linux/esp32c3_crypto.py and esp32c3_echo.py
    (consoles; skipped without the images), kernel_check fingerprints.
  - **E2-1. Material and oracle.** firmware/build_esp32.sh (the
    xtensa-softmmu fork, its ROMs -- esp32-v3-rom.bin for the PRO_CPU and
    esp32-v3-rom-app.bin, the same ROM with its data pointers moved, for
    the APP_CPU; the toolchain; hello_world for the esp32, the eFuse image
    idf.py qemu writes) and tests/firmware/oracle_esp32.py (the fork as
    idf.py qemu runs it but without `-m 4M`'s PSRAM, which hello_world
    does not use; -icount shift=3,sleep=off; trace lines with the core).
    Acceptance: two runs of the fork give the same console and trace.
  - **E2-2. The LX6 core.** config.zig's `esp32` from the fork's
    core-esp32/core-isa.h: 64 physical registers, windows, loops, MAC16,
    booleans (BR and the boolean ops, branches on them), the FPU
    (coprocessor 0: f0-f15, FCR/FSR, the .S ops QEMU's fpu_helper.c
    computes, on the IR's softfloat), region protection, 32 interrupts in
    6 levels, PRID per core, CPENABLE 0xff out of reset, the static
    vector select between the two reset vectors.
  - **E2-3. The SoC.** machines/esp32.json; per-core memory (each core
    sees its own ROM at 0x40000000 and its DROM alias, RTC fast memory
    only on the PRO_CPU); DPORT (the APP_CPU's reset, stall and clock
    gate; the two flash caches' MMUs; the interrupt matrix for both cores;
    the cross-core interrupts), RTC_CNTL, UART, eFuse, SPI0/1 with the
    flash chip, TIMG, FRC timers, GPIO, RNG and SHA (the bootloader's
    image hash), the I/O catch-all with APB_CTRL's "QEMU" and date words.
  - **E2-4. Two cores.** The APP_CPU on M19's scheduler (`"cpus": 2`),
    started by DPORT as the fork does; per-core memory views switched with
    the running core.
  - **E2-5. Trace and gate.** linux/esp32_hello.py (two boots' console)
    and esp32-kernel (fingerprint of both cores' trace from reset), each
    exiting 2 without the images. Acceptance: ESP-2's.

  **ESP-1 done (2026-11-24).** E1-1 to E1-5. firmware/build_esp32c3.sh
  `apps` builds firmware/esp32c3/crypto (mbedTLS's md5, sha1, sha256,
  sha512, aes, gcm, mpi and rsa self-tests; HMAC on ESP-IDF's
  crypto_drivers vectors with the key burned into KEY5 by the app; DS
  encryption and signing on two of its 3072-bit cases, keys in KEY1-3) and
  ESP-IDF's uart_echo on UART0, both pinned by SHA-256 (two builds, the same
  bytes). plugins/esp32c3.lua gains gdma (the fork's descriptor walks:
  peripheral reads and writes, memory-to-memory; DRAM the only address
  space, as the fork's dma_as is), SHA's DMA mode, aes (the CPU block mode
  and the DMA block modes on a T-table AES, CTR's and IV_MEM's updates as
  the fork's), rsa, hmac and ds, the UART's receive side (the FIFO, its
  pointers in MEM_RX_STATUS, RXFIFO_FULL/TOUT with the fork's timeout and
  throttle timers) and the timer group's watchdog counter. The crypto
  app's console is the fork's byte for byte (linux/esp32c3_crypto.py,
  esp32c3-crypto in the gate, on the reference build: 400M instructions,
  20 s Release), and its trace from reset agrees with the fork's for all
  400M instructions, past "crypto: done" (compared line by line: 3.5 h for
  the fork's trace; the fingerprint is riscv/expected/
  esp32c3-crypto.kernel.sha1, its first 100M checked in the gate as
  esp32c3-crypto-kernel on the reference build); uart_echo answers a line sent once the app is up, its
  console the fork's but for the log timestamps (masked: on the fork the
  line arrives when QEMU's main loop hands it over), and a replay of the
  input recorded with --record-input gives the recording run's console
  exactly (linux/esp32c3_echo.py, esp32c3-echo). hello_world's two boots
  are unchanged. What the fork showed, and ladybug now does:
  esp_cpu_exec_interrupt takes nothing while no matrix line is asserted
  (ladybug took a plain `mip & mie` interrupt, e.g. a software-set SSIP),
  and whatever the RISC-V dispatcher picks becomes the lowest asserted
  line's cause and vector; an asserted line wakes WFI whatever mie
  (esp_cpu_has_work). The interrupt registers of GDMA take their channel
  as offset / 0x60, so only channel 0's are reachable (another channel's
  hits an assertion in the fork); a channel is found for a peripheral by
  PERI_SEL or by bit 21 of its LINK (OUT's START, on IN too); a channel's
  IN and OUT interrupts drive one matrix source, the last to change
  winning. HMAC does no padding of its own (the software's blocks go
  through as they are) and its result is QEMU's hmac_sha256_final's. DS
  resets HMAC, AES, SHA and RSA after using them. SHA-1's H_MEM words 5-6
  are its (zero) bit count after a START. The UART's receive timeout timer
  survives a reset. ladybug's console poll runs only while that interrupt
  is enabled (a receiving driver; the ROM enables RXFIFO_FULL alone): a
  host poll's timer, though no deadline of the machine's, still moved
  hello_world's clock (its systimer reads, 5.7M instructions in) -- not
  investigated further; it looks like the single-core idle warp stopping
  at it. Not modelled: SHA-384/512 (the C3 has none; mbedTLS does
  them in software), XTS-AES, the RTC watchdog (the fork has none on the
  C3), the watchdogs' non-disabled behaviour (interrupt and reset stages;
  the oracle runs with wdt_disable as idf.py qemu does), RX overflow
  (the fork's rx-overflow property is off), BLOCK0's per-bit write
  protection. Shared code: cpu.zig's esp32c3 branches (above); the Lua
  sandbox's `bignum` (src/emu/lua_bignum.zig: mul, mulm, powm on
  little-endian byte strings, for RSA and DS, which libgcrypt does in the
  fork and Lua could not within a callback's budget).

  **ESP-2 status (2026-11-28): E2-1..E2-5 in, acceptance not yet.**
  firmware/build_esp32.sh builds the fork's xtensa-softmmu and hello_world
  for the esp32 (pinned). The core is `config.esp32` (src/arch/xtensa:
  64 physical registers, booleans, the single-precision FPU with the
  DIV/SQRT/RECIP/RSQRT sequence ops and FCR/FSR, MUL32_HIGH, S32NB, the
  fork's reset values and PRIDs, ER operands); the address space has
  per-core regions (`"cores"` in the machine file: each CPU's ROM, RTC fast
  memory and flash-cache windows); the SoC blocks the cores need are in
  src/arch/xtensa/esp32.zig (DPORT with the cache MMU, RunStall and the
  APP_CPU's reset, the interrupt matrix for two CPUs, cross-core
  interrupts, RTC_CNTL with the CPU clock following it at run time,
  CCOUNT rebased); the devices are plugins/esp32.lua (SPI0-3 and the
  gd25q32, FRC, TIMG, eFuse, SHA, RNG, flash encryption, the unimplemented
  devices) with the UARTs and GPIO strap from plugins/esp32c3.lua; the two
  cores run on M19's round-robin scheduler, traced in the fork's arrival
  order. tests/firmware/oracle_esp32.py runs the fork with -seed 1 (its
  RNG is otherwise host entropy) and the fork's console is deterministic.

  What passes: xtensa/esp32_isa.py's t_fpu, t_core, t_clk and t_smp agree
  with the fork's -M esp32 -kernel trace for trace (200,000 instructions
  each); tools/xtensa_disas_diff.py --core esp32 agrees with ESP-IDF's
  objdump; hello_world boots twice on ladybug (through SW_CPU_RESET, both
  cores, 200M instructions, ~15 s ReleaseFast) and the console is the
  fork's 6313 bytes but for ten lines' timestamps (five per boot,
  spi_flash's three and main_task's two: ladybug ~100 ms ahead, e.g.
  "I (453) spi_flash" against the fork's "I (551)"); both cores' trace
  agrees with the fork's through line 55,068,609 (the APP_CPU's DPORT
  reset by the PRO_CPU and the turns after it included). The gate:
  esp32-hello (console, timestamps masked: --mask-times), esp32-kernel
  (fingerprint, 55M of the 100M recorded), esp32-isa, xtensa-esp32-disas.

  Not done: the byte-identical console and the trace through both boots.
  The first difference, at line 55,068,610, is one tick: the PRO_CPU's
  `wsr.ccount` at 0x400d1558 (the first instruction of its block) yields,
  and in the fork that yield costs no instruction's time there, where
  every other yield so far (t_clk, t_smp: CCOMPARE writes mid-block) costs
  one. The likely cause, from the fork's source: the yield is a TB of its
  own that runs after the write (XTENSA_TBFLAG_YIELD, counted by -icount),
  and something ends the turn before it runs, so its time lands in the
  core's next turn -- a kick from timer_mod finding a new head of the
  virtual clock is the candidate, but the CCOUNT write's new CCOMPARE
  deadlines are seconds away, so that is unconfirmed. Treating "first in
  its block" as the rule breaks t_smp; next is the fork's trace with
  timer events (-d or a gdb breakpoint on qemu_timer_notify_cb) at that
  point. Past it, the ~100 ms console drift is the schedule's, likely the
  same family (one rr kick period is 100 ms). Fork quirks found and kept:
  DPORT's CPU_PER_CONF is stored without reaching the clock; ATOMCTL 0x28
  out of reset makes S32C1I to DRAM a load/store error; FTOUI of a negative
  replaces the flags with invalid; SCALBN overflow raises OFC|IXC; the
  eFuse op timer is 100 ms (its comment says 10 ms); cache ops are illegal
  on the ESP32; a reset request lets the running core do two more
  instructions; a core let run starts a round whose first turn is one
  instruction short of the budget.

  ESP-3: the fork has -M esp32s3 (hw/xtensa/esp32s3.c, core-esp32s3, LX7)
  but the core needs the S3's TIE (translate_tie_esp32s3.c, ~6200 lines
  of vector ops) and its devices are closer to the C3's (GDMA, SYSTIMER,
  EXTMEM-style cache) than the ESP32's: not cheap, though config.esp32,
  the per-core regions and the scheduler carry over. Not started.
- **ESP-3. ESP32-S3** (LX7, two cores) if the fork's model exists in the
  pinned version and ESP-2 carried over cheaply; otherwise listed here.

  **ESP-3 design (2026-11-28).** The oracle is ESP-2's: the pinned fork's
  xtensa-softmmu build already has `-M esp32s3` (hw/xtensa/esp32s3.c,
  target/xtensa/core-esp32s3, its ROM pc-bios/esp32s3_rev0_rom.bin), so
  nothing is rebuilt; oracle_esp32.py gains `--machine esp32s3` (the same
  options, the S3's eFuse and timer-group device names). Phases:
  - **S3-1. The LX7 core.** config.zig's `esp32s3` from core-esp32s3's
    core-isa.h: the ESP32's options (the diff of the two headers) but no
    DFP accelerator (its F64 user registers and ops) and no EXPSTATE, plus
    LX7's SALT/SALTU and ERACCESS, its CONFIGIDs; 4-byte instructions
    (format_32, op0 14/15).
  - **S3-2. The TIE.** The decoder is generated, not written:
    tools/gen_xtensa_tie.py reads the fork's libisa tables
    (core-esp32s3/xtensa-modules.inc.c, Tensilica's generated decoder) and
    writes src/arch/xtensa/tie_esp32s3.zig -- the format decoder, the x24
    and format_32 slots' opcode decoders translated test for test from the
    C (so the first opcode libisa finds is the one found), every opcode's
    name, and for the 258 opcodes translate_tie_esp32s3.c gives semantics
    their visible operands (field, register file, in/out, an immediate's
    decoded value for each field value -- the operand decode functions
    compiled with the host's cc and tabulated) and their translator and
    parameters (tie_ops[]'s .translate and .par). On the S3 the decoder asks
    libisa first: what it does not decode is illegal, a TIE opcode is the
    TIE's, the rest goes to the hand-written core decoder. The semantics,
    src/arch/xtensa/tie.zig, are the fork's 66 helpers ported (their C
    integer arithmetic kept: truncations, signedness, the host's shift
    counts modulo the width) on a state laid out as CPUXtensaEsp32s3State,
    and lift.zig's `tieOp` follows the fork's 65 translators: the address
    arithmetic and the loads and stores as IR in the fork's order, the
    helpers as calls. Checked by tests/firmware/xtensa/esp32s3 (gen_tie_tests.py:
    every TIE opcode, three random cases each, the vector unit's state read
    back into a4 after each, against the fork's -M esp32s3 -kernel trace
    for trace) and the disassembler against ESP-IDF's xtensa-esp32s3-elf
    objdump.
  - **S3-3. The SoC.** src/arch/xtensa/esp32s3.zig (the interrupt matrix,
    RTC_CNTL, the resets and the fork's 20 ms hold of a core reset by the
    other), machines/esp32s3.json (per-core ROM copies, the fork's SRAM
    split, the cache windows), plugins/esp32s3.lua for what differs from
    the C3's IP (the cache's MMU, SYSTEM's offsets, the catch-all I/O) and
    plugins/esp32c3.lua's models where the S3's are the same.
  - **S3-4. hello_world.** firmware/build_esp32s3.sh (pinned), its console
    on both cores against the fork's, and both cores' trace by fingerprint
    (linux/esp32s3_hello.py, esp32s3-hello, esp32s3-kernel).

  **ESP-3 status (2026-11-28).**
  - *S3-1, S3-2 done.* config.esp32s3 and the TIE as designed. The
    generator's output is 4.6k lines (753 opcodes, 258 of them the TIE's,
    12 immediate tables); tie.zig is ~1.4k lines of helpers, lift.zig's
    tieOp ~450. tests/firmware/xtensa/esp32s3: t_smoke and t_tie0-4
    (774 cases, every TIE opcode three times, random Q registers with
    aliasing, immediates from each operand's own encodings, SAR 0-63,
    SAR_BYTE 0-15) agree with the fork's -M esp32s3 -kernel trace for all
    of them (5 x 200k instructions; each case reads Q0-Q7, both QACCs,
    ACCX, UA_STATE, SAR_BYTE, FFT_BIT_WIDTH, GPIO_OUT, the FR registers and
    the buffer words it may have stored back into a4). The disassembler
    agrees with xtensa-esp32s3-elf-objdump on 94k random instructions
    (182 TIE opcodes among them; the one line objdump decodes and ladybug
    does not is lddr32.p, which QEMU has no translator for either). Gate:
    esp32s3-isa, xtensa-esp32s3-disas (quick tier).
  - *S3-3.* machines/esp32s3.json, plugins/esp32s3.lua (io, regs,
    system, extmem, spi) and the C3's uart/gpio/efuse/timg/systimer/sha,
    esp32.lua's rng; esp32s3.zig (matrix, RTC_CNTL, resets, hold).
    hello_world boots on both cores, prints the fork's lines, counts down
    and restarts.
  - *S3-4.* What the fork's schedule turned out to be, found with gdb on
    its rr loop (icount_prepare_for_run, cpu_exit, qemu_cpu_kick: the
    budget of each turn, and what ended it): every qemu_cpu_kick on
    round-robin TCG is rr_kick_vcpu_thread, cpu_exit on all the vCPUs --
    for a bottom half scheduled under -icount (icount_notify_exit: the
    UARTs' qemu_chr_fe_accept_input on an RX FIFO reset, the cache MMU's
    blk_pread completing through the block layer's thread pool), for a timer
    armed as the new head (qemu_timer_notify_cb) and for a deadline due at
    the top of rr's loop (icount_handle_deadline's qemu_clock_notify). The
    running core takes its own exit request; every other core's stays set,
    so the round ends when it reaches the next, which starts a new round
    with a budget worked out afresh. That is `Smp.kick_all` (the S3
    frontend's `rr_kick_all`), Instance.notifyEventAll and Lua's
    `dev:notify_event("all")`. With it the two schedules (the fork's turns
    logged under gdb, ladybug's from a build printing them) are the same
    for the first 77 turns, 76.6M instructions. Then two more: a timer
    moved by timer_mod_ns kicks only when it becomes the list's head, and
    one armed for a time another already holds goes behind it (the
    systimer reprograms both comparators to one deadline on an INT_ENA
    write: Timers.dueBy, for kick_all machines); and the S3's timer groups
    have T1 (m_has_t1: the interrupt bits WDT | T1 | T0, `t1` on the C3's
    timg model). And esp32s3.zig's systemReset assumed core 0 was reset
    first: the session resets the secondaries first, so core 0's software
    reset was lost and the second boot never came.
  - *Result.* Both cores' trace is the fork's line for line for the whole
    first boot, 79.75M lines to the restart (esp32s3-kernel: 79M by
    fingerprint, tests/firmware/xtensa/expected/esp32s3-hello.kernel.sha1);
    the two-boot console is the fork's byte for byte, 6442 bytes with every
    timestamp (esp32s3-hello, no masking). The schedule after the restart
    is the fork's too (gdb: the same turns and budgets, and CCOUNT on core 0
    484930544 at 11623258608 ns on both), but the fork's recorded trace is
    not: it was recorded while the gate ran, and in that run QEMU's main
    loop carried the reset out before the vCPU thread went idle, so the
    9.89 ms warp to the next timer (icount sleep=off) never happened and
    core 0's first CCOUNT read differs by exactly that. So the fingerprint
    ends at the restart: past it the fork has two outcomes, and ladybug
    takes the usual one (the console's five of six).
  - *The fork's own repeatability.* Five of six recordings of the console
    are the same; the sixth, made while the host was loaded, has the second
    boot's first timestamp 5 ms earlier (6062 against 6067): QEMU's
    handling of the reset request on its main loop races the vCPU thread.
    tests/firmware/linux/expected/esp32s3-hello.qemu.console is the five's.
  - *Not done.* GDMA, AES, RSA, HMAC, DS and XTS-AES are not modelled
    (hello_world does not use them; their windows are the io model's
    registers), nor the S3's SHA modes beyond the C3's, PSRAM, or writes
    through the cache window. The TIE generator reads the fork's GPL-2.0+
    sources (core-esp32s3/xtensa-modules.inc.c, translate_tie_esp32s3.c)
    at build time of tie_esp32s3.zig, which is generated from them and
    carries their licence note; nothing of QEMU's is otherwise copied.
  - *Findings, outside ESP-3.* The ESP32's machine (ESP-2) has neither the
    UART kick nor kick-all scheduling, and its open trace difference at
    55M is a turn ending in the wrong place: plausibly the same family. Its
    traces are left as they are (the brief: the ESP32's and the C3's must
    not change); M25 MC-3's RISC-V and Arm SMP machines model
    qemu_cpu_kick as the running core's exit request alone, which the
    fork's rr loop contradicts -- worth rechecking against their timestamp
    drift (MC-3's "not found: what QEMU does differently next").
- **FZ-1. Fuzzing beyond Cortex-M.** `ladybug fuzz` (M10/M10f) runs on
  any frontend: the harness, coverage and MMIO models are made
  frontend-generic, with a target per family (A64 bare-metal, RV32,
  MIPS, Xtensa, the ESP32-C3). Acceptance: each finds a planted bug in a
  small test firmware within a fixed budget, deterministically by seed.

  **FZ-1 design (2026-11-24).** What is Cortex-M-only today is small:
  emu/fuzz.zig's `Cpu` is the M profile's, `prime` resets through
  `cpu.reset()` (the vector table), and `Session.fuzzer` refuses any
  other core. Everything else is already generic: coverage is the
  engine's per-block `visit` (emu/coverage.zig hashes the guest pc, any
  width), the snapshot is the address space's dirty pages, the devices'
  saved state and the core's `saveCore`/`restoreCore` (every frontend
  has them, for snapfiles), the `fuzz` unmapped policy and the per-site
  MMIO models live in the address space, their IR inference
  (emu/mmio_infer.zig) runs on the lifted IR every frontend emits, and
  injections write registers through each core's `regSink`. So:
  - **P1. A generic fuzzer.** `Fuzzer` keeps everything that is not the
    core (the map, the virgin map, the memory/device/model snapshot, the
    stats) and drives the core through `fuzz.Core`: a type-erased
    `(cpu, engine)` pair with a comptime-built vtable (`Core.of(Cpu,
    cpu, engine, boot)`: save/restore the core as bytes of its
    `Cpu.Core`, run, the clock, the coverage pointer, stop-at, request
    stop, flush). The reset before an `entry`/`pc`/`mmio` start point is
    a `boot` callback: the session passes its own `boot()` (the
    peripherals' cold reset, then every core's frontend `reset` at the
    image's entry) -- exactly what `ladybug emu --input` does before
    `reachStart`, so a find replays on every arch as it does on the M
    profile. `Session.fuzzer` builds the `Core` for whichever frontend
    the machine has (`inline else`, no per-arch arm); a machine with
    several cores is refused (FZ-2 or later: the SMP scheduler's state
    is not in the fuzz snapshot). `Outcome.of` is unchanged: the
    frontends' `stop_on_fault` stops are the same `Stop`s
    (unmapped_fetch, mem_fault, undefined_instruction) on every arch.
  - **P2. Determinism by seed.** `ladybug fuzz --seed N` (default the
    old fixed 0xfaceb00c, so a campaign without it is unchanged),
    `--stop-on-crash` (end at the first crashing exec, reporting its
    exec number), and the corpus read in name order (a directory's
    order is the filesystem's). Same seed, image and budget: the same
    crash input at the same exec, which the check asserts by running
    each campaign twice and comparing with the numbers it records.
  - **P3. Input delivery.** Three ways in, all already generic or made
    so, and the ones FZ-2 builds on: the `fuzz` unmapped policy (an
    unmodelled register reads the input: the bare-metal targets), the
    MMIO models (per-site; the targets' status poll infers a
    `bitextract` on each frontend's IR), injections (a declared buffer
    at a pc), and a UART fed from the input: the ESP32-C3 plugin's
    `"rx": "fuzz"` makes its UART0 receive FIFO take the next input
    byte whenever the firmware finds it empty (a STATUS or FIFO read),
    the input running out ending the run as it does elsewhere.
  - **P4. Targets.** tests/firmware/fuzz/arch/: one C source
    (target.c: a 48-byte packet read a byte at a time after a status
    poll, a two-byte magic, then a length checked against the packet
    and not the 16-byte buffer it is copied into, so a long one
    overwrites the function pointer after the buffer, which is then
    called) built for each family by its arch suite's toolchain
    (clang for A64, RV32, MIPS; Buildroot's gcc for Xtensa dc233c)
    and linked with that suite's start.S and runtime, and machine
    files beside it (the bare boards with `"unmapped": "fuzz"`). The
    ESP32-C3's is the same source as a second-stage bootloader image
    (esp_image.py: the ROM loads it from flash as it loads ESP-IDF's)
    on machines/esp32c3.json with UART0 fed from the input, the
    campaign starting at `main` after the mask ROM's boot.
  - **P5. The check.** tests/firmware/fuzz_check.py (percommit
    `fuzz`): each family's campaign with its seed and budget, twice,
    the crash input and exec count the same both times and the same as
    recorded; the MMIO-model campaign, whose models file must hold the
    inferred status model; the find replayed with `ladybug emu --input`
    to the same crash; and the Cortex-M parser campaign, whose numbers
    are recorded from before FZ-1.

  **Done (2026-11-24).** As designed, with these specifics. The seed
  corpus is one well-formed packet ("FZ", length 8; the bare targets'
  with the status word 1 before it): from a zero packet the two magic
  bytes take ~20k execs each at the Debug build's ~450 execs/s, too slow
  for the gate, and a valid packet whose length the fuzzer has to push
  past the buffer is the usual harness anyway. Budget 20,000 execs, 20,000
  instructions an input, `--stop-on-crash`:

  | family | machine | seed | crash at exec | replay (`emu --input`) |
  |---|---|---|---|---|
  | A64 | fz-a64 (virt, A53) | 1 | 1269 | unmapped-fetch 0xff00 |
  | RV32 | fz-rv32 (virt) | 2 | 2060 | unmapped-fetch 0x0 |
  | MIPS BE | fz-mips (Malta, 24Kc) | 3 | 1995 | unmapped-fetch 0x0 |
  | Xtensa dc233c | fz-xtensa (lx60) | 4 | 2573 | undefined-instruction at 0xfb00 (the pointer landed in RAM) |
  | ESP32-C3 | esp32c3.json, UART0 rx fuzz, from `main` | 5 | 1485 | unmapped-fetch 0xff01ff00 |

  Each twice, the same exec and crash input (SHA-1 recorded in
  fuzz_check.py), and the same on the Debug and the ReleaseFast build. The
  whole check takes ~1 s on ReleaseFast, ~1 min on Debug. Cortex-M,
  415beef's ReleaseFast against FZ-1's: parser 60k execs, P2IM PLC 20k with
  `--mmio-models` discovery (727 edges, 1 crash from 11 crashing execs),
  CNC 5k -- stats lines, queue and crash files identical (one tree hash),
  the PLC's discovered models file byte for byte. Under MMIO models the
  status poll (load, `& 1`, branch: one block) is inferred as a one-bit
  `bitextract` on A64's, RV32's, MIPS's and Xtensa's IR alike.
  `dev:fuzz_active()` is the Lua call the C3 UART needed: the mask ROM
  reads UART0's STATUS during the boot to `main`, where the input is still
  empty, and taking from it there ended the boot as input-exhausted.

  The gate (Debug against this commit's ReleaseFast): every check passes,
  `fuzz` 15 of 15 in 19 s. In a fresh worktree the first run's trace,
  trace-opt1, trace-defer, snapshot and instr differed on 8 runs because
  the reference traces were recorded before tests/firmware/plugins/build's
  .so files existed (the reference runs could not load them); with the
  cached reference deleted and rerun, 118 of 118 identical each, snapshot
  118 restore exactly, instr ok, python 55 passed (LADYBUG_PYTHON).

  Findings, not fixed (outside FZ-1):
  - M10f's inference calls a site `passthrough` when the loaded value is
    stored anywhere in the same block (its unit test stores it to another
    address on purpose). A receive-data register whose byte goes straight
    into a RAM buffer -- every UART receive loop, and target.c's data
    register on every arch -- is then modelled as returning the last write
    (0): the parser sees zeros and the models campaigns find nothing.
    Requiring the store to go back to the load's own address would fix it,
    but changes what Cortex-M campaigns discover; it is a decision for
    M10f's owner, with a Cortex-M rerun. *(Fixed in M27 AG-3: passthrough
    is a value stored back to its own register or kept whole; a byte or
    halfword stored elsewhere is data. Cortex-M reruns in
    tests/firmware/fuzz_check.py's CM_MODELS.)*
  - Multi-core machines are refused (`fuzz drives one core`): the fuzz
    snapshot holds one core, not M19's scheduler. FZ-2's ESP32 and SMP
    Linux need it.
  - The C3's machine file for fuzzing is made by fuzz_check.py from
    machines/esp32c3.json (UART0's `"rx": "fuzz"`, absolute paths), not
    committed, so it cannot drift from the real one; FZ-2 might want a
    machine-file override (`--set uart0.rx=fuzz`) instead.
- **FZ-2. Snapshot fuzzing of a booted system.** Fuzz from a snapshot:
  boot once (Linux to a shell, an ESP-IDF app to its main loop), take a
  snapshot at a chosen point, then run each input from the restored
  state with dirty-page reset (M7's snapshots). Inputs reach the guest
  through a declared buffer, a UART or an MMIO model. Acceptance: a
  planted bug in a Linux user-space program (RV32 or armv8) and one in
  an ESP-IDF app are found; executions per second reported by
  tests/firmware/bench.py.

  **FZ-2 design (2026-11-24).** Most of it exists: `emu --snapshot-at
  ... --snapshot-out F` writes a snapfile of the whole machine (memory,
  every device's state with the Lua plugins' `self`, their timers, the
  core), `fuzz --start snapshot:F` primes the fuzzer from it, and each
  exec restores dirty pages, devices, core and clock. What a booted
  system lacks is a way in, a way to tell a crash, and an end:
  under an OS a user program's fault is a signal, not a stop (page
  faults are normal, so the campaign runs with `--deliver-faults`), the
  input arrives on the console UART at the times the driver polls, and
  a program that has handled one packet blocks for the next rather than
  stopping. So:
  - **P1. The console as the input** (`fuzz --console-input`): each
    exec's input becomes the console receive stream (`console_in`, what
    a UART with `"rx": "console"` -- ns16550, PL011, the C3's -- takes
    in) instead of the fuzz stream; all of it there from the start, as
    `emu --console-in FILE` gives it, so `emu --start snapshot:F
    --console-in CRASH` replays a find.
  - **P2. Console markers** (src/emu/output_watch.zig): the guest's
    console output scanned for strings as it is written. `--crash-output
    S` (repeatable) makes an exec that prints S a crash (Linux's
    "unhandled signal" from show_unhandled_signals; ESP-IDF's "Guru
    Meditation"), `--end-output S` ends one that prints S as ok (the
    harness's prompt for the next input), and `emu --snapshot-at
    output=S` snapshots where S is first printed (block-granular: the
    next block boundary). The same `--crash-output`/`--end-output` on
    `emu`, so a replay ends where the exec did (exit 1 on a crash).
  - **P3. The snapshot, whole.** What an exec restores is what the
    snapfile holds for one core: the fuzz restore gains the engine's
    fault-loop fields and clears a stop request left by an exec that
    ended otherwise; the console stream and the marker state start over.
    Checked by running the find again from the snapfile in a fresh
    process: the same stop at the same instruction count as the exec in
    the campaign that found it (`fuzz` prints both), which a restore
    leaking state from earlier execs would break. Single core only, as
    FZ-1 (M19's scheduler is not in the fuzz snapshot).
  - **P4. An initrd for RISC-V Linux** (machine file `"initrd"`): the
    file at QEMU's address (riscv_load_initrd: the kernel plus half of
    RAM, at most 128 MiB) and /chosen's linux,initrd-start/-end added to
    the device tree as QEMU's -initrd does. The kernel unpacks it over
    its built-in initramfs, so a target program and an inittab that runs
    it go in without rebuilding Buildroot's image.
  - **P5. Targets.** Linux: tests/firmware/fuzz/linux/fztarget.c, FZ-1's
    parser as a static RV32 user program (no libc: raw syscalls, the
    console in raw mode), printing a prompt, reading a 48-byte packet,
    parsing it; mkcpio.py packs it with an inittab that runs it on the
    console after mounting /proc (newc, fixed owners and times: the same
    bytes every build). ESP-IDF: firmware/esp32c3/fuzz, an app_main
    that installs the UART0 driver and loops prompt, uart_read_bytes,
    parse (the same parser), built by build_esp32c3.sh apps and pinned
    by SHA-256. Both campaigns boot once to the first prompt, snapshot
    there, and end each exec at the next prompt.
  - **P6. Check and bench.** tests/firmware/fuzz_boot_check.py (percommit
    `fuzz-boot`, on the reference build -- a Linux boot is minutes on
    Debug): per target, the boot snapshot, the campaign twice with its
    seed (same crash exec and input as recorded), and the find replayed
    from the snapfile under `emu` to the same stop and instruction
    count; exit 2 without the images. bench.py `--fuzz` reports each
    campaign's execs per second.

  **Done (2026-11-24).** As designed. The Linux image is
  build_riscv32.sh's, unchanged: the initrd (2.5 KiB: target.c built with
  clang `-DFZ_LINUX`, 398 bytes of code, and the inittab) is unpacked over
  its initramfs, and the boot reaches the target's prompt in 530,533,350
  instructions (11 s ReleaseFast, 58 s Debug; the snapfile, 10,094 pages,
  the same bytes from both builds). An exec is then ~190k instructions:
  the 16550's console poll hands the packet in, the 8250 driver and the
  tty pass it to the program, which parses it and prompts again -- or
  jumps through the overwritten pointer, and the kernel's
  "fztarget[47]: unhandled signal 11" ends it as a crash. The ESP-IDF app
  (77f9790a..., two builds the same) reaches its prompt in 2,592,807
  instructions; an exec is ~4-5k (UART0's poll, the driver's ISR and ring
  buffer, the task woken), and the wild call's fetch stops it under
  `stop_on_fault` as FZ-1's C3 target does. Seed packet FZ-1's ("FZ",
  length 8, 48 bytes), `--stop-on-crash`:

  | target | seed | boot (insns) | crash at exec | exec (insns) | stop | execs/s Release (Debug) |
  |---|---|---|---|---|---|---|
  | RV32 Linux user program | 1 | 530,533,350 | 215 | 189,519 | crash-output "unhandled signal" | 128 (23) |
  | ESP-IDF app, ESP32-C3 | 2 | 2,592,807 | 440 | 4,034 | unmapped-fetch 0x0 | 2,054 (460) |

  (execs/s: bench.py --fuzz, 1,000 and 20,000 execs from the boot
  snapshot, median of 3 on ReleaseFast; Debug from the check.) Each
  campaign twice gives the same exec, instructions, stop and input, on
  Debug and ReleaseFast alike; the find replayed in a fresh process from
  the snapfile stops the same way after exactly the same instructions
  (530,722,869 = the boot's 530,533,350 + the exec's 189,519), so the
  214 (439) execs before it left nothing behind
  in the restored state: memory, the Lua 16550's FIFO and timers, the
  C3 UART's and the driver's state, the PLIC and the engine's clock and
  fault-loop detector. fuzz_boot_check.py (percommit `fuzz-boot`) runs
  both in 88 s on Debug.

  The gate (Debug against this commit's ReleaseFast, a fresh worktree):
  0 failed, 0 skipped in 28 min -- `fuzz` 15 of 15 (FZ-1's numbers and
  the Cortex-M parser campaign unchanged by the fuzz restore's new
  fields), `fuzz-boot` 2 of 2 in 101 s, trace 117 identical, snapshot
  117 restore exactly, snapboot 6 identical, python 55 passed.

  Findings, not fixed:
  - Snapfile provenance hashes the machine file, image and plugins, not
    the files a machine file names besides them (`bios`, `dtb`, now
    `initrd`): a snapfile restored after one of those changed is not
    refused. The check takes its snapshot fresh each run.
  - Linux execs cost ~190k instructions, most of it the kernel's console
    and tty path; at RV32 Linux's ~25-45 MIPS that is the rate. A
    coverage filter (the target's pages only) would keep the kernel's
    interrupt-timing edges out of the map; the queue stayed small here
    (5 finds) without one.
  - Still single-core (FZ-1's limit), and M10f's `passthrough` inference
    is untouched: neither was needed.

### M24 — RISC-V for real-world binaries (proposed 2026-11-24)

§4's M13 "not in scope" list, now that RV64 exists: what compilers emit
and distributions ship.

- **RVF-1. F and D**, on QEMU's softfloat semantics (NaN boxing, the
  fflags, rounding modes, fcvt's saturation), with mstatus.FS dirty
  tracking; lifted through the IR's float ops as A64's and x86's are.
  The disassembler and the fuzz differ grow them.
- **RVF-2. Zba, Zbb, Zbs** (and Zicond, Zicntr) as QEMU's rv64 enables
  them by default.
- **RVF-3. An RV64GC Linux**: build_riscv64.sh with a hard-float
  userland, booting to a shell with its console QEMU's, fingerprinted;
  the arch suites gain t_fp and t_bitmanip tests.
- **RVF-4. H (hypervisor)**, if the above lands cleanly: two-stage
  translation, VS/VU modes, the h* CSRs; acceptance a KVM-in-guest boot
  of a nested kernel. V (vector) stays out of scope, unless asked.

Acceptance: RVF-1..3 -- the RV64 suite and fuzz differ cover F/D/B with
0 differing; the RV64GC Linux console identical to QEMU's.

**Design (2026-11-24).** The oracle is QEMU 11.1.1's target/riscv
(trans_rvf/rvd/rvb.c.inc, fpu_helper.c, csr.c) and fpu/softfloat on the
float_status RISC-V sets up; read from its source, confirmed by tests.

- **New harts, the old ones untouched.** The pinned `rv32`/`rv64` harts
  (oracle_riscv.py's CPU strings with F, D and B off) stay as they are,
  so every existing trace, console and fingerprint stays. New models
  `rv32gc` and `rv64gc` are QEMU's default rv32/rv64 less what ladybug
  does not model (H, Zfa, Zicbo*, Zawrs, Sstc, Svadu, Sv57) plus
  Zicond (not a QEMU default; turned on): misa ACDFIMSU, F, D, Zba,
  Zbb, Zbc, Zbs, Zicond, Zicntr, Zihpm. oracle_riscv.py gets `GC_CPU`
  and `GC_CPU64` for them. A machine file names one with `"cpu"`; its
  `"arch"` may say `rv32gc`/`rv64gc`. The ESP32-C3 stays RV32IMC: F/D
  encodings illegal, as the fork's FS-off mstatus makes them.
- **State.** f0-f31 are 64-bit IR globals (FLEN 64 on both XLENs, as
  QEMU's virt harts have D); fflags is an i32 global in RISC-V's bit
  layout; frm lives with the CSRs. mstatus.FS is writable on an F hart;
  SD reads as FS == Dirty (QEMU's add_status_sd); sstatus shows both.
- **The block key.** As QEMU's TB flags carry FS and its translator
  caches frm: the mode word gains FS (bits 3:2) and frm (6:4). FS Off
  makes every F/D instruction (and fflags/frm/fcsr) illegal at decode;
  frm is known at translation, so a dynamic rounding mode is a constant
  -- an invalid one (5-7), or a static rm of 5 or 6, raises the illegal
  instruction QEMU's set_rounding_mode helper raises, at run time (so
  the clock does not count it, as a CSR's refusal). frm and FS change
  only through CSR writes, which end the block, and through FP
  instructions marking FS dirty, which the next block's key sees.
- **Dirty tracking** as QEMU's: an instruction that writes an FP
  register marks FS dirty after it (once per block while the key says
  not dirty, `HelperId.fs_dirty`); FEQ/FLT/FLE and FCVT to an integer
  mark it only when they raise a flag fflags did not have
  (riscv_cpu_check_fflags); writes to fflags/frm/fcsr mark it.
- **The arithmetic** through the IR's FP ops, as A64 lifts them, with
  `FpAttr.rv` asking for the RISC-V flavour of the softfloat (additive:
  ARM's paths unchanged): the default-NaN mode (QEMU's
  set_default_nan_mode(1): every NaN result is canonical), tininess
  after rounding, the rounding mode from `FpAttr.round` (RMM = ties
  away, for arithmetic too), FCVT to an integer giving the largest value
  for a NaN (QEMU's parts_float_to_sint/uint), and FMIN/FMAX as IEEE
  754-2019 minimumNumber/maximumNumber (priv 1.11+). The flags come back
  in FPSCR's layout and are turned around into fflags' (rbit, shift).
  FMSUB/FNMSUB/FNMADD negate operands before the fused op, as QEMU's
  negate_c/negate_product flags do. NaN boxing: a single operand that
  is not boxed reads as the canonical NaN (check_nanbox_s); results are
  boxed; FSGNJ* keep the box of rs1/rs2 as QEMU's deposit does; FMV.X.W
  and FSW take the low word as it is. FCLASS is a pure helper.
- **B and Zicond** as IR integer ops (clz/ctz/ctpop, rotl/rotr, bswap,
  andc/orc, movcond); ORC.B and CLMUL/CLMULH/CLMULR as pure helpers.
- **Trace.** A machine file's `"fpu"` adds the F state to each trace
  line (`fflags frm fcsr f0-f31`, QEMU's `-d cpu,fpu` dump);
  oracle_riscv.py --fpu converts QEMU's. Without it the line is as
  before.
- **Checks.** tools/riscv_disas_diff.py: F/D against capstone; what
  capstone 5 does not decode (B, Zicond, some rm forms) against LLVM's
  llvm-objdump. tools/riscv_fuzz_diff.py can only use unicorn (QEMU
  5.0) for the integer ISA; it gains `--oracle qemu` (QEMU 11 with the
  gc hart, `-d cpu,fpu`), and `--fp` and `--bitmanip` program kinds
  (random F/D/B words over edge-value registers, FS on, every rounding
  mode), compared after every instruction, FP state included.
- **Tests.** tests/firmware/riscv's t_fp (F and D at both XLENs: every
  op, flags, rounding modes, NaN boxing, FS Off and dirty, invalid rm)
  and t_bitmanip (Zba/Zbb/Zbc/Zbs/Zicond), built -march=..gc_zb.., run
  on riscv(64)-virt-bare-gc.json against QEMU with the gc CPU, the trace
  with the F state.
- **RVF-3.** firmware/build_riscv64gc.sh: build_riscv64.sh's Buildroot
  for rv64gc/lp64d (the tree on a tmpfs), an overlay init script doing
  double arithmetic in busybox awk; machines/riscv64gc-virt-linux.json
  with QEMU's DTB for the gc hart (riscv,isa lists F, D, Zb*: the
  kernel patches in its Zbb string functions); the kernel check's
  fingerprint of the first 20M instructions and the console to the
  shell prompt, against QEMU.

**Results (2026-11-27).** RVF-1, RVF-2 and RVF-3 done (RVF-4 since: see
its results below); RVF-4 (H) not done then -- left for a milestone of its own (two-stage translation, VS/VU,
the h* CSRs and a nested kernel are bigger than what remained), and V
stays out.

- **RVF-1/2.** t_fp and t_bitmanip at both XLENs: UART QEMU's, and the
  trace with the F state identical for 300000 instructions (t_bitmanip on
  RV32 runs 138467 to its end) -- arch-riscv and arch-riscv64 run them.
  riscv_disas_diff.py --gc, 60000 words: RV32 39902 match, 0 differ (831
  capstone-only words: RV32's shifts by 32-63, the x0 hints, as before);
  RV64 39916 match, 0 differ; ~5200 a run judged by llvm-objdump. The
  plain RV32/RV64 checks unchanged (0 differ). riscv_fuzz_diff.py
  --oracle qemu --fp --bitmanip: 0 programs differing (first runs: 20 x
  60 instructions at each XLEN; the gate's 30 per XLEN).
- **RVF-3.** firmware/build_riscv64gc.sh builds in ~35 min on tmpfs;
  OpenSBI comes out byte for byte build_riscv64.sh's (the ABI does not
  reach it). The console to the shell -- the awk lines, every timestamp
  -- is QEMU's byte for byte on the first boot (riscv64gc-virt.*.console);
  the first 20M instructions agree with QEMU's streamed trace line for
  line (percommit riscv64gc-kernel by fingerprint).
- **QEMU's ways, confirmed by tests:** FS goes Dirty after FEQ/FLT/FLE or
  FCVT-to-int only when a flag new to fflags is raised, so an inexact
  FCVT with NX already set leaves Clean; FSFLAGS/FSRM/CSRW to the F CSRs
  dirty; FSW, FMV.X.W, FCLASS do not. A refused rounding mode is raised
  by a run-time helper (the clock does not count it). Exact conversions
  (FCVT.D.S/W/WU) still check rm. Capstone 5 decodes FCVT.D.S/W/WU only
  with rm 000 and none of B or Zicond; LLVM 23 prints the others with
  `, dyn` etc. Buildroot's busybox awk has no libm (the init script's
  roots and series are by hand).
- **Gate** (Debug vs a ReleaseFast reference, fc85e14+): 0 failed, 0
  skipped; arch riscv 17/17, riscv64 19/19; riscv(64)-gc-fuzz 30
  programs each, 0 differing; riscv64gc-kernel 20M agree; every existing
  trace, fingerprint and console unchanged.
- **Not done:** H (RVF-4); Zfa, Zfh, Zicbo*, Zawrs, Sstc, Svadu stay off
  on the gc harts; the GDB stub has no F registers; no 32-bit (rv32gc)
  Linux image -- the RV32 gc hart is covered by the arch suite, the disas
  check and the fuzz differ only.

**RVF-4 design (2026-11-28).** The oracle is QEMU 11.1.1's target/riscv
with `-cpu rv64,h=on` (oracle_riscv.py's `H_CPU64`: GC_CPU64 with h=on;
the device tree's ISA string gains only `h`, no Smstateen, no AIA).

- **A new hart, the others untouched.** Model `rv64gch` (misa A C D F H I
  M S U, 0x80000000001411ad): `lift.Options.h` decodes HLV/HLVX/HSV and
  HFENCE (illegal without it, as before); every H path in cpu.zig is behind
  `hasH()`, comptime false on RV32 (H is RV64-only here: no mstatush/
  htimedeltah/hedelegh), so the rv32/rv64/gc/ESP32-C3 harts run the code
  they ran. machines/riscv64-virt-bare-h.json names it.
- **State as QEMU keeps it** (`Csr.h`, `Hyp`): the h*/vs* CSRs, mtval2,
  mtinst, V, and riscv_cpu_swap_hypervisor_regs' model -- while V=1 the
  S-level registers (sstatus's bits of mstatus, stvec, sscratch, sepc,
  scause, stval, satp) hold the guest's and `*_hs` the hypervisor's;
  swapped on every change of V (traps, MRET with MPV, SRET with SPV).
  QEMU's guest_phys_fault_addr is a field too: cleared by each slow-path
  translation (its tlb_fill), set by a G-stage fault, and written to
  htval/mtval2 by *every* trap to HS/M, as QEMU does.
- **The block key** gains V (bit 7), and FS in it is min(mstatus.FS,
  mstatus_hs.FS) in V (QEMU's TB flags); fs_dirty marks both in V.
- **Translation** (walkH/translateH, a port of get_physical_address and
  riscv_cpu_tlb_fill): the VS stage (vsatp, or satp while V=1) with each
  table address through the G stage (Sv39x4/Sv48x4 from hgatp, every
  access a U-mode one, the root index two bits wider); MXR from the
  stage's status, vsstatus for MPRV+MPV, mstatus_hs over both in V; SUM
  from vsstatus for MPRV+MPV and HLV; A/D set by the walk except in a
  guest's VS stage, where henvcfg.ADUE (read-only 0 without Svadu) makes a
  clear A/D a page fault. Faults as raise_mmu_exception: guest-page faults
  20/21/23 (an instruction one only with V=1 -- HLVX's G-stage fault is a
  12), htval/mtval2 the GPA >> 2, a G-stage fault on a VS PTE `indirect`
  (htinst 0x3000), htinst/mtinst otherwise riscv_transformed_insn (its
  double shift of HLV's size included). The fast path's probe uses the same
  walk without writing.
- **Traps** (trapH: riscv_cpu_do_interrupt): M, HS or VS by medeleg/
  mideleg and hedeleg/hideleg; hstatus.SPV/SPVP/GVA; mstatus.MPV, and GVA
  set (never cleared) when V and tval != 0 -- illegal and virtual
  instruction traps included; VS interrupts as S ones. Interrupts without
  AIA (pendingInterruptH): M, then HS, then VS, each the lowest-numbered
  pending (riscv_cpu_pending_to_irq's ctz).
- **CSRs** (csrCheckH: riscv_csrrw_check): predicate then privilege; HS
  one above S; from V, S/H-level CSRs a virtual instruction (22), M's
  illegal; counters through hcounteren, satp through VTVM. QEMU's rmw CSRs
  (mie, mip, mideleg, sie, sip, hideleg, hie, hip, hvip, vsie, vsip) take
  (value, mask) as its `op`s do; the rest read-modify-write with the mask,
  none when it is zero. MPV/GVA are not writable through mstatus (QEMU 11's
  write_mstatus mask): V is entered by SRET with hstatus.SPV.
- **Instructions** (systemH, hHlv/hHsv): MRET/SRET/WFI/SFENCE.VMA/HFENCE
  with VTSR/VTW/VTVM; HLV/HLVX/HSV at SPVP through both stages (HLVX a
  fetch), misaligned ones as two translations.
- **Checks.** tests/firmware/riscv's t_hyp (CSRs, swap, VS/VU, virtual
  instructions, delegation, VS interrupts), t_hyp2 (the two stages) and
  t_hyp3 (F in V, WFI in VS, delegation chains, a guest's SSIP, Sv48x4)
  in the riscv64 suite against QEMU; tools/riscv_fuzz_diff.py `--hyp`;
  the KVM boot (linux/riscv_virt.py --h).

**RVF-4 results (2026-11-28).** Done: the H extension on the rv64gch hart,
phase 1 and phase 2.

- **The arch suite.** t_hyp, t_hyp2 and t_hyp3: UART QEMU's and every
  traced instruction QEMU's to the end -- 79974, 185258 and 57097 -- on
  riscv64-virt-bare-h.json against `-cpu H_CPU64`; the riscv64 suite
  22/22 (the other 19 unchanged).
- **The fuzz differ.** riscv_fuzz_diff.py --oracle qemu --hyp: programs
  of 80 random instructions/gadgets starting in M, HS, U, VS or VU, with
  delegation to HS and VS, both of the guest's stages, pages that fault
  in either; 0 programs differing in the gate's 30 (seed 1, 10570
  instructions compared) and seed 5's 30 once the findings below were in. A
  program whose vector the mode cannot fetch ends in a trap loop no
  instruction retires in: QEMU's log stops, ladybug says lockup, and the
  trace is compared to there.
- **KVM in the guest (phase 2).** firmware/build_riscv64h.sh (~15 min on
  tmpfs; pinned: OpenSBI is build_riscv64.sh's byte for byte, Image
  a9209091...) -- Linux 6.12.47 with KVM built in, kvmtool, and the
  kernel itself as the guest. The host finds H ("kvm [1]: hypervisor
  extension available", Sv48x4, 14 VMID bits), init boots the guest under
  lkvm (1 vCPU, 64 MiB, kvmtool's 8250), the guest prints its banner
  through earlycon and boots to its panic (no root file system), lkvm
  exits, the shell answers. The whole session -- 26049 bytes, every
  timestamp of host and guest -- is QEMU's byte for byte
  (linux/expected/riscv64h-virt.{qemu,ladybug}.console): 39 s on the
  ReleaseFast build, 5 s on QEMU.
- **QEMU's ways, confirmed by tests:** MPV and GVA are not writable
  through mstatus (QEMU 11's write_mstatus mask), so V is entered only by
  SRET with hstatus.SPV or a return from a trap that left V; GVA is set,
  never cleared, by any trap from V to M with a nonzero tval -- illegal and
  virtual-instruction traps included; hstatus keeps every bit written but
  HUKTE and HUPMM (VSXL reads 2), vsstatus every bit (OR-ed into mstatus
  on the swap), htinst ignores writes; hvip reads all of mip (QEMU's
  alias mask with hvien 0); htval/htinst are written by every trap to HS,
  a VS one too (htval 0); a guest's VS stage cannot set A or D (henvcfg.
  ADUE reads 0 without Svadu) -- a page fault -- while HS's HLV walk sets
  them; HLVX's G-stage fault outside V is an instruction page fault (12);
  riscv_transformed_insn shifts HLV's size twice. The interrupts of an H
  hart are taken lowest-numbered first (QEMU without AIA: ctz).
- **Found by the fuzz differ:** (1) the counters only agree on -icount
  time (the oracle runs QEMU with it); (2) htval and mtval2 report
  QEMU's guest_phys_fault_addr, which only tlb_fill clears -- so whether a
  trap reports a stale G-stage fault address depends on QEMU's softmmu TLB
  missing. The H hart models that TLB (`QTlb`: per mmu_idx, 256 entries
  direct-mapped, an 8-entry victim TLB, each page's prot with QEMU's
  write-after-D rule and PMP's; flushed where QEMU flushes: V changes,
  satp/vsatp/hgatp, the fences, PMP, MXR) and clears the field only on
  what would be a miss -- and a satp/vsatp/hgatp write that changes
  nothing flushes nothing (QEMU's legalize_xatp); (3) a random HLV address landing where QEMU's virt
  has a device (flash, PCIe, virtio) and the bare machine nothing: the
  differ now draws HLV/HSV bases from its own pages.
- **Gate:** arch-riscv64 22/22; riscv64-h-fuzz (30 programs, 0
  differing); riscv64h-kvm (the console, ReleaseFast); riscv64h-kernel
  (the first 20M instructions by fingerprint, recorded from QEMU's stream:
  ladybug agreed line for line). Full gate (Debug vs a ReleaseFast
  reference, 89 checks): 0 failed, 0 skipped after the last fix -- the
  first full run's two failures were riscv64-h-fuzz (the unchanged-satp
  flush, fixed) and esp32-isa's t_smp (an ESP32 two-core timing flake,
  untouched code; 4/4 alone), its skip riscv64h-kernel before its
  fingerprint; those and the RISC-V checks rerun: all pass.
- **Findings, other harts (not changed: their traces must stay):**
  without AIA QEMU 11 takes the lowest-numbered pending interrupt of a
  level (riscv_cpu_pending_to_irq's ctz), where the rv32/rv64/gc harts'
  IP.order takes MEIP before MSIP/MTIP and SEIP before SSIP/STIP -- the
  same only while one is pending at a time; QEMU's write_mstatus takes
  SXL and UXL from any value with the field nonzero (3 as 2), the other
  harts keep UXL for 3 and never write SXL; check_ret_from_m_mode's
  instruction access fault for an MRET below M with no PMP rule is every
  QEMU 11 hart's, not only the ESP32-C3's; a CSRRS/CSRRC whose rs1 holds 0
  writes nothing in QEMU (its write mask is the value), so e.g. `csrrs x0,
  fcsr, t0` with t0 = 0 leaves FS as it is, where the other harts write
  (and dirty); sie/sip of a non-H hart with VS bits in mideleg show them,
  QEMU's mask them with S|LOCAL.
- **Not done:** RV32 H (mstatush's MPV/GVA, htimedeltah, hedelegh; the
  hart is RV64's only); AIA (hvien, hvictl, hviprio, IMSIC guest files:
  GEILEN is 0, hgeie/hgeip read 0), Sstc's vstimecmp, Svadu's ADUE,
  Ssdbltrp, Smstateen -- all off in QEMU's rv64 with h=on as pinned; the
  model of QEMU's TLB is its default size (QEMU resizes it on real time,
  which no emulator can follow -- a long guest whose trap reads htval or
  mtval2 after a TLB-size-dependent miss may differ); HLV goes through the
  tables every time where QEMU's softmmu TLB may hold a stale entry until
  HFENCE (a guest that skips the fence sees different data); the GDB stub
  has no H CSRs; the guest Image in the initramfs is Buildroot's first
  kernel build (with the placeholder initramfs it boots far enough to
  panic on).

### M25 — Multiple cores and ARM, finished (proposed 2026-11-24)

M19's and M20's EL2/EL3 not-done lists.

- **MC-1. GICv3 redistributors for several CPUs**, so armsr armv8 on the
  GICv3 machine boots with two CPUs (today a GICv3 machine with
  `"cpus"` > 1 is refused).
- **MC-2. SMP on ARMv7-A** (armsr armv7, two CPUs) and **Xtensa** (if a
  QEMU board with two dc233c/lx-family cores exists to compare with).
  MIPS stays out: the Malta's CPS/CM and GIC are out of scope (M19).
- **MC-3. The turn end QEMU takes at OpenSBI's first UART RBR read**
  (M19's first difference): find what ends it in QEMU's rr loop and
  model it, so the two-hart RISC-V consoles are QEMU's to the timestamp.
- **MC-4. GICv2m** (virt's MSI frame): armsr's "Invalid MSI base SPI"
  goes away; with it the ARM consoles should come closer to QEMU's
  timestamps -- the remaining differences listed here.
- **EL-1. The GICv2 virtual interface (GICH/GICV)** and HCR_EL2's
  TVM/TRVM/TID traps: KVM inside the guest. Acceptance: the armsr armv8
  kernel with KVM enabled runs a nested guest kernel to its first
  console line, in step with QEMU.
- **EL-2. AArch32 at EL0** under an A64 kernel (32-bit user processes).
  Secure EL2 and separate Secure/Non-secure physical address spaces
  stay out unless asked.

**Design (2026-11-27).** Read from QEMU 11.1.1's source (hw/intc/
arm_gicv3*.c, arm_gicv2m.c, accel/tcg/tcg-accel-ops-rr.c, util/async.c,
chardev/char-fe.c, hw/char/serial.c and pl011.c). The phases in the
order they are done:

- **MC-1.** The GICv3 grows the GICv2's per-CPU shape (M19): one `Gic`
  per core with the redistributor (SGI/PPI state, ICC_* interface) its
  own and the distributor's SPI state kept the same in all (`share`,
  which on a GICv3 carries the SPIs' active bits and GICD_IROUTER as
  well -- QEMU's GICv3 keeps one active bit per SPI, unlike its GICv2).
  The redistributor region is one frame pair per core (0x20000 each, as
  `virt` lays them out), an access going to the frame's core, not the
  accessing one. GICR_TYPER is QEMU's: affinity in [63:32], CommonLPIAff
  1, Processor_Number the core's index, Last on the last frame (no PLPIS:
  ladybug has no ITS/LPIs, as on one core). An SPI goes to the core whose
  affinity GICD_IROUTER names (Interrupt_Routing_Mode ignored, as QEMU's
  gicv3_cache_target_cpustate does; no such core: to none); ICC_SGI1R/
  SGI0R/ASGI1R reach the cores the affinity and target list name, or all
  but the writer with IRM, and only when the SGI's group is the one the
  register generates (QEMU's gicv3_redist_send_sgi under DS=1: SGI1R
  group 1, SGI0R and ASGI1R group 0). machines/virt-a57-gicv3-linux-smp2
  .json with QEMU's `-M virt,gic-version=3 -smp 2` tree;
  armsr_armv8.py `--gic 3`; gate `a64-smp-gicv3-kernel` (20M lines'
  fingerprint, as a64-smp-kernel).
- **MC-4.** The GICv2m frame (`interrupt_controller.msi_base`, virt's
  0x08020000): MSI_TYPER (base SPI 80 = 32 + virt's 48, 64 SPIs),
  MSI_IIDR ('Q' << 20), the ID words zero, MSI_SETSPI_NS pulsing the SPI
  it names (qemu_irq_pulse). Every armsr armv8/armv7 virt machine file
  with a GICv2 gets it (QEMU's virt always has the frame with a GICv2).
- **MC-3.** QEMU ends the running vCPU's turn whenever a bottom half is
  scheduled under -icount: aio_bh_enqueue calls icount_notify_exit, which
  is qemu_cpu_kick(current_cpu) -- rr's cpu_exit, the TB ends after the
  instruction and rr moves to the next CPU with the exit request left set.
  qemu_notify_event schedules such a bottom half, and
  qemu_chr_fe_accept_input calls qemu_notify_event: every 16550 RBR read
  (FIFO on or off, outside loopback, DLAB clear) and every PL011 DR read
  does it. So OpenSBI's first RBR read ends hart 0's turn. Modelled as a
  device's `dev:notify_event()` (Lua; plugins' Instance.notifyEvent):
  the kick deadlineArmed already gives (M19), unconditional. Nothing in
  session.zig's scheduler changes.
- **MC-2.** SMP on the A32 (ARMv7-A) core as on A64: MPIDR, the banked
  GICv2, PSCI CPU_ON over HVC, WFE/YIELD ending the turn, TLBI's IS
  forms; machines/virt-a15-linux-smp2.json, armsr_armv7.py `--smp 2`.
  Xtensa: QEMU 11.1.1's xtfpga boards (lx60, lx200, ml605, kc705) take
  `-smp N` (max 32) with the MX interrupt distributor (hw/xtensa/
  mx_pic.c, on each core's ERI) and RunStall for the secondaries; sim
  and virt too, without the MX. Linux cannot use it on dc233c (Xtensa
  SMP needs XTENSA_VARIANT_CUSTOM with MX), so the comparison would be
  a bare-metal suite on lx60 -smp 2: the MX model, PRID per core, the
  static vector select. It waits for ESP-2, which brings the Xtensa
  cores to M19's scheduler (src/arch/xtensa, session.zig).
- **EL-2.** AArch32 at EL0 under an A64 EL1: PSTATE.nRW, SPSR.M[4],
  exceptions from AArch32 EL0 to AArch64 EL1 (ESR's AArch32 classes, the
  register mapping x0-x14 = r0-r14 for EL0's view), ERET to AArch32,
  the A32/T32 decoders driven from the A64 core. Checked with a 32-bit
  static binary on armsr armv8 against QEMU.
- **EL-1.** GICH/GICV (the GICv2 virtualization extensions: list
  registers, maintenance interrupt PPI 25, the virtual CPU interface),
  HCR_EL2.TVM/TRVM/TID* traps with EC 0x18's ISS; acceptance a nested
  kernel's first console line under KVM in the guest, in step with
  QEMU. Last; if time runs out, left here as not done.

**Done (2026-11-28): MC-1, MC-4, MC-3, MC-2.** EL-2 and EL-1 not done
(below). Consoles are compared with tests/firmware/linux/expected's QEMU
transcripts, timestamps stripped for the text and then line by line for
the timestamps of the lines both have.

- *MC-1* as designed (a/gic.zig `createV3(.., cpus)`, `redistOf`,
  `redistTyper`, `iccSgi(v, g1)`). Found on the way: QEMU's
  id_aa64pfr0_read sets ID_AA64PFR0.GIC (and ID_PFR1.GIC) with a GICv3,
  which ladybug did not: Linux's "CPU features: detected: GIC system
  register CPU interface" now prints, single core too; GICD_TYPER gains
  A3V and No1N (QEMU's). machines/virt-a57-gicv3-linux-smp2.json (QEMU's
  `virt,gic-version=3 -smp 2` tree, expected/
  armsr-armv8-virt-gicv3-smp2.dts) boots to a shell: "GICv3: CPU1: found
  redistributor 1 region 0:0x00000000080c0000", /proc/cpuinfo 2. Against
  QEMU's -icount shift=4 console (expected/armsr-armv8-gicv3-smp2.*):
  timestamps equal on 56 of 160 common lines, the first different at
  QEMU's line 63 (Mount-cache, 2 us). What remains is the ITS: QEMU's
  virt,gic-version=3 has one (GICD_TYPER.LPIS, its own MMIO frame and
  command queue, the LPI property and pending tables in guest memory),
  and Linux allocates its tables and creates the MSI domains; ladybug has
  no ITS, so Linux says "its@8080000: unable to locate ITS domain" three
  times instead, and the 28K Memory-line difference all armsr boots have.
  Gate: a64-smp-gicv3-kernel (20M lines, ladybug's own as M19's), snapboot
  armv8-gicv3-smp2.
- *MC-4* as designed (a/gic.zig `addV2m`, `"msi_base"` on all nine virt
  GICv2 machine files). "GICv2m: range[mem 0x08020000-0x08020fff],
  SPI[80:143]" is QEMU's line now, on armv8 and armv7, one core or two.
  armsr armv8 with two CPUs (the -icount shift=4 machine): timestamps
  equal on 53 of 154 common lines (50 before), the first different moves
  from QEMU's line 53 (Mount-cache) to 55 ("/cpus/cpu-map: empty cluster",
  1 us early). The remaining differences, all the same on one core: the
  Memory line (28K more reserved on QEMU), the PL061 GPIO at 0x09030000,
  the PCIe host (gpex: ECAM, "pci 0000:00:00.0: [1b36:0008]"), the 32
  empty virtio-mmio slots (QEMU's answer magic "virt", version 2, device
  0; ladybug's read 0: "Wrong magic value"), none of which ladybug models;
  past the shell prompt the consoles part on kmodloader timing.
- *MC-3* as designed: `dev:notify_event()` (device.zig
  `Instance.notifyEvent`), called by ns16550.lua's RBR read and uart.lua's
  PL011 DR read. No scheduler change: a notify is `deadlineArmed` at
  clock 0, the kick M19 already had. ladybug's hart 0 now ends its first
  turn after instruction 905532 (OpenSBI's first RBR read), and hart 1
  runs its reset ROM and 416 instructions of OpenSBI before hart 0 goes on
  at 905948 (pc 80012838) -- what M19's -d exec trace showed QEMU doing.
  The consoles' first timestamp difference does not move: RV32 still at
  QEMU's line 120 (ASID allocator, 1 us; 59 of 151 timestamps equal, 61
  before), RV64 at line 133 (72 of 189, unchanged). Not found: what QEMU
  does differently next. QEMU's own -smp 2 boot is not repeatable either:
  of three runs of riscv_virt.py --smp 2 on QEMU 11.1.1 two reproduced the
  reference console exactly and one differed from line 129. A turn-list
  TCG plugin (an insn callback logging vCPU changes) was tried and given
  up: under rr its vCPU index flips inside one core's code (OpenSBI's
  function at 80004684, which ladybug shows hart 0 calling), and its own
  slowness changes QEMU's start-up race (resume_all_vcpus's qemu_cpu_kick
  from the main thread landing after 3 of hart 0's instructions in half
  the runs).
- *MC-2*: the A32 core (a/cpu.zig) on M19's scheduler: `Config.index/
  cpus`, `Peers`, `createSecondary` with a banked GICv2, MPIDR
  0x80000000 | index (QEMU's Cortex-A15: the MP format bit, U clear --
  single core too, where ladybug read 0 and Linux's SMP_ON_UP patched the
  kernel to uniprocessor; QEMU's does not), PSCI CPU_ON (queued, carried
  out at the round's top: SVC mode, Thumb by bit 0, r0 the context),
  CPU_OFF, AFFINITY_INFO, a powered-off state no interrupt wakes,
  `hasWork`, `bindSpace`, the TLB maintenance's Inner Shareable forms
  (c8, CRm 3) on every core, WFE and YIELD ending the turn (the shared
  lifter's `Target.smp` and `HelperId.yield`). Found on the way: PLDW (the
  Multiprocessing Extensions' A32 preload for write), which Linux's SMP
  alternatives use once MPIDR says MP, was UNDEFINED in the A32 decoder;
  it is a PLD now. machines/virt-a15-linux-smp2.json (QEMU's -smp 2 tree,
  expected/armsr-armv7-virt-smp2.dts); armsr_armv7.py `--smp 2`.
  It boots to a shell: "CPU1: thread -1, cpu 1, socket 0, mpidr
  80000001", "SMP: Total of 2 processors activated (250.00 BogoMIPS)",
  /proc/cpuinfo 2. Its text against QEMU's -smp 2 boot (expected/
  armsr-armv7-smp2.*) differs only where the one-core boot's does (the
  Memory line, PL061, PCIe, virtio-mmio, kmodloader); the timestamps are
  not comparable (no exact time on A32, and QEMU's armv7 runs on host
  time). The one-core armv7 console with QEMU's MPIDR: 11 of QEMU's lines
  missing from ladybug's (14 before). The v7a, a32, v6m and v8m suites
  still match QEMU's traces (18/18, 6/6, 4/4, 4/4). Gate: a32-smp-kernel
  (20M lines, ladybug's own), snapboot armv7-smp2.
  Xtensa: see the design above; not done here.

*Not done.* **EL-2** (AArch32 at EL0 under an A64 kernel) and **EL-1**
(GICH/GICV, HCR_EL2.TVM/TRVM/TID traps, KVM in the guest): not started,
each larger than the four phases above together. What EL-2 needs, as
read: the A64 core running the shared A32/T32 lifter with a `Layout` over
its own state (r0-r14 as x0-x14, NZCV, D0-D31 over V0-V15's halves),
PSTATE.nRW in the block key, the helpers an A32 EL0 calls (SVC as EC
0x11, the CP15 user registers TPIDRURW/TPIDRURO and their EC 0x03/0x04
traps, UNDEFINED as EC 0), exceptions from AArch32 EL0 to AArch64 EL1
(ELR the A32 pc, SPSR with M[4], T and IT) and ERET back, aborts with the
AArch32 ISS, the AArch64 EL1&0 regime translating 32-bit VAs; acceptance
needs a 32-bit static binary typed into the armsr armv8 shell (the
initramfs is in the Image). EL-1 needs, beyond M20's EL2: the GICv2
virtualization extension (GICH list registers, the maintenance interrupt,
GICV as a CPU interface over them, the virtual timer's EL2 view), the
TVM/TRVM/TID* traps with EC 0x18's ISS (the lifter's helpers are not
given the register number), and a kernel built with KVM plus a nested
guest image. Also not done: the GICv3 ITS (MC-1's remaining difference),
QEMU's virt devices ladybug lacks (PL061, gpex, virtio-mmio's empty
slots), exact time on the A32 core (so armsr armv7 two-CPU timestamps
are not comparable with QEMU's -icount), Xtensa SMP (after ESP-2), and
D3's two findings: QEMU's GICv2 keeps an SPI's pending bit per target
CPU and ladybug's is shared, and QEMU's PLIC leaves a claimed source with
its line high un-pended until completion while ladybug re-pends it at
the claim. Neither was needed by these phases (Linux's GIC driver
targets each SPI at one CPU, so the per-CPU pending bit should not show
in its boots; the PLIC one was not chased with the RV32 difference
unexplained), so both stay open.

**EL-2, design (2026-11-28).** Read from QEMU 11.1.1 (target/arm/
helper.c's arm_cpu_do_interrupt_aarch64, aarch64_sync_32_to_64/64_to_32,
cpsr_read/cpsr_write; tcg/helper-a64.c's exception_return; tcg/
translate.c's do_coproc_insn and the User-mode UNDEFs; syndrome.h).

- *State.* The A64 core's `State` grows, at its end (A64's offsets stay
  put): `aa32` (PSTATE.nRW), `cpsr_ctl` (M, T, E, IL), `itstate`, `qf`,
  `ge` and `fpscr`. The shared A32/T32 lifter runs on it through a
  `Layout` with two new fields: `stride` 8 (r0-r14 are the low words of
  x0-x14) and `pc` (r15 is the low word of the PC). D0-D31 are V0-V15's
  halves already (S<n> at v + 4n). No copy on the way in: QEMU's
  sync_64_to_32 is what the layout is; on the way out (any exception from
  AArch32) x0-x30 are truncated to 32 bits -- QEMU's sync_32_to_64 gives
  x15-x30 from the banked registers, which are what sync_64_to_32 left,
  truncated, and EL0 cannot change -- and FPSCR goes back into FPSR/FPCR.
- *Key.* `lift.MODE_AA32` (bit 16) over the A32/T32 lifter's own mode
  word (ITSTATE, Thumb, FP-ready, BE); `MODE_AA32_IL` for PSTATE.IL. The
  engine's live state at every exit gains the three words `mode` reads.
- *Helpers.* The A32 lifter's calls are moved past A64's table (one
  combined table), and the core's AArch32 helpers implement them: SVC (EC
  0x11, imm16, IL clear for 16-bit), BKPT (EC 0x38), UNDEFINED (EC 0,
  syn_uncategorized: IL always set) for what User mode may not do (SPSR,
  exception returns, LDM/STM ^, SRS/RFE, HVC, CP15 registers EL0 has no
  access to), WFI trapped by nTWI/HCR/SCR (EC 0x01, AArch32 syndrome),
  CP15 at EL0 mapped onto the AArch64 registers (TPIDRURW/URO, the timer's,
  the CP15 barriers) with the timer traps as EC 0x03/0x04, VFP/NEON with
  the EC 0x07 trap, FPSCR only at EL0 (VMRS/VMSR of anything else
  UNDEFINED, as QEMU). An exception at the instruction must have the
  instruction's own ITSTATE in SPSR, which the state no longer holds (the
  lifter writes the next one right after `insn_start`): a post-pass
  appends it (and the pc, where the call has none) to the calls that can
  raise one. SVC's and a trapped WFI's SPSR take ITSTATE after the
  instruction, as QEMU's do.
- *Exceptions.* From AArch32 EL0 to EL1 at VBAR + 0x600 (EL2: HCR_EL2.RW
  picks 0x400/0x600; EL3 SCR_EL3.RW); SPSR is the CPSR (QEMU's
  cpsr_read_for_spsr_elx). ERET with SPSR.M = 0x10: legal on a core whose
  ID_AA64PFR0.EL0 is 2; the CPSR from SPSR (A/I/F into DAIF, D kept), PC
  from ELR with bit 0 (T) or bits 1:0 cleared, SP_EL0 current. Aborts:
  taken to EL1 they carry no ISV (QEMU's merge_syn_data_abort), so the
  AArch32 abort syndrome is A64's.
- *Trace.* After an instruction that leaves the core in AArch32 the line
  is QEMU's AArch32 dump: `pc r0..r12 sp lr cpsr` (oracle_a64.py parses
  QEMU's R00=..PSR= dumps into the same).
- *Checks.* arch/a64 t_aa32: an AArch64 EL1 harness ERETs to an A32/T32
  program (aa32_user.S, assembled for ARMv7-A and included as a blob)
  that runs ALU, multiply/divide, MSR/MRS APSR, SVC from both states, the
  thread ID registers, a Data Abort, UNDEFINEDs (one in an IT block),
  VFP, NEON, SETEND, the exclusives, an SVC in an IT block, BKPT, a
  trapped WFI and Thumb-2; run_arch compares it with QEMU, trace and UART.
  Linux: the armsr armv8 OpenWrt Image has no CONFIG_COMPAT (no [vectors],
  [sigpage] or armv8l; a 32-bit program gets ENOEXEC), so
  firmware/build_arm64.sh builds one -- Buildroot 2025.11.3 (pinned),
  Linux 6.12.47, build_tfa.sh's small virt configuration less OP-TEE,
  with COMPAT (and KVM, for EL-1) -- booted on virt-a57-linux.json as
  armsr_armv8.py boots OpenWrt's; linux/arm64_aa32.py types a 32-bit
  static program (linux/compat32/hello32.S) into its shell and compares
  console and the process's AArch32 instructions with QEMU's (gate
  `a64-aa32-linux`).

**Done (2026-11-28): EL-2**, as designed. t_aa32 matches QEMU, UART and
trace (19038 instructions, 105 of them AArch32 lines; nine exceptions
from AArch32 with ESR/ELR/SPSR/FAR as QEMU's, x15-x30 truncated). Under
Linux (firmware/build_arm64.sh's Image, sha256 dcd049e8...): hello32
prints the same (its uname machine is `aarch64`, QEMU's too: this
configuration has no COMPAT_UTS_MACHINE_OVERRIDE) and exits 42; its 1837
AArch32 instructions -- A32, Thumb, nine SVCs, set_tls, VFP, NEON, the
exclusives -- agree with QEMU's line for line. The A64 suite (fingerprints
of its traces unchanged: no A64 line changes) and the v7a, a32, v6m,
dspvfp, v8m, v8m23 and v81m suites still match QEMU. The shared lifter's
SVC call now passes the immediate (the A and M profiles ignore it).

Not done in EL-2: ARMv8's AArch32 additions (LDA/STL and the acquire
exclusives, CRC32, the crypto instructions, VSEL/VRINT/VCVTA and VMAXNM
in A32) are UNDEFINED -- the A32/T32 decoders know ARMv7-A, which is what
the tests and an armv7 userland use; an AArch32 EL1 or EL2 (HCR_EL2.RW or
SCR_EL3.RW clear) is still an illegal return; the data-abort ISS to EL2
for an AArch32 instruction (stage 2 under KVM) is A64's decoder's, so an
AArch32 guest's MMIO abort has none; MSR SPSR at EL0 (UNDEFINED) reports
ITSTATE after the instruction (its call has no argument slot free).
Finding (instrumentation): in an `on_pc` hook `cpu.pc` is the block's
start when the block is AArch32 code on the A64 core (the A32/T32 lifter
writes r15 only at exits; the hook does not restore it per instruction) --
arm64_aa32.py uses the hook's address; whether the A-profile core's hooks
read the same stale pc was not checked.

**EL-1, design and done (2026-11-28).** From QEMU 11.1.1 (hw/intc/
arm_gic.c's virtualization extension, hw/arm/virt.c, target/arm/helper.c's
access functions, cpu.c's VIRQ/VFIQ inputs). Phases, each checked against
QEMU before the next:

- *HCR_EL2's traps* (cpu.zig `hcrSysregTrap`, `hcrSysTrap`): TID1
  (REVIDR, AIDR), TID2 (CTR_EL0 -- at EL0 too, once SCTLR_EL1.UCT lets
  EL0 read it -- CCSIDR, CLIDR, CSSELR), TID3 (all of op0 3, op1 0, CRn 0,
  CRm 1-7), TVM/TRVM (SCTLR, TTBR0/1, TCR, ESR, FAR, AFSR0/1, MAIR, AMAIR,
  CONTEXTIDR; not PAR), TACR (ACTLR), TIDCP (CRn 11 or 15, existing or
  not, before the UNDEFINED), TSW, TPCP and TPU (DC/IC; at EL0 where UCI
  allows) -- EC 0x18 to EL2, QEMU's syn_aa64_sysregtrap ISS. REVIDR_EL1 is
  the model's (QEMU's A53: 0x100). TTLB (TLBI) and TID0 (AArch32 only)
  are not done. Check: arch/a64 t_el2c.
- *GICH/GICV* (gic.zig `Virt`, `addVirt`; machine-file `hyp_base`,
  `vcpu_base`): four list registers (and QEMU's spare fifth cell), VTR
  0x90000003, VMCR, MISR, EISR, ELRSR, APR; GICV's CTLR, PMR, BPR, IAR
  (the pending LR of the lowest priority value, its group priority into
  APR), EOIR (drop; with EOImode 0 deactivate, or EOICount), RPR, HPPIR,
  ABPR, APR, IIDR, DIR; HW list registers deactivating the physical
  interrupt (without a physical update, as QEMU). The virtual IRQ/FIQ
  feed the A64 core beside HCR_EL2.VI/VF; MISR drives PPI 25. As in QEMU,
  only GICH/GICV accesses recompute them. Check: arch/a64 t_vgic (list
  registers, priorities, SGI source, EOImode 1 with DIR, EOICount, the
  maintenance interrupt taken at EL2).
- *KVM in the guest.* firmware/build_arm64.sh builds, beside EL-2's Image,
  kvm/Image: the same kernel (now with an 8250 for kvmtool's console) with
  Buildroot's kvmtool and Image as /root/guest.Image. machines/
  virt-a57-el2-linux.json is QEMU's virt,virtualization=on -m 512 (its
  tree dumped: machines/virt-a57-el2-linux.dtb, source tests/firmware/
  linux/expected/arm64-virt-el2.dts), entered at EL2, PSCI over SMC.
  linux/arm64_kvm.py boots it on QEMU and ladybug, logs in, runs `lkvm run
  -k /root/guest.Image -m 128 -c 1 --console serial`, and compares the
  console up to the guest's first line ("Booting Linux on physical CPU
  0x0000000000 ...") with timestamps taken out: 115 lines, the same
  (KVM: "Hyp nVHE mode initialized successfully", "vgic interrupt IRQ9").
  ladybug gets there in 22 s (ReleaseFast), QEMU in 2 s. Gate
  `a64-kvm-linux`. Nothing beyond the traps and the GIC was needed: M20's
  EL2, stage 2 and its abort syndromes carried KVM's world switch and
  kvmtool's MMIO.

Not done in EL-1: "in step" is the console's text, not its timestamps or
a trace (QEMU runs this on host time; under -icount the nested boot was
not tried); the guest past its first line (how far it gets on either was
not followed); QEMU given the dumped tree back with -dtb prints nothing
(not chased; it makes its own, differing only in its random seeds); a
GIC reset does not keep GICH_APR as QEMU's does; ISR_EL1 does not show
the GIC's virtual IRQ; the GICv3's virtualization (ICH_* registers) is
not modelled; HCR_EL2.TTLB.

Gate (2026-11-28, after EL-1): 0 failed, 0 skipped; the arch line a64
23/23 (t_aa32, t_el2c, t_vgic new), every other suite and every kernel
fingerprint as before; a64-aa32-linux and a64-kvm-linux PASS.

### M26 — Speed (proposed 2026-11-24)

M12.P made ladybug fast enough; M14-M25 added architectures without
measuring them. OP-TEE's xtest took 59 min on ladybug against 9 on QEMU.

- **SP-1. Measure.** tests/firmware/bench.py across every Linux boot
  (armsr v7/v8, Malta, RV32/RV64, x86 microvm, Xtensa, the secure
  chain) and the ESP32 firmwares, against QEMU's time for the same
  boot, Release builds, alternating runs. The table goes here.
- **SP-2. The worst ratios first.** Profile (src/hostprof.zig) the
  slowest relative to QEMU and fix what dominates: likely candidates are
  the JIT's coverage of each frontend's common ops, the soft TLB fast
  path for frontends without one, and chaining across exception levels.
- Acceptance: SP-1's table recorded; the three worst ratios improved,
  each with its before and after; the gate's traces unchanged. *(Done
  2026-11-29: the table and SP-2's fixes are in "M26 results" below; the
  worst four, all SMP or nested KVM, from 12-32x to 3-6x.)*

**Order (2026-11-24):** M22; M23 (ESP-1, ESP-2, FZ-1, FZ-2, ESP-3);
M24; M25; M26. **(2026-11-27):** M27 alongside ESP-2 and M24, ahead of
ESP-3, M25 and M26.

**M26 design (2026-11-29).** *SP-1's harness* is `bench.py --boots`
(`--list-boots` names them): each boot is built from the gate's own
linux/*.py module or ESP oracle -- its machine file, image and QEMU
command line, `-icount` and all, so the reference is the run the gate
compares against -- and timed from launch to console text both reach
without help (OpenWrt's "Please press Enter", Buildroot's login, the
ESP-IDF app's second software reset), the arm64 KVM boot typing its
login and `lkvm run` as arm64_kvm.py does. A boot with several end
points (RV64H's host, its nested guest, the login) is timed to each in
one run. Release (ReleaseFast) builds, runs alternating ladybug and
QEMU, each ladybug run a fresh copy of the binary, 3 runs, medians.
The secure chain is timed to its login, not through xtest (59 min).
*SP-2's order:* profile (src/hostprof.zig; no perf on this host) the
worst ratios, fix what dominates, re-time those boots with the same
harness, and run the gate (traces, snapshots, fingerprints) for each.

**M26 results (2026-11-29).** *SP-1's table*, `bench.py --boots --runs
3` on this 24-core host with nothing else running, ReleaseFast: seconds
from launch to the end point, medians, ladybug/QEMU. *Before* is 66bda2d
(the start of M26), *after* is SP-2's last commit; QEMU timed in both
runs (the medians agree to 0.1 s).

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.27 | 18.45 | 3.50x | 18.44 | 3.50x |
| armv7-smp2 | 5.52 | 37.34 | 6.76x | 26.50 | 4.85x |
| armv8 | 6.24 | 9.34 | 1.50x | 9.07 | 1.46x |
| armv8-smp2 | 4.11 | 49.44 | 12.02x | 12.88 | 3.10x |
| armv8-gicv3 | 6.23 | 9.32 | 1.50x | 9.17 | 1.46x |
| armv8-gicv3-smp2 | 4.10 | 49.48 | 12.06x | 12.97 | 3.16x |
| arm64-compat (login) | 0.68 | 3.38 | 4.96x | 3.47 | 4.97x |
| arm64-kvm (host login) | 0.75 | 3.70 | 4.95x | 3.76 | 5.14x |
| arm64-kvm (nested guest's first line) | 1.35 | 19.78 | 14.67x | 5.93 | 4.45x |
| malta-be (press Enter) | 3.62 | 16.66 | 4.60x | 16.41 | 4.69x |
| malta-le | 3.81 | 17.06 | 4.48x | 17.12 | 4.33x |
| rv32 (login) | 1.71 | 9.36 | 5.46x | 7.10 | 4.13x |
| rv32-smp2 | 2.04 | 42.83 | 20.96x | 10.59 | 5.17x |
| rv64 | 1.21 | 7.34 | 6.08x | 5.97 | 5.07x |
| rv64-smp2 | 1.55 | 49.80 | 32.12x | 9.84 | 6.35x |
| rv64gc | 1.31 | 8.08 | 6.19x | 6.52 | 5.11x |
| rv64h (host to lkvm) | 1.94 | 13.67 | 7.05x | 9.26 | 4.84x |
| rv64h (nested guest's end) | 4.76 | 29.52 | 6.20x | 20.05 | 4.21x |
| rv64h (login) | 4.82 | 30.09 | 6.25x | 20.42 | 4.24x |
| x86 microvm (login) | 1.53 | 6.12 | 4.00x | 5.96 | 3.95x |
| xtensa lx60 (login) | 3.64 | 14.46 | 3.97x | 12.22 | 3.35x |
| secure chain (login) | 0.81 | 5.36 | 6.64x | 4.54 | 5.66x |
| esp32 (second reset) | 9.53 | 10.83 | 1.14x | 8.94 | 0.93x |
| esp32c3 | 0.24 | 0.55 | 2.32x | 0.57 | 2.24x |
| esp32s3 | 3.95 | 4.68 | 1.19x | 3.20 | 0.81x |

QEMU here is the gate's reference command, mostly `-icount
shift=N,sleep=off` (plain TCG would be faster still); the ESP fork's
times include its 10-second countdowns at icount speed, which is why
ladybug is level with it there. The secure chain is to its login (xtest
not run).

*SP-2, what each fix was and what it bought* (each its own commit, timed
against its parent on the boots it could move, 3 runs, medians; the
rest within noise):

- *Two cores' code writes bounced forever* (89ce282). The worst four
  ratios were all SMP: a code write on one core was passed to the
  other's engine, which passed it back at its next turn, and so on --
  every turn of both cores dropped and retranslated those pages' blocks,
  each drop a scan of the whole block cache (99,484 invalidations in
  300M instructions of rv64-smp2, against 14 on one hart; half the time
  in `invalidateWritten`/`unlinkFrom`). Only a core's own writes are
  passed on now. rv64-smp2 49.1 to 11.7 s, armv8-smp2 49.5 to 13.3 s.
- *KVM's world switch flushed every block* (b54435c): CPACR_EL1,
  CPTR_EL2 and CPTR_EL3 writes set `tb_flush`, and nVHE KVM writes
  CPTR_EL2 on every guest entry and exit. SIMD&FP's availability is
  already in the block key and an MSR ends its block, so nothing needed
  dropping. The nested guest's first line 19.4 to 5.95 s.
- *RISC-V never chained* (55412e0): no `quietBoundary`, so every block
  went back to the loop. rv32 1.19x, rv64gc 1.15x, rv64 1.06x.
- *RISC-V's PMP check* (fc6638f) decoded all 16 entries on every PTE
  read and slow access (12-15% of rv64); it walks the entries that are
  on, gathered where the PMP changes, Debug builds checking each answer
  against the CSRs. rv64 1.15x, rv32 1.10x, rv64gc 1.09x.
- *Per-privilege soft-TLB sets* (7e2d923), QEMU's mmu_idx: a trap and
  its return switch sets instead of emptying the one. Xtensa (which
  flushed at every exception entry and return) 1.04x; nothing else
  measurable -- the refills were not where the time went. Kept, because
  it is also a fix: A64's EL0 and EL1 share a regime, nothing emptied
  the fast path between them, and an entry an EL1 access filled for a
  kernel-only page would have let EL0 through.
- *Dropping blocks by a flag* (e01c5bb), not a hash set of the dead:
  Xtensa 1.13x.

Acceptance: the three (four) worst ratios -- rv64-smp2 32.1x, rv32-smp2
21.0x, the KVM guest 14.7x, armv8-smp2 12.0x -- are now 6.4x, 5.2x,
4.5x and 3.1x. The gate (Debug build, ReleaseFast reference) is 0
failed, 0 skipped, and its trace, trace-opt1, trace-defer and
determinism checks against 66bda2d's ReleaseFast build as the reference
are 120 identical of 120: traces, snapshots, fingerprints and fuzz
numbers unchanged.

*Tried and dropped:* refilling a TLB entry the MMU kept read-only (a PTE
not yet dirty) after a store the slow way succeeds -- no measurable
change on any boot, so not committed.

*Not done, what is left.* After SP-2 the ratios are 3-6x everywhere
but armv8/armv8-gicv3 (1.5x) and the ESP boards (level). The profiles
(hostprof) of what remains: on RISC-V, `chainStep`'s per-block tests
(10%, two indirect calls each: the device timer's `dueBy` and the
health check), block lookups that walk the page table for the fetch
(`lookup` translates the pc every time; the walk sets A bits, so a cache
in front of it would change what the guest sees unless it is QEMU's
cputlb, as `QTlb` models it for the H hart -- an exception to "speed
never changes what executes", so not done), and the JIT's own code;
armv7 is 3.5x with neither flushes nor translation in its profile, and
the remaining SMP gap (armv7-smp2 4.9x against 3.5x on one core) is the
round-robin's turn changes, each of which still flushes the fast TLB.

*Findings outside SP-2:* `clearCodePages` (every full
flush) unset the code bit of every page for every core, so after one
core flushed, the other cores' blocks on those pages no longer saw
writes to them -- and `takeWrittenCode` did the same for one page, when
another core had translated it again since. *(Fixed 2026-11-29: each
region keeps a code-page bitset per core, `code` is their union, and a
flush or a drop clears only the running core's; single-core spaces are
unchanged. Unit test "one core's flush or drop leaves marked the pages
another core runs code from". Keeping those pages marked made
armv8-smp2 13.2 -> 22.2 s at first: the other core's data writes to them
each scanned the whole block cache (39% of host samples in
`invalidateWritten`); `takeWrittenCode` now says whether the running
core had blocks on any page it returns (`written_mine`, from its own
bits) and the engine skips the scan when not. armv8-smp2 13.35 s,
rv32-smp2 10.69, rv64-smp2 9.59, arm64-kvm's guest 6.03 -- within 3% of
before the fix.)* Not fixed: `invalidateWritten`/`dropStale` still scan the whole
block cache per call (cheap now with the flag, but O(cache)) -- a
page-to-blocks index would make them O(blocks on the page).

### M27 — Agent-driven rehosting (proposed 2026-11-27)

The user wants to hand an agent a firmware image and have it build the
emulation: the machine file, the peripheral models, the checks. Today
every piece exists (the base finder, mmio_infer, Lua plugins, snapshots,
the Python bindings, the QEMU trace diff), but they are driven by a human
reading text output. M27 makes them an agent's tools: structured output,
a session it can poke, a loop that is cheap to iterate, and instructions.

- **AG-1. Machine-readable output.** `--json` on `emu`, `info`,
  `inspect`, `disas` and `fuzz`: one JSON object per run (or JSON lines
  for streams) with a documented, versioned schema (docs/json.md). A stop
  says why in fields, not prose: kind (unmapped read/write/fetch,
  undefined instruction, fault loop, breakpoint, budget, guest exit),
  pc, symbol, address, size, value, the last N instructions and a
  backtrace where the frontend can give one. Exit codes documented and
  stable. The text output stays the default and unchanged.
- **AG-2. The peripheral report.** `emu --mmio-report FILE`: every
  access outside RAM/ROM grouped by device window (or by 0x1000 page
  when unmodelled) and register: reads/writes, values seen, PCs and
  symbols, and the patterns that tell an agent what to model -- a poll
  loop (one PC reading one register until a bit changes: "waits for
  bit 5 of 0x40011000"), write-then-read-back, a register read once at
  init. `--svd FILE` names peripherals and registers/fields from a CMSIS
  SVD. `--stop-on unmodelled` stops at the first access no model owns.
- **AG-3. Stubs from the report.** `ladybug scaffold`: from an image
  (and optional SVD) write a starting machine file (architecture and
  base from M17's detection and base finder, memory map from the ELF or
  the SVD, the vector table's reset/stack) and, from a report, a Lua
  plugin per peripheral with a register table and the inferred models
  (M10f's bitextract/constant/set) filled in, every guess commented as
  one. Fix M10f's passthrough misinference of receive-data registers
  (FZ-1's finding) here, with the Cortex-M fuzz numbers re-recorded.
- **AG-4. A session an agent can drive.** `ladybug mcp`: an MCP server
  (stdio) over the Python bindings' machinery, one machine per session:
  open, run (count / until pc / until output / until unmodelled), step,
  registers, memory, disas, symbols, breakpoints and watchpoints,
  snapshot save/restore/list, the MMIO report so far, console in/out,
  reload a Lua plugin in place and rerun from a snapshot, and diff
  against an oracle (AG-5). The same operations as a Python API where
  they are missing there. Tests drive it with a scripted MCP client.
- **AG-5. Divergence as a tool.** `ladybug diff`: run ladybug and a
  reference (QEMU, Espressif's fork, or a recorded trace) on the same
  image and report the first divergence as JSON -- the instruction,
  both register states, the MMIO accesses in the preceding window --
  generalising tests/firmware/qemu_trace_diff.py and the oracles of M15
  R2. For hardware-only targets the reference is a recorded trace.
- **AG-6. Instructions.** AGENTS.md (how the repo is laid out, how to
  build, test and gate) and a rehosting skill
  (`.claude/skills/rehost/SKILL.md`, plain Markdown any agent can read):
  the loop -- identify, scaffold, run, read the report, model, verify
  against a reference or the firmware's own output, snapshot past
  solved boot stages -- with worked examples from this repo's
  plugins.
- **AG-7. Acceptance trial.** Fresh agents, given only the skill, the
  tools and an image ladybug has no machine file for, each reach the
  firmware's console output / main loop: at least one Cortex-M HAL
  firmware (STM32 or nRF, an SVD available), and one non-ARM bare-metal
  image. Record iterations, wall time and what the agent got stuck on;
  fix the tools for each recurring stall and rerun. *(Done 2026-11-28:
  an STM32G474 HAL app and an FE310 hello, 3 and 4 rounds, then 2 and 2
  after the fixes; AG-7 results below.)*

Order: AG-1, AG-2, AG-6 (a first cut), AG-3, AG-4, AG-5, AG-7; AG-6
revised after AG-7. Acceptance: AG-7's trials succeed; the JSON schemas,
the MCP tools and scaffold covered by unit tests and a gate check; text
output and all existing gate results unchanged.

**M27 design (2026-11-27), AG-1/2/3/6.** Where things live, and what is
reused rather than rebuilt:

- *JSON.* `src/agent_json.zig`: the schema versions, the exit codes, and
  the writers every command shares (a stop, a symbolised address, the
  registers from the trace schema `Session.traceArch()` already gives the
  debugger). Written with `std.json.Stringify`; addresses are `"0x..."`
  strings (a 64-bit address does not survive a JSON double), counts are
  integers. `--json` is parsed in src/cli.zig (additive fields) and acted
  on in src/main.zig's `cmdEmu`, `cmdDisas`, `cmdInfo`, src/inspect.zig and
  src/fuzz_cli.zig. With `emu --json` stdout is one JSON object and the
  guest's console goes into it (`console`), so the two cannot interleave;
  stderr keeps its lines. The stop's history is the last blocks entered (a
  block hook, only under `--json`), the instruction at the stop
  disassembled with `Session.disassemble`, and a backtrace of the link
  register (and on the M profile the exception frame). docs/json.md is
  the schema.
- *The report.* `src/emu/mmio_report.zig`, an address-space hook like
  `mmio_stats` (which it does not replace): per register and per access
  site, grouped by the machine's device windows (the space's MMIO regions)
  or by 4 KiB page when nothing models the address. Which bits a poll loop
  tests comes from M10f's own IR inference (`mmio_infer` via the
  engine's `inferPending`): the report queues each new read site on an
  `mmio_model.Registry` of its own (or the session's under `"unmapped":
  "fuzz"` with models) and reads back the inferred model. `--stop-on
  unmodelled` is the same hook stopping the run (`Session.stopSoon`) at
  the first access no region claims. `--svd FILE` is `src/svd.zig`, a
  small purpose-built XML reader (no dependency) for CMSIS-SVD's
  peripherals, registers (with `dim` arrays and `derivedFrom`), fields and
  interrupts.
- *Scaffold.* `src/scaffold.zig`, `ladybug scaffold`: the image through
  M17's `image_formats.detect`, the loader and `basefind` (src/inspect.zig's
  `autoBase` helpers), the ELF's segments or the Cortex-M vector table for
  the memory map, the SVD's CPU and peripherals, and a report's registers
  and inferred models into one Lua plugin per peripheral (the layer of
  docs/plugins.md), every guess a comment. The `passthrough` fix is in
  `mmio_infer.infer`: a value stored back to the address it was loaded
  from is passthrough; stored anywhere else it is data, and the site keeps
  full-width fuzzing.
- *Instructions.* AGENTS.md at the root and `.claude/skills/rehost/SKILL.md`:
  the build, the tests and gate, and the rehosting loop with the commands
  as they exist after AG-1..3.
- Checks: unit tests beside each module; tests/firmware/agent_check.py
  (percommit `agent`) runs `--json`, the report and scaffold on the P2IM
  PLC, MicroPython and the ESP32-C3 hello_world (exit 2 without them).

**AG-1, AG-2, AG-3, AG-6 results (2026-11-27).** Done as designed, with
these decisions an agent-user should know:

- `emu --json`: stdout is the object, the console inside it (first MiB);
  a run that fails at setup or on its command line still prints one
  object (`exit_code`, `error`). The stop's `kind` is a fixed vocabulary
  (docs/json.md); `--stop-on unmodelled` is a new kind and exit status 4.
  The history is the last 16 blocks entered, not instructions (a block
  hook, only under `--json`); the backtrace is one level (the link
  register, or the M profile's exception frame) -- there is no unwinder.
- The report keys registers by where the access lands (a bit-band write
  counts against its word, its value not kept); with an SVD an unmodelled
  window is the SVD's peripheral, else its 4 KiB page. Under `"unmapped":
  "fault"` an unmodelled access is recorded as issued (it never
  completes). A poll's bits come from M10f's inference where it runs (not
  under `"fuzz"` without models); Thumb's `cmp reg, #0; beq` loop is not
  inferred (the flag arithmetic hides the compare from `inferSet`), and
  the report then guesses "anything but what it reads", marked
  `guess: true`. A site that read more than two values with nothing
  inferred is not a poll (counters, an RNG).
- On real firmware: the PLC stuck on PWR.CSR ODRDY (bit 16, from the IR)
  after an HSERDY timeout; scaffold's models from that report move it to
  ODSWRDY (bit 17). MicroPython with no models spins on
  CLOCK.EVENTS_LFCLKSTARTED, then (models from the report) on
  EVENTS_HFCLKSTARTED. The ESP32-C3 without its timers stops (exit 4) at
  the 2nd-stage bootloader's TIMG0 write-protect key; the scaffolded stub
  lets it load the app.
- Scaffold: Cortex-M from an ELF (segments, the vector table's SP,
  segments 16 MiB or more from flash as small ROMs -- the nRF51's UICR) or
  a raw image (M17's base finder over the usual flash bases); other
  architectures get one RAM region over the segments (a raw one needs
  `--machine`). The default core for `armv7m` is the Cortex-M4. Models are
  `periph_<name>.lua` (never a shipped plugin's name), with `aligned32`,
  and a device modelled in an earlier round is not regenerated: the next
  poll on it is a line the agent adds.
- M10f's passthrough (FZ-1's finding): passthrough is now a value stored
  back to the address it came from (also through a literal-pool address
  loaded twice) or a whole word kept elsewhere (HAL's `tmpreg`, -O0
  frame slots); a byte or halfword stored elsewhere is data (full-width
  fuzz). Also a register overwritten after the read no longer carries it
  (a stale taint gave bogus masks and passthroughs). A rule by store
  address alone (only a store back) made the P2IM CNC lose half its
  coverage (366 -> 174 edges) to HAL's dummy reads costing input; the
  width rule keeps them free. Recorded in fuzz_check.py's CM_MODELS: PLC
  601 -> 616 edges, CNC 366 -> 426, every FZ-1 family's data register
  fuzz, every FZ-1 crash exec and input unchanged.
- SVD: tested on cmsis-svd-data's STM32F429 and nRF51 files (field
  names: `PWR.CSR [ODRDY]`); a trimmed nRF51 file (Nordic's BSD-3) is
  committed for the check; ST's are not (their license).

The gate (Debug against this commit's ReleaseFast, a fresh worktree with
the prerequisites AGENTS.md lists): 0 failed, 0 skipped -- trace 78 of
78 identical (and -opt1, -defer), snapshot 78 restore exactly, `fuzz` 17
of 17 (FZ-1's crash execs and inputs unchanged, the new Cortex-M model
campaigns as recorded), `agent` 14 of 14 in 5 s, run-c/run-lua pass=60,
every kernel fingerprint, arch all.

Not done (left for AG-4/5/7 and later): the MCP server and `ladybug diff`;
`--json` on `snapshot info`/`trace info`; `derivedFrom` on a register or
cluster, and enumerated values, in the SVD reader; regenerating a model
scaffold wrote before (it extends, never edits). AG-6 is a first cut, to
be revised after AG-7's trials.

**AG-4, AG-5 design and results (2026-11-27).**

- *Python over the bindings, not Zig in the binary -- decided.* What the
  server needs splits three ways: the session (run, registers, memory,
  hooks, snapshots), which the C API already wraps; the JSON objects of
  AG-1/AG-2, which are Zig writers; and the references for `diff`, which
  are all Python (qemu_oracle.py, the oracle_*.py, run_arch.py's presets).
  Python reuses the first and third whole and reaches the second through
  six new C API calls; Zig would reuse the second and have to drive the
  oracles through subprocesses anyway, plus write JSON-RPC by hand. MCP's
  framing is a few dozen lines of `json`, so no SDK (none is in .venv
  either): standard library only. `ladybug mcp` and `ladybug diff` are the
  binary replacing itself with `python3 -m ladybug.{mcp,diff}`
  (src/pylaunch.zig), with `LADYBUG_LIB`/`LADYBUG_BIN` pointing at its own
  build and `LADYBUG_SRC` at the tree it was built from (the oracles);
  `zig build` also installs the package under `share/ladybug/python` for a
  ladybug moved away from its source.
- *C API version 2* (include/ladybug.h, "an agent's session"): host
  breakpoints (`setDebug`, as the debugger's: before the instruction, not
  the first of a run) and watchpoints (one ranged address-space hook over
  their hull, `stopSoon` after the access, as the debugger's), console text
  to stop at (an `OutputWatch` now always in front of the console sink:
  passthrough when empty), console input appended live, the report per
  machine with `--stop-on unmodelled` per run and `new_only` (do not stop
  again at an address a run already stopped at -- else a firmware polling
  an unmodelled register can never be run past it), and the JSON:
  `lb_stop_json` is `ladybug.emu/1` through `agent_json.writeEmu`, which
  `emu --json`'s writer moved into (its output unchanged: the agent check
  compares it), `lb_report_json`, `lb_disas_json`, `lb_symbol_at`,
  `lb_symbols_json`. Stop kinds 11-14 (breakpoint, watchpoint, unmodelled,
  output); the JSON stop gains `pc_breakpoint` and `watchpoint`.
- *Protocol.* MCP 2026-07-28 (per-request `_meta` version, `server/discover`,
  -32022 for an unknown version, `resultType`) and the initialize-era
  2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05, which Claude Code speaks
  today. One machine per server process: 2026-07-28 suggests handles for
  state across calls, but over stdio a process is its client's session, and
  a handle would be one more argument on every call for nothing.
- *Reload is a rebuild.* Swapping one Lua instance inside a live session
  would mean new plumbing in the system's device list; instead `reload`
  saves the state to a snapfile, writes the in-memory snapshots out to
  files, builds the machine again from its files (every plugin and the
  machine file re-read) and restores the state forced. Every plugin kind
  and machine-file edits come for free. The cost, documented: a Lua
  device's `self` comes back as saved, so a field a new `create` adds is
  not there after the restore (module-level tables like scaffold's
  `HOLD_SET` are code and take the edit).
- *Diff.* Both sides as text trace lines; ladybug's device accesses from
  its own binary trace (each `mem` record's instruction index is the count
  of `insn`/`fault_insn` records before it), and the reference's too when
  it is a binary trace. QEMU presets are run_arch.ARCHES with its
  `oracle_trace`, `ladybug_machine` and `fold_fetch_faults` (imported, not
  copied); tools/qemu_trace_diff.py is now the `qemu-m:BOARD` reference
  with its old command line.
- Symbols skip assembler-local `.L` labels (RISC-V's `.L0 ` named every
  pc of the riscv suites).
- Checks: tests/capi/test_capi.c (each v2 call on hello, with and without
  its UART); python/tests/test_agent.py and test_mcp.py (protocol, tools,
  edit-reload-restore, a planted divergence against a recorded trace);
  tests/firmware/mcp_check.py (percommit `mcp`, 17 checks, a real `ladybug
  mcp` over stdio): the PLC's loop from the RCC stop at SystemInit through
  the PWR.CSR bit 16 poll, scaffold from the session's report, bit 17,
  edit, reload, restore, rerun to `main`; MicroPython's
  CLOCK.EVENTS_LFCLKSTARTED by SVD name; a 16550 whose LSR reads bit 7 set
  found at riscv t_alu's instruction 4158 (x15 0xe0 against QEMU's 0x60,
  the read of 0x10000005 the last access) against QEMU, a recorded trace
  and `ladybug diff`. A headless Claude Code (`claude -p --mcp-config`)
  connected and drove open/run/registers.

The gate (Debug against this commit's ReleaseFast, a fresh worktree):
0 failed, 0 skipped -- trace 79 of 79 identical (and -opt1, -defer),
snapshot 79 restore exactly, fuzz 17 of 17, agent 14 of 14, `mcp` 17 of
17 in 15 s, python 69 passed, run-c/run-lua pass=60, every kernel
fingerprint, arch all. The first full run failed `mcp`'s four QEMU-diff
checks: the gate's `LADYBUG_PYTHON` is the pytest venv, without the
pyelftools the oracles need, and the diff ran them under its own
interpreter; diff.py now picks one that imports elftools
(`$LADYBUG_ORACLE_PYTHON`, its own, `python3`), and unit, agent, mcp and
python were rerun against the rebuilt Debug binary (the change is Python
only).

Not done: wall-clock bounds on a run (runs are bounded by instructions
only; the bindings are single-threaded); reloading one plugin without
restoring every device's `self` as saved (a per-device fresh restore needs
the system's restore to skip chosen devices); `diff` from a snapshot (both
sides from reset); a second machine per server.

**AG-7 results (2026-11-28): both trials succeed, twice.**

*The images* (`firmware/build_agent_trial.sh`, pinned, two clean builds the
same bytes, firmware/MANIFEST.md): (a) a NUCLEO-G474RE application on ST's
STM32G4 HAL (v1.2.7) -- CubeMX's 170 MHz HSI/PLL tree with voltage scale 1
boost, LPUART1 at 115200, printf, a `HAL_Delay(100)` main loop printing
`tick N` -- with cmsis-svd-data's STM32G474xx.svd; QEMU has no G4 board, so
the reference is its fixed output (`expected.txt`). The first pick, an
STM32L475, was dropped: tests/firmware/machines has one. (b) SiFive's legacy
freedom-e-sdk `hello` for the FE310 (RV32IMAC), its BSP's `_init` measuring
the core clock with `mcycle` against the 32 kHz `mtime` before `main`;
QEMU's `sifive_e` is the reference (`core freq at N Hz`, `hello world!`,
`Progam has exited ...`; N is each emulator's own). Espressif's newlib
(the RISC-V toolchain at hand) needed two lines the SDK's stock newlib
does not: `__getreent` and `_init` from `__libc_init_array`
(`firmware/agent-trial/fe310/newlib_esp.c`) -- without the second QEMU sat
on a TX FIFO no one enabled.

*The trials.* Each a fresh general-purpose agent given only the image (and
SVD), "use the rehost skill and the ladybug tools", an output directory, a
90-minute budget and the environment rules. Every result checked here by
running the agent's machine file (G474: byte for byte `expected.txt`;
FE310: QEMU's console). Wall time is the agent's run as the harness timed
it.

| Trial | Tools | Rounds | Wall | Tool calls | Outcome |
|---|---|---|---|---|---|
| 1a G474 | cf90baa | 3 | 3.2 min | 30 | banner, clocks at 170 MHz, ticks |
| 2a FE310 | cf90baa | 4 | 4.8 min | 39 | QEMU's console |
| 1b G474 | after the fixes | 2 | 2.8 min | 26 | the same |
| 2b FE310 | after the fixes | 2 | 3.3 min | 31 | the same |

No agent used the MCP server: a subagent cannot register one with itself,
and for boots this short the CLI was enough (the MCP loop is covered by
`mcp`). None used `diff` (no preset for either board).

*The stalls, and what fixed them* (one commit each):

- *A poll's bit through a shift or a sign test* -- both agents. HAL's
  `while (!(RCC->CR & RCC_CR_HSIRDY))` is `ldr; lsls r3, r3, #21; bpl` (bit
  10 into N) and the FE310 BSP's PRCI wait a `bgez` (bit 31); M10f's
  inference follows neither, the report said "other than 0x0" and scaffold
  held bit 0 -- a model that never ends the loop. Both agents found the bit
  in the disassembly. Fix: `mmio_infer.inferTested`, the loaded value
  followed through shifts, `extract`, constant and/xor/or and 0/1 compares
  to the branches, kept in the Registry apart from the models (`tested`),
  so fuzzing is unchanged; the report's poll and the JSON use it. Round b:
  both reports named the bit (`bit 10 of RCC.RCC_CR [HSIRDY]`).
- *A non-Cortex-M ELF's RAM* -- 2a's first round locked up at pc 0: scaffold
  covered the load image (0x20400000) and missed the RAM at 0x80000000
  where `.data` (a PT_LOAD whose virtual address is not its physical one)
  and `.bss`/stack (a PT_NULL) run. Fix: `runtimeRam` from the program and
  section headers; the load image becomes a flash ROM. 2b's first round
  went straight to the PRCI poll.
- *Read once, so read-only* -- 1a: CFGR and PLLCFGR, read once before the run
  stopped, were suggested `ro`; HAL_RCC_ClockConfig writes both. Fix: a
  register read and not yet written is `rw` at its reset value.
- *An output-file option* -- both a-agents (and 1b) tried `-o`/`--output`;
  the JSON error said "unknown option" without naming it. Fix: it names it;
  the skill and AGENTS.md say stdout is the object.
- *The CLINT* -- 2a read src/arch/riscv/frontend.zig to give the FE310 an
  `mtime`. Fix: docs/machine-file.md's RISC-V section (and scaffold's note).
- *The skill* (revised): reuse a model family (stm32.lua's rcc/usart --
  1a's quickest step, and both 1a and 1b took it); SVD reset values can be
  another part's (cmsis-svd-data's G474 RCC_CR is the L4's 0x63, RM0440
  says 0x500); time is instructions (1a saw one tick in 5M: a 100 ms delay
  at 170 MHz is 17M) -- a large budget and `--end-output`; the `halt` stop
  (HAL's Error_Handler after a timeout, 1a's first stop) and that a
  self-loop with a timer interrupt runs to the budget instead (2b's
  `_exit`); a guessed bit is a guess; scaffold models only what one run
  reached; compare consoles with QEMU where `diff` has no preset.
- *AIRCR* -- 1b: VECTKEY's inverted read-back ranked second in the report.
  Fix: not a pattern.

Kept as a regression: `tests/firmware/agent-trial/` (round b's machine
files and models: stm32.lua with a g4 RCC family, an fe310.lua with PRCI
and UART) and `agent_trial_check.py` (percommit `agent_trial`, 6 checks):
both consoles, and scaffold's first round on both images -- the named
bits, the FE310's map, no AIRCR.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 0 failed, 0 skipped, 69 checks -- unit, trace
120 of 120 identical (tracejoin 120), snapshot 120 restore exactly, fuzz 17
of 17 (inferTested leaves fuzzing's models alone), agent 15 of 15 (a usage
error names its option), mcp 17 of 17, `agent_trial` 6 of 6, python 69
passed, run-c/run-lua pass=60, every kernel fingerprint, arch all. The
first run lost its `--out` directory under it near the end (percommit could
not write its last result files; every check had passed); the rerun into a
fresh directory is the one recorded.

Not done: a shipped FE310/`sifive_e` machine and models, and a g4 family in
tests/firmware/plugins/stm32.lua/.c (both are in agent-trial/ as the
agents wrote them; promoting them means a QEMU-checked machine, M15
style); a `diff` reference for QEMU boards without a run_arch preset
(sifive_e: oracle_riscv.py pins virt); scaffold's flash size from the part
(an SVD has none; it rounds the image up); emu's text usage error still
prints the whole help; the sandbox's own refusals (compound commands, a
`!` in an argument) cost the agents more retries than any ladybug tool.

### M28 — Rehosting, bug finding and reach (proposed 2026-11-28)

What M27's tools make possible next: agents that rehost faster than by
modelling every register, a fuzzer that gets past checks and finds bugs
that don't crash, the target's outside world, and ladybug usable outside
this repo. Eighteen features in six workstreams; each lands with its own
gate check, docs and (where it is an agent's tool) an MCP tool and a
line in the rehost skill.

**W1. Models without modelling every register.**
- **RH-1. A peripheral model library.** plugins/lib/: reusable Lua models
  of the common IP blocks -- STM32 RCC/PWR/FLASH/GPIO/USART/TIM/SysTick
  (by IP version, F1/F4/L4/H7 families), nRF CLOCK/POWER/UARTE/RTC/GPIOTE,
  Espressif UART/TIMG/SYSTIMER, 16550, PL011, SP804 -- each with a
  manifest (SVD peripheral names and versions it matches, the registers
  and behaviours it covers, what it leaves out). `scaffold` matches the
  report's/SVD's peripherals against the manifests and wires the library
  model in instead of a stub. Acceptance: the PLC/CNC/MicroPython images
  and AG-7's trial firmware boot further on library models alone than on
  scaffold's stubs, by the report's measure.
- **RH-2. High-level emulation of functions (HALucinator-style).** A
  machine file or MCP call replaces a function (by symbol or address) with
  a Lua handler that reads arguments and sets the return value by the
  target's calling convention (AAPCS, RISC-V, Xtensa windowed, MIPS o32,
  SysV x86-64): HAL_UART_Transmit/Receive, HAL_Delay/HAL_GetTick,
  esp_flash_read, printf-family to the console. A library of handlers for
  STM32 HAL, nRF SDK/Zephyr and ESP-IDF. Traces mark replaced calls.
- **RH-3. Library function recognition in stripped images.** Signatures
  (FLIRT-like: masked byte patterns plus call-graph context) built from
  the HAL/RTOS/libc objects the repo's toolchains compile; `ladybug
  identify` names functions in a stripped image, feeding RH-2, the report
  and scaffold. Acceptance: the repo's own images, stripped, get their HAL
  and RTOS functions named with measured precision/recall.
- **RH-4. Triage.** `ladybug triage --json`: architecture, base, entry,
  vector table, RTOS (FreeRTOS/Zephyr/ThreadX/NuttX) and SDK with
  version, compiler, interesting strings, and the static device map --
  which functions touch which MMIO addresses, from constant propagation
  over the lifted IR. The rehost skill's first step.

**W2. Agents exploring in parallel, and measuring themselves.**
- **AG-8. Forked sessions in MCP.** `fork` a session from a snapshot N
  ways (copy-on-write over the dirty-page snapshots), run candidate models
  in each, compare progress, keep the best; several machines per server.
- **AG-9. A rehosting benchmark.** tests/agent-bench/: a fixed set of
  firmware (from AG-7 and RH-1's targets) with goals (console text, main
  loop, a function reached), a runner that gives fresh agents the skill
  and tools and scores success, iterations and time. Regression for the
  tooling and the skill.

**W3. The fuzzer past checks, finding what doesn't crash.**
- **FZ-3. Comparison logging (CmpLog / input-to-state).** Log the
  operands of compares and of memcmp/strcmp-family calls (recognised by
  RH-3 or symbols) per exec; mutate by replacing input bytes that match
  one operand with the other. Acceptance: FZ-1's targets found from an
  all-zero seed within the Debug gate's budget.

  **FZ-3 design (2026-11-28).** At the IR, so every frontend has it:
  - **P1. The log** (src/ir/cmplog.zig): `interp.Env.cmplog`, null on
    every ordinary run. When set, the interpreter records the operand
    values of every `brcond`, `setcond` and `movcond` on i32/i64, with
    the instruction's pc: compare-and-branch (RISC-V, MIPS, Xtensa
    `beq`/`bne`/`blt`...), and the M profile's and A32's flag-setting
    compares, whose carry is `setcond geu a, x` on the operands
    themselves. A compare whose operands are a result and zero (a Z
    flag) or a result and an operand (A64's carry: SUBS is
    `a + ~x + 1`) is followed back one step: the interpreter remembers,
    for the temps the block's `sub`, `add` and `bit_not` wrote, the
    operands they were computed from, and logs those (`a - x`'s a and
    x, `a + ~x (+1)`'s a and x). Entries are deduplicated by (operands,
    width) in a fixed table (512 entries, the rest counted as dropped).
    The engine runs every block in the exact form while a log is
    attached (`needsExact`), so the optimised and machine-code forms are
    untouched and a run without one is the run it was.
  - **P2. Function compares.** memcmp, strcmp, strncmp, strcasecmp,
    strncasecmp, bcmp, memcmp's newlib `_r`-less names and the
    ESP-IDF ROM's: recognised by ELF symbol (RH-3's recognised names
    when that lands), logged at the function's entry from its arguments
    by the target's calling convention (`fuzz.Abi`, from the session:
    AAPCS r0-r2, A64 x0-x2, RISC-V a0-a2, MIPS o32 a0-a2, Xtensa a2-a4
    shifted by PS.CALLINC): both buffers, up to 32 bytes (a string's up
    to its NUL).
  - **P3. Input-to-state** (`fuzz --cmplog`, off by default): each queue
    entry (the seeds, and every find) is run once with the log, then
    each logged pair (x, y) becomes candidates: wherever x's bytes are
    in the input -- at the widths both values fit (1, 2, 4, 8 bytes,
    zero- or sign-extended) and in both byte orders -- an input with y's
    bytes there (and x where y is, for the other operand); a function
    compare's buffers likewise. Candidates are deduplicated and capped
    (4096 per entry), run one per exec before havoc resumes, and kept
    like any other input when they reach new coverage. Every exec --
    the logged run and each candidate -- counts against `--iters`, and
    the stage takes no random numbers, so a campaign stays
    deterministic by seed; without `--cmplog` the loop is the one it was
    (the recorded numbers unchanged).
  - **P4. Check.** fuzz_check.py: FZ-1's five targets from an all-zero
    seed of the seed packet's length, the same budget, `--cmplog`, twice
    each, crash exec and input recorded; FZ-2's if the cost allows.

  **Done (2026-11-28).** As designed, with these changes found on the
  way. The zero seed matches every zero operand, so the stage (in
  src/emu/i2s.zig) is REDQUEEN's: per entry a baseline run (its path: a
  hash of the coverage map by count class), colorization (ranges of
  bytes replaced by a position hash and kept when the path is the same,
  split when not; at most 64 execs), the logged run of the colored
  input, then its candidates; the stage runs every other exec while it
  has work, so a check it cannot see (a bit test: A64's `tbz` on the
  status bit, whose operands are equal) is still havoc's. A compare that
  tests a subtraction's result logs only the origin pair, not the
  result. Each compare site logs at most 16 pairs: the RV32 start code's
  bss clear filled the 512-entry table before the parser ran. From an
  all-zero seed of the packet's length, --cmplog, seed and budget as
  FZ-1's (20,000 execs, Debug and ReleaseFast the same, twice each):

  | family | crash at exec | stage execs | replay |
  |---|---|---|---|
  | A64 | 859 | 430 | unmapped-fetch 0x23c5c1df2f5e992b |
  | RV32 | 657 | 329 | unmapped-fetch 0x2f5e992a |
  | MIPS BE | 989 | 495 | unmapped-fetch 0x2b995e2e |
  | Xtensa | 1387 | 694 | unmapped-fetch 0x2f5e992b |
  | ESP32-C3 | 57 | 29 | unmapped-fetch 0x5f1ce198 |
  | ESP-IDF app (FZ-2, ReleaseFast) | 1369 | | unmapped-fetch 0x5f1ce198 |

  Without --cmplog none of them crashes in the budget (RV32: 18 edges
  in 20,000; the ESP-IDF app: 672 edges, nothing). The crash pointers are
  the colorization's bytes. FZ-1's campaigns (without --cmplog) and the
  Cortex-M ones are unchanged, byte for byte. Checks: percommit
  `fuzz-bugs` (fuzz_check.py --m28) and fuzz_boot_check's
  `esp32c3-cmplog`.

  Not done / findings:
  - FZ-2's Linux target from zeros: no find in 3,000 execs. An exec is
    ~190k instructions of kernel, whose compares fill the log before the
    program's; a compare (and coverage) filter to the target's pages is
    what it needs (FZ-2's finding again).
  - A switch compiled to a binary search (clang -O1 makes heap.c's
    if-chain one) hides most of its constants: a byte below one is never
    compared with the rest, so plain input-to-state cannot walk it.
    REDQUEEN's +-1 variants and logging equal compares would; not done
    (the heap target is built -O0, as the parser ground truth is).
  - Function compares by ELF symbol only; Image.eachSymbol reads
    little-endian ELF only, so a big-endian MIPS image has none (nor
    allocator hooks). RH-3's recognised names are the way in for
    stripped images.
  - A target whose data shares a page with its code is retranslated on
    every write (code-write detection is per page): heap.c on RV32 virt
    ran at 7 execs/s until its link script put the data a page away
    (heap-rv32.ld); 923/s after.
- **FZ-4. Sanitizers.** Heap: hook the allocator (malloc/free, newlib,
  pvPortMalloc/vPortFree, k_malloc, heap_caps_malloc) with redzones and
  quarantine: overflow, use-after-free, double free. Stack: guard below
  each task's stack (from the RTOS's TCBs) and a canary check. Null page
  and code writes. Reported as crashes with the access and the
  allocation's backtrace.

  **FZ-4 design (2026-11-28).** src/emu/sanitizer.zig, under `fuzz
  --sanitize` (and `emu --sanitize` for a replay), driven through
  `fuzz.Abi` (arguments, return value, return address and stack pointer
  by the calling convention) and two hooks: the engine's `on_pc` (before
  each block: function entries and returns) and the address space's
  memory hook (every guest access):
  - **P1. Allocator hooks.** By symbol: malloc/free/calloc/realloc,
    newlib's _malloc_r/_free_r/_calloc_r/_realloc_r, FreeRTOS's
    pvPortMalloc/vPortFree, Zephyr's k_malloc/k_free/k_calloc, ESP-IDF's
    heap_caps_malloc/heap_caps_free/heap_caps_calloc/heap_caps_realloc.
    At an allocation's entry the size argument grows by two 16-byte
    redzones and the call is remembered (return address, stack pointer,
    the caller's pc); at the return (the block at the return address
    with the same stack pointer) the result moves past the leading
    redzone and the allocation is recorded with its size and call site.
    A free's pointer goes back to the chunk's start, and the chunk is
    quarantined: the free actually releases the oldest quarantined chunk
    (its argument swapped), so the heap stays bounded (16 chunks or
    4 KiB held) and a freed chunk stays poisoned until it leaves the
    quarantine. Calls made inside an allocator (newlib's malloc calling
    _malloc_r, pvPortMalloc's own helpers) are the allocator's: neither
    hooked nor checked.
  - **P2. Checks**, on every access outside an allocator: a redzone
    (heap-buffer-overflow), a quarantined chunk (use-after-free), a free
    of a pointer that is not a live allocation's start (double-free,
    invalid-free); a write to the image's executable sections
    (code-write), any access in the null page (0-0xfff) where the image
    has nothing (null-deref); a write into the lowest 32 bytes of the
    running task's stack (stack-overflow), from FreeRTOS's pxCurrentTCB
    (its pxStack, at offset 48 on a 32-bit target, re-read whenever
    pxCurrentTCB is written), and FreeRTOS's 0xa5 fill there checked
    when the task is switched out (a canary for writes the hook
    missed). A finding requests a stop: the exec ends at the next block
    boundary as a crash, with the kind, the access (pc, address, size,
    read or write) and, for heap findings, the allocation (its address,
    size and the pc that called the allocator, and where it was freed).
  - **P3. State.** The allocation table and quarantine are part of the
    fuzz snapshot (saved at the start point, restored per exec), so
    allocations the boot made stay known.
  - **P4. Targets.** tests/firmware/fuzz/heap/: a Cortex-M (newlib-
    free: its own heap_4-style pvPortMalloc/vPortFree, FreeRTOS's API)
    and an RV32 bare build of one parser with a planted heap overflow
    (a length checked against the packet, not the allocation) and a
    use-after-free (a freed session read back), neither of which
    crashes without the sanitizer.

  **Done (2026-11-28).** As designed; the targets are
  tests/firmware/fuzz/arch/heap.c (not a directory of their own): a
  command parser over FreeRTOS's API (pvPortMalloc/vPortFree on a small
  first-fit heap with block headers, written for the test, not FreeRTOS's
  code) on a Cortex-M3 (fz-heap-cm.json) and RV32 virt, built -O0. Its 'N'
  copies a length checked against the packet into 12 bytes (the overflow:
  up to 4 bytes land in the allocator's slack), 'C' frees the session and
  keeps the pointer (the use-after-free with 'V' reading it, 'O' writing
  it; 'C' twice a double free). From one packet ("N" 4 "abcd" "O" 7 "V"),
  --sanitize --cmplog, 20,000 execs, twice each, the buckets:

  | target | heap-buffer-overflow | use-after-free (write) | double-free | use-after-free (read) |
  |---|---|---|---|---|
  | Cortex-M3 | exec 105 | 1815 | 1819 | 1823 |
  | RV32 | exec 69 | 1259 | 1263 | 1267 |

  Each minimised input replays under `emu --sanitize` (added: the same
  checks on an emu run, armed from the start point) to the same finding,
  exit 1, and without it runs clean (input-exhausted, exit 0). Reported,
  e.g. "sanitizer heap-buffer-overflow write of 1 at 0x2000003c,
  pc=0x000002ee; chunk 0x20000030 of 12 bytes allocated from
  0x000002c8", with the allocation's backtrace in triage. Cortex-M ~2,600
  execs/s Debug with the sanitizer (every access through the hook).
  On real RTOS firmware, for false findings: FZ-2's ESP-IDF app (FreeRTOS,
  newlib's malloc/_malloc_r, heap_caps_*, all hooked) from its boot
  snapshot, --sanitize, 3,000 execs (Debug, 320/s): one bucket, the
  planted bad-pc, first at exec 440 -- the exec FZ-2 records without the
  sanitizer, so the redzones and the quarantine changed nothing else.

  Findings / not done:
  - The stack guard and the switch-out canary are tested on a synthetic
    TCB (unit tests), not a running FreeRTOS scheduler: no FreeRTOS
    Cortex-M image with tasks is in the repo. pxStack's offset is
    FreeRTOS's default layout (48, or 96 on 64-bit); an MPU build's TCB
    differs. ESP-IDF's `pxCurrentTCBs[]` is taken as core 0's.
  - A campaign from `--start snapshot:` attaches after the restore: the
    boot's allocations are unknown, so their frees pass through
    unchecked (no false finding, a missed one possible).
  - Accesses from an interrupt taken inside an allocator call count as
    the allocator's.
  - The sanitizer's memory hook is unranged: every access leaves the
    fast path while it is on.
- **FZ-5. Crash triage.**
- **FZ-5. Crash triage.** Deduplicate by stop kind and backtrace hash;
  minimise each crash input; classify (bad PC, write-what-where, read
  out of bounds, sanitizer kind); `fuzz --json` and an MCP tool list them.

  **FZ-5 design (2026-11-28).** In the standalone loop, under
  `--triage` (and always under `--json`):
  - **P1. Signature.** Every crashing exec gets a cheap key (stop kind,
    pc, sanitizer kind); the first of each key is replayed once with a
    shadow call stack (at each block, a link register that changed to
    just past a block entered recently is a call's return address,
    pushed; reaching a stacked address pops to it), giving a backtrace.
    The crash's signature is (stop kind or sanitizer kind, hash of the
    pc and the backtrace's frames); crashes with the same signature are
    one bucket, counted.
  - **P2. Minimisation.** Each bucket's first input is minimised:
    chunks removed (halves down to single bytes) while the exec still
    gives the same signature's cheap key, then each remaining byte set
    to 0 where that holds too. Written to `<out>/triage/<sig>/`
    (`input`, `minimized`).
  - **P3. Classification.** bad-pc (a fetch from where nothing is, or
    an undefined instruction outside the image's code), write-what-where
    and read-out-of-bounds (a data fault on a write/read), the
    sanitizer's kind, crash-output (a console marker), other.
  - **P4. Output.** `crashes` in `ladybug.fuzz/1`: one object per
    bucket (signature, class, stop, backtrace, count, first exec, the
    input and minimised files, the sanitizer's report); text lines under
    `--triage`. Triage runs after the campaign, so its execs are not in
    the stats. The MCP tool `fuzz` runs a campaign on the open machine's
    image and machine and returns that object.

  **Done (2026-11-28).** src/emu/crashes.zig (keys, signatures, classes,
  minimisation: unit-tested) and src/fuzz_triage.zig. Changes from the
  design: the key of a fetch from nowhere is the link register at the
  stop, not the wild pc (the pc is the input's bytes: every crashing
  input of FZ-1's overflow has its own), and up to four inputs per key
  are replayed, so two paths to one place are two buckets. The class
  `write-what-where` comes from a taint replay (emu --triage's tracker,
  the fuzz stream as the source; `input_controlled`). Backtraces on the
  heap targets: parse <- main <- Reset_Handler (Cortex-M), parse <- main
  <- _start (RV32). Minimisation shrinks nothing on these targets (a
  packet is read whole before it is parsed: a shorter input never
  parses) but zeroes every byte the bug does not need, e.g. the
  overflow's to "01000000 4e2e 00...". The MCP `fuzz` tool is in
  mcp_check (4 buckets on the Cortex-M heap target, the overflow's chunk
  allocated by parse+0x60).

  Not done: AFL mode has no triage (AFL owns its crashes); the shadow
  stack is a heuristic (a function reusing the link register as a
  scratch register can add a frame).

  **FZ-3..5 gate (2026-11-28)**, Debug against this branch's ReleaseFast,
  a fresh worktree: 0 failed, 0 skipped. `fuzz` 17 of 17 (FZ-1's numbers
  and the Cortex-M campaigns unchanged), `fuzz-bugs` 16 of 16 in 116 s,
  `fuzz-boot` 3 of 3 (with esp32c3-cmplog), `mcp` 19 passed (the `fuzz`
  tool), trace/trace-opt1/trace-defer 120 identical each, snapshot 120
  restore exactly, python 69 passed.
- **AN-1. Data-flow queries.** src/ir/taint.zig exposed: "where does the
  input (UART, fuzz buffer, a memory range) reach", "what decides this
  branch", as CLI and MCP tools.
- **AN-2. Reverse watchpoints as a tool.** "When was this byte last
  written, by which instruction", "what was this register N instructions
  ago", over M12.SI's reverse execution, in MCP.

**W4. The target's world.**
- **IO-1. Networking.** An Ethernet MAC model (STM32 ETH, the ESP32's
  EMAC, virtio-net/ smc91x where QEMU has one to compare) and the ESP
  Wi-Fi as a packet interface, bridged to a host TAP device, a pcap file,
  or a fuzz input. Acceptance: an lwIP/ESP-IDF example answers a ping and
  a TCP echo; packet fuzzing finds a planted parser bug.
- **IO-2. Bus devices.** I2C and SPI bus models with attachable device
  models -- 24Cxx EEPROM, SPI NOR flash, a scriptable sensor, an SSD1306
  display (framebuffer dumped as an image) -- plus flash/NVS/FAT/LittleFS
  images mounted from host files.
- **IO-3. USB.** A USB device controller model (STM32 OTG_FS, nRF USBD)
  exposed to the host over usbip, and USB descriptor/setup fuzzing.
- **IO-4. Recorded hardware as a reference.** A trace format for device
  accesses recorded on real hardware (from a logic analyser, a debugger
  log or an ETM/ITM trace the user records -- ladybug never drives the
  hardware); `ladybug diff --reference hw:FILE` and replay of recorded
  register values as a model (ladybug's M18 replay, per device).

**W5. Outside the repo.**
- **PK-1. Packaging.** Release builds for Linux x86-64/aarch64 and macOS,
  a Docker image with the toolchains, QEMU and the oracles, and the
  Python bindings as a wheel (pyproject already exists) bundling
  libladybug. A one-command setup for an agent on another machine.
- **PK-2. Ghidra and IDA.** Coverage (drcov exists; Lighthouse format),
  plus a Ghidra script / IDA plugin importing RH-3's names, RH-4's device
  map and SVD peripherals as memory blocks and labels.
- **PK-3. Behavioural diff of two firmware versions.** Run the same input
  on both, align by function (RH-3 names or symbols), and report where
  control flow, device accesses or output diverge -- for patch analysis.

Order: W1 and W3 first (RH-1+RH-2, RH-3+RH-4, FZ-3..5), then W2 and AN-1/2,
then W4 and W5. Acceptance per item as above; all existing gate results
unchanged.

**RH-1, RH-2 design (2026-11-28).** Where things live, and what is
reused rather than rebuilt:

- *The library is files, the matching is Zig.* `plugins/lib/` holds the
  Lua models (`stm32.lua`: RCC by family F1/F4/L4-G4, PWR F4/L4-G4,
  FLASH, GPIO v1/v2, USART v1/v2, TIM; `nrf.lua`: CLOCK, POWER, UART,
  UARTE, RTC, TIMER, GPIOTE; `sifive.lua`: UART, PRCI, GPIO for the
  FE310) and `plugins/lib/manifest.json` (`ladybug.model-library/1`): one
  entry per model with the SVD peripheral names and device globs it
  matches, its base address per family (for a run without an SVD), its
  size, `args`, what it covers and what it leaves out. Entries may name a
  model in an existing shipped plugin (`plugins/ns16550.lua`,
  `plugins/uart.lua`'s PL011, `plugins/sp804.lua`, `plugins/esp32c3.lua`'s
  UART/TIMG/SYSTIMER) instead of copying it. The library is found in the
  source tree the binary was built from (`build_options.src_root`), else
  installed under `share/ladybug/plugins/lib`; `--library DIR` overrides.
- *Matching* (`src/modellib.zig`): per unmodelled report window, a model
  matches by (a) the SVD peripheral name (`USART2` against `USART*`) and
  device name (`STM32F429*` against the model's globs), or (b) with no
  SVD, its base address inside the window for the image's family. The
  family is `--family`, else the SVD's device name, else a fingerprint of
  the image's bytes (`stm32f4xx`, `nrf51`, `esp32c3`, `fe310`/`freedom-e`
  strings, HAL symbol names), else unknown -- and then an address match
  is taken only when one family's model claims the address, and says so
  in a note. A 4 KiB page window (no SVD) may hold several matched models
  (an F4's RCC at 0x40023800 and FLASH at 0x40023c00 share a page): each
  is wired at its own base, and the page's registers no model covers get
  a scaffold stub over the gap, as before. `--no-library` is the old
  behaviour. The scaffold JSON's `plugins[]` gain `library` (the manifest
  id) and `covers`/`leaves_out`; the notes say why each matched.
- *The measure* is the report's: `ladybug.mmio-report/1` gains `summary`
  (`windows`, `unmodelled_windows`, `registers`, `sites` -- distinct
  device-access pcs, which only grows as a boot gets further --
  `stuck_polls`, `first_stuck`), and tests/firmware/library_check.py
  (percommit `library`) runs the same N-round loop (run, report, scaffold
  the next round) with stubs and with the library on each target, and
  compares the last rounds' summaries and consoles.
- *HLE is a session's, over the instrumentation core.* `src/hle.zig`: a
  set of replaced functions, each an `on_pc` hook at its entry (the Thumb
  bit dropped) calling a Lua handler in the analysis sandbox
  (`lua.Script.loadAnalysis`, as `--script`). A handler library is a Lua
  file returning `{ name, handlers = { HAL_Delay = function(call) ... } }`;
  the handler gets a `call` object -- `call:arg(i)`, `call:ret(v)`,
  `call.ra`, `call:cstring(a)`, `call:read/write`, `call:console(s)`
  (the machine's console sink, so `--end-output` and `console` in the JSON
  see it), `call:icount()`, `call:log(s)`, `call:stop()` -- and returns
  nothing to replace the call, or `false` to let the body run. ladybug
  then returns to the caller by the frontend's convention (below) without
  executing the body. Libraries ship in `plugins/hle/` (`stm32_hal.lua`,
  `nrf_sdk.lua` -- nRF SDK and Zephyr, `esp_idf.lua`, `libc.lua` for the
  printf family and `puts`/`putchar`); a bare name resolves there.
- *Conventions* (`hle.Abi`), at the entry before the first instruction:
  AAPCS (r0-r3 then the stack; r0; return to lr, on the A profile the
  T bit from lr bit 0 -- interworking -- and on the M profile an
  EXC_RETURN lr refused), AArch64 (x0-x7; x0; x30), RISC-V (a0-a7 then
  the stack; a0; ra), Xtensa windowed (before `entry`: the caller's
  `callN` left PS.CALLINC = N, the arguments in a(4N+2)..a(4N+7), the
  return address in a(4N) with the window increment in its top two bits;
  the result goes to a(4N+2) and the pc to a(4N)'s low 30 bits with the
  pc's top two -- the window never rotates) and call0 (a2-a7; a2; a0;
  chosen when the function does not start with `entry`), MIPS o32 (a0-a3
  then sp+16; v0; ra), SysV x86-64 (rdi, rsi, rdx, rcx, r8, r9 then
  rsp+8; rax; pop the return address) and i386 cdecl (esp+4; eax; pop).
- *Configured by* the machine file's `"hle": [{ "library": "stm32_hal",
  "functions": ["HAL_Delay", "HAL_GetTick", "HAL_UART_Transmit"] }]` (a
  function is a symbol, `SYMBOL=HANDLER`, or `0xADDR=HANDLER`; no
  `functions`: every handler whose symbol the image has), `emu --hle
  LIB[:FN,...]` (repeatable, added to the machine's), and MCP's `hle` tool
  (adds entries to the session's machine and reloads it). The C API
  builds a machine file's `"hle"` at open, so the MCP session has it.
- *Marked in traces*: a replaced call is a binary-trace `event` of a new
  kind 4 (`hle`: number = the entry's index, from = the function, to =
  the return address) and a `log` record `hle: NAME(args) -> value`;
  `trace info` counts them; `emu --json` gains `hle` (each function, its
  address, its calls). An instruction trace shows the call going to the
  entry and the next instruction at the return address, with the event
  between.
- Checks: unit tests in modellib.zig, hle.zig (each convention on a
  synthetic state) and scaffold.zig; tests/firmware/hle_check.py
  (percommit `hle`): the G474 HAL trial firmware with no UART or timer
  model gets to `tick 2` with HAL_UART_Transmit/HAL_Delay/HAL_GetTick
  replaced, the trace's events, and one function per frontend (built
  test programs) through each convention.

**RH-1, RH-2 results (2026-11-28).** Done as designed, with these
decisions and changes:

- *No family, no address match* (changed from the design's "one family's
  claim"): 0x4000c000 is an nRF's TEMP and the example hello's UART, so
  an address alone is no evidence. Scaffold says when some family has a
  model at an unmatched window ("give --family"). The family came from the
  image's strings on every target without an SVD (`stm32f4xx` 318 times
  in the PLC, `freedom-e300-hifive1` in the FE310's) and from the SVD's
  device name otherwise.
- A page window (no SVD) takes every instance of the family it overlaps,
  each at its own base; what they leave gets stubs per run of 1 KiB
  blocks. A large model (the FE310's CLINT, 64 KiB) matches the page its
  mtime read fell in. Two manifest features came from the targets: a
  family's `memory` map (the FE310's DTIM is not in its segments: the data
  segment's load address is in flash), and `rom_writes` (MicroPython
  faulted until the flash region sent its stores to the NVMC model, as the
  curated nrf51-microbit machine does). L4 and G4 share the PWR and FLASH
  models; the G4's RCC is AG-7's.
- The measure is the report's new `summary`. tests/firmware/library_check.py
  (8 rounds at most of 3M instructions, until scaffold adds nothing; both
  arms from the same first machine, so the stub arm gets the FE310's
  memory map too), Debug build:

  | Target | stubs: rounds, sites, stuck, console | library: rounds, sites, stuck, console |
  |---|---|---|
  | P2IM PLC (F429, no SVD) | 2, 46, 1 (PWR.CSR ODSWRDY), 0 B | 3, 114, 0, 0 B: in `Modbus::poll` |
  | P2IM CNC (F407, no SVD) | 2, 32, 1 (RCC.CR HSERDY), 0 B | 3, 184, 1 (USART2 RXNE: waiting for G-code), 891 B: GRBL's `$0=`... |
  | MicroPython (nRF51, SVD) | 3, 11, 1 (CLOCK HFCLKSTARTED), 0 B | 6, 210, 0, 122 B: the banner and `>>> ` |
  | AG-7 STM32G474 (SVD) | 2, 37, 1 (RCC.CR PLLRDY), 0 B | 4, 134, 0, 104 B: banner, `SYSCLK 170000000 Hz`, `tick 0` |
  | AG-7 FE310 (no SVD) | 2, 4, 1 (PRCI hfrosccfg), 0 B | 4, 35, 0, 84 B: `core freq at ... Hz`, `hello world!`, exit code 0 |

  The stubs stall at the first poll they cannot answer because scaffold
  never regenerates a device it modelled (by design: the next bit is a
  line the agent adds); the library models answer the whole family of
  polls. All five in about 25 s, run in parallel.
- *HLE*: handlers register with `handler(name, fn)` (an analysis load
  drops a chunk's return value). On the STM32G474 trial firmware with no
  peripheral at all, `stm32_hal` gets to `tick 2` in 10007 instructions
  (the banner and clock line exact); on the library's machine with its
  UART and timer models removed, HAL_UART_Transmit/HAL_Delay/HAL_GetTick
  alone get there; ESP-IDF's hello_world on the C3 (names from the app
  ELF, `"symbols"`) runs to esp_restart in 2,478,596 instructions,
  vTaskDelay x11; every arch suite's t_hello with puts_/report replaced
  -- v6m, v7a, a64, mips, mipsel, riscv, riscv64, xtensa (windowed),
  xtensa-lx106 (CALL0), x86-64 -- and v7a's t_be_t (Thumb main, ARM
  report) prints the unreplaced run's reports. A 400k-instruction trace of
  the G474 has 882 replaced calls. Checks: hle_check.py (percommit `hle`,
  19 checks), library_check.py (`library`, 16), test_mcp's `hle` tool.
- MCP `hle` writes a copy of the session's machine (relative paths made
  absolute; a bare "uart.lua" stays a search name unless it is the
  machine file's) with the entry added, and reloads with the state kept;
  a bad entry puts the machine back. A handler library's own state is not
  in a snapshot (documented): a restored run's HAL_GetTick restarts from
  the instruction count.

Found and fixed on the way: the loader read no symbols from a big-endian
ELF (MIPS BE had none for the debugger, `--profile`, `--start pc=`), and
cleared bit 0 of every symbol on every machine (an x86 hook landed a byte
early); a script's `sp`/`lr`/`pc` were ARM's names on every architecture,
so `cpu.pc = x` on RISC-V wrote nothing and `cpu.sp` on MIPS read r13;
scaffold refused a vector table whose SP has its low bits set (the CNC's
0x2001ffff -- it took the CNC for armv7a) and, extending a machine, made a
bare plugin name absolute against the machine's directory.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 0 failed, 0 skipped -- trace 79 of 79
identical (and -opt1, -defer), snapshot 79 restore exactly, tracejoin 120,
jit 160, fuzz 17 of 17 (numbers unchanged), agent 14, mcp 17 (19 tools),
`library` 16 of 16 in 27 s, `hle` 19 of 19 in 21 s, python 70 passed,
run-c/run-lua pass=60, every kernel fingerprint, arch all. agent_check's
PLC case and mcp_check's stub-editing story now ask for `--no-library`
(their subject is the stubs); agent_check's ESP32-C3 case gets the
library's TIMG0 (esp32c3.lua's) instead of a stub and still loads the app.

Not done: STM32H7 (RCC/PWR by D-domain differ; no target here), the F0/F3/
L0/G0 families, an ESP32 (Xtensa) UART/timer set; UARTE receive DMA, GPIOTE
pin events, TIM compare/capture; nrf_sdk's handlers tested only through the
convention check, not on an nRF5 SDK or Zephyr image with symbols (none
here); esp_flash_read not exercised; HAL_UART_*_IT/_DMA do not call their
completion callbacks; floats in fmt.lua print `<float>`; the i386 cdecl
convention is unit-tested only (the x86 suite runs in long mode); handler
state in snapshots.
**RH-3, RH-4, PK-2 design (2026-11-28).** docs/static-analysis.md is the
user's view.

- *RH-3 signatures.* FLIRT's shape, in a text format of our own
  (tools/sigs/gen_sigs.py's docstring): per function the size, a CRC-32
  with every relocated byte zeroed, a 32-byte prefix with the masked bytes
  `..`, the masked runs, and the call references (offset, encoding,
  callee). Masks come from the objects' relocations, not from decoding
  instructions; the matcher turns a reference back into a target with the
  relocation's own arithmetic (Thumb BL/B.W, ARM BL, JAL, AUIPC+JALR, C.J,
  a word). Scan: every aligned offset is looked up by four unmasked bytes
  within a signature's first 20 (an index on (anchor offset, word)); the
  prefix, then the CRC, decide. Short functions (fewer than 12 unmasked
  bytes, swept: 8 gives 0.983/0.811, 12 0.990/0.802, 16 0.993/0.775, 24
  0.996/0.748 over all images) are named only through the call graph;
  equal bodies are told apart by what they call; ties and the call graph
  iterate together. Database: compiled in (`@embedFile` of gzip, decoded by
  M17's `gunzip`), `--sigs` for more. Sources pinned in
  tools/sigs/build_sigs.sh: newlib/nano/libm/libgcc of GNU Arm Embedded
  6-2017-q2-update (the P2IM firmware's: the PLC's newlib-nano matched 48
  of 48 functions exactly, the CNC's newlib, libm and libgcc 110 of 110)
  and Arm GNU 14.2.Rel1, four multilibs each; STM32F4 HAL v1.7.6 (the
  oldest on ST's GitHub; P2IM used a 2017 one: at -Og, the PLC's flags, 52
  of its 68 HAL functions match exactly anyway) and STM32G4 HAL v1.2.7,
  each at -O0/-Og/-Os/-O2; ESP-IDF v5.5.6 linked into hello_world and
  uart_echo with `-Wl,--emit-relocs` -- RISC-V signatures must be the
  *linked* bytes, since relaxation rewrote 486 of hello_world's 846 library
  functions (a JAL for AUIPC+JALR, GP-relative addressing). HAL's
  stm32_hal_legacy.h and CMSIS's core_cm4.h `#define OLD NEW` lines become
  aliases. 25k Thumb signatures in 1.0 MB, 1k RISC-V in 62 KB.
- *RH-4 triage.* Image facts through `identify.open` (M17's detection and
  base finder; scaffold's Cortex-M flash regions). The device map lifts
  with the frontends' own lifters: `Session.liftAt` (new, additive) on a
  session built from a machine made in memory (`Options.machine_text`,
  additive: one RAM region per 1 MiB span of the segments, an alias region
  for an image linked to run from its STM32 boot alias). Constant
  propagation is an abstract interpreter over the lifted IR: constants,
  `interp.evalScalar` for every `isFoldable` op, loads from constant bytes
  (code -- a linker often makes the text segment RWX, so "not writable" is
  no test -- read-only segments, a raw image), a forward dataflow over
  each function's blocks (exits' register states, a meet where paths join;
  inside a block, writes after a forward branch are forgotten at its
  label, a helper call forgets the globals but the link register). A call
  is an exit writing its own end to the link register: the target becomes a
  function, the walk continues at the return with the callee-saved
  registers. Interprocedural in passes: a callee is walked once per
  distinct argument state its direct calls pass (up to 4, then their meet)
  -- context-insensitive lost ESP-IDF's `systimer_hal_init`, called with
  two contexts -- and a RAM word every constant-address store writes with
  one value reads as it. Code pointers handed to a helper (Thumb's BLX/BX
  through a register, CMSIS startup's `ldr r0, =SystemInit; blx r0`)
  become functions. The M profile's FPU is switched on first (CPACR,
  FPCCR.ASPEN through the address space) or FP code lifts as faults
  (Espruino walked 24 functions before, 504 after). Device space: the
  Cortex-M peripheral and system regions, the ESP32-C3's window, else
  outside the image.
- *`emu --names FILE`* (additive) feeds identify's/triage's names to the
  `--json` stop and the report's symbols, so a stripped image's polls and
  backtraces name HAL functions (and scaffold's models, through the
  report). RH-2 resolves by the image's symbols; giving it these names is
  an integration left to RH-2.
- *PK-2.* A Java GhidraScript (no Python in Ghidra 12 without PyGhidra;
  Gson ships with Ghidra) and an IDAPython script over the same JSON;
  triage `--svd` emits `peripherals` for them. Coverage: M12.SI's drcov is
  already Lighthouse's v2 format (module per segment, named by the file);
  the Ghidra script bookmarks and colours the covered blocks, the IDA one
  colours them.
- MCP tools `identify` and `triage` (no machine needed; triage's lists
  trimmed for an agent's context), a rehost skill step 1 line, docs/json.md
  `ladybug.identify/1` and `ladybug.triage/1`, checks `identify`, `triage`,
  `ghidra` in percommit.

**RH-3, RH-4, PK-2 results (2026-11-28).**

- identify, as if stripped (identify_check; truth: the images' own
  symbols, any FUNC at the address; an alias counts): precision 0.990,
  recall 0.802 over 15 images. PLC 0.97/0.70, CNC 0.99/0.53, Reflow Oven
  0.96/0.51, Gateway 0.96/0.54, Console 1.00/0.85, Soldering Iron (LTO)
  0.87/0.13, Drone 1.00/0.22, Robot (gcc 7) 0.97/0.21, Heat Press and
  Steering (Arduino, gcc 4.8) 0.93/0.16 and 0.90/0.13, AG-7's G474 app
  1.00/1.00 (78 of 78), ESP32-C3 hello_world and uart_echo (the RISC-V
  signatures' sources) 1.00/0.96, crypto and fuzz (not) 0.98/0.92 and
  1.00/0.96; MicroPython (no symbols) 78 named, all newlib. The PLC with
  its symbol table zeroed and as a raw .bin (base found) gives the same
  101 names. A run of identify takes 20-60 ms.
- What is wrong is mostly version drift: v1.7.6's `SMBUS_Slave_ADDR` has
  the bytes of the 2017 `I2C_Slave_ADDR`, `ETH_Delay` and `RCC_Delay` are
  the same static helper, an app function at -O0 can look like a weak
  callback. Recall is bounded by the compiler and flags: the P2IM images
  built by other gccs, or with LTO, match only newlib's assembler routines.
- triage: the facts on every image tried (P2IM, MicroPython v1.9.2-34,
  Espruino 2v25, Zephyr's CVE build with GCC 9.2.0, ESP-IDF v5.5.6 from
  the app descriptor with FreeRTOS, the FE310 trial's esp newlib, the
  Xtensa ESP32 without a device map) in 0.05-0.3 s. The device map against
  real runs' device access sites (triage_check): the PLC 29 of 29 (3M
  instructions), MicroPython 7 of 7 (2M; before code pointers and the
  system region it was 2), the ESP32-C3 hello_world's app 353 of 888 (0.40;
  338 before argument contexts and RAM words) -- ESP-IDF's drivers reach
  most register blocks through heap or context pointers the propagation
  does not follow. The PLC's map has HAL_RCC_OscConfig on ten RCC
  registers and HAL_PWREx_EnableOverDrive reading PWR.CSR (AG-2's stall)
  before any run.
- Ghidra 12.1.2 headless (ghidra_check): 101 of identify's 101 names are
  Ghidra functions, 199 imported references for the 171 device accesses
  (comments "reads RCC.CR"), 67 of 67 drcov blocks bookmarked, the nRF51
  SVD's peripherals volatile blocks with register labels; 16 s for both
  images. The IDA script is not run: no IDA here.

The gate (Debug against this branch's ReleaseFast, a fresh worktree):
0 failed, 0 skipped -- trace 79 of 79 identical (and -opt1, -defer),
snapshot 79 restore exactly, fuzz 17 of 17 (numbers unchanged), agent 14,
mcp 17, identify 34 (18 s), triage 17 (115 s), ghidra 10 (21 s), python
69, run-lua pass=60, every kernel fingerprint, arch all. Two reruns:
run-c alone (pass=60; in the full run it raced run-lua's make of the
same stm32vldiscovery tests, pass=49 and a missing t_unaligned.elf), and
ghidra after a fix -- Ghidra refuses a project path with a `.`-element
(percommit's scratch is tests/firmware/.cache), and the check had exited
0 silently on that; it now prints the failure and puts the throwaway
project in /tmp (or $LADYBUG_GHIDRA_PROJECTS) when its own path has one.

Not done: device maps for MIPS, Xtensa, AArch64/A32 and x86 (their pc,
link and delay-slot conventions; MIPS's `btarget`); a sound treatment of
stores through unknown pointers (they are ignored, so a RAM word can be
wrong where one aliases it); FreeRTOS and Zephyr signatures for ARM (no
pinned build of either here: FreeRTOS is found by names and strings);
signatures from a FreeRTOS/Zephyr/nRF SDK the repository does not build;
Xtensa signatures (the ESP32 hello_world gets none); feeding identify's
names into RH-2's handler resolution.

**AG-8, AG-9, AN-1, AN-2 design (2026-11-28).** Where things live, and
what is reused rather than rebuilt:

- *AN-2 first: a timeline in the C API.* The debugger's reverse execution
  (src/emu_debug.zig: keyframes in a snapshot tree, a store log, `goto`)
  lives inside the REPL; the MCP session is the C API's. So the C API's
  machine gets a timeline of its own (src/timeline.zig, reusing
  `emu_debug.StoreLog` and the machine's `snaptree.Tree`): `lb_timeline_enable`
  (keyframe interval, default 1M instructions) takes a keyframe now and
  hooks stores; every `lb_run` past the frontier runs keyframe to
  keyframe; `lb_timeline_seek(n)` restores the last keyframe at or before
  `n` and runs forward quietly (a keyframe is taken at the frontier first,
  so coming back is a restore); `lb_last_write_json(addr, len, count)`
  answers from the store log; `lb_reg_last_change_json(name)` replays
  the segments newest first with a retire hook watching the register.
  While replaying: console and log sinks muted, the report, output watch,
  unmodelled stops, watchpoints and breakpoints off, the recent-blocks
  ring put back after. Determinism needs the console input the original
  run had: `lb_console_input` while the timeline is on takes a keyframe
  that records the input buffer, and a replay from it uses that buffer, so
  bytes that arrived later are not seen early. State changed by hand
  (registers, memory, console input) drops the future and keyframes here,
  as `EmuDebug.diverged`; a snapshot restore or a reset starts the
  timeline again (its past is not this run's). MCP's `reverse` tool:
  `start`, `status`, `last_write` (with `goto`), `registers` `ago` N / `at`
  N, `memory` at N, `last_change` of a register, `goto` N, `stop`.
- *AN-1: label taint.* src/ir/taint.zig's tracker is a bool per byte; a
  data-flow query needs which source. Additive: an optional label plane
  (`u64` masks, one bit per source, bit 63 the overflow "other sources")
  beside the bools, a label memory shadow, and an observer told about
  conditions (`brcond`, `movcond`), loads and stores through input-derived
  addresses, and stores of input-derived values to the pc; the
  interpreter calls `tk.condition` at `brcond` and sets `tk.pc` at each
  instruction boundary (two lines; the triage path is unchanged).
  src/dataflow.zig owns the sources and the report: `console` (an MMIO
  read during which console input was consumed: label per byte), `fuzz`
  (an unmapped `fuzz` read or a device read consuming fuzz input),
  `mmio:ADDR[+LEN]` (reads of those registers, one label per register),
  `mem:ADDR+LEN[:bytes]` (tainted at start; one label, or one per byte).
  With no source: console, fuzz and every device read. The report
  (`ladybug.dataflow/1`): the labels, the decisions (each condition the
  sources reach: pc, symbol, executions, tainted executions, sources, the
  last compared values and outcome), input-indexed loads/stores, tainted
  indirect jumps, device writes of tainted values (input reaching a
  device), the RAM it landed in (coalesced ranges), registers tainted at
  the end; with `--taint-branch ADDR` (or `branches`), what decides each
  named branch even when nothing tainted it ("not reached by any source").
  CLI: `emu --taint SPEC ... [--taint-branch ADDR] --dataflow FILE`; C
  API `lb_dataflow_begin(spec_json)`, `lb_dataflow_json`,
  `lb_dataflow_end`; MCP `dataflow` (sources, branches, run arguments: a
  run with tracking, its stop and the report).
- *AG-8: forks are processes.* "Copy-on-write over the dirty-page
  snapshots": the server forks itself (os.fork) once per candidate, after
  restoring the base snapshot; each child owns a copy-on-write image of the
  whole machine (guest RAM, devices, the snapshot tree, so every in-memory
  snapshot is restorable in every fork) and pays only for the pages it
  dirties. A child serves the same tools over a pipe; the parent proxies.
  Forks run in parallel on separate cores (a `compare` sends every run
  before reading any result). A candidate is the base's files, or its own
  `plugins`/`machine`/`hle` entry (applied in the child by the existing
  reload, state kept). Several machines per server: every tool takes an
  optional `machine` (default the current one); `machines` lists (with
  each fork's private dirty memory from /proc), selects, opens another
  in-process machine, closes; `compare` runs the same goal (`until_output`,
  `until_pc`, budget) on each and ranks by goal reached, then stuck polls,
  then the report's `sites`, then console bytes; `keep` makes one current
  and closes the rest. POSIX only (os.fork); a server without fork says so.
- *AG-9: the benchmark is files plus two scripts.* tests/agent-bench/:
  `tasks.json` (`ladybug.agent-bench-tasks/1`: image, SVD, goal -- console
  text, a function reached -- budget, time limit), `prompt.md` (the task
  as a fresh agent sees it: the skill's path, the tools, the output
  contract: `OUT/machine.json`), `score.py` (runs the agent's machine on
  the image with the bindings and scores the goal: success, instructions
  to the goal, console), `run.py` (the runner: per task a fresh directory
  and a headless `claude -p --output-format stream-json` with
  `--mcp-config` naming `ladybug mcp` and `--strict-mcp-config`, or
  `--mode cli` without it; parses the stream for tool calls, rounds
  (`emu`/`run` invocations), wall time, cost; scores; writes
  `ladybug.agent-bench/1` results). `reference/` holds a known-good
  machine per task. The gate check (`agent_bench`) validates the task
  file, scores every reference (success) and a stub machine (failure),
  and parses a recorded transcript fixture: never an agent.

**AG-8, AG-9, AN-1, AN-2 results (2026-11-28).** Done as designed, with
these decisions and findings:

- *AN-2, reverse execution in MCP.* src/timeline.zig over the C API's
  machine (C API version 3: `lb_timeline_enable/disable/seek/json`,
  `lb_last_write_json`, `lb_reg_last_change_json`); MCP `reverse`. A run on
  the timeline goes keyframe to keyframe and stops where the uncut run would
  have (a stop, a watchpoint or unmodelled access reported between chunks, a
  breakpoint at a chunk's end). `last_change` replays the segments newest
  first with a new, additive engine hook (`retire_observer`, an
  `on_retire` that is not the trace's), and refuses the pc (the state holds
  it only at block ends). On GRBL given `$$\n`: 6M instructions on a
  timeline (500k keyframes) in 2.7 s Debug, 13 keyframes, 873,420 stores;
  the line buffer's `$` was last written by `protocol_process+0xcc` at
  instruction 71717; registers 1000 back and r4's last change
  (`debounce_isr+0x86`, 0.7 s) with the machine left where it was; `goto`
  the write prints nothing. A replay mutes the console and log, pauses the
  report (a new `paused` flag in mmio_report.zig), turns the output watch,
  unmodelled stops, watchpoints and breakpoints off and puts the
  recent-blocks ring back; C hooks and Lua scripts do see it (documented),
  and an HLE handler's call counts grow. A run from the past re-executes
  and prints again, as the firmware would.
- *AN-1, data-flow queries.* The label plane is additive in
  src/ir/taint.zig (`labels: ?LabelPlane`, `Observer`; bool-only triage
  unchanged) and two lines in the interpreter (`tk.condition` at `brcond`,
  `tk.pc` at each boundary). src/dataflow.zig: sources, the label shadow,
  `ladybug.dataflow/1`. `emu --taint SPEC --taint-branch ADDR --dataflow
  FILE`, `lb_dataflow_begin/json/end`, MCP `dataflow` (a run with tracking,
  detached after). Console bytes needed a change from the design: GRBL's
  USART takes a byte from the input on a status read and returns it on the
  data register's later read, so "the read during which input was
  consumed" labelled the wrong access. A consumed byte now waits, and labels
  the next device read whose value it is (an address-space hook sees the
  value). On GRBL: three labels, each delivered by `usart_getc` reading
  USART2.DR; 17 decisions in serial_rx_hook, protocol_process and
  protocol_execute_line; `$$` in the line buffer at 0x20000d10;
  `protocol_execute_line+0xe` decided by `console[0]`; 9 s for 6M
  instructions in Debug (the exact form). The MCP tool gives the same 17
  decisions. 63 labels, then a shared "other". Control dependences are
  not followed; on ARM a branch's compared values are the flag and 0.
- *AG-8, forks.* The server holds machines (python/ladybug/mcp.py `Hub`):
  `main`, others from `machines {action: open}`, forks. A fork is
  `os.fork` of the server after restoring the snapshot: a copy-on-write
  image of the whole machine, snapshot tree included, serving the tools
  over a pipe. Every tool takes `target` (`open` already has `machine`).
  `compare` sends every fork its run before reading any result. `keep` of a
  fork exports its state, snapshots and breakpoints into an in-process
  machine, so it can be forked again. On AG-7's G474, forked four ways at
  HAL_RCC_OscConfig (the agents' machine twice, scaffold's as is, plus an
  empty plugin): an identical fork costs about 1.8 MiB private dirty; a
  candidate with its own machine file costs about 14 MiB (the machine is
  rebuilt). Comparing all five to `tick 2` took 14.6 s against 14.1 s for
  one alone; the agents' two rank first (120 sites, no stuck poll), the
  scaffolded ones stall on a poll (26 sites). The only other thread at a
  fork is the Lua watchdog, which marks a forked child (pthread_atfork):
  in a fork, Lua timeouts are off.
- *AG-9, the benchmark.* tests/agent-bench/: five tasks, the prompt,
  score.py (the bindings, the task's budget), run.py (a headless `claude
  -p --output-format stream-json --strict-mcp-config`, with `--mcp-config`
  naming `ladybug mcp` in mcp mode; tools limited to file tools, the
  ladybug binary, `timeout` and a few shell commands). The PLC's reference
  is the model library's machine (library_check's last round). First run,
  MCP mode, this branch's Debug build, the default model:

  | Task | Success | Rounds | Tool calls | Wall | Cost |
  |---|---|---|---|---|---|
  | fe310-hello | yes | 3 | 7 | 2.3 min | $0.39 |
  | g474-hal | yes | 4 | 12 | 6.0 min | $0.43 |
  | cnc-grbl | yes | 3 | 8 | 1.2 min | $0.41 |
  | plc-modbus | yes | 5 | 8 | 1.2 min | $0.39 |
  | upy-microbit | yes | 3 | 9 | 2.1 min | $0.44 |

  None read an answer. *Every agent used the CLI only*: the MCP server was
  connected in each (`mcp_servers: ladybug:connected`), and no agent
  called an MCP tool. With the model library a boot takes one or two
  rounds of `emu` and `scaffold`, and the CLI loop is enough, as AG-7
  found. A benchmark that rewards the MCP tools needs tasks where a round
  is expensive: long boots past a snapshot, or a choice between models.
  Not run: cli mode, repeats.

Found and fixed on the way:
- A forced snapshot restore onto a machine with a different device set
  (MCP `reload` after adding a peripheral to the machine file, a fork's
  candidate machine) panicked in `restoreDevices` (a for loop over
  slices of different lengths). Devices now match by name; a device the
  snapshot lacks stays at reset (`Session.applyDevicesByName`).
- The test plugin's USART (tests/firmware/plugins/stm32.c) left
  `rx_drained`/`rx_next` out of its saved state. After a run drained the
  console input, restoring to before the input was read never read it
  again (seen on 7b5facf). Both are saved now; a blob of the registers
  alone still restores.
- Restoring a snapshot rewinds the console input (its position is in the
  snapshot), so input given again after the restore is read twice. This
  is by design, and docs/mcp.md now says so.

- RH-1 had left agent_trial_check's scaffold expectation stale: since
  the model library's FE310 map, scaffold gives QSPI flash at 0x20000000
  and a `dtim` at 0x80000000, not `flash` at 0x20400000 and `ram`. The
  check now asks for a ROM over the load address and a RAM at 0x80000000,
  under any name.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 0 failed, 0 skipped once agent_trial's
expectation was fixed (that check failed in the full run and passes 6 of
6 alone). trace 79 of 79 identical (and -opt1, -defer), snapshot 80
restore exactly, tracejoin 120, jit 240, fuzz 17 of 17 (numbers
unchanged), agent 15, mcp 17, library 16, hle 19, `analysis` 23 of 23 in
73 s, `fork` 15 of 15 in 64 s, `agent_bench` 12 of 12 in 83 s, python 73
passed, run-c/run-lua pass=60, every kernel fingerprint, arch all. The
first full run filled the user's /tmp quota (the scratch builds, other
agents' files) and wrote no results; it was run again after clearing the
caches.

Not done: a register's last change on a machine with several cores
(the observer counts every core's retires and reads the focus core's
state); taint across a timeline replay (a query is one run); labels by
fuzz-input offset through a model that buffers input (only direct reads);
the benchmark in cli mode and repeated (variance); forks on a non-POSIX
host; a fork of a fork without `keep` first.

**IO-1..IO-4 design (2026-11-28).** The target's world goes through two
new host services a model reaches from `dev`, so every device model stays
a sandboxed Lua script and every byte that crosses into the host is one a
machine file named:

- *Host files* (`src/emu/hostio.zig`). A peripheral entry's `"files":
  {"image": "flash.bin", "fb": {"path": "fb.png", "write": true, "size":
  "4M"}}` names files relative to the machine file. The host reads each
  into a buffer at setup (`size` pads or creates it, with `fill`), the
  model sees it as `dev:file_read(name, off, len)`, `dev:file_size(name)`,
  `dev:file_write(name, off, bytes)` and `dev:file_set(name, bytes)`
  (writes only to a `"write": true` file), and the host writes a changed
  writable file back when the machine is torn down (`dev:file_flush`
  sooner). The buffers are part of the device's snapshot when writable, so
  a fuzzer's restore puts an EEPROM back. A script still cannot name a
  path: the sandbox is unchanged.
- *A packet port* (`src/emu/netdev.zig`). A peripheral entry's `"net":
  {...}` gives the model one Ethernet port: `dev:net_send(frame)`,
  `dev:net_recv()` (a frame or nil), `dev:net_pending()`. Backends, any
  of which may be combined with `pcap` (every frame both ways written to a
  pcap file): `"pcap_in": FILE` (frames from a pcap file, one per
  `net_recv`, each no sooner than `gap` instructions after the last),
  `"socket": PATH` (a Unix stream socket, QEMU's `-netdev stream` framing:
  a 4-byte big-endian length then the frame -- the test's scripted peer,
  or QEMU itself), `"tap": IFNAME` (Linux TAP; needs CAP_NET_ADMIN or a
  persistent tap the user owns, refused with the reason otherwise) and
  `"fuzz": true` (frames from the fuzz input, a 2-byte little-endian
  length then that many bytes, once the input is active). A MAC model
  polls with a host-poll timer (`dev:host_poll`), as a UART polls the
  console. `emu --json` gains `net` (per port: frames and bytes each way).
- *IO-2 bus devices*: the controllers are models in the library's family
  files (STM32 I2C v1 -- F1/F2/F4 -- and v2 -- F0/F3/F7/L4/G4 --, STM32
  SPI with a GPIO chip select named in args, read from the library's GPIO
  model through the script's shared registry of instances) and the
  devices are one shared module, `plugins/lib/busdev.lua`
  (`require("busdev")`): a 24Cxx EEPROM (1 to 2 address bytes, page
  writes, backed by a host file), a SPI NOR flash (JEDEC ID, READ/FAST
  READ, page program, sector/block/chip erase, WEL/WIP status, SFDP-less;
  backed by a host file: a FAT or LittleFS image built on the host is
  "mounted" by being the flash), a scriptable sensor (a register map, per
  register a sequence of values or a ramp over the clock) and an SSD1306
  (I2C control bytes, horizontal/vertical/page addressing, the
  framebuffer written as a PNG -- stored deflate, no dependency -- or PBM
  to a host file at each display update). Attached in args:
  `"devices": [{"type": "at24c", "addr": "0x50", "size": 4096, "file":
  "eeprom"}]`. Every bus transaction is also an `emu --json` -visible
  count and, with `"log": true`, a `dev:log` line (`i2c1: w 0x50 [00 10
  ...]`), which is what IO-4's bus-level recordings compare against.
- *IO-4 recorded hardware*: `ladybug.hw-trace/1`, JSON lines -- a header
  `{"schema": "ladybug.hw-trace/1", "source": ..., "device": ...}`, then
  `{"op": "r"|"w", "addr", "size", "value", "t"?, "pc"?}` per register
  access, or `{"bus": "i2c", "op": "w"|"r", "addr7", "data": [...]}` per
  bus transaction (docs/hw-trace.md). `ladybug hwtrace import --from
  csv|openocd|gdb|itm|saleae-i2c|saleae-spi IN -o OUT` converts what a
  user records (a generic CSV, an OpenOCD `mdw`/`mww` or GDB `x/` session
  log, an ITM/DWT SWO capture's data-trace packets, Saleae Logic 2's I2C
  and SPI analyser exports); `hwtrace info` summarises one. ladybug never
  drives hardware. `ladybug diff --reference hw:FILE` runs ladybug with a
  device-access log of the recording's windows (a new `--mmio-log FILE`,
  JSON lines in the same schema) and aligns the two per register: the
  first read whose value differs (the model answered differently), the
  first write that differs (the firmware took a different path), and the
  accesses one side has and the other does not. The replay model
  (`plugins/lib/replay.lua`, `model = "replay"`) answers a device's reads
  from a recording -- per register, the recorded values in order, then the
  last one -- and checks its writes against it (a mismatch is a log line
  and a count), M18's record/replay applied to one device.
- *IO-1 networking*: MACs in the library -- the LAN9118 of QEMU's MPS2
  boards (`hw/net/lan9118.c`: the PIO FIFOs, the MAC CSRs through
  MAC_CSR_CMD, the PHY through MII_ACC, the EEPROM-less MAC address,
  interrupts) so a firmware runs on ladybug and on QEMU alike, and the
  STM32 ETH (F4/F7 Synopsys MAC with its DMA descriptor rings, normal and
  enhanced descriptors, the MDIO with a LAN8742A PHY). Acceptance
  firmware: lwIP 2.2.0 (BSD) in NO_SYS raw-API mode, an ICMP-answering
  stack with a TCP echo on port 7 and a UDP command parser on port 7777
  carrying a planted bug (a length byte trusted into a stack buffer),
  built for the MPS2-AN385's LAN9118 (clang, as the arch suites) and for
  an STM32F407 on ST's F4 HAL ETH driver (`firmware/build_io.sh`). The
  check's peer is a Python script on the Unix socket answering ARP and
  sending pings and a TCP echo session; the same firmware on QEMU (`-nic
  socket` is not stream framing, so `-netdev stream,server=off,addr.type=
  unix`) answers the same; packet fuzzing (`"fuzz": true`) finds the
  planted bug from a valid UDP seed. The ESP32's EMAC and Wi-Fi are left
  for later unless time allows (ESP-IDF's ethernet example needs a PHY
  driver and the ESP32's EMAC DMA, a block QEMU's fork does not model).
- *IO-3 USB* (design, 2026-11-28, second coder): three layers, as IO-1's
  packet port. (1) A **USB port** on the host side, `src/emu/usbdev.zig`
  (a peripheral's `"usb"` in the machine file, beside `"net"`): it moves
  URBs, nothing more -- events for the model (a bus reset, an URB: an
  endpoint, a direction, a setup packet on EP0, OUT data or the IN length
  wanted, transfer flags; the cancellation of one) and the model's result
  per URB (a status -- 0 or a negative errno, -EPIPE for a STALL -- and IN
  data or the OUT count). Lua gets `dev:usb_next()`, `dev:usb_done(id,
  status, data|actual)` and `dev:usb_pending()`. Sources: `"usbip": ADDR`,
  a USB/IP server (`src/emu/usbip.zig`, the wire format of the kernel's
  usbip_protocol.rst) on a Unix socket (`@NAME` abstract, or a path) or
  TCP (`HOST:PORT`/`PORT`, 127.0.0.1 by default) answering OP_REQ_DEVLIST
  and OP_REQ_IMPORT from the device's own descriptors -- the port probes
  the device once it connects (a reset, GET_DESCRIPTOR device and
  configuration, as a hub driver does) -- then USBIP_CMD_SUBMIT/RET_SUBMIT
  and CMD_UNLINK/RET_UNLINK; vhci's SET_FEATURE(PORT_RESET) to the port is
  a bus reset, as usbip-host takes it; `"exit_on_detach"` ends the run when
  the importing client disconnects. `"fuzz": true`: the fuzz input, one URB
  at a time -- a record is a byte (0x40: a bus reset; else the endpoint in
  bits 3:0 and IN in bit 7), then for EP0 an 8-byte setup packet and an
  OUT request's wLength bytes of data, for another endpoint a 2-byte length
  and the OUT bytes -- with a bus reset first, an URB timeout (default
  50000 instructions: an IN the firmware never answers does not hang an
  exec) and, once the input is used up, a grace period before the run ends
  so the firmware handles the last URB. `"record": FILE` writes a USB/IP
  session's URBs in that format: a session is a seed. `emu --json`'s `usb`
  per port: URBs, setups, bytes each way, stalls, errors, resets, unlinks,
  timeouts, imports, the VID:PID and configuration the firmware gave. (2)
  The **controller model** `plugins/lib/stm32_otg.lua` (`otg`): the DWC2
  core in device mode, slave (FIFO) mode, as ST's LL_USB and TinyUSB's
  dwc2 drive it -- the shared RX FIFO's status entries (SETUP/"setup done",
  OUT data/"transfer complete", STUP and XFRC when the "done" entry is
  popped), a TX FIFO per IN endpoint with DTXFSTS and TXFE, DxEPCTL/
  DxEPTSIZ/DxEPINT counted down a packet at a time, DAINT and the
  interrupt, the core reset and FIFO flushes, GSNPSID 0x4F54281A (the F4's
  2.81a). It runs URBs as a host controller: SETUP (always ACKed), data
  packets of the endpoint's MPS, the status stage; IN tokens until a short
  packet or the URB is full; NAK while the endpoint is disabled, NAKing or
  its data is not in the FIFO; STALL ends the URB with -EPIPE. Host events
  are taken once the device has been soft-connected (PWRDWN, !SDIS) for a
  debounce, and control transfers leave a gap between them, as a host's
  go in later frames. (3) **Tests**: `python/ladybug/usbip.py`, a
  user-mode USB/IP client doing what vhci-hcd and the usb core do (port
  resets, GET_DESCRIPTOR 64 at address 0, SET_ADDRESS, the descriptors and
  strings, SET_CONFIGURATION) then CDC-ACM class traffic -- no vhci, no
  root, no module. Acceptance firmware: ST's STM32 USB Device library
  (stm32-mw-usb-device v2.11.7) CDC-ACM on the F4 HAL PCD (v1.8.6) on an
  STM32F407's OTG_FS (firmware/build_io.sh f407usb), echoing what the host
  writes; a planted stack overflow in SEND_ENCAPSULATED_COMMAND's handler
  (a class request with data: a length byte trusted into a 16-byte stack
  buffer) found by `fuzz --start pc=usb_idle` with `"usb": {"fuzz":
  true}` from a recorded enumeration seed. QEMU has no USB device
  controller to compare with (its hw/usb/hcd-dwc2.c is the DWC2 in host
  mode, for the Raspberry Pi; no STM32 OTG, no nRF USBD), so the cross-
  check is a second driver stack on the same model if time allows
  (TinyUSB's dwc2), then the nRF52840's USBD.
- Each lands with `--json` fields and schemas, MCP tools (`hwtrace`,
  `net`-status in `run`'s output, `framebuffer`), a rehost-skill line,
  docs (docs/devices.md for IO-1/2/3, docs/hw-trace.md), unit tests and a
  gate check (`io-bus`, `io-hw`, `io-net`, `io-usb`; exit 2 without the
  images firmware/build_io.sh makes).

**IO-1, IO-2, IO-4 results (2026-11-28).** Done as designed but for what
is listed as not done; IO-3 not started. Every image is built by
firmware/build_io.sh (pinned sources, pinned image hashes) and checked by
tests/firmware/io_check.py, the gate's `io` line (jobs io, io-hw, io-net).

- *IO-2, buses.* The STM32G474 HAL application (I2C v2, SPI v2) gives its
  console line for line on tests/firmware/io/g474-bus.json: the 24C32's
  boot counter (1, then 2 on a second run: eeprom.bin written back), a
  32-byte page write read back, HAL_I2C_IsDeviceReady's NACK for an absent
  0x51, the sensor's three-value sequence (25.00, 25.06, 26.25 C), the
  SSD1306 frame (the PNG decodes to the drawn frame, 0 pixels differ), the
  W25Q32's JEDEC ID, HELLO.TXT read through the FAT12 volume mkfs.fat made,
  and LittleFS (v2.11.3) formatted on the first boot and mounted on the
  second (boot_count 2: flash.img written back). 29 I2C and 53 SPI
  transactions logged as hwtrace lines. Scaffold's library rounds wire
  stm32.i2c_v2 and stm32.spi_v2 for the image's I2C1/SPI1. I2C v1 runs
  under the F4 HAL in IO-1's F407 firmware (its MAC from a 24C02 at 0xfa).
- *IO-4, recorded hardware.* `emu --mmio-log` (2593 accesses for I2C1 in
  the bus run); `hwtrace import` from OpenOCD, GDB and CSV logs (each the
  run's 2592 accesses back in order), Saleae I2C (29 transactions) and SPI
  (53) exports and an ITM/SWO capture (445 DWT data-value packets on
  LPUART1's TDR: the console, with PCs); `diff --ref hw:` agrees on the
  same recording (2584 events after polls collapse), and classifies a
  sensor byte the hardware read differently (read-value at i2c1+0x24,
  0x1a against 0x19), an extra poll (skipped; read-value with --strict), a
  missing write (path, after 39 events), a changed console byte (write-
  value at lpuart1+0x28, event 5), an I2C sensor byte at the bus level
  (transaction 12), and agrees on SPI at the bus level (53 of 53).
  replay.lua answers I2C1 from a recording with the console unchanged, and
  a recording with another temperature makes the firmware print 27.25 C.
  No recording here comes from real hardware -- ladybug never drives any
  and none was given: the check builds each importer's format from a run,
  as the recorder would have seen it.
- *IO-1, networking.* lwIP 2.2.1 (NO_SYS, raw API) with a TCP echo on 7
  and a UDP command port with a planted stack overflow, on two MACs:
  lan9118.lua (QEMU's hw/net/lan9118.c, register for register) on the
  MPS2-AN385, and stm32_eth.lua (the Synopsys MAC and DMA) under ST's HAL
  ETH on an STM32F407. The scripted peer (tests/firmware/io/netpeer.py,
  user mode, a socket in QEMU's stream framing: no TAP, no host network
  change) gets the ARP reply, three echo replies with their payloads, the
  TCP echo of 36 bytes with a clean close, and a UDP pong from both
  boards on ladybug and from `qemu-system-arm -M mps2-an385 -netdev
  stream` (QEMU 11.1.1) -- the same exchanges and console; a pcap
  replayed twice gives byte-identical output pcaps; packet fuzzing
  (`"net": {"fuzz": true}`, `fuzz --start pc=net_idle`) from one valid UDP
  frame finds the overflow at exec 1223 on the LAN9118 (2563 instructions,
  a branch to 0 returning from set_name's tail call) and exec 3609 through
  the F407's DMA descriptors; the crash replays under `emu --input`; a TAP
  the user cannot open is exit 3 naming CAP_NET_ADMIN. `emu --json` (and
  an MCP run's result) has `net`.

Decisions: a script named by a path is loaded once per file (it was once
per peripheral, so two instances of a library file never shared a
script's globals despite docs/plugins.md -- found because the SPI could
not see its GPIO's chip select; behaviour for machines whose instances
share nothing is unchanged); a writable host file is in the device's
snapshot; a MAC takes one frame at a time, when the firmware is ready, so
a fuzz-fed port ends the run right after the firmware handled the last
frame (reading ahead ended runs before the frame was processed); sockets
may be in Linux's abstract namespace (`@NAME`; the check's scratch paths
are past AF_UNIX's 108 bytes); the SSD1306 renders as a mounted module
shows it after the usual 0xa1/0xc8 init (upright); lwIP's IP/UDP/ICMP
checksums are not checked on receive (as a port to a checksum-offloading
MAC does) so mutated frames reach the parser.

Findings: QEMU's lan9118 computes the TX end padding from bits 25:24 of a
word count (always 0) and its RX_DP_CTRL fast-forward leaves the packet's
size behind -- copied, and noted in the model. `ladybug diff --ref
qemu-m:mps2-an385` on the never-halting network firmware ran QEMU's
oracle past --max-insns (8.9 GB of trace for 40k instructions before it
was killed): the oracle has no stop for a firmware that never halts, so
IO-1's QEMU comparison is behavioural (consoles and the peer's exchanges),
not per instruction. The shared tmpfs quota is tight with several agents:
hw diffs now remove their temporary directories.

Not done: IO-3 (USB) entirely -- the OTG_FS/USBD model, the USB/IP
server and the descriptor/setup fuzzing (the design above stands; the
DWC2 core's FIFOs and endpoint-0 state machine are the bulk). The ESP32's
EMAC and Wi-Fi as a packet interface, virtio-net and smc91x (the LAN9118
is QEMU's MAC for the Cortex-M boards and was compared instead); checksum
offload in stm32_eth (CIC ignored); nRF TWIM/SPIM and Espressif I2C/SPI
controllers for busdev; NVS images (an ESP-IDF partition is a file-backed
SPI flash the C3/ESP32 models would need to route through "files"); the
SSD1306's scrolling; the native C plugin ABI's equivalents of
dev:file_*/dev:net_* (Lua only); instruction-level QEMU comparison of
the network firmware (above); a recording from real hardware.

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites): 1 failed, 0 skipped -- unit, trace 79 of 79
(and -opt1, -defer), snapshot 79, tracejoin 120, jit 160, fuzz 17 of 17,
fuzz-boot 2, agent 15, mcp 17, library 16, hle 19, python 82 passed, run-c
and run-lua pass=60, every kernel fingerprint, arch all; `io` 31 of 31
(io 7, io-hw 16, io-net 8). The failure is agent_trial's FE310 scaffold
expectation (flash at 0x20400000 from the ELF; scaffold now gives the
FE310 family's memory map of RH-1, flash at 0x20000000 and the DTIM): W4
touches neither scaffold, modellib, the FE310 family nor that check, so it
is the RH-1/RH-2 merge's, left to its owner.

**IO-3 results (2026-11-28, second coder).** Done as designed (the IO-3
design bullet above), and the nRF USBD too. Every image is built by
firmware/build_io.sh from pinned sources with pinned image hashes
(reproducible wherever the toolchain is unpacked: its path is mapped out
of the debug info as WORK's is) and checked by io_check.py's `usb` part,
the gate's `io-usb` job (13 checks, ~30 s on ReleaseFast, ~2 min Debug).

- *Enumeration over USB/IP.* ST's STM32 USB Device library v2.11.7
  CDC-ACM on the F4 HAL PCD v1.8.6 (firmware/io/usb/, an STM32F407 board,
  tests/firmware/io/f407-usb.json) exported with `"usb": {"usbip":
  "@NAME"}`: OP_REQ_DEVLIST from the device's own descriptors (0483:5740,
  class 2, interfaces 2/2/1 and 10/0/0, read by the port's probe when the
  device connects), OP_REQ_IMPORT, then python/ladybug/usbip.py -- a user-
  mode client doing what vhci-hcd and the usb core do -- runs 15 control
  transfers (vhci's two SET_FEATURE(PORT_RESET)s, GET_DESCRIPTOR(64) at
  address 0, SET_ADDRESS, the device descriptor, the 9- and 67-byte
  configuration, the language IDs and three strings, SET_CONFIGURATION,
  GET_CONFIGURATION 1, GET_STATUS self-powered, a BOS request STALLed),
  then CDC-ACM: SET/GET_LINE_CODING round trip, SET_CONTROL_LINE_STATE,
  SEND_ENCAPSULATED_COMMAND, three echoes through the bulk endpoints (10,
  66 -- two packets -- and 7 bytes, byte for byte), an IN with nothing to
  send unlinked (RET_UNLINK -ECONNRESET) and the device answering after
  it. `emu --json`'s usb: 30 URBs, 21 setups, 385 bytes in, 95 out, 1
  stall, 3 resets, 1 unlink, 1 import, 0483:5740, configuration 1; the
  run ends when the client leaves (`exit_on_detach`). Scaffold's library
  rounds wire stm32.otg_fs by address (no SVD), and the machine they make,
  given a USB port, enumerates the same way. MCP `usb` does the session
  for an agent (open, then usb cdc=true) and records it as a seed.
- *The cross-check.* QEMU has no USB device controller to compare with --
  hw/usb/hcd-dwc2.c is the DWC2 in host mode (the Raspberry Pi's), and
  there is neither an STM32 OTG nor an nRF USBD -- so the cross-check is a
  second, independent driver on the same model: TinyUSB 0.19.0's dcd_dwc2
  and CDC class on the same board (firmware/io/usb/tinyusb_f407.c)
  enumerates through the same session with the same 15 statuses, echoes
  the same three messages and STALLs SEND_ENCAPSULATED_COMMAND (TinyUSB's
  CDC has none). It found two host-timing assumptions in the model, both
  fixed: the first SETUP after a bus reset must wait out the reset
  recovery time (TinyUSB flushes the RX FIFO in its reset handler; ST's
  does not), and a SETUP flushed before the driver took it is sent again.
- *nRF USBD.* plugins/lib/nrf_usbd.lua (EasyDMA endpoints, EP0's tasks
  and events, SET_ADDRESS done by the hardware as the USBD does it) under
  TinyUSB's dcd_nrf5x on an nRF52840 (firmware/io/usb/nrf52840/, nrfx
  3.4.0's MDK; tests/firmware/io/nrf52840-usb.json): the same enumeration,
  line coding, echoes and unlink; scaffold wires nrf52.usbd by address.
- *Fuzzing.* `"record": FILE` wrote the client's session as a 286-byte
  seed in the fuzz input's format (18 control, 3 OUT, 6 IN records, 2
  resets); through `"usb": {"fuzz": true}` it replays to the same console
  twice (27 URBs, the unlinked IN timing out after 50000 instructions as
  designed). `fuzz --start pc=usb_idle --seed 1`, 2000 execs with
  --triage (128 execs/s ReleaseFast, 0 hangs), finds the planted overflow
  (run_command: SEND_ENCAPSULATED_COMMAND's length byte into a 16-byte
  stack buffer; the return goes to 0) at exec 501 by two routes -- the OUT
  class request through USBD_CDC_EP0_RxReady, and an IN class request
  through USBD_CDC_Setup, which passes the unclamped wLength -- the same
  exec on a second campaign, on Debug and ReleaseFast alike; the crash
  replays under `emu --input` to `invalid-state branch to 0x00000000 in
  run_command`.

Findings: (1) ST's USB Device library arms EP0 OUT with a NULL buffer
twice around a multi-packet IN data stage ("prepare endpoint for premature
end of transfer", then USBD_CtlReceiveStatus); when the host's status OUT
lands on the first arming, the second is left outstanding, and a later
standard OUT request carrying an unexpected data stage (SET_CONFIGURATION
with wLength 256) has its data written to address 0 by USB_ReadPacket --
a host-driven write through a NULL pointer, the fuzzer's first crash (exec
31). On hardware it depends on the ISR's latency against the host's status
stage; on an F4 the write hits the flash alias and is ignored, with SRAM
remapped at 0 it would land in the vector table. ladybug reports it as a
write to read-only memory. Not planted: kept as a found bug, the check
asserts it. (2) The same stack STALLs EP0 IN on the last data packet's
XFRC; a host that starts the next SETUP before the driver handled that
interrupt sees its next IN data stage STALLed -- which is why the model's
host leaves a gap between control transfers, as a real host's (later
frames) does. (3) Scaffold left `nvic_irqs` at ARMv7-M's default 64 while
wiring the F4's OTG_FS at interrupt 67 (never delivered): it now raises
nvic_irqs to the highest interrupt it wires.

Decisions: the port moves URBs and the controller model runs them (the
packet-level work -- FIFOs, NAKs, toggles of state per stage -- is the
controller's, so a second controller model reuses the port and the host);
the probe enumerates nothing beyond the descriptors (vhci's enumeration
starts from the default state); fuzz mode takes one URB at a time with a
timeout and a grace period, so an exec's length is the input's; the fuzz
record format puts the setup packet first for EP0, so mutations hit
bmRequestType/bRequest/wLength directly; GHWCFG1-4 are an F407's as
TinyUSB's dwc2_info.md lists them (read from hardware); the client lives
in the Python package (python -m ladybug.usbip, MCP usb) rather than
tests/.

Not done: the kernel's vhci-hcd (needs root and a module: never loaded
here; `usbip attach` against a TCP `"usbip": "3240"` should work and is
documented, not tested); isochronous endpoints, DMA mode and the OTG_HS
core; SOF timing, suspend/resume and remote wakeup; the nRF USBD's SHORTS
and the POWER block's USB events (the firmware calls TinyUSB's power-event
hook itself, as its BSP does from USBREGSTATUS); a fuzz campaign on the
nRF and TinyUSB images (they enumerate and echo; the planted bug is in the
ST image); the native C plugin ABI's dev:usb_* (Lua only, as dev:net_*).

The gate (Debug against this branch's ReleaseFast, a fresh worktree with
AGENTS.md's prerequisites, at 900b406): 1 failed, 0 skipped -- run-c, whose
test-program build raced run-lua's in tests/firmware (t_bitfield.elf
missing mid-make); rerun alone: pass=60, 0 failed. Everything else as
before W4's: unit, trace/-opt1/-defer 79 of 79, snapshot 79, tracejoin
120, jit 160, fuzz 17, fuzz-bugs 16, fuzz-boot 3, agent 15, mcp 19,
agent_trial 7, library 16, hle 19, python 102 passed, run-lua pass=60,
every kernel fingerprint, arch all; io 7, io-hw 16, io-net 8, io-usb 12
of 12 (the planted bug at exec 501 on Debug as on ReleaseFast). After it,
the nRF check made io-usb 13 of 13 (ReleaseFast) and library 16 of 16 with
the nrf52.usbd manifest entry.

**PK-1, PK-3 design (2026-11-28).** docs/packaging.md and docs/bdiff.md
are the user's view.

- *PK-1 release builds.* `tools/release.py build` runs `zig build
  -Doptimize=ReleaseFast -Dstrip=true` (new, additive: no debug info in
  the binary and libladybug) once per target -- x86_64-linux-gnu.2.28,
  aarch64-linux-gnu.2.28 (glibc 2.28: RHEL 8, Debian 10 and later),
  x86_64-macos.13.0, aarch64-macos.13.0 -- each into its own prefix and
  cache under `--out`, and packs each prefix as it is installed (bin/,
  lib/, include/, share/ladybug/{python,plugins}) into
  `ladybug-VERSION-OS-ARCH.tar.gz`, plus SHA256SUMS. build.zig.zon has no
  dependencies, so nothing is fetched at build time. What is not Linux:
  the KVM commands (`run`, `info`, `kvmcheck`, a KVM snapshot) refuse
  with exit 3 on another host; the handful of raw Linux calls outside the
  KVM layer (the Lua watchdog's sleep and clock, the forkserver's pipe
  I/O and clock, the C API's pid) go through src/host.zig, which is
  `std.os.linux` on Linux (unchanged) and libc elsewhere -- a Linux
  syscall compiles for macOS and does something else at run time. The
  x86-64 JIT is off where it is not x86-64 Linux (it already was); its
  one cast needed `@alignCast` to compile for aarch64.
- *PK-1 wheel.* `tools/release.py` writes the wheel itself (a zip with
  METADATA, WHEEL, RECORD and an entry point: the format is small, and
  setuptools under pip's build isolation would fetch from the network).
  One per target, tagged py3-none-manylinux_2_28_{x86_64,aarch64} /
  macosx_13_0_{x86_64,arm64}: the package, libladybug beside it (where
  _capi already looks first), and the whole install prefix under
  `ladybug/_prefix` so the binary finds its plugins, model library and
  handlers as an installed ladybug does. A `ladybug` console script
  (ladybug/_cli.py) execs the bundled binary with LADYBUG_PYTHON set to
  the wheel's interpreter and LADYBUG_PYTHONPATH (new in pylaunch,
  additive: the package directory for `ladybug mcp`/`diff`/`bdiff`,
  before the source tree's and the prefix's) to its site-packages, so
  `pip install ladybug-*.whl` alone gives the CLI, the bindings and the
  MCP server. diff.ladybug_binary also looks for the bundled binary.
- *PK-1 Docker.* tools/docker/Dockerfile: Arch Linux (the distribution
  this repository is developed on: QEMU 11.1.1, Zig 0.16.0, clang/lld 23
  -- the oracles' QEMU version matters for exactness) pinned to an Arch
  Linux Archive date, the QEMU system emulators the oracles run, clang,
  lld, llvm, gcc, make, Python with pyelftools and pytest, and the
  source tree built and installed at /opt/ladybug; LADYBUG_SRC points at
  the tree, so `ladybug diff --ref qemu:...` works in it. Espressif's QEMU
  fork (esp32/esp32c3 references) is a build argument (WITH_ESP=1), built
  by firmware/build_esp32c3.sh's pinned steps. x86-64 only: Arch Linux has
  no arm64 image. tools/docker/build.sh builds and smoke-tests it.
- *PK-1 one command.* tools/setup.sh: from a checkout or a release
  directory, installs (a wheel into a venv, else a tarball into a prefix,
  else `zig build` from source), checks the install (`ladybug version`,
  an emu run of the bundled hello, the MCP handshake) and registers the
  MCP server with the agent's client (`claude mcp add`, or prints the
  JSON to paste). `--docker` does the same with the image.
- *PK-3 behavioural diff.* `ladybug bdiff A B` (python/ladybug/bdiff.py,
  `ladybug.bdiff/1`, MCP `bdiff`): both versions run under ladybug on
  their machine files (one -M for both, or -M/--machine-b) with the same
  input (`--console-in`, `--input`, more `--emu-args`), recorded with
  `--trace-out` and read with diff.py's binary-trace reader (extended to
  return every instruction's pc in the same pass as the device
  accesses); stdout is the console. Each version gets a function table:
  its ELF symbols through the bindings, else `ladybug identify`'s names
  (`--names` takes identify/triage JSON as `emu --names` does); code no
  function covers is keyed by the named function before it (`after:NAME`)
  so a byte-patched stripped image still aligns. A run becomes a sequence
  of segments (a maximal run of instructions in one function: name,
  instruction offsets from its start); difflib's SequenceMatcher (as
  diff.py would, on lines) aligns the two by function name. Reported:
  the first control-flow divergence (the first segment that is not
  matched, or a matched one whose in-function path differs: the
  offset and both pcs, the segments leading up to it), per-function
  totals (calls, instructions) where they differ and the functions only
  one side ran; the device accesses as (function, kind, address, size,
  value) aligned the same way, with the first difference and the
  added/removed ones by function; the console output's first differing
  byte, both excerpts and a line diff; for functions both tables size,
  whether their bytes changed. Exit 0 the same, 1 diverged, 2 usage, 3
  setup, as diff. Acceptance: tests/firmware/bdiff/app.c built twice with
  Zig's clang (v2 fixes an off-by-one in a range check and inserts a
  function, so every address moves) on a planted input; and the P2IM
  PLC with one conditional branch inverted, both stripped, aligned by
  identify's names -- gate check `bdiff`.

**PK-1, PK-3 results (2026-11-28).**

- *Release builds.* `tools/release.py build` made all four targets in 591
  s on this host: stripped binaries of 5.7-6.6 MB, libladybug 3.5-4.1 MB,
  tarballs 6.8-7.3 MB, wheels 5.1-5.6 MB; packing twice gives the same
  bytes. In a clean `python:3.9-slim-buster` container (Debian 10, glibc
  2.28 -- the oldest the manylinux_2_28 tag allows, no source tree, so no
  src_root fallback) the x86-64 wheel installs with `pip --no-index` and
  its CLI runs hello, the bindings run a machine, `ladybug mcp` lists 23
  tools under Python 3.9; the tarball runs hello; `run` says KVM is
  absent. The aarch64 and macOS builds are checked to compile and be
  aarch64 ELF / Mach-O (the `package` check, ~1 min each in Debug) but
  were not run: no aarch64 sysroot or binfmt here, no macOS.
- *Docker.* Built here without root (the user is in the docker group;
  the daemon has no buildx, so the legacy builder): 331 s, 3.1 GB, btrfs
  metadata peak 7.93 GiB (7.81 before; the image and its layers removed
  afterwards). Inside: QEMU 11.1.1, Zig 0.16.0, clang 23.1.1, as the gate
  host; its smoke tests pass (version, hello, the MCP handshake, `ladybug
  diff --ref qemu:riscv` on t_hello with no differences, the Python
  suite). WITH_ESP=1 (the Espressif fork) is written but was not built.
- *Setup.* `tools/setup.sh --from DIST` installs the wheel into a venv,
  passes its three checks and registers or prints the MCP config; the
  `package` gate check runs it end to end.
- *bdiff, the app.* v1 against v2 on `S 1 5 / S 8 1 / G 1 / Q`: three
  divergences -- v2's one-word-longer .bss clear in reset_handler, then
  the fix (`cmd_set` calls pwm_write in v1, log_reject in v2; cmd_set is
  at 0x10e/0x108, every function moved), then uart_puts printing a
  different string; the CTRL write (0x40020020 = 1, by pwm_write) only v1
  makes; output parting at byte 13 ("OK" against "ERR range 8");
  cmd_set and print_uint in `code_changed`. On an input that misses the
  bug, the same accesses and output, control flow parting only in
  reset_handler. Each version against itself: no difference.
- *bdiff, the PLC.* `ble` -> `bgt` at 0x08000b48 (Modbus::poll+0x14), on
  a 4096-byte fuzz-stream input, 200k instructions: with symbols the first
  divergence is `path` in `_ZN6Modbus4pollEPth` with `branch` at the
  patched pc; both copies stripped (101 identify names), the same
  divergence at the same pc, keyed `after:__udivmoddi4+0x56c`. ~1 min for
  the whole check on a Debug build.
- *Decisions.* Every divergence, not only the first, with
  resynchronisation (the test app's first is a side effect of the fix's
  extra variable); offsets compared only where instruction boundaries
  agree; device and output compared as multisets plus a first difference
  rather than by an O(n^2) alignment; the release wheel written by hand
  (pip's isolation would fetch setuptools); the Docker base the gate's
  own distribution pinned by the Arch Linux Archive, since the oracles'
  QEMU version is part of what the gate proves.

The gate (Debug against this branch's ReleaseFast, a fresh worktree, 2652
s): 0 failed, 0 skipped -- trace 79 of 79 identical (and -opt1, -defer),
snapshot 79 restore exactly, fuzz 17 and fuzz-bugs 16 (numbers
unchanged), agent 15, mcp 19, identify 34, triage 17, ghidra 10, package
(144 s), bdiff (124 s), python 85, run-c/run-lua pass=60, every kernel
fingerprint, arch all.

Not done: running the aarch64 and macOS builds (no hardware or emulated
userland here); the JIT on aarch64 (it is x86-64 code: those builds run
the compact interpreter); Windows; the Docker image for arm64 (Arch has
none) and WITH_ESP=1 not built; signing or notarising the macOS
binaries; bdiff on images without symbols *and* with different layouts
(identify's library names align, the application code between them
does not); bdiff across interrupts that land at different instruction
counts (reported as divergences, then resynchronised).

### M29 — Exactness debts, speed second pass, coverage real firmware hits (proposed 2026-12-02)

Every gate check is green, but the milestones before this one left known
differences from QEMU recorded and unfixed (each to keep a trace or a
fingerprint fixed), a 3-6x speed gap on the multi-core boots, and
instructions and devices real firmware reaches that hello-world images
did not. M29 pays these down. Re-recording a fingerprint or reference is
allowed here, and only with the cause written beside it.

- **EX-1. Kick-all scheduling everywhere.** ESP-3 found by gdb on the
  fork's round-robin loop that every `qemu_cpu_kick` stops every vCPU
  (and that a timer kicks only when it becomes the list's head). The
  S3 has it (`rr_kick_all`); the ESP32, the RISC-V and the ARM
  multi-core machines stop only the running core. Read QEMU 11.1.1's
  tcg-accel-ops-rr.c for the non-fork machines, apply what it does, and
  check the open differences it should close: the ESP32's 10 console
  timestamps (ESP-2), the two-hart RISC-V timestamps (MC-3), armsr's
  two-CPU timestamps.
- **EX-2. The interrupt controllers' recorded differences.** QEMU's
  GICv2 keeps an SPI's pending bit per target CPU (ladybug's is
  shared); QEMU's PLIC leaves a claimed source with its line high
  un-pended until completion (ladybug re-pends at the claim). Each
  gets a bare-metal suite test that tells the two apart, against QEMU.
- **EX-3. RVF-4's findings in the older harts.** Interrupt order
  (QEMU without AIA takes the lowest-numbered pending: ladybug's
  `IP.order` puts MEIP before MSIP/MTIP), mstatus SXL/UXL writes, MRET
  with no PMP rule on every hart, CSRRS/CSRRC with rs1 holding 0
  writing nothing, sie/sip masking VS bits. Each a suite test against
  QEMU, then the fix; the fuzz differ extended to reach each.
- **SP-3. Speed, second pass** (after EX-1..3, which change the
  multi-core schedule it measures). The block-cache invalidation by a
  page-to-blocks index (M26: O(cache) per call); the per-block cost in
  `chainStep`; the TLB flush on every core switch (a TLB per core);
  armv7's 3.5x and the secure chain's 5.7x by profile. Target: every
  Linux boot at 3x QEMU or better, traces unchanged. *(Done 2026-12-02, but
  for the target: SP-3 results below -- armv7-smp2 from 108x (an EX-1
  regression) to 5.4x, xtensa 3.8x to 2.1x, malta-be 5.1x to 4.1x; the
  rest 3.5-7x.)*
- **CV-1. ARM coverage.** ARMv8's AArch32 additions (LDA/STL and the
  exclusives' acquire/release forms, CRC32, AES/SHA, VSEL, VMAXNM,
  VRINT, VCVTA...) on the A64 core's AArch32 EL0 and on the v8 A32
  cores; the GICv3 virtual interface (ICH_* system registers, the
  maintenance interrupt) and its ITS, so KVM runs nested on the GICv3
  machine as EL-1 does on GICv2. Checked against QEMU per suite and by
  a nested boot on virt-a57-gicv3.
- **CV-2. ESP and nRF devices real applications use.** The S3's GDMA,
  AES, RSA, SHA modes and HMAC/DS, PSRAM (and writes through the cache
  window); I2C and SPI controllers for the nRF52 (TWIM/SPIM) and the
  ESP32-C3/S3 into IO-2's bus devices; the ESP32 EMAC into IO-1's
  packet port. Each checked by an ESP-IDF / nRF SDK example against the
  fork (ESP) or by its own echo/register check (nRF), with pinned
  builds.

**CV-2 design (2026-12-02).** The oracle for the ESP devices is ESP-2's
fork (esp-develop-9.2.2-20261109, xtensa-softmmu, `-M esp32s3`), which
models the S3's crypto blocks as thin subclasses of the C3's shared ones
(hw/misc/esp_{aes,sha,rsa,hmac,ds}.c: only the SHA message length, the RSA
and DS block sizes -- 512 bytes, 4096 bits -- and the date registers
differ) and its GDMA as esp_gdma.c behind another register map
(esp32s3_gdma.c). So the S3's blocks are plugins/esp32c3.lua's models with
args, not new code; PEERS (the blocks finding each other) works because
the S3 machine names them all from the same script file. Where the fork has
no model -- the nRF52's TWIM/SPIM (no nRF at all), the C3's and S3's I2C and
general-purpose SPI controllers (the fork models only the ESP32's I2C), and
the ESP32's EMAC (the fork's ESP32 has no Ethernet; its C3 and S3 have
OpenCores' ethoc instead, which ESP-IDF drives only under CONFIG_ETH_USE_OPENETH)
-- the check is the device's own: a firmware that reads back what it wrote
through busdev.lua's devices, or answers netpeer.py, with no QEMU oracle.
Phases, in the brief's order:
- *CV2-1. S3 GDMA, AES, SHA, RSA.* esp32c3.lua's `gdma` with `"s3": true`
  (five channels, each direction's registers at channel * 0xc0 + dir *
  0x60 with its own INT_RAW/ST/ENA/CLR in the generic bits and its own
  matrix source, MISC_CONF at 0x3c8, the DMA view DRAM plus the data cache
  window); `sha` gains the SHA-512 family (384, 512, 512/224, 512/256,
  512/t: the fork's for every chip, 128-byte blocks, the state as 16 H_MEM
  words); `rsa` and `ds` take `blk`, `rsa`/`hmac`/`ds` `date`. Material:
  firmware/esp32s3/crypto (build_esp32s3.sh apps, pinned): the C3 crypto
  app's mbedTLS self-tests, plus the SHA-512 modes over one and several
  blocks, esp_async_memcpy on GDMA's memory-to-memory channel, HMAC and DS
  on the 4096-bit vectors. Checked: the console against the fork's byte for
  byte (linux/esp32s3_apps.py crypto), both cores' trace by fingerprint.
- *CV2-2. HMAC/DS (in CV2-1's app) and PSRAM.* The fork's PSRAM is
  hw/misc/ssi_psram.c on SPI1's CS1 (octal or quad, `-m` sizes it) and the
  cache's MMU mapping 64 KiB pages of it into the data window with
  read/write permission. ladybug: the PSRAM chip on the S3's spi model's
  CS1, its storage in the extmem model, the window's PSRAM pages kept as
  RAM that is saved back to the chip's storage when its MMU entry changes
  (a separate machine file, esp32s3-psram.json, so the PSRAM-less
  machine's window is unchanged). Material: firmware/esp32s3/psram (heap in
  PSRAM, a pattern through the window, GDMA into and out of it) against the
  fork with -m.
- *CV2-3. Buses.* nRF52 TWIM and SPIM (EasyDMA, the shortcuts the nrfx
  drivers use) in plugins/lib/nrf.lua over busdev.lua's devices; the
  ESP32-C3/S3 I2C controller (the command list, the FIFO, the interrupt
  bits ESP-IDF's i2c_master polls) and GP-SPI2 (user-defined transactions,
  CPU-driven) in a new plugins/lib/esp_bus.lua; manifest entries for
  scaffold. Material: an nrfx app (build_io.sh, pinned) and ESP-IDF apps
  (the C3's and S3's i2c/spi masters on a 24C32, a sensor and a W25Q32),
  each printing what it read back; checked by its console.
- *CV2-4. The ESP32 EMAC* (the Synopsys GMAC, the IP of stm32_eth.lua at
  the ESP32's offsets, with EMAC_EXT's clock registers) on IO-1's packet
  port; ESP-IDF's ethernet example with an IP101 PHY against netpeer.py.

**CV-2 results (2026-12-02).** All four items in, as designed but for
what is listed as not done. Every image is pinned by SHA-256 (two builds,
the same bytes) and every check exits 2 without its image.

- *CV2-1, the S3's GDMA, AES, SHA and RSA.* firmware/esp32s3/crypto
  (build_esp32s3.sh apps, d1db2092...) on machines/esp32s3.json: mbedTLS's
  md5/sha1/sha256/sha512/aes/gcm/mpi/rsa self-tests on the blocks, SHA-384,
  512/224, 512/256, 512/200 and 512/8 over 3 bytes (the CPU's M_MEM) and
  600 bytes (GDMA), esp_async_memcpy of 4, 64, 1000 and 4096 bytes, HMAC
  on ESP-IDF's vectors and DS signing two 4096-bit cases: 455,063,030
  instructions to "crypto: done" (~20 s Release), and the console is the
  fork's byte for byte, 9581 bytes with every timestamp, the same in two
  fork runs (linux/esp32s3_apps.py crypto; gate esp32s3-crypto). Both
  cores' trace from reset agrees with the fork's for 90,400,751 lines (of
  the 100M recorded: the SHA, AES and GCM self-tests, on the S3's blocks
  and GDMA); at the next, ladybug's PRO_CPU turn ends one instruction
  before the fork's, as in the PSRAM run below. Fingerprint
  xtensa/expected/esp32s3-crypto.kernel.sha1 (100M); the gate checks the
  first 90M (esp32s3-crypto-kernel, the reference build). The full 455M
  was not recorded: the fork's traced run is ~1M lines a minute.
- *CV2-2, HMAC/DS and PSRAM.* HMAC and DS are in CV2-1's app and console.
  PSRAM: machines/esp32s3-psram.json (esp32s3.json with -m 2M's quad PSRAM;
  the cache window RAM there, esp32s3.json's window unchanged), the S3's
  SPI1 reaching the flash and hw/misc/ssi_psram.c's chip as MISC's
  CS0_DIS/CS1_DIS select them, each chip's select edge as QEMU's
  ssi_cs_default calls it (the m25p80 resets on the rising one, the PSRAM
  on the falling), EXTMEM's PSRAM entries (bit 15; read/write whether valid
  or not, as the fork's IOMMU translates them) mapping chip pages into the
  window, kept in step with the chip's storage when an entry changes or
  SPI1 reads the chip. firmware/esp32s3/psram (02e56e0e...): ESP-IDF's
  PSRAM start-up (the chip ID over SPI1, the memory test through the
  window, 2048 KiB added to the heap), a 192 KiB pattern written by word and
  byte and read back, GDMA to and from PSRAM: 81.8M instructions (3.6 s),
  the console the fork's byte for byte, 3330 bytes (gate esp32s3-psram).
  Both cores' trace from reset agrees with
  the fork's (-m 2M, recorded while the gate ran) for 77,897,413 lines; at
  the next ladybug's PRO_CPU turn ends one instruction (pc 4200f44e) before
  the fork's -- a schedule difference, the multi-core scheduler's (EX's,
  not touched here), the consoles still equal. The fork's fingerprint of
  all 81.8M lines is xtensa/expected/esp32s3-psram.kernel.sha1; the gate
  checks the first 77M (esp32s3-psram-kernel, the reference build).
- *CV2-3, buses.* nrf.lua gains `twim`, `spim` and `gpio` (a SPIM chip
  select on a pin), plugins/lib/esp_bus.lua the C3/S3 I2C master (the
  command list) and GP-SPI2 (CPU mode), all over busdev.lua's devices,
  with manifest entries (nrf52.twim/spim ahead of nrf.twi for the nRF52
  family; esp.i2c, esp.spi2). firmware/io/nrf52-bus (nrfx 3.4's TWIM with
  its event handler and SPIM blocking, aa08c8ac...) on
  tests/firmware/io/nrf52840-bus.json, and firmware/esp-bus (ESP-IDF's
  i2c_master and spi_master, C3 e1d8a503..., S3 bc70052b...) on
  esp32c3.json/esp32s3.json with I2C0 and SPI2 added by the check: each
  writes and reads back a 24C32 page and the boot counter, reads the
  sensor's sequence (25.00, 25.06, 26.25 C), gets an absent address NACKed
  (nrfx's ADDRESS_NACK event, ESP-IDF's probe ESP_ERR_NOT_FOUND), reads the
  W25Q32's JEDEC ID and programs, reads back a page -- 13-14 I2C and 7 SPI
  transactions as hwtrace lines (bus_check.py, gate cv2-bus).
- *CV2-4, the ESP32 EMAC.* plugins/lib/esp32_emac.lua: stm32_eth.lua at
  the ESP32's offsets. firmware/esp32/eth (ffffb40b...): esp_eth on the
  internal EMAC with ESP-IDF's LAN87xx driver (stm32_eth.lua's LAN8742A at
  address 1), lwIP at 192.168.7.2 with a TCP echo and a UDP pong, on
  machines/esp32.json with the EMAC added: io/netpeer.py gets the ARP reply,
  3/3 pings with their payloads, the 36-byte echo with a clean close and
  the pong; the console says link up, the echo and the pong (emac_check.py,
  gate esp32-emac).

Why no QEMU oracle where there is none: the pinned fork's ESP32 machine
has no EMAC at all (hw/xtensa/esp32.c creates no network device; its C3
and S3 have OpenCores' ethoc at DR_REG_EMAC_BASE, which ESP-IDF drives
only under CONFIG_ETH_USE_OPENETH -- another MAC, not the S3's or the
C3's own, which have none); the fork models the ESP32's I2C
(hw/i2c/esp32_i2c.c) and SPI2/3 (esp32_spi.c) but on the C3 and S3 only
SPI1, the flash controller; QEMU has no nRF52 machine. So those four are checked by what the
devices give back on real driver stacks.

Fork findings (kept, as the fork does them): esp_gdma.c's memory-to-memory
transfer copies MIN(IN descriptor size, OUT descriptor length) at a time
without what it has already moved (hw/dma/esp_gdma.c:658), so an IN list
split unlike the OUT one reads past its OUT buffer and ends with
IN_DSCR_ERR: the crypto app's 4096-byte esp_async_memcpy (two descriptors
a side) and both of the PSRAM app's copies fail on the fork, and on
ladybug, the same way. The fork's SHA reset clears only H_MEM's first 8
words (the SHA-512 family's other 8 keep theirs); its 512/t START replaces
the message registers with the t-string block even in DMA mode; its cache
IOMMU translates an invalid entry too.

Decisions: the S3's blocks are plugins/esp32c3.lua's models with args
(gdma `s3`, rsa/ds `blk`, the dates), named in the machine from that one
file so PEERS finds them; the C3's SHA gains the SHA-512 family and the
8-word reset too -- the fork's for every chip; nothing on the C3 asks for
them, and its crypto console is unchanged. The C3 SPI1's transaction takes
a hook (HOOKS.bus_perform, set by esp32s3.lua: a function cannot be in a
snapshot's `self`), used only when PSRAM is configured, so the PSRAM-less
S3's flash path is the one it was. The PSRAM storage is looked up through
the extmem instance's `self` (a restore rebuilds nested tables). The bus
machines for the ESP chips are written by bus_check.py/emac_check.py from
machines/*.json (as fuzz_check.py's C3 machine is), so the fork-matched
machine files carry no device the fork lacks. The manifest's new `esp32`
family has no match strings ("esp32" is in every newer chip's image).

The two turn-boundary differences (a core's turn ending one instruction
early, at 77.9M and 90.4M, ladybug switching to the APP_CPU where the fork
runs the PRO_CPU on; the cause not looked for) are left to EX-1 (kick-all scheduling): the scheduler is outside CV-2.

Re-recorded references: none. The existing ESP consoles and fingerprints
are unchanged (esp32c3-crypto, esp32s3-hello and esp32s3-kernel rerun
after each change; the gate below).

Not done: GDMA for SPI2 (the ESP bus app runs spi_master without DMA: the
fork's GDMA is in plugins/esp32c3.lua and busdev.lua in plugins/lib, and a
script may require only its siblings); octal PSRAM is modelled (the fork's
octal commands and mode registers) but not run against the fork; the
C3/S3 I2C's slave mode and the nRF SPIM3's hardware chip select.

The gate (Debug against ReleaseFast, a fresh worktree with AGENTS.md's
prerequisites, before the two kernel entries were added): 0 failed, 0
skipped -- esp32s3-crypto 9581 bytes, esp32s3-psram 3330 bytes, cv2-bus
all agree, esp32-emac passes, io 7 of 7, esp32s3-kernel 79M, esp32c3-
crypto-kernel 100M and esp32-kernel 55M agree with their fingerprints,
python 102 passed. esp32s3-crypto-kernel (90M) and esp32s3-psram-kernel
(77M) were run alone on the reference build: both agree.

Order: EX (one coder: EX-1..3 all re-record multi-core fingerprints),
CV-1 and CV-2 alongside it; SP-3 after EX merges, alone on the machine.
Acceptance: each item's checks in the gate, 0 failed 0 skipped; every
re-recorded reference explained in this entry.

**EX design (2026-12-02).** Read from QEMU 11.1.1 (accel/tcg/
tcg-accel-ops-rr.c, -icount.c, cpu-exec.c, hw/core/cpu-common.c,
system/cpus.c and cpu-timers.c, util/qemu-timer.c, cpu-common.c's
async_run_on_cpu, target/arm/arm-powerctl.c and helper.c's
gt_recalc_timer, hw/intc/arm_gic.c and sifive_plic.c, target/riscv) and
the fork's 9.2 sources beside them.

- **EX-1.** QEMU 11.1.1's round-robin kicks as the fork's does -- every
  qemu_cpu_kick is rr_kick_vcpu_thread, an exit request on every vCPU
  -- but differs from the fork (QEMU 9.2) in three places that change
  the schedule: (1) cpu_handle_interrupt no longer clears the exit
  request it takes, so the kicked core keeps its own and skips its next
  turn as well (the top of rr's loop clears only the one it stopped at);
  (2) cpu_exit is now qemu_cpu_kick, so rr's kick timer
  (rr_kick_next_cpu's cpu_exit) and qemu_timer_notify_cb's kick every
  vCPU; (3) queue_work_on_cpu's cpu_exit (PSCI CPU_ON and CPU_OFF through
  async_run_on_cpu) kicks every vCPU. A turn prepared with no budget
  (icount_prepare_for_run) fires the timers through
  icount_notify_aio_contexts, whose qemu_clock_notify kicks all of them.
  So `Smp.kick_all` becomes every machine's, and a frontend's `rr_fork`
  (the ESP32 and ESP32-S3) keeps the fork's three differences; the ARM
  cores' PSCI CPU_ON/CPU_OFF kick (`kickRunning`, which on QEMU 11 is
  `kickAll`); the A64 core's timer write tells the scheduler of the one
  channel gt_recalc_timer re-arms, compared with its other channels
  (timer_mod's head test; IMASK does not disarm QEMU's timer), not its
  soonest deadline. Judged by the consoles' timestamps against QEMU's
  (the ESP32's ten, the two-hart RISC-V ones, armsr armv8's on GICv2
  and GICv3: before, RV32 59 of 151 equal, RV64 72 of 189, armv8 53 of
  155, GICv3 56 of 160, the ESP32 10 lines different).
- **EX-2.** The GICv2's SPI pending state per CPU (arm_gic.c's
  irq_state.pending is a CPU mask): a rising edge or GICD_ISPENDR sets it
  for the targets of the time, an acknowledge clears the acknowledging
  CPU's, GICD_ICPENDR every CPU's, GICD_ISPENDR/ICPENDR read the OR; a
  CPU sees as pending only its own (and a level-sensitive line high); a
  GICD_ITARGETSR write moves a pending SPI to its new targets. The
  PLIC's claim clears the pending bit without the line setting it again
  (sifive_plic.c: a source is pended only by sifive_plic_irq_request, a
  device's qemu_set_irq with level 1, which ladybug's devices call where
  QEMU's would). A bare-metal suite test each, against QEMU: t_smp-style
  on virt -smp 2 for the GIC (an SPI targeted at both CPUs taken by
  both), riscv t_plic2 for the PLIC (the pending register between claim
  and completion).
- **EX-3.** The rv32/rv64/gc harts: interrupts taken lowest-numbered
  first within a level (riscv_cpu_pending_to_irq's ctz without AIA:
  M, then S), mstatus SXL/UXL as QEMU's write_mstatus writes them,
  MRET below M with no PMP rule an instruction access fault
  (check_ret_from_m_mode), CSRRS/CSRRC with rs1 = x0... holding 0 writing
  nothing, sie/sip masked with S|LOCAL. A suite test for each against
  QEMU first, then the fix; riscv_fuzz_diff.py extended to reach them.

**EX results (2026-12-02).**

- *EX-1, how it was judged.* QEMU 11.1.1 built from its release tarball
  (sha256 079ffbff...12482) for riscv32/riscv64/aarch64 with a turn log
  added to accel/tcg's rr loop (each turn's vCPU, icount, budget,
  instructions run, exit reason; every kick with its caller; the
  aclint's mtimecmp writes and timer callbacks) -- a scratch build, not
  in the tree -- and ladybug's schedule printed the same way from a debug
  build. The two lists are compared turn by turn. QEMU itself is not
  repeatable: the main thread's resume_all_vcpus kick (and a queued work
  item's cpu_exit) races the vCPU thread's first turn, so a boot starts
  with hart 0 run to its first kick or kicked after 0, 1 or 3
  instructions; of four rv32 boots three were the reference console
  byte for byte, and the rv64 reference is one where hart 0 was kicked
  at icount 0 (hart 1 runs first). ladybug models the outcome where the
  start-up kick lands before the vCPU thread runs.
- *EX-1, what QEMU 11 does that ladybug did not* (each found as the
  first difference of the turn lists, fixed, and the lists compared
  again):
  1. kick-all as designed (above);
  2. a RISC-V WFI does not end its TB and halts by cpu_loop_exit, so the
     instructions after it to the TB's end are counted though they do
     not run (`wfiTail`, the engine's `takeExtraTicks`): OpenSBI's
     sbi_hsm_init wait (wfi; mv; jal) is two -- MC-3's "hart 1 runs 416
     instructions" was 418 on icount, and every timestamp after drifted;
  3. a turn whose budget ran out after a block ends there: cpu_exec has
     returned, and the timers and interrupts due are looked at as the
     next core is prepared (the engine no longer services them first,
     which made the next core's budget miss the deadline);
  4. the timers QEMU fires at the top of the loop and as a core with no
     budget is prepared are every virtual-clock timer due, a core's own
     included (`fireTimers` on the RISC-V harts and the ARM cores);
  5. QEMU's timer list is ordered in ns: two harts' mtimecmp deadlines in
     the same 8 ns tick are not a tie (`nextDueNs`, `deadlineArmed`);
  6. ARM: a TLB maintenance broadcast (the IS forms:
     tlb_flush_*_all_cpus_synced, async_run_on_cpu) kicks every vCPU --
     31,000 of the armsr boot's kicks; PSCI CPU_ON/CPU_OFF too;
  7. ARM: QEMU 11's WFE is not a yield: an event pending (SEV, SEVL, the
     event stream) is taken and WFE goes on, with the exclusive monitor
     set it goes on, else the core halts (EXCP_HLT) until an event or an
     interrupt; the event stream's timer is armed at a deadline QEMU
     computes as counter ticks plus CNTVOFF taken as ns (in the past:
     due at once);
  8. ARM: QEMU's `-kernel` boot stub (six instructions at the bottom of
     RAM) runs on icount before the Image: the two-CPU armsr machines'
     `timebase.boot_ticks` 6 starts the scheduler's clock there
     (`smp_boot_ticks`; the single-core machines' traces are QEMU's from
     the Image's entry and keep 0).
- *EX-1, what it closes.* The RV32 two-hart boot's schedule is QEMU's
  turn for turn for 13,662 turns, 319.5M instructions (before: the first
  turn's end, 0.9M; with kick-all alone, 34M); its console's timestamps
  equal QEMU's on 149 of 151 lines (59 before), the first different at
  QEMU's line 213 (Freeing unused kernel image, 4.17 s, 75 us). Where
  the lists part next: hart 0's turn at 319,517,851 halts in WFI after
  342 instructions on QEMU and does not on ladybug (not found yet). RV64:
  81 of 189 (72 before), the first different moving from line 133 to
  145 -- but its reference console is the run where QEMU's start-up race
  kicked hart 0 at icount 0 (hart 1 ran its first 6.25M instructions
  first), which ladybug does not model. armsr armv8 on two CPUs: 54 of 154
  (53), first different line 56 (55); its turn list is QEMU's through the
  boot stub, then parts at cpu 0's instruction 38,136, a branch in the
  kernel's FDT walk (fdt_next_tag) going the other way -- the tree QEMU
  hands the kernel is not the bytes of machines/virt-a57-linux-smp2.dtb
  (QEMU rewrites /chosen; not chased). GICv3: 56 of 160, unchanged (its
  first difference is the ITS's, MC-1). The ESP32 keeps its old schedule
  (`rr_kick_one`): with the S3's kick-all its console had 27 lines'
  timestamps unlike the fork's instead of 10 -- the fork's turn list
  (gdb, as ESP-3 did) is the next step there; its 55M fingerprint and the
  S3's 79M one and console are unchanged either way.
- *EX-1, re-recorded and changed.* The ladybug-own fingerprints of the
  two-core boots whose first 20M instructions changed: riscv-virt-smp2
  (chunk 2 only: hart 1's first WFI's two uncounted instructions move
  the clock the Linux boot reads -- the turn list shows the new schedule
  is QEMU's), armsr-armv8-smp2 and -gicv3-smp2 (from chunk 0: the boot
  stub's six instructions move every counter read, and the TLB-broadcast
  kicks and WFE end turns where QEMU's end them; the turn lists agree
  through instruction 38,136, as above); riscv64-virt-smp2 and
  armsr-armv7-smp2 are unchanged in their first 20M. machines/
  virt-a53-secure-smp2.json (t_smp3, t_smp4) gets a timebase (tick 16,
  QEMU -icount shift=4's): with WFE no longer a yield, t_smp3's core 1
  waits in an LDXR/WFE loop (the monitor set, so WFE goes on, as QEMU's)
  until rr's kick timer ends its turn -- 100M instructions away at 1 ns
  an instruction, 6.25M at 16 ns. fuzz_boot_check's Linux crash run
  (RV32, one hart) takes 184,355 instructions instead of 189,519 from EX-2
  on (bisected: the EX-2 commit's build gives it, EX-1's changes are all
  behind several cores): the PLIC pends the console's source on each of
  the 16550's raises and not at a claim, as QEMU's does (t_plic2).
- *EX-2.* GICv2 (a/gic.zig `pendSpi`, `pendingWordAll`, `retarget`): an
  SPI's pending latch per CPU as designed, and -- found by the test, as
  QEMU's arm_gic.c has it -- a GICD_ITARGETSR write moves a pending SPI to
  the new targets. tests/firmware/arch/a64 t_smp4 (virt,secure=on -smp 2,
  both cores at EL3): an SPI set pending for both is taken by both (IAR 33
  on core 1 after core 0's EOI; before, 1023), ISPENDR reads the OR, a
  retarget moves it, ICPENDR clears all -- QEMU's UART line for line. The
  PLIC (riscv/plic.zig): a claim leaves the pending bit clear whatever the
  line, a device's raise pends it again (the RISC-V machines forward a
  raise of a line already high, `System.repeat_raises`, as QEMU's
  qemu_set_irq calls sifive_plic_irq_request each time). tests/firmware/
  riscv t_plic2 (RV32 and RV64): pending 0 between claim and completion,
  the source idle after completion until the UART raises THRE again --
  QEMU's; before, pending stayed 0x400 and the source was claimable again.
- *EX-3.* Each finding a suite test against QEMU first, then the fix
  (riscv/cpu.zig): t_qemu11 (RV32 and RV64: MRET to S with no PMP entry an
  instruction access fault at the MRET, MPP M; MSIP, MTIP, MEIP taken in
  that order and SSIP, STIP, SEIP in theirs; sip shows none of the VS bits
  or LCOFIP mip holds; RV64's SXL and UXL take 1 and 2 as written, 3 as
  2, 0 leaving them), t_fszero (gc hart: CSRRS/CSRRC of fcsr, fflags, frm
  from a register holding 0 leave FS Clean). One more the fuzz differ
  found: with SXL written 1, QEMU's sstatus puts SD at bit 31
  (add_status_sd with riscv_cpu_sxl). riscv_fuzz_diff.py `--csr` (with
  --oracle qemu --fp): CSRRS/CSRRC/CSRRSI/CSRRCI on the F, S and M
  interrupt CSRs from random registers, mstatus written with random
  SXL/UXL, MPRV, MXR, SUM, TW and FS Initial/Clean/Dirty, mstatus read back
  after each; before the fixes 10 of 10 RV32 and 8 of 10 RV64 programs
  differed, after 0 of 30 each (gate: riscv-csr-fuzz, riscv64-csr-fuzz).
  The interrupt order and MRET are the suite's (a random program with no
  trap handler cannot take them); CSRRS/CSRRC of a read-only CSR from a
  zero register is illegal on QEMU 11 too (riscv_csrrw_check looks at the
  instruction, not the value), as ladybug had it.

The gate (Debug against ReleaseFast, a fresh worktree, the three
commits and the re-recordings and machine timebase above): 1 failed, 0
skipped -- fuzz-boot, its Linux crash run moved by
EX-2 (re-recorded above; then 3 of 3 alone). Every kernel fingerprint
(the QEMU-recorded RISC-V ones -- rv32, rv64, gc, h -- unchanged and
agreeing after EX-2's PLIC and EX-3's interrupt order), the two-core ones
as re-recorded, snapboot 8 identical, arch all (a64 24/24 with t_smp4,
riscv 20/20 and riscv64 25/25 with t_plic2, t_qemu11, t_fszero),
riscv-csr-fuzz and riscv64-csr-fuzz 0 of 30, the ESP32/S3/C3 checks
unchanged, trace/snapshot 122 of 122.

Not done: the RV32 schedule's next difference (hart 0 halting in WFI
after 342 instructions of its turn at 319,517,851 on QEMU; ladybug's runs
on); armsr armv8's FDT walk taking another branch at cpu 0's instruction
38,136 (the tree QEMU passes is not the machine's .dtb byte for byte:
QEMU rewrites /chosen -- dumpdtb of QEMU's to compare); the RV64
reference console being a run of QEMU's start-up race ladybug does not
model; the ESP32 on kick-all (the fork's own turn list first); the
A32 core's generic timer telling the scheduler when it is armed and its
WFE as QEMU 11's (armv7 two-CPU timestamps are not comparable with
QEMU's anyway); a single core's WFE (still a no-op there, where QEMU 11's
halts: single-core traces unchanged); QEMU's -kernel boot stub on the
single-core ARM machines (their fingerprints are QEMU's from the Image's
entry); the interrupt order and MRET in riscv_fuzz_diff.py (its programs
have no trap handler: the suite has them).
**CV-1, design (2026-12-02).** Read from QEMU 11.1.1 (target/arm/tcg/
a32.decode, t32.decode, neon-dp.decode, vfp-uncond.decode, translate.c,
translate-neon.c, vec_helper.c; target/arm/cpu-max.c; hw/intc/
arm_gicv3_cpuif.c, arm_gicv3_redist.c, arm_gicv3_its.c). Two halves, in
this order:

- *ARMv8's AArch32 additions.* `decode_a32.Arch.v8a` and the T32
  decoder's `Profile.a_v8a` (ARMv7-A's, plus): LDA/STL{,B,H}, LDAEX/STLEX
  {,B,H,D} (A32's exclusive space by bits 9:8; T32's LDAEXD/STLEXD new
  ops `ldaexd`/`stlexd`, LDREXD/STREXD's lowering), CRC32{,C}{B,H,W} (a new
  op and a pure helper `crc32`, every core's table, a64/crypto.zig's
  function), and with the FPU's `v8` the unconditional VFP space (VSEL,
  VMAXNM/VMINNM, VRINTA/N/P/M, VCVTA/N/P/M -- vfp.zig had them for FPv5,
  A32 now reaches them through 1111 1110) and VRINTR/Z/X, VCVTB/T with
  doubles; Advanced SIMD's ARMv8 forms (`neon.isV8`, executed by
  `v8Ops`, UNDEFINED on ARMv7 through `validFor`): AESE/AESD/AESMC/
  AESIMC, SHA1C/P/M/SU0/H/SU1, SHA256H/H2/SU0/SU1, VMULL.P64 (a64/
  crypto.zig's functions), VMAXNM/VMINNM, VRINT{N,X,A,Z,M,P} and VCVT
  {A,N,P,M} on single precision (FP16 is not modelled: UNDEFINED). The
  A64 core's AArch32 EL0 lifts for `a_v8a`/`v8a`; the A32 frontend gets a
  v8 core, `max` (QEMU's qemu-system-arm `-cpu max`: an AArch32-only
  Cortex-A57 -- MIDR 0x411fd070, MVFR2, ID_ISAR5 the A57's; QEMU's max
  adds FP16, RDM, DotProd... on top, not modelled), on
  machines/virt-max.json. Checks: a disassembler table against capstone
  (tools/gen_a32v8_disas_tests.py, 463 random encodings of the additions
  in A32 and T32, a unit test that ARMv8 decodes and prints each as
  capstone and ARMv7 leaves it UNDEFINED); arch suite `v8a32` (t_v8,
  t_v8_t: every addition, results hashed, on `-cpu max` against QEMU,
  trace and UART); a64's t_aa32v8 (the additions at AArch32 EL0 under the
  AArch64 EL1 of t_aa32's harness).
- *The GICv3 virtual interface.* QEMU's arm_gicv3_cpuif.c for a
  Cortex-A53/A57 with EL2: four list registers, five bits of virtual
  priority and preemption (ICH_AP0R0/AP1R0 only), no NMI, no vLPIs. The
  hypervisor's ICH_HCR/VTR/VMCR/MISR/EISR/ELRSR/LRn/AP0R0/AP1R0_EL2
  (EL2 and up, on a core with EL2); EL1 reaches ICV_* through the ICC_*
  encodings while HCR_EL2.FMO (group 0's) or IMO (group 1's) routes to
  EL2 (QEMU's icv_access). The virtual IRQ/FIQ (group 0 always FIQ) and
  the maintenance interrupt on PPI 25 recomputed on each ICH/ICV access
  as QEMU's gicv3_cpuif_virt_update -- whose MISR.VGRP0D looks at VENG1,
  copied as it is. A HW list register's deactivation clears the physical
  interrupt's active bit. Traps of EL1 to EL2 (EC 0x18): the SGI registers
  under IMO/FMO, ICH_HCR_EL2.TC/TALL0/TALL1/TDIR. ICC_SRE_EL2 (RAO 0xf),
  which an EL2 Linux needs and was missing.
- *LPIs and the ITS.* QEMU's arm_gicv3_redist.c and arm_gicv3_its.c, on a
  machine-file `"its_base"`: GICD_TYPER.LPIS, GICR_TYPER.PLPIS, GICR_CTLR
  (EnableLPIs, CES), PROPBASER/PENDBASER; the LPI tables in guest memory
  and the redistributor caching only the highest-priority pending LPI,
  rescanning where QEMU does; an acknowledged LPI unpended, its priority
  kept for the drop (the `stack`'s priority, by slot). The ITS's registers
  (BASER0 devices, BASER1 collections, 64K pages, 8-byte entries; TYPER
  QEMU's), and its queue processed to the end on each CWRITER write and
  at enable: MAPD, MAPC, MAPTI, MAPI, INT, CLEAR, DISCARD, INV, INVALL,
  MOVI, MOVALL, SYNC, with QEMU's table layouts (DTE, CTE, 12-byte ITE;
  flat or two-level) and its stall on a table it cannot write;
  GITS_TRANSLATER as device 0's (a CPU's store has no requester ID).
  Every virt GICv3 machine file gets it (QEMU's virt,gic-version=3 always
  has an ITS).
- *KVM on the GICv3.* machines/virt-a57-gicv3-el2-linux.json, QEMU's
  virt,gic-version=3,virtualization=on -m 512 (its tree dumped with
  virt-a57-el2-linux.dtb's seeds and bootargs: tests/firmware/linux/
  expected/arm64-virt-gicv3-el2.dts); linux/arm64_kvm.py `--gic 3`; gate
  `a64-kvm-gicv3-linux`.

**Done (2026-12-02): CV-1**, as designed. Results:

- *Disassembler*: 463 random encodings of the additions (A32 and T32)
  print as capstone 5.0.7 prints them (r9 for its `sb`, `cs`/`cc` for
  `hs`/`lo`; A32's conditional VFP forms drawn at AL, as ladybug lists
  A32 VFP without its condition), and every one is UNDEFINED to the
  ARMv7-A decoders. Advanced SIMD outside the v8 forms still lists as its
  word.
- *v8a32* (new arch suite, `-cpu max`): t_v8 and t_v8_t match QEMU, UART
  and trace (108433 and 110204 instructions). One difference found and
  left: QEMU's max sets ID_ISAR5.RDM and VCMA (0x11011121), features
  ladybug does not run; its ID_ISAR5 is the A57's (0x00011121) and the
  test does not read it.
- *a64*: t_aa32v8 (the additions at AArch32 EL0: 8735 instructions),
  t_vgic3 (27351) and t_its match QEMU's virt,gic-version=3
  [,virtualization=on], UART and trace. t_its's first draft found two
  register values (GITS_IIDR QEMU's 0x43b; GICR_CTLR.CES with LPIs) and
  a QEMU fact worth knowing: an ITT in QEMU's PCIe MMIO window (0x20000000)
  takes the writes and does not stall -- the stall test uses 0x70000000,
  past RAM on ladybug (128M) and on the trace oracle (512M).
- *KVM nested on the GICv3*: arm64_kvm.py --gic 3 -- QEMU reaches the
  guest's first line in 2 s, ladybug (ReleaseFast) in 9 s; the consoles
  agree, 129 lines, the host's ITS lines among them. Before the ITS (the
  virtual interface alone) the guest already ran; the only differences
  were the five ITS/LPI lines and the Memory line (320K the ITS's
  tables).
- *MC-1's remaining difference*: with the ITS, armsr armv8 on two CPUs
  on the GICv3 prints QEMU's ITS lines ("ITS@0x...: allocated 8192
  Devices", "Platform MSI: its@8080000 domain created", CPU1's LPI
  pending table) instead of "unable to locate ITS domain" three times;
  against QEMU's -icount console (expected/armsr-armv8-gicv3-smp2.qemu
  .console) 169 lines in common (160 before), timestamps equal on 61 (56
  before), the first different still at QEMU's line 63 (Mount-cache, 1
  us). What remains is what the GICv2 boots have too: the Memory line's
  28K, PL061, the PCIe host, virtio-mmio's empty slots.
- *Re-recorded*: a64-smp-gicv3-kernel's fingerprint (expected/
  armsr-armv8-gicv3-smp2.kernel.sha1): the boot now finds an ITS and
  LPIs (QEMU's); expected/armsr-armv8-gicv3[-smp2].ladybug.console, the
  transcripts, likewise. The first gate run caught `addIts` writing to
  the not-yet-created CPUs' GICs (a Debug abort on the two-CPU GICv3
  machine; ReleaseFast wrote through garbage): it now sets CPU 0's and
  `createBanked` copies `lpis` -- the fingerprint, re-recorded after the
  fix, is the same.
- *Finding (engine, fixed)*: the two-CPU GICv3 boot restored from a
  snapshot crashed the Debug build in `linkExit` -- a use-after-free of
  the exit the dispatcher came from: `noteChain` joining a new trace
  frees the block's old trace (chain.zig's `joinTrace`, whose comment
  says nothing can hold a pointer to it), and when the previous block
  run was that trace, looping back to its head, `came_from` still named
  it. The dispatcher now forgets `came_from` when `link_gen` moved under
  `noteChain`, as it already did after `find`. Not ITS-specific: the ITS
  boot's block layout happened to hit it; traces unchanged (a link not
  made).

Gate (2026-12-02, after CV-1): 0 failed, 0 skipped; the arch line v8a32
2/2 (new) and a64 26/26 (t_aa32v8, t_vgic3, t_its new), every other
suite as before; trace 120/120; a64-kvm-gicv3-linux PASS (new);
a64-smp-gicv3-kernel against its re-recorded fingerprint; every other
kernel fingerprint unchanged.

Not done in CV-1: FP16 (QEMU's `max` has it; ladybug's ARMv8 AArch32
leaves the half-precision VMAXNM/VRINT/VCVT forms and VMOVX/VINS
UNDEFINED) and the other v8.x AArch32 additions QEMU's max carries (RDM,
DotProd, FHM, BF16, I8MM, FCMA, JSCVT, SB, the Debug v8.x registers);
the Advanced SIMD disassembly outside the v8 forms; an AArch32 EL1 on
the A64 core; GICv4 (virtual LPIs, VMAPP...) -- QEMU's virt GIC is v3 by
default; the ICC_*_EL3 registers on a GICv3 with EL3 (no such machine);
the physical ICC_AP0R1-3/AP1R1-3 still read as zero where QEMU (five
priority bits) has no such registers.

**SP-3 design (2026-12-02).** M26's harness and method (`bench.py
--boots`, ReleaseFast, alternating runs, medians), with one change: the
builds compared run interleaved in one session (`--ladybug A B`), every
commit timed against its parent, because this host's background load
(a browser's tabs, 2-3 cores busy) moved a build's time by up to 15%
between sessions. Profiles by src/hostprof.zig (tools/hostprof.py, and
per-instruction sample counts inside a function where the flat profile
was not enough). The reference for "what runs" is afa6d1f: every change
is one that cannot change a trace, and the gate runs against afa6d1f's
ReleaseFast build. The items as the spec has them, each kept only if it
measured.

**SP-3 results (2026-12-02).** The table: `bench.py --boots --runs 3`,
afa6d1f (*before*) and 430e2e4 (*after*: SP-3's code but for 47c7dae,
which moves the computed exits' links to the heap) interleaved with QEMU
in one session, seconds to the end point, medians (armv7-smp2's *before*
from the baseline session, 3 runs: 596-600 s).

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.37 | 19.79 | 3.69x | 19.31 | 3.60x |
| armv7-smp2 | 5.53 | 599.17 | 108.4x | 29.78 | 5.38x |
| armv8 | 6.34 | 10.34 | 1.63x | 9.97 | 1.57x |
| armv8-smp2 | 4.28 | 15.45 | 3.61x | 14.80 | 3.45x |
| armv8-gicv3 | 6.35 | 10.58 | 1.66x | 10.40 | 1.64x |
| armv8-gicv3-smp2 | 4.42 | 14.68 | 3.32x | 15.40 | 3.48x |
| arm64-compat (login) | 0.72 | 3.93 | 5.44x | 3.92 | 5.42x |
| arm64-kvm (host login) | 0.77 | 4.17 | 5.42x | 4.25 | 5.54x |
| arm64-kvm (nested guest's first line) | 1.40 | 6.72 | 4.80x | 6.83 | 4.88x |
| malta-be (press Enter) | 3.61 | 18.31 | 5.07x | 14.82 | 4.10x |
| malta-le | 4.05 | 18.42 | 4.54x | 16.39 | 4.04x |
| rv32 (login) | 1.80 | 7.81 | 4.34x | 7.20 | 4.00x |
| rv32-smp2 | 2.20 | 12.03 | 5.48x | 11.71 | 5.33x |
| rv64 | 1.24 | 6.32 | 5.10x | 6.34 | 5.11x |
| rv64-smp2 | 1.64 | 10.87 | 6.63x | 10.60 | 6.47x |
| rv64gc | 1.37 | 7.04 | 5.15x | 6.83 | 4.99x |
| rv64h (host to lkvm) | 2.00 | 10.16 | 5.08x | 9.75 | 4.87x |
| rv64h (nested guest's end) | 4.94 | 21.45 | 4.34x | 21.32 | 4.31x |
| rv64h (login) | 5.01 | 21.84 | 4.36x | 21.70 | 4.34x |
| x86 microvm (login) | 1.55 | 6.30 | 4.06x | 6.18 | 3.99x |
| xtensa lx60 (login) | 3.79 | 14.35 | 3.78x | 7.85 | 2.07x |
| secure chain (login) | 0.83 | 5.03 | 6.04x | 5.95 | 7.14x |
| esp32 (second reset) | 9.71 | 9.12 | 0.94x | 9.13 | 0.94x |
| esp32c3 | 0.25 | 0.55 | 2.16x | 0.53 | 2.09x |
| esp32s3 | 3.99 | 3.38 | 0.85x | 3.23 | 0.81x |

The secure chain's 5.95 is that session's: 5 runs of afa6d1f, the first
commit, the index's and the last, interleaved, gave 5.13, 5.28, 5.36 and
5.38 s -- within this host's noise, though the index's upkeep (a hash
insert per translated page, a list search per freed block) is a plausible
few percent in a boot that is mostly translation. Every commit's own
before/after is in its message; what each was:

- *armv7-smp2 was 600 s, a regression of EX-1's* (1d15289). The boot
  stalled RCU twice (400 and 270 guest seconds) around free_initmem: its
  stop_machine runs flush_tlb_kernel_range over 10 MiB of initmem, a
  TLBIMVAAIS per page, and EX-1 had every Inner Shareable TLBI on the A32
  core kick every core (QEMU 11's async_safe_run_on_cpu cpu_exit): each
  page ended core 0's turn and gave core 1, spinning in multi_cpu_stop, a
  whole budget of up to 50M instructions. Found by a scheduler turn log (a
  scratch patch printing each turn) and bisected to 60489c4 (ddc07f1:
  28.8 s). QEMU's own two-CPU run takes 0.06 s between those two console
  lines: it runs without -icount, and its turns are bounded by host time,
  which ladybug's A32 core does not model (no exact time, no turn list to
  match). The A32 core's broadcast now reaches the other cores' TLBs
  without a kick; the A64 core keeps it (its turn lists are QEMU's -icount
  ones, and arm64's flush_tlb_kernel_range caps its per-page loop). The
  gate's a32-smp-kernel fingerprint is the first 20M instructions, the
  decompressor on core 0 alone, which this cannot move.
- *The page-to-blocks index* (2a04b0d): a code write takes the blocks
  and traces of the written pages from a per-page index; chains and
  optimised exits hold a `TbRef` (block and serial) and dropped blocks go
  on a free list, so dropping needs no scan of the survivors. Xtensa's
  boot had 54% of its host samples in invalidateWritten/dropDead: 15.7 ->
  8.1 s.
- *MIPS and x86 blocks chain* (04c7815, 430e2e4): neither core had a
  quietBoundary, so every block went back to the loop (35% of malta-be's
  samples in runLoop). Both now have one, the same tests as their
  beforeBlock's: malta 21.0 -> 19.1 s, x86 6.6 -> 5.9.
- *Big-endian guest accesses inline in machine code* (d1a5cd3): the JIT's
  TLB fast path took only little-endian ones; malta-be's loads and stores
  all went to their steps (17% of samples): 19.1 -> 17.9 s.
- *chainStep's per-block cost* (c56d4a7): the device timer's deadline and
  the health flag read through pointers instead of three indirect calls,
  and a computed exit's link kept per jump-cache slot instead of built from
  the target block each time: rv64 7.17 -> 6.60 s, arm64-kvm 4.48 -> 4.05,
  2-8% elsewhere. The links (80 KiB) first lived in the engine, which a
  Debug build copies by value onto the stack in places (`inline else =>
  |c|` over a session's cores): the bindings' pytest suite segfaulted in
  lb_snapshot_take; they are on the heap since 47c7dae.

The gate (Debug build of 47c7dae against afa6d1f's ReleaseFast build as
the reference, a fresh worktree with AGENTS.md's prerequisites): 0
failed, 0 skipped -- trace, trace-opt1 and trace-defer 123 identical of
123, snapshot 123 restore exactly, fastmem 250, tracejoin 123, jit 246
identical, snapboot 8, fuzz 17/17, fuzz-boot 3/3, every kernel
fingerprint agreeing (the two-core ones included), every console check
the fork's or QEMU's as before, python 102 passed, arch all. (The run
before 47c7dae failed python, python-harness and esp32s3-psram: the
links' 80 KiB in the engine, above.)

*Tried and dropped* (each measured interleaved against its parent, no
gain, not committed):

- *The TLB flush on every core switch.* The two-core boots switch cores
  every 42 instructions at the median (208k turns in armv8-smp2's first
  2G instructions, many of them a sleeping core's empty turn), so a TLB
  per core looked worth having -- but the bound, a build that did not
  flush at all on a switch (wrong, and armv7-smp2 did not boot), was no
  faster than flushing: armv8-smp2 17.1/17.3 s, rv64-smp2 10.5/10.8. The
  refills are not where the turn changes cost.
- *The JIT counting a budget down inline.* Every run of a multi-core
  machine has a budget, which sent every `insn_start` of machine code to
  its step (fast.sInsnStart: a fifth of the two-core boots' samples).
  Counting it inline moved those samples into the machine code and saved
  nothing measurable (armv8-smp2 15.6/16.2 s, rv64-smp2 10.5/10.5), and
  the first form of it (an extra test on the path without a budget) cost
  the single-core boots 5-15%.
- *Emptying only a dropped block's jump-cache slot* rather than the whole
  jump cache on every drop and code write: no change on any boot.

*Not done -- the 3x target.* Reached by xtensa (2.1x), armv8 and
armv8-gicv3 (1.6x) and the ESP boards; the rest are 3.5-5.5x, the secure
chain 6x. What their profiles show now: the JIT's own code is the
largest single line (15-35%), then the engine's loop (10-15%: computed
exits that miss the jump cache, boundaries that are not quiet -- an
interrupt, a timer, a remap), chainStep (6-10%), lookup with its fetch
translation (4-7%; RISC-V's page walk under it, mapVa, another 5%), and
on the translation-bound boots (the secure chain, arm64-kvm) the
translation pipeline itself -- lifting, verifying, optimising, compiling,
libc's malloc under all of them (10-12% of the secure chain's samples).
None is one fix: the next pass is the JIT's code quality (it calls a
step for every op it does not inline) and the cost of a translation.
The two-core boots are 1.5-2x their one-core boot's time, mostly from
the turn count itself (above); armv7-smp2's timestamps still run ahead
of QEMU's (15 guest seconds to the prompt against QEMU's 0.4), since its
schedule is not QEMU's (EX-1's "not done").

---

### M30 — The schedule's last differences, the coverage QEMU's `max` has, the JIT's code (proposed 2026-12-03)

M29 closed the recorded interrupt-controller and RISC-V differences and put
every multi-core machine on QEMU's round-robin, but each item left a
not-done list, and SP-3 missed its 3x target with a profile that points at
the JIT's own code and the cost of a translation. M30 is those lists. As
in M29, a fingerprint or reference may be re-recorded only with its cause
written beside it.

- **EX-4. The schedule and boot differences left.**
  - *RV32 two harts:* the next difference, hart 0 halting in WFI 342
    instructions into its turn at 319,517,851 on QEMU while ladybug's runs
    on. Find why (the timer's deadline, the turn length, WFI's wake
    condition) and extend the fingerprint past it.
  - *armsr armv8's FDT walk* (another branch at cpu 0's instruction
    38,136): QEMU rewrites /chosen in the tree it passes. Compare with
    QEMU's `dumpdtb`, and pass the tree QEMU passes (or make the same
    rewrite).
  - *WFE and the A32 generic timer as QEMU 11's:* the A32 core's timer
    telling the scheduler when it is armed, WFE halting on a single core
    as QEMU 11's does. Then armv7's two-CPU timestamps become comparable
    with QEMU's (now 15 guest seconds to the prompt against 0.4); judge
    them against QEMU's -icount turn lists as EX-1 did on A64.
  - *The ESP32 on kick-all:* record the fork's turn list first (the S3's
    method in ESP-3), then switch the ESP32 over if it closes the 10
    console timestamps (ESP-2).
  - *QEMU's -kernel boot stub* on the single-core ARM machines, so their
    fingerprints start at reset as QEMU's do and not at the Image's entry.
  - *riscv_fuzz_diff.py with a trap handler,* so the fuzz differ reaches
    the interrupt order and MRET (M29 EX-3's suite tests have them; the
    fuzzer does not).
- **CV-3. The rest of QEMU's `max` on AArch32, and the device leftovers.**
  - FP16 on the ARMv8 AArch32 cores (the half-precision VMAXNM, VRINT,
    VCVT forms, VMOVX, VINS), then RDM, DotProd, FHM, BF16, I8MM, FCMA,
    JSCVT and SB, each as QEMU's `max` decodes it. Suite tests against
    QEMU, the disassembler against its reference, and the A32 fuzz
    differ extended to each.
  - GDMA for the ESP's GP-SPI2 (spi_master with DMA): a plugin may today
    `require` only its siblings, so the lib's busdev.lua cannot reach
    esp32c3.lua's GDMA. Choose the lookup path in the design.
  - Octal PSRAM run against the fork (modelled in CV-2, never run).
  - The C3/S3 I2C's slave mode, the nRF SPIM3's hardware chip select.
- **SP-4. The JIT's code and the cost of a translation** (after EX-4,
  which changes the schedules it measures).
  - The JIT calls a step for every op it does not inline: count the
    called ops per boot (by dynamic frequency) and inline the top ones.
  - The translation pipeline allocates through libc's malloc (10-12% of
    the secure chain's samples): an arena per translation.
  - Computed exits that miss the jump cache, and the boundaries that are
    not quiet, on the profile's two-core boots.
  - Target unchanged: every Linux boot at 3x QEMU or better, traces
    unchanged (the gate against a ReleaseFast build of the code before).
  *(Done 2026-12-03, but for the target: SP-4 results below -- every boot
  faster, 7-48%; armv7 at 2.99x and the armv8 boots at 1.4-2.8x, the rest
  3.4-4.6x, the secure chain 5.5x.)*

Order: EX-4 and CV-3 in parallel (CV-3 touches the A32 lifter and the ESP
plugins; EX-4 the scheduler, the timers and the boot path), then SP-4
alone on a quiet machine.

**EX-4 design (2026-12-03).** Each sub-item in the brief's order, one
commit each, judged as EX-1 was: QEMU 11.1.1 with the turn log (M29's
scratch build) against ladybug's schedule printed the same way, turn by
turn, and the consoles' timestamps against QEMU's. A fingerprint is
re-recorded only for a change the turn lists, a suite test or QEMU's own
bytes show brings ladybug closer; the cause goes beside it here.

**EX-4 results (2026-12-03).**

- *RV32 two harts: WFI halts whatever is pending.* The turn at
  319,517,851: hart 0 runs from c00a8d74, takes the timer, and reaches the
  idle loop's WFI (c0959c88) 332 instructions in with STIP pending and
  enabled (mip 0xa0, mie 0x22a). ladybug's WFI went on (nothing to wait
  for); QEMU's helper_wfi sets `halted` and leaves by cpu_loop_exit
  (EXCP_HLT) whatever is pending -- cpu_has_work only lets the hart go on
  at its next cpu_exec -- so the turn ends there, 332 + the TB's 10-
  instruction tail = QEMU's 342. Now a WFI on one of several harts with an
  interrupt pending ends the turn (riscv/cpu.zig `yielded`, the engine's
  `takeYield`); one hart unchanged (no turn to end; the single-hart
  fingerprints are QEMU's traces). The turn lists then agree for 39,472
  turns, 650.7M instructions -- to the first console input, which QEMU's
  main loop takes at a wall-clock moment (its `bh`). The console is QEMU's
  byte for byte, 151 of 151 timestamps (149 before); a new gate check,
  rv32-smp-console, boots it to the shell and compares the whole console
  (the extension past 319.5M: a 650M-instruction trace fingerprint would
  cost the gate minutes; the console's timestamps are the schedule's
  clock). expected/riscv-virt-smp2.ladybug.console re-recorded (now QEMU's
  bytes). The rv32 and rv64 two-hart fingerprints (first 20M) unchanged;
  RV64's console 81 of 189 as before (its reference is QEMU's start-up race,
  M29).
- *armsr armv8's FDT walk: the tree QEMU passes.* QEMU's dumpdtb of
  `-dtb machines/virt-a57-linux-smp2.dtb` (and the GICv3 one) decompiles to
  the same source, but the bytes differ: arm_load_dtb opens the tree at
  twice its size (8,112 to 36,224 bytes) and NOPs the /memory node out to
  add it again (54 FDT_NOP tags, 216 bytes, after it) -- what the kernel's
  fdt_next_tag walked into at cpu 0's instruction 38,136. machines/
  virt-a57-linux-smp2.qemu.dtb and virt-a57-gicv3-linux-smp2.qemu.dtb are
  those bytes, and the two machines pass them (QEMU's command line keeps
  `-dtb` of the originals: the rewrite is not idempotent). The turn lists
  then agree to 13.75M instructions, where two timer differences showed,
  both fixed (a64/cpu.zig):
  1. a timer register access in the middle of a block read the block's
     start as the counter (the timer registers are ARM_CP_IO on QEMU: the
     access ends its TB, so its count is exact); now the clock is brought
     up to the instruction first (`syncClock`, as the RISC-V harts do). The
     kernel's set_next_event (mrs ctl; orr; and; msr tval) wrote CVAL 4
     short;
  2. QEMU's timer list: gt_ctl_write re-arms (timer_mod, the kick when it
     heads the list) only when ENABLE toggles, not for IMASK; and a masked
     timer stays on the list, so the round's budget runs to it -- the
     scheduler's deadline (`nextDue`, several cores) now counts every
     channel enabled and not met. Unit test in a64/cpu.zig.
  Now the lists agree for 9,101 turns, 18.8M instructions (before: 38,136),
  where cpu 1's BPF JIT (bpf_int_jit_compile's cache flush) gets 2,656
  bytes of code on ladybug and 2,500 on QEMU (execlog of QEMU's cpu 1 at
  the flush: x1 0x...19c4 against 0x...1a60): the program JITted, or its
  constants, differ -- not chased further. Consoles: armv8 67 of 155
  timestamps equal (54), first different line 57 (56) by 1 us; GICv3 86 of
  170 (56), first different line 68. Re-recorded (ladybug-own, both cores):
  armsr-armv8-smp2 and armsr-armv8-gicv3-smp2.kernel.sha1 from chunk 0 (the
  tree's bytes, then the timer), and their .ladybug.console. Unchanged: the
  secure chain's QEMU fingerprint (one core with exact time: its 20M agree),
  arch a64 27/27 (t_smp3, t_smp4 on the timebase machine), the armv7 two-CPU
  fingerprint (its tree is left for the A32 timer item, below).
- *riscv_fuzz_diff.py `--trap`.* Programs with an M and an S trap handler
  (each keeps cause and tval in s2-s5, returns past an exception, clears
  an interrupt's enable bit so it is taken once; an access fault from an
  MRET goes on at the target in M; an ECALL with s1 = 0x5a comes back in
  M), and gadgets for what needs them: SSIP/STIP/SEIP set and cleared in
  mip, mie (often all six), mideleg and medeleg, MSIP through the ACLINT
  and MTIP by mtimecmp 0, MIE/SIE/MPIE, ECALL, EBREAK, illegal words, MRET
  to M/S/U and SRET to S/U, the PMP open or, in 3 programs of 10, with no
  rule. Every trace line compared, handlers' included, on the gc hart
  under -icount shift=3. Over 30 RV32 programs the M handler takes ~1,100
  traps, 63 of them interrupts (MSIP, MTIP, SSIP, STIP, SEIP), the S one
  ~30. Found: an MRET's instruction access fault (check_ret_from_m_mode)
  reports QEMU's `env->badaddr` as tval, stale -- the last memory fault's
  address or EBREAK's pc -- where ladybug gave 0; the plain harts now keep
  it as the H hart did (`csr.h.badaddr`: every memory fault, EBREAK).
  Before 4 of 30 programs differed per XLEN, after 0 of 30 (gate:
  riscv-trap-fuzz, riscv64-trap-fuzz). Unit test in riscv/cpu.zig.
- *QEMU's -kernel boot stub on one core.* The AArch64 and A32 frontends
  write hw/arm/boot.c's stub at the bottom of RAM for a one-core Linux boot
  (no `bios`) and reset the core there with QEMU's reset registers: on
  AArch64 bootloader_aarch64's six instructions (ldr x0 the tree; x1-x3
  zero; ldr x4 the entry; br x4), on A32 the four virt runs (no board
  setup: mov r0, #0; ldr r1 -1; ldr r2 the tree; ldr pc). A trace now
  starts at 0x40000000 as QEMU's does. Judged by a new check,
  a64-boot-stub (linux/boot_stub_check.py): QEMU 11 on one A57 under
  -icount with -dtb machines/virt-a57-linux.dtb, ladybug with the tree QEMU
  passes for that -- 250,000 instructions from reset agree (by hand: the
  first 268,377, where a register read back differs -- not chased; the
  machine's own tree is QEMU's generated one recompiled, whose /chosen
  seeds QEMU makes random, so the machines keep it). The A32 stub's four
  lines checked by hand against qemu-system-arm's -d cpu (r1 0xffffffff,
  r2 0x48000000, then 0x40010000). Two-core machines keep
  `boot_ticks` (their stub is time; executing it would move core 0's
  first turn, which QEMU's turn list ends at the stub's six instructions
  only through its start-up race). No fingerprint changes: no gate check
  traced the one-core ARM boots; snapboot, a64-aa32-linux, the KVM boots,
  formats and replay unchanged.
- *The ESP32 on kick-all: the fork's turn list, and not switched.* The
  fork's turns recorded under gdb (breakpoints on icount_prepare_for_run
  and icount_process_data: each turn's vCPU, qemu_icount, budget and
  instructions run; the binary has its debug info) for 130M instructions,
  9,949 turns, and ladybug's printed the same way. With `rr_kick_one` the
  lists part at 12.5M (39 turns): the fork's PRO_CPU turn after the rr
  kick timer ends 69 instructions in, at an eFuse read command. The fork's
  kicks, found by breaking on qemu_cpu_kick and icount_notify_exit with
  their backtraces, are four more than ladybug has: (1) the eFuse READ/PGM
  command's blk_pread/blk_pwrite, whose thread-pool bottom half is
  icount_notify_exit; (2) the cache's esp32_cache_data_sync reading a page
  from the flash, the same way; (3) memory_region_set_enabled on a cache
  window (esp32_cache_state_update), whose transaction commit queues
  tcg_commit on each vCPU -- and the windows' regions start *enabled*
  (memory_region_init's default) whatever the cache, so the first state
  update turns them off and kicks, and turning one on that is on brings no
  page in; (4) the UARTs' qemu_chr_fe_accept_input (an RX FIFO reset), as
  on the S3. With the S3's kick-all and the four, the lists agree for 493
  turns, 39.5M instructions, to the APP_CPU's first turn: the fork runs its
  whole budget (5,234,253), where ladybug's "fresh turn" rule (one short,
  its time added back unless the next instruction is I/O) runs one less
  and here adds nothing back, so the clock is one behind from there and the
  next round differs. The esp32-kernel fingerprint (the fork's trace, 55M)
  still agreed, but the console had 17 lines' timestamps unlike the fork's
  (10 with `rr_kick_one`) and esp32-emac failed, so the ESP32 stays on
  `rr_kick_one` (the brief: switch only if it closes the ten). The
  experiment is kept as a patch in the coder's notes, not in the tree; the
  next step is the fresh turn's time against the fork's icount (gdb: the
  APP_CPU's first turn ran its budget, the trace shows one line less).
- *Not done: WFE and the A32 generic timer as QEMU 11's.* Left for its
  size, after the others were gated. What it needs, from the A64 core's
  versions (M29 EX-1, and this item's timer fixes): the A32 core's exact
  time (`timebase` on machines/virt-a15-linux-smp2.json: tick 16, 62.5 MHz,
  boot_ticks 4 -- the A32 stub's four instructions); CNTPCT/CNTVCT and
  the CP15 timer registers read and written at the instruction's own count
  (the clock brought up mid-block, `+1` as on A64; today `last_retired`,
  the block's start); the scheduler told of a channel's timer_mod (CVAL or
  TVAL written, CTL only when ENABLE toggles) and a masked timer still a
  deadline; WFE as helper_wfe (an event pending taken; the exclusive
  monitor set: go on; else halt until an event or an interrupt, the event
  stream armed), SEV setting every core's event register -- which needs the
  common A32 lifter to hand the hint to the helper (today WFE and YIELD are
  one `yield`, SEV a no-op); the tree QEMU passes (a .qemu.dtb, as for
  armv8); and armsr_armv7.py --smp 2 under -icount shift=4 with its QEMU
  console re-recorded. What QEMU 11 does there, from its turn list (the
  scratch build, qemu-system-aarch64 -M virt,highmem=off -cpu cortex-a15
  -smp 2 -icount shift=4,sleep=off): 3.1M turns in the first 120 s of host
  time, its console at 71 guest seconds still loading modules -- the
  -icount boot is long in guest time on QEMU too, so the 15 s against 0.4
  in M29's note compares an -icount run with a real-time one; the two-CPU
  timestamps can only be judged against an -icount reference.

**EX-4, WFE and the A32 generic timer: design (2026-12-03, the second
coder).** From the not-done paragraph above, with QEMU 11.1.1's sources
(target/arm/tcg/op_helper.c helper_wfe/helper_sev/gt_recalc_one_evt,
translate.c's trans_WFE/SEV/SEVL, helper.c's gt_* and ACTLR, cpu32.c's
cortex_a15_initfn, hw/arm/boot.c, system/vl.c's -seed) and M29's scratch
QEMU with the turn log, judged by armv7's two-CPU turn list against QEMU's
(-icount shift=4) and by its console:
- *Exact time on the A32 core* (a `timebase` on the machine, `exact_time`):
  the timer registers (CNTPCT, CNTVCT by MRRC, CNTP/CNTV_TVAL/CTL/CVAL) read
  and written at the instruction's own count (the clock brought up
  mid-block, `+1`, as the A64 core's `syncClock`); a faulting instruction's
  time as QEMU's icount (a helper's UNDEFINED takes its time, a memory abort
  none: `exceptionTimed`); a TLBI*IS kicks every core (QEMU's
  async_safe_run_on_cpu -- M29 SP-3 took the kick out because without exact
  time it cost 600 s; with QEMU's turns it is QEMU's 31 guest seconds).
- *The timer list:* a TVAL/CVAL write re-arms (the scheduler hears of it
  when it heads this core's two timers), a CTL write only when ENABLE
  toggles, and a masked timer is still a deadline (`nextDue`): the A64
  core's three fixes.
- *WFE, SEV, SEVL:* the common lifter hands the hint to the `yield` helper
  (pc, hint): WFE on ARMv7-A/ARMv8-A (QEMU's V6K) ends its block and is
  helper_wfe on one core or several (an event taken; PL0's nTWE trap on
  ARMv8; the exclusive monitor set goes on; else halt, `sleeping = .wfe`,
  with the event stream's timer armed); SEV sets every core's event
  register and goes on; SEVL (ARMv8 only: `Op.sevl`, a NOP before) this
  core's. YIELD as before (several cores only).
- *The boot:* the tree QEMU passes (`.qemu.dtb`, dumpdtb as for armv8) and
  QEMU's A32 -kernel stub executed on core 0 from reset (not boot_ticks:
  QEMU's turn list has core 0's first turn start at 0x40000000 and run
  through it).
- *Checks:* v7a t_smp (two A15s, PSCI CPU_ON: SEV/WFE across the cores, a
  pending SGI waking a masked WFE, the event stream, the monitor, and how
  many times each WFE loop goes round -- 2/2/2/1 on QEMU, 1/1/1/0 with
  M29's WFE-as-yield), v8a32 t_wfe/t_wfe_t (SEVL, one core), the
  armsr_armv7.py --smp 2 console against QEMU's -icount console in a new
  gate check, and the two-CPU fingerprint re-recorded for its cause.

**EX-4, WFE and the A32 generic timer: results (2026-12-03).**
- *Turn lists.* QEMU's (`-icount shift=4,sleep=off`, the scratch build with
  its start-up kick absorbed, as M29's reference runs) and ladybug's agree
  turn for turn for **16,454 turns, 2,065,535,231 instructions** -- the
  zImage's decompressor (2.045G on core 0 alone), the kernel's early boot,
  core 1's bring-up by PSCI at 2.0598G and both cores to the device probes.
  Before (M29's A32 core: no exact time, WFE a yield, the machine's own
  tree) the lists were not comparable at all. Found on the way, each by the
  first state that differed between QEMU's `-d exec,nochain,cpu` log and
  ladybug's trace (scratch qcmp.py: each QEMU TB's entry state against the
  ladybug line before its pc):
  1. the Cortex-A15's ID registers were ladybug's own: ID_MMFR3's
     maintenance-broadcast field 1 made Linux's tlb_ops_need_broadcast()
     send TLB maintenance by IPI; CCSIDR answered one geometry for every
     level; ID_MMFR0/1/2, ID_ISAR0-4, ID_PFR1, ID_DFR0, REVIDR differed.
     Now QEMU's (cortex_a15_initfn, less EL2/EL3's fields as virt clears
     them; `Model.ids`), read back by a new v7a test, t_idregs, traced;
  2. ACTLR: QEMU's is a constant (reset_auxcr, 0) that ignores writes;
     Linux's secondary_startup read back the SMP bit it set (the A15 only,
     with its `ids`);
  3. the tree's /chosen rng-seed: QEMU writes 32 random bytes into the tree
     at every reset (qemu_fdt_randomize_seeds), after dumpdtb, so two QEMU
     runs differ from the kernel's of_fdt_crc32 on -- and with them every
     random value the kernel draws. `-seed 1` makes them QEMU's every run:
     machines/virt-a15-linux-smp2.qemu.dtb is the tree in guest memory after
     reset (the monitor's pmemsave), and armsr_armv7.py --smp 2 runs QEMU
     with `-seed 1`. (A finding for armv8 too: its turn lists parted at
     18.8M where cpu 1's BPF JIT got another size -- bpf_jit_binary_alloc
     places a program at a random offset; its QEMU runs have no -seed. Not
     followed here.)
  4. QEMU's EVNTI 0 never wakes WFE: gt_recalc_one_evt's
     MAKE_64BIT_MASK(0, bit - 1) shifts by 65, which x86-64 takes as 1, so
     the next event is ~2^63 ticks away (t_smp's first form hung on QEMU);
     both cores now arm no wake for it.
  Where the lists part: QEMU's turn at 2,065,535,231 runs 1,321 instructions
  on cpu 0, ladybug's 2,274; the states parted earlier, at 2.0644G, where
  the kernel probes the PL061 GPIO at 0x09030000 (its peripheral ID reads
  0x61 on QEMU, 0 here: the machine has no PL061). The kernel goes on to the
  PCIe host bridge (ECAM at 0x3f000000, QEMU's 1b36:0008 at 00:00.0) and 32
  empty virtio-mmio transports (magic "virt", device ID 0), neither of which
  the machine has either -- the next item for armv7 and armv8 alike (see
  Not done).
- *Console.* armsr_armv7.py --smp 2 now runs QEMU with -icount shift=4,
  sleep=off, -rtc base=2026-10-01T00:00:00,clock=vm and -seed 1; two stock
  qemu-system-arm runs and the turn-log build's give the same console to the
  first input (133 lines, 130 timestamped), which is
  expected/armsr-armv7-smp2.qemu.console now (it was a real-time run).
  ladybug's console: the first **68 lines** QEMU's, 68 of 130 timestamps
  equal (M29's console against the same: the first 26 lines, 53 timestamps,
  most of them 0.000000), the first different QEMU's PL011 line, where
  ladybug's kernel reports the missing PL061. The boot takes 139 s
  (ReleaseFast) to the shell. Gate: a32-smp-console (`--agree 68`: the
  first 68 lines must be QEMU's; the expected/...ladybug.console record is
  this run's).
- *Suite.* v7a 20/20 (t_idregs traced, t_smp UART only, as a64's t_smp3),
  v8a32 6/6 (t_wfe, t_wfe_t traced: SEVL, SEV, the monitor, the event stream
  on one core). Unit tests in a/cpu.zig: WFE/SEV/SEVL, the timer list, the
  IS TLBI's kick, the A15's IDs and ACTLR.
- *Re-recorded.* expected/armsr-armv7-smp2.kernel.sha1 (ladybug-own, both
  cores, 20 chunks, all changed from chunk 0): QEMU's -kernel boot stub now
  runs on core 0 from reset, four lines before the zImage's -- the turn list
  above shows the new schedule is QEMU's for 2.06G instructions, these 20M
  among them (core 0's decompressor). expected/armsr-armv7-smp2.qemu.console
  (QEMU's -icount run, above) and .ladybug.console (a record).
- *Single core.* WFE now halts on one core as QEMU's does (it was a NOP),
  and ends its block. No single-core A32 trace the gate holds executes a
  WFE that halts: v7a/v8a32's traces are unchanged (t_wfe's are new), the
  one-core Linux boots have no gated trace.
- *Then the devices the probes read* (second commit): plugins/virt.lua's
  `pl061` (virt's: pullups 0, pulldowns 0xff; ID 0x61; the level interrupt
  as pl061_update), `virtio_mmio` (32 transports with no backend: magic,
  version 1 -- force-legacy --, vendor "QEMU", device ID 0) and `gpex` (the
  ECAM, 00:00.0 QEMU's gpex-root 1b36:0008 with QEMU's wmask, all ones
  elsewhere), each from QEMU 11's source, on virt-a15-linux-smp2.json. The
  turn lists then agree for **325,893 turns, 7,098,945,740 instructions**
  (both cores, 113 guest seconds, into init's scripts after the console's
  prompt) by cpu, budget, instructions run and pc. Their start column parts
  first, at 5,438,673,031, where both cores are idle for the first time
  with a deadline ahead: QEMU's log prints the raw icount, which
  icount_start_warp_timer's warp (sleep=off: the bias, not the count) does
  not move, and ladybug's clock has the time slept -- 151M ticks of it by
  7.1G (scratch tcmp4.py leaves the column out). Where they part: a turn
  of cpu 1 in user space, after one of 3 instructions that spent its
  budget: QEMU's starts at the Prefetch Abort vector (ffff000c, its pc read
  before tcg_cpu_exec) and runs 18,601 instructions, ladybug's at b6ee4114
  and runs 18,568 -- not followed (where each takes that abort, and its
  IFSR/IFAR, are the first things to look at). The console to the
  first input is QEMU's -icount one **byte for byte, 133 of 133 lines,
  130 of 130 timestamps**; a32-smp-console now wants all of it (`--agree`
  0); its boot to the shell takes 185 s. Re-recorded:
  expected/armsr-armv7-smp2.ladybug.console (a record); the fingerprint
  (its first 20M instructions, the decompressor) is unchanged by the
  devices, which the kernel probes from 2.0644G on. The armv8 machines
  have none of these devices either (their turn lists part earlier, at the
  BPF JIT's random offset, PLAN above); not added there -- that wants
  their own turn lists with -seed first.
- *QEMU's own repeatability there.* Two more runs of the turn-log build
  with -seed 1: one agreed with the reference for 2,137,802 turns (to
  15.9G instructions, well past ladybug's 5.44G), the other had the
  start-up race M29 described (core 0 kicked after 4 instructions) despite
  the build's absorbing of it -- so QEMU's list at 5.44G is not noise.
- *Not done (this sub-item):* the armv7 turn lists' next difference at
  7,098,945,740 instructions (the Prefetch Abort at a turn boundary,
  above). The armv8 machines: -seed 1 and virt.lua's devices (above). One-core WFE on
  the AArch64 core is still a NOP (the A32 cores' halts now). The Cortex-A9's
  and max's identification registers and ACTLR are still ladybug's own
  (only the A15's are QEMU's: v7a's machine; v8a32's t_v82 reads max's
  ID_ISAR5/6, which were QEMU's already).
- *Gate* (2026-12-03, Debug against ReleaseFast, both commits): 0 failed,
  0 skipped. a32-smp-console PASS (the whole console to the first input,
  230 s under the gate's load), a32-smp-kernel as re-recorded, every other
  fingerprint unchanged (the QEMU-recorded ones and the armv8 two-CPU
  ones among them), trace 122 of 122, arch all (v7a 20/20, v8a32 6/6, a64
  28/28, a32 6/6), snapboot 8 identical, unit and python pass.

**EX-4 gate (2026-12-03, Debug against ReleaseFast, a fresh worktree, all
five commits).** 1 failed, 0 skipped: esp32-isa's t_smp, whose reference is
the fork run live, differed at its line 723 (a CCOUNT read) while the gate
loaded the machine -- 4/4 alone, on the same builds. New checks:
rv32-smp-console (identical to QEMU's), riscv-trap-fuzz and
riscv64-trap-fuzz (0 of 30), a64-boot-stub (250,000 instructions from
reset). Fingerprints: armsr-armv8-smp2 and armsr-armv8-gicv3-smp2
re-recorded (above); every other kernel fingerprint unchanged and agreeing,
the QEMU-recorded ones among them (rv32, rv64, gc, h, the secure chain,
Malta, x86, Xtensa, the ESP32/S3/C3); trace 122 of 122, arch all (a64 27/27,
riscv 20/20, riscv64 25/25), snapboot 8 identical, unit 999 of 999.

**CV-3 design, the devices (2026-12-03).** The device items first (the
FP16/v8.x item is the larger), each with the check CV-2 gave its kind:
the fork's console where the fork has the device, the device's own
read-back where nothing does.

- *GP-SPI2 by GDMA: how a lib plugin reaches esp32c3.lua's GDMA.* Every
  script has its own Lua state, so esp_bus.lua (plugins/lib) cannot see the
  GDMA instance in esp32c3.lua's state (CV-2's PEERS works only inside one
  state). Considered: a host-level call between states (a new dev API,
  values copied across -- general, but Zig and a cross-state protocol for
  one user); moving GP-SPI2 into esp32c3.lua (a second copy of esp_bus's
  SPI). Chosen: `require` looks in the script's own directory and then in
  its `lib/` subdirectory, so esp32c3.lua takes the library's model into
  its own state -- `M.spi2` forwards to `require("esp_bus").models.spi`
  (loaded at the first call: a machine without spi2 never loads it) and
  sets the library's HOOKS.dma to GDMA's channel functions (the fork's
  esp_gdma_get_channel_periph / read_channel / write_channel, as the AES
  and SHA blocks use them). esp_bus.lua's SPI: with DMA_CONF.DMA_TX_ENA
  the MOSI bytes come from GDMA's OUT channel for the SPI2 peripheral (0 on
  both chips), with DMA_RX_ENA the MISO bytes go to its IN channel, and
  MS_DLEN is no longer capped at W0-W15's 64 bytes. The machine names
  `spi2` from esp32c3.lua (the S3's GDMA is that script's model too).
  The fork has no GP-SPI2 on these chips: the check is the flash's
  read-back, by an ESP-IDF app (firmware/esp-bus2) moving a 256-byte page
  out and back with SPI_DMA_CH_AUTO.
- *Octal PSRAM against the fork.* The fork's octal chip is
  `-global driver=ssi_psram,property=is_octal,value=true` with an octal
  size (-m 4M: its density table has 4, 8, 16, 32, 64 MiB);
  machines/esp32s3-psram-oct.json is the PSRAM machine with spi1's
  `"octal": true` and 4 MiB; the material is CV-2's psram app built with
  CONFIG_SPIRAM_MODE_OCT (firmware/build_esp32s3.sh psram-oct); the check
  its console against the fork's, byte for byte (esp32s3_apps.py
  psram-oct).
- *C3/S3 I2C slave mode.* The fork has no C3/S3 I2C: a scripted master
  on the bus (esp_bus.lua's `args.peer`: an address and write/read steps)
  that waits for the slave -- a write `delay` after the slave enables
  TRANS_COMPLETE (i2c_slave_receive armed), a read once the TX FIFO holds
  its bytes (i2c_slave_transmit's ISR filled it) -- with the FIFO
  watermark interrupts as levels (slave mode with a peer only, so a
  master-only machine's interrupt bits stay what they were). Check: ESP-IDF's
  i2c_slave (v1) receives "hello, i2c slave" and answers it upper-cased;
  the master's read (a hwtrace line) must be "HELLO, I2C SLAVE".
- *nRF SPIM3's hardware chip select.* nrf.lua's spim with `"spim3": true`:
  PSEL.CSN, CSNPOL, IFTIMING, PSELDCX/DCXCNT with their reset values, and
  the pin PSEL.CSN names driven by the SPIM (active from START to END,
  inactive otherwise) over the gpio's OUT, so a busdev device whose cs is
  that pin follows it. Check: nrfx's SPIM3 with use_hw_ss on a W25Q32 at
  P0.20 (firmware/io/nrf52-spim3): the CSN registers read back, the ID and
  a 256-byte page through it, and with CSNPOL active-high the flash not
  selected for the transfer (ff ff ff) -- which fails if the pin is not
  driven by the SPIM.

**CV-3 design, QEMU max's AArch32 (2026-12-03).** Read from QEMU 11.1.1
(target/arm/cpu-max.c aa32_max_features; tcg/vfp.decode, vfp-uncond.decode,
neon-dp.decode, neon-shared.decode; translate-vfp.c, translate-neon.c,
vfp_helper.c, vec_helper.c; fpu/softfloat.c's float64_to_int32_modulo).
QEMU's max adds, to AArch32: FEAT_FP16 (MVFR1 FPHP 3, SIMDHP 2), RDM and
FCMA (ID_ISAR5), JSCVT, DotProd, FHM, SB, SPECRES, BF16 and I8MM
(ID_ISAR6), and system-level features EL0 does not see (PAN2, HPDS2, CSV2,
DIT, RAS, SSBS, Debug v8.8...). The plan:

- *Where the feature lives.* One FPU feature, `vfp.Features.max` -- both
  decoders take the FPU's features, so this needs no new `Arch` or T32
  `Profile` (whose `v8a` the machine files and frontends switch on); SB,
  the one core instruction, is decoded under it too. The A32 core's `max`
  sets it, with QEMU max's ID_ISAR5 (0x11011121), ID_ISAR6 (0x01111111) and
  MVFR1 (0x13211111). The A64 core gets a `max` model: the Cortex-A57 in
  AArch64 (none of max's later AArch64 features; the A57's ID registers)
  with `aa32_max`, which the AArch32 EL0 lifter passes on.
- *FP16 VFP* (coprocessor 9): vfp.zig decodes QEMU's _hp patterns (no
  register VMOV, VCVTB/T or size-changing VCVT of halves; VCVTB/T.BF16.F32
  in their place), VMOV.F16 to and from a core register (Rt 15 UNDEFINED),
  VLDR/VSTR.16 (imm8 in halfwords, MO_ALIGN), VMOVX/VINS (in the
  single-precision unconditional encoding), VJCVT. vfp_lift.zig lifts them
  on the IR's f16: operands are an S register's bottom half
  (vfp_load_reg16), results written zero-extended (vfp_store_reg32 of a
  half). The IR's half-precision ops and half/integer conversions flush by
  FPSCR.FZ16 and raise no IDC (QEMU's FPST_A32_F16/STD_F16), conversions
  between float formats stay FPConvert's; FZ16 becomes writable with `max`
  (both cores). VJCVT is an `fcvt` with `js` (sf.jsConvert: the modulo
  conversion, overflow only invalid), FPSCR.NZCV = 0Z00 from its flags;
  BFCVT an `fcvt` to a new FpKind `bf16`.
- *Advanced SIMD*: neon.zig's float paths take a lane size (half lanes on
  QEMU's FPST_STD_F16: nearest, default NaN, FZ16, no IDC), for the 3-same,
  by-scalar, 2-misc (compares with zero, VABS/VNEG, VRINT, VCVTA/N/P/M,
  VRECPE/VRSQRTE -- ported from recpe_f16/rsqrte_f16 -- and VCVT to and
  from 16-bit integers) and shift (VCVT with fixed point) groups; RDM's
  VQRDMLAH/VQRDMLSH (do_sqrdmlah_h/_s), vector and by scalar; QEMU's
  neon-shared space (1111 110x and 1111 1110 with coprocessor field 8, 12,
  13, the same word in T32) as its own decoder: VCMLA/VCADD (fcmla/fcadd,
  vector and by element), VSDOT/VUDOT/VUSDOT/VSUDOT, VFMAL/VFMSL
  (do_fmlal: halves widened exactly, FZ16 on the widening, fused into
  singles under FPST_STD), VSMMLA/VUMMLA/VUSMMLA, and BF16's VDOT/VMMLA
  (bfdotadd with is_ebf's AArch32 status: round to odd overflowing to
  infinity -- a new softfloat mode --, FZ, default NaN, flags discarded),
  VFMAB/VFMAT (bfmlal, FPST_STD) and VCVT.BF16.F32. `isMax` classes every
  such encoding and `validFor(x, v8, max)` keeps them UNDEFINED elsewhere.
- *Disassembler*: capstone 5's text where it decodes an encoding (FP16,
  RDM, FCMA, DotProd, JSCVT), LLVM 23's (`llvm-mc --disassemble`, armv8.6a
  with the features) where it does not (FHM, BF16, I8MM, SB) or where the
  two disagree on the mnemonic (capstone reads some T32 neon-shared words as
  SHA256H): tools/gen_a32max_disas_tests.py, 565 encodings A32 and T32.
- *Checks*: v8a32 t_v82 (A32) and t_v82_t (T32) on `-cpu max`, every
  instruction on D0-D15 tables of special values under seven FPSCR
  settings, hashed; a64 t_aa32v82 at AArch32 EL0 under qemu-system-aarch64
  `-cpu max` (oracle_a64.py gains --cpu); tools/a32_fuzz_diff.py --max
  against QEMU 11 itself (unicorn has none of this).

**CV-3 results (2026-12-03).**

- *QEMU max's AArch32.* As designed. v8a32 t_v82 and t_v82_t agree with
  QEMU 11.1.1's `-M virt -cpu max`, UART (15 hashed groups) and trace:
  1,249,846 and 1,281,288 instructions; a64 t_aa32v82 (all of it at
  AArch32 EL0, A32 then T32) agrees with qemu-system-aarch64 `-cpu max`,
  8940 instructions. The first trace run found FPSCR.FZ16 not writable
  (VMSR's mask; on the A64 core the FPSCR/FPCR sync and MSR FPCR too).
  Disassembler: 565 encodings, 146 of them with LLVM's text; every one
  UNDEFINED without `max` (A32's VMOV.F16 is then a coprocessor-9 MCR/MRC,
  which the core UNDEFs when it runs). tools/a32_fuzz_diff.py --max: 150
  programs of 20 instructions each way (A32 seed 7, T32 seed 8), 150,770
  and 150,955 trace lines, all agreeing; gate a32-max-fuzz(-t), 40 each.
  Existing v8a32 (t_v8, t_v8_t) and a64 (t_aa32, t_aa32v8, t_fp16,
  t_simd) traces unchanged.
- *Two older differences found and fixed* (both QEMU's way now): A32's
  VCVT from fixed point rounded with FPSCR's mode where QEMU always rounds
  to nearest (the IR's fcvt from an integer now honours `round`); an
  UNDEFINED 32-bit T32 instruction (and the FPU-disabled, VMRS/VMSR, HVC
  and SRS UNDEFs, which used + 4 in both states) left LR_und at + 4 where
  QEMU has + 2 in Thumb -- found by the T32 fuzz run's first 150 programs
  (123 differing).
- *GP-SPI2 by GDMA, the I2C slave, SPIM3's chip select.* As designed.
  firmware/esp-bus2 (pinned, C3 6de6d551..., S3 e3e5546e...): the 256-byte
  page out and back by GDMA (two SPI transactions past 64 bytes, the page
  in their MOSI and MISO), the slave receiving "hello, i2c slave" and the
  master reading back "HELLO, I2C SLAVE"; firmware/io/nrf52-spim3
  (dc369611...): PSEL.CSN 0x14, CSNPOL 0, CSNDUR 16 read back, JEDEC ef 40
  16 and the page through the hardware chip select, ff ff ff active-high.
  Gate cv3-bus; cv2-bus's consoles unchanged.
- *Octal PSRAM against the fork.* firmware/esp32s3/psram built with
  CONFIG_SPIRAM_MODE_OCT (build_esp32s3.sh psram-oct, 7708b4f8..., two
  builds the same) on machines/esp32s3-psram-oct.json against the fork's
  `-m 4M -global driver=ssi_psram,property=is_octal,value=true`: ESP-IDF's
  octal start-up reads the chip's mode registers (vendor AP, generation 3,
  32 Mbit, the latencies) as the fork's, the 4 MiB memory test passes, the
  app's pattern and GDMA results are the fork's, 3907 bytes of console --
  equal but for 26 log timestamps from the memory test's end on (fork 264
  ms, ladybug 258). Both cores' trace from reset agrees with the fork's
  for 59,374,996 lines; at the next, a CCOUNT delay loop in the ROM
  (0x40041a76) leaves one iteration apart: the timing of the two cores'
  schedule (as CV-2's two turn-boundary differences), the scheduler's
  area -- EX's, not looked into here. Gate esp32s3-psram-oct (console,
  stamps masked, the number of differing ones printed) and
  esp32s3-psram-oct-kernel (the fork's fingerprint of 74M lines, the first
  59M checked).

The gate (Debug against ReleaseFast, a fresh worktree with AGENTS.md's
prerequisites, at 074089c plus the octal checks run after): 0 failed, 0
skipped -- trace 122/122, arch with v8a32 4/4 (t_v82, t_v82_t new) and
a64 28/28 (t_aa32v82 new), a32-max-fuzz 40 programs (40,210 lines) and
a32-max-fuzz-t 40 (40,260), cv2-bus and cv3-bus all agree, every kernel
fingerprint unchanged, unit, python 102. (formats failed once on a full
/tmp quota -- an uncompressed trace of mine -- and passed rerun.)
Re-recorded references: none.

Not done in CV-3: SPECRES (CFPRCTX/DVPRCTX/CPPRCTX), which QEMU's max has
in ID_ISAR6 -- UNDEFINED here; the AArch32 system-level features max
reports (PAN2, HPDS2, AC2, CNP, XNX, EVT, ETS2, CSV2/3, DIT, RAS, SSBS,
the Debug v8.8 and PMUv3p5 registers, HPMN0) -- the A32 core's other ID
registers stay its own; the A64 `max` model has none of QEMU max's
AArch64 features (its ID_AA64 registers are the A57's); QEMU decodes
VLDR/VSTR.16 even on cores without FP16 (its vfp.decode checks only
fpsp_v2), which ladybug's ARMv7/v8.0 cores leave UNDEFINED; the octal
PSRAM run's timestamp difference (above); the Advanced SIMD disassembly
outside the v8 and max forms (still the word).

**SP-4 design (2026-12-03).** SP-3's method: ReleaseFast builds compared
only interleaved in one `bench.py --boots --ladybug A B` session, every
commit against its parent; profiles by LADYBUG_HOSTPROF (tools/hostprof.py,
and per-instruction sample counts inside a function); the gate against the
ReleaseFast build of 9a6f457 (the code before) as the reference, so every
trace, snapshot and fingerprint must be its. First, measured (scratch
patches, not in the tree):
- *The ops the JIT calls a step for, by dynamic count per boot* (a counter
  per op kind in the machine code before each call). On the one-core boots
  they are few: 4-93M calls per boot of 2-8G instructions (armv7's 93M the
  most: 54M of them the trace's `clock_sync` helper, 16M `exit_tb`, 14M
  `bx_write_pc`), then guest accesses' slow paths, the exclusive pair and
  the arch's commonest helpers (A64's MRS, RISC-V's CSR helper). On the
  two-core boots one op is 93-95% of them: `insn_start`'s step, called for
  every instruction because those runs have a budget (315M calls in
  armv8-smp2's boot), and `sInsnStart` is 20-23% of those boots' samples.
  Inlining what is called is worth little on one core; `insn_start` with a
  budget is the one.
- *Where the machine code's own time goes* (its bytes dumped at exit, the
  samples placed on its instructions): spread thin over hundreds of
  thousands of blocks (no address with more than a few samples), on the
  reads of the block's frame -- its constants and temps, `[r13+disp]`,
  a third of the samples -- and the state, i.e. on memory, not on the
  instructions' number. Between blocks: `chainStep`'s reads of the block's
  `Tb` (its link, 1.4 KiB into the struct) and `sGotoTb`'s call.
- *libc's malloc* (the libc samples placed on its symbols): 8% of the
  secure chain's samples in malloc's internals, 4% in its memcpy/memset,
  under the translation pipeline.

So, in order, each its own commit, timed against its parent:
1. `insn_start` inline with a budget too: the retired count and the budget
   in registers (r15, rbp) for the whole run, written back around each call
   and at the exit (a step, the engine and every exit see them exact), the
   per-instruction count a register add instead of a read-modify-write of
   `Env.retired` the next instruction's must wait on; `Run.cur` and
   `in_insn` written only before a call, where no branch crosses an
   `insn_start` (else at each, as before); `goto_tb`, `lookup_and_goto_ptr`
   and `exit_tb` without their step (the exit set only on the way out).
2. Constants as immediates in the machine code instead of frame reads.
3. An arena per translation for the pipeline's scratch.
4. The two-core boots' boundaries: what makes a chained exit go back to
   the loop (computed exits missing the jump cache, boundaries not quiet).

**SP-4 results (2026-12-03).** Six commits, each timed interleaved
against its parent (its message has the numbers); every one cannot change
what runs, and state hashes at 300M instructions (5G on armv7 for the
BX one) agreed with 9a6f457's on ten boots before each was kept.

- *The counts in registers, the exits without their step* (9a0b02d): the
  machine code keeps `Env.retired` in r15 and the budget in rbp for the
  whole run, written back around each call and at the exit; the inline
  `insn_start` now takes a budget too (the step only for an exit request
  or less budget than the instruction), `Run.cur` and `in_insn` are
  written only before a call where no branch crosses an `insn_start`
  (the verifier forbids it forward; `lazyInsns` checks, else they are
  written at each, as before -- a unit test runs a block with a branch
  back over one), and `goto_tb`, `lookup_and_goto_ptr` and `exit_tb` set
  their exit only on the way out, a chained block keeping the counts in
  their registers. The two-core boots: armv8-smp2 15.58 -> 13.75 s,
  rv64-smp2 10.30 -> 8.80; `sInsnStart` is gone from their profiles.
- *Constants as immediates* (b00bf42): a frame slot that is a constant
  temp goes into the code (group-1 ALU forms and CMP take it where it
  fits, shifts by a constant count the immediate form). 2-5% on armv8,
  armv7, malta.
- *An arena per translation* (f403e85): lifting and `optimizeExits` run
  on an arena the engine keeps, what is kept copied out at its size
  (`Optimized.dupe`). Malloc calls to 400M instructions of the secure
  chain 6.59M -> 3.07M, bytes asked for 3.75 GB -> 2.19 GB -- but the
  times moved within the noise: the calls were not what cost.
- *What the libc samples were* (a5f0d6b): glibc's heap top moving by brk
  128 KiB at a time, up and back down through the run, each time a
  syscall and the pages faulted in again (75 of the secure chain's 190
  libc samples on one store in `_int_malloc`, into a chunk carved from a
  top just grown). M_TOP_PAD 64 MiB at the start of main: minor faults to
  1G instructions 199,266 -> 19,812, max RSS 852 -> 855 MiB, and 8-19% off
  every boot measured (secure 5.51 -> 4.48 s, x86 6.36 -> 5.25, arm64-kvm
  6.95 -> 5.91 to its guest). Found with GLIBC_TUNABLES on one binary
  first: top_pad alone gave it all.
- *An A-profile BX chains* (4bc1102): counting why chained code went back
  to the loop (a counter per `chainStep` answer, scratch) showed the quiet
  boundaries are not the cause on any boot, one-core or two (`not quiet`
  under 0.1% of the answers), nor computed exits missing the jump cache
  (under 0.2%); 86-95% chain, the rest mostly direct exits not yet (or no
  longer, `link_gen`) linked, targets not yet hot enough to link (2-3%),
  and targets whose translation a remap made uncurrent (1-6%, malta the
  most). But armv7 left its machine code 25.9M times, 15.5M of them by
  the `exit_tb` after every interworking branch (BX LR, POP {..PC}),
  which the A32 lifter ends that way for M-profile's exception return.
  On an A-profile core the helper only writes PC and T, and QEMU's gen_bx
  ends with DISAS_JUMP: now `lookup_and_goto_ptr` there. armv7 17.65 ->
  16.58 s.
- *A block's constant table made by its first constant* (fca3f17): the
  1 KiB interning table was inline in every `ir.Block`, zeroed and copied
  some ten times per translation (memset and memcpy 2.4% and 3.3% of the
  secure chain). Secure 4.82 -> 4.44 s, arm64-kvm 3.72 -> 3.40 to login.

*Measured and dropped:* a prefetch of the block's exit links at its entry
(`chainStep`'s hottest instruction is its read of `from.links[n]`, 1.4
KiB into the `Tb`; 35-45% of its samples): no gain on armv7, armv8,
armv8-smp2, malta or rv64 (blocks run a few dozen nanoseconds, less than
the miss).

The table: `bench.py --boots --runs 3`, 9a6f457 (*before*, the gate's
reference build) and fca3f17 (*after*) interleaved with QEMU in one
session, seconds to the end point, medians.

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.42 | 19.62 | 3.62x | 16.22 | 2.99x |
| armv7-smp2 (QEMU -icount, below) | 10.45 | 76.16 | 7.29x | 39.44 | 3.77x |
| armv8 | 6.42 | 10.11 | 1.57x | 8.84 | 1.38x |
| armv8-smp2 | 4.38 | 15.02 | 3.43x | 11.55 | 2.63x |
| armv8-gicv3 | 6.36 | 9.98 | 1.57x | 8.81 | 1.38x |
| armv8-gicv3-smp2 | 4.25 | 16.20 | 3.81x | 11.87 | 2.79x |
| arm64-compat (login) | 0.72 | 3.82 | 5.28x | 3.36 | 4.64x |
| arm64-kvm (host login) | 0.81 | 4.41 | 5.47x | 3.37 | 4.19x |
| arm64-kvm (nested guest's first line) | 1.45 | 7.12 | 4.90x | 5.80 | 3.99x |
| malta-be (press Enter) | 3.67 | 14.77 | 4.03x | 12.69 | 3.46x |
| malta-le | 4.18 | 17.27 | 4.13x | 15.54 | 3.72x |
| rv32 (login) | 1.85 | 7.92 | 4.28x | 6.46 | 3.49x |
| rv32-smp2 | 2.24 | 12.01 | 5.36x | 8.08 | 3.60x |
| rv64 | 1.27 | 6.79 | 5.34x | 5.82 | 4.57x |
| rv64-smp2 | 1.71 | 10.85 | 6.36x | 7.67 | 4.50x |
| rv64gc | 1.36 | 7.17 | 5.26x | 5.97 | 4.38x |
| rv64h (host to lkvm) | 2.08 | 10.07 | 4.85x | 8.52 | 4.10x |
| rv64h (nested guest's end) | 5.06 | 21.84 | 4.31x | 19.22 | 3.80x |
| rv64h (login) | 5.12 | 22.29 | 4.35x | 19.59 | 3.83x |
| x86 microvm (login) | 1.57 | 6.14 | 3.92x | 5.34 | 3.41x |
| xtensa lx60 (login) | 3.87 | 7.97 | 2.06x | 7.23 | 1.87x |
| secure chain (login) | 0.87 | 5.07 | 5.86x | 4.75 | 5.49x |
| esp32 (second reset) | 10.45 | 9.11 | 0.87x | 8.51 | 0.81x |
| esp32c3 | 0.27 | 0.56 | 2.07x | 0.54 | 1.98x |
| esp32s3 | 4.19 | 3.24 | 0.77x | 3.04 | 0.72x |

*armv7-smp2 since EX-4.* Its QEMU column is now
`armsr_armv7.py --smp 2`'s own command -- `-icount shift=4,sleep=off`,
`-seed 1`, the tree EX-4 recorded -- the run whose turn list and console
ladybug follows, so both execute the same instructions in the same turns
and the ratio is like for like. It is not comparable with M29's 5.4x,
which was against QEMU's default multi-threaded run (0.4 guest seconds to
the prompt against ladybug's 15, two different schedules); the -icount
QEMU itself takes 10.45 s here, twice its one-core boot. Before this item
ladybug took 76 s on it (EX-4's exact time, WFE and the kicking TLBIs:
QEMU's schedule, far longer than M29's 30 s on its own), now 39 s.

The gate (Debug build of fca3f17 against 9a6f457's ReleaseFast build as
the reference, a fresh worktree with AGENTS.md's prerequisites): 0
failed, 0 skipped -- trace, trace-opt1 and trace-defer 122 identical of
122, snapshot 122 restore exactly, fastmem 248, tracejoin 123, jit 246
identical, snapboot 8, fuzz 17/17, fuzz-boot 3/3, every kernel
fingerprint agreeing (the two-core ones and the secure chain's among
them), a32-smp-console and rv32-smp-console QEMU's, every ESP console as
before, python 102 passed, arch all, unit.

*Not done -- the 3x target.* Reached now by armv7 (2.99x), the four
armv8 boots (1.4-2.8x), xtensa and the ESP boards; malta-be, x86, rv32,
rv32-smp2, armv7-smp2 and rv64h's later marks are 3.4-3.8x; arm64-compat,
arm64-kvm, rv64, rv64-smp2 and rv64gc 4-4.6x; the secure chain 5.5x.
What is left, from the profiles after these commits: the machine code
(20-37%) is spread over hundreds of thousands of cold blocks and spends
its time on the frame's temps and the state in memory -- a register
allocator for a block's temps is the next step for it; `chainStep`
(10-14%), a third of it its read of the exit's link in the `Tb`, which a
prefetch did not hide -- patching direct jumps into the code (QEMU's
goto_tb, which wants a writable view of the code cache and the
boundary's checks folded into one deadline) is the change that removes
it; the loop and `lookup` (15-20%) on the block runs that do not chain
(5-14% of them: exits not yet linked or unlinked by `link_gen`, which
every freed or reoptimised block bumps for all; targets not yet hot);
and on the translation-bound boots (the secure chain, arm64-kvm, the
RISC-V H guest) translation itself -- verify, the optimiser, the compact
compile and the JIT -- with the secure chain's 67M block rechecks per 1G
instructions (`recheck`'s translate per page, after 735k remaps) the
first thing to look at there.

### M31 — Structure, then the next speed and reach (proposed 2026-12-06)

M14-M30 grew the tree one milestone at a time: the core (a generic engine
over a comptime frontend contract, one IR, one JIT, data-driven machine
files) held up, but the edges did not. src/ has 42 files at its root,
src/emu/ 35 that mix the engine with I/O, modelling and plugins, machine
policies sit inside the CPU cores as conditionals, and the gate is one
script. M31 restructures first (ST-1..7, no behaviour change: the gate
against a ReleaseFast build of the code before must agree in every trace,
snapshot and fingerprint), then takes up the speed and reach the profiles
and not-done lists point at.

**Structure.**
- **ST-1. src/ by role.** Rename only, one commit: `src/core/` (session,
  machine, loader, image_formats, fdt, snapshot, snaptree, timeline, mem,
  devices), `src/analysis/` (identify, triage, basefind, dataflow, svd,
  inspect, sigs), `src/rehost/` (scaffold, modellib, hle,
  plugin_abi_verify), `src/fuzz/` (fuzz_cli, fuzz_abi, fuzz_triage, and
  from emu/ fuzz, crashes, sanitizer), `src/frontend/` (main's dispatch,
  cli, agent_json, capi, gdbstub, debugger, emu_debug, pylaunch). main.zig
  and root.zig stay at the top as the two entry points. build.zig, docs
  and AGENTS.md's layout table follow.
- **ST-2. src/emu/ to the engine.** Keep engine, tbcache, chain, space,
  system, trace, snapfile, snapdiff, profile, coverage, drcov there; move
  `emu/modelling/` (mmio_infer, mmio_log, mmio_model, mmio_report,
  mmio_stats, inject), `emu/plugins/` (lua_plugin, lua_bignum,
  lua_pattern, plugin, native_mmio, device), `emu/io/` (usbdev, usbip,
  netdev, hostio, i2s, input_log, output_watch). Rename only, as ST-1.

  *Done (ST-1 and ST-2, one commit `M31 ST-1, ST-2`).* 67 files moved
  with `git mv` (each shows as a rename, R097-R100; the only content
  edits are relative `@import`/`@embedFile` paths and path mentions in
  comments, docs and scripts). The public names do not change:
  `ladybug.session`, `ladybug.emu.fuzz`, `ladybug.emu.lua_plugin`, ...
  are what they were, root.zig and emu.zig only pointing at the new
  paths. Files the spec did not name, placed by role:
  - `emu/machine_file.zig` -> `core/` (a machine is data: the board
    description beside machine.zig and session.zig; it is not engine).
  - `emu/triage.zig` (crash triage by taint replay) -> `fuzz/triage.zig`,
    beside crashes and fuzz_triage that use it.
  - `dump.zig` (hexdumps), `host.zig` (the host calls outside KVM),
    `x86_kvm.zig` (KVM to the interpreter, `kvmcheck`) -> `core/`.
  - `instrument.zig` (the hooks every observer attaches to) and
    `lua_instr.zig` (Lua analysis scripts) -> `analysis/`.
  - `capi_lib.zig` (the C library's root, beside capi.zig) and
    `hostprof.zig` (the host profiler main starts) -> `frontend/`.
  - `devices.zig` + `devices/` -> `core/`, `gdbstub.zig` + `gdbstub/` ->
    `frontend/`, `sigs/` -> `analysis/sigs/` (tools/sigs/build_sigs.sh
    and identify_check.py follow).
  - Stay at the top: main.zig and root.zig (the entry points); emu.zig,
    ir.zig, kvm.zig (each its directory's namespace root, Zig's
    convention); and `plugin_abi_verify.zig`, which the spec put in
    `rehost/`: it is a test root of its own module (build.zig) and
    imports `emu/plugins/plugin.zig`, and Zig refuses an import outside a
    module's root directory, so from `rehost/` it cannot reach `emu/`.
    Moving it needs plugin.zig (and its `space.zig`, `device.zig`) as a
    named module: a build change, not a rename.
  - "main's dispatch" to `frontend/`: not split out. main.zig is the
    dispatch; moving its body is an edit, not a rename (ST-1 is renames
    only), left for whoever next changes it.

  `zig build test`: 1010 tests before (f6ff3f3) and after, per step
  793/2/36/7/156/16. Not reformatted: `zig fmt --check` already lists
  main.zig, session.zig, svd.zig and others at f6ff3f3. The full gate,
  Debug against a ReleaseFast build of f6ff3f3: 0 failed, 0 skipped
  (every trace, snapshot and fingerprint agrees). ReleaseFast and
  `tools/release.py build --targets macos-arm64,linux-x86_64` build
  (release.py walks directories, it lists no sources).
- **ST-3. Scheduling policy out of the cores.** M29-M30 put machine
  behaviour into the frontends: the A32 Inner Shareable TLBI kicks every
  core only with a timebase, a RISC-V WFI ends its turn only with several
  harts, the ESP fork's kick rules, the fresh-turn budget. Name these as a
  policy the machine file chooses (`"schedule": "qemu-rr-icount" |
  "qemu-rr" | "esp-fork" | "single"`), held by system.zig and asked by the
  cores (`policy.kickOnBroadcastTlbi()`, ...) instead of each core testing
  its own flags. Traces unchanged; a unit test per policy decision; the
  next machine of either kind then needs a policy, not a core edit.

  *ST-3 design (2026-12-06).* Every place M19-M30 made the schedule a
  condition on a flag, found by grepping the cores, the lifters,
  session.zig's `Smp` and the frontends for `exact_time`, `timebase`,
  `cpus > 1`, `peers != null`, `space.cores`, `rr_fork`, `rr_kick_one`,
  `fresh`, `kick`:

  | # | Where | Condition today | What it decides (QEMU) |
  |---|---|---|---|
  | 1 | a/cpu.zig TLB c8 | `peers` and `cfg.exact_time` | an Inner Shareable TLBI kicks every core (async_safe_run_on_cpu's cpu_exit; M30 EX-4; left out without a timebase for M29 SP-3's 600 s) |
  | 2 | a64/cpu.zig `tlbi` | `peers` alone | the same, on every two-core A64 machine (M29 EX-1) |
  | 3 | riscv/cpu.zig WFI (twice: H and not) | `peers != null` | a WFI ends the hart's turn, its TB's tail counted, even when an interrupt wakes it at once (helper_wfi's EXCP_HLT; M30 EX-4) |
  | 4 | a/cpu.zig, a64/cpu.zig lifter `smp` | `cfg.cpus > 1` | YIELD ends the turn (EXCP_YIELD); on A64 WFE halts and SEV/SEVL reach the helper only with several cores (one A64 core's WFE is EX-6's debt) |
  | 5 | xtensa/cpu.zig `updateCcompare` | `soc != null and space.cores > 1` | a CCOMPARE write tells the scheduler of a new timer head |
  | 6 | xtensa/cpu.zig `smp_trace_by_arrival` | the frontend's decl, with several cores | the trace pairs a line with the core's next instruction start, as the fork's oracle dumps |
  | 7 | session.zig `Smp.fork` | the frontend's `rr_fork` (ESP32, S3) | QEMU 9.2's rr: the running core takes its own exit request (`kickAll` leaves no `kicked`), a qemu_cpu_kick exits the running core alone (`kickRunning`), the cores' own timers are not fired at the top (`serviceAt`), a turn with no budget does not kick every core |
  | 8 | session.zig `Smp.kick_one` | the frontend's `rr_kick_one` (ESP32) | M19-M25's kicks: a timer armed kicks the running core alone (`deadlineArmedOne`), and nothing kicks at the top of the loop |
  | 9 | session.zig `resetSchedule` | `fork and !kick_one` | a machine reset keeps the virtual clock (the S3) |
  | 10 | session.zig `kickRunning`, `endTurn` | the fork's branch, a reset cut | the fresh turn: a core just released starts a round, its first turn one instruction short of the budget (the fork's traces) |
  | 11 | session.zig `finish` | `extra.len > 0` | the engine ends a turn at a sleep or a yield (`Engine.smp`) |

  Not policy, left where they are: `smp_boot_ticks` (A64: QEMU's boot
  stub is time, not instructions -- a fact of the frontend's boot, not
  of the schedule); PSCI CPU_ON/OFF's and RunStall's kicks, SEV's events
  and the WFE event stream's `deadlineArmed` (each an event QEMU kicks
  for on every schedule; what a kick then does is the policy's, rows 7-8);
  `exact_time` itself (time to the instruction: a timebase, which also
  times one-core machines).

  The policy, `emu/schedule.zig`'s `Schedule`, an enum the machine file
  picks with `"schedule"`:
  - `single`: one core, no turns (every decision false).
  - `qemu-rr-icount`: QEMU 11.1.1's round-robin TCG under `-icount`
    (needs a `timebase`): kick-all (M29 EX-1), a broadcast TLBI kicks,
    WFI ends a hart's turn. Every two-core ARM and RISC-V machine.
  - `qemu-rr`: the same without `-icount`, whose reference turns are
    bounded by host time and cannot be matched: no kick on a broadcast
    TLBI (M29 SP-3's 600 s). The default for several cores with no
    timebase (no machine in the tree).
  - `esp-fork`: Espressif's QEMU 9.2 fork (rows 6, 7, 9, 10): the S3.
  - `esp-fork-kick-one`: the fork with M19-M25's kick-one (row 8): the
    ESP32, which stays there until its fresh-turn time is found (M30
    EX-4).
  The names say whose schedule is reproduced, as the rest of the machine
  file names QEMU's boards. Each row is one method (`kickOnBroadcastTlbi`,
  `wfiEndsTurn`, `takesTurns`, `kickWakesAll`, `kickedKeepsExitRequest`,
  `serviceFiresCoreTimers`, `emptyTurnKicksAll`, `deadlineKicksAll`,
  `dueAtTopKicksAll`, `resetKeepsClock`, `freshTurnShort`,
  `traceByArrival`), a switch on the enum: a field read and a compare,
  asked on a TLBI, a WFI, a kick, a turn's start, a translation -- never
  per instruction. `System.create` puts the machine's policy on the address
  space (`space.schedule`, as `space.policy` holds the unmapped policy):
  the space is the one handle every core has, and a unit test's bare
  space can be given one. The session's `Smp` keeps its copy for the
  scheduler. `rr_fork` and `rr_kick_one` go from the xtensa frontends.

  Defaults reproduce today: one core `single`; `"cpu": "esp32"` with
  several `esp-fork-kick-one`, `"esp32s3"` `esp-fork`; any other with a
  timebase `qemu-rr-icount`, without `qemu-rr`. Checked: `single` only
  with one core, the others only with several; `qemu-rr-icount` only
  with a timebase. The one behaviour that moves is on no machine in the tree: a two-core
  A64 machine without a timebase no longer kicks on a broadcast TLBI
  (row 2), as the A32 one did not -- the same reason holds.

  *ST-3 results (2026-12-06).* As designed: `emu/schedule.zig`'s
  `Schedule` (five members, twelve decisions), `"schedule"` in the
  machine file (parsed, defaulted, refused when it does not fit),
  `AddressSpace.schedule` set by `System.create`, session.zig's `Smp`
  holding a `schedule` in place of `fork` and `kick_one`, and the cores
  asking it at rows 1-6 and 11. The xtensa frontends lost `rr_fork`,
  `rr_kick_one` and the core `smp_trace_by_arrival`. docs/machine-file.md
  has the key, a "Schedule" section with every decision per policy, and
  how a new machine picks one.
  - *The machine files name their schedule* since the merge of ST-3..6
    (bb82e9b): naming it before made the gate's reference build (f6ff3f3,
    before the key) refuse those files as an unknown key, so it came after,
    gated against a ReleaseFast build of bb82e9b. `"qemu-rr-icount"` on the
    seven ARM and RISC-V `-smp2` files, `"esp-fork"` on the three S3s,
    `"esp-fork-kick-one"` on esp32.json -- each what the default gave.
  - *Tests.* `zig build test`: 1010 before, 1042 after (810/2/36/7/171/16):
    17 new declarations -- the policy's 15 (names, default, refusal, one
    per decision), the machine file's schedule test, an A64 broadcast-TLBI
    kick per schedule -- of which schedule.zig's 15 run twice, also under
    plugin_abi_verify's root (it reaches schedule.zig through space.zig,
    as it runs space.zig's own tests). The existing two-core unit tests on
    a bare address space now set its schedule (the A32 TLBI pair is named
    by schedule, `qemu-rr` and `qemu-rr-icount`, in place of exact time).
  - *Speed.* armv8-smp2 to 'press Enter', `bench.py --boots --no-qemu
    --runs 3`, ReleaseFast of 78a40e6 and of ST-3 interleaved: 25.76 s
    (25.8, 25.9, 24.4) before, 23.92 s (23.9, 24.1, 22.9) after -- no cost
    (the difference is noise: other coders' gates ran meanwhile, load
    average 33-34 on 24 threads before and after; none of mine).
  - *Gate* (Debug against the ReleaseFast f6ff3f3 reference, a fresh
    worktree with AGENTS.md's prerequisites): **0 failed, 0 skipped**.
    trace/trace-opt1/trace-defer 122 of 122 identical, tracejoin 123,
    snapboot 8 identical, every kernel fingerprint agrees (esp32 55M,
    esp32s3 79M, the A64 smp ones), the arch suites all pass, esp32-hello
    the fork's console but for the same 10 lines' timestamps as before,
    the S3 consoles the fork's.
- **ST-4. Generated tables apart.** tie_esp32s3.zig, a64/sysnames.zig and
  any other generated source under `gen/` beside their frontend, each
  with a "generated by tools/..." header; a gate check regenerates each
  and compares.

  *Done (one commit `M31 ST-4`).* Six generated sources, each a
  `tools/gen_*.py`'s output, moved with `git mv` into a `gen/` beside the
  code that imports it:

  | file | generator | input |
  |---|---|---|
  | `xtensa/gen/tie_esp32s3.zig` | gen_xtensa_tie.py | the ESP QEMU fork's source (2 files of its tarball), cc, zig fmt |
  | `arm/a64/gen/sysnames.zig` | gen_a64_sysnames.py | capstone 5.0.7 |
  | `arm/common/gen/v8_disas_tests.zig` | gen_a32v8_disas_tests.py | capstone (seed 29) |
  | `arm/common/gen/max_disas_tests.zig` | gen_a32max_disas_tests.py | capstone, llvm-mc (seed 30) |
  | `arm/m/gen/tests.zig` | gen_thumb_tests.py | clang, llvm-objcopy/objdump, unicorn |
  | `x86/gen/tests.zig` | gen_x86_tests.py | GNU as, objcopy, unicorn |

  Each starts `//! Generated by tools/X.py from Y: do not edit.` (the
  A32 cases and the two lifter-test files gained the "from"; the TIE's
  "GENERATED" became "Generated"). Each generator now writes the new path
  by default from anywhere (it was relative to the cwd for four of them)
  and takes `--out FILE` (sysnames writes stdout). Found on the way: the
  Thumb generator no longer reproduced its file -- ST-1 had edited the
  committed file's `../../emu.zig` import to `../../../emu.zig` but not
  the generator, and the file had been run through zig fmt (one blank
  line where the generator wrote two). Both fixed in the generator; every
  file now regenerates byte for byte, the only content changes the
  headers and the gen/ files' relative imports (`../cpu.zig`, one more
  `../` to emu.zig).

  The gate check `gen-tables` (tests/firmware/gen_tables_check.py, full
  tier) runs each generator into a temporary directory and compares byte
  for byte; it also fails a file under any `src/**/gen/` it has no entry
  for, or one whose first line is not the header. The fork's two files
  come out of firmware/images/dl/esp32c3/'s source tarball, which
  build_esp32c3.sh downloads (and kept; its unpacked tree is not), so the
  check runs here with nothing new to fetch. Exit 2 (skip) only when an
  input is missing -- a python module, a program, the tarball -- naming
  it, after comparing every table that could run. About 15 s.

  Not moved: `src/analysis/sigs/*.sig.gz` (tools/sigs/build_sigs.sh). They
  are data already in a directory of their own (identify embeds them),
  and regenerating them takes several GB of toolchain and SDK downloads
  and builds, far outside a gate check; build_sigs.sh pins every input by
  SHA-256 and `gzip -n`s, so it is reproducible by hand. Not generated
  sources either: tests/firmware/xtensa/esp32s3's t_tie*.S, which the
  Makefile writes at build time (gen_tie_tests.py, from the TIE table) and
  git does not hold.
- **ST-5. The frontend contract checked.** engine.zig's doc comment is the
  contract today, and the optional hooks have grown (`@hasDecl(Arch,
  "nextDue")`, "exactTime", "quietBoundary", "clockSyncHelper", ...).
  A comptime `checkFrontend(T)` that names each missing required
  function and lists the optional ones a frontend provides, called from
  Engine(Arch), and docs/frontends.md as the contract's reference -- for a
  person or an agent adding an ISA.

  *Design.* The contract has two sides, and both are checked: the CPU
  (`Engine(Arch)`'s `Arch`, the engine's side, also asked things by the
  session and the fuzzer) and the frontend namespace (the session's
  `frontends` entry, whose contract was only a comment in session.zig).
  `src/emu/contract.zig` holds six lists of entries -- engine required and
  optional, session-required and optional on the CPU, frontend required
  and optional -- each entry a name, its kind (fn, value, type, marker
  `= {}`, field), what it is for, who asks, and where cheap its signature
  (the engine's: exact parameter and return types, `self` as `*Cpu` or
  `*const Cpu`, `!void` matched on its payload; the session's: arity).
  `checkCpu(Arch)` is called at the top of `Engine(Arch)` and
  `checkFrontend(F)` (namespace, then its CPU for the session and the
  engine) at the top of session's `Slot(F)`; each gathers every problem
  into one `@compileError` naming each missing or mistyped declaration and
  what it is for. Optional hooks present with a wrong signature are
  errors too (a hook whose signature drifted is otherwise a compile error
  deep in engine.zig, or for a marker, silently a different meaning).
  `takeRemap` with `codeEpochs` is refused here as well as in the engine.
  The engine's, chain's, tbcache's and session's `@hasDecl` calls are left
  as they were (the brief: engine.zig's change is the check and its
  call; ST-3 edits the same lines). Instead of routing them through the
  list, a unit test reads those files (`@embedFile`) and fails on any
  `@hasDecl(Arch|F|@TypeOf(c.cpu.*)|@TypeOf(c).Frontend, "x")` whose name
  is in no list: a new hook cannot be added without listing it. The other
  direction -- a frontend's typo'd hook, silently absent -- is a test over
  every shipped frontend's and CPU's pub declarations: none may be within
  two edits (or a case change) of a hook name without being one. Not a
  compile error, as the spec asked: a real declaration may come close one
  day, and a test is where that is judged.

  The contract today (`all` = arm-m, arm-a, arm-a64, mips32, riscv32/64,
  the four Xtensa frontends, x86; riscv32 and riscv64 have the same hooks,
  as do xtensa dc233c and lx106):

  | | Declaration | Who |
  |---|---|---|
  | engine, required | engine_state, stateBytes, pc, mode, restoreState, translate, helpers, takeStop, redirected, trapUnalignedPtr, onMemFault, beforeBlock, isSleeping, wakeDeadline, sleepStop, writeTrace | all |
  | session, required (CPU) | Core, saveCore, restoreCore, destroy, regSink, field trace_events | all |
  | session, required (namespace) | name, arch_names, Cpu, State, status_reg, status, claims, create, elfArch, loadAddr, reset, traceFlags, saveCore, listing | all |
  | engine, optional | nextDue, clockSyncHelper, setClockHook, exitRequestPtr | all |
  | | monitorPtr | all but x86 |
  | | exactTime, exceptionTimed | all but arm-m |
  | | takeTbFlush | arm-m, arm-a, arm-a64 |
  | | takeRemap | arm-a, mips32, riscv, xtensa, x86 |
  | | codeEpochs | arm-a64 |
  | | codeHalf | arm-a64, mips32, riscv, xtensa |
  | | quietBoundary | arm-a, arm-a64, mips32, riscv, x86 |
  | | fetch_fault_uncounted | arm-a64, riscv, xtensa, x86 |
  | | takeYield | arm-a, arm-a64, riscv |
  | | takeYieldTick | xtensa |
  | | takeExtraTicks | riscv |
  | session, optional (CPU) | bindSpace, hasWork | arm-a, arm-a64, riscv, xtensa |
  | | hasQueuedWork, runQueuedWork | arm-a, arm-a64 |
  | | fireTimers | arm-a, arm-a64, riscv |
  | | nextDueNs, onWarp | riscv |
  | | releaseReset, nextIsIo, smp_trace_by_arrival | xtensa |
  | session, optional (namespace) | createSecondary | arm-a, arm-a64, riscv, xtensa esp32, esp32s3 |
  | | gdb | arm-m, arm-a, arm-a64, mips32, riscv, x86 |
  | | rr_fork | xtensa esp32, esp32s3 |
  | | rr_kick_one | xtensa esp32 |
  | | smp_boot_ticks | arm-a64 |

  Beside these, the GDB stub asks its `gdb` namespace for `has`,
  `bigEndian` and `watch_before`: that sub-contract stays the stub's
  (src/frontend/gdbstub.zig), not listed.

  *Done.* `src/emu/contract.zig` (the lists, the checks, eight unit tests:
  every shipped frontend meets the contract; the problems text for an
  empty type names every required declaration; a wrong signature, a
  non-marker marker and takeRemap with codeEpochs are named; near misses
  caught, real names and strangers not; no shipped frontend has a near
  miss; every `@hasDecl` in engine, chain, tbcache, session, gdbstub and
  fuzz is listed; the hooks a frontend provides, by `providedBy(F)`).
  A negative compile test is practical in Zig 0.16 through the build
  system: `zig build test` runs `zig build-obj -fno-emit-bin
  src/contract_fail.zig` (a CPU missing `pc`, with `mode` returning u32),
  expects exit 1 and both lines in the error (`Run.expectStdErrMatch`).
  The fixture sits at the top of src/ for the reason plugin_abi_verify.zig
  does: its imports must stay inside its module's directory. The engine
  changes by one import and one line (and a pointer in its doc comment),
  session.zig by one line, emu.zig names the module. docs/frontends.md:
  the contract (each required declaration, each optional hook with what it
  enables and who has it), how the lifter, the IR and the backends fit,
  and an eight-step checklist for a new ISA (CPU and lifter, namespace and
  session entry, machine files, disassembler checked against a reference,
  the suite against QEMU through run_arch.py, the gate's checks, the tools,
  docs); linked from AGENTS.md's layout table and docs/ir.md.

  Merging with ST-3: if ST-3 renames or removes the scheduling hooks
  (rr_fork, rr_kick_one, smp_boot_ticks, smp_trace_by_arrival, takeYield,
  ...), the source-scan test fails on any new `@hasDecl` name until it is
  listed, and stale entries are harmless but should go with them (and
  docs/frontends.md's "Several cores" table).
- **ST-6. The gate in modules.** percommit.py's checks split by area
  (arch, linux, esp, io, tooling, fuzz) behind the same CLI, `--quick` and
  full tiers kept; each check's duration written to the output, and a
  summary of the slowest, so what slows the gate shows.

  *Done (one commit `M31 ST-6`).* tests/firmware/gate/ is a package of
  seven area modules -- `engine` (unit, gen-tables, the trace family,
  optcheck, fastmem, snapshots and readers, instr, replay, memwatch,
  gdbstub, formats, tracejoin, jit, a-fastmem, irqfz, hazard, run-c/-lua),
  `fuzz` (fuzz, fuzz-boot, fuzz-bugs), `tooling` (agent, mcp, agent_trial,
  library, hle, identify, triage, ghidra, analysis, fork, agent_bench,
  package, bdiff, python, python-harness), `io` (io's four jobs, cv2/cv3-bus,
  esp32-emac), `arch` (the disassemblers, the differential fuzzers,
  x86-kvm, the arch-* jobs), `linux` (the kernels, consoles, KVM, AArch32
  under arm64, snapboot, SeaBIOS) and `esp` (the ESP32/C3/S3 apps, kernels
  and ISA tests). Each holds its `CHECKS`, its share of the quick tier
  (`QUICK_TIER`) and of --quick's narrowing (`QUICK`), any check-specific
  verdict reading (`SUMMARY`: run.py's whitelist and pass floor,
  determinism, snapshot, unit), and its --list entries as its docstring.
  gate/__init__.py has `Check`, `C`, `TRACE`, `KERNEL` and the area order;
  percommit.py keeps the CLI, the pool, the reference traces and the
  report, and builds `percommit.CHECKS` (and `QUICK_TIER`, `QUICK`,
  `ARCHES`, `Check`, `C`) from the modules, so `import percommit;
  percommit.CHECKS` works as before. Nothing in percommit.py names a
  check any more: a new one goes into its area's module.

  The move was done by a script from the source text (each `C(...)` with
  the comments above it, verbatim), then checked against the old
  percommit.py loaded beside the new: the same 138 jobs with the same
  command, cpu, mem, est, script and group; the same QUICK_TIER and QUICK;
  the same verdicts from the summary functions on sample outputs; and the
  same 71 --list entries, word for word. What changes: the report is by
  area (engine, fuzz, tooling, io, arch, linux, esp; it was the historical
  order, areas interleaved), so --list prints each area's entries under a
  `-- area (gate/area.py)` heading; every line of a check that ran ends
  in `[Ns]` (the arch line its jobs' total, exit-2 skips too; it was only
  the ordinary lines); and the run ends, before its `N failed, M skipped`
  line, with `percommit: slowest of N jobs (wall Ws): ...`, the ten
  slowest jobs. jobs.txt is unchanged.

  Full gate (Debug against the ReleaseFast f6ff3f3 reference, -j 12 on a
  machine other agents were loading): 0 failed, 0 skipped, wall 1799 s;
  every check name and line as the gate before the split (run on the ST-4
  commit) but for the run counts below. The slowest ten jobs:

  | job | s |
  |---|---|
  | arch-a64 | 1130 |
  | instr-observe | 442 |
  | render | 398 |
  | fastmem | 355 |
  | irqfz | 354 |
  | snapfile | 348 |
  | arch-v7a | 327 |
  | arch-riscv64 | 323 |
  | instr-bench | 314 |
  | snapshot | 293 |

  arch-a64 is the pole by itself, nearly 3x the next: under load its QEMU
  oracle runs dominate, and the ST-4 gate's run of it hit the oracle's
  timeout (2136 s, then 965 s alone). Splitting it into jobs (as arch is
  by architecture) is the obvious next step; then the per-run sweeps
  (render, fastmem, snapfile, snapshot, reader: each re-runs the 123-run
  corpus) are the next ten minutes.

  Found on the way (not fixed, not ST-6's): the trace corpus is 122 runs
  in a fresh worktree's first gate and 123 after: `fuzz/parser-overflow`'s
  image (tests/firmware/fuzz/parser.elf) is built by the fuzz checks
  during the run, not by prebuild(), so the reference traces and the
  trace/snapshot/reader family see it only from the second gate on
  (fastmem 248 -> 250, the others 122 -> 123). prebuild() should make it.
  The ST-4 gate's three failures were the load: esp32-isa's t_smp at its
  line 723 (the CCOUNT read EX-4 recorded; 4/4 alone on the same build,
  and on 78a40e6's Debug build), a64-kvm-gicv3-linux's PL031 clock a
  second apart from QEMU's live run (PASS alone), arch-a64's oracle
  timeout (28/28 alone).
- **ST-7. The largest files split when next touched:** lua_plugin.zig
  (bindings, sandbox, scheduling), arm/a/gic.zig (distributor, CPU
  interface, virtual interface, ITS), a64/cpu.zig and riscv/cpu.zig
  (system registers and the MMU each in their own file). Not a commit of
  its own: a rule for the coders of SP-5 and RE-1.

Order: ST-1 and ST-2 together, gated alone (renames only, so the diff is
reviewable); then ST-3, ST-5, ST-4, ST-6 in parallel; ST-7 as it comes.

**Speed (SP-5), from SP-4's profiles.**
- A register allocator for a block's temps: the machine code is 20-37% of
  host time, on reads of the frame and the CPU state.
- Patched direct jumps between blocks as QEMU's, with the boundary checks
  folded into one deadline: removes chainStep's link read (35-45% of its
  samples, chainStep 10-14% of the total).
- Per-target link validity instead of the global `link_gen` (exits
  unlinked by it 2-4%, made stale by a remap 1-6%).
- A non-exact fast mode: each core on its own host thread, as QEMU's
  MTTCG, behind an option, exact the default. Fuzzing and rehosting do not
  need QEMU's schedule, and it is the only large gain for the two-core
  boots (1.5-2x their one-core time). The gate keeps running exact.
- Translations cached across runs (on disk, keyed by the code page's
  hash) for the translation-bound boots (the secure chain 5.5x, arm64-kvm
  4x) and fuzzing restarts.
Target unchanged: every Linux boot at 3x QEMU or better.
*(2026-12-06: link validity per target and patched jumps done, every
chaining boot 2-16% faster, armv7 2.66x; the register allocator, the disk
cache and the threads not done, the target not reached -- SP-5 results
below.)*

**Exactness (EX-6), M30's not-done.** armv8 two CPUs with `-seed` and
virt.lua's devices (the likely cause of the BPF JIT difference; moves its
ladybug-own fingerprints, with the cause written down); armv7's next
difference at 7.10G (a cpu1 Prefetch Abort turn); WFE on a single A64
core; the ESP32's APP_CPU fresh-turn rule, then kick-all again.

*EX-6 design (2026-12-06).* In the brief's order, each its own commit,
judged as EX-4 was: a suite test against QEMU for WFE; for the two-core
boots QEMU 11.1.1's turn list (M29's scratch build with its turn log,
`QEMU_TURNLOG`) against ladybug's printed the same way (a scratch patch to
session.zig, not in the tree), turn by turn, and the consoles against
QEMU's -icount ones; for the ESP32 the fork's turn list (EX-4's gdb
recording) and its console's timestamps.
1. *WFE on one A64 core.* QEMU 11's trans_WFE is DISAS_WFE whatever the
   core count, helper_wfe halts on one core as on several, SEV and SEVL
   reach their helpers: the A64 lifter hands WFE, SEV and SEVL to the
   `yield` helper on one core too (YIELD stays a turn's end of several),
   and the core's `wakeDeadline` counts the event stream's wake (as the A32
   core's). Not a schedule decision (ST-3): no schedule makes WFE a NOP.
   Checked by a64 t_wfe on one A53 against QEMU, UART and trace.
2. *armv8 two CPUs with -seed and virt.lua's devices*, as EX-4 did for
   armv7: armsr_armv8.py --smp 2 runs QEMU with `-seed 1`; the
   .qemu.dtb files are the tree in guest memory after QEMU's reset (the
   seeded rng-seed); the machines get virt.lua's pl061, virtio_mmio and gpex
   (the highmem ECAM, at 0x4010000000 on aarch64's virt); then the turn
   lists, and the fingerprints re-recorded with the cause.
3. *armv7's next difference at 7.10G*: the turn where cpu 1 starts at the
   Prefetch Abort vector on QEMU: where each takes that abort, its IFSR and
   IFAR, from QEMU's -d exec,cpu,int around it.
4. *The ESP32's fresh turn, then kick-all*: the APP_CPU's first turn
   against the fork's icount (gdb), then EX-4's kick-all patch again,
   judged by the console's last 10 differing timestamps.

*EX-6 results (2026-12-06).*
- *WFE on one A64 core* (316e991). As designed: WFE, SEV and SEVL reach
  the `yield` helper on one core too (YIELD still ends a turn only with
  several), `wakeDeadline` counts the event stream's wake. a64 t_wfe (one
  A53 on virt's GICv2): SEVL, SEV, two SEVs, SEVL twice, the exclusive
  monitor, the event stream, and a timer interrupt waking WFE though
  PSTATE.I masks it -- UART and trace QEMU's (3,009 instructions); the
  reference build parts at instruction 1,722 (WFE a NOP). Found writing it:
  on QEMU without -icount whether an event stream wake leaves the event
  register set is a race (arm_wfxt_timer_cb sets it only if the core has
  halted by then; the first form of the test hung QEMU one run in three),
  so the test clears it with SEVL; WFE before a known register. The
  secure chain's 20M-instruction QEMU fingerprint, a64-boot-stub's 250,000
  and the one-core armv8 console are unchanged. Not changed: AArch32 EL0
  under the A64 core already took WFE to the helper (the common lifter
  hands it on for ARMv7/v8 since M30), with the A64 helper's pc arithmetic
  (`pc - 4` of the *next* pc, where the A32 lifter passes the WFE's own):
  a trapped WFE at AArch32 EL0 (SCTLR_EL1.nTWE clear; Linux sets it)
  would report the instruction before -- not reached by any boot, left.
- *armv8 two CPUs, -seed and virt.lua's devices* (b84e33e). QEMU's -seed 1
  tree is the one in guest memory after its reset (pmemsave at 0x48000000:
  only the 32 rng-seed bytes differ from the dumpdtb bytes M30 recorded);
  pl061, virtio_mmio and gpex from virt.lua, the ECAM at aarch64 virt's
  high 0x4010000000 (256 buses). **The BPF JIT difference was the seed**:
  with it alone the turn lists went past 18.8M to 25.4M, where the kernel
  reads the PL061's peripheral ID (0x61 on QEMU); with the devices to
  379.8M. Then, each found by QEMU's turn log interleaved with its
  `-d exec,nochain,cpu,int` (scratch qtrig.py: the monitor's `log` turned
  on at a turn) against ladybug's trace from a snapshot (scratch
  qcmp64.py):
  1. *379.8M: an idle top kicks every core* (c43c29c). QEMU 11's rr loop
     calls qemu_notify_event when all_cpu_threads_idle(); its bottom half
     (icount_notify_exit) kicks every core and notifies the clock, so the
     next round breaks at its first core and the one after at every core
     that has not run since (`break 1`, then a fresh round: cpu 1's
     budget 3,125,000, ladybug's 312,500). A schedule decision,
     `idleTopKicksAll` (QEMU 11's rr, with and without -icount; not the
     fork's). To 2.91G.
  2. *2.91G: a page-crossing access's fault address* (b37db67). The
     kernel's copy_to_user (`sttr x10, [x6, #8]` at ...6fff) faulted on
     the next user page: QEMU's FAR_EL1 0xffff87287000 (mmu_lookup fills
     the second page at its start), ladybug's the access's 0xffff87286fff.
     The engine now names the second page when the address space's record
     does. Generic: every frontend's fault address register (DFAR, stval,
     BadVAddr, CR2) gets it. To 5.14G.
  3. *5.14G: the lookup's fetch fault* (item 3's fix, below): QEMU's turn
     starts at the EL0 synchronous vector, ladybug's at the user pc.
  Now: GICv2 the same for **856,000 turns, 8.34G instructions** (where
  ladybug's run stopped on its 50-minute limit -- past the boot the guest
  idles, which ladybug runs far slower than QEMU; QEMU's log goes to
  11.4G), two budgets not binding that differ (below); GICv3 the same for
  **391,710 turns, 6.00G** (the end of that run).
  Consoles to the first input: **160 of 160 lines, 157 of 157 timestamps**
  QEMU's (GICv2; EX-4: 67 of 155) and **175 of 175, 172 of 172** (GICv3;
  86 of 170); armsr_armv8.py gains armsr_armv7.py's --compare/--agree.
  Not a gate check yet: a32-smp-console and rv32-smp-console run the
  gate's reference build (`{ref}`), which judges the code under test only
  when the reference is a ReleaseFast build of it; against an older
  reference an a64-smp-console check would fail on the new machine files
  alone. (Those {ref} checks were run by hand with this item's ReleaseFast
  build: a32-smp-console 133 of 133 lines, rv32-smp-console identical,
  a64-aa32-linux, both a64-kvm boots, esp32-hello and esp32-kernel as
  before.)
  Re-recorded: armsr-armv8-smp2 and armsr-armv8-gicv3-smp2.kernel.sha1,
  10 of 20 chunks each from chunk 0 -- the tree's seeded rng-seed (the
  reference build of aea4471 with the new machine files gives the same 20
  hashes: no code change of this item reaches the first 20M); the
  .qemu.console files (QEMU with -seed 1; two runs agree to the first
  input) and the .ladybug.console records.
  *The budgets that differ*, at turns 358,208 (4.82G) and 830,408: QEMU's
  round after an idle stretch has a budget of 2,812,500, ladybug's
  3,125,000; both run what they ran (2,374, 1,669), and the lists go on
  alike. QEMU's main loop warped
  the clock and ran the timer (icount_start_warp_timer, in host time)
  before its vCPU thread reached the top, so the top did not find every
  core idle and the kick timer was not restarted (its deadline 90 ms on);
  elsewhere the vCPU thread wins and the timer restarts (100 ms, as
  ladybug). A host race, not reproducible turn for turn; the scratch
  comparer counts a difference of budget where neither binds as soft.
- *armv7's difference at 7.10G* (item 3). The QEMU log of that turn: the
  block before the turn's end (budget spent) branched to a user page not
  yet mapped; QEMU took the Prefetch Abort *in that turn* -- the TB's exit
  is lookup_and_goto_ptr, whose helper_lookup_tb_ptr translates the next
  pc for a fetch with a fault (get_page_addr_code: probe_access_internal,
  nonfault false) -- so its next turn starts at the vector. ladybug took
  the abort at the next turn's start, after the interrupts were looked
  at: here a timer IRQ, which QEMU took at the vector with the abort's
  PSTATE.I set and ladybug at the user pc, so the paths parted (18,601
  instructions against 18,568). Now the engine does QEMU's lookup: after
  a block that left by `lookup_and_goto_ptr`, or by a direct exit to a
  page other than the block's (QEMU's translator_use_goto_tb refuses those
  goto_tb), the next pc is translated for a fetch, and a fault there is
  taken before the interrupts, a kick or the budget end the turn
  (`probeLookup`). For the frontends with the marker `lookup_probes_fetch`
  (arm-a, arm-a64: checked against QEMU's turn lists); the others keep
  taking it at the next block (left for whoever checks them). Unit test
  in engine.zig (the Toy arch has the marker). armv7: the turn lists the
  same for **3,025,077 turns, 19.40G instructions** (EX-4: 325,893 turns,
  7.10G); armv8 past its 5.14G. Where armv7's part at 19.40G is the host
  race above, this time binding: both cores idle, QEMU's cpu 1 gets a
  fresh round's 2,812,500 (its main loop won the warp: no idle top, the
  kick timer not restarted) and runs 1,473 instructions; ladybug's top
  finds every core idle and cpu 1's turn is the rest of the round, where
  it runs none. Not reproducible without QEMU's host timing; not followed.
- *gdbstub_check's raw Ctrl-C run* (9d4960f): it ran a64 t_hello free and
  relied on its end -- rt.c's finish, a WFE loop -- to spin; with WFE
  halting one core the run stops by itself (T05 where Ctrl-C's T02 was
  wanted). The check now runs a `b .` of its own (M, then P of pc): the
  same protocol, both builds pass.
- *Not done: the ESP32's fresh turn, and kick-all* (item 4). EX-4's patch
  (the S3's kick-all and the fork's four more kicks: the eFuse command's
  and the cache's flash reads through the block layer's bottom half, the
  cache windows' memory_region_set_enabled starting enabled, the UARTs'
  accept_input) applies to this tree as it was; with `"schedule":
  "esp-fork"` on esp32.json it is the kick-all run (scratch
  ex6/esp_kickall.patch). Found:
  1. *The fresh turn.* Under gdb (scratch espgdb.py: each turn's end pc and
     icount state) the fork's APP_CPU first turn (39,531,493) runs its whole
     budget, 5,234,253, and ends at 0x400076e2: the `l32i.n a2, a3, 0` at
     0x400076e0 (a DPORT read in the ROM's wait for the PRO_CPU) ran in it --
     where ladybug's rule runs one less and, that next instruction being
     I/O, adds no time. But adding it (the rule without the I/O exception)
     breaks the esp32-kernel fingerprint at chunk 44 (the fork's *traced*
     run, the 55M reference, agrees with the exception). And the APP_CPU's
     reset by the PRO_CPU at 44,765,746 (DPORT, qemu_system_reset_request)
     gives the APP_CPU two more instructions in the traced run (ladybug's
     `reset_cut`, M23) and none in the gdb run (pause_all_vcpus first):
     both are the fork's vCPU thread racing its main loop, and differ
     between a plain, a traced and a gdb run. The rule is left as it is.
  2. *Kick-all's console.* With the patch the ten timestamps that differ
     today (each boot's spi_flash and main_task lines, 46-50 and 111-115)
     are the fork's -- with or without the fresh turn's time -- but the
     second boot's first 17 lines (94-110, cpu_start to heap_init) come 4
     ms early (453 against the fork's 457): 17 lines unlike the fork's
     against 10 today, so the ESP32 stays on `esp-fork-kick-one`, as EX-4
     found. Neither keeping the clock at the SW reset nor keeping rr's
     kick timer across it changes the 17. What the fork's second boot has
     that ladybug's has not: its post-reset rounds' budgets are 2,173,476,
     halving (a deadline 34.8 ms on), ladybug's 6,249,988 (the kick timer's
     100 ms); the fork's timer list at the reset (gdb, main_loop_tlg) holds
     both cores' CCOMPARE timers (+0 and +4.8 ms) and rr's kick at +65.2 ms,
     none 34.8 ms on -- which is the length of the warp just before the
     reset, so the next thing to read is icount_percpu_budget's deadline at
     that top (QEMU_TIMER_ATTR filters, the warp's accounting order). gdb's
     timer walk at the reset's own turn stopped the run (a call into the
     fork mid-reset); the next attempt should break after it.
- *Gate* (2026-12-06, Debug against the ReleaseFast reference of bb82e9b
  -- aea4471's behaviour --, a fresh worktree with AGENTS.md's
  prerequisites): **0 failed, 0 skipped**. arch all (a64 29/29 with
  t_wfe), trace 123 of 123, snapboot 8 identical, unit and python pass,
  every kernel fingerprint agrees -- the QEMU-recorded ones (Malta, RV32,
  RV64, gc, H, x86, Xtensa, the secure chain, the ESP32/S3/C3) unchanged
  by the fault address and the lookup's fetch fault, the two armv8
  two-CPU ones as re-recorded (b84e33e). The first run had one failure,
  gdbstub's raw Ctrl-C (above). Re-recorded, each for the cause written
  above: armsr-armv8-smp2 and armsr-armv8-gicv3-smp2 .kernel.sha1,
  .qemu.console and .ladybug.console; new: a64 t_wfe.uart (QEMU's).
  Not re-recorded and unchanged: armsr-armv7-smp2.kernel.sha1 and every
  other fingerprint.
- *Scratch.* QEMU 11's turn lists with -seed 1 (armv8 GICv2 to 11.4G,
  GICv3 to 27.4G) are ex6/q2.turns.gz and g1.turns.gz; armv7's remains
  ex5/qs1.turns; the fork's ESP32 turns to 230M ex6/f3; the tools
  (qtrig.py: QEMU's log turned on at a turn through the monitor;
  qcmp64.py: QEMU's TB entries against a ladybug trace; tcmp4.py --soft;
  espgdb.py) beside them.


*SP-5 design (2026-12-06).* SP-3's and SP-4's method: ReleaseFast builds
compared only interleaved in one `bench.py --boots --ladybug A B` session,
every commit against its parent; profiles by LADYBUG_HOSTPROF; before each
commit is kept, `--state-hash` at 300M instructions on all 19 Linux boots
the same as ca4ed74's (the gate's reference build); the gate against that
build. Measured first (a scratch counter per `chainStep` answer, 0.5-1G
instructions of armv7, armv8, armv8-smp2, malta-be, rv64, rv64-smp2, x86
and the secure chain):
- *Why a direct exit does not chain.* Not yet linked 0.6-3%; unlinked by
  `link_gen` (any block freed or reoptimised cuts every link) 0.1-3.8%,
  armv7 the most; the target's epochs moved since it was linked 0-31% --
  the secure chain's 52M of 168M (its 735k remaps per 1G), malta 8% --
  and of those 78-91% are targets on the source's own pages, which a
  remap cannot have changed while the source is current.
- *Cross-page direct links* (the target's pages not all among the
  source's): 4-19% of the direct chains.
- *The pc and the mode at a direct exit.* The pc never differed from the
  link's (the IR's contract: `goto_tb`'s pc is a constant of the exit).
  The mode differed on x86 alone (1.5M times), never where the boundary
  was otherwise quiet: the interrupt shadow (STI, MOV SS) is in x86's mode
  and makes the boundary not quiet; but x86's mode also holds the flat
  segments bit, which an inline segment load can change by data, so x86
  keeps the full check (below).

So, in order, each its own commit, timed against its parent:
1. *Per-target link validity.* Every link into a block (its predecessors'
   direct exits, the jump cache's) is on that block's list (QEMU's
   jmp_list, an intrusive doubly linked list through the `Link`s), and
   freeing the block or dropping its optimised form cuts those and its own
   exits' links; `link_gen` goes (a `free_gen` stays for the loop's test of
   whether the block it just left still exists).
2. *Patched direct jumps, one deadline.* The code cache mapped twice from
   a memfd -- read-execute where it runs, read-write where it is written
   -- so a jump can be patched without an mprotect (the writes of a
   compile need none either; W^X holds per mapping). A machine-code
   `goto_tb n` whose slot appears once in its block ends in a patch site:
   `r15 + I <= Env.chain_until` (I the target's instruction count), `rbp
   >= I` (the budget), the engine's epochs masked equal to the target's
   when linked, then the clock noted (the engine's clock and the arch's
   `last_retired`, as `chainStep` and `quietBoundary` do), the chain
   counted, and `jmp` into the target -- or, unpatched, on to the call of
   `chainStep` as before. The block's own entry stores what `chainStep`
   stored for it (`Run.block`, `code`, `cur`, `in_insn`, the block that
   runs). `Env.chain_until` is the one deadline: `chainStep`, when it
   chains, sets it to the earliest of the budget-free deadlines it
   checked -- the device timer, with exact time the core's `nextDue`, and
   the arch's new `quietUntil` (the clock at which `quietBoundary` could
   first answer otherwise without anything being called: the timer
   outputs' rises on ARM, `timer_due` on MIPS and RISC-V, the LAPIC and
   PIT deadlines on x86) -- less the sleep offset; every call out of the
   machine code zeroes it (a helper, a TLB miss, a device may change any
   flag `quietBoundary` reads), as do `requestStop` and the start of a
   run. A target on the source's own pages is patched with no epoch test
   (the source is current, so its pages map as they did); one elsewhere
   with its halves' epochs. Patched only on arches that say a direct
   exit's mode is fixed by its block (`direct_exit_mode_fixed`: arm-a,
   arm-a64, MIPS, RISC-V); x86 keeps `chainStep`'s check.
3. *A register allocator for a block's temps*, 4. *translations cached on
   disk*, 5. *one host thread per core*: designed after 1 and 2 measure,
   below.

*SP-5 results (2026-12-06).* Items 1 and 2 done; 3, 4 and 5 not (below).
Each commit timed interleaved against its parent (its message has the
numbers) and kept only with `--state-hash` the same as ca4ed74's at 300M
instructions on all 19 Linux boots (2G on ten for the second).
- *Per-target link validity* (7095559). As designed. Alone it measured
  within the noise on eight boots (armv7 16.32 -> 16.28 s, secure 4.59 ->
  4.59): the links it keeps were a few percent of the exits, and the
  boundary they save is chainStep's own. It is what patched jumps need.
- *Patched direct jumps, one deadline* (16e9fb3, and 0ea0da0: the cache's
  reset through std.os.linux.madvise, which the package check's macOS
  cross build wanted). As designed, with one finding: the deadline is in
  retired instructions, the clock the retired count plus the sleep
  offset, which a fault not counted under exact time takes below zero
  (`retireFault` wraps it); computed as a plain difference it came out 0
  on rv64 and Malta and hardly a jump was taken (rv64 0.3M of 22M chained
  block runs); saturated both ways, 18.4M of 22M, Malta 23.7M of 30M,
  armv8 33.4M of 46M to 300M instructions. Every call out of the machine
  code zeroes the deadline (16e9fb3's message says "every side-effecting
  call": restricting it to `Inst.hasSideEffects` was measured afterwards,
  with chaining-free arches' blocks left without the entry stores, and
  gave nothing measurable -- armv8 8.56/9.40 s, Malta 13.76/12.76 --, so
  it is not in the tree). The code grows ~20% (a site is 119 bytes, an
  entry's stores ~50), a JIT cache reset or two more per boot.

The table: `bench.py --boots --runs 3`, ca4ed74 (*before*, the gate's
reference build) and 0ea0da0 (*after*) interleaved with QEMU in one
session, seconds to the end point, medians.

| boot (end point) | QEMU | before | ratio | after | ratio |
|---|---|---|---|---|---|
| armv7 (press Enter) | 5.34 | 16.58 | 3.10x | 14.21 | 2.66x |
| armv7-smp2 (QEMU -icount) | 10.54 | 39.75 | 3.77x | 33.42 | 3.17x |
| armv8 | 6.38 | 8.74 | 1.37x | 8.04 | 1.26x |
| armv8-smp2 | 4.30 | 11.40 | 2.65x | 10.67 | 2.48x |
| armv8-gicv3 | 6.44 | 8.87 | 1.38x | 8.46 | 1.31x |
| armv8-gicv3-smp2 | 4.33 | 11.86 | 2.74x | 10.79 | 2.49x |
| arm64-compat (login) | 0.75 | 3.29 | 4.39x | 3.09 | 4.12x |
| arm64-kvm (host login) | 0.81 | 3.77 | 4.65x | 3.48 | 4.30x |
| arm64-kvm (nested guest's first line) | 1.46 | 5.94 | 4.07x | 5.89 | 4.03x |
| malta-be (press Enter) | 3.69 | 12.61 | 3.42x | 12.14 | 3.29x |
| malta-le | 4.18 | 14.47 | 3.46x | 14.34 | 3.43x |
| rv32 (login) | 1.79 | 6.28 | 3.51x | 5.76 | 3.22x |
| rv32-smp2 | 2.16 | 8.39 | 3.88x | 7.18 | 3.32x |
| rv64 | 1.23 | 5.63 | 4.58x | 5.22 | 4.24x |
| rv64-smp2 | 1.69 | 7.59 | 4.49x | 7.50 | 4.44x |
| rv64gc | 1.36 | 6.12 | 4.50x | 5.68 | 4.18x |
| rv64h (host to lkvm) | 2.03 | 8.38 | 4.13x | 7.18 | 3.54x |
| rv64h (nested guest's end) | 5.00 | 18.90 | 3.78x | 17.23 | 3.45x |
| rv64h (login) | 5.05 | 19.27 | 3.82x | 17.57 | 3.48x |
| x86 microvm (login) | 1.57 | 5.33 | 3.39x | 5.13 | 3.27x |
| xtensa lx60 (login) | 3.83 | 7.39 | 1.93x | 8.00 | 2.09x |
| secure chain (login) | 0.87 | 4.43 | 5.09x | 4.33 | 4.98x |
| esp32 (second reset) | 9.89 | 8.89 | 0.90x | 8.54 | 0.86x |
| esp32c3 | 0.27 | 0.54 | 2.00x | 0.54 | 2.00x |
| esp32s3 | 4.09 | 3.05 | 0.75x | 2.92 | 0.71x |

Xtensa does not chain (no `quietBoundary`), so nothing of this reaches
it; its 7.39/8.00 here (runs 7.4 7.3 7.7 / 7.6 8.0 8.4) was 7.48/7.51 in
a session of its own afterwards: the host's noise.

The gate (Debug build of 16e9fb3 against ca4ed74's ReleaseFast build as
the reference, the worktree with AGENTS.md's prerequisites): 1 failed, 0
skipped -- package, the aarch64-macos cross build (0ea0da0); with it,
package and every check that runs `{ref}` again with 0ea0da0's
ReleaseFast build as the reference (a32-smp-console, rv32-smp-console,
riscv64h-kvm, a64-aa32-linux, both a64-kvm boots, esp32-emac, the
ESP32/S3/C3 consoles and kernels): 0 failed, 0 skipped. In the full run
trace, trace-opt1 and trace-defer 122 identical of 122, snapshot 122
restore exactly, fastmem 248, tracejoin 123, jit 246 identical,
snapboot 8, fuzz 17/17, fuzz-bugs 16/16, fuzz-boot 3/3, every kernel
fingerprint agreeing, python 136 passed, arch all, unit. No fingerprint
or fuzz number moved.

*Measured and dropped:*
- *Skipping the re-patch of a link already patched into the same
  target* (the loop relinks a direct exit at every dispatch through it;
  the secure chain re-patches 8.9M times per 300M instructions): the
  skip did not fire -- those relinks are of cross-page links whose
  epochs moved (codeEpochs changes on every kernel entry and exit), which
  need the new `seen`.
- *Keeping loaded state in the machine code's register copies*
  (`Vals.ld` putting what it loaded, not only what was stored): armv8
  7.95/8.40 against 7.90/7.76 s, Malta 4.83/5.39 against 5.56/5.30 to
  400M -- no gain measurable.

*Not done -- the 3x target, and items 3-5.* At or under 3x now: armv7
(2.66x), the four armv8 boots (1.3-2.5x), xtensa and the ESP boards;
3.2-3.5x: armv7-smp2, Malta, rv32, rv32-smp2, rv64h, x86; 4.0-4.4x:
arm64-compat, arm64-kvm, rv64, rv64-smp2, rv64gc; the secure chain 5x.
Profiles after 16e9fb3 (600M instructions): the machine code 24% of
rv64's samples, 38% of Malta's, 15% of the secure chain's; the loop
9-14%, lookup 4-7%, chainStep 4-6% (the computed exits and each run's
first boundary), RISC-V's page walk (mapVa) 10%, the secure chain's Lua
device models ~12%.
- *3. A register allocator for a block's temps.* It has to keep a temp
  in a register across the ops that use it and store it only where
  something reads the frame: an op's step (every call: the steps read
  their operands through `Op`'s pointers), an exit epilogue (which runs
  after the successor, on the block's temps), a stop's deferred writes.
  So it needs per temp its last use and whether a step, an epilogue or a
  stop mask reads it, over the six caller-saved registers the inline
  forms do not take as scratch. The read-caching experiment above says
  the gain is not in reloading globals; what is left is the frame temps'
  stores and reloads between the inline ALU ops. Not started.
- *4. Translations cached on disk.* A block's machine code holds absolute
  addresses (the state and frame bases, each op's `Op`, the steps), so
  what can be kept across runs is the lifted IR, keyed by the code bytes'
  hash, the mode and the frontend's version; verifying, optimising, the
  compact form and the JIT run again. How much of the secure chain's and
  arm64-kvm's translation time is the lift alone was not measured. Not
  started.
- *5. One host thread per core (non-exact).* Needs everything the cores
  share -- the address space's code-page tracking and `peer_written`,
  the devices and the plugin host (Lua is single-threaded), the
  interrupt controllers, the exclusive monitor (as a host cmpxchg), the
  scheduler's kicks -- made thread-safe or owned by one thread. Not
  started.

*SP-5 merge gate (68f1e9a, gate 67, Debug against a ReleaseFast build of
ca4ed74).* 1 failed, 0 skipped: snapshot's netduinoplus2 t_it, whose
restored run came back empty (no state, no lines) under the full gate's
load. The check alone, then twice more side by side, gave 123 of 123
restoring exactly. Read as a run timing out under load, not as a
patched-jump fault; if it recurs, run that restore alone in a loop.

**Reach (RE-1..3).**
- **RE-1. ladybug in CI.** A GitHub Action (and the release Docker image)
  that runs a firmware's checks and `ladybug diff` / `bdiff` on a pull
  request and posts the result.

  *Design.* An Action for users' firmware repositories, not CI for this
  one (this repository's `.github/` is not touched). The logic is
  Python in the package, `python/ladybug/ci.py`, started as `ladybug ci`
  (pylaunch, as `diff`/`bdiff`), so the same command runs on a laptop, in
  a runner, from a release tarball or wheel, and in the Docker image
  (whose entry point is `ladybug`). The Action is a composite
  (`tools/action/action.yml`, used as `OWNER/ladybug/tools/action@REF`):
  it gets a ladybug (an input path, a release's tarball/wheel through
  setup.sh, `docker` to run inside an image, else `zig build` of the
  Action's own checkout) and calls `ladybug ci` with its inputs.
  - The checks file (`ladybug-ci.json`, `ladybug.ci-config/1`): no
    format existed -- agent-trial and the rehost skill leave a machine
    file, models and "the command that shows it working", i.e. an `emu`
    line with `--end-output`/`--console-in` and an expected console. The
    minimum that holds that: `machine`, `image`, `build` (a shell
    command), and `checks`, each an `emu` run (`console_in`, `max_insns`,
    `end_output`, `crash_output`, `emu_args`; passes on its exit code
    (default 0) and `expect_console` (a file, exact), `contains`,
    `not_contains`) or a `diff` (`ref`, as `ladybug diff --ref`; passes
    when it does not diverge); `bdiff` settings for the PR's base
    (`console_in`, `input`, `max_insns`, `fail`).
  - The PR's base: `--base IMAGE` (built by the user's steps), or
    `--base-ref REF` -- ci.py adds a git worktree at REF, runs `build`
    there and takes the config's `image` from it. bdiff runs base against
    head; the checks run on head, and with `--base-checks` on the base too,
    so a check that newly fails is marked a regression.
  - Results: `result.json` (`ladybug.ci/1`: each check's verdict, its
    command and the JSON it gave; the bdiff object), `summary.md`,
    appended to `$GITHUB_STEP_SUMMARY` when set, and a PR comment through
    the REST API (urllib, `GITHUB_TOKEN`; no `gh`), one per PR, found by a
    marker and edited on the next push. `--dry-run` writes the request to
    `comment.json` instead of sending it. Exit 0 all passed, 1 a check
    failed (or bdiff diverged with `fail`), 2 a bad config or command
    line, 3 a build or a tool could not run.
  - Gate: `ci` (tooling): the bdiff app built twice by a throwaway git
    repository's `build` (v1 the base commit, v2 the head), `ladybug ci
    --base-ref` with a passing check, a check v2 breaks and a QEMU diff;
    the summary and JSON checked, and the comment posted to a local HTTP
    server standing in for api.github.com (created, then edited).

  *Done.* `ladybug ci` (python/ladybug/ci.py; `ci` in cli.zig, main.zig,
  pylaunch), `tools/action/action.yml`, docs/ci.md (linked from AGENTS.md
  and packaging.md), `ladybug.ci/1` in docs/json.md, python/tests/test_ci.py
  (14 tests: the checks file and its errors, verdicts, the Markdown, the comment cap), and
  the gate's `ci` check (13 checks, ~75 s on Debug):
  - The bdiff app, base v1 against head v2 by `--base-ref HEAD~1`: exit 1,
    2 of 4 checks passed; `set-ctrl` and `trace-v1` marked regressions
    (both pass on the base); `qemu-riscv` the same as QEMU for 557
    instructions; bdiff's three divergences, the second "in `cmd_set`,
    base goes to `pwm_write`, this build to `log_reject`", the CTRL write
    only the base makes, the output diff. The comment created on the
    stand-in API and edited by the second run, which goes through
    action.yml's own `run:` scripts (read out of the file by indentation:
    no YAML library) with `fail-on-check: false` (step exit 0).
  - By hand, AG-7's STM32G474 HAL application against a modified build
    (its `tick %lu` patched to `tock %lu`), committed in a throwaway
    repository with the agents' machine file and model, `ladybug ci
    --build --base-ref HEAD~1 --base-checks`: the `boot` check
    (expected.txt to `tick 2`) a regression at console byte 97, `banner`
    passing, bdiff over 200,000 instructions: the same control flow, the
    one UART data-register write that differs (0x69 against 0x6f in
    HAL_UART_Transmit), the output diff `-tick 0 / +tock 0`; 87 s on
    Debug (the failed boot runs its 400M budget, never seeing `tick 2`).
  - The Docker image: `safe.directory '*'` (a mounted checkout belongs to
    the runner's user) and a build.sh smoke check (`ladybug ci` on a
    checks file holding the QEMU diff of t_hello; run here outside the
    image with the paths substituted -- the image itself was not rebuilt).
  Gate (Debug against r63's ReleaseFast reference, 139 jobs, wall 50
  min): 0 skipped, 1 failed -- snapboot's armv8 case, `[uart.lua] time
  limit exceeded` (the Lua plugin's wall-clock limit, under the load of
  three gates at once; nothing here touches the engine or plugins), 8 of 8
  identical rerun alone. `ci` took 318 s under that load (75 s alone).
  Decisions: the device rows in the summary are grouped by register (a
  console's bytes are one row); a bdiff divergence does not fail the run
  unless `bdiff.fail` (a pull request is meant to change behaviour); the
  config and machine file are the head's for the base too; tools run in
  the checks file's directory, so relative paths in `emu_args` mean what
  they say there.
  Not done: the Action has not run on GitHub (no `act` here): its `run:`
  scripts are exercised by the gate, its `uses:` wiring (inputs'
  defaults from `github.event`, outputs) only by reading. The QEMU
  Cortex-M diff (`qemu-m:lm3s6965evb`) of the bdiff app hung past 100 s
  for 5000 instructions (the app polls the UART for input QEMU never
  gives; not investigated), so the gate's QEMU check is the RISC-V
  suite's t_hello. A comment is cut at 65,000 characters (GitHub's
  limit is 65,536); the step summary and summary.md keep it whole.
- **RE-2. Models from recordings.** IO-4 records a board's MMIO; turn a
  recording into a draft Lua model (register map, read values, the
  interrupt it raises), checked by replaying the recording.
- **RE-3. A wider agent benchmark.** tests/agent-bench/ covers STM32G4 and
  FE310: add other SoC families and an RTOS (Zephyr, FreeRTOS) to find
  where agents still stall. *(Done 2026-12-07: Zephyr on the nRF52840,
  FreeRTOS on the RP2040, two rounds of agents, RE-3 results below.)*

**RE-2 design (2026-12-06).** A recording is the device's behaviour
observed once; the draft says it as rules a person can read and edit,
and falls back to replaying the recording only for the bits no rule
explains. What exists and is reused: IO-4's `ladybug.hw-trace/1` and its
loader and importers (python/ladybug/hwtrace.py), `emu --mmio-log` (the
recorder), replay.lua's per-register queues (the fallback's semantics,
unchanged), `diff --ref hw:` (the check), the machine file's names
(`machine_names`) and the peripheral report (M27 AG-2, `mmio_report`:
M10f's IR inference of the bits a poll tests, the stuck polls) read back
from the check's run. New:

- *Interrupts in recordings.* hw-trace/1 gains an exception record,
  `{"exc": N, "event": "enter"|"return", "t": T, "pc": P}` (N in the
  architecture's numbering, as the trace's events). `emu --mmio-log`
  writes one per exception entry and return (the session's event sink,
  chained to any sink already there: a binary trace keeps its events);
  `hwtrace import --from itm` reads the DWT's exception trace packets
  (discriminator 1: enter, exit, return), the one recorder of real
  hardware that sees them. `hwtrace.load` leaves them out unless asked
  (`exc=True`), so diff, info and replay.lua see what they saw before.
- *The inference* (python/ladybug/modelgen.py), per device window (the
  machine file's peripheral covering the records, else the 1 KiB windows
  touched, adjacent ones merged), per register (exact offset, as
  replay.lua), over the window's accesses in order. Each read's bits are
  split four ways, in this order:
  1. *echo* bits: after a write to the register, the read gives the
     written bit back, every time (`rw`; bits that varied before the
     first write are not echo). A register never read is `wo` (storage).
  2. *fixed* bits: the same value in every read (`const` when that is
     all of them).
  3. a *counter*: three or more reads, increasing (modulo the width), the
     value linear in the recording's clock to within one tick -- the
     period becomes `dev:counter`'s (`(icount - base) // period`); with no
     clock, a constant step per read.
  4. *event rules* for each bit left: the device events are every access
     to the window except reads of the register itself (a write to it is
     one); each read is a sample (the last event, the reads of this
     register since it, the bit). A bit is explained when, for every event
     that a read of it follows, its samples fit "v0 for K reads, then v1"
     (K = 0: v1 at once) -- BUSY then READY after a start, RXNE cleared by
     reading the data register and set again two status reads later; an
     event whose samples do not fit is split by the value written (CR2
     with START and RD_WRN apart from CR2 with START alone). Bits with
     the same rules are one mask.
  5. what is left is *replayed*: those bits from the register's recorded
     reads in order, then the last (replay.lua's rule) -- a data register
     or FIFO (`seq`), or a status bit no rule fits.
  A register written only, with byte values mostly printable, is a
  console (`dev:console_write`).
- *The interrupt*: an exception whose handler (enter to return) touches
  the window is the device's. Its trigger is the window's last access
  before each entry: one event (or one per written value) for every entry
  gives "raise D instructions after it" (D the smallest delay seen);
  entries at a steady interval give a periodic raise from the first; else
  the recorded instants. The line is lowered at the access the handler
  begins with (any access when the handlers do not agree). On the M
  profile the machine file's `irq` is N - 16; elsewhere the number is in
  the JSON for the user to wire (a PLIC or an interrupt matrix is between).
- *The draft* is one self-contained Lua file in plugins/lib/'s shape
  (`return { name =, models = { <name> = ... } }`): a register table, one
  commented entry per register saying its kind and rule in words, and a
  fixed runtime under it (~120 lines) that applies the table, so editing
  the draft is editing data. `--library DIR` also writes or updates
  DIR/manifest.json (the model's entry: svd name, instance base, irq,
  covers = the kinds, leaves_out = the replayed bits) so `scaffold
  --library DIR` wires it in.
- *The check.* modelgen.py carries a simulator of the runtime; replaying
  the recording through it gives each register's agreement (100% by
  construction except counters -- a test of the inference, not of the
  device). The real check is the firmware: `--check IMAGE` (with `-M`)
  writes the machine with the draft in place of the window's peripheral,
  runs `diff --ref hw:REC` on it with an `--mmio-report`, and reports the
  first divergence and the draft's stuck polls (which bit of which
  register a poll still waits for: what to edit). The gate check also
  replays the draft run's own `--mmio-log` through the simulator: every
  value the Lua answered must be the simulator's (the Lua runtime and the
  Python agree).
- *Commands*: `ladybug model --from-log REC [-o draft.lua] [-M machine]
  [--window LO+LEN] [--name N] [--machine-out M2] [--library DIR]
  [--check IMAGE] [--json]` (python, through pylaunch as diff/hwtrace),
  `ladybug.model-draft/1` (docs/json.md); MCP `model_from_log` (draft,
  optionally load it into the session's machine); docs/hw-trace.md's
  "A model from a recording"; a rehost-skill line.
- *Measure*: per recording (IO-4's I2C1/SPI1/LPUART1 of the G474 bus
  application, and recordings made here with `--mmio-log` of library
  models on the PLAN's rehosting targets: RCC/USART of the G474 trial,
  PRCI/UART of the FE310, CLOCK/UART of MicroPython on the nRF51), three
  arms -- the hand-written model, replay.lua, the draft -- each run alone
  in place of that device: instructions to the hand-written run's console
  (or its end marker), and `diff --ref hw:` against the recording (events
  matched, the first divergence). Gate: `model-draft` in gate/io.py
  (model_check.py), exit 2 without the images.

**RE-2 results (2026-12-06).** Done as designed, with three changes the
measurements forced:

- *Replay keyed by events, not by order.* A register's unexplained bits
  were first one sequence in recorded order (replay.lua's rule). Keyed
  instead by the events that change them -- the last event before a read
  that differs from the read before it; a read of a register the firmware
  polls (read twice in a row anywhere) is never such an event -- each
  occurrence starting a trajectory (run-length coded, the last value held,
  identical consecutive trajectories packed as `{occurrences, {...}}`):
  the I2C RXDR's bytes follow each CR2 write, not the ISR polls between
  them, and a status register polled more or less than in the recording
  stays in step with the writes.
- *An exception is the device's whose register its handler reads first*
  (`irq_owners`, over the whole recording). MicroPython's TIMER0 handler
  drives the display's GPIO, and the GPIO draft raised TIMER0's
  interrupt as well: the whole-board draft parted at event 924.
- *Interrupt delays per occurrence.* The trigger is the window's last
  access before the entry, polled reads skipped. One delay after every
  occurrence of every trigger is a rule (`{n, d}`); else entries at a
  steady interval are periodic; else the delays are replayed per
  occurrence of the trigger (-1: that occurrence raised nothing). A
  compare timer's delay depends on the value written (nRF TIMER CC): with
  the smallest delay as the rule TIMER0 fired early and the whole-board
  draft parted; per occurrence it runs MicroPython's 3M instructions with
  all 105,491 accesses as recorded.

Also: a console register is one whose writes are mostly text and are not
read back (`console`: `dev:console_write`), read or not -- the FE310's
txdata is read for its FULL bit; the M profile's private peripheral bus
and a machine's CLINT are not drafted.

The measure (model_check.py --table, Debug build): each device run alone
in place of its hand-written model; instructions to the hand run's end
marker (`end`) or the budget, console bytes in common with the hand run,
and the device's accesses aligned with the recording (`hwtrace.compare`,
as `diff --ref hw:`):

| Target, device | hand | replay.lua | draft (registers by kind; interrupt) |
|---|---|---|---|
| G474 bus app (IO-4), I2C1 | 402,184 end | 402,184 end, 430/430, 2584/2584 | 402,184 end, 430/430, 2584/2584 (const 2, rw 1, wo 3, replay 1, rw+replay 1, status+replay 1) |
| G474 bus app, SPI1 | 402,184 end | the same, 11239/11239 | the same, 11239/11239 (const 1, rw 2, replay 2) |
| G474 bus app, LPUART1 | 402,184 end | 30M budget, console 0/430, 914/914 | 402,184 end, 430/430, 914/914 (console 1, const 4, rw 1, wo 1) |
| G474 bus app, RCC / PWR / FLASH | 402,184 end | the same, 69/69, 5/5, 3/3 | the same (RCC: rw 5, const 2, rw+status 1 -- the ready bits after the enables --, rw+replay 1) |
| AG-7 G474 trial, RCC / PWR / FLASH | 14,290 end | the same, 55/55, 5/5, 3/3 | the same |
| AG-7 G474 trial, LPUART1 | 14,290 end | 3M budget, console 0/99 | 14,290 end, 99/99, 238/238 |
| AG-7 FE310, PRCI | 522,110 end | the same, 11/11 | the same (const 1, rw 1, wo 1) |
| AG-7 FE310, UART0 | 522,110 end | 3M budget, console 0/39 | 522,110 end, 39/39, 83/83 (console 1) |
| MicroPython nRF51 to `>>> `, UART0 | 139,007 end | 3M budget, console 0/120 | 139,007 end, 120/120, 376/376 |
| ... TIMER0 / TIMER1 / CLOCK / RNG | 139,007 end | the same | the same |
| MicroPython 3M past the prompt, TIMER0 | 3M | 120/120, 22/31175: ladybug-short (no interrupt) | 3M, 120/120, 31175/31175 (status 1, replay 1, ...; exception 24 after, delays per occurrence) |
| ... TIMER1 | 3M | 120/120, 28/59343: ladybug-short | 3M, 120/120, 59343/59343 (exception 25 after) |
| G474 bus app, every device drafted (8) | 402,184 end | - | 402,184 end, 430/430, 15015/15015 |
| G474 trial, every device drafted (5) | 14,290 end | - | 14,290 end, 99/99, 337/337 |
| FE310, every device drafted (5) | 522,110 end | - | 522,110 end, 39/39, 101/101 |
| MicroPython 3M, every device drafted (12) | 3M | - | 3M, 120/120, 105491/105491 |
| G474 trial on the bus app's recording: RCC | 14,290 end | 14,290 end, 50/55: read-value at 50 | 14,290 end, 55/55 |
| ... LPUART1 | 14,290 end | 3M budget, console 0/99 | 14,290 end, 99/99, 238/238 |
| G474 bus app on the trial's recording: RCC | 402,184 end | 402,184 end, 44/69: read-value at 44 | 402,184 end, 44/69: read-value at 44 |
| ... LPUART1 | 402,184 end | 30M budget, console 0/430 | 402,184 end, 430/430, 914/914 |

On its own recording a draft reproduces the hand run exactly: the same
instruction count, console and accesses, every device and every board
drafted whole. Where it beats replay.lua is what a rule says and a replay
cannot: the console (every UART), the interrupt (replay.lua raises none,
so MicroPython's ticker stops at the first timer wait), and another
firmware on the same part (the bus app's RCC answers the trial's polls
to the end; replayed, the trial's 50th access reads a value the bus app
saw). The trial's recording on the bus app parts at the same access for
both: the bus app enables GPIOB too (AHB2ENR, +0x4c, bit 1), a bit the
trial never wrote, so the draft's echo mask (bit 0, what the trial
wrote) reads it back as 0 -- a draft knows what its recording showed;
the firmware does not check it and reaches its end anyway. A drafted
library works with scaffold: `--library DIR --family stm32g4` from the
trial's LPUART1, and scaffold on the machine without it wires
`stm32g4.lpuart1` back, the console the same in 14,290 instructions.
The Lua and the simulator agreed on every read of every draft run
(model_check replays each run's own `--mmio-log` through `Sim`).

Reused vs new: hw-trace/1, its loader and importers, `--mmio-log`,
replay.lua's per-register queues (the fallback, then keyed by events),
`diff --ref hw:`'s alignment (`hwtrace.compare`, the check and the
measure), the machine file's names, MCP's machine copy
(`absolutise_machine`), and the peripheral report (M27 AG-2) -- its stuck
polls, from M10f's IR inference of the tested bits, are what `--check`
reports as left waiting. New: the exception records (mmio_log's event
sink, chained; the ITM exception trace importer), the inference (echo,
fixed, counter, event rules, replay by event, console, the interrupt and
its owner), the Lua runtime and its Python simulator, `ladybug model`,
MCP `model_from_log`, model_check.py. mmio_infer itself is not called:
it reads a site's model off lifted IR, and a recording from hardware has
no image to lift -- the draft's per-bit rules are the recording's
counterpart of its bitextract (which bits, and when they flip).

Not done: state a value depends on beyond the last event (the I2C
controller's NBYTES countdown: its ISR's TXIS/TC/STOPF are replayed keyed
by the writes, not derived); a captured counter (the nRF TIMER's
CAPTURE into CC is read 15,984 times and replayed, not recognised as
the counter it samples); a compare timer's delay from the value written
(replayed per occurrence); delays in a recorder's own time unit (no
`--t-scale`: only `--mmio-log`'s clock is the draft's); the machine
file's interrupt number off the M profile (the JSON gives the exception
number); DMA; a device another model reads through the script registry
(the bus app's SPI reads its GPIO model's chip select: a drafted GPIOA
leaves the flash deselected, so the bus app's GPIOA is not in the table);
a recording from real hardware (none here, as for IO-4).

The gate (Debug against the ReleaseFast reference, a fresh worktree with
AGENTS.md's prerequisites): every check passed, 0 skipped, but one of
model-draft's own: under the full gate's load replay.lua's run of
MicroPython's TIMER1 exited 3 (not reproduced alone, three times) and
model_check then read the draft run's stale `--mmio-log` as the replay's.
Fixed (each arm's log removed first; a failed arm's error in the line);
model-draft, python, mcp and io rerun through percommit: 0 failed, 0
skipped (model-draft 21 of 21 in 42 s).

**RE-3 design (2026-12-07).** Two tasks, each an RTOS on a family the
bench lacks, so one task covers both of the brief's asks and an agent's
stall is either the family's or the RTOS's:

- *zephyr-nrf52840*: Zephyr 3.7.1 (LTS) for the nRF52840 DK, a small
  application (firmware/agent-bench/zephyr-nrf52840/): a k_timer every
  100 ms into a k_msgq, a thread printing `tick N at T ms`, main in
  k_msleep. The model library has the nRF52's CLOCK, RTC, UART(E), NVMC:
  a part it "partly covers". Zephyr's own system timer is RTC1, its idle
  is WFI.
- *freertos-rp2040*: FreeRTOS V11.1.0's RP2040 port on one core with the
  pico-sdk 1.5.1 (firmware/agent-bench/freertos-rp2040/): a software
  timer every 100 ms into a queue, a task printing `tick N at T ms`, a
  vTaskDelay task. A Cortex-M0+, no library models, every peripheral with
  the RP2040's atomic SET/CLR/XOR aliases, the SIO's divider under every
  `/`, and a mask ROM the SDK calls into: the agent is given it
  (tasks.json `inputs`, a line in the prompt), as a person rehosting it
  would have it.

Goal `tick 3 at 300 ms` for both: the timer interrupt, the scheduler and
the queue all work, and the uptime is the RTOS's own count, so a machine's
clock rate does not change the text. QEMU has neither board: the
reference is each application's console (expected.txt) and a hand-written
machine (tests/agent-bench/reference/: the library's nRF models plus a
UARTE; an rp2040.lua), scored by the gate's agent_bench (which also has
scaffold's stubs alone fail both). Images from pinned sources by
firmware/build_agent_bench.sh (the Arm GNU 14.2.rel1 toolchain; Zephyr's
CMake scripts need PyYAML, pyelftools and pykwalify -- a build-time
virtualenv, pinned, like ESP-IDF's python_env; nothing ladybug runs).

Runs: the bench's runner, MCP mode, ReleaseFast, round a with the tools as
they are, then the fixes for what stalled, then round b -- at most two
agent runs per task. Recorded per run: solved, rounds, tool calls, wall,
where it stalled and on what.

**RE-3 results (2026-12-07).** Both tasks in, both solved in both
rounds; the stalls were the family's and the RTOS's, as hoped, and each
recurring one is now a library entry, a tool fix or a skill line.

*Found before any agent ran (writing the references).* Zephyr slept to
the end of every run after its first k_msleep: its ARMv7-M idle is
`cpsid i; wfi; cpsie i`, and an M-profile WFI woke only on an exception
it could take. WFI now ends on any pending enabled exception above the
running priority, PRIMASK/BASEPRI/FAULTMASK aside (B1.5.19; QEMU's
nvic_irq_update raises the NVIC's output on the running priority alone),
the exception taken once cpsie allows; SysTick's wake deadline likewise
(52e025d, a unit test of the sequence). No agent could have modelled
around it.

*The runs* (tests/agent-bench/run.py, MCP mode, the default model, a
ReleaseFast build of the commit named; wall is the agent's own run;
"rounds" are firmware runs). Round a had the tools of 77be8d0 (the two
tasks and the WFI fix, nothing else of RE-3); round b those of b9c9c93
(the follow-ups below).

| Task | Round | Commit | Success | Rounds | Tool calls | Errors | Wall | Cost | Stalled on |
|---|---|---|---|---|---|---|---|---|---|
| zephyr-nrf52840 | a | 77be8d0 | yes | 8 | 19 | 0 | 1.9 min | $0.77 | UICR reset loop; UARTE TXSTOPPED (the PPI); a local copy of nrf.lua ignored; busdev.lua not beside the copy |
| freertos-rp2040 | a | 77be8d0 | yes | 3 | 11 | 0 | 2.4 min | $0.82 | no RP2040 in the library (wrote all of rp2040.lua at once, the ROM loaded by a Lua model); CLK_SYS_SELECTED's exact value |
| zephyr-nrf52840 | b | b9c9c93 | yes | 4 | 6 | 1 | 0.6 min | $0.38 | `"cpu": "cortex-m4f"` refused (one retry) |
| freertos-rp2040 | b | b9c9c93 | yes | 3 | 9 | 0 | 0.9 min | $0.46 | none: scaffold's family map, vector table and note, then the library's models wired by hand all at once |

No agent read an answer (`looked_at_answers` empty), none used an MCP
tool (the CLI loop again, as AG-9 found), every machine scored by
score.py: Zephyr's goal at 29,174 instructions (the uptime is RTC1's
count, so the agents' 488 instructions a tick and the reference's 1953
print the same), the RP2040's at 37,565,088-132.

*Where they stalled, round a, and what each became:*
- *Zephyr's UICR reset loop* (one round). The MDK's SystemInit sees
  PSELRESET unprogrammed (scaffold's stub: the SVD's 0xffffffff),
  programs it through the NVMC and resets; the stub's reset puts it back:
  a loop at SystemInit+0x172 (`reset_loop`). The agent set both to 0x12.
  Now: the library's `nrf52.uicr` (PSELRESET connected to P0.18, the DK's
  pin).
- *TXSTOPPED* (two rounds and a disassembly). Zephyr's UARTE poll_out
  connects ENDTX to STOPTX through a PPI channel ("enhanced poll out")
  and waits for TXSTOPPED; the library's PPI was storage. The agent
  copied nrf.lua and fired TXSTOPPED after ENDTX. Now: the library's
  `nrf.ppi` -- CHEN/CHENSET/CHENCLR, CH[0-19].EEP/TEP, FORK, the groups --
  with an nrf.lua model's event running the tasks of the enabled channels
  that name it (instances found by base address; a chain stops at 8
  deep); the RTC's EVTENSET/EVTENCLR reach EVTEN too. Measured: the
  reference with the library's UART and PPI reaches the goal at the same
  instruction as with the agent's TXSTOPPED-after-ENDTX.
- *A local copy of a library script ignored* (one round). The agent named
  its copy `"nrf.lua"` for UARTE0 while the other devices named the
  library's by its path: resolve() matched a bare `X.lua` against any
  loaded script's file name, so UARTE0 got the library's, silently. A
  script file beside the machine file is now that file (bfd37d3, a Lua
  test with a copy of args.lua). And the copy needed busdev.lua beside it
  (one error): a skill line.
- *No RP2040 in the library* (the run's one big step, no stall): the agent
  read docs/plugins.md and docs/machine-file.md and wrote a 200-line
  rp2040.lua -- the aliases, RESETS, XOSC, the PLLs, a TIMER, a PL011, the
  SIO's divider -- and a Lua model that dev:mem_write's the boot ROM
  file at create, the core started at the image's vector table
  (0x10000100) by reading the ELF. Now: the library's `rp2040` family
  (plugins/lib/rp2040.lua, nine manifest entries, the memory map with the
  boot ROM's region); a memory region's `"file"` (bbbd155); scaffold
  finds a Cortex-M vector table past a boot2 (VTOR-aligned, reset/NMI/
  HardFault in the segment), uses a Cortex-M family's map, prints a
  family's `note` (the ROM's file), takes an instance's `"irqs"` (the
  TIMER's four alarms) and no longer stubs the alias windows of a model
  that spans them (db2d00a).
- *CLK_SYS_SELECTED* (one round): the agent held every bit set; clocks_init
  waits `while (selected != 0x1)`. Now the library's clocks model, and a
  skill line on polls that compare the whole register.
- *Tools at hand*: `arm-none-eabi-*` is not on this host (both agents
  tried it; they used host nm/readelf/objdump and `ladybug disas`, whose
  ELF output has no symbol labels, so `grep poll_out` found nothing).
  run.py's allowed tools now include llvm-objdump/llvm-nm.

Round b, after the follow-ups: Zephyr went scaffold, run, scaffold, run to
the goal (the PPI and UICR from the library) and its one error was a
`cortex-m4f` of its own; the RP2040 agent read scaffold's note, gave the
boot ROM its file, and wired the library's models for every block at
once rather than one stuck poll a round. Scaffold alone does the same:
agent_bench now runs scaffold's rounds with the library to both goals --
Zephyr on round 2, the RP2040 on round 6 with the ROM's file added (one
device a round: RESETS, then XOSC, then each PLL, ...).

*The gate's agent_bench* (no tokens): 7 tasks; both references (now on
the library: the hand-written UARTE and rp2040.lua of the first
references are gone) reach their goals; scaffold's stubs alone do not;
the two library runs above; every prompt names the RP2040's ROM
(`inputs`). 18 checks.

Not done, listed:
- Scaffold wires only the devices a run reached, so a part whose boot
  touches its devices one stuck poll at a time takes a round each (the
  RP2040: six). It could wire every library model of the family, or the
  ones triage's static device map names (`--triage`), on the first
  round.
- `ladybug disas` of an ELF prints no symbol labels; both round-a agents
  wanted to find a function in it.
- `"cpu": "cortex-m4f"` (and `cortex-m7f`, the vendor names) could be
  accepted as the cores they are; the refusal names the right ones and
  costs one retry.
- No MCP tool was used, again: these boots take seconds, so a round is
  cheap. A task where a round is expensive (a long boot past a snapshot)
  is still what would measure the MCP loop.
- The PPI reaches nrf.lua's own models only (not twim/spim/usbd, not a
  stub); channels 20-31 are not modelled. The RP2040's core 1, PIO, DMA,
  USB, XIP/SSI (the flash is executed in place, boot2 never runs) are not
  in the library.

The gate (Debug of b5a7b7e against the ReleaseFast reference of 68f1e9a,
a fresh worktree with AGENTS.md's prerequisites): 0 failed, 0 skipped --
unit, trace 122 of 122 identical (opt1, defer the same; tracejoin 123),
snapshot 122 restore exactly, fuzz 17 of 17, agent_bench 18 of 18,
library 16 of 16 (the micro:bit's run now wires nrf.ppi, the console the
same), agent_trial 7 of 7, mcp 19 of 19, every kernel fingerprint and
QEMU console. The WFI change moved no trace or fingerprint.

### M32 — Rehosting in fewer rounds, what was never run, speed where it is used (proposed 2026-12-08)

M27-M31 made rehosting something an agent does in a few rounds and put
ladybug into a firmware project's CI, and each left a list: what RE-3's
agents stumbled on, what was built and only read or documented, a speed
target missed three times, the schedule's last differences. M32 is those
lists, ordered by what a person rehosting firmware meets first, and
before them what an audit of the tree found (2026-12-08): errors
(BUG-1..7) and the structure that let them in (ST-8..15). ST-7's splits
still happen when a file is next touched. The features the same audit
proposed are M33: six planned, the rest listed there as ideas only.
As before, a fingerprint or reference is re-recorded only with its cause
written beside it, and every merge passes the gate 0 failed, 0 skipped.

**Errors (BUG-1..7), the audit of 2026-12-08.** Six read-only passes over
the tree (engine and IR; core and frontend; plugins, I/O, fuzzing and
analysis; Python, tools and the gate; structure; features) looking where
the QEMU comparison does not reach: error paths, files and peers that
lie, the tooling. Each line says how far it was taken: *run* (reproduced
with the Debug binary), *read* (every step traced in the source), *not
verified*. The reproductions were scratch files outside the tree: each
fix writes its own, as a unit test or a gate case, first.
Fixed before anything else in M32 -- BUG-1 first of all, since every
later "0 failed, 0 skipped" rests on it.

- **BUG-1. The gate can pass on nothing** (tests/firmware/percommit.py;
  read).
  - An arch suite whose `make` failed or built nothing prints "0/0 arch
    tests match" and passes: run_arch.py (435, 515) and prebuild (153,
    166) ignore make's status, and percommit (366) asks only that the
    two numbers agree. A partly failed make shrinks the total silently.
  - A check split into jobs (`io`, `instr`; 372-382): the line's exit
    code is the first job's. `io` passing with io-usb exiting 2 (no
    images) is a pass, not a skip; a first job that skips hides a later
    job's failure.
  - `--only` names are not checked: a misspelt name runs nothing and
    prints "0 failed, 0 skipped", exit 0. The exit code is 0 however
    many checks skipped.
  - Exit 2 is "skipped" before the output is read: `zig build test`
    failing under ZIG_BUILD_ERROR_STYLE=minimal exits 2 (run, on a
    scratch build.zig), and so does any check script's argparse error.
  - About 18 checks run `{ref}` as their subject (RW-1's last line):
    without --ref-ladybug that is the oldest cached build.
  - Four of tools/*_fuzz_diff.py (a64, thumb, mips, x86) run their
    subprocesses with no timeout.
  *Fix:* a verdict per job (pass, fail, skip, and a case count) instead
  of exit 2 and regexes; a group is fail over skip over pass; zero cases
  is a failure, with a floor per arch suite; unknown `--only` names are
  an error; a nonzero exit on any skip (`--allow-skips` for a partial
  checkout); the subject binary named per check. Then the full gate
  again, and whatever it now reports goes here.

  *Done (2026-12-08).* Not the structured verdict file per job -- that
  needs every script changed, and is ST-11's -- but its rules, in
  percommit.py:
  - A skip is declared: exit 77 (`SKIP`) after saying why. The 70
    skips in tests/firmware and tools were moved to it; any other
    nonzero exit, exit 2 included, is a failure. Three exits 2 that were
    not skips are now failures: run.py's `zig build` failing,
    replay_check's and io_check's unknown names.
  - `verdict()` per job: a pass whose verdict line counts nothing ("0/0",
    "0 of 0") fails; determinism with no runs and snapshot with no
    restores fail. A check split into jobs reports its worst job, failed
    over skipped over passed, and names it; arch the same per suite.
  - run_arch.py checks `make`'s status and that every test with an
    expected UART was built (`expected_tests`), and fails on zero tests.
  - `--only` names are checked (exit 2 on one no check or group has);
    the gate exits 1 on a skip unless `--allow-skips`.
  - `{fast}`: the 18 checks that ran the reference build as their
    subject run a ReleaseFast build of the code under test,
    `--fast-ladybug` (the build itself with `--commit`); without one
    they skip. AGENTS.md's command gives it. With it, EX-6's armv8
    two-CPU consoles are gate checks: a64-smp-console and
    a64-smp-gicv3-console (armsr_armv8.py exits 77 without the image).
  - The five emulator runs in tools/{a64,thumb,mips,x86}_fuzz_diff.py
    have a 120 s timeout.
  Not done: partial skips inside a passing check (fuzz_boot_check with
  one target's images missing, snapshot's "not built in this ladybug,
  skipped" parts) still pass; ST-11's verdict file is where they get
  counted. Nor a floor on the corpus checks: BUG-3's coder ran trace,
  snapfile, reader, render, revcheck and snapshot in a worktree whose
  test programs were only partly built and got "69 ... 0 differ (of
  69)" -- a pass, where the main tree runs 123. They should fail below
  the corpus size (tracecheck.runs() counts what exists; a run whose
  image is missing should count as missing, not be dropped). *Done:*
  tests/firmware/trace_corpus.txt lists the 123 runs (126 since EX-7's
  proofreading, with t_lookup); the `corpus` check
  (`tracecheck.py --corpus`, in --quick too) fails when one is not built
  or a run exists unlisted, so a new run is added to the list with its
  change. Gate (Debug of this tree, its ReleaseFast as both the fast
  build and the reference: no emulator code changed): **0 failed, 0
  skipped**, 142 jobs, 1850 s wall -- after one correction found by that
  run: the first `verdict()` also demanded exit 0 where an area's
  SUMMARY reads the exit code itself (run-c, run-lua: run.py exits 1 on
  its known-permanent statuses), rerun with the fix. Both new armv8
  console checks pass on their first run.
- **BUG-2. A trace swallows `on_pc`** (src/emu/chain.zig:67
  `traceUsable`; run). `chain_quiet` (engine.zig:1349) lists `on_pc`,
  `traceUsable` does not, so once a caller is joined with a callee's
  entry the hook there no longer runs. `on_pc` is the machine file's
  `injections` (session.zig:636) and what the sanitizer and the shadow
  stack chain onto. A Thumb loop calling a function 300,000 times with
  an injection `r0=1` at its entry stops at `bkpt 0x01 pc=0x56`; with
  `--no-trace-opt` at `bkpt 0x00 pc=0x58`, which is right. tracejoin_check
  did not see it: no corpus image has an injection on a hot callee.
  Fix: the one line, a tracejoin case with an injection, and ST-10's
  single predicate. Beside it (read; impact not verified):
  `ir.trace.touches` (src/ir/trace.zig:144) does not count `.cmpxchg`
  (RISC-V's SC, x86, Xtensa), so a head whose only access is one that
  writes the tail's code or stops the run goes on into the tail.
  *Done (2026-12-08).* `traceUsable` refuses a trace while `on_pc` is
  set; `touches` counts `.cmpxchg`. Tests: tracejoin_check's new case
  `inject/hot-callee` (the Thumb loop above, built at run time on
  microbit.json with an injection at the callee, which must stop at
  `bkpt 0x00` with traces as without -- it read `bkpt 0x01` before);
  engine.zig "a pc hook inside a trace still runs at every entry of its
  block" (2 hook calls of 10 before); trace.zig "a compare-and-swap is an
  access a join tells the engine about". ST-10's predicate below.
- **BUG-3. Input that panics** where docs/json.md promises exit 1 or 3
  and an object, and image_formats.zig's header "never a panic". On a
  ReleaseFast build the same lines wrap or read out of bounds.
  - fdt.zig:54: `total - s_off` before the check of line 55. A 48-byte
    file with the FDT magic, version 16, off_dt_struct past the end:
    `inspect`, `emu`, `triage` (detect() tries every image). *Run.*
  - loader.zig:205 (and 170, 196, 201, 216, 221): the ELF symbol walk's
    unchecked `sh_offset + sh_size`. `emu --json`, `inspect --json`,
    `triage`. *Run.*
  - image_formats.zig:320 `gunzip` and emu/snapfile.zig:393: a truncated
    deflate stream panics inside Zig 0.16's std.compress.flate
    (Decompress.zig:540, 548), before the `catch`. A uImage with good
    CRCs and a cut payload (5 of 10 truncations), the FIT and Android
    gzip paths, a snapshot's MEM section: `inspect`, `snapshot info`,
    `emu --restore`. *Run.* Ours to work around (a wrapper that checks
    the stream's framing, or a pinned copy) and to report upstream.
  - image_formats.zig:547: a FIT `data-offset` of ff x 8. *Run.*
  - emu/snapdiff.zig:54: `snapshot info` on a region whose base + size
    wraps (snapfile.read saturates the same sum). *Run.*
  - emu/trace.zig:699-741: a second `arch` record resizes `state` but
    not the parked per-core buffers; `trace render --format tenet`
    indexes 4096 into 4. *Run.* Same function, on OOM only: `regions`
    and `state` freed, then freed again by deinit (read).
  - analysis/svd.zig: `@intCast` of `<size>` (347, 394, 434) and of an
    interrupt's `<value>` (404), `off + size` (402), `msb - lsb + 1`
    (511, 518); nested `<cluster>` with dim=1024 multiplies per level
    (a 582-byte file to 1.5 GB). `triage --svd`, `scaffold --svd`. *Run.*
  - analysis/identify.zig:278: `s.strong -= len` per mask run;
    overlapping runs in a `--sigs` file underflow. *Run.*
  - frontend/emu_debug.zig:499 (and 776-812), gdbstub.zig:738:
    `wt.addr + wt.len` unchecked. A GDB peer's `Z2,1,ffffffffffffffff`
    then `c` ends the emulator at the guest's next access; the
    debugger's `w` and `lw` likewise, and through gdb's `monitor`. *Run.*
  *Fix:* one bounds-checked cursor (core/snapshot.zig's `Reader` with a
  checked `take(off, len)`) for the ELF section walk, the FDT reader and
  FIT; one `overlaps(a, alen, b, blen)` with an inclusive end, lengths
  clamped where a watchpoint is made; checked arithmetic and a total
  expansion budget in the SVD reader; one `inflate()`. And a mutation
  test per parser in `zig build test` (the audit's 40-line snapshot
  mutator found the deflate panic in about 200 inputs; 1,560 mutated
  snapshots otherwise held, as did 24 hostile machine files and some 30
  malformed GDB packets).
  *Done (2026-12-08).* Every bullet, each first as a unit test with a
  crafted input that panicked in a Debug test binary, then the fix:
  - **One cursor**, src/core/cursor.zig: `Bytes(err)` with a checked
    `at(off, len)`, `int`, `structAt`, `cstr` and the sequential
    `take` (core/snapshot.zig's Reader is now a wrapper over it), and
    `entry(base, i, stride)` for table offsets. The FDT reader (header,
    tokens, properties, `withChosen`'s reservation block), the ELF symbol
    walk (section headers, string and symbol tables, the program headers'
    segment bytes) and FIT's `data-offset`/`data-position` read through
    it; svd.zig uses `entry` for `dim` offsets.
  - **One inflate()**, src/core/inflate.zig, used by image_formats'
    `gunzip` and snapfile's MEM section. The Zig 0.16 bug: Decompress's
    `tossBitsShort` (Decompress.zig:581) tests `bufferedLen()*8 +
    consumed_bits < n` where it means `-`, so near the end of a cut input
    it takes a symbol longer than what is left: `Reader.toss`'s assertion
    (from :548) or, a call later, `0*8 - consumed_bits` (:540). It is
    reached only when the input says EndOfStream with under four bytes
    buffered. The workaround: the inflater reads through a reader that
    serves the stream, then 4 zero bytes, then ReadFailed -- never
    EndOfStream -- and a stream that consumed any padding was cut short
    (`error.Corrupt`). A valid stream never reads past its end, so its
    output is unchanged. Chosen over validating the framing first (a
    second inflater) and a pinned copy of Decompress.zig (1,200 lines).
    For the upstream report: the one-character fix and the reproduction
    (a few KiB of gzip cut at every length) are in inflate.zig's header
    and tests.
  - snapdiff's region and page ends are printed in u65 (a region may end
    at 2^64; text unchanged otherwise). trace.zig's Reader frees the
    parked per-core states on a second `arch` record (a core switched to
    later starts from zeros, as the first switch does) and empties each
    buffer before allocating its replacement (no double free on OOM).
  - svd.zig: sizes and interrupt numbers that do not fit are the default
    (an interrupt past u32 is skipped); `off + size`, `msb - lsb + 1`,
    register ends, `dimIndex` ranges saturate; a `dim` address past 2^64
    drops that instance; a budget of 2^18 registers and cluster
    instances per device (`error.TooManyRegisters`).
  - identify.zig: a signature's strong bytes are its size minus the
    *union* of its mask runs (equal for the non-overlapping runs
    tools/sigs writes).
  - emu_debug.zig: `Watch.make` clamps a watchpoint's length to [1,
    2^64 - addr] where it is made (the `w`/`rw` command, gdb's Z2/Z3/Z4,
    and z looks up the clamped one); `overlaps(a, alen, b, blen)` with
    inclusive ends is the one range test (the watch hook, `lw`, the gdb
    stop reply's watchpoint); range ends print in u65.
  Mutation tests in `zig build test`, deterministic seeds, a few hundred
  mutants each, asserting no panic: fdt (v16 and v17 headers), the ELF
  symbol and program-header walks (32 and 64), gzip streams and FIT
  data offsets, inflate (gzip, zlib, raw), snapfile files, traces
  (render text/tenet, summarize; and every OOM point), SVD, `--sigs`
  files; `overlaps` against u128 arithmetic. With the fixes undone and
  the tests kept, every new crash test aborts (checked for snapfile,
  snapdiff, trace, identify, emu_debug; the rest by `zig test` of the
  file). Valid input unchanged: `--only formats,snapfile,reader,render,
  snapshot,gdbstub,memwatch,revcheck,identify,triage` (Debug against
  bddc64a's ReleaseFast) 0 failed, 0 skipped (gdbstub's own line says
  "9 passed, 0 failed, 2 skipped": two cases whose test ELF or machine
  this worktree's build did not have, which the gate does not count).
  Not done: src/frontend/capi.zig's `watchHook` (capi.zig:1412) has the
  same `wt.addr + wt.len` for `lb_watchpoint_add` -- not this item's
  files; it should take `emu_debug.overlaps` and clamp in
  `lb_watchpoint_add`. *Done after the merge:* it does both;
  tests/capi/test_capi.c `top_watchpoint` adds gdb's shape (from 1 for
  2^64 - 1 bytes) on a fresh machine and wants the first write -- an
  integer-overflow panic before, a watchpoint stop after.
- **BUG-4. The MCP server and the bindings** (python/ladybug).
  - `Hook.remove` (__init__.py:305) forgets the hook before the C call,
    which refuses from inside a hook (LB_ERR_REENTRANT, capi.zig:1083)
    and keeps the pointer: a hook that removes itself goes on firing,
    then calls a freed trampoline. *Run:* SIGSEGV.
  - mcp.py:2037 `handle` catches only `_RpcError`: a `tools/call` whose
    `name` is a list (TypeError at 2062), deeply nested JSON, a result
    json.dumps refuses -- no reply, exit 1, every machine and fork
    lost. *Run.*
  - `_export` (1692), which `keep` uses, persists the in-memory
    snapshots (a `goto` each) and then saves: a fork run to 35 is kept
    at its parent's snapshot, 10. *Run.* t_reload has the order right.
  - `h_compare` (1896): an exception other than ToolError after "run"
    went to every fork leaves their replies unread; each later call to
    a fork gets the previous one's answer. *Run* (`console_in: "€"`).
    A dead fork is never waited for (1615).
  - `t_open` (621) closes the open machine, its snapshots and
    breakpoints before building the new one: a machine file that does
    not parse costs the session. *Read.*
  - usbip.py:371: the emulator's stdout and stderr are pipes nobody
    reads during a session; past 64 KiB (`"unmapped": "log"`) it blocks.
    *Not verified.*
  *Fix:* Python-side state changes after the C call succeeds, and
  trampolines live as long as the machine; one `except Exception` at the
  top of handle (-32603), arguments checked against the declared
  inputSchema; ids on the fork pipe; build before close in open, reload
  and hle; save before any helper that moves the machine. The mcp check
  gains a case each.
  *Done (2026-12-08).* `Hook.remove` calls lb_hook_remove first and
  changes Python state only after it succeeds; the machine keeps every
  hook trampoline in `_trampolines` until lb_close (a refused remove from
  inside the hook raises `Reentrant` and the hook stays listed and
  called). mcp.py: `Server.handle` turns any exception into -32603 with
  the request's id and a JSON `internal_error` line on stderr, and
  encodes the reply there, so a result json.dumps refuses is that
  request's error; `tools/call` checks `name` is a string and the
  arguments against the tool's inputSchema (`check_args`: type, enum,
  required, additionalProperties, items; bounds stay the tools' own
  messages) with -32602; a line nested past the parser's depth
  (RecursionError) is -32700. `_export` saves before `_persist_memory`.
  Fork pipe calls carry an id the child echoes and `recv` skips replies
  to other ids; `h_compare` reads every fork's reply in a `finally` and
  records a non-ToolError from an in-process run as that row's error; a
  fork found dead is reaped (waitpid, SIGKILL if it lingers). open,
  reload and hle go through `Session._replace`, which builds the new
  machine before closing the old; a failed reload puts the old one back
  where it was (`hle` no longer reloads at reset after a failure). Not
  done: with a shared-object plugin the old machine is still closed
  first -- dlopen hands back the loaded copy, so an edited .so would not
  be read anew (docs/mcp.md says so). usbip.session writes the
  emulator's stdout/stderr to files in its work directory. Tests: python
  tests `test_a_hook_that_removes_itself_keeps_firing_safely`, six in
  test_mcp.py (malformed calls, open/reload/hle that fail, keep after a
  run, a compare cut short, a dead fork), `test_a_chatty_emulator_does_
  not_block_the_session` (a stand-in emulator writing 1 MiB to stderr);
  mcp_check's `robust` section runs each audit scenario on the server
  process. Found on the way: `run`'s and `console`'s `console_in`/`input`
  encode as latin-1 and a character outside it is a Python error, not a
  tool error saying so (now reported, not fatal).
  *Proofreading after the merge (2026-12-08).* `_replace` building the
  new machine before closing the old broke `open` and `reload` of any
  machine with a USB/IP server: a TCP or `@abstract` address cannot be
  bound twice (ListenFailed), and on a socket path the old machine's
  close unlinked the new one's socket (reload "ok", no client could
  connect). Fixed: a machine holding a host port (`"usbip"`, a packet
  port's `"socket"` or `"tap"`), old or new, is closed first, as with a
  `.so`; test_mcp.py `test_a_machine_holding_a_host_port_is_closed_before_its_successor`
  (failed before), and the proofreader's three-address reproduction now
  reloads and re-opens.
- **BUG-5. The Lua sandbox, the models, the sanitizer.**
  - lua_plugin.zig:631 opens the stock table library: `table.move({},
    1, 1<<40, 2)` loops in C with no VM instruction and no allocation,
    past the count hook, the memory cap and the stall watchdog. *Run:*
    still running at 15 s against a 2 s limit.
  - The `setmetatable` guard (833) looks at `__gc/__close/__mode` when
    called; set on the metatable afterwards they work. A weak table
    makes a model's state depend on the collector: snapshots and fuzz
    replays stop being exact. *Run.*
  - plugins/cmsdk_uart.lua:41, 64: with `"rx": "console"` STATE shows
    RX full whenever RXEN is on and DATA reads 0 from an empty console
    -- endless NULs; INTSTATUS's RX bit is never set. *Run.* (QEMU's
    cmsdk-apb-uart is the reference; the corpus runs it with rx off.)
  - plugins/lib/stm32.lua:790: USART `poll_rx` runs only from `read`, so
    firmware waiting for RXNE in WFI never wakes. *Not run.*
  - plugins/sp804.lua:54, 123, 31: one-shot expiry clears CONTROL.EN,
    writes are masked with 0xef, prescale 3 is /256. *From memory of
    QEMU's arm_timer.c: diff against it before changing anything.*
  - fuzz/sanitizer.zig:429: a realloc's old chunk is forgotten before
    `r == 0` is tested; after a failed realloc `free(old)` passes
    `base + redzone` to the guest's free. 356 with fuzz_abi.zig:107:
    `size + 2*redzone` truncated to the register -- `malloc(0xFFFFFFF0)`
    becomes `malloc(0x10)`, recorded as 4 GiB; calloc's `n *% sz`. Both
    give crashes that are the sanitizer's own. *Read.*
  - emu/io/netdev.zig:287: `restoreFrom` resets `next` and `last_at`
    only; with `"loopback": true` a frame queued late in one fuzz exec
    is pending in the next. *Read.* usbdev clears its queues.
  - Smaller, read: plugin.zig:403 returns a `save` slice shorter than
    its allocation; usbdev.zig:645 accepts an import for any bus ID
    (the comment says refused) and 581's `rbuf` has no bound;
    scaffold.zig:384 writes SVD names into Lua strings unescaped, and
    625's machine name is not made unique.
  *Fix:* the sandbox by allowlist (`_G`, `table`, `string` built from
  vetted functions, C-side loops bounded, metatable rules enforced where
  used); a shared console-RX helper in the model library (pending, and a
  host_poll tick, as ns16550 has) for cmsdk, stm32 and nrf; the
  sanitizer's table changed in `returned()` once the result is known;
  one `resetTransient()` every host port's restore calls; one quoting
  function in scaffold.

  *Done (2026-12-08).*
  - Sandbox (lua_plugin.zig `openSandbox`): each library is pruned to an
    explicit `keep` list (string loses `dump`; base keeps no
    load/dofile/loadfile/warn); the reasoning per function is in the doc
    comment. `charge()` bills C-side loop steps to the instruction budget
    (a remainder below one hook period carried): table.move/concat by
    their bounds (concat and unpack are handed explicit bounds so the
    original does not re-read `#t`), insert/remove ported from ltablib so
    `#t` is read once, sort per comparison through a wrapped comparator.
    `string.rep` of an empty result no longer makes 2^40 empty memcpys.
    Metatables: every table given to setmetatable gets a locked guard
    metatable whose `__newindex` refuses `__gc/__close/__mode`, `rawset`
    refuses them, and a metatable with a metatable of its own is refused
    (Lua reads `__gc` only at setmetatable; `__mode` every collection,
    `__close` at each `<close>`). Not done: inheritance through a chain of
    metatables is refused (no shipped plugin uses metatables at all), and
    a `self` table used as a metatable is no longer snapshot-copyable (it
    has the guard). Tests: "containment: C-side table loops are charged",
    "... cannot gain __gc, __close or __mode", "sandbox: the globals and
    libraries are exactly the allowlist", "sandbox: ordinary ... still
    works" (tests/plugins/lua/evil.lua 0x44-0x6c).
  - Found doing it: a restore of `self` (Deserializer.intoTable) cleared
    then refilled the table with the collector running; a collection
    between the two turned cleared keys dead, so the refill placed keys
    differently and `pairs` order and the next save's bytes depended on GC
    timing ("snapshots restore exactly" failed once the sandbox allocated
    more). The restore now runs with the GC stopped. `pairs` order after a
    key is deleted and re-added in ordinary model code still depends on GC
    timing (Lua's own behaviour, not ours to fix); and Lua's table.sort
    picks a random pivot (`l_randomizePivot`: clock() and time()) above
    100 elements, so a stateful comparator sees a different call order
    per run.
  - Console RX: plugins/lib/console_rx.lua (`keep`, `tick`), a host-poll
    timer that hands a byte to the model's own receive while its receiver
    can take one, running only while the new `dev:console_live()` holds
    (input waiting, or more can come), so a run without console input has
    no timer and its trace is unchanged. cmsdk_uart "console" is now
    QEMU's hw/char/cmsdk-apb-uart.c (11.1.1 fetched, and the 5.2 copy
    under ~/build/AFLplusplus/qemu_mode/qemuafl): one-byte rxbuf,
    STATE.RXFULL, INTSTATUS.RX with RXINTEN, an empty DATA read returns
    the last byte; "fuzz" is unchanged. stm32 USART keeps its read-time
    pull and gains the poll (RXNE wakes WFI); nrf UART gains it on timer
    key 1 and no longer stops RX for good at an empty console. Tests:
    lua_plugin.zig "cmsdk_uart rx console: ...", "... no console input has
    no poll timer", "stm32 USART: console input wakes ... WFI", "nrf UART:
    ...". Left as found (QEMU differs, corpus runs rx "none"): the model
    sets INTSTATUS.TX on every transmit and gates the IRQ lines by CTRL,
    where QEMU sets INTSTATUS.TX only with TXINTEN and drives the lines
    from INTSTATUS alone.
  - sp804 against QEMU 11.1.1's hw/timer/arm_timer.c (fetched) and the
    5.2 copy on this machine: all three audited points are real. A
    one-shot expiry no longer clears CONTROL.EN (a `stopped` flag instead,
    every other path as before), CONTROL is stored whole (no 0xef mask),
    prescale 3 divides by 1. No corpus trace runs sp804 (machines/
    versatilepb.json only, whose gate firmware does not program it).
    Further differences left as found: QEMU reloads the count from LOAD
    on every CONTROL write with EN set (the model continues from the
    current value unless it was stopped at zero); a LOAD write in
    free-running mode reloads 0xffff/0xffffffff, not the value; VALUE is
    not masked to 16 bits; ptimer's period is LOAD ticks, the model's
    LOAD + 1. Test: "sp804 as QEMU's arm_timer.c ...".
  - Sanitizer: a failed call changes no chunk (a failed realloc keeps the
    old one); a request whose `size + 2*redzone` passes the guest word, or
    a calloc whose n*sz overflows, asks the allocator for all-ones, which
    fails as the original would. Tests: "a failed realloc keeps the old
    chunk ...", "a size the redzones would wrap ...".
  - netdev and usbdev: `resetTransient()` from each restoreFrom. netdev
    drops its queue and `last`, not `sbuf` (a socket's partial frame is
    the stream's framing: dropping half a frame would read its rest as a
    length); usbdev's is its fuzz-only clear (a USB/IP client's URBs are
    the host's). usbdev refuses an import of another bus ID (status 1) and
    stops reading past MAX_RBUF. plugin.zig's save reallocates to what was
    written. scaffold: one `LuaText` formatter (string literals escaped,
    comment text kept on its line), and a stub's machine name made
    unique. Tests beside each.
  *Proofreading after the merge (2026-12-08), not acted on:* sp804's
  CONTROL write with EN set does not reload the count as QEMU's
  arm_timer_write does (ptimer_set_limit with reload) -- the coder listed
  it among the differences left; no gate run programs sp804, so it waits
  for a firmware that does, with a trace against QEMU. And restoring a
  Lua model with the collector stopped keeps the restore's garbage until
  it ends: a state close to `memory_limit` could be refused
  (RestoreRefused) where it restored before. Not run.
- **BUG-6. `--json` when the guest stops during boot** (main.zig:1109;
  run). `emuRun` returns before the JSON writer; cmdEmu's fallback
  prints the setup-failure form (`exit_code` 1, `error` "stop: ...", no
  `stop`, `retired` or `registers`), which docs/json.md keeps for exits
  2 and 3. By reading, `--mmio-report`, `--coverage` and `--trace-out`
  are not finalised on that path either. Fix: one way out of emuRun
  (ST-12).
  *Done (2026-12-08).* A stop in `s.boot()` is the run's stop: the start
  point, the round trip and the run are skipped, and everything after
  the run happens as for any other stop -- the stop line, `--json`'s
  run object (`retired` 0, `error` null), `--mmio-report`, `--coverage`
  and the binary trace's stop record (all three were never written;
  the trace ended without its stop). The text run's output is as it was
  (one `stop:` line, exit 1) unless one of those options asks for more.
  Test: agent_check.py `json` (a Cortex-M reset vector without the Thumb
  bit: the object, the three files, the text run's stop line; failed
  on cbd19c7). docs/json.md says it.
  *Proofreading (2026-12-09):* "as it was" holds for a plain run only.
  After a stop in the reset the setup that follows the boot still runs,
  so an option that fails there (a missing `--hle`/`--script`/`--svd`
  file, `--snapshot-at pc=` an unknown symbol, `--taint` without
  `--dataflow`) or a point never reached (`--snapshot-at insn=10
  --snapshot-out`) now ends the run with that error (exit 2 or 3, no
  `stop:` line; under `--json` the setup-failure form) where the old code
  printed the stop and exited 1; `--snapshot-at stop` writes a snapshot
  at 0 instructions. This is what any early stop does, so kept; docs/json.md
  says so. Not covered by BUG-6: `fuzz` (text or `--json`) on such an
  image still says "could not reach the fuzzing start point: BootFailed"
  and exits 3 with nothing on stdout, as before (the C API reports it
  through `lb_open`/`lb_reset`'s stop).
- **BUG-7. Smaller.**
  - Ownership handed over before the last fallible step, on OOM only
    (read): tbcache.zig:549 (`cache.put`, then a resize fails: the
    cache keeps a freed Tb), engine.zig:1064 (`tb.opt = ob`, then
    buildStops fails; `--defer` only) and 1022, tbcache.zig:291, 306
    (written pages forgotten). Build, then commit, each under
    `std.testing.checkAllAllocationFailures`.
  - ir/jit.zig:149: a patched jump is rel32 and `--jit-cache` accepts
    4096 MiB (cli.zig:600). Cap it at 2047.
  *Done (2026-12-08), these two bullets.* tbcache `lookup` reserves the
  scratch, the hash table's room and the page index before the cache
  takes the block (and tells `on_translate` after); `optimizeTb` builds
  the optimised form, its compact form and its epilogues aside and gives
  them to the Tb last (the 1064 and 1022 cases; an epilogue's writes and
  word masks are freed on failure too, which leaked); `buildStops` fills
  its table only whole, so `ensureStops` can retry; `joinTrace` frees the
  trace Tb whole when optimising or indexing it fails;
  `invalidateWritten` reserves the SMC counts and the dead lists before
  marking anything, and flushes the whole cache if that fails (the
  written pages are already taken from the address space). Test:
  engine.zig "a failed allocation leaves the block cache sound" under
  `checkAllAllocationFailures` (translate, optimise plain and deferred,
  join, invalidate two pages; it panicked on the old `lookup`).
  `--jit-cache` above 2047 is refused with its own message
  (`JitCacheTooLarge`), and `ir.jit.Cache.init` refuses more than
  `max_size` (a guard for any other caller); tests in cli.zig
  and jit.zig. The usage line in main.zig does not state the bound.
  - ci.py's finish: a pull request from a fork has a read-only token,
    the comment's POST is refused, exit 3 with every check passing; the
    comment it edits is any that holds the marker, whoever wrote it.
    *Not verified* -- RW-1's run of the Action on GitHub settles it.
    *Done (2026-12-08).* `ci.comment` (out of `finish`): an HTTP 403 on
    the comment is a warning on stderr, a line in the step summary and
    `comment.refused: 403` in result.json, and the exit code stays the
    checks'; any other failure is still exit 3. The comment edited must
    carry the marker and be the token's user's (`GET /user`) or, when
    the API will not say (an Actions token), a Bot's. docs/ci.md says how
    fork pull requests behave (and `pull_request_target`'s catch).
    Tests: test_ci.py (author choice, 403 against a network error) and
    ci_check's `post` (a person's comment quoting the marker left alone,
    the fake API refusing GET /user as GitHub does) and new `fork` case
    (writes refused: exit 0). Still unverified against GitHub itself:
    that is RW-1.
  - tools/setup.sh:90, 102: under `set -e` the "no wheel or tarball for
    this host" messages never print.
    *Done (2026-12-08).* `pick_wheel` and `pick_tarball` return 0 when
    they find nothing (their last `[[ -f ]] && ...` made the `$(...)`
    assignment fail and `set -e` exit first). Test:
    python/tests/test_setup_sh.py (an empty directory, a missing wheel, a
    missing tarball: exit 1 with the message).
  - `--console-input`, `--state-dump`, `--no-defer` and `--teleport`
    are parsed (cli.zig) and appear in no usage text or doc; main.zig:16
    still calls ladybug "a hypervisor".
    *Done (2026-12-08), with ST-13.* `--state-dump` and `--no-defer` have
    usage lines; `--console-input` (fuzz's) was in `fuzz --help` already
    and is now in docs/cli.md with every other option; `--teleport` is
    not an option -- cli.zig's tests use it as the unknown one, and it is
    refused. The first line says "a firmware emulator (and an x86 KVM
    hypervisor)", and `--jit-cache`'s line says "at most 2047". ST-13's
    tests keep the class closed: an option parsed and missing from the
    help or docs/*.md fails `zig build test`.

Looked at and found sound, so the next audit starts elsewhere: snapfile
parsing; the optimiser's folds against `evalScalar`; the JIT's inline ops
against the threaded form, link cutting and `TbRef` serials; the ctypes
signatures against ladybug.h; the Action's `run:` steps (inputs through
env, none through `${{ }}`); `require`'s siblings rule, bytecode loading,
hostio paths; restore then run giving an uninterrupted run's
`--state-hash`. Not looked at: the frontends' instruction semantics (the
gate's own ground), session.zig's reset between runs, timeline, snaptree,
most of capi.zig.

*BUG-2..5 merge gate (2026-12-08, Debug of 1848912's tree against the
ReleaseFast reference of bddc64a, its own ReleaseFast as {fast}):* 1
failed, 0 skipped -- snapshot's netduinoplus2 t_except restore came back
empty (RW-1's recurring empty restore, above; not reproducible alone or
under load). Everything else passes, 143 jobs: trace, trace-opt1,
trace-defer 123 of 123, corpus 123 of 123, tracejoin 124 (with
inject/hot-callee), jit 246, arch every suite full, mcp 28, fork 15,
every kernel fingerprint and QEMU console, the two new armv8 console
checks.

*ST-8, ST-9, BUG-6, ST-12, ST-13 merge gate (2026-12-09, Debug of
3c568de's tree against the ReleaseFast reference of cbd19c7, its own
ReleaseFast as {fast}):* 0 failed, 0 skipped. unit, gen-tables 7/7
(with capi-py), corpus 123 of 123, trace 123, snapshot 123 restore
exactly, tracejoin 124, jit 246, agent 17 (with the boot-stop case),
arch every suite full, every kernel fingerprint and QEMU console.

*ST-11, ST-14, ST-15 merge gate (2026-12-09, Debug of 6a93470's tree
against the ReleaseFast reference of cdfde4e's behaviour, its own
ReleaseFast as {fast}):* 0 failed, 0 skipped -- with the new `fmt` and
`proc` checks; corpus 123 of 123, trace 123, snapshot 123, tracejoin
124, jit 246, every fuzz and disas diff, every kernel fingerprint.

*DOC-1, RE-4 merge gate (2026-12-09, Debug of 6350021's tree against
the ReleaseFast reference of 52bec4c's behaviour):* 1 failed, 0 skipped
-- esp32-isa's t_smp, the fork's CCOUNT under load (RW-1, above); rerun
alone 4/4 on this build and the one before. Everything else passes:
corpus and trace 123, snapshot 123, library 21, agent_bench 18 (with
RE-4's first-round goals), fork 15, every disas diff.

*RE-5, RE-6, RE-7, RW-1 merge gate (2026-12-09, Debug of 4598830's
tree, the PL011 fix in, against the ReleaseFast reference of 820b482):*
0 failed, 0 skipped. corpus, trace and snapshot 123, library 29 (the
RP2040 examples), agent_bench 21, agent_bench_long 9, model-draft 28,
esp32-isa 4/4 under the gate's load.

**Structure (ST-8..15), what the audit found repeated.** As M31's: no
behaviour change, every trace, snapshot and fingerprint the same against
a ReleaseFast build of the code before. The first five are small and
each closes a class of the bugs above; the rest when their files are
next changed.
- **ST-8. The C API in one place.** 55 `lb_*` functions and 5 structs
  are written by hand in capi.zig, include/ladybug.h and
  python/ladybug/_capi.py. The plugin header and the KVM ABI each have
  a `@cImport` verifier; ladybug.h has none (tests/capi links by name
  and cannot see a wrong type). Add capi_abi_verify, and generate or
  check _capi.py from the header in the gate's gen-tables check.

  *Done (2026-12-08).* `src/capi_abi_verify.zig`, in `zig build test`
  beside the plugin verifier: `@cImport`s ladybug.h and, at compile
  time, holds the set of `export fn`s equal to the header's `lb_*`
  functions, each one's parameter count, parameter and return types,
  the five structs (size, align, each field's name, offset and type,
  through the console and hook callbacks), the four enums' values
  against their `LB_*` constants, and `LB_API_VERSION`. Every mismatch
  is listed in one compile error. The exports are not `pub`, so no other
  file can name them: their signatures are read from capi.zig's source
  (`export fn` at a line's start; `sources` lists the files, so an
  export moved to another file needs adding there -- the check then
  says "declared in ladybug.h, not exported") and each type in them is
  resolved by the compiler as a builtin or a `pub` decl of capi.zig.
  Making the exports `pub` would let it take them by name; left to after
  the runs restructuring that owns capi.zig. Proved able to fail: with
  ladybug.h edited (lb_run_to's max_insns `uint32_t`, lb_stop's
  `is_fault` `long`, lb_hook_options' `reads` `long`, lb_dataflow_end
  replaced by a new `lb_new_thing`, LB_HOOK_STOP 6) and capi.zig's
  lb_breakpoint_add taking a `u32`, the build failed listing all six
  (and the structs reached through them); restored after.
  `_capi.py` is checked rather than generated (its library search, the
  version-2/3 optional declarations and the Python names read better by
  hand): `tests/firmware/capi_py_check.py`, run by gen-tables as
  `capi-py`, parses the header (the C it uses; anything else is a
  failure), runs `_declare` against a recorder and compares every
  function's restype/argtypes, every Structure's fields (`from` is
  `from_pc`) and every `LB_*` constant; on LP64 `c_size_t` and
  `c_uint64` are one class, so those two cannot be told apart. Proved on
  scratch copies: a wrong argtype, a wrong field type, a callback's
  wrong argument, a missing declaration, a wrong constant, a header
  function _capi.py lacks -- each reported, exit 1. Mismatches found:
  none between capi.zig and the header; one in _capi.py,
  `LB_API_VERSION = 2` against the header's 3 (unused by the bindings;
  its docstring said everything was declared against version 2 though
  version 3's functions are) -- now 3. No behaviour change.
  *Proofreading (2026-12-09), two leniencies, neither hiding a mismatch
  today:* capi_abi_verify.zig:177 lets any 32-bit Zig integer match a C
  `unsigned` whatever its sign (the header has no plain `unsigned`;
  enums are checked value by value), and `usize` matches `uint64_t` on a
  64-bit host; capi_py_check.py cannot see a `size_t`/`uint64_t` swap
  (shown: lb_mem_read's two swapped in a copy of the header, still
  "agree") and checks only the `LB_*` constants _capi.py defines.
- **ST-9. Core snapshot code derived.** The seven cores each list their
  state three times (the struct, save, restore: a/cpu.zig:340-432,
  riscv/cpu.zig:447-492, mips/cpu.zig:230-267, ...). A comptime field
  copy with a per-core `afterRestore`, and a comptime test that every
  `Cpu` field is in `Core` or in a named not-state list. `Core`'s layout
  unchanged, so the snapshots are.
  *Done (2026-12-08).* src/emu/snapcopy.zig: `Copy(Cpu, Core, spec)`
  copies each `Core` field to and from the `Cpu` field of its name and
  type; `spec.custom` names the `Core` fields the core's `saveCustom`
  and `afterRestore` handle (A's VIC and GIC bytes, A64's GIC, x86's
  fw_cfg and chipset state, Xtensa's SoC), and `afterRestore` runs after
  the copy for what is derived (caches flushed, `stop`/`redirect`
  cleared, flags re-derived) -- each core's former restore tail,
  unchanged. `check` fails the build, naming every offender, unless
  each `Cpu` field is in `Core` or in `spec.not_state` (each entry
  commented with why: configuration, a cache, an engine poll, a flag
  raised and consumed inside one block), no name is stale, and each
  plain `Core` field has a `Cpu` field of its type. It runs wherever
  `saveCore`/`restoreCore` is compiled and in a test per core ("Core:
  every Cpu field is in the snapshot or named as not state"); the
  helper's own test is in snapcopy.zig. No `Core` declaration changed:
  layout hashes and snapshot bytes are the reference build's: against a
  ReleaseFast build of cbd19c7, unit, corpus (123), trace, determinism,
  snapshot, snapfile, snaptree, revcheck, mcp, fork and arch pass on
  Debug; snapboot (8 identical) and eight kernel fingerprints (Malta
  both orders, RV32, RV64, x86, Xtensa, A64 secure chain, A32 SMP) on
  ReleaseFast. Classifying found:
  - **A64 `excl_hi` is guest state not in `Core`** (a real bug, not
    fixed: it changes `Core`'s layout and hash). LDXP keeps its second
    doubleword there for STXP's compare (`hExclHiCheck`); a snapshot
    between the two restores the monitor armed but `excl_hi` as the
    restoring core had it, so the STXP fails where the uninterrupted run
    succeeds. Test: a64/cpu.zig "snapshot: excl_hi ... fails the STXP"
    (uninterrupted w4 = 0; restored w4 = 1; restored plus `excl_hi` w4 =
    0) -- it pins today's behaviour and flips when `Core` gains the
    field. The fix is one `excl_hi: u64` in A64's `Core` and dropping it
    from the not-state list; it moves `core_layout`, so old A64
    snapshots are refused: a decision for the format's owner.
    *Fixed (2026-12-08, by the orchestrator):* `excl_hi: u64` is in A64's
    `Core` and off the not-state list; the test now wants w4 = 0 after
    the restore. A64's `Core` layout hash changes with it, so A64
    snapshots written before are refused as written by another layout
    (no file in the tree is one; nothing re-recorded).
  - MIPS `eret_clock` (the clock after an ERET, read by the next
    `beforeBlock`) looked like one, but a budget stop comes after that
    boundary's `beforeBlock` (`resume_at = after_before`), which forgets
    it: no snapshot holds one (test: mips/cpu.zig "snapshot: eret_clock
    is forgotten ..."). A run that ends at the block's end before the
    next `beforeBlock` (input exhausted) could still lose it; not shown.
  - RISC-V `qtlb` (the model of QEMU's softmmu TLB that decides when
    `gpa_fault` is cleared) is flushed by a restore, as before, as QEMU's
    loadvm flushes its TLB; an uninterrupted run keeps it. A difference
    in htval/mtval2 after a restore would need a TLB hit on an access
    that still faults; not shown, left as it was.
  - Xtensa `Cpu.yielded` is never read or written (the yield is
    `regs.yield_due`): dead, listed as not state; remove when the file is
    next changed.
- **ST-10. One predicate for who must see a boundary.** `chain_quiet`,
  `traceUsable`, `needsExact` and `ir.trace.touches` are four lists kept
  by hand (BUG-2 is one of them missing an entry); and five cores mirror
  `beforeBlock` in `quietBoundary` under a comment asking for "the same
  tests, in the same order" (mips/cpu.zig:582 and 612, riscv/cpu.zig:1115
  and 1156) -- one `pendingWork(now)` per core that both come from.
  Trace-critical: alone, behind the full gate.
  *Done (2026-12-08).* Engine: `watchers(any_insn_hook)` is the one list
  of what wants every instruction boundary (tracing and the retire
  observer, taint, cmplog, breakpoints, the debugger; an `on_insn` hook
  at all when asked) and every block boundary (coverage, the block hook,
  the pc hook, `stop_at`); `needsExact` (with the per-block hook test,
  the budget and the exact-time deadline), `traceUsable` (with the
  device and core deadlines) and `chain_quiet` (with the MMIO models,
  which only the loop's per-block inference needs) read it. Cores:
  mips, riscv and x86 have one `pendingWork(now)`; `quietBoundary` is
  its negation (noting the time), and `beforeBlock` returns at once,
  having noted the time, when it is false -- so a test missing from it
  is missed on every run, where the gate sees it, rather than only where
  machine code chains. (Each was checked to be a no-op path in the old
  `beforeBlock` under the same conditions.) Not done, and why: the
  ARM A and A64 `quietBoundary` answer a narrower question, valid only
  at a direct exit (an interrupt cannot have become deliverable there,
  since MSR, CPS and exception returns end their block otherwise), and
  do not test the IRQ/FIQ lines or `wfe_due` at all, so `beforeBlock`
  cannot return early on them without changing what it does after an
  `exit_tb`; they keep their own test. The ARM M, Xtensa cores have no
  `quietBoundary` (they do not chain). `ir.trace.touches` is not the
  same question (which IR ops could reach a device or code tracking, not
  what is attached to the run) and stays its own list, with BUG-2's
  `.cmpxchg`. Finding, not fixed: ARM A's and A64's `beforeBlock` clear
  a passed `wfe_due` even while awake, which a chained boundary does not
  (`quietBoundary` does not test it, and `quietUntil` drops a passed
  one), so a core woken early from WFE that then runs chained past the
  deadline still holds it; a later WFE with no event stream (which does
  not set `wfe_due` anew) would then see it at its next boundary and
  wake at once, where the loop alone would have cleared it. By reading,
  not run. No trace, snapshot or fingerprint moved (checks in the
  commit).
- **ST-11. The gate's process runner.** 43 scripts in tests/firmware
  make 141 direct subprocess calls, about 20 with their own `run`;
  agent_check, hle_check, library_check and agent_trial_check carry
  the same `run` and `jrun`; qemu_oracle.py is used by the oracle
  scripts only. One helper (the timeout, the kill, BUG-1's verdict),
  the six tools/*_fuzz_diff.py (3.6k lines, each its own image writer,
  runner and compare loop) and the disas diffs on a shared harness so a
  new ISA's fuzzer is its generator.
  *Done (2026-12-09).* `tests/firmware/proc.py`: `run` (subprocess.run
  under `timeout -s KILL`, captured, or to files/handles; `raises=True`
  for the callers that reported subprocess's TimeoutExpired as a
  timeout), `call`/`jcall` and `ladybug`/`ladybug_json` (the old
  `run`/`jrun`), `popen` (a watchdog that SIGKILLs the process itself,
  so `p.kill()` still reaches it), `split_trace` (an `emu --trace`'s
  pc= lines to a callback, the rest kept, stdout read beside it), and
  `SKIP`/`skip(why)` (BUG-1's exit 77). Every subprocess in
  tests/firmware/*.py goes through it -- the ~20 private runners are
  gone (agent, hle, library, agent_trial, ghidra, io, package,
  fuzz_boot, fuzz's) and the ~45 calls with no timeout have one
  (snapshot_check's `emu`, tracecheck's `run_one`, fastmem, instr,
  replay, the readers, render, drcov, memwatch, soak, bench.py's builds
  and runs, the builds and `--help` probes); qemu_oracle.py keeps its
  own deadline loop, percommit.py's `run_job` is unchanged. 39
  `print(...); return 77` became `return proc.skip(...)` and 8 bare
  ones `proc.SKIP`, output identical. Its test is the gate's new `proc` check (`proc.py
  --self-test`: capture, the kill at the timeout for run/popen/
  split_trace, raises, decoding, JSON, both pipes drained, 77).
  `tools/fuzzdiff.py` (machine file, image writer, `emu_trace`, the
  compare-by-address loop, `Tally`, `unicorn_campaign`) carries
  a32/a64/thumb_fuzz_diff.py, now an instruction generator, a unicorn
  stepper and an `Isa` table each; `tools/disasdiff.py` (`listing`,
  `parse`, the five-way `Tally`) carries the a64, mips, riscv and x86
  disas diffs. Same output and exit status before and after, byte for
  byte, at fixed seeds: thumb (seed 1 v7m, 7 v6m, 3 --fp, 5 v8m), a64
  (1; 2 --mem; 3 --fp; 4 --simd; 5 --crypto), a32 (1; 2 --thumb; 1
  --max), x86 fuzz (1; 3 --mem --mode 16; 2 --sse), mips fuzz (1; 2
  --mips16; 4 --mem --branch), riscv fuzz (1; --oracle qemu --fp,
  --trap, --hyp), every disas diff at the gate's arguments.
  Not done: mips, riscv and x86_fuzz_diff.py keep their own compare
  loops (lockstep against unicorn, QEMU trace files, MIPS16 layouts --
  not the address-matched loop the ARM three share) and only their
  runner moved to proc (with a timeout where riscv's unicorn path had
  none); xtensa_disas_diff.py (objdump, line-by-line) likewise. The
  scripts under tests/firmware/{linux,mips,arch,x86,io}/ are not
  converted (not this item's files). Nor BUG-1's structured verdict
  file: proc gives the skip, not a per-case count.
  Found: thumb_fuzz_diff.py --fp --seed 3 --programs 30 has one program
  differing, `vcvt.f32.u32 s14, s14, #9` one ulp from unicorn's
  (4aa2ff96 against 4aa2ff97; the same before this change; no gate
  check runs --fp; not investigated -- unicorn's QEMU or ours).
  *Proofreading (2026-12-09):* clean; two low notes, not acted on.
  tracecheck's split_trace, trace_render_check and trace_reader_check
  ignore the exit code as before, so a run the new watchdog kills shows
  as a trace mismatch, not "timed out" (still a failure; before it hung).
  instr_check's drcov run now has 600 s against a 150 s estimate on
  Debug: about 4x headroom under a loaded gate.
- **ST-12. One run composition.** main.zig's `emuRun` (803-1504) wires
  the trace tee, coverage, profile, snapshots, HLE, scripts and gdb
  around Session.create; capi.zig:527 builds a parallel stack, and
  fuzz_cli.zig:83 and triage.zig (953, 1519) again. One composition in
  src/frontend/ with one exit path (BUG-6), which is also ST-1's "main's
  dispatch" left undone.
  *Done (2026-12-08).* `src/frontend/emu_run.zig` (`ladybug.emu_run`):
  `command` (parse, `--json`'s wrapper), `run`, and `Run` -- every part
  emuRun built is a field (set up in `setup`, in the old order), the
  run's three ways (plain, debugger, GDB stub) are `go`, and `finish` is
  the one way out of a stop; `deinit` takes down what `setup` got to,
  in the old defers' order. The `hle_live` global is gone (the run holds
  it). main.zig keeps the dispatch and the KVM commands (`run`, `info`,
  `snapshot`, `kvmcheck`) and calls `emu_run.command`; 820 lines left it.
  Shared with the other runs: `readSnapshot` and `startPcKnown` (fuzz_cli,
  the same messages), `addMarkers` (fuzz_cli), `coverageModules` and
  `coverageHook` (capi's `lb_coverage`: it had its own copy of both), and
  `loadSvd` (capi's `lb_report_enable`, the same messages). capi.zig
  regions changed: `lb_coverage`, `lb_report_enable`, its two coverage
  callbacks removed, one import. Not shared, and why: triage.zig's
  session (953) is a static lift with every output discarded and no run
  (the 1519 one is a test); fuzz_cli's sanitizer setup keeps its own
  `Extras` (it shares the calling convention with `--cmplog`); the C
  API's run (`lb_run` and its hooks) is a driven session, not a
  composition to share. The rest of "main's dispatch" (disas, trace,
  snapshot, info, kvmcheck, run) stays in main.zig: each is one function
  over the library and moving them is renames only, left for ST-14 (the
  KVM ones go to src/kvm/ there). No behaviour change: text and JSON
  byte for byte, every trace against cbd19c7's reference. Gate (Debug
  against cbd19c7's ReleaseFast, -j 4): corpus 123/123; trace,
  trace-opt1, trace-defer, snapshot, snapfile, reader, render, revcheck
  122 of 122; tracejoin 124, jit 246; determinism, instr, replay,
  memwatch, gdbstub 11, formats, hazard, run-c, run-lua, fuzz 17,
  fuzz-boot 3, fuzz-bugs 16, agent 17, mcp 28, hle 19, identify 34,
  triage 17, analysis 23, fork 15, python 148, arch every suite: 0
  failed, 0 skipped.
- **ST-13. Options from a table.** cli.zig's parseEmu, parseFuzz,
  parseDisas and parseRun are if-chains (94 string compares), the usage
  a 250-line literal in main.zig; nothing ties them or the docs
  together (BUG-7's four options). A table per subcommand that gives
  the parser, the help (text unchanged) and a docs check.
  *Done (2026-12-08).* cli.zig: `emu_table`, `fuzz_table`,
  `disas_table`, `run_table`, each row an option's spellings, whether it
  takes a value, its setter (most from `Set`: a switch, a string, a
  number, a list) and its usage lines; `take` is the parser's one loop,
  `helpText` the help. `parseEmu`/`parseFuzz`/`parseDisas`/`parseRun`
  keep their positional and cross-option rules (and `run`'s `-` as an
  image), so every error and diagnostic is the one it was. `disas
  --arch`'s words are a table too. main.zig's usage is its command list
  plus `cli.options_usage`; `fuzz --help` is `cli.fuzz_usage`. Both
  texts are byte for byte the old ones (diffed against cbd19c7's
  binary) but for BUG-7's lines (below) and `disas --json`, which the
  help never listed. Tests in cli.zig: every name a table parses is in
  its help, and in docs/*.md (read at test time; the new docs/cli.md is
  the page that lists them all, with where each is said in full); the
  tables parse as the chains did (`-d`, `--jit`/`--no-jit`, `--no-defer`,
  the disas words, `run`'s `-`). The other commands' few options
  (`trace`, `kvmcheck`, `info`, scaffold's, triage's, ...) are not in
  tables: their parsers are small and in their own files. Gate (Debug
  against cbd19c7's ReleaseFast, -j 4): corpus 123/123; trace,
  trace-defer, snapshot, render, revcheck 123 of 123; tracejoin 124, jit
  246; instr, replay, gdbstub 11, formats, fuzz 17, fuzz-boot 3,
  fuzz-bugs 16, agent 17, mcp 28, hle 19, analysis 23, fork 15, python
  148, a64-disas, x86-disas: 0 failed, 0 skipped.
- **ST-14. The KVM half under its own name.** core/{machine, snapshot,
  devices, mem}.zig, core/devices/, arch/x86_64.zig and
  frontend/debugger.zig (about 4k lines) are M1-M4's hypervisor behind
  the emulator's general names (the emulator's machine is
  machine_file.zig and emu/system.zig, its snapshot emu/snapfile.zig).
  To src/kvm/, renames only; main.zig, core/x86_kvm.zig and
  x86/kvm_state.zig are all that touch it.
  *Done (2026-12-09).* `git mv` to src/kvm/: machine.zig, snapshot.zig,
  devices.zig, devices/{serial,debug,signal}.zig, mem.zig and
  x86_64.zig; only their imports changed. Three users outside the list
  above: core/loader.zig (`Image.loadInto(*GuestMemory)`, called only by
  kvm/machine.zig; the type now comes from kvm/mem.zig), frontend/cli.zig
  (`run`'s options are kvm/x86_64.zig's `CpuMode`, `BootLayout`,
  watchpoints) and tests/guest.zig (through root.zig's names, which are
  unchanged: `ladybug.machine`, `.snapshot`, `.devices`, `.mem`,
  `.arch`). frontend/debugger.zig is not the KVM's alone: emu_debug and
  the GDB stub use its parser, `Target`, `replOn`, `execute` and
  `EMU_HELP`, so it stays; its KVM part (`MachineTarget`, `repl`, the
  snap/restore helpers, ~170 lines) moved verbatim to
  src/kvm/debugger.zig (`ladybug.kvm_debugger`). `HELP` (the KVM REPL's
  list) stays beside the parser and its test. main.zig's KVM commands
  moved verbatim to src/frontend/kvm_cli.zig (`ladybug.kvm_cli`):
  `cmdRun` (now given the usage text, as `emu_run.command` is),
  `cmdInfo`, `cmdKvmcheck`, `kvmOnly`, `reportDevices`,
  `explainMachineError`, and the KVM half of `snapshot FILE`
  (`cmdSnapshotKvm`; `snapshot info/diff` of an emulator snapshot stay in
  main.zig's `cmdSnapshot`). frontend/ rather than kvm/: they parse
  options and write `--json`, and src/kvm/ stays the library.
  core/x86_kvm.zig (KVM to the interpreter) stays in core/. Help, usage,
  `run`/`info`/`kvmcheck`/`snapshot` diagnostics and `run -i` byte for
  byte cdfde4e's (diffed). AGENTS.md's layout and README.md's file list
  updated. Gate (Debug against cdfde4e's ReleaseFast, -j 4): unit;
  corpus 123/123; trace 123 of 123; x86-kvm 11/11; arch x86 14/14;
  x86-seabios; x86-disas; x86-fuzz, -mem, -32, -16, -sse, -sse-mem;
  gdbstub 11; package; python 148: 0 failed, 0 skipped.
- **ST-15. Smaller.** A comptime mixin for what every cpu.zig repeats
  (`stop`, `redirect`, `sleeping`, `takeStop`, `resyncClock`, ...: 69
  trivial contract functions over seven files, the timebase mapping in
  each frontend.zig), with ST-7's splits. `zig fmt --check` clean (21
  files fail today, not the three M31 named) in one formatting-only
  commit, then a gate check. `-Dfrontends=` for developer builds
  (session.zig instantiates the engine for 11 frontends), if a
  measurement says the edit-compile loop gains.
  *Done, the mixin (2026-12-09).* src/emu/cpumixin.zig: `Mixin(Cpu)`
  holds the functions every core wrote the same way, and a core names
  each it takes (`const mix = emu.cpumixin.Mixin(Cpu); pub const
  takeStop = mix.takeStop;` -- Zig 0.16 has no `usingnamespace`), so
  the declarations, their names and signatures are the contract's as
  before and contract.zig is unchanged. 149 definitions over the seven
  cores became aliases: `takeStop`, `redirected`, `takeTbFlush`,
  `takeRemap`, `takeYield`, `exceptionTimed`, `stateBytes`,
  `trapUnalignedPtr`, `exitRequestPtr`, `monitorPtr`, `lastRetiredPtr`,
  `helpers` (each core's `helper_table` is now `pub` for it),
  `setClockHook`, `exactTime`, `resyncClock`, `isSleeping` (a bool
  `sleeping` or an enum's `!= .awake`, chosen at compile time),
  `sleepStop`, `hasQueuedWork`, `traceFlags`, `writeTrace` (the core's
  `formatTrace` with its `traceFlags`, 0 without), `saveCore`,
  `restoreCore`, and the helpers' private `from`, `stopWith`,
  `syncClock`, `hClockSync`. A script checked each removed body against
  the mixin's before folding it; a core-specific doc comment (what QEMU
  counts in `exceptionTimed`, what flushes in `takeTbFlush`) stays on
  the alias. Kept, because they differ: M's `resyncClock` (also
  re-anchors the trigger) and `sleepStop` (fault loop, halt or WFI), A's
  `sleepStop` (halt vs WFI/WFE); MIPS's and Xtensa's `traceFlags` (always
  0); Xtensa's `exactTime` and `syncClock` (its configuration is
  `opts`); RISC-V's, Xtensa's and x86's `hClockSync` (never calls the
  hook). Not folded though alike: `regSink`/`irqSink` and
  `clockSyncHelper` (they name file-private `regSet`, `irqLine`,
  `HelperId`, as many lines to pass in as to keep; RISC-V's and Xtensa's
  `irqSink` differ anyway), MIPS's and x86's `quietBoundary` (calls a
  private `pendingWork`), M's and A's `hWfi` (an instruction's helper).
  The timebase: `emu.cpumixin.timed(Config, desc.timebase, .{...})` in
  each frontend sets whichever of `tick_ns`, `count_hz`, `boot_ticks`,
  `exact_time` the configuration has; without a timebase the
  configuration's defaults, which are the values the frontends wrote
  (RISC-V's `time_hz` renamed `count_hz` for it; x86's `tsc_boot` stays
  explicit -- x86/kvm_state.zig reads it -- and its `exact_time` defaults
  true as before). Net -537 lines in src/arch (cpu.zig -517, frontends
  -20) for 220 of mixin plus 170 of its tests. Tests: cpumixin.zig
  "Mixin: ..." (each function on a stand-in core, and its signatures
  through `contract.cpuProblems`) and "timed: ..."; contract.zig's
  "every shipped frontend meets the contract" unchanged. No behaviour
  change, against a ReleaseFast build of cdfde4e: unit, corpus (123),
  trace, trace-opt1, trace-defer, determinism, snapshot, snapfile,
  revcheck, tracejoin, jit, fork and arch pass on Debug; on ReleaseFast
  the kernel fingerprints malta, riscv (RV32), x86, xtensa, a64-secure
  and a32-smp agree. Not done: `-Dfrontends=` (no measurement taken) and
  the `zig fmt` commit (the orchestrator's).
  *`zig fmt` done (2026-12-09, by the orchestrator, after ST-11/14/15
  merged):* 28 files (none generated) in one formatting-only commit; a
  gate check `fmt` (`zig fmt --check src build.zig`, in the quick tier)
  keeps it, shown failing on an unformatted line. `-Dfrontends=` not
  measured, not done.
- *Not now:* one contract for the built-in SoC and interrupt-controller
  devices (Xtensa has a `Soc` object, RISC-V keeps ACLINT, PLIC and the
  ESP32-C3's matrix in `Cpu`, x86 registers 20 port devices from
  cpu.zig, ARM stores the GIC as bytes in `Core`). Moving state out of
  `Core` changes the layout hashes: a snapshot version of its own, with
  ST-7's riscv/cpu.zig split.

**Reach (RE-4..7), RE-3's not-done.**
- **RE-4. Scaffold's first round, and the two refusals.**
  - Scaffold wires every library model of the part's family on the first
    round, or with `--triage` the ones the static device map names,
    instead of only the devices the run reached (the RP2040 took six
    rounds, one stuck poll each). A model no access reaches costs
    nothing at run time; the machine file says which were wired by
    reach and which by family, so a reader can prune.
  - `ladybug disas` of an ELF prints its symbols as labels (and
    `--json` carries them); both round-a agents wanted to find a
    function.
  - `"cpu": "cortex-m4f"`, `"cortex-m7f"` and the vendor names are
    accepted as the cores they are, the canonical name in `--json`.
  Judged by the agent bench: the RP2040 and nRF52840 tasks again, rounds
  to the console against RE-3's (six; scaffold, run, scaffold, run).

  *Done (2026-12-09).* Three commits, each with its tests; the agent
  bench itself (tokens) not run -- the effect shown without agents below.
  - *Scaffold's first round.* A new machine (no `--machine`) of a known
    family gets every instance of every library model of the family, at
    its base with the manifest's interrupt and args (the manifest's
    first where two claim an address: an nRF52's TWIM before TWI);
    `--triage` runs triage's static device map in-process and wires only
    the instances a touched register falls in; `--reached-only` is the
    old first round (memory only). Each peripheral in machine.json has
    `"wired": "reach" | "family" | "triage"` (ignored by loading, like
    `comment`; docs/machine-file.md), and scaffold's JSON a per-plugin
    `wired` (still `ladybug.scaffold/1`). Found on the way: "costs
    nothing" was false for the USB and Ethernet controllers -- nrf_usbd,
    stm32_otg, stm32_eth, lan9118 poll their host port every 2000-20000
    instructions from create, touched or not: the nRF52's USBD made the
    bench's Zephyr run 3.5 times slower (7.1 s against 2.0 s for 20M
    instructions). The manifest marks them `idle_cost` and the first
    round leaves them out unless triage says the code touches them (a
    report that sees them wires them). Measured (ReleaseFast, the bench
    images' first-round machines against the same machine with only the
    devices the run touched, --mmio-stats; the binary trace's records
    hashed with each mem record's region index read as the region's
    name, since the arch record's map lists the extra devices by design):
    Zephyr, 21 wired / 8 touched: 3M-instruction trace identical, 20M
    instructions in 2.036 s against 2.035 s (median of 7); RP2040, 22 /
    12: 40M-instruction trace identical, 100M in 0.417 s against 0.418
    s. Rounds to the goal (agent_bench_check's scaffold loop, the
    RP2040's ROM file given as its note says): Zephyr 2 -> 1 (the first
    round now has CLOCK, UARTE0, RTC1, GPIOTE, NVMC, PPI, UICR, GPIO --
    RE-3's round 2 -- plus 13 never touched), RP2040 6 -> 1 (RESETS, SIO,
    CLOCKS, XOSC, WATCHDOG, TBMAN, both PLLs, IO/PADS_BANK0, UART0, TIMER,
    which RE-3's reach loop added over rounds 2-6); each reaches `tick 3
    at 300 ms` at the same instruction as before (29,174; 37,565,132).
    library_check's five targets from the family's first round: PLC, CNC,
    G474, FE310 in 1 round (the reach loop: 3, 3, 4, 4), MicroPython in
    2 (6). Tests: scaffold.zig "a new machine gets every library model
    of its family, or with --triage the ones its code touches";
    agent_bench (both RE-3 goals on round 1), library (a family row per
    target). The checks that test the reach loop itself (agent's PLC,
    agent_trial's first poll, hle, library's stub/library loops, fork's
    stalling machine) now scaffold `--reached-only`.
  - *disas labels.* An ELF's symbols as objdump-style `ADDR <name>:`
    lines before the first instruction at or past each (Thumb bit aside,
    `$t`/`$d`/`.L` left out); `--json` objects get `label` (still
    `ladybug.disas/1`); `--no-labels`. Instruction lines unchanged, a
    label line never has their `ADDR:` form, so the *-disas diffs (flat
    files) and readers of instruction lines are unaffected. Tests:
    disas_labels.zig's two, agent_json's, cli's. The C API's
    `lb_disas_json` gives `label: null` (not done: symbols there).
  - *CPU names.* machine_file.zig's `cpu_aliases`: `cortex-m4f/m7f/
    m33f/m55f`, an SVD's `CM4`..., and parts by prefix (STM32 families,
    nRF51/52/53/91, RP2040/RP2350, SAMD21/51, LM3S, LPC11/17/55, GD32,
    i.MX RT10xx) become the core's own name at parse (M profile only),
    so `--json`, traces and snapshots name the core; an FPU-less part
    (nRF52805/810/811, STM32WL) also gets `"fpu": "none"`. An unknown
    name is still refused, the message listing these too. Test:
    machine_file.zig "a core named with its FPU, by an SVD or by the
    part is the core".
- **RE-5. A bench task that measures the MCP loop.** No agent has used
  an MCP tool in a bench run: the boots take seconds, so a round is
  cheap. Add a task where a round is expensive -- a long boot (a Linux
  or Zephyr image, minutes to the stall) with the fault past a
  snapshot, so `snapshot`, `fork`, `reload` and `reverse` are the short
  way -- and score rounds and wall time with and without the server.
  If agents still do not reach for it, that is the finding: write down
  what they did instead and what the tools would have to offer.

  *Done (2026-12-09).* The task, `linux-riscv32-spi` (tests/agent-bench/
  tasks.json, `"long": true`): the riscv32 Linux 6.12 of
  firmware/build_riscv32.sh under OpenSBI on QEMU's RISC-V virt, whose
  device tree (tests/agent-bench/inputs/linux-riscv32-spi/board.dts) adds a
  SiFive SPI controller (FU540's, 0x10050000, PLIC 12, a 100 MHz fixed
  clock) with a W25Q128 on CS 0 and two fixed partitions. No Zephyr or
  Linux image in firmware/images takes minutes on ReleaseFast (the riscv32
  boot to its login prompt is 600 M instructions, 10 s; OpenWrt armv8's
  13 s), so the board's command line does what a slow real boot does:
  `memtest=17` (the kernel's full early memory test, 370 M instructions a
  pattern) and `initramfs_async=0`. The start machine (machines/
  riscv-virt-linux.json with that tree) runs 6,829 M instructions, 2-3
  minutes, and oopses at `sifive_spi_probe+0x100` (the CSDEF read, an
  unmapped fault), then panics; the goal, `0x000000100000-0x000001000000 :
  "config"`, comes 7 M instructions after the probe with a working model.
  The steps a wrong model meets on the way, each at the same point: no
  CSDEF bit -> "Could not auto probe CS lines"; no RXWM -> the driver
  spins on IP forever (its poll has no timeout; 50 MHz polls); a wrong ID
  -> "unrecognized JEDEC id bytes"; a flash under 16 MiB -> the partition
  truncated, another line. The reference is a hand-written
  `sifive_spi.lua` with its own flash (tests/agent-bench/reference/).
  - run.py: a task's `start` directory is copied into the agent's out/
    (paths leaving it made absolute, so no prompt names tests/), the
    prompt says so; the stream parser counts `snapshots_saved`,
    `restores` and `rounds_from_snapshot` on both sides (MCP snapshot,
    fork, reload with its state; CLI `--snapshot-out`, `--restore`), and
    sums time and turns over a session resumed after a background command
    (one `result` a turn; it took the last turn's alone before, so a
    resumed run read 0.0 min) with the answer the last that says GOAL.
  - Checks without agents: the new gate check `agent_bench_long`
    (tests/firmware/agent_bench_long_check.py, on `{fast}`): the start
    copy stalls at `epc : sifive_spi_probe+0x100` after at least 6 G
    instructions; the scripted solution (the copy plus the reference's
    device, as an agent's last edit) reaches the goal from reset under
    score.py at 6,836,439,442; and the MCP loop on it -- open, run to
    `loop: module loaded` (6,827,800,167, 122 s), snapshot, add the model,
    `reload`, run -- reaches the goal in 8.6 M instructions, 0.4 s. 9 of 9.
    `agent_bench` skips long tasks' scoring (Debug would take hours) and
    adds two checks: the start copy in every dry-run prompt's out/ with its
    paths resolving, and the parser on a resumed stream with snapshots and
    restores (fixtures/stream-resumed.jsonl). 21 of 21.
    Gate (`--only agent_bench,agent_bench_long,mcp,fork,python,corpus`,
    Debug of this tree, its ReleaseFast as `{fast}`): 0 failed, 0 skipped
    (agent_bench_long 314 s).

  *The runs* (run.py, `--repeat 3 --jobs 3`, both arms at once, ReleaseFast
  of 43c454e, claude-opus-5-5, Claude Code 2.1.340; wall is run.py's,
  agent the session's own time; tests/agent-bench/results/re5-2026-12-09/
  has both results.json with a summary of each transcript):

  | Arm | Run | Success | Rounds | From a snapshot | Saved/restored | MCP tools | Tool calls | Wall | Agent | Cost |
  |---|---|---|---|---|---|---|---|---|---|---|
  | mcp | 1 | yes | 1 | 0 | 0/0 | none | 10 | 15.4 min | 13.3 min | $0.67 |
  | mcp | 2 | yes | 1 | 0 | 0/0 | none | 9 | 3.9 min | 3.9 min | $0.63 |
  | mcp | 3 | yes | 1 | 0 | 0/0 | none | 8 | 2.9 min | 2.9 min | $0.54 |
  | cli | 1 | yes | 1 | 0 | 0/0 | - | 14 | 3.9 min | 3.2 min | $0.73 |
  | cli | 2 | yes | 1 | 0 | 0/0 | - | 10 | 2.0 min | 2.0 min | $0.58 |
  | cli | 3 | yes | 1 | 0 | 0/0 | - | 9 | 1.8 min | 1.8 min | $0.57 |

  mcp 1's time is a wait of its own: `while pgrep -f 'emu -M
  out/machine.json'` matched its own shell and looped for about 10
  minutes after the run had ended (the goal already reached), until the
  loop was killed by hand. Without it the arms are alike: 2-4 minutes,
  of which the one boot is 1-2.5.

  *The finding: still no MCP, because there was nothing to iterate.* All
  six did the same: read the skill (the MCP agents its MCP section too),
  the start machine and the tree's SPI node; found no SiFive SPI in the
  library but busdev.lua's SPI NOR; wrote a 90-113-line sifive_spi.lua in
  one go from the FU540 manual and Linux's spi-sifive.c as they know them
  (every pitfall above handled before the first run); copied busdev.lua
  beside it; ran the whole boot once from reset; reached the goal. None
  ran the start machine to see the stall -- the task said where it was.
  A long boot makes a round expensive, but an agent that needs one round
  never pays for a second, and a snapshot only saves the rounds after the
  first: with one round the CLI and MCP loops are the same loop. What
  they did instead of snapshots was to make the one run cheap to wait
  for (`--end-output` on the goal, a raised Bash timeout, a background
  run).
  What the tools would have to offer, so the next task can measure them:
  - a device the agent cannot write from memory -- a vendor block with
    no public manual or driver source (the kernel's driver is in the
    image only as machine code, so its protocol is read from a stall's
    disassembly, run by run), or a known one used in a way the docs do
    not say; then the rounds come at the stall, and `snapshot` plus
    `reload` (0.4 s a round here against 2-3 minutes) is the short way;
  - a fault whose cause is far from where it shows (a value written
    early, read wrong late): `reverse`'s `last_write` from the stall
    against re-running with prints;
  - candidates to compare (two plausible register layouts): `fork` and
    `compare` from the snapshot.
  Each of these needs the stall seen first: the prompt should say only
  what a person rehosting it would know (the tree, the part), not where
  the boot stops. Not done here: the runs were the protocol's three per
  arm; a second task of that kind is for whoever next measures the loop
  (FT-8's "after RE-5": the answer is that agents use the server when a
  task needs several rounds at one late point, which no bench task does
  yet).
  - Found on the way (AGENTS.md, outside this item): its list of the
    corpus's prerequisites misses `make -C tests/firmware` (the
    tests/<board> runs), `make -C tests/firmware/mips ENDIAN=el` and
    `make -C tests/firmware/arch/v8m CPU=m23`: a worktree built as it
    says has 70 of the corpus's 123 runs, and `corpus` fails.
- **RE-6. The library's gaps on the two bench parts.** RP2040: core 1
  (the SIO FIFO and the launch protocol), XIP/SSI with boot2 actually
  running, DMA, then PIO (the state machines as programs, not a stub)
  and USB device. nRF: the PPI to twim/spim/usbd and to a stub,
  channels 20-31 (the fixed ones). Each checked as the library's models
  are: a pinned SDK example to its console, QEMU's or the vendor
  fork's where one models the part, the recorded board's otherwise.
  - *Core 1 and boot2 (2026-12-09).* Both cores start in the B2 boot
    ROM (the family's `"machine"`: `cpus` 2, `vector_table` 0): the
    ROM parks core 1 in wait_for_vector and core 0 boots the flash
    through IO_QSPI and the SSI model (03h read, CRC, boot2's quad EBh
    XIP). Core 1 started at the app's vector table ran crt0's
    hold_non_core0_in_bootrom on core 0's initial SP and corrupted its
    stack, so a scaffolded RP2040 first round now boots through the
    ROM: RE-4's recorded instruction counts for the bench image move.
    Checked by pico-examples' multicore_runner and multicore_fifo_irqs
    (firmware/build_library.sh, library_check.py). hello_multicore is
    not one: its core 0 reaches `_exit`'s bkpt before core 1 prints.
  - *Found (2026-12-09): RE-3's RP2040 TIMER had INTR/INTE/INTF/INTS at
    0x30-0x3c*, 4 bytes early (INTR is 0x34 ... INTS 0x40): an alarm's
    INTR clear landed on INTE. The bench's FreeRTOS reached its ticks by
    accident; multicore_fifo_irqs re-entered the alarm handler for ever
    in sleep_ms. Fixed with core 1 (guest-visible: the bench image's
    console is the same, its instruction counts are not).
  - *Two M-profile cores change `Cpu.Core`* (`event_reg`, `yielded`, a
    `wfe` sleep), and the M profile's snapshot layout hash with it: an
    M-profile snapshot file of an older build is refused. One core's
    lifting is unchanged (WFE and SEV stay NOPs there): trace 123 of
    123 identical against 820b482.
  - *DMA, PIO, USB (2026-12-09).* The DMA's twelve channels (aliases,
    chaining, rings, IRQ_QUIET, the sniffer) move data at once between
    memory and rp2040.lua's own devices; the PIO's state machines run
    their programs, caught up to the clock on an access and by a timer
    while one is not stalled; USBCTRL (rp2040_usb.lua) is a device
    controller on the USB port, as nrf_usbd.lua is. Checked by
    pico-examples' hello_dma, dma/control_blocks, dma/sniff_crc,
    pio/addition, pio/spi/spi_loopback and usb/device/dev_lowlevel (the
    last enumerated over USB/IP and echoing through its bulk endpoints),
    pinned in firmware/build_library.sh. USBCTRL polls its port only
    once the firmware connects, so it has no `idle_cost`: the bench's
    FreeRTOS image ran 1e9 instructions in 15.03 s with it wired and
    14.94 s without (three runs each, ReleaseFast). The family's map
    lost its `usb_dpram` RAM region, which the model now is.
  - *Left:* the DMA reaches only rp2040.lua's devices (a device of
    another script, the USB DPRAM among them, reads 0); the PIO's pins
    are the PIO's own (no GPIO function select, pads, other drivers);
    USBCTRL has no double buffering, so TinyUSB's dcd_rp2040 (which the
    SDK's stdio_usb uses) is unchecked -- it needs TinyUSB pinned, the
    SDK tarball has no submodules.
  - *Left: the nRF part.* The PPI to twim/spim/usbd and to a stub, and
    channels 20-31, are not done. The design: twim/spim are nrf.lua's
    bus models, outside the PPI only because they are not in DEVS and
    their bus_fire does not call ppi_event; usbd is another script
    (nrf_usbd.lua), reachable in one Lua state if nrf.lua exports it
    through `require "nrf_usbd"` with an event hook (the manifest then
    names nrf.lua); a stub is another script with no way in -- a task
    to it needs a host write through the address space (a
    `dev:bus_write`, which the DMA above wants as well), and a stub
    raises no events of its own. Channels 20-31 are fixed EEP/TEP pairs
    (the nRF52840 PS's table: TIMER0 COMPARE and RTC0 COMPARE[0] to
    RADIO TXEN/RXEN/DISABLE and TIMER0 CLEAR/START, RADIO's events to
    AAR, CCM and TIMER0 CAPTURE), mostly naming the RADIO, which is a
    stub. No pinned SDK example exercising these was found: Zephyr's
    drivers use the PPI for the UARTE (done) and nRF52832 errata only;
    the check would be a Zephyr test or nrfx sample built by a new
    firmware/build_*.sh.
  - *Done (2026-12-09), the RP2040 part:* core 1, XIP/SSI with boot2,
    DMA, PIO and the USB device, one commit each, each checked by a
    pinned pico-examples image to its console in library_check.py (nine
    examples; the gate's `library` check). Two M-profile cores in the
    engine (`cpus` on arm-m), `dev:core()` for Lua models, and the
    family's `"machine"` keys in the manifest came with core 1. The nRF
    part is left, as above.
  *Proofreading (2026-12-09), not yet acted on:* single-core M runs
  unchanged (16 arch images and three 3M-instruction firmware traces
  identical to the base's), two-core RP2040 snapshots exact at 17 points.
  Open: (1) the event register is set only by SEV -- an exception return
  and the other wake-up events also set it (ARMv7-M's WFE), and SEVONPEND
  is not modelled, so a `while (!cond) __wfe();` whose IRQ lands between
  the check and the WFE sleeps where hardware falls through (read, not
  reproduced; cpu.zig hYield/exceptionReturn); (2) TIMER INTR and the
  UART's ICR are not in a `w1c` table, so a CLR-alias write clears
  nothing (the SDK writes them directly); (3) rp2040_usb.lua is
  aligned32, so a narrow write to SIE_STATUS/BUFF_STATUS clears every
  pending bit where hardware replicates the byte; (4) the DMA reaches the
  SIO, which on the RP2040 is on the cores' IOPORT only; (5) a stop asleep
  in WFE reports the pc after it (WFI's is its own); (6) rp2040_usb.lua's
  header still says idle_cost.
  *(2), (3), (4), (6) fixed (2026-12-09, the orchestrator):* TIMER INTR
  and UART ICR in `w1c`; rp2040_usb.lua drops aligned32 and takes narrow
  accesses itself (a register write replicated across the word, the DPRAM
  merging bytes); the SIO off the DMA's bus (its accesses read 0); the
  header says no idle cost. Checked only by library 29, agent_bench 21,
  agent_trial 7 and io 7 still passing -- no SDK path makes the narrow or
  aliased writes, so no test shows the difference. (1) and (5) went to
  EX-7, with the M-profile core.
- **RE-7. `ladybug model` beyond replay.** RE-2's draft replays what it
  cannot explain. Recognise, from a recording alone: a countdown a
  write loads (the I2C NBYTES, its TXIS/TC/STOPF then derived, not
  keyed by the writes); a free-running counter sampled on a write (the
  nRF TIMER's CAPTURE into CC, read 15,984 times in the reference
  recording); a compare timer's delay as a function of the value
  written; `--t-scale` for a recorder's own time unit; the interrupt
  number off the M profile. Judged by model_check.py on the existing
  recordings: lines of replay left in each draft, before and after.
  *Done (2026-12-09).* python/ladybug/modelgen.py infers, per window and
  beyond RE-2's per-register rules, each kept only when the draft then
  replays fewer recorded values and still answers every recorded read
  (`infer(..., beyond=False)` is RE-2's draft, the "before" below):
  a *countdown* a write loads (an 8-bit field; one to three event keys
  that occur exactly that many times between loads; the event leaving it
  at zero keyed `KEY/0`, split by the rest of the loading value) -- the
  G474 I2C1's NBYTES with r:0x24/w:0x28, its ISR now `status` with no bit
  replayed, a transfer of a length never recorded answered right; a
  *timer* the registers *capture* (reads after a write giving
  `((t - base) // period) & mask` exactly; started by the write its base
  falls on) -- the nRF TIMER's CAPTURE[2] into CC[2]; a *compare*
  interrupt (raised when the timer reaches the value last written or
  captured in one of `regs`; the timer from captures or fitted to the
  entries; taken only if, run over the recording, it gives every entry
  and lowers no raise before its entry, else RE-2's per-occurrence
  delays), tried only where no one delay is a rule; *event flags* the
  compare sets (EVENTS_COMPARE[n]); `--t-scale F` (hwtrace.scale_time,
  "N/D" exact); off the M profile the *source* a handler claims from
  the interrupt controller (a read in its range, or written back to the
  same address before the next exception: a PLIC's claim/complete) keys
  the interrupt as (exception, source), and behind a PLIC the machine's
  `irq` is the source; recordings without exception returns (RISC-V) end
  a handler at the next entry. The Lua runtime (CD, TIMER, captures,
  flags, compare scheduling) and the Python Sim changed together.
  Tests: python/tests/test_modelgen.py (`test_countdown_a_write_loads`,
  `test_counter_sampled_on_a_write`,
  `test_compare_delay_from_the_value_written` -- with a recording one
  entry short rejected --, `test_interrupt_source_off_the_m_profile`,
  `test_t_scale`); model_check.py: replay left before/after per draft,
  every own-recording draft must give the hand run exactly (new: in
  every row, not only the gate's), RE-7 assertions for I2C1, both
  TIMERs and a RISC-V target (`rv-plic`, t_plic.elf on riscv-virt-bare).
  model_check.py --table (Debug), replay left as recorded values / Lua
  lines of the draft, every draft run exact on its own recording (47 of
  47 checks):

  | Target, device | RE-2 | RE-7 | RE-7's kinds |
  |---|---|---|---|
  | G474 bus app, I2C1 | 192 / 186 | 80 / 62 | countdown; ISR status; RXDR's bytes and CR2 bit 25 replayed |
  | G474 bus app, SPI1 | 952 / 911 | 952 / 911 | unchanged (DR data, SR FIFO level) |
  | G474 bus app / trial, RCC | 5 / 11 | 5 / 11 | unchanged |
  | MicroPython to `>>> `, TIMER1 | 3 / 9 | 3 / 9 | two capture reads: too few to fit |
  | MicroPython to `>>> `, RNG | 6 / 12 | 6 / 12 | random bytes |
  | MicroPython 3M, TIMER0 | 4797 / 2014 | 0 / 0 | timer started by w:0x0; capture+rw, flag; exc 24 compare on CC2/CC3 |
  | MicroPython 3M, TIMER1 | 8726 / 3875 | 0 / 0 | capture (15,984 reads), flag; exc 25 compare on CC0/CC3 |
  | RISC-V t_plic, UART0 | 0 / 0 | 0 / 0 | exception 0x8000000b, source 10 -> irq 10 |
  | every other device of the five targets | 0 / 0 | 0 / 0 | |

  Not done: an SPI FIFO's level (moved by the access size: SPI1's SR
  stays replayed); a register a write to another resets (CR2 cleared by
  CR1's PE=0: the bit 25 replay); a level interrupt the core takes late
  -- `rv-plic` parts at access 342 for the draft and replay.lua alike
  (t_plic reads the PLIC's pending bit while the hart masks THRE, and a
  draft times an interrupt by its entries), so its row checks the source
  and irq and that the draft is no worse than replay.lua, not exactness;
  the ESP32 interrupt matrix's source and a GIC's (the JSON gives the
  claimed `source`, `machine_irq` only behind a PLIC); MCP
  `model_from_log` has no `t_scale` argument yet (python/ladybug/mcp.py
  not this item's).

**Run for real (RW-1), what was built and only read.** One item, each
line a finding or a pass:
- The GitHub Action on GitHub: a scratch firmware repository with a
  push and a pull request (bdiff against the base, the comment, the
  step summary). Its `uses:` wiring has only been read. Needs the
  user's go-ahead: it creates a repository and runs on their account.
- The aarch64-linux and macOS release builds executed (qemu-user or an
  arm64 container for Linux; macOS needs hardware or a hosted runner
  -- the Action's run can carry it), the Docker image for arm64 and
  with `WITH_ESP=1` built.
- `usbip attach` through the kernel's vhci-hcd (needs root and the
  module: the user's call; documented, never run).
- The `qemu-m:lm3s6965evb` diff of the bdiff app, which hung past 100 s
  for 5000 instructions: why (the app polls a UART QEMU never feeds),
  and `diff` given input or a limit so it reports instead of hanging.
- snapshot's netduinoplus2 t_it restore that came back empty once
  under gate 67's load: the restore alone in a loop under the same
  load (`-j` as the gate's), to make it a timeout with a number or a
  fault with a cause.
  *Again (2026-12-08, the gate after BUG-2..5 merged): t_except this
  time*, "restored trace (0 lines) ... state None retired=None ...
  stop ''" -- the restored run ended before printing anything. Alone
  10 of 10 exact; three whole snapshot checks side by side 369 of 369.
  No timeout in snapshot_check's runs, so not a kill. The check now
  appends the restored run's exit code and last log lines when it has no
  state, so the next one names its cause.
- esp32-isa's t_smp under the gate's load (2026-12-09, the RE-4 merge
  gate; seen once before, M24's gate): first difference at line 723 of
  200,000, `rsr.ccount a9` -- the fork read 0xe7, ladybug 0x3d09df. Kept
  traces of a passing run have 0x3d09df on both sides, and the check
  alone passed 4/4 on this build and the one before: the oracle moved,
  not ladybug. The fork under -icount still lets host timing reach
  CCOUNT on a two-core run (§7's host races). To do: the fork run with
  `-icount ...,sleep=off` or a fixed align if that pins it; else
  t_smp's CCOUNT reads masked out of the comparison with why.
- a64-smp-console as a gate check (EX-6 left it by hand: the `{ref}`
  checks judge the code under test only against a ReleaseFast build of
  the same commit). Settle `{ref}` for all of them -- the gate builds or
  is given a same-commit ReleaseFast for those checks -- and add it.

*Done (2026-12-09), each line:*
- *The Action on GitHub*: not run -- the user declined for now (it
  creates a repository on their account). Its `uses:` wiring is still
  only read.
- *`usbip attach`*: not run -- declined (root and vhci-hcd). Documented,
  never run.
- *aarch64-linux release*: **pass**, executed under qemu-user 11.1.1
  (`qemu-aarch64 -L` an arm64 Debian bookworm's files, pulled with
  `docker pull --platform linux/arm64` and exported; no binfmt_misc for
  arm64 on this host, so no arm64 container): `release.py build
  --targets linux-aarch64`, then version and hello; all 132 arch-suite
  programs traced byte-identical to the x86-64 build (300,000
  instructions at most each; the test boards' C plugins cross-built with
  `zig cc -target aarch64-linux-gnu.2.28`, as an x86 .so cannot load);
  the wheel into an arm64 Python 3.12, its bindings running hello; the
  tarball's `ladybug mcp` with that Python opening and running a machine.
  Not on arm64 hardware. *macOS*: cannot be run here (no macOS machine
  or hosted runner); still only cross-compiled and link-checked.
- *Docker image, `WITH_ESP=1`*: **two findings, fixed**, then built and
  every smoke test passed (3.9 GB). tools/docker/build.sh was committed
  without its executable bit, so docs/packaging.md's command and
  `setup.sh --docker` failed with `Permission denied`
  (python/tests/test_setup_sh.py now checks the scripts' modes); the
  ESP step's QEMU configure needed `pkgconf` (meson found no glib-2.0)
  and `diffutils` (QEMU's meson wants `diff`), now installed with it.
  *arm64 image*: cannot be built as written -- Arch Linux has no arm64
  image or archive -- and not here (an arm64 RUN needs binfmt_misc,
  i.e. root). Another base (Debian, QEMU 11.1.1 from source) is its own
  item.
- *The bdiff app's `qemu-m:lm3s6965evb` diff*: **cause found, fixed**.
  Not the UART as such: oracle_qemu.py runs QEMU until its done marker
  (`DONE ...`) or its timeout and cuts the log to --max-insns only
  afterwards; the diff passed its own timeout (900 s) through, so a
  program that never prints the marker -- the app waits for commands --
  ran QEMU, logging every instruction, for the whole timeout, and the
  log then took minutes to parse (105 s for 5000 instructions with a
  60 s timeout). diff.py now streams the qemu-m reference itself
  (oracle_qemu.py's log, parser and line) and stops QEMU at --max-insns,
  the done marker, 10 s of quiet log (a WFI nothing wakes) or the
  timeout, reporting what it traced and `reference.stop`; `--console-in`
  feeds both sides' UART (emu --console-in, QEMU's chardev input-path).
  The app: 5000 instructions in 0.4 s, no difference. Streamed and
  whole-log traces agree on the lm3s6965evb programs but t_except, whose
  SysTick varies from run to run in either (QEMU without -icount).
  Tests: python/tests/test_diff.py (stops at max-insns not the clock; a
  time limit reports; the app; console input), red before (179 s, 4
  failed), green after (14 s).
- *snapshot's empty restores*: **cause found, fixed**. The gate's
  instr-bench check runs bench.py, which rebuilds
  tests/firmware/plugins/build/*.so against each build's include/ while
  the gate runs; the bytes differ from the prerequisite build's (gcc
  records the -I path, `include` against `/abs/include`, in the debug
  info), and a restore refuses a plugin whose hash moved: "plugin
  liblbt_stm32.so differs from the snapshot's", exit 3, nothing traced
  -- the gate's "restored trace (0 lines) ... stop ''" exactly,
  reproduced by hand with bench.build_plugins between take and restore.
  CPU load alone never did it (3,836 restores beside 10 busy loops and 6
  copies). The runs now use a private copy of tests/firmware/machines
  and plugins; a new `isolation` case rewrites a scratch tree's plugin
  between take and restore (refused on the scratch tree, naming the
  plugin; exact on the private copy).
- *esp32-isa's t_smp*: **cause found; the fork reruns, not masked**. The
  fork's lines differ only in CCOUNT, by the 100 ms (4,000,000 cycles)
  of the eFuse read the APP_CPU's reset starts: that reset is QEMU's
  reset request, carried out by the main loop, which under -icount
  sleep=off also warps the clock to the next deadline when it finds
  every vCPU idle -- before the reset or not, by host scheduling. 1 fork
  run in ~20 alone, ~1 in 9 beside 10 busy loops. No -icount option pins
  it: align=off changes nothing, align=on needs sleep=on, and sleep=on
  makes CCOUNT the host's (every one of 130 runs another value). So
  esp32_isa.py reruns the fork (4 runs at most) when the first
  difference is one address register short of ladybug's by the warp
  (+-64 cycles) and nothing else, and says so; a self-test of that rule
  runs first. A ladybug regression still fails.
- *Findings, not fixed*: bench.build_plugins should write reproducible
  bytes (`-I` absolute, or no -g, or `-ffile-prefix-map`) and skip an
  unchanged library, since any snapshot pair across a rebuild can meet
  the refusal above. plugins/uart.lua's PL011 never sets FR.RXFF: QEMU
  with the FIFO off sets it when a byte is held, so the bdiff app with
  console input parts from QEMU at its first FR read (instruction 57,
  0x80 against 0xc0) -- `ladybug diff --console-in` reports it. A Debug
  `emu` of the bdiff app with console input takes ~10 s at its final
  `b .` before stopping `halt` (not looked into). *RXFF fixed (2026-12-09, the
  orchestrator):* FR is computed in one place (`flags`), RXFF set for a
  held byte with the FIFO off; python/tests/test_diff.py
  `test_console_input_agrees_with_qemu` (failed at 57 before) agrees for
  20,000 instructions. With the FIFO on RXFF needs 16 held bytes and the
  host says only whether input waits: still clear there (not exact past
  16 bytes). Trace, snapshot, bdiff, io, ci unchanged.
- *Gates*: `--only snapshot,esp32-isa,esp32s3-isa,bdiff,package,python,
  corpus,trace -j 4` (Debug against the ReleaseFast reference of
  820b482, which is also {fast}: no Zig source changed): 0 failed, 0
  skipped; corpus 123 of 123, trace 123 identical, snapshot 123 restore
  exactly, package, bdiff, python 153 passed, esp32-isa 4/4, esp32s3-isa
  6/6. Under load, `--only snapshot,esp32-isa -j 4` three times, each
  beside 10 busy loops: 0 failed, 0 skipped each time (snapshot 123
  restore exactly with `isolation: ok`, t_smp ok; none of the three
  needed the fork's rerun, which at ~1 in 9 is no surprise).

**Speed (SP-6), retargeted.** "Every Linux boot at 3x QEMU" was missed by
SP-3, SP-4 and SP-5, and SP-5's last experiments measured no gain; at or
under 3x are armv7, the armv8 boots, xtensa and the ESP boards, the rest
3.2-5x. The target is dropped as a milestone's exit condition; the bench
table stays and a regression is still a failure. What is taken up is
speed where ladybug is used:
1. *Measure first.* The lift's share of translation time on the secure
   chain and arm64-kvm (SP-5 item 4 was designed without it), and what
   an arm64 host runs today: the compact interpreter against QEMU on
   the same boots.
2. *An AArch64 JIT backend.* The JIT is x86-64 code, so every arm64
   build (the macOS release, the arm64 Docker image) interprets. The
   same compact form and step calls, a second emitter behind the one
   interface, direct chaining and patched jumps as SP-4/SP-5 made them;
   W^X as macOS requires (MAP_JIT, pthread_jit_write_protect). Exact by
   the same rule: a trace under the JIT is the interpreter's. Checked
   on Linux/arm64 under emulation by the whole gate, on hardware when
   RW-1 has a runner.
3. *One host thread per core, non-exact* (SP-5 item 5), behind an
   option (`"schedule": "threads"`, ST-3's policy), exact the default
   and the gate's. For fuzzing and rehosting on multi-core guests. What
   the cores share made thread-safe or owned by one thread: code-page
   tracking and `peer_written`, the devices and the plugin host (Lua on
   one thread, behind a lock), the interrupt controllers, the exclusive
   monitor as a host cmpxchg, the kicks. Judged by the two-core boots
   to a shell (console content, not timestamps) and their wall time
   against one core's.
4. *Translations cached on disk* (SP-5 item 4) only if 1 says the lift
   is the larger part: the lifted IR keyed by the code bytes' hash, the
   mode and the frontend's version.
Not taken up: the register allocator for a block's temps (SP-5 item 3;
the read-caching experiment found nothing to gain in reloads, and no
profile since argues for the stores).
*SP-6 item 2 proofreading (2026-12-09):* no defect in the emitter or the
W^X code -- I-cache maintenance after every code write (a link/unlink
writes only the literal pool past `br x16`), the per-engine data-only
patch, the macOS MAP_JIT/write-protect order (unrun), AAPCS64 (x18
unused, SP 16-aligned at every `blr`), ~70 hand encodings checked with
llvm-mc, logical immediates exhaustively. The jit-a64 check had three
gaps, fixed (the orchestrator): a run not built, or an --only matching
none, passed with 0 runs (now a failure); it counted patched links, not
runs through them (now required: 212,331 on the corpus); its docstring
said the traced runs used the JIT, which a traced run never enters.
Left: a block refused for an out-of-range branch is re-emitted every
--jit-after runs (wasted work, jit.zig:163). *Merge gate (Debug of
8b3c11a's tree against 28b4853's ReleaseFast):* 0 failed, 0 skipped;
jit 252, jit-a64 126 (rerun with the fixed check: 126, 14,925 compiled,
529,631 chained, 503 patched, 212,331 through them).

*SP-6 item 3 merge gate (Debug of 68a43e6's tree against 1879f30's
ReleaseFast):* 0 failed, 0 skipped. *Proofreading:* the exact schedule
untouched (every new path behind a null/false test, a few branches per
block boundary and slow-path access, none per instruction); no deadlock
(one recursive mutex, queued remote work, the futex wait drops it), no
lost wakeup, every thread joined on the first stop, no cache freed
under another core. Threads mode's refusal was incomplete, a follow-up
in hand: --script/--hle (and C API insn) hooks ran unlocked on both
threads -- two cores in one lua_State, a crash 3 of 3; C API traces
interleaved; the MMIO tools, the sanitizer and watchpoints attached
after the per-core views were copied, silently dead; --state-hash,
--coverage, --record-input, taint, dataflow, profile, lb_step and
breakpoints accepted; the snapshot refusal named a peripheral; the stop
recorded the first core to notice it, not the causing one; perhaps an
AMO to MMIO reads the device twice.

*SP-6 item 1 results (2026-12-09).* Measured on 28b4853 built
ReleaseFast, on this x86-64 host (24 threads, no other coder running; a
browser's media process at ~70% of one core throughout). Nothing in the
engine changed.

*How.* `perf` is not installed, and LADYBUG_HOSTPROF samples only the
leaf rip, which does not say which phase an inlined helper belongs to.
So a scratch build (branch `sp6-txprof-scratch`, not for merging:
`src/emu/txprof.zig`, LADYBUG_TXPROF=FILE) sums rdtsc around each part of
the translation path and writes the sums at SIGTERM: *lift* (the arch's
`translate`, the guest fetch through the MMU included), *the rest of the
translation* (`tbcache.lookup` after the cache miss: newTb, clone out of
the scratch, verify, page index), *optimise* (`optimizeTb`: the passes,
the compact form, the epilogues), *JIT* (`jit.Cache.compile`) and *trace
joins* (`joinTrace` up to its own optimizeTb, which is counted under
optimise). Wall time is from the first engine's init to the SIGTERM at
the boot's last bench.py mark (a scratch driver following bench.py's
marks). The instrumentation costs nothing measurable: interleaved with
the uninstrumented build (`bench.py --boots --runs 3 --no-qemu`), armv8
7.81/7.95 s, arm64-kvm 5.40/5.38, rv64 5.32/5.17, secure 3.95/3.99.

*1a. Where translation time goes* (JIT on, the default; medians of 3
runs, run-to-run spread 1-4%; ms, and % of wall):

| boot (to) | wall | translation | lift | rest of translation | optimise (of it compact) | JIT | trace joins | translations / optimised / JIT-compiled |
|---|---|---|---|---|---|---|---|---|
| secure (login) | 3917 | 1284 (32.8%) | 485 (12.4%) | 247 | 355 (67) | 178 | 19 | 225k / 72k / 27k |
| arm64-kvm (guest) | 5419 | 1485 (27.4%) | 531 (9.8%) | 276 | 393 (74) | 260 | 23 | 239k / 77k / 39k |
| armv8 (enter) | 7901 | 1288 (16.3%) | 393 (5.0%) | 210 | 362 (69) | 304 | 22 | 184k / 72k / 46k |
| rv64 (login) | 5322 | 1134 (21.3%) | 489 (9.2%) | 176 | 285 (52) | 168 | 15 | 174k / 74k / 29k |

The lift is 36-38% of translation on the two translation-bound boots
(30% armv8, 43% rv64) -- the largest single part, but not the larger
part: optimise + compact 26-28%, JIT 14-18%, the rest of a translation
(clone, verify, index) 19%. Per block: a lift ~2.2 us, the rest ~1.1 us,
an optimisation ~5 us, a JIT compile ~6.7 us. Two thirds of the blocks
translated never get hot enough to be optimised. Lifts of a (pc, pa,
mode) already lifted earlier in the same run (one run each): secure 15%
of lifts (73 ms), arm64-kvm 7% (37 ms), armv8 6% (22 ms), rv64 22% (95
ms) -- an in-memory cache of lifted IR across flushes would save at most
those.

With `--no-jit` (an arm64 build's path, below) translation is 19% of
wall on secure (lift 8.4%), arm64-kvm 16% (6.8%), armv8 7% (2.8%), rv64
12% (6.0%).

*1b. What an arm64 host runs today.* `ir.jit.supported` is
`x86_64 and linux`, and `Engine.jit_on` defaults to it; nothing else in
the engine depends on the host's architecture (hostprof and KVM aside).
So a Linux/arm64 build (the Docker image) runs exactly the path `emu
--no-jit` takes on x86-64: optimised blocks in the compact form, cold
ones in the IR interpreter, no chaining. (A macOS build also lacks
space.zig's mmap'd, huge-page region backing; not measured.) Timed here
on x86-64 -- *not* arm64 hardware, and not the aarch64 build under
qemu-user -- with a wrapper adding `--no-jit` to the reference build,
interleaved with the JIT build and QEMU (`bench.py --boots --runs 3`,
seconds, medians; every row's three runs within 4% but xtensa's no-JIT
7.1-8.0 and esp32s3's JIT 2.9-3.3):

| boot (end point) | QEMU | JIT | ratio | no JIT (arm64 today) | ratio | JIT gain |
|---|---|---|---|---|---|---|
| armv7 (press Enter) | 5.40 | 13.51 | 2.50x | 32.46 | 6.01x | 2.40x |
| armv7-smp2 | 10.71 | 32.75 | 3.06x | 104.53 | 9.76x | 3.19x |
| armv8 | 6.32 | 7.88 | 1.25x | 14.14 | 2.24x | 1.79x |
| armv8-smp2 | 4.17 | 9.88 | 2.37x | 16.44 | 3.94x | 1.66x |
| armv8-gicv3 | 6.29 | 7.89 | 1.26x | 14.09 | 2.24x | 1.79x |
| armv8-gicv3-smp2 | 4.20 | 10.02 | 2.38x | 16.73 | 3.98x | 1.67x |
| arm64-compat (login) | 0.70 | 2.99 | 4.27x | 4.39 | 6.27x | 1.47x |
| arm64-kvm (host login) | 0.77 | 3.25 | 4.23x | 5.00 | 6.51x | 1.54x |
| arm64-kvm (nested guest) | 1.38 | 5.46 | 3.96x | 7.65 | 5.54x | 1.40x |
| malta-be | 3.64 | 11.64 | 3.20x | 16.21 | 4.45x | 1.39x |
| malta-le | 3.97 | 13.20 | 3.33x | 18.05 | 4.55x | 1.37x |
| rv32 (login) | 1.76 | 5.48 | 3.11x | 10.27 | 5.83x | 1.87x |
| rv32-smp2 | 2.11 | 7.00 | 3.32x | 12.36 | 5.86x | 1.77x |
| rv64 | 1.24 | 5.18 | 4.18x | 7.87 | 6.36x | 1.52x |
| rv64-smp2 | 1.61 | 6.81 | 4.22x | 9.51 | 5.90x | 1.40x |
| rv64gc | 1.32 | 5.58 | 4.23x | 8.91 | 6.75x | 1.60x |
| rv64h (host to lkvm) | 1.97 | 7.12 | 3.61x | 15.35 | 7.78x | 2.16x |
| rv64h (login) | 4.88 | 17.89 | 3.66x | 29.47 | 6.03x | 1.65x |
| x86 microvm (login) | 1.57 | 5.68 | 3.61x | 6.87 | 4.37x | 1.21x |
| xtensa lx60 (login) | 3.69 | 7.00 | 1.90x | 7.17 | 1.94x | 1.02x |
| secure chain (login) | 0.86 | 3.97 | 4.65x | 5.84 | 6.82x | 1.47x |
| esp32 (second reset) | 9.85 | 8.83 | 0.90x | 9.10 | 0.92x | 1.03x |
| esp32c3 | 0.28 | 0.52 | 1.89x | 0.53 | 1.93x | 1.02x |
| esp32s3 | 4.00 | 2.94 | 0.74x | 3.17 | 0.79x | 1.08x |

So an arm64 user today runs the Linux boots at 1.9-9.8x QEMU (most
4.4-6.8x), the ESP boards about as on x86-64.

*Recommendation (item 1's answer to items 2 and 4).*
- *Item 4, translations cached on disk: not worth it as designed.* The
  plan's condition is not met: the lift is 36-38% of translation on the
  secure chain and arm64-kvm, not the larger part. Caching the lifted IR
  saves at most the lift -- 12.4% of the secure chain's wall (3.97 s ->
  ~3.48, 4.65x -> ~4.1x QEMU), 9.8% of arm64-kvm's -- less the cost of
  reading and hashing each block's code bytes (part of what the lift's
  time already is) and loading the IR, so a few percent in practice; on
  an arm64 build, where translation is a smaller share, 7-8% at most. The
  optimised form, which would double the saving, is not a function of
  the code bytes alone (an exit's live-in comes from the successors it
  has run into). If the translation-bound boots are worth more work, the
  translation count is the lever (225k translations for 72k optimised
  blocks on the secure chain; 7-22% of lifts repeat a block lifted
  earlier in the run), and the optimiser and JIT per block, not the disk.
- *Item 2, an AArch64 JIT backend: worth it, for the arm64 user.* If it
  does for an arm64 host what the x86-64 JIT does here, it is a
  1.4-2.4x speed-up on the Linux boots (median ~1.6x; 3.2x armv7-smp2,
  1.2x x86, ~1.0x xtensa and the ESP boards, whose blocks are short and
  whose time is elsewhere): the secure chain 6.8x -> 4.7x QEMU, arm64-kvm
  5.5x -> 4.0x, armv7 6.0x -> 2.5x, rv64 6.4x -> 4.2x. Caveat: these are
  x86-64 numbers for both sides; an arm64 core's interpreter/JIT ratio
  is not measured until RW-1 has arm64 hardware, and QEMU's on an arm64
  host has its own TCG backend.

*SP-6 item 2, Done (2026-12-09): an AArch64 JIT backend.*
`src/ir/jit_a64.zig` is the second emitter behind `ir.jit`'s one
interface (`Cache`, `run`, `chain_entry`, `site`/`link`/`unlink`; the
dispatch is comptime, the x86-64 emitter unchanged): the x86-64 design op
for op in A64 -- the compact form and step calls, the same inline ops
(insn_start's common path, moves, ALU, shifts and rotates, compares,
setcond, movcond, branches, width changes, field ops as ubfx/sbfx/bfi,
state loads and stores, a guest access's TLB hit in both byte orders),
the five register copies (x9-x13), the lazy `Run.cur`, the counts in
x23/x24, direct chaining through the engine's `chain` and SP-5's patched
jumps. Two differences of form, not of behaviour: a site's patch is data
(a gate word and the target, mask, seen and size that the site loads as
literals), so no instruction is rewritten and only a compile syncs the
instruction cache (`__clear_cache`); and the target goes through `br`, so
the 2 GiB rel32 limit does not bind on arm64 (`max_size` kept as is). A
block whose branches would be out of an A64 branch's range is not
compiled (stays compact). W^X: Linux as on x86-64 (memfd mapped twice);
macOS one MAP_JIT mapping, `pthread_jit_write_protect_np` around each
write and `sys_icache_invalidate` -- **compiled and linked for
aarch64-macos.13.0 here, never run** (no macOS machine; a hardened-runtime
signature would need `com.apple.security.cs.allow-jit`).
`ir.jit.supported` now covers aarch64 Linux and macOS.
*Stages:* (a) and (b) landed as one commit -- the chaining and patch code
is the x86-64's structure transcribed, and both are verified by the same
runs -- (c) the check is its own.
*Verified* (x86-64 host, an aarch64-linux-gnu.2.28 build under qemu-user
11.1.1 with an arm64 Debian glibc that `firmware/build_a64_sysroot.sh`
fetches -- RW-1's Docker-exported sysroot was gone, and Docker is not to
be touched): `zig build test` for aarch64 under qemu-user (-fqemu
--libc-runtimes): the JIT's tests (random blocks against the threaded
form, cache resets, the branch-back case) and the engine's chaining and
patched-jump tests pass on the machine code; the new `jit-a64` gate check
(`tools/jit_a64_check.py`): **126 of 126 runs identical** -- traced with
the JIT and with --no-jit against the x86-64 reference's record, and
`--state-hash` with and without the JIT, default and eager, against the
x86-64 build -- the eager runs having compiled 14,925 blocks, chained
529,631 runs and patched 503 jumps. Tests beside the code: logical
immediates against the architecture's decoding, branch re-aiming in and
out of range, and on every host the emitter taking 400 random compact
blocks. Bugs found on the way, before any commit: x16 (the chain call's
target) clobbered by the count flush.
*Gate (x86-64 host, Debug against 2aac47c's ReleaseFast reference):*
unit, corpus 126/126, trace / trace-opt1 / trace-defer 126 identical,
determinism, snapshot 126, tracejoin 127, jit 252, jit-a64 126 (306 s),
package, the arch group all pass: 0 failed, 0 skipped. The x86-64 JIT's
traces are the reference's.
*Not measured: speed.* qemu-user's timings say nothing about the
backend; its speed (and whether item 1's 1.4-2.4x holds on an arm64
core) is measured only on arm64 hardware, which does not exist here --
when RW-1 has a runner.
*Finding:* on an aarch64 build `zig build test` fails outside the JIT, on
the x86 KVM hypervisor's tests that do not check the host: `kvm/abi_verify`
does not compile (x86 KVM structs), `guest.test.*` (36) and
`kvm.ioctl.test.a bad file descriptor...` fail -- the same on 2aac47c
untouched. They want a host-architecture skip.

*SP-6 item A, Done (2026-12-09): the KVM tests skip off x86-64 Linux.*
`tests/guest.zig`'s `machineOrSkip` and `kvm/ioctl.zig`'s bad-descriptor
test skip with a message on a host that is not x86-64 Linux, and
build.zig's `abi-check` default is off there (`kvmTarget`).
*Verified:* native `zig build test` 1141/1141. For aarch64 under qemu-user
(`-Dtarget=aarch64-linux-gnu.2.28 -fqemu --libc-runtimes`, the sysroot
from `firmware/build_a64_sysroot.sh` reached through `.tmp/rt/aarch64-linux-gnu`,
because zig appends the triple), 1086 of 1125 pass and 37 skip (the KVM
tests, saying so). Two fail. *Finding:* those two are lua_plugin's
"containment: catastrophic pattern backtracking..." and "...a
position-capture back-reference...". Each expects "pattern too
expensive" and gets "time limit exceeded": under emulation the 5 s
wall-clock limit runs out before the pattern-cost limit is reached. They
passed on an earlier run of the same build. They are timing tests: under
an emulator their limit wants a cost bound, not wall time.

*SP-6 item 3, Done (2026-12-09): one host thread per core, not exact.*
`"schedule": "threads"` in the machine file, or `--schedule threads`
(which overrides any machine file's schedule). Each core's engine runs
on its own host thread, in the manner of QEMU's MTTCG. ARM A, AArch64
and RISC-V take it; other frontends, one core, a trace, a debugger and
snapshots are refused. Exact stays the default and the gate's, and is
unchanged.
- *Design* (src/emu/mt.zig, docs/machine-file.md):
  - One recursive machine lock. The engine holds it except while a
    block runs. It is also taken around every helper (the helper table
    is wrapped at comptime), MMIO and so the devices and Lua plugins,
    the ROM writer, unmapped accesses and the devices' timers.
  - Each core has its own view of the address space: its own TLB, MMU
    and fault and code-write records, over the same regions.
  - Code-page tracking. When a page becomes code, it is made read-only
    in every other view's TLB at once (`revokeWrite`, as QEMU's
    tlb_reset_dirty), with a recheck by a core that installs an entry
    meanwhile. Code writes reach the other cores through `peer_written`
    plus a request bit.
  - A broadcast TLBI is queued to the target core's own thread and
    applied at its next boundary.
  - Atomics. LDREX/STREX, LDXR/STXR and LR/SC store as host cmpxchg.
    RISC-V AMOs lift to a CAS loop. AArch64 STXP of a register pair is
    one 128-bit host CAS (CMPXCHG16B, or the builtin on an arm64 host).
  - Time. The machine clock is the furthest core's, and a core behind it
    catches up through its sleep offset. A core asleep waits on a futex
    until it has work or its deadline. When every core sleeps, one warps
    the clock to the next deadline and fires the timers due there.
- *Says so:* `"exact": false, "schedule": "threads"` in the `--json`
  object (docs/json.md), and a line on stderr.
- *Snapshots are refused*, capture and restore (docs/snapshot-format.md).
  The cores stop at no one instant, and no run from a restore would be
  the run that followed the capture. Marking them instead was rejected:
  a marked snapshot would still promise an exact restore it cannot
  give.
- *Judged by the four two-core boots to a shell* (`.tmp/lbt` wraps
  `--schedule threads` for the boot scripts' `--record --ladybug`).
  armv7-smp2, armv8-smp2, rv32-smp2 and rv64-smp2 reach the shell. Each
  passes every milestone, including `uname`, 2 processors and
  `SHELL-OK 6`. The kernel's console up to "Freeing unused kernel" is
  the exact run's, line for line, once timestamps and numbers are
  masked: 149/149 lines on armv8, 122/122 on armv7, 263/263 on rv64.
  rv32 differs in one audit line's place.
- *Wall time* (bench.py --boots --no-qemu --runs 3, interleaved, ReleaseFast
  of this tree, 24-thread x86-64 host; median and the three runs):
  | Boot (to) | one core | two, exact | two, threads |
  |---|---|---|---|
  | armv7 (press Enter) | 14.21 (15.0 14.2 14.0) | 33.16 (32.7 33.2 33.2) | **17.46** (17.2 17.5 17.5) |
  | armv8 (press Enter) | 8.71 (8.4 8.7 8.8) | 10.65 (10.7 10.8 10.5) | 12.10 (12.2 11.6 12.1) |
  | rv32 (login) | 5.92 (5.9 6.1 5.8) | 7.41 (7.7 7.4 7.3) | 8.06 (8.4 7.9 8.1) |
  | rv64 (login) | 5.77 (5.5 5.9 5.8) | 7.46 (7.4 7.5 7.6) | 8.39 (8.6 8.1 8.4) |

  Threads win only where the exact schedule is dear. On armv7, QEMU's
  rr with a kick per broadcast TLBI costs 2.3x one core; threads cost
  1.2x, half the exact time. On the others it is 9-14% slower than the
  exact two-core run. A boot to a shell is serial work on one core while
  the other idles, so a second host thread buys nothing there and the
  machine lock costs something. The lock is taken at every return to
  the engine's loop and around every helper and MMIO access. Workloads
  that keep both cores busy (the AMO test, fuzzing many processes) are
  what it is for, and none of them is benched yet.
- *The thread sanitizer* (`zig build -Dtsan=true`, which builds the
  `-Dtarget=x86_64-linux-gnu.2.38` way, because the host's kernel
  headers lack `linux/scc.h`, which zig's libtsan includes). One run of
  each boot to its shell under it. The first armv8 run oopsed in a
  kworker: a NULL from SLUB. Two holes were found and fixed before any
  commit. STXP's two doublewords were compared and stored as a 64-bit
  CAS plus a plain store, so another core's cmpxchg_double could
  interleave. And a page that became code stayed writable in the other
  cores' TLBs until their next boundary. With both fixed the armv8 run
  reaches the shell under TSan. Every remaining report is one of the
  races the design means to have, listed with the reason for each in
  `tools/tsan-threads.supp`:
  - the exit-request flag, set under the lock and read without it;
  - the boundary's lock-free looks at pending interrupts and a device
    timer's due time;
  - the guest's own races on RAM;
  - the code bit, read by a store.
  With that file, 0 of 6513 (armv8), 6927 (armv7), 445 (rv32) and 234
  (rv64) reports are left. The armv8 count is of the fixed build's run.
  The others ran before the fixes, which touch neither their ARMv7 nor
  their RISC-V paths, and their leftover reports were none.
- *Tests:*
  - tests/emu.zig: two RV32 harts under threads add 100,000 each to one
    counter with amoadd.w. None of the 200,000 updates is lost, the
    second to finish powers off, `notExact` holds and capture is
    refused.
  - mt.zig: the lock, re-entered, and a wake.
  - space.zig: `revokeWrite` makes exactly the new code page read-only
    in another view. `cmpxchg128` stores both doublewords or neither.
  - interp.zig: `Tlb.recheck`.
  - schedule.zig: `threads` is never a default and is refused on one
    core.
- *Gate* (this tree, Debug and ReleaseFast, against the brief's
  ReleaseFast reference): unit, corpus 126/126, trace, trace-opt1 and
  trace-defer 126 identical, determinism, snapshot 126, tracejoin 127,
  jit 252, jit-a64 126, the arch group, the two-core consoles (a32,
  rv32, a64, a64-gicv3) and fingerprints (a32, rv32, rv64, a64,
  a64-gicv3; 20M instructions each). 0 failed, 0 skipped. The exact
  schedule is unchanged.
*Left under SP-6:*
- The races the design accepts. A store already past its TLB check when
  its page becomes code still lands unnoticed, as on QEMU. A core
  switching privilege sets copies a saved set that `revokeWrite` may
  have scanned the moment before, a narrower window of the same kind.
- RISC-V page-table A/D updates are plain read-modify-writes.
- The cross-core TLBI is asynchronous, though Linux's IPIs order it in
  practice.
- GICv3 and the a53 secure machine untried.
- The 128-bit CAS falls back to the plain sequence on a baseline x86-64
  build (no CMPXCHG16B; the release build should name x86-64-v2).
- An arm64 host is unrun: its build, the futex and the CAS are compiled
  but not run under threads.
- `--max-insns` ends within one 64K claim per other core.
- Speed past two cores is unmeasured: no machine here has more.

*SP-6 item 3 proofreading (2026-12-09):* the refusal was incomplete.
(1) `--script`/`--hle` and C API instruction hooks ran on every core's
thread with the lock dropped: two cores in one lua_State, "unprotected
Lua error" and a core dump, 3 of 3. (2) C API traces were not refused.
(3) The views copied the hub's hooks, policy, log, input and counters
at setup, before `emu` attached its tools: `--mmio-stats`, `--mmio-log`,
`--mmio-report`, `--stop-on unmodelled`, the sanitizer and C API
watchpoints were silently dead, the unmapped counters stayed 0, and the
copied hook list dangled once `addHook` grew the hub's. (4) Other
features not exact were not refused (`--state-hash`, `--coverage`,
`--record-input`, `--taint`, `--dataflow`, `--triage`, `--sanitize`,
`--profile`, `lb_step`, breakpoints). (5) The snapshot refusal read "a
peripheral cannot save its state". (6) The stop named the first core to
notice it, not the one that caused it. (7) Plausible: an AMO on a device
read it twice or more.

*SP-6 item 3 follow-up, Done (2026-12-09).* What a threads run takes is
now an allowlist, in three places that refuse by default.
- *The CLI* (`cli.threads_options`, `threadsRefusedOption`): every
  `EmuOptions` field not listed, if given, ends `emu` before the run,
  exit 3 (EXIT_SETUP, as any setup error), with `ladybug: OPTION is not
  available with "schedule": "threads" (not exact)`. An option added
  later is refused until listed; a unit test checks each refused field
  maps to a real option's spelling. Allowed: image and machine,
  `--max-insns`, `--plugin`, `--console-in`, the console markers,
  `--semihosting`, `--stop-on-fault`, `--deliver-faults`,
  `--stop-on-reset`, `--vector-table`, `--base`, `--entry`, `--format`,
  `--json`, `--names`, `--schedule` and the engine's tuning.
- *The C API* (`capi.threads_allowed`): open, close, `lb_run`, the
  registers and memory, the console and `lb_stop_on_output`, the
  history, the symbols, the stop's JSON, and the calls that only take
  something off. Every other export starts with `refuseThreads` and
  returns `LB_ERR_UNSUPPORTED` (Python `Unsupported`) with the same
  words. A unit test reads capi.zig and fails on an export that is
  neither listed nor refusing. So Python, MCP (whose `open` needs
  `report: false` on such a machine) and `ladybug diff` (a trace) are
  covered.
- *The run* (`Session.threadsRefusal`, called by `runThreads`, and by
  `emu` and `lb_open` after setup): an instruction or translation hook,
  a trace or retire observer, taint, cmplog, breakpoints, coverage, a
  stop or injection at a pc, an exception-event sink, or any
  address-space hook, and the run does not start (a `plugin_error`
  stop, a setup error to both front ends). This is what a machine
  file's `"hle"` or `"injections"` meets.
- Decided: refusal, not locking around the hooks. Locking an
  instruction hook would serialise every hooked instruction across the
  cores and still leave a script's view of the run one no rerun repeats;
  the mode's contract is that the exact features are refused.
- *The views* (item 3): what every core shares is the hub's, reached by
  `AddressSpace.hubOf` -- the hook list, unmapped policy and its log,
  MMIO models, input streams and counters -- not copied by `makeView`.
  `addHook` puts a hook on the hub and asks every view to flush its TLB;
  a view takes the lock around the hooks. (The unmapped counters are
  read by nothing in `--json` today; they are now the machine's.)
- *Snapshots* (item 5): `captureWith` returns `error.NotExact`, and
  `emu`, the C API and the docs say `a snapshot is not available with
  "schedule": "threads" (not exact)`.
- *The stop* (item 6): it was not the race in `threadStop`. sifive_test
  is hart 0's device, so a power-off written by another hart set hart
  0's `deferred_stop` with hart 0's pc, and hart 0's thread reported it.
  Under threads the writing hart (`running()`) now stops, at its own pc,
  on its own thread (`focus` = it). The 4-hart repro reports the writer's
  block, the same pc 3 of 3.
- *AMOs on a device* (item 7): confirmed. The threads lifting reads,
  then its compare-and-swap's fallback read again (2 reads for 1 AMO on
  an unmapped word under "log"; a register that changes on each read,
  a FIFO's, was read twice a turn and never stored while it kept
  changing). The AMO's read and its
  compare-and-swap are marked (`imm` = `ir.rmw_imm`, carried to
  `AccessInfo.rmw`; not a `MemOp` field, which would push `Inst` past 64
  bytes). On something not RAM the read takes the machine lock and keeps
  it (`rmw_hold`) to the store, which does not read again: one read, one
  write, no core between, as the exact schedule and QEMU's MTTCG
  (exclusive step) do. RAM keeps the host compare-and-swap loop. LR/SC
  and LDREX/STREX were already the exact schedule's read count.
- *Tests:* tests/emu.zig: an AMO on an unmapped word reads once and
  writes once under both qemu-rr-icount and threads, counted on the hub;
  the hart that powers off is the stop's (3 runs); an instruction hook
  and an address-space hook are named by `threadsRefusal` and the run
  refuses to start; capture says `NotExact`. space.zig: the views see a
  hook added after them (nine, so the list moves) and count unmapped
  accesses on the hub; a device AMO is one read and one write under one
  hold, RAM none. cli.zig: the proofreader's options are each refused by
  name; every refused field names a real option. capi.zig: every export
  is allowed or refuses. python/tests: a threads machine runs, and
  `trace_text`, `trace_binary`, `step`, `snapshot`, `save`, `on_block`,
  `on_insn`, `add_breakpoint`, `coverage`, `report_enable` raise
  `Unsupported`. The four behaviour tests (views, device AMO twice, the
  stopping hart) fail with the fixes taken out.
- *Gate* (ReleaseFast of this tree against the base's reference):
  unit, corpus 126/126, trace, trace-opt1, trace-defer 126 identical,
  determinism, snapshot 126, jit 252, python 160, mcp 28, the arch
  group, the two-core consoles (rv32, a32, a64, a64-gicv3) and
  fingerprints (rv32, rv64, a32, a64, a64-gicv3): 0 failed, 0 skipped.
  The four two-core boots under `--schedule threads` (armv7, armv8,
  rv32, rv64) reach the shell and pass every milestone (`--check`,
  `SHELL-OK 6`). The two-hart AMO repro takes the time it took (8.4 s
  against 8.3-8.6 s).
- *Exact schedules unchanged:* `hubOf` is the space itself without
  `mt`; the hart-0 test device path, the AMO lifting and the engine's
  lock release are taken only under threads.
- *Finding, exact schedules (not fixed, not this item's):* sifive_test
  written by hart N > 0 under qemu-rr(-icount) sets hart 0's
  `deferred_stop` and `exit_request`, not the writer's: the stop names
  hart 0's pc, and the writer's turn may run on past the power-off until
  hart 0 next reaches a boundary. QEMU exits at the write. No two-core check
  powers off from hart 1 today.
- *Not a finding (proofreading corrected it):* `ladybug fuzz` cannot reach
  a threads machine -- it refuses any machine of more than one core ("fuzz
  drives one core"), and a one-core threads machine is refused by the
  machine file. *Proofreading of the follow-up (71ff8ab):* the exact
  schedule unchanged (the tagged CAS lifted only when parallel; rv64
  two-hart console identical over 300M); the CLI, Python, machine-file
  "hle" and plugin paths all refused; the device-AMO hold released on
  every exit (2 harts x 20,000 AMOs: 40,000 reads, 40,000 writes). Fixed
  by the orchestrator: `lb_open` took a fuzz input stream `emu --input`
  refuses (now refused at open); a refusal named the C call twice in
  Python's error.
  *Merge gate (Debug of 71ff8ab's tree against 68a43e6's ReleaseFast):*
  every check passed but two that read the live checkout: python (the
  orchestrator's new tests, run before their fix was built) and fmt
  (cli.zig, merged unformatted). On f82752a, with both fixes: unit, fmt,
  python (161) pass; 0 failed, 0 skipped. With this, SP-6's three items
  are done and M32 with them; what is left is in the findings above.

**Exactness (EX-7), what EX-6 left.**
- *The ESP32's second boot.* The fork's post-reset rounds have budgets
  of 2,173,476, halving (a deadline 34.8 ms on, the length of the warp
  before the reset); ladybug's 6,249,988. Read icount_percpu_budget's
  deadline at that top (break after the reset's own turn, not in it),
  make the rule, then judge kick-all again by the console: today 10
  timestamps differ on `esp-fork-kick-one`, 17 with EX-4's patch. The
  fresh-turn rule stays (EX-6: the fork's traced and gdb runs disagree
  with each other there).
- *`lookup_probes_fetch` on the other frontends.* arm-a and arm-a64
  take a fetch fault in the turn that branched to it, as QEMU's
  lookup_and_goto_ptr; MIPS, RISC-V, Xtensa and x86 still take it at
  the next block, unchecked. A two-hart test per frontend against
  QEMU's turn list, the marker set where QEMU's does the same.
- *Identification registers.* The Cortex-A9's and `max`'s ID registers
  and ACTLR are ladybug's own (only the A15's are QEMU's): take QEMU's,
  t_idregs traced on each.
- Not followed, as EX-6 found: the armv7 turn lists at 19.40G and the
  armv8 budgets at 4.82G are QEMU's main loop racing its vCPU thread
  in host time.

*Done (2026-12-09), the second boot.* No change: ladybug's rule is the
fork's. A light gdb run (scratch espgdb.py: no breakpoint until
qemu_system_reset after boot 1's PRO_CPU reset, then icount_percpu_budget
for the next tops, each walking qemu_clocks' timerlists and
timers_state) read the deadline at every post-reset top, three runs
alike: the nearest VIRTUAL timer is rr_kick's at +100,000,000 ns (the
eFuse's esp32_efuse_timer_cb at +100 ms behind it), and the budgets are
6,249,988, halving (icount 83,167,267 -> 89,417,255, ...) -- ladybug's.
That run's console, to the second MARK, is
expected/esp32-hello.qemu.console byte for byte. The warp at the reset
goes to the CCOMPARE timers (+60.8 s, a bias jump), not to a 34.8 ms
deadline. EX-6's 2,173,476 came from its per-turn gdb run (a breakpoint
on every turn of the reset's own round: the host thread races the reset's
pause_all_vcpus there), so it is no rule of the fork's. *Not done:*
kick-all judged by the console again -- EX-6's patch (S3-style kicks on
the eFuse/cache blk_pread, memory_region_set_enabled and the UART's
accept_input) is lost with its scratch, and today's console agreement
above leaves nothing for it to explain on the second boot.

*Done (2026-12-09), `lookup_probes_fetch`.* Read in QEMU 11.1.1 and the
fork's 9.2 (the same in both): RISC-V looks up after JALR and a
cross-page gen_goto_tb, MRET and SRET leave by exit_tb ("no chaining");
MIPS after JR/JALR, a cross-page direct exit and DISAS_STOP, ERET and
DERET by exit_tb (DISAS_EXIT); x86's gen_eob(DISAS_JUMP) looks up for
RET, an indirect JMP/CALL and far JMP/CALL, but exits by exit_tb under
TF or in an interrupt shadow, and its direct jumps chain only with
jmp_opt (no TF, RF or shadow), else exit_tb; RETF, IRET and
SYSCALL/SYSRET exit_tb. Xtensa never looks up (gen_jump_slot's slot -1
is exit_tb(NULL,0)): no marker. The marker is now on MIPS, RISC-V and
x86, and their lifters leave by exit_tb where QEMU does (riscv MRET/SRET
and mips ERET were lookups; x86's jmp_opt and the shadow/TF rule for
computed exits are new). Each has a new t_lookup, traced against QEMU
under -icount: a NOP sled ending in a computed jump to a page that
faults, entered k NOPs from its end with a timer armed the same distance
ahead each time, so one k puts the interrupt due at the jump's block end.
- riscv (S-mode Sv32, MTIMECMP): the reference build parts from QEMU at
  #28031 (interrupt taken at 0x40000000 first); now 59,784 insns equal.
- x86 (microvm with its LAPIC, machines/x86-bare-apic.json; one-shot
  timer, vector 31): the reference build's "irq rip 40000000" first
  parted at #29845; now 64,266 equal.
- mips/mipsel (TLB refill at 0x00400000 against Count/Compare on
  machines/malta-bare{,-el}-icount.json, the -icount time run_arch gives
  the oracle; plus IP0 raised in JR's delay slot): the order was already
  QEMU's (beforeBlock's deferral of a fetch that faults), but the trace
  parted at #104 -- a TLB fetch fault was counted as an instruction with
  a line. QEMU's tlb_fill raises it untranslated; a misaligned pc (AdEL)
  it translates and counts, as t_cp0 has it. New `fetchFaultCounted`
  (contract.zig) decides per fault; MIPS counts all but error.Translation.
  51,347 insns equal, t_cp0 too.
- xtensa (dc233c: CALLX8 to a no-access PTE page, CCOMPARE0): equal to
  QEMU with no marker, on the reference build and this one (60,041) --
  QEMU takes the interrupt (EPC1 0x20002000) and then the fault.
*Not done:* two harts. ladybug's MIPS and x86 have no second core
(no createSecondary), and the order the marker sets is the one-core
order of fault, interrupt and turn end, which -icount's deadline shows
on one core; a riscv two-hart turn list was not added. A known edge
left: QEMU's MIPS DISAS_STOP looks up pc+4 at a `.end` exit, ladybug's
lifter leaves by exit_tb there with beforeBlock's deferral standing in.

*Done (2026-12-09), identification registers.* The Cortex-A9's and
`max`'s are now QEMU's (`Model.ids`, with CLIDR now in it), and their
ACTLR QEMU's constant 0 (reset_auxcr: neither initfn sets one).
- Cortex-A9 (cpu32.c cortex_a9_initfn): virt takes no A9, so on QEMU's
  vexpress-a9 -- new machines/vexpress-a9-bare.json (RAM at 0x60000000,
  PL011 at 0x10009000) and v7a t_idregs_a9 (t_idregs built for it;
  run_arch's per-test board, cpu and oracle machine). CTR was ladybug's
  own too (0x80003003; QEMU's 0x80038003), and CLIDR (QEMU: L1 only,
  0x09000003, so CCSIDR's L2 reads 0); REVIDR reads the MIDR as QEMU's.
- `max` (cpu-max.c aarch64_aa32_a57_init with aa32_max_features; virt
  clears EL2's and EL3's ID_PFR1 fields): v8a32 t_idregs, the v7a test
  built there. REVIDR, ID_PFR0/1, ID_DFR0, ID_MMFR2/3, ID_ISAR0-4 and the
  L1I/L2 CCSIDRs were ladybug's.
Both traced equal to QEMU (35,503 and 35,930 insns); the reference
build fails both by UART. No machine in the gate's kernels uses either
core. Not taken: ID_MMFR4, ID_PFR2 and ID_MMFR5 (c0,c2,6; c0,c3,4;
c0,c3,6), which `max` sets and ladybug reads as 0 -- t_idregs does not
read them.

*Done (2026-12-09), RE-6's proofreading (1) and (5): WFE on M.* Read in
QEMU 11.1.1: trans_WFE on M ends the TB in helper_wfe, which takes a set
event register or halts (HALT_WFE) until an interrupt or an event;
v7m_exception_taken and do_v7m_exception_exit set the register (R_BPBR),
SEV sets every core's, and the NVIC's 0->1 pending with SCR.SEVONPEND
sets it. So QEMU's single-core M is *not* a WFE NOP, as ladybug's (and
cpu.zig's old comment) has it -- a finding, left: ladybug's single-core
traces are all QEMU's today, so no single-core test sleeps in WFE, and
changing it is a single-core behaviour change with nothing to show it on.
On several cores (the RP2040) an exception entry and return now set the
core's event register, so a `while (!flag) __wfe();` whose IRQ comes
between the test and the WFE goes on instead of sleeping with nothing to
wake it (new cpu.zig test, failing before); a stop asleep in WFE names
the WFE, as WFI's does (same test). Left: SEVONPEND (no hook at the
NVIC's pending edges), and the single-core WFE above.

*EX-7 proofreading (2026-12-09), to fix before SP-6:* the lifter exits,
`fetchFaultCounted`'s engine side and the ID registers check against
QEMU 11.1.1's source (x86 translate.c's jmp_opt and gen_eob, RISC-V
trans_mret/sret, MIPS ERET's DISAS_EXIT, cpu32.c's cortex_a9_initfn).
Open: (1) MIPS `beforeBlock` holds a pending interrupt back whenever
`fetchFaults()` is true, a misaligned pc included -- QEMU's lookup
translates only the page, so it takes the interrupt first and the AdEL
at decode (CONFIRMED: t_lookup jumping to 1f+2 on malta-bare-icount,
QEMU `irq epc 8010050a` then the fault, ladybug the fault first, on this
merge and the base); by reading the same for a DISAS_EXIT block (every
mtc0 Status/Cause and EI under icount) whose next page needs a refill.
(2) MIPS counts a fetch bus error (IBE, error.Unmapped) as an
instruction, where QEMU raises it at translation (read, not tested).
(3) t_lookup left out of the corpus loses RISC-V coverage: the corpus's
riscv-virt-bare is the icount machine run_arch uses, and the run differs
from the base (irq epc 40000000 against 80000604) -- list RISC-V's, and
MIPS's on malta-bare{,-el}-icount, in trace_corpus.txt. Also outside
EX-7: QEMU's SFENCE.VMA does not end the TB, ladybug's `.end` does.
*EX-7 merge gate (Debug of 3d64caa's tree against the ReleaseFast
reference of 2758592's behaviour):* 0 failed, 0 skipped.

*Done (2026-12-09), EX-7's proofreading.* Read in QEMU 11.1.1 and traced
against it: a new block of mips t_lookup (eb and el, -icount, on
malta-bare{,-el}-icount; expected UART QEMU's), each case failing on the
base, plus two cpu.zig unit tests failing before.
- (1) `fetchFaults` no longer counts a misaligned pc: the lookup
  translates the page only (t_lookup run_mis: IP0 raised in the slot of
  a JR to 1f+2, QEMU `sw irq epc` 1f+2 then AdEL). DISAS_EXIT: QEMU's
  gen_mtc0 ends the TB by exit_tb after *every* MTC0 under -icount (the
  oracle's and the kernels' time), EI always (DI is DISAS_STOP, a TLB op
  does not end the TB); in a delay slot gen_branch's exit replaces it.
  ladybug's MTC0 and EI outside a slot now set the clock ERET's DISAS_EXIT
  set (`eret_clock`, name kept for the snapshot), so the interrupt comes
  before the next page's refill (t_lookup run_exit: mtc0 Cause raising
  IP0, mtc0 Status setting IE with IP0 pending, EI with IP0 pending, each
  the last word of a mapped page; QEMU's EPC the unmapped pc, then the
  refill). The MTC0 and cop0 helpers take the slot as an argument.
- (2) IBE is uncounted (`fetchFaultCounted`: only error.Unaligned
  counts): QEMU fetches from unassigned memory while translating its
  one-insn TB (do_transaction_failed), and its lookup returns to the loop
  there without a fault, so a pending interrupt comes first (t_lookup: a
  KUSEG page mapped to physical 0x20000000, alone and with IP0 raised in
  the JR's slot). Malta's QEMU has empty-slot regions (0x08000000-
  0x0fffffff with -m 128, 0x14001000-0x1dffffff, ...) that read 0 and
  run as NOPs; malta-bare has nothing there, so a fetch there is IBE on
  ladybug only -- a finding, left (bare test board; t_lookup uses
  0x20000000, unassigned on both).
- (3) t_lookup is in the corpus: RISC-V on riscv-virt-bare, MIPS on the
  icount machines (tracecheck.py's MIPS_ICOUNT; LOOKUP_ONLY gone). The
  corpus is 126 runs (was 123). Against the base's ReleaseFast reference
  trace/opt1/defer differ on mips/{eb,el}/t_lookup only (the fixes:
  first at #50453, the misaligned case); riscv/t_lookup is identical.
- (4) Not done: RISC-V SFENCE.VMA's `.end`. QEMU's trans_sfence_vma does
  not end the TB, but ladybug's block ending is what makes the mapping
  change (`mappingChanged`, the fast TLB) seen by the rest of the code;
  continuing the block needs that flushed mid-block, and no test shows
  the difference (only a remap of the running page would). Left as found.
Also read, not changed: QEMU's MFC0 Count and RDHWR CC end the TB by
exit_tb too (ladybug's go on: only the order against a next-page fault
could show it); and an MTC0 Status in a direct branch's delay slot
chains on (goto_tb) on QEMU with no exit to the loop.
Gate (Debug of this tree, -j 4): against this commit's ReleaseFast,
corpus 126/126, trace/trace-opt1/trace-defer 126 identical, snapshot
126, tracejoin 127, jit 252, determinism 2; against e635bbc's, the same
but trace/opt1/defer 124 of 126 (mips t_lookup, above). arch all
suites (mips 12/12, mipsel 12/12, riscv 21/21, ...), mips(el)-disas,
unit, and the malta, malta-le, riscv, riscv64, riscv64gc, riscv64h,
rv32-smp and rv64-smp fingerprints and rv32-smp-console unchanged.

*EX-7 follow-up merge gate (2026-12-09, Debug of 9fe031d's tree against
its own ReleaseFast, a change of behaviour; against e635bbc's reference
only mips/{eb,el}/t_lookup differ, from these fixes):* 0 failed, 0
skipped; corpus, trace and snapshot 126.

**Coverage (CV-4), on demand only.** Listed so they are not rediscovered,
taken up when an image in hand needs one, each then checked against
QEMU as CV-1..3 were: AArch32 FP16 and the other v8.x additions of
QEMU's `max` (RDM, DotProd, FHM, BF16, I8MM, FCMA, JSCVT, SB), SPECRES
and the system-level ID features; GDMA for SPI2 and I2C slave mode on
the ESP parts, the nRF SPIM3's hardware chip select, octal PSRAM against
the fork; isochronous endpoints, DMA mode and the OTG_HS core, suspend
and remote wakeup on USB; Windows; bdiff across different layouts
without symbols.

**This document (DOC-1).** PLAN.md is over 10,000 lines and its frame is
the port's: the title is "Porting ladybug to Zig", §1 was last rewritten
for M14-M21 and names M22-M26 as next, §6 and §7 still weigh the Zig
version and a container without /dev/kvm. Rewrite §1 for the state
after M31 (the README's claims and the bench table agree with it), §6
and §7 for the decisions and risks that are live (the speed target, the
non-exact mode, what has never run on hardware, the host races
exactness cannot follow); move M1-M21's sections, unchanged, to
`docs/history/plan-m1-m21.md` with a line here per milestone; retitle.
AGENTS.md's "read the milestone you are working in" then means a file
a reader can hold.
*Done (2026-12-09).* Retitled "ladybug: the plan" with an introduction
for what it is now; §1 rewritten for after M31 (the README's table and
SP-5's bench numbers); §6 the live decisions (speed, the non-exact mode,
what never ran, the KVM half) and a line per settled one; §7 the live
risks (QEMU's host races, the gate's blind spots, the failure only under
load, what never ran). M1-M21 moved unchanged to
docs/history/plan-m1-m21.md (3,985 lines), a line each here; PLAN.md
11,303 lines to about 7,400. AGENTS.md says where M1-M21 went.

**Order.** BUG-1 first and alone, then the full gate; BUG-2..7 in
parallel by area (engine; the parsers; python/; plugins and fuzz), each
with the ST item that closes its class (ST-10 with BUG-2, ST-12 with
BUG-6, ST-11 with BUG-1); ST-8, ST-9 after them, ST-13..15 as their
files come up. Then DOC-1 and RE-4 (small, and RE-4 changes what the
bench measures); RE-5, RE-6, RE-7 and RW-1 in parallel (tests/agent-bench,
plugins/lib, python/ladybug/modelgen.py and the gate's `{ref}` do not
meet); EX-7 alone on the cores, before SP-6; SP-6's item 1, then 2 and
3 one at a time, each benched old against new interleaved in one
bench.py session.

### M33 — Features (proposed 2026-12-08)

What the audit of 2026-12-08 proposed as new, checked against the tree
and against M32 so nothing here is already planned or already there (a
bare-metal heap sanitizer, fuzzing a booted Linux program from a
snapshot, the AFL++ forkserver, I2C/SPI bus devices, USB/IP and the
hardware-recording diff all exist). The user chose six of them
(2026-12-08): those are M33's items, below, each still needing its
design written here before its first commit. The rest follow under
"Ideas only" and are not planned. Each item names what it builds on
and the reference that would prove it, since nothing is done here
without one. S, M, L are rough sizes; the FT numbers are the audit's
and are kept, so they have gaps.

**Planned (FT-1, 2, 5, 7, 12, 13).**
- **FT-1. `ladybug unpack`: update files and filesystems** (M). The
  vendor's update file is where most reversing starts; `inspect` reads
  ELF, HEX, S-records, uImage, FIT, Android boot and raw images with
  the base finder. Missing: TRX and the Broadcom, TP-Link and D-Link
  headers, SquashFS, JFFS2, UBI, CPIO, ESP partition tables and OTA
  images, nRF DFU zips, UF2, MCUboot. Reference: extracted files'
  hashes against binwalk, unsquashfs and esptool on pinned images.
  Every parser under BUG-3's cursor and mutation test from its first
  commit.
  *Design (2026-12-10).* **What.** `ladybug unpack FILE -o DIR [--json]
  [--depth N] [--max-bytes N]`: finds what FILE holds, writes it into
  DIR (which must not exist or be empty) and recurses into what it
  wrote. The text output is the tree, one line per thing found (offset,
  format, size, its header's facts); `--json` is one `ladybug.unpack/1`
  object (docs/json.md): the input's size and sha256, then a tree of
  `found` nodes -- format, offset, size, sha256, the directory it went
  to, its header's facts, and its `files` (path, kind, size, sha256,
  mode, a link's target, `refused` and why), a file that holds more
  having `found` of its own. Exit 0 when something was found, 1 when
  nothing was or the file could not be read, 2 usage, 3 DIR unusable.
  **Where.** src/analysis/unpack.zig (the command, the walk, the
  writer), src/analysis/unpack/ a module per format, each a pure
  function from bytes to a list of entries (no I/O, so the unit tests
  and the mutation test run them in memory): `container.zig` (TRX v1/v2
  with its CRC, TP-Link v1 header, D-Link SEAMA with its MD5,
  Broadcom's BCM63xx image tag with its CRC), `uf2.zig`, `cpio.zig`
  (newc, crc, odc), `esp.zig` (partition table and its MD5 entry,
  otadata's two selects, app/bootloader images with segments, checksum
  and SHA-256), `mcuboot.zig` (header, payload, TLVs, the SHA-256 TLV
  checked), `zip.zig` (stored and deflate, from the central directory;
  a `manifest.json` names it an nRF DFU package), `squashfs.zig` (v4,
  both endians), `jffs2.zig` (both endians, the latest version of each
  inode, node CRCs), `ubi.zig` (EC/VID headers, volume table, volumes
  by LEB order) and `ubifs.zig`, and `decomp.zig`: one entry to every
  decompressor, each failing as an error, never a panic -- gzip/zlib/raw
  deflate through core/inflate.zig, xz, lzma and zstd from Zig's std,
  LZO1X and LZ4 (block) as small decoders here, JFFS2's rtime. All read
  through core/cursor.zig. **Finding.** At offset 0 every format is
  tried; in a blob that is none of them (a raw image, a container's
  partition) the strong magics are searched at every offset and a hit is
  taken only when its header parses (binwalk's way), the next search
  starting past it. Files from a filesystem are recursed into only when
  a format starts at their offset 0 (a rootfs's every ELF is not
  scanned); a container's parts and compressed streams are searched
  whole. Bounded: depth (8), total bytes written (`--max-bytes`, 1 GiB),
  entries per filesystem, each decompression by its declared size.
  **Safety.** Every name from an archive is split into components; a
  `..` component, a NUL, or one over 255 bytes refuses the entry (listed
  with `refused`, nothing written); empty and `.` components (a leading
  `/`, cpio's `./`) are dropped. Directories are made one component at a time and opened
  without following links; files are created exclusively (a second file
  of the same name is refused, never overwrites). Symlinks, device
  nodes, fifos and sockets are never made on disk: listed with their
  target or major/minor. **Reference.** `tests/firmware/unpack_check.py`
  (gate `unpack`, tooling area): fixtures built in the check from a
  source tree with mksquashfs (gzip, lzo, lz4, xz, zstd, lzma; both
  with and without fragments), `cpio -o -H newc/crc/odc`, esptool
  `elf2image`/`merge_bin`, imgtool `sign`, Python's zipfile, and for
  JFFS2, UBI and TRX/SEAMA/TP-Link small writers in the check (no
  mkfs.jffs2/ubinize here; building mtd-utils was not allowed), plus
  pinned public files (the OpenWrt Archer C7 sysupgrade and InfiniTime's
  DFU zip already in firmware/fetch.sh, the ESP32-C3 flash images,
  a MicroPython UF2). Each extracted regular file's sha256, each link's
  target, against unsquashfs, `cpio -i`, jefferson, ubireader, esptool
  `image_info`, imgtool, uf2conv.py, binwalk (TRX's parts; SEAMA's and
  TP-Link's offsets) and Python's zipfile/lzma; the Python tools pinned
  in tests/firmware/unpack/requirements.txt, in a venv the check makes.
  The Broadcom tag has no reference tool here: crafted images only,
  said in the check. Hostile archives (`../` names, absolute names, a
  symlink then a file through it, devices, duplicate names) are checked
  to write nothing outside DIR. **Mutation test.** One unit test per
  parser in `zig build test`, over committed small fixtures
  (src/analysis/unpack/testdata/, made by tests/firmware/unpack/
  mkfixtures.py): byte flips and cuts, each run to an error or a tree,
  never a panic. **Out of scope.** Encrypted or signed-only checks
  (signatures are listed, not verified), YAFFS, cramfs, ext, FAT, tar,
  TP-Link's v2/v3 and safeloader headers, D-Link's other headers,
  writing images back. **Stages.** This design; the command and the
  containers (TRX and the headers, UF2, CPIO, ESP, MCUboot, DFU zips);
  SquashFS with its compressors; JFFS2; UBI then UBIFS -- each verified
  and committed, what does not fit written below.
  *Done (2026-12-10), but for UBIFS.* `ladybug unpack` as designed, with
  the parsers in src/analysis/unpack/ and the formats `trx`, `tplink`,
  `seama`, `bcmtag`, `uf2`, `cpio`, `esp-image`, `esp-partitions`,
  `mcuboot`, `zip` (nRF DFU), `squashfs` (gzip, lzo, lz4, xz, lzma,
  zstd), `jffs2` (both endians; zlib, rtime, lzo, none), `ubi` (its
  volumes as parts, so the squashfs in one is unpacked) and gzip/xz/
  zstd/lzma streams. core/inflate.zig gained `inflateUsed`, which
  reports where a stream ends. Tests: a mutation test per parser and
  one over the whole walk in `zig build test`, on the fixtures in
  src/analysis/unpack/testdata/. Gate `unpack` (unpack_check.py, 188
  cases) compares against cpio, unsquashfs (nine variants and the
  OpenWrt rootfs), jefferson, ubireader_extract_images, esptool and
  gen_esp32part.py, imgtool, uf2conv.py (a pinned MicroPython UF2,
  `fetch.sh --unpack`), binwalk and Python's zipfile/gzip/lzma.
  Hostile cpio and zip archives are checked to write nothing outside
  DIR. **Not done.** UBIFS: ubi.zig gives a UBIFS volume as a part, but
  nothing yet reads the files inside. It needs a reader for the
  superblock, the master node and the index B-tree, and with no
  mkfs.ubifs here, a writer in unpack/images.py that ubireader_extract_files
  accepts as the reference. SquashFS is little-endian v4 only. A
  big-endian v4 image (written by some old vendor mksquashfs builds)
  is not read, and mksquashfs here cannot make one. **Without a
  reference.** No mkfs.jffs2 or ubinize is installed, and building
  mtd-utils was not allowed. So JFFS2 and UBI images come from the
  writers in unpack/images.py, compared with jefferson and ubireader;
  no kernel-made image is tested. The Broadcom tag and the otadata
  selects have no reference tool: crafted images only, a round trip of
  the writer. jefferson extracts a name deleted by a later dirent, but
  unpack (like the kernel) does not, so the check leaves that name out.
  Its device nodes are not compared either: it took the test's
  character device for a block device and failed to make it.
  *Done (2026-12-10), the proofreading's findings.* (1) squashfs: an
  extended file of 2^64 - 1 bytes overflowed `(size + bs - 1) / bs`
  (now `size / bs` plus a tail block; a block start past 2^64 lists the
  file as bad). (2) A fragment's table entry is `cursor.entry`. (3) UBI's
  LEB count is a u64. The sweep found no other overflow, and reading
  every parser for arithmetic on a declared number found none either.
  (4) `--max-bytes` now bounds work and memory. Every byte a decompressor
  makes is charged, and so is every buffer a parser builds: squashfs
  metadata and fragment blocks, symlink targets, names and paths (a path
  is at most 4096 bytes), JFFS2 node pages and the zeros a zero node
  covers. JFFS2 shares one 1 MiB page buffer (the 1500-node bomb held
  1.5 GiB) and squashfs one block of scratch (it held one per file).
  Decoders run in a metered allocator (types.Meter) with a quota of
  4 x (max + 1 MiB) + 16 MiB: std's xz holds a whole xz block whatever
  its limit. Scratch goes to a freeing allocator (Ctx.gpa), not the
  arena, where zstd's 8 MiB window leaked once per block. Files are
  hashed within --max-bytes too. docs/json.md states the bound: about
  the input, plus twice --max-bytes, plus one decoder's quota, plus the
  records. (5) The search is linear. A failed parse says how far it read
  its own image (Ctx.extent), and that format is not tried again inside
  it (cpio without a trailer, JFFS2, UBI, squashfs, UF2). Zip's end
  records and ESP's erased runs are indexed once per blob (types.Index).
  UF2's families are a map. TRX's CRC is taken after its offsets are
  checked. Zip members whose bytes overlap are listed bad, as Python's
  zipfile refuses them: re-reading them was quadratic, and they make the
  non-recursive zip bomb. The JSON writer grouped facts pairwise (18 s
  for a UF2 of 8192 families); it uses a map now. (6) A failed stream
  is charged the larger of what it made and what it held. With nothing
  left, no stream is decoded. (7) The text output escapes C0, DEL, C1,
  U+2028-202E, U+2066-2069 and bytes that are not UTF-8 as `\xNN`, and a
  backslash as `\\`. The JSON was already escaped by std.json; a test
  parses it back. **Tests.** In `zig build test`, the proofreader's
  crafted squashfs (size, fragment) and UBI (lnum) images, built in the
  tests. Each panicked before the fix, checked by putting the old line
  back. `types.sweep` runs a crafted-header test per parser (squashfs on
  an uncompressed image built in the test, JFFS2 and UBI with their CRCs
  made good again, cpio's and the BCM tag's text fields, zip, UF2, ESP
  image and table, MCUboot, TRX, TP-Link, SEAMA). It sets every declared
  size, offset, count and index to 0, 1, 2, max, max-1, half, the blob's
  length either side, past the blob and the original either side. Also
  tested: the JFFS2 bomb's peak memory (under 4 MiB; 200 MiB before),
  zip overlap, the EOCD index against the scan, UF2 by family, a failed
  stream's charge and the decoder quota, and the text escaping. Gate
  `unpack` (230 cases) gains `adversarial`: a 4 MiB blob per format
  (zip, cpio, UF2, JFFS2, UBI, TRX, squashfs, MCUboot, ESP table, gzip,
  xz; images.py's `adv_*`), each under 60 s and a memory bound on the
  Debug build (0.1-5 s, 26-95 MiB measured). `otadata` checks the boot
  slot against ESP-IDF's otatool.py: its switch_ota_partition, with an
  in-memory target, writes the otadata of nine switches across three
  slots. The ESP table is compared on offsets and sizes.
  requirements.txt is pinned with every release file's sha256
  (pin_hashes.py, from PyPI's JSON) and installs with
  `--require-hashes`. **Not done.** MCUboot and TRX are not given an
  extent. Their failed parses are cheap, so a header every 32 bytes is
  linear, but slow in Debug: 5 s for 4 MiB of MCUboot headers.
  **Findings, not fixed here.** Zig 0.16's std xz never checks a
  block's CRC32/CRC64/SHA-256 (`// TODO` in xz/Decompress.zig), so unpack
  accepts an xz stream with a wrong check. `jsonName` cuts a name that
  is not UTF-8 at about 1000 bytes (a 4096-byte buffer).
  *Hardening merged (c2a8c1e, 2026-12-10):* the proofreader's ten crafted
  files rerun on the Debug build under --max-bytes 4096 -- no panic, each
  exit 0 or 1, at most 2.1 s and 46 MiB (before: zip magics 300+ s on
  Debug, the JFFS2 bomb 1.5 GiB, the bad-CRC streams 10 s ReleaseFast);
  the reference venv reinstalled with --require-hashes. Gate unit, fmt,
  formats (123 ELFs), agent, python (161), unpack (230): 0 failed, 0
  skipped. Open: Zig 0.16's std xz does not verify block checks (a
  corrupted xz stream is accepted); MCUboot and TRX have no extent.
  *Design, the leftovers (2026-12-11): big-endian SquashFS, the xz
  check, UBIFS.* Three stages, each committed with its test.
  (1) *SquashFS 3.x, both endians; 4.0 big-endian.* "Big-endian
  squashfs" in the field is the 3.x format (2006-2009: `sqsh` on
  big-endian MIPS and PowerPC routers, `hsqs` on little-endian ones),
  whose byte order is the target's and whose headers are packed C
  bitfields; 4.0 fixed the order to little-endian. In scope: 3.0 and
  3.1 in both byte orders (the superblock at its packed offsets, the
  12-byte inode header with type:4/mode:12, directory inodes with
  size:19/offset:13 and the long form's size:27/offset:13, the 9-byte
  directory header and 5-byte entries with offset:13/type:3, files with
  a 64-bit start and 32-bit block words, 16-bit device numbers, the
  check byte after a metadata header when the image's flags ask for
  it), with zlib and with OpenWrt's LZMA (squashfs-lzma of Kamikaze:
  each block a raw LZMA1 stream, lc=3 lp=0 pb=2, no header, an end
  marker), told apart per block by zlib's two header bytes as 7-Zip
  does. Also 4.0 with the `sqsh` magic read as 4.0 with every integer
  big-endian: squashfs.zig's reader takes the byte order as a
  parameter, so this costs nothing, but no tool here writes or reads
  such an image (mksquashfs cannot, unsquashfs and 7-Zip refuse it), so
  it is tested on a crafted image only and said so. Out of scope:
  1.x and 2.x (other inode layouts, 2.x's 32-bit tables), the other
  vendors' LZMA framings (DD-WRT's properties byte, Broadcom's and
  Ralink's variants that sasquatch brute-forces), 3.x's uid/gid tables
  (owners are not reported for any format). Where: squashfs.zig (the
  3.x superblock, inodes and directories beside the 4.0 ones, the
  metadata, fragment and data readers shared), decomp.zig `lzmaRaw`.
  Reference: 7-Zip (7z on the PATH; 26.03 here), which reads 3.x in both
  orders -- `7z x` for every regular file's bytes, `7z l -slt` for the
  links' targets -- on (a) OpenWrt Kamikaze 8.09's ar71xx root.squashfs
  (3.0, big-endian, LZMA; fetch.sh --unpack, pinned by sha256) and (b)
  images of the check's source tree from a small 3.x writer in
  unpack/images.py, both byte orders, zlib, with and without fragments
  (mksquashfs 4.x cannot write 3.x, and no 3.x mksquashfs is here).
  Unit tests: committed fixtures of both orders from the writer, the
  mutation test and the declared-number sweep on them.
  (2) *The xz check.* std's xz decoder reads each block's check and
  drops it. decomp.zig verifies after decoding, from the stream's own
  index: the footer (its CRC32, flags equal to the header's) gives the
  index, whose records give each block's unpadded and uncompressed
  size; the blocks must add up to the stream and the output exactly,
  and each block's CRC32, CRC64 or SHA-256 (ids 1, 4, 10; id 0 has
  none; the reserved ids are sizes only, as xz skips them) is computed
  over its slice of the output and compared. A mismatch is
  `error.Corrupt`, charged as any failed stream. Tests: a unit test per
  check type on committed streams with one byte flipped in the block's
  data, in its check and in the index; the gate's `streams` case flips
  bytes in an xz made by `xz --check=crc32/crc64/sha256` and asks
  `xz -t` the same question (refused by both, or accepted by both).
  (3) *UBIFS* (the kernel's ubifs-media.h), in unpack/ubifs.zig: a
  volume is LEBs of `leb_size` (the superblock's) at lnum x leb_size --
  ubi.zig already lays a volume out so, an unmapped LEB erased; a bare
  mkfs.ubifs image is the same. The superblock node (LEB 0: sizes, the
  key format and hash, the format version, the default compressor), the
  newest valid master node of LEBs 1 and 2 (the root index node's
  lnum:offs:len), then the index walked from the root: index nodes'
  branches down to level 0, whose branches name the leaves by key --
  inode nodes (mode, size, a symlink's target or a device's number in
  the inode's data), directory entries (parent, name, inode, type) and
  data nodes (inode, block; none, LZO, zlib's raw deflate, zstd). Every
  node read is checked: magic, CRC32, its type against its key, its
  length against its LEB. The tree is then named from inode 1: a
  directory's entries by parent, a file's blocks of 4096 placed by
  block number (a hole is zeros, the size is the inode's). Bounds, as
  the other filesystems': each index node visited once (a set of
  lnum:offs; a second visit or a level that does not fall is Corrupt),
  the entry limit, a file's size and every node list charged to
  --max-bytes, a directory entered once (a loop is Corrupt), depth and
  path length as squashfs's. Not read: the journal (an image whose log
  holds uncommitted nodes is read as of its last commit, said in a fact
  when the log is not empty), xattrs, encrypted or authenticated
  volumes (Unsupported), the orphan and LPT areas. Reference:
  ubireader_extract_files (already pinned) on (a) a real mkfs.ubifs
  image, OpenWrt 23.05.5's at91 sam9263ek ubifs-root.ubi (fetch.sh
  --unpack, pinned), which also tests ubi.zig on a ubinize-made image,
  and (b) images of the check's source tree from a UBIFS writer in
  unpack/images.py for each compressor and a multi-level index, alone
  and inside a UBI. Unit tests: a committed fixture from the writer,
  the mutation test, the sweep with node CRCs made good, and crafted
  loops (an index node naming itself, a directory holding its parent).
  *Done, stage 1 (2026-12-11): SquashFS 3.x and big-endian.* As
  designed: squashfs.zig reads 3.0 and 3.1 in both byte orders (`sqsh`
  is a second strong magic in the walk) and a `sqsh` 4.0 big-endian;
  `decomp.lzmaRaw` is OpenWrt's bare LZMA block. Facts: `version`,
  `big_endian`, and for 3.x the `compression` its blocks turned out to
  be. Tests: four committed 3.x fixtures (both orders; zlib, LZMA with
  the check byte, stored without fragments; the long inodes) read to
  the same tree and the 4.0 fixture's bytes, mutated (1600 rounds), and
  swept -- the stored one at every byte, word and long of its
  superblock and tables; the 4.0 crafted image built big-endian reads
  as the little-endian one. Gate `unpack` (275 cases): `squashfs3`,
  eight images from images.py's `Squashfs3` writer and Kamikaze 8.09's
  ar71xx root.squashfs (416 files, 178 links, 689 names) against 7-Zip
  26.03 -- `7z x -so` for every file's bytes and every link's target,
  the listing for the kinds (extracted to a directory 7-Zip rewrites
  absolute link targets and drops climbing ones, so its stdout is
  compared instead). Not compared: device numbers (7-Zip does not list
  them; the fixtures' are checked in the unit test). Not done: 1.x/2.x,
  the other vendors' LZMA framings. **Found by the fuzzing, fixed:**
  std's LZMA1 dictionary (`lzma.Decode.CircularBuffer.set`) appends
  where it should overwrite once it has wrapped, so *any* `.lzma` or
  SquashFS-LZMA stream longer than its dictionary ran into an assertion
  (Debug) or memory it did not own (ReleaseFast): `xz --format=lzma
  --lzma1=dict=4096` of 20 kB dumped core on the base's build, a valid
  file, no mutation needed. decomp.zig now drives std's `Decode.process`
  over its own flat output (`LzmaOut`: bounded by the caller's maximum,
  a distance checked against the output and the dictionary size); test
  "an .lzma stream longer than its dictionary" on a committed stream.
  (That driver kept std's end test for a stream of unknown size, which
  was wrong: see the proofreading below. "Long streams decode" was true
  of that 20 kB one only.)
  Fuzzing through the command (Debug build, byte flips and cuts,
  `--max-bytes` 64 MiB): 1200 runs over the Kamikaze image, the four
  fixtures and the small-dictionary stream, every exit 0 or 1, the
  slowest 0.8 s -- after the fix; before it, 1 panic in 750.
  *Done, stage 2 (2026-12-11): the xz check.* `decomp.xzVerify`, run on
  every xz stream std has decoded (the `xz` format and SquashFS's xz
  blocks): the footer's flags against the header's, the index's records
  walked from byte 12 -- each block's padded size and what it
  decompressed to must add up to the index's offset and to the output
  exactly, which std does not check either -- and each block's CRC32,
  CRC64 or SHA-256 compared with the bytes it made (the check sits
  after the block's padding: the index's unpadded size leaves the
  padding out). A mismatch is Corrupt; the stream is not unpacked.
  Tests, failing before (verification switched off: 9 of 620 flips
  accepted with other bytes, the lying index accepted): "xz: a block's
  check is verified" -- committed streams of each check and one of four
  blocks, a byte flipped every seventh offset and at every offset of
  the check and the stream's end: refused, or (at most 4 times a
  stream) the same bytes -- and "an index that does not add up". Gate
  `unpack` (282 cases): `xz-check`, 113 one-byte flips over `xz
  --check=crc32/crc64/sha256` streams, each refused by `xz -t` and by
  unpack (on the base's build 40 of them -- every flip inside a CRC64 or
  SHA-256 check -- were unpacked). Fuzzing through the command: 1000
  runs over the five xz fixtures, 999 refused, none wrong, no crash.
  **Finding, not fixed (std's, harmless to the bytes):** std's LZMA2
  decoder does not require a chunk's range coder to end at zero, so a
  flip in a chunk's last byte can decode to the same bytes, which then
  pass their check; `xz -t` refuses such a stream, unpack accepts it
  with the right contents. The unit test and the gate case allow for
  exactly that (same bytes, a bounded count) and nothing else.
  *Done, stage 3 (2026-12-11): UBIFS.* unpack/ubifs.zig as designed,
  format `ubifs` (a strong magic: every node starts with it, only a
  4096-byte superblock node starts a volume): found at a UBI volume's
  start (ubi.zig's layout is the LEB mapping: lnum x leb_size, an
  unmapped LEB erased) or as a bare mkfs.ubifs image. Facts: `leb_size`,
  `leb_cnt`, `fmt_version`, the default `compression`, the `commit`
  number, `uncommitted_buds` when the log holds reference nodes. The
  master is the newest valid node of LEBs 1 and 2, as the kernel takes
  it. Hardening: every node read is bounds-checked against its LEB and
  the volume, CRC-checked, its type and key compared with the index's,
  and its length charged to --max-bytes (an index of n/20 branches all
  naming one 4 KiB node would otherwise be 200 x the image in CRC
  work); an index node is visited once and its level must fall by one;
  a directory is entered once; a file's size is charged before its
  buffer is made (an inode of 2^40 bytes is TooLarge, not an
  allocation); names go through the writer's path check like every
  format's. A data node that fails is its file's `bad`, the rest read.
  Tests (ubifs.zig): four committed fixtures from images.py's `Ubifs`
  writer (LZO, deflate, zstd, stored; a two-level index, holes, a hard
  link, both device encodings' 4-byte form, a fifo) read to the same
  tree and the SquashFS fixture's bytes; the mutation test (1200
  rounds); a sweep of every byte, word and long of every node's first
  64 bytes and every index branch with all CRCs made good again (about
  30 000 images); an index node naming itself, a branch repeated, a
  level that lies; a directory holding its parent or the root; an entry
  without an inode; a failed data node; three master nodes a LEB with
  the older ones naming an older root; the 2^40 inode; an encrypted
  volume Unsupported. Gate `unpack` (330 cases): `ubifs` -- the writer's
  volumes of the check's tree with each compressor, a fanout-3 index in
  15 KiB LEBs, and one inside a UBI, and OpenWrt 23.05.5's at91
  ubifs-root.ubi (mkfs.ubifs' zlib volume in ubinize's image: 888
  files, 197 links, 1192 names; the first kernel-tool-made UBI and
  UBIFS in the check) -- every file's sha256 and link's target against
  ubireader_extract_files; `hostile` gains a UBIFS volume with `../`
  and absolute names, a name twice, a name through a link and a device
  (nothing outside DIR, three refusals); `adversarial` gains the
  one-node index with a 2^40 inode (0.25 s, 37 MiB under --max-bytes
  16 MiB). Fuzzing through the command: 1320 runs over the five
  fixtures, a volume in a UBI and the OpenWrt image, every exit 0 or 1,
  the slowest 1.0 s. **Not done / differences.** The journal is not
  replayed (a dump of a mounted device is read as of its last commit;
  no such image was tested). Device numbers are not compared with
  ubireader (it needs root to make a node, and wants the 8-byte
  encoding); it extracts a fifo as a directory, so the gate's images
  have none (the fixtures do). ubireader reads the *first* master node
  of a LEB where the kernel and unpack take the newest: the
  three-master fixture is unit-tested only. The writer's volumes are for
  readers, not for mounting: their LEB properties tree and orphan area
  are erased.

  *Proofreading (2026-12-11).* Five findings on the leftovers, each
  with a test that failed first.
  (1) **A UBIFS data node shorter than its header panicked** (index out
  of bounds, exit 134): leaf() read the size at 40..44 before asking
  whether the node had 48 bytes. Fixed (the size and compressor are
  read only from a node long enough; a short one is its file's `bad`).
  The audit: the inode (160), entry (58) and index (28) reads were
  already behind their minimum, the superblock and master are read at
  their fixed lengths. The sweep had missed it because it changed a
  node's length but not its branch's, so the two disagreed: a new test
  shortens every leaf of the stored fixture to 25 lengths together
  with its branch, both CRCs made good (it panicked before).
  (2) **A valid `.lzma` of unknown size was cut short and reported
  good.** lzmaParams ended the loop, as std does, when the range
  coder's code was 0 between two symbols; that is true at the end
  marker but can be true anywhere (the proofread's 24 MB stream: 1.4 MB
  written, exit 0). A stream of unknown size now ends at its end
  marker only; without one the input runs out and the stream is
  refused, which is what `xz -t` does ("Unexpected end of input").
  lzmaRaw (SquashFS 3.x blocks) is the same function. The xz path
  (std's lzma2) has no such test: each chunk is decoded to its declared
  size. Fixtures: images.py's `lzma_literals`, an encoder of literals
  only -- a run of zero bytes is a run of zero bits, the coder's `low`
  stands still and the code is 0 from the fifth byte on --
  run-literals.lzma (210 bytes for 6009; the old decoder returned 4)
  and run-nomarker.lzma, both checked against xz. Gate `unpack`, case
  `lzma`: four generated 3 MiB streams (seeded; dict 4096 / lc0 lp2
  pb0 / lc1 lp3 pb1 / lc4 pb4) byte for byte with `xz -dc`, and the two
  fixtures. (No seed of forty 2 MB streams hit a zero code with xz's
  own encoder: the generated streams guard the settings, the fixture
  the bug.)
  (3) **UBIFS work was quadratic in names.** A file was built again,
  and its size charged again, for every entry naming its inode. A file
  is now built once (`files`, by inode); every index branch is charged;
  and the index must be in key order with no inode or data key twice
  (UBIFS keys are unique; an entry's key may repeat, as colliding names
  do), so 20 000 branches to one data node are Corrupt. Tests: the
  fixture fs-names.ubifs (300 entries to one inode: 300 names, one
  buffer, inside 400 KiB of budget), a repeated and a misordered key;
  gate `adversarial` ubifs-names and ubifs-dup (2 MiB, 20 000
  branches: 0.55 s and 0.08 s under the default budget; 40 s before).
  (4) **SquashFS charged nothing for what a data block decompresses
  to**, and decompressed a block again for every entry naming its
  inode (3.x and 4.0 alike: 76 s for a 4 KiB image). data() now charges
  the bytes made, TooLarge passes through, and a regular file is read
  once per inode (`files`). Metadata and fragment blocks were charged
  and cached already. Test: fs3-names.sqfs (50 entries to one inode of
  size 1 over a megabyte of zeros: TooLarge under 512 KiB, one megabyte
  charged under 3 MiB); gate `adversarial` squashfs3-names (4000
  entries, LZMA: 0.18 s).
  (5) **The gate did not compare modes.** It now does, for files and
  directories: SquashFS 4.0 against `unsquashfs -lls`, 3.x against
  7-Zip's listing, UBIFS against `ubireader_list_files` (a run a
  directory, so every directory of one writer image and five of the
  OpenWrt image's). Owners are not compared: unpack records none.
  *Checked, no change:* UBIFS inside UBI makes no assumption about
  ubi.zig's output -- the volume ubi.zig assembles is walked as any
  blob is, every offset checked against its length.
- **FT-2. The Cortex-M MPU, then Cortex-R and ARMv8-R (PMSA)** (M).
  No MPU is modelled on any M core (arm/m/cpu.zig:2060; TT reports no
  region), so MPU-enabled FreeRTOS and Zephyr builds and TF-M's
  isolation do not fault as hardware does; there is no R5 or R52.
  Automotive, baseband and storage-controller firmware. Reference:
  QEMU's M-profile MPU and its cortex-r5f and r52, instruction for
  instruction.

  *Design (2026-12-10).* Three stages, each verified and committed on
  its own; the reference throughout is QEMU 11.1.1's (target/arm/ptw.c
  get_phys_addr_pmsav7 / pmsav8_mpu_lookup, hw/intc/armv7m_nvic.c's MPU
  registers, m_helper.c's MemManage and v7m_tt), compared by an arch
  suite under tests/firmware/arch/ traced instruction for instruction by
  run_arch.py against `oracle_qemu.py` / `oracle_a32.py`, as every other
  suite is (and so in the gate's `arch` group).
  (1) *The M-profile MPU*, in src/arch/arm/m: `mpu.zig` beside nvic.zig
  holds the registers (banked by Security state: CTRL, RNR, the region
  registers, MAIR0/1 on v8-M) and the lookup -- PMSAv7 (RBAR/RASR, the
  region size and its eight subregions, highest region wins, the
  background map under PRIVDEFENA, AP and XN, the system space always
  XN) and PMSAv8 (RBAR/RLAR at a 32-byte granule, two hits a fault, the
  v8.1-M PXN) -- and the SCS reads and writes of 0xd90-0xdc4 (and the
  NS alias) go to it. Region counts as QEMU's: 8 on the M3/M4/M7, 16 on
  the M33/M55, none on v6-M (MPU_TYPE reads 0, as now). The check is
  the space's `Mmu` hook (identity, as the SAU's is): installed only
  while an MPU is enabled or the SAU is there, so a core whose MPU is off
  has no hook and runs exactly as today (the corpus identical against
  the reference). `translate` refuses a data access or a fetch the
  region does not allow (`error.Translation`, the Cpu remembering MPU
  rather than SAU); the engine's data and fetch faults then become
  MemManage DACCVIOL with MMFAR / IACCVIOL (banked by Security state on
  v8-M), escalating as any fault does. HFNMIENA: at negative priority
  (FAULTMASK, HardFault or NMI active) the MPU is off unless it is set.
  `probe` keeps the fast path: a page is cached only if no region edge
  falls inside it, and the TLB is flushed when anything it answered on
  changes (an MPU write, privilege, negative priority, Security state).
  Fetch permission is decided when a block is lifted, so an MPU write
  flushes the block cache (`tb_flush`, as an SAU write does) and the
  block key carries the privilege and the negative-priority bit while the
  MPU is on. The vector table is read with no MPU check (QEMU's
  arm_v7m_load_vector); ARMv8-M stacking faults become MSTKERR and
  unstacking MUNSTKERR (v7m_stack_write/read), checked at the privilege
  QEMU uses. TT reports MREGION/MRVALID and R/RW from the MPU.
  Suite: tests/firmware/arch/mpu, one source tree built per core --
  cortex-m3 (mps2-an385), m4 (an386), m7 (an500), m33 (an505, PMSAv8)
  and m55 (an547) -- with faults and their status registers, region
  overlap, subregions and background, unprivileged access, XN, HFNMIENA,
  the v8 MAIR/TT reports and a FreeRTOS-MPU-style task switch (two
  unprivileged tasks on PSP, the regions reprogrammed in PendSV).
  (2) *Cortex-R5/R5F* (ARMv7-R): the A-profile frontend (src/arch/arm/a)
  with a PMSAv7 MPU in place of the MMU (CP15 c6 DRBAR/DRSR/DRACR,
  RGNR; SCTLR.M and .BR), the same A32/T32 decoder and lifter (ARMv7-R
  is ARMv7-A's instruction set with SDIV/UDIV and without the MMU and
  the Security Extensions), its aborts in DFSR/DFAR/IFSR/IFAR as QEMU's
  PMSA short-descriptor codes. Board: QEMU's xlnx-zcu102 R5F (via
  qemu-system-aarch64), or a bare memory map if that cannot be booted
  alone. (3) *Cortex-R52* (ARMv8-R AArch32) on mps3-an536: the PMSAv8-32
  MPU at EL1 (PRBAR/PRLAR, MAIR) and EL2 (HPRBAR/HPRLAR) as two stages,
  Hyp mode, and the GICv3 the A-profile frontend already has. What
  differs from the A profile is said in the stage's notes.
  Out of scope: caches and MAIR's attributes beyond being stored (QEMU
  stores them only), the Cortex-M0+'s optional MPU (QEMU has none), the
  M-profile lazy-FP MLSPERR path beyond what QEMU reaches, and
  multi-core R clusters (lockstep is one core to software).

  *Stage 1 done (2026-12-10).* The M-profile MPU as designed, in
  arm/m/mpu.zig (registers, PMSAv7 and PMSAv8 lookups, five unit tests)
  and arm/m/cpu.zig (the access hook, MemManage, MSTKERR, TT). One
  correction to the design: region counts are what QEMU's boards report,
  not the cores' defaults -- 8 on the M3, M4 and M33 (an505's MPU_TYPE is
  0x800), 16 on the M7 (an500) and M55 (an547). The suite,
  tests/firmware/arch/mpu (t_pmsa7 or t_pmsa8, and t_task), runs as
  `arch-mpu-m3/m4/m7/m33/m55` in the arch group, each trace equal to
  QEMU's instruction for instruction; two new test boards,
  tests/firmware/machines/mps2-an386.json and mps2-an500.json.
  Two fixes outside the MPU that the suite needed, both as QEMU's
  do_v7m_exception_exit: *tail-chaining* (an exception pending that may
  preempt what a return goes back to is taken on the frame still
  stacked; ladybug unstacked and stacked it again, so the handler saw
  the background's r0-r3, r12 and flags instead of the last handler's --
  a FreeRTOS yield, SVC then PendSV, needs it), and *FAULTMASK cleared
  on an ARMv7-M exception return* (it was cleared only on v8-M). The
  first moves the reference trace of upy-c and upy-lua (nRF51 MicroPython
  takes a tail-chained interrupt at #139649, where r0-r3 and the flags
  are now the last handler's; the other 124 runs are identical against
  the pre-FT-2 reference), so the trace checks are to be run against a
  reference built from this commit.
  Left, as findings: an ARMv7-M stacking or unstacking fault still locks
  up where QEMU derives MSTKERR/MUNSTKERR (STKERR/UNSTKERR) and goes on;
  ARMv8-M across Security states unstacks and takes the pending exception
  at the next boundary rather than tail-chaining (QEMU tail-chains;
  untested, no suite crosses states with one pending); the default
  map's execute-never for fetches is not checked while the MPU is off;
  sub-word reads of the MPU registers are not RAZ as QEMU's; and
  machines/mps2-an505.json (FT-7's area) still has no MPU note.
  *Not done:* stage 2 (Cortex-R5/R5F, the CP15 PMSAv7 MPU on the
  A-profile frontend, against QEMU's xlnx-zcu102 RPU) and stage 3
  (Cortex-R52, ARMv8-R AArch32 with the two-stage EL1/EL2 PMSAv8-32 MPU
  and GICv3 on mps3-an536), each with its machine file and suite. What
  stage 2 starts from: a/cpu.zig's `syncMmu`/`mmuTranslate` is where an
  MPU lookup replaces the walk (the M side's mpu.zig PMSAv7 lookup
  carries over with DRBAR/DRSR/DRACR in place of RBAR/RASR), and its
  `setFaultRegs` the PMSA fault codes.
  *Merge gate (2026-12-10, Debug of 96d8115 -- FT-1, FT-2 stage 1, FT-7
  merged -- against 4abc113's ReleaseFast):* every check passed but trace,
  trace-opt1, trace-defer and jit-a64, each differing on upy-c and upy-lua
  alone (the tail-chain fix); against 96d8115's own ReleaseFast all four
  126 identical; 0 failed, 0 skipped. Arch mpu-m3/m4/m7/m33/m55 2/2 each.
  *Proofreading:* the tail-chain and FAULTMASK change is QEMU's on every
  variant QEMU has (a v6-M t_tail on microbit shows the old behaviour
  wrong; t_tailfp on M4/M33/M55 lazy and eager); the MPU lookup as
  get_phys_addr_pmsav7/pmsav8_mpu_lookup; the SAU unchanged in cost.
  Found, a fix in hand: every M3/M4/M7 restore flushes the block cache
  (mpu regions default 8), fuzzing ~2.5x slower; a lazy-FP save the MPU
  refuses becomes a SecureFault (QEMU: MemManage MLSPERR); v8-M
  unstacking the MPU refuses locks up (QEMU: MUNSTKERR).

  *Proofreading fixes done (2026-12-10).* Four of the proofreader's
  findings, each against QEMU 11.1.1 (m_helper.c, armv7m_nvic.c). (1) A
  core restore dropped the block cache whenever the core had MPU regions
  (every M3/M4/M7: `tb_flush = ... or regions != 0`), so `ladybug fuzz`
  on tests/firmware/fuzz/parser.json (M3, seed 1, 20000 execs) ran at
  about half the pre-FT-2 rate; it now drops them only when the restored
  SAU or MPU is on (blocks lifted under the MPU are keyed MODE_MPU, so
  with it off none can match). ReleaseFast, rounds interleaved, pre-FT-2
  / FT-2 / this fix: 28.3-28.9k / 12.9-13.2k / 23.5-23.8k exec/s (three
  rounds, the final build), and 23.5-25.8k / 10.2-11.3k / 19.4-20.7k
  (five rounds, a busier host). The remaining ~17% is not the flush;
  not found (see the finding below). Unit test: "a core restore drops the block cache only when the
  MPU it restores is on". (2) Lazy FP preservation is QEMU's
  v7m_preserve_fp_state: saved as the context FPCCR recorded (S, USER,
  HFRDY clear for negative priority) rather than the running code; the
  MPU's refusal a MemManage MLSPERR (it was a SecureFault on every core),
  the SAU's SecureFault LSPERR, a bus error BusFault LSPERR, a context
  without the FPU a NOCP UsageFault; pended and escalated by FPCCR's RDY
  bits (armv7m_nvic_set_pending_lazyfp), taken at once only if it may
  preempt -- otherwise the FP instruction completes and the fault waits
  (from an SVC handler, until its return tail-chains to it). For that,
  exception entry and VLSTM set FPCCR's RDY bits as UpdateFPCCR does
  (MMRDY, BFRDY, UFRDY, SFRDY, HFRDY from the priority; HFRDY was always
  set, the others never), an FP instruction sets FPCCR.S to its Security
  state and, in Secure state, starts a context with CONTROL.SFPA (it set
  FPCA only), and an ARMv8-M FPCCR write keeps S, SFRDY, UFRDY and the
  Secure-only bits. (3) Stacking and unstacking faults are QEMU's on
  ARMv7-M too, its v7m_push_stack/v7m_stack_read being the same for both:
  a frame word refused or failing pends MemManage MSTKERR/MUNSTKERR (or
  SecureFault, or BusFault STKERR/UNSTKERR), escalated to HardFault by
  priority as well as by being disabled (only the latter before); an
  entry takes it if more urgent, a return takes it on the frame still
  stacked (r0-r3 and r12 as far as popped) where both profiles locked
  up; a failure in the FP part of a return zeroes S0-S15 and FPSCR and
  the return completes, the fault taken after. A lockup is left only
  where QEMU aborts (HardFault itself cannot preempt). (4) The gate
  runs the proofreader's tests: v6m t_tail (the tail-chain fix on
  microbit), and in the mpu suites t_unstk (M3, M4, M7, M33, M55),
  t_lsperr (M4, M7, M33) and t_tailfp (M4, M7, M33, M55; lazy and
  immediate FP stacking), the FP ones built softfp for each core's FPU;
  each UART and trace equal to QEMU's. A v7 return that tail-chains now
  traces its exception_return before the new exception_entry (it came
  after, pointing at the new handler; unit test "a tail-chained ARMv7-M
  return traces the return, then the entry"). Unit test for (3) on v7:
  "an ARMv7-M return whose frame the MPU refuses takes MemManage
  MUNSTKERR on it". Not done: t_lsperr on the M55 -- QEMU's MVE keeps
  FPSCR.LTPSIZE, which the unwritten FP frame's FPSCR of 0 sets to 0, and
  its next LE then takes an INVSTATE UsageFault (escalated); ladybug has
  no LTPSIZE (nor VPR, which QEMU's lazy save also stores, at FPCAR+0x44).
  Findings, left: FPCCR (and FPCAR, FPDSCR) are one register, not banked
  by Security state, with SPLIMVIOL not kept, no TS (S16-S31) stacking
  and MONRDY never set (no DebugMonitor); immediate (LSPEN clear) FP
  stacking does not zero S0-S15 and FPSCR afterwards as QEMU's does; a
  new FP context merges FPDSCR's modes into FPSCR where QEMU sets FPSCR
  to FPDSCR; an ARMv8-M exception return emits no exception_return trace
  event at all, and its INVPC/INVIS faults stack a new frame where QEMU
  tail-chains on the old one; the exception_entry event names the
  exception asked for, not a derived one taken instead; and the M3
  fuzz loop's remaining ~17% against pre-FT-2 (no profiler here; the
  flushes are cheap; the candidates are the larger NVIC copied per
  restore, `mode()`'s MPU test per block and ipsr/faultmask now in
  `engine_state`). The trace corpus gains arch/v6m/t_tail (127 runs).
  *Merge gate (2026-12-10, Debug of 8a59f72 against 96d8115's
  ReleaseFast):* 0 failed, 0 skipped; the corpus 127, every trace
  identical. *The ~17% re-measured by the orchestrator on the merged
  ReleaseFast, an idle host, three rounds interleaved:* `ladybug fuzz`
  parser.json (M3, seed 1, 20000 iters) 28,062-28,601 exec/s against
  pre-FT-2's (4abc113) 28,295-28,596 -- no gap; the coder's figure was
  its own build on a loaded host. Nothing left of the regression.

  *Design, stages 2 and 3 (2026-12-10).* The reference is QEMU 11.1.1
  again (target/arm/ptw.c get_phys_addr_pmsav7 and pmsav8_mpu_lookup,
  helper.c's cp15 tables for a PMSA core, tcg/cpu32.c's cortex_r5_initfn,
  cortex_r5f_initfn and cortex_r52_initfn), compared instruction for
  instruction by an arch suite under tests/firmware/arch/ as stage 1's.
  (2) *Cortex-R5/R5F* stays in the A-profile frontend: a `Model` with
  `pmsa` (its MPU regions, 16 as QEMU's pmsav7_dregion) is a PMSAv7 core;
  every A-profile model has 0 and takes none of the new paths (its traces
  identical to the reference). A new src/arch/arm/a/pmsa.zig holds the
  regions (DRBAR, DRSR, DRACR, RGNR -- stored as written, as QEMU's
  pmsav7_write) and get_phys_addr_pmsav7's A/R-profile lookup: the
  default map (0-0x7fffffff RWX, 0x80000000-0xefffffff RW, 0xf0000000 up
  RW, X only with SCTLR.V), the background region for PL1 with SCTLR.BR,
  the highest enabled region wins, eight subregions from 256 bytes,
  misaligned or zero-size regions skipped, AP 7 reserved (no access). A
  PMSA core always has the space's `Mmu` hook (identity): QEMU looks every
  access up, MPU off or on (the default map's execute-never), so a fetch
  above 0x80000000 aborts with SCTLR.V clear. A refusal is
  `error.Translation` with the fault as QEMU's arm_fi_to_sfsc writes it
  (permission 0x0d, background 0x00) in DFSR/IFSR, the address in
  DFAR/IFAR, through the existing onMemFault/setFaultRegs. `probe` caches
  a data page only where no region edge or disabled subregion falls in
  it; an MPU or SCTLR write flushes the TLB and the block cache (fetch
  permission is decided at lift; blocks are keyed by privilege already).
  CP15 as QEMU's R5 has it: the c0 MIDR space (unlisted op2 read the
  MIDR, CTR and TCMTR 0), MPIDR with the U bit, the ID registers
  QEMU's, no ACTLR (UNDEFINED), no TTBR/TTBCR/DACR/PAR/ATS (UNDEFINED),
  ATCM/BTCM region registers RAZ/WI (QEMU models no TCM memory), SCTLR
  resetting to 0 (V from the machine) and kept as written, alignment
  faults only with SCTLR.A (aprofile_require_alignment for PMSA); the
  R5F's VFPv3-D16 with QEMU's FPSID, MVFR0 and MVFR1. Board:
  tests/firmware/machines/zcu102-rpu.json, QEMU's xlnx-zcu102 booted on
  its first RPU core (`qemu-system-aarch64 -M xlnx-zcu102 -smp 6
  -global xlnx-zynqmp.boot-cpu=rpu-cpu[0] -kernel`: the A53s stay
  powered off, the R5F starts at the ELF's entry in SVC mode with
  SCTLR.V): DDR at 0, the OCM at 0xfffc0000, the Cadence UART0 at
  0xff000000 (a transmit-side model, plugins/cadence_uart.lua). The
  oracle (oracle_a32.py) gains the QEMU binary and its extra arguments;
  the suite tests/firmware/arch/r5 (`arch-r5`) has the decoder's
  basics on the R5F, its CP15, and the MPU: faults and their status
  registers, regions and subregions, overlap, the background region,
  unprivileged access, XN, the default map, and an RTOS-style switch
  between two unprivileged tasks with their regions reprogrammed in the
  SVC handler.
  (3) *Cortex-R52* (ARMv8-R AArch32) on qemu-system-arm -M mps3-an536:
  reset in Hyp mode (QEMU's EL2-without-EL3 reset), Hyp's exception
  model (HVBAR, HSR, ELR_hyp, SPSR_hyp, ERET, HVC), PMSAv8-32 at EL1
  (PRSELR, PRBAR/PRLAR and the PRBARn/PRLARn aliases, MAIR0/1, MPUIR) and
  at EL2 (HPRSELR, HPRBAR/HPRLAR, HPRENR, HMAIR, HMPUIR) with EL2's as a
  second stage for EL1&0 under HCR.VM, the generic timer and the GICv3's
  distributor, redistributor and AArch32 system-register CPU interface,
  the CMSDK UART; a machine file and a suite against QEMU. A frontend
  of its own in all but the decoder, so it is staged after (2) and only
  if (2) leaves the room; what is not done is written here.
  Out of scope: the RPU's GIC and timers (no suite test takes an
  interrupt on the R5), lockstep and split clusters beyond one core,
  ECC and the TCMs' contents (QEMU has neither).

  *Done, stage 2 (2026-12-10); stage 3 not started.* The Cortex-R5 and
  R5F as designed, with what QEMU showed differently: t_cp15 reads and
  writes every CP15 register on QEMU's R5F (PL1 and User), and the
  table follows it. ACTLR reads 0 and ignores writes; DACR, PAR and
  ATS1Cxx exist (ATS writes PAR's short format: the page with NS, or the
  fault status and F); c7,c0,4 is a NOP, not WFI; TLBIALLIS UNDEFs;
  VBAR's low five bits read 0; User mode reads TPIDRURO and reads and
  writes TPIDRURW; SCTLR.TE takes exceptions in Thumb (PMSA cores
  only). The R5F's VFPv3-D16 has no fused multiply-add and no VCVTB/T
  half conversion (MVFR1's SIMDFMAC and FPHP are 0): a new decoder
  feature, `vfpv3`, that only the R5F sets. MPIDR has QEMU's U bit and
  CPU index; the machine-file key `"cpu_index"` (4 on zcu102-rpu.json)
  supplies the index. The suite tests/firmware/arch/r5 (`arch-r5`) holds
  t_cp15, the v7a suite's t_alu and t_mul, t_mpu (as ARM and as Thumb:
  the default map with SCTLR.V, regions, overlap, subregions, AP 0/5/6/7,
  XN, background faults with and without BR, disabled, misaligned and
  zero-size regions, LDRT/STRT, User mode, alignment, ATS, and a region
  changed under a cached page), t_task (two User tasks, the task region
  switched in the SVC handler, each other's data aborting) and t_vfp.
  All seven are equal to QEMU's trace instruction for instruction. Unit
  tests are in pmsa.zig, cpu.zig ("the Cortex-R5F") and vfp.zig.
  t_dflt was folded into t_mpu.
  Left for stage 3, the Cortex-R52 on mps3-an536, none of it started:
  Hyp mode and its exception model (HVBAR, HSR, ELR_hyp, ERET, HVC; the
  A-profile frontend has no Hyp mode), PMSAv8-32 at EL1 and EL2 with
  EL2's as a second stage, the GICv3's AArch32 system-register CPU
  interface (ladybug's is AArch64 only), the generic timer on it, the
  board's CMSDK UARTs at its addresses, and a suite.
  Findings, not fixed (each would move an A-profile trace or is outside
  the item):
  (1) on the A profile, the VBAR read returns the low five bits as
  written (QEMU masks them);
  (2) User-mode TPIDRURW access UNDEFs (QEMU allows PL0 read and write);
  (3) a PAR write (c7,c4,0) is ignored;
  (4) c7,c0,4 is WFI on v7 (QEMU NOPs it);
  (5) the Cortex-A15's SCTLR write is masked (QEMU stores it as written);
  (6) SCTLR.TE is not honoured on the A profile;
  (7) the Cortex-A9 executes VFMA, which QEMU UNDEFs (its MVFR1.SIMDFMAC
  is 0);
  (8) an A32 extra load/store with its SBZ bits set (seen: 0x00100ff4, a
  condition-failed LDRSH with bits 11:8 = 0xf) UNDEFs in ladybug where
  QEMU passes over it;
  (9) the R5's FCSEIDR reads 0 and ignores writes, while QEMU's is
  stored and offsets addresses below 32 MiB.
  *Stage 2 merge gate (2026-12-10, Debug of 15f0d62 -- the R5, the
  FT-5/FT-7 fixes -- against f559874's ReleaseFast):* 0 failed, 0
  skipped. *Proofreading:* the A profile unchanged (every new branch
  behind pmsa != 0; armv7 Linux 400M old 4.02-4.52 s, new 3.89-4.06 s);
  the R5 lookup as get_phys_addr_pmsav7 line for line; VFPv3-D16 and
  MVFR0/1 as cortex_r5f_initfn. Found, a fix in hand: an unaligned access
  crossing a 1 KiB boundary into a protected region is not split (QEMU's
  PMSA pagebits = 10: two lookups, DFAR the second part) -- the store
  lands in a read-only region; Thumb `SUBS PC, LR, #imm8` (f3de 8fxx) is
  UNDEFINED in the T32 decoder, so a Thumb handler under SCTLR.TE cannot
  return (a gap on every A-profile Thumb-2 kernel too).
  *Done, the proofreading's fixes (2026-12-10).* (1) The access split:
  `Mmu.granule` says where an access crossing a page is split (4 KiB by
  default: the A profile's VMSA and every other frontend unchanged); the
  R5's PMSA hook and the M profile's access hook (MPU or Security
  Extension) set 1 KiB, QEMU's pagebits for both, and the engine's
  second-part fault matching follows it, so DFAR/MMFAR name the second
  part's first byte. The M profile had the same gap (QEMU's mps2 boards
  split there too, an unaligned store into a read-only region landing in
  it); fixed with it. Tests: space.zig and engine.zig units; the r5
  suite's t_mpux (the proofreader's probes) and the mpu suite's t_unal
  (1 KiB, 4 KiB and a 32-byte region inside one page, all five cores),
  equal to QEMU's traces. (2) T32 SUBS PC, LR, #imm8 decodes (A-profile
  T32 only; the M profile still UNDEFs it) as A32's and lifts to the same
  exception return. User mode, UNPREDICTABLE, is now QEMU's UNDEF for the
  data-processing forms in A32 and T32 (it was a branch); System mode
  takes CPSR from its SPSR as QEMU's cpsr_write_eret (0 there: the mode
  stays, flags and masks cleared). The AArch64 core's AArch32 EL0 helper
  takes the extra argument. Tests: decode_a32.zig's pair; v7a's t_eret
  (Thumb handlers reached from ARM vectors: SVC from ARM and from Thumb,
  a data abort returned from with #4, User and System mode in ARM and
  Thumb), built for the r5 suite as t_eret and, with Thumb vectors under
  SCTLR.TE, as t_te; each equal to QEMU's trace and failing on 5766cdb.
  (3) `"cpu_index"` is refused for any architecture but armv4t, armv5te
  and armv7a (machine_file.zig's test; docs/machine-file.md).
  Findings, not fixed: (10) LDM with PC and ^ in User mode is a plain
  branch here, QEMU UNDEFs it (do_ldm) before any load; (11) MSR SPSR in
  System mode is ignored here, QEMU writes its banked_spsr[0] (an
  exception return there then differs); (12) on ARMv8 cores QEMU's
  exception return to an invalid mode sets PSTATE.IL, ladybug keeps the
  mode; (13) a split access reaches a device as single bytes, where
  QEMU's two parts keep their sizes (now at 1 KiB on the M profile with
  the Security Extension or an MPU on, before at 4 KiB).
  *The fixes' merge gate (2026-12-10, Debug of 0855509 against 15f0d62's
  ReleaseFast):* two failures, neither the change's: render ran out of
  disk (the root btrfs at 99%, 32 GB of it the main checkout's
  .zig-cache, cleared), and a64 t_el2c differed from QEMU once at #51125
  (x11 and pc) while the disk was full and the host loaded -- six reruns
  on the new and the previous build all match QEMU. render and arch
  rerun on the same build: render 127 identical, every arch suite full,
  0 failed, 0 skipped. t_el2c kept as a possible flake under load.

  *Design, stage 3 in detail (2026-12-10).* The reference is QEMU 11.1.1's
  mps3-an536 (hw/arm/mps3r.c) and cortex_r52_initfn, with ptw.c's
  pmsav8_mpu_lookup / get_phys_addr_twostage, helper.c's pmsav8r_cp_reginfo,
  el2 registers, take_aarch32_exception and arm_cpu_do_interrupt_aarch32_hyp,
  op_helper.c's msr_banked/mrs_banked and pre_hvc, and arm_gicv3_cpuif.c's
  AArch32 views; compared by tests/firmware/arch/r52 (`arch-r52`) through
  oracle_a32.py on `qemu-system-arm -M mps3-an536` (one core), traced
  instruction for instruction as the r5 suite is.
  **The core.** Still the A-profile frontend: `Model.named("cortex-r52")`
  is ARMv8 AArch32 (arch .v8a, SDIV/UDIV, CRC32; VFPv5/NEON D32 with QEMU's
  FPSID/MVFR0-2) with three new fields every other model leaves zero:
  `pmsa8` (the EL1 MPU is PMSAv8-32, `pmsa` = 16 regions), `hregions`
  (the EL2 MPU, 16) and `el2` (Hyp mode). Every new branch is behind one of
  them, so the A-profile and R5 traces cannot move. Hyp mode (0x1a) is a
  seventh bank (SP_hyp, SPSR_hyp; LR is User's, as QEMU's r14_bank_number),
  with ELR_hyp beside the banks; reset is in Hyp with A, I, F masked and the
  QEMU reset values (SCTLR 0x30c50838, HSCTLR 0). Exceptions taken to Hyp
  as arm_cpu_do_interrupt_aarch32_hyp: HVBAR + 0x04 UNDEF, 0x08 SVC/HVC,
  0x0c/0x10 aborts (HIFAR/HDFAR), 0x18/0x1c IRQ/FIQ, and 0x14 for any
  synchronous exception from below EL2; ELR_hyp the preferred return
  address (offset 0), SPSR_hyp, A/I/F set, T from HSCTLR.TE, E from
  HSCTLR.EE, HSR the syndrome QEMU builds (EC/IL/ISS: uncategorized,
  SVC/HVC with imm16, WFx, aborts with WnR and the long-format FSC). What
  goes to Hyp: anything raised in Hyp mode, HVC (pre_hvc: HCR.HCD makes it
  UNDEFINED), WFI/WFE from EL1/EL0 under HCR.TWI/TWE, and EL2 MPU (stage
  2) faults; everything else is taken at EL1 as on the R5. ERET (A32, and
  T32's SUBS PC, LR, #0) in Hyp returns to ELR_hyp with SPSR_hyp; a CPSR
  write by MSR or CPS into or out of Hyp is ignored (bad_mode_switch; QEMU
  also sets PSTATE.IL, which ladybug does not model: finding (12)).
  Banked MRS/MSR (ELR_hyp, SPSR_<mode>, r8-r14 of another mode) decode in
  A32 and T32 for the R52 alone, with msr_mrs_banked_exc_checks' UNDEFs
  (QEMU also takes them on `-cpu max`; ladybug's v8a32 keeps UNDEFing
  them, noted under this item).
  **The MPUs.** A new src/arch/arm/a/pmsa8.zig: PRBAR/PRLAR[16] with
  PRSELR, HPRBAR/HPRLAR[16] with HPRSELR and HPRENR, as QEMU stores them,
  and pmsav8_mpu_lookup for the A/R profile -- 64-byte granule, two hits
  a permission fault, AP by simple_ap_to_rw_prot (EL0 by PL0, EL2's by
  `mmu_idx != E2`), XN, SCTLR.WXN, UWXN as PXN at EL1, the default map
  under BR (EL1: SCTLR, EL2: HSCTLR; never for stage 2), MAIR/HMAIR
  stored only. The regime is the core's: Hyp uses the EL2 MPU (HSCTLR.M);
  EL1/EL0 the EL1 MPU (SCTLR.M; HCR.DC turns it off), then, with HCR.VM
  (or DC), the EL2 MPU as stage 2 on the same address, permissions ANDed
  (get_phys_addr_twostage). A stage-1 fault is an EL1 abort with
  DFSR/IFSR in the long format (PMSAv8 is always LPAE-format: 0x20c,
  permission level 0); a stage-2 fault goes to Hyp with HPFAR (the
  address's page << 4), HDFAR/HIFAR and HSR, whose ISS for a single
  load/store without writeback has QEMU's ISV/SAS/SSE/SRT (decoded again
  from the faulting instruction at the abort). Pages: QEMU's PMSA 1 KiB
  split as the R5's; `probe` caches a data page only where neither MPU
  has an edge inside it; any MPU, SCTLR/HSCTLR or HCR write flushes the
  fast path and the block cache, and the privilege key gains Hyp.
  **CP15.** A table for the R52, built as t_cp15 on QEMU reads and writes
  it (the R5's way): the ID space (MIDR 0x411fd133, CTR, MPUIR, HMPUIR,
  QEMU's ID registers, VPIDR/VMPIDR), SCTLR/HSCTLR, ACTLR/HACTLR (0),
  CPACR, HCR/HCR2, HSTR, HCPTR, HDCR, HACR (stored), DFSR/IFSR/DFAR/IFAR,
  HSR/HDFAR/HIFAR/HPFAR, MAIR0/1, HMAIR0/1, AMAIR/HAMAIR, VBAR/HVBAR, the
  thread IDs and HTPIDR, PRSELR/PRBAR/PRLAR and the PRBARn/PRLARn
  aliases, the EL2 set and its HPRBARn/HPRLARn, the barriers and cache
  maintenance as NOPs, the IMP_ registers QEMU's cortex_r52_cp_reginfo
  has (RAZ/WI). PL1 registers at EL0 and PL2 registers below EL2 UNDEF.
  **Interrupts and time.** The GICv3 the AArch64 frontend has
  (gic.zig's `createV3`), allowed on the A profile for the R52: the
  distributor at 0xf0000000 and the redistributor at 0xf0100000 with
  QEMU's 96 SPIs (GICD_TYPER as QEMU's for 128 interrupts), and the CPU
  interface through CP15's AArch32 encodings of the ICC_* registers
  (c12's IAR/EOIR/HPPIR/BPR/CTLR/SRE/IGRPEN/RPR/DIR/AP, c4,c6 PMR, MCRR
  c12 SGI0R/SGI1R/ASGI1R, ICC_HSRE), calling the same `icc*` functions.
  IRQ/FIQ are taken at EL1, or at Hyp with HCR.IMO/FMO (masked by CPSR.I
  only at Hyp then). The generic timer is the A profile's (timer.zig) at
  QEMU's CNTFRQ (0x03b9aca0 as reset), its PPIs 30 (physical), 27
  (virtual) and 26 (Hyp) as mps3r.c wires them, with CNTHCTL, CNTVOFF and
  the Hyp timer registers.
  **Board.** tests/firmware/machines/mps3-an536.json: ATCM (32 KiB at 0),
  BRAM (512 KiB at 0x10000000), DDR (64 MiB of QEMU's 3 GiB at
  0x20000000, where the tests load), the per-CPU RAM page at 0xe7c01000,
  the per-CPU CMSDK UART0 at 0xe7c00000 (plugins/cmsdk_uart.lua, polled),
  the GICv3; the rest unmapped (logged). One core: the second is powered
  off in QEMU unless -smp 2, and is out of scope here (written down).
  **The suite.** tests/firmware/arch/r52, an r5-style runtime that starts
  in Hyp, sets HVBAR, and either stays (EL2 tests) or drops to SVC with
  ELR_hyp/SPSR_hyp and ERET: t_hyp (reset state, Hyp's exceptions: UNDEF,
  SVC, HVC from Hyp and from SVC, HCR.HCD, HCR.TWI, banked MRS/MSR, ERET
  to SVC/System/User in ARM and Thumb), t_mpu (EL1 PMSAv8: regions,
  overlap, AP 0-3 at EL1 and EL0, XN, WXN, UWXN, BR, disabled regions,
  the PRBARn aliases, MAIR stored, fault status), t_mpu2 (EL2's MPU for
  Hyp; HCR.VM's stage 2 under EL1: a stage-2 data and prefetch abort to
  Hyp with HSR/HPFAR/HDFAR, permissions ANDed), t_gic (an SPI and an SGI
  through the AArch32 ICC registers at EL1, and at Hyp under HCR.IMO) and
  t_timer (the physical and virtual timers' PPIs). Staged and committed
  in that order: Hyp and the EL1 MPU; EL2's MPU; the GIC and timer.
  Out of scope: the second core, the TCMs as TCMs (plain RAM, as QEMU),
  HSTR/HCPTR/HCR trap bits beyond the ones named (stored only), the
  virtual GIC interface and HCR's virtual interrupts, the dual timer,
  watchdog, SCC, FPGAIO, the shared UARTs' interrupts.

  *Stages A and B done (2026-12-10).* The cortex-r52 model, Hyp mode and
  both MPUs as designed above; the board without its GIC (256 MiB of DDR
  rather than 64). The CP15 table was read off QEMU rather than its
  source: t_cp15 writes each of the 16384 MRC encodings into RAM and runs
  it in Hyp and in SVC mode, then writes each readable register back
  (writable or not), each other CRn 7/8/12 encoding with 0 (the
  operations), and in Hyp mode all ones and zero into each writable one
  (the bits kept); its 734 lines are QEMU's. The GIC's registers (CRn 12
  CRm 8 up, ICC_PMR) and the timer's (CRn 14) are left to stage C's
  tests. The suite: t_cp15, t_hyp, t_mpu and t_mpu2, the MPU ones also as
  Thumb (t_mpu_t, t_mpu2_t: a 16-bit load's stage-2 syndrome has IL
  clear); every one's UART is QEMU's and its trace QEMU's instruction for
  instruction (`arch-r52`). ATS1C*/ATS12NSO*/ATS1H* fill PAR as
  do_ats_write does for PMSAv8 (always the long format: the page, NS,
  MAIR's attribute and SH, or F with the permission status). Findings:
  (a) QEMU takes a region's SH from PRLAR bits 4:3 (overlapping
  AttrIndx's top bit), where the architecture has PRBAR[4:3]; ladybug
  does as QEMU (t_mpu's `par cpr` shows it). (b) PSTATE.IL is not
  modelled: a refused mode switch into or out of Hyp leaves the mode, as
  QEMU, but QEMU then takes the next instruction as an Illegal State
  UNDEF; t_hyp does not exercise it. (c) QEMU's `-cpu max` (v8a32) and
  A15 accept banked MRS/MSR and ERET (and T32 HVC on max); ladybug lifts
  them only for a core with `el2` -- elsewhere A32's banked forms lift as
  the plain MRS/MSR they always did and T32's stay UNDEFINED, so no trace
  moved. (d) The performance monitors read as zero, writes ignored:
  QEMU's R52 has no PMU feature (PMCR 0, no event counters), but its
  cycle counter would count after PMCR.E and PMCNTENSET.C. (e) Trap bits
  stored only: HSTR, HCPTR, HDCR, and HCR's but VM, FMO, IMO, DC, TWI,
  TWE, HCD (TGE, TSC, TID*, TVM, TPC, ... are not acted on). (f) A
  stage-2 abort of LDA/STL and the like carries no AR/ISS (QEMU's
  ISSIsAcqRel). (g) ATS12NSO* under stage 2 reports stage 1's
  attributes (QEMU combines both stages').
  *Left for stage C* (not started; the board has no GIC, so ISR reads 0
  and CRn 14 reads as the A profile's timer without one, zero): gic.zig's
  GICv3 with QEMU's 128 interrupts (`N` is 288 today: GICD_TYPER and
  the SPI registers past 128, RAZ/WI in QEMU, need a per-board count)
  allowed on the A profile (frontend.zig refuses it); the AArch32 ICC
  encodings (c12 CRm 8-12, c4 c6 0, MCRR c12 SGIs, ICC_HSRE) onto the
  `icc*` calls a64/cpu.zig makes, and QEMU's ICH_* registers at Hyp (the
  virtual interface reads as t_cp15's scan showed: ICH_VTR 0x90b80003,
  ICH_VMCR 0x004c0008, ICC_HSRE 0xf; read them off QEMU as t_cp15 does);
  the Hyp timer (CNTHP_TVAL/CTL/CVAL, PPI 26) and CNTHCTL (0xfff kept)
  and CNTVOFF; CNTFRQ readable at EL1, writable at Hyp only (done in the
  table); ISR from the GIC's lines; `hypInterrupts` (HCR.IMO/FMO routing,
  written and unit-free so far) then gets its test; t_gic and t_timer as
  designed, and t_cp15 drops its CRn 12/14 exclusions.
  *Stage 3 A-B's merge gate and proofreading (2026-12-10):* the full gate
  on a63ec03 (FT-12 Ethernet, the R52's stages A-B, the solver-timeout
  test naming its step; against 9ffb434's ReleaseFast, z3 on PATH): 0
  failed, 0 skipped, r52 6/6 (unit passed this time). Proofreading
  confirmed, a fix in hand: a stale s2_fault sends an EL1 alignment fault
  to Hyp; run_arch.py's new fold hides an extra traceless instruction on
  every suite; LDRT/STRT in Hyp refused by stage 2 report EC 0x24, QEMU
  0x25; MRRC/MCRR never UNDEF on the R52 (about 220 encodings read 0,
  HTTBR/VTTBR from SVC among them); PMUSERENR, PMCNTENSET/PMINTENSET bit
  31 read 0 where QEMU keeps them; the snapshot layout of every A-profile
  core changed (earlier snapshots refused, cleanly). The PMSAv8 lookup,
  Hyp's vectors and syndromes, and the shared paths on other cores held.

  *Proofreading of stages A-B, done (2026-12-10).* Six findings, each
  fixed or settled test-first; the r52 suite's new cases are QEMU's
  output and trace (`arch-r52`, 7/7). (1) *A fault's level was stale
  state.* A stage-2 refusal of a fetch while a block was lifted left
  `s2_fault` set, and an alignment fault (raised before any MPU lookup)
  then went to Hyp mode: at EL1 with SCTLR.A and HCR.VM an unaligned
  LDR/LDREX/LDRD/LDM/STR first in a block that runs into a stage-2
  window is QEMU's EL1 data abort (DFSR 0x221/0xa21), ladybug's was
  Hyp's. The stage is now the translation fault's own
  (`mmu_fault.stage2`, set by pmsa8Translate with the status, read only
  for an `error.Translation`); `pmsa8Lookup` returns which stage refused
  and changes nothing. Tests: t_s2fault (each of the five unaligned, in
  a fresh block, then aligned, then unaligned again from the cached
  block) and a unit test in a/cpu.zig. (2) *The trace fold hid extra
  lines.* Stage 3's second rule in run_arch.py dropped any extra ladybug
  line whose state equalled the oracle's next, on every suite (a store
  retired twice, an extra NOP would pass). It now applies to the r52
  suite alone (`hyp_fetch_fold`) and to a line ladybug's fault log
  names (`trace_lines` marks the line a "fault: pabt at pc=X" retired);
  `fold_self_test` runs before every comparison (and alone with
  `--self-test`): a logged Hyp fetch fault folds, a twice-retired store,
  an extra NOP and an extra line at another pc do not, and none folds
  without the flag. (3) *EC "same EL" is the current level* (QEMU's):
  Hyp mode's LDRT/STRT refused by stage 2 is EC 0x25 (HSR 0x9600000c /
  0x9600004c, HPFAR set), ladybug had 0x24 (t_s2fault). (4) *MRRC/MCRR*
  on the R52 read every op1/CRm as 0 and never UNDEFed; t_cp15 now scans
  the 64-bit space as it does the 32-bit one (all op1 x CRm in Hyp
  ("H") and SVC ("S"), MCRR writing back, and in Hyp mode what all ones
  and zero keep ("M")). QEMU's: TTBR0 {0,2}, TTBR1 {1,2}, PAR {0,7},
  PMCCNTR {0,9} (all 64 bits kept), CPUACTLR {0,15} (constant 0), and
  HTTBR {4,2} / VTTBR {6,2} in Hyp mode only; the rest UNDEFINED.
  `r52Cp64` is that table (HTTBR/VTTBR stored in `Hyp`); CRm 12 (the
  GIC's SGIs) and 14 (the timer's) are left to stage C, unscanned. (5)
  *The PMU* (finding (d) above, partly): t_cp15's mask pass now covers
  CRn 9 CRm 12-14, and User mode scans the PMU with PMUSERENR 0, 0xe and
  0xf. As QEMU's cpregs-pmu.c with no event counters: PMCR keeps 0xf9
  (C zeroes the cycle counter) and its N below Hyp mode is HDCR.HPMN;
  PMCNTENSET/CLR, PMOVSR/PMOVSSET, PMINTENSET/CLR keep bit 31 alone;
  PMSELR 0x1f; PMUSERENR 0xf; PMCCNTR 64 bits (MCR the low word);
  PMXEVTYPER with PMSELR.SEL 31 is PMCCFILTR_EL0 whole (M too), else
  RAZ/WI; PMCCFILTR keeps 0xf8000000. User mode: PMUSERENR always
  readable (PL0_R), never writable; PMINTENSET/CLR never; the rest with
  EN, and ER (PMSELR, reading PMXEVCNTR), CR (reading PMCCNTR) and SW
  (writing PMSWINC) without it (`pmuEl0`). Still not done: the cycle
  counter does not count (QEMU's counts host time, which no trace can
  match), and HDCR.TPM/TPMCR do not trap (finding (e)). (6) *Snapshots.*
  Stage 3's seventh bank and Cp15's `mpu8`/`hyp` (and now `pmu`) changed
  the `Core` layout hash of every A-profile core (ARMv4T, v5TE, v7-A,
  the R5 and R52 share the frontend's `Core`), so a snapshot of such a
  machine from before stage 3 is refused. Checked with g22's build
  (pre-stage 3) on virt-a15: `emu --restore` exits 3 with "cannot
  restore 'F': the CPU state layout differs (a snapshot from another
  ladybug build: ...)" (its `--json` object the same `error`), nothing
  run. Keeping the old cores' layout would take a `Core` per model, not
  simple: documented instead (docs/snapshot-format.md, Versioning).
  *Finding:* that refusal ends "(--force to restore anyway)", but
  `--force` does not override a layout mismatch (it is refused the same
  way, rightly): the hint is offered for every refusal (emu_run.zig) and
  should be only for the ones `--force` overrides (the machine file,
  image and plugin hashes). Not fixed here (src/frontend, outside FT-2).
  *Stage 3's fixes' merge gate (2026-12-10, Debug of c5930dc against
  c13f880's ReleaseFast; unit, fmt, corpus, the traces, snapshot, jit,
  arch):* every check passed, r52 7/7, but unit's FT-13 solver-timeout
  test again (flaky under load; its cause is FT-13's fix coder's).

  *Design, stage C in detail (2026-12-10).* The reference is QEMU 11.1.1's
  mps3-an536 (one core: its default) with arm_gicv3_cpuif.c's AArch32
  views, arm_gicv3_dist.c and helper.c's generic timer (gt_*_access,
  gt_cnthctl_write, the CNTHP_* and CNTVOFF reginfo), cpu-irq.c's
  arm_excp_unmasked and isr_read. **The GIC.** gic.zig's GICv3 gains a
  per-instance interrupt count (`nirq`, 288 unless the machine says
  otherwise): GICD_TYPER's ITLinesNumber, the SPI registers past it RAZ/WI
  and an input past it ignored, as QEMU's `num_irq` bounds them; the
  machine file's `interrupt_controller` takes `"irqs"` (a multiple of 32,
  64 to 288), and mps3-an536.json has 128 (QEMU's NUM_SPIS 96 + 32), the
  distributor at 0xf0000000, the redistributor at 0xf0100000. Every other
  GIC keeps 288, so no a64 or v7-A trace moves. a/frontend.zig allows a
  GICv3 on the A profile for a core with Hyp mode (the R52) only; the
  core's `Config.gic` says which version. **The CPU interface.** The
  R52's CP15 c12 CRm 8-15 and c4 c6 0 go to `r52Gic` before the table:
  the ICC registers at PL1 and up (UNDEFINED at EL0), as a64/cpu.zig's
  iccRead/iccWrite with the same `icc*` calls -- ICC_SRE reading 7, ICC_HSRE
  0xf in Hyp mode; at EL1 under HCR.IMO/FMO the group's ICV view
  (QEMU's icv_access); the ICH registers in Hyp mode (AP0R0/AP1R0, HCR,
  VTR, MISR, EISR, ELRSR, VMCR, LR0-3 and LRC0-3 as the 64-bit LRs'
  halves); MCRR c12 opc1 0/1/2 the SGI1R/ASGI1R/SGI0R writes. EL1's traps
  to Hyp mode as QEMU's accessfns (ICH_HCR.TC/TALL0/TALL1/TDIR, an SGI
  write under HCR.IMO or FMO) take HVBAR+0x14 with HSR EC 0x03 (MCR/MRC)
  or 0x04 (MCRR/MRRC), IL, CV 1, COND 0xe and the encoding, Rt (and Rt2)
  read again from the instruction (syn_cp15_rt_trap/rrt_trap). ISR (c12,
  c1, 0) is I and F from the GIC's IRQ/FIQ -- at EL1 under IMO/FMO from
  the virtual interface's. **The timer.** The R52's c14 as QEMU's: CNTFRQ
  (Hyp mode writes it), CNTKCTL, the physical and virtual TVAL/CTL;
  CNTHCTL (opc1 4, c14, c1, 0; reset 3, 0xfff kept), CNTHP_TVAL/CTL (opc1
  4, c14, c2, 0/1), MRRC/MCRR CNTPCT, CNTVCT, CNTP_CVAL, CNTV_CVAL,
  CNTVOFF (opc1 4) and CNTHP_CVAL (opc1 6); from EL1 and EL0 CNTHCTL's
  PL1PCTEN clear traps CNTPCT and PL1PCEN clear the physical timer's
  registers to Hyp mode (after CNTKCTL's EL0 checks, which UNDEF). The Hyp
  timer (`Hyp.cnthp`) drives PPI 26 beside 30 and 27, in every place the
  two do (deadlines, quiet boundaries, reset). The event stream stays
  CNTKCTL's (CNTHCTL's EVNTEN is stored only). **Interrupts.** IRQ and
  FIQ by HCR.IMO/FMO as `hypInterrupts` has them (written in stage A,
  tested now). **Time.** The suite runs QEMU under `-icount shift=4`
  (16 ns an instruction: one tick of the 62.5 MHz counter) and the board
  has the matching `timebase`, so the counters and TVALs are values a
  trace can match; every existing r52 test is to stay QEMU's under it.
  **Tests.** t_cp15 drops its CRn 12/14 and MRRC/MCRR CRm 12/14
  exclusions (QEMU's table read off as before, counters included); t_gic
  (SGIs by ICC_SGI1R/SGI0R, an SPI pended by GICD_ISPENDR, PPIs from the
  timer, group 0 as FIQ, priorities, PMR, BPR, preemption by the running
  priority and a nested interrupt, EOImode 0 and 1 with ICC_DIR, RPR,
  HPPIR, APR, ISR; at EL1 and in Hyp mode under HCR.IMO/FMO, and the
  SGI trap), t_timer (the physical, virtual and Hyp timers through the GIC,
  CNTVOFF, TVAL's sign, ISTATUS and IMASK, the CNTHCTL traps, CNTFRQ and
  CNTKCTL from User mode), t_gic again as Thumb. The snapshot layout of
  the A-profile cores changes again (`Hyp.cnthp`), documented as stage
  3's was. Out of scope: the second core, the virtual interface beyond
  what the ICV calls already do (no maintenance interrupt wiring test),
  HCR.TGE's routing and the VI/VF bits, CNTHCTL's event stream, the PMU
  overflow interrupt (PPI 23).

  *Done, stage C (2026-12-10).* As designed: gic.zig's `nirq` (and
  `createV3Irqs`), the machine file's `"irqs"`, mps3-an536.json's GICv3
  (128) and timebase; the R52's ICC/ICV/ICH CP15 views, MCRR c12's SGIs,
  the GIC and timer traps to Hyp mode (`cpTrap`: EC 0x03/0x04 with QEMU's
  ISS), ISR, CNTHCTL, CNTVOFF, CNTHP_* on PPI 26; the r52 set runs QEMU
  under `-icount shift=4,sleep=off` and is `exact_time`, so t_timer's
  traces are compared too. t_cp15 now scans c12 and c14 and MRRC/MCRR
  CRm 12/14 (921 lines, QEMU's, counters included). New, each also as
  Thumb: t_gic (103 lines: the distributor's 128 interrupts, SGIs by
  SGI1R/SGI0R, SPIs, PMR, BPR, HPPIR, acknowledge by priority, preemption
  by the running priority, RPR and the APRs, EOImode 1 and DIR, ISR, an
  IRQ preempted in its handler by a group-0 FIQ, a WFI woken with F
  masked, Hyp mode's interrupts with HCR.IMO clear and set, SVC mode's
  routed to Hyp mode past CPSR's masks, ICV PMR/IAR1/ISR under IMO, the
  SGI, TALL1 and TC traps) and t_timer (58 lines: CNTFRQ, CNTHCTL's
  reset, CNTVOFF by MCRR, the Hyp timer by TVAL polled through ISTATUS,
  ISR and IAR1 and by CVAL taken in Hyp mode, IMASK, the physical timer
  waking WFI, the virtual timer by deadline against CNTVCT = CNTPCT -
  CNTVOFF, CNTHCTL 0 and 1 trapping CNTPCT, CNTP_* and CNTP_CVAL and not
  the virtual ones, CNTFRQ UNDEFINED from SVC mode, the virtual timer
  routed to Hyp mode). r52 11/11 against QEMU's UART and trace. Unit
  tests: gic.zig's 128-interrupt GICv3 and its IIDR/HPPIR, machine_file's
  `"irqs"`, cpu.zig's R52 GIC/timer/trap paths and its interrupt routing.
  What the tests found (fixed, each with a unit test): **in Hyp mode an
  interrupt is taken whatever HCR.IMO/FMO say** (QEMU's target_el_table
  sends it to EL2 from EL2), masked by CPSR -- `hypInterrupts` left it
  pending; **ICC_HPPIRn ignores PMR** (QEMU's hppi; PMR gates only the
  acknowledge and the lines) -- every GICv3's; **GICD_IIDR and GICR_IIDR
  read 0x43b** (gicv3_iidr) on every GICv3, not 0x0300043b; CNTKCTL keeps
  what is written on the R52. The snapshot layout: the A-profile `Core`
  (Hyp.cnthp) and, through the GIC's bytes growing by `nirq`, the AArch64
  `Core` too -- an a64 snapshot from 926b61c's build is refused by this
  one (checked: virt-a53-gicv3, exit 3, the layout message);
  docs/snapshot-format.md says so. *Findings, not fixed:* (1) QEMU keeps
  ICC_AP0R0/AP1R0 as written (icc_ap_write) and its running priority
  follows them; ladybug derives them from its active stack and ignores a
  write (t_cp15's mask pass leaves those two out; a64 has the same). (2)
  a64's iccRead returns 0 for ICC_AP0R1-3/AP1R1-3, which QEMU UNDEFs with
  5 priority bits. (3) QEMU's virtual timer never fires while CNTVCT is
  wrapped below zero (CNTVOFF above CNTPCT): gt_recalc_timer finds CVAL +
  CNTVOFF overflowing and parks the timer, ISTATUS stored and stale;
  ladybug computes ISTATUS and the deadline modulo 2^64 and fires
  (t_timer keeps CNTVOFF below the counter). (4) QEMU's ISTATUS is the
  value at the last recalculation, ladybug's the live comparison; they
  agree whenever QEMU's timer fires on time. Left, as designed out of
  scope: the second core, the virtual CPU interface's list registers in
  use (virtual interrupts delivered to EL1), TGE, VI/VF, CNTHCTL's event
  stream, the PMU interrupt. *Gate (Debug of 0f67914 against 926b61c's
  ReleaseFast; unit, fmt, corpus, the traces, snapshot, jit, arch):* 0
  failed, 0 skipped -- 127 runs identical in trace, trace-opt1,
  trace-defer, 254 in jit, 127 restored exactly; arch every set, a64
  29/29, v7a 22/22, r5 10/10, r52 11/11 (the IIDR and HPPIR fixes moved
  no a64 trace).
  *Stage C's merge gate and proofreading (2026-12-10, Debug of 343305f
  against 371dd90's ReleaseFast):* r52 11/11 and every other check but
  two passed. a64-smp-gicv3-kernel FAILED (chunk 11 differs from QEMU;
  passed on 926b61c): stage C's changes to every GICv3 moved a Linux
  boot -- the GIC fix coder has it. v7a t_smp failed on QEMU's side (its
  UART hash under load; t_smp is timer-driven and QEMU counts real time)
  and passed 3 of 3 reruns: a known limit, recorded. Proofreading
  confirmed, a fix in hand: HPPIR names a pending priority-0xff interrupt
  (QEMU: none, 1023) -- a regression from this merge on every GICv3; the
  best pending skips interrupts whose group is disabled at the CPU
  interface where QEMU picks by the distributor's enables and signals
  nothing (older, every GICv3: ladybug delivers an IRQ QEMU does not).
  Held: IIDR 0x43b, nirq and RAZ/WI past it, the icount timebase (one
  tick per instruction, values as QEMU's own), Hyp routing, traps and
  syndromes.

  *Done, stage C's proofreading fixes (2026-12-10).* Each test-first,
  each moving ladybug to QEMU's behaviour on every GICv3 (the R52's and
  a64's). (1) ICC_HPPIRn named a pending interrupt of priority 0xff (a
  regression of stage C's HPPIR fix, which read the best interrupt
  unmasked); QEMU's icc_no_enabled_hppi takes an hppi of priority 0xff
  for none (1023). (2) The best pending interrupt was chosen among the
  groups both the distributor and ICC_IGRPENn enable (older than stage
  C); QEMU's hppi is chosen by the distributor's group enables only, and
  when ICC_IGRPENn disables the winner's group nothing is signalled and
  HPPIR and IAR read 1023, even with an enabled group's interrupt pending
  at a lower priority (ladybug delivered that one: an IRQ QEMU does not
  take). gic.zig's `hppiV3` is QEMU's hppi with icc_no_enabled_hppi,
  ICC_HPPIRn's; `best` adds PMR, for the acknowledge, ISR and the IRQ/FIQ
  lines (icc_hppi_can_preempt); the GICv2 keeps its own (`bestV2`,
  unchanged). The virtual interface has its own (`hppvi`, which skips a
  disabled group as QEMU's hppvi_index does) and is untouched. (3) HCR.TGE:
  the R52's interrupt routing, ISR, the GIC traps and the ICV choice read
  HCR through `hcrEff`, which sets IMO, FMO and AMO under TGE as QEMU's
  arm_hcr_el2_eff does (the bits TGE clears are not read through it; TGE
  is otherwise out of scope). *Tests:* gic.zig's "a pending interrupt of
  priority 0xff is none" and "the highest pending is chosen by the
  distributor's group enables", cpu.zig's TGE routing test (User mode's
  FIQ to Hyp mode past CPSR.F); the r52 suite's t_gic2 (the proofreader's
  t_proof: priority 0xff, 0xfe and 0xf8 under PMR, PMR 0x60, IIDR and
  GICR_IIDR, group 0 disabled at the CPU interface with group 1 pending
  below, group 1 disabled with group 0 below, group 0 disabled at the
  distributor) and t_htimer (its t_proof2: the Hyp timer into a busy loop,
  iteration count and counter delta, already QEMU's), and the a64 suite's
  t_gicv3b (t_gic2's cases at EL1 through the ICC system registers on
  virt,gic-version=3), each QEMU's UART and trace. *The full gate on
  343305f failed a64-smp-gicv3-kernel* (chunk 11): the first different
  instruction, 11,530,758, is the boot's GICD_IIDR read (x0 0x0300043b
  before, 0x43b now) -- stage C's IIDR fix, which is QEMU's value (t_gic
  and t_gicv3b read 0x43b from QEMU on mps3-an536 and virt,gic-version=3).
  That fingerprint is ladybug's own trace (two cores), recorded with the
  old value; with the old value put back this tree agrees with all 20M of
  it (the hppi fixes move nothing there), and re-recorded with QEMU's only
  chunk 11 changes. armsr-armv8-gicv3-smp2.kernel.sha1 re-recorded
  (chunk 11). *Gate (Debug of ad4ee0c against 343305f's ReleaseFast;
  unit, fmt, corpus, the traces, snapshot, jit, arch; then the four
  kernel checks):* 0 failed, 0 skipped -- 127 identical in trace,
  trace-opt1, trace-defer, 254 in jit, 127 restored exactly; arch every
  set, a64 30/30, r52 13/13 (nothing else moved); a64-smp-gicv3-kernel,
  a64-smp-kernel, a64-secure-kernel and a32-smp-kernel 20M each. *Finding,
  not fixed:*
  the GICv2 path still chooses its best among the groups both enables
  allow; QEMU's arm_gic.c (gic_update) appears to choose by priority
  alone and only then check the winner's group enables -- to compare
  against QEMU before changing (no v2 suite case covers it).

  *Design, the R52's leftovers (2026-12-11).* Five pieces, each its own
  commit, each a test program first whose UART and trace are QEMU
  11.1.1's (`arch-r52`; the GICv2 one in `arch-v7a`/`arch-a64`).
  (1) *The second core.* QEMU's mps3-an536 takes `-smp 2`; for a bare
  ELF (not Linux) hw/arm/boot.c's do_cpu_reset puts every core at the
  entry, in Hyp mode, at once -- no PSCI, no power-off (mps3r.c's
  write_secondary_boot is the Linux path's). Each core has its own view
  of 0xe7c00000 (its CMSDK UART: core 1's is QEMU's serial 1) and of
  0xe7c01000 (its RAM page), its own MPUs and its redistributor frame
  (0xf0100000 + 0x20000 n). So: tests/firmware/machines/
  mps3-an536-smp2.json (`"cpus": 2`, `"schedule": "qemu-rr-icount"`,
  the timebase, the per-core RAM by `"cores"`); a peripheral takes
  `"cores"` as a memory region does, so core 1 gets a UART of its own
  that prints nowhere; a/frontend.zig lets several A-profile cores start
  together without PSCI when the core has Hyp mode (as a64's do at EL3),
  with `Gic.createBanked` for the GICv3 as a64 uses it. The test, t_smp
  (QEMU `-smp 2`): each core's MPIDR and mode, an SGI each way by
  ICC_SGI1R (target list and IRM), an SPI routed by GICD_IROUTER to core
  1, each core's MPU and per-core RAM its own, GICR_TYPER of both
  frames, WFE/SEV across the cores. Its UART prints only what the
  schedule cannot change, as v7a's t_smp; the trace of two cores is
  compared if the qemu-rr-icount schedule reproduces QEMU's turns from
  reset, and otherwise skipped by name with the reason (as v7a's and
  a64's SMP tests are), which this paragraph's Done says.
  (2) *Virtual interrupts.* gic.zig's GICv3 virtual CPU interface (the
  list registers, ICH_*, the ICV views, the maintenance PPI 25: M29
  CV-1, a64's t_vgic3) is already what the R52's ICH/ICV encodings
  reach; what is missing is the core taking them: `hypInterrupts` gains
  VIRQ and VFIQ after the physical two (arm_cpu_exec_interrupt's order),
  below Hyp mode, under HCR.IMO/FMO and not TGE, masked by CPSR.I/F,
  taken as EL1's IRQ/FIQ; the line is the GIC's or HCR.VI/VF
  (arm_cpu_update_virq); ISR, WFI's wake and the WFI trap's "already
  pending" read the same lines. Test t_vgic (and as Thumb): a hypervisor
  injecting through four list registers, acknowledge/EOI/DIR, EOIcount,
  a hardware list register's deactivation, nested preemption and the
  virtual binary point, HCR.VI/VF, IMO clear, Hyp mode itself, the
  virtual group enables, every maintenance condition taken as PPI 25 in
  Hyp mode, a WFI woken by a virtual IRQ.
  (3)+(4) *The active priorities as QEMU keeps them.* QEMU's two GICs
  hold the running priority in the active-priority registers (v2:
  gic_activate_irq / gic_drop_prio / gic_get_prio_from_apr_bits; v3:
  icc_activate_irq / icc_drop_prio / icc_highest_active_prio): a bit per
  group priority set at the acknowledge, the *lowest set bit* cleared at
  the EOI whatever interrupt it names, the registers the guest's to
  write. ladybug keeps a stack of acknowledged INTIDs and derives the
  registers. gic.zig's stack goes; `apr` (group 0, group 1) is the
  state, for both versions, and the running priority is read from it.
  They agree for every LIFO acknowledge/EOI at unchanged priorities
  (Linux: the kernel fingerprints must not move); they differ for an EOI
  out of order, a priority rewritten while active, a written APR. The
  GICv2's selection (gic_update): the best pending by priority alone
  (ties to the lower INTID), nothing while neither group is enabled at
  the distributor or at the CPU interface; under PMR it is HPPIR's and
  IAR's interrupt even when its own group is disabled, and only the IRQ/
  FIQ line needs that group's two enables. Tests: r52 t_apr (reading
  AP0R/AP1R in a handler and nested, a written APR raising the running
  priority, an out-of-order EOI, a priority rewritten while active) and
  the same through a64's ICC registers (t_gicv3c); v7a t_gic2b on
  virt's GICv2 (equal and different priorities, the two groups and
  their enables, PMR, the running priority and the binary point, APR).
  The GIC's snapshot bytes change (a `Core` layout change, documented).
  (5) *HCR.TGE* as QEMU's AArch32 EL2 has it: every exception EL1 would
  take goes to Hyp mode's trap vector with its own syndrome
  (raise_exception; a trapped FP access as uncategorized), stage 1 is
  off for EL1&0 (regime_translation_disabled), HCR's VI, VF, HCD, TSC
  and the ID/TVM traps read as clear (arm_hcr_el2_eff), no virtual
  interrupt is taken. Test t_tge: User mode under TGE -- SVC, UNDEF, a
  CP15 access, WFI, an alignment and an MPU fault, HVC -- each to Hyp
  mode with QEMU's HSR.
  Out of scope: a third core (QEMU's board stops at two), the GICv2's
  virtual interface beyond what t_vgic has, NMIs, GICv4.
  *Done (2026-12-11), (2) virtual interrupts.* a/cpu.zig: `hypInterrupts`
  takes VIRQ and VFIQ as the design says (`virqLine`/`vfiqLine`: HCR.VI/
  VF unless TGE, or the GIC's virtual CPU interface), ISR, `hasWork` and
  the WFI trap read the same lines, an HCR write ends the block so a VI
  set is taken at the next instruction as QEMU's. Nothing in gic.zig
  changed: the ICH/ICV side was a64's already. Covered by r52's t_vgic
  and t_vgic_t (UART and 72,148 / 61,809 instructions of trace equal
  QEMU's) and a unit test in a/cpu.zig. One thing the test found and
  shows rather than hides: QEMU's maintenance_interrupt_state tests
  ICH_VMCR.VENG1 for VGrp0D (gic.zig already had it). Not done: a64 has
  no port of t_vgic's later phases (its t_vgic3 covers the shared code).
  *Done (2026-12-11), (1) the second core.* a/frontend.zig starts every
  core of an EL2 model without `psci` at the entry (`createSecondary`);
  a peripheral takes `"cores"` (machine_file.zig `coresMask`, system.zig
  `forCores`), cmsdk_uart.lua takes `"tx": "none"` for core 1's UART
  (QEMU's serial 1, which no test reads); tests/firmware/machines/
  mps3-an536-smp2.json. Covered by r52's t_smp (51 lines of UART equal
  QEMU's `-smp 2`) and unit tests in a/cpu.zig and machine_file.zig.
  The trace is *not* compared, skipped by name (`trace_skip` in
  run_arch.py): ladybug's turns equal QEMU's exactly when QEMU gives
  core 0 the first turn ([0,7678],[1,211],[0,2204],[1,25],... the same
  for all 40,131 instructions QEMU logged), but QEMU sometimes gives
  core 0 an empty first turn ("Stopped execution of TB chain before
  [20000020]", then core 1's twelve instructions to its WFE) -- one of
  twelve direct runs here, every run for a while through the oracle, with
  the same command line: a race at QEMU's start-up, not something a
  schedule can reproduce; and oracle_a32.py reads one core's states
  (a line's state after is the next line's, which at a turn's end is the
  other core's). An oracle that splits by `Trace N:` and tolerates the
  first turn would make the trace comparable: done in the proofreading
  below (the skip is gone).
  *Done (2026-12-11), (3)+(4) the active priorities and the GICv2's
  choice.* gic.zig: the list of acknowledged interrupts is gone; `apr`
  (two groups, four words: a GICv2's 128 group priorities, a GICv3's 32)
  is the state, `running` its lowest bit, `activate`/`dropPrio`/
  `preempts` QEMU's three functions. The tests were written first and
  differed in every case the design names. What changed for a guest, all
  of it towards QEMU: an EOI drops the lowest active priority of its
  group whatever INTID it names (a GICv3: only if ICC_EOIRn is the
  register of the highest active group, else it is ignored; either:
  ignored with nothing active, the interrupt then staying active); a
  priority or binary point rewritten while active leaves the running
  priority; ICC_AP0R0/AP1R0 and GICC_APR0-3/NSAPR0-3 (new: only APR0
  read, as zero past 32 priorities) are written and are the running
  priority; ICC_DIR and GICC_DIR do nothing without EOImode. The GICv2
  chooses as gic_update: the best pending by priority whatever its group
  and that group's enables (`bestV2`), nothing while the distributor or
  the CPU interface enables neither group; HPPIR and IAR name it under
  PMR -- 1022 for a group 1 interrupt without AckCtl *with or without*
  the Security Extensions (gic_has_groups) -- and the line needs its
  group's two enables; group 1's binary point is ABPR without the
  Security Extensions too; GICC_CTLR keeps 0x21f (was 0x3ff). Found by
  t_gic2b and fixed with it, since its ISR lines needed it: ISR read as
  zero on every A-profile core but the R52 (cp15Read now has QEMU's
  isr_read for ARMv7-A on). Nothing a LIFO acknowledge/EOI at unchanged
  priorities with group 0 (a GICv2 Linux) or group 1 (a GICv3 Linux)
  sees: the kernel fingerprints did not move (the gate's kernel checks,
  below). Covered by r52 t_apr (355 lines: polled in Hyp mode, then in an
  IRQ handler, the FIQ preempting it and a third acknowledge inside
  that), a64 t_gicv3c (t_apr's polled part through the AArch64
  registers), v7a t_gic2b (490 lines on virt's GICv2), each UART and
  trace equal to QEMU's, and two unit tests in gic.zig. The GIC's bytes
  in a snapshot changed (docs/snapshot-format.md). Not done, a finding:
  AArch64's ICC_AP0R1-3/AP1R1-3_EL1 read zero and ignore writes where
  QEMU, with five priority bits, has no such registers (UNDEFINED); the
  a64 suite has no test that takes that exception at EL1 by name yet.
  *Done (2026-12-11), (5) HCR.TGE.* a/cpu.zig: below Hyp mode with TGE
  set (`tge`; QEMU lets SVC mode run so, and the test does) an SVC, an
  UNDEFINED instruction and an abort go to Hyp mode's trap vector with
  the syndrome EL1's exception had -- syn_aa32_svc, uncategorized (a
  CPACR-denied FP access too), a data abort's as arm_deliver_fault made
  it for EL1 (EC 0x25 from SVC mode, 0x24 from User mode, no ISV), HDFAR
  set and DFSR/DFAR left; User mode's WFI under SCTLR.nTWI keeps its WFx
  syndrome (`raiseSyn`); `hcrEff` clears what arm_hcr_el2_eff clears
  (HCD's HVC among them). The design above was wrong in one thing and the
  test, written first, said so: QEMU does *not* turn the EL1 MPU off
  under TGE on this core -- an access no region covers is still a
  permission fault (0x9600000c), taken to Hyp mode -- so nothing changed
  in the PMSAv8 lookup. Covered by r52's t_tge (163 lines, each case in
  SVC mode and in User mode; UART and trace equal QEMU's) and a unit
  test. Not done: BKPT and the debug exceptions under TGE (no test), and
  nothing in Thumb.
  *Proofreading (2026-12-11).* Nine findings; each divergence got its
  test program first, seen to differ, then the fix.
  (1) HCR.VA was not implemented: **fixed**. As QEMU's EXCP_VSERR
  (`hypInterrupts`, `vaLine`): below Hyp mode with HCR.AMO, not TGE and
  CPSR.A clear a set VA is taken as EL1's data abort (DFSR 0x211, LR the
  next instruction + 8) and is cleared by being taken; ISR.A shows it at
  EL1 under AMO; it wakes WFI. r52 t_vabt, a unit test. Not done: the
  AArch64 frontend's HCR_EL2.VSE -- a64/cpu.zig is separate code and
  delivers no virtual SError at all (the bit is stored); a finding for
  the a64 item, with no a64 test here. VDFSR's bits are not modelled (the
  R52 in QEMU reports 0x211 whatever it holds).
  (2) ICC_BPR1 under ICC_CTLR.CBPR: **fixed** (reads BPR0 + 1 capped at
  7, a write ignored and BPR1's own value kept). r52 t_bpr.
  (3) A GICv2 with the Security Extensions, Non-secure view: **fixed**
  -- GICC_RPR idle is 0xff, GICC_BPR under CBPR reads BPR + 1 and ignores
  a write. a64 t_gic2s (virt,secure=on, from Non-secure EL2).
  (4) GICC_AIAR/AEOIR/AHPPIR do not exist in QEMU and GICC/GICV offsets
  are exact (an access off a register's first byte reads zero and writes
  nothing): **fixed**. v7a t_gic2c. GICH's offsets (`hypRead`/`hypWrite`)
  are still rounded down: not tested, left.
  (5) ARM state's PC alignment fault: **fixed**, for every A-profile
  core since QEMU has it on every one (arm_tr_translate_insn, before any
  fetch; the Cortex-A15 as the 32-bit max): BX, BLX, MOV pc, LDR pc and
  POP {pc} keep bit 1 and the instruction there is a prefetch abort -- at
  EL1 IFSR alignment (0x001 short, 0x221 long) with IFAR and the return
  address the PC as it was; in Hyp mode or under TGE HSR 0x8a000000 with
  HIFAR. `bxWritePc` asks for the block boundary and `beforeBlock` takes
  it (`pcAlignment`); the oracle drops QEMU's state dump of the block
  that only faults. t_pcalign on r52, v7a and v8a32, a unit test. Not
  done, findings: AArch32 under the AArch64 frontend (`h32BxWritePc`
  keeps bit 1 too but nothing raises EC 0x22 there) has no test; an
  exception return to such a PC is aligned by QEMU and by ladybug and is
  not in the test.
  (6) The re-run on the final code with a ReleaseFast build: the four
  kernel fingerprint checks (a64-secure, a64-smp, a32-smp,
  a64-smp-gicv3) agree for 20,000,000 instructions each -- no
  fingerprint moved -- the three SMP consoles, a64-aa32-linux, the two
  a64-kvm checks and a64-boot-stub pass, snapboot 8 identical; unit,
  fmt, corpus 127, trace, trace-opt1 and trace-defer 127 identical,
  snapshot 127 exact; arch a32 6/6, v7a 25/25, v8a32 8/8, a64 32/32, r5
  10/10, r52 21/21. (The first run of the arch group failed on a full
  disk -- an oracle that writes no trace gives ladybug `--max-insns 0`
  -- and on t_smp's race, (9); rerun clean.)
  (7) The "two Cortex-R52s" unit test now sends the SGI from core 0 to
  core 1 and reads both redistributor frames, as its title says.
  (8) t_tge.c's comments said stage 1 is off under TGE: corrected.
  (9) t_smp's trace is compared; `trace_skip` is gone. oracle_a32.py
  `--per-cpu` splits QEMU's log by `Trace N:` (a block that stopped
  before running is dropped from its own core) and writes each core's
  lines; run_arch.py `per_core_diff` compares each core's sequence of
  instructions and register states with ladybug's ` cpu=N` lines. Not
  compared, and the result line says so with the counts: the order of
  the cores' turns (QEMU's first turn is the start-up race; what the
  cores do to each other in order is on the UART) and how often a wait
  loop goes round -- an immediate repeat of up to 16 lines with every
  register the same (`collapse_waits`): t_smp's waits (`while (step !=
  n) WFE()`, the IAR poll) hold no count. The program had one real race
  and the comparison found it in the gate's run: core 1's first wait
  loaded a flag core 0 sets, 0 then 1 when QEMU ran core 1 first and 1 at
  once otherwise -- a register that differs. Core 1 now waits with one
  WFE and no load: the event register holds core 0's SEV if it came
  first (QEMU's helper_wfe; ladybug's the same), so core 1 runs the same
  instructions either way (its expected UART changed in one line, core
  1's CPSR flags without the compare). Each core's QEMU sequence must be
  covered to its end (less a last loop's part). `--self-test` checks what
  it must and must not let through. Result: core 0 13,603 and core 1 565
  instructions equal in eleven runs of eleven; QEMU ran core 1 first in
  three of six counted.
  *Second proofreading (2026-12-11).* Two divergences, both fixed with
  their tests, and three smaller ones.
  (1) The PC alignment fault took no time; QEMU's icount has the block
  that only faults as one instruction (the helper raises without
  rewinding). `pcAlignment` now gives the engine one tick with exact time
  (`takeExtraTicks`, taken right after `beforeBlock`; the trace still has
  no line for it). r52's t_pcalign prints CNTPCT across each case (QEMU
  0x763, 0x750, 0x78c, 0x787; ladybug was one less in each); a unit test.
  (2) Below ARMv7 IFSR read zero after the fault (QEMU's ARM926: 1).
  The cause is wider than the fault: a/cpu.zig's CP15 below ARMv7 is a
  stub -- ID, SCTLR and the cache operations only; DFSR, FAR, TTBR and
  DACR read zero and writes are dropped, and `onMemFault` sets no fault
  status there. Fixed for this fault only: IFSR is kept, read and written
  on those cores and the PC alignment fault sets it. a32 t_pcalign (v5te;
  BX, POP {pc}, and MOV pc, which aligns and runs). **Finding, not
  fixed:** the rest of the pre-v7 fault registers -- not cheap, and a
  guest that reads DFSR/FAR on versatilepb sees zeros where QEMU has the
  fault; with it the "every A-profile core" of (5) above holds for the
  exception and IFSR, not for a pre-v7 IFAR (the ARM926 has none).
  (3) GICV's exact offsets: a unit test in gic.zig; no bare-metal test
  against QEMU (the suites' GICv2 guests do not read GICV off a
  register's first byte).
  (4) `per_core_diff`: with a whole run each core's two sequences must
  now agree to the end of both -- what one has past the other must be
  lines of its own last sixteen (stopped elsewhere in the same last
  loop), plus ladybug's one line for the core's last instruction, which
  QEMU's log cannot have (a line is the next state's); a ladybug core
  ending a few lines early, or going on past QEMU's end, is a difference
  (self-tested). `collapse_waits` collapses *any* immediate repeat of up
  to 16 lines with equal registers, on both sides -- a wait on the other
  core, a device poll, the idle loop -- not only "the other core's
  timing": the wording here and in the result line now says so. The
  self-test's failure line no longer says "fold".
  (5) `trace_lines`: a logged prefetch abort with no trace line of its
  own (the PC alignment fault) no longer stays pending for a later visit
  to that address: it is dropped after the two lines that can be its.
- **FT-5. Fuzzing through the peripherals, typed** (M). What the user
  put off in September ("eventually fuzz peripherals"). There is
  `"unmapped": "fuzz"`, `"net"` and `"usb"` with `"fuzz": true`, console
  input and injections. Missing: a stream per modelled bus device (an
  I2C sensor's replies, a SPI flash's contents, an interrupt's timing)
  through plugins/lib/busdev.lua, and structure-aware mutation of each.
  Reference: planted bugs in the firmware/io apps found within a fixed
  budget and seed, as the lwIP overflow is. After BUG-5's sanitizer and
  netdev fixes: a crash has to replay alone.

  *Design (2026-12-10).* **The input file's structure.** Today every
  consumer (`"unmapped": "fuzz"`, the MMIO models, `"net"`/`"usb"` with
  `"fuzz": true`, injections, a Lua model's `dev:fuzz_input`) takes the
  next bytes of one stream, so a mutation meant for one device shifts
  what every later reader sees. A *typed* input is a container: the
  magic `LBS1`, then records `u8 name length, name, u8 kind, u16le data
  length, data` to the end (a record that runs past the end is cut
  there). The record with the empty name is the default stream -- what
  all of today's consumers read, unchanged; every other record is a
  named stream, read only by the device that names it. An input without
  the magic is all default stream, so every existing campaign, seed,
  crash file and recorded exec number stays as it is (the havoc mutator
  is not touched for them, and takes the same random numbers). Kinds,
  which are what the mutator knows of a stream: `0` bytes; `1` replies
  (entries `u8 register, u8 n, n bytes`: register-addressed replies);
  `2` deltas (`u32le` instruction counts: an interrupt's timing); `3`
  patches (entries `u32le offset, u16le n, n bytes`: a storage's
  contents overlaid). **Where.** src/fuzz/streams.zig: the format
  (parse, build, the default stream's slice; a malformed container is
  read as far as it parses, never an error), and the structure-aware
  mutator. AddressSpace keeps the current input's named records beside
  `input` (`setFuzzInput` parses and sets both; the fuzzer's exec, `emu
  --input` and the C API's input go through it), and a Lua model gets
  `dev:fuzz_stream(name)` -- the record's bytes as a string, or nil --
  with `dev:fuzz_active()` true for any input given, typed or not.
  Positions within a named stream are the device's own state (in its
  Lua table, so snapshotted and restored per exec with the model), so
  the space keeps no cursor for them. **busdev.lua.** A device spec's
  `"fuzz": true` (or a name) gives it a stream named
  `<controller>.<device name or type>`; while the input has no such
  record, or once its stream is used up, the device answers as its model
  does, so an empty typed seed is the modelled run. A `sensor` reads
  replies (kind 1): a read transaction starting at register R takes the
  next unused entry for R, byte by byte, the model after its n bytes. A
  `spinor` or `at24c` reads patches (kind 3), applied over its contents
  at the exec's first access (into the run-local overlay, never the host
  file). A sensor's `"int": {"line": L, "every": N}` is its interrupt
  pin, a pulse on the controller's irq line L every N instructions from
  the model, and from `<stream>.int` (kind 2) each next gap while it
  lasts; stm32.lua's `i2c` forwards its timer ticks to busdev (keys 8 to
  15, one per device: the one line added in the model library).
  **Mutation** (fuzz_cli.zig's standalone loop; AFL keeps its own): a
  queue entry that is a container is parsed, one record is picked and
  mutated by its kind -- replies: an entry's length, its bytes set to
  boundary values (0, 1, 0x7f, 0x80, 0xff, n+-1), an entry duplicated,
  dropped or re-addressed; deltas: halved, doubled, set small, a burst of
  small gaps inserted; patches: a length-like 1/2/4-byte window at a
  patch set to boundary values, its offset nudged, a patch grown or
  split -- or, one time in three, by the byte-level havoc on its data;
  then rebuilt. **Replay alone.** A crash file is the whole input:
  `emu --machine M --input CRASH --start pc=...` parses it as the fuzzer
  did and reaches the same stop at the same instruction count in a fresh
  process, nothing else carried (the machine's storage files read-only,
  so a run cannot leave state behind). **The reference.** A new
  firmware/io app, `stm32g474-busfuzz` (ST's G4 HAL, build_io.sh's pins,
  the bus app's board), with three planted bugs where a bus device's
  reply reaches the code: a sensor's FIFO count trusted (I2C, a 16-byte
  stack buffer), a SPI flash config header's length trusted (a 64-byte
  buffer after a `CFG1` magic), and a data-ready interrupt's ISR
  appending to an 8-entry array with no bound (overflowing into a
  function pointer when DRDY comes faster than the main loop drains it).
  Each task starts its own campaign (`--start pc=<task>`, `--end-output
  "<task> done"`) from a typed seed holding only its device's stream,
  with a fixed seed and budget; each must crash at the recorded exec,
  twice, and the crash file replay alone to the same stop and
  instruction count. The comparison: the same tasks, budget and seed
  with the bus controllers taken out of the machine and `"unmapped":
  "fuzz"` feeding their registers (what there was before), recorded
  beside -- found or not, at which exec. The check is `fuzz-bus` in
  gate/fuzz.py (fuzz_bus_check.py). **Out of scope:** the nRF TWIM/SPIM
  and ESP controllers' tick forwarding (busdev's streams work on them;
  the interrupt needs the one line each), AFL's custom mutator for the
  container, typed streams for `"net"`/`"usb"` (they keep the default
  stream), cmplog's input-to-state across records (it runs on the bytes
  and may break a record; the next parse cuts it). **Stages:** this
  design; the streams (container, space, `dev:fuzz_stream`, busdev,
  replay; unit tests); the mutators (unit tests: each kind's mutation
  keeps the container parseable, non-container inputs mutate as
  before); the app, its bugs and the check with the comparison.

  *Done (2026-12-10).* As designed, in four commits. src/fuzz/streams.zig
  (format, `Mutator`); `InputStream.setFuzz/given/named` (space.zig), used
  by the fuzzer's exec (console-input mode too: the console takes the
  default record; its replay, `emu --console-in`, only since the fixes
  below), `emu --input` and the C API; `dev:fuzz_stream` (device
  and lua_plugin); busdev.lua's `"fuzz"` and `"int"`, `busdev.start` and
  `busdev.tick`, stm32.lua's `i2c.tick` and two `busdev.start` calls (no
  device has `"int"` in any existing machine, so nothing existing
  schedules anything new; io's bus check passes unchanged). The app is
  firmware/io/stm32g474-busfuzz (build_io.sh `g474busfuzz`, pinned
  0d2796be..., two builds the same bytes), the machine
  tests/firmware/io/g474-busfuzz.json, the check `fuzz-bus`
  (tests/firmware/fuzz_bus_check.py, gate/fuzz.py). Each bus is set up
  by the task that uses it, so a machine without that controller boots
  to the task's start with nothing read, and each task's "done" line is
  printed by main after it returns (a smashed frame faults before it:
  the first version printed it inside the task, and the FIFO overflow
  ended the exec as ok). *Measured, Debug build, 4000 execs, seed 1,
  400k instructions an exec:* typed streams find the flash header's
  length (patched to 258) at exec 240, the data-ready timing (a burst of
  small gaps, nine pulses in one drain) at exec 5 and the FIFO count (63)
  at exec 32, each twice the same and replayed alone in a fresh
  directory to the fuzzer's stop and instruction count (`--snapshot-at
  pc=<task>` gives the boot's count to subtract). Plain `"unmapped":
  "fuzz"` with the controller taken out finds none of them in the same
  4000 -- nor in 40000 (config 112 edges, sensor 50 against the typed
  run's 282; sample cannot: nothing raises the pin). Typed runs ~650
  execs/s against plain's ~2000 in Debug (the Lua devices). *Tests:*
  streams.zig's four (format, malformed input, havoc's random numbers
  unchanged for a plain input, each kind's mutation keeping the records
  and reaching the planted values), space.zig's typed default stream,
  lua_plugin.zig's busdev test through the STM32 I2C v2 model (replies,
  the pin's gaps, an EEPROM patch replaced by a write, the default stream
  untouched); the gate's `fuzz-bus`, with `fuzz`, `fuzz-bugs`,
  `fuzz-boot`, `io-net` and `io-usb` unchanged. *Not done:* `ladybug
  fuzz --replay` (the existing `emu --input` path replays, tested);
  `"int"` on the nRF TWIM/SPIM and ESP controllers (their tick needs the
  same one line); AFL's custom mutator for the container; typed streams
  for `"net"`/`"usb"`; cmplog's input-to-state across records.

  *Done, the proofreading fixes (2026-12-10).* Four defects, each with a
  test that failed first. (1) A `--console-input` campaign's typed crash
  did not replay: `emu --console-in` gave the console the whole file, LBS1
  header and all, and no device its stream. emu_run.zig now gives the
  console a typed file's default record (from the boot, as a plain file)
  and, with no `--input`, the devices its named records at the start point
  (`feedInput`, where `--input` is fed). Test: fuzz_bus_check.py's console
  case (the sample task with `--console-input`, crash at exec 5, replayed
  alone with `--console-in` to the fuzzer's stop and 11536 instructions;
  before the fix the replay ran to max-insns). (2) busdev.lua built the
  patch overlay only at the first read, so an at24c page write or a spinor
  sector/chip erase before it was hidden by the patch later: `st_write`
  and `st_fill` now build the overlay before clearing it (lua_plugin.zig:
  a write and both erases before any read). (3) streams.zig's mutator
  dropped records past the 32nd, reply/patch entries past the 256th and
  partial tails, and could mutate a duplicate name's later record, which
  `find` never reads. It now picks only the first record of a name among
  the first 32 and copies everything else through byte for byte (the
  picked record is spliced in); replies/patches/deltas keep their
  unreachable entries and partial tails. Two streams.zig tests; the
  fuzz-bus recorded execs and crash files are unchanged (no seed has
  duplicates or >32 records). (4) `"int"` is now refused, naming the
  controller, unless the controller forwards its ticks (`busdev.new(spec,
  dev, {ticks = true})`: the STM32 I2C only) -- wiring the nRF and ESP
  controllers is not one line (nRF's common.tick dispatches by kind, the
  ESP I2C's tick is its peer's key 0, and neither restarts busdev's timers
  on reset), so refusal; and `busdev.devices` refuses two devices of one
  controller on the same stream (two unnamed sensors), asking for a
  `"name"`. lua_plugin.zig test; docs/devices.md says both, and the
  console replay and what the mutator keeps.

  *Done, the leftovers (2026-12-11): `"int"` on the nRF and ESP
  controllers.* nrf.lua's `twim` and `spim` and esp_bus.lua's `i2c` and
  `spi` (and esp32c3.lua's `spi2`, its wrapper) now make their devices
  with `{ticks = true}`, call `busdev.start` from create and from a
  machine reset, and forward their timer ticks: the nRF bus models had
  no tick of their own (common.tick is the other models'), the ESP SPI
  none either, and the ESP I2C keeps key 0 for its peer and hands 8 up
  to busdev. Still refused: the STM32 SPI. **A level, for the ESP.** The
  ESP32-C3's interrupt matrix (as the fork's) latches no edge, so the
  pulse the NVIC takes would never reach the hart: `"int"` gains
  `"hold": H`, the line high for H instructions, the next rise where its
  gap put it and no sooner than the instruction after the fall; a reset
  lowers a held line. Tests: lua_plugin.zig -- each of the five models
  pulses at `every`, takes the stream's gaps, and starts again after a
  warm reset (before: "int" refused, the test fails at setup); `hold`'s
  rises and falls to the instruction. Gate `fuzz-bus` (9 more cases):
  tests/firmware/fuzz/arch/busint.c (the STM32 sample task: a handler
  appending to an 8-entry array with no bound, masked by the handler
  and re-armed 16 times a round) as fz-busint-nrf.elf on
  tests/firmware/io/nrf52-busint.json (the TWIM's second irq line,
  interrupt 6) and as fz-busint-esp32c3.bin on machines/esp32c3.json
  with esp_bus.lua's I2C0 added (the pin on matrix source 16, held 40
  instructions, routed by the image to CPU line 5 under its own trap
  vector): from a seed of eight gaps at the model's rate the fuzzer
  finds the bug at exec 5 on both (22 gaps, 14 under 1000
  instructions), twice the same input, which replays alone to the same
  stop and count (17149 and 15025 instructions); with the sensor's
  `"fuzz"` taken out, 300 execs find nothing. *Not done:* the pin
  through a modelled GPIO (GPIOTE's events, the ESP GPIO's latched
  status: esp32c3.lua's gpio is the strap register only) -- the line
  is the controller's, as on the STM32; `"int"` on the STM32 SPI.

  *Design, typed streams for `"net"` and `"usb"` (2026-12-11).* Today
  `"fuzz": true` on either reads the default stream, in the format each
  always had, so a typed input cannot hold frames beside a sensor's
  replies and havoc cuts across frame and transfer boundaries. **The
  name.** `"fuzz": "NAME"` (a string where `true` was) makes the port
  read the typed input's record NAME instead; `true` stays the default
  stream, byte for byte what it was. **What a record is.** The data of
  a record is the port's existing format, so a plain seed's bytes are a
  typed seed's record data unchanged (and `netframes.seed()`, a recorded
  USB session, wrap as they are):
  - kind 4, *frames* (network): entries `u16le length, the frame`
    (destination MAC first, no FCS), delivered in order as the model
    asks for them;
  - kind 5, *transfers* (USB): entries of one header byte -- bit 6 a
    bus reset (nothing follows); else the low nibble the endpoint and
    bit 7 IN -- then for endpoint 0 the 8-byte SETUP and, host to
    device, wLength bytes of data stage; for any other endpoint `u16le
    length` and, for OUT, that many bytes.
  **How the port reads it.** The port keeps its own cursor over the
  record's data. `InputStream` counts its inputs (an epoch that
  `setFuzz` and `reset` advance); a port whose cursor is of an older
  epoch looks its record up again and starts at 0 -- no snapshot format
  changes, since the fuzzer and `--input` set the input after any
  restore. With no input yet (the boot to a start point) or no such
  record the port is silent and ends nothing; when its record is used
  up the run ends as it does for the default stream (the port is what
  drives the firmware; usb after its grace). Not attributed to a
  concolic run (`--sym` refuses typed inputs already). **Mutation**
  (streams.zig's `Mutator`, one record picked a mutation as now, havoc
  on its raw data one time in three): *frames* -- one frame picked:
  havoc inside it alone (the others and every length intact); a
  big-endian 16-bit window in it set to a boundary value (network
  lengths are big-endian: 0, 1, the frame's length and its neighbours,
  0x5dc, 0xffff); the frame cut short or padded; duplicated; dropped;
  swapped with its neighbour; a byte set to a boundary value.
  *transfers* -- one entry picked: a SETUP's wValue, wIndex or wLength
  set to a boundary value (the data stage resized to wLength when host
  to device, so the entries after it still parse), its bRequest or
  bmRequestType changed (direction kept); an OUT's data havocked alone,
  or its length changed with it; the entry duplicated, dropped, or a
  bus reset put before it. An entry that does not parse to the end
  (a cut tail) is kept as it is, as the other kinds do. **Determinism.**
  The mutator draws only from the campaign's generator, the port reads
  only its record, in order, when the model asks: a campaign is its
  seed's, and a crash input replays alone with `emu --input`. Tests:
  streams.zig (each kind's entries parse after 20 000 mutations, every
  other record byte for byte); netdev.zig and usbdev.zig (a named port
  reads its record and not the default stream, starts again on a new
  input, is silent without a record); gate `io-net` and `io-usb`, a
  case each: the planted overflow found from the same seed wrapped as
  a typed record, twice at the same exec, the crash typed and replaying
  alone.

  *Done (2026-12-11): typed streams for `"net"` and `"usb"`.* As
  designed. streams.zig: kinds `frames` (4) and `transfers` (5) with
  their mutators; space.zig: `InputStream.epoch`; netdev.zig and
  usbdev.zig: `"fuzz": "NAME"` (at most 64 bytes), the port's own
  cursor over its record (`src`, `sync`), nothing else of either port
  changed and no snapshot format. Tests: streams.zig -- 20 000 chained
  mutations of a frames record never leave a cut frame, of a transfers
  record never a byte outside a whole entry (a host-to-device data
  stage always wLength long), with every kind of change seen, and
  through `mutate` one record changes at a time; netdev.zig and
  usbdev.zig -- a named port reads its record and leaves the default
  stream alone, starts at 0 on the next input, ends the run when used
  up (usb after its grace), is silent without a record or on a plain
  input, and the machine file's spelling parses. Gate, as measured:
  `io-net` -- the AN385 lwIP image's planted overflow from
  `netframes.seed()` as the record `eth0`: exec 2997, twice the same
  input, every frame of the crash whole, replayed alone to the
  fuzzer's stop (the plain seed: exec 1223 -- typed is slower on this
  one, as expected: see the proofreading below); `io-usb` -- the F407 CDC image's overflow in
  run_command from the recorded session as the record `usb0`: exec 154
  on both runs (the plain seed: 501), the crash a transfers record,
  replayed alone into run_command. *Not done:* a named port's place in
  its record is not in a snapshot (wrong as it stood -- "the fuzzer and
  `--input` always give one" does not cover `emu --restore --input`,
  where the input is given *before* the snapshot is applied, nor the
  library's goto or a timeline's seek, which give none: fixed in the
  proofreading below); `--taint`/`--sym` sources for the two kinds; a
  link's fuzz peer (`link.<end>`, FT-12's) is still kind 0.

  *Proofreading (2026-12-11).* Seven findings on the typed net and usb
  streams.
  (5) **A named port's place in its record was lost at a restore**: the
  crash of `io-net`'s typed case stopped at another instruction from a
  snapshot than whole, in `emu --restore`, the library's goto and a
  timeline seek alike. The place is now the port's snapshot state,
  without a format change: both ports already save 16 bytes each
  (device.zig's host state); the net port's first 8 are its one
  cursor -- the pcap's, or now the named record's, a port having one
  source -- and usb's two bytes that were always 0 hold it (a record
  is at most 65 535 bytes), so an old snapshot loads and means "at the
  start". The device layer calls `settle` before a save and
  `resumeFuzz` after a restore, when the input the snapshot was taken
  with is back in place (the order the default stream's position
  relies on). The port also starts again when the input's slices were
  swapped without `setFuzz` (the library's goto). Tests: netdev.zig
  and usbdev.zig "a named stream's place is in the port's snapshot
  state"; gate `io-net` and `io-usb`, `restored_alike`: the typed
  crash whole, then `emu --restore --input` from snapshots at three
  places, and in the library a goto from four places and a timeline
  seek to the same four, all stopping at the whole run's instruction
  and text.
  (6) **The record's kind was not looked at.** A named port's record
  is one of its name *and* its kind (frames for net, transfers for
  usb); any other is as no record: silent, nothing ended. busdev.lua
  goes by the name alone and reads whatever bytes are there; a port
  that drives the firmware with them is better silent, and the fuzzer
  says so (7). Tests: the same two unit tests.
  (7) **A seed without the record gave a campaign of hangs and no
  hint.** A bus device without its record answers as its model does,
  so the run goes on; a port cannot. `ladybug fuzz` now ends at once,
  exit 3, saying which port reads which record of which kind and how
  to wrap a plain seed, when no seed holds it. (Not synthesised from a
  plain seed: with two named ports the fuzzer could not say whose the
  bytes are.) Gate: `stream_refusals`, a plain seed and the name as a
  replies record, for both ports.
  (8) **Two ports on one name were not refused.** They are, at machine
  build, net and usb together (system.zig `streamTaken`), as busdev.lua
  refuses two devices on one. Tests: lua_plugin.zig "two ports on one
  named fuzz stream are refused"; gate `io-net`.
  (9) **io_check asserted less than it printed.** usb: the two
  campaigns' crash inputs are now compared. net: "every frame whole"
  could not be asserted and was never an invariant -- the design has
  havoc on the raw record one mutation in three, which may cut the
  last frame, and with (10) such a frame stays; the crash at exec 844
  has one. Asserted: the frame that overflows is whole; the line still
  prints the other.
  (10) **frames() against its design.** A cut last frame that was not
  the one picked was written back with its length made good; it is
  kept byte for byte now. A doubled or padded frame near the 64 KiB a
  record holds left a cut frame at the cap: the result is now whole
  frames as far as they fit, and a transfers mutation that would not
  fit is not made. Test: "a frames record at the 64 KiB cap stays
  whole frames; an unpicked cut frame is kept as it is" (43 frames of
  1500 bytes; a transfers record of 63 entries of 1 KiB).
  (11) **Why typed is slower on io-net**, from the proofread's eight
  seeds (first crash at exec): plain 27, 37, 84, 113, 180, 581, 1223,
  1303; typed 12, 613, 761, 782, 1048, 1584, 2371, 2997 (after (10):
  12, 613, 761, 782, 844, 1048, 1494, 1584). The seed is one 60-byte
  frame, so duplicating, dropping and swapping change nothing the
  parser sees and havoc reaches the frame in about 43 % of the execs,
  where a plain seed has it in all. Tried: for a record of one frame,
  only the four mutations that change bytes (havoc, the 16-bit
  window, cut or pad, a byte): 275, 316, 412, 479, 577, 1086, 1668,
  1681 -- a better median, the same worst, inside what eight seeds can
  tell, and it takes away the only way one frame becomes two. Not
  kept (so `io-usb`, whose mutator it would not have touched, was not
  measured again). Typed streams are for inputs with several sources
  or several entries; a one-frame seed for one port is better plain.
- **FT-7. The model library wider** (M a family). 69 models over
  STM32F1/F2/F4/F7/L4/G4, nRF51/52, the RP2040, ESP32-C3/S3 and the
  FE310. Next by what devices in the field carry: STM32H7 (the I2C and
  SPI v2 models already claim its layout; RCC, PWR and FLASH are
  missing), F0/L0/U5/WB, GD32, NXP Kinetis, LPC and i.MX RT, SAM D/E;
  and CAN, ADC, DMA and watchdog models. Reference, the library's
  rule: a pinned SDK example to its console, QEMU or the vendor's fork
  where one models the part, a recording otherwise. Beside it (S-M):
  triage's static device map on Xtensa, MIPS and the A profile (today
  "the facts and a note"), which is what RE-4's `scaffold --triage`
  reads; triage_check.py's measure as it stands.

  *Design (2026-12-10), the STM32H7 first.* What is built: a family
  `stm32h7` in plugins/lib/manifest.json (match `stm32h7`, so an SVD's
  `STM32H743x` or a HAL image's `stm32h7xx_hal_*.c` names it; the
  memory map of the H742/H743/H750/H753 -- ITCM, DTCM, AXI SRAM, SRAM1-4,
  backup SRAM, 2 MiB flash -- for a new machine, a superset of the
  smaller parts'), and in plugins/lib/stm32.lua: `rcc` family `h7`
  (RM0433 8.7's reset values, HSI/CSI/HSI48/HSE/PLL1-3/LSE/LSI ready
  bits following their enables, D1CKRDY/D2CKRDY set, CFGR.SWS following
  the 3-bit SW, every divider and PLL register storage so the HAL's
  HAL_RCC_GetSysClockFreq reads back the tree it wrote); `pwr` family
  `h7` (CR3's supply configuration kept, CSR1.ACTVOSRDY set and ACTVOS
  following D3CR.VOS, D3CR.VOSRDY set: what HAL_PWREx_ConfigSupply and
  __HAL_PWR_VOLTAGESCALING_CONFIG wait on); `flash` family `h7` (ACR
  with its 0x100 mirror, two banks each with KEYR/CR (LOCK bit 0)/SR/
  CCR, OPTCR/OPTSR as storage); a `dma` model of the F2/F4/F7/H7 stream
  DMA (eight streams, LISR/HISR/LIFCR/HIFCR, NDTR, normal and circular,
  memory-to-memory, TC/HT and the stream's interrupt line) with the
  H7's DMAMUX1 choosing each stream's request (`dmamux`), serving the
  USART's DMAT/DMAR requests (the USART's request ids in its instance
  args) at once, as the RP2040's DMA does; EXTI and SYSCFG as storage;
  the existing GPIO v2, USART v2, TIM and I2C v2 at the H7's bases and
  interrupts. A machine file machines/nucleo-h743zi.json (the family's
  models, USART3 the ST-LINK console). Scaffold needs no code: the
  family comes from the manifest; a unit test (modellib.zig) checks the
  shipped manifest names the H7 from its SVD device and matches its RCC
  by address. The reference, the library's rule: STM32CubeH7 v1.13.1
  (4a358b8a) examples built unchanged as their STM32CubeIDE projects
  list them (the HAL, CMSIS and BSP submodules at that commit's pins,
  each download by SHA-256) by firmware/build_library.sh with the Arm
  GNU Toolchain 14.2.rel1 the RP2040's use; QEMU has no H7 machine and
  ST's fork none either, so as for the RP2040 the reference is the
  console the example's source says it prints (no recording: there is
  no board here). The examples: STM32H743I-EVAL UART_Printf (RCC PLL1
  to 400 MHz from HSE, PWR VOS1, FLASH latency, GPIO, USART1, printf),
  UART_HyperTerminal_DMA (USART1 TX and RX through DMA1 streams 7 and 5
  and DMAMUX1; ten characters from --console-in echoed back) and
  NUCLEO-H743ZI HAL_TimeBase_TIM (the HAL tick from TIM6's update
  interrupt, HAL_Delay pacing an LED: no console, so the check reads the
  LED's GPIO writes from `--mmio-log` and their spacing in instructions).
  tests/firmware/library_check.py runs each on scaffold's first round
  with the SVD (cmsis-svd-data's STM32H743x.svd at the G4's pin), as its
  RP2040 examples run. Out of scope: the H7's SPI (a new block, SPI v3 --
  CFG1/CFG2, TXDR/RXDR at 0x20/0x30 -- which the old comment in
  stm32.lua wrongly gave to spi_v2: the manifest never claimed it; a
  finding, fixed in the comment), MDMA and BDMA, the dual-core H745/H747
  (HSEM, the second core), flash programming, the SMPS supply. Staging:
  this design; the models with their unit-level checks and the machine
  file; the build script and the examples in the library check; then,
  if it fits, triage's device map for Xtensa, MIPS and the A profile.

  *Done, the STM32H7 (2026-12-10).* As designed, with these differences.
  The examples are UART_Printf, UART_HyperTerminal_DMA and
  HAL_TimeBase_TIM; HAL_TimeBase_TIM toggles its LED every 1000 ms, 200M
  instructions at the HAL's 200 MHz timer clock, too long for the gate:
  the check reads TIM6 instead (`--mmio-log`: PSC 199 and ARR 999, which
  the HAL derives from the clock tree it reads back from the RCC model,
  and the update interrupt every 200000 instructions). The family also
  has DBGMCU's IDCODE (revision V: SystemInit and HAL_GetREVID test it;
  unmapped, the HAL took the revision Y paths). Scaffold needed one fix:
  a family with its own memory map no longer gets the note that flash at
  0x08000000 is aliased at 0 (the H7 has ITCM there; the alias itself
  was already not written). What the library check runs: the three on
  scaffold's first round with the SVD (39 models), the DMA one also on
  machines/nucleo-h743zi.json; the unit test "the shipped manifest knows
  the STM32H7" (modellib.zig) checks the family, the page match, the DMA's
  lines and the USARTs' request ids. Not done: the H7's SPI (its own
  block), I2C and SPI over DMA (only the USARTs raise requests), the
  I2C_EEPROM_fast_mode_plus example (its result is an LED on the EVAL's
  MFX I/O expander, an I2C device busdev.lua does not have), MDMA/BDMA,
  EXTI events, flash programming, the SMPS parts. Findings: (1)
  STM32CubeH7 v1.13.1's UART_HyperTerminal_DMA STM32CubeIDE linker
  script gives SRAM4 128 KiB at 0x38000000 (the H743 has 64, RM0433
  2.3.2), so its initial stack pointer 0x38020000 is past SRAM4's end:
  build_library.sh links it with RAM in the AXI SRAM instead (DMA1
  reaches both), the one change to an example; (2) plugins/lib/stm32.lua
  said the SPI v2 model covered the H7, which it cannot (the H7's SPI has
  CFG1/CFG2 and TXDR/RXDR at 0x20/0x30): the manifest never wired it
  there, the comment is fixed.

  *Done, triage's device map for MIPS32 and the A profile (2026-12-10);
  Xtensa left.* `regsFor` knows arm-a (A32, lr), arm-a64 (x30) and mips32
  (r31: JAL's link is the address past its delay slot, which ends the
  block, so a call is found as on the others); `machineText` gives each
  its walk machine (MIPS at the physical address of its KSEG0 image); a
  MIPS image's devices are KSEG1 less its own memory (layout `mips`); the
  A profile keeps `outside_image`. Unit test: a lifted MIPS function's
  UART store, poll and JAL (triage.zig). Measured on the gate's test
  firmware: the MIPS t_alu.elf (EL) maps its Malta UART (THR 0xb80003f8
  written in 4 functions, LSR read in 6; 39 functions, no lift failures),
  the AArch64 t_alu.elf the virt PL011 (DR, FR), the A32 v5te t_hello.elf
  the Versatile PL011's FR -- and, since `outside_image` counts any store
  outside the image, its vector copy to 0 as 16 device writes; that is
  the A profile's open edge (a RAM map from the machine would fix it).
  triage_check.py as it stands has no MIPS or A-profile image and still
  passes (17/17; its ESP32 line still reads the Xtensa note). Not done:
  Xtensa, whose windowed CALLn writes the return address into the
  callee's a0 with the window bits in its top two bits (not equal to the
  block's end), so the call detection needs its own rule; and a
  triage_check line for MIPS and the A profile with a run to compare
  against.
  *Proofreading and merge gate (2026-12-10, 20ae784 against 0f3020e's
  ReleaseFast: 0 failed, 0 skipped):* the FLASH rewrite register-for-
  register as before on F1/F4/L4/G4 (dumps byte-identical, old and new
  plugins' FLASH --mmio-log windows identical), the H7 models as RM0433
  where the HAL waits, the three ELFs rebuilt to their pins. Fixed by the
  orchestrator: a DMA flag clear (LIFCR/HIFCR) ran the streams, so a
  circular stream re-sent its buffer on its own ISR's clear (now it only
  updates the interrupt lines; any other DMA register write still runs a
  circular stream once more -- left); `$(arm_toolchain)`/`$(cubeh7_tree)`
  went on past a failed sha256 (bash drops -e in a substitution); the
  build script's "unchanged" now names the one relink. Recorded: triage's
  `mips` layout takes uncached RAM the image does not carry (a PIC32-style
  link's data and stack in KSEG1) for device registers, as the A
  profile's vector copy (docs/static-analysis.md says so now).

  *Design, the STM32F0 and STM32L0 (2026-12-10).* The next family, the
  Cortex-M0/M0+ parts. What is built: families `stm32f0` and `stm32l0`
  in plugins/lib/manifest.json (match `stm32f0`/`stm32l0`: cmsis-svd-
  data's `STM32F072x` and `STM32L0x3` devices, a HAL image's
  `stm32f0xx_hal_*.c`; no family map -- the segments' flash and RAM and
  the STM32 boot alias are right for both). In plugins/lib/stm32.lua,
  added beside the existing families, which keep their code paths: `rcc`
  family `f0` (RM0091 6.4: the F1's CR/CFGR/BDCR/CSR offsets, AHBENR's
  reset 0x14, CR2's HSI14RDY and HSI48RDY following their enables,
  CFGR.SWS following SW including HSI48's 0b11) and `l0` (RM0377 7.3: CR
  with MSION/MSIRDY at reset, HSI16RDYF, HSI16DIVF, MSIRDY, HSERDY,
  PLLRDY following their enables; ICSCR's MSIRANGE 5, the 2.097 MHz the
  HAL reads back for SystemCoreClock; CRRCR's HSI48RDY; CFGR at 0x0c;
  CSR's LSIRDY and LSERDY); `pwr` family `l0` (CR VOS range 2 at reset;
  CSR.VOSF never set -- __HAL_PWR_VOLTAGESCALING_CONFIG's wait --,
  VREFINTRDYF set, REGLPF following CR.LPRUN), the F0's PWR the F1's
  storage; `flash` family `l0` (ACR; PECR at reset 0x7, PELOCK, PRGLOCK
  and OPTLOCK each cleared by its key pair in PEKEYR/PRGKEYR/OPTKEYR; SR
  reading READY and ENDHV: a key table and an SR value in the layout,
  the F1/F4/L4/G4/H7 layouts without either and so unchanged), the F0's
  FLASH the F1's layout with RM0091's ACR reset 0x30 as args; GPIO v2 at
  0x48000000 (F0) and the L0's IOPORT 0x50000000 with their MODER/PUPDR
  resets; USART v2 at the F0's and L0's bases (the F0's has no PRESC,
  which the v2 model keeps as storage), the L0's LPUART1 on the same
  layout; TIM at both; EXTI a new model `exti` (IMR/EMR/RTSR/FTSR,
  SWIER setting PR for an unmasked line, PR write-1-to-clear, the
  EXTI0_1/2_3/4_15 interrupt lines) and SYSCFG as storage; and a new
  `dma_ch`, the channel DMA (RM0091 10, RM0377 11): seven channels of
  CCR/CNDTR/CPAR/CMAR, ISR/IFCR with GIF, the request a channel serves
  fixed per channel (F0: args.map, channel to request names) or chosen
  by CSELR (L0: args.csel, channel and selection to name), interrupt
  lines grouped as the NVIC has them (args.lines: channel 1, 2-3, 4-7),
  normal and circular mode, memory-to-memory at once, TC/HT/TE. The
  USART's DMA requests are the H7's DMAT/DMAR ones under a request name
  (args.dma_tx "usart2_tx") instead of a DMAMUX id; the stream DMA's
  code is shared, its H7 behaviour unchanged. Machine files
  machines/nucleo-f072rb.json (STM32F072RB: 128 KiB flash, 16 KiB SRAM,
  USART2 the ST-LINK console) and machines/nucleo-l073rz.json
  (STM32L073RZ: 192 KiB flash, 20 KiB SRAM, the 6 KiB data EEPROM at
  0x08080000; USART2 the console). Scaffold needs no code; unit tests in
  modellib.zig check the shipped manifest names both from their SVD
  devices and HAL strings and matches their RCC, DMA and USARTs. The
  reference, the library's rule: STM32CubeF0 v1.12.0 (693b2501) and
  STM32CubeL0 v1.12.4 (55f74a2b) examples built unchanged as their
  SW4STM32 projects list them (each file of the tree by SHA-256, the
  HAL, CMSIS device and BSP submodules as tarballs by SHA-256) by
  firmware/build_library.sh with the H7's Arm GNU Toolchain 14.2.rel1;
  QEMU has no F0 or L0 machine (its only STM32s are the F1/F2/F4 ones)
  and there is no board here, so the reference is the console each
  example's source says it prints, and for the timer the HAL's own
  arithmetic (PSC and ARR from the clock tree it reads back, the tick
  every 1 ms of instructions). The examples: F0 -- STM32072B_EVAL
  UART_HyperTerminal_DMA (HSE and the PLL to 48 MHz, USART2 through DMA1
  channels 4 and 5: its banner, then ten characters of --console-in
  echoed back) and STM32F070RB-Nucleo HAL_TimeBase_TIM (TIM6 as the HAL
  tick: the same NUCLEO-64 board and F07x register map as the F072RB;
  STM32CubeF0 has no HAL_TimeBase or UART_Printf example for the F072,
  and its TIM_TimeBase interrupts once a second, 48M instructions apart);
  L0 -- STM32L073Z-EVAL UART_Printf (MSI range 5, USART2, printf),
  UART_LowPower_HyperTerminal_DMA (LPUART1 through DMA1 channels 2 and 3
  selected by CSELR) and NUCLEO-L053R8 HAL_TimeBase_TIM (TIM6 from the
  MSI clock, PWR range 3). tests/firmware/library_check.py runs each on
  scaffold's first round with the SVD (cmsis-svd-data's STM32F072x.svd
  and STM32L0x3.svd at the H7's pin), and a DMA one of each on the
  shipped machine file. The existing families must not move: the library
  check's existing examples and targets as before, and a register-for-
  register comparison of the touched shared models (FLASH, the USART's
  DMA hook, the stream DMA) on the existing families' examples (--mmio-
  log windows of the old and new plugins identical). Out of scope: ADC,
  SPI/I2C over DMA, the F09x's DMA2 and CSELR, the SYSCFG DMA remaps
  (the F0's default mapping only), USB, the L0's LCD, AES and RNG, data
  EEPROM programming, low-power modes beyond the flags the HAL polls,
  EXTI from GPIO edges (inputs do not change). Staging: this design; the
  F0 (models, manifest, machine file, build and examples in the library
  check), committed when verified; then the L0 the same way.

  *Done, the STM32F0 and STM32L0 (2026-12-10).* As designed, in two
  commits. Families `stm32f0` and `stm32l0` with every model the design
  lists; `dma_ch` and `exti` in stm32.lua; the RCC `f0`/`l0`, PWR `l0`
  and FLASH `l0` branches; the USART's DMA hook takes a request name
  beside the H7's DMAMUX id; `dma_kick` runs an entry's own `run`, so the
  stream DMA's entries are unchanged. One design call was wrong:
  scaffold did need code. cmsis-svd-data's STM32F072x.svd has no
  `<cpu>`, and scaffold took the default M4 for an M0 part. It now asks
  `cpuAlias` for the SVD's device name when the SVD names no core (a
  scaffold.zig test, which failed first; every check SVD has a `<cpu>`).
  STM32L0x3.svd's interrupt numbers are wrong (shifted), so the manifest's
  are used, and it names the LPUART `LPUSART1`, which the USART model's
  globs match. The reference: the examples' own consoles and verdicts,
  since QEMU has no F0 or L0 board. The two UART_HyperTerminal_DMA
  examples print no closing line: the check reads their LEDs from
  --mmio-log (LED1/LED2 on through BRR; the error LED never). The timer
  checks are the HAL's PSC/ARR: F0 47/999 every 48000 instructions, L0
  1/999 every 2000. All pass in library_check.py on scaffold's first
  round from the SVD (f0-uart-dma, f0-timebase, l0-printf, l0-lpuart-dma,
  l0-timebase), and the two DMA examples also on
  machines/nucleo-f072rb.json and machines/nucleo-l073rz.json (the L0's
  data EEPROM as RAM). build_library.sh pins both Cubes' files, the
  submodule tarballs (the L0 EVAL BSP also needs the mfxstm32l152
  component), the SVDs and each ELF; two clean builds gave the same
  bytes. The existing families' check: the H7's three examples, the
  G474, and P2IM PLC and CNC were run on scaffold's first round with the
  base commit's stm32.lua and manifest and with the new ones. Machine
  files, consoles, stops and --mmio-log over 0x40000000-0x60000000 were
  byte-identical (3.2M lines for the H7's DMA example). Unit tests: the
  new models in lua_plugin.zig (RCC/PWR/FLASH ready bits and keys,
  dma_ch's fixed and CSELR requests and memory-to-memory with shared
  lines, EXTI), and the shipped manifest's F0 and L0 in modellib.zig.
  Not done: everything the design puts out of scope; the F0's USART3/4
  and the L0's USART4/5 raise no DMA requests (no example uses them).

  *Done, the proofreading fixes (2026-12-10).* (5) The L0 FLASH let PECR
  be written while PELOCK was set (a write of 0 cleared PRGLOCK and
  PELOCK without keys), and a wrong key restarted the sequence. Now
  (RM0377 3.3.4) PECR ignores writes while PELOCK is set, its three lock
  bits are set by a write but cleared only by their keys, and a wrong key
  (a wrong value or order) in PEKEYR, PRGKEYR or OPTKEYR keeps that lock
  until reset. The bus error the part raises on a wrong key is not
  modelled (a write is never refused by the model). Only the L0 layout
  has the new fields (`pelock`, `rs`, `sticky`); the other families' key
  path is unchanged. Test: lua_plugin.zig's L0 FLASH test; the existing
  F0/L0 test and the library check's L0 examples unchanged. (6)
  cpuAlias's prefixes: STM32WB0x (`stm32wb0`, Cortex-M0+) and STM32WBA
  (`stm32wba`, M33) matched `stm32wb` (M4), the LPC11U6x/E6x (`lpc11u6`,
  `lpc11e6`, M0+) `lpc11` (M0); added, with a machine_file.zig test of
  those names beside the WB55/WB15/LPC1114/LPC11U37 that keep theirs.

  *Design, the next families (2026-12-11): the STM32WB and STM32U5
  first; then Kinetis K64F and SAM3X, GD32, ADC and bxCAN, each with its
  own design paragraph here before its first commit.* The order is the
  user's; a family is committed on its own with its check, and one that
  cannot be checked to the end is left out, not half done. What a family
  is, as the first three: its entry and models in plugins/lib/
  manifest.json, the models in plugins/lib (new branches beside the
  existing families', which keep their code paths), scaffold naming the
  family from an SVD device and from an image, a pinned firmware image to
  its console on scaffold's first round with no hand edits, its cases in
  tests/firmware/library_check.py (the gate's `library` check), a unit
  test of the shipped manifest (modellib.zig) and of each new model
  (lua_plugin.zig), docs/model-library.md's table. Register layouts are
  read from the vendor's CMSIS device header at the pinned commit (the
  struct offsets and the `_Pos` definitions) and reset values from the
  vendor's SVD; where a shared STM32 model is reused the header is what
  says the layout matches, per register, not the family's name. The
  existing families must not move: the library check's existing cases
  as before, and for each touched shared model a register-for-register
  comparison of old and new plugins on the existing examples (--mmio-log
  windows identical).
  **STM32WB** (the WB55: Cortex-M4 application core; RM0434). Family
  `stm32wb`, matched by `stm32wbxx` (the HAL's file names), `stm32wb5`,
  `stm32wb3` and `stm32wb1` (SVD devices `STM32WB55_CM4`...): not the
  bare `stm32wb`, which is also a prefix of the STM32WB0x (another chip,
  Cortex-M0+) and the STM32WBA (Cortex-M33, the U5's register
  generation). No family map (the segments' flash and SRAM1 and the STM32
  boot alias are right). Models at the WB55's bases: `rcc` family `wb` --
  the L4's offsets for CR, CFGR, PLLCFGR, BDCR, CSR and CRRCR (stm32wb55xx.h),
  but CFGR's HPREF/PPRE1F/PPRE2F (16-18) and EXTCFGR's (0x108) SHDHPREF/
  C2HPREF (16, 17) prescaler-applied flags always set (HAL_RCC_ClockConfig
  waits on each), CSR's LSI2RDY (3) following LSI2ON (2), the SVD's reset
  values (CR 0x61 with MSIRDY, CFGR 0x00070000, PLLCFGR 0x22040100, SMPSCR
  0x301, HSECR 0x30, EXTCFGR 0x00030000), no PLLSAI2 -- so a branch of its
  own, not args on `l4`; `pwr` the L4's (CR1, SR2 at the same offsets and
  bits: VOSF, REGLPF) with the WB's CR5 at 0x1c left as storage; `flash`
  the L4's layout (KEYR 0x08, SR 0x10, CR 0x14, LOCK 31) with ACR's reset
  0x600 as args, at 0x58004000; GPIO v2 (A-E, H) at 0x48000000; USART1
  and LPUART1 (v2: the same CR1-PRESC offsets); TIM1/2/16/17; the channel
  DMA (`dma_ch`) with a third way to name a channel's request, the WB's
  DMAMUX1 (`args.mux`: the DMA's first DMAMUX channel, 0 for DMA1, 7 for
  DMA2; the request id from the `dmamux` model's CxCR, answered by the
  USARTs' `dma_rx`/`dma_tx` ids as on the H7), seven lines; `dmamux`;
  I2C v2, SPI v2; EXTI, SYSCFG as storage. The second core (the radio's
  Cortex-M0+), IPCC and HSEM are not modelled: a BLE or Thread
  application stalls where it waits for CPU2, and the manifest says so.
  Reference: STM32CubeWB v1.25.0 (30b9c8a5) P-NUCLEO-WB55.Nucleo examples
  built unchanged as their STM32CubeIDE projects list them, pinned as the
  H7's; QEMU has no WB machine and there is no board here, so the
  reference is each example's own console and verdict: UART_Printf (MSI
  and the PLL to 64 MHz, USART1, printf to its "Test finished
  successfully" line), UART_HyperTerminal_DMA (USART1 through DMA1 and
  DMAMUX1: banner, ten characters echoed, its LEDs from --mmio-log),
  HAL_TimeBase_TIM (TIM17 as the HAL tick: PSC and ARR from the clock
  tree read back, the interrupt's period). With ST's own SVD
  (STM32WB55_CM4.svd from modm-io/cmsis-svd-stm32 at e79021ac, Apache-2.0:
  cmsis-svd-data has no WB), which names FLASH `Flash`, the ADC `ADC` and
  SYSCFG `SYSCFG_VREFBUF`.
  **STM32U5** (the U575/U585: Cortex-M33; RM0456). A new register
  generation, nothing taken from the L4 by name. Family `stm32u5` with a
  memory map (2 MiB flash, SRAM1-3 768 KiB at 0x20000000, SRAM4 16 KiB at
  0x28000000). The examples are built without TrustZone, so everything is
  at the non-secure aliases (0x4xxxxxxx); the secure aliases (0x5xxxxxxx),
  GTZC and a TrustZone image are out of scope. `rcc` family `u5` (CR's
  MSIS/MSIK/HSI16/HSI48/SHSI/HSE/PLL1-3 ready bits following their
  enables, ICSCR1's reset ranges, CFGR1 at 0x1c with SWS following SW,
  PLLnCFGR/DIVR as storage, BDCR at 0xf0 with LSERDY, LSESYSRDY and
  LSIRDY following); `pwr` family `u5` (VOSR: VOSRDY set, BOOSTRDY
  following BOOSTEN; SVMSR: ACTVOSRDY set, ACTVOS following VOSR.VOS, REGS
  following CR3.REGSEL -- what HAL_PWREx_ControlVoltageScaling and
  HAL_PWREx_ConfigSupply wait on); `flash` family `u5` (ACR; NSKEYR 0x08,
  NSSR 0x20, NSCR 0x28 with LOCK 31 in the existing key code; the secure
  registers as storage); GPIO v2 (A-I) at 0x42020000; USART1-3, UART4/5,
  LPUART1 (v2 offsets, checked against stm32u575xx.h); TIM1-8/15-17;
  ICACHE (CR as written, SR not busy: HAL_ICACHE_Enable/Disable); EXTI
  (the U5's own layout) and SYSCFG as storage; I2C v2. Not: GPDMA/LPDMA
  (a new linked-list DMA), the U5's SPI (the H7's generation), ADC, OTG.
  Reference: STM32CubeU5 v1.9.0 (d88042df) examples as their STM32CubeIDE
  projects list them: STM32U575I-EV UART_Printf (SMPS supply, range 1 with
  the booster, MSI and PLL1 to 160 MHz, ICACHE, USART1, printf) and
  NUCLEO-U575ZI-Q HAL_TimeBase_TIM (TIM7 as the HAL tick); QEMU has no U5
  machine, so the reference is again the example's console and the HAL's
  own arithmetic; cmsis-svd-data's STM32U575.svd at the pin.
  Staging: this design; the WB; the U5; then the next design.

  *Done, the STM32WB (2026-12-11).* As designed. Family `stm32wb` (24
  instances on scaffold's first round); in stm32.lua `rcc` and `pwr`
  family `wb`, and `dma_ch`'s `args.mux` (a channel's request from its
  DMAMUX1 channel, the stream DMA's lookup); FLASH is the `l4` layout
  with the WB's ACR reset as args; GPIO, USART, TIM, I2C, SPI and DMAMUX
  are the existing models, each after its struct in stm32wb55xx.h was
  compared field by field with the header of a family that already uses
  it (USART, I2C, DMAMUX_Channel: the H7's, equal; GPIO, DMA,
  DMA_Channel: the F0's, equal; SPI: the F0's less I2S; TIM: the H7's
  core registers at the same offsets, OR/AF1/AF2 instead of TISEL, left
  as storage). The WB branch is needed, not a convenience: with the
  `l4` RCC and PWR in the same machine UART_Printf prints nothing
  (HAL_RCC_ClockConfig waits on HPREF). The reference: the examples' own
  consoles and verdicts, QEMU having no WB board -- wb-printf (the two
  lines, stop at the end marker), wb-uart-dma (banner, ten characters
  echoed, "Example Finished", LED2 on and LED3 never from --mmio-log;
  also on machines/nucleo-wb55rg.json), wb-timebase (TIM17: PSC 63, ARR
  999, an interrupt every 64000 instructions) in library_check.py, on
  scaffold's first round with ST's SVD; from the image alone scaffold
  names the family too (`stm32wbxx`, 12 times). build_library.sh pins
  the Cube's files, three submodule tarballs, the SVD and each ELF; two
  clean builds in different directories gave the same bytes. The existing
  families did not move: the H7's, F0's and L0's examples, the G474 and
  P2IM PLC and CNC on scaffold's first round with the base commit's
  plugins/lib and with the new one gave byte-identical machine files,
  consoles, stops and --mmio-log over 0x40000000-0x60000000 (3.2M lines
  for the H7's DMA example at the gate's budget). Unit tests: the WB RCC,
  PWR and the DMA through DMAMUX1 (lua_plugin.zig), the shipped
  manifest's WB (modellib.zig: ST's SVD names; the WB0x and WBA are not
  this family). Not done: CPU2, IPCC, HSEM (out of scope, as designed);
  EXTI is storage (the WB's layout is not the `exti` model's), so
  BSP_PB_Init's interrupt never fires; no ADC model. Findings: (1) ST's STM32WB55_CM4.svd gives AHB1ENR the
  reset 0x100 (the L4's FLASHEN; stm32wb55xx.h has no such bit: 0 in the
  model) and TIM16/TIM17 no interrupt (the manifest's are used, as for
  the L0); (2) stm32.lua's header said the `l4` RCC and PWR covered the
  WB, which they do not: corrected.

  *Done, the STM32U5 (2026-12-11).* As designed, with one design call
  wrong again: scaffold did need code. Family `stm32u5` with its memory
  map (36 instances on the first round); in stm32.lua `rcc`, `pwr` and
  `flash` family `u5`, each from stm32u575xx.h's struct and `_Pos`
  definitions (nothing shared with the L4 by name); ICACHE a register
  file with the SVD's resets and SR reading "invalidation done"; GPIO,
  USART, TIM and I2C the existing models after the struct comparison
  with the H7's header (USART and I2C: equal but for a new AUTOCR; GPIO:
  HSLVR and SECCFGR added; TIM: CR1..ARR at the same offsets, the
  CCR5/CCR6/CCMR3/DCR/DMAR the model only stores moved; SPI: the H7's
  struct, which no model here has -- left out). Reset values are the
  SVD's less the bits the U575's header does not define. The scaffold
  fix: from the image alone (no SVD, no --cpu) scaffold took the
  default Cortex-M4, and the machine did not load -- `BadMemoryMap
  (gpioa)`, the U5's GPIO at 0x42020000 being inside an M4's bit-band
  alias. Now, with neither --cpu, --arch nor an SVD, an M-profile image
  of a family whose name cpuAlias knows gets that core (stm32u5: the
  M33). This changes what scaffold writes for the other families' images
  without an SVD too, on purpose. Every family whose result changed
  (each got `cortex-m4`, `armv7m` before; `scaffold IMAGE --family F` on
  one M-profile ELF, listed from the run): stm32f1 and stm32f2
  cortex-m3; stm32f7 and stm32h7 cortex-m7; stm32f0 cortex-m0 and
  stm32l0 cortex-m0+ (armv6m); stm32u5 cortex-m33 (armv8m.main); nrf51
  cortex-m0 and rp2040 cortex-m0+ (armv6m); and, since the proofreading
  added its alias, sam3x cortex-m3. Unchanged, M4s either way: stm32f4,
  stm32l4, stm32g4, stm32wb, nrf52, k64f, and mps2 (no alias: the
  default). The other families are not Cortex-M. The gate's image-only
  targets, P2IM PLC and CNC, are F4s and their machine files are
  byte-identical. A
  scaffold.zig test (failing first: `cortex-m4` for `--family stm32u5`)
  covers the rule and that --cpu and --arch still win. The reference:
  the examples' consoles and the HAL's arithmetic, QEMU having no U5
  board -- u5-printf (also on machines/nucleo-u575zi-q.json),
  u5-printf-image (no SVD: the family from the image, the M33 from the
  family) and u5-timebase (TIM7: PSC 159, ARR 999, an interrupt every
  160000 instructions) in library_check.py. build_library.sh pins the
  Cube's files, four submodule tarballs, the SVD and each ELF (two clean
  builds, the same bytes). The existing families' runs are again
  byte-identical with the base commit's plugins/lib and the new one (the
  same eleven cases). Unit tests: the U5 RCC, PWR and FLASH
  (lua_plugin.zig), the shipped manifest's U5 (modellib.zig). Not done:
  TrustZone (the secure aliases, GTZC), GPDMA/LPDMA (so no UART over
  DMA), SPI, the ADCs, OTG; EXTI is storage; OPTKEYR/SECKEYR. Findings:
  cmsis-svd-data's STM32U575.svd carries reset bits the U575 does not
  have (CFGR2 0x6000, AHB1ENR bit 21, AHB2ENR2 bit 31: other U5 parts')
  and writes its interrupt numbers with leading zeros (`009`); the
  first round uses the manifest's.

  *Design, the Kinetis K64F (2026-12-11).* The first non-ST Cortex-M
  family with byte-wide registers, so a file of its own,
  plugins/lib/kinetis.lua, and nothing shared with stm32.lua. The
  reference is cmsis-svd-data's MK64F12.svd (NXP's, the pinned commit)
  for offsets, reset values and interrupt numbers, the K64 reference
  manual (K64P144M120SF5RM) for behaviour, and what the P2IM unit tests'
  RIOT images (frdm-k64f, already in firmware/images/fuzzware) do with
  the registers; QEMU has no Kinetis K board. Models: `mcg` (S following
  C1.CLKS/IREFS, C2.EREFS0/IRCS, C5.PLLCLKEN0 and C6.PLLS at once: what
  kinetis_mcg_init's mode walk FEI -> FBE -> PBE -> PEE waits on),
  `uart` (the K-series UART, not the LPUART: C2's enables, S1's
  TDRE/TC/RDRF, D, console input by console_rx.lua's poll, the RX_TX
  interrupt), `gpio` (PDOR and its set/clear/toggle, PDIR, PDDR), `port`
  (the pin control registers as storage, the interrupt flags reading
  clear), `pit` (four down counters with LDVAL latched at the enable or
  the reload, TFLG, the chain bit RIOT's timer uses for its prescaler
  channel, an interrupt per channel; one bus clock is one instruction,
  the convention of the STM32 timers), and `regfile` for SIM, WDOG (the
  unlock sequence and the disable are writes nothing answers), OSC,
  SMC, RCM, PMC. The family `k64f` matches the SVD's `MK64F12` and
  RIOT's board string `frdm-k64f`, with the part's memory (1 MiB flash
  at 0, SRAM_L below 0x20000000, SRAM_U above). The peripheral bit-band
  alias RIOT sets the clock gates through is the engine's already.
  Gate cases from the P2IM unit tests, each run to what its ground
  truth (groundtruth.csv) names as the pass, without a fuzzer: the
  console text of K64F-RIOT-USART, K64F-RIOT-USART-Read with console
  input reaching `_pop`, K64F-RIOT-GPIO, K64F-RIOT-TIMER's PIT
  programming (its `timerCB` cannot fire: the test sets channel 1 of a
  one-channel timer, and timer_set returns -1). Not in this stage: the
  LPTMR and RTC, I2C, SPI (DSPI), FTM (PWM), the ADC, the flash
  controller, USB, Ethernet -- the images for those are fuzzing targets
  that need a device on the bus.

  *Done, the Kinetis K64F (2026-12-11).* As designed, plus two storage
  blocks the images made necessary (the gate's machines fault on an
  unmapped access): the RTC (board_init sets CR's oscillator enable) and
  the DSPIs (RIOT's periph_init initialises SPI0 in every image), both
  registers only and said so in the manifest. plugins/lib/kinetis.lua:
  `mcg`, `uart`, `gpio` (one model for the five ports of the one page),
  `port`, `pit`, `regfile`; family `k64f` (24 instances on the first
  round); machines/frdm-k64f.json; firmware/build_library.sh k64f
  fetches the pinned MK64F12.svd (no image is built: the P2IM unit
  tests' are in firmware/images/fuzzware). The reference is the SVD and
  the manual, and the firmware: RIOT's UART divisor (SBR 32, BRFA 18) is
  115200 baud of 60 MHz and its PIT prescaler 59999 is 1 kHz of the 60
  MHz bus clock, which is the clock tree its MCG walk asks for. Gate
  cases (library_check.py): k64-usart (the whole console, main's end;
  also on the shipped machine), k64-usart-image (the raw .bin, no SVD:
  the family from `frdm-k64f`), k64-usart-read (ten bytes, ten RX_TX
  interrupts), k64-gpio, k64-timer. Unit tests: the models
  (lua_plugin.zig, two tests: the PIT's reload latch, chaining, MDIS and
  late-delivered ticks on its own), the manifest (modellib.zig). The PIT
  test found two bugs in the model before any firmware ran it: a
  chained channel's base drifted by its phase at every tick of the
  channel before, and rescheduling every channel on any write lost a
  tick due at that very instruction; the model now keeps a channel's
  base and timer unless the change touches it. Of the nine K64F unit
  tests four are gate cases; the others cannot pass without what the
  fuzzer supplies and are not claimed: GPIO_INT (a pin edge), ADC (no
  model: kinetis_adc_calibrate waits on ADC0), SPI and I2C (a device),
  PWM (FTM0, no model). Findings: (1) the K64F ELFs carry `mk64f` 95
  times in their debug strings, so the family is found without an SVD;
  the raw .bin has only RIOT's board name, which is why `frdm-k64f` is a
  match string; (2) for a raw image scaffold's memory comes from the
  base finder and the stack pointer (16 KiB of RAM here), not the
  family's map -- enough for these images, but a family with a map
  could give it to raw images too (not changed: outside this item's
  tests).

  *Design, the SAM3X (2026-12-11).* The Arduino Due's part, the same way
  as the K64F: plugins/lib/sam3x.lua from Atmel's ATSAM3X8E.svd
  (cmsis-svd-data, the pinned commit) and the SAM3X/SAM3A datasheet
  (Atmel-11057), checked by the P2IM unit tests' RIOT (`arduino-due`)
  and Arduino-core images; QEMU has no SAM3 board. The SAM style is a
  status register with a write-1 set and a write-1 clear register, so
  the models are tables of those: `pmc` (SR computed at once from MOR,
  PLLAR, UCKR and SCSR: what RIOT's cpu_init and CMSIS's SystemInit
  wait on; MOR behind its key), `uart` (the UART and the USARTs'
  asynchronous mode share their first registers: TXRDY only while the
  transmitter is enabled, console input by the poll, SR & IMR), `pio`,
  `tc` (three channels a block on the divided master clock, the compare
  flags and interrupts, and the one piece of signal routing RIOT's timer
  needs: a channel clocked by another's TIOA, toggled at its RC
  compare, through BMR), `regfile` for the system controller's page
  (WDT's disable), EFC, CHIPID, the bus matrix and the ADC registers an
  Arduino init() writes. Family `sam3x` by the SVD's `ATSAM3X` or RIOT's
  `arduino-due` (an Arduino-core image names nothing: the SVD or
  --family), flash at 0x00080000 and the two SRAMs as one region. Gate
  cases at each test's ground truth where no fuzzer is needed: RIOT's
  USART, USART-Read, GPIO and TIMER (whose callback does fire here: the
  SAM3 timer has the channel the test sets), the Arduino core's Serial
  and GPIO. Not in this stage: SPI, TWI, PWM, the ADC and DAC
  conversions, the PDC, pin interrupts.

  *Done, the SAM3X (2026-12-11).* As designed: plugins/lib/sam3x.lua
  (`pmc`, `uart`, `pio`, `tc`, `regfile`), family `sam3x` (19 instances
  on the first round), machines/arduino-due.json,
  firmware/build_library.sh sam3x for the pinned SVD (no image is
  built). The reference is the SVD, the datasheet and the firmware's
  arithmetic: RIOT's BRGR 45 is 115200 baud and the Arduino sketch's 546
  is 9600 of the 84 MHz the PMC walk sets up; RIOT's RC 21000 on MCK/2,
  toggling TIOA1, is a rising edge every 84000 instructions, 1 kHz.
  Gate cases (library_check.py), seven: sam3-usart (also on the shipped
  machine), sam3-usart-image (raw .bin, the family by `arduino-due`),
  sam3-usart-read, sam3-gpio, sam3-timer (TC0's interrupt exactly
  8400000 instructions after the timer's start, SR read 0x10008 in the
  handler: the test's `timerCB`, its ground truth), sam3-arduino-serial
  (console "0840"), sam3-arduino-gpio. Unit tests: PMC/UART/PIO and the
  TC (lua_plugin.zig), the manifest (modellib.zig). Model choices where
  the datasheet leaves room, each said in the file's header: PMC_SR's
  MOSCRCS reads set at reset (the RC oscillator is on; the SVD's reset
  value has it clear), PIO_PSR resets to 0 (the SVD gives none), a TC
  compare register at 0 matches at every wrap, and a chained channel's
  first count comes one full period after its start (the half period of
  TIOA's phase is not kept). Of the seventeen SAM3X unit tests six are
  gate cases (seven cases with the raw-image one); not claimed: both GPIO_INT (a pin edge), both ADC,
  both DAC, both PWM, both SPI, the Arduino I2C (no model or a device
  needed), and ARDUINO-SAM3-Serial's *write* ground truth -- the
  transmit ring buffer's drain in the interrupt handler -- which an
  instant transmitter (TXRDY always set while enabled) never takes: the
  sketch's bytes go out directly. Findings: (1) the manifest has no
  per-instance size (a `"size"` on an instance is ignored, silently):
  CHIPID, 0xc0 bytes between the UART and EFC0, had to be a model of
  its own, and scaffold's note counted it "left out" until then -- a
  per-instance size, or an error for the unknown key, would be better
  (not changed here); (2) an Arduino-core image carries no family
  string at all, so without an SVD the family must be given.

  *Design, the GD32F10x, the ADC and bxCAN (2026-12-11).* The GD32F103
  is sold as the STM32F103's equal, and gd32f10x_*.h against stm32f1xx.h
  bears it out register by register for everything the F1's models
  implement: so no new model, a family (`gd32f1`, matched by "gd32f10")
  whose manifest entries put GigaDevice's names (RCU, FMC, PMU, TIMERx;
  instances from 0) on the `f1` models, each entry saying where the part
  differs. The reference is GigaDevice's header and the firmware library
  running: QEMU has no GD32F1. No pinned source has GigaDevice's examples
  (the PlatformIO SPL package has the library only), so the image is
  ladybug's own main under the vendor's startup, SystemInit and library
  -- said in the docs. The ADC: none of the STM32 families had one. One
  model, `adc`, with the F1's layout (also the GD32's) and the F2/F4's
  (three ADCs and the common registers in a page); the newer ADC (ADRDY,
  ADSTART: F0, L0, L4, G4, H7, WB, U5) is another model and is not in
  this item. bxCAN's `can` goes to the families whose parts have bxCAN at
  0x40006400 with four vectors (F7, L4, GD32F10x); not the F0 (one
  vector for the four lines).

  *Done (2026-12-11).* **GD32F10x**: family `gd32f1`, ten manifest
  entries on stm32.lua's models, no model code. Where it differs from the
  STM32F1, exactly: (1) names only -- every register the models implement
  is at the STM32F1's offset with the STM32F1's bits (RCU CTL/CFG0/BDCTL/
  RSTSCK, PMU, FMC WS/KEY0/STAT0/CTL0/ADDR0, GPIO, USART, TIMER, I2C,
  SPI, CAN, ADC), instances numbered from 0. How far that was compared:
  the register maps of all of them; the bit definitions of RCU, PMU,
  USART and ADC; I2C, SPI, CAN, TIMER, GPIO and FMC by their maps and
  not bit by bit, and the images drive only GPIO and TIMER of those;
  (2) RCU_CFG0 has PLLMF[4]
  (bit 27; 29 on a connectivity part), ADCPSC[2] (28) and a two-bit USBD
  prescaler, and there is RCU_DSV (0x34): storage, read back -- the
  library's 108 MHz SystemInit (PLL x27) and rcu_clock_freq_get work on
  it; (3) FMC has WSEN (0xfc) and PID (0x100), not modelled (read 0),
  and the GD32F10x needs no flash wait states (nothing depends on it);
  (4) the ADC's OVSAMPCTL (HD parts and later) is not modelled. Images:
  `firmware/build_library.sh gd32f1` builds gd32f1/usart_timer.elf and
  adc.elf (pinned hashes; the library's files pinned in
  firmware/library/gd32f1/SHA256SUMS). Gate: gd32-usart-timer and
  gd32-adc, both from the image alone, asserting cortex-m3. No
  machines/ file: the family is not one board. **ADC**: `adc` in
  stm32.lua, wired for stm32f1 (ADC1, ADC3), gd32f1 (ADC0, ADC2) and
  stm32f2/f4 (ADC1-3 as one page); a unit test per layout. Under real
  firmware: the GD32 library (gd32-adc) and P2IM's two STM32F103 tests
  (f103-arduino-adc, f103-nuttx-adc -- NuttX's driver relies on RM0008's
  "1 written to a set ADON starts a conversion", which the model has).
  The F4 layout was unit-tested only (RM0090 and the header) until
  round 2 of the proofreading, below, added STM32CubeF4's two examples
  (and a DMA entry for the F1 and the GD32, an eleventh). library_check.py's cases can now name a
  family and set a model's arguments. **bxCAN**: stm32f7 (28 banks) and
  stm32l4 (14) added to stm32.bxcan, gd32f1.can; a modellib test for the
  wiring and for its absence on the FDCAN families. No F7, L4 or GD32
  CAN image is in the gate: the model's behaviour is FT-12's F407 check.

  *Left in FT-7 (2026-12-11):* the GD32F4xx (its RCU and PMU differ from
  the STM32F4's in more than names: not started); a DMA for the F2/F4
  (the stream DMA with CHSEL, no DMAMUX) and with it the ADC's; the
  newer STM32 ADC
  for F0/L0/L4/G4/H7/WB/U5, and an ADC for the K64F and the SAM3X
  (K64F-RIOT-ADC spins in kinetis_adc_calibrate reading ADC0 at
  0x4003b000; SAM3-RIOT-ADC and ARDUINO-SAM3-ADC are ready-made images);
  the F1's ADC2 (it shares ADC1's vector, and two instances on one line
  are not ORed); the F0's CAN. Finding: scaffold's default RAM for an
  image-only STM32F1 leaves NUTTX-F103-ADC storing just under 0x20005000
  outside it (logged as unmapped; the test still passes) -- scaffold's
  sizing, not changed here.

  *Proofreading (2026-12-11).* Six findings, each fixed with its test
  first. (1) Bug, the Kinetis PIT: a channel's base never moved on an
  ordinary expiry, so a new LDVAL written after the first period loaded
  at the wrong instruction (LDVAL 99, then 69 at t=950: expiries at
  1000, 1010, 1080 for 1000, 1070, 1140). The tick now moves the base to
  the period under way and loads a new LDVAL at the first expiry after
  its write, late ticks included; a unit test does it in the tenth
  period and late. (2) Gap: cpu_aliases had no SAM3 (nor the K64F by
  name), so the family-to-core rule gave an image-only SAM3X the default
  M4 against machines/arduino-due.json's M3. `atsam3`/`sam3` and
  `mk64f`/`k64f` added; sam3-usart-image and k64-usart-image assert the
  cpu as u5-printf-image did. (3) Gap: the SAM3X TC ignored CMR's
  CPCSTOP and CPCDIS, so a one-shot was periodic. Implemented: the first
  RC compare stops (or disables) the clock, by the same arithmetic from
  a tick or a read; unit test. (4) The U5's Done paragraph understated
  the scaffold change: it now lists every family (above). (5) BMR's
  TC2XC2S: the model had the datasheet's block diagram (2, 3 = TIOA0,
  TIOA1); the datasheet's field table, the SVD and Atmel's header
  (sam3xa component_tc.h) say TIOA1, TIOA2. The model was turned to the
  header (round 2, below, turned it back: unresolved). (6) Minor: the
  PIT's MCR bit 2 reads 1 after a write too (set in the SVD's reset
  value, no field; the manual was not at hand -- the SVD is the source);
  the Kinetis UART's S2 flags (RXEDGIF, LBKDIF: w1c; RAF: read-only)
  read 0 instead of what was written; the U5's ICACHE is a model of its
  own (`icache`): CACHEINV a command that reads 0, BSYENDF set by an
  invalidation and cleared through FCR; the WB RCC's sleep-mode enables
  reset to ST's SVD values, both cores'. Unit tests for each.

  *Proofreading, round 2 (2026-12-11).* Of 3643646..82da3a5; the PIT,
  the TC's stop, the F1 ADC, the GD32 header comparison, the bxCAN
  wiring, the WB resets and ICACHE were found sound. (1) Bug: the F4
  ADC's CCR kept reserved bit 12 and dropped DDS (13); the mask is the
  SVD's fields now (0x00c3ef1f). Unit test. (2) Bug: a TC channel
  clocked through BMR by another's TIOA went on counting after that
  one's CPCSTOP, until the next access, and froze at "now". t_sync now
  accounts a clock source first and what it clocks only up to the
  source's stop. Unit test (the proofreader's: 25 at t=1000, now 0).
  Finding, not changed: the model counts a rising edge of a toggling
  TIOA per two periods from the start, so the one toggle before a
  CPCSTOP gives no edge where the part, if TIOA starts low, would give
  one. (3) TC2XC2S is **unresolved**, and the file's header and the
  manifest now say so instead of "fixed". The sources: 2, 3 = TIOA1,
  TIOA2 in the SAM3X's header and SVD and in the sam3n/3s/3u/first
  sam4s headers (ArduinoCore-sam 790ff2c); TIOA0, TIOA1 in the
  datasheet's block diagram and in Atmel's later headers for the same
  block (ASF 68cddb4: sam4e, samg55, same70, samv71). The datasheet's
  field text was not re-read (no pinned copy). The model follows the
  diagram and the later headers, because the other reading clocks
  channel 2 from its own output and breaks the other two fields'
  pattern; a SAM3X would settle it. Round 1's test turned with it. (4)
  The ADC has a fuzz source: `"source": "fuzz"` takes each sample from
  dev:fuzz_input (the default stream; FT-5's named streams are the bus
  devices', and no MMIO model of the library declares one -- the usart's
  rx "fuzz" is the precedent followed). f103-arduino-adc-fuzz and
  f103-nuttx-adc-fuzz run `emu --input` on fixed bytes and assert the
  readings printed are the input's, in order; `ladybug fuzz` feeds the
  same stream, and was not run as a campaign here. DMA: implemented for
  the F1 layout -- the ADC is a DMA peer (args.dma) and stm32f1.dma /
  gd32f1.dma wire DMA1 as `dma_ch` with channel 1 on it; unit test, no
  image. Not for the F4: its stream DMA model (`dma`) resolves requests
  through a DMAMUX only and no F2/F4 DMA is wired; the manifest says so,
  and a scan with DMA set overruns as an unserved request would. (5)
  The F4 layout with EOCS gives an EOC per channel (one every
  args.period instructions) and sets OVR when a conversion is done with
  the last unread (EOCS or DMA), stopping until OVR is cleared; OVRIE.
  Unit test. And real firmware: STM32CubeF4 v1.28.1's
  ADC_RegularConversion_Polling and _Interrupt for the STM324xG-EVAL
  (`firmware/build_library.sh stm32f4`, pinned), gate cases
  f4-adc-polling and f4-adc-interrupt on the ADC page's access log.
  Both examples set EOCSelection DISABLE and no scan, so the EOCS scan
  and OVR have the unit test only. (6) gd32-stripped: the same program
  without its banner, stripped, gets no family alone and the right
  machine with --family gd32f1; the docs say when detection works. The
  gd32-adc case's comment separates the model's values echoed from what
  the firmware or the model decides, and adc.c now does the scanned
  group of two with its interrupt that its header claimed (9). (7) The
  gd32f1.* entries' Reference each say what was compared -- map only,
  bits, or the library running -- and the can, fmc, i2c, pmu and spi
  headers are pinned in firmware/library/gd32f1/SHA256SUMS. (8) TIM5
  (stm32f1) and TIMER4 (gd32f1) at 0x40000c00, interrupt 50, wired;
  manifest test. (10) "the F4's overrun flag" gone from the F1 entries.
  (11) The PIT's CVAL applies a pending LDVAL from the time, not from
  the tick's delivery (79 for 49 with the tick 30 late). Unit test.
- **FT-12. Linked machines and a radio** (L). Two machines, or one and
  a scripted peer, over UART, CAN, Ethernet, BLE or 802.15.4. There is
  the packet port (a Unix socket, TAP, pcap) and MCP's several
  machines. Missing: one instruction clock over both (deterministic,
  or it cannot be replayed), UART and CAN links, the nRF RADIO, an ESP
  Wi-Fi stub. Reference: Zephyr's BLE and 802.15.4 samples to their
  consoles, the pcaps against Zephyr's own simulated boards.

  *The merge gates (2026-12-11).* The full gate on cef8b7c (FT-12
  stage 2 and FT-13 S5 merged): 168 jobs, 0 failed, 0 skipped, against
  a reference built from 0d1d0cd. The full gate on b9b103e (this item
  merged beside them): 0 failed, 0 skipped, against cef8b7c's
  ReleaseFast; library 71, fuzz-solve 48, sym-p2im 47, python 174,
  link-snap and link-peer passed, every kernel fingerprint agreeing.
  The full gate on fc5ec40 (stage 4's radio link and FT-2's leftovers
  merged): 169 jobs, 0 failed, 0 skipped, wall 5717 s, against its own
  ReleaseFast -- FT-2's new corpus run arch/a32/v5te/t_pcalign is a
  change of behaviour (b9b103e's build runs through the unaligned PC);
  a separate `trace` against b9b103e's ReleaseFast: 127 identical and
  that one run differing, so no older trace moved. The corpus is 128
  runs; link-radio passed (310 s), every kernel fingerprint agreeing.
  The full gate on ab310b0 (stage 6 merged: open_eth and the Wi-Fi
  stub, 2026-12-12): 172 jobs, 0 failed, 0 skipped, wall 5684 s,
  against fc5ec40's ReleaseFast; trace 128 identical, hle 19,
  link-openeth, link-wifi and esp32c3-openeth-kernel passed, every
  kernel fingerprint agreeing. The full gate on 91f950c (the
  determinism fixes merged, 2026-12-12): 172 jobs, 0 failed, 0
  skipped, wall 5812 s, against fc5ec40's ReleaseFast; trace 128
  identical, snapshot 128 restore exactly, tracejoin 156 identical
  (27 of them the new clock runs), link-radio passed (347 s), every
  kernel fingerprint agreeing. The full gate on 8c1d50b (stage 5
  merged: 802.15.4, 2026-12-12): 173 jobs, 0 failed, 0 skipped, wall
  5880 s, against fc5ec40's ReleaseFast; trace 128 identical,
  link-154 (78 s) and link-radio (353 s) passed, every kernel
  fingerprint agreeing. The second proofreading's fixes (fc2ac9f)
  were gated on thirteen checks only, the change being in link-154,
  the RADIO's log and CCAMODE's reading: unit, fmt, library,
  python, corpus, trace (128 identical), snapshot, tracejoin and the
  five link checks, 0 failed, 0 skipped, wall 505 s.

  *Design (2026-12-10, for review).* **A linked set.** One process, one
  unchanged `Session` per member, and a coordinator (src/core/linkset.zig)
  over them and the links. A member is a machine file and image, used as
  they are (provenance and solo traces stay its own), or a scripted
  peer. S1 audits per-process state (console, JIT buffer, Lua host
  statics), though MCP's `machines open` already holds several.
  **One clock.** Set time is ns: a member's machine clock
  (instructions plus warps, all cores' under `Smp`) times its `tick_ns`,
  or without a timebase its instructions at the link file's `hz` for it
  (integer, floored). The set runs in quanta of Q ns: each member, in
  link-file order, runs until its time reaches the quantum's end, then
  the links move what was sent. Every link has a latency L (a UART's
  character time, a CAN frame's bits, an Ethernet frame's wire time plus
  a delay, a radio's ramp-up: TXEN to first bit is 40 or 140 us on the
  nRF52) and Q <= min L (`"quantum": "auto"`). So nothing sent in a
  quantum arrives before the next: no member sees another's present,
  the order members run in cannot change the result, and they could run
  on host threads in parallel and stay exact (later). This is
  conservative discrete-event simulation with lookahead (SystemC's
  quantum, BabbleSim's phy), not ST-3's round-robin: members share no
  memory, so they have boundaries, not turns. Arrivals are armed at the
  boundary as the receiving device's deadlines at their exact time
  (waking a sleeping core as any `dev:schedule` does). **What touches
  the schedule.** (1) `Session.run` bounded by time as well as by
  instructions, and the all-idle warp (`Smp`'s top of the loop, the
  one-core WFI jump) clamped at the quantum's end and resumed after: a
  cut the guest cannot see, as `run(max_insns)`'s is (the timeline's
  premise). Checked: over an idle link every member's trace is its solo
  trace, for every policy and Q from 1 us to 1 ms. (2) An arrival armed
  at a boundary kicks per the member's policy as any new device deadline
  (`deadlineArmed`): a one-core member's stream (every MCU, every radio
  target) does not depend on Q; a several-core member's turns do
  (deterministic for a given link file; Q is in snapshots and logs).
  `threads` is refused in a set. **Replayable** because each member is
  deterministic given its inputs, arrivals are a function of the
  senders' runs, and ties go by (time, sender's place, sequence). The
  coordinator writes a link log (input_log's format, a member's arrivals
  as records), so a member replays alone against it -- the debugger,
  reverse and `diff` on one side without the other.
  **Links, in order.** (1) UART: a peripheral named as an end has its
  `dev:console_*` calls go to the link, so no UART model changes. (2)
  Ethernet: the packet port's backend `"link"` beside socket, TAP and
  pcap_in; MACs unchanged; several ends make a hub. (3) CAN: a frame
  port as `"net"` (`dev:can_send/recv/pending`), bxCAN and FDCAN in
  stm32.lua, arbitration by lowest ID among frames ready at a bit time,
  ACK from any listener. (4) A 2.4 GHz medium (BLE 1M/2M, 802.15.4): a
  transmission is announced at TXEN (frequency, mode, start, air time,
  bytes) one ramp-up ahead, each receiving RADIO decides locally at sync
  time whether it listened on that frequency and address, overlaps
  collide, loss only from a seeded rate. The nRF RADIO (nrf.lua): states
  with ramp-up times, PACKETPTR EasyDMA, PCNF0/1, addresses, CRC and
  whitening computed (real packets in the pcap), SHORTS, TIFS, DAI/DAP,
  BCC, RSSI, 802.15.4 CCA and ED; and what Zephyr's BT_LL_SW_SPLIT and
  nrf_802154 need beside it: PPI's fixed channels 20-31, TIMER's PPI
  tasks, CCM/AAR/ECB only for encryption. Nordic's nRF HW models
  (BabbleSim's, Apache 2.0) are the timing reference. (5) ESP Wi-Fi: the
  blobs drive an undocumented MAC, so a stub of high-level handlers
  (plugins/hle) at `esp_wifi_init/start/connect`, `esp_wifi_internal_tx`
  and the registered rx callback, posting the STA and IP events, frames
  on an Ethernet link. The fork built here (9.2.2) has no Wi-Fi device,
  only `open_eth`: a model of it (ESP-IDF's `CONFIG_ETH_USE_OPENETH`) is
  the QEMU-comparable path. **A scripted peer** for a member: Lua in the
  plugin sandbox (`on_recv(t, bytes)`, `send` no sooner than now + L,
  `at(t, fn)`), snapshotted as a model is; or Python through the
  bindings, which a set snapshot refuses unless it has save/restore.
  **The link file** (machine files unchanged): `{"link": 1, "quantum":
  "auto", "members": {"a": {"machine": "a.json", "image": "a.elf", "hz":
  64000000}, "p": {"script": "peer.lua"}}, "links": [{"kind": "uart",
  "ends": ["a:uart1", "b:uart1"], "baud": 115200}, {"kind": "radio",
  "ends": ["a:RADIO", "b:RADIO"], "loss": 0, "seed": 1, "pcap":
  "air.pcap"}], "stop": "any"}` (stop at the boundary after any member
  stops, after all, or after a named one). **CLI.** `ladybug link FILE
  [--json] [--max-time NS] [--trace-dir D] [--snapshot-out F] [--restore
  F] [--replay-member M --link-log F]`, emu's run options per member in
  the file. `--json`: one `ladybug.link/1`, the set time, each member's
  `ladybug.emu` object, each link's counts; the exit status the stopping
  member's. A trace per member in the usual format (the gate's tools
  compare it with solo or QEMU runs), the link log, a pcap per link in
  set time (Ethernet, CAN SOCKETCAN, BLE LE_LL_WITH_PHDR, 802.15.4).
  **Snapshots** only at a boundary: `LBLINK`, the link file's hash, set
  time, Q, each member's LBSNAP whole, each link's state (in flight, the
  medium's seed, a Lua peer's table); restore is all or nothing. Reverse
  on the set keyframes at boundaries, on one member over the link log.
  **MCP.** `link` opens a set; its members become the Hub's machines
  (`target`), `run` and snapshots act on the set, `fork` forks the
  set's process, `compare` ranks forked sets. **Fuzzing.** A member
  against a fuzz peer reading FT-5's records `link.<end>` (kind 0,
  length-prefixed frames as `"net"`'s fuzz) and `link.<end>.at` (kind 2,
  the gaps): a crash replays alone, one machine. Two members over a
  fuzzed medium (drops, corruption, delays; each exec restoring the set)
  only if asked.
  **References.** QEMU links machines only across processes in host
  time (`-chardev socket`, `-netdev stream/dgram` and hubs, `-object
  can-bus` with `can-host-socketcan` for its PCI and Xilinx CAN), has no
  BLE or 802.15.4 radio and no shared icount: a content reference, never
  a timing one. A member is exact as today: its trace up to the first
  arrival is its QEMU solo trace, and all of it is the member replayed
  alone from the log. A set: two runs byte-identical (traces, logs,
  pcaps); a mid-run snapshot restored gives the uncut run; Q halved
  changes nothing for one-core members. Radios: Zephyr 3.7.1
  (build_agent_bench.sh's pin) on nrf52840dk against the same samples
  on `nrf52_bsim` under BabbleSim's 2G4 phy, its dumps made pcaps by the
  phy's dump_post_process tools: `samples/bluetooth/beacon` +
  `observer`, then `peripheral_hr` + `central_hr`;
  `samples/net/sockets/echo_server` + `echo_client` with
  `overlay-802154.conf` (bsim's `tests/bsim/net/sockets/echo_test`, to
  confirm). Compared: consoles, and the pcaps' PDU sequence and payloads
  with the random (addresses, access address, CRC init, advDelay) masked.
  **Stages.** S1: coordinator, time-bounded runs, clamped warps, the
  UART link and its log, `ladybug link --json`; two lm3s6965evb (PL011s)
  ping-ponging over uart1, consoles on uart0; gate check `link-uart`
  (idle-link solo equality, determinism, member replay, consoles against
  a QEMU pair over `-chardev socket`). S2: `LBLINK`, the Lua peer, MCP.
  S3: Ethernet (the io apps' lwIP echo, AN385 to F407; the AN385's pcap
  against a QEMU pair), then CAN (bxCAN, ST's two-board CAN networking
  example; no QEMU reference). S4: RADIO, PPI, TIMER; beacon/observer,
  the HR pair. S5: 802.15.4. S6: ESP. S7: the fuzz peer. **Risks.**
  Hidden per-process state; a stop every Q (a 40 us Q at 64 MHz is 2560
  instructions: measured in S1); the RADIO is an L itself, and Zephyr's
  controller wants tIFS within 2 us, so `hz` must be right; bsim agrees
  only by content. **Open questions.** (1) One process (this) or one
  per member with a coordinator (other builds, crash isolation, costlier
  boundaries)? (2) `ladybug link` or `emu --link`? (3) `hz` required
  without a timebase, or a default? (4) Several-core members, with their
  Q-dependent turns, or one-core only until asked? (5) ESP: the Wi-Fi
  stub, `open_eth`, or both? (6) A fuzzed medium for pairs? (7) Is
  content agreement with BabbleSim enough for the radio, as no
  instruction-level reference exists?
  *The user's decisions on the design (2026-12-10):* multi-core members
  allowed, documented (their schedule depends on the slice length:
  deterministic, but not their solo schedule); the ESP side gets both
  open_eth (with the QEMU fork's reference) and then the Wi-Fi stub. The
  other open questions take the design's recommendations: one process
  for the set, a `ladybug link` command, BabbleSim content agreement as
  the radio's reference, fuzzing a member against a stand-in only.
  *Stage 1's details (2026-12-10).* `hz` is required without a timebase
  and refused with one. The slice's cut: `Engine.time_limit` (one core:
  the WFI skip goes to the limit at most and returns `.max_insns`, a
  shorter skip takes its length off the budget, and every return keeps
  the trace's held line, which the uncut run held across) and
  `Session.time_limit` (several: `roundTop`'s all-idle warp stops at the
  limit, `runSmp` cuts the turn there as `max_insns` does, the core's
  held line kept only across that cut). A UART end: the device's
  `Host.console` becomes the link's writer (the byte's time is the
  device's `icount`) and its `console_in` a stream whose timeline
  (`input_log.Timeline`, `link: true`) gets the arrivals at boundaries by
  `Timeline.arrive`: at the receiver's first tick at or after the
  arrival, and after every query already answered, so the link log
  (that key, an `A` record) replays the same answers. A byte leaves at
  max(sender's time, line free) and arrives a character time (10 bits)
  plus `delay_ns` later; `"quantum": "auto"` is the least such latency.
  The receiving UART needs `"rx": "console"` (uart.lua polls every
  100000 ticks, so a test machine file, tests/firmware/link/, turns it
  on): no model changes. An arrival arms no deadline, so in stage 1
  nothing kicks a core and even a several-core member's turns do not
  depend on Q (checked: t_smp with the slice halved); the dependence the
  user accepted comes with the first link that arms one. One link log
  per end, `<member>.<device>.lbinput`, its header the member's machine
  and image hashes (so `emu --replay-input` takes it too).
  *Done, stage 1 (2026-12-10).* src/core/linkset.zig (the link file,
  member clocks, UART links, the set's slices and stop rule, link logs and
  replay), `Session.runUntil`/`machineClock`, the engine's and
  `runSmp`/`roundTop`'s time limit, `Timeline.arrive`/`link`,
  src/frontend/link_cli.zig (`ladybug link FILE [--json] [--max-time T]
  [--quantum NS] [--trace-dir D] [--link-log D] [--replay-member M]
  [--state-hash]`, `ladybug.link/1`), docs/link.md. Tests: unit tests for
  `runUntil` in slices against one run (a SysTick sleeper: clock, state,
  RAM), the clock conversions, the link file, the wire's timing and
  `arrive` with its replay; the gate check `link-uart`
  (tests/firmware/link_check.py, gate/io.py): link/link_uart.c's two
  LM3S6965EVBs ping-ponging over UART1 -- traces, link logs, consoles,
  clocks and states byte-identical across runs, member order, the slice
  halved and at 1 us; each member replayed alone (`--replay-member`, and
  `emu --replay-input` of its log) to the same trace and state hash; nine
  corpus runs and t_smp (two cores, qemu-rr-icount) linked in pairs over
  their UARTs trace exactly as solo; a two-core member (t_smp on
  virt-a15-smp2 with UART0 receiving) deterministic across runs, order
  and the slice; refusals (no `hz`, a slice past a latency, no such
  device); the consoles equal two qemu-system-arm -M lm3s6965evb over a
  `-chardev socket`. Not done in stage 1: `LBLINK` snapshots, the Lua
  peer, MCP (stage 2); a measure of the boundaries' cost at small slices
  (the ping-pong at Q = 1 us runs in well under a second in a Debug
  build, but it is 16 ms of guest time and two short programs).
  *Left, and next: Ethernet (stage 3's first kind).* netdev.zig's `Port`
  gets a backend `"link"` beside socket, TAP and pcap_in: `send(now,
  frame)` hands the frame to the set with the member's time, and the set
  queues it for every other end (a hub) at its wire time (preamble, frame
  and gap at the link's rate, plus a delay; the latency is the shortest
  frame's, 64 bytes plus preamble and gap: 6.72 us at 100 Mb/s);
  `pending`/`recv` give a frame once the member's clock reaches its
  arrival, which the set put in at a boundary as a timed queue (the
  pcap_in `timestamps` path, keyed by the member's clock); the link log
  holds frames, not bytes (a new record kind in an `LBLINK`-style log, or
  the pcap the port writes with member-clock timestamps); a pcap per link
  in set time. Its check needs a pair of firmware that talk on their own:
  the io apps (AN385's and F407's lwIP) answer io/netpeer.py and start
  nothing, so an lwIP echo client app (the AN385 build with
  `ECHO_CLIENT`, ARP, ping and a TCP echo to the other's address) comes
  first, then AN385 to AN385 against two QEMU -M mps2-an385 joined by
  `-netdev stream`, then AN385 to F407. Not started here: it did not fit
  beside stage 1, and stage 1 is complete and verified on its own.
  *Stage 1 merge gate (2026-12-10, Debug of de4eae3 -- FT-12 stage 1 and
  FT-13 S1-S2 -- against 0855509's ReleaseFast, z3 on PATH):* 0 failed, 0
  skipped; link-uart all passed. *Proofreading:* runUntil invisible
  (irregular slices prefix-equal to solo traces on two-core, timer and
  interrupt programs), member order irrelevant, the default path one
  compare per run. Found, a fix in hand: a byte sent from a block begun
  before a boundary is stamped with the block's start time, so it can
  arrive before its delivery boundary and the receiver's trace depends on
  the slice length (220 vs 262 instructions in 3 ms); --replay-member is
  not a complete replay under `any` or a named-member stop rule; a
  deadline at the limit fires before that boundary's arrivals.
  *Stage 1's proofreading (2026-12-10).* (1) A byte could arrive before
  the boundary it was put in at, so the receiver depended on the slice:
  `End.send` stamped the departure with `icount()`, the block's start --
  and a block a boundary cut resumes in the next slice with its start
  in the one before; with Q = L the arrival fell behind the receiver's
  answered queries. (2) A deadline due exactly at a slice's limit fired
  before that boundary's arrivals were in (the engine's top serviced the
  timers at clock == limit before its budget-0 return; a sleep with
  w == lim skipped to the limit and fired). (3) `--replay-member` was no
  full replay under `stop: "any"` or a named member: the log held no end,
  and a rule naming a member not replayed held at once. (4) link_check
  returned 77 from its idle part after failures; a member named twice
  said "not JSON (DuplicateField)", a self-link "the end of more than one
  link"; no refusal cases for threads, baud 0, a member twice, a
  self-link; nothing said which devices may be ends.
  *Done, the proofreading's fixes (2026-12-10).* (1) A byte leaves at
  `Session.accessClock()`: the running core's retired count, exact at
  every device access, plus its sleep (with several cores, at least the
  shared clock) -- not the clock devices read, which is unchanged, so no
  solo trace moves. (2) `Engine.runLoop` returns `.max_insns` at its top
  when a time-bounded run's clock has reached the limit, before the
  timers fire and `beforeBlock`; `roundTop`'s warp stops at the limit
  for a deadline at it too (`d >= lim`). With both, a byte stored at t in
  [B, B+Q) arrives at or after B+Q, where the receiver has answered no
  query at or past its first tick: docs/link.md states the invariant.
  Guest-visible only in linked sets (arrival times and the receiver's
  view of them); the pingpong's traces, states and consoles are as with
  the base build, its link logs' arrival clocks later (each byte leaves at
  its store, not its block's start) and an `S` record longer -- which the
  pingpong part now leaves out when it compares logs across slices (the
  set's end is the boundary after the last stop, which the slice moves),
  and checks against the JSON's `time_ns`.
  (3) A link log ends with an `S` record (input_log.zig: the set time of
  the last boundary and why -- stop rule or `--max-time`); a member
  replayed alone stops on its own or there, the stop rule otherwise not
  judged, and reports the set's reason; replaying a member that is the
  end of no link is refused (it has no log). (4) main reports the
  failures before a skip; the two messages say what is wrong ("a key is
  given twice ... (a member named twice?)", "both ends are a:uart1 -- a
  link joins a device to another, not to itself"); any plugin peripheral
  may be an end, documented (UARTs are what stage 1 checks). Tests:
  link_check's new parts `slices` (link/link_sender.S stores 'p' mid-block
  across the 80 us boundary at 125000 baud into link_poller.S, which reads
  DR every three instructions, and on a boundary's first tick so it
  arrives on uart.lua's poll tick into link_irqrx.S's interrupt; slices
  auto, 40 us, 1 us, 7919 ns: the arrival at its tick, traces, state and
  clock identical -- failed before on both) and `stops` (the pair under
  any, all, a and b, each member replayed: trace, state, clock, stopped
  and ended as in the set -- any/a/b failed before), refusals for threads,
  baud 0, a member twice and a self-link; unit tests for the limit's tick
  (linkset.zig: SysTick due on a slice's last tick is never taken in that
  slice -- failed before), the `S` record (input_log.zig) and the
  refusal messages. Not done: an instruction whose extra ticks carry a
  member's clock past a boundary (RISC-V WFI's TB tail, `takeExtraTicks`)
  still leaves an arrival before its new clock to its next query -- no
  linked check has a RISC-V receiver yet; noted in docs/link.md.
  *Design, stage 3's Ethernet (2026-12-10).* Extends the design's link
  (2) and stage 1's "Left". **The firmware first.** An lwIP echo client,
  firmware/io/net/client.c, built by build_io.sh `an385netc` into
  io/an385-net-client/app.elf (pinned by SHA-256 as the other io apps,
  the same lwIP 2.2.1 and main_an385.c, client.c in app.c's place so the
  server's pinned image does not move): 192.168.7.3, it pings 192.168.7.2
  (raw ICMP; ARP first), connects to its TCP port 7, sends four lines in
  lockstep (each from the receive callback of the last echo, so no
  delayed ACK and no timer is on the wire), shuts its side, waits for the
  server's FIN, prints `client: done` and exits by semihosting (SYS_EXIT),
  so a set stops on it and a QEMU run ends. The server is the existing
  io/an385-net/app.elf, unchanged. **The link.** `{"kind": "ethernet",
  "ends": ["a:eth", "b:eth", ...], "rate": 100000000, "delay_ns": 0,
  "pcap": "wire.pcap"}`: two or more ends (more make a hub: a frame goes to
  every other end); an end is a peripheral whose machine file gives it a
  packet port (`"net"`) with no source of its own (no socket, TAP,
  pcap_in or fuzz; its own `"pcap"` is kept). Each end has its own
  transmit line (full duplex): a frame leaves at max(the sender's time --
  `Session.accessClock()` at the write that sent it, as a UART byte --
  the line free), takes its wire time (preamble 8, the frame padded to
  60, FCS 4, gap 12 bytes, at the rate, floored to the ns) and arrives
  that plus `delay_ns` after it leaves. The latency, so the auto slice, is
  the shortest frame's: 84 bytes, 6.72 us at 100 Mb/s. **Arrivals.**
  netdev.zig's `Port` gets a linked mode: `send` hands the frame to the
  set, and received frames come from a timed queue ordered by (the
  receiver's first tick at or after the arrival, the arrival in ns, the
  sender's end, its sequence); `pending`/`recv` give the head once the
  device's clock (`icount`, what it reads today) reaches its tick. The set
  inserts at each boundary what arrived; a frame put in at B arrives at
  or after B and every frame the receiver took had its tick before B's,
  so the order of the queue and what any query sees are the same for
  every slice (docs/link.md's invariant). An arrival arms no deadline:
  the MAC model finds it when it looks (lan9118.lua on a register read
  and on its host poll), as with a socket, so no model changes. **Logs.**
  `--link-log D` writes `D/<member>.<device>.lbinput` per end: an input
  log (input_log.zig) whose header's reserved word says frames (kind 1),
  an `A` record per frame (key: its tick and its place among the frames
  at that tick; written once no later boundary can put a frame before it)
  and the `S` record. `--replay-member` fills the member's queue from it;
  what it sends goes nowhere. `emu --replay-input` refuses a frame log.
  **A pcap per link** (`"pcap"`, relative to the link file): every frame
  as it left, timestamped with its departure in set time (ns pcap), in
  departure order (written once no later frame can leave before it).
  `ladybug.link/1` gains, for an Ethernet link, `rate`, `frames` and
  `bytes` per end. **The check** `link-eth` (tests/firmware/link_eth_check.py,
  gate/io.py): the client and server on two AN385s (`hz` 25 MHz, QEMU's
  SYSCLK and the firmware's SysTick) -- consoles, the client's exit;
  traces, link logs, pcaps and JSON byte-identical across two runs,
  member order, the slice halved, 1 us and an odd length (`slices`); each
  member replayed alone from its link log to the same trace and state
  hash; the AN385 pair on two `qemu-system-arm -M mps2-an385` over
  `-netdev stream` with `filter-dump` pcaps (the server started first,
  the client once it says `net: up`): the consoles equal, and per side
  the frames it sent equal in content and order, and the frames it
  received too after dropping gratuitous ARPs (an announcement at boot
  reaches a QEMU peer only if it is already connected: host time); the
  timestamps are not compared. Skips (77) only without qemu-system-arm,
  or without the two images (build_io.sh an385net an385netc). **Out of
  scope here:** collisions and half duplex, a frame's loss or corruption,
  snapshots of a set (stage 2's `LBLINK`), CAN. **Staging.** (1) the
  client image; (2) the link, its logs and pcap, unit tests; (3)
  `link-eth` with the QEMU pair; (4) AN385 to F407 (the F407's ETH model
  on the same link) if it fits.
  *Done, stage 3's Ethernet (2026-12-10).* All four steps.
  firmware/io/net/client.c and build_io.sh `an385netc`
  (io/an385-net-client/app.elf, SHA-256 d9c6f681...; its working
  directory and toolchain mapped out of the debug information, so two
  builds in different places give these bytes); netdev.zig's linked mode
  (`linkTo`, `arrive`, `hasSource`), linkset.zig's `EthLink`/`EthEnd`
  (the link file's `ethernet` kind with `rate`, `delay_ns`, `pcap`, two
  ends or more), input_log.zig's header kind (`frames`, refused by `emu
  --replay-input`), link_cli.zig's logs, replay, pcaps, text and JSON
  (`rate`, `frames`), docs/link.md and docs/json.md. Tests: netdev.zig's
  linked port (sends to the hook; arrivals given in (tick, ns, ord)
  order from their tick), input_log.zig's kind, linkset.zig's Ethernet
  link file (a hub, 6.72 us at 100 Mb/s, the wire time of a full frame,
  six refusals) and a three-end hub whose frame from one end, put in at
  a later boundary, arrives before another's frame held behind a long
  one: the receiver's order and its link log the same whether the two
  boundaries are one or two (an append in place of the ordered insert
  fails it); the gate check `link-eth` (tests/firmware/link_eth_check.py,
  gate/io.py): the AN385 pair to --max-time 8 ms -- both consoles, the
  client's SYS_EXIT 0, 19 frames, every one in the link's pcap; traces,
  link logs, pcap, consoles, clocks and states byte-identical across two
  runs, member order and the slice at 6720, 3360, 1000 and 4999 ns; each
  member replayed alone; refusals (no packet port, a port with a source,
  emu --replay-input of a frame log); two qemu-system-arm -M mps2-an385
  over -netdev stream with filter-dump: the same consoles, each side's
  sent frames equal in content and order and its received frames too
  (gratuitous ARPs left out) -- 9 and 10 frames; and the client against
  the server on an STM32F407 (stm32_eth.lua, `hz` 168 MHz): the client's
  console and frames as against the AN385, deterministic across runs,
  order and slices, each member replayed alone. Not done: collisions,
  loss and corruption, snapshots of a set (stage 2), CAN (stage 3's
  next); a hub of three members is unit-tested only (no three-board
  firmware).
  *Found, outside the item (2026-12-10):* the io images build_io.sh pins
  (AN385NET_SHA and the others) are not reproducible elsewhere: their
  debug information holds the build's working directory (here a
  worktree's path) and the toolchain's place, which no prefix map covers
  -- a rebuild of an385-net in another checkout gives 4da3a85d..., not
  the pinned 58641593..., from the same sources. client.c's build maps
  both; the others' pins would move if mapped the same.
  *Ethernet's proofreading and gate (2026-12-10):* slice independence
  holds (a frame leaves at its sending store's accessClock, both MACs
  read the frame at the doorbell; six quanta down to 41 ns with RX
  polled every 7 instructions identical), replay complete, the unlinked
  port unchanged, the client's pin reproducible from another directory.
  Minor, open: endLogs flushes frames still on a busy line into the pcap
  stamped after the set's end; link-eth skips whole when only the F407
  image is missing (the AN385 parts could run); the F407 replay compares
  no console or stop. The full gate on 9ffb434 (against 4f3254e's
  ReleaseFast): every check passed but unit's solver-timeout test again
  (passes alone, under CPU load and in the gate's unit check alone; its
  steps now fail with named errors to find which).
  *Design, Ethernet's three minor fixes and stage 3's CAN (2026-12-10).*
  **The fixes, each test-first.** (1) `endLogs` writes to a link's pcap
  only the frames that left before the set's end (a frame still queued
  behind a busy line never went on the wire in a slice the set ran): a
  unit test of a set ended while a frame waits. (2) link-eth runs the
  AN385 parts when only the F407 image is missing and then skips, naming
  it; it fails (1) if any part failed; without qemu-system-arm it runs
  all but the QEMU part and skips so too; without the AN385 images it
  skips at once. (3) The F407 replay compares console, stopped and ended
  as the AN385's does. **CAN: the model.** bxCAN, `can` in stm32.lua
  (CAN1 of the F1/F2/F4, 0x40006400; interrupt lines TX, RX0, RX1, SCE):
  MCR/MSR's init, sleep and normal modes (INAK and SLAK follow at once),
  three TX mailboxes (TXRQ hands the frame to the port; TSR's RQCP, TXOK,
  ALST, TERR, TME, CODE, LOW), two three-deep RX FIFOs (FMP, FULL, FOVR,
  RFOM, RFLM), the filter banks (FINIT, FM1R, FS1R, FFA1R, FA1R; 32- and
  16-bit, mask and list; the reference manual's FMI numbering and match
  priority), IER's interrupts; NART; BTR and ESR as storage (TEC/REC 0).
  Not modelled: time-triggered mode, CAN2, aborting a mailbox already
  handed to the bus, loopback on the bus (LBKM loops back inside the
  model only), error frames and counters. FDCAN (G4/H7) later. **The
  port.** A peripheral's `"can": {}` gives its model a CAN port
  (src/emu/io/candev.zig): `dev:can_send(frame)`, `dev:can_recv()`,
  `dev:can_pending()`, `dev:can_online(mode)` (0 off the bus, 1 on it, 2
  listening only); a frame is 16 bytes, SocketCAN's `can_frame` (the id
  with its EFF and RTR flags, the DLC, a tag the model chooses -- its
  mailbox -- and a flags byte: one-shot when sent; done, not
  acknowledged or arbitration lost on a confirmation). Unlinked, a frame
  goes nowhere and is never acknowledged (a node alone on its bus).
  **The link.** `{"kind": "can", "ends": [two or more], "bitrate":
  500000, "pcap": "bus.pcap"}`: one shared bus. A frame offered at the
  sender's `accessClock` t is ready from the first bit boundary at or
  after t. When the bus is idle at a bit boundary S (the last frame's end
  plus the 3-bit intermission), the frames ready at S arbitrate: the
  least arbitration field wins (base ID, RTR or SRR, IDE, the 18-bit
  extension, RTR -- a standard frame beats an extended one of the same
  base, a data frame its remote frame; equal fields from two ends, a bus
  error on hardware, go by end order, one end's own by its offering
  order), the rest wait for the next idle bit. A frame's time is its bits
  at the bit rate (ns per bit floored): SOF to EOF with stuff bits
  counted exactly (CRC-15 computed; a stuff bit after five equal bits,
  SOF to the CRC's end). It is acknowledged if another end is on the bus
  (mode 1) at S -- an end's mode changes are timed as its sends are --
  and then arrives at its end (EOF) at every other end on the bus (1 or
  2), and the sender gets its confirmation then. Unacknowledged, the
  attempt holds the bus to its end and the frame is retried at the next
  idle bit (a one-shot frame is confirmed "not acknowledged"; a one-shot
  that loses arbitration, "arbitration lost"). **Slice independence.**
  At a boundary B the link resolves, in time order, the rounds with S <
  B: every frame ready by S and every mode change by S is in (each was
  made before B), and the round ends at S plus a frame's time, at least
  (B - Q) plus the shortest frame (44 bits: a standard frame with no data
  and no stuff bits) -- at or after B when Q is at most that, the link's
  latency (`"quantum": "auto"`; 88 us at 500 kb/s). So every arrival and
  confirmation is at or after the boundary it is put in at
  (docs/link.md's invariant). No `delay_ns`: propagation is inside the
  bit time. **Logs, pcap, output.** A CAN end's link log is of kind `can`
  (2): a record a frame (receptions and confirmations), keyed as an
  Ethernet end's; `--replay-member` fills the port's queue from it;
  `emu --replay-input` refuses it. The link's pcap: LINKTYPE_CAN_SOCKETCAN,
  every acknowledged frame as it went on the bus (S), in bus order.
  `ladybug.link/1`: `bitrate`, `frames` per end. **Firmware.**
  firmware/io/can/main_f407.c on ST's HAL CAN (stm32f4xx_hal_driver
  v1.8.6, f407net's pin), build_io.sh `f407can` (io/stm32f407-can/app.elf,
  pinned by SHA-256, the working directory and the toolchain mapped out
  of its debug information as the client's): one image, its role from
  PA0 (the gpio model's `idr` in each machine file, tests/firmware/link/
  f407-can-{a,b}.json), 500 kb/s from APB1's 42 MHz. Both offer a frame
  at the same instruction -- A 0x123, B 0x0F0: B wins, A's follows; a
  request/response ping-pong (0x101 to 0x201, four rounds); B fills its
  three mailboxes at once (0x300, 0x100, 0x200: sent by ID); an
  extended frame to A's FIFO1 by a list filter; a remote frame A answers;
  each prints what it got (FIFO, FMI) and exits by semihosting. **The
  check** `link-can` (tests/firmware/link_can_check.py, gate/io.py):
  consoles and exits; the pcap against a hand-checked expected log (the
  frames' order, IDs and data, and each one's start and length from an
  independent Python bit stuffer and CRC-15); traces, link logs, pcap,
  consoles, clocks and states identical across runs, member order and
  slices (auto, half, 1 us, an odd length); each member replayed alone;
  refusals. It skips only without the image. Unit tests: stuffed
  lengths, arbitration among three ends, standard against extended, the
  loser's retry after the intermission, ACK only from an end on the bus
  and the retry until there is one, one-shot, and a slices case (the
  same offers resolved at one boundary and at many: every port's queue
  and link log identical). **Reference.** QEMU's CAN controllers are the
  ZynqMP's (xlnx-zcu102: Cortex-A53/R5F), Versal's CAN FD and the SJA1000
  on PCI cards; none sits on a board whose CAN the model library covers
  (QEMU's STM32 machines have no bxCAN), and its `can-bus` runs in host
  time with no bit timing. No reference is feasible: CAN's correctness
  rests on the unit tests and the hand-checked log. **Staging.** (1) the
  fixes; (2) the port and the link with their unit tests; (3) the bxCAN
  model; (4) the firmware; (5) `link-can`.

  *Done, Ethernet's three minor fixes (2026-12-10).* A set's end flushes
  an Ethernet link's pcap at the set's time, so a frame still on the wire
  is left out (a unit test, failing before: 24 + 16 + 1514 bytes, the
  later frame not written). `link-eth` skips at once only without the
  AN385 images; without QEMU or the F407 image it runs the rest, then
  exits 77 naming what was missing (1 if anything failed). The F407
  replay now compares console, stopped and ended beside trace, state and
  clock.

  *Done, stage 3's CAN (2026-12-10).* As designed: src/emu/io/candev.zig
  (frames, stuffed lengths, the port), the link in linkset.zig (rounds at
  boundaries, arbitration, ACK, retry, one-shot, confirmations, logs of
  kind "can", the pcap), `dev:can_*` in Lua, the machine file's `"can":
  {}`, stm32.lua's `can` (bxCAN; in the manifest for F1/F2/F4 as
  `stm32.bxcan`), firmware/io/can on ST's HAL (`build_io.sh f407can`,
  pinned: the same bytes from another directory) and `link-can`. The
  bus as worked by hand: 16 frames from 5.012 ms to 7.884 ms; 0x0F0 wins
  over 0x123 and 0x123 follows it 81 bits later; B's three mailboxes
  back to back by identifier (1 2 0 done). Findings: HAL_CAN_Init asks
  for initialisation from sleep (SLEEP and INRQ both set) and waits for
  INAK with SLAK still set -- the model's MSR follows the two bits
  separately. A 16-bit list filter's identifiers are FR1's halves then
  FR2's, so HAL's IdLow/MaskIdLow are filters 0 and 1. A mutation that
  resolves a round at a boundary up to 50 us before the round begins
  (before every offer that could join it is in) passes `link-can` -- the
  pair never offers a frame inside that window -- and is caught only by
  linkset.zig's unit tests. Not done: error
  frames and counters, bus-off, CAN FD, CAN2, TXFP, aborting a frame
  already offered, a scripted CAN peer (FT-12's later stage).
  *CAN's merge gate and proofreading (2026-12-10, Debug of 371dd90 against
  926b61c's ReleaseFast):* link-uart, link-eth, link-can, library, io and
  every trace passed; python failed once on
  test_diff.py::test_console_input_agrees_with_qemu (UART0 FR at pc 0x1d8,
  r1 0xc0 against QEMU's 0x90) and passed 3 of 3 reruns -- the CAN diff
  touches no console path: a finding, the test's agreement with QEMU
  depends on when QEMU's host side takes the input (to be made exact or
  the input timed in guest time). Proofreading held: the arbitration key
  (standard over extended, data over remote), stuffing, ACK independent
  of filters, the loser receiving, no self-reception, the 16-bit list
  order (firmware and model both right), TXFP's default, no slice
  dependence in six quanta at three clocks. Found, a fix in hand: the
  link transmits a sender's frame whatever its mode (off, reset, silent),
  no withdraw or abort; the slices unit test's events out of time order;
  TSR LOW/FULL/rc_w1 and unused data bytes carried by short frames.

  *Done (2026-12-10): CAN's proofreading fixes.* (1) The link checked
  only receivers' and ACKers' modes, never the sender's: an end that went
  off the bus at 10 us (HAL_CAN_Stop, MCR.RESET) still had its 0x100 sent
  once another end came on, and got TXOK while off; a silent-mode end
  (`can_online(2)`) won arbitration and was acknowledged. Now an offer
  carries the time it was taken back (`gone`): set when its end leaves
  the bus or only listens (`setMode`), when it is offered while not on,
  or by an abort (`dev:can_abort(tag)`, a new port call and link hook;
  false unlinked). It contends in no round beginning at or after then; a
  round that began before still has it (a frame on the bus is sent). Its
  sender is confirmed `withdrawn` (candev flag 0x08) the link's latency
  after `gone` -- at or after any boundary the withdrawal can be learnt
  at, ordered after the rounds before it -- so slice independence holds.
  bxCAN: silent mode (without LBKM) offers nothing; a frame withdrawn as
  the controller left normal mode stays requested and is offered again
  in normal mode; ABRQ of an offered frame asks the port and completes on
  its confirmation (withdrawn: RQCP alone; sent: TXOK), ABRQx reading 1
  meanwhile; MCR.RESET (and a machine reset) drops it, and a mailbox's
  tag now carries a generation (bits 2-7) beside its number so a dropped
  frame's late confirmation is not taken for the next. (2) The slices
  test's events are in time order (asserted), and a q = 1500 case puts a
  boundary inside the bit before the round at 2000 with c's 0x010
  offered at 1600, in that gap: resolving a round one bit early (`if (s
  >= now + 2_000) break`) now fails it (it passed before, and passes
  without the 1500 case). (3) stm32.lua: LOWx is set when more than one
  mailbox is pending, on the lowest priority one (the highest arbitration
  field, of equal ones the higher mailbox number -- was: only with all
  three pending, ties to the lower number); CODE with none free is that
  one. FULLx is latched when the FIFO reaches three and cleared by
  writing it 1 (was: computed from the count); FFIE follows the latch.
  TSR's RQCP, TXOK, ALST and TERR are each rc_w1, RQCP clearing all four
  (was: only RQCP cleared anything), and TXRQ clears them (RM0090:
  "cleared by hardware on transmission request"). A frame carries only
  its DLC's bytes, a remote frame none: the model zeroes the rest of
  TDLR/TDHR in the frame it offers, and the link zeroes them in what
  receivers get and log. Tests: linkset.zig's "an end that goes off the
  bus takes back its offers", "a listening end (silent mode) neither wins
  arbitration nor is acknowledged", "an abort takes back a frame not yet
  on the bus; one already on it is sent", "a receiver gets only the data
  bytes a frame carries" and the slices test; lua_plugin.zig's two
  "stm32 bxCAN" tests (normal/silent/withdrawn/abort/reset/rc_w1/TXRQ/
  remote; LOWx, CODE, FULL) on a port linked to a sink -- each failed
  before its fix. `link-can` passes unchanged (pcap, consoles, slices,
  replay): the HAL firmware never leaves the bus with a frame pending.
  Not done: a withdrawn frame is re-offered only once its confirmation
  is in (the latency, 88 us at 500 kb/s, after leaving the bus), where
  hardware could transmit at once on returning to normal mode -- earlier
  would risk sending twice a frame that was on the bus; ALST/TERR on a
  retried attempt (automatic retransmission) remain unmodelled.

  *Design, stage 2 (2026-12-11): `LBLINK`, the Lua peer, MCP.* Settles
  what the design above leaves open; three steps, each its own commit.
  **(1) `LBLINK`** (src/core/linksnap.zig beside linkset.zig; the CLI in
  link_cli.zig). A set is saved only at a boundary, where every wire is
  empty (each link's `deliver` has run). The file: magic `LBLINK\0\0`, a
  u16 version (1), then sections `tag[4] u64-length payload` (a reader
  refuses a tag it does not know: nothing here is optional to a restore).
  `HEAD`: ladybug's version, a SHA-256 of the set's description (member
  names in order, each one's `hz` or its script's hash, every link's kind,
  ends and speed -- not paths, the stop rule or the slice, which a restore
  may change as `--max-time` may), the set time, the slice, and the
  layout hash of `Stop`. `MEMB` per member: its stop (if any, `Stop`'s
  canonical bytes) and the boundary it stopped at, its console so far,
  and its LBSNAP file whole (`Session.capture`), or for a peer its
  state. `UART`/`ETH `/`CAN ` per link, in the set's order: what the
  coordinator holds that no member's snapshot does -- a UART's line-free
  times and counts, each end's received bytes, read position and
  timeline (the arrivals not yet seen are in the future of the
  receiver); an Ethernet end's line-free time and counts, its port's
  timed queue, the arrivals not yet in its log and the frames not yet in
  the pcap; a CAN bus's free time, round count and pending offers (with
  the times they were taken back), each end's mode and counts, its
  port's queue and mode, the arrivals not yet logged. `LOGS`: with
  `--link-log`, each end's link log as written so far, and each link's
  pcap so far -- so a resumed run writes whole logs and pcaps,
  byte-identical to the uncut run's, and `--replay-member` works on them
  from power-on. Restore (`ladybug link FILE --restore F`): the members
  are built and booted as ever, then the file is checked whole before
  anything is applied -- magic, version, the description hash, `Stop`'s
  layout, every member's LBSNAP against its session (`checkSnapshot`: the
  machine file, image, plugins, layouts) -- and refused with one line
  saying which (exit 3, nothing run); no `--force` for a set. A restored
  set runs at the snapshot's slice unless `--quantum` says otherwise, and
  `--link-log` on a snapshot saved without logs is refused (the records
  before it are not there). `--snapshot-out F` saves the set where the
  run ends; with `--snapshot-at T`, at the first boundary at or after T,
  and the run goes on. Boundaries stay on the slice's grid (the next
  multiple of Q after now, not now + Q), so a set saved at `--max-time
  T` off the grid and resumed ends on the boundary the uncut run ends
  on: its `S` records agree. Traces after a restore are the rest of the
  run (as `emu --restore`'s). **The check** `link-snap`
  (tests/firmware/link_snap_check.py, gate/io.py): for the UART
  ping-pong, the two-core pair, the AN385 Ethernet pair and the F407 CAN
  pair -- the uncut run, the run to T with `--snapshot-out` (T mid-run,
  with traffic in flight where the pair has any: three T per pair, one
  off the grid), the run resumed: the saved run's trace followed by the
  resumed run's is the uncut trace per member; link logs, pcaps,
  consoles, clocks, state hashes, stop and end as the uncut run's;
  `--snapshot-at T` and running on changes nothing; a snapshot of a
  snapshot's resumed run (two cuts) the same; refusals: another link
  file, a member's image changed, a truncated file, another version,
  `--link-log` without saved logs. Skips as link-eth and link-can do (a
  missing image), running the rest. Unit tests: the file round-trips;
  each link kind's state saved mid-traffic and restored into a fresh set
  delivers what the uncut set delivers. **The `--force` hint**
  (PLAN.md's finding under FT-2): `Session.apply` records whether
  `--force` would have overridden its refusal, and emu's hint is printed
  only then; a unit test of both refusals.
  **(2) The Lua peer** (src/core/linkpeer.zig). A member `{"script":
  "peer.lua", "model": "peer", "args": {...}}` is a Lua model with no
  machine: the script is a plugin as any (docs/plugins.md's sandbox,
  `models`), its one instance created with a host the set builds -- the
  model's `dev` is its ends: `dev:console_write/read/pending` its UART
  end, `dev:can_*` its CAN end, `dev:net_*` its Ethernet end (one end of
  each kind at most; the end's device name is a label), `dev:icount()`
  set time in ns, `dev:schedule` its timers (the design's `at`). It has
  no instructions: in a slice it handles, in time order, its timers due
  before the slice's end and its arrivals -- `tick(self, dev, 15)` at
  the time something arrived for it (key 15, the link's; the design's
  `on_recv`) -- and what it sends leaves at that time, so the links'
  latency holds as for a machine and nothing depends on the slice. It
  never stops on its own (`stop: "all"` counts machines); a script error
  stops the set (exit 3). Its ends log as a machine's (the log's machine
  hash the script's), `--replay-member` replays it alone, and `LBLINK`
  holds its state as a device's (`self` serialised, its timers, its
  time). Check: `link-peer` (tests/firmware/link_peer_check.py): an
  LM3S6965EVB's UART ping answered by a peer, an F407's CAN frames
  answered by a peer; consoles, determinism across runs and slices, each
  side replayed alone, a snapshot mid-run resumed. docs/link.md.
  **(3) MCP** (python/ladybug/mcp.py's `link` tool, docs/mcp.md,
  python/tests/test_mcp.py). The set is `ladybug link`'s process, driven
  through snapshots -- there is no C API for a set, and a run resumed
  from `LBLINK` is the uncut run (link-snap): `link` with `action`
  `open` (a link file's path, or its members and links to write one in
  the work directory; the members, ends and slice back), `run` (to a set
  time or for a duration: restore the set's last state, run, save),
  `log` (an end's link log decoded: arrivals with their clocks; a link's
  pcap path), `snapshot` (`save`/`restore`/`list` by name), `close`. The
  one-machine tools are unchanged; a member is inspected alone by
  `machines open` on its machine and image with `--replay-input` of its
  UART log (documented). Not in this stage: members as Hub machines
  inside the set (`target`), `fork` and `compare` of sets -- they need
  the set behind the C API. **Out of scope:** the radio, ESP, CAN error
  frames and FD, the fuzz peer, a Python peer, reverse on a set.
  *Done, stage 2 (1): `LBLINK` (2026-12-11).* src/core/linksnap.zig
  (`save`, `Image.read`, `restore`), `ladybug link --snapshot-out F`
  (where the run ends), `--snapshot-at T` (the first boundary at or
  after T, then on) and `--restore F`; docs/link.md "Snapshots",
  docs/json.md (`restored_ns`, `snapshot`). The check is `link-snap`
  (tests/firmware/link_snap_check.py): the UART ping-pong, its two-core
  pair, the AN385 Ethernet pair and the F407 CAN pair, each cut at three
  set times with traffic in flight (one off the grid) -- the saved run's
  trace followed by the restored run's is the uncut trace per member;
  link logs, pcap, consoles, clocks, state hashes and the end are the
  uncut run's; `--snapshot-at` moves nothing; two cuts in a row; a member
  replayed alone from a restored run's logs; refusals. Unit tests: the
  file's refusals (every truncation), a sleeping set cut mid-sleep, an
  Ethernet hub with frames queued behind a busy line, a CAN bus with a
  frame on it and offers taken back. What the design did not foresee:
  (a) *the held trace line.* A member's last instruction's line is held
  until the next instruction starts (an interrupt taken first re-renders
  it); the CAN pair's joined trace differed by that one line. `LBLINK`
  carries the pc each core holds, the restoring run re-holds it
  (`Engine.reholdTrace`) and a run that ends by saving drops its held
  lines, so the two traces concatenate to the uncut one. (b) *the grid.*
  `Set.run`'s next boundary is now the next multiple of the slice, not
  now + Q: the same from a boundary on the grid (every run until now),
  and what makes a set saved at an off-grid `--max-time` end where the
  uncut run ends. (c) Two snapshots of one state need not be the same
  bytes after a restore (a Lua model's table is serialised in iteration
  order, which a restore changes): the check compares runs, not files.
  (d) The logs and pcaps so far are in the file (a restored run writes
  them whole, so `--replay-member` works on them); a restore that would
  write a log the saving run did not is refused. The `--force` finding
  is fixed apart (`emu_run.forceHint`, `Session.snap_forcible`). No
  single-machine trace moved (trace, corpus: 127 runs).
  *Done, stage 2 (2): the Lua peer (2026-12-11).* src/core/linkpeer.zig
  (`Peer`: the script, one instance of its model on a host the set
  builds, `runUntil`, `wake`, `save`/`restore`), a link file's member
  `{"script", "model", "args"}`, `Member.peer` and `Set.startPeers` in
  linkset.zig, kind 1 members in `LBLINK`, the CLI's output for a peer
  (its log as console, `events`), docs/link.md "A scripted peer",
  docs/json.md. As designed: set time in ns as its clock, timers by
  `dev:schedule`, arrivals as `tick` with key 15 at their ns, a timer
  before the arrival at its ns, an event at a boundary the next
  slice's; sends leave at the event's time through the same hooks a
  machine's do (`Member.sendNs`). A peer never stops (`"stop"` may not
  name one; peers alone need `--max-time`); its script's error is a
  `plugin_error` stop that ends the set whatever the rule, exit 3. Its
  link logs are written on the script's SHA-256 (no image), so
  `--replay-member` of a peer works and another script is refused. The
  check is `link-peer` (tests/firmware/link_peer_check.py): link-uart's
  pinger answered by link/peer_pong.lua (from a timer), link-can's node
  A -- ST's HAL on the F407, which checks every frame itself -- by
  link/peer_can_b.lua playing all of node B (arbitration won, pongs,
  three frames by identifier, an extended and a remote frame); the same
  twice, in the other order, in four slices (the machine's trace, state
  and clock, the peer's log and events, the pcap), each member replayed
  alone, three cuts restored, two peers on an Ethernet link at
  hand-checked times, refusals, a `tick` that raises. Unit tests: event
  order across slicings, save/restore, the stuck-timer guard. Not as
  designed: (a) the `LBLINK` description hash says only that the member
  is a peer; the script's hash is in the peer's saved state and checked
  there (same refusal, one place). (b) On a restore `create` must run
  to make the instance; what it sent or logged is discarded (the CLI
  clears the peer's log before the saved one goes in). (c) A peer's
  `dev:log` and `print` are its console in the output, not a
  `<member>.log` file. Not done: a peer on a machine's timebase other
  than ns, a peer with two ends of one kind (refused, saying so).
  *Done, stage 2 (3): MCP (2026-12-11).* The `link` tool
  (python/ladybug/mcp.py's `LinkSets`; docs/mcp.md "Linked machines",
  docs/json.md `ladybug.link-set/1`): `open` (a link file, or members
  and links to write one; the set built at power-on by a run to 0 ns
  that saves it), `run` (`for_ns`, `until_ns`, or to the stop rule:
  `ladybug link --restore STATE --snapshot-out STATE'`, each member's
  stop and the console since the last call), `log` (the ends' link logs
  decoded, pcap paths), `snapshot` (save, restore, list, delete: named
  copies of the `LBLINK`), `status`, `list`, `close`; several sets by
  name, held by the server (the hub's, whichever machine is current).
  Tests in python/tests/test_mcp.py: two peers over a UART opened from
  their parts, run in pieces with arrival times checked by hand, the log
  decoded, a snapshot restored and the run repeated in other pieces to
  the same link log bytes; the example firmware with a peer through the
  hub beside an open machine (which does not move), two sets at once,
  set-up failures as tool errors that leave nothing behind. The
  one-machine tools are unchanged. Not done, as the design said: members
  as `target`s, `fork`/`compare` of sets (the set is not behind the C
  API); and, against the design, no "open a member with its UART log"
  through MCP -- `open` takes no recorded input; docs/mcp.md gives the
  `emu --replay-input` and `--replay-member` commands instead. A set a
  plugin or script error stopped cannot be saved, so `run` returns the
  error and the state before it.
  *Proofreading, stage 2 (2026-12-11).* Eleven findings, each with its
  test. **(1) Bug, fixed:** a set cut by `--max-time` after a member
  stopped and before the next boundary ended at the cut (the stop was
  recorded at the slice's end, the cut), so restored it ended early with
  other link logs. A stop is now seen at the first boundary on the
  slice's grid (`Member.stop_ns`, `Set.seenStopped`); a run cut short of
  it ends `max_time` with the member stopped and `stop_ns` ahead.
  link-snap cuts every pair three more times in its last slice (start +
  1, middle, end - 1) and twice in a row there; link-peer at end - 1; an
  MCP test runs the example firmware in off-grid pieces to the one-piece
  end and log. **(2) Bug, fixed:** a `Stop` was read back by
  `bytesToValue`: a corrupt tag panicked, and a `plugin_error` would
  have carried a pointer from the file. It is written and read field by
  field (`W.value`, `R.value`), every tag and flag checked, a slice
  never read. **(3) Bug, fixed:** counts of held lines, Ethernet and CAN
  ends and log lists were u32s allocated for unbounded; every count is
  now `R.count`, bounded by the bytes left (and by the set's sizes in
  `check`, held lines against the member's cores). **(4) Gap, fixed:**
  no integrity check. `LBLINK` version 2 ends with a SHA-256 of the
  file, checked first (unit test: every truncation and one bit flipped
  at every byte refused); also the slice against `checkQuantum`, a
  stop's boundary against set time, CAN modes one of three. *Finding,
  not fixed:* a plain `LBSNAP` has no checksum and its core and NVIC
  bytes are believed (`bytesToValue`): a corrupt `Nvic.prigroup` (a u3
  in a byte) overflows in nvic.zig `groupIn` -- confirmed by reading; my
  770 byte flips of the example firmware's snapshot gave 227 refusals,
  539 runs and no panic, the proofreader's was byte 8302 of a pair's
  `LBLINK`. Validating every frontend's state is its own item (a
  checksum in `LBSNAP` would be a format version). **(5) Gap, fixed for
  peers:** a peer's script is loaded by `Script.loadPeer`, where
  `tostring`, `print` and `string.format` give a table, function,
  userdata or thread as its type's name and `%p` is an error; docs/link.md
  says what is left to the script (`pairs` over keys that are tables or
  functions, `collectgarbage("count")`). link-peer's `blind` case.
  *Finding:* ordinary Lua models have stock `tostring` and `print`
  (`luaL_tolstring`), so a model that logs a table logs a host address;
  it reaches only the log, not the guest, unless the model computes with
  it. **(6) Gap, fixed:** MCP `snapshot restore` left the later run's
  logs in place, and a timed-out run its partial ones: logs and pcaps
  are kept with each snapshot and put back, and a failed run puts back
  what was there. **(7) Gap, fixed:** `snapshot save` to an unwritable
  `file` is a tool error and takes no snapshot. **(8) Bug, fixed (cause
  older):** `Session.apply` told structural refusals by words in the
  message, which holds the image's path; and a forced restore stopped
  checking at the first difference, so another machine's snapshot went
  in unchecked. The mismatch has a kind (`Session.Mismatch`); the test
  restores an image whose path holds every trigger word. *Finding, not
  fixed:* the unchecked forced restore is relied on. Making `--force`
  pass the structural checks behind a content difference failed the
  `fork` gate check: the MCP server's reload and fork candidates force a
  state onto another machine file ("the memory map differs (21 regions,
  the snapshot 6)"). So `emu --restore --force` of an lm3s6965 snapshot
  onto cortex-m-generic runs, as the proofreader saw, and `apply`'s
  comment that the map must match even when forced was wrong (corrected
  to what it does). What a forced restore may carry across machine
  files needs its own rule -- by region and device name, refused where
  a name matches and a size does not -- and its own item. **(9) Gap, fixed:** a peer's saved state
  holds a hash of script, model and args, all checked on restore.
  **(10) Bug, fixed:** `dev:schedule(15, t)` in a peer is an error
  (`Host.reserved_timer_key`). **(11) Minor, fixed:** `--restore` with a
  `--max-time` before the snapshot is exit 2; MCP refuses a negative
  `for_ns`; forceHint's two-string test gave way to (8)'s.
  *Design, stage 4 (2026-12-11): the nRF52 RADIO, the 2.4 GHz link,
  beacon/observer, the HR pair.* Settles the design's link (4) against
  what stages 1-3 built; each step its own commit. **What moved from the
  design.** A transmission is announced at START, not at TXEN: the bytes
  are final only then (Zephyr's controller arms TXEN by PPI from a timer
  and writes PACKETPTR from the interrupt before it; READY's shortcut to
  START reads the packet), and the first thing a receiver can see is
  ADDRESS, a preamble and an access address later -- 40 us at 1 Mb/s, 24
  us at 2 Mb/s. So the link's latency is that sync time, not the ramp-up.
  **The link** (linkset.zig, as an Ethernet link's flavour: `EthLink`
  with `kind` radio, so link logs of kind frames, `--replay-member`, the
  pcap and `LBLINK`'s section are the code stage 2 and 3 checked).
  `{"kind": "radio", "ends": [two or more], "loss": 0, "seed": 1,
  "pcap": "air.pcap"}`: one shared medium. An end is a device with a
  packet port (`"net": {}` on the RADIO peripheral in the machine file).
  What a model sends is a radio frame: a 12-byte header -- the frequency
  in MHz (u16), the mode (u8: 0 BLE 1 Mb/s, 1 BLE 2 Mb/s), a reserved
  byte, and the member-clock tick of its first preamble bit (u64) -- then
  the bytes on air after the preamble (the address, the PDU and the CRC
  as whitened). It leaves at that tick's set time, with no line to wait
  for (two ends may transmit at once), and arrives at every other end at
  its ADDRESS time -- start plus the mode's preamble and four address
  bytes -- as that receiver's first tick at or after it; the link then
  arms the receiving device's timer 15 at the head of its queue (the
  design's "arrivals as deadlines", waking a sleeping core), and
  `dev:net_recv()` gives the frame and that tick, `dev:net_next()` the
  next one's. Air time is the frame's bytes at the mode's rate; the link
  does not decide who hears what: each receiving RADIO does, at ADDRESS
  time, from its own state (below). `loss` (a probability, 0 by default)
  drops a frame for one receiver by a hash of the seed, the sender's end,
  its sequence number and the receiver's end: deterministic, the same
  for every slicing. **The slice.** A model's event is handled at the
  first block boundary at or after its time (a block is at most 64
  instructions; asleep, at its tick), so a START whose time is t may be
  handed to the link up to a block later, across a boundary. A radio
  link's latency for the slice is therefore 16 us: the shortest sync
  time (24 us) less 8 us for that (64 instructions at 8 MHz or faster),
  and `"quantum": "auto"` is 16 us. A frame that would still arrive
  before the boundary it is put in at is counted (`late` in
  `ladybug.link/1`, 0 in every check) and arrives at the boundary. **The
  pcap**: LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR (256), each frame at its
  start in set time: the channel from the frequency, the access address,
  the PDU and CRC dewhitened by the link with the BLE channel's sequence
  (its own implementation, not the model's), flags saying so and the
  PHY. **The model** (plugins/lib/nrf.lua, `radio`; in the manifest for
  the nRF52s). States DISABLED, RXRU, RXIDLE, RX, RXDISABLE, TXRU,
  TXIDLE, TX, TXDISABLE with the nRF52840's times (ramp-up 140 us, 40 us
  with MODECNF0.RU fast; TX disable 6 us at 1 Mb/s and 4 at 2, RX
  disable 0); tasks TXEN, RXEN, START, STOP, DISABLE, RSSISTART,
  RSSISTOP, BCSTART, BCSTOP; events READY, ADDRESS, PAYLOAD, END,
  DISABLED, DEVMATCH, DEVMISS, RSSIEND, BCMATCH, CRCOK, CRCERROR,
  TXREADY, RXREADY, PHYEND; SHORTS (READY_START, END_DISABLE,
  DISABLED_TXEN, DISABLED_RXEN, ADDRESS_RSSISTART, END_START,
  ADDRESS_BCSTART, DISABLED_RSSISTOP, TXREADY_START, RXREADY_START,
  PHYEND_DISABLE, PHYEND_START); TIFS with the DISABLED shortcuts;
  PCNF0/PCNF1 (S0, LENGTH, S1 with S1INCL, MAXLEN, STATLEN, BALEN,
  little endian), BASE0/1, PREFIX0/1, TXADDRESS, RXADDRESSES, RXMATCH;
  CRCCNF, CRCPOLY, CRCINIT, RXCRC, CRCSTATUS (a bitwise CRC, 1 to 3
  bytes, the address skipped or not); DATAWHITEIV and PCNF1.WHITEEN (the
  7-bit LFSR); DACNF, DAB, DAP, DAI (device address match); BCC;
  RSSISAMPLE (a constant from `args.rssi`); STATE; MODE 3 (BLE 1 Mb/s)
  and 4 (2 Mb/s) -- another mode transmits nothing and logs once.
  EasyDMA: the packet is read from RAM at START, a received one written
  at END. A receiver takes a frame if it has been in RX on the frame's
  frequency and mode since the frame's start and one of its enabled
  addresses is the frame's; a frame whose ADDRESS time falls while
  another is being received on that frequency corrupts it (CRCERROR) and
  is itself missed. Not modelled: Coded PHY, 802.15.4 (stage 5), Nordic
  proprietary modes, CTE/DFE, EDSTART/CCA, power and RSSI by distance.
  **Beside it**: PPI's fixed channels 20-31 and channel groups (CHG,
  TASKS_CHG EN/DIS), which Zephyr's tIFS switch uses; TIMER and RTC
  events at their own time -- with a RADIO in the machine an event
  carries the tick it is due at, and a task it triggers through PPI
  (TIMER's START, CLEAR and CAPTURE, RADIO's TXEN) runs at that tick,
  not at the block boundary the model heard of it (without a RADIO
  nothing changes: no single machine's trace moves); ECB (AES-128, which
  the controller's ll_addr and privacy code use), CCM and AAR as far as
  the HR pair needs; RNG and TEMP as Zephyr's drivers use them.
  **Firmware.** firmware/build_radio.sh: Zephyr 3.7.1
  (build_agent_bench.sh's pins and toolchain) for nrf52840dk/nrf52840,
  `samples/bluetooth/beacon` and `observer` unchanged but for the console
  (and then `peripheral_hr` + `central_hr`), each pinned by SHA-256,
  paths mapped out of the debug information; machine files in
  tests/firmware/link/. **The check** `link-radio`
  (tests/firmware/link_radio_check.py, gate/io.py): the observer's
  console shows the beacon's advertisements; the pcap's PDUs are the
  beacon's (ADV_NONCONN_IND / ADV_SCAN_IND on 37, 38, 39 in turn, the
  advertising data and the address the same in every event); traces,
  link logs, pcap, consoles, clocks and states identical across two
  runs, member order and slices; each member replayed alone; a cut and
  restore (`LBLINK`) equal to the uncut run; refusals. **The reference.**
  BabbleSim's 2G4 phy with Zephyr's `nrf52_bsim` build of the same
  samples (a 32-bit native build: possible here, lib32 is installed),
  its Tx dump compared by content -- the PDU sequence with the device
  address and advDelay masked -- as a committed expected file with the
  script that regenerates it (firmware/build_radio.sh `bsim`); the
  check also computes, independently in Python, the CRC-24 and the
  whitening of every frame in the link log from the pcap's PDU (the
  spec's known answers), and bounds the advertising interval and
  advDelay. If the bsim build does not fit, PLAN.md says exactly why
  and the spec's known answers stand alone. **Out of scope:** 802.15.4
  (stage 5), ESP (stage 6), the fuzz peer, CAN FD, a radio end on a
  scripted peer beyond what the port gives it for free.
  *Done, stage 4 (2026-12-11).* All three steps: the models and the link
  kind, beacon/observer, and the HR pair (a connection).
  **What changed.** plugins/lib/nrf.lua: `radio`, `timer_exact`,
  `rtc_exact`, `ecb`, the PPI's fixed channels 20-31 and group tasks as
  PPI tasks, `rng`'s `period` and `seed`; the old `timer`, `rtc` and
  `rng` behave as before (no single machine's trace moves: `trace`,
  `corpus`, `library`, `agent_bench` below). src/core/linkset.zig: the
  `radio` kind on the Ethernet carrier (`radio.Header`, `syncNs`,
  `whiten`, `lost`; `EthEnd.wake` arms the receiving device's timer 15),
  linksnap.zig's description hash, link_cli.zig's text and JSON
  (`loss`, `seed`, `malformed`), lua_plugin.zig's `dev:net_next()` and
  `dev:net_recv()`'s second value. Machines
  tests/firmware/link/nrf52840-radio-{a,b}.json. firmware/build_radio.sh
  builds Zephyr 3.7.1's beacon, observer, peripheral_hr and central_hr
  for nrf52840dk/nrf52840, unchanged (SHA-256 fdf10cda..., c60c493a...,
  bbf4bd04..., 0989246d...; two builds in different directories, the
  same bytes; `-DBUILD_VERSION` because Zephyr's banner otherwise asks
  git and finds this repository). docs/link.md "A radio link",
  docs/json.md, docs/plugins.md, docs/model-library.md, the manifest's
  `nrf52.radio`.
  **The reference: BabbleSim was feasible**, without root, in minutes:
  firmware/build_radio_bsim.sh builds BabbleSim's base, 2G4 phy,
  NtNcable channel and Magic modem and nrf_hw_models at the revisions
  Zephyr 3.7.1's west.yml names (each tarball pinned by SHA-256) with
  the host's gcc 16 at -m32, the four samples for `nrf52_bsim`, runs
  the two pairs and keeps each device's Tx dump:
  tests/firmware/link/radio-bsim/{beacon.d0,hr.d0,hr.d1}.Tx.csv,
  committed; a second run from a clean tree gave the same bytes, and
  the script compares (`--update` replaces). One change to BabbleSim:
  its FIFO directory, compiled in as /tmp/bs_$USER, takes its parent
  from `BSIM_COM_ROOT` (a sed in the script, which checks it applied).
  The machine files' FICR addresses are the ones the simulated devices
  draw (nrf52_bsim's FICR has none), so nothing is masked but what a
  random number chooses. Result: the beacon's first 45 packets are the
  reference's bit for bit (frequency, PDU, CRC); the HR pair's ADV_IND
  and CONNECT_IND (but access address, CRCInit, hop) are; and **the
  connection is the reference's event by event for 71 events, 152
  packets, every PDU whole** -- LLID, NESN, SN, MD and payload: feature
  exchange, version, data length, the PHY update to 2 Mb/s at instant
  10, MTU, GATT discovery, the CCC write, each notification in its
  event, and the two packets the central does not acknowledge (its
  flow control) with their retransmissions. Not the model against
  itself anywhere: the check's own CRC-24, whitening and Channel
  Selection Algorithm #2 are also run over the reference's packets.
  **Test.** Unit: linkset.zig (the link file and refusals, the
  whitening sequence, arrival ticks with no line wait, the header's
  clamp, loss by seed, the pcap record, equal logs at one boundary or
  two), lua_plugin.zig (the RADIO's bits against a CRC and whitener
  written apart, its event times through PPI from TIMER0, reception,
  CRCERROR, frequency and address mismatch, a snapshot mid-frame; the
  exact timers). Gate `link-radio` (tests/firmware/link_radio_check.py,
  173 lines of ok, ~5 min): for both pairs the consoles (the observer
  prints `Device found: FD:9E:B2:48:47:39 (random) (RSSI -50), type 2,
  AD data len 28`; the central connects, finds three attributes,
  subscribes, prints notifications), the air against the specification
  worked in the check -- whitening per channel and CRC-24 of every
  frame from the link log's raw bytes, the PDUs the samples' sources
  give, events on 37/38/39, advInterval + advDelay (102.4 to 109.5 ms),
  T_IFS 150 +- 2 us for SCAN_REQ, SCAN_RSP, CONNECT_IND and inside every
  connection event, the transmit window, 72 events 50 ms apart on CSA
  #2's channels, CRCInit, the SN/NESN rule, 2 Mb/s from the instant, the
  heart rate counting up -- and against the reference; identical twice,
  members swapped, and at slices of 8 us, 1 us, 4999 ns; each member
  replayed alone; link-snap's cuts on the beacon pair and two cuts on
  the HR pair (an ADV_IND in flight; the peripheral mid-frame at 2
  Mb/s); `loss` 0.5 by seed; refusals.
  **Not as designed.** (1) No `late` counter: the link takes the
  header's tick within 8 us of the hand-over, before or after, by a
  clamp, so the slice invariant holds by construction and there is
  nothing to count. After as well as before, because the first bit is a
  chain delay (0.6 us) after START and a core woken at the event's own
  tick hands the frame over before it: clamped to the hand-over, the
  pcap was 0.6 us early against the header. (2) The exact timers are
  new models (`timer_exact`, `rtc_exact`) beside the old ones, not a
  change to them: the old RTC counts in whole instructions a tick and
  corpus traces hold that. (3) The reference script is its own file,
  not `build_radio.sh bsim`; the dump is compared whole, not with the
  address masked. (4) The CRC and whitening are checked from the link
  log's raw bytes (and the pcap against those), not from the pcap's
  PDU. (5) The HR pair runs without traces in the check (13 million
  instructions a member, most of it the host's ECC key): states,
  clocks, instruction counts, logs and pcap stand for them there; the
  beacon pair's runs compare traces.
  **Not done, and why.** Encryption: CCM and AAR are storage, so a
  pairing or an encrypted link stops at LL_START_ENC (central_hr asks
  for no security; nothing here needs it) -- a stage of its own if a
  firmware wants it. The Coded PHY (the central offers it; the link has
  no mode for it). Collisions and three radios are in the model's rule
  and the hub's unit test, not in a gate pair: no sample collides on a
  lossless medium. RSSI is `args.rssi` (-50; BabbleSim's cable says
  -59). A transmission cut short by DISABLE is on the link whole. The
  MCP `link` tool and scripted peers take the kind as any other
  (nothing kind-specific there) but no check drives a radio through
  them.
  **Findings.** (a) Zephyr's central puts its first packet 3.3 us
  before the transmit window opens here, and 24 us before it in
  BabbleSim: the anchor is whole microseconds from the captured end of
  the ADV_IND less chain delays rounded up, on whichever radio's
  constants -- Zephyr's arithmetic, not the model's; the check allows
  the 16 us the controller allows itself and prints both. (b) An
  event's PDUs are 610 us apart here and 603 in BabbleSim: its radio
  ramps up in 40 us flat and its processor takes no time. (c) The old
  `rng` raises VALRDY once per read: Zephyr's interrupt-driven entropy
  driver stalls on it (the observer stopped after its banner); `period`
  re-raises it. scaffold's nRF52 machines still get `rng` without a
  period -- for RE-3's bench image this changes nothing (it reads no
  entropy), a BLE image will want it. (d) The 12 fixed PPI channels
  and the manifest's `nrf52.radio` let scaffold wire a RADIO into
  an nRF52 machine; with the old `timer` its PPI chains fire at block
  boundaries, good enough to boot, not to hold T_IFS: a BLE controller
  wants the exact timers written in, as the two machine files here.
  (Both (c) and (d) are overtaken by *Proofreading, stage 4*, 8 and 9:
  (d)'s "good enough to boot" was wrong.)

  *Proofreading, stage 4 (2026-12-11).* Eleven findings; each fixed
  test first (the unit tests below failed on 5c67b6b), but where said.
  References looked up, not remembered, and named in nrf.lua: Nordic's
  register-level model of the part, nrf_hw_models at the revision
  build_radio_bsim.sh pins (NHW_RADIO.c, NHW_RADIO_timings.c,
  NHW_RADIO_utils.c, NHW_RTC.c, NHW_RNG.c, NHW_config.h -- its comments
  quote the Product Specification where it departs from it); the MDK's
  nrf52840.svd in the pinned hal_nordic (reset values, register access);
  Zephyr 3.7.1's radio_nrf52840.h (times measured on the part). The
  Product Specification itself was not fetched (no network use for a
  document these three quote): nrf.lua names its chapters, not its
  section numbers.
  **1. timer_exact overflowed int64** (a count times 16000000, times
  hz << PRESCALER): 32 bits at PRESCALER 6 or more planned a negative
  time and the tick ran to the instruction budget; a free-running timer
  did the same after 8858 s. Counts and times by quotient and remainder
  (`mulfloor`, `mulceil`: only hz << 9 times 16000000 must fit). Test:
  "nrf timer_exact: 32 bits at PRESCALER 7, and a free run of hours".
  **2. Hardware TIFS was a receive chain long** (9.4 us at 1 Mb/s): it
  was counted from the receiver's END event. It is from the last bit on
  air to the first (NHW_RADIO.c's maybe_prepare_TIFS). Unit test, and a
  gate part, `tifs`: the HR pair built with
  CONFIG_BT_CTLR_ADVANCED_FEATURES=y and
  CONFIG_BT_CTLR_RADIO_ENABLE_FAST=n -- the Kconfig that gives
  CONFIG_BT_CTLR_TIFS_HW=y on the nRF52840, the script checks .config --
  as radio/peripheral_hr_tifs.elf and central_hr_tifs.elf (SHA-256
  d53ee065..., 3a633532...; two builds, the same bytes), against
  BabbleSim's run of the same build
  (radio-bsim/hrtifs.d{0,1}.Tx.csv): the reference's 63 answers are
  each 150 us after the packet answered, ours 65 are 150.000 us, every
  one (the proofreader measured 159.98 on 5c67b6b); ADV_IND and
  CONNECT_IND the reference's, the connection event by event for 51
  events, every PDU. Looking the rule up found two more errors beside
  it, fixed with it (unit tests): the ramp-up without MODECNF0.RU was
  140.9 us everywhere, which is TXEN to the first bit *while the TIFS
  shortcuts are in use*; the bare one is 130.3 (radio_nrf52840.h's
  DEFAULT against DEFAULT_NO_HW_TIFS; NHW_RADIO_timings.c has the same
  pair) -- and the turn itself must take the bare one, or a receive
  chain and 140.9 make 150.28; and with the fast ramp-up a DISABLED
  shortcut enables at once, TIFS not looked at
  (nhwra_is_HW_TIFS_enabled), where the model made it wait.
  **3. A received packet went to RAM at END, whole, at PACKETPTR as it
  read then.** The pointer is START's (NHW_RADIO.c: "PACKETPTR @
  START") and the bytes are in RAM as they come: before BCMATCH,
  DEVMATCH, PAYLOAD and END the model writes what has been received by
  then. **4. PAYLOAD** came at END (now the CRC's length before),
  **DEVMATCH/DEVMISS** at END (now when the 48 bits after S0, LENGTH and
  S1 are in), **RXCRC** was the CRC computed (now received),
  **FREQUENCY** reset to 0 (2), and **an event register written 1**
  stayed 0: it is a register -- the write sets it and the interrupt
  follows, no shortcut and no PPI channel runs (nrf_hw_models'
  regw_sideeffects_EVENTS; nrf52840.svd has the event registers
  read-write, and FREQUENCY's reset value 2). One unit test for 3 and
  4.
  **5. Collisions were one-sided**: a second frame corrupted a
  reception only on a receiver that had taken the first. Each radio now
  keeps the intervals of what is on its frequency; two frames that
  overlap there corrupt each other in either order, whether or not the
  other was one it would take. Unit test (both orders, and a frame on
  another frequency that does nothing); gate part `jam`: a third radio,
  a scripted peer (link/peer_radio_jam.lua), transmits over each of the
  beacon's 45 frames -- the observer finds nothing; a MHz away, the same
  frames at the same times, it finds the beacon; the same at another
  slice. Left: a frame is given at its ADDRESS, so one whose address
  ends after another's END event is not seen to have overlapped it by
  its preamble (docs/link.md says so).
  **6. The clamp was silent.** The design's counter is there, as two:
  the link's `late` and `early` count every frame timed at the 8 us
  bound instead of where its header said (JSON; the text line when not
  0; docs/link.md, docs/json.md). link-radio asserts 0 for every pair,
  and `jam` runs the peer with a header a millisecond before and after:
  45 late, 45 early. Not in the snapshot: a restored run counts from
  the restore (documented). So *Not as designed* (1) above is undone.
  **7. The pcap dewhitened blind.** The header's fourth byte, a zero
  until now, is flags: bit 0 the sender whitened, bits 1-3 the address
  bytes, bits 4-7 the preamble bytes (0: the BLE lengths). The pcap
  dewhitens only what was whitened on a BLE channel, writes an
  unwhitened frame as it is, and leaves a Nordic-mode frame out (not
  Bluetooth). The link takes the sync time from the header too, 24 us
  at the least (the slice's bound). Unit tests in linkset.zig.
  **8, 9, 11b. Scaffold's nRF52 machine could not run the beacon**; the
  rng was not the specification's; rtc_exact restarted its grid.
  *rng*: while started it makes a byte, and VALRDY, every `period`
  (default insns_per_tick, 30.5 us on a 16 MHz machine; the nRF52
  family's entry gives 1920, 30 us at 64 MHz: tRNG,RAW), with SHORTS'
  VALRDY_STOP; no VALRDY at START or on a read. The event is worked out
  when looked at and a timer runs only while it is clear, so a started
  generator nobody reads costs nothing. The bytes: xorshift32 from
  args.seed, a step per VALUE read as before, so the stream a seed
  gives is the same whenever it is read (hardware would repeat a byte
  read twice within a period: left, for that). The rng takes nothing
  from the fuzz stream and never did. *rtc_exact*: one grid from the
  machine's time 0; START, STOP, CLEAR and TRIGOVRFLW act at the last
  tick (NHW_RTC.c does the same; hardware takes half a tick to a tick
  and a half), tick times by quotient and remainder. *timer and rtc
  against the exact ones*: the old ones count in instructions -- an RTC
  tick is insns_per_tick instructions whole (488: 32786.9 Hz for a 16
  MHz machine), an event acts at the block boundary after it (up to 64
  instructions late, and so does the task PPI gives it to), and the
  TIMER counts once in insns_per_tick << PRESCALER instructions, the
  RTC's tick, not 16 MHz / 2^PRESCALER: a firmware that waits for a
  compare sees a slow timer, one that measures with it reads wrong.
  The exact ones are right on all three. **Both are kept, and why:**
  the old pair is what the nRF51 family and four committed machine
  files run (tests/firmware/io/nrf52840-{bus,spim3,usb}.json and the
  agent bench's reference machine), with the host answering the TIMER's
  COUNTER, CC and captures without a call into Lua (docs/plugins.md's
  measured rewrite) and no clock rate to be told; the exact pair needs
  `hz` and calls Lua for every access. So: the nRF52 family is wired
  with `timer_exact`, `rtc_exact`, `ecb` (AES; it was the event-only
  stub) and the 30 us rng, and its RADIO's entry gets `"net": {}` (a
  manifest model's `"net": true`); the nRF51 keeps `timer` and `rtc`.
  Finding (d) above was wrong: the old timers were not good enough to
  boot a controller. Gate part `scaffold`: `ladybug scaffold
  beacon.elf`, the machine unedited as a, the observer on b -- a prints
  "Bluetooth initialized" and "Beacon started, advertising as
  F2:9D:22:51:EF:D2 (random)" (no FICR address in a scaffolded machine:
  the host draws one through the RNG and the ECB), b finds that
  address, a's 45 frames are the sample's ADV_SCAN_IND from it with
  every CRC right. Open: the old TIMER's rate is a bug an nRF51 image
  can meet; retiring `timer` and `rtc` for the exact pair at `hz`
  16000000 wants the cost of the lost host path measured first, and
  moves the four machines above.
  **10. PCNF outside the BLE layouts.** The packet is built and read
  bit by bit: PCNF0.PLEN (the preamble's bytes, in the header for the
  link), S0, LENGTH and S1 at their widths (6 + 3 bits is 9 bits on
  air, not two bytes), PCNF1.ENDIAN (S0 to the payload most significant
  bit first; the CRC always is), the CRC and the whitening per bit.
  MODE Nrf_1Mbit and Nrf_2Mbit are modelled (link modes 2 and 3, the BLE
  times of their rate). Ble_LR125Kbit, Ble_LR500Kbit, Ieee802154_250Kbit
  and Nrf_250Kbit are not: TXEN or RXEN in one is a plugin error naming
  the mode, so the machine stops there (`plugin-error`) where it used
  to sit in TXIDLE for ever. Unit test: an Enhanced ShockBurst packet
  (6-bit length, 3-bit S1, big endian, five address bytes, CRC-16)
  between two radios, its bits against a packing and CRC written in the
  test; then MODE 15 refused.
  **11a. state_hash was the same for a and b.** Not a bug in the hash:
  it is `emu --state-hash`'s, the CPU's registers, and two Zephyr
  machines idle in the same thread at the same pc have the same; it
  never covered RAM or a model. The check now compares what does
  differ: the first run and its repeat save the set at their end
  (`--snapshot-out`) and the two LBLINK files -- registers, RAM, every
  model's state, the frames in flight -- are byte for byte the same,
  for both pairs. (The other runs differ from the first in what a
  snapshot names -- member order, slice -- and are compared by logs,
  pcap, consoles, clocks, counts and traces as before; a replayed
  member still by state_hash, which there is one machine against
  itself.)
  **What moved in the check.** The connection's first packet is 31.8 us
  before its window where it was 3.5: Zephyr starts the event from an
  RTC tick and the scan's place on the one grid decides (the
  reference's is 24 us before); the tolerance is a tick and the
  rounding, 33 us, not the controller's 16.
  **Gate.** The checks this touches, Debug and ReleaseFast of this
  code against a ReleaseFast reference (the g34 build; no reference
  trace was re-recorded): unit, fmt, corpus (127 of 127), trace (127
  identical, 0 differ), snapshot (127 restore exactly), library (71),
  agent (17), agent_trial (7), agent_bench (21), python (174), io (7 of
  7), link-uart, link-eth, link-can, link-snap, link-peer, link-radio:
  0 failed, 0 skipped. Not the full gate: that is the merge's. Two runs
  before it died of a full disk, not of a check (two worktrees' gates
  on one disk, and 24 GB of `tests/firmware/.cache/percommit-*` left by
  killed runs: a gate that is killed does not remove its scratch); the
  one that passed had `--scratch` on a tmpfs.

  *Proofreading, stage 4, the second round (2026-12-11).* Of 5c67b6b..
  04187eb: no must-fix; seven to fix before the merge, five to record.
  Each fix's unit test failed on 04187eb's nrf.lua and manifest (run so:
  the four new tests failed, nothing else).
  **2.1 By SVD name an nRF52's ECB was still the stub.** `nrf.event_only`
  (both families) named "ECB" and came before `nrf52.ecb`, and a match by
  SVD name is the first model of the family whose globs do: `scaffold
  --svd nrf52840.svd` gave the event-only model, by address the AES one.
  The nRF51's stub is its own entry now (`nrf51.ecb`), `nrf.event_only`
  has no ECB. Test in modellib.zig: ECB, RADIO, TIMER0, RTC0 and RNG of an
  nRF52 by name and by address are the same model; the nRF51's ECB the
  stub.
  **2.2 Collisions knew no frequency.** A frame off the radio's
  frequency was dropped before it was remembered, and what was
  remembered had no frequency: a receiver that retuned missed the frame
  already on air where it came to, and was corrupted by the one it had
  left behind. Every frame is kept with its MHz while it is on air, and
  compared with the frequency of the frame taken. And FREQUENCY was read
  live during a reception: it is START's now (NHW_RADIO_utils.c fills
  the request to the medium from the register when the reception
  starts). Test: three radios' frames at one receiver -- retuned away
  from a stranger's frame (CRCOK), retuned onto one (CRCERROR), and
  FREQUENCY written mid-packet (the stranger still corrupts it).
  **2.3 The gate's jammer could not tell the two-sided rule from the
  one-sided.** It transmitted on hearing the beacon's ADDRESS, so always
  into a reception under way, which the model before finding 5 corrupted
  too. peer_radio_jam.lua has a second way (`ahead`): for each frame on
  channel 37, a 250-byte frame on 38 and on 39, on air 570 us and more
  before the beacon's frame there and until after it. `jam`'s new part:
  each of the beacon's 30 frames on 38 and 39 begins and ends under one
  of the jammer's, and the observer finds nothing; with 20-byte frames,
  over in time, it finds the beacon. Run against nrf.lua with the
  reception's `bad = hit` taken out (the one-sided rule): the old part
  passes, the new one fails ("Device found").
  **2.4 "150.000 us, every one" was checked to 1 us.** `tifs` asserts 150
  exactly (9600 ticks; 58 answers of a's, 7 of b's), and that the two
  images are build_radio.sh's pinned SHA-256: the part passes on the
  software-switched pair too, and would then check nothing.
  **2.5 The restored runs' end was not compared.** They save it now. It
  is *not* the uncut run's file byte for byte, and the check does not
  say it is, for two reasons found by doing it (both below, under
  *Found*): it compares the end of two restores of one cut, byte for
  byte, and the uncut run's by logs, pcap, consoles, clocks, states and
  counts as before.
  **2.6 An error left the script's own state behind.** `ppi_depth` and
  `EVT` are upvalues of the script, not of a run: error() from
  rd_enable inside a PPI chain left the depth one up (eight of them and
  no channel ran again), inside x_drain left the event's time for the
  next access. Both are given back (pcall, and the error raised again;
  the timers are armed first). And the error itself: fuzz.zig ends a
  campaign on a plugin error, so a guest that writes MODE 15 and TXEN
  from its input aborted `ladybug fuzz`. Decided: in a run that has a
  fuzz input (`dev:fuzz_active()`: a fuzzer's exec, `emu --input`) the
  enable is refused -- logged once, the radio stays DISABLED, the guest
  waiting for READY runs to its budget, a hang like any other, and the
  replay of that input does the same; in any other run it is the plugin
  error it was (the machine stops, naming the mode). Test: twelve
  errors through a channel and the thirteenth event still runs it; an
  error at a compare's own time, and the next TXEN is at the clock's;
  MODE 15 under an input refused without an error.
  **2.7 timer_exact fired only where the counter was seen at CC.** With
  hz << PRESCALER under 16000000 a tick is more than a count, and an odd
  CC at hz 8000000 never came. A compare is at the first tick where the
  counter has reached or passed CC, once a turn of the counter. Test at
  8 MHz: CC 5 and 6 at tick 3, 9 at tick 5, and again a turn later.
  **Recorded; the cheap ones fixed.**
  8: a reception's S0 and LENGTH reach RAM each when its own bits are
  in (they waited for the whole header: BCMATCH at BCC 8 found no S0);
  the bit count at an event's tick is no longer floored twice (at a
  clock that is not a whole number of MHz a byte could be an event
  late). Both fixed, no test of their own.
  9, against nrf_hw_models -- fixed: a DISABLED with no END before it
  turns nothing under the hardware's TIFS (NHW_RADIO.c arms the turn at
  END, and a DISABLE task undoes it); TXEN and RXEN are taken in TXIDLE
  and RXIDLE too; DISABLE while disabling lets the ramp-down under way
  go on (it restarted the 6 us); the ECB's event registers take a 1.
  Left, and said in nrf.lua: the 2 Mb/s ramp-up under TIFS is Zephyr's
  measured 144.9 and 144.8 us, NHW_RADIO_timings.c has 140 (the turn
  itself does not use it); the RTC's PRESCALER written while it runs is
  dropped (NHW_RTC.c latches it at the next START, CLEAR or TRIGOVRFLW);
  PCNF1.ENDIAN Big has no reference run behind it (the reference models
  Little only; the test packs the packet itself).
  10, in docs/link.md: the link gives a frame at leave + max(sync, 24
  us), so a Nordic 2 Mb/s frame with a three-byte address (16 us of
  preamble and address) arrives 8 us after its ADDRESS; the pcap takes
  the first four bytes on air as the access address whatever the
  header's address length. Neither fixed: the first is the slice's
  bound, which would have to follow the shortest frame a set can send.
  11: the 33 us on the connection's first packet (and the 32 between
  ours and the reference's) is fitted -- a tick and the rounding, enough
  for the 31.8 and 24 us seen -- not derived from Zephyr's ticker or the
  specification. The check says so where it asserts it.
  12: the rng's change is the nRF51's too: `nrf.rng` is the same model
  at its default period (insns_per_tick: a byte and VALRDY every 30.5 us
  while started, none at START or on a read), so a machine scaffolded
  for an nRF51 from now on has it. No committed machine moved: the test
  boards' nRF51 RNG is the C plugin's, the three nRF52840 io machines'
  images do not start it (trace: 127 identical).
  **Found, not fixed (outside FT-12).**
  (a) *A Lua model's snapshot is not canonical.* The serializer writes a
  table's fields in lua_next's order, which is the table's history: a
  model restored and saved again has the same fields and values in
  another order (seen: the RADIO's `q`, `rx_since`, `air_end`,
  `has_port`; the TIMER's `run` and `done`). Two snapshots of one state
  can differ byte for byte. Sorting the keys in Serializer.value would
  make them one; it changes every Lua model's snapshot bytes (not their
  reading), so it is a change for a gate of its own.
  (b) *`dev:icount()` in a guest's write is not the same tick in every
  run of the same instructions.* The HR pair, uncut to 3679206084 ns,
  against the same restored from the cut at 217209641 ns: member a's
  rtc_exact `done` (the tick of the guest's last write to it) is
  235469146 uncut and 235469147 restored -- and 235469147 uncut too when
  the run writes traces (`--trace-dir`). At every end tried before that
  (a bisection from 400 ms; 3679204367 ns the last) the two agree in
  every model's `done`; at 4 s they differ again by one, in both
  members. So one guest write, in a run whose translated code is
  warm and untraced, sees the clock one instruction early; cold (after
  a restore) or traced it does not. Not root-caused: the engine's
  mid-block clock (`syncClockCb`: `env.retired + sleep_offset`) under
  whatever tier or joined trace the warm run has reached by then is the
  place to look. What it costs today: nothing any check sees -- an RTC
  count is 1953 ticks and a TIMER's 64, logs, pcap, consoles and clocks
  are the same -- but it is a difference between a restored run and an
  uncut one that QEMU's icount would not have, and a CAPTURE or a CC
  written on a count's edge would show it. To reproduce: the `hr` part's
  link file and cut (`--only hr --work W`; W/hr-first/link.json,
  W/hr-cut0.lblink), `ladybug link link.json --max-time 3679206084
  --snapshot-out X` with and without `--restore W/hr-cut0.lblink`, and
  the `done` fields in the two files.
  *(b) Done (2026-12-11).* Root cause: a joined superblock trace calls
  the `clock_sync` helper where the head's exit was, before the tail's
  first `insn_start`; the head's last instruction is still the one
  running there and not yet counted (the next `insn_start`, or a block's
  own exit, retires it), so the engine's `retired + sleep_offset` at the
  call was one less than the clock the loop sets when the tail runs as
  its own block. A machine without a timebase (every Cortex-M) has one
  clock a block and a device reads it as it stands, so every device
  access in a joined tail saw it one early: warm and untraced only --
  a run that writes a trace, or one cold after a restore, joins nothing
  there. The right value is the later one, the clock of the block
  boundary (what the same instructions see run block by block, traced or
  restored). Fixed in the engine: the clock hook has a second entry,
  `boundary` (`boundaryClockCb`), which counts the running instruction,
  and the helper calls that; the mid-instruction sync (a timer register
  read, a device on a machine with exact time) is unchanged. Who it
  reached: everything that reads `Instance.icount()` or the engine's
  clock in a device callback -- a Lua model's `dev:icount()`, counters
  and captures, a C plugin's `icount`, the native models, the deadline
  of a timer armed from a write (when it is *serviced* was wrong still:
  the third proofreading, 1, below), a port's `send` and `recv` stamps,
  on a read as on a write -- on every frontend whose machine has no timebase; with one, a
  device brings the clock to its instruction itself and was right.
  Worse on three frontends: RISC-V's, Xtensa's and x86's `clock_sync`
  helpers never called the hook, so a device in a joined tail saw the
  clock as the trace's *head* began (and code the head wrote, or a stop
  a hook asked for, did not end their traces at the boundary); they are
  the shared helper now. And the core's own reader on Cortex-M: SysTick
  is aged at the boundaries the loop sees, so SYST_CVR read in a joined
  tail was the count as the trace's head began; the helper there ages
  SysTick to the boundary as `beforeBlock` does. Guest-visible, all of
  it, in runs with warm traces only: no trace of the corpus moved (they
  are traced runs, which join nothing). Tests: engine.zig's "a device in
  a joined trace sees the clock its block began with" (a toy core;
  blocks one by one against traces interpreted, compact and as machine
  code); tracejoin's four `clock/` runs -- a hot loop whose callee
  writes a model that folds `dev:icount()` into a word the guest reads
  back, on Thumb and on RV32 with and without a timebase, and one that
  sums SYST_CVR: the blocks one by one, joined traces, a run that writes
  its trace and a run restored half way leave the same registers. On
  c7436e9 `clock/thumb`, `clock/rv32` and `clock/systick` differ. The HR
  pair's `done`: 235469147 in every run. Not done: the same runs on
  Xtensa, x86, MIPS and the A profiles (MIPS and the A profiles went
  through the shared helper already; the other two do now, untested by a
  run of their own).
  *(a) Done (2026-12-11).* `Serializer.value` writes a table's fields in
  the order of their keys: false, true; integers ascending; floats
  ascending; strings by their bytes; keys that are tables last, in the
  table's own order (they have no order by value: such a `self` is
  written, and restores, but not canonically -- said in
  docs/snapshot-format.md and docs/plugins.md). Only the writer changed:
  a blob from before reads as it did and is ordered when saved again, so
  no version bump and nothing refused; docs/snapshot-format.md has the
  blob's grammar and this. A restore fills a table in the file's order,
  now key order, so `pairs` over a restored table can differ from before
  the save as it could already; no check moved. Test: lua_plugin.zig's
  "a snapshot is canonical" (one table by two histories, and restored
  over another state: the same bytes, the keys in the documented order).
  With (a) and (b), link_radio_check.py compares the restored run's end
  snapshot with the uncut run's byte for byte (both HR cuts: 855737
  bytes the same; on c7436e9 both fail).
  *Found doing these.*
  (c) *The core's noted clock was in the snapshot as the last boundary
  the loop or a trace's sync saw* -- fixed for a linked set's Cortex-M
  members, not elsewhere. Cortex-M's `last_retired` (the base SysTick's
  delta is taken from) is moved at a boundary the loop sees and, since
  (b), at a trace's synced ones -- not at a swallowed boundary between
  blocks of arithmetic alone, where the trace makes no call, and not at
  the boundary a slice ends at (the loop returns before `beforeBlock`).
  So with (a) and (b) fixed the HR pair's two end snapshots still
  differed in that one u64 of member a's CORE at an end inside a burst
  of work (3679206084 ns: 235469171 uncut and 235469188 restored before
  the helper aged SysTick, 187 and 188 after); at the check's 4 s, both
  members asleep, and at five other ends tried they were the same
  bytes. One state (SysTick is off there; on, its count would differ by
  the same delta), written two ways. Now `Session.runUntil`, where a run
  bounded by time ends at a fresh boundary, has the core do to its clock
  what `beforeBlock` does first when the next run begins there
  (`noteClock`, optional in the contract; Cortex-M's ages SysTick): the
  run is the same, and a snapshot there is the boundary's. The check's
  last comparison is that end, uncut against restored, byte for byte
  (854700 bytes). `emu --snapshot-at insn=N` on Cortex-M is canonical
  already (the third proofreading: 63 points, byte-identical). Left,
  bytes of a snapshot only, no run differs: a run that returns before
  `beforeBlock` other than through `runUntil`'s two ends (input
  exhausted, kicked, the budget of a run of several cores, `runSmp`
  with a time limit), and the other frontends' `last_retired` under
  `runUntil` (they have no `noteClock`: not added, for want of a linked
  set of theirs that ends awake to test it on).
  (d) *The other frontends' own counters without a timebase* read the
  clock as last noted too (`syncClock` returns at once without exact
  time): MIPS's Count, the A profiles' generic timer, RISC-V's cycle and
  time CSRs, Xtensa's CCOUNT in a joined tail, on a machine file with no
  `timebase`, would read as the trace's head began. By reading only: not
  reproduced. (Reproduced by the third proofreading, and fixed: 2
  below.)
  *The third proofreading's findings (2026-12-11)*, of c7436e9..a83856a.
  1. *A timer armed inside a joined trace was serviced late.* The
  engine enters no trace a deadline falls inside (`traceUsable`), but
  knows only the deadlines armed as the trace begins; the swallowed
  boundary's call ended the trace for written code or a stop, not for a
  deadline. A model's `dev:schedule(k, dev:icount() + n)` from a write in
  a trace's head or middle (rp2040.lua and busdev.lua do it), due before
  the trace's end, was ticked where the trace ended; the blocks one by
  one tick it at the first boundary at or after it. Guest-visible, in
  warm untraced runs, on every frontend, with a timebase and without.
  Fixed in two places. The boundary's call (`boundaryClockCb`) asks the
  trace to end there when a device's deadline is due at the boundary's
  clock, or with exact time falls inside what is left of the trace (as
  first written: the devices' or the core's own, within
  `trace_max_insns` of the clock -- too wide and too dear, the fourth
  proofreading below): the loop then services it, or stops the next
  block on its instruction, as it does without traces. And
  `ir.trace.concat` makes the call at every boundary once the trace has
  had an access or a helper anywhere before it (it made it only when
  there was one since the last call, or one in the tail): the deadline
  may fall at any later boundary, however pure the blocks between. A
  trace of arithmetic and branches alone still calls nothing. Tests:
  tracejoin's `clock/timer-*` runs -- the write in the first of a
  trace's three blocks, the model's tick folding `dev:icount()` and
  `now`: Thumb with n of 1, 2, 3, 5, 9 and 1000, RV32 with and without
  the timebase with 1, 3, 5 and 1000 -- and trace.zig's join test (the
  third join syncs). On a83856a Thumb's 1, 2, 3 and 5 and RV32's 1 and
  3 (both ways) differ; 9 and 1000 agree there too (at 9 the engine
  enters no trace, at 1000 the deadline is one it knows).
  2. *(d) is real*: RISC-V's cycle, mcycle, instret and time without a
  timebase, MIPS's Count on malta-bare as shipped and ARMv7-A's CNTVCT
  on virt-a15 as shipped read in a joined tail what they read as the
  trace's head began. The shared `hClockSync` (cpumixin.zig: MIPS, the A
  profiles, RISC-V, Xtensa, x86) moved the engine's clock and not the
  core's note of it; it sets `last_retired` from the boundary's clock
  now on a core without exact time, as `beforeBlock` does at a boundary
  the loop sees (with exact time each read brings the clock to its own
  instruction, and was right). Tests: tracejoin's `clock/rv32-cycle`,
  `-instret`, `-time`, `clock/mips-count`, `clock/armv7a-cntvct` (the
  proofreader's programs, which differed on a83856a). AArch64, Xtensa and x86 go through the same
  helper and field and have no run of their own (their bare machine
  files have a timebase, or no loader for a hand-made image here).
  3. *Tests made to hold what they claim.* The two RV32 `clock/` runs
  ended in a lockup nobody asserted: they end at a WFI now, asserted.
  `clock/systick-wrap`, `-countflag`, `-irq` and `-irq-quiet`: a SysTick
  that wraps at every place in the loop, COUNTFLAG read back, and
  TICKINT with a handler that folds the stacked pc and the count (all
  agreed already on a83856a; `-irq` and `-wrap` differ on 97f4f42). engine.zig's
  test asserts that the traces ran (see the fourth proofreading, 6) and
  that the machine-code variant compiled code. link_radio_check.py's
  HR_BUSY comparison first shows member a at work there (a run ending
  2 us sooner has retired fewer instructions in a), so a rebuilt image
  that moves the burst fails rather than compares two quiet ends.
  4. *Cortex-M's `fireTimers`* (several cores: the clock moves on a core
  that is not running) kept its own copy of the ageing `ageSysTick`
  replaced: it aged the Secure SysTick alone and took the time, so a
  Non-secure SysTick of a core with the Security Extension lost it (an
  older finding, M32 RE-6's code). It calls `ageSysTick` now; test in
  arm/m/cpu.zig.
  5. *Found by the new runs, not fixed* (fixed since: the fourth
  proofreading, 3)*:* on RV32 **with** the timebase,
  `clock/timer-rv32-icount-5` restored from `--snapshot-at insn=61440`
  (and 61446: one instruction before the deadline, every round) ends in
  another state than the uncut run -- block by block as well, snapshot
  and restore both with `--no-trace-opt`, and on the reference build
  (97f4f42) too: it is the snapshot's or the restore's, with a deadline
  inside the block the cut falls in, not the traces'. At 61441..61445
  it restores exactly. The runs snapshot at 61441 and say why; nobody
  has looked further.
  6. *Found writing the HR_BUSY assertion, not fixed* (fixed since:
  the fourth proofreading, 4)*:*
  link_snap_check.py's `summary` (which link-radio's comparisons use
  too) takes a member's instruction count from `emu["instructions"]`;
  the key is `retired`, so that field is None on both sides of every
  comparison and compares nothing. The state hashes and clocks beside
  it are compared.
  *Its gate (2026-12-12).* Rebased onto ab310b0; Debug and ReleaseFast
  of this code against the g36 reference, `--only`, scratch on a tmpfs,
  after the merge's gate had ended: unit, fmt, corpus (128), trace,
  trace-opt1 and trace-defer (128 identical each), determinism,
  optcheck, snapshot (128 restore exactly), snaptree, revcheck, replay,
  tracejoin (156), jit (256), fuzz (18), fuzz-bus (23), mcp (28),
  library (71), hle (19), python (175), io (7), link-uart, link-eth,
  link-can, link-snap, link-peer, link-radio, link-openeth, link-wifi,
  and the kernel fingerprints malta, malta-le, riscv, riscv64, x86,
  xtensa, rv32-smp, a64-smp, a32-smp and esp32c3 (20000000 instructions
  agree, each): 0 failed, 0 skipped. The proofreader's harness on this
  code: thumb 1392, rv32 1904, arm and mips 776 configurations, 0
  differ.
  *Their gate (2026-12-11).* Rebased onto 97f4f42; Debug and ReleaseFast
  of this code against the g36 reference, `--only`, scratch on a tmpfs,
  no other gate running: unit, fmt, corpus (128), trace, trace-opt1 and
  trace-defer (128 identical each), determinism, optcheck, snapshot
  (128 restore exactly), snaptree, revcheck, replay, tracejoin (156:
  the corpus, the injection and 27 `clock/` runs), jit (256), fuzz
  (18), fuzz-boot, fuzz-bus (23), library (71), python (174), io (7),
  link-uart, link-eth, link-can, link-snap, link-peer, link-radio,
  x86-fuzz, x86-seabios, the three esp hellos and the kernel
  fingerprints malta, malta-le, riscv, riscv64, x86, xtensa, rv32-smp,
  a64-smp and a32-smp (20000000 instructions agree, each): 0 failed, 0
  skipped. No trace and no fingerprint moved.
  *The fourth proofreading (2026-12-12)*, of b1ffe6b, c679051 and
  4a35d3a: right wherever it looked (4072 configurations of a device or
  core timer armed, or a counter read, in each block of a trace, joined
  against block by block: 0 differ), and slower.
  1. *The exact-time window was the clock plus `trace_max_insns`*, not
  what is left of the trace: a deadline the engine knew of, further off
  than the trace's end and nearer than 128 instructions, ended the
  trace at its first synced boundary. No trace ran to its end near a
  deadline, and the link from a trace's end to the plain block after
  it, which machine code's chain goes on from, never formed: RV32 with
  the timebase under a periodic device timer ran its traces one by one
  through the loop (25.1M chained block runs became 0.5M, 8174 trace
  runs 3.2M; 1.26 to 1.88 times the CPU time). `traceUsable` now leaves
  the clock the trace ends at (`trace_horizon`, with exact time), and
  the boundary compares with that: exactly the window the engine
  looked at as it took the trace, so only a deadline armed since can
  end it.
  2. *The boundary's call cost 3 to 11% on Cortex-M* (cnc-long 400M
  3.00 to 3.26 s) and 3% elsewhere without exact time: it asked the
  core for its next deadline (`nextDue`) at every synced boundary of
  every trace, and Cortex-M's helper aged both SysTicks there. Neither
  is needed there. The core's own timers: a guest's write that arms
  one ends its block and so the trace (the proofreading's harness arms
  the CLINT's, the generic timer's and CP0 Compare in every block of a
  trace: 0 differ without the question), so the boundary reads the
  devices' cached deadline alone, one load and a compare. SysTick: the
  engine takes no trace one would fire in, so inside a trace it matters
  only to a guest that looks; it is aged to the engine's clock before
  any access to the SCS (`ageToClock`: nothing to do between blocks,
  where `beforeBlock` has done it) and no longer at the helper.
  3. *A restore left the devices' cached deadline at 0* ("work it out
  at the next service": `System.restoreDevices`, `Session`'s restore)
  and restored `resume_at`; from a cut at an instruction count or a pc
  that is past the boundary's service, so the loop went on without
  one, `deadlineInside` read the 0 as nothing due inside the block, and
  the block the cut fell in ran whole: with exact time a deadline
  strictly inside it was ticked at the block's end (finding 5 above;
  root cause and fix the proofreader's). Both sites work the cache out
  (`System.timersReplaced`). Tests: system.zig's timer snapshot test
  reads the cache after a restore; tracejoin's snapshots are back at
  CLOCK_N * 3 (the point that failed) and the check fails if the
  snapshot was not written; python/tests' "a restore keeps a device
  deadline inside the block it cuts" steps a machine to each of seven
  cuts, and goes back by a snapshot in memory, a file, and into another
  machine (what the MCP server's forks and keyframes are made of): on
  97f4f42 it fails at the first cut. The fuzzer's snapshot starts go
  through `restoreDevices`, covered by the unit test alone. *The
  ESP32-C3 finding beside it* (machines/esp32c3-openeth.json to "link
  up": 6700326 instructions uncut, 6700324 restored from a cut at 6M):
  with this branch the uncut run, the run with `--no-trace-opt` and the
  runs restored from cuts at 5M, 6M and 6.5M all end at 6700324 with
  one state hash. The restored runs were right and the uncut one was
  off, so not this fix but the joined traces' (their build had none of
  FT-12's second round); which of those fixes was not separated.
  4. link_snap_check.py's `summary` and link_radio_check.py's
  one-member replay read `emu["retired"]` now, and fail on a missing
  key: the "counts" the messages speak of are compared.
  5. docs/frontends.md and contract.zig state what a frontend's own
  `clock_sync` helper must do.
  6. engine.zig's test no longer counts trace runs against a number:
  the traces ran, and each run of one stood for two block runs or more
  (dispatches joined plus trace runs are no more than the dispatches
  block by block).
  *What it costs now*, ReleaseFast against the 97f4f42 reference build,
  the least CPU time of 5 runs taken in turn (the machine was not idle:
  the reference against itself moved by 1 to 3%), s and ratio:
  upy-lua 100M 4.14, 4.11, 0.992; upy-c 100M 1.92, 1.93, 1.002;
  cnc-long 400M 3.04, 2.99, 0.985; zephyr nrf52840-bus 300M 0.81, 0.81,
  0.999; rv32 Linux 300M 2.32, 2.37, 1.021; malta-be Linux 300M 3.92,
  3.90, 0.993; armv7 Linux 300M 1.13, 1.17, 1.035 (three more
  measurements: 1.017, 1.022, 1.022); armv8 Linux 300M 5.02, 5.06,
  1.010; xtensa Linux 300M 8.55, 8.60, 1.006; esp32c3 hello 200M 14.99,
  14.88, 0.992. The dispatch counts are the reference's in every row.
  The proofreader's loop under a periodic device timer, RV32 with the
  timebase (measured again with the machine quieter): period 20000
  1.012, 2000 1.010, 300 0.999, 150 1.017, 100 1.015; without the
  timebase 0.989 to 1.015; block and trace runs the reference's again
  (25111608 and 8174 at 20000). Its Thumb loop that reads SYST_CVR
  every round: 1.03 with SysTick off, 1.00 to 1.04 with it on -- there
  the reference is the build that read a stale count (its end state
  differs), and the count is now brought up at each read. Again then:
  cnc-long 0.985, rv32 Linux 1.016, armv7 Linux 1.021.
  *Tried and dropped:* the call only where there was an access since
  the last one (the rule before b1ffe6b), the engine ending the trace
  at that one look if the deadline falls anywhere in what is left of
  it. Right (tracejoin's 27 `clock/` runs agree), and fewer calls:
  armv7 Linux 0.995 for 1.022 -- but cnc-long 1.03 and 1.06 for 0.98,
  twice, the dispatch counts the same; the proofreader measured the
  same thing. Why a Cortex-M trace with fewer calls runs slower is not
  understood (what the machine code keeps in registers across a call
  is the first place to look). The call at every boundary after the
  first access stays.
  *Their gate (2026-12-11).* Debug and ReleaseFast of this code against
  the g34 reference, `--only`, scratch on a tmpfs, no other gate
  running: unit, fmt, corpus (127), trace, trace-opt1 and trace-defer
  (127 identical each, 0 differ: nothing to record again), determinism,
  tracejoin (132: the corpus, the injection and the four `clock/`
  runs), snapshot (127 restore exactly), library (71), io (7), python
  (174), fuzz (18), fuzz-bus (23), link-uart, link-eth, link-can,
  link-snap, link-peer, link-radio; and, for the frontends whose helper
  changed, optcheck, snaptree, revcheck, replay, jit (254), fuzz-boot,
  x86-fuzz, x86-seabios, the three esp hellos and the kernel
  fingerprints malta, riscv, riscv64, x86, xtensa, rv32-smp and a32-smp
  (20000000 instructions agree, each): 0 failed, 0 skipped. No trace
  and no fingerprint moved.
  **Gate.** The six checks the disk allowed, Debug and ReleaseFast of
  this code against the g34 reference, scratch on a tmpfs, no other
  gate running: unit, fmt, trace (127 identical, 0 differ: no reference
  to record again), snapshot (127 restore exactly), library (71),
  link-radio: 0 failed, 0 skipped. The full gate is the merge's.
  *Design, stage 6's first half (2026-12-11): `open_eth` on the Ethernet
  link.* The ESP side's QEMU-comparable path (the design's (5), the
  user's decision: open_eth first, the Wi-Fi stub after it, not here).
  **The model**, plugins/lib/opencores_eth.lua (`open_eth`): the
  OpenCores Ethernet MAC as the fork's hw/net/opencores_eth.c has it
  (esp-develop-9.2.2-20261109), function for function, which is what
  ESP-IDF's esp_eth_mac_openeth.c (`CONFIG_ETH_USE_OPENETH`) drives. One
  window from DR_REG_EMAC_BASE: the 21 registers at 0x00-0x50 (MODER
  with RST, RXEN and TXEN's edges, PRO, IAM, BRO, PAD, HUGEN; INT_SOURCE
  write-one-to-clear and INT_MASK, the line their AND; PACKETLEN's MINFL
  and MAXFL; TX_BD_NUM below 0x80; MIICOMMAND, MIIADDRESS, MIITX_DATA,
  MIIRX_DATA, MIISTATUS read-only; MAC_ADDR0/1, HASH0/1; the others kept
  as written, an access as the fork answers it -- the register whole
  whatever the size) and the 128 descriptors at 0x400-0x7ff (two words
  each, kept as words; TX ring 0..TX_BD_NUM-1 with WR, RX from TX_BD_NUM
  with WRAP, to 0x7f). Every descriptor write tries a transmit, as the
  fork's: TXEN, the current TX descriptor RD with a length over 4 --
  the frame read from guest memory at its pointer, padded to MINFL with
  PAD, cut at MAXFL without HUGEN, sent whole, RD and the status bits
  cleared, TXB if IRQ. Receive is open_eth_receive: the filter
  (broadcast unless BRO, multicast and IAM by HASH's CRC bit, else
  MAC_ADDR; PRO takes a miss and marks M), BUSY and the frame dropped
  when the RX descriptor is not E, the copy cut at MAXFL (or 64 KiB
  with HUGEN, TL), zero padding to MINFL with PAD, four zero bytes for
  the FCS when neither cut nor padded past it, the length, E cleared,
  the ring advanced, RXB if IRQ; a frame that arrives with RXEN off
  waits as the fork queues it (can_receive) -- a link's in the model's
  own state (`held`), a polled port's on the port -- and is taken when
  RXEN is set. **The PHY** is the fork's DP83848C at MII address 1
  (BMCR with reset, BMSR, PHYID 0x2000/0x5c90, ANAR, ANLPAR, PHYSTS at
  0x10: link, 100 Mb/s, full duplex, negotiation complete; the link
  always up; another address reads 0xffff), which IDF's
  esp_eth_phy_dp83848.c probes. **The machine**:
  machines/esp32c3-openeth.json, machines/esp32c3.json with the MAC at
  0x600cd000 (the catch-all io piece split round it; the window's bytes
  that are neither registers nor descriptors answer as io does) on
  interrupt source 0 (ETS_ETH_MAC_INTR_SOURCE is ETS_WIFI_MAC's on the
  C3 and S3), as the fork's esp32c3 with `-nic ...,model=open_eth`;
  esp32c3.json itself does not change (the fork with -nic none has no
  MAC, and its traces are that). The ESP32-S3 (the same base and
  source) and the ESP32 (0x3ff69000, source 38) take the same model in
  the manifest; machine files for them only if their images fit here.
  **Arrivals.** The fork hands a frame to the MAC when its main loop
  has it: an event, not a poll. So a packet port may ask for one:
  `"net": {"wake": true}` has an Ethernet link arm the device's timer
  15 at the first queued frame's tick, as a radio end's (netdev.zig's
  Spec, linkset.zig's EthEnd.inst); the model takes every frame due and
  re-arms from `dev:net_next()`. No poll then (`args.poll` 0, the
  machine file's): alone and unlinked the model arms nothing, as the
  fork's with nothing on its wire. With a socket, TAP or pcap_in
  `args.poll` (instructions) polls as lan9118.lua does. lan9118.lua and
  stm32_eth.lua ends are untouched (no `wake`: link-eth's traces must
  not move). **The link's timing** is stage 3's rule, unchanged: the
  frame leaves at the descriptor write that sent it
  (`Session.accessClock`) or when the end's line is free, takes its wire
  time at the link's rate and arrives that plus `delay_ns` later; the
  slice is the 84-byte frame's 6.72 us at 100 Mb/s. The C3's member
  clock is its timebase (8 ns an instruction), so no `hz`.
  **The firmware**: firmware/esp32c3/openeth (build_esp32c3.sh
  `openeth`, pinned by SHA-256 as the other C3 apps; ESP-IDF v5.5.6,
  lwIP its submodule): firmware/esp32/eth's app on
  esp_eth_mac_new_openeth and the DP83848 driver -- 192.168.7.2, a TCP
  echo on port 7, a UDP pong on 7777 -- so the existing AN385 echo
  client (io/an385-net-client: ARP, a ping, four lines echoed, FIN) is
  its peer with no new ARM image. **References.** (1) Solo, the fork:
  `-M esp32c3 -nic hubport,hubid=0,model=open_eth` (a hub with nobody
  on it: the MAC exists, nothing arrives) under the oracle's -icount --
  the console byte for byte, the trace from reset by fingerprint
  through the driver's probe, the PHY's negotiation and the link-up
  event, and the frames the fork's filter-dump holds (the gratuitous
  ARPs) against the port's pcap. (2) The pair, QEMU: the fork's C3 and
  qemu-system-arm -M mps2-an385 joined by `-netdev stream` with
  filter-dump on each (link-eth's method): consoles, and each side's
  frames sent and received in content and order; no timing (host
  time). **The check** `link-openeth` (tests/firmware/link_openeth_check.py,
  gate/io.py): the C3 and the AN385 client on an Ethernet link -- both
  consoles, the client's exit, ARP, the ping, the echo; two runs, the
  other member order and other slices byte-identical (traces, link
  logs, pcap, JSON); each member replayed alone; the set cut mid-exchange
  (LBLINK) and restored equal to the uncut run; the two references
  above. It skips (77) only without the images, saying which; without
  the fork or qemu-system-arm the rest runs, then it skips. **Out of
  scope:** the Wi-Fi stub (stage 6's second half); collisions, MII
  timing, MIIMODER's divider, CTRLMODER's flow control, TXCTRL (kept as
  written, as the fork); link down. **Staging.** (1) this design; (2)
  the image; (3) the model, the machine, `wake`, unit tests, the solo
  reference; (4) the pair and its check; (5) the documents and the
  library's entry.
  *Done, stage 6's first half (2026-12-11): `open_eth`.* As designed.
  plugins/lib/opencores_eth.lua (`open_eth`), machines/esp32c3-openeth.json,
  the port's `"wake"` (netdev.zig's Spec and Port; linkset.zig gives such
  an Ethernet end its device and arms timer 15 at every delivery, as a
  radio end's -- an end without it is armed for nothing, so lan9118's and
  stm32_eth's ends did not move), firmware/esp32c3/openeth and
  build_esp32c3.sh `openeth` (esp32c3/openeth/flash.bin, SHA-256
  6ee40901aa54f78b99bc23fb8c0753caaf04614bdc800edadbf49dda2006b4fb: the
  same bytes built from two directories), the manifest's `esp.open_eth`
  (C3 and S3; an `idle_cost`, so scaffold wires it only where the
  firmware reaches it), docs/link.md, devices.md, machine-file.md,
  model-library.md, firmware/MANIFEST.md, AGENTS.md's prerequisites.
  **Against the fork, alone** (`-nic hubport,hubid=0,model=open_eth`, the
  oracle's -icount): the first 14,000,000 instructions agree line for
  line (kernel_check --reference on the recorded trace; its fingerprint
  is riscv/expected/esp32c3-openeth.kernel.sha1, the gate's
  `esp32c3-openeth-kernel`) -- through the driver's MODER check and
  reset, the DP83848's probe and negotiation over MII, esp_eth_start,
  the link-up event at 186 ms and the first gratuitous ARP; the console
  at 14.1M is the fork's byte for byte (3197 bytes) and the one frame
  sent is the fork's filter-dump's. **Linked**: the C3 and the AN385
  lwIP client (`hz` 25 MHz; the C3 on its timebase) to 1008 ms -- the
  client's first ARP request, at power-on, finds the C3 booting (its
  link is up at 186 ms), lwIP asks again at 1 s, and from there the
  exchange takes 5 ms: ARP, the ping, the handshake, four lines echoed,
  both FINs, 20 frames; the client exits 0 at 1005.07 ms. Seven seconds
  of host time a run on a Debug build. **Tests.** Unit: lua_plugin.zig's
  three `open_eth` tests (the reset values and the fork's whole-register
  access; the PHY's registers, their read-only ones, BMCR's reset; a
  descriptor write transmitting from guest memory, TXEN's edge, TXB, the
  line as INT_SOURCE and INT_MASK, the ring's wrap by TX_BD_NUM and WR,
  PAD and MAXFL, a byte of a descriptor written alone; reception: held
  until RXEN, padding to MINFL, the FCS's four zeros, WRAP, BUSY on a
  full ring, the filter with PRO's M, BRO, the multicast hash's bit
  -- worked with zlib's CRC, not the model's --, timer 15 re-armed from
  net_next, a snapshot; no deadline armed with `"poll": 0`) and
  netdev.zig's `wake`. Gate: `link-openeth`
  (tests/firmware/link_openeth_check.py, gate/io.py; 54 assertions, 90 s)
  -- solo against the fork's recorded console and frames; the pair's
  consoles, the client's exit, the dialogue frame by frame, the payloads;
  link logs, pcap, consoles, clocks, state hashes and counts identical
  in a second run, the other member order and slices of 3360, 4999 and
  1000 ns; each member replayed alone; the set cut at three times in the
  exchange (one off the grid) and restored, and `--snapshot-at`: logs
  and pcap byte for byte the uncut run's, states and consoles too; and
  the pair on QEMU (the fork's esp32c3 and qemu-system-arm -M mps2-an385
  over `-netdev stream`, filter-dump on each): both consoles equal, and
  each side's frames sent and received equal in content and order once
  what host time decides is taken out -- gratuitous ARPs, the client's
  first ARP request here, and the C3's initial TCP sequence number (the
  only bytes that differed: its SYN-ACK's sequence number, c9d475aa
  there and c99f34da here, and the checksums after it; IP IDs, the
  client's port and sequence numbers, every payload the same).
  **Not done, and why.** (1) Machine files for the ESP32-S3 and the
  ESP32: the model is not chip-specific and the manifest names the S3
  (the fork's base 0x600cd000 and source 0, as the C3's), but no S3
  image with the driver was built or run here; on the ESP32 the fork
  puts the MAC at 0x3ff69000, source 38, which in the `esp32` family is
  the chip's own EMAC (esp32_emac.lua), so the manifest does not offer
  both. (2) No library_check case: the ESP families' machines are whole
  SoCs in machines/, not scaffolded (esp32.emac has none either); the
  model's check is link-openeth. (3) link-openeth writes no traces (a
  second of both members is 32M lines, gigabytes a run): what says two
  runs are one is each member's state hash, clock and retired count with
  the logs and the pcap; the C3's trace is checked alone, against the
  fork. (4) The check exits 77 for a missing image, and also -- after
  every other part has run -- without the fork's binary or
  qemu-system-arm, since the QEMU pair cannot run without them
  (link-eth's convention); the solo reference needs neither (it is
  recorded). (5) The Wi-Fi stub: stage 6's second half.
  **Found.** (a) The fork's device, which the model follows: a register
  read or write of any size is the whole register at offset / 4;
  MIICOMMAND is never stored (reads 0); a write to MIITX_DATA writes the
  PHY register at once, before any WCTRLDATA; MODER's RST clears
  INT_SOURCE without lowering the interrupt line; its DP83848C sets
  PHYSTS bit 1 with the link up, which ESP-IDF's esp_eth_phy_dp83848.c
  (`speed_status`) takes as 10 Mb/s -- the app prints no speed, and
  nothing in the fork or here depends on it. (b) A frame that arrives
  while RXEN is off: QEMU queues it in the peer and flushes on RXEN; the
  model holds up to 256 in its own state (a snapshot carries them)
  rather than leave them on the port, where the link's next delivery
  would arm the timer at a head already past. (c) `-nic none` is what keeps the fork's C3
  from having the MAC at all (qemu_create_nic_device returns NULL): the
  existing esp32c3 checks' machine is right not to have it.
  *Proofreading (2026-12-11).* Fixed: a transmit whose buffer is not
  memory sent nothing (`len > 0 and mem_read(..) or ""` made the nil of
  a failed read an empty string, so the zero fill never ran; with PAD,
  44 bytes for 64) where the fork sends the descriptor's length -- now
  zeros of that length, with a unit test, which also holds a frame with
  RXEN off across a snapshot and a restore; the check's `normal()`
  dropped any repeated ARP frame, either side, any number of times --
  now only the one repeat of the client's request, on ladybug's side;
  the reference's recording command (the filter-dump needs the netdev's
  id) is in the check's docstring and the fingerprint's header; the
  Design paragraph above said held frames wait on the port and the
  descriptors are bytes; the manifest's `idle_cost` and
  docs/model-library.md say what scaffold does with the model (left out
  of the first round with a note; wired by reach as a polled port with
  `"net": {}`, not a linked end); docs/devices.md says a `wake` model
  leaves timer key 15 to the link. No unit test of `wake` inside a Set
  (linkset.zig's connect needs two whole sessions): link-openeth is its
  test -- with `"poll": 0` the C3 receives nothing unless the link arms
  the timer. **Notes, not fixed** (the model follows `dev:mem_read` and
  `dev:mem_write`, which every model shares): (1) an RX buffer in ROM
  is overwritten, where the fork's write to a ROM region is ignored;
  (2) a copy that straddles a region's end writes nothing, though the
  length is recorded in the descriptor (the fork writes what is
  mapped); (3) a buffer inside a device's window is not dispatched to
  the device; (4) `oe.reset` drops `held`, where the frames QEMU's peer
  queued survive the device's reset; (5) 256 held frames against QEMU's
  queue of 10000; (6) tests/firmware/oracle_esp32c3.py reports "0
  instructions traced" with exit 0 when the fork refuses its arguments
  (how the wrong `-nic` forms looked like an empty run here).
  *Design, stage 6's second half (2026-12-11): the ESP Wi-Fi stub.* An
  unmodified ESP-IDF station application for the ESP32-C3 -- linked
  against Espressif's Wi-Fi, PHY and coexistence libraries, which drive
  a MAC and a radio nobody documents -- with those libraries replaced at
  their API, its frames on an Ethernet link. **There is no QEMU
  reference**: the fork (9.2.2) has no Wi-Fi device, so nothing here is
  QEMU-exact and nothing claims to be. The evidence is the
  application's console (started, connected, its address), the same
  client's exchange with the same servers over `open_eth` -- frame for
  frame where the two are comparable --, two runs being one, and a
  snapshot. **Two halves.** (a) plugins/lib/esp_wifi_port.lua
  (`wifi_port`), a device: the station's state (initialised, started,
  connected, mode, MAC address, the station configuration's bytes, the
  receive callback and the task's handle as the handlers left them),
  the event and frame queues, the packet port and the interrupt line.
  It is a paravirtual port, not hardware: a page of registers only the
  handlers read and write, put in the catch-all piece of the chip's
  modem registers (0x60033000, which only the replaced libraries would
  touch) on interrupt source 0 (ETS_WIFI_MAC_INTR_SOURCE). (b)
  plugins/hle/esp_wifi.lua, the handlers, which keep **no state of
  their own**: what they know is in the port's registers or in a frame
  on the guest's stack, so a snapshot (the devices and memory) holds
  all of it and docs/hle.md's "a library's state is not in a snapshot"
  costs nothing. For that hle.zig gains `call:io_read/io_write` (a bus
  access at the call's instruction, devices included) and `call:jump`
  (leave the handler to an address with the registers as it set them:
  a call into the guest). **Calling the guest.** A handler that must
  call guest code (esp_event_post, malloc, the receive callback) is a
  function written as steps: at its entry it pushes a frame (the step,
  the caller's ra, its locals), sets the arguments and ra = its own
  entry and jumps to the callee; the callee's `ret` lands on the entry,
  where the hook runs the handler again -- `ra == pc` says it is a
  return, since a compiler's call to a function cannot leave ra at that
  function's entry -- and the next step runs; the last pops the frame
  and returns. RISC-V's convention only (the C3): on the Xtensa chips a
  windowed callee's return cannot be caught this way, so the ESP32 and
  the S3 are not done here. **Where the handlers sit**: at the public
  `esp_wifi_*` functions and at the `esp_wifi_internal_*` ones the open
  code calls. `esp_wifi_init`: the open wrapper only prepares the
  libraries (PHY power domain and calibration data, the supplicant's
  callbacks, sleep parameters, coexistence, the NVS keys the libraries
  keep), and all of it goes with the libraries: the handler creates the
  stub's task (xTaskCreatePinnedToCore, its body the libraries' own
  `ppTask` -- a ROM symbol, replaced --, priority 23 as theirs),
  allocates the interrupt (esp_intr_alloc on source 0, its handler the
  libraries' `wDev_ProcessFiq`, replaced) and tells the port. No PHY or
  RF calibration, no coexistence, no NVS read or write and no esp_timer
  of the libraries' ever runs; the application's own nvs_flash_init
  runs as it is, on the flash model. `esp_wifi_set_mode`/`get_mode`
  (station or none), `set_config`/`get_config` (WIFI_IF_STA: the
  structure's bytes kept), `get_mac`/`set_mac`, `esp_wifi_start`/`stop`,
  `connect`/`disconnect`, `deinit` (the interrupt freed, the task
  deleted), `sta_get_ap_info`/`sta_get_rssi` (the configured SSID, the
  port's BSSID, channel and RSSI), `set_ps(WIFI_PS_NONE)`, and
  accepted without effect: storage, protocol, bandwidth, TX power,
  country, inactive time, `esp_wifi_restore`. **Events** are posted by
  the stub's task, as the libraries' task posts them: `esp_wifi_start`
  queues WIFI_EVENT_STA_START in the port, `esp_wifi_connect`
  STA_CONNECTED (ssid, bssid, channel, authmode WPA2-PSK with a
  password and open without, aid 1), `disconnect` STA_DISCONNECTED
  (reason 8, ASSOC_LEAVE), `stop` that if connected and STA_STOP; the
  port raises its interrupt, the replaced ISR acknowledges it and gives
  the task its notification (vTaskGenericNotifyGiveFromISR,
  vPortYieldFromISR), and the task takes each event from the port and
  calls esp_event_post(WIFI_EVENT, ...). Everything after that is
  ESP-IDF's own code, unreplaced: wifi_default.c's handlers register
  the receive callback (`esp_wifi_internal_reg_rxcb`, kept in the
  port) at STA_CONNECTED, esp_netif brings the interface up and -- the
  address being static -- posts IP_EVENT_STA_GOT_IP itself (with DHCP
  its client would run over the link like any traffic);
  `esp_wifi_internal_set_sta_ip` and `_reg_netstack_buf_cb` answer
  ESP_OK. **Timing.** Association takes no time of its own: the event
  is queued by the call and posted when the task next runs, a few
  hundred instructions later -- deterministic, and no device timer is
  armed from a handler's write (the superblock constraint), only the
  interrupt line raised. **Frames** at this boundary are Ethernet II
  (the libraries turn them into 802.11 data frames and back below it):
  `esp_wifi_internal_tx(ifx, buf, len)` (and `_tx_by_ref`) hands the
  port the buffer, which reads it from guest memory and sends it as it
  is (the medium is an Ethernet link: what an access point's wired
  side carries; not padded to 60 bytes -- first written so, corrected
  in the Done paragraph below) at that
  instruction -- stage 3's rule, `Session.accessClock`, the wire time
  at the link's rate; refused with ESP_ERR_WIFI_NOT_CONNECT unless
  connected. Arrivals are open_eth's: the port is `"net": {"wake":
  true}`, the link arms timer 15 at each frame's tick, the port takes
  what is due -- for the station's address, broadcast or multicast,
  while connected; anything else is counted and dropped, as a station
  not associated hears nothing --, queues it (32, then the newest is
  dropped and counted) and raises the interrupt; the task asks the
  port for the head's length, calls the guest's malloc, has the port
  copy the frame there, and calls the registered callback (buffer,
  length, eb = the buffer); lwIP's pbuf owns it until
  `esp_wifi_internal_free_rx_buffer(eb)`, whose handler tail-calls
  free. No FCS, no 802.11 header, no encryption: the password is kept
  and never used. **Symbols**: the handlers' functions and the guest
  functions they call are found in the application's ELF (the machine
  file's `"symbols"`); a stripped image needs each as `0xADDR=HANDLER`
  and the callees in the library's `args.symbols`, and the library
  says which is missing at the first call that needs it. **Refused,
  loudly**: the soft-AP (`set_mode` AP/APSTA/NAN, `WIFI_IF_AP`
  anywhere), scans and their results, promiscuous mode and
  `esp_wifi_80211_tx`, ESP-NOW, power save other than NONE, CSI, FTM,
  WPS, SmartConfig, mesh, and the getters of what was accepted without
  effect: each returns ESP_ERR_NOT_SUPPORTED (ESP_ERR_WIFI_IF for the
  AP interface) after a line on stderr naming the function and what is
  not modelled -- an application that checks sees it at once, one that
  does not is not left waiting for an event that never comes. A
  library function with no handler (there are hundreds) runs as it is,
  against no hardware: not caught. **Snapshots** hold the port (its
  state, both queues, the interrupt line, the link's timer) and the
  guest's memory with the handlers' frames; the handlers have nothing
  else. **The machine**: machines/esp32c3-wifi.json, esp32c3.json with
  the port and the `"hle"` entry; esp32c3.json and esp32c3-openeth.json
  do not change, and a machine without the entry runs nothing of this
  (hle.zig's additions are methods no existing library calls).
  **The firmware**: firmware/esp32c3/wifi (build_esp32c3.sh `wifi`,
  pinned by SHA-256): ESP-IDF's examples/wifi/getting_started/station
  -- nvs_flash_init, the default event loop and station netif,
  esp_wifi_init/set_mode/set_config/start, esp_wifi_connect on
  STA_START, the address on IP_EVENT_STA_GOT_IP -- with openeth's
  address (192.168.7.2, static), TCP echo and UDP pong, so the AN385
  echo client is again its peer and the exchange can be laid beside
  open_eth's; a static address rather than DHCP because that is what
  makes the two comparable (DHCP would need a scripted server and
  would compare with nothing). After the first connection closes it
  asks for a scan, the soft-AP, promiscuous mode, ESP-NOW and modem
  sleep, printing what each returned, then disconnects and stops.
  **The check** `link-wifi` (tests/firmware/link_wifi_check.py,
  gate/io.py), link-openeth's structure: the C3 and the AN385 client
  on an Ethernet link -- the C3's console (started, connected, got ip,
  ready, the echo, the five refusals' results, disconnected, stopped),
  the client's exit, ARP, the ping, the echo both ways on the wire;
  the frames against link-openeth's pair run in the same work
  directory: equal in content and order but for the C3's initial TCP
  sequence number and what follows from it (the two machines have the
  same MAC address); two runs, the other member order and other slices
  byte-identical (link logs, pcap, consoles, clocks, state hashes);
  each member replayed alone; the set cut mid-exchange and restored
  equal to the uncut run; the refusals' lines on stderr. It skips (77)
  only for a missing image, saying which. **Out of scope:** everything
  refused above; 802.11 itself (management frames, beacons, rates,
  retries, RSSI that moves); WPA (no handshake: the link is open
  whatever the configuration says); roaming; several stations on one
  medium as a radio (each station is an Ethernet end); the ESP32 and
  ESP32-S3. **Staging.** (1) this design; (2) the image; (3) hle.zig's
  three methods with unit tests, the port, the handlers, the machine;
  (4) the check; (5) the documents.

  *Done, stage 6's second half (2026-12-11): the ESP Wi-Fi stub, on
  the ESP32-C3.* An unmodified ESP-IDF v5.5.6 station application
  (firmware/esp32c3/wifi; `firmware/build_esp32c3.sh wifi`, flash.bin
  sha256 `c262c113c9e12536428a2dc9ab0e2922e418907a2a0c8bbe56eaa67271d7b00e`
  as first built (`befd0e0c...` after the proofreading, below),
  the same bytes from two build directories) boots on
  machines/esp32c3-wifi.json, starts, connects to its SSID, gets
  192.168.7.2 from esp_netif and answers the AN385 lwIP client over an
  Ethernet link: ARP, a ping, a TCP echo of four lines. **There is no
  QEMU reference**: Espressif's fork has no Wi-Fi device, so none of
  this is compared with QEMU; the machine's trace is its own.
  **What changed.** src/rehost/hle.zig: `call:jump(addr)` (leave to a
  guest address with the registers as set -- a tail call, or with the
  link register at the handler's own entry a call that comes back to
  the hook, `call.ra == call.pc`), `call:io_read` and `call:io_write`
  (a load or store through the bus, devices included).
  plugins/lib/esp_wifi_port.lua, `wifi_port`: the station's state, its
  event and frame queues, the packet port (`"wake"`) and the line, at
  0x60033000 on source 0. plugins/hle/esp_wifi.lua: the handlers, with
  no state of their own (the port's registers and frames on the
  guest's stack hold it, so a snapshot does) -- the design's API, the
  libraries' `ppTask` as the stub's task and `wDev_ProcessFiq` as its
  interrupt handler, created and allocated by the guest's own
  xTaskCreatePinnedToCore and esp_intr_alloc; events through the
  guest's esp_event_post, receive buffers from its malloc.
  machines/esp32c3-wifi.json. Nothing moves for a machine that does not
  ask for it: no existing machine file, model or engine path changed
  (the gate against a reference built before this work, fc5ec40:
  `trace 128 identical, 0 differ (of 128)`, `snapshot runs: 128
  restore exactly, 0 differ`, `esp32c3-hello: the console is the
  fork's, 6326 bytes, two boots`, `esp32c3-kernel: 20000000
  instructions agree with the fingerprint`, `esp32c3-openeth-kernel:
  14000000 instructions agree with the fingerprint`).
  **Different from the design.** Frames are not padded to 60 bytes: no
  end of a ladybug link pads, and open_eth's frames for the same
  exchange are 54 and 58 bytes. The two machines have the same MAC
  address, so the exchange differs from open_eth's only in the C3's TCP
  sequence numbers and checksums. The machine file also sets one eFuse
  word (Found, below).
  **Results.** The pair to 1150 ms of set time, slice 6720 ns: the
  station associates at about 55 ms; the client's two power-on frames
  (2.2 and 2.6 ms) reach a station that is not connected and are
  dropped at the port (counted `unheard`); its ARP retry at 1001.9 ms
  starts the exchange, over by 1005 ms; 9 frames from the C3 (530
  bytes), 11 from the client (614), 20 in the pcap, the 18 of the
  exchange equal to link-openeth's frame for frame after the TCP
  normalisation that check uses. At 1100 ms the application asks for a
  scan, APSTA, promiscuous mode, ESP-NOW and modem sleep: each is
  ESP_ERR_NOT_SUPPORTED with a line on stderr; then it disconnects and
  stops. About 7.5 s of host time a run (Debug).
  **The test.** Unit: hle.zig's `call:jump calls into the guest and
  comes back to the hook; call:io_read and io_write reach a device`,
  lua_plugin.zig's two `wifi_port:` tests (state, commands, events,
  the line and its acknowledgement, the configuration, frames out and
  their statuses, the filter, the queue of 32, a snapshot of each).
  The gate's `link-wifi` (tests/firmware/link_wifi_check.py): the
  pair's consoles, exits and wire; the refusals' lines; the exchange
  against link-openeth's pair; a second run, the other member order
  and slices of 3360 ns, 4999 ns and 1 us byte-identical (link logs,
  pcap, state hashes); each member replayed alone; the set cut three
  times in the exchange and once between the disconnection and the
  stop, restored, equal to the uncut run; the application alone by
  name and, as a stripped image needs, by address (the same console,
  instruction count, state hash and handler calls), one callee left
  out ending the run by name; the machine without the port refused at
  esp_wifi_init. Exit 77 only for a missing image, named.
  **Not done.** The ESP32 and ESP32-S3: their code is windowed
  (CALL8/RETW), where a callee's return does not land on an address a
  hook can stand on with the caller's window intact, so the stub's
  calls into the guest have no form there; it needs a way for a
  handler to run a guest function to its return (an engine feature,
  not this item's). DHCP against a scripted server (the application's
  address is static, to compare with open_eth's; ESP-IDF's client is
  unreplaced code and would run over the port). The soft-AP, scans,
  promiscuous mode, ESP-NOW, modem sleep, CSI, FTM, WPS, SmartConfig,
  mesh: refused aloud. No entry in plugins/lib/manifest.json: the port
  is not hardware an SVD names, so scaffold does not wire it.
  **Found.** (1) With esp_wifi linked, ESP-IDF's start-up
  (`adc2_init_code_calibration`) self-calibrates ADC2 on the SAR ADC
  at 0x60040000 when the eFuse holds no calibration, and spins in
  `read_cal_channel` on the catch-all's zeros. The fork has no SAR ADC
  either, so this is not a divergence; machines/esp32c3-wifi.json says
  "calibrated" in the eFuse (block 2, BLK_VERSION_MAJOR 1) as a
  production chip does. Any ESP-IDF application that pulls in the ADC
  calibration will meet it on machines/esp32c3.json. (2) ESP-IDF's log
  timestamps are not set time: `I (1139)` is printed at 1100.4 ms
  (why was not looked into).
  (3) A handler library's state is outside a snapshot (docs/hle.md
  said so); the stub avoids it, the shipped `libc` library's handlers
  have none worth keeping, but a library that keeps some will restore
  wrongly and nothing says so at `--snapshot`. (4) `ladybug link`'s
  per-member `emu` object has no `hle` list (a single machine's has),
  so the check counts handler calls on the application alone. (5)
  `build_esp32c3.sh wifi` runs `git submodule update` for
  components/esp_wifi/lib, esp_phy/lib and esp_coex/lib in the shared
  ESP-IDF tree under firmware/images/_tools: it adds the blobs there
  for every worktree (it changes no file another target builds from).

  *Proofreading, stage 6's second half (2026-12-11).* No must-fix; what
  the review found and what was done. **Fixed.** (1) `call:io_read` and
  `call:io_write` were attributed to pc 0 (`space.load`/`store`'s
  default): the MMIO log and report, access hooks and watchpoints saw
  the port's accesses from address 0. They now carry the replaced
  function's entry (`call.pc`); hle.zig's test hooks the register and
  checks both. (2) `args.config_size` was unbounded against the
  handlers' scratch on the guest's stack (ppTask's frame, 256 bytes
  below sp in `esp_wifi_connect` and `sta_get_ap_info`). The handlers
  no longer borrow guest memory for it at all: the port's new
  `CFG_WORD` register gives the kept configuration a word at a time;
  `config_size` outside 33..1024 is refused when the library loads;
  ppTask's frame is 64 bytes. (3) docs/hle.md claimed the
  call-and-come-back recipe for ARM, AArch64, MIPS and Xtensa CALL0.
  `call:jump` is a bare set of the pc: the document now says so and
  gives each architecture's rule (Thumb's bit 0 in lr, no change of
  the T bit on A profile, MIPS's t9, the stack on x86, no form for
  windowed Xtensa) and that only RISC-V and one Cortex-M case are
  tested. Not done: interworking in `apiJump`, a refusal where there
  is no form. (4) The Done paragraph's "checks below": the lines are
  now there. (6) A transmission while not connected returns
  ESP_ERR_WIFI_NOT_ASSOC, while not started ESP_ERR_WIFI_NOT_STARTED
  (esp_private/wifi.h), not ESP_ERR_WIFI_NOT_CONNECT. (7) A queued
  frame that cannot be handed over (no callback, malloc NULL) is
  counted by the port (`undelivered`) and gets a line on stderr.
  (8) The port's `RX_MAX` bounds what `RX_ADDR` copies to the length
  the buffer was allocated for; an arrival over 1514 bytes is not a
  frame. (9) The port's commands carry a key (0x57460000 + n): a
  write to CMD without it is logged, counted and ignored; the other
  registers are not guarded, and docs/hle.md says what that leaves.
  (10) `esp_wifi_init` ends the run, by name, when ppTask or
  wDev_ProcessFiq has no handler installed (new `call:handled(addr)`),
  or any of twelve essential functions whose address it can find;
  docs/hle.md says that a stepped handler's `calls` counts its
  re-entries. (11) `esp_wifi_set_mode(WIFI_MODE_NULL)` is refused
  while started and `esp_wifi_start` in that mode returns
  ESP_ERR_WIFI_MODE (the stub's choice: what the libraries do was not
  looked up); the documents say the default MAC is the openeth
  machine's, that the image is built with CONFIG_ESP_TASK_WDT_INIT=n
  and what the application adds to ESP-IDF's station example.
  (5) The application now also asks for the soft-AP's MAC (a sixth
  refusal, ESP_ERR_WIFI_IF), reads back its mode, power save,
  configuration and RSSI, transmits when it has left
  (`esp_wifi_internal_tx` and `_tx_by_ref`) and when it has stopped,
  sets its MAC, tries to start in WIFI_MODE_NULL and calls
  `esp_wifi_deinit` (the three-step handler: esp_intr_free,
  vTaskDelete), each result on its console and in the check. **The
  image changed**: flash.bin is now sha256
  `befd0e0c068d5e98a3a9a1e09c21d61a41566f1b203c7b6a75f9040da9029e4f`
  (again the same bytes from two build directories), pinned in
  build_esp32c3.sh and firmware/MANIFEST.md. `link-wifi` has a fifth
  cut (at the deinitialisation) and a stripped run with ppTask not
  replaced, refused. **Still executed by no test:** receive with the
  guest's malloc returning NULL and a frame with no callback
  registered (the two drop lines), `esp_wifi_internal_tx_by_ref`
  while connected (esp_netif's driver uses `esp_wifi_internal_tx`
  here), `esp_wifi_get_config` before any `set_config`, the queue's
  overrun end to end (the port's unit test has it), a stray CMD write
  from guest code (the unit test has it).
  *The checks after it:* unit (every test passed), fmt, trace
  (128 identical, 0 differ), snapshot (128 restore exactly), library
  (71 passed), hle (19 passed), link-openeth and link-wifi (all
  passed), esp32c3-hello, esp32c3-kernel and esp32c3-openeth-kernel
  (as above): 0 failed, 0 skipped.
  **Found (the proofreader's; not this item's, not fixed).** A single
  machine's `emu --snapshot-at insn=N` then `--restore` on the
  ESP32-C3 is 2 instructions short for N >= 6,000,000: the wifi
  machine to "wifi: ready" retires 6742575 uncut and 6742573, with a
  different state hash, after a cut anywhere from 6M to 6.74M;
  machines/esp32c3-openeth.json to "link up" 6700326 against 6700324.
  Cuts at 3M to 5M are exact. It is not the handlers' doing (the
  openeth machine has none). The cause was not looked into. The
  linked set's cuts (`link-wifi`, `link-openeth`) restore exactly.

  *Design, stage 5 (2026-12-12): IEEE 802.15.4 on the nRF52840 RADIO
  and the radio link.* Written from the sources before any code:
  hal_nordic's nrf_802154 at the revision build_radio.sh pins
  (nrf_802154_trx.c, _trx_ppi.c, _core.c, the open-source service
  layer), nrf_hw_models' NHW_RADIO*.c and BabbleSim's 2G4 phy
  (p2G4_main.c) at build_radio_bsim.sh's pins, the MDK's nrf52840.h
  for offsets and bits. The Product Specification is quoted as
  nrf_hw_models quotes it; it was not fetched.
  **The pair, and why.** `samples/net/sockets/echo_server` (a) and
  `echo_client` (b) with each sample's own `overlay-802154.conf`,
  nothing else changed: IPv6 over 6LoWPAN (IPHC, fragments) over
  Zephyr's 802.15.4 L2 on `ieee802154_nrf5` and nrf_802154 with the
  open-source service layer, serialization off, channel 26, PAN 0xabcd.
  It is the strongest pair that is still Zephyr's own: neighbour
  discovery, then UDP datagrams of random length to port 4242 and back,
  every unicast frame with an ACK request, every transmission behind the
  driver's CSMA-CA -- and it is the pair Zephyr itself runs in BabbleSim
  (tests/bsim/net/sockets/echo_test), so the reference exists (tried
  before this was written: both samples build for `nrf52_bsim` with the
  overlay and exchange 1074 frames in 6 s). The overlay turns TCP off
  ("to avoid heavy traffic"): UDP only; a TCP build would be another
  image and another reference and is left. OpenThread and the
  ieee802154 shell would be weaker (a commissioning state machine, or
  frames typed by hand). The consoles: the server prints `Received and
  replied with N bytes` for each datagram; the client prints nothing
  per datagram at its log level and an error for a datagram lost or
  changed, so the echo is the server's lines, the client's silence, and
  the air.
  **MODE 15 on air.** O-QPSK with DSSS at 250 kb/s: 62.5 k symbols a
  second, 16 us a symbol, four bits a symbol, 32 us a byte, bytes least
  significant bit first. The frame: the SHR -- four preamble bytes of
  zeros (PCNF0.PLEN 32bitZero) and the SFD (register SFD, reset 0xA7),
  160 us -- the PHR (one byte, the PSDU's length with its FCS:
  PCNF0.LFLEN 8 and CRCINC), the PSDU, at most 127 bytes, its last two
  the FCS: the 16-bit ITU-T CRC (CRCCNF.LEN 2, CRCPOLY 0x11021, CRCINIT
  0, as nrf_802154 sets them; CRCCNF.SKIPADDR 2: neither the SFD nor
  the PHR is in it), which the model computes bit by bit as stage 4's
  does. No whitening (PCNF1.WHITEEN clear), no S0 or S1, one address
  byte (BALEN 0), which is the SFD and not BASE/PREFIX. In RAM: the PHR,
  the PSDU without the FCS, and on reception one more byte after it, the
  LQI. MAXLEN is compared with the length less the FCS (NHW_RADIO.c's
  note 10).
  **The model** (plugins/lib/nrf.lua, `radio`; MODE 15 was a plugin
  error). *Times*, nrf_hw_models' NHW_RADIO_timings.c for 15.4, whole
  microseconds (BabbleSim counts in them): TXEN or RXEN to READY 40
  with MODECNF0.RU fast (what the driver sets), 130 without under the
  hardware's TIFS and 129 bare (NHW's own comments doubt the two; no
  firmware here uses them); START to the first bit 1; a receiver's
  events 22 after the air's; TXDISABLE 21, RXDISABLE 0. A transmitter's
  ADDRESS and FRAMESTART are at the SFD's end and END and PHYEND at the
  FCS's, each the chain's 1 us before the air (NHW's arithmetic); a
  receiver's SYNC, ADDRESS and FRAMESTART a chain after the SFD's last
  bit (NHW notes 18 and 22: the part gives SYNC in the preamble and
  FRAMESTART after the PHR; the model follows NHW and says so),
  PAYLOAD at the PSDU's last bit before the FCS, CRCOK or CRCERROR, then
  PHYEND and END at the FCS's. *The bit counter*: BCSTART (the driver's
  ADDRESS_BCSTART; FRAMESTART_BCSTART too) counts from the event,
  BCMATCH is BCC bits of 4 us later, and BCC written while it runs moves
  the match (NHW_RADIO_bitcounter.c; a value already passed gives none)
  -- nrf_802154 filters a frame so, at the frame control field and
  again at the addresses; the bytes are in RAM as they come (stage 4's
  rule). *A reception*: a radio takes a frame when its mode is 15, it
  is in RX on the frame's frequency since no later than 104 us after
  the frame's first bit (NHW: the modem syncs on the last three
  preamble symbols) and the frame's SFD is its SFD register; RXMATCH 0;
  ADDRESS_RSSISTART samples RSSISAMPLE; the LQI byte and EDSAMPLE are
  the level in the hardware's unit, dBm + 93 held to 0..255
  (NHW_RADIO_ED_RSSIOFFS -93; that is the simulated nRF52833's, and
  the nRF52840's is 92: *Proofreading, stage 5*, 1). *CCA*: CCASTART in RXIDLE (anywhere else
  ignored, as NHW); eight symbols, 128 us; CCAIDLE or CCABUSY at its
  end; CCASTOP while it runs gives CCASTOPPED; STOP and DISABLE end it
  with no event. *ED*: EDSTART in RXIDLE, 128 us times EDCNT + 1,
  EDSAMPLE the highest level seen, EDEND; EDSTOP gives EDSTOPPED.
  **What CCA and ED read on this medium.** Energy is frames: a frame
  is on air on its centre frequency from its first preamble bit to its
  last FCS bit, whatever its mode (a BLE frame on 2480 MHz is energy on
  channel 26), at one level for every receiver: `args.rssi`, the RADIO
  model's argument stage 4 gave RSSISAMPLE from (default 50: -50 dBm).
  The 802.15.4 machines say 40: -40 dBm, what Zephyr's bsim test runs
  the pair at (`-at=40` on a 0 dBm transmitter) and above the driver's
  CCA threshold (CCACTRL.CCAEDTHRES 45: -47 dBm on an nRF52840, -48 on
  the reference's nRF52833; at stage 4's -50 no CCA would ever be busy). No frame: nothing (ED 0). A measurement samples
  the medium at its start and every two symbols after it -- four
  samples a CCA, the phy's `scan_period` (NHW_RADIO_utils.c: "let's
  measure 4 times", a model's choice there too; the part integrates) --
  and CCAMODE decides as NHW's CCA_handle_end_response does: Ed, over
  the threshold at any sample; Carrier, a 15.4 frame at any sample, the
  CCA ending at that sample; CarrierAndEd, CarrierOrEd; EdModeTest1
  ending at the first sample over. The last sample is 32 us before the
  end and the link gives a 15.4 frame to the other radios 24 us after
  its first bit (below), so at its end a CCA knows every frame its
  samples could have met: the rule is exact on the link's bookkeeping,
  not an approximation of it. Two things are not BabbleSim's: its CCA
  reports 127 us (the phy's `scan_end = start + duration - 1`), the
  model's is the 128 the standard names; and a BLE frame is given at
  its ADDRESS (stage 4, unchanged), 40 us after its first bit at 1
  Mb/s, so a sample in a BLE frame's first 8 us can miss it (docs).
  **The link** (linkset.zig). Mode 4 beside stage 4's four: 32 us a
  byte, flags: not whitened, one address byte, four preamble bytes; the
  bytes after the header are the SFD, the PHR and the PSDU with its
  FCS. A mode-4 frame leaves as any (the header's tick, the 8 us
  clamp, `late`/`early`) and *arrives 24 us after its first bit*
  (`min_sync_ns`, the soonest the slice allows), not at its ADDRESS 160
  us after it: a receiver must know of the energy long before the SFD,
  for CCA. The model works the frame's own times out from the arrival
  tick (first bit = arrival - 24 us). BLE and Nordic frames arrive
  where they did: no log or pcap of stage 4's moves. **Collisions
  across modes**: stage 4's rule already knows no mode -- two frames
  that overlap in time on one centre frequency corrupt each other at a
  receiver tuned there, whichever came first -- and a 15.4 frame is in
  it from its first bit to its last, so a BLE frame on 2480 MHz and a
  15.4 frame on channel 26 destroy each other (CRCERROR on whichever
  the receiver was taking); frequencies are compared as centre MHz, no
  bandwidth, no capture effect. **The pcap**: two files. `"pcap"` stays
  what it was, LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR and BLE frames only;
  a new link key `"pcap_154"` is a second file,
  LINKTYPE_IEEE802_15_4_WITHFCS (195), each mode-4 frame's PSDU with its
  FCS at its first preamble bit in set time. Two, because a classic
  pcap has one link type and stage 4's file must not move (pcapng would
  hold both and change it). WITHFCS and not TAP (283), because no
  decoder at hand reads TAP to check the TLVs against (scapy 2.8 reads
  195 and its 6LoWPAN); the channel is in the link log's header.
  **Beside the RADIO, what nrf_802154 touches.** *EGU* (new model
  `egu`, on event time; SWI3/EGU3 at 0x40017000): the driver starts
  every ramp-up as RADIO DISABLED -> EGU TRIGGER15 -> RADIO RXEN or
  TXEN, with FORK to PPI's CHG0 DIS so the channel fires once, and
  TIMER0 START from the same EGU event. *PPI*: programmable channels
  and forks, group tasks as tasks (stage 4 has them). *TIMER0*
  (timer_exact): 1 MHz, CC0 with COMPARE0_STOP, SHUTDOWN, CAPTURE3 --
  and **the ACK**: the timer, stopped at 1, starts again from the
  DISABLED event that END_DISABLE gives a received frame, the driver
  writes CC1 = 1 + 192 - 40 - 23 and PPI gives COMPARE1 to TXEN, so the
  ACK's first bit is 22 + 129 + 40 + 1 = 192 us after the frame's last:
  aTurnaroundTime, twelve symbols, exact on NHW's times (EVENT_LAT 23
  in the driver against the chain's 22 is the driver's own microsecond).
  *RNG* through Zephyr's entropy driver (CSMA-CA's backoffs, the
  client's datagram lengths, the sequence numbers), RTC1 the system
  clock; the open-source service layer's timer is a k_timer, its timer
  coordinator and FEM are empty. *Written and stored, nothing behind
  them*: TXPOWER, CCACTRL's correlator fields, DFEMODE and the
  direction-finding registers, the three undocumented registers of
  the driver's errata workaround (0x74c, 0x584, 0x588: written from
  FICR words that read 0xffffffff here, so in fact not written). POWER
  0 then 1 resets the RADIO (stage 4). **Refused, loudly**: MHRMATCHCONF
  or MHRMATCHMAS written non-zero is logged once -- EVENTS_MHRMATCH is
  never raised (nrf_802154 on the nRF52 does not use it, NHW's note 14
  does not model it, and its timing is in a document not fetched); CCA
  or ED in a mode other than 15 is a plugin error, as an unmodelled
  MODE is (ignored and logged under a fuzz input); CCM and AAR stay
  storage (802.15.4 security: a frame that asks for it is not
  encrypted; the samples use none); Nrf_250Kbit and the Coded PHY stay
  errors.
  **Firmware.** build_radio.sh's `echo_server_154` and
  `echo_client_154` (the samples' directory and `-DEXTRA_CONF_FILE=
  overlay-802154.conf`), SHA-256 pinned here and in the script and
  checked by the gate. Machines tests/firmware/link/nrf52840-154-{a,b}
  .json: stage 4's plus EGU3, the RADIO's `rssi` 40, and FICR DEVICEID
  words such that the extended address is the reference device's.
  **The reference.** build_radio_bsim.sh takes sets (`beacon hr hrtifs
  echo154`; the first three as before) and for `echo154` runs the two
  nrf52_bsim builds under the 2G4 phy with `-argschannel -at=40` for 6
  s, keeping each device's Tx dump and its CCA dump
  (radio-bsim/echo154.d{0,1}.{Tx,CCA}.csv, committed). What can agree,
  said before measuring: **exact** -- every ACK's first bit 192 us
  after the last bit of the frame it acknowledges, in the reference and
  here (12288 ticks); every frame's time on air 32 us times (6 + PHR);
  every FCS by the check's own CRC, over the reference's frames too;
  an ACK's bytes given the frame it answers; the frame after a CCA 41
  us after the CCA's end. **By content, not by time**: the frames
  themselves. The devices' random numbers are not the reference's
  (nrf52_bsim's RNG is BabbleSim's generator, the machine's is
  xorshift32) and they choose the datagram lengths, the first sequence
  numbers and every backoff, and a processor takes no time there; so
  the sequence compared is the kinds -- neighbour solicitation and
  advertisement, router solicitation, each datagram and its echo, the
  ACKs -- with their addressing, IPHC and UDP headers field for field
  and the payload a prefix of the sample's text, lengths and sequence
  numbers masked. No tolerance in microseconds is asserted anywhere
  but one that is a derived bound (if one is needed it is derived
  where it is asserted).
  **The check**, its own: `link-154` (tests/firmware/link_154_check.py,
  gate/io.py; link-radio stays under its time): the pair's consoles;
  the air from the link logs and the pcap decoded by the file's own
  802.15.4, 6LoWPAN and UDP (RFC 4944, 6282) -- every datagram echoed
  byte for byte, every ACK request acknowledged 192 us after, every
  data frame after an idle CCA; the reference; a jammer (a scripted
  peer's BLE-mode and 15.4-mode frames over the client's: no echo
  while it jams, retransmissions, CRC errors) and a CCA-busy case (the
  peer holds a long frame on channel 26: the client's CCA is busy, it
  backs off and sends after); `late` and `early` 0; two runs, member
  order and slices identical; each member replayed; cuts restored with
  the end snapshot equal to the uncut run's byte for byte; a scaffolded
  nRF52840 machine running the server. Unit tests in lua_plugin.zig
  (a known 802.15.4 frame's bits and FCS, the ACK's 192 us through EGU,
  TIMER and PPI, CCA idle and busy against a frame on air, ED,
  FRAMESTART and BCMATCH order with BCC moved, a collision across
  modes, a snapshot mid-frame) and linkset.zig (mode 4's arrival, the
  second pcap). **Out of scope:** TCP, security (CCM), OpenThread,
  enhanced ACKs and CSL beyond what the samples send, antenna
  diversity, FEM, coexistence, the nRF53's radio, energy by distance or
  bandwidth, MHRMATCH. **Staging**, each its own commit: this design;
  the model with EGU and its unit tests; the link's mode 4 and second
  pcap; images, machines and reference; the check; docs.
  *Done (2026-12-12): stage 5.* Zephyr 3.7.1's echo_server and
  echo_client, built unchanged with their own overlay-802154.conf, talk
  over the radio link on two nRF52840 machines: neighbour discovery,
  then UDP datagrams of the sample's text to port 4242 and each one
  back, fragmented by 6LoWPAN, every unicast frame acknowledged by the
  driver's TIMER-PPI-EGU chain with its first bit 192.000 us after the
  frame's last (12288 ticks, every one of the 124 in the gate's second).
  **What was built.** nrf.lua's `radio` in MODE 15 as the design has it
  (the SFD, FRAMESTART and SYNC, BCMATCH on a BCC that moves, the LQI,
  CCASTART/CCASTOP by CCAMODE and threshold, EDSTART/EDSTOP, their
  shortcuts, POWER); a new model `egu`; the link's mode 4 (32 us a byte,
  arrival 24 us after the first bit) and `"pcap_154"`; six unit tests in
  lua_plugin.zig (a known frame's bits and FCS; a reception with a
  snapshot in the middle; the acknowledgement's 192 us through the EGU,
  TIMER0 and the PPI; CCA and ED against frames on air; collisions
  across modes in five orders; the clock's delay) and one in
  linkset.zig; the images, pinned here and in build_radio.sh (two builds
  in different directories give the same bytes): echo_server_154.elf
  d2ee11b6eddfe54bc9563d495afd3cab6654d0690d17e555f44825395ab29354,
  echo_client_154.elf
  0fde96e262ccac290b3d3359992cd77cdf306945e5df3e83c1d143593aae3a65; the
  machines tests/firmware/link/nrf52840-154-{a,b}.json; the reference,
  four CSVs of one second (100 KB; `build_radio_bsim.sh echo154`
  regenerates them); the gate's `link-154` (85 assertions as handed in
  -- the 62 first written here was a miscount -- and 118 after
  *Proofreading, stage 5*; 75 to 80 s on the ReleaseFast build, which
  the gate gives it: the Debug build takes
  minutes a second of traffic); docs/link.md and docs/model-library.md.
  **Where it is not the design**, each found by running it.
  (1) *One capture a link, not two.* A link's snapshot holds one
  capture's position; a second file beside the first would have changed
  the LBLINK format for every link kind. `"pcap_154"` is chosen in place
  of `"pcap"`, and both on one link are refused ("a link writes one
  capture"). Stage 4's files do not move.
  (2) *"The frame after a CCA 41 us after the CCA's end" is not a fact
  of this pair, and the air cannot show it.* Zephyr 3.7.1's L2 does
  CSMA-CA in software on this driver: `cca()` is a CCA of its own
  (SHORTS RXREADY_CCASTART and CCABUSY_DISABLE only), and after CCAIDLE
  the driver's code stops it, disables, and enables the transmitter --
  39.5 to 53.9 us of instructions on this machine before TXEN (by the
  RADIOs' logs, per frame: a 40.3 to 50.3 over 71 frames, b 39.5 to 53.9
  over 71), so the first bit is 80.5 to 94.9 us after the assessment,
  not 41. In BabbleSim the same code takes
  no time and every frame is 168 us after its assessment began (128 - 1
  + 41: its phy ends a scan a microsecond early, as the design noted).
  So the reference's frame-after-CCA time is checked on the reference
  only (171 frames, every one), the model's 128 us, its samples and the
  CCAIDLE_TXEN shortcut's 41 us are in the unit tests, and the pair is
  held to what follows for any software: against a peer that holds the
  channel, no member's frame begins from 73 us + D after the peer's
  first bit to 169 us after its last (D bounded the driver's time at
  300: fitted, and said so in the check; the 73 and the 169 are
  derived). The design's "every data frame after an idle CCA" was not
  asserted from the air for the same reason. (*Proofreading, stage 5*,
  6 and 7: the RADIOs log their assessments now, both are asserted, and
  the bound is the standard's.)
  (3) *The reference's acknowledgement is 191 us after the frame, not
  192.* NHW_RADIO.c's Rx_handle_end_response takes a reception to end
  at the phy's `end_time`, the last microsecond the frame is on air
  (inclusive), and the same 22 + 129 + 40 + 1 follow; the model counts
  from the frame's end and gives the standard's 192. The check asserts
  each: 191 for every one of the reference's 156, 192 to the tick for
  every one of ours. Exact too: each reference packet (6 + PHR) * 32
  us on air; the check's FCS right for all 327; the acknowledgement of
  a sequence number the same five bytes in both (62 numbers).
  (4) *Content.* With the reference devices' addresses in FICR, each
  device's multicast frames before its first datagram (MLD reports,
  duplicate address detection, router solicitation, the neighbour
  solicitations: 7 and 8 frames) are the reference's in the same order,
  byte for byte but the sequence number and the FCS over it, and the
  neighbour discovery to the other's address the same set; the
  datagrams keep one rule in both (the text from its beginning, the UDP
  checksum, the same bytes back). Times of those frames, datagram
  lengths and sequence numbers are the two RNGs' and are not compared.
  (5) *No retransmissions to show.* The design expected a jammed frame
  to be sent again. Zephyr 3.7.1's L2 gives a frame up when its
  acknowledgement does not come (on this driver the send returns the
  error), and nothing above it retries before the client's own 10 s
  timeout: the jam case is one frame overlapped (a BLE-mode frame in one
  run, an 802.15.4 one in another), no acknowledgement, silence, and at
  10.011 s after it "Data packet not received" and the echo again. The
  same thing happens unprovoked with stage 4's RNG seed in machine b:
  the two stacks' boot exchanges collide at 154 ms (each assessed the
  channel before the other began: with CSMA-CA in software the blind
  time is the driver's 80 to 95 us) and the echo begins at 10.15 s.
  Machine
  b's seed is another (0x0badf00e) so that the gate's second has an
  echo in it; with it there is still one collision at 156 ms (two
  neighbour discovery frames, 64 us apart, neither acknowledged; the
  exchange goes on 4.6 ms later) and the check counts it.
  (6) *Energy detection is unit-tested only*: neither sample starts one
  (EDSTART is OpenThread's and the shell's scan).
  **Findings in the models this stage did not set out to change.**
  (a) *The clock's HFCLKSTARTED was at once, and nrf_802154 cannot
  live with that*: it requests the clock inside a critical section and
  takes "ready" from the interrupt after it; with the event inside the
  request's own instruction the driver's state machine initialises the
  receiver twice, a ramp-up PPI channel stays enabled and the client
  asserts in the driver (`wait_until_radio_is_disabled`). The `clock`
  model has `args.hfclk_delay` (instructions; the 802.15.4 machines say
  23040, 0.36 ms at 64 MHz), absent by default: every other machine's
  clock, state and snapshot are what they were. scaffold does not set
  it; the server ran on the scaffolded machine without it (the gate's
  case), the client is the one that needs it -- a default for the nRF52
  family would move stage 4's traces and is left for a decision.
  (b) *timer_exact's SHUTDOWN kept the count* (it was STOP). It is a
  stop and a clear (NHW_TIMER.c); nrf_802154 restarts TIMER0 after a
  SHUTDOWN expecting 0, and with the old count the acknowledgement's
  compare never came. Zephyr's BLE controller does not use the task
  (link-radio's times did not move).
  (c) *POWER off and on forgot the frames on air* (the list is the
  RADIO's memory of the medium, and the driver power-cycles the RADIO
  when it enables its transceiver -- nrf_802154_trx_enable, not every
  operation -- a frame's energy still there): it is kept across
  the reset.
  (d) *A frame alone on air may still go unanswered*: on the scaffolded
  machine (another address, other times) the server's first neighbour
  solicitation arrives while the client is assessing the channel for a
  frame of its own, and gets no acknowledgement -- right for a radio
  that is not in RX. The check's rule is "an acknowledgement, if there
  is one, is 192 us after, and none for a frame that overlapped
  another"; the plain pair is held to none unanswered, the scaffolded
  one to two. (Counts fitted to the seed; *Proofreading, stage 5*, 6,
  has the rule that replaced them.)
  (e) *The model library has the EGUs now* (`nrf52.egu`, EGU0-5):
  every scaffolded nRF52 machine gets six more peripherals. Nothing
  reads them but an 802.15.4 image.
  (f) The older unit test of an unmodelled MODE used 15; it uses 5
  (Ble_LR125Kbit) now.
  **Not done:** TCP (the overlay turns it off); MHRMATCH (logged once
  if configured); CCA's correlator thresholds; the slow ramp-up's times
  in 802.15.4 against anything (no firmware here uses them); two
  captures at once; a default HFCLK delay for scaffolded machines.
  *Proofreading, stage 5 (2026-12-12).* Fourteen findings on caf3907;
  the sources looked up again, not remembered (hal_nordic's
  nrf_802154_nrfx_addons.h and nrf_802154_trx.c, nrf_hw_models'
  NHW_RADIO.c and NHW_config.h, at the pins). The ELFs and the
  reference's CSVs did not change. Three unit tests more in
  lua_plugin.zig (nine for the stage) and one extended in linkset.zig.
  1 *The level was the nRF52833's.* EDSAMPLE, the LQI and CCAEDTHRES
  were dBm + 93, NHW's ED_RSSIOFFS for the board BabbleSim simulates;
  firmware built for an nRF52840 converts with 92 (the header's `#if`
  gives 93 to the 52833 and the 5340 only). 92 now, `args.ed_rssioffs`
  for another part; -40 dBm reads 52, and the driver's CCAEDTHRES 45 is
  -47 dBm. No level is compared with the reference, and the check says
  the reference is a 52833. Unit tests: 52 where 53 was, and both
  scales side by side (the level, and a threshold that is busy on one
  and idle on the other).
  2 *A reset while the crystal started left the start pending*: the
  reset cleared the model's timer and not `hf_due`, so the next
  HFCLKSTART saw one under way and HFCLKSTARTED never came. Reset
  clears it; the unit test failed first.
  3 *A scripted peer's 802.15.4 frame with flags 0 was never received*:
  the model and linkset.zig's syncNs read 0 as BLE's lengths (four
  address bytes), 160 us short. 0 is the mode's own -- for mode 4 the
  SFD and four bytes of preamble -- in xd.pull, rd_air and syncNs;
  docs/link.md's flags row says it; unit tests in both files.
  4 *CCASTART and EDSTART outside RxIdle* are ignored as before (NHW
  warns "It will be ignored. Expect problems") and logged once now.
  5 *POWER off and on dropped a frame the link had given whose SFD was
  still to come* (the energy was kept, the reception lost): those queue
  entries stay. Unit test: a frame given at 24 us, POWER cycled at 30,
  RX again in time, taken.
  6, 7, 9 *The check held the assessments to counts and a bound fitted
  to this seed.* The RADIO model logs, when its machine file asks
  (`args.log`), every assessment's start, end and answer, every TXEN,
  and every 802.15.4 frame that came with whether its SFD was taken;
  the check runs the pair on copies of the machine files that ask, shows
  that run's arrivals, pcap, consoles, clocks and register hashes are
  the plain run's, and asserts against the air, in the echo, both jam runs, hold,
  address and the scaffolded pair: every assessment 128 us to the tick
  and busy exactly when one of its samples (0, 32, 64, 96 us) is inside
  another end's frame heard over the threshold (145 in the plain
  second: 3 busy; 230 in the long jam run); every frame's first bit 41
  us after a TXEN and no TXEN without its frame; every frame that is
  not an acknowledgement after an idle assessment of its sender, one
  each, within aTurnaroundTime, 192 us, of its end -- the standard's
  bound in place of the fitted 300 (the driver's code takes 39.5 to
  53.9 us of the 151 left after the ramp-up); a frame alone on air
  without its acknowledgement only where the receiver's log says it
  missed the SFD or began an assessment of its own before the frame
  ended. No count of unanswered frames is asserted any more: the plain
  pair has none, the scaffolded pair one, and that one is the second
  kind -- the receiver took the SFD and began an assessment 312 us
  after the frame's first bit: nrf_802154 gives a reception up for the
  L2's cca() while its `psdu_being_received` is not yet set, which an
  interrupt of the reception does. `hold` is two statements now: the two
  assessments with a sample in the peer's frame are busy (by the logs),
  and on air no member's frame begins from 224 us after its first bit
  (32 + 192) to 169 after its last. "None of the overlapped frames is
  acknowledged", true by how the list was made, is gone; the
  acknowledgement rule itself covers it. Three mutations of the model
  each fail the check: an assessment of 129 us, POWER forgetting the
  air, an assessment that does not see a frame already under way.
  *Found by it:* the scaffolded machine's RADIO has no `args.rssi` and
  hears at the default -50 dBm, under the driver's -47: none of the
  server's assessments there can be busy (its one in a frame of the
  client's is idle, and the two collide). The check says so and holds
  the machine to it; a default over the 802.15.4 driver's threshold
  would change stage 4's RSSISAMPLE and is the same decision as the
  HFCLK delay's.
  8 *No frame with a right FCS was ever refused.* `address`: the peer
  sends three data frames that ask for an acknowledgement, each alone
  on air -- to an extended address nobody has (both members take its
  SFD, by their logs; no acknowledgement), to b's address in PAN 0x1234
  (b takes it; none), and to a's address in their PAN: a's
  acknowledgement with the sequence number, 192.000 us after the
  frame's last bit.
  10 *A receiver's FRAMESTART.* The header comment said the PHR's end
  and the code the SFD's. The code stays -- with ADDRESS, as NHW has it
  (its note 22 says the part's is at the PHR's end): nrf_802154 starts
  the bit counter from ADDRESS, so nothing here tells them apart, and
  what FRAMESTART_BCSTART would count from on the part is not
  established. The comment and the documents say which, under what the
  model leaves out.
  11 The comments said the driver power-cycles the RADIO before every
  operation; it does in nrf_802154_trx_enable and _disable. Corrected
  in nrf.lua, lua_plugin.zig and (c) above.
  12 The Done paragraph's count of assertions was wrong; corrected
  there, with the range of the driver's time where it said 44 and 85.
  13 *nrf52.egu gives six EGUs to every nRF52*; the 52805, 52810 and
  52811 have two. The manifest's entries are a family's; the entry and
  docs/model-library.md say so. Not split: the manifest keys an entry
  by family, and a part there is a change to the library's matching.
  14 *CCACTRL's threshold is the one CCASTART read* (NHW puts it in its
  request to the medium; the mode it reads again at the end, and so
  does the model since the second proofreading), and a CCAMODE over 4 is a plugin error where
  it was taken for energy detection (NHW: "not yet implemented"). Unit
  tests: CarrierAndEd, CarrierOrEd and EdModeTest1 over both kinds of
  frame and both sides of the threshold, ED on a BLE frame's energy,
  the threshold raised mid-assessment, mode 5 refused.
  *Proofreading, stage 5, the second round (2026-12-12).* Eleven
  findings on caf3907..8ef4b04. Nothing of stage 4 moved: the model's
  changes are a log line's place, a newline, and CCAMODE's reading in
  802.15.4; link-radio, the traces and the snapshots are as they were.
  1 *"Missed" was the model's word.* A model that dropped an SFD while
  in RX and logged it missed passed. The check takes the word only
  where the member's own log and frames show it could not take the
  frame between 104 us after its first bit and its SFD: an assessment
  (from the ramp-up before it: the driver assesses by RXEN with
  RXREADY_CCASTART), its own transmission (TXEN to 40 us after the
  frame), the reception of a frame whose SFD it had taken, or nothing
  done yet. And for every SFD in the logs, not only the frames that
  wanted an acknowledgement, so the rule is exercised: 5 missed in the
  plain second, 6 and 7 in the jam runs, each explained. The
  proofreader's mutant (one SFD dropped in RX, logged missed) fails.
  2 *"Gave the reception up" had no bound.* It is the first assessment
  in the frame, and within 469 us of the first bit: BCMATCH (whose
  handler marks the PSDU as being received, after which nrf_802154
  refuses the request) is 160 + 96 + 22 us in, the assessment a 40 us
  ramp-up after RXEN, and the driver's code between -- which nothing
  derives -- is given aTurnaroundTime's 151 us, the one bound on the
  driver's code the check has. The scaffolded pair's case is at 312.3.
  3 *A BLE frame's first 17.4 us are not energy.* The link gives a
  frame that is not 802.15.4 at its address, and the model has it a
  receive chain later (49.4 us after the first bit at 1 Mb/s); an
  assessment's last sample is 32 us before its end. Not fixed in the
  model: energy from the first bit wants the link to give BLE frames
  earlier, which moves every arrival of stage 4's link logs. It is
  under "Not modelled" in docs/link.md and nrf.lua, held by a unit test
  (the last sample 2 and 16 us into a BLE frame: idle; 26: busy), and
  the check's rule is "a sample inside a frame the radio has by the
  assessment's end".
  4 *"The logging run is the plain run" compared register hashes, not
  RAM.* The assertion, the check's head and item 6 above say so. Not
  compared: two machine files' snapshots are not comparable byte for
  byte, and nothing here reads RAM out of a link snapshot.
  5 The clock test's `nextDeadline().?` panicked on the unfixed code;
  it is an expectEqual on the optional.
  6 *CCAMODE is read at the end*, as NHW_RADIO.c's
  CCA_handle_end_response reads it; the threshold stays CCASTART's.
  Where an assessment ends early is still what CCASTART saw (NHW's
  request). Unit test: begun as Ed over a BLE frame, made CarrierMode
  while it runs: idle.
  7 The check compared the level with `>`; the model and the phy use
  `>=`. 8 An enable by the DISABLED_TXEN shortcut is logged as a TXEN
  (the line is in the enable now; unit test). 9 A TXEN in a run's last
  41 us is not held to a frame. 10 The flags-0 unit test asserts the
  ADDRESS tick, not only a log line. 11 A stray newline in rd_refuse's
  log line; the times in this text; the 52832 out of the offset's
  comment (it has no 802.15.4).
  **The gate** (--only, Debug and ReleaseFast of this code, the
  reference a ReleaseFast build of the base): unit every test passed;
  fmt; corpus 128 of 128; trace 128 identical, 0 differ; snapshot 128
  restore exactly; tracejoin 156 identical; library 71 passed; python
  175 passed; io 7 of 7; fuzz-bus 23 of 23; link-uart, link-snap,
  link-peer, link-radio (347 s) and link-154 (79 s) all passed; 0
  failed, 0 skipped -- as handed in at caf3907, and the same again
  after the proofreading. After its second round, --only unit, fmt,
  library, link-radio, link-154, trace, snapshot, python: every test;
  71 passed; link-radio (362 s) and link-154 (83 s, 124 assertions)
  all passed; 128 identical; 128 restore exactly; 175 passed; 0 failed,
  0 skipped.

- **FT-13. Symbolic execution on the IR** (L). "Which input passes this
  check", and the multi-block MMIO waits inference cannot explain.
  M10f chose IR inference over it on purpose, so this is new: values
  that carry expressions, path constraints, an SMT export; taint,
  `--cmplog` and triage's constant evaluator are the start. Reference:
  every solved input replayed concretely reaches its target; angr on
  the P2IM and Fuzzware corpus for coverage.

  *Stage 2's merge gate (2026-12-11, 14fd873).* unit, fmt, corpus,
  trace, trace-opt1, trace-defer (127 identical each), snapshot (127
  restore exactly), agent 17, mcp 28, fork 15, python 170, ci, link-uart,
  link-eth, link-can, link-snap, link-peer: 0 failed, 0 skipped, against
  a reference built from 0d1d0cd (no single-machine trace moved). The
  full gate runs once FT-13 S5 and FT-7's families are merged beside it.

  *Design (2026-12-10, for review).* No code until it is reviewed.
  **The questions.** (1) Which input takes this branch the other way,
  or reaches this address -- where cmplog's input-to-state cannot (a
  checksum, arithmetic on the input): `ladybug emu IMG --restore SNAP
  --sym SRC... (--sym-flip ADDR[#N] | --sym-target ADDR) --solve OUT`,
  SRC in `--taint`'s words (`console`, `fuzz`, `fuzz:STREAM` for FT-5's
  records, `mmio:ADDR[+LEN]`, `mem:ADDR+LEN`); OUT gets an input file
  per answer and `ladybug.solve/1`: per query its pc and occurrence,
  `sat`/`unsat`/`unknown`/`timeout`/`no-solver`, the bytes changed, the
  pins (below) and the replay's verdict. MCP `solve {sources,
  flip|target, max_insns, timeout_ms}`, moving the machine as
  `dataflow` does. (2) The multi-block MMIO waits: for a site
  mmio_infer leaves at `fuzz`, a window from the read to its function's
  return (or N blocks), the read a variable; the bits the window's
  conditions depend on give `bitextract`/`masked`, equalities with
  constants `set` (Fuzzware's rule): `emu --sym-mmio --mmio-models-out
  F`, models marked `"by": "sym"`. (3) The fuzzer: an entry stalled for
  N executions run concolically, its unflipped branches solved into
  seeds (`fuzz --solve-stalled N`), each variable naming its FT-5
  stream and offset so an answer rewrites only its own record.

  **Concolic, from a snapshot, along the concrete path** -- recommended
  over full symbolic. The concrete run is today's exact interpreter
  (taint's form), so what the expressions do not cover -- devices,
  models, interrupts, the MMU, helpers, FP -- runs with its real
  values, and the expressions are a shadow whose errors the replay
  catches. One path per run: no forked machine state, no second
  executor of the devices (what M10f declined to build). A snapshot
  (its file holds the fuzz and console input positions) starts past
  the boot, where the fuzzer starts. The search is SAGE's
  generational one: each branch of a run negated under its prefix,
  each answer a new concrete run. Full symbolic (angr's way, every
  path over symbolic devices) is not planned.

  **The symbolic state.** src/ir/sym.zig, beside taint.zig and shaped
  like it: `Env.sym: ?*sym.Tracker`, called by the lifted interpreter
  where it calls `env.taint`. Expressions: a hash-consed DAG in one
  arena per run (op, width, children or a constant); id 0 is
  "concrete". Variables: a source byte (`fuzz[17]`, `fuzz:i2c0[3]`,
  `console[2]`) or an MMIO read (its width; pc, address, occurrence).
  Shadows per temp, per CPU-state byte (as `stateLoad`/`stateStore`)
  and per guest-memory byte in a sparse page map (a 32-bit store puts
  four extracts, a load concatenates, consecutive extracts of one node
  fold back). Addresses stay concrete: a symbolic address or computed
  jump target is *pinned* (`expr == value` added, so answers keep it,
  and reported). Symbolic addresses (arrays, or `ite` over a ROM
  table): later or never (question 3).

  **Expressions from the IR** (op.zig's list; i32/i64 are 32/64-bit
  vectors, QF_BV). Direct: `mov`, `add`, `sub`, `mul`, `neg`, the six
  bitwise ops, `deposit`, `extract`, `sextract`, every extension and
  `extrl`/`extrh`, `add2`/`sub2`/`mulu2`/`muls2` at double width,
  `bswap*` and `rbit` as concatenated extracts, `setcond`/`movcond` as
  `ite`. With the IR's defined edges spelled out, since SMT's differ:
  shifts and rotates by the count modulo the width, `divs`/`divu`/
  `rems`/`remu` by zero and INT_MIN/-1 as `ite`s, the saturating ops
  and their flag as `ite`s, `clz`/`ctz`/`ctpop` as `ite` chains. NZCV
  are globals the lifters compute with these ops. Pinned, result
  concrete: FP (softfloat's ARM rules are not SMT's FP theory), `v128`,
  and `call` -- a helper (special registers, CP15, CSRs, Xtensa
  windows, much of x86) pins its symbolic arguments; one flagged
  `reads_globals` while globals hold expressions is reported, not
  pinned (replay is the check). Path constraints: each `brcond` whose
  condition has an expression, as (pc, occurrence, expr, taken). Past
  a node cap an expression is pinned.

  **SMT-LIB2 and the solver.** A query is a QF_BV script: a
  `declare-const` per variable, shared nodes as `define-fun`s, the
  prefix's constraints and pins, the negated branch, `check-sat`,
  `get-value`. The solver is an external process, never linked:
  `--solver CMD` or `$LADYBUG_SMT`, else the first of `z3 -in`,
  `bitwuzla`, `cvc5 --lang smt2 --incremental` on the PATH; one process
  per run, `push`/`pop` per query, a timeout per query enforced by a
  kill. Without one, a query over at most 16 variable bits is answered
  in-tree by enumeration over the evaluator below (most byte and
  half-word checks); the rest are written as `.smt2` files, `no-solver`.
  Here: z3 4.13.0 at ~/.local/bin/z3; no bitwuzla, no cvc5; no z3
  binding in .venv (none needed).

  **Limits.** Path explosion: one path per run, `--sym-max-queries`
  per command. Loops: a branch's occurrences past K (default 8) are
  recorded but not offered for flipping (KLEE's loop bound); an
  input-sized loop is the known weak spot. Timeouts per query and per
  command. **The cost when off: none.** `Env.sym` is null on a normal
  run; its tests sit only in the lifted interpreter beside `env.taint`'s,
  and the engine's exact-form condition (engine.zig's `.insns =`) gains
  `env.sym != null`. opt.zig, fast.zig and both JITs are not touched;
  the gate's benchmark, optcheck and jitcheck show it.

  **References and checks.** Unit tests, no solver: every op's
  expression, under sym.zig's own evaluator with random and edge
  operands at both widths, equals `interp.evalScalar`; the SMT printer
  against golden scripts. The replay, for every answer: re-run
  concretely from the same snapshot (`emu --input`), it must reach the
  target or take the flipped side; a miss names the first branch whose
  outcome differs from the prediction, and is a bug (the concrete run
  is the truth, as QEMU is for traces). Images: a test program per
  architecture with checks cmplog cannot pass (a CRC-8 over four bytes,
  `a*3+b == K`, a length-prefixed record); Fuzzware's p2im-unittests
  (46 images, 66 test cases whose targets groundtruth.csv names, in
  firmware/images/fuzzware): solved and replayed per case; the P2IM and
  uEmu apps: coverage in a fixed budget, fuzzing with and without
  `--solve-stalled`. For S4, Fuzzware's angr-based models of the same
  sites (its Docker image from a pinned release; not built here): kind
  and mask per site. angr 9.2.111 is in ~/.local's python3.11/3.12
  site-packages, but the host has only Python 3.14: it does not run; a
  hash-pinned `uv venv -p 3.12` would.

  **Stages**, each committed and gated on its own. S1: sym.zig's
  expressions, evaluator, SMT printer and their unit tests; no engine
  change. S2, the smallest useful thing: the tracker, sources `fuzz`,
  `console` and `mem`, `--sym-flip` from a snapshot, the solver
  process and the enumeration fallback, the replay, the test
  programs, a gate check `sym`. S3: `--sym-target` by generational
  search, the loop bound, MCP `solve`, the p2im-unittests run. S4:
  `--sym-mmio` and the Fuzzware model comparison. S5: `fuzz
  --solve-stalled` with FT-5's streams. Not planned: symbolic
  addresses, FP and vector terms.

  **Risks and open questions for the user.** (1) The solver, above
  all: S2's gate check needs one or skips, and a skip fails the gate.
  Proposed: z3 4.13.0 as a listed prerequisite (as unpack's venv is),
  the build never needing it; or the gate checks only what enumeration
  answers. (2) "angr for coverage": Fuzzware's models plus a pinned
  angr venv, or also angr exploring p2im-unittests as a second
  reference (slow, its own tier)? (3) Symbolic addresses: never, or
  bounded ROM tables later? (4) One `Env.analysis` pointer for taint,
  cmplog and sym (one test in the interpreter) or three? (5) S2's
  architectures: proposed M profile, RISC-V and MIPS checked, the rest
  best-effort (x86 and Xtensa lean on helpers, so on pins). (6) Is S5
  in FT-13 or later?

  *The user's decisions on the design (2026-12-10):* both solver paths
  in the gate -- the in-tree enumeration always, and z3 cases as a
  separate check that requires z3 (a missing z3 skips, which fails the
  gate); the angr reference decided later -- S1-S2 are checked against
  Fuzzware's own targets, and angr (which needs Python 3.11/3.12, not
  this host's 3.14) is revisited before the coverage stage. The other
  open questions take the design's recommendations.

  *The user's decision on angr (2026-12-11):* not used. No angr
  reference, for S4's models or for S5's coverage: S5 is measured
  against the fuzzer without `--solve-stalled` and against Fuzzware's
  published targets only.

  *Details decided in S1-S2 (2026-12-10).* `occurrence` counts every
  run of the `brcond` at that pc, symbolic or not, so `ADDR#N` names
  the same execution in the run and in its replay. A shadow is kept
  with the value it computes under the run's own input (`cur`); a
  shadow whose `cur` disagrees with the concrete value (a register or
  memory written behind the IR's back: a helper, an exception's
  stacking) is dropped and counted (`stale`), so the expressions can
  lag the machine but never contradict it. Memory the tracker shadows
  is what the space resolves to anything but MMIO (an unresolved
  address counts as memory); a non-RAM read is a source only if the
  run asked for it. One solver process per query, through a file
  (`DIR/query-N.smt2`, kept) and a kill at `--sym-timeout`; `push`/`pop`
  in one process is S3's, where queries come many per run. The flipped
  branch's query carries only the path constraints that share a
  variable with it (KLEE's independence), and an answer is checked
  under sym.zig's evaluator before it is used. The enumeration counts
  the bits a query *demands* (a backwards pass: an extract, a constant
  mask or shift narrows them, carries widen them only upward), not the
  variables' widths: a 32-bit status register tested for one bit is one
  bit, which is what makes the P2IM polls answerable in-tree. The
  replay runs in-process from the run's start, captured in memory
  (`Session.capture`), with the console muted; the checks replay again
  in a fresh process. `--sym` refuses a typed input (FT-5's streams:
  S5), live or logged console input, `--schedule threads` and the
  taint options. Exit 5 is `emu --sym-flip`'s "not answered" (json.md).
  The tracker's own tests sit in interp.zig beside taint's. The hooks
  are compiled only into a `with_sym` instance of the interpreter that
  `run` picks per block; `exec`, the compact form's fallback, is the
  sym-free instance, so no other run executes a sym check.

  *Done (2026-12-10): S1 and S2.* src/ir/sym.zig: the hash-consed
  expressions, their evaluator (every scalar op against
  `interp.evalScalar`, the double-width ones against
  `interp.evalDouble`, edge and random operands at both widths), the
  demanded-bits pass (a property test: no undemanded bit changes a
  root), the enumeration, the SMT-LIB2 writer (a golden script) and
  reply parser; the tracker (`Env.sym`, 19 hooks in the lifted
  interpreter, tests in interp.zig: an input byte through memory and
  arithmetic to a branch that flips; a register written behind the
  IR's back drops its expression). src/analysis/solve.zig: sources
  `fuzz`, `console`, `mem:ADDR+LEN`, `--sym-flip ADDR[#N]`, the solver
  choice (`--solver CMD|none`, `$LADYBUG_SMT`, z3/bitwuzla/cvc5 on the
  PATH, then the enumeration), the replay and `ladybug.solve/1`
  (docs/json.md, docs/cli.md). Gate checks (gate/fuzz.py): `sym` (the
  enumeration) and `sym-z3` on tests/firmware/fuzz/arch/sym.c's three
  checks cmplog cannot pass on Cortex-M3, RV32 and MIPS (a*3+b and the
  record's checksum answered by both, the CRC-8 over four bytes only by
  z3, the enumeration saying `no-solver` and keeping the query); every
  answer replays in the run and alone from the snapshot to its `win_*`.
  `sym-p2im` and `sym-p2im-z3`: Fuzzware's groundtruth.csv targets on
  its 46 P2IM unit-test images (sha256-pinned in
  tests/firmware/sym_p2im.sha256), each searched by a coverage-guided
  flip loop in the check (two seeds, all 0x00 and all 0xff; a branch's
  untaken side flipped once; occurrences past 8 not offered; 150 runs
  per image): 32 of the 66 cases reached, 17 by a solved input and 15
  by a seed, every one confirmed by its input's own instruction trace
  in order (`A -> B`); the same 32 with z3, about a minute each on
  ReleaseFast. Speed, ReleaseFast, the P2IM CNC, median of 9 against
  the reference build, new/old: JIT 0.986, `--no-jit` 0.968, `--no-jit
  --no-opt` 0.983, the exact form (a taint run) 0.987 -- with the hooks
  behind a runtime null check alone the exact form measured 1.04-1.06
  (21 runs, twice), hence the comptime instance. Not done: `--sym-target` and the
  generational search, the loop bound as a flag, MCP `solve`,
  `--sym-max-queries` (S3); `--sym-mmio` (S4); `fuzz --solve-stalled`
  (S5); `fuzz:STREAM` and `mmio:` sources (S3 with FT-5's streams);
  push/pop in one solver process.
  - Finding (S2's P2IM run): the 34 cases not reached are the 13
    interrupt cases (these machines raise no interrupt, as `ladybug
    fuzz` raises none), every K64F image (kinetis_mcg_init polls a
    byte-wide clock register: 2031 polls eat a 2048-byte seed, and a
    flip per poll is past the loop bound -- S4's MMIO models are the
    answer, as Fuzzware's are), and the rest (USART-Read, Serial, the
    ADC and I2C reads; not examined case by case: likely a receive
    interrupt or a long poll chain).
    Flipping the path's last branch whenever the input ran out (tried)
    reached none of them and spent the budget on poll chains: S3's
    search needs the loop bound per context, not per pc.
  *S1-S2 proofreading (2026-12-10):* the ops' semantics, the SMT-LIB2
  export and the reply handling sound; --solver not a shell; the plain
  interpreter within noise (1.018). Found, a fix in hand: fuzz bytes
  consumed without a hooked load (a bit-band store, MMIO-model
  transforms, the fuzzed IRQ trigger, injections) are credited to the
  next load (K64F-RIOT-GPIO_INT 0x10c2#5: the query over fuzz[141..144],
  the load read [145..148]); sym-p2im skipped a sat whose replay missed
  instead of failing; host writes of an equal value keep a stale shadow;
  past the node cap no pin; --sym-timeout unchecked; a solver wrapper's
  child survives the timeout.

  *Done (2026-12-10): S1-S2's proofreading fixes.* (1) Input attributed
  to what took it: a load was credited with every fuzz byte taken since
  the last hooked load (`fit` kept the oldest), so a Cortex-M bit-band
  store's read-modify-write of its unmapped target, an MMIO model's
  transform, the fuzzed interrupt trigger and injections were pinned to
  the wrong load (K64F-RIOT-GPIO_INT 0x10c2#5 solved over fuzz[141..144]
  where the load read fuzz[145..148]; fz-sym-cm with a 4-bit bitextract
  model: sat, replay missed). The stream now tells a watcher (only a
  concolic run sets one: `InputStream.watch`) each take and its consumer
  (`access`, `bitband` -- the space marks its window's target access --
  `model` with its transform, `device`, `irq`, `inject`); a load's own
  takes are those between its new `before` hook and its `source`, and
  become its variables, through a `bitextract` or `masked` model's
  transform as an expression; every other take stays concrete (no
  variable, so an answer keeps it) and is counted: `unexplained_reads`,
  `unexplained_bytes`, `unexplained_by` (json.md). (2) sym_check.py
  counts every flip (sat+reached, sat+missed, unsat, no-solver, failed)
  and fails on a sat+missed or failed one. (3) Memory shadows are keyed
  by physical address, aliases followed (`MemIface.ramKey`: two names of
  a byte share one), and a hook on the space drops the shadow of any
  write the IR did not make, an equal value included; a bit-band window
  is not memory to the tracker. (4) Past the node cap every expression
  the tracker drops is pinned (`why: cap`): the assembly of a value's
  bytes, a branch's condition, a widening, a store's bytes. (5)
  `--sym-timeout` is 1 ms to a week (exit 2 past it); the solver runs in
  a process group of its own (`runSolver`), the group killed on timeout
  and after the answer. (6) A partial or changed Fuzzware tree fails
  sym-p2im naming the files (only a missing tree skips); llvm-nm, which
  several checks already used, is in AGENTS.md's prerequisites; `sat_u`
  at the type's width is asserted unreachable (`Inst.validate` refuses
  it). Tests: solve.zig (a load credited through each transform and never
  with another consumer's bytes; a bit-band store before a load on an
  M3, flipped over the load's own byte and replayed; a host write of the
  same value drops the shadow; the timeout's range and a wrapper's child
  killed), interp.zig (past the cap: two pins), and gate cases in `sym`
  (the M3 data register with a 4-bit model, unsat, and a 7-bit model
  shifted by one, answered and reaching win_lin alone, each from the
  0x00 and the 0xff seed; the base build: sat+missed and not-symbolic)
  and `sym-p2im` (K64F-RIOT-GPIO_INT: the bit-band input said
  unattributed from both seeds -- the base build said 0 from the zero
  seed -- and 0x10c2#5 from the search's input over fuzz[145..148],
  replayed). The P2IM run after the fixes (enumeration): the same 32
  cases, 17 by a solved input; its flips 406 sat+reached, 0 sat+missed,
  28 unsat, 22 no-solver, 0 failed; with z3 the same cases, 433
  sat+reached, 0 sat+missed, 31 unsat, 0 failed. Not done: from the zero and 0xff seeds 0x10c2#5 is not
  reached (kinetis_mcg_init's polls eat the seed, as above), so its flip
  runs from the search's input, kept in the check.
  - Finding: an MMIO model's value wider than its access reaches the
    register unmasked: `unmapped`'s model path returns `m.read` without
    the access-size mask (fz-sym-cm, `bitextract` 7 bits shifted by 2,
    an all-0xff input: `ldrb r1, [r6]` leaves r1 = 0x1fc). Guest-visible
    on fuzzing runs; not fixed here (the tracker drops the shadow as
    stale, so a query stays honest).
  - Finding: `dataflow.zig`'s fuzz source pairs input with reads as
    solve.zig did (`fuzz_seen`: every byte since the last hooked read),
    so a bit-band window's or an interrupt trigger's bytes taint the
    next load; `InputStream.watch` is the fix there too.
  *The fixes' merge gate (2026-12-10, Debug of 617872d -- FT-12's and
  FT-13's proofreading fixes -- against de4eae3's ReleaseFast, z3 on
  PATH):* every check passed but unit: the solver-timeout test's wrapper
  did not write its pid, or its child was not reaped, within 2 s on the
  loaded host. 4f3254e retries a wrapper that never started with a long
  timeout and waits up to 10 s for the child; unit and fmt rerun: 0
  failed, 0 skipped. sym 58, sym-z3 61, sym-p2im and -z3 38 each,
  link-uart all passed.

  *Details decided in S3 (2026-12-10).* The loop bound counts a
  branch's iteration -- its runs at that pc since it last went the other
  way -- so each visit of a loop counts afresh (S2's per-pc occurrence
  past 8 left every poll after the eighth unflippable). An expansion
  asks each branch side at most twice: at a visit's first iteration and
  at a later one (once only, `A -> B` through a loop's second iteration
  was out of reach; every iteration spent the budget on clock polls:
  both measured on P2IM); a query whose script is word for word one
  asked before (its Wyhash) is not asked or counted. Every child is run
  at once (replay, score, target), those after the target is reached
  too, so no sat answer goes unreplayed; the reaching input is run
  again at the end, so the machine is left stopped on the target (the
  tracker's `boundary` interrupts the interpreter at a target inside a
  block, the engine's `stop_at` before one that starts a block).
  `--sym-target A,B,...,T`: T reached after A, B, ... in that order
  (Fuzzware's requirements are sequences); a run's score is how far
  along the sequence it got, then the branch outcomes it adds. z3 (a
  command whose basename is z3) answers a run's queries in one `z3 -in`
  process, each between push and pop, a marker echoed after each reply,
  the process group killed on a timeout and restarted; any other
  command keeps a process per query (bitwuzla's and cvc5's incremental
  modes not tried). The C API is version 4 (`lb_solve`: the flip or the
  search on a live machine, its runs quiet); the MCP tool `solve`
  names its address `reach`, as `target` picks the Hub's machine.

  *Done (2026-12-10): S3.* `--sym-target ADDR[,ADDR...]`,
  `--sym-loop-bound K` (8), `--sym-max-queries N` (1000), exit 5 when the
  target is not reached; `ladybug.solve/1`'s `search` object
  (docs/json.md); `lb_solve`, `Machine.solve`, MCP `solve` (flip or
  reach; `open`'s `input_hex`) in docs/mcp.md and docs/python.md.
  Tests: solve.zig (the generational search two generations deep to a
  Thumb check behind another, a target inside a block, a sequence in
  its order only, --sym-max-queries stopping it, the incremental solver
  against a fake one, its timeout and its exit), test_mcp.py (a flip and
  a reach on fz-sym-cm). Gate: `sym` and `sym-z3` each search for every
  win_* of sym.c on M3, RV32 and MIPS from the zero seed -- all reached
  by generation 1, but check_crc with the enumeration (no-solver, exit
  5, as designed) -- the reaching input alone reaching it. `sym-p2im`
  and `-z3` use the target search (each requirement whole as the
  sequence; 80 queries from the 0x00 seed, 5 from the 0xff one; a
  reached search whose input's own trace disagrees fails): the
  enumeration 33 of 66 (S2: 32), 22 by a solved input, 598 s on
  ReleaseFast, flips 4019 sat+reached, 0 sat+missed, 301 unsat, 145
  no-solver, 0 failed; z3 34 of 66, 23 solved, 479 s, 4105
  sat+reached, 0 sat+missed, 315 unsat. Of S2's 34 unreached, now
  reached: ARDUINO-SAM3-I2C's Read (both), ARDUINO-F103-ADC's Read (z3
  only). The 13 interrupt cases and the K64F images stay out of reach
  until S4 (no interrupts are raised; kinetis_mcg_init's byte-wide
  polls), as do USART-Read, Serial and the NuttX ADC/I2C reads. Push/pop
  against a process per query (`--solver "env z3 -smt2"`), whole
  ReleaseFast searches, 3 runs each on a loaded host:
  ARDUINO-SAM3-I2C, 70 queries, 0.62-0.70 s against 1.14-1.28 s;
  NUTTX-SPI, 59 queries, 1.59-1.60 s against 2.10-2.14 s (about 8 ms a
  query saved). Not done: `fuzz:STREAM` and `mmio:` sources (with
  FT-5's streams), S4 (`--sym-mmio`), S5 (`fuzz --solve-stalled`).
  *S3's merge gate and proofreading (2026-12-10):* the gate on c13f880
  (unit, fmt, corpus, the traces, snapshot, jit, fuzz, sym 82, sym-z3 88,
  sym-p2im 39, sym-p2im-z3 40, mcp, python, agent; against a63ec03's
  ReleaseFast): 0 failed, 0 skipped. Proofreading held: push/pop leaks
  nothing (122 queries re-asked of a fresh z3 each, 0 mismatches), the
  restart after a timeout, a target inside a block stopped exactly, the
  order of a sequence enforced, the search deterministic, the new P2IM
  reaches real. Found, a fix in hand: --sym-target exits 0 on a reached
  target with a failed or sat+missed query; a search begun on the target
  runs past it; a mem: source's reaching input never reported (no parent
  link either); lb_solve/MCP argument checks; fuzz solved on a machine not
  fuzzing reports "nothing left to flip".

  *Done (2026-12-10): S3's proofreading fixes.* (1) An answer that
  cannot be trusted -- `failed` (the solver's answer does not satisfy
  the query under ladybug's evaluator, or is unreadable) or sat whose
  replay missed -- is now exit 6 (`EXIT_UNSOUND`, over 0 and 5) in both
  modes; `--sym-target` used to exit 0 when reached whatever the
  failed count, and its stderr named sat+missed queries but never a
  failed one: each is now named (`solve: query N (PC#K): failed: ...`).
  `ladybug.solve/1` has top-level `sound` and `unsound` (the query
  indexes); MCP `solve` lifts `sound` and adds a `warning` naming them
  (docs/json.md, cli.md, mcp.md, python.md). (2) A search started on a
  machine already stopped on its target (`lb_run_to`, MCP `run
  until_pc`: the engine's `resume_at` is `after_hooks`, so the next run
  skips its stop-at check and the tracker cannot stop before a run's
  first instruction) ran the block on and said "reached by the seed"
  with the pc past it (fz-sym-cm, `--restore` a snapshot at main,
  `--sym-target main`: pc 0x17c, retired 13 for 1). `attach` now asks
  for a stop when the pc is on a single target and the run resumes in
  the block (`Session.resumesInBlock`): reached at 0 instructions, the
  machine stays; a fresh start is still `stop_at`'s (after interrupts,
  as before). (3) A `mem` source's reaching input was kept
  (`SearchResult.mem`) but never written: `search.mem` and every sat
  query's `mem` now give each `mem` source's bytes whole (the start's,
  the answer's put in; null without a `mem` source), and each query its
  `parent` (the query whose answer's run it was asked in; null: the
  seed), so a generation-2 answer can be rebuilt. (4) `lb_solve`
  refuses `max_insns` 0 or negative (was: -1 defaulted silently, 0 ran
  once empty), a `flip` that is not a string (was: ignored beside a
  `target`), `sources` not an array; Python's error no longer says
  "lb_solve: lb_solve:" (`_check` does not repeat a prefix the library's
  message has -- every `lb_*` message, not only lb_solve's); the `fuzz`
  source on a machine whose `unmapped` is not `fuzz` is refused before
  any run (`emu`: exit 2; C API: setup error; MCP: the message) where it
  used to search to "nothing left to flip", exit 5. (5) The flaky
  timeout test: reproduced on a loaded host (1 of 8 parallel runs of
  the unit binary, then a single `zig build test` beside them), the
  error `WrapperChildSurvived`. The cause was the test's own check:
  Zig 0.16's `readFileAlloc` sizes its read by the file's size, and a
  `/proc` file's is 0, so `/proc/PID/stat` always read empty -- taken
  for a live process. The test passed only when the killed child had
  already been reaped by the first poll (ENOENT); on a loaded host its
  zombie lingers and the test failed at once (the "30 s wait" never
  waited). `procState` reads the file with `read` to its end. And
  `runSolver` signalled the group again after its leader was reaped
  (the defers' order, and after `wait` on success): the id could by
  then be another group's -- now the group goes before the reap only,
  never after. The test's steps print what failed (the runner prints
  neither the error's name nor the test's frame). After the fix, on the
  same host: 12 `zig build test` at load 9-14 (the unit binary looping
  4-6 wide beside them, the sym checks and a gate run too) and 4 more
  at load 4, 0 failed; 64 runs of the unit binary in those loops, 0
  failed (before: 1 of the first 8). Tests: solve.zig ("a
  solver that lies is caught as failed ..." -- a stand-in solver whose
  first answer is the seed's values; "a search from a machine already
  stopped on its target ..."; "a mem source's reaching input is reported
  whole, and each query names its parent" -- generation 2 over RAM;
  "the fuzz source on a machine whose unmapped reads do not take the
  fuzz input is refused"; "procState reads a live process's and a
  zombie's state"), test_ladybug.py (the C API: on the target, a lying
  solver, the refusals said once), test_mcp.py (`run until_pc` then
  `solve reach` the same, the liar's `sound` false and warning, the
  refusals), and gate cases in `sym`/`sym-z3` (cm: the liar -- exit 6,
  named on stderr; `--sym-target main` from the snapshot at main -- the
  seed, the stop on main, retired unchanged; `"unmapped": "log"` --
  exit 2). Each failed on c13f880's build (13 retired for 1, no `sound`,
  the KeyError) where it could run.
  Gate (Debug and ReleaseFast of this commit against c13f880's
  ReleaseFast, z3 on PATH; --only unit, fmt, corpus, trace,
  trace-opt1, trace-defer, jit, sym, sym-z3, sym-p2im, sym-p2im-z3, mcp,
  python): 0 failed, 0 skipped; corpus 127 of 127, traces 127 identical
  each, jit 254, sym 85, sym-z3 91, sym-p2im 39, sym-p2im-z3 40.
  - Finding: `emu --sym-target T --snapshot-at pc=X` -- the snapshot's
    `setStopAt` comes after `attach`'s and replaces the target's stop
    (a target at a block start is then found only by the tracker, which
    cannot stop there). Not fixed (outside the items).
  *The full gate on 3e282d4 (2026-12-10; FT-12 Ethernet, FT-2 stage 3
  A-B and its fixes, FT-13 S3 and its fixes; against c5930dc's
  ReleaseFast, z3 on PATH):* 0 failed, 0 skipped -- unit too, the
  solver-timeout test's /proc read fixed. sym 85, sym-z3 91, sym-p2im 39,
  sym-p2im-z3 40, link-uart and link-eth all passed, r52 7/7.
  *Details decided in S4 (2026-12-10).* `--sym-mmio` (with `--solve`;
  `--sym fuzz` implied) makes per-site MMIO models rather than a new
  symbolic source. The fuzz input already feeds every unmapped read, so a
  read the input fed whole (the `fuzz` policy or a `fuzz` model) is
  recorded with its expression, its position in the path, and
  `Tracker.insns` (a new instruction count). After the seed's run, each
  site whose model is still `fuzz` is analysed. A read's window runs
  from the read to 256 instructions on, or to the site's next read; its
  conditions are the path's branches in that window whose cone holds
  the read's variables. The mask is the union of the bits they demand.
  If every condition compares against a constant, the model is a `set`
  of those constants (Fuzzware's rule). Otherwise it is a `bitextract`
  or a `masked` model. There is no model when every bit is demanded or
  nothing tests the read. Compares are recognised through each lifter's
  form: Thumb's Z kept in a byte and tested against 0 or 1, `e - K`,
  `e ^ K`, `e + -K`, and MIPS's and RISC-V's next-pc `ite`.

  A wait is two poll steps in a row with one outcome. A poll step is
  the next read of the site inside the window, with every symbolic
  branch between the two reads belonging to this read. One step was not
  enough: main's wait followed by the handshake's looked like a wait
  from the 0xff seed. A wait's exit is solved by the enumeration over
  the bits it demands. Its model is `set [exit, constants..., stay]`,
  so a zero input byte leaves the wait and any other byte is a choice
  the search can flip. A set's index is now symbolic: its expression is
  an `ite` chain over the byte modulo the count, so `Transform.set`
  carries the values.

  One helper can read a site for several waits (NuttX's getreg32: SPI's
  TXE, then RXNE). When a set site holds a wait that none of its values
  leaves, the set is widened. The new exit is solved over the read's
  value root, overriding that node: a halfword stored and loaded back
  as bytes leaves no use of the read's own node. The new exit goes
  first, OR-ed with the set's first value, then alone.

  The models are made in rounds. The seed is rerun from the start with
  each round's models (at most 64 rounds) until no model is new. Then
  the registry's inference stops (`infer = false`), and the seed's run
  under the frozen models is the one the flip or search starts from.
  The models file is written after the rounds and again at the end.
  With `--sym-mmio`, M24's in-block inference keeps only `passthrough`
  (`Registry.infer_values`): its `set` from K64F's `ldrb; lsls #27; bpl`
  is wrong (below). A model the rounds made is `"by": "sym"` in the
  file. `ladybug.solve/1` gains `mmio` (docs/json.md).

  *Done (2026-12-10): S4.* (1) `--sym-mmio`, as above (cli.md, json.md,
  machine-file.md).

  (2) S3's finding: `--sym-target` with `--snapshot-at pc=` is refused
  with exit 2, since both stop the run at an address.

  (3) S2's finding: an MMIO model's value is cut to its access width
  (space.zig). A 1-byte load of a 7-bit bitextract shifted by 2 read
  0x1fc. Guest-visible only under a model file (fuzzing runs). One
  trace in the gate has one: fuzz/plc-callback-hijack runs with
  `--mmio-models fuzz/models/plc.json` (35 passthrough sites, 45 fuzz,
  3 constant); its trace did not move (the trace checks below, 126
  identical). (Corrected by S4's proofreading fixes: this said no gate
  trace had one.)

  (4) S2's finding: dataflow.zig's fuzz source pairs input with reads
  through `InputStream.watch` (access and model takes only), as solve.zig
  does. Its test: a bit-band store then an ldrb, where the decision is
  labelled with fuzz offset 4 alone.

  Tests:
  - solve.zig: a Thumb status-bit wait solved to `set [0x20, 0]` and
    its data register to `set [0x41]`, the last run past both; a helper
    read shared by two waits, widened to `{3, 2, 1, 0}`; a set's index
    credited as an expression.
  - space.zig and dataflow.zig: as above.
  - mmio_model.zig: `"by": "sym"` round-trips through the file.
  - cli.zig: the option parses.

  Gate `sym`/`sym-z3`: sym_mmio.c (new) on cm, rv32 and mips.
  - M24 leaves its three read sites at `fuzz`. `--sym-mmio` makes
    SR's poll a wait (`set [0x20, 0]`), its error bits `masked 0x9`,
    and the reply `set {0x3c, 0xa5}`, all `"by": "sym"`.
  - Without the models the zero seed spins in the wait. With them it
    passes the wait and reaches the first reply's function.
  - The other reply is a `--sym-target`, reached by a solved input
    through the set's index (generation 1) and replayed alone with the
    models.
  - With z3, also from the 0xff seed: there the poll passes at once, so
    there is no wait and SR is a bitextract of bit 5; the target is
    reached at generation 2.
  - cm also covers the `--snapshot-at` refusal.
  - sym 122 and sym-z3 137 passed, 0 failed.

  `sym-p2im` and `-z3` now search with `--sym-mmio` on the machine as
  Fuzzware maps it: regions in whole 4 KiB pages, since unicorn maps
  pages and K64F's 0xc94-byte `.stack` region holds newlib's heap
  (`__sfp`) past its end, which read fuzz and faulted at 0x18b8. Each
  answer replays with its models. Results, ReleaseFast:
  - Enumeration: 41 of 66 (S3: 33), 7 by a solved input, flips 2072
    sat+reached, 0 sat+missed, 353 unsat, 34 no-solver, 1180 s.
  - z3: 42 of 66 (S3: 34), 2041 sat+reached, 0 sat+missed, 369 unsat,
    1153 s.
  - Newly reached, all K64F (kinetis_mcg_init's waits solved): ADC
    Read, GPIO Read and Set/Clear, PWM Write, SPI Read and Write, TIMER
    Read, USART Write, recorded as `P2IM_REACHED_MMIO`.
  - `SYM_P2IM_MMIO=0` is S3's run.

  With Fuzzware's interrupt trigger as well (`SYM_P2IM_IRQ=1`:
  round-robin every `every_nth_tick`, 1000), the enumeration reaches 57
  of 66, 19 by a solved input. Newly reached:
  - the interrupt cases ARDUINO-F103-GPIO_INT, ARDUINO-SAM3-GPIO_INT,
    NUTTX-F103-GPIO_INT, and F103-RIOT-TIMER's and SAM3-RIOT-TIMER's
    Callback/IRQ;
  - K64F-RIOT-I2C Read and K64F-RIOT-USART-Read;
  - ARDUINO-F103-I2C, ARDUINO-SAM3-Serial, NUTTX-USART Read, and
    others.

  The trigger is not the default because one answer does not replay
  (below). Out of reach either way: F103-RIOT-GPIO_INT,
  K64F-RIOT-GPIO_INT, SAM3-RIOT-GPIO_INT, and K64F-RIOT-TIMER's
  Callback/IRQ. With the trigger, ARDUINO-F103-ADC Read stays out of
  reach too. Without it, so do the clock-driven F103 cases.

  Not done:
  - an `mmio` option for `lb_solve` and MCP `solve`;
  - `fuzz:STREAM` sources;
  - S5;
  - the sound trigger (below).
  - Finding: with the periodic interrupt trigger, ARDUINO-F103-ADC's
    search has a sat+missed answer, exit 6 as it must be (0x8004daa#49,
    memset, fuzz[222] 0 -> 1). The answer's concrete run and its
    parent's are the same in every memset branch (1078 each), but the
    replay's path no longer has #47 as symbolic. The path's `stale`
    count differs (284 against 285): an exception's stacking (a write
    the IR did not make) dropped a symbolic stack slot in one run and
    not the other. Without the trigger: 0 sat+missed on the same
    search. To fix with the tracker's exception entry and return (the
    frame's expressions written and read back), before the trigger is
    the check's default.
  - Finding: M24's `inferSet` (mmio_infer.zig) turns K64F's
    `ldrb; lsls #27; bpl` poll into `set [0x0]`. It takes a flag test of
    a shifted value against 0 for a compare of the value, so the wait
    never exits.
  - Finding: the `fuzzed` interrupt mode with no `irqs` falls back to
    round robin and takes no input (cpu.zig `fireTrigger`). Fuzzware's
    `fuzz_mode fuzzed` draws from the input, and the machine file
    documents the same.
  - Finding: sym-p2im's run is about twice S3's time (1180 s against
    598 s). The rounds rerun each seed up to 10 times, and seeds that
    now pass their waits run on to the 3M-instruction budget.
  Gate (Debug and ReleaseFast of 50ddf41 against the S3 reference's
  ReleaseFast, z3 on PATH; --only unit, fmt, corpus, trace, trace-opt1,
  trace-defer, jit, fuzz, sym, sym-z3, sym-p2im, sym-p2im-z3, mcp,
  python): 0 failed, 0 skipped. Corpus 127 of 127; the traces 126
  identical each and jit 254, so no trace moved. sym 122, sym-z3 137,
  sym-p2im 47, sym-p2im-z3 48, mcp 28, python 166.
  *S4's and CAN's fixes' merge gate (2026-12-10, Debug of 5f31e3f against
  343305f's ReleaseFast, z3 on PATH):* 0 failed; sym and sym-z3 skipped
  (S4's fz-symmmio images not yet made in the checkout) and passed on a
  rerun once made (122 and 137). Traces 127 identical each, sym-p2im 47,
  sym-p2im-z3 48, link-uart, link-eth, link-can all passed. S4's
  proofreading held soundness (models frozen before any answer, the set
  index in range, the written models reproducing the search, two K64F
  reaches confirmed). Found, a fix in hand: a data loop modelled as a
  wait whose set drops the values other branches test (a newline loop's
  0x0a: the target reachable without --sym-mmio becomes unreachable),
  constants through extract unrecognised, a silent cap of six;
  tracecheck leaves a run missing from its reference out of the count
  without failing (the 126 of S4's own gate: t_tail uncompared); the
  gate's sym-p2im description and estimate stale; PLAN.md's note on model
  files wrong; passthrough's byte lane on MIPS big-endian.
  *The full gate on 7c4b38b (2026-12-11; FT-12 CAN and its fixes, FT-2
  stage C and its fixes, FT-13 S4; against 5f31e3f's ReleaseFast, z3 on
  PATH):* 0 failed, 0 skipped. arch every set (a64 30/30, r52 13/13),
  every kernel check agreeing with its fingerprint (a64-smp-gicv3's
  re-recorded for QEMU's IIDR).

  *Done (2026-12-11): S4's proofreading fixes.* (1) `--sym-mmio`'s
  models never drop an outcome of a branch on the read. S4 took any
  branch whose outcome repeated over three reads for a wait's stay (the
  last such winning) and solved the exit for it alone; compares were
  recognised only through zext/sext; and a wait's set kept at most six
  constants, silently. A line reader (`while ((c = DR & 0xff) != '\n')
  if (c >= '0' && c <= '9') win_digit();`) had DR `set [0x30, 0]`, the
  0x0a gone, and `--sym-target win_line` exit 5. Now:
  - a wait is a poll whose steps (every symbolic branch between two
    reads the read's own) repeat the same branches and outcomes over
    three reads; its stay is the step's last branch (the one the loop
    goes back to the read through);
  - its set is the exit, every constant, for each other branch that
    compares with no constant the value that takes it the other way
    (enumerated, as the exit), then the stay. If one is not found the
    site keeps its bits (`bitextract`/`masked`): the line reader is
    `set [0x30, 0x0a, 0]`, Arduino's TWI wait (NACK tested, then RXRDY)
    `[0x4, 0x100, 0]`;
  - compares are recognised through a whole-byte slice (`extract` at a
    byte, `and 0xff..`; narrower fields are bit tests, not values);
  - a set holds up to 256 values (`mmio_set_max`: what its index byte
    reaches; S3's 8 for a plain set and S4's 6 for a wait's are gone);
    past it, the bits. The report has each model's `constants` and the
    `set_max` (json.md).
  Whether a wait's exit leaves its loop is not checked: the line
  reader's digit test is its loop's last branch too, so it is called a
  wait, the zero seed picking a digit. A first version made a
  multi-branch step no wait (the bits) and lost ARDUINO-SAM3-I2C's Read
  (its TWI wait then spun); a check in the next round (the exit polled
  again) cannot tell the line reader from a transmit loop's one wait
  per byte. Tests: solve.zig's line reader, low-byte compare, a wait
  with seven constants (all kept), a wait with an error bit; gate
  `sym`/`sym-z3`: sym_line.c (new) on cm, rv32 and mips, win_line and
  win_digit reached with `--sym-mmio`, the answer alone with the models
  reaching them, DR's set keeping '\n', a digit and neither.

  (2) sym-p2im's `--list` entry (S2's `--sym-flip`, 32 recorded) is
  S3's and S4's search, 41 recorded (42 with z3); its `est` the time
  measured below, 770 s and 745 s (was 70; S4 measured 1180 and 1153).

  (3) The gate gap: tracecheck.py `--compare` printed "(not in
  baseline)" for a run its record lacked and left it out of the count,
  so a trace compared with nothing passed (50ddf41's gate: corpus 127,
  traces 126 identical). Such a run now fails, named and counted; and
  percommit.py records the reference again when a built run is missing
  from its record, as when a program is rebuilt. New check
  `tracecheck` (`tracecheck.py --self-test`, quick tier): a record
  with every run passes, one that differs fails, one with a run removed
  fails. Also: percommit.py made `--ref-ladybug` absolute (a relative
  one's record was looked for from the checks' directory).

  (4) The note under S4's (3) said no gate trace has a model file:
  fuzz/plc-callback-hijack has one. Corrected.

  (5) A passthrough read on big-endian MIPS: the access-width cut kept
  the low bits, so an `sw` read back by an `lbu` at its address got the
  word's low byte (at addr+3 there), and a read at an offset into a
  write got nothing. The registry keeps the last byte written at each
  address; a passthrough read puts its own address's bytes together in
  the access's byte order (space.zig passes it). The fuzz snapshot's
  pairs are (address, byte); an older file's wider value restores as
  its bytes, little-endian (snapshot-format.md). Guest-visible under a
  model file only: plc-callback-hijack's trace (35 passthrough sites)
  did not move. Test: space.zig, both endians, a word read whole, a
  byte at either end, a halfword at an offset, a byte stored into it.

  P2IM, ReleaseFast: the enumeration 41 of 66 (7 by a solved input),
  2080 sat+reached, 0 sat+missed, 345 unsat, 34 no-solver, 766 s; z3
  42 of 66 (8 solved), 2049 sat+reached, 0 sat+missed, 361 unsat, 744
  s -- S4's 41/42, in two thirds of S4's time (why not looked into;
  this run had -j 4 beside it, S4's too).
  - Finding: python's test_console_input_agrees_with_qemu failed once
    under the gate's load (diverged at instruction 476, r1 0xc0 against
    0x90: an FR read, QEMU's console byte not yet there) and passed on
    its own and in the run before; console input against QEMU's
    timing, nothing these fixes touch. Not fixed.
  Gate (Debug and ReleaseFast of 923e635 against 5f31e3f's ReleaseFast,
  z3 on PATH; --only unit, fmt, corpus, tracecheck, trace, trace-opt1,
  trace-defer, jit, fuzz, sym, sym-z3, sym-p2im, sym-p2im-z3, mcp,
  python): 0 skipped, 1 failed (python, the finding above; 166 passed
  rerun). Corpus 127 of 127, the traces 127 identical each (the record
  now has every run), jit 254, so no trace moved. sym 143, sym-z3 158,
  sym-p2im 47, sym-p2im-z3 48, mcp 28, fuzz 17, tracecheck 4.
  *S4's fixes' merge gate (2026-12-11, Debug of 0d1d0cd against 7c4b38b's
  ReleaseFast, z3 on PATH; unit, fmt, corpus, tracecheck, the traces,
  snapshot, jit, fuzz, the sym checks, mcp, python, agent):* 0 failed, 0
  skipped -- traces 127 identical each, sym 143, sym-z3 158, sym-p2im 47,
  sym-p2im-z3 48, python 166 (its console-input flake did not show; a fix
  is in hand).

  *Design (2026-12-11): S5, `ladybug fuzz --solve-stalled N`.* The
  standalone loop (fuzz_cli.zig; not `--afl`, whose queue is AFL's)
  hands a queue entry to S3's generational expansion when it has
  stalled, and the answers come back as inputs it runs.
  **Stalled:** N executions in a row without new coverage (the
  campaign's own `new_edges`, every exec counted: havoc's, the cmplog
  stage's, a hand-off's). The count starts again after a find and after
  a hand-off.
  **The entry handed off:** the oldest queue entry whose path is not
  yet all asked about (as the cmplog stage takes them). Nothing pending:
  nothing is done.
  **The hand-off** (`solve.Concolic.expand`): (1) the entry is run once
  with the tracker attached -- through `Fuzzer.exec`, so from the
  fuzzer's own snapshot and with its console markers, sanitizer and
  budget: the concolic run is the run the fuzzer would make, in the exact
  form, and there is no second way to restore the machine; (2) each
  symbolic branch on its path from the entry's bound on (0 for a seed or
  a mutator's find; past the flipped branch for a solver's) is negated
  under its prefix, by S3's rules as they are: a branch's iteration past
  the loop bound (8) is not asked, a branch side is asked at most twice
  in an expansion (a visit's first iteration, a later one), a query whose
  script was asked before in this campaign, word for word, is neither
  asked nor counted; (3) every sat answer is the entry's input with the
  answer's bytes put in, run at once -- with the tracker again, so the
  run is also its replay: the flipped branch must go the other way
  (`sat+reached`) or the answer is counted `sat+missed` and said on
  stderr (a bug, as in `emu --sym-target`; the campaign goes on, the
  input is still judged by its coverage). An answer's run that reaches
  new coverage joins the queue as any find does (`queue/id-N`), bound
  past its flipped branch; a crash is a crash.
  **The budget per hand-off:** `--solve-queries Q` (64) queries asked;
  the path's rest waits for the entry's next turn (the next stall). Each
  run of a hand-off -- the entry's, each answer's -- is an exec of the
  campaign and counts against `--iters`, so a budget is a budget with or
  without the option; a hand-off stops where `--iters` does.
  **Which solver, and determinism.** The in-tree enumeration, unless
  `--solver CMD` asks for another (`fuzz --solver z3`; `--sym-timeout
  MS` per query, as `emu`'s). Neither the PATH nor `$LADYBUG_SMT` is
  looked at: the same seed, corpus, image and options give the same
  campaign on a host with z3 and on one without, exec for exec (the
  hand-offs take no random numbers and no time: the enumeration is
  bounded by its 16 demanded bits, not by a clock). With `--solver` the
  campaign is as reproducible as the solver: the same z3 gives the same
  models, but a query that hits `--sym-timeout` on a loaded host is
  answered on an idle one, so its timeouts are counted and reported
  (`timeout`: 0 means the run can be repeated). Without `--solve-stalled`
  nothing of this is built or run: the campaign is bit for bit the one
  it was (the gate's `fuzz`, `fuzz-bugs`, `fuzz-bus` and `fuzz-boot`
  hold their recorded execs and inputs).
  **Sources, and FT-5's streams.** What the campaign feeds: the fuzz
  input where the machine's unmapped reads take it (`"unmapped":
  "fuzz"`, the MMIO models' transforms as S2 has them), the console
  with `--console-input`, and a typed input's named streams. A variable
  of a typed input is numbered by its byte's offset in the container, so
  an answer is written into its own record and nowhere else (the default
  record's bytes, a named record's; lengths and headers are never
  variables), and is named `fuzz[i]` (the default stream) or
  `fuzz:STREAM[i]` in the report. A named stream's bytes reach the guest
  through a device, which keeps its own position in it: the device says
  which byte it hands over (`dev:fuzz_took(name, offset)`, a new call
  busdev.lua's sensor makes for each reply byte; it does nothing on a
  run with no tracker), and the byte waits for the device read that
  returns it, as a console byte does. `emu --sym fuzz` no longer refuses
  a typed input, and `--sym fuzz:STREAM` (or `fuzz:*`) is a source.
  Storage patches (at24c, spinor: an overlay keyed by address) and
  interrupt gaps (`deltas`: time, not data) are not symbolic.
  **The report:** `done:` gains nothing; a `solve:` line on stderr and
  `ladybug.fuzz/1`'s `solve` object (hand-offs, entries done, execs,
  queries by outcome, finds) say what the hand-offs did.
  **Where:** src/fuzz/fuzz_cli.zig (the stall count, the hand-off, the
  queue's bounds), src/analysis/solve.zig (`expand`, a runner in place
  of the session's capture and apply, typed offsets, stream bytes),
  src/emu/space.zig (`InputStream.Take.stream`), the Lua host call.
  **The reference and the checks.** Unit: solve.zig (an expansion
  through a stand-in runner; a typed input's answer lands in its record;
  a stream byte credited to the device read), cli.zig. Gate `fuzz-solve`
  (gate/fuzz.py, the enumeration only) and `fuzz-solve-z3` (requires
  z3): sym.c's images, a fixed seed and budget, with and without
  `--solve-stalled` -- with, a queue entry reaches each win_* the
  solver path can answer (replayed alone under `emu --input`); without,
  none does in the same budget; the campaign twice gives the same queue;
  0 sat+missed. The measure on P2IM/uEmu apps (coverage in a fixed
  budget, with and without) is recorded here, not gated.
  **Out of scope:** `--afl`; symbolic addresses; the interrupt trigger's
  soundness (S4's finding: a fuzzed campaign whose interrupts move with
  the input can show `sat+missed`, counted, not fatal).
  *Done (2026-12-11): S5 and S4's leftovers.* (1) `fuzz
  --solve-stalled N` as designed above (`--solve-queries`, `--solver`,
  `--sym-timeout`; cli.md, json.md's `solve` object, plugins.md and
  devices.md for `dev:fuzz_took`). `solve.Concolic` gained a `Runner`
  (the fuzzer's exec in place of the session's capture and apply) and
  `expandBegin`/`replayChild`/`expandEnd`; fuzz_cli.zig's per-exec
  bookkeeping moved into `Campaign.account`, unchanged, so a hand-off's
  runs are judged as any exec is. (2) `fuzz:STREAM` and `fuzz:*`
  sources, in `emu --sym` and in the hand-offs; `emu --sym fuzz` takes
  a typed input. (3) `lb_solve`'s `"mmio": true` (Python
  `solve(mmio=True)`, MCP `solve {mmio: true}`): `--sym-mmio`'s rounds
  on the machine's registry, made on demand (`Session.ensureModels`)
  and kept for its later runs; `lb_solve` no longer refuses a typed
  input. (4) M24's `inferSet` counts a compare only of the loaded value
  itself (a copy, a zero extension no narrower than the load): the Z
  flag of `lsls #27` is a compare of the shifted value and adds nothing,
  so `ldrb; lsls #27; bpl` infers no set (unit test first, in
  mmio_infer.zig).
  **The measure, sym.c** (`fuzz_solve_check.py --measure`; ReleaseFast,
  a 16-byte all-zero seed, `--seed 1`, `--start pc=main`, `--solve-stalled
  20`; Cortex-M, RV32 and MIPS agree in every cell):

  | execs | without | enumeration | `--solver z3` |
  |---|---|---|---|
  | 120 | no win | win_lin, win_rec | win_crc, win_lin, win_rec |
  | 1,000 | win_crc | win_lin, win_rec | all three |
  | 10,000 | win_crc, win_rec | all three | all three |
  | 100,000 | all three | all three | all three |

  The checks are a byte or two wide, so havoc and the cmplog stage pass
  each by chance in the end (win_lin takes them between 10,000 and
  100,000 execs); the hand-offs pass the two the enumeration can answer
  in the first 120 (3 hand-offs, 7 to 9 of the 120 execs) and z3 the
  CRC as well. The enumeration's campaign finds win_crc later than the
  plain one does (after 1,000 execs, not before): the hand-offs' finds
  change which entries havoc draws from.
  **The measure, P2IM and Zephyr** -- *superseded by the Proofreading
  paragraph below: taken before (4) and with the first pick (the oldest
  entry, one a stall), and its conclusion's reason was wrong*
  (ReleaseFast, a 64-byte all-zero
  seed, 10,000 execs, `--solve-stalled 200`, seeds 1 to 5; edges of each
  seed sorted, and what the five campaigns' hand-offs did in all; z3
  gave the enumeration's numbers in every run):

  | app | without | with | hand-offs' execs, queries, finds |
  |---|---|---|---|
  | P2IM PLC (p2im-plc.json, models inferred in the run, 20,000 insns) | 565 647 694 725 819 | 558 639 643 685 819 | 938, 793 (all sat+reached), 2 |
  | P2IM CNC (the same way) | 373 391 461 467 468 | 391 432 445 455 468 | 867, 729 (all sat+reached), 10 |
  | PLC, M10f machine (recorded models, round-robin interrupts, 200,000 insns) | 306 364 377 385 395 | 328 364 366 386 395 | 546, 368, 4 |
  | Soldering_Iron, M10f machine | 270 276 276 276 277 | 270 276 277 277 279 | 1996, 1856, 3 |
  | Zephyr CVE-2020-10064, M10f machine | 88 x5 | 88 x5 | 127, 56, 0 |

  One seed at 100,000 execs (`--solve-stalled 500`): PLC 852 edges
  without, 816 with; CNC 493 both; at 50,000 on the M10f machines PLC
  402 against 412, Soldering_Iron 279 both, CVE-2020-10064 88 both.
  Heat_Press and Soldering_Iron on the plain machines stop at 21 and 8
  edges either way (no symbolic branch: 0 queries) -- before (4);
  after it Heat_Press reaches 199. No gain in edges showed; the reason
  given here at first (the answers' paths were ones havoc had) was
  wrong: most of the queue was never handed off (below).
  **A stream:** on stm32g474-busfuzz's sensor task, 40 execs with
  `--solve-stalled 5` from the typed seed: 4 answers through
  `i2c1.sensor`'s count byte, each a find (the gate's case).
  Not done, and findings:
  - no uEmu app was measured: the tree has no machine file for one
    (the P2IM units and Fuzzware's own are what tests/firmware/fuzz has);
  - the interrupt trigger's soundness is as S4 left it (not needed: a
    `sat+missed` in a campaign is counted, and none showed);
  - Finding (corrected and fixed in the proofreading, below): after a
    `solve` and a snapshot restore the machine was not the one the
    snapshot was taken from. Two causes: the answer stayed the
    machine's fuzz input (older than S5: a snapshot holds the input's
    position, not its bytes), and -- new with (3) -- the registry
    `mmio` made outlived the query.
  - `--sym-mmio` still switches M24's set inference off
    (`Registry.infer_values`, S4): with the fix it could come back on,
    which would move sym-p2im's recorded models; left for a change of
    its own.
  Gate (Debug and ReleaseFast of this code against the reference's
  ReleaseFast, z3 on PATH), two runs, each 0 failed, 0 skipped. After
  (1) and (2): --only unit, fmt, corpus, tracecheck, trace, trace-opt1,
  trace-defer, snapshot, jit, fuzz, fuzz-bugs, fuzz-bus, sym, sym-z3,
  fuzz-solve, fuzz-solve-z3, mcp, python, io. After (3) and (4): unit,
  fmt, corpus, trace, jit, fastmem, fuzz, fuzz-bugs, fuzz-bus,
  fuzz-boot, sym, sym-z3, sym-p2im, sym-p2im-z3, fuzz-solve,
  fuzz-solve-z3, agent, library, mcp, python (trace-opt1, trace-defer,
  snapshot and io were not run again). The full gate was not run.
  Corpus 127 of 127, the traces 127 identical each, fuzz 17, fuzz-bugs
  16, fuzz-bus 15, sym 143, sym-z3 158, sym-p2im 47, sym-p2im-z3 48 (nothing
  recorded moved with the `inferSet` fix -- because no fixture recorded
  an M24 set, not because the fix changes little: below), fuzz-solve 42
  (46 s Debug), fuzz-solve-z3 30, mcp 28, python 170.
  *Proofreading (2026-12-11): S5 and its leftovers.* No crash,
  non-determinism or unsound answer was found; what was:
  1. **The `inferSet` fix is a large change of behaviour, reported as
     none.** Corrected above. Measured (ReleaseFast, 64-byte zero seed,
     10,000 execs, seeds 1 to 3, `--mmio-models-out`; the reference
     build against this one, no `--solve-stalled`): P2IM Heat_Press
     (p2im-heat_press.json) 21 21 21 -> 199 199 199 edges, its models
     passthrough 4 + set 2 -> fuzz 15 + passthrough 31; Zephyr
     CVE-2020-10064 (M10f machine) 88 88 88 -> 564 614 556, set 1 +
     passthrough 3 + fuzz 1 -> fuzz 14 + passthrough 56; PLC, CNC, the
     M10f PLC and Soldering_Iron unchanged (no such site). Every site
     that moved was a `set [0x0]` from a flag test of a shifted value
     and is `fuzz` now: the firmware gets past a wait it never left.
     Nothing recorded moved because no fixture held an M24 set: `fuzz`
     now records CVE-2021-3329's 13 (its stats, kinds and each set's
     site and values; all compares of the value with 0, the same
     before and after). Unit tests added and decided: a zero extension
     no narrower than the load is the value (a set); a narrower one and
     a mask are not (a mask is `infer`'s bitextract); a sign extension
     from the load's width is the value, the compare's constant cut to
     that width when it is such an extension, nothing otherwise (new:
     it was dropped by the first fix).
  2. **The pick.** One entry a stall, the oldest first, left most of
     the queue unasked. Now: at a stall the entries not done are taken
     newest first, one after another, until `--solve-queries` queries
     are asked or none is left (a solver's find is expanded at once, as
     the generational search does; the count of execs, and so
     determinism, as before). Re-measured (as in 1; edges of seeds 1,
     2, 3; then the three campaigns' hand-offs: entries done of the
     queue, execs, queries, sat+missed, finds):

  *The leftovers' merge gate (2026-12-11, 67ff160; FT-1's and FT-5's).*
  unit, fmt, corpus, trace, trace-opt1, trace-defer (127 identical
  each), snapshot, fuzz 18, fuzz-boot 3, fuzz-bugs 16, fuzz-bus 23,
  fuzz-solve 48, agent, mcp, library 71, fork, python 174, ci, unpack
  370, io, io-net, io-usb: 0 failed, 0 skipped. The full gate runs with
  FT-12 stage 4 and FT-2's leftovers merged beside them.

     | app | without | `--solve-stalled 20` | `--solve-stalled 200` |
     |---|---|---|---|
     | PLC | 694 565 725 | 660 633 735 (all 256; 1359, 1237, 0, 78) | 809 611 740 (280 of 296; 1539, 1477, 0, 49) |
     | CNC | 461 391 373 | 471 472 377 (all 280; 1432, 1146, 17, 146) | 433 388 477 (all 324; 1639, 1310, 0, 84) |
     | Heat_Press | 199 199 199 | 199 199 199 (all 123; 455, 405, 0, 55) | 199 199 199 (all 128; 527, 471, 0, 14) |
     | PLC, M10f machine | 395 385 377 | 287 379 297 (all 177; 422, 242, 0, 106) | 379 412 379 (all 190; 523, 354, 0, 46) |
     | Soldering_Iron, M10f | 276 276 277 | 270 276 277 (all 385; 7931, 7441, 0, 128) | 275 275 273 (194 of 383; 5133, 4864, 0, 42) |
     | CVE-2020-10064, M10f | 564 614 556 | 612 614 548 (all 142; 529, 395, 23, 51) | 559 613 556 (all 139; 594, 453, 30, 9) |

     **What it shows:** every entry is now asked about, and the answers
     do reach new coverage as the campaign counts it (a "find": up to
     146 in three CNC campaigns) -- the first paragraph's "paths havoc
     already had" was wrong. **Edges still show no clear gain:** CNC
     and PLC are better in some seeds and worse in others, the M10f PLC
     is worse at N=20 (287 and 297 against 395 and 377: the hand-offs'
     finds fill the queue with entries havoc then draws from), the
     rest are level. The finds are new edges early that havoc reaches
     anyway within the budget. sym.c's table is unchanged by the pick
     (every cell as above, enumeration and z3). A path has few symbolic
     branches (PLC: 1237 queries over 259 entries, under 5 each):
     the 64-byte input is used up early in a run, and an answer never
     lengthens it. **Not done: an answer that lengthens the input**
     (the bytes read past its end symbolic, with the value the fuzzer
     gives an exhausted read): it changes what an exhausted exec is
     (today the read ends the run), so the tracker, the fuzzer's exec
     and the replay's comparison all move -- a stage of its own, and
     the measure above is its case (short paths, no gain).
  3. **A solve changed the machine** (new with `mmio`): fixed. The
     registry `Session.ensureModels` makes for the query is dropped
     with it (`dropModels`); one the machine had keeps its models. The
     older effect is fixed too: `lb_snapshot_take` keeps the fuzz input
     and `lb_snapshot_goto` brings it back. test_ladybug.py
     (`test_solve_leaves_the_machine_as_it_found_it`: after
     `solve(mmio=True)` and `goto`, a run and a plain solve are a fresh
     machine's), test_mcp.py's second solve compared with the first.
  4. **`prepare()` left `infer_values` off** (and the rounds `infer`):
     `Concolic.deinit` gives both back; unit test in solve.zig.
  5. **`--console-input`'s mapping had no test:** fuzz-solve runs the
     ESP32-C3 fuzz app (fuzz-boot's, from its boot snapshot and its
     well-formed packet) with `--console-input --solve-stalled 5`: 60
     execs, queries on console bytes, all sat+reached, finds, twice the
     same. (No unit test: the test sessions have no UART.)
     - Finding (older than S5, in `emu --sym console` too): from an
       all-zero console input the same target's first branch
       (0x42005472#1) is answered `console[2]` 0 -> 0x46 and the replay
       misses, 6 times in 200 execs. The console pairing matches a
       device read to a waiting console byte by value, and equal bytes
       cannot be told apart; the replay catches it (`sat+missed`). To
       fix in the pairing (by order, not value).
  6. `inferSet`'s tests and the gate fixture: in 1.
  7. AGENTS.md lists `build_io.sh g474busfuzz`.
  8. Minor, all fixed: a `--solver` that is not there is refused at the
     start (exit 2; the PATH is read for a solver asked for by name,
     never to choose one); `--solve-queries` without `--solve-stalled`
     is refused; an expansion that fails before its run counts no exec,
     its queries are tallied and no earlier exec's result is taken for
     it; the query files are numbered through the campaign
     (fuzz-solve-z3 counts them). **Stream bytes** are matched to a
     device read of equal value among the first 8 waiting
     (solve.zig, `source`): left as it is. A miscredit names the wrong
     byte of the same stream in a constraint; its answer then does not
     take the branch on its replay and is counted `sat+missed` -- no
     answer is used without that replay, so it costs a query, not
     soundness (the console finding above is this mechanism's cost).
  - Finding: with `--mmio-models-out` a campaign's hand-offs can miss
    while the models are still being inferred: CNC at N=20 has 5 to 7
    `sat+missed` per campaign, all in one early expansion (execs 85 to
    143), none at N=200, and none with the same models given up front
    (`--mmio-models`): a site's model made after the entry's path was
    recorded changes what the answer's run reads. Counted, not fatal.
  - Finding: CVE-2020-10064 on its M10f machine has `sat+missed`
    answers (23 and 30 above, all at 0x40db68) with the models given up
    front too: not the inference. The machine's interrupt trigger is
    S4's open finding (exception entry and return in the tracker);
    not separated further here.
  Gate (Debug and ReleaseFast of this code against the reference's
  ReleaseFast, z3 on PATH; --only unit, fmt, corpus, trace, snapshot,
  fuzz, fuzz-boot, fuzz-bugs, fuzz-bus, sym, sym-z3, sym-p2im,
  sym-p2im-z3, fuzz-solve, fuzz-solve-z3, mcp, python, library, agent):
  0 failed, 0 skipped. Corpus 127 of 127, trace 127 identical, snapshot
  127 restore exactly, fuzz 18, fuzz-boot 3 of 3, fuzz-bugs 16, fuzz-bus
  15, sym 143, sym-z3 158, sym-p2im 47, sym-p2im-z3 48, fuzz-solve 48
  (49 s Debug), fuzz-solve-z3 33, agent 17, mcp 28, library 40, python
  171. The full gate was not run.
- **SP. `ladybug diff --console-in` against a `qemu-m:` board depended
  on host timing** (S; the finding above, and two full gates since).
  QEMU read the file chardev's input-path on its main loop, while the
  vCPU ran beside it: a vCPU that got ahead read FR.RXFE (0x90) at the
  first FR read (instruction 57) or after a DR read whose next byte had
  not come (217, 274, 476), where ladybug's UART has every byte from
  reset and the next ready the instant DR is read. Reproduced: 8
  parallel runs beside 24 CPU hogs and a dd, 7 of 16 failed.
  *Done (2026-12-11).* diff.py's qemu_m_trace now, with console input,
  starts QEMU at -S with the chardev mux=on and a QMP socket, waits
  (/proc's fdinfo) until QEMU has read min(size, 33) bytes of the file
  -- the PL011's one-deep FIFO takes the first, the mux buffers 32 --
  and only then `cont`s. A DR read's qemu_chr_fe_accept_input then
  hands the PL011 the next byte from the mux inside the read
  (mux_chr_accept_input), on the vCPU: QEMU's input is in guest time,
  as ladybug's, whatever the host. `-echr 256` turns the mux's Ctrl-A
  escape off so every byte is input. `reference.console_held` (json.md)
  says how many bytes were held; past 33 the mux refills from the file
  on the main loop again, so input longer than that is exact only that
  far (docs/mcp.md says so; not fixed: no QEMU chardev holds more for
  a frontend). Tests: test_diff.py's test_console_input_agrees_with_qemu
  now also asserts all 8 bytes held and the whole program compared to
  its halt; test_console_input_with_ctrl_a_agrees_with_qemu (fails at
  460 without -echr). Under the same load: 0 of 48 failed. A
  deliberate model fault (uart.lua without FR.RXFF) still fails it, at
  57 (0x80 against QEMU's 0xc0).
  *The console-input fix's merge gate (2026-12-11, b15d301; fmt, mcp,
  bdiff, python, ci):* 0 failed, 0 skipped, python 167.
**Order.** After M32's BUG items (FT-1's parsers start on BUG-3's cursor
and mutation test, FT-5 needs BUG-5's sanitizer and netdev fixes). FT-1
and FT-2 first, in parallel (src/analysis and src/arch/arm/m do not
meet): they widen what can be rehosted at all. FT-7 a family at a time
beside them, the STM32H7 first. FT-5 next. FT-12 and FT-13 are the two
large ones and each gets its design reviewed before any code: FT-12's
shared clock touches the schedule (ST-3's policies, EX-7), FT-13 the IR.

**Ideas only -- not planned.** Nothing below is committed to, ordered or
designed: they are suggestions the audit made, kept so they are not
thought of twice. None is to be started, by a person or an agent, until
the user picks it and it moves up into a milestone with a design.
- **FT-3. RTOS tasks in the debugger, the GDB stub and MCP** (M). The
  stub's threads are cores (gdbstub.zig:497); a FreeRTOS, Zephyr or
  ThreadX task is not one. Task lists, a backtrace per task, "which
  task wrote this" for the last-writer query, a `tasks` MCP tool.
  Builds on triage's RTOS and version findings, identify's signatures
  and the sanitizer's allocator hooks. Reference: the agent bench's
  pinned Zephyr 3.7.1 and FreeRTOS V11.1.0 images against GDB on QEMU
  with the projects' own thread-awareness scripts.
- **FT-4. Debug output channels** (S). Much field firmware logs only
  over SEGGER RTT or ITM: find the RTT control block and serve its up
  and down buffers as a console, ITM stimulus ports as console output
  (ITM/SWO is an import format for recordings today, docs/hw-trace.md),
  semihosting on RISC-V. Reference: QEMU's semihosting consoles; RTT
  against a board's recording (`diff --ref hw:`).
- **FT-6. Fault injection (`ladybug glitch`)** (M). Secure boot and
  readout checks under an instruction skip or a bit flip in a fetched
  opcode, a register or a load, over a window, from a snapshot per
  attempt, the outcomes classified, `--json`. Builds on forks, `on_pc`
  (which can skip an instruction) and `inject.RegSink`. Reference: a
  pinned bootloader with a compare known to fall to a skip, the
  campaign deterministic, and a published glitch simulator's results
  on the same image.
- **FT-8. MCP resources, prompts, progress** (S). `resources/list` and
  `prompts/list` answer empty (mcp.py:2068). The console, the MMIO
  report, the machine file and the snapshot tree as resources, the
  rehost skill as a prompt, progress and cancellation on a long `run`,
  `fuzz` or `compare`. After RE-5, which says whether agents use the
  server at all. Reference: protocol conformance cases in the mcp
  check, and the bench's rounds before and after.
- **FT-9. Components and known-vulnerable versions** (S). triage finds
  the RTOS, SDK, libraries and compiler with versions. Missing:
  CycloneDX or SPDX output, an advisory table shipped with the release
  (no network), a `ladybug ci` check kind. Reference: pinned builds of
  known versions give exactly the expected component list.
- **FT-10. A harness proposed** (M). Rank entry points from `dataflow`'s
  taint sources and identify's receive and parse functions, and write
  the injection block and the seeds for `fuzz --start pc=SYMBOL`; done
  by hand today. Reference: on the io apps and the P2IM images the
  proposed harness finds the planted crash within the hand-written
  one's budget.
- **FT-11. A Debug Adapter Protocol server** (M). Reverse debugging
  from an editor: step back, reverse continue, the last writer as a
  data breakpoint, a peripheral register view from the SVD
  (analysis/svd.zig). Builds on the debugger's reverse execution and
  the timeline. Reference: a scripted DAP client against the GDB
  stub's answers on the same run.
- **FT-14. Frontends by what the field runs** (L each). MIPS64 and
  big-endian ARM kernels (routers), then AVR; PowerPC e200/VLE and
  TriCore (automotive); MSP430. docs/frontends.md has the contract and
  the checklist. Only those QEMU runs can be held to the standard: it
  has MIPS64, AVR, PowerPC and TriCore, no MSP430 upstream.

## 5. Lessons carried over

These cost real time to find the first time. They are not obvious from the KVM
documentation, and they should not have to be rediscovered.

- **`kvm_segment.limit` is the scaled byte limit, not the raw descriptor
  field.** KVM does `if (var.g) var.limit >>= 12` when it builds a descriptor,
  so a flat segment is `limit = 0xffff_ffff, g = 1`. Firecracker passes
  `0xfffff` and gets away with it only because 64-bit mode ignores segment
  limits; that shortcut breaks in 32-bit protected mode.
- **Do not create the in-kernel irqchip by default.** With it, `hlt` blocks the
  vCPU in the kernel; without it, `hlt` comes back as `KVM_EXIT_HLT`, which is
  what an RE tool wants. Keep it behind `--irqchip`.
- **Identity-map past the end of RAM, on purpose.** A mapped page over a hole
  produces an MMIO exit that can be answered and logged; an unmapped one
  produces a page fault the guest cannot survive with no IDT. Clamping the map
  to RAM size silently breaks every MMIO feature.
- **A `#BP` exit reports `debug.pc` at the `int3`, not after it.** So RIP needs
  no adjustment when reporting a breakpoint — but the original byte does need
  restoring before resuming.
- **Re-arm a stepped-off breakpoint before any early return** in the `#DB`
  handler. A watchpoint firing on the same instruction otherwise leaves the
  breakpoint permanently disarmed.
- **`KVM_RUN` returning `EINTR` is a normal exit**, with `exit_reason` already
  set to `KVM_EXIT_INTR`. Treat it as success.
- **`KVM_GET_SUPPORTED_CPUID` returns `E2BIG`** on hosts with more leaves than
  the buffer holds, writing the count it needs into `nent`. Grow and retry, or
  the guest gets no CPUID at all.
- **Set the TSS and identity-map addresses before creating any vCPU**, and put
  them outside guest RAM. Intel hosts without unrestricted guest mode need
  them, and they cannot be set later.
- **An empty IDT is a feature.** Unhandled exceptions become triple faults,
  which surface as a clean stop with registers instead of vanishing into a
  handler.
- **An exit budget does not bound time.** `max_exits` is checked between exits,
  and a guest spinning in `jmp $` produces none. What stops one is a signal:
  `KVM_RUN` returns `EINTR` and the loop notices. Do not let `run()` clear the
  interrupt flag on entry, or a Ctrl-C that lands a moment early is swallowed.
- **Zig will not let a local shadow a method name**, which is a real nuisance
  for `regs`/`sregs`. Naming the accessors `getRegs`/`getSregs` to match the
  vCPU wrappers reads better than renaming every local anyway.
- **Flush device output before printing a stop summary.** The guest writes to
  a buffered stdout and ladybug to stderr; without a flush the guest's last
  line lands *after* "guest halted", which reads as though it never ran.
- **`objcopy -O binary` bases the output at the lowest allocated section**, not
  at the lowest program header. For the examples that is `.text` at 1 MiB, so
  the flat images and ladybug's default load addresses agree -- but it is worth
  checking rather than assuming when a link script grows a section.
- **A closed tagged union beats an interface for devices.** The set is ours and
  small; dispatch becomes a switch, and no one has to answer who owns the
  device object or keeps the vtable alive.
- **A device exit does not retire an instruction.** KVM has already stepped RIP
  past the `out` and comes back only for the data, so a tracer that prints a
  line per loop iteration prints the *next* instruction twice around every port
  access. Gate trace output on an instruction actually having retired -- a #DB
  -- not on going round the loop.
- **Check the hardware's watchpoint rules where the argument can be named.**
  Alignment and length are enforced in `encodeDebugRegs` because that is the
  real invariant, but doing it *only* there means the user sees a bare error
  long after the argument that caused it scrolled away.
- **Leave RIP out of a register delta.** It changes on every instruction, so
  including it makes every trace line look like a change and buries the ones
  that matter.
- **A snapshot must not capture the debugger's own `int3` bytes.** Lift the
  breakpoints before the capture and re-plant them after, and re-plant again
  after a restore -- the file holds the guest's code, so a restore leaves every
  breakpoint lifted whatever the bookkeeping believes.
- **Do not hand out slices into a scratch buffer** from a command parser. The
  repeat-on-blank-line feature holds a command long past the line it was parsed
  from, so arguments have to be owned by value.
- **`Io.Reader.takeDelimiter` peeks rather than consumes.** On `StreamTooLong`
  the oversized line is still in the buffer, so a REPL that just reports the
  error and loops will spin on it forever. Discard through the delimiter.
- **Sign-extend from the operand width before a signed IR comparison.** Values
  are carried as `u64` whatever their type, so a signed compare on an `i32` that
  skips the extension treats every negative number as a large positive one.
  That is precisely how a lifted comparison silently inverts, and it is
  invisible in a dump.
- **Lift a stepped-off breakpoint at entry, not at the stop.** Anything
  between a breakpoint stop and the next `KVM_RUN` -- a snapshot, a restore --
  may re-plant every `int3`, including the one under RIP. Lifting it lazily,
  just before entry, makes that harmless. And a restore that lands on a
  breakpoint address has to step over it on continue, as gdb does, or the guest
  can never get past it.
- **Linking libc changes what `std.posix.errno` means.** With libc linked it
  reads libc's `errno` global when the return value is -1; without, it
  decodes a raw syscall return. `linux.ioctl` is a raw syscall and never sets
  the global, so the moment libc arrived (for `dlopen`), every failed KVM ioctl
  started coming back as success -- -ENOTTY read as a huge positive count. Use
  `linux.errno` on anything that came from `std.os.linux`.
- **A random differential test finds what hand-picked ones do not.** Every
  hand-written and unicorn-generated lifter test passed while 32-bit
  `CMP`/`CMN` never set the flags: their encodings are the flag-setting forms
  with Rd == PC, and a guard for "Rd == PC with S is a branch" caught them.
  `tools/thumb_fuzz_diff.py` found it in the first hundred programs. Run it
  after any lifter change. Match unicorn's states by address, not by step
  count: it single-steps an IT instruction together with the next one.
- **Print IR constants with an `0x` prefix.** A bare `$20` reads as twenty. It
  cost nothing to fix and would have cost an hour to diagnose.

---

## 6. Open decisions

*Rewritten 2026-12-09 (M32 DOC-1). What was settled is listed at the end,
in a line each.*

**Speed: no longer an exit condition.** "Every Linux boot at 3x QEMU or
better" was missed by SP-3, SP-4 and SP-5 (§1's numbers), and SP-5's last
experiments measured no gain. M32 SP-6 drops it as a milestone's exit
condition and takes up speed where ladybug is used instead: measure the
lift's share first, an AArch64 JIT backend (every arm64 build interprets
today), translations cached on disk only if the measurement says so.
Open: whether a new target is set once SP-6's measurements are in, and
on what (rehosting runs and fuzzing throughput rather than boots).

**A non-exact mode.** One host thread per core (`"schedule": "threads"`,
M32 SP-6 item 3), for fuzzing and rehosting on multi-core guests -- the
only large gain left for the two-core boots. Exact stays the default and
the gate's. Open: how a non-exact run is judged (console content and
wall time, not traces), how a user is told a run was not exact (the
`--json` object, the trace header), and whether a snapshot taken in one
mode may be restored in the other.

**What has never run where it will be used** (M32 RW-1). The GitHub
Action on GitHub (it creates a repository on the user's account: the
user's go-ahead), the macOS builds executed (the aarch64-linux one ran
under qemu-user, not hardware), the arm64 Docker image (no Arch Linux
arm64 base), `usbip attach` through the kernel's vhci-hcd (root and the
module: the user's call). Until each has run once its documentation is a
claim, and the README should say which.

**The KVM half.** M1-M4's hypervisor (src/kvm/ since M32 ST-14) boots
x86 guests and backs kvmcheck; the emulator does not need it. Open:
whether it keeps growing or stays the x86 lockstep oracle and fast path
it is now.

**Settled.**
- *Disassembly*: native decoders for every frontend, held by the gate to
  capstone's, objdump's or llvm-objdump's output; capstone optional
  behind `-Dcapstone`.
- *The engine*: the exact interpreter is authoritative; the optimiser,
  JIT, chaining and traces must produce its trace byte for byte (M12.P
  onwards).
- *Where KVM and the IR meet*: a snapshot (kvmcheck runs KVM to a point
  and the interpreter in lockstep from there).
- *Zig*: 0.16.0; a release changes APIs, expect a pass per release.
- *Several cores*: one thread, cores in turn as QEMU's round-robin TCG
  (M19); the threaded mode above is in addition, not instead.

## 7. Risks

- **What QEMU's host timing decides, exactness cannot follow.** Where
  QEMU's schedule depends on host races -- whose main loop wins a warp,
  a kick timer not restarted (M31: armv7's two cores at 19.40G
  instructions) -- ladybug takes one deterministic choice and the
  traces part there. These are found by running long, written down
  with where they part, and not chased; a new one looks like a bug
  until shown otherwise.
- **The gate is the standard, so its blind spots are the project's.**
  M32 BUG-1 found it passing on nothing (an empty suite, a skip read as
  a pass). Every check now counts its cases and skips fail the gate, but
  a check that compares the wrong thing still passes: new checks are
  shown failing once (a mutation, a wrong reference) before they count.
- **A failure seen only under load.** snapshot's netduinoplus2 restore
  came back empty twice in full gates (t_it, t_except): another check
  rebuilding a C plugin between the take and the restore (M32 RW-1,
  fixed). The lesson stands: a gate check that rewrites shared files
  makes its neighbours' failures look like load.
- **Never run on real hardware or real hosts** (§6): what is only
  read can be wrong in ways the gate cannot see.
- **Zig release churn** will break the build periodically.
  `minimum_zig_version` makes the failure legible.
- **KVM-dependent tests skip on a host without `/dev/kvm`**, and a skip
  is not a pass: run the gate on a KVM host.
