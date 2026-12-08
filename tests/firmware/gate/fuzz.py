"""The gate's checks of `ladybug fuzz`: the fuzzer's finds, snapshot fuzzing of
a booted system, CmpLog, the sanitizers and crash triage (PLAN.md M31 ST-6).

--list's entries:

  fuzz           fuzz_check.py: `ladybug fuzz` on each family (PLAN.md M23
                 FZ-1) -- A64, RV32, MIPS, Xtensa and the ESP32-C3 find
                 fuzz/arch/target.c's planted bug at the recorded exec with
                 the recorded input, twice, and it replays under emu
                 --input; with MMIO models the status poll is inferred; and
                 the Cortex-M parser campaign's stats and queue are FZ-1's
                 parent's; the P2IM PLC and CNC with inferred models give
                 their recorded stats and models (M27 AG-3) (Xtensa and
                 the C3 skipped without their toolchain and ROM)
  fuzz-boot      fuzz_boot_check.py: snapshot fuzzing of a booted system
                 (PLAN.md M23 FZ-2) -- RV32 Linux booted to a user program's
                 prompt, and an ESP-IDF app on the ESP32-C3 to its own,
                 snapshotted there and fuzzed through the console: each
                 finds target.c's planted bug at the recorded exec, twice,
                 and the find replays from the snapfile in a fresh process
                 to the same stop and instruction count (skipped without
                 firmware/build_riscv32.sh's and build_esp32c3.sh fuzz's
                 images)
  fuzz-bugs      fuzz_check.py --m28: CmpLog, the sanitizers and crash
                 triage (PLAN.md M28 FZ-3..5) -- FZ-1's five targets from an
                 all-zero seed with --cmplog crash at the recorded exec,
                 twice, and replay; fuzz/arch/heap.c on a Cortex-M3 and
                 RV32 with --sanitize --cmplog --json: its overflow,
                 use-after-free and double free as the recorded buckets,
                 twice, each minimised input clean without the sanitizer
"""

from . import C, HERE

CHECKS = [
    C("fuzz", [f"{HERE}/fuzz_check.py", "--ladybug", "{lb}"], cpu=6, est=60),
    C("fuzz-boot", [f"{HERE}/fuzz_boot_check.py", "--ladybug", "{lb}"], mem=1, est=100),
    C("fuzz-bugs", [f"{HERE}/fuzz_check.py", "--ladybug", "{lb}", "--m28"], cpu=6, est=60),
]

QUICK_TIER = ()
QUICK = {}
SUMMARY = {}
