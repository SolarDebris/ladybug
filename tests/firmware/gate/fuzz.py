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
                 their recorded stats and models (M27 AG-3), and Zephyr's
                 CVE-2021-3329 sample its 13 inferred value sets, site by
                 site (M33 FT-13) (Xtensa and the C3 skipped without their
                 toolchain and ROM)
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
  fuzz-bus       fuzz_bus_check.py: fuzzing through the bus devices, typed
                 (PLAN.md M33 FT-5) -- firmware/io/stm32g474-busfuzz's three
                 planted bugs (a SPI flash header's length, a sensor's
                 data-ready interrupt timing, its FIFO count) each found
                 from a typed seed of its device's stream at the recorded
                 exec, twice, the crash replaying alone to the same stop
                 and instruction count; beside it plain "unmapped": "fuzz"
                 on the same budget, as measured; and the data-ready pin
                 on nrf.lua's TWIM and esp_bus.lua's I2C (fuzz/arch/busint.c
                 on a Cortex-M4 and the ESP32-C3) found from its typed
                 gaps, replayed, and not without them (skipped without
                 firmware/build_io.sh g474busfuzz's image, fuzz/arch's, or
                 the ESP32-C3's ROM)
  sym            sym_check.py: concolic execution (PLAN.md M33 FT-13 S2)
                 -- fuzz/arch/sym.c's three checks cmplog cannot pass on a
                 Cortex-M3, RV32 and MIPS, from a snapshot at main: the
                 path's symbolic branches listed, each check's branch
                 flipped with the in-tree enumeration (a*3+b and the
                 record's checksum answered, the CRC's 32 bits refused
                 with exit 5 and its query kept), every answer replayed
                 in the run and alone from the snapshot to its win_*;
                 on the M3 also through a bitextract MMIO model, from
                 two seeds (4 bits unsat, 7 bits shifted answered); and
                 (S3) each win_* as --sym-target from the zero seed,
                 reached by the generational search alone (the CRC's not
                 by the enumeration: exit 5), every query counted, none
                 sat+missed or failed, the reaching input alone reaching it;
                 (S4) --sym-mmio on sym_mmio.c's waits and sym_line.c's
                 line reader (each branch kept both ways: both its
                 targets reached)
  sym-z3         sym_check.py --z3: the same with z3 as the solver, all
                 three answered, CRC included, and all three targets
                 reached by the search, z3 answering a run's queries in
                 one process (skipped without z3 on the PATH or
                 $LADYBUG_SMT)
  sym-p2im       sym_check.py --p2im (ReleaseFast): Fuzzware's own 66
                 targets (groundtruth.csv) on its 46 P2IM unit-test images,
                 pinned by sym_p2im.sha256, each a --sym-target search
                 with --sym-mmio (S3, S4) from the all-0x00 seed, then the
                 all-0xff one, on an "unmapped": "fuzz" machine from its
                 config.yml (regions in 4 KiB pages, as Fuzzware maps
                 them); every case reached is confirmed by its input's own
                 instruction trace with its models, and the 41 recorded
                 must be; every query's outcome counted, a sat answer that
                 misses or a failed query a failure; K64F-RIOT-GPIO_INT's
                 bit-band input attributed (skipped without
                 firmware/fetch.sh's Fuzzware tree or llvm-nm; ~13 min)
  sym-p2im-z3    the same with z3 answering the queries, 42 recorded
                 (skipped without z3; ~13 min)
  fuzz-solve     fuzz_solve_check.py: `fuzz --solve-stalled` (PLAN.md M33
                 FT-13 S5) -- on sym.c's Cortex-M3, RV32 and MIPS images a
                 campaign of a fixed seed and budget from the zero seed:
                 with the option (the in-tree enumeration) a queue entry
                 reaches win_lin and win_rec, each replayed alone, the
                 CRC's query counted no-solver, no answer sat+missed or
                 failed, the hand-offs' runs inside the budget; twice the
                 same result and queue, and the same with no solver on
                 the PATH; without the option no win_* in the same
                 budget; a typed input's stream on stm32g474-busfuzz's
                 sensor task: `emu --sym fuzz:i2c1.sensor` flips a branch
                 through the FIFO count the device handed over, the answer
                 the seed's container with that record's byte changed,
                 and a campaign's hand-offs answer through it; a
                 --console-input campaign of the ESP32-C3 fuzz app, its
                 queries on console bytes all sat+reached; the option's
                 refusals (--solve-queries or --solver without it, a
                 solver that is not there) (skipped without the images: make in
                 tests/firmware/fuzz/arch, firmware/build_io.sh
                 g474busfuzz)
  fuzz-solve-z3  the same with --solver z3: win_crc too, every query
                 answered, twice the same (skipped without z3)
"""

from . import C, HERE

CHECKS = [
    C("fuzz", [f"{HERE}/fuzz_check.py", "--ladybug", "{lb}"], cpu=6, est=60),
    C("fuzz-boot", [f"{HERE}/fuzz_boot_check.py", "--ladybug", "{lb}"], mem=1, est=100),
    C("fuzz-bugs", [f"{HERE}/fuzz_check.py", "--ladybug", "{lb}", "--m28"], cpu=6, est=60),
    C("fuzz-bus", [f"{HERE}/fuzz_bus_check.py", "--ladybug", "{lb}"], est=60),
    C("sym", [f"{HERE}/sym_check.py", "--ladybug", "{lb}"], est=20),
    C("sym-z3", [f"{HERE}/sym_check.py", "--ladybug", "{lb}", "--z3"], est=20),
    # Measured on ReleaseFast: ~1180 s and ~1153 s at S4, ~770 s and ~745 s
    # after its proofreading fixes (PLAN.md M33 FT-13).
    C("sym-p2im", [f"{HERE}/sym_check.py", "--ladybug", "{fast}", "--p2im"], est=770),
    C("sym-p2im-z3", [f"{HERE}/sym_check.py", "--ladybug", "{fast}", "--p2im", "--z3"], est=745),
    C("fuzz-solve", [f"{HERE}/fuzz_solve_check.py", "--ladybug", "{lb}"], est=50),
    C("fuzz-solve-z3", [f"{HERE}/fuzz_solve_check.py", "--ladybug", "{lb}", "--z3"], est=15),
]

QUICK_TIER = ()
QUICK = {}
SUMMARY = {}
