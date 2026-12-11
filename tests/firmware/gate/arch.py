"""The gate's checks of the architectures against their oracles: every arch
suite against QEMU, the disassemblers against their references, the
differential fuzzers, x86 under KVM (PLAN.md M31 ST-6).

--list's entries:

  x86-fuzz       tools/x86_fuzz_diff.py: 100 random register programs
  x86-fuzz-mem   ... and 100 with memory operands, against unicorn
  x86-fuzz-32/16 ... 50 each in 32-bit protected and in real mode (memory
                 operands), against unicorn's UC_MODE_32 and UC_MODE_16
  x86-fuzz-sse   ... 50 + 50 (-mem) of SSE to SSE3 on edge-value XMM registers, half
                 with memory operands (XMM, MXCSR's controls, GPRs, flags)
  x86-kvm        kvm_check.py: each x86 test under KVM, the interpreter
                 started from a KVM snapshot at the start and every tenth
                 and compared register for register after every step
                 (skipped without /dev/kvm)
  *-disas        tools/{a64,mips,riscv,x86,xtensa}_disas_diff.py: each
                 disassembler against its reference on 60000 random words
                 (RISC-V's at both XLENs, and riscv(64)-gc-disas the gc
                 harts' F/D/B/Zicond, llvm-objdump where capstone 5 has
                 nothing; Xtensa's, objdump, for dc233c and lx106, skipped
                 without firmware/build_xtensa.sh's toolchain, and the
                 ESP32's against ESP-IDF's objdump, skipped without
                 firmware/build_esp32.sh's)
  a32-max-fuzz, a32-max-fuzz-t
                 tools/a32_fuzz_diff.py --max: 40 random programs of what
                 QEMU's max adds to AArch32 (FP16, RDM, DotProd, FHM, FCMA,
                 BF16, I8MM, JSCVT, SB), A32 and T32, against QEMU 11's
                 virt -cpu max, D0-D7/D16-D23 and FPSCR folded into every
                 line (PLAN.md M30 CV-3)
  riscv-gc-fuzz, riscv64-gc-fuzz
                 tools/riscv_fuzz_diff.py --oracle qemu: 30 random F/D/B
                 programs per XLEN against QEMU 11's gc hart, every
                 instruction's x, f and fcsr (PLAN.md M24)
  riscv64-h-fuzz tools/riscv_fuzz_diff.py --oracle qemu --hyp: 30 random
                 programs of H/VS/S/M CSR instructions, HLV/HSV, fences and
                 mode changes into VS/VU against QEMU 11's rv64 with h=on,
                 every instruction's x (PLAN.md M24 RVF-4)
  riscv-csr-fuzz, riscv64-csr-fuzz
                 tools/riscv_fuzz_diff.py --oracle qemu --fp --csr: 30
                 random F/D programs per XLEN with CSR instructions and
                 mstatus writes mixed in, against QEMU 11's gc hart
                 (PLAN.md M29 EX-3)
  riscv-trap-fuzz, riscv64-trap-fuzz
                 tools/riscv_fuzz_diff.py --oracle qemu --trap: 30 random
                 programs per XLEN of mip/mie/mideleg/medeleg writes, the
                 ACLINT's MSIP and mtimecmp, MIE/SIE, ECALL/EBREAK and
                 MRET/SRET to M, S and U (PMP open or not), with M and S
                 trap handlers, every instruction's trace line against
                 QEMU 11's gc hart on -icount (PLAN.md M30 EX-4)
  arch         arch/run_arch.py --trace: every ARM profile, MIPS32
                 (both byte orders), RV32IMAC, RV64IMAC, Xtensa (dc233c and lx106)
                 and x86-64 against QEMU, one job per
                 architecture
"""

from . import C, HERE, TOOLS

# run_arch.py's names, in report order (the arch line).
ARCHES = ("v6m", "dspvfp", "v8m", "v8m23", "v81m", "a32", "v7a", "v8a32", "a64", "mips", "mipsel", "riscv", "riscv64",
          "xtensa", "xtensa-lx106", "x86",
          # The M-profile MPU, one per core QEMU has (PLAN.md M33 FT-2).
          "mpu-m3", "mpu-m4", "mpu-m7", "mpu-m33", "mpu-m55",
          # The R profile: the Cortex-R5F on xlnx-zcu102's RPU, the
          # Cortex-R52 (ARMv8-R) on mps3-an536.
          "r5", "r52")
# ... and their seconds on a Debug build where it is more than a few.
ARCH_EST = {"a64": 650, "v7a": 360, "riscv": 140, "riscv64": 200, "a32": 50, "dspvfp": 25, "mips": 20,
            "mipsel": 20, "xtensa": 60, "xtensa-lx106": 40}
# ... and their peak memory, in GB, where it is more than a little.
ARCH_MEM = {"v7a": 4.0, "riscv": 5.5, "riscv64": 5.5}

CHECKS = [
    C("a64-disas", [f"{TOOLS}/a64_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=2),
    C("mips-disas", [f"{TOOLS}/mips_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=2),
    C("mipsel-disas", [f"{TOOLS}/mips_disas_diff.py", "--ladybug", "{lb}", "--count", "60000",
                       "--endian", "el"], est=2),
    C("riscv-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=2),
    C("riscv64-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000",
                        "--xlen", "64"], est=2),
    # The gc harts' F, D, B and Zicond (PLAN.md M24): capstone, and LLVM's
    # llvm-objdump where capstone 5 has nothing.
    C("riscv-gc-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000", "--gc"],
      est=4),
    C("riscv64-gc-disas", [f"{TOOLS}/riscv_disas_diff.py", "--ladybug", "{lb}", "--count", "60000", "--gc",
                           "--xlen", "64"], est=4),
    # ... and random F/D/B programs against QEMU 11 itself, every
    # instruction's x, f and fcsr compared.
    # QEMU max's AArch32 additions against QEMU 11 itself (PLAN.md M30 CV-3).
    C("a32-max-fuzz", [f"{TOOLS}/a32_fuzz_diff.py", "--ladybug", "{lb}", "--max", "--programs", "40",
                       "--length", "20"], est=30),
    C("a32-max-fuzz-t", [f"{TOOLS}/a32_fuzz_diff.py", "--ladybug", "{lb}", "--max", "--thumb", "--programs", "40",
                         "--length", "20", "--seed", "2"], est=30),
    C("riscv-gc-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                        "--bitmanip", "--programs", "30", "--length", "60"], est=60),
    C("riscv64-gc-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                          "--bitmanip", "--programs", "30", "--length", "60", "--xlen", "64"], est=60),
    # The H extension (PLAN.md M24 RVF-4): random programs in every mode,
    # VS and VU included, against QEMU 11's rv64 with h=on.
    C("riscv64-h-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--hyp",
                         "--programs", "30", "--length", "80", "--xlen", "64"], est=120),
    # QEMU 11's CSR ways on the older harts (PLAN.md M29 EX-3): CSRRS/CSRRC
    # of a zero register writing nothing, mstatus's SXL/UXL, sie/sip.
    C("riscv-csr-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                         "--csr", "--programs", "30", "--length", "60"], est=60),
    C("riscv64-csr-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--fp",
                           "--csr", "--programs", "30", "--length", "60", "--xlen", "64"], est=60),
    # ... and interrupts, delegation and xRET with trap handlers (PLAN.md
    # M30 EX-4): the interrupt order, MRET's fault and its stale tval.
    C("riscv-trap-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--trap",
                          "--programs", "30", "--length", "60"], est=60),
    C("riscv64-trap-fuzz", [f"{TOOLS}/riscv_fuzz_diff.py", "--ladybug", "{lb}", "--oracle", "qemu", "--trap",
                            "--programs", "30", "--length", "60", "--xlen", "64"], est=60),
    C("x86-disas", [f"{TOOLS}/x86_disas_diff.py", "--ladybug", "{lb}", "--count", "60000"], est=5),
    # Xtensa's reference is binutils' objdump (capstone 5 has none), from
    # firmware/build_xtensa.sh's toolchain: skipped without it.
    C("xtensa-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "60000"], est=5),
    C("xtensa-lx106-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "60000",
                             "--core", "lx106"], est=5),
    # The ESP32's core against ESP-IDF's xtensa-esp32-elf objdump
    # (firmware/build_esp32.sh): skipped without it.
    C("xtensa-esp32-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "60000",
                             "--core", "esp32"], est=5),
    # The ESP32-S3's core and TIE against ESP-IDF's xtensa-esp32s3-elf
    # objdump (PLAN.md M23, ESP-3): skipped without it.
    C("xtensa-esp32s3-disas", [f"{TOOLS}/xtensa_disas_diff.py", "--ladybug", "{lb}", "--n", "200000",
                               "--core", "esp32s3"], est=10),
    C("x86-fuzz", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "100"], est=30),
    C("x86-fuzz-mem", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "100", "--mem"],
      est=30),
    C("x86-fuzz-32", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--mem",
                      "--mode", "32"], est=15),
    C("x86-fuzz-16", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--mem",
                      "--mode", "16"], est=15),
    C("x86-fuzz-sse", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--sse"], est=15),
    C("x86-fuzz-sse-mem", [f"{TOOLS}/x86_fuzz_diff.py", "--ladybug", "{lb}", "--programs", "50", "--sse",
                           "--mem"], est=15),
    C("x86-kvm", [f"{HERE}/kvm_check.py", "--ladybug", "{lb}"], cpu=2, mem=1.5, est=40),
] + [C(f"arch-{a}", [f"{HERE}/arch/run_arch.py", "--arch", a, "--trace", "--ladybug", "{lb}",
                     "--max-insns", "300000"], group="arch", est=ARCH_EST.get(a, 20),
                     mem=ARCH_MEM.get(a, 0.25)) for a in ARCHES]

QUICK_TIER = ("a64-disas", "mips-disas", "mipsel-disas", "riscv-disas", "riscv64-disas", "riscv-gc-disas",
              "riscv64-gc-disas", "x86-disas", "xtensa-disas", "xtensa-lx106-disas", "xtensa-esp32-disas",
              "xtensa-esp32s3-disas", "arch")
QUICK = {}
SUMMARY = {}
