"""The gate's checks of operating system boots against QEMU: the kernels by
fingerprint, consoles byte for byte, nested KVM, AArch32 under arm64,
snapshotted boots, SeaBIOS (PLAN.md M31 ST-6).

--list's entries:

  riscv64h-kvm   linux/riscv_virt.py --h: Linux with KVM on the H hart boots
                 a nested kernel under kvmtool to its panic, then the shell;
                 the whole console QEMU's byte for byte (the ReleaseFast
                 build; skipped without firmware/build_riscv64h.sh's images)
  rv32-smp-console
                 linux/riscv_virt.py --smp 2: the RV32 two-hart boot to the
                 shell, the whole console QEMU 11's -icount one byte for
                 byte, every timestamp (PLAN.md M30 EX-4; the ReleaseFast
                 build; skipped without firmware/build_riscv32.sh's images)
  a32-smp-console
                 linux/armsr_armv7.py --smp 2: armsr armv7 on two A15s to
                 the shell, its console to the first console input against
                 QEMU 11's -icount one (-seed 1) line for line, every
                 timestamp (PLAN.md M30 EX-4; the ReleaseFast build;
                 skipped without the image)
  a64-smp-console, a64-smp-gicv3-console
                 linux/armsr_armv8.py --smp 2: armsr armv8 on two A57s (GICv2,
                 GICv3) to the shell, the console to the first console input
                 QEMU 11's -icount one (-seed 1) line for line, every
                 timestamp (PLAN.md M31 EX-6; the fast build; skipped
                 without the image)
  *-kernel       mips/kernel_check.py: the Malta kernels (both byte orders),
                 the RISC-V32, RISC-V64, RV64GC (M24) and RV64 H (RVF-4) ones, the x86-64 one (from
                 reset, through qboot), the Xtensa lx60 one and the AArch64
                 secure chain (TF-A, OP-TEE, Linux) against QEMU's trace, by
                 fingerprint; skipped without the images (firmware/fetch.sh,
                 firmware/build_riscv32.sh, build_riscv64.sh, build_riscv64gc.sh, build_riscv64h.sh,
                 build_x86_64.sh,
                 build_xtensa.sh, build_tfa.sh); rv32-smp-, rv64-smp-, a64-smp-,
                 a64-smp-gicv3- and a32-smp-kernel the two-core boots
                 (PLAN.md M19, M25), both
                 cores' trace by ladybug's own fingerprint
  a64-boot-stub  linux/boot_stub_check.py: armsr armv8 on one core from
                 reset, QEMU's -kernel boot stub first, its first 250,000
                 instructions against QEMU 11's trace (-icount, the tree it
                 passes; PLAN.md M30 EX-4; skipped without the image)
  a64-aa32-linux linux/arm64_aa32.py: a 32-bit static program under an arm64
                 Linux with COMPAT (PLAN.md M25 EL-2), its console and its
                 AArch32 instruction trace against QEMU's (the reference
                 build); skipped without firmware/build_arm64.sh's image;
                 a64-kvm-linux, linux/arm64_kvm.py: that kernel at EL2 with
                 KVM runs a nested Linux under kvmtool to its first console
                 line (PLAN.md M25 EL-1), the console QEMU's but for the
                 timestamps; a64-kvm-gicv3-linux the same on the GICv3
                 (ICH/ICV, the ITS; PLAN.md M29 CV-1)
  snapboot      linux/snapshot_boot_check.py: Linux boots (armsr armv8 on
                 GICv2, GICv3, two CPUs on each, the secure chain, armv7, RV32
                 with two harts) snapshotted mid-way, restored and run on:
                 snapfile and console the straight run's byte for byte, and
                 two straight runs' the same (PLAN.md M22); skipped without
                 the images
  x86-seabios    x86/seabios_check.py: SeaBIOS (QEMU's bios-256k.bin) on the
                 pc from reset past its boot prompt, its console QEMU's byte
                 for byte and 10M instructions by fingerprint; skipped
                 without that file or with another build of it
"""

from . import C, HERE, REPO, KERNEL

CHECKS = [
    # The OpenWrt Malta kernel against QEMU -icount's trace, by fingerprint
    # (PLAN.md M13, MIPS-4); skipped without the image (firmware/fetch.sh).
    C("malta-kernel", KERNEL + [f"{HERE}/mips/expected/malta-be.kernel.sha1",
                                f"{REPO}/firmware/images/linux/openwrt-23.05.5-malta-be-vmlinux-initramfs.elf"],
      mem=1, est=280),
    # ... and the little-endian one (MIPS-6).
    C("malta-le-kernel", KERNEL + [f"{HERE}/mips/expected/malta-le.kernel.sha1",
                                   "--machine", f"{REPO}/machines/malta-el.json",
                                   f"{REPO}/firmware/images/linux/openwrt-24.10.4-malta-le-vmlinux-initramfs.elf"],
      mem=1, est=280),
    # The RISC-V32 kernel under OpenSBI (PLAN.md M13, RV-4); skipped without
    # the image (firmware/build_riscv32.sh).
    C("riscv-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv-virt.kernel.sha1",
                                "--machine", f"{REPO}/machines/riscv-virt-linux.json",
                                f"{REPO}/firmware/images/linux/riscv32/Image"],
      mem=1, est=230),
    # ... and the RISC-V64 one (M20, RV64-5); skipped without the image
    # (firmware/build_riscv64.sh).
    C("riscv64-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64-virt.kernel.sha1",
                                  "--machine", f"{REPO}/machines/riscv64-virt-linux.json",
                                  f"{REPO}/firmware/images/linux/riscv64/Image"],
      mem=1, est=230),
    # The RV64GC one (M24, RVF-3: F, D and the B parts, a hard-float
    # userland); skipped without the image (firmware/build_riscv64gc.sh).
    C("riscv64gc-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64gc-virt.kernel.sha1",
                                    "--machine", f"{REPO}/machines/riscv64gc-virt-linux.json",
                                    f"{REPO}/firmware/images/linux/riscv64gc/Image"],
      mem=1, est=230),
    # The H hart's (M24, RVF-4: KVM built in; OpenSBI with H); skipped
    # without the image (firmware/build_riscv64h.sh).
    C("riscv64h-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64h-virt.kernel.sha1",
                                   "--machine", f"{REPO}/machines/riscv64h-virt-linux.json",
                                   f"{REPO}/firmware/images/linux/riscv64h/Image"],
      mem=1, est=230),
    # ... and that image's whole boot -- KVM, the nested guest under lkvm, the
    # shell -- its console QEMU's byte for byte (on the fast build: ~2.5G
    # instructions).
    C("riscv64h-kvm", [f"{HERE}/linux/riscv_virt.py", "--h", "--timeout", "900", "--ladybug", "{fast}",
                       "--record", "{scratch}/riscv64h.console",
                       "--compare", f"{HERE}/linux/expected/riscv64h-virt.qemu.console"], mem=1, est=60),
    # The x86-64 kernel on microvm under qboot, from reset (PLAN.md M14,
    # X86-6); skipped without the image (firmware/build_x86_64.sh).
    C("x86-kernel", KERNEL + [f"{HERE}/x86/expected/x86-microvm.kernel.sha1",
                              "--machine", f"{REPO}/machines/x86-microvm-linux.json",
                              f"{REPO}/firmware/images/linux/x86_64/bzImage"],
      mem=1, est=230),
    # The Xtensa lx60 kernel (dc233c; PLAN.md M20, XT-7); skipped without
    # the image (firmware/build_xtensa.sh).
    C("xtensa-kernel", KERNEL + [f"{HERE}/xtensa/expected/xtensa-lx60.kernel.sha1",
                                 "--machine", f"{REPO}/machines/xtensa-lx60-linux.json",
                                 f"{REPO}/firmware/images/linux/xtensa/Image.elf"],
      mem=1, est=230),
    # SeaBIOS on QEMU's pc from reset, past its boot prompt (PLAN.md M14,
    # X86-7): the console and a 10M-instruction fingerprint; skipped
    # without QEMU's bios-256k.bin of the pinned build.
    C("x86-seabios", [f"{HERE}/x86/seabios_check.py", "--ladybug", "{lb}"], mem=1, est=60),
    # The AArch64 secure boot chain -- TF-A, OP-TEE, Linux at EL2 (M20,
    # EL3-5); skipped without the images (firmware/build_tfa.sh).
    C("a64-secure-kernel", KERNEL + [f"{HERE}/linux/expected/tfa-virt.kernel.sha1",
                                     "--machine", f"{REPO}/machines/virt-a57-secure-linux.json",
                                     f"{REPO}/firmware/images/linux/tfa/Image"],
      mem=1, est=230),
    # Two cores (PLAN.md M19): the RISC-V32 and RISC-V64 Buildroot kernels
    # and the armsr armv8 one, both cores' interleaved trace (cpu=) by
    # fingerprint -- ladybug's own, its core 0's pc stream checked against
    # QEMU's -smp 2 when recorded (QEMU's own interleaving is not
    # repeatable under tracing); skipped without the images.
    C("rv32-smp-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv-virt-smp2.kernel.sha1",
                                   "--machine", f"{REPO}/machines/riscv-virt-linux-smp2.json",
                                   f"{REPO}/firmware/images/linux/riscv32/Image"],
      mem=1, est=230),
    # ... and the RV32 one's whole boot to the shell, its console QEMU's
    # byte for byte, every timestamp (PLAN.md M30 EX-4: the schedule is
    # QEMU -icount's turn for turn to the first console input).
    C("rv32-smp-console", [f"{HERE}/linux/riscv_virt.py", "--smp", "2", "--ladybug", "{fast}",
                           "--machine", f"{REPO}/machines/riscv-virt-linux-smp2.json",
                           "--record", "{scratch}/rv32-smp2.console",
                           "--compare", f"{HERE}/linux/expected/riscv-virt-smp2.qemu.console"], mem=1, est=30),
    C("rv64-smp-kernel", KERNEL + [f"{HERE}/riscv/expected/riscv64-virt-smp2.kernel.sha1",
                                   "--machine", f"{REPO}/machines/riscv64-virt-linux-smp2.json",
                                   f"{REPO}/firmware/images/linux/riscv64/Image"],
      mem=1, est=230),
    C("a64-smp-kernel", KERNEL + [f"{HERE}/linux/expected/armsr-armv8-smp2.kernel.sha1",
                                  "--machine", f"{REPO}/machines/virt-a57-linux-smp2.json",
                                  f"{REPO}/firmware/images/linux/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"],
      mem=1, est=230),
    # ... the armsr armv7 one on two Cortex-A15s (PLAN.md M25 MC-2) ...
    C("a32-smp-kernel", KERNEL + [f"{HERE}/linux/expected/armsr-armv7-smp2.kernel.sha1",
                                  "--machine", f"{REPO}/machines/virt-a15-linux-smp2.json",
                                  f"{REPO}/firmware/images/linux/openwrt-23.05.5-armsr-armv7-generic-initramfs-kernel.bin"],
      mem=1, est=230),
    # ... and its boot to the shell, the console to the first input QEMU
    # -icount's line for line, every timestamp (PLAN.md M30 EX-4).
    C("a32-smp-console", [f"{HERE}/linux/armsr_armv7.py", "--smp", "2", "--ladybug", "{fast}",
                          "--record", "{scratch}/armv7-smp2.console", "--timeout", "1200",
                          "--compare", f"{HERE}/linux/expected/armsr-armv7-smp2.qemu.console"],
      mem=1, est=190),
    # armsr armv8 on two A57s, GICv2 and GICv3: the console to the first
    # console input QEMU 11's -icount one (-seed 1), every timestamp
    # (PLAN.md M31 EX-6, run by hand until M32 BUG-1 gave the gate {fast}).
    C("a64-smp-console", [f"{HERE}/linux/armsr_armv8.py", "--smp", "2", "--ladybug", "{fast}",
                          "--record", "{scratch}/armv8-smp2.console", "--timeout", "1200",
                          "--compare", f"{HERE}/linux/expected/armsr-armv8-smp2.qemu.console"],
      mem=1, est=200),
    C("a64-smp-gicv3-console", [f"{HERE}/linux/armsr_armv8.py", "--smp", "2", "--gic", "3",
                                "--ladybug", "{fast}", "--record", "{scratch}/armv8-gicv3-smp2.console",
                                "--timeout", "1200", "--compare",
                                f"{HERE}/linux/expected/armsr-armv8-gicv3-smp2.qemu.console"],
      mem=1, est=200),
    # ... and on the GICv3, a redistributor per core (PLAN.md M25 MC-1).
    C("a64-smp-gicv3-kernel", KERNEL + [f"{HERE}/linux/expected/armsr-armv8-gicv3-smp2.kernel.sha1",
                                        "--machine", f"{REPO}/machines/virt-a57-gicv3-linux-smp2.json",
                                        f"{REPO}/firmware/images/linux/openwrt-23.05.5-armsr-armv8-generic-initramfs-kernel.bin"],
      mem=1, est=230),
    # The one-core arm64 boot from reset, QEMU's -kernel boot stub first
    # (PLAN.md M30 EX-4): 250,000 instructions against QEMU's trace.
    C("a64-boot-stub", [f"{HERE}/linux/boot_stub_check.py", "--ladybug", "{lb}", "--work", "{scratch}/stub"],
      mem=1, est=60),
    # A 32-bit process under an arm64 Linux with COMPAT (PLAN.md M25 EL-2):
    # its console and its AArch32 instructions against QEMU's; skipped
    # without firmware/build_arm64.sh's image.
    C("a64-aa32-linux", [f"{HERE}/linux/arm64_aa32.py", "--ladybug", "{fast}", "--work", "{scratch}/aa32"],
      mem=1, est=120),
    # ... and KVM in it (PLAN.md M25 EL-1): at EL2 it runs a nested Linux
    # to its first console line, the console QEMU's; skipped without
    # firmware/build_arm64.sh's kvm/Image.
    C("a64-kvm-linux", [f"{HERE}/linux/arm64_kvm.py", "--ladybug", "{fast}", "--work", "{scratch}/kvm"],
      mem=1.5, est=90),
    # ... and on the GICv3 (PLAN.md M29 CV-1): KVM over ICH/ICV, the
    # host's ITS and LPIs.
    C("a64-kvm-gicv3-linux", [f"{HERE}/linux/arm64_kvm.py", "--ladybug", "{fast}", "--gic", "3",
                              "--work", "{scratch}/kvm3"], mem=1.5, est=60),
    # A Linux boot snapshotted mid-way and restored ends in the straight
    # run's snapfile and console, byte for byte, and two straight runs agree
    # (PLAN.md M22, D1): armsr armv8 (GICv2, GICv3, two CPUs), the secure
    # chain, armsr armv7, RV32 with two harts; skipped without the images.
    C("snapboot", [f"{HERE}/linux/snapshot_boot_check.py", "--ladybug", "{lb}", "--jobs", "3"], cpu=3, mem=1.5,
      est=150),
]

QUICK_TIER = ()
QUICK = {}
SUMMARY = {}
