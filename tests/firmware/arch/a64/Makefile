# AArch64 (ARMv8-A) ground-truth tests, QEMU virt (PL011 @ 0x09000000).
#   qemu-system-aarch64 -M virt -cpu cortex-a53 -kernel build/t_hello.elf
CC := clang
CFLAGS := --target=aarch64-none-elf -mcpu=cortex-a53 -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -mgeneral-regs-only -Wall -Wextra -Wno-unused-parameter
TESTS := t_hello t_alu t_ldst t_exc t_sys t_gicv3 t_el0 t_mmu t_gran t_timer t_simd t_crypto t_fp16 t_el3 t_el2 t_el2b t_el3b t_smp3 t_cnthctl t_excl t_aa32 t_el2c t_vgic t_smp4 t_aa32v8 t_vgic3 t_its t_aa32v82 t_wfe t_gicv3b t_gicv3c t_gic2s
all: $(TESTS:%=build/%.elf)
build/start.o: src/start.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/vectors.o: src/vectors.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
# SIMD&FP code: the rest of the suite is general-registers-only.
build/t_simd.o build/t_fp16.o: CFLAGS := $(filter-out -mgeneral-regs-only,$(CFLAGS))
build/t_crypto.o: CFLAGS := $(filter-out -mgeneral-regs-only,$(CFLAGS)) -march=armv8-a+crypto+crc
build/el3rt.o: src/el3rt.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
# The EL2/EL3 tests have el3rt's vector tables and run_at() too.
build/t_el3.elf: build/t_el3.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_el3.o: src/el3rt.h
build/t_el2.elf: build/t_el2.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_el2.o: src/el3rt.h
build/t_el2b.elf: build/t_el2b.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_el2b.o: src/el3rt.h
build/t_el2c.elf: build/t_el2c.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_el2c.o: src/el3rt.h
build/t_vgic.elf: build/t_vgic.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_vgic.o: src/el3rt.h
build/t_vgic3.elf: build/t_vgic3.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_vgic3.o: src/el3rt.h
build/t_gic2s.elf: build/t_gic2s.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_gic2s.o: src/el3rt.h
build/t_el3b.elf: build/t_el3b.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_el3b.o: src/el3rt.h
build/t_cnthctl.elf: build/t_cnthctl.o build/rt.o build/start.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o build/el3rt.o $< build/rt.o
build/t_cnthctl.o: src/el3rt.h
# t_smp3 has a _start of its own, for the second core.
build/t_smp3.elf: build/t_smp3.o build/rt.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ $< build/vectors.o build/el3rt.o build/rt.o
build/t_smp3.o: src/el3rt.h
# t_smp4 too (PLAN.md M29 EX-2).
build/t_smp4.elf: build/t_smp4.o build/rt.o build/vectors.o build/el3rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ $< build/vectors.o build/el3rt.o build/rt.o
build/t_smp4.o: src/el3rt.h
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/start.o build/vectors.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o $< build/rt.o
# t_aa32's EL0 program is A32/T32 (PLAN.md M25 EL-2): assembled for
# ARMv7-A, its text included into the AArch64 image as a blob.
build/aa32_user.bin: src/aa32_user.S
	@mkdir -p build
	$(CC) --target=armv7a-none-eabi -march=armv7-a -mfpu=neon-vfpv4 -c -o build/aa32_user.o $<
	llvm-objcopy -O binary -j .text build/aa32_user.o $@
build/aa32_blob.o: src/aa32_blob.S build/aa32_user.bin
	$(CC) $(CFLAGS) -c -o $@ src/aa32_blob.S
build/t_aa32.elf: build/t_aa32.o build/aa32_blob.o build/rt.o build/start.o build/vectors.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o $< build/aa32_blob.o build/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
# t_aa32v8's EL0 program: ARMv8-A's AArch32 additions (PLAN.md M29 CV-1).
build/aa32_v8.bin: src/aa32_v8.S
	@mkdir -p build
	$(CC) --target=armv8a-none-eabi -march=armv8-a+crc+crypto -mfpu=crypto-neon-fp-armv8 -c -o build/aa32_v8.o $<
	llvm-objcopy -O binary -j .text build/aa32_v8.o $@
build/aa32_v8blob.o: src/aa32_v8blob.S build/aa32_v8.bin
	$(CC) $(CFLAGS) -c -o $@ src/aa32_v8blob.S
build/t_aa32v8.o: src/t_aa32.c
build/t_aa32v8.elf: build/t_aa32v8.o build/aa32_v8blob.o build/rt.o build/start.o build/vectors.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o $< build/aa32_v8blob.o build/rt.o
# t_aa32v82's EL0 program: what QEMU's max adds to AArch32 (PLAN.md M30 CV-3).
build/aa32_v82.bin: src/aa32_v82.S
	@mkdir -p build
	$(CC) --target=armv8a-none-eabi -march=armv8.6-a+fp16+fp16fml+bf16+i8mm+dotprod -mfpu=crypto-neon-fp-armv8 -c -o build/aa32_v82.o $<
	llvm-objcopy -O binary -j .text build/aa32_v82.o $@
build/aa32_v82blob.o: src/aa32_v82blob.S build/aa32_v82.bin
	$(CC) $(CFLAGS) -c -o $@ src/aa32_v82blob.S
build/t_aa32v82.o: src/t_aa32.c
build/t_aa32v82.elf: build/t_aa32v82.o build/aa32_v82blob.o build/rt.o build/start.o build/vectors.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o $< build/aa32_v82blob.o build/rt.o
