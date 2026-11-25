# AArch64 (ARMv8-A) ground-truth tests, QEMU virt (PL011 @ 0x09000000).
#   qemu-system-aarch64 -M virt -cpu cortex-a53 -kernel build/t_hello.elf
CC := clang
CFLAGS := --target=aarch64-none-elf -mcpu=cortex-a53 -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -mgeneral-regs-only -Wall -Wextra -Wno-unused-parameter
TESTS := t_hello t_alu t_ldst t_exc t_sys t_gicv3 t_el0 t_mmu t_gran t_timer t_simd t_crypto t_fp16 t_el3 t_el2 t_el2b t_el3b t_smp3 t_cnthctl t_excl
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
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/start.o build/vectors.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o build/vectors.o $< build/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
