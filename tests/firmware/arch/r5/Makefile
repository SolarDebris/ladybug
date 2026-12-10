# Cortex-R5F (ARMv7-R) bare-metal tests on QEMU's xlnx-zcu102, booted on
# its first RPU core (PLAN.md M33 FT-2):
#   qemu-system-aarch64 -M xlnx-zcu102 -smp 6 \
#       -global xlnx-zynqmp.boot-cpu=rpu-cpu[0] -kernel build/t_cp15.elf
# t_alu, t_mul and t_eret are the v7a suite's, built for the R5 with this
# runtime; t_te is t_eret again with its vectors in Thumb under SCTLR.TE.
CC := clang
V7A := ../v7a/src
CFLAGS := --target=armv7r-none-eabi -mcpu=cortex-r5 -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -Wno-inline-asm -Isrc
FP := -mfpu=vfpv3-d16 -mfloat-abi=softfp
TESTS := t_cp15 t_alu t_mul t_mpu t_mpu_t t_mpux t_task t_eret t_te t_vfp
all: $(TESTS:%=build/%.elf)
build/start.o: src/start.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/t_alu.o: $(V7A)/t_alu.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/t_mul.o: $(V7A)/t_mul.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/t_eret.o: $(V7A)/t_eret.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/t_te.o: $(V7A)/t_eret.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -DTE -c -o $@ $<
build/t_vfp.o: src/t_vfp.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(FP) -c -o $@ $<
# t_mpu again as Thumb: the faults' return addresses and the T32 encodings.
build/t_mpu_t.o: src/t_mpu.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/start.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o $< build/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
