# ARMv8-A's AArch32 bare-metal tests (PLAN.md M29 CV-1), QEMU virt with the
# 32-bit `max` CPU (an AArch32-only Cortex-A57 and later features):
#   qemu-system-arm -M virt -cpu max -kernel build/t_v8.elf
# The runtime (start.S, rt.c, svc.c, link.ld) is the v7a suite's.
CC := clang
RT := ../v7a/src
CFLAGS := --target=armv8a-none-eabi -march=armv8-a+crc+crypto -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -DUART_BASE=0x09000000 -I$(RT)
FP := -mfpu=crypto-neon-fp-armv8 -mfloat-abi=softfp
# t_v82: what QEMU's max adds (FP16, RDM, DotProd, FHM, FCMA, BF16, I8MM,
# JSCVT, SB; PLAN.md M30 CV-3).
FPX := -march=armv8.6-a+fp16+fp16fml+bf16+i8mm+dotprod
TESTS := t_v8 t_v8_t t_v82 t_v82_t t_wfe t_wfe_t t_idregs t_pcalign
all: $(TESTS:%=build/%.elf)
build/start.o: $(RT)/start.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/rt.o: $(RT)/rt.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/svc.o: $(RT)/svc.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
# t_pcalign is the v7a suite's source, on the 32-bit max.
build/t_pcalign.o: $(RT)/t_pcalign.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/t_v8.o: src/t_v8.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(FP) -c -o $@ $<
# t_v8 again as Thumb: the T32 encodings of the same instructions.
build/t_v8_t.o: src/t_v8.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(FP) -mthumb -c -o $@ $<
build/t_v82.o: src/t_v82.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(FPX) $(FP) -c -o $@ $<
build/t_v82_t.o: src/t_v82.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(FPX) $(FP) -mthumb -c -o $@ $<
build/t_wfe.o: src/t_wfe.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
# t_wfe again as Thumb (PLAN.md M30 EX-4).
build/t_wfe_t.o: src/t_wfe.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
# t_idregs: the v7a suite's, on `max` (PLAN.md M32 EX-7).
build/t_idregs.o: $(RT)/t_idregs.c $(RT)/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/svc.o build/start.o $(RT)/link.ld
	ld.lld -T $(RT)/link.ld -o $@ build/start.o $< build/rt.o build/svc.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
