# ARMv7-A bare-metal tests, QEMU virt (32-bit, PL011 @ 0x09000000).
#   qemu-system-arm -M virt -cpu cortex-a15 -kernel build/t_hello.elf
CC := clang
CFLAGS := --target=armv7a-none-eabi -mcpu=cortex-a15 -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -DUART_BASE=0x09000000
TESTS := t_hello t_alu t_mul t_modes t_mmu t_gic_timer t_asid t_lpae t_dpage t_media t_gic2 t_vfp t_neon t_neon_t t_be t_be_t t_srs t_srs_t t_idregs t_idregs_a9 t_smp t_eret t_gic2b t_gic2c t_pcalign
all: $(TESTS:%=build/%.elf)
build/start.o: src/start.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/t_vfp.o: CFLAGS += -mfpu=vfpv4 -mfloat-abi=softfp
build/t_neon.o: CFLAGS += -mfpu=neon-vfpv4 -mfloat-abi=softfp
build/t_be.o: CFLAGS += -mfpu=neon-vfpv4 -mfloat-abi=softfp
# t_srs again as Thumb.
build/t_srs_t.o: src/t_srs.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
# t_be again as Thumb.
build/t_be_t.o: src/t_be.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -mfpu=neon-vfpv4 -mfloat-abi=softfp -c -o $@ $<
# t_neon again as Thumb: the T32 encodings of the same instructions.
build/t_neon_t.o: src/t_neon.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -mfpu=neon-vfpv4 -mfloat-abi=softfp -c -o $@ $<
# t_idregs again on QEMU's vexpress-a9 with its Cortex-A9 (virt takes no
# A9): the PL011 at 0x10009000, the image at 0x60010000 (PLAN.md M32 EX-7).
A9 := --target=armv7a-none-eabi -mcpu=cortex-a9 -marm -O1 -g -ffreestanding \
      -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -DUART_BASE=0x10009000
build/a9/%.o: src/%.c src/rt.h
	@mkdir -p build/a9
	$(CC) $(A9) -c -o $@ $<
build/a9/start.o: src/start.S
	@mkdir -p build/a9
	$(CC) $(A9) -c -o $@ $<
build/a9/link.ld: src/link.ld
	@mkdir -p build/a9
	sed 's/0x40010000/0x60010000/' $< > $@
build/t_idregs_a9.elf: build/a9/t_idregs.o build/a9/rt.o build/a9/svc.o build/a9/start.o build/a9/link.ld
	ld.lld -T build/a9/link.ld -o $@ build/a9/start.o build/a9/t_idregs.o build/a9/rt.o build/a9/svc.o
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/svc.o build/start.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o $< build/rt.o build/svc.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
