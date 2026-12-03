# ARMv7-A bare-metal tests, QEMU virt (32-bit, PL011 @ 0x09000000).
#   qemu-system-arm -M virt -cpu cortex-a15 -kernel build/t_hello.elf
CC := clang
CFLAGS := --target=armv7a-none-eabi -mcpu=cortex-a15 -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -DUART_BASE=0x09000000
TESTS := t_hello t_alu t_mul t_modes t_mmu t_gic_timer t_asid t_lpae t_dpage t_media t_gic2 t_vfp t_neon t_neon_t t_be t_be_t t_srs t_srs_t t_idregs t_smp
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
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/svc.o build/start.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o $< build/rt.o build/svc.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
