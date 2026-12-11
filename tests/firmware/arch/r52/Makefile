# Cortex-R52 (ARMv8-R AArch32) bare-metal tests on QEMU's mps3-an536,
# entered in Hyp mode on its first core (PLAN.md M33 FT-2 stage 3):
#   qemu-system-arm -M mps3-an536 -kernel build/t_cp15.elf
CC := clang
CFLAGS := --target=armv8r-none-eabi -mcpu=cortex-r52 -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -Wno-inline-asm \
          -mfloat-abi=soft -Isrc
TESTS := t_cp15 t_hyp t_mpu t_mpu_t t_mpu2 t_mpu2_t t_s2fault t_gic t_gic_t t_timer t_timer_t t_gic2 t_htimer t_vgic t_vgic_t
all: $(TESTS:%=build/%.elf)
build/start.o: src/start.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
# t_mpu and t_mpu2 again as Thumb: the faults' return addresses, the T32
# encodings, a 16-bit load's syndrome.
build/t_mpu2_t.o: src/t_mpu2.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
# t_gic and t_timer as Thumb: the T32 encodings of MRC/MCR/MRRC/MCRR p15 and their
# traps' syndromes (IL), interrupts' return addresses.
build/t_gic_t.o: src/t_gic.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
build/t_timer_t.o: src/t_timer.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
# t_vgic as Thumb: virtual interrupts' return addresses, the traps' IL.
build/t_vgic_t.o: src/t_vgic.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -mthumb -c -o $@ $<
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
