# Cortex-R52 (ARMv8-R AArch32) bare-metal tests on QEMU's mps3-an536,
# entered in Hyp mode on its first core (PLAN.md M33 FT-2 stage 3):
#   qemu-system-arm -M mps3-an536 -kernel build/t_cp15.elf
CC := clang
CFLAGS := --target=armv8r-none-eabi -mcpu=cortex-r52 -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -Wno-inline-asm \
          -mfloat-abi=soft -Isrc
TESTS := t_cp15
all: $(TESTS:%=build/%.elf)
build/start.o: src/start.S
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o build/start.o src/link.ld
	ld.lld -T src/link.ld -o $@ build/start.o $< build/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
