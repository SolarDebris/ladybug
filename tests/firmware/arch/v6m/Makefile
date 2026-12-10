# ARMv6-M (Cortex-M0) ground-truth tests for the BBC micro:bit (nRF51822).
# Oracle: qemu-system-arm -M microbit (../../oracle_qemu.py --machine microbit).
CC := clang
CFLAGS := --target=thumbv6m-none-eabi -mcpu=cortex-m0 -mthumb -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -ffunction-sections
TESTS := t_hello t_alu t_ldst t_fault t_tail
all: $(TESTS:%=build/%.elf)
build/%.o: src/%.c src/rt.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<
build/%.elf: build/%.o build/rt.o src/link.ld
	ld.lld -T src/link.ld --gc-sections -o $@ $< build/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
