# ARMv8.1-M mainline (Cortex-M55, secure) tests, QEMU mps3-an547.
# Integer-only (soft-float ABI) except where a test enables the FPU itself.
CC := clang
CFLAGS := --target=thumbv8.1m.main-none-eabi -mcpu=cortex-m55 -mfloat-abi=soft -mthumb -O1 -g \
          -ffreestanding -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter
TESTS := t_hello t_lob t_csel t_clrm
OUT := build
all: $(TESTS:%=$(OUT)/%.elf)
$(OUT)/%.o: src/%.c src/rt.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/rt.o src/link.ld
	ld.lld -T src/link.ld -o $@ $< $(OUT)/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o
