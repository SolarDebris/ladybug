# ARMv8-M mainline (Cortex-M33, secure) tests, QEMU mps2-an505.
#   make               M33 (thumbv8m.main)
#   make CPU=m23       M23 baseline variant (thumbv8m.base)
CPU ?= m33
TARGET_m33 := thumbv8m.main-none-eabi
TARGET_m23 := thumbv8m.base-none-eabi
MCPU_m33 := cortex-m33
MCPU_m23 := cortex-m23
CC := clang
CFLAGS := --target=$(TARGET_$(CPU)) -mcpu=$(MCPU_$(CPU)) -mcmse -mthumb -O1 -g \
          -ffreestanding -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter 
TESTS_m33 := t_hello t_sau_tt t_stacklimit t_baseline
TESTS_m23 := t_hello t_baseline
TESTS := $(TESTS_$(CPU))
OUT := build/$(CPU)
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
