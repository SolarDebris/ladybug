# A32 ground-truth tests. Default: ARMv5TE (ARM926) on QEMU versatilepb.
#   make               v5te / versatilepb (PL011 @ 0x101f1000)
#   make ARCH=v4t      ARMv4T (ARM7TDMI, no DSP/CLZ)
#   make ARCH=v7a UART=0x10009000   ARMv7-A (vexpress-a9)
ARCH ?= v5te
UART ?= 0x101f1000
CPU_v4t := arm7tdmi
CPU_v5te := arm926ej-s
CPU_v7a := cortex-a9
TARGET_v4t := armv4t-none-eabi
TARGET_v5te := armv5te-none-eabi
TARGET_v7a := armv7a-none-eabi
CC := clang
CFLAGS := --target=$(TARGET_$(ARCH)) -mcpu=$(CPU_$(ARCH)) -marm -O1 -g -ffreestanding \
          -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter -DUART_BASE=$(UART)u
TESTS := t_hello t_alu t_irq t_ldst t_modes t_mul
# t_pcalign reads CP15's IFSR: not on the ARM7TDMI.
ifeq ($(ARCH),v5te)
TESTS += t_pcalign
endif
OUT := build/$(ARCH)
all: $(TESTS:%=$(OUT)/%.elf)
$(OUT)/%.o: src/%.c src/rt.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/start.o: src/start.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/rt.o $(OUT)/start.o src/link.ld
	ld.lld -T src/link.ld -o $@ $(OUT)/start.o $< $(OUT)/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o
