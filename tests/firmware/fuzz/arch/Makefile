# FZ-1's fuzz targets (PLAN.md M23): target.c for each family, with the
# toolchain, flags, start.S and runtime of that family's arch suite, and
# the input register on unmapped space (machines/fz-*.json have
# "unmapped": "fuzz"). The ESP32-C3's is an ESP image the mask ROM boots.
#
#   make            every target in build/
#   make XT=0       all but Xtensa (its gcc is firmware/build_xtensa.sh's)
#
# tests/firmware/fuzz_check.py fuzzes them.

T := ../..
CLANG := clang
LLD := ld.lld
OUT := build
XT ?= 1

A64_CFLAGS := --target=aarch64-none-elf -mcpu=cortex-a53 -O1 -g -ffreestanding \
	-fno-builtin -nostdlib -mgeneral-regs-only -Wall -Wextra -Wno-unused-parameter
RV_CFLAGS := --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32 -mno-relax \
	-ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra
C3_CFLAGS := --target=riscv32-unknown-elf -march=rv32imc -mabi=ilp32 -mno-relax \
	-ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra
MIPS_CFLAGS := --target=mips-unknown-none-elf -march=mips32r2 -mno-abicalls -fno-pic -G0 \
	-msoft-float -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra
XT_TOOLS ?= $(abspath ../../../../firmware/images/_build/xtensa/host/bin)
XT_CC := $(XT_TOOLS)/xtensa-buildroot-linux-uclibc-gcc
XT_LD := $(XT_TOOLS)/xtensa-buildroot-linux-uclibc-ld
XT_CFLAGS := -DCORE_DC233C -mtext-section-literals -ffreestanding -fno-builtin -nostdlib -O1 -g \
	-Wall -Wextra -fno-pic -fno-pie -fno-tree-loop-distribute-patterns

TARGETS := a64 rv32 mips esp32c3
ifeq ($(XT),1)
TARGETS += xtensa
endif

all: $(TARGETS:%=$(OUT)/fz-%.elf) $(OUT)/fz-esp32c3.bin $(OUT)/fz-linux-rv32.cpio \
	$(OUT)/fz-heap-cm.elf $(OUT)/fz-heap-rv32.elf \
	$(OUT)/fz-sym-cm.elf $(OUT)/fz-sym-rv32.elf $(OUT)/fz-sym-mips.elf \
	$(OUT)/fz-symmmio-cm.elf $(OUT)/fz-symmmio-rv32.elf $(OUT)/fz-symmmio-mips.elf \
	$(OUT)/fz-symline-cm.elf $(OUT)/fz-symline-rv32.elf $(OUT)/fz-symline-mips.elf \
	$(OUT)/fz-busint-nrf.elf $(OUT)/fz-busint-esp32c3.elf $(OUT)/fz-busint-esp32c3.bin

# AArch64 on virt (machines/virt-a53.json's board): the input at 0x0a000000.
$(OUT)/a64/%.o: $(T)/arch/a64/src/%.S
	@mkdir -p $(@D)
	$(CLANG) $(A64_CFLAGS) -c -o $@ $<
$(OUT)/a64/rt.o: $(T)/arch/a64/src/rt.c
	@mkdir -p $(@D)
	$(CLANG) $(A64_CFLAGS) -c -o $@ $<
$(OUT)/a64/target.o: target.c
	@mkdir -p $(@D)
	$(CLANG) $(A64_CFLAGS) -DFZ_MMIO=0x0a000000u -c -o $@ $<
$(OUT)/fz-a64.elf: $(OUT)/a64/start.o $(OUT)/a64/vectors.o $(OUT)/a64/target.o $(OUT)/a64/rt.o
	$(LLD) -T $(T)/arch/a64/src/link.ld -o $@ $^

# RV32 on virt (machines/riscv-virt-bare.json's): the input at 0x10010000.
$(OUT)/rv32/start.o: $(T)/riscv/src/start.S
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -c -o $@ $<
$(OUT)/rv32/common.o: $(T)/riscv/src/common.c
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -c -o $@ $<
$(OUT)/rv32/target.o: target.c
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -DFZ_MMIO=0x10010000u -c -o $@ $<
$(OUT)/fz-rv32.elf: $(OUT)/rv32/start.o $(OUT)/rv32/target.o $(OUT)/rv32/common.o
	$(LLD) -T $(T)/riscv/src/link.ld -o $@ $^

# MIPS32r2 big-endian on Malta (machines/malta-bare.json's): the input at
# KSEG1 0xb0000000, physical 0x10000000.
$(OUT)/mips/start.o: $(T)/mips/src/start.S
	@mkdir -p $(@D)
	$(CLANG) $(MIPS_CFLAGS) -c -o $@ $<
$(OUT)/mips/common.o: $(T)/mips/src/common.c
	@mkdir -p $(@D)
	$(CLANG) $(MIPS_CFLAGS) -c -o $@ $<
$(OUT)/mips/target.o: target.c
	@mkdir -p $(@D)
	$(CLANG) $(MIPS_CFLAGS) -DFZ_MMIO=0xb0000000u -c -o $@ $<
$(OUT)/fz-mips.elf: $(OUT)/mips/start.o $(OUT)/mips/target.o $(OUT)/mips/common.o
	$(LLD) -T $(T)/mips/src/link.ld -o $@ $^

# Xtensa dc233c on lx60 (machines/xtensa-lx60-bare.json's): the input at
# 0xfd060000, beside the UART in the board's I/O space.
$(OUT)/xtensa/start.o: $(T)/xtensa/src/start.S
	@mkdir -p $(@D)
	$(XT_CC) $(XT_CFLAGS) -c -o $@ $<
$(OUT)/xtensa/common.o: $(T)/xtensa/src/common.c
	@mkdir -p $(@D)
	$(XT_CC) $(XT_CFLAGS) -c -o $@ $<
$(OUT)/xtensa/target.o: target.c
	@mkdir -p $(@D)
	$(XT_CC) $(XT_CFLAGS) -DFZ_MMIO=0xfd060000u -c -o $@ $<
$(OUT)/fz-xtensa.elf: $(OUT)/xtensa/start.o $(OUT)/xtensa/target.o $(OUT)/xtensa/common.o
	$(XT_LD) -z noexecstack --no-warn-rwx-segments --defsym=RAM_ORIGIN=0x00000000 \
		--defsym=RESET_VECTOR=0xfe000000 -T $(T)/xtensa/src/link.ld -o $@ $^

# The ESP32-C3 (machines/esp32c3.json): an ESP image at flash offset 0,
# its input UART0's receive FIFO.
$(OUT)/esp32c3/start.o: esp32c3_start.S
	@mkdir -p $(@D)
	$(CLANG) $(C3_CFLAGS) -c -o $@ $<
$(OUT)/esp32c3/target.o: target.c
	@mkdir -p $(@D)
	$(CLANG) $(C3_CFLAGS) -DFZ_ESP32C3 -c -o $@ $<
$(OUT)/fz-esp32c3.elf: $(OUT)/esp32c3/start.o $(OUT)/esp32c3/target.o esp32c3.ld
	$(LLD) -T esp32c3.ld -o $@ $(OUT)/esp32c3/start.o $(OUT)/esp32c3/target.o
$(OUT)/fz-esp32c3.bin: $(OUT)/fz-esp32c3.elf esp_image.py
	python3 esp_image.py $< $@

# FZ-2: an RV32 Linux user program (static, no libc) and the initrd that
# puts it and its inittab over the kernel's initramfs
# (tests/firmware/fuzz/machines/fz-linux-rv32.json). No -g: debug info
# names the build directory, and the cpio is to be the same bytes anywhere.
LINUX_CFLAGS := --target=riscv32-unknown-linux-gnu -march=rv32imac -mabi=ilp32 -mno-relax \
	-ffreestanding -fno-builtin -nostdlib -fno-pic -O1 -Wall -Wextra
$(OUT)/linux-rv32/target.o: target.c
	@mkdir -p $(@D)
	$(CLANG) $(LINUX_CFLAGS) -DFZ_LINUX -c -o $@ $<
$(OUT)/fz-linux-rv32.elf: $(OUT)/linux-rv32/target.o
	$(LLD) -static -e _start -o $@ $<
$(OUT)/fz-linux-rv32.cpio: $(OUT)/fz-linux-rv32.elf mkcpio.py
	python3 mkcpio.py $< $@

# FZ-4's sanitizer target (PLAN.md M28): heap.c on a Cortex-M3 (the
# ground-truth parser's board, machines/fz-heap-cm.json: its own vectors,
# the input at 0x40004000) and on RV32 virt as fz-rv32. At -O0, without
# jump tables: the command dispatch stays a chain of compares, each of
# which --cmplog sees (at -O1 clang makes it a binary search, and a byte
# below one constant is never compared with the rest).

CM_CFLAGS := --target=thumbv7m-none-eabi -mcpu=cortex-m3 -O0 -g -ffreestanding -fno-builtin \
	-nostdlib -fno-jump-tables -Wall -Wextra
$(OUT)/heap-cm/heap.o: heap.c
	@mkdir -p $(@D)
	$(CLANG) $(CM_CFLAGS) -DFZ_CM -c -o $@ $<
$(OUT)/fz-heap-cm.elf: $(OUT)/heap-cm/heap.o
	$(LLD) -T ../src/link.ld --gc-sections -e Reset_Handler -o $@ $^
$(OUT)/heap-rv32/heap.o: heap.c
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -O0 -fno-jump-tables -DFZ_MMIO=0x10010000u -c -o $@ $<
$(OUT)/fz-heap-rv32.elf: $(OUT)/rv32/start.o $(OUT)/heap-rv32/heap.o $(OUT)/rv32/common.o heap-rv32.ld
	$(LLD) -T heap-rv32.ld -o $@ $(filter %.o,$^)

# FT-13's concolic target (PLAN.md M33): sym.c on the Cortex-M3 board of
# fz-heap-cm, on RV32 virt as fz-rv32 and on MIPS Malta as fz-mips
# (tests/firmware/sym_check.py).
$(OUT)/sym-cm/sym.o: sym.c
	@mkdir -p $(@D)
	$(CLANG) $(CM_CFLAGS) -O1 -DSYM_CM -c -o $@ $<
$(OUT)/fz-sym-cm.elf: $(OUT)/sym-cm/sym.o
	$(LLD) -T ../src/link.ld --gc-sections -e Reset_Handler -o $@ $^
$(OUT)/sym-rv32/sym.o: sym.c
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -DFZ_MMIO=0x10010000u -c -o $@ $<
$(OUT)/fz-sym-rv32.elf: $(OUT)/rv32/start.o $(OUT)/sym-rv32/sym.o $(OUT)/rv32/common.o
	$(LLD) -T $(T)/riscv/src/link.ld -o $@ $^
$(OUT)/sym-mips/sym.o: sym.c
	@mkdir -p $(@D)
	$(CLANG) $(MIPS_CFLAGS) -DFZ_MMIO=0xb0000000u -c -o $@ $<
$(OUT)/fz-sym-mips.elf: $(OUT)/mips/start.o $(OUT)/sym-mips/sym.o $(OUT)/mips/common.o
	$(LLD) -T $(T)/mips/src/link.ld -o $@ $^

# FT-13 S4's MMIO waits (PLAN.md M33): sym_mmio.c on the same boards.
$(OUT)/symmmio-cm/sym_mmio.o: sym_mmio.c
	@mkdir -p $(@D)
	$(CLANG) $(CM_CFLAGS) -O1 -DSYM_CM -c -o $@ $<
$(OUT)/fz-symmmio-cm.elf: $(OUT)/symmmio-cm/sym_mmio.o
	$(LLD) -T ../src/link.ld --gc-sections -e Reset_Handler -o $@ $^
$(OUT)/symmmio-rv32/sym_mmio.o: sym_mmio.c
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -DFZ_MMIO=0x10010000u -c -o $@ $<
$(OUT)/fz-symmmio-rv32.elf: $(OUT)/rv32/start.o $(OUT)/symmmio-rv32/sym_mmio.o $(OUT)/rv32/common.o
	$(LLD) -T $(T)/riscv/src/link.ld -o $@ $^
$(OUT)/symmmio-mips/sym_mmio.o: sym_mmio.c
	@mkdir -p $(@D)
	$(CLANG) $(MIPS_CFLAGS) -DFZ_MMIO=0xb0000000u -c -o $@ $<
$(OUT)/fz-symmmio-mips.elf: $(OUT)/mips/start.o $(OUT)/symmmio-mips/sym_mmio.o $(OUT)/mips/common.o
	$(LLD) -T $(T)/mips/src/link.ld -o $@ $^

# FT-13 S4's proofreading (PLAN.md M33): sym_line.c on the same boards.
$(OUT)/symline-cm/sym_line.o: sym_line.c
	@mkdir -p $(@D)
	$(CLANG) $(CM_CFLAGS) -O1 -DSYM_CM -c -o $@ $<
$(OUT)/fz-symline-cm.elf: $(OUT)/symline-cm/sym_line.o
	$(LLD) -T ../src/link.ld --gc-sections -e Reset_Handler -o $@ $^
$(OUT)/symline-rv32/sym_line.o: sym_line.c
	@mkdir -p $(@D)
	$(CLANG) $(RV_CFLAGS) -DFZ_MMIO=0x10010000u -c -o $@ $<
$(OUT)/fz-symline-rv32.elf: $(OUT)/rv32/start.o $(OUT)/symline-rv32/sym_line.o $(OUT)/rv32/common.o
	$(LLD) -T $(T)/riscv/src/link.ld -o $@ $^
$(OUT)/symline-mips/sym_line.o: sym_line.c
	@mkdir -p $(@D)
	$(CLANG) $(MIPS_CFLAGS) -DFZ_MMIO=0xb0000000u -c -o $@ $<
$(OUT)/fz-symline-mips.elf: $(OUT)/mips/start.o $(OUT)/symline-mips/sym_line.o $(OUT)/mips/common.o
	$(LLD) -T $(T)/mips/src/link.ld -o $@ $^

# FT-5's interrupt pins on the nRF and ESP bus controllers (PLAN.md M33):
# busint.c on a Cortex-M4 with nrf.lua's uart and twim, and as an ESP
# image on the ESP32-C3 (tests/firmware/fuzz_bus_check.py).
$(OUT)/busint-nrf/busint.o: busint.c
	@mkdir -p $(@D)
	$(CLANG) --target=thumbv7em-none-eabi -mcpu=cortex-m4 -O1 -g -ffreestanding -fno-builtin \
		-nostdlib -Wall -Wextra -DBUSINT_NRF -c -o $@ $<
$(OUT)/fz-busint-nrf.elf: $(OUT)/busint-nrf/busint.o
	$(LLD) -T ../src/link.ld --gc-sections -e Reset_Handler -o $@ $^
$(OUT)/busint-esp32c3/busint.o: busint.c
	@mkdir -p $(@D)
	$(CLANG) $(C3_CFLAGS) -DBUSINT_ESP32C3 -c -o $@ $<
$(OUT)/fz-busint-esp32c3.elf: $(OUT)/esp32c3/start.o $(OUT)/busint-esp32c3/busint.o esp32c3.ld
	$(LLD) -T esp32c3.ld -o $@ $(OUT)/esp32c3/start.o $(OUT)/busint-esp32c3/busint.o
$(OUT)/fz-busint-esp32c3.bin: $(OUT)/fz-busint-esp32c3.elf esp_image.py
	python3 esp_image.py $< $@

clean:
	rm -rf $(OUT)
.PHONY: all clean
