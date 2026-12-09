# MIPS32r2 ground-truth test firmware for the future MIPS frontend.
#
#   make                 big-endian (Malta, like the OpenWrt corpus image)
#   make ENDIAN=el       little-endian (qemu-system-mipsel -M malta)
#
# clang + ld.lld only. Oracle: qemu-system-mips -M malta (see ../oracle_mips.py).

ENDIAN ?= eb
TARGET_eb := mips-unknown-none-elf
TARGET_el := mipsel-unknown-none-elf
CC  := clang
LD  := ld.lld
CFLAGS := --target=$(TARGET_$(ENDIAN)) -march=mips32r2 -mno-abicalls -fno-pic -G0 \
          -msoft-float -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra
TESTS := t_hello t_alu t_branch t_ldst t_muldiv t_bitfield t_except t_cp0 t_timer t_tlb t_mips16 t_lookup
OUT := build/$(ENDIAN)

all: $(TESTS:%=$(OUT)/%.elf)

$(OUT)/%.o: src/%.c src/common.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/start.o: src/start.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/t_mips16_code.o: src/t_mips16_code.S src/mips16.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
# t_mips16 links its hand-encoded MIPS16 code too.
$(OUT)/t_mips16.elf: $(OUT)/t_mips16.o $(OUT)/t_mips16_code.o $(OUT)/common.o $(OUT)/start.o src/link.ld
	$(LD) -T src/link.ld -o $@ $(OUT)/start.o $< $(OUT)/t_mips16_code.o $(OUT)/common.o
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/common.o $(OUT)/start.o src/link.ld
	$(LD) -T src/link.ld -o $@ $(OUT)/start.o $< $(OUT)/common.o

clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o
