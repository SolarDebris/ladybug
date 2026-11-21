# RV32IMAC ground-truth test firmware (PLAN.md M13, RV-1).
#
# clang + ld.lld only. Oracle: qemu-system-riscv32 -M virt -bios none
# (see ../oracle_riscv.py), with the CPU pinned to what ladybug models.

CC  := clang
LD  := ld.lld
CFLAGS := --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32 -mno-relax \
          -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra
TESTS := t_hello t_alu t_branch t_ldst t_muldiv t_atomic t_rvc t_csr t_trap t_timer t_pmp t_sv32 t_plic
OUT := build

all: $(TESTS:%=$(OUT)/%.elf)

$(OUT)/%.o: src/%.c src/common.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.o: src/%.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/common.o $(OUT)/start.o src/link.ld
	$(LD) --no-relax -T src/link.ld -o $@ $(OUT)/start.o $< $(OUT)/common.o

clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o
