# RISC-V ground-truth test firmware: RV32IMAC (PLAN.md M13, RV-1), and the
# same sources as RV64IMAC with `make XLEN=64` (M20, RV64-1).
#
# clang + ld.lld only. Oracle: qemu-system-riscv32 (riscv64) -M virt -bios
# none (see ../oracle_riscv.py), with the CPU pinned to what ladybug models.

XLEN ?= 32
CC  := clang
LD  := ld.lld
COMMON := t_hello t_alu t_branch t_ldst t_muldiv t_atomic t_rvc t_csr t_trap t_timer t_pmp t_plic t_lrtrap t_seip
ifeq ($(XLEN),64)
# RAM at 0x80000000 is above medlow's +-2 GiB: medany.
CFLAGS := --target=riscv64-unknown-elf -march=rv64imac -mabi=lp64 -mcmodel=medany
TESTS := $(COMMON) t_rv64 t_sv39 t_sv48
OUT := build/rv64
else
CFLAGS := --target=riscv32-unknown-elf -march=rv32imac -mabi=ilp32
TESTS := t_hello t_alu t_branch t_ldst t_muldiv t_atomic t_rvc t_csr t_trap t_timer t_pmp t_sv32 t_plic t_lrtrap t_seip
OUT := build
endif
CFLAGS += -mno-relax -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra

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
