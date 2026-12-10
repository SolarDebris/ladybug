# The M-profile MPU (PLAN.md M33 FT-2), one source tree built per core, each
# for the QEMU board that has it:
#   make CPU=m3    Cortex-M3,  PMSAv7, mps2-an385
#   make CPU=m4    Cortex-M4,  PMSAv7, mps2-an386
#   make CPU=m7    Cortex-M7,  PMSAv7, mps2-an500
#   make CPU=m33   Cortex-M33, PMSAv8, mps2-an505 (Secure state)
#   make CPU=m55   Cortex-M55, PMSAv8 with PXN, mps3-an547 (Secure state)
CPU ?= m3
TARGET_m3 := thumbv7m-none-eabi
TARGET_m4 := thumbv7em-none-eabi
TARGET_m7 := thumbv7em-none-eabi
TARGET_m33 := thumbv8m.main-none-eabi
TARGET_m55 := thumbv8.1m.main-none-eabi
LD_m3 := link_mps2.ld
LD_m4 := link_mps2.ld
LD_m7 := link_mps2.ld
LD_m33 := link_an505.ld
LD_m55 := link_an547.ld
BOARD_m3 := -DUART_BASE=0x40004000u -DPMSA7
BOARD_m4 := -DUART_BASE=0x40004000u -DPMSA7
BOARD_m7 := -DUART_BASE=0x40004000u -DPMSA7
BOARD_m33 := -DUART_BASE=0x50200000u -DPMSA8
BOARD_m55 := -DUART_BASE=0x59303000u -DPMSA8 -DPMSA81
CC := clang
CFLAGS := --target=$(TARGET_$(CPU)) -mcpu=cortex-$(CPU) -mfloat-abi=soft -mthumb -O1 -g \
          -ffreestanding -fno-builtin -nostdlib -Wall -Wextra -Wno-unused-parameter $(BOARD_$(CPU))
TESTS_v7 := t_pmsa7 t_task
TESTS_v8 := t_pmsa8 t_task
TESTS_m3 := $(TESTS_v7)
TESTS_m4 := $(TESTS_v7)
TESTS_m7 := $(TESTS_v7)
TESTS_m33 := $(TESTS_v8)
TESTS_m55 := $(TESTS_v8)
TESTS := $(TESTS_$(CPU))
OUT := build/$(CPU)
all: $(TESTS:%=$(OUT)/%.elf)
$(OUT)/%.o: src/%.c src/rt.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/rt.o src/$(LD_$(CPU)) src/common.ld
	ld.lld -L src -T src/$(LD_$(CPU)) -o $@ $< $(OUT)/rt.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o
