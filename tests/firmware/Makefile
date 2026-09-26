# Ground-truth Cortex-M test firmware.
#
#   make            build every test for every board into build/<board>/
#   make clean
#
# Needs only clang and ld.lld. Each test is built for two boards QEMU models
# (see src/common.h): mps2-an385 (CMSDK UART) and lm3s6965evb (PL011 UART).

CC      := clang
LD      := ld.lld
OBJCOPY := llvm-objcopy

CFLAGS  := --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -mfloat-abi=soft \
           -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra \
           -Wno-unused-parameter -ffunction-sections -fno-exceptions \
           -fno-unwind-tables -fno-asynchronous-unwind-tables
LDFLAGS := -T src/link.ld --gc-sections -nostdlib

TESTS  := t_hello t_alu t_it t_ldst t_branch t_muldiv t_bitfield t_except t_unaligned
BOARDS := mps2-an385 lm3s6965evb

define_mps2-an385  := -DBOARD_MPS2_AN385
define_lm3s6965evb := -DBOARD_LM3S6965EVB

ALL :=

# One set of rules per board.
define board_rules
build/$(1)/%.o: src/%.c src/common.h
	@mkdir -p build/$(1)
	$$(CC) $$(CFLAGS) $$(define_$(1)) -c -o $$@ $$<

build/$(1)/%.elf: build/$(1)/%.o build/$(1)/common.o src/link.ld
	$$(LD) $$(LDFLAGS) -o $$@ $$< build/$(1)/common.o

build/$(1)/%.bin: build/$(1)/%.elf
	$$(OBJCOPY) -O binary $$< $$@

ALL += $(foreach t,$(TESTS),build/$(1)/$(t).elf build/$(1)/$(t).bin)
endef
$(foreach b,$(BOARDS),$(eval $(call board_rules,$(b))))

all: $(ALL)

clean:
	rm -rf build

.PHONY: all clean
.PRECIOUS: build/%.o build/%.elf
