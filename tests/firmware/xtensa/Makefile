# Xtensa ground-truth test firmware (PLAN.md M20, XT-1): the dc233c build
# (QEMU -M lx60 -cpu dc233c; windowed ABI) and, with `make CORE=lx106`, the
# lx106 build (-M lx60-nommu -cpu lx106; CALL0 ABI, and none of what the
# ESP8266's core lacks -- the build checks).
#
# The toolchain is Buildroot's, from firmware/build_xtensa.sh (clang has no
# Xtensa backend); XT_TOOLS names another.
XT_TOOLS ?= $(abspath ../../../firmware/images/_build/xtensa/host/bin)
CROSS := $(XT_TOOLS)/xtensa-buildroot-linux-uclibc-
CC := $(CROSS)gcc
LD := $(CROSS)ld
OBJDUMP := $(CROSS)objdump
CORE ?= dc233c
COMMON := t_hello t_alu t_branch t_ldst t_muldiv t_except t_irq t_timer
ifeq ($(CORE),dc233c)
CFLAGS := -DCORE_DC233C
RAM := 0x00000000
RESET := 0xfe000000
TESTS := $(COMMON) t_window t_loop t_mmu t_mmu2 t_lookup
OUT := build/dc233c
else
CFLAGS := -DCORE_LX106 -mabi=call0 -fno-branch-count-reg
RAM := 0x60000000
RESET := 0x50000000
TESTS := $(COMMON)
OUT := build/lx106
endif
CFLAGS += -mtext-section-literals -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra \
	-fno-pic -fno-pie -fno-tree-loop-distribute-patterns
# What lx106 does not have: the windowed registers, loops, MAC16, DIV32,
# MIN/MAX, SEXT, CLAMPS, S32C1I and the release-sync loads and stores.
LX106_BAD := entry|retw|call4|call8|call12|callx4|callx8|callx12|movsp|rotw|loop|loopnez|loopgtz|quou|quos|remu|rems|min|max|minu|maxu|sext|clamps|s32c1i|l32ai|s32ri|mula\.[a-z.]*|muls\.[a-z.]*|mul\.[a-z.]*|umul\.[a-z.]*|lddec|ldinc|mulsh|muluh

all: $(TESTS:%=$(OUT)/%.elf)

$(OUT)/%.o: src/%.c src/common.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.o: src/%.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/common.o $(OUT)/start.o src/link.ld
	$(LD) -z noexecstack --no-warn-rwx-segments --defsym=RAM_ORIGIN=$(RAM) --defsym=RESET_VECTOR=$(RESET) -T src/link.ld -o $@ $(OUT)/start.o $< $(OUT)/common.o
ifneq ($(CORE),dc233c)
	@if $(OBJDUMP) -d $@ | grep -Eq '	($(LX106_BAD))(\.n)?([ 	]|$$)'; then \
		echo "$@: uses what lx106 lacks:"; $(OBJDUMP) -d $@ | grep -E '	($(LX106_BAD))(\.n)?([ 	]|$$)' | head; rm -f $@; exit 1; fi
endif

clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o
