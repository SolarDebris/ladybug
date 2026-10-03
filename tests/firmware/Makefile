# Ground-truth Cortex-M test firmware.
#
#   make            build every test for every board into build/<board>/
#   make clean
#
# Needs only clang and ld.lld. Each test is built for four boards QEMU models
# (see src/common.h): mps2-an385 (CMSDK UART), lm3s6965evb (PL011 UART),
# stm32vldiscovery and netduinoplus2 (STM32 USART).

CC      := clang
LD      := ld.lld
OBJCOPY := llvm-objcopy

CFLAGS  := --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -mfloat-abi=soft \
           -ffreestanding -fno-builtin -nostdlib -O1 -g -Wall -Wextra \
           -Wno-unused-parameter -ffunction-sections -fno-exceptions \
           -fno-unwind-tables -fno-asynchronous-unwind-tables
LDFLAGS := -T src/link.ld --gc-sections -nostdlib

TESTS  := t_hello t_alu t_it t_ldst t_branch t_muldiv t_bitfield t_except t_unaligned t_fault
BOARDS := mps2-an385 lm3s6965evb stm32vldiscovery netduinoplus2

define_mps2-an385       := -DBOARD_MPS2_AN385
define_lm3s6965evb      := -DBOARD_LM3S6965EVB
define_stm32vldiscovery := -DBOARD_STM32_USART -DSTM32_USART_BASE=0x40013800u
define_netduinoplus2    := -DBOARD_STM32_USART -DSTM32_USART_BASE=0x40011000u

ld_mps2-an385       := --defsym=FLASH_BASE=0x00000000 --defsym=RAM_SIZE=0x10000
ld_lm3s6965evb      := --defsym=FLASH_BASE=0x00000000 --defsym=RAM_SIZE=0x10000
ld_stm32vldiscovery := --defsym=FLASH_BASE=0x08000000 --defsym=RAM_SIZE=0x2000
ld_netduinoplus2    := --defsym=FLASH_BASE=0x08000000 --defsym=RAM_SIZE=0x10000

ALL :=

# One set of rules per board.
define board_rules
build/$(1)/%.o: src/%.c src/common.h
	@mkdir -p build/$(1)
	$$(CC) $$(CFLAGS) $$(define_$(1)) -c -o $$@ $$<

build/$(1)/%.elf: build/$(1)/%.o build/$(1)/common.o src/link.ld
	$$(LD) $$(LDFLAGS) $$(ld_$(1)) -o $$@ $$< build/$(1)/common.o

build/$(1)/%.bin: build/$(1)/%.elf
	$$(OBJCOPY) -O binary $$< $$@

ALL += $(foreach t,$(TESTS),build/$(1)/$(t).elf build/$(1)/$(t).bin)
endef
$(foreach b,$(BOARDS),$(eval $(call board_rules,$(b))))

# Peripheral plugins: shared objects built against include/ladybug_plugin.h
# only. Machine files in machines/ name them by path, relative to themselves.
PLUGINS := cmsdk_uart stm32 nrf
PLUGIN_SO := $(PLUGINS:%=plugins/build/liblbt_%.so)
PLUGIN_CFLAGS := -shared -fPIC -O2 -g -Wall -Wextra -Werror -std=c11 \
                 -fvisibility=hidden -I../../include

# Compiled to a private name and renamed into place: a machine file names
# these libraries, so another process may be dlopening one while this runs,
# and a half-written .so makes `ladybug` exit at setup. `mv` within a
# directory is atomic.
plugins/build/liblbt_%.so: plugins/%.c plugins/lbt_util.h ../../include/ladybug_plugin.h
	@mkdir -p plugins/build
	$(CC) $(PLUGIN_CFLAGS) -o $@.$$$$.new $< && mv -f $@.$$$$.new $@

ALL += $(PLUGIN_SO)

all: $(ALL)

clean:
	rm -rf build plugins/build

.PHONY: all clean
.PRECIOUS: build/%.o build/%.elf
