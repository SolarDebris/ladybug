# ARMv7E-M DSP + FPv4-SP VFP acceptance tests (Cortex-M4F), QEMU netduinoplus2.
# These instructions are UNDEFINSTR on ladybug until the DSP/VFP milestone.
CC := clang
CFLAGS := --target=thumbv7em-none-eabihf -mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard \
          -mthumb -O1 -g -ffreestanding -fno-builtin -nostdlib -Wall -Wextra \
          -Wno-unused-parameter -ffunction-sections -DBOARD_STM32_USART -DSTM32_USART_BASE=0x40011000u
LDFLAGS := -T ../../src/link.ld --gc-sections --defsym=FLASH_BASE=0x08000000 --defsym=RAM_SIZE=0x20000
TESTS := t_dsp t_vfp
all: $(TESTS:%=build/%.elf)
build/common.o: ../../src/common.c ../../src/common.h
	@mkdir -p build
	$(CC) $(CFLAGS) -I../../src -c -o $@ $<
build/%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -I../../src -c -o $@ $<
build/%.elf: build/%.o build/common.o
	ld.lld $(LDFLAGS) -o $@ $< build/common.o
clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: build/%.o
