# Cortex-M example firmware for `ladybug emu`. Needs clang and ld.lld.
#
#   make -C examples/cortex-m
#   zig-out/bin/ladybug emu --machine machines/lm3s6965evb.json examples/cortex-m/hello.elf

CC      := clang
LD      := ld.lld
OBJCOPY := llvm-objcopy
CFLAGS  := --target=thumbv7m-none-eabi -mcpu=cortex-m3 -mthumb -O2 -g \
           -ffreestanding -fno-builtin -nostdlib -Wall -Wextra
LDFLAGS := -T link.ld --gc-sections -e reset_handler

all: hello.elf hello.bin

hello.o: hello.c
	$(CC) $(CFLAGS) -c $< -o $@

hello.elf: hello.o link.ld
	$(LD) $(LDFLAGS) $< -o $@

hello.bin: hello.elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -f *.o *.elf *.bin

.PHONY: all clean
