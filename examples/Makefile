# Example guests for ladybug.
#
#   make            build every example
#   make clean
#
# Each one is linked as a flat binary at the address ladybug loads it to, and
# has no runtime, no BIOS and no libc: the first instruction of the file is the
# first instruction the guest executes.

CC      ?= gcc
LD      ?= ld
OBJCOPY ?= objcopy

ASFLAGS := -nostdlib -ffreestanding
LDFLAGS := -nostdlib --build-id=none

BINS := hello64.bin boot16.bin mmio64.bin

all: $(BINS)

# Long-mode examples are loaded at 1 MiB, ladybug's default for 32- and 64-bit.
hello64.elf: hello64.o
	$(LD) $(LDFLAGS) -Ttext=0x100000 -o $@ $<
mmio64.elf: mmio64.o
	$(LD) $(LDFLAGS) -Ttext=0x100000 -o $@ $<

# Real-mode examples are loaded at 0x7c00, where a BIOS puts a boot sector.
boot16.elf: boot16.o
	$(LD) $(LDFLAGS) -Ttext=0x7c00 -o $@ $<

%.o: %.S
	$(CC) $(ASFLAGS) -c -o $@ $<

%.bin: %.elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -f *.o *.elf *.bin

.PHONY: all clean
.PRECIOUS: %.elf %.o
