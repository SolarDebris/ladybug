#!/usr/bin/env bash
# Build the ground-truth fuzz targets (parser.elf, parser_inject.elf).
set -e
cd "$(dirname "$0")"
CC="clang --target=thumbv7m-none-eabi -mcpu=cortex-m3 -O0 -g -ffreestanding -fno-builtin -nostdlib -Wall"
for t in parser parser_inject; do
  $CC -c src/$t.c -o src/$t.o
  ld.lld -T src/link.ld --gc-sections -e Reset_Handler -o $t.elf src/$t.o
done
echo "built parser.elf parser_inject.elf"
