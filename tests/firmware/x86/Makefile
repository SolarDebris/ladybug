# x86-64 ground-truth test firmware (PLAN.md M14, X86-2/X86-3/X86-4).
#
# gcc + GNU ld. Each test is a 128 KiB flat ROM (build/t_*.bin) for QEMU
# microvm's -bios, plus its ELF (symbols, the payload's VMAs). Oracle:
# ../oracle_x86.py. The C is general registers only: gcc emits no SSE, MMX
# or x87 (t_sse, t_sse_int and t_fp have theirs in asm, src/sse.h, after
# turning SSE on); no red zone (the trap tests take exceptions on the
# kernel stack); no CET (gcc's endbr64 is a hint-NOP ladybug would have to decode first).

CC  := gcc
LD  := ld
OBJCOPY := objcopy
CFLAGS := -m64 -ffreestanding -fno-builtin -nostdlib -fno-pic -fno-pie -mcmodel=small \
          -mno-red-zone -mgeneral-regs-only -mno-sse -mno-mmx -mno-80387 \
          -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
          -fcf-protection=none -O1 -g -Wall -Wextra $(EXTRA_CFLAGS)
TESTS := t_hello t_alu t_branch t_ldst t_muldiv t_string t_atomic t_mode t_trap t_pf t_user t_sse t_sse_int t_fp t_lookup
OUT := build

all: $(TESTS:%=$(OUT)/%.bin)

$(OUT)/%.o: src/%.c src/common.h src/sse.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.o: src/%.S
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -c -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o $(OUT)/common.o $(OUT)/start.o src/link.ld
	$(LD) -nostdlib -static -no-pie -z noexecstack --no-warn-rwx-segments -T src/link.ld -o $@ $(OUT)/start.o $< $(OUT)/common.o
$(OUT)/%.bin: $(OUT)/%.elf
	$(OBJCOPY) -O binary --gap-fill 0xff $< $@
	@test $$(stat -c %s $@) -eq 131072 || { echo "$@: not 128 KiB"; rm -f $@; exit 1; }

clean:
	rm -rf build
.PHONY: all clean
.PRECIOUS: $(OUT)/%.o $(OUT)/%.elf
