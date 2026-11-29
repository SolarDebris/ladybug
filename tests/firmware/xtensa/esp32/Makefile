# The ESP32 core's own tests (PLAN.md M23, E2-2): ELFs the fork runs with
# -M esp32 -kernel (IRAM at 0x40080000, DRAM at 0x3ffb0000) and ladybug runs
# on machines/esp32.json with the ELF as its image. The toolchain is ESP-IDF's
# xtensa-esp-elf (firmware/build_esp32.sh); XT_ESP names another.
XT_ESP ?= $(abspath ../../../../firmware/images/_tools/espressif/tools/xtensa-esp-elf/esp-14.2.0_20260121/xtensa-esp-elf/bin)
CROSS := $(XT_ESP)/xtensa-esp32-elf-
TESTS := t_fpu t_core t_clk t_smp
OUT := build

all: $(TESTS:%=$(OUT)/%.elf)

$(OUT)/%.o: %.S
	@mkdir -p $(OUT)
	$(CROSS)gcc -c -mtext-section-literals -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o link.ld
	$(CROSS)ld -T link.ld -o $@ $<

clean:
	rm -rf $(OUT)
.PHONY: all clean
