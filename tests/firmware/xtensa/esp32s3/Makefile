# The ESP32-S3 core's own tests (PLAN.md M23, ESP-3): ELFs the fork runs with
# -M esp32s3 -kernel (IRAM at 0x40378000, DRAM at 0x3fc98000) and ladybug runs
# on machines/esp32s3.json with the ELF as its image. The toolchain is
# ESP-IDF's xtensa-esp-elf (firmware/build_esp32s3.sh); XT_ESP names another.
# t_tie*.S are generated (gen_tie_tests.py, from the TIE's generated table).
XT_ESP ?= $(abspath ../../../../firmware/images/_tools/espressif/tools/xtensa-esp-elf/esp-14.2.0_20260121/xtensa-esp-elf/bin)
CROSS := $(XT_ESP)/xtensa-esp32s3-elf-
GEN := t_tie0 t_tie1 t_tie2 t_tie3 t_tie4
TESTS := t_smoke $(GEN)
OUT := build
TABLE := ../../../../src/arch/xtensa/gen/tie_esp32s3.zig

all: $(TESTS:%=$(OUT)/%.elf)

$(GEN:%=$(OUT)/gen/%.S) &: gen_tie_tests.py $(TABLE)
	python3 gen_tie_tests.py $(OUT)/gen

$(OUT)/%.o: %.S
	@mkdir -p $(OUT)
	$(CROSS)gcc -c -mtext-section-literals -o $@ $<
$(OUT)/%.o: $(OUT)/gen/%.S
	$(CROSS)gcc -c -mtext-section-literals -o $@ $<
$(OUT)/%.elf: $(OUT)/%.o link.ld
	$(CROSS)ld -T link.ld -o $@ $<

clean:
	rm -rf $(OUT)
.PHONY: all clean
