# The pico-examples (sdk-1.5.1) that check the model library's RP2040
# models (PLAN.md M32 RE-6), built unchanged from their own directories:
# firmware/build_library.sh passes PICO_EXAMPLES_PATH.
cmake_minimum_required(VERSION 3.13)
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
project(re6_library_rp2040 C CXX ASM)
set(CMAKE_C_STANDARD 11)
pico_sdk_init()

# pico-examples' example_auto_set_url.cmake sets a URL binary-info string
# naming the source path; left out, so the bytes do not depend on it.
function(example_auto_set_url TARGET)
endfunction()

set(EX ${PICO_EXAMPLES_PATH})
add_subdirectory(${EX}/multicore/multicore_runner multicore_runner)
add_subdirectory(${EX}/multicore/multicore_fifo_irqs multicore_fifo_irqs)
add_subdirectory(${EX}/dma/hello_dma hello_dma)
add_subdirectory(${EX}/dma/control_blocks dma_control_blocks)
add_subdirectory(${EX}/dma/sniff_crc sniff_crc)
add_subdirectory(${EX}/pio/addition pio_addition)
add_subdirectory(${EX}/pio/spi pio_spi_loopback)
add_subdirectory(${EX}/usb/device/dev_lowlevel dev_lowlevel)
