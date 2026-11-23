/* An LD_PRELOAD shim for Espressif's QEMU fork (tests/firmware/oracle_esp32c3.py):
 * its ESP32-C3 SYSCON_RND_DATA_REG returns rand(), seeded with the time of day,
 * so no two runs agree. This rand() is a fixed sequence instead, the one
 * plugins/esp32c3.lua's `io` model gives: a 64-bit LCG from 1, bits 33-63. */
#include <stdint.h>
#include <stdlib.h>

static uint64_t state = 1;

void srand(unsigned seed) { (void)seed; }

int rand(void)
{
    state = state * 6364136223846793005ULL + 1442695040888963407ULL;
    return (int)((state >> 33) & 0x7fffffff);
}
