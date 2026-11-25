/*
 * parser_inject.c -- the same planted overflow as parser.c, but parse() is
 * called directly from reset with a fixed buffer, so a fuzzer can snapshot at
 * its entry (`--start pc=<parse>`) and inject each input into the buffer with
 * an "injections" spec -- fuzzing only the parser, no UART loop to traverse.
 */
#include <stdint.h>

__attribute__((noinline)) static uint32_t mix(uint32_t x) { return x * 2654435761u; }

__attribute__((noinline)) uint32_t parse(const uint8_t *p) {
    volatile uint8_t buf[16];
    uint32_t sum = 0x1234;
    if (p[0] == 0xAA) {
        for (int i = 0; i < 48; i++) { buf[i] = p[i]; sum += buf[i]; }
        sum = mix(sum);
    } else {
        for (int i = 0; i < 8; i++) { buf[i] = p[i]; sum += buf[i]; }
        sum = mix(sum);
    }
    return sum;
}

static uint8_t packet[64];

void Reset_Handler(void) {
    volatile uint32_t acc = 0;
    for (;;) acc += parse(packet);   /* reached at once; injection fills packet */
}

__attribute__((naked)) void HardFault_Handler(void) { __asm__ volatile("udf #0"); }

extern uint32_t _estack;
__attribute__((section(".isr_vector"), used))
void (*const vt[16])(void) = {
    (void (*)(void))&_estack, Reset_Handler,
    HardFault_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    HardFault_Handler, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
