/*
 * parser.c -- a ground-truth fuzz target with a planted stack overflow, to
 * validate ladybug's fuzzing half end to end.
 *
 * A packet of 48 bytes is read from an unmodelled "UART" data register at
 * 0x40004000 (the machine sets "unmapped": "fuzz", so each read returns the
 * next input word; the low byte is the payload byte). parse() copies the
 * packet into a 16-byte stack buffer ONLY when the first byte is the magic
 * 0xAA -- so a fuzzer must discover that byte to reach the bug. The copy of
 * 48 bytes overruns the buffer and overwrites parse()'s saved return address
 * (offset 32 in the buffer), so `pop {pc}` returns into attacker-controlled
 * bytes: ladybug stops with unmapped-fetch or invalid-state, the crash a
 * fuzzer is meant to find. The loop counter lives below the buffer, so the
 * copy length itself is never corrupted -- the overflow is clean.
 *
 * parse() can also be driven by an injection at its entry (--start
 * pc=<parse>, or an "injections" spec) to fuzz only the parser.
 */
#include <stdint.h>

#define UART_DR (*(volatile uint32_t *)0x40004000u)

static uint8_t get_byte(void) { return (uint8_t)UART_DR; }

/* A real callee, so parse() must save its return address on the stack --
 * where the overflow can reach it. */
__attribute__((noinline)) static uint32_t mix(uint32_t x) { return x * 2654435761u; }

__attribute__((noinline)) uint32_t parse(const uint8_t *p) {
    volatile uint8_t buf[16];
    uint32_t sum = 0x1234;
    if (p[0] == 0xAA) {
        for (int i = 0; i < 48; i++) {     /* fixed, past the buffer: the bug */
            buf[i] = p[i];
            sum += buf[i];
        }
        sum = mix(sum);
    } else {
        for (int i = 0; i < 8; i++) {
            buf[i] = p[i];
            sum += buf[i];
        }
        sum = mix(sum);
    }
    return sum;
}

__attribute__((noinline)) static uint32_t handle(void) {
    uint8_t packet[64];
    for (int i = 0; i < 48; i++) packet[i] = get_byte();
    return parse(packet);
}

void Reset_Handler(void) {
    volatile uint32_t acc = 0;
    for (;;) acc += handle();
}

/* A HardFault handler that stops cleanly, so a memory-safety crash surfaces as
 * `undefined-instruction` (a fuzz "crash") instead of the CPU spinning in the
 * default handler until the instruction budget runs out. */
__attribute__((naked)) void HardFault_Handler(void) { __asm__ volatile("udf #0"); }

extern uint32_t _estack;
__attribute__((section(".isr_vector"), used))
void (*const vt[16])(void) = {
    (void (*)(void))&_estack, Reset_Handler,
    HardFault_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    HardFault_Handler, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
