/*
 * sym.c -- FT-13's concolic target (PLAN.md M33): checks a fuzzer's
 * input-to-state comparison (cmplog) cannot pass, because no operand of
 * the compare is the input as it came in, each guarded by a function of
 * its own so a solved input's success is a function reached:
 *
 *   check_lin  a*3 + b == 0x1fe              (two bytes: 16 bits)
 *   check_crc  CRC-8 (poly 0x07) of four bytes == 0x5c
 *   check_rec  a length-prefixed record: len <= 7 bytes, then a
 *              checksum byte that must equal 0x5a + 7 * sum(bytes)
 *
 * A 16-byte packet is read a byte at a time from an unmodelled device's
 * data register (the machine has "unmapped": "fuzz", so each read takes
 * one input byte): a b | c0 c1 c2 c3 | len | rec[len] | check | pad.
 * The CRC is computed without a branch per bit (the polynomial applied
 * through a mask), so its four bytes reach the compare as one expression.
 * Then the next packet: the input ends there, and with it the run.
 *
 * By -D from the Makefile:
 *   SYM_CM        a Cortex-M3 with its own vectors (fz-heap-cm.json's
 *                 board): the input register at 0x40004000
 *   FZ_MMIO=ADDR  the input register at ADDR (RV32 and MIPS fz-* boards)
 */
#include <stdint.h>

#if defined(SYM_CM)
#define FZ_MMIO 0x40004000u
#endif
#define FZ_DATA (*(volatile uint8_t *)(FZ_MMIO))

#define PACKET 16

volatile uint32_t wins;

__attribute__((noinline)) void win_lin(void) { wins |= 1; }
__attribute__((noinline)) void win_crc(void) { wins |= 2; }
__attribute__((noinline)) void win_rec(void) { wins |= 4; }

__attribute__((noinline)) void check_lin(uint32_t a, uint32_t b) {
    if (a * 3 + b == 0x1fe) win_lin();
}

__attribute__((noinline)) void check_crc(const uint8_t *p) {
    uint32_t c = 0;
    for (int i = 0; i < 4; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) c = ((c << 1) ^ (0x07u & (0u - ((c >> 7) & 1u)))) & 0xffu;
    }
    if (c == 0x5c) win_crc();
}

__attribute__((noinline)) void check_rec(const uint8_t *p) {
    uint32_t len = p[0];
    if (len > 7) return;
    uint32_t s = 0x5a;
    for (uint32_t i = 0; i < len; i++) s = (s + 7u * p[1 + i]) & 0xffu;
    if (s == p[1 + len]) win_rec();
}

static uint8_t pkt[PACKET];

__attribute__((noinline)) int main(void) {
    for (;;) {
        for (int i = 0; i < PACKET; i++) pkt[i] = FZ_DATA;
        check_lin(pkt[0], pkt[1]);
        check_crc(&pkt[2]);
        check_rec(&pkt[6]);
    }
}

#if defined(SYM_CM)
/* As heap.c's Cortex-M build: its own vectors, no runtime (nothing here
 * is initialised but to zero, and the machine's RAM starts zeroed). */
void Reset_Handler(void) { main(); }
__attribute__((naked)) void HardFault_Handler(void) { __asm__ volatile("udf #0"); }
extern uint32_t _estack;
__attribute__((section(".isr_vector"), used)) void (*const vt[16])(void) = {
    (void (*)(void))&_estack, Reset_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    HardFault_Handler, HardFault_Handler, 0, 0, 0, 0, 0, 0, 0, 0, 0,
};
#endif
