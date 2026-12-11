/*
 * busint.c -- a sensor's data-ready pin on the nRF and ESP bus controllers
 * (PLAN.md M33 FT-5: busdev's "int"), for tests/firmware/fuzz_bus_check.py.
 *
 * sample_task is firmware/io/stm32g474-busfuzz's: the pin's handler
 * appends a sample to an 8-entry array with no bound, the function pointer
 * the main loop calls right after it; the loop drains the array once a
 * round. The handler masks the pin and the loop re-arms it sixteen times a
 * round, so a pin that comes once a round (the machine's "every") is fine
 * and one that comes faster than the loop drains -- gaps only a typed
 * input's <controller>.sensor.int stream gives -- overflows into the
 * pointer.
 *
 *   BUSINT_NRF       a Cortex-M4 with nrf.lua's uart at 0x40002000 and a
 *                    twim whose second irq line (the pin) is interrupt 6:
 *                    a pulse, which the NVIC latches.
 *   BUSINT_ESP32C3   the ESP32-C3 (an ESP image its mask ROM boots, as
 *                    fz-esp32c3): the pin is interrupt-matrix source 16,
 *                    routed here to CPU line 5 -- a level ("hold"), the
 *                    matrix latching no edge. An exception goes back to
 *                    the ROM's vector, as fz-esp32c3's faults do.
 */
#include <stdint.h>

#define REG(a) (*(volatile uint32_t *)(a))

static void pin_arm(void);
static void pin_mask(void);
static void put(char c);

static void say(const char *s) {
    while (*s)
        put(*s++);
}

__attribute__((noinline)) void report(uint32_t got, uint32_t sum) {
    put((char)('0' + (got & 7)));
    put((char)('a' + (sum & 15)));
}

static struct {
    volatile uint32_t n;
    uint32_t samples[8];
    void (*report)(uint32_t, uint32_t);
} drdy;

static void sample_isr(void) {
    uint32_t k = drdy.n;
    /* PLANTED: no bound -- the main loop is assumed to drain in time. */
    drdy.samples[k] = 4 * k + 4;
    drdy.n = k + 1;
    pin_mask();
}

__attribute__((noinline)) void sample_task(void) {
    drdy.report = report;
    drdy.n = 0;
    for (int round = 0; round < 8; round++) {
        volatile uint32_t acc = 0;
        for (int i = 0; i < 400; i++) {
            acc += (uint32_t)(i * round); /* the work between drains */
            if (i % 25 == 0)
                pin_arm();
        }
        pin_mask();
        uint32_t got = drdy.n, sum = 0;
        for (uint32_t i = 0; i < got && i < 8; i++)
            sum += drdy.samples[i];
        drdy.n = 0;
        drdy.report(got, sum);
    }
    say("\nsample done\n");
}

#if defined(BUSINT_NRF)
#define UART 0x40002000u
#define PIN_IRQ 6
static void put(char c) { REG(UART + 0x51c) = (uint8_t)c; }
static void pin_arm(void) { REG(0xe000e100u) = 1u << PIN_IRQ; }
static void pin_mask(void) { REG(0xe000e180u) = 1u << PIN_IRQ; }
void Pin_Handler(void) { sample_isr(); }

int main(void) {
    REG(UART + 0x500) = 4; /* ENABLE */
    REG(UART + 0x008) = 1; /* STARTTX */
    say("busint\n");
    sample_task();
    for (;;) {
    }
}

void Reset_Handler(void) { main(); }
__attribute__((naked)) void HardFault_Handler(void) { __asm__ volatile("udf #0"); }
extern uint32_t _estack;
__attribute__((section(".isr_vector"), used)) void (*const vt[16 + PIN_IRQ + 1])(void) = {
    (void (*)(void))&_estack, Reset_Handler, HardFault_Handler, HardFault_Handler, HardFault_Handler,
    HardFault_Handler, HardFault_Handler, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, Pin_Handler,
};

#elif defined(BUSINT_ESP32C3)
#define UART_FIFO 0x60000000u
#define MATRIX 0x600c2000u
#define PIN_SOURCE 16
#define PIN_LINE 5
static void put(char c) { REG(UART_FIFO) = (uint8_t)c; }
static void pin_arm(void) { REG(MATRIX + 0x104) = 1u << PIN_LINE; }
static void pin_mask(void) { REG(MATRIX + 0x104) = 0; }

static uint32_t rom_mtvec;

__attribute__((interrupt("machine"), aligned(4))) void trap(void) {
    uint32_t cause;
    __asm__ volatile("csrr %0, mcause" : "=r"(cause));
    if (cause >> 31) {
        sample_isr();
    } else {
        /* Not ours: the instruction again, under the ROM's vector. */
        __asm__ volatile("csrw mtvec, %0" : : "r"(rom_mtvec));
    }
}

int main(void) {
    __asm__ volatile("csrr %0, mtvec" : "=r"(rom_mtvec));
    __asm__ volatile("csrw mtvec, %0" : : "r"((uint32_t)trap));
    REG(MATRIX + 4 * PIN_SOURCE) = PIN_LINE;
    REG(MATRIX + 0x114 + 4 * PIN_LINE) = 1; /* its priority */
    REG(MATRIX + 0x194) = 1;                /* the threshold */
    REG(MATRIX + 0x104) = 0;
    __asm__ volatile("csrw mie, %0" : : "r"(0xffffffffu));
    __asm__ volatile("csrs mstatus, %0" : : "r"(8u));
    say("busint\n");
    sample_task();
    for (;;) {
    }
}
#else
#error "BUSINT_NRF or BUSINT_ESP32C3"
#endif
