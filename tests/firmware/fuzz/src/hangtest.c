/* hangtest: completes for most inputs (input-exhausted), but spins forever
 * when the first byte is 0xBB -- to check the fuzzer records hangs. */
#include <stdint.h>
#define UART_DR (*(volatile uint32_t *)0x40004000u)
void Reset_Handler(void) {
    for (;;) {
        uint8_t b = (uint8_t)UART_DR;
        if (b == 0xBB) { volatile int x = 0; for (;;) x++; }  /* hang */
    }
}
extern uint32_t _estack;
__attribute__((section(".isr_vector"), used))
void (*const vt[2])(void) = { (void (*)(void))&_estack, Reset_Handler };
