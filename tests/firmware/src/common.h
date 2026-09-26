/*
 * Ground-truth test firmware: shared runtime.
 *
 * Every test is built twice, for two boards QEMU models exactly (so each has
 * a system-level oracle). Both are Cortex-M3 with the same layout, the only
 * difference is the UART:
 *
 *   0x00000000  code/rodata   (256 KiB used)
 *   0x20000000  data/bss/stack (64 KiB used)
 *   0xe000e000  System Control Space (SysTick, NVIC, SCB)
 *
 *   BOARD_MPS2_AN385:   CMSDK APB UART0 at 0x40004000
 *                       (DATA +0, STATE +4, CTRL +8, BAUDDIV +0x10)
 *   BOARD_LM3S6965EVB:  PL011 UART0 at 0x4000c000 (DR +0, FR +0x18, CR +0x30)
 *   BOARD_STM32_USART:  STM32 USART1 (SR +0, DR +4, BRR +8, CR1 +0xc), with
 *                       code linked at 0x08000000 (stm32vldiscovery,
 *                       netduinoplus2); the RAM layout is the same but
 *                       stm32vldiscovery has only 8K of it.
 *
 * Output contract, identical for every test so the harness never needs
 * per-test knowledge:
 *
 *   <test>: <label> <8 hex digits>      one line per sub-check
 *   DONE <8 hex digits>                  final checksum over everything
 *
 * then the checksum is stored at the `result` symbol (first word of RAM,
 * 0x20000000) and the CPU executes WFI followed by `b .`.
 */
#ifndef LB_COMMON_H
#define LB_COMMON_H

typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef short s16;
typedef unsigned char u8;
typedef signed char s8;
typedef unsigned long long u64;
typedef long long s64;

#define REG32(a) (*(volatile u32 *)(a))

#if defined(BOARD_MPS2_AN385)
/* CMSDK APB UART0 */
#define UART0_BASE    0x40004000u
#define UART_DATA     REG32(UART0_BASE + 0x00)
#define UART_STATE    REG32(UART0_BASE + 0x04)
#define UART_CTRL     REG32(UART0_BASE + 0x08)
#define UART_BAUDDIV  REG32(UART0_BASE + 0x10)
#define UART_TX_FULL() (UART_STATE & 1)
#elif defined(BOARD_LM3S6965EVB)
/* ARM PL011 UART0 */
#define UART0_BASE    0x4000c000u
#define UART_DATA     REG32(UART0_BASE + 0x00)
#define UART_FR       REG32(UART0_BASE + 0x18)
#define UART_CR       REG32(UART0_BASE + 0x30)
#define UART_TX_FULL() (UART_FR & (1u << 5))
#elif defined(BOARD_STM32_USART)
/* STM32 F1/F2/F4 USART ("v1" layout); STM32_USART_BASE from the Makefile:
 * USART1 is 0x40013800 on F1, 0x40011000 on F4. */
#define UART0_BASE    STM32_USART_BASE
#define UART_SR       REG32(UART0_BASE + 0x00)
#define UART_DATA     REG32(UART0_BASE + 0x04)
#define UART_BRR      REG32(UART0_BASE + 0x08)
#define UART_CR1      REG32(UART0_BASE + 0x0c)
#define UART_TX_FULL() (!(UART_SR & (1u << 7)))
#else
#error "define BOARD_MPS2_AN385, BOARD_LM3S6965EVB or BOARD_STM32_USART"
#endif

/* SCS */
#define SYST_CSR  REG32(0xe000e010u)
#define SYST_RVR  REG32(0xe000e014u)
#define SYST_CVR  REG32(0xe000e018u)
#define SCB_ICSR  REG32(0xe000ed04u)
#define SCB_VTOR  REG32(0xe000ed08u)
#define SCB_CCR   REG32(0xe000ed14u)
#define SCB_SHCSR REG32(0xe000ed24u)
#define SCB_CFSR  REG32(0xe000ed28u)

void uart_init(void);
void putc_(char c);
void puts_(const char *s);
void puthex(u32 v);

/* Running checksum. Deliberately uses no multiply/divide so a broken MUL
 * cannot mask itself. */
extern volatile u32 result;
extern u32 g_sum;
static inline void mix(u32 v) {
    g_sum = ((g_sum << 5) | (g_sum >> 27)) ^ v;
    g_sum += 0x9e3779b9u;
}

/* Print "<name>: <label> <hex>" and fold the value into the global sum. */
void report(const char *name, const char *label, u32 v);
/* Print DONE, store the result and stop. Never returns. */
void finish(void) __attribute__((noreturn));

/* Values that exercise sign/carry/overflow edges. */
extern const u32 edge_vals[];
extern const u32 n_edge_vals;

/* Each test provides main(). */
int main(void);

#endif
