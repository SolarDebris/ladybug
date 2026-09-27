/*
 * ARMv6-M ground-truth runtime (Cortex-M0, BBC micro:bit / nRF51822).
 * Output contract identical to the v7-M tests: "<test>: <label> <hex>"
 * lines, then "DONE <hex>", then WFI. UART: nRF51 UART0 at 0x40002000
 * (STARTTX 0x008, EVENTS_TXDRDY 0x11c, ENABLE 0x500, TXD 0x51c).
 * Only the v6-M instruction set: 16-bit Thumb plus BL, MRS/MSR, DMB/DSB/ISB.
 */
#ifndef V6M_RT_H
#define V6M_RT_H
typedef unsigned int u32;
typedef int s32;
typedef unsigned short u16;
typedef unsigned char u8;
#define REG32(a) (*(volatile u32 *)(a))
void putc_(char c);
void puts_(const char *s);
void report(const char *name, const char *label, u32 v);
void finish(void) __attribute__((noreturn));
extern u32 g_sum;
extern const u32 edge_vals[];
extern const u32 n_edge_vals;
int main(void);
#endif
