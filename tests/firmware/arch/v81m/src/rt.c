#include "rt.h"
u32 g_sum = 0x1badb002u;
volatile u32 result;
const u32 edge_vals[] = {0,1,2,0x1f,0x20,0x7f,0x80,0xff,0x8000,0xffff,0x12345678u,
    0x7fffffffu,0x80000000u,0x80000001u,0xdeadbeefu,0xfffffffeu,0xffffffffu};
const u32 n_edge_vals = sizeof edge_vals / sizeof edge_vals[0];
static void mix(u32 v){ g_sum=((g_sum<<5)|(g_sum>>27))^v; g_sum+=0x9e3779b9u; }
void putc_(char c){ volatile u32*u=(u32*)SUART; while(u[1]&1){} u[0]=(u8)c; }
void puts_(const char*s){ while(*s) putc_(*s++); }
void puthex(u32 v){ static const char h[]="0123456789abcdef"; for(int i=28;i>=0;i-=4) putc_(h[(v>>i)&15]); }
void report(const char*n,const char*l,u32 v){ mix(v); puts_(n); puts_(": "); puts_(l); putc_(' '); puthex(v); putc_('\n'); }
void finish(void){ puts_("DONE "); puthex(g_sum); putc_('\n'); result=g_sum; for(;;) __asm__ volatile("wfi"); }
void *memcpy(void*d,const void*s,unsigned n){u8*a=d;const u8*b=s;while(n--)*a++=*b++;return d;}
void *memset(void*d,int c,unsigned n){u8*a=d;while(n--)*a++=(u8)c;return d;}

extern u32 _sidata,_sdata,_edata,_sbss,_ebss,_estack;
void Reset_Handler(void) __attribute__((noreturn));
void Default_Handler(void){ u32 ip; __asm__ volatile("mrs %0,ipsr":"=r"(ip)); puts_("FAULT ipsr="); puthex(ip); putc_('\n'); g_sum=0xfa17fa17u; finish(); }
void HardFault_Handler(void) __attribute__((weak,alias("Default_Handler")));
void SecureFault_Handler(void) __attribute__((weak,alias("Default_Handler")));
void BusFault_Handler(void) __attribute__((weak,alias("Default_Handler")));
void UsageFault_Handler(void) __attribute__((weak,alias("Default_Handler")));
void MemManage_Handler(void) __attribute__((weak,alias("Default_Handler")));
void SVC_Handler(void) __attribute__((weak,alias("Default_Handler")));
void PendSV_Handler(void) __attribute__((weak,alias("Default_Handler")));
void SysTick_Handler(void) __attribute__((weak,alias("Default_Handler")));
void IRQ0_Handler(void) __attribute__((weak,alias("Default_Handler")));
__attribute__((section(".isr_vector"),used))
void (*const vector_table[17])(void) = {
    (void(*)(void))&_estack, Reset_Handler, Default_Handler, HardFault_Handler,
    MemManage_Handler, BusFault_Handler, UsageFault_Handler, SecureFault_Handler,
    0,0,0, SVC_Handler, 0,0, PendSV_Handler, SysTick_Handler,
    IRQ0_Handler,
};
void Reset_Handler(void){
    u32 *s=&_sidata,*d=&_sdata; while(d<&_edata)*d++=*s++;
    for(d=&_sbss;d<&_ebss;d++)*d=0;
    REG32(SUART + 8) = 1; /* CMSDK UART CTRL: TX enable */
    main(); finish();
}
