#include "rt.h"
volatile u32 svc_imm;
int test_svc(void) {
    __asm__ volatile("svc #0x55" ::: "memory","lr");
    return svc_imm;
}
