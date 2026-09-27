/* t_exc: A64 exceptions and EL. A64 boots at EL1 on virt. SVC #imm traps to
 * the EL1 sync handler (a small vector table installed via VBAR_EL1); the
 * handler reads ESR_EL1 (EC=0x15 SVC, ISS=imm), returns a value in x0, and
 * ERETs. Also reads CurrentEL. */
#include "rt.h"
extern char vectors[];
static volatile u64 svc_imm;
int main(void) {
    u64 el; __asm__ volatile("mrs %0, CurrentEL":"=r"(el)); el >>= 2;
    report("exc","current_el",el);
    __asm__ volatile("msr VBAR_EL1, %0\n\tisb"::"r"(vectors));
    register u64 x0 __asm__("x0") = 0x1000;
    __asm__ volatile("svc #0x42":"+r"(x0)::"memory","x1");
    report("exc","svc_ret",x0);
    report("exc","svc_imm",svc_imm);
    return 0;
}
/* el1_sync is called from the vector table (frame, ESR, FAR). */
void el1_sync(u64 *frame, u64 esr, u64 far) {
    (void)far;
    svc_imm = esr & 0xffff;          /* SVC immediate (EC=0x15) */
    frame[0] = frame[0] + (esr & 0xffff);  /* x0 += imm; ELR unchanged -> returns after SVC */
}
