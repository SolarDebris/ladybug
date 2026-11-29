/* t_bitmanip: Zba, Zbb, Zbc, Zbs and Zicond (PLAN.md M24, RVF-2) as QEMU's
 * rv32/rv64 have them (Zicond turned on), over all pairs of edge values,
 * and the reserved encodings around them (illegal: the RV32 encoding of
 * REV8 and ZEXT.H on RV64, shift amounts past XLEN, Zbkb's PACK). Built
 * -march=..gc_zba_zbb_zbc_zbs_zicond, run on the rv32gc/rv64gc hart. */
#include "common.h"

#define T "t_bitmanip"

static const ureg vals[] = {
    0, 1, 2, 3, 0x1f, 0x20, 0x3f, 0x40, 0x7f, 0x80, 0xff, 0x100, 0x8000, 0xffff, 0x10000,
    0x12345678, 0x7fffffff, 0x80000000u, 0x80000001u, 0xdeadbeef, 0xfffffffe, 0xffffffff,
    (ureg)-1, (ureg)-2, (ureg)-0x80,
#if __riscv_xlen == 64
    0x100000000ull, 0x7fffffffffffffffull, 0x8000000000000000ull, 0x0123456789abcdefull,
    0xfedcba9876543210ull, 0xffffffff00000000ull, 0x00000000ffffffffull,
#endif
};
#define NV (sizeof vals / sizeof vals[0])

static u32 h;
static void mixr(ureg v) {
    h = ((h << 5) | (h >> 27)) ^ (u32)v;
    h += 0x9e3779b9u;
#if __riscv_xlen == 64
    h = ((h << 5) | (h >> 27)) ^ (u32)(v >> 32);
    h += 0x9e3779b9u;
#endif
}

#define BIN(name, insn)                                                     \
    static u32 name(void) {                                                 \
        h = 0;                                                              \
        for (u32 i = 0; i < NV; i++)                                        \
            for (u32 j = 0; j < NV; j++) {                                  \
                ureg r;                                                     \
                __asm__ volatile(insn : "=&r"(r) : "r"(vals[i]), "r"(vals[j])); \
                mixr(r);                                                    \
            }                                                               \
        return h;                                                           \
    }
#define UN(name, insn)                                                      \
    static u32 name(void) {                                                 \
        h = 0;                                                              \
        for (u32 i = 0; i < NV; i++) {                                      \
            ureg r;                                                         \
            __asm__ volatile(insn : "=&r"(r) : "r"(vals[i]));               \
            mixr(r);                                                        \
        }                                                                   \
        return h;                                                           \
    }

BIN(sh1add, "sh1add %0, %1, %2")
BIN(sh2add, "sh2add %0, %1, %2")
BIN(sh3add, "sh3add %0, %1, %2")
BIN(andn, "andn %0, %1, %2")
BIN(orn, "orn %0, %1, %2")
BIN(xnor, "xnor %0, %1, %2")
BIN(max, "max %0, %1, %2")
BIN(maxu, "maxu %0, %1, %2")
BIN(min, "min %0, %1, %2")
BIN(minu, "minu %0, %1, %2")
BIN(rol, "rol %0, %1, %2")
BIN(ror, "ror %0, %1, %2")
BIN(clmul, "clmul %0, %1, %2")
BIN(clmulh, "clmulh %0, %1, %2")
BIN(clmulr, "clmulr %0, %1, %2")
BIN(bclr, "bclr %0, %1, %2")
BIN(bext, "bext %0, %1, %2")
BIN(binv, "binv %0, %1, %2")
BIN(bset, "bset %0, %1, %2")
BIN(czero_eqz, "czero.eqz %0, %1, %2")
BIN(czero_nez, "czero.nez %0, %1, %2")
UN(clz, "clz %0, %1")
UN(ctz, "ctz %0, %1")
UN(cpop, "cpop %0, %1")
UN(sext_b, "sext.b %0, %1")
UN(sext_h, "sext.h %0, %1")
UN(zext_h, "zext.h %0, %1")
UN(orc_b, "orc.b %0, %1")
UN(rev8, "rev8 %0, %1")
UN(rori1, "rori %0, %1, 1")
UN(rori13, "rori %0, %1, 13")
UN(rori31, "rori %0, %1, 31")
UN(bclri, "bclri %0, %1, 7")
UN(bexti, "bexti %0, %1, 31")
UN(binvi, "binvi %0, %1, 0")
UN(bseti, "bseti %0, %1, 30")
#if __riscv_xlen == 64
BIN(add_uw, "add.uw %0, %1, %2")
BIN(sh1add_uw, "sh1add.uw %0, %1, %2")
BIN(sh2add_uw, "sh2add.uw %0, %1, %2")
BIN(sh3add_uw, "sh3add.uw %0, %1, %2")
BIN(rolw, "rolw %0, %1, %2")
BIN(rorw, "rorw %0, %1, %2")
UN(slli_uw0, "slli.uw %0, %1, 0")
UN(slli_uw5, "slli.uw %0, %1, 5")
UN(slli_uw40, "slli.uw %0, %1, 40")
UN(clzw, "clzw %0, %1")
UN(ctzw, "ctzw %0, %1")
UN(cpopw, "cpopw %0, %1")
UN(roriw1, "roriw %0, %1, 1")
UN(roriw31, "roriw %0, %1, 31")
UN(rori63, "rori %0, %1, 63")
UN(bclri63, "bclri %0, %1, 63")
UN(bexti40, "bexti %0, %1, 40")
UN(binvi33, "binvi %0, %1, 33")
UN(bseti63, "bseti %0, %1, 63")
#endif

static volatile u32 n_traps;
ureg trap_c(ureg cause, ureg epc, ureg tval) {
    n_traps++;
    reportr(T, "mcause", cause);
    reportr(T, "mtval", tval);
    return epc + insn_len(epc);
}

#define X(insn) __asm__ volatile(".option push\n\t.option norvc\n\t" insn "\n\t.option pop" ::: "memory")

int main(void) {
    report(T, "sh1add", sh1add());
    report(T, "sh2add", sh2add());
    report(T, "sh3add", sh3add());
    report(T, "andn", andn());
    report(T, "orn", orn());
    report(T, "xnor", xnor());
    report(T, "max", max());
    report(T, "maxu", maxu());
    report(T, "min", min());
    report(T, "minu", minu());
    report(T, "rol", rol());
    report(T, "ror", ror());
    report(T, "clmul", clmul());
    report(T, "clmulh", clmulh());
    report(T, "clmulr", clmulr());
    report(T, "bclr", bclr());
    report(T, "bext", bext());
    report(T, "binv", binv());
    report(T, "bset", bset());
    report(T, "czero.eqz", czero_eqz());
    report(T, "czero.nez", czero_nez());
    report(T, "clz", clz());
    report(T, "ctz", ctz());
    report(T, "cpop", cpop());
    report(T, "sext.b", sext_b());
    report(T, "sext.h", sext_h());
    report(T, "zext.h", zext_h());
    report(T, "orc.b", orc_b());
    report(T, "rev8", rev8());
    report(T, "rori", rori1() ^ rori13() ^ (rori31() << 1));
    report(T, "bclri", bclri());
    report(T, "bexti", bexti());
    report(T, "binvi", binvi());
    report(T, "bseti", bseti());
#if __riscv_xlen == 64
    report(T, "add.uw", add_uw());
    report(T, "sh1add.uw", sh1add_uw());
    report(T, "sh2add.uw", sh2add_uw());
    report(T, "sh3add.uw", sh3add_uw());
    report(T, "rolw", rolw());
    report(T, "rorw", rorw());
    report(T, "slli.uw", slli_uw0() ^ (slli_uw5() << 3) ^ slli_uw40());
    report(T, "clzw", clzw());
    report(T, "ctzw", ctzw());
    report(T, "cpopw", cpopw());
    report(T, "roriw", roriw1() ^ roriw31());
    report(T, "rori63", rori63());
    report(T, "bclri63", bclri63());
    report(T, "bexti40", bexti40());
    report(T, "binvi33", binvi33());
    report(T, "bseti63", bseti63());
    /* RV32's REV8 and ZEXT.H encodings, slli.uw past 63. */
    X(".insn i 0x13, 5, t0, t1, 0x698");
    X(".insn r 0x33, 4, 4, t0, t1, zero");
    X(".insn i 0x1b, 1, t0, t1, 0x0c0");
    X(".insn i 0x13, 1, t0, t1, 0x6c0");   /* bseti-like f6 0x1b: reserved */
#else
    /* RV64's REV8 and ZEXT.H encodings, the shift amounts past 31. */
    X(".insn i 0x13, 5, t0, t1, 0x6b8");
    X(".insn r 0x3b, 4, 4, t0, t1, zero");
    X(".insn i 0x13, 5, t0, t1, 0x620");   /* rori 32 */
    X(".insn i 0x13, 1, t0, t1, 0x2a0");   /* bseti 32 */
    X(".insn i 0x13, 5, t0, t1, 0x4a0");   /* bexti 32 */
#endif
    /* PACK (Zbkb, not there), CLZ with rs2 3, ORC.B's neighbour, CZERO's
     * other funct3s. */
    X(".insn r 0x33, 4, 4, t0, t1, t2");
    X(".insn i 0x13, 1, t0, t1, 0x603");
    X(".insn i 0x13, 5, t0, t1, 0x286");
    X(".insn r 0x33, 6, 7, t0, t1, t2");
    X(".insn r 0x33, 1, 0x24, t0, t1, t2");   /* bclr: legal */
    report(T, "traps", n_traps);
    return 0;
}
