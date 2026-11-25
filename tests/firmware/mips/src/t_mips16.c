/* t_mips16: the MIPS16e ASE (PLAN.md M13, MIPS-5) -- every 16-bit and
 * EXTENDed form, SAVE/RESTORE, the compact branches, JAL/JALX/JALR/JR and
 * their compact forms, and the ISA bit: in jump targets and links, in EPC
 * (odd for an exception in MIPS16 code, the jump's address in a delay
 * slot -- 2 bytes back for a 16-bit jump), and ERET back into MIPS16. The
 * code is t_mips16_code.S, hand-encoded (clang cannot emit MIPS16). */
#include "common.h"

extern char m16_alu[], m16_mem[], m16_branch[], m16_break[], m16_adel[], m16_slot[],
    m16_slot_resume[], m16_jal_slot[], m16_jal_slot_resume[], m16_ri[], m16_ri_resume[],
    m16_branch_slot[], m16_branch_slot_resume[], m32_jalx_slot[], m32_jalx_slot_resume[];

typedef u32 (*fn)(u32, u32, u32);

/* Call MIPS16 code at `f`: the odd address says MIPS16. */
static u32 call16(char *f, u32 a, u32 b, u32 c) { return ((fn)((u32)f | 1))(a, b, c); }

static volatile u32 resume_at, n_exc, last_cause, last_epc, last_badv;

u32 exc_c(u32 cause, u32 epc) {
    u32 badv;
    __asm__ volatile("mfc0 %0, $8" : "=r"(badv));
    last_cause = cause;
    last_epc = epc;
    last_badv = badv;
    n_exc++;
    if (resume_at) {
        u32 r = resume_at;
        resume_at = 0;
        return r;
    }
    return epc + ((epc & 1) ? 2 : 4);
}

/* An exception, as the handler saw it: ExcCode, Cause.BD, and EPC from
 * the function's start (with the ISA bit). */
static u32 exc_seen(char *f) {
    return ((last_cause >> 2) & 0x1f) | (last_cause & 0x80000000u) >> 23 | (last_epc - (u32)f) << 16;
}

static u32 out[48];
static u8 buf[32] __attribute__((aligned(4)));

int main(void) {
    static const char *const hex = "0123456789abcdef";
    char label[8] = "alu00";
    pic_mask();
    u32 n = call16(m16_alu, (u32)out, 0x8765abcdu, 0x00f0f00fu);
    for (u32 i = 0; i < n; i++) {
        label[3] = hex[i >> 4];
        label[4] = hex[i & 15];
        report("mips16", label, out[i]);
    }
    n = call16(m16_alu, (u32)out, 7, 0xfffffff9u);
    u32 sum = 0;
    for (u32 i = 0; i < n; i++)
        sum = ((sum << 5) | (sum >> 27)) ^ out[i];
    report("mips16", "alu-neg", sum);

    for (u32 i = 0; i < sizeof buf; i++)
        buf[i] = (u8)(0x80 + i * 13);
    n = call16(m16_mem, (u32)out, (u32)buf, 0);
    label[0] = 'm', label[1] = 'e', label[2] = 'm';
    for (u32 i = 0; i < n; i++) {
        label[3] = hex[i >> 4];
        label[4] = hex[i & 15];
        report("mips16", label, out[i]);
    }
    sum = 0;
    for (u32 i = 0; i < sizeof buf; i++)
        sum = ((sum << 5) | (sum >> 27)) ^ buf[i];
    report("mips16", "mem-buf", sum);

    report("mips16", "branch", call16(m16_branch, 0, 0, 0));

    u32 r = call16(m16_break, 0, 0, 0);
    report("mips16", "break", exc_seen(m16_break) ^ r << 8);
    static u32 words[2] = {0x11223344u, 0x55667788u};
    r = call16(m16_adel, (u32)words + 2, 0, 0);
    report("mips16", "adel", exc_seen(m16_adel) ^ r << 8 ^ (last_badv - (u32)words) << 12);
    resume_at = (u32)m16_slot_resume | 1;
    r = call16(m16_slot, (u32)words + 1, 0, 0);
    report("mips16", "jr-slot", exc_seen(m16_slot) ^ r << 8);
    resume_at = (u32)m16_jal_slot_resume | 1;
    r = call16(m16_jal_slot, (u32)words + 3, 0, 0);
    report("mips16", "jal-slot", exc_seen(m16_jal_slot) ^ r << 8);
    resume_at = (u32)m16_ri_resume | 1;
    r = call16(m16_ri, 0, 0, 0);
    report("mips16", "ri", exc_seen(m16_ri) ^ r << 8);
    resume_at = (u32)m16_branch_slot_resume | 1;
    r = call16(m16_branch_slot, 0, 0, 0);
    report("mips16", "br-slot", exc_seen(m16_branch_slot) ^ r << 8);
    resume_at = (u32)m32_jalx_slot_resume;
    r = ((fn)m32_jalx_slot)((u32)words + 1, 0, 0);
    report("mips16", "jalx-slot", exc_seen(m32_jalx_slot) ^ r << 8);
    report("mips16", "exceptions", n_exc);
    return 0;
}
