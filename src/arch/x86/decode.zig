//! The x86 decoder (PLAN.md M14, X86-1): one table-driven decoder for 16-,
//! 32- and 64-bit code, shared by the lifter and the disassembler. It takes
//! the legacy prefixes (the last segment override and the last of F2/F3
//! win; a REX counts only right before the opcode), ModRM, SIB and the
//! displacements (RIP-relative and the 16-bit forms included), the
//! one-byte, 0F, 0F38 and 0F3A maps, the x87 escapes, and SSE's mandatory
//! prefixes with the MMX forms beside them. What comes back is structured:
//! the length, the prefixes, the effective operand and address sizes, the
//! instruction's identity as an `Op`, and up to four operands.
//!
//! The decoder says what the hardware would: `error.Invalid` is #UD (an
//! unknown opcode, LOCK where it is not allowed, a register where memory is
//! required, VEX/EVEX/XOP, which the target CPU lacks), `error.TooLong` is
//! the #GP of a 16th byte, and `error.Truncated` means the slice ran out
//! first, so the caller's fetch of the next byte is what faults.

const std = @import("std");

pub const Mode = enum { m16, m32, m64 };

pub const Error = error{ Invalid, TooLong, Truncated };

/// The registers an operand can name. The general registers come in four
/// rows of sixteen, by size, numbered as their encodings are.
pub const Reg = enum(u8) {
    al,
    cl,
    dl,
    bl,
    spl,
    bpl,
    sil,
    dil,
    r8b,
    r9b,
    r10b,
    r11b,
    r12b,
    r13b,
    r14b,
    r15b,
    ax,
    cx,
    dx,
    bx,
    sp,
    bp,
    si,
    di,
    r8w,
    r9w,
    r10w,
    r11w,
    r12w,
    r13w,
    r14w,
    r15w,
    eax,
    ecx,
    edx,
    ebx,
    esp,
    ebp,
    esi,
    edi,
    r8d,
    r9d,
    r10d,
    r11d,
    r12d,
    r13d,
    r14d,
    r15d,
    rax,
    rcx,
    rdx,
    rbx,
    rsp,
    rbp,
    rsi,
    rdi,
    r8,
    r9,
    r10,
    r11,
    r12,
    r13,
    r14,
    r15,
    /// The high bytes, which encodings 4-7 name when there is no REX.
    ah,
    ch,
    dh,
    bh,
    es,
    cs,
    ss,
    ds,
    fs,
    gs,
    cr0,
    cr1,
    cr2,
    cr3,
    cr4,
    cr5,
    cr6,
    cr7,
    cr8,
    cr9,
    cr10,
    cr11,
    cr12,
    cr13,
    cr14,
    cr15,
    dr0,
    dr1,
    dr2,
    dr3,
    dr4,
    dr5,
    dr6,
    dr7,
    dr8,
    dr9,
    dr10,
    dr11,
    dr12,
    dr13,
    dr14,
    dr15,
    st0,
    st1,
    st2,
    st3,
    st4,
    st5,
    st6,
    st7,
    mm0,
    mm1,
    mm2,
    mm3,
    mm4,
    mm5,
    mm6,
    mm7,
    xmm0,
    xmm1,
    xmm2,
    xmm3,
    xmm4,
    xmm5,
    xmm6,
    xmm7,
    xmm8,
    xmm9,
    xmm10,
    xmm11,
    xmm12,
    xmm13,
    xmm14,
    xmm15,
    /// The base of a RIP-relative operand (EIP with a 67 prefix).
    rip,
    eip,

    fn at(first: Reg, n: usize) Reg {
        return @enumFromInt(@intFromEnum(first) + n);
    }

    /// General register `n` of `size` bits (8, 16, 32 or 64); `rex` says
    /// whether 4-7 of the bytes are spl-dil rather than ah-bh.
    pub fn gpr(size: u8, n: u4, rex: bool) Reg {
        return switch (size) {
            8 => if (!rex and n >= 4 and n < 8) Reg.ah.at(n - 4) else Reg.al.at(n),
            16 => Reg.ax.at(n),
            32 => Reg.eax.at(n),
            else => Reg.rax.at(n),
        };
    }

    /// The register's number within its row, as an encoding names it
    /// (rax=0 ... r15=15, ah=4, es=0, cr8=8, st3=3, xmm9=9; RIP 0).
    pub fn num(r: Reg) u4 {
        const i = @intFromEnum(r);
        const from = struct {
            fn f(x: usize, first: Reg) u4 {
                return @truncate(x - @intFromEnum(first));
            }
        }.f;
        if (i < @intFromEnum(Reg.ah)) return @truncate(i);
        if (i < @intFromEnum(Reg.es)) return from(i, .ah) + 4;
        if (i < @intFromEnum(Reg.cr0)) return from(i, .es);
        if (i < @intFromEnum(Reg.dr0)) return from(i, .cr0);
        if (i < @intFromEnum(Reg.st0)) return from(i, .dr0);
        if (i < @intFromEnum(Reg.mm0)) return from(i, .st0);
        if (i < @intFromEnum(Reg.xmm0)) return from(i, .mm0);
        if (i < @intFromEnum(Reg.rip)) return from(i, .xmm0);
        return 0;
    }

    /// The size in bits of a general register (0 for the others).
    pub fn bits(r: Reg) u8 {
        const i = @intFromEnum(r);
        if (i < 16) return 8;
        if (i < 32) return 16;
        if (i < 48) return 32;
        if (i < 64) return 64;
        return switch (r) {
            .ah, .ch, .dh, .bh => 8,
            else => 0,
        };
    }
};

/// The size of a memory operand, as the instruction reads or writes it.
/// `tbyte` is an 80-bit float and `bcd` FBLD's packed decimal, also 10
/// bytes. `none` is an address alone (LEA, the prefetches) or a block whose size
/// the operation says (FXSAVE, FNSTENV, a far pointer's 4, 6 or 10 bytes
/// by the operand size, SGDT's 6 or 10).
pub const MemSize = enum { none, byte, word, dword, qword, tbyte, bcd, xmmword, far, desc, env, fpstate, fx };

pub const Mem = struct {
    /// The segment the access goes through: the override, else DS, or SS
    /// for a BP/SP base, or ES for a string destination.
    seg: Reg = .ds,
    base: ?Reg = null,
    index: ?Reg = null,
    /// 1, 2, 4 or 8. With no index it is the SIB's scale all the same,
    /// and means nothing.
    scale: u8 = 1,
    /// The address had a SIB whose index was none (100 without REX.X),
    /// which capstone prints as `riz`.
    sib_no_index: bool = false,
    /// The displacement, sign-extended; an absolute moffs is its address.
    disp: i64 = 0,
    size: MemSize = .none,
};

pub const Imm = struct {
    /// The value at the operation's size (a sign-extended imm8 included).
    value: u64,
    /// The size of the operation in bytes; `enc` that of the encoding.
    /// enc < size means the immediate was sign-extended. enc 0 is the 1
    /// of D0-D3.
    size: u8,
    enc: u8,
};

pub const Operand = union(enum) {
    none,
    reg: Reg,
    mem: Mem,
    imm: Imm,
    /// A branch's displacement from the next instruction.
    rel: i64,
    /// A direct far pointer (JMP/CALL ptr16:16/32).
    far: struct { seg: u16, off: u32 },
};

pub const Rep = enum(u2) { none, rep, repne };

pub const Map = enum(u2) { one, x0f, x0f38, x0f3a };

/// What an instruction is. Most tags are their mnemonic. A tag that stands
/// for a family of sizes or conditions is named for the family: the string
/// operations (`movs` and so on, sized by their operands), `cbw` and `cwd`
/// (by the operand size), and `jcc`, `setcc`, `cmovcc` and `fcmovcc`, whose
/// condition is `Insn.cond`.
pub const Op = enum {
    invalid,
    // The one-byte map.
    add,
    @"or",
    adc,
    sbb,
    @"and",
    sub,
    xor,
    cmp,
    push,
    pop,
    daa,
    das,
    aaa,
    aas,
    inc,
    dec,
    pusha,
    popa,
    bound,
    arpl,
    movsxd,
    imul,
    ins,
    outs,
    jcc,
    @"test",
    xchg,
    mov,
    lea,
    nop,
    pause,
    cbw,
    cwd,
    call_far,
    wait,
    pushf,
    popf,
    sahf,
    lahf,
    movs,
    cmps,
    stos,
    lods,
    scas,
    rol,
    ror,
    rcl,
    rcr,
    shl,
    shr,
    sal,
    sar,
    ret,
    les,
    lds,
    enter,
    leave,
    ret_far,
    int3,
    int,
    into,
    iret,
    aam,
    aad,
    salc,
    xlat,
    loopne,
    loope,
    loop,
    jcxz,
    in,
    out,
    call,
    jmp,
    jmp_far,
    int1,
    hlt,
    cmc,
    not,
    neg,
    mul,
    div,
    idiv,
    clc,
    stc,
    cli,
    sti,
    cld,
    std,
    // The 0F map, integer and system.
    sldt,
    str,
    lldt,
    ltr,
    verr,
    verw,
    sgdt,
    sidt,
    lgdt,
    lidt,
    smsw,
    lmsw,
    invlpg,
    monitor,
    mwait,
    xgetbv,
    xsetbv,
    swapgs,
    rdtscp,
    lar,
    lsl,
    syscall,
    clts,
    sysret,
    invd,
    wbinvd,
    ud2,
    prefetch,
    prefetchw,
    prefetchwt1,
    prefetchnta,
    prefetcht0,
    prefetcht1,
    prefetcht2,
    endbr64,
    endbr32,
    wrmsr,
    rdtsc,
    rdmsr,
    rdpmc,
    sysenter,
    sysexit,
    cmovcc,
    setcc,
    cpuid,
    bt,
    shld,
    rsm,
    bts,
    shrd,
    btr,
    lss,
    lfs,
    lgs,
    movzx,
    movsx,
    btc,
    bsf,
    bsr,
    popcnt,
    tzcnt,
    lzcnt,
    ud1,
    ud0,
    femms,
    getsec,
    xadd,
    cmpxchg,
    cmpxchg8b,
    cmpxchg16b,
    rdrand,
    rdseed,
    bswap,
    movnti,
    fxsave,
    fxrstor,
    fxsave64,
    fxrstor64,
    ldmxcsr,
    stmxcsr,
    clflush,
    lfence,
    mfence,
    sfence,
    movbe,
    crc32,
    // x87.
    fadd,
    fmul,
    fcom,
    fcomp,
    fsub,
    fsubr,
    fdiv,
    fdivr,
    fld,
    fst,
    fstp,
    fldenv,
    fldcw,
    fnstenv,
    fnstcw,
    fxch,
    fnop,
    fchs,
    fabs,
    ftst,
    fxam,
    fld1,
    fldl2t,
    fldl2e,
    fldpi,
    fldlg2,
    fldln2,
    fldz,
    f2xm1,
    fyl2x,
    fptan,
    fpatan,
    fxtract,
    fprem1,
    fdecstp,
    fincstp,
    fprem,
    fyl2xp1,
    fsqrt,
    fsincos,
    frndint,
    fscale,
    fsin,
    fcos,
    fiadd,
    fimul,
    ficom,
    ficomp,
    fisub,
    fisubr,
    fidiv,
    fidivr,
    fcmovcc,
    fucompp,
    fild,
    fisttp,
    fist,
    fistp,
    fnclex,
    fninit,
    fucomi,
    fcomi,
    ffree,
    frstor,
    fnsave,
    fnstsw,
    fucom,
    fucomp,
    faddp,
    fmulp,
    fcompp,
    fsubrp,
    fsubp,
    fdivrp,
    fdivp,
    fbld,
    fbstp,
    fucomip,
    fcomip,
    ffreep,
    feni,
    fdisi,
    fsetpm,
    // MMX and SSE to SSE3.
    movups,
    movupd,
    movss,
    movsd,
    movlps,
    movlpd,
    movhlps,
    movsldup,
    movddup,
    unpcklps,
    unpcklpd,
    unpckhps,
    unpckhpd,
    movhps,
    movhpd,
    movlhps,
    movshdup,
    movaps,
    movapd,
    cvtpi2ps,
    cvtpi2pd,
    cvtsi2ss,
    cvtsi2sd,
    movntps,
    movntpd,
    cvttps2pi,
    cvttpd2pi,
    cvttss2si,
    cvttsd2si,
    cvtps2pi,
    cvtpd2pi,
    cvtss2si,
    cvtsd2si,
    ucomiss,
    ucomisd,
    comiss,
    comisd,
    movmskps,
    movmskpd,
    sqrtps,
    sqrtpd,
    sqrtss,
    sqrtsd,
    rsqrtps,
    rsqrtss,
    rcpps,
    rcpss,
    andps,
    andpd,
    andnps,
    andnpd,
    orps,
    orpd,
    xorps,
    xorpd,
    addps,
    addpd,
    addss,
    addsd,
    mulps,
    mulpd,
    mulss,
    mulsd,
    cvtps2pd,
    cvtpd2ps,
    cvtss2sd,
    cvtsd2ss,
    cvtdq2ps,
    cvtps2dq,
    cvttps2dq,
    subps,
    subpd,
    subss,
    subsd,
    minps,
    minpd,
    minss,
    minsd,
    divps,
    divpd,
    divss,
    divsd,
    maxps,
    maxpd,
    maxss,
    maxsd,
    punpcklbw,
    punpcklwd,
    punpckldq,
    packsswb,
    pcmpgtb,
    pcmpgtw,
    pcmpgtd,
    packuswb,
    punpckhbw,
    punpckhwd,
    punpckhdq,
    packssdw,
    punpcklqdq,
    punpckhqdq,
    movd,
    movq,
    movdqa,
    movdqu,
    pshufw,
    pshufd,
    pshufhw,
    pshuflw,
    psrlw,
    psraw,
    psllw,
    psrld,
    psrad,
    pslld,
    psrlq,
    psrldq,
    psllq,
    pslldq,
    pcmpeqb,
    pcmpeqw,
    pcmpeqd,
    emms,
    haddpd,
    haddps,
    hsubpd,
    hsubps,
    cmpps,
    cmppd,
    cmpss,
    cmpsd,
    pinsrw,
    pextrw,
    shufps,
    shufpd,
    addsubpd,
    addsubps,
    paddq,
    pmullw,
    movq2dq,
    movdq2q,
    pmovmskb,
    psubusb,
    psubusw,
    pminub,
    pand,
    paddusb,
    paddusw,
    pmaxub,
    pandn,
    pavgb,
    pavgw,
    pmulhuw,
    pmulhw,
    cvttpd2dq,
    cvtdq2pd,
    cvtpd2dq,
    movntq,
    movntdq,
    psubsb,
    psubsw,
    pminsw,
    por,
    paddsb,
    paddsw,
    pmaxsw,
    pxor,
    lddqu,
    pmuludq,
    pmaddwd,
    psadbw,
    maskmovq,
    maskmovdqu,
    psubb,
    psubw,
    psubd,
    psubq,
    paddb,
    paddw,
    paddd,
    // SSSE3 and SSE4.1, which the decoder knows and the target CPU lacks.
    pshufb,
    phaddw,
    phaddd,
    phaddsw,
    pmaddubsw,
    phsubw,
    phsubd,
    phsubsw,
    psignb,
    psignw,
    psignd,
    pmulhrsw,
    pabsb,
    pabsw,
    pabsd,
    palignr,
    pblendvb,
    blendvps,
    blendvpd,
    ptest,
    pmovsxbw,
    pmovsxbd,
    pmovsxbq,
    pmovsxwd,
    pmovsxwq,
    pmovsxdq,
    pmuldq,
    pcmpeqq,
    movntdqa,
    packusdw,
    pmovzxbw,
    pmovzxbd,
    pmovzxbq,
    pmovzxwd,
    pmovzxwq,
    pmovzxdq,
    pcmpgtq,
    pminsb,
    pminsd,
    pminuw,
    pminud,
    pmaxsb,
    pmaxsd,
    pmaxuw,
    pmaxud,
    pmulld,
    phminposuw,
    roundps,
    roundpd,
    roundss,
    roundsd,
    blendps,
    blendpd,
    pblendw,
    pextrb,
    pextrd,
    pextrq,
    extractps,
    pinsrb,
    insertps,
    pinsrd,
    pinsrq,
    dpps,
    dppd,
    mpsadbw,
    pcmpestrm,
    pcmpestri,
    pcmpistrm,
    pcmpistri,
};

pub const Insn = struct {
    op: Op = .invalid,
    /// 1 to 15.
    len: u8 = 0,
    mode: Mode = .m64,
    /// The operation's operand size in bits: 16, 32 or 64. A byte
    /// operation says so in its operands; this is still the mode's.
    osize: u8 = 32,
    /// The address size in bits.
    asize: u8 = 64,
    /// The condition of `jcc`, `setcc`, `cmovcc` and `fcmovcc`, as the
    /// opcode's low nibble numbers them (0 = o ... 15 = g). For fcmovcc:
    /// 0 b, 1 e, 2 be, 3 u, then 4-7 their negations.
    cond: u4 = 0,
    lock: bool = false,
    /// The last of F3 and F2 (when the instruction does not consume it as
    /// a mandatory prefix it is still here).
    rep: Rep = .none,
    /// The last segment override, if any.
    seg: ?Reg = null,
    /// A 66 and a 67 prefix were present (the 66 perhaps as SSE's
    /// mandatory prefix, which does not change `osize`).
    opsize: bool = false,
    adsize: bool = false,
    /// The REX byte (0x40-0x4f) that preceded the opcode, or 0.
    rex: u8 = 0,
    map: Map = .one,
    opcode: u8 = 0,
    modrm: ?u8 = null,
    ops: [4]Operand = .{ .none, .none, .none, .none },
    nops: u8 = 0,

    pub fn operands(self: *const Insn) []const Operand {
        return self.ops[0..self.nops];
    }

    pub fn rexW(self: *const Insn) bool {
        return self.rex & 8 != 0;
    }
};

// -- The tables -----------------------------------------------------------

/// How an operand is encoded and sized, in the SDM's appendix A letters:
/// E is ModRM.rm (register or memory), G ModRM.reg, M memory only, R a
/// register in rm, I an immediate, J a relative branch, Z a register in
/// the opcode's low bits; b/w/d/q/v/y/z are the sizes (v the operand
/// size; y 32 or 64 by REX.W; z 16 or 32). P/N/Q are MMX (reg, rm
/// register, rm either), V/U/W the same for XMM.
const Spec = enum(u8) {
    none,
    Eb,
    Ew,
    Ed,
    Eq,
    Ev,
    Ey,
    Gb,
    Gw,
    Gd,
    Gv,
    Gy,
    Rv,
    Rz,
    Rw,
    Ry,
    Rc,
    M,
    Ma,
    Mb,
    Mw,
    Md,
    Mq,
    Mt,
    Mbcd,
    Mx,
    Mp,
    Ms,
    Mv,
    My,
    Menv,
    Mfp,
    Mfx,
    Edb,
    Edw,
    Sw,
    Cd,
    Dd,
    Ib,
    Ibs,
    Iw,
    Iz,
    Iv,
    I1,
    Jb,
    Jz,
    Ap,
    Ob,
    Ov,
    Zb,
    Zv,
    AL,
    AX,
    CL,
    DX,
    rAX,
    eAX,
    Xb,
    Xv,
    Xz,
    Yb,
    Yv,
    Yz,
    ES,
    CS,
    SS,
    DS,
    FS,
    GS,
    ST0,
    STi,
    Pq,
    Nq,
    Qq,
    Qd,
    Vx,
    Ux,
    Wx,
    Wq,
    Wd,
    Ww,
    X0,

    fn modrm(s: Spec) bool {
        return switch (s) {
            .Eb,
            .Ew,
            .Ed,
            .Eq,
            .Ev,
            .Ey,
            .Gb,
            .Gw,
            .Gd,
            .Gv,
            .Gy,
            .Rv,
            .Rz,
            .Rw,
            .Ry,
            .Rc,
            .M,
            .Ma,
            .Mb,
            .Mw,
            .Md,
            .Mq,
            .Mt,
            .Mbcd,
            .Mx,
            .Mp,
            .Ms,
            .Mv,
            .My,
            .Menv,
            .Mfp,
            .Mfx,
            .Edb,
            .Edw,
            .Sw,
            .Cd,
            .Dd,
            .Pq,
            .Nq,
            .Qq,
            .Qd,
            .Vx,
            .Ux,
            .Wx,
            .Wq,
            .Wd,
            .Ww,
            => true,
            else => false,
        };
    }
};

const F = packed struct(u16) {
    /// The operand size defaults to 64 in long mode (66 makes it 16).
    d64: bool = false,
    /// It is 64 in long mode whatever the prefixes (near branches).
    f64: bool = false,
    /// #UD in long mode.
    i64: bool = false,
    /// #UD outside long mode.
    o64: bool = false,
    /// LOCK is allowed (with a memory destination).
    lock: bool = false,
    /// ModRM is there although no operand says so.
    modrm: bool = false,
    /// ModRM.mod must be 3 / must not be.
    reg: bool = false,
    mem: bool = false,
    /// The entry is a group, resolved by ModRM.reg.
    grp: bool = false,
    _: u7 = 0,
};

const Entry = struct {
    op: Op = .invalid,
    a: [3]Spec = .{ .none, .none, .none },
    f: F = .{},
    /// The condition (jcc and friends) or the group's number.
    x: u8 = 0,
};

fn e(op: Op, a: anytype, f: F) Entry {
    var r = Entry{ .op = op, .f = f };
    inline for (a, 0..) |s, i| r.a[i] = s;
    return r;
}

fn grp(n: u8, a: anytype, f: F) Entry {
    var r = e(.invalid, a, f);
    r.f.grp = true;
    r.x = n;
    return r;
}

const no: F = .{};
const lk: F = .{ .lock = true };

const alu = [8]Op{ .add, .@"or", .adc, .sbb, .@"and", .sub, .xor, .cmp };
const shifts = [8]Op{ .rol, .ror, .rcl, .rcr, .shl, .shr, .sal, .sar };

fn oneByte(b: u8) Entry {
    if (b < 0x40 and b & 7 < 6) {
        const op = alu[b >> 3];
        const f: F = if (op == .cmp) no else lk;
        return switch (b & 7) {
            0 => e(op, .{ .Eb, .Gb }, f),
            1 => e(op, .{ .Ev, .Gv }, f),
            2 => e(op, .{ .Gb, .Eb }, no),
            3 => e(op, .{ .Gv, .Ev }, no),
            4 => e(op, .{ .AL, .Ib }, no),
            else => e(op, .{ .rAX, .Iz }, no),
        };
    }
    return switch (b) {
        0x06 => e(.push, .{.ES}, .{ .i64 = true }),
        0x07 => e(.pop, .{.ES}, .{ .i64 = true }),
        0x0e => e(.push, .{.CS}, .{ .i64 = true }),
        0x16 => e(.push, .{.SS}, .{ .i64 = true }),
        0x17 => e(.pop, .{.SS}, .{ .i64 = true }),
        0x1e => e(.push, .{.DS}, .{ .i64 = true }),
        0x1f => e(.pop, .{.DS}, .{ .i64 = true }),
        0x27 => e(.daa, .{}, .{ .i64 = true }),
        0x2f => e(.das, .{}, .{ .i64 = true }),
        0x37 => e(.aaa, .{}, .{ .i64 = true }),
        0x3f => e(.aas, .{}, .{ .i64 = true }),
        0x40...0x47 => e(.inc, .{.Zv}, .{ .i64 = true }),
        0x48...0x4f => e(.dec, .{.Zv}, .{ .i64 = true }),
        0x50...0x57 => e(.push, .{.Zv}, .{ .d64 = true }),
        0x58...0x5f => e(.pop, .{.Zv}, .{ .d64 = true }),
        0x60 => e(.pusha, .{}, .{ .i64 = true }),
        0x61 => e(.popa, .{}, .{ .i64 = true }),
        0x62 => e(.bound, .{ .Gv, .Ma }, .{ .i64 = true }),
        0x63 => e(.arpl, .{ .Ew, .Gw }, no), // movsxd in long mode
        0x68 => e(.push, .{.Iz}, .{ .d64 = true }),
        0x69 => e(.imul, .{ .Gv, .Ev, .Iz }, no),
        0x6a => e(.push, .{.Ibs}, .{ .d64 = true }),
        0x6b => e(.imul, .{ .Gv, .Ev, .Ibs }, no),
        0x6c => e(.ins, .{ .Yb, .DX }, no),
        0x6d => e(.ins, .{ .Yz, .DX }, no),
        0x6e => e(.outs, .{ .DX, .Xb }, no),
        0x6f => e(.outs, .{ .DX, .Xz }, no),
        0x70...0x7f => .{ .op = .jcc, .a = .{ .Jb, .none, .none }, .f = .{ .f64 = true }, .x = b & 15 },
        0x80 => grp(1, .{ .Eb, .Ib }, no),
        0x81 => grp(1, .{ .Ev, .Iz }, no),
        0x82 => grp(1, .{ .Eb, .Ib }, .{ .i64 = true }),
        0x83 => grp(1, .{ .Ev, .Ibs }, no),
        0x84 => e(.@"test", .{ .Eb, .Gb }, no),
        0x85 => e(.@"test", .{ .Ev, .Gv }, no),
        0x86 => e(.xchg, .{ .Eb, .Gb }, lk),
        0x87 => e(.xchg, .{ .Ev, .Gv }, lk),
        0x88 => e(.mov, .{ .Eb, .Gb }, no),
        0x89 => e(.mov, .{ .Ev, .Gv }, no),
        0x8a => e(.mov, .{ .Gb, .Eb }, no),
        0x8b => e(.mov, .{ .Gv, .Ev }, no),
        0x8c => e(.mov, .{ .Rv, .Sw }, no),
        0x8d => e(.lea, .{ .Gv, .M }, no),
        0x8e => e(.mov, .{ .Sw, .Rv }, no), // not to CS
        0x8f => grp(10, .{.Ev}, .{ .d64 = true }),
        0x90 => e(.nop, .{}, no), // xchg r8, rAX with REX.B; pause with F3
        0x91...0x97 => e(.xchg, .{ .Zv, .rAX }, no),
        0x98 => e(.cbw, .{}, no),
        0x99 => e(.cwd, .{}, no),
        0x9a => e(.call_far, .{.Ap}, .{ .i64 = true }),
        0x9b => e(.wait, .{}, no),
        0x9c => e(.pushf, .{}, .{ .d64 = true }),
        0x9d => e(.popf, .{}, .{ .d64 = true }),
        0x9e => e(.sahf, .{}, no),
        0x9f => e(.lahf, .{}, no),
        0xa0 => e(.mov, .{ .AL, .Ob }, no),
        0xa1 => e(.mov, .{ .rAX, .Ov }, no),
        0xa2 => e(.mov, .{ .Ob, .AL }, no),
        0xa3 => e(.mov, .{ .Ov, .rAX }, no),
        0xa4 => e(.movs, .{ .Yb, .Xb }, no),
        0xa5 => e(.movs, .{ .Yv, .Xv }, no),
        0xa6 => e(.cmps, .{ .Xb, .Yb }, no),
        0xa7 => e(.cmps, .{ .Xv, .Yv }, no),
        0xa8 => e(.@"test", .{ .AL, .Ib }, no),
        0xa9 => e(.@"test", .{ .rAX, .Iz }, no),
        0xaa => e(.stos, .{ .Yb, .AL }, no),
        0xab => e(.stos, .{ .Yv, .rAX }, no),
        0xac => e(.lods, .{ .AL, .Xb }, no),
        0xad => e(.lods, .{ .rAX, .Xv }, no),
        0xae => e(.scas, .{ .AL, .Yb }, no),
        0xaf => e(.scas, .{ .rAX, .Yv }, no),
        0xb0...0xb7 => e(.mov, .{ .Zb, .Ib }, no),
        0xb8...0xbf => e(.mov, .{ .Zv, .Iv }, no),
        0xc0 => grp(2, .{ .Eb, .Ib }, no),
        0xc1 => grp(2, .{ .Ev, .Ib }, no),
        0xc2 => e(.ret, .{.Iw}, .{ .f64 = true }),
        0xc3 => e(.ret, .{}, .{ .f64 = true }),
        0xc4 => e(.les, .{ .Gv, .Mp }, .{ .i64 = true }),
        0xc5 => e(.lds, .{ .Gv, .Mp }, .{ .i64 = true }),
        0xc6 => grp(11, .{ .Eb, .Ib }, no),
        0xc7 => grp(11, .{ .Ev, .Iz }, no),
        0xc8 => e(.enter, .{ .Iw, .Ib }, .{ .d64 = true }),
        0xc9 => e(.leave, .{}, .{ .d64 = true }),
        0xca => e(.ret_far, .{.Iw}, no),
        0xcb => e(.ret_far, .{}, no),
        0xcc => e(.int3, .{}, no),
        0xcd => e(.int, .{.Ib}, no),
        0xce => e(.into, .{}, .{ .i64 = true }),
        0xcf => e(.iret, .{}, no),
        0xd0 => grp(2, .{ .Eb, .I1 }, no),
        0xd1 => grp(2, .{ .Ev, .I1 }, no),
        0xd2 => grp(2, .{ .Eb, .CL }, no),
        0xd3 => grp(2, .{ .Ev, .CL }, no),
        0xd4 => e(.aam, .{.Ib}, .{ .i64 = true }),
        0xd5 => e(.aad, .{.Ib}, .{ .i64 = true }),
        0xd6 => e(.salc, .{}, .{ .i64 = true }),
        0xd7 => e(.xlat, .{}, no),
        0xd8...0xdf => grp(30, .{}, .{ .modrm = true }),
        0xe0 => e(.loopne, .{.Jb}, .{ .f64 = true }),
        0xe1 => e(.loope, .{.Jb}, .{ .f64 = true }),
        0xe2 => e(.loop, .{.Jb}, .{ .f64 = true }),
        0xe3 => e(.jcxz, .{.Jb}, .{ .f64 = true }),
        0xe4 => e(.in, .{ .AL, .Ib }, no),
        0xe5 => e(.in, .{ .eAX, .Ib }, no),
        0xe6 => e(.out, .{ .Ib, .AL }, no),
        0xe7 => e(.out, .{ .Ib, .eAX }, no),
        0xe8 => e(.call, .{.Jz}, .{ .f64 = true }),
        0xe9 => e(.jmp, .{.Jz}, .{ .f64 = true }),
        0xea => e(.jmp_far, .{.Ap}, .{ .i64 = true }),
        0xeb => e(.jmp, .{.Jb}, .{ .f64 = true }),
        0xec => e(.in, .{ .AL, .DX }, no),
        0xed => e(.in, .{ .eAX, .DX }, no),
        0xee => e(.out, .{ .DX, .AL }, no),
        0xef => e(.out, .{ .DX, .eAX }, no),
        0xf1 => e(.int1, .{}, no),
        0xf4 => e(.hlt, .{}, no),
        0xf5 => e(.cmc, .{}, no),
        0xf6 => grp(3, .{.Eb}, no),
        0xf7 => grp(3, .{.Ev}, no),
        0xf8 => e(.clc, .{}, no),
        0xf9 => e(.stc, .{}, no),
        0xfa => e(.cli, .{}, no),
        0xfb => e(.sti, .{}, no),
        0xfc => e(.cld, .{}, no),
        0xfd => e(.std, .{}, no),
        0xfe => grp(4, .{.Eb}, no),
        0xff => grp(5, .{.Ev}, no),
        else => .{},
    };
}

/// The one-byte groups, by ModRM.reg (and mod where it matters).
fn group(n: u8, opcode: u8, reg: u3, base: Entry) Entry {
    var r = base;
    r.f.grp = false;
    switch (n) {
        1 => {
            r.op = alu[reg];
            if (reg != 7) r.f.lock = true;
        },
        2 => r.op = shifts[reg],
        3 => switch (reg) {
            0, 1 => {
                r.op = .@"test";
                r.a[1] = if (opcode == 0xf6) .Ib else .Iz;
            },
            2 => {
                r.op = .not;
                r.f.lock = true;
            },
            3 => {
                r.op = .neg;
                r.f.lock = true;
            },
            else => r.op = ([_]Op{ .mul, .imul, .div, .idiv })[reg - 4],
        },
        4 => switch (reg) {
            0, 1 => {
                r.op = if (reg == 0) .inc else .dec;
                r.f.lock = true;
            },
            else => return .{},
        },
        5 => switch (reg) {
            0, 1 => {
                r.op = if (reg == 0) .inc else .dec;
                r.f.lock = true;
            },
            2 => return e(.call, .{.Ev}, .{ .f64 = true }),
            3 => return e(.call_far, .{.Mp}, no),
            4 => return e(.jmp, .{.Ev}, .{ .f64 = true }),
            5 => return e(.jmp_far, .{.Mp}, no),
            6 => return e(.push, .{.Ev}, .{ .d64 = true }),
            7 => return .{},
        },
        10 => if (reg == 0) {
            r.op = .pop;
        } else return .{},
        11 => if (reg == 0) {
            r.op = .mov;
        } else return .{},
        else => unreachable,
    }
    return r;
}

const Pfx = enum(u2) { none, p66, f3, f2 };

fn sse(p: Pfx, a: [4]Op, ops: anytype) Entry {
    const op = a[@intFromEnum(p)];
    return if (op == .invalid) .{} else e(op, ops, no);
}

const ps_pd_ss_sd = struct {
    fn f(p: Pfx, ps: Op, pd: Op, ss: Op, sd: Op) Entry {
        return switch (p) {
            .none => e(ps, .{ .Vx, .Wx }, no),
            .p66 => e(pd, .{ .Vx, .Wx }, no),
            .f3 => e(ss, .{ .Vx, .Wd }, no),
            .f2 => e(sd, .{ .Vx, .Wq }, no),
        };
    }
}.f;

/// An MMX operation (no prefix, on mm/m64) that SSE2 extends to xmm/m128
/// with 66; F2 and F3 are #UD.
fn mmx(p: Pfx, op: Op) Entry {
    return switch (p) {
        .none => e(op, .{ .Pq, .Qq }, no),
        .p66 => e(op, .{ .Vx, .Wx }, no),
        else => .{},
    };
}

fn twoByte(b: u8, p: Pfx) Entry {
    return switch (b) {
        0x00 => grp(6, .{}, .{ .modrm = true }),
        0x01 => grp(7, .{}, .{ .modrm = true }),
        0x02 => e(.lar, .{ .Gv, .Rz }, no),
        0x03 => e(.lsl, .{ .Gv, .Rz }, no),
        0x05 => e(.syscall, .{}, no),
        0x06 => e(.clts, .{}, no),
        0x07 => e(.sysret, .{}, no),
        0x08 => e(.invd, .{}, no),
        0x09 => e(.wbinvd, .{}, no),
        0x0b => e(.ud2, .{}, no),
        0x0e => e(.femms, .{}, no),
        0x0d => grp(13, .{}, .{ .modrm = true }),
        0x10 => switch (p) {
            .none => e(.movups, .{ .Vx, .Wx }, no),
            .p66 => e(.movupd, .{ .Vx, .Wx }, no),
            .f3 => e(.movss, .{ .Vx, .Wd }, no),
            .f2 => e(.movsd, .{ .Vx, .Wq }, no),
        },
        0x11 => switch (p) {
            .none => e(.movups, .{ .Wx, .Vx }, no),
            .p66 => e(.movupd, .{ .Wx, .Vx }, no),
            .f3 => e(.movss, .{ .Wd, .Vx }, no),
            .f2 => e(.movsd, .{ .Wq, .Vx }, no),
        },
        0x12 => switch (p) {
            .none => grp(12, .{ .Vx, .Wq }, no), // movlps, or movhlps on registers
            .p66 => e(.movlpd, .{ .Vx, .Mq }, no),
            .f3 => e(.movsldup, .{ .Vx, .Wx }, no),
            .f2 => e(.movddup, .{ .Vx, .Wq }, no),
        },
        0x13 => sse(p, .{ .movlps, .movlpd, .invalid, .invalid }, .{ .Mq, .Vx }),
        0x14 => sse(p, .{ .unpcklps, .unpcklpd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x15 => sse(p, .{ .unpckhps, .unpckhpd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x16 => switch (p) {
            .none => grp(12, .{ .Vx, .Wq }, no), // movhps, or movlhps on registers
            .p66 => e(.movhpd, .{ .Vx, .Mq }, no),
            .f3 => e(.movshdup, .{ .Vx, .Wx }, no),
            .f2 => .{},
        },
        0x17 => sse(p, .{ .movhps, .movhpd, .invalid, .invalid }, .{ .Mq, .Vx }),
        0x18 => grp(16, .{.Mb}, no),
        0x19...0x1d, 0x1f => e(.nop, .{.Ev}, no),
        0x1e => if (p == .f3) grp(17, .{}, .{ .modrm = true }) else e(.nop, .{.Ev}, no),
        0x20 => e(.mov, .{ .Rc, .Cd }, no),
        0x21 => e(.mov, .{ .Rc, .Dd }, no),
        0x22 => e(.mov, .{ .Cd, .Rc }, no),
        0x23 => e(.mov, .{ .Dd, .Rc }, no),
        0x28 => sse(p, .{ .movaps, .movapd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x29 => sse(p, .{ .movaps, .movapd, .invalid, .invalid }, .{ .Wx, .Vx }),
        0x2a => switch (p) {
            .none => e(.cvtpi2ps, .{ .Vx, .Qq }, no),
            .p66 => e(.cvtpi2pd, .{ .Vx, .Qq }, no),
            .f3 => e(.cvtsi2ss, .{ .Vx, .Ey }, no),
            .f2 => e(.cvtsi2sd, .{ .Vx, .Ey }, no),
        },
        0x2b => sse(p, .{ .movntps, .movntpd, .invalid, .invalid }, .{ .Mx, .Vx }),
        0x2c, 0x2d => {
            const t = b == 0x2c;
            return switch (p) {
                .none => e(if (t) .cvttps2pi else .cvtps2pi, .{ .Pq, .Wq }, no),
                .p66 => e(if (t) .cvttpd2pi else .cvtpd2pi, .{ .Pq, .Wx }, no),
                .f3 => e(if (t) .cvttss2si else .cvtss2si, .{ .Gy, .Wd }, no),
                .f2 => e(if (t) .cvttsd2si else .cvtsd2si, .{ .Gy, .Wq }, no),
            };
        },
        0x2e => switch (p) {
            .none => e(.ucomiss, .{ .Vx, .Wd }, no),
            .p66 => e(.ucomisd, .{ .Vx, .Wq }, no),
            else => .{},
        },
        0x2f => switch (p) {
            .none => e(.comiss, .{ .Vx, .Wd }, no),
            .p66 => e(.comisd, .{ .Vx, .Wq }, no),
            else => .{},
        },
        0x30 => e(.wrmsr, .{}, no),
        0x31 => e(.rdtsc, .{}, no),
        0x32 => e(.rdmsr, .{}, no),
        0x33 => e(.rdpmc, .{}, no),
        0x34 => e(.sysenter, .{}, no),
        0x35 => e(.sysexit, .{}, no),
        0x37 => e(.getsec, .{}, no),
        0x40...0x4f => .{ .op = .cmovcc, .a = .{ .Gv, .Ev, .none }, .x = b & 15 },
        0x50 => sse(p, .{ .movmskps, .movmskpd, .invalid, .invalid }, .{ .Gd, .Ux }),
        0x51 => ps_pd_ss_sd(p, .sqrtps, .sqrtpd, .sqrtss, .sqrtsd),
        0x52 => switch (p) {
            .none => e(.rsqrtps, .{ .Vx, .Wx }, no),
            .f3 => e(.rsqrtss, .{ .Vx, .Wd }, no),
            else => .{},
        },
        0x53 => switch (p) {
            .none => e(.rcpps, .{ .Vx, .Wx }, no),
            .f3 => e(.rcpss, .{ .Vx, .Wd }, no),
            else => .{},
        },
        0x54 => sse(p, .{ .andps, .andpd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x55 => sse(p, .{ .andnps, .andnpd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x56 => sse(p, .{ .orps, .orpd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x57 => sse(p, .{ .xorps, .xorpd, .invalid, .invalid }, .{ .Vx, .Wx }),
        0x58 => ps_pd_ss_sd(p, .addps, .addpd, .addss, .addsd),
        0x59 => ps_pd_ss_sd(p, .mulps, .mulpd, .mulss, .mulsd),
        0x5a => switch (p) {
            .none => e(.cvtps2pd, .{ .Vx, .Wq }, no),
            .p66 => e(.cvtpd2ps, .{ .Vx, .Wx }, no),
            .f3 => e(.cvtss2sd, .{ .Vx, .Wd }, no),
            .f2 => e(.cvtsd2ss, .{ .Vx, .Wq }, no),
        },
        0x5b => sse(p, .{ .cvtdq2ps, .cvtps2dq, .cvttps2dq, .invalid }, .{ .Vx, .Wx }),
        0x5c => ps_pd_ss_sd(p, .subps, .subpd, .subss, .subsd),
        0x5d => ps_pd_ss_sd(p, .minps, .minpd, .minss, .minsd),
        0x5e => ps_pd_ss_sd(p, .divps, .divpd, .divss, .divsd),
        0x5f => ps_pd_ss_sd(p, .maxps, .maxpd, .maxss, .maxsd),
        0x60, 0x61, 0x62 => switch (p) {
            .none => e(([_]Op{ .punpcklbw, .punpcklwd, .punpckldq })[b - 0x60], .{ .Pq, .Qd }, no),
            .p66 => e(([_]Op{ .punpcklbw, .punpcklwd, .punpckldq })[b - 0x60], .{ .Vx, .Wx }, no),
            else => .{},
        },
        0x63 => mmx(p, .packsswb),
        0x64 => mmx(p, .pcmpgtb),
        0x65 => mmx(p, .pcmpgtw),
        0x66 => mmx(p, .pcmpgtd),
        0x67 => mmx(p, .packuswb),
        0x68 => mmx(p, .punpckhbw),
        0x69 => mmx(p, .punpckhwd),
        0x6a => mmx(p, .punpckhdq),
        0x6b => mmx(p, .packssdw),
        0x6c => if (p == .p66) e(.punpcklqdq, .{ .Vx, .Wx }, no) else .{},
        0x6d => if (p == .p66) e(.punpckhqdq, .{ .Vx, .Wx }, no) else .{},
        0x6e => switch (p) {
            .none => e(.movd, .{ .Pq, .Ey }, no),
            .p66 => e(.movd, .{ .Vx, .Ey }, no),
            else => .{},
        },
        0x6f => switch (p) {
            .none => e(.movq, .{ .Pq, .Qq }, no),
            .p66 => e(.movdqa, .{ .Vx, .Wx }, no),
            .f3 => e(.movdqu, .{ .Vx, .Wx }, no),
            .f2 => .{},
        },
        0x70 => switch (p) {
            .none => e(.pshufw, .{ .Pq, .Qq, .Ib }, no),
            .p66 => e(.pshufd, .{ .Vx, .Wx, .Ib }, no),
            .f3 => e(.pshufhw, .{ .Vx, .Wx, .Ib }, no),
            .f2 => e(.pshuflw, .{ .Vx, .Wx, .Ib }, no),
        },
        0x71, 0x72, 0x73 => switch (p) {
            .none => grp(b - 0x71 + 0x12, .{ .Nq, .Ib }, no),
            .p66 => grp(b - 0x71 + 0x12, .{ .Ux, .Ib }, no),
            else => .{},
        },
        0x74 => mmx(p, .pcmpeqb),
        0x75 => mmx(p, .pcmpeqw),
        0x76 => mmx(p, .pcmpeqd),
        0x77 => if (p == .none) e(.emms, .{}, no) else .{},
        0x7c => sse(p, .{ .invalid, .haddpd, .invalid, .haddps }, .{ .Vx, .Wx }),
        0x7d => sse(p, .{ .invalid, .hsubpd, .invalid, .hsubps }, .{ .Vx, .Wx }),
        0x7e => switch (p) {
            .none => e(.movd, .{ .Ey, .Pq }, no),
            .p66 => e(.movd, .{ .Ey, .Vx }, no),
            .f3 => e(.movq, .{ .Vx, .Wq }, no),
            .f2 => .{},
        },
        0x7f => switch (p) {
            .none => e(.movq, .{ .Qq, .Pq }, no),
            .p66 => e(.movdqa, .{ .Wx, .Vx }, no),
            .f3 => e(.movdqu, .{ .Wx, .Vx }, no),
            .f2 => .{},
        },
        0x80...0x8f => .{ .op = .jcc, .a = .{ .Jz, .none, .none }, .f = .{ .f64 = true }, .x = b & 15 },
        0x90...0x9f => .{ .op = .setcc, .a = .{ .Eb, .none, .none }, .x = b & 15 },
        0xa0 => e(.push, .{.FS}, .{ .d64 = true }),
        0xa1 => e(.pop, .{.FS}, .{ .d64 = true }),
        0xa2 => e(.cpuid, .{}, no),
        0xa3 => e(.bt, .{ .Ev, .Gv }, no),
        0xa4 => e(.shld, .{ .Ev, .Gv, .Ib }, no),
        0xa5 => e(.shld, .{ .Ev, .Gv, .CL }, no),
        0xa8 => e(.push, .{.GS}, .{ .d64 = true }),
        0xa9 => e(.pop, .{.GS}, .{ .d64 = true }),
        0xaa => e(.rsm, .{}, no),
        0xab => e(.bts, .{ .Ev, .Gv }, lk),
        0xac => e(.shrd, .{ .Ev, .Gv, .Ib }, no),
        0xad => e(.shrd, .{ .Ev, .Gv, .CL }, no),
        0xae => if (p == .none or p == .p66) grp(15, .{}, .{ .modrm = true }) else .{},
        0xaf => e(.imul, .{ .Gv, .Ev }, no),
        0xb0 => e(.cmpxchg, .{ .Eb, .Gb }, lk),
        0xb1 => e(.cmpxchg, .{ .Ev, .Gv }, lk),
        0xb2 => e(.lss, .{ .Gv, .Mp }, no),
        0xb3 => e(.btr, .{ .Ev, .Gv }, lk),
        0xb4 => e(.lfs, .{ .Gv, .Mp }, no),
        0xb5 => e(.lgs, .{ .Gv, .Mp }, no),
        0xb6 => e(.movzx, .{ .Gv, .Eb }, no),
        0xb7 => e(.movzx, .{ .Gv, .Ew }, no),
        0xb8 => if (p == .f3) e(.popcnt, .{ .Gv, .Ev }, no) else .{},
        // UD1 and UD0 as capstone (and LLVM) have them, without the ModRM
        // the SDM gives them: they fault either way.
        0xb9 => e(.ud1, .{}, no),
        0xba => grp(8, .{ .Ev, .Ib }, no),
        0xbb => e(.btc, .{ .Ev, .Gv }, lk),
        0xbc => e(if (p == .f3) .tzcnt else .bsf, .{ .Gv, .Ev }, no),
        0xbd => e(if (p == .f3) .lzcnt else .bsr, .{ .Gv, .Ev }, no),
        0xbe => e(.movsx, .{ .Gv, .Eb }, no),
        0xbf => e(.movsx, .{ .Gv, .Ew }, no),
        0xc0 => e(.xadd, .{ .Eb, .Gb }, lk),
        0xc1 => e(.xadd, .{ .Ev, .Gv }, lk),
        0xc2 => switch (p) {
            .none => e(.cmpps, .{ .Vx, .Wx, .Ib }, no),
            .p66 => e(.cmppd, .{ .Vx, .Wx, .Ib }, no),
            .f3 => e(.cmpss, .{ .Vx, .Wd, .Ib }, no),
            .f2 => e(.cmpsd, .{ .Vx, .Wq, .Ib }, no),
        },
        0xc3 => if (p == .none) e(.movnti, .{ .My, .Gy }, no) else .{},
        0xc4 => switch (p) {
            .none => e(.pinsrw, .{ .Pq, .Edw, .Ib }, no),
            .p66 => e(.pinsrw, .{ .Vx, .Edw, .Ib }, no),
            else => .{},
        },
        0xc5 => switch (p) {
            .none => e(.pextrw, .{ .Gd, .Nq, .Ib }, no),
            .p66 => e(.pextrw, .{ .Gd, .Ux, .Ib }, no),
            else => .{},
        },
        0xc6 => sse(p, .{ .shufps, .shufpd, .invalid, .invalid }, .{ .Vx, .Wx, .Ib }),
        0xc7 => grp(9, .{}, .{ .modrm = true }),
        0xc8...0xcf => e(.bswap, .{.Zv}, no),
        0xd0 => sse(p, .{ .invalid, .addsubpd, .invalid, .addsubps }, .{ .Vx, .Wx }),
        0xd1 => mmx(p, .psrlw),
        0xd2 => mmx(p, .psrld),
        0xd3 => mmx(p, .psrlq),
        0xd4 => mmx(p, .paddq),
        0xd5 => mmx(p, .pmullw),
        0xd6 => switch (p) {
            .p66 => e(.movq, .{ .Wq, .Vx }, no),
            .f3 => e(.movq2dq, .{ .Vx, .Nq }, no),
            .f2 => e(.movdq2q, .{ .Pq, .Ux }, no),
            .none => .{},
        },
        0xd7 => switch (p) {
            .none => e(.pmovmskb, .{ .Gd, .Nq }, no),
            .p66 => e(.pmovmskb, .{ .Gd, .Ux }, no),
            else => .{},
        },
        0xd8 => mmx(p, .psubusb),
        0xd9 => mmx(p, .psubusw),
        0xda => mmx(p, .pminub),
        0xdb => mmx(p, .pand),
        0xdc => mmx(p, .paddusb),
        0xdd => mmx(p, .paddusw),
        0xde => mmx(p, .pmaxub),
        0xdf => mmx(p, .pandn),
        0xe0 => mmx(p, .pavgb),
        0xe1 => mmx(p, .psraw),
        0xe2 => mmx(p, .psrad),
        0xe3 => mmx(p, .pavgw),
        0xe4 => mmx(p, .pmulhuw),
        0xe5 => mmx(p, .pmulhw),
        0xe6 => switch (p) {
            .p66 => e(.cvttpd2dq, .{ .Vx, .Wx }, no),
            .f3 => e(.cvtdq2pd, .{ .Vx, .Wq }, no),
            .f2 => e(.cvtpd2dq, .{ .Vx, .Wx }, no),
            .none => .{},
        },
        0xe7 => switch (p) {
            .none => e(.movntq, .{ .Mq, .Pq }, no),
            .p66 => e(.movntdq, .{ .Mx, .Vx }, no),
            else => .{},
        },
        0xe8 => mmx(p, .psubsb),
        0xe9 => mmx(p, .psubsw),
        0xea => mmx(p, .pminsw),
        0xeb => mmx(p, .por),
        0xec => mmx(p, .paddsb),
        0xed => mmx(p, .paddsw),
        0xee => mmx(p, .pmaxsw),
        0xef => mmx(p, .pxor),
        0xf0 => if (p == .f2) e(.lddqu, .{ .Vx, .Mx }, no) else .{},
        0xf1 => mmx(p, .psllw),
        0xf2 => mmx(p, .pslld),
        0xf3 => mmx(p, .psllq),
        0xf4 => mmx(p, .pmuludq),
        0xf5 => mmx(p, .pmaddwd),
        0xf6 => mmx(p, .psadbw),
        0xf7 => switch (p) {
            .none => e(.maskmovq, .{ .Pq, .Nq }, no),
            .p66 => e(.maskmovdqu, .{ .Vx, .Ux }, no),
            else => .{},
        },
        0xf8 => mmx(p, .psubb),
        0xf9 => mmx(p, .psubw),
        0xfa => mmx(p, .psubd),
        0xfb => mmx(p, .psubq),
        0xfc => mmx(p, .paddb),
        0xfd => mmx(p, .paddw),
        0xfe => mmx(p, .paddd),
        0xff => e(.ud0, .{}, no),
        else => .{},
    };
}

/// 0F38: SSSE3's MMX/XMM pairs, SSE4.1's XMM forms, MOVBE and CRC32.
fn threeByte38(b: u8, p: Pfx) Entry {
    const ssse3 = [_]Op{ .pshufb, .phaddw, .phaddd, .phaddsw, .pmaddubsw, .phsubw, .phsubd, .phsubsw, .psignb, .psignw, .psignd, .pmulhrsw };
    switch (b) {
        0x00...0x0b, 0x1c, 0x1d, 0x1e => {
            const op = if (b < 0x0c) ssse3[b] else ([_]Op{ .pabsb, .pabsw, .pabsd })[b - 0x1c];
            return mmx(p, op);
        },
        0xf0, 0xf1 => return switch (p) {
            .none, .p66 => if (b == 0xf0) e(.movbe, .{ .Gv, .Mv }, no) else e(.movbe, .{ .Mv, .Gv }, no),
            .f2 => if (b == 0xf0) e(.crc32, .{ .Gy, .Eb }, no) else e(.crc32, .{ .Gy, .Ev }, no),
            .f3 => .{},
        },
        else => {},
    }
    if (p != .p66) return .{};
    const op: Op = switch (b) {
        0x10, 0x14, 0x15 => return e(([_]Op{ .pblendvb, .blendvps, .blendvpd })[if (b == 0x10) 0 else b - 0x13], .{ .Vx, .Wx, .X0 }, no),
        0x17 => .ptest,
        0x20 => .pmovsxbw,
        0x21 => .pmovsxbd,
        0x22 => .pmovsxbq,
        0x23 => .pmovsxwd,
        0x24 => .pmovsxwq,
        0x25 => .pmovsxdq,
        0x28 => .pmuldq,
        0x29 => .pcmpeqq,
        0x2a => .movntdqa,
        0x2b => .packusdw,
        0x30 => .pmovzxbw,
        0x31 => .pmovzxbd,
        0x32 => .pmovzxbq,
        0x33 => .pmovzxwd,
        0x34 => .pmovzxwq,
        0x35 => .pmovzxdq,
        0x37 => .pcmpgtq,
        0x38 => .pminsb,
        0x39 => .pminsd,
        0x3a => .pminuw,
        0x3b => .pminud,
        0x3c => .pmaxsb,
        0x3d => .pmaxsd,
        0x3e => .pmaxuw,
        0x3f => .pmaxud,
        0x40 => .pmulld,
        0x41 => .phminposuw,
        else => return .{},
    };
    return switch (b) {
        0x20, 0x23, 0x25, 0x30, 0x33, 0x35 => e(op, .{ .Vx, .Wq }, no),
        0x21, 0x24, 0x31, 0x34 => e(op, .{ .Vx, .Wd }, no),
        0x22, 0x32 => e(op, .{ .Vx, .Ww }, no),
        0x2a => e(op, .{ .Vx, .Mx }, no),
        else => e(op, .{ .Vx, .Wx }, no),
    };
}

/// 0F3A: SSSE3's PALIGNR and SSE4's immediate forms.
fn threeByte3a(b: u8, p: Pfx) Entry {
    if (b == 0x0f) return mmx3(p, .palignr);
    if (p != .p66) return .{};
    return switch (b) {
        0x08 => e(.roundps, .{ .Vx, .Wx, .Ib }, no),
        0x09 => e(.roundpd, .{ .Vx, .Wx, .Ib }, no),
        0x0a => e(.roundss, .{ .Vx, .Wd, .Ib }, no),
        0x0b => e(.roundsd, .{ .Vx, .Wq, .Ib }, no),
        0x0c => e(.blendps, .{ .Vx, .Wx, .Ib }, no),
        0x0d => e(.blendpd, .{ .Vx, .Wx, .Ib }, no),
        0x0e => e(.pblendw, .{ .Vx, .Wx, .Ib }, no),
        0x14 => e(.pextrb, .{ .Edb, .Vx, .Ib }, no),
        0x15 => e(.pextrw, .{ .Edw, .Vx, .Ib }, no),
        0x16 => e(.pextrd, .{ .Ey, .Vx, .Ib }, no), // pextrq with REX.W
        0x17 => e(.extractps, .{ .Ed, .Vx, .Ib }, no),
        0x20 => e(.pinsrb, .{ .Vx, .Edb, .Ib }, no),
        0x21 => e(.insertps, .{ .Vx, .Wd, .Ib }, no),
        0x22 => e(.pinsrd, .{ .Vx, .Ey, .Ib }, no), // pinsrq with REX.W
        0x40 => e(.dpps, .{ .Vx, .Wx, .Ib }, no),
        0x41 => e(.dppd, .{ .Vx, .Wx, .Ib }, no),
        0x42 => e(.mpsadbw, .{ .Vx, .Wx, .Ib }, no),
        0x60 => e(.pcmpestrm, .{ .Vx, .Wx, .Ib }, no),
        0x61 => e(.pcmpestri, .{ .Vx, .Wx, .Ib }, no),
        0x62 => e(.pcmpistrm, .{ .Vx, .Wx, .Ib }, no),
        0x63 => e(.pcmpistri, .{ .Vx, .Wx, .Ib }, no),
        else => .{},
    };
}

fn mmx3(p: Pfx, op: Op) Entry {
    return switch (p) {
        .none => e(op, .{ .Pq, .Qq, .Ib }, no),
        .p66 => e(op, .{ .Vx, .Wx, .Ib }, no),
        else => .{},
    };
}

const one_byte_table: [256]Entry = blk: {
    @setEvalBranchQuota(100_000);
    var t: [256]Entry = undefined;
    for (0..256) |i| t[i] = oneByte(i);
    break :blk t;
};

fn mapTable(comptime f: fn (u8, Pfx) Entry) [4][256]Entry {
    @setEvalBranchQuota(1_000_000);
    var t: [4][256]Entry = undefined;
    for (0..4) |p| for (0..256) |i| {
        t[p][i] = f(i, @enumFromInt(p));
    };
    return t;
}

const two_byte_table = mapTable(twoByte);
const map38_table = mapTable(threeByte38);
const map3a_table = mapTable(threeByte3a);

// -- Decoding -------------------------------------------------------------

/// Decode the instruction at the start of `code` in `mode`. `code` may be
/// shorter than the instruction (error.Truncated) or longer.
pub fn decode(mode: Mode, code: []const u8) Error!Insn {
    var d = Decoder{ .code = code, .i = .{ .mode = mode } };
    try d.run();
    d.i.len = @intCast(d.pos);
    return d.i;
}

const Decoder = struct {
    code: []const u8,
    pos: usize = 0,
    i: Insn,
    /// ModRM's fields with the REX bits: reg is ModRM.reg | REX.R << 3, rm
    /// ModRM.rm | REX.B << 3.
    mod: u2 = 0,
    reg: u4 = 0,
    rm: u4 = 0,
    mem: Mem = .{},

    fn byte(d: *Decoder) Error!u8 {
        if (d.pos >= 15) return error.TooLong;
        if (d.pos >= d.code.len) return error.Truncated;
        d.pos += 1;
        return d.code[d.pos - 1];
    }

    /// `n` bytes, little-endian, zero-extended.
    fn int(d: *Decoder, n: u8) Error!u64 {
        var v: u64 = 0;
        for (0..n) |k| v |= @as(u64, try d.byte()) << @intCast(8 * k);
        return v;
    }

    fn sint(d: *Decoder, n: u8) Error!i64 {
        const v = try d.int(n);
        const sh: u6 = @intCast(64 - 8 * @as(u32, n));
        return @as(i64, @bitCast(v << sh)) >> sh;
    }

    fn rexBit(d: *const Decoder, comptime n: u2) u4 {
        return @intCast((d.i.rex >> n) & 1);
    }

    fn run(d: *Decoder) Error!void {
        const i = &d.i;
        const m64 = i.mode == .m64;
        // Prefixes. A REX counts only right before the opcode.
        var b = try d.byte();
        while (true) : (b = try d.byte()) {
            switch (b) {
                0xf0 => i.lock = true,
                0xf2 => i.rep = .repne,
                0xf3 => i.rep = .rep,
                0x26 => i.seg = .es,
                0x2e => i.seg = .cs,
                0x36 => i.seg = .ss,
                0x3e => i.seg = .ds,
                0x64 => i.seg = .fs,
                0x65 => i.seg = .gs,
                0x66 => i.opsize = true,
                0x67 => i.adsize = true,
                0x40...0x4f => if (m64) {
                    i.rex = b;
                    continue;
                } else break,
                else => break,
            }
            i.rex = 0;
        }
        i.asize = switch (i.mode) {
            .m16 => if (i.adsize) 32 else 16,
            .m32 => if (i.adsize) 16 else 32,
            .m64 => if (i.adsize) 32 else 64,
        };
        // The mandatory prefix: the last of F2/F3, else 66.
        const pfx: Pfx = switch (i.rep) {
            .rep => .f3,
            .repne => .f2,
            .none => if (i.opsize) .p66 else .none,
        };

        var ent: Entry = undefined;
        var size66 = i.opsize;
        switch (b) {
            0x0f => {
                const b2 = try d.byte();
                switch (b2) {
                    0x38 => {
                        i.map = .x0f38;
                        i.opcode = try d.byte();
                        ent = map38_table[@intFromEnum(pfx)][i.opcode];
                    },
                    0x3a => {
                        i.map = .x0f3a;
                        i.opcode = try d.byte();
                        ent = map3a_table[@intFromEnum(pfx)][i.opcode];
                    },
                    else => {
                        i.map = .x0f;
                        i.opcode = b2;
                        ent = two_byte_table[@intFromEnum(pfx)][b2];
                    },
                }
                // A 66 that served as the mandatory prefix does not size.
                if (pfx == .p66 and isSse(ent)) size66 = false;
            },
            else => {
                i.opcode = b;
                ent = one_byte_table[b];
                switch (b) {
                    // VEX, and EVEX: in long mode always, else where LES,
                    // LDS and BOUND would have a register operand.
                    0xc4, 0xc5, 0x62 => if (m64 or (d.pos < d.code.len and d.code[d.pos] >= 0xc0)) return error.Invalid,
                    0x63 => if (m64) {
                        ent = e(.movsxd, .{ .Gv, .Ed }, no);
                    },
                    0x90 => if (i.rex & 1 != 0) {
                        ent = e(.xchg, .{ .Zv, .rAX }, no);
                    } else if (i.rep == .rep) {
                        ent = e(.pause, .{}, no);
                    },
                    else => {},
                }
            },
        }
        if (ent.op == .invalid and !ent.f.grp) return error.Invalid;

        // ModRM, SIB and the displacement come before any immediate.
        var need_modrm = ent.f.modrm or ent.f.grp;
        for (ent.a) |s| need_modrm = need_modrm or s.modrm();
        if (need_modrm) {
            const m = try d.byte();
            i.modrm = m;
            d.mod = @intCast(m >> 6);
            d.reg = @intCast(((m >> 3) & 7) | (@as(u8, d.rexBit(2)) << 3));
            d.rm = @intCast((m & 7) | (@as(u8, d.rexBit(0)) << 3));
            // MOV to and from CRn/DRn take rm as a register whatever mod.
            if (d.mod != 3 and ent.a[0] != .Rc and ent.a[1] != .Rc) try d.address(m);
        }
        if (ent.f.grp) ent = try d.resolve(ent, pfx);
        if (ent.op == .invalid) return error.Invalid;
        const f = ent.f;
        if (f.i64 and m64) return error.Invalid;
        if (f.o64 and !m64) return error.Invalid;
        if (f.reg and d.mod != 3) return error.Invalid;
        if (f.mem and d.mod == 3) return error.Invalid;
        if (i.opcode == 0x8e and i.map == .one and d.reg & 7 == 1) return error.Invalid;
        if (i.lock and (!f.lock or i.modrm == null or d.mod == 3)) return error.Invalid;

        i.op = ent.op;
        if (i.rexW()) switch (i.op) {
            .pextrd => i.op = .pextrq,
            .pinsrd => i.op = .pinsrq,
            else => {},
        };
        if (i.op == .jcc or i.op == .setcc or i.op == .cmovcc or i.op == .fcmovcc) i.cond = @intCast(ent.x & 15);
        i.osize = switch (i.mode) {
            .m16 => if (size66) 32 else 16,
            .m32 => if (size66) 16 else 32,
            .m64 => if (i.rexW() or f.f64) 64 else if (size66) 16 else if (f.d64) 64 else 32,
        };
        for (ent.a) |s| {
            if (s == .none) break;
            i.ops[i.nops] = try d.operand(s);
            i.nops += 1;
        }
    }

    /// Decode a memory ModRM (mod != 3) into `d.mem`.
    fn address(d: *Decoder, m: u8) Error!void {
        const i = &d.i;
        var mem = Mem{};
        const rm3: u3 = @intCast(m & 7);
        if (i.asize == 16) {
            const bases = [8]?Reg{ .bx, .bx, .bp, .bp, .si, .di, .bp, .bx };
            const indexes = [8]?Reg{ .si, .di, .si, .di, null, null, null, null };
            mem.base = bases[rm3];
            mem.index = indexes[rm3];
            switch (d.mod) {
                0 => if (rm3 == 6) {
                    mem.base = null;
                    mem.disp = try d.sint(2);
                },
                1 => mem.disp = try d.sint(1),
                2 => mem.disp = try d.sint(2),
                3 => unreachable,
            }
            if (mem.base == .bp) mem.seg = .ss;
        } else {
            const w: u8 = i.asize;
            var base_is_disp = false;
            if (rm3 == 4) {
                const sib = try d.byte();
                mem.scale = @as(u8, 1) << @intCast(sib >> 6);
                const idx: u4 = @intCast(((sib >> 3) & 7) | (@as(u8, d.rexBit(1)) << 3));
                if (idx != 4) mem.index = Reg.gpr(w, idx, true) else mem.sib_no_index = true;
                if (sib & 7 == 5 and d.mod == 0) {
                    base_is_disp = true;
                } else {
                    mem.base = Reg.gpr(w, @intCast((sib & 7) | (@as(u8, d.rexBit(0)) << 3)), true);
                }
            } else if (rm3 == 5 and d.mod == 0) {
                base_is_disp = true;
                if (i.mode == .m64) mem.base = if (w == 64) .rip else .eip;
            } else {
                mem.base = Reg.gpr(w, d.rm, true);
            }
            switch (d.mod) {
                0 => if (base_is_disp) {
                    mem.disp = try d.sint(4);
                },
                1 => mem.disp = try d.sint(1),
                2 => mem.disp = try d.sint(4),
                3 => unreachable,
            }
            if (mem.base) |r| switch (r) {
                .esp, .ebp, .rsp, .rbp => mem.seg = .ss,
                else => {},
            };
        }
        if (i.seg) |s| mem.seg = s;
        d.mem = mem;
    }

    /// The entry a group's ModRM selects.
    fn resolve(d: *Decoder, ent: Entry, pfx: Pfx) Error!Entry {
        const i = &d.i;
        const reg: u3 = @truncate(d.reg);
        const mod = d.mod;
        const rm: u3 = @truncate(d.rm);
        return switch (ent.x) {
            1, 2, 3, 4, 5, 10, 11 => group(ent.x, i.opcode, reg, ent),
            30 => x87(i.opcode, i.modrm.?),
            6 => switch (reg) { // 0F 00
                0 => e(.sldt, .{.Rv}, no),
                1 => e(.str, .{.Rv}, no),
                2 => e(.lldt, .{.Ew}, no),
                3 => e(.ltr, .{.Ew}, no),
                4 => e(.verr, .{.Ew}, no),
                5 => e(.verw, .{.Ew}, no),
                else => .{},
            },
            7 => if (mod != 3) switch (reg) { // 0F 01
                0 => e(.sgdt, .{.Ms}, no),
                1 => e(.sidt, .{.Ms}, no),
                2 => e(.lgdt, .{.Ms}, no),
                3 => e(.lidt, .{.Ms}, no),
                4 => e(.smsw, .{.Ew}, no),
                6 => e(.lmsw, .{.Ew}, no),
                7 => e(.invlpg, .{.Mb}, no),
                else => .{},
            } else switch (reg) {
                1 => switch (rm) {
                    0 => e(.monitor, .{}, no),
                    1 => e(.mwait, .{}, no),
                    else => .{},
                },
                2 => switch (rm) {
                    0 => e(.xgetbv, .{}, no),
                    1 => e(.xsetbv, .{}, no),
                    else => .{},
                },
                4 => e(.smsw, .{.Rv}, no),
                6 => e(.lmsw, .{.Ew}, no),
                7 => switch (rm) {
                    0 => e(.swapgs, .{}, .{ .o64 = true }),
                    1 => e(.rdtscp, .{}, no),
                    else => .{},
                },
                else => .{},
            },
            8 => if (reg >= 4) e(([_]Op{ .bt, .bts, .btr, .btc })[reg - 4], .{ .Ev, .Ib }, if (reg == 4) no else lk) else .{},
            9 => switch (reg) { // 0F C7
                1 => if (mod == 3) .{} else if (i.rexW()) e(.cmpxchg16b, .{.Mx}, lk) else e(.cmpxchg8b, .{.Mq}, lk),
                6 => if (mod == 3) e(.rdrand, .{.Rv}, no) else .{},
                7 => if (mod == 3) e(.rdseed, .{.Rv}, no) else .{},
                else => .{},
            },
            12 => if (mod == 3)
                e(if (i.opcode == 0x12) .movhlps else .movlhps, .{ .Vx, .Ux }, no)
            else
                e(if (i.opcode == 0x12) .movlps else .movhps, .{ .Vx, .Mq }, no),
            13 => if (mod == 3) e(.nop, .{.Ev}, no) else switch (reg) { // 0F 0D: AMD's prefetches; the rest NOPs
                0 => e(.prefetch, .{.Mb}, no),
                1 => e(.prefetchw, .{.Mb}, no),
                2 => e(.prefetchwt1, .{.Mb}, no),
                else => e(.nop, .{.Ev}, no),
            },
            15 => if (mod != 3) switch (reg) { // 0F AE
                0 => if (pfx == .none) e(if (i.rexW()) .fxsave64 else .fxsave, .{.Mfx}, no) else .{},
                1 => if (pfx == .none) e(if (i.rexW()) .fxrstor64 else .fxrstor, .{.Mfx}, no) else .{},
                2 => if (pfx == .none) e(.ldmxcsr, .{.Md}, no) else .{},
                3 => if (pfx == .none) e(.stmxcsr, .{.Md}, no) else .{},
                7 => if (pfx == .none) e(.clflush, .{.Mb}, no) else .{},
                else => .{},
            } else if (pfx != .none) .{} else switch (reg) {
                5 => e(.lfence, .{}, no),
                6 => e(.mfence, .{}, no),
                7 => e(.sfence, .{}, no),
                else => .{},
            },
            16 => if (mod == 3) e(.nop, .{.Ev}, no) else if (reg < 4) // 0F 18
                e(([_]Op{ .prefetchnta, .prefetcht0, .prefetcht1, .prefetcht2 })[reg], .{.Mb}, no)
            else
                e(.nop, .{.Ev}, no),
            17 => if (i.modrm.? == 0xfa) e(.endbr64, .{}, no) else if (i.modrm.? == 0xfb) e(.endbr32, .{}, no) else e(.nop, .{.Ev}, no),
            0x12, 0x13, 0x14 => { // 0F 71-73: shifts by an immediate
                const ops: [8]Op = switch (ent.x) {
                    0x12 => .{ .invalid, .invalid, .psrlw, .invalid, .psraw, .invalid, .psllw, .invalid },
                    0x13 => .{ .invalid, .invalid, .psrld, .invalid, .psrad, .invalid, .pslld, .invalid },
                    else => .{ .invalid, .invalid, .psrlq, .psrldq, .invalid, .invalid, .psllq, .pslldq },
                };
                var r = ent;
                r.f.grp = false;
                r.op = ops[reg];
                // PSRLDQ and PSLLDQ are 66-only.
                if ((reg == 3 or reg == 7) and pfx != .p66) r.op = .invalid;
                return r;
            },
            else => unreachable,
        };
    }

    fn reg8(d: *const Decoder, n: u4) Reg {
        return Reg.gpr(8, n, d.i.rex != 0);
    }

    fn memOp(d: *const Decoder, size: MemSize) Error!Operand {
        if (d.mod == 3) return error.Invalid;
        var m = d.mem;
        m.size = size;
        return .{ .mem = m };
    }

    /// rm as a register of `bits`, or memory of `size`.
    fn rmOp(d: *const Decoder, bits: u8, size: MemSize) Error!Operand {
        if (d.mod == 3) return .{ .reg = if (bits == 8) d.reg8(d.rm) else Reg.gpr(bits, d.rm, true) };
        return d.memOp(size);
    }

    fn imm(d: *Decoder, enc: u8, size: u8) Error!Operand {
        const raw = try d.int(enc);
        var v = raw;
        if (enc < size and enc > 0) {
            const sh: u6 = @intCast(64 - 8 * @as(u32, enc));
            v = @bitCast(@as(i64, @bitCast(raw << sh)) >> sh);
        }
        if (size < 8) v &= (@as(u64, 1) << @intCast(8 * @as(u32, size))) - 1;
        return .{ .imm = .{ .value = v, .size = size, .enc = enc } };
    }

    fn operand(d: *Decoder, s: Spec) Error!Operand {
        const i = &d.i;
        const os = i.osize;
        const ybits: u8 = if (i.rexW()) 64 else 32;
        return switch (s) {
            .none => .none,
            .Eb => d.rmOp(8, .byte),
            .Ew => d.rmOp(16, .word),
            .Ed => d.rmOp(32, .dword),
            .Eq => d.rmOp(64, .qword),
            .Ev => d.rmOp(os, sizeOf(os)),
            .Ey => d.rmOp(ybits, sizeOf(ybits)),
            .Gb => .{ .reg = d.reg8(d.reg) },
            .Gw => .{ .reg = Reg.gpr(16, d.reg, true) },
            .Gd => .{ .reg = Reg.gpr(32, d.reg, true) },
            .Gv => .{ .reg = Reg.gpr(os, d.reg, true) },
            .Gy => .{ .reg = Reg.gpr(ybits, d.reg, true) },
            .Rv => if (d.mod == 3) .{ .reg = Reg.gpr(os, d.rm, true) } else d.memOp(.word),
            .Rz => if (d.mod == 3) .{ .reg = Reg.gpr(@min(os, 32), d.rm, true) } else d.memOp(.word),
            .Rw => .{ .reg = Reg.gpr(16, d.rm, true) },
            .Ry => if (d.mod == 3) .{ .reg = Reg.gpr(ybits, d.rm, true) } else error.Invalid,
            // MOV to and from CRn/DRn ignore mod: rm is a register.
            .Rc => .{ .reg = Reg.gpr(if (i.mode == .m64) 64 else 32, d.rm, true) },
            .M => d.memOp(.none),
            .Ma => d.memOp(if (os == 16) .dword else .qword),
            .Mb => d.memOp(.byte),
            .Mw => d.memOp(.word),
            .Md => d.memOp(.dword),
            .Mq => d.memOp(.qword),
            .Mt => d.memOp(.tbyte),
            .Mbcd => d.memOp(.bcd),
            .Edb => if (d.mod == 3) .{ .reg = Reg.gpr(32, d.rm, true) } else d.memOp(.byte),
            .Edw => if (d.mod == 3) .{ .reg = Reg.gpr(32, d.rm, true) } else d.memOp(.word),
            .Mx => d.memOp(.xmmword),
            .Mp => d.memOp(.far),
            .Ms => d.memOp(.desc),
            .Mv => d.memOp(sizeOf(os)),
            .My => d.memOp(sizeOf(ybits)),
            .Menv => d.memOp(.env),
            .Mfp => d.memOp(.fpstate),
            .Mfx => d.memOp(.fx),
            .Sw => if (d.reg & 7 < 6) .{ .reg = Reg.es.at(d.reg & 7) } else error.Invalid,
            .Cd => blk: {
                // CR1, CR5-7 and CR9-15 are #UD; CR8 only in long mode.
                const n = d.reg;
                if (n == 1 or (n >= 5 and n <= 7) or n > 8 or (n == 8 and i.mode != .m64)) return error.Invalid;
                break :blk .{ .reg = Reg.cr0.at(n) };
            },
            .Dd => if (d.reg > 7) error.Invalid else .{ .reg = Reg.dr0.at(d.reg) },
            .Ib => d.imm(1, 1),
            .Ibs => d.imm(1, os / 8),
            .Iw => d.imm(2, 2),
            .Iz => d.imm(if (os == 16) 2 else 4, os / 8),
            .Iv => d.imm(os / 8, os / 8),
            .I1 => .{ .imm = .{ .value = 1, .size = 1, .enc = 0 } },
            .Jb => .{ .rel = try d.sint(1) },
            .Jz => .{ .rel = try d.sint(if (os == 16) 2 else 4) },
            .Ap => blk: {
                const off: u32 = @intCast(try d.int(if (os == 16) 2 else 4));
                break :blk .{ .far = .{ .seg = @intCast(try d.int(2)), .off = off } };
            },
            .Ob, .Ov => .{ .mem = .{
                .seg = i.seg orelse .ds,
                .disp = @bitCast(try d.int(i.asize / 8)),
                .size = if (s == .Ob) .byte else sizeOf(os),
            } },
            .Zb => .{ .reg = d.reg8(@intCast((i.opcode & 7) | (@as(u8, d.rexBit(0)) << 3))) },
            .Zv => .{ .reg = Reg.gpr(os, @intCast((i.opcode & 7) | (@as(u8, d.rexBit(0)) << 3)), true) },
            .AL => .{ .reg = .al },
            .AX => .{ .reg = .ax },
            .CL => .{ .reg = .cl },
            .DX => .{ .reg = .dx },
            .rAX => .{ .reg = Reg.gpr(os, 0, true) },
            .eAX => .{ .reg = if (os == 16) .ax else .eax },
            .Xb, .Xv, .Xz => .{ .mem = .{
                .seg = i.seg orelse .ds,
                .base = Reg.gpr(i.asize, 6, true),
                .size = stringSize(s, os),
            } },
            .Yb, .Yv, .Yz => .{ .mem = .{
                .seg = .es,
                .base = Reg.gpr(i.asize, 7, true),
                .size = stringSize(s, os),
            } },
            .ES => .{ .reg = .es },
            .CS => .{ .reg = .cs },
            .SS => .{ .reg = .ss },
            .DS => .{ .reg = .ds },
            .FS => .{ .reg = .fs },
            .GS => .{ .reg = .gs },
            .ST0 => .{ .reg = .st0 },
            .STi => .{ .reg = Reg.st0.at(d.rm & 7) },
            .Pq => .{ .reg = Reg.mm0.at(d.reg & 7) },
            .Nq => if (d.mod == 3) .{ .reg = Reg.mm0.at(d.rm & 7) } else error.Invalid,
            .Qq => if (d.mod == 3) .{ .reg = Reg.mm0.at(d.rm & 7) } else d.memOp(.qword),
            .Qd => if (d.mod == 3) .{ .reg = Reg.mm0.at(d.rm & 7) } else d.memOp(.dword),
            .Vx => .{ .reg = Reg.xmm0.at(d.reg) },
            .Ux => if (d.mod == 3) .{ .reg = Reg.xmm0.at(d.rm) } else error.Invalid,
            .Wx => if (d.mod == 3) .{ .reg = Reg.xmm0.at(d.rm) } else d.memOp(.xmmword),
            .Wq => if (d.mod == 3) .{ .reg = Reg.xmm0.at(d.rm) } else d.memOp(.qword),
            .Wd => if (d.mod == 3) .{ .reg = Reg.xmm0.at(d.rm) } else d.memOp(.dword),
            .Ww => if (d.mod == 3) .{ .reg = Reg.xmm0.at(d.rm) } else d.memOp(.word),
            .X0 => .{ .reg = .xmm0 },
        };
    }
};

/// A string operand's size: z (INS and OUTS) stops at 32 bits.
fn stringSize(s: Spec, os: u8) MemSize {
    return switch (s) {
        .Xb, .Yb => .byte,
        .Xz, .Yz => if (os == 16) .word else .dword,
        else => sizeOf(os),
    };
}

fn sizeOf(bits: u8) MemSize {
    return switch (bits) {
        8 => .byte,
        16 => .word,
        32 => .dword,
        else => .qword,
    };
}

/// Whether an entry of the 0F maps is an SSE/MMX one, whose 66 is a
/// mandatory prefix rather than an operand size.
fn isSse(ent: Entry) bool {
    for (ent.a) |s| switch (s) {
        .Vx, .Ux, .Wx, .Wq, .Wd, .Ww, .Pq, .Nq, .Qq, .Qd => return true,
        else => {},
    };
    return false;
}

/// The x87 escapes D8-DF.
fn x87(opcode: u8, modrm: u8) Entry {
    const reg: u3 = @intCast((modrm >> 3) & 7);
    const esc = opcode - 0xd8;
    if (modrm < 0xc0) {
        const arith = [8]Op{ .fadd, .fmul, .fcom, .fcomp, .fsub, .fsubr, .fdiv, .fdivr };
        const iarith = [8]Op{ .fiadd, .fimul, .ficom, .ficomp, .fisub, .fisubr, .fidiv, .fidivr };
        return switch (esc) {
            0 => e(arith[reg], .{.Md}, no),
            1 => switch (reg) {
                0 => e(.fld, .{.Md}, no),
                2 => e(.fst, .{.Md}, no),
                3 => e(.fstp, .{.Md}, no),
                4 => e(.fldenv, .{.Menv}, no),
                5 => e(.fldcw, .{.Mw}, no),
                6 => e(.fnstenv, .{.Menv}, no),
                7 => e(.fnstcw, .{.Mw}, no),
                else => .{},
            },
            2 => e(iarith[reg], .{.Md}, no),
            3 => switch (reg) {
                0 => e(.fild, .{.Md}, no),
                1 => e(.fisttp, .{.Md}, no),
                2 => e(.fist, .{.Md}, no),
                3 => e(.fistp, .{.Md}, no),
                5 => e(.fld, .{.Mt}, no),
                7 => e(.fstp, .{.Mt}, no),
                else => .{},
            },
            4 => e(arith[reg], .{.Mq}, no),
            5 => switch (reg) {
                0 => e(.fld, .{.Mq}, no),
                1 => e(.fisttp, .{.Mq}, no),
                2 => e(.fst, .{.Mq}, no),
                3 => e(.fstp, .{.Mq}, no),
                4 => e(.frstor, .{.Mfp}, no),
                6 => e(.fnsave, .{.Mfp}, no),
                7 => e(.fnstsw, .{.Mw}, no),
                else => .{},
            },
            6 => e(iarith[reg], .{.Mw}, no),
            7 => switch (reg) {
                0 => e(.fild, .{.Mw}, no),
                1 => e(.fisttp, .{.Mw}, no),
                2 => e(.fist, .{.Mw}, no),
                3 => e(.fistp, .{.Mw}, no),
                4 => e(.fbld, .{.Mbcd}, no),
                5 => e(.fild, .{.Mq}, no),
                6 => e(.fbstp, .{.Mbcd}, no),
                7 => e(.fistp, .{.Mq}, no),
            },
            else => unreachable,
        };
    }
    const r = modrm & 7;
    return switch (esc) {
        0 => e(([8]Op{ .fadd, .fmul, .fcom, .fcomp, .fsub, .fsubr, .fdiv, .fdivr })[reg], .{ .ST0, .STi }, no),
        1 => switch (reg) {
            0 => e(.fld, .{.STi}, no),
            1 => e(.fxch, .{.STi}, no),
            2 => if (r == 0) e(.fnop, .{}, no) else .{},
            // FSTP1, the undocumented alias, as capstone and QEMU have it.
            3 => e(.fstp, .{ .STi, .ST0 }, no),
            4 => switch (r) {
                0 => e(.fchs, .{}, no),
                1 => e(.fabs, .{}, no),
                4 => e(.ftst, .{}, no),
                5 => e(.fxam, .{}, no),
                else => .{},
            },
            5 => e(([8]Op{ .fld1, .fldl2t, .fldl2e, .fldpi, .fldlg2, .fldln2, .fldz, .invalid })[r], .{}, no),
            6 => e(([8]Op{ .f2xm1, .fyl2x, .fptan, .fpatan, .fxtract, .fprem1, .fdecstp, .fincstp })[r], .{}, no),
            7 => e(([8]Op{ .fprem, .fyl2xp1, .fsqrt, .fsincos, .frndint, .fscale, .fsin, .fcos })[r], .{}, no),
        },
        2 => switch (reg) {
            0...3 => .{ .op = .fcmovcc, .a = .{ .ST0, .STi, .none }, .x = reg },
            5 => if (r == 1) e(.fucompp, .{}, no) else .{},
            else => .{},
        },
        3 => switch (reg) {
            0...3 => .{ .op = .fcmovcc, .a = .{ .ST0, .STi, .none }, .x = @as(u8, reg) + 4 },
            4 => switch (r) {
                // The 8087's and 287's controls, NOPs since.
                0 => e(.feni, .{}, no),
                1 => e(.fdisi, .{}, no),
                2 => e(.fnclex, .{}, no),
                3 => e(.fninit, .{}, no),
                4 => e(.fsetpm, .{}, no),
                else => .{},
            },
            5 => e(.fucomi, .{ .ST0, .STi }, no),
            6 => e(.fcomi, .{ .ST0, .STi }, no),
            else => .{},
        },
        4 => switch (reg) {
            0 => e(.fadd, .{ .STi, .ST0 }, no),
            1 => e(.fmul, .{ .STi, .ST0 }, no),
            4 => e(.fsubr, .{ .STi, .ST0 }, no),
            5 => e(.fsub, .{ .STi, .ST0 }, no),
            6 => e(.fdivr, .{ .STi, .ST0 }, no),
            7 => e(.fdiv, .{ .STi, .ST0 }, no),
            else => .{},
        },
        5 => switch (reg) {
            0 => e(.ffree, .{.STi}, no),
            2 => e(.fst, .{.STi}, no),
            3 => e(.fstp, .{.STi}, no),
            4 => e(.fucom, .{.STi}, no),
            5 => e(.fucomp, .{.STi}, no),
            else => .{},
        },
        6 => switch (reg) {
            0 => e(.faddp, .{ .STi, .ST0 }, no),
            1 => e(.fmulp, .{ .STi, .ST0 }, no),
            3 => if (r == 1) e(.fcompp, .{}, no) else .{},
            4 => e(.fsubrp, .{ .STi, .ST0 }, no),
            5 => e(.fsubp, .{ .STi, .ST0 }, no),
            6 => e(.fdivrp, .{ .STi, .ST0 }, no),
            7 => e(.fdivp, .{ .STi, .ST0 }, no),
            else => .{},
        },
        7 => switch (reg) {
            0 => e(.ffreep, .{.STi}, no),
            4 => if (r == 0) e(.fnstsw, .{.AX}, no) else .{},
            5 => e(.fucomip, .{ .ST0, .STi }, no),
            6 => e(.fcomip, .{ .ST0, .STi }, no),
            else => .{},
        },
        else => unreachable,
    };
}

// -- Tests ----------------------------------------------------------------

const testing = std.testing;

fn d64(code: []const u8) !Insn {
    return decode(.m64, code);
}

test "lengths across the maps" {
    const cases = [_]struct { m: Mode, code: []const u8, len: u8 }{
        .{ .m = .m64, .code = &.{0x90}, .len = 1 },
        .{ .m = .m64, .code = &.{ 0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8 }, .len = 10 }, // movabs rax, imm64
        .{ .m = .m64, .code = &.{ 0xa1, 1, 2, 3, 4, 5, 6, 7, 8 }, .len = 9 }, // moffs64
        .{ .m = .m64, .code = &.{ 0x67, 0xa1, 1, 2, 3, 4 }, .len = 6 }, // moffs32
        .{ .m = .m32, .code = &.{ 0x66, 0x05, 1, 2 }, .len = 4 }, // add ax, imm16
        .{ .m = .m16, .code = &.{ 0x66, 0x05, 1, 2, 3, 4 }, .len = 6 }, // add eax, imm32
        .{ .m = .m64, .code = &.{ 0x48, 0x05, 1, 2, 3, 4 }, .len = 6 }, // add rax, imm32
        .{ .m = .m64, .code = &.{ 0x81, 0x84, 0x88, 1, 2, 3, 4, 5, 6, 7, 8 }, .len = 11 }, // SIB, disp32, imm32
        .{ .m = .m64, .code = &.{ 0x0f, 0x84, 0, 0, 0, 0 }, .len = 6 },
        .{ .m = .m64, .code = &.{ 0x66, 0x0f, 0x84, 0, 0, 0, 0 }, .len = 7 }, // 66 ignored: rel32
        .{ .m = .m32, .code = &.{ 0x66, 0x0f, 0x84, 0, 0 }, .len = 5 }, // rel16
        .{ .m = .m64, .code = &.{ 0xc8, 1, 2, 3 }, .len = 4 }, // enter
        .{ .m = .m64, .code = &.{ 0x66, 0x0f, 0x3a, 0x0f, 0xc1, 8 }, .len = 6 }, // palignr
        .{ .m = .m64, .code = &.{ 0xdd, 0x04, 0x24 }, .len = 3 }, // fld qword [rsp]
        .{ .m = .m64, .code = &.{ 0xf3, 0x0f, 0x10, 0x05, 0, 0, 0, 0 }, .len = 8 }, // movss, RIP
        .{ .m = .m16, .code = &.{ 0x8b, 0x86, 1, 2 }, .len = 4 }, // [bp + disp16]
        .{ .m = .m16, .code = &.{ 0x67, 0x8b, 0x04, 0x24 }, .len = 4 }, // 32-bit addressing, SIB
        .{ .m = .m32, .code = &.{ 0x9a, 1, 2, 3, 4, 5, 6 }, .len = 7 }, // call ptr16:32
    };
    for (cases) |c| {
        const i = try decode(c.m, c.code);
        try testing.expectEqual(c.len, i.len);
    }
}

test "prefixes: the last segment and F2/F3 win, REX only before the opcode" {
    // 2E 3E: DS.
    var i = try d64(&.{ 0x2e, 0x3e, 0x8b, 0x00 });
    try testing.expectEqual(Reg.ds, i.seg.?);
    try testing.expectEqual(Reg.ds, i.ops[1].mem.seg);
    // F2 F3 A4: rep movsb.
    i = try d64(&.{ 0xf2, 0xf3, 0xa4 });
    try testing.expectEqual(Op.movs, i.op);
    try testing.expectEqual(Rep.rep, i.rep);
    // REX then 66: the REX is ignored, so ax not r8w.
    i = try d64(&.{ 0x41, 0x66, 0x01, 0xc0 });
    try testing.expectEqual(@as(u8, 0), i.rex);
    try testing.expectEqual(Reg.ax, i.ops[0].reg);
    // Two REX: the last.
    i = try d64(&.{ 0x48, 0x41, 0x01, 0xc0 });
    try testing.expectEqual(Reg.r8d, i.ops[0].reg);
    // REX.W beats 66.
    i = try d64(&.{ 0x66, 0x48, 0x01, 0xc0 });
    try testing.expectEqual(@as(u8, 64), i.osize);
    // A REX makes 4-7 spl-dil; without one they are ah-bh.
    i = try d64(&.{ 0x40, 0x88, 0xe0 });
    try testing.expectEqual(Reg.spl, i.ops[1].reg);
    i = try d64(&.{ 0x88, 0xe0 });
    try testing.expectEqual(Reg.ah, i.ops[1].reg);
    // A mandatory 66 sizes nothing; F3 beats 66.
    i = try d64(&.{ 0x66, 0x0f, 0x6e, 0xc0 });
    try testing.expectEqual(Op.movd, i.op);
    try testing.expectEqual(Reg.xmm0, i.ops[0].reg);
    try testing.expectEqual(Reg.eax, i.ops[1].reg);
    i = try d64(&.{ 0x66, 0xf3, 0x0f, 0x58, 0xc0 });
    try testing.expectEqual(Op.addss, i.op);
    // Near branches are 64-bit in long mode; push defaults to 64, 66 makes 16.
    i = try d64(&.{ 0xe8, 0, 0, 0, 0 });
    try testing.expectEqual(@as(u8, 64), i.osize);
    i = try d64(&.{ 0x66, 0x50 });
    try testing.expectEqual(Reg.ax, i.ops[0].reg);
    i = try d64(&.{0x50});
    try testing.expectEqual(Reg.rax, i.ops[0].reg);
    // The conditions.
    i = try d64(&.{ 0x0f, 0x4f, 0xc1 });
    try testing.expectEqual(Op.cmovcc, i.op);
    try testing.expectEqual(@as(u4, 15), i.cond);
}

test "ModRM, SIB and RIP-relative addresses" {
    // [rax + rcx*4 + 0x10]
    var m = (try d64(&.{ 0x8b, 0x4c, 0x88, 0x10 })).ops[1].mem;
    try testing.expectEqual(Reg.rax, m.base.?);
    try testing.expectEqual(Reg.rcx, m.index.?);
    try testing.expectEqual(@as(u8, 4), m.scale);
    try testing.expectEqual(@as(i64, 0x10), m.disp);
    // [rip - 1]
    m = (try d64(&.{ 0x8b, 0x05, 0xff, 0xff, 0xff, 0xff })).ops[1].mem;
    try testing.expectEqual(Reg.rip, m.base.?);
    try testing.expectEqual(@as(i64, -1), m.disp);
    // With 67, [eip + d].
    m = (try d64(&.{ 0x67, 0x8b, 0x05, 0, 0, 0, 0 })).ops[1].mem;
    try testing.expectEqual(Reg.eip, m.base.?);
    // In 32-bit code the same ModRM is an absolute disp32.
    m = (try decode(.m32, &.{ 0x8b, 0x05, 0x78, 0x56, 0x34, 0x12 })).ops[1].mem;
    try testing.expect(m.base == null);
    try testing.expectEqual(@as(i64, 0x12345678), m.disp);
    // SIB with no base: [disp32 + index*8]; with no index: riz.
    m = (try d64(&.{ 0x8b, 0x04, 0xcd, 0, 1, 0, 0 })).ops[1].mem;
    try testing.expect(m.base == null);
    try testing.expectEqual(Reg.rcx, m.index.?);
    try testing.expectEqual(@as(i64, 0x100), m.disp);
    m = (try d64(&.{ 0x8b, 0x04, 0x60 })).ops[1].mem;
    try testing.expect(m.index == null and m.sib_no_index);
    // REX.X makes index 4 r12; REX.B makes base 5 with mod 0 r13 + disp8? No:
    // mod 0 base 5 is still disp32 (REX.B does not change it).
    m = (try d64(&.{ 0x4a, 0x8b, 0x04, 0x20 })).ops[1].mem;
    try testing.expectEqual(Reg.r12, m.index.?);
    m = (try d64(&.{ 0x41, 0x8b, 0x04, 0x25, 0, 0, 0, 0 })).ops[1].mem;
    try testing.expect(m.base == null);
    m = (try d64(&.{ 0x41, 0x8b, 0x45, 0x08 })).ops[1].mem;
    try testing.expectEqual(Reg.r13, m.base.?);
    // A BP or SP base defaults to SS.
    m = (try decode(.m32, &.{ 0x8b, 0x45, 0x08 })).ops[1].mem;
    try testing.expectEqual(Reg.ss, m.seg);
    // String operands: DS:rSI (overridable) and ES:rDI.
    const s = try d64(&.{ 0x64, 0xa5 });
    try testing.expectEqual(Reg.es, s.ops[0].mem.seg);
    try testing.expectEqual(Reg.fs, s.ops[1].mem.seg);
    try testing.expectEqual(Reg.rsi, s.ops[1].mem.base.?);
}

test "16-bit addressing" {
    const bases = [8]?Reg{ .bx, .bx, .bp, .bp, .si, .di, .bp, .bx };
    const indexes = [8]?Reg{ .si, .di, .si, .di, null, null, null, null };
    for (0..8) |rm| {
        const i = try decode(.m16, &.{ 0x8b, @intCast(0x40 | rm), 0x80 });
        const m = i.ops[1].mem;
        try testing.expectEqual(bases[rm], m.base);
        try testing.expectEqual(indexes[rm], m.index);
        try testing.expectEqual(@as(i64, -0x80), m.disp);
        try testing.expectEqual(@as(Reg, if (bases[rm] == .bp) .ss else .ds), m.seg);
        try testing.expectEqual(Reg.ax, i.ops[0].reg);
    }
    // mod 0 rm 6: an absolute disp16.
    const m = (try decode(.m16, &.{ 0x8b, 0x06, 0x34, 0x12 })).ops[1].mem;
    try testing.expect(m.base == null and m.index == null);
    try testing.expectEqual(@as(i64, 0x1234), m.disp);
}

test "immediates are extended to the operation" {
    var x = (try d64(&.{ 0x48, 0x83, 0xc0, 0xff })).ops[1].imm;
    try testing.expectEqual(@as(u64, 0xffff_ffff_ffff_ffff), x.value);
    try testing.expectEqual(@as(u8, 1), x.enc);
    x = (try d64(&.{ 0x83, 0xc0, 0x80 })).ops[1].imm;
    try testing.expectEqual(@as(u64, 0xffff_ff80), x.value);
    x = (try d64(&.{ 0x6a, 0xfe })).ops[0].imm;
    try testing.expectEqual(@as(u64, 0xffff_ffff_ffff_fffe), x.value);
    x = (try decode(.m32, &.{ 0x66, 0x68, 0x34, 0x12 })).ops[0].imm;
    try testing.expectEqual(@as(u64, 0x1234), x.value);
    try testing.expectEqual(@as(i64, -2), (try d64(&.{ 0xeb, 0xfe })).ops[0].rel);
}

test "what is not an instruction" {
    const bad = [_]struct { m: Mode, code: []const u8 }{
        .{ .m = .m64, .code = &.{0x06} }, // push es
        .{ .m = .m64, .code = &.{ 0xc4, 0xe2, 0x79, 0x18, 0x00 } }, // VEX
        .{ .m = .m32, .code = &.{ 0xc5, 0xf8, 0x77 } }, // VEX (mod 3)
        .{ .m = .m64, .code = &.{ 0xf0, 0x01, 0xc0 } }, // lock on a register
        .{ .m = .m64, .code = &.{ 0xf0, 0x8b, 0x00 } }, // lock mov
        .{ .m = .m64, .code = &.{ 0x8d, 0xc0 } }, // lea of a register
        .{ .m = .m64, .code = &.{ 0x8e, 0xc8 } }, // mov cs
        .{ .m = .m64, .code = &.{ 0x0f, 0x20, 0xc8 } }, // mov from cr1
        .{ .m = .m64, .code = &.{ 0x8f, 0x08 } }, // 8F /1 (XOP)
        .{ .m = .m64, .code = &.{ 0xfe, 0x10 } }, // FE /2
        .{ .m = .m64, .code = &.{ 0x0f, 0x0f, 0xc0, 0x00 } }, // 3DNow!
        .{ .m = .m64, .code = &.{ 0xf3, 0x0f, 0x28, 0xc0 } }, // movaps has no F3 form
        .{ .m = .m64, .code = &.{ 0x0f, 0xc7, 0xc8 } }, // cmpxchg8b of a register
        .{ .m = .m64, .code = &.{ 0x0f, 0x01, 0xf8 + 7 } }, // 0F 01 FF
    };
    for (bad) |c| try testing.expectError(error.Invalid, decode(c.m, c.code));
    try testing.expect((try decode(.m32, &.{ 0xc4, 0x00 })).op == .les);

    // Fifteen bytes are allowed, sixteen are not.
    const ok15 = [_]u8{0x66} ** 5 ++ [_]u8{ 0x2e, 0x81, 0x84, 0x88 } ++ [_]u8{0} ** 6;
    try testing.expectEqual(@as(u8, 15), (try decode(.m32, &ok15)).len);
    const long = [_]u8{0x66} ** 15 ++ [_]u8{0x90};
    try testing.expectError(error.TooLong, decode(.m32, &long));
    // Running out of bytes is not #UD.
    try testing.expectError(error.Truncated, d64(&.{ 0x48, 0xb8, 1, 2 }));
    try testing.expectError(error.Truncated, d64(&.{ 0x66, 0x66 }));
    try testing.expectError(error.Truncated, d64(&.{}));
}
