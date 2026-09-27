//! The instruction set of ladybug's intermediate representation.
//!
//! Modelled on QEMU's TCG, closely enough that anyone who can read `-d op`
//! output can read ladybug's. It is deliberately RISC-like: a small set of
//! three-address operations over typed temporaries, with no addressing modes,
//! no flags register and no variable-length anything. Everything awkward about
//! x86 -- sub-register writes, flag computation, string operations -- becomes
//! several of these rather than a special case here.
//!
//! Only `i32` and `i64` exist as types, again following TCG. Narrower values
//! are held in a wider temporary and manipulated with the explicit extension
//! and bitfield operations, which keeps the interpreter and any future
//! analysis from having to reason about partial registers.

const std = @import("std");

pub const Type = enum {
    i32,
    i64,

    pub fn bits(self: Type) u8 {
        return switch (self) {
            .i32 => 32,
            .i64 => 64,
        };
    }

    pub fn suffix(self: Type) []const u8 {
        return switch (self) {
            .i32 => "_i32",
            .i64 => "_i64",
        };
    }

    /// Mask of the bits this type actually holds, for truncating a `u64`.
    pub fn mask(self: Type) u64 {
        return switch (self) {
            .i32 => 0xffff_ffff,
            .i64 => std.math.maxInt(u64),
        };
    }
};

/// A comparison, as used by `setcond`, `movcond` and `brcond`.
pub const Cond = enum {
    never,
    always,
    eq,
    ne,
    // Signed.
    lt,
    ge,
    le,
    gt,
    // Unsigned.
    ltu,
    geu,
    leu,
    gtu,

    pub fn name(self: Cond) []const u8 {
        return @tagName(self);
    }

    /// The condition that is true exactly when this one is false.
    pub fn invert(self: Cond) Cond {
        return switch (self) {
            .never => .always,
            .always => .never,
            .eq => .ne,
            .ne => .eq,
            .lt => .ge,
            .ge => .lt,
            .le => .gt,
            .gt => .le,
            .ltu => .geu,
            .geu => .ltu,
            .leu => .gtu,
            .gtu => .leu,
        };
    }

    /// Evaluate the condition over two values of `ty`.
    ///
    /// Values are carried as `u64` whatever their type, so a signed comparison
    /// has to sign-extend from the type's width first -- otherwise every
    /// negative `i32` compares as a large positive number.
    pub fn eval(self: Cond, a: u64, b: u64, ty: Type) bool {
        const ua = a & ty.mask();
        const ub = b & ty.mask();
        return switch (self) {
            .never => false,
            .always => true,
            .eq => ua == ub,
            .ne => ua != ub,
            .ltu => ua < ub,
            .geu => ua >= ub,
            .leu => ua <= ub,
            .gtu => ua > ub,
            .lt, .ge, .le, .gt => blk: {
                const sa = signExtend(ua, ty);
                const sb = signExtend(ub, ty);
                break :blk switch (self) {
                    .lt => sa < sb,
                    .ge => sa >= sb,
                    .le => sa <= sb,
                    .gt => sa > sb,
                    else => unreachable,
                };
            },
        };
    }
};

/// Reinterpret the low `ty.bits()` bits of `value` as signed.
pub fn signExtend(value: u64, ty: Type) i64 {
    return switch (ty) {
        .i64 => @bitCast(value),
        .i32 => @as(i32, @bitCast(@as(u32, @truncate(value)))),
    };
}

/// The size, signedness and byte order of a memory access.
pub const MemOp = struct {
    size: Size = .q,
    /// Sign-extend on load. Ignored by stores.
    signed: bool = false,
    /// Byte order of a guest access. Part of the op rather than the address
    /// space because it is a property of the instruction: a big-endian MIPS
    /// lifter sets it on every access, and an MMIO device still sees the
    /// logical value. Ignored by `ld`/`st`, which address ladybug's own state.
    endian: std.builtin.Endian = .little,
    /// The access must be naturally aligned, or it faults. For LDREX on ARM,
    /// LDRD/LDM, and MIPS's address-error exceptions. Ignored by `ld`/`st`.
    align_required: bool = false,
    /// The access faults on misalignment only when the environment's
    /// `trap_unaligned` is set (ARM's CCR.UNALIGN_TRP, a runtime bit). Lets a
    /// single load's alignment depend on state that can change in the same
    /// block. Ignored by `ld`/`st`.
    unaligned_traps: bool = false,
    /// An unprivileged access (ARM LDRT/STRT): checked by an MMU as if from
    /// user mode whatever the current mode. Ignored without an MMU.
    unpriv: bool = false,

    pub const Size = enum(u8) {
        b = 1,
        w = 2,
        l = 4,
        q = 8,

        pub fn bytes(self: Size) u8 {
            return @intFromEnum(self);
        }
    };

    /// `ub`, `sw`, `l`, `q` -- the suffix TCG-style output uses.
    pub fn name(self: MemOp) []const u8 {
        return switch (self.size) {
            .b => if (self.signed) "sb" else "ub",
            .w => if (self.signed) "sw" else "uw",
            .l => if (self.signed) "sl" else "ul",
            .q => "q",
        };
    }
};

/// A bitfield position and width, for `deposit`, `extract` and `sextract`.
pub const Field = struct {
    pos: u8 = 0,
    len: u8 = 0,
};

/// A floating-point value's or conversion's format, for the FP ops. The
/// float formats are bit patterns in an integer temp: f16 and f32 in an
/// i32, f64 in an i64; the integer ones are s/u 16, 32 (in an i32) and 64.
pub const FpKind = enum(u4) {
    f16,
    f32,
    f64,
    s16,
    u16,
    s32,
    u32,
    s64,
    u64,

    pub fn isFloat(self: FpKind) bool {
        return switch (self) {
            .f16, .f32, .f64 => true,
            else => false,
        };
    }

    /// The temp type that holds a value of this kind.
    pub fn ty(self: FpKind) Type {
        return switch (self) {
            .f64, .s64, .u64 => .i64,
            else => .i32,
        };
    }
};

/// A rounding choice for `frint`/`fcvt`: the FP control word's mode, or a
/// fixed one (`away` is to nearest, ties away from zero).
pub const FpRound = enum(u3) { control, nearest, plus, minus, zero, away };

/// The FP ops' attributes. See `Opcode.fadd` for the operand convention.
pub const FpAttr = struct {
    /// The operands' format (the source's, for `fcvt`).
    fmt: FpKind = .f32,
    /// `fcvt`: the result's format.
    to: FpKind = .f32,
    /// `fcvt` to or from a fixed-point integer: the fraction bits.
    frac: u8 = 0,
    /// `frint` and `fcvt` to an integer: the rounding to use.
    round: FpRound = .control,
    /// `frint`: raise inexact when the value changes.
    exact: bool = false,
    /// `fcmp`: signal invalid on a quiet NaN too (VCMPE, FCMPE).
    signal: bool = false,
};

/// A memory barrier's kind (`mb`).
pub const Barrier = enum(u2) { full, acquire, release };

/// Index of a temporary within a block. `none` marks an unused operand slot.
pub const TempRef = enum(u32) {
    none = std.math.maxInt(u32),
    _,

    pub fn from(i: usize) TempRef {
        return @enumFromInt(@as(u32, @intCast(i)));
    }

    pub fn index(self: TempRef) usize {
        return @intFromEnum(self);
    }

    pub fn isNone(self: TempRef) bool {
        return self == .none;
    }
};

/// Index of a label within a block.
pub const LabelRef = enum(u32) {
    none = std.math.maxInt(u32),
    _,

    pub fn from(i: usize) LabelRef {
        return @enumFromInt(@as(u32, @intCast(i)));
    }

    pub fn index(self: LabelRef) usize {
        return @intFromEnum(self);
    }

    pub fn isNone(self: LabelRef) bool {
        return self == .none;
    }
};

pub const Opcode = enum {
    // -- moves --------------------------------------------------------------
    /// `dst = a`
    mov,
    /// `dst = imm`
    movi,

    // -- arithmetic ---------------------------------------------------------
    add,
    sub,
    mul,
    /// Signed and unsigned division and remainder. Division by zero is the
    /// frontend's problem: x86 raises #DE, which is a control-flow decision
    /// the lifter makes, not something the IR can express.
    divs,
    divu,
    rems,
    remu,
    /// `dst = -a`
    neg,

    // -- bitwise ------------------------------------------------------------
    bit_and,
    bit_or,
    bit_xor,
    /// `dst = ~a`
    bit_not,
    /// `dst = a & ~b`
    bit_andc,
    /// `dst = a | ~b`
    bit_orc,

    // -- shifts and rotates -------------------------------------------------
    shl,
    /// Logical right shift.
    shr,
    /// Arithmetic right shift.
    sar,
    rotl,
    rotr,

    // -- bitfields ----------------------------------------------------------
    /// `dst = a` with `field.len` bits at `field.pos` replaced by the low bits
    /// of `b`. This is how a write to `al` or `ax` is expressed.
    deposit,
    /// `dst` = `field.len` bits of `a` starting at `field.pos`, zero-extended.
    extract,
    /// As `extract`, but sign-extended.
    sextract,

    // -- conversion between widths ------------------------------------------
    /// `dst:i64 = zero-extend(a:i32)`. Printed without a type suffix, as the
    /// widths are in the name.
    extu_i32_i64,
    /// `dst:i64 = sign-extend(a:i32)`.
    ext_i32_i64,
    /// `dst:i32 = low half of a:i64`.
    extrl_i64_i32,
    /// `dst:i32 = high half of a:i64`.
    extrh_i64_i32,

    // -- double-width arithmetic ------------------------------------------
    /// `dst2:dst = (a1:a0) + (b1:b0)`, each operand a pair of halves: args
    /// are al, ah, bl, bh. How a lifter carries through a 64-bit add on a
    /// 32-bit guest (ADDS/ADC chains) without inventing flags.
    add2,
    /// As `add2`, subtracting.
    sub2,
    /// `dst2:dst = a * b`, unsigned, the full double-width product. UMULL,
    /// and MIPS's MULTU into HI/LO.
    mulu2,
    /// Signed `mulu2`.
    muls2,

    // -- extension ----------------------------------------------------------
    ext8s,
    ext8u,
    ext16s,
    ext16u,
    ext32s,
    ext32u,

    // -- byte swaps ---------------------------------------------------------
    bswap16,
    bswap32,
    bswap64,

    /// Reverse the bits of the value.
    rbit,

    // -- saturation ----------------------------------------------------------
    /// `dst = sat(a + b)` in the type's signed range, `dst2` = 1 if it
    /// saturated (else 0). QADD, SQADD.
    addsat_s,
    subsat_s,
    /// Unsigned: clamped to [0, 2^width - 1]. UQADD.
    addsat_u,
    subsat_u,
    /// `dst` = a (signed) saturated to `imm` bits signed (1..width: SSAT) or
    /// unsigned (0..width-1: USAT), `dst2` = the saturated flag.
    sat_s,
    sat_u,

    // -- floating point -----------------------------------------------------
    // Operands are bit patterns of format `fp.fmt` (see `FpKind`); the last
    // operand is the FP control word, in FPSCR's layout (RMode 23:22, FZ 24,
    // DN 25, AHP 26); `dst2` receives the exception flags the operation
    // raised, in FPSCR's cumulative-bit layout (IOC 0, DZC 1, OFC 2, UFC 3,
    // IXC 4, IDC 7), for the lifter to OR into its status register. ARM's
    // semantics (NaN propagation, flush-to-zero, rounding) are the IR's.
    /// `dst = a op b`.
    fadd,
    fsub,
    fmul,
    fdiv,
    fmin,
    fmax,
    /// IEEE minNum/maxNum: a quiet NaN loses to a number.
    fminnm,
    fmaxnm,
    /// `dst = sqrt(a)`.
    fsqrt,
    /// `dst = a + b * c`, one rounding.
    fmuladd,
    /// `dst` = NZCV of comparing a with b, in bits 3:0 (ARM's encoding:
    /// equal 0110, less 1000, greater 0010, unordered 0011).
    fcmp,
    /// Round to an integral value in the same format (`fp.round`,
    /// `fp.exact`).
    frint,
    /// Convert `fp.fmt` to `fp.to`: between float formats, float to or from
    /// integer, with `fp.frac` fraction bits for fixed point and `fp.round`
    /// for float to integer.
    fcvt,

    // -- bit counting -------------------------------------------------------
    /// Count leading zeros within the type's width. A zero input gives the
    /// width, which is what ARM's CLZ and MIPS's CLZ both want.
    clz,
    /// Count trailing zeros; a zero input gives the width.
    ctz,
    /// Population count.
    ctpop,

    // -- conditions ---------------------------------------------------------
    /// `dst = (a cond b) ? 1 : 0`
    setcond,
    /// `dst = (a cond b) ? c : d`
    movcond,

    // -- control flow -------------------------------------------------------
    /// Marks where `label` resolves to. Emits nothing.
    set_label,
    /// Unconditional branch to `label`.
    br,
    /// Branch to `label` if `a cond b`.
    brcond,
    /// Leave the block, handing `imm` back to whoever ran it.
    exit_tb,
    /// Marks the start of the guest instruction at address `imm`. Emits
    /// nothing, but it is how the interpreter knows where one guest
    /// instruction ends and the next begins: per-instruction tracing, an
    /// exact instruction budget, and the address a fault is reported at all
    /// come from here. TCG has the same op for the same reasons.
    insn_start,

    // -- CPU state ----------------------------------------------------------
    /// Load from the guest CPU state at byte offset `imm`. This is ladybug's
    /// own register file, not guest memory.
    ld,
    /// Store to the guest CPU state at byte offset `imm`.
    st,

    // -- guest memory -------------------------------------------------------
    /// `dst = [a]`, a load from the *guest's* address space.
    ///
    /// Deliberately distinct from `ld`: every guest load and store in a lifted
    /// program is one of these, which makes them the single place to hook for
    /// tracing, taint tracking or a shadow-memory check.
    guest_ld,
    /// `[a] = b`, a store to the guest's address space.
    guest_st,
    /// `dst = [a]`, and the local exclusive monitor (the environment's)
    /// now holds `a`. LDREX, LDXR.
    guest_ld_excl,
    /// If the monitor holds `a`: `[a] = b` and `dst = 1`; else no store and
    /// `dst = 0`. Either way the monitor is cleared. STREX, STXR.
    guest_st_cond,
    /// Clear the exclusive monitor. CLREX. (An architecture also clears it
    /// on its own events -- exception entry and return -- outside the IR.)
    excl_clear,
    /// `dst = [a]`; if it equals `b`, `[a] = c`. One atomic step. CAS.
    cmpxchg,
    /// A memory barrier of kind `imm` (`Barrier`). Orders nothing in a
    /// one-core interpreter, but an optimiser must not move guest accesses
    /// across it.
    mb,

    // -- escape hatch -------------------------------------------------------
    /// Call a native helper, identified by `imm`, with up to four operands
    /// and an optional result. For anything too gnarly to lift -- exception
    /// entry, MSR to a special register, CPUID, the x87 stack. A helper may
    /// also stop the guest, which is how SVC or an undefined instruction ends
    /// a block from inside it.
    call,

    /// The base mnemonic, without the type suffix the printer adds.
    pub fn name(self: Opcode) []const u8 {
        return switch (self) {
            .bit_and => "and",
            .bit_or => "or",
            .bit_xor => "xor",
            .bit_not => "not",
            .bit_andc => "andc",
            .bit_orc => "orc",
            else => @tagName(self),
        };
    }

    /// Does the printer add a type suffix? Control-flow ops that carry no
    /// value are printed bare, as TCG prints them.
    pub fn isTyped(self: Opcode) bool {
        return switch (self) {
            .set_label, .br, .exit_tb, .insn_start, .call, .excl_clear, .mb => false,
            // The widths are part of the name.
            .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => false,
            else => true,
        };
    }
};

/// What operands an opcode uses. The validator turns this into a check, so a
/// builder mistake is caught where it is made rather than in the interpreter.
pub const Shape = struct {
    /// Writes `dst`.
    dst: bool = false,
    /// How many of `args` it reads.
    args: u8 = 0,
    cond: bool = false,
    label: bool = false,
    mem: bool = false,
    field: bool = false,
    imm: bool = false,
    /// `dst` may or may not be set, and `args` holds anywhere from zero to
    /// `args` operands, packed. Only `call` is shaped like this.
    variadic: bool = false,
    /// Writes `dst2` as well as `dst`: the high half of a double-width result.
    dst2: bool = false,
    /// Carries `extra`: `insn_start`'s per-instruction state words.
    extra: bool = false,
    /// A floating-point op: carries `fp`, and its operand types follow it.
    fp: bool = false,
};

pub fn shapeOf(op: Opcode) Shape {
    return switch (op) {
        .mov, .neg, .bit_not => .{ .dst = true, .args = 1 },
        .movi => .{ .dst = true, .imm = true },

        .add, .sub, .mul, .divs, .divu, .rems, .remu => .{ .dst = true, .args = 2 },
        .bit_and, .bit_or, .bit_xor, .bit_andc, .bit_orc => .{ .dst = true, .args = 2 },
        .shl, .shr, .sar, .rotl, .rotr => .{ .dst = true, .args = 2 },

        .deposit => .{ .dst = true, .args = 2, .field = true },
        .extract, .sextract => .{ .dst = true, .args = 1, .field = true },

        .ext8s, .ext8u, .ext16s, .ext16u, .ext32s, .ext32u => .{ .dst = true, .args = 1 },
        .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => .{ .dst = true, .args = 1 },
        .add2, .sub2 => .{ .dst = true, .dst2 = true, .args = 4 },
        .mulu2, .muls2 => .{ .dst = true, .dst2 = true, .args = 2 },
        .bswap16, .bswap32, .bswap64 => .{ .dst = true, .args = 1 },
        .clz, .ctz, .ctpop, .rbit => .{ .dst = true, .args = 1 },
        .addsat_s, .subsat_s, .addsat_u, .subsat_u => .{ .dst = true, .dst2 = true, .args = 2 },
        .sat_s, .sat_u => .{ .dst = true, .dst2 = true, .args = 1, .imm = true },
        .fadd, .fsub, .fmul, .fdiv, .fmin, .fmax, .fminnm, .fmaxnm, .fcmp => .{ .dst = true, .dst2 = true, .args = 3, .fp = true },
        .fsqrt, .frint, .fcvt => .{ .dst = true, .dst2 = true, .args = 2, .fp = true },
        .fmuladd => .{ .dst = true, .dst2 = true, .args = 4, .fp = true },

        .setcond => .{ .dst = true, .args = 2, .cond = true },
        .movcond => .{ .dst = true, .args = 4, .cond = true },

        .set_label, .br => .{ .label = true },
        .brcond => .{ .args = 2, .cond = true, .label = true },
        .exit_tb => .{ .imm = true },
        .insn_start => .{ .imm = true, .extra = true },

        .ld => .{ .dst = true, .mem = true, .imm = true },
        .st => .{ .args = 1, .mem = true, .imm = true },

        .guest_ld, .guest_ld_excl => .{ .dst = true, .args = 1, .mem = true },
        .guest_st => .{ .args = 2, .mem = true },
        .guest_st_cond => .{ .dst = true, .args = 2, .mem = true },
        .cmpxchg => .{ .dst = true, .args = 3, .mem = true },
        .excl_clear => .{},
        .mb => .{ .imm = true },

        .call => .{ .dst = true, .args = MAX_ARGS, .imm = true, .variadic = true },
    };
}

/// The maximum number of source operands any opcode reads (`movcond`).
pub const MAX_ARGS: usize = 4;

pub const ValidationError = error{
    /// A destination on an op that produces no value, or none on one that does.
    BadDestination,
    /// The wrong number of source operands.
    BadArgCount,
    /// A label on an op that does not branch, or none on one that does.
    BadLabel,
    /// A bitfield of zero length, or one reaching past the type's width.
    BadField,
    /// An op that does not exist at this width: `ext32s_i32`, `bswap64_i32`.
    BadType,
    /// A memory access wider than the value it moves: `guest_ld64` into an
    /// i32.
    BadMemOp,
};

/// Flags a `call` carries about what the helper may do. The interpreter
/// ignores them; they are for an optimiser, which must otherwise assume the
/// worst.
pub const CallFlags = packed struct {
    /// No side effects at all: the result depends only on the arguments, and
    /// an unused call can be deleted.
    pure: bool = false,
    /// Reads guest CPU state directly, so globals must be in memory first.
    reads_globals: bool = true,
    /// Writes guest CPU state directly, so cached globals are stale after.
    writes_globals: bool = true,
};

/// One IR instruction.
///
/// A flat struct with named fields rather than TCG's untyped argument array:
/// the meaning of each field is fixed, `shapeOf` says which an opcode uses,
/// and `validate` enforces it.
pub const Inst = struct {
    op: Opcode,
    ty: Type = .i64,
    dst: TempRef = .none,
    /// The high half of a double-width result (`add2`, `mulu2`...).
    dst2: TempRef = .none,
    args: [MAX_ARGS]TempRef = @splat(.none),
    cond: Cond = .always,
    label: LabelRef = .none,
    mem: MemOp = .{},
    field: Field = .{},
    /// A constant whose meaning depends on the opcode: the value for `movi`,
    /// the CPU-state offset for `ld`/`st`, the return value for `exit_tb`, the
    /// helper index for `call`, the guest address for `insn_start`.
    imm: u64 = 0,
    /// `insn_start` only: architecture state that is fixed for the
    /// instruction and needed to restart it -- ARM's IT-block state, a MIPS
    /// delay-slot flag. Handed back with every mid-block stop so the
    /// architecture can put it back, as TCG's `insn_start` extra words are.
    extra: u64 = 0,
    /// `call` only.
    flags: CallFlags = .{},
    /// The floating-point ops only.
    fp: FpAttr = .{},

    /// How many source operands are actually set.
    pub fn argCount(self: Inst) usize {
        var n: usize = 0;
        for (self.args) |a| {
            if (!a.isNone()) n += 1;
        }
        return n;
    }

    /// Check the instruction against its opcode's shape.
    pub fn validate(self: Inst) ValidationError!void {
        const shape = shapeOf(self.op);

        if (shape.label != !self.label.isNone()) return ValidationError.BadLabel;

        if (shape.dst2 != !self.dst2.isNone()) return ValidationError.BadDestination;

        if (shape.variadic) {
            // Any number up to the limit, but still packed: a hole means a
            // builder filled in the wrong slot.
            var seen_none = false;
            for (self.args) |a| {
                if (a.isNone()) {
                    seen_none = true;
                } else if (seen_none) return ValidationError.BadArgCount;
            }
            return;
        }

        if (shape.dst != !self.dst.isNone()) return ValidationError.BadDestination;

        if (shape.field) {
            const f = self.field;
            if (f.len == 0 or @as(u16, f.pos) + f.len > self.ty.bits()) return ValidationError.BadField;
        }
        switch (self.op) {
            .ext32s, .ext32u, .bswap64 => if (self.ty == .i32) return ValidationError.BadType,
            .ld, .st, .guest_ld, .guest_st, .guest_ld_excl, .guest_st_cond, .cmpxchg => if (self.mem.size.bytes() * 8 > self.ty.bits()) return ValidationError.BadMemOp,
            .sat_s => if (self.imm < 1 or self.imm > self.ty.bits()) return ValidationError.BadField,
            .sat_u => if (self.imm >= self.ty.bits()) return ValidationError.BadField,
            .fcvt => if (self.fp.to.ty() != self.ty or (!self.fp.fmt.isFloat() and !self.fp.to.isFloat())) return ValidationError.BadType,
            .fadd, .fsub, .fmul, .fdiv, .fmin, .fmax, .fminnm, .fmaxnm, .fsqrt, .fmuladd, .frint => if (!self.fp.fmt.isFloat() or self.fp.fmt.ty() != self.ty) return ValidationError.BadType,
            .fcmp => if (!self.fp.fmt.isFloat() or self.ty != .i32) return ValidationError.BadType,
            else => {},
        }

        // Operands must be packed into the low slots, so a hole means a
        // builder filled in the wrong one.
        for (self.args, 0..) |a, i| {
            const expected_set = i < shape.args;
            if (expected_set == a.isNone()) return ValidationError.BadArgCount;
        }
    }

    /// Does this instruction end a basic block?
    pub fn isTerminator(self: Inst) bool {
        return switch (self.op) {
            .br, .brcond, .exit_tb => true,
            else => false,
        };
    }

    /// Does removing this instruction change anything observable? Used by dead
    /// code elimination, which must never drop a store or a guest access.
    ///
    /// Note what this does *not* say: an arithmetic op writing a global is
    /// "side-effect free" here, but the global outlives the block, so a
    /// dead-code pass must treat every global destination as live.
    pub fn hasSideEffects(self: Inst) bool {
        return switch (self.op) {
            .st, .guest_st, .guest_ld, .br, .brcond, .exit_tb, .set_label, .insn_start => true,
            .guest_ld_excl, .guest_st_cond, .excl_clear, .cmpxchg, .mb => true,
            .call => !self.flags.pure,
            else => false,
        };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "types report their width and mask" {
    try testing.expectEqual(32, Type.i32.bits());
    try testing.expectEqual(64, Type.i64.bits());
    try testing.expectEqual(0xffff_ffff, Type.i32.mask());
    try testing.expectEqual(std.math.maxInt(u64), Type.i64.mask());
}

test "unsigned conditions compare the truncated value" {
    try testing.expect(Cond.eq.eval(5, 5, .i64));
    try testing.expect(Cond.ne.eval(5, 6, .i64));
    try testing.expect(Cond.ltu.eval(1, 2, .i64));
    try testing.expect(Cond.gtu.eval(2, 1, .i64));
    try testing.expect(Cond.geu.eval(2, 2, .i64));
    try testing.expect(Cond.leu.eval(2, 2, .i64));

    // The high half is not part of an i32 comparison.
    try testing.expect(Cond.eq.eval(0xdead_0000_0001, 1, .i32));
    try testing.expect(!Cond.eq.eval(0xdead_0000_0001, 1, .i64));
}

test "signed conditions sign-extend from the type's width" {
    // -1 as i32 is less than 0, even though its u64 value is enormous. Getting
    // this wrong is the classic way a lifted comparison silently inverts.
    const minus_one_i32: u64 = 0xffff_ffff;
    try testing.expect(Cond.lt.eval(minus_one_i32, 0, .i32));
    try testing.expect(!Cond.ltu.eval(minus_one_i32, 0, .i32));
    try testing.expect(Cond.gt.eval(0, minus_one_i32, .i32));

    // And as an i64 that same bit pattern is a positive number.
    try testing.expect(!Cond.lt.eval(minus_one_i32, 0, .i64));

    const minus_one_i64: u64 = std.math.maxInt(u64);
    try testing.expect(Cond.lt.eval(minus_one_i64, 0, .i64));
}

test "never and always ignore their operands" {
    try testing.expect(!Cond.never.eval(1, 1, .i64));
    try testing.expect(Cond.always.eval(1, 2, .i64));
}

test "every condition inverts to its complement" {
    const values = [_]u64{ 0, 1, 2, 0xffff_ffff, std.math.maxInt(u64) };
    inline for (@typeInfo(Cond).@"enum".fields) |f| {
        const c: Cond = @enumFromInt(f.value);
        try testing.expectEqual(c, c.invert().invert());
        for (values) |a| {
            for (values) |b| {
                for ([_]Type{ .i32, .i64 }) |ty| {
                    try testing.expectEqual(!c.eval(a, b, ty), c.invert().eval(a, b, ty));
                }
            }
        }
    }
}

test "memory operands name themselves the way TCG does" {
    try testing.expectEqualStrings("ub", (MemOp{ .size = .b }).name());
    try testing.expectEqualStrings("sb", (MemOp{ .size = .b, .signed = true }).name());
    try testing.expectEqualStrings("sl", (MemOp{ .size = .l, .signed = true }).name());
    try testing.expectEqualStrings("q", (MemOp{ .size = .q }).name());
    try testing.expectEqual(4, MemOp.Size.l.bytes());
}

test "opcodes avoid Zig's keywords without losing their usual names" {
    try testing.expectEqualStrings("and", Opcode.bit_and.name());
    try testing.expectEqualStrings("or", Opcode.bit_or.name());
    try testing.expectEqualStrings("not", Opcode.bit_not.name());
    try testing.expectEqualStrings("add", Opcode.add.name());
    try testing.expectEqualStrings("guest_ld", Opcode.guest_ld.name());
}

test "a well-formed instruction validates" {
    const add = Inst{
        .op = .add,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), TempRef.from(2), .none, .none },
    };
    try add.validate();
    try testing.expectEqual(2, add.argCount());
}

test "the validator catches a missing or spurious destination" {
    // `add` produces a value.
    try testing.expectError(ValidationError.BadDestination, (Inst{
        .op = .add,
        .args = .{ TempRef.from(1), TempRef.from(2), .none, .none },
    }).validate());

    // `st` does not.
    try testing.expectError(ValidationError.BadDestination, (Inst{
        .op = .st,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), .none, .none, .none },
    }).validate());
}

test "the validator catches the wrong operand count" {
    // Too few.
    try testing.expectError(ValidationError.BadArgCount, (Inst{
        .op = .add,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), .none, .none, .none },
    }).validate());

    // Too many.
    try testing.expectError(ValidationError.BadArgCount, (Inst{
        .op = .neg,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), TempRef.from(2), .none, .none },
    }).validate());

    // A hole in the middle: the builder filled in the wrong slot.
    try testing.expectError(ValidationError.BadArgCount, (Inst{
        .op = .add,
        .dst = TempRef.from(0),
        .args = .{ .none, TempRef.from(1), .none, .none },
    }).validate());
}

test "the validator catches a missing or spurious label" {
    try testing.expectError(ValidationError.BadLabel, (Inst{ .op = .br }).validate());
    try testing.expectError(ValidationError.BadLabel, (Inst{
        .op = .add,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), TempRef.from(2), .none, .none },
        .label = LabelRef.from(0),
    }).validate());

    try (Inst{ .op = .br, .label = LabelRef.from(0) }).validate();
}

test "movcond takes four operands" {
    const mc = Inst{
        .op = .movcond,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), TempRef.from(2), TempRef.from(3), TempRef.from(4) },
        .cond = .eq,
    };
    try mc.validate();
    try testing.expectEqual(4, mc.argCount());
    try testing.expectEqual(MAX_ARGS, shapeOf(.movcond).args);
}

test "every opcode has a shape that fits in the operand array" {
    inline for (@typeInfo(Opcode).@"enum".fields) |f| {
        const op: Opcode = @enumFromInt(f.value);
        try testing.expect(shapeOf(op).args <= MAX_ARGS);
        try testing.expect(op.name().len > 0);
    }
}

test "terminators and side effects are classified" {
    try testing.expect((Inst{ .op = .br, .label = LabelRef.from(0) }).isTerminator());
    try testing.expect((Inst{ .op = .exit_tb }).isTerminator());
    try testing.expect(!(Inst{ .op = .add }).isTerminator());

    // Dead code elimination must never drop these.
    try testing.expect((Inst{ .op = .guest_st }).hasSideEffects());
    try testing.expect((Inst{ .op = .guest_ld }).hasSideEffects());
    try testing.expect((Inst{ .op = .st }).hasSideEffects());
    try testing.expect((Inst{ .op = .call }).hasSideEffects());
    // ...but pure arithmetic is fair game.
    try testing.expect(!(Inst{ .op = .add }).hasSideEffects());
    try testing.expect(!(Inst{ .op = .extract }).hasSideEffects());
}

test "call takes any packed operand count, with or without a result" {
    try (Inst{ .op = .call, .imm = 1 }).validate();
    try (Inst{
        .op = .call,
        .dst = TempRef.from(0),
        .args = .{ TempRef.from(1), TempRef.from(2), .none, .none },
        .imm = 1,
    }).validate();
    try testing.expectError(ValidationError.BadArgCount, (Inst{
        .op = .call,
        .args = .{ .none, TempRef.from(2), .none, .none },
        .imm = 1,
    }).validate());
}

test "insn_start carries only an address and is never dead code" {
    const i = Inst{ .op = .insn_start, .imm = 0x800 };
    try i.validate();
    try testing.expect(i.hasSideEffects());
    try testing.expect(!i.isTerminator());
    try testing.expectError(ValidationError.BadDestination, (Inst{
        .op = .insn_start,
        .dst = TempRef.from(0),
    }).validate());
}

test "clz is a unary op" {
    try (Inst{ .op = .clz, .ty = .i32, .dst = TempRef.from(0), .args = .{ TempRef.from(1), .none, .none, .none } }).validate();
}

test "the validator catches bitfields that do not fit the type" {
    const ok = Inst{ .op = .extract, .ty = .i32, .dst = TempRef.from(0), .args = .{ TempRef.from(1), .none, .none, .none }, .field = .{ .pos = 24, .len = 8 } };
    try ok.validate();
    var bad = ok;
    bad.field = .{ .pos = 25, .len = 8 };
    try testing.expectError(ValidationError.BadField, bad.validate());
    bad.field = .{ .pos = 0, .len = 0 };
    try testing.expectError(ValidationError.BadField, bad.validate());
    bad.field = .{ .pos = 200, .len = 8 };
    bad.ty = .i64;
    try testing.expectError(ValidationError.BadField, bad.validate());
}

test "the validator catches ops that do not exist at a width" {
    const u = Inst{ .op = .ext32s, .ty = .i32, .dst = TempRef.from(0), .args = .{ TempRef.from(1), .none, .none, .none } };
    try testing.expectError(ValidationError.BadType, u.validate());
    const q = Inst{ .op = .guest_ld, .ty = .i32, .dst = TempRef.from(0), .args = .{ TempRef.from(1), .none, .none, .none }, .mem = .{ .size = .q } };
    try testing.expectError(ValidationError.BadMemOp, q.validate());
}

test "double-width ops need both destinations" {
    const m = Inst{ .op = .mulu2, .ty = .i32, .dst = TempRef.from(0), .dst2 = TempRef.from(1), .args = .{ TempRef.from(2), TempRef.from(3), .none, .none } };
    try m.validate();
    var no_hi = m;
    no_hi.dst2 = .none;
    try testing.expectError(ValidationError.BadDestination, no_hi.validate());
    var stray = Inst{ .op = .add, .dst = TempRef.from(0), .dst2 = TempRef.from(1), .args = .{ TempRef.from(2), TempRef.from(3), .none, .none } };
    try testing.expectError(ValidationError.BadDestination, stray.validate());
    stray.dst2 = .none;
    try stray.validate();
}

test "a pure call may be dropped, an impure one may not" {
    try testing.expect((Inst{ .op = .call }).hasSideEffects());
    try testing.expect(!(Inst{ .op = .call, .flags = .{ .pure = true } }).hasSideEffects());
}
