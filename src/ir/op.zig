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

    // -- bit counting -------------------------------------------------------
    /// Count leading zeros within the type's width. A zero input gives the
    /// width, which is what ARM's CLZ and MIPS's CLZ both want.
    clz,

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
            .set_label, .br, .exit_tb, .insn_start, .call => false,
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
        .bswap16, .bswap32, .bswap64 => .{ .dst = true, .args = 1 },
        .clz => .{ .dst = true, .args = 1 },

        .setcond => .{ .dst = true, .args = 2, .cond = true },
        .movcond => .{ .dst = true, .args = 4, .cond = true },

        .set_label, .br => .{ .label = true },
        .brcond => .{ .args = 2, .cond = true, .label = true },
        .exit_tb => .{ .imm = true },
        .insn_start => .{ .imm = true },

        .ld => .{ .dst = true, .mem = true, .imm = true },
        .st => .{ .args = 1, .mem = true, .imm = true },

        .guest_ld => .{ .dst = true, .args = 1, .mem = true },
        .guest_st => .{ .args = 2, .mem = true },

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
    args: [MAX_ARGS]TempRef = @splat(.none),
    cond: Cond = .always,
    label: LabelRef = .none,
    mem: MemOp = .{},
    field: Field = .{},
    /// A constant whose meaning depends on the opcode: the value for `movi`,
    /// the CPU-state offset for `ld`/`st`, the return value for `exit_tb`, the
    /// helper index for `call`.
    imm: u64 = 0,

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
    pub fn hasSideEffects(self: Inst) bool {
        return switch (self.op) {
            .st, .guest_st, .guest_ld, .call, .br, .brcond, .exit_tb, .set_label, .insn_start => true,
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
