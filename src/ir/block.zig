//! Translation blocks: the unit ladybug lifts guest code into.
//!
//! A block holds its own temporaries, labels and instructions, and corresponds
//! to a run of guest instructions ending at a branch, a call, or anything the
//! lifter decides it cannot continue past. Nothing is shared between blocks
//! except globals, which name locations in the guest CPU state.

const std = @import("std");
const Allocator = std.mem.Allocator;

const op = @import("op.zig");
const Inst = op.Inst;
const Type = op.Type;
const Cond = op.Cond;
const MemOp = op.MemOp;
const TempRef = op.TempRef;
const LabelRef = op.LabelRef;

/// How long a temporary lives, following TCG's distinction.
pub const TempKind = enum {
    /// Bound to a field of the guest CPU state. Outlives the block: a write
    /// to one is a write to the machine.
    global,
    /// Lives for the whole block, across branches. For a value the lifter has
    /// to carry past a label.
    local,
    /// Dies at the next branch or label. The common case.
    temp,
    /// An immediate. Read-only, and interned so that the same value is the
    /// same temporary.
    constant,
};

pub const Temp = struct {
    kind: TempKind,
    ty: Type,
    /// Globals: byte offset into the guest CPU state.
    offset: u32 = 0,
    /// Globals: the name to print, which is what makes a dump readable.
    name: []const u8 = "",
    /// Constants: the value.
    value: u64 = 0,

    pub fn isConst(self: Temp) bool {
        return self.kind == .constant;
    }
};

pub const Label = struct {
    /// Index of the `set_label` that places it, or null while unplaced.
    at: ?usize = null,
};

pub const Error = error{
    /// A label was placed twice.
    LabelAlreadyPlaced,
    /// A write to a constant, which has no storage.
    ConstantIsReadOnly,
} || op.ValidationError || Allocator.Error;

pub const VerifyError = error{
    /// A label was branched to but never placed.
    LabelNeverPlaced,
    /// An operand refers to a temporary the block does not have.
    TempOutOfRange,
    /// The block runs off the end instead of branching or exiting.
    MissingTerminator,
    /// The block has no instructions at all.
    EmptyBlock,
} || op.ValidationError;

pub const Block = struct {
    gpa: Allocator,
    temps: std.ArrayList(Temp) = .empty,
    insts: std.ArrayList(Inst) = .empty,
    labels: std.ArrayList(Label) = .empty,
    /// Guest address this block starts at.
    pc: u64 = 0,
    /// One past the last guest byte it covers.
    pc_end: u64 = 0,

    pub fn init(gpa: Allocator) Block {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Block) void {
        self.temps.deinit(self.gpa);
        self.insts.deinit(self.gpa);
        self.labels.deinit(self.gpa);
        self.* = undefined;
    }

    // -- temporaries --------------------------------------------------------

    /// Declare a global: a named location in the guest CPU state.
    ///
    /// Globals are how the IR touches the machine. `rax` is a global at
    /// whatever offset the CPU state puts it; assigning to it is what makes a
    /// lifted `mov rax, 1` mean anything.
    pub fn addGlobal(self: *Block, name: []const u8, ty: Type, offset: u32) !TempRef {
        return self.push(.{ .kind = .global, .ty = ty, .name = name, .offset = offset });
    }

    /// A temporary that dies at the next branch or label.
    pub fn newTemp(self: *Block, ty: Type) !TempRef {
        return self.push(.{ .kind = .temp, .ty = ty });
    }

    /// A temporary that survives across branches within the block.
    pub fn newLocal(self: *Block, ty: Type) !TempRef {
        return self.push(.{ .kind = .local, .ty = ty });
    }

    /// Intern a constant. The same value and type always yields the same
    /// temporary, which keeps dumps tidy and makes folding easier to spot.
    pub fn constant(self: *Block, ty: Type, value: u64) !TempRef {
        const truncated = value & ty.mask();
        for (self.temps.items, 0..) |t, i| {
            if (t.kind == .constant and t.ty == ty and t.value == truncated) {
                return TempRef.from(i);
            }
        }
        return self.push(.{ .kind = .constant, .ty = ty, .value = truncated });
    }

    fn push(self: *Block, t: Temp) !TempRef {
        try self.temps.append(self.gpa, t);
        return TempRef.from(self.temps.items.len - 1);
    }

    pub fn temp(self: Block, ref: TempRef) Temp {
        return self.temps.items[ref.index()];
    }

    // -- labels -------------------------------------------------------------

    pub fn newLabel(self: *Block) !LabelRef {
        try self.labels.append(self.gpa, .{});
        return LabelRef.from(self.labels.items.len - 1);
    }

    /// Place a label here.
    pub fn setLabel(self: *Block, label: LabelRef) !void {
        const l = &self.labels.items[label.index()];
        if (l.at != null) return Error.LabelAlreadyPlaced;
        l.at = self.insts.items.len;
        try self.emit(.{ .op = .set_label, .label = label });
    }

    // -- emitting -----------------------------------------------------------

    /// Append an instruction, checking it against its opcode's shape first.
    pub fn emit(self: *Block, inst: Inst) !void {
        try inst.validate();
        if (!inst.dst.isNone() and self.temp(inst.dst).isConst()) {
            return Error.ConstantIsReadOnly;
        }
        try self.insts.append(self.gpa, inst);
    }

    pub fn unop(self: *Block, o: op.Opcode, ty: Type, dst: TempRef, a: TempRef) !void {
        try self.emit(.{ .op = o, .ty = ty, .dst = dst, .args = .{ a, .none, .none, .none } });
    }

    pub fn binop(self: *Block, o: op.Opcode, ty: Type, dst: TempRef, a: TempRef, b: TempRef) !void {
        try self.emit(.{ .op = o, .ty = ty, .dst = dst, .args = .{ a, b, .none, .none } });
    }

    pub fn mov(self: *Block, ty: Type, dst: TempRef, src: TempRef) !void {
        try self.unop(.mov, ty, dst, src);
    }

    pub fn movi(self: *Block, ty: Type, dst: TempRef, value: u64) !void {
        try self.emit(.{ .op = .movi, .ty = ty, .dst = dst, .imm = value & ty.mask() });
    }

    pub fn deposit(self: *Block, ty: Type, dst: TempRef, a: TempRef, b: TempRef, pos: u8, len: u8) !void {
        try self.emit(.{
            .op = .deposit,
            .ty = ty,
            .dst = dst,
            .args = .{ a, b, .none, .none },
            .field = .{ .pos = pos, .len = len },
        });
    }

    pub fn extract(self: *Block, ty: Type, dst: TempRef, a: TempRef, pos: u8, len: u8, signed: bool) !void {
        try self.emit(.{
            .op = if (signed) .sextract else .extract,
            .ty = ty,
            .dst = dst,
            .args = .{ a, .none, .none, .none },
            .field = .{ .pos = pos, .len = len },
        });
    }

    pub fn setcond(self: *Block, ty: Type, cond: Cond, dst: TempRef, a: TempRef, b: TempRef) !void {
        try self.emit(.{
            .op = .setcond,
            .ty = ty,
            .dst = dst,
            .args = .{ a, b, .none, .none },
            .cond = cond,
        });
    }

    /// `dst = (a cond b) ? if_true : if_false`
    pub fn movcond(
        self: *Block,
        ty: Type,
        cond: Cond,
        dst: TempRef,
        a: TempRef,
        b: TempRef,
        if_true: TempRef,
        if_false: TempRef,
    ) !void {
        try self.emit(.{
            .op = .movcond,
            .ty = ty,
            .dst = dst,
            .args = .{ a, b, if_true, if_false },
            .cond = cond,
        });
    }

    pub fn br(self: *Block, label: LabelRef) !void {
        try self.emit(.{ .op = .br, .label = label });
    }

    pub fn brcond(self: *Block, ty: Type, cond: Cond, a: TempRef, b: TempRef, label: LabelRef) !void {
        try self.emit(.{
            .op = .brcond,
            .ty = ty,
            .args = .{ a, b, .none, .none },
            .cond = cond,
            .label = label,
        });
    }

    pub fn exitTb(self: *Block, value: u64) !void {
        try self.emit(.{ .op = .exit_tb, .imm = value });
    }

    /// Read the guest CPU state at `offset` into `dst`.
    pub fn loadState(self: *Block, ty: Type, dst: TempRef, offset: u32, mem: MemOp) !void {
        try self.emit(.{ .op = .ld, .ty = ty, .dst = dst, .mem = mem, .imm = offset });
    }

    /// Write `src` to the guest CPU state at `offset`.
    pub fn storeState(self: *Block, ty: Type, src: TempRef, offset: u32, mem: MemOp) !void {
        try self.emit(.{
            .op = .st,
            .ty = ty,
            .args = .{ src, .none, .none, .none },
            .mem = mem,
            .imm = offset,
        });
    }

    /// `dst = [addr]` in the guest's address space.
    pub fn guestLoad(self: *Block, ty: Type, dst: TempRef, addr: TempRef, mem: MemOp) !void {
        try self.emit(.{
            .op = .guest_ld,
            .ty = ty,
            .dst = dst,
            .args = .{ addr, .none, .none, .none },
            .mem = mem,
        });
    }

    /// `[addr] = value` in the guest's address space.
    pub fn guestStore(self: *Block, ty: Type, addr: TempRef, value: TempRef, mem: MemOp) !void {
        try self.emit(.{
            .op = .guest_st,
            .ty = ty,
            .args = .{ addr, value, .none, .none },
            .mem = mem,
        });
    }

    pub fn call(self: *Block, helper: u64) !void {
        try self.emit(.{ .op = .call, .imm = helper });
    }

    /// `dst = helper(args...)`, or just `helper(args...)` with no result.
    pub fn callHelper(self: *Block, helper: u64, dst: ?TempRef, args: []const TempRef) !void {
        var inst = Inst{ .op = .call, .imm = helper, .dst = dst orelse .none };
        if (args.len > op.MAX_ARGS) return op.ValidationError.BadArgCount;
        for (args, 0..) |a, i| inst.args[i] = a;
        try self.emit(inst);
    }

    /// Mark the start of the guest instruction at `pc`.
    pub fn insnStart(self: *Block, pc: u64) !void {
        try self.emit(.{ .op = .insn_start, .imm = pc });
    }

    // -- checking -----------------------------------------------------------

    /// Where a label resolves to, or null if it was never placed.
    pub fn labelTarget(self: Block, label: LabelRef) ?usize {
        return self.labels.items[label.index()].at;
    }

    /// Check the block as a whole: every operand in range, every label placed,
    /// and control flow that actually leaves.
    ///
    /// A lifter bug usually shows up here rather than as a wrong answer, which
    /// is the point of having it.
    pub fn verify(self: Block) VerifyError!void {
        if (self.insts.items.len == 0) return VerifyError.EmptyBlock;

        for (self.insts.items) |inst| {
            try inst.validate();
            if (!inst.dst.isNone() and inst.dst.index() >= self.temps.items.len) {
                return VerifyError.TempOutOfRange;
            }
            for (inst.args) |a| {
                if (!a.isNone() and a.index() >= self.temps.items.len) {
                    return VerifyError.TempOutOfRange;
                }
            }
            if (!inst.label.isNone() and self.labelTarget(inst.label) == null) {
                return VerifyError.LabelNeverPlaced;
            }
        }

        if (!self.insts.items[self.insts.items.len - 1].isTerminator()) {
            return VerifyError.MissingTerminator;
        }
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "globals carry a name and a CPU-state offset" {
    var b = Block.init(testing.allocator);
    defer b.deinit();

    const rax = try b.addGlobal("rax", .i64, 0);
    const rbx = try b.addGlobal("rbx", .i64, 8);

    try testing.expectEqual(TempKind.global, b.temp(rax).kind);
    try testing.expectEqualStrings("rax", b.temp(rax).name);
    try testing.expectEqual(8, b.temp(rbx).offset);
    try testing.expect(!b.temp(rax).isConst());
}

test "constants are interned by value and type" {
    var b = Block.init(testing.allocator);
    defer b.deinit();

    const a = try b.constant(.i64, 42);
    const again = try b.constant(.i64, 42);
    try testing.expectEqual(a, again);

    // A different value, and the same value at a different width, are both
    // distinct temporaries.
    try testing.expect(a != try b.constant(.i64, 43));
    try testing.expect(a != try b.constant(.i32, 42));
    try testing.expectEqual(3, b.temps.items.len);
}

test "constants are truncated to their type" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const c = try b.constant(.i32, 0xdead_beef_cafe);
    try testing.expectEqual(0xbeef_cafe, b.temp(c).value);
}

test "emitting validates against the opcode's shape" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);

    // `add` needs two source operands.
    try testing.expectError(op.ValidationError.BadArgCount, b.emit(.{
        .op = .add,
        .dst = t0,
        .args = .{ t0, .none, .none, .none },
    }));
    try testing.expectEqual(0, b.insts.items.len);
}

test "a constant cannot be written to" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const c = try b.constant(.i64, 1);
    const t0 = try b.newTemp(.i64);
    try testing.expectError(Error.ConstantIsReadOnly, b.binop(.add, .i64, c, t0, t0));
}

test "a label can only be placed once" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const l = try b.newLabel();

    try b.setLabel(l);
    try testing.expectEqual(0, b.labelTarget(l).?);
    try testing.expectError(Error.LabelAlreadyPlaced, b.setLabel(l));
}

test "a label records the instruction it sits at" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    const l = try b.newLabel();

    try b.movi(.i64, t0, 1);
    try b.movi(.i64, t0, 2);
    try b.setLabel(l);
    try testing.expectEqual(2, b.labelTarget(l).?);
}

test "a well-formed block verifies" {
    var b = Block.init(testing.allocator);
    defer b.deinit();

    const rax = try b.addGlobal("rax", .i64, 0);
    const t0 = try b.newTemp(.i64);
    try b.movi(.i64, t0, 42);
    try b.mov(.i64, rax, t0);
    try b.exitTb(0);

    try b.verify();
}

test "verification catches a block that runs off the end" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    try b.movi(.i64, t0, 1);
    try testing.expectError(VerifyError.MissingTerminator, b.verify());
}

test "verification catches an empty block" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    try testing.expectError(VerifyError.EmptyBlock, b.verify());
}

test "verification catches a label that was never placed" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const l = try b.newLabel();
    try b.br(l);
    try testing.expectError(VerifyError.LabelNeverPlaced, b.verify());

    // Placing it makes the block sound. `set_label` is itself a terminator
    // only in the sense that the block must still end in one, so add an exit.
    try b.setLabel(l);
    try b.exitTb(0);
    try b.verify();
}

test "verification catches an operand that points at nothing" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t0 = try b.newTemp(.i64);
    try b.movi(.i64, t0, 1);
    // Reach past the end of the temp table by hand; `emit` cannot catch this
    // because the reference is well-formed, just out of range.
    try b.insts.append(b.gpa, .{
        .op = .mov,
        .dst = t0,
        .args = .{ TempRef.from(99), .none, .none, .none },
    });
    try b.exitTb(0);
    try testing.expectError(VerifyError.TempOutOfRange, b.verify());
}

test "the builder covers the operand shapes the lifter will need" {
    var b = Block.init(testing.allocator);
    defer b.deinit();

    const rax = try b.addGlobal("rax", .i64, 0);
    const t0 = try b.newTemp(.i64);
    const t1 = try b.newTemp(.i64);
    const addr = try b.newTemp(.i64);
    const one = try b.constant(.i64, 1);
    const loop = try b.newLabel();

    try b.movi(.i64, t0, 0x10);
    try b.binop(.add, .i64, t1, t0, one);
    try b.unop(.neg, .i64, t1, t1);
    // A write to `al`: eight bits deposited at zero, the rest of rax kept.
    try b.deposit(.i64, rax, rax, t1, 0, 8);
    try b.extract(.i64, t0, rax, 8, 8, false);
    try b.setcond(.i64, .eq, t0, t0, one);
    try b.movcond(.i64, .ne, t0, t0, one, t1, one);
    try b.loadState(.i64, t0, 0, .{ .size = .q });
    try b.storeState(.i64, t0, 8, .{ .size = .q });
    try b.guestLoad(.i64, t0, addr, .{ .size = .l, .signed = true });
    try b.guestStore(.i64, addr, t0, .{ .size = .w });
    try b.call(7);
    try b.setLabel(loop);
    try b.brcond(.i64, .ltu, t0, one, loop);
    try b.exitTb(0);

    try b.verify();
    try testing.expectEqual(15, b.insts.items.len);
}

test "a block records the guest range it came from" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    b.pc = 0x10_0000;
    b.pc_end = 0x10_0008;
    try b.exitTb(0);
    try b.verify();
    try testing.expectEqual(8, b.pc_end - b.pc);
}
