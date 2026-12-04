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

/// How long a temporary lives, following TCG's distinction. `verify`
/// enforces it, so an optimiser may rely on it.
pub const TempKind = enum {
    /// Bound to a field of the guest CPU state. Outlives the block: a write
    /// to one is a write to the machine.
    global,
    /// Lives for the whole block, across branches. For a value the lifter has
    /// to carry past a label.
    local,
    /// Dies at the next branch or label: reading one there without writing
    /// it again first is an error. The common case.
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
    /// Constants: the value (a v128 constant's low half; its pad holds the
    /// high half).
    value: u64 = 0,
    /// The second scratch slot of the v128 temp just before it: never an
    /// operand itself.
    pad: bool = false,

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
    /// An operand refers to a temporary or label the block does not have.
    TempOutOfRange,
    /// An operand's type is not the one the op works at.
    TypeMismatch,
} || op.ValidationError || Allocator.Error;

pub const VerifyError = error{
    /// A label was branched to but never placed.
    LabelNeverPlaced,
    /// An operand refers to a temporary the block does not have.
    TempOutOfRange,
    /// The block does not end in `br` or `exit_tb`. A trailing `brcond`
    /// counts as running off the end: its not-taken path has nowhere to go.
    MissingTerminator,
    /// The block has no instructions at all.
    EmptyBlock,
    /// A write to a constant.
    ConstantIsReadOnly,
    /// An operand's type is not the one the op works at.
    TypeMismatch,
    /// A temp read before anything wrote it -- or, for a `temp` (not a
    /// `local`), read after a branch or label that ended its life.
    UseBeforeDef,
    /// A forward branch jumps over an `insn_start`, which would make the
    /// retired-instruction count and the budget wrong.
    BranchSkipsInsnStart,
    /// The block has more temporaries than `verify` can check the lifetimes
    /// of without allocating. A real lifted block is far smaller; this is a
    /// runaway lifter, rejected rather than waved through.
    TooManyTemps,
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
    /// `verify` passed, and nothing was emitted since. The interpreter
    /// skips zeroing the scratch of a verified block: every read of a
    /// temp is known to follow a write.
    verified: bool = false,
    /// How many leading instructions went through `emit`, which checked
    /// each against its shape and the temp table: `verify` need not check
    /// those again.
    emitted: usize = 0,
    /// The guest instructions lifted into this block, in order: the pc of
    /// each `insn_start`. Every instruction's `src` indexes it (IR 3 part
    /// 2c), so the optimised form can still name the guest instruction an
    /// op came from -- and the engine reads it to decide whether a pc hook
    /// forces this block into the exact form (`Tb.has_hook`), so it is
    /// built on every block, not only under `-d`.
    insn_pcs: std.ArrayList(u64) = .empty,
    /// The `src` `emit` stamps on what it is given.
    cur_src: u16 = op.Inst.no_src,
    /// Constant interning: an open-addressed table of temp index + 1 (0
    /// empty), so `constant` does not scan the temp table. When it fills,
    /// `constant` falls back to the scan. Made by the first `constant`
    /// (a block that is only copied or read never has one: a Block is a
    /// small value to move about -- PLAN.md M30 SP-4).
    const_table: ?*[const_slots]u32 = null,
    const_count: u32 = 0,

    const const_slots = 256;

    pub fn init(gpa: Allocator) Block {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Block) void {
        self.temps.deinit(self.gpa);
        self.insts.deinit(self.gpa);
        self.labels.deinit(self.gpa);
        self.insn_pcs.deinit(self.gpa);
        if (self.const_table) |tab| self.gpa.destroy(tab);
        self.* = undefined;
    }

    /// A deep copy (the `verified` mark included).
    pub fn clone(self: *const Block, gpa: Allocator) Allocator.Error!Block {
        var out = Block.init(gpa);
        errdefer out.deinit();
        try out.temps.appendSlice(gpa, self.temps.items);
        try out.insts.appendSlice(gpa, self.insts.items);
        try out.labels.appendSlice(gpa, self.labels.items);
        try out.insn_pcs.appendSlice(gpa, self.insn_pcs.items);
        out.cur_src = self.cur_src;
        out.pc = self.pc;
        out.pc_end = self.pc_end;
        out.verified = self.verified;
        out.emitted = self.emitted;
        return out;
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

    /// Intern a v128 constant.
    pub fn constantV128(self: *Block, value: u128) !TempRef {
        const lo: u64 = @truncate(value);
        const hi: u64 = @truncate(value >> 64);
        const items = self.temps.items;
        for (items, 0..) |t, i| {
            if (t.kind == .constant and t.ty == .v128 and !t.pad and t.value == lo and items[i + 1].value == hi) {
                return TempRef.from(i);
            }
        }
        const ref = try self.push(.{ .kind = .constant, .ty = .v128, .value = lo });
        self.temps.items[ref.index() + 1].value = hi;
        return ref;
    }

    /// A temporary that survives across branches within the block.
    pub fn newLocal(self: *Block, ty: Type) !TempRef {
        return self.push(.{ .kind = .local, .ty = ty });
    }

    /// Intern a constant. The same value and type always yields the same
    /// temporary, which keeps dumps tidy and makes folding easier to spot.
    pub fn constant(self: *Block, ty: Type, value: u64) !TempRef {
        if (ty == .v128) return self.constantV128(value);
        const truncated = value & ty.mask();
        if (self.const_count < const_slots / 2) {
            const tab = self.const_table orelse blk: {
                const tab = try self.gpa.create([const_slots]u32);
                tab.* = @splat(0);
                self.const_table = tab;
                break :blk tab;
            };
            const key = truncated ^ (@as(u64, @intFromEnum(ty)) << 63);
            var h: usize = @intCast((key *% 0x9e37_79b9_7f4a_7c15) >> 56);
            while (true) : (h = (h + 1) % const_slots) {
                const e = tab[h];
                if (e == 0) {
                    const ref = try self.push(.{ .kind = .constant, .ty = ty, .value = truncated });
                    tab[h] = @intCast(ref.index() + 1);
                    self.const_count += 1;
                    return ref;
                }
                const t = self.temps.items[e - 1];
                if (t.ty == ty and t.value == truncated) return TempRef.from(e - 1);
            }
        }
        for (self.temps.items, 0..) |t, i| {
            if (t.kind == .constant and t.ty == ty and t.value == truncated and !t.pad) {
                return TempRef.from(i);
            }
        }
        return self.push(.{ .kind = .constant, .ty = ty, .value = truncated });
    }

    /// Append a temp; a v128 one takes a second slot, its pad, straight
    /// after it, so scratch slot n + 1 holds its high half.
    fn push(self: *Block, t: Temp) !TempRef {
        try self.temps.ensureUnusedCapacity(self.gpa, 2);
        self.temps.appendAssumeCapacity(t);
        const ref = TempRef.from(self.temps.items.len - 1);
        if (t.ty == .v128) {
            var p = t;
            p.pad = true;
            p.value = 0;
            self.temps.appendAssumeCapacity(p);
        }
        return ref;
    }

    pub fn temp(self: Block, ref: TempRef) Temp {
        return self.temps.items[ref.index()];
    }

    fn inRange(self: *const Block, ref: TempRef) bool {
        return ref.isNone() or (ref.index() < self.temps.items.len and !self.temps.items[ref.index()].pad);
    }

    /// Check an instruction's operands against the temp table: in range,
    /// not writing a constant, and of the types the op works at.
    fn checkOperands(self: *const Block, inst: Inst) (error{ TempOutOfRange, ConstantIsReadOnly, TypeMismatch })!void {
        if (!self.inRange(inst.dst) or !self.inRange(inst.dst2)) return error.TempOutOfRange;
        for (inst.args) |a| if (!self.inRange(a)) return error.TempOutOfRange;
        for ([_]TempRef{ inst.dst, inst.dst2 }) |d| {
            if (!d.isNone() and self.temps.items[d.index()].isConst()) return error.ConstantIsReadOnly;
        }

        const ty = inst.ty;
        const T = struct {
            fn is(b: *const Block, ref: TempRef, want: Type) bool {
                return ref.isNone() or b.temps.items[ref.index()].ty == want;
            }
        };
        switch (inst.op) {
            .set_label, .br, .exit_tb, .goto_tb, .lookup_and_goto_ptr, .insn_start => {},
            .extu_i32_i64, .ext_i32_i64 => {
                if (!T.is(self, inst.dst, .i64) or !T.is(self, inst.args[0], .i32)) return error.TypeMismatch;
            },
            .extrl_i64_i32, .extrh_i64_i32 => {
                if (!T.is(self, inst.dst, .i32) or !T.is(self, inst.args[0], .i64)) return error.TypeMismatch;
            },
            // The address may be either width -- it is the address space's,
            // not the value's -- but the value must match the op.
            .guest_ld => if (!T.is(self, inst.dst, ty)) return error.TypeMismatch,
            .guest_st => if (!T.is(self, inst.args[1], ty)) return error.TypeMismatch,
            // Helper arguments are the helper's business.
            .call => if (!T.is(self, inst.dst, ty)) return error.TypeMismatch,
            .guest_ld_excl => if (!T.is(self, inst.dst, ty)) return error.TypeMismatch,
            .guest_st_cond => if (!T.is(self, inst.dst, ty) or !T.is(self, inst.args[1], ty)) return error.TypeMismatch,
            .cmpxchg => if (!T.is(self, inst.dst, ty) or !T.is(self, inst.args[1], ty) or !T.is(self, inst.args[2], ty)) return error.TypeMismatch,
            .fadd, .fsub, .fmul, .fdiv, .fmin, .fmax, .fminnm, .fmaxnm, .fcmp, .fsqrt, .frint, .fcvt, .fmuladd, .fcmp_vec => {
                // Value operands in the source format's type (v128 for the
                // lane-wise forms), the control word and the flags i32; the
                // result as the op's type.
                const n = op.shapeOf(inst.op).args;
                const vt: Type = if (ty == .v128) .v128 else inst.fp.fmt.ty();
                for (inst.args[0 .. n - 1]) |a| if (!T.is(self, a, vt)) return error.TypeMismatch;
                if (!T.is(self, inst.args[n - 1], .i32) or !T.is(self, inst.dst2, .i32) or !T.is(self, inst.dst, ty)) return error.TypeMismatch;
            },
            // A scalar in, a vector out.
            .dup_vec => if (!T.is(self, inst.dst, .v128) or T.is(self, inst.args[0], .v128)) return error.TypeMismatch,
            .extract_vec => if (!T.is(self, inst.dst, ty) or !T.is(self, inst.args[0], .v128)) return error.TypeMismatch,
            .insert_vec => if (!T.is(self, inst.dst, .v128) or !T.is(self, inst.args[0], .v128) or T.is(self, inst.args[1], .v128)) return error.TypeMismatch,
            .cat_vec => if (!T.is(self, inst.dst, .v128) or !T.is(self, inst.args[0], .i64) or !T.is(self, inst.args[1], .i64)) return error.TypeMismatch,
            .ssadd_vec, .usadd_vec, .sssub_vec, .ussub_vec, .qnarrows_vec, .qnarrowu_vec, .qnarrowsu_vec => {
                if (!T.is(self, inst.dst, .v128) or !T.is(self, inst.dst2, .i32)) return error.TypeMismatch;
                for (inst.args) |a| if (!T.is(self, a, .v128)) return error.TypeMismatch;
            },
            else => {
                if (!T.is(self, inst.dst, ty) or !T.is(self, inst.dst2, ty)) return error.TypeMismatch;
                for (inst.args) |a| if (!T.is(self, a, ty)) return error.TypeMismatch;
            },
        }
    }

    // -- labels -------------------------------------------------------------

    pub fn newLabel(self: *Block) !LabelRef {
        try self.labels.append(self.gpa, .{});
        return LabelRef.from(self.labels.items.len - 1);
    }

    /// Place a label here.
    pub fn setLabel(self: *Block, label: LabelRef) !void {
        if (label.isNone() or label.index() >= self.labels.items.len) return Error.TempOutOfRange;
        const l = &self.labels.items[label.index()];
        if (l.at != null) return Error.LabelAlreadyPlaced;
        const at = self.insts.items.len;
        // Emit first: if the append fails, the label must not be left marked
        // as placed at an instruction that does not exist.
        try self.emit(.{ .op = .set_label, .label = label });
        l.at = at;
    }

    // -- emitting -----------------------------------------------------------

    /// Append an instruction, checking it against its opcode's shape and the
    /// types of its operands first.
    pub fn emit(self: *Block, inst_in: Inst) Error!void {
        self.verified = false;
        var inst = inst_in;
        if (inst.src == op.Inst.no_src) inst.src = self.cur_src;
        try inst.validate();
        try self.checkOperands(inst);
        if (!inst.label.isNone() and inst.label.index() >= self.labels.items.len) return Error.TempOutOfRange;
        const prefix = self.emitted == self.insts.items.len;
        try self.insts.append(self.gpa, inst);
        if (prefix) self.emitted += 1;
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

    /// A linkable direct exit: `slot` is 0 or 1, the two the engine can
    /// chain. (The lifter numbers them in emission order; this is for
    /// building a block by hand, and for the trace builder.)
    pub fn gotoTbSlot(self: *Block, slot: u64) !void {
        try self.emit(.{ .op = .goto_tb, .imm = slot });
    }

    /// Append a temporary exactly as another block declared it: what the
    /// trace builder uses to carry a block's temps into a joined one.
    /// Globals should be matched rather than copied -- two temps for one
    /// piece of CPU state would hide a write from the optimiser.
    pub fn cloneTemp(self: *Block, t: Temp) Allocator.Error!TempRef {
        try self.temps.append(self.gpa, t);
        self.verified = false;
        return TempRef.from(self.temps.items.len - 1);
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
    /// The result, if any, is of type `ty`.
    pub fn callHelper(self: *Block, helper: u64, ty: Type, dst: ?TempRef, args: []const TempRef, flags: op.CallFlags) !void {
        var inst = Inst{ .op = .call, .ty = ty, .imm = helper, .dst = dst orelse .none, .flags = flags };
        if (args.len > op.MAX_ARGS) return op.ValidationError.BadArgCount;
        for (args, 0..) |a, i| inst.args[i] = a;
        try self.emit(inst);
    }

    /// Mark the start of the guest instruction at `pc`. `extra` is the state
    /// the architecture needs to restart it (see `Inst.extra`).
    pub fn insnStart(self: *Block, pc: u64, extra: u32) !void {
        // The boundary belongs to the instruction it starts. One
        // allocation per block: a lifter stops at `max_block_insns`, which
        // no architecture sets above this.
        const n = self.insn_pcs.items.len;
        if (n < op.Inst.no_src) {
            if (self.insn_pcs.capacity == 0) try self.insn_pcs.ensureTotalCapacity(self.gpa, 64);
            try self.insn_pcs.append(self.gpa, pc);
            self.cur_src = @intCast(n);
        }
        try self.emit(.{ .op = .insn_start, .imm = pc, .extra = extra });
    }

    /// The guest address instruction `inst` came from, if it is known.
    pub fn srcPc(self: *const Block, inst: Inst) ?u64 {
        if (inst.src == op.Inst.no_src or inst.src >= self.insn_pcs.items.len) return null;
        return self.insn_pcs.items[inst.src];
    }

    /// A double-width result: `hi:lo = op(args)`, for `add2`, `sub2`,
    /// `mulu2` and `muls2`.
    pub fn op2(self: *Block, o: op.Opcode, ty: Type, lo: TempRef, hi: TempRef, args: []const TempRef) !void {
        var inst = Inst{ .op = o, .ty = ty, .dst = lo, .dst2 = hi };
        if (args.len > op.MAX_ARGS) return op.ValidationError.BadArgCount;
        for (args, 0..) |a, i| inst.args[i] = a;
        try self.emit(inst);
    }

    // -- checking -----------------------------------------------------------

    /// Where a label resolves to, or null if it was never placed (or does
    /// not exist).
    pub fn labelTarget(self: Block, label: LabelRef) ?usize {
        if (label.isNone() or label.index() >= self.labels.items.len) return null;
        return self.labels.items[label.index()].at;
    }

    /// Check the block as a whole: every operand in range, every label placed,
    /// and control flow that actually leaves.
    ///
    /// A lifter bug usually shows up here rather than as a wrong answer, which
    /// is the point of having it.
    pub fn verify(self: *Block) VerifyError!void {
        try self.check();
        self.verified = true;
    }

    fn check(self: *const Block) VerifyError!void {
        const insts = self.insts.items;
        if (insts.len == 0) return VerifyError.EmptyBlock;

        for (insts, 0..) |inst, i| {
            if (i >= self.emitted) {
                try inst.validate();
                self.checkOperands(inst) catch |e| return switch (e) {
                    error.TempOutOfRange => VerifyError.TempOutOfRange,
                    error.ConstantIsReadOnly => VerifyError.ConstantIsReadOnly,
                    error.TypeMismatch => VerifyError.TypeMismatch,
                };
            }
            if (!inst.label.isNone() and self.labelTarget(inst.label) == null) {
                return VerifyError.LabelNeverPlaced;
            }
        }

        switch (insts[insts.len - 1].op) {
            .br, .exit_tb, .goto_tb, .lookup_and_goto_ptr => {},
            else => return VerifyError.MissingTerminator,
        }

        // A forward branch must not jump over an `insn_start`: the
        // interpreter counts instructions as it passes them, so skipping one
        // would retire fewer than ran and let a budget overshoot.
        for (insts, 0..) |inst, i| {
            if (inst.label.isNone() or inst.op == .set_label) continue;
            const to = self.labelTarget(inst.label).?;
            if (to <= i) continue;
            for (insts[i + 1 .. to]) |between| {
                if (between.op == .insn_start) return VerifyError.BranchSkipsInsnStart;
            }
        }

        try self.checkLifetimes();
    }

    /// Every temp is written before it is read, in instruction order; and a
    /// `temp` (as opposed to a `local`) is written again after any branch or
    /// label before it is read. Checked in linear order, which is stricter
    /// than dominance but is what a lifter produces anyway.
    fn checkLifetimes(self: Block) VerifyError!void {
        const n = self.temps.items.len;
        // Generation per temp: the basic-block number it was last written in,
        // or maxInt for never.
        // A fixed buffer keeps `verify` allocation-free. A lifted block of 64
        // instructions uses well under this; a larger one is refused rather
        // than waved through.
        var gen_buf: [4096]u32 = undefined;
        if (n > gen_buf.len) return VerifyError.TooManyTemps;
        const gens = gen_buf[0..n];
        @memset(gens, std.math.maxInt(u32));

        // Locals: written on every path to each read, a forward must-be-
        // defined dataflow (the interpreter does not zero a verified
        // block's scratch, so a read on a path that skipped the write would
        // see the previous block's value). Bit `lbit[t]` per local; at a
        // label, the intersection over the fall-through and every branch
        // to it. A label a backward branch reaches starts from an optimistic
        // guess, narrowed pass by pass until it holds.
        var lbit_buf: [4096]u8 = undefined;
        const lbit = lbit_buf[0..n];
        var nlocals: usize = 0;
        for (self.temps.items, 0..) |t, i| {
            lbit[i] = 0xff;
            if (t.kind == .local and !t.pad) {
                if (nlocals == @bitSizeOf(LocalMask)) return VerifyError.TooManyTemps;
                lbit[i] = @intCast(nlocals);
                nlocals += 1;
            }
        }
        if (self.labels.items.len > max_labels) return VerifyError.TooManyTemps;
        var guess_buf: [max_labels]LocalMask = undefined;
        const guess = guess_buf[0..self.labels.items.len];
        @memset(guess, std.math.maxInt(LocalMask));
        var passes: u32 = 0;
        while (true) : (passes += 1) {
            if (passes == 32) return VerifyError.TooManyTemps;
            // Nothing to guess without locals or labels: one pass.
            const final = try self.lifetimePass(gens, lbit, guess, nlocals);
            if (final) return;
        }
    }

    const LocalMask = u128;
    const max_labels = 256;

    /// One pass of `checkLifetimes` over the block with `guess` as the
    /// locals defined at each label. Returns true when the guesses held (the
    /// errors it found are real), after narrowing any that did not.
    fn lifetimePass(self: Block, gens: []u32, lbit: []const u8, guess: []LocalMask, nlocals: usize) VerifyError!bool {
        @memset(gens, std.math.maxInt(u32));
        const all: LocalMask = std.math.maxInt(LocalMask);
        const nl = if (nlocals == 0) 0 else self.labels.items.len;
        var at_buf: [max_labels]LocalMask = undefined;
        var fall_buf: [max_labels]LocalMask = undefined;
        var entry_buf: [max_labels]LocalMask = undefined;
        const at_label = at_buf[0..nl];
        const fall = fall_buf[0..nl];
        const entry = entry_buf[0..nl];
        @memset(at_label, all);
        @memset(fall, all);
        @memset(entry, all);
        var defined: LocalMask = 0;
        var reachable = true;
        var err: ?VerifyError = null;

        var bb: u32 = 0;
        for (self.insts.items) |inst| {
            if (inst.op == .set_label and nl != 0) {
                const l = inst.label.index();
                fall[l] = if (reachable) defined else all;
                // Branches from before this point are in `at_label`; the
                // guess stands in for those from after it.
                entry[l] = fall[l] & at_label[l] & guess[l];
                defined = entry[l];
                reachable = true;
            }
            for (inst.args) |a| {
                if (a.isNone()) continue;
                const t = self.temps.items[a.index()];
                switch (t.kind) {
                    .global, .constant => {},
                    .local => if (defined & (@as(LocalMask, 1) << @intCast(lbit[a.index()])) == 0) {
                        err = err orelse VerifyError.UseBeforeDef;
                    },
                    .temp => if (gens[a.index()] != bb) {
                        err = err orelse VerifyError.UseBeforeDef;
                    },
                }
            }
            for ([_]TempRef{ inst.dst, inst.dst2 }) |d| {
                if (d.isNone()) continue;
                gens[d.index()] = bb;
                if (lbit[d.index()] != 0xff) defined |= @as(LocalMask, 1) << @intCast(lbit[d.index()]);
            }
            switch (inst.op) {
                .br, .brcond => {
                    if (nl != 0) at_label[inst.label.index()] &= defined;
                    if (inst.op == .br) reachable = false;
                },
                .exit_tb, .goto_tb, .lookup_and_goto_ptr => reachable = false,
                else => {},
            }
            switch (inst.op) {
                .set_label, .br, .brcond => bb += 1,
                else => {},
            }
        }
        // Every branch has now been seen: did each label's guess hold?
        var held = true;
        for (0..nl) |l| {
            const truth = fall[l] & at_label[l];
            if (entry[l] & ~truth != 0) {
                guess[l] = truth;
                held = false;
            }
        }
        if (!held) return false;
        if (err) |e| return e;
        return true;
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
    try b.movi(.i64, addr, 0x1000);
    try b.guestLoad(.i64, t0, addr, .{ .size = .l, .signed = true });
    try b.guestStore(.i64, addr, t0, .{ .size = .w });
    try b.call(7);
    try b.setLabel(loop);
    try b.movi(.i64, t0, 3);
    try b.brcond(.i64, .ltu, t0, one, loop);
    try b.exitTb(0);

    try b.verify();
    try testing.expectEqual(17, b.insts.items.len);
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

test "a block ending in a conditional branch runs off the end" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t = try b.newTemp(.i32);
    const l = try b.newLabel();
    try b.setLabel(l);
    try b.movi(.i32, t, 1);
    try b.brcond(.i32, .ne, t, try b.constant(.i32, 0), l);
    try testing.expectError(VerifyError.MissingTerminator, b.verify());
}

test "operand types must match the op" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const a = try b.newTemp(.i32);
    const w = try b.newTemp(.i64);
    try b.movi(.i32, a, 1);
    try testing.expectError(Error.TypeMismatch, b.binop(.add, .i64, w, a, a));
    // A conversion op is how widths meet.
    try b.unop(.extu_i32_i64, .i64, w, a);
    try testing.expectError(Error.TypeMismatch, b.unop(.extu_i32_i64, .i64, a, w));
}

test "a temp read before it is written is caught" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t = try b.newTemp(.i32);
    const g = try b.addGlobal("r0", .i32, 0);
    try b.mov(.i32, g, t);
    try b.exitTb(0);
    try testing.expectError(VerifyError.UseBeforeDef, b.verify());
}

test "a temp dies at a label, a local does not" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const g = try b.addGlobal("r0", .i32, 0);
    const t = try b.newTemp(.i32);
    const loc = try b.newLocal(.i32);
    const l = try b.newLabel();
    try b.movi(.i32, t, 1);
    try b.movi(.i32, loc, 1);
    try b.setLabel(l);
    try b.mov(.i32, g, loc);
    try b.exitTb(0);
    try b.verify();

    // Now read the temp across the label.
    b.insts.items[b.insts.items.len - 2].args[0] = t;
    try testing.expectError(VerifyError.UseBeforeDef, b.verify());
}

test "a forward branch may not skip an instruction boundary" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const l = try b.newLabel();
    try b.insnStart(0x100, 0);
    try b.br(l);
    try b.insnStart(0x102, 0);
    try b.setLabel(l);
    try b.exitTb(0);
    try testing.expectError(VerifyError.BranchSkipsInsnStart, b.verify());
}

test "an out-of-range destination is refused at emit, not a panic" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    try testing.expectError(Error.TempOutOfRange, b.emit(.{ .op = .movi, .ty = .i64, .dst = TempRef.from(5) }));
    try testing.expectError(Error.TempOutOfRange, b.setLabel(LabelRef.from(3)));
    try testing.expect(b.labelTarget(LabelRef.from(3)) == null);
}

test "a local written only on a path a branch skips is a use before def" {
    // The proofreader's c0t: `brcond -> skip; movi loc, 5; skip: mov r0,
    // loc` read stale scratch once verified blocks stopped being zeroed.
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r0 = try b.addGlobal("r0", .i32, 0);
    const loc = try b.newLocal(.i32);
    const skip = try b.newLabel();
    try b.insnStart(0x100, 0);
    try b.brcond(.i32, .eq, r0, try b.constant(.i32, 0), skip);
    try b.movi(.i32, loc, 5);
    try b.setLabel(skip);
    try b.mov(.i32, r0, loc);
    try b.exitTb(0);
    try testing.expectError(VerifyError.UseBeforeDef, b.verify());

    // Written on both paths, it verifies.
    var c = Block.init(testing.allocator);
    defer c.deinit();
    const c0 = try c.addGlobal("r0", .i32, 0);
    const cl = try c.newLocal(.i32);
    const cs = try c.newLabel();
    try c.insnStart(0x100, 0);
    try c.movi(.i32, cl, 1);
    try c.brcond(.i32, .eq, c0, try c.constant(.i32, 0), cs);
    try c.movi(.i32, cl, 5);
    try c.setLabel(cs);
    try c.mov(.i32, c0, cl);
    try c.exitTb(0);
    try c.verify();
}
