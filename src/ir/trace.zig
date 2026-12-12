//! Superblock traces (M12.P S1): the lifted IR of a chain of blocks,
//! concatenated into one block so that the optimiser sees the chain as a
//! unit and the engine's per-block work happens once for the whole chain
//! rather than once per block.
//!
//! What a trace changes, and what it must not. The engine's loop between
//! blocks checks interrupts, the budget, code writes, flushes and hooks,
//! looks the next block up, picks its form and dispatches it; on a short
//! block that is a real fraction of the work. A trace does it once. The
//! optimiser also gets to see across the join: a flag computed at the end
//! of one block and overwritten at the start of the next is dead, which
//! it could not know block by block.
//!
//! The rules a trace has to keep, which is what makes this safe:
//!
//!  - **Every exit is still an exit.** The joined block's own direct exits
//!    (`goto_tb` 0 and 1) stay linkable, so chaining still works from the
//!    end of a trace. Every exit *inside* the trace -- the head's other
//!    way out -- becomes `lookup_and_goto_ptr`, the IR's "the pc is set,
//!    find the block yourself" exit, which the engine already handles and
//!    the optimiser already treats as a point where everything is written
//!    back. So a side exit leaves the machine exactly as the block
//!    boundary it replaced would have.
//!  - **Instruction boundaries survive.** The `insn_start` of every guest
//!    instruction comes across with its pc and its architecture extra
//!    word, so a stop in the middle of a trace -- a fault, a budget, an
//!    interrupt, a watchpoint -- restarts the instruction it stopped in,
//!    as it does in a single block.
//!  - **Globals are shared, not copied.** The tail's globals are mapped
//!    onto the head's by offset and type: two temps for one piece of CPU
//!    state would let the optimiser think a write to one is invisible to
//!    the other.
//!
//! What a trace is *not* used for is the engine's business (anything that
//! needs the exact form -- tracing, taint, a breakpoint, a watchpoint, an
//! instruction hook in its range), and a trace dies with its blocks.

const std = @import("std");
const Allocator = std.mem.Allocator;

const block_mod = @import("block.zig");
const Block = block_mod.Block;
const op = @import("op.zig");
const TempRef = op.TempRef;
const LabelRef = op.LabelRef;

pub const Error = error{
    /// The head has no such direct exit.
    NoSuchExit,
    /// A block that does not end in a way a trace can join (a computed
    /// jump, a helper that may redirect, no exit at all).
    NotJoinable,
} || Allocator.Error || block_mod.Error;

/// Join `tail` onto `head` at `head`'s direct exit `slot`, returning the
/// concatenated block. The caller owns it.
///
/// The result starts where `head` starts and runs into `tail` wherever
/// `head` would have exited through `slot`.
pub fn concat(gpa: Allocator, head: *const Block, tail: *const Block, slot: u64, clock_helper: ?u64) Error!Block {
    // Where the head's exits are, and which one we are joining at.
    var join: ?usize = null;
    for (head.insts.items, 0..) |inst, i| {
        if (inst.op == .goto_tb and inst.imm == slot) join = i;
    }
    const join_at = join orelse return Error.NoSuchExit;

    var out = try head.clone(gpa);
    errdefer out.deinit();

    // The tail's body goes after everything the head emitted, under a
    // label the join branches to.
    const entry = try out.newLabel();

    // The head's exits: the one we join becomes a branch into the tail,
    // and any other direct exit becomes a side exit, because the two
    // linkable slots now belong to the tail.
    for (out.insts.items, 0..) |*inst, i| {
        if (inst.op != .goto_tb) continue;
        if (i == join_at) {
            inst.* = .{ .op = .br, .label = entry, .src = inst.src };
        } else {
            inst.* = .{ .op = .lookup_and_goto_ptr, .src = inst.src };
        }
    }

    // Map the tail's temps onto the trace's.
    const map = try gpa.alloc(TempRef, tail.temps.items.len);
    defer gpa.free(map);
    for (tail.temps.items, 0..) |t, i| {
        if (t.kind == .global) {
            map[i] = (try findGlobal(&out, t)) orelse try out.cloneTemp(t);
        } else {
            map[i] = try out.cloneTemp(t);
        }
    }

    const label_base = out.labels.items.len;
    const src_base = out.insn_pcs.items.len;
    try out.labels.appendSlice(gpa, tail.labels.items);
    try out.insn_pcs.appendSlice(gpa, tail.insn_pcs.items);

    // The tail's body, with every operand remapped.
    try out.setLabel(entry);
    // The boundary the trace swallowed: tell the engine, so the machine
    // clock a device reads in the rest of the trace is the one it would
    // have seen as this block's own, and so that code the head just wrote
    // or a stop a hook asked for ends the trace here. Touches no guest
    // state, so the optimiser need not write anything back around it.
    // The engine also ends the trace here for a deadline that has come
    // due: one a device armed when the trace reached it (a timer set from
    // a write) is not one the engine saw as the trace began, and may fall
    // at any boundary after. So: at every boundary once the trace has
    // had an access or a helper anywhere before it, or has one in the
    // tail (which could read the clock). A trace of nothing but
    // arithmetic and branches has nothing to tell and arms nothing.
    if (clock_helper) |h| {
        if (touches(head.insts.items, h) or touches(tail.insts.items, h))
            try out.callHelper(h, .i32, null, &.{}, .{ .reads_globals = false, .writes_globals = false });
    }
    const inst_base = out.insts.items.len;
    for (tail.insts.items) |src_inst| {
        var inst = src_inst;
        inst.dst = mapTemp(map, inst.dst);
        inst.dst2 = mapTemp(map, inst.dst2);
        for (&inst.args) |*a| a.* = mapTemp(map, a.*);
        if (!inst.label.isNone()) inst.label = LabelRef.from(inst.label.index() + label_base);
        if (inst.src != op.Inst.no_src) inst.src = @intCast(inst.src + src_base);
        try out.insts.append(gpa, inst);
    }
    // The appended labels are placed where the tail placed them.
    for (tail.labels.items, 0..) |l, i| {
        if (l.at) |at| out.labels.items[label_base + i].at = at + inst_base;
    }

    // The trace covers both: a write anywhere in either block's bytes has
    // to invalidate it, and the engine checks the widest range.
    out.pc = head.pc;
    out.pc_end = @max(head.pc_end, tail.pc_end);
    out.verified = false;
    out.emitted = 0;
    return out;
}

/// Could any of `insts` reach a device, a hook or the address space's
/// code tracking: a guest access (a compare-and-swap among them), or a
/// helper other than the clock sync?
fn touches(insts: []const op.Inst, clock_helper: u64) bool {
    for (insts) |inst| switch (inst.op) {
        .guest_ld, .guest_st, .guest_ld_excl, .guest_st_cond, .cmpxchg => return true,
        .call => if (inst.imm != clock_helper) return true,
        else => {},
    };
    return false;
}

fn mapTemp(map: []const TempRef, t: TempRef) TempRef {
    if (t.isNone()) return t;
    const i = t.index();
    return if (i < map.len) map[i] else t;
}

/// The same global in `b`: a global is a piece of CPU state, identified by
/// where it lives, not by which block named it.
fn findGlobal(b: *Block, want: block_mod.Temp) Allocator.Error!?TempRef {
    for (b.temps.items, 0..) |t, i| {
        if (t.kind == .global and t.offset == want.offset and t.ty == want.ty) return TempRef.from(i);
    }
    return null;
}

/// How many guest instructions a block holds (its `insn_start`s).
pub fn insnCount(b: *const Block) u64 {
    var n: u64 = 0;
    for (b.insts.items) |inst| {
        if (inst.op == .insn_start) n += 1;
    }
    return n;
}

/// Can a block be the head of a trace at `slot` -- does it have that
/// direct exit at all?
pub fn joinableAt(b: *const Block, slot: u64) bool {
    for (b.insts.items) |inst| {
        if (inst.op == .goto_tb and inst.imm == slot) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------

const testing = std.testing;
const interp = @import("interp.zig");
const opt = @import("opt.zig");

fn runBlock(b: *const Block, state: []u8) !interp.Exit {
    const Mem = struct {
        fn load(_: *anyopaque, _: u64, _: interp.AccessInfo) interp.MemError!u64 {
            return 7;
        }
        fn store(_: *anyopaque, _: u64, _: interp.AccessInfo, _: u64) interp.MemError!void {}
    };
    var dummy: u8 = 0;
    var env = interp.Env{ .state = state, .memory = .{ .ctx = &dummy, .load = Mem.load, .store = Mem.store } };
    var scratch: [256]u64 = undefined;
    return interp.run(b, &env, &scratch);
}

/// `pc = x; r0 = r0 + k;` then a direct exit (slot 0).
fn straightBlock(gpa: Allocator, pc: u64, k: u32, next_pc: u32) !Block {
    var b = Block.init(gpa);
    const r0 = try b.addGlobal("r0", .i32, 0);
    const r15 = try b.addGlobal("pc", .i32, 4);
    try b.insnStart(pc, 0);
    const t = try b.newTemp(.i32);
    try b.binop(.add, .i32, t, r0, try b.constant(.i32, k));
    try b.mov(.i32, r0, t);
    try b.mov(.i32, r15, try b.constant(.i32, next_pc));
    try b.gotoTbSlot(0);
    b.pc = pc;
    b.pc_end = pc + 4;
    try b.verify();
    return b;
}

test "a trace runs both blocks, and leaves the state they would have" {
    const gpa = testing.allocator;
    var head = try straightBlock(gpa, 0x100, 3, 0x104);
    defer head.deinit();
    var tail = try straightBlock(gpa, 0x104, 5, 0x108);
    defer tail.deinit();

    var t = try concat(gpa, &head, &tail, 0, null);
    defer t.deinit();
    try t.verify();
    try testing.expectEqual(0x100, t.pc);
    try testing.expectEqual(2, insnCount(&t));

    // Separately: r0 += 3 then r0 += 5, ending with pc = 0x108.
    var s1: [8]u8 = @splat(0);
    _ = try runBlock(&head, &s1);
    _ = try runBlock(&tail, &s1);
    // As one trace.
    var s2: [8]u8 = @splat(0);
    const exit = try runBlock(&t, &s2);
    try testing.expectEqualSlices(u8, &s1, &s2);
    try testing.expectEqual(8, std.mem.readInt(u32, s2[0..4], .little));
    try testing.expectEqual(0x108, std.mem.readInt(u32, s2[4..8], .little));
    // It left through the tail's own exit, which is still linkable.
    try testing.expect(exit == .goto_tb);
}

test "a join tells the engine about the boundary only where something could notice" {
    const gpa = testing.allocator;
    const clock: u64 = 7;
    const syncs = struct {
        fn n(b: *const Block) usize {
            var k: usize = 0;
            for (b.insts.items) |inst| {
                if (inst.op == .call and inst.imm == clock) k += 1;
            }
            return k;
        }
    }.n;
    var a = try straightBlock(gpa, 0x100, 3, 0x104);
    defer a.deinit();
    var b = try straightBlock(gpa, 0x104, 5, 0x108);
    defer b.deinit();
    // Arithmetic into arithmetic: nothing to tell.
    var ab = try concat(gpa, &a, &b, 0, clock);
    defer ab.deinit();
    try testing.expectEqual(0, syncs(&ab));

    // A tail that reads memory, which could be a device reading the clock.
    var c = Block.init(gpa);
    defer c.deinit();
    {
        const r0 = try c.addGlobal("r0", .i32, 0);
        const r15 = try c.addGlobal("pc", .i32, 4);
        try c.insnStart(0x108, 0);
        try c.guestLoad(.i32, r0, try c.constant(.i32, 0x4000_0000), .{ .size = .l });
        try c.mov(.i32, r15, try c.constant(.i32, 0x10c));
        try c.gotoTbSlot(0);
        c.pc = 0x108;
        c.pc_end = 0x10c;
        try c.verify();
    }
    var abc = try concat(gpa, &ab, &c, 0, clock);
    defer abc.deinit();
    try testing.expectEqual(1, syncs(&abc));
    try abc.verify();

    // A head whose last part reads memory (a store there could have written
    // code the tail is): told, even before pure arithmetic.
    var abca = try concat(gpa, &abc, &a, 0, clock);
    defer abca.deinit();
    try testing.expectEqual(2, syncs(&abca));
    // ...and so is every join after it, pure arithmetic or not: a device
    // the trace reached may have armed a deadline that falls at any later
    // boundary (PLAN.md M33 FT-12).
    var abcab = try concat(gpa, &abca, &b, 0, clock);
    defer abcab.deinit();
    try testing.expectEqual(3, syncs(&abcab));
}

test "a compare-and-swap is an access a join tells the engine about (PLAN.md M32 BUG-2)" {
    const gpa = testing.allocator;
    const clock: u64 = 7;
    var a = try straightBlock(gpa, 0x100, 3, 0x104);
    defer a.deinit();
    // A tail whose only access is a CAS (RISC-V's SC, x86's CMPXCHG): it
    // could reach a device, or write the code that follows.
    var c = Block.init(gpa);
    defer c.deinit();
    {
        const r0 = try c.addGlobal("r0", .i32, 0);
        const r15 = try c.addGlobal("pc", .i32, 4);
        try c.insnStart(0x104, 0);
        const old = try c.newTemp(.i32);
        try c.emit(.{ .op = .cmpxchg, .ty = .i32, .dst = old, .args = .{ try c.constant(.i32, 0x4000_0000), try c.constant(.i32, 0), r0, .none }, .mem = .{ .size = .l } });
        try c.mov(.i32, r0, old);
        try c.mov(.i32, r15, try c.constant(.i32, 0x108));
        try c.gotoTbSlot(0);
        c.pc = 0x104;
        c.pc_end = 0x108;
        try c.verify();
    }
    try testing.expect(touches(c.insts.items, clock));
    var ac = try concat(gpa, &a, &c, 0, clock);
    defer ac.deinit();
    var n: usize = 0;
    for (ac.insts.items) |inst| {
        if (inst.op == .call and inst.imm == clock) n += 1;
    }
    try testing.expectEqual(1, n);
    // And as the head: what it did is told before a tail of arithmetic.
    var ca = try concat(gpa, &c, &a, 0, clock);
    defer ca.deinit();
    n = 0;
    for (ca.insts.items) |inst| {
        if (inst.op == .call and inst.imm == clock) n += 1;
    }
    try testing.expectEqual(1, n);
}

test "the optimiser sees across the join" {
    const gpa = testing.allocator;
    // head: r0 = 1; nf = 1   tail: nf = 0; exit. The head's nf is dead
    // once the tail is in the same block, which no per-block optimiser
    // could tell.
    var head = Block.init(gpa);
    defer head.deinit();
    {
        const r0 = try head.addGlobal("r0", .i32, 0);
        const nf = try head.addGlobal("nf", .i32, 4);
        try head.insnStart(0x200, 0);
        try head.mov(.i32, r0, try head.constant(.i32, 1));
        try head.mov(.i32, nf, try head.constant(.i32, 1));
        try head.gotoTbSlot(0);
        head.pc = 0x200;
        head.pc_end = 0x204;
        try head.verify();
    }
    var tail = Block.init(gpa);
    defer tail.deinit();
    {
        _ = try tail.addGlobal("r0", .i32, 0);
        const nf = try tail.addGlobal("nf", .i32, 4);
        try tail.insnStart(0x204, 0);
        try tail.mov(.i32, nf, try tail.constant(.i32, 0));
        try tail.exitTb(0);
        tail.pc = 0x204;
        tail.pc_end = 0x208;
        try tail.verify();
    }

    var t = try concat(gpa, &head, &tail, 0, null);
    defer t.deinit();
    try t.verify();
    var o = try opt.optimize(gpa, &t);
    defer o.deinit();
    try o.verify();
    var writes_nf: usize = 0;
    for (o.insts.items) |inst| {
        if (inst.dst.index() == 1 and inst.op == .mov) writes_nf += 1;
    }
    try testing.expectEqual(1, writes_nf);

    // ...and it still computes the same state.
    var s1: [8]u8 = @splat(0xaa);
    var s2: [8]u8 = @splat(0xaa);
    _ = try runBlock(&t, &s1);
    _ = try runBlock(&o, &s2);
    try testing.expectEqualSlices(u8, &s1, &s2);
}

test "the head's other exit becomes a side exit that still sets the pc" {
    const gpa = testing.allocator;
    // head: if (r0 != 0) { pc = 0x300; exit 1 } else { pc = 0x204; exit 0 }
    var head = Block.init(gpa);
    defer head.deinit();
    const r0 = try head.addGlobal("r0", .i32, 0);
    const r15 = try head.addGlobal("pc", .i32, 4);
    {
        try head.insnStart(0x200, 0);
        const taken = try head.newLabel();
        try head.brcond(.i32, .ne, r0, try head.constant(.i32, 0), taken);
        try head.mov(.i32, r15, try head.constant(.i32, 0x204));
        try head.gotoTbSlot(0);
        try head.setLabel(taken);
        try head.mov(.i32, r15, try head.constant(.i32, 0x300));
        try head.gotoTbSlot(1);
        head.pc = 0x200;
        head.pc_end = 0x204;
        try head.verify();
    }
    var tail = try straightBlock(gpa, 0x204, 5, 0x208);
    defer tail.deinit();

    var t = try concat(gpa, &head, &tail, 0, null);
    defer t.deinit();
    try t.verify();

    // r0 == 0: into the tail, out through its linkable exit.
    var s: [8]u8 = @splat(0);
    const e1 = try runBlock(&t, &s);
    try testing.expect(e1 == .goto_tb);
    try testing.expectEqual(0x208, std.mem.readInt(u32, s[4..8], .little));

    // r0 != 0: the head's other exit, now a side exit, with the pc set.
    var s2: [8]u8 = @splat(0);
    std.mem.writeInt(u32, s2[0..4], 1, .little);
    const e2 = try runBlock(&t, &s2);
    try testing.expect(e2 == .lookup_and_goto_ptr);
    try testing.expectEqual(0x300, std.mem.readInt(u32, s2[4..8], .little));
    // ...and the tail did not run.
    try testing.expectEqual(1, std.mem.readInt(u32, s2[0..4], .little));
}

test "a loop body joined to itself keeps both its exits" {
    const gpa = testing.allocator;
    // One block that counts down and branches back to itself: the shape a
    // hot loop body has, and the one a trace is for.
    var body = Block.init(gpa);
    defer body.deinit();
    const r0 = try body.addGlobal("r0", .i32, 0);
    const r15 = try body.addGlobal("pc", .i32, 4);
    {
        try body.insnStart(0x400, 0);
        const t0 = try body.newTemp(.i32);
        try body.binop(.sub, .i32, t0, r0, try body.constant(.i32, 1));
        try body.mov(.i32, r0, t0);
        const done = try body.newLabel();
        try body.brcond(.i32, .eq, r0, try body.constant(.i32, 0), done);
        try body.mov(.i32, r15, try body.constant(.i32, 0x400));
        try body.gotoTbSlot(0);
        try body.setLabel(done);
        try body.mov(.i32, r15, try body.constant(.i32, 0x404));
        try body.gotoTbSlot(1);
        body.pc = 0x400;
        body.pc_end = 0x404;
        try body.verify();
    }

    var t = try concat(gpa, &body, &body, 0, null);
    defer t.deinit();
    try t.verify();
    try testing.expectEqual(2, insnCount(&t));

    // Two iterations per pass through the trace: from 5, one pass leaves 3.
    var s: [8]u8 = @splat(0);
    std.mem.writeInt(u32, s[0..4], 5, .little);
    _ = try runBlock(&t, &s);
    try testing.expectEqual(3, std.mem.readInt(u32, s[0..4], .little));
    // From 1 it leaves through the first iteration's side exit.
    std.mem.writeInt(u32, s[0..4], 1, .little);
    const e = try runBlock(&t, &s);
    try testing.expect(e == .lookup_and_goto_ptr);
    try testing.expectEqual(0, std.mem.readInt(u32, s[0..4], .little));
    try testing.expectEqual(0x404, std.mem.readInt(u32, s[4..8], .little));
}

test "joining at an exit a block does not have is refused" {
    const gpa = testing.allocator;
    var head = try straightBlock(gpa, 0x100, 1, 0x104);
    defer head.deinit();
    try testing.expect(joinableAt(&head, 0));
    try testing.expect(!joinableAt(&head, 1));
    try testing.expectError(Error.NoSuchExit, concat(gpa, &head, &head, 1, null));
}
