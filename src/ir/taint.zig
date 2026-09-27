//! Byte-granular taint tracking for crash triage.
//!
//! When a fuzzer finds a crash, the question a human asks first is: *did my
//! input cause this?* -- or is it an incidental bug the input merely uncovered.
//! Taint answers it. Every byte the fuzzer controls is a taint source: the
//! bytes an unmapped/`fuzz` MMIO read returns, and the bytes an injection
//! writes. The tracker follows those bytes through the guest -- registers,
//! memory, arithmetic -- and at a fault reports whether the faulting address
//! (a wild pointer the input steered) or a corrupted PC is input-derived.
//!
//! It is *not* on the fuzzing hot path. The interpreter carries an optional
//! `*Tracker`; during a campaign it is null and costs nothing. Triage runs the
//! crashing input once more with a tracker attached -- exactly how a real
//! fuzzer triages, a cheap second pass over one input rather than a tax on
//! every execution.
//!
//! Propagation is a conservative over-approximation: a result is tainted if any
//! operand is, memory carries a byte-shadow, and a value loaded from a taint
//! source (a fuzzed MMIO read) is tainted. Over-approximating is the safe
//! direction for triage: it may call an incidental crash input-derived, but it
//! will not miss one the input actually steered.

const std = @import("std");
const op = @import("op.zig");
const block_mod = @import("block.zig");

const Block = block_mod.Block;
const Inst = op.Inst;
const TempRef = op.TempRef;

/// Guest memory's taint shadow, provided by the address space. A `fuzz` MMIO
/// read is a source (`readTaint` true regardless of the shadow); RAM carries a
/// per-byte shadow that `writeTaint` sets.
pub const MemShadow = struct {
    ctx: *anyopaque,
    /// Is the value read from `[addr, addr+n)` input-derived?
    readTaint: *const fn (ctx: *anyopaque, addr: u64, n: u8) bool,
    /// Record that `[addr, addr+n)` now holds input-derived (or clean) bytes.
    writeTaint: *const fn (ctx: *anyopaque, addr: u64, n: u8, tainted: bool) void,
};

/// What the tracker knows about the access that faulted.
pub const FaultTaint = struct {
    /// The faulting address was computed from input (a wild pointer).
    addr_tainted: bool,
    /// For a store: the value being written was input-derived.
    val_tainted: bool,
};

pub const Tracker = struct {
    /// One flag per byte of the guest CPU state; registers are ranges of it.
    state: []bool,
    /// One flag per block temporary, sized to the interpreter's scratch.
    temps: []bool,
    mem: MemShadow,
    /// Set when the current run faults on a load or store.
    fault: ?FaultTaint = null,

    pub fn init(state: []bool, temps: []bool, mem: MemShadow) Tracker {
        return .{ .state = state, .temps = temps, .mem = mem };
    }

    /// Clear per-run state before (re)running a block sequence. The memory
    /// shadow and register state persist across blocks, as the guest's do.
    pub fn resetRun(self: *Tracker) void {
        self.fault = null;
    }

    /// Clear the temp shadow at the start of a block, mirroring the
    /// interpreter's `@memset(scratch)`.
    pub fn resetTemps(self: *Tracker, n: usize) void {
        @memset(self.temps[0..@min(n, self.temps.len)], false);
    }

    // -- reading and writing taint by operand ------------------------------

    /// Is `ref` currently tainted? Constants never are.
    pub fn readRef(self: *const Tracker, block: *const Block, ref: TempRef) bool {
        if (ref.isNone()) return false;
        const t = block.temps.items[ref.index()];
        return switch (t.kind) {
            .constant => false,
            .global => self.stateRange(t.offset, t.ty.bits() / 8),
            .local, .temp => if (ref.index() < self.temps.len) self.temps[ref.index()] else false,
        };
    }

    /// Set `ref`'s taint.
    pub fn writeRef(self: *Tracker, block: *const Block, ref: TempRef, tainted: bool) void {
        if (ref.isNone()) return;
        const t = block.temps.items[ref.index()];
        switch (t.kind) {
            .constant => {},
            .global => self.setStateRange(t.offset, t.ty.bits() / 8, tainted),
            .local, .temp => if (ref.index() < self.temps.len) {
                self.temps[ref.index()] = tainted;
            },
        }
    }

    /// True if any byte of the CPU-state range `[offset, offset+n)` is tainted.
    pub fn stateRange(self: *const Tracker, offset: u64, n: u64) bool {
        const end = @min(offset + n, self.state.len);
        var i = offset;
        while (i < end) : (i += 1) if (self.state[@intCast(i)]) return true;
        return false;
    }

    fn setStateRange(self: *Tracker, offset: u64, n: u64, tainted: bool) void {
        const end = @min(offset + n, self.state.len);
        var i = offset;
        while (i < end) : (i += 1) self.state[@intCast(i)] = tainted;
    }

    // -- per-instruction propagation ---------------------------------------
    // Called by the interpreter for the value-producing ops. The generic rule
    // -- a result is tainted iff some operand is -- is a safe over-approx for
    // every arithmetic, logical, extension, conditional-move and helper op.

    /// Propagate taint for a computed op: `dst`/`dst2` become tainted iff any
    /// of the `shape.args` operands is.
    pub fn compute(self: *Tracker, block: *const Block, inst: *const Inst) void {
        const n = op.shapeOf(inst.op).args;
        var t = false;
        for (inst.args[0..n]) |a| {
            if (self.readRef(block, a)) {
                t = true;
                break;
            }
        }
        self.writeRef(block, inst.dst, t);
        self.writeRef(block, inst.dst2, t);
    }

    /// A guest load: the destination takes the memory shadow's taint at `addr`.
    pub fn guestLoad(self: *Tracker, block: *const Block, inst: *const Inst, addr: u64, n: u8) void {
        self.writeRef(block, inst.dst, self.mem.readTaint(self.mem.ctx, addr, n));
    }

    /// A guest store: the memory shadow at `addr` takes the stored value's
    /// taint.
    pub fn guestStore(self: *Tracker, block: *const Block, inst: *const Inst, addr: u64, n: u8) void {
        self.mem.writeTaint(self.mem.ctx, addr, n, self.readRef(block, inst.args[1]));
    }

    /// A store of `value` that is not a `guest_st` (`cmpxchg`'s new value).
    pub fn storeValue(self: *Tracker, block: *const Block, value: TempRef, addr: u64, n: u8) void {
        self.mem.writeTaint(self.mem.ctx, addr, n, self.readRef(block, value));
    }

    /// A CPU-state load (`ld`): the destination takes the state shadow's taint.
    pub fn stateLoad(self: *Tracker, block: *const Block, inst: *const Inst, offset: u64, n: u8) void {
        self.writeRef(block, inst.dst, self.stateRange(offset, n));
    }

    /// A CPU-state store (`st`): the state shadow takes the source's taint.
    pub fn stateStore(self: *Tracker, block: *const Block, inst: *const Inst, offset: u64, n: u8) void {
        self.setStateRange(offset, n, self.readRef(block, inst.args[0]));
    }

    /// Record, at a load/store fault, whether the input steered it.
    pub fn recordFault(self: *Tracker, block: *const Block, inst: *const Inst, is_store: bool) void {
        self.fault = .{
            .addr_tainted = self.readRef(block, inst.args[0]),
            .val_tainted = is_store and self.readRef(block, inst.args[1]),
        };
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A fake memory shadow: addresses in [0x4000,0x5000) are a fuzz source; a
/// small RAM shadow at [0x2000,0x2100) records taint.
const FakeMem = struct {
    ram: [0x100]bool = @splat(false),

    fn readTaint(ctx: *anyopaque, addr: u64, n: u8) bool {
        _ = n;
        const self: *FakeMem = @ptrCast(@alignCast(ctx));
        if (addr >= 0x4000 and addr < 0x5000) return true; // fuzz source
        if (addr >= 0x2000 and addr < 0x2100) return self.ram[@intCast(addr - 0x2000)];
        return false;
    }
    fn writeTaint(ctx: *anyopaque, addr: u64, n: u8, tainted: bool) void {
        const self: *FakeMem = @ptrCast(@alignCast(ctx));
        var i: u64 = addr;
        while (i < addr + n) : (i += 1) {
            if (i >= 0x2000 and i < 0x2100) self.ram[@intCast(i - 0x2000)] = tainted;
        }
    }
    fn shadow(self: *FakeMem) MemShadow {
        return .{ .ctx = self, .readTaint = readTaint, .writeTaint = writeTaint };
    }
};

test "an MMIO-loaded value taints forward and a store propagates to memory" {
    var block = Block.init(testing.allocator);
    defer block.deinit();
    const r0 = try block.addGlobal("r0", .i32, 0);
    const r1 = try block.addGlobal("r1", .i32, 4);
    const t = try block.newTemp(.i32);

    var state = [_]bool{false} ** 32;
    var temps = [_]bool{false} ** 16;
    var mem = FakeMem{};
    var tk = Tracker.init(&state, &temps, mem.shadow());

    // r0 = load(0x4000)  [fuzz source] -> r0 tainted
    var ld = Inst{ .op = .guest_ld, .dst = r0 };
    tk.guestLoad(&block, &ld, 0x4000, 4);
    try testing.expect(tk.readRef(&block, r0));

    // t = r0 + 1 -> tainted (a const operand does not clean it)
    var add = Inst{ .op = .add, .dst = t };
    add.args[0] = r0;
    add.args[1] = try block.constant(.i32, 1);
    tk.compute(&block, &add);
    try testing.expect(tk.readRef(&block, t));

    // store t to RAM 0x2010 -> that byte-range becomes tainted
    var st = Inst{ .op = .guest_st };
    st.args[0] = try block.constant(.i32, 0x2010);
    st.args[1] = t;
    tk.guestStore(&block, &st, 0x2010, 4);
    try testing.expect(mem.ram[0x10]);

    // r1 = load(0x2010) -> reloads the taint we stored
    var ld2 = Inst{ .op = .guest_ld, .dst = r1 };
    tk.guestLoad(&block, &ld2, 0x2010, 4);
    try testing.expect(tk.readRef(&block, r1));
}

test "a clean value stays clean and a fault records address taint" {
    var block = Block.init(testing.allocator);
    defer block.deinit();
    const r0 = try block.addGlobal("r0", .i32, 0);

    var state = [_]bool{false} ** 32;
    var temps = [_]bool{false} ** 16;
    var mem = FakeMem{};
    var tk = Tracker.init(&state, &temps, mem.shadow());

    // r0 = load(0x3000) [not a source, clean shadow] -> clean
    var ld = Inst{ .op = .guest_ld, .dst = r0 };
    tk.guestLoad(&block, &ld, 0x3000, 4);
    try testing.expect(!tk.readRef(&block, r0));

    // Now taint r0 from a fuzz source and fault a load through it.
    tk.guestLoad(&block, &ld, 0x4000, 4);
    var bad = Inst{ .op = .guest_ld, .dst = try block.newTemp(.i32) };
    bad.args[0] = r0; // the wild pointer
    tk.recordFault(&block, &bad, false);
    try testing.expect(tk.fault.?.addr_tainted);
    try testing.expect(!tk.fault.?.val_tainted);
}
