//! The IR interpreter: runs one translation block, TCI-style.
//!
//! There is no host code generator behind this, on purpose. ladybug's value
//! is in what it can see and change while a guest runs, and every one of
//! those hooks is a line here rather than a patch to generated machine code.
//!
//! Values are carried as `u64` and truncated to the op's type after every
//! operation, so an `i32` op never leaks high bits into the next one. Globals
//! live in the caller's CPU-state bytes and are read and written in place,
//! which means a block that stops half way -- a memory fault, a budget --
//! leaves every earlier guest instruction's effects committed, exactly as the
//! hardware would.

const std = @import("std");

const op = @import("op.zig");
const block_mod = @import("block.zig");
const taint_mod = @import("taint.zig");
const cmplog_mod = @import("cmplog.zig");
const sym_mod = @import("sym.zig");
const sf = @import("softfloat.zig");
const vec = @import("vec.zig");

const Block = block_mod.Block;
const Inst = op.Inst;
const Type = op.Type;
const TempRef = op.TempRef;

/// The ways a guest access can fail. Defined here, at the bottom of the
/// stack, so the IR does not depend on any particular address space; the
/// emulator's address space returns exactly these.
pub const MemError = error{
    /// Nothing is mapped there (and the policy says to fault).
    Unmapped,
    /// A write to read-only memory.
    ReadOnly,
    /// A fuzz input stream ran out.
    InputExhausted,
    /// An access straddling two regions.
    Straddle,
    /// A misaligned access that the op requires to be aligned.
    Unaligned,
    /// A device refused the access (a reserved register, a store to flash
    /// the controller does not accept): a bus error.
    BusError,
    /// The MMU refused the translation (no mapping, a permission fault). The
    /// architectural detail (FSR/ESR, FAR) is left with the MMU for the
    /// architecture's fault handler; see `space.Mmu`.
    Translation,
    /// A peripheral script failed during the access; the run stops with the
    /// error recorded by the device layer (`device.Failure`).
    PluginError,
};

pub const AccessKind = enum {
    fetch,
    read,
    write,

    pub fn name(self: AccessKind) []const u8 {
        return @tagName(self);
    }
};

/// What the interpreter tells memory about an access beyond its address:
/// which guest instruction made it, and the op's size, signedness and byte
/// order. A hook or a taint tracker wants all of it.
pub const AccessInfo = struct {
    pc: u64,
    mem: op.MemOp,
    /// A half of one atomic read-modify-write (`op.rmw_imm`).
    rmw: bool = false,
};

/// Guest memory, as the interpreter sees it. `load` returns the value
/// zero-extended from the access size; the interpreter sign-extends.
pub const Memory = struct {
    ctx: *anyopaque,
    load: *const fn (ctx: *anyopaque, addr: u64, info: AccessInfo) MemError!u64,
    store: *const fn (ctx: *anyopaque, addr: u64, info: AccessInfo, value: u64) MemError!void,
    /// A compare-and-swap that other host threads see as one access (the
    /// value read back, zero-extended; stored only if it was `expected`):
    /// what `cmpxchg` and a conditional store are under `Env.parallel`.
    cmpxchg: ?*const fn (ctx: *anyopaque, addr: u64, info: AccessInfo, expected: u64, new: u64) MemError!u64 = null,
};

/// Returned by a helper that wants the guest to stop. The helper records why
/// in its own context; the interpreter only reports where.
pub const HelperError = error{Stop};

/// A native helper, as `call` invokes it. `ctx` is `Env.helper_ctx`,
/// normally the architecture's CPU object; `args` are the operand values.
pub const Helper = *const fn (ctx: ?*anyopaque, args: []const u64) HelperError!u64;

/// Called after each guest instruction retires, with its address. The CPU
/// state already holds that instruction's results.
pub const RetireHook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pc: u64, extra: u32) void,
};

/// What an instruction hook does next.
pub const Action = enum {
    /// Run the instruction.
    go,
    /// The hook changed the pc (or the registers): do not run it; the
    /// engine dispatches again from wherever the pc now is.
    redirect,
    /// End the run here, before the instruction.
    stop,
};

/// A hook called before the instruction at one of `pcs`.
pub const InsnHook = struct {
    ctx: ?*anyopaque = null,
    /// The addresses it wants. Null: every instruction (expensive).
    pcs: ?*const std.AutoHashMapUnmanaged(u64, void) = null,
    func: *const fn (ctx: ?*anyopaque, pc: u64) Action,

    pub fn wants(self: *const InsnHook, pc: u64) bool {
        return if (self.pcs) |p| p.contains(pc) else true;
    }
};

pub const Env = struct {
    /// The guest CPU state. Globals are byte offsets into this, and `ld`/`st`
    /// address it directly.
    state: []u8,
    memory: Memory,
    helpers: []const Helper = &.{},
    helper_ctx: ?*anyopaque = null,
    on_retire: ?RetireHook = null,
    /// Breakpoints: a run stops (as on its budget) before an instruction at
    /// one of these pcs -- except the first instruction of the run, so a
    /// run resumed at a breakpoint gets past it. `break_armed` is cleared
    /// by the engine when a run starts.
    breaks: ?*const std.AutoHashMapUnmanaged(u64, void) = null,
    break_armed: bool = false,
    /// Called before an instruction at one of its pcs, with the state
    /// exact (the engine runs such a block in the exact form). What
    /// instrumentation hooks and function hooking are built on.
    on_insn: ?InsnHook = null,
    /// Guest instructions left to start. Null means no limit. Checked at each
    /// `insn_start`, so the budget is exact even in the middle of a block.
    budget: ?u64 = null,
    /// Guest instructions retired so far, across every block run with this
    /// environment.
    retired: u64 = 0,
    /// Stop before the instruction that starts with `retired` at this
    /// value (as for an interrupt, `.interrupted`): where a deadline falls
    /// inside a block, for an architecture with exact time. Never before
    /// the block's first instruction.
    stop_retired: ?u64 = null,
    /// A single access marked `unaligned_traps` faults on misalignment while
    /// the pointed-at flag is set (ARM CCR.UNALIGN_TRP). A live pointer, not
    /// a copy, so a store to CCR takes effect on the next access in the same
    /// block. Null reads as false.
    trap_unaligned: ?*const bool = null,
    /// Set (by a device, mid-block) when something the architecture must
    /// look at between instructions happened -- an interrupt became pending
    /// -- so the block ends before its next instruction (`interrupted`).
    /// Cleared when acted on. Null: never.
    exit_request: ?*bool = null,
    /// The local exclusive monitor `guest_ld_excl`/`guest_st_cond` use. The
    /// architecture owns it (and clears it on its own events). Null: every
    /// conditional store fails.
    monitor: ?*Monitor = null,
    /// The fast memory path, if any (`Tlb`): used by the compact form only.
    tlb: ?*Tlb = null,
    /// Machine code's direct chaining (`ir.jit`): at a `goto_tb`, called
    /// with the `fast.Run` and the exit's number (2 for a
    /// `lookup_and_goto_ptr`); returns where to jump --
    /// the next block's machine code, the run already moved over to it --
    /// or 0 to return to the engine. Null: always return. `chain_ctx` is
    /// the engine's.
    chain: ?*const fn (run: *anyopaque, n: u32) callconv(.c) usize = null,
    chain_ctx: ?*anyopaque = null,
    /// What a patched direct jump (`ir.jit`'s site, PLAN.md M31 SP-5)
    /// reads and writes in place of calling `chain`. `chain_until`: the
    /// one deadline -- it may jump while the retired count with the
    /// target's instructions is at most this; 0 (nothing may) at the start
    /// of a run and after every call out of the machine code, set by
    /// `chain` when it lets a jump through. `chain_epochs`: the engine's
    /// translation epochs (half 0 low, half 1 high), which a jump to a
    /// block on other pages than its source's compares. The clock noted
    /// at the boundary, the retired count plus `chain_off`, goes to
    /// `chain_clock` and `chain_note` (the engine's clock, the core's);
    /// `chained` counts the jumps. `chain_tb`: the block the machine code
    /// is in (its entry stores it), the engine's own.
    chain_until: u64 = 0,
    chain_epochs: u64 = 0,
    chain_off: u64 = 0,
    chain_clock: ?*u64 = null,
    chain_note: ?*u64 = null,
    chained: u64 = 0,
    chain_tb: ?*anyopaque = null,
    /// Optional taint tracker for crash triage. Null on the fuzzing hot path
    /// (zero cost); attached only for an instrumented triage replay. When set,
    /// `run` propagates taint alongside every value.
    taint: ?*taint_mod.Tracker = null,
    /// Comparison logging (`ir/cmplog.zig`, PLAN.md M28 FZ-3): when set,
    /// every compare's operands are logged. Null on every ordinary run; the
    /// engine runs blocks in the exact form (this interpreter) while it is
    /// set.
    cmplog: ?*cmplog_mod.Log = null,
    /// A concolic run's symbolic tracker (`ir/sym.zig`, PLAN.md M33
    /// FT-13): expressions ride along the concrete values. Null on every
    /// ordinary run; the engine runs blocks in the exact form (this
    /// interpreter) while it is set.
    sym: ?*sym_mod.Tracker = null,
    /// Other cores run on other host threads at the same time (PLAN.md M32
    /// SP-6, `"schedule": "threads"`): `cmpxchg` and a conditional store's
    /// compare and store are one host atomic (`Memory.cmpxchg`), not a
    /// load and a store. False on every exact schedule.
    parallel: bool = false,
};

/// The fast memory path (M12.IR2 1c): guest pages that are plain host
/// memory, which the compact form's loads and stores touch directly. The
/// address space fills it (`fill`: only a page that is RAM or ROM all the
/// way, with no memory hook, MMU or anything else that needs to see the
/// access) and flushes it whenever what a page is could have changed (a
/// hook added, a region mapped, a page now holding code, a snapshot or a
/// restore). A store through an entry goes the slow way the first time,
/// which marks the page dirty and notices code; the entry then takes the
/// rest, until the next flush.
pub const Tlb = struct {
    pub const bits = 8;
    pub const size = 1 << bits;
    pub const page_shift = 12;
    pub const page_size: u64 = 1 << page_shift;
    pub const no_tag = std.math.maxInt(u64);

    pub const Entry = struct {
        /// The page number, or `no_tag`.
        tag: u64 = no_tag,
        host: [*]u8 = undefined,
        read: bool = false,
        write: bool = false,
        /// The next store goes the slow way (dirty and code tracking).
        first_write: bool = true,
    };

    /// The privilege sets `select` keeps (QEMU's MMU indexes): an
    /// architecture whose permissions depend on the privilege it runs at
    /// keeps one set of entries per privilege, so a trap and its return
    /// switch sets rather than empty the one.
    pub const sets = 4;
    const Saved = struct {
        valid: bool = false,
        /// Slots that may hold a tag (a bit per 64): only those are copied.
        used: u64 = 0,
        entries: [size]Entry = @splat(.{}),
    };

    entries: [size]Entry = @splat(.{}),
    /// Fills an entry for the page holding `addr`, or returns null: the
    /// slow path only, this time and next.
    fill: *const fn (ctx: *anyopaque, addr: u64) ?Entry,
    ctx: *anyopaque,
    /// Several host threads (`"schedule": "threads"`): asked again after a
    /// writable entry is installed, whether its page may still be written
    /// straight -- another core may have made it code meanwhile, and its
    /// `revokeWrite` scan may have run before the entry was there.
    recheck: ?*const fn (ctx: *anyopaque, addr: u64) bool = null,
    /// The set `entries` is (`select`; `unknown` after a flush, until the
    /// next select says which), and which groups of it (a bit per
    /// `size / 64` slots) a miss has written since it was last empty.
    cur: u8 = unknown,
    used: u64 = 0,
    saved: [sets]Saved = @splat(.{}),

    /// Forget every entry of every set: whatever a translation, a
    /// permission or a page's standing gave them may have changed.
    pub fn flush(self: *Tlb) void {
        self.clearGroups(&self.entries, self.used);
        self.used = 0;
        self.cur = unknown;
        for (&self.saved) |*s| s.valid = false;
    }

    const unknown: u8 = 0xff;

    fn clearGroups(_: *Tlb, e: *[size]Entry, used: u64) void {
        if (used == 0) return;
        if (used == ~@as(u64, 0)) {
            e.* = @splat(.{});
            return;
        }
        var u = used;
        while (u != 0) : (u &= u - 1) {
            const g: usize = @ctz(u);
            @memset(e[g * group ..][0..group], .{});
        }
    }

    const group = size / 64;
    comptime {
        std.debug.assert(size % 64 == 0);
    }

    /// Run at privilege set `key` (< `sets`) from now on: the entries the
    /// current one holds are kept for its return, and `key`'s come back
    /// as they were if nothing flushed them meanwhile. Exact as a flush
    /// is: what an entry says depends only on the translation and the
    /// privilege it was filled under, every change of the translation (or
    /// of anything else an entry caches) flushes every set, so an entry
    /// that comes back is what a fill would give now.
    pub fn select(self: *Tlb, key: u8) void {
        std.debug.assert(key < sets);
        if (key == self.cur) return;
        var u: u64 = undefined;
        // The set leaving: copy what it holds (only its used groups). Since
        // a flush nobody said which privilege filled the entries (several
        // cores share one space; each switch flushes): they are dropped.
        if (self.cur != unknown) {
            const out = &self.saved[self.cur];
            self.clearGroups(&out.entries, out.used);
            u = self.used;
            while (u != 0) : (u &= u - 1) {
                const g: usize = @ctz(u);
                @memcpy(out.entries[g * group ..][0..group], self.entries[g * group ..][0..group]);
            }
            out.used = self.used;
            out.valid = true;
        }
        // The set arriving: its entries, or none.
        self.clearGroups(&self.entries, self.used);
        self.used = 0;
        const in = &self.saved[key];
        if (in.valid) {
            u = in.used;
            while (u != 0) : (u &= u - 1) {
                const g: usize = @ctz(u);
                @memcpy(self.entries[g * group ..][0..group], in.entries[g * group ..][0..group]);
            }
            self.used = in.used;
        }
        self.cur = key;
    }

    /// The page's slot. The low bits of the page number alone would put
    /// pages a megabyte apart -- one per ARMv7-A section, and the classic
    /// layout of a few tables in a few sections -- all in the same slot,
    /// where they evict each other on every access; folding in the bits
    /// above spreads them.
    pub fn slot(self: *Tlb, addr: u64) *Entry {
        const page = addr >> page_shift;
        return &self.entries[@as(usize, @truncate(page ^ (page >> bits))) & (size - 1)];
    }

    /// After a miss: try to install the page, so the next access hits. A
    /// page that cannot be mapped (a device, a hook watching it) is
    /// remembered as such -- the tag with no permission -- so the next slow
    /// access does not ask again (until a flush).
    pub fn miss(self: *Tlb, addr: u64) void {
        const s = self.slot(addr);
        if (s.tag == addr >> page_shift) return;
        const i = (@intFromPtr(s) - @intFromPtr(&self.entries)) / @sizeOf(Entry);
        if (self.fill(self.ctx, addr)) |e| {
            s.* = e;
            self.used |= @as(u64, 1) << @intCast(i / group);
            // The flag published with a full barrier, then the page looked
            // at again: either this sees the code bit, or the other core's
            // scan (after it set the bit) sees this entry.
            if (e.write) if (self.recheck) |rc| {
                _ = @atomicRmw(bool, &s.write, .Xchg, true, .seq_cst);
                if (!rc(self.ctx, addr)) @atomicStore(bool, &s.write, false, .release);
            };
        } else if (!s.read) {
            // Never evict a mapped page for the memory of a miss: a device
            // page sharing a slot with a busy RAM page would thrash it.
            s.* = .{ .tag = addr >> page_shift };
            self.used |= @as(u64, 1) << @intCast(i / group);
        }
    }
};

/// The local exclusive monitor: the address an exclusive load tagged, while
/// it is armed, and the bytes it read there. A conditional store is QEMU's
/// compare-and-swap against them: it stores only if the memory still holds
/// what the exclusive load saw (`stillHolds`) -- whoever wrote it meanwhile,
/// this core or another, and whatever else in the granule changed.
pub const Monitor = struct {
    valid: bool = false,
    addr: u64 = 0,
    val: u64 = 0,

    pub fn clear(self: *Monitor) void {
        self.valid = false;
    }

    /// Does `now`, read at the monitored address with the conditional
    /// store's size, hold what the exclusive load read there?
    pub fn stillHolds(self: *const Monitor, now: u64, size: u8) bool {
        const mask: u64 = if (size >= 8) ~@as(u64, 0) else (@as(u64, 1) << @intCast(size * 8)) - 1;
        return (now ^ self.val) & mask == 0;
    }
};

/// Where in the guest a stop happened: the `insn_start` of the instruction
/// that was running (or, for a budget stop, about to run).
pub const Loc = struct {
    pc: u64,
    /// The `insn_start`'s extra word, for the architecture to restore.
    extra: u32 = 0,
    /// The index in the block of the instruction that stopped: the
    /// `insn_start` itself for an interrupted or budget stop, the access or
    /// call for a fault or a helper stop. What the engine keys a stop's
    /// deferred writes by (`ir.defer`).
    op: u32 = 0,
};

pub const Exit = union(enum) {
    /// The block ended normally through `exit_tb`, with its immediate.
    exit_tb: u64,
    /// The block left through direct exit `n` (`goto_tb n`); PC holds that
    /// exit's fixed target.
    goto_tb: u64,
    /// The block left through a computed branch (`lookup_and_goto_ptr`).
    lookup_and_goto_ptr,
    /// A helper stopped the guest during this instruction.
    helper_stop: Loc,
    /// `exit_request` was set: the block ended before this instruction,
    /// which has not started.
    interrupted: Loc,
    /// A guest access failed during this instruction.
    mem_fault: struct { at: Loc, addr: u64, kind: AccessKind, err: MemError },
    /// The budget ran out; this instruction is the first *not* run.
    budget: Loc,
    /// An instruction hook asked for something before this instruction,
    /// which has not started (`Env.on_insn`): `redirect` if it changed
    /// where to go (the pc is the hook's), `stop` to end the run.
    hook: struct { at: Loc, stop: bool },
};

pub const Error = error{
    /// `scratch` is smaller than the block's temp table.
    ScratchTooSmall,
    /// A global or `ld`/`st` offset reaches past the end of the CPU state.
    StateOutOfRange,
    /// `call` named a helper the environment does not have.
    NoSuchHelper,
    /// A branch to a label the block never placed. `Block.verify` catches
    /// this; seeing it here means the block was not verified.
    LabelNeverPlaced,
};

/// Run `block` to completion or until something stops it. `scratch` holds
/// the block's temporaries and must have at least one slot per temp.
pub fn run(block: *const Block, env: *Env, scratch: []u64) Error!Exit {
    // The symbolic tracker's hooks are compiled only into the instance a
    // concolic run uses (PLAN.md M33 FT-13): every other run's interpreter
    // is the code it was without them.
    if (env.sym != null) return runWith(true, block, env, scratch);
    return runWith(false, block, env, scratch);
}

fn runWith(comptime with_sym: bool, block: *const Block, env: *Env, scratch: []u64) Error!Exit {
    const temps = block.temps.items;
    const insts = block.insts.items;
    if (scratch.len < temps.len) return Error.ScratchTooSmall;
    // `verify` guarantees every temp is written before it is read, but an
    // unverified block could still read one. Zeroing makes that read the
    // same every time instead of whatever the previous block left, which a
    // fuzzer comparing runs depends on. A verified block needs none of it.
    if (!block.verified) @memset(scratch[0..temps.len], 0);
    if (env.taint) |tk| tk.resetTemps(temps.len);
    if (with_sym) if (env.sym) |sy| sy.resetTemps(temps.len);
    if (env.cmplog) |l| l.newBlock();

    var cur: Loc = .{ .pc = block.pc };
    // Whether an instruction has started and not yet been reported retired.
    var in_insn = false;

    var ip: usize = 0;
    while (ip < insts.len) {
        const inst = &insts[ip];
        ip += 1;

        switch (inst.op) {
            .insn_start => {
                if (in_insn) retire(env, cur);
                // Instructions merged into this boundary by the optimiser
                // (`field.len`) retired silently before it.
                const merged = inst.field.len;
                env.retired += merged;
                cur = .{ .pc = inst.imm, .extra = inst.extra, .op = @intCast(ip - 1) };
                if (env.taint) |tk| tk.pc = cur.pc;
                if (with_sym) {
                    // A concolic search's target: the run stops on it.
                    if (env.sym) |sy| if (sy.boundary(cur.pc) and in_insn) return .{ .interrupted = cur };
                }
                if (env.exit_request) |f| if (f.*) {
                    f.* = false;
                    if (in_insn) return .{ .interrupted = cur };
                };
                if (env.stop_retired) |r| if (in_insn and env.retired >= r) return .{ .interrupted = cur };
                if (env.budget) |*left| {
                    if (left.* == 0) return .{ .budget = cur };
                }
                if (env.breaks) |b| {
                    if (env.break_armed and b.contains(cur.pc)) return .{ .budget = cur };
                    env.break_armed = true;
                }
                if (env.on_insn) |h| if (h.wants(cur.pc)) switch (h.func(h.ctx, cur.pc)) {
                    .go => {},
                    .redirect => return .{ .hook = .{ .at = cur, .stop = false } },
                    .stop => return .{ .hook = .{ .at = cur, .stop = true } },
                };
                if (env.budget) |*left| left.* -|= 1 + @as(u64, merged);
                in_insn = true;
            },
            .set_label => {},
            .br => ip = try target(block, inst),
            .brcond => {
                const a = try get(block, env, scratch, inst.args[0]);
                const b = try get(block, env, scratch, inst.args[1]);
                if (env.cmplog) |l| logCompare(l, inst, a, b, cur.pc);
                const taken = inst.cond.eval(a, b, inst.ty);
                if (env.taint) |tk| tk.condition(block, inst, a, b, taken);
                if (with_sym) if (env.sym) |sy| sy.branch(block, inst, taken, env.state, scratch);
                if (taken) ip = try target(block, inst);
            },
            .exit_tb => {
                if (in_insn) retire(env, cur);
                return .{ .exit_tb = inst.imm };
            },
            .goto_tb => {
                if (in_insn) retire(env, cur);
                return .{ .goto_tb = inst.imm };
            },
            .lookup_and_goto_ptr => {
                if (in_insn) retire(env, cur);
                return .lookup_and_goto_ptr;
            },

            else => {
                var at = cur;
                at.op = @intCast(ip - 1);
                if (try execWith(with_sym, block, env, scratch, inst, at)) |x| return x;
            },
        }
    }
    // `Block.verify` guarantees a terminator, so falling off the end means an
    // unverified block. Treat it as an exit rather than inventing an error:
    // the effects so far are real.
    if (in_insn) retire(env, cur);
    return .{ .exit_tb = 0 };
}

/// One instruction that is not control flow or an instruction boundary:
/// its effects, or the exit it stops the block with (a fault, a helper
/// stop). `cur` is the instruction it belongs to. The interpreter's loop
/// and the compact form's fallback (`fast.zig`) both run this.
pub inline fn exec(block: *const Block, env: *Env, scratch: []u64, inst: *const Inst, cur: Loc) Error!?Exit {
    return execWith(false, block, env, scratch, inst, cur);
}

inline fn execWith(comptime with_sym: bool, block: *const Block, env: *Env, scratch: []u64, inst: *const Inst, cur: Loc) Error!?Exit {
    switch (inst.op) {
        .ld => {
            if (with_sym) if (env.sym) |sy| sy.stateLoad(block, inst, env.state);
            if (inst.mem.size == .o) {
                const lo = try loadState(env, inst.imm, .{ .size = .q });
                const hi = try loadState(env, inst.imm + 8, .{ .size = .q });
                try setV(block, env, scratch, inst.dst, (@as(u128, hi) << 64) | lo);
            } else {
                const v = try loadState(env, inst.imm, inst.mem);
                try set(block, env, scratch, inst.dst, v, inst.ty);
            }
            if (env.taint) |tk| tk.stateLoad(block, inst, inst.imm, inst.mem.size.bytes());
        },
        .st => {
            if (with_sym) if (env.sym) |sy| sy.stateStore(block, inst, env.state, scratch);
            if (inst.mem.size == .o) {
                const v = try getV(block, env, scratch, inst.args[0]);
                try storeState(env, inst.imm, .{ .size = .q }, @truncate(v));
                try storeState(env, inst.imm + 8, .{ .size = .q }, @truncate(v >> 64));
            } else {
                const v = try get(block, env, scratch, inst.args[0]);
                try storeState(env, inst.imm, inst.mem, v);
            }
            if (env.taint) |tk| tk.stateStore(block, inst, inst.imm, inst.mem.size.bytes());
        },

        .guest_ld => if (inst.mem.size == .o) {
            const addr = try get(block, env, scratch, inst.args[0]);
            if (with_sym) if (env.sym) |sy| sy.beforeLoad();
            var at = addr;
            const v = guestLoad128(env, inst.mem, &at, cur.pc) catch |e| {
                if (env.taint) |tk| tk.recordFault(block, inst, false);
                return .{ .mem_fault = .{ .at = cur, .addr = at, .kind = .read, .err = e } };
            };
            try setV(block, env, scratch, inst.dst, v);
            if (env.taint) |tk| tk.guestLoad(block, inst, addr, 16);
            if (with_sym) if (env.sym) |sy| sy.guestLoad(block, inst, addr, 0);
        } else {
            const addr = try get(block, env, scratch, inst.args[0]);
            const size = inst.mem.size.bytes();
            const info = AccessInfo{ .pc = cur.pc, .mem = inst.mem, .rmw = inst.imm == op.rmw_imm };
            if (with_sym) if (env.sym) |sy| sy.beforeLoad();
            const raw = access: {
                if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                break :access env.memory.load(env.memory.ctx, addr, info);
            } catch |e| {
                if (env.taint) |tk| tk.recordFault(block, inst, false);
                return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .read, .err = e } };
            };
            const v = if (inst.mem.signed) signExtendBytes(raw, size) else raw;
            try set(block, env, scratch, inst.dst, v, inst.ty);
            if (env.taint) |tk| tk.guestLoad(block, inst, addr, size);
            if (with_sym) if (env.sym) |sy| sy.guestLoad(block, inst, addr, raw);
        },
        .guest_ld_excl => {
            const addr = try get(block, env, scratch, inst.args[0]);
            const size = inst.mem.size.bytes();
            const info = AccessInfo{ .pc = cur.pc, .mem = inst.mem };
            if (with_sym) if (env.sym) |sy| sy.beforeLoad();
            const raw = access: {
                if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                break :access env.memory.load(env.memory.ctx, addr, info);
            } catch |e| {
                if (env.taint) |tk| tk.recordFault(block, inst, false);
                return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .read, .err = e } };
            };
            if (env.monitor) |mon| mon.* = .{ .valid = true, .addr = addr, .val = raw };
            const v = if (inst.mem.signed) signExtendBytes(raw, size) else raw;
            try set(block, env, scratch, inst.dst, v, inst.ty);
            if (env.taint) |tk| tk.guestLoad(block, inst, addr, size);
            if (with_sym) if (env.sym) |sy| sy.guestLoad(block, inst, addr, raw);
        },
        .guest_st_cond => {
            const addr = try get(block, env, scratch, inst.args[0]);
            const v = try get(block, env, scratch, inst.args[1]);
            const size = inst.mem.size.bytes();
            const info = AccessInfo{ .pc = cur.pc, .mem = inst.mem };
            var stored = false;
            const ok = if (env.monitor) |mon| blk: {
                var hit = mon.valid and mon.addr == addr;
                mon.clear();
                if (hit and env.parallel and env.memory.cmpxchg != null) {
                    // Another thread's store comes before or after: one
                    // host compare-and-swap (QEMU's MTTCG does the same).
                    const old = (access: {
                        if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                        break :access env.memory.cmpxchg.?(env.memory.ctx, addr, info, mon.val, v);
                    }) catch |e| {
                        return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .write, .err = e } };
                    };
                    stored = true;
                    break :blk mon.stillHolds(old, size);
                }
                if (hit) {
                    // The compare half of QEMU's compare-and-swap; a fault
                    // is the store's.
                    const now = (access: {
                        if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                        break :access env.memory.load(env.memory.ctx, addr, info);
                    }) catch |e| {
                        if (env.taint) |tk| tk.recordFault(block, inst, true);
                        return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .write, .err = e } };
                    };
                    hit = mon.stillHolds(now, size);
                }
                break :blk hit;
            } else false;
            if (ok and !stored) {
                (access: {
                    if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                    break :access env.memory.store(env.memory.ctx, addr, info, v);
                }) catch |e| {
                    if (env.taint) |tk| tk.recordFault(block, inst, true);
                    return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .write, .err = e } };
                };
                if (env.taint) |tk| tk.guestStore(block, inst, addr, size);
            }
            try set(block, env, scratch, inst.dst, @intFromBool(ok), inst.ty);
            if (env.taint) |tk| tk.writeRef(block, inst.dst, false);
            if (with_sym) if (env.sym) |sy| sy.storeCond(block, inst, addr, ok, env.state, scratch);
        },
        .excl_clear => if (env.monitor) |mon| mon.clear(),
        .mb => {},
        .cmpxchg => {
            const addr = try get(block, env, scratch, inst.args[0]);
            const expected = (try get(block, env, scratch, inst.args[1])) & inst.ty.mask();
            const new = try get(block, env, scratch, inst.args[2]);
            const size = inst.mem.size.bytes();
            const info = AccessInfo{ .pc = cur.pc, .mem = inst.mem, .rmw = inst.imm == op.rmw_imm };
            if (env.parallel) if (env.memory.cmpxchg) |cx| {
                const old = (access: {
                    if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                    break :access cx(env.memory.ctx, addr, info, expected, new);
                }) catch |e| {
                    return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .write, .err = e } };
                };
                try set(block, env, scratch, inst.dst, old, inst.ty);
                return null;
            };
            const old = (access: {
                if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                break :access env.memory.load(env.memory.ctx, addr, info);
            }) catch |e| {
                if (env.taint) |tk| tk.recordFault(block, inst, false);
                return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .read, .err = e } };
            };
            if (old == expected & sizeMaskBytes(size)) {
                env.memory.store(env.memory.ctx, addr, info, new) catch |e| {
                    if (env.taint) |tk| tk.recordFault(block, inst, true);
                    return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .write, .err = e } };
                };
            }
            try set(block, env, scratch, inst.dst, old, inst.ty);
            // The old value (and its taint) first, then the new value's
            // taint over the memory it replaced.
            if (env.taint) |tk| {
                tk.guestLoad(block, inst, addr, size);
                if (old == expected & sizeMaskBytes(size)) tk.storeValue(block, inst.args[2], addr, size);
            }
            if (env.taint) |tk| tk.guestLoad(block, inst, addr, size);
            if (with_sym) if (env.sym) |sy| sy.atomic(block, inst, addr, old, expected, old == expected & sizeMaskBytes(size), env.state, scratch);
        },
        .fadd, .fsub, .fmul, .fdiv, .fmin, .fmax, .fminnm, .fmaxnm, .fcmp, .fsqrt, .frint, .fcvt, .fmuladd => if (inst.ty == .v128) {
            try fpLanes(with_sym, block, env, scratch, inst);
        } else {
            if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
            const n = op.shapeTable[@intFromEnum(inst.op)].args;
            var v: [op.MAX_ARGS]u64 = undefined;
            for (0..n) |i| v[i] = try get(block, env, scratch, inst.args[i]);
            const r = fpCompute(inst, v[0 .. n - 1], @truncate(v[n - 1]));
            try set(block, env, scratch, inst.dst, r.value, inst.ty);
            try set(block, env, scratch, inst.dst2, r.flags, .i32);
            if (env.taint) |tk| tk.compute(block, inst);
        },
        .guest_st => if (inst.mem.size == .o) {
            const addr = try get(block, env, scratch, inst.args[0]);
            const v = try getV(block, env, scratch, inst.args[1]);
            var at = addr;
            guestStore128(env, inst.mem, &at, cur.pc, v) catch |e| {
                if (env.taint) |tk| tk.recordFault(block, inst, true);
                return .{ .mem_fault = .{ .at = cur, .addr = at, .kind = .write, .err = e } };
            };
            if (env.taint) |tk| tk.guestStore(block, inst, addr, 16);
            if (with_sym) if (env.sym) |sy| sy.guestStore(block, inst, addr, env.state, scratch);
        } else {
            const addr = try get(block, env, scratch, inst.args[0]);
            const v = try get(block, env, scratch, inst.args[1]);
            const size = inst.mem.size.bytes();
            const info = AccessInfo{ .pc = cur.pc, .mem = inst.mem };
            (access: {
                if (misaligned(inst.mem, env, addr, size)) break :access MemError.Unaligned;
                break :access env.memory.store(env.memory.ctx, addr, info, v);
            }) catch |e| {
                if (env.taint) |tk| tk.recordFault(block, inst, true);
                return .{ .mem_fault = .{ .at = cur, .addr = addr, .kind = .write, .err = e } };
            };
            if (env.taint) |tk| tk.guestStore(block, inst, addr, size);
            if (with_sym) if (env.sym) |sy| sy.guestStore(block, inst, addr, env.state, scratch);
        },

        .call => {
            if (inst.imm >= env.helpers.len) return Error.NoSuchHelper;
            if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
            var vals: [op.MAX_ARGS]u64 = undefined;
            const n = inst.argCount();
            for (inst.args[0..n], 0..) |a, i| vals[i] = try get(block, env, scratch, a);
            const r = env.helpers[@intCast(inst.imm)](env.helper_ctx, vals[0..n]) catch
                return .{ .helper_stop = cur };
            if (!inst.dst.isNone()) try set(block, env, scratch, inst.dst, r, inst.ty);
            if (env.taint) |tk| tk.compute(block, inst);
        },

        .fcmp_vec => try fpLanes(with_sym, block, env, scratch, inst),
        // The scalar-operand vector ops read their scalar as the low
        // bits; everything else is v128 in and out.
        .mov_vec, .dup_vec, .extract_vec, .insert_vec, .cat_vec, .and_vec, .or_vec, .xor_vec, .andc_vec, .orc_vec, .not_vec, .bitsel_vec, .add_vec, .sub_vec, .mul_vec, .neg_vec, .abs_vec, .ssadd_vec, .usadd_vec, .sssub_vec, .ussub_vec, .smin_vec, .umin_vec, .smax_vec, .umax_vec, .shli_vec, .shri_vec, .sari_vec, .sshl_vec, .ushl_vec, .cmp_vec, .cnt_vec, .clz_vec, .zip1_vec, .zip2_vec, .uzp1_vec, .uzp2_vec, .trn1_vec, .trn2_vec, .ext_vec, .tbl_vec, .rev_vec, .widenu_vec, .widens_vec, .narrow_vec, .qnarrows_vec, .qnarrowu_vec, .qnarrowsu_vec => {
            if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
            const n = op.shapeTable[@intFromEnum(inst.op)].args;
            var v: [3]u128 = .{ 0, 0, 0 };
            for (0..n) |i| v[i] = try getV(block, env, scratch, inst.args[i]);
            const r = vec.compute(inst.op, inst.vece, inst.imm, inst.cond, v[0], v[1], v[2]);
            if (inst.ty == .v128) {
                try setV(block, env, scratch, inst.dst, r.value);
            } else {
                try set(block, env, scratch, inst.dst, @truncate(r.value), inst.ty);
            }
            if (!inst.dst2.isNone()) try set(block, env, scratch, inst.dst2, r.sat, .i32);
            if (env.taint) |tk| tk.compute(block, inst);
        },

        .add2, .sub2, .mulu2, .muls2, .addsat_s, .subsat_s, .addsat_u, .subsat_u, .sat_s, .sat_u => {
            if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
            const r = try compute2(block, env, scratch, inst);
            try set(block, env, scratch, inst.dst, r[0], inst.ty);
            try set(block, env, scratch, inst.dst2, r[1], inst.ty);
            if (env.taint) |tk| tk.compute(block, inst);
        },

        else => if (inst.ty == .v128) {
            // `mov` is the one generic op a v128 takes.
            if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
            try setV(block, env, scratch, inst.dst, try getV(block, env, scratch, inst.args[0]));
            if (env.taint) |tk| tk.compute(block, inst);
        } else {
            if (env.cmplog) |l| try noteCmpLog(l, block, env, scratch, inst, cur.pc);
            if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
            const v = try compute(block, env, scratch, inst);
            try set(block, env, scratch, inst.dst, v, inst.ty);
            if (env.taint) |tk| tk.compute(block, inst);
        },
        .insn_start, .set_label, .br, .brcond, .exit_tb, .goto_tb, .lookup_and_goto_ptr => unreachable,
    }
    return null;
}

/// CmpLog (PLAN.md M28 FZ-3): a compare's operands, and what the temps
/// it may test were computed from. Before the op runs, so its operands
/// are as it reads them.
fn noteCmpLog(l: *cmplog_mod.Log, block: *const Block, env: *Env, scratch: []u64, inst: *const Inst, pc: u64) Error!void {
    if (inst.ty == .v128) return;
    switch (inst.op) {
        .setcond, .movcond => {
            const a = try get(block, env, scratch, inst.args[0]);
            const b = try get(block, env, scratch, inst.args[1]);
            logCompare(l, inst, a, b, pc);
        },
        .bit_not => l.setNot(inst.dst.index(), try get(block, env, scratch, inst.args[0])),
        .sub => l.setPair(inst.dst.index(), try get(block, env, scratch, inst.args[0]), try get(block, env, scratch, inst.args[1])),
        .add => {
            const p = inst.args[0].index();
            const q = inst.args[1].index();
            const pv = try get(block, env, scratch, inst.args[0]);
            const qv = try get(block, env, scratch, inst.args[1]);
            const d = inst.dst.index();
            // `a + ~x` is `a - x - 1`: A64's SUBS, before its `+ 1`.
            if (l.originOf(q)) |o| if (o.kind == .not) return l.setPair(d, pv, o.a);
            if (l.originOf(p)) |o| if (o.kind == .not) return l.setPair(d, qv, o.a);
            // ... and the `+ 1` after it keeps what it was computed from.
            if (qv == 1) if (l.originOf(p)) |o| if (o.kind == .pair) return l.setPair(d, o.a, o.b);
            l.clearOrigin(d);
        },
        else => if (!inst.dst.isNone()) l.clearOrigin(inst.dst.index()),
    }
}

fn logCompare(l: *cmplog_mod.Log, inst: *const Inst, a: u64, b: u64, pc: u64) void {
    if (inst.ty == .v128) return;
    const size: u8 = if (inst.ty == .i64) 8 else 4;
    const m = inst.ty.mask();
    // A result tested (against zero, or against an operand: a carry):
    // the operands it was computed from are the compare, the result is
    // not.
    var origin = false;
    for (inst.args[0..2]) |r| if (!r.isNone()) if (l.originOf(r.index())) |o| if (o.kind == .pair) {
        l.add(o.a & m, o.b & m, size, pc);
        origin = true;
    };
    if (!origin) l.add(a & m, b & m, size, pc);
}

/// The double-width ops: `.{ low, high }`.
fn compute2(block: *const Block, env: *Env, scratch: []u64, inst: *const Inst) Error![2]u64 {
    var raw: [op.MAX_ARGS]u64 = .{ 0, 0, 0, 0 };
    const n = op.shapeTable[@intFromEnum(inst.op)].args;
    for (0..n) |i| raw[i] = try get(block, env, scratch, inst.args[i]);
    return evalDouble(inst, raw);
}

/// A double-width or saturating op on its operand values, as read:
/// `.{ low, high }` (or `.{ value, flag }`). What `compute2` runs, and
/// what the symbolic expressions are checked against (`sym.zig`).
pub fn evalDouble(inst: *const Inst, raw: [op.MAX_ARGS]u64) [2]u64 {
    const ty = inst.ty;
    const m = ty.mask();
    const bits: u7 = @intCast(ty.bits());
    var v: [op.MAX_ARGS]u64 = undefined;
    for (0..op.MAX_ARGS) |i| v[i] = raw[i] & m;

    switch (inst.op) {
        .addsat_s, .subsat_s => {
            const a: i128 = op.signExtend(v[0], ty);
            const b: i128 = op.signExtend(v[1], ty);
            const exact = if (inst.op == .addsat_s) a + b else a - b;
            const hi: i128 = (@as(i128, 1) << (bits - 1)) - 1;
            const lo: i128 = -(@as(i128, 1) << (bits - 1));
            const r = std.math.clamp(exact, lo, hi);
            return .{ @as(u64, @truncate(@as(u128, @bitCast(r)))) & m, @intFromBool(r != exact) };
        },
        .addsat_u, .subsat_u => {
            const a: i128 = v[0];
            const b: i128 = v[1];
            const exact = if (inst.op == .addsat_u) a + b else a - b;
            const r = std.math.clamp(exact, 0, @as(i128, m));
            return .{ @as(u64, @intCast(r)), @intFromBool(r != exact) };
        },
        .sat_s, .sat_u => {
            const a: i128 = op.signExtend(v[0], ty);
            const w: u7 = @intCast(inst.imm);
            const hi: i128 = if (inst.op == .sat_s) (@as(i128, 1) << (w - 1)) - 1 else (@as(i128, 1) << w) - 1;
            const lo: i128 = if (inst.op == .sat_s) -(@as(i128, 1) << (w - 1)) else 0;
            const r = std.math.clamp(a, lo, hi);
            return .{ @as(u64, @truncate(@as(u128, @bitCast(r)))) & m, @intFromBool(r != a) };
        },
        else => {},
    }
    const wide: u128 = switch (inst.op) {
        .add2, .sub2 => blk: {
            const a = @as(u128, v[1]) << bits | v[0];
            const b = @as(u128, v[3]) << bits | v[2];
            break :blk if (inst.op == .add2) a +% b else a -% b;
        },
        .mulu2 => @as(u128, v[0]) * @as(u128, v[1]),
        .muls2 => blk: {
            const a: i128 = op.signExtend(v[0], ty);
            const b: i128 = op.signExtend(v[1], ty);
            break :blk @bitCast(a * b);
        },
        else => unreachable,
    };
    return .{ @as(u64, @truncate(wide)) & m, @as(u64, @truncate(wide >> bits)) & m };
}

pub fn retire(env: *Env, at: Loc) void {
    env.retired += 1;
    if (env.on_retire) |h| h.func(h.ctx, at.pc, at.extra);
}

fn target(block: *const Block, inst: *const Inst) Error!usize {
    return block.labels.items[inst.label.index()].at orelse Error.LabelNeverPlaced;
}

/// The value-producing ops that need nothing but their operands.
fn compute(block: *const Block, env: *Env, scratch: []u64, inst: *const Inst) Error!u64 {
    const shape = op.shapeTable[@intFromEnum(inst.op)];
    var raw: [op.MAX_ARGS]u64 = .{ 0, 0, 0, 0 };
    for (0..shape.args) |i| raw[i] = try get(block, env, scratch, inst.args[i]);
    return evalScalar(inst, raw);
}

/// Can `evalScalar` compute `o`? The pure single-result scalar ops.
pub fn isFoldable(o: op.Opcode) bool {
    return switch (o) {
        .mov, .add, .sub, .mul, .neg, .divu, .remu, .divs, .rems => true,
        .bit_and, .bit_or, .bit_xor, .bit_not, .bit_andc, .bit_orc => true,
        .shl, .shr, .sar, .rotl, .rotr, .deposit, .extract, .sextract => true,
        .ext8s, .ext8u, .ext16s, .ext16u, .ext32s, .ext32u, .bswap16, .bswap32, .bswap64 => true,
        .clz, .rbit, .ctz, .ctpop, .extu_i32_i64, .ext_i32_i64, .extrl_i64_i32, .extrh_i64_i32 => true,
        .setcond, .movcond => true,
        else => false,
    };
}

/// A pure scalar op (`isFoldable`, or `movi`) on its operand values, as
/// read (untruncated). What the interpreter runs, and what the optimiser
/// folds constants with.
pub fn evalScalar(inst: *const Inst, raw: [op.MAX_ARGS]u64) u64 {
    const ty = inst.ty;
    const m = ty.mask();
    const bits: u7 = @intCast(ty.bits());
    const a = raw[0] & m;
    const b = raw[1] & m;

    return switch (inst.op) {
        .mov => a,
        .movi => inst.imm,
        .add => a +% b,
        .sub => a -% b,
        .mul => a *% b,
        .neg => 0 -% a,
        // Division by zero yields zero, and the signed overflow case yields
        // the dividend: that is what ARM's UDIV/SDIV do with traps off, and a
        // frontend whose architecture traps instead checks before dividing.
        .divu => if (b == 0) 0 else a / b,
        .remu => if (b == 0) a else a % b,
        .divs => blk: {
            if (b == 0) break :blk 0;
            const sa = op.signExtend(a, ty);
            const sb = op.signExtend(b, ty);
            if (sb == -1) break :blk 0 -% a;
            break :blk @bitCast(@divTrunc(sa, sb));
        },
        .rems => blk: {
            if (b == 0) break :blk a;
            const sa = op.signExtend(a, ty);
            const sb = op.signExtend(b, ty);
            if (sb == -1) break :blk 0;
            break :blk @bitCast(@rem(sa, sb));
        },

        .bit_and => a & b,
        .bit_or => a | b,
        .bit_xor => a ^ b,
        .bit_not => ~a,
        .bit_andc => a & ~b,
        .bit_orc => a | ~b,

        // Shift counts are taken modulo the width, as most hosts do and as
        // TCG leaves them. An architecture whose shifts saturate (ARM's
        // register-specified shifts do) handles the large counts in its lifter.
        .shl => a << shiftAmt(b, bits),
        .shr => a >> shiftAmt(b, bits),
        .sar => @bitCast(op.signExtend(a, ty) >> shiftAmt(b, bits)),
        .rotl => rotl(a, b, bits),
        .rotr => rotl(a, (bits - (b % bits)) % bits, bits),

        .deposit => blk: {
            const f = inst.field;
            const fm = fieldMask(f.len) << @intCast(f.pos);
            break :blk (a & ~fm) | ((b << @intCast(f.pos)) & fm);
        },
        .extract => (a >> @intCast(inst.field.pos)) & fieldMask(inst.field.len),
        .sextract => blk: {
            const f = inst.field;
            const field = (a >> @intCast(f.pos)) & fieldMask(f.len);
            break :blk signExtendBits(field, f.len);
        },

        .ext8s => signExtendBits(a & 0xff, 8),
        .ext8u => a & 0xff,
        .ext16s => signExtendBits(a & 0xffff, 16),
        .ext16u => a & 0xffff,
        .ext32s => signExtendBits(a & 0xffff_ffff, 32),
        .ext32u => a & 0xffff_ffff,

        .bswap16 => @byteSwap(@as(u16, @truncate(a))),
        .bswap32 => @byteSwap(@as(u32, @truncate(a))),
        .bswap64 => @byteSwap(a),

        .clz => if (a == 0) bits else @as(u64, @clz(a)) - (64 - @as(u64, bits)),
        .rbit => @bitReverse(a) >> @intCast(64 - @as(u7, bits)),
        .ctz => if (a == 0) bits else @ctz(a),
        .ctpop => @popCount(a),

        // Conversions: the source is the other width, so use it untruncated.
        .extu_i32_i64 => raw[0] & 0xffff_ffff,
        .ext_i32_i64 => signExtendBits(raw[0] & 0xffff_ffff, 32),
        .extrl_i64_i32 => raw[0] & 0xffff_ffff,
        .extrh_i64_i32 => raw[0] >> 32,

        .setcond => @intFromBool(inst.cond.eval(a, b, ty)),
        .movcond => if (inst.cond.eval(a, b, ty)) raw[2] else raw[3],

        // Handled by `run` before reaching here.
        .set_label, .br, .brcond, .exit_tb, .insn_start, .ld, .st, .guest_ld, .guest_st, .call => unreachable,
        .add2, .sub2, .mulu2, .muls2, .addsat_s, .subsat_s, .addsat_u, .subsat_u, .sat_s, .sat_u => unreachable,
        .guest_ld_excl, .guest_st_cond, .excl_clear, .cmpxchg, .mb => unreachable,
        .fadd, .fsub, .fmul, .fdiv, .fmin, .fmax, .fminnm, .fmaxnm, .fcmp, .fsqrt, .frint, .fcvt, .fmuladd => unreachable,
        .goto_tb, .lookup_and_goto_ptr, .fcmp_vec => unreachable,
        .mov_vec, .dup_vec, .extract_vec, .insert_vec, .cat_vec, .and_vec, .or_vec, .xor_vec, .andc_vec, .orc_vec, .not_vec, .bitsel_vec, .add_vec, .sub_vec, .mul_vec, .neg_vec, .abs_vec, .ssadd_vec, .usadd_vec, .sssub_vec, .ussub_vec, .smin_vec, .umin_vec, .smax_vec, .umax_vec, .shli_vec, .shri_vec, .sari_vec, .sshl_vec, .ushl_vec, .cmp_vec, .cnt_vec, .clz_vec, .zip1_vec, .zip2_vec, .uzp1_vec, .uzp2_vec, .trn1_vec, .trn2_vec, .ext_vec, .tbl_vec, .rev_vec, .widenu_vec, .widens_vec, .narrow_vec, .qnarrows_vec, .qnarrowu_vec, .qnarrowsu_vec => unreachable,
    };
}

fn sizeMaskBytes(size: u8) u64 {
    return if (size >= 8) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(size * 8)) - 1;
}

const FpResult = struct { value: u64, flags: u64 };

fn sfRound(r: op.FpRound, ctl: u32) sf.RMode {
    return switch (r) {
        .control => @enumFromInt((ctl >> 22) & 3),
        .nearest, .away => .nearest,
        .plus => .plus,
        .minus => .minus,
        .zero => .zero,
    };
}

/// The FP ops, on the softfloat. `v` holds the value operands.
fn fpCompute(inst: *const Inst, v: []const u64, ctl: u32) FpResult {
    var m = sf.Mode.fromFpscr(ctl);
    if (inst.fp.rv) {
        m.riscv = true;
        m.dn = true;
        if (inst.fp.round != .control) {
            m.rmode = sfRound(inst.fp.round, ctl);
            m.ties_away = inst.fp.round == .away;
        }
    }
    const a = inst.fp;
    // Half-precision arithmetic, and conversions between halves and
    // integers, flush by FPSCR.FZ16 (bit 19), and that flush raises no IDC
    // (QEMU's FPST_*_F16); a conversion between float formats is FPConvert's.
    const half = (a.fmt == .f16 and !(inst.op == .fcvt and a.to.isFloat())) or (!a.fmt.isFloat() and a.to == .f16);
    if (half) {
        m.fz = ctl & (1 << 19) != 0;
        var r = fpComputeIn(inst, v, m, ctl);
        r.flags &= ~sf.IDC;
        return r;
    }
    return fpComputeIn(inst, v, m, ctl);
}

fn fpComputeIn(inst: *const Inst, v: []const u64, m: sf.Mode, ctl: u32) FpResult {
    return switch (inst.fp.fmt) {
        .f16 => fpIn(sf.F16, inst, v, m, ctl),
        .f32 => fpIn(sf.F32, inst, v, m, ctl),
        .f64 => fpIn(sf.F64, inst, v, m, ctl),
        .bf16 => unreachable, // only a result
        // fcvt from an integer.
        else => fromInteger(inst, v[0], m, ctl),
    };
}

fn fpIn(comptime F: type, inst: *const Inst, v: []const u64, m: sf.Mode, ctl: u32) FpResult {
    const x: F.Bits = @truncate(v[0]);
    const y: F.Bits = if (v.len > 1) @truncate(v[1]) else 0;
    const r: sf.Result(F.Bits) = switch (inst.op) {
        .fadd => sf.add(F, x, y, m),
        .fsub => sf.sub(F, x, y, m),
        .fmul => sf.mul(F, x, y, m),
        .fdiv => sf.div(F, x, y, m),
        .fmin => sf.min(F, x, y, m),
        .fmax => sf.max(F, x, y, m),
        .fminnm => sf.minNum(F, x, y, m),
        .fmaxnm => sf.maxNum(F, x, y, m),
        .fsqrt => sf.sqrt(F, x, m),
        .fmuladd => sf.mulAdd(F, x, y, @truncate(v[2]), m),
        .frint => sf.roundInt(F, x, sfRound(inst.fp.round, ctl), inst.fp.round == .away, inst.fp.exact, m),
        .fcmp => {
            const c = sf.compare(F, x, y, inst.fp.signal, m);
            return .{ .value = c.value, .flags = c.flags };
        },
        .fcvt => return convertFrom(F, inst, x, m, ctl),
        else => unreachable,
    };
    return .{ .value = r.value, .flags = r.flags };
}

fn convertFrom(comptime F: type, inst: *const Inst, x: F.Bits, m: sf.Mode, ctl: u32) FpResult {
    const to = inst.fp.to;
    if (inst.fp.js) {
        const r = sf.jsConvert(x, m);
        return .{ .value = r.value, .flags = r.flags };
    }
    switch (to) {
        .bf16 => {
            const r = sf.convert(sf.BF16, F, x, m);
            return .{ .value = r.value, .flags = r.flags };
        },
        .f16 => {
            const r = sf.convert(sf.F16, F, x, m);
            return .{ .value = r.value, .flags = r.flags };
        },
        .f32 => {
            const r = sf.convert(sf.F32, F, x, m);
            return .{ .value = r.value, .flags = r.flags };
        },
        .f64 => {
            const r = sf.convert(sf.F64, F, x, m);
            return .{ .value = r.value, .flags = r.flags };
        },
        else => {
            const bits: u8 = switch (to) {
                .s16, .u16 => 16,
                .s32, .u32 => 32,
                else => 64,
            };
            const signed = to == .s16 or to == .s32 or to == .s64;
            const r = sf.toIntRounded(F, x, bits, signed, inst.fp.frac, sfRound(inst.fp.round, ctl), inst.fp.round == .away, m);
            // A 16-bit result is sign- or zero-extended into its i32.
            const val = if (bits == 16 and signed) signExtendBits(r.value & 0xffff, 16) else r.value;
            return .{ .value = val, .flags = r.flags };
        },
    }
}

fn fromInteger(inst: *const Inst, x: u64, m0: sf.Mode, ctl: u32) FpResult {
    const k = inst.fp.fmt;
    // A fixed rounding (A32's VCVT from fixed point rounds to nearest,
    // whatever FPSCR says).
    var m = m0;
    if (inst.fp.round != .control) m.rmode = sfRound(inst.fp.round, ctl);
    const bits: u8 = switch (k) {
        .s16, .u16 => 16,
        .s32, .u32 => 32,
        else => 64,
    };
    const signed = k == .s16 or k == .s32 or k == .s64;
    const src = x & sizeMaskBytes(bits / 8);
    return switch (inst.fp.to) {
        .f16 => blk: {
            const r = sf.fromInt(sf.F16, src, bits, signed, inst.fp.frac, m);
            break :blk .{ .value = r.value, .flags = r.flags };
        },
        .f32 => blk: {
            const r = sf.fromInt(sf.F32, src, bits, signed, inst.fp.frac, m);
            break :blk .{ .value = r.value, .flags = r.flags };
        },
        else => blk: {
            const r = sf.fromInt(sf.F64, src, bits, signed, inst.fp.frac, m);
            break :blk .{ .value = r.value, .flags = r.flags };
        },
    };
}

fn shiftAmt(b: u64, bits: u7) u6 {
    return @intCast(b % bits);
}

fn rotl(a: u64, b: u64, bits: u7) u64 {
    const n: u7 = @intCast(b % bits);
    if (n == 0) return a;
    const m: u64 = if (bits == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(bits)) - 1;
    return ((a << @intCast(n)) | (a >> @intCast(bits - n))) & m;
}

fn fieldMask(len: u8) u64 {
    return if (len >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(len)) - 1;
}

/// Sign-extend the low `len` bits of `v` to 64.
fn signExtendBits(v: u64, len: u8) u64 {
    if (len == 0 or len >= 64) return v;
    const shift: u6 = @intCast(64 - @as(u7, @intCast(len)));
    return @bitCast((@as(i64, @bitCast(v << shift))) >> shift);
}

fn signExtendBytes(v: u64, size: u8) u64 {
    return signExtendBits(v, size * 8);
}

/// Does this access violate an alignment rule that applies right now?
fn misaligned(mem: op.MemOp, env: *const Env, addr: u64, size: u8) bool {
    if (mem.align_to > 1 and addr % mem.align_to != 0) return true;
    if (addr % size == 0) return false;
    const trap = if (env.trap_unaligned) |p| p.* else false;
    return mem.align_required or (mem.unaligned_traps and trap);
}

// -- operands ----------------------------------------------------------------

fn get(block: *const Block, env: *Env, scratch: []u64, ref: TempRef) Error!u64 {
    const t = &block.temps.items[ref.index()];
    return switch (t.kind) {
        .constant => t.value,
        .global => try loadState(env, t.offset, .{ .size = if (t.ty == .i32) .l else .q }),
        // Masked: the compact form (`fast.zig`) writes an i32 as 4 bytes.
        .local, .temp => scratch[ref.index()] & t.ty.mask(),
    };
}

/// A v128 operand (or a scalar one, zero-extended).
fn getV(block: *const Block, env: *Env, scratch: []u64, ref: TempRef) Error!u128 {
    const t = &block.temps.items[ref.index()];
    if (t.ty != .v128) return try get(block, env, scratch, ref);
    return switch (t.kind) {
        .constant => (@as(u128, block.temps.items[ref.index() + 1].value) << 64) | t.value,
        .global => (@as(u128, try loadState(env, t.offset + 8, .{ .size = .q })) << 64) | try loadState(env, t.offset, .{ .size = .q }),
        .local, .temp => (@as(u128, scratch[ref.index() + 1]) << 64) | scratch[ref.index()],
    };
}

fn setV(block: *const Block, env: *Env, scratch: []u64, ref: TempRef, value: u128) Error!void {
    const t = &block.temps.items[ref.index()];
    const lo: u64 = @truncate(value);
    const hi: u64 = @truncate(value >> 64);
    switch (t.kind) {
        .constant => unreachable,
        .global => {
            try storeState(env, t.offset, .{ .size = .q }, lo);
            try storeState(env, t.offset + 8, .{ .size = .q }, hi);
        },
        .local, .temp => {
            scratch[ref.index()] = lo;
            scratch[ref.index() + 1] = hi;
        },
    }
}

/// A 128-bit guest load: two 64-bit accesses in address order, which is
/// what memory hooks see (a taint tracker records the 16 bytes as one).
/// On a fault, `addr` is left at the half that faulted: the second half's
/// is `addr + 8`, which an AArch64 FAR must report.
fn guestLoad128(env: *Env, mem: op.MemOp, addr: *u64, pc: u64) MemError!u128 {
    if (misaligned(mem, env, addr.*, 16)) return MemError.Unaligned;
    var half = mem;
    half.size = .q;
    const info = AccessInfo{ .pc = pc, .mem = half };
    const first = try env.memory.load(env.memory.ctx, addr.*, info);
    addr.* +%= 8;
    const second = try env.memory.load(env.memory.ctx, addr.*, info);
    addr.* -%= 8;
    return if (mem.endian == .big) (@as(u128, first) << 64) | second else (@as(u128, second) << 64) | first;
}

/// A 128-bit guest store, as `guestLoad128`. A fault on the second half
/// leaves the first half written: the pair is not single-copy atomic, and
/// the architectures allow that of a 128-bit store that faults part way.
fn guestStore128(env: *Env, mem: op.MemOp, addr: *u64, pc: u64, v: u128) MemError!void {
    if (misaligned(mem, env, addr.*, 16)) return MemError.Unaligned;
    var half = mem;
    half.size = .q;
    const info = AccessInfo{ .pc = pc, .mem = half };
    const lo: u64 = @truncate(v);
    const hi: u64 = @truncate(v >> 64);
    const big = mem.endian == .big;
    try env.memory.store(env.memory.ctx, addr.*, info, if (big) hi else lo);
    addr.* +%= 8;
    try env.memory.store(env.memory.ctx, addr.*, info, if (big) lo else hi);
    addr.* -%= 8;
}

/// An FP op at type v128: the scalar op on each lane of `fp.fmt`'s width,
/// the flags ORed; or `fcmp_vec`, a mask per lane.
fn fpLanes(comptime with_sym: bool, block: *const Block, env: *Env, scratch: []u64, inst: *const Inst) Error!void {
    if (with_sym) if (env.sym) |sy| sy.compute(block, inst, env.state, scratch);
    const n = op.shapeTable[@intFromEnum(inst.op)].args;
    var v: [3]u128 = undefined;
    for (0..n - 1) |i| v[i] = try getV(block, env, scratch, inst.args[i]);
    const ctl: u32 = @truncate(try get(block, env, scratch, inst.args[n - 1]));
    const bits = op.fpBits(inst.fp.fmt);
    var scalar = inst.*;
    scalar.op = if (inst.op == .fcmp_vec) .fcmp else inst.op;
    var r: u128 = 0;
    var flags: u64 = 0;
    for (0..128 / @as(usize, bits)) |l| {
        var lanes: [3]u64 = undefined;
        for (0..n - 1) |i| lanes[i] = vec.lane(v[i], bits, l);
        const res = fpCompute(&scalar, lanes[0 .. n - 1], ctl);
        flags |= res.flags;
        const out: u64 = if (inst.op == .fcmp_vec) (if (fcmpHolds(inst.cond, res.value)) std.math.maxInt(u64) else 0) else res.value;
        r = vec.setLane(r, bits, l, out);
    }
    try setV(block, env, scratch, inst.dst, r);
    try set(block, env, scratch, inst.dst2, flags, .i32);
    if (env.taint) |tk| tk.compute(block, inst);
}

/// Does an FP compare's NZCV (equal 0110, less 1000, greater 0010,
/// unordered 0011) satisfy `c`? Unordered satisfies only `ne`.
fn fcmpHolds(c: op.Cond, nzcv: u64) bool {
    return switch (c) {
        .eq => nzcv == 0b0110,
        .ne => nzcv != 0b0110,
        .lt => nzcv == 0b1000,
        .le => nzcv == 0b1000 or nzcv == 0b0110,
        .gt => nzcv == 0b0010,
        .ge => nzcv == 0b0010 or nzcv == 0b0110,
        .always => true,
        else => false,
    };
}

fn set(block: *const Block, env: *Env, scratch: []u64, ref: TempRef, value: u64, ty: Type) Error!void {
    const t = &block.temps.items[ref.index()];
    const v = value & ty.mask();
    switch (t.kind) {
        .constant => unreachable, // `Block.emit` refuses a write to a constant.
        .global => try storeState(env, t.offset, .{ .size = if (t.ty == .i32) .l else .q }, v),
        .local, .temp => scratch[ref.index()] = v,
    }
}

/// The CPU state is little-endian, whatever the host.
fn loadState(env: *Env, offset: u64, mem: op.MemOp) Error!u64 {
    const n = mem.size.bytes();
    if (offset > env.state.len or env.state.len - offset < n) return Error.StateOutOfRange;
    const p = env.state[@intCast(offset)..];
    const v: u64 = switch (mem.size) {
        .b => p[0],
        .w => std.mem.readInt(u16, p[0..2], .little),
        .l => std.mem.readInt(u32, p[0..4], .little),
        // A 128-bit access is two of these (see `getV`).
        .q, .o => std.mem.readInt(u64, p[0..8], .little),
    };
    return if (mem.signed) signExtendBytes(v, n) else v;
}

fn storeState(env: *Env, offset: u64, mem: op.MemOp, value: u64) Error!void {
    const n = mem.size.bytes();
    if (offset > env.state.len or env.state.len - offset < n) return Error.StateOutOfRange;
    const p = env.state[@intCast(offset)..];
    switch (mem.size) {
        .b => p[0] = @truncate(value),
        .w => std.mem.writeInt(u16, p[0..2], @truncate(value), .little),
        .l => std.mem.writeInt(u32, p[0..4], @truncate(value), .little),
        .q, .o => std.mem.writeInt(u64, p[0..8], value, .little),
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A tiny CPU state for tests: four 32-bit registers and a 64-bit one.
const TestState = extern struct {
    r0: u32 = 0,
    r1: u32 = 0,
    r2: u32 = 0,
    r3: u32 = 0,
    wide: u64 = 0,
    q: [2]u64 = .{ 0, 0 },
};

/// 4 KiB of little-endian memory at 0x1000; anything else is unmapped.
/// The interpreter's tests use this rather than the emulator's address
/// space, which lives above the IR and is tested on its own.
const TestMemory = struct {
    bytes: [0x1000]u8 = @splat(0),

    fn load(ctx: *anyopaque, addr: u64, info: AccessInfo) MemError!u64 {
        const self: *TestMemory = @ptrCast(@alignCast(ctx));
        const n = info.mem.size.bytes();
        if (addr < 0x1000 or addr + n > 0x2000) return MemError.Unmapped;
        const b = self.bytes[@intCast(addr - 0x1000)..][0..n];
        var v: u64 = 0;
        for (0..n) |i| {
            const byte: u64 = b[if (info.mem.endian == .little) i else n - 1 - i];
            v |= byte << @intCast(i * 8);
        }
        return v;
    }

    fn store(ctx: *anyopaque, addr: u64, info: AccessInfo, value: u64) MemError!void {
        const self: *TestMemory = @ptrCast(@alignCast(ctx));
        const n = info.mem.size.bytes();
        if (addr < 0x1000 or addr + n > 0x2000) return MemError.Unmapped;
        const b = self.bytes[@intCast(addr - 0x1000)..][0..n];
        for (0..n) |i| b[if (info.mem.endian == .little) i else n - 1 - i] = @truncate(value >> @intCast(i * 8));
    }

    fn memory(self: *TestMemory) Memory {
        return .{ .ctx = self, .load = load, .store = store };
    }

    fn readU32(self: *TestMemory, addr: u64) u32 {
        return std.mem.readInt(u32, self.bytes[@intCast(addr - 0x1000)..][0..4], .little);
    }
};

const Fixture = struct {
    state: TestState = .{},
    mem: TestMemory = .{},
    scratch: [64]u64 = undefined,

    fn init() !Fixture {
        return .{};
    }

    fn deinit(self: *Fixture) void {
        _ = self;
    }

    fn env(self: *Fixture) Env {
        return .{ .state = std.mem.asBytes(&self.state), .memory = self.mem.memory() };
    }
};

fn globals(b: *Block) ![4]TempRef {
    return .{
        try b.addGlobal("r0", .i32, @offsetOf(TestState, "r0")),
        try b.addGlobal("r1", .i32, @offsetOf(TestState, "r1")),
        try b.addGlobal("r2", .i32, @offsetOf(TestState, "r2")),
        try b.addGlobal("r3", .i32, @offsetOf(TestState, "r3")),
    };
}

test "threads: a writable entry installed while its page became code is read-only once installed (PLAN.md M32 SP-6)" {
    const T = struct {
        var byte: [Tlb.page_size]u8 = undefined;
        fn fill(_: *anyopaque, addr: u64) ?Tlb.Entry {
            return .{ .tag = addr >> Tlb.page_shift, .host = &byte, .read = true, .write = true };
        }
        // The page at 0x2000 became code after the fill looked.
        fn recheck(_: *anyopaque, addr: u64) bool {
            return addr >> Tlb.page_shift != 2;
        }
    };
    var dummy: u8 = 0;
    var tlb = Tlb{ .fill = T.fill, .ctx = &dummy, .recheck = T.recheck };
    tlb.miss(0x1000);
    tlb.miss(0x2000);
    try testing.expect(tlb.slot(0x1000).write);
    try testing.expect(!tlb.slot(0x2000).write);
    try testing.expect(tlb.slot(0x2000).read);
}

test "the soft TLB keeps a set of entries per privilege, and a flush drops them all" {
    const T = struct {
        var fills: usize = 0;
        var byte: [Tlb.page_size]u8 = undefined;
        fn fill(_: *anyopaque, addr: u64) ?Tlb.Entry {
            fills += 1;
            return .{ .tag = addr >> Tlb.page_shift, .host = &byte, .read = true, .write = (addr >> 20) & 1 == 0 };
        }
    };
    var dummy: u8 = 0;
    var tlb = Tlb{ .fill = T.fill, .ctx = &dummy };
    // Unknown after creation: the first select drops what was filled.
    tlb.miss(0x1000);
    tlb.select(1);
    try testing.expect(tlb.slot(0x1000).tag == Tlb.no_tag);
    tlb.miss(0x1000);
    tlb.miss(0x20_8000);
    try testing.expect(tlb.slot(0x1000).tag == 1);
    // Set 0 starts empty; set 1's entries come back.
    tlb.select(0);
    try testing.expect(tlb.slot(0x1000).tag == Tlb.no_tag);
    try testing.expect(tlb.slot(0x20_8000).tag == Tlb.no_tag);
    tlb.miss(0x5000);
    tlb.select(1);
    try testing.expect(tlb.slot(0x1000).tag == 1);
    try testing.expect(tlb.slot(0x20_8000).tag == 0x208);
    try testing.expect(tlb.slot(0x5000).tag == Tlb.no_tag);
    tlb.select(0);
    try testing.expect(tlb.slot(0x5000).tag == 5);
    try testing.expect(tlb.slot(0x1000).tag == Tlb.no_tag);
    // A flush forgets every set, and the next select keeps nothing.
    tlb.flush();
    tlb.miss(0x7000);
    tlb.select(1);
    try testing.expect(tlb.slot(0x1000).tag == Tlb.no_tag);
    try testing.expect(tlb.slot(0x7000).tag == Tlb.no_tag);
    tlb.select(0);
    try testing.expect(tlb.slot(0x5000).tag == Tlb.no_tag);
    try testing.expect(tlb.slot(0x7000).tag == Tlb.no_tag);
    // Every slot used: the whole set moves.
    var i: u64 = 0;
    while (i < Tlb.size) : (i += 1) tlb.miss(i << Tlb.page_shift);
    tlb.select(2);
    tlb.select(0);
    i = 0;
    while (i < Tlb.size) : (i += 1) try testing.expect(tlb.slot(i << Tlb.page_shift).tag == i);
}

test "arithmetic leaves the right values in the globals" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const t = try b.newTemp(.i32);

    try b.movi(.i32, r[0], 7);
    try b.movi(.i32, r[1], 5);
    try b.binop(.add, .i32, r[2], r[0], r[1]); // 12
    try b.binop(.sub, .i32, t, r[1], r[0]); // -2
    try b.mov(.i32, r[3], t);
    try b.binop(.mul, .i32, r[0], r[2], r[2]); // 144
    try b.exitTb(0);
    try b.verify();

    var e = f.env();
    try testing.expectEqual(Exit{ .exit_tb = 0 }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(144, f.state.r0);
    try testing.expectEqual(12, f.state.r2);
    // An i32 result is truncated to 32 bits: -2, not a 64-bit -2.
    try testing.expectEqual(0xffff_fffe, f.state.r3);
}

test "i32 ops wrap and signed ops sign-extend from 32 bits" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.movi(.i32, r[0], 0xffff_ffff);
    try b.binop(.add, .i32, r[1], r[0], try b.constant(.i32, 2)); // wraps to 1
    try b.binop(.sar, .i32, r[2], r[0], try b.constant(.i32, 4)); // -1 >> 4 = -1
    try b.binop(.divs, .i32, r[3], try b.constant(.i32, 0xffff_fff6), try b.constant(.i32, 3)); // -10/3 = -3
    try b.exitTb(0);

    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(1, f.state.r1);
    try testing.expectEqual(0xffff_ffff, f.state.r2);
    try testing.expectEqual(0xffff_fffd, f.state.r3);
}

test "division by zero and signed overflow give ARM's answers" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const zero = try b.constant(.i32, 0);

    try b.binop(.divu, .i32, r[0], try b.constant(.i32, 9), zero);
    try b.binop(.divs, .i32, r[1], try b.constant(.i32, 0x8000_0000), try b.constant(.i32, 0xffff_ffff));
    try b.exitTb(0);

    f.state.r0 = 99;
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0, f.state.r0);
    try testing.expectEqual(0x8000_0000, f.state.r1);
}

test "bitfields, extensions, swaps and clz" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.movi(.i32, r[0], 0x1234_5678);
    try b.extract(.i32, r[1], r[0], 8, 8, false); // 0x56
    try b.deposit(.i32, r[2], r[0], try b.constant(.i32, 0xab), 16, 8); // 0x12ab5678
    try b.unop(.bswap32, .i32, r[3], r[0]); // 0x78563412
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x56, f.state.r1);
    try testing.expectEqual(0x12ab_5678, f.state.r2);
    try testing.expectEqual(0x7856_3412, f.state.r3);

    var b2 = Block.init(testing.allocator);
    defer b2.deinit();
    const q = try globals(&b2);
    try b2.movi(.i32, q[0], 0x80);
    try b2.extract(.i32, q[1], q[0], 0, 8, true); // sign-extended 0x80
    try b2.unop(.clz, .i32, q[2], q[0]); // 24
    try b2.unop(.clz, .i32, q[3], try b2.constant(.i32, 0)); // 32
    try b2.exitTb(0);
    _ = try run(&b2, &e, &f.scratch);
    try testing.expectEqual(0xffff_ff80, f.state.r1);
    try testing.expectEqual(24, f.state.r2);
    try testing.expectEqual(32, f.state.r3);
}

test "branches, labels and conditional moves do what the IR says" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const one = try b.constant(.i32, 1);
    const zero = try b.constant(.i32, 0);
    const loop = try b.newLabel();
    const skip = try b.newLabel();

    // r0 = 5; r1 = 0; do { r1 += r0; r0 -= 1 } while (r0 != 0)  => r1 = 15
    try b.movi(.i32, r[0], 5);
    try b.movi(.i32, r[1], 0);
    try b.setLabel(loop);
    try b.binop(.add, .i32, r[1], r[1], r[0]);
    try b.binop(.sub, .i32, r[0], r[0], one);
    try b.brcond(.i32, .ne, r[0], zero, loop);
    // Signed: -1 < 1, so the branch is taken and r2 stays 0.
    try b.brcond(.i32, .lt, try b.constant(.i32, 0xffff_ffff), one, skip);
    try b.movi(.i32, r[2], 0xbad);
    try b.setLabel(skip);
    try b.movcond(.i32, .gtu, r[3], r[1], try b.constant(.i32, 10), one, zero);
    try b.exitTb(3);
    try b.verify();

    var e = f.env();
    try testing.expectEqual(Exit{ .exit_tb = 3 }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(15, f.state.r1);
    try testing.expectEqual(0, f.state.r2);
    try testing.expectEqual(1, f.state.r3);
}

test "guest loads and stores go through the address space" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.movi(.i32, r[0], 0x1010);
    try b.movi(.i32, r[1], 0x8081_8283);
    try b.guestStore(.i32, r[0], r[1], .{ .size = .l });
    try b.guestLoad(.i32, r[2], r[0], .{ .size = .b, .signed = true });
    try b.guestLoad(.i32, r[3], r[0], .{ .size = .l, .endian = .big });
    try b.exitTb(0);

    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x8081_8283, f.mem.readU32(0x1010));
    try testing.expectEqual(0xffff_ff83, f.state.r2);
    try testing.expectEqual(0x8382_8180, f.state.r3);
}

test "an access outside the address space is a typed stop at the right pc" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    try b.insnStart(0x100, 0);
    try b.movi(.i32, r[0], 1);
    try b.insnStart(0x102, 0x5a);
    try b.guestLoad(.i32, r[1], try b.constant(.i32, 0x9000), .{ .size = .l });
    try b.insnStart(0x104, 0);
    try b.movi(.i32, r[2], 1);
    try b.exitTb(0);

    var e = f.env();
    const exit = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x102, exit.mem_fault.at.pc);
    // The extra word comes back with the stop, for the architecture to
    // restore (on ARM, the IT state).
    try testing.expectEqual(0x5a, exit.mem_fault.at.extra);
    try testing.expectEqual(0x9000, exit.mem_fault.addr);
    try testing.expectEqual(MemError.Unmapped, exit.mem_fault.err);
    // The instruction before the fault really ran, and the one after did not.
    try testing.expectEqual(1, f.state.r0);
    try testing.expectEqual(0, f.state.r2);
    try testing.expectEqual(1, e.retired);
}

test "the budget stops exactly at an instruction boundary" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    for (0..4) |i| {
        try b.insnStart(0x200 + i * 2, @intCast(i));
        try b.binop(.add, .i32, r[0], r[0], try b.constant(.i32, 1));
    }
    try b.exitTb(0);

    var e = f.env();
    e.budget = 3;
    // The stop is at the fourth insn_start: instruction index 6.
    try testing.expectEqual(Exit{ .budget = .{ .pc = 0x206, .extra = 3, .op = 6 } }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(3, f.state.r0);
    try testing.expectEqual(3, e.retired);
}

test "the retire hook sees each instruction after its effects land" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    try b.insnStart(0x10, 0);
    try b.movi(.i32, r[0], 1);
    try b.insnStart(0x12, 0);
    try b.movi(.i32, r[0], 2);
    try b.exitTb(0);

    const Log = struct {
        seen: [4][2]u64 = undefined,
        n: usize = 0,
        state: *TestState,
        fn hook(ctx: ?*anyopaque, pc: u64, _: u32) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.seen[self.n] = .{ pc, self.state.r0 };
            self.n += 1;
        }
    };
    var log = Log{ .state = &f.state };
    var e = f.env();
    e.on_retire = .{ .ctx = &log, .func = Log.hook };
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(2, log.n);
    try testing.expectEqual([2]u64{ 0x10, 1 }, log.seen[0]);
    try testing.expectEqual([2]u64{ 0x12, 2 }, log.seen[1]);
}

test "helpers get their operands, return a value, and can stop the guest" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    const H = struct {
        fn sum(ctx: ?*anyopaque, args: []const u64) HelperError!u64 {
            _ = ctx;
            return args[0] + args[1];
        }
        fn stop(ctx: ?*anyopaque, args: []const u64) HelperError!u64 {
            _ = ctx;
            _ = args;
            return HelperError.Stop;
        }
    };
    const helpers = [_]Helper{ H.sum, H.stop };

    try b.insnStart(0x40, 0);
    try b.callHelper(0, .i32, r[0], &.{ try b.constant(.i32, 3), try b.constant(.i32, 4) }, .{ .pure = true });
    try b.insnStart(0x42, 0);
    try b.callHelper(1, .i32, null, &.{}, .{});
    try b.exitTb(0);

    var e = f.env();
    e.helpers = &helpers;
    // The stopping call is instruction 3 (after insn_start, call, insn_start).
    try testing.expectEqual(Exit{ .helper_stop = .{ .pc = 0x42, .op = 3 } }, try run(&b, &e, &f.scratch));
    try testing.expectEqual(7, f.state.r0);

    var bad = Block.init(testing.allocator);
    defer bad.deinit();
    try bad.callHelper(9, .i32, null, &.{}, .{});
    try bad.exitTb(0);
    try testing.expectError(Error.NoSuchHelper, run(&bad, &e, &f.scratch));
}

test "CPU-state access and 64-bit globals" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const wide = try b.addGlobal("wide", .i64, @offsetOf(TestState, "wide"));
    const t = try b.newTemp(.i64);

    try b.movi(.i64, wide, 0xffff_ffff_0000_0001);
    try b.loadState(.i64, t, @offsetOf(TestState, "wide") + 4, .{ .size = .l, .signed = true });
    try b.storeState(.i64, t, @offsetOf(TestState, "r0"), .{ .size = .l });
    try b.exitTb(0);

    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0xffff_ffff_0000_0001, f.state.wide);
    try testing.expectEqual(0xffff_ffff, f.state.r0);

    var oob = Block.init(testing.allocator);
    defer oob.deinit();
    const t2 = try oob.newTemp(.i64);
    try oob.loadState(.i64, t2, 4096, .{});
    try oob.exitTb(0);
    try testing.expectError(Error.StateOutOfRange, run(&oob, &e, &f.scratch));
}

test "double-width multiply and add give both halves" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    // UMULL: 0xffffffff * 0xffffffff = 0xfffffffe_00000001
    try b.op2(.mulu2, .i32, r[0], r[1], &.{ try b.constant(.i32, 0xffff_ffff), try b.constant(.i32, 0xffff_ffff) });
    // SMULL: -2 * 3 = -6
    try b.op2(.muls2, .i32, r[2], r[3], &.{ try b.constant(.i32, 0xffff_fffe), try b.constant(.i32, 3) });
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x0000_0001, f.state.r0);
    try testing.expectEqual(0xffff_fffe, f.state.r1);
    try testing.expectEqual(0xffff_fffa, f.state.r2);
    try testing.expectEqual(0xffff_ffff, f.state.r3);

    // 64-bit add on 32-bit halves: 0x00000001_ffffffff + 1 carries.
    var b2 = Block.init(testing.allocator);
    defer b2.deinit();
    const q = try globals(&b2);
    try b2.op2(.add2, .i32, q[0], q[1], &.{
        try b2.constant(.i32, 0xffff_ffff), try b2.constant(.i32, 1),
        try b2.constant(.i32, 1),           try b2.constant(.i32, 0),
    });
    try b2.exitTb(0);
    _ = try run(&b2, &e, &f.scratch);
    try testing.expectEqual(0, f.state.r0);
    try testing.expectEqual(2, f.state.r1);
}

test "width conversions move values between i32 and i64" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const wide = try b.addGlobal("wide", .i64, @offsetOf(TestState, "wide"));
    const t = try b.newTemp(.i64);
    try b.unop(.ext_i32_i64, .i64, t, try b.constant(.i32, 0x8000_0000));
    try b.mov(.i64, wide, t);
    try b.unop(.extrh_i64_i32, .i32, r[0], t);
    try b.unop(.extrl_i64_i32, .i32, r[1], t);
    try b.unop(.ctz, .i32, r[2], try b.constant(.i32, 0x100));
    try b.unop(.ctpop, .i32, r[3], try b.constant(.i32, 0xf0f0));
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0xffff_ffff_8000_0000, f.state.wide);
    try testing.expectEqual(0xffff_ffff, f.state.r0);
    try testing.expectEqual(0x8000_0000, f.state.r1);
    try testing.expectEqual(8, f.state.r2);
    try testing.expectEqual(8, f.state.r3);
}

test "an access that must be aligned faults when it is not" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    try b.insnStart(0x10, 0);
    try b.guestLoad(.i32, r[0], try b.constant(.i32, 0x1002), .{ .size = .l, .align_required = true });
    try b.exitTb(0);
    var e = f.env();
    const exit = try run(&b, &e, &f.scratch);
    try testing.expectEqual(MemError.Unaligned, exit.mem_fault.err);
}

test "taint flows through run: a fuzz-sourced value reaches a register and a fault records it" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);

    // r0 = load(0x1010) [taint source], r1 = r0 | 0, then load through r0 which
    // is unmapped -> a fault whose address is the tainted r0.
    try b.insnStart(0x10, 0);
    try b.guestLoad(.i32, r[0], try b.constant(.i32, 0x1010), .{ .size = .l });
    try b.insnStart(0x12, 0);
    try b.binop(.bit_or, .i32, r[1], r[0], try b.constant(.i32, 0));
    try b.insnStart(0x14, 0);
    try b.guestLoad(.i32, r[2], r[0], .{ .size = .l }); // r0 holds mem bytes, unmapped -> fault
    try b.exitTb(0);

    // Taint shadow: [0x1000,0x1100) is a fuzz source; nothing else.
    const Shadow = struct {
        fn rt(ctx: *anyopaque, addr: u64, n: u8) bool {
            _ = ctx;
            _ = n;
            return addr >= 0x1000 and addr < 0x1100;
        }
        fn wt(ctx: *anyopaque, addr: u64, n: u8, t: bool) void {
            _ = ctx;
            _ = addr;
            _ = n;
            _ = t;
        }
    };
    var dummy: u8 = 0;
    var state = [_]bool{false} ** @sizeOf(TestState);
    var tt = [_]bool{false} ** 64;
    var tk = taint_mod.Tracker.init(&state, &tt, .{ .ctx = &dummy, .readTaint = Shadow.rt, .writeTaint = Shadow.wt });

    var e = f.env();
    e.taint = &tk;
    const exit = try run(&b, &e, &f.scratch);
    // r0 loaded from the source is tainted, and so is r1 derived from it.
    try testing.expect(tk.stateRange(@offsetOf(TestState, "r0"), 4));
    try testing.expect(tk.stateRange(@offsetOf(TestState, "r1"), 4));
    // The load through r0 faulted (r0 = mem bytes 0, unmapped), and triage
    // knows the faulting address was input-derived.
    try testing.expect(exit == .mem_fault);
    try testing.expect(tk.fault.?.addr_tainted);
}

/// The symbolic tracker's memory for the tests: [0x1010, 0x1018) is a
/// source (a fuzz byte per address), the rest of [0x1000, 0x2000) RAM.
const SymMem = struct {
    fn source(ctx: *anyopaque, x: *sym_mod.Exprs, addr: u64, n: u8, raw: u64) sym_mod.Id {
        _ = ctx;
        if (addr < 0x1010 or addr >= 0x1018) return 0;
        var e: sym_mod.Id = 0;
        var i: u8 = n;
        while (i > 0) {
            i -= 1;
            const v = x.variable(.fuzz, addr - 0x1010 + i, 8, raw >> @intCast(8 * i)) catch return 0;
            e = if (e == 0) v else x.concat(e, v) catch return 0;
        }
        return e;
    }
    fn ramKey(ctx: *anyopaque, addr: u64) ?u64 {
        _ = ctx;
        return if (addr >= 0x1000 and addr < 0x2000 and !(addr >= 0x1010 and addr < 0x1018)) addr else null;
    }
};

test "symbolic: an input byte through memory and arithmetic reaches a branch, which flips" {
    var f = try Fixture.init();
    defer f.deinit();
    f.mem.bytes[0x10] = 0x10;
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const t = try b.newTemp(.i32);
    const l = try b.newLabel();

    // r0 = [0x1010] (a byte of input); [0x1100] = r0; r1 = [0x1100];
    // r2 = r1 * 3 + 5; r3 = [r1 + 0x1200] (an input-steered address);
    // if (r2 == 0x41) exit 1 else exit 0.
    try b.insnStart(0x10, 0);
    try b.guestLoad(.i32, r[0], try b.constant(.i32, 0x1010), .{ .size = .b });
    try b.insnStart(0x12, 0);
    try b.guestStore(.i32, try b.constant(.i32, 0x1100), r[0], .{ .size = .l });
    try b.insnStart(0x14, 0);
    try b.guestLoad(.i32, r[1], try b.constant(.i32, 0x1100), .{ .size = .l });
    try b.insnStart(0x16, 0);
    try b.binop(.mul, .i32, t, r[1], try b.constant(.i32, 3));
    try b.binop(.add, .i32, r[2], t, try b.constant(.i32, 5));
    try b.insnStart(0x18, 0);
    try b.binop(.add, .i32, t, r[1], try b.constant(.i32, 0x1200));
    try b.guestLoad(.i32, r[3], t, .{ .size = .l });
    try b.insnStart(0x1a, 0);
    try b.brcond(.i32, .eq, r[2], try b.constant(.i32, 0x41), l);
    try b.exitTb(0);
    try b.setLabel(l);
    try b.exitTb(1);

    var x = try sym_mod.Exprs.init(testing.allocator);
    defer x.deinit();
    var st_ids = [_]sym_mod.Id{0} ** @sizeOf(TestState);
    var tmp_ids = [_]sym_mod.Id{0} ** 64;
    var dummy: u8 = 0;
    var sy = sym_mod.Tracker.init(testing.allocator, &x, &tmp_ids, &st_ids, .{ .ctx = &dummy, .source = SymMem.source, .ramKey = SymMem.ramKey });
    defer sy.deinit();
    var e = f.env();
    e.sym = &sy;
    const exit = try run(&b, &e, &f.scratch);
    try testing.expectEqual(@as(u64, 0), exit.exit_tb);

    // The path: the address pinned at 0x18, then the branch at 0x1a.
    try testing.expectEqual(@as(usize, 2), sy.path.items.len);
    try testing.expectEqual(.pin, sy.path.items[0].kind);
    try testing.expectEqual(sym_mod.Why.address, sy.path.items[0].why.?);
    const br = sy.path.items[1];
    try testing.expectEqual(.branch, br.kind);
    try testing.expectEqual(@as(u64, 0x1a), br.pc);
    try testing.expectEqual(@as(u32, 1), br.occ);
    try testing.expect(!br.taken);
    // r2 is 3*in+5 in the shadow, its value as the run computed it.
    try testing.expectEqual(@as(u128, 0x35), x.cur(sy.stateExpr(@offsetOf(TestState, "r2"), 4, e.state)));

    // Flip it: the input that takes it. The pin is on the same byte, so
    // it would hold the address -- the branch alone is the question here.
    var vals = [_]u128{0};
    try testing.expect((try sym_mod.enumerate(&x, testing.allocator, &.{br.cond}, &.{0}, &vals, 16)).?);
    try testing.expectEqual(@as(u128, 0x14), vals[0]);
    // With the pin as well, there is none: the address fixes the byte.
    try testing.expect(!(try sym_mod.enumerate(&x, testing.allocator, &.{ br.cond, sy.path.items[0].cond }, &.{0}, &vals, 16)).?);

    // Rerun with the answer: the branch goes the other way.
    f.mem.bytes[0x10] = 0x14;
    sy.reset();
    x.reset();
    const exit2 = try run(&b, &e, &f.scratch);
    try testing.expectEqual(@as(u64, 1), exit2.exit_tb);
    try testing.expect(sy.path.items[1].taken);
}

test "symbolic: a register written behind the IR's back loses its expression" {
    var f = try Fixture.init();
    defer f.deinit();
    f.mem.bytes[0x10] = 7;
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    try b.insnStart(0x10, 0);
    try b.guestLoad(.i32, r[0], try b.constant(.i32, 0x1010), .{ .size = .b });
    try b.exitTb(0);
    var b2 = Block.init(testing.allocator);
    defer b2.deinit();
    const r2 = try globals(&b2);
    const l = try b2.newLabel();
    try b2.insnStart(0x20, 0);
    try b2.brcond(.i32, .eq, r2[0], try b2.constant(.i32, 9), l);
    try b2.exitTb(0);
    try b2.setLabel(l);
    try b2.exitTb(1);

    var x = try sym_mod.Exprs.init(testing.allocator);
    defer x.deinit();
    var st_ids = [_]sym_mod.Id{0} ** @sizeOf(TestState);
    var tmp_ids = [_]sym_mod.Id{0} ** 64;
    var dummy: u8 = 0;
    var sy = sym_mod.Tracker.init(testing.allocator, &x, &tmp_ids, &st_ids, .{ .ctx = &dummy, .source = SymMem.source, .ramKey = SymMem.ramKey });
    defer sy.deinit();
    var e = f.env();
    e.sym = &sy;
    _ = try run(&b, &e, &f.scratch);
    // An exception entry, a helper: r0 changes where the IR does not see.
    f.state.r0 = 9;
    _ = try run(&b2, &e, &f.scratch);
    try testing.expectEqual(@as(usize, 0), sy.path.items.len);
    try testing.expectEqual(@as(u64, 1), sy.stats.stale);
}

test "symbolic: past the node cap an expression is pinned, not dropped" {
    var f = try Fixture.init();
    defer f.deinit();
    f.mem.bytes[0x10] = 7;
    f.mem.bytes[0x11] = 3;
    // r0 = [0x1010] (an input byte); then, at the cap: r1 = [0x1011] (a
    // second, widened to 32 bits), and a branch on r0.
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    try b.insnStart(0x10, 0);
    try b.guestLoad(.i32, r[0], try b.constant(.i32, 0x1010), .{ .size = .b });
    try b.exitTb(0);
    var b2 = Block.init(testing.allocator);
    defer b2.deinit();
    const r2 = try globals(&b2);
    const l = try b2.newLabel();
    try b2.insnStart(0x20, 0);
    try b2.guestLoad(.i32, r2[1], try b2.constant(.i32, 0x1011), .{ .size = .b });
    try b2.insnStart(0x22, 0);
    try b2.brcond(.i32, .eq, r2[0], try b2.constant(.i32, 0x41), l);
    try b2.exitTb(0);
    try b2.setLabel(l);
    try b2.exitTb(1);

    var x = try sym_mod.Exprs.init(testing.allocator);
    defer x.deinit();
    var st_ids = [_]sym_mod.Id{0} ** @sizeOf(TestState);
    var tmp_ids = [_]sym_mod.Id{0} ** 64;
    var dummy: u8 = 0;
    var sy = sym_mod.Tracker.init(testing.allocator, &x, &tmp_ids, &st_ids, .{ .ctx = &dummy, .source = SymMem.source, .ramKey = SymMem.ramKey });
    defer sy.deinit();
    var e = f.env();
    e.sym = &sy;
    _ = try run(&b, &e, &f.scratch);
    try testing.expect(sy.stateExpr(@offsetOf(TestState, "r0"), 4, e.state) != 0);
    // No new node from here on (a variable and a pin are made anyway).
    x.cap = x.count();
    _ = try run(&b2, &e, &f.scratch);
    // The second byte could not be widened, nor r0's expression put back
    // together for the branch: each is pinned at its value, so an answer
    // keeps them (and the branch, concrete, is no question).
    var pins: usize = 0;
    for (sy.path.items) |it| {
        try testing.expectEqual(.pin, it.kind);
        try testing.expectEqual(sym_mod.Why.cap, it.why.?);
        try testing.expectEqual(@as(u128, 1), x.cur(it.cond));
        pins += 1;
    }
    try testing.expectEqual(@as(usize, 2), pins);
    try testing.expectEqual(@as(u64, 2), sy.stats.lost);
    // Under them, no input changes either byte.
    x.cap = 1 << 19;
    var vals = [_]u128{ 0, 0 };
    try testing.expect(!(try sym_mod.enumerate(&x, testing.allocator, &.{ sy.path.items[0].cond, sy.path.items[1].cond, try x.cmp(.eq, x.vars.items[0].id, try x.konst(8, 0x41)) }, &.{ 0, 1 }, &vals, 16)).?);
}

test "taint flows through the saturating, FP, bit and atomic ops" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    // Shadow: [0x1000,0x1010) is a fuzz source; [0x1800,0x1810) records.
    const Shadow = struct {
        rec: [16]bool = @splat(false),
        fn rt(ctx: *anyopaque, addr: u64, n: u8) bool {
            _ = n;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (addr >= 0x1800 and addr < 0x1810) return self.rec[@intCast(addr - 0x1800)];
            return addr >= 0x1000 and addr < 0x1010;
        }
        fn wt(ctx: *anyopaque, addr: u64, n: u8, t: bool) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            for (0..n) |k| {
                const a = addr + k;
                if (a >= 0x1800 and a < 0x1810) self.rec[@intCast(a - 0x1800)] = t;
            }
        }
    };
    var sh = Shadow{};
    const x = try b.newTemp(.i32);
    try b.guestLoad(.i32, x, try b.constant(.i32, 0x1000), .{ .size = .l });
    const ctl = try b.constant(.i32, 0);
    // FP: the value and the flags both carry the operand's taint.
    try b.emit(.{ .op = .fadd, .ty = .i32, .dst = r[0], .dst2 = r[1], .args = .{ x, try b.constant(.i32, 0x3f80_0000), ctl, .none }, .fp = .{ .fmt = .f32 } });
    // Saturation: the value and the saturated flag.
    try b.op2(.addsat_s, .i32, r[2], r[3], &.{ x, try b.constant(.i32, 1) });
    const rb = try b.newTemp(.i32);
    try b.unop(.rbit, .i32, rb, x);
    // cmpxchg against 0 (memory at 0x1800 is 0): stores rb, its taint goes along.
    const old = try b.newTemp(.i32);
    try b.emit(.{ .op = .cmpxchg, .ty = .i32, .dst = old, .args = .{ try b.constant(.i32, 0x1800), try b.constant(.i32, 0), rb, .none }, .mem = .{ .size = .l } });
    try b.exitTb(0);

    var state = [_]bool{false} ** @sizeOf(TestState);
    var tt = [_]bool{false} ** 64;
    var tk = taint_mod.Tracker.init(&state, &tt, .{ .ctx = &sh, .readTaint = Shadow.rt, .writeTaint = Shadow.wt });
    var e = f.env();
    e.taint = &tk;
    _ = try run(&b, &e, &f.scratch);
    for ([_]u64{ @offsetOf(TestState, "r0"), @offsetOf(TestState, "r1"), @offsetOf(TestState, "r2"), @offsetOf(TestState, "r3") }) |off| {
        try testing.expect(tk.stateRange(off, 4));
    }
    try testing.expect(sh.rec[0] and sh.rec[3]);
}

test "v128: globals, constants, 128-bit state and guest access, lane ops" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const q = try b.addGlobal("q0", .v128, @offsetOf(TestState, "q"));
    const wide = try b.addGlobal("wide", .i64, @offsetOf(TestState, "wide"));
    // q0 = 1..16 (bytes), via a constant.
    const k = try b.constantV128(0x100f0e0d0c0b0a09_0807060504030201);
    try b.mov(.v128, q, k);
    // Store it to guest memory at 0x1100 and load it back through a temp.
    const addr = try b.constant(.i32, 0x1100);
    try b.guestStore(.v128, addr, q, .{ .size = .o });
    const t = try b.newTemp(.v128);
    try b.guestLoad(.v128, t, addr, .{ .size = .o });
    // Add 1 to every 32-bit lane, then take lane 3 and the high i64 half.
    const ones = try b.newTemp(.v128);
    try b.emit(.{ .op = .dup_vec, .ty = .v128, .dst = ones, .args = .{ try b.constant(.i32, 1), .none, .none, .none }, .vece = .e32 });
    const sum = try b.newTemp(.v128);
    try b.emit(.{ .op = .add_vec, .ty = .v128, .dst = sum, .args = .{ t, ones, .none, .none }, .vece = .e32 });
    try b.emit(.{ .op = .extract_vec, .ty = .i32, .dst = r[0], .args = .{ sum, .none, .none, .none }, .imm = 3, .vece = .e32 });
    try b.emit(.{ .op = .extract_vec, .ty = .i64, .dst = wide, .args = .{ sum, .none, .none, .none }, .imm = 1, .vece = .e64 });
    // Lane-wise FP: [1.0, 2.0, 3.0, 4.0] + itself, and a compare mask.
    const fv = try b.constantV128(0x40800000_40400000_40000000_3f800000);
    const fs = try b.newTemp(.v128);
    const fl = try b.newTemp(.i32);
    const ctl = try b.constant(.i32, 0);
    try b.emit(.{ .op = .fadd, .ty = .v128, .dst = fs, .dst2 = fl, .args = .{ fv, fv, ctl, .none }, .fp = .{ .fmt = .f32 } });
    try b.emit(.{ .op = .extract_vec, .ty = .i32, .dst = r[1], .args = .{ fs, .none, .none, .none }, .imm = 2, .vece = .e32 });
    const mask = try b.newTemp(.v128);
    const fl2 = try b.newTemp(.i32);
    try b.emit(.{ .op = .fcmp_vec, .ty = .v128, .dst = mask, .dst2 = fl2, .args = .{ fs, fv, ctl, .none }, .fp = .{ .fmt = .f32 }, .cond = .gt });
    try b.emit(.{ .op = .extract_vec, .ty = .i32, .dst = r[2], .args = .{ mask, .none, .none, .none }, .imm = 0, .vece = .e32 });
    // 128-bit state store of the sum over q0.
    try b.storeState(.v128, sum, @offsetOf(TestState, "q"), .{ .size = .o });
    try b.emit(.{ .op = .goto_tb, .imm = 1 });
    try b.verify();

    var e = f.env();
    const exit = try run(&b, &e, &f.scratch);
    try testing.expectEqual(Exit{ .goto_tb = 1 }, exit);
    try testing.expectEqual(0x100f0e0e, f.state.r0);
    try testing.expectEqual(0x100f0e0e_0c0b0a0a, f.state.wide);
    try testing.expectEqual(0x40c00000, f.state.r1); // 3.0 + 3.0
    try testing.expectEqual(0xffff_ffff, f.state.r2); // 2.0 > 1.0
    try testing.expectEqual(0x08070606_04030202, f.state.q[0]);
    try testing.expectEqual(0x01, f.mem.bytes[0x100]);
    try testing.expectEqual(0x10, f.mem.bytes[0x10f]);
}

test "v128 taint follows lanes through vector and FP ops" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const q = try b.addGlobal("q0", .v128, @offsetOf(TestState, "q"));
    const r = try globals(&b);
    const t = try b.newTemp(.v128);
    try b.guestLoad(.v128, t, try b.constant(.i32, 0x1000), .{ .size = .o });
    const u = try b.newTemp(.v128);
    try b.emit(.{ .op = .zip1_vec, .ty = .v128, .dst = u, .args = .{ t, try b.constantV128(0), .none, .none }, .vece = .e16 });
    const fl = try b.newTemp(.i32);
    try b.emit(.{ .op = .fmul, .ty = .v128, .dst = q, .dst2 = fl, .args = .{ u, u, try b.constant(.i32, 0), .none }, .fp = .{ .fmt = .f32 } });
    try b.emit(.{ .op = .extract_vec, .ty = .i32, .dst = r[0], .args = .{ q, .none, .none, .none }, .imm = 1, .vece = .e32 });
    try b.emit(.{ .op = .lookup_and_goto_ptr });
    try b.verify();

    const Shadow = struct {
        fn rt(ctx: *anyopaque, addr: u64, n: u8) bool {
            _ = ctx;
            _ = n;
            return addr == 0x1000;
        }
        fn wt(ctx: *anyopaque, addr: u64, n: u8, tainted: bool) void {
            _ = ctx;
            _ = addr;
            _ = n;
            _ = tainted;
        }
    };
    var dummy: u8 = 0;
    var state = [_]bool{false} ** @sizeOf(TestState);
    var tt = [_]bool{false} ** 64;
    var tk = taint_mod.Tracker.init(&state, &tt, .{ .ctx = &dummy, .readTaint = Shadow.rt, .writeTaint = Shadow.wt });
    var e = f.env();
    e.taint = &tk;
    try testing.expectEqual(Exit.lookup_and_goto_ptr, try run(&b, &e, &f.scratch));
    try testing.expect(tk.stateRange(@offsetOf(TestState, "q"), 16));
    try testing.expect(tk.stateRange(@offsetOf(TestState, "r0"), 4));
}

test "v128 values are checked: types, lanes, and the pad slot" {
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const v = try b.newTemp(.v128);
    const s = try b.newTemp(.i32);
    // The pad slot after a v128 temp is not an operand.
    try testing.expectEqual(v.index() + 2, s.index());
    try testing.expectError(error.TempOutOfRange, b.mov(.i32, s, TempRef.from(v.index() + 1)));
    // A lane index past the vector.
    try testing.expectError(error.BadType, b.emit(.{ .op = .extract_vec, .ty = .i32, .dst = s, .args = .{ v, .none, .none, .none }, .imm = 4, .vece = .e32 }));
    // A scalar where a vector goes.
    try testing.expectError(error.TypeMismatch, b.emit(.{ .op = .add_vec, .ty = .v128, .dst = v, .args = .{ s, v, .none, .none }, .vece = .e8 }));
    // Scalar ops do not take v128, and v128 memory needs the 128-bit size.
    try testing.expectError(error.BadType, b.binop(.add, .v128, v, v, v));
    try testing.expectError(error.BadMemOp, b.guestLoad(.v128, v, s, .{ .size = .q }));
}

test "a CPU-state offset that would overflow is an error, not a panic" {
    var f = try Fixture.init();
    defer f.deinit();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const t = try b.newTemp(.i64);
    try b.loadState(.i64, t, std.math.maxInt(u32), .{});
    try b.exitTb(0);
    // `loadState` takes a u32 offset; reach the u64 edge by hand.
    b.insts.items[0].imm = std.math.maxInt(u64) - 2;
    var e = f.env();
    try testing.expectError(Error.StateOutOfRange, run(&b, &e, &f.scratch));
}

test "saturating arithmetic gives the clamped value and the saturated flag" {
    var f = try Fixture.init();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const big = try b.constant(.i32, 0x7fff_fff0);
    try b.op2(.addsat_s, .i32, r[0], r[1], &.{ big, try b.constant(.i32, 0x100) });
    try b.emit(.{ .op = .sat_u, .ty = .i32, .dst = r[2], .dst2 = r[3], .args = .{ try b.constant(.i32, 0xffff_fff0), .none, .none, .none }, .imm = 8 });
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x7fff_ffff, f.state.r0);
    try testing.expectEqual(1, f.state.r1);
    try testing.expectEqual(0, f.state.r2); // -16 clamps to 0
    try testing.expectEqual(1, f.state.r3);

    var b2 = Block.init(testing.allocator);
    defer b2.deinit();
    const q = try globals(&b2);
    try b2.emit(.{ .op = .sat_s, .ty = .i32, .dst = q[0], .dst2 = q[1], .args = .{ try b2.constant(.i32, 100), .none, .none, .none }, .imm = 8 });
    try b2.op2(.subsat_u, .i32, q[2], q[3], &.{ try b2.constant(.i32, 5), try b2.constant(.i32, 7) });
    try b2.exitTb(0);
    _ = try run(&b2, &e, &f.scratch);
    try testing.expectEqual(100, f.state.r0); // in range for 8 bits signed
    try testing.expectEqual(0, f.state.r1);
    try testing.expectEqual(0, f.state.r2);
    try testing.expectEqual(1, f.state.r3);
}

test "rbit reverses within the type's width" {
    var f = try Fixture.init();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    try b.unop(.rbit, .i32, r[0], try b.constant(.i32, 1));
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x8000_0000, f.state.r0);
}

test "FP ops run on the softfloat: result, flags, control word" {
    var f = try Fixture.init();
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const one = try b.constant(.i32, 0x3f80_0000); // 1.0f
    const three = try b.constant(.i32, 0x4040_0000); // 3.0f
    const ctl = try b.constant(.i32, 0);
    try b.emit(.{ .op = .fdiv, .ty = .i32, .dst = r[0], .dst2 = r[1], .args = .{ one, three, ctl, .none }, .fp = .{ .fmt = .f32 } });
    // 2.5 -> s32 toward zero = 2; with round-to-nearest (ties even) = 2.
    try b.emit(.{ .op = .fcvt, .ty = .i32, .dst = r[2], .dst2 = r[3], .args = .{ try b.constant(.i32, 0x4020_0000), ctl, .none, .none }, .fp = .{ .fmt = .f32, .to = .s32, .round = .away } });
    try b.exitTb(0);
    var e = f.env();
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(0x3eaa_aaab, f.state.r0); // 1/3, rounded to nearest
    try testing.expectEqual(1 << 4, f.state.r1); // inexact
    try testing.expectEqual(3, f.state.r2); // 2.5 rounds away to 3
    try testing.expectEqual(1 << 4, f.state.r3);
}

test "exclusives: a conditional store succeeds only on a live tag, and clears it" {
    var f = try Fixture.init();
    var mon = Monitor{};
    var b = Block.init(testing.allocator);
    defer b.deinit();
    const r = try globals(&b);
    const addr = try b.constant(.i32, 0x1010);
    try b.emit(.{ .op = .guest_ld_excl, .ty = .i32, .dst = r[0], .args = .{ addr, .none, .none, .none }, .mem = .{ .size = .l } });
    try b.emit(.{ .op = .guest_st_cond, .ty = .i32, .dst = r[1], .args = .{ addr, try b.constant(.i32, 7), .none, .none }, .mem = .{ .size = .l } });
    try b.emit(.{ .op = .guest_st_cond, .ty = .i32, .dst = r[2], .args = .{ addr, try b.constant(.i32, 9), .none, .none }, .mem = .{ .size = .l } });
    try b.emit(.{ .op = .cmpxchg, .ty = .i32, .dst = r[3], .args = .{ addr, try b.constant(.i32, 7), try b.constant(.i32, 11), .none }, .mem = .{ .size = .l } });
    try b.exitTb(0);
    var e = f.env();
    e.monitor = &mon;
    _ = try run(&b, &e, &f.scratch);
    try testing.expectEqual(1, f.state.r1); // first store: tag live
    try testing.expectEqual(0, f.state.r2); // second: the first cleared it
    try testing.expectEqual(7, f.state.r3); // cmpxchg saw 7...
    try testing.expectEqual(11, f.mem.readU32(0x1010)); // ...and swapped
    try testing.expect(!mon.valid);
}
