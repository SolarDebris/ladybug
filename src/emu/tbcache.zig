//! The block cache: translated blocks (`Tb`) by `(pc, mode, pa)`, the jump
//! cache for computed branches, and what drops them -- a code write to a
//! page they were fetched from (counted per page, so code the guest keeps
//! rewriting is marked `hot_written`), a remap that made one stale, a full
//! cache, or a flush.
//!
//! The functions are `Engine`'s methods (engine.zig aliases them), written
//! here against its fields.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../ir.zig");
const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;
const VPage = AddressSpace.VPage;
const TranslateError = @import("engine.zig").TranslateError;
const Link = @import("chain.zig").Link;

/// A block is the code at a virtual pc, in a mode, from a physical
/// address: two processes' code at one VA are two blocks, and both
/// stay cached across the switches between them.
pub const Key = struct { pc: u64, mode: u64, pa: u64 };

/// A reference to a block that may since have been dropped: good while the
/// block still has the serial it had when the reference was taken. Blocks
/// are never given back to the allocator while the engine lives (a dropped
/// one goes on the engine's free list, `Engine.tb_free`), so a dropped
/// block's serial (0) can still be read, and one reused has a new one.
/// What a chain (`next`) and an optimised exit (`Opt.exit_succ`) hold:
/// dropping a block need not look for them (PLAN.md M29 SP-3; it scanned
/// the whole cache).
pub const TbRef = struct {
    tb: ?*Tb = null,
    serial: u64 = 0,

    pub fn of(t: *Tb) TbRef {
        return .{ .tb = t, .serial = t.serial };
    }

    /// The block, if it is still the one referred to.
    pub fn get(r: TbRef) ?*Tb {
        const t = r.tb orelse return null;
        return if (t.serial == r.serial) t else null;
    }
};

/// A translated block: the lifter's IR, and the optimiser's.
pub const Tb = struct {
    /// As lifted and verified. Run when every instruction boundary
    /// must be exact: tracing, taint, a budget that ends inside it.
    raw: ir.Block,
    /// The optimised form (`ir.opt`), once the block is hot; boxed,
    /// so the Tb itself -- read on every block -- stays small.
    opt: ?*Opt = null,
    /// `opt` in the compact execution form (`ir.fast`).
    fast: ?ir.fast.Code = null,
    /// The state bytes the block reads before writing (`ir.opt.liveIn`
    /// of `raw`), computed when a predecessor is optimised against
    /// it. Boxed, as `opt`.
    live_in: ?*ir.opt.StateBits = null,
    /// Guest instructions in it (its `insn_start`s).
    insns: u64 = 0,
    /// Does the block hold an instruction an `on_insn` hook wants?
    /// Computed against the hook set of generation `hook_gen`,
    /// from the block's own guest pcs: a hook forces the exact
    /// form only in the blocks it watches.
    has_hook: bool = false,
    hook_gen: u32 = 0,
    /// Times it has run, up to `hot`: a block is optimised (and
    /// compiled to the compact form) once it has run `hot` times,
    /// so code that runs a few times does not pay for it.
    runs: u8 = 0,
    key: Key = .{ .pc = 0, .mode = 0, .pa = 0 },
    /// This block's identity while it lives (`TbRef`); 0 once dropped.
    serial: u64 = 0,
    /// Chaining: the block each direct exit (`goto_tb n`) last led
    /// to. Used only if its key matches the PC and mode at the next
    /// block, so a changed mode (Thumb/ARM, IT, Security state, an
    /// exception) simply misses.
    next: [2]TbRef = .{ .{}, .{} },
    /// A superblock trace starting here (M12.P S1): this block's
    /// lifted IR joined with what it runs into, optimised as one
    /// unit, so the engine's per-block work happens once for the
    /// chain. A `Tb` itself, with the same key, but not in the
    /// cache: `trace_of` is where it came from. Null until the
    /// chain proves itself; freed with this block.
    trace: ?*Tb = null,
    /// How many times the chain from `trace_exit` has repeated,
    /// before it is worth joining.
    chain_runs: u8 = 0,
    /// Which exit that chain leaves through, and where it went.
    /// A chain is only counted when it keeps arriving at the same
    /// pc through the same exit: an exception handler reached from
    /// this boundary once is not a chain.
    chain_exit: u8 = 0,
    chain_pc: u64 = 0,
    /// This block *is* a trace: how many blocks it joined. Zero
    /// for an ordinary block.
    trace_blocks: u8 = 0,
    /// A trace's own head, the cached block it hangs off, so a
    /// chain that keeps going can replace it with a longer one.
    trace_owner: ?*Tb = null,
    /// The code pages this block was fetched from (`codeKey`s): a
    /// write to one of them drops this block and nothing else.
    /// `npages == pages_unknown`: more than fit, so any code write
    /// drops it.
    pages: [4]u64 = undefined,
    npages: u8 = 0,
    /// One of its pages has been rewritten often enough that the
    /// guest is evidently generating code there: never joined into
    /// a trace (and, with a JIT, never compiled), because whatever
    /// is built for it is about to be thrown away.
    hot_written: bool = false,
    /// Direct chaining (M12.P S4 step 5): per direct exit, the
    /// block its machine code may jump straight into.
    links: [2]Link = .{ .{}, .{} },
    /// The links into this block (its predecessors' exits' and the jump
    /// cache's), cut when it is freed or loses its machine code
    /// (`unlinkTb`).
    jmp_in: ?*Link = null,

    /// Which virtual pages it was fetched through, to which
    /// physical ones; `nvmap == pages_unknown`: more than fit, so
    /// the block cannot be checked and goes when its half remaps.
    vmap: [4]VPage = undefined,
    nvmap: u8 = 0,
    /// The halves of the address space (`codeHalf`) its pages are
    /// in, and each half's epoch when it was last checked against
    /// the current translation. A block whose halves' epochs have
    /// not moved since is known good without looking.
    halves: u2 = 0,
    seen: [2]u32 = .{ 0, 0 },

    /// Being dropped (`invalidateWritten`): found once, however many of
    /// the written pages it is on.
    dying: bool = false,

    pub const pages_unknown: u8 = 0xff;

    pub fn onPage(self: *const Tb, key: u64) bool {
        if (self.npages == pages_unknown) return true;
        for (self.pages[0..self.npages]) |k| if (k == key) return true;
        return false;
    }
};

/// The optimised form of a block, everything the engine needs
/// beyond `Tb.fast` to run it.
pub const Opt = struct {
    /// Optimised (`ir.opt`), verified.
    block: ir.Block,
    /// The block's own temps when it runs in the interpreter (no
    /// compact form): an exit epilogue reads them after the
    /// successor has run, so they cannot be the engine's shared
    /// scratch. (The compact form has its frame.)
    scratch: []u64 = &.{},
    /// Per direct exit optimised against a successor: that
    /// successor (the exit's epilogue is applied, masked, when
    /// anything else sees the state). Null: the exit was optimised
    /// for everything live.
    exit_succ: [2]TbRef = .{ .{}, .{} },
    /// The epilogues and stop masks (`ir.defer`).
    deferred: Deferred,
};

/// An epilogue as the engine runs it: the block over the optimised
/// block's temps (`fast` shares its frame), and the writes to
/// store afterwards.
pub const Epi = struct {
    key: ir.@"defer".Key,
    block: ir.Block,
    fast: ?ir.fast.Code = null,
    writes: []const ir.@"defer".Write,
    wbits: ir.@"defer".StateBits,
    /// `wbits` as its nonzero words: what `covered` checks.
    wwords: []const WordBits = &.{},
};

pub const WordBits = struct { index: usize, bits: usize };

/// The deferred-write side of an optimised block: its epilogues
/// and, per stop point, the mask (`must`) and the epilogue index.
pub const Deferred = struct {
    epis: []Epi,
    stops: []ir.@"defer".Stop,
    /// Per stop, the index into `epis`, or none.
    stop_epi: []?u32,
    /// Per instruction index of the block, the stop index, or none.
    stop_of: []?u32,
    /// `stops`, `stop_of`, `stop_epi` and the exit masks are filled
    /// in (`ensureStops`); until then the block has no epilogues of
    /// its own, and nothing has needed its masks.
    ready: bool = false,
    /// Exit n's epilogue index and its mask; the other exits' mask
    /// (the intersection over them).
    exit_epi: [2]?u32 = .{ null, null },
    exit_must: [2]?*const ir.@"defer".StateBits = .{ null, null },
    other_must: ?ir.@"defer".StateBits = null,

    pub fn stopAt(self: *const Deferred, index: u32) ?usize {
        if (index >= self.stop_of.len) return null;
        return if (self.stop_of[index]) |i| i else null;
    }
};

/// The jump cache for computed branches (`lookup_and_goto_ptr`):
/// direct-mapped by PC, checked by key, cleared on a flush.
pub const jump_cache_size = 1024;

/// Thumb pcs are 2-aligned, A32 ones 4-aligned: fold a higher part
/// in so both spread over the whole jump cache.
pub fn jumpSlot(pc: u64) usize {
    return @as(usize, @truncate((pc >> 1) ^ (pc >> 11))) % jump_cache_size;
}

/// The block cache's methods of `Engine(Arch)` (`Self`).
pub fn Ops(comptime Self: type, comptime Arch: type) type {
    return struct {
        /// Forget every translated block.
        pub fn flush(self: *Self) void {
            self.settle();
            // Every block goes: the index with them, all at once.
            self.clearIndex();
            var it = self.cache.valueIterator();
            while (it.next()) |tb| {
                self.freeTb(tb.*);
            }
            self.cache.clearRetainingCapacity();
            self.jump_cache = @splat(null);
            self.last_exit = .none;
            self.space.clearCodePages();
            self.stats.flushes += 1;
            self.drops +%= 1;
        }

        /// The cache is full: drop the blocks not current in the address
        /// space as it is now -- another process's, mostly, or one long
        /// gone -- and only if that leaves it more than three quarters
        /// full, everything (M21). A boot that runs one short-lived process
        /// after another fills the cache with the dead; dropping the whole
        /// of it threw the kernel's and the running process's blocks away
        /// with them, to be translated again at once.
        pub fn evict(self: *Self) Allocator.Error!void {
            self.settle();
            self.last_exit = .none;
            self.jump_cache = @splat(null);
            var dead: std.ArrayList(*Tb) = .empty;
            defer dead.deinit(self.gpa);
            var dead_keys: std.ArrayList(Key) = .empty;
            defer dead_keys.deinit(self.gpa);
            var it = self.cache.iterator();
            while (it.next()) |e| {
                const tb = e.value_ptr.*;
                if (self.current(tb)) continue;
                try dead.append(self.gpa, tb);
                try dead_keys.append(self.gpa, e.key_ptr.*);
            }
            if (self.cache.count() - dead.items.len > self.max_blocks / 4 * 3) {
                self.flush();
                return;
            }
            for (dead_keys.items) |k| _ = self.cache.remove(k);
            self.dropDead(dead.items);
            self.drops +%= 1;
            self.stats.evictions += 1;
        }

        /// Code was written: drop the blocks (and superblock traces) that
        /// were fetched from the written pages, and keep everything else
        /// (M12.P S4 step 0). The whole cache used to go on any code write,
        /// so firmware that writes one page of code -- a trampoline, a
        /// patched jump table, a JIT of its own -- retranslated all of its
        /// code each time.
        ///
        /// What a dropped block leaves behind has to go too: chains into
        /// it (`next`), the exit successors other blocks were optimised
        /// against (`exit_succ`, which would otherwise let an epilogue be
        /// skipped for a different block at the same address), the jump
        /// cache, the last exit, and any pending epilogue (settled first).
        pub fn invalidateWritten(self: *Self) Allocator.Error!void {
            const written = self.space.takeWrittenCode() orelse {
                self.flush();
                return;
            };
            self.settle();
            self.last_exit = .none;
            self.jump_cache = @splat(null);
            if (written.len == 0) return;
            // The record of the written pages is gone: whatever cannot be
            // done below for want of memory, the whole cache goes instead
            // (PLAN.md M32 BUG-7), rather than blocks on a written page
            // staying. What can fail is reserved before anything changes.
            errdefer self.flush();
            try self.smc_counts.ensureUnusedCapacity(self.gpa, @intCast(written.len));
            // None of this core's blocks are on those pages (another core's
            // write, to pages only the others run code from).
            const mine = self.space.written_mine;
            // The blocks and traces on the written pages, from the page
            // index (a scan of the whole cache before PLAN.md M29 SP-3):
            // room for every one listed, before any is marked.
            var dead: std.ArrayList(*Tb) = .empty;
            defer dead.deinit(self.gpa);
            var dead_traces: std.ArrayList(*Tb) = .empty;
            defer dead_traces.deinit(self.gpa);
            if (mine) {
                var most = self.unknown_tbs.items.len;
                for (written) |k| {
                    if (self.page_tbs.get(k)) |list| most += list.items.len;
                }
                try dead.ensureTotalCapacity(self.gpa, most);
                try dead_traces.ensureTotalCapacity(self.gpa, most);
            }
            for (written) |k| {
                const gop = self.smc_counts.getOrPutAssumeCapacity(k);
                gop.value_ptr.* = if (gop.found_existing) gop.value_ptr.* +| 1 else 1;
            }
            if (!mine) return;
            for (written) |k| {
                const list = self.page_tbs.get(k) orelse continue;
                for (list.items) |tb| doomed(tb, &dead, &dead_traces);
            }
            for (self.unknown_tbs.items) |tb| doomed(tb, &dead, &dead_traces);
            // A trace through a written page goes; its block, if not on
            // one itself, stays.
            for (dead_traces.items) |tr| {
                const owner = tr.trace_owner.?;
                if (owner.dying) continue; // goes with its block
                self.freeTb(tr);
                owner.trace = null;
                owner.chain_runs = 0;
            }
            if (dead.items.len == 0) return;
            for (dead.items) |tb| _ = self.cache.remove(tb.key);
            self.dropDead(dead.items);
            self.stats.invalidations += 1;
        }

        /// `tb`, indexed under a written page: a cached block to drop, or
        /// a trace to free -- each listed once, in room reserved.
        pub fn doomed(tb: *Tb, dead: *std.ArrayList(*Tb), dead_traces: *std.ArrayList(*Tb)) void {
            if (tb.dying) return;
            tb.dying = true;
            if (tb.trace_blocks != 0) {
                dead_traces.appendAssumeCapacity(tb);
            } else {
                dead.appendAssumeCapacity(tb);
            }
        }

        /// Free `dead` (already out of the cache). What the survivors
        /// hold of them (`next`, `exit_succ`) are `TbRef`s, which see the
        /// serial gone; the links into them are cut (`unlinkTb`).
        pub fn dropDead(self: *Self, dead: []const *Tb) void {
            for (dead) |tb| self.freeTb(tb);
        }

        /// A block to fill in (`init`), with a serial of its own: one off
        /// the free list, or a new one.
        pub fn newTb(self: *Self, init: Tb) Allocator.Error!*Tb {
            const tb = self.tb_free.pop() orelse blk: {
                // Room on the free list for every block there is, so
                // giving one back (`releaseTb`) cannot fail.
                try self.tb_free.ensureTotalCapacity(self.gpa, self.tb_count + 1);
                const t = try self.gpa.create(Tb);
                self.tb_count += 1;
                break :blk t;
            };
            tb.* = init;
            self.tb_serial += 1;
            tb.serial = self.tb_serial;
            return tb;
        }

        /// Put `tb` (its contents already freed) on the free list.
        pub fn releaseTb(self: *Self, tb: *Tb) void {
            tb.serial = 0;
            tb.dying = false;
            self.tb_free.appendAssumeCapacity(tb);
        }

        pub fn clearIndex(self: *Self) void {
            var pit = self.page_tbs.valueIterator();
            while (pit.next()) |l| l.deinit(self.gpa);
            self.page_tbs.clearRetainingCapacity();
            self.unknown_tbs.clearRetainingCapacity();
        }

        /// List `tb` (a cached block or a trace) under each of its code
        /// pages, for `invalidateWritten`.
        pub fn indexTb(self: *Self, tb: *Tb) Allocator.Error!void {
            if (tb.npages == Tb.pages_unknown) return self.unknown_tbs.append(self.gpa, tb);
            for (tb.pages[0..tb.npages], 0..) |k, i| {
                if (std.mem.indexOfScalar(u64, tb.pages[0..i], k) != null) continue;
                const gop = try self.page_tbs.getOrPut(self.gpa, k);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.append(self.gpa, tb);
            }
        }

        pub fn unindexTb(self: *Self, tb: *Tb) void {
            if (tb.npages == Tb.pages_unknown) {
                if (std.mem.indexOfScalar(*Tb, self.unknown_tbs.items, tb)) |i| _ = self.unknown_tbs.swapRemove(i);
                return;
            }
            for (tb.pages[0..tb.npages]) |k| {
                const list = self.page_tbs.getPtr(k) orelse continue;
                const i = std.mem.indexOfScalar(*Tb, list.items, tb) orelse continue;
                _ = list.swapRemove(i);
                if (list.items.len == 0) {
                    list.deinit(self.gpa);
                    _ = self.page_tbs.remove(k);
                }
            }
        }

        pub fn freeTb(self: *Self, tb: *Tb) void {
            tb.raw.deinit();
            if (tb.opt) |o| self.freeOpt(o);
            if (tb.fast) |*f| f.deinit(self.gpa);
            if (tb.live_in) |l| {
                l.deinit(self.gpa);
                self.gpa.destroy(l);
            }
            // The trace hanging off it is a Tb of its own.
            if (tb.trace) |tr| self.freeTb(tr);
            self.unindexTb(tb);
            self.unlinkTb(tb);
            self.releaseTb(tb);
            self.free_gen +%= 1;
        }

        /// Free an optimised form and everything it holds.
        pub fn freeOpt(self: *Self, o: *Opt) void {
            // The epilogues' code borrows the block's frame: first.
            self.freeDeferred(&o.deferred);
            o.block.deinit();
            self.gpa.free(o.scratch);
            self.gpa.destroy(o);
        }

        pub fn freeEpis(self: *Self, epis: []Epi) void {
            for (epis) |*e| {
                if (e.fast) |*f| f.deinit(self.gpa);
                e.block.deinit();
                self.gpa.free(e.writes);
                e.wbits.deinit(self.gpa);
                self.gpa.free(e.wwords);
            }
        }

        pub fn freeDeferred(self: *Self, d: *Deferred) void {
            self.freeEpis(d.epis);
            self.gpa.free(d.epis);
            for (d.stops) |*st| st.must.deinit(self.gpa);
            self.gpa.free(d.stops);
            self.gpa.free(d.stop_epi);
            self.gpa.free(d.stop_of);
            if (d.other_must) |*m| m.deinit(self.gpa);
        }

        pub fn codeHalf(va: u64) u1 {
            return if (comptime @hasDecl(Arch, "codeHalf")) Arch.codeHalf(va) else 0;
        }

        /// Is `tb` known to mean what it did when translated: have none of
        /// its halves remapped since it was last checked?
        pub fn current(self: *const Self, tb: *const Tb) bool {
            inline for (0..2) |h| {
                if (tb.halves >> h & 1 != 0 and tb.seen[h] != self.epochs[h]) return false;
            }
            return true;
        }

        /// Check `tb`'s pages against the translation as it is now, and
        /// mark it current if each still goes where it went.
        pub fn recheck(self: *Self, tb: *Tb) bool {
            self.stats.rechecks += 1;
            if (tb.nvmap == Tb.pages_unknown) return false;
            for (tb.vmap[0..tb.nvmap]) |m| {
                const pa = self.space.translate(.fetch, m.va, false) catch return false;
                if (pa != m.pa) return false;
            }
            tb.seen = self.epochs;
            return true;
        }

        /// The translation of some halves of the address space may have
        /// changed. Blocks stay; the ones there are checked again before
        /// they next run, through the hash table (the chains and the jump
        /// cache only lead to current blocks, so they stay too: Linux
        /// remaps the user half on every kernel entry and exit, and the
        /// kernel's own blocks should not notice).
        pub fn remap(self: *Self, halves: u2) void {
            // An arch that owns its epochs remaps itself (its restore
            // does); bumping ours could meet one of its values later.
            if (comptime @hasDecl(Arch, "codeEpochs")) return;
            self.settle();
            inline for (0..2) |h| {
                if (halves >> h & 1 != 0) self.epochs[h] +%= 1;
            }
            self.last_exit = .none;
            self.stats.remaps += 1;
        }

        /// Drop one block that no longer means what it did (`recheck`
        /// failed), as `invalidateWritten` drops the blocks on a written
        /// page.
        pub fn dropStale(self: *Self, key: Key, tb: *Tb) Allocator.Error!void {
            self.settle();
            self.drops +%= 1;
            self.last_exit = .none;
            self.jump_cache = @splat(null);
            _ = self.cache.remove(key);
            self.dropDead(&.{tb});
        }

        pub fn lookup(self: *Self, pc: u64, mode: u64) (TranslateError || Allocator.Error)!*Tb {
            // A pc that does not translate is left to the arch's own
            // translate below, which takes the fault properly.
            const pa = self.space.translate(.fetch, pc, false) catch pc;
            const key = Key{ .pc = pc, .mode = mode, .pa = pa };
            if (self.cache.get(key)) |tb| {
                if (self.current(tb) or self.recheck(tb)) return tb;
                try self.dropStale(key, tb);
            }
            if (self.cache.count() >= self.max_blocks) try self.evict();

            const tb = try self.newTb(.{ .raw = ir.Block.init(self.gpa), .key = key });
            errdefer self.releaseTb(tb);
            errdefer tb.raw.deinit();
            const b = &tb.raw;
            // Lifted into the translation's scratch, where its lists grow,
            // and copied out at the size they reached (PLAN.md M30 SP-4).
            const tx = try self.txScratch();
            const lifted = &tx.lift;
            lifted.pc = pc;
            self.space.beginFetchPages();
            const translated = self.arch.translate(self.space, pc, mode, self.max_block_insns, lifted);
            const pages = self.space.endFetchPages();
            try translated;
            // (Its constant table stays behind: nothing adds to a lifted
            // block, and a copy of one starts without, as before.)
            b.* = try lifted.clone(self.gpa);
            if (pages) |ps| {
                @memcpy(tb.pages[0..ps.len], ps);
                tb.npages = @intCast(ps.len);
                for (ps) |k| if ((self.smc_counts.get(k) orelse 0) >= self.smc_limit) {
                    tb.hot_written = true;
                };
            } else tb.npages = Tb.pages_unknown;
            if (self.space.fetchMap()) |ms| {
                @memcpy(tb.vmap[0..ms.len], ms);
                tb.nvmap = @intCast(ms.len);
                for (ms) |m| tb.halves |= @as(u2, 1) << codeHalf(m.va);
            } else {
                tb.nvmap = Tb.pages_unknown;
                tb.halves = 3;
            }
            tb.seen = self.epochs;
            // Always verify a freshly translated block: a lifter bug or a
            // hostile encoding must be a stop, not a panic or unchecked IR.
            b.verify() catch return error.LifterError;
            for (b.insts.items) |inst| {
                if (inst.op == .insn_start) tb.insns += 1;
            }
            if (self.dump.op) if (self.dump_out) |w| {
                ir.writeBlock(w, b.*) catch {};
            };
            // Everything that can fail before the cache takes the block
            // (PLAN.md M32 BUG-7: it kept a freed one when a later step
            // failed), and before the hook is told of it.
            if (b.temps.items.len > self.scratch.items.len) try self.scratch.resize(self.gpa, b.temps.items.len);
            try self.cache.ensureUnusedCapacity(self.gpa, 1);
            // (A page list may have taken it before another's failed.)
            errdefer self.unindexTb(tb);
            try self.indexTb(tb);
            self.cache.putAssumeCapacityNoClobber(key, tb);
            if (self.on_translate) |h| h.func(h.ctx, pc, b.pc_end, tb.insns);
            self.stats.translations += 1;
            return tb;
        }

        /// The block for `pc` in `mode`: through the last block's direct
        /// exit or the jump cache when they hold it, else the hash table.
        /// Only the lookup is skipped; everything the loop checks between
        /// blocks (interrupts, budget, stop points, code writes and
        /// flushes) is checked before this, chained or not.
        pub fn find(self: *Self, pc: u64, mode: u64) (TranslateError || Allocator.Error)!*Tb {
            const last = self.last_exit;
            self.last_exit = .none;
            if (!self.chain) return self.lookup(pc, mode);
            const slot = &self.jump_cache[jumpSlot(pc)];
            switch (last) {
                .direct => |d| {
                    if (d.tb.next[d.slot].get()) |t| if (t.key.pc == pc and t.key.mode == mode and self.current(t)) return t;
                    const drops = self.drops;
                    const t = try self.lookup(pc, mode);
                    // The lookup may have freed the block that exited (a
                    // flush, or a stale block dropped -- the one itself).
                    if (self.drops == drops) d.tb.next[d.slot] = TbRef.of(t);
                    return t;
                },
                .computed => if (slot.*) |t| if (t.key.pc == pc and t.key.mode == mode and self.current(t)) return t,
                .none => {},
            }
            const t = try self.lookup(pc, mode);
            slot.* = t;
            return t;
        }
    };
}
