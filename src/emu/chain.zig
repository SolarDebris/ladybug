//! Superblock traces and direct chaining. A chain of blocks that keeps
//! repeating is joined into one trace (M12.P S1), optimised as a unit and
//! run in place of its head when nothing needs the boundaries inside it;
//! and a machine-code block's exit goes straight on into the block it
//! leads to (M12.P S4 step 5, `lookup_and_goto_ptr` through the jump cache
//! since M21) when the loop would do nothing at that boundary but find it.
//!
//! The functions are `Engine`'s methods (engine.zig aliases them), written
//! here against its fields.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../ir.zig");
const space_mod = @import("space.zig");
const tbcache = @import("tbcache.zig");
const Tb = tbcache.Tb;
const VPage = space_mod.AddressSpace.VPage;
const jumpSlot = tbcache.jumpSlot;

/// A direct exit linked to the block it last led to, with what
/// `chainStep` checks and needs of that block copied in, so going
/// on reads this line of the block it leaves rather than the
/// scattered fields of the one it enters. Valid while `to` is set:
/// every link into a block is on that block's list (`Tb.jmp_in`, QEMU's
/// jmp_list), and the block cuts them when it is freed or loses the
/// machine code they enter (`unlinkTb`) -- per target, where a global
/// generation (`link_gen`, before PLAN.md M31 SP-5) cut every link in the
/// cache whenever any block went. `seen` is the target's at the time,
/// which matches the epochs only while the target is still current.
pub const Link = struct {
    to: ?*Tb = null,
    /// The target's list of the links into it, through this link.
    in_next: ?*Link = null,
    in_prev: ?*?*Link = null,
    halves: u2 = 0,
    seen: [2]u32 = .{ 0, 0 },
    jit_gen: u32 = 0,
    pc: u64 = 0,
    mode: u64 = 0,
    insns: u64 = 0,
    block: ?*const ir.Block = null,
    code: ?*const ir.fast.Code = null,
    entry: ?*const ir.fast.Entry = null,
};

/// Trace forming and chaining, methods of `Engine(Arch)` (`Self`).
pub fn Ops(comptime Self: type, comptime Arch: type) type {
    return struct {
        const Exited = Self.Exited;

        /// May this trace run in place of its head? Everything the engine
        /// would otherwise do at the block boundaries inside it has to be
        /// something the trace does not swallow.
        ///
        /// A trace covers several blocks, so between its first and last
        /// instruction there is no block boundary: whatever the loop does
        /// there would happen late. Rather than reproduce each of those
        /// things inside the IR, the trace simply is not used when one of
        /// them is live -- which is also what keeps the observable
        /// behaviour identical to running the blocks one at a time, as
        /// `tools/tracejoin_check.py` checks across the whole corpus.
        pub fn traceUsable(self: *Self, tr: *Tb) bool {
            // Everything that wants an exact instruction boundary.
            if (self.needsExact(tr)) return false;
            // Coverage counts blocks, and a block hook runs per block:
            // inside a trace only the head would be seen.
            if (self.coverage != null or self.on_block != null) return false;
            // `stop_at` is tested between blocks, so a pc inside the trace
            // would be run past.
            if (self.stop_at != null) return false;
            // A device deadline, or something the core itself does on the
            // clock (SysTick, the interrupt trigger), must be serviced at
            // the boundary it falls on. The trace advances the clock by at
            // most its instruction count.
            const until = self.clock + tr.insns;
            if (self.timer) |t| {
                if (t.dueNow() <= until) return false;
            }
            if (comptime @hasDecl(Arch, "nextDue")) {
                if (self.arch.nextDue() <= until) return false;
            }
            return true;
        }

        /// Count a repeated chain, and join it once it has proved itself.
        /// `from` is where the block now running was reached from.
        pub fn noteChain(self: *Self, from: Exited, tb: *Tb) Allocator.Error!void {
            const d = switch (from) {
                .direct => |x| x,
                else => return,
            };
            const head = d.tb;
            if (head == tb) {
                // A block that branches to itself: joining it to itself is
                // exactly what unrolls the loop once, which is wanted --
                // but only after it has proved hot like any other chain.
            }
            // A trace whose chain keeps going is extended rather than
            // left at two blocks: the loop body of three or four blocks
            // is the case worth having.
            if (head.trace_blocks == 0 and head.trace != null) return;
            if (head.key.mode != tb.key.mode) return; // a mode change is a different block
            // Code the guest keeps rewriting: a trace of it would be
            // thrown away almost as soon as it was built.
            if (head.hot_written or tb.hot_written) return;
            if (head.insns + tb.insns > self.trace_max_insns) return;
            if (head.trace_blocks >= self.trace_max_blocks) return;
            if (self.traces_built >= self.trace_max) return;
            if (self.stats.blocks_run < self.trace_warmup) return;
            // Only when both ends are hot: a chain that has run a handful
            // of times does not pay for the join.
            if (head.runs < self.hot or tb.runs < self.hot) return;
            if (head.chain_exit != @as(u8, d.slot) or head.chain_pc != tb.key.pc or head.chain_runs == 0) {
                head.chain_exit = d.slot;
                head.chain_pc = tb.key.pc;
                head.chain_runs = 1;
                return;
            }
            if (head.chain_runs < self.trace_after) {
                head.chain_runs += 1;
                return;
            }
            const extending = head.trace_blocks != 0;
            self.joinTrace(head, tb, d.slot) catch |e| {
                if (e == error.OutOfMemory) return error.OutOfMemory;
                // A chain the trace builder cannot join -- an exit it does
                // not understand, IR it cannot verify: stop trying, and
                // run the blocks as they are.
                head.chain_runs = 255;
                return;
            };
            // Joined: stop counting. Extending a trace replaced it, and
            // `head` went with it; the longer trace counts afresh.
            if (!extending) head.chain_runs = 255;
        }

        /// Build the joined block for `head` -> `tail` at `slot`. `head`
        /// is either a cached block or a trace that is being extended, in
        /// which case the longer trace replaces it on the block it hangs
        /// off.
        pub fn joinTrace(self: *Self, head: *Tb, tail: *Tb, slot: u8) !void {
            const owner = if (head.trace_blocks == 0) head else (head.trace_owner orelse return);
            const clock_helper: ?u64 = if (comptime @hasDecl(Arch, "clockSyncHelper")) Arch.clockSyncHelper() else null;
            var joined = try ir.trace.concat(self.gpa, &head.raw, &tail.raw, slot, clock_helper);
            errdefer joined.deinit();
            try joined.verify();
            const tr = try self.newTb(.{ .raw = undefined });
            errdefer self.releaseTb(tr);
            const serial = tr.serial;
            var pages: [4]u64 = undefined;
            var np: u8 = 0;
            if (head.npages == Tb.pages_unknown or tail.npages == Tb.pages_unknown) {
                np = Tb.pages_unknown;
            } else {
                for ([_]*const Tb{ head, tail }) |src| for (src.pages[0..src.npages]) |k| {
                    if (np == Tb.pages_unknown) break;
                    var have = false;
                    for (pages[0..np]) |q| if (q == k) {
                        have = true;
                    };
                    if (have) continue;
                    if (np == pages.len) {
                        np = Tb.pages_unknown;
                    } else {
                        pages[np] = k;
                        np += 1;
                    }
                };
            }
            var vmap: [4]VPage = undefined;
            var nv: u8 = 0;
            if (head.nvmap == Tb.pages_unknown or tail.nvmap == Tb.pages_unknown) {
                nv = Tb.pages_unknown;
            } else {
                for ([_]*const Tb{ head, tail }) |src| for (src.vmap[0..src.nvmap]) |m| {
                    if (nv == Tb.pages_unknown) break;
                    var have = false;
                    for (vmap[0..nv]) |q| if (q.va == m.va) {
                        have = true;
                    };
                    if (have) continue;
                    if (nv == vmap.len) {
                        nv = Tb.pages_unknown;
                    } else {
                        vmap[nv] = m;
                        nv += 1;
                    }
                };
            }
            tr.* = .{
                .raw = joined,
                .pages = pages,
                .npages = np,
                .vmap = vmap,
                .nvmap = nv,
                // Both ends were current when the chain ran (a remap
                // breaks a chain), so the trace is current too.
                .halves = head.halves | tail.halves,
                .seen = self.epochs,
                .key = owner.key,
                .insns = head.insns + tail.insns,
                .trace_blocks = if (head.trace_blocks == 0) 2 else head.trace_blocks + 1,
                // Hot from the start: it exists because the chain is hot.
                .runs = self.hot,
                .trace_owner = owner,
                .serial = serial,
            };
            if (self.optimize) try self.optimizeTb(tr, false);
            errdefer self.unindexTb(tr);
            try self.indexTb(tr);
            // Replacing a trace: nothing may still owe it an epilogue, and
            // nothing else can be holding a pointer -- a trace is never in
            // the cache, never a chain target, and never a recorded
            // successor. (The caller's `head` can be it: `noteChain` must
            // not touch `head` after extending.)
            if (owner.trace) |old| {
                self.settle();
                self.freeTb(old);
            }
            owner.trace = tr;
            self.traces_built += 1;
            self.stats.traces += 1;
            if (self.dump.op) if (self.dump_out) |w| {
                w.print("TRACE 0x{x} + 0x{x}: {d} block(s), {d} instructions\n", .{ owner.key.pc, tail.key.pc, tr.trace_blocks, tr.insns }) catch {};
            };
        }

        /// A machine-code block's `goto_tb n` (M12.P S4 step 5): go straight
        /// on into the block that exit last led to, if it is still that
        /// block's machine code, and if the loop would do nothing at this
        /// boundary but find it. The same test a superblock trace passes
        /// for the boundaries it swallows, made at the boundary itself.
        /// `lookup_and_goto_ptr` (n = 2, M21) goes on the same way into the
        /// block the jump cache holds for the pc: a function return or an
        /// indirect call need not come back to the loop either.
        pub fn chainStep(rp: *anyopaque, n: u32) callconv(.c) usize {
            const r: *ir.fast.Run = @ptrCast(@alignCast(rp));
            const self: *Self = @ptrCast(@alignCast(r.env.chain_ctx.?));
            const from = self.chain_tb orelse return 0;
            const l: *const Link = if (n < 2) direct: {
                const l = &from.links[n & 1];
                if (l.to == null) return 0;
                break :direct l;
            } else computed: {
                // A computed exit (`lookup_and_goto_ptr`, n = 2): the
                // block the jump cache holds for the pc, if a direct exit
                // could have been linked to it -- through the slot's own
                // link while it is that block's (`jump_links`).
                const slot = jumpSlot(self.arch.pc());
                const to = self.jump_cache[slot] orelse return 0;
                const jl = &(self.jump_links orelse return 0)[slot];
                // Made again, as it was every time before, unless it is
                // still this block's and would pass every test below that
                // a fresh one could pass differently.
                var stale = jl.to != to or jl.jit_gen != self.jit.?.gen;
                inline for (0..2) |h| {
                    if (jl.halves >> h & 1 != 0 and jl.seen[h] != self.epochs[h]) stale = true;
                }
                if (stale) {
                    if (to.opt == null or to.fast == null or to.trace_blocks != 0 or to.hot_written) return 0;
                    if (self.optimize and to.runs < self.defer_after) return 0;
                    setLink(jl, self.linkTo(to) orelse {
                        clearLink(jl);
                        return 0;
                    });
                }
                break :computed jl;
            };
            const to = l.to.?;
            // Still its translation (as `current`), at the pc and in the
            // mode the guest is now in, with its machine code.
            inline for (0..2) |h| {
                if (l.halves >> h & 1 != 0 and l.seen[h] != self.epochs[h]) return 0;
            }
            if (self.arch.pc() != l.pc or self.arch.mode() != l.mode) return 0;
            if (l.jit_gen != self.jit.?.gen) return 0;
            const e = l.entry.?;
            // What the loop looks at between blocks, besides the arch's
            // own (`quietBoundary`): code written, a stop asked for, the
            // fuzz input gone, a device deadline, a failed plugin.
            if (self.space.code_written or self.stop_requested or self.space.input.exhausted) return 0;
            // A budget that would end inside it wants the exact form (and
            // one already spent, the loop's stop at the boundary).
            if (self.env.budget) |left| if (left < l.insns or left == 0) return 0;
            const now = self.env.retired +% self.sleep_offset;
            const due = if (self.timer) |t| t.dueNow() else std.math.maxInt(u64);
            if (due <= now) return 0;
            if (self.health) |h| if (!h.ok()) return 0;
            if (!self.arch.quietBoundary(now)) return 0;
            // With exact time, a deadline inside the block wants the exact
            // form, which stops on its instruction (`deadlineInside`).
            if (comptime @hasDecl(Arch, "exactTime")) if (self.arch.exactTime()) {
                var d: u64 = std.math.maxInt(u64);
                if (comptime @hasDecl(Arch, "nextDue")) d = self.arch.nextDue();
                d = @min(d, due);
                if (d > now and d - now < l.insns) return 0;
            };
            self.clock = now;
            self.chain_tb = to;
            r.block = l.block.?;
            r.code = l.code.?;
            r.cur = .{ .pc = l.pc };
            r.in_insn = false;
            self.stats.blocks_run += 1;
            self.stats.chained += 1;
            return @intFromPtr(e) + ir.jit.chain_entry;
        }

        /// `tb` is about to run, reached from `came_from`: link that direct
        /// exit to it, so its machine code may jump straight in next time,
        /// if the exit owes no deferred writes, and `tb` is in its last
        /// optimised form, compiled, and not a trace (which has its own
        /// test of how far it may run). Inline: it is on every dispatch.
        pub inline fn linkExit(self: *Self, came_from: Exited, tb: *Tb, use_opt: bool) void {
            if (comptime !@hasDecl(Arch, "quietBoundary")) return;
            if (!self.chain_quiet or came_from != .direct) return;
            const d = came_from.direct;
            if (!use_opt or tb.trace_blocks != 0 or tb.hot_written) return;
            if (self.optimize and tb.runs < self.defer_after) return;
            if (tb.fast == null or self.jit == null) return;
            if (self.jit.?.entry(&tb.fast.?) == null) return;
            const from = d.tb.opt orelse return;
            if (from.deferred.exit_epi[d.slot] != null) return;
            setLink(&d.tb.links[d.slot], self.linkTo(tb) orelse return);
        }

        /// Make `l` the link `new` (to a block), on its target's list.
        pub fn setLink(l: *Link, new: Link) void {
            clearLink(l);
            l.* = new;
            const to = new.to.?;
            l.in_next = to.jmp_in;
            l.in_prev = &to.jmp_in;
            if (to.jmp_in) |h| h.in_prev = &l.in_next;
            to.jmp_in = l;
        }

        /// Cut `l`, taking it off its target's list.
        pub fn clearLink(l: *Link) void {
            if (l.to == null) return;
            l.in_prev.?.* = l.in_next;
            if (l.in_next) |nx| nx.in_prev = l.in_prev;
            l.* = .{};
        }

        /// `tb` is going, or its machine code is: cut every link into it,
        /// and its own direct exits' links (the code they leave from goes
        /// with it).
        pub fn unlinkTb(tb: *Tb) void {
            while (tb.jmp_in) |l| clearLink(l);
            for (&tb.links) |*l| clearLink(l);
        }

        /// The link a direct exit keeps to `tb`, current and compiled
        /// (null if it has no machine code now).
        pub fn linkTo(self: *Self, tb: *Tb) ?Link {
            const f = &tb.fast.?;
            const e = self.jit.?.entry(f) orelse return null;
            return .{
                .to = tb,
                .halves = tb.halves,
                .seen = tb.seen,
                .jit_gen = self.jit.?.gen,
                .pc = tb.key.pc,
                .mode = tb.key.mode,
                .insns = tb.insns,
                .block = &tb.opt.?.block,
                .code = f,
                .entry = e,
            };
        }
    };
}
