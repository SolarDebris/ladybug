//! The execution engine: find or translate a block, run it, repeat.
//!
//! Generic over the architecture, and that is the whole of the frontend
//! interface. An architecture is a type in `src/arch/<name>/` that provides:
//!
//!     fn stateBytes(self: *Arch) []u8        the CPU state IR globals address
//!     fn pc(self: *Arch) u64
//!     fn restoreState(self: *Arch, pc: u64, extra: u64) void
//!                                             put the CPU back at the start of
//!                                             an instruction after a mid-block
//!                                             stop, from its insn_start
//!     fn mode(self: *Arch) u64               anything that changes decoding
//!     fn translate(self: *Arch, space: *AddressSpace, pc: u64, mode: u64,
//!                  max_insns: u32, out: *ir.Block) TranslateError!void
//!     fn helpers(self: *Arch) []const interp.Helper
//!     fn takeStop(self: *Arch) ?Stop          why a helper stopped the guest
//!     fn redirected(self: *Arch) bool         did the last helper deliver an
//!                                             exception (change PC itself)?
//!     fn trapUnalignedPtr(self: *Arch) *const bool   a live flag: do single
//!                                             unaligned accesses fault now?
//!     fn onMemFault(self, f: MemFault) ?Stop  deliver or stop on a fetch,
//!                                             load or store fault: the raw
//!                                             error, kind, VA and PA; each
//!                                             arch maps it to its exception
//!     fn beforeBlock(self: *Arch, space: *AddressSpace, now: u64, settle: Settle) ?Stop
//!     const engine_state: []const [2]u32  // the (offset, length) state ranges pc() and mode() read
//!                                             advance timers, take a pending
//!                                             exception; returns a hard stop
//!     fn isSleeping(self: *Arch) bool         is the core in WFI/idle?
//!     fn wakeDeadline(self: *Arch, now) ?u64  clock of the next self-wake
//!                                             (SysTick), or null
//!     fn sleepStop(self: *Arch) Stop          the stop when nothing can wake
//!     fn writeTrace(self: *Arch, w: *Io.Writer, pc: u64) !void
//!
//! Optional:
//!
//!     fn takeTbFlush(self: *Arch) bool       drop every translated block
//!                                             (TLB maintenance, TTBR/SCTLR
//!                                             writes); polled per block
//!     fn monitorPtr(self: *Arch) *interp.Monitor  the exclusive monitor the
//!                                             IR's exclusive ops use
//!     fn exitRequestPtr(self: *Arch) *bool   a flag a device sets mid-block
//!                                             (an interrupt became pending)
//!                                             to end the block before the
//!                                             next instruction
//!
//! An architecture with an MMU also installs a `space.Mmu` and folds its
//! translation regime, ASID and anything else that changes what a VA means
//! (A-profile CPSR.E, which makes a block's endianness) into `mode()`, so the
//! `(pc, mode)` cache key stays correct.
//! Adding an architecture means writing that type. If one ever needs a change
//! here, the interface is wrong and gets fixed for everyone.
//!
//! Blocks are cached by `(pc, mode)`. A store to a page some block was
//! translated from throws the whole cache away: coarse, but firmware that
//! copies code to RAM does it once at boot, and a finer scheme is not worth
//! its bugs until something needs it.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../ir.zig");
const interp = ir.interp;
const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;
const AccessKind = space_mod.AccessKind;
const AccessError = space_mod.AccessError;
const Coverage = @import("coverage.zig").Coverage;
const mmio_infer = @import("mmio_infer.zig");

/// Why the guest stopped. Shared by every architecture, so a harness can
/// branch on it without knowing which one it is running.
/// A guest access that failed, as the engine hands it to the architecture:
/// arch-neutral, so the M profile maps it to a BusFault/UsageFault and an
/// A-profile core to a Data or Prefetch Abort with its own FSR/ESR.
pub const MemFault = struct {
    /// `fetch` for an instruction fetch (a Prefetch Abort on A-profile).
    kind: AccessKind,
    /// The address the instruction used (or the pc, for a fetch).
    va: u64,
    /// The physical address, when translation succeeded and the fault came
    /// after it (a bus error); null for a translation fault. Equal to `va`
    /// without an MMU.
    pa: ?u64,
    /// The faulting instruction.
    pc: u64,
    err: AccessError,
};

/// Something outside the CPU that can stop a run: a peripheral script error.
pub const Health = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque) ?[]const u8,
};

pub const Stop = union(enum) {
    /// The instruction budget ran out.
    max_insns,
    /// Execution reached an address with nothing to fetch.
    unmapped_fetch: u64,
    /// A load or store failed (under the `fault` policy, or a write to ROM).
    mem_fault: struct { pc: u64, addr: u64, kind: AccessKind, err: AccessError },
    /// An encoding the decoder does not know, or the architecture defines as
    /// undefined.
    undefined_instruction: struct { pc: u64, insn: u32 },
    /// The lifter produced IR that does not verify. A ladybug bug, or hostile
    /// code that hit an untested corner; either way, stop with the pc rather
    /// than panic or run unchecked IR.
    lifter_error: u64,
    /// Waiting for an interrupt that nothing can deliver.
    wfi: u64,
    /// The guest asked to stop: a semihosting exit, or a branch to itself
    /// with no interrupt that could ever leave it.
    halt: u64,
    /// A breakpoint instruction.
    bkpt: struct { pc: u64, imm: u32 },
    /// A branch to an address the CPU cannot execute from: on ARMv7-M, an
    /// interworking branch to an even address, which would leave Thumb state.
    invalid_state: struct { pc: u64, target: u64 },
    /// An ARMv8-M SecureFault: a Security-state rule broken (`sfsr` has the
    /// SFSR cause bits; `addr` is SFAR when the fault has an address).
    security_fault: struct { pc: u64, sfsr: u32, addr: ?u64 = null },
    /// The guest asked the system to reset (AIRCR.SYSRESETREQ). Reported
    /// rather than performed, so a run ends where the firmware thinks it has.
    reset_request: u64,
    /// A caller asked the run to stop at a block boundary (`Engine.stopAt`).
    /// Not a guest event: a fuzzer uses it to reach a snapshot point.
    requested: u64,
    /// A fault handler that cannot make progress: an exception handler
    /// spinning on itself with nothing pending, the classic "stuck in
    /// HardFault" a fuzzer wants to catch.
    fault_loop: u64,
    /// The CPU cannot continue: a fault while handling a fault.
    lockup: u64,
    /// The fuzz input ran out. The normal end of a fuzz run.
    input_exhausted,
    /// The guest reset itself too many times: a boot loop.
    reset_loop: u64,
    /// A peripheral script raised an error: `<plugin>: <message>`. Not the
    /// guest's doing; the CLI treats it as a setup error (exit 3). The text
    /// lives in the system that reported it.
    plugin_error: []const u8,

    /// Did the guest stop in a way that points at a bug, in it or in
    /// ladybug, rather than finishing or being stopped on purpose?
    pub fn isFault(self: Stop) bool {
        return switch (self) {
            .unmapped_fetch, .mem_fault, .undefined_instruction, .lockup, .invalid_state, .lifter_error, .security_fault => true,
            .max_insns, .wfi, .halt, .bkpt, .input_exhausted, .reset_request, .requested, .reset_loop, .plugin_error => false,
            .fault_loop => true,
        };
    }

    /// The one-line `stop:` summary, without the prefix or a newline.
    pub fn describe(self: Stop, w: *std.Io.Writer) !void {
        switch (self) {
            .max_insns => try w.writeAll("max-insns"),
            .unmapped_fetch => |a| try w.print("unmapped-fetch 0x{x:0>8}", .{a}),
            .mem_fault => |f| try w.print("mem-fault {s} 0x{x:0>8} ({s}) at pc=0x{x:0>8}", .{
                f.kind.name(), f.addr, faultName(f.err), f.pc,
            }),
            .undefined_instruction => |u| try w.print("undefined-instruction 0x{x:0>8} at pc=0x{x:0>8}", .{ u.insn, u.pc }),
            .wfi => |pc| try w.print("wfi at pc=0x{x:0>8}", .{pc}),
            .halt => |pc| try w.print("halt at pc=0x{x:0>8}", .{pc}),
            .bkpt => |b| try w.print("bkpt 0x{x:0>2} at pc=0x{x:0>8}", .{ b.imm, b.pc }),
            .invalid_state => |v| try w.print("invalid-state branch to 0x{x:0>8} at pc=0x{x:0>8}", .{ v.target, v.pc }),
            .reset_request => |pc| try w.print("reset-request at pc=0x{x:0>8}", .{pc}),
            .requested => |pc| try w.print("requested at pc=0x{x:0>8}", .{pc}),
            .lifter_error => |pc| try w.print("lifter-error at pc=0x{x:0>8}", .{pc}),
            .fault_loop => |pc| try w.print("fault-loop at pc=0x{x:0>8}", .{pc}),
            .lockup => |pc| try w.print("lockup at pc=0x{x:0>8}", .{pc}),
            .security_fault => |f| {
                try w.writeAll("securefault");
                const names = [_][]const u8{ "invep", "invis", "inver", "auviol", "invtran", "lsperr", "sfarvalid", "lserr" };
                for (names, 0..) |n, i| if (i != 6 and f.sfsr & (@as(u32, 1) << @intCast(i)) != 0) try w.print(" {s}", .{n});
                if (f.addr) |a| try w.print(" addr=0x{x:0>8}", .{a});
                try w.print(" at pc=0x{x:0>8}", .{f.pc});
            },
            .input_exhausted => try w.writeAll("input-exhausted"),
            .reset_loop => |pc| try w.print("reset-loop at pc=0x{x:0>8}", .{pc}),
            .plugin_error => |m| try w.print("plugin-error {s}", .{m}),
        }
    }
};

fn faultName(e: AccessError) []const u8 {
    return switch (e) {
        error.Unmapped => "unmapped",
        error.ReadOnly => "read-only",
        error.InputExhausted => "input-exhausted",
        error.Straddle => "straddles regions",
        error.Unaligned => "unaligned",
        error.BusError => "bus error",
        error.Translation => "translation fault",
        error.PluginError => "plugin error",
    };
}

pub const TranslateError = error{
    /// The very first instruction of the block could not be fetched.
    /// Anything later just ends the block early.
    FetchFault,
    /// The lifter produced a block that does not verify.
    LifterError,
} || ir.BlockError;

pub const BlockHook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pc: u64) void,
};

pub const ResetHook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pc: u64) ?Stop,
};

/// How an architecture's `beforeBlock` settles the CPU state before it
/// delivers an exception (`Engine.settle`): an exit optimised against its
/// successor may have left globals the successor does not read unwritten,
/// and the exception entry reads them.
pub const Settle = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque) void,

    pub fn run(self: Settle) void {
        self.func(self.ctx);
    }
};

/// Plugin timers. `service` ticks every peripheral whose deadline has passed
/// `now`; `wakeSoonest` ticks the soonest pending one (used to wake a
/// sleeping CPU) and returns whether anything was ticked.
pub const TimerSource = struct {
    ctx: *anyopaque,
    service: *const fn (ctx: *anyopaque, now: u64) void,
    /// The soonest pending plugin deadline (absolute clock), or null.
    nextDeadline: *const fn (ctx: *anyopaque) ?u64,
};

pub fn Engine(comptime Arch: type) type {
    return struct {
        const Self = @This();

        const Key = struct { pc: u64, mode: u64 };

        /// A translated block: the lifter's IR, and the optimiser's.
        pub const Tb = struct {
            /// As lifted and verified. Run when every instruction boundary
            /// must be exact: tracing, taint, a budget that ends inside it.
            raw: ir.Block,
            /// Optimised (`ir.opt`), verified; null with the optimiser off.
            opt: ?ir.Block = null,
            /// `opt` in the compact execution form (`ir.fast`).
            fast: ?ir.fast.Code = null,
            /// The state bytes the block reads before writing (`ir.opt.liveIn`
            /// of `raw`), computed when a predecessor is optimised against
            /// it.
            live_in: ?ir.opt.StateBits = null,
            /// Per direct exit optimised against a successor: that
            /// successor, and the epilogue writing the globals it does not
            /// read (see `settle`). Null: the exit writes everything.
            exit_succ: [2]?*Tb = .{ null, null },
            /// Boxed: the Tb itself is read on every block and stays small.
            epi: [2]?*Epi = .{ null, null },
            /// Guest instructions in it (its `insn_start`s).
            insns: u64 = 0,
            /// Times it has run, up to `hot`: a block is optimised (and
            /// compiled to the compact form) once it has run `hot` times,
            /// so code that runs a few times does not pay for it.
            runs: u8 = 0,
            key: Key = .{ .pc = 0, .mode = 0 },
            /// Chaining: the block each direct exit (`goto_tb n`) last led
            /// to. Used only if its key matches the PC and mode at the next
            /// block, so a changed mode (Thumb/ARM, IT, Security state, an
            /// exception) simply misses. Never outlives a flush: every Tb
            /// goes at once.
            next: [2]?*Tb = .{ null, null },
        };

        /// An exit's epilogue: `ir.opt.Optimized.epi`, on the optimised
        /// block's temps (`fast` shares its frame).
        pub const Epi = struct { block: ir.Block, fast: ?ir.fast.Code = null };

        /// The jump cache for computed branches (`lookup_and_goto_ptr`):
        /// direct-mapped by PC, checked by key, cleared on a flush.
        const jump_cache_size = 1024;

        /// Runs of a block before it is optimised (`hot`). Measured
        /// (M12.IR C5): 2, 8 and 32 are within noise on the long workloads;
        /// 8 is best or close on the short ones (t_vfp, CNC to its prompt,
        /// t_alu). 1 optimises every block before its first run, which is
        /// what a test of the optimised path wants.
        pub const default_hot = 8;

        gpa: Allocator,
        arch: *Arch,
        space: *AddressSpace,
        cache: std.AutoHashMapUnmanaged(Key, *Tb) = .empty,
        jump_cache: [jump_cache_size]?*Tb = @splat(null),
        /// How the last block ended, for the next lookup: its direct exit
        /// (to fill or follow `Tb.next`), or a computed branch.
        last_exit: union(enum) { none, direct: struct { tb: *Tb, slot: u1 }, computed } = .none,
        /// Chaining on (off: every block through the hash table).
        chain: bool = true,
        /// Optimise direct exits against their successors' live-in sets
        /// (M12.IR2 1a). Off: every exit writes every global.
        exit_live: bool = true,
        /// A block just left through an exit optimised against a successor
        /// without writing every global: the epilogue that writes the rest
        /// runs (`settle`) unless that successor is what runs next.
        pending: ?struct { tb: *Tb, n: u1 } = null,
        /// Optimise blocks (`ir.opt`). The optimised form runs whenever
        /// nothing needs every instruction boundary exact.
        optimize: bool = true,
        /// Run optimised blocks in the compact form (`ir.fast`).
        compact: bool = true,
        hot: u8 = default_hot,
        /// What the optimiser does (`ir.opt.Options`).
        opt_options: ir.opt.Options = .{},
        /// `-d op` / `-d op_opt`: print each block as lifted and as
        /// optimised when it is translated.
        dump_out: ?*std.Io.Writer = null,
        dump: struct { op: bool = false, op_opt: bool = false } = .{},
        scratch: std.ArrayList(u64) = .empty,
        env: interp.Env,

        /// Edge coverage, if a fuzzer wants it.
        coverage: ?*Coverage = null,
        /// Called on entry to every block, before it runs.
        on_block: ?BlockHook = null,
        /// Called with the pc before the block is looked up, so it may change
        /// control flow (data injection setting the PC). The pc is re-read
        /// after it runs.
        on_pc: ?BlockHook = null,
        /// Called when the guest requests a system reset (SYSRESETREQ). It
        /// performs the warm reset and returns null to continue, or a Stop to
        /// end the run (stop-on-reset, or a reset loop). With no hook, a reset
        /// request stops the run.
        on_reset: ?ResetHook = null,
        /// One line per retired instruction, in the architecture's format.
        trace_out: ?*std.Io.Writer = null,
        /// The last retired instruction's trace line, held back until the
        /// next instruction starts: if an asynchronous exception is taken in
        /// between, the line is redone with the state after its entry --
        /// the convention of QEMU's `-d cpu` (and of synchronous faults
        /// here), so a trace diffs cleanly across an interrupt.
        trace_held: ?u64 = null,
        trace_buf: [2048]u8 = undefined,
        trace_len: usize = 0,
        /// Plugin timers, if any.
        timer: ?TimerSource = null,
        /// Polled every block: a peripheral script error that must stop the
        /// run (its message), or null.
        health: ?Health = null,
        /// The machine's virtual clock: instructions retired plus time spent
        /// asleep. What plugins read through `icount`, and it only moves
        /// forward -- so a timer that fires during WFI reschedules from the
        /// right instant. `sleep_offset` is the accumulated sleep.
        clock: u64 = 0,
        sleep_offset: u64 = 0,
        /// When set, `run` stops with `.requested` at the next block that
        /// starts here, before running it. How a fuzzer reaches a snapshot
        /// point; block-granular, so it must be a block start (an address the
        /// guest branches to), which a function entry or a loop head is.
        stop_at: ?u64 = null,
        /// Set by `requestStop` (e.g. from a memory hook): `run` stops at the
        /// next block boundary, before running it.
        stop_requested: bool = false,
        /// The longest block the frontend is asked for.
        max_block_insns: u32 = 64,

        stats: struct { blocks_run: u64 = 0, translations: u64 = 0, flushes: u64 = 0 } = .{},

        pub fn init(gpa: Allocator, arch: *Arch, space: *AddressSpace) Self {
            return .{
                .gpa = gpa,
                .arch = arch,
                .space = space,
                .env = .{ .state = arch.stateBytes(), .memory = space.memory(), .helper_ctx = arch },
            };
        }

        pub fn deinit(self: *Self) void {
            self.flush();
            self.cache.deinit(self.gpa);
            self.scratch.deinit(self.gpa);
            self.* = undefined;
        }

        /// Forget every translated block.
        pub fn flush(self: *Self) void {
            self.settle();
            var it = self.cache.valueIterator();
            while (it.next()) |tb| {
                self.freeTb(tb.*);
            }
            self.cache.clearRetainingCapacity();
            self.jump_cache = @splat(null);
            self.last_exit = .none;
            self.space.clearCodePages();
            self.stats.flushes += 1;
        }

        fn freeTb(self: *Self, tb: *Tb) void {
            tb.raw.deinit();
            if (tb.opt) |*o| o.deinit();
            // The epilogues' code borrows the block's frame: first.
            for (tb.epi) |e| if (e) |x| {
                if (x.fast) |*f| f.deinit(self.gpa);
                x.block.deinit();
                self.gpa.destroy(x);
            };
            if (tb.fast) |*f| f.deinit(self.gpa);
            if (tb.live_in) |*l| l.deinit(self.gpa);
            self.gpa.destroy(tb);
        }

        /// Run the pending exit epilogue, if any: the CPU state is then
        /// exact. Called wherever something other than the exit's assumed
        /// successor is about to see the state -- an exception about to be
        /// taken (the architecture calls it from `beforeBlock`), a hook, a
        /// stop, a flush, a different successor, or a successor run in the
        /// exact form.
        pub fn settle(self: *Self) void {
            const p = self.pending orelse return;
            self.pending = null;
            const e = p.tb.epi[p.n].?;
            // Nothing in an epilogue can fail: no accesses, no calls, and
            // the scratch is the size the block needed.
            if (e.fast) |*f| {
                _ = ir.fast.run(f, &e.block, &self.env) catch unreachable;
            } else {
                _ = interp.run(&e.block, &self.env, self.scratch.items) catch unreachable;
            }
        }

        /// For an architecture's `beforeBlock`: how to settle before it
        /// delivers an exception.
        pub fn settler(self: *Self) Settle {
            return .{ .ctx = self, .func = settleCb };
        }

        fn settleCb(ctx: *anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.settle();
        }

        /// Ask the current or next `run` to stop at the next block boundary.
        /// Safe to call from a memory hook: it takes effect between blocks.
        pub fn requestStop(self: *Self) void {
            self.stop_requested = true;
        }

        /// Instructions retired since the engine was created.
        pub fn retired(self: Self) u64 {
            return self.env.retired;
        }

        fn lookup(self: *Self, pc: u64, mode: u64) (TranslateError || Allocator.Error)!*Tb {
            const key = Key{ .pc = pc, .mode = mode };
            if (self.cache.get(key)) |tb| return tb;

            const tb = try self.gpa.create(Tb);
            errdefer self.gpa.destroy(tb);
            tb.* = .{ .raw = ir.Block.init(self.gpa), .key = key };
            errdefer tb.raw.deinit();
            errdefer if (tb.opt) |*o| o.deinit();
            const b = &tb.raw;
            b.pc = pc;
            try self.arch.translate(self.space, pc, mode, self.max_block_insns, b);
            // Always verify a freshly translated block: a lifter bug or a
            // hostile encoding must be a stop, not a panic or unchecked IR.
            b.verify() catch return error.LifterError;
            for (b.insts.items) |inst| {
                if (inst.op == .insn_start) tb.insns += 1;
            }
            if (self.dump.op) if (self.dump_out) |w| {
                ir.writeBlock(w, b.*) catch {};
            };
            try self.cache.put(self.gpa, key, tb);
            if (b.temps.items.len > self.scratch.items.len) try self.scratch.resize(self.gpa, b.temps.items.len);
            self.stats.translations += 1;
            return tb;
        }

        /// The block for `pc` in `mode`: through the last block's direct
        /// exit or the jump cache when they hold it, else the hash table.
        /// Only the lookup is skipped; everything the loop checks between
        /// blocks (interrupts, budget, stop points, code writes and
        /// flushes) is checked before this, chained or not.
        fn find(self: *Self, pc: u64, mode: u64) (TranslateError || Allocator.Error)!*Tb {
            const key = Key{ .pc = pc, .mode = mode };
            const last = self.last_exit;
            self.last_exit = .none;
            if (!self.chain) return self.lookup(pc, mode);
            const slot = &self.jump_cache[@as(usize, @truncate(pc >> 1)) % jump_cache_size];
            switch (last) {
                .direct => |d| {
                    if (d.tb.next[d.slot]) |t| if (t.key.pc == pc and t.key.mode == mode) return t;
                    const t = try self.lookup(pc, mode);
                    d.tb.next[d.slot] = t;
                    return t;
                },
                .computed => if (slot.*) |t| if (t.key.pc == pc and t.key.mode == mode) return t,
                .none => {},
            }
            const t = try self.lookup(key.pc, key.mode);
            slot.* = t;
            return t;
        }

        /// Optimise `tb` (see `Tb.runs`).
        fn optimizeTb(self: *Self, tb: *Tb) Allocator.Error!void {
            // The successors the direct exits have led to so far (the
            // chain): optimise each exit against that block's live-in.
            var el: [2]?*const ir.opt.StateBits = .{ null, null };
            var succ: [2]?*Tb = .{ null, null };
            if (self.exit_live) for (0..2) |n| {
                const s = tb.next[n] orelse continue;
                if (s.live_in == null) {
                    var li = try ir.opt.liveIn(self.gpa, &s.raw, self.env.state.len);
                    // What the engine itself reads between blocks -- the pc
                    // and the mode key (`Arch.engine_state`) -- is live at
                    // every exit, whatever the successor reads.
                    for (Arch.engine_state) |r| {
                        const lo = @min(r[0], li.bit_length);
                        const hi = @min(r[0] + r[1], li.bit_length);
                        li.setRangeValue(.{ .start = lo, .end = hi }, true);
                    }
                    s.live_in = li;
                }
                el[n] = &s.live_in.?;
                succ[n] = s;
            };
            var o = try ir.opt.optimizeExits(self.gpa, &tb.raw, self.opt_options, el);
            errdefer o.deinit();
            // The optimiser's output is checked like the lifter's; a
            // failure is its bug (fatal in a safe build), and the raw block
            // keeps running.
            o.block.verify() catch {
                if (std.debug.runtime_safety) @panic("ir.opt produced a block that does not verify");
                return;
            };
            if (o.block.temps.items.len > self.scratch.items.len) try self.scratch.resize(self.gpa, o.block.temps.items.len);
            if (self.dump.op_opt) if (self.dump_out) |w| {
                ir.writeBlock(w, o.block) catch {};
                for (o.epi, 0..) |e, n| if (e) |eb| {
                    w.print("---- epilogue of exit {d}\n", .{n}) catch {};
                    for (eb.insts.items) |inst| {
                        w.writeAll(" ") catch {};
                        ir.writeInst(w, eb, inst) catch {};
                        w.writeByte('\n') catch {};
                    }
                };
            };
            tb.opt = o.block;
            if (self.compact) tb.fast = try ir.fast.compile(self.gpa, &tb.opt.?, self.env.state);
            for (o.epi, 0..) |e, n| if (e) |eb| {
                const boxed = try self.gpa.create(Epi);
                boxed.* = .{ .block = eb };
                tb.epi[n] = boxed;
                tb.exit_succ[n] = succ[n];
                if (tb.fast) |*f| boxed.fast = try ir.fast.compileShared(self.gpa, &boxed.block, self.env.state, f.frame);
            };
        }

        fn onRetire(ctx: ?*anyopaque, pc: u64) void {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            self.traceRelease();
            self.traceHold(pc);
        }

        /// Render the line for `pc` from the current state, held back.
        fn traceHold(self: *Self, pc: u64) void {
            var fw = std.Io.Writer.fixed(&self.trace_buf);
            if (self.arch.writeTrace(&fw, pc)) {
                self.trace_len = fw.buffered().len;
                self.trace_held = pc;
            } else |_| {
                // Longer than the buffer: write it now, unheld.
                if (self.trace_out) |w| self.arch.writeTrace(w, pc) catch {};
                self.trace_held = null;
            }
        }

        /// Write the held line out.
        fn traceRelease(self: *Self) void {
            if (self.trace_held == null) return;
            self.trace_held = null;
            if (self.trace_out) |w| w.writeAll(self.trace_buf[0..self.trace_len]) catch {};
        }

        /// A synchronous exception was just taken for the instruction at `pc`.
        /// The instruction counts as retired, and gets one trace line with the
        /// post-entry state -- pc at the faulting instruction, registers,
        /// sp, lr and xpsr as they are now, matching QEMU's -d cpu.
        /// Describe a failed access for the architecture, from the failing
        /// access's own translation (recorded by the address space): a
        /// fetch the MMU refused is a translation fault, whatever the lifter
        /// saw, and an LDRT's fault keeps its unprivileged translation.
        fn fault(self: *Self, kind: AccessKind, va: u64, pc: u64, err: AccessError) MemFault {
            if (self.space.last_fault) |f| if (f.kind == kind and f.va == va and (kind == .fetch or f.err == err)) {
                self.space.last_fault = null;
                return .{ .kind = kind, .va = va, .pa = f.pa, .pc = pc, .err = f.err };
            };
            // No record (a fault raised outside the access path): the VA
            // is all there is.
            return .{ .kind = kind, .va = va, .pa = if (self.space.mmu == null) va else null, .pc = pc, .err = err };
        }

        fn retireFault(self: *Self, pc: u64) void {
            self.env.retired += 1;
            self.traceRelease();
            if (self.trace_out) |w| self.arch.writeTrace(w, pc) catch {};
        }

        pub const RunError = interp.Error || TranslateError || Allocator.Error;

        /// Run until something stops the guest. `max_insns` bounds the total
        /// retired across this call; null means no bound.
        pub fn run(self: *Self, max_insns: ?u64) RunError!Stop {
            // Whatever stops the run sees exact state.
            defer self.settle();
            return self.runLoop(max_insns);
        }

        fn runLoop(self: *Self, max_insns: ?u64) RunError!Stop {
            self.env.helpers = self.arch.helpers();
            self.env.trap_unaligned = self.arch.trapUnalignedPtr();
            if (comptime @hasDecl(Arch, "exitRequestPtr")) self.env.exit_request = self.arch.exitRequestPtr();
            if (comptime @hasDecl(Arch, "monitorPtr")) self.env.monitor = self.arch.monitorPtr();
            self.env.budget = max_insns;
            self.env.on_retire = if (self.trace_out != null) .{ .ctx = self, .func = onRetire } else null;
            defer if (self.trace_out) |w| {
                self.traceRelease();
                w.flush() catch {};
            };

            // Bound on how many times a sleeping CPU may be woken and go back to
            // sleep without running a block, so a misbehaving timer cannot
            // spin the loop forever.
            var idle_wakes: u32 = 0;
            while (true) {
                // A plugin that read past the end of the fuzz input could not
                // report it through the C ABI; the latch catches it here.
                if (self.space.input.exhausted) return .input_exhausted;
                // One machine clock: instructions retired plus time skipped
                // while asleep. Everything -- SysTick, plugin icount, plugin
                // deadlines -- is measured against it.
                self.clock = self.env.retired + self.sleep_offset;
                if (self.timer) |t| t.service(t.ctx, self.clock);
                if (self.health) |h| if (h.func(h.ctx)) |m| return .{ .plugin_error = m };
                const pc_before = self.arch.pc();
                const before = self.arch.beforeBlock(self.space, self.clock, self.settler());
                // An exception taken between instructions belongs, in the
                // trace, to the line of the instruction before it.
                if (self.trace_held) |held| if (self.arch.pc() != pc_before) self.traceHold(held);
                if (before) |stop| {
                    self.settle();
                    if (stop == .reset_request) {
                        if (self.on_reset) |h| {
                            if (h.func(h.ctx, stop.reset_request)) |s| return s;
                            continue; // warm reset done; keep running
                        }
                    }
                    return stop;
                }

                if (self.arch.isSleeping()) {
                    // Skip the clock ahead to the soonest wake event -- the
                    // core's own SysTick or a plugin deadline, whichever is
                    // first -- then loop: the next beforeBlock ages SysTick by
                    // the skip and services timers at the new clock. If
                    // nothing can wake it, the run stops here.
                    var wake: ?u64 = self.arch.wakeDeadline(self.clock);
                    if (self.timer) |t| if (t.nextDeadline(t.ctx)) |d| {
                        wake = if (wake) |w| @min(w, d) else d;
                    };
                    const w = wake orelse return self.arch.sleepStop();
                    if (idle_wakes >= (1 << 20)) return self.arch.sleepStop();
                    if (w > self.clock) self.sleep_offset += w - self.clock;
                    idle_wakes += 1;
                    continue;
                }
                if (self.env.budget) |left| if (left == 0) return .max_insns;
                idle_wakes = 0; // the CPU is awake and about to run a block

                if (self.space.code_written) self.flush();

                if (self.on_pc) |h| {
                    self.settle();
                    h.func(h.ctx, self.arch.pc());
                }
                const pc = self.arch.pc();
                if (self.stop_requested or (self.stop_at != null and self.stop_at.? == pc)) {
                    self.stop_requested = false;
                    return .{ .requested = pc };
                }
                // An architecture with an MMU asks for the block cache to go
                // after TLB maintenance or a translation-register write
                // (optional: M-profile cores have no such hook).
                if (comptime @hasDecl(Arch, "takeTbFlush")) {
                    if (self.arch.takeTbFlush()) self.flush();
                }
                const tb = self.find(pc, self.arch.mode()) catch |e| {
                    switch (e) {
                        error.FetchFault => {
                            if (self.arch.onMemFault(self.fault(.fetch, pc, pc, error.Unmapped))) |s| return s;
                            self.retireFault(pc); // delivered as an exception
                            continue;
                        },
                        error.LifterError => return .{ .lifter_error = pc },
                        else => return e,
                    }
                };

                if (self.coverage) |c| c.visit(pc);
                if (self.on_block) |h| h.func(h.ctx, pc);
                self.stats.blocks_run += 1;

                // Every mid-block stop puts the CPU back at the start of the
                // instruction it stopped in, with that instruction's
                // `insn_start` state -- so a run resumed from here, or a
                // snapshot taken here, restarts it correctly.
                // The optimised form keeps the CPU state exact only where
                // the guest can stop (a guest access, a helper, the
                // instruction after one, an exit); tracing, taint and a
                // budget that ends inside the block need every boundary.
                const exact = self.env.taint != null or self.env.on_retire != null or
                    (if (self.env.budget) |left| left < tb.insns else false);
                // The last exit's epilogue is owed unless this is the
                // successor it was optimised for, run in the optimised form
                // (which reads only what the exit wrote).
                if (self.pending) |p| {
                    if (exact or p.tb.exit_succ[p.n] != tb) self.settle() else self.pending = null;
                }
                if (tb.runs < self.hot) {
                    tb.runs += 1;
                    if (tb.runs == self.hot and self.optimize) try self.optimizeTb(tb);
                }
                const use_opt = tb.opt != null and !exact;
                const block = if (use_opt) &tb.opt.? else &tb.raw;
                const result = if (use_opt and tb.fast != null and tb.fast.?.state == self.env.state.ptr)
                    try ir.fast.run(&tb.fast.?, block, &self.env)
                else
                    try interp.run(block, &self.env, self.scratch.items);
                switch (result) {
                    .exit_tb => {},
                    .goto_tb => |n| {
                        self.last_exit = .{ .direct = .{ .tb = tb, .slot = @intCast(n & 1) } };
                        if (use_opt and tb.epi[n & 1] != null) self.pending = .{ .tb = tb, .n = @intCast(n & 1) };
                    },
                    .lookup_and_goto_ptr => self.last_exit = .computed,
                    // An interrupt became pending mid-block: stop before the
                    // next instruction, so it is taken there (as QEMU does).
                    .interrupted => |at| self.arch.restoreState(at.pc, at.extra),
                    .budget => |at| {
                        self.arch.restoreState(at.pc, at.extra);
                        return .max_insns;
                    },
                    .helper_stop => |at| {
                        // A helper that redirected control -- delivered an
                        // exception, set PC to a handler -- leaves PC alone
                        // and the block just ends here, but the faulting
                        // instruction still gets its trace line.
                        if (self.arch.redirected()) {
                            self.retireFault(at.pc);
                            continue;
                        }
                        const why = self.arch.takeStop();
                        self.arch.restoreState(at.pc, at.extra);
                        return why orelse .{ .undefined_instruction = .{ .pc = at.pc, .insn = 0 } };
                    },
                    .mem_fault => |f| {
                        if (f.err == error.InputExhausted) return .input_exhausted;
                        if (f.err == error.PluginError) {
                            self.arch.restoreState(f.at.pc, f.at.extra);
                            if (self.health) |h| if (h.func(h.ctx)) |m| return .{ .plugin_error = m };
                            return .{ .plugin_error = "a peripheral script failed" };
                        }
                        // Put the CPU at the faulting instruction, then let the
                        // architecture deliver the fault as an exception or
                        // stop the run.
                        self.arch.restoreState(f.at.pc, f.at.extra);
                        if (self.arch.onMemFault(self.fault(f.kind, f.addr, f.at.pc, f.err))) |s| return s;
                        // delivered; the faulting instruction gets its line,
                        // then carry on into the handler
                        self.retireFault(f.at.pc);
                    },
                }

                // Infer models for any MMIO read sites this block discovered,
                // from the block's own IR.
                if (self.space.models) |m| {
                    if (m.pending.items.len != 0) inferPending(block, m);
                }
            }
        }
        /// Analyse the block that just ran for each newly discovered MMIO read
        /// site and record an inferred model, so later reads at that site fuzz
        /// only what the firmware uses.
        fn inferPending(block: *const ir.Block, m: *@import("mmio_model.zig").Registry) void {
            var i: usize = 0;
            while (i < m.pending.items.len) {
                const key = m.pending.items[i];
                if (key.pc >= block.pc and key.pc < block.pc_end) {
                    _ = m.pending.swapRemove(i);
                    if (findLoad(block, key.pc, key.addr)) |idx| {
                        var out: [8]u64 = undefined;
                        if (mmio_infer.inferSet(block, idx, &out)) |set| {
                            m.setInferred(key, .{ .set = set }) catch {};
                        } else if (mmio_infer.infer(block, idx)) |model| {
                            m.setInferred(key, model) catch {};
                        }
                    }
                } else i += 1;
            }
        }

        /// The index of the `guest_ld` at guest address `pc` in `block`, i.e.
        /// after `insn_start pc`, or null.
        fn findLoad(block: *const ir.Block, pc: u64, addr: u64) ?usize {
            _ = addr;
            var at_insn = false;
            for (block.insts.items, 0..) |inst, i| {
                switch (inst.op) {
                    .insn_start => at_insn = (inst.imm == pc),
                    .guest_ld => if (at_insn) return i,
                    else => {},
                }
            }
            return null;
        }
    };
}

// ---------------------------------------------------------------------------
// A toy architecture, to prove the interface without a real decoder.
//
// 16-bit little-endian instructions, high byte opcode, low byte operand:
//   01 nn   r0 += nn
//   02 nn   jump to nn*2 (ends the block)
//   03 nn   stop (helper)
//   04 nn   store r0 to [0x100 + nn]

const testing = std.testing;

const Toy = struct {
    state: extern struct { r0: u32 = 0, pc: u32 = 0, m: u32 = 0, f: u32 = 0 } = .{},
    stopped_at: ?u64 = null,
    pub const engine_state: []const [2]u32 = &.{ .{ 4, 4 }, .{ 8, 4 } };

    pub fn stateBytes(self: *Toy) []u8 {
        return std.mem.asBytes(&self.state);
    }
    pub fn pc(self: *Toy) u64 {
        return self.state.pc;
    }
    pub fn restoreState(self: *Toy, v: u64, extra: u64) void {
        _ = extra;
        self.state.pc = @intCast(v);
    }
    pub fn mode(self: *Toy) u64 {
        return self.state.m;
    }
    fn flipHelper(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        _ = args;
        const self: *Toy = @ptrCast(@alignCast(ctx.?));
        self.state.m ^= 1;
        return 0;
    }
    fn stopHelper(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
        const self: *Toy = @ptrCast(@alignCast(ctx.?));
        self.stopped_at = args[0];
        return interp.HelperError.Stop;
    }
    const helper_table = [_]interp.Helper{ stopHelper, flipHelper };
    pub fn helpers(self: *Toy) []const interp.Helper {
        _ = self;
        return &helper_table;
    }
    pub fn takeStop(self: *Toy) ?Stop {
        const at = self.stopped_at orelse return null;
        self.stopped_at = null;
        return .{ .halt = at };
    }
    pub fn redirected(self: *Toy) bool {
        _ = self;
        return false;
    }
    var toy_no_trap = false;
    pub fn trapUnalignedPtr(self: *Toy) *const bool {
        _ = self;
        return &toy_no_trap;
    }
    pub fn onMemFault(self: *Toy, f: MemFault) ?Stop {
        _ = self;
        if (f.kind == .fetch) return .{ .unmapped_fetch = f.pc };
        return .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
    }
    pub fn beforeBlock(self: *Toy, space: *AddressSpace, now: u64, settle: Settle) ?Stop {
        _ = self;
        _ = space;
        _ = now;
        _ = settle;
        return null;
    }
    pub fn isSleeping(self: *Toy) bool {
        _ = self;
        return false;
    }
    pub fn wakeDeadline(self: *Toy, now: u64) ?u64 {
        _ = self;
        _ = now;
        return null;
    }
    pub fn sleepStop(self: *Toy) Stop {
        _ = self;
        return .{ .halt = 0 };
    }
    pub fn writeTrace(self: *Toy, w: *std.Io.Writer, at: u64) !void {
        try w.print("pc={x} r0={x}\n", .{ at, self.state.r0 });
    }
    pub fn translate(self: *Toy, space: *AddressSpace, start: u64, m: u64, max: u32, b: *ir.Block) TranslateError!void {
        _ = self;
        const r0 = try b.addGlobal("r0", .i32, 0);
        const pcg = try b.addGlobal("pc", .i32, 4);
        const f = try b.addGlobal("f", .i32, 12);
        var at = start;
        var n: u32 = 0;
        while (n < max) : (n += 1) {
            const word = space.fetch(at, 2, .little) catch {
                if (n == 0) return TranslateError.FetchFault;
                break;
            };
            const opc: u8 = @truncate(word >> 8);
            const arg: u8 = @truncate(word);
            try b.insnStart(at, 0);
            at += 2;
            switch (opc) {
                // In mode 1 the add is doubled: a block is only valid in
                // the mode it was translated in.
                1 => try b.binop(.add, .i32, r0, r0, try b.constant(.i32, if (m == 1) @as(u64, arg) * 2 else arg)),
                2 => {
                    try b.movi(.i32, pcg, @as(u64, arg) * 2);
                    try b.emit(.{ .op = .goto_tb, .imm = 0 });
                    b.pc_end = at;
                    return;
                },
                // 06 nn: f = r0 & nn (a "flag"); 07: r0 += f.
                6 => try b.binop(.bit_and, .i32, f, r0, try b.constant(.i32, arg)),
                7 => try b.binop(.add, .i32, r0, r0, f),
                // 05: flip the mode, and end the block.
                5 => {
                    try b.callHelper(1, .i32, null, &.{}, .{});
                    try b.movi(.i32, pcg, at);
                    try b.exitTb(0);
                    b.pc_end = at;
                    return;
                },
                3 => try b.callHelper(0, .i32, null, &.{try b.constant(.i32, at - 2)}, .{}),
                4 => try b.guestStore(.i32, try b.constant(.i32, 0x100 + @as(u64, arg)), r0, .{ .size = .l }),
                else => try b.callHelper(0, .i32, null, &.{try b.constant(.i32, at - 2)}, .{}),
            }
        }
        try b.movi(.i32, pcg, at);
        try b.exitTb(0);
        b.pc_end = at;
    }
};

fn toyProgram(s: *AddressSpace, code: []const u16) !void {
    for (code, 0..) |w, i| {
        const bytes = [2]u8{ @truncate(w), @truncate(w >> 8) };
        try s.writeBytes(i * 2, &bytes);
    }
}

test "the engine runs blocks until a helper stops it" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // r0 += 3 ; r0 += 4 ; store r0 -> [0x100] ; stop
    try toyProgram(&s, &.{ 0x0103, 0x0104, 0x0400, 0x0300 });

    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    try testing.expectEqual(Stop{ .halt = 6 }, try e.run(null));
    try testing.expectEqual(7, toy.state.r0);
    try testing.expectEqual(7, try s.load(0x100, 4, .little));
    try testing.expectEqual(3, e.retired());
}

test "blocks are cached, and a loop is translated once" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // loop: r0 += 1 ; jump loop
    try toyProgram(&s, &.{ 0x0101, 0x0200 });

    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    try testing.expectEqual(Stop.max_insns, try e.run(101));
    // 101 instructions: 50 whole iterations and one more increment.
    try testing.expectEqual(51, toy.state.r0);
    try testing.expectEqual(2, toy.state.pc);
    try testing.expectEqual(1, e.stats.translations);
}

test "coverage and the block hook see every block entry" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // 0: jump 4 (addr 8) ; ... 8: r0 += 1 ; jump 0
    try toyProgram(&s, &.{ 0x0204, 0x0000, 0x0000, 0x0000, 0x0101, 0x0200 });

    var map: [1 << 10]u8 = @splat(0);
    var cov = Coverage.init(&map);
    const Count = struct {
        var n: u32 = 0;
        fn hook(ctx: ?*anyopaque, at: u64) void {
            _ = ctx;
            _ = at;
            n += 1;
        }
    };
    Count.n = 0;

    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.coverage = &cov;
    e.on_block = .{ .func = Count.hook };
    _ = try e.run(9);
    try testing.expectEqual(3, cov.edgesHit()); // start->0, 0->8, 8->0
    try testing.expect(Count.n >= 5);
}

test "running off the end of memory is an unmapped fetch" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x4);
    try toyProgram(&s, &.{ 0x0101, 0x0101 });

    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    try testing.expectEqual(Stop{ .unmapped_fetch = 4 }, try e.run(null));
    try testing.expectEqual(2, toy.state.r0);
}

test "a store over translated code flushes the cache" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    try toyProgram(&s, &.{ 0x0101, 0x0200 });

    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    _ = try e.run(4);
    try testing.expectEqual(2, toy.state.r0);

    // Patch the loop to add 5 instead of 1, as a guest writing its own code
    // would, then keep going.
    try s.store(0, 2, .little, 0x0105);
    toy.state.pc = 0;
    _ = try e.run(2);
    try testing.expectEqual(7, toy.state.r0);
    try testing.expectEqual(2, e.stats.translations);
}

test "the trace hook writes one line per retired instruction" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    try toyProgram(&s, &.{ 0x0101, 0x0102, 0x0300 });

    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.trace_out = &w;
    _ = try e.run(null);
    try testing.expectEqualStrings("pc=0 r0=1\npc=2 r0=3\n", w.buffered());
}

test "stop reasons describe themselves in the CLI's format" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try (Stop{ .undefined_instruction = .{ .pc = 0x100, .insn = 0xde00 } }).describe(&w);
    try testing.expectEqualStrings("undefined-instruction 0x0000de00 at pc=0x00000100", w.buffered());
    try testing.expect((Stop{ .unmapped_fetch = 0 }).isFault());
    try testing.expect(!(Stop{ .wfi = 0 }).isFault());
}

test "a chained exit follows the mode: a changed mode misses the chain" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // 0: r0 += 1 ; 2: flip mode (ends the block) ; 4: jump 0
    // The block at 0 alternates between mode 0 (+1) and mode 1 (+2); the
    // jump at 4 chains to whichever is current.
    try toyProgram(&s, &.{ 0x0101, 0x0500, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    _ = try e.run(3 * 10);
    // Ten passes: five in mode 0 (+1), five in mode 1 (+2).
    try testing.expectEqual(15, toy.state.r0);
    // Chained or not, the same result.
    var toy2 = Toy{};
    var e2 = Engine(Toy).init(testing.allocator, &toy2, &s);
    defer e2.deinit();
    e2.chain = false;
    _ = try e2.run(3 * 10);
    try testing.expectEqual(toy.state.r0, toy2.state.r0);
}

test "a flush drops the chains with the blocks" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // loop: r0 += 1 ; jump loop
    try toyProgram(&s, &.{ 0x0101, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    _ = try e.run(20);
    try testing.expectEqual(10, toy.state.r0);
    // Rewrite the loop to add 5, as a guest store over code would.
    try toyProgram(&s, &.{0x0105});
    e.flush();
    _ = try e.run(20);
    try testing.expectEqual(10 + 50, toy.state.r0);
}

test "an exit optimised against its successor: the epilogue runs whenever anyone else looks" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // A (0): r0 += 1 ; f = r0 & 1 ; jump B
    // B (6): f = r0 & 2 ; r0 += f ; jump A
    // B writes f before reading it, so A's exit need not write f -- unless
    // something other than B sees the state.
    try toyProgram(&s, &.{ 0x0101, 0x0601, 0x0203, 0x0602, 0x0700, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.hot = 2;
    // Warm up so both blocks are optimised with each other as successor,
    // then stop at B: A's exit epilogue must have run.
    _ = try e.run(60);
    var has_epi = false;
    var it = e.cache.valueIterator();
    while (it.next()) |tb| {
        if (tb.*.epi[0] != null) has_epi = true;
    }
    try testing.expect(has_epi);
    e.stop_at = 6;
    _ = try e.run(null);
    try testing.expectEqual(6, toy.state.pc);
    try testing.expectEqual(toy.state.r0 & 1, toy.state.f);
    // The same program without exit liveness, instruction for instruction.
    var toy2 = Toy{};
    var e2 = Engine(Toy).init(testing.allocator, &toy2, &s);
    defer e2.deinit();
    e2.exit_live = false;
    e2.hot = 2;
    _ = try e2.run(60);
    e2.stop_at = 6;
    _ = try e2.run(null);
    try testing.expectEqual(toy2.state, toy.state);
    // A budget ending in B (run in the exact form) sees exact state too.
    for ([_]u64{ 1, 2, 3, 4, 5 }) |n| {
        var ta = Toy{};
        var ea = Engine(Toy).init(testing.allocator, &ta, &s);
        defer ea.deinit();
        ea.hot = 2;
        var tb2 = Toy{};
        var eb = Engine(Toy).init(testing.allocator, &tb2, &s);
        defer eb.deinit();
        eb.exit_live = false;
        _ = try ea.run(60 + n);
        _ = try eb.run(60 + n);
        try testing.expectEqual(tb2.state, ta.state);
    }
}
