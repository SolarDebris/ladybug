//! The execution engine: find or translate a block, run it, repeat.
//!
//! Generic over the architecture, and that is the whole of the frontend
//! interface (checked at compile time by contract.zig, whose lists are the
//! authority; docs/frontends.md is the reference). An architecture is a
//! type in `src/arch/<name>/` that provides:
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
//!     fn takeTbFlush(self: *Arch) bool       drop every translated block;
//!                                             polled per block
//!     fn takeRemap(self: *Arch) u2           which halves of the address
//!                                             space (bit 0 low, bit 1 high)
//!                                             may now translate differently
//!                                             (TLB maintenance, TTBR/SCTLR
//!                                             writes): their blocks are
//!                                             checked again before they run;
//!                                             polled per block
//!     fn codeEpochs(self: *Arch) [2]u32      instead of takeRemap: the arch's
//!                                             own epoch per half, which it
//!                                             changes when that half's
//!                                             translation may have (and may
//!                                             change back, to a context
//!                                             whose translations nothing has
//!                                             touched since); polled per block
//!     fn quietBoundary(self: *Arch, now: u64) bool
//!                                             would beforeBlock at clock
//!                                             `now` only note the time? If
//!                                             so, note it and say so: machine
//!                                             code may then jump straight on
//!                                             into the next block (M12.P S4
//!                                             step 5; without it, never)
//!     fn codeHalf(va: u64) u1                which half a VA is in, for
//!                                             takeRemap and codeEpochs
//!                                             (default: all low)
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
//! The block cache, with its invalidation and the accounting of code the
//! guest writes, is tbcache.zig; joining hot chains of blocks into
//! superblock traces, and machine code going straight on from one block
//! into the next, chain.zig. Both are written as `Engine`'s methods.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../ir.zig");
const interp = ir.interp;
const space_mod = @import("space.zig");
const trace_mod = @import("trace.zig");
const AddressSpace = space_mod.AddressSpace;
const AccessKind = space_mod.AccessKind;
const AccessError = space_mod.AccessError;
const Coverage = @import("coverage.zig").Coverage;
const mmio_infer = @import("modelling/mmio_infer.zig");
const tbcache = @import("tbcache.zig");
const chain_mod = @import("chain.zig");
const contract = @import("contract.zig");
const mt_mod = @import("mt.zig");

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

/// Is `at` the first byte of the page after the one `va` is in, within an
/// access of at most 16 bytes from `va`: the half of a page-crossing access
/// (`AddressSpace.splitAccess`) that faulted. `page` is where the MMU
/// splits (`Mmu.granule`: 1 KiB for an MPU).
fn secondPage(va: u64, at: u64, page: u64) bool {
    return at > va and at - va < 16 and at & (page - 1) == 0 and (va & ~(page - 1)) +% page == at;
}

test "a page-crossing access's fault names the second page's first byte (PLAN.md M31 EX-6)" {
    const P = AddressSpace.PAGE;
    try std.testing.expect(secondPage(0xffff87286fff, 0xffff87287000, P));
    try std.testing.expect(secondPage(0x1ff9, 0x2000, P));
    try std.testing.expect(!secondPage(0x2000, 0x2000, P));
    try std.testing.expect(!secondPage(0x1000, 0x2000, P));
    try std.testing.expect(!secondPage(0x1ffe, 0x2001, P));
    // An MPU's 1 KiB pages (PLAN.md M33 FT-2).
    try std.testing.expect(!secondPage(0x3fe, 0x400, P));
    try std.testing.expect(secondPage(0x3fe, 0x400, 0x400));
    try std.testing.expect(secondPage(0xffe, 0x1000, 0x400));
}

/// Something outside the CPU that can stop a run: a peripheral script error.
pub const Health = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque) ?[]const u8,
    /// Nonzero exactly when `func` has a message (the length of it): what
    /// a chained boundary reads instead of calling `func` (PLAN.md M29
    /// SP-3). Null: call `func`.
    failed: ?*const usize = null,

    pub inline fn ok(h: Health) bool {
        if (h.failed) |p| return p.* == 0;
        return h.func(h.ctx) == null;
    }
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

/// What a run can fail with, whatever the architecture: every
/// `Engine(Arch).RunError` is this one set.
pub const RunErrorSet = interp.Error || TranslateError || Allocator.Error;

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

/// A block was translated: its guest address, how far it reaches and how
/// many guest instructions it holds.
pub const TranslateHook = struct {
    ctx: ?*anyopaque = null,
    func: *const fn (ctx: ?*anyopaque, pc: u64, pc_end: u64, insns: u64) void,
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
/// What a superblock trace calls at each block boundary inside it, so that
/// the machine clock a device reads is the one it would have seen had the
/// blocks run separately. The engine installs it on the architecture,
/// which calls it from the `clock_sync` helper.
pub const ClockHook = struct {
    ctx: *anyopaque,
    /// The clock at the instruction now running: what retired before it
    /// (a timer register read, a device on a machine with exact time).
    func: *const fn (ctx: *anyopaque) void,
    /// The clock at a block boundary a trace swallowed: the `clock_sync`
    /// helper's. The instruction before the boundary is still the one
    /// running there, and counts as it does once its block has ended.
    boundary: *const fn (ctx: *anyopaque) void,
    /// The engine's machine clock, which `func` brings up to date: for a
    /// core that reads the time to the instruction (an arch with
    /// `exactTime`).
    now: *const u64,
};

pub const TimerSource = struct {
    ctx: *anyopaque,
    service: *const fn (ctx: *anyopaque, now: u64) void,
    /// The soonest pending plugin deadline (absolute clock), or null.
    /// Walks every peripheral: for the WFI path, which is not hot.
    nextDeadline: *const fn (ctx: *anyopaque) ?u64,
    /// The clock value at or after which `service` has something to do,
    /// from the cached figure -- so this is a load, not a walk, and can be
    /// asked on every dispatch (`traceUsable`).
    dueBy: *const fn (ctx: *anyopaque) u64,
    /// Where `dueBy`'s figure is kept, to read it without the call (a
    /// chained boundary asks every time; PLAN.md M29 SP-3). Null: call it.
    due: ?*const u64 = null,

    pub inline fn dueNow(t: TimerSource) u64 {
        if (t.due) |p| return p.*;
        return t.dueBy(t.ctx);
    }
};

/// A translation's scratch (`Engine.txScratch`): the arena, and the block
/// a lifter writes into, on it.
pub const TxScratch = struct {
    arena: std.heap.ArenaAllocator,
    lift: ir.Block,
};

pub fn Engine(comptime Arch: type) type {
    comptime contract.checkCpu(Arch);
    return struct {
        const Self = @This();

        // The block cache (tbcache.zig) and superblock traces and chaining
        // (chain.zig): their types, and functions that are this type's
        // methods, written there. Pub, so that the three files can call
        // one another's.
        const Key = tbcache.Key;
        const TbRef = tbcache.TbRef;
        pub const Tb = tbcache.Tb;
        pub const Opt = tbcache.Opt;
        pub const Epi = tbcache.Epi;
        pub const WordBits = tbcache.WordBits;
        pub const Deferred = tbcache.Deferred;
        const jump_cache_size = tbcache.jump_cache_size;

        const cache_ops = tbcache.Ops(Self, Arch);
        pub const flush = cache_ops.flush;
        pub const evict = cache_ops.evict;
        pub const invalidateWritten = cache_ops.invalidateWritten;
        pub const dropDead = cache_ops.dropDead;
        pub const doomed = cache_ops.doomed;
        pub const newTb = cache_ops.newTb;
        pub const releaseTb = cache_ops.releaseTb;
        pub const indexTb = cache_ops.indexTb;
        pub const unindexTb = cache_ops.unindexTb;
        pub const clearIndex = cache_ops.clearIndex;
        pub const freeTb = cache_ops.freeTb;
        pub const freeDeferred = cache_ops.freeDeferred;
        pub const freeOpt = cache_ops.freeOpt;
        pub const freeEpis = cache_ops.freeEpis;
        pub const codeHalf = cache_ops.codeHalf;
        pub const current = cache_ops.current;
        pub const recheck = cache_ops.recheck;
        pub const remap = cache_ops.remap;
        pub const dropStale = cache_ops.dropStale;
        pub const lookup = cache_ops.lookup;
        pub const find = cache_ops.find;

        const chain_ops = chain_mod.Ops(Self, Arch);
        pub const traceUsable = chain_ops.traceUsable;
        pub const noteChain = chain_ops.noteChain;
        pub const joinTrace = chain_ops.joinTrace;
        pub const chainStep = chain_ops.chainStep;
        pub const linkTo = chain_ops.linkTo;
        pub const linkExit = chain_ops.linkExit;
        pub const unlinkTb = chain_ops.unlinkTb;

        pub const Resume = enum(u8) {
            fresh,
            /// Timers and `beforeBlock` done; the pc hooks and the stop-at
            /// check not.
            after_before,
            /// All of it done: go straight to the block.
            after_hooks,
        };

        /// Runs of a block before it is optimised (`hot`). Measured
        /// (M12.IR C5): 2, 8 and 32 are within noise on the long workloads;
        /// 8 is best or close on the short ones (t_vfp, CNC to its prompt,
        /// t_alu). 1 optimises every block before its first run, which is
        /// what a test of the optimised path wants.
        /// How the last block ended: through one of its two direct exits
        /// (with which block that was and which exit), through a computed
        /// one, or not yet.
        pub const Exited = union(enum) { none, direct: struct { tb: *Tb, slot: u1 }, computed };

        /// How many times the same instruction may fault in a row before
        /// the run is called a lockup. A handful is normal (an abort
        /// handler that returns to the faulting instruction after fixing
        /// a mapping); hundreds with nothing else running is a core going
        /// round the vector for ever.
        pub const fault_lockup = 256;

        pub const default_hot = 8;
        pub const default_defer_after = 32;

        gpa: Allocator,
        arch: *Arch,
        space: *AddressSpace,
        cache: std.AutoHashMapUnmanaged(Key, *Tb) = .empty,
        /// Blocks dropped, for reuse (`newTb`): never given back to the
        /// allocator while the engine lives, so a `TbRef` can always read
        /// a serial. `tb_count` blocks exist in all.
        tb_free: std.ArrayList(*Tb) = .empty,
        tb_count: usize = 0,
        tb_serial: u64 = 0,
        /// The page index: per code page (`AddressSpace.codeKey`), the
        /// cached blocks and traces fetched from it, and those whose pages
        /// were more than fit (`Tb.pages_unknown`), which every code write
        /// drops -- so a code write finds its blocks without a scan.
        page_tbs: std.AutoHashMapUnmanaged(u64, std.ArrayList(*Tb)) = .empty,
        unknown_tbs: std.ArrayList(*Tb) = .empty,
        jump_cache: [jump_cache_size]?*Tb = @splat(null),
        /// Per jump-cache slot, the link a computed exit takes into the
        /// block there (`chainStep`), made the first time and kept while
        /// that slot holds that block and the link stands -- so a
        /// computed exit need not read the block it goes on into. On the
        /// heap (80 KiB: the engine is copied by value in places), made as
        /// a run that may chain starts; without it a computed exit does
        /// not chain.
        jump_links: ?*[jump_cache_size]chain_mod.Link = null,
        /// How the last block ended, for the next lookup: its direct exit
        /// (to fill or follow `Tb.next`), or a computed branch.
        last_exit: Exited = .none,
        /// The block just run left by a lookup of its successor (QEMU's
        /// lookup_and_goto_ptr: a computed exit, or a direct one to
        /// another page than the block's): the page it started in, or
        /// `probe_any` for a computed exit. Read at the next boundary by
        /// a frontend with `lookup_probes_fetch` (PLAN.md M31 EX-6).
        lookup_probe: ?u64 = null,
        /// Chaining on (off: every block through the hash table).
        chain: bool = true,
        /// The fast memory path (`interp.Tlb`) for the compact form.
        fast_mem: bool = true,
        /// Where the next `run` picks up. A run that stopped on its budget
        /// or at a requested pc stopped after the between-blocks work
        /// (timers, pending exceptions, the pc hooks) for the next
        /// instruction was done, or in the middle of a block where there
        /// is none; the next run does not do it again, so a run in pieces
        /// -- a snapshot and a restore, a debugger's steps -- is the run in
        /// one. `fresh` does it all (a new start, a fuzzer's restore).
        resume_at: Resume = .fresh,
        /// Every block in the exact form (a debugger's watchpoints stop a
        /// run at the next instruction boundary).
        debug_exact: bool = false,
        /// Called after every instruction retires (M28 AN-2: the C API's
        /// timeline watching a register while it replays). Null: nobody.
        /// Like a trace, it makes every block exact.
        retire_observer: ?interp.RetireHook = null,
        /// Bumped whenever the `on_insn` hook or its pcs change, so each
        /// block works out again whether it holds one.
        hook_gen: u32 = 1,
        /// Optimise direct exits against their successors' live-in sets
        /// (M12.IR2 1a). Off: every exit writes every global.
        exit_live: bool = true,
        /// A block just left through an exit optimised against a successor
        /// without writing every global: the epilogue that writes the rest
        /// runs (`settle`) unless that successor is what runs next.
        pending: ?struct { tb: *Tb, epi: u32, n: u1 } = null,
        /// Optimise blocks (`ir.opt`). The optimised form runs whenever
        /// nothing needs every instruction boundary exact.
        optimize: bool = true,
        /// Run optimised blocks in the compact form (`ir.fast`).
        compact: bool = true,
        /// Join hot chains of blocks into superblock traces (M12.P S1):
        /// one block's IR concatenated with what it runs into, optimised
        /// as a unit. `emu --no-trace-opt` turns it off.
        trace_opt: bool = true,
        /// How many times a chain has to repeat before it is joined. A
        /// block that runs often but goes somewhere different each time is
        /// not a chain.
        trace_after: u8 = 8,
        /// The most guest instructions a trace may cover. A bound on the
        /// IR a join can build, and on how far past a stop the engine can
        /// be carried before it looks at the world again.
        trace_max_insns: u64 = 128,
        /// With exact time, the clock the trace now running ends at
        /// (`traceUsable` sets it as the loop takes a trace): a deadline
        /// armed inside the trace at or before it ends the trace at its
        /// next boundary (`boundaryClockCb`). 0 without exact time, where
        /// a deadline is acted on at the first boundary at or after it.
        trace_horizon: u64 = 0,
        /// The most traces to build: each is another block's worth of IR,
        /// its optimised form and its compact form.
        trace_max: u32 = 4096,
        traces_built: u32 = 0,
        /// Block runs before any trace is built. Joining a chain costs an
        /// optimisation and a compact compile of the joined block -- tens
        /// of microseconds -- so a run that is over in thirty thousand
        /// blocks should not pay for traces it will barely use. A run that
        /// goes on reaches this in its first percent.
        trace_warmup: u64 = 200_000,
        /// Invalidations of one code page before its blocks are marked
        /// hot-written (`Tb.hot_written`).
        smc_limit: u16 = 4,
        /// Run hot compact blocks as machine code (M12.P S4, `ir.jit`).
        /// `emu --no-jit` turns it off; a host it cannot generate code for
        /// never has it.
        jit_on: bool = ir.jit.supported,
        /// Runs in the compact form before a block is compiled to machine
        /// code (`--jit-after`).
        jit_after: u32 = 64,
        /// Address space reserved for machine code (`--jit-cache`), committed
        /// as it is used; when it fills, all of it is dropped at once.
        jit_cache_size: usize = 32 << 20,
        /// The code cache, made the first time a block is hot enough.
        jit: ?ir.jit.Cache = null,
        /// Direct chaining between machine-code blocks (`--no-jit-chain`).
        jit_chain: bool = true,
        /// A direct exit's jump patched straight into its target's machine
        /// code (PLAN.md M31 SP-5); without, every chained boundary goes
        /// through `chainStep`.
        jit_patch: bool = true,
        /// Moves on whenever a block is freed or loses its optimised form:
        /// the loop's test of whether the block it just left still is one
        /// to link from. (The links themselves are cut per target,
        /// `Tb.jmp_in`.)
        free_gen: u32 = 1,
        /// Chaining is allowed this run (`runLoop`): nothing that wants
        /// every block boundary is attached.
        chain_quiet: bool = false,
        /// How many times each code page has been invalidated by a write.
        smc_counts: std.AutoHashMapUnmanaged(u64, u16) = .empty,
        /// The most blocks one trace may join. A chain is extended while
        /// it keeps repeating; this is where it stops, so that a long
        /// chain does not rebuild itself dozens of times.
        trace_max_blocks: u8 = 8,
        hot: u8 = default_hot,
        /// Runs of a block before it is optimised again with deferred
        /// writes (`ir.defer`), whose planning costs a few times a plain
        /// optimisation: worth it for a block that keeps running, not for
        /// one that runs a few dozen times.
        defer_after: u8 = default_defer_after,
        /// What the optimiser does (`ir.opt.Options`).
        opt_options: ir.opt.Options = .{},
        /// `-d op` / `-d op_opt`: print each block as lifted and as
        /// optimised when it is translated.
        dump_out: ?*std.Io.Writer = null,
        dump: struct { op: bool = false, op_opt: bool = false } = .{},
        scratch: std.ArrayList(u64) = .empty,
        /// A translation's scratch (`TxScratch`), made at the first one.
        tx: ?*TxScratch = null,
        env: interp.Env,

        /// Edge coverage, if a fuzzer wants it.
        coverage: ?*Coverage = null,
        /// Called on entry to every block, before it runs.
        on_block: ?BlockHook = null,
        /// Called with the pc before the block is looked up, so it may change
        /// control flow (data injection setting the PC). The pc is re-read
        /// after it runs.
        on_pc: ?BlockHook = null,
        /// Called once for every block translated, with its guest address
        /// and how many instructions it holds: what coverage tools and
        /// disassembly-on-demand hang off.
        on_translate: ?TranslateHook = null,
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
        /// The binary trace (`trace.Recorder`): the same events as the text
        /// trace, and the state they render from.
        trace_rec: ?*trace_mod.Recorder = null,
        /// Flushed before each text trace write, when the text trace and
        /// the binary one's stderr capture (`trace.Tee`) share stderr.
        trace_sync: ?*std.Io.Writer = null,
        /// Plugin timers, if any.
        timer: ?TimerSource = null,
        /// Polled every block: a peripheral script error that must stop the
        /// run (its message), or null.
        health: ?Health = null,
        /// The machine's virtual clock: instructions retired plus time spent
        /// asleep. What plugins read through `icount`, and it only moves
        /// forward -- so a timer that fires during WFI reschedules from the
        /// right instant. `sleep_offset` is the accumulated sleep, less (on
        /// an arch with `exactTime`) the instructions that faulted, which
        /// QEMU's icount does not count either; clock arithmetic wraps.
        clock: u64 = 0,
        sleep_offset: u64 = 0,
        /// Counts the times blocks were freed (a flush, a stale block
        /// dropped): a block pointer held across a lookup is checked by it.
        drops: u64 = 0,
        /// When set, `run` stops with `.requested` at the next block that
        /// starts here, before running it. How a fuzzer reaches a snapshot
        /// point; block-granular, so it must be a block start (an address the
        /// guest branches to), which a function entry or a loop head is.
        stop_at: ?u64 = null,
        /// Set by `requestStop` (e.g. from a memory hook): `run` stops at the
        /// next block boundary, before running it.
        stop_requested: bool = false,
        /// A run bounded by time as well (a linked set's slice, PLAN.md M33
        /// FT-12; `Session.runUntil`): the machine clock the run may not
        /// pass. A sleeping core's skip ahead stops there, and the run
        /// returns `.max_insns` with the rest of the sleep left to the next
        /// run; the caller's budget is the instructions to it, and a skip
        /// that stays short of it takes its length off the budget. Each
        /// return keeps the trace's held line, which a solo run would have
        /// held across the cut (`Session.releaseTraces` writes it at the
        /// end). Null on every other run.
        time_limit: ?u64 = null,
        /// The longest block the frontend is asked for.
        max_block_insns: u32 = 64,
        /// One of several cores taking turns (PLAN.md M19, the session's
        /// `runSmp`): a core that sleeps or yields ends its turn rather
        /// than skipping the clock ahead, and `turn_over` says that is why
        /// the run returned.
        smp: bool = false,
        turn_over: bool = false,
        /// Which core this engine runs (several cores: its trace lines'
        /// `cpu=`).
        core_index: u8 = 0,
        /// One host thread per core (`"schedule": "threads"`, PLAN.md M32
        /// SP-6): the machine lock, held everywhere in the loop but while a
        /// block runs and taken by every helper call; and what a core that
        /// sleeps does instead of skipping its clock ahead (`mt_sleep`: wait
        /// on the host; a stop if nothing can ever wake any core). Null on
        /// every exact schedule.
        mt: ?*mt_mod.Shared = null,
        mt_sleep: ?MtSleep = null,
        /// Several cores: a timer armed in this turn came first, and the
        /// turn ends at the next boundary (QEMU's qemu_timer_notify_cb
        /// kicking the running vCPU).
        kicked: bool = false,
        /// Several cores, traced as QEMU's per-core dumps are paired (the
        /// ESP32's oracle): the line of a turn's last instruction stays held
        /// until the core next starts an instruction, and shows its state
        /// then -- an interrupt taken at the start of its next turn, a reset
        /// another core gave it -- in the order the lines are released.
        hold_trace: bool = false,
        /// The instruction whose fault was last delivered, and how many
        /// times in a row: see `retireFault`.
        last_fault_pc: u64 = std.math.maxInt(u64),
        faults_here: u32 = 0,
        /// `retired` just after that fault, to tell a fault loop (nothing
        /// in between) from a pager (a handler ran in between).
        last_fault_retired: u64 = 0,

        stats: struct { blocks_run: u64 = 0, translations: u64 = 0, flushes: u64 = 0, traces: u64 = 0, trace_runs: u64 = 0, invalidations: u64 = 0, remaps: u64 = 0, rechecks: u64 = 0, chained: u64 = 0, patched: u64 = 0, evictions: u64 = 0 } = .{},
        /// Per half of the address space, bumped when its translation may
        /// have changed (`takeRemap`); see `Tb.seen`.
        epochs: [2]u32 = .{ 0, 0 },
        /// Blocks cached before the whole cache is dropped. Translation
        /// changes no longer flush it, so this is what bounds it: code
        /// from processes long gone would otherwise stay forever.
        max_blocks: u32 = 1 << 16,

        pub const MtSleep = struct {
            ctx: *anyopaque,
            func: *const fn (ctx: *anyopaque, core: u8) ?Stop,
        };

        /// The core's helpers, each called under the machine lock
        /// (`mt_mod.lockedHelpers`): what a threaded run calls instead.
        const locked_helpers = if (@hasDecl(Arch, "helper_table"))
            mt_mod.lockedHelpers(interp.Helper, &Arch.helper_table)
        else
            [0]interp.Helper{};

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
            if (self.jump_links) |j| self.gpa.destroy(j);
            self.cache.deinit(self.gpa);
            self.clearIndex();
            self.page_tbs.deinit(self.gpa);
            self.unknown_tbs.deinit(self.gpa);
            for (self.tb_free.items) |tb| self.gpa.destroy(tb);
            self.tb_free.deinit(self.gpa);
            self.scratch.deinit(self.gpa);
            self.smc_counts.deinit(self.gpa);
            if (self.jit) |*j| j.deinit(self.gpa);
            if (self.tx) |t| {
                t.arena.deinit();
                self.gpa.destroy(t);
            }
            self.* = undefined;
        }

        /// The translation's scratch, emptied: an arena for what lifting
        /// and optimising make and drop again, so a translation costs a
        /// few allocations of what it keeps rather than one per list and
        /// bit set it ever grew (PLAN.md M30 SP-4).
        pub fn txScratch(self: *Self) Allocator.Error!*TxScratch {
            const t = self.tx orelse blk: {
                const t = try self.gpa.create(TxScratch);
                t.* = .{ .arena = .init(self.gpa), .lift = undefined };
                self.tx = t;
                break :blk t;
            };
            _ = t.arena.reset(.retain_capacity);
            t.lift = ir.Block.init(t.arena.allocator());
            return t;
        }

        /// Run epilogue `e` of `tb` (on the block's own temps, which must
        /// still hold what the block left) and store its writes, except the
        /// bytes `mask` covers: those the block that ran since wrote
        /// itself. Nothing in an epilogue can fail: no accesses, no calls,
        /// and the scratch is the size the block needed.
        fn applyEpilogue(self: *Self, tb: *Tb, e: *Epi, mask: ?*const ir.@"defer".StateBits) void {
            var temps: []const u64 = undefined;
            if (tb.fast) |*bf| {
                // Compiled the first time it runs: most epilogues never do.
                if (e.fast == null) e.fast = ir.fast.compileShared(self.gpa, &e.block, self.env.state, bf.frame) catch null;
                if (e.fast) |*f| {
                    _ = ir.fast.run(f, &e.block, &self.env) catch unreachable;
                } else {
                    _ = interp.run(&e.block, &self.env, bf.frame) catch unreachable;
                }
                temps = bf.frame;
            } else {
                _ = interp.run(&e.block, &self.env, tb.opt.?.scratch) catch unreachable;
                temps = tb.opt.?.scratch;
            }
            const state = self.env.state;
            for (e.writes) |w| {
                if (mask) |m| if (w.offset < m.bit_length and m.isSet(w.offset)) continue;
                const v = temps[w.temp.index()];
                for (0..w.size) |k| state[w.offset + k] = @truncate(v >> @intCast(8 * k));
            }
        }

        /// Is every byte the epilogue writes in `mask`?
        fn covered(e: *const Epi, mask: *const ir.@"defer".StateBits) bool {
            const words = mask.masks[0 .. (mask.bit_length + @bitSizeOf(usize) - 1) / @bitSizeOf(usize)];
            for (e.wwords) |w| {
                if (w.index >= words.len or w.bits & ~words[w.index] != 0) return false;
            }
            return true;
        }

        /// Discharge the pending exit epilogue: apply it, except what the
        /// block that ran since has written on every path (`mask`), or
        /// nothing if that covers it all. Null: apply it whole.
        fn discharge(self: *Self, mask: ?*const ir.@"defer".StateBits) void {
            const p = self.pending orelse return;
            self.pending = null;
            const e = &p.tb.opt.?.deferred.epis[p.epi];
            if (mask) |m| if (covered(e, m)) return;
            self.applyEpilogue(p.tb, e, mask);
        }

        /// Apply the pending exit epilogue whole: the CPU state is then
        /// exact. Called wherever something other than the exit's assumed
        /// successor is about to see the state -- an exception about to be
        /// taken (the architecture calls it from `beforeBlock`), a hook, a
        /// stop, a flush, a different successor, or a successor run in the
        /// exact form.
        pub fn settle(self: *Self) void {
            self.discharge(null);
        }

        /// A run of `tb`'s optimised block stopped at instruction `index`:
        /// discharge the predecessor's pending epilogue masked by what `tb`
        /// wrote by then, and run `tb`'s own epilogue for that stop. The
        /// state is then exact.
        fn stopped(self: *Self, tb: *Tb, index: u32) void {
            if (tb.opt == null) {
                self.settle();
                return;
            }
            // Nothing pending and no epilogues of its own: nothing to do.
            if (self.pending == null and !tb.opt.?.deferred.ready) return;
            const d = self.ensureStops(tb) orelse return;
            const si = d.stopAt(index) orelse {
                self.settle();
                return;
            };
            self.discharge(&d.stops[si].must);
            if (d.stop_epi[si]) |ei| self.applyEpilogue(tb, &d.epis[ei], null);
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
            // A patched jump between blocks reads only the deadline.
            self.env.chain_until = 0;
        }

        /// Instructions retired since the engine was created.
        pub fn retired(self: Self) u64 {
            return self.env.retired;
        }

        /// Start the instruction count, and the clock that follows it,
        /// over: what a power-on reset means to a machine driven from
        /// outside (the C API's `lb_reset`). Memory, the block cache and
        /// the hooks are untouched.
        pub fn resetCounters(self: *Self) void {
            self.env.retired = 0;
            self.clock = 0;
            self.sleep_offset = 0;
        }

        /// Optimise `tb` (see `Tb.runs`).
        /// Would optimising `tb` again, with deferred writes, change
        /// anything? (Its plain optimised form exists.)
        fn worthDeferring(self: *Self, tb: *Tb) Allocator.Error!bool {
            var el: [2]?*const ir.opt.StateBits = .{ null, null };
            if (self.exit_live) for (0..2) |n| {
                const s = tb.next[n].get() orelse continue;
                el[n] = try self.liveInOf(s);
            };
            return ir.@"defer".hasCandidates(self.gpa, &tb.raw, el);
        }

        /// `tb`'s live-in set (`ir.opt.liveIn` of its lifted block, plus
        /// what the engine reads between blocks), computed once.
        fn liveInOf(self: *Self, tb: *Tb) Allocator.Error!*const ir.opt.StateBits {
            if (tb.live_in == null) {
                const li = try self.gpa.create(ir.opt.StateBits);
                errdefer self.gpa.destroy(li);
                li.* = try ir.opt.liveIn(self.gpa, &tb.raw, self.env.state.len);
                // What the engine itself reads between blocks -- the pc
                // and the mode key (`Arch.engine_state`) -- is live at
                // every exit, whatever the successor reads.
                for (Arch.engine_state) |r| {
                    const lo = @min(r[0], li.bit_length);
                    const hi = @min(r[0] + r[1], li.bit_length);
                    li.setRangeValue(.{ .start = lo, .end = hi }, true);
                }
                tb.live_in = li;
            }
            return tb.live_in.?;
        }

        /// The hook that brings the machine clock up to the instruction
        /// now running: for the core (`setClockHook`), and for devices on
        /// a machine with exact time (`System.setClockSync`).
        pub fn clockHook(self: *Self) ClockHook {
            return .{ .ctx = self, .func = syncClockCb, .boundary = boundaryClockCb, .now = &self.clock };
        }

        /// The machine clock at the instruction now running: instructions
        /// retired before it plus the time skipped while asleep.
        fn syncClockCb(ctx: *anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.syncClockAt(0);
        }

        /// The machine clock at a block boundary: called from inside a
        /// trace at each boundary it swallowed, so a device read in the
        /// second block of a trace sees the clock it would have seen as
        /// its own block (the engine does exactly this once per block).
        /// The call sits where the head's exit was, before the tail's
        /// first `insn_start`: the head's last instruction is still the
        /// one running and not yet counted, which the exit of a block run
        /// on its own has done. Without that one, a device in a joined
        /// tail saw the clock an instruction early, and a run with warm
        /// traces differed from the same run traced or restored (PLAN.md
        /// M33 FT-12, the second proofreading, b).
        fn boundaryClockCb(ctx: *anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.syncClockAt(1);
            // A deadline the loop would act on at this boundary. The
            // engine does not enter a trace one falls inside
            // (`traceUsable`), but that is what is armed as the trace
            // begins: a device written in the trace may arm one since (a
            // model's `dev:schedule(dev:icount() + n)` from a write), and
            // the blocks one by one service it at the first boundary at
            // or after it -- with exact time, stop the block it falls
            // inside on its instruction (`deadlineInside`). So the trace
            // ends here, at the boundary, when one is due, or with exact
            // time falls inside what is left of the trace
            // (`trace_horizon`, the clock the trace ends at: the very
            // window `traceUsable` looked at, so a deadline it knew of
            // never ends the trace here -- a wider one did, and no trace
            // ran to its end near a deadline, which the chain out of a
            // trace's end is made from); the loop then does what it does
            // at any boundary, and takes the trace up again or not by the
            // same rule as ever. (A trace calls this at every boundary
            // after its first access or helper: `ir.trace.concat`.)
            //
            // The devices' deadlines only, one load and a compare (this
            // runs at every synced boundary of every trace). The core's
            // own timers are not asked: a guest's write that arms one
            // ends its block and so the trace (a system register's, the
            // CLINT's), and Cortex-M's SysTick is aged where a trace can
            // see it (`ageToClock`).
            const t = self.timer orelse return;
            if (t.dueNow() <= @max(self.clock, self.trace_horizon)) {
                if (self.env.exit_request) |p| p.* = true;
            }
        }

        fn syncClockAt(self: *Self, running: u64) void {
            self.clock = self.env.retired +% running +% self.sleep_offset;
            // Two things the loop checks at a block boundary and a trace
            // would otherwise swallow: code the guest has just written
            // (the rest of the trace may *be* that code), and a stop asked
            // for from a hook. Asking the interpreter to exit ends the
            // trace at the next instruction boundary, where the block
            // boundary was, and the loop then does what it always does.
            if (self.space.code_written or self.stop_requested) {
                if (self.env.exit_request) |p| p.* = true;
            }
        }

        /// Who must see a boundary (PLAN.md M32 ST-10): the one list of
        /// what attached to a run wants the engine at every instruction
        /// boundary, or at every block boundary, which `needsExact`,
        /// `traceUsable` and `chain_quiet` (`runLoop`) each read rather
        /// than keep a list of their own -- BUG-2 was one of three lists
        /// missing `on_pc`.
        ///
        /// Every instruction: tracing (and a retire observer, which
        /// `on_retire` carries), taint, comparison logging, the symbolic
        /// tracker (PLAN.md M33 FT-13), breakpoints,
        /// the debugger. An `on_insn` hook is per pc: `needsExact` asks
        /// whether it is in the block (`blockHasHook`), `chain_quiet`
        /// whether there is one at all (`watchers(true)`).
        ///
        /// Every block: coverage, which counts them; the block hook and the
        /// pc hook (a machine file's injections, the sanitizer, the shadow
        /// stack), which run at each; `stop_at`, tested at each.
        pub const Watch = struct { insns: bool, blocks: bool };

        pub fn watchers(self: *const Self, any_insn_hook: bool) Watch {
            return .{
                .insns = self.env.on_retire != null or self.env.taint != null or self.env.cmplog != null or self.env.sym != null or
                    self.env.breaks != null or self.debug_exact or (any_insn_hook and self.env.on_insn != null),
                .blocks = self.coverage != null or self.on_block != null or self.on_pc != null or self.stop_at != null,
            };
        }

        /// Does anything need every instruction boundary of this block
        /// exact? What watches every instruction (`watchers`), an
        /// instruction hook inside it, or a budget or (with exact time) a
        /// deadline that ends inside it.
        pub fn needsExact(self: *Self, tb: *Tb) bool {
            return self.watchers(false).insns or self.blockHasHook(tb) or
                (if (self.env.budget) |left| left < tb.insns else false) or
                self.deadlineInside(tb) != null;
        }

        /// With exact time (an arch whose `exactTime` says so), the retired
        /// count at which a deadline -- the core's own or a device's --
        /// falls inside `tb`: the block stops there, so the deadline is
        /// serviced on the instruction it falls on rather than at the
        /// block's end, as QEMU's icount mode does.
        fn deadlineInside(self: *Self, tb: *Tb) ?u64 {
            if (comptime !@hasDecl(Arch, "exactTime")) return null;
            if (!self.arch.exactTime()) return null;
            const now = self.env.retired +% self.sleep_offset;
            var d: u64 = std.math.maxInt(u64);
            if (comptime @hasDecl(Arch, "nextDue")) d = self.arch.nextDue();
            if (self.timer) |t| d = @min(d, t.dueNow());
            if (d <= now or d - now >= tb.insns) return null;
            return self.env.retired + (d - now);
        }

        /// Does `tb` hold an instruction an `on_insn` hook asked for? Only
        /// such a block needs the exact form; the rest keep the optimised
        /// one, so a hook on one function leaves the others at full speed.
        fn blockHasHook(self: *Self, tb: *Tb) bool {
            const h = self.env.on_insn orelse return false;
            if (tb.hook_gen == self.hook_gen) return tb.has_hook;
            tb.hook_gen = self.hook_gen;
            tb.has_hook = false;
            if (h.pcs == null) {
                tb.has_hook = true;
            } else for (tb.raw.insn_pcs.items) |pc| {
                if (h.wants(pc)) tb.has_hook = true;
            }
            return tb.has_hook;
        }

        /// Run a block's compact form: as machine code once it has run
        /// `jit_after` times this way (and is not on a page the guest keeps
        /// rewriting), else threaded. Either gives the same `Exit`.
        fn runCompact(self: *Self, tb: *Tb, block: *const ir.Block) interp.Error!interp.Exit {
            const f = &tb.fast.?;
            if (self.jit_on and !tb.hot_written) jit: {
                const jc = self.jitCache() orelse break :jit;
                if (jc.entry(f)) |e| {
                    // Chaining only from a clean start: an epilogue owed
                    // to this block's predecessor is discharged at its
                    // exit by the loop, which a chained jump would skip.
                    const chain = comptime @hasDecl(Arch, "quietBoundary");
                    // Nothing may take a patched jump until `chainStep`
                    // has let one through (`Env.chain_until`).
                    self.env.chain_until = 0;
                    if (chain and self.chain_quiet and self.pending == null) {
                        self.env.chain = chainStep;
                        self.env.chain_ctx = self;
                        self.env.chain_epochs = @as(u64, self.epochs[0]) | @as(u64, self.epochs[1]) << 32;
                        self.env.chain_clock = &self.clock;
                        if (comptime @hasDecl(Arch, "lastRetiredPtr")) self.env.chain_note = self.arch.lastRetiredPtr();
                    }
                    defer {
                        self.env.chain = null;
                        self.env.chain_until = 0;
                    }
                    return ir.jit.run(e, f, block, &self.env);
                }
                f.runs += 1;
                if (f.runs < self.jit_after) break :jit;
                f.runs = 0;
                jc.compile(self.gpa, f, block, @intFromPtr(tb)) catch break :jit;
                if (jc.entry(f)) |e| return ir.jit.run(e, f, block, &self.env);
            }
            return ir.fast.run(f, block, &self.env);
        }

        fn jitCache(self: *Self) ?*ir.jit.Cache {
            if (self.jit == null) self.jit = ir.jit.Cache.init(self.jit_cache_size) catch {
                self.jit_on = false;
                return null;
            };
            return &self.jit.?;
        }

        /// Drop a block's optimised form, before optimising it again.
        fn dropOpt(self: *Self, tb: *Tb) void {
            // Its own exit epilogue may be pending: apply it first.
            if (self.pending) |p| if (p.tb == tb) self.settle();
            if (self.last_exit == .direct and self.last_exit.direct.tb == tb) self.last_exit = .none;
            if (tb.opt) |o| {
                self.freeOpt(o);
                tb.opt = null;
            }
            if (tb.fast) |*f| f.deinit(self.gpa);
            tb.fast = null;
            self.unlinkTb(tb);
            self.free_gen +%= 1;
        }

        pub fn optimizeTb(self: *Self, tb: *Tb, deferral: bool) Allocator.Error!void {
            var opts = self.opt_options;
            opts.deferral = deferral;
            // The successors the direct exits have led to so far (the
            // chain): optimise each exit against that block's live-in.
            var el: [2]?*const ir.opt.StateBits = .{ null, null };
            var succ: [2]?*Tb = .{ null, null };
            var self_succ: [2]bool = .{ false, false };
            if (self.exit_live and deferral) for (0..2) |n| {
                const s = tb.next[n].get() orelse continue;
                el[n] = try self.liveInOf(s);
                succ[n] = s;
                self_succ[n] = s == tb;
            };
            // The passes' own lists and sets go with the arena; what is
            // kept is copied out of it.
            const tx = try self.txScratch();
            const ran = try ir.opt.optimizeExits(tx.arena.allocator(), &tb.raw, opts, el, self_succ, self.env.state.len);
            var o = try ran.dupe(self.gpa);
            errdefer o.deinit(self.gpa);
            // The optimiser's output is checked like the lifter's; a
            // failure is its bug (fatal in a safe build), and the raw block
            // keeps running.
            o.block.verify() catch {
                if (std.debug.runtime_safety) @panic("ir.opt produced a block that does not verify");
                o.deinit(self.gpa);
                return;
            };
            if (o.block.temps.items.len > self.scratch.items.len) try self.scratch.resize(self.gpa, o.block.temps.items.len);
            if (self.dump.op_opt) if (self.dump_out) |w| {
                ir.writeBlock(w, o.block) catch {};
                for (o.epis) |e| {
                    w.print("---- epilogue at {t}", .{e.key.kind}) catch {};
                    if (e.key.kind == .access or e.key.kind == .boundary) w.print(" {x:0>8}/{d}", .{ e.key.pc, e.key.ord }) catch {};
                    w.writeByte('\n') catch {};
                    for (e.insts) |inst| {
                        if (o.block.srcPc(inst)) |pc| w.print("{x:0>8}  ", .{pc}) catch {} else w.writeAll("          ") catch {};
                        ir.writeInst(w, o.block, inst) catch {};
                        w.writeByte('\n') catch {};
                    }
                    for (e.writes) |wr| w.print(" -> env+{x} ({d} bytes)\n", .{ wr.offset, wr.size }) catch {};
                }
            };
            // Move the block and the epilogues into an optimised form of
            // its own, and give it to the Tb only once nothing more can
            // fail (PLAN.md M32 BUG-7: the Tb held it, and its compact
            // form, when a later step failed and freed them).
            const ob = try self.gpa.create(Opt);
            ob.* = .{ .block = o.block, .deferred = .{ .epis = &.{}, .stops = o.stops, .stop_epi = &.{}, .stop_of = &.{} } };
            o.stops = &.{};
            o.block = ir.Block.init(self.gpa);
            var fast: ?ir.fast.Code = null;
            errdefer {
                if (fast) |*f| f.deinit(self.gpa);
                self.freeOpt(ob);
            }
            const d = &ob.deferred;
            const opt_block = &ob.block;
            if (self.compact) {
                fast = try ir.fast.compile(self.gpa, opt_block, self.env.state);
            } else {
                ob.scratch = try self.gpa.alloc(u64, opt_block.temps.items.len);
                @memset(ob.scratch, 0);
            }
            {
                const epis = try self.gpa.alloc(Epi, o.epis.len);
                var built: usize = 0;
                errdefer {
                    self.freeEpis(epis[0..built]);
                    self.gpa.free(epis);
                }
                for (o.epis, 0..) |*src_e, i| {
                    var eb = ir.Block.init(self.gpa);
                    errdefer eb.deinit();
                    // The temps are the optimised block's own table, aliased (a
                    // zero-capacity list frees nothing), not copied: an
                    // epilogue reads that block's temps by index.
                    eb.temps = .{ .items = opt_block.temps.items, .capacity = 0 };
                    try eb.insts.appendSlice(self.gpa, src_e.insts);
                    try eb.insts.append(self.gpa, .{ .op = .exit_tb, .imm = 0 });
                    eb.pc = opt_block.pc;
                    eb.pc_end = opt_block.pc_end;
                    // It reads temps the block wrote: not something verify
                    // would pass, and not something it needs to; marked so the
                    // interpreter keeps the scratch it runs on.
                    eb.verified = true;
                    var ww: std.ArrayList(WordBits) = .empty;
                    errdefer ww.deinit(self.gpa);
                    const nw = (src_e.wbits.bit_length + @bitSizeOf(usize) - 1) / @bitSizeOf(usize);
                    for (src_e.wbits.masks[0..nw], 0..) |m, wi| {
                        if (m != 0) try ww.append(self.gpa, .{ .index = wi, .bits = m });
                    }
                    const wwords = try ww.toOwnedSlice(self.gpa);
                    epis[i] = .{ .key = src_e.key, .block = eb, .writes = src_e.writes, .wbits = src_e.wbits, .wwords = wwords };
                    src_e.writes = &.{};
                    src_e.wbits = .{};
                    built += 1;
                }
                d.epis = epis;
            }
            if (d.epis.len != 0) {
                try self.buildStops(ob, opt_block);
                for (0..2) |n| {
                    if (d.exit_epi[n] != null) if (succ[n]) |t| {
                        ob.exit_succ[n] = TbRef.of(t);
                    };
                }
            }
            tb.fast = fast;
            tb.opt = ob;
            o.deinit(self.gpa);
        }

        /// Fill in the stop table of an optimised block: its own epilogues
        /// need it at once; a block without any needs it only when a
        /// predecessor's pending epilogue reaches one of its exits or stops
        /// (`ensureStops`).
        fn buildStops(self: *Self, ob: *Opt, opt_block: *const ir.Block) Allocator.Error!void {
            const d = &ob.deferred;
            // (The stops are the block's either way, freed with it.)
            if (d.stops.len == 0) d.stops = try ir.opt.stopsOf(self.gpa, opt_block, self.env.state.len);
            // Built aside, and filled in only whole: a failure leaves the
            // table not ready, to be built again (PLAN.md M32 BUG-7).
            const stop_of = try self.gpa.alloc(?u32, opt_block.insts.items.len);
            errdefer self.gpa.free(stop_of);
            @memset(stop_of, null);
            const stop_epi = try self.gpa.alloc(?u32, d.stops.len);
            errdefer self.gpa.free(stop_epi);
            var other_must: @TypeOf(d.other_must) = null;
            errdefer if (other_must) |*m| m.deinit(self.gpa);
            var exit_must = d.exit_must;
            var exit_epi = d.exit_epi;
            for (d.stops, 0..) |st, si| {
                stop_of[st.index] = @intCast(si);
                stop_epi[si] = null;
                for (d.epis, 0..) |e, ei| if (e.key.eql(st.key)) {
                    stop_epi[si] = @intCast(ei);
                };
                switch (st.key.kind) {
                    .exit0, .exit1 => {
                        const n: usize = if (st.key.kind == .exit0) 0 else 1;
                        exit_must[n] = &d.stops[si].must;
                        exit_epi[n] = stop_epi[si];
                    },
                    .exit_other => {
                        if (other_must) |*m| m.setIntersection(st.must) else other_must = try st.must.clone(self.gpa);
                    },
                    else => {},
                }
            }
            d.stop_of = stop_of;
            d.stop_epi = stop_epi;
            d.other_must = other_must;
            d.exit_must = exit_must;
            d.exit_epi = exit_epi;
            d.ready = true;
        }

        /// The stop table of `tb`'s optimised block, built on demand. On an
        /// allocation failure the pending epilogue is applied whole instead
        /// (exact, if slower), and null is returned.
        fn ensureStops(self: *Self, tb: *Tb) ?*const Deferred {
            const ob = tb.opt.?;
            if (!ob.deferred.ready) self.buildStops(ob, &ob.block) catch {
                self.settle();
                return null;
            };
            return &ob.deferred;
        }

        fn onRetire(ctx: ?*anyopaque, pc: u64, extra: u32) void {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            self.traceRelease();
            if (self.trace_rec) |r| r.insn(pc, extra, self.env.state);
            self.traceHold(pc);
            if (self.retire_observer) |h| h.func(h.ctx, pc, extra);
        }

        fn tracing(self: *const Self) bool {
            return self.trace_out != null or self.trace_rec != null;
        }

        /// Render the line for `pc` from the current state, held back.
        fn traceHold(self: *Self, pc: u64) void {
            if (self.trace_out == null) {
                self.trace_held = pc;
                return;
            }
            var fw = std.Io.Writer.fixed(&self.trace_buf);
            if (self.arch.writeTrace(&fw, pc)) {
                // One of several cores: the line says whose it is.
                if (self.smp) {
                    const n = fw.buffered().len;
                    if (n > 0 and self.trace_buf[n - 1] == '\n') fw.end = n - 1;
                    fw.print(" cpu={d}\n", .{self.core_index}) catch {};
                }
                self.trace_len = fw.buffered().len;
                self.trace_held = pc;
            } else |_| {
                // Longer than the buffer: write it now, unheld.
                if (self.trace_sync) |t| t.flush() catch {};
                if (self.trace_out) |w| self.traceLine(w, pc);
                self.trace_held = null;
            }
        }

        /// Write `pc`'s line straight out (with ` cpu=N` on one of several
        /// cores).
        fn traceLine(self: *Self, w: *std.Io.Writer, pc: u64) void {
            if (!self.smp) {
                self.arch.writeTrace(w, pc) catch {};
                return;
            }
            var a: std.Io.Writer.Allocating = .init(self.gpa);
            defer a.deinit();
            self.arch.writeTrace(&a.writer, pc) catch return;
            const t = a.written();
            const body = if (t.len > 0 and t[t.len - 1] == '\n') t[0 .. t.len - 1] else t;
            w.print("{s} cpu={d}\n", .{ body, self.core_index }) catch {};
        }

        /// The line held back, out (`hold_trace`: at the end of a run).
        pub fn releaseHeldTrace(self: *Self) void {
            const held = self.trace_held != null;
            self.traceRelease();
            if (held) if (self.trace_rec) |r| r.release();
            if (self.trace_out) |w| w.flush() catch {};
        }

        /// The pc of the line held back, if one is (a linked set's snapshot
        /// records it: PLAN.md M33 FT-12, src/core/linksnap.zig).
        pub fn heldTrace(self: *const Self) ?u64 {
            return self.trace_held;
        }

        /// Hold `pc`'s line again, rendered from the state now: a restored
        /// run's first line is the one the saved run held at the cut, and
        /// an exception taken before the next instruction still redoes
        /// it, as in the run that was not cut. Null: hold nothing.
        pub fn reholdTrace(self: *Self, pc: ?u64) void {
            self.trace_held = null;
            if (pc) |p| if (self.tracing()) self.traceHold(p);
        }

        /// Forget the line held back, unwritten: a run that ends by saving
        /// itself leaves it to the run that restores it.
        pub fn dropHeldTrace(self: *Self) void {
            self.trace_held = null;
        }

        /// Write the held line out.
        fn traceRelease(self: *Self) void {
            if (self.trace_held == null) return;
            self.trace_held = null;
            if (self.trace_sync) |t| t.flush() catch {};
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
            if (self.space.last_fault) |f| if (f.kind == kind and (f.va == va or secondPage(va, f.va, if (self.space.mmu) |m| m.granule else AddressSpace.PAGE)) and (kind == .fetch or f.err == err)) {
                self.space.last_fault = null;
                // An access across a page whose second page faulted names
                // that page's first byte, as QEMU's softmmu does (mmu_lookup
                // fills the second page's TLB entry at its start): the
                // fault address register gets it (PLAN.md M31 EX-6).
                return .{ .kind = kind, .va = f.va, .pa = f.pa, .pc = pc, .err = f.err };
            };
            // No record (a fault raised outside the access path): the VA
            // is all there is.
            return .{ .kind = kind, .va = va, .pa = if (self.space.identityMapped()) va else null, .pc = pc, .err = err };
        }

        /// An instruction that faulted and had its fault delivered as an
        /// exception: it retires (the architecture took the exception
        /// instead of the instruction), and the trace gets its line.
        ///
        /// Returns a stop when the run must end here: the budget is spent,
        /// or the same instruction has faulted so many times in a row that
        /// nothing can make progress -- a fault on the vector fetch
        /// delivers another exception, which faults on the same vector,
        /// which is what a real core calls a lockup. Without this a guest
        /// in that state ignores `--max-insns` entirely, because no block
        /// ever runs and the interpreter is where the budget is counted.
        ///
        /// `charge` says whether this instruction still owes the budget;
        /// `timed`, that with exact time it takes its time all the same.
        /// An instruction that *started* -- one whose access or helper
        /// faulted -- already paid at its `insn_start`; one whose fetch
        /// faulted never reached the interpreter, so the budget has to be
        /// charged here or a guest faulting on every fetch would run for
        /// ever under `--max-insns`.
        /// `counted`: the fault is an instruction of the count (and the
        /// budget) and has its trace line; a fetch that never ran is not,
        /// on an arch whose traces (QEMU's) leave it out.
        /// The fetch of the block at `pc` faulted (`space.last_fault` says
        /// how): deliver it, and the stop that follows, if any.
        fn fetchFaulted(self: *Self, pc: u64) ?Stop {
            // Which halfword failed, and why: a Thumb-2 instruction can
            // straddle into another page, and then the faulting address is
            // not the instruction's own. The fault registers want the
            // address that failed; the exception return address is still
            // the instruction.
            const rec = self.space.last_fault;
            const va = if (rec) |f| (if (f.kind == .fetch) f.va else pc) else pc;
            const err = if (rec) |f| (if (f.kind == .fetch) f.err else error.Unmapped) else error.Unmapped;
            if (self.arch.onMemFault(self.fault(.fetch, va, pc, err))) |s| return s;
            // The fetch faulted: no `insn_start` ran, so this one still owes
            // the budget. Its trace line holds the state the fault left --
            // unless the arch counts, as QEMU does for it, no instruction
            // for a fetch that never ran (RISC-V: the trap changes no
            // register a line shows, and icount leaves it out).
            // (An arch may decide per fault: MIPS counts the misaligned
            // pc QEMU translates into an exception, not the TLB's.)
            const counted = if (comptime @hasDecl(Arch, "fetchFaultCounted"))
                self.arch.fetchFaultCounted(err)
            else
                comptime !@hasDecl(Arch, "fetch_fault_uncounted");
            // Uncounted, the fault's state belongs to the line of the
            // instruction before (QEMU's: x86's CALL into an NX page shows
            // the #PF taken), as an exception taken between blocks does.
            if (!counted) if (self.trace_held) |held| {
                if (self.trace_rec) |r| r.rehold(self.env.state);
                self.traceHold(held);
            };
            return self.retireFault(pc, true, false, counted);
        }

        /// `lookup_probe`'s value for a computed exit: any pc is looked up.
        const probe_any: u64 = 1;

        /// QEMU's helper_lookup_tb_ptr at the end of a block that left
        /// through it (`lookup_probe`: the page the block started in, or
        /// `probe_any`): the next pc translated for a fetch, a fault there
        /// taken now. A direct exit within the block's page is goto_tb on
        /// QEMU (translator_use_goto_tb): no lookup.
        fn probeLookup(self: *Self, from: u64) ?Stop {
            const pc = self.arch.pc();
            if (from != probe_any and pc & ~(AddressSpace.PAGE - 1) == from) return null;
            _ = self.space.translate(.fetch, pc, false) catch |e| {
                self.space.last_fault = .{ .kind = .fetch, .va = pc, .pa = null, .err = e };
                self.last_exit = .none;
                return self.fetchFaulted(pc);
            };
            return null;
        }

        fn retireFault(self: *Self, pc: u64, charge: bool, timed: bool, counted: bool) ?Stop {
            if (counted) self.env.retired += 1;
            // The faulting instruction has its trace line, but with exact
            // time it takes none: QEMU's icount counts only instructions
            // that complete -- except those whose exception QEMU raises
            // without rewinding (`timed`).
            if (comptime @hasDecl(Arch, "exactTime")) {
                if (counted and self.arch.exactTime() and !timed) self.sleep_offset -%= 1;
            }
            self.traceRelease();
            if (counted) {
                if (self.trace_rec) |r| r.faultInsn(pc, self.env.state);
                if (self.trace_sync) |t| t.flush() catch {};
                if (self.trace_out) |w| self.traceLine(w, pc);
            }
            // "In a row" means nothing retired in between: the previous
            // fault was at this pc, and the instruction count has not
            // moved since except by that fault. A demand pager whose
            // handler maps the page and returns to retry the load faults
            // at one pc hundreds of times, but runs its handler between
            // each -- that is progress, and it must not be stopped.
            const consecutive = pc == self.last_fault_pc and self.env.retired == self.last_fault_retired + @intFromBool(counted);
            if (consecutive) {
                self.faults_here +|= 1;
                if (self.faults_here >= fault_lockup) return .{ .lockup = pc };
            } else {
                self.last_fault_pc = pc;
                self.faults_here = 1;
            }
            self.last_fault_retired = self.env.retired;
            if (charge and counted) {
                if (self.env.budget) |*left| {
                    if (left.* <= 1) {
                        left.* = 0;
                        return .max_insns;
                    }
                    left.* -= 1;
                }
            } else if (self.env.budget) |left| {
                if (left == 0) return .max_insns;
            }
            return null;
        }

        pub const RunError = RunErrorSet;

        /// Run until something stops the guest. `max_insns` bounds the total
        /// retired across this call; null means no bound.
        pub fn run(self: *Self, max_insns: ?u64) RunError!Stop {
            // Whatever stops the run sees exact state.
            defer self.settle();
            return self.runLoop(max_insns);
        }

        fn runLoop(self: *Self, max_insns: ?u64) RunError!Stop {
            self.env.helpers = self.arch.helpers();
            self.env.parallel = self.mt != null;
            if (self.mt != null and comptime @hasDecl(Arch, "helper_table")) self.env.helpers = &locked_helpers;
            self.env.trap_unaligned = self.arch.trapUnalignedPtr();
            if (comptime @hasDecl(Arch, "exitRequestPtr")) self.env.exit_request = self.arch.exitRequestPtr();
            // A trace calls this where a block boundary used to be.
            if (comptime @hasDecl(Arch, "setClockHook")) self.arch.setClockHook(self.clockHook());
            if (comptime @hasDecl(Arch, "monitorPtr")) self.env.monitor = self.arch.monitorPtr();
            self.env.tlb = if (self.fast_mem) self.space.tlbPtr() else null;
            self.env.budget = max_insns;
            self.env.break_armed = false;
            self.last_exit = .none;
            self.env.on_retire = if (self.tracing()) .{ .ctx = self, .func = onRetire } else self.retire_observer;
            // Direct chaining skips the loop between blocks: only when
            // nothing attached wants to see each boundary or instruction
            // (`watchers`, which `needsExact` and `traceUsable` read per
            // block) -- nor the MMIO models, whose sites the loop infers
            // after each block from the block that ran (a trace is one).
            const watch = self.watchers(true);
            self.chain_quiet = self.jit_chain and self.chain and !watch.insns and !watch.blocks and
                self.space.hubOf().models == null;
            if (self.chain_quiet and self.jump_links == null) {
                if (self.gpa.create([jump_cache_size]chain_mod.Link)) |j| {
                    j.* = @splat(.{});
                    self.jump_links = j;
                } else |_| {}
            }
            defer if (self.tracing()) {
                if (!self.hold_trace and self.time_limit == null) {
                    const held = self.trace_held != null;
                    self.traceRelease();
                    if (held) if (self.trace_rec) |r| r.release();
                }
                if (self.trace_out) |w| w.flush() catch {};
            };

            // Bound on how many times a sleeping CPU may be woken and go back to
            // sleep without running a block, so a misbehaving timer cannot
            // spin the loop forever.
            var idle_wakes: u32 = 0;
            self.turn_over = false;
            var first_iter = true;
            while (true) {
                // One host thread per core: the machine lock for the whole
                // boundary; what the other threads asked of this core; its
                // clock caught up with the machine's, or the machine's moved
                // on to it (PLAN.md M32 SP-6).
                if (self.mt) |m| {
                    m.lock();
                    self.space.mtService();
                    self.sleep_offset +%= m.syncClock(self.env.retired +% self.sleep_offset);
                }
                defer if (self.mt) |m| m.unlock();
                if (self.mt) |m| if (m.stopping.load(.acquire)) return .max_insns;
                // Instructions the frontend's model of QEMU counts without
                // running them (a RISC-V WFI's TB tail): their time.
                if (comptime @hasDecl(Arch, "takeExtraTicks")) self.sleep_offset +%= self.arch.takeExtraTicks();
                // A plugin that read past the end of the fuzz input could not
                // report it through the C ABI; the latch catches it here.
                if (self.space.hubOf().input.exhausted) return .input_exhausted;
                // The block left through a lookup of its successor: QEMU's
                // helper_lookup_tb_ptr translates the next pc for its fetch
                // with a fault (get_page_addr_code), so a Prefetch Abort
                // there is taken at the end of this block -- before the
                // interrupts are looked at, and before a turn that ran out
                // of budget or was kicked ends (PLAN.md M31 EX-6).
                if (comptime @hasDecl(Arch, "lookup_probes_fetch")) if (self.lookup_probe) |from| {
                    self.lookup_probe = null;
                    if (self.probeLookup(from)) |stop| return stop;
                };
                // WFE or YIELD on one of several cores: its turn is over
                // (QEMU's EXCP_YIELD in a round-robin, non-parallel TB).
                if (comptime @hasDecl(Arch, "takeYield")) {
                    if (self.smp and self.arch.takeYield()) {
                        self.turn_over = true;
                        return .max_insns;
                    }
                }
                if (self.kicked) {
                    self.kicked = false;
                    self.turn_over = true;
                    return .max_insns;
                }
                // One of several cores whose turn's budget ran out after a
                // block: QEMU's cpu_exec has returned, and what is due now (a
                // timer, an interrupt) is looked at as the core next runs --
                // QEMU fires the timers at the top of rr's loop or as the next
                // core is prepared, whose budget sees the deadline still
                // there (PLAN.md M29 EX-1).
                if (self.smp and !first_iter and self.resume_at == .fresh) if (self.env.budget) |left| if (left == 0) return .max_insns;
                first_iter = false;
                // One machine clock: instructions retired plus time skipped
                // while asleep. Everything -- SysTick, plugin icount, plugin
                // deadlines -- is measured against it.
                const resume_at = self.resume_at;
                self.resume_at = .fresh;
                // One machine clock per block: a run resumed in the middle
                // of one (`after_hooks`) keeps the clock that block began
                // with, or a device read in the rest of it would see time
                // the uninterrupted run did not.
                if (resume_at != .after_hooks) self.clock = self.env.retired +% self.sleep_offset;
                // A run bounded by time that has reached its limit ends
                // before the timers due there fire or an interrupt is
                // taken: they are the next run's first work, after what
                // the caller puts in at the limit (a linked set's arrivals
                // at its boundary, which a deadline due on that tick must
                // see; PLAN.md M33 FT-12). The uncut run does the same
                // work at the same clock.
                if (resume_at == .fresh) if (self.time_limit) |lim| if (self.clock >= lim) return .max_insns;
                if (resume_at == .fresh) {
                    if (self.timer) |t| t.service(t.ctx, self.clock);
                    if (self.health) |h| if (h.func(h.ctx)) |m| return .{ .plugin_error = m };
                    const pc_before = self.arch.pc();
                    const before = self.arch.beforeBlock(self.space, self.clock, self.settler());
                    // Time the boundary itself took (an A-profile PC
                    // alignment fault: QEMU's icount has its block).
                    if (comptime @hasDecl(Arch, "takeExtraTicks")) {
                        const k = self.arch.takeExtraTicks();
                        self.sleep_offset +%= k;
                        self.clock +%= k;
                    }
                    // An exception taken at this boundary means the block
                    // did not run into its successor: the pc is a
                    // handler's. Counting that as a chain would join a
                    // block to a handler and later run the handler inline,
                    // with no stacking and no exception return.
                    if (self.arch.pc() != pc_before) self.last_exit = .none;
                    // An exception taken between instructions belongs, in the
                    // trace, to the line of the instruction before it.
                    if (self.trace_held) |held| if (self.arch.pc() != pc_before or self.hold_trace) {
                        if (self.trace_rec) |r| r.rehold(self.env.state);
                        self.traceHold(held);
                    };
                    if (before) |stop| {
                        self.settle();
                        if (stop == .reset_request) {
                            if (self.on_reset) |h| {
                                if (h.func(h.ctx, stop.reset_request)) |s| return s;
                                // A warm reset belongs, in the trace, to
                                // the line of the instruction that asked
                                // for it -- as an exception entry does --
                                // so that line shows the state a stop
                                // here (a snapshot, a budget, `goto N`)
                                // would see.
                                if (self.trace_held) |held| {
                                    if (self.trace_rec) |r| r.rehold(self.env.state);
                                    self.traceHold(held);
                                }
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
                        // A stop asked for by a device while the core
                        // sleeps (the end of a console input log) is taken
                        // here, or it would wait for a wakeup.
                        if (self.stop_requested) {
                            self.stop_requested = false;
                            return .{ .requested = self.arch.pc() };
                        }
                        // On its own host thread: it waits there, the
                        // clock moving on with the other cores.
                        if (self.mt_sleep) |h| {
                            if (h.func(h.ctx, self.core_index)) |stop| return stop;
                            continue;
                        }
                        // One of several cores: asleep, its turn is over;
                        // the scheduler moves the clock.
                        if (self.smp) {
                            self.turn_over = true;
                            return self.arch.sleepStop();
                        }
                        var wake: ?u64 = self.arch.wakeDeadline(self.clock);
                        if (self.timer) |t| if (t.nextDeadline(t.ctx)) |d| {
                            wake = if (wake) |w| @min(w, d) else d;
                        };
                        const w = wake orelse return self.arch.sleepStop();
                        // A guest waiting for console input that may yet
                        // come (live, or later in a replayed log) is not a
                        // timer spinning: it may sleep as long as it likes.
                        if (idle_wakes >= (1 << 20)) {
                            if (!self.space.hubOf().console_in.awaiting()) return self.arch.sleepStop();
                            idle_wakes = 0;
                        }
                        // A run bounded by time: a skip past the limit
                        // goes to it and the run ends there, the rest of
                        // the sleep the next run's; one short of it uses
                        // up its length of the budget (`time_limit`).
                        if (self.time_limit) |lim| {
                            if (w > lim) {
                                if (lim > self.clock) self.sleep_offset +%= lim - self.clock;
                                return .max_insns;
                            }
                            if (w > self.clock) if (self.env.budget) |*b| {
                                b.* -|= w - self.clock;
                            };
                        }
                        if (w > self.clock) self.sleep_offset +%= w - self.clock;
                        idle_wakes += 1;
                        continue;
                    }
                }
                if (self.env.budget) |left| if (left == 0) {
                    self.resume_at = if (resume_at == .after_hooks) .after_hooks else .after_before;
                    return .max_insns;
                };
                idle_wakes = 0; // the CPU is awake and about to run a block
                // An instruction's time with no instruction run (Xtensa's
                // yield under QEMU's -icount, after a CCOMPARE or CCOUNT
                // write): the machine clock moves on by one, and with several
                // cores the turn is over (EXCP_YIELD ends the vCPU's).
                if (comptime @hasDecl(Arch, "takeYieldTick")) {
                    if (self.arch.takeYieldTick()) {
                        self.sleep_offset +%= 1;
                        // The held line (the writing instruction's) waits
                        // for the core's next block, as in the fork's traces.
                        if (self.smp) {
                            self.turn_over = true;
                            return .max_insns;
                        }
                        continue;
                    }
                }

                if (self.space.code_written) try self.invalidateWritten();

                if (resume_at != .after_hooks) {
                    if (self.on_pc) |h| {
                        self.settle();
                        h.func(h.ctx, self.arch.pc());
                    }
                }
                const pc = self.arch.pc();
                if (self.stop_requested or (resume_at != .after_hooks and self.stop_at != null and self.stop_at.? == pc)) {
                    self.stop_requested = false;
                    self.resume_at = .after_hooks;
                    return .{ .requested = pc };
                }
                // An architecture with an MMU asks for the block cache to go
                // after TLB maintenance or a translation-register write
                // (optional: M-profile cores have no such hook).
                if (comptime @hasDecl(Arch, "takeTbFlush")) {
                    if (self.arch.takeTbFlush()) self.flush();
                }
                if (comptime @hasDecl(Arch, "takeRemap")) {
                    if (comptime @hasDecl(Arch, "codeEpochs")) @compileError("an arch has takeRemap or codeEpochs, not both");
                    const halves = self.arch.takeRemap();
                    if (halves != 0) self.remap(halves);
                }
                if (comptime @hasDecl(Arch, "codeEpochs")) {
                    const ep = self.arch.codeEpochs();
                    if (ep[0] != self.epochs[0] or ep[1] != self.epochs[1]) {
                        self.epochs = ep;
                        self.last_exit = .none;
                        self.stats.remaps += 1;
                    }
                }
                // Where the last block exited, before `find` consumes it:
                // what a trace is formed from. Cleared above wherever
                // something other than the exit itself decided the pc.
                var came_from = self.last_exit;
                const gen_before = self.free_gen;
                const found = self.find(pc, self.arch.mode()) catch |e| {
                    switch (e) {
                        error.FetchFault => {
                            if (self.fetchFaulted(pc)) |stop| return stop;
                            continue;
                        },
                        error.LifterError => return .{ .lifter_error = pc },
                        else => return e,
                    }
                };
                // A lookup that dropped blocks (a stale one, or the whole
                // cache at its cap) may have dropped the one just left.
                if (self.free_gen != gen_before) came_from = .none;

                // A chain that keeps repeating is worth joining into one
                // block (M12.P S1). Counted on the predecessor, which is
                // where the join will hang.
                // Two compares rather than a call for every dispatch: a
                // chain is only worth looking at once both ends are hot
                // and the run is long enough to repay a join.
                if (self.trace_opt and found.runs >= self.hot and self.stats.blocks_run >= self.trace_warmup) {
                    self.noteChain(came_from, found) catch {};
                    // A join that replaced a trace freed it, and the exit
                    // that led here may have been the old trace's own (a
                    // trace looping to its head): not to be linked from
                    // (PLAN.md M29 CV-1's finding).
                    if (self.free_gen != gen_before) came_from = .none;
                }

                if (self.coverage) |c| c.visit(pc);
                if (self.on_block) |h| {
                    // A hook reads and writes the machine: the state it
                    // sees must be the state the guest has.
                    self.settle();
                    h.func(h.ctx, pc);
                    // It may have written the code about to run.
                    if (self.space.code_written) {
                        try self.invalidateWritten();
                        continue;
                    }
                }
                self.stats.blocks_run += 1;

                // Every mid-block stop puts the CPU back at the start of the
                // instruction it stopped in, with that instruction's
                // `insn_start` state -- so a run resumed from here, or a
                // snapshot taken here, restarts it correctly.
                // The optimised form keeps the CPU state exact only where
                // the guest can stop (a guest access, a helper, the
                // instruction after one, an exit); tracing, taint and a
                // budget that ends inside the block need every boundary.
                // A trace runs in place of its head when nothing needs
                // the exact form over the whole of it -- the same test the
                // optimised form gets, applied to the joined block, whose
                // `insn_pcs` covers every instruction in it. Otherwise the
                // head runs on its own, exactly as before.
                // A trace is only as current as every page it joined: one
                // that a remap has made wrong goes, as a trace through a
                // written page does.
                if (found.trace) |tr| if (!self.current(tr) and !self.recheck(tr)) {
                    self.settle();
                    self.freeTb(tr);
                    found.trace = null;
                    found.chain_runs = 0;
                };
                const tb = if (found.trace) |tr|
                    (if (self.traceUsable(tr)) tr else found)
                else
                    found;
                const exact = self.needsExact(tb);
                if (tb != found) self.stats.trace_runs += 1;
                // The last exit's epilogue is owed unless this is the
                // successor it was optimised for, run in the optimised form
                // (which reads only what the exit wrote).
                // Two tiers: a plain optimisation when the block turns out
                // to run at all often, and one with deferred writes when it
                // keeps running.
                if (tb.runs < self.defer_after and self.optimize) {
                    tb.runs += 1;
                    if (tb.runs == self.defer_after) {
                        if (self.opt_options.deferral) {
                            // Only if there is something to defer.
                            if (tb.opt == null or try self.worthDeferring(tb)) {
                                if (tb.opt != null) self.dropOpt(tb);
                                try self.optimizeTb(tb, true);
                            }
                        } else if (tb.opt == null) try self.optimizeTb(tb, false);
                    } else if (tb.runs == self.hot) try self.optimizeTb(tb, false);
                }
                const use_opt = tb.opt != null and !exact;
                // The last exit's epilogue is owed unless this is the
                // successor it was optimised for, run in the optimised
                // form, which then carries it to its own stops and exit.
                if (self.pending) |p| {
                    if (!use_opt or p.tb.opt.?.exit_succ[p.n].get() != tb) self.settle();
                }
                // The exit that led here may now jump straight into this
                // block's machine code next time (M12.P S4 step 5).
                self.linkExit(came_from, tb, use_opt);
                const block = if (use_opt) &tb.opt.?.block else &tb.raw;
                self.env.chain_tb = null;
                self.env.stop_retired = if (exact) self.deadlineInside(tb) else null;
                // The block runs without the machine lock (its helpers and
                // device accesses take it).
                if (self.mt) |m| m.unlock();
                const ran_or = if (use_opt and tb.fast != null and tb.fast.?.state == self.env.state.ptr)
                    self.runCompact(tb, block)
                else if (use_opt and tb.opt.?.scratch.len != 0)
                    interp.run(block, &self.env, tb.opt.?.scratch)
                else
                    interp.run(block, &self.env, self.scratch.items);
                if (self.mt) |m| {
                    // An AMO's device read whose store never came (the
                    // block left between them): its hold goes.
                    self.space.releaseRmw();
                    m.lock();
                }
                const result = try ran_or;
                self.env.stop_retired = null;
                // Machine code may have chained on: the exit, or the stop,
                // is the last block's.
                const ran: *Tb = if (self.env.chain_tb) |p| @ptrCast(@alignCast(p)) else tb;
                const ran_block = if (ran == tb) block else &ran.opt.?.block;
                self.env.chain_tb = null;
                // The jumps patched machine code took (`chainStep` counts
                // its own).
                if (self.env.chained != 0) {
                    self.stats.blocks_run += self.env.chained;
                    self.stats.chained += self.env.chained;
                    self.stats.patched += self.env.chained;
                    self.env.chained = 0;
                }
                // Deferred writes (ir.defer): at an exit, what the block
                // did not write itself is discharged from the predecessor's
                // pending epilogue (masked by what this block wrote), and
                // this block's own exit epilogue becomes pending; at a stop
                // inside the block, both are applied there.
                switch (result) {
                    .exit_tb => if (use_opt and self.pending != null) {
                        if (self.ensureStops(ran)) |dd| self.discharge(if (dd.other_must) |*m| m else null);
                    },
                    .goto_tb => |n| {
                        self.last_exit = .{ .direct = .{ .tb = ran, .slot = @intCast(n & 1) } };
                        if (comptime @hasDecl(Arch, "lookup_probes_fetch")) self.lookup_probe = ran.key.pc & ~(AddressSpace.PAGE - 1);
                        if (use_opt) {
                            if (self.pending != null) {
                                if (self.ensureStops(ran)) |dd| self.discharge(dd.exit_must[n & 1]);
                            }
                            const dd = &ran.opt.?.deferred;
                            if (dd.exit_epi[n & 1]) |ei| self.pending = .{ .tb = ran, .epi = ei, .n = @intCast(n & 1) };
                        }
                    },
                    .lookup_and_goto_ptr => {
                        self.last_exit = .computed;
                        if (comptime @hasDecl(Arch, "lookup_probes_fetch")) self.lookup_probe = probe_any;
                        if (use_opt and self.pending != null) {
                            if (self.ensureStops(ran)) |dd| self.discharge(if (dd.other_must) |*m| m else null);
                        }
                    },
                    // An interrupt became pending mid-block: stop before the
                    // next instruction, so it is taken there (as QEMU does).
                    .interrupted => |at| {
                        if (use_opt) self.stopped(ran, at.op);
                        self.arch.restoreState(at.pc, at.extra);
                    },
                    .budget => |at| {
                        if (use_opt) self.stopped(ran, at.op);
                        self.arch.restoreState(at.pc, at.extra);
                        // In the middle of a block: nothing between here
                        // and the next instruction.
                        self.resume_at = .after_hooks;
                        return .max_insns;
                    },
                    .hook => |h| {
                        if (use_opt) self.stopped(ran, h.at.op);
                        if (h.stop) {
                            // The hook asked to stop before this
                            // instruction: leave the CPU on it.
                            self.arch.restoreState(h.at.pc, h.at.extra);
                            return .{ .requested = h.at.pc };
                        }
                        // A redirect: the hook set the pc, so put the
                        // architecture back on the boundary it stopped at
                        // -- keeping the pc the hook chose.
                        self.arch.restoreState(self.arch.pc(), h.at.extra);
                        continue;
                    },
                    .helper_stop => |at| {
                        if (use_opt) self.stopped(ran, at.op);
                        // A helper that redirected control -- delivered an
                        // exception, set PC to a handler -- leaves PC alone
                        // and the block just ends here, but the faulting
                        // instruction still gets its trace line.
                        if (self.arch.redirected()) {
                            const timed = if (comptime @hasDecl(Arch, "exceptionTimed")) self.arch.exceptionTimed() else false;
                            if (self.retireFault(at.pc, false, timed, true)) |stop| return stop;
                            continue;
                        }
                        const why = self.arch.takeStop();
                        self.arch.restoreState(at.pc, at.extra);
                        return why orelse .{ .undefined_instruction = .{ .pc = at.pc, .insn = 0 } };
                    },
                    .mem_fault => |f| {
                        if (use_opt) self.stopped(ran, f.at.op);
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
                        if (self.retireFault(f.at.pc, false, false, true)) |stop| return stop;
                    },
                }

                // Infer models for any MMIO read sites this block discovered,
                // from the block's own IR.
                if (self.space.hubOf().models) |m| {
                    if (m.pending.items.len != 0) inferPending(ran_block, m);
                }
            }
        }
        /// Analyse the block that just ran for each newly discovered MMIO read
        /// site and record an inferred model, so later reads at that site fuzz
        /// only what the firmware uses.
        fn inferPending(block: *const ir.Block, m: *@import("modelling/mmio_model.zig").Registry) void {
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
                        if (mmio_infer.inferTested(block, idx)) |t| m.tested.put(m.gpa, key, t) catch {};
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
    /// QEMU's helper_lookup_tb_ptr: an exit to another page looks its
    /// target up, a fetch fault there taken at once (PLAN.md M31 EX-6).
    pub const lookup_probes_fetch = {};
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
                // 02 nn: jump to nn * 2; 08 nn: to 0x1000 + nn * 2.
                2, 8 => {
                    try b.movi(.i32, pcg, (if (opc == 8) @as(u64, 0x1000) else 0) + @as(u64, arg) * 2);
                    try b.emit(.{ .op = .goto_tb, .imm = 0 });
                    b.pc_end = at;
                    return;
                },
                // 06 nn: f = (r0 & nn) ^ nn (a "flag", two ops); 07: r0 += f.
                6 => {
                    const t = try b.newTemp(.i32);
                    try b.binop(.bit_and, .i32, t, r0, try b.constant(.i32, arg));
                    try b.binop(.bit_xor, .i32, f, t, try b.constant(.i32, arg));
                },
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
    try toyProgramAt(s, 0, code);
}

fn toyProgramAt(s: *AddressSpace, at: u64, code: []const u16) !void {
    for (code, 0..) |w, i| {
        const bytes = [2]u8{ @truncate(w), @truncate(w >> 8) };
        try s.writeBytes(at + i * 2, &bytes);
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

/// The remap tests' MMU: VA page 0 maps to itself, VA page 1 to `hi`,
/// anything else is unmapped.
const ToyMmu = struct {
    hi: u64,
    fn translate(ctx: *anyopaque, va: u64, kind: space_mod.AccessKind, unpriv: bool) space_mod.AccessError!u64 {
        _ = kind;
        _ = unpriv;
        const self: *ToyMmu = @ptrCast(@alignCast(ctx));
        if (va < 0x1000) return va;
        if (va < 0x2000) return self.hi + (va - 0x1000);
        return error.Unmapped;
    }
    fn hook(self: *ToyMmu) space_mod.Mmu {
        return .{ .ctx = self, .translate = translate };
    }
};

test "an exit to an unmapped page faults at the block's end, budget or not (QEMU's lookup, PLAN.md M31 EX-6)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x3000);
    // Page 0 only is mapped: r0 += 1, then jump to 0x1000 (another page).
    const PageZero = struct {
        fn translate(_: *anyopaque, va: u64, _: space_mod.AccessKind, _: bool) space_mod.AccessError!u64 {
            return if (va < 0x1000) va else error.Translation;
        }
    };
    var dummy: u8 = 0;
    s.mmu = .{ .ctx = &dummy, .translate = PageZero.translate };
    try toyProgramAt(&s, 0, &.{ 0x0101, 0x0800 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    // The budget is spent with the block, and still the lookup of 0x1000
    // faults before the run returns: QEMU's turn ends at the abort's
    // vector, not at the branch target.
    const stop = try e.run(2);
    try testing.expectEqual(Stop{ .unmapped_fetch = 0x1000 }, stop);
    try testing.expectEqual(1, toy.state.r0);
}

test "a remap keeps the blocks: each physical page's code at one VA, and no chain into the old one" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x3000);
    // 0: jump 0x1000. At VA 0x1000, one of two "processes": r0 += 1 or
    // r0 += 5, then jump 0. The block at 0 does not change, and its exit
    // is chained to whichever ran last.
    try toyProgramAt(&s, 0, &.{0x0800});
    try toyProgramAt(&s, 0x1000, &.{ 0x0101, 0x0200 });
    try toyProgramAt(&s, 0x2000, &.{ 0x0105, 0x0200 });
    var mmu = ToyMmu{ .hi = 0x1000 };
    s.mmu = mmu.hook();
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    _ = try e.run(30);
    try testing.expectEqual(10, toy.state.r0);
    // Switch: the block at 0 checks out, but its chain must not lead to
    // the first process's block.
    mmu.hi = 0x2000;
    e.remap(1);
    _ = try e.run(30);
    try testing.expectEqual(10 + 50, toy.state.r0);
    // And back: all three blocks were kept, so nothing is translated again.
    mmu.hi = 0x1000;
    e.remap(1);
    _ = try e.run(30);
    try testing.expectEqual(10 + 50 + 10, toy.state.r0);
    try testing.expectEqual(3, e.stats.translations);
    try testing.expectEqual(0, e.stats.flushes);
    // A remap of the other half does not touch them.
    const rechecks = e.stats.rechecks;
    e.remap(2);
    _ = try e.run(30);
    try testing.expectEqual(rechecks, e.stats.rechecks);
}

test "a block whose second page remapped is translated again" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x3000);
    var mmu = ToyMmu{ .hi = 0x1000 };
    s.mmu = mmu.hook();
    // One block across the page boundary: 0xffc: r0 += 1 ; 0xffe: r0 += 1 ;
    // 0x1000: r0 += 1 (or 7, from the other physical page) ; 0x1002: stop.
    try toyProgramAt(&s, 0xffc, &.{ 0x0101, 0x0101 });
    try toyProgramAt(&s, 0x1000, &.{ 0x0101, 0x0300 });
    try toyProgramAt(&s, 0x2000, &.{ 0x0107, 0x0300 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    toy.state.pc = 0xffc;
    try testing.expectEqual(Stop{ .halt = 0x1002 }, try e.run(null));
    try testing.expectEqual(3, toy.state.r0);
    // Its first page still translates the same, so the key matches: the
    // recheck of the second is what catches it.
    mmu.hi = 0x2000;
    e.remap(1);
    toy.state.pc = 0xffc;
    try testing.expectEqual(Stop{ .halt = 0x1002 }, try e.run(null));
    try testing.expectEqual(3 + 9, toy.state.r0);
    try testing.expectEqual(2, e.stats.translations);
}

test "an exit optimised against its successor: the epilogue runs whenever anyone else looks" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // A (0): r0 += 1 ; f = (r0 & 1) ^ 1 ; jump B
    // B (6): f = (r0 & 2) ^ 2 ; r0 += f ; jump A
    // B writes f before reading it, so A's exit need not write f -- unless
    // something other than B sees the state.
    try toyProgram(&s, &.{ 0x0101, 0x0601, 0x0203, 0x0602, 0x0700, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.hot = 2;
    e.defer_after = 2;
    e.opt_options.deferral = true;
    // Warm up so both blocks are optimised with each other as successor,
    // then stop at B: A's exit epilogue must have run.
    _ = try e.run(60);
    var has_epi = false;
    var it = e.cache.valueIterator();
    while (it.next()) |tb| {
        if (tb.*.opt) |o| if (o.deferred.exit_epi[0] != null) {
            has_epi = true;
        };
    }
    try testing.expect(has_epi);
    e.stop_at = 6;
    _ = try e.run(null);
    try testing.expectEqual(6, toy.state.pc);
    try testing.expectEqual((toy.state.r0 & 1) ^ 1, toy.state.f);
    // The same program without exit liveness, instruction for instruction.
    var toy2 = Toy{};
    var e2 = Engine(Toy).init(testing.allocator, &toy2, &s);
    defer e2.deinit();
    e2.exit_live = false;
    e2.hot = 2;
    e2.defer_after = 2;
    e2.opt_options.deferral = true;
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
        ea.defer_after = 2;
        ea.opt_options.deferral = true;
        var tb2 = Toy{};
        var eb = Engine(Toy).init(testing.allocator, &tb2, &s);
        defer eb.deinit();
        eb.exit_live = false;
        _ = try ea.run(60 + n);
        _ = try eb.run(60 + n);
        try testing.expectEqual(tb2.state, ta.state);
    }
}

test "a code write drops the blocks on that page and keeps the others, traces included" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x2000);
    // Page 0: A (0): r0 += 1 ; jump B   B (4): r0 += 2 ; jump A -- a hot
    // chain, which becomes a superblock trace.
    try toyProgram(&s, &.{ 0x0101, 0x0202, 0x0102, 0x0200 });
    // Page 1: C (0x1000): r0 += 7 ; jump A -- run once, then left alone.
    try s.writeBytes(0x1000, &.{ 0x07, 0x01, 0x00, 0x02 });
    var toy = Toy{};
    toy.state.pc = 0x1000;
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.hot = 2;
    e.trace_warmup = 0;
    _ = try e.run(400);

    const a = e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?;
    const b = e.cache.get(.{ .pc = 4, .mode = 0, .pa = 4 }).?;
    try testing.expect(e.cache.get(.{ .pc = 0x1000, .mode = 0, .pa = 0x1000 }) != null);
    const trace = a.trace orelse return error.NoTraceFormed;
    const flushes = e.stats.flushes;
    const translations = e.stats.translations;

    // A guest store over C's code (page 1), as self-modifying code does.
    try s.store(0x1000, 2, .little, 0x0109);
    try testing.expect(s.code_written);
    toy.state.pc = 0;
    _ = try e.run(10);

    // C is gone; A, B and the trace through them are the same objects as
    // before, and nothing on page 0 was retranslated.
    try testing.expect(e.cache.get(.{ .pc = 0x1000, .mode = 0, .pa = 0x1000 }) == null);
    try testing.expectEqual(a, e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?);
    try testing.expectEqual(b, e.cache.get(.{ .pc = 4, .mode = 0, .pa = 4 }).?);
    try testing.expectEqual(trace, a.trace.?);
    try testing.expectEqual(flushes, e.stats.flushes);
    try testing.expectEqual(translations, e.stats.translations);
    try testing.expectEqual(1, e.stats.invalidations);

    // And the rewritten C runs as rewritten: r0 += 9.
    const before = toy.state.r0;
    toy.state.pc = 0x1000;
    _ = try e.run(1);
    try testing.expectEqual(before + 9, toy.state.r0);
}

test "a code write on a trace's page drops the trace and the blocks there" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x2000);
    try toyProgram(&s, &.{ 0x0101, 0x0202, 0x0102, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.hot = 2;
    e.trace_warmup = 0;
    _ = try e.run(400);
    try testing.expect(e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?.trace != null);

    // Rewrite B to add 5: A, B and the trace all live on page 0.
    try s.store(4, 2, .little, 0x0105);
    const r0 = toy.state.r0;
    toy.state.pc = 0;
    _ = try e.run(40);
    // 10 iterations of A (+1) and the new B (+5).
    try testing.expectEqual(r0 + 60, toy.state.r0);
}

test "a pc hook inside a trace still runs at every entry of its block (PLAN.md M32 BUG-2)" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x1000);
    // A (0): r0 += 1 ; jump B   B (4): r0 += 2 ; jump A -- hot, so A + B
    // becomes a trace, and B's entry is inside it.
    try toyProgram(&s, &.{ 0x0101, 0x0202, 0x0102, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.hot = 2;
    e.trace_warmup = 0;
    _ = try e.run(400);
    try testing.expect(e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?.trace != null);

    // An injection at B's entry, as a machine file's `injections` makes:
    // r0 = 100 there, every time.
    const Inject = struct {
        var n: u32 = 0;
        fn hook(ctx: ?*anyopaque, at: u64) void {
            if (at != 4) return;
            const t: *Toy = @ptrCast(@alignCast(ctx.?));
            t.state.r0 = 100;
            n += 1;
        }
    };
    Inject.n = 0;
    e.on_pc = .{ .ctx = &toy, .func = Inject.hook };
    toy.state.pc = 0;
    toy.state.r0 = 0;
    // 10 iterations of A and B: B's entry 10 times, each ending r0 = 102.
    _ = try e.run(40);
    try testing.expectEqual(10, Inject.n);
    try testing.expectEqual(102, toy.state.r0);
}

/// `Toy` with what a frontend gives a joined trace: the `clock_sync`
/// helper at the boundaries it swallows, calling the engine's hook as
/// `cpumixin`'s does.
const ToyClock = struct {
    toy: Toy = .{},
    clock_hook: ?ClockHook = null,
    pub const engine_state = Toy.engine_state;

    fn unused(_: ?*anyopaque, _: []const u64) interp.HelperError!u64 {
        return interp.HelperError.Stop;
    }
    fn hClockSync(ctx: ?*anyopaque, _: []const u64) interp.HelperError!u64 {
        const self: *ToyClock = @ptrCast(@alignCast(ctx.?));
        if (self.clock_hook) |h| h.boundary(h.ctx);
        return 0;
    }
    const helper_table = [_]interp.Helper{ unused, unused, hClockSync };
    pub fn clockSyncHelper() u64 {
        return 2;
    }
    pub fn setClockHook(self: *ToyClock, h: ClockHook) void {
        self.clock_hook = h;
    }
    pub fn helpers(self: *ToyClock) []const interp.Helper {
        _ = self;
        return &helper_table;
    }
    pub fn stateBytes(self: *ToyClock) []u8 {
        return self.toy.stateBytes();
    }
    pub fn pc(self: *ToyClock) u64 {
        return self.toy.pc();
    }
    pub fn restoreState(self: *ToyClock, v: u64, extra: u64) void {
        self.toy.restoreState(v, extra);
    }
    pub fn mode(self: *ToyClock) u64 {
        return self.toy.mode();
    }
    pub fn takeStop(self: *ToyClock) ?Stop {
        return self.toy.takeStop();
    }
    pub fn redirected(self: *ToyClock) bool {
        return self.toy.redirected();
    }
    pub fn trapUnalignedPtr(self: *ToyClock) *const bool {
        return self.toy.trapUnalignedPtr();
    }
    pub fn onMemFault(self: *ToyClock, f: MemFault) ?Stop {
        return self.toy.onMemFault(f);
    }
    pub fn beforeBlock(self: *ToyClock, space: *AddressSpace, now: u64, settle: Settle) ?Stop {
        return self.toy.beforeBlock(space, now, settle);
    }
    pub fn isSleeping(self: *ToyClock) bool {
        return self.toy.isSleeping();
    }
    pub fn wakeDeadline(self: *ToyClock, now: u64) ?u64 {
        return self.toy.wakeDeadline(now);
    }
    pub fn sleepStop(self: *ToyClock) Stop {
        return self.toy.sleepStop();
    }
    pub fn writeTrace(self: *ToyClock, w: *std.Io.Writer, at: u64) !void {
        return self.toy.writeTrace(w, at);
    }
    pub fn translate(self: *ToyClock, space: *AddressSpace, start: u64, m: u64, max: u32, b: *ir.Block) TranslateError!void {
        return self.toy.translate(space, start, m, max, b);
    }
};

/// A device that notes the machine clock at every write, as a model's
/// `icount()` reads it on a machine without exact time: the engine's
/// clock as it stands.
const ClockLog = struct {
    clock: *const u64,
    seen: [256]u64 = undefined,
    n: usize = 0,

    fn read(_: *anyopaque, _: u64, _: u8) u64 {
        return 0;
    }
    fn write(ctx: *anyopaque, _: u64, _: u8, _: u64) void {
        const self: *ClockLog = @ptrCast(@alignCast(ctx));
        if (self.n < self.seen.len) self.seen[self.n] = self.clock.*;
        self.n += 1;
    }
};

/// The clocks a device sees at the writes of 100 turns of
///   A (0x1000): r0 += 1 ; r0 += 1 ; jump B
///   B (0x1006): store ; r0 += 2 ; store ; jump A
/// with the engine as `tune` leaves it. `traces`: how many were built.
const ToyClockRan = struct { traces: u64 = 0, trace_runs: u64 = 0, blocks_run: u64 = 0, compiled: u64 = 0 };

fn toyClockRun(tune: *const fn (*Engine(ToyClock)) void, seen: *[200]u64, ran: *ToyClockRan) !void {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0x1000, 0x1000);
    try toyProgramAt(&s, 0x1000, &.{ 0x0101, 0x0101, 0x0803, 0x0400, 0x0102, 0x0404, 0x0800 });
    var toy = ToyClock{};
    toy.toy.state.pc = 0x1000;
    var e = Engine(ToyClock).init(testing.allocator, &toy, &s);
    defer e.deinit();
    var log = ClockLog{ .clock = &e.clock };
    try s.addMmio("log", 0, 0x1000, .{ .ctx = &log, .read = ClockLog.read, .write = ClockLog.write });
    tune(&e);
    _ = try e.run(700);
    try testing.expectEqual(200, log.n);
    seen.* = log.seen[0..200].*;
    ran.* = .{ .traces = e.stats.traces, .trace_runs = e.stats.trace_runs, .blocks_run = e.stats.blocks_run, .compiled = if (e.jit) |j| j.blocks else 0 };
}

test "a device in a joined trace sees the clock its block began with, as the blocks run one by one do (PLAN.md M33 FT-12)" {
    const Tune = struct {
        fn blocks(e: *Engine(ToyClock)) void {
            e.trace_opt = false;
        }
        fn joined(e: *Engine(ToyClock)) void {
            e.hot = 2;
            e.trace_warmup = 0;
        }
        fn joinedPlain(e: *Engine(ToyClock)) void {
            joined(e);
            e.compact = false;
        }
        fn joinedJit(e: *Engine(ToyClock)) void {
            joined(e);
            e.defer_after = 2;
            e.jit_after = 1;
        }
    };
    var want: [200]u64 = undefined;
    var ran: ToyClockRan = .{};
    try toyClockRun(Tune.blocks, &want, &ran);
    try testing.expectEqual(0, ran.traces);
    const dispatches = ran.blocks_run;
    // B begins after A's three instructions, in every turn of seven; a
    // machine without exact time has one clock a block.
    for (want, 0..) |c, i| try testing.expectEqual(7 * (i / 2) + 3, c);
    // Joined -- interpreted, compact, machine code -- the swallowed
    // boundary before B tells the engine the same clock: A's jump, still
    // running at the call, counted. It was one less.
    for ([_]*const fn (*Engine(ToyClock)) void{ Tune.joined, Tune.joinedPlain, Tune.joinedJit }) |tune| {
        var got: [200]u64 = undefined;
        try toyClockRun(tune, &got, &ran);
        // The traces were not only built: they ran, each run of one in
        // place of two block runs or more (whatever the thresholds they
        // form at), and where machine code is asked for (and this host
        // has it) code was compiled -- after one run, so the trace's.
        try testing.expect(ran.traces > 0);
        try testing.expect(ran.trace_runs > 0);
        try testing.expect(ran.blocks_run + ran.trace_runs <= dispatches);
        if (tune == &Tune.joinedJit and ir.jit.supported) try testing.expect(ran.compiled > 0);
        try testing.expectEqualSlices(u64, &want, &got);
    }
}

/// Everything the cache can reach is a live block (not one given back to
/// the free list), and the page index is whole.
fn checkSound(e: anytype) !void {
    var c = e.cache.valueIterator();
    while (c.next()) |p| for ([_]?*Engine(Toy).Tb{ p.*, p.*.trace }) |m| {
        const tb = m orelse continue;
        try testing.expect(tb.serial != 0);
        try testing.expect(std.mem.indexOfScalar(*Engine(Toy).Tb, e.tb_free.items, tb) == null);
        if (tb.opt) |o| if (o.deferred.ready) try testing.expectEqual(o.block.insts.items.len, o.deferred.stop_of.len);
    };
    try checkIndex(e);
}

/// Translate, optimise (plainly and with deferred writes), join a trace
/// and drop blocks on written code, all through `gpa`: under
/// `checkAllAllocationFailures`, a failure at any allocation has to leave
/// the engine sound and leak nothing (PLAN.md M32 BUG-7).
fn translateOptimiseInvalidate(gpa: Allocator) !void {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x2000);
    // A (0): r0 += 1 ; f = (r0 & 1) ^ 1 ; jump B
    // B (6): f = (r0 & 2) ^ 2 ; r0 += f ; jump A
    // C (0x1000): r0 += 7 ; jump A
    try toyProgram(&s, &.{ 0x0101, 0x0601, 0x0203, 0x0602, 0x0700, 0x0200 });
    try toyProgramAt(&s, 0x1000, &.{ 0x0107, 0x0200 });
    var toy = Toy{};
    var e = Engine(Toy).init(gpa, &toy, &s);
    defer e.deinit();
    errdefer checkSound(&e) catch @panic("the engine is not sound after a failed allocation");
    e.opt_options.deferral = true;
    const a = try e.lookup(0, 0);
    const b = try e.lookup(6, 0);
    const c = try e.lookup(0x1000, 0);
    _ = c;
    a.next[0] = tbcache.TbRef.of(b);
    b.next[0] = tbcache.TbRef.of(a);
    try e.optimizeTb(a, false);
    e.dropOpt(a);
    try e.optimizeTb(a, true);
    try e.optimizeTb(b, true);
    try testing.expect(a.opt.?.deferred.ready);
    try e.joinTrace(a, b, 0);
    try testing.expect(a.trace != null);
    try checkSound(&e);
    // A code write on C's page, then on A's and B's.
    try s.store(0x1000, 2, .little, 0x0109);
    try e.invalidateWritten();
    try testing.expect(e.cache.get(.{ .pc = 0x1000, .mode = 0, .pa = 0x1000 }) == null);
    try checkSound(&e);
    try s.store(6, 2, .little, 0x0603);
    try e.invalidateWritten();
    try testing.expectEqual(0, e.cache.count());
    try checkSound(&e);
}

test "a failed allocation leaves the block cache sound: translate, optimise, trace, invalidate (PLAN.md M32 BUG-7)" {
    try testing.checkAllAllocationFailures(testing.allocator, translateOptimiseInvalidate, .{});
}

/// Every block and trace the page index lists is alive and on that page,
/// and every cached block (and its trace) is listed under each of its pages.
fn checkIndex(e: anytype) !void {
    var it = e.page_tbs.iterator();
    while (it.next()) |en| for (en.value_ptr.items) |tb| {
        try testing.expect(tb.serial != 0);
        try testing.expect(tb.onPage(en.key_ptr.*));
    };
    var c = e.cache.valueIterator();
    while (c.next()) |p| for ([_]?*Engine(Toy).Tb{ p.*, p.*.trace }) |m| {
        const tb = m orelse continue;
        try testing.expect(tb.npages != Engine(Toy).Tb.pages_unknown);
        for (tb.pages[0..tb.npages]) |k| {
            const list = e.page_tbs.get(k) orelse return error.NotIndexed;
            try testing.expect(std.mem.indexOfScalar(*Engine(Toy).Tb, list.items, tb) != null);
        }
    };
}

test "the page index: a code write finds its blocks there, and a chain into a dropped one is not followed" {
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x2000);
    // Page 0: A (0): r0 += 1 ; jump B   B (4): r0 += 2 ; jump A.
    try toyProgram(&s, &.{ 0x0101, 0x0202, 0x0102, 0x0200 });
    // Page 1: C (0x1000): r0 += 7 ; jump A.
    try s.writeBytes(0x1000, &.{ 0x07, 0x01, 0x00, 0x02 });
    var toy = Toy{};
    toy.state.pc = 0x1000;
    var e = Engine(Toy).init(testing.allocator, &toy, &s);
    defer e.deinit();
    e.hot = 2;
    e.trace_warmup = 0;
    _ = try e.run(400);
    try checkIndex(&e);
    const c = e.cache.get(.{ .pc = 0x1000, .mode = 0, .pa = 0x1000 }).?;
    const a = e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?;
    try testing.expectEqual(a, c.next[0].get().?);
    try testing.expect(e.page_tbs.get(0).?.items.len >= 2); // A, B (and the trace)

    // Rewrite A to add 3: A, B and the trace go, C stays -- and its chain
    // to the old A no longer leads anywhere, though the new A may well
    // have the old one's memory.
    try s.store(0, 2, .little, 0x0103);
    toy.state.pc = 0x1000;
    const r0 = toy.state.r0;
    _ = try e.run(4); // C, then the new A (two instructions each)
    try testing.expectEqual(r0 + 7 + 3, toy.state.r0);
    try testing.expectEqual(c, e.cache.get(.{ .pc = 0x1000, .mode = 0, .pa = 0x1000 }).?);
    const a2 = e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?;
    try testing.expect(a2.serial != c.next[0].serial or c.next[0].get() == a2);
    try checkIndex(&e);

    // A flush empties it.
    e.flush();
    try testing.expectEqual(0, e.page_tbs.count());
    try testing.expectEqual(0, e.unknown_tbs.items.len);
}

/// `Toy` with what chaining between machine-code blocks needs: a quiet
/// boundary, a deadline (a timer that adds 1000 and the low byte of the
/// clock last noted, every `period`), and the noted clock (PLAN.md M31
/// SP-5).
const ToyChain = struct {
    toy: Toy = .{},
    last_retired: u64 = 0,
    due: u64 = 37,
    period: u64 = 37,
    fires: u64 = 0,
    pub const engine_state = Toy.engine_state;

    pub const direct_exit_mode_fixed = {};
    pub fn stateBytes(self: *ToyChain) []u8 {
        return self.toy.stateBytes();
    }
    pub fn pc(self: *ToyChain) u64 {
        return self.toy.pc();
    }
    pub fn restoreState(self: *ToyChain, v: u64, extra: u64) void {
        self.toy.restoreState(v, extra);
    }
    pub fn mode(self: *ToyChain) u64 {
        return self.toy.mode();
    }
    pub fn helpers(self: *ToyChain) []const interp.Helper {
        _ = self;
        return &.{};
    }
    pub fn takeStop(self: *ToyChain) ?Stop {
        return self.toy.takeStop();
    }
    pub fn redirected(self: *ToyChain) bool {
        return self.toy.redirected();
    }
    pub fn trapUnalignedPtr(self: *ToyChain) *const bool {
        return self.toy.trapUnalignedPtr();
    }
    pub fn onMemFault(self: *ToyChain, f: MemFault) ?Stop {
        return self.toy.onMemFault(f);
    }
    pub fn beforeBlock(self: *ToyChain, space: *AddressSpace, now: u64, settle: Settle) ?Stop {
        _ = space;
        _ = settle;
        if (now >= self.due) {
            self.toy.state.r0 +%= 1000 + @as(u32, @truncate(self.last_retired & 0xff));
            self.due += self.period;
            self.fires += 1;
        }
        self.last_retired = now;
        return null;
    }
    pub fn quietBoundary(self: *ToyChain, now: u64) bool {
        if (now >= self.due) return false;
        self.last_retired = now;
        return true;
    }
    pub fn quietUntil(self: *const ToyChain, now: u64) u64 {
        _ = now;
        return self.due;
    }
    pub fn lastRetiredPtr(self: *ToyChain) *u64 {
        return &self.last_retired;
    }
    pub fn isSleeping(self: *ToyChain) bool {
        return self.toy.isSleeping();
    }
    pub fn wakeDeadline(self: *ToyChain, now: u64) ?u64 {
        return self.toy.wakeDeadline(now);
    }
    pub fn sleepStop(self: *ToyChain) Stop {
        return self.toy.sleepStop();
    }
    pub fn writeTrace(self: *ToyChain, w: *std.Io.Writer, at: u64) !void {
        return self.toy.writeTrace(w, at);
    }
    pub fn translate(self: *ToyChain, space: *AddressSpace, start: u64, m: u64, max: u32, b: *ir.Block) TranslateError!void {
        return self.toy.translate(space, start, m, max, b);
    }
};

/// Page 0: A (0): r0 += 1 ; jump B   B (4): r0 += 2 ; r0 += 3 ; jump C
/// Page 1: C (0x1000): r0 += 7 ; jump A -- a jump to another page, and
/// back.
fn toyChainProgram(s: *AddressSpace) !void {
    try toyProgram(s, &.{ 0x0101, 0x0202, 0x0102, 0x0103, 0x0800 });
    try toyProgramAt(s, 0x1000, &.{ 0x0107, 0x0200 });
}

fn toyChainEngine(e: *Engine(ToyChain), chain: bool) void {
    e.hot = 2;
    e.defer_after = 2;
    e.jit_after = 1;
    e.trace_opt = false; // the blocks themselves, so their exits chain
    e.jit_chain = chain;
}

/// Run `n` instructions in budgets ending everywhere: between blocks and
/// inside them.
fn toyChainRun(e: *Engine(ToyChain), n: u64) !void {
    var left = n;
    var step: u64 = 1;
    while (left > 0) {
        const k = @min(left, 997 + step % 13);
        _ = try e.run(k);
        left -= k;
        step += 1;
    }
}

test "a link is cut with its target, and only its own (PLAN.md M31 SP-5)" {
    if (!ir.jit.supported) return error.SkipZigTest;
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x2000);
    try toyChainProgram(&s);
    var toy = ToyChain{};
    var e = Engine(ToyChain).init(testing.allocator, &toy, &s);
    defer e.deinit();
    toyChainEngine(&e, true);
    try toyChainRun(&e, 5000);
    try testing.expect(e.stats.chained > 500);
    const a = e.cache.get(.{ .pc = 0, .mode = 0, .pa = 0 }).?;
    const b = e.cache.get(.{ .pc = 4, .mode = 0, .pa = 4 }).?;
    const c = e.cache.get(.{ .pc = 0x1000, .mode = 0, .pa = 0x1000 }).?;
    try testing.expectEqual(b, a.links[0].to.?);
    try testing.expectEqual(a, c.links[0].to.?);
    try testing.expectEqual(&a.links[0], b.jmp_in.?);
    // Rewrite C: it goes, with the link into it (B's) and its own (into
    // A); A's into B stands.
    try s.store(0x1000, 2, .little, 0x0109);
    e.space.code_written = true;
    try e.invalidateWritten();
    try testing.expectEqual(null, b.links[0].to);
    try testing.expectEqual(null, a.jmp_in);
    try testing.expectEqual(b, a.links[0].to.?);
    try testing.expectEqual(&a.links[0], b.jmp_in.?);
    // And the run goes on as an unchained one does.
    try toyChainRun(&e, 5000);
    var toy2 = ToyChain{};
    var e2 = Engine(ToyChain).init(testing.allocator, &toy2, &s);
    defer e2.deinit();
    toyChainEngine(&e2, false);
    try s.store(0x1000, 2, .little, 0x0107);
    try toyChainRun(&e2, 5000);
    try s.store(0x1000, 2, .little, 0x0109);
    e2.space.code_written = true;
    try toyChainRun(&e2, 5000);
    try testing.expectEqual(toy2.toy.state.r0, toy.toy.state.r0);
    try testing.expectEqual(toy2.fires, toy.fires);
    try testing.expectEqual(0, e2.stats.chained);
}

test "patched jumps between blocks run as chainStep and the loop do: deadlines, budgets, the noted clock, a target cut (PLAN.md M31 SP-5)" {
    if (!ir.jit.supported) return error.SkipZigTest;
    var s = AddressSpace.init(testing.allocator);
    defer s.deinit();
    try s.addRam("ram", 0, 0x2000);
    try toyChainProgram(&s);
    var got: [3]struct { r0: u32, fires: u64, chained: u64, patched: u64, patches: u64 } = undefined;
    // Patched; chained through chainStep only; not chained at all.
    for (0..3) |i| {
        var toy = ToyChain{};
        var e = Engine(ToyChain).init(testing.allocator, &toy, &s);
        defer e.deinit();
        toyChainEngine(&e, i != 2);
        if (i == 1) e.jit_patch = false;
        try s.store(0x1000, 2, .little, 0x0107);
        try toyChainRun(&e, 20_000);
        // Rewrite C: the jump from B into it is unpatched with it.
        try s.store(0x1000, 2, .little, 0x0109);
        e.space.code_written = true;
        try toyChainRun(&e, 20_000);
        got[i] = .{ .r0 = toy.toy.state.r0, .fires = toy.fires, .chained = e.stats.chained, .patched = e.stats.patched, .patches = if (e.jit) |j| j.patches else 0 };
    }
    try testing.expect(got[0].patches >= 3);
    try testing.expect(got[0].patched > 1000);
    try testing.expectEqual(0, got[1].patched);
    try testing.expect(got[1].chained > 1000);
    try testing.expectEqual(0, got[2].chained);
    for (got[1..]) |g| {
        try testing.expectEqual(got[0].r0, g.r0);
        try testing.expectEqual(got[0].fires, g.fires);
    }
}
