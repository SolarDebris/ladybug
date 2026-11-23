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
//! Blocks are cached by `(pc, mode)`. A store to a page some block was
//! translated from throws the whole cache away: coarse, but firmware that
//! copies code to RAM does it once at boot, and a finer scheme is not worth
//! its bugs until something needs it.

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
    func: *const fn (ctx: *anyopaque) void,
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
};

pub fn Engine(comptime Arch: type) type {
    return struct {
        const Self = @This();

        /// A block is the code at a virtual pc, in a mode, from a physical
        /// address: two processes' code at one VA are two blocks, and both
        /// stay cached across the switches between them.
        const Key = struct { pc: u64, mode: u64, pa: u64 };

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
            /// Chaining: the block each direct exit (`goto_tb n`) last led
            /// to. Used only if its key matches the PC and mode at the next
            /// block, so a changed mode (Thumb/ARM, IT, Security state, an
            /// exception) simply misses. Never outlives a flush: every Tb
            /// goes at once.
            next: [2]?*Tb = .{ null, null },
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
            /// block its machine code may jump straight into, while the
            /// engine's `link_gen` is still `gen`.
            links: [2]Link = .{ .{}, .{} },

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

            pub const pages_unknown: u8 = 0xff;

            fn onPage(self: *const Tb, key: u64) bool {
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
            exit_succ: [2]?*Tb = .{ null, null },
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

            fn stopAt(self: *const Deferred, index: u32) ?usize {
                if (index >= self.stop_of.len) return null;
                return if (self.stop_of[index]) |i| i else null;
            }
        };

        /// The jump cache for computed branches (`lookup_and_goto_ptr`):
        /// direct-mapped by PC, checked by key, cleared on a flush.
        const jump_cache_size = 1024;
        const VPage = AddressSpace.VPage;
        /// A direct exit linked to the block it last led to, with what
        /// `chainStep` checks and needs of that block copied in, so going
        /// on reads this line of the block it leaves rather than the
        /// scattered fields of the one it enters. Valid while `gen` is
        /// `link_gen` (every block freed or reoptimised bumps it); `seen`
        /// is the target's at the time, which matches the epochs only
        /// while the target is still current.
        const Link = struct {
            to: ?*Tb = null,
            gen: u32 = 0,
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
        jump_cache: [jump_cache_size]?*Tb = @splat(null),
        /// How the last block ended, for the next lookup: its direct exit
        /// (to fill or follow `Tb.next`), or a computed branch.
        last_exit: Exited = .none,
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
        /// Every link (`Tb.links`) made before this moved on is dead: it
        /// does whenever a block is freed or loses its optimised form.
        link_gen: u32 = 1,
        /// While machine code runs: the block it is in, which chaining
        /// moves on. The exit the engine sees is this block's.
        chain_tb: ?*Tb = null,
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
        /// The longest block the frontend is asked for.
        max_block_insns: u32 = 64,
        /// The instruction whose fault was last delivered, and how many
        /// times in a row: see `retireFault`.
        last_fault_pc: u64 = std.math.maxInt(u64),
        faults_here: u32 = 0,
        /// `retired` just after that fault, to tell a fault loop (nothing
        /// in between) from a pager (a handler ran in between).
        last_fault_retired: u64 = 0,

        stats: struct { blocks_run: u64 = 0, translations: u64 = 0, flushes: u64 = 0, traces: u64 = 0, trace_runs: u64 = 0, invalidations: u64 = 0, remaps: u64 = 0, rechecks: u64 = 0, chained: u64 = 0, evictions: u64 = 0 } = .{},
        /// Per half of the address space, bumped when its translation may
        /// have changed (`takeRemap`); see `Tb.seen`.
        epochs: [2]u32 = .{ 0, 0 },
        /// Blocks cached before the whole cache is dropped. Translation
        /// changes no longer flush it, so this is what bounds it: code
        /// from processes long gone would otherwise stay forever.
        max_blocks: u32 = 1 << 16,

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
            self.smc_counts.deinit(self.gpa);
            if (self.jit) |*j| j.deinit(self.gpa);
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
            self.drops +%= 1;
        }

        /// The cache is full: drop the blocks not current in the address
        /// space as it is now -- another process's, mostly, or one long
        /// gone -- and only if that leaves it more than three quarters
        /// full, everything (M21). A boot that runs one short-lived process
        /// after another fills the cache with the dead; dropping the whole
        /// of it threw the kernel's and the running process's blocks away
        /// with them, to be translated again at once.
        fn evict(self: *Self) Allocator.Error!void {
            self.settle();
            self.last_exit = .none;
            self.jump_cache = @splat(null);
            var dead: std.AutoHashMapUnmanaged(*Tb, void) = .empty;
            defer dead.deinit(self.gpa);
            var dead_keys: std.ArrayList(Key) = .empty;
            defer dead_keys.deinit(self.gpa);
            var it = self.cache.iterator();
            while (it.next()) |e| {
                const tb = e.value_ptr.*;
                if (self.current(tb)) continue;
                try dead.put(self.gpa, tb, {});
                try dead_keys.append(self.gpa, e.key_ptr.*);
            }
            if (self.cache.count() - dead.count() > self.max_blocks / 4 * 3) {
                self.flush();
                return;
            }
            for (dead_keys.items) |k| _ = self.cache.remove(k);
            var live = self.cache.valueIterator();
            while (live.next()) |p| {
                const tb = p.*;
                self.unlinkFrom(tb, &dead);
                if (tb.trace) |tr| self.unlinkFrom(tr, &dead);
            }
            var di = dead.keyIterator();
            while (di.next()) |p| self.freeTb(p.*);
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
        fn invalidateWritten(self: *Self) Allocator.Error!void {
            const written = self.space.takeWrittenCode() orelse {
                self.flush();
                return;
            };
            self.settle();
            self.last_exit = .none;
            self.jump_cache = @splat(null);
            if (written.len == 0) return;
            for (written) |k| {
                const gop = try self.smc_counts.getOrPut(self.gpa, k);
                gop.value_ptr.* = if (gop.found_existing) gop.value_ptr.* +| 1 else 1;
            }

            var dead: std.AutoHashMapUnmanaged(*Tb, void) = .empty;
            defer dead.deinit(self.gpa);
            var dead_keys: std.ArrayList(Key) = .empty;
            defer dead_keys.deinit(self.gpa);
            var it = self.cache.iterator();
            while (it.next()) |e| {
                const tb = e.value_ptr.*;
                const hit = for (written) |k| {
                    if (tb.onPage(k)) break true;
                } else false;
                if (hit) {
                    try dead.put(self.gpa, tb, {});
                    try dead_keys.append(self.gpa, e.key_ptr.*);
                    continue;
                }
                // The block survives, but a trace through it may not.
                if (tb.trace) |tr| {
                    const thit = for (written) |k| {
                        if (tr.onPage(k)) break true;
                    } else false;
                    if (thit) {
                        self.freeTb(tr);
                        tb.trace = null;
                        tb.chain_runs = 0;
                    }
                }
            }
            if (dead.count() == 0) return;
            for (dead_keys.items) |k| _ = self.cache.remove(k);

            // Unlink the survivors from the dead, then free the dead.
            var live = self.cache.valueIterator();
            while (live.next()) |p| {
                const tb = p.*;
                self.unlinkFrom(tb, &dead);
                if (tb.trace) |tr| self.unlinkFrom(tr, &dead);
            }
            var di = dead.keyIterator();
            while (di.next()) |p| self.freeTb(p.*);
            self.stats.invalidations += 1;
        }

        fn unlinkFrom(self: *Self, tb: *Tb, dead: *const std.AutoHashMapUnmanaged(*Tb, void)) void {
            _ = self;
            for (&tb.next) |*n| if (n.*) |t| if (dead.contains(t)) {
                n.* = null;
            };
            if (tb.opt) |o| for (&o.exit_succ) |*n| if (n.*) |t| if (dead.contains(t)) {
                n.* = null;
            };
        }

        fn freeTb(self: *Self, tb: *Tb) void {
            tb.raw.deinit();
            if (tb.opt) |o| {
                // The epilogues' code borrows the block's frame: first.
                self.freeDeferred(&o.deferred);
                o.block.deinit();
                self.gpa.free(o.scratch);
                self.gpa.destroy(o);
            }
            if (tb.fast) |*f| f.deinit(self.gpa);
            if (tb.live_in) |l| {
                l.deinit(self.gpa);
                self.gpa.destroy(l);
            }
            // The trace hanging off it is a Tb of its own.
            if (tb.trace) |tr| self.freeTb(tr);
            self.gpa.destroy(tb);
            self.link_gen +%= 1;
        }

        fn freeDeferred(self: *Self, d: *Deferred) void {
            for (d.epis) |*e| {
                if (e.fast) |*f| f.deinit(self.gpa);
                e.block.deinit();
                self.gpa.free(e.writes);
                e.wbits.deinit(self.gpa);
                self.gpa.free(e.wwords);
            }
            self.gpa.free(d.epis);
            for (d.stops) |*st| st.must.deinit(self.gpa);
            self.gpa.free(d.stops);
            self.gpa.free(d.stop_epi);
            self.gpa.free(d.stop_of);
            if (d.other_must) |*m| m.deinit(self.gpa);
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

        fn codeHalf(va: u64) u1 {
            return if (comptime @hasDecl(Arch, "codeHalf")) Arch.codeHalf(va) else 0;
        }

        /// Is `tb` known to mean what it did when translated: have none of
        /// its halves remapped since it was last checked?
        fn current(self: *const Self, tb: *const Tb) bool {
            inline for (0..2) |h| {
                if (tb.halves >> h & 1 != 0 and tb.seen[h] != self.epochs[h]) return false;
            }
            return true;
        }

        /// Check `tb`'s pages against the translation as it is now, and
        /// mark it current if each still goes where it went.
        fn recheck(self: *Self, tb: *Tb) bool {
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
        fn dropStale(self: *Self, key: Key, tb: *Tb) Allocator.Error!void {
            self.settle();
            self.drops +%= 1;
            self.last_exit = .none;
            self.jump_cache = @splat(null);
            _ = self.cache.remove(key);
            var dead: std.AutoHashMapUnmanaged(*Tb, void) = .empty;
            defer dead.deinit(self.gpa);
            try dead.put(self.gpa, tb, {});
            var live = self.cache.valueIterator();
            while (live.next()) |p| {
                self.unlinkFrom(p.*, &dead);
                if (p.*.trace) |tr| self.unlinkFrom(tr, &dead);
            }
            self.freeTb(tb);
        }

        fn lookup(self: *Self, pc: u64, mode: u64) (TranslateError || Allocator.Error)!*Tb {
            // A pc that does not translate is left to the arch's own
            // translate below, which takes the fault properly.
            const pa = self.space.translate(.fetch, pc, false) catch pc;
            const key = Key{ .pc = pc, .mode = mode, .pa = pa };
            if (self.cache.get(key)) |tb| {
                if (self.current(tb) or self.recheck(tb)) return tb;
                try self.dropStale(key, tb);
            }
            if (self.cache.count() >= self.max_blocks) try self.evict();

            const tb = try self.gpa.create(Tb);
            errdefer self.gpa.destroy(tb);
            tb.* = .{ .raw = ir.Block.init(self.gpa), .key = key };
            errdefer tb.raw.deinit();
            const b = &tb.raw;
            b.pc = pc;
            self.space.beginFetchPages();
            const translated = self.arch.translate(self.space, pc, mode, self.max_block_insns, b);
            const pages = self.space.endFetchPages();
            try translated;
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
            if (self.on_translate) |h| h.func(h.ctx, pc, b.pc_end, tb.insns);
            try self.cache.put(self.gpa, key, tb);
            if (b.temps.items.len > self.scratch.items.len) try self.scratch.resize(self.gpa, b.temps.items.len);
            self.stats.translations += 1;
            return tb;
        }

        /// Thumb pcs are 2-aligned, A32 ones 4-aligned: fold a higher part
        /// in so both spread over the whole jump cache.
        fn jumpSlot(pc: u64) usize {
            return @as(usize, @truncate((pc >> 1) ^ (pc >> 11))) % jump_cache_size;
        }

        /// The block for `pc` in `mode`: through the last block's direct
        /// exit or the jump cache when they hold it, else the hash table.
        /// Only the lookup is skipped; everything the loop checks between
        /// blocks (interrupts, budget, stop points, code writes and
        /// flushes) is checked before this, chained or not.
        fn find(self: *Self, pc: u64, mode: u64) (TranslateError || Allocator.Error)!*Tb {
            const last = self.last_exit;
            self.last_exit = .none;
            if (!self.chain) return self.lookup(pc, mode);
            const slot = &self.jump_cache[jumpSlot(pc)];
            switch (last) {
                .direct => |d| {
                    if (d.tb.next[d.slot]) |t| if (t.key.pc == pc and t.key.mode == mode and self.current(t)) return t;
                    const drops = self.drops;
                    const t = try self.lookup(pc, mode);
                    // The lookup may have freed the block that exited (a
                    // flush, or a stale block dropped -- the one itself).
                    if (self.drops == drops) d.tb.next[d.slot] = t;
                    return t;
                },
                .computed => if (slot.*) |t| if (t.key.pc == pc and t.key.mode == mode and self.current(t)) return t,
                .none => {},
            }
            const t = try self.lookup(pc, mode);
            slot.* = t;
            return t;
        }

        /// Optimise `tb` (see `Tb.runs`).
        /// Would optimising `tb` again, with deferred writes, change
        /// anything? (Its plain optimised form exists.)
        fn worthDeferring(self: *Self, tb: *Tb) Allocator.Error!bool {
            var el: [2]?*const ir.opt.StateBits = .{ null, null };
            if (self.exit_live) for (0..2) |n| {
                const s = tb.next[n] orelse continue;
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
        fn traceUsable(self: *Self, tr: *Tb) bool {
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
                if (t.dueBy(t.ctx) <= until) return false;
            }
            if (comptime @hasDecl(Arch, "nextDue")) {
                if (self.arch.nextDue() <= until) return false;
            }
            return true;
        }

        /// The hook that brings the machine clock up to the instruction
        /// now running: for the core (`setClockHook`), and for devices on
        /// a machine with exact time (`System.setClockSync`).
        pub fn clockHook(self: *Self) ClockHook {
            return .{ .ctx = self, .func = syncClockCb, .now = &self.clock };
        }

        /// The machine clock at a block boundary: instructions retired
        /// plus the time skipped while asleep. Called from inside a trace
        /// at each boundary it swallowed, so a device read in the second
        /// block of a trace sees the clock it would have seen as its own
        /// block (the engine does exactly this once per block).
        fn syncClockCb(ctx: *anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(ctx));
            self.clock = self.env.retired +% self.sleep_offset;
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

        /// Does anything need every instruction boundary of this block
        /// exact? Tracing, taint, a breakpoint, the debugger, an
        /// instruction hook inside it, or a budget that ends inside it.
        fn needsExact(self: *Self, tb: *Tb) bool {
            return self.env.taint != null or self.env.on_retire != null or
                self.env.breaks != null or self.blockHasHook(tb) or self.debug_exact or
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
            if (self.timer) |t| d = @min(d, t.dueBy(t.ctx));
            if (d <= now or d - now >= tb.insns) return null;
            return self.env.retired + (d - now);
        }

        /// Count a repeated chain, and join it once it has proved itself.
        /// `from` is where the block now running was reached from.
        fn noteChain(self: *Self, from: Exited, tb: *Tb) Allocator.Error!void {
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
        fn joinTrace(self: *Self, head: *Tb, tail: *Tb, slot: u8) !void {
            const owner = if (head.trace_blocks == 0) head else (head.trace_owner orelse return);
            const clock_helper: ?u64 = if (comptime @hasDecl(Arch, "clockSyncHelper")) Arch.clockSyncHelper() else null;
            var joined = try ir.trace.concat(self.gpa, &head.raw, &tail.raw, slot, clock_helper);
            errdefer joined.deinit();
            try joined.verify();
            const tr = try self.gpa.create(Tb);
            errdefer self.gpa.destroy(tr);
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
            };
            if (self.optimize) try self.optimizeTb(tr, false);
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
                    if (chain and self.chain_quiet and self.pending == null) {
                        self.env.chain = chainStep;
                        self.env.chain_ctx = self;
                        self.chain_tb = tb;
                    }
                    defer self.env.chain = null;
                    return ir.jit.run(e, f, block, &self.env);
                }
                f.runs += 1;
                if (f.runs < self.jit_after) break :jit;
                f.runs = 0;
                jc.compile(self.gpa, f, block) catch break :jit;
                if (jc.entry(f)) |e| return ir.jit.run(e, f, block, &self.env);
            }
            return ir.fast.run(f, block, &self.env);
        }

        /// A machine-code block's `goto_tb n` (M12.P S4 step 5): go straight
        /// on into the block that exit last led to, if it is still that
        /// block's machine code, and if the loop would do nothing at this
        /// boundary but find it. The same test a superblock trace passes
        /// for the boundaries it swallows, made at the boundary itself.
        /// `lookup_and_goto_ptr` (n = 2, M21) goes on the same way into the
        /// block the jump cache holds for the pc: a function return or an
        /// indirect call need not come back to the loop either.
        fn chainStep(rp: *anyopaque, n: u32) callconv(.c) usize {
            const r: *ir.fast.Run = @ptrCast(@alignCast(rp));
            const self: *Self = @ptrCast(@alignCast(r.env.chain_ctx.?));
            const from = self.chain_tb orelse return 0;
            var found: Link = undefined;
            const l: *const Link = if (n < 2) direct: {
                const l = &from.links[n & 1];
                if (l.to == null or l.gen != self.link_gen) return 0;
                break :direct l;
            } else computed: {
                // A computed exit (`lookup_and_goto_ptr`, n = 2): the
                // block the jump cache holds for the pc, if a direct exit
                // could have been linked to it.
                const pc = self.arch.pc();
                const to = self.jump_cache[jumpSlot(pc)] orelse return 0;
                if (to.opt == null or to.fast == null or to.trace_blocks != 0 or to.hot_written) return 0;
                if (self.optimize and to.runs < self.defer_after) return 0;
                found = self.linkTo(to) orelse return 0;
                break :computed &found;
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
            if (self.timer) |t| if (t.dueBy(t.ctx) <= now) return 0;
            if (self.health) |h| if (h.func(h.ctx) != null) return 0;
            if (!self.arch.quietBoundary(now)) return 0;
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

        /// The link a direct exit keeps to `tb`, current and compiled
        /// (null if it has no machine code now).
        fn linkTo(self: *Self, tb: *Tb) ?Link {
            const f = &tb.fast.?;
            const e = self.jit.?.entry(f) orelse return null;
            return .{
                .to = tb,
                .gen = self.link_gen,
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
                self.freeDeferred(&o.deferred);
                o.block.deinit();
                self.gpa.free(o.scratch);
                self.gpa.destroy(o);
                tb.opt = null;
            }
            if (tb.fast) |*f| f.deinit(self.gpa);
            tb.fast = null;
            self.link_gen +%= 1;
        }

        fn optimizeTb(self: *Self, tb: *Tb, deferral: bool) Allocator.Error!void {
            var opts = self.opt_options;
            opts.deferral = deferral;
            // The successors the direct exits have led to so far (the
            // chain): optimise each exit against that block's live-in.
            var el: [2]?*const ir.opt.StateBits = .{ null, null };
            var succ: [2]?*Tb = .{ null, null };
            var self_succ: [2]bool = .{ false, false };
            if (self.exit_live and deferral) for (0..2) |n| {
                const s = tb.next[n] orelse continue;
                el[n] = try self.liveInOf(s);
                succ[n] = s;
                self_succ[n] = s == tb;
            };
            var o = try ir.opt.optimizeExits(self.gpa, &tb.raw, opts, el, self_succ, self.env.state.len);
            errdefer o.deinit(self.gpa);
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
            // Move the block and the epilogues into the Tb.
            const ob = try self.gpa.create(Opt);
            errdefer self.gpa.destroy(ob);
            ob.* = .{ .block = o.block, .deferred = .{ .epis = &.{}, .stops = o.stops, .stop_epi = &.{}, .stop_of = &.{} } };
            const d = &ob.deferred;
            o.stops = &.{};
            o.block = ir.Block.init(self.gpa);
            const opt_block = &ob.block;
            if (self.compact) {
                tb.fast = try ir.fast.compile(self.gpa, opt_block, self.env.state);
            } else {
                ob.scratch = try self.gpa.alloc(u64, opt_block.temps.items.len);
                @memset(ob.scratch, 0);
            }
            const epis = try self.gpa.alloc(Epi, o.epis.len);
            var built: usize = 0;
            errdefer {
                for (epis[0..built]) |*e| {
                    if (e.fast) |*f| f.deinit(self.gpa);
                    e.block.deinit();
                }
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
                epis[i] = .{ .key = src_e.key, .block = eb, .writes = src_e.writes, .wbits = src_e.wbits };
                src_e.writes = &.{};
                src_e.wbits = .{};
                var ww: std.ArrayList(WordBits) = .empty;
                errdefer ww.deinit(self.gpa);
                const nw = (epis[i].wbits.bit_length + @bitSizeOf(usize) - 1) / @bitSizeOf(usize);
                for (epis[i].wbits.masks[0..nw], 0..) |m, wi| {
                    if (m != 0) try ww.append(self.gpa, .{ .index = wi, .bits = m });
                }
                epis[i].wwords = try ww.toOwnedSlice(self.gpa);
                built += 1;
            }
            d.epis = epis;
            tb.opt = ob;
            if (epis.len != 0) {
                try self.buildStops(ob, opt_block);
                for (0..2) |n| {
                    if (d.exit_epi[n] != null) ob.exit_succ[n] = succ[n];
                }
            }
            o.deinit(self.gpa);
        }

        /// Fill in the stop table of an optimised block: its own epilogues
        /// need it at once; a block without any needs it only when a
        /// predecessor's pending epilogue reaches one of its exits or stops
        /// (`ensureStops`).
        fn buildStops(self: *Self, ob: *Opt, opt_block: *const ir.Block) Allocator.Error!void {
            const d = &ob.deferred;
            if (d.stops.len == 0) d.stops = try ir.opt.stopsOf(self.gpa, opt_block, self.env.state.len);
            d.stop_of = try self.gpa.alloc(?u32, opt_block.insts.items.len);
            @memset(d.stop_of, null);
            d.stop_epi = try self.gpa.alloc(?u32, d.stops.len);
            for (d.stops, 0..) |st, si| {
                d.stop_of[st.index] = @intCast(si);
                d.stop_epi[si] = null;
                for (d.epis, 0..) |e, ei| if (e.key.eql(st.key)) {
                    d.stop_epi[si] = @intCast(ei);
                };
                switch (st.key.kind) {
                    .exit0, .exit1 => {
                        const n: usize = if (st.key.kind == .exit0) 0 else 1;
                        d.exit_must[n] = &d.stops[si].must;
                        d.exit_epi[n] = d.stop_epi[si];
                    },
                    .exit_other => {
                        if (d.other_must) |*m| m.setIntersection(st.must) else d.other_must = try st.must.clone(self.gpa);
                    },
                    else => {},
                }
            }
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
                self.trace_len = fw.buffered().len;
                self.trace_held = pc;
            } else |_| {
                // Longer than the buffer: write it now, unheld.
                if (self.trace_sync) |t| t.flush() catch {};
                if (self.trace_out) |w| self.arch.writeTrace(w, pc) catch {};
                self.trace_held = null;
            }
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
            if (self.space.last_fault) |f| if (f.kind == kind and f.va == va and (kind == .fetch or f.err == err)) {
                self.space.last_fault = null;
                return .{ .kind = kind, .va = va, .pa = f.pa, .pc = pc, .err = f.err };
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
                if (self.trace_out) |w| self.arch.writeTrace(w, pc) catch {};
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
            // A trace calls this where a block boundary used to be.
            if (comptime @hasDecl(Arch, "setClockHook")) self.arch.setClockHook(self.clockHook());
            if (comptime @hasDecl(Arch, "monitorPtr")) self.env.monitor = self.arch.monitorPtr();
            self.env.tlb = if (self.fast_mem) self.space.tlbPtr() else null;
            self.env.budget = max_insns;
            self.env.break_armed = false;
            self.last_exit = .none;
            self.env.on_retire = if (self.tracing()) .{ .ctx = self, .func = onRetire } else null;
            // Direct chaining skips the loop between blocks: only when
            // nothing attached wants to see each boundary or instruction
            // (the test `needsExact` and `traceUsable` make per block).
            self.chain_quiet = self.jit_chain and self.chain and
                self.env.on_retire == null and self.env.taint == null and self.env.breaks == null and
                self.env.on_insn == null and !self.debug_exact and self.coverage == null and
                self.on_block == null and self.on_pc == null and self.stop_at == null and
                self.space.models == null;
            defer if (self.tracing()) {
                const held = self.trace_held != null;
                self.traceRelease();
                if (held) if (self.trace_rec) |r| r.release();
                if (self.trace_out) |w| w.flush() catch {};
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
                const resume_at = self.resume_at;
                self.resume_at = .fresh;
                // One machine clock per block: a run resumed in the middle
                // of one (`after_hooks`) keeps the clock that block began
                // with, or a device read in the rest of it would see time
                // the uninterrupted run did not.
                if (resume_at != .after_hooks) self.clock = self.env.retired +% self.sleep_offset;
                if (resume_at == .fresh) {
                    if (self.timer) |t| t.service(t.ctx, self.clock);
                    if (self.health) |h| if (h.func(h.ctx)) |m| return .{ .plugin_error = m };
                    const pc_before = self.arch.pc();
                    const before = self.arch.beforeBlock(self.space, self.clock, self.settler());
                    // An exception taken at this boundary means the block
                    // did not run into its successor: the pc is a
                    // handler's. Counting that as a chain would join a
                    // block to a handler and later run the handler inline,
                    // with no stacking and no exception return.
                    if (self.arch.pc() != pc_before) self.last_exit = .none;
                    // An exception taken between instructions belongs, in the
                    // trace, to the line of the instruction before it.
                    if (self.trace_held) |held| if (self.arch.pc() != pc_before) {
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
                        var wake: ?u64 = self.arch.wakeDeadline(self.clock);
                        if (self.timer) |t| if (t.nextDeadline(t.ctx)) |d| {
                            wake = if (wake) |w| @min(w, d) else d;
                        };
                        const w = wake orelse return self.arch.sleepStop();
                        // A guest waiting for console input that may yet
                        // come (live, or later in a replayed log) is not a
                        // timer spinning: it may sleep as long as it likes.
                        if (idle_wakes >= (1 << 20)) {
                            if (!self.space.console_in.awaiting()) return self.arch.sleepStop();
                            idle_wakes = 0;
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
                const gen_before = self.link_gen;
                const found = self.find(pc, self.arch.mode()) catch |e| {
                    switch (e) {
                        error.FetchFault => {
                            // Which halfword failed, and why: a Thumb-2
                            // instruction can straddle into another page,
                            // and then the faulting address is not the
                            // instruction's own. The fault registers want
                            // the address that failed; the exception
                            // return address is still the instruction.
                            const rec = self.space.last_fault;
                            const va = if (rec) |f| (if (f.kind == .fetch) f.va else pc) else pc;
                            const err = if (rec) |f| (if (f.kind == .fetch) f.err else error.Unmapped) else error.Unmapped;
                            if (self.arch.onMemFault(self.fault(.fetch, va, pc, err))) |s| return s;
                            // The fetch faulted: no `insn_start` ran, so
                            // this one still owes the budget. Its trace
                            // line holds the state the fault left -- unless
                            // the arch counts, as QEMU does for it, no
                            // instruction for a fetch that never ran
                            // (RISC-V: the trap changes no register a line
                            // shows, and icount leaves it out).
                            const counted = comptime !@hasDecl(Arch, "fetch_fault_uncounted");
                            // Uncounted, the fault's state belongs to the
                            // line of the instruction before (QEMU's: x86's
                            // CALL into an NX page shows the #PF taken), as
                            // an exception taken between blocks does.
                            if (!counted) if (self.trace_held) |held| {
                                if (self.trace_rec) |r| r.rehold(self.env.state);
                                self.traceHold(held);
                            };
                            if (self.retireFault(pc, true, false, counted)) |stop| return stop;
                            continue;
                        },
                        error.LifterError => return .{ .lifter_error = pc },
                        else => return e,
                    }
                };
                // A lookup that dropped blocks (a stale one, or the whole
                // cache at its cap) may have dropped the one just left.
                if (self.link_gen != gen_before) came_from = .none;

                // A chain that keeps repeating is worth joining into one
                // block (M12.P S1). Counted on the predecessor, which is
                // where the join will hang.
                // Two compares rather than a call for every dispatch: a
                // chain is only worth looking at once both ends are hot
                // and the run is long enough to repay a join.
                if (self.trace_opt and found.runs >= self.hot and self.stats.blocks_run >= self.trace_warmup) {
                    self.noteChain(came_from, found) catch {};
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
                    if (!use_opt or p.tb.opt.?.exit_succ[p.n] != tb) self.settle();
                }
                // The exit that led here may now jump straight into this
                // block's machine code next time (M12.P S4 step 5): if it
                // owes no deferred writes, and this block is in its last
                // optimised form, compiled, and not a trace (which has its
                // own test of how far it may run).
                link: {
                    if (comptime !@hasDecl(Arch, "quietBoundary")) break :link;
                    if (!self.chain_quiet or came_from != .direct) break :link;
                    const d = came_from.direct;
                    if (!use_opt or tb.trace_blocks != 0 or tb.hot_written) break :link;
                    if (self.optimize and tb.runs < self.defer_after) break :link;
                    if (tb.fast == null or self.jit == null) break :link;
                    if (self.jit.?.entry(&tb.fast.?) == null) break :link;
                    const from = d.tb.opt orelse break :link;
                    if (from.deferred.exit_epi[d.slot] != null) break :link;
                    d.tb.links[d.slot] = self.linkTo(tb) orelse break :link;
                }
                const block = if (use_opt) &tb.opt.?.block else &tb.raw;
                self.chain_tb = null;
                self.env.stop_retired = if (exact) self.deadlineInside(tb) else null;
                const result = if (use_opt and tb.fast != null and tb.fast.?.state == self.env.state.ptr)
                    try self.runCompact(tb, block)
                else if (use_opt and tb.opt.?.scratch.len != 0)
                    try interp.run(block, &self.env, tb.opt.?.scratch)
                else
                    try interp.run(block, &self.env, self.scratch.items);
                self.env.stop_retired = null;
                // Machine code may have chained on: the exit, or the stop,
                // is the last block's.
                const ran = self.chain_tb orelse tb;
                const ran_block = if (ran == tb) block else &ran.opt.?.block;
                self.chain_tb = null;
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
                if (self.space.models) |m| {
                    if (m.pending.items.len != 0) inferPending(ran_block, m);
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
