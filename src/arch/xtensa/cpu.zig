//! The Xtensa CPU (PLAN.md M20, Xtensa): the register file and its window,
//! the special registers, exceptions and interrupts (XEA2), the timers,
//! and the engine interface, as QEMU's target/xtensa has them for a core
//! configuration -- `Core(cfg)` is the CPU of one.

const std = @import("std");
const Allocator = std.mem.Allocator;

const ir = @import("../../ir.zig");
const interp = ir.interp;
const emu = @import("../../emu.zig");
const AddressSpace = emu.space.AddressSpace;
const Stop = emu.engine.Stop;
const TranslateError = emu.engine.TranslateError;

const config = @import("config.zig");
const Config = config.Config;
const SR = config.SR;
const lift = @import("lift.zig");
const PS = lift.PS;
const Mode = lift.Mode;
const Cause = lift.Cause;
const HelperId = lift.HelperId;
const mmu_mod = @import("mmu.zig");

pub const State = lift.State;

pub const Options = struct {
    fault_log: ?*std.Io.Writer = null,
    stop_on_fault: bool = false,
    /// Time, as QEMU keeps it under -icount: each instruction `tick_ns` ns
    /// of virtual time. CCOUNT counts the core's clock (`Config.clock_hz`).
    tick_ns: u32 = 1,
    exact_time: bool = false,
    /// a2 at reset: the board's boot parameter tags.
    boot_a2: u32 = 0,
};

/// Window exception vectors' offsets from VECBASE.
const Win = struct {
    const of4: u32 = 0x000;
    const uf4: u32 = 0x040;
    const of8: u32 = 0x080;
    const uf8: u32 = 0x0c0;
    const of12: u32 = 0x100;
    const uf12: u32 = 0x140;
};

pub fn Core(comptime cfg: Config) type {
    return struct {
        pub const config_ = cfg;
        const L = lift.Lifter(cfg);
        const Mmu = mmu_mod.Mmu(cfg);
        const nframes = cfg.nareg / 4;

        /// What the CPU keeps outside the IR's state.
        pub const Regs = extern struct {
            /// The physical address registers (the window's 16 are in
            /// `State.a` while it is current).
            phys: [cfg.nareg]u32 = @splat(0),
            /// CCOUNT as QEMU computes it: a base plus the clock's ticks since
            /// `time_base` ns; CCOMPAREn's deadlines (ns; max: none).
            ccount_base: u32 = 0,
            time_base: u64 = 0,
            deadline: [3]u64 = @splat(std.math.maxInt(u64)),
            /// The clock at which the earliest deadline falls.
            timer_due: u64 = std.math.maxInt(u64),
            /// Virtual time less the machine clock's (ns): a wake from WAITI
            /// lands on the deadline itself, and QEMU's yield after a CCOMPARE
            /// or CCOUNT write takes an instruction's time with none run.
            adj: i64 = 0,
            /// That yield is due before the next instruction.
            yield_due: bool = false,
            sleep_at: u64 = 0,
        };

        pub const Cpu = struct {
            state: State = .{},
            regs: Regs = .{},
            mmu: Mmu = .{},
            space: *AddressSpace,
            opts: Options,
            stop: ?Stop = null,
            deferred_stop: ?Stop = null,
            redirect: bool = false,
            exc_timed: bool = false,
            trace_events: ?emu.trace.EventSink = null,
            sleeping: bool = false,
            sleep_pc: u64 = 0,
            clock_hook: ?emu.engine.ClockHook = null,
            monitor: interp.Monitor = .{},
            unalign_trap: bool = false,
            exit_request: bool = false,
            last_retired: u64 = 0,
            remap: u2 = 0,

            pub const Core = struct {
                state: State,
                regs: Regs,
                mmu: Mmu,
                deferred_stop: ?Stop,
                sleeping: bool,
                sleep_pc: u64,
                monitor: interp.Monitor,
                exit_request: bool,
                last_retired: u64,
            };

            pub fn saveCore(self: *const Cpu) Cpu.Core {
                return .{
                    .state = self.state,
                    .regs = self.regs,
                    .mmu = self.mmu,
                    .deferred_stop = self.deferred_stop,
                    .sleeping = self.sleeping,
                    .sleep_pc = self.sleep_pc,
                    .monitor = self.monitor,
                    .exit_request = self.exit_request,
                    .last_retired = self.last_retired,
                };
            }

            pub fn restoreCore(self: *Cpu, c: Cpu.Core) void {
                self.state = c.state;
                self.regs = c.regs;
                self.mmu = c.mmu;
                self.deferred_stop = c.deferred_stop;
                self.sleeping = c.sleeping;
                self.sleep_pc = c.sleep_pc;
                self.monitor = c.monitor;
                self.exit_request = c.exit_request;
                self.last_retired = c.last_retired;
                self.stop = null;
                self.redirect = false;
                self.remap = 3;
                self.space.tlb.flush();
            }

            pub fn create(gpa: Allocator, space: *AddressSpace, opts: Options) !*Cpu {
                const self = try gpa.create(Cpu);
                self.* = .{ .space = space, .opts = opts };
                space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe };
                space.tlb.flush();
                return self;
            }

            pub fn destroy(self: *Cpu, gpa: Allocator) void {
                if (self.space.mmu) |m| if (m.ctx == @as(*anyopaque, self)) {
                    self.space.mmu = null;
                };
                gpa.destroy(self);
            }

            /// QEMU's reset (xtensa_cpu_reset_hold): PS 0x1f, VECBASE, ATOMCTL,
            /// CONFIGID, the MMU's reset state; then the board's a2.
            pub fn resetAt(self: *Cpu, entry: u64) ?Stop {
                self.state = .{};
                self.regs = .{};
                const sr = &self.state.sr;
                sr[SR.PS] = 0x1f;
                sr[SR.VECBASE] = cfg.vecbase;
                sr[SR.ATOMCTL] = if (cfg.atomctl) 0x28 else 0x15;
                sr[SR.CONFIGID0] = cfg.configid[0];
                sr[SR.CONFIGID1] = cfg.configid[1];
                self.mmu.reset(&self.state.sr);
                self.state.a[2] = self.opts.boot_a2;
                self.state.pc = @truncate(entry);
                self.stop = null;
                self.deferred_stop = null;
                self.sleeping = false;
                self.monitor.clear();
                self.exit_request = false;
                self.last_retired = 0;
                self.mappingChanged();
                return null;
            }

            fn mappingChanged(self: *Cpu) void {
                self.space.tlb.flush();
                self.remap = 3;
            }

            pub fn takeRemap(self: *Cpu) u2 {
                defer self.remap = 0;
                return self.remap;
            }

            pub fn codeHalf(va: u64) u1 {
                return @truncate(va >> 31);
            }

            // -- the MMU ----------------------------------------------------

            fn mmuTranslate(ctx: *anyopaque, va: u64, kind: emu.space.AccessKind, unpriv: bool) emu.space.AccessError!u64 {
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                const ring = if (unpriv) self.ringOf() else self.cringOf();
                defer self.takeDirty();
                return self.mmu.translate(&self.state.sr, @truncate(va), kind, ring, self.space) catch {
                    return error.Translation;
                };
            }

            fn mmuProbe(ctx: *anyopaque, page: u64, kind: emu.space.AccessKind) ?u64 {
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                return self.mmu.probe(&self.state.sr, @truncate(page), kind, self.cringOf());
            }

            /// A TLB entry changed (an autorefill, a WxTLB, an IxTLB): QEMU
            /// flushes the pages; ladybug forgets the fast path's translations
            /// and checks blocks again.
            fn takeDirty(self: *Cpu) void {
                if (!self.mmu.dirty) return;
                self.mmu.dirty = false;
                self.mappingChanged();
            }

            fn ringOf(self: *const Cpu) u2 {
                if (cfg.mmu != .ptp) return 0;
                return @truncate((self.state.sr[SR.PS] & PS.ring) >> PS.ring_shift);
            }

            fn cringOf(self: *const Cpu) u2 {
                if (self.state.sr[SR.PS] & PS.excm != 0) return 0;
                return self.ringOf();
            }

            // -- the window -------------------------------------------------

            fn wbBound(v: u32) u32 {
                return v & (nframes - 1);
            }

            fn wsBit(v: u32) u32 {
                return @as(u32, 1) << @intCast(wbBound(v));
            }

            fn syncPhysFromWindow(self: *Cpu) void {
                const base = self.state.sr[SR.WINDOWBASE] * 4;
                for (0..16) |i| self.regs.phys[(base + i) % cfg.nareg] = self.state.a[i];
            }

            fn syncWindowFromPhys(self: *Cpu) void {
                const base = self.state.sr[SR.WINDOWBASE] * 4;
                for (0..16) |i| self.state.a[i] = self.regs.phys[(base + i) % cfg.nareg];
            }

            fn rotateAbs(self: *Cpu, pos: u32) void {
                self.syncPhysFromWindow();
                self.state.sr[SR.WINDOWBASE] = wbBound(pos);
                self.syncWindowFromPhys();
            }

            fn rotate(self: *Cpu, delta: u32) void {
                self.rotateAbs(self.state.sr[SR.WINDOWBASE] +% delta);
            }

            fn replicatedWs(self: *const Cpu) u32 {
                const ws = self.state.sr[SR.WINDOWSTART];
                return ws | (ws << nframes);
            }

            /// The physical register file, window synced (for a dump).
            pub fn physRegs(self: *Cpu) [cfg.nareg]u32 {
                if (cfg.windowed) self.syncPhysFromWindow();
                return self.regs.phys;
            }

            // -- exceptions and interrupts -----------------------------------

            fn vector(self: *const Cpu, off: u32) u32 {
                return self.state.sr[SR.VECBASE] +% off;
            }

            /// QEMU's exception_cause: EPC1 (or DEPC, a double exception, with
            /// EXCM already set), EXCCAUSE, EXCM, the vector.
            fn excCause(self: *Cpu, at: u32, cause: u32) void {
                const sr = &self.state.sr;
                var off: u32 = undefined;
                if (sr[SR.PS] & PS.excm != 0) {
                    sr[SR.DEPC] = at;
                    off = cfg.vec_double;
                } else {
                    sr[SR.EPC1] = at;
                    off = if (sr[SR.PS] & PS.um != 0) cfg.vec_user else cfg.vec_kernel;
                }
                sr[SR.EXCCAUSE] = cause;
                sr[SR.PS] |= PS.excm;
                self.enter(at, off, cause);
            }

            fn enter(self: *Cpu, src: u32, off: u32, number: u32) void {
                self.state.pc = self.vector(off);
                self.space.tlb.flush();
                if (self.trace_events) |t| t.emit(.{ .kind = .exception_entry, .number = number, .from = src, .to = self.state.pc });
            }

            fn logFault(self: *Cpu, what: []const u8, at: u64, cause: u32) void {
                if (self.opts.fault_log) |w| {
                    w.print("fault: {s} at pc=0x{x:0>8} (cause {d})\n", .{ what, at, cause }) catch {};
                    w.flush() catch {};
                }
            }

            /// The interrupt level the core would take now (QEMU's
            /// check_interrupts), 0 for none.
            fn pendingLevel(self: *const Cpu) u32 {
                const sr = &self.state.sr;
                var minlevel = self.cintlevel();
                const set = sr[SR.INTSET] & (sr[SR.INTENABLE] | comptime cfg.typeMask(.nmi));
                if (minlevel >= cfg.nmi_level) minlevel = cfg.nmi_level - 1;
                var level: u32 = cfg.nlevel;
                while (level > minlevel) : (level -= 1) {
                    if (levelMask(level) & set != 0) return level;
                }
                return 0;
            }

            fn levelMask(level: u32) u32 {
                inline for (1..8) |l| if (l == level) return comptime cfg.levelMask(l);
                return 0;
            }

            fn cintlevel(self: *const Cpu) u32 {
                const ps = self.state.sr[SR.PS];
                var level = ps & PS.intlevel;
                if (ps & PS.excm != 0 and cfg.excm_level > level) level = cfg.excm_level;
                return level;
            }

            /// QEMU's handle_interrupt for `level`.
            fn takeInterrupt(self: *Cpu, level: u32) void {
                const sr = &self.state.sr;
                const at = self.state.pc;
                const ok = (level > self.cintlevel() and level <= cfg.nlevel and
                    levelMask(level) & sr[SR.INTSET] & sr[SR.INTENABLE] != 0) or level == cfg.nmi_level;
                if (!ok) return;
                if (level > 1) {
                    sr[SR.EPC1 + level - 1] = at;
                    sr[SR.EPS2 + level - 2] = sr[SR.PS];
                    sr[SR.PS] = (sr[SR.PS] & ~PS.intlevel) | level | PS.excm;
                    if (level == cfg.nmi_level) sr[SR.INTSET] &= ~comptime cfg.typeMask(.nmi);
                    self.enter(at, cfg.vec_level[level], 0x80000000 | level);
                } else {
                    sr[SR.EXCCAUSE] = Cause.level1_interrupt;
                    var off: u32 = undefined;
                    if (sr[SR.PS] & PS.excm != 0) {
                        sr[SR.DEPC] = at;
                        off = cfg.vec_double;
                    } else {
                        sr[SR.EPC1] = at;
                        off = if (sr[SR.PS] & PS.um != 0) cfg.vec_user else cfg.vec_kernel;
                    }
                    sr[SR.PS] |= PS.excm;
                    self.enter(at, off, 0x80000001);
                }
            }

            // -- time ------------------------------------------------------------

            /// Virtual time (ns) as the instruction after `t` retired ones sees it.
            fn nsAt(self: *const Cpu, t: u64) u64 {
                return @intCast(@as(i64, @intCast((t + 1) * self.opts.tick_ns)) + self.regs.adj);
            }

            fn now(self: *const Cpu) u64 {
                return self.nsAt(self.last_retired);
            }

            const period_ns: u64 = std.time.ns_per_s / cfg.clock_hz;

            fn ccountAt(self: *const Cpu, ns: u64) u32 {
                return self.regs.ccount_base +% @as(u32, @truncate((ns - self.regs.time_base) / period_ns));
            }

            /// The first machine clock at or past virtual time `ns`.
            fn clockFor(self: *const Cpu, ns: u64) u64 {
                const tick = self.opts.tick_ns;
                const rel = @as(i64, @intCast(ns)) - self.regs.adj;
                if (rel <= 0) return 0;
                return (@as(u64, @intCast(rel)) + tick - 1) / tick;
            }

            fn syncClock(self: *Cpu) void {
                if (!self.opts.exact_time) return;
                if (self.clock_hook) |h| {
                    h.func(h.ctx);
                    self.last_retired = h.now.*;
                }
            }

            fn updateCcount(self: *Cpu) u64 {
                const ns = self.now();
                self.state.sr[SR.CCOUNT] = self.ccountAt(ns);
                return ns;
            }

            /// QEMU's update_ccompare: the timer's interrupt down, and its
            /// deadline CCOMPARE - CCOUNT ticks on (2^32 for none).
            fn updateCcompare(self: *Cpu, i: usize) void {
                const sr = &self.state.sr;
                sr[SR.INTSET] &= ~(@as(u32, 1) << @intCast(cfg.timerint[i]));
                const ns = self.updateCcount();
                const dcc: u64 = @as(u64, sr[SR.CCOMPARE0 + i] -% sr[SR.CCOUNT] -% 1) + 1;
                self.regs.deadline[i] = ns + dcc * period_ns;
                if (self.opts.exact_time) self.regs.yield_due = true;
                self.recomputeDue();
                self.exit_request = true;
            }

            fn recomputeDue(self: *Cpu) void {
                var due: u64 = std.math.maxInt(u64);
                for (0..cfg.timerint.len) |i| {
                    if (self.regs.deadline[i] != std.math.maxInt(u64)) due = @min(due, self.clockFor(self.regs.deadline[i]));
                }
                self.regs.timer_due = due;
            }

            // -- engine interface ----------------------------------------------

            pub fn stateBytes(self: *Cpu) []u8 {
                return std.mem.asBytes(&self.state);
            }

            pub fn pc(self: *Cpu) u64 {
                return self.state.pc;
            }

            pub const fetch_fault_uncounted = {};

            /// What `pc`, `mode` and `beforeBlock` read between blocks (the
            /// interrupt check: INTSET, INTENABLE, PS).
            pub const engine_state: []const [2]u32 = &.{
                .{ lift.off_pc, 4 },
                .{ lift.offSr(SR.INTSET), 12 },
                .{ lift.offSr(SR.LBEG), 12 },
                .{ lift.offSr(SR.LITBASE), 4 },
                .{ lift.offSr(SR.WINDOWBASE), 8 },
                .{ lift.offSr(SR.CPENABLE), 4 },
                .{ lift.offSr(SR.PS), 4 },
            };

            pub fn restoreState(self: *Cpu, at: u64, extra: u64) void {
                _ = extra;
                self.state.pc = @truncate(at);
            }

            /// QEMU's TB flags and cs_base (`lift.Mode`).
            pub fn mode(self: *Cpu) u64 {
                const sr = &self.state.sr;
                const ps = sr[SR.PS];
                var m: u64 = self.ringOf();
                if (ps & PS.excm != 0) {
                    m |= Mode.excm;
                } else if (cfg.loops) {
                    const lend_dist = sr[SR.LEND] -% (self.state.pc & ~@as(u32, 0xfff));
                    if (lend_dist < 0x1000 + 3) {
                        const lbeg_off = sr[SR.LEND] -% sr[SR.LBEG];
                        var cs: u64 = lend_dist;
                        if (lbeg_off < 256) cs |= @as(u64, lbeg_off) << 16;
                        m |= cs << Mode.lend_shift;
                    }
                }
                if (cfg.extended_l32r and sr[SR.LITBASE] & 1 != 0) m |= Mode.litbase;
                if (self.cintlevel() < cfg.debug_level) m |= Mode.debug;
                if (cfg.coprocessor) m |= @as(u64, sr[SR.CPENABLE] & 0xff) << Mode.cpenable_shift;
                if (cfg.windowed and ps & (PS.woe | PS.excm) == PS.woe) {
                    const ws = self.replicatedWs() >> @intCast(sr[SR.WINDOWBASE] + 1);
                    const w: u64 = @ctz(ws | 8);
                    m |= (w << Mode.window_shift) | Mode.cwoe;
                    m |= @as(u64, (ps & PS.callinc) >> PS.callinc_shift) << Mode.callinc_shift;
                } else {
                    m |= @as(u64, 3) << Mode.window_shift;
                }
                return m;
            }

            pub fn translate(self: *Cpu, space: *AddressSpace, at: u64, m: u64, max_insns: u32, b: *ir.Block) TranslateError!void {
                _ = self;
                return L.translate(space, at, m, max_insns, b);
            }

            pub fn monitorPtr(self: *Cpu) *interp.Monitor {
                return &self.monitor;
            }

            pub fn trapUnalignedPtr(self: *Cpu) *const bool {
                return &self.unalign_trap;
            }

            pub fn exitRequestPtr(self: *Cpu) *bool {
                return &self.exit_request;
            }

            pub fn takeStop(self: *Cpu) ?Stop {
                defer self.stop = null;
                return self.stop;
            }

            pub fn redirected(self: *Cpu) bool {
                defer self.redirect = false;
                return self.redirect;
            }

            pub fn isSleeping(self: *Cpu) bool {
                return self.sleeping;
            }

            pub fn wakeDeadline(self: *Cpu, t: u64) ?u64 {
                _ = t;
                if (self.regs.timer_due == std.math.maxInt(u64)) return null;
                return self.regs.timer_due;
            }

            pub fn nextDue(self: *const Cpu) u64 {
                return self.regs.timer_due;
            }

            pub fn exceptionTimed(self: *Cpu) bool {
                defer self.exc_timed = false;
                return self.exc_timed;
            }

            pub fn exactTime(self: *const Cpu) bool {
                return self.opts.exact_time;
            }

            pub fn setClockHook(self: *Cpu, h: emu.engine.ClockHook) void {
                self.clock_hook = h;
            }

            pub fn sleepStop(self: *Cpu) Stop {
                return .{ .wfi = self.sleep_pc };
            }

            pub fn resyncClock(self: *Cpu, t: u64) void {
                self.last_retired = t;
            }

            /// A fetch, load or store failed: the exception QEMU raises for it
            /// (the MMU's cause, an alignment exception, a PIF address error
            /// for nothing at the physical address), EXCVADDR the address.
            pub fn onMemFault(self: *Cpu, f: emu.engine.MemFault) ?Stop {
                if (self.opts.stop_on_fault) {
                    return if (f.kind == .fetch) .{ .unmapped_fetch = f.va } else .{ .mem_fault = .{ .pc = f.pc, .addr = f.va, .kind = f.kind, .err = f.err } };
                }
                const cause: u32 = switch (f.err) {
                    error.Unaligned => Cause.alignment,
                    error.Translation => self.mmu.cause,
                    else => if (f.kind == .fetch) Cause.instr_pif_addr else Cause.load_store_pif_addr,
                };
                self.logFault("memory", f.pc, cause);
                self.state.sr[SR.EXCVADDR] = @truncate(f.va);
                self.excCause(@truncate(f.pc), cause);
                return null;
            }

            /// Between blocks: the timers, then an interrupt the core would
            /// take (which also wakes it from WAITI).
            pub fn beforeBlock(self: *Cpu, space: *AddressSpace, t: u64, settle: emu.engine.Settle) ?Stop {
                _ = space;
                if (self.deferred_stop) |s| {
                    self.deferred_stop = null;
                    return s;
                }
                self.last_retired = t;
                if (self.regs.yield_due) {
                    // QEMU's XTENSA_TBFLAG_YIELD under -icount: the next TB raises
                    // EXCP_YIELD having counted its instruction, which never runs.
                    self.regs.yield_due = false;
                    self.regs.adj += self.opts.tick_ns;
                    self.recomputeDue();
                }
                if (t >= self.regs.timer_due) {
                    for (0..cfg.timerint.len) |i| {
                        const d = self.regs.deadline[i];
                        if (d == std.math.maxInt(u64) or self.clockFor(d) > t) continue;
                        if (self.sleeping and t > self.regs.sleep_at and t == self.clockFor(d)) {
                            self.regs.adj = @as(i64, @intCast(d)) - @as(i64, @intCast(t * self.opts.tick_ns));
                        }
                        self.regs.deadline[i] = std.math.maxInt(u64);
                        self.state.sr[SR.INTSET] |= @as(u32, 1) << @intCast(cfg.timerint[i]);
                    }
                    self.recomputeDue();
                }
                const level = self.pendingLevel();
                if (level != 0) {
                    self.sleeping = false;
                    settle.run();
                    self.takeInterrupt(level);
                }
                return null;
            }

            pub fn writeTrace(self: *Cpu, w: *std.Io.Writer, at: u64) !void {
                return formatTrace(std.mem.asBytes(&self.state), 0, w, at);
            }

            pub fn traceFlags(self: *const Cpu) u32 {
                _ = self;
                return 0;
            }

            /// The pinned trace line (tests/firmware/oracle_xtensa.py): `pc
            /// a0-a15 sar ps`, and on a windowed core the loop registers, the
            /// window and MAC16's.
            pub fn formatTrace(bytes: []const u8, flags: u32, w: *std.Io.Writer, at: u64) std.Io.Writer.Error!void {
                _ = flags;
                var st: State = .{};
                const n = @min(bytes.len, @sizeOf(State));
                @memcpy(std.mem.asBytes(&st)[0..n], bytes[0..n]);
                try w.print("pc={x:0>8}", .{@as(u32, @truncate(at))});
                for (0..16) |i| try w.print(" a{d}={x:0>8}", .{ i, st.a[i] });
                try w.print(" sar={x:0>8} ps={x:0>8}", .{ st.sr[SR.SAR], st.sr[SR.PS] });
                if (cfg.windowed) {
                    try w.print(" lbeg={x:0>8} lend={x:0>8} lcount={x:0>8} wb={x:0>8} ws={x:0>8}", .{
                        st.sr[SR.LBEG], st.sr[SR.LEND], st.sr[SR.LCOUNT], st.sr[SR.WINDOWBASE], st.sr[SR.WINDOWSTART],
                    });
                    try w.print(" acclo={x:0>8} acchi={x:0>8} m0={x:0>8} m1={x:0>8} m2={x:0>8} m3={x:0>8}", .{
                        st.sr[SR.ACCLO], st.sr[SR.ACCHI], st.sr[SR.M0], st.sr[SR.M0 + 1], st.sr[SR.M0 + 2], st.sr[SR.M0 + 3],
                    });
                }
                try w.writeByte('\n');
            }

            pub fn status(self: *const Cpu) u64 {
                return self.state.sr[SR.PS];
            }

            pub fn regSink(self: *Cpu) emu.inject.RegSink {
                return .{ .ctx = self, .set = regSet };
            }

            fn regSet(ctx: *anyopaque, reg: u8, value: u64) void {
                const self: *Cpu = @ptrCast(@alignCast(ctx));
                if (reg < 16) self.state.a[reg] = @truncate(value);
            }

            pub fn irqSink(self: *Cpu) emu.plugin.IrqSink {
                return .{ .ctx = self, .func = irqLine };
            }

            /// A board interrupt line `irq` (an external interrupt number, as
            /// QEMU's extints): INTSET follows it, a level-type interrupt both
            /// ways, an edge-type one only up (QEMU's xtensa_set_irq).
            fn irqLine(ctx: ?*anyopaque, source: usize, irq: u32, level: bool) void {
                _ = source;
                const self: *Cpu = @ptrCast(@alignCast(ctx.?));
                if (irq >= cfg.extint.len) return;
                const n = cfg.extint[irq];
                const bit = @as(u32, 1) << @intCast(n);
                const was = self.state.sr[SR.INTSET];
                if (level) {
                    self.state.sr[SR.INTSET] |= bit;
                } else if (cfg.int_type[n] == .level) {
                    self.state.sr[SR.INTSET] &= ~bit;
                }
                if (self.state.sr[SR.INTSET] != was) self.exit_request = true;
            }

            // -- helpers ------------------------------------------------------

            fn from(ctx: ?*anyopaque) *Cpu {
                return @ptrCast(@alignCast(ctx.?));
            }

            fn stopWith(self: *Cpu, s: Stop) interp.HelperError {
                self.stop = s;
                return interp.HelperError.Stop;
            }

            /// Leave the block for the vector an exception set. QEMU raises
            /// every exception a helper finds by cpu_loop_exit, without
            /// rewinding icount: the instruction takes its time (only the
            /// memory faults rewind).
            fn leave(self: *Cpu) interp.HelperError {
                self.redirect = true;
                self.exc_timed = true;
                return interp.HelperError.Stop;
            }

            fn hException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const cause: u32 = @truncate(args[1]);
                self.logFault("exception", at, cause);
                if (self.opts.stop_on_fault and cause == Cause.illegal) {
                    return self.stopWith(.{ .undefined_instruction = .{ .pc = at, .insn = 0 } });
                }
                self.excCause(at, cause);
                // QEMU raises an illegal instruction and SYSCALL from the
                // translator without rewinding icount: they take their time.
                if (cause == Cause.illegal or cause == Cause.syscall or cause == Cause.privileged) self.exc_timed = true;
                return self.leave();
            }

            fn hDebugException(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const cause: u32 = @truncate(args[1]);
                const sr = &self.state.sr;
                const level = cfg.debug_level;
                sr[SR.DEBUGCAUSE] = cause;
                sr[SR.EPC1 + level - 1] = at;
                sr[SR.EPS2 + level - 2] = sr[SR.PS];
                sr[SR.PS] = (sr[SR.PS] & ~PS.intlevel) | PS.excm | level;
                self.enter(at, cfg.vec_level[level], 0x100 | cause);
                self.exc_timed = true;
                return self.leave();
            }

            fn hWindowCheck(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const sr = &self.state.sr;
                const wb = wbBound(sr[SR.WINDOWBASE]);
                const ws = self.replicatedWs() >> @intCast(sr[SR.WINDOWBASE] + 1);
                const n: u32 = @ctz(ws) + 1;
                self.rotate(n);
                sr[SR.PS] = (sr[SR.PS] & ~PS.owb) | (wb << PS.owb_shift) | PS.excm;
                sr[SR.EPC1] = at;
                const off: u32 = switch (@ctz(ws >> @intCast(n))) {
                    0 => Win.of4,
                    1 => Win.of8,
                    else => Win.of12,
                };
                self.enter(at, off, 0x200 | off);
                return self.leave();
            }

            fn hEntry(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const s: u32 = @truncate(args[1]);
                const imm: u32 = @truncate(args[2]);
                const sr = &self.state.sr;
                const callinc = (sr[SR.PS] & PS.callinc) >> PS.callinc_shift;
                self.state.a[(callinc << 2) | (s & 3)] = self.state.a[s] -% imm;
                const next = sr[SR.WINDOWBASE] +% callinc;
                sr[SR.WINDOWSTART] |= wsBit(next);
                self.rotateAbs(next);
                return 0;
            }

            fn hRetw(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const sr = &self.state.sr;
                const a0 = self.state.a[0];
                const n = (a0 >> 30) & 3;
                const wb = wbBound(sr[SR.WINDOWBASE]);
                const ws = sr[SR.WINDOWSTART];
                var m: u32 = 0;
                if (ws & wsBit(wb -% 1) != 0) {
                    m = 1;
                } else if (ws & wsBit(wb -% 2) != 0) {
                    m = 2;
                } else if (ws & wsBit(wb -% 3) != 0) {
                    m = 3;
                }
                if (n == 0 or (m != 0 and m != n)) {
                    self.excCause(at, Cause.illegal);
                    self.exc_timed = true;
                    return self.leave();
                }
                if (ws & wsBit(sr[SR.WINDOWBASE] -% n) == 0) {
                    self.rotate(0 -% n);
                    sr[SR.PS] = (sr[SR.PS] & ~PS.owb) | (wb << PS.owb_shift) | PS.excm;
                    sr[SR.EPC1] = at;
                    const off: u32 = switch (n) {
                        1 => Win.uf4,
                        2 => Win.uf8,
                        else => Win.uf12,
                    };
                    self.enter(at, off, 0x200 | off);
                    return self.leave();
                }
                sr[SR.WINDOWSTART] &= ~(@as(u32, 1) << @intCast(sr[SR.WINDOWBASE] & 31));
                const target = (at & 0xc0000000) | (a0 & 0x3fffffff);
                self.rotate(0 -% n);
                return target;
            }

            fn hMovsp(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const sr = &self.state.sr;
                const wb = sr[SR.WINDOWBASE];
                if (sr[SR.WINDOWSTART] & (wsBit(wb -% 3) | wsBit(wb -% 2) | wsBit(wb -% 1)) == 0) {
                    self.excCause(at, Cause.alloca);
                    return self.leave();
                }
                return 0;
            }

            fn hRotw(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                self.rotateAbs(self.state.sr[SR.WINDOWBASE] +% @as(u32, @truncate(args[0])));
                return 0;
            }

            fn hRsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const n: u32 = @truncate(args[0]);
                self.syncClock();
                _ = self.updateCcount();
                return self.state.sr[n];
            }

            fn hWsr(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const n: u32 = @truncate(args[0]);
                const v: u32 = @truncate(args[1]);
                const sr = &self.state.sr;
                switch (n) {
                    SR.WINDOWBASE => self.rotateAbs(v),
                    SR.RASID => {
                        sr[SR.RASID] = (v & 0xffffff00) | 1;
                        self.mappingChanged();
                    },
                    SR.CCOUNT => {
                        self.syncClock();
                        _ = self.updateCcount();
                        self.regs.ccount_base +%= v -% sr[SR.CCOUNT];
                        for (0..cfg.timerint.len) |i| self.updateCcompare(i);
                    },
                    SR.CCOMPARE0, SR.CCOMPARE0 + 1, SR.CCOMPARE0 + 2 => {
                        const i = n - SR.CCOMPARE0;
                        if (i >= cfg.timerint.len) return 0;
                        self.syncClock();
                        sr[n] = v;
                        self.updateCcompare(i);
                    },
                    SR.INTSET => sr[SR.INTSET] |= v & comptime cfg.typeMask(.software),
                    SR.IBREAKENABLE => sr[n] = v & ((@as(u32, 1) << @intCast(cfg.nibreak)) - 1),
                    SR.INTCLEAR => sr[SR.INTSET] &= ~(v & comptime (cfg.typeMask(.software) | cfg.typeMask(.edge))),
                    else => sr[n] = v,
                }
                self.exit_request = true;
                return 0;
            }

            fn hRfx(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const o: u32 = @truncate(args[0]);
                const level: u32 = @truncate(args[1]);
                const sr = &self.state.sr;
                self.space.tlb.flush();
                switch (o) {
                    lift.Rfx.rfe => {
                        sr[SR.PS] &= ~PS.excm;
                        return sr[SR.EPC1];
                    },
                    lift.Rfx.rfde => return sr[SR.DEPC],
                    lift.Rfx.rfwo, lift.Rfx.rfwu => {
                        sr[SR.PS] &= ~PS.excm;
                        const bit = @as(u32, 1) << @intCast(sr[SR.WINDOWBASE] & 31);
                        if (o == lift.Rfx.rfwo) sr[SR.WINDOWSTART] &= ~bit else sr[SR.WINDOWSTART] |= bit;
                        self.rotateAbs((sr[SR.PS] & PS.owb) >> PS.owb_shift);
                        return sr[SR.EPC1];
                    },
                    else => {
                        sr[SR.PS] = sr[SR.EPS2 + level - 2];
                        return sr[SR.EPC1 + level - 1];
                    },
                }
            }

            fn hRsil(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const sr = &self.state.sr;
                const old = sr[SR.PS];
                sr[SR.PS] = (old & ~PS.intlevel) | @as(u32, @truncate(args[0]));
                return old;
            }

            fn hWaiti(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const next: u32 = @truncate(args[0]);
                const sr = &self.state.sr;
                self.state.pc = next;
                sr[SR.PS] = (sr[SR.PS] & ~PS.intlevel) | @as(u32, @truncate(args[1]));
                if (self.pendingLevel() != 0) return 0;
                self.syncClock();
                self.sleeping = true;
                self.sleep_pc = next;
                self.regs.sleep_at = self.last_retired + 1;
                return 0;
            }

            fn hCheckAtomctl(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const va: u32 = @truncate(args[1]);
                const res = self.mmu.lookup(&self.state.sr, va, .write, self.cringOf(), self.space);
                self.takeDirty();
                const attr = res catch {
                    self.state.sr[SR.EXCVADDR] = va;
                    self.excCause(at, self.mmu.cause);
                    return self.leave();
                };
                if (!attr.read or !attr.write) {
                    self.state.sr[SR.EXCVADDR] = va;
                    self.excCause(at, 29);
                    return self.leave();
                }
                // ATOMCTL's field for the page's cache attribute (QEMU's
                // check_atomctl) -- the bypass field with no data cache;
                // isolated memory always fails.
                const atomctl = self.state.sr[SR.ATOMCTL];
                const field: u32 = if (attr.isolate) 0 else if (!cfg.dcache) atomctl & 3 else switch (attr.cache) {
                    .bypass => atomctl & 3,
                    .wt => (atomctl >> 2) & 3,
                    .wb => (atomctl >> 4) & 3,
                    .none => 1,
                };
                if (field == 0) {
                    self.state.sr[SR.EXCVADDR] = va;
                    self.excCause(at, Cause.load_store_error);
                    return self.leave();
                }
                return 0;
            }

            fn hItlbHit(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const at: u32 = @truncate(args[0]);
                const va: u32 = @truncate(args[1]);
                const res = self.mmu.translate(&self.state.sr, va, .fetch, self.cringOf(), self.space);
                self.takeDirty();
                _ = res catch {
                    self.state.sr[SR.EXCVADDR] = va;
                    self.excCause(at, self.mmu.cause);
                    return self.leave();
                };
                return 0;
            }

            fn hPsWritten(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const old: u32 = @truncate(args[0]);
                const old_cring: u32 = if (old & PS.excm != 0) 0 else (old & PS.ring) >> PS.ring_shift;
                if (old_cring != self.cringOf()) self.space.tlb.flush();
                return 0;
            }

            fn hTlb(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const o: u32 = @truncate(args[0]);
                const a: u32 = @truncate(args[1]);
                const b: u32 = @truncate(args[2]);
                const r = self.mmu.op(&self.state.sr, o, a, b, self.cringOf(), self.space) catch {
                    // PxTLB of nothing mapped raises the MMU's exception.
                    self.state.sr[SR.EXCVADDR] = a;
                    self.excCause(self.state.pc, self.mmu.cause);
                    return self.leave();
                };
                self.takeDirty();
                return r;
            }

            fn hClockSync(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                _ = ctx;
                _ = args;
                return 0;
            }

            const helper_table = blk: {
                const impl = .{
                    .exception = hException,
                    .debug_exception = hDebugException,
                    .window_check = hWindowCheck,
                    .entry = hEntry,
                    .retw = hRetw,
                    .movsp = hMovsp,
                    .rotw = hRotw,
                    .rsr = hRsr,
                    .wsr = hWsr,
                    .rfx = hRfx,
                    .rsil = hRsil,
                    .waiti = hWaiti,
                    .check_atomctl = hCheckAtomctl,
                    .itlb_hit = hItlbHit,
                    .ps_written = hPsWritten,
                    .tlb = hTlb,
                    .clock_sync = hClockSync,
                };
                const ids = std.enums.values(HelperId);
                var t: [ids.len]interp.Helper = undefined;
                for (ids) |id| t[@intFromEnum(id)] = @field(impl, @tagName(id));
                break :blk t;
            };

            pub fn helpers(self: *Cpu) []const interp.Helper {
                _ = self;
                return &helper_table;
            }

            pub fn clockSyncHelper() u64 {
                return @intFromEnum(HelperId.clock_sync);
            }
        };
    };
}
