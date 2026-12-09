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
const dec = @import("decode.zig");
const sf = @import("../../ir/softfloat.zig");
const esp32 = @import("esp32.zig");
const tie = @import("tie.zig");
const esp32s3 = @import("esp32s3.zig");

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
    /// PRID (the ESP32's 0xcdcd and 0xabab), and the core's number.
    prid: u32 = 0,
    index: u8 = 0,
};

/// QEMU's Clock: the period in units of 2^-32 ns (CLOCK_PERIOD_FROM_HZ).
pub fn clockPeriod(hz: u64) u64 {
    if (hz == 0) return 0;
    return (@as(u64, std.time.ns_per_s) << 32) / hz;
}

/// clock_ns_to_ticks: (ns << 32) / period, truncated to 64 bits.
pub fn nsToTicks(period: u64, ns: u64) u64 {
    if (period == 0) return 0;
    return @truncate((@as(u128, ns) << 32) / period);
}

/// clock_ticks_to_ns: (period * ticks) >> 32, INT64_MAX past 2^63.
pub fn ticksToNs(period: u64, ticks: u64) u64 {
    const p = @as(u128, period) * ticks;
    if (p >> 95 != 0) return std.math.maxInt(i64);
    return @truncate(p >> 32);
}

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
        /// The SoC blocks the cores share: the ESP32-S3's or the ESP32's.
        const SocMod = if (cfg.tie) esp32s3 else esp32;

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
            /// The core's clock (QEMU's clk-in): its period, 2^-32 ns units.
            period: u64 = clockPeriod(cfg.clock_hz),
            /// RunStall (the ESP32's DPORT and RTC_CNTL): halted, no work.
            stalled: bool = false,
            /// A reset this core asked for (the ESP32's RTC_CNTL, DPORT) waits
            /// for the clock to move on (`waitForReset`), or is let go with
            /// nothing to wait for (`releaseReset`).
            reset_wait: bool = false,
            reset_go: bool = false,
            /// The ESP32-S3's TIE state (tie.zig), on a core that has it.
            tie: [if (cfg.tie) 1 else 0]tie.State = @splat(.{}),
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
            /// The ESP32's SoC blocks the cores share (core 0 owns it).
            soc: ?*SocMod.Soc = null,
            /// Several cores: the one whose `adj` is the machine's (the
            /// virtual time offset is one for all, QEMU's icount bias).
            primary: ?*Cpu = null,
            /// A yield took its instruction's time: the turn ends there.
            yielded: bool = false,

            pub const Core = struct {
                state: State,
                regs: Regs,
                mmu: Mmu,
                soc: SocMod.State,
                deferred_stop: ?Stop,
                sleeping: bool,
                sleep_pc: u64,
                monitor: interp.Monitor,
                exit_request: bool,
                last_retired: u64,
            };

            /// The copies between `Cpu` and `Core` (src/emu/snapcopy.zig),
            /// and every field that is not snapshot state, with why.
            pub const snap = emu.snapcopy.Copy(Cpu, Cpu.Core, .{
                // The shared SoC blocks' state, which core 0 carries.
                .custom = &.{"soc"},
                .not_state = &.{
                    // Configuration and wiring, the same before and after.
                    "space",
                    "opts",
                    "clock_hook",
                    "trace_events",
                    "primary",
                    // Never set: every misaligned access is the lifter's.
                    "unalign_trap",
                    // An engine poll: `afterRestore` sets it.
                    "remap",
                    // Raised by a helper and consumed before the next
                    // block: the stop, the redirect, an exception's timing.
                    "stop",
                    "redirect",
                    "exc_timed",
                    // Unused: the yield is `regs.yield_due` (PLAN.md M32
                    // ST-9).
                    "yielded",
                },
            });

            pub fn saveCore(self: *const Cpu) Cpu.Core {
                return snap.save(self);
            }

            pub fn saveCustom(self: *const Cpu, c: *Cpu.Core) void {
                c.soc = if (self.primary == null) if (self.soc) |sc| sc.st else .{} else .{};
            }

            pub fn restoreCore(self: *Cpu, c: Cpu.Core) void {
                snap.restore(self, &c);
            }

            /// What `restoreCore` derives once `Core`'s fields are back,
            /// and the SoC blocks' state (core 0's).
            pub fn afterRestore(self: *Cpu, c: *const Cpu.Core) void {
                if (self.primary == null) if (self.soc) |sc| sc.restoreState(c.soc);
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
                if (self.primary == null) if (self.soc) |sc| sc.destroy(gpa);
                gpa.destroy(self);
            }

            /// Core `index` of a machine with several, beside `primary`.
            pub fn createSecondary(gpa: Allocator, primary: *Cpu, index: u8, opts: Options) !*Cpu {
                const self = try gpa.create(Cpu);
                self.* = .{ .space = primary.space, .opts = opts, .primary = primary, .soc = primary.soc };
                self.opts.index = index;
                // The address space translates as core 0 does until its turn.
                primary.bindSpace();
                return self;
            }

            /// Its turn (several cores): the address space translates as this
            /// core does.
            pub fn bindSpace(self: *Cpu) void {
                self.space.mmu = .{ .ctx = self, .translate = mmuTranslate, .probe = mmuProbe };
            }

            /// The virtual time offset, the machine's (core 0 keeps it).
            fn adjPtr(self: *Cpu) *i64 {
                return if (self.primary) |p| &p.regs.adj else &self.regs.adj;
            }

            fn adjOf(self: *const Cpu) i64 {
                return if (self.primary) |p| p.regs.adj else self.regs.adj;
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
                if (cfg.memctl_mask) |m| sr[SR.MEMCTL] = 1 & m;
                sr[SR.PRID] = self.opts.prid;
                // The ESP32's SoC: the silicon resets CPENABLE to 0xff.
                if (cfg.fpu) sr[SR.CPENABLE] = 0xff;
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

            /// A reset as QEMU's xtensa_cpu_reset_hold does it -- which keeps
            /// the registers, the window, INTSET, INTENABLE and the timers --
            /// at the reset vector the static vector select names; then the
            /// ESP32's CPENABLE (esp32_soc_reset). A stalled core stays halted.
            pub fn cpuReset(self: *Cpu, vector_sel: bool) void {
                const sr = &self.state.sr;
                self.state.pc = if (!vector_sel and cfg.reset_vector0 != null) cfg.reset_vector0.? else cfg.reset_vector;
                sr[SR.LITBASE] &= ~@as(u32, 1);
                sr[SR.PS] = 0x1f;
                sr[SR.VECBASE] = cfg.vecbase;
                sr[SR.IBREAKENABLE] = 0;
                if (cfg.memctl_mask) |m| sr[SR.MEMCTL] = 1 & m;
                sr[SR.ATOMCTL] = if (cfg.atomctl) 0x28 else 0x15;
                sr[SR.CONFIGID0] = cfg.configid[0];
                sr[SR.CONFIGID1] = cfg.configid[1];
                self.mmu.reset(&self.state.sr);
                if (cfg.fpu) sr[SR.CPENABLE] = 0xff;
                self.sleeping = self.regs.stalled;
                self.sleep_pc = self.state.pc;
                self.monitor.clear();
                self.deferred_stop = null;
                self.exit_request = true;
                self.mappingChanged();
            }

            /// RunStall (xtensa_runstall): halted while set; released, it runs
            /// on from where it was (a halt not yet taken is dropped).
            pub fn setStall(self: *Cpu, on: bool) void {
                if (on == self.regs.stalled) return;
                self.regs.stalled = on;
                if (on) {
                    self.sleeping = true;
                    self.sleep_pc = self.state.pc;
                } else {
                    self.sleeping = false;
                    // xtensa_runstall's qemu_cpu_kick: in round-robin mode the
                    // running core's turn ends.
                    self.space.kickRunning(self.opts.index);
                }
                self.exit_request = true;
            }

            pub fn stalled(self: *const Cpu) bool {
                return self.regs.stalled;
            }

            /// QEMU's xtensa_cpu_clock_changed for a new clk-in rate at virtual
            /// time `now_ns`: CCOUNT rebased (no elapsed time rescaled), and
            /// each pending CCOMPARE deadline moved to the new rate, but one
            /// already due.
            pub fn setClockHz(self: *Cpu, hz: u64, now_ns: u64) void {
                const period = clockPeriod(hz);
                if (period == self.regs.period) return;
                self.state.sr[SR.CCOUNT] = self.ccountAt(now_ns);
                self.regs.ccount_base = self.state.sr[SR.CCOUNT];
                self.regs.time_base = now_ns;
                self.regs.period = period;
                for (0..cfg.timerint.len) |i| {
                    const d = self.regs.deadline[i];
                    if (d == std.math.maxInt(u64) or d <= self.regs.time_base) continue;
                    const dcc: u64 = @as(u64, self.state.sr[SR.CCOMPARE0 + i] -% self.regs.ccount_base -% 1) + 1;
                    self.regs.deadline[i] = self.regs.time_base + ticksToNs(period, dcc);
                    // No kick here: the fork's trace shows the running core
                    // going on (PLAN.md M23, ESP-2's notes).
                }
                self.recomputeDue();
            }

            /// Virtual time now (ns), as this core's last instruction saw it.
            pub fn nowNs(self: *const Cpu) u64 {
                return self.now();
            }

            /// Virtual time now (ns), the clock brought up to the instruction
            /// running (a device access in the middle of a block).
            pub fn syncedNowNs(self: *Cpu) u64 {
                self.syncClock();
                return self.now();
            }

            /// A reset this core asked for (QEMU's qemu_system_reset_request):
            /// the core stops, and under -icount with sleep=off the clock jumps
            /// to the next timer's deadline -- whose callback runs -- before
            /// the reset is carried out (as the ESP32-C3's, PLAN.md M20).
            pub fn waitForReset(self: *Cpu) void {
                self.syncClock();
                self.regs.reset_wait = true;
                self.sleeping = true;
                self.sleep_pc = self.state.pc;
                self.regs.sleep_at = self.last_retired + 1;
                self.exit_request = true;
                self.space.resetAsked(self.opts.index);
            }

            /// Virtual time at machine clock `t` (ns).
            pub fn nsAtClock(self: *const Cpu, t: u64) u64 {
                return self.nsAt(t);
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
                // PS.EXCM is set: ring 0's set of the fast path's entries
                // (QEMU's mmu_idx is the ring).
                self.space.tlb.select(self.cringOf());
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
                return @intCast(@as(i64, @intCast((t + 1) * self.opts.tick_ns)) + self.adjOf());
            }

            fn now(self: *const Cpu) u64 {
                return self.nsAt(self.last_retired);
            }

            fn ccountAt(self: *const Cpu, ns: u64) u32 {
                return self.regs.ccount_base +% @as(u32, @truncate(nsToTicks(self.regs.period, ns -% self.regs.time_base)));
            }

            /// The first machine clock at or past virtual time `ns`.
            /// The machine clock at which virtual time `ns` falls.
            pub fn clockAtNs(self: *const Cpu, ns: u64) u64 {
                return self.clockFor(ns);
            }

            fn clockFor(self: *const Cpu, ns: u64) u64 {
                const tick = self.opts.tick_ns;
                const rel = @as(i64, @intCast(ns)) - self.adjOf();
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
                self.regs.deadline[i] = ns + ticksToNs(self.regs.period, dcc);
                // Several cores: the scheduler hears of a new head of the
                // timers first (QEMU's timer_mod notifying), this core's other
                // timers counted.
                if (self.soc != null and self.space.schedule.takesTurns()) {
                    const at = self.clockFor(self.regs.deadline[i]);
                    var others: u64 = std.math.maxInt(u64);
                    for (0..cfg.timerint.len) |j| {
                        if (j != i and self.regs.deadline[j] != std.math.maxInt(u64)) others = @min(others, self.clockFor(self.regs.deadline[j]));
                    }
                    if (at < others) self.space.deadlineArmed(at, self.opts.index);
                }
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
                if (cfg.tie) if (self.holdDue()) |h| return @min(h, self.regs.timer_due);
                if (self.regs.timer_due == std.math.maxInt(u64)) {
                    // A reset waiting with no timer of the core's: the next
                    // clock, unless a device's deadline comes first.
                    if (self.regs.reset_wait) return self.regs.sleep_at + 1;
                    return null;
                }
                return self.regs.timer_due;
            }

            pub fn nextDue(self: *const Cpu) u64 {
                if (cfg.tie) if (self.holdDue()) |h| return @min(h, self.regs.timer_due);
                return self.regs.timer_due;
            }

            /// The ESP32-S3's hold of this core after a reset by the other
            /// (esp32s3.zig): its end, a deadline of the machine's.
            fn holdDue(self: *const Cpu) ?u64 {
                const sc = self.soc orelse return null;
                return sc.holdClock(self.opts.index);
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
                if (self.regs.reset_wait) {
                    if (t <= self.regs.sleep_at and !self.regs.reset_go) return null;
                    self.regs.reset_wait = false;
                    self.regs.reset_go = false;
                    self.sleeping = self.regs.stalled;
                    if (self.soc) |sc| if (sc.takeResets()) return .{ .reset_request = self.state.pc };
                }
                // The ESP32-S3: a hold after a reset by the other core ends.
                if (cfg.tie and self.regs.stalled) if (self.soc) |sc| sc.tickHolds(t);
                if (self.regs.stalled) {
                    self.sleeping = true;
                    return null;
                }
                if (t >= self.regs.timer_due) {
                    for (0..cfg.timerint.len) |i| {
                        const d = self.regs.deadline[i];
                        if (d == std.math.maxInt(u64) or self.clockFor(d) > t) continue;
                        if (self.sleeping and t > self.regs.sleep_at and t == self.clockFor(d)) {
                            self.adjPtr().* = @as(i64, @intCast(d)) - @as(i64, @intCast(t * self.opts.tick_ns));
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

            /// Is the next instruction a load or store to a device (QEMU's I/O
            /// access, which under -icount a TB may have to give back and
            /// run again: its count rewound)?
            pub fn nextIsIo(self: *Cpu) bool {
                const sp = self.space;
                var w: u32 = 0;
                for (0..3) |k| {
                    const b = sp.fetch(self.state.pc +% @as(u32, @intCast(k)), 1, .little) catch return false;
                    w |= @as(u32, @truncate(b)) << @intCast(8 * k);
                }
                const in = dec.decode(cfg, w, self.state.pc);
                switch (in.op) {
                    .l8ui, .l16ui, .l16si, .l32i, .l32i_n, .s8i, .s16i, .s32i, .s32i_n, .l32ai, .s32ri, .s32c1i, .s32nb => {},
                    else => return false,
                }
                const va = self.state.a[in.s] +% in.imm;
                const r = sp.resolve(va) orelse return false;
                return r[0].kind == .mmio;
            }

            /// QEMU's XTENSA_TBFLAG_YIELD under -icount (after a CCOMPARE or
            /// CCOUNT write): the next TB raises EXCP_YIELD having counted its
            /// instruction, which does not run -- an instruction's time with
            /// none run, which the engine adds to the machine clock; with
            /// several cores the turn ends there.
            pub fn takeYieldTick(self: *Cpu) bool {
                if (!self.regs.yield_due) return false;
                self.regs.yield_due = false;
                return true;
            }

            /// Every core idle and no deadline to warp to: a reset this core
            /// waits for goes ahead now (true if there was one).
            pub fn releaseReset(self: *Cpu) bool {
                if (!self.regs.reset_wait) return false;
                self.regs.reset_go = true;
                return true;
            }

            /// Something to do at clock `now` (QEMU's cpu_has_work: not
            /// stalled, and awake or with an interrupt that wakes it).
            pub fn hasWork(self: *Cpu, at: u64) bool {
                if (self.regs.reset_wait) return at > self.regs.sleep_at or self.regs.reset_go;
                if (cfg.tie and self.regs.stalled) if (self.soc) |sc| sc.tickHolds(at);
                if (self.regs.stalled) return false;
                if (!self.sleeping) return true;
                if (at >= self.regs.timer_due) return true;
                return self.pendingLevel() != 0;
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
                    if (cfg.booleans) try w.print(" br={x:0>8}", .{st.sr[SR.BR]});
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
                // The ESP32: devices drive the interrupt matrix's sources.
                if (self.soc) |sc| return sc.irqSink();
                return .{ .ctx = self, .func = irqLine };
            }

            /// Board interrupt line `irq` (an external interrupt's index, as
            /// QEMU's extints are numbered) to `level`.
            pub fn setExtint(self: *Cpu, irq: u32, level: bool) void {
                irqLine(self, 0, irq, level);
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
                    // What a translation reads besides RASID: the fast path's
                    // sets outlive exceptions, so they go here too.
                    SR.DTLBCFG, SR.ITLBCFG, SR.PTEVADDR => {
                        sr[n] = v;
                        self.space.tlb.flush();
                    },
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
                // The ring PS gives after the return: its set of entries.
                defer self.space.tlb.select(self.cringOf());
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
                if (old_cring != self.cringOf()) self.space.tlb.select(self.cringOf());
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

            // -- the FPU (QEMU's fpu_helper.c, the DFPU single-only core) ---------

            const F32 = sf.F32;

            /// FCR's rounding mode (nearest, to zero, up, down) as softfloat's.
            fn fpMode(fcr: u32) sf.Mode {
                const r: sf.RMode = switch (fcr & 3) {
                    0 => .nearest,
                    1 => .zero,
                    2 => .plus,
                    else => .minus,
                };
                return .{ .rmode = r };
            }

            /// softfloat's (ARM's) flags as QEMU's xtensa FSR flag bits (I U O Z V).
            fn toXtFlags(f: u32) u32 {
                var x: u32 = 0;
                if (f & sf.IXC != 0) x |= 0x01;
                if (f & sf.UFC != 0) x |= 0x02;
                if (f & sf.OFC != 0) x |= 0x04;
                if (f & sf.DZC != 0) x |= 0x08;
                if (f & sf.IOC != 0) x |= 0x10;
                return x;
            }

            fn fromXtFlags(x: u32) u32 {
                var f: u32 = 0;
                if (x & 0x01 != 0) f |= sf.IXC;
                if (x & 0x02 != 0) f |= sf.UFC;
                if (x & 0x04 != 0) f |= sf.OFC;
                if (x & 0x08 != 0) f |= sf.DZC;
                if (x & 0x10 != 0) f |= sf.IOC;
                return f;
            }

            /// The NaN QEMU propagates (float_2nan_prop_ba, use_first_nan off:
            /// b if it is a NaN, else a), quieted; invalid for a signalling one.
            fn nan2(a: u32, b: u32, fl: *u32) ?u32 {
                if (!F32.isNan(a) and !F32.isNan(b)) return null;
                if (F32.isSnan(a) or F32.isSnan(b)) fl.* |= sf.IOC;
                const pick = if (F32.isNan(b)) b else a;
                return pick | F32.quiet_bit;
            }

            fn hFp(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                const self = from(ctx);
                const st = &self.state;
                const o: lift.Fp = @enumFromInt(@as(u32, @truncate(args[0])));
                // The operands the operation has (the call passes no more).
                var x: u32 = if (args.len > 1) @truncate(args[1]) else 0;
                const y: u32 = if (args.len > 2) @truncate(args[2]) else 0;
                const z: u32 = if (args.len > 3) @truncate(args[3]) else 0;
                const m = fpMode(st.fcr);
                var fl: u32 = 0;
                var r: u32 = 0;
                switch (o) {
                    .add, .sub, .mul => {
                        if (nan2(x, y, &fl)) |n| {
                            r = n;
                        } else {
                            const res = switch (o) {
                                .add => sf.add(F32, x, y, m),
                                .sub => sf.sub(F32, x, y, m),
                                else => sf.mul(F32, x, y, m),
                            };
                            r = res.value;
                            fl |= res.flags;
                        }
                    },
                    .madd, .msub => {
                        // float32_muladd(fs, ft, fr[, negate the product]).
                        const fr = x;
                        const fs = y;
                        const ft = z;
                        const nfs = if (o == .msub) fs ^ F32.sign_bit else fs;
                        if (F32.isNan(fr) or F32.isNan(fs) or F32.isNan(ft)) {
                            if (F32.isSnan(fr) or F32.isSnan(fs) or F32.isSnan(ft)) fl |= sf.IOC;
                            const infzero = (F32.isInf(fs) and F32.isZero(ft)) or (F32.isZero(fs) and F32.isInf(ft));
                            if (infzero) fl |= sf.IOC;
                            const pick = if (infzero or F32.isNan(fr)) fr else if (F32.isNan(ft)) ft else fs;
                            r = pick | F32.quiet_bit;
                        } else {
                            const res = sf.mulAdd(F32, fr, nfs, ft, m);
                            r = res.value;
                            fl |= res.flags;
                        }
                    },
                    .div_rev => {
                        // MKDADJ.S: fr = fs / fr, float32_div(fs, fr).
                        if (nan2(y, x, &fl)) |n| {
                            r = n;
                        } else {
                            const res = sf.div(F32, y, x, m);
                            r = res.value;
                            fl |= res.flags;
                        }
                    },
                    .sqrt => {
                        if (F32.isNan(x)) {
                            if (F32.isSnan(x)) fl |= sf.IOC;
                            r = x | F32.quiet_bit;
                        } else {
                            const res = sf.sqrt(F32, x, m);
                            r = res.value;
                            fl |= res.flags;
                        }
                    },
                    .ftoi, .ftoui => {
                        // float32_to_[u]int32(float32_scalbn(v, scale)) in the
                        // instruction's rounding mode.
                        const rm = fpMode(y).rmode;
                        var scale: u8 = @truncate(z);
                        // float32_scalbn first: a finite value that overflows
                        // becomes what that rounding gives (infinity, or the
                        // largest finite toward zero), overflow and inexact.
                        if (!F32.isNan(x) and !F32.isInf(x) and F32.expField(x) != 0 and F32.expField(x) + scale >= 0xff) {
                            fl |= sf.OFC | sf.IXC;
                            const neg = F32.neg(x);
                            const to_inf = switch (rm) {
                                .nearest => true,
                                .zero => false,
                                .plus => !neg,
                                .minus => neg,
                            };
                            x = (if (neg) F32.sign_bit else 0) | (if (to_inf) @as(u32, 0x7f800000) else 0x7f7fffff);
                            scale = 0;
                        }
                        if (o == .ftoi) {
                            if (F32.isNan(x)) {
                                r = 0x7fffffff;
                                fl |= sf.IOC;
                            } else {
                                const res = sf.toInt(F32, x, 32, true, scale, rm, m);
                                r = @truncate(res.value);
                                fl |= res.flags;
                            }
                        } else if (F32.neg(x) and !F32.isNan(x)) {
                            const res = sf.toInt(F32, x, 32, true, scale, rm, m);
                            r = @truncate(res.value);
                            // QEMU's ftoui_s sets the flags to invalid alone
                            // here, which drops every flag raised before.
                            if (r != 0) {
                                st.fflags = sf.IOC;
                                return r;
                            }
                            fl |= res.flags;
                        } else if (F32.isNan(x)) {
                            r = 0xffffffff;
                            fl |= sf.IOC;
                        } else {
                            const res = sf.toInt(F32, x, 32, false, scale, rm, m);
                            r = @truncate(res.value);
                            fl |= res.flags;
                        }
                    },
                    .itof, .uitof => {
                        const res = sf.fromInt(F32, x, 32, o == .itof, @truncate(y), m);
                        r = res.value;
                        fl |= res.flags;
                    },
                    .un, .oeq, .ueq, .olt, .ult, .ole, .ule => {
                        const signal = o == .olt or o == .ole;
                        const res = sf.compare(F32, x, y, signal, m);
                        fl |= res.flags;
                        const unordered = res.value == 0b0011;
                        const eq = res.value == 0b0110;
                        const lt = res.value == 0b1000;
                        const t = switch (o) {
                            .un => unordered,
                            .oeq => eq,
                            .ueq => eq or unordered,
                            .olt => lt,
                            .ult => lt or unordered,
                            .ole => lt or eq,
                            else => lt or eq or unordered,
                        };
                        r = @intFromBool(t);
                    },
                    .wfcr => {
                        st.fcr = x & 0x7f;
                        return 0;
                    },
                    .wfsr => {
                        st.fflags = fromXtFlags((x >> 7) & 0x1f);
                        return 0;
                    },
                    .rfsr => return toXtFlags(st.fflags) << 7,
                }
                st.fflags |= fl;
                return r;
            }


            fn hTie(ctx: ?*anyopaque, args: []const u64) interp.HelperError!u64 {
                if (!cfg.tie) unreachable;
                const self = from(ctx);
                const a = struct {
                    fn at(v: []const u64, n: usize) u64 {
                        return if (v.len > n) v[n] else 0;
                    }
                };
                return tie.helper(&self.regs.tie[0], args[0], a.at(args, 1), a.at(args, 2), a.at(args, 3));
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
                    .fp = hFp,
                    .tie = hTie,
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

test "Core: every Cpu field is in the snapshot or named as not state (PLAN.md M32 ST-9)" {
    Core(config.dc233c).Cpu.snap.check();
    Core(config.lx106).Cpu.snap.check();
    Core(config.esp32).Cpu.snap.check();
    Core(config.esp32s3).Cpu.snap.check();
}
