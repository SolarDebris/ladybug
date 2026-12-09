//! How the cores of a machine with several take turns: whose round-robin
//! is reproduced, picked by the machine file's `"schedule"` (PLAN.md M31
//! ST-3). The cores and the session's scheduler ask the policy
//! (`kickOnBroadcastTlbi`, `wfiEndsTurn`, ...) instead of testing flags of
//! their own, so a new machine of a known kind needs a policy, not a core
//! edit. Each decision is a switch on the enum: a field read and a
//! compare, asked on a TLBI, a WFI, a kick, a turn's start or a
//! translation -- never per instruction.
//!
//! `System.create` puts the machine's policy on the address space
//! (`AddressSpace.schedule`), the one handle every core has.

const std = @import("std");

pub const Schedule = enum {
    /// One core: no turns, every decision false.
    single,
    /// QEMU 11.1.1's round-robin TCG under `-icount` (the machine has a
    /// `timebase`): every kick is rr_kick_vcpu_thread (an exit request on
    /// every vCPU), the kicked core keeps its own, a broadcast TLBI kicks
    /// (PLAN.md M29 EX-1, M30 EX-4).
    qemu_rr_icount,
    /// QEMU 11's round-robin without `-icount`: its turns are bounded by
    /// host time and cannot be matched, so a broadcast TLBI does not kick
    /// (a kick per page made armv7-smp2 take 600 s, PLAN.md M29 SP-3);
    /// otherwise as `qemu_rr_icount`.
    qemu_rr,
    /// Espressif's fork (QEMU 9.2) as -M esp32s3's traces show it: the
    /// running core takes its own exit request, a qemu_cpu_kick exits the
    /// running core alone, a machine reset keeps the clock, a core just
    /// released starts a round one instruction short (PLAN.md M23 ESP-3).
    esp_fork,
    /// The fork with M19-M25's kicks (the ESP32): a timer armed kicks the
    /// running core alone, nothing kicks at the top of the loop (PLAN.md
    /// M29 EX-1, M30 EX-4: kick-all left its console further from the
    /// fork's), and a reset restarts the clock.
    esp_fork_kick_one,
    /// Not a reproduction (PLAN.md M32 SP-6 item 3): each core on its own
    /// host thread, as QEMU's MTTCG, for fuzzing and rehosting on several
    /// cores. No turns: every decision above is false and the session's
    /// `Threads` runs the cores (src/emu/mt.zig); a run under it is not
    /// exact and says so. Never a default.
    threads,

    /// The machine file's spelling (`"qemu-rr-icount"`, ...).
    pub fn name(self: Schedule) []const u8 {
        return switch (self) {
            .single => "single",
            .qemu_rr_icount => "qemu-rr-icount",
            .qemu_rr => "qemu-rr",
            .esp_fork => "esp-fork",
            .esp_fork_kick_one => "esp-fork-kick-one",
            .threads => "threads",
        };
    }

    pub fn parse(s: []const u8) ?Schedule {
        inline for (std.meta.fields(Schedule)) |f| {
            const v: Schedule = @enumFromInt(f.value);
            if (std.mem.eql(u8, s, v.name())) return v;
        }
        return null;
    }

    /// What a machine file without `"schedule"` gets: today's behaviour.
    /// One core `single`; Espressif's chips their fork's; any other
    /// QEMU 11's, under `-icount` when the machine has a timebase.
    pub fn default(cpus: u8, arch: []const u8, cpu: []const u8, has_timebase: bool) Schedule {
        if (cpus <= 1) return .single;
        if (std.mem.eql(u8, arch, "xtensa")) {
            if (std.ascii.eqlIgnoreCase(cpu, "esp32")) return .esp_fork_kick_one;
            if (std.ascii.eqlIgnoreCase(cpu, "esp32s3")) return .esp_fork;
        }
        return if (has_timebase) .qemu_rr_icount else .qemu_rr;
    }

    /// Why a machine cannot have this policy, or null: `single` goes with
    /// one core and the rest with several; `-icount` needs a timebase.
    pub fn refusal(self: Schedule, cpus: u8, has_timebase: bool) ?[]const u8 {
        if (self == .single and cpus > 1) return "\"single\" is for one core";
        if (self != .single and cpus <= 1) return "a schedule of several cores, on one";
        if (self == .qemu_rr_icount and !has_timebase) return "\"qemu-rr-icount\" needs a \"timebase\" (QEMU's -icount)";
        return null;
    }

    fn isFork(self: Schedule) bool {
        return self == .esp_fork or self == .esp_fork_kick_one;
    }

    /// The cores take turns: the engine ends a turn at a sleep or a yield,
    /// YIELD ends the turn (QEMU's EXCP_YIELD), and a timer armed tells the
    /// scheduler. (WFE halts and SEV reaches every core on one core too:
    /// QEMU's helpers do not ask; PLAN.md M31 EX-6.)
    pub fn takesTurns(self: Schedule) bool {
        return self != .single and self != .threads;
    }

    /// Each core on its own host thread (`threads`): the address space,
    /// the devices and the cores' shared state go behind the machine's
    /// lock, exclusive stores and AMOs are host atomics.
    pub fn parallel(self: Schedule) bool {
        return self == .threads;
    }

    /// An Inner Shareable TLBI kicks every core: QEMU 11's
    /// async_safe_run_on_cpu, whose cpu_exit is rr_kick_vcpu_thread.
    pub fn kickOnBroadcastTlbi(self: Schedule) bool {
        return self == .qemu_rr_icount;
    }

    /// A WFI ends the core's turn (its TB's tail counted) even when an
    /// interrupt wakes it at once: helper_wfi's EXCP_HLT, the core going on
    /// in its next turn (cpu_has_work).
    pub fn wfiEndsTurn(self: Schedule) bool {
        return self.takesTurns();
    }

    /// A qemu_cpu_kick (PSCI CPU_ON, a core released from RunStall) kicks
    /// every core, as QEMU 11's rr_kick_vcpu_thread; the fork's exits the
    /// running core alone.
    pub fn kickWakesAll(self: Schedule) bool {
        return self.takesTurns() and !self.isFork();
    }

    /// The kicked core keeps its own exit request and skips its next turn
    /// too (QEMU 11.1.1's cpu_handle_interrupt no longer clears it); the
    /// fork's cpu_exec takes it.
    pub fn kickedKeepsExitRequest(self: Schedule) bool {
        return self.takesTurns() and !self.isFork();
    }

    /// The timers due at the top of the loop are every core's too
    /// (qemu_clock_run_timers), not only the devices'.
    pub fn serviceFiresCoreTimers(self: Schedule) bool {
        return self.takesTurns() and !self.isFork();
    }

    /// A turn prepared with no budget kicks every core: QEMU 11's
    /// icount_notify_aio_contexts and its qemu_clock_notify.
    pub fn emptyTurnKicksAll(self: Schedule) bool {
        return self.takesTurns() and !self.isFork();
    }

    /// A timer armed that becomes the head of the list kicks every core
    /// (qemu_timer_notify_cb); M19-M25's kicked the running one alone.
    pub fn deadlineKicksAll(self: Schedule) bool {
        return self.takesTurns() and self != .esp_fork_kick_one;
    }

    /// A deadline due at the top of rr's loop kicks every core
    /// (icount_handle_deadline's qemu_clock_notify).
    pub fn dueAtTopKicksAll(self: Schedule) bool {
        return self.takesTurns() and self != .esp_fork_kick_one;
    }

    /// A round's top that finds every core idle kicks every core: rr's
    /// qemu_notify_event for the warp (all_cpu_threads_idle), whose bottom
    /// half is icount_notify_exit -- qemu_cpu_kick of the last core run,
    /// rr_kick_vcpu_thread on QEMU 11, and qemu_clock_notify -- so the next
    /// round breaks at its first core and the round after at every other
    /// core still holding the request (PLAN.md M31 EX-6).
    pub fn idleTopKicksAll(self: Schedule) bool {
        return self.takesTurns() and !self.isFork();
    }

    /// A machine reset keeps the virtual clock (and the turn under way):
    /// QEMU's system reset does not touch it, as the fork's S3 shows.
    pub fn resetKeepsClock(self: Schedule) bool {
        return self == .esp_fork;
    }

    /// A core just let run (out of RunStall, out of a reset) starts a round
    /// at it, its first turn one instruction short of the round's budget:
    /// the fork's traces.
    pub fn freshTurnShort(self: Schedule) bool {
        return self.isFork();
    }

    /// The trace pairs each line with the core's next instruction start, as
    /// the fork's oracle pairs QEMU's dumps (`Engine.hold_trace`).
    pub fn traceByArrival(self: Schedule) bool {
        return self.isFork();
    }
};

const testing = std.testing;
const all = [_]Schedule{ .single, .qemu_rr_icount, .qemu_rr, .esp_fork, .esp_fork_kick_one, .threads };

/// `decide` over every policy, against `want` in `all`'s order.
fn expectEach(comptime decide: fn (Schedule) bool, want: [all.len]bool) !void {
    for (all, want) |s, w| testing.expectEqual(w, decide(s)) catch |e| {
        std.debug.print("schedule {s}\n", .{s.name()});
        return e;
    };
}

test "schedule names: each policy's machine-file spelling parses back" {
    for (all) |s| try testing.expectEqual(s, Schedule.parse(s.name()).?);
    try testing.expectEqual(@as(?Schedule, null), Schedule.parse("qemu_rr"));
    try testing.expectEqual(@as(?Schedule, null), Schedule.parse("rr"));
}

test "schedule default: today's behaviour for a machine file without one" {
    try testing.expectEqual(Schedule.single, Schedule.default(1, "armv8a", "cortex-a57", true));
    try testing.expectEqual(Schedule.single, Schedule.default(1, "xtensa", "esp32", true));
    try testing.expectEqual(Schedule.qemu_rr_icount, Schedule.default(2, "armv7a", "cortex-a15", true));
    try testing.expectEqual(Schedule.qemu_rr, Schedule.default(2, "rv64imac", "rv64", false));
    try testing.expectEqual(Schedule.esp_fork_kick_one, Schedule.default(2, "xtensa", "ESP32", true));
    try testing.expectEqual(Schedule.esp_fork, Schedule.default(2, "xtensa", "esp32s3", true));
}

test "schedule refusal: single with one core, the rest with several, -icount with a timebase" {
    try testing.expect(Schedule.single.refusal(1, false) == null);
    try testing.expect(Schedule.single.refusal(2, true) != null);
    try testing.expect(Schedule.qemu_rr.refusal(1, true) != null);
    try testing.expect(Schedule.qemu_rr.refusal(2, false) == null);
    try testing.expect(Schedule.qemu_rr_icount.refusal(2, false) != null);
    try testing.expect(Schedule.qemu_rr_icount.refusal(2, true) == null);
    try testing.expect(Schedule.esp_fork.refusal(2, true) == null);
    try testing.expect(Schedule.threads.refusal(1, true) != null);
    try testing.expect(Schedule.threads.refusal(2, false) == null);
    try testing.expect(Schedule.threads.refusal(2, true) == null);
}

test "schedule parallel: threads alone, never a default (PLAN.md M32 SP-6)" {
    try expectEach(Schedule.parallel, .{ false, false, false, false, false, true });
    for ([_]u8{ 1, 2, 4 }) |n| for ([_]bool{ false, true }) |tb| {
        try testing.expect(Schedule.default(n, "rv64imac", "rv64", tb) != .threads);
    };
}

// One test per decision; the order is single, qemu-rr-icount, qemu-rr,
// esp-fork, esp-fork-kick-one, threads.

test "schedule takesTurns: every policy of several cores" {
    try expectEach(Schedule.takesTurns, .{ false, true, true, true, true, false });
}

test "schedule kickOnBroadcastTlbi: QEMU 11 under -icount alone (M30 EX-4, M29 SP-3)" {
    try expectEach(Schedule.kickOnBroadcastTlbi, .{ false, true, false, false, false, false });
}

test "schedule wfiEndsTurn: helper_wfi's EXCP_HLT on every round-robin" {
    try expectEach(Schedule.wfiEndsTurn, .{ false, true, true, true, true, false });
}

test "schedule kickWakesAll: QEMU 11's rr_kick_vcpu_thread, not the fork's" {
    try expectEach(Schedule.kickWakesAll, .{ false, true, true, false, false, false });
}

test "schedule kickedKeepsExitRequest: QEMU 11.1.1's cpu_handle_interrupt" {
    try expectEach(Schedule.kickedKeepsExitRequest, .{ false, true, true, false, false, false });
}

test "schedule serviceFiresCoreTimers: qemu_clock_run_timers on QEMU 11" {
    try expectEach(Schedule.serviceFiresCoreTimers, .{ false, true, true, false, false, false });
}

test "schedule emptyTurnKicksAll: icount_notify_aio_contexts on QEMU 11" {
    try expectEach(Schedule.emptyTurnKicksAll, .{ false, true, true, false, false, false });
}

test "schedule deadlineKicksAll: every schedule but M19-M25's kick-one" {
    try expectEach(Schedule.deadlineKicksAll, .{ false, true, true, true, false, false });
}

test "schedule dueAtTopKicksAll: every schedule but M19-M25's kick-one" {
    try expectEach(Schedule.dueAtTopKicksAll, .{ false, true, true, true, false, false });
}

test "schedule idleTopKicksAll: QEMU 11's notify bottom half at an idle top (M31 EX-6)" {
    try expectEach(Schedule.idleTopKicksAll, .{ false, true, true, false, false, false });
}

test "schedule resetKeepsClock: the fork's S3 alone" {
    try expectEach(Schedule.resetKeepsClock, .{ false, false, false, true, false, false });
}

test "schedule freshTurnShort: the fork's" {
    try expectEach(Schedule.freshTurnShort, .{ false, false, false, true, true, false });
}

test "schedule traceByArrival: the fork's oracle" {
    try expectEach(Schedule.traceByArrival, .{ false, false, false, true, true, false });
}
