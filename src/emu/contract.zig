//! The frontend contract, checked: what an architecture must declare for
//! the engine (its `Cpu`, `Engine(Arch)`'s `Arch`) and for the session (its
//! `Frontend` namespace), and the optional hooks either asks about with
//! `@hasDecl`. docs/frontends.md is the reference that goes with it.
//!
//! The lists here are the one place the hooks are named. `checkCpu` runs
//! from `Engine(Arch)` and `checkFrontend` from the session's `Slot(F)`:
//! a missing required declaration, or one present with the wrong
//! signature, is a compile error that names it and says what it is for.
//! Two unit tests keep the lists honest: every `@hasDecl` the engine and
//! the session make is in a list here, and no frontend declares a name
//! that is a near miss of one (a typo'd hook is otherwise silently
//! absent).

const std = @import("std");
const ir = @import("../ir.zig");
const interp = ir.interp;
const engine = @import("engine.zig");
const space_mod = @import("space.zig");
const trace = @import("trace.zig");
const inject = @import("modelling/inject.zig");

/// What kind of declaration an entry is.
pub const Kind = enum {
    /// A function (a method when its signature takes `self`).
    func,
    /// A constant of a given type.
    value,
    /// A type.
    type,
    /// `pub const name = {};`: present or not is all it says.
    marker,
    /// A field of the CPU struct, not a declaration.
    field,
};

/// One parameter of an expected signature.
pub const Param = union(enum) {
    /// `*Cpu` or `*const Cpu`.
    self,
    /// Not checked.
    any,
    /// Exactly this type.
    is: type,
};

/// An expected return type.
pub const Ret = union(enum) {
    any,
    is: type,
    /// An error union with this payload, whatever its error set (`!void`).
    errors_or: type,
};

pub const Sig = struct {
    params: []const Param,
    ret: Ret,
};

pub const Entry = struct {
    name: []const u8,
    kind: Kind,
    /// What it is for: the text of the compile error when it is missing.
    what: []const u8,
    /// The file that asks for it.
    by: []const u8,
    /// For `func`: the signature checked (null: arity and kind only).
    sig: ?Sig = null,
    /// For `func` without `sig`: the parameter count, if checked.
    arity: ?usize = null,
    /// For `value` and `field`: its type.
    ty: ?type = null,
};

fn m(params: []const Param, ret: Ret) Sig {
    return .{ .params = params, .ret = ret };
}

const Stop = engine.Stop;
const AS = *space_mod.AddressSpace;

/// What `Engine(Arch)` calls unconditionally (engine.zig, tbcache.zig).
pub const engine_required = [_]Entry{
    .{ .name = "engine_state", .kind = .value, .ty = []const [2]u32, .by = "engine.zig", .what = "the (offset, length) ranges of the IR state that pc() and mode() read: what a chained jump must see written back" },
    .{ .name = "stateBytes", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = []u8 }), .what = "the CPU state the IR's globals address" },
    .{ .name = "pc", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = u64 }), .what = "the guest pc: half of the block cache key" },
    .{ .name = "mode", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = u64 }), .what = "everything that changes how bytes decode or what a VA means (ISA state, translation regime, ASID, endianness): the other half of the key" },
    .{ .name = "restoreState", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = u64 }, .{ .is = u64 } }, .{ .is = void }), .what = "put the CPU back at the start of an instruction after a mid-block stop, from its insn_start (pc, extra)" },
    .{ .name = "translate", .kind = .func, .by = "tbcache.zig", .sig = m(&.{ .self, .{ .is = AS }, .{ .is = u64 }, .{ .is = u64 }, .{ .is = u32 }, .{ .is = *ir.Block } }, .{ .is = engine.TranslateError!void }), .what = "lift the block at (pc, mode), at most max_insns instructions, into the IR" },
    .{ .name = "helpers", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = []const interp.Helper }), .what = "the table the IR's helper calls index" },
    .{ .name = "takeStop", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = ?Stop }), .what = "why a helper stopped the guest (and clear it)" },
    .{ .name = "redirected", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "did the last helper deliver an exception (set the pc itself)?" },
    .{ .name = "trapUnalignedPtr", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = *const bool }), .what = "a live flag: do single unaligned accesses fault now?" },
    .{ .name = "onMemFault", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = engine.MemFault } }, .{ .is = ?Stop }), .what = "deliver a fetch, load or store fault as the architecture's exception, or stop" },
    .{ .name = "beforeBlock", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = AS }, .{ .is = u64 }, .{ .is = engine.Settle } }, .{ .is = ?Stop }), .what = "between blocks: advance timers, take a pending interrupt; a hard stop or null" },
    .{ .name = "isSleeping", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "is the core in WFI or idle?" },
    .{ .name = "wakeDeadline", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = u64 } }, .{ .is = ?u64 }), .what = "the clock of the core's next self-wake (its own timer), or null" },
    .{ .name = "sleepStop", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = Stop }), .what = "the stop when the core sleeps and nothing can wake it" },
    .{ .name = "writeTrace", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = *std.Io.Writer }, .{ .is = u64 } }, .{ .errors_or = void }), .what = "one trace line for the instruction at pc, in the format QEMU's is compared in" },
};

/// What `Engine(Arch)` asks for with `@hasDecl` (engine.zig, tbcache.zig,
/// chain.zig).
pub const engine_optional = [_]Entry{
    .{ .name = "takeTbFlush", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "drop every translated block (polled per block)" },
    .{ .name = "takeRemap", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = u2 }), .what = "which halves of the address space may now translate differently: their blocks are checked again before they run (polled per block)" },
    .{ .name = "codeEpochs", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = [2]u32 }), .what = "instead of takeRemap: the arch's own translation epoch per half (polled per block)" },
    .{ .name = "codeHalf", .kind = .func, .by = "tbcache.zig", .sig = m(&.{.{ .is = u64 }}, .{ .is = u1 }), .what = "which half a VA is in, for takeRemap and codeEpochs (default: all low)" },
    .{ .name = "quietBoundary", .kind = .func, .by = "chain.zig", .sig = m(&.{ .self, .{ .is = u64 } }, .{ .is = bool }), .what = "would beforeBlock at this clock only note the time? Then machine code may jump straight into the next block (without it, never)" },
    .{ .name = "quietUntil", .kind = .func, .by = "chain.zig", .sig = m(&.{ .self, .{ .is = u64 } }, .{ .is = u64 }), .what = "the clock from which quietBoundary could first answer otherwise with only time passing, or a deadline of nextDue's still to come could bind a boundary: a patched jump between blocks runs to it without asking (PLAN.md M31 SP-5)" },
    .{ .name = "lastRetiredPtr", .kind = .func, .by = "chain.zig, engine.zig", .sig = m(&.{.self}, .{ .is = *u64 }), .what = "the time quietBoundary notes, which a patched jump between blocks notes as it does" },
    .{ .name = "direct_exit_mode_fixed", .kind = .marker, .by = "chain.zig", .what = "the mode at a direct exit is fixed by its block (as the pc is), so the exit may be patched to its target once" },
    .{ .name = "monitorPtr", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = *interp.Monitor }), .what = "the exclusive monitor the IR's exclusive ops use" },
    .{ .name = "exitRequestPtr", .kind = .func, .by = "engine.zig, session.zig", .sig = m(&.{.self}, .{ .is = *bool }), .what = "a flag a device or another core sets mid-block to end the block before the next instruction" },
    .{ .name = "helper_table", .kind = .value, .by = "engine.zig", .what = "the helpers by index, comptime: a run with a host thread per core wraps each in the machine lock (src/emu/mt.zig)" },
    .{ .name = "setClockHook", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = engine.ClockHook } }, .{ .is = void }), .what = "the engine's clock, for helpers that read time mid-block (a timer register read)" },
    .{ .name = "clockSyncHelper", .kind = .func, .by = "chain.zig", .sig = m(&.{}, .{ .is = u64 }), .what = "the helper index a joined trace calls where a block boundary was: it must call ClockHook.boundary (the engine's clock, and an exit asked for where the loop would act: written code, a stop, a device deadline), and without exact time bring the core's own note of the clock to ClockHook.now as beforeBlock does (cpumixin.hClockSync does both)" },
    .{ .name = "nextDue", .kind = .func, .by = "engine.zig, chain.zig, session.zig", .sig = m(&.{.self}, .{ .is = u64 }), .what = "the clock at which the core's own timer is next due (maxInt: never): a trace or chained jump must not run past it" },
    .{ .name = "exactTime", .kind = .func, .by = "engine.zig, chain.zig, session.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "QEMU's -icount: a deadline inside a block stops the block on its instruction" },
    .{ .name = "exceptionTimed", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "with exact time: does the exception just raised count as an instruction (QEMU raised it without rewinding)?" },
    .{ .name = "fetch_fault_uncounted", .kind = .marker, .by = "engine.zig", .what = "a fetch fault retires no instruction (QEMU's icount leaves it out)" },
    .{ .name = "fetchFaultCounted", .kind = .func, .by = "engine.zig", .sig = m(&.{ .self, .{ .is = space_mod.AccessError } }, .{ .is = bool }), .what = "instead of fetch_fault_uncounted, per fault: does this fetch fault retire an instruction (one QEMU translates into an exception) or none (one its tlb_fill raises)?" },
    .{ .name = "lookup_probes_fetch", .kind = .marker, .by = "engine.zig", .what = "a block leaving through a lookup of its successor (computed, or to another page) takes a fetch fault there at its end, as QEMU's helper_lookup_tb_ptr" },
    .{ .name = "takeExtraTicks", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = u64 }), .what = "instructions QEMU counts without running them (a RISC-V WFI's TB tail): their time" },
    .{ .name = "takeYield", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "WFE or YIELD on one of several cores: its turn is over" },
    .{ .name = "takeYieldTick", .kind = .func, .by = "engine.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "an instruction's time with no instruction run (Xtensa's yield under -icount); with several cores the turn is over" },
};

/// What the session (src/core/session.zig) and the fuzzer (src/fuzz/fuzz.zig)
/// need of the CPU beside the engine's.
pub const session_required_cpu = [_]Entry{
    .{ .name = "Core", .kind = .type, .by = "session.zig, fuzz.zig", .what = "the core's part of a snapshot (its layout hash is in the file)" },
    .{ .name = "saveCore", .kind = .func, .by = "fuzz.zig", .arity = 1, .what = "the core's snapshot part, as a Core" },
    .{ .name = "restoreCore", .kind = .func, .by = "session.zig, fuzz.zig", .arity = 2, .what = "put a saved Core back" },
    .{ .name = "destroy", .kind = .func, .by = "session.zig", .sig = m(&.{ .self, .{ .is = std.mem.Allocator } }, .{ .is = void }), .what = "free the CPU" },
    .{ .name = "regSink", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = inject.RegSink }), .what = "register writes by name, for --set-reg and the fault injector" },
    .{ .name = "trace_events", .kind = .field, .ty = ?trace.EventSink, .by = "session.zig", .what = "where the core reports exceptions and interrupts for a trace recording" },
};

/// What the session asks of the CPU with `@hasDecl`: several cores and
/// their schedule.
pub const session_optional_cpu = [_]Entry{
    .{ .name = "bindSpace", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = void }), .what = "install this core's MMU in the shared address space when it runs or is in focus" },
    .{ .name = "hasWork", .kind = .func, .by = "session.zig", .sig = m(&.{ .self, .{ .is = u64 } }, .{ .is = bool }), .what = "QEMU's cpu_has_work (default: !isSleeping())" },
    .{ .name = "hasQueuedWork", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "work queued for the core (a PSCI CPU_ON): the round ends" },
    .{ .name = "runQueuedWork", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = void }), .what = "run it, at the top of a round" },
    .{ .name = "fireTimers", .kind = .func, .by = "session.zig", .sig = m(&.{ .self, .{ .is = u64 } }, .{ .is = void }), .what = "fire the core's own timers due by the clock, whether or not it runs next" },
    .{ .name = "noteClock", .kind = .func, .by = "session.zig", .sig = m(&.{ .self, .{ .is = u64 } }, .{ .is = void }), .what = "a run bounded by time ended at this boundary: the core's clock brought up to it, as beforeBlock would first" },
    .{ .name = "nextDueNs", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = ?u64 }), .what = "nextDue in ns, for a core whose deadlines are not on a tick" },
    .{ .name = "onWarp", .kind = .func, .by = "session.zig", .sig = m(&.{ .self, .{ .is = u64 }, .{ .is = u64 } }, .{ .is = void }), .what = "the clock jumped while every core slept" },
    .{ .name = "releaseReset", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "carry out a reset asked for while every core sleeps" },
    .{ .name = "nextIsIo", .kind = .func, .by = "session.zig", .sig = m(&.{.self}, .{ .is = bool }), .what = "is the next instruction an I/O access (whose count QEMU rewinds)? For the ESP fork's fresh-turn rule" },
};

/// The `Frontend` namespace a session runs (src/core/session.zig's
/// `frontends`).
pub const frontend_required = [_]Entry{
    .{ .name = "name", .kind = .value, .by = "session.zig", .what = "the architecture's name in traces and snapshots, and its core's tag" },
    .{ .name = "arch_names", .kind = .value, .by = "session.zig", .what = "the machine file \"arch\" values it takes, for the message that refuses any other" },
    .{ .name = "Cpu", .kind = .type, .by = "session.zig", .what = "the CPU, which Engine(Cpu) runs" },
    .{ .name = "State", .kind = .type, .by = "session.zig", .what = "the state the IR works on, whose schema names the registers in a trace" },
    .{ .name = "status_reg", .kind = .value, .by = "session.zig", .what = "the register the core composes rather than stores (status reads it)" },
    .{ .name = "status", .kind = .func, .by = "session.zig", .arity = 1, .what = "read status_reg" },
    .{ .name = "claims", .kind = .func, .by = "session.zig", .arity = 1, .what = "is a machine file this frontend's?" },
    .{ .name = "create", .kind = .func, .by = "session.zig", .arity = 1, .what = "the CPU for the machine file, with the image loaded" },
    .{ .name = "elfArch", .kind = .func, .by = "session.zig", .arity = 1, .what = "the ELF machine its images are" },
    .{ .name = "loadAddr", .kind = .func, .by = "session.zig", .arity = 1, .what = "where an image segment linked at an address is written" },
    .{ .name = "reset", .kind = .func, .by = "session.zig", .arity = 2, .what = "the core's reset, at the image's entry" },
    .{ .name = "traceFlags", .kind = .func, .by = "session.zig", .arity = 1, .what = "the trace formatter's flags" },
    .{ .name = "saveCore", .kind = .func, .by = "session.zig", .arity = 1, .what = "the core's part of a snapshot" },
    .{ .name = "listing", .kind = .func, .by = "session.zig", .arity = 4, .what = "disassemble bytes at an address, in the core's current instruction set" },
};

pub const frontend_optional = [_]Entry{
    .{ .name = "createSecondary", .kind = .func, .by = "session.zig", .arity = 3, .what = "cores 1.. of a machine with \"cpus\" > 1 (without it, one core)" },
    .{ .name = "gdb", .kind = .type, .by = "gdbstub.zig", .what = "the GDB stub's register table and target description (without it, emu --gdb says so)" },
    .{ .name = "smp_boot_ticks", .kind = .marker, .by = "session.zig", .what = "the machine clock starts at the timebase's boot_ticks (QEMU's boot stub ran first)" },
};

/// Every list, for the tests and the near-miss check.
pub const all_lists = [_][]const Entry{
    &engine_required,
    &engine_optional,
    &session_required_cpu,
    &session_optional_cpu,
    &frontend_required,
    &frontend_optional,
};

/// Every name the lists hold, for use at run time.
pub const all_names: []const []const u8 = blk: {
    var out: []const []const u8 = &.{};
    for (all_lists) |l| for (l) |e| {
        out = out ++ [_][]const u8{e.name};
    };
    break :blk out;
};

pub fn isContractName(name: []const u8) bool {
    for (all_names) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

// ---- checking ----

/// What is wrong with `T`'s declaration of `e`, or null: missing, the
/// wrong kind, or the wrong signature.
fn entryProblem(comptime T: type, comptime e: Entry, comptime required: bool) ?[]const u8 {
    comptime {
        if (e.kind == .field) {
            if (!@hasField(T, e.name)) return if (required) missing(e) else null;
            const F = @FieldType(T, e.name);
            if (e.ty) |want| if (F != want)
                return std.fmt.comptimePrint("  field {s}: is {s}, expected {s} -- {s}\n", .{ e.name, @typeName(F), @typeName(want), e.what });
            return null;
        }
        if (!@hasDecl(T, e.name)) return if (required) missing(e) else null;
        const D = @TypeOf(@field(T, e.name));
        switch (e.kind) {
            .type => if (D != type) return wrongKind(e, D),
            .marker => if (D != void) return wrongKind(e, D),
            .value => if (e.ty) |want| if (D != want)
                return std.fmt.comptimePrint("  {s}: is {s}, expected {s} -- {s}\n", .{ e.name, @typeName(D), @typeName(want), e.what }),
            .func => {
                if (@typeInfo(D) != .@"fn") return wrongKind(e, D);
                const f = @typeInfo(D).@"fn";
                if (e.sig) |s| {
                    if (sigMismatch(T, f, s)) return std.fmt.comptimePrint("  fn {s}: is {s}, expected {s} -- {s}\n", .{ e.name, @typeName(D), sigName(T, s), e.what });
                } else if (e.arity) |n| if (f.params.len != n)
                    return std.fmt.comptimePrint("  fn {s}: takes {d} parameters, expected {d} -- {s}\n", .{ e.name, f.params.len, n, e.what });
            },
            .field => unreachable,
        }
        return null;
    }
}

fn missing(comptime e: Entry) []const u8 {
    const what = switch (e.kind) {
        .func => "pub fn",
        .value, .marker => "pub const",
        .type => "pub const (a type)",
        .field => "field",
    };
    return std.fmt.comptimePrint("  missing {s} {s} -- {s} (used by {s})\n", .{ what, e.name, e.what, e.by });
}

fn wrongKind(comptime e: Entry, comptime D: type) []const u8 {
    return std.fmt.comptimePrint("  {s}: a {s}, expected a {s} -- {s}\n", .{ e.name, @typeName(D), @tagName(e.kind), e.what });
}

fn sigMismatch(comptime T: type, comptime f: std.builtin.Type.Fn, comptime s: Sig) bool {
    if (f.params.len != s.params.len) return true;
    for (f.params, s.params) |p, want| {
        const P = p.type orelse continue; // generic: not checked
        switch (want) {
            .any => {},
            .self => if (P != *T and P != *const T) return true,
            .is => |W| if (P != W) return true,
        }
    }
    const R = f.return_type orelse return false;
    switch (s.ret) {
        .any => {},
        .is => |W| if (R != W) return true,
        .errors_or => |W| switch (@typeInfo(R)) {
            .error_union => |u| if (u.payload != W) return true,
            else => return true,
        },
    }
    return false;
}

fn sigName(comptime T: type, comptime s: Sig) []const u8 {
    var out: []const u8 = "fn (";
    for (s.params, 0..) |p, i| {
        if (i > 0) out = out ++ ", ";
        out = out ++ switch (p) {
            .self => "*" ++ shortName(T),
            .any => "anytype",
            .is => |W| @typeName(W),
        };
    }
    out = out ++ ") " ++ switch (s.ret) {
        .any => "anytype",
        .is => |W| @typeName(W),
        .errors_or => |W| "!" ++ @typeName(W),
    };
    return out;
}

fn shortName(comptime T: type) []const u8 {
    const n = @typeName(T);
    const dot = std.mem.lastIndexOfScalar(u8, n, '.') orelse return n;
    return n[dot + 1 ..];
}

/// Everything wrong with `T` against `required` and `optional`, one line
/// each, or "" when nothing is.
fn listProblems(comptime T: type, comptime required: []const Entry, comptime optional: []const Entry) []const u8 {
    comptime {
        @setEvalBranchQuota(200_000);
        var out: []const u8 = "";
        for (required) |e| if (entryProblem(T, e, true)) |p| {
            out = out ++ p;
        };
        for (optional) |e| if (entryProblem(T, e, false)) |p| {
            out = out ++ p;
        };
        return out;
    }
}

/// What is wrong with `Arch` as `Engine(Arch)`'s CPU, as the compile error
/// says it, or null.
pub fn cpuProblems(comptime Arch: type) ?[]const u8 {
    comptime {
        var out = listProblems(Arch, &engine_required, &engine_optional);
        if (@hasDecl(Arch, "takeRemap") and @hasDecl(Arch, "codeEpochs"))
            out = out ++ "  takeRemap and codeEpochs both declared: an arch has one or the other\n";
        if (out.len == 0) return null;
        return "frontend " ++ @typeName(Arch) ++ " does not meet the engine's contract (docs/frontends.md):\n" ++ out;
    }
}

/// What is wrong with `F` as a session's frontend (its namespace, and its
/// `Cpu` for the session and the engine), or null.
pub fn frontendProblems(comptime F: type) ?[]const u8 {
    comptime {
        var out = listProblems(F, &frontend_required, &frontend_optional);
        if (@hasDecl(F, "Cpu") and @TypeOf(F.Cpu) == type) {
            out = out ++ listProblems(F.Cpu, &session_required_cpu, &session_optional_cpu);
            if (cpuProblems(F.Cpu)) |p| out = out ++ p;
        }
        if (out.len == 0) return null;
        return "frontend " ++ @typeName(F) ++ " does not meet the session's contract (docs/frontends.md):\n" ++ out;
    }
}

/// Called from `Engine(Arch)`: a compile error naming each missing or
/// wrong declaration.
pub fn checkCpu(comptime Arch: type) void {
    comptime if (cpuProblems(Arch)) |p| @compileError(p);
}

/// Called from the session's `Slot(F)`.
pub fn checkFrontend(comptime F: type) void {
    comptime if (frontendProblems(F)) |p| @compileError(p);
}

/// The optional hooks of `list` that `T` declares.
pub fn provided(comptime T: type, comptime list: []const Entry) []const []const u8 {
    comptime {
        var out: []const []const u8 = &.{};
        for (list) |e| {
            const has = if (e.kind == .field) @hasField(T, e.name) else @hasDecl(T, e.name);
            if (has) out = out ++ [_][]const u8{e.name};
        }
        return out;
    }
}

/// The names of `T`'s pub declarations.
pub fn declNames(comptime T: type) []const []const u8 {
    comptime {
        var out: []const []const u8 = &.{};
        for (@typeInfo(T).@"struct".decls) |d| out = out ++ [_][]const u8{d.name};
        return out;
    }
}

/// A name close to a contract name without being one: a hook spelt wrong
/// (case aside, or within two edits for a name of six letters or more).
pub fn nearMiss(name: []const u8) ?[]const u8 {
    if (isContractName(name)) return null;
    for (all_names) |n| {
        if (std.ascii.eqlIgnoreCase(n, name)) return n;
        if (n.len >= 6 and name.len >= 6 and editDistance(n, name) <= 2) return n;
    }
    return null;
}

fn editDistance(a: []const u8, b: []const u8) usize {
    if (a.len > 63 or b.len > 63) return 64;
    var row: [64]usize = undefined;
    for (0..b.len + 1) |j| row[j] = j;
    for (a, 1..) |ca, i| {
        var prev = row[0];
        row[0] = i;
        for (b, 1..) |cb, j| {
            const cur = row[j];
            const sub = prev + @intFromBool(std.ascii.toLower(ca) != std.ascii.toLower(cb));
            row[j] = @min(sub, @min(row[j] + 1, row[j - 1] + 1));
            prev = cur;
        }
    }
    return row[b.len];
}

// ---- tests ----

const testing = std.testing;

test "the problems a frontend missing everything has name each declaration" {
    const Empty = struct {};
    const p = comptime cpuProblems(Empty).?;
    inline for (engine_required) |e| {
        try testing.expect(std.mem.indexOf(u8, p, "missing") != null);
        try testing.expect(std.mem.indexOf(u8, p, " " ++ e.name ++ " -- ") != null);
    }
    // Optional hooks absent are not problems.
    try testing.expect(std.mem.indexOf(u8, p, "quietBoundary") == null);
}

test "a wrong signature is named with what was expected" {
    const Bad = struct {
        pub fn pc(_: *@This()) u32 {
            return 0;
        }
        pub fn quietBoundary(_: *@This()) bool {
            return false;
        }
        pub const fetch_fault_uncounted: u8 = 1;
    };
    const p = comptime cpuProblems(Bad).?;
    try testing.expect(std.mem.indexOf(u8, p, "fn pc: is fn (") != null);
    try testing.expect(std.mem.indexOf(u8, p, "expected fn (*Bad) u64") != null);
    try testing.expect(std.mem.indexOf(u8, p, "fn quietBoundary: is") != null);
    try testing.expect(std.mem.indexOf(u8, p, "fetch_fault_uncounted: a u8, expected a marker") != null);
}

test "takeRemap and codeEpochs together are refused" {
    const Both = struct {
        pub fn takeRemap(_: *@This()) u2 {
            return 0;
        }
        pub fn codeEpochs(_: *@This()) [2]u32 {
            return .{ 0, 0 };
        }
    };
    const p = comptime cpuProblems(Both).?;
    try testing.expect(std.mem.indexOf(u8, p, "takeRemap and codeEpochs both") != null);
}

test "near misses of hook names are caught, real names and strangers are not" {
    try testing.expectEqualStrings("quietBoundary", nearMiss("quietBoundry").?);
    try testing.expectEqualStrings("nextDue", nearMiss("nextdue").?);
    try testing.expectEqualStrings("takeTbFlush", nearMiss("takeTBFlush").?);
    try testing.expect(nearMiss("nextDue") == null);
    try testing.expect(nearMiss("nextDueNs") == null);
    try testing.expect(nearMiss("setPc") == null);
    try testing.expect(nearMiss("interruptPending") == null);
}

test "every @hasDecl the engine and the session make names a hook in the contract" {
    const sources = .{
        .{ "engine.zig", @embedFile("engine.zig") },
        .{ "chain.zig", @embedFile("chain.zig") },
        .{ "tbcache.zig", @embedFile("tbcache.zig") },
        .{ "session.zig", @embedFile("../core/session.zig") },
        .{ "gdbstub.zig", @embedFile("../frontend/gdbstub.zig") },
        .{ "fuzz.zig", @embedFile("../fuzz/fuzz.zig") },
    };
    // The first argument of a frontend or CPU `@hasDecl`, as these files
    // spell them.
    const subjects = [_][]const u8{ "Arch", "F", "@TypeOf(c.cpu.*)", "@TypeOf(c).Frontend" };
    var seen: usize = 0;
    inline for (sources) |s| {
        const text: []const u8 = s[1];
        var at: usize = 0;
        while (std.mem.indexOfPos(u8, text, at, "@hasDecl(")) |i| {
            at = i + "@hasDecl(".len;
            const comma = std.mem.indexOfPos(u8, text, at, ", \"") orelse continue;
            const subject = text[at..comma];
            var ours = false;
            for (subjects) |x| if (std.mem.eql(u8, subject, x)) {
                ours = true;
            };
            if (!ours) continue;
            const start = comma + 3;
            const end = std.mem.indexOfScalarPos(u8, text, start, '"') orelse continue;
            const name = text[start..end];
            seen += 1;
            if (!isContractName(name)) {
                std.debug.print("{s}: @hasDecl({s}, \"{s}\") is not in src/emu/contract.zig's lists\n", .{ s[0], subject, name });
                return error.HookNotInContract;
            }
        }
    }
    try testing.expect(seen > 40);
}

const session = @import("../core/session.zig");

test "every shipped frontend meets the contract" {
    inline for (session.frontends) |F| {
        if (comptime frontendProblems(F)) |p| {
            std.debug.print("{s}", .{p});
            return error.ContractNotMet;
        }
    }
}

test "no shipped frontend declares a near miss of a hook name" {
    var bad: usize = 0;
    inline for (session.frontends) |F| {
        inline for (.{ F, F.Cpu }) |T| {
            for (comptime declNames(T)) |n| {
                const near = nearMiss(n) orelse continue;
                std.debug.print("{s}.{s} is close to the hook {s}: a typo?\n", .{ @typeName(T), n, near });
                bad += 1;
            }
        }
    }
    try testing.expectEqual(0, bad);
}

/// The optional hooks `F` provides, its CPU's and its namespace's.
pub fn providedBy(comptime F: type) []const []const u8 {
    return comptime provided(F.Cpu, &engine_optional) ++ provided(F.Cpu, &session_optional_cpu) ++ provided(F, &frontend_optional);
}

test "the optional hooks a frontend provides are listed" {
    const has = struct {
        fn f(comptime F: type, name: []const u8) bool {
            for (comptime providedBy(F)) |h| if (std.mem.eql(u8, h, name)) return true;
            return false;
        }
    }.f;
    const arm = @import("../arch/arm.zig");
    // A64 owns its translation epochs; A32 polls for a remap; the M
    // profile has no MMU and never chains a jump past a boundary.
    try testing.expect(has(arm.a64.Frontend, "codeEpochs") and !has(arm.a64.Frontend, "takeRemap"));
    try testing.expect(has(arm.a.Frontend, "takeRemap") and !has(arm.a.Frontend, "codeEpochs"));
    // Several M-profile cores (the RP2040's, PLAN.md M32 RE-6) take turns
    // without a chained jump past a boundary.
    try testing.expect(!has(arm.m.Frontend, "quietBoundary") and has(arm.m.Frontend, "createSecondary"));
    try testing.expect(has(arm.m.Frontend, "gdb"));
    if (false) { // the table in docs/frontends.md: flip to print it
        inline for (session.frontends) |F| {
            std.debug.print("{s}:", .{F.name});
            for (comptime providedBy(F)) |h| std.debug.print(" {s}", .{h});
            std.debug.print("\n", .{});
        }
    }
}
