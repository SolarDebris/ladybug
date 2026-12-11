//! The C API (`include/ladybug.h`, M12.IR2 part 5a): everything
//! `ladybug emu` does, from another program.
//!
//! One `lb_machine` is a session (src/core/session.zig), an instrumentation
//! core (src/analysis/instrument.zig), a snapshot tree, and whatever a caller has
//! attached. Nothing here is new behaviour: it is the CLI's own pieces
//! with a C-shaped front, so what a hook sees and what a snapshot holds
//! are the same as the documented formats.
//!
//! Rules this file keeps:
//!
//!   - Every exported function returns a status, or a value that cannot
//!     fail. A failure leaves a message in the machine (`lb_error`), and
//!     the machine usable.
//!   - Nothing crosses the ABI that ladybug owns and the caller might
//!     free. Strings handed out live in the machine until the call that
//!     replaces them.
//!   - A callback runs on the caller's thread with the run paused.
//!     Re-entering `lb_run`, `lb_close` or a restore from one is refused
//!     rather than attempted.

const std = @import("std");
const host = @import("../core/host.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const root = @import("../root.zig");
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const emu = @import("../emu.zig");
const instrument = @import("../analysis/instrument.zig");
const snaptree = @import("../core/snaptree.zig");
const agent_json = @import("agent_json.zig");
const emu_debug = @import("emu_debug.zig");
const emu_run = @import("emu_run.zig");
const svd = @import("../analysis/svd.zig");
const timeline_mod = @import("../core/timeline.zig");

pub const API_VERSION: u32 = 4;

/// A watchpoint (`lb_watchpoint_add`).
const WatchPoint = struct { id: u32, addr: u64, len: u64, reads: bool, writes: bool };

// -- the C types ---------------------------------------------------------------

pub const Status = enum(c_int) {
    ok = 0,
    setup = 1,
    arg = 2,
    nomem = 3,
    io = 4,
    memory = 5,
    refused = 6,
    reentrant = 7,
    stopped = 8,
    plugin = 9,
    unsupported = 10,
};

pub const StopKind = enum(c_int) {
    max_insns = 0,
    requested = 1,
    wfi = 2,
    halt = 3,
    bkpt = 4,
    fault = 5,
    lockup = 6,
    reset = 7,
    input = 8,
    plugin = 9,
    other = 10,
    // API version 2.
    breakpoint = 11,
    watchpoint = 12,
    unmodelled = 13,
    output = 14,
};

pub const CStop = extern struct {
    struct_size: usize = @sizeOf(CStop),
    kind: StopKind = .other,
    pc: u64 = 0,
    addr: u64 = 0,
    is_fault: c_int = 0,
    text: ?[*:0]const u8 = null,
};

pub const OpenOptions = extern struct {
    struct_size: usize = 0,
    machine_file: ?[*:0]const u8 = null,
    machine_json: ?[*:0]const u8 = null,
    image: ?[*:0]const u8 = null,
    plugins: ?[*]const ?[*:0]const u8 = null,
    plugin_count: usize = 0,
    plugin_dirs: ?[*]const ?[*:0]const u8 = null,
    plugin_dir_count: usize = 0,
    semihosting: c_int = -1,
    stop_on_fault: c_int = 0,
    console: ?*const fn ([*]const u8, usize, ?*anyopaque) callconv(.c) void = null,
    log: ?*const fn ([*]const u8, usize, ?*anyopaque) callconv(.c) void = null,
    user: ?*anyopaque = null,
    input: ?*const anyopaque = null,
    input_len: usize = 0,
    console_in: ?*const anyopaque = null,
    console_in_len: usize = 0,
};

pub const RegionKind = enum(c_int) { ram = 0, rom = 1, mmio = 2, alias = 3, other = 4 };

pub const CRegion = extern struct {
    struct_size: usize = @sizeOf(CRegion),
    name: ?[*:0]const u8 = null,
    base: u64 = 0,
    size: u64 = 0,
    kind: RegionKind = .other,
};

pub const HookKind = enum(c_int) { translate = 0, block = 1, insn = 2, mem = 3, exception = 4, stop = 5 };

pub const HookEvent = extern struct {
    struct_size: usize = @sizeOf(HookEvent),
    kind: HookKind,
    pc: u64 = 0,
    pc_end: u64 = 0,
    insns: u64 = 0,
    addr: u64 = 0,
    len: u64 = 0,
    value: u64 = 0,
    is_write: c_int = 0,
    is_mmio: c_int = 0,
    is_host: c_int = 0,
    exc_kind: c_int = 0,
    exc_number: u32 = 0,
    from: u64 = 0,
    to: u64 = 0,
    stop: ?*const CStop = null,
};

pub const HookFn = *const fn (?*Machine, *const HookEvent, ?*anyopaque) callconv(.c) void;

pub const HookOptions = extern struct {
    struct_size: usize = 0,
    /// `lb_hook_kind` as the caller wrote it, read as an integer: a value
    /// this build does not know -- an uninitialised struct, a newer
    /// header -- has to be an error, and switching on it as an enum
    /// would panic instead.
    kind: c_int = 0,
    func: ?HookFn = null,
    user: ?*anyopaque = null,
    pcs: ?[*]const u64 = null,
    pc_count: usize = 0,
    lo: u64 = 0,
    hi: u64 = 0,
    reads: c_int = 0,
    writes: c_int = 0,
};

// -- the machine ---------------------------------------------------------------

/// A writer that hands bytes to a C callback.
const Sink = struct {
    func: ?*const fn ([*]const u8, usize, ?*anyopaque) callconv(.c) void,
    user: ?*anyopaque,
    interface: Io.Writer,
    buf: [1024]u8 = undefined,
    /// Dropping what it is given (a timeline replaying).
    muted: bool = false,

    fn init(func: ?*const fn ([*]const u8, usize, ?*anyopaque) callconv(.c) void, user: ?*anyopaque) Sink {
        return .{ .func = func, .user = user, .interface = .{
            .vtable = &.{ .drain = drain, .flush = flush },
            .buffer = &.{},
        } };
    }

    fn pass(self: *Sink, b: []const u8) void {
        if (b.len == 0 or self.muted) return;
        if (self.func) |f| f(b.ptr, b.len, self.user);
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Sink = @alignCast(@fieldParentPtr("interface", w));
        self.pass(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            self.pass(d);
            n += d.len;
        }
        for (0..splat) |_| {
            self.pass(data[data.len - 1]);
            n += data[data.len - 1].len;
        }
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const self: *Sink = @alignCast(@fieldParentPtr("interface", w));
        self.pass(w.buffer[0..w.end]);
        w.end = 0;
    }
};

/// One attached C hook.
const CHook = struct {
    id: u32,
    opts: HookOptions,
    pcs: []u64 = &.{},
    ranges: [1]instrument.Hook.Range = undefined,
    machine: *Machine,
};

pub const Machine = struct {
    gpa: Allocator,
    threaded: *Io.Threaded,
    io: Io,
    s: *Session,
    instr: instrument.Core,
    tree: snaptree.Tree,
    console: *Sink,
    log: *Sink,
    /// Owned copies of the strings and buffers the caller handed over.
    arena: std.heap.ArenaAllocator,
    hooks: std.ArrayList(*CHook) = .empty,
    next_hook_id: u32 = 1,
    /// A C hook is running: re-entering the run is refused.
    in_hook: bool = false,
    /// Which kind, while one is. A block hook is at a settled instruction
    /// boundary, so a snapshot taken from it resumes correctly; the others
    /// are not, and a snapshot from them would restore to a state the
    /// machine never really had.
    hook_kind: HookKind = .block,
    err_buf: [512]u8 = undefined,
    err_len: usize = 0,
    stop_text: [256]u8 = undefined,
    stop_text_len: usize = 0,
    last_stop: CStop = .{},
    /// What the trace writers buffer into, one per machine.
    text_buf: []u8 = &.{},
    bin_buf: []u8 = &.{},
    /// NUL-terminated region names handed out by `lb_region_at`, made
    /// once each: the caller is given a pointer into the machine.
    region_names: std.ArrayList(?[*:0]const u8) = .empty,
    /// Where `lb_coverage` writes, and what it has collected.
    cov: ?emu.drcov.Coverage = null,
    cov_path: []const u8 = "",
    /// A trace file being written, if any.
    trace_file: ?Io.File = null,
    trace_writer: ?*Io.File.Writer = null,
    trace_rec: ?*emu.trace.Recorder = null,
    text_trace: ?Io.File = null,
    text_writer: ?*Io.File.Writer = null,
    scripts: ?*@import("../analysis/lua_instr.zig").Scripts = null,
    /// The machine file's `"hle"` replacements (PLAN.md M28 RH-2).
    hle: ?*@import("../rehost/hle.zig").Hle = null,

    // -- an agent's session (API version 2, PLAN.md M27 AG-4) --
    /// What the machine was opened with, for the JSON objects.
    image_path: []const u8 = "",
    machine_name: []const u8 = "",
    /// The console goes through this on its way to `console`:
    /// `lb_stop_on_output`'s text (one pattern, in `marker_buf`).
    watch: *emu.output_watch.OutputWatch = undefined,
    marker_buf: [emu.output_watch.max_len]u8 = undefined,
    /// The image's symbols, made on first use.
    syms: ?agent_json.Symbols = null,
    /// The last blocks entered (`lb_history_enable`).
    recent: agent_json.Recent = .{},
    recent_on: bool = false,
    /// Host breakpoints, and watchpoints with the access that hit one.
    breaks: std.AutoHashMapUnmanaged(u64, void) = .empty,
    watches: std.ArrayList(WatchPoint) = .empty,
    next_watch_id: u32 = 1,
    watch_hooked: bool = false,
    hit: ?agent_json.Cause.Access = null,
    /// The peripheral report (`lb_report_enable`), its SVD, and whether a
    /// run stops at an access no model owns.
    report: ?*emu.mmio_report.Report = null,
    device: ?svd.Device = null,
    svd_path: []const u8 = "",
    stop_unmodelled: bool = false,
    unmodelled_new_only: bool = false,
    unmodelled_seen: std.AutoHashMapUnmanaged(u64, void) = .empty,
    /// The last run's stop as the engine gave it, and what ended it.
    last_engine_stop: Stop = .max_insns,
    last_cause: agent_json.Cause = .none,
    /// The last JSON handed out (`lb_*_json`), NUL-terminated.
    json_out: ?[:0]u8 = null,
    sym_buf: [256]u8 = undefined,
    /// Console input given with `lb_console_input`, not yet read.
    console_in_buf: []u8 = &.{},
    /// The fuzz input as it was at each named snapshot (the snapshot
    /// holds the position, not the bytes): `lb_solve` leaves its last
    /// run's input in the machine, and going back to a snapshot brings
    /// back the input it was taken with. The slices are the arena's.
    snap_inputs: std.ArrayList(SnapInput) = .empty,
    run_start: u64 = 0,
    /// API version 3 (M28 AN-2): reverse execution, and what a replay put
    /// aside while it was quiet.
    timeline: ?*timeline_mod.Timeline = null,
    /// A data-flow query (M28 AN-1).
    dataflow: ?*@import("../analysis/dataflow.zig").DataFlow = null,
    replaying: bool = false,
    quiet_saved: struct { armed: bool = true, stop_unmodelled: bool = false, recent: agent_json.Recent = .{} } = .{},

    fn setError(self: *Machine, comptime fmt: []const u8, args: anytype) void {
        var w = Io.Writer.fixed(&self.err_buf);
        w.print(fmt, args) catch {};
        self.err_len = w.buffered().len;
        if (self.err_len == self.err_buf.len) self.err_len -= 1;
        self.err_buf[self.err_len] = 0;
    }

    fn errorText(self: *Machine) [*:0]const u8 {
        if (self.err_len == 0) {
            self.err_buf[0] = 0;
            return @ptrCast(&self.err_buf);
        }
        return @ptrCast(&self.err_buf);
    }
};

/// The message for the last failing `lb_open`, which has no machine yet.
var open_error: [512]u8 = .{0} ** 512;

fn setOpenError(comptime fmt: []const u8, args: anytype) void {
    var w = Io.Writer.fixed(open_error[0 .. open_error.len - 1]);
    w.print(fmt, args) catch {};
    open_error[w.buffered().len] = 0;
}

fn span(s: ?[*:0]const u8) []const u8 {
    return if (s) |p| std.mem.span(p) else "";
}

var temp_seq: std.atomic.Value(u32) = .init(0);

/// Where to put a temporary file: the caller's `TMPDIR`, or /tmp.
fn tmpDir() []const u8 {
    const c = struct {
        extern "c" fn getenv(name: [*:0]const u8) ?[*:0]u8;
    };
    const v = c.getenv("TMPDIR") orelse return "/tmp";
    const text = std.mem.span(v);
    return if (text.len == 0) "/tmp" else text;
}

/// `machine_json` goes through a file, because the session reads machines
/// from files and one path through the parser is better than two. The file
/// is created exclusively with a random name and mode 0600, so it cannot
/// land on a path someone else planted (the old name was predictable and
/// followed a symlink), and the caller's description cannot be read by
/// another user while it exists -- which is only until `lb_open` returns.
fn writeTempJson(m: *Machine, json: []const u8) ![]const u8 {
    const dir = tmpDir();
    // The name only has to be unused: `exclusive` is what makes this safe,
    // so a planted path or a symlink fails the create instead of being
    // written through. The counter keeps two machines in one process apart.
    const seed = @intFromPtr(m) ^ (@as(u64, temp_seq.fetchAdd(1, .monotonic)) << 32);
    var i: u32 = 0;
    while (i < 64) : (i += 1) {
        const path = try std.fmt.allocPrint(m.arena.allocator(), "{s}/ladybug-capi-{d}-{x}.json", .{
            dir, host.getpid(), seed +% @as(u64, i) *% 0x9e37_79b9_7f4a_7c15,
        });
        const f = Io.Dir.cwd().createFile(m.io, path, .{ .exclusive = true }) catch |e| switch (e) {
            error.PathAlreadyExists => continue,
            else => return e,
        };
        defer f.close(m.io);
        // `createFile` has no mode, so take the group and world bits off
        // the file we just made: the description is the caller's, not the
        // machine's neighbours'.
        const cm = struct {
            extern "c" fn fchmod(fd: c_int, mode: c_uint) c_int;
        };
        _ = cm.fchmod(f.handle, 0o600);
        var buf: [256]u8 = undefined;
        var w = f.writer(m.io, &buf);
        w.interface.writeAll(json) catch return error.WriteFailed;
        w.interface.flush() catch return error.WriteFailed;
        return path;
    }
    return error.PathAlreadyExists;
}

/// A caller's input struct as this build sees it: their bytes up to the
/// size they compiled against, and zero (the field's default) beyond. A
/// program built against an older header has a shorter struct, and
/// reading the fields it does not have would read past it -- which is a
/// segfault, not a diagnostic. Every input struct begins with its own
/// size, so that one field is the only thing taken on trust.
fn inputStruct(comptime T: type, p: *const T) T {
    var out: T = .{};
    const given = @as(*const usize, @ptrCast(@alignCast(p))).*;
    const n = @min(given, @sizeOf(T));
    if (n <= @sizeOf(usize)) return out; // nothing beyond the size itself
    @memcpy(std.mem.asBytes(&out)[0..n], @as([*]const u8, @ptrCast(p))[0..n]);
    out.struct_size = n;
    return out;
}

/// A caller's string, copied into the machine's arena. The session keeps
/// the paths it is given rather than copying them -- the CLI's come from
/// argv and outlive the run -- so a C caller's stack buffer, or a Python
/// string that is collected the moment `lb_open` returns, has to be
/// copied here. Anything that outlives the call goes through this.
fn own(m: *Machine, s: ?[*:0]const u8) Allocator.Error![]const u8 {
    return m.arena.allocator().dupe(u8, span(s));
}

// -- "schedule": "threads" -----------------------------------------------------

/// The calls a machine running `"schedule": "threads"` (each core on its
/// own host thread, not exact: PLAN.md M32 SP-6 item 3) takes: opening,
/// running, reading and writing registers and memory between runs, the
/// console, the symbols and the JSON a run's stop is told in, and taking
/// off what was never put on. Every other `export fn` refuses with
/// `LB_ERR_UNSUPPORTED` (`refuseThreads`); the test below fails on one that
/// does neither, so a call added later is refused until it is shown to
/// work with a host thread per core and listed here.
const threads_allowed = [_][]const u8{
    "lb_api_version",      "lb_version",           "lb_error",             "lb_open",           "lb_close",
    "lb_run",              "lb_retired",           "lb_request_stop",      "lb_reg_count",      "lb_reg_name",
    "lb_reg_read",         "lb_reg_write",         "lb_pc",                "lb_mem_read",       "lb_mem_write",
    "lb_region_count",     "lb_region_at",         "lb_symbol",            "lb_hook_remove",    "lb_coverage_write",
    "lb_history_enable",   "lb_breakpoint_remove", "lb_watchpoint_remove", "lb_stop_on_output", "lb_console_input",
    "lb_report_json",      "lb_stop_json",         "lb_disas_json",        "lb_symbol_at",      "lb_symbols_json",
    "lb_timeline_disable", "lb_timeline_json",     "lb_dataflow_json",     "lb_dataflow_end",
};

/// A call a threads machine does not take: the error says so, and the
/// caller returns `LB_ERR_UNSUPPORTED`. `what` names the call and what it
/// would have started.
fn refuseThreads(m: *Machine, comptime what: []const u8) bool {
    if (!m.s.notExact()) return false;
    m.setError("{s}{s}", .{ what, Session.threads_refused });
    return true;
}

test "every C API call either a threads machine takes or refuses it (PLAN.md M32 SP-6 item 3)" {
    const src = @embedFile("capi.zig");
    for (threads_allowed) |name| {
        var buf: [64]u8 = undefined;
        const decl = try std.fmt.bufPrint(&buf, "export fn {s}(", .{name});
        try std.testing.expect(std.mem.indexOf(u8, src, decl) != null);
    }
    var it = std.mem.splitSequence(u8, src, "\nexport fn ");
    _ = it.next();
    var n: usize = 0;
    while (it.next()) |rest| {
        const name = rest[0..std.mem.indexOfScalar(u8, rest, '(').?];
        const body = rest[0 .. std.mem.indexOf(u8, rest, "\n}\n") orelse rest.len];
        const allowed = for (threads_allowed) |a| {
            if (std.mem.eql(u8, a, name)) break true;
        } else false;
        const refuses = std.mem.indexOf(u8, body, "refuseThreads(m, \"") != null;
        if (allowed == refuses) std.debug.print("\n    {s}: {s}\n", .{ name, if (allowed) "both allowed and refused" else "neither allowed for threads nor refused" });
        try std.testing.expect(allowed != refuses);
        n += 1;
    }
    try std.testing.expect(n > 50);
}

// -- version -------------------------------------------------------------------

export fn lb_api_version() u32 {
    return API_VERSION;
}

export fn lb_version() [*:0]const u8 {
    return root.version;
}

export fn lb_error(m: ?*Machine) [*:0]const u8 {
    if (m) |x| return x.errorText();
    return @ptrCast(&open_error);
}

// -- opening -------------------------------------------------------------------

export fn lb_open(opts_in: ?*const OpenOptions, out: ?**Machine) Status {
    const out_p = out orelse return .arg;
    const given = opts_in orelse {
        setOpenError("lb_open: no options", .{});
        return .arg;
    };
    if (given.struct_size < @sizeOf(usize) * 2) {
        setOpenError("lb_open: struct_size {d} is too small", .{given.struct_size});
        return .arg;
    }
    // Only the caller's own fields, whatever this build's struct holds.
    const opts = inputStruct(OpenOptions, given);
    const gpa = std.heap.smp_allocator;
    const m = gpa.create(Machine) catch return .nomem;
    m.* = .{
        .gpa = gpa,
        .threaded = undefined,
        .io = undefined,
        .s = undefined,
        .instr = undefined,
        .tree = undefined,
        .console = undefined,
        .log = undefined,
        .arena = .init(gpa),
    };
    const a = m.arena.allocator();

    // From here on every failure goes through `cleanup`, which frees the
    // machine: returning .nomem without it leaks one, and `threaded` has
    // to exist before cleanup can run at all.
    m.threaded = gpa.create(Io.Threaded) catch {
        m.arena.deinit();
        gpa.destroy(m);
        return .nomem;
    };
    m.threaded.* = .init(gpa, .{});
    m.io = m.threaded.io();
    m.console = a.create(Sink) catch {
        cleanup(m);
        return .nomem;
    };
    m.console.* = Sink.init(opts.console, opts.user);
    m.log = a.create(Sink) catch {
        cleanup(m);
        return .nomem;
    };
    m.log.* = Sink.init(opts.log, opts.user);
    m.watch = a.create(emu.output_watch.OutputWatch) catch {
        cleanup(m);
        return .nomem;
    };
    m.watch.* = emu.output_watch.OutputWatch.init(&m.console.interface);
    m.watch.on_hit = .{ .ctx = m, .func = onOutputHit };

    // A machine description given as JSON goes to a temporary file: the
    // session reads machines from files, and one path through the parser
    // is better than two.
    var machine_path = own(m, opts.machine_file) catch {
        cleanup(m);
        return .nomem;
    };
    var json_tmp: []const u8 = "";
    if (machine_path.len == 0) {
        const json = span(opts.machine_json);
        if (json.len == 0) {
            setOpenError("lb_open: give machine_file or machine_json", .{});
            cleanup(m);
            return .arg;
        }
        machine_path = writeTempJson(m, json) catch |e| {
            setOpenError("lb_open: cannot write the machine description: {t}", .{e});
            cleanup(m);
            return if (e == error.OutOfMemory) .nomem else .io;
        };
        json_tmp = machine_path;
    }
    // The session reads the machine file once, in `create`: the temporary
    // is gone before this call returns either way.
    defer if (json_tmp.len != 0) Io.Dir.cwd().deleteFile(m.io, json_tmp) catch {};

    var plugins: std.ArrayList([]const u8) = .empty;
    if (opts.plugins) |p| for (0..opts.plugin_count) |i| {
        plugins.append(a, own(m, p[i]) catch {
            cleanup(m);
            return .nomem;
        }) catch {
            cleanup(m);
            return .nomem;
        };
    };
    var dirs: std.ArrayList([]const u8) = .empty;
    if (opts.plugin_dirs) |p| for (0..opts.plugin_dir_count) |i| {
        dirs.append(a, own(m, p[i]) catch {
            cleanup(m);
            return .nomem;
        }) catch {
            cleanup(m);
            return .nomem;
        };
    };

    var diag = session_mod.Diagnostic{};
    const image_path = own(m, opts.image) catch {
        cleanup(m);
        return .nomem;
    };
    m.s = Session.create(m.gpa, m.io, .{
        .machine_path = machine_path,
        .image_path = image_path,
        .plugins = plugins.items,
        .search_dirs = dirs.items,
        .console = &m.watch.interface,
        .log_out = &m.log.interface,
        .fault_log = &m.log.interface,
        .semihosting = if (opts.semihosting < 0) null else opts.semihosting != 0,
        .stop_on_fault = opts.stop_on_fault != 0,
    }, &diag) catch |e| {
        switch (e) {
            error.SetupFailed => setOpenError("{s}", .{diag.message()}),
            else => setOpenError("{t}", .{e}),
        }
        cleanup(m);
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    m.image_path = image_path;
    m.machine_name = if (json_tmp.len != 0) "(machine_json)" else machine_path;
    m.instr = instrument.Core.init(m.gpa, m.s);
    m.instr.out = &m.log.interface;
    m.tree = snaptree.Tree.init(m.gpa, m.s);
    {
        // The machine file's high-level handlers: an MCP session (which
        // opens through here) gets them as `emu` does.
        var why_buf: [600]u8 = undefined;
        var why = Io.Writer.fixed(&why_buf);
        m.hle = @import("../rehost/hle.zig").Hle.fromMachine(m.gpa, m.io, m.s, &m.instr, machine_path, &.{}, &m.watch.interface, &why) catch |e| {
            const said = std.mem.trimEnd(u8, why.buffered(), "\n");
            if (said.len > 0) setOpenError("{s}", .{said}) else setOpenError("hle: {t}", .{e});
            m.instr.deinit();
            m.tree.deinit();
            m.s.destroy();
            cleanup(m);
            return if (e == error.OutOfMemory) .nomem else .setup;
        };
        if (m.hle != null) m.instr.attach() catch {
            cleanup(m);
            return .nomem;
        };
        // A machine file's "hle" (or "injections") on a threads machine:
        // refused now, by name, not met by the first run.
        if (m.s.threadsRefusal()) |refused| {
            setOpenError("{s}", .{refused});
            if (m.hle) |h| h.destroy();
            m.instr.deinit();
            m.tree.deinit();
            m.s.destroy();
            cleanup(m);
            return .setup;
        }
    }

    if (opts.input) |p| {
        // As `emu --input`: a fuzz input stream is an exact feature
        // (PLAN.md M32 SP-6 item 3's proofreading).
        if (m.s.notExact()) {
            setOpenError("an input stream{s}", .{Session.threads_refused});
            if (m.hle) |h| h.destroy();
            m.instr.deinit();
            m.tree.deinit();
            m.s.destroy();
            cleanup(m);
            return .setup;
        }
        const bytes = a.dupe(u8, @as([*]const u8, @ptrCast(p))[0..opts.input_len]) catch {
            cleanup(m);
            return .nomem;
        };
        m.s.sys.space.input.setFuzz(bytes);
    }
    if (opts.console_in) |p| {
        const bytes = a.dupe(u8, @as([*]const u8, @ptrCast(p))[0..opts.console_in_len]) catch {
            cleanup(m);
            return .nomem;
        };
        m.s.sys.space.console_in.reset(bytes);
    }

    if (m.s.boot()) |stop| {
        m.last_stop = cStop(m, stop);
        setOpenError("the machine stopped while booting: {s}", .{span(m.last_stop.text)});
        // The machine is usable (a caller may want to look at it), so this
        // is not a failure to open.
    }
    out_p.* = m;
    return .ok;
}

fn cleanup(m: *Machine) void {
    m.arena.deinit();
    m.threaded.deinit();
    m.gpa.destroy(m.threaded);
    m.gpa.destroy(m);
}

export fn lb_close(m_in: ?*Machine) void {
    const m = m_in orelse return;
    if (m.in_hook) return; // refused: the run is inside a callback
    coverageWrite(m) catch {};
    timelineOff(m);
    dataflowOff(m);
    if (m.scripts) |x| x.destroy();
    if (m.hle) |h| h.destroy();
    m.instr.deinit();
    for (m.hooks.items) |h| m.gpa.destroy(h);
    m.hooks.deinit(m.gpa);
    m.region_names.deinit(m.gpa);
    m.tree.deinit();
    if (m.cov) |*c| c.deinit();
    stopTextTrace(m);
    stopBinaryTrace(m);
    // The report points into the session's address space: before it goes.
    if (m.report) |r| {
        r.deinit();
        m.gpa.destroy(r);
    }
    if (m.device) |*d| d.deinit();
    if (m.syms) |*x| x.deinit();
    m.breaks.deinit(m.gpa);
    m.watches.deinit(m.gpa);
    m.unmodelled_seen.deinit(m.gpa);
    if (m.json_out) |j| m.gpa.free(j);
    if (m.console_in_buf.len > 0) m.gpa.free(m.console_in_buf);
    m.snap_inputs.deinit(m.gpa);
    m.s.destroy();
    cleanup(m);
}

export fn lb_reset(m_in: ?*Machine) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a reset of the machine")) return .unsupported;
    if (m.in_hook) return .reentrant;
    m.s.resetCounters();
    defer timelineRestart(m, false);
    if (m.s.boot()) |stop| {
        m.last_stop = cStop(m, stop);
        return .stopped;
    }
    return .ok;
}

// -- running -------------------------------------------------------------------

fn cStop(m: *Machine, stop: Stop) CStop {
    var w = Io.Writer.fixed(m.stop_text[0 .. m.stop_text.len - 1]);
    stop.describe(&w) catch {};
    m.stop_text_len = w.buffered().len;
    m.stop_text[m.stop_text_len] = 0;
    var out = CStop{
        .kind = switch (stop) {
            .max_insns => .max_insns,
            .requested => .requested,
            .wfi => .wfi,
            .halt => .halt,
            .bkpt => .bkpt,
            .lockup => .lockup,
            .reset_request, .reset_loop => .reset,
            .input_exhausted => .input,
            .plugin_error => .plugin,
            .unmapped_fetch, .mem_fault, .undefined_instruction, .invalid_state, .security_fault, .lifter_error, .fault_loop => .fault,
        },
        .is_fault = @intFromBool(stop.isFault()),
        .text = @ptrCast(&m.stop_text),
    };
    out.pc = switch (stop) {
        .unmapped_fetch, .wfi, .halt, .lockup, .reset_request, .reset_loop, .requested, .lifter_error, .fault_loop => |pc| pc,
        .mem_fault => |f| f.pc,
        .undefined_instruction => |u| u.pc,
        .invalid_state => |i| i.pc,
        .security_fault => |s| s.pc,
        .bkpt => |b| b.pc,
        else => m.s.programCounter(),
    };
    out.addr = switch (stop) {
        .mem_fault => |f| f.addr,
        .invalid_state => |i| i.target,
        .bkpt => |b| b.imm,
        .security_fault => |s| s.addr orelse 0,
        else => 0,
    };
    return out;
}

/// What ended the run beyond the engine's stop: an access no model owns
/// (with `lb_report_stop_on_unmodelled`), a watchpoint, the console text
/// of `lb_stop_on_output`, or a host breakpoint.
fn causeOf(m: *Machine, stop: Stop, start: u64) agent_json.Cause {
    if (m.report) |r| if (m.stop_unmodelled) if (r.unmodelled) |u| return .{ .unmodelled = u };
    if (m.hit) |h| return .{ .watchpoint = h };
    if (stop == .requested) if (m.watch.hitPattern()) |p| return .{ .marker = .{ .action = "end", .text = p.text } };
    if (stop == .max_insns and m.s.retired() != start and m.breaks.contains(m.s.programCounter()))
        return .{ .pc_breakpoint = m.s.programCounter() };
    return .none;
}

/// The C stop for a cause: its kind, pc and words (as `stop.text` in the
/// JSON says them).
fn causeStop(m: *Machine, stop: Stop, cause: agent_json.Cause) void {
    var w = Io.Writer.fixed(m.stop_text[0 .. m.stop_text.len - 1]);
    const c = &m.last_stop;
    switch (cause) {
        .none => return,
        .unmodelled => |u| {
            c.kind = .unmodelled;
            c.pc = u.pc;
            c.addr = u.addr;
            w.print("unmodelled {s} {d} bytes at 0x{x:0>8} at pc=0x{x:0>8}", .{ u.kind, u.size, u.addr, u.pc }) catch {};
        },
        .watchpoint => |u| {
            c.kind = .watchpoint;
            c.pc = u.pc;
            c.addr = u.addr;
            w.print("watchpoint: {s} {d} bytes at 0x{x:0>8} at pc=0x{x:0>8}", .{ u.kind, u.size, u.addr, u.pc }) catch {};
        },
        .pc_breakpoint => |pc| {
            c.kind = .breakpoint;
            c.pc = pc;
            c.addr = pc;
            w.print("breakpoint at pc=0x{x:0>8}", .{pc}) catch {};
        },
        .marker => |mk| {
            c.kind = .output;
            w.print("end-output \"{f}\", ", .{std.zig.fmtString(mk.text)}) catch {};
            stop.describe(&w) catch {};
        },
    }
    c.is_fault = 0;
    m.stop_text_len = w.buffered().len;
    m.stop_text[m.stop_text_len] = 0;
}

fn finishRun(m: *Machine, stop: Stop, out: ?*CStop) Status {
    // Describe it before telling the hooks, so a stop hook can read it.
    m.last_stop = cStop(m, stop);
    m.last_engine_stop = stop;
    m.last_cause = causeOf(m, stop, m.run_start);
    causeStop(m, stop, m.last_cause);
    m.instr.finish(stop);
    if (out) |p| {
        const want = @min(p.struct_size, @sizeOf(CStop));
        const src = std.mem.asBytes(&m.last_stop);
        @memcpy(@as([*]u8, @ptrCast(p))[0..want], src[0..want]);
        p.struct_size = want;
    }
    if (m.console.func != null) m.console.interface.flush() catch {};
    if (m.log.func != null) m.log.interface.flush() catch {};
    if (m.text_writer) |w| w.interface.flush() catch {};
    return .ok;
}

export fn lb_run(m_in: ?*Machine, max_insns: u64, out: ?*CStop) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    // A new run: what ended the last one is forgotten.
    m.hit = null;
    m.watch.reset();
    if (m.report) |r| r.unmodelled = null;
    m.run_start = m.s.retired();
    const budget: ?u64 = if (max_insns == 0) null else max_insns;
    const stop = (if (m.timeline) |t| t.run(budget, &m.breaks, .{ .ctx = m, .func = runStopped }) else m.s.run(budget)) catch |e| {
        m.setError("the run failed: {t}", .{e});
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    return finishRun(m, stop, out);
}

export fn lb_step(m_in: ?*Machine, n: u64, out: ?*CStop) Status {
    const m = m_in orelse return .arg;
    // The cores claim the budget in shares: one step may retire none.
    if (refuseThreads(m, "a step of N instructions")) return .unsupported;
    return lb_run(m, @max(n, 1), out);
}

export fn lb_run_to(m_in: ?*Machine, pc: u64, max_insns: u64, out: ?*CStop) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a stop at a pc")) return .unsupported;
    if (m.in_hook) return .reentrant;
    m.s.setStopAt(pc);
    defer m.s.setStopAt(null);
    return lb_run(m, max_insns, out);
}

export fn lb_retired(m_in: ?*Machine) u64 {
    const m = m_in orelse return 0;
    return m.s.retired();
}

export fn lb_request_stop(m_in: ?*Machine) void {
    const m = m_in orelse return;
    m.s.requestStop();
}

// -- registers -----------------------------------------------------------------

/// Names that are not in the state schema but are taken wherever a
/// register name is: the aliases for r13..r15, and the composed flags
/// register (`xpsr`, `cpsr`), which reads but does not write.
const alias_regs = [_][:0]const u8{ "sp", "lr", "pc" };

export fn lb_reg_count(m_in: ?*Machine) usize {
    const m = m_in orelse return 0;
    return m.s.traceArch().schema.len + alias_regs.len + 1;
}

export fn lb_reg_name(m_in: ?*Machine, i: usize) ?[*:0]const u8 {
    const m = m_in orelse return null;
    const schema = m.s.traceArch().schema;
    // The schema's names are comptime strings, which are NUL-terminated
    // in the binary.
    if (i < schema.len) return @ptrCast(schema[i].name.ptr);
    const j = i - schema.len;
    if (j < alias_regs.len) return alias_regs[j].ptr;
    if (j == alias_regs.len) return m.s.derivedRegName().ptr;
    return null;
}

/// The kept NUL-terminated name of region `i`.
fn regionNameImpl(m: *Machine, i: usize, name: []const u8) Allocator.Error![*:0]const u8 {
    while (m.region_names.items.len <= i) try m.region_names.append(m.gpa, null);
    if (m.region_names.items[i]) |p| return p;
    const owned = try m.arena.allocator().dupeZ(u8, name);
    m.region_names.items[i] = owned.ptr;
    return owned.ptr;
}

fn ctxOf(m: *Machine) instrument.Ctx {
    return .{ .s = m.s, .core = &m.instr, .pc = m.s.programCounter() };
}

export fn lb_reg_read(m_in: ?*Machine, name: ?[*:0]const u8, out: ?*u64) Status {
    const m = m_in orelse return .arg;
    const p = out orelse return .arg;
    const v = ctxOf(m).reg(span(name)) orelse {
        m.setError("no register '{s}'", .{span(name)});
        return .arg;
    };
    p.* = v;
    return .ok;
}

export fn lb_reg_write(m_in: ?*Machine, name: ?[*:0]const u8, value: u64) Status {
    const m = m_in orelse return .arg;
    const cx = ctxOf(m);
    if (std.mem.eql(u8, span(name), "pc")) {
        cx.setPc(value);
        timelineDiverged(m);
        return .ok;
    }
    defer timelineDiverged(m);
    if (!cx.setReg(span(name), value)) {
        if (std.mem.eql(u8, span(name), m.s.derivedRegName())) {
            m.setError("'{s}' is composed from the flags and the mode bits, not stored, so it reads but cannot be written: write the parts instead", .{span(name)});
        } else if (std.mem.eql(u8, span(name), "retired")) {
            m.setError("'retired' is the instruction count, which the machine keeps: it reads but cannot be written", .{});
        } else m.setError("no register '{s}' to write", .{span(name)});
        return .arg;
    }
    return .ok;
}

export fn lb_pc(m_in: ?*Machine) u64 {
    const m = m_in orelse return 0;
    return m.s.programCounter();
}

// -- memory --------------------------------------------------------------------

export fn lb_mem_read(m_in: ?*Machine, addr: u64, buf: ?*anyopaque, len: usize) Status {
    const m = m_in orelse return .arg;
    const p = buf orelse return .arg;
    if (len == 0) return .ok;
    const bytes = @as([*]u8, @ptrCast(p))[0..len];
    m.s.sys.space.readBytes(addr, bytes) catch |e| {
        m.setError("cannot read 0x{x}..0x{x}: {t}", .{ addr, addr +| len, e });
        return .memory;
    };
    return .ok;
}

export fn lb_mem_write(m_in: ?*Machine, addr: u64, buf: ?*const anyopaque, len: usize) Status {
    const m = m_in orelse return .arg;
    const p = buf orelse return .arg;
    if (len == 0) return .ok;
    const bytes = @as([*]const u8, @ptrCast(p))[0..len];
    m.s.sys.space.writeBytes(addr, bytes) catch |e| {
        m.setError("cannot write 0x{x}..0x{x}: {t}", .{ addr, addr +| len, e });
        return .memory;
    };
    timelineDiverged(m);
    return .ok;
}

export fn lb_region_count(m_in: ?*Machine) usize {
    const m = m_in orelse return 0;
    return m.s.sys.space.regions.items.len;
}

export fn lb_region_at(m_in: ?*Machine, i: usize, out: ?*CRegion) Status {
    const m = m_in orelse return .arg;
    const p = out orelse return .arg;
    const regions = m.s.sys.space.regions.items;
    if (i >= regions.len) return .arg;
    const r = &regions[i];
    // The names come from the machine file's text, which the session
    // keeps, and are not NUL-terminated: copy each one once and keep it,
    // rather than filling the arena a little more on every call.
    const name = regionNameImpl(m, i, r.name) catch return .nomem;
    var out_r = CRegion{
        .name = name,
        .base = r.base,
        .size = r.size,
        .kind = switch (r.kind) {
            .ram => .ram,
            .rom => .rom,
            .mmio => .mmio,
            .alias => .alias,
            else => .other,
        },
    };
    const want = @min(p.struct_size, @sizeOf(CRegion));
    @memcpy(@as([*]u8, @ptrCast(p))[0..want], std.mem.asBytes(&out_r)[0..want]);
    p.struct_size = want;
    return .ok;
}

export fn lb_symbol(m_in: ?*Machine, name: ?[*:0]const u8, out: ?*u64) Status {
    const m = m_in orelse return .arg;
    const p = out orelse return .arg;
    p.* = m.s.symbol(span(name)) orelse {
        m.setError("no symbol '{s}' in the image", .{span(name)});
        return .arg;
    };
    return .ok;
}

// -- hooks ---------------------------------------------------------------------

fn call(h: *CHook, e: HookEvent) void {
    const f = h.opts.func orelse return;
    const m = h.machine;
    const was = m.in_hook;
    const was_kind = m.hook_kind;
    m.in_hook = true;
    m.hook_kind = e.kind;
    defer {
        m.in_hook = was;
        m.hook_kind = was_kind;
    }
    f(m, &e, h.opts.user);
}

/// Where a snapshot may be taken: outside a hook, or from a block hook,
/// which the engine calls at a block boundary with every deferred write
/// settled. From a memory or instruction hook the machine is in the middle
/// of an instruction, and a snapshot taken there restores to something
/// that runs on differently -- so it is refused rather than silently
/// wrong.
fn snapshotHere(m: *Machine) bool {
    return !m.in_hook or m.hook_kind == .block;
}

fn onTranslate(ctx: ?*anyopaque, _: instrument.Ctx, pc: u64, pc_end: u64, insns: u64) void {
    const h: *CHook = @ptrCast(@alignCast(ctx.?));
    call(h, .{ .kind = .translate, .pc = pc, .pc_end = pc_end, .insns = insns });
}

fn onBlock(ctx: ?*anyopaque, _: instrument.Ctx, pc: u64) void {
    const h: *CHook = @ptrCast(@alignCast(ctx.?));
    call(h, .{ .kind = .block, .pc = pc });
}

fn onInsn(ctx: ?*anyopaque, _: instrument.Ctx, pc: u64) void {
    const h: *CHook = @ptrCast(@alignCast(ctx.?));
    call(h, .{ .kind = .insn, .pc = pc });
}

fn onMem(ctx: ?*anyopaque, _: instrument.Ctx, e: instrument.MemEvent) void {
    const h: *CHook = @ptrCast(@alignCast(ctx.?));
    call(h, .{
        .kind = .mem,
        .pc = e.pc,
        .addr = e.addr,
        .len = @max(e.len, 1),
        .value = e.value,
        .is_write = @intFromBool(e.write),
        .is_mmio = @intFromBool(e.mmio),
        .is_host = @intFromBool(e.host),
    });
}

fn onException(ctx: ?*anyopaque, _: instrument.Ctx, e: instrument.ExcEvent) void {
    const h: *CHook = @ptrCast(@alignCast(ctx.?));
    call(h, .{
        .kind = .exception,
        .exc_kind = @intFromEnum(e.kind),
        .exc_number = e.number,
        .from = e.from,
        .to = e.to,
    });
}

fn onStop(ctx: ?*anyopaque, _: instrument.Ctx, stop: Stop) void {
    const h: *CHook = @ptrCast(@alignCast(ctx.?));
    _ = stop;
    call(h, .{ .kind = .stop, .stop = &h.machine.last_stop });
}

export fn lb_hook_add(m_in: ?*Machine, opts_in: ?*const HookOptions, id_out: ?*u32) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a hook")) return .unsupported;
    if (m.in_hook) {
        // `add` may move the list the dispatch loop is walking, and
        // attaching again from inside an access would change the address
        // space's hooks while one of them is running.
        m.setError("lb_hook_add: not from inside a hook", .{});
        return .reentrant;
    }
    const given = opts_in orelse return .arg;
    if (given.struct_size < @sizeOf(usize) * 2) {
        m.setError("lb_hook_add: struct_size {d} is too small", .{given.struct_size});
        return .arg;
    }
    const opts = inputStruct(HookOptions, given);
    const kind: HookKind = switch (opts.kind) {
        0 => .translate,
        1 => .block,
        2 => .insn,
        3 => .mem,
        4 => .exception,
        5 => .stop,
        else => {
            m.setError("lb_hook_add: {d} is not a hook kind", .{opts.kind});
            return .arg;
        },
    };
    if (opts.func == null) {
        m.setError("lb_hook_add: no callback", .{});
        return .arg;
    }
    const h = m.gpa.create(CHook) catch return .nomem;
    errdefer m.gpa.destroy(h);
    h.* = .{ .id = m.next_hook_id, .opts = opts, .machine = m };
    if (kind == .insn) {
        if (opts.pc_count == 0 or opts.pcs == null) {
            m.setError("an instruction hook needs at least one pc", .{});
            m.gpa.destroy(h);
            return .arg;
        }
        h.pcs = m.arena.allocator().dupe(u64, opts.pcs.?[0..opts.pc_count]) catch return .nomem;
    }
    var hook = instrument.Hook{ .name = "c-api", .ctx = h };
    switch (kind) {
        .translate => hook.on_translate = onTranslate,
        .block => hook.on_block = onBlock,
        .insn => {
            hook.on_insn = onInsn;
            hook.pcs = h.pcs;
        },
        .mem => {
            hook.on_mem = onMem;
            if (opts.hi > opts.lo) {
                h.ranges[0] = .{
                    .lo = opts.lo,
                    .hi = opts.hi,
                    .write = opts.writes != 0 or opts.reads == 0,
                    .read = opts.reads != 0,
                };
                hook.ranges = h.ranges[0..1];
            }
        },
        .exception => hook.on_exception = onException,
        .stop => hook.on_stop = onStop,
    }
    m.instr.add(hook) catch return .nomem;
    m.instr.attach() catch return .nomem;
    m.hooks.append(m.gpa, h) catch return .nomem;
    m.next_hook_id += 1;
    if (id_out) |p| p.* = h.id;
    return .ok;
}

export fn lb_hook_remove(m_in: ?*Machine, id: u32) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) {
        // The dispatch loops would be walking the list this changes.
        m.setError("lb_hook_remove: not from inside a hook", .{});
        return .reentrant;
    }
    for (m.hooks.items, 0..) |h, i| {
        if (h.id != id) continue;
        // The core drops it and rewires: a removed memory hook's range
        // goes away (and with it the cost on every access), and a removed
        // instruction hook's pcs stop deoptimising their blocks.
        _ = m.instr.remove(h) catch return .nomem;
        _ = m.hooks.orderedRemove(i);
        m.gpa.destroy(h);
        return .ok;
    }
    m.setError("no hook {d}", .{id});
    return .arg;
}

// -- snapshots -----------------------------------------------------------------

export fn lb_snapshot_save(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a snapshot")) return .unsupported;
    if (!snapshotHere(m)) {
        m.setError("lb_snapshot_save: only outside a hook, or from a block hook (the machine is mid-instruction in a {t} hook)", .{m.hook_kind});
        return .reentrant;
    }
    if (path == null) return .arg;
    var snap = m.s.capture() catch |e| {
        m.setError("cannot snapshot: {t}", .{e});
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    defer snap.deinit();
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    snap.write(m.gpa, &bytes.writer) catch return .nomem;
    Io.Dir.cwd().writeFile(m.io, .{ .sub_path = span(path), .data = bytes.written() }) catch |e| {
        m.setError("cannot write '{s}': {t}", .{ span(path), e });
        return .io;
    };
    return .ok;
}

export fn lb_snapshot_load(m_in: ?*Machine, path: ?[*:0]const u8, force: c_int) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "restoring a snapshot")) return .unsupported;
    if (m.in_hook) return .reentrant;
    if (path == null) return .arg;
    const bytes = Io.Dir.cwd().readFileAlloc(m.io, span(path), m.gpa, .unlimited) catch |e| {
        m.setError("cannot read '{s}': {t}", .{ span(path), e });
        return .io;
    };
    defer m.gpa.free(bytes);
    var snap = emu.snapfile.Snapshot.read(m.gpa, bytes) catch |e| {
        m.setError("'{s}' is not a usable snapshot: {t}", .{ span(path), e });
        return .refused;
    };
    defer snap.deinit();
    m.s.apply(&snap, force != 0) catch |e| {
        switch (e) {
            error.Refused => m.setError("{s}", .{m.s.snap_diag.message()}),
            else => m.setError("{t}", .{e}),
        }
        return if (e == error.OutOfMemory) .nomem else .refused;
    };
    m.tree.reset();
    timelineRestart(m, true);
    return .ok;
}

const SnapInput = struct { index: usize, data: []const u8, typed: []const u8 };

export fn lb_snapshot_take(m_in: ?*Machine, name: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a snapshot")) return .unsupported;
    if (!snapshotHere(m)) {
        m.setError("lb_snapshot_take: only outside a hook, or from a block hook (the machine is mid-instruction in a {t} hook)", .{m.hook_kind});
        return .reentrant;
    }
    if (name == null) return .arg;
    const taken = m.tree.take(span(name)) catch |e| {
        switch (e) {
            error.NameTaken => m.setError("there is already a snapshot named '{s}'", .{span(name)}),
            error.Unsavable => m.setError("cannot snapshot: {s}", .{m.s.sys.failure.message() orelse "a peripheral cannot save its state"}),
            else => m.setError("cannot snapshot: {t}", .{e}),
        }
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    const in = &m.s.sys.space.input;
    m.snap_inputs.append(m.gpa, .{ .index = taken, .data = in.data, .typed = in.typed }) catch {};
    return .ok;
}

export fn lb_snapshot_goto(m_in: ?*Machine, name: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "restoring a snapshot")) return .unsupported;
    if (m.in_hook) return .reentrant;
    if (name == null) return .arg;
    const i = m.tree.find(span(name)) orelse {
        m.setError("no snapshot named '{s}'", .{span(name)});
        return .arg;
    };
    // The input the snapshot was taken with, before the restore sets
    // its position in it.
    const in = &m.s.sys.space.input;
    const in_was = .{ in.data, in.typed };
    for (m.snap_inputs.items) |si| if (si.index == i) {
        in.data = si.data;
        in.typed = si.typed;
    };
    m.tree.restore(i) catch |e| {
        in.data = in_was[0];
        in.typed = in_was[1];
        m.setError("cannot restore '{s}': {t}", .{ span(name), e });
        return .refused;
    };
    timelineRestart(m, false);
    return .ok;
}

// -- tracing, coverage, scripts ------------------------------------------------

fn stopTextTrace(m: *Machine) void {
    if (m.text_writer) |w| {
        w.interface.flush() catch {};
        m.gpa.destroy(w);
        m.text_writer = null;
    }
    if (m.text_trace) |f| {
        f.close(m.io);
        m.text_trace = null;
    }
}

fn stopBinaryTrace(m: *Machine) void {
    if (m.trace_rec) |r| {
        r.end();
        r.deinit();
        m.gpa.destroy(r);
        m.trace_rec = null;
    }
    if (m.trace_writer) |w| {
        w.interface.flush() catch {};
        m.gpa.destroy(w);
        m.trace_writer = null;
    }
    if (m.trace_file) |f| {
        f.close(m.io);
        m.trace_file = null;
    }
}

/// How much each trace writer buffers. One buffer per machine, from its
/// own arena: a single static pair would be shared by every machine in
/// the process, so two machines tracing at once would write into the same
/// bytes.
const TRACE_BUF = 1 << 16;

export fn lb_trace_text(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a trace")) return .unsupported;
    m.s.setTrace(null);
    stopTextTrace(m);
    if (path == null) return .ok;
    const f = Io.Dir.cwd().createFile(m.io, span(path), .{}) catch |e| {
        m.setError("cannot create '{s}': {t}", .{ span(path), e });
        return .io;
    };
    m.text_trace = f;
    if (m.text_buf.len == 0) m.text_buf = m.arena.allocator().alloc(u8, TRACE_BUF) catch return .nomem;
    const w = m.gpa.create(Io.File.Writer) catch return .nomem;
    w.* = .init(f, m.io, m.text_buf);
    m.text_writer = w;
    m.s.setTrace(&w.interface);
    return .ok;
}

export fn lb_trace_binary(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a trace")) return .unsupported;
    m.s.setTraceRecorder(null, null) catch {};
    stopBinaryTrace(m);
    if (path == null) return .ok;
    const f = Io.Dir.cwd().createFile(m.io, span(path), .{}) catch |e| {
        m.setError("cannot create '{s}': {t}", .{ span(path), e });
        return .io;
    };
    m.trace_file = f;
    if (m.bin_buf.len == 0) m.bin_buf = m.arena.allocator().alloc(u8, TRACE_BUF) catch return .nomem;
    const w = m.gpa.create(Io.File.Writer) catch return .nomem;
    w.* = .init(f, m.io, m.bin_buf);
    m.trace_writer = w;
    const rec = m.gpa.create(emu.trace.Recorder) catch return .nomem;
    rec.* = .init(m.gpa, &w.interface);
    m.trace_rec = rec;
    m.s.setTraceRecorder(rec, null) catch return .nomem;
    return .ok;
}

export fn lb_coverage(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "coverage")) return .unsupported;
    if (path == null) return .arg;
    if (m.cov != null) {
        m.cov_path = m.arena.allocator().dupe(u8, span(path)) catch return .nomem;
        return .ok;
    }
    m.cov = emu.drcov.Coverage.init(m.gpa);
    const c = &m.cov.?;
    // A module per loaded code segment, as `emu --coverage` (emu_run.zig).
    emu_run.coverageModules(c, &m.s.image) catch return .nomem;
    c.path = m.arena.allocator().dupe(u8, m.s.image_path) catch return .nomem;
    m.cov_path = m.arena.allocator().dupe(u8, span(path)) catch return .nomem;
    m.instr.add(emu_run.coverageHook(c)) catch return .nomem;
    m.instr.attach() catch return .nomem;
    return .ok;
}

fn coverageWrite(m: *Machine) !void {
    const c = if (m.cov) |*x| x else return;
    if (m.cov_path.len == 0) return;
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    _ = try c.write(&bytes.writer);
    try Io.Dir.cwd().writeFile(m.io, .{ .sub_path = m.cov_path, .data = bytes.written() });
}

export fn lb_coverage_write(m_in: ?*Machine) Status {
    const m = m_in orelse return .arg;
    coverageWrite(m) catch |e| {
        m.setError("cannot write '{s}': {t}", .{ m.cov_path, e });
        return .io;
    };
    return .ok;
}

export fn lb_script(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a script")) return .unsupported;
    if (path == null) return .arg;
    if (m.scripts != null) {
        m.setError("one set of scripts per machine for now: lb_script was already called", .{});
        return .unsupported;
    }
    // The scripts keep their path for their messages, so it has to be ours.
    const paths = [_][]const u8{own(m, path) catch return .nomem};
    m.scripts = @import("../analysis/lua_instr.zig").Scripts.load(m.gpa, m.io, m.s, &m.instr, &paths, &m.log.interface, &m.log.interface) catch |e| {
        m.setError("cannot load '{s}': {t}", .{ span(path), e });
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    m.instr.attach() catch return .nomem;
    return .ok;
}

// -- an agent's session (API version 2, PLAN.md M27 AG-4) -----------------------
//
// What `ladybug mcp` drives beyond version 1: breakpoints and watchpoints
// that stop a run where they say, the console watched for a text, console
// input given as the run goes, the peripheral report with its stop at an
// access no model owns, and the JSON objects `--json` and the report
// already define (docs/json.md), written by the same code.

/// Hand out `bytes` as the machine's current JSON string.
fn giveJson(m: *Machine, bytes: []const u8, out: ?*?[*:0]const u8) Status {
    const p = out orelse return .arg;
    const owned = m.gpa.dupeZ(u8, bytes) catch return .nomem;
    if (m.json_out) |old| m.gpa.free(old);
    m.json_out = owned;
    p.* = owned.ptr;
    return .ok;
}

fn symbolsOf(m: *Machine) ?*const agent_json.Symbols {
    if (m.syms == null) {
        const thumb = std.mem.eql(u8, m.s.traceArch().arch, "arm-m");
        m.syms = agent_json.Symbols.init(m.gpa, &m.s.image, thumb) catch return null;
    }
    return &m.syms.?;
}

fn onOutputHit(ctx: ?*anyopaque) void {
    const m: *Machine = @ptrCast(@alignCast(ctx.?));
    m.s.requestStop();
}

/// Keep the last blocks entered from now on, for `recent_blocks` in
/// `lb_stop_json` (a block hook: a little slower; it cannot be taken off).
export fn lb_history_enable(m_in: ?*Machine) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    if (m.recent_on) return .ok;
    m.s.addBlockHook(.{ .ctx = &m.recent, .func = agent_json.Recent.hook });
    m.recent_on = true;
    return .ok;
}

fn applyBreaks(m: *Machine) void {
    const any = m.breaks.count() > 0;
    m.s.setDebug(if (any) &m.breaks else null, any);
}

/// Stop before the instruction at `pc` (not the first of a run, so a run
/// resumed there gets past it).
export fn lb_breakpoint_add(m_in: ?*Machine, pc: u64) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a breakpoint")) return .unsupported;
    if (m.in_hook) return .reentrant;
    m.breaks.put(m.gpa, pc, {}) catch return .nomem;
    applyBreaks(m);
    return .ok;
}

export fn lb_breakpoint_remove(m_in: ?*Machine, pc: u64) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    if (!m.breaks.remove(pc)) {
        m.setError("no breakpoint at 0x{x}", .{pc});
        return .arg;
    }
    applyBreaks(m);
    return .ok;
}

fn watchHook(ctx: ?*anyopaque, a: emu.space.Access) ?u64 {
    const m: *Machine = @ptrCast(@alignCast(ctx.?));
    if (a.phase != .after or a.kind == .fetch or m.hit != null or m.replaying) return null;
    for (m.watches.items) |wt| {
        if (if (a.kind == .write) !wt.writes else !wt.reads) continue;
        // Where it was issued, or where it landed (an alias, a bit-band
        // window), as the debugger's watchpoints match.
        const n = @max(a.pa_size, 1);
        const issued = emu_debug.overlaps(a.addr, a.size, wt.addr, wt.len);
        const landed = emu_debug.overlaps(a.pa, n, wt.addr, wt.len);
        if (!issued and !landed) continue;
        m.hit = .{
            .pc = a.pc,
            .kind = a.kind.name(),
            .addr = if (landed) a.pa else a.addr,
            .size = @intCast(@min(if (landed) n else a.size, 255)),
            .value = a.value,
        };
        // Stop once the access's instruction is done.
        m.s.stopSoon();
        break;
    }
    return null;
}

/// One address-space hook over the hull of the watchpoints, put back
/// whenever they change.
fn rehookWatches(m: *Machine) Allocator.Error!void {
    const sp = &m.s.sys.space;
    if (m.watch_hooked) {
        for (sp.hooks.items, 0..) |h, i| if (h.ctx == @as(?*anyopaque, m) and h.func == &watchHook) {
            _ = sp.hooks.orderedRemove(i);
            break;
        };
        sp.tlb.flush();
        m.watch_hooked = false;
    }
    if (m.watches.items.len == 0) return;
    var lo: u64 = std.math.maxInt(u64);
    var hi: u64 = 0;
    for (m.watches.items) |w| {
        lo = @min(lo, w.addr);
        hi = @max(hi, w.addr +| w.len);
    }
    try sp.addHook(.{ .ctx = m, .func = watchHook, .lo = lo, .hi = hi, .ranged = true });
    m.watch_hooked = true;
}

/// Stop after the instruction that reads (`reads`) or writes (`writes`)
/// any of `[addr, addr+len)`; `id` receives a handle for removing it.
export fn lb_watchpoint_add(m_in: ?*Machine, addr: u64, len: u64, reads: c_int, writes: c_int, id: ?*u32) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a watchpoint")) return .unsupported;
    if (m.in_hook) return .reentrant;
    if (len == 0 or (reads == 0 and writes == 0)) {
        m.setError("lb_watchpoint_add: a watchpoint needs a length and reads, writes or both", .{});
        return .arg;
    }
    // Clamped as the debugger's are: a range past the top of the address
    // space ends there (PLAN.md M32 BUG-3).
    const w = WatchPoint{ .id = m.next_watch_id, .addr = addr, .len = emu_debug.clampLen(addr, len), .reads = reads != 0, .writes = writes != 0 };
    m.watches.append(m.gpa, w) catch return .nomem;
    m.next_watch_id += 1;
    rehookWatches(m) catch return .nomem;
    if (id) |p| p.* = w.id;
    return .ok;
}

export fn lb_watchpoint_remove(m_in: ?*Machine, id: u32) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    for (m.watches.items, 0..) |w, i| if (w.id == id) {
        _ = m.watches.orderedRemove(i);
        rehookWatches(m) catch return .nomem;
        return .ok;
    };
    m.setError("no watchpoint {d}", .{id});
    return .arg;
}

/// End a run when the guest's console has printed `text` (at the block
/// boundary after it). NULL or "" turns it off.
export fn lb_stop_on_output(m_in: ?*Machine, text: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    const t = span(text);
    m.watch.n = 0;
    m.watch.reset();
    if (t.len == 0) return .ok;
    if (t.len > m.marker_buf.len) {
        m.setError("lb_stop_on_output: at most {d} bytes", .{m.marker_buf.len});
        return .arg;
    }
    @memcpy(m.marker_buf[0..t.len], t);
    m.watch.add(m.marker_buf[0..t.len], .end) catch return .arg;
    return .ok;
}

/// More bytes for the console's receive side, after what it has not read
/// yet.
export fn lb_console_input(m_in: ?*Machine, bytes: ?*const anyopaque, len: usize) Status {
    const m = m_in orelse return .arg;
    if (len == 0) return .ok;
    const p = bytes orelse return .arg;
    const ci = &m.s.sys.space.console_in;
    if (ci.live != null or ci.timeline != null) {
        m.setError("the console input is a live source or a timeline: it cannot be added to", .{});
        return .unsupported;
    }
    const rest = ci.data[@min(ci.pos, ci.data.len)..];
    const new = m.gpa.alloc(u8, rest.len + len) catch return .nomem;
    @memcpy(new[0..rest.len], rest);
    @memcpy(new[rest.len..], @as([*]const u8, @ptrCast(p))[0..len]);
    if (m.console_in_buf.len > 0) m.gpa.free(m.console_in_buf);
    m.console_in_buf = new;
    ci.data = new;
    ci.pos = 0;
    ci.exhausted = false;
    timelineDiverged(m);
    return .ok;
}

fn onUnmodelled(ctx: ?*anyopaque) void {
    const m: *Machine = @ptrCast(@alignCast(ctx.?));
    const r = m.report orelse return;
    const u = r.unmodelled orelse return;
    // Not stopping (or not here again): forget it, so the next access
    // nothing claims is noticed.
    if (!m.stop_unmodelled or (m.unmodelled_new_only and m.unmodelled_seen.contains(u.addr))) {
        r.unmodelled = null;
        return;
    }
    m.unmodelled_seen.put(m.gpa, u.addr, {}) catch {};
    m.s.stopSoon();
}

/// Start the peripheral report (`emu --mmio-report`, docs/json.md):
/// every access outside RAM and ROM from now on. `svd_path` (may be NULL)
/// names the registers from a CMSIS-SVD file.
export fn lb_report_enable(m_in: ?*Machine, svd_path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "the peripheral report")) return .unsupported;
    if (m.in_hook) return .reentrant;
    if (m.report != null) {
        m.setError("the report is already on", .{});
        return .arg;
    }
    const path = span(svd_path);
    if (path.len > 0) {
        var why_buf: [512]u8 = undefined;
        var why = Io.Writer.fixed(&why_buf);
        m.device = emu_run.loadSvd(m.gpa, m.io, path, &why) catch |e| {
            m.setError("{s}", .{why.buffered()});
            return switch (e) {
                error.SvdUnreadable => .io,
                error.SvdInvalid => .arg,
            };
        };
        m.svd_path = own(m, svd_path) catch return .nomem;
    }
    const r = m.gpa.create(emu.mmio_report.Report) catch return .nomem;
    r.* = emu.mmio_report.Report.init(m.gpa, &m.s.sys.space);
    r.device = if (m.device) |*d| d else null;
    r.on_unmodelled = .{ .ctx = m, .func = onUnmodelled };
    r.install() catch {
        r.deinit();
        m.gpa.destroy(r);
        return .nomem;
    };
    m.report = r;
    return .ok;
}

/// Make the next runs stop at an access no model owns (`--stop-on
/// unmodelled`), or not. With `new_only`, only at an address no run has
/// stopped at before.
export fn lb_report_stop_on_unmodelled(m_in: ?*Machine, on: c_int, new_only: c_int) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a stop at an unmodelled access")) return .unsupported;
    if (m.report == null) {
        m.setError("the report is off: lb_report_enable first", .{});
        return .arg;
    }
    m.stop_unmodelled = on != 0;
    m.unmodelled_new_only = new_only != 0;
    return .ok;
}

/// The report so far, a `ladybug.mmio-report/1` object.
export fn lb_report_json(m_in: ?*Machine, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    const r = m.report orelse {
        m.setError("the report is off: lb_report_enable first", .{});
        return .arg;
    };
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    r.writeJson(&bytes.writer, .{
        .syms = symbolsOf(m),
        .device = if (m.device) |*d| d else null,
        .image = m.image_path,
        .machine = m.machine_name,
        .svd_path = if (m.svd_path.len > 0) m.svd_path else null,
        .retired = m.s.retired(),
    }) catch return .nomem;
    return giveJson(m, bytes.written(), out);
}

/// The last run as a `ladybug.emu/1` object: the stop, registers,
/// disassembly, backtrace and recent blocks (`console` is empty: the
/// caller has the console). Valid until the next `lb_*_json` call.
export fn lb_stop_json(m_in: ?*Machine, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    agent_json.writeEmu(&bytes.writer, m.s, .{
        .image = m.image_path,
        .machine = m.machine_name,
        .stop = m.last_engine_stop,
        .cause = m.last_cause,
        .code = agent_json.exitFor(m.last_engine_stop, m.last_cause),
        .syms = symbolsOf(m),
        .recent = if (m.recent_on) &m.recent else null,
        .hle = if (m.hle) |h| h.part() else null,
    }) catch return .nomem;
    const text = std.mem.trimEnd(u8, bytes.written(), "\n");
    return giveJson(m, text, out);
}

/// `n` instructions from `addr` as `ladybug.disas/1` JSON lines.
export fn lb_disas_json(m_in: ?*Machine, addr: u64, n: u32, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    var text: Io.Writer.Allocating = .init(m.gpa);
    defer text.deinit();
    m.s.disassemble(addr, @max(n, 1), &text.writer) catch |e| {
        m.setError("cannot disassemble at 0x{x}: {t}", .{ addr, e });
        return .memory;
    };
    var lines: Io.Writer.Allocating = .init(m.gpa);
    defer lines.deinit();
    var it = std.mem.splitScalar(u8, text.written(), '\n');
    while (it.next()) |l| agent_json.writeListingLine(&lines.writer, l) catch return .nomem;
    return giveJson(m, lines.written(), out);
}

/// The symbol `addr` falls in, as `name` or `name+0x1c`.
export fn lb_symbol_at(m_in: ?*Machine, addr: u64, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    const p = out orelse return .arg;
    const syms = symbolsOf(m) orelse return .nomem;
    const s = syms.format(addr, m.sym_buf[0 .. m.sym_buf.len - 1]) orelse {
        m.setError("no symbol at 0x{x}", .{addr});
        return .arg;
    };
    m.sym_buf[s.len] = 0;
    p.* = @ptrCast(&m.sym_buf);
    return .ok;
}

/// The image's symbols whose names contain `filter` (NULL or "": all), at
/// most `max` (0: no limit), sorted by address: a JSON array of
/// `{"name", "addr", "size"}`.
export fn lb_symbols_json(m_in: ?*Machine, filter: ?[*:0]const u8, max: usize, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    const syms = symbolsOf(m) orelse return .nomem;
    const f = span(filter);
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    var jw: std.json.Stringify = .{ .writer = &bytes.writer };
    var n: usize = 0;
    jw.beginArray() catch return .nomem;
    for (syms.items) |s| {
        if (f.len > 0 and std.ascii.indexOfIgnoreCase(s.name, f) == null) continue;
        if (max != 0 and n == max) break;
        n += 1;
        jw.beginObject() catch return .nomem;
        jw.objectField("name") catch return .nomem;
        jw.write(s.name) catch return .nomem;
        jw.objectField("addr") catch return .nomem;
        agent_json.hex(&jw, s.addr) catch return .nomem;
        jw.objectField("size") catch return .nomem;
        jw.write(s.size) catch return .nomem;
        jw.endObject() catch return .nomem;
    }
    jw.endArray() catch return .nomem;
    return giveJson(m, bytes.written(), out);
}

// ---------------------------------------------------------------------------

test {
    // The exports must compile and the structs must be C-shaped; the API
    // itself is exercised by tests/capi/test_capi.c through the built
    // library.
    std.testing.refAllDecls(@This());
    try std.testing.expect(@sizeOf(OpenOptions) > 0);
    try std.testing.expectEqual(4, API_VERSION);
}

// -- reverse execution (API version 3, PLAN.md M28 AN-2) -----------------------

fn runStopped(ctx: *anyopaque) bool {
    const m: *Machine = @ptrCast(@alignCast(ctx));
    if (m.hit != null) return true;
    if (m.report) |r| if (m.stop_unmodelled and r.unmodelled != null) return true;
    return false;
}

/// While a timeline replays: nothing it does is news. The console and the
/// log are muted, the report stops counting, the output watch, unmodelled
/// stops, watchpoints and breakpoints are off, and the recent-blocks ring
/// is put back after.
fn quietFn(ctx: *anyopaque, on: bool) void {
    const m: *Machine = @ptrCast(@alignCast(ctx));
    if (on) {
        m.console.interface.flush() catch {};
        m.log.interface.flush() catch {};
        m.quiet_saved = .{ .armed = m.watch.armed, .stop_unmodelled = m.stop_unmodelled, .recent = m.recent };
        m.watch.armed = false;
        m.stop_unmodelled = false;
        m.console.muted = true;
        m.log.muted = true;
        if (m.report) |r| r.paused = true;
        m.replaying = true;
        m.s.setDebug(null, false);
        if (m.text_writer != null) m.s.setTrace(null);
    } else {
        m.console.interface.flush() catch {};
        m.log.interface.flush() catch {};
        m.watch.armed = m.quiet_saved.armed;
        m.stop_unmodelled = m.quiet_saved.stop_unmodelled;
        m.recent = m.quiet_saved.recent;
        m.console.muted = false;
        m.log.muted = false;
        if (m.report) |r| r.paused = false;
        m.replaying = false;
        applyBreaks(m);
        if (m.text_writer) |w| m.s.setTrace(&w.interface);
        m.hit = null;
    }
}

fn timelineDiverged(m: *Machine) void {
    const t = m.timeline orelse return;
    if (m.replaying) return;
    t.diverged() catch {};
}

fn timelineRestart(m: *Machine, tree_reset: bool) void {
    const t = m.timeline orelse return;
    t.restart(tree_reset) catch {};
}

fn timelineOff(m: *Machine) void {
    const t = m.timeline orelse return;
    // A seek left the console reading from the timeline's copy of its
    // input: the machine takes it over.
    const ci = &m.s.sys.space.console_in;
    if (t.live_input.len > 0 and ci.data.ptr == t.live_input.ptr) {
        if (m.console_in_buf.len > 0) m.gpa.free(m.console_in_buf);
        m.console_in_buf = t.live_input;
        t.live_input = &.{};
    }
    t.deinit();
    m.gpa.destroy(t);
    m.timeline = null;
}

fn timelineErr(m: *Machine, what: []const u8, e: anyerror) Status {
    switch (e) {
        error.BeforeTimeline => m.setError("{s}: before where the timeline starts ({d})", .{ what, if (m.timeline) |t| t.start else 0 }),
        error.BeyondFrontier => m.setError("{s}: beyond the furthest instruction run ({d}); run forward to get there", .{ what, if (m.timeline) |t| t.frontier else 0 }),
        error.StoppedShort => m.setError("{s}: the guest stopped before getting there", .{what}),
        else => m.setError("{s}: {t}", .{ what, e }),
    }
    return if (e == error.OutOfMemory) .nomem else .refused;
}

/// Start keeping a timeline: a keyframe every `keyframe_every`
/// instructions (0: 1,000,000) and a log of every store, from now on.
/// Again while on: a new interval, the timeline kept.
export fn lb_timeline_enable(m_in: ?*Machine, keyframe_every: u64) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "the timeline")) return .unsupported;
    if (m.in_hook) return .reentrant;
    const every = if (keyframe_every == 0) timeline_mod.default_every else keyframe_every;
    if (m.timeline) |t| {
        t.every = every;
        return .ok;
    }
    const t = m.gpa.create(timeline_mod.Timeline) catch return .nomem;
    t.* = timeline_mod.Timeline.init(m.gpa, m.s, &m.tree, .{ .ctx = m, .func = quietFn }, every);
    m.timeline = t;
    t.begin() catch |e| {
        timelineOff(m);
        return timelineErr(m, "lb_timeline_enable", e);
    };
    return .ok;
}

export fn lb_timeline_disable(m_in: ?*Machine) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    timelineOff(m);
    return .ok;
}

fn liveTimeline(m: *Machine) ?*timeline_mod.Timeline {
    return m.timeline orelse {
        m.setError("no timeline: lb_timeline_enable first", .{});
        return null;
    };
}

/// Put the machine at instruction count `n` of the timeline (between its
/// start and the furthest instruction run).
export fn lb_timeline_seek(m_in: ?*Machine, n: u64) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "the timeline")) return .unsupported;
    if (m.in_hook) return .reentrant;
    const t = liveTimeline(m) orelse return .arg;
    t.seek(n) catch |e| return timelineErr(m, "lb_timeline_seek", e);
    return .ok;
}

/// `ladybug.timeline/1`: where the timeline starts, now, the frontier,
/// keyframes and stores logged.
export fn lb_timeline_json(m_in: ?*Machine, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    const t = liveTimeline(m) orelse return .arg;
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    var jw: std.json.Stringify = .{ .writer = &bytes.writer };
    t.writeStatus(&jw) catch return .nomem;
    return giveJson(m, bytes.written(), out);
}

fn writeLastWrites(j: *std.json.Stringify, tl: *timeline_mod.Timeline, a: u64, l: u64, f: []const timeline_mod.Store, sy: ?*const agent_json.Symbols) !void {
    try j.beginObject();
    try j.objectField("schema");
    try j.write("ladybug.last-write/1");
    try j.objectField("address");
    try agent_json.hex(j, a);
    try j.objectField("size");
    try j.write(l);
    try j.objectField("now");
    try j.write(tl.s.retired());
    try j.objectField("timeline_start");
    try j.write(tl.start);
    try j.objectField("writes");
    try j.beginArray();
    for (f) |st| try timeline_mod.Timeline.writeStore(j, st, sy);
    try j.endArray();
    // False when the log lost its oldest entries: an older write may be
    // missing.
    try j.objectField("complete");
    try j.write(!tl.stores.dropped);
    try j.endObject();
}

/// The last `count` (0: 1) stores at or before now that touched
/// `[addr, addr+len)`, newest first (`ladybug.last-write/1`).
export fn lb_last_write_json(m_in: ?*Machine, addr: u64, len: u64, count: u32, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "the timeline")) return .unsupported;
    const t = liveTimeline(m) orelse return .arg;
    const want: usize = @min(@max(count, 1), 4096);
    const buf = m.gpa.alloc(timeline_mod.Store, want) catch return .nomem;
    defer m.gpa.free(buf);
    const found = t.lastWrites(addr, @max(len, 1), buf);
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    var jw: std.json.Stringify = .{ .writer = &bytes.writer };
    writeLastWrites(&jw, t, addr, @max(len, 1), found, symbolsOf(m)) catch return .nomem;
    return giveJson(m, bytes.written(), out);
}

fn writeLastChange(j: *std.json.Stringify, nm: []const u8, c: ?timeline_mod.Timeline.Change, now: u64, floor: u64, sy: ?*const agent_json.Symbols) !void {
    try j.beginObject();
    try j.objectField("schema");
    try j.write("ladybug.last-change/1");
    try j.objectField("register");
    try j.write(nm);
    try j.objectField("now");
    try j.write(now);
    try j.objectField("searched_from");
    try j.write(floor);
    try j.objectField("found");
    try j.write(c != null);
    if (c) |x| {
        try j.objectField("at");
        try j.write(x.at);
        try j.objectField("pc");
        try agent_json.hex(j, x.pc);
        try j.objectField("symbol");
        if (sy) |q| try q.write(j, x.pc) else try j.write(null);
        try j.objectField("old");
        try agent_json.hex(j, x.old);
        try j.objectField("new");
        try agent_json.hex(j, x.new);
    }
    try j.endObject();
}

/// The last instruction, no further back than `max_back` (0: 10,000,000),
/// that changed register `name` (`ladybug.last-change/1`). The machine
/// stays where it is.
export fn lb_reg_last_change_json(m_in: ?*Machine, name: ?[*:0]const u8, max_back: u64, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "the timeline")) return .unsupported;
    if (m.in_hook) return .reentrant;
    const t = liveTimeline(m) orelse return .arg;
    const want = span(name);
    if (std.mem.eql(u8, want, "pc") or std.mem.eql(u8, want, "r15")) {
        m.setError("the pc changes with every instruction (and the state holds it only at block ends): ask lb_last_write_json or a trace instead", .{});
        return .arg;
    }
    const reg = stateReg(m, want) orelse {
        m.setError("no register '{s}' in the state (a composed register has no history of its own: ask for its parts)", .{want});
        return .arg;
    };
    const back = if (max_back == 0) 10_000_000 else max_back;
    const now = m.s.retired();
    const ch = t.lastChange(reg.offset, reg.size, back) catch |e| return timelineErr(m, "lb_reg_last_change_json", e);
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    var jw: std.json.Stringify = .{ .writer = &bytes.writer };
    writeLastChange(&jw, want, ch, now, @max(t.start, now -| back), symbolsOf(m)) catch return .nomem;
    return giveJson(m, bytes.written(), out);
}

/// A register of the state schema by name, or by an alias (sp, lr, pc
/// as r13..r15 where the schema has no such name).
fn stateReg(m: *Machine, want: []const u8) ?emu.trace.Reg {
    const schema = m.s.traceArch().schema;
    for (schema) |r| if (std.mem.eql(u8, r.name, want)) return r;
    for (alias_regs, [_][]const u8{ "r13", "r14", "r15" }) |a, real| if (std.mem.eql(u8, want, a)) {
        for (schema) |r| if (std.mem.eql(u8, r.name, real)) return r;
    };
    return null;
}

// -- data-flow queries (API version 3, PLAN.md M28 AN-1) ------------------------

const dataflow_mod = @import("../analysis/dataflow.zig");

fn dataflowOff(m: *Machine) void {
    const f = m.dataflow orelse return;
    f.deinit();
    m.gpa.destroy(f);
    m.dataflow = null;
}

/// Start a data-flow query: from now on every run propagates labels from
/// the sources. `spec_json`: `{"sources": ["console", "mmio:0x40011004",
/// "mem:0x20000000+64:bytes", ...], "branches": ["0x08000400", 134218752]}`
/// (NULL or no sources: console, fuzz and every device read). A query
/// already running is replaced.
export fn lb_dataflow_begin(m_in: ?*Machine, spec_json: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a data-flow query")) return .unsupported;
    if (m.in_hook) return .reentrant;
    dataflowOff(m);
    const f = m.gpa.create(dataflow_mod.DataFlow) catch return .nomem;
    f.* = dataflow_mod.DataFlow.init(m.gpa, m.s);
    m.dataflow = f;
    const text = span(spec_json);
    if (text.len > 0) {
        const parsed = std.json.parseFromSlice(std.json.Value, m.gpa, text, .{}) catch {
            dataflowOff(m);
            m.setError("lb_dataflow_begin: the spec is not JSON", .{});
            return .arg;
        };
        defer parsed.deinit();
        if (parsed.value != .object) {
            dataflowOff(m);
            m.setError("lb_dataflow_begin: the spec is a JSON object: {{\"sources\": [...], \"branches\": [...]}}", .{});
            return .arg;
        }
        if (parsed.value.object.get("sources")) |src| if (src == .array) for (src.array.items) |x| {
            const str = if (x == .string) x.string else "";
            const spec = dataflow_mod.Spec.parse(str) catch {
                m.setError("lb_dataflow_begin: source '{s}': expected console, fuzz, devices, mmio:ADDR[+LEN] or mem:ADDR+LEN[:bytes]", .{str});
                dataflowOff(m);
                return .arg;
            };
            f.addSource(spec) catch return .nomem;
        };
        if (parsed.value.object.get("branches")) |br| if (br == .array) for (br.array.items) |x| {
            const pc: ?u64 = switch (x) {
                .integer => |i| if (i >= 0) @intCast(i) else null,
                .string => |str| std.fmt.parseInt(u64, str, 0) catch null,
                else => null,
            };
            const v = pc orelse {
                m.setError("lb_dataflow_begin: a branch is an address (a number or \"0x...\")", .{});
                dataflowOff(m);
                return .arg;
            };
            f.addBranch(v) catch return .nomem;
        };
    }
    f.attach() catch {
        dataflowOff(m);
        return .nomem;
    };
    return .ok;
}

/// The query so far: a `ladybug.dataflow/1` object (docs/json.md).
export fn lb_dataflow_json(m_in: ?*Machine, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    const f = m.dataflow orelse {
        m.setError("no data-flow query: lb_dataflow_begin first", .{});
        return .arg;
    };
    var bytes: Io.Writer.Allocating = .init(m.gpa);
    defer bytes.deinit();
    f.writeJson(&bytes.writer, symbolsOf(m), false) catch return .nomem;
    return giveJson(m, bytes.written(), out);
}

/// End the query: runs go back to full speed.
export fn lb_dataflow_end(m_in: ?*Machine) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    dataflowOff(m);
    return .ok;
}

// -- concolic queries (API version 4, PLAN.md M33 FT-13) ------------------------

const solve_mod = @import("../analysis/solve.zig");

/// A concolic query from where the machine is (docs/json.md,
/// `ladybug.solve/1`). `spec_json`:
///   {"dir": "/tmp/q", "sources": ["fuzz"], "flip": "0x800#2" | "target": "0x900",
///    "max_insns": 1000000, "timeout_ms": 10000, "max_queries": 1000,
///    "loop_bound": 8, "solver": "none" | "z3"}
/// `dir` (required) gets the queries, the answers and `solve.json`; one of
/// `flip` and `target`. The runs are quiet (no console, log, report or
/// breakpoints). The machine is left where the last run stopped: at the
/// target when one is reached, its input the fuzz input.
export fn lb_solve(m_in: ?*Machine, spec_json: ?[*:0]const u8, out: ?*?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (refuseThreads(m, "a concolic query")) return .unsupported;
    if (m.in_hook) return .reentrant;
    if (m.dataflow != null or m.timeline != null) {
        m.setError("lb_solve: a data-flow query or a timeline is on: end it first", .{});
        return .unsupported;
    }
    const gpa = m.gpa;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const parsed = std.json.parseFromSlice(std.json.Value, a, span(spec_json), .{}) catch {
        m.setError("lb_solve: the spec is not JSON", .{});
        return .arg;
    };
    if (parsed.value != .object) {
        m.setError("lb_solve: the spec is a JSON object: {{\"dir\": ..., \"flip\": ... | \"target\": ...}}", .{});
        return .arg;
    }
    const o = parsed.value.object;
    const str = struct {
        fn f(v: ?std.json.Value) ?[]const u8 {
            const x = v orelse return null;
            return if (x == .string) x.string else null;
        }
    }.f;
    const num = struct {
        fn f(v: ?std.json.Value) error{Bad}!?u64 {
            const x = v orelse return null;
            return switch (x) {
                .integer => |i| if (i >= 0) @intCast(i) else error.Bad,
                .string => |s| std.fmt.parseInt(u64, s, 0) catch error.Bad,
                .null => null,
                else => error.Bad,
            };
        }
    }.f;
    const dir = str(o.get("dir")) orelse {
        m.setError("lb_solve: \"dir\" (a directory for the queries and answers) is required", .{});
        return .arg;
    };
    const max_insns = (num(o.get("max_insns")) catch 0) orelse 1_000_000;
    if (max_insns == 0) {
        m.setError("lb_solve: max_insns (per run): a number from 1", .{});
        return .arg;
    }
    const timeout_ms = (num(o.get("timeout_ms")) catch 0) orelse 10_000;
    if (timeout_ms == 0 or timeout_ms > solve_mod.max_timeout_ms) {
        m.setError("lb_solve: timeout_ms: 1 to {d}", .{solve_mod.max_timeout_ms});
        return .arg;
    }
    const max_queries = (num(o.get("max_queries")) catch 0) orelse solve_mod.default_max_queries;
    const loop_bound = (num(o.get("loop_bound")) catch 0) orelse solve_mod.default_loop_bound;
    if (max_queries == 0 or max_queries > std.math.maxInt(u32) or loop_bound == 0 or loop_bound > std.math.maxInt(u32)) {
        m.setError("lb_solve: max_queries and loop_bound: 1 to {d}", .{std.math.maxInt(u32)});
        return .arg;
    }
    const mmio = if (o.get("mmio")) |v| switch (v) {
        .bool => |b| b,
        .null => false,
        else => {
            m.setError("lb_solve: mmio is true or false", .{});
            return .arg;
        },
    } else false;
    const flip_text = str(o.get("flip"));
    if (flip_text == null) if (o.get("flip")) |f| if (f != .null) {
        m.setError("lb_solve: flip is a string, \"ADDR[#N]\"", .{});
        return .arg;
    };
    const target = num(o.get("target")) catch {
        m.setError("lb_solve: target is an address (a number or \"0x...\")", .{});
        return .arg;
    };
    if ((flip_text == null) == (target == null)) {
        m.setError("lb_solve: one of \"flip\" (\"ADDR[#N]\") and \"target\" (an address)", .{});
        return .arg;
    }
    if (mmio and m.s.sys.space.policy != .fuzz) {
        m.setError("lb_solve: mmio: the machine's unmapped reads do not take the fuzz input (its \"unmapped\" is not \"fuzz\"), so there is no peripheral read to model", .{});
        return .setup;
    }
    const choice: solve_mod.SolverChoice = if (str(o.get("solver"))) |sv|
        (if (std.mem.eql(u8, sv, "none")) .none else .{ .cmd = sv })
    else
        .{ .auto = if (std.c.getenv("LADYBUG_SMT")) |v| std.mem.span(v) else null };

    const c = gpa.create(solve_mod.Concolic) catch return .nomem;
    defer gpa.destroy(c);
    c.* = solve_mod.Concolic.init(gpa, m.s) catch return .nomem;
    defer c.deinit();
    // The runs' inputs are the query's: what the last one left in the
    // machine is copied to the machine's own before they go.
    const sp0 = &m.s.sys.space;
    const fuzz_was = sp0.input.data.ptr;
    const typed_was = sp0.input.typed.ptr;
    const console_was = sp0.console_in.data.ptr;
    defer {
        if (sp0.input.typed.len > 0) {
            // A typed input: the container kept whole, its default
            // record's bytes (`data`) a slice of the copy.
            if (sp0.input.typed.ptr != typed_was) {
                const off = @intFromPtr(sp0.input.data.ptr) -% @intFromPtr(sp0.input.typed.ptr);
                const inside = off <= sp0.input.typed.len and sp0.input.data.len <= sp0.input.typed.len - off;
                if (m.arena.allocator().dupe(u8, sp0.input.typed)) |d| {
                    sp0.input.typed = d;
                    sp0.input.data = if (inside) d[off..][0..sp0.input.data.len] else &.{};
                } else |_| {
                    sp0.input.typed = &.{};
                    sp0.input.data = &.{};
                }
            }
        } else if (sp0.input.data.ptr != fuzz_was) {
            if (m.arena.allocator().dupe(u8, sp0.input.data)) |d| {
                sp0.input.data = d;
            } else |_| sp0.input.data = &.{};
        }
        if (sp0.console_in.data.ptr != console_was) {
            if (gpa.dupe(u8, sp0.console_in.data)) |d| {
                if (m.console_in_buf.len > 0) gpa.free(m.console_in_buf);
                m.console_in_buf = d;
                sp0.console_in.data = d;
            } else |_| sp0.console_in.data = &.{};
        }
    }
    if (o.get("sources")) |src| if (src != .array and src != .null) {
        m.setError("lb_solve: sources is an array of strings: [\"fuzz\", \"fuzz:STREAM\", \"console\", \"mem:ADDR+LEN\"]", .{});
        return .arg;
    };
    if (o.get("sources")) |src| if (src == .array) for (src.array.items) |x| {
        const t = if (x == .string) x.string else "";
        const spec = solve_mod.Spec.parse(t) catch {
            m.setError("lb_solve: source '{s}': expected fuzz, fuzz:STREAM, console or mem:ADDR+LEN", .{t});
            return .arg;
        };
        c.addSource(spec) catch return .nomem;
    };
    if (flip_text) |ft| {
        c.flip = solve_mod.Branch.parse(ft, {}, struct {
            fn f(_: void, t: []const u8) ?u64 {
                return std.fmt.parseInt(u64, t, 0) catch null;
            }
        }.f) orelse {
            m.setError("lb_solve: flip '{s}': expected ADDR[#N], N from 1", .{ft});
            return .arg;
        };
    }
    c.target = target;
    c.max_queries = @intCast(max_queries);
    c.loop_bound = @intCast(loop_bound);
    const sp = &m.s.sys.space;
    // A typed input whole: its records are where the answers go.
    c.input = a.dupe(u8, if (sp.input.typed.len > 0) sp.input.typed else sp.input.data) catch return .nomem;
    // `mmio` (`emu --sym-mmio`): the peripheral reads' models are made
    // first, in the machine's registry -- made now if it has none.
    // A registry made for this query goes with it (the report has the
    // models): the machine runs afterwards as it did before. One the
    // machine already had keeps them.
    const made_registry = mmio and m.s.models == null;
    defer if (made_registry) m.s.dropModels();
    if (mmio) {
        _ = m.s.ensureModels();
        c.mmio = true;
    }
    c.console = a.dupe(u8, sp.console_in.data) catch return .nomem;
    Io.Dir.cwd().createDirPath(m.io, dir) catch |e| {
        m.setError("lb_solve: {s}: {t}", .{ dir, e });
        return .setup;
    };
    quietFn(m, true);
    defer quietFn(m, false);
    c.prepare() catch |e| switch (e) {
        error.FuzzWithoutFuzzPolicy => {
            m.setError("lb_solve: the fuzz source: the machine's unmapped reads do not take the fuzz input (its \"unmapped\" is not \"fuzz\"), so no load would; open a machine with \"unmapped\": \"fuzz\", or name another source (console, mem:ADDR+LEN)", .{});
            return .setup;
        },
        else => {
            m.setError("lb_solve: cannot keep the start of the run: {t}", .{e});
            return .setup;
        },
    };
    c.attach() catch |e| {
        m.setError("lb_solve: {t}", .{e});
        return .setup;
    };
    var ebuf: [1024]u8 = undefined;
    var ew = Io.Writer.fixed(&ebuf);
    const failed: ?anyerror = blk: {
        _ = m.s.run(max_insns) catch |e| break :blk e;
        c.ranFirst() catch |e| break :blk e;
        if (c.mmio) c.mmioRounds(max_insns) catch |e| break :blk e;
        if (c.target != null) {
            _ = c.searchTarget(m.io, dir, choice, timeout_ms, max_insns, &ew) catch |e| break :blk e;
        } else {
            _ = c.solveFlip(m.io, dir, choice, timeout_ms, max_insns, &ew) catch |e| break :blk e;
        }
        break :blk null;
    };
    if (failed) |e| {
        m.setError("lb_solve: {t} {s}", .{ e, ew.buffered() });
        return if (e == error.OutOfMemory) .nomem else .setup;
    }
    var bytes: Io.Writer.Allocating = .init(gpa);
    defer bytes.deinit();
    c.writeJson(&bytes.writer, symbolsOf(m), m.image_path) catch return .nomem;
    const path = std.fmt.allocPrint(a, "{s}/solve.json", .{dir}) catch return .nomem;
    Io.Dir.cwd().writeFile(m.io, .{ .sub_path = path, .data = bytes.written() }) catch {};
    return giveJson(m, bytes.written(), out);
}
