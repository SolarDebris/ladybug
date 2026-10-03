//! The C API (`include/ladybug.h`, M12.IR2 part 5a): everything
//! `ladybug emu` does, from another program.
//!
//! One `lb_machine` is a session (src/session.zig), an instrumentation
//! core (src/instrument.zig), a snapshot tree, and whatever a caller has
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
const Allocator = std.mem.Allocator;
const Io = std.Io;
const root = @import("root.zig");
const session_mod = @import("session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;
const emu = @import("emu.zig");
const instrument = @import("instrument.zig");
const snaptree = @import("snaptree.zig");

pub const API_VERSION: u32 = 1;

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
    struct_size: usize,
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
    struct_size: usize,
    kind: HookKind,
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

    fn init(func: ?*const fn ([*]const u8, usize, ?*anyopaque) callconv(.c) void, user: ?*anyopaque) Sink {
        return .{ .func = func, .user = user, .interface = .{
            .vtable = &.{ .drain = drain, .flush = flush },
            .buffer = &.{},
        } };
    }

    fn pass(self: *Sink, b: []const u8) void {
        if (b.len == 0) return;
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
    err_buf: [512]u8 = undefined,
    err_len: usize = 0,
    stop_text: [256]u8 = undefined,
    stop_text_len: usize = 0,
    last_stop: CStop = .{},
    /// Where `lb_coverage` writes, and what it has collected.
    cov: ?emu.drcov.Coverage = null,
    cov_path: []const u8 = "",
    /// A trace file being written, if any.
    trace_file: ?Io.File = null,
    trace_writer: ?*Io.File.Writer = null,
    trace_rec: ?*emu.trace.Recorder = null,
    text_trace: ?Io.File = null,
    text_writer: ?*Io.File.Writer = null,
    scripts: ?*@import("lua_instr.zig").Scripts = null,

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

/// A caller's string, copied into the machine's arena. The session keeps
/// the paths it is given rather than copying them -- the CLI's come from
/// argv and outlive the run -- so a C caller's stack buffer, or a Python
/// string that is collected the moment `lb_open` returns, has to be
/// copied here. Anything that outlives the call goes through this.
fn own(m: *Machine, s: ?[*:0]const u8) Allocator.Error![]const u8 {
    return m.arena.allocator().dupe(u8, span(s));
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
    const opts = opts_in orelse {
        setOpenError("lb_open: no options", .{});
        return .arg;
    };
    if (opts.struct_size < @sizeOf(usize) * 2) {
        setOpenError("lb_open: struct_size {d} is too small", .{opts.struct_size});
        return .arg;
    }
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

    m.threaded = gpa.create(Io.Threaded) catch return .nomem;
    m.threaded.* = .init(gpa, .{});
    m.io = m.threaded.io();
    m.console = a.create(Sink) catch return .nomem;
    m.console.* = Sink.init(opts.console, opts.user);
    m.log = a.create(Sink) catch return .nomem;
    m.log.* = Sink.init(opts.log, opts.user);

    // A machine description given as JSON goes to a temporary file: the
    // session reads machines from files, and one path through the parser
    // is better than two.
    var machine_path = own(m, opts.machine_file) catch return .nomem;
    if (machine_path.len == 0) {
        const json = span(opts.machine_json);
        if (json.len == 0) {
            setOpenError("lb_open: give machine_file or machine_json", .{});
            cleanup(m);
            return .arg;
        }
        const tmp = std.fmt.allocPrint(a, "/tmp/ladybug-capi-{d}-{x}.json", .{ std.os.linux.getpid(), @intFromPtr(m) }) catch return .nomem;
        Io.Dir.cwd().writeFile(m.io, .{ .sub_path = tmp, .data = json }) catch {
            setOpenError("lb_open: cannot write the machine description to {s}", .{tmp});
            cleanup(m);
            return .io;
        };
        machine_path = tmp;
    }

    var plugins: std.ArrayList([]const u8) = .empty;
    if (opts.plugins) |p| for (0..opts.plugin_count) |i| {
        plugins.append(a, own(m, p[i]) catch return .nomem) catch return .nomem;
    };
    var dirs: std.ArrayList([]const u8) = .empty;
    if (opts.plugin_dirs) |p| for (0..opts.plugin_dir_count) |i| {
        dirs.append(a, own(m, p[i]) catch return .nomem) catch return .nomem;
    };

    var diag = session_mod.Diagnostic{};
    m.s = Session.create(m.gpa, m.io, .{
        .machine_path = machine_path,
        .image_path = own(m, opts.image) catch return .nomem,
        .plugins = plugins.items,
        .search_dirs = dirs.items,
        .console = &m.console.interface,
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
    m.instr = instrument.Core.init(m.gpa, m.s);
    m.instr.out = &m.log.interface;
    m.tree = snaptree.Tree.init(m.gpa, m.s);

    if (opts.input) |p| {
        const bytes = a.dupe(u8, @as([*]const u8, @ptrCast(p))[0..opts.input_len]) catch return .nomem;
        m.s.sys.space.input.reset(bytes);
    }
    if (opts.console_in) |p| {
        const bytes = a.dupe(u8, @as([*]const u8, @ptrCast(p))[0..opts.console_in_len]) catch return .nomem;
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
    if (m.scripts) |x| x.destroy();
    m.instr.deinit();
    for (m.hooks.items) |h| m.gpa.destroy(h);
    m.hooks.deinit(m.gpa);
    m.tree.deinit();
    if (m.cov) |*c| c.deinit();
    stopTextTrace(m);
    stopBinaryTrace(m);
    m.s.destroy();
    cleanup(m);
}

export fn lb_reset(m_in: ?*Machine) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    m.s.resetCounters();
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

fn finishRun(m: *Machine, stop: Stop, out: ?*CStop) Status {
    // Describe it before telling the hooks, so a stop hook can read it.
    m.last_stop = cStop(m, stop);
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
    const stop = m.s.run(if (max_insns == 0) null else max_insns) catch |e| {
        m.setError("the run failed: {t}", .{e});
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    return finishRun(m, stop, out);
}

export fn lb_step(m_in: ?*Machine, n: u64, out: ?*CStop) Status {
    return lb_run(m_in, @max(n, 1), out);
}

export fn lb_run_to(m_in: ?*Machine, pc: u64, max_insns: u64, out: ?*CStop) Status {
    const m = m_in orelse return .arg;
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
        return .ok;
    }
    if (!cx.setReg(span(name), value)) {
        m.setError("no register '{s}'", .{span(name)});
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
        m.setError("cannot read 0x{x}..0x{x}: {t}", .{ addr, addr + len, e });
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
        m.setError("cannot write 0x{x}..0x{x}: {t}", .{ addr, addr + len, e });
        return .memory;
    };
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
    // keeps, and are not NUL-terminated: copy into the arena once.
    const name = m.arena.allocator().dupeZ(u8, r.name) catch return .nomem;
    var out_r = CRegion{
        .name = name.ptr,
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
    m.in_hook = true;
    defer m.in_hook = was;
    f(m, &e, h.opts.user);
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
    const opts = opts_in orelse return .arg;
    if (opts.func == null) {
        m.setError("lb_hook_add: no callback", .{});
        return .arg;
    }
    const h = m.gpa.create(CHook) catch return .nomem;
    errdefer m.gpa.destroy(h);
    h.* = .{ .id = m.next_hook_id, .opts = opts.*, .machine = m };
    if (opts.kind == .insn) {
        if (opts.pc_count == 0 or opts.pcs == null) {
            m.setError("an instruction hook needs at least one pc", .{});
            m.gpa.destroy(h);
            return .arg;
        }
        h.pcs = m.arena.allocator().dupe(u64, opts.pcs.?[0..opts.pc_count]) catch return .nomem;
    }
    var hook = instrument.Hook{ .name = "c-api", .ctx = h };
    switch (opts.kind) {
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
    for (m.hooks.items, 0..) |h, i| {
        if (h.id != id) continue;
        // Keep the slot, drop the callback: the instrumentation core's
        // list is indexed by the hooks it was given.
        for (m.instr.hooks.items) |*ih| {
            if (ih.ctx == @as(?*anyopaque, h)) ih.* = .{ .name = "removed", .ctx = null };
        }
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
    return .ok;
}

export fn lb_snapshot_take(m_in: ?*Machine, name: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (name == null) return .arg;
    _ = m.tree.take(span(name)) catch |e| {
        switch (e) {
            error.NameTaken => m.setError("there is already a snapshot named '{s}'", .{span(name)}),
            error.Unsavable => m.setError("cannot snapshot: {s}", .{m.s.sys.failure.message() orelse "a peripheral cannot save its state"}),
            else => m.setError("cannot snapshot: {t}", .{e}),
        }
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    return .ok;
}

export fn lb_snapshot_goto(m_in: ?*Machine, name: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (m.in_hook) return .reentrant;
    if (name == null) return .arg;
    const i = m.tree.find(span(name)) orelse {
        m.setError("no snapshot named '{s}'", .{span(name)});
        return .arg;
    };
    m.tree.restore(i) catch |e| {
        m.setError("cannot restore '{s}': {t}", .{ span(name), e });
        return .refused;
    };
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

const TraceBuf = struct {
    var text: [1 << 16]u8 = undefined;
    var bin: [1 << 16]u8 = undefined;
};

export fn lb_trace_text(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    m.s.setTrace(null);
    stopTextTrace(m);
    if (path == null) return .ok;
    const f = Io.Dir.cwd().createFile(m.io, span(path), .{}) catch |e| {
        m.setError("cannot create '{s}': {t}", .{ span(path), e });
        return .io;
    };
    m.text_trace = f;
    const w = m.gpa.create(Io.File.Writer) catch return .nomem;
    w.* = .init(f, m.io, &TraceBuf.text);
    m.text_writer = w;
    m.s.setTrace(&w.interface);
    return .ok;
}

export fn lb_trace_binary(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    m.s.setTraceRecorder(null, null) catch {};
    stopBinaryTrace(m);
    if (path == null) return .ok;
    const f = Io.Dir.cwd().createFile(m.io, span(path), .{}) catch |e| {
        m.setError("cannot create '{s}': {t}", .{ span(path), e });
        return .io;
    };
    m.trace_file = f;
    const w = m.gpa.create(Io.File.Writer) catch return .nomem;
    w.* = .init(f, m.io, &TraceBuf.bin);
    m.trace_writer = w;
    const rec = m.gpa.create(emu.trace.Recorder) catch return .nomem;
    rec.* = .init(m.gpa, &w.interface);
    m.trace_rec = rec;
    m.s.setTraceRecorder(rec, null) catch return .nomem;
    return .ok;
}

fn coverageBlock(ctx: ?*anyopaque, _: instrument.Ctx, pc: u64) void {
    const c: *emu.drcov.Coverage = @ptrCast(@alignCast(ctx.?));
    c.visit(pc, pc);
}

fn coverageTranslate(ctx: ?*anyopaque, _: instrument.Ctx, pc: u64, pc_end: u64, _: u64) void {
    const c: *emu.drcov.Coverage = @ptrCast(@alignCast(ctx.?));
    c.sizes.put(c.gpa, pc, @intCast(@min(pc_end -| pc, 0xffff))) catch {};
}

export fn lb_coverage(m_in: ?*Machine, path: ?[*:0]const u8) Status {
    const m = m_in orelse return .arg;
    if (path == null) return .arg;
    if (m.cov != null) {
        m.cov_path = m.arena.allocator().dupe(u8, span(path)) catch return .nomem;
        return .ok;
    }
    m.cov = emu.drcov.Coverage.init(m.gpa);
    const c = &m.cov.?;
    // A module per loaded code segment: a drcov address is an offset into
    // its own module.
    var any = false;
    for (m.s.image.segments) |seg| {
        if (!seg.executable and m.s.image.format != .flat) continue;
        c.addModule(seg.addr, seg.addr + seg.data.len + seg.zero_len) catch return .nomem;
        any = true;
    }
    if (!any) for (m.s.image.segments) |seg| {
        c.addModule(seg.addr, seg.addr + seg.data.len + seg.zero_len) catch return .nomem;
    };
    c.entry = m.s.image.entry;
    c.path = m.arena.allocator().dupe(u8, m.s.image_path) catch return .nomem;
    m.cov_path = m.arena.allocator().dupe(u8, span(path)) catch return .nomem;
    m.instr.add(.{ .name = "coverage", .ctx = c, .on_block = coverageBlock, .on_translate = coverageTranslate }) catch return .nomem;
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
    if (path == null) return .arg;
    if (m.scripts != null) {
        m.setError("one set of scripts per machine for now: lb_script was already called", .{});
        return .unsupported;
    }
    // The scripts keep their path for their messages, so it has to be ours.
    const paths = [_][]const u8{own(m, path) catch return .nomem};
    m.scripts = @import("lua_instr.zig").Scripts.load(m.gpa, m.io, m.s, &m.instr, &paths, &m.log.interface, &m.log.interface) catch |e| {
        m.setError("cannot load '{s}': {t}", .{ span(path), e });
        return if (e == error.OutOfMemory) .nomem else .setup;
    };
    m.instr.attach() catch return .nomem;
    return .ok;
}

// ---------------------------------------------------------------------------

test {
    // The exports must compile and the structs must be C-shaped; the API
    // itself is exercised by tests/capi/test_capi.c through the built
    // library.
    std.testing.refAllDecls(@This());
    try std.testing.expect(@sizeOf(OpenOptions) > 0);
    try std.testing.expectEqual(1, API_VERSION);
}
