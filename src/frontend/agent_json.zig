//! Machine-readable output (PLAN.md M27 AG-1): the pieces every `--json`
//! command shares, so a stop, an address or a register file is spelled
//! the same way by `emu`, `fuzz`, the MMIO report and (later) an MCP
//! session. docs/json.md is the schema; this file is its implementation.
//!
//! Conventions (docs/json.md "Conventions"):
//!   - every top-level object carries `"schema": "ladybug.<what>/<N>"`;
//!     N changes only when a field changes meaning or goes away (a new
//!     field is not a new version);
//!   - addresses, register values and anything else that is a machine word
//!     are strings, `"0x..."` in lower-case hex (a JSON number is a double
//!     and loses a 64-bit address); counts are JSON integers;
//!   - a field that does not apply is absent, or `null` where docs/json.md
//!     says so.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Stringify = std.json.Stringify;

const loader = @import("../core/loader.zig");
const engine = @import("../emu/engine.zig");
const snapfile = @import("../emu/snapfile.zig");
const usbdev = @import("../emu/io/usbdev.zig");

pub const Stop = engine.Stop;

/// Schema names. Bump the number only for an incompatible change.
pub const schema = struct {
    pub const emu = "ladybug.emu/1";
    pub const inspect = "ladybug.inspect/1";
    pub const disas = "ladybug.disas/1";
    pub const fuzz = "ladybug.fuzz/1";
    pub const info = "ladybug.info/1";
    pub const mmio_report = "ladybug.mmio-report/1";
    pub const scaffold = "ladybug.scaffold/1";
    pub const unpack = "ladybug.unpack/1";
    pub const link = "ladybug.link/1";
};

/// `ladybug` exit statuses. Stable: an agent or a harness may branch on
/// them (docs/json.md "Exit codes").
pub const Exit = struct {
    /// The run stopped cleanly: a budget, a halt, wfi, a breakpoint, an
    /// `--end-output` marker.
    pub const ok: u8 = 0;
    /// The guest faulted (or printed a `--crash-output` marker): to a
    /// fuzzer, a crash. Also `fuzz` when it saved a crash.
    pub const guest_fault: u8 = 1;
    /// The command line was wrong.
    pub const usage: u8 = 2;
    /// ladybug could not set up or run the machine: a bad machine file, a
    /// plugin that will not load or raised an error, an image that does
    /// not fit, an internal error. Never the guest's doing.
    pub const setup: u8 = 3;
    /// `--stop-on unmodelled`: the run stopped at the first access no
    /// device or memory region claims.
    pub const unmodelled: u8 = 4;
};

/// `"0x..."`, lower-case, at least 8 digits (what the text output prints).
pub fn hex(jw: *Stringify, v: u64) Stringify.Error!void {
    try jw.print("\"0x{x:0>8}\"", .{v});
}

/// An address as `"0x..."`, or null.
pub fn hexOpt(jw: *Stringify, v: ?u64) Stringify.Error!void {
    if (v) |x| try hex(jw, x) else try jw.write(null);
}

// -- symbols ------------------------------------------------------------------

/// An image's symbols sorted by address, for "which function is this pc
/// in". Built once per run; nothing in it points into the image after
/// `init` except the names (which the image owns).
pub const Symbols = struct {
    gpa: Allocator,
    items: []loader.Image.Symbol = &.{},
    /// Cortex-M: code addresses carry the Thumb bit in the symbol table.
    thumb: bool = false,

    pub fn init(gpa: Allocator, image: *const loader.Image, thumb: bool) !Symbols {
        var list: std.ArrayList(loader.Image.Symbol) = .empty;
        errdefer list.deinit(gpa);
        const Ctx = struct { list: *std.ArrayList(loader.Image.Symbol), gpa: Allocator, thumb: bool, failed: bool = false };
        var ctx = Ctx{ .list = &list, .gpa = gpa, .thumb = thumb };
        image.eachSymbol(&ctx, struct {
            fn each(c: *Ctx, s: loader.Image.Symbol) void {
                // ARM's mapping symbols ($a, $t, $d) name no function,
                // nor do an assembler's local labels (RISC-V's ".L0 ").
                if (s.name.len == 0 or s.name[0] == '$' or std.mem.startsWith(u8, s.name, ".L")) return;
                var x = s;
                if (c.thumb) x.addr &= ~@as(u64, 1);
                c.list.append(c.gpa, x) catch {
                    c.failed = true;
                };
            }
        }.each);
        if (ctx.failed) return error.OutOfMemory;
        std.mem.sort(loader.Image.Symbol, list.items, {}, struct {
            fn lt(_: void, a: loader.Image.Symbol, b: loader.Image.Symbol) bool {
                return a.addr < b.addr;
            }
        }.lt);
        return .{ .gpa = gpa, .items = try list.toOwnedSlice(gpa), .thumb = thumb };
    }

    pub fn deinit(self: *Symbols) void {
        self.gpa.free(self.items);
        self.* = undefined;
    }

    /// Add names from elsewhere (`emu --names`: `ladybug identify`'s), the
    /// caller keeping the strings alive. An address the image already
    /// names keeps its own name.
    pub fn addNames(self: *Symbols, extra: []const loader.Image.Symbol) !void {
        var list: std.ArrayList(loader.Image.Symbol) = .fromOwnedSlice(self.items);
        errdefer list.deinit(self.gpa);
        for (extra) |e| {
            var x = e;
            if (self.thumb) x.addr &= ~@as(u64, 1);
            if (self.lookup(x.addr)) |h| if (h.off == 0) continue;
            try list.append(self.gpa, x);
        }
        std.mem.sort(loader.Image.Symbol, list.items, {}, struct {
            fn lt(_: void, a: loader.Image.Symbol, b: loader.Image.Symbol) bool {
                return a.addr < b.addr;
            }
        }.lt);
        self.items = try list.toOwnedSlice(self.gpa);
    }

    pub const Hit = struct { name: []const u8, off: u64 };

    /// The symbol `addr` falls in. A symbol of size 0 (an assembler label)
    /// covers up to the next one, at most 64 KiB.
    pub fn lookup(self: *const Symbols, addr_in: u64) ?Hit {
        const addr = if (self.thumb) addr_in & ~@as(u64, 1) else addr_in;
        var lo: usize = 0;
        var hi: usize = self.items.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (self.items[mid].addr <= addr) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        // Several symbols at one address: a sized one that covers addr
        // wins over a label.
        const at = self.items[lo - 1].addr;
        var i = lo;
        var label: ?loader.Image.Symbol = null;
        while (i > 0 and self.items[i - 1].addr == at) {
            i -= 1;
            const s = self.items[i];
            if (s.size > 0) {
                if (addr < s.addr + s.size) return .{ .name = s.name, .off = addr - s.addr };
            } else label = s;
        }
        // A label covers up to the next symbol (they are sorted, so that
        // is past addr), at most 64 KiB.
        if (label) |s| if (addr - s.addr < 0x10000) return .{ .name = s.name, .off = addr - s.addr };
        return null;
    }

    /// `name` or `name+0x1c`, into `buf`; null without a symbol.
    pub fn format(self: *const Symbols, addr: u64, buf: []u8) ?[]const u8 {
        const h = self.lookup(addr) orelse return null;
        if (h.off == 0) return std.fmt.bufPrint(buf, "{s}", .{h.name}) catch h.name;
        return std.fmt.bufPrint(buf, "{s}+0x{x}", .{ h.name, h.off }) catch h.name;
    }

    /// The `"symbol"` field's value: a string or null.
    pub fn write(self: *const Symbols, jw: *Stringify, addr: u64) Stringify.Error!void {
        var buf: [256]u8 = undefined;
        if (self.format(addr, &buf)) |s| try jw.write(s) else try jw.write(null);
    }
};

/// `{"pc": "0x...", "symbol": ...}`
pub fn writeLocation(jw: *Stringify, syms: ?*const Symbols, pc: u64) Stringify.Error!void {
    try jw.beginObject();
    try jw.objectField("pc");
    try hex(jw, pc);
    try jw.objectField("symbol");
    if (syms) |s| try s.write(jw, pc) else try jw.write(null);
    try jw.endObject();
}

// -- stops --------------------------------------------------------------------

/// The stop's `kind`: a fixed vocabulary, documented in docs/json.md. A
/// faulting access the address space has nothing behind is an
/// `unmapped_read`/`unmapped_write`; any other failed access a
/// `mem_fault` (with its `error`).
pub fn stopKind(stop: Stop) []const u8 {
    return switch (stop) {
        .max_insns => "budget",
        .unmapped_fetch => "unmapped_fetch",
        .mem_fault => |f| if (f.err == error.Unmapped) switch (f.kind) {
            .read => "unmapped_read",
            .write => "unmapped_write",
            .fetch => "unmapped_fetch",
        } else "mem_fault",
        .undefined_instruction => "undefined_instruction",
        .lifter_error => "lifter_error",
        .wfi => "wfi",
        .halt => "halt",
        .bkpt => "breakpoint",
        .invalid_state => "invalid_state",
        .security_fault => "security_fault",
        .reset_request => "reset_request",
        .requested => "requested",
        .fault_loop => "fault_loop",
        .lockup => "lockup",
        .input_exhausted => "input_exhausted",
        .reset_loop => "reset_loop",
        .plugin_error => "plugin_error",
    };
}

/// The pc a stop names, if it names one.
pub fn stopPc(stop: Stop) ?u64 {
    return switch (stop) {
        .max_insns, .input_exhausted, .plugin_error => null,
        .unmapped_fetch => |a| a,
        .mem_fault => |f| f.pc,
        .undefined_instruction => |u| u.pc,
        .bkpt => |b| b.pc,
        .invalid_state => |v| v.pc,
        .security_fault => |f| f.pc,
        .lifter_error, .wfi, .halt, .reset_request, .requested, .fault_loop, .lockup, .reset_loop => |pc| pc,
    };
}

/// What ended the run beyond the engine's own stop: the CLI's reasons.
pub const Cause = union(enum) {
    /// The engine's stop is the whole story.
    none,
    /// A `--crash-output`/`--end-output`/`--snapshot-at output=` marker.
    marker: struct { action: []const u8, text: []const u8 },
    /// `--stop-on unmodelled`: the access nothing claims.
    unmodelled: Access,
    /// A host breakpoint (the C API's `lb_breakpoint_add`, an MCP run's
    /// `until_pc`): the pc it stopped before.
    pc_breakpoint: u64,
    /// A watchpoint (`lb_watchpoint_add`): the access that hit it.
    watchpoint: Access,

    pub const Access = struct { pc: u64, kind: []const u8, addr: u64, size: u8, value: u64 };
};

/// The stop object (docs/json.md "The stop"). `pc_now` is the core's pc
/// at the stop, for kinds that do not carry their own.
pub fn writeStop(jw: *Stringify, stop: Stop, cause: Cause, syms: ?*const Symbols, pc_now: u64) !void {
    try jw.beginObject();
    try jw.objectField("kind");
    switch (cause) {
        .none => try jw.write(stopKind(stop)),
        .marker => |m| try jw.write(if (std.mem.eql(u8, m.action, "crash")) "crash_output" else if (std.mem.eql(u8, m.action, "end")) "end_output" else "snapshot_output"),
        .unmodelled => try jw.write("unmodelled"),
        .pc_breakpoint => try jw.write("pc_breakpoint"),
        .watchpoint => try jw.write("watchpoint"),
    }
    try jw.objectField("fault");
    try jw.write(switch (cause) {
        .marker => |m| std.mem.eql(u8, m.action, "crash"),
        .unmodelled, .pc_breakpoint, .watchpoint => false,
        .none => stop.isFault(),
    });
    const pc = switch (cause) {
        .unmodelled, .watchpoint => |u| u.pc,
        .pc_breakpoint => |p| p,
        else => stopPc(stop) orelse pc_now,
    };
    try jw.objectField("pc");
    try hex(jw, pc);
    try jw.objectField("symbol");
    if (syms) |s| try s.write(jw, pc) else try jw.write(null);
    switch (cause) {
        .marker => |m| {
            try jw.objectField("marker");
            try jw.write(m.text);
        },
        .pc_breakpoint => {},
        .unmodelled, .watchpoint => |u| {
            try jw.objectField("access");
            try jw.write(u.kind);
            try jw.objectField("address");
            try hex(jw, u.addr);
            try jw.objectField("size");
            try jw.write(u.size);
            if (!std.mem.eql(u8, u.kind, "read")) {
                try jw.objectField("value");
                try hex(jw, u.value);
            }
        },
        .none => switch (stop) {
            .unmapped_fetch => |a| {
                try jw.objectField("address");
                try hex(jw, a);
                try jw.objectField("access");
                try jw.write("fetch");
            },
            .mem_fault => |f| {
                try jw.objectField("access");
                try jw.write(f.kind.name());
                try jw.objectField("address");
                try hex(jw, f.addr);
                try jw.objectField("error");
                try jw.write(@errorName(f.err));
            },
            .undefined_instruction => |u| {
                try jw.objectField("insn");
                try hex(jw, u.insn);
            },
            .bkpt => |b| {
                try jw.objectField("imm");
                try jw.write(b.imm);
            },
            .invalid_state => |v| {
                try jw.objectField("target");
                try hex(jw, v.target);
            },
            .security_fault => |f| {
                try jw.objectField("sfsr");
                try hex(jw, f.sfsr);
                if (f.addr) |a| {
                    try jw.objectField("address");
                    try hex(jw, a);
                }
            },
            .plugin_error => |m| {
                try jw.objectField("message");
                try jw.write(m);
            },
            else => {},
        },
    }
    // The text output's words for the same stop: what `stop:` prints.
    try jw.objectField("text");
    var buf: [512]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    switch (cause) {
        .marker => |m| w.print("{s}-output \"{f}\", ", .{ m.action, std.zig.fmtString(m.text) }) catch {},
        .unmodelled => |u| w.print("unmodelled {s} {d} bytes at 0x{x:0>8} at pc=0x{x:0>8}", .{ u.kind, u.size, u.addr, u.pc }) catch {},
        .pc_breakpoint => |p| w.print("breakpoint at pc=0x{x:0>8}", .{p}) catch {},
        .watchpoint => |u| w.print("watchpoint: {s} {d} bytes at 0x{x:0>8} at pc=0x{x:0>8}", .{ u.kind, u.size, u.addr, u.pc }) catch {},
        .none => {},
    }
    // The engine's stop is how the run was ended, not why.
    switch (cause) {
        .unmodelled, .pc_breakpoint, .watchpoint => {},
        else => stop.describe(&w) catch {},
    }
    try jw.write(w.buffered());
    try jw.endObject();
}

/// The exit status for a stop and its cause (`Exit`).
pub fn exitFor(stop: Stop, cause: Cause) u8 {
    switch (cause) {
        .marker => |m| if (std.mem.eql(u8, m.action, "crash")) return Exit.guest_fault,
        .unmodelled => return Exit.unmodelled,
        .pc_breakpoint, .watchpoint => return Exit.ok,
        .none => {},
    }
    if (stop == .plugin_error) return Exit.setup;
    return if (stop.isFault()) Exit.guest_fault else Exit.ok;
}

// -- registers ----------------------------------------------------------------

/// Every register of the trace schema (docs/trace-format.md's names) up to
/// eight bytes wide, as `{"r0": "0x...", ...}`.
pub fn writeRegisters(jw: *Stringify, regs: []const @import("../emu/trace.zig").Reg, state: []const u8) Stringify.Error!void {
    try jw.beginObject();
    for (regs) |r| {
        if (r.size > 8 or r.offset + r.size > state.len) continue;
        try jw.objectField(r.name);
        try hex(jw, snapfile.readLe(state[r.offset..][0..r.size]));
    }
    try jw.endObject();
}

/// The link register's name in the trace schema of a frontend, for a
/// one-frame backtrace; null where the return address lives on the stack
/// (x86) or behind a register window (Xtensa).
pub fn linkRegister(arch: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, arch, "arm-m") or std.mem.eql(u8, arch, "arm-a")) return "r14";
    if (std.mem.eql(u8, arch, "arm-a64")) return "x30";
    if (std.mem.eql(u8, arch, "mips32")) return "r31";
    if (std.mem.startsWith(u8, arch, "riscv") or std.mem.startsWith(u8, arch, "rv")) return "x1";
    return null;
}

/// A register's value by its trace-schema name.
pub fn regValue(regs: []const @import("../emu/trace.zig").Reg, state: []const u8, name: []const u8) ?u64 {
    for (regs) |r| if (std.mem.eql(u8, r.name, name) and r.size <= 8 and r.offset + r.size <= state.len)
        return snapfile.readLe(state[r.offset..][0..r.size]);
    return null;
}

// -- the run object -------------------------------------------------------------

/// What `writeEmu` needs beyond the session.
pub const EmuFields = struct {
    image: []const u8,
    machine: []const u8,
    stop: Stop,
    cause: Cause = .none,
    code: u8,
    syms: ?*const Symbols = null,
    recent: ?*const Recent = null,
    console: []const u8 = "",
    console_dropped: u64 = 0,
    mmio_report: ?[]const u8 = null,
    snapshot: ?[]const u8 = null,
    /// The functions replaced by high-level handlers (src/rehost/hle.zig), as
    /// `"hle"`; absent when there are none.
    hle: ?Part = null,

    /// A field written by its owner, so this file need not import it.
    pub const Part = struct {
        ctx: *const anyopaque,
        write: *const fn (ctx: *const anyopaque, jw: *Stringify) anyerror!void,
    };
};

/// The `ladybug.emu/1` object (docs/json.md) for session `s` (a
/// `*Session`; `anytype` so this file does not import the session) as it
/// stands after a run: `emu --json` writes it, and the C API's
/// `lb_stop_json` (an MCP session's run results) is the same object.
pub fn writeEmu(w: *Io.Writer, s: anytype, f: EmuFields) !void {
    var jw: Stringify = .{ .writer = w };
    const info = s.traceArch();
    const state = s.stateBytes();
    const pc_now = s.programCounter();
    const syms = f.syms;
    try jw.beginObject();
    try jw.objectField("schema");
    try jw.write(schema.emu);
    try jw.objectField("exit_code");
    try jw.write(f.code);
    try jw.objectField("image");
    try jw.write(f.image);
    try jw.objectField("machine");
    try jw.write(f.machine);
    try jw.objectField("arch");
    try jw.write(info.arch);
    try jw.objectField("cpu");
    try jw.write(info.cpu);
    try jw.objectField("retired");
    try jw.write(s.retired());
    // Each core on its own host thread: not QEMU's schedule, not repeatable
    // (PLAN.md M32 SP-6 item 3). Absent on every exact run.
    if (s.notExact()) {
        try jw.objectField("exact");
        try jw.write(false);
        try jw.objectField("schedule");
        try jw.write("threads");
    }
    try jw.objectField("stop");
    try writeStop(&jw, f.stop, f.cause, syms, pc_now);
    try jw.objectField("console");
    try jw.write(f.console);
    if (f.console_dropped > 0) {
        try jw.objectField("console_dropped");
        try jw.write(f.console_dropped);
    }
    // The instructions at the stop's pc, as the disassembler reads them.
    const at = switch (f.cause) {
        .unmodelled, .watchpoint => |u| u.pc,
        .pc_breakpoint => |p| p,
        else => stopPc(f.stop) orelse pc_now,
    };
    try jw.objectField("disassembly");
    {
        var text: Io.Writer.Allocating = .init(s.gpa);
        defer text.deinit();
        s.disassemble(at, 4, &text.writer) catch {};
        try jw.beginArray();
        var lines = std.mem.splitScalar(u8, text.written(), '\n');
        while (lines.next()) |l| if (l.len > 0) try jw.write(l);
        try jw.endArray();
    }
    try jw.objectField("backtrace");
    try jw.beginArray();
    try writeLocation(&jw, syms, pc_now);
    if (linkRegister(info.arch)) |lr_name| if (regValue(info.schema, state, lr_name)) |lr| {
        const exc_return = std.mem.eql(u8, info.arch, "arm-m") and lr >= 0xff00_0000;
        if (exc_return) {
            // An exception handler: the interrupted code's pc and lr are in
            // the frame on the stack EXC_RETURN names.
            const sp = regValue(info.schema, state, "r13") orelse 0;
            const other = regValue(info.schema, state, "other_sp") orelse sp;
            const frame = if (lr & 4 != 0) other else sp;
            var b: [8]u8 = undefined;
            if (s.sys.space.readVirtual(frame + 20, &b)) |_| {
                const f_lr = std.mem.readInt(u32, b[0..4], .little);
                const f_pc = std.mem.readInt(u32, b[4..8], .little);
                try writeLocation(&jw, syms, f_pc);
                try writeLocation(&jw, syms, f_lr);
            } else |_| {}
        } else if (lr != 0) try writeLocation(&jw, syms, lr);
    };
    try jw.endArray();
    try jw.objectField("recent_blocks");
    try jw.beginArray();
    if (f.recent) |recent| {
        var rb: [Recent.N]u64 = undefined;
        for (recent.items(&rb)) |pc| try writeLocation(&jw, syms, pc);
    }
    try jw.endArray();
    try jw.objectField("registers");
    try writeRegisters(&jw, info.schema, state);
    try jw.objectField("mmio_report");
    try jw.write(f.mmio_report);
    try jw.objectField("snapshot");
    try jw.write(f.snapshot);
    if (f.hle) |part| {
        try jw.objectField("hle");
        try part.write(part.ctx, &jw);
    }
    // The peripherals' Ethernet ports (PLAN.md M28 IO-1); absent when none.
    if (s.sys.net_ports.items.len > 0) {
        try jw.objectField("net");
        try jw.beginArray();
        for (s.sys.net_ports.items) |np| {
            const st = np.port.stats;
            try jw.beginObject();
            try jw.objectField("peripheral");
            try jw.write(np.name);
            try jw.objectField("backend");
            try jw.write(np.port.spec_backend);
            try jw.objectField("tx_frames");
            try jw.write(st.tx_frames);
            try jw.objectField("tx_bytes");
            try jw.write(st.tx_bytes);
            try jw.objectField("rx_frames");
            try jw.write(st.rx_frames);
            try jw.objectField("rx_bytes");
            try jw.write(st.rx_bytes);
            try jw.endObject();
        }
        try jw.endArray();
    }
    // The peripherals' USB ports (PLAN.md M28 IO-3); absent when none.
    if (s.sys.usb_ports.items.len > 0) {
        try jw.objectField("usb");
        try jw.beginArray();
        for (s.sys.usb_ports.items) |up| try writeUsbPort(&jw, up.name, up.port);
        try jw.endArray();
    }
    try jw.objectField("error");
    try jw.write(null);
    try jw.endObject();
    try w.writeByte('\n');
}

fn writeUsbPort(jw: anytype, name: []const u8, p: *const usbdev.Port) !void {
    const st = p.stats;
    try jw.beginObject();
    try jw.objectField("peripheral");
    try jw.write(name);
    try jw.objectField("backend");
    try jw.write(p.backend);
    inline for (.{ "urbs", "setups", "in_bytes", "out_bytes", "stalls", "errors", "resets", "unlinks", "timeouts", "imports" }) |f| {
        try jw.objectField(f);
        try jw.write(@field(st, f));
    }
    try jw.objectField("vid");
    try jw.write(p.vid);
    try jw.objectField("pid");
    try jw.write(p.pid);
    try jw.objectField("configuration");
    try jw.write(p.configuration);
    try jw.endObject();
}

// -- history ------------------------------------------------------------------

/// The last blocks entered, as a ring: a block hook (`Session.addBlockHook`)
/// keeps it, only under `--json`.
pub const Recent = struct {
    pub const N = 16;
    pcs: [N]u64 = @splat(0),
    n: u64 = 0,

    pub fn hook(ctx: ?*anyopaque, pc: u64) void {
        const self: *Recent = @ptrCast(@alignCast(ctx.?));
        self.pcs[@intCast(self.n % N)] = pc;
        self.n += 1;
    }

    /// Oldest first.
    pub fn items(self: *const Recent, out: *[N]u64) []const u64 {
        const k: usize = @intCast(@min(self.n, N));
        for (0..k) |i| out[i] = self.pcs[@intCast((self.n - k + i) % N)];
        return out[0..k];
    }
};

// -- capture --------------------------------------------------------------------

/// A writer that passes everything to `inner` (if any) and keeps a copy:
/// the first `cap` bytes (`.head`, the guest console) or the last ones
/// (`.tail`, stderr's last words for a setup error).
pub const Keep = struct {
    inner: ?*Io.Writer,
    gpa: Allocator,
    mode: enum { head, tail },
    cap: usize,
    kept: std.ArrayList(u8) = .empty,
    /// More than `cap` bytes went through.
    dropped: u64 = 0,
    interface: Io.Writer,

    pub fn init(gpa: Allocator, inner: ?*Io.Writer, mode: @FieldType(Keep, "mode"), cap: usize, buffer: []u8) Keep {
        return .{ .inner = inner, .gpa = gpa, .mode = mode, .cap = cap, .interface = .{
            .vtable = &.{ .drain = drain, .flush = flush },
            .buffer = buffer,
        } };
    }

    pub fn deinit(self: *Keep) void {
        self.kept.deinit(self.gpa);
    }

    /// What was kept (call after a flush).
    pub fn bytes(self: *Keep) []const u8 {
        return self.kept.items;
    }

    fn pass(self: *Keep, b: []const u8) Io.Writer.Error!void {
        if (b.len == 0) return;
        if (self.inner) |w| try w.writeAll(b);
        switch (self.mode) {
            .head => {
                const room = self.cap -| self.kept.items.len;
                const take = @min(room, b.len);
                self.kept.appendSlice(self.gpa, b[0..take]) catch return error.WriteFailed;
                self.dropped += b.len - take;
            },
            .tail => {
                self.kept.appendSlice(self.gpa, b) catch return error.WriteFailed;
                if (self.kept.items.len > 2 * self.cap) {
                    const cut = self.kept.items.len - self.cap;
                    self.dropped += cut;
                    std.mem.copyForwards(u8, self.kept.items[0..self.cap], self.kept.items[cut..]);
                    self.kept.shrinkRetainingCapacity(self.cap);
                }
            },
        }
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Keep = @alignCast(@fieldParentPtr("interface", w));
        try self.pass(w.buffer[0..w.end]);
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try self.pass(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try self.pass(last);
            n += last.len;
        }
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const self: *Keep = @alignCast(@fieldParentPtr("interface", w));
        try self.pass(w.buffer[0..w.end]);
        w.end = 0;
        if (self.inner) |i| try i.flush();
    }

    /// The tail's last `ladybug:` line, without the prefix: the reason a
    /// setup failed, as the text output said it.
    pub fn lastError(self: *Keep) ?[]const u8 {
        var it = std.mem.splitBackwardsScalar(u8, self.kept.items, '\n');
        while (it.next()) |line| {
            if (std.mem.startsWith(u8, line, "ladybug: ")) return line["ladybug: ".len..];
        }
        return null;
    }
};

/// One line of a disassembly listing (`ADDR:  BYTES  TEXT`, every
/// disassembler's form) as a `ladybug.disas/1` JSON line. Lines that are
/// not an instruction (a blank, a label) are skipped.
pub fn writeListingLine(w: *Io.Writer, line: []const u8) !void {
    return writeListingLineLabel(w, line, null);
}

/// The same with the instruction's `label`: the symbol that starts at it,
/// or null (PLAN.md M32 RE-4; src/frontend/disas_labels.zig).
pub fn writeListingLineLabel(w: *Io.Writer, line: []const u8, label: ?[]const u8) !void {
    const colon = std.mem.indexOf(u8, line, ": ") orelse return;
    const addr = std.fmt.parseInt(u64, std.mem.trim(u8, line[0..colon], " "), 16) catch return;
    const rest = std.mem.trimStart(u8, line[colon + 1 ..], " ");
    const gap = std.mem.indexOf(u8, rest, "  ") orelse rest.len;
    const bytes = rest[0..gap];
    const text = std.mem.trim(u8, rest[gap..], " ");
    var jw: Stringify = .{ .writer = w };
    try jw.beginObject();
    try jw.objectField("schema");
    try jw.write(schema.disas);
    try jw.objectField("addr");
    try hex(&jw, addr);
    try jw.objectField("bytes");
    try jw.write(bytes);
    try jw.objectField("text");
    try jw.write(text);
    try jw.objectField("label");
    try jw.write(label);
    try jw.endObject();
    try w.writeByte('\n');
}

/// A JSON object for a command that ended before it had anything else to
/// say: `{"schema": ..., "exit_code": N, "error": "..."}`.
pub fn writeFailure(w: *Io.Writer, schema_name: []const u8, code: u8, message: ?[]const u8) !void {
    var jw: Stringify = .{ .writer = w };
    try jw.beginObject();
    try jw.objectField("schema");
    try jw.write(schema_name);
    try jw.objectField("exit_code");
    try jw.write(code);
    try jw.objectField("error");
    try jw.write(message);
    try jw.endObject();
    try w.writeByte('\n');
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn render(comptime f: anytype, args: anytype) ![]u8 {
    var out: Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    var jw: Stringify = .{ .writer = &out.writer };
    try @call(.auto, f, .{&jw} ++ args);
    return out.toOwnedSlice();
}

test "a stop is a fixed set of fields, not prose" {
    const a = try render(writeStop, .{ Stop{ .mem_fault = .{ .pc = 0x800_0104, .addr = 0x4001_1000, .kind = .read, .err = error.Unmapped } }, Cause.none, null, 0 });
    defer testing.allocator.free(a);
    try testing.expectEqualStrings(
        \\{"kind":"unmapped_read","fault":true,"pc":"0x08000104","symbol":null,"access":"read","address":"0x40011000","error":"Unmapped","text":"mem-fault read 0x40011000 (unmapped) at pc=0x08000104"}
    , a);

    const b = try render(writeStop, .{ Stop.max_insns, Cause.none, null, 0x1234 });
    defer testing.allocator.free(b);
    try testing.expectEqualStrings(
        \\{"kind":"budget","fault":false,"pc":"0x00001234","symbol":null,"text":"max-insns"}
    , b);

    const c = try render(writeStop, .{ Stop{ .requested = 0x80 }, Cause{ .unmodelled = .{ .pc = 0x7c, .kind = "write", .addr = 0x4000_0000, .size = 4, .value = 1 } }, null, 0 });
    defer testing.allocator.free(c);
    try testing.expectEqualStrings(
        \\{"kind":"unmodelled","fault":false,"pc":"0x0000007c","symbol":null,"access":"write","address":"0x40000000","size":4,"value":"0x00000001","text":"unmodelled write 4 bytes at 0x40000000 at pc=0x0000007c"}
    , c);
    try testing.expectEqual(Exit.unmodelled, exitFor(Stop{ .requested = 0x80 }, Cause{ .unmodelled = .{ .pc = 0, .kind = "read", .addr = 0, .size = 4, .value = 0 } }));
    try testing.expectEqual(Exit.guest_fault, exitFor(Stop{ .requested = 0 }, Cause{ .marker = .{ .action = "crash", .text = "x" } }));
    try testing.expectEqual(Exit.ok, exitFor(Stop{ .wfi = 0 }, Cause.none));
    try testing.expectEqual(Exit.setup, exitFor(Stop{ .plugin_error = "uart: boom" }, Cause.none));
}

test "every stop kind has a documented name" {
    // docs/json.md lists these; a new Stop variant must be named there too.
    const names = [_][]const u8{ "budget", "unmapped_fetch", "unmapped_read", "unmapped_write", "mem_fault", "undefined_instruction", "lifter_error", "wfi", "halt", "breakpoint", "invalid_state", "security_fault", "reset_request", "requested", "fault_loop", "lockup", "input_exhausted", "reset_loop", "plugin_error" };
    inline for (@typeInfo(Stop).@"union".fields) |f| {
        const s: Stop = switch (f.type) {
            void => @unionInit(Stop, f.name, {}),
            u64 => @unionInit(Stop, f.name, 0),
            []const u8 => @unionInit(Stop, f.name, "x"),
            else => @unionInit(Stop, f.name, if (comptime std.mem.eql(u8, f.name, "mem_fault")) .{ .pc = 0, .addr = 0, .kind = .read, .err = error.BusError } else std.mem.zeroes(f.type)),
        };
        const k = stopKind(s);
        var found = false;
        for (names) |n| found = found or std.mem.eql(u8, n, k);
        try testing.expect(found);
    }
}

test "symbols: sized functions, labels and the Thumb bit" {
    var items = [_]loader.Image.Symbol{
        .{ .name = "reset", .addr = 0x100, .size = 0x20 },
        .{ .name = "loop", .addr = 0x200, .size = 0 },
        .{ .name = "main", .addr = 0x300, .size = 0x40 },
    };
    const s = Symbols{ .gpa = testing.allocator, .items = &items, .thumb = true };
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("reset+0x4", s.format(0x105, &buf).?);
    try testing.expect(s.format(0x130, &buf) == null);
    try testing.expectEqualStrings("loop+0x10", s.format(0x210, &buf).?);
    try testing.expectEqualStrings("main", s.format(0x301, &buf).?);
    try testing.expect(s.format(0x50, &buf) == null);
}

test "the recent-block ring keeps the last N, oldest first" {
    var r = Recent{};
    for (0..20) |i| Recent.hook(&r, i);
    var out: [Recent.N]u64 = undefined;
    const got = r.items(&out);
    try testing.expectEqual(Recent.N, got.len);
    try testing.expectEqual(4, got[0]);
    try testing.expectEqual(19, got[got.len - 1]);
}

test "a listing line becomes a disas JSON line" {
    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try writeListingLine(&out.writer, "0800359c:  f042 0201  orr r2, r2, #0x1");
    try writeListingLine(&out.writer, "");
    try writeListingLine(&out.writer, "0000000000000004:  00000000   .inst 0x00000000");
    try testing.expectEqualStrings(
        \\{"schema":"ladybug.disas/1","addr":"0x0800359c","bytes":"f042 0201","text":"orr r2, r2, #0x1","label":null}
        \\{"schema":"ladybug.disas/1","addr":"0x00000004","bytes":"00000000","text":".inst 0x00000000","label":null}
        \\
    , out.written());
}

test "Keep keeps the head or the tail" {
    var hb: [4]u8 = undefined;
    var h = Keep.init(testing.allocator, null, .head, 5, &hb);
    defer h.deinit();
    try h.interface.writeAll("hello world");
    try h.interface.flush();
    try testing.expectEqualStrings("hello", h.bytes());
    try testing.expectEqual(6, h.dropped);

    var tb: [4]u8 = undefined;
    var t = Keep.init(testing.allocator, null, .tail, 64, &tb);
    defer t.deinit();
    for (0..10) |_| try t.interface.writeAll("unmapped read 4 bytes\n");
    try t.interface.writeAll("ladybug: cannot load 'x': FileNotFound\n");
    try t.interface.flush();
    try testing.expectEqualStrings("cannot load 'x': FileNotFound", t.lastError().?);
}
