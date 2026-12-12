//! High-level emulation of functions (PLAN.md M28 RH-2, HALucinator-style):
//! a firmware function -- `HAL_UART_Transmit`, `HAL_Delay`, `printf` -- is
//! replaced by a Lua handler that reads its arguments and sets its return
//! value by the target's calling convention, and the call returns to its
//! caller without the body running. The devices the body would have driven
//! need no model.
//!
//! A handler library is a Lua file run in the analysis sandbox (the one
//! `--script` uses, src/analysis/lua_instr.zig) that registers its handlers:
//!
//!     handler("HAL_Delay", function(call)
//!       ms = ms + call:arg(1)
//!     end)
//!     handler("HAL_GetTick", function(call) call:ret(ms) end)
//!
//! Each replaced function is an `insn` hook at its entry (src/analysis/instrument.zig),
//! so a function nobody replaces costs nothing and the rest of the program
//! keeps its optimised blocks. The conventions, at the entry before the
//! first instruction, are `Abi` below; docs/hle.md is the user's reference.
//!
//! Where the replacements come from: a machine file's `"hle"` entries
//! (`Spec`), `emu --hle LIB[:FN,...]`, and MCP's `hle` tool (which adds
//! entries to the session's machine file and reloads it). A replaced call
//! is marked in a binary trace as an `event` of kind 4 and a `log` record.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Stringify = std.json.Stringify;
const lua = @import("../emu/plugins/lua_plugin.zig");
const c = lua.c;
const State = lua.State;
const instrument = @import("../analysis/instrument.zig");
const trace = @import("../emu/trace.zig");
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const build_options = @import("build_options");
const agent_json = @import("../frontend/agent_json.zig");
const loader = @import("../core/loader.zig");
const emu_space = @import("../emu/space.zig");

/// One `"hle"` entry: a library and the functions it replaces (empty: every
/// handler the library has whose function the image has a symbol for). A
/// library is a bare name (`stm32_hal`: plugins/hle/stm32_hal.lua) or a path
/// to a `.lua` file, relative to the machine file; a function is `SYMBOL`,
/// `SYMBOL=HANDLER` or `0xADDR=HANDLER`; `args_json` is the library's
/// global `args`.
pub const Spec = @import("../core/machine_file.zig").HleSpec;

/// Parse `--hle LIB[:FN,FN...]` into a spec (the slices point into `arg`).
pub fn parseCli(a: Allocator, arg: []const u8) !Spec {
    // A Windows-free world: the first ':' after the last '/' splits the
    // library from its function list.
    const slash = std.mem.lastIndexOfScalar(u8, arg, '/') orelse 0;
    const colon = std.mem.indexOfScalarPos(u8, arg, slash, ':') orelse return .{ .library = arg };
    var fns: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, arg[colon + 1 ..], ',');
    while (it.next()) |f| if (f.len > 0) try fns.append(a, f);
    return .{ .library = arg[0..colon], .functions = try fns.toOwnedSlice(a) };
}

/// Where a bare library name is looked for: beside the machine file, the
/// source tree this binary was built from, and an installed copy.
pub fn resolveLibrary(a: Allocator, io: Io, name: []const u8, machine_dir: []const u8) ![]const u8 {
    const is_path = std.mem.indexOfScalar(u8, name, '/') != null or std.mem.endsWith(u8, name, ".lua");
    if (is_path) return if (std.fs.path.isAbsolute(name)) try a.dupe(u8, name) else try std.fs.path.join(a, &.{ machine_dir, name });
    const file = try std.fmt.allocPrint(a, "{s}.lua", .{name});
    var candidates: std.ArrayList([]const u8) = .empty;
    try candidates.append(a, try std.fs.path.join(a, &.{ machine_dir, file }));
    try candidates.append(a, try std.fs.path.join(a, &.{ build_options.src_root, "plugins", "hle", file }));
    if (std.process.executablePathAlloc(io, a)) |exe| {
        const prefix = std.fs.path.dirname(std.fs.path.dirname(exe) orelse ".") orelse ".";
        try candidates.append(a, try std.fs.path.join(a, &.{ prefix, "share", "ladybug", "plugins", "hle", file }));
    } else |_| {}
    for (candidates.items) |p| {
        Io.Dir.cwd().access(io, p, .{}) catch continue;
        return p;
    }
    return error.FileNotFound;
}

// -- calling conventions ------------------------------------------------------------

/// How a call's arguments, result and return work on the core that is
/// running, decided at the function's entry.
pub const Abi = struct {
    kind: Kind,
    /// Xtensa windowed: the caller's window increment (PS.CALLINC), so the
    /// callee's a<n> is the current window's a<4N+n>.
    window: u8 = 0,
    big_endian: bool = false,

    pub const Kind = enum {
        /// AAPCS on the M profile (always Thumb).
        aapcs_m,
        /// AAPCS on the A/R profile: return interworks (lr bit 0 is T).
        aapcs_a,
        a64,
        riscv32,
        riscv64,
        /// Xtensa, a windowed callee (it starts with ENTRY).
        xtensa_windowed,
        xtensa_call0,
        mips_o32,
        sysv64,
        cdecl32,
    };

    pub fn name(self: Abi) []const u8 {
        return switch (self.kind) {
            .aapcs_m, .aapcs_a => "aapcs",
            .a64 => "aapcs64",
            .riscv32, .riscv64 => "riscv",
            .xtensa_windowed => "xtensa-windowed",
            .xtensa_call0 => "xtensa-call0",
            .mips_o32 => "mips-o32",
            .sysv64 => "sysv-x86-64",
            .cdecl32 => "cdecl",
        };
    }

    /// The register arguments, then where the rest are on the stack (the
    /// stack pointer's name and the first stack argument's offset).
    fn regArgs(self: Abi) []const []const u8 {
        return switch (self.kind) {
            .aapcs_m, .aapcs_a => &.{ "r0", "r1", "r2", "r3" },
            .a64 => &.{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" },
            .riscv32, .riscv64 => &.{ "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17" },
            .xtensa_windowed => &.{ "a2", "a3", "a4", "a5", "a6", "a7" },
            .xtensa_call0 => &.{ "a2", "a3", "a4", "a5", "a6", "a7" },
            .mips_o32 => &.{ "r4", "r5", "r6", "r7" },
            .sysv64 => &.{ "r7", "r6", "r2", "r1", "r8", "r9" },
            .cdecl32 => &.{},
        };
    }

    pub fn wordSize(self: Abi) u8 {
        return switch (self.kind) {
            .a64, .riscv64, .sysv64 => 8,
            else => 4,
        };
    }

    /// Register `n` (an `a<n>` on Xtensa is relative to the callee's
    /// window, which has not rotated yet at the entry).
    fn regName(self: Abi, buf: []u8, n: []const u8) []const u8 {
        if (self.kind == .xtensa_windowed and n[0] == 'a') {
            const k = std.fmt.parseInt(u8, n[1..], 10) catch return n;
            return std.fmt.bufPrint(buf, "a{d}", .{k + 4 * @as(u8, self.window)}) catch n;
        }
        return n;
    }

    fn stack(self: Abi) struct { sp: []const u8, first: u64 } {
        return switch (self.kind) {
            .aapcs_m, .aapcs_a => .{ .sp = "r13", .first = 0 },
            .a64 => .{ .sp = "sp", .first = 0 },
            .riscv32, .riscv64 => .{ .sp = "x2", .first = 0 },
            // A windowed callee's stack arguments are above the caller's
            // sp (its a1), which at the entry is still a1.
            .xtensa_windowed, .xtensa_call0 => .{ .sp = "a1", .first = 0 },
            .mips_o32 => .{ .sp = "r29", .first = 16 },
            // Above the return address.
            .sysv64 => .{ .sp = "r4", .first = 8 },
            .cdecl32 => .{ .sp = "r4", .first = 4 },
        };
    }

    /// Argument `i` (1-based) as a machine word.
    pub fn arg(self: Abi, cx: anytype, i: usize) ?u64 {
        if (i == 0) return null;
        const regs = self.regArgs();
        if (i <= regs.len) {
            var b: [8]u8 = undefined;
            return cx.reg(self.regName(&b, regs[i - 1]));
        }
        const st = self.stack();
        const sp = cx.reg(st.sp) orelse return null;
        const ws = self.wordSize();
        const at = sp + st.first + (i - 1 - regs.len) * ws;
        return self.load(cx, at, ws);
    }

    pub fn load(self: Abi, cx: anytype, at: u64, size: u8) ?u64 {
        var buf: [8]u8 = undefined;
        if (!cx.read(at, buf[0..size])) return null;
        return if (self.big_endian) std.mem.readVarInt(u64, buf[0..size], .big) else std.mem.readVarInt(u64, buf[0..size], .little);
    }

    fn retReg(self: Abi) []const u8 {
        return switch (self.kind) {
            .aapcs_m, .aapcs_a => "r0",
            .a64 => "x0",
            .riscv32, .riscv64 => "x10",
            .xtensa_windowed, .xtensa_call0 => "a2",
            .mips_o32 => "r2",
            .sysv64, .cdecl32 => "r0",
        };
    }

    pub fn setRet(self: Abi, cx: anytype, v: u64) bool {
        var b: [8]u8 = undefined;
        const word = if (self.wordSize() == 4) v & 0xffff_ffff else v;
        return cx.setReg(self.regName(&b, self.retReg()), word);
    }

    /// A 64-bit result: on a 32-bit target, its high word in the second
    /// result register (r1, a1/x11, v1, a3, edx).
    pub fn setRet64(self: Abi, cx: anytype, v: u64) bool {
        if (!self.setRet(cx, v)) return false;
        if (self.wordSize() == 8) return true;
        const hi: []const u8 = switch (self.kind) {
            .aapcs_m, .aapcs_a => "r1",
            .riscv32 => "x11",
            .mips_o32 => "r3",
            .xtensa_windowed, .xtensa_call0 => "a3",
            .cdecl32 => "r2",
            else => return true,
        };
        var b: [8]u8 = undefined;
        return cx.setReg(self.regName(&b, hi), v >> 32);
    }

    /// Where the call returns to: null when it cannot be returned from here
    /// (an M-profile lr that is EXC_RETURN, an unreadable stack).
    pub fn returnAddress(self: Abi, cx: anytype, pc: u64) ?u64 {
        return switch (self.kind) {
            .aapcs_m => blk: {
                const lr = cx.reg("r14") orelse break :blk null;
                if (lr >= 0xf000_0000) break :blk null;
                break :blk lr & ~@as(u64, 1);
            },
            .aapcs_a => (cx.reg("r14") orelse return null) & ~@as(u64, 1),
            .a64 => cx.reg("x30"),
            .riscv32, .riscv64 => cx.reg("x1"),
            .mips_o32 => cx.reg("r31"),
            .xtensa_call0 => cx.reg("a0"),
            .xtensa_windowed => blk: {
                var b: [8]u8 = undefined;
                const ra = cx.reg(self.regName(&b, "a0")) orelse break :blk null;
                break :blk (ra & 0x3fff_ffff) | (pc & 0xc000_0000);
            },
            .sysv64 => self.load(cx, cx.reg("r4") orelse return null, 8),
            .cdecl32 => self.load(cx, (cx.reg("r4") orelse return null) & 0xffff_ffff, 4),
        };
    }

    /// Return to the caller: the pc, and what the return instruction would
    /// have changed besides (the T bit, the popped stack).
    pub fn doReturn(self: Abi, cx: anytype, ra: u64) void {
        switch (self.kind) {
            .aapcs_a => {
                // BX lr: bit 0 is the instruction set to return to.
                const lr = cx.reg("r14") orelse 0;
                const ctl = cx.reg("ctl") orelse 0;
                _ = cx.setReg("ctl", (ctl & ~@as(u64, 0x20)) | ((lr & 1) << 5));
            },
            .sysv64 => _ = cx.setReg("r4", (cx.reg("r4") orelse 0) +% 8),
            .cdecl32 => _ = cx.setReg("r4", ((cx.reg("r4") orelse 0) +% 4) & 0xffff_ffff),
            else => {},
        }
        cx.setPc(ra);
    }

    /// The convention for the core `arch` (a trace arch name) at a
    /// function entry, given the first byte of the function and the regs.
    pub fn detect(arch: []const u8, desc_arch: []const u8, first_byte: ?u8, cx: anytype) ?Abi {
        if (std.mem.eql(u8, arch, "arm-m")) return .{ .kind = .aapcs_m };
        if (std.mem.eql(u8, arch, "arm-a")) return .{ .kind = .aapcs_a };
        if (std.mem.eql(u8, arch, "arm-a64")) return .{ .kind = .a64 };
        if (std.mem.eql(u8, arch, "riscv32")) return .{ .kind = .riscv32 };
        if (std.mem.eql(u8, arch, "riscv64")) return .{ .kind = .riscv64 };
        if (std.mem.eql(u8, arch, "mips32")) return .{ .kind = .mips_o32, .big_endian = !std.mem.endsWith(u8, desc_arch, "el") };
        if (std.mem.startsWith(u8, arch, "xtensa")) {
            // ENTRY is RRI12 op0=6, n=3, m=0: its first byte is 0x36.
            if (first_byte) |b| if (b == 0x36) {
                const ps = cx.reg("sr230") orelse 0;
                return .{ .kind = .xtensa_windowed, .window = @intCast((ps >> 16) & 3) };
            };
            return .{ .kind = .xtensa_call0 };
        }
        if (std.mem.eql(u8, arch, "x86")) {
            const efer = cx.reg("efer") orelse 0;
            return .{ .kind = if (efer & (1 << 10) != 0) .sysv64 else .cdecl32 };
        }
        return null;
    }
};

// -- the replacements ---------------------------------------------------------------

pub const Error = error{ SetupFailed, ReadFailed } || Allocator.Error || Io.Writer.Error;

const Lib = struct {
    hle: *Hle,
    s: *lua.Script,
    path: []const u8,
    /// The library's name: its file's stem.
    name: []const u8,
    args_json: []const u8,
    /// `handler(name, fn)` registrations, in order.
    handlers: std.ArrayList(Handler) = .empty,
    call_ref: c_int = c.LUA_NOREF,
    /// The spec's `symbols` ELF, when it has one.
    syms: ?loader.Image = null,

    const Handler = struct { name: []const u8, ref: c_int };

    /// A function's address: from the spec's ELF, else the image's.
    fn symbol(self: *const Lib, n: []const u8) ?u64 {
        if (self.syms) |im| return im.symbolAddr(n);
        return self.hle.s.symbol(n);
    }

    fn find(self: *const Lib, n: []const u8) ?c_int {
        for (self.handlers.items) |h| if (std.mem.eql(u8, h.name, n)) return h.ref;
        return null;
    }
};

pub const Func = struct {
    /// The symbol (or the address, as written) and its handler.
    name: []const u8,
    handler: []const u8,
    addr: u64,
    lib: *Lib,
    ref: c_int,
    calls: u64 = 0,
    /// Calls the handler passed on (returned false): the body ran.
    passed: u64 = 0,
};

pub const Hle = struct {
    gpa: Allocator,
    arena: std.heap.ArenaAllocator,
    io: Io,
    s: *Session,
    core: *instrument.Core,
    err: *Io.Writer,
    /// The machine's console sink (`call:console`).
    console: ?*Io.Writer = null,
    libs: std.ArrayList(*Lib) = .empty,
    funcs: std.ArrayList(Func) = .empty,
    pcs: std.ArrayList(u64) = .empty,
    installed: bool = false,
    failed: bool = false,

    // The call in progress, for the `call` methods.
    live: ?instrument.Ctx = null,
    live_func: ?*Func = null,
    live_abi: Abi = .{ .kind = .aapcs_m },
    live_ret: ?u64 = null,
    live_ret64: bool = false,
    /// `call:jump(addr)`: where the handler leaves to instead of the
    /// caller.
    live_jump: ?u64 = null,

    pub fn create(gpa: Allocator, io: Io, s: *Session, core: *instrument.Core, err: *Io.Writer) Allocator.Error!*Hle {
        const self = try gpa.create(Hle);
        self.* = .{ .gpa = gpa, .arena = .init(gpa), .io = io, .s = s, .core = core, .err = err };
        return self;
    }

    pub fn destroy(self: *Hle) void {
        if (self.installed) _ = self.core.remove(self) catch false;
        for (self.libs.items) |l| {
            l.handlers.deinit(self.gpa);
            if (l.syms) |*im| im.deinit();
            l.s.destroy();
            self.gpa.destroy(l);
        }
        self.libs.deinit(self.gpa);
        self.funcs.deinit(self.gpa);
        self.pcs.deinit(self.gpa);
        self.arena.deinit();
        self.gpa.destroy(self);
    }

    fn fail(self: *Hle, comptime fmt: []const u8, args: anytype) Error {
        try self.err.print("ladybug: hle: " ++ fmt ++ "\n", args);
        return Error.SetupFailed;
    }

    /// Load `spec`'s library and resolve its functions. `machine_dir` is
    /// what a relative library path is relative to.
    pub fn add(self: *Hle, spec: Spec, machine_dir: []const u8) Error!void {
        const a = self.arena.allocator();
        const path = resolveLibrary(a, self.io, spec.library, machine_dir) catch
            return self.fail("no handler library '{s}' (looked beside the machine file and in plugins/hle/)", .{spec.library});
        const lib = try self.gpa.create(Lib);
        lib.* = .{ .hle = self, .s = undefined, .path = path, .name = std.fs.path.stem(path), .args_json = try a.dupe(u8, spec.args_json) };
        var diag = lua.Diagnostic{};
        lib.s = lua.Script.loadAnalysis(self.gpa, self.io, path, self.err, .{}, &diag, .{ .ctx = lib, .func = installApi }) catch {
            self.gpa.destroy(lib);
            return self.fail("{s}: {s}", .{ path, diag.text() });
        };
        try self.libs.append(self.gpa, lib);
        if (spec.symbols) |sp| {
            const p = if (std.fs.path.isAbsolute(sp)) sp else try std.fs.path.join(a, &.{ machine_dir, sp });
            lib.syms = loader.loadFileWith(self.gpa, self.io, p, .{}) catch |e|
                return self.fail("{s}: cannot read the symbols ELF '{s}': {t}", .{ lib.name, p, e });
        }

        if (spec.functions.len == 0) {
            // Every handler whose function the image has.
            var any = false;
            for (lib.handlers.items) |h| if (lib.symbol(h.name)) |addr| {
                try self.addFunc(.{ .name = h.name, .handler = h.name, .addr = addr, .lib = lib, .ref = h.ref });
                any = true;
            };
            if (!any) try self.err.print("ladybug: hle: {s}: the image has none of its {d} functions\n", .{ lib.name, lib.handlers.items.len });
            return;
        }
        for (spec.functions) |f| {
            const eq = std.mem.indexOfScalar(u8, f, '=');
            const target = if (eq) |k| f[0..k] else f;
            const hname = if (eq) |k| f[k + 1 ..] else f;
            const ref = lib.find(hname) orelse
                return self.fail("{s} has no handler '{s}' (it has: {s})", .{ lib.name, hname, try self.handlerNames(lib) });
            const addr = if (std.mem.startsWith(u8, target, "0x"))
                std.fmt.parseInt(u64, target[2..], 16) catch return self.fail("'{s}': not an address", .{target})
            else
                lib.symbol(target) orelse return self.fail("'{s}': no such symbol in the image (give 0xADDR={s} for a stripped one)", .{ target, hname });
            try self.addFunc(.{ .name = try a.dupe(u8, target), .handler = try a.dupe(u8, hname), .addr = addr, .lib = lib, .ref = ref });
        }
    }

    fn handlerNames(self: *Hle, lib: *const Lib) ![]const u8 {
        var out: Io.Writer.Allocating = .init(self.arena.allocator());
        for (lib.handlers.items, 0..) |h, i| {
            if (i > 0) try out.writer.writeAll(", ");
            try out.writer.writeAll(h.name);
        }
        return out.written();
    }

    fn addFunc(self: *Hle, f: Func) Error!void {
        var fx = f;
        // The Thumb bit (and MIPS16's) is the instruction set, not the address.
        if (std.mem.startsWith(u8, self.s.traceArch().arch, "arm") or std.mem.eql(u8, self.s.traceArch().arch, "mips32")) fx.addr &= ~@as(u64, 1);
        for (self.funcs.items) |*g| if (g.addr == fx.addr) {
            // A later entry for the same function replaces the earlier.
            g.* = fx;
            return;
        };
        if (self.s.sys.space.resolve(fx.addr) == null)
            try self.err.print("ladybug: hle: {s} at 0x{x}: nothing is mapped there, so it can never be called\n", .{ fx.name, fx.addr });
        try self.funcs.append(self.gpa, fx);
        try self.pcs.append(self.gpa, fx.addr);
    }

    /// Attach the hook. Again after `add`s: the core is told the new pcs.
    pub fn install(self: *Hle) Allocator.Error!void {
        if (self.installed) _ = try self.core.remove(self);
        try self.core.add(.{ .name = "hle", .ctx = self, .pcs = self.pcs.items, .on_insn = onInsn });
        self.installed = true;
    }

    pub fn count(self: *const Hle) usize {
        return self.funcs.items.len;
    }

    fn onInsn(ctx: ?*anyopaque, cx: instrument.Ctx, pc: u64) void {
        const self: *Hle = @ptrCast(@alignCast(ctx.?));
        if (self.failed) return;
        for (self.funcs.items) |*f| if (f.addr == pc) {
            self.call(f, cx, pc);
            return;
        };
    }

    fn call(self: *Hle, f: *Func, cx: instrument.Ctx, pc: u64) void {
        var first: [1]u8 = undefined;
        const fb: ?u8 = if (cx.read(pc, &first)) first[0] else null;
        const abi = Abi.detect(self.s.traceArch().arch, self.s.desc.arch, fb, cx) orelse {
            self.failWith(f, "no calling convention for this architecture", .{});
            return;
        };
        const ra = abi.returnAddress(cx, pc) orelse {
            self.failWith(f, "cannot return from here (lr is not a return address: called from an exception entry?)", .{});
            return;
        };
        const lib = f.lib;
        // The arguments as called, for the trace's log line (the result may
        // overwrite the first).
        var args0: [4]u64 = @splat(0);
        if (self.s.trace_rec != null) for (&args0, 1..) |*v, i| {
            v.* = abi.arg(cx, i) orelse 0;
        };
        const L = lib.s.L;
        self.live = cx;
        self.live_func = f;
        self.live_abi = abi;
        self.live_ret = null;
        self.live_ret64 = false;
        self.live_jump = null;
        defer {
            self.live = null;
            self.live_func = null;
        }
        const top = c.lua_gettop(L);
        defer c.lua_settop(L, top);
        lua.getRef(L, f.ref);
        lua.getRef(L, lib.call_ref);
        _ = c.lua_pushlstring(L, f.name.ptr, f.name.len);
        c.lua_setfield(L, -2, "name");
        c.lua_pushinteger(L, @bitCast(pc));
        c.lua_setfield(L, -2, "pc");
        c.lua_pushinteger(L, @bitCast(ra));
        c.lua_setfield(L, -2, "ra");
        c.lua_pushinteger(L, abi.wordSize());
        c.lua_setfield(L, -2, "word");
        _ = c.lua_pushlstring(L, abi.name().ptr, abi.name().len);
        c.lua_setfield(L, -2, "abi");
        lib.s.arm();
        if (lua.pcall(L, 1, 1, 0) != c.LUA_OK) {
            const msg = lua.toSlice(L, -1) orelse "a Lua error with no message";
            self.failWith(f, "{s}", .{msg});
            return;
        }
        f.calls += 1;
        // `false`: let the body run after all.
        if (c.lua_type(L, -1) == c.LUA_TBOOLEAN and c.lua_toboolean(L, -1) == 0) {
            f.passed += 1;
            return;
        }
        // A number returned is the result, as call:ret(v).
        if (c.lua_isinteger(L, -1) != 0) self.live_ret = @bitCast(c.lua_tointegerx(L, -1, null));
        if (self.live_ret) |v| _ = if (self.live_ret64) abi.setRet64(cx, v) else abi.setRet(cx, v);
        // `call:jump`: the registers are the handler's (the arguments and
        // the link register of the call it makes), and nothing returns.
        const to = self.live_jump orelse ra;
        if (self.live_jump) |t| cx.setPc(t) else abi.doReturn(cx, ra);
        if (self.s.trace_rec) |rec| {
            const idx: u32 = @intCast((@intFromPtr(f) - @intFromPtr(self.funcs.items.ptr)) / @sizeOf(Func));
            rec.event(.{ .kind = .hle, .number = idx, .from = pc, .to = to });
            var line: [256]u8 = undefined;
            var w = Io.Writer.fixed(&line);
            w.print("hle: {s}(", .{f.name}) catch {};
            for (1..5) |i| {
                if (i > 1) w.writeAll(", ") catch {};
                w.print("0x{x}", .{args0[i - 1]}) catch {};
            }
            if (self.live_ret) |v| w.print(") -> 0x{x}\n", .{v}) catch {} else w.writeAll(")\n") catch {};
            rec.log(w.buffered());
        }
    }

    fn failWith(self: *Hle, f: *const Func, comptime fmt: []const u8, args: anytype) void {
        var buf: [400]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, fmt, args) catch "error";
        self.err.print("ladybug: hle {s} ({s}): {s}\n", .{ f.name, f.lib.name, msg }) catch {};
        self.err.flush() catch {};
        self.failed = true;
        // As a failing analysis script: the run ends as a plugin error.
        self.s.sys.failure.set("hle {s} ({s}): {s}", .{ f.name, f.lib.name, msg });
    }

    /// The `"hle"` field of `emu --json` / `lb_stop_json`.
    pub fn part(self: *const Hle) agent_json.EmuFields.Part {
        return .{ .ctx = self, .write = struct {
            fn w(ctx: *const anyopaque, jw: *Stringify) anyerror!void {
                const h: *const Hle = @ptrCast(@alignCast(ctx));
                try h.writeJson(jw);
            }
        }.w };
    }

    /// Load every spec of a machine file, then `extra` (`--hle`), and
    /// attach: null when there are none.
    pub fn fromMachine(gpa: Allocator, io: Io, s: *Session, core: *instrument.Core, machine_path: []const u8, extra: []const []const u8, console: ?*Io.Writer, err: *Io.Writer) Error!?*Hle {
        if (s.desc.hle.len == 0 and extra.len == 0) return null;
        const self = try create(gpa, io, s, core, err);
        self.console = console;
        errdefer self.destroy();
        const dir = std.fs.path.dirname(machine_path) orelse ".";
        for (s.desc.hle) |spec| try self.add(spec, dir);
        for (extra) |arg| try self.add(try parseCli(self.arena.allocator(), arg), "."); // relative to the cwd, as a command line's paths are
        try self.install();
        return self;
    }

    /// `"hle": [...]` in `emu --json`: each replaced function and its calls.
    pub fn writeJson(self: *const Hle, jw: *Stringify) !void {
        try jw.beginArray();
        for (self.funcs.items) |f| {
            try jw.beginObject();
            try jw.objectField("function");
            try jw.write(f.name);
            try jw.objectField("address");
            try agent_json.hex(jw, f.addr);
            try jw.objectField("library");
            try jw.write(f.lib.name);
            try jw.objectField("handler");
            try jw.write(f.handler);
            try jw.objectField("calls");
            try jw.write(f.calls - f.passed);
            if (f.passed > 0) {
                try jw.objectField("passed");
                try jw.write(f.passed);
            }
            try jw.endObject();
        }
        try jw.endArray();
    }

    // -- the Lua side ------------------------------------------------------------

    fn installApi(ctx: *anyopaque, L: *State) void {
        const lib: *Lib = @ptrCast(@alignCast(ctx));
        c.lua_pushlightuserdata(L, lib);
        c.lua_pushcclosure(L, apiHandler, 1);
        c.lua_setglobal(L, "handler");
        if (!lua.pushJsonArgs(L, lib.args_json)) c.lua_createtable(L, 0, 0);
        c.lua_setglobal(L, "args");
        // `call`: one table per library, its methods closures over it.
        c.lua_createtable(L, 0, 25);
        const methods = [_]struct { [*:0]const u8, c.lua_CFunction }{
            .{ "arg", apiArg },
            .{ "ret", apiRet },
            .{ "ret64", apiRet64 },
            .{ "read", apiRead },
            .{ "write", apiWrite },
            .{ "u8", apiU8 },
            .{ "u16", apiU16 },
            .{ "u32", apiU32 },
            .{ "set_u32", apiSetU32 },
            .{ "cstring", apiCstring },
            .{ "console", apiConsole },
            .{ "console_read", apiConsoleRead },
            .{ "icount", apiIcount },
            .{ "symbol", apiSymbol },
            .{ "log", apiLog },
            .{ "stop", apiStop },
            .{ "reg", apiReg },
            .{ "set_reg", apiSetReg },
            .{ "jump", apiJump },
            .{ "io_read", apiIoRead },
            .{ "io_write", apiIoWrite },
            .{ "handled", apiHandled },
        };
        for (methods) |m| {
            c.lua_pushlightuserdata(L, lib);
            c.lua_pushcclosure(L, m[1], 1);
            c.lua_setfield(L, -2, m[0]);
        }
        lib.call_ref = c.luaL_ref(L, lua.REGISTRY);
    }

    fn libOf(L: ?*State) *Lib {
        return @ptrCast(@alignCast(c.lua_touserdata(L.?, c.lua_upvalueindex(1)).?));
    }

    fn liveOf(L: *State) ?struct { h: *Hle, cx: instrument.Ctx } {
        const lib = libOf(L);
        const cx = lib.hle.live orelse {
            _ = c.luaL_error(L, "call: only inside a handler");
            return null;
        };
        return .{ .h = lib.hle, .cx = cx };
    }

    fn raise(L: *State, comptime fmt: []const u8, args: anytype) c_int {
        var msg: [160]u8 = undefined;
        const text = std.fmt.bufPrintZ(&msg, fmt, args) catch "hle error";
        return c.luaL_error(L, "%s", text.ptr);
    }

    fn apiHandler(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lib = libOf(L);
        const n = lua.toSlice(L, 1) orelse return c.luaL_error(L, "handler(name, function)");
        c.luaL_checktype(L, 2, c.LUA_TFUNCTION);
        const name = lib.hle.arena.allocator().dupe(u8, n) catch return 0;
        const ref = c.luaL_ref(L, lua.REGISTRY);
        lib.handlers.append(lib.hle.gpa, .{ .name = name, .ref = ref }) catch {};
        return 0;
    }

    fn apiArg(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const i = c.luaL_checkinteger(L, 2);
        if (i < 1) return raise(L, "call:arg({d}): arguments count from 1", .{i});
        const v = lv.h.live_abi.arg(lv.cx, @intCast(i)) orelse return raise(L, "call:arg({d}): the stack is not readable", .{i});
        c.lua_pushinteger(L, @bitCast(v));
        return 1;
    }

    fn apiRet64(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        lv.h.live_ret = @bitCast(c.luaL_checkinteger(L, 2));
        lv.h.live_ret64 = true;
        return 0;
    }

    fn apiRet(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        lv.h.live_ret = @bitCast(c.luaL_checkinteger(L, 2));
        return 0;
    }

    fn apiRead(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const n: u64 = @bitCast(c.luaL_checkinteger(L, 3));
        if (n == 0) {
            _ = c.lua_pushlstring(L, "", 0);
            return 1;
        }
        if (n > (1 << 20)) return raise(L, "call:read: at most 1 MiB, not {d}", .{n});
        const buf = c.lua_newuserdatauv(L, @intCast(n), 0) orelse return 0;
        const bytes: []u8 = @as([*]u8, @ptrCast(buf))[0..@intCast(n)];
        if (!lv.cx.read(addr, bytes)) return raise(L, "call:read: 0x{x} is not memory", .{addr});
        _ = c.lua_pushlstring(L, bytes.ptr, bytes.len);
        return 1;
    }

    fn apiWrite(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const data = lua.toSlice(L, 3) orelse return c.luaL_error(L, "call:write(addr, string)");
        if (!lv.cx.write(addr, data)) return raise(L, "call:write: 0x{x} is not writable memory", .{addr});
        return 0;
    }

    fn loadN(L: *State, size: u8) c_int {
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const v = lv.h.live_abi.load(lv.cx, addr, size) orelse return raise(L, "call: 0x{x} is not memory", .{addr});
        c.lua_pushinteger(L, @bitCast(v));
        return 1;
    }

    fn apiU8(L0: ?*State) callconv(.c) c_int {
        return loadN(L0.?, 1);
    }
    fn apiU16(L0: ?*State) callconv(.c) c_int {
        return loadN(L0.?, 2);
    }
    fn apiU32(L0: ?*State) callconv(.c) c_int {
        return loadN(L0.?, 4);
    }

    fn apiSetU32(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const v: u32 = @truncate(@as(u64, @bitCast(c.luaL_checkinteger(L, 3))));
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, if (lv.h.live_abi.big_endian) .big else .little);
        if (!lv.cx.write(addr, &b)) return raise(L, "call:set_u32: 0x{x} is not writable memory", .{addr});
        return 0;
    }

    fn apiCstring(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const max: u64 = if (c.lua_isinteger(L, 3) != 0) @bitCast(c.lua_tointegerx(L, 3, null)) else 4096;
        var buf: [4096]u8 = undefined;
        var n: usize = 0;
        while (n < @min(max, buf.len)) : (n += 1) {
            if (!lv.cx.read(addr + n, buf[n..][0..1])) {
                if (n == 0) return raise(L, "call:cstring: 0x{x} is not memory", .{addr});
                break;
            }
            if (buf[n] == 0) break;
        }
        _ = c.lua_pushlstring(L, &buf, n);
        return 1;
    }

    fn apiConsoleRead(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const stream = &lv.h.s.sys.space.console_in;
        const b = if (stream.timeline) |t| t.read(stream, lv.cx.retired()) else stream.nextByteSoft();
        if (b) |x| c.lua_pushinteger(L, x) else c.lua_pushnil(L);
        return 1;
    }

    fn apiConsole(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const data = lua.toSlice(L, 2) orelse return c.luaL_error(L, "call:console(string)");
        if (lv.h.console) |w| {
            w.writeAll(data) catch {};
            w.flush() catch {};
        }
        return 0;
    }

    fn apiIcount(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        c.lua_pushinteger(L, @bitCast(lv.cx.retired()));
        return 1;
    }

    fn apiSymbol(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lib = libOf(L);
        const n = lua.toSlice(L, 2) orelse return c.luaL_error(L, "call:symbol(name)");
        if (lib.symbol(n)) |a| c.lua_pushinteger(L, @bitCast(a)) else c.lua_pushnil(L);
        return 1;
    }

    fn apiLog(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lib = libOf(L);
        const t = c.luaL_tolstring(L, 2, null);
        lib.hle.err.print("hle: {s}: {s}\n", .{ lib.name, std.mem.span(t) }) catch {};
        return 0;
    }

    fn apiStop(L0: ?*State) callconv(.c) c_int {
        const lib = libOf(L0.?);
        lib.hle.core.stop_asked = true;
        return 0;
    }

    fn apiReg(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const n = lua.toSlice(L, 2) orelse return c.luaL_error(L, "call:reg(name)");
        if (lv.cx.reg(n)) |v| c.lua_pushinteger(L, @bitCast(v)) else c.lua_pushnil(L);
        return 1;
    }

    fn apiSetReg(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const n = lua.toSlice(L, 2) orelse return c.luaL_error(L, "call:set_reg(name, value)");
        if (!lv.cx.setReg(n, @bitCast(c.luaL_checkinteger(L, 3)))) return raise(L, "call:set_reg: no register '{s}'", .{n});
        return 0;
    }

    /// `call:jump(addr)`: when the handler returns, the guest goes on at
    /// `addr` and not at the caller -- with the registers as the handler
    /// left them (`call:set_reg`), so with the arguments and the link
    /// register set this is a call into the guest (docs/hle.md, "Calling
    /// the guest"). `call:ret` is still applied first, if it was called.
    fn apiJump(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        lv.h.live_jump = @bitCast(c.luaL_checkinteger(L, 2));
        return 0;
    }

    fn ioSize(L: *State, what: []const u8) ?u8 {
        const size = c.luaL_checkinteger(L, 3);
        if (size != 1 and size != 2 and size != 4 and size != 8) {
            _ = raise(L, "call:{s}: a size of 1, 2, 4 or 8, not {d}", .{ what, size });
            return null;
        }
        return @intCast(size);
    }

    /// `call:io_read(addr, size)`: a load as the guest's own would be at
    /// this instruction, devices included (a device's `read` runs: unlike
    /// `call:read`, this has the access's side effects).
    fn apiIoRead(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const size = ioSize(L, "io_read") orelse return 0;
        const endian: std.builtin.Endian = if (lv.h.live_abi.big_endian) .big else .little;
        // The access is this instruction's: the MMIO log and report, an
        // access hook and a watchpoint see it from the replaced function's
        // entry, not from address 0.
        const v = lv.h.s.sys.space.access(.read, addr, size, 0, .{ .endian = endian, .pc = lv.cx.pc }) catch |e| return raise(L, "call:io_read: 0x{x}: {t}", .{ addr, e });
        c.lua_pushinteger(L, @bitCast(v));
        return 1;
    }

    /// `call:io_write(addr, size, value)`: a store as the guest's own.
    fn apiIoWrite(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const lv = liveOf(L) orelse return 0;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        const size = ioSize(L, "io_write") orelse return 0;
        const v: u64 = @bitCast(c.luaL_checkinteger(L, 4));
        const endian: std.builtin.Endian = if (lv.h.live_abi.big_endian) .big else .little;
        _ = lv.h.s.sys.space.access(.write, addr, size, v & emu_space.sizeMask(size), .{ .endian = endian, .pc = lv.cx.pc }) catch |e| return raise(L, "call:io_write: 0x{x}: {t}", .{ addr, e });
        return 0;
    }

    /// `call:handled(addr)`: is a handler installed at `addr` (any
    /// library's)? For a library whose handlers hand one another to the
    /// guest by address -- a task's body, an interrupt's handler -- and
    /// must not find the function it replaced there instead.
    fn apiHandled(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const h = libOf(L).hle;
        var addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        // As addFunc: the Thumb bit (and MIPS16's) is not the address.
        if (std.mem.startsWith(u8, h.s.traceArch().arch, "arm") or std.mem.eql(u8, h.s.traceArch().arch, "mips32")) addr &= ~@as(u64, 1);
        var found = false;
        for (h.funcs.items) |f| {
            if (f.addr == addr) found = true;
        }
        c.lua_pushboolean(L, @intFromBool(found));
        return 1;
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

/// A register file and memory standing in for `instrument.Ctx`.
const FakeCx = struct {
    regs: std.StringHashMapUnmanaged(u64) = .empty,
    mem: [256]u8 = @splat(0),
    base: u64 = 0x1000,
    pc_set: ?u64 = null,

    fn reg(self: *FakeCx, n: []const u8) ?u64 {
        return self.regs.get(n);
    }
    fn setReg(self: *FakeCx, n: []const u8, v: u64) bool {
        self.regs.put(testing.allocator, n, v) catch return false;
        return true;
    }
    fn read(self: *FakeCx, addr: u64, buf: []u8) bool {
        if (addr < self.base or addr + buf.len > self.base + self.mem.len) return false;
        @memcpy(buf, self.mem[@intCast(addr - self.base)..][0..buf.len]);
        return true;
    }
    fn setPc(self: *FakeCx, v: u64) void {
        self.pc_set = v;
    }
    fn deinit(self: *FakeCx) void {
        self.regs.deinit(testing.allocator);
    }
};

test "--hle's spec: a library and its functions" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const s = try parseCli(arena.allocator(), "stm32_hal:HAL_Delay,HAL_GetTick,0x08001234=putc");
    try testing.expectEqualStrings("stm32_hal", s.library);
    try testing.expectEqual(3, s.functions.len);
    try testing.expectEqualStrings("0x08001234=putc", s.functions[2]);
    const p = try parseCli(arena.allocator(), "../hle/my.lua");
    try testing.expectEqualStrings("../hle/my.lua", p.library);
    try testing.expectEqual(0, p.functions.len);
}

test "AAPCS: r0-r3, the stack, r0, lr (Thumb interworking on the A profile)" {
    var cx = FakeCx{};
    defer cx.deinit();
    for ([_][]const u8{ "r0", "r1", "r2", "r3" }, 0..) |r, i| _ = cx.setReg(r, 10 + i);
    _ = cx.setReg("r13", 0x1010);
    std.mem.writeInt(u32, cx.mem[0x10..0x14], 0xaaaa, .little);
    std.mem.writeInt(u32, cx.mem[0x14..0x18], 0xbbbb, .little);
    _ = cx.setReg("r14", 0x0800_1235);
    const m = Abi{ .kind = .aapcs_m };
    try testing.expectEqual(11, m.arg(&cx, 2).?);
    try testing.expectEqual(0xaaaa, m.arg(&cx, 5).?);
    try testing.expectEqual(0xbbbb, m.arg(&cx, 6).?);
    try testing.expectEqual(0x0800_1234, m.returnAddress(&cx, 0x0800_2000).?);
    _ = cx.setReg("r14", 0xffff_fff9);
    try testing.expect(m.returnAddress(&cx, 0) == null); // EXC_RETURN
    // A profile: returning to Thumb code sets T.
    const a = Abi{ .kind = .aapcs_a };
    _ = cx.setReg("r14", 0x8001);
    _ = cx.setReg("ctl", 0x13);
    a.doReturn(&cx, a.returnAddress(&cx, 0).?);
    try testing.expectEqual(0x8000, cx.pc_set.?);
    try testing.expectEqual(0x33, cx.reg("ctl").?);
    _ = cx.setReg("r14", 0x9000);
    a.doReturn(&cx, a.returnAddress(&cx, 0).?);
    try testing.expectEqual(0x13, cx.reg("ctl").?);
    try testing.expect(m.setRet(&cx, 0x1_0000_0005));
    try testing.expectEqual(5, cx.reg("r0").?);
}

test "RISC-V, MIPS o32 (big-endian stack), SysV x86-64 and cdecl" {
    var cx = FakeCx{};
    defer cx.deinit();
    _ = cx.setReg("x10", 1);
    _ = cx.setReg("x17", 8);
    _ = cx.setReg("x2", 0x1000);
    std.mem.writeInt(u32, cx.mem[0..4], 9, .little);
    _ = cx.setReg("x1", 0x4000_0100);
    const rv = Abi{ .kind = .riscv32 };
    try testing.expectEqual(8, rv.arg(&cx, 8).?);
    try testing.expectEqual(9, rv.arg(&cx, 9).?);
    try testing.expectEqual(0x4000_0100, rv.returnAddress(&cx, 0).?);
    _ = rv.setRet(&cx, 77);
    try testing.expectEqual(77, cx.reg("x10").?);

    const mips = Abi{ .kind = .mips_o32, .big_endian = true };
    _ = cx.setReg("r29", 0x1020);
    std.mem.writeInt(u32, cx.mem[0x30..0x34], 0x11223344, .big);
    _ = cx.setReg("r7", 4);
    try testing.expectEqual(4, mips.arg(&cx, 4).?);
    try testing.expectEqual(0x11223344, mips.arg(&cx, 5).?); // sp+16
    _ = cx.setReg("r31", 0x8000_0400);
    try testing.expectEqual(0x8000_0400, mips.returnAddress(&cx, 0).?);
    _ = mips.setRet(&cx, 3);
    try testing.expectEqual(3, cx.reg("r2").?);

    const x = Abi{ .kind = .sysv64 };
    _ = cx.setReg("r7", 0x70); // rdi
    _ = cx.setReg("r9", 0x99);
    _ = cx.setReg("r4", 0x1040);
    std.mem.writeInt(u64, cx.mem[0x40..0x48], 0x40_1000, .little); // return address
    std.mem.writeInt(u64, cx.mem[0x48..0x50], 0x777, .little); // 7th argument
    try testing.expectEqual(0x70, x.arg(&cx, 1).?);
    try testing.expectEqual(0x99, x.arg(&cx, 6).?);
    try testing.expectEqual(0x777, x.arg(&cx, 7).?);
    const ra = x.returnAddress(&cx, 0).?;
    try testing.expectEqual(0x40_1000, ra);
    x.doReturn(&cx, ra);
    try testing.expectEqual(0x1048, cx.reg("r4").?);
    try testing.expectEqual(0x40_1000, cx.pc_set.?);

    const ia32 = Abi{ .kind = .cdecl32 };
    _ = cx.setReg("r4", 0x1080);
    std.mem.writeInt(u32, cx.mem[0x80..0x84], 0x8048000, .little);
    std.mem.writeInt(u32, cx.mem[0x84..0x88], 42, .little);
    try testing.expectEqual(42, ia32.arg(&cx, 1).?);
    try testing.expectEqual(0x8048000, ia32.returnAddress(&cx, 0).?);
    ia32.doReturn(&cx, 0x8048000);
    try testing.expectEqual(0x1084, cx.reg("r4").?);
}

test "Xtensa: windowed (before ENTRY, through PS.CALLINC) and call0" {
    var cx = FakeCx{};
    defer cx.deinit();
    // call8: the callee's a0/a2/a3 are the caller's a8/a10/a11.
    _ = cx.setReg("sr230", (2 << 16) | 0x20);
    _ = cx.setReg("a8", 0x8000_0000 | 0x0000_1234); // window increment 2 in the top bits
    _ = cx.setReg("a10", 0x55);
    _ = cx.setReg("a11", 0x66);
    const w = Abi.detect("xtensa_dc233c", "xtensa", 0x36, &cx).?;
    try testing.expectEqual(Abi.Kind.xtensa_windowed, w.kind);
    try testing.expectEqual(2, w.window);
    try testing.expectEqual(0x55, w.arg(&cx, 1).?);
    try testing.expectEqual(0x66, w.arg(&cx, 2).?);
    try testing.expectEqual(0x4000_1234, w.returnAddress(&cx, 0x4000_2000).?);
    _ = w.setRet(&cx, 9);
    try testing.expectEqual(9, cx.reg("a10").?);
    // Not an ENTRY: call0.
    const c0 = Abi.detect("xtensa_dc233c", "xtensa", 0x12, &cx).?;
    try testing.expectEqual(Abi.Kind.xtensa_call0, c0.kind);
    _ = cx.setReg("a2", 7);
    _ = cx.setReg("a0", 0x4000_0300);
    try testing.expectEqual(7, c0.arg(&cx, 1).?);
    try testing.expectEqual(0x4000_0300, c0.returnAddress(&cx, 0).?);
    // The other frontends, by name.
    try testing.expectEqual(Abi.Kind.mips_o32, Abi.detect("mips32", "mips32r2", null, &cx).?.kind);
    try testing.expect(Abi.detect("mips32", "mips32r2", null, &cx).?.big_endian);
    try testing.expect(!Abi.detect("mips32", "mips32r2el", null, &cx).?.big_endian);
    try testing.expectEqual(Abi.Kind.cdecl32, Abi.detect("x86", "x86_64", null, &cx).?.kind);
    _ = cx.setReg("efer", 0x500);
    try testing.expectEqual(Abi.Kind.sysv64, Abi.detect("x86", "x86_64", null, &cx).?.kind);
    try testing.expect(Abi.detect("sparc", "sparc", null, &cx) == null);
}

test "call:jump calls into the guest and comes back to the hook; call:io_read and io_write reach a device (M33 FT-12)" {
    // 0x100 bl 0x110        ; main calls F
    // 0x104 b .
    // 0x110 b .             ; F, replaced: its body never runs
    // 0x120 adds r0, #1     ; G
    // 0x122 bx lr
    // F's handler calls G(5) -- the arguments and lr set, lr at F's own
    // entry -- and is run again when G returns there (ra == pc); it then
    // writes the result to plugins/lib/esp_wifi_port.lua's MODE register,
    // reads it back through the bus and returns that plus 100 to main.
    // An access hook sees both from F's entry; call:handled knows F.
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var flash: [0x200]u8 = @splat(0);
    std.mem.writeInt(u32, flash[0..4], 0x2000_1000, .little);
    std.mem.writeInt(u32, flash[4..8], 0x101, .little);
    for ([_]struct { usize, u16 }{ .{ 0x100, 0xf000 }, .{ 0x102, 0xf806 }, .{ 0x104, 0xe7fe }, .{ 0x110, 0xe7fe }, .{ 0x120, 0x3001 }, .{ 0x122, 0x4770 } }) |w|
        std.mem.writeInt(u16, flash[w[0]..][0..2], w[1], .little);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "fw.bin", .data = &flash });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "lib.lua", .data =
        \\local PORT, SAVE = 0x40000000, 0x20000100
        \\handler("f", function(call)
        \\  if call.ra ~= call.pc then
        \\    call:set_u32(SAVE, call:reg("lr"))
        \\    call:set_reg("r0", 5)
        \\    call:set_reg("lr", call.pc | 1)
        \\    call:jump(0x120)
        \\  else
        \\    assert(call:handled(0x110) and call:handled(0x111) and not call:handled(0x120))
        \\    call:io_write(PORT + 0x10, 4, call:arg(1))
        \\    call:set_reg("r0", call:io_read(PORT + 0x10, 4) + 100)
        \\    call:jump(call:u32(SAVE) & ~1)
        \\  end
        \\end)
    });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    const lib_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/lib.lua", .{tmp.sub_path});
    defer gpa.free(lib_path);
    const machine = try std.fmt.allocPrint(gpa,
        \\{{ "name": "t", "arch": "armv7m", "cpu": "cortex-m3",
        \\  "memory": [ {{ "name": "flash", "kind": "rom", "base": "0x0", "size": "0x10000" }},
        \\              {{ "name": "ram", "kind": "ram", "base": "0x20000000", "size": "0x10000" }} ],
        \\  "peripherals": [ {{ "name": "wifi", "plugin": "{s}/plugins/lib/esp_wifi_port.lua", "model": "wifi_port",
        \\                     "base": "0x40000000", "size": "0x1000", "irq": 5, "args": {{ "poll": 0 }} }} ],
        \\  "flash": "flash", "vector_table": "0x0" }}
    , .{build_options.src_root});
    defer gpa.free(machine);
    var d = session_mod.Diagnostic{};
    const s = Session.create(gpa, testing.io, .{ .machine_path = "hle.json", .machine_text = machine, .image_path = img_path }, &d) catch |e| {
        std.debug.print("session: {s}\n", .{d.message()});
        return e;
    };
    defer s.destroy();
    try testing.expect(s.boot() == null);
    var core = instrument.Core.init(gpa, s);
    defer core.deinit();
    var err_buf: [512]u8 = undefined;
    var err = Io.Writer.fixed(&err_buf);
    const h = try Hle.create(gpa, testing.io, s, &core, &err);
    defer h.destroy();
    h.add(.{ .library = lib_path, .functions = &.{"0x110=f"} }, ".") catch |e| {
        std.debug.print("hle: {s}\n", .{err.buffered()});
        return e;
    };
    try h.install();
    try core.attach();
    // Every access to the port's MODE register, and where it came from.
    const Seen = struct {
        var pcs: [4]u64 = undefined;
        var n: usize = 0;
        fn f(_: ?*anyopaque, a: emu_space.Access) ?u64 {
            if (a.phase == .before and n < pcs.len) {
                pcs[n] = a.pc;
                n += 1;
            }
            return null;
        }
    };
    Seen.n = 0;
    try s.sys.space.addHook(.{ .func = Seen.f, .lo = 0x4000_0010, .hi = 0x4000_0014, .ranged = true });
    _ = try s.run(6);
    // The write and the read, both from F's entry (not from address 0).
    try testing.expectEqualSlices(u64, &.{ 0x110, 0x110 }, Seen.pcs[0..Seen.n]);
    const cx = instrument.Ctx{ .s = s, .core = &core, .pc = 0 };
    try testing.expectEqual(@as(u64, 106), cx.reg("r0").?);
    try testing.expectEqual(@as(u64, 0x104), s.programCounter() & ~@as(u64, 1));
    // Entered twice: the call, and G's return.
    try testing.expectEqual(@as(u64, 2), h.funcs.items[0].calls);
    // The store reached the device, not memory behind it.
    try testing.expectEqual(@as(u64, 6), try s.sys.space.load(0x4000_0010, 4, .little));
    try testing.expectEqual(@as(u64, 0x6966_6957), try s.sys.space.load(0x4000_0000, 4, .little));
    try testing.expect(!h.failed);
}
