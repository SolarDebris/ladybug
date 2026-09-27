//! Peripheral plugins written in Lua.
//!
//! A script is one `.lua` file that returns `{ name = "...", models = {...} }`,
//! each model a table of functions (`create`, `read`, `write`, `reset`,
//! `tick`, and optionally `rom_write`, `save`/`restore`, `aligned32`). See
//! docs/plugins.md for the API; this file is its implementation.
//!
//! One `lua_State` per script file, shared by every instance of every model
//! the script provides: an instance is a table (`self`) in that state, and a
//! registry reference is all the host keeps. Globals are therefore shared
//! between instances of one script, and not between scripts.
//!
//! Each instance is a `device.Backend`, so everything that is not "call the
//! Lua function" -- timers, the wired-OR IRQ routing, aligned delivery, reset
//! kinds, flash-controller routing, snapshots of the timers -- is the same
//! code the native (C ABI) plugins go through.
//!
//! Sandbox: base (minus load, dofile, loadfile, and collectgarbage beyond
//! "count"), string, table, math, utf8, and a `require` that loads only
//! sibling `.lua` files, as text. No io, os, debug, package or coroutine.
//! `print` goes to ladybug's stderr. `math.random` is a per-instance
//! generator that is part of the snapshot. A count hook aborts a callback
//! that runs away. Lua's string-hash seed is fixed at build time, so `pairs`
//! over string and number keys visits in the same order on every run.

const std = @import("std");
const Allocator = std.mem.Allocator;

const device = @import("device.zig");
const Instance = device.Instance;
const space_mod = @import("space.zig");
const AccessError = space_mod.AccessError;

pub const c = @cImport({
    @cInclude("lua.h");
    @cInclude("lauxlib.h");
    @cInclude("lualib.h");
});

const State = c.lua_State;
const REGISTRY: c_int = -1_000_000 - 1000; // LUA_REGISTRYINDEX with LUAI_MAXSTACK 1000000

/// VM instructions between two runs of the budget hook.
const HOOK_EVERY = 10_000;
/// Hook runs one callback may use: 10k x 2000 = 20 million VM instructions.
/// Far more than any register model needs; a loop that never ends hits it.
const BUDGET_TICKS = 2_000;

pub const LoadError = error{
    /// The file could not be read.
    ReadFailed,
    /// It did not compile, raised an error, or did not return a valid plugin
    /// table. The message is in the diagnostic.
    ScriptFailed,
} || Allocator.Error;

/// Why a load failed, for the user.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn text(self: *const Diagnostic) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        const s = std.fmt.bufPrint(&self.buf, fmt, args) catch self.buf[0..];
        self.len = s.len;
    }
};

// -- small helpers over the C API (the macros do not all translate) -------------

fn pop(L: *State, n: c_int) void {
    c.lua_settop(L, -n - 1);
}

fn pcall(L: *State, nargs: c_int, nres: c_int, msgh: c_int) c_int {
    return c.lua_pcallk(L, nargs, nres, msgh, 0, null);
}

fn toSlice(L: *State, idx: c_int) ?[]const u8 {
    var len: usize = 0;
    const p = c.lua_tolstring(L, idx, &len) orelse return null;
    return p[0..len];
}

fn pushFn(L: *State, f: c.lua_CFunction) void {
    c.lua_pushcclosure(L, f, 0);
}

fn upvalue(i: c_int) c_int {
    return REGISTRY - i;
}

fn getRef(L: *State, ref: c_int) void {
    _ = c.lua_rawgeti(L, REGISTRY, ref);
}

/// The Script a lua_State belongs to, kept in the state's extra space.
fn scriptOf(L: ?*State) *Script {
    const extra: *?*Script = @ptrFromInt(@intFromPtr(L.?) - @sizeOf(*anyopaque));
    return extra.*.?;
}

/// xoshiro256**, the generator Lua 5.4's math.random uses -- but one per
/// instance, seeded from the instance name, and saved with its snapshot.
const Rng = struct {
    s: [4]u64,

    fn seeded(seed: u64) Rng {
        var r = Rng{ .s = .{ seed ^ 0x9e37_79b9_7f4a_7c15, 0xff, 0, 0 } };
        // Discard some values, as Lua does after seeding.
        for (0..16) |_| _ = r.next();
        return r;
    }

    fn next(self: *Rng) u64 {
        const s = &self.s;
        const result = std.math.rotl(u64, s[1] *% 5, 7) *% 9;
        const t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = std.math.rotl(u64, s[3], 45);
        return result;
    }
};

// -- a loaded script ----------------------------------------------------------

pub const Script = struct {
    gpa: Allocator,
    io: std.Io,
    L: *State,
    /// The file, and the directory `require` may load siblings from.
    path: []u8,
    dir: []u8,
    /// The plugin's own `name`, from the table the script returned.
    name: []u8,
    models_ref: c_int,
    /// `require` cache: module name -> value.
    loaded_ref: c_int,
    log_out: ?*std.Io.Writer,
    /// The instance whose callback is running, for math.random and print.
    current: ?*LuaDev = null,
    /// A generator for code running outside any instance's callback (at
    /// load time).
    rng: Rng = Rng.seeded(0),
    budget: i64 = BUDGET_TICKS,

    /// Load and run `path`, which must return the plugin table.
    pub fn load(gpa: Allocator, io: std.Io, path: []const u8, log_out: ?*std.Io.Writer, diag: *Diagnostic) LoadError!*Script {
        const src = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 22)) catch |e| {
            diag.set("cannot read {s}: {t}", .{ path, e });
            return LoadError.ReadFailed;
        };
        defer gpa.free(src);

        const self = try gpa.create(Script);
        errdefer gpa.destroy(self);
        const L = c.luaL_newstate() orelse return error.OutOfMemory;
        errdefer c.lua_close(L);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .L = L,
            .path = try gpa.dupe(u8, path),
            .dir = undefined,
            .name = &.{},
            .models_ref = c.LUA_NOREF,
            .loaded_ref = c.LUA_NOREF,
            .log_out = log_out,
        };
        errdefer gpa.free(self.path);
        self.dir = try gpa.dupe(u8, std.fs.path.dirname(path) orelse ".");
        errdefer gpa.free(self.dir);
        const extra: *?*Script = @ptrFromInt(@intFromPtr(L) - @sizeOf(*anyopaque));
        extra.* = self;

        self.openSandbox();
        c.lua_sethook(L, budgetHook, c.LUA_MASKCOUNT, HOOK_EVERY);

        // Load (as text only: no precompiled bytecode) and run the chunk.
        pushFn(L, msgHandler);
        const base = std.fs.path.basename(path);
        var chunk_buf: [256]u8 = undefined;
        const chunk = std.fmt.bufPrintZ(&chunk_buf, "@{s}", .{base}) catch "@plugin.lua";
        if (c.luaL_loadbufferx(L, src.ptr, src.len, chunk.ptr, "t") != c.LUA_OK) {
            diag.set("{s}", .{toSlice(L, -1) orelse "does not compile"});
            return LoadError.ScriptFailed;
        }
        self.budget = BUDGET_TICKS;
        if (pcall(L, 0, 1, -2) != c.LUA_OK) {
            diag.set("{s}", .{firstLine(toSlice(L, -1) orelse "error while loading")});
            self.logTrace(toSlice(L, -1));
            return LoadError.ScriptFailed;
        }
        // The plugin table: { name = "...", models = { m = {...}, ... } }.
        if (c.lua_type(L, -1) != c.LUA_TTABLE) {
            diag.set("{s} must return a table {{ name = ..., models = {{ ... }} }}", .{base});
            return LoadError.ScriptFailed;
        }
        if (c.lua_getfield(L, -1, "name") != c.LUA_TSTRING) {
            diag.set("{s}: the returned table has no string `name`", .{base});
            return LoadError.ScriptFailed;
        }
        self.name = try gpa.dupe(u8, toSlice(L, -1).?);
        errdefer gpa.free(self.name);
        pop(L, 1);
        if (c.lua_getfield(L, -1, "models") != c.LUA_TTABLE) {
            diag.set("{s}: the returned table has no `models` table", .{base});
            return LoadError.ScriptFailed;
        }
        // Every model is a table with at least read and write.
        c.lua_pushnil(L);
        while (c.lua_next(L, -2) != 0) {
            const mname = if (c.lua_type(L, -2) == c.LUA_TSTRING) toSlice(L, -2).? else "?";
            if (c.lua_type(L, -1) != c.LUA_TTABLE or
                c.lua_getfield(L, -1, "read") != c.LUA_TFUNCTION or
                c.lua_getfield(L, -2, "write") != c.LUA_TFUNCTION)
            {
                diag.set("{s}: model '{s}' must be a table with read and write functions", .{ base, mname });
                return LoadError.ScriptFailed;
            }
            pop(L, 3);
        }
        self.models_ref = c.luaL_ref(L, REGISTRY);
        pop(L, 2); // plugin table, handler
        return self;
    }

    pub fn destroy(self: *Script) void {
        c.lua_close(self.L);
        self.gpa.free(self.path);
        self.gpa.free(self.dir);
        self.gpa.free(self.name);
        self.gpa.destroy(self);
    }

    /// Does the script provide model `model`?
    pub fn hasModel(self: *Script, model: []const u8) bool {
        const L = self.L;
        getRef(L, self.models_ref);
        _ = c.lua_pushlstring(L, model.ptr, model.len);
        const t = c.lua_rawget(L, -2);
        pop(L, 2);
        return t == c.LUA_TTABLE;
    }

    /// The model names, space-separated, for an error message.
    pub fn modelNames(self: *Script, w: *std.Io.Writer) void {
        const L = self.L;
        getRef(L, self.models_ref);
        c.lua_pushnil(L);
        while (c.lua_next(L, -2) != 0) {
            if (toSlice(L, -2)) |n| w.print(" {s}", .{n}) catch {};
            pop(L, 1);
        }
        pop(L, 1);
    }

    /// Make an instance of `model`, with the machine file's `args_json`.
    pub fn createInstance(self: *Script, gpa: Allocator, model: []const u8, host: device.Host, args_json: []const u8, diag: *Diagnostic) Instance.CreateError!*Instance {
        return Instance.create(gpa, host, LuaDev.Init{ .script = self, .model = model, .args_json = args_json, .diag = diag }, LuaDev.init);
    }

    fn logTrace(self: *Script, msg: ?[]const u8) void {
        const w = self.log_out orelse return;
        w.print("[{s}] {s}\n", .{ std.fs.path.basename(self.path), msg orelse "(no message)" }) catch {};
        w.flush() catch {};
    }

    fn openSandbox(self: *Script) void {
        const L = self.L;
        const libs = [_]struct { [*:0]const u8, c.lua_CFunction }{
            .{ "_G", c.luaopen_base },
            .{ "string", c.luaopen_string },
            .{ "table", c.luaopen_table },
            .{ "math", c.luaopen_math },
            .{ "utf8", c.luaopen_utf8 },
        };
        for (libs) |l| {
            c.luaL_requiref(L, l[0], l[1], 1);
            pop(L, 1);
        }
        // Take out what reaches the host or loads arbitrary code.
        for ([_][*:0]const u8{ "load", "dofile", "loadfile", "collectgarbage", "require" }) |g| {
            c.lua_pushnil(L);
            c.lua_setglobal(L, g);
        }
        pushFn(L, luaCollect);
        c.lua_setglobal(L, "collectgarbage");
        pushFn(L, luaPrint);
        c.lua_setglobal(L, "print");
        c.lua_createtable(L, 0, 0);
        self.loaded_ref = c.luaL_ref(L, REGISTRY);
        pushFn(L, luaRequire);
        c.lua_setglobal(L, "require");
        // math.random: per instance, snapshotted.
        _ = c.lua_getglobal(L, "math");
        pushFn(L, luaRandom);
        c.lua_setfield(L, -2, "random");
        pushFn(L, luaRandomseed);
        c.lua_setfield(L, -2, "randomseed");
        pop(L, 1);
    }

    fn rngNow(self: *Script) *Rng {
        return if (self.current) |d| &d.rng else &self.rng;
    }
};

fn firstLine(s: []const u8) []const u8 {
    return s[0 .. std.mem.indexOfScalar(u8, s, '\n') orelse s.len];
}

/// Is a Lua error message a bus-error request, `error("bus")`?
fn isBusError(msg: []const u8) bool {
    return std.mem.eql(u8, msg, "bus") or std.mem.endsWith(u8, msg, ": bus");
}

/// The error handler every call runs under: a bus-error request passes
/// through untouched (marked), anything else gets a traceback.
fn msgHandler(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const msg = toSlice(l, 1) orelse "(error object is not a string)";
    if (isBusError(msg)) {
        _ = c.lua_pushstring(l, "\x01bus");
        return 1;
    }
    c.luaL_traceback(l, l, c.lua_tolstring(l, 1, null) orelse "(error object is not a string)", 1);
    return 1;
}

fn budgetHook(L: ?*State, ar: ?*c.lua_Debug) callconv(.c) void {
    _ = ar;
    const s = scriptOf(L);
    s.budget -= 1;
    if (s.budget <= 0) {
        s.budget = BUDGET_TICKS; // room to unwind
        _ = c.luaL_error(L, "instruction budget exceeded (%d million VM instructions): a runaway loop?", @as(c_int, BUDGET_TICKS * HOOK_EVERY / 1_000_000));
    }
}

fn luaPrint(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const s = scriptOf(l);
    const w = s.log_out orelse return 0;
    const n = c.lua_gettop(l);
    const who = if (s.current) |d| d.inst.host.instance_name else std.fs.path.basename(s.path);
    w.print("[{s}]", .{who}) catch {};
    var i: c_int = 1;
    while (i <= n) : (i += 1) {
        const t = c.luaL_tolstring(l, i, null);
        w.print(" {s}", .{std.mem.span(t)}) catch {};
        pop(l, 1);
    }
    w.writeByte('\n') catch {};
    w.flush() catch {};
    return 0;
}

fn luaCollect(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const opt = if (c.lua_type(l, 1) == c.LUA_TSTRING) std.mem.span(c.lua_tolstring(l, 1, null).?) else "count";
    if (!std.mem.eql(u8, opt, "count")) return c.luaL_error(l, "collectgarbage: only \"count\" is available to plugins");
    const kb = c.lua_gc(l, c.LUA_GCCOUNT);
    const b = c.lua_gc(l, c.LUA_GCCOUNTB);
    c.lua_pushnumber(l, @as(f64, @floatFromInt(kb)) + @as(f64, @floatFromInt(b)) / 1024.0);
    return 1;
}

fn luaRequire(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const s = scriptOf(l);
    var nlen: usize = 0;
    const nptr = c.luaL_checklstring(l, 1, &nlen);
    const name = nptr[0..nlen];
    // A sibling file by plain name: no paths, no dots.
    if (name.len == 0 or name.len > 64) return c.luaL_error(l, "require: bad module name");
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_') return c.luaL_error(l, "require '%s': only sibling modules by plain name ([A-Za-z0-9_]) can be loaded", nptr);
    }
    getRef(l, s.loaded_ref);
    if (c.lua_getfield(l, -1, nptr) != c.LUA_TNIL) return 1;
    pop(l, 1);

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, "{s}/{s}.lua", .{ s.dir, name }) catch return c.luaL_error(l, "require: path too long");
    const src = std.Io.Dir.cwd().readFileAlloc(s.io, path, s.gpa, .limited(1 << 22)) catch
        return c.luaL_error(l, "require '%s': no %s.lua beside the plugin", nptr, nptr);
    var chunk_buf: [80]u8 = undefined;
    const chunk = std.fmt.bufPrintZ(&chunk_buf, "@{s}.lua", .{name}) catch unreachable;
    const rc = c.luaL_loadbufferx(l, src.ptr, src.len, chunk.ptr, "t");
    s.gpa.free(src);
    if (rc != c.LUA_OK) return c.lua_error(l);
    c.lua_callk(l, 0, 1, 0, null);
    if (c.lua_type(l, -1) == c.LUA_TNIL) {
        pop(l, 1);
        c.lua_pushboolean(l, 1);
    }
    c.lua_pushvalue(l, -1);
    c.lua_setfield(l, -3, nptr);
    return 1;
}

fn luaRandom(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const rng = scriptOf(l).rngNow();
    const v = rng.next();
    const n = c.lua_gettop(l);
    if (n == 0) {
        // A float in [0, 1), from the top 53 bits.
        c.lua_pushnumber(l, @as(f64, @floatFromInt(v >> 11)) * (1.0 / 9007199254740992.0));
        return 1;
    }
    var lo: i64 = 1;
    var hi: i64 = undefined;
    if (n == 1) {
        hi = c.luaL_checkinteger(l, 1);
    } else {
        lo = c.luaL_checkinteger(l, 1);
        hi = c.luaL_checkinteger(l, 2);
    }
    if (lo > hi) return c.luaL_argerror(l, n, "interval is empty");
    const span: u64 = @bitCast(hi -% lo);
    const r = if (span == std.math.maxInt(u64)) v else v % (span + 1);
    c.lua_pushinteger(l, lo +% @as(i64, @bitCast(r)));
    return 1;
}

fn luaRandomseed(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const seed: u64 = @bitCast(c.luaL_optinteger(l, 1, 0));
    scriptOf(l).rngNow().* = Rng.seeded(seed);
    return 0;
}

// -- one instance ------------------------------------------------------------

const Fn = enum { create, read, write, reset, tick, rom_write, save, restore };

pub const LuaDev = struct {
    script: *Script,
    inst: *Instance,
    /// The model name, for messages.
    model: []u8,
    model_ref: c_int,
    self_ref: c_int,
    dev_ref: c_int,
    args_ref: c_int,
    /// The model's functions, looked up once.
    fns: [std.meta.fields(Fn).len]c_int,
    rng: Rng,

    const Init = struct {
        script: *Script,
        model: []const u8,
        args_json: []const u8,
        diag: *Diagnostic,
    };

    const vtable = device.Backend.VTable{
        .read = read,
        .write = write,
        .reset = reset,
        .tick = tick,
        .rom_write = romWrite,
        .save = save,
        .restore = restore,
        .destroy = destroy,
    };
    const vtable_no_rom = blk: {
        var v = vtable;
        v.rom_write = null;
        break :blk v;
    };

    fn init(in: Init, inst: *Instance) Instance.CreateError!device.Backend {
        const s = in.script;
        const L = s.L;
        const self = try inst.gpa.create(LuaDev);
        errdefer inst.gpa.destroy(self);
        self.* = .{
            .script = s,
            .inst = inst,
            .model = try inst.gpa.dupe(u8, in.model),
            .model_ref = c.LUA_NOREF,
            .self_ref = c.LUA_NOREF,
            .dev_ref = c.LUA_NOREF,
            .args_ref = c.LUA_NOREF,
            .fns = @splat(c.LUA_NOREF),
            .rng = Rng.seeded(std.hash.Fnv1a_64.hash(inst.host.instance_name)),
        };
        errdefer inst.gpa.free(self.model);

        // The model table, and its functions.
        getRef(L, s.models_ref);
        _ = c.lua_pushlstring(L, in.model.ptr, in.model.len);
        if (c.lua_rawget(L, -2) != c.LUA_TTABLE) {
            pop(L, 2);
            in.diag.set("no model '{s}'", .{in.model});
            return Instance.CreateError.CreateRefused;
        }
        var aligned = false;
        inline for (std.meta.fields(Fn)) |f| {
            if (c.lua_getfield(L, -1, f.name) == c.LUA_TFUNCTION) {
                self.fns[f.value] = c.luaL_ref(L, REGISTRY);
            } else pop(L, 1);
        }
        _ = c.lua_getfield(L, -1, "aligned32");
        aligned = c.lua_toboolean(L, -1) != 0;
        pop(L, 1);
        self.model_ref = c.luaL_ref(L, REGISTRY);
        pop(L, 1); // models

        // The `dev` handle: a userdata pointing back here.
        const ud: *?*LuaDev = @ptrCast(@alignCast(c.lua_newuserdatauv(L, @sizeOf(?*LuaDev), 0)));
        ud.* = self;
        pushDevMetatable(L);
        _ = c.lua_setmetatable(L, -2);
        self.dev_ref = c.luaL_ref(L, REGISTRY);

        // The args, as a Lua table.
        pushJsonArgs(L, in.args_json) catch {
            in.diag.set("args are not valid JSON", .{});
            return Instance.CreateError.CreateRefused;
        };
        self.args_ref = c.luaL_ref(L, REGISTRY);

        if (!self.runCreate(in.diag)) return Instance.CreateError.CreateRefused;
        return .{
            .ctx = self,
            .vtable = if (self.fns[@intFromEnum(Fn.rom_write)] != c.LUA_NOREF) &vtable else &vtable_no_rom,
            .flags = if (aligned) device.ALIGNED32 else 0,
        };
    }

    /// Call `create(dev, args)` and make its result `self`.
    fn runCreate(self: *LuaDev, diag: ?*Diagnostic) bool {
        const L = self.script.L;
        const ref = self.fns[@intFromEnum(Fn.create)];
        if (ref == c.LUA_NOREF) {
            c.lua_createtable(L, 0, 0);
        } else {
            pushFn(L, msgHandler);
            getRef(L, ref);
            getRef(L, self.dev_ref);
            getRef(L, self.args_ref);
            if (!self.protectedCall(2, 1, "create", diag)) return false;
            if (c.lua_type(L, -1) != c.LUA_TTABLE) {
                pop(L, 2);
                const m = "create must return a table (the instance's `self`)";
                if (diag) |d| d.set("{s}.create: {s}", .{ self.model, m }) else self.inst.fail("{s}: {s}.create: {s}", .{ self.script.name, self.model, m });
                return false;
            }
            c.lua_rotate(L, -2, 1); // result below the handler
            pop(L, 1);
        }
        if (self.self_ref != c.LUA_NOREF) c.luaL_unref(L, REGISTRY, self.self_ref);
        self.self_ref = c.luaL_ref(L, REGISTRY);
        return true;
    }

    /// With the handler, function and `nargs` arguments pushed, call it.
    /// On success the handler stays below the results; on failure both are
    /// gone and the error is recorded (to `diag` during setup, else as the
    /// run-stopping failure) and its traceback logged. A bus-error request
    /// is not a failure: `bus` is set instead.
    fn protectedCall(self: *LuaDev, nargs: c_int, nres: c_int, what: []const u8, diag: ?*Diagnostic) bool {
        return self.protectedCallBus(nargs, nres, what, diag, null);
    }

    fn protectedCallBus(self: *LuaDev, nargs: c_int, nres: c_int, what: []const u8, diag: ?*Diagnostic, bus: ?*bool) bool {
        const s = self.script;
        const L = s.L;
        const prev = s.current;
        s.current = self;
        defer s.current = prev;
        s.budget = BUDGET_TICKS;
        if (pcall(L, nargs, nres, -nargs - 2) == c.LUA_OK) return true;
        const msg = toSlice(L, -1) orelse "(error object is not a string)";
        if (bus != null and std.mem.eql(u8, msg, "\x01bus")) {
            bus.?.* = true;
            pop(L, 2);
            return false;
        }
        const line = firstLine(msg);
        if (diag) |d| {
            d.set("{s}.{s}: {s}", .{ self.model, what, line });
        } else {
            self.inst.fail("{s}: {s}.{s}: {s}", .{ s.name, self.model, what, line });
        }
        s.logTrace(msg);
        pop(L, 2);
        return false;
    }

    /// Push handler, function, self, dev. False if the model lacks it.
    fn begin(self: *LuaDev, f: Fn) bool {
        if (!self.beginSelf(f)) return false;
        getRef(self.script.L, self.dev_ref);
        return true;
    }

    /// Push handler, function, self (no dev: save/restore).
    fn beginSelf(self: *LuaDev, f: Fn) bool {
        const ref = self.fns[@intFromEnum(f)];
        if (ref == c.LUA_NOREF) return false;
        const L = self.script.L;
        pushFn(L, msgHandler);
        getRef(L, ref);
        getRef(L, self.self_ref);
        return true;
    }

    fn from(ctx: *anyopaque) *LuaDev {
        return @ptrCast(@alignCast(ctx));
    }

    fn read(ctx: *anyopaque, offset: u64, size: u8) AccessError!u64 {
        const self = from(ctx);
        const L = self.script.L;
        _ = self.begin(.read);
        c.lua_pushinteger(L, @bitCast(offset));
        c.lua_pushinteger(L, size);
        var bus = false;
        if (!self.protectedCallBus(4, 1, "read", null, &bus)) return if (bus) error.BusError else error.PluginError;
        var isnum: c_int = 0;
        const v = c.lua_tointegerx(L, -1, &isnum);
        const t = c.lua_type(L, -1);
        pop(L, 2);
        if (isnum == 0 and t != c.LUA_TNIL) {
            self.inst.fail("{s}: {s}.read returned a non-integer", .{ self.script.name, self.model });
            return error.PluginError;
        }
        return @bitCast(v);
    }

    fn write(ctx: *anyopaque, offset: u64, size: u8, value: u64) AccessError!void {
        const self = from(ctx);
        const L = self.script.L;
        _ = self.begin(.write);
        c.lua_pushinteger(L, @bitCast(offset));
        c.lua_pushinteger(L, size);
        c.lua_pushinteger(L, @bitCast(value));
        var bus = false;
        if (!self.protectedCallBus(5, 0, "write", null, &bus)) return if (bus) error.BusError else error.PluginError;
        pop(L, 1);
    }

    fn romWrite(ctx: *anyopaque, addr: u64, size: u8, value: u64) AccessError!void {
        const self = from(ctx);
        const L = self.script.L;
        _ = self.begin(.rom_write);
        c.lua_pushinteger(L, @bitCast(addr));
        c.lua_pushinteger(L, size);
        c.lua_pushinteger(L, @bitCast(value));
        var bus = false;
        if (!self.protectedCallBus(5, 0, "rom_write", null, &bus)) return if (bus) error.BusError else error.PluginError;
        pop(L, 1);
    }

    fn reset(ctx: *anyopaque, kind: device.ResetKind) void {
        const self = from(ctx);
        const L = self.script.L;
        if (!self.begin(.reset)) {
            // No reset: a fresh `self` from create, whichever kind.
            _ = self.runCreate(null);
            return;
        }
        _ = c.lua_pushstring(L, if (kind == .cold) "cold" else "warm");
        if (self.protectedCall(3, 0, "reset", null)) pop(L, 1);
    }

    fn tick(ctx: *anyopaque, key: ?u32, now: u64) void {
        const self = from(ctx);
        const L = self.script.L;
        if (!self.begin(.tick)) return;
        if (key) |k| c.lua_pushinteger(L, k) else c.lua_pushnil(L);
        c.lua_pushinteger(L, @bitCast(now));
        if (self.protectedCall(4, 0, "tick", null)) pop(L, 1);
    }

    fn destroy(ctx: *anyopaque) void {
        const self = from(ctx);
        const L = self.script.L;
        for ([_]c_int{ self.model_ref, self.self_ref, self.dev_ref, self.args_ref } ++ self.fns) |r| {
            if (r != c.LUA_NOREF) c.luaL_unref(L, REGISTRY, r);
        }
        // The userdata may outlive us in the Lua heap; make it inert.
        self.inst.gpa.free(self.model);
        self.inst.gpa.destroy(self);
    }

    // -- snapshots --------------------------------------------------------------

    /// The instance's state: its generator, then either the model's own
    /// save(self) string or a deep copy of `self`.
    fn save(ctx: *anyopaque, gpa: Allocator) device.SaveError!?[]u8 {
        const self = from(ctx);
        const L = self.script.L;
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(gpa);
        for (self.rng.s) |w| try appendInt(&out, gpa, u64, w);
        if (self.beginSelf(.save)) {
            // save(self) -> string.
            if (!self.protectedCall(1, 1, "save", null)) return error.Unsavable;
            const str = toSlice(L, -1) orelse {
                pop(L, 2);
                self.inst.fail("{s}: {s}.save must return a string", .{ self.script.name, self.model });
                return error.Unsavable;
            };
            try out.append(gpa, 'S');
            try out.appendSlice(gpa, str);
            pop(L, 2);
        } else {
            try out.append(gpa, 'T');
            getRef(L, self.self_ref);
            var ser = Serializer{ .L = L, .gpa = gpa, .out = &out };
            defer ser.deinit();
            ser.value(-1, "self") catch |e| {
                pop(L, 1);
                if (e == error.Unsavable) {
                    self.inst.fail("{s}: {s}: cannot snapshot {s}: a {s} is not copyable -- store only numbers, strings, booleans and tables in self, or give the model save/restore", .{ self.script.name, self.model, ser.bad_path.items, ser.bad_type });
                }
                return e;
            };
            pop(L, 1);
        }
        return try out.toOwnedSlice(gpa);
    }

    fn restore(ctx: *anyopaque, blob: []const u8) device.RestoreError!void {
        const self = from(ctx);
        const L = self.script.L;
        if (blob.len < 33) return device.RestoreError.RestoreRefused;
        for (&self.rng.s, 0..) |*w, i| w.* = std.mem.readInt(u64, blob[i * 8 ..][0..8], .little);
        const body = blob[33..];
        switch (blob[32]) {
            'S' => {
                if (!self.beginSelf(.restore)) return device.RestoreError.RestoreRefused;
                // restore(self, string).
                _ = c.lua_pushlstring(L, body.ptr, body.len);
                if (!self.protectedCall(2, 0, "restore", null)) return device.RestoreError.RestoreRefused;
                pop(L, 1);
            },
            'T' => {
                var d = Deserializer{ .L = L, .data = body };
                // Rebuild into the existing `self` table, so its identity is
                // kept.
                getRef(L, self.self_ref);
                d.intoTable(-1) catch {
                    c.lua_settop(L, d.base_top);
                    return device.RestoreError.RestoreRefused;
                };
                pop(L, 1);
            },
            else => return device.RestoreError.RestoreRefused,
        }
    }
};

fn appendInt(out: *std.ArrayList(u8), gpa: Allocator, comptime T: type, v: T) Allocator.Error!void {
    var b: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &b, v, .little);
    try out.appendSlice(gpa, &b);
}

/// A deep copy of a Lua value into bytes. Tables get an id on first sight;
/// a later reference writes the id, so shared subtables and cycles survive.
///
///   nil 0 | false 'f' | true 't' | integer 'i' i64 | float 'd' f64 |
///   string 's' u32 len, bytes | new table 'T' u32 id, (key value)*, 0 |
///   seen table 'R' u32 id
const Serializer = struct {
    L: *State,
    gpa: Allocator,
    out: *std.ArrayList(u8),
    seen: std.AutoHashMapUnmanaged(usize, u32) = .empty,
    bad_path: std.ArrayList(u8) = .empty,
    bad_type: []const u8 = "",
    depth: u32 = 0,

    fn deinit(self: *Serializer) void {
        self.seen.deinit(self.gpa);
        self.bad_path.deinit(self.gpa);
    }

    fn value(self: *Serializer, idx: c_int, path: []const u8) (device.SaveError)!void {
        const L = self.L;
        const i = c.lua_absindex(L, idx);
        switch (c.lua_type(L, i)) {
            c.LUA_TNIL => try self.out.append(self.gpa, 0),
            c.LUA_TBOOLEAN => try self.out.append(self.gpa, if (c.lua_toboolean(L, i) != 0) 't' else 'f'),
            c.LUA_TNUMBER => if (c.lua_isinteger(L, i) != 0) {
                try self.out.append(self.gpa, 'i');
                try appendInt(self.out, self.gpa, i64, c.lua_tointegerx(L, i, null));
            } else {
                try self.out.append(self.gpa, 'd');
                try appendInt(self.out, self.gpa, u64, @bitCast(c.lua_tonumberx(L, i, null)));
            },
            c.LUA_TSTRING => {
                const s = toSlice(L, i).?;
                try self.out.append(self.gpa, 's');
                try appendInt(self.out, self.gpa, u32, @intCast(s.len));
                try self.out.appendSlice(self.gpa, s);
            },
            c.LUA_TTABLE => {
                if (c.lua_getmetatable(L, i) != 0) {
                    pop(L, 1);
                    return self.refuse(path, "table with a metatable");
                }
                const key = @intFromPtr(c.lua_topointer(L, i));
                if (self.seen.get(key)) |id| {
                    try self.out.append(self.gpa, 'R');
                    try appendInt(self.out, self.gpa, u32, id);
                    return;
                }
                const id: u32 = self.seen.count();
                try self.seen.put(self.gpa, key, id);
                try self.out.append(self.gpa, 'T');
                try appendInt(self.out, self.gpa, u32, id);
                if (c.lua_checkstack(L, 4) == 0) return error.OutOfMemory;
                c.lua_pushnil(L);
                while (c.lua_next(L, i) != 0) {
                    var buf: [256]u8 = undefined;
                    const sub = subPath(&buf, L, path);
                    try self.value(-2, sub);
                    try self.value(-1, sub);
                    pop(L, 1);
                }
                try self.out.append(self.gpa, 0);
            },
            else => |t| return self.refuse(path, std.mem.span(c.lua_typename(L, t))),
        }
    }

    fn refuse(self: *Serializer, path: []const u8, what: []const u8) device.SaveError {
        self.bad_path.clearRetainingCapacity();
        self.bad_path.appendSlice(self.gpa, path) catch {};
        self.bad_type = what;
        return error.Unsavable;
    }
};

/// `path.key` (or `path[n]`) for the key at -2, for an error message.
fn subPath(buf: []u8, L: *State, path: []const u8) []const u8 {
    return switch (c.lua_type(L, -2)) {
        c.LUA_TSTRING => std.fmt.bufPrint(buf, "{s}.{s}", .{ path, toSlice(L, -2).? }) catch path,
        c.LUA_TNUMBER => std.fmt.bufPrint(buf, "{s}[{d}]", .{ path, c.lua_tointegerx(L, -2, null) }) catch path,
        else => std.fmt.bufPrint(buf, "{s}[?]", .{path}) catch path,
    };
}

const Deserializer = struct {
    L: *State,
    data: []const u8,
    pos: usize = 0,
    /// The tables built so far, by id, kept on a registry table.
    tables_ref: c_int = c.LUA_NOREF,
    base_top: c_int = 0,

    const Bad = error{Bad};

    fn byte(self: *Deserializer) Bad!u8 {
        if (self.pos >= self.data.len) return error.Bad;
        defer self.pos += 1;
        return self.data[self.pos];
    }

    fn int(self: *Deserializer, comptime T: type) Bad!T {
        if (self.data.len - self.pos < @sizeOf(T)) return error.Bad;
        defer self.pos += @sizeOf(T);
        return std.mem.readInt(T, self.data[self.pos..][0..@sizeOf(T)], .little);
    }

    /// Fill the table at `idx` (the existing `self`) from the stream, which
    /// must start with its 'T' record: clear it, then set every key.
    fn intoTable(self: *Deserializer, idx: c_int) Bad!void {
        const L = self.L;
        const t = c.lua_absindex(L, idx);
        self.base_top = c.lua_gettop(L);
        if (try self.byte() != 'T') return error.Bad;
        if (try self.int(u32) != 0) return error.Bad;
        // Clear the old contents.
        while (true) {
            c.lua_pushnil(L);
            if (c.lua_next(L, t) == 0) break;
            pop(L, 1);
            c.lua_pushnil(L);
            c.lua_rawset(L, t);
        }
        c.lua_createtable(L, 0, 0); // id -> table
        const reg = c.lua_gettop(L);
        c.lua_pushvalue(L, t);
        c.lua_rawseti(L, reg, 0);
        try self.fill(t, reg);
        pop(L, 1);
        if (self.pos != self.data.len) return error.Bad;
    }

    fn fill(self: *Deserializer, t: c_int, reg: c_int) Bad!void {
        const L = self.L;
        if (c.lua_checkstack(L, 4) == 0) return error.Bad;
        while (true) {
            if (self.pos < self.data.len and self.data[self.pos] == 0) {
                self.pos += 1;
                return;
            }
            try self.push(reg); // key
            try self.push(reg); // value
            if (c.lua_type(L, -2) == c.LUA_TNIL) return error.Bad;
            c.lua_rawset(L, t);
        }
    }

    fn push(self: *Deserializer, reg: c_int) Bad!void {
        const L = self.L;
        switch (try self.byte()) {
            0 => c.lua_pushnil(L),
            'f' => c.lua_pushboolean(L, 0),
            't' => c.lua_pushboolean(L, 1),
            'i' => c.lua_pushinteger(L, try self.int(i64)),
            'd' => c.lua_pushnumber(L, @bitCast(try self.int(u64))),
            's' => {
                const n = try self.int(u32);
                if (self.data.len - self.pos < n) return error.Bad;
                _ = c.lua_pushlstring(L, self.data[self.pos..].ptr, n);
                self.pos += n;
            },
            'T' => {
                const id = try self.int(u32);
                c.lua_createtable(L, 0, 0);
                c.lua_pushvalue(L, -1);
                c.lua_rawseti(L, reg, id);
                try self.fill(c.lua_gettop(L), reg);
            },
            'R' => {
                const id = try self.int(u32);
                if (c.lua_rawgeti(L, reg, id) != c.LUA_TTABLE) return error.Bad;
            },
            else => return error.Bad,
        }
    }
};

// -- the `dev` handle ------------------------------------------------------------

fn devOf(L: *State) *LuaDev {
    const ud: *?*LuaDev = @ptrCast(@alignCast(c.luaL_checkudata(L, 1, "ladybug.dev")));
    return ud.*.?;
}

const methods = [_]struct { [*:0]const u8, c.lua_CFunction }{
    .{ "irq", devIrq },
    .{ "console_write", devConsoleWrite },
    .{ "console_read", devConsoleRead },
    .{ "log", devLog },
    .{ "icount", devIcount },
    .{ "schedule", devSchedule },
    .{ "cancel", devCancel },
    .{ "mem_read", devMemRead },
    .{ "mem_write", devMemWrite },
    .{ "mem_fill", devMemFill },
    .{ "fuzz_input", devFuzzInput },
};

/// The metatable every `dev` shares: `__index` answers base/size/name and the
/// methods.
fn pushDevMetatable(L: *State) void {
    if (c.luaL_newmetatable(L, "ladybug.dev") == 0) return; // already built
    c.lua_createtable(L, 0, methods.len);
    for (methods) |m| {
        pushFn(L, m[1]);
        c.lua_setfield(L, -2, m[0]);
    }
    c.lua_pushcclosure(L, devIndex, 1);
    c.lua_setfield(L, -2, "__index");
    _ = c.lua_pushstring(L, "ladybug.dev");
    c.lua_setfield(L, -2, "__name");
}

fn devIndex(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const key = toSlice(l, 2) orelse "";
    const h = d.inst.host;
    if (std.mem.eql(u8, key, "base")) {
        c.lua_pushinteger(l, @bitCast(h.base));
    } else if (std.mem.eql(u8, key, "size")) {
        c.lua_pushinteger(l, @bitCast(h.size));
    } else if (std.mem.eql(u8, key, "name")) {
        _ = c.lua_pushlstring(l, h.instance_name.ptr, h.instance_name.len);
    } else {
        c.lua_pushvalue(l, 2);
        _ = c.lua_rawget(l, upvalue(1));
    }
    return 1;
}

fn devIrq(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const line = c.luaL_checkinteger(l, 2);
    // level: true/false, or a number (nonzero is high).
    const level = if (c.lua_type(l, 3) == c.LUA_TNUMBER) c.lua_tointegerx(l, 3, null) != 0 else c.lua_toboolean(l, 3) != 0;
    if (line < 0) return c.luaL_argerror(l, 2, "negative line");
    d.inst.irq(@intCast(line), level);
    return 0;
}

fn devConsoleWrite(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    var n: usize = 0;
    const p = c.luaL_checklstring(l, 2, &n);
    d.inst.consoleWrite(p[0..n]);
    return 0;
}

fn devConsoleRead(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    if (d.inst.consoleRead()) |b| c.lua_pushinteger(l, b) else c.lua_pushnil(l);
    return 1;
}

fn devLog(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    var n: usize = 0;
    const p = c.luaL_checklstring(l, 2, &n);
    d.inst.log("{s}", .{p[0..n]});
    return 0;
}

fn devIcount(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    c.lua_pushinteger(l, @bitCast(devOf(l).inst.icount()));
    return 1;
}

fn devSchedule(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const key = c.luaL_checkinteger(l, 2);
    const deadline = c.luaL_checkinteger(l, 3);
    if (key < 0 or key >= device.MAX_TIMER_KEYS) return c.luaL_argerror(l, 2, "timer key must be 0 to 15");
    d.inst.scheduleKeyed(@intCast(key), @bitCast(deadline));
    return 0;
}

fn devCancel(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const key = c.luaL_checkinteger(l, 2);
    if (key < 0 or key >= device.MAX_TIMER_KEYS) return c.luaL_argerror(l, 2, "timer key must be 0 to 15");
    d.inst.scheduleKeyed(@intCast(key), 0);
    return 0;
}

fn devMemRead(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const addr: u64 = @bitCast(c.luaL_checkinteger(l, 2));
    const len = c.luaL_checkinteger(l, 3);
    if (len < 0 or len > 1 << 20) return c.luaL_argerror(l, 3, "length must be 0 to 1 MiB");
    var b: c.luaL_Buffer = undefined;
    const p = c.luaL_buffinitsize(l, &b, @intCast(len));
    if (!d.inst.memRead(addr, p[0..@intCast(len)])) {
        c.lua_pushnil(l);
        return 1;
    }
    c.luaL_pushresultsize(&b, @intCast(len));
    return 1;
}

fn devMemWrite(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const addr: u64 = @bitCast(c.luaL_checkinteger(l, 2));
    var n: usize = 0;
    const p = c.luaL_checklstring(l, 3, &n);
    c.lua_pushboolean(l, @intFromBool(d.inst.memWrite(addr, p[0..n])));
    return 1;
}

fn devMemFill(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const addr: u64 = @bitCast(c.luaL_checkinteger(l, 2));
    const v = c.luaL_checkinteger(l, 3);
    const len = c.luaL_checkinteger(l, 4);
    if (len < 0) return c.luaL_argerror(l, 4, "negative length");
    c.lua_pushboolean(l, @intFromBool(d.inst.memFill(addr, @truncate(@as(u64, @bitCast(v))), @intCast(len))));
    return 1;
}

fn devFuzzInput(L: ?*State) callconv(.c) c_int {
    const l = L.?;
    const d = devOf(l);
    const n = c.luaL_checkinteger(l, 2);
    if (n < 1 or n > 8) return c.luaL_argerror(l, 2, "1 to 8 bytes");
    if (d.inst.fuzzInput(@intCast(n))) |v| c.lua_pushinteger(l, @bitCast(v)) else c.lua_pushnil(l);
    return 1;
}

// -- args ---------------------------------------------------------------------

/// Push the machine file's args (JSON) as a Lua table: objects and arrays
/// become tables (arrays 1-based), numbers integers where they are whole,
/// strings strings, true/false booleans, null nil.
fn pushJsonArgs(L: *State, json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const v = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), if (json.len == 0) "{}" else json, .{}) catch return error.BadJson;
    pushJson(L, v);
}

fn pushJson(L: *State, v: std.json.Value) void {
    _ = c.lua_checkstack(L, 3);
    switch (v) {
        .null => c.lua_pushnil(L),
        .bool => |b| c.lua_pushboolean(L, @intFromBool(b)),
        .integer => |n| c.lua_pushinteger(L, n),
        .float => |f| c.lua_pushnumber(L, f),
        .number_string => |s| _ = c.lua_pushlstring(L, s.ptr, s.len),
        .string => |s| _ = c.lua_pushlstring(L, s.ptr, s.len),
        .array => |a| {
            c.lua_createtable(L, @intCast(a.items.len), 0);
            for (a.items, 1..) |item, i| {
                pushJson(L, item);
                c.lua_rawseti(L, -2, @intCast(i));
            }
        },
        .object => |o| {
            c.lua_createtable(L, 0, @intCast(o.count()));
            var it = o.iterator();
            while (it.next()) |kv| {
                _ = c.lua_pushlstring(L, kv.key_ptr.*.ptr, kv.key_ptr.*.len);
                pushJson(L, kv.value_ptr.*);
                c.lua_rawset(L, -3);
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Tests: the example plugins and tests/plugins/lua, through a real System.

const testing = std.testing;
const build_options = @import("build_options");
const system_mod = @import("system.zig");
const machine_file = @import("machine_file.zig");

const TestSys = struct {
    desc: machine_file.Machine,
    sys: *system_mod.System,
    log_buf: [4096]u8 = undefined,
    log: std.Io.Writer = undefined,
    out_buf: [256]u8 = undefined,
    out: std.Io.Writer = undefined,
    clock: u64 = 0,

    fn init(json: []const u8, plugins: []const []const u8) !*TestSys {
        const self = try testing.allocator.create(TestSys);
        errdefer testing.allocator.destroy(self);
        self.clock = 0;
        self.log = std.Io.Writer.fixed(&self.log_buf);
        self.out = std.Io.Writer.fixed(&self.out_buf);
        var mdiag = machine_file.Diagnostic{};
        self.desc = try machine_file.parse(testing.allocator, json, &mdiag);
        errdefer self.desc.deinit();
        var diag = system_mod.Diagnostic{};
        self.sys = system_mod.System.create(testing.allocator, &self.desc, .{
            .plugin_paths = plugins,
            .io = testing.io,
            .log_out = &self.log,
            .console = &self.out,
        }, &diag) catch |e| {
            std.debug.print("\nsystem setup failed: {t} {s} {s}\n", .{ e, diag.subjectText(), diag.lua.text() });
            return e;
        };
        self.sys.setClock(&self.clock);
        return self;
    }

    fn deinit(self: *TestSys) void {
        self.sys.destroy();
        self.desc.deinit();
        testing.allocator.destroy(self);
    }

    fn load(self: *TestSys, addr: u64) !u64 {
        return self.sys.space.load(addr, 4, .little);
    }

    fn store(self: *TestSys, addr: u64, v: u64) !void {
        return self.sys.space.store(addr, 4, .little, v);
    }
};

fn testdev() []const u8 {
    return build_options.lua_testdir ++ "/testdev.lua";
}

const regs_machine =
    \\{ "arch": "armv7m",
    \\  "memory": [ { "name": "flash", "kind": "rom", "base": 0, "size": "8K", "writes": "nvmc" },
    \\              { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
    \\  "peripherals": [
    \\    { "name": "r0", "plugin": "testdev", "model": "regs", "base": "0x40000000", "size": "0x100", "irq": 9,
    \\      "args": { "mode": "fast", "n": 7, "list": [1, 2, 3] } },
    \\    { "name": "nvmc", "plugin": "testdev", "model": "flash", "base": "0x40001000", "size": "0x100" },
    \\    { "name": "w", "plugin": "testdev", "model": "words", "base": "0x40002000", "size": "0x100" },
    \\    { "name": "c", "plugin": "testdev", "model": "custom", "base": "0x40003000", "size": "0x100" } ] }
;

test "the Lua UART prints, reports its flags and IDs, and maps its IRQ" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "u", "plugin": "uart", "model": "pl011", "base": "0x4000c000", "size": "0x1000", "irq": 5 } ] }
    , &.{build_options.lua_uart});
    defer ts.deinit();
    for ("hi\n") |ch| try ts.store(0x4000_c000, ch);
    try testing.expectEqualStrings("hi\n", ts.out.buffered());
    try testing.expectEqual(0x90, try ts.load(0x4000_c018));
    try testing.expectEqual(0x11, try ts.load(0x4000_cfe0));
    try testing.expectEqual(0xb1, try ts.load(0x4000_cffc));
    // IMSC enabling TX raises line 0 = IRQ 5 through the wired-OR.
    const Seen = struct {
        var irq: u32 = 0;
        var level = false;
        fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
            _ = ctx;
            _ = source;
            irq = i;
            level = l;
        }
    };
    ts.sys.setIrqSink(.{ .func = Seen.f });
    try ts.store(0x4000_c038, 0x20);
    try testing.expectEqual(5, Seen.irq);
    try testing.expect(Seen.level);
}

test "Lua: create sees dev and args, require loads siblings, the sandbox holds" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try testing.expectEqual(0x4000_0000, try ts.load(0x4000_0070));
    try testing.expectEqual(0x100, try ts.load(0x4000_0074));
    try testing.expectEqual(2, try ts.load(0x4000_0078)); // #"r0"
    try testing.expectEqual(10, try ts.load(0x4000_007c)); // 7 + #{1,2,3}
    try testing.expectEqual(42, try ts.load(0x4000_004c)); // helper.twice(21)
    try testing.expectEqual(1, try ts.load(0x4000_0050)); // no io/os/debug/load...
    try testing.expectEqual(0, try ts.load(0x4000_0054)); // require "../evil" refused
    try testing.expectEqual(0, try ts.load(0x4000_0058)); // collectgarbage("collect") refused
    try ts.sys.space.store(0x4000_0010, 8, .little, 0xdead_beef_1234);
    try testing.expectEqual(0xdead_beef_1234, try ts.sys.space.load(0x4000_0010, 8, .little));
}

test "Lua: error(\"bus\") is a bus error, any other error stops the run with a message" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try testing.expectError(error.BusError, ts.load(0x4000_003c));
    try testing.expect(ts.sys.failure.message() == null);
    try testing.expectError(error.PluginError, ts.load(0x4000_0040));
    const m = ts.sys.failure.message().?;
    try testing.expect(std.mem.indexOf(u8, m, "testdev: regs.read:") != null);
    try testing.expect(std.mem.indexOf(u8, m, "boom") != null);
    // The traceback went to the log.
    try testing.expect(std.mem.indexOf(u8, ts.log.buffered(), "stack traceback") != null);
}

test "Lua: a runaway callback is stopped by the instruction budget" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try testing.expectError(error.PluginError, ts.load(0x4000_0044));
    try testing.expect(std.mem.indexOf(u8, ts.sys.failure.message().?, "instruction budget") != null);
}

test "Lua: a non-integer read result is a script error" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try testing.expectError(error.PluginError, ts.load(0x4000_005c));
}

test "Lua: keyed timers tick, raise the IRQ, snapshot, and wake WFI" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try ts.store(0x4000_0064, 10); // key 3 at +10
    try ts.store(0x4000_006c, 20); // key 7 at +20
    try testing.expectEqual(10, ts.sys.nextDeadline().?);
    var saved = try ts.sys.saveDevices(testing.allocator);
    defer saved.deinit();
    ts.clock = 15;
    ts.sys.serviceTimers(15);
    try testing.expectEqual(4, try ts.load(0x4000_0038));
    try testing.expectEqual(20, ts.sys.nextDeadline().?);
    // Restore: both deadlines back, the tick count back to nothing.
    try ts.sys.restoreDevices(&saved);
    try testing.expectEqual(10, ts.sys.nextDeadline().?);
    try testing.expectEqual(0, try ts.load(0x4000_0038));
    // WFI skip-ahead ticks the soonest.
    try testing.expect(ts.sys.wakeSoonestTimer());
    try testing.expectEqual(4, try ts.load(0x4000_0038));
}

test "Lua: snapshots restore exactly -- X, then Y, then X again gives X's results" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try ts.store(0x4000_0068, 0); // cycles: self.cycle = self, nested.back = nested
    try ts.store(0x4000_0020, 5);
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();

    // Run "X": writes plus three draws from math.random.
    const X = struct {
        fn run(t: *TestSys) ![4]u64 {
            try t.store(0x4000_0020, 0x77);
            return .{ try t.load(0x4000_0048), try t.load(0x4000_0048), try t.load(0x4000_0048), try t.load(0x4000_0020) };
        }
    };
    const x1 = try X.run(ts);
    try ts.sys.restoreDevices(&snap);
    // "Y": something else entirely.
    _ = try ts.load(0x4000_0048);
    try ts.store(0x4000_0020, 0x99);
    try ts.store(0x4000_0024, 0x99);
    try ts.sys.restoreDevices(&snap);
    const x2 = try X.run(ts);
    try testing.expectEqual(x1, x2);
    // The restored state is the saved one: 0x24 was never written there.
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(0, try ts.load(0x4000_0024));
    try testing.expectEqual(5, try ts.load(0x4000_0020));
    // And saving again gives the same bytes as the first save.
    var snap2 = try ts.sys.saveDevices(testing.allocator);
    defer snap2.deinit();
    for (snap.blobs, snap2.blobs) |a, b| try testing.expectEqualSlices(u8, a.?, b.?);
}

test "Lua: a function in self cannot be snapshotted, and the error names the field" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try ts.store(0x4000_0060, 0); // self.cb = function
    try testing.expectError(error.Unsavable, ts.sys.saveDevices(testing.allocator));
    const m = ts.sys.failure.message().?;
    try testing.expect(std.mem.indexOf(u8, m, "self.cb") != null);
    try testing.expect(std.mem.indexOf(u8, m, "function") != null);
}

test "Lua: a model with save/restore snapshots through them" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try ts.store(0x4000_3000, 41);
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    try ts.store(0x4000_3000, 7);
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(41, try ts.load(0x4000_3000));
}

test "Lua: cold and warm resets reach the model" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try ts.store(0x4000_0000, 1);
    try ts.store(0x4000_0004, 2); // the "non-volatile" word
    ts.sys.reset(.warm);
    try testing.expectEqual(0, try ts.load(0x4000_0000));
    try testing.expectEqual(2, try ts.load(0x4000_0004));
    ts.sys.reset(.cold);
    try testing.expectEqual(0, try ts.load(0x4000_0004));
}

test "Lua: aligned32 delivery and a scripted flash controller" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    // Aligned: a byte and a straddling access still work.
    try testing.expectEqual(0x33, try ts.sys.space.load(0x4000_2001, 1, .little));
    try ts.sys.space.store(0x4000_2002, 4, .little, 0xaabb_ccdd);
    try testing.expectEqual(0xccdd_3344, try ts.load(0x4000_2000));
    try testing.expectEqual(0x1122_aabb, try ts.load(0x4000_2004));
    // Flash: a bus error until write-enabled, then NOR programming, then erase.
    try testing.expectError(error.BusError, ts.store(0x400, 0x1234_5678));
    try ts.store(0x4000_1000, 1);
    try ts.store(0x400, 0x1234_5678);
    try testing.expectEqual(0x1234_5678, try ts.load(0x400));
    try ts.store(0x4000_1000, 2);
    try ts.store(0x4000_1004, 0x410);
    try testing.expectEqual(0xffff_ffff, try ts.load(0x400));
}

test "Lua: a script that does not compile, or whose create fails, is a setup error with the message" {
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "x", "plugin": "bad_syntax.lua", "model": "m", "base": 0, "size": 4 } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = system_mod.Diagnostic{};
    try testing.expectError(system_mod.Error.PluginLoadFailed, system_mod.System.create(testing.allocator, &desc, .{
        .io = testing.io,
        .machine_dir = build_options.lua_testdir,
    }, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.lua.text(), "bad_syntax.lua:1") != null);

    var desc2 = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "x", "plugin": "bad_create.lua", "model": "m", "base": 0, "size": 4, "args": { "what": "gizmo" } } ] }
    , &mdiag);
    defer desc2.deinit();
    var diag2 = system_mod.Diagnostic{};
    try testing.expectError(error.CreateRefused, system_mod.System.create(testing.allocator, &desc2, .{
        .io = testing.io,
        .machine_dir = build_options.lua_testdir,
    }, &diag2));
    try testing.expect(std.mem.indexOf(u8, diag2.lua.text(), "no such thing: gizmo") != null);
}
