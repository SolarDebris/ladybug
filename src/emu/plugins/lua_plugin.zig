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
//! Containment. A script must not be able to hang, crash or exhaust
//! ladybug:
//!
//!   - Every callback runs under a budget of VM instructions and of wall
//!     time, checked by a count hook. Once exceeded the budget stays
//!     exceeded until control returns to ladybug: the hook then fires on
//!     every instruction and raises a sentinel error that `pcall`/`xpcall`
//!     (wrapped) re-raise, so a script cannot catch its way out.
//!   - Work done inside one C function, where no hook runs, is bounded:
//!     `string.rep` and the pattern subjects/patterns are size-capped, and
//!     `find`/`match`/`gmatch`/`gsub` first cost-check the whole operation
//!     with a step-counted port of Lua's matcher (lua_pattern.zig).
//!   - `setmetatable` refuses `__gc` (finalizers run with hooks off),
//!     `__close` and `__mode`; the string metatable is locked.
//!   - Memory is counted by the allocator and capped per script (64 MiB by
//!     default, `"memory_limit"` in the machine file).
//!   - Every host-side sequence of Lua calls runs in a protected call, so a
//!     memory error cannot reach Lua's panic (which would abort).
//!   - Snapshot copying is depth-limited.
//!
//! Sandbox: base (minus load, dofile, loadfile, and collectgarbage beyond
//! "count"), string, table, math, utf8, and a `require` that loads only
//! sibling `.lua` files (or ones in the script's `lib/`), as text. No io,
//! os, debug, package or coroutine.
//! `print` goes to ladybug's stderr. `math.random` is a per-instance
//! generator that is part of the snapshot. Lua's string-hash seed is fixed
//! at build time, so `pairs` over string and number keys visits in the same
//! order on every run.

const std = @import("std");
const hostcall = @import("../../core/host.zig");
const Allocator = std.mem.Allocator;

const hostio = @import("../io/hostio.zig");
const netdev = @import("../io/netdev.zig");
const usbdev = @import("../io/usbdev.zig");
const candev = @import("../io/candev.zig");
const device = @import("device.zig");
const Instance = device.Instance;
const space_mod = @import("../space.zig");
const AccessError = space_mod.AccessError;
const lua_pattern = @import("lua_pattern.zig");
const lua_bignum = @import("lua_bignum.zig");
test {
    _ = lua_pattern;
    _ = lua_bignum;
}

pub const c = @cImport({
    @cInclude("lua.h");
    @cInclude("lauxlib.h");
    @cInclude("lualib.h");
});

pub const State = c.lua_State;
pub const REGISTRY: c_int = -1_000_000 - 1000; // LUA_REGISTRYINDEX with LUAI_MAXSTACK 1000000

/// VM instructions between two runs of the budget hook.
const HOOK_EVERY = 10_000;
/// Default limits for one callback.
pub const Limits = struct {
    /// Hook runs: 10k instructions each, so 2000 is 20 million instructions.
    /// Far more than any register model needs; a loop that never ends hits it.
    ticks: i64 = 2_000,
    /// Wall time, for work the instruction count does not see.
    time_ns: u64 = 2 * std.time.ns_per_s,
    /// The Lua state's memory.
    memory: u64 = 64 << 20,
};
/// Largest string `string.rep` may build, and largest subject or pattern
/// the pattern functions accept.
const MAX_REP = 16 << 20;
const MAX_SUBJECT = 16 << 20;
const MAX_PATTERN = 4096;
/// Matcher steps one pattern operation may take.
const PATTERN_BUDGET = 20_000_000;
/// Subject length times needle length a plain `string.find` may take on.
const MAX_PLAIN_FIND_WORK = 1 << 28;
/// Deepest nesting a snapshot of `self` may have.
const MAX_SAVE_DEPTH = 200;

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
//
// `pub` where `src/analysis/lua_instr.zig` (analysis scripts, which run in this same
// sandbox) needs them.

pub fn pop(L: *State, n: c_int) void {
    c.lua_settop(L, -n - 1);
}

pub fn pcall(L: *State, nargs: c_int, nres: c_int, msgh: c_int) c_int {
    const prev = stall.enter(L);
    defer stall.leave(prev);
    return c.lua_pcallk(L, nargs, nres, msgh, 0, null);
}

/// The backstop for time spent inside one C function, where the count hook
/// never runs: `string.find` on big strings, `table.concat`, a sort's C
/// comparisons. A watchdog thread notices a callback that has made no
/// progress past its time limit and signals the emulation thread, whose
/// handler trips the budget and sets the hook to fire on the very next VM
/// instruction (`lua_sethook` is async-signal-safe) -- so the callback ends
/// as soon as control is back in Lua. Each call costs two atomic updates;
/// the thread wakes every 50 ms and signals only on a trip.
const stall = struct {
    const PERIOD_NS = 50 * std.time.ns_per_ms;
    const SIGNAL = std.posix.SIG.URG; // ignored by default: a late one is harmless

    /// Protected calls in progress, and a counter every entry and exit
    /// bumps: a watchdog that sees `depth > 0` and the same `seq` for the
    /// whole time limit has found a stall.
    var depth: std.atomic.Value(u32) = .init(0);
    var seq: std.atomic.Value(u64) = .init(0);
    /// The innermost running call's Lua thread, its script's time limit,
    /// and the emulation thread.
    var running: std.atomic.Value(?*State) = .init(null);
    var limit_ns: std.atomic.Value(u64) = .init(0);
    var target: std.c.pthread_t = undefined;
    /// The `seq` the watchdog tripped at; the handler acts only if it is
    /// still current (the callback it meant has not ended since).
    var trip_seq: std.atomic.Value(u64) = .init(std.math.maxInt(u64));
    /// Started in this process. A forked child (the AFL fork server's
    /// executions) has no watchdog thread and does not start one: its
    /// parent's timeout ends a stuck execution, and a thread per exec would
    /// cost more than the executions themselves.
    var started: bool = false;
    var forked_child: bool = false;

    fn enter(L: *State) ?*State {
        if (!started and !forked_child) start();
        // The thread running this call is the one to interrupt.
        target = std.c.pthread_self();
        const prev = running.load(.monotonic);
        running.store(L, .release);
        limit_ns.store(scriptOf(L).limits.time_ns, .release);
        _ = depth.fetchAdd(1, .release);
        _ = seq.fetchAdd(1, .release);
        return prev;
    }

    fn leave(prev: ?*State) void {
        _ = seq.fetchAdd(1, .release);
        _ = depth.fetchSub(1, .release);
        running.store(prev, .release);
    }

    fn start() void {
        started = true;
        var act = std.posix.Sigaction{
            .handler = .{ .handler = onSignal },
            .mask = std.posix.sigemptyset(),
            .flags = std.posix.SA.RESTART,
        };
        std.posix.sigaction(SIGNAL, &act, null);
        _ = std.c.pthread_atfork(null, null, forked);
        const t = std.Thread.spawn(.{}, watch, .{}) catch return;
        t.detach();
    }

    fn forked() callconv(.c) void {
        forked_child = true;
    }

    fn watch() void {
        var last: u64 = 0;
        var still: u64 = 0;
        while (true) {
            hostcall.sleepNs(PERIOD_NS);
            const now = seq.load(.acquire);
            if (depth.load(.acquire) == 0 or now != last) {
                last = now;
                still = 0;
                continue;
            }
            still += PERIOD_NS;
            if (still < limit_ns.load(.acquire)) continue;
            trip_seq.store(now, .release);
            _ = std.c.pthread_kill(target, SIGNAL);
            still = 0;
        }
    }

    fn onSignal(sig: std.posix.SIG) callconv(.c) void {
        _ = sig;
        if (seq.load(.acquire) != trip_seq.load(.acquire)) return;
        const L = running.load(.acquire) orelse return;
        const s = scriptOf(L);
        s.tripped = .time;
        s.hook_normal = false;
        c.lua_sethook(L, budgetHook, c.LUA_MASKCOUNT, 1);
    }
};

pub fn toSlice(L: *State, idx: c_int) ?[]const u8 {
    if (c.lua_type(L, idx) != c.LUA_TSTRING) return null;
    var len: usize = 0;
    const p = c.lua_tolstring(L, idx, &len) orelse return null;
    return p[0..len];
}

pub fn pushFn(L: *State, f: c.lua_CFunction) void {
    c.lua_pushcclosure(L, f, 0);
}

fn upvalue(i: c_int) c_int {
    return REGISTRY - i;
}

pub fn getRef(L: *State, ref: c_int) void {
    _ = c.lua_rawgeti(L, REGISTRY, ref);
}

/// The Script a lua_State belongs to, kept in the state's extra space.
fn scriptOf(L: ?*State) *Script {
    const extra: *?*Script = @ptrFromInt(@intFromPtr(L.?) - @sizeOf(*anyopaque));
    return extra.*.?;
}

fn nowNs() u64 {
    return hostcall.monotonicNs();
}

/// The error object a tripped budget raises. Its address is its identity.
var sentinel: u8 = 0;

fn isSentinel(L: *State, idx: c_int) bool {
    return c.lua_type(L, idx) == c.LUA_TLIGHTUSERDATA and c.lua_touserdata(L, idx) == @as(?*anyopaque, @ptrCast(&sentinel));
}

fn raiseSentinel(L: *State) c_int {
    c.lua_pushlightuserdata(L, &sentinel);
    return c.lua_error(L);
}

/// Run `f(ctx)` as a protected call: a Lua error (memory, most likely) comes
/// back as false with the message in `err`, instead of reaching Lua's panic.
pub fn protect(L: *State, f: c.lua_CFunction, ctx: *anyopaque, err: ?*Diagnostic) bool {
    pushFn(L, f);
    c.lua_pushlightuserdata(L, ctx);
    if (pcall(L, 1, 0, 0) == c.LUA_OK) return true;
    if (err) |d| d.set("{s}", .{toSlice(L, -1) orelse "Lua error in the host (out of memory?)"});
    pop(L, 1);
    return false;
}

pub fn ctxOf(comptime T: type, L: *State) *T {
    return @ptrCast(@alignCast(c.lua_touserdata(L, 1).?));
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

/// A Lua allocator that counts and caps the state's memory. A refused
/// allocation is a Lua memory error, raised where it happened.
const Memory = struct {
    used: u64 = 0,
    limit: u64,

    fn alloc(ud: ?*anyopaque, ptr: ?*anyopaque, osize: usize, nsize: usize) callconv(.c) ?*anyopaque {
        const self: *Memory = @ptrCast(@alignCast(ud.?));
        const old: u64 = if (ptr == null) 0 else osize;
        if (nsize == 0) {
            std.c.free(ptr);
            self.used -= old;
            return null;
        }
        if (nsize > old and self.used - old + nsize > self.limit) return null;
        const p = std.c.realloc(ptr, nsize) orelse return null;
        self.used = self.used - old + nsize;
        return p;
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
    limits: Limits,
    mem: Memory,
    /// The running callback's remaining hook ticks and its wall deadline.
    ticks: i64 = 0,
    deadline: u64 = 0,
    /// C-side loop steps charged (`charge`) short of one hook period.
    c_work: u64 = 0,
    /// Why the running callback was stopped, once it has been: sticky until
    /// control returns to ladybug.
    tripped: ?enum { instructions, time } = null,
    /// The hook is registered at its normal rate (not the post-trip 1).
    hook_normal: bool = false,

    /// How a host installs its own globals before the chunk runs (an
    /// analysis script's `on_pc`, `cpu`, `mem`): called with the sandbox
    /// built, inside a protected call.
    pub const Install = struct {
        ctx: *anyopaque,
        func: *const fn (ctx: *anyopaque, L: *State) void,
    };

    /// Load and run `path`, which must return the plugin table.
    pub fn load(gpa: Allocator, io: std.Io, path: []const u8, log_out: ?*std.Io.Writer, limits: Limits, diag: *Diagnostic) LoadError!*Script {
        return loadWith(gpa, io, path, log_out, limits, diag, null, true);
    }

    /// Load a scripted peer's script (linkpeer.zig): a plugin, in a state
    /// where no host address can be seen -- `tostring`, `print` and
    /// `string.format` give a table, function, userdata or thread as its
    /// type's name (its `__tostring` or `__name` if it has one), and `%p`
    /// is an error. A linked set's run must not depend on where the host
    /// put a table.
    pub fn loadPeer(gpa: Allocator, io: std.Io, path: []const u8, log_out: ?*std.Io.Writer, limits: Limits, diag: *Diagnostic) LoadError!*Script {
        var dummy: u8 = 0;
        return loadWith(gpa, io, path, log_out, limits, diag, .{ .ctx = &dummy, .func = hostBlind }, true);
    }

    const host_blind_lua =
        \\local type, rawtostring, getmetatable, rawget, rawprint = type, tostring, getmetatable, rawget, print
        \\local fmt, find, gsub, error = string.format, string.find, string.gsub, error
        \\local pack, unpack = table.pack, table.unpack
        \\local opaque = { table = true, ["function"] = true, userdata = true, thread = true }
        \\local function str(v)
        \\  local t = type(v)
        \\  if not opaque[t] then return rawtostring(v) end
        \\  local mt = getmetatable(v)
        \\  if type(mt) == "table" then
        \\    if rawget(mt, "__tostring") ~= nil then return rawtostring(v) end
        \\    local n = rawget(mt, "__name")
        \\    if type(n) == "string" then return n end
        \\  end
        \\  return t
        \\end
        \\tostring = str
        \\print = function(...)
        \\  local a = pack(...)
        \\  for i = 1, a.n do a[i] = str(a[i]) end
        \\  rawprint(unpack(a, 1, a.n))
        \\end
        \\string.format = function(f, ...)
        \\  if type(f) == "string" then
        \\    local plain = gsub(f, "%%%%", "")
        \\    if find(plain, "%%[-+ #0-9.]*p") then
        \\      error("string.format: %p is a host address, which a scripted peer may not see", 2)
        \\    end
        \\  end
        \\  local a = pack(...)
        \\  for i = 1, a.n do
        \\    if opaque[type(a[i])] then a[i] = str(a[i]) end
        \\  end
        \\  return fmt(f, unpack(a, 1, a.n))
        \\end
    ;

    fn hostBlind(_: *anyopaque, L: *State) void {
        if (c.luaL_loadbufferx(L, host_blind_lua.ptr, host_blind_lua.len, "=peer", "t") != c.LUA_OK) _ = c.lua_error(L);
        c.lua_callk(L, 0, 0, 0, null);
    }

    /// Load an analysis script (`emu --script`): the same sandbox and the
    /// same budgets, but the chunk returns nothing and `install` puts the
    /// host's globals in place first.
    pub fn loadAnalysis(gpa: Allocator, io: std.Io, path: []const u8, log_out: ?*std.Io.Writer, limits: Limits, diag: *Diagnostic, install: Install) LoadError!*Script {
        return loadWith(gpa, io, path, log_out, limits, diag, install, false);
    }

    fn loadWith(gpa: Allocator, io: std.Io, path: []const u8, log_out: ?*std.Io.Writer, limits: Limits, diag: *Diagnostic, install: ?Install, want_table: bool) LoadError!*Script {
        const src = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 22)) catch |e| {
            diag.set("cannot read {s}: {t}", .{ path, e });
            return LoadError.ReadFailed;
        };
        defer gpa.free(src);

        const self = try gpa.create(Script);
        errdefer gpa.destroy(self);
        self.* = .{
            .gpa = gpa,
            .io = io,
            .L = undefined,
            .path = try gpa.dupe(u8, path),
            .dir = undefined,
            .name = &.{},
            .models_ref = c.LUA_NOREF,
            .loaded_ref = c.LUA_NOREF,
            .log_out = log_out,
            .limits = limits,
            .mem = .{ .limit = limits.memory },
        };
        errdefer gpa.free(self.path);
        self.dir = try gpa.dupe(u8, std.fs.path.dirname(path) orelse ".");
        errdefer gpa.free(self.dir);
        const L = c.lua_newstate(Memory.alloc, &self.mem) orelse return error.OutOfMemory;
        self.L = L;
        errdefer c.lua_close(L);
        const extra: *?*Script = @ptrFromInt(@intFromPtr(L) - @sizeOf(*anyopaque));
        extra.* = self;
        _ = c.lua_atpanic(L, panicHandler);

        self.armBudget();
        if (!protect(L, openSandbox, self, diag)) return LoadError.ScriptFailed;
        if (install) |ins| {
            var h = InstallHost{ .script = self, .install = ins };
            self.armBudget();
            if (!protect(L, InstallHost.run, &h, diag)) return LoadError.ScriptFailed;
        }

        // Load (as text only: no precompiled bytecode) and run the chunk.
        pushFn(L, msgHandler);
        const base = std.fs.path.basename(path);
        var chunk_buf: [256]u8 = undefined;
        const chunk = std.fmt.bufPrintZ(&chunk_buf, "@{s}", .{base}) catch "@plugin.lua";
        if (c.luaL_loadbufferx(L, src.ptr, src.len, chunk.ptr, "t") != c.LUA_OK) {
            diag.set("{s}", .{toSlice(L, -1) orelse "does not compile"});
            return LoadError.ScriptFailed;
        }
        self.armBudget();
        if (pcall(L, 0, if (want_table) 1 else 0, -2) != c.LUA_OK) {
            const msg = self.errorText(-1);
            diag.set("{s}", .{firstLine(msg)});
            self.logTrace(msg);
            return LoadError.ScriptFailed;
        }
        if (!want_table) {
            pop(L, 1); // the message handler
            return self;
        }
        // Check the plugin table and keep its models, protected.
        var v = Validate{ .script = self, .diag = diag };
        self.armBudget();
        pushFn(L, Validate.run);
        c.lua_pushvalue(L, -2); // the plugin table
        c.lua_pushlightuserdata(L, &v);
        if (pcall(L, 2, 0, 0) != c.LUA_OK) {
            diag.set("{s}", .{toSlice(L, -1) orelse "Lua error while checking the plugin table"});
            return LoadError.ScriptFailed;
        }
        if (!v.ok) return LoadError.ScriptFailed;
        errdefer gpa.free(self.name);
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

    /// Raise the memory limit (a later peripheral asked for more).
    pub fn raiseMemoryLimit(self: *Script, limit: u64) void {
        self.mem.limit = @max(self.mem.limit, limit);
    }

    /// Reset the per-callback budget: instructions, time, and the trip.
    /// Cheap on purpose -- it runs on every MMIO access: the wall-clock
    /// deadline is only started by the first hook run (a callback that ends
    /// within 10k instructions never reads the clock), and the hook is only
    /// re-registered after a trip left it firing every instruction.
    /// Start a callback's budget of VM instructions and wall time.
    pub fn arm(self: *Script) void {
        self.armBudget();
    }

    fn armBudget(self: *Script) void {
        self.ticks = self.limits.ticks;
        self.deadline = 0;
        self.c_work = 0;
        if (self.tripped != null or !self.hook_normal) {
            self.tripped = null;
            c.lua_sethook(self.L, budgetHook, c.LUA_MASKCOUNT, HOOK_EVERY);
            self.hook_normal = true;
        }
    }

    /// The text of an error at `idx`, with a tripped budget explained.
    fn errorText(self: *Script, idx: c_int) []const u8 {
        if (self.tripped) |t| return switch (t) {
            .instructions => "instruction budget exceeded (a runaway loop?)",
            .time => "time limit exceeded (a runaway computation?)",
        };
        return toSlice(self.L, idx) orelse "(error object is not a string)";
    }

    const Validate = struct {
        script: *Script,
        diag: *Diagnostic,
        ok: bool = false,

        /// Called with (table, ctx).
        fn run(L0: ?*State) callconv(.c) c_int {
            const L = L0.?;
            const v: *Validate = @ptrCast(@alignCast(c.lua_touserdata(L, 2).?));
            c.lua_settop(L, 1); // the plugin table
            return v.check(L);
        }

        fn check(v: *Validate, L: *State) c_int {
            const s = v.script;
            const base = std.fs.path.basename(s.path);
            if (c.lua_type(L, 1) != c.LUA_TTABLE) {
                v.diag.set("{s} must return a table {{ name = ..., models = {{ ... }} }}", .{base});
                return 0;
            }
            _ = c.lua_pushstring(L, "name");
            if (c.lua_rawget(L, -2) != c.LUA_TSTRING) {
                v.diag.set("{s}: the returned table has no string `name`", .{base});
                return 0;
            }
            s.name = s.gpa.dupe(u8, toSlice(L, -1).?) catch {
                v.diag.set("out of memory", .{});
                return 0;
            };
            pop(L, 1);
            _ = c.lua_pushstring(L, "models");
            if (c.lua_rawget(L, -2) != c.LUA_TTABLE) {
                v.diag.set("{s}: the returned table has no `models` table", .{base});
                return 0;
            }
            // Every model is a table with at least read and write.
            c.lua_pushnil(L);
            while (c.lua_next(L, -2) != 0) {
                const mname = toSlice(L, -2) orelse "?";
                var ok = c.lua_type(L, -1) == c.LUA_TTABLE;
                if (ok) {
                    _ = c.lua_pushstring(L, "read");
                    ok = c.lua_rawget(L, -2) == c.LUA_TFUNCTION;
                    pop(L, 1);
                    _ = c.lua_pushstring(L, "write");
                    ok = ok and c.lua_rawget(L, -2) == c.LUA_TFUNCTION;
                    pop(L, 1);
                }
                if (!ok) {
                    v.diag.set("{s}: model '{s}' must be a table with read and write functions", .{ base, mname });
                    return 0;
                }
                pop(L, 1);
            }
            s.models_ref = c.luaL_ref(L, REGISTRY);
            v.ok = true;
            return 0;
        }
    };

    /// Does the script provide model `model`?
    pub fn hasModel(self: *Script, model: []const u8) bool {
        const Ctx = struct {
            s: *Script,
            model: []const u8,
            found: bool = false,
            fn run(L0: ?*State) callconv(.c) c_int {
                const L = L0.?;
                const x = ctxOf(@This(), L);
                getRef(L, x.s.models_ref);
                _ = c.lua_pushlstring(L, x.model.ptr, x.model.len);
                x.found = c.lua_rawget(L, -2) == c.LUA_TTABLE;
                return 0;
            }
        };
        var x = Ctx{ .s = self, .model = model };
        return protect(self.L, Ctx.run, &x, null) and x.found;
    }

    /// The model names, space-separated, for an error message.
    pub fn modelNames(self: *Script, w: *std.Io.Writer) void {
        const Ctx = struct {
            s: *Script,
            w: *std.Io.Writer,
            fn run(L0: ?*State) callconv(.c) c_int {
                const L = L0.?;
                const x = ctxOf(@This(), L);
                getRef(L, x.s.models_ref);
                c.lua_pushnil(L);
                while (c.lua_next(L, -2) != 0) {
                    if (toSlice(L, -2)) |n| x.w.print(" {s}", .{n}) catch {};
                    pop(L, 1);
                }
                return 0;
            }
        };
        var x = Ctx{ .s = self, .w = w };
        _ = protect(self.L, Ctx.run, &x, null);
    }

    /// Make an instance of `model`, with the machine file's `args_json`.
    pub fn createInstance(self: *Script, gpa: Allocator, model: []const u8, host: device.Host, args_json: []const u8, diag: *Diagnostic) Instance.CreateError!*Instance {
        return Instance.create(gpa, host, LuaDev.Init{ .script = self, .model = model, .args_json = args_json, .diag = diag }, LuaDev.init);
    }

    const InstallHost = struct {
        script: *Script,
        install: Install,

        fn run(L0: ?*State) callconv(.c) c_int {
            const self = ctxOf(InstallHost, L0.?);
            self.install.func(self.install.ctx, L0.?);
            return 0;
        }
    };

    fn logTrace(self: *Script, msg: ?[]const u8) void {
        const w = self.log_out orelse return;
        w.print("[{s}] {s}\n", .{ std.fs.path.basename(self.path), msg orelse "(no message)" }) catch {};
        w.flush() catch {};
    }

    /// The sandbox, by allowlist (PLAN.md M32 BUG-5). Each library is opened,
    /// then every name not in its `keep` list below is removed, so a name
    /// the stock libraries gain (or one nobody vetted) is absent rather
    /// than present by default. What stays was checked for work a script
    /// can start in one C call, where neither the count hook nor the stall
    /// watchdog (which acts only on the next VM instruction) can stop it:
    ///
    /// - O(1), or linear in strings that already fit the memory cap, so one
    ///   call ends in milliseconds and a loop of them is the watchdog's:
    ///   the base functions kept, `math`, `utf8`, `string` but `dump`
    ///   (bytecode, of no use without `load`) and the ones below.
    /// - Wrapped: `string.find/match/gmatch/gsub` (cost-checked patterns),
    ///   `string.rep` (size cap; an empty result is answered without the
    ///   original's 2^40 zero-byte copies), `setmetatable` and `rawset`
    ///   (the metatable rules, at `luaSetmetatable`).
    /// - `table`: each function's element loop is charged to the
    ///   instruction budget before it runs (`charge`): `move` and `concat`
    ///   by their explicit bounds, `insert` and `remove` (ported, so `#t`
    ///   is read once) by the elements they shift, `unpack` by its count,
    ///   `sort` per comparison (its comparator is wrapped). `#t` is
    ///   whatever a `__len` returns, so it alone bounds nothing.
    /// - Replaced: `pcall`, `xpcall`, `print`, `collectgarbage`, `require`,
    ///   `math.random`, `math.randomseed`. Not opened at all: io, os,
    ///   debug, coroutine, package.
    fn openSandbox(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const self = ctxOf(Script, L);
        const libs = [_]struct { [*:0]const u8, c.lua_CFunction, []const []const u8 }{
            .{ "_G", c.luaopen_base, &.{
                "_G",       "_VERSION", "assert", "error",  "getmetatable", "ipairs",       "next",     "pairs",
                "rawequal", "rawlen",   "rawget", "rawset", "select",       "setmetatable", "tonumber", "tostring",
                "type",     "string",   "table",  "math",   "utf8",
            } },
            .{ "string", c.luaopen_string, &.{
                "byte",  "char", "find",    "format", "gmatch", "gsub", "len",      "lower",
                "match", "rep",  "reverse", "sub",    "upper",  "pack", "packsize", "unpack",
            } },
            .{ "table", c.luaopen_table, &.{ "concat", "insert", "move", "pack", "remove", "sort", "unpack" } },
            .{ "math", c.luaopen_math, &.{
                "abs",  "acos", "asin", "atan",       "ceil",       "cos",    "deg",        "exp", "tointeger", "floor",
                "fmod", "ult",  "log",  "max",        "min",        "modf",   "rad",        "sin", "sqrt",      "tan",
                "type", "pi",   "huge", "maxinteger", "mininteger", "random", "randomseed",
            } },
            .{ "utf8", c.luaopen_utf8, &.{ "char", "charpattern", "codepoint", "codes", "len", "offset" } },
        };
        for (libs) |l| {
            c.luaL_requiref(L, l[0], l[1], 1);
            pop(L, 1);
        }
        for (libs) |l| {
            if (std.mem.eql(u8, std.mem.span(l[0]), "_G"))
                _ = c.lua_rawgeti(L, REGISTRY, c.LUA_RIDX_GLOBALS)
            else
                _ = c.lua_getglobal(L, l[0]);
            pruneTo(L, l[2]);
            pop(L, 1);
        }
        pushFn(L, luaCollect);
        c.lua_setglobal(L, "collectgarbage");
        pushFn(L, luaPrint);
        c.lua_setglobal(L, "print");
        c.lua_createtable(L, 0, 0);
        self.loaded_ref = c.luaL_ref(L, REGISTRY);
        pushFn(L, luaRequire);
        c.lua_setglobal(L, "require");
        // pcall/xpcall that cannot swallow a tripped budget.
        pushFn(L, luaPcall);
        c.lua_setglobal(L, "pcall");
        pushFn(L, luaXpcall);
        c.lua_setglobal(L, "xpcall");
        // setmetatable without finalizers, to-be-closed or weak tables, now
        // or later: the guard every metatable is given (luaSetmetatable).
        _ = c.lua_getglobal(L, "setmetatable");
        c.lua_createtable(L, 0, 2);
        pushFn(L, guardNewindex);
        c.lua_setfield(L, -2, "__newindex");
        _ = c.lua_pushstring(L, "locked metatable");
        c.lua_setfield(L, -2, "__metatable");
        c.lua_pushcclosure(L, luaSetmetatable, 2);
        c.lua_setglobal(L, "setmetatable");
        _ = c.lua_getglobal(L, "rawset");
        c.lua_pushcclosure(L, luaRawset, 1);
        c.lua_setglobal(L, "rawset");
        // table: every C-side element loop charged to the budget.
        _ = c.lua_getglobal(L, "table");
        for ([_]struct { [*:0]const u8, c.lua_CFunction }{
            .{ "move", tabMove },
            .{ "concat", tabConcat },
            .{ "unpack", tabUnpack },
            .{ "sort", tabSort },
            .{ "insert", tabInsert },
            .{ "remove", tabRemove },
        }) |w| {
            _ = c.lua_getfield(L, -1, w[0]);
            c.lua_pushcclosure(L, w[1], 1);
            c.lua_setfield(L, -2, w[0]);
        }
        pop(L, 1);
        // math.random: per instance, snapshotted.
        _ = c.lua_getglobal(L, "math");
        pushFn(L, luaRandom);
        c.lua_setfield(L, -2, "random");
        pushFn(L, luaRandomseed);
        c.lua_setfield(L, -2, "randomseed");
        pop(L, 1);
        // string: cost-checked patterns, a capped rep, a locked metatable.
        _ = c.lua_getglobal(L, "string");
        for ([_]struct { [*:0]const u8, c.lua_CFunction }{
            .{ "find", strFind },
            .{ "match", strMatch },
            .{ "gmatch", strGmatch },
            .{ "gsub", strGsub },
            .{ "rep", strRep },
        }) |w| {
            _ = c.lua_getfield(L, -1, w[0]);
            c.lua_pushcclosure(L, w[1], 1);
            c.lua_setfield(L, -2, w[0]);
        }
        pop(L, 1);
        // bignum: unsigned big-number arithmetic (lua_bignum.zig).
        c.lua_createtable(L, 0, 3);
        pushFn(L, bignumMul);
        c.lua_setfield(L, -2, "mul");
        pushFn(L, bignumMulm);
        c.lua_setfield(L, -2, "mulm");
        pushFn(L, bignumPowm);
        c.lua_setfield(L, -2, "powm");
        c.lua_setglobal(L, "bignum");
        _ = c.lua_pushstring(L, "");
        if (c.lua_getmetatable(L, -1) != 0) {
            _ = c.lua_pushstring(L, "string");
            c.lua_setfield(L, -2, "__metatable");
            pop(L, 1);
        }
        pop(L, 1);
        return 0;
    }

    fn rngNow(self: *Script) *Rng {
        return if (self.current) |d| &d.rng else &self.rng;
    }
};

fn bignumOp(L: *State, op: lua_bignum.Op) c_int {
    var la: usize = 0;
    var lb: usize = 0;
    var lm: usize = 0;
    const a = c.luaL_checklstring(L, 1, &la);
    const b = c.luaL_checklstring(L, 2, &lb);
    const m: [*c]const u8 = if (op == .mul) "" else c.luaL_checklstring(L, 3, &lm);
    var out: [2 * lua_bignum.max_bytes]u8 = undefined;
    const r = lua_bignum.run(op, a[0..la], b[0..lb], m[0..lm], &out) orelse
        return c.luaL_error(L, "bignum: an operand is longer than %d bytes", @as(c_int, lua_bignum.max_bytes));
    _ = c.lua_pushlstring(L, r.ptr, r.len);
    return 1;
}
fn bignumMul(L0: ?*State) callconv(.c) c_int {
    return bignumOp(L0.?, .mul);
}
fn bignumMulm(L0: ?*State) callconv(.c) c_int {
    return bignumOp(L0.?, .mulm);
}
fn bignumPowm(L0: ?*State) callconv(.c) c_int {
    return bignumOp(L0.?, .powm);
}

fn firstLine(s: []const u8) []const u8 {
    return s[0 .. std.mem.indexOfScalar(u8, s, '\n') orelse s.len];
}

/// Is a Lua error message a bus-error request, `error("bus")`?
fn isBusError(msg: []const u8) bool {
    return std.mem.eql(u8, msg, "bus") or std.mem.endsWith(u8, msg, ": bus");
}

/// The error handler every call runs under: a bus-error request passes
/// through untouched (marked), a tripped budget passes as the sentinel,
/// anything else gets a traceback.
fn msgHandler(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    if (isSentinel(L, 1)) return 1;
    const msg = toSlice(L, 1) orelse "(error object is not a string)";
    if (isBusError(msg)) {
        _ = c.lua_pushstring(L, "\x01bus");
        return 1;
    }
    c.luaL_traceback(L, L, c.lua_tolstring(L, 1, null) orelse "(error object is not a string)", 1);
    return 1;
}

/// Lua's last resort for an error outside any protected call. Every host
/// sequence is protected, so this should be unreachable; if it is not, say
/// which plugin before Lua aborts.
fn panicHandler(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const s = scriptOf(L);
    std.debug.print("ladybug: unprotected Lua error in plugin {s}: {s}\n", .{ std.fs.path.basename(s.path), toSlice(L, -1) orelse "?" });
    return 0;
}

fn budgetHook(L0: ?*State, ar: ?*c.lua_Debug) callconv(.c) void {
    _ = ar;
    const L = L0.?;
    const s = scriptOf(L);
    if (s.tripped == null) {
        s.ticks -= 1;
        const now = nowNs();
        if (s.deadline == 0) s.deadline = now +| s.limits.time_ns;
        if (s.ticks <= 0) {
            s.tripped = .instructions;
        } else if (now > s.deadline) s.tripped = .time;
    }
    if (s.tripped != null) {
        // Sticky: every instruction from here raises again, so neither a
        // pcall nor an error handler can keep the script running.
        s.hook_normal = false;
        c.lua_sethook(L, budgetHook, c.LUA_MASKCOUNT, 1);
        _ = raiseSentinel(L);
    }
}

fn luaPcall(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    c.luaL_checkany(L, 1);
    const n = c.lua_gettop(L);
    const st = pcall(L, n - 1, c.LUA_MULTRET, 0);
    if (st != c.LUA_OK and (scriptOf(L).tripped != null or isSentinel(L, -1))) return raiseSentinel(L);
    c.lua_pushboolean(L, @intFromBool(st == c.LUA_OK));
    c.lua_rotate(L, 1, 1);
    return c.lua_gettop(L);
}

fn luaXpcall(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const n = c.lua_gettop(L);
    c.luaL_checktype(L, 2, c.LUA_TFUNCTION);
    // Wrap the handler: once the budget has tripped it must not run at all
    // (it would run with hooks off, inside the hook's error).
    c.lua_pushvalue(L, 2);
    c.lua_pushcclosure(L, xpcallHandler, 1);
    c.lua_copy(L, -1, 2);
    pop(L, 1);
    // f, h, args... -> h, f, args...
    c.lua_pushvalue(L, 2);
    c.lua_rotate(L, 1, 1); // h, f, h, args...
    c.lua_rotate(L, 3, -1); // h, f, args..., h
    pop(L, 1); // h, f, args...
    const st = pcall(L, n - 2, c.LUA_MULTRET, 1);
    if (st != c.LUA_OK and (scriptOf(L).tripped != null or isSentinel(L, -1))) return raiseSentinel(L);
    c.lua_pushboolean(L, @intFromBool(st == c.LUA_OK));
    c.lua_copy(L, -1, 1); // the status replaces the handler
    pop(L, 1);
    return c.lua_gettop(L);
}

fn xpcallHandler(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    if (scriptOf(L).tripped != null or isSentinel(L, 1)) {
        c.lua_pushlightuserdata(L, &sentinel);
        return 1;
    }
    c.lua_pushvalue(L, upvalue(1));
    c.lua_rotate(L, 1, 1);
    c.lua_callk(L, c.lua_gettop(L) - 1, 1, 0, null);
    return 1;
}

/// Remove from the table on top of the stack every key not in `keep`.
/// (Clearing a field during `lua_next` is allowed.)
fn pruneTo(L: *State, keep: []const []const u8) void {
    const t = c.lua_gettop(L);
    c.lua_pushnil(L);
    while (c.lua_next(L, t) != 0) {
        pop(L, 1);
        const kept = if (toSlice(L, -1)) |k| for (keep) |n| {
            if (std.mem.eql(u8, k, n)) break true;
        } else false else false;
        if (!kept) {
            c.lua_pushvalue(L, -1);
            c.lua_pushnil(L);
            c.lua_rawset(L, t);
        }
    }
}

/// Charge `work` C-side loop steps to the running callback's instruction
/// budget, one step for one VM instruction, before the loop runs: a
/// function whose loop the count hook cannot see (table.move's 2^40
/// lua_geti/lua_seti pairs) must not get it for free. A remainder below
/// one hook period is carried, so many small calls add up. Raises the
/// budget error when the budget is spent.
fn charge(L: *State, work: u64) void {
    const s = scriptOf(L);
    const total = s.c_work +| work;
    const ticks = total / HOOK_EVERY;
    s.c_work = total % HOOK_EVERY;
    if (s.tripped == null and ticks < @as(u64, @intCast(@max(s.ticks, 0)))) {
        s.ticks -= @intCast(ticks);
        return;
    }
    if (s.tripped == null) s.tripped = .instructions;
    s.hook_normal = false;
    c.lua_sethook(L, budgetHook, c.LUA_MASKCOUNT, 1);
    _ = raiseSentinel(L);
}

/// The metamethods a plugin may not use: a finalizer runs with hooks off
/// (no budget), `__close` likewise at unwinding, and a weak table makes a
/// model's state depend on when the collector ran -- which a snapshot
/// restore or a fuzz replay does not reproduce.
const forbidden_meta = [_][*:0]const u8{ "__gc", "__close", "__mode" };

/// The forbidden metamethod name the value at `idx` is, if it is one.
fn forbiddenKey(L: *State, idx: c_int) ?[*:0]const u8 {
    const k = toSlice(L, idx) orelse return null;
    for (forbidden_meta) |f| if (std.mem.eql(u8, k, std.mem.span(f))) return f;
    return null;
}

/// setmetatable(t, mt), with the rules on `mt` enforced where Lua reads
/// them, not only now.
///
/// Lua reads `__gc` once, here (an object is marked for finalization by
/// lua_setmetatable; a `__gc` added later is never seen). But `__mode` is
/// read by every collection and `__close` whenever a to-be-closed variable
/// takes the value, so a metatable must not be able to gain them later.
/// A table gains a key by an assignment to an absent key, which consults
/// its metatable's `__newindex`, by `rawset`, or by a C function (none of
/// the sandbox's writes string keys into a script's table). So:
///   - `mt` may not hold any of the three now (a raw check);
///   - `mt` gets the guard as its own metatable: its `__newindex` refuses
///     the three and stores anything else raw, and its `__metatable` locks
///     it (setmetatable(mt, x) is "cannot change a protected metatable",
///     getmetatable(mt) a string), so it stays for the table's life;
///   - `rawset` refuses the three as keys on any table (luaRawset);
///   - an `mt` that already has a metatable of its own (other than the
///     guard: it has been a metatable before) is refused, since the guard
///     cannot be put in its place. Inheritance through a chain of
///     metatables is the one idiom this costs; no shipped plugin uses it.
/// The guard is upvalue 2, the stock setmetatable upvalue 1.
fn luaSetmetatable(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    if (c.lua_type(L, 2) == c.LUA_TTABLE) {
        for (forbidden_meta) |k| {
            _ = c.lua_pushstring(L, k);
            const t = c.lua_rawget(L, 2);
            pop(L, 1);
            if (t != c.LUA_TNIL) return c.luaL_error(L, "setmetatable: %s is not available to plugins", k);
        }
        if (c.lua_getmetatable(L, 2) != 0) {
            const guarded = c.lua_rawequal(L, -1, upvalue(2)) != 0;
            pop(L, 1);
            if (!guarded) return c.luaL_error(L, "setmetatable: a table with its own metatable cannot be a metatable in a plugin");
        } else {
            c.lua_pushvalue(L, upvalue(2));
            _ = c.lua_setmetatable(L, 2);
        }
    }
    c.lua_pushvalue(L, upvalue(1));
    c.lua_rotate(L, 1, 1);
    c.lua_callk(L, c.lua_gettop(L) - 1, 1, 0, null);
    return 1;
}

/// The guard's __newindex(t, k, v): a metatable gains no forbidden key.
fn guardNewindex(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    if (forbiddenKey(L, 2)) |k| return c.luaL_error(L, "%s is not available to plugins (on a metatable)", k);
    c.lua_settop(L, 3);
    c.lua_rawset(L, 1);
    return 0;
}

/// rawset(t, k, v) that cannot add a forbidden metamethod behind the guard.
fn luaRawset(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    if (forbiddenKey(L, 2)) |k| return c.luaL_error(L, "rawset: %s is not available to plugins", k);
    return callOriginal(L);
}

// -- the table library, its C-side loops charged ---------------------------------

const TAB_R = 1;
const TAB_W = 2;
const TAB_L = 4;

/// ltablib.c's checktab: a table, or something with the metamethods `what`
/// needs.
fn checkTab(L: *State, arg: c_int, what: u8) void {
    if (c.lua_type(L, arg) == c.LUA_TTABLE) return;
    var ok = c.lua_getmetatable(L, arg) != 0;
    var n: c_int = 1;
    for ([_]struct { u8, [*:0]const u8 }{ .{ TAB_R, "__index" }, .{ TAB_W, "__newindex" }, .{ TAB_L, "__len" } }) |f| {
        if (ok and what & f[0] != 0) {
            _ = c.lua_pushstring(L, f[1]);
            n += 1;
            ok = c.lua_rawget(L, -n) != c.LUA_TNIL;
        }
    }
    if (ok) pop(L, n) else c.luaL_checktype(L, arg, c.LUA_TTABLE);
}

/// `hi - lo + 1` elements, 0 for an empty range, saturating.
fn countOf(lo: i64, hi: i64) u64 {
    if (hi < lo) return 0;
    return @as(u64, @bitCast(hi -% lo)) +| 1;
}

/// Replace argument `arg` with the integer `v`.
fn setArgInt(L: *State, arg: c_int, v: i64) void {
    if (c.lua_gettop(L) < arg) c.lua_settop(L, arg);
    c.lua_pushinteger(L, v);
    c.lua_copy(L, -1, arg);
    pop(L, 1);
}

fn tabMove(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const f = c.luaL_checkinteger(L, 2);
    const e = c.luaL_checkinteger(L, 3);
    // The original refuses (cheaply) a range whose count overflows.
    if (e >= f and (f > 0 or e < std.math.maxInt(i64) + f)) charge(L, countOf(f, e));
    return callOriginal(L);
}

/// The bounds read once here and handed to the original, so it does not
/// read `#t` for itself (its own `#t` read is ignored once j is given).
fn tabConcat(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const last: i64 = if (c.lua_type(L, 4) <= c.LUA_TNIL) blk: {
        checkTab(L, 1, TAB_R | TAB_L);
        break :blk c.luaL_len(L, 1);
    } else c.luaL_checkinteger(L, 4);
    const i = c.luaL_optinteger(L, 3, 1);
    charge(L, countOf(i, last));
    setArgInt(L, 4, last);
    return callOriginal(L);
}

fn tabUnpack(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const i = c.luaL_optinteger(L, 2, 1);
    const e: i64 = if (c.lua_type(L, 3) <= c.LUA_TNIL) c.luaL_len(L, 1) else c.luaL_checkinteger(L, 3);
    // Past the stack's limit the original refuses before its loop.
    charge(L, @min(countOf(i, e), 1_000_000));
    setArgInt(L, 3, e);
    return callOriginal(L);
}

/// sort, with every comparison charged: the comparator (or `<`) goes
/// through sortLess, so the quicksort's loops -- each step a comparison --
/// are paid for whatever `#t` the original reads.
fn tabSort(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    if (c.lua_type(L, 2) > c.LUA_TNIL) c.luaL_checktype(L, 2, c.LUA_TFUNCTION);
    c.lua_settop(L, 2);
    c.lua_pushvalue(L, 2);
    c.lua_pushcclosure(L, sortLess, 1);
    c.lua_copy(L, -1, 2);
    pop(L, 1);
    return callOriginal(L);
}

fn sortLess(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    charge(L, 1);
    if (c.lua_type(L, upvalue(1)) == c.LUA_TNIL) {
        c.lua_pushboolean(L, c.lua_compare(L, 1, 2, c.LUA_OPLT));
        return 1;
    }
    c.lua_settop(L, 2);
    c.lua_pushvalue(L, upvalue(1));
    c.lua_rotate(L, 1, 1);
    c.lua_callk(L, 2, 1, 0, null);
    return 1;
}

/// ltablib.c's tinsert, `#t` read once and the shift charged.
fn tabInsert(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    checkTab(L, 1, TAB_RW_L);
    const e = c.luaL_len(L, 1) +% 1; // first empty element
    var pos = e;
    switch (c.lua_gettop(L)) {
        2 => {},
        3 => {
            pos = c.luaL_checkinteger(L, 2);
            if (@as(u64, @bitCast(pos)) -% 1 >= @as(u64, @bitCast(e)))
                return c.luaL_argerror(L, 2, "position out of bounds");
            if (e > pos) charge(L, @bitCast(e -% pos));
            var i = e;
            while (i > pos) : (i -= 1) {
                _ = c.lua_geti(L, 1, i - 1);
                c.lua_seti(L, 1, i); // t[i] = t[i - 1]
            }
        },
        else => return c.luaL_error(L, "wrong number of arguments to 'insert'"),
    }
    c.lua_seti(L, 1, pos); // t[pos] = v
    return 0;
}

/// ltablib.c's tremove, `#t` read once and the shift charged.
fn tabRemove(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    checkTab(L, 1, TAB_RW_L);
    const size = c.luaL_len(L, 1);
    var pos = c.luaL_optinteger(L, 2, size);
    if (pos != size and @as(u64, @bitCast(pos)) -% 1 > @as(u64, @bitCast(size)))
        return c.luaL_argerror(L, 2, "position out of bounds");
    _ = c.lua_geti(L, 1, pos); // result = t[pos]
    if (size > pos) charge(L, @bitCast(size -% pos));
    while (pos < size) : (pos += 1) {
        _ = c.lua_geti(L, 1, pos + 1);
        c.lua_seti(L, 1, pos); // t[pos] = t[pos + 1]
    }
    c.lua_pushnil(L);
    c.lua_seti(L, 1, pos); // remove entry t[pos]
    return 1;
}

const TAB_RW_L = TAB_R | TAB_W | TAB_L;

fn luaPrint(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const s = scriptOf(L);
    const w = s.log_out orelse return 0;
    const n = c.lua_gettop(L);
    const who = if (s.current) |d| d.inst.host.instance_name else std.fs.path.basename(s.path);
    w.print("[{s}]", .{who}) catch {};
    var i: c_int = 1;
    while (i <= n) : (i += 1) {
        const t = c.luaL_tolstring(L, i, null);
        w.print(" {s}", .{std.mem.span(t)}) catch {};
        pop(L, 1);
    }
    w.writeByte('\n') catch {};
    w.flush() catch {};
    return 0;
}

fn luaCollect(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const opt = if (c.lua_type(L, 1) == c.LUA_TSTRING) toSlice(L, 1).? else "count";
    if (!std.mem.eql(u8, opt, "count")) return c.luaL_error(L, "collectgarbage: only \"count\" is available to plugins");
    const kb = c.lua_gc(L, c.LUA_GCCOUNT);
    const b = c.lua_gc(L, c.LUA_GCCOUNTB);
    c.lua_pushnumber(L, @as(f64, @floatFromInt(kb)) + @as(f64, @floatFromInt(b)) / 1024.0);
    return 1;
}

fn luaRequire(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const s = scriptOf(L);
    var nlen: usize = 0;
    const nptr = c.luaL_checklstring(L, 1, &nlen);
    const name = nptr[0..nlen];
    // A sibling file by plain name: no paths, no dots.
    if (name.len == 0 or name.len > 64) return c.luaL_error(L, "require: bad module name");
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_') return c.luaL_error(L, "require '%s': only sibling modules by plain name ([A-Za-z0-9_]) can be loaded", nptr);
    }
    getRef(L, s.loaded_ref);
    if (c.lua_getfield(L, -1, nptr) != c.LUA_TNIL) return 1;
    pop(L, 1);

    // The script's own directory, then its `lib` subdirectory (the model
    // library, plugins/lib, beside the shipped models: PLAN.md M30 CV-3), so
    // a model can take a library one into its own state -- esp32c3.lua's
    // GP-SPI2, which is esp_bus.lua's with this script's GDMA.
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const src = for ([_][]const u8{ "", "lib/" }) |sub| {
        const path = std.fmt.bufPrint(&path_buf, "{s}/{s}{s}.lua", .{ s.dir, sub, name }) catch return c.luaL_error(L, "require: path too long");
        break std.Io.Dir.cwd().readFileAlloc(s.io, path, s.gpa, .limited(1 << 22)) catch continue;
    } else return c.luaL_error(L, "require '%s': no %s.lua beside the plugin or in its lib/", nptr, nptr);
    var chunk_buf: [80]u8 = undefined;
    const chunk = std.fmt.bufPrintZ(&chunk_buf, "@{s}.lua", .{name}) catch unreachable;
    const rc = c.luaL_loadbufferx(L, src.ptr, src.len, chunk.ptr, "t");
    s.gpa.free(src);
    if (rc != c.LUA_OK) return c.lua_error(L);
    c.lua_callk(L, 0, 1, 0, null);
    if (c.lua_type(L, -1) == c.LUA_TNIL) {
        pop(L, 1);
        c.lua_pushboolean(L, 1);
    }
    c.lua_pushvalue(L, -1);
    c.lua_setfield(L, -3, nptr);
    return 1;
}

fn luaRandom(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const rng = scriptOf(L).rngNow();
    const v = rng.next();
    const n = c.lua_gettop(L);
    if (n == 0) {
        // A float in [0, 1), from the top 53 bits.
        c.lua_pushnumber(L, @as(f64, @floatFromInt(v >> 11)) * (1.0 / 9007199254740992.0));
        return 1;
    }
    var lo: i64 = 1;
    var hi: i64 = undefined;
    if (n == 1) {
        hi = c.luaL_checkinteger(L, 1);
    } else {
        lo = c.luaL_checkinteger(L, 1);
        hi = c.luaL_checkinteger(L, 2);
    }
    if (lo > hi) return c.luaL_argerror(L, n, "interval is empty");
    const span: u64 = @bitCast(hi -% lo);
    const r = if (span == std.math.maxInt(u64)) v else v % (span + 1);
    c.lua_pushinteger(L, lo +% @as(i64, @bitCast(r)));
    return 1;
}

fn luaRandomseed(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const seed: u64 = @bitCast(c.luaL_optinteger(L, 1, 0));
    scriptOf(L).rngNow().* = Rng.seeded(seed);
    return 0;
}

// -- the string guards ----------------------------------------------------------

/// Call the original string function (upvalue 1) with the same arguments.
fn callOriginal(L: *State) c_int {
    const n = c.lua_gettop(L);
    c.lua_pushvalue(L, upvalue(1));
    c.lua_rotate(L, 1, 1);
    c.lua_callk(L, n, c.LUA_MULTRET, 0, null);
    return c.lua_gettop(L);
}

/// Refuse a pattern operation that is too big or would backtrack too long.
fn guardPattern(L: *State, op: lua_pattern.Op, init_arg: c_int, plain_arg: c_int) void {
    var sl: usize = 0;
    const sp = c.luaL_checklstring(L, 1, &sl);
    var pl: usize = 0;
    const pp = c.luaL_checklstring(L, 2, &pl);
    if (sl > MAX_SUBJECT) _ = c.luaL_error(L, "string too long for pattern matching in a plugin (limit %d bytes)", @as(c_int, MAX_SUBJECT));
    if (pl > MAX_PATTERN) _ = c.luaL_error(L, "pattern too long (limit %d bytes)", @as(c_int, MAX_PATTERN));
    if (plain_arg != 0 and c.lua_toboolean(L, plain_arg) != 0) {
        // A plain find is lmemfind: memchr and memcmp, O(subject x needle)
        // in the worst case, all in one C call no hook can interrupt. Cap
        // the product (a quarter of a second or so at worst).
        if (@as(u64, sl) * pl > MAX_PLAIN_FIND_WORK)
            _ = c.luaL_error(L, "plain find too expensive in a plugin (subject length x needle length over %d)", @as(c_int, MAX_PLAIN_FIND_WORK));
        return;
    }
    // The 1-based init, as lstrlib reads it.
    var init: usize = 0;
    if (init_arg != 0) {
        const i = c.luaL_optinteger(L, init_arg, 1);
        const len: i64 = @intCast(sl);
        const pos: i64 = if (i > 0) i else if (i == 0) 1 else if (i < -len) 1 else len + i + 1;
        if (pos > len + 1) return; // lstrlib returns fail without matching
        init = @intCast(pos - 1);
    }
    const max_subs: u64 = if (op == .gsub and c.lua_type(L, 4) == c.LUA_TNUMBER) @intCast(@max(0, c.lua_tointegerx(L, 4, null))) else std.math.maxInt(u64);
    var why: lua_pattern.Why = .{};
    switch (lua_pattern.checkWhy(op, sp[0..sl], pp[0..pl], init, max_subs, PATTERN_BUDGET, &why)) {
        .ok => {},
        // Lua's own error, raised here: the real matcher never runs a pattern
        // the check could not finish.
        .malformed => {
            var buf: [80]u8 = undefined;
            const z = std.fmt.bufPrintZ(&buf, "{s}", .{why.text()}) catch "malformed pattern";
            _ = c.luaL_error(L, "%s", z.ptr);
        },
        .too_costly => _ = c.luaL_error(L, "pattern too expensive to match (it would backtrack for too long)"),
    }
}

fn strFind(L0: ?*State) callconv(.c) c_int {
    guardPattern(L0.?, .find, 3, 4);
    return callOriginal(L0.?);
}

fn strMatch(L0: ?*State) callconv(.c) c_int {
    guardPattern(L0.?, .find, 3, 0);
    return callOriginal(L0.?);
}

fn strGmatch(L0: ?*State) callconv(.c) c_int {
    guardPattern(L0.?, .gmatch, 3, 0);
    return callOriginal(L0.?);
}

fn strGsub(L0: ?*State) callconv(.c) c_int {
    guardPattern(L0.?, .gsub, 0, 0);
    return callOriginal(L0.?);
}

fn strRep(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    var l: usize = 0;
    _ = c.luaL_checklstring(L, 1, &l);
    const n = c.luaL_checkinteger(L, 2);
    var sepl: usize = 0;
    if (c.lua_type(L, 3) > 0) _ = c.luaL_checklstring(L, 3, &sepl);
    if (n > 0) {
        // The original copies n times even when there is nothing to copy:
        // string.rep("", 1 << 40) is 2^40 empty memcpys in one C call.
        if (l + sepl == 0) {
            _ = c.lua_pushstring(L, "");
            return 1;
        }
        const total = std.math.mul(u64, @intCast(n), l + sepl) catch std.math.maxInt(u64);
        if (total > MAX_REP) return c.luaL_error(L, "string.rep: result too large for a plugin (limit %d bytes)", @as(c_int, MAX_REP));
    }
    return callOriginal(L);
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
    aligned: bool = false,
    /// Nothing has happened to this instance since `create` made its
    /// `self`: no access, tick or restore. A cold reset of a model with no
    /// `reset` runs `create` again for a fresh `self` -- and the machine's
    /// power-on reset comes straight after instantiation, so without this
    /// every such model was constructed twice (its prints appeared twice).
    fresh: bool = false,
    rng: Rng,
    /// Registers the host answers without entering Lua: the model's
    /// `static` table, plus `dev:shadow(offset, value)` entries. Offset ->
    /// value. Part of the snapshot.
    fast: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    /// Entries the model's `static` table put in `fast`.
    static_count: usize = 0,
    /// Host-evaluated counters (`dev:counter`), the registers whose reads
    /// return one (`dev:counter_read`), and the task registers whose writes
    /// capture one into a shadowed register (`dev:capture`) -- the write
    /// fast path: a timer's capture task and its count need no Lua call.
    /// Part of the snapshot.
    counters: [MAX_COUNTERS]Counter = @splat(.{}),
    live: std.AutoHashMapUnmanaged(u64, u8) = .empty,
    captures: std.AutoHashMapUnmanaged(u64, Capture) = .empty,
    /// Writes the host applies to a shadowed register itself
    /// (`dev:write_shadow`): a plain store, or set/clear/write-one-to-clear
    /// bits of a target register. Part of the snapshot.
    wshadow: std.AutoHashMapUnmanaged(u64, WriteShadow) = .empty,

    pub const WriteShadow = extern struct {
        target: u64,
        op: Op,

        pub const Op = enum(u8) { store, set, clear, w1c };
    };

    pub const MAX_COUNTERS = 4;

    /// The fast-path tables live in host memory, outside the Lua memory
    /// cap: each holds at most one entry per word of the device's window
    /// (and the static table's). Raises a Lua error past that.
    fn checkRoom(self: *LuaDev, L: *State, count: usize) void {
        const cap = @max(self.inst.host.size / 4, 64) + self.static_count;
        if (count >= cap) _ = c.luaL_error(L, "too many fast-path registers for this device (at most one per word of its %d-byte window)", @as(c_int, @intCast(@min(self.inst.host.size, std.math.maxInt(c_int)))));
    }

    /// A free-running count of machine clock ticks: while running,
    /// ((icount - base) / period) & mask; stopped, `value`.
    pub const Counter = extern struct {
        active: u8 = 0,
        running: u8 = 0,
        base: i64 = 0,
        period: u64 = 1,
        mask: u64 = 0xffff_ffff,
        value: u64 = 0,

        fn at(self: Counter, now: u64) u64 {
            if (self.running == 0) return self.value & self.mask;
            const el: i64 = @as(i64, @bitCast(now)) -% self.base;
            if (el < 0) return 0;
            return (@as(u64, @intCast(el)) / self.period) & self.mask;
        }
    };

    pub const Capture = extern struct { cc: u64, counter: u8 };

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

        var ctx = SetupCtx{ .dev = self, .args_json = in.args_json };
        s.armBudget();
        if (!protect(s.L, SetupCtx.run, &ctx, in.diag)) return Instance.CreateError.CreateRefused;
        if (ctx.bad) |msg| {
            in.diag.set("{s}", .{msg});
            return Instance.CreateError.CreateRefused;
        }
        if (!self.runCreate(in.diag)) return Instance.CreateError.CreateRefused;
        self.fresh = true;
        return .{
            .ctx = self,
            .vtable = if (self.fns[@intFromEnum(Fn.rom_write)] != c.LUA_NOREF) &vtable else &vtable_no_rom,
            .flags = if (self.aligned) device.ALIGNED32 else 0,
        };
    }

    /// The Lua side of setting up an instance, in a protected call: the
    /// model's functions, the `dev` handle, the args table.
    const SetupCtx = struct {
        dev: *LuaDev,
        args_json: []const u8,
        bad: ?[]const u8 = null,

        fn run(L0: ?*State) callconv(.c) c_int {
            const L = L0.?;
            const x = ctxOf(SetupCtx, L);
            const self = x.dev;
            getRef(L, self.script.models_ref);
            _ = c.lua_pushlstring(L, self.model.ptr, self.model.len);
            if (c.lua_rawget(L, -2) != c.LUA_TTABLE) {
                x.bad = "no such model";
                return 0;
            }
            inline for (std.meta.fields(Fn)) |f| {
                _ = c.lua_pushstring(L, f.name);
                if (c.lua_rawget(L, -2) == c.LUA_TFUNCTION) {
                    self.fns[f.value] = c.luaL_ref(L, REGISTRY);
                } else pop(L, 1);
            }
            _ = c.lua_pushstring(L, "aligned32");
            _ = c.lua_rawget(L, -2);
            self.aligned = c.lua_toboolean(L, -1) != 0;
            pop(L, 1);
            // `static = { [offset] = value, ... }`: constant registers.
            _ = c.lua_pushstring(L, "static");
            if (c.lua_rawget(L, -2) == c.LUA_TTABLE) {
                c.lua_pushnil(L);
                while (c.lua_next(L, -2) != 0) {
                    if (c.lua_isinteger(L, -2) == 0 or c.lua_isinteger(L, -1) == 0) {
                        x.bad = "static must map integer offsets to integer values";
                        return 0;
                    }
                    const off: u64 = @bitCast(c.lua_tointegerx(L, -2, null));
                    const v: u64 = @bitCast(c.lua_tointegerx(L, -1, null));
                    self.fast.put(self.inst.gpa, off, v) catch return c.luaL_error(L, "out of memory");
                    pop(L, 1);
                }
                self.static_count = self.fast.count();
            }
            pop(L, 1);
            self.model_ref = c.luaL_ref(L, REGISTRY);

            // The `dev` handle: a userdata pointing back here.
            const ud: *?*LuaDev = @ptrCast(@alignCast(c.lua_newuserdatauv(L, @sizeOf(?*LuaDev), 0)));
            ud.* = self;
            pushDevMetatable(L, self);
            _ = c.lua_setmetatable(L, -2);
            self.dev_ref = c.luaL_ref(L, REGISTRY);

            // The args, as a Lua table.
            if (!pushJsonArgs(L, x.args_json)) {
                x.bad = "args are not valid JSON";
                return 0;
            }
            self.args_ref = c.luaL_ref(L, REGISTRY);
            return 0;
        }
    };

    /// Call `create(dev, args)` and make its result `self`.
    fn runCreate(self: *LuaDev, diag: ?*Diagnostic) bool {
        const L = self.script.L;
        const ref = self.fns[@intFromEnum(Fn.create)];
        if (ref == c.LUA_NOREF) {
            const Ctx = struct {
                d: *LuaDev,
                fn run(L1: ?*State) callconv(.c) c_int {
                    const l = L1.?;
                    const x = ctxOf(@This(), l);
                    c.lua_createtable(l, 0, 0);
                    x.d.setSelf(l);
                    return 0;
                }
            };
            var x = Ctx{ .d = self };
            return protect(L, Ctx.run, &x, diag);
        }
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
        // luaL_ref can fail only for memory; do it protected.
        const Ctx = struct {
            d: *LuaDev,
            fn run(L1: ?*State) callconv(.c) c_int {
                const l = L1.?;
                const x = ctxOf(@This(), l);
                x.d.setSelf(l); // the table, argument 2, is on top
                return 0;
            }
        };
        // Pass the table through: protect() pushes f and ctx above it; the
        // callee sees [table, ctx] (the function slot is consumed).
        var x = Ctx{ .d = self };
        pushFn(L, Ctx.run);
        c.lua_rotate(L, -2, 1); // f, table
        c.lua_pushlightuserdata(L, &x);
        c.lua_rotate(L, -2, 1); // f, ctx, table
        if (pcall(L, 2, 0, 0) != c.LUA_OK) {
            if (diag) |d| d.set("{s}", .{toSlice(L, -1) orelse "out of memory"});
            pop(L, 1);
            return false;
        }
        return true;
    }

    /// Make the value on top of the stack `self`.
    fn setSelf(self: *LuaDev, L: *State) void {
        if (self.self_ref != c.LUA_NOREF) c.luaL_unref(L, REGISTRY, self.self_ref);
        self.self_ref = c.luaL_ref(L, REGISTRY);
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
        s.armBudget();
        if (pcall(L, nargs, nres, -nargs - 2) == c.LUA_OK) return true;
        const tripped = s.tripped != null;
        if (!tripped and bus != null) {
            if (toSlice(L, -1)) |m| if (std.mem.eql(u8, m, "\x01bus")) {
                bus.?.* = true;
                pop(L, 2);
                return false;
            };
        }
        const msg = s.errorText(-1);
        const line = firstLine(msg);
        if (diag) |d| {
            d.set("{s}.{s}: {s}", .{ self.model, what, line });
        } else {
            self.inst.fail("{s}: {s}.{s}: {s}", .{ s.name, self.model, what, line });
        }
        s.logTrace(msg);
        pop(L, 2);
        s.armBudget(); // leave the hook at its normal rate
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
        self.fresh = false;
        // A static or shadowed register: answered here, no Lua call.
        if (self.fast.count() != 0 or self.live.count() != 0) {
            // The register itself, or the word a narrow read falls in.
            if (self.fast.get(offset)) |v| return v;
            const word = offset & ~@as(u64, 3);
            const w: ?u64 = if (self.fast.get(word)) |v| v else if (self.live.get(word)) |k| self.counters[k].at(self.inst.icount()) else null;
            if (w) |v| {
                const shift: u6 = @intCast((offset & 3) * 8);
                const mask: u64 = if (size >= 4) 0xffff_ffff else (@as(u64, 1) << @intCast(size * 8)) - 1;
                return (v >> shift) & mask;
            }
        }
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
        self.fresh = false;
        // A capture task: triggered (bit 0 set), the counter's value goes to
        // the shadowed capture register; either way no Lua call.
        if (self.captures.count() != 0) if (self.captures.get(offset)) |cap| {
            if (value & 1 != 0) {
                const v = self.counters[cap.counter].at(self.inst.icount());
                self.fast.put(self.inst.gpa, cap.cc, v) catch {};
            }
            return;
        };
        if (self.wshadow.count() != 0) if (self.wshadow.get(offset & ~@as(u64, 3))) |ws| {
            const shift: u6 = @intCast((offset & 3) * 8);
            const lanes: u64 = if (size >= 4) 0xffff_ffff else ((@as(u64, 1) << @intCast(size * 8)) - 1) << shift;
            const v = (value << shift) & lanes;
            const old = self.fast.get(ws.target) orelse 0;
            const new = switch (ws.op) {
                .store => (old & ~lanes) | v,
                .set => old | v,
                .clear, .w1c => old & ~v,
            };
            self.fast.put(self.inst.gpa, ws.target, new & 0xffff_ffff) catch {};
            return;
        };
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
        self.fresh = false;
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
            // No reset: a fresh `self` from create, whichever kind -- unless
            // it is one already.
            if (self.fresh) return;
            _ = self.runCreate(null);
            return;
        }
        self.fresh = false;
        _ = c.lua_pushstring(L, if (kind == .cold) "cold" else "warm");
        if (self.protectedCall(3, 0, "reset", null)) pop(L, 1);
    }

    fn tick(ctx: *anyopaque, key: ?u32, now: u64) void {
        const self = from(ctx);
        self.fresh = false;
        const L = self.script.L;
        if (!self.begin(.tick)) return;
        if (key) |k| c.lua_pushinteger(L, k) else c.lua_pushnil(L);
        c.lua_pushinteger(L, @bitCast(now));
        if (self.protectedCall(4, 0, "tick", null)) pop(L, 1);
    }

    fn destroy(ctx: *anyopaque) void {
        const self = from(ctx);
        const L = self.script.L;
        // A `dev` the script kept (in a global, say) must not dangle.
        if (self.dev_ref != c.LUA_NOREF) {
            getRef(L, self.dev_ref);
            if (c.lua_touserdata(L, -1)) |p| {
                const ud: *?*LuaDev = @ptrCast(@alignCast(p));
                ud.* = null;
            }
            pop(L, 1);
        }
        for ([_]c_int{ self.model_ref, self.self_ref, self.dev_ref, self.args_ref } ++ self.fns) |r| {
            if (r != c.LUA_NOREF) c.luaL_unref(L, REGISTRY, r);
        }
        self.fast.deinit(self.inst.gpa);
        self.live.deinit(self.inst.gpa);
        self.captures.deinit(self.inst.gpa);
        self.wshadow.deinit(self.inst.gpa);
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
        // The maps below go out in key order: a hash map's iteration order
        // is its insertion and removal history (tombstones), which a
        // restore -- inserting in the saved order -- does not reproduce, so
        // the same state saved straight and saved after a restore were
        // different bytes (PLAN.md M22, D1).
        // The fast-path registers (shadows change as the model runs).
        try appendInt(&out, gpa, u32, self.fast.count());
        const fkeys = try sortedKeys(gpa, u64, self.fast);
        defer gpa.free(fkeys);
        for (fkeys) |k| {
            try appendInt(&out, gpa, u64, k);
            try appendInt(&out, gpa, u64, self.fast.get(k).?);
        }
        // The write fast path: counters, counter-read registers, captures.
        // The counters field by field, in `Counter`'s layout with its
        // padding zero (asBytes copied the padding, which nothing sets).
        for (self.counters) |ct| {
            try out.append(gpa, ct.active);
            try out.append(gpa, ct.running);
            try out.appendNTimes(gpa, 0, @offsetOf(Counter, "base") - 2);
            try appendInt(&out, gpa, i64, ct.base);
            try appendInt(&out, gpa, u64, ct.period);
            try appendInt(&out, gpa, u64, ct.mask);
            try appendInt(&out, gpa, u64, ct.value);
        }
        try appendInt(&out, gpa, u32, self.live.count());
        const lkeys = try sortedKeys(gpa, u8, self.live);
        defer gpa.free(lkeys);
        for (lkeys) |k| {
            try appendInt(&out, gpa, u64, k);
            try out.append(gpa, self.live.get(k).?);
        }
        try appendInt(&out, gpa, u32, self.captures.count());
        const ckeys = try sortedKeys(gpa, Capture, self.captures);
        defer gpa.free(ckeys);
        for (ckeys) |k| {
            const v = self.captures.get(k).?;
            try appendInt(&out, gpa, u64, k);
            try appendInt(&out, gpa, u64, v.cc);
            try out.append(gpa, v.counter);
        }
        try appendInt(&out, gpa, u32, self.wshadow.count());
        const wkeys = try sortedKeys(gpa, WriteShadow, self.wshadow);
        defer gpa.free(wkeys);
        for (wkeys) |k| {
            const v = self.wshadow.get(k).?;
            try appendInt(&out, gpa, u64, k);
            try appendInt(&out, gpa, u64, v.target);
            try out.append(gpa, @intFromEnum(v.op));
        }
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
            return try out.toOwnedSlice(gpa);
        }
        try out.append(gpa, 'T');
        var ser = Serializer{ .L = L, .gpa = gpa, .out = &out };
        defer ser.deinit();
        const Ctx = struct {
            d: *LuaDev,
            ser: *Serializer,
            err: ?device.SaveError = null,
            fn run(L1: ?*State) callconv(.c) c_int {
                const l = L1.?;
                const x = ctxOf(@This(), l);
                getRef(l, x.d.self_ref);
                x.ser.value(-1, "self", 0) catch |e| {
                    x.err = e;
                };
                return 0;
            }
        };
        var x = Ctx{ .d = self, .ser = &ser };
        if (!protect(L, Ctx.run, &x, null)) {
            self.inst.fail("{s}: {s}: out of Lua memory while saving", .{ self.script.name, self.model });
            return error.Unsavable;
        }
        if (x.err) |e| {
            if (e == error.Unsavable) {
                self.inst.fail("{s}: {s}: cannot snapshot {s}: {s} -- store only numbers, strings, booleans and plain tables (at most {d} deep) in self, or give the model save/restore", .{ self.script.name, self.model, ser.bad_path.items, ser.bad_type, MAX_SAVE_DEPTH });
            }
            return e;
        }
        return try out.toOwnedSlice(gpa);
    }

    fn restore(ctx: *anyopaque, blob: []const u8) device.RestoreError!void {
        const self = from(ctx);
        self.fresh = false;
        const L = self.script.L;
        if (blob.len < 37) return device.RestoreError.RestoreRefused;
        for (&self.rng.s, 0..) |*w, i| w.* = std.mem.readInt(u64, blob[i * 8 ..][0..8], .little);
        const nfast = std.mem.readInt(u32, blob[32..36], .little);
        var pos = 36 + @as(usize, nfast) * 16;
        if (blob.len < pos) return device.RestoreError.RestoreRefused;
        self.fast.clearRetainingCapacity();
        for (0..nfast) |k| {
            const at = 36 + k * 16;
            self.fast.put(self.inst.gpa, std.mem.readInt(u64, blob[at..][0..8], .little), std.mem.readInt(u64, blob[at + 8 ..][0..8], .little)) catch return device.RestoreError.RestoreRefused;
        }
        const cbytes = @sizeOf(@TypeOf(self.counters));
        if (blob.len < pos + cbytes + 4) return device.RestoreError.RestoreRefused;
        @memcpy(std.mem.asBytes(&self.counters), blob[pos..][0..cbytes]);
        for (&self.counters) |*ct| {
            if (ct.period == 0) ct.period = 1;
        }
        pos += cbytes;
        const nlive = std.mem.readInt(u32, blob[pos..][0..4], .little);
        pos += 4;
        self.live.clearRetainingCapacity();
        for (0..nlive) |_| {
            if (blob.len < pos + 9) return device.RestoreError.RestoreRefused;
            const k = blob[pos + 8];
            if (k >= MAX_COUNTERS) return device.RestoreError.RestoreRefused;
            self.live.put(self.inst.gpa, std.mem.readInt(u64, blob[pos..][0..8], .little), k) catch return device.RestoreError.RestoreRefused;
            pos += 9;
        }
        if (blob.len < pos + 4) return device.RestoreError.RestoreRefused;
        const ncap = std.mem.readInt(u32, blob[pos..][0..4], .little);
        pos += 4;
        self.captures.clearRetainingCapacity();
        for (0..ncap) |_| {
            if (blob.len < pos + 17) return device.RestoreError.RestoreRefused;
            const k = blob[pos + 16];
            if (k >= MAX_COUNTERS) return device.RestoreError.RestoreRefused;
            self.captures.put(self.inst.gpa, std.mem.readInt(u64, blob[pos..][0..8], .little), .{ .cc = std.mem.readInt(u64, blob[pos + 8 ..][0..8], .little), .counter = k }) catch return device.RestoreError.RestoreRefused;
            pos += 17;
        }
        if (blob.len < pos + 4) return device.RestoreError.RestoreRefused;
        const nws = std.mem.readInt(u32, blob[pos..][0..4], .little);
        pos += 4;
        self.wshadow.clearRetainingCapacity();
        for (0..nws) |_| {
            if (blob.len < pos + 17) return device.RestoreError.RestoreRefused;
            const op = std.enums.fromInt(WriteShadow.Op, blob[pos + 16]) orelse return device.RestoreError.RestoreRefused;
            self.wshadow.put(self.inst.gpa, std.mem.readInt(u64, blob[pos..][0..8], .little), .{ .target = std.mem.readInt(u64, blob[pos + 8 ..][0..8], .little), .op = op }) catch return device.RestoreError.RestoreRefused;
            pos += 17;
        }
        const fast_end = pos;
        if (blob.len < fast_end + 1) return device.RestoreError.RestoreRefused;
        const body = blob[fast_end + 1 ..];
        switch (blob[fast_end]) {
            'S' => {
                if (!self.beginSelf(.restore)) return device.RestoreError.RestoreRefused;
                // restore(self, string).
                _ = c.lua_pushlstring(L, body.ptr, body.len);
                if (!self.protectedCall(2, 0, "restore", null)) return device.RestoreError.RestoreRefused;
                pop(L, 1);
            },
            'T' => {
                const Ctx = struct {
                    d: *LuaDev,
                    body: []const u8,
                    ok: bool = false,
                    fn run(L1: ?*State) callconv(.c) c_int {
                        const l = L1.?;
                        const x = ctxOf(@This(), l);
                        var des = Deserializer{ .L = l, .data = x.body };
                        // Rebuild into the existing `self` table, so its
                        // identity is kept.
                        getRef(l, x.d.self_ref);
                        des.intoTable(-1) catch return 0;
                        x.ok = true;
                        return 0;
                    }
                };
                var x = Ctx{ .d = self, .body = body };
                // No collection between the clear and the refill: one that
                // traversed `self` there would turn its cleared keys dead,
                // and a dead key is not found again -- the refill would then
                // place keys by a different path (newkey, not the old node),
                // so `pairs` order, and the next save's bytes, would depend
                // on when the collector last ran (M32 BUG-5).
                const was_running = c.lua_gc(L, c.LUA_GCISRUNNING) != 0;
                if (was_running) _ = c.lua_gc(L, c.LUA_GCSTOP);
                defer if (was_running) {
                    _ = c.lua_gc(L, c.LUA_GCRESTART);
                };
                if (!protect(L, Ctx.run, &x, null) or !x.ok) return device.RestoreError.RestoreRefused;
            },
            else => return device.RestoreError.RestoreRefused,
        }
    }
};

/// A hash map's keys, ascending.
fn sortedKeys(gpa: Allocator, comptime V: type, map: std.AutoHashMapUnmanaged(u64, V)) Allocator.Error![]u64 {
    const keys = try gpa.alloc(u64, map.count());
    var it = map.keyIterator();
    var i: usize = 0;
    while (it.next()) |k| : (i += 1) keys[i] = k.*;
    std.mem.sort(u64, keys, {}, std.sort.asc(u64));
    return keys;
}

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
///
/// Canonical: a table's fields go in the order of their keys (`Key`), so
/// the same values are the same bytes whatever the tables' histories
/// (docs/snapshot-format.md; PLAN.md M33 FT-12).
const Serializer = struct {
    L: *State,
    gpa: Allocator,
    out: *std.ArrayList(u8),
    seen: std.AutoHashMapUnmanaged(usize, u32) = .empty,
    bad_path: std.ArrayList(u8) = .empty,
    bad_type: []const u8 = "",
    bad_type_buf: [64]u8 = undefined,
    bad_type_buf_len: usize = 0,

    fn deinit(self: *Serializer) void {
        self.seen.deinit(self.gpa);
        self.bad_path.deinit(self.gpa);
    }

    fn value(self: *Serializer, idx: c_int, path: []const u8, depth: u32) (device.SaveError)!void {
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
                if (depth >= MAX_SAVE_DEPTH) return self.refuse(path, "a table nested too deep");
                if (c.lua_getmetatable(L, i) != 0) {
                    pop(L, 1);
                    return self.refuse(path, "a table with a metatable is not copyable");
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
                // The fields in the order of their keys (`Key.before`),
                // not in `lua_next`'s, which is the table's history: a
                // table restored and saved again, or built another way to
                // the same contents, is the same bytes.
                var keys: std.ArrayList(Key) = .empty;
                defer keys.deinit(self.gpa);
                var table_keys = false;
                var sorted = true;
                c.lua_pushnil(L);
                while (c.lua_next(L, i) != 0) {
                    pop(L, 1);
                    const k: Key = switch (c.lua_type(L, -1)) {
                        c.LUA_TBOOLEAN => .{ .boolean = c.lua_toboolean(L, -1) != 0 },
                        c.LUA_TNUMBER => if (c.lua_isinteger(L, -1) != 0)
                            .{ .integer = c.lua_tointegerx(L, -1, null) }
                        else
                            .{ .float = c.lua_tonumberx(L, -1, null) },
                        // A key's bytes stay where they are while the table
                        // holds it, and nothing here changes the table.
                        c.LUA_TSTRING => .{ .string = toSlice(L, -1).? },
                        else => {
                            // A table (written below), or what `value`
                            // refuses when it comes to it there.
                            table_keys = true;
                            continue;
                        },
                    };
                    if (keys.items.len > 0 and !keys.items[keys.items.len - 1].before(k)) sorted = false;
                    try keys.append(self.gpa, k);
                }
                if (!sorted) std.sort.pdq(Key, keys.items, {}, Key.lessThan);
                for (keys.items) |k| {
                    switch (k) {
                        .boolean => |b| c.lua_pushboolean(L, @intFromBool(b)),
                        .integer => |n| c.lua_pushinteger(L, n),
                        .float => |f| c.lua_pushnumber(L, f),
                        .string => |s| _ = c.lua_pushlstring(L, s.ptr, s.len),
                    }
                    c.lua_pushvalue(L, -1);
                    _ = c.lua_rawget(L, i);
                    var buf: [256]u8 = undefined;
                    const sub = subPath(&buf, L, path);
                    try self.value(-2, sub, depth + 1);
                    try self.value(-1, sub, depth + 1);
                    pop(L, 2);
                }
                // Keys that are tables have no order by value: last, in the
                // table's own order (such a table's bytes are not canonical;
                // docs/snapshot-format.md).
                if (table_keys) {
                    c.lua_pushnil(L);
                    while (c.lua_next(L, i) != 0) {
                        switch (c.lua_type(L, -2)) {
                            c.LUA_TBOOLEAN, c.LUA_TNUMBER, c.LUA_TSTRING => {},
                            else => {
                                var buf: [256]u8 = undefined;
                                const sub = subPath(&buf, L, path);
                                try self.value(-2, sub, depth + 1);
                                try self.value(-1, sub, depth + 1);
                            },
                        }
                        pop(L, 1);
                    }
                }
                try self.out.append(self.gpa, 0);
            },
            else => |t| {
                var tb: [48]u8 = undefined;
                const what = std.fmt.bufPrint(&tb, "a {s} is not copyable", .{std.mem.span(c.lua_typename(L, t))}) catch "not copyable";
                return self.refuse(path, what);
            },
        }
    }

    /// A table key that has an order by value, and that order -- the one
    /// a table's fields are written in: false, true; the integers,
    /// ascending; the floats, ascending (a float key is never a whole
    /// number -- Lua keeps those as integers -- nor a NaN); the strings,
    /// by their bytes, a prefix before what it begins.
    const Key = union(enum) {
        boolean: bool,
        integer: i64,
        float: f64,
        string: []const u8,

        fn before(a: Key, b: Key) bool {
            const ra = @intFromEnum(std.meta.activeTag(a));
            const rb = @intFromEnum(std.meta.activeTag(b));
            if (ra != rb) return ra < rb;
            return switch (a) {
                .boolean => |x| !x and b.boolean,
                .integer => |x| x < b.integer,
                .float => |x| x < b.float,
                .string => |x| std.mem.order(u8, x, b.string) == .lt,
            };
        }

        fn lessThan(_: void, a: Key, b: Key) bool {
            return a.before(b);
        }
    };

    fn refuse(self: *Serializer, path: []const u8, what: []const u8) device.SaveError {
        self.bad_path.clearRetainingCapacity();
        self.bad_path.appendSlice(self.gpa, path) catch {};
        self.bad_type_buf_len = @min(what.len, self.bad_type_buf.len);
        @memcpy(self.bad_type_buf[0..self.bad_type_buf_len], what[0..self.bad_type_buf_len]);
        self.bad_type = self.bad_type_buf[0..self.bad_type_buf_len];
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
        try self.fill(t, reg, 0);
        pop(L, 1);
        if (self.pos != self.data.len) return error.Bad;
    }

    fn fill(self: *Deserializer, t: c_int, reg: c_int, depth: u32) Bad!void {
        const L = self.L;
        if (depth > MAX_SAVE_DEPTH or c.lua_checkstack(L, 4) == 0) return error.Bad;
        while (true) {
            if (self.pos < self.data.len and self.data[self.pos] == 0) {
                self.pos += 1;
                return;
            }
            try self.push(reg, depth); // key
            try self.push(reg, depth); // value
            if (c.lua_type(L, -2) == c.LUA_TNIL) return error.Bad;
            c.lua_rawset(L, t);
        }
    }

    fn push(self: *Deserializer, reg: c_int, depth: u32) Bad!void {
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
                try self.fill(c.lua_gettop(L), reg, depth + 1);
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

/// Marks a `dev` metatable: its address is the key, `true` the value.
/// Scripts cannot reach it -- `getmetatable(dev)` answers a string -- so
/// a userdata whose metatable has it is one ladybug made.
var dev_tag: u8 = 0;

/// The device behind a `dev` method's first argument. Every `dev:x()` call
/// goes through here, so it is two Lua API calls and a load, rather than
/// `luaL_checkudata`'s registry lookup by name.
fn devOf(L: *State) *LuaDev {
    if (c.lua_type(L, 1) == c.LUA_TUSERDATA and c.lua_getmetatable(L, 1) != 0) {
        const is_dev = c.lua_rawgetp(L, -1, &dev_tag) == c.LUA_TBOOLEAN;
        pop(L, 2);
        if (is_dev) {
            const ud: *?*LuaDev = @ptrCast(@alignCast(c.lua_touserdata(L, 1)));
            if (ud.*) |d| return d;
            _ = c.luaL_error(L, "this dev belongs to a peripheral instance that no longer exists");
            unreachable;
        }
    }
    _ = c.luaL_typeerror(L, 1, "ladybug.dev");
    unreachable;
}

const methods = [_]struct { [*:0]const u8, c.lua_CFunction }{
    .{ "irq", devIrq },
    .{ "console_write", devConsoleWrite },
    .{ "console_read", devConsoleRead },
    .{ "console_pending", devConsolePending },
    .{ "console_live", devConsoleLive },
    .{ "log", devLog },
    .{ "icount", devIcount },
    .{ "core", devCore },
    .{ "schedule", devSchedule },
    .{ "cancel", devCancel },
    .{ "host_poll", devHostPoll },
    .{ "notify_event", devNotifyEvent },
    .{ "mem_read", devMemRead },
    .{ "mem_write", devMemWrite },
    .{ "mem_fill", devMemFill },
    .{ "fuzz_input", devFuzzInput },
    .{ "fuzz_active", devFuzzActive },
    .{ "fuzz_stream", devFuzzStream },
    .{ "fuzz_took", devFuzzTook },
    .{ "shadow", devShadow },
    .{ "shadowed", devShadowed },
    .{ "counter", devCounter },
    .{ "counter_value", devCounterValue },
    .{ "counter_read", devCounterRead },
    .{ "capture", devCapture },
    .{ "write_shadow", devWriteShadow },
    // Host files and the packet port (PLAN.md M28 IO-1/IO-2).
    .{ "file_read", devFileRead },
    .{ "file_size", devFileSize },
    .{ "file_write", devFileWrite },
    .{ "file_set", devFileSet },
    .{ "file_flush", devFileFlush },
    .{ "net_send", devNetSend },
    .{ "net_recv", devNetRecv },
    .{ "net_pending", devNetPending },
    .{ "net_next", devNetNext },
    .{ "can_send", devCanSend },
    .{ "can_recv", devCanRecv },
    .{ "can_pending", devCanPending },
    .{ "can_online", devCanOnline },
    .{ "can_abort", devCanAbort },
    // The USB port (PLAN.md M28 IO-3).
    .{ "usb_next", devUsbNext },
    .{ "usb_done", devUsbDone },
    .{ "usb_pending", devUsbPending },
};

/// One `dev`'s metatable. Its `__index` is a plain table -- the methods,
/// and the instance's fixed `base`, `size` and `name` -- so `dev:icount()`
/// is a table lookup and one C call. (It used to be a C function that
/// answered base/size/name and looked the method up, which made every
/// method call two C calls and two userdata checks: a measurable part of a
/// Lua model's cost per access.) Per instance, because base/size/name are.
fn pushDevMetatable(L: *State, d: *LuaDev) void {
    c.lua_createtable(L, 0, 4);
    c.lua_createtable(L, 0, methods.len + 3);
    for (methods) |m| {
        pushFn(L, m[1]);
        c.lua_setfield(L, -2, m[0]);
    }
    const h = d.inst.host;
    c.lua_pushinteger(L, @bitCast(h.base));
    c.lua_setfield(L, -2, "base");
    c.lua_pushinteger(L, @bitCast(h.size));
    c.lua_setfield(L, -2, "size");
    _ = c.lua_pushlstring(L, h.instance_name.ptr, h.instance_name.len);
    c.lua_setfield(L, -2, "name");
    c.lua_setfield(L, -2, "__index");
    _ = c.lua_pushstring(L, "ladybug.dev");
    c.lua_setfield(L, -2, "__name");
    // getmetatable(dev) must not hand the script the real metatable.
    _ = c.lua_pushstring(L, "ladybug.dev");
    c.lua_setfield(L, -2, "__metatable");
    c.lua_pushboolean(L, 1);
    c.lua_rawsetp(L, -2, &dev_tag);
}

fn devIrq(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const line = c.luaL_checkinteger(L, 2);
    // level: true/false, or a number (nonzero is high).
    const level = if (c.lua_type(L, 3) == c.LUA_TNUMBER) c.lua_tointegerx(L, 3, null) != 0 else c.lua_toboolean(L, 3) != 0;
    if (line < 0) return c.luaL_argerror(L, 2, "negative line");
    d.inst.irq(@intCast(line), level);
    return 0;
}

/// A byte-string argument: a string, not a number that Lua would convert.
fn checkBytes(L: *State, arg: c_int) []const u8 {
    if (c.lua_type(L, arg) != c.LUA_TSTRING) {
        _ = c.luaL_typeerror(L, arg, "string (bytes)");
        unreachable;
    }
    return toSlice(L, arg).?;
}

fn devConsoleWrite(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    d.inst.consoleWrite(checkBytes(L, 2));
    return 0;
}

fn devConsoleRead(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    if (d.inst.consoleRead()) |b| c.lua_pushinteger(L, b) else c.lua_pushnil(L);
    return 1;
}

fn devConsolePending(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    c.lua_pushboolean(L, @intFromBool(d.inst.consolePending()));
    return 1;
}

fn devLog(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    var n: usize = 0;
    const p = c.luaL_checklstring(L, 2, &n);
    d.inst.log("{s}", .{p[0..n]});
    return 0;
}

fn devIcount(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    c.lua_pushinteger(L, @bitCast(devOf(L).inst.icount()));
    return 1;
}

fn devCore(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    c.lua_pushinteger(L, devOf(L).inst.core());
    return 1;
}

fn devSchedule(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const key = c.luaL_checkinteger(L, 2);
    const deadline = c.luaL_checkinteger(L, 3);
    if (key < 0 or key >= device.MAX_TIMER_KEYS) return c.luaL_argerror(L, 2, "timer key must be 0 to 15");
    if (d.inst.host.reserved_timer_key) |r| if (key == r)
        return c.luaL_argerror(L, 2, "this timer key is the link's (the tick that says something arrived): a scripted peer's timers are 0 to 14");
    d.inst.scheduleKeyed(@intCast(key), @bitCast(deadline));
    return 0;
}

/// dev:host_poll(key): timer `key` polls the host (console input), and is
/// no deadline of the machine's (PLAN.md M19).
fn devConsoleLive(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    c.lua_pushboolean(L, @intFromBool(d.inst.consoleLive()));
    return 1;
}
fn devHostPoll(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const key = c.luaL_checkinteger(L, 2);
    if (key < 0 or key >= device.MAX_TIMER_KEYS) return c.luaL_argerror(L, 2, "timer key must be 0 to 15");
    d.inst.poll_keys |= @as(u32, 1) << @intCast(key);
    return 0;
}

/// dev:notify_event(): QEMU's qemu_notify_event, as a UART's receive
/// register read makes it -- with several cores the running core's turn
/// ends after this instruction (`device.Instance.notifyEvent`).
/// dev:notify_event("all"): with every core's exit request set, as rr's
/// kick of all vCPUs leaves it (`device.Instance.notifyEventAll`).
fn devNotifyEvent(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    if (c.lua_type(L, 2) == c.LUA_TSTRING) {
        var len: usize = 0;
        const p = c.lua_tolstring(L, 2, &len);
        if (std.mem.eql(u8, p[0..len], "all")) {
            d.inst.notifyEventAll();
            return 0;
        }
        return c.luaL_argerror(L, 2, "notify_event takes nothing or \"all\"");
    }
    d.inst.notifyEvent();
    return 0;
}

fn devCancel(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const key = c.luaL_checkinteger(L, 2);
    if (key < 0 or key >= device.MAX_TIMER_KEYS) return c.luaL_argerror(L, 2, "timer key must be 0 to 15");
    d.inst.scheduleKeyed(@intCast(key), 0);
    return 0;
}

fn devMemRead(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    const len = c.luaL_checkinteger(L, 3);
    if (len < 0 or len > 1 << 20) return c.luaL_argerror(L, 3, "length must be 0 to 1 MiB");
    var b: c.luaL_Buffer = undefined;
    const p = c.luaL_buffinitsize(L, &b, @intCast(len));
    if (!d.inst.memRead(addr, p[0..@intCast(len)])) {
        c.lua_pushnil(L);
        return 1;
    }
    c.luaL_pushresultsize(&b, @intCast(len));
    return 1;
}

fn devMemWrite(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    c.lua_pushboolean(L, @intFromBool(d.inst.memWrite(addr, checkBytes(L, 3))));
    return 1;
}

fn devMemFill(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const addr: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    const v = c.luaL_checkinteger(L, 3);
    const len = c.luaL_checkinteger(L, 4);
    if (len < 0) return c.luaL_argerror(L, 4, "negative length");
    if (v < 0 or v > 0xff) return c.luaL_argerror(L, 3, "a byte value, 0 to 255");
    c.lua_pushboolean(L, @intFromBool(d.inst.memFill(addr, @intCast(v), @intCast(len))));
    return 1;
}

/// dev:shadow(offset, value): the host answers reads of `offset` with
/// `value`, without calling `read`, until changed; nil removes it.
fn devShadow(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const off: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    if (c.lua_type(L, 3) <= 0) {
        _ = d.fast.remove(off);
        return 0;
    }
    const v: u64 = @bitCast(c.luaL_checkinteger(L, 3));
    if (!d.fast.contains(off)) d.checkRoom(L, d.fast.count());
    d.fast.put(d.inst.gpa, off, v) catch return c.luaL_error(L, "out of memory");
    return 0;
}

/// dev:shadowed(offset): the value the host answers for a shadowed (or
/// static) register -- a capture writes one without calling Lua -- or nil.
fn devShadowed(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const off: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    if (d.fast.get(off)) |v| c.lua_pushinteger(L, @bitCast(v)) else c.lua_pushnil(L);
    return 1;
}

fn counterIndex(L: *State, arg: c_int) usize {
    const k = c.luaL_checkinteger(L, arg);
    if (k < 0 or k >= LuaDev.MAX_COUNTERS) _ = c.luaL_argerror(L, arg, "a counter number, 0 to 3");
    return @intCast(k);
}

fn optField(L: *State, name: [*:0]const u8, default: i64) i64 {
    _ = c.lua_getfield(L, 3, name);
    defer pop(L, 1);
    if (c.lua_type(L, -1) <= 0) return default;
    var isnum: c_int = 0;
    const v = c.lua_tointegerx(L, -1, &isnum);
    if (isnum == 0) _ = c.luaL_error(L, "counter field '%s' must be an integer", name);
    return v;
}

/// dev:counter(k, { running = bool, base = icount, period = ticks,
/// mask = m, value = v }), or positionally dev:counter(k, running, base,
/// period, mask, value): define (or, with nil, remove) host counter k,
/// 0-3. While running it is ((icount - base) // period) & mask; stopped,
/// `value`. The model updates it whenever the hardware's counter starts,
/// stops, clears or changes rate.
fn devCounter(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const k = counterIndex(L, 2);
    if (c.lua_type(L, 3) <= 0) {
        d.counters[k] = .{};
        return 0;
    }
    // The positional form, dev:counter(k, running, base, period, mask,
    // value): the same counter, with no table to build -- a model that
    // re-states its counter on every access pays for a table each time
    // otherwise.
    if (c.lua_type(L, 3) == c.LUA_TBOOLEAN) {
        const period = c.luaL_checkinteger(L, 5);
        if (period < 1) return c.luaL_error(L, "counter period must be at least 1");
        d.counters[k] = .{
            .active = 1,
            .running = @intFromBool(c.lua_toboolean(L, 3) != 0),
            .base = c.luaL_checkinteger(L, 4),
            .period = @intCast(period),
            .mask = @bitCast(c.luaL_optinteger(L, 6, 0xffff_ffff)),
            .value = @bitCast(c.luaL_optinteger(L, 7, 0)),
        };
        return 0;
    }
    c.luaL_checktype(L, 3, c.LUA_TTABLE);
    const period = optField(L, "period", 1);
    if (period < 1) return c.luaL_error(L, "counter period must be at least 1");
    _ = c.lua_getfield(L, 3, "running");
    const running = c.lua_toboolean(L, -1) != 0;
    pop(L, 1);
    d.counters[k] = .{
        .active = 1,
        .running = @intFromBool(running),
        .base = optField(L, "base", 0),
        .period = @intCast(period),
        .mask = @bitCast(optField(L, "mask", 0xffff_ffff)),
        .value = @bitCast(optField(L, "value", 0)),
    };
    return 0;
}

/// dev:counter_value(k): host counter k now.
fn devCounterValue(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const k = counterIndex(L, 2);
    c.lua_pushinteger(L, @bitCast(d.counters[k].at(d.inst.icount())));
    return 1;
}

/// dev:counter_read(offset, k): reads of `offset` return host counter k,
/// without calling `read`; nil for k removes it.
fn devCounterRead(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const off: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    if (c.lua_type(L, 3) <= 0) {
        _ = d.live.remove(off);
        return 0;
    }
    const k = counterIndex(L, 3);
    if (!d.live.contains(off)) d.checkRoom(L, d.live.count());
    d.live.put(d.inst.gpa, off, @intCast(k)) catch return c.luaL_error(L, "out of memory");
    return 0;
}

/// dev:capture(task_offset, cc_offset, k): a guest write to `task_offset`
/// with bit 0 set copies host counter k into the shadowed register
/// `cc_offset` (read it back with dev:shadowed); no write to `task_offset`
/// calls Lua. For a capture task with no other effect -- no interrupt, no
/// reschedule. nil for cc_offset removes it.
fn devCapture(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const off: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    if (c.lua_type(L, 3) <= 0) {
        _ = d.captures.remove(off);
        return 0;
    }
    const cc: u64 = @bitCast(c.luaL_checkinteger(L, 3));
    const k = counterIndex(L, 4);
    if (!d.captures.contains(off)) d.checkRoom(L, d.captures.count());
    d.captures.put(d.inst.gpa, off, .{ .cc = cc, .counter = @intCast(k) }) catch return c.luaL_error(L, "out of memory");
    return 0;
}

/// dev:write_shadow(offset, op, target): guest writes to the word at
/// `offset` update the shadowed register `target` (default: the same word)
/// on the host, without calling `write`: op "store" (the default; a narrow
/// write merges its bytes), "set" (OR in the bits), "clear" (clear them),
/// "w1c" (write one to clear). Read the result with dev:shadowed. For
/// registers whose writes have no other effect. nil for op removes it.
fn devWriteShadow(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const off: u64 = @bitCast(c.luaL_checkinteger(L, 2));
    if (off & 3 != 0) return c.luaL_argerror(L, 2, "a word-aligned offset");
    if (c.lua_type(L, 3) == c.LUA_TNIL) {
        _ = d.wshadow.remove(off);
        return 0;
    }
    const opname = if (c.lua_type(L, 3) <= 0) "store" else std.mem.span(c.luaL_checklstring(L, 3, null));
    const op = std.meta.stringToEnum(LuaDev.WriteShadow.Op, opname) orelse return c.luaL_argerror(L, 3, "\"store\", \"set\", \"clear\" or \"w1c\"");
    const target: u64 = if (c.lua_type(L, 4) <= 0) off else @bitCast(c.luaL_checkinteger(L, 4));
    if (target & 3 != 0) return c.luaL_argerror(L, 4, "a word-aligned offset");
    if (!d.wshadow.contains(off)) d.checkRoom(L, d.wshadow.count());
    if (!d.fast.contains(target)) d.checkRoom(L, d.fast.count());
    d.wshadow.put(d.inst.gpa, off, .{ .target = target, .op = op }) catch return c.luaL_error(L, "out of memory");
    if (!d.fast.contains(target)) d.fast.put(d.inst.gpa, target, 0) catch return c.luaL_error(L, "out of memory");
    return 0;
}

fn devFuzzInput(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const n = c.luaL_checkinteger(L, 2);
    if (n < 1 or n > 8) return c.luaL_argerror(L, 2, "1 to 8 bytes");
    if (d.inst.fuzzInput(@intCast(n))) |v| c.lua_pushinteger(L, @bitCast(v)) else c.lua_pushnil(L);
    return 1;
}

/// dev:fuzz_stream(name): a typed fuzz input's record `name` as a string
/// ("" when the input has none), or nil while no input is given (PLAN.md
/// M33 FT-5).
fn devFuzzStream(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    var n: usize = 0;
    const p = c.luaL_checklstring(L, 2, &n);
    if (d.inst.fuzzStream(p[0..n])) |data| {
        _ = c.lua_pushlstring(L, data.ptr, data.len);
    } else c.lua_pushnil(L);
    return 1;
}

/// dev:fuzz_took(name, offset [, n]): the device hands the guest `n`
/// (default 1) bytes at `offset` (from 0) of the stream `name`, the next
/// device reads returning them -- what makes a named stream's bytes
/// variables of a concolic run (PLAN.md M33 FT-13 S5). No effect on any
/// other run.
fn devFuzzTook(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    var n: usize = 0;
    const p = c.luaL_checklstring(L, 2, &n);
    const off = c.luaL_checkinteger(L, 3);
    const count: i64 = if (c.lua_type(L, 4) <= 0) 1 else c.luaL_checkinteger(L, 4);
    if (off < 0) return c.luaL_argerror(L, 3, "an offset from 0");
    if (count < 1 or count > 255) return c.luaL_argerror(L, 4, "1 to 255 bytes");
    d.inst.fuzzTook(p[0..n], @intCast(off), @intCast(count));
    return 0;
}

fn devFuzzActive(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    c.lua_pushboolean(L, @intFromBool(d.inst.fuzzActive()));
    return 1;
}

// -- host files and the packet port ---------------------------------------------

/// The host file the machine file named `name` for this instance, or a Lua
/// error saying which names it has.
fn hostFile(L: *State, d: *LuaDev) *hostio.File {
    var n: usize = 0;
    const p = c.luaL_checklstring(L, 2, &n);
    const name = p[0..n];
    if (d.inst.host.files) |fs| if (fs.find(name)) |f| return f;
    _ = c.luaL_error(L, "no host file '%s' (the machine file's \"files\" for this peripheral names it)", p);
    unreachable;
}

/// dev:file_read(name [, offset [, len]]): bytes of a host file (to its end
/// by default; clipped at the end).
fn devFileRead(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const f = hostFile(L, d);
    const off = c.luaL_optinteger(L, 3, 0);
    const len = c.luaL_optinteger(L, 4, @intCast(hostio.MAX_FILE));
    if (off < 0 or len < 0) return c.luaL_argerror(L, 3, "negative offset or length");
    const bytes = hostio.Files.read(f, @intCast(off), @intCast(len));
    _ = c.lua_pushlstring(L, bytes.ptr, bytes.len);
    return 1;
}

fn devFileSize(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const f = hostFile(L, devOf(L));
    c.lua_pushinteger(L, @intCast(f.data.items.len));
    return 1;
}

/// dev:file_write(name, offset, bytes): store into a writable host file.
fn devFileWrite(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const f = hostFile(L, d);
    const off = c.luaL_checkinteger(L, 3);
    if (off < 0) return c.luaL_argerror(L, 3, "negative offset");
    hostio.Files.write(d.inst.gpa, f, @intCast(off), checkBytes(L, 4)) catch |e| return fileError(L, e);
    return 0;
}

/// dev:file_set(name, bytes): replace a writable host file's contents.
fn devFileSet(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const f = hostFile(L, d);
    hostio.Files.set(d.inst.gpa, f, checkBytes(L, 3)) catch |e| return fileError(L, e);
    return 0;
}

/// dev:file_flush([name]): write this instance's changed files (or the
/// one named) back to the host now.
fn devFileFlush(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const fs = d.inst.host.files orelse return 0;
    if (c.lua_type(L, 2) == c.LUA_TSTRING) {
        const f = hostFile(L, d);
        fs.flushOne(f) catch return c.luaL_error(L, "could not write a host file back");
        return 0;
    }
    fs.flush() catch return c.luaL_error(L, "could not write a host file back");
    return 0;
}

fn fileError(L: *State, e: hostio.Error) c_int {
    return switch (e) {
        error.NotWritable => c.luaL_error(L, "host file is read-only (give it \"write\": true in the machine file)"),
        error.OutOfRange => c.luaL_error(L, "host file write past 256 MiB"),
        else => c.luaL_error(L, "out of memory"),
    };
}

fn netPort(L: *State, d: *LuaDev) *netdev.Port {
    return d.inst.host.net orelse {
        _ = c.luaL_error(L, "this peripheral has no network port (give it \"net\" in the machine file)");
        unreachable;
    };
}

/// dev:net_send(frame): one Ethernet frame out.
fn devNetSend(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const frame = checkBytes(L, 2);
    if (frame.len > netdev.MAX_FRAME) return c.luaL_argerror(L, 2, "frame longer than 16 KiB");
    netPort(L, d).send(d.inst.icount(), frame);
    return 0;
}

/// dev:net_recv(): the next received frame, or nil.
fn devNetRecv(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = netPort(L, d);
    // A linked port's frame comes with the tick it arrived at (the head
    // of the timed queue, read before `recv` takes it).
    const at: ?u64 = if (port.link != null and port.timed.items.len != 0) port.timed.items[0].at else null;
    if (port.recv(d.inst.icount(), d.inst.host.input)) |f| {
        _ = c.lua_pushlstring(L, f.ptr, f.len);
        if (at) |a| {
            c.lua_pushinteger(L, @bitCast(a));
            return 2;
        }
    } else c.lua_pushnil(L);
    return 1;
}

/// dev:net_next(): the tick the next frame of a linked port arrives at
/// (it may be in the future), or nil -- what a model whose timing is the
/// frame's (a radio) schedules itself by.
fn devNetNext(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    if (d.inst.host.net) |port| if (port.link != null and port.timed.items.len != 0) {
        c.lua_pushinteger(L, @bitCast(port.timed.items[0].at));
        return 1;
    };
    c.lua_pushnil(L);
    return 1;
}

/// dev:net_pending(): is a frame waiting? Consumes nothing. A model with no
/// port gets false, so it can poll unconditionally.
fn devNetPending(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = d.inst.host.net orelse {
        c.lua_pushboolean(L, 0);
        return 1;
    };
    c.lua_pushboolean(L, @intFromBool(port.pending(d.inst.icount(), d.inst.host.input)));
    return 1;
}

// A model with no CAN port is a controller alone on its bus: what it
// sends goes nowhere, nothing arrives, and its mode is nobody's concern.

/// dev:can_send(frame): offer a 16-byte frame (candev.zig) to the bus.
fn devCanSend(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const frame = checkBytes(L, 2);
    if (candev.check(frame)) |why| return c.luaL_argerror(L, 2, why.ptr);
    if (d.inst.host.can) |p| p.send(frame[0..candev.FRAME_LEN]);
    return 0;
}

/// dev:can_recv(): the next frame for the controller (16 bytes), or nil.
fn devCanRecv(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = d.inst.host.can orelse {
        c.lua_pushnil(L);
        return 1;
    };
    if (port.recv(d.inst.icount())) |f| {
        _ = c.lua_pushlstring(L, f, f.len);
    } else c.lua_pushnil(L);
    return 1;
}

/// dev:can_pending(): is a frame waiting? False with no port.
fn devCanPending(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = d.inst.host.can orelse {
        c.lua_pushboolean(L, 0);
        return 1;
    };
    c.lua_pushboolean(L, @intFromBool(port.pending(d.inst.icount())));
    return 1;
}

/// dev:can_online(mode): 0 off the bus, 1 on it, 2 listening only.
fn devCanOnline(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const m = c.luaL_checkinteger(L, 2);
    if (m < 0 or m > 2) return c.luaL_argerror(L, 2, "0 (off the bus), 1 (on it) or 2 (listening only)");
    if (d.inst.host.can) |p| p.setMode(@enumFromInt(@as(u8, @intCast(m))));
    return 0;
}

/// dev:can_abort(tag): take back the frame tagged `tag` (0-255). True when
/// a link will confirm it (withdrawn, or sent if it was on the bus
/// already); false with no link, when the model completes the abort.
fn devCanAbort(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const tag = c.luaL_checkinteger(L, 2);
    if (tag < 0 or tag > 255) return c.luaL_argerror(L, 2, "a frame's tag, 0 to 255");
    const linked = if (d.inst.host.can) |p| p.abort(@intCast(tag)) else false;
    c.lua_pushboolean(L, @intFromBool(linked));
    return 1;
}

fn usbPort(L: *State, d: *LuaDev) *usbdev.Port {
    return d.inst.host.usb orelse {
        _ = c.luaL_error(L, "this peripheral has no USB port (give it \"usb\" in the machine file)");
        unreachable;
    };
}

/// dev:usb_next(): the host's next event, or nil --
///   "reset"
///   "urb", id, ep, is_in, setup (8 bytes, endpoint 0; else nil), data
///          (the OUT bytes; "" for IN), length (wanted, or the OUT length),
///          flags (USB/IP transfer_flags: 0x40 a zero-length packet after)
///   "unlink", id (drop that URB: cancelled, timed out, the host left)
fn devUsbNext(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = usbPort(L, d);
    const e = port.next(d.inst.icount(), d.inst.host.input) orelse {
        c.lua_pushnil(L);
        return 1;
    };
    switch (e) {
        .reset => {
            _ = c.lua_pushstring(L, "reset");
            return 1;
        },
        .unlink => |id| {
            _ = c.lua_pushstring(L, "unlink");
            c.lua_pushinteger(L, id);
            return 2;
        },
        .urb => |u| {
            _ = c.lua_pushstring(L, "urb");
            c.lua_pushinteger(L, u.id);
            c.lua_pushinteger(L, u.ep);
            c.lua_pushboolean(L, @intFromBool(u.in));
            if (u.setup) |s| {
                _ = c.lua_pushlstring(L, &s, 8);
            } else c.lua_pushnil(L);
            _ = c.lua_pushlstring(L, u.data.ptr, u.data.len);
            c.lua_pushinteger(L, u.len);
            c.lua_pushinteger(L, u.flags);
            return 8;
        },
    }
}

/// dev:usb_done(id, status, data | actual): URB `id` is done -- status 0,
/// or a negative errno (-32 EPIPE for a STALL) -- with its IN data (a
/// string) or the count of OUT bytes taken (an integer).
fn devUsbDone(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = usbPort(L, d);
    const id = c.luaL_checkinteger(L, 2);
    const status = c.luaL_checkinteger(L, 3);
    if (c.lua_type(L, 4) == c.LUA_TSTRING) {
        const data = checkBytes(L, 4);
        if (data.len > usbdev.MAX_URB) return c.luaL_argerror(L, 4, "IN data longer than 1 MiB");
        port.complete(d.inst.icount(), @truncate(@as(u64, @bitCast(id))), @truncate(status), data, @intCast(data.len));
    } else {
        const actual = c.luaL_optinteger(L, 4, 0);
        port.complete(d.inst.icount(), @truncate(@as(u64, @bitCast(id))), @truncate(status), "", @truncate(@as(u64, @bitCast(actual))));
    }
    return 0;
}

/// dev:usb_pending(): is a host event waiting? False with no port.
fn devUsbPending(L0: ?*State) callconv(.c) c_int {
    const L = L0.?;
    const d = devOf(L);
    const port = d.inst.host.usb orelse {
        c.lua_pushboolean(L, 0);
        return 1;
    };
    c.lua_pushboolean(L, @intFromBool(port.pending(d.inst.icount(), d.inst.host.input)));
    return 1;
}

// -- args ---------------------------------------------------------------------

/// Push the machine file's args (JSON) as a Lua table: objects and arrays
/// become tables (arrays 1-based, object keys strings), numbers integers
/// where they are whole, true/false booleans, null nil -- and a string that
/// is a machine-file number ("0x34000", "64K", "12") the integer it names,
/// as numbers everywhere else in a machine file are. Any other string stays
/// a string. False if the args are not JSON.
pub fn pushJsonArgs(L: *State, json: []const u8) bool {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const v = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), if (json.len == 0) "{}" else json, .{}) catch return false;
    pushJson(L, v, 0);
    return true;
}

fn pushJson(L: *State, v: std.json.Value, depth: u32) void {
    if (c.lua_checkstack(L, 3) == 0 or depth > 64) {
        c.lua_pushnil(L);
        return;
    }
    switch (v) {
        .null => c.lua_pushnil(L),
        .bool => |b| c.lua_pushboolean(L, @intFromBool(b)),
        .integer => |n| c.lua_pushinteger(L, n),
        .float => |f| c.lua_pushnumber(L, f),
        .number_string => |s| _ = c.lua_pushlstring(L, s.ptr, s.len),
        .string => |s| if (machineNumber(s)) |n| c.lua_pushinteger(L, @bitCast(n)) else {
            _ = c.lua_pushlstring(L, s.ptr, s.len);
        },
        .array => |a| {
            c.lua_createtable(L, @intCast(@min(a.items.len, std.math.maxInt(c_int))), 0);
            for (a.items, 1..) |item, i| {
                pushJson(L, item, depth + 1);
                c.lua_rawseti(L, -2, @intCast(i));
            }
        },
        .object => |o| {
            c.lua_createtable(L, 0, @intCast(@min(o.count(), std.math.maxInt(c_int))));
            var it = o.iterator();
            while (it.next()) |kv| {
                _ = c.lua_pushlstring(L, kv.key_ptr.*.ptr, kv.key_ptr.*.len);
                pushJson(L, kv.value_ptr.*, depth + 1);
                c.lua_rawset(L, -3);
            }
        },
    }
}

/// A number as machine files write them: decimal, 0x hex, with an optional
/// K/M/G suffix. Null for anything else.
fn machineNumber(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    const mult: u64 = switch (s[s.len - 1]) {
        'k', 'K' => 1 << 10,
        'm', 'M' => 1 << 20,
        'g', 'G' => 1 << 30,
        else => 1,
    };
    const digits = if (mult == 1) s else s[0 .. s.len - 1];
    if (digits.len == 0) return null;
    // Only plain digits or 0x-hex: not "1_000", "+5", "0b1" or "0o7".
    const hex = digits.len > 2 and digits[0] == '0' and (digits[1] == 'x' or digits[1] == 'X');
    const body = if (hex) digits[2..] else digits;
    for (body) |ch| {
        if (!(if (hex) std.ascii.isHex(ch) else std.ascii.isDigit(ch))) return null;
    }
    const n = std.fmt.parseInt(u64, digits, 0) catch return null;
    return std.math.mul(u64, n, mult) catch null;
}

// ---------------------------------------------------------------------------
// Tests: the example plugins and tests/plugins/lua, through a real System.

const testing = std.testing;
const build_options = @import("build_options");
const system_mod = @import("../system.zig");
const machine_file = @import("../../core/machine_file.zig");

const TestSys = struct {
    desc: machine_file.Machine,
    sys: *system_mod.System,
    log_buf: [4096]u8 = undefined,
    log: std.Io.Writer = undefined,
    out_buf: [256]u8 = undefined,
    out: std.Io.Writer = undefined,
    clock: u64 = 0,

    fn init(json: []const u8, plugins: []const []const u8) !*TestSys {
        return initWith(json, plugins, .{});
    }

    fn initWith(json: []const u8, plugins: []const []const u8, limits: Limits) !*TestSys {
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
            .lua_limits = limits,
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

fn shippedPlugin(comptime name: []const u8) []const u8 {
    return comptime std.fs.path.dirname(build_options.lua_uart).? ++ "/" ++ name;
}

test "cmsdk_uart rx console: QEMU's one-byte buffer, filled by a poll that wakes WFI" {
    // PLAN.md M32 BUG-5: STATE showed RX full whenever RXEN was set, DATA
    // read 0 from an empty console (endless NULs), INTSTATUS.RX was never
    // set. QEMU's hw/char/cmsdk-apb-uart.c is the reference.
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "u", "plugin": "cmsdk_uart", "model": "cmsdk-uart", "base": "0x40004000", "size": "0x1000",
        \\    "irqs": [5, 6, 7], "args": { "rx": "console", "poll": 100 } } ] }
    , &.{shippedPlugin("cmsdk_uart.lua")});
    defer ts.deinit();
    const Seen = struct {
        var level = [_]bool{false} ** 8;
        fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
            _ = ctx;
            _ = source;
            level[i] = l;
        }
    };
    ts.sys.setIrqSink(.{ .func = Seen.f });
    ts.sys.space.console_in.reset("ab");
    try ts.store(0x4000_4008, 0x0a); // CTRL: RXEN, RXINTEN
    // Nothing has arrived yet.
    try testing.expectEqual(0, try ts.load(0x4000_4004));
    try testing.expectEqual(0, try ts.load(0x4000_400c));
    // The poll is a timer: a core asleep in WFI is woken by it.
    try testing.expectEqual(100, ts.sys.nextDeadline().?);
    ts.clock = 100;
    try testing.expect(ts.sys.wakeSoonestTimer());
    try testing.expectEqual(2, try ts.load(0x4000_4004)); // STATE.RXFULL
    try testing.expectEqual(2, try ts.load(0x4000_400c)); // INTSTATUS.RX
    try testing.expect(Seen.level[5]);
    try testing.expectEqual('a', try ts.load(0x4000_4000));
    try testing.expectEqual(0, try ts.load(0x4000_4004));
    try ts.store(0x4000_400c, 2); // W1C
    try testing.expect(!Seen.level[5]);
    // The second byte, then none: the console is spent and the poll stops.
    ts.clock = 300;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(2, try ts.load(0x4000_4004));
    try testing.expectEqual('b', try ts.load(0x4000_4000));
    ts.clock = 600;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(0x4000_4004));
    try testing.expect(ts.sys.nextDeadline() == null);
    // An empty buffer reads its last byte again, as QEMU's rxbuf does.
    try testing.expectEqual('b', try ts.load(0x4000_4000));
}

/// For the console-RX tests: the last level each IRQ line was set to.
const IrqLevels = struct {
    var level = [_]bool{false} ** 64;
    fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
        _ = ctx;
        _ = source;
        level[i] = l;
    }
};

test "stm32 USART: console input wakes a core waiting in WFI for RXNE" {
    // PLAN.md M32 BUG-5: poll_rx ran only from read, so firmware asleep
    // until the RXNE interrupt never woke.
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "usart1", "plugin": "lib-stm32", "model": "usart", "base": "0x40011000", "size": "0x400",
        \\    "irq": 37, "args": { "layout": "v1", "poll": 100 } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    ts.sys.space.console_in.reset("z");
    try ts.store(0x4001_100c, (1 << 13) | (1 << 5) | (1 << 2)); // CR1: UE, RXNEIE, RE
    try testing.expect(!IrqLevels.level[37]);
    ts.clock = 50;
    try testing.expect(ts.sys.wakeSoonestTimer()); // WFI: the poll is the wake
    try testing.expect(IrqLevels.level[37]);
    try testing.expect(try ts.load(0x4001_1000) & (1 << 5) != 0); // SR.RXNE
    try testing.expectEqual('z', try ts.load(0x4001_1004)); // DR
    try testing.expect(!IrqLevels.level[37]);
}

/// An STM32 I2C v2 register read of `out.len` bytes at device `a7`'s
/// register `reg` (a write of the register, then a read with AUTOEND).
fn i2cV2Read(ts: *TestSys, a7: u64, reg: u64, out: []u8) !void {
    const base = 0x4000_5400;
    try ts.store(base + 0x04, (a7 << 1) | (1 << 16) | (1 << 13));
    try ts.store(base + 0x28, reg);
    try ts.store(base + 0x04, (a7 << 1) | (1 << 10) | (@as(u64, out.len) << 16) | (1 << 13) | (1 << 25));
    for (out) |*b| b.* = @intCast(try ts.load(base + 0x24));
}

test "busdev typed fuzz streams: a sensor's replies, its interrupt's gaps, an EEPROM's patches (PLAN.md M33 FT-5)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "i2c1", "plugin": "lib-stm32", "model": "i2c", "base": "0x40005400", "size": "0x400",
        \\    "irqs": [31, 32, 6], "args": { "layout": "v2", "devices": [
        \\      { "type": "sensor", "addr": "0x48", "regs": { "0x3a": 4, "0x3b": "0x11" }, "fuzz": true,
        \\        "int": { "line": 2, "every": 100 } },
        \\      { "type": "at24c", "addr": "0x50", "size": 256, "fuzz": true } ] } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    const Rises = struct {
        var n: u32 = 0;
        fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
            _ = ctx;
            _ = source;
            if (i == 6 and l) n += 1;
        }
    };
    Rises.n = 0;
    ts.sys.setIrqSink(.{ .func = Rises.f });
    try ts.store(0x4000_5400, 1); // CR1.PE
    var b: [4]u8 = undefined;
    // No input given yet (a boot to the start point): the model.
    try i2cV2Read(ts, 0x48, 0x3a, b[0..1]);
    try testing.expectEqual(4, b[0]);

    // A typed input: replies for the sensor, gaps for its pin, a patch over
    // the EEPROM, and a default stream nobody here reads.
    const input = "LBS1" ++
        "\x0bi2c1.sensor\x01\x05\x00\x3a\x01\x40\x3b\x00" ++
        "\x0fi2c1.sensor.int\x02\x08\x00\x0a\x00\x00\x00\x0a\x00\x00\x00" ++
        "\x0ai2c1.at24c\x03\x08\x00\x02\x00\x00\x00\x02\x00\xaa\xbb" ++
        "\x00\x00\x01\x00\x99";
    ts.sys.space.input.setFuzz(input);
    try i2cV2Read(ts, 0x48, 0x3a, b[0..1]);
    try testing.expectEqual(0x40, b[0]); // the reply
    try i2cV2Read(ts, 0x48, 0x3a, b[0..1]);
    try testing.expectEqual(4, b[0]); // used up: the model
    try i2cV2Read(ts, 0x48, 0x3b, b[0..2]);
    try testing.expectEqualSlices(u8, &.{ 0x11, 0 }, b[0..2]); // an empty reply: the model

    // The pin: every 100 from the model, then the stream's gaps of 10 while
    // they last, then the model's again.
    for ([_]u64{ 100, 110, 120 }, 1..) |t, k| {
        try testing.expectEqual(t, ts.sys.nextDeadline().?);
        ts.clock = t;
        ts.sys.serviceTimers(t);
        try testing.expectEqual(@as(u32, @intCast(k)), Rises.n);
    }
    try testing.expectEqual(220, ts.sys.nextDeadline().?);

    // The EEPROM: the patch over its erased bytes; a write replaces it.
    try i2cV2Read(ts, 0x50, 0, b[0..4]);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 0xaa, 0xbb }, b[0..4]);
    try ts.store(0x4000_5404, (0x50 << 1) | (2 << 16) | (1 << 13) | (1 << 25));
    try ts.store(0x4000_5428, 3);
    try ts.store(0x4000_5428, 0x55);
    try i2cV2Read(ts, 0x50, 2, b[0..2]);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0x55 }, b[0..2]);
    // The default stream is untouched by all of it.
    try testing.expectEqual(@as(usize, 1), ts.sys.space.input.remaining());
}

/// One SPI transaction on an STM32 SPI v1 at `base` whose device has no
/// chip select (selected while SPE is set): `tx` out, what came back into
/// `rx`.
fn spiTxn(ts: *TestSys, base: u64, tx: []const u8, rx: []u8) !void {
    try ts.store(base, 0x44); // CR1: SPE, MSTR
    for (tx, 0..) |b, i| {
        try ts.store(base + 0x0c, b);
        const v: u8 = @intCast(try ts.load(base + 0x0c));
        if (i < rx.len) rx[i] = v;
    }
    try ts.store(base, 0x04); // SPE off: deselected, the command ends
}

test "busdev typed fuzz streams: a write or erase before the first read replaces the patch (PLAN.md M33 FT-5)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [
        \\    { "name": "i2c1", "plugin": "lib-stm32", "model": "i2c", "base": "0x40005400", "size": "0x400",
        \\      "irqs": [31, 32], "args": { "layout": "v2", "devices": [
        \\        { "type": "at24c", "addr": "0x50", "size": 256, "fuzz": true } ] } },
        \\    { "name": "spi1", "plugin": "lib-stm32", "model": "spi", "base": "0x40013000", "size": "0x400", "irq": 35,
        \\      "args": { "devices": [ { "type": "spinor", "size": "64K", "fuzz": true } ] } },
        \\    { "name": "spi2", "plugin": "lib-stm32", "model": "spi", "base": "0x40003800", "size": "0x400", "irq": 36,
        \\      "args": { "devices": [ { "type": "spinor", "size": "64K", "fuzz": true } ] } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    try ts.store(0x4000_5400, 1); // I2C CR1.PE
    const input = "LBS1" ++
        "\x0ai2c1.at24c\x03\x08\x00\x02\x00\x00\x00\x02\x00\xaa\xbb" ++
        "\x0bspi1.spinor\x03\x0a\x00\x10\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x0bspi2.spinor\x03\x08\x00\x00\x20\x00\x00\x02\x00\x12\x34";
    ts.sys.space.input.setFuzz(input);
    var b: [8]u8 = undefined;
    // The EEPROM: a page write of byte 2 before anything is read.
    try ts.store(0x4000_5404, (0x50 << 1) | (2 << 16) | (1 << 13) | (1 << 25));
    try ts.store(0x4000_5428, 2);
    try ts.store(0x4000_5428, 0x55);
    try i2cV2Read(ts, 0x50, 2, b[0..2]);
    try testing.expectEqualSlices(u8, &.{ 0x55, 0xbb }, b[0..2]);
    // spi1's flash: a sector erase over the patch before any read.
    try spiTxn(ts, 0x4001_3000, &.{0x06}, &.{});
    try spiTxn(ts, 0x4001_3000, &.{ 0x20, 0, 0, 0x10 }, &.{});
    try spiTxn(ts, 0x4001_3000, &.{ 0x03, 0, 0, 0x10, 0, 0, 0, 0 }, b[0..8]);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 0xff, 0xff }, b[4..8]);
    // spi2's flash: a chip erase.
    try spiTxn(ts, 0x4000_3800, &.{0x06}, &.{});
    try spiTxn(ts, 0x4000_3800, &.{0xc7}, &.{});
    try spiTxn(ts, 0x4000_3800, &.{ 0x03, 0, 0x20, 0, 0, 0 }, b[0..6]);
    try testing.expectEqualSlices(u8, &.{ 0xff, 0xff }, b[4..6]);
}

/// The setup error a machine's Lua models give, copied into `buf`.
fn setupRefusal(json: []const u8, buf: []u8) ![]const u8 {
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator, json, &mdiag);
    defer desc.deinit();
    var diag = system_mod.Diagnostic{};
    var log_buf: [512]u8 = undefined;
    var log = std.Io.Writer.fixed(&log_buf);
    const sys = system_mod.System.create(testing.allocator, &desc, .{
        .plugin_paths = &.{shippedPlugin("lib/stm32.lua")},
        .io = testing.io,
        .log_out = &log,
        .console = &log,
    }, &diag) catch {
        const t = diag.lua.text();
        const n = @min(t.len, buf.len);
        @memcpy(buf[0..n], t[0..n]);
        return buf[0..n];
    };
    sys.destroy();
    return error.TestExpectedRefusal;
}

test "busdev: \"int\" where the controller never pulses it, and two devices on one stream, are refused (PLAN.md M33 FT-5)" {
    var buf: [512]u8 = undefined;
    // A sensor on SPI: the STM32 SPI forwards no timer ticks.
    const a = try setupRefusal(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "spi1", "plugin": "lib-stm32", "model": "spi", "base": "0x40013000", "size": "0x400",
        \\    "args": { "devices": [ { "type": "sensor", "int": { "line": 1, "every": 100 } } ] } } ] }
    , &buf);
    try testing.expect(std.mem.indexOf(u8, a, "spi1") != null);
    try testing.expect(std.mem.indexOf(u8, a, "\"int\"") != null);
    // Two unnamed sensors would both read i2c1.sensor.
    const b = try setupRefusal(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "i2c1", "plugin": "lib-stm32", "model": "i2c", "base": "0x40005400", "size": "0x400",
        \\    "args": { "layout": "v2", "devices": [ { "type": "sensor", "addr": "0x48", "fuzz": true },
        \\                                          { "type": "sensor", "addr": "0x49", "fuzz": true } ] } } ] }
    , &buf);
    try testing.expect(std.mem.indexOf(u8, b, "i2c1.sensor") != null);
    // Named apart, they are two streams.
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "i2c1", "plugin": "lib-stm32", "model": "i2c", "base": "0x40005400", "size": "0x400",
        \\    "args": { "layout": "v2", "devices": [ { "type": "sensor", "name": "t", "addr": "0x48", "fuzz": true },
        \\                                          { "type": "sensor", "name": "h", "addr": "0x49", "fuzz": true } ] } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    ts.deinit();
}

test "busdev \"int\" on the nRF TWIM and SPIM and the ESP I2C and SPI: the pin pulses, takes the stream's gaps, restarts after a reset (PLAN.md M33 FT-5)" {
    const Rises = struct {
        var n: u32 = 0;
        fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
            _ = ctx;
            _ = source;
            if (i == 6 and l) n += 1;
        }
    };
    const cases = [_]struct { plugin: []const u8, lib: []const u8, model: []const u8 }{
        .{ .plugin = "lib-nrf", .lib = "lib/nrf.lua", .model = "twim" },
        .{ .plugin = "lib-nrf", .lib = "lib/nrf.lua", .model = "spim" },
        .{ .plugin = "lib-esp-bus", .lib = "lib/esp_bus.lua", .model = "i2c" },
        .{ .plugin = "lib-esp-bus", .lib = "lib/esp_bus.lua", .model = "spi" },
        // esp32c3.lua's spi2 is esp_bus.lua's spi behind a wrapper.
        .{ .plugin = "esp32c3", .lib = "esp32c3.lua", .model = "spi2" },
    };
    inline for (cases) |cs| {
        var jbuf: [512]u8 = undefined;
        const json = try std.fmt.bufPrint(&jbuf,
            \\{{ "arch": "armv7m", "memory": [],
            \\  "peripherals": [ {{ "name": "bus", "plugin": "{s}", "model": "{s}", "base": "0x40003000", "size": "0x1000",
            \\    "irqs": [3, 6], "args": {{ "devices": [
            \\      {{ "type": "sensor", "addr": "0x48", "fuzz": true, "int": {{ "line": 1, "every": 100 }} }} ] }} }} ] }}
        , .{ cs.plugin, cs.model });
        const ts = try TestSys.init(json, &.{shippedPlugin(cs.lib)});
        defer ts.deinit();
        Rises.n = 0;
        ts.sys.setIrqSink(.{ .func = Rises.f });
        // Gaps of 10 for the pin, twice; then the model's 100 again.
        ts.sys.space.input.setFuzz("LBS1" ++ "\x0ebus.sensor.int\x02\x08\x00\x0a\x00\x00\x00\x0a\x00\x00\x00");
        for ([_]u64{ 100, 110, 120 }, 1..) |t, k| {
            try testing.expectEqual(t, ts.sys.nextDeadline().?);
            ts.clock = t;
            ts.sys.serviceTimers(t);
            try testing.expectEqual(@as(u32, @intCast(k)), Rises.n);
        }
        try testing.expectEqual(220, ts.sys.nextDeadline().?);
        // A reset clears the machine's timers: the pin's starts again.
        ts.clock = 150;
        ts.sys.reset(.warm);
        try testing.expectEqual(250, ts.sys.nextDeadline().?);
        ts.clock = 250;
        ts.sys.serviceTimers(250);
        try testing.expectEqual(4, Rises.n);
    }
}

test "two ports on one named fuzz stream are refused (PLAN.md M33 FT-5)" {
    const cases = [_][]const u8{
        \\"net": { "fuzz": "s0" } }, { "name": "p1", "plugin": "lib-stm32", "model": "regfile", "base": "0x40011000", "size": "0x400", "net": { "fuzz": "s0" } } ] }
        ,
        \\"net": { "fuzz": "s0" } }, { "name": "p1", "plugin": "lib-stm32", "model": "regfile", "base": "0x40011000", "size": "0x400", "usb": { "fuzz": "s0" } } ] }
        ,
    };
    for (cases) |tail| {
        var jbuf: [600]u8 = undefined;
        const json = try std.fmt.bufPrint(&jbuf,
            \\{{ "arch": "armv7m", "memory": [],
            \\  "peripherals": [ {{ "name": "p0", "plugin": "lib-stm32", "model": "regfile", "base": "0x40010000", "size": "0x400", {s}
        , .{tail});
        var mdiag = machine_file.Diagnostic{};
        var desc = try machine_file.parse(testing.allocator, json, &mdiag);
        defer desc.deinit();
        var diag = system_mod.Diagnostic{};
        var log_buf: [512]u8 = undefined;
        var log = std.Io.Writer.fixed(&log_buf);
        if (system_mod.System.create(testing.allocator, &desc, .{
            .plugin_paths = &.{shippedPlugin("lib/stm32.lua")},
            .io = testing.io,
            .log_out = &log,
            .console = &log,
        }, &diag)) |sys| {
            sys.destroy();
            return error.TestExpectedRefusal;
        } else |_| {}
        const why = diag.subject[0..diag.subject_len];
        try testing.expect(std.mem.indexOf(u8, why, "p1") != null);
        try testing.expect(std.mem.indexOf(u8, why, "'s0' is p0's too") != null);
    }
    // Two names, or both on the default stream: built.
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "p0", "plugin": "lib-stm32", "model": "regfile", "base": "0x40010000", "size": "0x400", "net": { "fuzz": "s0" } },
        \\                   { "name": "p1", "plugin": "lib-stm32", "model": "regfile", "base": "0x40011000", "size": "0x400", "usb": { "fuzz": "s1" } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    ts.deinit();
}

test "busdev \"int\" with \"hold\": a level for that long, the next rise where its gap put it or after the fall (PLAN.md M33 FT-5)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "bus", "plugin": "lib-esp-bus", "model": "i2c", "base": "0x40003000", "size": "0x1000",
        \\    "irqs": [3, 6], "args": { "devices": [
        \\      { "type": "sensor", "addr": "0x48", "fuzz": true, "int": { "line": 1, "every": 100, "hold": 30 } } ] } } ] }
    , &.{shippedPlugin("lib/esp_bus.lua")});
    defer ts.deinit();
    const Line = struct {
        var high: bool = false;
        var rises: u32 = 0;
        fn f(ctx: ?*anyopaque, source: usize, i: u32, l: bool) void {
            _ = ctx;
            _ = source;
            if (i != 6) return;
            if (l and !high) rises += 1;
            high = l;
        }
    };
    Line.high = false;
    Line.rises = 0;
    ts.sys.setIrqSink(.{ .func = Line.f });
    // A gap of 60 (past the fall at 130), then one of 5 (inside the hold:
    // the rise comes an instruction after the fall).
    ts.sys.space.input.setFuzz("LBS1" ++ "\x0ebus.sensor.int\x02\x08\x00\x3c\x00\x00\x00\x05\x00\x00\x00");
    const steps = [_]struct { at: u64, high: bool, rises: u32 }{
        .{ .at = 100, .high = true, .rises = 1 }, .{ .at = 130, .high = false, .rises = 1 },
        .{ .at = 160, .high = true, .rises = 2 }, .{ .at = 190, .high = false, .rises = 2 },
        .{ .at = 191, .high = true, .rises = 3 }, .{ .at = 221, .high = false, .rises = 3 },
        .{ .at = 291, .high = true, .rises = 4 },
    };
    for (steps) |st| {
        try testing.expectEqual(st.at, ts.sys.nextDeadline().?);
        ts.clock = st.at;
        ts.sys.serviceTimers(st.at);
        try testing.expectEqual(st.high, Line.high);
        try testing.expectEqual(st.rises, Line.rises);
    }
    // A reset while the line is high lowers it and starts the pin again.
    ts.clock = 300;
    ts.sys.reset(.warm);
    try testing.expect(!Line.high);
    try testing.expectEqual(400, ts.sys.nextDeadline().?);
}

test "stm32 F0/L0 RCC, PWR and FLASH: the ready bits, MSI range, VOSF and PECR's keys the HAL waits on (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv6m", "cpu": "cortex-m0", "memory": [],
        \\  "peripherals": [
        \\    { "name": "rcc0", "plugin": "lib-stm32", "model": "rcc", "base": "0x40021000", "size": "0x400", "args": { "family": "f0" } },
        \\    { "name": "rccl", "plugin": "lib-stm32", "model": "rcc", "base": "0x40031000", "size": "0x400", "args": { "family": "l0" } },
        \\    { "name": "pwrl", "plugin": "lib-stm32", "model": "pwr", "base": "0x40007000", "size": "0x400", "args": { "family": "l0" } },
        \\    { "name": "fll", "plugin": "lib-stm32", "model": "flash", "base": "0x40022000", "size": "0x400", "args": { "family": "l0" } },
        \\    { "name": "fl0", "plugin": "lib-stm32", "model": "flash", "base": "0x40032000", "size": "0x400", "args": { "family": "f1", "acr": "0x30" } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    // F0 (RM0091 6.4): HSI on and ready at reset; HSE, HSI48 (CR2) and
    // the PLL ready once enabled; SWS = SW, HSI48's 0b11 too.
    try testing.expectEqual(0x83, try ts.load(0x4002_1000));
    try ts.store(0x4002_1000, 0x83 | (1 << 16) | (1 << 24));
    try testing.expectEqual(0x83 | (3 << 16) | (3 << 24), try ts.load(0x4002_1000));
    try ts.store(0x4002_1034, 1 << 16);
    try testing.expectEqual((1 << 16) | (1 << 17), try ts.load(0x4002_1034));
    try ts.store(0x4002_1004, 3);
    try testing.expectEqual(0xf, try ts.load(0x4002_1004));
    try testing.expectEqual(0x14, try ts.load(0x4002_1014)); // AHBENR
    // L0 (RM0377 7.3): MSI on and ready, MSIRANGE 5; HSI16RDYF, HSI48RDY
    // (CRRCR), SWS at CFGR 0x0c, LSIRDY/LSERDY in CSR.
    try testing.expectEqual(0x300, try ts.load(0x4003_1000));
    try testing.expectEqual(5, (try ts.load(0x4003_1004)) >> 13 & 7);
    try ts.store(0x4003_1000, 0x300 | 1 | (1 << 24));
    try testing.expectEqual(0x300 | 5 | (3 << 24), try ts.load(0x4003_1000));
    try ts.store(0x4003_1008, 1);
    try testing.expectEqual(3, try ts.load(0x4003_1008));
    try ts.store(0x4003_100c, 1);
    try testing.expectEqual(5, try ts.load(0x4003_100c));
    try ts.store(0x4003_1050, 0x101);
    try testing.expectEqual(0x303, (try ts.load(0x4003_1050)) & 0xffff);
    // L0 PWR: range 2 at reset; VOSF never set, VREFINTRDYF set, REGLPF
    // following LPRUN.
    try testing.expectEqual(0x1000, try ts.load(0x4000_7000));
    try testing.expectEqual(0x8, try ts.load(0x4000_7004));
    try ts.store(0x4000_7000, 0x0800 | (1 << 14));
    try testing.expectEqual(0x28, try ts.load(0x4000_7004));
    // L0 FLASH: PECR locked; PRGKEYR's keys do nothing while PELOCK is
    // set, PEKEYR's clear it, then PRGKEYR's PRGLOCK; SR READY|ENDHV.
    try testing.expectEqual(7, try ts.load(0x4002_2004));
    try ts.store(0x4002_2010, 0x8c9daebf);
    try ts.store(0x4002_2010, 0x13141516);
    try testing.expectEqual(7, try ts.load(0x4002_2004));
    try ts.store(0x4002_200c, 0x89abcdef);
    try ts.store(0x4002_200c, 0x02030405);
    try testing.expectEqual(6, try ts.load(0x4002_2004));
    try ts.store(0x4002_2010, 0x8c9daebf);
    try ts.store(0x4002_2010, 0x13141516);
    try testing.expectEqual(4, try ts.load(0x4002_2004));
    try testing.expectEqual(0x0c, try ts.load(0x4002_2018));
    try ts.store(0x4002_2000, 1); // LATENCY kept
    try testing.expectEqual(1, try ts.load(0x4002_2000));
    // The F0's FLASH: the F1's layout with RM0091's ACR reset.
    try testing.expectEqual(0x30, try ts.load(0x4003_2000));
    try testing.expectEqual(0x80, try ts.load(0x4003_2010));
}

test "stm32 L0 FLASH: PECR is read-only while PELOCK is set, its locks only set by a write, a wrong key locks until reset (RM0377 3.3.4)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv6m", "cpu": "cortex-m0+", "memory": [],
        \\  "peripherals": [
        \\    { "name": "fll", "plugin": "lib-stm32", "model": "flash", "base": "0x40022000", "size": "0x400", "args": { "family": "l0" } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    const pecr = 0x4002_2004;
    const pekeyr = 0x4002_200c;
    const prgkeyr = 0x4002_2010;
    // PELOCK set: a PECR write changes nothing, its locks included.
    try ts.store(pecr, 0);
    try testing.expectEqual(7, try ts.load(pecr));
    // Unlocked: the locks are set by a write, never cleared by one.
    try ts.store(pekeyr, 0x89abcdef);
    try ts.store(pekeyr, 0x02030405);
    try testing.expectEqual(6, try ts.load(pecr));
    try ts.store(pecr, 0x8); // PROG; PRGLOCK and OPTLOCK written 0
    try testing.expectEqual(0xe, try ts.load(pecr));
    try ts.store(prgkeyr, 0x8c9daebf);
    try ts.store(prgkeyr, 0x13141516);
    try testing.expectEqual(0xc, try ts.load(pecr));
    try ts.store(pecr, 0xe); // HAL_FLASH_Lock: PRGLOCK, then PELOCK
    try ts.store(pecr, 0xf);
    try testing.expectEqual(0xf, try ts.load(pecr));
    try ts.store(pecr, 0);
    try testing.expectEqual(0xf, try ts.load(pecr));
    // A wrong key: PELOCK stays set until reset, the right pair included.
    try ts.store(pekeyr, 0x89abcdef);
    try ts.store(pekeyr, 0x12345678);
    try ts.store(pekeyr, 0x89abcdef);
    try ts.store(pekeyr, 0x02030405);
    try testing.expectEqual(0xf, try ts.load(pecr));
    ts.sys.reset(.warm);
    try testing.expectEqual(7, try ts.load(pecr));
    try ts.store(pekeyr, 0x89abcdef);
    try ts.store(pekeyr, 0x02030405);
    try testing.expectEqual(6, try ts.load(pecr));
    // The same for PRGKEYR: a wrong key keeps PRGLOCK until reset.
    try ts.store(prgkeyr, 0x11111111);
    try ts.store(prgkeyr, 0x8c9daebf);
    try ts.store(prgkeyr, 0x13141516);
    try testing.expectEqual(6, try ts.load(pecr));
}

test "stm32 channel DMA (F0/L0): a USART's TX on its channel, memory-to-memory, CSELR's choice, shared lines (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv6m", "cpu": "cortex-m0",
        \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
        \\  "peripherals": [
        \\    { "name": "usart2", "plugin": "lib-stm32", "model": "usart", "base": "0x40004400", "size": "0x400", "irq": 28,
        \\      "args": { "layout": "v2", "rx": "none", "dma_tx": "usart2_tx", "dma_rx": "usart2_rx" } },
        \\    { "name": "dma1", "plugin": "lib-stm32", "model": "dma_ch", "base": "0x40020000", "size": "0x400", "irqs": [9, 10, 11],
        \\      "args": { "lines": [0, 1, 1, 2, 2, 2, 2], "map": [[], ["usart1_tx"], [], ["usart2_tx"], ["usart2_rx"], [], []] } },
        \\    { "name": "dmal", "plugin": "lib-stm32", "model": "dma_ch", "base": "0x40030000", "size": "0x400", "irqs": [20, 21, 22],
        \\      "args": { "lines": [0, 1, 1, 2, 2, 2, 2], "csel": [{}, { "4": "usart2_tx", "5": "lpuart1_tx" }, {}, {}, {}, {}, {}] } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    try ts.store(0x2000_0000, 0x0021_6968); // "hi!"
    try ts.store(0x4000_4400, 1 | 8); // USART2 CR1: UE, TE
    // Channel 4: memory to TDR, MINC, TCIE; no data until DMAT.
    try ts.store(0x4002_0000 + 0x08 + 20 * 3 + 0x8, 0x4000_4428);
    try ts.store(0x4002_0000 + 0x08 + 20 * 3 + 0xc, 0x2000_0000);
    try ts.store(0x4002_0000 + 0x08 + 20 * 3 + 0x4, 3);
    try ts.store(0x4002_0000 + 0x08 + 20 * 3, 0x10 | 0x80 | 2 | 1);
    try testing.expectEqualStrings("", ts.out.buffered());
    try ts.store(0x4000_4408, 0x80); // CR3.DMAT
    try testing.expectEqualStrings("hi!", ts.out.buffered());
    try testing.expectEqual(0, try ts.load(0x4002_0000 + 0x08 + 20 * 3 + 0x4)); // CNDTR
    try testing.expectEqual(1, (try ts.load(0x4002_0000 + 0x08 + 20 * 3)) & 1); // EN stays
    try testing.expectEqual(0x7 << 12, try ts.load(0x4002_0000)); // GIF4, TCIF4, HTIF4
    try testing.expect(IrqLevels.level[11] and !IrqLevels.level[10]);
    try ts.store(0x4002_0004, 1 << 12); // CGIF4
    try testing.expectEqual(0, try ts.load(0x4002_0000));
    try testing.expect(!IrqLevels.level[11]);
    // Channel 2 memory-to-memory, a word: at once, on the channel 2-3 line.
    try ts.store(0x4002_0000 + 0x08 + 20 * 1 + 0x8, 0x2000_0000);
    try ts.store(0x4002_0000 + 0x08 + 20 * 1 + 0xc, 0x2000_0100);
    try ts.store(0x4002_0000 + 0x08 + 20 * 1 + 0x4, 1);
    try ts.store(0x4002_0000 + 0x08 + 20 * 1, 0x4000 | (2 << 10) | (2 << 8) | 2 | 1);
    try testing.expectEqual(0x0021_6968, try ts.load(0x2000_0100));
    try testing.expect(IrqLevels.level[10]);
    // CSELR: channel 2 serves USART2's TX only once its field selects 4.
    try ts.store(0x2000_0200, 0x4b4f); // "OK"
    try ts.store(0x4003_0000 + 0x08 + 20 * 1 + 0x8, 0x4000_4428);
    try ts.store(0x4003_0000 + 0x08 + 20 * 1 + 0xc, 0x2000_0200);
    try ts.store(0x4003_0000 + 0x08 + 20 * 1 + 0x4, 2);
    try ts.store(0x4003_0000 + 0x08 + 20 * 1, 0x10 | 0x80 | 1);
    try testing.expectEqualStrings("hi!", ts.out.buffered());
    try ts.store(0x4003_00a8, 4 << 4);
    try testing.expectEqualStrings("hi!OK", ts.out.buffered());
    try testing.expectEqual(4 << 4, try ts.load(0x4003_00a8));
}

/// A bxCAN (stm32.lua's `can`) whose CAN port is linked to a sink: what it
/// sends, where it says it is, what it aborts; and frames put in for it.
const CanBench = struct {
    ts: *TestSys,
    port: *candev.Port,
    sent: [16]candev.Frame = undefined,
    n: usize = 0,
    mode: candev.Mode = .off,
    aborted: [4]u8 = undefined,
    na: usize = 0,
    ord: u64 = 0,

    const base = 0x4000_6400;

    fn init(self: *CanBench) !void {
        self.* = .{ .ts = try TestSys.init(
            \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
            \\  "peripherals": [
            \\    { "name": "can1", "plugin": "lib-stm32", "model": "can", "base": "0x40006400", "size": "0x400",
            \\      "irqs": [19, 20, 21, 22], "can": {} } ] }
        , &.{shippedPlugin("lib/stm32.lua")}), .port = undefined };
        self.port = self.ts.sys.can_ports.items[0];
        self.port.linkTo(.{ .ctx = self, .send = send, .online = online, .abort = abort });
    }

    fn send(ctx: *anyopaque, f: *const candev.Frame) void {
        const self: *CanBench = @ptrCast(@alignCast(ctx));
        self.sent[self.n] = f.*;
        self.n += 1;
    }
    fn online(ctx: *anyopaque, m: candev.Mode) void {
        const self: *CanBench = @ptrCast(@alignCast(ctx));
        self.mode = m;
    }
    fn abort(ctx: *anyopaque, tag: u8) void {
        const self: *CanBench = @ptrCast(@alignCast(ctx));
        self.aborted[self.na] = tag;
        self.na += 1;
    }

    fn load(self: *CanBench, off: u64) !u64 {
        return self.ts.load(base + off);
    }
    fn store(self: *CanBench, off: u64, v: u64) !void {
        return self.ts.store(base + off, v);
    }
    /// The last frame sent, confirmed with `flags` (candev.Flags).
    fn confirm(self: *CanBench, f: candev.Frame, flags: u8) !void {
        var conf = f;
        conf[5] = candev.Flags.confirm | flags;
        try self.put(conf);
    }
    fn put(self: *CanBench, f: candev.Frame) !void {
        self.ord += 1;
        try self.port.arrive(.{ .at = 0, .ns = 0, .ord = self.ord, .data = &f });
    }
    /// Fill mailbox `i` and request it: identifier, DLC, data.
    fn request(self: *CanBench, i: u64, id: u32, rtr: bool, dlc: u64, lo: u32, hi: u32) !void {
        try self.store(0x184 + 0x10 * i, dlc);
        try self.store(0x188 + 0x10 * i, lo);
        try self.store(0x18c + 0x10 * i, hi);
        try self.store(0x180 + 0x10 * i, @as(u64, id) << 21 | @as(u64, @intFromBool(rtr)) << 1 | 1);
    }
};

test "stm32 WB RCC and PWR: the ready bits, the prescaler-applied flags and VOSF the HAL waits on; the channel DMA through DMAMUX1 (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4",
        \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
        \\  "peripherals": [
        \\    { "name": "rcc", "plugin": "lib-stm32", "model": "rcc", "base": "0x58000000", "size": "0x400", "args": { "family": "wb" } },
        \\    { "name": "pwr", "plugin": "lib-stm32", "model": "pwr", "base": "0x58000400", "size": "0x400", "args": { "family": "wb" } },
        \\    { "name": "usart1", "plugin": "lib-stm32", "model": "usart", "base": "0x40013800", "size": "0x400", "irq": 36,
        \\      "args": { "layout": "v2", "rx": "none", "dma_rx": 14, "dma_tx": 15 } },
        \\    { "name": "dma1", "plugin": "lib-stm32", "model": "dma_ch", "base": "0x40020000", "size": "0x400",
        \\      "irqs": [11, 12, 13, 14, 15, 16, 17], "args": { "mux": 0 } },
        \\    { "name": "dma2", "plugin": "lib-stm32", "model": "dma_ch", "base": "0x40020400", "size": "0x400",
        \\      "irqs": [55, 56, 57, 58, 59, 60, 61], "args": { "mux": 7 } },
        \\    { "name": "dmamux1", "plugin": "lib-stm32", "model": "dmamux", "base": "0x40020800", "size": "0x400" } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    // RCC (stm32wb55xx.h): MSI on and ready at reset, range 6; the
    // prescaler-applied flags read set whatever is written.
    try testing.expectEqual(0x63, try ts.load(0x5800_0000));
    try testing.expectEqual(0x0007_0000, try ts.load(0x5800_0008));
    try testing.expectEqual(0x0003_0000, try ts.load(0x5800_0108));
    // The sleep-mode clock enables at ST's reset values (STM32WB55_CM4.svd),
    // the second core's too.
    try testing.expectEqual(0x0001_1207, try ts.load(0x5800_0068));
    try testing.expectEqual(0x0001_209f, try ts.load(0x5800_006c));
    try testing.expectEqual(0x0307_0100, try ts.load(0x5800_0070));
    try testing.expectEqual(0x85a0_4e01, try ts.load(0x5800_0078));
    try testing.expectEqual(0x21, try ts.load(0x5800_007c));
    try testing.expectEqual(0x0026_5800, try ts.load(0x5800_0080));
    try testing.expectEqual(0x0307_0000, try ts.load(0x5800_0170));
    try testing.expectEqual(0x85a0_4601, try ts.load(0x5800_0178));
    try testing.expectEqual(0x3, try ts.load(0x5800_0184));
    try ts.store(0x5800_0000, 0x61 | (1 << 8) | (1 << 16) | (1 << 24)); // HSION, HSEON, PLLON
    try testing.expectEqual(0x63 | (5 << 8) | (3 << 16) | (3 << 24), try ts.load(0x5800_0000));
    try ts.store(0x5800_0008, 0x3 | (0x8 << 4)); // SW = PLL, HPRE /2: the flags written 0
    try testing.expectEqual(0x0007_0000 | 0xf | (0x8 << 4), try ts.load(0x5800_0008));
    try ts.store(0x5800_0108, 0x8); // SHDHPRE
    try testing.expectEqual(0x0003_0008, try ts.load(0x5800_0108));
    try ts.store(0x5800_0094, 0x0c00_0005); // LSI1ON, LSI2ON (SET_BIT: the reset flags are storage)
    try testing.expectEqual(0x0c00_000f, try ts.load(0x5800_0094));
    try ts.store(0x5800_0090, 1); // LSEON
    try testing.expectEqual(3, try ts.load(0x5800_0090));
    try ts.store(0x5800_0098, 1); // HSI48ON
    try testing.expectEqual(3, try ts.load(0x5800_0098));
    // Bit 28/29 of CR are nothing on the WB (the L4's PLLSAI2).
    try ts.store(0x5800_0000, 1 << 28);
    try testing.expectEqual(1 << 28, try ts.load(0x5800_0000));
    // PWR: range 1 at reset, CR5's SMPS settings; SR2: VOSF never set,
    // SMPSF set, REGLPF following CR1.LPR.
    try testing.expectEqual(0x200, try ts.load(0x5800_0400));
    try testing.expectEqual(0x4270, try ts.load(0x5800_041c));
    try testing.expectEqual(0x2, try ts.load(0x5800_0414));
    try ts.store(0x5800_0400, 0x400 | (1 << 14));
    try testing.expectEqual(0x202, try ts.load(0x5800_0414));
    // DMA1 channel 3 (DMAMUX1 channel 2) serves USART1's TX once its
    // CxCR names request 15; DMA2's channel 3 is DMAMUX1 channel 9.
    try ts.store(0x2000_0000, 0x0021_6968); // "hi!"
    try ts.store(0x4001_3800, 1 | 8); // USART1 CR1: UE, TE
    try ts.store(0x4001_3808, 0x80); // CR3.DMAT
    try ts.store(0x4002_0000 + 0x08 + 20 * 2 + 0x8, 0x4001_3828); // CPAR: TDR
    try ts.store(0x4002_0000 + 0x08 + 20 * 2 + 0xc, 0x2000_0000);
    try ts.store(0x4002_0000 + 0x08 + 20 * 2 + 0x4, 3);
    try ts.store(0x4002_0000 + 0x08 + 20 * 2, 0x10 | 0x80 | 2 | 1); // DIR, MINC, TCIE, EN
    try testing.expectEqualStrings("", ts.out.buffered());
    try ts.store(0x4002_0800 + 4 * 9, 15); // DMA2's channel 3: not this one
    try testing.expectEqualStrings("", ts.out.buffered());
    try ts.store(0x4002_0800 + 4 * 2, 15);
    try testing.expectEqualStrings("hi!", ts.out.buffered());
    try testing.expectEqual(0x7 << 8, try ts.load(0x4002_0000)); // GIF3, TCIF3, HTIF3
    try testing.expect(IrqLevels.level[13] and !IrqLevels.level[12] and !IrqLevels.level[57]);
    try ts.store(0x4002_0004, 1 << 8); // CGIF3
    try testing.expect(!IrqLevels.level[13]);
    // DMA2 channel 3 with the same request: the next three bytes.
    try ts.store(0x4002_0400 + 0x08 + 20 * 2 + 0x8, 0x4001_3828);
    try ts.store(0x4002_0400 + 0x08 + 20 * 2 + 0xc, 0x2000_0000);
    try ts.store(0x4002_0400 + 0x08 + 20 * 2 + 0x4, 2);
    try ts.store(0x4002_0400 + 0x08 + 20 * 2, 0x10 | 0x80 | 2 | 1);
    try testing.expectEqualStrings("hi!hi", ts.out.buffered());
    try testing.expect(IrqLevels.level[57]);
}
test "stm32 ADC, the F1's (and the GD32F10x's): calibration, software-triggered and ADON-rewritten conversions, scan, the internal channels, alignment, injected, the interrupt, continuous (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m3", "memory": [],
        \\  "peripherals": [
        \\    { "name": "adc1", "plugin": "lib-stm32", "model": "adc", "base": "0x40012400", "size": "0x400", "irq": 18,
        \\      "args": { "layout": "f1", "channels": { "0": 1000, "1": 3000, "17": 1500 }, "period": 500 } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    const a = 0x4001_2400;
    const trig: u32 = 0x001e_0000; // EXTTRIG, EXTSEL 7 (SWSTART)
    try testing.expectEqual(0xfff, try ts.load(a + 0x24));
    // SWSTART with ADON clear converts nothing; the bit reads 0.
    try ts.store(a + 0x08, trig | 0x0040_0000);
    try testing.expectEqual(0, try ts.load(a + 0x00));
    try testing.expectEqual(trig, try ts.load(a + 0x08));
    // ADON, then the calibration: RSTCAL and CAL read 0 at once.
    try ts.store(a + 0x08, trig | 0x1);
    try testing.expectEqual(0, try ts.load(a + 0x00));
    try ts.store(a + 0x08, trig | 0x9);
    try ts.store(a + 0x08, trig | 0x5);
    try testing.expectEqual(trig | 0x1, try ts.load(a + 0x08));
    // SQ1 = channel 1, by SWSTART: EOC and STRT, DR, EOC cleared by the read.
    try ts.store(a + 0x34, 1);
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(3000, try ts.load(a + 0x4c));
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
    try ts.store(a + 0x00, 0); // rc_w0
    try testing.expectEqual(0, try ts.load(a + 0x00));
    // Without EXTTRIG, or with another EXTSEL, SWSTART starts nothing.
    try ts.store(a + 0x08, 0x000e_0001 | 0x0040_0000);
    try testing.expectEqual(0, try ts.load(a + 0x00));
    try ts.store(a + 0x08, 0x0010_0001 | 0x0040_0000);
    try testing.expectEqual(0, try ts.load(a + 0x00));
    // 1 written to an ADON that is 1, nothing else changed: a conversion
    // (RM0008's CR2). With another bit changed, none.
    try ts.store(a + 0x34, 0);
    try ts.store(a + 0x08, 0x0010_0001);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(1000, try ts.load(a + 0x4c));
    try ts.store(a + 0x00, 0);
    try ts.store(a + 0x08, trig | 0x1);
    try testing.expectEqual(0, try ts.load(a + 0x00));
    // A channel with no value reads args.value's default; VREFINT reads 0
    // until TSVREFE, then its value; the temperature sensor its default.
    try ts.store(a + 0x34, 5);
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expectEqual(2048, try ts.load(a + 0x4c));
    try ts.store(a + 0x34, 17);
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expectEqual(0, try ts.load(a + 0x4c));
    try ts.store(a + 0x08, trig | 0x0080_0001);
    try ts.store(a + 0x08, trig | 0x00c0_0001);
    try testing.expectEqual(1500, try ts.load(a + 0x4c));
    try ts.store(a + 0x34, 16);
    try ts.store(a + 0x08, trig | 0x00c0_0001);
    try testing.expectEqual(1775, try ts.load(a + 0x4c));
    // Scan: L = 2 (three conversions), SQ1-3 = 0, 1, 0... DR keeps the
    // last, SQ3 = channel 1. Without SCAN only SQ1 is converted.
    try ts.store(a + 0x2c, 2 << 20);
    try ts.store(a + 0x34, 0 | (0 << 5) | (1 << 10));
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expectEqual(1000, try ts.load(a + 0x4c));
    try ts.store(a + 0x04, 0x100);
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expectEqual(3000, try ts.load(a + 0x4c));
    // Left-aligned.
    try ts.store(a + 0x08, trig | 0x0040_0801);
    try testing.expectEqual(3000 << 4, try ts.load(a + 0x4c));
    try ts.store(a + 0x08, trig | 0x1);
    // Injected: JL = 1, the last two fields of JSQR (JSQ3 = 1, JSQ4 = 0),
    // JOFR1 = 100: JDR1 = 2900, JDR2 = 1000; JEOC, JSTRT and the F1's EOC.
    try ts.store(a + 0x00, 0);
    try ts.store(a + 0x14, 100);
    try ts.store(a + 0x38, (1 << 20) | (1 << 10) | (0 << 15));
    try ts.store(a + 0x08, trig | 0xf001 | 0x0020_0000);
    try testing.expectEqual(0xe, try ts.load(a + 0x00));
    try testing.expectEqual(2900, try ts.load(a + 0x3c));
    try testing.expectEqual(1000, try ts.load(a + 0x40));
    try ts.store(a + 0x00, 0);
    // The interrupt: EOC and EOCIE, down when DR is read.
    try ts.store(a + 0x04, 0x20);
    try testing.expect(!IrqLevels.level[18]);
    try ts.store(a + 0x34, 0);
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expect(IrqLevels.level[18]);
    try testing.expectEqual(1000, try ts.load(a + 0x4c));
    try testing.expect(!IrqLevels.level[18]);
    // Continuous: the next conversion is done args.period instructions
    // after the last, until CONT is cleared.
    try ts.store(a + 0x08, trig | 0x0040_0003);
    try testing.expectEqual(1000, try ts.load(a + 0x4c));
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
    ts.clock += 499;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
    ts.clock += 1;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expect(IrqLevels.level[18]);
    _ = try ts.load(a + 0x4c);
    try ts.store(a + 0x08, trig | 0x1);
    ts.clock += 2000;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
}

test "stm32 ADC, the F2/F4's: three ADCs a page, SWSTART without a trigger enable, the resolution, CSR and CCR's internal-channel enables (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "adc", "plugin": "lib-stm32", "model": "adc", "base": "0x40012000", "size": "0x400", "irq": 18,
        \\      "args": { "layout": "f4", "channels": { "3": 4095 }, "value": 100 } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    const a = 0x4001_2000;
    // ADC1: ADON, SQ1 = 3, SWSTART (bit 30; it reads 0).
    try ts.store(a + 0x08, 0x1);
    try ts.store(a + 0x34, 3);
    try ts.store(a + 0x08, 0x4000_0001);
    try testing.expectEqual(0x1, try ts.load(a + 0x08));
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    // ADC2 (0x100) is its own: nothing converted there yet.
    try testing.expectEqual(0, try ts.load(a + 0x100));
    try ts.store(a + 0x108, 0x1);
    try ts.store(a + 0x108, 0x4000_0001);
    // CSR: each ADC's flags, a byte each.
    try testing.expectEqual(0x1212, try ts.load(a + 0x300));
    try testing.expectEqual(4095, try ts.load(a + 0x4c));
    try testing.expectEqual(100, try ts.load(a + 0x14c));
    try testing.expectEqual(0x1010, try ts.load(a + 0x300));
    // RES = 8 bits: the value's top eight; left-aligned at bit 8.
    try ts.store(a + 0x04, 2 << 24);
    try ts.store(a + 0x08, 0x4000_0001);
    try testing.expectEqual(255, try ts.load(a + 0x4c));
    try ts.store(a + 0x08, 0x4000_0801);
    try testing.expectEqual(255 << 8, try ts.load(a + 0x4c));
    try ts.store(a + 0x04, 0);
    try ts.store(a + 0x08, 0x1);
    // VREFINT (17) reads 0 until CCR's TSVREFE; VBAT (18) until VBATE.
    try ts.store(a + 0x34, 17);
    try ts.store(a + 0x08, 0x4000_0001);
    try testing.expectEqual(0, try ts.load(a + 0x4c));
    try ts.store(a + 0x304, 0x0080_0000);
    try testing.expectEqual(0x0080_0000, try ts.load(a + 0x304));
    try ts.store(a + 0x08, 0x4000_0001);
    try testing.expectEqual(1502, try ts.load(a + 0x4c));
    // Injected by JSWSTART (bit 22): JEOC and JSTRT, not EOC.
    try ts.store(a + 0x00, 0);
    try ts.store(a + 0x38, 3 << 15);
    try ts.store(a + 0x08, 0x0040_0001);
    try testing.expectEqual(0xc, try ts.load(a + 0x00));
    try testing.expectEqual(4095, try ts.load(a + 0x3c));
    // The one interrupt line: ADC3's EOC with its EOCIE.
    try testing.expect(!IrqLevels.level[18]);
    try ts.store(a + 0x204, 0x20);
    try ts.store(a + 0x208, 0x1);
    try ts.store(a + 0x208, 0x4000_0001);
    try testing.expect(IrqLevels.level[18]);
    try testing.expectEqual(100, try ts.load(a + 0x24c));
    try testing.expect(!IrqLevels.level[18]);
}

test "stm32 ADC, the F4's: CCR's fields, an EOC per channel of a scan with EOCS, overrun with EOCS or DMA (M33 FT-7 proofreading 2)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "adc", "plugin": "lib-stm32", "model": "adc", "base": "0x40012000", "size": "0x400", "irq": 18,
        \\      "args": { "layout": "f4", "channels": { "1": 11, "2": 22, "3": 33 }, "period": 400 } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    const a = 0x4001_2000;
    // CCR (STM32F407.svd): MULTI 0-4, DELAY 8-11, DDS 13, DMA 14-15,
    // ADCPRE 16-17, VBATE 22, TSVREFE 23.
    try ts.store(a + 0x304, 0xffff_ffff);
    try testing.expectEqual(0x00c3_ef1f, try ts.load(a + 0x304));
    try ts.store(a + 0x304, 0);
    // A scan of three (SQ1-3 = 1, 2, 3) without EOCS: one EOC at the end
    // of the sequence, DR the last; no overrun detection.
    try ts.store(a + 0x04, 0x100);
    try ts.store(a + 0x2c, 2 << 20);
    try ts.store(a + 0x34, 1 | (2 << 5) | (3 << 10));
    try ts.store(a + 0x08, 0x1);
    try ts.store(a + 0x08, 0x4000_0001);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(33, try ts.load(a + 0x4c));
    try ts.store(a + 0x08, 0x4000_0001);
    try ts.store(a + 0x08, 0x4000_0001);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(33, try ts.load(a + 0x4c));
    try ts.store(a + 0x00, 0);
    // With EOCS (CR2 bit 10, the HAL's default): an EOC per channel, the
    // next channel args.period instructions after the last.
    try ts.store(a + 0x08, 0x401);
    try ts.store(a + 0x08, 0x4000_0401);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(11, try ts.load(a + 0x4c));
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
    ts.clock += 399;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
    ts.clock += 1;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(22, try ts.load(a + 0x4c));
    ts.clock += 400;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(33, try ts.load(a + 0x4c));
    ts.clock += 4000;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x10, try ts.load(a + 0x00)); // the sequence is over
    try ts.store(a + 0x00, 0);
    // Overrun: the second channel done with the first unread sets OVR
    // (RM0090 13.8.1), DR keeps the first, the conversions stop and a new
    // SWSTART is ignored until OVR is cleared. OVRIE (CR1 bit 26).
    try ts.store(a + 0x04, 0x100 | (1 << 26));
    try ts.store(a + 0x08, 0x4000_0401);
    try testing.expect(!IrqLevels.level[18]);
    ts.clock += 400;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x32, try ts.load(a + 0x00));
    try testing.expectEqual(0x32, try ts.load(a + 0x300)); // CSR
    try testing.expect(IrqLevels.level[18]);
    ts.clock += 4000;
    ts.sys.serviceTimers(ts.clock);
    try ts.store(a + 0x08, 0x4000_0401);
    try testing.expectEqual(11, try ts.load(a + 0x4c));
    try testing.expectEqual(0x30, try ts.load(a + 0x00));
    try ts.store(a + 0x08, 0x4000_0401);
    try testing.expectEqual(0x30, try ts.load(a + 0x00));
    try ts.store(a + 0x00, ~@as(u32, 0x20));
    try testing.expect(!IrqLevels.level[18]);
    try ts.store(a + 0x08, 0x4000_0401);
    try testing.expectEqual(0x12, try ts.load(a + 0x00));
    try testing.expectEqual(11, try ts.load(a + 0x4c));
    try ts.store(a + 0x08, 0); // ADON off: the scan stops
    try ts.store(a + 0x08, 0x1);
    try ts.store(a + 0x00, 0);
    // Continuous with EOCS, a single channel: the same overrun.
    try ts.store(a + 0x04, 0);
    try ts.store(a + 0x08, 0x4000_0403);
    ts.clock += 400;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x32, try ts.load(a + 0x00));
    try ts.store(a + 0x08, 0x1);
    _ = try ts.load(a + 0x4c);
    try ts.store(a + 0x00, 0);
    // DMA (CR2 bit 8) with nothing serving the request (no F4 stream DMA
    // answers the ADC): the scan's second conversion overruns at once.
    try ts.store(a + 0x04, 0x100);
    try ts.store(a + 0x08, 0x101);
    try ts.store(a + 0x08, 0x4000_0101);
    try testing.expectEqual(0x30, (try ts.load(a + 0x00)) & 0x30);
    try testing.expectEqual(11, try ts.load(a + 0x4c));
}

test "stm32 ADC, the F1's, with DMA: each conversion of a scan to memory through DMA1's channel 1 (M33 FT-7 proofreading 2)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m3",
        \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
        \\  "peripherals": [
        \\    { "name": "adc1", "plugin": "lib-stm32", "model": "adc", "base": "0x40012400", "size": "0x400", "irq": 18,
        \\      "args": { "layout": "f1", "dma": "adc1", "channels": { "1": 11, "2": 22, "3": 33 } } },
        \\    { "name": "dma1", "plugin": "lib-stm32", "model": "dma_ch", "base": "0x40020000", "size": "0x400",
        \\      "irqs": [11, 12, 13, 14, 15, 16, 17], "args": { "map": [["adc1"], [], [], [], [], [], []] } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    const a = 0x4001_2400;
    const d = 0x4002_0000;
    const trig: u32 = 0x001e_0000;
    // Channel 1: DR to memory, 16 bits, MINC, circular, TCIE; three items.
    try ts.store(d + 0x08 + 0x8, a + 0x4c);
    try ts.store(d + 0x08 + 0xc, 0x2000_0010);
    try ts.store(d + 0x08 + 0x4, 3);
    try ts.store(d + 0x08, (1 << 10) | (1 << 8) | 0x80 | 0x20 | 2 | 1);
    try ts.store(a + 0x04, 0x100);
    try ts.store(a + 0x2c, 2 << 20);
    try ts.store(a + 0x34, 1 | (2 << 5) | (3 << 10));
    try ts.store(a + 0x08, trig | 0x101);
    try testing.expectEqual(0, try ts.load(0x2000_0010));
    try ts.store(a + 0x08, trig | 0x0040_0101);
    try testing.expectEqual(11 | (22 << 16), try ts.load(0x2000_0010));
    try testing.expectEqual(33, (try ts.load(0x2000_0014)) & 0xffff);
    try testing.expect(IrqLevels.level[11]);
    // The DMA's reads of DR cleared EOC; STRT stays.
    try testing.expectEqual(0x10, try ts.load(a + 0x00));
    // Without CR2's DMA bit the channel gets nothing.
    try ts.store(0x2000_0010, 0);
    try ts.store(a + 0x08, trig | 0x1);
    try ts.store(a + 0x08, trig | 0x0040_0001);
    try testing.expectEqual(0, try ts.load(0x2000_0010));
    try testing.expectEqual(33, try ts.load(a + 0x4c));
}

test "kinetis K64F PIT: CVAL from the time, not from when the tick is delivered (M33 FT-7 proofreading 2)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "pit", "plugin": "lib-kinetis", "model": "pit", "base": "0x40037000", "size": "0x1000",
        \\      "irqs": [48, 49, 50, 51] } ] }
    , &.{shippedPlugin("lib/kinetis.lua")});
    defer ts.deinit();
    const pit = 0x4003_7000;
    try ts.store(pit, 0);
    try ts.store(pit + 0x100, 99);
    try ts.store(pit + 0x108, 1);
    ts.clock += 950;
    ts.sys.serviceTimers(ts.clock);
    try ts.store(pit + 0x100, 69);
    // The expiry at 1000 loads 69; no tick is delivered before the read
    // at 1020, twenty into the new period of 70.
    ts.clock += 70;
    try testing.expectEqual(49, try ts.load(pit + 0x104));
    // The late tick changes nothing: 1070 and 1140 are the next expiries.
    ts.clock += 10;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(39, try ts.load(pit + 0x104));
    ts.clock += 60;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(49, try ts.load(pit + 0x104));
}

test "sam3x TC: a channel clocked by another's TIOA stops counting when that one's CPCSTOP stops it (M33 FT-7 proofreading 2)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m3", "memory": [],
        \\  "peripherals": [
        \\    { "name": "tc0", "plugin": "lib-sam3x", "model": "tc", "base": "0x40080000", "size": "0x100",
        \\      "irqs": [27, 28, 29] } ] }
    , &.{shippedPlugin("lib/sam3x.lua")});
    defer ts.deinit();
    const tc = 0x4008_0000;
    // Channel 1 on XC1 = TIOA0 (BMR TC1XC1S = 2), counting up.
    try ts.store(tc + 0xc4, 2 << 2);
    try ts.store(tc + 0x44, 0x8000 | 6);
    try ts.store(tc + 0x40, 5);
    // Channel 0: MCK/2, WAVE, up to RC, TIOA toggled on RC, CPCSTOP; RC 10.
    try ts.store(tc + 0x1c, 10);
    try ts.store(tc + 0x04, 0x8000 | (2 << 13) | (3 << 18) | 0x40);
    try ts.store(tc + 0x00, 5);
    // Long after channel 0's one RC compare (at 20 instructions): TIOA0
    // toggled once, and the model counts a rising edge per two periods
    // from the start, so none -- not an edge every 40 instructions up to
    // now (25 at 1000).
    ts.clock += 1000;
    try testing.expectEqual(0, try ts.load(tc + 0x50));
    ts.clock += 2000;
    try testing.expectEqual(0, try ts.load(tc + 0x50));
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(tc + 0x50));
    // Channel 0 stopped at its compare: CV 0 (up to RC), CPCS; CPCSTOP
    // stops the clock without disabling it, so CLKSTA stays.
    try testing.expectEqual(0, try ts.load(tc + 0x10));
    try testing.expectEqual(0x10010, (try ts.load(tc + 0x20)) & 0x10010);
}

test "stm32 ICACHE: CACHEINV is a command, BSYENDF is set by an invalidation and cleared through FCR (M33 FT-7 proofreading)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv8m.main", "cpu": "cortex-m33", "memory": [],
        \\  "peripherals": [
        \\    { "name": "icache", "plugin": "lib-stm32", "model": "icache", "base": "0x40030400", "size": "0x400" } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    const ic = 0x4003_0400;
    // Reset: one way selected, the power-on invalidation done.
    try testing.expectEqual(0x4, try ts.load(ic));
    try testing.expectEqual(0x2, try ts.load(ic + 0x04));
    try testing.expectEqual(0x200, try ts.load(ic + 0x20));
    // FCR's CBSYENDF clears the flag; FCR reads 0.
    try ts.store(ic + 0x0c, 0x2);
    try testing.expectEqual(0, try ts.load(ic + 0x04));
    try testing.expectEqual(0, try ts.load(ic + 0x0c));
    // EN and WAYSEL as written. CACHEINV is write-only: it reads 0, and
    // the invalidation it starts is done at once (BSYENDF, never BUSYF).
    try ts.store(ic, 0x1);
    try testing.expectEqual(0x1, try ts.load(ic));
    try testing.expectEqual(0, try ts.load(ic + 0x04));
    try ts.store(ic, 0x3);
    try testing.expectEqual(0x1, try ts.load(ic));
    try testing.expectEqual(0x2, try ts.load(ic + 0x04));
    try ts.store(ic + 0x0c, 0x4); // CERRF: not BSYENDF's bit
    try testing.expectEqual(0x2, try ts.load(ic + 0x04));
    try ts.store(ic + 0x0c, 0x2);
    try testing.expectEqual(0, try ts.load(ic + 0x04));
    // SR is read-only; IER and a remap region are storage.
    try ts.store(ic + 0x04, 0x7);
    try testing.expectEqual(0, try ts.load(ic + 0x04));
    try ts.store(ic + 0x08, 0x6);
    try testing.expectEqual(0x6, try ts.load(ic + 0x08));
    try ts.store(ic + 0x20, 0x8200);
    try testing.expectEqual(0x8200, try ts.load(ic + 0x20));
}

test "stm32 U5 RCC, PWR and FLASH: the ready bits, the booster, the active range and regulator, NSCR's key the HAL waits on (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv8m.main", "cpu": "cortex-m33", "memory": [],
        \\  "peripherals": [
        \\    { "name": "rcc", "plugin": "lib-stm32", "model": "rcc", "base": "0x46020c00", "size": "0x400", "args": { "family": "u5" } },
        \\    { "name": "pwr", "plugin": "lib-stm32", "model": "pwr", "base": "0x46020800", "size": "0x400", "args": { "family": "u5" } },
        \\    { "name": "flash", "plugin": "lib-stm32", "model": "flash", "base": "0x40022000", "size": "0x400", "args": { "family": "u5" } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    const rcc = 0x4602_0c00;
    // RCC (stm32u575xx.h): MSIS and MSIK on and ready at reset, both at
    // range 4 in ICSCR1 and in CSR's standby ranges.
    try testing.expectEqual(0x35, try ts.load(rcc));
    try testing.expectEqual(0x4400_0000, try ts.load(rcc + 0x08));
    try testing.expectEqual(0x0c00_4400, try ts.load(rcc + 0xf4));
    // Every oscillator and PLL ready once enabled, not ready once disabled.
    try ts.store(rcc, (1 << 8) | (1 << 12) | (1 << 14) | (1 << 16) | (1 << 24) | (1 << 26) | (1 << 28));
    try testing.expectEqual((5 << 8) | (3 << 12) | (3 << 14) | (3 << 16) | (3 << 24) | (3 << 26) | (3 << 28), try ts.load(rcc));
    try ts.store(rcc, 0x11); // MSISON, MSIKON
    try testing.expectEqual(0x35, try ts.load(rcc));
    // CFGR1 at 0x1c: SWS follows SW; CFGR2's prescalers are storage.
    try ts.store(rcc + 0x1c, 0x3);
    try testing.expectEqual(0xf, try ts.load(rcc + 0x1c));
    try ts.store(rcc + 0x20, 0x8);
    try testing.expectEqual(0x8, try ts.load(rcc + 0x20));
    // PLL1DIVR's reset; PLL1CFGR as written.
    try testing.expectEqual(0x0101_0280, try ts.load(rcc + 0x34));
    try ts.store(rcc + 0x28, 0x0007_0001);
    try testing.expectEqual(0x0007_0001, try ts.load(rcc + 0x28));
    // BDCR at 0xf0: LSE, LSESYS and LSI ready bits.
    try ts.store(rcc + 0xf0, 1 | (1 << 7) | (1 << 26));
    try testing.expectEqual(3 | (1 << 7) | (1 << 11) | (3 << 26), try ts.load(rcc + 0xf0));
    // PWR: VOSR's VOSRDY always, BOOSTRDY with BOOSTEN; SVMSR's ACTVOS
    // follows VOSR.VOS with ACTVOSRDY set, REGS follows CR3.REGSEL.
    const pwr = 0x4602_0800;
    try testing.expectEqual(0x8000, try ts.load(pwr + 0x0c));
    try testing.expectEqual(0x8000, try ts.load(pwr + 0x3c));
    try ts.store(pwr + 0x0c, 3 << 16); // range 1
    try testing.expectEqual(0x8000 | (3 << 16), try ts.load(pwr + 0x0c));
    try testing.expectEqual(0x8000 | (3 << 16), try ts.load(pwr + 0x3c));
    try ts.store(pwr + 0x0c, (3 << 16) | (1 << 18)); // BOOSTEN
    try testing.expectEqual(0xc000 | (7 << 16), try ts.load(pwr + 0x0c));
    try ts.store(pwr + 0x08, 0x2); // CR3.REGSEL: the SMPS
    try testing.expectEqual(0x8002 | (3 << 16), try ts.load(pwr + 0x3c));
    try ts.store(pwr + 0x08, 0);
    try testing.expectEqual(0x8000 | (3 << 16), try ts.load(pwr + 0x3c));
    try ts.store(pwr + 0x28, 1); // DBPR.DBP: storage
    try testing.expectEqual(1, try ts.load(pwr + 0x28));
    // FLASH: ACR's latency kept, NSSR never busy, NSCR's LOCK cleared by
    // NSKEYR's pair (and only by it); SECCR stays at its reset.
    const fl = 0x4002_2000;
    try ts.store(fl, 0x4);
    try testing.expectEqual(0x4, try ts.load(fl));
    try testing.expectEqual(0, try ts.load(fl + 0x20));
    try testing.expectEqual(0xc000_0000, try ts.load(fl + 0x28));
    try ts.store(fl + 0x08, 0x4567_0123);
    try ts.store(fl + 0x08, 0x1234_5678);
    try testing.expectEqual(0xc000_0000, try ts.load(fl + 0x28));
    try ts.store(fl + 0x08, 0x4567_0123);
    try ts.store(fl + 0x08, 0xcdef_89ab);
    try testing.expectEqual(0x4000_0000, try ts.load(fl + 0x28));
    try testing.expectEqual(0x8000_0000, try ts.load(fl + 0x2c));
}
test "kinetis K64F: MCG's status follows the mode, the UART's bytes, GPIO's set/clear/toggle, the port's masked writes (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [], "nvic_irqs": 86,
        \\  "peripherals": [
        \\    { "name": "mcg", "plugin": "lib-kinetis", "model": "mcg", "base": "0x40064000", "size": "0x1000" },
        \\    { "name": "wdog", "plugin": "lib-kinetis", "model": "regfile", "base": "0x40052000", "size": "0x1000",
        \\      "args": { "init": { "0x0": "0x000101d3", "0xc": "0xd928b480" } } },
        \\    { "name": "porta", "plugin": "lib-kinetis", "model": "port", "base": "0x40049000", "size": "0x1000", "args": { "init": { "0x0": "0x742" } } },
        \\    { "name": "gpio", "plugin": "lib-kinetis", "model": "gpio", "base": "0x400ff000", "size": "0x1000", "args": { "input": "0x40" } },
        \\    { "name": "uart0", "plugin": "lib-kinetis", "model": "uart", "base": "0x4006a000", "size": "0x1000", "irq": 31, "args": { "rx": "none" } } ] }
    , &.{shippedPlugin("lib/kinetis.lua")});
    defer ts.deinit();
    const sp = &ts.sys.space;
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    IrqLevels.level[31] = false;
    // MCG (MK64F12.svd): C1 0x04, C2 0x80, S 0x10 (IREFST, the FLL), C8 0x80.
    const mcg = 0x4006_4000;
    try testing.expectEqual(0x04, try sp.load(mcg + 0, 1, .little));
    try testing.expectEqual(0x80, try sp.load(mcg + 1, 1, .little));
    try testing.expectEqual(0x10, try sp.load(mcg + 6, 1, .little));
    try testing.expectEqual(0x80, try sp.load(mcg + 0xd, 1, .little));
    // FBE: the external reference (IREFS clear, CLKS 2), the crystal (EREFS0).
    try sp.store(mcg + 1, 1, .little, 0x24);
    try sp.store(mcg + 0, 1, .little, 0x98);
    try testing.expectEqual(0x0a, try sp.load(mcg + 6, 1, .little)); // CLKST 2, OSCINIT0
    // PBE: PLLS: PLLST and LOCK0, CLKST still external.
    try sp.store(mcg + 5, 1, .little, 0x40);
    try testing.expectEqual(0x6a, try sp.load(mcg + 6, 1, .little));
    // PEE: CLKS 0 with PLLS: CLKST 3.
    try sp.store(mcg + 0, 1, .little, 0x18);
    try testing.expectEqual(0x6e, try sp.load(mcg + 6, 1, .little));
    // The whole word reads the same bytes; S is not writable.
    try sp.store(mcg + 6, 1, .little, 0xff);
    try testing.expectEqual(0x006e_4000, try sp.load(mcg + 4, 4, .little));
    // Back to FEI: the internal reference, the FLL.
    try sp.store(mcg + 5, 1, .little, 0);
    try sp.store(mcg + 0, 1, .little, 0x04);
    try testing.expectEqual(0x12, try sp.load(mcg + 6, 1, .little));
    // BLPI's clock: CLKS 1, the fast internal reference (IRCS).
    try sp.store(mcg + 1, 1, .little, 0x01);
    try sp.store(mcg + 0, 1, .little, 0x44);
    try testing.expectEqual(0x15, try sp.load(mcg + 6, 1, .little));

    // WDOG: 16-bit registers at their resets, the disable stored.
    const wd = 0x4005_2000;
    try testing.expectEqual(0x01d3, try sp.load(wd, 2, .little));
    try testing.expectEqual(0xd928, try sp.load(wd + 0xe, 2, .little));
    try sp.store(wd + 0xe, 2, .little, 0xc520);
    try sp.store(wd + 0xe, 2, .little, 0xd928);
    try sp.store(wd, 2, .little, 0x01d2);
    try testing.expectEqual(0x01d2, try sp.load(wd, 2, .little));
    try testing.expectEqual(0x0001, try sp.load(wd + 2, 2, .little)); // STCTRLL untouched

    // PORT: a PCR as written but ISF; GPCLR writes the low half of the
    // PCRs its mask names; ISFR reads 0.
    const pa = 0x4004_9000;
    try testing.expectEqual(0x742, try ts.load(pa));
    try ts.store(pa + 4 * 5, 0x0100_0103);
    try testing.expectEqual(0x103, try ts.load(pa + 4 * 5));
    try ts.store(pa + 0x80, 0x0006_0300); // pins 1 and 2: MUX 3
    try testing.expectEqual(0x300, try ts.load(pa + 4));
    try testing.expectEqual(0x300, try ts.load(pa + 8));
    try testing.expectEqual(0x742, try ts.load(pa));
    try ts.store(pa + 0xa0, 0xffff_ffff);
    try testing.expectEqual(0, try ts.load(pa + 0xa0));

    // GPIO port B (0x40): PSOR, PCOR, PTOR on PDOR; PDIR reads an output
    // pin's PDOR bit and args.input on the input pins.
    const pb = 0x400f_f040;
    try ts.store(pb + 0x14, 0x0060_0000); // PDDR: PTB21, PTB22
    try ts.store(pb + 0x04, 0x0040_0000);
    try testing.expectEqual(0x0040_0000, try ts.load(pb));
    try ts.store(pb + 0x0c, 0x0060_0000);
    try testing.expectEqual(0x0020_0000, try ts.load(pb));
    try testing.expectEqual(0x0020_0040, try ts.load(pb + 0x10));
    try ts.store(pb + 0x08, 0x0020_0000);
    try testing.expectEqual(0, try ts.load(pb));
    try testing.expectEqual(0, try ts.load(pb + 0x04)); // PSOR reads 0
    // Port A is its own.
    try testing.expectEqual(0, try ts.load(0x400f_f014));

    // UART0: S1 TDRE | TC, SFIFO both empty; D prints with TE; C2's TIE
    // raises the RX_TX interrupt (TDRE is always set), and clearing it
    // lowers it.
    const u = 0x4006_a000;
    try testing.expectEqual(0x04, try sp.load(u + 1, 1, .little));
    try testing.expectEqual(0xc0, try sp.load(u + 4, 1, .little));
    try testing.expectEqual(0xc0, try sp.load(u + 0x12, 1, .little));
    try testing.expectEqual(0x01, try sp.load(u + 0x15, 1, .little));
    try sp.store(u + 7, 1, .little, 'x'); // TE clear: nothing
    try sp.store(u + 3, 1, .little, 0x0c);
    try sp.store(u + 7, 1, .little, 'K');
    try testing.expectEqualStrings("K", ts.out.buffered());
    try testing.expect(!IrqLevels.level[31]);
    try sp.store(u + 3, 1, .little, 0x8c);
    try testing.expect(IrqLevels.level[31]);
    try sp.store(u + 0x13, 1, .little, 0x05); // TWFIFO: storage
    try testing.expectEqual(0x05, try sp.load(u + 0x13, 1, .little));
    // S2: the configuration bits (1-5) as written; RXEDGIF (6) and LBKDIF
    // (7) are write-1-to-clear flags nothing sets, RAF (0) read-only.
    try sp.store(u + 5, 1, .little, 0xff);
    try testing.expectEqual(0x3e, try sp.load(u + 5, 1, .little));
    try sp.store(u + 5, 1, .little, 0xc0);
    try testing.expectEqual(0x00, try sp.load(u + 5, 1, .little));
}

test "kinetis K64F PIT: an LDVAL written in a later period loads at the next expiry, a full new period after it (M33 FT-7 proofreading)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [], "nvic_irqs": 86,
        \\  "peripherals": [
        \\    { "name": "pit", "plugin": "lib-kinetis", "model": "pit", "base": "0x40037000", "size": "0x1000", "irqs": [48, 49, 50, 51] } ] }
    , &.{shippedPlugin("lib/kinetis.lua")});
    defer ts.deinit();
    const pit = 0x4003_7000;
    // MCR: MDIS and FRZ as written; bit 2 has no field in NXP's SVD and
    // is set in its reset value 0x6: it reads 1.
    try ts.store(pit, 0x0);
    try testing.expectEqual(0x4, try ts.load(pit));
    try ts.store(pit + 0x100, 99);
    try ts.store(pit + 0x108, 0x1);
    // Expiries at 100, 200, ... 900, each delivered and cleared.
    var t: u64 = 100;
    while (t <= 900) : (t += 100) {
        ts.clock = t - 1;
        ts.sys.serviceTimers(ts.clock);
        try testing.expectEqual(0, try ts.load(pit + 0x10c));
        ts.clock = t;
        ts.sys.serviceTimers(ts.clock);
        try testing.expectEqual(1, try ts.load(pit + 0x10c));
        try ts.store(pit + 0x10c, 1);
    }
    // LDVAL 69 written at 950: the period under way ends at 1000 as it
    // was; then 70 clocks a period: 1070, 1140, and not before.
    ts.clock = 950;
    try ts.store(pit + 0x100, 69);
    try testing.expectEqual(49, try ts.load(pit + 0x104));
    for ([_]u64{ 1000, 1070, 1140 }) |due| {
        ts.clock = due - 1;
        ts.sys.serviceTimers(ts.clock);
        try testing.expectEqual(0, try ts.load(pit + 0x10c));
        ts.clock = due;
        ts.sys.serviceTimers(ts.clock);
        try testing.expectEqual(1, try ts.load(pit + 0x10c));
        try ts.store(pit + 0x10c, 1);
    }
    // 1300 is 20 clocks into the period that began at 1280.
    ts.clock = 1300;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(49, try ts.load(pit + 0x104));
    // The same with the ticks delivered late: LDVAL 9 written at 1310
    // loads at 1350; at 1395 four periods of 10 have passed since.
    try ts.store(pit + 0x10c, 1);
    ts.clock = 1310;
    try ts.store(pit + 0x100, 9);
    ts.clock = 1395;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(pit + 0x10c));
    try testing.expectEqual(4, try ts.load(pit + 0x104));
    try ts.store(pit + 0x10c, 1);
    ts.clock = 1399;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(pit + 0x10c));
    ts.clock = 1400;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(pit + 0x10c));
}

test "kinetis K64F PIT: LDVAL loads at the enable and the reload, TIF and the interrupt, a chained channel, MDIS (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [], "nvic_irqs": 86,
        \\  "peripherals": [
        \\    { "name": "pit", "plugin": "lib-kinetis", "model": "pit", "base": "0x40037000", "size": "0x1000", "irqs": [48, 49, 50, 51] } ] }
    , &.{shippedPlugin("lib/kinetis.lua")});
    defer ts.deinit();
    const pit = 0x4003_7000;
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    IrqLevels.level[48] = false;
    IrqLevels.level[49] = false;
    try testing.expectEqual(0x06, try ts.load(pit));
    // Channel 0: 100 clocks a period. With MDIS set nothing counts.
    try ts.store(pit + 0x100, 99);
    try ts.store(pit + 0x108, 0x3); // TEN | TIE
    ts.clock += 250;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(pit + 0x10c));
    try testing.expect(!IrqLevels.level[48]);
    // MDIS clear: LDVAL is loaded and it counts down one a clock.
    try ts.store(pit, 0x1);
    ts.clock += 30;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(69, try ts.load(pit + 0x104));
    // A new LDVAL waits for the reload.
    try ts.store(pit + 0x100, 49);
    ts.clock += 69;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(pit + 0x104));
    try testing.expect(!IrqLevels.level[48]);
    ts.clock += 1;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(pit + 0x10c));
    try testing.expect(IrqLevels.level[48]);
    try testing.expectEqual(49, try ts.load(pit + 0x104));
    // TIF is write-1-to-clear; the next expiry is 50 clocks after the last.
    try ts.store(pit + 0x10c, 1);
    try testing.expectEqual(0, try ts.load(pit + 0x10c));
    ts.clock += 49;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(pit + 0x10c));
    ts.clock += 1;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(pit + 0x10c));
    try ts.store(pit + 0x10c, 1);
    // Channel 1 chained to channel 0: one count per 50 clocks, its own
    // interrupt after LDVAL + 1 of them; without TIE no interrupt.
    try ts.store(pit + 0x110, 3);
    try ts.store(pit + 0x118, 0x5); // TEN | CHN
    try testing.expectEqual(3, try ts.load(pit + 0x114));
    ts.clock += 50;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(2, try ts.load(pit + 0x114));
    ts.clock += 149;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(pit + 0x11c));
    ts.clock += 1;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(pit + 0x11c));
    try testing.expect(!IrqLevels.level[49]);
    try testing.expectEqual(3, try ts.load(pit + 0x114));
    // Channel 0 stopped: the chained channel stops with it.
    try ts.store(pit + 0x108, 0);
    ts.clock += 500;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(3, try ts.load(pit + 0x114));
}
test "sam3x PMC, UART and PIO: the status the clock setup waits on, MOR's key, the transmitter's TXRDY, the set/clear/status registers (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m3", "memory": [],
        \\  "peripherals": [
        \\    { "name": "pmc", "plugin": "lib-sam3x", "model": "pmc", "base": "0x400e0600", "size": "0x200", "irq": 5 },
        \\    { "name": "uart", "plugin": "lib-sam3x", "model": "uart", "base": "0x400e0800", "size": "0x140", "irq": 8, "args": { "poll": 100 } },
        \\    { "name": "piob", "plugin": "lib-sam3x", "model": "pio", "base": "0x400e1000", "size": "0x200", "args": { "input": "0x02000000" } } ] }
    , &.{shippedPlugin("lib/sam3x.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    IrqLevels.level[5] = false;
    IrqLevels.level[8] = false;
    // PMC (ATSAM3X8E.svd): the RC oscillator on, the slow clock selected.
    const pmc = 0x400e_0600;
    try testing.expectEqual(0x8, try ts.load(pmc + 0x20));
    try testing.expectEqual(0x1, try ts.load(pmc + 0x30));
    try testing.expectEqual(0x0003_0008, try ts.load(pmc + 0x68)); // MOSCRCS, MOSCSELS, MCKRDY
    // CKGR_MOR without its key is not written; with it MOSCXTEN gives MOSCXTS.
    try ts.store(pmc + 0x20, 0x0000_ff09);
    try testing.expectEqual(0x8, try ts.load(pmc + 0x20));
    try ts.store(pmc + 0x20, 0x0037_ff09);
    try testing.expectEqual(0x0000_ff09, try ts.load(pmc + 0x20));
    try testing.expectEqual(0x0003_0009, try ts.load(pmc + 0x68));
    // PLLA: MULA not 0 locks it; the UTMI PLL the same with UPLLEN.
    try ts.store(pmc + 0x28, 0x200d_3f01);
    try testing.expectEqual(0x0003_000b, try ts.load(pmc + 0x68));
    try ts.store(pmc + 0x1c, 0x0001_0000);
    try testing.expectEqual(0x0003_004b, try ts.load(pmc + 0x68));
    try ts.store(pmc + 0x30, 0x12);
    try testing.expectEqual(0x12, try ts.load(pmc + 0x30));
    // The peripheral clocks: PCER0 sets, PCDR0 clears, PCSR0 reads; PCER1
    // its own register.
    try ts.store(pmc + 0x10, (1 << 8) | (1 << 12));
    try ts.store(pmc + 0x14, 1 << 12);
    try testing.expectEqual(1 << 8, try ts.load(pmc + 0x18));
    try ts.store(pmc + 0x100, 1 << 5);
    try testing.expectEqual(1 << 5, try ts.load(pmc + 0x108));
    try testing.expectEqual(0, try ts.load(pmc + 0x10));
    // MCFR: a finished measurement. The interrupt: SR & IMR.
    try testing.expect(try ts.load(pmc + 0x24) & (1 << 16) != 0);
    try ts.store(pmc + 0x60, 1 << 3);
    try testing.expect(IrqLevels.level[5]);
    try ts.store(pmc + 0x64, 1 << 3);
    try testing.expect(!IrqLevels.level[5]);

    // UART: nothing ready until the transmitter is enabled; THR prints
    // only then; TXRDY's interrupt follows IER/IDR.
    const u = 0x400e_0800;
    try testing.expectEqual(0x1818, try ts.load(u + 0x14));
    try ts.store(u + 0x1c, 'x');
    try testing.expectEqualStrings("", ts.out.buffered());
    try ts.store(u + 0x00, 0x150); // RSTSTA, TXEN, RXEN
    try testing.expectEqual(0x1a1a, try ts.load(u + 0x14));
    try ts.store(u + 0x1c, 'S');
    try testing.expectEqualStrings("S", ts.out.buffered());
    try ts.store(u + 0x20, 45);
    try testing.expectEqual(45, try ts.load(u + 0x20));
    try ts.store(u + 0x08, 0x2);
    try testing.expectEqual(0x2, try ts.load(u + 0x10));
    try testing.expect(IrqLevels.level[8]);
    try ts.store(u + 0x0c, 0x2);
    try testing.expect(!IrqLevels.level[8]);
    // A console byte by the poll: RXRDY and its interrupt, RHR takes it.
    ts.sys.space.console_in.reset("d");
    try ts.store(u + 0x08, 0x1);
    try testing.expect(!IrqLevels.level[8]);
    ts.clock = 50;
    try testing.expect(ts.sys.wakeSoonestTimer());
    try testing.expect(IrqLevels.level[8]);
    try testing.expectEqual(0x1a1b, try ts.load(u + 0x14));
    try testing.expectEqual('d', try ts.load(u + 0x18));
    try testing.expectEqual(0x1a1a, try ts.load(u + 0x14));
    try testing.expect(!IrqLevels.level[8]);
    // TXDIS: TXRDY and TXEMPTY drop.
    try ts.store(u + 0x00, 0x80);
    try testing.expectEqual(0x1818, try ts.load(u + 0x14));

    // PIO: OER/ODR/OSR, SODR/CODR/ODSR, PDSR reading outputs back and
    // args.input on the inputs, ODSR written directly only under OWSR,
    // PUDR/PUER/PUSR, ABSR as written, ISR 0.
    const pb = 0x400e_1000;
    try ts.store(pb + 0x00, 0x0a00_0000);
    try testing.expectEqual(0x0a00_0000, try ts.load(pb + 0x08));
    try ts.store(pb + 0x10, 0x0800_0000);
    try ts.store(pb + 0x14, 0x0200_0000);
    try testing.expectEqual(0x0800_0000, try ts.load(pb + 0x18));
    try testing.expectEqual(0x0200_0000, try ts.load(pb + 0x3c)); // PB25 in: 1; PB27 out: 0
    try ts.store(pb + 0x30, 0x0800_0000);
    try testing.expectEqual(0x0800_0000, try ts.load(pb + 0x38));
    try testing.expectEqual(0x0a00_0000, try ts.load(pb + 0x3c));
    try ts.store(pb + 0x34, 0x0800_0000);
    try testing.expectEqual(0, try ts.load(pb + 0x38));
    try ts.store(pb + 0x38, 0xffff_ffff); // no OWSR bit: nothing
    try testing.expectEqual(0, try ts.load(pb + 0x38));
    try ts.store(pb + 0xa0, 0x0800_0000);
    try ts.store(pb + 0x38, 0xffff_ffff);
    try testing.expectEqual(0x0800_0000, try ts.load(pb + 0x38));
    try ts.store(pb + 0x60, 0x3);
    try ts.store(pb + 0x64, 0x1);
    try testing.expectEqual(0x2, try ts.load(pb + 0x68));
    try ts.store(pb + 0x70, 0x1234);
    try testing.expectEqual(0x1234, try ts.load(pb + 0x70));
    try testing.expectEqual(0, try ts.load(pb + 0x4c));
}

test "sam3x TC: the divided clock, RC's period, the compare flags and interrupts, a channel counting another's TIOA through BMR (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m3", "memory": [],
        \\  "peripherals": [
        \\    { "name": "tc0", "plugin": "lib-sam3x", "model": "tc", "base": "0x40080000", "size": "0x100", "irqs": [27, 28, 29] } ] }
    , &.{shippedPlugin("lib/sam3x.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    IrqLevels.level[27] = false;
    IrqLevels.level[28] = false;
    const tc = 0x4008_0000;
    // Channel 2, waveform mode on MCK/8, free running: enabled but not
    // triggered it stands; SWTRG starts it at 0.
    try ts.store(tc + 0x84, 0x8001);
    try ts.store(tc + 0x80, 0x1);
    ts.clock += 800;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(tc + 0x90));
    try testing.expectEqual(0x10000, try ts.load(tc + 0xa0)); // CLKSTA alone
    try ts.store(tc + 0x80, 0x4);
    ts.clock += 80;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(10, try ts.load(tc + 0x90));
    // RA = 15: CPAS when the counter gets there, cleared by the read.
    try ts.store(tc + 0x94, 15);
    ts.clock += 39;
    try testing.expectEqual(0x10000, try ts.load(tc + 0xa0));
    ts.clock += 1;
    try testing.expectEqual(0x10004, try ts.load(tc + 0xa0));
    try testing.expectEqual(0x10000, try ts.load(tc + 0xa0));
    // CLKDIS stops it where it is.
    try ts.store(tc + 0x80, 0x2);
    ts.clock += 1000;
    try testing.expectEqual(15, try ts.load(tc + 0x90));
    try testing.expectEqual(0, try ts.load(tc + 0xa0));

    // RIOT's pair. Channel 1: MCK/2 up to RC = 25, toggling TIOA1: a
    // period of 50 instructions, a rising edge every 100. Its own RC
    // compare with CPCS's interrupt, every 50, late delivery or not.
    try ts.store(tc + 0xc4, 0x2); // XC0 = TIOA1
    try ts.store(tc + 0x44, 0xcc000);
    try ts.store(tc + 0x5c, 25);
    try ts.store(tc + 0x64, 0x10);
    try ts.store(tc + 0x40, 0x5);
    const t0 = ts.clock;
    ts.clock = t0 + 49;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(!IrqLevels.level[28]);
    try testing.expectEqual(24, try ts.load(tc + 0x50));
    ts.clock = t0 + 50;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(IrqLevels.level[28]);
    try testing.expectEqual(0, try ts.load(tc + 0x50));
    // CPCS; and CPAS and CPBS, RA and RB being 0, which the counter is again.
    try testing.expectEqual(0x1001c, try ts.load(tc + 0x60));
    try testing.expect(!IrqLevels.level[28]);
    try ts.store(tc + 0x68, 0x10);
    // Channel 0 on XC0, counting up: one count per 100 instructions from
    // its start; RB = 3 with its interrupt.
    try ts.store(tc + 0x04, 0x8405);
    try ts.store(tc + 0x00, 0x5);
    try ts.store(tc + 0x18, 3);
    try ts.store(tc + 0x24, 0x8);
    const t1 = ts.clock;
    ts.clock = t1 + 250;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(2, try ts.load(tc + 0x10));
    try testing.expect(!IrqLevels.level[27]);
    ts.clock = t1 + 299;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(!IrqLevels.level[27]);
    ts.clock = t1 + 300;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(IrqLevels.level[27]);
    try testing.expectEqual(0x10008, try ts.load(tc + 0x20));
    try testing.expect(!IrqLevels.level[27]);
    // The prescaler stopped (RIOT's timer_stop): channel 0 stands; started
    // again it goes on from its count.
    try ts.store(tc + 0x40, 0x2);
    ts.clock += 1000;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(3, try ts.load(tc + 0x10));
    try ts.store(tc + 0x40, 0x5);
    ts.clock += 200;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(5, try ts.load(tc + 0x10));
    // BCR's SYNC restarts every enabled channel at 0.
    try ts.store(tc + 0xc0, 0x1);
    try testing.expectEqual(0, try ts.load(tc + 0x10));
}

test "sam3x TC: CPCSTOP and CPCDIS make a one-shot of the RC compare; TC2XC2S (M33 FT-7 proofreading)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m3", "memory": [],
        \\  "peripherals": [
        \\    { "name": "tc0", "plugin": "lib-sam3x", "model": "tc", "base": "0x40080000", "size": "0x100", "irqs": [27, 28, 29] } ] }
    , &.{shippedPlugin("lib/sam3x.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    IrqLevels.level[27] = false;
    const tc = 0x4008_0000;
    // Channel 0: a waveform on MCK/2 up to RC = 100 with CPCSTOP: one RC
    // compare, 200 instructions after the trigger, and the clock stops
    // (CLKSTA stays: stopped, not disabled). RA and RB out of the way.
    try ts.store(tc + 0x14, 0xffff);
    try ts.store(tc + 0x18, 0xffff);
    try ts.store(tc + 0x04, 0xc040);
    try ts.store(tc + 0x1c, 100);
    try ts.store(tc + 0x24, 0x10);
    try ts.store(tc + 0x00, 0x5);
    const t0 = ts.clock;
    ts.clock = t0 + 199;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(!IrqLevels.level[27]);
    try testing.expectEqual(99, try ts.load(tc + 0x10));
    ts.clock = t0 + 200;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(IrqLevels.level[27]);
    try testing.expectEqual(0x10010, try ts.load(tc + 0x20));
    for ([_]u64{ 400, 600, 5000 }) |d| {
        ts.clock = t0 + d;
        ts.sys.serviceTimers(ts.clock);
        try testing.expect(!IrqLevels.level[27]);
        try testing.expectEqual(0x10000, try ts.load(tc + 0x20));
        try testing.expectEqual(0, try ts.load(tc + 0x10));
    }
    // A trigger starts one more period, seen here without any tick
    // delivered between: the flag and the stop are the same either way.
    try ts.store(tc + 0x00, 0x4);
    ts.clock += 150;
    try testing.expectEqual(75, try ts.load(tc + 0x10));
    ts.clock += 1000;
    try testing.expectEqual(0, try ts.load(tc + 0x10));
    try testing.expectEqual(0x10010, try ts.load(tc + 0x20));
    // CPCDIS: the compare disables the clock (CLKSTA clear); a trigger
    // alone does not start it again, CLKEN with one does.
    try ts.store(tc + 0x04, 0xc080);
    try ts.store(tc + 0x00, 0x4);
    ts.clock += 200;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0x10, try ts.load(tc + 0x20));
    try ts.store(tc + 0x00, 0x4);
    ts.clock += 100;
    try testing.expectEqual(0, try ts.load(tc + 0x10));
    try ts.store(tc + 0x00, 0x5);
    ts.clock += 100;
    try testing.expectEqual(50, try ts.load(tc + 0x10));
    // Counting up without the reset at RC (WAVSEL 0): it stops at RC.
    try ts.store(tc + 0x00, 0x2);
    try ts.store(tc + 0x04, 0x8040);
    try ts.store(tc + 0x00, 0x5);
    _ = try ts.load(tc + 0x20);
    ts.clock += 3000;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(100, try ts.load(tc + 0x10));
    try testing.expectEqual(0x10010, try ts.load(tc + 0x20));

    // BMR's TC2XC2S, as the datasheet's block diagram and Atmel's later
    // headers have it (the SAM3X's own header says otherwise: unresolved,
    // sam3x.lua's note): 2 is TIOA0, 3 is TIOA1. Channel 1 toggles TIOA1
    // every 50 instructions; channel 2 on XC2 = 3 counts one per 100. On
    // XC2 = 2 it is TIOA0, and channel 0 is stopped: the counter stands.
    try ts.store(tc + 0x44, 0xcc000);
    try ts.store(tc + 0x5c, 25);
    try ts.store(tc + 0x40, 0x5);
    try ts.store(tc + 0xc4, 0x30);
    try ts.store(tc + 0x84, 0x8007);
    try ts.store(tc + 0x80, 0x5);
    ts.clock += 350;
    try testing.expectEqual(3, try ts.load(tc + 0x90));
    try ts.store(tc + 0xc4, 0x20);
    ts.clock += 1000;
    try testing.expectEqual(3, try ts.load(tc + 0x90));
}

test "stm32 bxCAN: only normal mode, not silent, transmits; leaving the bus or an abort takes a frame back; reset drops it (M33 FT-12)" {
    var b: CanBench = undefined;
    try b.init();
    defer b.ts.deinit();
    try b.store(0x00, 1); // MCR: INRQ, out of sleep
    // Requested in initialisation: nothing sent. A frame of DLC 2 carries
    // two bytes, a remote frame none.
    try b.request(0, 0x123, false, 2, 0x4433_2211, 0x8877_6655);
    try testing.expectEqual(@as(usize, 0), b.n);
    try b.store(0x00, 0); // normal
    try testing.expectEqual(candev.Mode.on, b.mode);
    try testing.expectEqual(@as(usize, 1), b.n);
    try testing.expectEqualSlices(u8, &.{ 0x11, 0x22, 0, 0, 0, 0, 0, 0 }, b.sent[0][8..16]);
    // Back to initialisation before it was sent: off the bus (the link
    // takes the frame back), still pending; confirmed withdrawn, it waits
    // for normal mode again -- not silent mode's: that cannot transmit.
    try b.store(0x00, 1);
    try testing.expectEqual(candev.Mode.off, b.mode);
    try b.confirm(b.sent[0], candev.Flags.withdrawn);
    try testing.expectEqual(@as(u64, 0), (try b.load(0x08)) >> 26 & 1); // TME0 clear
    try b.store(0x1c, (1 << 31) | 0x1c0000); // BTR: SILM
    try b.store(0x00, 0);
    try testing.expectEqual(candev.Mode.listen, b.mode);
    try testing.expectEqual(@as(usize, 1), b.n);
    try b.store(0x00, 1);
    try b.store(0x1c, 0x1c0000);
    try b.store(0x00, 0);
    try testing.expectEqual(@as(usize, 2), b.n);
    try testing.expectEqual(candev.Fields.of(&b.sent[0]).id, candev.Fields.of(&b.sent[1]).id);
    // Sent: RQCP0 and TXOK0, each cleared by writing it 1 (rc_w1);
    // RQCP0 clears all four.
    try b.confirm(b.sent[1], 0);
    try testing.expectEqual(@as(u64, 3), (try b.load(0x08)) & 0xf);
    try b.store(0x08, 2);
    try testing.expectEqual(@as(u64, 1), (try b.load(0x08)) & 0xf);
    try b.confirm(b.sent[1], 0); // a confirmation for nothing pending: ignored
    try b.store(0x08, 1);
    try testing.expectEqual(@as(u64, 0), (try b.load(0x08)) & 0xf);
    // A remote frame: no data on the bus. TXRQ clears the mailbox's
    // RQCP, TXOK, ALST and TERR.
    try b.request(1, 0x150, true, 4, 0xdead_beef, 0xdead_beef);
    try testing.expectEqualSlices(u8, &(.{0} ** 8), b.sent[2][8..16]);
    try b.confirm(b.sent[2], 0);
    try testing.expectEqual(@as(u64, 3 << 8), (try b.load(0x08)) & 0xf00);
    try b.request(1, 0x151, false, 0, 0, 0);
    try testing.expectEqual(@as(u64, 0), (try b.load(0x08)) & 0xf00);
    // ABRQ1 of a frame offered: the link is asked; pending until it
    // answers. Withdrawn: RQCP1 alone, the mailbox empty.
    try b.store(0x08, 1 << 15);
    try testing.expectEqual(@as(usize, 1), b.na);
    try testing.expectEqual(b.sent[3][6], b.aborted[0]);
    try testing.expectEqual(@as(u64, 0), (try b.load(0x08)) >> 27 & 1);
    try b.confirm(b.sent[3], candev.Flags.withdrawn);
    const tsr = try b.load(0x08);
    try testing.expectEqual(@as(u64, 1 << 8), tsr & 0xf00);
    try testing.expectEqual(@as(u64, 1), tsr >> 27 & 1);
    try testing.expectEqual(@as(usize, 4), b.n); // not offered again
    // MCR.RESET with a frame offered: dropped; the old frame's late
    // confirmation is not taken for the next one's.
    try b.request(2, 0x222, false, 0, 0, 0);
    const old = b.sent[4];
    try b.store(0x00, 1 << 15);
    try testing.expectEqual(candev.Mode.off, b.mode);
    try testing.expectEqual(@as(u64, 7), (try b.load(0x08)) >> 26 & 7);
    try b.store(0x00, 1);
    try b.store(0x00, 0);
    try b.request(2, 0x223, false, 0, 0, 0);
    try testing.expect(b.sent[5][6] != old[6]);
    try b.confirm(old, 0);
    try testing.expectEqual(@as(u64, 0), (try b.load(0x08)) >> 16 & 0xf);
    try testing.expectEqual(@as(u64, 0), (try b.load(0x08)) >> 28 & 1);
    try b.confirm(b.sent[5], 0);
    try testing.expectEqual(@as(u64, 3), (try b.load(0x08)) >> 16 & 0xf);
}

test "stm32 bxCAN: TSR's LOWx with two mailboxes pending; RFxR's FULL latched until written 1 (RM0090 32.9) (M33 FT-12)" {
    var b: CanBench = undefined;
    try b.init();
    defer b.ts.deinit();
    try b.store(0x00, 1);
    // A filter taking everything into FIFO 0: bank 0, 32-bit mask 0.
    try b.store(0x200, 0x0e01); // FINIT, CAN2SB 14
    try b.store(0x20c, 1);
    try b.store(0x21c, 1);
    try b.store(0x200, 0x0e00);
    try b.store(0x00, 0);
    // Two pending, mailbox 2 free: CODE 2, LOW of the lower priority one
    // (the higher identifier).
    try b.request(0, 0x200, false, 0, 0, 0);
    try b.request(1, 0x100, false, 0, 0, 0);
    var tsr = try b.load(0x08);
    try testing.expectEqual(@as(u64, 2), tsr >> 24 & 3);
    try testing.expectEqual(@as(u64, 0b001), tsr >> 29);
    // Equal identifiers: the higher mailbox number goes last.
    try b.confirm(b.sent[0], 0);
    _ = try b.load(0x08); // taken at a status read
    try b.request(0, 0x100, false, 0, 0, 0);
    tsr = try b.load(0x08);
    try testing.expectEqual(@as(u64, 0b010), tsr >> 29);
    // All three pending: CODE the lowest priority one.
    try b.request(2, 0x050, false, 0, 0, 0);
    tsr = try b.load(0x08);
    try testing.expectEqual(@as(u64, 1), tsr >> 24 & 3);
    try testing.expectEqual(@as(u64, 0b010), tsr >> 29);
    // One pending: no LOW.
    try b.confirm(b.sent[2], 0);
    try b.confirm(b.sent[1], 0);
    tsr = try b.load(0x08);
    try testing.expectEqual(@as(u64, 0), tsr >> 29);
    // Three frames in FIFO 0: FULL0; released one, FULL0 stays until
    // written 1.
    for (0..3) |k| try b.put(candev.make(0x300 + @as(u32, @intCast(k)), false, false, &.{}, 0, 0, 0));
    try testing.expectEqual(@as(u64, 3 | 8), try b.load(0x0c));
    try b.store(0x0c, 32); // RFOM0
    try testing.expectEqual(@as(u64, 2 | 8), try b.load(0x0c));
    try b.store(0x0c, 8);
    try testing.expectEqual(@as(u64, 2), try b.load(0x0c));
}

test "stm32 EXTI: SWIER pends an unmasked line, PR clears it, a line per group (M33 FT-7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv6m", "cpu": "cortex-m0", "memory": [],
        \\  "peripherals": [ { "name": "exti", "plugin": "lib-stm32", "model": "exti", "base": "0x40010400", "size": "0x400",
        \\    "irqs": [5, 6, 7], "args": { "imr": "0x0f940000", "lines": [[0, 1], [2, 3], [4, 15]] } } ] }
    , &.{shippedPlugin("lib/stm32.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    try testing.expectEqual(0x0f94_0000, try ts.load(0x4001_0400));
    try ts.store(0x4001_0410, 1 << 2); // masked: nothing pends
    try testing.expectEqual(0, try ts.load(0x4001_0414));
    try ts.store(0x4001_0400, 0x0f94_0000 | (1 << 13));
    try ts.store(0x4001_0410, 1 << 13);
    try testing.expectEqual(1 << 13, try ts.load(0x4001_0414));
    try testing.expect(IrqLevels.level[7] and !IrqLevels.level[6]);
    try ts.store(0x4001_0414, 1 << 13);
    try testing.expectEqual(0, try ts.load(0x4001_0414));
    try testing.expectEqual(0, (try ts.load(0x4001_0410)) & (1 << 13));
    try testing.expect(!IrqLevels.level[7]);
}

test "nrf UART: console input wakes a core waiting in WFI for RXDRDY" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "uart0", "plugin": "lib-nrf", "model": "uart", "base": "0x40002000", "size": "0x1000",
        \\    "irq": 2, "args": { "rx_gap": 100 } } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    ts.sys.space.console_in.reset("q");
    try ts.store(0x4000_2500, 4); // ENABLE
    try ts.store(0x4000_2304, 1 << 2); // INTENSET: RXDRDY
    try ts.store(0x4000_2000, 1); // STARTRX
    try testing.expect(!IrqLevels.level[2]);
    ts.clock = 50;
    try testing.expect(ts.sys.wakeSoonestTimer());
    try testing.expect(IrqLevels.level[2]);
    try testing.expectEqual(1, try ts.load(0x4000_2108)); // EVENTS_RXDRDY
    try testing.expectEqual('q', try ts.load(0x4000_2518)); // RXD
}

test "sp804 as QEMU's arm_timer.c: one-shot keeps EN, CONTROL stored whole, prescale 3 is 1" {
    // PLAN.md M32 BUG-5, diffed against QEMU 11.1.1's hw/timer/arm_timer.c.
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "t", "plugin": "sp804", "model": "sp804", "base": "0x101e2000", "size": "0x1000", "irq": 4 } ] }
    , &.{shippedPlugin("sp804.lua")});
    defer ts.deinit();
    // One-shot, 32-bit, IE: expires at 10, stops at zero, EN stays set.
    try ts.store(0x101e_2000, 10);
    try ts.store(0x101e_2008, 0xa3);
    ts.clock = 20;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x101e_2010)); // RIS
    try testing.expectEqual(0, try ts.load(0x101e_2004)); // VALUE
    try testing.expectEqual(0xa3, try ts.load(0x101e_2008)); // CONTROL.EN kept
    ts.clock = 40;
    try testing.expectEqual(0, try ts.load(0x101e_2004));
    // A CONTROL write restarts it from LOAD.
    try ts.store(0x101e_200c, 1);
    try ts.store(0x101e_2000, 10);
    try ts.store(0x101e_2008, 0xa3);
    ts.clock = 45;
    try testing.expectEqual(5, try ts.load(0x101e_2004));
    // Timer 2: prescale field 3 divides by 1; reserved bit 4 reads back.
    try ts.store(0x101e_2020, 100);
    try ts.store(0x101e_2028, 0xde);
    ts.clock = 55;
    try testing.expectEqual(90, try ts.load(0x101e_2024));
    try testing.expectEqual(0xde, try ts.load(0x101e_2028));
}

test "cmsdk_uart rx console with no console input has no poll timer" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "u", "plugin": "cmsdk_uart", "model": "cmsdk-uart", "base": "0x40004000", "size": "0x1000",
        \\    "irqs": [5, 6, 7], "args": { "rx": "console" } } ] }
    , &.{shippedPlugin("cmsdk_uart.lua")});
    defer ts.deinit();
    try ts.store(0x4000_4008, 0x0b);
    try ts.store(0x4000_4000, 'x');
    try testing.expectEqual(0, try ts.load(0x4000_4004));
    try testing.expect(ts.sys.nextDeadline() == null);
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
    try testing.expectEqual(15, try ts.load(0x4000_00e0)); // lib/libmod.lua, and its lib/libmod2.lua
    try ts.sys.space.store(0x4000_0010, 8, .little, 0xdead_beef_1234);
    try testing.expectEqual(0xdead_beef_1234, try ts.sys.space.load(0x4000_0010, 8, .little));
}

test "Lua: dev:core() is the core making the access (PLAN.md M32 RE-6)" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try testing.expectEqual(0, try ts.load(0x4000_00e4));
    ts.sys.space.core = 1;
    try testing.expectEqual(1, try ts.load(0x4000_00e4));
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

test "Lua: a snapshot is canonical -- one table's contents by two histories, and restored, are the same bytes (PLAN.md M33 FT-12)" {
    // The same `self.bag` built forwards, and backwards among fields
    // since removed: lua_next visits the two differently.
    const a = try TestSys.init(regs_machine, &.{testdev()});
    defer a.deinit();
    try a.store(0x4000_00f0, 0);
    var sa = try a.sys.saveDevices(testing.allocator);
    defer sa.deinit();
    const b = try TestSys.init(regs_machine, &.{testdev()});
    defer b.deinit();
    try b.store(0x4000_00f0, 1);
    var sb = try b.sys.saveDevices(testing.allocator);
    defer sb.deinit();
    try testing.expectEqualSlices(u8, sa.blobs[0].?, sb.blobs[0].?);
    // Restored (the table filled again in the snapshot's order, whatever
    // it held before) and saved: the same bytes.
    try b.store(0x4000_00f0, 0);
    try b.store(0x4000_0020, 9);
    try b.sys.restoreDevices(&sa);
    var sc = try b.sys.saveDevices(testing.allocator);
    defer sc.deinit();
    for (sa.blobs, sc.blobs) |x, y| try testing.expectEqualSlices(u8, x.?, y.?);
    // The order is the keys': false, true; integers; floats; strings by
    // their bytes.
    const blob = sa.blobs[0].?;
    const bag = std.mem.indexOf(u8, blob, "s\x03\x00\x00\x00bagT").?;
    const want = [_][]const u8{
        "f",                                         "t",
        "i" ++ std.mem.toBytes(@as(i64, -5)),        "i" ++ std.mem.toBytes(@as(i64, 1)),
        "i" ++ std.mem.toBytes(@as(i64, 2)),         "i" ++ std.mem.toBytes(@as(i64, 3)),
        "i" ++ std.mem.toBytes(@as(i64, 7)),         "i" ++ std.mem.toBytes(@as(i64, 40000)),
        "d" ++ std.mem.toBytes(@as(f64, -0.25)),     "d" ++ std.mem.toBytes(@as(f64, 2.5)),
        "s\x00\x00\x00\x00",                         "s\x01\x00\x00\x00a",
        "s\x02\x00\x00\x00ab",                       "s\x07\x00\x00\x00air_end",
        "s\x01\x00\x00\x00b",                        "s\x04\x00\x00\x00done",
        "s\x08\x00\x00\x00has_port",                 "s\x50\x00\x00\x00" ++ "long" ** 20,
        "s\x52\x00\x00\x00" ++ "long" ** 20 ++ "er", "s\x01\x00\x00\x00q",
        "s\x03\x00\x00\x00run",                      "s\x08\x00\x00\x00rx_since",
    };
    // Each key is followed by its value, a table: { i, k = key }.
    var at = bag + 13; // "bag", 'T', id
    for (want) |k| {
        try testing.expect(std.mem.startsWith(u8, blob[at..], k));
        try testing.expectEqual('T', blob[at + k.len]);
        at += k.len + 5; // 'T', id
        at += 9 + 9; // [1] = i
        at += 6 + k.len; // "k" = the key
        try testing.expectEqual(0, blob[at]);
        at += 1;
    }
    try testing.expectEqual(0, blob[at]);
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

test "Lua: a script beside the machine file is that file, not a loaded script of the same file name" {
    // The library's args.lua by its path first, then "args.lua" from a
    // machine file whose directory has its own, edited copy.
    var mdiag = machine_file.Diagnostic{};
    var desc = try machine_file.parse(testing.allocator,
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [
        \\    { "name": "lib", "plugin": "../args.lua", "model": "m", "base": "0x40000000", "size": "0x100" },
        \\    { "name": "local", "plugin": "args.lua", "model": "m", "base": "0x40001000", "size": "0x100" },
        \\    { "name": "local2", "plugin": "args.lua", "model": "m", "base": "0x40002000", "size": "0x100" } ] }
    , &mdiag);
    defer desc.deinit();
    var diag = system_mod.Diagnostic{};
    const sys = try system_mod.System.create(testing.allocator, &desc, .{
        .io = testing.io,
        .machine_dir = build_options.lua_testdir ++ "/copy",
    }, &diag);
    defer sys.destroy();
    var clock: u64 = 0;
    sys.setClock(&clock);
    try testing.expect(try sys.space.load(0x4000_0000, 4, .little) != 0x77);
    try testing.expectEqual(0x77, try sys.space.load(0x4000_1000, 4, .little));
    try testing.expectEqual(0x77, try sys.space.load(0x4000_2000, 4, .little));
    // The copy, named twice, is one script.
    try testing.expectEqual(2, sys.scripts.items.len);
}

// -- containment ------------------------------------------------------------------

/// Fails the test run (rather than hanging CI) if a test outlives `secs`.
const Watchdog = struct {
    done: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,

    fn start(self: *Watchdog, secs: u32) !void {
        self.thread = try std.Thread.spawn(.{}, watch, .{ self, secs });
    }

    fn watch(self: *Watchdog, secs: u32) void {
        var left: u32 = secs * 10;
        while (left > 0) : (left -= 1) {
            if (self.done.load(.acquire)) return;
            hostcall.sleepNs(100 * std.time.ns_per_ms);
        }
        std.debug.panic("a Lua containment test hung for {d} s: the watchdog failed it", .{secs});
    }

    fn stop(self: *Watchdog) void {
        self.done.store(true, .release);
        self.thread.join();
    }
};

const evil_machine =
    \\{ "arch": "armv7m", "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
    \\  "peripherals": [ { "name": "e", "plugin": "evil", "model": "evil", "base": "0x40000000", "size": "0x100" } ] }
;

fn evil() []const u8 {
    return build_options.lua_testdir ++ "/evil.lua";
}

/// Small limits, so an attack that is contained is contained quickly.
const tight = Limits{ .ticks = 100, .time_ns = 300 * std.time.ns_per_ms, .memory = 16 << 20 };

fn expectContained(off: u64, needle: []const u8) !void {
    return expectContainedWith(off, needle, tight);
}

fn expectContainedWith(off: u64, needle: []const u8, limits: Limits) !void {
    var wd = Watchdog{};
    try wd.start(30);
    defer wd.stop();
    const ts = try TestSys.initWith(evil_machine, &.{evil()}, limits);
    defer ts.deinit();
    try testing.expectError(error.PluginError, ts.load(0x4000_0000 + off));
    const m = ts.sys.failure.message().?;
    if (std.mem.indexOf(u8, m, needle) == null) {
        std.debug.print("\nfailure was: {s}\n", .{m});
        return error.TestUnexpectedResult;
    }
}

test "containment: pcall cannot swallow the budget" {
    try expectContained(0x00, "budget");
}

/// `tight`, with time enough for the pattern check itself (slow in Debug
/// builds) and room for 16 MiB strings.
const roomy = Limits{ .ticks = 100, .time_ns = 5 * std.time.ns_per_s, .memory = 64 << 20 };

test "containment: catastrophic pattern backtracking is refused, ordinary patterns work" {
    try expectContainedWith(0x04, "pattern too expensive", roomy);
    const ts = try TestSys.initWith(evil_machine, &.{evil()}, tight);
    defer ts.deinit();
    try testing.expectEqual(1, try ts.load(0x4000_0028));
}

test "containment: a position-capture back-reference is bounded, a malformed pattern is Lua's error" {
    // Regression: `()` then `%1` came back malformed from the checker and
    // went to Lua's matcher unchecked (it hung for minutes).
    try expectContainedWith(0x30, "pattern too expensive", roomy);
    try expectContained(0x3c, "invalid capture index %2");
}

test "containment: plain finds are capped, and the stall watchdog ends C-side hotspots" {
    try expectContainedWith(0x34, "plain find too expensive", roomy);
    // 200 finds of about 0.1 s each, in a loop the count hook never sees
    // run to its end: only the watchdog can stop it, at the time limit.
    const t0 = nowNs();
    try expectContainedWith(0x38, "time limit", .{ .ticks = 100, .time_ns = 500 * std.time.ns_per_ms, .memory = 64 << 20 });
    try testing.expect(nowNs() - t0 < 10 * std.time.ns_per_s);
}

test "containment: fast-path tables are capped per device" {
    try expectContained(0x40, "too many fast-path registers");
}

test "containment: a huge string.rep is refused" {
    try expectContained(0x08, "string.rep");
}

test "containment: finalizers and weak tables are refused" {
    try expectContained(0x0c, "__gc is not available");
    try expectContained(0x24, "__mode is not available");
}

test "containment: C-side table loops are charged to the instruction budget" {
    // table.move({}, 1, 1<<40, 2): no VM instruction and no allocation in
    // 2^40 steps; before M32 BUG-5 it ran past the count hook, the memory
    // cap and the stall watchdog.
    try expectContained(0x44, "instruction budget");
    // table.insert/remove shifting a `#t` of 2^40, table.concat over a
    // C __index.
    try expectContained(0x48, "instruction budget");
    try expectContained(0x50, "instruction budget");
    try expectContained(0x4c, "instruction budget");
}

test "containment: a metatable cannot gain __gc, __close or __mode after setmetatable" {
    try expectContained(0x54, "__mode is not available");
    try expectContained(0x58, "__mode is not available");
    try expectContained(0x5c, "__gc is not available");
    try expectContained(0x60, "protected metatable");
    try expectContained(0x64, "own metatable");
}

test "sandbox: ordinary table, string and metatable use still works" {
    const ts = try TestSys.initWith(evil_machine, &.{evil()}, tight);
    defer ts.deinit();
    try testing.expectEqual(1, try ts.load(0x4000_0068));
}

test "sandbox: the globals and libraries are exactly the allowlist" {
    const ts = try TestSys.initWith(evil_machine, &.{evil()}, tight);
    defer ts.deinit();
    try testing.expectEqual(1, try ts.load(0x4000_006c));
    const want =
        \\[e] G: _G _VERSION assert bignum collectgarbage error getmetatable ipairs math next pairs pcall print rawequal rawget rawlen rawset require select setmetatable string table tonumber tostring type utf8 xpcall
        \\[e] string: byte char find format gmatch gsub len lower match pack packsize rep reverse sub unpack upper
        \\[e] table: concat insert move pack remove sort unpack
        \\[e] math: abs acos asin atan ceil cos deg exp floor fmod huge log max maxinteger min mininteger modf pi rad random randomseed sin sqrt tan tointeger type ult
        \\[e] utf8: char charpattern codepoint codes len offset
        \\[e] bignum: mul mulm powm
        \\
    ;
    try testing.expectEqualStrings(want, ts.log.buffered());
}

test "containment: an xpcall handler that loops is stopped" {
    try expectContainedWith(0x10, "budget", .{});
}

test "containment: memory is capped, as a clean plugin error" {
    try expectContainedWith(0x14, "not enough memory", .{ .ticks = 100_000, .time_ns = 20 * std.time.ns_per_s, .memory = 4 << 20 });
}

test "containment: the string metatable is locked, mem_write wants bytes" {
    const ts = try TestSys.initWith(evil_machine, &.{evil()}, tight);
    defer ts.deinit();
    try testing.expectEqual(1, try ts.load(0x4000_0018));
    try testing.expectError(error.PluginError, ts.load(0x4000_0020));
    try testing.expect(std.mem.indexOf(u8, ts.sys.failure.message().?, "string (bytes) expected") != null);
}

test "containment: self nested too deep refuses to snapshot, naming why" {
    const ts = try TestSys.initWith(evil_machine, &.{evil()}, tight);
    defer ts.deinit();
    try testing.expectEqual(1, try ts.load(0x4000_002c));
    try testing.expectError(error.Unsavable, ts.sys.saveDevices(testing.allocator));
    try testing.expect(std.mem.indexOf(u8, ts.sys.failure.message().?, "nested too deep") != null);
}

test "containment: a dev kept past its instance raises instead of dangling" {
    const L_json =
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "e", "plugin": "evil", "model": "evil", "base": "0x40000000", "size": "0x100", "args": { "keep_dev": true } } ] }
    ;
    const ts = try TestSys.initWith(L_json, &.{evil()}, tight);
    defer ts.deinit();
    // Destroy the instance by hand, keep the script, then make a new one
    // that calls the stale `saved_dev`.
    const sc = ts.sys.scripts.items[0];
    const old = ts.sys.peripherals.items[0].instance;
    old.destroy(testing.allocator);
    var sink = device.IrqSink{};
    var input = space_mod.InputStream{};
    var diag = Diagnostic{};
    const inst = try sc.createInstance(testing.allocator, "evil", .{ .irq = &sink, .input = &input, .failure = &ts.sys.failure, .instance_name = "e2" }, "{}", &diag);
    ts.sys.peripherals.items[0].instance = inst; // so deinit frees it
    const dev = inst.device();
    try testing.expectError(error.PluginError, dev.read_checked.?(dev.ctx, 0x1c, 4));
    try testing.expect(std.mem.indexOf(u8, ts.sys.failure.message().?, "no longer exists") != null);
}

test "args: machine-file number strings arrive as integers, other strings as strings" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "memory": [],
        \\  "peripherals": [ { "name": "a", "plugin": "args", "model": "m", "base": "0x40000000", "size": "0x100",
        \\    "args": { "hex": "0x34000", "size": "64K", "name": "abc", "list": [1, "2", "x"], "map": { "0x10": 5 } } } ] }
    , &.{build_options.lua_testdir ++ "/args.lua"});
    defer ts.deinit();
    try testing.expectEqual(0x34000, try ts.load(0x4000_0000));
    try testing.expectEqual(64 << 10, try ts.load(0x4000_0004));
    try testing.expectEqual(3, try ts.load(0x4000_0008));
    try testing.expectEqual(3, try ts.load(0x4000_000c));
    try testing.expectEqual(5, try ts.load(0x4000_0010)); // object keys stay strings
}

test "Lua: host counters, capture tasks and write shadows need no Lua call" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try ts.store(0x4000_008c, 1);
    ts.clock = 100;
    try testing.expectEqual(50, try ts.load(0x4000_0090)); // icount / 2
    try ts.store(0x4000_0094, 0); // bit 0 clear: no capture
    try testing.expectEqual(0xdead + 50 * 0x10000, try ts.load(0x4000_009c));
    try ts.store(0x4000_0094, 1); // capture
    ts.clock = 600;
    try testing.expectEqual(50, try ts.load(0x4000_0098)); // the value at the capture
    try testing.expectEqual(44, try ts.load(0x4000_0090)); // 300 & 0xff
    // Lua sees the capture through dev:shadowed, the counter through
    // dev:counter_value.
    try testing.expectEqual(50 + 44 * 0x10000, try ts.load(0x4000_009c));
    // Set, clear and store, on the host.
    try ts.store(0x4000_00a0, 0x0f);
    try testing.expectEqual(0xff, try ts.load(0x4000_00a4));
    try ts.store(0x4000_00a8, 0x3c);
    try testing.expectEqual(0xc3, try ts.load(0x4000_00a4));
    try ts.sys.space.store(0x4000_00ad, 1, .little, 0x5a); // a byte lane merges
    try testing.expectEqual(0x5a00, try ts.load(0x4000_00ac));
    // A narrow read of a shadowed word is answered from the shadow.
    try testing.expectEqual(0x33, try ts.sys.space.load(0x4000_00b2, 1, .little));
    try testing.expectEqual(0x4433, try ts.sys.space.load(0x4000_00b2, 2, .little));
    // All of it snapshots and restores.
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    try ts.store(0x4000_00a0, 0x100);
    try ts.store(0x4000_0094, 1);
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(0xc3, try ts.load(0x4000_00a4));
    try testing.expectEqual(50, try ts.load(0x4000_0098));
    try testing.expectEqual(44, try ts.load(0x4000_0090));
}

/// PLAN.md M33 FT-12 stage 4: two nRF52 RADIOs (nrf.lua's `radio`) with
/// TIMER0 and the PPI in one machine, each radio's packet port joined to a
/// sink that keeps what it sends.
const RadioBench = struct {
    ts: *TestSys,
    ports: [2]*netdev.Port = undefined,
    sent: [2][8][96]u8 = undefined,
    len: [2][8]usize = undefined,
    n: [2]usize = .{ 0, 0 },
    sinks: [2]Sink = undefined,

    const Sink = struct { b: *RadioBench, i: usize };
    const radio = [2]u64{ 0x4000_1000, 0x4004_1000 };
    const timer0 = 0x4000_8000;
    const ppi = 0x4001_f000;

    fn init(self: *RadioBench) !void {
        self.* = .{ .ts = try TestSys.init(
            \\{ "arch": "armv7m", "cpu": "cortex-m4",
            \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
            \\  "peripherals": [
            \\    { "name": "radio", "plugin": "lib-nrf", "model": "radio", "base": "0x40001000", "size": "0x1000", "irq": 1, "net": {} },
            \\    { "name": "radio2", "plugin": "lib-nrf", "model": "radio", "base": "0x40041000", "size": "0x1000", "irq": 3, "net": {} },
            \\    { "name": "timer0", "plugin": "lib-nrf", "model": "timer_exact", "base": "0x40008000", "size": "0x1000", "irq": 8 },
            \\    { "name": "ppi", "plugin": "lib-nrf", "model": "ppi", "base": "0x4001f000", "size": "0x1000" } ] }
        , &.{shippedPlugin("lib/nrf.lua")}) };
        for (0..2) |i| {
            self.sinks[i] = .{ .b = self, .i = i };
            self.ports[i] = self.ts.sys.net_ports.items[i].port;
            self.ports[i].linkTo(.{ .ctx = &self.sinks[i], .send = send });
            // BLE advertising: 1 Mb/s, channel 37, the advertising access
            // address, CRC-24 from 0x555555, whitening by the channel.
            const r = radio[i];
            try self.ts.store(r + 0x510, 3); // MODE: Ble_1Mbit
            try self.ts.store(r + 0x650, 0x201); // MODECNF0: fast ramp-up
            try self.ts.store(r + 0x508, 2); // 2402 MHz
            try self.ts.store(r + 0x504, 0x2000_0100 + 0x100 * @as(u64, i)); // PACKETPTR
            try self.ts.store(r + 0x514, 0x108); // PCNF0: S0 a byte, LENGTH 8 bits
            try self.ts.store(r + 0x518, (1 << 25) | (3 << 16) | 37); // PCNF1: whitened, BALEN 3, MAXLEN 37
            try self.ts.store(r + 0x51c, 0x89be_d600); // BASE0
            try self.ts.store(r + 0x524, 0x8e); // PREFIX0
            try self.ts.store(r + 0x52c, 0); // TXADDRESS
            try self.ts.store(r + 0x530, 1); // RXADDRESSES
            try self.ts.store(r + 0x534, 0x103); // CRCCNF: three bytes, the address skipped
            try self.ts.store(r + 0x538, 0x65b);
            try self.ts.store(r + 0x53c, 0x555555);
            try self.ts.store(r + 0x554, 37); // DATAWHITEIV
        }
    }

    fn send(ctx: *anyopaque, frame: []const u8) void {
        const s: *Sink = @ptrCast(@alignCast(ctx));
        const k = s.b.n[s.i];
        @memcpy(s.b.sent[s.i][k][0..frame.len], frame);
        s.b.len[s.i][k] = frame.len;
        s.b.n[s.i] = k + 1;
    }

    /// The clock to `t`, the timers due there handled.
    fn at(self: *RadioBench, t: u64) void {
        self.ts.clock = t;
        self.ts.sys.serviceTimers(t);
    }

    /// `frame` to radio `i` with its ADDRESS on air at tick `t`, as a link
    /// gives it: into the port's queue, the device's timer 15 armed.
    fn arrive(self: *RadioBench, i: usize, t: u64, frame: []const u8) !void {
        try self.ports[i].arrive(.{ .at = t, .ns = t, .ord = 0, .data = frame });
        self.ts.sys.peripherals.items[i].instance.scheduleKeyed(15, t);
    }

    /// BLE's CRC-24 and whitening, written apart from the model's.
    fn crc24(pdu: []const u8) [3]u8 {
        var crc: u32 = 0x555555;
        for (pdu) |b| for (0..8) |k| {
            const top = (crc >> 23) & 1;
            crc = (crc << 1) & 0xffffff;
            if (top ^ ((b >> @intCast(k)) & 1) != 0) crc ^= 0x65b;
        };
        return .{ @bitReverse(@as(u8, @truncate(crc >> 16))), @bitReverse(@as(u8, @truncate(crc >> 8))), @bitReverse(@as(u8, @truncate(crc))) };
    }
    fn whiten(channel: u8, data: []u8) void {
        // Position 0 a one, positions 1-6 the channel from its top bit;
        // the output is position 6, fed back into 0 and 4.
        var p = [7]u1{ 1, @truncate(channel >> 5), @truncate(channel >> 4), @truncate(channel >> 3), @truncate(channel >> 2), @truncate(channel >> 1), @truncate(channel) };
        for (data) |*b| for (0..8) |k| {
            const o = p[6];
            b.* ^= @as(u8, o) << @intCast(k);
            const q = p;
            p = .{ o, q[0], q[1], q[2], q[3] ^ o, q[4], q[5] };
        };
    }
};

test "nrf radio: TXEN by PPI from TIMER0's compare: the frame's bits, and its first one 40.9 us after the compare's own time whatever boundary hears of it (M33 FT-12)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[0];
    try ts.sys.space.writeBytes(0x2000_0100, &.{ 0x42, 3, 'a', 'b', 'c' });
    try ts.store(r + 0x200, 3); // SHORTS: READY_START, END_DISABLE
    try ts.store(r + 0x304, 1 << 4); // INTENSET: DISABLED
    // TIMER0 at 1 MHz, 24 bits; COMPARE[0] at 100 us to TXEN (channel 20),
    // ADDRESS and END captured into CC[1] and CC[2] (26, 27).
    try ts.store(RadioBench.timer0 + 0x510, 4);
    try ts.store(RadioBench.timer0 + 0x508, 2);
    try ts.store(RadioBench.timer0 + 0x540, 100);
    try ts.store(RadioBench.ppi + 0x504, (1 << 20) | (1 << 26) | (1 << 27));
    try ts.store(RadioBench.timer0 + 0x000, 1); // START at 0
    try testing.expectEqual(6400, ts.sys.nextDeadline().?);
    // Heard of 50 instructions late: the compare was at 6400 all the same.
    b.at(6450);
    try testing.expectEqual(1, try ts.load(RadioBench.timer0 + 0x140));
    try testing.expectEqual(9, try ts.load(r + 0x550)); // TXRU
    // READY 40.3 us after TXEN (2579 ticks at 64 MHz), START with it, and
    // the first bit 0.6 us (38 ticks) later.
    try testing.expectEqual(6400 + 2579, ts.sys.nextDeadline().?);
    b.at(6400 + 2579 + 30);
    try testing.expectEqual(11, try ts.load(r + 0x550)); // TX
    try testing.expectEqual(@as(usize, 1), b.n[0]);
    const f = b.sent[0][0][0..b.len[0][0]];
    try testing.expectEqual(@as(u16, 2402), std.mem.readInt(u16, f[0..2], .little));
    try testing.expectEqual(@as(u8, 0), f[2]);
    try testing.expectEqual(@as(u64, 6400 + 2579 + 38), std.mem.readInt(u64, f[4..12], .little));
    var want = [_]u8{ 0x42, 3, 'a', 'b', 'c', 0, 0, 0 };
    want[5..8].* = RadioBench.crc24(want[0..5]);
    RadioBench.whiten(37, &want);
    try testing.expectEqualSlices(u8, &.{ 0xd6, 0xbe, 0x89, 0x8e }, f[12..16]);
    try testing.expectEqualSlices(u8, &want, f[16..]);
    // ADDRESS a preamble and four address bytes after START (40 us), END
    // eight more bytes on (64 us), DISABLED 6 us after it.
    b.at(30000);
    try testing.expectEqual((6400 + 2579 + 2560) / 64, try ts.load(RadioBench.timer0 + 0x544));
    try testing.expectEqual((6400 + 2579 + 2560 + 8 * 512) / 64, try ts.load(RadioBench.timer0 + 0x548));
    try testing.expectEqual(1, try ts.load(r + 0x110));
    try testing.expectEqual(0, try ts.load(r + 0x550));
    try testing.expect(ts.sys.nextDeadline() == null or ts.sys.nextDeadline().? > 30000);
}

test "nrf radio: a receiver takes a frame it was listening for from before the address, on its frequency; a bad CRC is CRCERROR (M33 FT-12)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[1];
    var body = [_]u8{ 0x42, 3, 'a', 'b', 'c', 0, 0, 0 };
    body[5..8].* = RadioBench.crc24(body[0..5]);
    RadioBench.whiten(37, &body);
    const frame = [_]u8{ 0x62, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ body;
    try ts.store(r + 0x200, 1); // SHORTS: READY_START
    try ts.store(r + 0x004, 1); // RXEN at 0: READY, and RX, at 2579
    b.at(2579);
    try testing.expectEqual(3, try ts.load(r + 0x550));
    // The receiver's events are 9.4 us (601 ticks) after the air's. A
    // frame whose address began at 2500, before RX: not heard.
    try b.arrive(1, 2500 + 4 * 512, &frame);
    b.at(2500 + 4 * 512 + 601);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    // One whose address begins at 10000, the first one long over (two
    // that overlap corrupt each other): ADDRESS 601 ticks after its last
    // bit, END eight bytes later, the packet in RAM, CRCSTATUS 1.
    try b.arrive(1, 10000 + 4 * 512, &frame);
    b.at(10000 + 4 * 512 + 600);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    b.at(10000 + 4 * 512 + 601);
    try testing.expectEqual(1, try ts.load(r + 0x104));
    try testing.expectEqual(0, try ts.load(r + 0x10c));
    b.at(10000 + 4 * 512 + 601 + 8 * 512);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try testing.expectEqual(1, try ts.load(r + 0x400));
    try testing.expectEqual(2, try ts.load(r + 0x550)); // RXIDLE
    var ram: [5]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &.{ 0x42, 3, 'a', 'b', 'c' }, &ram);
    // A bit wrong on air: END with CRCSTATUS 0 and CRCERROR.
    try ts.store(r + 0x10c, 0);
    try ts.store(r + 0x008, 1); // START: RX again
    var bad = frame;
    bad[18] ^= 0x10;
    try b.arrive(1, 20000, &bad);
    b.at(20000 + 601 + 8 * 512);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try testing.expectEqual(0, try ts.load(r + 0x400));
    try testing.expectEqual(1, try ts.load(r + 0x134));
    // On another frequency, or another address: nothing.
    try ts.store(r + 0x10c, 0);
    try ts.store(r + 0x104, 0);
    try ts.store(r + 0x508, 26); // FREQUENCY is read at START
    try ts.store(r + 0x008, 1);
    try b.arrive(1, 40000, &frame);
    b.at(40000 + 601 + 8 * 512);
    try ts.store(r + 0x00c, 1); // STOP
    try ts.store(r + 0x508, 2);
    try ts.store(r + 0x524, 0x8f);
    try ts.store(r + 0x008, 1);
    try b.arrive(1, 60000, &frame);
    b.at(60000 + 601 + 8 * 512);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    try testing.expectEqual(0, try ts.load(r + 0x10c));
    // It snapshots: a frame under way when saved ends after a restore.
    try ts.store(r + 0x524, 0x8e);
    try b.arrive(1, 80000, &frame);
    b.at(80000 + 601);
    try testing.expectEqual(1, try ts.load(r + 0x104));
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    b.at(80000 + 601 + 8 * 512);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(0, try ts.load(r + 0x10c));
    b.at(80000 + 601 + 8 * 512);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try testing.expectEqual(1, try ts.load(r + 0x400));
}

test "nrf rtc_exact and timer_exact: counts and compares at their own ticks, not a whole number of instructions a count (M33 FT-12)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "rtc0", "plugin": "lib-nrf", "model": "rtc_exact", "base": "0x4000b000", "size": "0x1000", "irq": 11 },
        \\    { "name": "timer0", "plugin": "lib-nrf", "model": "timer_exact", "base": "0x40008000", "size": "0x1000", "irq": 8 },
        \\    { "name": "ppi", "plugin": "lib-nrf", "model": "ppi", "base": "0x4001f000", "size": "0x1000" } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    // 64 MHz / 32768 Hz is 1953.125 instructions a count: count 8 begins
    // at tick 15625 exactly, count 3 at 5860 (5859.375 rounded up).
    try ts.store(0x4000_b540, 3); // CC[0]
    try ts.store(0x4000_b548, 8); // CC[2]
    try ts.store(0x4000_b304, 1 << 16); // INTENSET: COMPARE0
    try ts.store(0x4000_b344, 1 << 18); // EVTENSET: COMPARE2
    try ts.store(0x4000_b000, 1); // START
    try testing.expectEqual(5860, ts.sys.nextDeadline().?);
    ts.clock = 5859;
    try testing.expectEqual(2, try ts.load(0x4000_b504));
    ts.clock = 5860;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(3, try ts.load(0x4000_b504));
    try testing.expectEqual(1, try ts.load(0x4000_b140));
    // RTC0's COMPARE[2] starts TIMER0 through a channel the firmware sets
    // (Zephyr's radio_tmr_start): heard of late, the timer still counts
    // from the compare's tick.
    try ts.store(0x4001_f510 + 8 * 6, 0x4000_b148);
    try ts.store(0x4001_f514 + 8 * 6, 0x4000_8000);
    try ts.store(0x4001_f504, 1 << 6);
    try ts.store(0x4000_8510, 4);
    try ts.store(0x4000_8540, 10); // CC[0]: 10 us after the start
    try testing.expectEqual(15625, ts.sys.nextDeadline().?);
    ts.clock = 15700;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_b148));
    try testing.expectEqual(15625 + 640, ts.sys.nextDeadline().?);
    try ts.store(0x4000_8044, 1); // CAPTURE[1] at 15700: 75 ticks, one count
    try testing.expectEqual(1, try ts.load(0x4000_8544));
    ts.clock = 15625 + 640;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_8140));
    // COMPARE0_CLEAR and COMPARE0_STOP.
    try ts.store(0x4000_8140, 0);
    try ts.store(0x4000_8200, 1);
    ts.clock = 15625 + 640 + 65536 * 64;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_8140));
    try ts.store(0x4000_8040, 1);
    try testing.expectEqual(0, try ts.load(0x4000_8540));
}

test "nrf timer_exact: 32 bits at PRESCALER 7, and a free run of hours, without overflow (M33 FT-12 proofreading 1)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "timer0", "plugin": "lib-nrf", "model": "timer_exact", "base": "0x40008000", "size": "0x1000", "irq": 8 },
        \\    { "name": "timer1", "plugin": "lib-nrf", "model": "timer_exact", "base": "0x40009000", "size": "0x1000", "irq": 9 } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    // 2^32 counts of 2^7 / 16 MHz: 512 ticks a count at 64 MHz.
    try ts.store(0x4000_8508, 3);
    try ts.store(0x4000_8510, 7);
    try ts.store(0x4000_8000, 1);
    try testing.expectEqual(@as(u64, 1 << 41), ts.sys.nextDeadline().?);
    ts.clock = (1 << 41) - 1;
    try ts.store(0x4000_8040, 1);
    try testing.expectEqual(0xffff_ffff, try ts.load(0x4000_8540));
    ts.clock = 1 << 41;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_8144)); // CC[1] is 0
    // PRESCALER 0, never cleared, 9000 s on: 144e9 counts, modulo 2^32.
    try ts.store(0x4000_8004, 1);
    try ts.store(0x4000_9508, 3);
    try ts.store(0x4000_9510, 0);
    try ts.store(0x4000_9540, 5);
    try ts.store(0x4000_9000, 1);
    const start = ts.clock;
    ts.clock = start + 9000 * 64_000_000;
    ts.sys.serviceTimers(ts.clock);
    try ts.store(0x4000_9044, 1);
    try testing.expectEqual(@as(u64, 144_000_000_000 % (1 << 32)), try ts.load(0x4000_9544));
    try testing.expect(ts.sys.nextDeadline().? > ts.clock);
    try testing.expect(ts.sys.nextDeadline().? <= ts.clock + (1 << 34));
}

test "nrf rtc_exact: one LFCLK grid whatever START and CLEAR do (M33 FT-12 proofreading 11b)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "rtc0", "plugin": "lib-nrf", "model": "rtc_exact", "base": "0x4000b000", "size": "0x1000", "irq": 11 } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    // Started 1000 ticks into the grid's tick 2 (3906.25 to 5859.375):
    // the counter is 1 at tick 3 (5860), not 1953 ticks after START.
    try ts.store(0x4000_b540, 1);
    try ts.store(0x4000_b304, 1 << 16);
    ts.clock = 4907;
    try ts.store(0x4000_b000, 1);
    try testing.expectEqual(5860, ts.sys.nextDeadline().?);
    ts.clock = 5860;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_b504));
    // Cleared at 7000 (in tick 3, which began at 5860): 1 again at tick 4 (7813).
    try ts.store(0x4000_b140, 0);
    ts.clock = 7000;
    try ts.store(0x4000_b008, 1);
    try testing.expectEqual(0, try ts.load(0x4000_b504));
    try testing.expectEqual(7813, ts.sys.nextDeadline().?);
    // Hours on: no overflow (2^47 ticks is 25 days at 64 MHz).
    ts.clock = 1 << 47;
    ts.sys.serviceTimers(ts.clock);
    try testing.expect(ts.sys.nextDeadline().? > ts.clock);
}

test "nrf rng: a byte, and VALRDY, every period while started; the bytes as before (M33 FT-12 proofreading 9)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "rng", "plugin": "lib-nrf", "model": "rng", "base": "0x4000d000", "size": "0x1000", "irq": 13 } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    try ts.store(0x4000_d304, 1);
    try ts.store(0x4000_d000, 1); // START at 0: not ready at once
    try testing.expectEqual(0, try ts.load(0x4000_d100));
    try testing.expectEqual(488, ts.sys.nextDeadline().?);
    ts.clock = 488;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_d100));
    // An interrupt handler's order: read VALUE, clear the event. The next
    // byte comes by itself, on the generator's own period.
    const b0 = try ts.load(0x4000_d508);
    try testing.expectEqual(1, try ts.load(0x4000_d100));
    ts.clock = 600;
    try ts.store(0x4000_d100, 0);
    try testing.expectEqual(0, try ts.load(0x4000_d100));
    try testing.expectEqual(976, ts.sys.nextDeadline().?);
    ts.clock = 976;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_d100));
    const b1 = try ts.load(0x4000_d508);
    // The sequence a seed gives is what it was (xorshift32 from 0x2545f491).
    var x: u32 = 0x2545f491;
    var want: [2]u64 = undefined;
    for (&want) |*w| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        w.* = x & 0xff;
    }
    try testing.expectEqual(want[0], b0);
    try testing.expectEqual(want[1], b1);
    // Left set, it costs no timer; polled, it is seen without one; STOP ends it.
    try testing.expect(ts.sys.nextDeadline() == null);
    try ts.store(0x4000_d100, 0);
    ts.clock = 5000;
    try testing.expectEqual(1, try ts.load(0x4000_d100));
    try ts.store(0x4000_d004, 1);
    try ts.store(0x4000_d100, 0);
    ts.clock = 9000;
    try testing.expectEqual(0, try ts.load(0x4000_d100));
    // SHORTS VALRDY_STOP: one byte.
    try ts.store(0x4000_d200, 1);
    try ts.store(0x4000_d000, 1);
    ts.clock = 9488;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_d100));
    try ts.store(0x4000_d100, 0);
    ts.clock = 20000;
    try testing.expectEqual(0, try ts.load(0x4000_d100));
}

test "nrf radio: hardware TIFS is from the last bit on air to the first, after a reception too (M33 FT-12 proofreading 2)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[1];
    var body = [_]u8{ 0x42, 3, 'a', 'b', 'c', 0, 0, 0 };
    body[5..8].* = RadioBench.crc24(body[0..5]);
    RadioBench.whiten(37, &body);
    const frame = [_]u8{ 0x62, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ body;
    try ts.sys.space.writeBytes(0x2000_0200, &.{ 0x42, 3, 'a', 'b', 'c' });
    try ts.store(r + 0x544, 150); // TIFS
    try ts.store(r + 0x650, 0x200); // MODECNF0: the default ramp-up
    try ts.store(r + 0x200, 1 | 2 | 4); // READY_START, END_DISABLE, DISABLED_TXEN
    // TIFS in use: RXEN to READY 140.3 us (8979 ticks), not the bare 129.7.
    try ts.store(r + 0x004, 1);
    b.at(8978);
    try testing.expectEqual(1, try ts.load(r + 0x550)); // RXRU
    b.at(8979);
    try testing.expectEqual(3, try ts.load(r + 0x550)); // RX
    // ADDRESS on air at 20000: the last bit 8 bytes later, the answer's
    // first bit 150 us (9600 ticks) after that.
    try b.arrive(1, 20000, &frame);
    b.at(20000 + 8 * 512 + 9600 + 64);
    try testing.expectEqual(@as(usize, 1), b.n[1]);
    try testing.expectEqual(@as(u64, 20000 + 8 * 512 + 9600), std.mem.readInt(u64, b.sent[1][0][4..12], .little));
    // The other radio, no TIFS shortcuts: TXEN to the first bit 130.3 us
    // by the default ramp-up (READY 8300 ticks on, the chain 38 more).
    const r0 = RadioBench.radio[0];
    try ts.sys.space.writeBytes(0x2000_0100, &.{ 0x42, 0 });
    try ts.store(r0 + 0x650, 0x200);
    try ts.store(r0 + 0x200, 1);
    const t0 = ts.clock;
    try ts.store(r0 + 0x000, 1);
    b.at(t0 + 9000);
    try testing.expectEqual(@as(usize, 1), b.n[0]);
    try testing.expectEqual(t0 + 8300 + 38, std.mem.readInt(u64, b.sent[0][0][4..12], .little));
}

test "nrf radio: with the fast ramp-up a DISABLED_TXEN shortcut does not wait for TIFS (M33 FT-12 proofreading 2)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[1];
    var body = [_]u8{ 0x42, 3, 'a', 'b', 'c', 0, 0, 0 };
    body[5..8].* = RadioBench.crc24(body[0..5]);
    RadioBench.whiten(37, &body);
    const frame = [_]u8{ 0x62, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ body;
    try ts.sys.space.writeBytes(0x2000_0200, &.{ 0x42, 3, 'a', 'b', 'c' });
    try ts.store(r + 0x544, 150);
    try ts.store(r + 0x200, 1 | 2 | 4);
    try ts.store(r + 0x004, 1);
    b.at(2579);
    // END 601 ticks after the last bit on air, DISABLED with it, the first
    // bit a fast ramp-up (40.9 us: 2579 ticks and the chain's 38) later.
    try b.arrive(1, 10000, &frame);
    b.at(10000 + 8 * 512 + 9600);
    try testing.expectEqual(@as(usize, 1), b.n[1]);
    try testing.expectEqual(@as(u64, 10000 + 8 * 512 + 601 + 2579 + 38), std.mem.readInt(u64, b.sent[1][0][4..12], .little));
}

test "nrf radio: a reception's bytes in RAM as they come, at the pointer START read; PAYLOAD, DEVMATCH and RXCRC; the registers (M33 FT-12 proofreading 3, 4)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[1];
    var body = [_]u8{ 0x42, 6, 1, 2, 3, 4, 5, 6, 0, 0, 0 };
    body[8..11].* = RadioBench.crc24(body[0..8]);
    const crc = body[8..11].*;
    RadioBench.whiten(37, &body);
    const frame = [_]u8{ 0x62, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ body;
    try ts.sys.space.writeBytes(0x2000_0200, &(.{0xee} ** 8));
    try ts.sys.space.writeBytes(0x2000_0300, &(.{0xee} ** 8));
    try ts.store(r + 0x600, 0x04030201); // DAB[0]
    try ts.store(r + 0x620, 0x0605); // DAP[0]
    try ts.store(r + 0x640, 0x101); // DACNF: ENA0, TXADD0
    try ts.store(r + 0x560, 16); // BCC: after S0 and LENGTH
    try ts.store(r + 0x200, 1 | 0x40); // READY_START, ADDRESS_BCSTART
    try ts.store(r + 0x004, 1);
    b.at(2579);
    // After START the pointer is the packet's whatever is written to it.
    try ts.store(r + 0x504, 0x2000_0300);
    const a = 10000 + 601; // ADDRESS here
    try b.arrive(1, 10000, &frame);
    var ram: [8]u8 = undefined;
    b.at(a + 16 * 64 - 1);
    try testing.expectEqual(0, try ts.load(r + 0x128));
    b.at(a + 16 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x128)); // BCMATCH
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &.{ 0x42, 6, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee }, &ram);
    // The device address: when its 48 bits are in.
    b.at(a + 64 * 64 - 1);
    try testing.expectEqual(0, try ts.load(r + 0x114));
    b.at(a + 64 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x114));
    try testing.expectEqual(0, try ts.load(r + 0x410)); // DAI
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &.{ 0x42, 6, 1, 2, 3, 4, 5, 6 }, &ram);
    // PAYLOAD at the payload's end (here the address's too), END three
    // CRC bytes later.
    try testing.expectEqual(1, try ts.load(r + 0x108));
    try testing.expectEqual(0, try ts.load(r + 0x10c));
    b.at(a + 64 * 64 + 24 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try testing.expectEqual(1, try ts.load(r + 0x130)); // CRCOK
    try ts.sys.space.readBytes(0x2000_0300, &ram);
    try testing.expectEqualSlices(u8, &(.{0xee} ** 8), &ram);
    // RXCRC is the CRC received, also when it is wrong.
    const rx: u64 = (@as(u64, @bitReverse(crc[0])) << 16) | (@as(u64, @bitReverse(crc[1])) << 8) | @bitReverse(crc[2]);
    try testing.expectEqual(rx, try ts.load(r + 0x40c));
    var bad = frame;
    bad[bad.len - 1] ^= 0x80; // the CRC's last bit on air: its bit 0
    try ts.store(r + 0x008, 1);
    try b.arrive(1, 30000, &bad);
    b.at(30000 + 601 + 88 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x134));
    try testing.expectEqual(rx ^ 1, try ts.load(r + 0x40c));
    // An event register written 1 is set; FREQUENCY resets to 2.
    try ts.store(r + 0x10c, 0);
    try ts.store(r + 0x10c, 1);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try ts.store(r + 0x508, 40);
    try ts.store(r + 0xffc, 0);
    try ts.store(r + 0xffc, 1);
    try testing.expectEqual(2, try ts.load(r + 0x508));
}

test "nrf radio: two frames that overlap on the frequency corrupt each other, whichever the receiver would have taken (M33 FT-12 proofreading 5)" {
    var body = [_]u8{ 0x42, 3, 'a', 'b', 'c', 0, 0, 0 };
    body[5..8].* = RadioBench.crc24(body[0..5]);
    RadioBench.whiten(37, &body);
    const mine = [_]u8{ 0x62, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ body;
    var other = mine;
    other[15] = 0x8f; // another address
    var away = other;
    away[0] = 0x7a; // 2426 MHz
    for (0..3) |order| {
        var b: RadioBench = undefined;
        try b.init();
        defer b.ts.deinit();
        const ts = b.ts;
        const r = RadioBench.radio[1];
        try ts.store(r + 0x200, 1);
        try ts.store(r + 0x004, 1);
        b.at(2579);
        // Addresses on air 2000 ticks apart; a frame lasts 8 bytes more.
        switch (order) {
            0 => { // the stranger first
                try b.arrive(1, 10000, &other);
                try b.arrive(1, 12000, &mine);
            },
            1 => { // the stranger second
                try b.arrive(1, 10000, &mine);
                try b.arrive(1, 12000, &other);
            },
            else => { // the stranger on another frequency: not heard
                try b.arrive(1, 10000, &away);
                try b.arrive(1, 12000, &mine);
            },
        }
        b.at(30000);
        try testing.expectEqual(1, try ts.load(r + 0x10c));
        try testing.expectEqual(@as(u64, if (order == 2) 1 else 0), try ts.load(r + 0x400));
        try testing.expectEqual(@as(u64, if (order == 2) 0 else 1), try ts.load(r + 0x134));
    }
}

test "nrf radio: an Enhanced ShockBurst packet between two radios -- 6 + 3 header bits, big endian, CRC-16; an unmodelled mode is an error (M33 FT-12 proofreading 10)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    for (RadioBench.radio) |r| {
        try ts.store(r + 0x510, 0); // Nrf_1Mbit
        try ts.store(r + 0x514, 0x0003_0006); // LFLEN 6, S1LEN 3, no S0, an 8-bit preamble
        try ts.store(r + 0x518, (1 << 24) | (4 << 16) | 32); // big endian, BALEN 4, MAXLEN 32
        try ts.store(r + 0x51c, 0xe7e7_e7e7);
        try ts.store(r + 0x524, 0xc2);
        try ts.store(r + 0x534, 2); // two CRC bytes, over the address too
        try ts.store(r + 0x538, 0x11021);
        try ts.store(r + 0x53c, 0xffff);
        try ts.store(r + 0x508, 76);
    }
    const payload = [_]u8{ 0x81, 0x02, 0x03, 0x04, 0xf5 };
    try ts.sys.space.writeBytes(0x2000_0100, &([_]u8{ 5, 3 } ++ payload));
    try ts.store(RadioBench.radio[0] + 0x200, 1);
    try ts.store(RadioBench.radio[1] + 0x200, 1);
    try ts.store(RadioBench.radio[1] + 0x004, 1);
    try ts.store(RadioBench.radio[0] + 0x000, 1);
    b.at(3000);
    try testing.expectEqual(@as(usize, 1), b.n[0]);
    const f = b.sent[0][0][0..b.len[0][0]];
    try testing.expectEqual(@as(u16, 2476), std.mem.readInt(u16, f[0..2], .little));
    try testing.expectEqual(@as(u8, 2), f[2]); // the link's mode: Nrf 1 Mb/s
    try testing.expectEqual(@as(u8, (1 << 4) | (5 << 1)), f[3]); // one preamble byte, five address bytes, not whitened
    // The bits on air, worked here: the address (bytes as they are, least
    // significant bit first), then LENGTH, S1 and the payload most
    // significant bit first, then CRC-16/CCITT over all of it.
    var bits: [128]u1 = undefined;
    var n: usize = 0;
    for ([_]u8{ 0xe7, 0xe7, 0xe7, 0xe7, 0xc2 }) |x| for (0..8) |k| {
        bits[n] = @truncate(x >> @intCast(k));
        n += 1;
    };
    for ([_]u1{ 0, 0, 0, 1, 0, 1, 0, 1, 1 }) |x| { // 000101 011
        bits[n] = x;
        n += 1;
    }
    for (payload) |x| for (0..8) |k| {
        bits[n] = @truncate(x >> @intCast(7 - k));
        n += 1;
    };
    var crc: u16 = 0xffff;
    for (bits[0..n]) |x| {
        const top: u1 = @truncate(crc >> 15);
        crc <<= 1;
        if (top != x) crc ^= 0x1021;
    }
    for (0..16) |k| {
        bits[n] = @truncate(crc >> @intCast(15 - k));
        n += 1;
    }
    var want = [_]u8{0} ** 14; // 105 bits
    for (bits[0..n], 0..) |x, i| want[i / 8] |= @as(u8, x) << @intCast(i % 8);
    try testing.expectEqual(@as(usize, 105), n);
    try testing.expectEqualSlices(u8, &want, f[12..]);
    // To the other radio, its ADDRESS when the frame's is on air.
    const start = std.mem.readInt(u64, f[4..12], .little);
    try b.arrive(1, start + 6 * 512, f);
    b.at(start + 6 * 512 + 601 + 65 * 64 - 1);
    try testing.expectEqual(0, try ts.load(RadioBench.radio[1] + 0x10c));
    b.at(start + 6 * 512 + 601 + 65 * 64);
    try testing.expectEqual(1, try ts.load(RadioBench.radio[1] + 0x10c));
    try testing.expectEqual(1, try ts.load(RadioBench.radio[1] + 0x400));
    var ram: [7]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &([_]u8{ 5, 3 } ++ payload), &ram);
    // A mode with no model: TXEN is an error that names it, not a radio
    // that never ends.
    try ts.store(RadioBench.radio[0] + 0x010, 1);
    b.at(start + 20000);
    try ts.store(RadioBench.radio[0] + 0x510, 5); // Ble_LR125Kbit
    try testing.expectError(error.PluginError, ts.store(RadioBench.radio[0] + 0x000, 1));
}

test "nrf radio: frames are remembered with their frequency -- a receiver that retunes sees the collisions of the frequency it is on, and FREQUENCY is START's (M33 FT-12 proofreading 2.2)" {
    var body = [_]u8{ 0x42, 3, 'a', 'b', 'c', 0, 0, 0 };
    body[5..8].* = RadioBench.crc24(body[0..5]);
    RadioBench.whiten(37, &body);
    // Three radios: this receiver and two that send, one frame each, a
    // frame the receiver takes (its address) and a stranger's.
    const mine = [_]u8{ 0x62, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ body;
    var other = mine;
    other[15] = 0x8f;
    var mine26 = mine;
    mine26[0] = 0x7a; // 2426 MHz
    for (0..3) |case| {
        var b: RadioBench = undefined;
        try b.init();
        defer b.ts.deinit();
        const ts = b.ts;
        const r = RadioBench.radio[1];
        try ts.store(r + 0x200, 1);
        if (case == 1) try ts.store(r + 0x508, 26);
        try ts.store(r + 0x004, 1);
        b.at(2579);
        switch (case) {
            0 => {
                // On 2402 while the stranger's frame begins there (its
                // address at 10000, its end at 14096); then to 2426, where
                // a frame for it overlaps the stranger's in time only.
                try b.arrive(1, 10000, &other);
                b.at(10700);
                try ts.store(r + 0x00c, 1); // STOP
                try ts.store(r + 0x508, 26);
                try ts.store(r + 0x008, 1); // START
                try b.arrive(1, 14000, &mine26);
            },
            1 => {
                // On 2426 while the stranger's frame begins on 2402; then
                // to 2402, where its own frame runs into the stranger's.
                try b.arrive(1, 10000, &other);
                b.at(10700);
                try ts.store(r + 0x00c, 1);
                try ts.store(r + 0x508, 2);
                try ts.store(r + 0x008, 1);
                try b.arrive(1, 14000, &mine);
            },
            else => {
                // Receiving on 2402; FREQUENCY written in the middle of
                // the packet is the next START's: the stranger's frame on
                // 2402 still corrupts this one.
                try b.arrive(1, 10000, &mine);
                b.at(10700);
                try testing.expectEqual(1, try ts.load(r + 0x104));
                try ts.store(r + 0x508, 26);
                try b.arrive(1, 12000, &other);
            },
        }
        b.at(30000);
        try testing.expectEqual(1, try ts.load(r + 0x10c));
        try testing.expectEqual(@as(u64, if (case == 0) 1 else 0), try ts.load(r + 0x400));
        try testing.expectEqual(@as(u64, if (case == 0) 0 else 1), try ts.load(r + 0x134));
    }
}

test "nrf: a model's error in a PPI chain or at an event's own time leaves the script as it was; an unmodelled MODE under a fuzz input is refused, not an error (M33 FT-12 proofreading 2.6)" {
    var b: RadioBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[0];
    // Channel 0: the RADIO's DISABLED to its TXEN. In an unmodelled mode
    // the enable is an error, every time -- the ninth as the first (the
    // chain's depth is given back).
    try ts.store(RadioBench.ppi + 0x510, r + 0x110);
    try ts.store(RadioBench.ppi + 0x514, r + 0x000);
    try ts.store(RadioBench.ppi + 0x504, 1);
    try ts.store(r + 0x510, 5);
    for (0..12) |_| try testing.expectError(error.PluginError, ts.store(r + 0x010, 1));
    try ts.store(r + 0x510, 3);
    try ts.store(r + 0x010, 1);
    try testing.expectEqual(9, try ts.load(r + 0x550)); // TXRU: the channel still runs
    try ts.store(RadioBench.ppi + 0x508, 1);
    b.at(5000);
    try ts.store(r + 0x010, 1);
    b.at(6000);
    try testing.expectEqual(0, try ts.load(r + 0x550));
    // The same from TIMER0's compare (channel 20), at the compare's own
    // time, 100 us: the access after it is at the clock's time, not the
    // failed event's.
    try ts.store(r + 0x510, 5);
    try ts.store(RadioBench.timer0 + 0x510, 4);
    try ts.store(RadioBench.timer0 + 0x508, 2);
    try ts.store(RadioBench.timer0 + 0x00c, 1);
    try ts.store(RadioBench.timer0 + 0x540, 100);
    try ts.store(RadioBench.ppi + 0x504, 1 << 20);
    try ts.store(RadioBench.timer0 + 0x000, 1); // START at 6000: the compare at 12400
    b.at(12450);
    try ts.store(RadioBench.ppi + 0x508, 1 << 20);
    try ts.store(RadioBench.timer0 + 0x004, 1);
    try ts.store(r + 0x510, 3);
    b.at(50000);
    try ts.store(r + 0x000, 1);
    try testing.expectEqual(9, try ts.load(r + 0x550));
    try testing.expectEqual(50000 + 2579, ts.sys.nextDeadline().?);
    try ts.store(r + 0x010, 1);
    b.at(60000);
    try testing.expectEqual(0, try ts.load(r + 0x550));
    // Under a fuzz input the mode may be the input's: TXEN and RXEN are
    // refused (the radio stays DISABLED; a guest waiting for READY runs
    // to its budget), and nothing is thrown that would end a campaign.
    ts.sys.space.input.setFuzz("x");
    try ts.store(r + 0x510, 5);
    try ts.store(r + 0x000, 1);
    try ts.store(r + 0x004, 1);
    try testing.expectEqual(0, try ts.load(r + 0x550));
    try testing.expect(ts.sys.nextDeadline() == null or ts.sys.nextDeadline().? > 60000 + 100000);
    try ts.store(r + 0x510, 3);
    try ts.store(r + 0x000, 1);
    try testing.expectEqual(9, try ts.load(r + 0x550));
}

test "nrf timer_exact: a machine clock slower than the timer's -- a compare the counter steps over still fires (M33 FT-12 proofreading 2.7)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "timer0", "plugin": "lib-nrf", "model": "timer_exact", "base": "0x40008000", "size": "0x1000", "irq": 8,
        \\      "args": { "hz": 8000000 } } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    // PRESCALER 0 at 8 MHz: two counts a tick, the counter 0, 2, 4, 6...
    // CC[0] 5 is passed at tick 3 (the counter 6); CC[1] 6 is met there.
    try ts.store(0x4000_8510, 0);
    try ts.store(0x4000_8540, 5);
    try ts.store(0x4000_8544, 6);
    try ts.store(0x4000_8548, 9);
    try ts.store(0x4000_8000, 1);
    try testing.expectEqual(3, ts.sys.nextDeadline().?);
    ts.clock = 3;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_8140));
    try testing.expectEqual(1, try ts.load(0x4000_8144));
    try testing.expectEqual(0, try ts.load(0x4000_8148));
    try testing.expectEqual(5, ts.sys.nextDeadline().?);
    ts.clock = 5;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_8148));
    // Once a turn of the counter each, not at every tick after: the next
    // is CC[3..5]'s 0 at 65536 counts, then CC[0] again at 65541.
    try ts.store(0x4000_8140, 0);
    try testing.expectEqual(32768, ts.sys.nextDeadline().?);
    ts.clock = 32768;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(0x4000_8140));
    try testing.expectEqual(1, try ts.load(0x4000_814c));
    try testing.expectEqual(32771, ts.sys.nextDeadline().?);
    ts.clock = 32771;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_8140));
}

/// PLAN.md M33 FT-12 stage 5: RadioBench's machine with EGU3 and both
/// radios as nrf_802154 sets them -- IEEE 802.15.4 on channel 26, the
/// fast ramp-up, the length with the FCS in it, the ITU-T CRC from the
/// PSDU's first byte -- hearing every frame at -40 dBm. At 64 MHz a
/// microsecond is 64 ticks, a bit 256, a byte 2048.
const Radio154 = struct {
    const egu = 0x4001_7000;
    const us = 64;
    const byte = 2048;
    /// From a frame's first bit to a receiver's ADDRESS: the preamble and
    /// the SFD, 160 us, and the receive chain's 22.
    const sync = (160 + 22) * us;
    /// The link gives a frame 24 us after its first bit.
    const notice = 24 * us;

    fn init(b: *RadioBench) !void {
        return initArgs(b, "{ \"rssi\": 40 }");
    }

    /// With the first radio's arguments as given.
    fn initArgs(b: *RadioBench, comptime args: []const u8) !void {
        b.* = .{ .ts = try TestSys.init(
            \\{ "arch": "armv7m", "cpu": "cortex-m4",
            \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
            \\  "peripherals": [
            \\    { "name": "radio", "plugin": "lib-nrf", "model": "radio", "base": "0x40001000", "size": "0x1000", "irq": 1, "net": {}, "args":
        ++ " " ++ args ++ " },\n" ++
            \\    { "name": "radio2", "plugin": "lib-nrf", "model": "radio", "base": "0x40041000", "size": "0x1000", "irq": 3, "net": {}, "args": { "rssi": 40 } },
            \\    { "name": "timer0", "plugin": "lib-nrf", "model": "timer_exact", "base": "0x40008000", "size": "0x1000", "irq": 8 },
            \\    { "name": "ppi", "plugin": "lib-nrf", "model": "ppi", "base": "0x4001f000", "size": "0x1000" },
            \\    { "name": "egu3", "plugin": "lib-nrf", "model": "egu", "base": "0x40017000", "size": "0x1000", "irq": 23 } ] }
        , &.{shippedPlugin("lib/nrf.lua")}) };
        for (0..2) |i| {
            b.sinks[i] = .{ .b = b, .i = i };
            b.ports[i] = b.ts.sys.net_ports.items[i].port;
            b.ports[i].linkTo(.{ .ctx = &b.sinks[i], .send = RadioBench.send });
            try config(b, i);
        }
    }

    fn config(b: *RadioBench, i: usize) !void {
        const r = RadioBench.radio[i];
        try b.ts.store(r + 0x510, 15); // MODE: Ieee802154_250Kbit
        try b.ts.store(r + 0x650, 0x201); // MODECNF0: fast ramp-up
        try b.ts.store(r + 0x508, 80); // 2480 MHz: channel 26
        try b.ts.store(r + 0x504, 0x2000_0100 + 0x100 * @as(u64, i)); // PACKETPTR
        try b.ts.store(r + 0x514, 0x0600_0008); // PCNF0: LFLEN 8, a 32-bit zero preamble, CRCINC
        try b.ts.store(r + 0x518, 127); // PCNF1: MAXLEN
        try b.ts.store(r + 0x534, 0x202); // CRCCNF: two bytes, from the PSDU
        try b.ts.store(r + 0x538, 0x11021);
        try b.ts.store(r + 0x53c, 0);
        try b.ts.store(r + 0x66c, 0x022d_2c00); // CCACTRL: energy, CCAEDTHRES 44: over -48 dBm on an nRF52840
    }

    /// The FCS, written apart from the model's: the ITU-T CRC-16 as
    /// bytes are sent, least significant bit first.
    fn fcs(psdu: []const u8) [2]u8 {
        var crc: u16 = 0;
        for (psdu) |x| {
            crc ^= x;
            for (0..8) |_| crc = if (crc & 1 != 0) (crc >> 1) ^ 0x8408 else crc >> 1;
        }
        return .{ @truncate(crc), @truncate(crc >> 8) };
    }

    /// A frame as the link carries it: 2480 MHz, mode 4, one address byte
    /// and four of preamble; the SFD, the PHR, `body` and its FCS.
    fn frame(buf: []u8, body: []const u8) []u8 {
        @memcpy(buf[0..12], &([_]u8{ 0xb0, 0x09, 4, 0x42 } ++ [_]u8{0} ** 8));
        buf[12] = 0xa7;
        buf[13] = @intCast(body.len + 2);
        @memcpy(buf[14..][0..body.len], body);
        buf[14 + body.len ..][0..2].* = fcs(body);
        return buf[0 .. 16 + body.len];
    }

    /// The ticks a frame of `body` and an FCS is on air.
    fn airTicks(body: []const u8) u64 {
        return (6 + body.len + 2) * byte;
    }

    /// `f`, whose first bit is on air at `a0`, to radio `i`.
    fn hear(b: *RadioBench, i: usize, a0: u64, f: []const u8) !void {
        try b.arrive(i, a0 + notice, f);
    }
};

test "nrf radio, IEEE 802.15.4: a frame from RAM -- the SFD, the PHR, the PSDU and the FCS of a known frame; FRAMESTART with ADDRESS at the SFD, PHYEND with END (M33 FT-12 stage 5)" {
    var b: RadioBench = undefined;
    try Radio154.init(&b);
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[0];
    // The reference's first acknowledgement (radio-bsim/echo154.d0.Tx.csv):
    // 02 00 f1, FCS be 53. The length counts the FCS.
    try testing.expectEqualSlices(u8, &.{ 0xbe, 0x53 }, &Radio154.fcs(&.{ 0x02, 0x00, 0xf1 }));
    try ts.sys.space.writeBytes(0x2000_0100, &.{ 5, 0x02, 0x00, 0xf1 });
    try ts.store(r + 0x200, (1 << 18) | (1 << 20)); // SHORTS: TXREADY_START, PHYEND_DISABLE
    try ts.store(r + 0x000, 1); // TXEN at 0
    // READY 40 us later, START with it; the first bit a microsecond on.
    b.at(40 * 64 - 1);
    try testing.expectEqual(9, try ts.load(r + 0x550)); // TXRU
    b.at(40 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x154)); // TXREADY
    try testing.expectEqual(11, try ts.load(r + 0x550)); // TX
    try testing.expectEqual(@as(usize, 1), b.n[0]);
    const f = b.sent[0][0][0..b.len[0][0]];
    try testing.expectEqual(@as(u16, 2480), std.mem.readInt(u16, f[0..2], .little));
    try testing.expectEqual(@as(u8, 4), f[2]); // the link's mode
    try testing.expectEqual(@as(u8, (4 << 4) | (1 << 1)), f[3]); // four preamble bytes, one of address, not whitened
    try testing.expectEqual(@as(u64, 41 * 64), std.mem.readInt(u64, f[4..12], .little));
    try testing.expectEqualSlices(u8, &.{ 0xa7, 5, 0x02, 0x00, 0xf1, 0xbe, 0x53 }, f[12..]);
    // ADDRESS and FRAMESTART 160 us after START; END and PHYEND at the
    // FCS's end, eleven bytes after START; DISABLED 21 us later.
    b.at(40 * 64 + 160 * 64 - 1);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    b.at(40 * 64 + 160 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x104));
    try testing.expectEqual(1, try ts.load(r + 0x138));
    b.at(40 * 64 + 11 * Radio154.byte - 1);
    try testing.expectEqual(0, try ts.load(r + 0x10c));
    b.at(40 * 64 + 11 * Radio154.byte);
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    try testing.expectEqual(1, try ts.load(r + 0x16c)); // PHYEND
    try testing.expectEqual(12, try ts.load(r + 0x550)); // TXDISABLE
    b.at(40 * 64 + 11 * Radio154.byte + 21 * 64);
    try testing.expectEqual(0, try ts.load(r + 0x550));
    try testing.expectEqual(1, try ts.load(r + 0x110));
    // The reset values the driver counts on.
    try testing.expectEqual(0xa7, try ts.load(r + 0x660)); // SFD
    try ts.store(r + 0xffc, 0);
    try ts.store(r + 0xffc, 1);
    try testing.expectEqual(0x052d_0000, try ts.load(r + 0x66c)); // CCACTRL
    // Nrf_250Kbit has no model still: TXEN is an error that names it.
    try ts.store(r + 0x510, 2);
    try testing.expectError(error.PluginError, ts.store(r + 0x000, 1));
}

test "nrf radio, IEEE 802.15.4: a reception -- SYNC, ADDRESS and FRAMESTART 22 us after the SFD, BCMATCH where BCC is and again where it is moved to, the PSDU and the LQI in RAM, CRCOK; in RX by 104 us into the preamble; a snapshot mid-frame (M33 FT-12 stage 5)" {
    var b: RadioBench = undefined;
    try Radio154.init(&b);
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[1];
    const body = [_]u8{ 0x41, 0xd8, 0xe9, 0xcd, 0xab, 0xff, 0xff, 0x01, 0x6c, 'h', 'e', 'y' };
    var fb: [64]u8 = undefined;
    const f = Radio154.frame(&fb, &body);
    // RXREADY_START, ADDRESS_BCSTART, ADDRESS_RSSISTART: the driver's.
    try ts.store(r + 0x200, (1 << 19) | (1 << 6) | (1 << 4));
    try ts.store(r + 0x560, 24); // BCC: the PHR and the frame control field
    try ts.store(r + 0x004, 1); // RXEN at 0
    b.at(40 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x158)); // RXREADY
    try testing.expectEqual(3, try ts.load(r + 0x550)); // RX
    const a0: u64 = 20000;
    try Radio154.hear(&b, 1, a0, f);
    const addr = a0 + Radio154.sync;
    b.at(addr - 1);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    b.at(addr);
    try testing.expectEqual(1, try ts.load(r + 0x168)); // SYNC
    try testing.expectEqual(1, try ts.load(r + 0x104)); // ADDRESS
    try testing.expectEqual(1, try ts.load(r + 0x138)); // FRAMESTART
    try testing.expectEqual(40, try ts.load(r + 0x548)); // RSSISAMPLE: -40 dBm
    try testing.expectEqual(0, try ts.load(r + 0x128));
    // BCMATCH 24 bits of 4 us on: the PHR and two bytes are in RAM, no more.
    b.at(addr + 24 * 256 - 1);
    try testing.expectEqual(0, try ts.load(r + 0x128));
    b.at(addr + 24 * 256);
    try testing.expectEqual(1, try ts.load(r + 0x128));
    var ram: [14]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &.{ 14, 0x41, 0xd8, 0 }, ram[0..4]);
    // The handler moves BCC on (the driver's filter, to the addresses):
    // the counter runs on and matches there. One already passed: nothing.
    try ts.store(r + 0x128, 0);
    try ts.store(r + 0x560, 16);
    b.at(addr + 60 * 256);
    try testing.expectEqual(0, try ts.load(r + 0x128));
    try ts.store(r + 0x560, 72);
    b.at(addr + 72 * 256 - 1);
    try testing.expectEqual(0, try ts.load(r + 0x128));
    // (Saved here, mid-frame.)
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    for (0..2) |round| {
        b.at(addr + 72 * 256);
        try testing.expectEqual(1, try ts.load(r + 0x128));
        // PAYLOAD at the PSDU's last bit before the FCS, CRCOK and END
        // two bytes on; the LQI after the PSDU in RAM: -40 dBm + 92 (the
        // nRF52840's ED_RSSIOFFS).
        b.at(addr + (1 + body.len) * Radio154.byte);
        try testing.expectEqual(1, try ts.load(r + 0x108));
        try testing.expectEqual(0, try ts.load(r + 0x10c));
        b.at(addr + (1 + body.len + 2) * Radio154.byte);
        try testing.expectEqual(1, try ts.load(r + 0x130)); // CRCOK
        try testing.expectEqual(1, try ts.load(r + 0x10c)); // END
        try testing.expectEqual(1, try ts.load(r + 0x16c)); // PHYEND
        try testing.expectEqual(1, try ts.load(r + 0x400)); // CRCSTATUS
        try testing.expectEqual(2, try ts.load(r + 0x550)); // RXIDLE
        try ts.sys.space.readBytes(0x2000_0200, &ram);
        try testing.expectEqualSlices(u8, &([_]u8{14} ++ body ++ [_]u8{52}), &ram);
        if (round == 0) {
            // (The PHR and the first two bytes were in RAM before the save.)
            try ts.sys.space.writeBytes(0x2000_0203, &([_]u8{0} ** 11));
            try ts.sys.restoreDevices(&snap);
            try testing.expectEqual(0, try ts.load(r + 0x128));
            try testing.expectEqual(3, try ts.load(r + 0x550));
        }
    }
    // A receiver in RX from 104 us into the preamble takes the frame; a
    // tick later it does not (the modem needs the last three symbols).
    for ([_]u64{ 104 * 64, 104 * 64 + 1 }, 0..) |late, k| {
        const s: u64 = 200_000 + 100_000 * @as(u64, k);
        try ts.store(r + 0x104, 0);
        try ts.store(r + 0x00c, 1); // STOP: RXIDLE
        try Radio154.hear(&b, 1, s - late, f);
        b.at(s - late + Radio154.notice);
        b.at(s);
        try ts.store(r + 0x008, 1); // START at s
        b.at(s - late + Radio154.sync);
        try testing.expectEqual(@as(u64, if (k == 0) 1 else 0), try ts.load(r + 0x104));
        b.at(s + 80_000);
    }
    // Another SFD than the register's: not this radio's frame.
    try ts.store(r + 0x104, 0);
    try ts.store(r + 0x00c, 1);
    try ts.store(r + 0x660, 0xa8);
    try ts.store(r + 0x008, 1);
    try Radio154.hear(&b, 1, 500_000, f);
    b.at(500_000 + Radio154.sync);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    // A bit wrong on air: CRCERROR.
    b.at(600_000);
    try ts.store(r + 0x660, 0xa7);
    try ts.store(r + 0x00c, 1);
    try ts.store(r + 0x008, 1);
    var bad: [64]u8 = undefined;
    @memcpy(bad[0..f.len], f);
    bad[20] ^= 4;
    try Radio154.hear(&b, 1, 700_000, bad[0..f.len]);
    b.at(700_000 + Radio154.sync + (1 + body.len + 2) * Radio154.byte);
    try testing.expectEqual(1, try ts.load(r + 0x134));
    try testing.expectEqual(0, try ts.load(r + 0x400));
}

test "nrf radio, IEEE 802.15.4: the acknowledgement as nrf_802154 times it -- DISABLED to EGU to TIMER0 by PPI, COMPARE to TXEN -- has its first bit 192 us after the frame's last; the ramp-up channel disables itself by its fork (M33 FT-12 stage 5)" {
    var b: RadioBench = undefined;
    try Radio154.init(&b);
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[1];
    const t0 = RadioBench.timer0;
    const ppi = RadioBench.ppi;
    // TIMER0 at 1 MHz, 32 bits, stopping at CC[0] = 1.
    try ts.store(t0 + 0x510, 4);
    try ts.store(t0 + 0x508, 3);
    try ts.store(t0 + 0x540, 1);
    try ts.store(t0 + 0x200, 1 << 8); // COMPARE0_STOP
    // Channel 6: DISABLED to the EGU's TRIGGER[15]; 7: TRIGGERED[15] to
    // RXEN, its fork the group's DIS, the group itself; 8: TRIGGERED[15]
    // to TIMER0's START.
    try ts.store(ppi + 0x510 + 8 * 6, r + 0x110);
    try ts.store(ppi + 0x514 + 8 * 6, Radio154.egu + 0x03c);
    try ts.store(ppi + 0x510 + 8 * 7, Radio154.egu + 0x13c);
    try ts.store(ppi + 0x514 + 8 * 7, r + 0x004);
    try ts.store(ppi + 0x910 + 4 * 7, ppi + 0x004);
    try ts.store(ppi + 0x510 + 8 * 8, Radio154.egu + 0x13c);
    try ts.store(ppi + 0x514 + 8 * 8, t0 + 0x000);
    try ts.store(ppi + 0x800, 1 << 7);
    try ts.store(ppi + 0x504, (1 << 6) | (1 << 7) | (1 << 8));
    try ts.store(r + 0x200, (1 << 19) | (1 << 6) | (1 << 4) | (1 << 1)); // ... and END_DISABLE
    try ts.store(r + 0x560, 24);
    // The driver's trigger: DISABLE in DISABLED. The radio ramps up for
    // RX, the timer runs to 1 and stops, channel 7 is off.
    b.at(1000);
    try ts.store(r + 0x010, 1);
    try testing.expectEqual(1, try ts.load(Radio154.egu + 0x13c));
    try testing.expectEqual(1, try ts.load(r + 0x550)); // RXRU
    try testing.expectEqual((1 << 6) | (1 << 8), try ts.load(ppi + 0x500));
    b.at(1000 + 40 * 64);
    try testing.expectEqual(3, try ts.load(r + 0x550));
    try ts.store(t0 + 0x040, 1); // CAPTURE[0]
    try testing.expectEqual(1, try ts.load(t0 + 0x540));
    try ts.store(t0 + 0x540, 1);
    // A frame that asks for an acknowledgement (sequence number 0xf1).
    const body = [_]u8{ 0x61, 0xdc, 0xf1, 0xcd, 0xab, 1, 2, 3, 4, 5, 6, 7, 8 };
    var fb: [64]u8 = undefined;
    const f = Radio154.frame(&fb, &body);
    const a0: u64 = 20000;
    try Radio154.hear(&b, 1, a0, f);
    const air_end = a0 + Radio154.airTicks(&body);
    // END 22 us after the air's; END_DISABLE, and no ramp-up after it.
    b.at(air_end + 22 * 64);
    try testing.expectEqual(1, try ts.load(r + 0x130));
    try testing.expectEqual(0, try ts.load(r + 0x550));
    // The handler: the acknowledgement, CC[1] = 1 + 192 - 40 - 23 to
    // TXEN (channel 9), TXREADY_START and PHYEND_DISABLE.
    b.at(air_end + 22 * 64 + 700);
    try ts.sys.space.writeBytes(0x2000_0300, &.{ 5, 0x02, 0x00, 0xf1 });
    try ts.store(r + 0x504, 0x2000_0300);
    try ts.store(r + 0x200, (1 << 18) | (1 << 20));
    try ts.store(t0 + 0x544, 1 + 192 - 40 - 23);
    try ts.store(ppi + 0x510 + 8 * 9, t0 + 0x144);
    try ts.store(ppi + 0x514 + 8 * 9, r + 0x000);
    try ts.store(ppi + 0x504, 1 << 9);
    b.at(air_end + 192 * 64 + 100);
    try testing.expectEqual(@as(usize, 1), b.n[1]);
    const ack = b.sent[1][0][0..b.len[1][0]];
    try testing.expectEqual(air_end + 192 * 64, std.mem.readInt(u64, ack[4..12], .little));
    try testing.expectEqualSlices(u8, &.{ 0xa7, 5, 0x02, 0x00, 0xf1, 0xbe, 0x53 }, ack[12..]);
    // SHUTDOWN stops the timer and loses its count: the next START is from 0.
    try ts.store(t0 + 0x010, 1);
    try ts.store(t0 + 0x040, 1);
    try testing.expectEqual(0, try ts.load(t0 + 0x540));
}

test "nrf radio, IEEE 802.15.4: CCA is 128 us of four samples against the frames on air -- idle, busy, the threshold, a carrier, stopped; ED and EDSAMPLE; the shortcuts from RXREADY to a transmission 41 us after CCAIDLE (M33 FT-12 stage 5)" {
    var b: RadioBench = undefined;
    try Radio154.init(&b);
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[0];
    const cca = 128 * 64;
    const body = [_]u8{ 0x41, 0xd8, 1, 2, 3 };
    var fb: [64]u8 = undefined;
    const f = Radio154.frame(&fb, &body);
    const air = Radio154.airTicks(&body);
    // A BLE frame on the same 2480 MHz, as the link gives it (at its
    // ADDRESS, 40 us after its first bit): 4 address bytes and 16 more.
    const ble = [_]u8{ 0xb0, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ [_]u8{0x55} ** 16;
    try ts.store(r + 0x004, 1); // RXEN: RXIDLE at 40 us, no START
    b.at(40 * 64);
    try testing.expectEqual(2, try ts.load(r + 0x550));
    const clear = struct {
        fn events(sys: *TestSys, base: u64) !void {
            for ([_]u64{ 0x13c, 0x140, 0x144, 0x148, 0x14c }) |e| try sys.store(base + e, 0);
        }
    }.events;
    // Nothing on air: CCAIDLE after 128 us, not a tick before.
    var t: u64 = 10_000;
    b.at(t);
    try ts.store(r + 0x02c, 1);
    b.at(t + cca - 1);
    try testing.expectEqual(0, try ts.load(r + 0x144));
    b.at(t + cca);
    try testing.expectEqual(1, try ts.load(r + 0x144));
    try testing.expectEqual(0, try ts.load(r + 0x148));
    try testing.expectEqual(2, try ts.load(r + 0x550));
    // A frame whose first bit is at the last sample, 96 us in, and which
    // the link gives 24 us later, before the end: CCABUSY. One that
    // begins a tick after that sample: idle.
    for ([_]u64{ 96 * 64, 96 * 64 + 1 }, 0..) |into, k| {
        try clear(ts, r);
        t = 100_000 + 100_000 * @as(u64, k);
        b.at(t);
        try ts.store(r + 0x02c, 1);
        try Radio154.hear(&b, 0, t + into, f);
        b.at(t + cca);
        try testing.expectEqual(@as(u64, if (k == 0) 1 else 0), try ts.load(r + 0x148));
        try testing.expectEqual(@as(u64, if (k == 0) 0 else 1), try ts.load(r + 0x144));
        b.at(t + into + air);
    }
    // A frame under way when the CCA starts is found; with the threshold
    // above its level (CCAEDTHRES 60: -32 dBm) it is not; nor on another
    // frequency.
    for (0..3) |k| {
        try clear(ts, r);
        t = 400_000 + 100_000 * @as(u64, k);
        try Radio154.hear(&b, 0, t - 3000, f);
        b.at(t);
        if (k == 1) try ts.store(r + 0x66c, 60 << 8);
        if (k == 2) try ts.store(r + 0x508, 75);
        try ts.store(r + 0x02c, 1);
        b.at(t + cca);
        try testing.expectEqual(@as(u64, if (k == 0) 1 else 0), try ts.load(r + 0x148));
        try testing.expectEqual(@as(u64, if (k == 0) 0 else 1), try ts.load(r + 0x144));
        try ts.store(r + 0x66c, 0x022d_2c00);
        try ts.store(r + 0x508, 80);
        b.at(t + air);
    }
    // A BLE frame on the frequency is energy -- busy in the energy mode --
    // and no carrier: idle in CarrierMode. An 802.15.4 frame is one, and
    // CarrierMode ends the CCA where it finds it: at the sample, or when
    // the link gives the frame if that is later (24 us after its first bit).
    try clear(ts, r);
    t = 800_000;
    try b.arrive(0, t - 1000, &ble);
    b.at(t);
    try ts.store(r + 0x02c, 1);
    b.at(t + cca);
    try testing.expectEqual(1, try ts.load(r + 0x148));
    try clear(ts, r);
    t = 900_000;
    try ts.store(r + 0x66c, 0x022d_2c01); // CarrierMode
    try b.arrive(0, t - 1000, &ble);
    b.at(t);
    try ts.store(r + 0x02c, 1);
    b.at(t + cca);
    try testing.expectEqual(1, try ts.load(r + 0x144));
    try clear(ts, r);
    t = 1_000_000;
    b.at(t);
    try ts.store(r + 0x02c, 1);
    try Radio154.hear(&b, 0, t + 64 * 64, f); // at the third sample
    b.at(t + 64 * 64 + Radio154.notice - 1);
    try testing.expectEqual(0, try ts.load(r + 0x148));
    b.at(t + 64 * 64 + Radio154.notice);
    try testing.expectEqual(1, try ts.load(r + 0x148));
    b.at(t + air + 10_000);
    try ts.store(r + 0x66c, 0x022d_2c00);
    // CCASTOP while it runs: CCASTOPPED and no answer. STOP: neither.
    try clear(ts, r);
    t = 1_100_000;
    b.at(t);
    try ts.store(r + 0x02c, 1);
    b.at(t + 3000);
    try ts.store(r + 0x030, 1);
    try testing.expectEqual(1, try ts.load(r + 0x14c));
    try ts.store(r + 0x02c, 1);
    try ts.store(r + 0x00c, 1);
    b.at(t + 3 * cca);
    try testing.expectEqual(0, try ts.load(r + 0x144));
    try testing.expectEqual(0, try ts.load(r + 0x148));
    // ED over EDCNT + 1 rounds of 128 us: EDSAMPLE is the highest level
    // seen, in the hardware's unit (dBm + 92), and nothing on air is 0.
    // Saved in the middle, the end comes after a restore too.
    try clear(ts, r);
    t = 1_200_000;
    b.at(t);
    try ts.store(r + 0x664, 1);
    try ts.store(r + 0x024, 1); // EDSTART
    try Radio154.hear(&b, 0, t + cca + 2000, f);
    b.at(t + cca + 2000 + Radio154.notice);
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    for (0..2) |round| {
        b.at(t + 2 * cca - 1);
        try testing.expectEqual(0, try ts.load(r + 0x13c));
        b.at(t + 2 * cca);
        try testing.expectEqual(1, try ts.load(r + 0x13c)); // EDEND
        try testing.expectEqual(52, try ts.load(r + 0x668));
        if (round == 0) {
            try ts.sys.restoreDevices(&snap);
            try testing.expectEqual(0, try ts.load(r + 0x13c));
        }
    }
    try clear(ts, r);
    t = 1_300_000;
    b.at(t);
    try ts.store(r + 0x664, 0);
    try ts.store(r + 0x024, 1);
    b.at(t + cca);
    try testing.expectEqual(1, try ts.load(r + 0x13c));
    try testing.expectEqual(0, try ts.load(r + 0x668));
    try ts.store(r + 0x024, 1);
    b.at(t + cca + 1000);
    try ts.store(r + 0x028, 1); // EDSTOP
    try testing.expectEqual(1, try ts.load(r + 0x140)); // EDSTOPPED
    // The driver's CCA and transmit: RXREADY_CCASTART, CCAIDLE_TXEN,
    // CCABUSY_DISABLE, TXREADY_START, PHYEND_DISABLE. The first bit is
    // 41 us after CCAIDLE; with the channel busy the radio is disabled
    // and nothing is sent.
    try ts.sys.space.writeBytes(0x2000_0100, &.{ 5, 0x02, 0x00, 0xf1 });
    for (0..2) |k| {
        try clear(ts, r);
        t = 1_400_000 + 100_000 * @as(u64, k);
        b.at(t);
        try ts.store(r + 0x010, 1); // DISABLE
        b.at(t + 100);
        try ts.store(r + 0x200, (1 << 11) | (1 << 12) | (1 << 13) | (1 << 18) | (1 << 20));
        try ts.store(r + 0x004, 1);
        if (k == 1) try Radio154.hear(&b, 0, t + 3000, f);
        b.at(t + 100 + 40 * 64 + cca + 41 * 64 + 10);
        if (k == 0) {
            try testing.expectEqual(@as(usize, 1), b.n[0]);
            const sent = b.sent[0][0][0..b.len[0][0]];
            try testing.expectEqual(t + 100 + 40 * 64 + cca + 41 * 64, std.mem.readInt(u64, sent[4..12], .little));
        } else {
            try testing.expectEqual(@as(usize, 1), b.n[0]);
            try testing.expectEqual(1, try ts.load(r + 0x148));
            try testing.expectEqual(0, try ts.load(r + 0x550));
        }
        b.at(t + 60_000);
    }
    // What is on air stays there while the radio is powered off and on
    // (nrf_802154 does that when it enables its transceiver): the CCA
    // after finds it.
    try clear(ts, r);
    t = 1_700_000;
    try Radio154.hear(&b, 0, t - 2000, f);
    b.at(t - 1000);
    try ts.store(r + 0xffc, 0);
    try ts.store(r + 0xffc, 1);
    try Radio154.config(&b, 0);
    try ts.store(r + 0x200, (1 << 11) | (1 << 13));
    try ts.store(r + 0x004, 1);
    b.at(t - 1000 + 40 * 64 + cca);
    try testing.expectEqual(1, try ts.load(r + 0x148));
    // In a mode that is not 802.15.4 the measurement is not modelled:
    // the task is an error, not an answer made up.
    b.at(t + 100_000);
    try ts.store(r + 0x200, 0);
    try ts.store(r + 0x510, 3);
    try ts.store(r + 0x004, 1);
    b.at(t + 110_000);
    try testing.expectError(error.PluginError, ts.store(r + 0x02c, 1));
}

test "nrf radio, IEEE 802.15.4: frames that overlap on the frequency corrupt each other across modes -- a BLE frame on 2480 MHz, or another 802.15.4 frame from its preamble on (M33 FT-12 stage 5)" {
    const body = [_]u8{ 0x41, 0xd8, 0xe9, 0xcd, 0xab, 0xff, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    var fb: [64]u8 = undefined;
    const f = Radio154.frame(&fb, &body);
    const other_body = [_]u8{ 0x41, 0xd8, 0x11 };
    var ob: [64]u8 = undefined;
    const other = Radio154.frame(&ob, &other_body);
    const ble = [_]u8{ 0xb0, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ [_]u8{0x55} ** 16;
    var ble_away = ble;
    ble_away[0] = 0x62; // 2402 MHz
    const a0: u64 = 20_000;
    const end = a0 + Radio154.sync + (1 + body.len + 2) * Radio154.byte;
    for (0..5) |order| {
        var b: RadioBench = undefined;
        try Radio154.init(&b);
        defer b.ts.deinit();
        const ts = b.ts;
        const r = RadioBench.radio[1];
        try ts.store(r + 0x200, 1 << 19);
        try ts.store(r + 0x004, 1);
        b.at(40 * 64);
        switch (order) {
            0 => { // a BLE frame's address in the middle of the PSDU
                try Radio154.hear(&b, 1, a0, f);
                try b.arrive(1, a0 + 20_000, &ble);
            },
            1 => { // a BLE frame that ends in the preamble, before the SFD
                try b.arrive(1, a0 + 200, &ble);
                try Radio154.hear(&b, 1, a0, f);
            },
            2 => { // another 802.15.4 frame that begins in the preamble
                try Radio154.hear(&b, 1, a0, f);
                try Radio154.hear(&b, 1, a0 + 5000, other);
            },
            3 => { // a BLE frame on 2402 MHz: not heard here
                try Radio154.hear(&b, 1, a0, f);
                try b.arrive(1, a0 + 20_000, &ble_away);
            },
            else => { // one that ended before the frame began
                try b.arrive(1, a0 - 9000, &ble);
                try Radio154.hear(&b, 1, a0, f);
            },
        }
        b.at(end);
        try testing.expectEqual(1, try ts.load(r + 0x10c));
        try testing.expectEqual(@as(u64, if (order >= 3) 1 else 0), try ts.load(r + 0x400));
        try testing.expectEqual(@as(u64, if (order >= 3) 0 else 1), try ts.load(r + 0x134));
    }
}

test "nrf clock: with hfclk_delay HFCLKSTARTED comes that many instructions after HFCLKSTART, at once without (M33 FT-12 stage 5)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "clock", "plugin": "lib-nrf", "model": "clock", "base": "0x40000000", "size": "0x1000", "irq": 0, "args": { "hfclk_delay": 23040 } },
        \\    { "name": "clock2", "plugin": "lib-nrf", "model": "clock", "base": "0x40040000", "size": "0x1000", "irq": 2 } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    ts.clock = 1000;
    try ts.store(0x4000_0000, 1); // HFCLKSTART
    try ts.store(0x4004_0000, 1);
    try testing.expectEqual(1, try ts.load(0x4004_0100));
    try testing.expectEqual(0x10001, try ts.load(0x4004_040c));
    try testing.expectEqual(0, try ts.load(0x4000_0100));
    try testing.expectEqual(1, try ts.load(0x4000_0408)); // HFCLKRUN: triggered
    try testing.expectEqual(0, try ts.load(0x4000_040c)); // HFCLKSTAT: not running yet
    try testing.expectEqual(1000 + 23040, ts.sys.nextDeadline().?);
    ts.clock = 1000 + 23040;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_0100));
    try testing.expectEqual(0x10001, try ts.load(0x4000_040c));
    // Stopped before it started: no event.
    try ts.store(0x4000_0100, 0);
    try ts.store(0x4000_0004, 1); // HFCLKSTOP
    try ts.store(0x4000_0000, 1);
    try ts.store(0x4000_0004, 1);
    ts.clock = 100_000;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(0x4000_0100));
}

test "nrf radio, IEEE 802.15.4: CCAMODE CarrierAndEd, CarrierOrEd and EdModeTest1, ED on a BLE frame's energy, CCACTRL as CCASTART read it, the other chips' level offset; what is refused or ignored says so (M33 FT-12 stage 5, proofreading)" {
    var b: RadioBench = undefined;
    try Radio154.initArgs(&b, "{ \"rssi\": 40, \"ed_rssioffs\": 93 }");
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[0];
    const r2 = RadioBench.radio[1];
    const cca = 128 * 64;
    const body = [_]u8{ 0x41, 0xd8, 1, 2, 3 };
    var fb: [64]u8 = undefined;
    const f = Radio154.frame(&fb, &body);
    const air = Radio154.airTicks(&body);
    const ble = [_]u8{ 0xb0, 0x09, 0, 0 } ++ [_]u8{0} ** 8 ++ [_]u8{ 0xd6, 0xbe, 0x89, 0x8e } ++ [_]u8{0x55} ** 16;
    for ([_]u64{ r, r2 }) |x| {
        try ts.store(x + 0x004, 1);
    }
    b.at(40 * 64);
    // On the second radio (the nRF52840's offset, 92), each: CCAMODE, the
    // threshold, what is on air (0 a BLE frame, 1 an 802.15.4 one), busy.
    // -40 dBm is over CCAEDTHRES 44 (-48 dBm) and under 60 (-32 dBm).
    const cases = [_]struct { mode: u32, thres: u32, carrier: bool, busy: bool }{
        .{ .mode = 2, .thres = 44, .carrier = false, .busy = false }, // energy and no carrier
        .{ .mode = 2, .thres = 44, .carrier = true, .busy = true },
        .{ .mode = 2, .thres = 60, .carrier = true, .busy = false }, // a carrier under the threshold
        .{ .mode = 3, .thres = 44, .carrier = false, .busy = true }, // energy is enough
        .{ .mode = 3, .thres = 60, .carrier = true, .busy = true }, // so is a carrier
        .{ .mode = 3, .thres = 60, .carrier = false, .busy = false },
        .{ .mode = 4, .thres = 44, .carrier = false, .busy = true },
        .{ .mode = 4, .thres = 60, .carrier = true, .busy = false },
    };
    var t: u64 = 100_000;
    for (cases) |case| {
        for ([_]u64{ 0x144, 0x148 }) |e| try ts.store(r2 + e, 0);
        try ts.store(r2 + 0x66c, (case.thres << 8) | case.mode);
        if (case.carrier) try Radio154.hear(&b, 1, t - 3000, f) else try b.arrive(1, t - 1000, &ble);
        b.at(t);
        try ts.store(r2 + 0x02c, 1);
        // EdModeTest1 ends where it finds energy over the threshold: here
        // at its first sample.
        if (case.mode == 4 and case.busy) {
            b.at(t + 1);
            try testing.expectEqual(1, try ts.load(r2 + 0x148));
        }
        b.at(t + cca);
        try testing.expectEqual(@as(u64, @intFromBool(case.busy)), try ts.load(r2 + 0x148));
        try testing.expectEqual(@as(u64, @intFromBool(!case.busy)), try ts.load(r2 + 0x144));
        t += 100_000;
        b.at(t - 20_000);
    }
    // CCACTRL is read at CCASTART: the threshold raised while the
    // assessment runs changes the next one, not this.
    try ts.store(r2 + 0x148, 0);
    try ts.store(r2 + 0x66c, 44 << 8);
    try Radio154.hear(&b, 1, t - 3000, f);
    b.at(t);
    try ts.store(r2 + 0x02c, 1);
    b.at(t + 1000);
    try ts.store(r2 + 0x66c, 60 << 8);
    b.at(t + cca);
    try testing.expectEqual(1, try ts.load(r2 + 0x148));
    t += 100_000;
    b.at(t - 20_000);
    // CCAMODE is read again at the end (NHW_RADIO.c's
    // CCA_handle_end_response): begun as Ed over a BLE frame's energy,
    // which is busy, and made CarrierMode while it runs, it is idle.
    for ([_]u64{ 0x144, 0x148 }) |e| try ts.store(r2 + e, 0);
    try ts.store(r2 + 0x66c, 44 << 8);
    try b.arrive(1, t - 1000, &ble);
    b.at(t);
    try ts.store(r2 + 0x02c, 1);
    b.at(t + 1000);
    try ts.store(r2 + 0x66c, (44 << 8) | 1);
    b.at(t + cca);
    try testing.expectEqual(0, try ts.load(r2 + 0x148));
    try testing.expectEqual(1, try ts.load(r2 + 0x144));
    t += 100_000;
    b.at(t - 20_000);
    // Not modelled, and held here so that it is known: a frame that is
    // not 802.15.4 is energy from when the link gives it, its ADDRESS (40
    // us after its first bit at 1 Mb/s) and the receive chain's 9.4 us. An
    // assessment whose last sample, 32 us before its end, is in the
    // frame's first 17.4 us ends before that and is idle; later in the
    // frame it is busy.
    try ts.store(r2 + 0x66c, 44 << 8);
    for ([_]u64{ 2, 16, 26 }) |into| {
        for ([_]u64{ 0x144, 0x148 }) |e| try ts.store(r2 + e, 0);
        b.at(t);
        try ts.store(r2 + 0x02c, 1);
        try b.arrive(1, t + (96 - into + 40) * 64, &ble);
        b.at(t + cca);
        try testing.expectEqual(@as(u64, @intFromBool(into == 26)), try ts.load(r2 + 0x148));
        try testing.expectEqual(@as(u64, @intFromBool(into != 26)), try ts.load(r2 + 0x144));
        t += 100_000;
        b.at(t - 20_000);
    }
    // ED on a BLE frame's energy: the level, on each chip's scale -- 52
    // on the nRF52840 (the default), 53 where args.ed_rssioffs is the
    // nRF52833's 93. And the threshold with it: CCAEDTHRES 53 is -40 dBm
    // at 93 (busy at -40) and -39 at 92 (idle).
    for ([_]u64{ r, r2 }) |x| {
        try ts.store(x + 0x13c, 0);
        try ts.store(x + 0x664, 0);
    }
    try b.arrive(0, t - 1000, &ble);
    try b.arrive(1, t - 1000, &ble);
    b.at(t);
    try ts.store(r + 0x024, 1);
    try ts.store(r2 + 0x024, 1);
    b.at(t + cca);
    try testing.expectEqual(53, try ts.load(r + 0x668));
    try testing.expectEqual(52, try ts.load(r2 + 0x668));
    t += 100_000;
    b.at(t - 20_000);
    for ([_]u64{ r, r2 }) |x| {
        try ts.store(x + 0x66c, 53 << 8);
    }
    try Radio154.hear(&b, 0, t - 3000, f);
    try Radio154.hear(&b, 1, t - 3000, f);
    b.at(t);
    try ts.store(r + 0x02c, 1);
    try ts.store(r2 + 0x02c, 1);
    b.at(t + cca);
    try testing.expectEqual(1, try ts.load(r + 0x148));
    try testing.expectEqual(1, try ts.load(r2 + 0x144));
    t += 100_000;
    b.at(t - 20_000);
    // CCASTART and EDSTART in RX (after START) do nothing, and the log
    // says so, once.
    try testing.expect(std.mem.indexOf(u8, ts.log.buffered(), "ignored") == null);
    try ts.store(r2 + 0x144, 0);
    try ts.store(r2 + 0x148, 0);
    try ts.store(r2 + 0x13c, 0);
    try ts.store(r2 + 0x008, 1); // START
    try testing.expectEqual(3, try ts.load(r2 + 0x550));
    try ts.store(r2 + 0x02c, 1);
    try ts.store(r2 + 0x024, 1);
    b.at(t + 2 * cca);
    try testing.expectEqual(0, try ts.load(r2 + 0x144));
    try testing.expectEqual(0, try ts.load(r2 + 0x148));
    try testing.expectEqual(0, try ts.load(r2 + 0x13c));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, ts.log.buffered(), "ignored"));
    try testing.expect(std.mem.indexOf(u8, ts.log.buffered(), "radio: CCASTART in state 3: ignored (it measures in RxIdle only)") != null);
    // A CCAMODE the part does not have: an error, not energy detection.
    try ts.store(r + 0x66c, (44 << 8) | 5);
    try testing.expectError(error.PluginError, ts.store(r + 0x02c, 1));
    _ = air;
}

test "nrf radio, IEEE 802.15.4: a frame whose header gives no lengths is the mode's own (four bytes of preamble, the SFD); a frame the link gave before the radio was powered off and on is taken at its SFD; args.log says what the air does not show (M33 FT-12 stage 5, proofreading)" {
    var b: RadioBench = undefined;
    try Radio154.initArgs(&b, "{ \"rssi\": 40, \"log\": \"x\" }");
    defer b.ts.deinit();
    const ts = b.ts;
    const r = RadioBench.radio[0];
    const body = [_]u8{ 0x41, 0xd8, 0xe9, 0xcd, 0xab, 0xff, 0xff, 1, 2, 3 };
    var fb: [64]u8 = undefined;
    const f = Radio154.frame(&fb, &body);
    const end = Radio154.sync + (1 + body.len + 2) * Radio154.byte;
    try ts.store(r + 0x200, 1 << 19); // RXREADY_START
    try ts.store(r + 0x004, 1);
    b.at(40 * 64);
    // Flags 0, as a scripted peer may send it.
    f[3] = 0;
    var a0: u64 = 20_000;
    try Radio154.hear(&b, 0, a0, f);
    // ADDRESS where a frame with the lengths written out has it: five
    // bytes and the receive chain after the first bit.
    b.at(a0 + Radio154.sync - 1);
    try testing.expectEqual(0, try ts.load(r + 0x104));
    b.at(a0 + Radio154.sync);
    try testing.expectEqual(1, try ts.load(r + 0x104));
    b.at(a0 + end);
    try testing.expectEqual(1, try ts.load(r + 0x130)); // CRCOK
    try testing.expectEqual(1, try ts.load(r + 0x10c));
    // Powered off and on 30 us after a frame's first bit (the link gave it
    // at 24), in RX again 40 us later: by 104 us, and the frame is taken.
    f[3] = 0x42;
    a0 = 200_000;
    b.at(a0 - 1000);
    try Radio154.hear(&b, 0, a0, f);
    b.at(a0 + 30 * 64);
    try ts.store(r + 0xffc, 0);
    try ts.store(r + 0xffc, 1);
    try Radio154.config(&b, 0);
    try ts.store(r + 0x200, 1 << 19);
    try ts.store(r + 0x004, 1);
    b.at(a0 + end);
    try testing.expectEqual(1, try ts.load(r + 0x130));
    var ram: [14]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0100, &ram);
    try testing.expectEqualSlices(u8, &([_]u8{12} ++ body ++ [_]u8{52}), ram[0..12]);
    // One that comes while the radio is not listening is missed; a CCA
    // and a TXEN are on the log too, with their ticks.
    try ts.store(r + 0x200, 0);
    try ts.store(r + 0x00c, 1); // STOP: RXIDLE
    a0 = 400_000;
    b.at(a0 - 1000);
    try Radio154.hear(&b, 0, a0, f);
    b.at(a0 + end);
    b.at(600_000);
    try ts.store(r + 0x02c, 1);
    b.at(600_000 + 128 * 64);
    try ts.store(r + 0x000, 1);
    // An enable by the DISABLED_TXEN shortcut is a TXEN too: ready 40 us
    // after the task, disabled 21 us after DISABLE.
    b.at(608192 + 40 * 64);
    try ts.store(r + 0x200, 1 << 2);
    try ts.store(r + 0x010, 1);
    b.at(608192 + 40 * 64 + 21 * 64);
    try testing.expectEqualStrings(
        \\[radio] radio x sfd 20000 taken
        \\[radio] radio x sfd 200000 taken
        \\[radio] radio x sfd 400000 missed
        \\[radio] radio x cca 600000 608192 idle
        \\[radio] radio x txen 608192
        \\[radio] radio x txen 612096
        \\
    , ts.log.buffered());
}

test "nrf clock: a reset while the crystal starts leaves no start pending -- the next HFCLKSTART has its delay and its event (M33 FT-12 stage 5, proofreading)" {
    const ts = try TestSys.init(
        \\{ "arch": "armv7m", "cpu": "cortex-m4", "memory": [],
        \\  "peripherals": [
        \\    { "name": "clock", "plugin": "lib-nrf", "model": "clock", "base": "0x40000000", "size": "0x1000", "irq": 0, "args": { "hfclk_delay": 23040 } } ] }
    , &.{shippedPlugin("lib/nrf.lua")});
    defer ts.deinit();
    ts.clock = 1000;
    try ts.store(0x4000_0000, 1); // HFCLKSTART
    ts.clock = 5000;
    ts.sys.reset(.warm);
    ts.clock = 50_000;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(0, try ts.load(0x4000_0100));
    try ts.store(0x4000_0000, 1);
    try testing.expectEqual(@as(?u64, 50_000 + 23040), ts.sys.nextDeadline());
    ts.clock = 50_000 + 23040;
    ts.sys.serviceTimers(ts.clock);
    try testing.expectEqual(1, try ts.load(0x4000_0100));
    try testing.expectEqual(0x10001, try ts.load(0x4000_040c));
}

test "Lua: static and shadowed registers are answered by the host, and snapshotted" {
    const ts = try TestSys.init(regs_machine, &.{testdev()});
    defer ts.deinit();
    try testing.expectEqual(0x1234, try ts.load(0x4000_0080));
    try ts.store(0x4000_0084, 7);
    try testing.expectEqual(7, try ts.load(0x4000_0088));
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    try ts.store(0x4000_0084, 9);
    try testing.expectEqual(9, try ts.load(0x4000_0088));
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(7, try ts.load(0x4000_0088));
    // Removing the shadow hands the register back to read().
    try ts.store(0x4000_0084, 0);
    try testing.expectEqual(0, try ts.load(0x4000_0088));
}

/// PLAN.md M33 FT-12 stage 6, second half: plugins/lib/esp_wifi_port.lua's
/// `wifi_port`, the device the ESP Wi-Fi stub's handlers
/// (plugins/hle/esp_wifi.lua) keep the station in, with 4 KiB of RAM and
/// its packet port joined to a sink (a linked port, as a set's Ethernet end).
const WifiPortBench = struct {
    ts: *TestSys,
    port: *netdev.Port = undefined,
    sent: [8][128]u8 = undefined,
    len: [8]usize = undefined,
    n: usize = 0,

    const base = 0x4000_0000;
    const mac = [6]u8{ 0x02, 0x00, 0x5e, 0x10, 0x20, 0x30 };
    const STATE = base + 0x04;
    const CMD = base + 0x08;
    const EVENT = base + 0x0c;
    const TX_ADDR = base + 0x20;
    const TX_LEN = base + 0x24;
    const RX_LEN = base + 0x28;
    const RX_ADDR = base + 0x2c;
    const RX_MAX = base + 0x58;
    /// What a command carries: the page is the real MAC's.
    const KEY = 0x5746_0000;

    fn init(self: *WifiPortBench) !void {
        self.* = .{ .ts = try TestSys.init(
            \\{ "arch": "armv7m", "cpu": "cortex-m4",
            \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
            \\  "peripherals": [
            \\    { "name": "wifi", "plugin": "lib-esp-wifi-port", "model": "wifi_port", "base": "0x40000000", "size": "0x1000",
            \\      "irq": 5, "net": { "wake": true }, "args": { "mac": "02:00:5e:10:20:30", "poll": 0 } } ] }
        , &.{shippedPlugin("lib/esp_wifi_port.lua")}) };
        self.port = self.ts.sys.net_ports.items[0].port;
        self.port.linkTo(.{ .ctx = self, .send = send });
        IrqLevels.level[5] = false;
        self.ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    }

    fn send(ctx: *anyopaque, frame: []const u8) void {
        const b: *WifiPortBench = @ptrCast(@alignCast(ctx));
        @memcpy(b.sent[b.n][0..frame.len], frame);
        b.len[b.n] = frame.len;
        b.n += 1;
    }

    /// `frame` on the wire at tick `t`, as an Ethernet link whose end has
    /// `wake` gives it (OpenEthBench.arrive).
    fn arrive(self: *WifiPortBench, t: u64, frame: []const u8) !void {
        try self.port.arrive(.{ .at = t, .ns = t, .ord = 0, .data = frame });
        self.ts.sys.peripherals.items[0].instance.scheduleKeyed(15, self.port.timed.items[0].at);
    }

    fn at(self: *WifiPortBench, t: u64) void {
        self.ts.clock = t;
        self.ts.sys.serviceTimers(t);
    }
};

test "wifi_port: the station's state -- commands in order, their events, the line and its acknowledgement, the words and the configuration kept (M33 FT-12)" {
    var b: WifiPortBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = WifiPortBench.base;
    const W = WifiPortBench;
    try testing.expectEqual(0x6966_6957, try ts.load(r)); // "WiFi"
    try testing.expectEqual(0, try ts.load(W.STATE));
    // With "poll": 0 and nothing on its port it arms no timer.
    try testing.expect(ts.sys.nextDeadline() == null);
    // Nothing starts before INIT, nothing connects before START.
    try ts.store(W.CMD, W.KEY | 3);
    try ts.store(W.CMD, W.KEY | 5);
    try testing.expectEqual(0, try ts.load(W.STATE));
    try testing.expectEqual(0, try ts.load(W.EVENT));
    // A write without the key is nobody's command (an unreplaced function
    // of the libraries would write its MAC's register so): nothing happens.
    try ts.store(W.CMD, 1);
    try ts.store(W.CMD, 0x8000_0001);
    try ts.store(W.CMD, W.KEY | 8);
    try ts.store(W.CMD, W.KEY);
    try testing.expectEqual(0, try ts.load(W.STATE));
    try ts.store(W.CMD, W.KEY | 1); // INIT
    try ts.store(W.CMD, W.KEY | 5); // CONNECT, not started
    try testing.expectEqual(1, try ts.load(W.STATE));
    try testing.expect(!IrqLevels.level[5]);
    // START: WIFI_EVENT_STA_START (2) queued, the line up until ACK.
    try ts.store(W.CMD, W.KEY | 3);
    try testing.expectEqual(1 | 2 | 8, try ts.load(W.STATE));
    try testing.expect(IrqLevels.level[5]);
    try ts.store(W.CMD, W.KEY | 3); // again: nothing more
    try ts.store(W.CMD, W.KEY | 7); // ACK
    try testing.expect(!IrqLevels.level[5]);
    try testing.expectEqual(2 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(0, try ts.load(W.EVENT));
    // CONNECT: STA_CONNECTED (4); again changes nothing.
    try ts.store(W.CMD, W.KEY | 5);
    try ts.store(W.CMD, W.KEY | 5);
    try testing.expectEqual(1 | 2 | 4 | 8, try ts.load(W.STATE));
    try testing.expectEqual(4 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(0, try ts.load(W.EVENT));
    // The event taken, the line stays up until it is acknowledged.
    try testing.expect(IrqLevels.level[5]);
    try ts.store(W.CMD, W.KEY | 7);
    // STOP while connected: STA_DISCONNECTED (5), then STA_STOP (3).
    try ts.store(W.CMD, W.KEY | 4);
    try testing.expectEqual(1 | 8, try ts.load(W.STATE));
    try testing.expectEqual(5 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(3 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(0, try ts.load(W.EVENT));
    try ts.store(W.CMD, W.KEY | 7);
    // DISCONNECT: STA_DISCONNECTED once, and only when connected.
    try ts.store(W.CMD, W.KEY | 3);
    try ts.store(W.CMD, W.KEY | 5);
    try ts.store(W.CMD, W.KEY | 6);
    try ts.store(W.CMD, W.KEY | 6);
    try testing.expectEqual(2 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(4 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(5 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(0, try ts.load(W.EVENT));
    // The handlers' words.
    for ([_]u64{ 0x10, 0x14, 0x18, 0x1c }, 0..) |o, i| {
        try ts.store(r + o, 0x3fc9_0000 + i);
        try testing.expectEqual(0x3fc9_0000 + i, try ts.load(r + o));
    }
    // The address: args.mac, then what is written.
    try testing.expectEqual(0x105e_0002, try ts.load(r + 0x3c));
    try testing.expectEqual(0x3020, try ts.load(r + 0x40));
    try ts.store(r + 0x3c, 0x4433_2212);
    try ts.store(r + 0x40, 0x6655);
    try testing.expectEqual(0x4433_2212, try ts.load(r + 0x3c));
    try testing.expectEqual(0x6655, try ts.load(r + 0x40));
    // The access point: the defaults.
    try testing.expectEqual(0x0000_0002, try ts.load(r + 0x44));
    try testing.expectEqual(0x0100, try ts.load(r + 0x48));
    try testing.expectEqual(1, try ts.load(r + 0x4c));
    try testing.expectEqual(0xffff_ffd8, try ts.load(r + 0x50)); // -40 dBm
    // The configuration: CFG_SIZE bytes of guest memory, kept and given
    // back; nothing to give before a CFG_PUT, nothing taken from what is
    // not memory.
    try ts.store(r + 0x34, 0x2000_0400);
    try testing.expectEqual(0, try ts.load(r + 0x34));
    try ts.store(r + 0x54, 0);
    try testing.expectEqual(0, try ts.load(r + 0x54));
    try ts.store(r + 0x38, 184);
    var cfg: [184]u8 = undefined;
    for (&cfg, 0..) |*x, i| x.* = @truncate(i * 7 + 1);
    try ts.sys.space.writeBytes(0x2000_0100, &cfg);
    try ts.store(r + 0x30, 0x2000_0100);
    try testing.expectEqual(1, try ts.load(r + 0x34));
    try ts.store(r + 0x30, 0x3000_0000);
    try testing.expectEqual(0, try ts.load(r + 0x34));
    try ts.store(r + 0x34, 0x2000_0400);
    try testing.expectEqual(1, try ts.load(r + 0x34));
    var back: [185]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0400, &back);
    try testing.expectEqualSlices(u8, &cfg, back[0..184]);
    try testing.expectEqual(0, back[184]);
    // CFG_WORD: the kept bytes a word at a time, zeros past the end.
    try ts.store(r + 0x54, 32);
    try testing.expectEqual(std.mem.readInt(u32, cfg[32..36], .little), try ts.load(r + 0x54));
    try ts.store(r + 0x54, 182);
    try testing.expectEqual(std.mem.readInt(u16, cfg[182..184], .little), try ts.load(r + 0x54));
    try ts.store(r + 0x54, 184);
    try testing.expectEqual(0, try ts.load(r + 0x54));
    // A snapshot holds all of it: the state, a queued event, the line.
    try ts.store(W.CMD, W.KEY | 5);
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    try testing.expectEqual(4 + 1, try ts.load(W.EVENT));
    try ts.store(W.CMD, W.KEY | 2); // DEINIT: everything but the address forgotten
    try testing.expectEqual(0, try ts.load(W.STATE));
    try testing.expect(!IrqLevels.level[5]);
    try testing.expectEqual(0, try ts.load(r + 0x14));
    try testing.expectEqual(0x4433_2212, try ts.load(r + 0x3c));
    try ts.store(r + 0x34, 0x2000_0400);
    try testing.expectEqual(0, try ts.load(r + 0x34));
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(1 | 2 | 4 | 8, try ts.load(W.STATE));
    try testing.expectEqual(0x3fc9_0001, try ts.load(r + 0x14));
    try testing.expectEqual(4 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(0, try ts.load(W.EVENT));
    try ts.store(r + 0x34, 0x2000_0600);
    try ts.sys.space.readBytes(0x2000_0600, back[0..184]);
    try testing.expectEqualSlices(u8, &cfg, back[0..184]);
}

test "wifi_port: frames -- sent from guest memory as they are, heard only while connected and for the station or a group, queued, copied out, timer 15 re-armed, a snapshot's (M33 FT-12)" {
    var b: WifiPortBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const W = WifiPortBench;
    var mine = [_]u8{0xa5} ** 100;
    mine[0..6].* = W.mac;
    var other = mine;
    other[5] ^= 1;
    var bcast = mine;
    bcast[0..6].* = .{0xff} ** 6;
    bcast[99] = 0xbc;
    var mcast = mine;
    mcast[0..6].* = .{ 0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb };
    var out: [42]u8 = undefined;
    for (&out, 0..) |*x, i| x.* = @truncate(i + 0x40);
    try ts.sys.space.writeBytes(0x2000_0100, &out);
    try ts.store(W.CMD, W.KEY | 1);
    try ts.store(W.CMD, W.KEY | 3);
    try ts.store(W.CMD, W.KEY | 7);
    // Not connected: nothing is sent (status 1), nothing is heard.
    try ts.store(W.TX_ADDR, 0x2000_0100);
    try ts.store(W.TX_LEN, 42);
    try testing.expectEqual(1, try ts.load(W.TX_LEN));
    try ts.store(W.RX_MAX, 1514);
    try testing.expectEqual(1514, try ts.load(W.RX_MAX));
    try testing.expectEqual(@as(usize, 0), b.n);
    try b.arrive(100, &mine);
    b.at(100);
    try testing.expectEqual(@as(usize, 0), b.port.timed.items.len);
    try testing.expectEqual(0, try ts.load(W.RX_LEN));
    try testing.expect(!IrqLevels.level[5]);
    try ts.store(W.CMD, W.KEY | 5);
    try ts.store(W.CMD, W.KEY | 7);
    try testing.expectEqual(2 + 1, try ts.load(W.EVENT));
    try testing.expectEqual(4 + 1, try ts.load(W.EVENT));
    // Connected: 42 bytes go out as 42 (no padding to Ethernet's 60).
    try ts.store(W.TX_LEN, 42);
    try testing.expectEqual(0, try ts.load(W.TX_LEN));
    try testing.expectEqual(@as(usize, 1), b.n);
    try testing.expectEqualSlices(u8, &out, b.sent[0][0..b.len[0]]);
    // Shorter than a header, longer than a frame, not memory.
    try ts.store(W.TX_LEN, 13);
    try testing.expectEqual(3, try ts.load(W.TX_LEN));
    try ts.store(W.TX_LEN, 1515);
    try testing.expectEqual(3, try ts.load(W.TX_LEN));
    try ts.store(W.TX_ADDR, 0x3000_0000);
    try ts.store(W.TX_LEN, 42);
    try testing.expectEqual(2, try ts.load(W.TX_LEN));
    try testing.expectEqual(@as(usize, 1), b.n);
    // Arrivals: another station's frame is not ours; ours, a broadcast
    // and a multicast are queued in order and raise the line. Timer 15 is
    // re-armed for a frame still to come.
    try b.arrive(200, &other);
    var big = [_]u8{0xa5} ** 1515; // longer than a frame
    big[0..6].* = W.mac;
    try b.arrive(200, &big);
    try b.arrive(200, mine[0..13]);
    try b.arrive(200, &mine);
    try b.arrive(200, &bcast);
    try b.arrive(300, &mcast);
    b.at(200);
    try testing.expectEqual(300, ts.sys.nextDeadline().?);
    try testing.expect(IrqLevels.level[5]);
    try testing.expectEqual(100, try ts.load(W.RX_LEN));
    try ts.store(W.CMD, W.KEY | 7);
    try testing.expect(!IrqLevels.level[5]);
    b.at(300);
    try testing.expect(IrqLevels.level[5]);
    try testing.expect(ts.sys.nextDeadline() == null);
    // The head copied to guest memory and gone; a snapshot taken with
    // two queued gives them again.
    var ram: [100]u8 = undefined;
    try ts.store(W.RX_ADDR, 0x2000_0200);
    try testing.expectEqual(100, try ts.load(W.RX_ADDR));
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &mine, &ram);
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    for (0..2) |round| {
        try ts.store(W.RX_ADDR, 0x2000_0200);
        try ts.sys.space.readBytes(0x2000_0200, &ram);
        try testing.expectEqualSlices(u8, &bcast, &ram);
        // Address 0: dropped, nothing copied.
        try testing.expectEqual(100, try ts.load(W.RX_LEN));
        try ts.store(W.RX_ADDR, 0);
        try testing.expectEqual(0, try ts.load(W.RX_ADDR));
        try testing.expectEqual(0, try ts.load(W.RX_LEN));
        // An empty queue copies nothing.
        try ts.store(W.RX_ADDR, 0x2000_0200);
        try testing.expectEqual(0, try ts.load(W.RX_ADDR));
        if (round == 0) try ts.sys.restoreDevices(&snap);
    }
    // A frame longer than RX_MAX (the buffer was allocated for another)
    // is dropped, not copied past the buffer's end.
    try ts.sys.space.writeBytes(0x2000_0200, &([_]u8{0xee} ** 100));
    try b.arrive(350, &mine);
    b.at(350);
    try ts.store(W.RX_MAX, 99);
    try ts.store(W.RX_ADDR, 0x2000_0200);
    try testing.expectEqual(0, try ts.load(W.RX_ADDR));
    try testing.expectEqual(0, try ts.load(W.RX_LEN));
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &([_]u8{0xee} ** 100), &ram);
    try ts.store(W.RX_MAX, 100);
    // 32 are kept, the 33rd is lost; leaving the access point empties
    // the queue and queues STA_DISCONNECTED.
    for (0..33) |i| {
        mine[99] = @truncate(i);
        try b.arrive(400 + i, &mine);
        b.at(400 + i);
    }
    var kept: usize = 0;
    var snap2 = try ts.sys.saveDevices(testing.allocator);
    defer snap2.deinit();
    while (try ts.load(W.RX_LEN) != 0) : (kept += 1) {
        try ts.store(W.RX_ADDR, 0x2000_0200);
        try ts.sys.space.readBytes(0x2000_0200, &ram);
        try testing.expectEqual(@as(u8, @truncate(kept)), ram[99]);
    }
    try testing.expectEqual(@as(usize, 32), kept);
    try ts.sys.restoreDevices(&snap2);
    try testing.expectEqual(100, try ts.load(W.RX_LEN));
    try ts.store(W.CMD, W.KEY | 6);
    try testing.expectEqual(0, try ts.load(W.RX_LEN));
    try testing.expectEqual(5 + 1, try ts.load(W.EVENT));
    try ts.store(W.TX_ADDR, 0x2000_0100);
    try ts.store(W.TX_LEN, 42);
    try testing.expectEqual(1, try ts.load(W.TX_LEN));
    // Stopped: status 4.
    try ts.store(W.CMD, W.KEY | 4);
    try ts.store(W.TX_LEN, 42);
    try testing.expectEqual(4, try ts.load(W.TX_LEN));
}

/// PLAN.md M33 FT-12 stage 6: plugins/lib/opencores_eth.lua's `open_eth`
/// with 4 KiB of RAM for its buffers, its packet port joined to a sink
/// that keeps what it sends (a linked port, as a set's Ethernet end).
const OpenEthBench = struct {
    ts: *TestSys,
    port: *netdev.Port = undefined,
    sent: [8][128]u8 = undefined,
    len: [8]usize = undefined,
    n: usize = 0,

    const base = 0x4000_0000;
    const desc = base + 0x400;
    const mac = [6]u8{ 0x02, 0x00, 0x5e, 0x10, 0x20, 0x30 };

    fn init(self: *OpenEthBench) !void {
        self.* = .{ .ts = try TestSys.init(
            \\{ "arch": "armv7m", "cpu": "cortex-m4",
            \\  "memory": [ { "name": "sram", "kind": "ram", "base": "0x20000000", "size": "4K" } ],
            \\  "peripherals": [
            \\    { "name": "eth", "plugin": "lib-opencores-eth", "model": "open_eth", "base": "0x40000000", "size": "0x1000",
            \\      "irq": 5, "net": { "wake": true }, "args": { "mac": "02:00:5e:10:20:30", "poll": 0 } } ] }
        , &.{shippedPlugin("lib/opencores_eth.lua")}) };
        self.port = self.ts.sys.net_ports.items[0].port;
        self.port.linkTo(.{ .ctx = self, .send = send });
        IrqLevels.level[5] = false;
        self.ts.sys.setIrqSink(.{ .func = IrqLevels.f });
    }

    fn send(ctx: *anyopaque, frame: []const u8) void {
        const b: *OpenEthBench = @ptrCast(@alignCast(ctx));
        @memcpy(b.sent[b.n][0..frame.len], frame);
        b.len[b.n] = frame.len;
        b.n += 1;
    }

    /// `frame` on the wire at tick `t`, as an Ethernet link whose end has
    /// `wake` gives it: into the port's queue, the device's timer 15 armed
    /// at the queue's head.
    fn arrive(self: *OpenEthBench, t: u64, frame: []const u8) !void {
        try self.port.arrive(.{ .at = t, .ns = t, .ord = 0, .data = frame });
        self.ts.sys.peripherals.items[0].instance.scheduleKeyed(15, self.port.timed.items[0].at);
    }

    fn at(self: *OpenEthBench, t: u64) void {
        self.ts.clock = t;
        self.ts.sys.serviceTimers(t);
    }

    fn mii(self: *OpenEthBench, phy: u64, reg: u64) !u64 {
        try self.ts.store(base + 0x30, (reg << 8) | phy); // MIIADDRESS
        try self.ts.store(base + 0x2c, 2); // MIICOMMAND: RSTAT
        return self.ts.load(base + 0x38); // MIIRX_DATA
    }
};

test "open_eth: the fork's registers at reset, the DP83848C over MII, a register whole whatever the access (M33 FT-12)" {
    // hw/net/opencores_eth.c of Espressif's fork (esp-develop-9.2.2):
    // open_eth_reset, mii_reset with the link up, open_eth_reg_read/write.
    var b: OpenEthBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = OpenEthBench.base;
    try testing.expectEqual(0xa000, try ts.load(r + 0x00)); // MODER: PAD, CRCEN
    try testing.expectEqual(0x12, try ts.load(r + 0x0c));
    try testing.expectEqual(0x0040_0600, try ts.load(r + 0x18)); // PACKETLEN
    try testing.expectEqual(0x000f_003f, try ts.load(r + 0x1c)); // COLLCONF
    try testing.expectEqual(0x40, try ts.load(r + 0x20)); // TX_BD_NUM
    try testing.expectEqual(0x64, try ts.load(r + 0x28)); // MIIMODER
    try testing.expectEqual(0x5e10_2030, try ts.load(r + 0x40)); // MAC_ADDR0: bytes 2-5
    try testing.expectEqual(0x0200, try ts.load(r + 0x44)); // MAC_ADDR1: bytes 0-1
    // The fork answers with the register at offset / 4 cut to the access:
    // a byte at 0x1d is COLLCONF's low byte, not its second.
    try testing.expectEqual(0x3f, try ts.sys.space.load(r + 0x1d, 1, .little));
    // Past the registers and the descriptors the window is the catch-all.
    try ts.store(r + 0x54, 0x1234);
    try testing.expectEqual(0, try ts.load(r + 0x54));
    try testing.expectEqual(0, try ts.load(r + 0x800));
    // TX_BD_NUM takes only a count below 0x80; MIISTATUS is read-only.
    try ts.store(r + 0x20, 0x80);
    try testing.expectEqual(0x40, try ts.load(r + 0x20));
    try ts.store(r + 0x20, 1);
    try testing.expectEqual(1, try ts.load(r + 0x20));
    try ts.store(r + 0x3c, 7);
    try testing.expectEqual(0, try ts.load(r + 0x3c));
    // The PHY at address 1: IDs, BMSR and PHYSTS with the link up.
    try testing.expectEqual(0x1000, try b.mii(1, 0));
    try testing.expectEqual(0x786c, try b.mii(1, 1));
    try testing.expectEqual(0x2000, try b.mii(1, 2));
    try testing.expectEqual(0x5c90, try b.mii(1, 3));
    try testing.expectEqual(0x01e1, try b.mii(1, 4));
    try testing.expectEqual(0x01e1, try b.mii(1, 5));
    try testing.expectEqual(0x0017, try b.mii(1, 0x10));
    try testing.expectEqual(0, try b.mii(1, 0x1e)); // past its registers
    try testing.expectEqual(0xffff, try b.mii(0, 2)); // nobody at address 0
    try testing.expectEqual(0, try ts.load(r + 0x2c)); // MIICOMMAND keeps nothing
    // A write to MIITX_DATA already writes the PHY register (the fork's),
    // WCTRLDATA writes it again; the ID is read-only; BMCR's reset resets.
    try ts.store(r + 0x30, (0 << 8) | 1);
    try ts.store(r + 0x34, 0x2100);
    try testing.expectEqual(0x2100, try b.mii(1, 0));
    try ts.store(r + 0x30, (2 << 8) | 1);
    try ts.store(r + 0x34, 0x1111);
    try ts.store(r + 0x2c, 4);
    try testing.expectEqual(0x2000, try b.mii(1, 2));
    try ts.store(r + 0x30, (4 << 8) | 1);
    try ts.store(r + 0x34, 0x0041);
    try testing.expectEqual(0x0041, try b.mii(1, 4));
    try ts.store(r + 0x30, (0 << 8) | 1);
    try ts.store(r + 0x34, 0x8000);
    try testing.expectEqual(0x1000, try b.mii(1, 0));
    try testing.expectEqual(0x01e1, try b.mii(1, 4));
    // MODER's RST resets the MAC (TX_BD_NUM again 0x40) and then holds
    // what was written.
    try ts.store(r + 0x00, 0xa800);
    try testing.expectEqual(0xa800, try ts.load(r + 0x00));
    try testing.expectEqual(0x40, try ts.load(r + 0x20));
    // With "poll": 0 the model has armed nothing: alone it is the fork
    // with nothing on its wire.
    try testing.expect(ts.sys.nextDeadline() == null);
}

test "open_eth: a descriptor write transmits from guest memory; TXB, INT_MASK and the line; PAD and MAXFL (M33 FT-12)" {
    var b: OpenEthBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = OpenEthBench.base;
    const d = OpenEthBench.desc;
    var frame: [60]u8 = undefined;
    for (&frame, 0..) |*x, i| x.* = @intCast(i + 1);
    try ts.sys.space.writeBytes(0x2000_0100, &frame);
    try ts.store(r + 0x20, 2); // two TX descriptors
    // RD with TXEN off: nothing; TXEN's rising edge sends it.
    try ts.store(d + 4, 0x2000_0100);
    try ts.store(d + 0, (60 << 16) | 0x8000 | 0x4000); // RD, IRQ
    try testing.expectEqual(@as(usize, 0), b.n);
    try ts.store(r + 0x00, 0xa002);
    try testing.expectEqual(@as(usize, 1), b.n);
    try testing.expectEqualSlices(u8, &frame, b.sent[0][0..b.len[0]]);
    try testing.expectEqual((60 << 16) | 0x4000, try ts.load(d + 0)); // RD cleared
    try testing.expectEqual(1, try ts.load(r + 0x04)); // TXB
    // The line is INT_SOURCE and INT_MASK; a one written clears a source.
    try testing.expect(!IrqLevels.level[5]);
    try ts.store(r + 0x08, 1);
    try testing.expect(IrqLevels.level[5]);
    try ts.store(r + 0x04, 1);
    try testing.expectEqual(0, try ts.load(r + 0x04));
    try testing.expect(!IrqLevels.level[5]);
    // The ring is at descriptor 1: descriptor 0 made ready again waits.
    try ts.store(d + 0, (60 << 16) | 0x8000);
    try testing.expectEqual(@as(usize, 1), b.n);
    // Descriptor 1, 20 bytes with PAD: zeros to MINFL (64); no IRQ, no TXB;
    // it is the last (TX_BD_NUM 2), so the ring is back at 0 -- whose RD
    // is sent by the next descriptor write, whichever it is.
    try ts.store(d + 12, 0x2000_0100);
    try ts.store(d + 8, (20 << 16) | 0x8000 | 0x1000);
    try testing.expectEqual(@as(usize, 2), b.n);
    try testing.expectEqual(@as(usize, 64), b.len[1]);
    try testing.expectEqualSlices(u8, frame[0..20], b.sent[1][0..20]);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 44), b.sent[1][20..64]);
    try testing.expectEqual(0, try ts.load(r + 0x04));
    try ts.store(d + 12, 0x2000_0100);
    try testing.expectEqual(@as(usize, 3), b.n);
    try testing.expectEqual(@as(usize, 60), b.len[2]);
    // A length of 4 or less is not a frame; one byte of the length written
    // alone (the descriptors are memory) makes it one.
    try ts.store(d + 8, (4 << 16) | 0x8000 | 0x2000); // WR: the ring wraps here
    try testing.expectEqual(@as(usize, 3), b.n);
    try ts.sys.space.store(d + 8 + 2, 1, .little, 30);
    try testing.expectEqual(@as(usize, 4), b.n);
    try testing.expectEqual(@as(usize, 30), b.len[3]);
    try testing.expectEqual((30 << 16) | 0x2000, try ts.load(d + 8));
    // MAXFL cuts a longer frame unless HUGEN.
    try ts.store(r + 0x18, (64 << 16) | 40);
    try ts.store(d + 0, (60 << 16) | 0x8000);
    try testing.expectEqual(@as(usize, 5), b.n);
    try testing.expectEqual(@as(usize, 40), b.len[4]);
}

test "open_eth: reception -- the filter, PRO's M, padding to MINFL, the FCS's zeros, BUSY on a full ring, frames held until RXEN, timer 15 re-armed (M33 FT-12)" {
    var b: OpenEthBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = OpenEthBench.base;
    const d = OpenEthBench.desc;
    const E = 0x8000;
    const IRQ = 0x4000;
    const WRAP = 0x2000;
    var mine = [_]u8{0xa5} ** 100;
    mine[0..6].* = OpenEthBench.mac;
    var other = mine;
    other[5] ^= 1;
    var bcast = mine;
    bcast[0..6].* = .{0xff} ** 6;
    var mcast = mine;
    mcast[0..6].* = .{ 0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb };
    try ts.sys.space.writeBytes(0x2000_0200, &([_]u8{0xee} ** 0x200));
    try ts.store(r + 0x20, 1); // RX descriptors from 1
    try ts.store(d + 8 + 4, 0x2000_0200);
    try ts.store(d + 8, E | IRQ);
    try ts.store(d + 16 + 4, 0x2000_0300);
    try ts.store(d + 16, E | IRQ | WRAP);
    // A frame while RXEN is off waits, as the fork queues it; RXEN's rising
    // edge takes it: 42 bytes padded with zeros to MINFL, no FCS after.
    try b.arrive(100, mine[0..42]);
    b.at(100);
    try testing.expectEqual(E | IRQ, try ts.load(d + 8));
    try testing.expectEqual(0, try ts.load(r + 0x04));
    try ts.store(r + 0x08, 4); // INT_MASK: RXB
    try ts.store(r + 0x00, 0xa001);
    try testing.expectEqual((64 << 16) | IRQ, try ts.load(d + 8));
    try testing.expectEqual(4, try ts.load(r + 0x04));
    try testing.expect(IrqLevels.level[5]);
    var ram: [68]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, mine[0..42], ram[0..42]);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 22), ram[42..64]);
    try testing.expectEqualSlices(u8, &([_]u8{0xee} ** 4), ram[64..68]);
    // Two frames queued: the model takes the first at its tick and arms
    // timer 15 for the second itself. 100 bytes: four zeros for the FCS.
    try b.arrive(300, &mine);
    try b.arrive(500, &mine);
    b.at(300);
    try testing.expectEqual((104 << 16) | IRQ | WRAP, try ts.load(d + 16));
    var ram2: [108]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0300, &ram2);
    try testing.expectEqualSlices(u8, &mine, ram2[0..100]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0xee, 0xee, 0xee, 0xee }, ram2[100..108]);
    try testing.expectEqual(500, ts.sys.nextDeadline().?);
    // WRAP took the ring back to descriptor 1, which is not empty: the
    // third frame is dropped with BUSY.
    b.at(500);
    try testing.expectEqual((64 << 16) | IRQ, try ts.load(d + 8));
    try testing.expectEqual(0x14, try ts.load(r + 0x04));
    try testing.expect(ts.sys.nextDeadline() == null);
    try ts.store(r + 0x04, 0x14);
    try testing.expect(!IrqLevels.level[5]);
    // Another station's address: not taken; with PRO taken and marked M.
    // Broadcast is taken unless BRO; multicast by the hash.
    try ts.store(d + 8, E | IRQ);
    try b.arrive(600, &other);
    b.at(600);
    try testing.expectEqual(E | IRQ, try ts.load(d + 8));
    try ts.store(r + 0x00, 0xa021); // PRO
    try b.arrive(700, &other);
    b.at(700);
    try testing.expectEqual((104 << 16) | IRQ | 0x80, try ts.load(d + 8));
    try ts.store(r + 0x00, 0xa001);
    try ts.store(d + 16, E | WRAP); // no IRQ: no RXB
    try ts.store(r + 0x04, 4);
    try b.arrive(800, &bcast);
    b.at(800);
    try testing.expectEqual((104 << 16) | WRAP, try ts.load(d + 16));
    try testing.expectEqual(0, try ts.load(r + 0x04));
    try ts.store(d + 8, E);
    try ts.store(r + 0x00, 0xa009); // BRO: broadcast rejected
    try b.arrive(900, &bcast);
    try b.arrive(901, &mcast);
    b.at(901);
    try testing.expectEqual(E, try ts.load(d + 8));
    // 01:00:5e:00:00:fb: the fork's net_crc32 is the CRC-32 register not
    // inverted and bit-reversed -- zlib's crc32 so turned is 0x3f7b3b21 --
    // whose top six bits are 15: HASH0's bit 15.
    try ts.store(r + 0x48, 1 << 14);
    try b.arrive(1000, &mcast);
    b.at(1000);
    try testing.expectEqual(E, try ts.load(d + 8));
    try ts.store(r + 0x48, 1 << 15);
    try b.arrive(1100, &mcast);
    b.at(1100);
    try testing.expectEqual(104 << 16, try ts.load(d + 8));
    // The state is a snapshot's: the ring's place and the registers.
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    try ts.store(r + 0x48, 0);
    try ts.store(d + 16, E | WRAP);
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(1 << 15, try ts.load(r + 0x48));
    try testing.expectEqual((104 << 16) | WRAP, try ts.load(d + 16));
}

test "open_eth: a transmit whose buffer is not memory sends the descriptor's length of zeros; a held frame is a snapshot's (M33 FT-12)" {
    var b: OpenEthBench = undefined;
    try b.init();
    defer b.ts.deinit();
    const ts = b.ts;
    const r = OpenEthBench.base;
    const d = OpenEthBench.desc;
    // The fork's open_eth_start_xmit sends tx_len bytes whatever
    // cpu_physical_memory_read found: 60 bytes from nowhere are 60 zeros,
    // 20 with PAD are 64.
    try ts.store(r + 0x20, 2);
    try ts.store(r + 0x00, 0xa002);
    try ts.store(d + 4, 0xdead_0000);
    try ts.store(d + 0, (60 << 16) | 0x8000);
    try testing.expectEqual(@as(usize, 1), b.n);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 60), b.sent[0][0..b.len[0]]);
    try ts.store(d + 12, 0xdead_0000);
    try ts.store(d + 8, (20 << 16) | 0x8000 | 0x1000);
    try testing.expectEqual(@as(usize, 2), b.n);
    try testing.expectEqualSlices(u8, &([_]u8{0} ** 64), b.sent[1][0..b.len[1]]);
    // A frame that arrived with RXEN off is the model's, so a snapshot's:
    // taken after the snapshot, it is there to take again after a restore.
    var mine = [_]u8{0xa5} ** 100;
    mine[0..6].* = OpenEthBench.mac;
    try ts.store(d + 16 + 4, 0x2000_0200);
    try ts.store(d + 16, 0x8000 | 0x2000); // E, WRAP: descriptor 2, the first RX one
    try b.arrive(100, &mine);
    b.at(100);
    try testing.expectEqual(@as(usize, 0), b.port.timed.items.len);
    try testing.expectEqual(0x8000 | 0x2000, try ts.load(d + 16));
    var snap = try ts.sys.saveDevices(testing.allocator);
    defer snap.deinit();
    try ts.store(r + 0x00, 0xa003);
    try testing.expectEqual((104 << 16) | 0x2000, try ts.load(d + 16));
    try ts.sys.space.writeBytes(0x2000_0200, &([_]u8{0xee} ** 104));
    try ts.sys.restoreDevices(&snap);
    try testing.expectEqual(0xa002, try ts.load(r + 0x00));
    try testing.expectEqual(0x8000 | 0x2000, try ts.load(d + 16));
    try ts.store(r + 0x00, 0xa003);
    try testing.expectEqual((104 << 16) | 0x2000, try ts.load(d + 16));
    var ram: [104]u8 = undefined;
    try ts.sys.space.readBytes(0x2000_0200, &ram);
    try testing.expectEqualSlices(u8, &mine, ram[0..100]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, ram[100..104]);
    // Once taken it is not held: RXEN off and on again takes nothing.
    try ts.store(d + 16, 0x8000 | 0x2000);
    try ts.store(r + 0x00, 0xa002);
    try ts.store(r + 0x00, 0xa003);
    try testing.expectEqual(0x8000 | 0x2000, try ts.load(d + 16));
}
