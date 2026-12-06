//! Lua analysis scripts (`ladybug emu --script FILE.lua`, M12.SI I3).
//!
//! A script says what it wants to watch and what to do about it:
//!
//!     local calls = 0
//!     on_pc(0x08001234, function(cpu) calls = calls + 1 end)
//!     on_write(0x20004000, 0x20004100, function(cpu, addr, value, size)
//!       print(string.format("%#x <- %#x at pc=%#x", addr, value, cpu.pc))
//!     end)
//!     on_stop(function() print("calls:", calls) end)
//!
//! It runs in the same sandbox as a peripheral plugin (src/emu/plugins/lua_plugin.zig:
//! no io, os or debug, a budget of VM instructions and wall time per
//! callback, a memory cap, a fixed string seed so `pairs` is ordered) and so
//! is deterministic and cannot hang the run. Each script gets its own
//! `lua_State`; several `--script`s run in the order given.
//!
//! The API is in docs/instrumentation.md; the hooks are the instrumentation
//! core's (src/analysis/instrument.zig), so a script sees exactly what a Zig hook or
//! the C API would.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const lua = @import("../emu/plugins/lua_plugin.zig");
const c = lua.c;
const State = lua.State;
const instrument = @import("instrument.zig");
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const Stop = session_mod.Stop;

pub const Error = error{ ScriptFailed, ReadFailed } || Allocator.Error || Io.Writer.Error;

/// One loaded script: its Lua state, and the callbacks it registered.
const One = struct {
    scripts: *Scripts,
    s: *lua.Script,
    path: []const u8,
    /// `on_pc` callbacks, by address (several may share one).
    pc: std.ArrayList(PcCb) = .empty,
    /// `on_write` / `on_read` callbacks.
    mem: std.ArrayList(MemCb) = .empty,
    block: std.ArrayList(c_int) = .empty,
    exception: std.ArrayList(c_int) = .empty,
    stop: std.ArrayList(c_int) = .empty,
    /// The pcs this script asked for, for the core's filter.
    pcs: std.ArrayList(u64) = .empty,
    ranges: std.ArrayList(instrument.Hook.Range) = .empty,
    /// Set when a callback failed: the run stops as a plugin error does.
    failed: bool = false,

    const PcCb = struct { pc: u64, ref: c_int };
    const MemCb = struct { lo: u64, hi: u64, write: bool, ref: c_int };

    fn deinit(self: *One, gpa: Allocator) void {
        self.pc.deinit(gpa);
        self.mem.deinit(gpa);
        self.block.deinit(gpa);
        self.exception.deinit(gpa);
        self.stop.deinit(gpa);
        self.pcs.deinit(gpa);
        self.ranges.deinit(gpa);
        self.s.destroy();
    }
};

pub const Scripts = struct {
    gpa: Allocator,
    s: *Session,
    core: *instrument.Core,
    out: *Io.Writer,
    err: *Io.Writer,
    list: std.ArrayList(*One) = .empty,
    /// The hook context of the callback that is running, for `cpu` and
    /// `mem` to work from.
    live: ?instrument.Ctx = null,
    /// The access a `mem` callback was called for.
    live_mem: ?instrument.MemEvent = null,

    pub fn load(gpa: Allocator, io: Io, s: *Session, core: *instrument.Core, paths: []const []const u8, out: *Io.Writer, err: *Io.Writer) Error!*Scripts {
        const self = try gpa.create(Scripts);
        self.* = .{ .gpa = gpa, .s = s, .core = core, .out = out, .err = err };
        // `destroy` frees `self` as well, so this is the only cleanup: an
        // `errdefer gpa.destroy(self)` beside it freed the same pointer
        // twice on a failing load, which corrupted the allocator for
        // whatever ran next (the CLI exited before noticing; a program
        // driving the library did not).
        errdefer self.destroy();
        for (paths) |path| {
            const one = try gpa.create(One);
            one.* = .{ .scripts = self, .s = undefined, .path = path };
            var diag = lua.Diagnostic{};
            one.s = lua.Script.loadAnalysis(gpa, io, path, err, .{}, &diag, .{
                .ctx = one,
                .func = installApi,
            }) catch |e| {
                gpa.destroy(one);
                switch (e) {
                    error.ReadFailed => err.print("ladybug: cannot read the script '{s}': {s}\n", .{ path, diag.text() }) catch {},
                    else => err.print("ladybug: {s}: {s}\n", .{ path, diag.text() }) catch {},
                }
                return Error.ScriptFailed;
            };
            try self.list.append(gpa, one);
            // One instrumentation hook per script, with the filters it asked
            // for: a script that watches two pcs makes the engine check two.
            try core.add(.{
                .name = std.fs.path.basename(path),
                .ctx = one,
                .pcs = one.pcs.items,
                .ranges = one.ranges.items,
                .on_insn = if (one.pc.items.len > 0) onInsn else null,
                .on_mem = if (one.mem.items.len > 0) onMem else null,
                .on_block = if (one.block.items.len > 0) onBlock else null,
                .on_exception = if (one.exception.items.len > 0) onException else null,
                .on_stop = if (one.stop.items.len > 0) onStop else null,
            });
        }
        return self;
    }

    /// Something a script asked for that cannot work: said once, on the
    /// log, as the run starts.
    fn warn(self: *Scripts, comptime fmt: []const u8, args: anytype) void {
        self.err.print("ladybug: " ++ fmt ++ "\n", args) catch {};
        self.err.flush() catch {};
    }

    pub fn destroy(self: *Scripts) void {
        for (self.list.items) |one| {
            one.deinit(self.gpa);
            self.gpa.destroy(one);
        }
        self.list.deinit(self.gpa);
        self.gpa.destroy(self);
    }

    /// Did a callback fail? The run should stop.
    pub fn failed(self: *const Scripts) ?[]const u8 {
        for (self.list.items) |one| if (one.failed) return one.path;
        return null;
    }

    // -- calling back into Lua --------------------------------------------------

    /// Call `ref` with `nargs` already pushed, under the script's budget.
    fn callRef(one: *One, ref: c_int, args: []const Arg) void {
        if (one.failed) return;
        const L = one.s.L;
        const top = c.lua_gettop(L);
        defer c.lua_settop(L, top);
        lua.getRef(L, ref);
        for (args) |a| a.push(L);
        one.s.arm();
        if (lua.pcall(L, @intCast(args.len), 0, 0) != c.LUA_OK) {
            const msg = lua.toSlice(L, -1) orelse "a Lua error with no message";
            one.scripts.err.print("ladybug: {s}: {s}\n", .{ std.fs.path.basename(one.path), msg }) catch {};
            one.scripts.err.flush() catch {};
            one.failed = true;
            // A script that failed is not a run that finished: the engine
            // polls this between blocks and ends the run as a plugin
            // error, which the CLI reports as such and exits 3 for --
            // not as the `requested` stop a deliberate `stop()` gives.
            one.scripts.s.sys.failure.set("{s}: {s}", .{ std.fs.path.basename(one.path), msg });
        }
    }

    const Arg = union(enum) {
        int: u64,
        /// The `cpu` table, pushed from the registry.
        cpu,

        fn push(self: Arg, L: *State) void {
            switch (self) {
                .int => |v| c.lua_pushinteger(L, @bitCast(v)),
                .cpu => _ = c.lua_getglobal(L, "cpu"),
            }
        }
    };

    fn onInsn(ctx: ?*anyopaque, cx: instrument.Ctx, pc: u64) void {
        const one: *One = @ptrCast(@alignCast(ctx.?));
        one.scripts.live = cx;
        defer one.scripts.live = null;
        for (one.pc.items) |cb| if (cb.pc == pc) callRef(one, cb.ref, &.{.cpu});
    }

    fn onMem(ctx: ?*anyopaque, cx: instrument.Ctx, e: instrument.MemEvent) void {
        const one: *One = @ptrCast(@alignCast(ctx.?));
        one.scripts.live = cx;
        one.scripts.live_mem = e;
        defer {
            one.scripts.live = null;
            one.scripts.live_mem = null;
        }
        for (one.mem.items) |cb| {
            if (cb.write != e.write) continue;
            if (e.addr >= cb.hi or cb.lo >= e.addr + @max(e.len, 1)) continue;
            // The handler's `size` is the bytes that changed at `addr`,
            // as `cpu.size` is: a bit-band write moves one byte of the
            // target, whatever the width of the window store.
            callRef(one, cb.ref, &.{ .cpu, .{ .int = e.addr }, .{ .int = e.value }, .{ .int = @max(e.len, 1) } });
        }
    }

    fn onBlock(ctx: ?*anyopaque, cx: instrument.Ctx, pc: u64) void {
        const one: *One = @ptrCast(@alignCast(ctx.?));
        one.scripts.live = cx;
        defer one.scripts.live = null;
        for (one.block.items) |ref| callRef(one, ref, &.{ .cpu, .{ .int = pc } });
    }

    fn onException(ctx: ?*anyopaque, cx: instrument.Ctx, e: instrument.ExcEvent) void {
        const one: *One = @ptrCast(@alignCast(ctx.?));
        one.scripts.live = cx;
        defer one.scripts.live = null;
        for (one.exception.items) |ref| callRef(one, ref, &.{
            .cpu,
            .{ .int = @intFromEnum(e.kind) },
            .{ .int = e.number },
            .{ .int = e.from },
            .{ .int = e.to },
        });
    }

    fn onStop(ctx: ?*anyopaque, cx: instrument.Ctx, stop: Stop) void {
        const one: *One = @ptrCast(@alignCast(ctx.?));
        one.scripts.live = cx;
        defer one.scripts.live = null;
        _ = stop;
        for (one.stop.items) |ref| callRef(one, ref, &.{.cpu});
    }

    // -- the API the script sees -------------------------------------------------

    /// Install the globals, inside the script's protected call.
    fn installApi(ctx: *anyopaque, L: *State) void {
        const one: *One = @ptrCast(@alignCast(ctx));
        // Every API function keeps the One as an upvalue.
        const fns = [_]struct { [*:0]const u8, c.lua_CFunction }{
            .{ "on_pc", apiOnPc },
            .{ "on_write", apiOnWrite },
            .{ "on_read", apiOnRead },
            .{ "on_block", apiOnBlock },
            .{ "on_exception", apiOnException },
            .{ "on_stop", apiOnStop },
            .{ "stop", apiStop },
            .{ "retired", apiRetired },
        };
        for (fns) |f| {
            c.lua_pushlightuserdata(L, one);
            c.lua_pushcclosure(L, f[1], 1);
            c.lua_setglobal(L, f[0]);
        }
        // `print` for an analysis script goes to ladybug's stdout, beside
        // the guest's own output, with no prefix: a script's report is
        // what the user asked the run for.
        c.lua_pushlightuserdata(L, one);
        c.lua_pushcclosure(L, apiPrint, 1);
        c.lua_setglobal(L, "print");
        // `cpu`: a table whose __index and __newindex are the registers.
        c.lua_createtable(L, 0, 0);
        c.lua_createtable(L, 0, 2);
        c.lua_pushlightuserdata(L, one);
        c.lua_pushcclosure(L, apiCpuIndex, 1);
        c.lua_setfield(L, -2, "__index");
        c.lua_pushlightuserdata(L, one);
        c.lua_pushcclosure(L, apiCpuNewindex, 1);
        c.lua_setfield(L, -2, "__newindex");
        _ = c.lua_setmetatable(L, -2);
        c.lua_setglobal(L, "cpu");
        // `mem`: read and write, as methods.
        c.lua_createtable(L, 0, 2);
        for ([_]struct { [*:0]const u8, c.lua_CFunction }{
            .{ "read", apiMemRead },
            .{ "write", apiMemWrite },
        }) |f| {
            c.lua_pushlightuserdata(L, one);
            c.lua_pushcclosure(L, f[1], 1);
            c.lua_setfield(L, -2, f[0]);
        }
        c.lua_setglobal(L, "mem");
    }

    fn selfOf(L: ?*State) *One {
        return @ptrCast(@alignCast(c.lua_touserdata(L.?, c.lua_upvalueindex(1)).?));
    }

    fn apiOnPc(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const one = selfOf(L);
        const pc: u64 = @bitCast(c.luaL_checkinteger(L, 1));
        c.luaL_checktype(L, 2, c.LUA_TFUNCTION);
        // A typo should not look like "it never happened".
        if (one.scripts.s.sys.space.resolve(pc) == null) {
            one.scripts.warn("on_pc(0x{x}, ...): nothing is mapped there, so this can never fire", .{pc});
        }
        const ref = c.luaL_ref(L, lua.REGISTRY);
        one.pc.append(one.scripts.gpa, .{ .pc = pc, .ref = ref }) catch return 0;
        // The core's filter wants each pc once.
        for (one.pcs.items) |p| if (p == pc) return 0;
        one.pcs.append(one.scripts.gpa, pc) catch {};
        return 0;
    }

    fn memCb(L: *State, write: bool) c_int {
        const one = selfOf(L);
        const lo: u64 = @bitCast(c.luaL_checkinteger(L, 1));
        const hi: u64 = @bitCast(c.luaL_checkinteger(L, 2));
        c.luaL_checktype(L, 3, c.LUA_TFUNCTION);
        const which = if (write) "on_write" else "on_read";
        if (hi <= lo) {
            one.scripts.warn("{s}(0x{x}, 0x{x}, ...): the range is empty (hi must be above lo), so this can never fire", .{ which, lo, hi });
        } else if (one.scripts.s.sys.space.resolve(lo) == null and one.scripts.s.sys.space.resolve(hi - 1) == null) {
            one.scripts.warn("{s}(0x{x}, 0x{x}, ...): nothing is mapped there", .{ which, lo, hi });
        }
        const ref = c.luaL_ref(L, lua.REGISTRY);
        one.mem.append(one.scripts.gpa, .{ .lo = lo, .hi = hi, .write = write, .ref = ref }) catch return 0;
        one.ranges.append(one.scripts.gpa, .{ .lo = lo, .hi = hi, .write = write, .read = !write }) catch {};
        return 0;
    }

    fn apiOnWrite(L0: ?*State) callconv(.c) c_int {
        return memCb(L0.?, true);
    }

    fn apiOnRead(L0: ?*State) callconv(.c) c_int {
        return memCb(L0.?, false);
    }

    fn listCb(L: *State, which: *std.ArrayList(c_int), gpa: Allocator) c_int {
        c.luaL_checktype(L, 1, c.LUA_TFUNCTION);
        const ref = c.luaL_ref(L, lua.REGISTRY);
        which.append(gpa, ref) catch {};
        return 0;
    }

    fn apiOnBlock(L0: ?*State) callconv(.c) c_int {
        const one = selfOf(L0.?);
        return listCb(L0.?, &one.block, one.scripts.gpa);
    }

    fn apiOnException(L0: ?*State) callconv(.c) c_int {
        const one = selfOf(L0.?);
        return listCb(L0.?, &one.exception, one.scripts.gpa);
    }

    fn apiOnStop(L0: ?*State) callconv(.c) c_int {
        const one = selfOf(L0.?);
        return listCb(L0.?, &one.stop, one.scripts.gpa);
    }

    fn apiPrint(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const one = selfOf(L);
        const w = one.scripts.out;
        const n = c.lua_gettop(L);
        var i: c_int = 1;
        while (i <= n) : (i += 1) {
            if (i != 1) w.writeByte('\t') catch {};
            const t = c.luaL_tolstring(L, i, null);
            w.print("{s}", .{std.mem.span(t)}) catch {};
            lua.pop(L, 1);
        }
        w.writeByte('\n') catch {};
        return 0;
    }

    fn apiStop(L0: ?*State) callconv(.c) c_int {
        const one = selfOf(L0.?);
        one.scripts.core.stop_asked = true;
        return 0;
    }

    fn apiRetired(L0: ?*State) callconv(.c) c_int {
        const one = selfOf(L0.?);
        const n = if (one.scripts.live) |cx| cx.retired() else one.scripts.s.retired();
        c.lua_pushinteger(L0.?, @bitCast(n));
        return 1;
    }

    fn apiCpuIndex(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const one = selfOf(L);
        const name = lua.toSlice(L, 2) orelse return 0;
        const cx = one.scripts.live orelse return 0;
        // The access a memory callback was called for, as fields of `cpu`.
        if (one.scripts.live_mem) |e| {
            if (std.mem.eql(u8, name, "addr")) {
                c.lua_pushinteger(L, @bitCast(e.addr));
                return 1;
            }
            if (std.mem.eql(u8, name, "value")) {
                c.lua_pushinteger(L, @bitCast(e.value));
                return 1;
            }
            if (std.mem.eql(u8, name, "size")) {
                // The bytes that changed at `cpu.addr`, which is where
                // the access landed -- not the width of the instruction's
                // store, which for a bit-band write is the 4-byte window
                // access that moved one byte. `cpu.width` is that.
                c.lua_pushinteger(L, @bitCast(e.len));
                return 1;
            }
            if (std.mem.eql(u8, name, "width")) {
                c.lua_pushinteger(L, e.size);
                return 1;
            }
        }
        if (std.mem.eql(u8, name, "retired")) {
            c.lua_pushinteger(L, @bitCast(cx.retired()));
            return 1;
        }
        const v = cx.reg(name) orelse return 0;
        c.lua_pushinteger(L, @bitCast(v));
        return 1;
    }

    fn apiCpuNewindex(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const one = selfOf(L);
        const name = lua.toSlice(L, 2) orelse return 0;
        const value: u64 = @bitCast(c.luaL_checkinteger(L, 3));
        const cx = one.scripts.live orelse return 0;
        if (std.mem.eql(u8, name, "pc")) {
            cx.setPc(value);
            return 0;
        }
        if (!cx.setReg(name, value)) {
            var msg: [96]u8 = undefined;
            const text = std.fmt.bufPrintZ(&msg, "no register '{s}' to write (see docs/instrumentation.md)", .{name}) catch "no such register";
            _ = c.luaL_error(L, "%s", text.ptr);
        }
        return 0;
    }

    fn apiMemRead(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const one = selfOf(L);
        // mem:read(addr, n) -- called as a method, so arg 1 is `mem`.
        const first: c_int = if (c.lua_type(L, 1) == c.LUA_TTABLE) 2 else 1;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, first));
        const n: u64 = @bitCast(c.luaL_checkinteger(L, first + 1));
        if (n == 0 or n > (1 << 20)) return c.luaL_error(L, "mem:read: 1 to 1048576 bytes, not %d", n);
        const cx = one.scripts.live orelse {
            _ = c.luaL_error(L, "mem:read outside a hook");
            return 0;
        };
        const buf = c.lua_newuserdatauv(L, @intCast(n), 0) orelse return 0;
        const bytes: []u8 = @as([*]u8, @ptrCast(buf))[0..@intCast(n)];
        if (!cx.read(addr, bytes)) {
            var msg: [96]u8 = undefined;
            const text = std.fmt.bufPrintZ(&msg, "mem:read: 0x{x} is not memory ladybug can read (a device is not read by a hook)", .{addr}) catch "mem:read: not memory";
            _ = c.luaL_error(L, "%s", text.ptr);
            return 0;
        }
        _ = c.lua_pushlstring(L, bytes.ptr, bytes.len);
        return 1;
    }

    fn apiMemWrite(L0: ?*State) callconv(.c) c_int {
        const L = L0.?;
        const one = selfOf(L);
        const first: c_int = if (c.lua_type(L, 1) == c.LUA_TTABLE) 2 else 1;
        const addr: u64 = @bitCast(c.luaL_checkinteger(L, first));
        const data = lua.toSlice(L, first + 1) orelse {
            _ = c.luaL_error(L, "mem:write(addr, string)");
            return 0;
        };
        const cx = one.scripts.live orelse {
            _ = c.luaL_error(L, "mem:write outside a hook");
            return 0;
        };
        if (!cx.write(addr, data)) {
            var msg: [96]u8 = undefined;
            const text = std.fmt.bufPrintZ(&msg, "mem:write: 0x{x} is not writable memory", .{addr}) catch "mem:write: not writable memory";
            _ = c.luaL_error(L, "%s", text.ptr);
            return 0;
        }
        return 0;
    }
};
