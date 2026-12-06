//! The calling conventions the fuzzer needs (PLAN.md M28 FZ-3..5): a
//! function's arguments at its entry, its result at the return, the link
//! register and the stack pointer, for each frontend a session runs --
//! by the registers' trace-schema names, so this file knows nothing of a
//! core's internals.
//!
//!   arm-m, arm-a   AAPCS: r0-r3, result r0, lr r14, sp r13 (the Thumb
//!                  bit cleared from addresses)
//!   arm-a64        x0-x7, result x0, lr x30, sp
//!   riscv32/64     a0-a7 (x10-x17), result a0, ra x1, sp x2
//!   mips32         o32: a0-a3 (r4-r7), result v0 (r2), ra r31, sp r29
//!                  (the MIPS16 ISA bit cleared)
//!   xtensa_*       the windowed ABI where the function starts with ENTRY:
//!                  the caller's a(4n+2).. hold the arguments and a(4n) the
//!                  return address with n in its top two bits (n =
//!                  PS.CALLINC at the entry); CALL0's a2.., a0 elsewhere
//!   x86            none (arguments on the stack): `init` returns null.

const std = @import("std");
const emu = @import("../emu.zig");
const fuzz = emu.fuzz;
const Session = @import("../core/session.zig").Session;

pub const Impl = struct {
    s: *Session,
    kind: Kind,
    /// Offsets (and the width) of the argument registers, result, link,
    /// stack pointer in the state.
    args: [8]u32 = @splat(0),
    n_args: u8 = 0,
    result_off: u32 = 0,
    link_off: u32 = 0,
    sp_off: u32 = 0,
    /// Xtensa: the window registers a0 and PS.
    a0: u32 = 0,
    ps: u32 = 0,
    width: u8 = 4,

    const Kind = enum { arm, a64, riscv, mips, xtensa };

    fn reg(regs: []const emu.trace.Reg, name: []const u8) ?emu.trace.Reg {
        for (regs) |r| if (std.mem.eql(u8, r.name, name)) return r;
        return null;
    }

    /// The convention for the session's core, or null where there is
    /// none (x86).
    pub fn init(s: *Session) ?Impl {
        const info = s.traceArch();
        const a = info.arch;
        const regs = info.schema;
        var self = Impl{ .s = s, .kind = undefined };
        const Names = struct { args: []const []const u8, result: []const u8, link: []const u8, sp: []const u8 };
        const names: Names = if (std.mem.eql(u8, a, "arm-m") or std.mem.eql(u8, a, "arm-a")) blk: {
            self.kind = .arm;
            break :blk .{ .args = &.{ "r0", "r1", "r2", "r3" }, .result = "r0", .link = "r14", .sp = "r13" };
        } else if (std.mem.eql(u8, a, "arm-a64")) blk: {
            self.kind = .a64;
            break :blk .{ .args = &.{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" }, .result = "x0", .link = "x30", .sp = "sp" };
        } else if (std.mem.startsWith(u8, a, "riscv")) blk: {
            self.kind = .riscv;
            break :blk .{ .args = &.{ "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17" }, .result = "x10", .link = "x1", .sp = "x2" };
        } else if (std.mem.eql(u8, a, "mips32")) blk: {
            self.kind = .mips;
            break :blk .{ .args = &.{ "r4", "r5", "r6", "r7" }, .result = "r2", .link = "r31", .sp = "r29" };
        } else if (std.mem.startsWith(u8, a, "xtensa")) blk: {
            self.kind = .xtensa;
            self.a0 = @intCast((reg(regs, "a0") orelse return null).offset);
            self.ps = @intCast((reg(regs, "sr230") orelse return null).offset);
            break :blk .{ .args = &.{ "a2", "a3", "a4", "a5", "a6", "a7" }, .result = "a2", .link = "a0", .sp = "a1" };
        } else return null;
        for (names.args, 0..) |n, i| self.args[i] = @intCast((reg(regs, n) orelse return null).offset);
        self.n_args = @intCast(names.args.len);
        self.result_off = @intCast((reg(regs, names.result) orelse return null).offset);
        const l = reg(regs, names.link) orelse return null;
        self.link_off = @intCast(l.offset);
        self.width = @intCast(l.size);
        self.sp_off = @intCast((reg(regs, names.sp) orelse return null).offset);
        return self;
    }

    pub fn abi(self: *Impl) fuzz.Abi {
        return .{ .ctx = self, .vt = &vtable };
    }

    const vtable = fuzz.Abi.VTable{
        .entry = entry,
        .arg = arg,
        .setArg = setArg,
        .result = result,
        .setResult = setResult,
        .sp = spNow,
        .link = linkNow,
        .read = read,
        .cleanPc = cleanPc,
    };

    fn from(ctx: *anyopaque) *Impl {
        return @ptrCast(@alignCast(ctx));
    }

    fn get(self: *Impl, off: u32) u64 {
        const st = self.s.stateBytes();
        return emu.snapfile.readLe(st[off..][0..self.width]);
    }

    fn put(self: *Impl, off: u32, v: u64) void {
        const st = self.s.stateBytes();
        for (0..self.width) |k| st[off + k] = @truncate(v >> @intCast(8 * k));
    }

    /// Xtensa's register `a<n>` of the current window.
    fn xa(self: *Impl, n: u32) u32 {
        return self.a0 + 4 * n;
    }

    fn clean(self: *Impl, addr: u64) u64 {
        return switch (self.kind) {
            .arm, .mips => addr & ~@as(u64, 1),
            else => addr,
        };
    }

    fn cleanPc(ctx: *anyopaque, pc: u64) u64 {
        return from(ctx).clean(pc);
    }

    /// Xtensa: does the function at `pc` start with ENTRY (the windowed
    /// ABI)? op0 = 6, n = 3, m = 0: the low six bits of its first byte
    /// are 0x36.
    fn windowed(self: *Impl, pc: u64) bool {
        var b: [1]u8 = undefined;
        self.s.sys.space.readVirtual(pc, &b) catch return false;
        return b[0] & 0x3f == 0x36;
    }

    fn entry(ctx: *anyopaque) fuzz.Abi.Call {
        const self = from(ctx);
        const sp = self.get(self.sp_off);
        if (self.kind == .xtensa) {
            const pc = self.s.programCounter();
            const n: u8 = if (self.windowed(pc)) @intCast((self.get(self.ps) >> 16) & 3) else 0;
            const raw = self.get(self.xa(4 * @as(u32, n)));
            const ra = if (n == 0) raw else (raw & 0x3fff_ffff) | (pc & 0xc000_0000);
            return .{ .ret_addr = ra, .sp = sp, .window = n };
        }
        return .{ .ret_addr = self.clean(self.get(self.link_off)), .sp = sp };
    }

    fn argOff(self: *Impl, call: fuzz.Abi.Call, i: u8) ?u32 {
        if (self.kind == .xtensa) {
            const n = 4 * @as(u32, call.window) + 2 + i;
            return if (n < 16) self.xa(n) else null;
        }
        return if (i < self.n_args) self.args[i] else null;
    }

    fn arg(ctx: *anyopaque, call: fuzz.Abi.Call, i: u8) u64 {
        const self = from(ctx);
        // Past the registers: on the stack, which nothing here needs.
        const off = self.argOff(call, i) orelse return 0;
        return self.get(off);
    }

    fn setArg(ctx: *anyopaque, call: fuzz.Abi.Call, i: u8, v: u64) void {
        const self = from(ctx);
        const off = self.argOff(call, i) orelse return;
        self.put(off, v);
    }

    fn resultOff(self: *Impl, call: fuzz.Abi.Call) u32 {
        // At the return address the window is the caller's again: the
        // callee's a2 is the caller's a(4n+2).
        if (self.kind == .xtensa) return self.xa(4 * @as(u32, call.window) + 2);
        return self.result_off;
    }

    fn result(ctx: *anyopaque, call: fuzz.Abi.Call) u64 {
        const self = from(ctx);
        return self.get(self.resultOff(call));
    }

    fn setResult(ctx: *anyopaque, call: fuzz.Abi.Call, v: u64) void {
        const self = from(ctx);
        self.put(self.resultOff(call), v);
    }

    fn spNow(ctx: *anyopaque) u64 {
        const self = from(ctx);
        return self.get(self.sp_off);
    }

    fn linkNow(ctx: *anyopaque) ?u64 {
        const self = from(ctx);
        const v = self.get(self.link_off);
        if (self.kind == .xtensa) {
            const pc = self.s.programCounter();
            return (v & 0x3fff_ffff) | (pc & 0xc000_0000);
        }
        // The M profile's EXC_RETURN is no return address.
        if (self.kind == .arm and v >= 0xff00_0000 and self.width == 4) return null;
        return self.clean(v);
    }

    fn read(ctx: *anyopaque, addr: u64, buf: []u8) bool {
        const self = from(ctx);
        self.s.sys.space.readVirtual(addr, buf) catch return false;
        return true;
    }
};

/// The sanitizer for the session's image (PLAN.md M28 FZ-4): its
/// allocators and FreeRTOS's `pxCurrentTCB` by symbol, its executable
/// sections. `funcs` and `code` receive what it borrows (the caller
/// frees them after it).
pub fn sanitizer(gpa: std.mem.Allocator, s: *Session, abi: fuzz.Abi, funcs: *[]emu.sanitizer.Func, code: *[][2]u64) !*emu.sanitizer.Sanitizer {
    const San = emu.sanitizer;
    var list: std.ArrayList(San.Func) = .empty;
    errdefer list.deinit(gpa);
    for (San.Func.known) |k| if (s.symbol(k.name)) |addr| {
        var f = k.func;
        f.addr = abi.cleanPc(addr);
        try list.append(gpa, f);
    };
    funcs.* = try list.toOwnedSlice(gpa);
    code.* = try San.codeRanges(gpa, s.image.bytes);
    const impl: *Impl = @ptrCast(@alignCast(abi.ctx));
    const p = try gpa.create(San.Sanitizer);
    p.* = San.Sanitizer.init(gpa, &s.sys.space, abi, .{
        .funcs = funcs.*,
        .code = code.*,
        // FreeRTOS's running task; ESP-IDF's FreeRTOS has one per core
        // (`pxCurrentTCBs[]`), and a fuzzer drives core 0.
        .current_tcb = s.symbol("pxCurrentTCB") orelse s.symbol("pxCurrentTCBs"),
        .tcb_stack_offset = if (impl.width == 8) 96 else 48,
        .ptr_size = impl.width,
    }, null, noStop);
    return p;
}

fn noStop(_: ?*anyopaque) void {}

/// The sanitizer on a session outside a fuzzer (`emu --sanitize`, a
/// replay): its memory hook, its function hooks chained after the
/// engine's own `on_pc`, a finding stopping the run. `chain` must outlive
/// the session's runs. Single core only.
pub const Attached = struct {
    prev: ?emu.engine.BlockHook = null,
    san: *emu.sanitizer.Sanitizer,
    abi: fuzz.Abi,

    fn onPc(ctx: ?*anyopaque, pc: u64) void {
        const self: *Attached = @ptrCast(@alignCast(ctx.?));
        if (self.prev) |h| h.func(h.ctx, pc);
        self.san.onPc(self.abi.cleanPc(pc));
    }

    fn stop(ctx: ?*anyopaque) void {
        const s: *Session = @ptrCast(@alignCast(ctx.?));
        s.requestStop();
    }
};

pub fn attach(s: *Session, san: *emu.sanitizer.Sanitizer, chain: *Attached) !void {
    if (s.coreCount() > 1) return error.UnsupportedArch;
    try s.sys.space.addHook(san.hook());
    san.stop = .{ .ctx = s, .func = Attached.stop };
    switch (s.core) {
        inline else => |*c| {
            chain.prev = c.engine.on_pc;
            c.engine.on_pc = .{ .ctx = chain, .func = Attached.onPc };
        },
    }
}

/// The compare functions the image has symbols for (FZ-3's function
/// compares), into `out`.
pub fn cmpFuncs(gpa: std.mem.Allocator, s: *Session, abi: fuzz.Abi) ![]fuzz.CmpFunc {
    var list: std.ArrayList(fuzz.CmpFunc) = .empty;
    errdefer list.deinit(gpa);
    const Ctx = struct { gpa: std.mem.Allocator, list: *std.ArrayList(fuzz.CmpFunc), abi: fuzz.Abi, failed: bool = false };
    var c = Ctx{ .gpa = gpa, .list = &list, .abi = abi };
    s.image.eachSymbol(&c, struct {
        fn each(ctx: *Ctx, sym: @import("../core/loader.zig").Image.Symbol) void {
            const kind = fuzz.CmpFunc.kindOf(sym.name) orelse return;
            const addr = ctx.abi.cleanPc(sym.addr);
            for (ctx.list.items) |f| if (f.addr == addr) return;
            ctx.list.append(ctx.gpa, .{ .addr = addr, .kind = kind }) catch {
                ctx.failed = true;
            };
        }
    }.each);
    if (c.failed) return error.OutOfMemory;
    return list.toOwnedSlice(gpa);
}
