//! `ladybug triage` (PLAN.md M28 RH-4): what a firmware image is, without
//! running it -- the rehost skill's first step. Architecture, base, entry
//! and vector table (M17's detection and base finder, through
//! `identify.open`), the RTOS and SDK with their versions, the compiler,
//! the interesting strings, the library functions `identify` names, and
//! the static device map: which functions touch which device registers.
//!
//! The device map is constant propagation over the frontends' own lifted
//! IR. Each function (the image's symbols, identify's names, the vector
//! table, the entry, and every call target found on the way) is walked
//! block by block from its entry; a block is lifted with `Session.liftAt`
//! on a machine made in memory for the image, and its IR is evaluated over
//! known-or-unknown values: constants, the interpreter's own folding of
//! every pure op (`interp.evalScalar`), loads from the image's read-only
//! bytes (literal pools, const tables) as the values there, and the
//! registers a predecessor left known (a merge keeps what all agree on).
//! A guest load or store whose address is then a constant in device space
//! is an access. A call (a block that writes its own end to the link
//! register) adds its target as a function and continues at the return
//! with only the callee-saved registers kept. What is not found: an
//! address computed from memory or arguments (a HAL handle's `Instance`),
//! code reached only through tables or pointers.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const loader = @import("../core/loader.zig");
const identify = @import("identify.zig");
const svd = @import("svd.zig");
const agent_json = @import("../frontend/agent_json.zig");
const session_mod = @import("../core/session.zig");
const ir = @import("../ir.zig");
const interp = ir.interp;
const op = ir.op;

pub const schema = "ladybug.triage/1";

// -- the abstract machine -----------------------------------------------------

/// How the device map reads the frontend's state: which globals are the
/// pc, the link register and the registers a call preserves.
pub const Regs = struct {
    /// The general registers tracked (state offsets), `pc` and `link`
    /// among them.
    offsets: []const u32,
    pc: usize,
    link: usize,
    /// Indices into `offsets` a call leaves as they were.
    saved: []const usize,
    /// Code addresses have the Thumb bit.
    thumb: bool,
    /// The return-value register's index.
    ret: usize,
    /// The argument registers' indices.
    args: []const usize = &.{},
};

const MAX_REGS = 40;

fn regsFor(gpa: Allocator, arch: []const u8, schema_regs: []const @import("../emu/trace.zig").Reg) !?Regs {
    const Want = struct { names: []const []const u8, pc: []const u8, link: []const u8, saved: []const []const u8, thumb: bool, ret: []const u8, args: []const []const u8 };
    const w: Want = if (std.mem.eql(u8, arch, "arm-m")) .{
        .names = &.{ "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" },
        .pc = "r15",
        .link = "r14",
        .saved = &.{ "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r13" },
        .thumb = true,
        .ret = "r0",
        .args = &.{ "r0", "r1", "r2", "r3" },
    } else if (std.mem.startsWith(u8, arch, "riscv")) .{
        .names = &.{ "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "x31", "pc" },
        .pc = "pc",
        .link = "x1",
        .saved = &.{ "x2", "x3", "x4", "x8", "x9", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27" },
        .thumb = false,
        .ret = "x10",
        .args = &.{ "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17" },
    } else if (std.mem.eql(u8, arch, "arm-a")) .{
        // A32 (PLAN.md M33 FT-7): BL writes lr, AAPCS.
        .names = &.{ "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" },
        .pc = "r15",
        .link = "r14",
        .saved = &.{ "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r13" },
        .thumb = false,
        .ret = "r0",
        .args = &.{ "r0", "r1", "r2", "r3" },
    } else if (std.mem.eql(u8, arch, "arm-a64")) .{
        // AArch64: BL writes x30, AAPCS64.
        .names = &.{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp", "pc" },
        .pc = "pc",
        .link = "x30",
        .saved = &.{ "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "sp" },
        .thumb = false,
        .ret = "x0",
        .args = &.{ "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" },
    } else if (std.mem.eql(u8, arch, "mips32")) .{
        // MIPS32 o32: JAL/JALR write ra the address past the delay slot,
        // which ends the block.
        .names = &.{ "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "pc" },
        .pc = "pc",
        .link = "r31",
        .saved = &.{ "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r28", "r29", "r30" },
        .thumb = false,
        .ret = "r2",
        .args = &.{ "r4", "r5", "r6", "r7" },
    } else return null;
    var offs = try gpa.alloc(u32, w.names.len);
    var r = Regs{ .offsets = offs, .pc = 0, .link = 0, .saved = &.{}, .thumb = w.thumb, .ret = 0 };
    for (w.names, 0..) |n, i| {
        const reg = for (schema_regs) |sr| {
            if (std.mem.eql(u8, sr.name, n)) break sr;
        } else return null;
        offs[i] = reg.offset;
        if (std.mem.eql(u8, n, w.pc)) r.pc = i;
        if (std.mem.eql(u8, n, w.link)) r.link = i;
        if (std.mem.eql(u8, n, w.ret)) r.ret = i;
    }
    var saved = try gpa.alloc(usize, w.saved.len);
    for (w.saved, 0..) |n, k| saved[k] = for (w.names, 0..) |m, i| {
        if (std.mem.eql(u8, n, m)) break i;
    } else unreachable;
    r.saved = saved;
    var args = try gpa.alloc(usize, w.args.len);
    for (w.args, 0..) |n, k| args[k] = for (w.names, 0..) |m, i| {
        if (std.mem.eql(u8, n, m)) break i;
    } else unreachable;
    r.args = args;
    return r;
}

pub const State = [MAX_REGS]?u64;
const unknown: State = @splat(null);

/// The distinct entry states a function's direct calls give it.
const MAX_CTX = 4;
const Ctxs = struct {
    n: u8 = 0,
    s: [MAX_CTX]State = undefined,

    fn add(self: *Ctxs, st: *const State) void {
        for (self.s[0..self.n]) |*x| if (std.mem.eql(?u64, x, st)) return;
        if (self.n < MAX_CTX) {
            self.s[self.n] = st.*;
            self.n += 1;
            return;
        }
        // Too many: one state, what they all agree on.
        var k: usize = 1;
        while (k < self.n) : (k += 1) _ = meet(&self.s[0], &self.s[k]);
        _ = meet(&self.s[0], st);
        self.n = 1;
    }

    fn eql(self: *const Ctxs, other: *const Ctxs) bool {
        if (self.n != other.n) return false;
        for (self.s[0..self.n], other.s[0..other.n]) |*x, *y| if (!std.mem.eql(?u64, x, y)) return false;
        return true;
    }
};

fn meet(into: *State, other: *const State) bool {
    var changed = false;
    for (into, other) |*a, b| {
        if (a.*) |x| if (b == null or b.? != x) {
            a.* = null;
            changed = true;
        };
    }
    return changed;
}

/// Where device registers are.
pub const Layout = enum {
    /// ARMv7-M's peripheral region, the external device region's start
    /// (FSMC/FMC registers) and the system region (the private peripheral
    /// bus's SysTick, NVIC, SCB; a vendor's ROM table, an nRF's FICR
    /// alias).
    cortex_m,
    /// The ESP32-C3's peripheral space.
    esp32c3,
    /// MIPS32: KSEG1 (uncached, 0xa0000000-0xbfffffff) outside the
    /// image's own memory, which is where a bare-metal or boot-loader MIPS
    /// image reaches its devices (a Malta's UART at 0xb80003f8).
    mips,
    /// Anything outside the image's own segments.
    outside_image,

    pub fn isDevice(self: Layout, mem: identify.Mem, segs_end: []const [2]u64, addr: u64) bool {
        _ = mem;
        return switch (self) {
            .cortex_m => (addr >= 0x4000_0000 and addr < 0x6000_0000) or (addr >= 0xa000_0000 and addr < 0xa000_1000) or
                (addr >= 0xe000_0000 and addr < 0x1_0000_0000),
            .esp32c3 => addr >= 0x6000_0000 and addr < 0x600d_1000,
            .mips => addr >= 0xa000_0000 and addr < 0xc000_0000 and for (segs_end) |s| {
                const lo = s[0] & 0x1fff_ffff;
                if ((addr & 0x1fff_ffff) >= lo and (addr & 0x1fff_ffff) < lo + (s[1] - s[0])) break false;
            } else true,
            .outside_image => for (segs_end) |s| {
                if (addr >= s[0] and addr < s[1]) break false;
            } else true,
        };
    }
};

/// What constant-address stores write to one RAM location.
pub const RamVal = struct { size: u8, value: u64, conflict: bool = false };

const Store = struct { addr: u64, size: u8, value: ?u64 };

pub const Access = struct {
    func: u64,
    pc: u64,
    addr: u64,
    size: u8,
    write: bool,
    value: ?u64,
};

const Exit = struct { pc: ?u64, state: State, call: bool };

/// The image as the walker reads it: bytes, and which are constant.
pub const Image = struct {
    mem: identify.Mem,
    /// Segments whose bytes are what the code reads at run time (not
    /// writable: code, literal pools, const data).
    ro: []const loader.Segment,
    /// [start, end) of every segment with its .bss.
    spans: []const [2]u64,
    big: bool = false,
    /// RAM words that every constant-address store writes with one value
    /// (the previous pass's), read as that value.
    ram: ?*const std.AutoHashMapUnmanaged(u64, RamVal) = null,

    fn constLoad(self: Image, addr: u64, mem: op.MemOp) ?u64 {
        const n = mem.size.bytes();
        if (n > 8) return null;
        const b = (identify.Mem{ .segs = self.ro }).read(addr, n) orelse {
            const r = self.ram orelse return null;
            const v = r.get(addr) orelse return null;
            if (v.conflict or v.size != n) return null;
            return v.value;
        };
        var v: u64 = 0;
        if (mem.endian == .big) {
            for (b) |x| v = v << 8 | x;
        } else {
            var i: usize = n;
            while (i > 0) {
                i -= 1;
                v = v << 8 | b[i];
            }
        }
        if (mem.signed and n < 8) {
            const sh: u6 = @intCast(64 - @as(u32, n) * 8);
            v = @bitCast(@as(i64, @bitCast(v << sh)) >> sh);
        }
        return v;
    }
};

/// Evaluate one lifted block from `in`: its exits and the device accesses
/// it makes (appended to `acc`, attributed to `func`).
fn walkBlock(gpa: Allocator, b: *const ir.Block, in: *const State, regs: Regs, img: Image, layout: Layout, func: u64, acc: *std.ArrayList(Access), exits: *std.ArrayList(Exit), ptrs: *std.ArrayList(u64), stores: *std.ArrayList(Store)) !void {
    const temps = b.temps.items;
    var vals = try gpa.alloc(?u64, temps.len);
    defer gpa.free(vals);
    var gidx = try gpa.alloc(?u8, temps.len);
    defer gpa.free(gidx);
    for (temps, 0..) |t, i| {
        gidx[i] = null;
        vals[i] = switch (t.kind) {
            .constant => t.value,
            .global => blk: {
                for (regs.offsets, 0..) |o, k| if (o == t.offset and t.ty != .v128) {
                    gidx[i] = @intCast(k);
                    break :blk in[k];
                };
                break :blk null;
            },
            else => null,
        };
    }
    var log: std.ArrayList(u32) = .empty;
    defer log.deinit(gpa);
    var pending: std.AutoHashMapUnmanaged(u32, usize) = .empty;
    defer pending.deinit(gpa);
    var link_written = false;
    var cur_pc: u64 = b.pc;

    const set = struct {
        fn f(g: Allocator, v: []?u64, l: *std.ArrayList(u32), ref: op.TempRef, x: ?u64) !void {
            if (ref.isNone()) return;
            v[ref.index()] = x;
            try l.append(g, @intCast(ref.index()));
        }
    }.f;

    for (b.insts.items) |*inst| {
        const shape = op.shapeOf(inst.op);
        switch (inst.op) {
            .insn_start => cur_pc = inst.imm,
            .set_label => {
                if (pending.fetchRemove(@intCast(inst.label.index()))) |kv| {
                    for (log.items[kv.value..]) |t| vals[t] = if (temps[t].kind == .constant) temps[t].value else null;
                }
            },
            .br, .brcond => {
                const l: u32 = @intCast(inst.label.index());
                if (b.labels.items[l].at) |at| {
                    // A backward branch: a loop inside the block. What it
                    // writes is not known on the way round.
                    _ = at;
                    for (temps, 0..) |t, i| if (t.kind != .constant) {
                        vals[i] = null;
                    };
                } else {
                    const g = try pending.getOrPut(gpa, l);
                    if (!g.found_existing or g.value_ptr.* > log.items.len) g.value_ptr.* = log.items.len;
                }
            },
            .goto_tb, .exit_tb, .lookup_and_goto_ptr => {
                var out = in.*;
                for (temps, 0..) |_, i| if (gidx[i]) |k| {
                    out[k] = vals[i];
                };
                var e = Exit{ .pc = out[regs.pc], .state = out, .call = false };
                if (link_written) if (out[regs.link]) |l| {
                    e.call = (l & ~@as(u64, 1)) == b.pc_end;
                };
                try exits.append(gpa, e);
            },
            .guest_ld, .guest_ld_excl => {
                const addr = vals[inst.args[0].index()];
                var v: ?u64 = null;
                if (addr) |x| {
                    if (layout.isDevice(img.mem, img.spans, x)) {
                        try acc.append(gpa, .{ .func = func, .pc = cur_pc, .addr = x, .size = inst.mem.size.bytes(), .write = false, .value = null });
                    } else v = img.constLoad(x, inst.mem);
                }
                try set(gpa, vals, &log, inst.dst, if (v) |x| x & inst.ty.mask() else null);
            },
            .guest_st, .guest_st_cond => {
                const addr = vals[inst.args[0].index()];
                if (addr) |x| {
                    const val = vals[inst.args[1].index()];
                    if (layout.isDevice(img.mem, img.spans, x)) {
                        try acc.append(gpa, .{ .func = func, .pc = cur_pc, .addr = x, .size = inst.mem.size.bytes(), .write = true, .value = val });
                    } else try stores.append(gpa, .{ .addr = x, .size = inst.mem.size.bytes(), .value = if (val) |v| v & inst.ty.mask() else null });
                }
                if (shape.dst) try set(gpa, vals, &log, inst.dst, null);
            },
            .call => {
                // A code address handed to a helper is where an indirect
                // branch goes (Thumb's BLX/BX through a register: the
                // interworking helper writes the pc): a function.
                if (regs.thumb) for (inst.args[0..shape.args]) |arg| {
                    if (arg.isNone()) continue;
                    if (vals[arg.index()]) |v| if (v & 1 == 1 and img.mem.contains(v & ~@as(u64, 1))) try ptrs.append(gpa, v & ~@as(u64, 1));
                };
                // A helper may write any state behind the IR's back -- but
                // not the link register (BLX writes it in the IR).
                for (temps, 0..) |t, i| if (t.kind == .global and !(gidx[i] != null and gidx[i].? == regs.link)) {
                    vals[i] = null;
                };
                if (shape.dst) try set(gpa, vals, &log, inst.dst, null);
            },
            else => {
                if (!shape.dst) {
                    if (inst.op == .st) {
                        // A raw state store over a tracked register.
                        for (temps, 0..) |_, i| if (gidx[i]) |k| if (regs.offsets[k] == inst.imm) {
                            vals[i] = null;
                        };
                    }
                    continue;
                }
                var x: ?u64 = null;
                if (inst.op == .movi) {
                    x = inst.imm & inst.ty.mask();
                } else if (interp.isFoldable(inst.op) and inst.ty != .v128) {
                    var raw: [op.MAX_ARGS]u64 = @splat(0);
                    var all = true;
                    for (0..shape.args) |k| {
                        const a = inst.args[k];
                        if (a.isNone()) continue;
                        if (vals[a.index()]) |v| raw[k] = v else {
                            all = false;
                            break;
                        }
                    }
                    if (all) x = interp.evalScalar(inst, raw) & inst.ty.mask();
                }
                try set(gpa, vals, &log, inst.dst, x);
                if (!inst.dst2.isNone()) try set(gpa, vals, &log, inst.dst2, null);
                if (gidx[inst.dst.index()]) |k| if (k == regs.link) {
                    link_written = true;
                };
            },
        }
    }
}

pub const Func = struct {
    addr: u64,
    name: []const u8,
    source: Source,
    blocks: u32 = 0,
    calls: u32 = 0,
    /// The return register's value where every return agrees, if one.
    ret: ?u64 = null,
    ret_known: bool = false,

    pub const Source = enum { symbol, identify, vector, entry, call, pointer };
};

pub const Map = struct {
    arena: std.heap.ArenaAllocator,
    funcs: std.ArrayList(Func) = .empty,
    accesses: std.ArrayList(Access) = .empty,
    blocks: u64 = 0,
    lift_failures: u64 = 0,
    truncated: bool = false,
    layout: Layout = .outside_image,
    /// Passes the interprocedural propagation took.
    passes: u32 = 0,

    pub fn deinit(self: *Map) void {
        self.arena.deinit();
    }

    pub fn func(self: *const Map, addr: u64) ?*const Func {
        for (self.funcs.items) |*f| if (f.addr == addr) return f;
        return null;
    }
};

pub const MapOptions = struct {
    /// Blocks lifted per pass at most.
    max_blocks: u64 = 200_000,
    /// Interprocedural passes at most (1: within functions only).
    passes: u32 = 4,
    per_func: u32 = 4096,
    insns_per_block: u32 = 48,
};

pub const Root = struct { addr: u64, name: []const u8, source: Func.Source };

/// Walk every function from `roots` (and what they call).
pub fn deviceMap(gpa: Allocator, s: *session_mod.Session, regs: Regs, img: Image, layout: Layout, roots: []const Root, opts: MapOptions) !Map {
    var m = Map{ .arena = .init(gpa), .layout = layout };
    errdefer m.deinit();
    const a = m.arena.allocator();
    var index: std.AutoHashMapUnmanaged(u64, u32) = .empty;
    for (roots) |r| {
        const at = r.addr & if (regs.thumb) ~@as(u64, 1) else ~@as(u64, 0);
        if (index.contains(at) or !img.mem.contains(at)) continue;
        try index.put(a, at, @intCast(m.funcs.items.len));
        try m.funcs.append(a, .{ .addr = at, .name = r.name, .source = r.source });
    }
    var exits: std.ArrayList(Exit) = .empty;
    defer exits.deinit(gpa);
    var states: std.AutoHashMapUnmanaged(u64, State) = .empty;
    defer states.deinit(gpa);
    var work: std.ArrayList(u64) = .empty;
    defer work.deinit(gpa);
    var seen_acc: std.AutoHashMapUnmanaged([3]u64, void) = .empty;
    defer seen_acc.deinit(gpa);
    var acc: std.ArrayList(Access) = .empty;
    defer acc.deinit(gpa);
    var ptrs: std.ArrayList(u64) = .empty;
    defer ptrs.deinit(gpa);
    var stores: std.ArrayList(Store) = .empty;
    defer stores.deinit(gpa);
    // Flow-insensitive RAM constants: built from one pass's stores, read by
    // the next pass's loads.
    var ram_now: std.AutoHashMapUnmanaged(u64, RamVal) = .empty;
    defer ram_now.deinit(gpa);
    var ram_next: std.AutoHashMapUnmanaged(u64, RamVal) = .empty;
    defer ram_next.deinit(gpa);
    var img_p = img;
    img_p.ram = &ram_now;
    // Interprocedural: a function is walked once per distinct state of the
    // argument registers its direct calls give it (up to MAX_CTX, then the
    // one state they all agree on); one pass finds the calls, the next
    // uses them, until nothing changes. A function reached any other way
    // (a vector, a pointer, the entry) is walked with unknown arguments.
    var entry_states: std.AutoHashMapUnmanaged(u64, Ctxs) = .empty;
    defer entry_states.deinit(gpa);
    var next_states: std.AutoHashMapUnmanaged(u64, Ctxs) = .empty;
    defer next_states.deinit(gpa);
    var pass: u32 = 0;
    const pass_blocks = opts.max_blocks;
    while (pass < opts.passes) : (pass += 1) {
        next_states.clearRetainingCapacity();
        ram_next.clearRetainingCapacity();
        const pass_start = m.blocks;
        var fi: usize = 0;
        while (fi < m.funcs.items.len) : (fi += 1) {
            if (m.blocks - pass_start >= pass_blocks) {
                m.truncated = true;
                break;
            }
            const entry = m.funcs.items[fi].addr;
            const src = m.funcs.items[fi].source;
            const by_args = src == .call or src == .symbol or src == .identify;
            const one = Ctxs{ .n = 1, .s = .{unknown} ++ @as([MAX_CTX - 1]State, undefined) };
            const ctxs = if (by_args) entry_states.get(entry) orelse one else one;
            var visits: u32 = 0;
            var ret: ?u64 = null;
            var ret_conflict = false;
            var ret_seen = false;
            for (ctxs.s[0..ctxs.n]) |cs| {
                states.clearRetainingCapacity();
                work.clearRetainingCapacity();
                try states.put(gpa, entry, cs);
                try work.append(gpa, entry);
                while (work.pop()) |pc| {
                    if (visits >= opts.per_func or m.blocks - pass_start >= pass_blocks) {
                        m.truncated = true;
                        break;
                    }
                    visits += 1;
                    m.blocks += 1;
                    const in = states.get(pc).?;
                    var block = ir.Block.init(gpa);
                    defer block.deinit();
                    s.liftAt(pc, opts.insns_per_block, &block) catch {
                        m.lift_failures += 1;
                        continue;
                    };
                    exits.clearRetainingCapacity();
                    acc.clearRetainingCapacity();
                    ptrs.clearRetainingCapacity();
                    stores.clearRetainingCapacity();
                    walkBlock(gpa, &block, &in, regs, img_p, layout, entry, &acc, &exits, &ptrs, &stores) catch |e| switch (e) {
                        error.OutOfMemory => return e,
                    };
                    for (stores.items) |x| {
                        const g = try ram_next.getOrPut(gpa, x.addr);
                        if (!g.found_existing) {
                            g.value_ptr.* = .{ .size = x.size, .value = x.value orelse 0, .conflict = x.value == null };
                        } else if (g.value_ptr.size != x.size or x.value == null or g.value_ptr.value != x.value.?) g.value_ptr.conflict = true;
                    }
                    for (ptrs.items) |at| if (!index.contains(at)) {
                        try index.put(a, at, @intCast(m.funcs.items.len));
                        try m.funcs.append(a, .{ .addr = at, .name = "", .source = .pointer });
                    };
                    for (acc.items) |x| {
                        const g = try seen_acc.getOrPut(gpa, .{ entry, x.pc, x.addr | (@as(u64, @intFromBool(x.write)) << 63) });
                        if (!g.found_existing) try m.accesses.append(a, x);
                    }
                    for (exits.items) |e| {
                        var next: ?u64 = e.pc;
                        var st = e.state;
                        if (e.call) {
                            m.funcs.items[fi].calls += 1;
                            if (e.pc) |t| {
                                const at = t & if (regs.thumb) ~@as(u64, 1) else ~@as(u64, 0);
                                if (!index.contains(at) and img.mem.contains(at)) {
                                    try index.put(a, at, @intCast(m.funcs.items.len));
                                    try m.funcs.append(a, .{ .addr = at, .name = "", .source = .call });
                                }
                                var args = unknown;
                                for (regs.args) |k| args[k] = st[k];
                                const g = try next_states.getOrPut(gpa, at);
                                if (!g.found_existing) g.value_ptr.* = .{};
                                g.value_ptr.add(&args);
                            }
                            // Back at the return, with what a call preserves.
                            next = block.pc_end;
                            var kept = unknown;
                            for (regs.saved) |k| kept[k] = st[k];
                            st = kept;
                        } else if (e.pc) |t| {
                            const at = t & if (regs.thumb) ~@as(u64, 1) else ~@as(u64, 0);
                            // A jump to another function: a tail call.
                            if (at != entry and index.contains(at)) next = null;
                        } else {
                            // A return, or a jump through a register.
                            ret_seen = true;
                            if (st[regs.ret]) |v| {
                                if (ret != null and ret.? != v) ret_conflict = true;
                                ret = v;
                            } else ret_conflict = true;
                        }
                        const n = next orelse continue;
                        const at = n & if (regs.thumb) ~@as(u64, 1) else ~@as(u64, 0);
                        if (!img.mem.contains(at)) continue;
                        st[regs.pc] = null;
                        const g = try states.getOrPut(gpa, at);
                        if (!g.found_existing) {
                            g.value_ptr.* = st;
                            try work.append(gpa, at);
                        } else if (meet(g.value_ptr, &st)) try work.append(gpa, at);
                    }
                }
            }
            m.funcs.items[fi].blocks = visits;
            if (ret_seen and !ret_conflict and ret != null) {
                m.funcs.items[fi].ret = ret;
                m.funcs.items[fi].ret_known = true;
            }
        }
        // Did any function's arguments, or any RAM word, become known?
        var changed = false;
        var rit = ram_next.iterator();
        while (rit.next()) |kv| {
            const old = ram_now.get(kv.key_ptr.*) orelse {
                if (!kv.value_ptr.conflict) changed = true;
                continue;
            };
            if (old.conflict != kv.value_ptr.conflict or old.value != kv.value_ptr.value) changed = true;
        }
        std.mem.swap(std.AutoHashMapUnmanaged(u64, RamVal), &ram_now, &ram_next);
        var it = next_states.iterator();
        while (it.next()) |kv| {
            const old = entry_states.get(kv.key_ptr.*) orelse {
                changed = true;
                continue;
            };
            if (!old.eql(kv.value_ptr)) changed = true;
        }
        m.passes = pass + 1;
        if (!changed) break;
        std.mem.swap(std.AutoHashMapUnmanaged(u64, Ctxs), &entry_states, &next_states);
    }
    return m;
}

/// A machine to lift `t`'s code on: its architecture and one memory
/// region per 1 MiB-aligned span of its segments.
pub fn machineText(a: Allocator, t: *const identify.Target, alias: ?u64) !?[]u8 {
    const arch_cpu: [2][]const u8 = switch (t.isas[0]) {
        .thumb => .{ "armv7m", "cortex-m4" },
        .riscv32 => .{ "rv32imac", "rv32" },
        .riscv64 => .{ "rv64imac", "rv64" },
        .arm => .{ "armv7a", "cortex-a15" },
        .aarch64 => .{ "armv8a", "cortex-a57" },
        .mips => .{ "mips32r2", "24kc" },
        .mipsel => .{ "mips32r2el", "24kc" },
        else => return null,
    };
    // MIPS runs from KSEG0/KSEG1: the memory is at the physical address.
    const phys: u64 = if (t.isas[0] == .mips or t.isas[0] == .mipsel) 0x1fff_ffff else std.math.maxInt(u64);
    var spans: std.ArrayList([2]u64) = .empty;
    for (t.image.segments) |sg| {
        const lo = (sg.addr & phys) & ~@as(u64, 0xfffff);
        const hi = std.mem.alignForward(u64, (sg.addr & phys) + sg.data.len + sg.zero_len, 0x100000);
        try spans.append(a, .{ lo, hi });
    }
    std.mem.sort([2]u64, spans.items, {}, struct {
        fn lt(_: void, x: [2]u64, y: [2]u64) bool {
            return x[0] < y[0];
        }
    }.lt);
    var merged: std.ArrayList([2]u64) = .empty;
    for (spans.items) |sp| {
        if (merged.items.len > 0 and sp[0] <= merged.items[merged.items.len - 1][1]) {
            const last = &merged.items[merged.items.len - 1];
            last[1] = @max(last[1], sp[1]);
        } else try merged.append(a, sp);
    }
    var w: Io.Writer.Allocating = .init(a);
    try w.writer.print("{{\"name\": \"triage\", \"arch\": \"{s}\", \"cpu\": \"{s}\", \"unmapped\": \"log\", \"memory\": [", .{ arch_cpu[0], arch_cpu[1] });
    // The flash: the span holding the entry (a flat image's base).
    var flash: usize = 0;
    for (merged.items, 0..) |sp, i| if ((t.image.entry & phys) >= sp[0] and (t.image.entry & phys) < sp[1]) {
        flash = i;
    };
    for (merged.items, 0..) |sp, i| {
        try w.writer.print("{s}{{\"name\": \"m{d}\", \"kind\": \"ram\", \"base\": \"0x{x}\", \"size\": \"0x{x}\"}}", .{ if (i > 0) ", " else "", i, sp[0], sp[1] - sp[0] });
    }
    if (alias) |target_base| try w.writer.print(", {{\"name\": \"boot_alias\", \"kind\": \"alias\", \"base\": \"0x0\", \"size\": \"0x{x}\", \"target\": \"0x{x}\"}}", .{ merged.items[flash][1] - merged.items[flash][0], target_base });
    try w.writer.print("], \"flash\": \"m{d}\"", .{flash});
    if (t.vector_table) |v| try w.writer.print(", \"vector_table\": \"0x{x}\"", .{v});
    try w.writer.writeAll("}");
    return try w.toOwnedSlice();
}

// -- facts --------------------------------------------------------------------

pub const Str = struct { addr: u64, text: []const u8 };

/// Printable runs of at least `min` bytes, in every segment.
pub fn strings(a: Allocator, segs: []const loader.Segment, min: usize) ![]Str {
    var out: std.ArrayList(Str) = .empty;
    for (segs) |sg| {
        var i: usize = 0;
        const d = sg.data;
        while (i < d.len) {
            var j = i;
            while (j < d.len and (std.ascii.isPrint(d[j]) or d[j] == '\t' or d[j] == '\n' or d[j] == '\r')) : (j += 1) {}
            if (j - i >= min) try out.append(a, .{ .addr = sg.addr + i, .text = d[i..j] });
            i = j + 1;
        }
    }
    return out.items;
}

fn interesting(s: []const u8) ?[]const u8 {
    const lc_buf_len = 96;
    var buf: [lc_buf_len]u8 = undefined;
    const n = @min(s.len, lc_buf_len);
    const lc = std.ascii.lowerString(buf[0..n], s[0..n]);
    const words = [_][2][]const u8{
        .{ "version", "version" }, .{ "copyright", "copyright" }, .{ "(c)", "copyright" },   .{ "error", "error" },
        .{ "fail", "error" },      .{ "assert", "error" },        .{ "panic", "error" },     .{ "http", "url" },
        .{ "rtos", "rtos" },       .{ "kernel", "rtos" },         .{ "task", "rtos" },       .{ "boot", "boot" },
        .{ "esp-idf", "sdk" },     .{ "zephyr", "rtos" },         .{ "password", "secret" }, .{ "key", "secret" },
        .{ ".c", "source" },       .{ "uart", "device" },         .{ "usb", "device" },      .{ "wifi", "device" },
    };
    for (words) |wd| if (std.mem.indexOf(u8, lc, wd[0]) != null) return wd[1];
    if (std.mem.indexOfScalar(u8, s, '%') != null) return "format";
    // A version number: v1.2, 2.5.0, 2v25.
    var i: usize = 0;
    while (i + 2 < s.len) : (i += 1) {
        if (std.ascii.isDigit(s[i]) and (s[i + 1] == '.' or s[i + 1] == 'v') and std.ascii.isDigit(s[i + 2])) return "version";
    }
    return null;
}

/// The first `[0-9][0-9A-Za-z._-]*` after `prefix` in `s`.
fn versionAfter(s: []const u8, prefix: []const u8) ?[]const u8 {
    const at = std.mem.indexOf(u8, s, prefix) orelse return null;
    var i = at + prefix.len;
    while (i < s.len and (s[i] == ' ' or s[i] == 'v' or s[i] == 'V' or s[i] == ':' or s[i] == '(')) : (i += 1) {}
    if (i < s.len and (s[i - 1] == 'v' or s[i - 1] == 'V') and i > at + prefix.len) i -= 1;
    var j = i;
    while (j < s.len and (std.ascii.isAlphanumeric(s[j]) or s[j] == '.' or s[j] == '-' or s[j] == '_')) : (j += 1) {}
    if (j == i) return null;
    if (!std.ascii.isDigit(s[i]) and !(j > i + 1 and std.ascii.isDigit(s[i + 1]))) return null;
    return s[i..j];
}

pub const Finding = struct {
    kind: []const u8, // "rtos", "sdk", "library", "compiler"
    name: []const u8,
    version: ?[]const u8 = null,
    /// Where the version came from: `string`, `elf_comment`,
    /// `esp_app_desc`, `function_return` (what the SDK's version function
    /// returns), or `signatures` (the database's closest version: a guess).
    version_from: ?[]const u8 = null,
    evidence: std.ArrayList([]const u8) = .empty,
};

const Facts = struct {
    a: Allocator,
    list: std.ArrayList(Finding) = .empty,

    fn get(self: *Facts, kind: []const u8, name: []const u8) !*Finding {
        for (self.list.items) |*f| if (std.mem.eql(u8, f.name, name) and std.mem.eql(u8, f.kind, kind)) return f;
        try self.list.append(self.a, .{ .kind = kind, .name = name });
        return &self.list.items[self.list.items.len - 1];
    }

    fn add(self: *Facts, kind: []const u8, name: []const u8, version: ?[]const u8, comptime fmt: []const u8, args: anytype) !void {
        const f = try self.get(kind, name);
        if (f.version == null and version != null) {
            f.version = version;
            f.version_from = if (std.mem.startsWith(u8, fmt, "string")) "string" else if (std.mem.startsWith(u8, fmt, ".comment")) "elf_comment" else if (std.mem.startsWith(u8, fmt, "esp_app_desc")) "esp_app_desc" else if (std.mem.startsWith(u8, fmt, "HAL_GetHalVersion")) "function_return" else null;
        }
        if (f.evidence.items.len < 6) try f.evidence.append(self.a, try std.fmt.allocPrint(self.a, fmt, args));
    }
};

const NameRule = struct { kind: []const u8, name: []const u8, names: []const []const u8 };
const name_rules = [_]NameRule{
    .{ .kind = "rtos", .name = "FreeRTOS", .names = &.{ "xTaskCreate", "xTaskCreateStatic", "xTaskGenericCreate", "xTaskCreatePinnedToCore", "vTaskStartScheduler", "xQueueGenericSend", "prvIdleTask", "vTaskDelay", "xTaskIncrementTick" } },
    .{ .kind = "rtos", .name = "Zephyr", .names = &.{ "z_cstart", "k_thread_create", "z_impl_k_sleep", "z_impl_k_sem_give", "k_sched_lock" } },
    .{ .kind = "rtos", .name = "ThreadX", .names = &.{ "_tx_thread_create", "tx_kernel_enter", "_tx_initialize_kernel_enter" } },
    .{ .kind = "rtos", .name = "NuttX", .names = &.{ "nx_start", "os_start", "nxsched_add_readytorun" } },
    .{ .kind = "rtos", .name = "RIOT", .names = &.{ "kernel_init", "sched_run", "thread_create" } },
    .{ .kind = "rtos", .name = "Keil RTX", .names = &.{ "osRtxKernelStart", "svcRtxKernelStart", "osRtxThreadDispatch" } },
    .{ .kind = "rtos", .name = "CMSIS-RTOS API", .names = &.{ "osKernelStart", "osThreadCreate", "osThreadNew" } },
    .{ .kind = "sdk", .name = "STM32Cube HAL", .names = &.{ "HAL_Init", "HAL_RCC_OscConfig", "HAL_RCC_ClockConfig", "HAL_IncTick" } },
    .{ .kind = "sdk", .name = "ESP-IDF", .names = &.{ "esp_restart", "app_main", "esp_log_write", "start_cpu0", "call_start_cpu0" } },
    .{ .kind = "sdk", .name = "nRF5 SDK / nrfx", .names = &.{ "nrf_drv_clock_init", "nrfx_clock_init", "nrf_delay_ms", "app_timer_init" } },
    .{ .kind = "sdk", .name = "Arduino", .names = &.{ "_ZN14HardwareSerial5beginEm", "_Z4loopv", "_Z5setupv", "pinMode", "digitalWrite", "_ZN5Print5writeEPKhj" } },
    .{ .kind = "sdk", .name = "Mbed OS", .names = &.{ "mbed_main", "mbed_sdk_init", "mbed_error" } },
};

const StrRule = struct { kind: []const u8, name: []const u8, needle: []const u8, version_after: ?[]const u8 = null };
const string_rules = [_]StrRule{
    .{ .kind = "rtos", .name = "FreeRTOS", .needle = "FreeRTOS", .version_after = "FreeRTOS Kernel" },
    .{ .kind = "rtos", .name = "FreeRTOS", .needle = "Tmr Svc" },
    .{ .kind = "rtos", .name = "Zephyr", .needle = "Booting Zephyr OS", .version_after = "Booting Zephyr OS build" },
    .{ .kind = "rtos", .name = "Zephyr", .needle = "Zephyr OS", .version_after = "Zephyr OS version" },
    .{ .kind = "rtos", .name = "ThreadX", .needle = "ThreadX", .version_after = "Version" },
    .{ .kind = "rtos", .name = "NuttX", .needle = "NuttX", .version_after = "NuttX" },
    .{ .kind = "rtos", .name = "RIOT", .needle = "This is RIOT!", .version_after = "Version" },
    .{ .kind = "rtos", .name = "Contiki-NG", .needle = "Contiki-NG", .version_after = "Contiki-NG-" },
    .{ .kind = "rtos", .name = "Contiki", .needle = "Contiki" },
    .{ .kind = "sdk", .name = "Mbed OS", .needle = "Mbed OS", .version_after = "Mbed OS" },
    .{ .kind = "sdk", .name = "MicroPython", .needle = "MicroPython", .version_after = "MicroPython" },
    .{ .kind = "sdk", .name = "Espruino", .needle = "Espruino", .version_after = "Espruino" },
    .{ .kind = "sdk", .name = "ESP-IDF", .needle = "ESP-IDF", .version_after = "ESP-IDF" },
    .{ .kind = "sdk", .name = "Arduino", .needle = "Arduino" },
    .{ .kind = "sdk", .name = "uTasker", .needle = "uTasker" },
    .{ .kind = "sdk", .name = "LiteOS", .needle = "LiteOS" },
    .{ .kind = "compiler", .name = "GCC", .needle = "GCC: (", .version_after = ") " },
    .{ .kind = "compiler", .name = "clang", .needle = "clang version", .version_after = "clang version" },
    .{ .kind = "compiler", .name = "IAR", .needle = "IAR ANSI C" },
    .{ .kind = "compiler", .name = "Arm Compiler", .needle = "ARM Compiler", .version_after = "ARM Compiler" },
    .{ .kind = "compiler", .name = "Arm Compiler", .needle = "Arm Compiler", .version_after = "Arm Compiler" },
};

/// ESP-IDF's esp_app_desc_t: its magic word, then (after 12 bytes) the app
/// version, project name, time, date and the IDF version, 32/32/16/16/32.
const ESP_APP_DESC_MAGIC: u32 = 0xABCD5432;

fn cstr(b: []const u8) []const u8 {
    return b[0 .. std.mem.indexOfScalar(u8, b, 0) orelse b.len];
}

// -- the command --------------------------------------------------------------

const usage =
    \\usage: ladybug triage IMAGE [--arch ISA] [--base ADDR] [--format F] [--svd FILE]
    \\                      [--sigs FILE]... [--no-identify] [--max-blocks N]
    \\                      [--strings N] [--json]
    \\
    \\  What a firmware image is, without running it: architecture, base,
    \\  entry and vector table, the RTOS and SDK with their versions, the
    \\  compiler, interesting strings, the library functions `identify`
    \\  names, and the static device map -- which functions touch which
    \\  device registers, by constant propagation over the lifted code
    \\  (Cortex-M, RISC-V, MIPS32, the A profile). --svd names the registers.
    \\
    \\  --max-blocks N   blocks the device map lifts at most (default 200000)
    \\  --strings N      interesting strings to list at most (default 60)
    \\
;

fn usageError(err: *Io.Writer, what: []const u8) !u8 {
    try err.print("ladybug triage: {s}\n\n{s}", .{ what, usage });
    return 2;
}

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var path: []const u8 = "";
    var oo = identify.OpenOptions{};
    var svd_path: []const u8 = "";
    var json = false;
    var do_identify = true;
    var mopts = MapOptions{};
    var max_strings: usize = 60;
    var extra: std.ArrayList([]const u8) = .empty;
    defer extra.deinit(gpa);
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        const needs = for ([_][]const u8{ "--arch", "--base", "--format", "--svd", "--sigs", "--max-blocks", "--strings" }) |o| {
            if (std.mem.eql(u8, a, o)) break true;
        } else false;
        if (needs) {
            i += 1;
            if (i == args.len) return usageError(err, "option needs a value");
            const v = args[i];
            if (std.mem.eql(u8, a, "--arch")) {
                oo.isa = identify.Isa.parse(v) orelse return usageError(err, "unknown --arch");
            } else if (std.mem.eql(u8, a, "--base")) {
                oo.base = std.fmt.parseInt(u64, v, 0) catch return usageError(err, "bad --base");
            } else if (std.mem.eql(u8, a, "--format")) {
                oo.format = loader.Format.parse(v) orelse return usageError(err, "unknown --format");
            } else if (std.mem.eql(u8, a, "--svd")) {
                svd_path = v;
            } else if (std.mem.eql(u8, a, "--sigs")) {
                try extra.append(gpa, v);
            } else if (std.mem.eql(u8, a, "--max-blocks")) {
                mopts.max_blocks = std.fmt.parseInt(u64, v, 0) catch return usageError(err, "bad --max-blocks");
            } else {
                max_strings = std.fmt.parseInt(usize, v, 0) catch return usageError(err, "bad --strings");
            }
        } else if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, a, "--no-identify")) {
            do_identify = false;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try out.writeAll(usage);
            return 0;
        } else if (a.len > 1 and a[0] == '-') {
            return usageError(err, "unknown option");
        } else {
            if (path.len > 0) return usageError(err, "more than one image given");
            path = a;
        }
    }
    if (path.len == 0) return usageError(err, "no image given");

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const ar = arena_state.allocator();

    var target = (try identify.open(gpa, io, path, oo, err)) orelse return fail(out, json, 3, "cannot open the image");
    defer target.deinit();
    var device: ?svd.Device = null;
    defer if (device) |*d| d.deinit();
    if (svd_path.len > 0) {
        const text = Io.Dir.cwd().readFileAlloc(io, svd_path, ar, .limited(64 << 20)) catch |e| {
            try err.print("ladybug triage: cannot read '{s}': {t}\n", .{ svd_path, e });
            return fail(out, json, 3, "cannot read the SVD");
        };
        device = svd.parse(gpa, text) catch |e| {
            try err.print("ladybug triage: '{s}' is not a CMSIS-SVD file ladybug can read: {t}\n", .{ svd_path, e });
            return fail(out, json, 3, "not an SVD");
        };
    }

    // Library functions.
    var db: ?identify.Db = null;
    defer if (db) |*d| d.deinit();
    var idr: ?identify.Result = null;
    defer if (idr) |*r| r.deinit();
    if (do_identify) {
        db = (try identify.loadDb(gpa, io, extra.items, true, err)) orelse return fail(out, json, 3, "cannot load the signatures");
        idr = try identify.identify(gpa, &db.?, target.image.segments, target.isas, .{});
    }

    // Names: the image's symbols, then identify's.
    var names: std.StringHashMapUnmanaged(u64) = .empty;
    var roots: std.ArrayList(Root) = .empty;
    var symbols: usize = 0;
    {
        const Ctx = struct { a: Allocator, roots: *std.ArrayList(Root), names: *std.StringHashMapUnmanaged(u64), mem: identify.Mem, n: *usize, failed: bool = false };
        var ctx = Ctx{ .a = ar, .roots = &roots, .names = &names, .mem = .{ .segs = target.image.segments }, .n = &symbols };
        target.image.eachSymbol(&ctx, struct {
            fn each(c: *Ctx, s: loader.Image.Symbol) void {
                if (s.name.len == 0 or s.name[0] == '$' or std.mem.startsWith(u8, s.name, ".L")) return;
                c.names.put(c.a, s.name, s.addr) catch {
                    c.failed = true;
                };
                if (s.size == 0 or !executable(c.mem, s.addr & ~@as(u64, 1))) return;
                c.n.* += 1;
                c.roots.append(c.a, .{ .addr = s.addr, .name = s.name, .source = .symbol }) catch {
                    c.failed = true;
                };
            }
        }.each);
        if (ctx.failed) return error.OutOfMemory;
    }
    if (idr) |*r| for (r.found) |f| {
        if (!names.contains(f.name)) try names.put(ar, f.name, f.addr);
        try roots.append(ar, .{ .addr = f.addr, .name = f.name, .source = .identify });
    };

    // The vector table.
    const VecEntry = struct { index: usize, handler: u64 };
    var vectors: std.ArrayList(VecEntry) = .empty;
    var initial_sp: ?u64 = null;
    // A Cortex-M image linked to run from an alias of its flash (an
    // STM32's boot alias at 0): its vectors and calls are there, so the
    // segment is seen there too.
    var segs_all: []const loader.Segment = target.image.segments;
    var alias: ?u64 = null;
    if (target.vector_table) |vt| if (target.image.segments.len > 0) {
        const m0 = identify.Mem{ .segs = target.image.segments };
        const s0 = target.image.segments[0];
        if (m0.word(vt + 4, false)) |rv| if (!m0.contains(rv & ~@as(u32, 1)) and s0.addr != 0 and m0.contains(s0.addr + (rv & ~@as(u32, 1)))) {
            var ext = try ar.alloc(loader.Segment, target.image.segments.len + 1);
            @memcpy(ext[0..target.image.segments.len], target.image.segments);
            ext[target.image.segments.len] = .{ .addr = 0, .data = s0.data, .writable = false, .executable = true };
            segs_all = ext;
            alias = s0.addr;
        };
    };
    const mem = identify.Mem{ .segs = segs_all };
    if (target.vector_table) |vt| {
        initial_sp = if (mem.word(vt, false)) |w| w else null;
        var k: usize = 1;
        while (k < 256) : (k += 1) {
            const w = mem.word(vt + k * 4, false) orelse break;
            if (w == 0) continue;
            if (w & 1 == 0 or !mem.contains(w & ~@as(u64, 1))) {
                if (k >= 16) break;
                continue;
            }
            try vectors.append(ar, .{ .index = k, .handler = w & ~@as(u64, 1) });
        }
        for (vectors.items) |v| try roots.append(ar, .{ .addr = v.handler, .name = try vectorName(ar, v.index), .source = .vector });
    }
    try roots.append(ar, .{ .addr = target.image.entry, .name = "entry", .source = .entry });

    // The device map.
    var map: ?Map = null;
    defer if (map) |*m| m.deinit();
    var map_note: []const u8 = "";
    var regs: ?Regs = null;
    var sess: ?*session_mod.Session = null;
    defer if (sess) |s| s.destroy();
    if (try machineText(ar, &target, alias)) |mt| {
        var discard_buf: [64]u8 = undefined;
        var discard = Io.Writer.Discarding.init(&discard_buf);
        var d = session_mod.Diagnostic{};
        sess = session_mod.Session.create(gpa, io, .{
            .machine_path = "triage.json",
            .machine_text = mt,
            .image_path = path,
            .image_base = target.base,
            .image_format = oo.format,
            .console = &discard.writer,
            .log_out = &discard.writer,
            .fault_log = &discard.writer,
        }, &d) catch |e| blk: {
            map_note = try std.fmt.allocPrint(ar, "no device map: the machine to lift on would not build ({t}: {s})", .{ e, d.message() });
            break :blk null;
        };
        if (sess) |s| {
            // The M profile lifts FP instructions as faults until the FPU
            // is on: CPACR full access, FPCCR without automatic state
            // preservation (what SystemInit does), so FP code is walked.
            if (target.isas[0] == .thumb) {
                s.sys.space.store(0xe000_ed88, 4, .little, 0x00f0_0000) catch {};
                s.sys.space.store(0xe000_ef34, 4, .little, 0) catch {};
            }
            const ta = s.traceArch();
            regs = try regsFor(ar, ta.arch, ta.schema);
            if (regs == null) map_note = try std.fmt.allocPrint(ar, "no device map for {s} yet", .{ta.arch});
        }
    } else map_note = try std.fmt.allocPrint(ar, "no device map for {t} yet (Cortex-M, RISC-V, the A profile and MIPS)", .{target.isas[0]});
    const layout: Layout = if (target.isas[0] == .thumb) .cortex_m else if (isEsp32c3(&target)) .esp32c3 else if (target.isas[0] == .mips or target.isas[0] == .mipsel) .mips else .outside_image;
    if (sess != null and regs != null) {
        var ro: std.ArrayList(loader.Segment) = .empty;
        var spans: std.ArrayList([2]u64) = .empty;
        for (segs_all) |sg| {
            // Constant: code and its literal pools (a linker script often
            // makes the text segment RWX), read-only data, a raw image.
            if (!sg.writable or sg.executable or target.format == .flat) try ro.append(ar, sg);
            try spans.append(ar, .{ sg.addr, sg.addr + sg.data.len + sg.zero_len });
        }
        const img = Image{ .mem = mem, .ro = ro.items, .spans = spans.items };
        map = try deviceMap(gpa, sess.?, regs.?, img, layout, roots.items, mopts);
    }

    // RTOS, SDK, compiler, libraries.
    var facts = Facts{ .a = ar };
    for (name_rules) |r| for (r.names) |n| {
        if (names.get(n)) |at| try facts.add(r.kind, r.name, null, "function {s} at 0x{x:0>8}", .{ n, at });
    };
    if (idr) |*r| for (r.found) |f| if (f.lib) |l| {
        const lname = std.mem.sliceTo(l, ' ');
        const kind: []const u8 = if (std.mem.indexOf(u8, l, "freertos") != null) "rtos" else if (std.mem.endsWith(u8, lname, "-hal") or std.mem.startsWith(u8, lname, "esp-idf")) "sdk" else "library";
        const nm: []const u8 = if (std.mem.indexOf(u8, l, "freertos") != null) "FreeRTOS" else if (std.mem.startsWith(u8, lname, "esp-idf")) "ESP-IDF" else if (std.mem.endsWith(u8, lname, "-hal")) "STM32Cube HAL" else lname;
        const f2 = try facts.get(kind, nm);
        if (f2.evidence.items.len < 6) try f2.evidence.append(ar, try std.fmt.allocPrint(ar, "identify: {s} [{s}]", .{ f.name, l }));
    };
    const strs = try strings(ar, target.image.segments, 5);
    for (strs) |st| for (string_rules) |r| if (std.mem.indexOf(u8, st.text, r.needle) != null) {
        const v = if (r.version_after) |p| versionAfter(st.text, p) else null;
        try facts.add(r.kind, r.name, v, "string at 0x{x:0>8}: \"{s}\"", .{ st.addr, st.text[0..@min(st.text.len, 80)] });
    };
    // The ELF's .comment (not loaded, so not in a segment).
    if (target.format == .elf32 or target.format == .elf64) {
        const b = target.image.bytes;
        var at: usize = 0;
        while (std.mem.indexOfPos(u8, b, at, "GCC: (")) |p| {
            const e = std.mem.indexOfScalarPos(u8, b, p, 0) orelse b.len;
            const s = b[p..@min(e, p + 160)];
            try facts.add("compiler", "GCC", versionAfter(s, ") "), ".comment: \"{s}\"", .{s});
            at = e;
        }
        if (std.mem.indexOf(u8, b, "clang version")) |p| {
            const e = std.mem.indexOfScalarPos(u8, b, p, 0) orelse b.len;
            try facts.add("compiler", "clang", versionAfter(b[p..e], "clang version"), ".comment: \"{s}\"", .{b[p..@min(e, p + 120)]});
        }
    }
    // ESP-IDF's app descriptor.
    var esp_desc: ?struct { addr: u64, version: []const u8, project: []const u8, idf: []const u8 } = null;
    for (target.image.segments) |sg| {
        var k: usize = 0;
        while (k + 256 <= sg.data.len) : (k += 4) {
            if (std.mem.readInt(u32, sg.data[k..][0..4], .little) != ESP_APP_DESC_MAGIC) continue;
            const d = sg.data[k..];
            esp_desc = .{ .addr = sg.addr + k, .version = cstr(d[16..48]), .project = cstr(d[48..80]), .idf = cstr(d[112..144]) };
            try facts.add("sdk", "ESP-IDF", if (esp_desc.?.idf.len > 0) esp_desc.?.idf else null, "esp_app_desc_t at 0x{x:0>8}: project {s}, version {s}, IDF {s}", .{ esp_desc.?.addr, esp_desc.?.project, esp_desc.?.version, esp_desc.?.idf });
            break;
        }
        if (esp_desc != null) break;
    }
    // The HAL's version, from what HAL_GetHalVersion returns.
    if (map) |*m| if (names.get("HAL_GetHalVersion")) |at| if (m.func(at & ~@as(u64, 1))) |f| if (f.ret_known) {
        const v = f.ret.?;
        const ver = try std.fmt.allocPrint(ar, "{d}.{d}.{d}", .{ (v >> 24) & 0xff, (v >> 16) & 0xff, (v >> 8) & 0xff });
        try facts.add("sdk", "STM32Cube HAL", ver, "HAL_GetHalVersion returns 0x{x:0>8}", .{v});
    };
    // A library's version from the signatures that matched.
    for (facts.list.items) |*f| if (f.version == null) {
        for (f.evidence.items) |e| if (std.mem.startsWith(u8, e, "identify: ")) {
            if (std.mem.indexOfScalar(u8, e, '[')) |p| {
                var it = std.mem.tokenizeScalar(u8, e[p + 1 ..], ' ');
                _ = it.next();
                if (it.next()) |v| if (v.len > 0 and std.ascii.isDigit(v[0])) {
                    f.version = v;
                    f.version_from = "signatures";
                } else if (v.len > 1 and v[0] == 'v' and std.ascii.isDigit(v[1])) {
                    f.version = v[1..];
                    f.version_from = "signatures";
                };
            }
            break;
        };
    };

    if (json) {
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.objectField("exit_code");
        try jw.write(0);
        try jw.objectField("image");
        try jw.write(path);
        try jw.objectField("format");
        try jw.write(target.format.name());
        try jw.objectField("elf_arch");
        if (target.elf_arch) |e| try jw.write(@tagName(e)) else try jw.write(null);
        try jw.objectField("isa");
        try jw.beginArray();
        for (target.isas) |x| try jw.write(@tagName(x));
        try jw.endArray();
        try jw.objectField("base");
        try agent_json.hexOpt(&jw, target.base);
        try jw.objectField("base_how");
        try jw.write(if (target.base != null) target.base_how else "the image's own addresses");
        try jw.objectField("entry");
        try agent_json.hex(&jw, target.image.entry);
        try jw.objectField("segments");
        try jw.beginArray();
        for (target.image.segments) |sg| {
            var pb: [3]u8 = undefined;
            try jw.beginObject();
            try jw.objectField("addr");
            try agent_json.hex(&jw, sg.addr);
            try jw.objectField("size");
            try jw.write(sg.data.len);
            try jw.objectField("zeroed");
            try jw.write(sg.zero_len);
            try jw.objectField("perms");
            try jw.write(sg.perms(&pb));
            try jw.endObject();
        }
        try jw.endArray();
        try jw.objectField("symbols");
        try jw.write(symbols);
        try jw.objectField("vector_table");
        if (target.vector_table) |vt| {
            try jw.beginObject();
            try jw.objectField("address");
            try agent_json.hex(&jw, vt);
            try jw.objectField("initial_sp");
            try agent_json.hexOpt(&jw, initial_sp);
            try jw.objectField("entries");
            try jw.beginArray();
            for (vectors.items) |v| {
                try jw.beginObject();
                try jw.objectField("index");
                try jw.write(v.index);
                try jw.objectField("name");
                try jw.write(try vectorName(ar, v.index));
                try jw.objectField("handler");
                try agent_json.hex(&jw, v.handler);
                try jw.objectField("function");
                try jw.write(nameOf(&names, &target, idr, map, v.handler));
                try jw.endObject();
            }
            try jw.endArray();
            try jw.endObject();
        } else try jw.write(null);
        try jw.objectField("findings");
        try jw.beginArray();
        for (facts.list.items) |f| {
            try jw.beginObject();
            try jw.objectField("kind");
            try jw.write(f.kind);
            try jw.objectField("name");
            try jw.write(f.name);
            try jw.objectField("version");
            try jw.write(f.version);
            try jw.objectField("version_from");
            try jw.write(f.version_from);
            try jw.objectField("evidence");
            try jw.beginArray();
            for (f.evidence.items) |e| try jw.write(e);
            try jw.endArray();
            try jw.endObject();
        }
        try jw.endArray();
        try jw.objectField("esp_app_desc");
        if (esp_desc) |d| {
            try jw.beginObject();
            try jw.objectField("address");
            try agent_json.hex(&jw, d.addr);
            try jw.objectField("project");
            try jw.write(d.project);
            try jw.objectField("version");
            try jw.write(d.version);
            try jw.objectField("idf_version");
            try jw.write(d.idf);
            try jw.endObject();
        } else try jw.write(null);
        // Strings.
        try jw.objectField("strings");
        try jw.beginObject();
        try jw.objectField("count");
        try jw.write(strs.len);
        try jw.objectField("interesting");
        try jw.beginArray();
        var listed: usize = 0;
        for (strs) |st| {
            if (listed == max_strings) break;
            const why = interesting(st.text) orelse continue;
            if (st.text.len < 6) continue;
            listed += 1;
            try jw.beginObject();
            try jw.objectField("address");
            try agent_json.hex(&jw, st.addr);
            try jw.objectField("why");
            try jw.write(why);
            try jw.objectField("text");
            try jw.write(st.text[0..@min(st.text.len, 200)]);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
        // identify.
        try jw.objectField("identify");
        if (idr) |*r| {
            try jw.beginObject();
            try jw.objectField("named");
            try jw.write(r.found.len);
            try jw.objectField("ambiguous");
            try jw.write(r.ambiguous.len);
            try jw.objectField("functions");
            try jw.beginArray();
            for (r.found) |f| {
                try jw.beginObject();
                try jw.objectField("address");
                try agent_json.hex(&jw, f.addr);
                try jw.objectField("name");
                try jw.write(f.name);
                try jw.objectField("size");
                try jw.write(f.size);
                try jw.objectField("lib");
                try jw.write(f.lib);
                try jw.objectField("how");
                try jw.write(@tagName(f.how));
                try jw.endObject();
            }
            try jw.endArray();
            try jw.endObject();
        } else try jw.write(null);
        // The SVD's peripherals, for an importer's memory blocks and labels.
        if (device) |*dv| {
            try jw.objectField("peripherals");
            try jw.beginArray();
            for (dv.peripherals) |p| {
                try jw.beginObject();
                try jw.objectField("name");
                try jw.write(p.name);
                try jw.objectField("base");
                try agent_json.hex(&jw, p.base);
                try jw.objectField("size");
                try jw.write(p.size);
                try jw.objectField("registers");
                try jw.beginArray();
                for (p.registers) |r| {
                    try jw.beginObject();
                    try jw.objectField("name");
                    try jw.write(r.name);
                    try jw.objectField("address");
                    try agent_json.hex(&jw, p.base + r.offset);
                    try jw.objectField("size");
                    try jw.write(r.bytes());
                    try jw.endObject();
                }
                try jw.endArray();
                try jw.endObject();
            }
            try jw.endArray();
        }
        // The device map.
        try jw.objectField("device_map");
        if (map) |*m| {
            try writeMap(&jw, ar, m, &names, &target, idr, if (device) |*d| d else null);
        } else {
            try jw.beginObject();
            try jw.objectField("note");
            try jw.write(map_note);
            try jw.endObject();
        }
        try jw.objectField("svd");
        try jw.write(if (svd_path.len > 0) svd_path else null);
        try jw.objectField("error");
        try jw.write(null);
        try jw.endObject();
        try out.writeByte('\n');
        return 0;
    }

    // Text.
    try out.print("{s}: {s}", .{ path, target.format.name() });
    for (target.isas) |x| try out.print(" {t}", .{x});
    try out.print(", entry 0x{x:0>8}", .{target.image.entry});
    if (target.base) |b| try out.print(", base 0x{x:0>8} ({s})", .{ b, target.base_how });
    try out.print(", {d} symbols\n", .{symbols});
    if (target.vector_table) |vt| try out.print("vector table at 0x{x:0>8}: SP 0x{x:0>8}, {d} handlers\n", .{ vt, initial_sp orelse 0, vectors.items.len });
    for (facts.list.items) |f| {
        try out.print("{s}: {s}{s}{s}", .{ f.kind, f.name, if (f.version != null) " " else "", f.version orelse "" });
        if (f.evidence.items.len > 0) try out.print("  ({s})", .{f.evidence.items[0]});
        try out.writeAll("\n");
    }
    if (idr) |*r| try out.print("identify: {d} library functions named\n", .{r.found.len});
    if (map) |*m| {
        try out.print("device map: {d} functions, {d} blocks, {d} device accesses{s}\n", .{ m.funcs.items.len, m.blocks, m.accesses.items.len, if (m.truncated) " (truncated: --max-blocks)" else "" });
        var shown: usize = 0;
        for (m.accesses.items) |x| {
            if (shown == 40) break;
            shown += 1;
            try out.print("  {s:<28} {s} 0x{x:0>8}", .{ nameOf(&names, &target, idr, map, x.func) orelse "?", if (x.write) "W" else "R", x.addr });
            if (device) |*d| if (d.find(x.addr)) |h| {
                try out.print("  {s}", .{h.peripheral.name});
                if (h.register) |rg| try out.print(".{s}", .{rg.name});
            };
            try out.writeAll("\n");
        }
    } else try out.print("{s}\n", .{map_note});
    return 0;
}

fn executable(mem: identify.Mem, addr: u64) bool {
    for (mem.segs) |s| if (addr >= s.addr and addr - s.addr < s.data.len) return s.executable;
    return false;
}

fn isEsp32c3(t: *const identify.Target) bool {
    if (t.isas[0] != .riscv32) return false;
    for (t.image.segments) |s| if ((s.addr >> 24) == 0x42 or (s.addr >> 24) == 0x3c or (s.addr >> 20) == 0x403) return true;
    return false;
}

fn vectorName(a: Allocator, index: usize) ![]const u8 {
    const names = [_][]const u8{ "initial_sp", "reset", "nmi", "hardfault", "memmanage", "busfault", "usagefault", "securefault", "reserved", "reserved", "reserved", "svcall", "debugmon", "reserved", "pendsv", "systick" };
    if (index < names.len) return names[index];
    return std.fmt.allocPrint(a, "irq{d}", .{index - 16});
}

/// The best name for the function at `addr`.
fn nameOf(names: *const std.StringHashMapUnmanaged(u64), t: *const identify.Target, idr: ?identify.Result, map: ?Map, addr: u64) ?[]const u8 {
    _ = names;
    _ = t;
    if (map) |*m| if (m.func(addr)) |f| if (f.name.len > 0) return f.name;
    if (idr) |*r| if (r.at(addr)) |f| return f.name;
    return null;
}

fn writeMap(jw: *std.json.Stringify, a: Allocator, m: *const Map, names: *const std.StringHashMapUnmanaged(u64), t: *const identify.Target, idr: ?identify.Result, device: ?*const svd.Device) !void {
    try jw.beginObject();
    try jw.objectField("layout");
    try jw.write(@tagName(m.layout));
    try jw.objectField("functions_walked");
    try jw.write(m.funcs.items.len);
    try jw.objectField("blocks");
    try jw.write(m.blocks);
    try jw.objectField("lift_failures");
    try jw.write(m.lift_failures);
    try jw.objectField("truncated");
    try jw.write(m.truncated);
    try jw.objectField("passes");
    try jw.write(m.passes);
    try jw.objectField("accesses");
    try jw.write(m.accesses.items.len);

    // By function.
    try jw.objectField("functions");
    try jw.beginArray();
    var by_func: std.AutoArrayHashMapUnmanaged(u64, std.ArrayList(Access)) = .empty;
    for (m.accesses.items) |x| {
        const g = try by_func.getOrPut(a, x.func);
        if (!g.found_existing) g.value_ptr.* = .empty;
        try g.value_ptr.append(a, x);
    }
    var fit = by_func.iterator();
    while (fit.next()) |kv| {
        const f = m.func(kv.key_ptr.*);
        try jw.beginObject();
        try jw.objectField("address");
        try agent_json.hex(jw, kv.key_ptr.*);
        try jw.objectField("name");
        try jw.write(nameOf(names, t, idr, m.*, kv.key_ptr.*));
        try jw.objectField("source");
        try jw.write(if (f) |ff| @tagName(ff.source) else null);
        try jw.objectField("accesses");
        try jw.beginArray();
        for (kv.value_ptr.items) |x| {
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(jw, x.pc);
            try jw.objectField("address");
            try agent_json.hex(jw, x.addr);
            try jw.objectField("access");
            try jw.write(if (x.write) "write" else "read");
            try jw.objectField("size");
            try jw.write(x.size);
            if (x.write) {
                try jw.objectField("value");
                try agent_json.hexOpt(jw, x.value);
            }
            if (device) |d| if (d.find(x.addr)) |h| {
                try jw.objectField("peripheral");
                try jw.write(h.peripheral.name);
                try jw.objectField("register");
                try jw.write(if (h.register) |r| r.name else null);
            };
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();

    // By device: the SVD's peripheral, or the 4 KiB page.
    const Reg = struct { addr: u64, reads: u32 = 0, writes: u32 = 0, funcs: std.ArrayList(u64) = .empty };
    const Win = struct { name: ?[]const u8, base: u64, regs: std.AutoArrayHashMapUnmanaged(u64, Reg) = .empty };
    var wins: std.AutoArrayHashMapUnmanaged(u64, Win) = .empty;
    for (m.accesses.items) |x| {
        var base = x.addr & ~@as(u64, 0xfff);
        var wname: ?[]const u8 = null;
        if (device) |d| if (d.find(x.addr)) |h| {
            base = h.peripheral.base;
            wname = h.peripheral.name;
        };
        const g = try wins.getOrPut(a, base);
        if (!g.found_existing) g.value_ptr.* = .{ .name = wname, .base = base };
        const r = try g.value_ptr.regs.getOrPut(a, x.addr);
        if (!r.found_existing) r.value_ptr.* = .{ .addr = x.addr };
        if (x.write) r.value_ptr.writes += 1 else r.value_ptr.reads += 1;
        if (std.mem.indexOfScalar(u64, r.value_ptr.funcs.items, x.func) == null) try r.value_ptr.funcs.append(a, x.func);
    }
    const Sorter = struct {
        keys: []const u64,
        pub fn lessThan(ctx: @This(), x: usize, y: usize) bool {
            return ctx.keys[x] < ctx.keys[y];
        }
    };
    wins.sort(Sorter{ .keys = wins.keys() });
    try jw.objectField("devices");
    try jw.beginArray();
    for (wins.values()) |*w| {
        w.regs.sort(Sorter{ .keys = w.regs.keys() });
        try jw.beginObject();
        try jw.objectField("name");
        try jw.write(w.name);
        try jw.objectField("base");
        try agent_json.hex(jw, w.base);
        try jw.objectField("registers");
        try jw.beginArray();
        for (w.regs.values()) |r| {
            try jw.beginObject();
            try jw.objectField("address");
            try agent_json.hex(jw, r.addr);
            if (device) |d| if (d.find(r.addr)) |h| {
                try jw.objectField("name");
                try jw.write(if (h.register) |rg| rg.name else null);
            };
            try jw.objectField("reads");
            try jw.write(r.reads);
            try jw.objectField("writes");
            try jw.write(r.writes);
            try jw.objectField("functions");
            try jw.beginArray();
            for (r.funcs.items) |fa| {
                if (nameOf(names, t, idr, m.*, fa)) |n| try jw.write(n) else try agent_json.hex(jw, fa);
            }
            try jw.endArray();
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();
    try jw.endObject();
}

fn fail(out: *Io.Writer, json: bool, code: u8, what: []const u8) !u8 {
    if (json) {
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.objectField("exit_code");
        try jw.write(code);
        try jw.objectField("error");
        try jw.write(what);
        try jw.endObject();
        try out.writeByte('\n');
    }
    return code;
}

// -- tests --------------------------------------------------------------------

const testing = std.testing;

test "versionAfter and interesting strings" {
    try testing.expectEqualStrings("2.2.0", versionAfter("*** Booting Zephyr OS build zephyr-v2.2.0 ***", "Booting Zephyr OS build zephyr-v").?);
    try testing.expectEqualStrings("6.3.1", versionAfter("GCC: (GNU Tools for ARM Embedded Processors 6-2017-q2-update) 6.3.1 20170620", ") ").?);
    try testing.expectEqualStrings("v1.9.2-34-gd64154c73", versionAfter("MicroPython v1.9.2-34-gd64154c73 on 2017-09-01", "MicroPython").?);
    try testing.expectEqual(@as(?[]const u8, null), versionAfter("Espruino rules", "Espruino"));
    try testing.expectEqualStrings("format", interesting("value=%d").?);
    try testing.expectEqualStrings("version", interesting("build 2.5.0").?);
    try testing.expectEqual(@as(?[]const u8, null), interesting("hello there"));
}

test "the meet keeps what both states agree on" {
    var a: State = unknown;
    var b: State = unknown;
    a[0] = 1;
    a[1] = 2;
    b[0] = 1;
    b[1] = 3;
    try testing.expect(meet(&a, &b));
    try testing.expectEqual(@as(?u64, 1), a[0]);
    try testing.expectEqual(@as(?u64, null), a[1]);
    try testing.expect(!meet(&a, &b));
}

test "the device map of a lifted MIPS function: KSEG1 device addresses, a JAL past its delay slot (M33 FT-7)" {
    const gpa = testing.allocator;
    // At 0x80000100 (KSEG0, little-endian):
    //   lui t0, 0xb800; ori t0, t0, 0x3f8   ; t0 = a Malta's UART THR
    //   addiu t1, zero, 0x41; sb t1, 0(t0)  ; THR = 'A'
    //   lbu t2, 5(t0)                       ; read LSR
    //   jal 0x80000120; nop                 ; a call
    //   jr ra; nop
    // at 0x80000120: lw v0, 0(s0); jr ra; nop  (s0 unknown: no access)
    var ram: [0x200]u8 = @splat(0);
    const code = [_]u32{ 0x3c08b800, 0x350803f8, 0x24090041, 0xa1090000, 0x910a0005, 0x0c000048, 0, 0x03e00008, 0 };
    for (code, 0..) |w, i| std.mem.writeInt(u32, ram[0x100 + 4 * i ..][0..4], w, .little);
    for ([_]u32{ 0x8e020000, 0x03e00008, 0 }, 0..) |w, i| std.mem.writeInt(u32, ram[0x120 + 4 * i ..][0..4], w, .little);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "fw.bin", .data = &ram });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    var d = session_mod.Diagnostic{};
    const s = session_mod.Session.create(gpa, io, .{
        .machine_path = "triage.json",
        .machine_text = "{\"name\": \"t\", \"arch\": \"mips32r2el\", \"cpu\": \"24kc\", \"memory\": [{\"name\": \"ram\", \"kind\": \"ram\", \"base\": \"0x0\", \"size\": \"0x100000\"}], \"flash\": \"ram\"}",
        .image_path = img_path,
        .image_base = 0,
        .image_format = .flat,
    }, &d) catch |e| {
        std.debug.print("session: {s}\n", .{d.message()});
        return e;
    };
    defer s.destroy();
    const ta = s.traceArch();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const regs = (try regsFor(arena.allocator(), ta.arch, ta.schema)).?;
    const segs = [_]loader.Segment{.{ .addr = 0x8000_0000, .data = &ram, .writable = false }};
    const img = Image{ .mem = .{ .segs = &segs }, .ro = &segs, .spans = &.{.{ 0x8000_0000, 0x8000_0200 }} };
    var m = try deviceMap(gpa, s, regs, img, .mips, &.{.{ .addr = 0x8000_0100, .name = "f", .source = .symbol }}, .{});
    defer m.deinit();
    try testing.expectEqual(@as(usize, 2), m.accesses.items.len);
    const w = m.accesses.items[0];
    try testing.expect(w.write);
    try testing.expectEqual(@as(u64, 0xb800_03f8), w.addr);
    try testing.expectEqual(@as(?u64, 0x41), w.value);
    try testing.expectEqual(@as(u64, 0x8000_010c), w.pc);
    try testing.expectEqual(@as(u64, 0xb800_03fd), m.accesses.items[1].addr);
    try testing.expectEqual(@as(usize, 2), m.funcs.items.len);
    try testing.expectEqual(@as(u64, 0x8000_0120), m.funcs.items[1].addr);
    try testing.expectEqual(Func.Source.call, m.funcs.items[1].source);
    // KSEG1 over the image's own memory is not a device.
    try testing.expect(!Layout.mips.isDevice(img.mem, img.spans, 0xa000_0104));
    try testing.expect(!Layout.mips.isDevice(img.mem, img.spans, 0x9000_0000));
}

test "the device map of a lifted Cortex-M function: a literal-pool base, a store, a poll, a call" {
    const gpa = testing.allocator;
    // At 0x100 (Thumb):
    //   ldr r3, [pc, #8]      ; r3 = 0x40023800 (RCC)
    //   movs r2, #1
    //   str r2, [r3, #0]      ; RCC.CR = 1
    //   ldr r1, [r3, #4]      ; read 0x40023804
    //   bl  0x120
    //   bx lr
    //   .word 0x40023800      ; at 0x110
    // and at 0x120: ldr r0, [r4]; bx lr  (r4 unknown: no access)
    var flash: [0x200]u8 = @splat(0);
    const code = [_]u8{
        0x03, 0x4b, // ldr r3, [pc, #12]  (pc = 0x104 -> 0x110)
        0x01, 0x22, // movs r2, #1
        0x1a, 0x60, // str r2, [r3]
        0x59, 0x68, // ldr r1, [r3, #4]
        0x00, 0xf0, 0x08, 0xf8, // bl 0x11c
        0x70, 0x47, // bx lr
    };
    @memcpy(flash[0x100..][0..code.len], &code);
    std.mem.writeInt(u32, flash[0x110..][0..4], 0x4002_3800, .little);
    @memcpy(flash[0x11c..][0..4], &[_]u8{ 0x20, 0x68, 0x70, 0x47 });
    // A vector table so reset works: SP, reset -> 0x101.
    std.mem.writeInt(u32, flash[0..4], 0x2000_1000, .little);
    std.mem.writeInt(u32, flash[4..8], 0x101, .little);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "fw.bin", .data = &flash });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    var d = session_mod.Diagnostic{};
    const s = session_mod.Session.create(gpa, io, .{
        .machine_path = "triage.json",
        .machine_text = "{\"name\": \"t\", \"arch\": \"armv7m\", \"cpu\": \"cortex-m4\", \"memory\": [{\"name\": \"flash\", \"kind\": \"ram\", \"base\": \"0x0\", \"size\": \"0x100000\"}], \"flash\": \"flash\", \"vector_table\": \"0x0\"}",
        .image_path = img_path,
    }, &d) catch |e| {
        std.debug.print("session: {s}\n", .{d.message()});
        return e;
    };
    defer s.destroy();
    const ta = s.traceArch();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const regs = (try regsFor(arena.allocator(), ta.arch, ta.schema)).?;
    const segs = [_]loader.Segment{.{ .addr = 0, .data = &flash, .writable = false }};
    const img = Image{ .mem = .{ .segs = &segs }, .ro = &segs, .spans = &.{.{ 0, 0x200 }} };
    var m = try deviceMap(gpa, s, regs, img, .cortex_m, &.{.{ .addr = 0x101, .name = "f", .source = .symbol }}, .{});
    defer m.deinit();
    try testing.expectEqual(@as(usize, 2), m.accesses.items.len);
    const w = m.accesses.items[0];
    try testing.expect(w.write);
    try testing.expectEqual(@as(u64, 0x4002_3800), w.addr);
    try testing.expectEqual(@as(?u64, 1), w.value);
    try testing.expectEqual(@as(u64, 0x104), w.pc);
    const r = m.accesses.items[1];
    try testing.expect(!r.write);
    try testing.expectEqual(@as(u64, 0x4002_3804), r.addr);
    // The callee was found and walked, and made no access (r4 unknown).
    try testing.expectEqual(@as(usize, 2), m.funcs.items.len);
    try testing.expectEqual(@as(u64, 0x11c), m.funcs.items[1].addr);
    try testing.expectEqual(Func.Source.call, m.funcs.items[1].source);
}
