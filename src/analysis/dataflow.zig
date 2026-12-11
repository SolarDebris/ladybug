//! Data-flow queries (PLAN.md M28 AN-1): where does an input reach, and
//! what decides a branch.
//!
//! The taint tracker of src/ir/taint.zig follows bytes through the IR; its
//! label plane says which source each value came from (a bit per source).
//! This module decides the sources, keeps the memory side of the labels,
//! listens to what the tracker tells it (conditions, input-steered
//! pointers and jumps) and writes the `ladybug.dataflow/1` report.
//!
//! Sources (`Spec`):
//! - `console`: the bytes the console's receive side hands the firmware,
//!   one label per byte (`console[3]` is the fourth). A UART model takes a
//!   byte from the input on one access (often a status read) and returns
//!   it on another (the data register), so a consumed byte waits, and the
//!   next device read whose value is that byte carries its label;
//! - `fuzz`: a read that took bytes from the fuzz input (an unmapped read
//!   under `"unmapped": "fuzz"`, or a model reading the input), one label
//!   per input offset;
//! - `devices`: every device (MMIO) read, one label per register;
//! - `mmio:ADDR[+LEN]`: reads of those registers, one label per register;
//! - `mem:ADDR+LEN[:bytes]`: memory tainted from the start of the query,
//!   one label for the range or one per byte.
//! With none given: console, fuzz and devices. 63 labels; past that every
//! new source shares label 63, "other".
//!
//! The tracker runs in the interpreter's exact form, so a query is slower
//! than a run (crash triage's price, paid only here).

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Stringify = std.json.Stringify;
const session_mod = @import("../core/session.zig");
const Session = session_mod.Session;
const taint = @import("../ir/taint.zig");
const agent_json = @import("../frontend/agent_json.zig");
const InputStream = @import("../emu/space.zig").InputStream;

pub const schema = "ladybug.dataflow/1";
pub const Labels = taint.Labels;
pub const max_labels = 64;
const other_bit: u6 = 63;

pub const Spec = union(enum) {
    console,
    fuzz,
    devices,
    mmio: struct { addr: u64, len: u64 },
    mem: struct { addr: u64, len: u64, per_byte: bool },

    pub const ParseError = error{BadSource};

    /// `console`, `fuzz`, `devices`, `mmio:ADDR[+LEN]`, `mem:ADDR+LEN[:bytes]`.
    pub fn parse(text: []const u8) ParseError!Spec {
        const t = std.mem.trim(u8, text, " ");
        if (std.mem.eql(u8, t, "console") or std.mem.eql(u8, t, "uart")) return .console;
        if (std.mem.eql(u8, t, "fuzz")) return .fuzz;
        if (std.mem.eql(u8, t, "devices") or std.mem.eql(u8, t, "mmio")) return .devices;
        if (std.mem.startsWith(u8, t, "mmio:")) {
            const a, const l = try range(t[5..], 4);
            return .{ .mmio = .{ .addr = a, .len = l } };
        }
        if (std.mem.startsWith(u8, t, "mem:")) {
            var rest = t[4..];
            var per_byte = false;
            if (std.mem.endsWith(u8, rest, ":bytes")) {
                per_byte = true;
                rest = rest[0 .. rest.len - 6];
            }
            if (std.mem.indexOfScalar(u8, rest, '+') == null) return error.BadSource;
            const a, const l = try range(rest, 1);
            return .{ .mem = .{ .addr = a, .len = l, .per_byte = per_byte } };
        }
        return error.BadSource;
    }

    fn range(t: []const u8, default_len: u64) ParseError!struct { u64, u64 } {
        if (std.mem.indexOfScalar(u8, t, '+')) |i| {
            const a = std.fmt.parseInt(u64, t[0..i], 0) catch return error.BadSource;
            const l = std.fmt.parseInt(u64, t[i + 1 ..], 0) catch return error.BadSource;
            if (l == 0) return error.BadSource;
            return .{ a, l };
        }
        const a = std.fmt.parseInt(u64, t, 0) catch return error.BadSource;
        return .{ a, default_len };
    }

    pub fn format(self: Spec, w: *Io.Writer) Io.Writer.Error!void {
        switch (self) {
            .console => try w.writeAll("console"),
            .fuzz => try w.writeAll("fuzz"),
            .devices => try w.writeAll("devices"),
            .mmio => |m| try w.print("mmio:0x{x}+{d}", .{ m.addr, m.len }),
            .mem => |m| try w.print("mem:0x{x}+{d}{s}", .{ m.addr, m.len, if (m.per_byte) ":bytes" else "" }),
        }
    }
};

pub const Label = struct {
    kind: enum { console, fuzz, device, mmio, mem },
    /// The register or memory address (console/fuzz: the device read).
    addr: u64,
    /// The byte's index in the input (console, fuzz) or the range (mem).
    offset: u64 = 0,
    /// Where it came in: the instruction that read it (mem: 0).
    pc: u64 = 0,
    at: u64 = 0,
};

pub const Decision = struct {
    kind: taint.CondKind,
    executions: u64 = 0,
    tainted: u64 = 0,
    taken: u64 = 0,
    labels: Labels = 0,
    last_a: u64 = 0,
    last_b: u64 = 0,
    last_taken: bool = false,
    last_labels: Labels = 0,
};

pub const Pointer = struct { labels: Labels = 0, loads: u64 = 0, stores: u64 = 0, last_addr: u64 = 0 };
pub const Hit = struct { labels: Labels = 0, count: u64 = 0, pc: u64 = 0 };

pub const DataFlow = struct {
    gpa: Allocator,
    s: *Session,
    specs: std.ArrayList(Spec) = .empty,
    branches: std.AutoArrayHashMapUnmanaged(u64, void) = .empty,
    labels: std.ArrayList(Label) = .empty,
    /// Sources that found no label of their own (they share bit 63).
    other: u64 = 0,
    /// Register sources' labels, by address.
    by_reg: std.AutoHashMapUnmanaged(u64, u6) = .empty,
    /// RAM's labels, per byte (only labelled bytes are kept).
    mem: std.AutoArrayHashMapUnmanaged(u64, Labels) = .empty,
    decisions: std.AutoArrayHashMapUnmanaged(u64, Decision) = .empty,
    pointers: std.AutoArrayHashMapUnmanaged(u64, Pointer) = .empty,
    jumps: std.AutoArrayHashMapUnmanaged(u64, Hit) = .empty,
    device_writes: std.AutoArrayHashMapUnmanaged(u64, Hit) = .empty,
    state_b: []bool = &.{},
    temps_b: []bool = &.{},
    state_l: []Labels = &.{},
    temps_l: []Labels = &.{},
    tracker: taint.Tracker = undefined,
    console_seen: usize = 0,
    /// Console bytes taken from the input and not yet seen in a read.
    pending: std.ArrayList(struct { byte: u8, bit: Labels }) = .empty,
    /// The last guest read (an address-space hook), for its value.
    last_read: struct { addr: u64 = 0, value: u64 = 0, valid: bool = false } = .{},
    hooked: bool = false,
    /// The fuzz input's takes by an unmapped access or an MMIO model since
    /// the last guest read (`InputStream.watch`): that read's own bytes.
    /// A bit-band window's, the interrupt trigger's, an injection's or a
    /// device's takes are no read's value and label nothing (as
    /// src/analysis/solve.zig attributes them, PLAN.md M33 FT-13).
    takes: std.ArrayList(InputStream.Take) = .empty,
    watching: bool = false,
    /// Console bytes delivered before the query, so a label's offset is
    /// the byte's index in everything the firmware read.
    console_base: u64 = 0,
    pc_off: u64 = 0,
    pc_size: u64 = 0,
    started: u64 = 0,
    attached: bool = false,
    has_console: bool = false,
    has_fuzz: bool = false,
    has_devices: bool = false,

    pub fn init(gpa: Allocator, s: *Session) DataFlow {
        return .{ .gpa = gpa, .s = s };
    }

    pub fn deinit(self: *DataFlow) void {
        self.detach();
        self.specs.deinit(self.gpa);
        self.branches.deinit(self.gpa);
        self.labels.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        self.takes.deinit(self.gpa);
        self.by_reg.deinit(self.gpa);
        self.mem.deinit(self.gpa);
        self.decisions.deinit(self.gpa);
        self.pointers.deinit(self.gpa);
        self.jumps.deinit(self.gpa);
        self.device_writes.deinit(self.gpa);
        self.gpa.free(self.state_b);
        self.gpa.free(self.temps_b);
        self.gpa.free(self.state_l);
        self.gpa.free(self.temps_l);
    }

    pub fn addSource(self: *DataFlow, spec: Spec) Allocator.Error!void {
        try self.specs.append(self.gpa, spec);
    }

    pub fn addBranch(self: *DataFlow, pc: u64) Allocator.Error!void {
        try self.branches.put(self.gpa, pc, {});
    }

    /// Attach the tracker to the session: from here on every run
    /// propagates labels.
    pub fn attach(self: *DataFlow) Allocator.Error!void {
        if (self.specs.items.len == 0) {
            try self.specs.appendSlice(self.gpa, &.{ .console, .fuzz, .devices });
        }
        for (self.specs.items) |sp| switch (sp) {
            .console => self.has_console = true,
            .fuzz => self.has_fuzz = true,
            .devices => self.has_devices = true,
            else => {},
        };
        const n = self.s.stateBytes().len;
        self.state_b = try self.gpa.alloc(bool, n);
        @memset(self.state_b, false);
        self.state_l = try self.gpa.alloc(Labels, n);
        @memset(self.state_l, 0);
        self.temps_b = try self.gpa.alloc(bool, 1 << 14);
        @memset(self.temps_b, false);
        self.temps_l = try self.gpa.alloc(Labels, 1 << 14);
        @memset(self.temps_l, 0);
        for (self.s.traceArch().schema) |r| if (std.mem.eql(u8, r.name, "pc") or (self.pc_size == 0 and std.mem.eql(u8, r.name, "r15"))) {
            self.pc_off = r.offset;
            self.pc_size = r.size;
        };
        self.tracker = taint.Tracker.init(self.state_b, self.temps_b, .{ .ctx = self, .readTaint = readTaint, .writeTaint = writeTaint });
        self.tracker.labels = .{
            .state = self.state_l,
            .temps = self.temps_l,
            .mem = .{ .ctx = self, .readLabels = readLabels, .writeLabels = writeLabels },
            .observer = .{ .ctx = self, .condition = onCondition, .pointer = onPointer, .state_store = onStateStore },
        };
        const sp = &self.s.sys.space;
        self.console_seen = sp.console_in.pos;
        self.console_base = 0;
        self.takes.clearRetainingCapacity();
        if (self.has_fuzz) {
            sp.input.watch = .{ .ctx = self, .took = took };
            self.watching = true;
        }
        self.started = self.s.retired();
        // Memory sources: labelled now.
        for (self.specs.items) |spec| switch (spec) {
            .mem => |m| {
                if (m.per_byte) {
                    var i: u64 = 0;
                    while (i < m.len) : (i += 1) {
                        const bit = self.newLabel(.{ .kind = .mem, .addr = m.addr + i, .offset = i });
                        try self.mem.put(self.gpa, m.addr + i, bit);
                    }
                } else {
                    const bit = self.newLabel(.{ .kind = .mem, .addr = m.addr, .offset = m.len });
                    var i: u64 = 0;
                    while (i < m.len) : (i += 1) try self.mem.put(self.gpa, m.addr + i, bit);
                }
            },
            else => {},
        };
        if (self.has_console) {
            try sp.addHook(.{ .ctx = self, .func = onAccess });
            self.hooked = true;
        }
        self.s.setTaint(&self.tracker);
        self.attached = true;
    }

    pub fn detach(self: *DataFlow) void {
        if (!self.attached) return;
        self.s.setTaint(null);
        if (self.watching) {
            self.s.sys.space.input.watch = null;
            self.watching = false;
        }
        if (self.hooked) {
            const hooks = &self.s.sys.space.hooks;
            for (hooks.items, 0..) |h, i| if (h.ctx == @as(?*anyopaque, self) and h.func == &onAccess) {
                _ = hooks.orderedRemove(i);
                break;
            };
            self.s.sys.space.tlb.flush();
            self.hooked = false;
        }
        self.attached = false;
    }

    /// The fuzz input was taken: an unmapped access's or a model's bytes
    /// are the next guest read's.
    fn took(ctx: *anyopaque, t: InputStream.Take) void {
        const self: *DataFlow = @ptrCast(@alignCast(ctx));
        switch (t.by) {
            .access, .model => self.takes.append(self.gpa, t) catch {},
            .bitband, .device, .irq, .inject => {},
        }
    }

    /// Every access: has the console input moved (a byte taken), and what
    /// did a read return?
    fn onAccess(ctx: ?*anyopaque, a: @import("../emu.zig").space.Access) ?u64 {
        const self: *DataFlow = @ptrCast(@alignCast(ctx.?));
        if (a.phase != .after or a.kind == .fetch) return null;
        self.noteConsole(a.addr);
        if (a.kind == .read and !a.host) self.last_read = .{ .addr = a.addr, .value = a.value, .valid = true };
        return null;
    }

    fn noteConsole(self: *DataFlow, addr: u64) void {
        const ci = &self.s.sys.space.console_in;
        const cpos = ci.pos;
        // Input given later rebases the buffer (its position back to 0).
        if (cpos < self.console_seen) self.console_seen = cpos;
        if (cpos <= self.console_seen) return;
        var i = self.console_seen;
        while (i < cpos) : (i += 1) {
            const bit = self.newLabel(.{ .kind = .console, .addr = addr, .offset = self.console_base + (i - self.console_seen), .pc = self.tracker.pc, .at = self.s.retired() });
            if (self.pending.items.len < 4096 and i < ci.data.len) self.pending.append(self.gpa, .{ .byte = ci.data[i], .bit = bit }) catch {};
        }
        self.console_base += cpos - self.console_seen;
        self.console_seen = cpos;
    }

    /// A new label (its bit), or "other" once 63 are taken.
    fn newLabel(self: *DataFlow, l: Label) Labels {
        if (self.labels.items.len < other_bit) {
            self.labels.append(self.gpa, l) catch {
                self.other += 1;
                return @as(Labels, 1) << other_bit;
            };
            return @as(Labels, 1) << @intCast(self.labels.items.len - 1);
        }
        self.other += 1;
        return @as(Labels, 1) << other_bit;
    }

    fn regLabel(self: *DataFlow, kind: @TypeOf(@as(Label, undefined).kind), addr: u64) Labels {
        if (self.by_reg.get(addr)) |b| return @as(Labels, 1) << b;
        const bit = self.newLabel(.{ .kind = kind, .addr = addr, .pc = self.tracker.pc, .at = self.s.retired() });
        if (bit != @as(Labels, 1) << other_bit) self.by_reg.put(self.gpa, addr, @intCast(@ctz(bit))) catch {};
        return bit;
    }

    fn isDevice(self: *DataFlow, addr: u64) bool {
        const found = self.s.sys.space.resolve(addr) orelse return false;
        return found[0].kind == .mmio;
    }

    fn unmapped(self: *DataFlow, addr: u64) bool {
        return self.s.sys.space.resolve(addr) == null;
    }

    fn readLabels(ctx: *anyopaque, addr: u64, n: u8) Labels {
        const self: *DataFlow = @ptrCast(@alignCast(ctx));
        var l: Labels = 0;
        const device = self.isDevice(addr);
        const none = !device and self.unmapped(addr);
        // A pending console byte, delivered by this device read.
        if (self.has_console and (device or none) and self.pending.items.len > 0 and
            self.last_read.valid and self.last_read.addr == addr)
        {
            const v: u8 = @truncate(self.last_read.value);
            if (self.pending.items[0].byte == v) {
                const bit = self.pending.items[0].bit;
                if (bit != @as(Labels, 1) << other_bit) {
                    const lab = &self.labels.items[@ctz(bit)];
                    lab.addr = addr;
                    lab.pc = self.tracker.pc;
                    lab.at = self.s.retired();
                }
                l |= bit;
                _ = self.pending.orderedRemove(0);
            }
        }
        self.last_read.valid = false;
        for (self.takes.items) |t| {
            var i = t.pos;
            while (i < t.pos + t.len) : (i += 1) l |= self.newLabel(.{ .kind = .fuzz, .addr = addr, .offset = i, .pc = self.tracker.pc, .at = self.s.retired() });
        }
        self.takes.clearRetainingCapacity();
        if (device or none) {
            for (self.specs.items) |spec| switch (spec) {
                .mmio => |m| if (addr < m.addr + m.len and m.addr < addr + n) {
                    l |= self.regLabel(.mmio, addr);
                },
                else => {},
            };
            if (device and self.has_devices) l |= self.regLabel(.device, addr);
            return l;
        }
        var i = addr;
        while (i < addr + n) : (i += 1) {
            if (self.mem.get(i)) |x| l |= x;
        }
        return l;
    }

    fn writeLabels(ctx: *anyopaque, addr: u64, n: u8, l: Labels) void {
        const self: *DataFlow = @ptrCast(@alignCast(ctx));
        if (self.isDevice(addr) or self.unmapped(addr)) {
            if (l == 0) return;
            const gop = self.device_writes.getOrPut(self.gpa, addr) catch return;
            if (!gop.found_existing) gop.value_ptr.* = .{};
            gop.value_ptr.labels |= l;
            gop.value_ptr.count += 1;
            gop.value_ptr.pc = self.tracker.pc;
            return;
        }
        var i = addr;
        while (i < addr + n) : (i += 1) {
            if (l == 0) {
                _ = self.mem.swapRemove(i);
            } else self.mem.put(self.gpa, i, l) catch {};
        }
    }

    fn readTaint(ctx: *anyopaque, addr: u64, n: u8) bool {
        _ = ctx;
        _ = addr;
        _ = n;
        // The label shadow decides; the bools follow it (taint.zig).
        return false;
    }

    fn writeTaint(ctx: *anyopaque, addr: u64, n: u8, tainted: bool) void {
        _ = ctx;
        _ = addr;
        _ = n;
        _ = tainted;
    }

    fn onCondition(ctx: *anyopaque, pc: u64, l: Labels, kind: taint.CondKind, a: u64, b: u64, taken: bool) void {
        const self: *DataFlow = @ptrCast(@alignCast(ctx));
        if (l == 0 and !self.branches.contains(pc)) return;
        const gop = self.decisions.getOrPut(self.gpa, pc) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .{ .kind = kind };
        const d = gop.value_ptr;
        // A branch beats a select at the same instruction.
        if (kind == .branch) d.kind = .branch;
        if (kind == .select and d.kind == .branch) return;
        d.executions += 1;
        if (l != 0) d.tainted += 1;
        if (taken) d.taken += 1;
        d.labels |= l;
        d.last_labels = l;
        d.last_a = a;
        d.last_b = b;
        d.last_taken = taken;
    }

    fn onPointer(ctx: *anyopaque, pc: u64, l: Labels, addr: u64, n: u8, is_store: bool) void {
        _ = n;
        const self: *DataFlow = @ptrCast(@alignCast(ctx));
        const gop = self.pointers.getOrPut(self.gpa, pc) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.labels |= l;
        if (is_store) gop.value_ptr.stores += 1 else gop.value_ptr.loads += 1;
        gop.value_ptr.last_addr = addr;
    }

    fn onStateStore(ctx: *anyopaque, pc: u64, l: Labels, offset: u64, n: u8) void {
        const self: *DataFlow = @ptrCast(@alignCast(ctx));
        if (self.pc_size == 0 or !(offset < self.pc_off + self.pc_size and self.pc_off < offset + n)) return;
        const gop = self.jumps.getOrPut(self.gpa, pc) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .{};
        gop.value_ptr.labels |= l;
        gop.value_ptr.count += 1;
        gop.value_ptr.pc = pc;
    }

    // -- the report ------------------------------------------------------------

    fn labelName(self: *const DataFlow, bit: u6, buf: []u8) []const u8 {
        if (bit == other_bit or bit >= self.labels.items.len) return std.fmt.bufPrint(buf, "other ({d} more sources)", .{self.other}) catch "other";
        const l = self.labels.items[bit];
        return switch (l.kind) {
            .console => std.fmt.bufPrint(buf, "console[{d}]", .{l.offset}),
            .fuzz => std.fmt.bufPrint(buf, "fuzz[{d}]", .{l.offset}),
            .device, .mmio => std.fmt.bufPrint(buf, "mmio 0x{x:0>8}", .{l.addr}),
            .mem => if (l.offset == 0 or (self.isByteLabel(bit)))
                std.fmt.bufPrint(buf, "mem 0x{x:0>8}", .{l.addr})
            else
                std.fmt.bufPrint(buf, "mem 0x{x:0>8}+{d}", .{ l.addr, l.offset }),
        } catch "?";
    }

    fn isByteLabel(self: *const DataFlow, bit: u6) bool {
        const l = self.labels.items[bit];
        for (self.specs.items) |sp| switch (sp) {
            .mem => |m| if (m.per_byte and l.addr >= m.addr and l.addr < m.addr + m.len) return true,
            else => {},
        };
        return false;
    }

    fn writeSources(self: *const DataFlow, jw: *Stringify, l: Labels) !void {
        try jw.beginArray();
        var x = l;
        var buf: [64]u8 = undefined;
        while (x != 0) {
            const bit: u6 = @intCast(@ctz(x));
            x &= x - 1;
            try jw.write(self.labelName(bit, &buf));
        }
        try jw.endArray();
    }

    fn sym(jw: *Stringify, syms: ?*const agent_json.Symbols, pc: u64) !void {
        if (syms) |q| try q.write(jw, pc) else try jw.write(null);
    }

    pub fn writeJson(self: *DataFlow, w: *Io.Writer, syms: ?*const agent_json.Symbols, pretty: bool) !void {
        var jw: Stringify = .{ .writer = w, .options = .{ .whitespace = if (pretty) .indent_1 else .minified } };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(schema);
        try jw.objectField("from");
        try jw.write(self.started);
        try jw.objectField("retired");
        try jw.write(self.s.retired());
        try jw.objectField("queries");
        try jw.beginArray();
        var buf: [96]u8 = undefined;
        for (self.specs.items) |sp| {
            var fw = Io.Writer.fixed(&buf);
            sp.format(&fw) catch {};
            try jw.write(fw.buffered());
        }
        try jw.endArray();

        try jw.objectField("labels");
        try jw.beginArray();
        for (self.labels.items, 0..) |l, i| {
            try jw.beginObject();
            try jw.objectField("id");
            try jw.write(i);
            try jw.objectField("name");
            try jw.write(self.labelName(@intCast(i), &buf));
            try jw.objectField("kind");
            try jw.write(@tagName(l.kind));
            try jw.objectField("address");
            try agent_json.hex(&jw, l.addr);
            try jw.objectField("pc");
            try agent_json.hexOpt(&jw, if (l.kind == .mem) null else l.pc);
            try jw.objectField("symbol");
            if (l.kind == .mem) try jw.write(null) else try sym(&jw, syms, l.pc);
            try jw.objectField("at");
            try jw.write(l.at);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.objectField("other_sources");
        try jw.write(self.other);

        // Decisions the sources reach, most-tainted first.
        const Order = struct {
            map: *const std.AutoArrayHashMapUnmanaged(u64, Decision),
            pub fn lessThan(c: @This(), a: usize, b: usize) bool {
                const x = c.map.values()[a];
                const y = c.map.values()[b];
                if (x.tainted != y.tainted) return x.tainted > y.tainted;
                return c.map.keys()[a] < c.map.keys()[b];
            }
        };
        const idx = try self.gpa.alloc(usize, self.decisions.count());
        defer self.gpa.free(idx);
        for (idx, 0..) |*p, i| p.* = i;
        std.mem.sort(usize, idx, Order{ .map = &self.decisions }, Order.lessThan);
        try jw.objectField("decisions");
        try jw.beginArray();
        for (idx) |i| {
            const d = self.decisions.values()[i];
            if (d.tainted == 0) continue;
            try self.writeDecision(&jw, self.decisions.keys()[i], d, syms);
        }
        try jw.endArray();

        try jw.objectField("branches");
        try jw.beginArray();
        for (self.branches.keys()) |pc| {
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(&jw, pc);
            try jw.objectField("symbol");
            try sym(&jw, syms, pc);
            if (self.decisions.get(pc)) |d| {
                try jw.objectField("reached");
                try jw.write(true);
                try jw.objectField("decided_by");
                try self.writeSources(&jw, d.labels);
                try jw.objectField("executions");
                try jw.write(d.executions);
                try jw.objectField("tainted");
                try jw.write(d.tainted);
                try jw.objectField("taken");
                try jw.write(d.taken);
                try jw.objectField("last");
                try self.writeLast(&jw, d);
                try jw.objectField("note");
                try jw.write(if (d.labels == 0) "no source reaches its condition: it is decided by constants, code or state from before the query" else "its condition depends on the sources listed");
            } else {
                try jw.objectField("reached");
                try jw.write(false);
                try jw.objectField("note");
                try jw.write("no condition at this pc ran during the query (not reached, or not a conditional instruction)");
            }
            try jw.endObject();
        }
        try jw.endArray();

        try jw.objectField("pointers");
        try jw.beginArray();
        for (self.pointers.keys(), self.pointers.values()) |pc, p| {
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(&jw, pc);
            try jw.objectField("symbol");
            try sym(&jw, syms, pc);
            try jw.objectField("loads");
            try jw.write(p.loads);
            try jw.objectField("stores");
            try jw.write(p.stores);
            try jw.objectField("last_address");
            try agent_json.hex(&jw, p.last_addr);
            try jw.objectField("sources");
            try self.writeSources(&jw, p.labels);
            try jw.endObject();
        }
        try jw.endArray();

        // Input-steered jumps: the pc written from a source, at an
        // instruction that is not a conditional branch on one.
        try jw.objectField("jumps");
        try jw.beginArray();
        for (self.jumps.keys(), self.jumps.values()) |pc, h| {
            if (self.decisions.get(pc)) |d| if (d.kind == .branch or d.tainted > 0) continue;
            try jw.beginObject();
            try jw.objectField("pc");
            try agent_json.hex(&jw, pc);
            try jw.objectField("symbol");
            try sym(&jw, syms, pc);
            try jw.objectField("count");
            try jw.write(h.count);
            try jw.objectField("sources");
            try self.writeSources(&jw, h.labels);
            try jw.endObject();
        }
        try jw.endArray();

        try jw.objectField("device_writes");
        try jw.beginArray();
        for (self.device_writes.keys(), self.device_writes.values()) |addr, h| {
            try jw.beginObject();
            try jw.objectField("address");
            try agent_json.hex(&jw, addr);
            try jw.objectField("count");
            try jw.write(h.count);
            try jw.objectField("last_pc");
            try agent_json.hex(&jw, h.pc);
            try jw.objectField("symbol");
            try sym(&jw, syms, h.pc);
            try jw.objectField("sources");
            try self.writeSources(&jw, h.labels);
            try jw.endObject();
        }
        try jw.endArray();

        // Where the input landed in memory, as ranges of bytes with the
        // same sources.
        try jw.objectField("memory");
        try jw.beginArray();
        {
            const keys = try self.gpa.dupe(u64, self.mem.keys());
            defer self.gpa.free(keys);
            std.mem.sort(u64, keys, {}, std.sort.asc(u64));
            var i: usize = 0;
            var ranges: usize = 0;
            while (i < keys.len) {
                var j = i;
                const l = self.mem.get(keys[i]).?;
                while (j + 1 < keys.len and keys[j + 1] == keys[j] + 1 and self.mem.get(keys[j + 1]).? == l) j += 1;
                if (ranges < 256) {
                    try jw.beginObject();
                    try jw.objectField("address");
                    try agent_json.hex(&jw, keys[i]);
                    try jw.objectField("size");
                    try jw.write(keys[j] - keys[i] + 1);
                    try jw.objectField("sources");
                    try self.writeSources(&jw, l);
                    try jw.endObject();
                }
                ranges += 1;
                i = j + 1;
            }
        }
        try jw.endArray();

        try jw.objectField("registers");
        try jw.beginArray();
        for (self.s.traceArch().schema) |r| {
            const l = self.tracker.stateRangeLabels(r.offset, r.size);
            if (l == 0) continue;
            try jw.beginObject();
            try jw.objectField("name");
            try jw.write(r.name);
            try jw.objectField("sources");
            try self.writeSources(&jw, l);
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
    }

    fn writeLast(self: *const DataFlow, jw: *Stringify, d: Decision) !void {
        try jw.beginObject();
        if (d.kind == .branch) {
            try jw.objectField("compared");
            try jw.beginArray();
            try agent_json.hex(jw, d.last_a);
            try agent_json.hex(jw, d.last_b);
            try jw.endArray();
            try jw.objectField("taken");
            try jw.write(d.last_taken);
        }
        try jw.objectField("sources");
        try self.writeSources(jw, d.last_labels);
        try jw.endObject();
    }

    fn writeDecision(self: *const DataFlow, jw: *Stringify, pc: u64, d: Decision, syms: ?*const agent_json.Symbols) !void {
        try jw.beginObject();
        try jw.objectField("pc");
        try agent_json.hex(jw, pc);
        try jw.objectField("symbol");
        try sym(jw, syms, pc);
        try jw.objectField("kind");
        try jw.write(@tagName(d.kind));
        try jw.objectField("executions");
        try jw.write(d.executions);
        try jw.objectField("tainted");
        try jw.write(d.tainted);
        try jw.objectField("taken");
        try jw.write(d.taken);
        try jw.objectField("sources");
        try self.writeSources(jw, d.labels);
        try jw.objectField("last");
        try self.writeLast(jw, d);
        try jw.endObject();
    }
};

// ---------------------------------------------------------------------------

const testing = std.testing;

test "source specs parse and print back" {
    try testing.expectEqual(Spec.console, try Spec.parse("console"));
    try testing.expectEqual(Spec.devices, try Spec.parse("devices"));
    const m = try Spec.parse("mmio:0x40011004");
    try testing.expectEqual(@as(u64, 0x40011004), m.mmio.addr);
    try testing.expectEqual(@as(u64, 4), m.mmio.len);
    const r = try Spec.parse("mem:0x20000000+64:bytes");
    try testing.expect(r.mem.per_byte);
    try testing.expectEqual(@as(u64, 64), r.mem.len);
    try testing.expectError(error.BadSource, Spec.parse("mem:0x20000000"));
    try testing.expectError(error.BadSource, Spec.parse("disk"));
    var buf: [64]u8 = undefined;
    var w = Io.Writer.fixed(&buf);
    try r.format(&w);
    try testing.expectEqualStrings("mem:0x20000000+64:bytes", w.buffered());
}

test "a bit-band store's read of its unmapped target labels nothing; the next load is labelled with its own byte (PLAN.md M33 FT-13)" {
    // As solve.zig's test of the same shape: the window's read-modify-write
    // takes fuzz[0..4], the `ldrb` fuzz[4]; the compare's sources are
    // fuzz[4] alone (they were fuzz[0..5]).
    // 0x100 ldr r5, =0x42000000; movs r4, #1; str r4, [r5]
    // 0x106 ldr r3, =0x40000004; ldrb r0, [r3]; cmp r0, #0x41; beq 0x112
    const hw = [_]u16{ 0x4D04, 0x2401, 0x602C, 0x4B04, 0x7818, 0x2841, 0xD001, 0xE7FE, 0xBF00, 0xE7FE, 0x0000, 0x4200, 0x0004, 0x4000 };
    var code: [hw.len * 2]u8 = undefined;
    for (hw, 0..) |h, i| std.mem.writeInt(u16, code[2 * i ..][0..2], h, .little);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const gpa = testing.allocator;
    var flash: [0x200]u8 = @splat(0);
    @memcpy(flash[0x100..][0..code.len], &code);
    std.mem.writeInt(u32, flash[0..4], 0x2000_1000, .little);
    std.mem.writeInt(u32, flash[4..8], 0x101, .little);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "fw.bin", .data = &flash });
    const img_path = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/fw.bin", .{tmp.sub_path});
    defer gpa.free(img_path);
    var d = session_mod.Diagnostic{};
    const s = try Session.create(gpa, testing.io, .{
        .machine_path = "df.json",
        .machine_text = "{\"name\": \"t\", \"arch\": \"armv7m\", \"cpu\": \"cortex-m3\", \"memory\": [{\"name\": \"flash\", \"kind\": \"rom\", \"base\": \"0x0\", \"size\": \"0x10000\"}, {\"name\": \"ram\", \"kind\": \"ram\", \"base\": \"0x20000000\", \"size\": \"0x10000\"}], \"flash\": \"flash\", \"vector_table\": \"0x0\", \"unmapped\": \"fuzz\"}",
        .image_path = img_path,
    }, &d);
    defer s.destroy();
    const input = [_]u8{0} ** 8;
    s.sys.space.input.setFuzz(&input);
    try testing.expect(s.boot() == null);
    var f = DataFlow.init(gpa, s);
    defer f.deinit();
    try f.addSource(.fuzz);
    try f.attach();
    _ = try s.run(20);
    f.detach();
    const dec = f.decisions.get(0x10c) orelse return error.NoDecision;
    var offsets: std.ArrayList(u64) = .empty;
    defer offsets.deinit(gpa);
    for (f.labels.items, 0..) |l, i| if (dec.labels & (@as(Labels, 1) << @intCast(i)) != 0) try offsets.append(gpa, l.offset);
    try testing.expectEqualSlices(u64, &.{4}, offsets.items);
}
