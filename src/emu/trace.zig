//! The binary trace (`emu --trace-out FILE`), and what renders it.
//!
//! A versioned little-endian record stream: every retired instruction (pc,
//! the lifter's extra word, and the CPU-state words that changed), every
//! guest memory access (with the old value of a store to memory), MMIO
//! device accesses, exception entry and return, reset, everything else the
//! run wrote to stderr, and the stop. The text trace (`--trace`) is one
//! rendering of it: `ladybug trace render FILE` reproduces `emu --trace`'s
//! stderr byte for byte. The format is documented in docs/trace-format.md;
//! this file is its reference implementation.
//!
//! The recorder mirrors the engine's text trace exactly -- the same events
//! at the same moments (a line is rendered when its instruction retires,
//! rendered again if an exception is taken before the next one, and written
//! when the next one retires) -- so the renderer, replaying the events
//! against a shadow copy of the CPU state, writes the same bytes in the
//! same order.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const space_mod = @import("space.zig");
const AddressSpace = space_mod.AddressSpace;
const Access = space_mod.Access;

pub const magic = "LBTRACE\x00";
pub const version: u16 = 3;

/// Record tags. Every record is a tag byte, a u32 payload length and the
/// payload; a reader skips tags it does not know.
pub const Tag = enum(u8) {
    /// Once, before any instruction: the architecture, the CPU, the state
    /// schema, the memory map and the whole initial state.
    arch = 0x01,
    /// An instruction retired: pc (u64), extra (u32), then a state delta.
    insn = 0x02,
    /// An exception was taken between two instructions: a state delta, and
    /// the last instruction's line is rendered again from the new state.
    rehold = 0x03,
    /// An instruction retired by taking a synchronous exception: pc, a
    /// delta; its line is written at once.
    fault_insn = 0x04,
    /// A run ended: the last instruction's line is written.
    release = 0x05,
    /// Bytes the run wrote to stderr other than the text trace (fault
    /// notes, diagnostics, the stop line): u32 length, bytes.
    log = 0x06,
    /// A guest memory access.
    mem = 0x07,
    /// Exception entry or return, or a reset.
    event = 0x08,
    /// The stop: retired (u64), u32 length, its description.
    stop = 0x09,
    /// State changed outside an instruction (a debugger, a restore): a delta.
    state = 0x0a,
    /// Several cores (PLAN.md M19): what follows is core n's (u8); each
    /// core's deltas are against its own state, all zeros before its first.
    core = 0x0b,
    end = 0xff,
    _,
};

/// One register of the CPU state: a name, and where it lives.
pub const Reg = struct { name: []const u8, offset: u32, size: u8 };

/// The state schema of an `extern struct` of integers and arrays of them:
/// `r: [16]u32` becomes r0..r15. What a trace (and a snapshot) records so a
/// layout change is detected rather than misread.
pub fn schemaOf(comptime T: type) []const Reg {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var regs: []const Reg = &.{};
        for (@typeInfo(T).@"struct".fields) |f| {
            const off = @offsetOf(T, f.name);
            switch (@typeInfo(f.type)) {
                .int => regs = regs ++ &[_]Reg{.{ .name = f.name, .offset = off, .size = @sizeOf(f.type) }},
                .array => |a| {
                    for (0..a.len) |i| regs = regs ++ &[_]Reg{.{
                        .name = std.fmt.comptimePrint("{s}{d}", .{ f.name, i }),
                        .offset = off + i * @sizeOf(a.child),
                        .size = @sizeOf(a.child),
                    }};
                },
                else => @compileError("schemaOf: unsupported field " ++ f.name),
            }
        }
        const final = regs[0..regs.len].*;
        return &final;
    }
}

/// A memory access record's flags.
pub const MemFlags = packed struct(u8) {
    write: bool = false,
    /// The address is a device (an MMIO region); `region` names it.
    mmio: bool = false,
    /// Nothing is mapped there.
    unmapped: bool = false,
    /// A store to memory: `old` is what was there before.
    has_old: bool = false,
    signed: bool = false,
    /// ladybug wrote this on the guest's behalf -- a peripheral's DMA or
    /// page erase, data injection -- so no instruction made it (`pc` is
    /// 0) and `len` is how many bytes it covered.
    host: bool = false,
    /// The access went through an alias, a bit-band window or an MMU:
    /// `addr` is where it landed, and the record carries the address as
    /// issued.
    aliased: bool = false,
    /// A big-endian access: `value`'s most significant byte is at `addr`.
    big: bool = false,
};

pub const EventKind = enum(u8) {
    exception_entry = 1,
    exception_return = 2,
    reset = 3,
    /// A call replaced by a high-level handler (src/rehost/hle.zig): `number` the
    /// replacement's index, `from` the function, `to` the return address.
    hle = 4,
    _,
};

/// Exception entry and return, and reset, as a core reports them.
pub const Event = struct {
    kind: EventKind,
    /// The exception number (the architecture's own numbering).
    number: u32 = 0,
    /// Where it was taken from (the return address) or returned from.
    from: u64 = 0,
    /// Where execution continues.
    to: u64 = 0,
};

/// Where a core sends its events (null: nobody is listening).
pub const EventSink = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, e: Event) void,

    pub fn emit(self: EventSink, e: Event) void {
        self.func(self.ctx, e);
    }
};

/// Everything about the machine the renderer needs, written once.
pub const ArchInfo = struct {
    /// "arm-m" or "arm-a": which text formatter renders the lines.
    arch: []const u8,
    cpu: []const u8,
    /// Formatter flags (bit 0: FP registers in the line).
    flags: u32,
    schema: []const Reg,
};

pub const FLAG_FP: u32 = 1;
/// The machine has several cores: text lines end in ` cpu=N` (`Tag.core`).
pub const FLAG_SMP: u32 = 2;

// -- recording ------------------------------------------------------------------

pub const Recorder = struct {
    gpa: Allocator,
    w: *Io.Writer,
    /// The CPU state as the trace last described it, padded to whole words.
    shadow: []u8 = &.{},
    /// The current state, padded like `shadow` (scratch for `delta`).
    cur: []u8 = &.{},
    started: bool = false,
    /// Flushed before every record, so bytes written to stderr through it
    /// land in the stream before what follows them (`Tee`).
    tee: ?*Io.Writer = null,
    space: ?*AddressSpace = null,
    /// The old value of the store in flight (the `before` phase saw it).
    pending_old: ?u64 = null,
    failed: bool = false,
    /// The record being built (its tag, and its payload in `rb`): written
    /// out, with its length, when the next one starts.
    open_tag: ?Tag = null,
    rb: std.ArrayList(u8) = .empty,
    /// Several cores: the one whose state `shadow` is, and the others'
    /// shadows (null: none recorded yet, all zeros).
    core: u8 = 0,
    shadows: [max_cores]?[]u8 = @splat(null),

    pub const max_cores = 8;

    pub fn init(gpa: Allocator, w: *Io.Writer) Recorder {
        var r = Recorder{ .gpa = gpa, .w = w };
        r.w.writeAll(magic) catch {
            r.failed = true;
        };
        r.w.writeInt(u16, version, .little) catch {
            r.failed = true;
        };
        r.w.writeInt(u16, 0, .little) catch {
            r.failed = true;
        };
        return r;
    }

    pub fn deinit(self: *Recorder) void {
        for (self.shadows) |s| if (s) |b| self.gpa.free(b);
        self.gpa.free(self.shadow);
        self.gpa.free(self.cur);
        self.rb.deinit(self.gpa);
    }

    fn sync(self: *Recorder) void {
        if (self.tee) |t| t.flush() catch {};
    }

    fn put(self: *Recorder, comptime T: type, v: T) void {
        self.bytes(&std.mem.toBytes(std.mem.nativeToLittle(T, v)));
    }

    fn bytes(self: *Recorder, b: []const u8) void {
        self.rb.appendSlice(self.gpa, b) catch {
            self.failed = true;
        };
    }

    /// Write out the record being built.
    fn close(self: *Recorder) void {
        const t = self.open_tag orelse return;
        self.open_tag = null;
        self.w.writeByte(@intFromEnum(t)) catch {
            self.failed = true;
        };
        self.w.writeInt(u32, @intCast(self.rb.items.len), .little) catch {
            self.failed = true;
        };
        self.w.writeAll(self.rb.items) catch {
            self.failed = true;
        };
        self.rb.clearRetainingCapacity();
    }

    /// A name of at most 255 bytes (longer ones are cut there: region,
    /// register and core names are short).
    fn str8(self: *Recorder, s: []const u8) void {
        const n: u8 = @intCast(@min(s.len, 255));
        self.put(u8, n);
        self.bytes(s[0..n]);
    }

    /// Start a record (writing out the one before).
    fn tag(self: *Recorder, t: Tag) void {
        self.close();
        self.open_tag = t;
    }

    /// The machine, and the state as it is now.
    pub fn begin(self: *Recorder, info: ArchInfo, state: []const u8, space: *AddressSpace) Allocator.Error!void {
        self.sync();
        self.space = space;
        const padded = (state.len + 3) & ~@as(usize, 3);
        self.shadow = try self.gpa.alloc(u8, padded);
        self.cur = try self.gpa.alloc(u8, padded);
        @memset(self.shadow, 0);
        @memset(self.cur, 0);
        @memcpy(self.shadow[0..state.len], state);
        self.tag(.arch);
        self.str8(info.arch);
        self.str8(info.cpu);
        self.put(u32, info.flags);
        self.put(u32, @intCast(state.len));
        self.put(u16, @intCast(info.schema.len));
        for (info.schema) |r| {
            self.str8(r.name);
            self.put(u32, r.offset);
            self.put(u8, r.size);
        }
        self.put(u16, @intCast(space.regions.items.len));
        for (space.regions.items) |r| {
            self.put(u8, switch (r.kind) {
                .ram => 0,
                .rom => 1,
                .mmio => 2,
                .alias => 3,
                else => 4,
            });
            self.put(u64, r.base);
            self.put(u64, r.size);
            self.str8(r.name);
        }
        self.bytes(state);
        self.started = true;
    }

    /// The words of `state` that differ from the shadow, as runs:
    /// u16 count, then per run u16 first word, u8 words, the bytes.
    fn delta(self: *Recorder, state: []const u8) void {
        const words = self.shadow.len / 4;
        const cur_w = self.cur;
        @memcpy(cur_w[0..state.len], state);
        // Count the runs first.
        var runs: u16 = 0;
        var i: usize = 0;
        while (i < words) {
            if (std.mem.eql(u8, cur_w[i * 4 ..][0..4], self.shadow[i * 4 ..][0..4])) {
                i += 1;
                continue;
            }
            var j = i;
            while (j < words and j - i < 255 and !std.mem.eql(u8, cur_w[j * 4 ..][0..4], self.shadow[j * 4 ..][0..4])) j += 1;
            runs += 1;
            i = j;
        }
        self.put(u16, runs);
        i = 0;
        while (i < words) {
            if (std.mem.eql(u8, cur_w[i * 4 ..][0..4], self.shadow[i * 4 ..][0..4])) {
                i += 1;
                continue;
            }
            var j = i;
            while (j < words and j - i < 255 and !std.mem.eql(u8, cur_w[j * 4 ..][0..4], self.shadow[j * 4 ..][0..4])) j += 1;
            self.put(u16, @intCast(i));
            self.put(u8, @intCast(j - i));
            self.bytes(cur_w[i * 4 .. j * 4]);
            @memcpy(self.shadow[i * 4 .. j * 4], cur_w[i * 4 .. j * 4]);
            i = j;
        }
    }

    pub fn insn(self: *Recorder, pc: u64, extra: u32, state: []const u8) void {
        if (!self.started) return;
        self.sync();
        self.tag(.insn);
        self.put(u64, pc);
        self.put(u32, extra);
        self.delta(state);
    }

    /// What follows is core `i`'s (several cores).
    pub fn switchCore(self: *Recorder, i: u8) void {
        if (!self.started or i == self.core or i >= max_cores) return;
        const fresh = self.shadows[i] orelse blk: {
            const b = self.gpa.alloc(u8, self.shadow.len) catch {
                self.failed = true;
                return;
            };
            @memset(b, 0);
            break :blk b;
        };
        self.shadows[self.core] = self.shadow;
        self.shadows[i] = null;
        self.shadow = fresh;
        self.core = i;
        self.sync();
        self.tag(.core);
        self.put(u8, i);
    }

    pub fn rehold(self: *Recorder, state: []const u8) void {
        if (!self.started) return;
        self.sync();
        self.tag(.rehold);
        self.delta(state);
    }

    pub fn faultInsn(self: *Recorder, pc: u64, state: []const u8) void {
        if (!self.started) return;
        self.sync();
        self.tag(.fault_insn);
        self.put(u64, pc);
        self.delta(state);
    }

    pub fn release(self: *Recorder) void {
        if (!self.started) return;
        self.sync();
        self.tag(.release);
    }

    pub fn stateChanged(self: *Recorder, state: []const u8) void {
        if (!self.started) return;
        self.sync();
        self.tag(.state);
        self.delta(state);
    }

    pub fn log(self: *Recorder, b: []const u8) void {
        if (b.len == 0) return;
        self.tag(.log);
        self.put(u32, @intCast(b.len));
        self.bytes(b);
    }

    pub fn event(self: *Recorder, e: Event) void {
        if (!self.started) return;
        self.sync();
        self.tag(.event);
        self.put(u8, @intFromEnum(e.kind));
        self.put(u32, e.number);
        self.put(u64, e.from);
        self.put(u64, e.to);
    }

    pub fn stop(self: *Recorder, retired: u64, text: []const u8) void {
        self.sync();
        self.tag(.stop);
        self.put(u64, retired);
        self.put(u32, @intCast(text.len));
        self.bytes(text);
    }

    pub fn end(self: *Recorder) void {
        self.sync();
        self.tag(.end);
        self.close();
        self.w.flush() catch {
            self.failed = true;
        };
    }

    // -- the memory hook --

    pub fn memHook(self: *Recorder) space_mod.Hook {
        return .{ .ctx = self, .func = onAccess };
    }

    /// How many bytes this access changed (or read) at `a.pa`, which is
    /// what the record's `addr` names. For a Cortex-M bit-band write that
    /// is the one byte it modifies, not the four the guest's store named:
    /// the record says what happened to the bytes it points at, so a
    /// reader can write `value` over `size` bytes at `addr` and be right.
    /// A host write keeps `size` for `value`'s width and carries the whole
    /// range in `len`.
    fn landedBytes(a: Access) u8 {
        if (a.host or a.pa_size == 0 or a.pa_size >= a.size) return a.size;
        return @intCast(a.pa_size);
    }

    fn onAccess(ctx: ?*anyopaque, a: Access) ?u64 {
        const self: *Recorder = @ptrCast(@alignCast(ctx.?));
        if (!self.started or a.kind == .fetch) return null;
        const sp = self.space.?;
        if (a.phase == .before) {
            self.pending_old = null;
            if (a.kind == .write and sp.identityMapped()) {
                if (sp.resolve(a.pa)) |found| switch (found[0].kind) {
                    .ram, .rom => {
                        const n = landedBytes(a);
                        var buf: [8]u8 = @splat(0);
                        if (sp.readBytes(a.pa, buf[0..n])) |_| {
                            self.pending_old = std.mem.readInt(u64, &buf, a.endian);
                            if (a.endian == .big) self.pending_old = self.pending_old.? >> @intCast(64 - 8 * @as(u32, n));
                        } else |_| {}
                    },
                    else => {},
                };
            }
            return null;
        }
        // Where the bytes are: behind an MMU, the physical address the
        // access used, recorded as an alias is, with the issued address
        // beside it.
        const landed = a.phys orelse a.pa;
        var flags = MemFlags{
            .write = a.kind == .write,
            .signed = a.signed,
            .host = a.host,
            .aliased = a.aliased or landed != a.pa,
            .big = a.endian == .big,
        };
        var region: u16 = 0xffff;
        // The device or memory the access landed on (without the physical
        // address -- an MMU's access split across pages -- there is none).
        if (sp.identityMapped() or a.phys != null) {
            if (sp.resolve(landed)) |found| {
                for (sp.regions.items, 0..) |*r, i| if (r == found[0]) {
                    region = @intCast(i);
                };
                if (found[0].kind == .mmio) flags.mmio = true;
            } else flags.unmapped = true;
        }
        if (a.kind == .write) if (self.pending_old) |_| {
            flags.has_old = true;
        };
        self.sync();
        self.tag(.mem);
        self.put(u8, @bitCast(flags));
        self.put(u8, landedBytes(a));
        self.put(u64, a.pc);
        self.put(u64, landed);
        self.put(u64, a.value);
        if (flags.has_old) self.put(u64, self.pending_old.?);
        self.put(u16, region);
        if (flags.host) self.put(u64, a.pa_size);
        if (flags.aliased) self.put(u64, a.addr);
        self.pending_old = null;
        return null;
    }

    // -- the event sink --

    pub fn eventSink(self: *Recorder) EventSink {
        return .{ .ctx = self, .func = onEvent };
    }

    fn onEvent(ctx: *anyopaque, e: Event) void {
        const self: *Recorder = @ptrCast(@alignCast(ctx));
        self.event(e);
    }
};

/// A writer that passes everything to `inner` and records it in the trace
/// as `log` records: what the run writes to stderr besides the text trace.
pub const Tee = struct {
    inner: *Io.Writer,
    rec: *Recorder,
    interface: Io.Writer,

    pub fn init(inner: *Io.Writer, rec: *Recorder, buffer: []u8) Tee {
        return .{ .inner = inner, .rec = rec, .interface = .{
            .vtable = &.{ .drain = drain, .flush = flush },
            .buffer = buffer,
        } };
    }

    fn pass(self: *Tee, b: []const u8) Io.Writer.Error!void {
        if (b.len == 0) return;
        self.rec.log(b);
        try self.inner.writeAll(b);
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Tee = @alignCast(@fieldParentPtr("interface", w));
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
        const self: *Tee = @alignCast(@fieldParentPtr("interface", w));
        try self.pass(w.buffer[0..w.end]);
        w.end = 0;
        try self.inner.flush();
    }
};

// -- reading ----------------------------------------------------------------------

pub const ReadError = error{ NotATrace, UnsupportedVersion, Truncated, BadRecord, NoArch } || Allocator.Error;

/// The largest CPU state a trace may describe.
pub const max_state = 1 << 16;

pub const Region = struct { kind: u8, base: u64, size: u64, name: []const u8 };

pub const Mem = struct {
    flags: MemFlags,
    size: u8,
    pc: u64,
    /// Where the access landed, after aliases and bit-band windows.
    addr: u64,
    value: u64,
    old: ?u64,
    region: ?u16,
    /// A host write's length in bytes (`flags.host`), else `size`.
    len: u64 = 0,
    /// The address the guest issued, where that is not `addr`
    /// (`flags.aliased`).
    issued: ?u64 = null,
};

/// A decoded record. Slices point into the trace bytes.
pub const Record = union(enum) {
    arch: struct { info: ArchInfo, state: []const u8, regions: []const Region },
    insn: struct { pc: u64, extra: u32 },
    rehold,
    fault_insn: struct { pc: u64 },
    release,
    log: []const u8,
    mem: Mem,
    event: Event,
    stop: struct { retired: u64, text: []const u8 },
    state,
    core: u8,
    end,
};

/// Reads records from a whole trace in memory, keeping the CPU state
/// current: after `next` returns a record, `state` is the state it
/// describes.
pub const Reader = struct {
    gpa: Allocator,
    b: []const u8,
    at: usize = 0,
    state: []u8 = &.{},
    state_len: usize = 0,
    schema: []Reg = &.{},
    regions: []Region = &.{},
    /// The end of the record being read.
    end: usize = 0,
    /// Several cores: whose state `state` is, and the others'.
    core: u8 = 0,
    states: [Recorder.max_cores]?[]u8 = @splat(null),

    pub fn init(gpa: Allocator, b: []const u8) ReadError!Reader {
        if (b.len < 12 or !std.mem.eql(u8, b[0..8], magic)) return error.NotATrace;
        if (std.mem.readInt(u16, b[8..10], .little) != version) return error.UnsupportedVersion;
        return .{ .gpa = gpa, .b = b, .at = 12, .end = b.len };
    }

    pub fn deinit(self: *Reader) void {
        for (self.states) |s| if (s) |b| self.gpa.free(b);
        self.gpa.free(self.state);
        self.gpa.free(self.schema);
        self.gpa.free(self.regions);
    }

    fn take(self: *Reader, n: usize) ReadError![]const u8 {
        if (self.end - self.at < n) return error.Truncated;
        defer self.at += n;
        return self.b[self.at..][0..n];
    }

    fn int(self: *Reader, comptime T: type) ReadError!T {
        return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }

    fn str8(self: *Reader) ReadError![]const u8 {
        return self.take(try self.int(u8));
    }

    fn applyDelta(self: *Reader) ReadError!void {
        if (self.state.len == 0) return error.NoArch;
        const runs = try self.int(u16);
        for (0..runs) |_| {
            const w = try self.int(u16);
            const n = try self.int(u8);
            const data = try self.take(@as(usize, n) * 4);
            if ((@as(usize, w) + n) * 4 > self.state.len) return error.BadRecord;
            @memcpy(self.state[@as(usize, w) * 4 ..][0..data.len], data);
        }
    }

    /// The next record, or null at the end of the stream.
    pub fn next(self: *Reader) ReadError!?Record {
        while (true) {
            if (self.at >= self.b.len) return null;
            self.end = self.b.len;
            const t: Tag = @enumFromInt((try self.take(1))[0]);
            const len = try self.int(u32);
            if (self.b.len - self.at < len) return error.Truncated;
            const rec_end = self.at + len;
            self.end = rec_end;
            // Whatever the record says, the next one starts after it.
            defer {
                self.at = rec_end;
                self.end = self.b.len;
            }
            if (try self.record(t)) |r| return r;
        }
    }

    /// One record's payload; null for a tag this reader does not know.
    fn record(self: *Reader, t: Tag) ReadError!?Record {
        switch (t) {
            .arch => {
                const arch = try self.str8();
                const cpu = try self.str8();
                const flags = try self.int(u32);
                const n = try self.int(u32);
                if (n > max_state) return error.BadRecord;
                const nregs = try self.int(u16);
                self.gpa.free(self.schema);
                self.schema = &.{};
                const schema = try self.gpa.alloc(Reg, nregs);
                self.schema = schema;
                for (schema) |*r| {
                    r.name = try self.str8();
                    r.offset = try self.int(u32);
                    r.size = try self.int(u8);
                    // Every register inside the state, and at most 8 bytes.
                    if (r.size == 0 or r.size > 8 or @as(u64, r.offset) + r.size > n) return error.BadRecord;
                }
                const nreg = try self.int(u16);
                // Each buffer let go before its replacement is made: on
                // OOM, deinit must not free it a second time (M32 BUG-3).
                self.gpa.free(self.regions);
                self.regions = &.{};
                self.regions = try self.gpa.alloc(Region, nreg);
                for (self.regions) |*r| {
                    r.kind = try self.int(u8);
                    r.base = try self.int(u64);
                    r.size = try self.int(u64);
                    r.name = try self.str8();
                }
                const st = try self.take(n);
                // A new state for every core: the ones parked under the
                // last arch record are of its size, not this one's (M32
                // BUG-3). A core switched to later starts from zeros.
                for (&self.states) |*s| if (s.*) |old| {
                    self.gpa.free(old);
                    s.* = null;
                };
                self.gpa.free(self.state);
                self.state = &.{};
                self.state = try self.gpa.alloc(u8, (n + 3) & ~@as(usize, 3));
                @memset(self.state, 0);
                @memcpy(self.state[0..n], st);
                self.state_len = n;
                return .{ .arch = .{ .info = .{ .arch = arch, .cpu = cpu, .flags = flags, .schema = self.schema }, .state = st, .regions = self.regions } };
            },
            .insn => {
                const pc = try self.int(u64);
                const extra = try self.int(u32);
                try self.applyDelta();
                return .{ .insn = .{ .pc = pc, .extra = extra } };
            },
            .rehold => {
                try self.applyDelta();
                return .rehold;
            },
            .fault_insn => {
                const pc = try self.int(u64);
                try self.applyDelta();
                return .{ .fault_insn = .{ .pc = pc } };
            },
            .state => {
                try self.applyDelta();
                return .state;
            },
            .release => return .release,
            .core => {
                const i = try self.int(u8);
                if (i >= Recorder.max_cores) return error.BadRecord;
                if (self.state.len == 0) return error.NoArch;
                if (i != self.core) {
                    const fresh = self.states[i] orelse blk: {
                        const b = try self.gpa.alloc(u8, self.state.len);
                        @memset(b, 0);
                        break :blk b;
                    };
                    self.states[self.core] = self.state;
                    self.states[i] = null;
                    self.state = fresh;
                    self.core = i;
                }
                return .{ .core = i };
            },
            .log => return .{ .log = try self.take(try self.int(u32)) },
            .mem => {
                const flags: MemFlags = @bitCast(try self.int(u8));
                const size = try self.int(u8);
                const pc = try self.int(u64);
                const addr = try self.int(u64);
                const value = try self.int(u64);
                const old: ?u64 = if (flags.has_old) try self.int(u64) else null;
                const region = try self.int(u16);
                if (size == 0 or size > 8) return error.BadRecord;
                const len: u64 = if (flags.host) try self.int(u64) else size;
                const issued: ?u64 = if (flags.aliased) try self.int(u64) else null;
                return .{ .mem = .{ .flags = flags, .size = size, .pc = pc, .addr = addr, .value = value, .old = old, .region = if (region == 0xffff) null else region, .len = len, .issued = issued } };
            },
            .event => {
                const kind: EventKind = @enumFromInt(try self.int(u8));
                const number = try self.int(u32);
                const from = try self.int(u64);
                const to = try self.int(u64);
                return .{ .event = .{ .kind = kind, .number = number, .from = from, .to = to } };
            },
            .stop => {
                const retired = try self.int(u64);
                const text = try self.take(try self.int(u32));
                return .{ .stop = .{ .retired = retired, .text = text } };
            },
            .end => return .end,
            _ => return null,
        }
    }

    /// The live state, as long as the trace recorded.
    pub fn stateBytes(self: *const Reader) []const u8 {
        return self.state[0..self.state_len];
    }
};

// -- rendering --------------------------------------------------------------------

/// Formats one text-trace line from a state: an architecture's
/// `formatTrace`, and the state size it expects.
pub const Formatter = struct {
    func: *const fn (state: []const u8, flags: u32, w: *Io.Writer, pc: u64) Io.Writer.Error!void,
    state_size: usize,
};

pub const RenderError = ReadError || Io.Writer.Error || error{ UnknownArch, StateSizeMismatch };

/// The text trace, as `emu --trace` writes it to stderr. `formatter` maps
/// an ArchInfo.arch name to its line formatter.
pub fn renderText(gpa: Allocator, trace: []const u8, out: *Io.Writer, formatter: *const fn ([]const u8) ?Formatter) RenderError!void {
    var r = try Reader.init(gpa, trace);
    defer r.deinit();
    var fmt: ?Formatter = null;
    var flags: u32 = 0;
    // The held line: rendered when its instruction retired (or again after
    // an exception), written when the next one retires.
    var held: std.Io.Writer.Allocating = .init(gpa);
    defer held.deinit();
    var held_pc: ?u64 = null;
    while (try r.next()) |rec| switch (rec) {
        .arch => |a| {
            const f = formatter(a.info.arch) orelse return error.UnknownArch;
            if (a.state.len != f.state_size) return error.StateSizeMismatch;
            fmt = f;
            flags = a.info.flags;
        },
        .insn => |i| {
            const f = fmt orelse return error.NoArch;
            if (held_pc != null) try out.writeAll(held.written());
            held.clearRetainingCapacity();
            try f.func(r.stateBytes(), flags & ~FLAG_SMP, &held.writer, i.pc);
            if (flags & FLAG_SMP != 0) try tagCore(&held, r.core);
            held_pc = i.pc;
        },
        .rehold => if (held_pc) |pc| {
            held.clearRetainingCapacity();
            try fmt.?.func(r.stateBytes(), flags & ~FLAG_SMP, &held.writer, pc);
            if (flags & FLAG_SMP != 0) try tagCore(&held, r.core);
        },
        .fault_insn => |fi| {
            const f = fmt orelse return error.NoArch;
            if (held_pc != null) try out.writeAll(held.written());
            held_pc = null;
            if (flags & FLAG_SMP != 0) {
                held.clearRetainingCapacity();
                try f.func(r.stateBytes(), flags & ~FLAG_SMP, &held.writer, fi.pc);
                try tagCore(&held, r.core);
                try out.writeAll(held.written());
                held.clearRetainingCapacity();
            } else try f.func(r.stateBytes(), flags, out, fi.pc);
        },
        .release => if (held_pc != null) {
            try out.writeAll(held.written());
            held_pc = null;
        },
        .log => |b| try out.writeAll(b),
        else => {},
    };
    if (held_pc != null) try out.writeAll(held.written());
}

/// A rendered line of one of several cores: ` cpu=N` before its newline,
/// as the engine writes it.
fn tagCore(line: *std.Io.Writer.Allocating, core: u8) !void {
    const w = line.written();
    if (w.len > 0 and w[w.len - 1] == '\n') line.shrinkRetainingCapacity(w.len - 1);
    try line.writer.print(" cpu={d}\n", .{core});
}

/// The address Tenet shows for an access: where a RAM alias or a bit-band
/// window landed (the byte that changed), but for an MMU's translation the
/// virtual address the guest used -- the one its disassembly names.
fn tenetAddr(m: Mem, regions: []const Region) u64 {
    const issued = m.issued orelse return m.addr;
    for (regions) |rg| {
        if (issued >= rg.base and issued - rg.base < rg.size and (rg.kind == 3 or rg.kind == 4)) return m.addr;
    }
    return issued;
}

/// Tenet's trace format (one line per instruction: the registers that
/// changed, then the memory it read and wrote), for its IDA and Binary
/// Ninja plugins. Registers are the schema's `r0`..`r15` (sp, lr and pc
/// by their names); the rest of the state is not a register Tenet knows.
pub fn renderTenet(gpa: Allocator, trace: []const u8, out: *Io.Writer) RenderError!void {
    var r = try Reader.init(gpa, trace);
    defer r.deinit();
    var last: []u8 = &.{};
    defer gpa.free(last);
    var first = true;
    var mem: std.ArrayList(Mem) = .empty;
    defer mem.deinit(gpa);
    var regions: []const Region = &.{};
    while (try r.next()) |rec| switch (rec) {
        .arch => |a| {
            gpa.free(last);
            last = &.{}; // freed once, even when the dupe fails
            last = try gpa.dupe(u8, r.stateBytes());
            first = true;
            regions = a.regions;
        },
        .mem => |m| try mem.append(gpa, m),
        .insn, .fault_insn => {
            if (last.len == 0) return error.NoArch;
            const pc = switch (rec) {
                .insn => |i| i.pc,
                .fault_insn => |f| f.pc,
                else => unreachable,
            };
            var sep = false;
            for (r.schema) |reg| {
                if (reg.name.len < 2 or reg.name[0] != 'r' or !std.ascii.isDigit(reg.name[1])) continue;
                const n = std.fmt.parseInt(u8, reg.name[1..], 10) catch continue;
                if (n == 15) continue;
                const cur = r.stateBytes()[reg.offset..][0..reg.size];
                if (!first and std.mem.eql(u8, cur, last[reg.offset..][0..reg.size])) continue;
                const name = switch (n) {
                    13 => "sp",
                    14 => "lr",
                    else => reg.name,
                };
                var v: u64 = 0;
                for (cur, 0..) |b, k| v |= @as(u64, b) << @intCast(8 * k);
                if (sep) try out.writeByte(',');
                try out.print("{s}=0x{x}", .{ name, v });
                sep = true;
            }
            if (sep) try out.writeByte(',');
            try out.print("pc=0x{x}", .{pc});
            for (mem.items) |m| {
                try out.print(",{s}=0x{x}:", .{ if (m.flags.write) "mw" else "mr", tenetAddr(m, regions) });
                // The bytes in memory order.
                for (0..m.size) |k| {
                    const i = if (m.flags.big) m.size - 1 - k else k;
                    try out.print("{X:0>2}", .{@as(u8, @truncate(m.value >> @intCast(8 * i)))});
                }
            }
            try out.writeByte('\n');
            mem.clearRetainingCapacity();
            @memcpy(last, r.stateBytes());
            first = false;
        },
        else => {},
    };
}

/// What `ladybug trace info` prints: the machine, and what the trace holds.
pub fn summarize(gpa: Allocator, trace: []const u8, out: *Io.Writer) (ReadError || Io.Writer.Error)!void {
    var r = try Reader.init(gpa, trace);
    defer r.deinit();
    var counts: [256]u64 = @splat(0);
    var mmio: u64 = 0;
    var host: u64 = 0;
    var entries: u64 = 0;
    var returns: u64 = 0;
    var resets: u64 = 0;
    var hles: u64 = 0;
    var stop_text: ?[]const u8 = null;
    var retired: u64 = 0;
    while (try r.next()) |rec| {
        counts[@intFromEnum(std.meta.activeTag(rec))] += 1;
        switch (rec) {
            .arch => |a| {
                try out.print("ladybug trace v{d}: {s}, cpu {s}, {d} state bytes, {d} registers, {d} regions\n", .{ version, a.info.arch, a.info.cpu, a.state.len, a.info.schema.len, a.regions.len });
            },
            .mem => |m| {
                if (m.flags.mmio) mmio += 1;
                if (m.flags.host) host += 1;
            },
            .event => |e| switch (e.kind) {
                .exception_entry => entries += 1,
                .exception_return => returns += 1,
                .reset => resets += 1,
                .hle => hles += 1,
                _ => {},
            },
            .stop => |s| {
                stop_text = s.text;
                retired = s.retired;
            },
            else => {},
        }
    }
    const T = std.meta.Tag(Record);
    try out.print("instructions {d} (+{d} retired by a fault)\n", .{ counts[@intFromEnum(T.insn)], counts[@intFromEnum(T.fault_insn)] });
    try out.print("memory accesses {d} ({d} to devices, {d} made by ladybug for the guest)\n", .{ counts[@intFromEnum(T.mem)], mmio, host });
    try out.print("exceptions {d} taken, {d} returned; resets {d}\n", .{ entries, returns, resets });
    if (hles > 0) try out.print("calls replaced by hle handlers {d}\n", .{hles});
    if (stop_text) |t| try out.print("stop: {s} (retired {d})\n", .{ t, retired });
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "schemaOf names array elements and keeps offsets" {
    const S = extern struct { r: [3]u32 = @splat(0), nf: u32 = 0, x: u16 = 0 };
    const s = comptime schemaOf(S);
    try testing.expectEqual(5, s.len);
    try testing.expectEqualStrings("r2", s[2].name);
    try testing.expectEqual(8, s[2].offset);
    try testing.expectEqualStrings("x", s[4].name);
    try testing.expectEqual(2, s[4].size);
}

test "record and read back: deltas, logs, memory, events, stop" {
    var buf: std.Io.Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    var rec = Recorder.init(testing.allocator, &buf.writer);
    defer rec.deinit();
    var sp = AddressSpace.init(testing.allocator);
    defer sp.deinit();
    try sp.addRam("ram", 0x2000_0000, 0x1000);
    const S = extern struct { r: [4]u32 = @splat(0) };
    var st = S{};
    try rec.begin(.{ .arch = "test", .cpu = "t", .flags = 0, .schema = comptime schemaOf(S) }, std.mem.asBytes(&st), &sp);
    try sp.addHook(rec.memHook());
    st.r[1] = 7;
    try sp.store(0x2000_0010, 4, .little, 0x1234);
    try sp.store(0x2000_0010, 4, .little, 0x5678);
    rec.insn(0x100, 3, std.mem.asBytes(&st));
    rec.log("fault: x\n");
    rec.event(.{ .kind = .exception_entry, .number = 3, .from = 0x102, .to = 0x200 });
    st.r[3] = 9;
    rec.rehold(std.mem.asBytes(&st));
    rec.release();
    rec.stop(1, "wfi");
    rec.end();

    var r = try Reader.init(testing.allocator, buf.written());
    defer r.deinit();
    try testing.expect((try r.next()).? == .arch);
    const m1 = (try r.next()).?.mem;
    try testing.expect(m1.flags.write and m1.flags.has_old and !m1.flags.mmio);
    try testing.expectEqual(0, m1.old.?);
    try testing.expectEqual(0x1234, m1.value);
    try testing.expectEqual(0, m1.region.?);
    try testing.expectEqual(0x1234, (try r.next()).?.mem.old.?);
    const i = (try r.next()).?.insn;
    try testing.expectEqual(0x100, i.pc);
    try testing.expectEqual(3, i.extra);
    try testing.expectEqual(7, std.mem.readInt(u32, r.stateBytes()[4..8], .little));
    try testing.expectEqualStrings("fault: x\n", (try r.next()).?.log);
    try testing.expectEqual(0x200, (try r.next()).?.event.to);
    try testing.expect((try r.next()).? == .rehold);
    try testing.expectEqual(9, std.mem.readInt(u32, r.stateBytes()[12..16], .little));
    try testing.expect((try r.next()).? == .release);
    try testing.expectEqualStrings("wfi", (try r.next()).?.stop.text);
    try testing.expect((try r.next()).? == .end);
    try testing.expect((try r.next()) == null);
}

test "the text renderer holds a line until the next instruction, as the engine does" {
    var buf: std.Io.Writer.Allocating = .init(testing.allocator);
    defer buf.deinit();
    var rec = Recorder.init(testing.allocator, &buf.writer);
    defer rec.deinit();
    var sp = AddressSpace.init(testing.allocator);
    defer sp.deinit();
    const S = extern struct { r: [2]u32 = @splat(0) };
    var st = S{};
    try rec.begin(.{ .arch = "test", .cpu = "t", .flags = 0, .schema = comptime schemaOf(S) }, std.mem.asBytes(&st), &sp);
    st.r[0] = 1;
    rec.insn(0x10, 0, std.mem.asBytes(&st)); // line "10 1 0", held
    rec.log("fault: a\n"); // written before the held line
    st.r[1] = 5;
    rec.rehold(std.mem.asBytes(&st)); // the held line becomes "10 1 5"
    st.r[0] = 2;
    rec.faultInsn(0x12, std.mem.asBytes(&st)); // held line out, then "12 2 5"
    rec.insn(0x14, 0, std.mem.asBytes(&st));
    rec.release();
    rec.end();
    const F = struct {
        fn line(state: []const u8, _: u32, w: *Io.Writer, pc: u64) Io.Writer.Error!void {
            try w.print("{x} {d} {d}\n", .{ pc, std.mem.readInt(u32, state[0..4], .little), std.mem.readInt(u32, state[4..8], .little) });
        }
        fn pick(_: []const u8) ?Formatter {
            return .{ .func = line, .state_size = 8 };
        }
    };
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try renderText(testing.allocator, buf.written(), &out.writer, F.pick);
    try testing.expectEqualStrings("fault: a\n10 1 5\n12 2 5\n14 2 5\n", out.written());
}

test "the tee passes stderr through and records it in order with the instructions" {
    var file: std.Io.Writer.Allocating = .init(testing.allocator);
    defer file.deinit();
    var stderr: std.Io.Writer.Allocating = .init(testing.allocator);
    defer stderr.deinit();
    var rec = Recorder.init(testing.allocator, &file.writer);
    defer rec.deinit();
    var tb: [16]u8 = undefined;
    var tee = Tee.init(&stderr.writer, &rec, &tb);
    rec.tee = &tee.interface;
    var sp = AddressSpace.init(testing.allocator);
    defer sp.deinit();
    const S = extern struct { r: [1]u32 = @splat(0) };
    var st = S{};
    try tee.interface.print("setup {d}\n", .{1});
    try rec.begin(.{ .arch = "t", .cpu = "", .flags = 0, .schema = comptime schemaOf(S) }, std.mem.asBytes(&st), &sp);
    try tee.interface.writeAll("fault: a long note that does not fit the buffer\n");
    st.r[0] = 1;
    rec.insn(4, 0, std.mem.asBytes(&st));
    try tee.interface.writeAll("stop: x\n");
    rec.end();
    try testing.expectEqualStrings("setup 1\nfault: a long note that does not fit the buffer\nstop: x\n", stderr.written());
    var r = try Reader.init(testing.allocator, file.written());
    defer r.deinit();
    try testing.expectEqualStrings("setup 1\n", (try r.next()).?.log);
    try testing.expect((try r.next()).? == .arch);
    var logged: std.ArrayList(u8) = .empty;
    defer logged.deinit(testing.allocator);
    while (try r.next()) |x| switch (x) {
        .log => |b| try logged.appendSlice(testing.allocator, b),
        .insn => break,
        else => {},
    };
    try testing.expectEqualStrings("fault: a long note that does not fit the buffer\n", logged.items);
    try testing.expectEqualStrings("stop: x\n", (try r.next()).?.log);
}

test "hostile traces are refused, not rendered out of bounds (proofreader round 13)" {
    const a = testing.allocator;
    const H = struct {
        fn rec(b: *std.ArrayList(u8), t: u8, payload: []const u8) !void {
            try b.append(a, t);
            try b.appendSlice(a, &std.mem.toBytes(@as(u32, @intCast(payload.len))));
            try b.appendSlice(a, payload);
        }
        fn header(b: *std.ArrayList(u8)) !void {
            try b.appendSlice(a, magic ++ "\x03\x00\x00\x00");
        }
        fn arch(b: *std.ArrayList(u8), name: []const u8, n: u32, off: u32, size: u8) !void {
            var p: std.ArrayList(u8) = .empty;
            defer p.deinit(a);
            try p.append(a, @intCast(name.len));
            try p.appendSlice(a, name);
            try p.appendSlice(a, "\x01c");
            try p.appendSlice(a, &std.mem.toBytes(@as(u32, 0)));
            try p.appendSlice(a, &std.mem.toBytes(n));
            try p.appendSlice(a, &std.mem.toBytes(@as(u16, 1)));
            try p.appendSlice(a, "\x02r0");
            try p.appendSlice(a, &std.mem.toBytes(off));
            try p.append(a, size);
            try p.appendSlice(a, &std.mem.toBytes(@as(u16, 0)));
            try p.appendNTimes(a, 0, n);
            try rec(b, 0x01, p.items);
        }
        fn insn(b: *std.ArrayList(u8)) !void {
            try rec(b, 0x02, &(std.mem.toBytes(@as(u64, 0x100)) ++ std.mem.toBytes(@as(u32, 0)) ++ std.mem.toBytes(@as(u16, 0))));
        }
        fn line(_: []const u8, _: u32, w: *Io.Writer, pc: u64) Io.Writer.Error!void {
            try w.print("{x}\n", .{pc});
        }
        fn pick(_: []const u8) ?Formatter {
            return .{ .func = line, .state_size = 256 };
        }
        fn both(b: []const u8) !void {
            var out: std.Io.Writer.Allocating = .init(a);
            defer out.deinit();
            try testing.expect(std.meta.isError(renderText(a, b, &out.writer, pick)));
            try testing.expect(std.meta.isError(renderTenet(a, b, &out.writer)));
        }
    };
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(a);
    // A state smaller than the architecture's.
    try H.header(&b);
    try H.arch(&b, "arm-m", 4, 0, 4);
    try H.insn(&b);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try testing.expectError(error.StateSizeMismatch, renderText(a, b.items, &out.writer, H.pick));
    // A register past the state, a register wider than 8 bytes.
    b.clearRetainingCapacity();
    try H.header(&b);
    try H.arch(&b, "x", 8, 1000, 4);
    try H.insn(&b);
    try H.both(b.items);
    b.clearRetainingCapacity();
    try H.header(&b);
    try H.arch(&b, "x", 64, 0, 16);
    try H.insn(&b);
    try H.both(b.items);
    // A memory access wider than 8 bytes.
    b.clearRetainingCapacity();
    try H.header(&b);
    try H.arch(&b, "x", 256, 0, 4);
    try H.rec(&b, 0x07, "\x01\x10" ++ [_]u8{0} ** 26);
    try H.insn(&b);
    try H.both(b.items);
    // An instruction before any arch record; a record longer than the file.
    b.clearRetainingCapacity();
    try H.header(&b);
    try H.insn(&b);
    try H.both(b.items);
    b.clearRetainingCapacity();
    try H.header(&b);
    try b.appendSlice(a, "\x02\xff\xff\x00\x00");
    try H.both(b.items);
    // A second arch record with a larger state, then a switch back to a
    // core parked under the first (M32 BUG-3: the parked state kept the
    // old size, and rendering read 4096 bytes of a 4-byte buffer).
    {
        b.clearRetainingCapacity();
        try H.header(&b);
        try H.arch(&b, "x", 4, 0, 4);
        try H.rec(&b, 0x0b, "\x01");
        try H.arch(&b, "x", 4096, 0, 4);
        try H.rec(&b, 0x0b, "\x00");
        try H.insn(&b);
        out.clearRetainingCapacity();
        try renderTenet(a, b.items, &out.writer);
        var r2 = try Reader.init(a, b.items);
        defer r2.deinit();
        while (try r2.next()) |_| try testing.expectEqual(r2.state_len, r2.stateBytes().len);
    }
    // An unknown record is skipped.
    b.clearRetainingCapacity();
    try H.header(&b);
    try H.rec(&b, 0x7e, "future");
    var r = try Reader.init(a, b.items);
    defer r.deinit();
    try testing.expect((try r.next()) == null);
}

/// A recorded trace for the tests below: two arch records, a core switch,
/// instructions, memory, a log and a stop. The caller owns it.
fn sampleTrace(gpa: Allocator) ![]u8 {
    var buf: std.Io.Writer.Allocating = .init(gpa);
    defer buf.deinit();
    var rec = Recorder.init(gpa, &buf.writer);
    defer rec.deinit();
    var sp = AddressSpace.init(gpa);
    defer sp.deinit();
    try sp.addRam("ram", 0x2000_0000, 0x1000);
    const S = extern struct { r: [16]u32 = @splat(0) };
    var st = S{};
    try rec.begin(.{ .arch = "test", .cpu = "t", .flags = 0, .schema = comptime schemaOf(S) }, std.mem.asBytes(&st), &sp);
    try sp.addHook(rec.memHook());
    for (0..6) |i| {
        st.r[i % 16] +%= 3;
        try sp.store(0x2000_0010, 4, .little, i);
        rec.insn(0x100 + 2 * i, 0, std.mem.asBytes(&st));
    }
    rec.log("fault: x\n");
    rec.event(.{ .kind = .exception_entry, .number = 3, .from = 0x102, .to = 0x200 });
    rec.stop(6, "wfi");
    rec.end();
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, buf.written());
    // A core switch and a second, larger arch record, by hand.
    try out.appendSlice(gpa, &.{ 0x0b, 1, 0, 0, 0, 1 });
    var second: std.Io.Writer.Allocating = .init(gpa);
    defer second.deinit();
    var rec2 = Recorder.init(gpa, &second.writer);
    defer rec2.deinit();
    const S2 = extern struct { r: [32]u32 = @splat(1) };
    var st2 = S2{};
    try rec2.begin(.{ .arch = "test", .cpu = "t", .flags = 0, .schema = comptime schemaOf(S2) }, std.mem.asBytes(&st2), &sp);
    rec2.insn(0x300, 0, std.mem.asBytes(&st2));
    rec2.end();
    try out.appendSlice(gpa, second.written()[12..]);
    try out.appendSlice(gpa, &.{ 0x0b, 1, 0, 0, 0, 0 });
    return out.toOwnedSlice(gpa);
}

test "a reader that runs out of memory frees each buffer once (M32 BUG-3)" {
    const t = try sampleTrace(testing.allocator);
    defer testing.allocator.free(t);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try renderTenet(testing.allocator, t, &out.writer);
    for (0..64) |fail| {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail });
        out.clearRetainingCapacity();
        renderTenet(fa.allocator(), t, &out.writer) catch |e| try testing.expectEqual(error.OutOfMemory, e);
    }
}

test "mutated traces: an error or a rendering, never a panic" {
    const a = testing.allocator;
    const t = try sampleTrace(a);
    defer a.free(t);
    const copy = try a.dupe(u8, t);
    defer a.free(copy);
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    var prng = std.Random.DefaultPrng.init(0x7ace);
    const rand = prng.random();
    const F = struct {
        fn line(_: []const u8, _: u32, w: *Io.Writer, pc: u64) Io.Writer.Error!void {
            try w.print("{x}\n", .{pc});
        }
        fn pick(_: []const u8) ?Formatter {
            return .{ .func = line, .state_size = 64 };
        }
    };
    for (0..500) |round| {
        @memcpy(copy, t);
        for (0..1 + rand.uintLessThan(usize, 3)) |_| {
            const i = 12 + rand.uintLessThan(usize, copy.len - 12);
            copy[i] = if (rand.boolean()) rand.int(u8) else copy[i] ^ (@as(u8, 1) << rand.int(u3));
        }
        const f = if (round % 4 == 0) copy[0 .. 12 + rand.uintLessThan(usize, copy.len - 11)] else copy;
        out.clearRetainingCapacity();
        renderTenet(a, f, &out.writer) catch {};
        out.clearRetainingCapacity();
        renderText(a, f, &out.writer, F.pick) catch {};
        out.clearRetainingCapacity();
        summarize(a, f, &out.writer) catch {};
    }
}
