//! The emulator's snapshot file (`emu --snapshot-out`, `--restore`).
//!
//! A versioned file of self-describing sections. What a machine is --
//! the machine file, the plugins, the image -- is recorded as hashes of
//! their contents, so a restore on anything else is refused, saying which.
//! What the machine holds:
//!
//!   HEAD  provenance: ladybug's version, arch, cpu, the hashes, the image
//!         path, the instructions retired
//!   CPUS  the CPU state, with its schema (`trace.schemaOf`): register
//!         names, offsets and widths, so a layout change is detected
//!   CORE  the rest of the core (the NVIC, banked registers, the exclusive
//!         monitor, sleep state), as the core's `Core`, behind a hash of
//!         that type's layout
//!   MEM   the memory map, and the RAM/ROM pages written since the image
//!         was loaded, deflate-compressed
//!   DEVS  each peripheral's state by instance name (a native plugin's
//!         blob, a Lua plugin's serialised `self`, its timers), built-in
//!         models, raised IRQ lines
//!   ENGN  the clock (retired, time slept), where a stopped run resumes,
//!         the reset count, the fuzz input and console input positions,
//!         the MMIO models' passthrough values, the console input log's
//!         position (`input_log`)
//!   SMP   only with several cores (PLAN.md M19): the scheduler's
//!         position, and cores 1.. each as CPUS, CORE and its engine's
//!         part of ENGN have core 0
//!
//! Every section is `tag[4] u32-length payload`; a reader skips tags it
//! does not know. Integers are little-endian. docs/snapshot-format.md has
//! the byte layout.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const trace = @import("trace.zig");
const device = @import("plugins/device.zig");
const system = @import("system.zig");
/// Every deflate stream goes through the one inflater (PLAN.md M32 BUG-3).
const inflate = @import("../core/inflate.zig");

pub const magic = "LBSNAP\x00\x00";
pub const version: u16 = 2;

pub const Plugin = struct { name: []const u8, hash: [32]u8 };

/// What the snapshot was taken on.
pub const Provenance = struct {
    ladybug: []const u8 = "",
    arch: []const u8 = "",
    cpu: []const u8 = "",
    machine: [32]u8 = @splat(0),
    image: [32]u8 = @splat(0),
    image_path: []const u8 = "",
    plugins: []const Plugin = &.{},
};

pub const Region = struct { name: []const u8, base: u64, size: u64, kind: u8 };

/// The page size a snapshot's memory is split into.
pub const PAGE: u64 = 4096;
pub const Page = struct { region: u32, index: u32, data: []const u8 };
pub const Device = struct { name: []const u8, blob: ?[]const u8, timers: device.Timers };

/// One of cores 1.. of a machine with several: its CPU state, its `Core`,
/// and its engine's clock and resume point (`Engine`'s first fields and
/// fault fields).
pub const ExtraCore = struct { state: []const u8, core: []const u8, engine: Engine };

pub const Engine = struct {
    retired: u64 = 0,
    sleep_offset: u64 = 0,
    /// The machine clock of the block being run. Equal to `retired +
    /// sleep_offset` except where a run stopped inside a block
    /// (`resume_at == after_hooks`), which keeps the clock that block
    /// began with.
    clock: u64 = 0,
    /// The engine's `Resume`, as its integer.
    resume_at: u8 = 0,
    resets: u32 = 0,
    input_pos: u64 = 0,
    input_exhausted: bool = false,
    console_pos: u64 = 0,
    /// The lockup detector's state (`Engine.retireFault`): the pc of the
    /// last delivered fault, how many times in a row it has faulted, and
    /// the count just after. Without it a run resumed from a snapshot
    /// inside a fault loop would take longer to call it a lockup than the
    /// same run in one piece. Appended to ENGN, so a reader that respects
    /// the section length reads an older file as zeros.
    fault_pc: u64 = std.math.maxInt(u64),
    faults_here: u32 = 0,
    fault_retired: u64 = 0,
    /// The console input timeline's position (`input_log.Timeline.Position`),
    /// when console input was live, recorded or replayed: the bytes that had
    /// arrived, a hash of them, and the last query's clock and place at it.
    /// Appended to ENGN after the fault fields; zeros from an older file.
    console_seen: u64 = 0,
    console_hash: u64 = 0,
    console_q_at: u64 = 0,
    console_q_ord: u32 = 0,
};

/// A machine's state, in memory: what `Session.capture` makes and
/// `Session.apply` puts back. Everything lives in `arena`.
pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    prov: Provenance = .{},
    schema: []const trace.Reg = &.{},
    state: []const u8 = &.{},
    core_layout: u64 = 0,
    core: []const u8 = &.{},
    regions: []const Region = &.{},
    pages: []const Page = &.{},
    devices: []const Device = &.{},
    natives: []const []const u8 = &.{},
    irq_high: []const system.IrqHigh = &.{},
    engine: Engine = .{},
    models: []const u64 = &.{},
    /// Several cores: the scheduler's state (the session's encoding) and
    /// cores 1... Empty with one core, and then no SMP section is written.
    smp: []const u8 = &.{},
    cores: []const ExtraCore = &.{},

    pub fn init(gpa: Allocator) Snapshot {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
    }

    pub fn allocator(self: *Snapshot) Allocator {
        return self.arena.allocator();
    }

    /// The page `index` of region `region`, if the snapshot has it.
    pub fn page(self: *const Snapshot, region: u32, index: u32) ?[]const u8 {
        for (self.pages) |p| if (p.region == region and p.index == index) return p.data;
        return null;
    }

    /// A register's value by schema name.
    pub fn reg(self: *const Snapshot, name: []const u8) ?u64 {
        for (self.schema) |r| if (std.mem.eql(u8, r.name, name)) return readLe(self.state[r.offset..][0..r.size]);
        return null;
    }

    // -- writing ---------------------------------------------------------------

    pub fn write(self: *const Snapshot, gpa: Allocator, w: *Io.Writer) (Io.Writer.Error || Allocator.Error)!void {
        try w.writeAll(magic);
        try w.writeInt(u16, version, .little);
        try w.writeInt(u16, 0, .little);
        var sec: Io.Writer.Allocating = .init(gpa);
        defer sec.deinit();
        const s = &sec.writer;

        // HEAD
        try str16(s, self.prov.ladybug);
        try str16(s, self.prov.arch);
        try str16(s, self.prov.cpu);
        try s.writeAll(&self.prov.machine);
        try s.writeAll(&self.prov.image);
        try str16(s, self.prov.image_path);
        try s.writeInt(u32, @intCast(self.prov.plugins.len), .little);
        for (self.prov.plugins) |p| {
            try str16(s, p.name);
            try s.writeAll(&p.hash);
        }
        try s.writeInt(u64, self.engine.retired, .little);
        try section(w, "HEAD", &sec);

        // CPUS
        try s.writeInt(u32, @intCast(self.schema.len), .little);
        for (self.schema) |r| {
            try str16(s, r.name);
            try s.writeInt(u32, r.offset, .little);
            try s.writeByte(r.size);
        }
        try s.writeInt(u32, @intCast(self.state.len), .little);
        try s.writeAll(self.state);
        try section(w, "CPUS", &sec);

        // CORE
        try s.writeInt(u64, self.core_layout, .little);
        try s.writeInt(u32, @intCast(self.core.len), .little);
        try s.writeAll(self.core);
        try section(w, "CORE", &sec);

        // MEM
        try s.writeInt(u32, @intCast(self.regions.len), .little);
        for (self.regions) |r| {
            try str16(s, r.name);
            try s.writeInt(u64, r.base, .little);
            try s.writeInt(u64, r.size, .little);
            try s.writeByte(r.kind);
        }
        try s.writeInt(u32, @intCast(self.pages.len), .little);
        var raw_len: u64 = 0;
        for (self.pages) |p| {
            try s.writeInt(u32, p.region, .little);
            try s.writeInt(u32, p.index, .little);
            try s.writeInt(u32, @intCast(p.data.len), .little);
            raw_len += p.data.len;
        }
        try s.writeInt(u64, raw_len, .little);
        {
            var z: Io.Writer.Allocating = try .initCapacity(gpa, 1 << 16);
            defer z.deinit();
            const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
            defer gpa.free(window);
            const c = try gpa.create(std.compress.flate.Compress);
            defer gpa.destroy(c);
            c.* = try .init(&z.writer, window, .raw, .level_1);
            for (self.pages) |p| try c.writer.writeAll(p.data);
            try c.finish();
            try s.writeInt(u64, z.written().len, .little);
            try s.writeAll(z.written());
        }
        try section(w, "MEM ", &sec);

        // DEVS
        try s.writeInt(u64, comptime layoutHash(device.Timers), .little);
        try s.writeInt(u32, @intCast(self.devices.len), .little);
        for (self.devices) |d| {
            try str16(s, d.name);
            if (d.blob) |b| {
                try s.writeByte(1);
                try s.writeInt(u32, @intCast(b.len), .little);
                try s.writeAll(b);
            } else try s.writeByte(0);
            try s.writeAll(&canonicalBytes(device.Timers, &d.timers));
        }
        try s.writeInt(u32, @intCast(self.natives.len), .little);
        for (self.natives) |b| {
            try s.writeInt(u32, @intCast(b.len), .little);
            try s.writeAll(b);
        }
        try s.writeInt(u32, @intCast(self.irq_high.len), .little);
        for (self.irq_high) |e| {
            try s.writeInt(u64, e.source, .little);
            try s.writeInt(u32, e.irq, .little);
        }
        try section(w, "DEVS", &sec);

        // ENGN
        const e = self.engine;
        try s.writeInt(u64, e.retired, .little);
        try s.writeInt(u64, e.sleep_offset, .little);
        try s.writeInt(u64, e.clock, .little);
        try s.writeByte(e.resume_at);
        try s.writeInt(u32, e.resets, .little);
        try s.writeInt(u64, e.input_pos, .little);
        try s.writeByte(@intFromBool(e.input_exhausted));
        try s.writeInt(u64, e.console_pos, .little);
        try s.writeInt(u32, @intCast(self.models.len), .little);
        for (self.models) |m| try s.writeInt(u64, m, .little);
        try s.writeInt(u64, e.fault_pc, .little);
        try s.writeInt(u32, e.faults_here, .little);
        try s.writeInt(u64, e.fault_retired, .little);
        try s.writeInt(u64, e.console_seen, .little);
        try s.writeInt(u64, e.console_hash, .little);
        try s.writeInt(u64, e.console_q_at, .little);
        try s.writeInt(u32, e.console_q_ord, .little);
        try section(w, "ENGN", &sec);

        // SMP
        if (self.cores.len > 0) {
            try s.writeInt(u32, @intCast(self.smp.len), .little);
            try s.writeAll(self.smp);
            try s.writeInt(u32, @intCast(self.cores.len), .little);
            for (self.cores) |c| {
                try s.writeInt(u32, @intCast(c.state.len), .little);
                try s.writeAll(c.state);
                try s.writeInt(u32, @intCast(c.core.len), .little);
                try s.writeAll(c.core);
                try s.writeInt(u64, c.engine.retired, .little);
                try s.writeInt(u64, c.engine.sleep_offset, .little);
                try s.writeInt(u64, c.engine.clock, .little);
                try s.writeByte(c.engine.resume_at);
                try s.writeInt(u64, c.engine.fault_pc, .little);
                try s.writeInt(u32, c.engine.faults_here, .little);
                try s.writeInt(u64, c.engine.fault_retired, .little);
            }
            try section(w, "SMP ", &sec);
        }
    }

    fn section(w: *Io.Writer, comptime tag: *const [4]u8, sec: *Io.Writer.Allocating) !void {
        try w.writeAll(tag);
        try w.writeInt(u32, @intCast(sec.written().len), .little);
        try w.writeAll(sec.written());
        sec.clearRetainingCapacity();
    }

    fn str16(w: *Io.Writer, s: []const u8) !void {
        try w.writeInt(u16, @intCast(@min(s.len, 0xffff)), .little);
        try w.writeAll(s[0..@min(s.len, 0xffff)]);
    }

    // -- reading ---------------------------------------------------------------

    pub const ReadError = error{ NotASnapshot, UnsupportedVersion, Truncated, BadSection, MissingSection, BadCompression } || Allocator.Error;

    /// Parse a snapshot file. Nothing borrows `bytes` afterwards.
    pub fn read(gpa: Allocator, bytes: []const u8) ReadError!Snapshot {
        if (bytes.len < 12 or !std.mem.eql(u8, bytes[0..8], magic)) return error.NotASnapshot;
        if (std.mem.readInt(u16, bytes[8..10], .little) != version) return error.UnsupportedVersion;
        var snap = Snapshot.init(gpa);
        errdefer snap.deinit();
        const a = snap.allocator();
        var at: usize = 12;
        var seen: u8 = 0;
        while (at < bytes.len) {
            if (bytes.len - at < 8) return error.Truncated;
            const tag = bytes[at..][0..4];
            const len = std.mem.readInt(u32, bytes[at + 4 ..][0..4], .little);
            at += 8;
            if (bytes.len - at < len) return error.Truncated;
            var r = Cursor{ .b = bytes[at..][0..len] };
            at += len;
            if (std.mem.eql(u8, tag, "HEAD")) {
                seen |= 1;
                snap.prov.ladybug = try a.dupe(u8, try r.str16());
                snap.prov.arch = try a.dupe(u8, try r.str16());
                snap.prov.cpu = try a.dupe(u8, try r.str16());
                snap.prov.machine = (try r.take(32))[0..32].*;
                snap.prov.image = (try r.take(32))[0..32].*;
                snap.prov.image_path = try a.dupe(u8, try r.str16());
                const n = try r.count(u32, 2 + 32);
                const ps = try a.alloc(Plugin, n);
                for (ps) |*p| {
                    p.name = try a.dupe(u8, try r.str16());
                    p.hash = (try r.take(32))[0..32].*;
                }
                snap.prov.plugins = ps;
                snap.engine.retired = try r.int(u64);
            } else if (std.mem.eql(u8, tag, "CPUS")) {
                seen |= 2;
                const n = try r.count(u32, 2 + 4 + 1);
                const regs = try a.alloc(trace.Reg, n);
                for (regs) |*x| {
                    x.name = try a.dupe(u8, try r.str16());
                    x.offset = try r.int(u32);
                    x.size = try r.int(u8);
                }
                snap.schema = regs;
                snap.state = try a.dupe(u8, try r.take(try r.int(u32)));
                // Every register inside the state, and at most 8 bytes.
                for (regs) |x| if (x.size == 0 or x.size > 8 or @as(usize, x.offset) + x.size > snap.state.len) return error.BadSection;
            } else if (std.mem.eql(u8, tag, "CORE")) {
                seen |= 4;
                snap.core_layout = try r.int(u64);
                snap.core = try a.dupe(u8, try r.take(try r.int(u32)));
            } else if (std.mem.eql(u8, tag, "MEM ")) {
                seen |= 8;
                const nr = try r.count(u32, 2 + 8 + 8 + 1);
                const regions = try a.alloc(Region, nr);
                for (regions) |*x| {
                    x.name = try a.dupe(u8, try r.str16());
                    x.base = try r.int(u64);
                    x.size = try r.int(u64);
                    x.kind = try r.int(u8);
                }
                snap.regions = regions;
                // Every page named must be one of a region's own, and the
                // whole of memory is the most there can be: a file that
                // says otherwise is refused before anything is allocated
                // for it.
                var mem_total: u64 = 0;
                for (regions) |x| mem_total +|= x.size;
                const np = try r.count(u32, 4 + 4 + 4);
                const pages = try a.alloc(Page, np);
                var total: u64 = 0;
                for (pages) |*p| {
                    p.region = try r.int(u32);
                    p.index = try r.int(u32);
                    const l = try r.int(u32);
                    if (p.region >= regions.len or l == 0 or l > PAGE) return error.BadSection;
                    const off = @as(u64, p.index) * PAGE;
                    const size = regions[p.region].size;
                    if (off >= size or l != @min(PAGE, size - off)) return error.BadSection;
                    p.data = @as([*]const u8, undefined)[0..l];
                    total += l;
                    if (total > mem_total) return error.BadSection;
                }
                const raw_len = try r.int(u64);
                if (raw_len != total) return error.BadSection;
                const zlen = try r.int(u64);
                const zbytes = try r.take(std.math.cast(usize, zlen) orelse return error.BadSection);
                const raw = inflate.inflate(a, zbytes, .raw, .{ .exactly = std.math.cast(usize, raw_len) orelse return error.BadSection }) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.Corrupt, error.TooLarge => return error.BadCompression,
                };
                var off: usize = 0;
                for (pages) |*p| {
                    p.data = raw[off..][0..p.data.len];
                    off += p.data.len;
                }
                snap.pages = pages;
            } else if (std.mem.eql(u8, tag, "DEVS")) {
                seen |= 16;
                if (try r.int(u64) != comptime layoutHash(device.Timers)) return error.BadSection;
                const nd = try r.count(u32, 2 + 1 + @sizeOf(device.Timers));
                const devs = try a.alloc(Device, nd);
                for (devs) |*d| {
                    d.name = try a.dupe(u8, try r.str16());
                    d.blob = if (try r.int(u8) != 0) try a.dupe(u8, try r.take(try r.int(u32))) else null;
                    d.timers = std.mem.bytesToValue(device.Timers, try r.take(@sizeOf(device.Timers)));
                    sanitizeTimers(&d.timers);
                }
                snap.devices = devs;
                const nn = try r.count(u32, 4);
                const nat = try a.alloc([]const u8, nn);
                for (nat) |*b| b.* = try a.dupe(u8, try r.take(try r.int(u32)));
                snap.natives = nat;
                const ni = try r.count(u32, 8 + 4);
                const irqs = try a.alloc(system.IrqHigh, ni);
                for (irqs) |*e| {
                    e.source = @intCast(try r.int(u64));
                    e.irq = try r.int(u32);
                }
                snap.irq_high = irqs;
            } else if (std.mem.eql(u8, tag, "SMP ")) {
                try readSmp(&snap, &r);
            } else if (std.mem.eql(u8, tag, "ENGN")) {
                seen |= 32;
                snap.engine.retired = try r.int(u64);
                snap.engine.sleep_offset = try r.int(u64);
                snap.engine.clock = try r.int(u64);
                snap.engine.resume_at = try r.int(u8);
                snap.engine.resets = try r.int(u32);
                snap.engine.input_pos = try r.int(u64);
                snap.engine.input_exhausted = try r.int(u8) != 0;
                snap.engine.console_pos = try r.int(u64);
                const nm = try r.count(u32, 8);
                const ms = try a.alloc(u64, nm);
                for (ms) |*m| m.* = try r.int(u64);
                snap.models = ms;
                // Appended later: absent from an older file.
                if (r.b.len - r.at >= 8 + 4 + 8) {
                    snap.engine.fault_pc = try r.int(u64);
                    snap.engine.faults_here = try r.int(u32);
                    snap.engine.fault_retired = try r.int(u64);
                }
                if (r.b.len - r.at >= 8 + 8 + 8 + 4) {
                    snap.engine.console_seen = try r.int(u64);
                    snap.engine.console_hash = try r.int(u64);
                    snap.engine.console_q_at = try r.int(u64);
                    snap.engine.console_q_ord = try r.int(u32);
                }
            }
        }
        if (seen != 63) return error.MissingSection;
        return snap;
    }

    /// The SMP section (`read`'s, once the others are in).
    fn readSmp(snap: *Snapshot, r: *Cursor) ReadError!void {
        const a = snap.allocator();
        snap.smp = try a.dupe(u8, try r.take(try r.int(u32)));
        const n = try r.count(u32, 4 + 4 + 8 + 8 + 8 + 1 + 8 + 4 + 8);
        const cores = try a.alloc(ExtraCore, n);
        for (cores) |*c| {
            c.state = try a.dupe(u8, try r.take(try r.int(u32)));
            c.core = try a.dupe(u8, try r.take(try r.int(u32)));
            c.engine = .{
                .retired = try r.int(u64),
                .sleep_offset = try r.int(u64),
                .clock = try r.int(u64),
                .resume_at = try r.int(u8),
                .fault_pc = try r.int(u64),
                .faults_here = try r.int(u32),
                .fault_retired = try r.int(u64),
            };
        }
        snap.cores = cores;
    }

    const Cursor = struct {
        b: []const u8,
        at: usize = 0,

        fn take(self: *Cursor, n: usize) ReadError![]const u8 {
            if (self.b.len - self.at < n) return error.Truncated;
            defer self.at += n;
            return self.b[self.at..][0..n];
        }

        fn int(self: *Cursor, comptime T: type) ReadError!T {
            return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
        }

        fn str16(self: *Cursor) ReadError![]const u8 {
            return self.take(try self.int(u16));
        }

        fn left(self: *const Cursor) usize {
            return self.b.len - self.at;
        }

        /// A count of elements of at least `min_each` bytes: refused if the
        /// section cannot hold that many, so a hostile count cannot make a
        /// reader allocate gigabytes before it reads anything.
        fn count(self: *Cursor, comptime T: type, min_each: usize) ReadError!usize {
            const n = try self.int(T);
            if (@as(u64, n) * min_each > self.left()) return error.BadSection;
            return n;
        }
    };
};

/// A `?u64` restored from file bytes can have any byte in its has-value
/// slot, and `Timers.due` need not agree with the deadlines: make the
/// struct what `set` would have left.
fn sanitizeTimers(t: *device.Timers) void {
    const fix = struct {
        fn one(x: *?u64) void {
            // Any nonzero tag byte means "set"; normalise it so the
            // optional is one of its two legal values.
            const bytes = std.mem.asBytes(x);
            const tag = bytes[bytes.len - @sizeOf(usize) ..];
            var any = false;
            for (tag) |b| if (b != 0) {
                any = true;
            };
            if (any) {
                const v = x.* orelse 0;
                x.* = v;
            } else x.* = null;
        }
    };
    fix.one(&t.plain);
    for (&t.keyed) |*k| fix.one(k);
    t.due = t.soonest() orelse std.math.maxInt(u64);
}

pub fn readLe(b: []const u8) u64 {
    var v: u64 = 0;
    for (b, 0..) |x, k| v |= @as(u64, x) << @intCast(8 * k);
    return v;
}

/// `std.mem.toBytes(v.*)`, but with every byte that is not part of a value
/// zero: struct padding, and the payload of a null optional. A snapshot
/// stores a core (and an A-profile GIC) as its struct's bytes; those bytes
/// copied as they are carry whatever the padding held -- stack garbage
/// where the struct was built -- so the same state written twice was not
/// the same file (PLAN.md M22, D1). The layout is `T`'s own, so
/// `std.mem.bytesToValue` reads it back. Pointers are copied as they are
/// (the callers clear the ones that are not state).
pub fn canonicalBytes(comptime T: type, v: *const T) [@sizeOf(T)]u8 {
    var out: [@sizeOf(T)]u8 = @splat(0);
    canonicalInto(T, &out, v);
    return out;
}

fn canonicalInto(comptime T: type, out: []u8, v: *const T) void {
    switch (@typeInfo(T)) {
        .@"struct" => |s| {
            if (s.layout == .@"packed") {
                @memcpy(out[0..@sizeOf(T)], std.mem.asBytes(v));
                return;
            }
            inline for (s.fields) |f| {
                if (f.is_comptime or @sizeOf(f.type) == 0) continue;
                const at = @offsetOf(T, f.name);
                canonicalInto(f.type, out[at..][0..@sizeOf(f.type)], &@field(v.*, f.name));
            }
        },
        .array => |a| {
            if (@sizeOf(a.child) == 0) return;
            for (v, 0..) |*e, i| canonicalInto(a.child, out[i * @sizeOf(a.child) ..][0..@sizeOf(a.child)], e);
        },
        .optional => |o| {
            if (@typeInfo(o.child) == .pointer) {
                @memcpy(out[0..@sizeOf(T)], std.mem.asBytes(v));
                return;
            }
            // Zig lays a non-pointer optional out as the payload, then the
            // has-value byte at @sizeOf(payload) (checked by a test below;
            // sanitizeTimers reads it the same way).
            if (v.*) |*x| {
                canonicalInto(o.child, out[0..@sizeOf(o.child)], x);
                out[@sizeOf(o.child)] = 1;
            }
        },
        .@"union" => |u| {
            const Tag = u.tag_type orelse @compileError("canonicalBytes: untagged union " ++ @typeName(T));
            // Zig's tagged-union layout (Zcu.getUnionLayout): the tag first
            // when it is at least as aligned as the payload, else after the
            // payload (checked by a test below).
            comptime var pay_size: usize = 0;
            comptime var pay_align: usize = 1;
            inline for (u.fields) |f| {
                pay_size = @max(pay_size, @sizeOf(f.type));
                pay_align = @max(pay_align, @alignOf(f.type));
            }
            const tag_first = @alignOf(Tag) >= pay_align;
            const tag_at = if (tag_first) 0 else std.mem.alignForward(usize, pay_size, @alignOf(Tag));
            const pay_at = if (tag_first) std.mem.alignForward(usize, @sizeOf(Tag), pay_align) else 0;
            const tag: Tag = v.*;
            canonicalInto(Tag, out[tag_at..][0..@sizeOf(Tag)], &tag);
            switch (v.*) {
                inline else => |*x| {
                    const P = @TypeOf(x.*);
                    if (@sizeOf(P) != 0) canonicalInto(P, out[pay_at..][0..@sizeOf(P)], x);
                },
            }
        },
        .bool => out[0] = @intFromBool(v.*),
        .int, .float, .pointer, .error_set => @memcpy(out[0..@sizeOf(T)], std.mem.asBytes(v)),
        .@"enum" => |e| {
            const x: e.tag_type = @intFromEnum(v.*);
            @memcpy(out[0..@sizeOf(T)], std.mem.asBytes(&x)[0..@sizeOf(T)]);
        },
        else => @compileError("canonicalBytes: " ++ @typeName(T) ++ " is not supported"),
    }
}

/// A hash of a type's layout: its size, and its fields' names, offsets
/// and types, recursively. A snapshot stores a core as the bytes of its
/// `Core` behind this, so a build whose `Core` differs refuses the
/// snapshot instead of misreading it.
///
/// Deliberately not `@typeName`: an anonymous type's name carries a
/// declaration index, which moves when unrelated code in the same file
/// changes, and a snapshot must not be invalidated by that. What is
/// hashed is what a reader could misread.
pub fn layoutHash(comptime T: type) u64 {
    comptime {
        @setEvalBranchQuota(1_000_000);
        var h = std.hash.Fnv1a_64.init();
        feed(&h, T, 0);
        return h.final();
    }
}

fn feed(comptime h: *std.hash.Fnv1a_64, comptime T: type, comptime depth: u32) void {
    h.update(@tagName(@typeInfo(T)));
    h.update(&std.mem.toBytes(@as(u64, @sizeOf(T))));
    if (depth > 8) return;
    switch (@typeInfo(T)) {
        .@"struct" => |s| for (s.fields) |f| {
            h.update(f.name);
            if (s.layout != .@"packed") h.update(&std.mem.toBytes(@as(u64, @offsetOf(T, f.name))));
            feed(h, f.type, depth + 1);
        },
        .array => |a| feed(h, a.child, depth + 1),
        .optional => |o| feed(h, o.child, depth + 1),
        .@"union" => |u| for (u.fields) |f| {
            h.update(f.name);
            feed(h, f.type, depth + 1);
        },
        .@"enum" => |e| for (e.fields) |f| h.update(f.name),
        else => {},
    }
}

/// sha256 of some bytes.
pub fn sha256(b: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(b, &out, .{});
    return out;
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a snapshot survives writing and reading" {
    var s = Snapshot.init(testing.allocator);
    defer s.deinit();
    const a = s.allocator();
    const St = extern struct { r: [2]u32 = .{ 7, 9 } };
    const st = St{};
    s.prov = .{ .ladybug = "x", .arch = "arm-m", .cpu = "cortex-m3", .image_path = "fw.elf", .plugins = &.{.{ .name = "uart.lua", .hash = @splat(3) }} };
    s.schema = comptime trace.schemaOf(St);
    s.state = std.mem.asBytes(&st);
    s.core_layout = 42;
    s.core = "core";
    s.regions = &.{.{ .name = "sram", .base = 0x2000_0000, .size = 0x2000, .kind = 0 }};
    const pg = try a.alloc(u8, 4096);
    for (pg, 0..) |*b, i| b.* = @truncate(i);
    s.pages = try a.dupe(Page, &.{.{ .region = 0, .index = 1, .data = pg }});
    s.devices = &.{ .{ .name = "uart0", .blob = "self", .timers = .{ .plain = 5 } }, .{ .name = "timer", .blob = null, .timers = .{} } };
    s.natives = &.{"n"};
    s.irq_high = &.{.{ .source = 1, .irq = 16 }};
    s.engine = .{ .retired = 1000, .sleep_offset = 3, .clock = 1002, .resume_at = 2, .resets = 1, .input_pos = 4, .console_pos = 5, .console_seen = 6, .console_hash = 7, .console_q_at = 8, .console_q_ord = 9 };
    s.models = &.{ 1, 2 };

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try s.write(testing.allocator, &out.writer);
    var r = try Snapshot.read(testing.allocator, out.written());
    defer r.deinit();
    try testing.expectEqualStrings("cortex-m3", r.prov.cpu);
    try testing.expectEqual(@as([32]u8, @splat(3)), r.prov.plugins[0].hash);
    try testing.expectEqual(9, r.reg("r1").?);
    try testing.expectEqualStrings("core", r.core);
    try testing.expectEqualSlices(u8, pg, r.page(0, 1).?);
    try testing.expectEqual(5, r.devices[0].timers.plain.?);
    try testing.expect(r.devices[1].blob == null);
    try testing.expectEqual(16, r.irq_high[0].irq);
    try testing.expectEqual(1000, r.engine.retired);
    try testing.expectEqual(1002, r.engine.clock);
    try testing.expectEqual(2, r.engine.resume_at);
    try testing.expectEqual(6, r.engine.console_seen);
    try testing.expectEqual(9, r.engine.console_q_ord);
    try testing.expectEqualSlices(u64, &.{ 1, 2 }, r.models);
    // Truncated or foreign bytes are refused.
    try testing.expectError(error.Truncated, Snapshot.read(testing.allocator, out.written()[0 .. out.written().len - 3]));
    try testing.expectError(error.NotASnapshot, Snapshot.read(testing.allocator, "hello, world"));
}

/// Hostile-file tests build sections by hand: a reader must refuse them
/// without allocating what they claim (proofreader round 14).
const Build = struct {
    b: std.ArrayList(u8) = .empty,

    fn put(self: *Build, comptime T: type, v: T) !void {
        try self.b.appendSlice(testing.allocator, &std.mem.toBytes(std.mem.nativeToLittle(T, v)));
    }

    fn str16(self: *Build, s: []const u8) !void {
        try self.put(u16, @intCast(s.len));
        try self.b.appendSlice(testing.allocator, s);
    }

    fn section(self: *Build, tag: *const [4]u8, body: []const u8) !void {
        try self.b.appendSlice(testing.allocator, tag);
        try self.put(u32, @intCast(body.len));
        try self.b.appendSlice(testing.allocator, body);
    }
};

/// A valid-looking file with the given section bodies; a null body means
/// "leave it out".
fn fileWith(parts: struct {
    head: ?[]const u8 = null,
    cpus: ?[]const u8 = null,
    core: ?[]const u8 = null,
    mem: ?[]const u8 = null,
    devs: ?[]const u8 = null,
    engn: ?[]const u8 = null,
}) !std.ArrayList(u8) {
    const a = testing.allocator;
    var f = Build{};
    errdefer f.b.deinit(a);
    try f.b.appendSlice(a, magic);
    try f.put(u16, version);
    try f.put(u16, 0);

    var d = Build{};
    defer d.b.deinit(a);
    // HEAD
    if (parts.head) |x| try f.section("HEAD", x) else {
        try d.str16("0.0.0");
        try d.str16("arm-m");
        try d.str16("c");
        try d.b.appendNTimes(a, 0, 64);
        try d.str16("fw.elf");
        try d.put(u32, 0);
        try d.put(u64, 0);
        try f.section("HEAD", d.b.items);
        d.b.clearRetainingCapacity();
    }
    // CPUS: one 4-byte register in an 8-byte state
    if (parts.cpus) |x| try f.section("CPUS", x) else {
        try d.put(u32, 1);
        try d.str16("r0");
        try d.put(u32, 0);
        try d.put(u8, 4);
        try d.put(u32, 8);
        try d.b.appendNTimes(a, 0, 8);
        try f.section("CPUS", d.b.items);
        d.b.clearRetainingCapacity();
    }
    if (parts.core) |x| try f.section("CORE", x) else {
        try d.put(u64, 0);
        try d.put(u32, 1);
        try d.put(u8, 7);
        try f.section("CORE", d.b.items);
        d.b.clearRetainingCapacity();
    }
    // MEM: one 8 KiB RAM region, no pages
    if (parts.mem) |x| try f.section("MEM ", x) else {
        try d.put(u32, 1);
        try d.str16("sram");
        try d.put(u64, 0x2000_0000);
        try d.put(u64, 0x2000);
        try d.put(u8, 0);
        try d.put(u32, 0);
        try d.put(u64, 0);
        try d.put(u64, 0);
        try f.section("MEM ", d.b.items);
        d.b.clearRetainingCapacity();
    }
    if (parts.devs) |x| try f.section("DEVS", x) else {
        try d.put(u64, comptime layoutHash(device.Timers));
        try d.put(u32, 0);
        try d.put(u32, 0);
        try d.put(u32, 0);
        try f.section("DEVS", d.b.items);
        d.b.clearRetainingCapacity();
    }
    if (parts.engn) |x| try f.section("ENGN", x) else {
        try d.put(u64, 0);
        try d.put(u64, 0);
        try d.put(u64, 0);
        try d.put(u8, 0);
        try d.put(u32, 0);
        try d.put(u64, 0);
        try d.put(u8, 0);
        try d.put(u64, 0);
        try d.put(u32, 0);
        try f.section("ENGN", d.b.items);
        d.b.clearRetainingCapacity();
    }
    return f.b;
}

test "a hostile snapshot is refused without allocating what it claims" {
    const a = testing.allocator;
    // The baseline parses.
    {
        var f = try fileWith(.{});
        defer f.deinit(a);
        var s = try Snapshot.read(a, f.items);
        s.deinit();
    }
    // A count of 0xffffffff in each section: refused by the section's own
    // length, so nothing is allocated for it. `testing.allocator` would
    // report a leak, and a 32 GB request would fail with OutOfMemory --
    // the point is that the error is BadSection.
    var d = Build{};
    defer d.b.deinit(a);
    // HEAD with 0xffffffff plugins.
    try d.str16("0.0.0");
    try d.str16("arm-m");
    try d.str16("c");
    try d.b.appendNTimes(a, 0, 64);
    try d.str16("fw.elf");
    try d.put(u32, 0xffff_ffff);
    try d.put(u64, 0);
    {
        var f = try fileWith(.{ .head = d.b.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    d.b.clearRetainingCapacity();
    // CPUS with 0xffffffff registers.
    try d.put(u32, 0xffff_ffff);
    {
        var f = try fileWith(.{ .cpus = d.b.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    d.b.clearRetainingCapacity();
    // MEM with 0xffffffff regions, then 0xffffffff pages, then a page
    // index past the end of its region, then a bomb: 20000 pages of a
    // region that holds two.
    try d.put(u32, 0xffff_ffff);
    {
        var f = try fileWith(.{ .mem = d.b.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    const Mem = struct {
        fn one(npages: u32, pages: []const u8, raw_len: u64) !std.ArrayList(u8) {
            var m = Build{};
            errdefer m.b.deinit(testing.allocator);
            try m.put(u32, 1);
            try m.str16("sram");
            try m.put(u64, 0x2000_0000);
            try m.put(u64, 0x2000);
            try m.put(u8, 0);
            try m.put(u32, npages);
            try m.b.appendSlice(testing.allocator, pages);
            try m.put(u64, raw_len);
            try m.put(u64, 0);
            return m.b;
        }
    };
    {
        var m = try Mem.one(0xffff_ffff, &.{}, 0);
        defer m.deinit(a);
        var f = try fileWith(.{ .mem = m.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    {
        // Page 0xfffffff0 of an 8 KiB region.
        var p = Build{};
        defer p.b.deinit(a);
        try p.put(u32, 0);
        try p.put(u32, 0xffff_fff0);
        try p.put(u32, 4096);
        var m = try Mem.one(1, p.b.items, 4096);
        defer m.deinit(a);
        var f = try fileWith(.{ .mem = m.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    {
        // 20000 pages, each legal on its own, of a region with two: the
        // total cannot exceed the memory the file describes.
        var p = Build{};
        defer p.b.deinit(a);
        for (0..20_000) |i| {
            try p.put(u32, 0);
            try p.put(u32, @intCast(i % 2));
            try p.put(u32, 4096);
        }
        var m = try Mem.one(20_000, p.b.items, 20_000 * 4096);
        defer m.deinit(a);
        var f = try fileWith(.{ .mem = m.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    d.b.clearRetainingCapacity();
    // DEVS with 0xffffffff of each list.
    for (0..3) |which| {
        d.b.clearRetainingCapacity();
        try d.put(u64, comptime layoutHash(device.Timers));
        for (0..3) |k| try d.put(u32, if (k == which) 0xffff_ffff else 0);
        var f = try fileWith(.{ .devs = d.b.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    d.b.clearRetainingCapacity();
    // ENGN with 0xffffffff model words.
    try d.put(u64, 0);
    try d.put(u64, 0);
    try d.put(u64, 0);
    try d.put(u8, 0);
    try d.put(u32, 0);
    try d.put(u64, 0);
    try d.put(u8, 0);
    try d.put(u64, 0);
    try d.put(u32, 0xffff_ffff);
    {
        var f = try fileWith(.{ .engn = d.b.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
    // A register outside the state, and one wider than 8 bytes.
    for ([_][2]u64{ .{ 0xffff_fff0, 4 }, .{ 0, 16 } }) |bad| {
        d.b.clearRetainingCapacity();
        try d.put(u32, 1);
        try d.str16("r0");
        try d.put(u32, @intCast(bad[0]));
        try d.put(u8, @intCast(bad[1]));
        try d.put(u32, 8);
        try d.b.appendNTimes(a, 0, 8);
        var f = try fileWith(.{ .cpus = d.b.items });
        defer f.deinit(a);
        try testing.expectError(error.BadSection, Snapshot.read(a, f.items));
    }
}

/// A MEM section with one 8 KiB region and its page 0, whose bytes are
/// the deflate stream `z` (of 4096 bytes).
fn memWithStream(z: []const u8) !std.ArrayList(u8) {
    var m = Build{};
    errdefer m.b.deinit(testing.allocator);
    try m.put(u32, 1);
    try m.str16("sram");
    try m.put(u64, 0x2000_0000);
    try m.put(u64, 0x2000);
    try m.put(u8, 0);
    try m.put(u32, 1);
    try m.put(u32, 0);
    try m.put(u32, 0);
    try m.put(u32, 4096);
    try m.put(u64, 4096);
    try m.put(u64, z.len);
    try m.b.appendSlice(testing.allocator, z);
    return m.b;
}

test "a MEM section's deflate stream cut short is BadCompression, not a panic (M32 BUG-3)" {
    const a = testing.allocator;
    var page: [4096]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x5a9);
    for (&page, 0..) |*b, i| b.* = if (i % 3 == 0) prng.random().int(u8) else @truncate(i);
    var zw: Io.Writer.Allocating = try .initCapacity(a, 64);
    defer zw.deinit();
    const window = try a.alloc(u8, std.compress.flate.max_window_len);
    defer a.free(window);
    var c = try std.compress.flate.Compress.init(&zw.writer, window, .raw, .default);
    try c.writer.writeAll(&page);
    try c.finish();
    const z = zw.written();
    {
        var m = try memWithStream(z);
        defer m.deinit(a);
        var f = try fileWith(.{ .mem = m.items });
        defer f.deinit(a);
        var s = try Snapshot.read(a, f.items);
        defer s.deinit();
        try testing.expectEqualSlices(u8, &page, s.page(0, 0).?);
    }
    for (0..z.len) |cut| {
        var m = try memWithStream(z[0..cut]);
        defer m.deinit(a);
        var f = try fileWith(.{ .mem = m.items });
        defer f.deinit(a);
        if (Snapshot.read(a, f.items)) |s| {
            // Every byte of the page was there (the cut took only the
            // final block's end): the same page.
            var t = s;
            defer t.deinit();
            try testing.expectEqualSlices(u8, &page, t.page(0, 0).?);
        } else |e| try testing.expectEqual(error.BadCompression, e);
    }
}

test "mutated snapshot files: an error or a snapshot, never a panic" {
    const a = testing.allocator;
    var s = Snapshot.init(a);
    defer s.deinit();
    const sa = s.allocator();
    const St = extern struct { r: [2]u32 = .{ 7, 9 } };
    const st = St{};
    s.prov = .{ .ladybug = "x", .arch = "arm-m", .cpu = "cortex-m3", .image_path = "fw.elf", .plugins = &.{} };
    s.schema = comptime trace.schemaOf(St);
    s.state = std.mem.asBytes(&st);
    s.core = "core";
    s.regions = &.{.{ .name = "sram", .base = 0x2000_0000, .size = 0x2000, .kind = 0 }};
    const pg = try sa.alloc(u8, 4096);
    for (pg, 0..) |*b, i| b.* = @truncate(i *% 7);
    s.pages = try sa.dupe(Page, &.{.{ .region = 0, .index = 1, .data = pg }});
    s.devices = &.{.{ .name = "uart0", .blob = "self", .timers = .{ .plain = 5 } }};
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try s.write(a, &out.writer);
    const good = out.written();
    const copy = try a.dupe(u8, good);
    defer a.free(copy);
    var prng = std.Random.DefaultPrng.init(0x5aa);
    const rand = prng.random();
    for (0..500) |round| {
        @memcpy(copy, good);
        for (0..1 + rand.uintLessThan(usize, 3)) |_| {
            const i = rand.uintLessThan(usize, copy.len);
            copy[i] = if (rand.boolean()) rand.int(u8) else copy[i] ^ (@as(u8, 1) << rand.int(u3));
        }
        const len = if (round % 4 == 0) rand.uintLessThan(usize, copy.len + 1) else copy.len;
        if (Snapshot.read(a, copy[0..len])) |r| {
            var t = r;
            t.deinit();
        } else |_| {}
    }
}

test "a device's timers come back as one of the two shapes an optional has" {
    var t = std.mem.zeroes(device.Timers);
    // A nonzero has-value byte with no value, as a corrupt file gives.
    const bytes = std.mem.asBytes(&t);
    bytes[bytes.len - 1] = 0x5a;
    t.due = 7;
    sanitizeTimers(&t);
    // Whatever it was, `due` now agrees with the deadlines.
    try testing.expectEqual(t.soonest() orelse std.math.maxInt(u64), t.due);
}

test "the layout hash describes the layout, not the build" {
    // Two types with the same fields in the same places hash alike, and a
    // changed offset, width or name does not: the hash must not move when
    // unrelated code in the same file does (a snapshot would stop
    // restoring for no reason), and must move when a field does.
    const A = extern struct { x: u32 = 0, y: u64 = 0 };
    const B = extern struct { x: u32 = 0, y: u64 = 0 };
    const Renamed = extern struct { x: u32 = 0, z: u64 = 0 };
    const Wider = extern struct { x: u64 = 0, y: u64 = 0 };
    try testing.expectEqual(comptime layoutHash(A), comptime layoutHash(B));
    try testing.expect(comptime layoutHash(A) != layoutHash(Renamed));
    try testing.expect(comptime layoutHash(A) != layoutHash(Wider));
    // Nested types count, and an enum's names.
    const Outer = struct { a: A = .{}, e: enum { p, q } = .p };
    const OuterB = struct { a: A = .{}, e: enum { p, r } = .p };
    try testing.expect(comptime layoutHash(Outer) != layoutHash(OuterB));
}

test "canonicalBytes: zero padding and null payloads, the layout bytesToValue reads" {
    const P = struct { a: u64, b: u32 };
    const T = struct { x: bool, y: u64, o: ?P, n: ?P, e: enum { a, b, c }, arr: [3]u8, p: ?*u8 };
    var t: T = undefined;
    @memset(std.mem.asBytes(&t), 0x5a);
    t.x = true;
    t.y = 0x1122334455667788;
    t.o = .{ .a = 7, .b = 9 };
    t.n = null;
    t.e = .c;
    t.arr = .{ 1, 2, 3 };
    t.p = null;
    const b = canonicalBytes(T, &t);
    const back = std.mem.bytesToValue(T, &b);
    try testing.expect(back.x);
    try testing.expectEqual(t.y, back.y);
    try testing.expectEqual(@as(u64, 7), back.o.?.a);
    try testing.expectEqual(@as(u32, 9), back.o.?.b);
    try testing.expect(back.n == null);
    try testing.expect(back.e == .c);
    try testing.expectEqualSlices(u8, &t.arr, &back.arr);
    try testing.expect(back.p == null);
    // The same value from memory that held other garbage: the same bytes.
    var u: T = undefined;
    @memset(std.mem.asBytes(&u), 0xc3);
    u.x = true;
    u.y = t.y;
    u.o = t.o;
    u.n = null;
    u.e = .c;
    u.arr = t.arr;
    u.p = null;
    try testing.expectEqualSlices(u8, &b, &canonicalBytes(T, &u));
    // The optional's has-value byte is where canonicalInto puts it.
    const some: ?u64 = 5;
    try testing.expectEqual(@as(u8, 1), std.mem.asBytes(&some)[@sizeOf(u64)]);
    const someP: ?P = P{ .a = 1, .b = 2 };
    try testing.expectEqual(@as(u8, 1), std.mem.asBytes(&someP)[@sizeOf(P)]);
}

test "canonicalBytes: tagged unions, tag before and after the payload" {
    const U1 = union(enum) { a, b: u64, c: struct { x: u8, y: u32 } }; // payload more aligned: tag after
    // Tag as aligned as the payload: tag first. (Not a union(enum(u64)):
    // Zig 0.16 lowers a constant slice of one with the wrong layout.)
    const U2 = union(enum) { a, b: u8, c: [2]u8 };
    try checkUnion(U1, &.{ .a, .{ .b = 0x0102030405060708 }, .{ .c = .{ .x = 3, .y = 99 } } });
    try checkUnion(U2, &.{ .a, .{ .b = 0x42 }, .{ .c = .{ 0x12, 0x34 } } });
}

fn checkUnion(comptime U: type, vals: []const U) !void {
    for (vals) |val| {
        var v: U = undefined;
        @memset(std.mem.asBytes(&v), 0x77);
        v = val;
        const b = canonicalBytes(U, &v);
        const back = std.mem.bytesToValue(U, &b);
        try testing.expectEqual(std.meta.activeTag(val), std.meta.activeTag(back));
        try testing.expect(std.meta.eql(val, back));
        var w: U = undefined;
        @memset(std.mem.asBytes(&w), 0x11);
        w = val;
        try testing.expectEqualSlices(u8, &b, &canonicalBytes(U, &w));
    }
}
