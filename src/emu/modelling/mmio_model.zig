//! Per-site MMIO models, Fuzzware-style.
//!
//! Firmware polls a peripheral register at one place in the code and does one
//! thing with the value -- tests a status bit, compares against a command
//! byte, reads back what it wrote. Feeding a fresh fuzz word to every such
//! read wastes almost all of the input on values the firmware ignores. A
//! *model* per access site fuzzes only what the firmware actually uses:
//!
//!   - `constant`    the read always returns a fixed value; consumes nothing.
//!   - `passthrough` the read returns the last value written to that address;
//!                   consumes nothing.
//!   - `set`         the firmware compares against a small set of constants;
//!                   one input byte picks which one.
//!   - `bitextract`  the firmware tests a few contiguous bits; consume
//!                   ceil(bits/8) input bytes and place them at those bits.
//!   - `masked`      the firmware tests an arbitrary (possibly scattered) set
//!                   of bits; consume ceil(popcount/8) bytes and scatter them
//!                   onto exactly those bits (like x86 PDEP).
//!   - `fuzz`        full-width: consume `width` input bytes (the default for
//!                   a site with no model yet).
//!
//! A site is `(pc, addr)`: the instruction that made the access and the
//! address it touched. Models live in a JSON file the user can read and edit
//! (`--mmio-models`), and inference (a later stage) appends to it.
//!
//! Consumption is the *model's* width, not the access width, so a 32-bit read
//! of a status register modelled as one tested bit consumes one byte, not
//! four -- which is what keeps a mutation's effect local to one register.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("../space.zig");
const InputStream = space_mod.InputStream;

pub const Model = union(enum) {
    constant: u64,
    passthrough,
    set: []const u64,
    /// `bits` low bits are fuzzed; the mask says where they land.
    bitextract: struct { bits: u8, shift: u6 = 0 },
    /// An arbitrary set of bits is fuzzed: consume ceil(popcount/8) input
    /// bytes and scatter them onto the mask's set positions (like x86 PDEP).
    /// Covers non-contiguous tests such as `SR & (TXE | RXNE)`, which a plain
    /// bitextract (a single contiguous run) cannot express but Fuzzware needs.
    masked: u64,
    fuzz: struct { width: u8 },

    /// How many input bytes a query consumes.
    fn width(self: Model) u8 {
        return switch (self) {
            .constant, .passthrough => 0,
            .set => 1,
            .bitextract => |b| (b.bits + 7) / 8,
            .masked => |m| (@as(u8, @popCount(m)) + 7) / 8,
            .fuzz => |f| f.width,
        };
    }

    pub fn name(self: Model) []const u8 {
        return switch (self) {
            .constant => "constant",
            .passthrough => "passthrough",
            .set => "set",
            .bitextract => "bitextract",
            .masked => "masked",
            .fuzz => "fuzz",
        };
    }
};

/// One access site's model plus the state it needs. `last_write` backs the
/// passthrough model.
const Site = struct {
    model: Model,
    /// How many reads and writes hit this site; for the model file and stats.
    reads: u64 = 0,
    writes: u64 = 0,
    /// Set by a concolic run's `--sym-mmio` (src/analysis/solve.zig): the
    /// file says `"by": "sym"`.
    sym: bool = false,
};

pub const Key = struct { pc: u64, addr: u64 };

pub const Registry = struct {
    gpa: Allocator,
    sites: std.AutoArrayHashMapUnmanaged(Key, Site) = .empty,
    /// Bytes owned for `set` value lists parsed from JSON.
    arena: std.heap.ArenaAllocator,
    /// The model for a site not in the map: full-width fuzz of the access.
    /// New sites are recorded so they can be written to the model file.
    default_width: u8 = 4,
    /// The last byte written to each MMIO address, backing the passthrough
    /// model. Keyed by address, not by site, so a write at one pc and a read
    /// at another agree -- Fuzzware semantics. A byte per address, as
    /// memory holds them: a read narrower than the write, or at an offset
    /// into it, gets the bytes at its own address in the access's byte
    /// order (a big-endian `sw` read back by an `lbu` is the word's top
    /// byte). Part of the fuzz snapshot.
    last_write: std.AutoHashMapUnmanaged(u64, u8) = .empty,
    /// Infer a model for a newly seen site from the lifted IR (M10f iv). When
    /// on, a new site is queued in `pending` for the engine to analyse.
    infer: bool = true,
    /// Whether that inference may give a value model (`set`, `bitextract`,
    /// `masked`), or only `passthrough`: a concolic run's `--sym-mmio`
    /// models the values from what the code tests of them, across blocks
    /// (PLAN.md M33 FT-13 S4).
    infer_values: bool = true,
    /// Sites seen this run with no model yet, awaiting IR inference.
    pending: std.ArrayList(Key) = .empty,
    /// The bits a site's branch tests, where `mmio_infer.inferTested`
    /// follows a shape `infer` does not (a shift into the sign bit, a sign
    /// test): read by the MMIO report only, never by `read`.
    tested: std.AutoHashMapUnmanaged(Key, u64) = .empty,

    pub fn init(gpa: Allocator) Registry {
        return .{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    }

    pub fn deinit(self: *Registry) void {
        self.sites.deinit(self.gpa);
        self.pending.deinit(self.gpa);
        self.tested.deinit(self.gpa);
        self.last_write.deinit(self.gpa);
        self.arena.deinit();
    }

    /// Whether a site already has a user- or inference-set model (not the
    /// default fuzz assigned on first sight).
    pub fn isModelled(self: *Registry, key: Key) bool {
        return self.sites.contains(key);
    }

    /// Set the model for a site the engine inferred, and copy a `set` model's
    /// values into the registry's arena.
    pub fn setInferred(self: *Registry, key: Key, model: Model) Allocator.Error!void {
        if (!self.infer_values and model != .passthrough) return;
        var m = model;
        if (m == .set) m = .{ .set = try self.arena.allocator().dupe(u64, model.set) };
        try self.put(key, m);
    }

    /// Set a model a concolic run inferred (`--sym-mmio`), its values copied.
    pub fn setSym(self: *Registry, key: Key, model: Model) Allocator.Error!void {
        var m = model;
        if (m == .set) m = .{ .set = try self.arena.allocator().dupe(u64, model.set) };
        try self.put(key, m);
        self.sites.getPtr(key).?.sym = true;
    }

    /// The model of a site, if it has one.
    pub fn modelOf(self: *const Registry, key: Key) ?Model {
        return if (self.sites.get(key)) |s| s.model else null;
    }

    /// Whether a concolic run set the site's model.
    pub fn bySym(self: *const Registry, key: Key) bool {
        return if (self.sites.get(key)) |s| s.sym else false;
    }

    pub fn put(self: *Registry, key: Key, model: Model) Allocator.Error!void {
        const gop = try self.sites.getOrPut(self.gpa, key);
        if (gop.found_existing) {
            gop.value_ptr.model = model;
        } else {
            gop.value_ptr.* = .{ .model = model };
        }
    }

    /// Produce a read value for `(pc, addr)` of `size` bytes, drawing from
    /// `input` according to the site's model. A site not yet modelled gets a
    /// full-width fuzz model recorded for it.
    pub fn read(self: *Registry, pc: u64, addr: u64, size: u8, input: *InputStream) u64 {
        return self.readAs(pc, addr, size, .little, input);
    }

    /// `read`, the access's byte order given (a `passthrough` read puts
    /// the bytes at its address together in it).
    pub fn readAs(self: *Registry, pc: u64, addr: u64, size: u8, endian: std.builtin.Endian, input: *InputStream) u64 {
        const key = Key{ .pc = pc, .addr = addr };
        const gop = self.sites.getOrPut(self.gpa, key) catch {
            return self.fuzzBytes(size, input, .bytes);
        };
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .model = .{ .fuzz = .{ .width = size } } };
            if (self.infer) self.pending.append(self.gpa, key) catch {};
        }
        const site = gop.value_ptr;
        site.reads += 1;

        return switch (site.model) {
            .constant => |v| v,
            .passthrough => self.written(addr, size, endian),
            .set => |values| blk: {
                if (values.len == 0) break :blk 0;
                const idx = self.fuzzBytes(1, input, .{ .set = values });
                break :blk values[@intCast(idx % values.len)];
            },
            .bitextract => |b| blk: {
                const raw = self.fuzzBytes((b.bits + 7) / 8, input, .{ .bitextract = .{ .bits = b.bits, .shift = b.shift } });
                const mask: u64 = if (b.bits >= 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(b.bits)) - 1;
                break :blk (raw & mask) << b.shift;
            },
            .masked => |mask| blk: {
                const raw = self.fuzzBytes((@as(u8, @popCount(mask)) + 7) / 8, input, .{ .masked = mask });
                break :blk pdep(raw, mask);
            },
            .fuzz => |f| self.fuzzBytes(f.width, input, .bytes),
        };
    }

    /// The `size` bytes last written from `addr` on, in `endian` order (0
    /// where nothing was).
    fn written(self: *const Registry, addr: u64, size: u8, endian: std.builtin.Endian) u64 {
        var v: u64 = 0;
        for (0..@min(size, 8)) |i| {
            const b: u64 = self.last_write.get(addr +% i) orelse 0;
            v |= b << @intCast(8 * (if (endian == .little) i else size - 1 - i));
        }
        return v;
    }

    /// Record an `size`-byte write in `endian` order, for the passthrough
    /// model.
    pub fn write(self: *Registry, pc: u64, addr: u64, size: u8, endian: std.builtin.Endian, value: u64) void {
        // Record the bytes per address for passthrough reads, and count the
        // write against a site so the model file shows write activity.
        for (0..@min(size, 8)) |i| {
            const sh: u6 = @intCast(8 * (if (endian == .little) i else size - 1 - i));
            self.last_write.put(self.gpa, addr +% i, @truncate(value >> sh)) catch {};
        }
        const gop = self.sites.getOrPut(self.gpa, .{ .pc = pc, .addr = addr }) catch return;
        if (!gop.found_existing) gop.value_ptr.* = .{ .model = .passthrough };
        gop.value_ptr.writes += 1;
    }

    fn fuzzBytes(self: *Registry, n: u8, input: *InputStream, xform: InputStream.Transform) u64 {
        _ = self;
        // input.take latches input.exhausted itself; the engine polls that.
        // `xform` is what the model makes of the bytes, for a concolic
        // run's attribution (`InputStream.watch`).
        return input.takeAs(n, .model, xform) catch 0;
    }

    pub fn siteCount(self: *const Registry) usize {
        return self.sites.count();
    }

    // -- fuzz snapshot -----------------------------------------------------
    // The passthrough model's `last_write` changes as the guest runs and must
    // be restored between fuzz inputs. Sites discovered after the snapshot
    // keep their default (0), which is what a fresh run would see.

    /// The passthrough last-write map, as address/byte pairs, for the fuzz
    /// snapshot. (A snapshot from before the map held bytes has
    /// address/value pairs: a value past a byte is restored as its bytes,
    /// little-endian, from the address on.)
    pub fn saveState(self: *Registry, gpa: Allocator) Allocator.Error![]u64 {
        const out = try gpa.alloc(u64, self.last_write.count() * 2);
        var it = self.last_write.iterator();
        var i: usize = 0;
        while (it.next()) |kv| : (i += 2) {
            out[i] = kv.key_ptr.*;
            out[i + 1] = kv.value_ptr.*;
        }
        return out;
    }

    pub fn restoreState(self: *Registry, state: []const u64) void {
        self.last_write.clearRetainingCapacity();
        var i: usize = 0;
        while (i + 1 < state.len) : (i += 2) {
            var v = state[i + 1];
            var a = state[i];
            while (true) {
                self.last_write.put(self.gpa, a, @truncate(v)) catch {};
                v >>= 8;
                a +%= 1;
                if (v == 0) break;
            }
        }
    }

    // -- the model file ----------------------------------------------------

    /// Load models from a JSON file. Missing file is fine (no models yet).
    pub fn loadFile(self: *Registry, io: std.Io, path: []const u8) !void {
        const text = std.Io.Dir.cwd().readFileAlloc(io, path, self.gpa, .limited(1 << 24)) catch |e| switch (e) {
            error.FileNotFound => return,
            else => return e,
        };
        defer self.gpa.free(text);
        try self.loadJson(text);
    }

    pub fn loadJson(self: *Registry, text: []const u8) !void {
        const a = self.arena.allocator();
        const root = std.json.parseFromSliceLeaky(std.json.Value, a, text, .{}) catch return error.BadModelFile;
        const obj = switch (root) {
            .object => |o| o,
            else => return error.BadModelFile,
        };
        const sites = switch (obj.get("sites") orelse return) {
            .array => |arr| arr.items,
            else => return error.BadModelFile,
        };
        for (sites) |item| {
            const s = switch (item) {
                .object => |o| o,
                else => continue,
            };
            const pc = jsonNum(s.get("pc")) orelse continue;
            const addr = jsonNum(s.get("addr")) orelse continue;
            const kind = switch (s.get("model") orelse continue) {
                .string => |str| str,
                else => continue,
            };
            const model = try self.parseModel(kind, s);
            try self.put(.{ .pc = pc, .addr = addr }, model);
            if (s.get("by")) |by| if (by == .string and std.mem.eql(u8, by.string, "sym")) {
                self.sites.getPtr(.{ .pc = pc, .addr = addr }).?.sym = true;
            };
        }
    }

    fn parseModel(self: *Registry, kind: []const u8, s: std.json.ObjectMap) !Model {
        if (std.mem.eql(u8, kind, "constant")) {
            return .{ .constant = jsonNum(s.get("value")) orelse 0 };
        } else if (std.mem.eql(u8, kind, "passthrough")) {
            return .passthrough;
        } else if (std.mem.eql(u8, kind, "set")) {
            const arr = switch (s.get("values") orelse return error.BadModelFile) {
                .array => |v| v.items,
                else => return error.BadModelFile,
            };
            const vals = try self.arena.allocator().alloc(u64, arr.len);
            for (arr, 0..) |v, i| vals[i] = jsonNum(v) orelse 0;
            return .{ .set = vals };
        } else if (std.mem.eql(u8, kind, "bitextract")) {
            const bits = jsonNum(s.get("bits")) orelse 1;
            const shift = jsonNum(s.get("shift")) orelse 0;
            if (bits == 0 or bits > 64 or shift >= 64 or shift + bits > 64) return error.BadModelFile;
            return .{ .bitextract = .{ .bits = @intCast(bits), .shift = @intCast(shift) } };
        } else if (std.mem.eql(u8, kind, "masked")) {
            const mask = jsonNum(s.get("mask")) orelse return error.BadModelFile;
            if (mask == 0) return error.BadModelFile;
            return .{ .masked = mask };
        } else if (std.mem.eql(u8, kind, "fuzz")) {
            const width = jsonNum(s.get("width")) orelse 4;
            if (width == 0 or width > 8) return error.BadModelFile;
            return .{ .fuzz = .{ .width = @intCast(width) } };
        }
        return error.BadModelFile;
    }

    /// Write the current models to a JSON file, so a user can inspect and edit
    /// them and discovery is persisted.
    pub fn saveFile(self: *Registry, io: std.Io, path: []const u8) !void {
        var alloc = std.Io.Writer.Allocating.init(self.gpa);
        defer alloc.deinit();
        try self.writeJson(&alloc.writer);
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = alloc.written() });
    }

    pub fn writeJson(self: *Registry, w: *std.Io.Writer) !void {
        try w.writeAll("{\n  \"sites\": [\n");
        var it = self.sites.iterator();
        var first = true;
        while (it.next()) |kv| {
            if (!first) try w.writeAll(",\n");
            first = false;
            const k = kv.key_ptr.*;
            const m = kv.value_ptr.model;
            try w.print("    {{ \"pc\": \"0x{x}\", \"addr\": \"0x{x}\", \"model\": \"{s}\"", .{ k.pc, k.addr, m.name() });
            switch (m) {
                .constant => |v| try w.print(", \"value\": \"0x{x}\"", .{v}),
                .set => |vals| {
                    try w.writeAll(", \"values\": [");
                    for (vals, 0..) |v, i| {
                        if (i != 0) try w.writeAll(", ");
                        try w.print("\"0x{x}\"", .{v});
                    }
                    try w.writeByte(']');
                },
                .bitextract => |b| try w.print(", \"bits\": {d}, \"shift\": {d}", .{ b.bits, b.shift }),
                .masked => |mask| try w.print(", \"mask\": \"0x{x}\"", .{mask}),
                .fuzz => |f| try w.print(", \"width\": {d}", .{f.width}),
                .passthrough => {},
            }
            if (kv.value_ptr.sym) try w.writeAll(", \"by\": \"sym\"");
            try w.print(", \"reads\": {d}, \"writes\": {d} }}", .{ kv.value_ptr.reads, kv.value_ptr.writes });
        }
        try w.writeAll("\n  ]\n}\n");
    }
};

/// Deposit the low bits of `src` onto the set positions of `mask`, low to high
/// (x86 PDEP). The fuzzed byte's bits land exactly on the register bits the
/// firmware tests, and nowhere else.
fn pdep(src: u64, mask: u64) u64 {
    var result: u64 = 0;
    var m = mask;
    var s: u64 = src;
    while (m != 0) {
        const bit = m & (~m +% 1); // isolate the lowest set bit of the mask
        if (s & 1 != 0) result |= bit;
        s >>= 1;
        m &= m - 1; // clear that lowest set bit
    }
    return result;
}

fn jsonNum(v: ?std.json.Value) ?u64 {
    const val = v orelse return null;
    return switch (val) {
        .integer => |n| std.math.cast(u64, n),
        .string => |s| std.fmt.parseInt(u64, s, 0) catch null,
        else => null,
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "model widths and consumption" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    var input = InputStream{};
    input.reset(&.{ 0xaa, 0xbb, 0xcc, 0xdd, 0x02, 0x07 });

    // A constant consumes nothing.
    try r.put(.{ .pc = 0x100, .addr = 0x4000 }, .{ .constant = 0x1234 });
    try testing.expectEqual(0x1234, r.read(0x100, 0x4000, 4, &input));
    try testing.expectEqual(6, input.remaining());

    // A bitextract of 3 bits consumes one byte and masks it.
    try r.put(.{ .pc = 0x104, .addr = 0x4004 }, .{ .bitextract = .{ .bits = 3 } });
    try testing.expectEqual(0xaa & 0x7, r.read(0x104, 0x4004, 4, &input));
    try testing.expectEqual(5, input.remaining());

    // A full fuzz of the access width consumes that many.
    try r.put(.{ .pc = 0x108, .addr = 0x4008 }, .{ .fuzz = .{ .width = 2 } });
    try testing.expectEqual(0xccbb, r.read(0x108, 0x4008, 4, &input));
    try testing.expectEqual(3, input.remaining());
}

test "passthrough returns the last write to that site" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    var input = InputStream{};
    try r.put(.{ .pc = 0x200, .addr = 0x5000 }, .passthrough);
    // Written at one pc, read at another: passthrough keys on the address.
    r.write(0x201, 0x5000, 4, .little, 0xcafe);
    try testing.expectEqual(0xcafe, r.read(0x200, 0x5000, 4, &input));
    try testing.expectEqual(0, input.remaining()); // consumed nothing
}

test "set picks from a value list by an input byte" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    var input = InputStream{};
    input.reset(&.{ 0, 1, 5 });
    try r.put(.{ .pc = 0x300, .addr = 0x6000 }, .{ .set = &.{ 0x10, 0x20, 0x30 } });
    try testing.expectEqual(0x10, r.read(0x300, 0x6000, 4, &input));
    try testing.expectEqual(0x20, r.read(0x300, 0x6000, 4, &input));
    try testing.expectEqual(0x30, r.read(0x300, 0x6000, 4, &input)); // 5 % 3 == 2
}

test "an unmodelled site defaults to full-width fuzz and is recorded" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    var input = InputStream{};
    input.reset(&.{ 0x11, 0x22, 0x33, 0x44 });
    try testing.expectEqual(0x4433_2211, r.read(0x400, 0x7000, 4, &input));
    try testing.expectEqual(1, r.siteCount());
}

test "models round-trip through the JSON file" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    try r.put(.{ .pc = 0x100, .addr = 0x4000 }, .{ .constant = 0xff });
    try r.put(.{ .pc = 0x104, .addr = 0x4004 }, .{ .bitextract = .{ .bits = 5, .shift = 2 } });
    try r.put(.{ .pc = 0x108, .addr = 0x4008 }, .{ .set = &.{ 1, 2, 3 } });
    try r.put(.{ .pc = 0x10c, .addr = 0x400c }, .passthrough);

    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try r.writeJson(&w);

    var r2 = Registry.init(testing.allocator);
    defer r2.deinit();
    try r2.loadJson(w.buffered());
    try testing.expectEqual(4, r2.siteCount());
    const c = r2.sites.get(.{ .pc = 0x100, .addr = 0x4000 }).?;
    try testing.expectEqual(0xff, c.model.constant);
    const b = r2.sites.get(.{ .pc = 0x104, .addr = 0x4004 }).?;
    try testing.expectEqual(5, b.model.bitextract.bits);
    try testing.expectEqual(2, b.model.bitextract.shift);
    const set = r2.sites.get(.{ .pc = 0x108, .addr = 0x4008 }).?;
    try testing.expectEqual(3, set.model.set.len);
    try testing.expect(r2.sites.get(.{ .pc = 0x10c, .addr = 0x400c }).?.model == .passthrough);
}

test "a masked model scatters fuzzed bits onto non-contiguous positions" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    var input = InputStream{};
    input.reset(&.{ 0xff, 0xff });
    // TXE (bit 7) | RXNE (bit 5): two scattered bits, one input byte.
    try r.put(.{ .pc = 0x100, .addr = 0x4000 }, .{ .masked = 0xa0 });
    try testing.expectEqual(0xa0, r.read(0x100, 0x4000, 4, &input));
    try testing.expectEqual(1, input.remaining()); // ceil(2/8) == 1 byte

    // Only the two low input bits map: 0b01 -> the lower set position (bit 5).
    input.reset(&.{0x01});
    try testing.expectEqual(0x20, r.read(0x100, 0x4000, 4, &input));
    // 0b10 -> the higher set position (bit 7).
    input.reset(&.{0x02});
    try testing.expectEqual(0x80, r.read(0x100, 0x4000, 4, &input));
}

test "a set model's take names its values; a concolic run's model says so in the file and back" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    try r.setSym(.{ .pc = 0x100, .addr = 0x4000 }, .{ .set = &.{ 0x20, 0 } });
    try r.put(.{ .pc = 0x104, .addr = 0x4004 }, .{ .bitextract = .{ .bits = 1, .shift = 3 } });
    const Seen = struct {
        var last: InputStream.Take = undefined;
        fn took(_: *anyopaque, t: InputStream.Take) void {
            last = t;
        }
    };
    var input = InputStream{};
    input.reset(&.{3});
    var dummy: u8 = 0;
    input.watch = .{ .ctx = &dummy, .took = Seen.took };
    try testing.expectEqual(0, r.read(0x100, 0x4000, 4, &input)); // 3 % 2 == 1
    try testing.expectEqualSlices(u64, &.{ 0x20, 0 }, Seen.last.xform.set);
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try r.writeJson(&w);
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "\"model\": \"set\", \"values\": [\"0x20\", \"0x0\"], \"by\": \"sym\"") != null);
    var r2 = Registry.init(testing.allocator);
    defer r2.deinit();
    try r2.loadJson(w.buffered());
    try testing.expect(r2.bySym(.{ .pc = 0x100, .addr = 0x4000 }));
    try testing.expect(!r2.bySym(.{ .pc = 0x104, .addr = 0x4004 }));
}

test "a masked model round-trips through the JSON file" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    try r.put(.{ .pc = 0x100, .addr = 0x4000 }, .{ .masked = 0xa0 });
    var buf: [512]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try r.writeJson(&w);
    var r2 = Registry.init(testing.allocator);
    defer r2.deinit();
    try r2.loadJson(w.buffered());
    try testing.expectEqual(0xa0, r2.sites.get(.{ .pc = 0x100, .addr = 0x4000 }).?.model.masked);
}

test "passthrough state saves and restores for fuzz determinism" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    var input = InputStream{};
    try r.put(.{ .pc = 0x200, .addr = 0x5000 }, .passthrough);
    r.write(0x200, 0x5000, 4, .little, 0x11);

    const state = try r.saveState(testing.allocator);
    defer testing.allocator.free(state);
    r.write(0x200, 0x5000, 4, .little, 0x99); // mutate
    try testing.expectEqual(0x99, r.read(0x200, 0x5000, 4, &input));
    r.restoreState(state);
    try testing.expectEqual(0x11, r.read(0x200, 0x5000, 4, &input)); // back to snapshot
}

test "a hostile model file is rejected, not a panic" {
    var r = Registry.init(testing.allocator);
    defer r.deinit();
    try testing.expectError(error.BadModelFile, r.loadJson(
        \\{ "sites": [ { "pc": "0x100", "addr": "0x4000", "model": "bitextract", "bits": 300 } ] }
    ));
    var r2 = Registry.init(testing.allocator);
    defer r2.deinit();
    try testing.expectError(error.BadModelFile, r2.loadJson(
        \\{ "sites": [ { "pc": "0x100", "addr": "0x4000", "model": "fuzz", "width": 16 } ] }
    ));
    var r3 = Registry.init(testing.allocator);
    defer r3.deinit();
    try testing.expectError(error.BadModelFile, r3.loadJson(
        \\{ "sites": [ { "pc": "0x1", "addr": "0x4000", "model": "bitextract", "bits": 4, "shift": 70 } ] }
    ));
}
