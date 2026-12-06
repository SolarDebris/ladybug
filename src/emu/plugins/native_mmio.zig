//! Built-in MMIO register models, so a peripheral can be stubbed in the
//! machine file without writing a plugin. Fuzzware's "constant / set of
//! values / passthrough" idea: point a region at one of these when a real
//! model is more than the harness needs.
//!
//! In a machine file, give a peripheral `"plugin": "builtin"` and one of:
//!
//!   "model": "constant", "args": { "value": "0xffff" }   every read = value
//!   "model": "set",      "args": { "values": ["0","1"] }  reads cycle the set
//!   "model": "passthrough"                                reads what was written
//!   "model": "regfile",  "args": { "reset": { "0x0": "0x400" },
//!                                  "readonly": ["0x0"] }  a register bank
//!
//! Passthrough behaves like RAM but as MMIO, so `--mmio-stats` and access
//! hooks still see every access. A regfile is passthrough seeded with reset
//! register values (`reset`, word registers by offset) and with some offsets
//! made read-only (`readonly`), so firmware that polls a status register before
//! ever writing it reads the right default, and writes to an ID/status word are
//! ignored -- what a real peripheral does, without a plugin.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("../space.zig");
const Device = space_mod.Device;

pub const Error = error{
    /// The model name is not one of the built-ins.
    UnknownModel,
    /// The args do not fit the model (a missing or unparseable value).
    BadArgs,
} || Allocator.Error;

pub const NativeMmio = struct {
    gpa: Allocator,
    mode: union(enum) {
        constant: u64,
        set: struct { values: []u64, next: usize = 0 },
        /// Byte-granular, so a word write then a byte read of a sub-address
        /// reads what was written.
        passthrough: std.AutoHashMapUnmanaged(u64, u8),
        /// Passthrough seeded with reset values and with some byte offsets made
        /// read-only (writes to them are dropped).
        regfile: struct {
            bytes: std.AutoHashMapUnmanaged(u64, u8) = .empty,
            readonly: std.AutoHashMapUnmanaged(u64, void) = .empty,
        },
    },

    /// `size` is the region's size: a regfile's register offsets must lie
    /// inside it (a hostile offset near 2^64 would otherwise overflow).
    pub fn create(gpa: Allocator, model: []const u8, args_json: []const u8, size: u64) Error!*NativeMmio {
        const self = try gpa.create(NativeMmio);
        errdefer gpa.destroy(self);
        self.gpa = gpa;

        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const root: ?std.json.Value = std.json.parseFromSliceLeaky(std.json.Value, arena.allocator(), args_json, .{}) catch null;
        const obj: ?std.json.ObjectMap = if (root) |r| switch (r) {
            .object => |o| o,
            else => null,
        } else null;

        if (std.mem.eql(u8, model, "constant")) {
            const o = obj orelse return Error.BadArgs;
            self.mode = .{ .constant = numberOf(o.get("value")) orelse return Error.BadArgs };
        } else if (std.mem.eql(u8, model, "set")) {
            const o = obj orelse return Error.BadArgs;
            const list = switch (o.get("values") orelse return Error.BadArgs) {
                .array => |arr| arr.items,
                else => return Error.BadArgs,
            };
            if (list.len == 0) return Error.BadArgs;
            const values = try gpa.alloc(u64, list.len);
            errdefer gpa.free(values);
            for (list, 0..) |v, i| values[i] = numberOf(v) orelse return Error.BadArgs;
            self.mode = .{ .set = .{ .values = values } };
        } else if (std.mem.eql(u8, model, "passthrough")) {
            self.mode = .{ .passthrough = .empty };
        } else if (std.mem.eql(u8, model, "regfile")) {
            self.mode = .{ .regfile = .{} };
            errdefer {
                self.mode.regfile.bytes.deinit(gpa);
                self.mode.regfile.readonly.deinit(gpa);
            }
            if (obj) |o| {
                // "reset": { "<offset>": <word value>, ... } seeds each word
                // register's four bytes, little-endian.
                if (o.get("reset")) |rv| switch (rv) {
                    .object => |ro| {
                        var it = ro.iterator();
                        while (it.next()) |kv| {
                            const off = std.fmt.parseInt(u64, kv.key_ptr.*, 0) catch return Error.BadArgs;
                            if (off >= size or size - off < 4) return Error.BadArgs;
                            const val = numberOf(kv.value_ptr.*) orelse return Error.BadArgs;
                            for (0..4) |i| {
                                try self.mode.regfile.bytes.put(gpa, off + i, @truncate(val >> @intCast(i * 8)));
                            }
                        }
                    },
                    else => return Error.BadArgs,
                };
                // "readonly": [ "<offset>", ... ] makes each word register's
                // four bytes reject writes.
                if (o.get("readonly")) |rov| switch (rov) {
                    .array => |arr| for (arr.items) |v| {
                        const off = numberOf(v) orelse return Error.BadArgs;
                        if (off >= size or size - off < 4) return Error.BadArgs;
                        for (0..4) |i| try self.mode.regfile.readonly.put(gpa, off + i, {});
                    },
                    else => return Error.BadArgs,
                };
            }
        } else return Error.UnknownModel;

        return self;
    }

    pub fn destroy(self: *NativeMmio) void {
        switch (self.mode) {
            .set => |s| self.gpa.free(s.values),
            .passthrough => |*m| m.deinit(self.gpa),
            .regfile => |*r| {
                r.bytes.deinit(self.gpa);
                r.readonly.deinit(self.gpa);
            },
            .constant => {},
        }
        self.gpa.destroy(self);
    }

    pub fn device(self: *NativeMmio) Device {
        return .{ .ctx = self, .read = read, .write = write };
    }

    fn read(ctx: *anyopaque, offset: u64, size: u8) u64 {
        const self: *NativeMmio = @ptrCast(@alignCast(ctx));
        switch (self.mode) {
            .constant => |v| return v,
            .set => |*s| {
                const v = s.values[s.next];
                s.next = (s.next + 1) % s.values.len;
                return v;
            },
            .passthrough => |*m| {
                var v: u64 = 0;
                for (0..size) |i| {
                    const b: u64 = m.get(offset + i) orelse 0;
                    v |= b << @intCast(i * 8);
                }
                return v;
            },
            .regfile => |*r| {
                var v: u64 = 0;
                for (0..size) |i| {
                    const b: u64 = r.bytes.get(offset + i) orelse 0;
                    v |= b << @intCast(i * 8);
                }
                return v;
            },
        }
    }

    fn write(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        const self: *NativeMmio = @ptrCast(@alignCast(ctx));
        switch (self.mode) {
            .passthrough => |*m| {
                for (0..size) |i| {
                    m.put(self.gpa, offset + i, @truncate(value >> @intCast(i * 8))) catch {};
                }
            },
            .regfile => |*r| {
                for (0..size) |i| {
                    if (r.readonly.contains(offset + i)) continue;
                    r.bytes.put(self.gpa, offset + i, @truncate(value >> @intCast(i * 8))) catch {};
                }
            },
            else => {}, // constant and set ignore writes
        }
    }

    /// The mutable state, for a snapshot. Caller owns the bytes.
    pub fn save(self: *NativeMmio, gpa: Allocator) Allocator.Error![]u8 {
        switch (self.mode) {
            .constant => return gpa.alloc(u8, 0),
            .set => |s| {
                const buf = try gpa.alloc(u8, 8);
                std.mem.writeInt(u64, buf[0..8], s.next, .little);
                return buf;
            },
            .passthrough => |*m| return saveBytes(gpa, m),
            .regfile => |*r| return saveBytes(gpa, &r.bytes),
        }
    }

    fn saveBytes(gpa: Allocator, m: *std.AutoHashMapUnmanaged(u64, u8)) Allocator.Error![]u8 {
        const buf = try gpa.alloc(u8, m.count() * 9);
        var i: usize = 0;
        var it = m.iterator();
        while (it.next()) |kv| : (i += 9) {
            std.mem.writeInt(u64, buf[i..][0..8], kv.key_ptr.*, .little);
            buf[i + 8] = kv.value_ptr.*;
        }
        return buf;
    }

    pub fn restore(self: *NativeMmio, bytes: []const u8) void {
        switch (self.mode) {
            .constant => {},
            .set => |*s| if (bytes.len >= 8) {
                s.next = std.mem.readInt(u64, bytes[0..8], .little) % s.values.len;
            },
            .passthrough => |*m| self.restoreBytes(m, bytes),
            .regfile => |*r| self.restoreBytes(&r.bytes, bytes),
        }
    }

    fn restoreBytes(self: *NativeMmio, m: *std.AutoHashMapUnmanaged(u64, u8), bytes: []const u8) void {
        m.clearRetainingCapacity();
        var i: usize = 0;
        while (i + 9 <= bytes.len) : (i += 9) {
            const off = std.mem.readInt(u64, bytes[i..][0..8], .little);
            m.put(self.gpa, off, bytes[i + 8]) catch {};
        }
    }
};

fn numberOf(v: ?std.json.Value) ?u64 {
    const val = v orelse return null;
    return switch (val) {
        .integer => |n| std.math.cast(u64, n),
        .string => |s| std.fmt.parseInt(u64, s, 0) catch null,
        else => null,
    };
}

// ---------------------------------------------------------------------------

const testing = std.testing;

fn testCreate(model: []const u8, args_json: []const u8) Error!*NativeMmio {
    return NativeMmio.create(testing.allocator, model, args_json, 0x100);
}

test "constant, set and passthrough models behave" {
    var c = try testCreate("constant", "{\"value\": \"0xabcd\"}");
    defer c.destroy();
    const cd = c.device();
    try testing.expectEqual(0xabcd, cd.read(cd.ctx, 0, 4));
    cd.write(cd.ctx, 0, 4, 1); // ignored
    try testing.expectEqual(0xabcd, cd.read(cd.ctx, 4, 4));

    var s = try testCreate("set", "{\"values\": [\"0x1\", \"0x2\", \"0x3\"]}");
    defer s.destroy();
    const sd = s.device();
    try testing.expectEqual(1, sd.read(sd.ctx, 0, 4));
    try testing.expectEqual(2, sd.read(sd.ctx, 0, 4));
    try testing.expectEqual(3, sd.read(sd.ctx, 0, 4));
    try testing.expectEqual(1, sd.read(sd.ctx, 0, 4)); // wraps

    var p = try testCreate("passthrough", "{}");
    defer p.destroy();
    const pd = p.device();
    try testing.expectEqual(0, pd.read(pd.ctx, 8, 4));
    pd.write(pd.ctx, 8, 4, 0x1234);
    try testing.expectEqual(0x1234, pd.read(pd.ctx, 8, 4));
    try testing.expectEqual(0, pd.read(pd.ctx, 12, 4));

    try testing.expectError(Error.UnknownModel, testCreate("bogus", "{}"));
    try testing.expectError(Error.BadArgs, testCreate("constant", "{}"));
}

test "regfile seeds reset values and honours read-only registers" {
    var r = try testCreate("regfile",
        \\{ "reset": { "0x0": "0x400", "0x8": "0xdeadbeef" }, "readonly": ["0x0"] }
    );
    defer r.destroy();
    const d = r.device();
    // Reset values are readable before any write.
    try testing.expectEqual(0x400, d.read(d.ctx, 0, 4));
    try testing.expectEqual(0xdeadbeef, d.read(d.ctx, 8, 4));
    // An unseeded register reads zero.
    try testing.expectEqual(0, d.read(d.ctx, 4, 4));
    // The read-only register ignores writes; a normal one takes them.
    d.write(d.ctx, 0, 4, 0x12345678);
    try testing.expectEqual(0x400, d.read(d.ctx, 0, 4));
    d.write(d.ctx, 4, 4, 0x12345678);
    try testing.expectEqual(0x12345678, d.read(d.ctx, 4, 4));
    // Byte-granular, like passthrough.
    try testing.expectEqual(0x56, d.read(d.ctx, 5, 1));

    // Mutable bytes round-trip through save/restore; read-only + reset are
    // config, not saved, so they persist by construction.
    const blob = try r.save(testing.allocator);
    defer testing.allocator.free(blob);
    d.write(d.ctx, 4, 4, 0);
    r.restore(blob);
    try testing.expectEqual(0x12345678, d.read(d.ctx, 4, 4));

    // Bad args are rejected, not panics.
    try testing.expectError(Error.BadArgs, testCreate("regfile",
        \\{ "reset": [1, 2] }
    ));
    // Regression (proofreader round 6): an offset outside the region -- here
    // one that would overflow `off + i` -- is refused, not a panic.
    try testing.expectError(Error.BadArgs, testCreate("regfile",
        \\{ "reset": { "0xffffffffffffffff": 1 } }
    ));
    try testing.expectError(Error.BadArgs, testCreate("regfile",
        \\{ "readonly": ["0xfe"] }
    ));
}

test "native model state round-trips through save/restore" {
    // A `set` cursor and passthrough bytes must survive a snapshot, or a
    // fuzzer's restore is nondeterministic.
    var s = try testCreate("set",
        \\{"values": ["1", "2", "3"]}
    );
    defer s.destroy();
    const sd = s.device();
    _ = sd.read(sd.ctx, 0, 4); // cursor now at 1
    const blob = try s.save(testing.allocator);
    defer testing.allocator.free(blob);
    _ = sd.read(sd.ctx, 0, 4); // advance to 2
    s.restore(blob);
    try testing.expectEqual(2, sd.read(sd.ctx, 0, 4)); // back where saved

    var p = try testCreate("passthrough", "{}");
    defer p.destroy();
    const pd = p.device();
    pd.write(pd.ctx, 0, 4, 0x11223344);
    try testing.expectEqual(0x33, pd.read(pd.ctx, 1, 1)); // byte-granular (LE)
    const pblob = try p.save(testing.allocator);
    defer testing.allocator.free(pblob);
    pd.write(pd.ctx, 0, 4, 0);
    p.restore(pblob);
    try testing.expectEqual(0x11223344, pd.read(pd.ctx, 0, 4));
}
