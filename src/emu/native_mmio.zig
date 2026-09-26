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
//!
//! Passthrough behaves like RAM but as MMIO, so `--mmio-stats` and access
//! hooks still see every access.

const std = @import("std");
const Allocator = std.mem.Allocator;

const space_mod = @import("space.zig");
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
        passthrough: std.AutoHashMapUnmanaged(u64, u64),
    },

    pub fn create(gpa: Allocator, model: []const u8, args_json: []const u8) Error!*NativeMmio {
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
        } else return Error.UnknownModel;

        return self;
    }

    pub fn destroy(self: *NativeMmio) void {
        switch (self.mode) {
            .set => |s| self.gpa.free(s.values),
            .passthrough => |*m| m.deinit(self.gpa),
            .constant => {},
        }
        self.gpa.destroy(self);
    }

    pub fn device(self: *NativeMmio) Device {
        return .{ .ctx = self, .read = read, .write = write };
    }

    fn read(ctx: *anyopaque, offset: u64, size: u8) u64 {
        _ = size;
        const self: *NativeMmio = @ptrCast(@alignCast(ctx));
        switch (self.mode) {
            .constant => |v| return v,
            .set => |*s| {
                const v = s.values[s.next];
                s.next = (s.next + 1) % s.values.len;
                return v;
            },
            .passthrough => |*m| return m.get(offset) orelse 0,
        }
    }

    fn write(ctx: *anyopaque, offset: u64, size: u8, value: u64) void {
        _ = size;
        const self: *NativeMmio = @ptrCast(@alignCast(ctx));
        switch (self.mode) {
            .passthrough => |*m| m.put(self.gpa, offset, value) catch {},
            else => {}, // constant and set ignore writes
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

test "constant, set and passthrough models behave" {
    var c = try NativeMmio.create(testing.allocator, "constant", "{\"value\": \"0xabcd\"}");
    defer c.destroy();
    const cd = c.device();
    try testing.expectEqual(0xabcd, cd.read(cd.ctx, 0, 4));
    cd.write(cd.ctx, 0, 4, 1); // ignored
    try testing.expectEqual(0xabcd, cd.read(cd.ctx, 4, 4));

    var s = try NativeMmio.create(testing.allocator, "set", "{\"values\": [\"0x1\", \"0x2\", \"0x3\"]}");
    defer s.destroy();
    const sd = s.device();
    try testing.expectEqual(1, sd.read(sd.ctx, 0, 4));
    try testing.expectEqual(2, sd.read(sd.ctx, 0, 4));
    try testing.expectEqual(3, sd.read(sd.ctx, 0, 4));
    try testing.expectEqual(1, sd.read(sd.ctx, 0, 4)); // wraps

    var p = try NativeMmio.create(testing.allocator, "passthrough", "{}");
    defer p.destroy();
    const pd = p.device();
    try testing.expectEqual(0, pd.read(pd.ctx, 8, 4));
    pd.write(pd.ctx, 8, 4, 0x1234);
    try testing.expectEqual(0x1234, pd.read(pd.ctx, 8, 4));
    try testing.expectEqual(0, pd.read(pd.ctx, 12, 4));

    try testing.expectError(Error.UnknownModel, NativeMmio.create(testing.allocator, "bogus", "{}"));
    try testing.expectError(Error.BadArgs, NativeMmio.create(testing.allocator, "constant", "{}"));
}
