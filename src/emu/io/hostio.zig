//! Host files a peripheral model may read and write (PLAN.md M28 IO-2).
//!
//! A machine file's peripheral entry names them:
//!
//!     "files": { "image": "flash.bin",
//!                "fb": { "path": "fb.png", "write": true },
//!                "eeprom": { "path": "ee.bin", "write": true, "size": "4K", "fill": "0xff" } }
//!
//! Paths are relative to the machine file. Each is read whole into a buffer
//! when the machine is built (`size` pads it -- or creates a missing file --
//! with `fill`); the model reaches it by its name only (`dev:file_read`,
//! `dev:file_write`, ...), so a script still cannot name a path of its own:
//! the plugin sandbox is unchanged. A writable file that changed is written
//! back when the machine is torn down (or on `dev:file_flush`). Writable
//! files are part of the device's snapshot (`saveInto`/`restoreFrom`), so a
//! fuzzer's restore puts an EEPROM's bytes back too.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Spec = struct {
    /// The model's name for the file.
    name: []const u8,
    /// As written in the machine file (relative to it, or absolute).
    path: []const u8,
    write: bool = false,
    /// Pad (or create) the file to this many bytes.
    size: ?u64 = null,
    fill: u8 = 0xff,
};

pub const File = struct {
    name: []const u8,
    /// Resolved against the machine file's directory.
    path: []const u8,
    data: std.ArrayList(u8) = .empty,
    write: bool,
    /// Changed since it was read or last flushed.
    dirty: bool = false,
};

/// The largest file a model may be given: a model's flash image, not a disk.
pub const MAX_FILE: usize = 256 << 20;

pub const Error = error{ FileNotFound, FileTooLarge, ReadFailed, NotWritable, OutOfRange } || Allocator.Error;

pub const Files = struct {
    gpa: Allocator,
    io: ?std.Io,
    items: []File,
    /// Why `open` failed, for the diagnostic.
    why: []const u8 = "",

    /// Read every file `specs` names. A missing file is an error unless it
    /// has a `size` (then it starts as `size` bytes of `fill`).
    pub fn open(gpa: Allocator, io: ?std.Io, machine_dir: []const u8, specs: []const Spec, failed: *[]const u8) Error!*Files {
        const self = try gpa.create(Files);
        errdefer gpa.destroy(self);
        const items = try gpa.alloc(File, specs.len);
        var made: usize = 0;
        errdefer {
            for (items[0..made]) |*f| freeFile(gpa, f);
            gpa.free(items);
        }
        for (specs) |s| {
            failed.* = s.name;
            const path = if (std.fs.path.isAbsolute(s.path)) try gpa.dupe(u8, s.path) else try std.fs.path.join(gpa, &.{ machine_dir, s.path });
            errdefer gpa.free(path);
            const name = try gpa.dupe(u8, s.name);
            errdefer gpa.free(name);
            var f: File = .{ .name = name, .path = path, .write = s.write };
            errdefer f.data.deinit(gpa);
            const got: ?[]u8 = if (io) |i| std.Io.Dir.cwd().readFileAlloc(i, path, gpa, .limited(MAX_FILE)) catch |e| switch (e) {
                error.FileNotFound => null,
                error.StreamTooLong => return Error.FileTooLarge,
                error.OutOfMemory => return error.OutOfMemory,
                else => return Error.ReadFailed,
            } else null;
            if (got) |bytes| {
                f.data = .fromOwnedSlice(bytes);
            } else if (s.size == null) return Error.FileNotFound;
            if (s.size) |want| {
                if (want > MAX_FILE) return Error.FileTooLarge;
                if (f.data.items.len < want) {
                    const old = f.data.items.len;
                    try f.data.resize(gpa, @intCast(want));
                    @memset(f.data.items[old..], s.fill);
                    // A file made or padded here is written back (if
                    // writable) even when the model never stores to it.
                    f.dirty = s.write;
                }
            }
            items[made] = f;
            made += 1;
        }
        self.* = .{ .gpa = gpa, .io = io, .items = items };
        return self;
    }

    fn freeFile(gpa: Allocator, f: *File) void {
        f.data.deinit(gpa);
        gpa.free(f.path);
        gpa.free(f.name);
    }

    /// Write back what changed, then free everything.
    pub fn destroy(self: *Files) void {
        self.flush() catch {};
        for (self.items) |*f| freeFile(self.gpa, f);
        self.gpa.free(self.items);
        self.gpa.destroy(self);
    }

    pub fn find(self: *Files, name: []const u8) ?*File {
        for (self.items) |*f| if (std.mem.eql(u8, f.name, name)) return f;
        return null;
    }

    /// Write every changed writable file back to the host.
    pub fn flush(self: *Files) !void {
        const io = self.io orelse return;
        for (self.items) |*f| {
            if (!f.write or !f.dirty) continue;
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f.path, .data = f.data.items });
            f.dirty = false;
        }
    }

    /// Write one file back if it changed.
    pub fn flushOne(self: *Files, f: *File) !void {
        const io = self.io orelse return;
        if (!f.write or !f.dirty) return;
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = f.path, .data = f.data.items });
        f.dirty = false;
    }

    /// `len` bytes at `off` (clipped to the file's end).
    pub fn read(f: *const File, off: u64, len: u64) []const u8 {
        const n = f.data.items.len;
        if (off >= n) return &.{};
        const end = @min(n, off +| len);
        return f.data.items[@intCast(off)..@intCast(end)];
    }

    /// Store `bytes` at `off`, growing the file (with zeros) if it ends
    /// before. Refused for a read-only file.
    pub fn write(gpa: Allocator, f: *File, off: u64, bytes: []const u8) Error!void {
        if (!f.write) return Error.NotWritable;
        const end = off +| bytes.len;
        if (end > MAX_FILE) return Error.OutOfRange;
        if (end > f.data.items.len) {
            const old = f.data.items.len;
            try f.data.resize(gpa, @intCast(end));
            @memset(f.data.items[old..], 0);
        }
        @memcpy(f.data.items[@intCast(off)..@intCast(end)], bytes);
        f.dirty = true;
    }

    /// Replace the whole contents.
    pub fn set(gpa: Allocator, f: *File, bytes: []const u8) Error!void {
        if (!f.write) return Error.NotWritable;
        if (bytes.len > MAX_FILE) return Error.OutOfRange;
        f.data.clearRetainingCapacity();
        try f.data.appendSlice(gpa, bytes);
        f.dirty = true;
    }

    /// Does any file belong in a snapshot?
    pub fn hasState(self: *const Files) bool {
        for (self.items) |f| if (f.write) return true;
        return false;
    }

    /// Append the writable files' contents: for each, u32 length then bytes.
    pub fn saveInto(self: *const Files, gpa: Allocator, out: *std.ArrayList(u8)) Allocator.Error!void {
        for (self.items) |f| {
            if (!f.write) continue;
            var len: [4]u8 = undefined;
            std.mem.writeInt(u32, &len, @intCast(f.data.items.len), .little);
            try out.appendSlice(gpa, &len);
            try out.appendSlice(gpa, f.data.items);
        }
    }

    /// Put back what `saveInto` wrote; the bytes consumed, or null if the
    /// blob does not hold this set of files.
    pub fn restoreFrom(self: *Files, blob: []const u8) ?usize {
        var at: usize = 0;
        for (self.items) |*f| {
            if (!f.write) continue;
            if (blob.len < at + 4) return null;
            const n = std.mem.readInt(u32, blob[at..][0..4], .little);
            at += 4;
            if (blob.len < at + n) return null;
            f.data.clearRetainingCapacity();
            f.data.appendSlice(self.gpa, blob[at .. at + n]) catch return null;
            f.dirty = true;
            at += n;
        }
        return at;
    }
};

/// Parse a peripheral's `"files"` object.
pub fn parseSpecs(a: Allocator, v: std.json.Value, why: *[]const u8) error{ BadValue, OutOfMemory }![]Spec {
    const obj = switch (v) {
        .object => |o| o,
        else => {
            why.* = "files (an object: name -> path or {path, write, size, fill})";
            return error.BadValue;
        },
    };
    const out = try a.alloc(Spec, obj.count());
    var it = obj.iterator();
    var i: usize = 0;
    while (it.next()) |e| : (i += 1) {
        why.* = e.key_ptr.*;
        var s: Spec = .{ .name = e.key_ptr.*, .path = "" };
        switch (e.value_ptr.*) {
            .string => |p| s.path = p,
            .object => |o| {
                s.path = switch (o.get("path") orelse return error.BadValue) {
                    .string => |p| p,
                    else => return error.BadValue,
                };
                if (o.get("write")) |w| s.write = switch (w) {
                    .bool => |b| b,
                    else => return error.BadValue,
                };
                if (o.get("size")) |z| s.size = numberOf(z) orelse return error.BadValue;
                if (o.get("fill")) |z| s.fill = std.math.cast(u8, numberOf(z) orelse return error.BadValue) orelse return error.BadValue;
                var keys = o.iterator();
                while (keys.next()) |k| {
                    const ok = for ([_][]const u8{ "path", "write", "size", "fill", "comment" }) |known| {
                        if (std.mem.eql(u8, k.key_ptr.*, known)) break true;
                    } else false;
                    if (!ok) return error.BadValue;
                }
            },
            else => return error.BadValue,
        }
        if (s.path.len == 0) return error.BadValue;
        out[i] = s;
    }
    return out;
}

/// A machine-file number: an integer, or a string in decimal, 0x hex, with
/// an optional K/M/G suffix.
pub fn numberOf(v: std.json.Value) ?u64 {
    return switch (v) {
        .integer => |n| std.math.cast(u64, n),
        .string => |s| parseNumber(s),
        else => null,
    };
}

pub fn parseNumber(s0: []const u8) ?u64 {
    if (s0.len == 0) return null;
    var s = s0;
    var mul: u64 = 1;
    switch (s[s.len - 1]) {
        'K', 'k' => mul = 1 << 10,
        'M', 'm' => mul = 1 << 20,
        'G', 'g' => mul = 1 << 30,
        else => {},
    }
    if (mul != 1) s = s[0 .. s.len - 1];
    const n = if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X"))
        std.fmt.parseInt(u64, s[2..], 16) catch return null
    else
        std.fmt.parseInt(u64, s, 10) catch return null;
    return std.math.mul(u64, n, mul) catch null;
}

test "files: open pads a missing file, writes back only what changed" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "ro.bin", .data = "abcd" });
    var dirbuf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &dirbuf);
    const dir = dirbuf[0..n];
    var failed: []const u8 = "";
    const specs = [_]Spec{
        .{ .name = "ro", .path = "ro.bin" },
        .{ .name = "ee", .path = "ee.bin", .write = true, .size = 8, .fill = 0xff },
    };
    {
        const fs = try Files.open(gpa, io, dir, &specs, &failed);
        defer fs.destroy();
        const ro = fs.find("ro").?;
        try std.testing.expectEqualStrings("bc", Files.read(ro, 1, 2));
        try std.testing.expectEqualStrings("", Files.read(ro, 9, 2));
        try std.testing.expectError(Error.NotWritable, Files.write(gpa, ro, 0, "x"));
        const ee = fs.find("ee").?;
        try std.testing.expectEqual(@as(usize, 8), ee.data.items.len);
        try Files.write(gpa, ee, 2, "hi");
        // A snapshot round trip.
        var blob: std.ArrayList(u8) = .empty;
        defer blob.deinit(gpa);
        try fs.saveInto(gpa, &blob);
        try Files.write(gpa, ee, 0, "zz");
        try std.testing.expectEqual(blob.items.len, fs.restoreFrom(blob.items).?);
        try std.testing.expectEqualSlices(u8, "\xff\xffhi\xff\xff\xff\xff", ee.data.items);
    }
    const back = try tmp.dir.readFileAlloc(io, "ee.bin", gpa, .limited(64));
    defer gpa.free(back);
    try std.testing.expectEqualSlices(u8, "\xff\xffhi\xff\xff\xff\xff", back);
    try std.testing.expectError(Error.FileNotFound, Files.open(gpa, io, dir, &.{.{ .name = "x", .path = "nope.bin" }}, &failed));
}

test "files: parse the machine file's object" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try std.json.parseFromSliceLeaky(std.json.Value, a,
        \\{ "img": "a.bin", "ee": { "path": "e.bin", "write": true, "size": "4K", "fill": "0x00" } }
    , .{});
    var why: []const u8 = "";
    const s = try parseSpecs(a, v, &why);
    try std.testing.expectEqual(@as(usize, 2), s.len);
    try std.testing.expectEqualStrings("a.bin", s[0].path);
    try std.testing.expect(s[1].write and s[1].size.? == 4096 and s[1].fill == 0);
    const bad = try std.json.parseFromSliceLeaky(std.json.Value, a, "{ \"x\": { \"path\": \"p\", \"mode\": 1 } }", .{});
    try std.testing.expectError(error.BadValue, parseSpecs(a, bad, &why));
}
