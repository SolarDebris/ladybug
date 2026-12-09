//! `ladybug snapshot info` and `ladybug snapshot diff`: an emulator
//! snapshot (`snapfile`) described, and two of them compared -- the
//! reverse engineer's "what did this function change?".

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const snapfile = @import("snapfile.zig");
const Snapshot = snapfile.Snapshot;

const PAGE: u64 = 4096;

fn hex(w: *Io.Writer, b: []const u8) Io.Writer.Error!void {
    for (b) |x| try w.print("{x:0>2}", .{x});
}

pub fn info(s: *const Snapshot, w: *Io.Writer) Io.Writer.Error!void {
    const p = s.prov;
    try w.print("ladybug snapshot (emulator), taken by ladybug {s}\n", .{p.ladybug});
    try w.print("machine  {s}, cpu {s}; machine file sha256 ", .{ p.arch, if (p.cpu.len > 0) p.cpu else "(default)" });
    try hex(w, p.machine[0..8]);
    try w.print("...\nimage    {s}, sha256 ", .{p.image_path});
    try hex(w, p.image[0..8]);
    try w.writeAll("...\n");
    for (p.plugins) |pl| {
        try w.print("plugin   {s}, sha256 ", .{pl.name});
        try hex(w, pl.hash[0..8]);
        try w.writeAll("...\n");
    }
    const e = s.engine;
    try w.print("retired  {d} instructions (+{d} slept), {d} reset(s)\n", .{ e.retired, e.sleep_offset, e.resets });
    try w.writeAll("\nregisters:\n");
    var col: usize = 0;
    for (s.schema) |r| {
        const v = snapfile.readLe(s.state[r.offset..][0..r.size]);
        try w.print("  {s:<9} {x:0>8}", .{ r.name, v });
        col += 1;
        if (col % 4 == 0) try w.writeByte('\n');
    }
    if (col % 4 != 0) try w.writeByte('\n');
    try w.writeAll("\nmemory (pages written since the image was loaded):\n");
    for (s.regions, 0..) |r, i| {
        var n: usize = 0;
        for (s.pages) |pg| {
            if (pg.region == i) n += 1;
        }
        const kind = switch (r.kind) {
            0 => "ram",
            1 => "rom",
            2 => "mmio",
            3 => "alias",
            else => "other",
        };
        try w.print("  {s:<16} {s:<5} {x:0>8}..{x:0>8}  {d} page(s)\n", .{ r.name, kind, r.base, @as(u65, r.base) + r.size, n });
    }
    try w.writeAll("\ndevices:\n");
    for (s.devices) |d| {
        try w.print("  {s:<16} ", .{d.name});
        if (d.blob) |b| try w.print("{d} bytes of state", .{b.len}) else try w.writeAll("no saved state (reset on restore)");
        if (d.timers.plain) |t| try w.print(", timer at {d}", .{t});
        try w.writeByte('\n');
    }
    if (s.natives.len > 0) try w.print("  ({d} built-in model(s))\n", .{s.natives.len});
    try w.flush();
}

/// A page's bytes in `s`, or null when the snapshot does not have it (the
/// page was not written since the image was loaded).
fn pageOf(s: *const Snapshot, region: u32, index: u32) ?[]const u8 {
    return s.page(region, index);
}

pub fn diff(gpa: Allocator, a: *const Snapshot, b: *const Snapshot, w: *Io.Writer) (Io.Writer.Error || Allocator.Error)!void {
    if (!std.mem.eql(u8, &a.prov.machine, &b.prov.machine) or !std.mem.eql(u8, &a.prov.image, &b.prov.image))
        try w.writeAll("note: the snapshots are of different machines or images\n");
    try w.print("retired  {d} -> {d} (+{d})\n", .{ a.engine.retired, b.engine.retired, b.engine.retired -% a.engine.retired });

    try w.writeAll("\nregisters:\n");
    var any = false;
    if (a.schema.len == b.schema.len) {
        for (a.schema, b.schema) |ra, rb| {
            if (!std.mem.eql(u8, ra.name, rb.name) or ra.size != rb.size) continue;
            const va = snapfile.readLe(a.state[ra.offset..][0..ra.size]);
            const vb = snapfile.readLe(b.state[rb.offset..][0..rb.size]);
            if (va == vb) continue;
            try w.print("  {s:<9} {x:0>8} -> {x:0>8}\n", .{ ra.name, va, vb });
            any = true;
        }
    } else try w.writeAll("  (the CPU layouts differ)\n");
    if (!any) try w.writeAll("  (none changed)\n");

    try w.writeAll("\nmemory:\n");
    any = false;
    if (a.regions.len == b.regions.len) {
        // Every page either snapshot has.
        var keys: std.AutoArrayHashMapUnmanaged(u64, void) = .empty;
        defer keys.deinit(gpa);
        for (a.pages) |p| try keys.put(gpa, @as(u64, p.region) << 32 | p.index, {});
        for (b.pages) |p| try keys.put(gpa, @as(u64, p.region) << 32 | p.index, {});
        const Ctx = struct {
            k: []const u64,
            pub fn lessThan(c: @This(), x: usize, y: usize) bool {
                return c.k[x] < c.k[y];
            }
        };
        keys.sort(Ctx{ .k = keys.keys() });
        for (keys.keys()) |k| {
            const region: u32 = @intCast(k >> 32);
            const index: u32 = @truncate(k);
            const r = a.regions[region];
            // u65: a region may end at 2^64 (M32 BUG-3).
            const base = @as(u65, r.base) + @as(u64, index) * PAGE;
            const pa = pageOf(a, region, index);
            const pb = pageOf(b, region, index);
            if (pa == null or pb == null) {
                try w.print("  {s} page {x:0>8}: written only after {s} (as loaded there)\n", .{ r.name, base, if (pa == null) "the first" else "the second" });
                any = true;
                continue;
            }
            const x = pa.?;
            const y = pb.?;
            var i: usize = 0;
            const n = @min(x.len, y.len);
            while (i < n) {
                if (x[i] == y[i]) {
                    i += 1;
                    continue;
                }
                // A run of changes, bridging gaps of fewer than 4 equal bytes.
                var j = i + 1;
                var last = i;
                while (j < n and j - last <= 4) : (j += 1) {
                    if (x[j] != y[j]) last = j;
                }
                const end = last + 1;
                try w.print("  {s} {x:0>8}..{x:0>8} ({d} bytes)\n", .{ r.name, base + i, base + end, end - i });
                var k2 = i;
                while (k2 < end) : (k2 += 16) {
                    const hi = @min(k2 + 16, end);
                    try w.writeAll("      -");
                    try hex(w, x[k2..hi]);
                    try w.writeAll("\n      +");
                    try hex(w, y[k2..hi]);
                    try w.writeByte('\n');
                }
                any = true;
                i = end;
            }
        }
    } else try w.writeAll("  (the memory maps differ)\n");
    if (!any) try w.writeAll("  (no bytes changed)\n");

    try w.writeAll("\ndevices:\n");
    any = false;
    if (a.devices.len == b.devices.len) {
        for (a.devices, b.devices) |da, db| {
            const same_blob = if (da.blob) |x| (if (db.blob) |y| std.mem.eql(u8, x, y) else false) else db.blob == null;
            const same_timers = std.mem.eql(u8, std.mem.asBytes(&da.timers), std.mem.asBytes(&db.timers));
            if (same_blob and same_timers) continue;
            try w.print("  {s}: {s}{s}\n", .{ da.name, if (same_blob) "" else "state changed", if (same_timers) "" else if (same_blob) "timers changed" else ", timers changed" });
            any = true;
        }
        for (a.natives, b.natives, 0..) |x, y, i| {
            if (!std.mem.eql(u8, x, y)) {
                try w.print("  built-in model #{d}: state changed\n", .{i});
                any = true;
            }
        }
    } else try w.writeAll("  (the peripherals differ)\n");
    if (!any) try w.writeAll("  (none changed)\n");
    try w.flush();
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test "a region whose base plus size reaches 2^64 is described, not a panic (M32 BUG-3)" {
    const a = testing.allocator;
    var s = Snapshot.init(a);
    defer s.deinit();
    const sa = s.allocator();
    const St = extern struct { r: [1]u32 = .{7} };
    const st = St{};
    s.prov = .{ .ladybug = "x", .arch = "arm-m", .cpu = "c", .image_path = "fw", .plugins = &.{} };
    s.schema = comptime @import("trace.zig").schemaOf(St);
    s.state = std.mem.asBytes(&st);
    s.regions = &.{.{ .name = "top", .base = 0xffff_ffff_ffff_e000, .size = 0x2000, .kind = 0 }};
    const pg = try sa.alloc(u8, 4096);
    @memset(pg, 1);
    s.pages = try sa.dupe(snapfile.Page, &.{.{ .region = 0, .index = 1, .data = pg }});
    var t = Snapshot.init(a);
    defer t.deinit();
    t.prov = s.prov;
    t.schema = s.schema;
    t.state = s.state;
    t.regions = s.regions;
    const pg2 = try t.allocator().dupe(u8, pg);
    pg2[4095] = 2;
    t.pages = try t.allocator().dupe(snapfile.Page, &.{.{ .region = 0, .index = 1, .data = pg2 }});
    var out: Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try info(&s, &out.writer);
    try testing.expect(std.mem.indexOf(u8, out.written(), "ffffffffffffe000..10000000000000000") != null);
    out.clearRetainingCapacity();
    try diff(a, &s, &t, &out.writer);
    try testing.expect(std.mem.indexOf(u8, out.written(), "top ffffffffffffffff..10000000000000000 (1 bytes)") != null);
}
