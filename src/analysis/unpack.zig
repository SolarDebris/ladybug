//! `ladybug unpack FILE -o DIR [--json]`: what an update file or a flash
//! image holds -- vendor headers, partitions, archives, filesystems,
//! compressed streams -- written into DIR, recursing into what it wrote
//! (PLAN.md M33 FT-1). The parsers are in unpack/, each a pure function
//! of the bytes; this file finds them, writes what they return and keeps
//! every name inside DIR.
//!
//! Finding: at offset 0 of a blob every format is tried; in a blob that is
//! none of them, or a container's part, the formats with a strong magic
//! are searched for at every offset (binwalk's way) and taken only where
//! their header parses, the search going on past what was found. A file
//! from an archive or filesystem is recursed into only when a format
//! starts at its offset 0.
//!
//! Writing: names are split into components; `..`, a NUL or a component
//! over 255 bytes refuses the entry, empty and `.` components are dropped.
//! Directories are made a component at a time and opened without
//! following links; files are created exclusively. Links, device nodes,
//! fifos and sockets are listed, never made.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const agent_json = @import("../frontend/agent_json.zig");
const types = @import("unpack/types.zig");
const decomp = @import("unpack/decomp.zig");
const container = @import("unpack/container.zig");
const uf2 = @import("unpack/uf2.zig");
const cpio = @import("unpack/cpio.zig");
const esp = @import("unpack/esp.zig");
const mcuboot = @import("unpack/mcuboot.zig");
const zip = @import("unpack/zip.zig");
const squashfs = @import("unpack/squashfs.zig");
const jffs2 = @import("unpack/jffs2.zig");
const ubi = @import("unpack/ubi.zig");
const loader = @import("../core/loader.zig");

pub const Error = types.Error;

pub const Format = enum {
    trx,
    tplink,
    seama,
    bcmtag,
    uf2,
    cpio,
    esp_image,
    esp_partitions,
    mcuboot,
    zip,
    squashfs,
    jffs2,
    ubi,
    gzip,
    xz,
    zstd,
    lzma,

    pub fn name(f: Format) []const u8 {
        return switch (f) {
            .esp_image => "esp-image",
            .esp_partitions => "esp-partitions",
            else => @tagName(f),
        };
    }
};

const ParseFn = *const fn (*types.Ctx, []const u8, u64) Error!types.Found;

const Spec = struct {
    format: Format,
    /// "" for a format tried only at a blob's offset 0 (a weak magic).
    magic: []const u8 = "",
    /// Where the magic is, from the format's start.
    magic_at: u64 = 0,
    alignment: u64 = 1,
    parse: ParseFn,
};

const specs = [_]Spec{
    .{ .format = .trx, .magic = container.trx_magic, .parse = container.trx },
    .{ .format = .seama, .magic = container.seama_magic, .parse = container.seama },
    .{ .format = .bcmtag, .magic = container.bcm_sig, .magic_at = 4, .parse = container.bcmtag },
    .{ .format = .uf2, .magic = uf2.magic0, .alignment = 512, .parse = uf2.parse },
    .{ .format = .cpio, .magic = "07070", .parse = cpio.parse },
    .{ .format = .mcuboot, .magic = mcuboot.magic, .alignment = 4, .parse = mcuboot.parse },
    .{ .format = .zip, .magic = zip.magic, .parse = zip.parse },
    .{ .format = .squashfs, .magic = squashfs.magic, .parse = squashfs.parse },
    .{ .format = .jffs2, .magic = jffs2.magic_le, .alignment = 4, .parse = jffs2.parse },
    .{ .format = .jffs2, .magic = jffs2.magic_be, .alignment = 4, .parse = jffs2.parse },
    .{ .format = .ubi, .magic = ubi.magic, .alignment = 2048, .parse = ubi.parse },
    .{ .format = .esp_partitions, .magic = esp.table_magic, .alignment = 0x1000, .parse = esp.partitions },
    .{ .format = .gzip, .magic = "\x1f\x8b\x08", .parse = gzip },
    .{ .format = .xz, .magic = "\xfd7zXZ\x00", .parse = xz },
    .{ .format = .zstd, .magic = "\x28\xb5\x2f\xfd", .parse = zstd },
    .{ .format = .tplink, .parse = container.tplink },
    .{ .format = .esp_image, .parse = esp.image },
    .{ .format = .lzma, .parse = lzma },
};

// -- compressed streams --------------------------------------------------------

fn compressed(ctx: *types.Ctx, blob: []const u8, at: u64, m: decomp.Method) Error!types.Found {
    const data = blob[@intCast(at)..];
    var used: usize = 0;
    const max: usize = @intCast(@min(ctx.budget.left, 1 << 30));
    const out = decomp.stream(ctx.arena, m, data, max, &used) catch |e| return switch (e) {
        error.OutOfMemory, error.TooLarge => e,
        else => Error.NotThis,
    };
    try ctx.budget.take(out.len);
    var b = types.Builder{ .ctx = ctx };
    try b.fact("decompressed", .{ .int = out.len });
    try b.add(.{ .path = "data", .data = out, .part = true });
    return b.done(used);
}

fn gzip(ctx: *types.Ctx, blob: []const u8, at: u64) Error!types.Found {
    return compressed(ctx, blob, at, .gzip);
}
fn xz(ctx: *types.Ctx, blob: []const u8, at: u64) Error!types.Found {
    return compressed(ctx, blob, at, .xz);
}
fn zstd(ctx: *types.Ctx, blob: []const u8, at: u64) Error!types.Found {
    return compressed(ctx, blob, at, .zstd);
}
/// The .lzma format has no magic: its properties byte, a dictionary size
/// of 2^n or 2^n + 2^(n-1), a size that is unknown or plausible.
fn lzma(ctx: *types.Ctx, blob: []const u8, at: u64) Error!types.Found {
    if (blob.len < at + 13) return Error.NotThis;
    const h = blob[@intCast(at)..][0..13];
    if (h[0] >= 225) return Error.NotThis;
    const dict = std.mem.readInt(u32, h[1..5], .little);
    const size = std.mem.readInt(u64, h[5..13], .little);
    if (dict < 4096 or dict > 1 << 30) return Error.NotThis;
    const tz: u5 = @intCast(@ctz(dict));
    if (dict != @as(u64, 1) << tz and dict != @as(u64, 3) << tz) return Error.NotThis;
    if (size != std.math.maxInt(u64) and size > 1 << 32) return Error.NotThis;
    return compressed(ctx, blob, at, .lzma);
}

// -- the walk --------------------------------------------------------------------

pub const FileRec = struct {
    path: []const u8,
    kind: types.Kind,
    size: u64,
    sha256: ?[32]u8 = null,
    offset: ?u64 = null,
    mode: ?u32 = null,
    target: []const u8 = "",
    major: u32 = 0,
    minor: u32 = 0,
    /// Where it was written, relative to DIR.
    out: ?[]const u8 = null,
    refused: ?[]const u8 = null,
    bad: ?[]const u8 = null,
    part: bool = false,
    found: []const Node = &.{},
};

pub const Node = struct {
    format: Format,
    offset: u64,
    size: u64,
    sha256: [32]u8,
    dir: []const u8,
    facts: []const types.Fact,
    files: []const FileRec,
};

pub const Options = struct {
    max_depth: u8 = 8,
    max_bytes: u64 = 1 << 30,
};

pub const Walk = struct {
    gpa: Allocator,
    /// Records: live until the run ends.
    rec: Allocator,
    io: ?Io = null,
    /// DIR, or null to walk without writing (the unit tests).
    root: ?Io.Dir = null,
    opts: Options,
    budget: types.Budget,
    written: u64 = 0,
    /// Something was not written for --max-bytes.
    truncated: bool = false,
    first_error: ?struct { format: Format, offset: u64, err: anyerror } = null,

    pub fn init(gpa: Allocator, rec: Allocator, opts: Options) Walk {
        return .{ .gpa = gpa, .rec = rec, .opts = opts, .budget = .{ .left = opts.max_bytes } };
    }

    /// Everything found in `blob`; `whole` searches past offset 0.
    pub fn walk(w: *Walk, blob: []const u8, dir: []const u8, depth: u8, whole: bool) Allocator.Error![]const Node {
        var nodes: std.ArrayList(Node) = .empty;
        var pos: u64 = 0;
        while (pos < blob.len) {
            const hit = w.tryAt(blob, pos, pos == 0);
            if (hit) |h| {
                var arena = h.arena;
                defer arena.deinit();
                const node = try w.emit(blob, pos, h.spec.format, h.found, dir, depth);
                try nodes.append(w.rec, node);
                pos += @max(h.found.size, 1);
                continue;
            }
            if (!whole) break;
            pos = w.nextCandidate(blob, pos + 1) orelse break;
        }
        return nodes.items;
    }

    const Hit = struct { spec: Spec, found: types.Found, arena: std.heap.ArenaAllocator };

    fn tryAt(w: *Walk, blob: []const u8, pos: u64, at0: bool) ?Hit {
        for (specs) |s| {
            if (s.magic.len == 0) {
                if (!at0) continue;
            } else {
                if (pos % s.alignment != 0) continue;
                const m = pos + s.magic_at;
                if (m + s.magic.len > blob.len or !std.mem.eql(u8, blob[@intCast(m)..][0..s.magic.len], s.magic)) continue;
            }
            var arena = std.heap.ArenaAllocator.init(w.gpa);
            var ctx = types.Ctx{ .arena = arena.allocator(), .budget = &w.budget };
            if (s.parse(&ctx, blob, pos)) |f| {
                if (f.size == 0 or f.size > blob.len - pos) {
                    arena.deinit();
                    continue;
                }
                return .{ .spec = s, .found = f, .arena = arena };
            } else |e| {
                arena.deinit();
                if (e != Error.NotThis and w.first_error == null) w.first_error = .{ .format = s.format, .offset = pos, .err = e };
            }
        }
        return null;
    }

    /// The next offset from `from` where a strong magic is.
    fn nextCandidate(w: *Walk, blob: []const u8, from: u64) ?u64 {
        _ = w;
        var first = [_]bool{false} ** 256;
        inline for (specs) |s| if (s.magic.len > 0 and s.magic_at == 0) {
            first[s.magic[0]] = true;
        };
        var i: usize = @intCast(from);
        while (i < blob.len) : (i += 1) {
            if (first[blob[i]]) return i;
            // A magic not at the format's start (the BCM tag's).
            inline for (specs) |s| if (s.magic_at > 0) {
                if (i + s.magic_at < blob.len and blob[i + s.magic_at] == s.magic[0]) return i;
            };
        }
        return null;
    }

    fn emit(w: *Walk, blob: []const u8, pos: u64, format: Format, f: types.Found, parent: []const u8, depth: u8) Allocator.Error!Node {
        const span = blob[@intCast(pos)..][0..@intCast(f.size)];
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(span, &digest, .{});
        const dir = if (parent.len == 0)
            try std.fmt.allocPrint(w.rec, "0x{x:0>8}-{s}", .{ pos, format.name() })
        else
            try std.fmt.allocPrint(w.rec, "{s}/0x{x:0>8}-{s}", .{ parent, pos, format.name() });
        // The facts outlive the parse's arena.
        const facts = try w.rec.alloc(types.Fact, f.facts.len);
        for (f.facts, facts) |src, *dst| dst.* = .{ .key = try w.rec.dupe(u8, src.key), .value = switch (src.value) {
            .str => |s| .{ .str = try w.rec.dupe(u8, s) },
            else => src.value,
        } };
        const files = try w.rec.alloc(FileRec, f.entries.len);
        for (f.entries, files) |e, *r| r.* = try w.write(e, dir, depth);
        return .{ .format = format, .offset = pos, .size = f.size, .sha256 = digest, .dir = dir, .facts = facts, .files = files };
    }

    fn write(w: *Walk, e: types.Entry, dir: []const u8, depth: u8) Allocator.Error!FileRec {
        var r = FileRec{
            .path = try w.rec.dupe(u8, e.path),
            .kind = e.kind,
            .size = e.data.len,
            .offset = e.offset,
            .mode = e.mode,
            .target = try w.rec.dupe(u8, e.target),
            .major = e.major,
            .minor = e.minor,
            .bad = if (e.bad) |b| try w.rec.dupe(u8, b) else null,
            .part = e.part,
        };
        if (e.kind == .file and e.bad == null) {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(e.data, &d, .{});
            r.sha256 = d;
        }
        const rel = (try safePath(w.rec, e.path)) orelse {
            r.refused = "name leaves the output directory";
            return r;
        };
        if (e.kind != .file and e.kind != .dir) return r;
        if (e.bad != null) return r;
        const out = try std.fmt.allocPrint(w.rec, "{s}/{s}", .{ dir, rel });
        if (e.kind == .file) {
            if (w.written + e.data.len > w.opts.max_bytes) {
                w.truncated = true;
                r.refused = "past --max-bytes";
                return r;
            }
        }
        if (w.root) |root| {
            if (w.put(root, out, if (e.kind == .file) e.data else null)) |why| {
                r.refused = why;
                return r;
            }
        }
        if (e.kind == .file) w.written += e.data.len;
        r.out = out;
        if (e.kind != .file or depth + 1 >= w.opts.max_depth) return r;
        // What the file holds: a part is searched whole, an archive's
        // member only at its start.
        const sub = try std.fmt.allocPrint(w.rec, "{s}.unpack", .{out});
        r.found = try w.walk(e.data, sub, depth + 1, e.part);
        return r;
    }

    /// Make `rel`'s directories under `root` (opened without following
    /// links) and, with `data`, the file, exclusively. Null when done, else
    /// why not.
    fn put(w: *Walk, root: Io.Dir, rel: []const u8, data: ?[]const u8) ?[]const u8 {
        const io = w.io.?;
        var it = std.mem.splitScalar(u8, rel, '/');
        var cur = root;
        var owned = false;
        defer if (owned) cur.close(io);
        var comp = it.next().?;
        while (it.peek()) |_| {
            const next = openOrMake(io, cur, comp) orelse return "a directory on its path is not one";
            if (owned) cur.close(io);
            cur = next;
            owned = true;
            comp = it.next().?;
        }
        if (data) |bytes| {
            var file = cur.createFile(io, comp, .{ .exclusive = true }) catch |e| return switch (e) {
                error.PathAlreadyExists => "a file of that name was already written",
                else => "could not be created",
            };
            defer file.close(io);
            file.writeStreamingAll(io, bytes) catch return "could not be written";
        } else {
            const d = openOrMake(io, cur, comp) orelse return "a file of that name was already written";
            d.close(io);
        }
        return null;
    }

    fn openOrMake(io: Io, parent: Io.Dir, comp: []const u8) ?Io.Dir {
        parent.createDir(io, comp, .default_dir) catch |e| switch (e) {
            error.PathAlreadyExists => {},
            else => return null,
        };
        return parent.openDir(io, comp, .{ .follow_symlinks = false }) catch null;
    }
};

/// `name` as a path under the output directory, or null when it would
/// leave it. Empty and `.` components are dropped (a leading `/`, `./`).
pub fn safePath(a: Allocator, name: []const u8) Allocator.Error!?[]const u8 {
    if (std.mem.indexOfScalar(u8, name, 0) != null) return null;
    var out: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, name, '/');
    while (it.next()) |c| {
        if (c.len == 0 or std.mem.eql(u8, c, ".")) continue;
        if (std.mem.eql(u8, c, "..") or c.len > 255) return null;
        if (out.items.len > 0) try out.append(a, '/');
        try out.appendSlice(a, c);
    }
    if (out.items.len == 0) return null;
    if (out.items.len > 4000) return null;
    return out.items;
}

// -- the command -------------------------------------------------------------------

const usage =
    \\usage: ladybug unpack FILE -o DIR [--json] [--depth N] [--max-bytes N]
    \\
    \\  What an update file or flash image holds, written into DIR (which
    \\  must not exist, or be empty), recursing into what it wrote: TRX and
    \\  the TP-Link, D-Link SEAMA and Broadcom BCM63xx headers, UF2, CPIO,
    \\  ESP partition tables and app images, MCUboot, zip and nRF DFU
    \\  packages, SquashFS (every compressor), JFFS2, UBI volumes, gzip,
    \\  xz, lzma and zstd streams.
    \\
    \\  Names that would leave DIR are refused; links, device nodes, fifos
    \\  and sockets are listed, not made.
    \\
    \\  -o, --out DIR    where to write
    \\  --json           one ladybug.unpack/1 object (docs/json.md)
    \\  --depth N        how deep to recurse [default: 8]
    \\  --max-bytes N    the most to decompress, and to write [default: 1 GiB]
    \\
;

fn usageError(err: *Io.Writer, what: []const u8) !u8 {
    try err.print("ladybug unpack: {s}\n\n{s}", .{ what, usage });
    return 2;
}

pub fn run(gpa: Allocator, io: Io, args: []const []const u8, out: *Io.Writer, err: *Io.Writer) !u8 {
    var path: []const u8 = "";
    var out_dir: []const u8 = "";
    var json = false;
    var opts = Options{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-o") or std.mem.eql(u8, a, "--out")) {
            i += 1;
            if (i == args.len) return usageError(err, "--out needs a value");
            out_dir = args[i];
        } else if (std.mem.eql(u8, a, "--depth")) {
            i += 1;
            if (i == args.len) return usageError(err, "--depth needs a value");
            opts.max_depth = std.fmt.parseInt(u8, args[i], 0) catch return usageError(err, "bad --depth");
        } else if (std.mem.eql(u8, a, "--max-bytes")) {
            i += 1;
            if (i == args.len) return usageError(err, "--max-bytes needs a value");
            opts.max_bytes = std.fmt.parseInt(u64, args[i], 0) catch return usageError(err, "bad --max-bytes");
        } else if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            try out.writeAll(usage);
            return 0;
        } else if (a.len > 1 and a[0] == '-') {
            return usageError(err, "unknown option");
        } else {
            if (path.len > 0) return usageError(err, "more than one file given");
            path = a;
        }
    }
    if (path.len == 0) return usageError(err, "no file given");
    if (out_dir.len == 0) return usageError(err, "no output directory (-o DIR)");

    const bytes = Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(loader.MAX_IMAGE_BYTES)) catch |e| {
        try err.print("ladybug unpack: cannot read '{s}': {t}\n", .{ path, e });
        return finishError(out, json, path, 1, "unreadable");
    };
    defer gpa.free(bytes);

    var root = Io.Dir.cwd().createDirPathOpen(io, out_dir, .{ .open_options = .{ .iterate = true } }) catch |e| {
        try err.print("ladybug unpack: cannot make '{s}': {t}\n", .{ out_dir, e });
        return finishError(out, json, path, 3, "output directory");
    };
    defer root.close(io);
    {
        var it = root.iterate();
        if (it.next(io) catch null) |_| {
            try err.print("ladybug unpack: '{s}' is not empty\n", .{out_dir});
            return finishError(out, json, path, 3, "output directory not empty");
        }
    }

    var rec_arena = std.heap.ArenaAllocator.init(gpa);
    defer rec_arena.deinit();
    var w = Walk.init(gpa, rec_arena.allocator(), opts);
    w.io = io;
    w.root = root;
    const nodes = try w.walk(bytes, "", 0, true);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    const code: u8 = if (nodes.len == 0) 1 else 0;

    if (json) {
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(agent_json.schema.unpack);
        try jw.objectField("path");
        try jw.write(path);
        try jw.objectField("bytes");
        try jw.write(bytes.len);
        try jw.objectField("sha256");
        try jw.write(&std.fmt.bytesToHex(digest, .lower));
        try jw.objectField("out");
        try jw.write(out_dir);
        try jw.objectField("exit_code");
        try jw.write(code);
        try jw.objectField("truncated");
        try jw.write(w.truncated);
        try jw.objectField("found");
        try jsonNodes(&jw, nodes);
        try jw.endObject();
        try out.writeByte('\n');
    } else {
        try out.print("{s}: {d} bytes, sha256 {s}\n", .{ path, bytes.len, &std.fmt.bytesToHex(digest, .lower) });
        try textNodes(out, nodes, 0);
        if (w.truncated) try out.writeAll("(stopped writing at --max-bytes)\n");
    }
    if (nodes.len == 0) {
        try err.print("ladybug unpack: nothing found in '{s}'", .{path});
        if (w.first_error) |fe| try err.print(" ({s} at 0x{x}: {t})", .{ fe.format.name(), fe.offset, fe.err });
        try err.writeAll("\n");
    }
    return code;
}

fn finishError(out: *Io.Writer, json: bool, path: []const u8, code: u8, what: []const u8) !u8 {
    if (json) {
        var jw: std.json.Stringify = .{ .writer = out };
        try jw.beginObject();
        try jw.objectField("schema");
        try jw.write(agent_json.schema.unpack);
        try jw.objectField("path");
        try jw.write(path);
        try jw.objectField("exit_code");
        try jw.write(code);
        try jw.objectField("error");
        try jw.write(what);
        try jw.endObject();
        try out.writeByte('\n');
    }
    return code;
}

/// A name from an archive as JSON can hold it: bytes that are not UTF-8
/// as `\xNN` text.
fn jsonName(jw: *std.json.Stringify, s: []const u8) !void {
    if (std.unicode.utf8ValidateSlice(s)) return jw.write(s);
    var buf: [4096]u8 = undefined;
    var n: usize = 0;
    for (s) |c| {
        if (n + 4 > buf.len) break;
        if (c < 0x80) {
            buf[n] = c;
            n += 1;
        } else {
            _ = std.fmt.bufPrint(buf[n..], "\\x{x:0>2}", .{c}) catch break;
            n += 4;
        }
    }
    try jw.write(buf[0..n]);
}

fn jsonValue(jw: *std.json.Stringify, v: types.Value) !void {
    switch (v) {
        .str => |s| try jsonName(jw, s),
        .int => |x| try jw.write(x),
        .hex => |x| try agent_json.hex(jw, x),
        .boolean => |x| try jw.write(x),
    }
}

fn jsonNodes(jw: *std.json.Stringify, nodes: []const Node) !void {
    try jw.beginArray();
    for (nodes) |n| {
        try jw.beginObject();
        try jw.objectField("format");
        try jw.write(n.format.name());
        try jw.objectField("offset");
        try jw.write(n.offset);
        try jw.objectField("size");
        try jw.write(n.size);
        try jw.objectField("sha256");
        try jw.write(&std.fmt.bytesToHex(n.sha256, .lower));
        try jw.objectField("dir");
        try jsonName(jw, n.dir);
        // Facts by key; a key given more than once is an array.
        try jw.objectField("facts");
        try jw.beginObject();
        for (n.facts, 0..) |f, i| {
            var seen = false;
            for (n.facts[0..i]) |g| if (std.mem.eql(u8, g.key, f.key)) {
                seen = true;
            };
            if (seen) continue;
            var count: usize = 0;
            for (n.facts) |g| if (std.mem.eql(u8, g.key, f.key)) {
                count += 1;
            };
            try jw.objectField(f.key);
            if (count == 1) {
                try jsonValue(jw, f.value);
            } else {
                try jw.beginArray();
                for (n.facts) |g| if (std.mem.eql(u8, g.key, f.key)) try jsonValue(jw, g.value);
                try jw.endArray();
            }
        }
        try jw.endObject();
        try jw.objectField("files");
        try jw.beginArray();
        for (n.files) |r| {
            try jw.beginObject();
            try jw.objectField("path");
            try jsonName(jw, r.path);
            try jw.objectField("kind");
            try jw.write(r.kind.name());
            try jw.objectField("size");
            try jw.write(r.size);
            if (r.sha256) |d| {
                try jw.objectField("sha256");
                try jw.write(&std.fmt.bytesToHex(d, .lower));
            }
            if (r.offset) |o| {
                try jw.objectField("offset");
                try jw.write(o);
            }
            if (r.mode) |m| {
                try jw.objectField("mode");
                try jw.print("\"0{o}\"", .{m});
            }
            if (r.kind == .symlink) {
                try jw.objectField("target");
                try jsonName(jw, r.target);
            }
            if (r.kind == .chardev or r.kind == .blockdev) {
                try jw.objectField("major");
                try jw.write(r.major);
                try jw.objectField("minor");
                try jw.write(r.minor);
            }
            if (r.part) {
                try jw.objectField("part");
                try jw.write(true);
            }
            try jw.objectField("out");
            if (r.out) |o| try jsonName(jw, o) else try jw.write(null);
            if (r.refused) |why| {
                try jw.objectField("refused");
                try jw.write(why);
            }
            if (r.bad) |why| {
                try jw.objectField("bad");
                try jw.write(why);
            }
            if (r.found.len > 0) {
                try jw.objectField("found");
                try jsonNodes(jw, r.found);
            }
            try jw.endObject();
        }
        try jw.endArray();
        try jw.endObject();
    }
    try jw.endArray();
}

fn indent(out: *Io.Writer, n: usize) !void {
    for (0..n) |_| try out.writeAll("  ");
}

fn textNodes(out: *Io.Writer, nodes: []const Node, level: usize) !void {
    for (nodes) |n| {
        try indent(out, level);
        try out.print("0x{x:0>8}  {s}, {d} bytes -> {s}\n", .{ n.offset, n.format.name(), n.size, n.dir });
        for (n.facts) |f| {
            try indent(out, level + 2);
            try out.print("{s}: ", .{f.key});
            switch (f.value) {
                .str => |s| try out.print("{s}\n", .{s}),
                .int => |x| try out.print("{d}\n", .{x}),
                .hex => |x| try out.print("0x{x:0>8}\n", .{x}),
                .boolean => |x| try out.print("{}\n", .{x}),
            }
        }
        var files: usize = 0;
        var dirs: usize = 0;
        var other: usize = 0;
        for (n.files) |r| {
            switch (r.kind) {
                .file => files += 1,
                .dir => dirs += 1,
                else => other += 1,
            }
            // Parts, what holds more, and what was not written are named.
            if (!r.part and r.found.len == 0 and r.refused == null and r.bad == null) continue;
            try indent(out, level + 1);
            try out.print("{s}, {d} bytes", .{ r.path, r.size });
            if (r.refused) |why| try out.print(" (not written: {s})", .{why});
            if (r.bad) |why| try out.print(" (not extracted: {s})", .{why});
            try out.writeAll("\n");
            try textNodes(out, r.found, level + 2);
        }
        if (n.files.len > 0) {
            try indent(out, level + 1);
            try out.print("{d} files, {d} directories, {d} links and nodes\n", .{ files, dirs, other });
        }
    }
}

// ---------------------------------------------------------------------------

const testing = std.testing;

test {
    _ = types;
    _ = decomp;
    _ = container;
    _ = uf2;
    _ = cpio;
    _ = esp;
    _ = mcuboot;
    _ = zip;
    _ = squashfs;
    _ = jffs2;
    _ = ubi;
}

test "safePath: inside, or null" {
    const a = testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const ar = arena.allocator();
    try testing.expectEqualStrings("a/b", (try safePath(ar, "/a//b")).?);
    try testing.expectEqualStrings("bin/sh", (try safePath(ar, "./bin/./sh")).?);
    try testing.expectEqual(null, try safePath(ar, "../x"));
    try testing.expectEqual(null, try safePath(ar, "a/../../x"));
    try testing.expectEqual(null, try safePath(ar, "a\x00b"));
    try testing.expectEqual(null, try safePath(ar, "/"));
    try testing.expectEqual(null, try safePath(ar, "." ** 1));
    const long = "x" ** 256;
    try testing.expectEqual(null, try safePath(ar, long));
}

fn walkMem(bytes: []const u8) !struct { arena: std.heap.ArenaAllocator, nodes: []const Node } {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    errdefer arena.deinit();
    var w = Walk.init(testing.allocator, arena.allocator(), .{});
    const nodes = try w.walk(bytes, "", 0, true);
    return .{ .arena = arena, .nodes = nodes };
}

test "the walk: a DFU zip's MCUboot payload, an ESP flash's apps, a TP-Link's parts" {
    {
        var r = try walkMem(@embedFile("unpack/testdata/dfu.zip"));
        defer r.arena.deinit();
        try testing.expectEqual(1, r.nodes.len);
        try testing.expectEqual(Format.zip, r.nodes[0].format);
        const app = r.nodes[0].files[1];
        try testing.expectEqual(Format.mcuboot, app.found[0].format);
    }
    {
        var r = try walkMem(@embedFile("unpack/testdata/flash.esp"));
        defer r.arena.deinit();
        // The bootloader at 0, then the table with its partitions.
        try testing.expectEqual(Format.esp_image, r.nodes[0].format);
        try testing.expectEqual(Format.esp_partitions, r.nodes[1].format);
        try testing.expectEqual(0x8000, r.nodes[1].offset);
        const ota0 = r.nodes[1].files[2];
        try testing.expectEqualStrings("ota_0.bin", ota0.path);
        try testing.expectEqual(Format.esp_image, ota0.found[0].format);
    }
    {
        // A part found by the search: the TRX inside an unknown prefix.
        const trx = @embedFile("unpack/testdata/fw.trx");
        const padded = try std.mem.concat(testing.allocator, u8, &.{ "junk" ** 100, trx });
        defer testing.allocator.free(padded);
        var r = try walkMem(padded);
        defer r.arena.deinit();
        try testing.expectEqual(1, r.nodes.len);
        try testing.expectEqual(400, r.nodes[0].offset);
        try testing.expectEqual(3, r.nodes[0].files.len);
    }
}

test "the walk writes nothing outside DIR: .., absolute names, duplicates, links" {
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const io = testing.io;
    var outer = try tmp.dir.createDirPathOpen(io, "out", .{});
    defer outer.close(io);
    const hostile = @embedFile("unpack/testdata/hostile.cpio");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var w = Walk.init(testing.allocator, arena.allocator(), .{});
    w.io = io;
    w.root = outer;
    const nodes = try w.walk(hostile, "", 0, true);
    try testing.expectEqual(1, nodes.len);
    var refused: usize = 0;
    var written: usize = 0;
    for (nodes[0].files) |r| {
        if (r.refused != null) refused += 1;
        if (r.out != null and r.kind == .file) written += 1;
    }
    // "../escape", "a/../../escape2", the second "dup" and "link/file"
    // (link is not made, so link/ is a directory of ours).
    try testing.expect(refused >= 3);
    try testing.expect(written >= 2);
    // Nothing next to out/.
    var it = tmp.dir.iterate();
    var names: usize = 0;
    while (try it.next(io)) |_| names += 1;
    try testing.expectEqual(1, names);
    // The absolute name went inside.
    var f = try outer.openFile(io, "0x00000000-cpio/etc/passwd", .{});
    f.close(io);
}

test "mutated inputs through the whole walk: never a panic" {
    for ([_][]const u8{
        @embedFile("unpack/testdata/dfu.zip"),
        @embedFile("unpack/testdata/flash.esp")[0..0x12000],
        @embedFile("unpack/testdata/fw.tplink"),
        @embedFile("unpack/testdata/fw.seama"),
    }, 0..) |seed, k| try types.mutate(struct {
        fn f(_: *types.Ctx, bytes: []const u8, _: u64) Error!types.Found {
            var arena = std.heap.ArenaAllocator.init(testing.allocator);
            defer arena.deinit();
            var w = Walk.init(testing.allocator, arena.allocator(), .{ .max_bytes = 16 << 20 });
            _ = try w.walk(bytes, "", 0, true);
            return .{ .size = 0 };
        }
    }.f, seed, 200, 70 + k);
}
