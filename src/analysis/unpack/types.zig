//! What every `ladybug unpack` parser returns (PLAN.md M33 FT-1). A
//! parser is a pure function of the bytes: it reads through
//! core/cursor.zig, allocates in the arena it is given and returns the
//! entries it found -- files, directories, links and the parts of a
//! container -- with the facts its header holds. Writing them out, and
//! keeping their names inside the output directory, is unpack.zig's.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = error{
    /// Not this format: the magic or a header field does not match.
    NotThis,
    /// The header says more bytes than there are.
    Truncated,
    /// The format's own checks fail, or a structure is impossible.
    Corrupt,
    /// Past a limit: the output budget, a decompressed size, entry count.
    TooLarge,
    /// A feature of the format this reader does not do (said in `why`).
    Unsupported,
} || Allocator.Error;

pub const Kind = enum {
    file,
    dir,
    symlink,
    chardev,
    blockdev,
    fifo,
    socket,

    pub fn name(k: Kind) []const u8 {
        return @tagName(k);
    }
};

pub const Entry = struct {
    /// The name as the archive has it ('/'-separated, unchecked: the
    /// writer refuses what would leave the output directory).
    path: []const u8,
    kind: Kind = .file,
    /// A file's contents (in the input or the arena).
    data: []const u8 = "",
    /// A symlink's target.
    target: []const u8 = "",
    mode: ?u32 = null,
    /// A device node's numbers.
    major: u32 = 0,
    minor: u32 = 0,
    /// Where `data` starts in the input given to the parser, when it is a
    /// slice of it (a container's part, a stored member).
    offset: ?u64 = null,
    /// A container's part (a kernel, a rootfs, a partition, a payload):
    /// searched whole when recursing, not only at its offset 0.
    part: bool = false,
    /// Why the parser could not give the contents (a file whose blocks
    /// failed to decompress): listed, not written.
    bad: ?[]const u8 = null,
};

pub const Value = union(enum) {
    str: []const u8,
    int: u64,
    /// A machine word: printed as 0x-hex.
    hex: u64,
    boolean: bool,
};

pub const Fact = struct {
    key: []const u8,
    value: Value,
};

pub const Found = struct {
    /// Bytes of the input from the parser's offset that the format spans.
    size: u64,
    facts: []const Fact = &.{},
    entries: []const Entry = &.{},
};

/// The bytes a parse may make, shared by the whole run so nested images
/// cannot multiply it (`--max-bytes`): every byte a decompressor makes,
/// whether or not its stream turns out good, and every buffer a parser
/// allocates for contents, names or metadata it builds (a file's bytes, a
/// filesystem's metadata blocks, a path). Never given back: what a parse
/// spent stays spent when it fails.
pub const Budget = struct {
    left: u64,

    pub fn take(b: *Budget, n: u64) Error!void {
        if (n > b.left) return Error.TooLarge;
        b.left -= n;
    }

    /// As much of `n` as is left (work already done: a failed stream).
    pub fn spend(b: *Budget, n: u64) void {
        b.left -= @min(b.left, n);
    }
};

/// What the walk knows about the whole blob a parser is given, built once
/// per blob when a parser first asks (so a search over the blob stays
/// linear): unpack.zig fills it; a parser called without one (the unit
/// tests) scans for itself.
pub const Index = struct {
    blob: []const u8,
    /// Zip: the start of each zip an end-of-central-directory record
    /// names (its offset less its directory's offset and size), to the
    /// first such record.
    eocd: ?std.AutoHashMapUnmanaged(u64, u64) = null,
    /// Runs of 0xff at least `ff_min` long, in order: erased flash.
    ff: ?[]const [2]u64 = null,

    pub const ff_min = 4096;

    pub fn zipEnd(ix: *Index, gpa: Allocator, start: u64) Allocator.Error!?u64 {
        if (ix.eocd == null) {
            var m: std.AutoHashMapUnmanaged(u64, u64) = .empty;
            errdefer m.deinit(gpa);
            var from: usize = 0;
            while (std.mem.indexOfPos(u8, ix.blob, from, "PK\x05\x06")) |i| : (from = i + 1) {
                if (ix.blob.len - i < 22) break;
                const e = ix.blob[i..][0..22];
                const dir = @as(u64, std.mem.readInt(u32, e[12..16], .little)) + std.mem.readInt(u32, e[16..20], .little);
                if (dir > i) continue;
                const gop = try m.getOrPut(gpa, i - dir);
                if (!gop.found_existing) gop.value_ptr.* = i;
            }
            ix.eocd = m;
        }
        return ix.eocd.?.get(start);
    }

    /// Whether blob[off..][0..len] is all 0xff.
    pub fn erased(ix: *Index, gpa: Allocator, off: u64, len: u64) Allocator.Error!bool {
        const s = ix.blob[@intCast(off)..][0..@intCast(len)];
        if (len < ff_min) return std.mem.allEqual(u8, s, 0xff);
        if (ix.ff == null) {
            var runs: std.ArrayList([2]u64) = .empty;
            errdefer runs.deinit(gpa);
            var i: usize = 0;
            while (std.mem.indexOfScalarPos(u8, ix.blob, i, 0xff)) |a| {
                const b = std.mem.indexOfNonePos(u8, ix.blob, a, "\xff") orelse ix.blob.len;
                if (b - a >= ff_min) try runs.append(gpa, .{ a, b });
                i = b;
            }
            ix.ff = try runs.toOwnedSlice(gpa);
        }
        const runs = ix.ff.?;
        // The last run starting at or before `off`.
        var lo: usize = 0;
        var hi: usize = runs.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (runs[mid][0] <= off) lo = mid + 1 else hi = mid;
        }
        return lo > 0 and runs[lo - 1][1] >= off + len;
    }

    pub fn deinit(ix: *Index, gpa: Allocator) void {
        if (ix.eocd) |*m| m.deinit(gpa);
        if (ix.ff) |r| gpa.free(r);
        ix.* = undefined;
    }
};

pub const Ctx = struct {
    /// Everything a parse returns lives here.
    arena: Allocator,
    /// Scratch that is freed (a decompressor's window): not the arena,
    /// where a free that is not the last allocation is lost.
    gpa: Allocator,
    budget: *Budget,
    /// Entries per image.
    max_entries: usize = 1 << 20,
    /// The blob's index (see Index), when the walk has one.
    index: ?*Index = null,
    /// How far from its offset a parse has read its image's own
    /// structures (headers, nodes, the size its superblock declares). On
    /// failure the walk does not try this format again before there: a
    /// later start inside a broken image would read the same structures to
    /// the same end (cpio's headers to a missing trailer, JFFS2's nodes,
    /// UBI's erase blocks), and doing that from every one is quadratic.
    extent: u64 = 0,

    pub fn reach(ctx: *Ctx, n: u64) void {
        ctx.extent = @max(ctx.extent, n);
    }

    /// The index, when it is `blob`'s.
    pub fn indexFor(ctx: *Ctx, blob: []const u8) ?*Index {
        const ix = ctx.index orelse return null;
        return if (ix.blob.ptr == blob.ptr and ix.blob.len == blob.len) ix else null;
    }
};

/// A growing list of entries and facts, in the arena.
pub const Builder = struct {
    ctx: *Ctx,
    entries: std.ArrayList(Entry) = .empty,
    facts: std.ArrayList(Fact) = .empty,

    pub fn add(b: *Builder, e: Entry) Error!void {
        if (b.entries.items.len >= b.ctx.max_entries) return Error.TooLarge;
        try b.entries.append(b.ctx.arena, e);
    }

    pub fn fact(b: *Builder, key: []const u8, v: Value) Error!void {
        try b.facts.append(b.ctx.arena, .{ .key = key, .value = v });
    }

    pub fn str(b: *Builder, key: []const u8, s: []const u8) Error!void {
        try b.fact(key, .{ .str = try b.ctx.arena.dupe(u8, s) });
    }

    pub fn print(b: *Builder, comptime fmt: []const u8, args: anytype) Error![]const u8 {
        return std.fmt.allocPrint(b.ctx.arena, fmt, args);
    }

    pub fn done(b: *Builder, size: u64) Found {
        return .{ .size = size, .facts = b.facts.items, .entries = b.entries.items };
    }
};

/// The NUL-terminated (or full) string in a fixed field, printable bytes
/// only (the rest as '?').
pub fn fieldStr(arena: Allocator, field: []const u8) Error![]const u8 {
    const n = std.mem.indexOfScalar(u8, field, 0) orelse field.len;
    const s = try arena.dupe(u8, field[0..n]);
    for (s) |*c| if (c.* < 0x20 or c.* > 0x7e) {
        c.* = '?';
    };
    return s;
}

/// A field that is printable text up to its NULs (a header's name): the
/// weak magic of a header with none.
pub fn isText(field: []const u8) bool {
    const n = std.mem.indexOfScalar(u8, field, 0) orelse field.len;
    if (n == 0) return false;
    for (field[0..n]) |c| if (c < 0x20 or c > 0x7e) return false;
    for (field[n..]) |c| if (c != 0) return false;
    return true;
}

/// Run `f(ctx, bytes, at)` over `rounds` mutations of `seed` (byte flips,
/// random bytes, cuts): an error or a result, never a panic (PLAN.md M32
/// BUG-3's test, for every parser here).
pub fn mutate(comptime f: anytype, seed_bytes: []const u8, rounds: usize, rng_seed: u64) !void {
    const gpa = std.testing.allocator;
    const copy = try gpa.dupe(u8, seed_bytes);
    defer gpa.free(copy);
    var prng = std.Random.DefaultPrng.init(rng_seed);
    const rand = prng.random();
    for (0..rounds) |round| {
        @memcpy(copy, seed_bytes);
        if (copy.len > 0) for (0..1 + rand.uintLessThan(usize, 4)) |_| {
            const i = if (rand.boolean()) rand.uintLessThan(usize, @min(copy.len, 512)) else rand.uintLessThan(usize, copy.len);
            copy[i] = switch (rand.uintLessThan(u8, 4)) {
                0 => rand.int(u8),
                1 => copy[i] ^ (@as(u8, 1) << rand.int(u3)),
                2 => 0xff,
                else => 0,
            };
        };
        const len = if (round % 3 == 0) rand.uintLessThan(usize, copy.len + 1) else copy.len;
        try runOnce(f, copy[0..len]);
    }
}

/// `f` over `bytes` with a fresh arena and a 64 MiB budget: an error or a
/// result, never a panic, and no scratch leaked (the testing allocator).
pub fn runOnce(comptime f: anytype, bytes: []const u8) !void {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var budget = Budget{ .left = 64 << 20 };
    var ix = Index{ .blob = bytes };
    defer ix.deinit(gpa);
    var ctx = Ctx{ .arena = arena.allocator(), .gpa = gpa, .budget = &budget, .max_entries = 4096, .index = &ix };
    _ = f(&ctx, bytes, 0) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => {},
    };
}

/// An allocator over `child` that remembers the most it held at once and
/// refuses to hold more than `quota` (`hit` then set): a decompressor's
/// memory, which its output limit does not bound (std's xz decodes a
/// whole xz block into its own buffer whatever is asked of it), and the
/// memory tests' measure. What it allocates is `child`'s: freed there.
pub const Meter = struct {
    child: Allocator,
    quota: usize = std.math.maxInt(usize),
    now: usize = 0,
    peak: usize = 0,
    hit: bool = false,

    pub fn allocator(p: *Meter) Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn fits(p: *Meter, old: usize, new: usize) bool {
        if (new > old and new - old > p.quota - p.now) {
            p.hit = true;
            return false;
        }
        return true;
    }
    fn grew(p: *Meter, old: usize, new: usize) void {
        p.now = p.now - old + new;
        p.peak = @max(p.peak, p.now);
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *Meter = @ptrCast(@alignCast(ctx));
        if (!p.fits(0, len)) return null;
        const r = p.child.rawAlloc(len, al, ra) orelse return null;
        p.grew(0, len);
        return r;
    }
    fn resize(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, len: usize, ra: usize) bool {
        const p: *Meter = @ptrCast(@alignCast(ctx));
        if (!p.fits(m.len, len)) return false;
        if (!p.child.rawResize(m, al, len, ra)) return false;
        p.grew(m.len, len);
        return true;
    }
    fn remap(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const p: *Meter = @ptrCast(@alignCast(ctx));
        if (!p.fits(m.len, len)) return null;
        const r = p.child.rawRemap(m, al, len, ra) orelse return null;
        p.grew(m.len, len);
        return r;
    }
    fn free(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const p: *Meter = @ptrCast(@alignCast(ctx));
        p.child.rawFree(m, al, ra);
        p.grew(m.len, 0);
    }
};

/// A declared number in a header: `width` bytes at `off`.
pub const Field = struct { off: usize, width: u8, endian: std.builtin.Endian = .little };

/// Every field of `fields` set in turn to the values that break
/// arithmetic on it -- 0, 1, the largest and one less, half, the blob's
/// length and one either side, past the blob from the field, the original
/// one either side -- with `fixup` (a header CRC's recomputation) run after
/// each, and `f` run on the result: an error or a result, never a panic.
/// Where a mutation test flips bits at random, this reaches the extremes
/// of each declared size, offset, count and index.
pub fn sweep(comptime f: anytype, seed: []const u8, fields: []const Field, comptime fixup: ?fn ([]u8) void) !void {
    const gpa = std.testing.allocator;
    const copy = try gpa.dupe(u8, seed);
    defer gpa.free(copy);
    for (fields) |fd| {
        std.debug.assert(fd.off + fd.width <= seed.len);
        const bits: u7 = @intCast(@as(u32, fd.width) * 8);
        const max: u64 = if (bits == 64) std.math.maxInt(u64) else (@as(u64, 1) << @intCast(bits)) - 1;
        var orig: u64 = 0;
        for (0..fd.width) |i| {
            const k = if (fd.endian == .little) i else fd.width - 1 - i;
            orig |= @as(u64, seed[fd.off + k]) << @intCast(8 * i);
        }
        const n: u64 = seed.len;
        const values = [_]u64{ 0, 1, 2, max, max - 1, max / 2, max / 2 + 1, n - 1, n, n + 1, n - fd.off, n - fd.off + 1, orig +% 1, orig -% 1, orig *% 2, orig +% n };
        for (values) |v0| {
            const v = v0 & max;
            @memcpy(copy, seed);
            for (0..fd.width) |i| {
                const k = if (fd.endian == .little) i else fd.width - 1 - i;
                copy[fd.off + k] = @truncate(v >> @intCast(8 * i));
            }
            if (fixup) |fx| fx(copy);
            try runOnce(f, copy);
        }
    }
}
