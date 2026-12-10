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

/// The bytes a parse may make (decompressed contents), shared by the
/// whole run so nested images cannot multiply it.
pub const Budget = struct {
    left: u64,

    pub fn take(b: *Budget, n: u64) Error!void {
        if (n > b.left) return Error.TooLarge;
        b.left -= n;
    }
};

pub const Ctx = struct {
    /// Everything a parse returns lives here.
    arena: Allocator,
    budget: *Budget,
    /// Entries per image.
    max_entries: usize = 1 << 20,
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
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var budget = Budget{ .left = 64 << 20 };
        var ctx = Ctx{ .arena = arena.allocator(), .budget = &budget, .max_entries = 4096 };
        _ = f(&ctx, copy[0..len], 0) catch {};
    }
}
